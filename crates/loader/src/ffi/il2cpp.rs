//! IL2CPP startup: the `il2cpp_init` redirect and `il2cpp_doorstop_bootstrap`.
//!
//! Port of the `il2cpp_init` branch of `get_proc_address_detour`,
//! `init_il2cpp` and `il2cpp_doorstop_bootstrap` in `src/bootstrap.c` and
//! `src/windows/entrypoint.c`.
//!
//! Every decision goes through the pure modules: `config`, `bootstrap::decide`
//! (already applied in `entry`), `bootstrap::managed_env` and
//! `bootstrap::target_assembly_name`. This file performs only the Win32 and
//! CoreCLR calls those decisions require.
//!
//! Not ported here, and why:
//!
//! * The native export alias (`doorstop_export_alias`) is wired. The map is
//!   built in memory by `api_map::ensure_once`, which runs from `bind` when
//!   GameAssembly does not export `il2cpp_init`. Its result is stored in
//!   `State.alias_ini`. If the build fails, only the canonical name is used.
//! * The CoreCLR `GetProcAddress` resolver (`doorstop_get_proc_address`). Its
//!   detour in `coreclr_iat` is a pass-through to the loader's kernel32. The
//!   native-binding fallback is not ported.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

use std::sync::OnceLock;

use super::{api_map, coreclr_iat, iat, trace, win};
use crate::alias::{init_target, InitTarget};
use crate::bootstrap::{managed_env, target_assembly_name, ENTRYPOINT_METHOD, ENTRYPOINT_TYPE};
use crate::config::Config;
use crate::ini::Ini;
use crate::log::Level;
use crate::winpath::folder_name;

/// `int il2cpp_init(const char *domain_name)`, the game's own export.
pub type Il2CppInitFn = unsafe extern "C" fn(*const u8) -> i32;

/// Runtime exports that `load_il2cpp_funcs` requires before the redirect is
/// published. `il2cpp_init` is not in this list: it is resolved through
/// `init_target`, which accepts the canonical name or the mapped alias.
const REQUIRED_RUNTIME_EXPORTS: [&str; 2] = ["il2cpp_runtime_invoke", "il2cpp_method_get_name"];

/// Address of the game's real `il2cpp_init`. Zero until `bind` runs.
static ORIGINAL_INIT: AtomicUsize = AtomicUsize::new(0);
/// The configuration and paths the bootstrap reads. Written once by `publish`
/// before any hook is installed, and never freed.
static STATE: AtomicPtr<State> = AtomicPtr::new(core::ptr::null_mut());
/// Set by `arm` only after every IAT hook is in place. `bind` refuses until
/// then, so a failed install never redirects `il2cpp_init`.
static ARMED: AtomicBool = AtomicBool::new(false);
/// Set by the first `bootstrap_coreclr` call. Later calls to the game's
/// `il2cpp_init` skip the bootstrap.
///
/// Deliberate deviation from the C IL2CPP path, which has no guard. This avoids
/// a double startup (a second coreclr load and a second `Doorstop.Entrypoint.Start`).
/// The C mono path does have one (`bootstrap.c:25`).
static BOOTSTRAPPED: AtomicBool = AtomicBool::new(false);

/// Everything the bootstrap reads, published once.
#[derive(Debug)]
pub struct State {
    pub config: Config,
    /// Full path of the game executable (`program_path()` in C).
    pub process_path: String,
    /// Parsed alias map (the `[Exports]` text that `doorstop_api.ini` holds),
    /// built in memory by `api_map::ensure_once`. Empty until that runs, or
    /// when the build fails. While empty, `bind` uses the canonical
    /// `il2cpp_init` only.
    pub alias_ini: OnceLock<Ini>,
}

/// Publishes the state. The first call wins; a later call is dropped, which
/// matches the one-time globals in the C code.
pub fn publish(config: Config, process_path: String) {
    let raw = Box::into_raw(Box::new(State { config, process_path, alias_ini: OnceLock::new() }));
    if STATE
        .compare_exchange(core::ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // SAFETY: `raw` came from Box::into_raw above and was never stored, so
        // this is the only owner.
        drop(unsafe { Box::from_raw(raw) });
    }
}

/// Marks the redirect as allowed. Called by `inject::install` after every hook
/// has succeeded. Until then `bind` returns `None`.
pub fn arm() {
    ARMED.store(true, Ordering::Release);
}

/// Stores the alias map built by `api_map`. Returns false if the state is not
/// published or a map is already stored.
pub fn store_alias_ini(ini: Ini) -> bool {
    state().is_some_and(|s| s.alias_ini.set(ini).is_ok())
}

/// Directory of the game executable (`app_dir`), or `None` before `publish`.
pub fn app_dir() -> Option<String> {
    state().map(|s| folder_name(&s.process_path))
}

fn state() -> Option<&'static State> {
    let p = STATE.load(Ordering::Acquire);
    // SAFETY: a non-null pointer was stored by `publish` from Box::into_raw.
    // It is never freed, so it is valid for 'static.
    if p.is_null() { None } else { Some(unsafe { &*p }) }
}

/// Replacement for `il2cpp_init`. Calls the game's original, then runs the
/// CoreCLR bootstrap, and returns the original's result. Mirrors `init_il2cpp`.
///
/// # Safety
/// The game calls this through its IAT in place of `il2cpp_init`. `domain` is
/// the NUL-terminated name the game passes, forwarded unchanged.
pub unsafe extern "C" fn init_il2cpp(domain: *const u8) -> i32 {
    let original = ORIGINAL_INIT.load(Ordering::Acquire);
    if original == 0 {
        // No bound original. The detour is only handed out after `bind`, so
        // this is unreachable in practice. Fail rather than jump to 0.
        return -1;
    }
    // SAFETY: `original` is the game's `il2cpp_init`, stored by `bind` from
    // `GetProcAddress` on the game module. Its ABI is `int (const char *)`.
    // SAFETY: the transmute is between a fn pointer and usize of the same size.
    let f: Il2CppInitFn = unsafe { core::mem::transmute::<usize, Il2CppInitFn>(original) };
    // SAFETY: `domain` is forwarded unchanged, as the caller supplied it.
    let result = unsafe { f(domain) };
    bootstrap_coreclr();
    result
}

/// Binds the redirect if the game module exports the runtime functions the C
/// code needs. Returns the detour address to hand back to the game, or `None`
/// (the caller then returns the real export unchanged).
///
/// `module` is the game module handle that `GetProcAddress` was called on.
///
/// Refuses (returns `None`) when the redirect is not armed, or when no
/// `il2cpp_init` can be bound. The canonical export is used when present. When
/// it is absent, the alias from the published ini is used if one is known. With
/// no alias it fails and logs, rather than succeeding silently.
pub fn bind(module: win::Module) -> Option<usize> {
    if !ARMED.load(Ordering::Acquire) {
        trace(Level::Warn, "il2cpp_init redirect requested before install completed; not bound");
        return None;
    }
    for name in REQUIRED_RUNTIME_EXPORTS {
        win::proc_address(module, name)?;
    }
    let canonical_present = win::proc_address(module, "il2cpp_init").is_some();
    // The map condition is about GameAssembly itself, not whichever module
    // asked for `il2cpp_init`. If GameAssembly does not export it, build the
    // alias map once, in memory. Failure is logged inside `api_map` and leaves
    // the canonical-only behaviour in place.
    if let Some(game) = win::module_handle_loaded(api_map::GAME_ASSEMBLY) {
        if win::proc_address(game, "il2cpp_init").is_none() {
            if let Some(dir) = app_dir() {
                api_map::ensure_once(game, &dir);
            }
        }
    } else {
        trace(Level::Warn, "GameAssembly.dll is not loaded; api map not built");
    }
    let ini = state().and_then(|s| s.alias_ini.get());
    let export = match init_target(ini, "il2cpp_init", canonical_present) {
        InitTarget::Canonical => "il2cpp_init".to_string(),
        InitTarget::Alias(actual) => actual,
        InitTarget::Missing => {
            trace(Level::Error, "il2cpp_init not exported and no alias known; redirect not bound");
            return None;
        }
    };
    let Some(original) = win::proc_address(module, &export) else {
        trace(Level::Error, &format!("il2cpp_init export {export} did not resolve; redirect not bound"));
        return None;
    };
    ORIGINAL_INIT.store(original, Ordering::Release);
    trace(Level::Info, &format!("il2cpp_init bound to export {export}"));
    Some(init_il2cpp as *const () as usize)
}

/// `il2cpp_doorstop_bootstrap` in `bootstrap.c`. Each early return matches a C
/// `return` and is in the same order.
/// Load order follows `bootstrap.c`: dlopen coreclr, IAT hook (log and continue on failure), load funcs, coreclr_initialize.
fn bootstrap_coreclr() {
    // Once only. A second call returns before any load or managed call.
    if BOOTSTRAPPED.swap(true, Ordering::AcqRel) {
        return;
    }
    let Some(state) = state() else { return };
    let config = &state.config;

    let (Some(coreclr_path), Some(corlib_dir)) = (
        config.clr_runtime_coreclr_path.as_deref(),
        config.clr_corlib_dir.as_deref(),
    ) else {
        return;
    };
    if !win::file_exists(coreclr_path) || !win::folder_exists(corlib_dir) {
        return;
    }
    let Some(env) = managed_env(config, &state.process_path, corlib_dir) else {
        return;
    };
    let Some(target) = config.target_assembly.as_deref() else { return };

    // C: LoadLibrary (`dlopen`) of coreclr, then `load_coreclr_funcs`.
    let Some(coreclr) = win::load_library(coreclr_path) else { return };

    // C: iat_hook(coreclr). A failure is logged and bootstrap continues. Slots
    // written here are recorded so that a later failure before
    // coreclr_initialize succeeds can restore them.
    let mut hooked: Vec<(*mut c_void, iat::Written)> = Vec::new();
    // SAFETY: `coreclr` is the module handle that `load_library` just returned.
    // It is loaded and nothing in this function frees it. `coreclr_iat::install`
    // checks the import and verifies the slot before it writes.
    match unsafe { coreclr_iat::install(coreclr) } {
        Ok(written) => {
            trace(Level::Info, "hooked coreclr GetProcAddress");
            hooked.push((coreclr, written));
        }
        Err(e) => trace(Level::Error, &format!("hook coreclr GetProcAddress failed: {e}; continuing")),
    }

    let (Some(initialize), Some(create_delegate)) = (
        win::proc_address(coreclr, "coreclr_initialize"),
        win::proc_address(coreclr, "coreclr_create_delegate"),
    ) else {
        rollback_coreclr_iat(&hooked);
        return;
    };

    // C: setenv() of the DOORSTOP_* variables, before coreclr.initialize.
    win::env_set("DOORSTOP_INITIALIZED", Some(env.initialized));
    win::env_set("DOORSTOP_INVOKE_DLL_PATH", Some(&env.invoke_dll_path));
    win::env_set("DOORSTOP_PROCESS_PATH", Some(&env.process_path));
    win::env_set("DOORSTOP_MANAGED_FOLDER_DIR", Some(&env.managed_folder_dir));
    win::env_set("DOORSTOP_DLL_SEARCH_DIRS", Some(&env.dll_search_dirs));

    // C: `app_paths_env` is corlib_dir + PATH_SEP + target_dir. The same
    // string is the APP_PATHS property value.
    let app_paths = env.dll_search_dirs.as_str();
    // SAFETY: both addresses are exports of `coreclr` that we just resolved
    // by name. Their signatures are those of `coreclr.h`. The transmutes are
    // between a fn pointer and usize of the same size.
    let host_init: CoreclrInitFn = unsafe { core::mem::transmute::<usize, CoreclrInitFn>(initialize) };
    // SAFETY: as above, for `coreclr_create_delegate`.
    let create: CoreclrCreateDelegateFn = unsafe { core::mem::transmute::<usize, CoreclrCreateDelegateFn>(create_delegate) };

    let exe = cstr(&state.process_path);
    let friendly = cstr("Doorstop Domain");
    let key = cstr("APP_PATHS");
    let value = cstr(app_paths);
    let keys = [key.as_ptr()];
    let values = [value.as_ptr()];

    let mut host: *mut c_void = core::ptr::null_mut();
    let mut domain_id: u32 = 0;
    // SAFETY: `exe`, `friendly`, `keys` and `values` are NUL-terminated and
    // outlive the call, and `keys`/`values` each hold `count` = 1 entry. `host`
    // and `domain_id` are valid out-pointers. `initialize` is the
    // `coreclr_initialize` export of `coreclr`, which we just loaded.
    let result = unsafe {
        host_init(
            exe.as_ptr(),
            friendly.as_ptr(),
            1,
            keys.as_ptr(),
            values.as_ptr(),
            &mut host,
            &mut domain_id,
        )
    };
    if result != 0 {
        rollback_coreclr_iat(&hooked);
        return;
    }

    let assembly = cstr(&target_assembly_name(target));
    let type_name = cstr(ENTRYPOINT_TYPE);
    let method = cstr(ENTRYPOINT_METHOD);
    let mut startup: *mut c_void = core::ptr::null_mut();
    // SAFETY: `host` came from a successful `coreclr_initialize`. All three
    // names are NUL-terminated and outlive the call. `startup` is a valid
    // out-pointer.
    let result = unsafe {
        create(host, domain_id, assembly.as_ptr(), type_name.as_ptr(), method.as_ptr(), &mut startup)
    };
    if result != 0 || startup.is_null() {
        return;
    }

    // SAFETY: `startup` is the delegate for `Doorstop.Entrypoint.Start`, a
    // static method with no parameters, which is the signature `StartFn`
    // describes. It is non-null (checked above).
    // SAFETY: a non-null pointer of the same size as a fn pointer, checked
    // above.
    let start: StartFn = unsafe { core::mem::transmute::<*mut c_void, StartFn>(startup) };
    // SAFETY: the runtime is initialized and the delegate is live. The call
    // runs managed code on this thread, as the C `startup()` does.
    unsafe { start() };
}

/// Restores the coreclr slots recorded in `hooked`, in reverse order. Mirrors
/// `inject::rollback`.
fn rollback_coreclr_iat(hooked: &[(*mut c_void, iat::Written)]) {
    for (module, written) in hooked.iter().rev() {
        // SAFETY: `module` is the coreclr handle that `coreclr_iat::install`
        // hooked earlier in this call, and it is still loaded. `slot_rva` was
        // computed from that image, so the 8 bytes are inside it. The verify
        // closure accepts any value, because this restores the value read
        // before our own write.
        let r = unsafe { iat::write_slot(*module as *mut u8, written.slot_rva, written.previous, |_| Ok(())) };
        if let Err(e) = r {
            trace(Level::Error, &format!("rollback of slot {:#x} failed: {e}", written.slot_rva));
        }
    }
}

/// NUL-terminated UTF-8 copy of `s`. Interior NULs cannot be represented, so
/// they are cut at the first one, as a C string would be.
fn cstr(s: &str) -> Vec<u8> {
    let end = s.find('\0').unwrap_or(s.len());
    let mut v = Vec::with_capacity(end + 1);
    v.extend_from_slice(&s.as_bytes()[..end]);
    v.push(0);
    v
}

/// `coreclr_initialize` from `coreclr.h`.
type CoreclrInitFn = unsafe extern "system" fn(
    *const u8,
    *const u8,
    i32,
    *const *const u8,
    *const *const u8,
    *mut *mut c_void,
    *mut u32,
) -> i32;

/// `coreclr_create_delegate` from `coreclr.h`.
type CoreclrCreateDelegateFn = unsafe extern "system" fn(
    *mut c_void,
    u32,
    *const u8,
    *const u8,
    *const u8,
    *mut *mut c_void,
) -> i32;

/// The managed `Doorstop.Entrypoint.Start` delegate: `void Start()`.
type StartFn = unsafe extern "system" fn();
