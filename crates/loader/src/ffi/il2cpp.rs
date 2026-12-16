//! IL2CPP startup and the native export resolver.
//!
//! Ports, step for step:
//!
//! * `il2cpp_resolver.c`: `doorstop_export_alias`, `doorstop_resolve_export`
//!   (the C `dlsym`), `doorstop_get_proc_address` (the CoreCLR detour).
//! * `doorstop_prepare_api_map` and `doorstop_find_native_api`
//!   (`map_refresh.c`): the guard (GameAssembly without `il2cpp_init`, not on
//!   the preparing thread), the one-time preparation through
//!   `InitOnceExecuteOnce`, and the lookup against the prepared module. The
//!   discovery and publication themselves are `api_map::ensure_once`.
//! * `begin_runtime_binding`/`end_runtime_binding` (`entrypoint.c`).
//! * The `il2cpp_init` branch of `get_proc_address_detour` (`bind_init`).
//! * `init_il2cpp` and `il2cpp_doorstop_bootstrap` (`bootstrap.c`), for any
//!   target, as in C. One addition: `coreclr_initialize` also gets the
//!   `CARX_BOOTSTRAP_API` property, the address of [`bootstrap_api`], which
//!   the CarX package's target (the generated `BepInEx.MetadataBootstrap.dll`)
//!   calls for the natively ported half of its `Start`.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use std::path::Path;
use std::sync::OnceLock;

use super::boot_platform::{self, Managed, NativePlatform};
use super::clog::{clog, Arg};
use super::{api_map, coreclr_iat, win};
use crate::bootstrap::{c_file_name, c_folder_name, ENTRYPOINT_METHOD, ENTRYPOINT_TYPE};
use crate::config::Config;
use crate::ini::Ini;
use crate::managed_boot;

/// The CoreCLR property that carries [`bootstrap_api`]'s address (upper-case
/// hex) to the generated `BepInEx.MetadataBootstrap.dll` (`xtask/src/shim.rs`).
pub const BOOTSTRAP_API_PROPERTY: &str = "CARX_BOOTSTRAP_API";

/// The loader's half of the bootstrap's `Doorstop.Entrypoint.Start`, called
/// by the generated shim through `CARX_BOOTSTRAP_API` (stdcall/x64 ABI):
///
/// `int bootstrap_api(void* loadFrom, void* loadByName, void* httpClient,
/// void* download, void* copy, void* describe, char16_t** logPath,
/// char16_t** assemblyPath, char16_t** consoleLine)`
///
/// Runs `managed_boot::prepare` (`BootstrapContext.FromEnvironment` through
/// `Bootstrap.Prepare`) for the target's folder, `BepInEx\core`, with the
/// shim's `[UnmanagedCallersOnly]` services (`boot_platform::Managed`):
/// `Assembly.LoadFrom` for `Bootstrap.RunDecoder`'s Iced load,
/// `Assembly.Load` for the framework assemblies the original loaded, and the
/// original's `HttpClient` download. Returns 1 with both paths (NUL-
/// terminated UTF-16 owned by the loader, valid for the process lifetime), or
/// 0 after the failure has been logged as the C# `catch` does, with the
/// line the shim writes to `Console.Error`; the shim then returns.
///
/// A Rust panic in the preparation is caught here and handled as the C#
/// `catch` handled an unexpected exception: logged, written to standard
/// error, 0 returned, and the game keeps running.
unsafe extern "system" fn bootstrap_api(
    load_from: *const c_void,
    load_by_name: *const c_void,
    http_client: *const c_void,
    download: *const c_void,
    copy: *const c_void,
    describe: *const c_void,
    log_path: *mut *const u16,
    assembly_path: *mut *const u16,
    console_line: *mut *const u16,
) -> i32 {
    let Some(state) = state() else { return 0 };
    let target = state.config.target_assembly.clone().unwrap_or_default();
    let core_dir_text = c_folder_name(&target);
    let core_dir = Path::new(&core_dir_text);
    let managed = Managed {
        load_from: load_from as usize,
        load_by_name: load_by_name as usize,
        http_client: http_client as usize,
        download: download as usize,
        copy: copy as usize,
        describe: describe as usize,
    };
    crate::netfs::set_native(boot_platform::native_move, boot_platform::native_message);
    carx_il2cpp::sha256::set_accelerator(Some(super::cng::hasher));
    boot_platform::attach_assembly_loader(managed.load_by_name);
    let mut platform = NativePlatform::new(core_dir).with_managed(managed);
    // The panic is reported in the log as the original reported exceptions;
    // the hook would also print it to the game's standard error. It is
    // silenced for this thread only, and restored by the guard however the
    // window ends.
    let silenced = SilentPanicHook::install();
    let prepared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        managed_boot::prepare(&mut platform, core_dir, Path::new(&state.doorstop_path))
    }));
    drop(silenced);
    boot_platform::attach_assembly_loader(0);
    let prepared = match prepared {
        Ok(p) => p,
        Err(payload) => {
            managed_boot::report_panic(&platform, core_dir, payload.as_ref());
            None
        }
    };
    let leak_str = |s: &str| Box::leak(win::wide(s).into_boxed_slice()).as_ptr();
    let Some((log, assembly)) = prepared else {
        if let Some(line) = platform.take_console_line()
            && !console_line.is_null()
        {
            // SAFETY: the shim passes a valid out-pointer.
            unsafe { *console_line = leak_str(&line) };
        }
        return 0;
    };
    let leak = |p: &Path| leak_str(&p.to_string_lossy());
    if !log_path.is_null() && !assembly_path.is_null() {
        // SAFETY: the shim passes two valid out-pointers.
        unsafe {
            *log_path = leak(&log);
            *assembly_path = leak(&assembly);
        }
    }
    1
}

type PanicHook = Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Sync + Send + 'static>;

/// Replaces the process-wide panic hook with one that ignores panics on the
/// installing thread and passes the others to the previous hook; dropping
/// it restores the previous hook (its behaviour: the same closure behind a
/// shared pointer). `set_hook` must not run on a panicking thread, so a
/// guard dropped during an unwind (which then aborts at the `extern`
/// boundary anyway) leaves the forwarding hook in place.
struct SilentPanicHook {
    previous: std::sync::Arc<PanicHook>,
}

impl SilentPanicHook {
    fn install() -> Self {
        let previous: std::sync::Arc<PanicHook> = std::sync::Arc::new(std::panic::take_hook());
        let forward = previous.clone();
        let thread = std::thread::current().id();
        std::panic::set_hook(Box::new(move |info| {
            if std::thread::current().id() != thread {
                forward(info);
            }
        }));
        SilentPanicHook { previous }
    }
}

impl Drop for SilentPanicHook {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        let previous = self.previous.clone();
        let _ = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| previous(info)));
    }
}

/// Everything the runtime paths read: the C globals `config` and the
/// `DoorstopPaths` values that outlive `DllEntry`.
#[derive(Debug)]
pub struct State {
    pub config: Config,
    /// This loader's module path (`paths->doorstop_path`).
    pub doorstop_path: String,
    /// The `[Exports]` map built by `api_map::ensure_once`.
    pub alias_ini: OnceLock<Ini>,
}

static STATE: AtomicPtr<State> = AtomicPtr::new(core::ptr::null_mut());

/// Publishes the loaded configuration. Called once from `DllMain`.
pub fn publish(config: Config, doorstop_path: String) {
    let raw = Box::into_raw(Box::new(State { config, doorstop_path, alias_ini: OnceLock::new() }));
    if STATE.compare_exchange(core::ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire).is_err() {
        // SAFETY: `raw` came from Box::into_raw above and was never stored.
        drop(unsafe { Box::from_raw(raw) });
    }
}

/// The published state, or `None` before `publish`.
pub fn state() -> Option<&'static State> {
    let p = STATE.load(Ordering::Acquire);
    // SAFETY: a non-null pointer was stored by `publish` from Box::into_raw
    // and is never freed, so it is valid for 'static.
    if p.is_null() { None } else { Some(unsafe { &*p }) }
}

/// Stores the map built by `api_map`. False if a map is already stored or
/// the state is not published.
pub fn store_alias_ini(ini: Ini) -> bool {
    state().is_some_and(|s| s.alias_ini.set(ini).is_ok())
}

/// The game folder (`get_folder_name(program_path())`), or `None` before
/// `publish`.
pub fn app_dir() -> Option<String> {
    state()?;
    Some(c_folder_name(&win::module_file_name(core::ptr::null_mut()).unwrap_or_default()))
}

// ---------------------------------------------------------------------------
// Win32 synchronisation used by the C code
// ---------------------------------------------------------------------------

type InitOnceFn = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn InitOnceExecuteOnce(once: *mut c_void, f: InitOnceFn, parameter: *mut c_void, context: *mut *mut c_void) -> i32;
    fn AcquireSRWLockExclusive(lock: *mut c_void);
    fn ReleaseSRWLockExclusive(lock: *mut c_void);
}

/// `IS_INTRESOURCE(name)`.
pub fn is_intresource(name: *const u8) -> bool {
    (name as usize) >> 16 == 0
}

// ---------------------------------------------------------------------------
// map_refresh.c: doorstop_prepare_api_map / doorstop_find_native_api
// ---------------------------------------------------------------------------

/// `preparation` (`INIT_ONCE_STATIC_INIT`).
static PREPARATION: AtomicUsize = AtomicUsize::new(0);
/// `preparation_owner`.
static PREPARATION_OWNER: AtomicU32 = AtomicU32::new(0);
/// `prepared_module`: set only when a map was built and published.
static PREPARED_MODULE: AtomicUsize = AtomicUsize::new(0);

/// `prepare_once`: the callback run once, by the first thread.
unsafe extern "system" fn prepare_once(_once: *mut c_void, parameter: *mut c_void, _context: *mut *mut c_void) -> i32 {
    PREPARATION_OWNER.store(win::current_thread_id(), Ordering::SeqCst);
    if let Some(dir) = app_dir() {
        api_map::ensure_once(parameter, &dir);
        if state().is_some_and(|s| s.alias_ini.get().is_some()) {
            // The map owns a reference to GameAssembly for the process
            // lifetime, as C keeps the one taken with GetModuleHandleExW.
            win::pin_module_from_address(parameter);
            PREPARED_MODULE.store(parameter as usize, Ordering::SeqCst);
        }
    }
    PREPARATION_OWNER.store(0, Ordering::SeqCst);
    1
}

/// `doorstop_prepare_api_map(module)`.
pub fn prepare_api_map(module: win::Module) {
    if !module.is_null()
        && win::module_handle_loaded("GameAssembly.dll") == Some(module)
        && win::proc_address(module, "il2cpp_init").is_none()
        && PREPARATION_OWNER.load(Ordering::SeqCst) != win::current_thread_id()
    {
        // SAFETY: PREPARATION is a pointer-sized, zero-initialised static,
        // which is INIT_ONCE_STATIC_INIT. `prepare_once` has the PINIT_ONCE_FN
        // signature. Other threads block until the first call completes, as in C.
        unsafe { InitOnceExecuteOnce(PREPARATION.as_ptr().cast(), prepare_once, module, core::ptr::null_mut()) };
    }
}

/// One verified binding: the actual export name and its address.
pub struct Binding {
    pub actual: String,
    pub address: usize,
}

/// `doorstop_find_native_api(module, canonical)`: the binding with exactly
/// this canonical name (`strcmp`), only on the prepared module.
pub fn find_native_api(module: win::Module, canonical: &[u8]) -> Option<Binding> {
    if module.is_null() || module as usize != PREPARED_MODULE.load(Ordering::SeqCst) {
        return None;
    }
    // `strcmp` over the published map, in map order.
    let b = super::api_map::find_native_api(canonical)?;
    Some(Binding { actual: String::from_utf8_lossy(&b.actual).into_owned(), address: b.address })
}

/// `doorstop_export_alias(module, canonical, alias, capacity)`.
pub fn export_alias(module: win::Module, canonical: &str, capacity: usize) -> Option<String> {
    if capacity < 2 {
        return None;
    }
    let binding = find_native_api(module, canonical.as_bytes())?;
    if binding.actual.len() >= capacity {
        return None;
    }
    Some(binding.actual)
}

/// `doorstop_resolve_export(module, canonical)`: the real export first; for
/// a name (not an ordinal) that is missing, the verified binding's address.
///
/// # Safety
/// `name` is null, an ordinal, or a NUL-terminated string.
pub unsafe fn resolve_export(module: win::Module, name: *const u8) -> *mut c_void {
    if module.is_null() || name.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract on `name`.
    let address = unsafe { win::get_proc_address_raw(module, name) };
    if !address.is_null() || is_intresource(name) {
        return address;
    }
    // SAFETY: `name` is a NUL-terminated string (not null, not an ordinal).
    let bytes = unsafe { win::narrow_ptr_bytes(name) };
    find_native_api(module, &bytes).map_or(core::ptr::null_mut(), |b| b.address as *mut c_void)
}

/// `dlsym(handle, name)` = `doorstop_resolve_export` with a literal name.
pub fn dlsym(module: win::Module, name: &core::ffi::CStr) -> usize {
    // SAFETY: `name` is a NUL-terminated string.
    unsafe { resolve_export(module, name.as_ptr().cast()) as usize }
}

/// `doorstop_get_proc_address`: the CoreCLR `GetProcAddress` detour.
///
/// # Safety
/// Called through coreclr's IAT with the arguments of `GetProcAddress`.
pub unsafe extern "system" fn doorstop_get_proc_address(module: win::Module, name: *const u8) -> *mut c_void {
    // SAFETY: the caller passes GetProcAddress arguments.
    unsafe { resolve_export(module, name) }
}

// ---------------------------------------------------------------------------
// entrypoint.c: begin_runtime_binding / end_runtime_binding
// ---------------------------------------------------------------------------

/// `runtime_binding_lock` (`SRWLOCK_INIT`).
static BINDING_LOCK: AtomicUsize = AtomicUsize::new(0);
/// `runtime_binding_owner`.
static BINDING_OWNER: AtomicU32 = AtomicU32::new(0);

/// `begin_runtime_binding`: false on re-entry from the binding thread.
pub fn begin_runtime_binding() -> bool {
    let thread = win::current_thread_id();
    if BINDING_OWNER.load(Ordering::SeqCst) == thread {
        return false;
    }
    // SAFETY: BINDING_LOCK is a pointer-sized, zero-initialised static,
    // which is SRWLOCK_INIT. It is released by `end_runtime_binding`.
    unsafe { AcquireSRWLockExclusive(BINDING_LOCK.as_ptr().cast()) };
    BINDING_OWNER.store(thread, Ordering::SeqCst);
    true
}

/// `end_runtime_binding`.
pub fn end_runtime_binding() {
    BINDING_OWNER.store(0, Ordering::SeqCst);
    // SAFETY: the lock is held by this thread (`begin_runtime_binding`).
    unsafe { ReleaseSRWLockExclusive(BINDING_LOCK.as_ptr().cast()) };
}

// ---------------------------------------------------------------------------
// The il2cpp struct (runtimes/il2cpp.h) and init_il2cpp
// ---------------------------------------------------------------------------

static IL2CPP_INIT: AtomicUsize = AtomicUsize::new(0);
static IL2CPP_RUNTIME_INVOKE: AtomicUsize = AtomicUsize::new(0);
static IL2CPP_METHOD_GET_NAME: AtomicUsize = AtomicUsize::new(0);
/// `il2cpp_initialized`.
static IL2CPP_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// `int il2cpp_init(const char *domain_name)`.
type Il2CppInitFn = unsafe extern "C" fn(*const u8) -> i32;

/// `load_il2cpp_funcs(module)`.
fn load_il2cpp_funcs(module: win::Module) {
    IL2CPP_INIT.store(dlsym(module, c"il2cpp_init"), Ordering::SeqCst);
    IL2CPP_RUNTIME_INVOKE.store(dlsym(module, c"il2cpp_runtime_invoke"), Ordering::SeqCst);
    IL2CPP_METHOD_GET_NAME.store(dlsym(module, c"il2cpp_method_get_name"), Ordering::SeqCst);
}

/// True when `name` is `il2cpp_init` or the alias of `il2cpp_init` on
/// `module` (`lstrcmpA`, case-sensitive).
///
/// # Safety
/// `name` is a NUL-terminated string.
pub unsafe fn is_init_request(module: win::Module, name: *const u8) -> bool {
    // SAFETY: both strings are NUL-terminated.
    if unsafe { win::lstrcmp_a_eq(name, c"il2cpp_init".as_ptr().cast()) } {
        return true;
    }
    match export_alias(module, "il2cpp_init", 256) {
        Some(alias) => {
            let mut a = alias.into_bytes();
            a.push(0);
            // SAFETY: both strings are NUL-terminated.
            unsafe { win::lstrcmp_a_eq(name, a.as_ptr()) }
        }
        None => false,
    }
}

/// The `il2cpp_init` branch of `get_proc_address_detour`, after the name
/// matched.
///
/// # Safety
/// `name` is a NUL-terminated string.
pub unsafe fn bind_init(module: win::Module, name: *const u8) -> *mut c_void {
    if !begin_runtime_binding() {
        // SAFETY: GetProcAddress arguments, forwarded.
        return unsafe { win::get_proc_address_raw(module, name) };
    }
    if !IL2CPP_INITIALIZED.load(Ordering::SeqCst) {
        load_il2cpp_funcs(module);
        let ok = IL2CPP_INIT.load(Ordering::SeqCst) != 0
            && IL2CPP_RUNTIME_INVOKE.load(Ordering::SeqCst) != 0
            && IL2CPP_METHOD_GET_NAME.load(Ordering::SeqCst) != 0;
        IL2CPP_INITIALIZED.store(ok, Ordering::SeqCst);
        if ok {
            clog!("Resolved IL2CPP initialization and supporting APIs");
        }
    }
    let ready = IL2CPP_INITIALIZED.load(Ordering::SeqCst);
    end_runtime_binding();
    if !ready {
        clog!("IL2CPP API resolution failed; leaving original init unchanged");
        // SAFETY: GetProcAddress arguments, forwarded.
        return unsafe { win::get_proc_address_raw(module, name) };
    }
    init_il2cpp as *const () as *mut c_void
}

/// `init_il2cpp`: the game's `il2cpp_init`, then the CoreCLR bootstrap.
///
/// # Safety
/// Called by the game in place of `il2cpp_init`, with its argument.
pub unsafe extern "C" fn init_il2cpp(domain_name: *const u8) -> i32 {
    if cfg!(feature = "verbose") {
        // SAFETY: the game passes a NUL-terminated domain name.
        let d = unsafe { win::narrow_ptr_bytes(domain_name) };
        clog!("Starting IL2CPP domain \"%s\"", Arg::W(&String::from_utf8_lossy(&d)));
    }
    let init = IL2CPP_INIT.load(Ordering::SeqCst);
    if init == 0 {
        win::call_null();
    }
    // SAFETY: `init` is the resolved il2cpp_init (non-zero), whose ABI is
    // `int (const char *)`; fn pointer and usize have the same size.
    let f = unsafe { core::mem::transmute::<usize, Il2CppInitFn>(init) };
    // SAFETY: the argument is forwarded unchanged.
    let orig_result = unsafe { f(domain_name) };
    il2cpp_doorstop_bootstrap();
    orig_result
}

// ---------------------------------------------------------------------------
// bootstrap.c: il2cpp_doorstop_bootstrap
// ---------------------------------------------------------------------------

type CoreclrInitFn =
    unsafe extern "system" fn(*const u8, *const u8, i32, *const *const u8, *const *const u8, *mut *mut c_void, *mut u32) -> i32;
type CoreclrCreateDelegateFn =
    unsafe extern "system" fn(*mut c_void, u32, *const u8, *const u8, *const u8, *mut *mut c_void) -> i32;
type StartFn = unsafe extern "system" fn();

/// NUL-terminated UTF-8 (`narrow`).
fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// `il2cpp_doorstop_bootstrap`.
fn il2cpp_doorstop_bootstrap() {
    let Some(state) = state() else { return };
    let config = &state.config;
    let (Some(corlib_dir), Some(coreclr_path)) = (config.clr_corlib_dir.as_deref(), config.clr_runtime_coreclr_path.as_deref())
    else {
        clog!("No CoreCLR paths set, skipping loading");
        return;
    };

    clog!("CoreCLR runtime path: %s", Arg::W(coreclr_path));
    clog!("CoreCLR corlib dir: %s", Arg::W(corlib_dir));

    if !win::file_exists(coreclr_path) || !win::folder_exists(corlib_dir) {
        clog!("CoreCLR startup dirs are not set up skipping invoking Doorstop");
        return;
    }

    let coreclr_module = win::load_library(coreclr_path).unwrap_or(core::ptr::null_mut());
    clog!("Loaded coreclr.dll: %p", Arg::U(coreclr_module as usize));
    if coreclr_module.is_null() {
        clog!("Failed to load CoreCLR runtime!");
        return;
    }

    // SAFETY: `coreclr_module` was just loaded and is never freed.
    if unsafe { coreclr_iat::install(coreclr_module, doorstop_get_proc_address as *const () as usize) } {
        clog!("Installed CoreCLR IL2CPP export resolver");
    } else {
        clog!("CoreCLR export hook unavailable; managed canonical API lookup may fail");
    }

    // load_coreclr_funcs(coreclr_module).
    let initialize = dlsym(coreclr_module, c"coreclr_initialize");
    let create_delegate = dlsym(coreclr_module, c"coreclr_create_delegate");

    let target = config.target_assembly.clone().unwrap_or_default();
    let app_path = win::module_file_name(core::ptr::null_mut()).unwrap_or_default();
    let target_dir = c_folder_name(&target);
    let target_name = c_file_name(&target, false);
    let app_paths_env = format!("{corlib_dir};{target_dir}");

    clog!("App path: %s", Arg::W(&app_path));
    clog!("Target dir: %s", Arg::W(&target_dir));
    clog!("Target name: %s", Arg::W(&target_name));
    clog!("APP_PATHS: %s", Arg::W(&app_paths_env));

    win::env_set("DOORSTOP_INITIALIZED", Some("TRUE"));
    win::env_set("DOORSTOP_INVOKE_DLL_PATH", Some(&target));
    win::env_set("DOORSTOP_MANAGED_FOLDER_DIR", Some(corlib_dir));
    win::env_set("DOORSTOP_PROCESS_PATH", Some(&app_path));
    win::env_set("DOORSTOP_DLL_SEARCH_DIRS", Some(&app_paths_env));

    let app_path_n = cstr(&app_path);
    let friendly = cstr("Doorstop Domain");
    let props = cstr("APP_PATHS");
    let app_paths_env_n = cstr(&app_paths_env);
    // Not in UnityDoorstop: where the generated bootstrap finds the loader.
    let api_key = cstr(BOOTSTRAP_API_PROPERTY);
    let api_value = cstr(&format!("{:X}", bootstrap_api as *const () as usize));
    let keys = [props.as_ptr(), api_key.as_ptr()];
    let values = [app_paths_env_n.as_ptr(), api_value.as_ptr()];
    let mut host: *mut c_void = core::ptr::null_mut();
    let mut domain_id: u32 = 0;
    if initialize == 0 {
        win::call_null();
    }
    // SAFETY: `initialize` is coreclr's `coreclr_initialize` (non-zero), with
    // the `coreclr.h` signature; fn pointer and usize have the same size.
    let init_fn = unsafe { core::mem::transmute::<usize, CoreclrInitFn>(initialize) };
    // SAFETY: every string is NUL-terminated and outlives the call; `keys` and
    // `values` hold two entries each; `host` and `domain_id` are out-pointers.
    let result = unsafe {
        init_fn(app_path_n.as_ptr(), friendly.as_ptr(), 2, keys.as_ptr(), values.as_ptr(), &mut host, &mut domain_id)
    };
    if result != 0 {
        clog!("Failed to initialize CoreCLR: 0x%08x", Arg::U(result as u32 as usize));
        return;
    }

    let create = |assembly: &str| -> (i32, *mut c_void) {
        if create_delegate == 0 {
            win::call_null();
        }
        // SAFETY: `create_delegate` is coreclr's `coreclr_create_delegate`
        // (non-zero); fn pointer and usize have the same size.
        let f = unsafe { core::mem::transmute::<usize, CoreclrCreateDelegateFn>(create_delegate) };
        let a = cstr(assembly);
        let t = cstr(ENTRYPOINT_TYPE);
        let m = cstr(ENTRYPOINT_METHOD);
        let mut startup: *mut c_void = core::ptr::null_mut();
        // SAFETY: `host`/`domain_id` come from a successful initialize; the
        // names are NUL-terminated and outlive the call; `startup` is an
        // out-pointer.
        let r = unsafe { f(host, domain_id, a.as_ptr(), t.as_ptr(), m.as_ptr(), &mut startup) };
        (r, startup)
    };
    let invoke = |startup: *mut c_void| {
        if startup.is_null() {
            win::call_null();
        }
        // SAFETY: `startup` is the non-null delegate for the static,
        // parameterless `Doorstop.Entrypoint.Start`.
        let start = unsafe { core::mem::transmute::<*mut c_void, StartFn>(startup) };
        // SAFETY: the runtime is initialized; the call runs managed code on
        // this thread, as the C `startup()` does.
        unsafe { start() };
    };

    let (result, startup) = create(&target_name);
    if result != 0 {
        clog!("Failed to get entrypoint delegate: 0x%08x", Arg::U(result as u32 as usize));
        return;
    }
    clog!("Invoking Doorstop.Entrypoint.Start()");
    invoke(startup);
}
