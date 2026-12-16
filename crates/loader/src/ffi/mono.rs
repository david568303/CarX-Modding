//! The Mono runtime path of the C loader: `runtimes/mono.h`,
//! `capture_mono_path` (`entrypoint.c`), and `mono_doorstop_bootstrap`,
//! `init_mono`, `hook_mono_jit_parse_options`,
//! `hook_mono_image_open_from_data_with_name` and `hook_mono_debug_init`
//! (`bootstrap.c`). CarX is IL2CPP, but the original carries this path, so it
//! is ported step for step. The `GetProcAddress` redirects that lead here
//! (`REDIRECT_INIT`) are in `hooks.rs`.
//!
//! A runtime function that `dlsym` left NULL is called anyway, as in C (the
//! process faults at address 0; `win::call_null`).

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::clog::{clog, Arg};
use super::il2cpp::{dlsym, state};
use super::win;
use crate::bootstrap::{c_file_name, c_folder_name};

/// `mono_struct` field order and export names (`mono_<field>`).
const NAMES: [&core::ffi::CStr; 27] = [
    c"mono_thread_current",
    c"mono_thread_set_main",
    c"mono_jit_init_version",
    c"mono_domain_assembly_open",
    c"mono_assembly_get_image",
    c"mono_runtime_invoke",
    c"mono_method_desc_new",
    c"mono_method_desc_search_in_image",
    c"mono_method_desc_free",
    c"mono_method_signature",
    c"mono_signature_get_param_count",
    c"mono_domain_set_config",
    c"mono_array_new",
    c"mono_get_string_class",
    c"mono_assembly_getrootdir",
    c"mono_set_dirs",
    c"mono_config_parse",
    c"mono_set_assemblies_path",
    c"mono_object_to_string",
    c"mono_string_to_utf8",
    c"mono_free",
    c"mono_image_open_from_data_with_name",
    c"mono_assembly_load_from_full",
    c"mono_jit_parse_options",
    c"mono_debug_init",
    c"mono_debug_domain_create",
    c"mono_debug_enabled",
];

const THREAD_CURRENT: usize = 0;
const THREAD_SET_MAIN: usize = 1;
const JIT_INIT_VERSION: usize = 2;
const RUNTIME_INVOKE: usize = 5;
const METHOD_DESC_NEW: usize = 6;
const METHOD_DESC_SEARCH_IN_IMAGE: usize = 7;
const METHOD_DESC_FREE: usize = 8;
const METHOD_SIGNATURE: usize = 9;
const SIGNATURE_GET_PARAM_COUNT: usize = 10;
const DOMAIN_SET_CONFIG: usize = 11;
const ASSEMBLY_GETROOTDIR: usize = 14;
const CONFIG_PARSE: usize = 16;
const SET_ASSEMBLIES_PATH: usize = 17;
const OBJECT_TO_STRING: usize = 18;
const STRING_TO_UTF8: usize = 19;
const FREE: usize = 20;
const IMAGE_OPEN_FROM_DATA_WITH_NAME: usize = 21;
const ASSEMBLY_LOAD_FROM_FULL: usize = 22;
const JIT_PARSE_OPTIONS: usize = 23;
const DEBUG_INIT: usize = 24;
const DEBUG_ENABLED: usize = 26;

/// The global `mono` struct.
static MONO: [AtomicUsize; 27] = [const { AtomicUsize::new(0) }; 27];

/// `mono_debug_init_called`.
static DEBUG_INIT_CALLED: AtomicBool = AtomicBool::new(false);
/// `mono_is_net35`.
static IS_NET35: AtomicBool = AtomicBool::new(false);
/// `doorstop_bootstrapped`.
static BOOTSTRAPPED: AtomicBool = AtomicBool::new(false);
/// `config.mono_debug_enabled = TRUE` written by `hook_mono_jit_parse_options`.
static DEBUG_FORCED: AtomicBool = AtomicBool::new(false);

const MONO_IMAGE_OK: i32 = 0;
const MONO_DEBUG_FORMAT_MONO: i32 = 1;

/// `load_mono_funcs(module)`.
pub fn load_mono_funcs(module: win::Module) {
    for (slot, name) in MONO.iter().zip(NAMES.iter()) {
        slot.store(dlsym(module, name), Ordering::SeqCst);
    }
}

/// `capture_mono_path(handle)`: `DOORSTOP_MONO_LIB_PATH` = the module path.
pub fn capture_mono_path(module: win::Module) {
    let path = win::module_file_name(module).unwrap_or_default();
    win::env_set("DOORSTOP_MONO_LIB_PATH", Some(&path));
}

/// The function in slot `i` as type `T`; a NULL slot is called anyway.
///
/// # Safety
/// `T` is the fn-pointer type of slot `i` from `runtimes/mono.h`.
unsafe fn func<T: Copy>(i: usize) -> T {
    let a = MONO[i].load(Ordering::SeqCst);
    if a == 0 {
        win::call_null();
    }
    // SAFETY: `a` is the non-zero address of the export; `T` is its
    // fn-pointer type (caller contract), which is pointer-sized.
    unsafe { core::mem::transmute_copy::<usize, T>(&a) }
}

fn present(i: usize) -> bool {
    MONO[i].load(Ordering::SeqCst) != 0
}

fn config_debug_enabled() -> bool {
    DEBUG_FORCED.load(Ordering::SeqCst) || state().is_some_and(|s| s.config.mono_debug_enabled)
}

/// NUL-terminated UTF-8 (`narrow`).
fn narrow(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// `widen` of a C string (UTF-8, lossy). Null reads fault as in C.
fn widen(p: *const u8) -> String {
    if p.is_null() {
        win::read_null();
    }
    // SAFETY: `p` is a NUL-terminated string from the runtime or the game.
    String::from_utf8_lossy(&unsafe { win::narrow_ptr_bytes(p) }).into_owned()
}

/// `mono_doorstop_bootstrap(mono_domain)`.
fn mono_doorstop_bootstrap(mono_domain: *mut c_void) {
    let Some(state) = state() else { return };
    let config = &state.config;
    if BOOTSTRAPPED.load(Ordering::SeqCst) {
        clog!("Doorstop already bootstrapped in this process, skipping!");
        return;
    }
    if win::env_get("DOORSTOP_INITIALIZED").is_some() && !config.ignore_disabled_env {
        clog!("DOORSTOP_INITIALIZED is set! Skipping!");
        return;
    }
    BOOTSTRAPPED.store(true, Ordering::SeqCst);
    win::env_set("DOORSTOP_INITIALIZED", Some("TRUE"));

    // SAFETY: slot types from runtimes/mono.h.
    unsafe {
        let current: unsafe extern "C" fn() -> *mut c_void = func(THREAD_CURRENT);
        let set_main: unsafe extern "C" fn(*mut c_void) = func(THREAD_SET_MAIN);
        set_main(current());
    }

    let app_path = win::module_file_name(core::ptr::null_mut()).unwrap_or_default();
    if present(DOMAIN_SET_CONFIG) {
        let config_path = format!("{app_path}.config");
        let folder_path = c_folder_name(&app_path);
        let config_path_n = narrow(&config_path);
        let folder_path_n = narrow(&folder_path);
        clog!("Setting config paths: base dir: %s; config path: %s\n", Arg::W(&folder_path), Arg::W(&config_path));
        // SAFETY: slot type from mono.h; both strings are NUL-terminated and
        // outlive the call.
        unsafe {
            let f: unsafe extern "C" fn(*mut c_void, *const u8, *const u8) = func(DOMAIN_SET_CONFIG);
            f(mono_domain, folder_path_n.as_ptr(), config_path_n.as_ptr());
        }
    }

    let target = config.target_assembly.clone().unwrap_or_default();
    win::env_set("DOORSTOP_INVOKE_DLL_PATH", Some(&target));
    win::env_set("DOORSTOP_PROCESS_PATH", Some(&app_path));

    // SAFETY: slot types from mono.h; config_parse accepts NULL.
    let assembly_dir = unsafe {
        let getrootdir: unsafe extern "C" fn() -> *const u8 = func(ASSEMBLY_GETROOTDIR);
        let dir = widen(getrootdir());
        let parse: unsafe extern "C" fn(*const u8) = func(CONFIG_PARSE);
        parse(core::ptr::null());
        dir
    };
    clog!("Assembly dir: %s", Arg::W(&assembly_dir));
    win::env_set("DOORSTOP_MANAGED_FOLDER_DIR", Some(&assembly_dir));

    clog!("Opening assembly: %s", Arg::W(&target));
    let data = win::read_file_c(&target);
    let size = data.len();
    clog!("Opened Assembly DLL (%d bytes); opening its main image", Arg::U(size));

    let dll_path = narrow(&target);
    let mut s: i32 = MONO_IMAGE_OK;
    // SAFETY: slot type from mono.h; `data` is readable for `size` bytes and
    // is copied (need_copy TRUE); `s` is an out-pointer; `dll_path` is
    // NUL-terminated.
    let image = unsafe {
        let f: unsafe extern "C" fn(*const u8, u32, i32, *mut i32, i32, *const u8) -> *mut c_void =
            func(IMAGE_OPEN_FROM_DATA_WITH_NAME);
        f(data.as_ptr(), size as u32, 1, &mut s, 0, dll_path.as_ptr())
    };
    drop(data);
    if s != MONO_IMAGE_OK {
        clog!("Failed to load assembly image: %s. Got result: %d\n", Arg::W(&target), Arg::U(s as u32 as usize));
        return;
    }

    clog!("Image opened; loading included assembly");
    s = MONO_IMAGE_OK;
    // SAFETY: slot type from mono.h; arguments as in C.
    unsafe {
        let f: unsafe extern "C" fn(*mut c_void, *const u8, *mut i32, i32) -> *mut c_void = func(ASSEMBLY_LOAD_FROM_FULL);
        f(image, dll_path.as_ptr(), &mut s, 0);
    }
    if s != MONO_IMAGE_OK {
        clog!("Failed to load assembly: %s. Got result: %d\n", Arg::W(&target), Arg::U(s as u32 as usize));
        return;
    }

    clog!("Assembly loaded; looking for Doorstop.Entrypoint:Start");
    // SAFETY: slot types from mono.h; the description string is
    // NUL-terminated; `desc` is freed once.
    let method = unsafe {
        let new: unsafe extern "C" fn(*const u8, i32) -> *mut c_void = func(METHOD_DESC_NEW);
        let search: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void = func(METHOD_DESC_SEARCH_IN_IMAGE);
        let free: unsafe extern "C" fn(*mut c_void) = func(METHOD_DESC_FREE);
        let desc = new(c"Doorstop.Entrypoint:Start".as_ptr().cast(), 1);
        let method = search(desc, image);
        free(desc);
        method
    };
    if method.is_null() {
        clog!("Failed to find method Doorstop.Entrypoint:Start");
        return;
    }

    // SAFETY: slot types from mono.h; `method` is non-null.
    let params = unsafe {
        let signature: unsafe extern "C" fn(*mut c_void) -> *mut c_void = func(METHOD_SIGNATURE);
        let count: unsafe extern "C" fn(*mut c_void) -> u32 = func(SIGNATURE_GET_PARAM_COUNT);
        count(signature(method))
    };
    if params != 0 {
        clog!("Method has %d parameters; expected 0", Arg::U(params as usize));
        return;
    }

    clog!("Invoking method %p", Arg::U(method as usize));
    let mut exc: *mut c_void = core::ptr::null_mut();
    // SAFETY: slot type from mono.h; static method, no object or params;
    // `exc` is an out-pointer.
    unsafe {
        let invoke: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void, *mut *mut c_void) -> *mut c_void =
            func(RUNTIME_INVOKE);
        invoke(method, core::ptr::null_mut(), core::ptr::null_mut(), &mut exc);
    }
    if !exc.is_null() {
        clog!("Error invoking code!");
        if present(OBJECT_TO_STRING) {
            // SAFETY: slot types from mono.h; `exc` is the managed exception;
            // the UTF-8 copy is released with mono_free.
            unsafe {
                let to_string: unsafe extern "C" fn(*mut c_void, *mut *mut c_void) -> *mut c_void = func(OBJECT_TO_STRING);
                let to_utf8: unsafe extern "C" fn(*mut c_void) -> *mut u8 = func(STRING_TO_UTF8);
                let free: unsafe extern "C" fn(*mut c_void) = func(FREE);
                let s = to_string(exc, core::ptr::null_mut());
                let exc_str_n = to_utf8(s);
                let exc_str = widen(exc_str_n);
                clog!("Error message: %s", Arg::W(&exc_str));
                clog!("\n");
                free(exc_str_n.cast());
            }
        }
    }
    clog!("Done");
}

/// `init_mono(root_domain_name, runtime_version)`, returned for
/// `mono_jit_init_version`.
///
/// # Safety
/// Called by the game in place of `mono_jit_init_version`.
pub unsafe extern "C" fn init_mono(root_domain_name: *const u8, runtime_version: *const u8) -> *mut c_void {
    let root_domain_name_w = widen(root_domain_name);
    let runtime_version_w: Vec<u16> = widen(runtime_version).encode_utf16().collect();
    clog!("Starting mono domain \"%s\"", Arg::W(&root_domain_name_w));
    clog!("Runtime version: %s", Arg::W(&String::from_utf16_lossy(&runtime_version_w)));
    if runtime_version_w.len() > 2 && (runtime_version_w[1] == u16::from(b'2') || runtime_version_w[1] == u16::from(b'1')) {
        IS_NET35.store(true, Ordering::SeqCst);
    }
    // SAFETY: slot type from mono.h.
    let root_dir = unsafe {
        let f: unsafe extern "C" fn() -> *const u8 = func(ASSEMBLY_GETROOTDIR);
        widen(f())
    };
    clog!("Current root: %s", Arg::W(&root_dir));
    clog!("Overriding mono DLL search path");

    let config_path_value = state().and_then(|s| s.config.mono_dll_search_path_override.clone());
    let override_dir_full = match config_path_value.as_deref() {
        Some(v) if !v.is_empty() => Some(search_override(v)),
        _ => None,
    };

    let mut mono_search_path = String::new();
    if let Some(o) = override_dir_full.as_deref().filter(|o| !o.is_empty()) {
        mono_search_path.push_str(o);
        mono_search_path.push(';');
    }
    mono_search_path.push_str(&root_dir);

    clog!("Mono search path: %s", Arg::W(&mono_search_path));
    let n = narrow(&mono_search_path);
    // SAFETY: slot type from mono.h; `n` is NUL-terminated.
    unsafe {
        let f: unsafe extern "C" fn(*const u8) = func(SET_ASSEMBLIES_PATH);
        f(n.as_ptr());
    }
    win::env_set("DOORSTOP_DLL_SEARCH_DIRS", Some(&mono_search_path));

    // SAFETY: argc 0 with a NULL argv, as C passes.
    unsafe { hook_mono_jit_parse_options(0, core::ptr::null_mut()) };

    let mut debugger_already_enabled = DEBUG_INIT_CALLED.load(Ordering::SeqCst);
    if present(DEBUG_ENABLED) {
        // SAFETY: slot type from mono.h.
        let f: unsafe extern "C" fn() -> i32 = unsafe { func(DEBUG_ENABLED) };
        // SAFETY: no arguments.
        debugger_already_enabled |= unsafe { f() } != 0;
    }

    if config_debug_enabled() && !debugger_already_enabled {
        clog!("Detected mono debugger is not initialized; initialized it");
        // SAFETY: slot type from mono.h.
        unsafe {
            let f: unsafe extern "C" fn(i32) -> *mut c_void = func(DEBUG_INIT);
            f(MONO_DEBUG_FORMAT_MONO);
        }
    }
    // SAFETY: slot type from mono.h; both names are forwarded unchanged.
    let domain = unsafe {
        let f: unsafe extern "C" fn(*const u8, *const u8) -> *mut c_void = func(JIT_INIT_VERSION);
        f(root_domain_name, runtime_version)
    };

    mono_doorstop_bootstrap(domain);
    domain
}

/// The `dll_search_path_override` loop of `init_mono`: each non-empty
/// `;`-separated entry, made absolute with `get_full_path`, skipped when the
/// joined length would exceed `MAX_PATH` (1024).
fn search_override(value: &str) -> String {
    let units: Vec<u16> = value.encode_utf16().collect();
    let mut out: Vec<u16> = Vec::new();
    let mut path_start = 0usize;
    let mut found_path = false;
    for i in 0..=units.len() {
        let c = units.get(i).copied().unwrap_or(0);
        if c != u16::from(b';') && c != 0 {
            continue;
        }
        if i <= path_start {
            path_start += 1;
            continue;
        }
        let path = String::from_utf16_lossy(&units[path_start..i]);
        let full_path = win::full_path_name(&path);
        let full_len = full_path.encode_utf16().count();
        if out.len() + full_len + 2 > 1024 {
            clog!("Ignoring this root path because its absolute version is too long: %s", Arg::W(&full_path));
            path_start = i + 1;
            continue;
        }
        if found_path {
            out.push(u16::from(b';'));
        }
        out.extend(full_path.encode_utf16());
        clog!("Adding root path: %s", Arg::W(&full_path));
        found_path = true;
        path_start = i + 1;
    }
    String::from_utf16_lossy(&out)
}

/// `hook_mono_jit_parse_options(argc, argv)`.
///
/// # Safety
/// `argv` holds `argc` pointers (it may be NULL when `argc` is 0).
pub unsafe extern "C" fn hook_mono_jit_parse_options(argc: i32, argv: *mut *mut u8) {
    let net35 = IS_NET35.load(Ordering::SeqCst);
    let debug_options = win::env_get(if net35 { "DNSPY_UNITY_DBG" } else { "DNSPY_UNITY_DBG2" });
    if debug_options.is_some() {
        DEBUG_FORCED.store(true, Ordering::SeqCst);
    }

    // SAFETY: slot type from mono.h.
    let parse: unsafe extern "C" fn(i32, *mut *mut u8) -> *mut c_void = unsafe { func(JIT_PARSE_OPTIONS) };
    if config_debug_enabled() {
        clog!("Configuring mono debug server");
        let size = argc + 1;
        let mut new_argv: Vec<*mut u8> = Vec::with_capacity(size.max(0) as usize);
        for i in 0..argc.max(0) as usize {
            // SAFETY: `argv` holds `argc` entries (caller contract).
            new_argv.push(unsafe { *argv.add(i) });
        }
        let options = match debug_options {
            Some(o) => o,
            None => {
                let config = state().map(|s| &s.config);
                let Some(address) = config.and_then(|c| c.mono_debug_address.as_deref()) else {
                    // C: strlen(config.mono_debug_address) with a NULL address.
                    win::read_null();
                };
                let mut o = format!("--debugger-agent=transport=dt_socket,server=y,address={address}");
                if !config.is_some_and(|c| c.mono_debug_suspend) {
                    o.push_str(if net35 { ",suspend=n,defer=y" } else { ",suspend=n" });
                }
                o
            }
        };
        clog!("Debug options: %s", Arg::W(&options));
        let mut options_n = narrow(&options);
        new_argv.push(options_n.as_mut_ptr());
        // SAFETY: `new_argv` holds `size` valid NUL-terminated strings that
        // outlive the call.
        unsafe { parse(size, new_argv.as_mut_ptr()) };
    } else {
        // SAFETY: arguments forwarded unchanged.
        unsafe { parse(argc, argv) };
    }
}

/// `hook_mono_image_open_from_data_with_name`.
///
/// # Safety
/// Called by the runtime with the arguments of
/// `mono_image_open_from_data_with_name`.
pub unsafe extern "C" fn hook_mono_image_open_from_data_with_name(
    data: *mut u8,
    data_len: u32,
    need_copy: i32,
    status: *mut i32,
    refonly: i32,
    name: *const u8,
) -> *mut c_void {
    // SAFETY: slot type from mono.h.
    let open: unsafe extern "C" fn(*mut u8, u32, i32, *mut i32, i32, *const u8) -> *mut c_void =
        unsafe { func(IMAGE_OPEN_FROM_DATA_WITH_NAME) };
    let mut result: *mut c_void = core::ptr::null_mut();
    if let Some(root) = state().and_then(|s| s.config.mono_dll_search_path_override.as_deref()) {
        let name_file = c_file_name(&widen(name), true);
        let new_full_path = format!("{root}/{name_file}");
        if win::file_exists(&new_full_path) {
            let mut buf = win::read_file_c(&new_full_path);
            let size = buf.len();
            // SAFETY: `buf` is readable for `size` bytes; other arguments are
            // forwarded unchanged.
            result = unsafe { open(buf.as_mut_ptr(), size as u32, need_copy, status, refonly, name) };
            if need_copy == 0 {
                // C frees the buffer only when Mono copied it.
                core::mem::forget(buf);
            }
        }
    }
    if result.is_null() {
        // SAFETY: arguments forwarded unchanged.
        result = unsafe { open(data, data_len, need_copy, status, refonly, name) };
    }
    result
}

/// `hook_mono_debug_init(format)`.
///
/// # Safety
/// Called by the runtime with the argument of `mono_debug_init`.
pub unsafe extern "C" fn hook_mono_debug_init(format: i32) {
    DEBUG_INIT_CALLED.store(true, Ordering::SeqCst);
    // SAFETY: slot type from mono.h; argument forwarded.
    unsafe {
        let f: unsafe extern "C" fn(i32) -> *mut c_void = func(DEBUG_INIT);
        f(format);
    }
}
