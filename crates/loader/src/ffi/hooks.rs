//! The IAT detours of `src/windows/entrypoint.c`: `get_proc_address_detour`,
//! `create_file_hook`/`create_file_hook_narrow`, `get_command_line_hook`/
//! `get_command_line_hook_narrow` and `close_handle_hook`, plus the strings
//! they read (`redirect_output_log`, `default_boot_config_path`).
//!
//! Each detour calls the real API through this DLL's own import, as the C
//! detours do; the hooked slots are in other modules' IATs.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::OnceLock;

use super::clog::{clog, Arg};
use super::{il2cpp, mono, win};

/// `default_boot_config_path`.
static DEFAULT_BOOT_CONFIG: OnceLock<String> = OnceLock::new();
/// `config.boot_config_override`.
static BOOT_CONFIG_OVERRIDE: OnceLock<String> = OnceLock::new();
/// `new_cmdline_args` (wide, NUL-terminated).
static NEW_CMDLINE_W: OnceLock<Vec<u16>> = OnceLock::new();
/// `new_cmdline_args_narrow` (`narrow()`: UTF-8, NUL-terminated).
static NEW_CMDLINE_A: OnceLock<Vec<u8>> = OnceLock::new();
/// `stdout_handle`.
static STDOUT_HANDLE: AtomicUsize = AtomicUsize::new(0);
/// `mono_initialized`.
static MONO_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// `redirect_output_log(paths)` after its `config.redirect_output_log`
/// check: `GetCommandLine() + " -logFile \"" + app_dir + "\\output_log.txt\""`.
pub fn redirect_output_log(app_dir: &str) {
    let cmd = win::command_line();
    let new_cmd = format!("{cmd} -logFile \"{app_dir}\\output_log.txt\"");
    let _ = NEW_CMDLINE_W.set(win::wide(&new_cmd));
    let mut narrow = new_cmd.clone().into_bytes();
    narrow.push(0);
    let _ = NEW_CMDLINE_A.set(narrow);
    clog!("Redirected output log");
    clog!("CMD line: %s", Arg::W(&new_cmd));
}

/// Sets `default_boot_config_path` and the override it maps to.
pub fn set_boot_config(default_path: String, override_path: String) {
    let _ = DEFAULT_BOOT_CONFIG.set(default_path);
    let _ = BOOT_CONFIG_OVERRIDE.set(override_path);
}

/// `stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE)`.
pub fn set_stdout_handle(handle: *mut c_void) {
    STDOUT_HANDLE.store(handle as usize, Ordering::SeqCst);
}

/// The `REDIRECT_INIT` table: Mono export name and the function returned
/// for it.
fn mono_redirects() -> [(&'static core::ffi::CStr, usize); 4] {
    [
        (c"mono_jit_init_version", mono::init_mono as *const () as usize),
        (c"mono_image_open_from_data_with_name", mono::hook_mono_image_open_from_data_with_name as *const () as usize),
        (c"mono_jit_parse_options", mono::hook_mono_jit_parse_options as *const () as usize),
        (c"mono_debug_init", mono::hook_mono_debug_init as *const () as usize),
    ]
}

/// `get_proc_address_detour`.
///
/// # Safety
/// Called by the game through its IAT with the arguments of `GetProcAddress`.
pub unsafe extern "system" fn get_proc_address_detour(module: *mut c_void, name: *const u8) -> *mut c_void {
    let named = !name.is_null() && !il2cpp::is_intresource(name);
    if named {
        il2cpp::prepare_api_map(module);
    }
    // SAFETY: `named` means `name` is a NUL-terminated string.
    if named && unsafe { il2cpp::is_init_request(module, name) } {
        // SAFETY: as above.
        return unsafe { il2cpp::bind_init(module, name) };
    }
    if named {
        for (init_name, target) in mono_redirects() {
            // SAFETY: both strings are NUL-terminated.
            if !unsafe { win::lstrcmp_a_eq(name, init_name.as_ptr().cast()) } {
                continue;
            }
            if !il2cpp::begin_runtime_binding() {
                // SAFETY: GetProcAddress arguments, forwarded.
                return unsafe { win::get_proc_address_raw(module, name) };
            }
            if !MONO_INITIALIZED.load(Ordering::SeqCst) {
                clog!("Got %S at %p", Arg::N(init_name.to_bytes()), Arg::U(module as usize));
                mono::capture_mono_path(module);
                mono::load_mono_funcs(module);
                MONO_INITIALIZED.store(true, Ordering::SeqCst);
                clog!("Loaded all runtime functions\n");
            }
            il2cpp::end_runtime_binding();
            return target as *mut c_void;
        }
    }
    // SAFETY: GetProcAddress arguments, forwarded.
    unsafe { win::get_proc_address_raw(module, name) }
}

/// `strcmpi(normalised_path, default_boot_config_path) == 0`, where
/// `normalised_path` is the request with every `/` turned into `\`.
fn is_default_boot_config(requested: &str) -> bool {
    let Some(default) = DEFAULT_BOOT_CONFIG.get() else { return false };
    win::strcmpi_eq(&requested.replace('/', "\\"), default)
}

/// `create_file_hook`.
///
/// # Safety
/// Called by the game with the arguments of `CreateFileW`.
pub unsafe extern "system" fn create_file_w_detour(
    name: *const u16,
    access: u32,
    share: u32,
    security: *mut c_void,
    disposition: u32,
    flags: u32,
    template: *mut c_void,
) -> *mut c_void {
    let mut target = name;
    let mut over_w: Vec<u16> = Vec::new();
    if !name.is_null() {
        // SAFETY: `name` is a NUL-terminated wide path from the caller.
        let requested = unsafe { win::wide_ptr_to_string(name) };
        if is_default_boot_config(&requested) {
            let over = BOOT_CONFIG_OVERRIDE.get().map_or("", String::as_str);
            over_w = win::wide(over);
            target = over_w.as_ptr();
            clog!("Overriding boot.config to %s", Arg::W(over));
        }
    }
    // SAFETY: `target` is the caller's string or `over_w`, alive until the
    // call returns; the other arguments are forwarded.
    let h = unsafe { win::create_file_w(target, access, share, security, disposition, flags, template) };
    drop(over_w);
    h
}

/// `create_file_hook_narrow`. The name is widened as UTF-8 (`widen`) for the
/// comparison; the override is narrowed to UTF-8 (`narrow`) for `CreateFileA`.
///
/// # Safety
/// Called by the game with the arguments of `CreateFileA`.
pub unsafe extern "system" fn create_file_a_detour(
    name: *const u8,
    access: u32,
    share: u32,
    security: *mut c_void,
    disposition: u32,
    flags: u32,
    template: *mut c_void,
) -> *mut c_void {
    let mut target = name;
    let mut over_a: Vec<u8> = Vec::new();
    if !name.is_null() {
        // SAFETY: `name` is a NUL-terminated ANSI path from the caller.
        let requested = String::from_utf8_lossy(&unsafe { win::narrow_ptr_bytes(name) }).into_owned();
        if is_default_boot_config(&requested) {
            over_a = BOOT_CONFIG_OVERRIDE.get().map_or("", String::as_str).as_bytes().to_vec();
            // C logs the narrow buffer with a wide `%s`.
            clog!("Overriding boot.config to %s", Arg::N(&over_a));
            over_a.push(0);
            target = over_a.as_ptr();
        }
    }
    // SAFETY: `target` is the caller's string or `over_a`, alive until the
    // call returns; the other arguments are forwarded.
    let h = unsafe { win::create_file_a(target, access, share, security, disposition, flags, template) };
    drop(over_a);
    h
}

/// `get_command_line_hook`.
pub extern "system" fn get_command_line_w_detour() -> *const u16 {
    match NEW_CMDLINE_W.get() {
        Some(v) => v.as_ptr(),
        None => win::original_command_line_w(),
    }
}

/// `get_command_line_hook_narrow`.
pub extern "system" fn get_command_line_a_detour() -> *const u8 {
    match NEW_CMDLINE_A.get() {
        Some(v) => v.as_ptr(),
        None => win::original_command_line_a(),
    }
}

/// `close_handle_hook`: the saved stdout handle is never closed.
///
/// # Safety
/// Called by the game with the argument of `CloseHandle`.
pub unsafe extern "system" fn close_handle_detour(handle: *mut c_void) -> i32 {
    let stdout = STDOUT_HANDLE.load(Ordering::SeqCst);
    if stdout != 0 && handle as usize == stdout {
        return 1;
    }
    // SAFETY: the handle is forwarded unchanged.
    unsafe { win::close_handle(handle) }
}
