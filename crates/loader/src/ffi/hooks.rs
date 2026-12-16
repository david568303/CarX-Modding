//! The IAT detours: `GetProcAddress`, `CreateFileW`/`CreateFileA`, the
//! `GetCommandLineW`/`GetCommandLineA` pair, and `CloseHandle`. Port of the
//! detour functions in `src/windows/entrypoint.c`.
//!
//! `iat::hook_import` writes each detour into the import table of the target
//! module. Each detour then does the boot_config or command-line rewrite, or
//! the IL2CPP redirect, and otherwise forwards to the real API.
//!
//! The detours are called from the game's threads. They read only the
//! published `il2cpp` state and the rewrite strings, which are built once in
//! `install` and never changed afterwards.

use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use super::{iat, il2cpp, win};
use crate::boot_config;
use crate::cmdline;
use crate::config::Config;

/// The boot.config path Unity opens by default (`default_boot_config_path`).
static DEFAULT_BOOT_CONFIG: OnceLock<String> = OnceLock::new();
/// The override that replaces it (`config.boot_config_override`).
static BOOT_CONFIG_OVERRIDE: OnceLock<String> = OnceLock::new();
/// The rewritten command line, wide. `None` means no `-logFile` rewrite
/// (`new_cmdline_args` in C).
static NEW_CMDLINE_W: OnceLock<Vec<u16>> = OnceLock::new();
/// The rewritten command line, narrow (ANSI), for `GetCommandLineA`.
static NEW_CMDLINE_A: OnceLock<Vec<u8>> = OnceLock::new();
/// The process's standard output handle, which `CloseHandle` must not close
/// (`stdout_handle` in C). Zero means unset.
static STDOUT_HANDLE: AtomicUsize = AtomicUsize::new(0);
/// The original `CreateFileW`, when its detour is in place. Zero otherwise.
static ORIG_CREATE_FILE_W: AtomicUsize = AtomicUsize::new(0);
/// The original `CreateFileA`, when its detour is in place. Zero otherwise.
static ORIG_CREATE_FILE_A: AtomicUsize = AtomicUsize::new(0);
/// The original `CloseHandle`. Zero until `install`.
static ORIG_CLOSE_HANDLE: AtomicUsize = AtomicUsize::new(0);
/// The original `GetProcAddress`. Used by the detour for names it does not
/// redirect. Zero until `install`.
static ORIG_GET_PROC_ADDRESS: AtomicUsize = AtomicUsize::new(0);
/// Thin wrappers that call the originals. Each is `unsafe` only at the
/// transmute, where the address came from `GetProcAddress` for that exact API.
type CreateFileWFn = unsafe extern "system" fn(*const u16, u32, u32, *mut c_void, u32, u32, *mut c_void) -> *mut c_void;
type CreateFileAFn = unsafe extern "system" fn(*const u8, u32, u32, *mut c_void, u32, u32, *mut c_void) -> *mut c_void;
type GetProcAddressFn = unsafe extern "system" fn(*mut c_void, *const u8) -> *mut c_void;
type CloseHandleFn = unsafe extern "system" fn(*mut c_void) -> i32;

/// Configuration decided before the hooks are installed. `install` reads it;
/// the detours only read the derived strings.
pub struct Plan<'a> {
    pub config: &'a Config,
    /// Working directory after `fix_cwd` (the game folder).
    pub working_dir: &'a str,
    /// Executable stem (`get_file_name(program_path(), FALSE)`).
    pub exe_stem: &'a str,
    /// Executable directory (`app_dir`).
    pub app_dir: &'a str,
}

/// Prepares the rewrite strings. Mirrors the setup at the top of `inject()`
/// and `redirect_output_log()`. Returns the flags that decide which IAT hooks
/// to install.
pub fn prepare(plan: &Plan<'_>) -> Prepared {
    let mut out = Prepared::default();

    // C: `if (config.boot_config_override)` and `file_exists(...)` gate the
    // boot.config redirect. The default path is working dir + exe stem +
    // `_Data\boot.config`.
    if let Some(over) = plan.config.boot_config_override.as_deref() {
        if win::file_exists(over) {
            let default = boot_config::default_path(plan.working_dir, plan.exe_stem);
            let _ = DEFAULT_BOOT_CONFIG.set(default);
            let _ = BOOT_CONFIG_OVERRIDE.set(over.to_string());
            out.boot_config = true;
        }
    }

    // C: redirect_output_log() appends `-logFile "<app_dir>\output_log.txt"`.
    if plan.config.redirect_output_log {
        let cmd = win::command_line();
        let new_cmd = cmdline::redirect_output_log(&cmd, plan.app_dir);
        let wide: Vec<u16> = new_cmd.encode_utf16().chain(core::iter::once(0)).collect();
        let narrow: Vec<u8> = new_cmd.bytes().chain(core::iter::once(0)).collect();
        let _ = NEW_CMDLINE_W.set(wide);
        let _ = NEW_CMDLINE_A.set(narrow);
        out.command_line = true;
    }

    out
}

/// Which detours `prepare` asked for.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Prepared {
    pub boot_config: bool,
    pub command_line: bool,
}

/// Replacement for `GetProcAddress`. Returns the IL2CPP redirect for
/// `il2cpp_init` once the runtime exports are bound, and the real export for
/// anything else. Mirrors the `il2cpp_init` branch of
/// `get_proc_address_detour`.
///
/// # Safety
/// Called by the game through its IAT, with the arguments of `GetProcAddress`.
pub unsafe extern "system" fn get_proc_address_detour(module: *mut c_void, name: *const u8) -> *mut c_void {
    // SAFETY: `name` is an ANSI name or an ordinal (IS_INTRESOURCE). Only a
    // real string pointer is read. Ordinals have the high 48 bits zero.
    let is_named = !name.is_null() && (name as usize) > 0xFFFF;
    // SAFETY: `is_named` is true only for a real string pointer, and the
    // caller's `GetProcAddress` contract makes it NUL-terminated.
    if is_named && unsafe { name_eq(name, "il2cpp_init") } {
        if let Some(detour) = il2cpp::bind(module) {
            return detour as *mut c_void;
        }
    }
    forward_get_proc_address(module, name)
}

/// Compares the NUL-terminated ANSI string at `p` with `want`.
///
/// # Safety
/// `p` points to a NUL-terminated string.
unsafe fn name_eq(p: *const u8, want: &str) -> bool {
    let mut i = 0;
    loop {
        // SAFETY: the caller guarantees a NUL terminator. The loop stops at it.
        let c = unsafe { *p.add(i) };
        let w = want.as_bytes().get(i).copied().unwrap_or(0);
        if c != w {
            return false;
        }
        if c == 0 {
            return true;
        }
        i += 1;
    }
}

fn forward_get_proc_address(module: *mut c_void, name: *const u8) -> *mut c_void {
    let orig = ORIG_GET_PROC_ADDRESS.load(Ordering::Acquire);
    if orig == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `orig` is the GetProcAddress address resolved in `install`, with
    // this exact signature. The transmute is between a fn pointer and usize of
    // the same size.
    let f: GetProcAddressFn = unsafe { core::mem::transmute::<usize, GetProcAddressFn>(orig) };
    // SAFETY: arguments are forwarded unchanged from the caller.
    unsafe { f(module, name) }
}

/// Replacement for `CreateFileW`. If the file is the default boot.config, the
/// override is opened instead. Mirrors `create_file_hook`.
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
    let mut target: *const u16 = name;
    // The override buffer is declared here, so it lives until the call returns.
    let override_w: Option<Vec<u16>> = (!name.is_null())
        .then(|| {
            // SAFETY: `name` is a NUL-terminated wide path from the caller.
            let requested = unsafe { wide_to_string(name) };
            redirected_boot_config(&requested)
        })
        .flatten()
        .map(|over| over.encode_utf16().chain(core::iter::once(0)).collect());
    if let Some(buf) = &override_w {
        target = buf.as_ptr();
    }
    let orig = ORIG_CREATE_FILE_W.load(Ordering::Acquire);
    if orig == 0 {
        return win::INVALID_HANDLE_VALUE;
    }
    // SAFETY: `orig` is the CreateFileW address resolved in `install`. The
    // transmute is between a fn pointer and usize of the same size.
    let f: CreateFileWFn = unsafe { core::mem::transmute::<usize, CreateFileWFn>(orig) };
    // SAFETY: `target` is either the caller's string or `override_w`, which
    // lives until after the call.
    unsafe { f(target, access, share, security, disposition, flags, template) }
}

/// Replacement for `CreateFileA`. Same rewrite as the wide form. The narrow
/// name is compared as text. The override is a scoped ANSI buffer, alive for
/// the call only, as the C `narrow()` result is freed after the call.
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
    let override_a: Option<Vec<u8>> = (!name.is_null())
        .then(|| {
            // SAFETY: `name` is a NUL-terminated ANSI path from the caller.
            let requested = unsafe { ansi_to_string(name) };
            redirected_boot_config(&requested)
        })
        .flatten()
        .map(|over| over.bytes().chain(core::iter::once(0)).collect());
    let target: *const u8 = match &override_a {
        Some(buf) => buf.as_ptr(),
        None => name,
    };
    let orig = ORIG_CREATE_FILE_A.load(Ordering::Acquire);
    if orig == 0 {
        return win::INVALID_HANDLE_VALUE;
    }
    // SAFETY: `orig` is the CreateFileA address resolved in `install`. The
    // transmute is between a fn pointer and usize of the same size.
    let f: CreateFileAFn = unsafe { core::mem::transmute::<usize, CreateFileAFn>(orig) };
    // SAFETY: `target` is the caller's string or `override_a`, which lives
    // until after the call returns.
    unsafe { f(target, access, share, security, disposition, flags, template) }
}

/// The override path if `requested` is the default boot.config, else `None`.
/// Uses `boot_config::redirect`, which normalises `/` and compares ASCII
/// case-insensitively, as `create_file_hook` does.
fn redirected_boot_config(requested: &str) -> Option<String> {
    let default = DEFAULT_BOOT_CONFIG.get()?;
    let over = BOOT_CONFIG_OVERRIDE.get()?;
    boot_config::redirect(requested, default, over)
}

/// Replacement for `GetCommandLineW`. Returns the `-logFile` form when one
/// was prepared, else the real command line. Mirrors `get_command_line_hook`.
pub extern "system" fn get_command_line_w_detour() -> *const u16 {
    match NEW_CMDLINE_W.get() {
        Some(v) => v.as_ptr(),
        None => win::original_command_line_w(),
    }
}

/// Replacement for `GetCommandLineA`. Mirrors `get_command_line_hook_narrow`.
pub extern "system" fn get_command_line_a_detour() -> *const u8 {
    match NEW_CMDLINE_A.get() {
        Some(v) => v.as_ptr(),
        None => win::original_command_line_a(),
    }
}

/// Replacement for `CloseHandle`. Refuses to close the saved stdout handle,
/// as `close_handle_hook` does. Forwards everything else.
///
/// # Safety
/// Called by the game with the arguments of `CloseHandle`.
pub unsafe extern "system" fn close_handle_detour(handle: *mut c_void) -> i32 {
    let stdout = STDOUT_HANDLE.load(Ordering::Acquire);
    if stdout != 0 && handle as usize == stdout {
        return 1;
    }
    let orig = ORIG_CLOSE_HANDLE.load(Ordering::Acquire);
    if orig == 0 {
        return 0;
    }
    // SAFETY: `orig` is the CloseHandle address resolved in `install`. The
    // transmute is between a fn pointer and usize of the same size.
    let f: CloseHandleFn = unsafe { core::mem::transmute::<usize, CloseHandleFn>(orig) };
    // SAFETY: the handle is forwarded unchanged.
    unsafe { f(handle) }
}

/// Saves the stdout handle that `close_handle_detour` must keep. Called once
/// from `attach`, as `stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE)`.
pub fn set_stdout_handle(handle: *mut c_void) {
    STDOUT_HANDLE.store(handle as usize, Ordering::Release);
}

/// Records the real `GetProcAddress` address so the detour can forward.
pub fn set_original_get_proc_address(addr: usize) {
    ORIG_GET_PROC_ADDRESS.store(addr, Ordering::Release);
}

/// Stores the real address of `kernel32` API `func`. `prev` is the value the
/// IAT slot held before the write.
///
/// Called from `iat::hook_import` (through `inject::hook_kernel32`) after the
/// slot is verified and before the detour is written. The original is therefore
/// in place before any caller can reach the detour.
///
/// Rejects `prev == detour`: a second install, or a chained hook, would make
/// the detour call itself. The caller then skips the hook and reports failure.
pub fn record_original(func: &str, prev: usize, detour: usize) -> Result<(), iat::IatError> {
    if iat::is_self_hook(prev, detour) {
        return Err(iat::IatError::AlreadyHooked);
    }
    match func {
        "GetProcAddress" => set_original_get_proc_address(prev),
        "CloseHandle" => set_original_close_handle(prev),
        "CreateFileW" => ORIG_CREATE_FILE_W.store(prev, Ordering::Release),
        "CreateFileA" => ORIG_CREATE_FILE_A.store(prev, Ordering::Release),
        // The command-line detours need no original: they never forward.
        _ => {}
    }
    Ok(())
}

/// Records the real `CloseHandle` address.
pub fn set_original_close_handle(addr: usize) {
    ORIG_CLOSE_HANDLE.store(addr, Ordering::Release);
}

/// Reads a NUL-terminated wide string.
///
/// # Safety
/// `p` points to a NUL-terminated UTF-16 string.
unsafe fn wide_to_string(p: *const u16) -> String {
    let mut len = 0usize;
    // SAFETY: the caller guarantees a NUL terminator, so the loop stops.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` units from `p` were just read and are inside the string.
    String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(p, len) })
}

/// Reads a NUL-terminated ANSI string.
///
/// # Safety
/// `p` points to a NUL-terminated byte string.
unsafe fn ansi_to_string(p: *const u8) -> String {
    let mut len = 0usize;
    // SAFETY: the caller guarantees a NUL terminator.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` bytes from `p` were just read.
    String::from_utf8_lossy(unsafe { core::slice::from_raw_parts(p, len) }).into_owned()
}
