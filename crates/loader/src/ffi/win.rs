//! Raw `kernel32` and `user32` imports with small wrappers. Every `unsafe`
//! block states why the call is sound. Callers never see a raw Win32 buffer.

use core::ffi::c_void;
use core::ptr;

/// An `HMODULE`. Null means "no module" (or the executable when passed to
/// `GetModuleFileNameW`).
pub type Module = *mut c_void;

/// Upper bound for any path or environment value read through these helpers.
/// Matches the 32K limit of Win32 wide-path buffers.
const MAX_WIDE: usize = 32_768;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
/// `INVALID_HANDLE_VALUE`: the failure return of `CreateFile*`.
pub const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;
const MB_OK: u32 = 0x0;
const MB_ICONERROR: u32 = 0x10;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> Module;
    fn GetProcAddress(module: Module, name: *const u8) -> *mut c_void;
    fn GetModuleFileNameW(module: Module, buf: *mut u16, size: u32) -> u32;
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn GetCurrentDirectoryW(size: u32, buf: *mut u16) -> u32;
    fn SetCurrentDirectoryW(path: *const u16) -> i32;
    fn GetFileAttributesW(path: *const u16) -> u32;
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> i32;
    fn GetCommandLineW() -> *const u16;
    fn GetCommandLineA() -> *const u8;
    fn GetModuleHandleW(name: *const u16) -> Module;
    fn GetStdHandle(kind: u32) -> *mut c_void;
    fn ExitProcess(code: u32) -> !;
    fn GetTickCount() -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBoxW(hwnd: *mut c_void, text: *const u16, caption: *const u16, kind: u32) -> i32;
}

/// UTF-16 with a terminating NUL, for passing to `*W` functions.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// A buffer of `MAX_WIDE` units, for `*W` calls that write a string into it.
fn scratch() -> Vec<u16> {
    vec![0u16; MAX_WIDE]
}

/// Turns the length returned by a `*W` call into a string. Zero, or a length
/// that fills the whole buffer, means the call failed or truncated.
fn take(buf: &[u16], n: u32) -> Option<String> {
    let n = n as usize;
    if n == 0 || n >= buf.len() {
        None
    } else {
        Some(String::from_utf16_lossy(&buf[..n]))
    }
}

/// Full path of `module`, or of the executable when `module` is null.
pub fn module_file_name(module: Module) -> Option<String> {
    let mut buf = scratch();
    // SAFETY: `buf` is writable for `buf.len()` units, and the size passed
    // is exactly that length. `module` is either null or a handle the loader
    // gave us; an invalid handle makes the call fail, it does not crash.
    let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) };
    take(&buf, n)
}

/// The system directory (`C:\Windows\System32`).
pub fn system_dir() -> Option<String> {
    let mut buf = scratch();
    // SAFETY: `buf` is writable for `buf.len()` units and the size matches.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    take(&buf, n)
}

/// The current working directory.
pub fn current_dir() -> Option<String> {
    let mut buf = scratch();
    // SAFETY: `buf` is writable for `buf.len()` units and the size matches.
    let n = unsafe { GetCurrentDirectoryW(buf.len() as u32, buf.as_mut_ptr()) };
    take(&buf, n)
}

/// Sets the current working directory. Returns false if the call fails.
pub fn set_current_dir(path: &str) -> bool {
    let w = wide(path);
    // SAFETY: `w` is a NUL-terminated wide string that outlives the call.
    unsafe { SetCurrentDirectoryW(w.as_ptr()) != 0 }
}

/// True if `path` names an existing file (not a directory).
pub fn file_exists(path: &str) -> bool {
    let w = wide(path);
    // SAFETY: `w` is a NUL-terminated wide string that outlives the call.
    let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
    attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0
}

/// Loads a DLL by full path. Returns `None` if it cannot be loaded.
pub fn load_library(path: &str) -> Option<Module> {
    let w = wide(path);
    // SAFETY: `w` is a NUL-terminated wide string that outlives the call.
    let h = unsafe { LoadLibraryW(w.as_ptr()) };
    if h.is_null() { None } else { Some(h) }
}

/// Address of the export `name` in `module`, or `None` if the module does
/// not export it.
pub fn proc_address(module: Module, name: &str) -> Option<usize> {
    let mut c = Vec::with_capacity(name.len() + 1);
    c.extend_from_slice(name.as_bytes());
    c.push(0);
    // SAFETY: `c` is a NUL-terminated ASCII name that outlives the call. The
    // module handle comes from `load_library`, which returned it live.
    let p = unsafe { GetProcAddress(module, c.as_ptr()) };
    if p.is_null() { None } else { Some(p as usize) }
}

/// Value of an environment variable. An unset or empty variable is `None`.
pub fn env_get(name: &str) -> Option<String> {
    let w = wide(name);
    let mut buf = scratch();
    // SAFETY: `w` is NUL-terminated; `buf` is writable for `buf.len()` units.
    let n = unsafe { GetEnvironmentVariableW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    take(&buf, n)
}

/// Sets an environment variable, or removes it when `value` is `None`.
pub fn env_set(name: &str, value: Option<&str>) {
    let w = wide(name);
    let v = value.map(wide);
    let vp = v.as_ref().map_or(ptr::null(), |v| v.as_ptr());
    // SAFETY: `w` and, when present, `v` are NUL-terminated wide strings that
    // outlive the call. A null value deletes the variable, as documented.
    unsafe {
        SetEnvironmentVariableW(w.as_ptr(), vp);
    }
}

/// The process command line, as UTF-16 decoded lossily.
pub fn command_line() -> String {
    // SAFETY: `GetCommandLineW` returns a pointer to this process's own
    // NUL-terminated command line. It stays valid for the process lifetime,
    // and we read only up to the terminator.
    unsafe {
        let p = GetCommandLineW();
        if p.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(core::slice::from_raw_parts(p, len))
    }
}

/// The process's standard output handle (`GetStdHandle(STD_OUTPUT_HANDLE)`).
/// Null if there is none.
pub fn std_output_handle() -> *mut c_void {
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // (DWORD)-11
    // SAFETY: GetStdHandle has no pointer preconditions. It returns a handle
    // value or null.
    unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
}

/// Handle of the executable (`GetModuleHandle(NULL)`). `None` on failure.
pub fn module_handle_exe() -> Option<Module> {
    // SAFETY: a null name asks for the executable's own module. No
    // preconditions.
    let h = unsafe { GetModuleHandleW(ptr::null()) };
    if h.is_null() { None } else { Some(h) }
}

/// Handle of a module that is already loaded in this process. It does not
/// load the module. `None` when it is not loaded.
pub fn module_handle_loaded(name: &str) -> Option<Module> {
    let w = wide(name);
    // SAFETY: `w` is a NUL-terminated wide string that outlives the call. The
    // call only looks up loaded modules and does not load one.
    let h = unsafe { GetModuleHandleW(w.as_ptr()) };
    if h.is_null() { None } else { Some(h) }
}

/// True if `path` names an existing directory.
pub fn folder_exists(path: &str) -> bool {
    let w = wide(path);
    // SAFETY: `w` is a NUL-terminated wide string that outlives the call.
    let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
    attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0
}

/// Address of `dll!func` in a module the loader itself already has, looked up
/// with `GetModuleHandle` (never `LoadLibrary`). `None` if not found.
pub fn proc_address_in_loader(dll: &str, func: &str) -> Option<usize> {
    let module = module_handle_loaded(dll)?;
    proc_address(module, func)
}

/// The real command line as UTF-16, including the terminating NUL, for the
/// `GetCommandLineW` detour's fallback. Calls the import of this module,
/// which is not patched by the loader.
pub fn original_command_line_w() -> *const u16 {
    // SAFETY: GetCommandLineW has no preconditions. It returns this process's
    // own command line, which lives for the process lifetime.
    unsafe { GetCommandLineW() }
}

/// The real command line as ANSI, for the `GetCommandLineA` detour fallback.
pub fn original_command_line_a() -> *const u8 {
    // SAFETY: GetCommandLineA has no preconditions. The buffer lives for the
    // process lifetime.
    unsafe { GetCommandLineA() }
}

/// Shows an error box, as `ASSERT_F` does in the C loader.
pub fn message_box(text: &str, caption: &str) {
    let t = wide(text);
    let c = wide(caption);
    // SAFETY: `t` and `c` are NUL-terminated wide strings that outlive the
    // call. A null owner window is allowed.
    unsafe {
        MessageBoxW(ptr::null_mut(), t.as_ptr(), c.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

/// Milliseconds since boot (`GetTickCount`). Used only to name and stamp log
/// lines, as the C logger does.
pub fn tick_count() -> u32 {
    // SAFETY: GetTickCount has no preconditions and returns a plain value.
    unsafe { GetTickCount() }
}

/// Terminates the process with `code`. Does not return.
pub fn exit_process(code: u32) -> ! {
    // SAFETY: `ExitProcess` has no preconditions; it ends the process.
    unsafe { ExitProcess(code) }
}
