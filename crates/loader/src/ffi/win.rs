//! Raw `kernel32`, `user32` and `shell32` imports with small wrappers. Every
//! `unsafe` block states why the call is sound.
//!
//! The wrappers follow the C loader's helpers (`src/windows/util.c`,
//! `src/windows/wincrt.c`) where one exists: `env_get` is `getenv_wide`,
//! `full_path_name` is `get_full_path`, `strcmpi` is `lstrcmpiW`.
//!
//! This file is self-contained (no `crate::` paths), because
//! `tests/coreclr_iat.rs` compiles it on its own.

use core::ffi::c_void;
use core::ptr;

/// An `HMODULE`. Null means "no module" (or the executable when passed to
/// `GetModuleFileNameW`).
pub type Module = *mut c_void;

/// Upper bound for any path read through these helpers. Matches the 32K
/// limit of Win32 wide-path buffers.
const MAX_WIDE: usize = 32_768;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const MB_OK: u32 = 0x0;
const MB_ICONERROR: u32 = 0x10;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 0x1;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x4;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> Module;
    fn GetProcAddress(module: Module, name: *const u8) -> *mut c_void;
    fn GetModuleFileNameW(module: Module, buf: *mut u16, size: u32) -> u32;
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
    fn GetCurrentDirectoryW(size: u32, buf: *mut u16) -> u32;
    fn SetCurrentDirectoryW(path: *const u16) -> i32;
    fn GetFileAttributesW(path: *const u16) -> u32;
    fn GetFullPathNameW(path: *const u16, size: u32, buf: *mut u16, file_part: *mut *mut u16) -> u32;
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> i32;
    fn GetCommandLineW() -> *const u16;
    fn GetCommandLineA() -> *const u8;
    fn GetModuleHandleW(name: *const u16) -> Module;
    fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut Module) -> i32;
    fn GetStdHandle(kind: u32) -> *mut c_void;
    fn ExitProcess(code: u32) -> !;
    fn GetTickCount() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn lstrcmpiW(a: *const u16, b: *const u16) -> i32;
    fn lstrcmpA(a: *const u8, b: *const u8) -> i32;
    fn CreateFileW(name: *const u16, access: u32, share: u32, sa: *mut c_void, disp: u32, flags: u32, tmpl: *mut c_void) -> *mut c_void;
    fn CreateFileA(name: *const u8, access: u32, share: u32, sa: *mut c_void, disp: u32, flags: u32, tmpl: *mut c_void) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetFileSize(handle: *mut c_void, high: *mut u32) -> u32;
    fn ReadFile(handle: *mut c_void, buf: *mut c_void, len: u32, read: *mut u32, overlapped: *mut c_void) -> i32;
    fn WriteFile(handle: *mut c_void, buf: *const c_void, len: u32, written: *mut u32, overlapped: *mut c_void) -> i32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
    fn GetFinalPathNameByHandleW(handle: *mut c_void, buf: *mut u16, size: u32, flags: u32) -> u32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBoxW(hwnd: *mut c_void, text: *const u16, caption: *const u16, kind: u32) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn CommandLineToArgvW(cmd: *const u16, argc: *mut i32) -> *mut *mut u16;
}

/// UTF-16 with a terminating NUL, for passing to `*W` functions.
pub fn wide(s: &str) -> Vec<u16> {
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

/// Length of the NUL-terminated wide string at `p`.
///
/// # Safety
/// `p` points to a NUL-terminated UTF-16 string.
pub unsafe fn wide_len(p: *const u16) -> usize {
    let mut len = 0usize;
    // SAFETY: the caller guarantees a terminator, so the walk stops at it.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    len
}

/// Copies the NUL-terminated wide string at `p` into a `String` (lossy).
///
/// # Safety
/// `p` points to a NUL-terminated UTF-16 string.
pub unsafe fn wide_ptr_to_string(p: *const u16) -> String {
    // SAFETY: caller contract, forwarded.
    let len = unsafe { wide_len(p) };
    // SAFETY: `len` units from `p` were just read and are inside the string.
    String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(p, len) })
}

/// Copies the NUL-terminated byte string at `p`.
///
/// # Safety
/// `p` points to a NUL-terminated byte string.
pub unsafe fn narrow_ptr_bytes(p: *const u8) -> Vec<u8> {
    let mut len = 0usize;
    // SAFETY: the caller guarantees a terminator, so the walk stops at it.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` bytes from `p` were just read.
    unsafe { core::slice::from_raw_parts(p, len) }.to_vec()
}

/// Full path of `module`, or of the executable when `module` is null
/// (`get_module_path` / `program_path` in C).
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

/// The current working directory (`get_working_dir`).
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

/// `get_full_path`: `GetFullPathNameW` against the current directory. A
/// failing call (for example an empty path) gives the empty string.
pub fn full_path_name(path: &str) -> String {
    let w = wide(path);
    let mut buf = scratch();
    // SAFETY: `w` is NUL-terminated; `buf` is writable for `buf.len()` units
    // and the size matches. The file-part out-pointer may be null.
    let n = unsafe { GetFullPathNameW(w.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), ptr::null_mut()) };
    take(&buf, n).unwrap_or_default()
}

/// `lstrcmpiW(a, b) == 0`: the linguistic case-insensitive comparison the C
/// loader's `strcmpi` is.
pub fn strcmpi_eq(a: &str, b: &str) -> bool {
    let wa = wide(a);
    let wb = wide(b);
    // SAFETY: both are NUL-terminated wide strings that outlive the call.
    unsafe { lstrcmpiW(wa.as_ptr(), wb.as_ptr()) == 0 }
}

/// `lstrcmpA(a, b) == 0` on two NUL-terminated byte strings.
///
/// # Safety
/// Both pointers point to NUL-terminated strings.
pub unsafe fn lstrcmp_a_eq(a: *const u8, b: *const u8) -> bool {
    // SAFETY: caller contract.
    unsafe { lstrcmpA(a, b) == 0 }
}

/// True if `path` names an existing file (not a directory).
pub fn file_exists(path: &str) -> bool {
    let w = wide(path);
    // SAFETY: `w` is a NUL-terminated wide string that outlives the call.
    let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
    attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0
}

/// True if `path` names an existing directory.
pub fn folder_exists(path: &str) -> bool {
    let w = wide(path);
    // SAFETY: `w` is a NUL-terminated wide string that outlives the call.
    let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
    attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0
}

/// Loads a DLL by path (`dlopen`). `None` if it cannot be loaded.
pub fn load_library(path: &str) -> Option<Module> {
    let w = wide(path);
    // SAFETY: `w` is a NUL-terminated wide string that outlives the call.
    let h = unsafe { LoadLibraryW(w.as_ptr()) };
    if h.is_null() { None } else { Some(h) }
}

/// Address of the export `name` in `module`, or `None` if the module does
/// not export it. A null `module` is passed through as it is.
pub fn proc_address(module: Module, name: &str) -> Option<usize> {
    let mut c = Vec::with_capacity(name.len() + 1);
    c.extend_from_slice(name.as_bytes());
    c.push(0);
    // SAFETY: `c` is a NUL-terminated name that outlives the call. An invalid
    // module makes the call fail; it does not crash.
    let p = unsafe { GetProcAddress(module, c.as_ptr()) };
    if p.is_null() { None } else { Some(p as usize) }
}

/// The loader's own `GetProcAddress` import, called with the arguments as
/// they are (a name pointer or an ordinal).
///
/// # Safety
/// `name` is null, an ordinal (`IS_INTRESOURCE`), or a NUL-terminated string.
pub unsafe fn get_proc_address_raw(module: Module, name: *const u8) -> *mut c_void {
    // SAFETY: caller contract; this is the real kernel32 export.
    unsafe { GetProcAddress(module, name) }
}

/// `getenv_wide`: `GetEnvironmentVariable(name, NULL, 0)`; zero means unset.
/// An empty-valued variable is `Some("")`, as in C (the size query returns 1).
pub fn env_get(name: &str) -> Option<String> {
    let w = wide(name);
    // SAFETY: `w` is NUL-terminated; a null buffer with size 0 only queries
    // the required size.
    let size = unsafe { GetEnvironmentVariableW(w.as_ptr(), ptr::null_mut(), 0) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u16; size as usize + 1];
    // SAFETY: `buf` is writable for `size + 1` units and the size matches.
    unsafe { GetEnvironmentVariableW(w.as_ptr(), buf.as_mut_ptr(), size + 1) };
    let len = buf.iter().position(|&u| u == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Sets an environment variable, or removes it when `value` is `None`
/// (`setenv` / `SetEnvironmentVariableW`).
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

/// The process command line (`GetCommandLineW`), decoded lossily.
pub fn command_line() -> String {
    // SAFETY: `GetCommandLineW` returns this process's own NUL-terminated
    // command line, valid for the process lifetime.
    unsafe { wide_ptr_to_string(GetCommandLineW()) }
}

/// `CommandLineToArgvW(cmd)`. An empty list when the call fails.
pub fn command_line_to_argv(cmd: &str) -> Vec<String> {
    let w = wide(cmd);
    let mut argc = 0i32;
    // SAFETY: `w` is NUL-terminated and outlives the call; `argc` is a valid
    // out-pointer.
    let argv = unsafe { CommandLineToArgvW(w.as_ptr(), &mut argc) };
    if argv.is_null() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(argc.max(0) as usize);
    for i in 0..argc.max(0) as usize {
        // SAFETY: `argv` holds `argc` NUL-terminated strings, allocated by
        // the call above and freed only below.
        out.push(unsafe { wide_ptr_to_string(*argv.add(i)) });
    }
    // SAFETY: `argv` was allocated by CommandLineToArgvW with LocalAlloc.
    unsafe { LocalFree(argv.cast()) };
    out
}

/// The process's standard output handle (`GetStdHandle(STD_OUTPUT_HANDLE)`).
pub fn std_output_handle() -> *mut c_void {
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // (DWORD)-11
    // SAFETY: GetStdHandle has no pointer preconditions.
    unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }
}

/// The process's standard error handle (`GetStdHandle(STD_ERROR_HANDLE)`).
pub fn std_error_handle() -> *mut c_void {
    const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4; // (DWORD)-12
    // SAFETY: GetStdHandle has no pointer preconditions.
    unsafe { GetStdHandle(STD_ERROR_HANDLE) }
}

/// Writes `bytes` to `handle` with `WriteFile`. Failures (including a null or
/// invalid handle) are ignored.
pub fn write_handle(handle: *mut c_void, bytes: &[u8]) {
    let mut written = 0u32;
    // SAFETY: `bytes` is readable for its length; `written` is a valid
    // out-pointer. An invalid handle makes the call fail; it does not crash.
    unsafe { WriteFile(handle, bytes.as_ptr().cast(), bytes.len() as u32, &mut written, ptr::null_mut()) };
}

/// `GetFinalPathNameByHandleW(handle, buf, MAX_PATH, 0)` with the C loader's
/// 1024-unit buffer. Empty when the call fails.
pub fn final_path_name(handle: *mut c_void) -> String {
    let mut buf = vec![0u16; 1024];
    // SAFETY: `buf` is writable for 1024 units and the size matches.
    let n = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, 0) };
    take(&buf, n).unwrap_or_default()
}

/// Handle of the executable (`GetModuleHandle(NULL)`). `None` on failure.
pub fn module_handle_exe() -> Option<Module> {
    // SAFETY: a null name asks for the executable's own module.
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

/// Takes one more reference on the module that contains `address`
/// (`GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, ...)`).
pub fn pin_module_from_address(address: *const c_void) -> bool {
    let mut module: Module = ptr::null_mut();
    // SAFETY: with FROM_ADDRESS the name parameter is an address, which is
    // only compared against module ranges. `module` is a valid out-pointer.
    unsafe { GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, address.cast(), &mut module) != 0 }
}

/// Address of `dll!func` in a module the loader itself already has, looked up
/// with `GetModuleHandle` (never `LoadLibrary`). This is the value the C
/// `&GetProcAddress` etc. refers to. `None` if not found.
pub fn proc_address_in_loader(dll: &str, func: &str) -> Option<usize> {
    let module = module_handle_loaded(dll)?;
    proc_address(module, func)
}

/// The real command line as UTF-16 (`GetCommandLineW`), for the detour's
/// fallback. Calls this module's own import, which the loader never patches.
pub fn original_command_line_w() -> *const u16 {
    // SAFETY: GetCommandLineW has no preconditions.
    unsafe { GetCommandLineW() }
}

/// The real command line as ANSI (`GetCommandLineA`).
pub fn original_command_line_a() -> *const u8 {
    // SAFETY: GetCommandLineA has no preconditions.
    unsafe { GetCommandLineA() }
}

/// `CreateFileW` through the loader's own import.
///
/// # Safety
/// The arguments are those of `CreateFileW`.
pub unsafe fn create_file_w(
    name: *const u16,
    access: u32,
    share: u32,
    sa: *mut c_void,
    disp: u32,
    flags: u32,
    tmpl: *mut c_void,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { CreateFileW(name, access, share, sa, disp, flags, tmpl) }
}

/// `CreateFileA` through the loader's own import.
///
/// # Safety
/// The arguments are those of `CreateFileA`.
pub unsafe fn create_file_a(
    name: *const u8,
    access: u32,
    share: u32,
    sa: *mut c_void,
    disp: u32,
    flags: u32,
    tmpl: *mut c_void,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { CreateFileA(name, access, share, sa, disp, flags, tmpl) }
}

/// `CloseHandle` through the loader's own import.
///
/// # Safety
/// `handle` is passed to `CloseHandle` as it is.
pub unsafe fn close_handle(handle: *mut c_void) -> i32 {
    // SAFETY: caller contract. An invalid handle makes the call fail.
    unsafe { CloseHandle(handle) }
}

/// `fopen` + `get_file_size` + `fread` + `fclose` of `src/windows/wincrt.c`:
/// `CreateFileW(GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING)`, then
/// `GetFileSize`, then one `ReadFile`. A failed open is not checked (the C
/// `!file` test never sees `INVALID_HANDLE_VALUE`), so the size is
/// `INVALID_FILE_SIZE` and nothing is read, as in C. The buffer has `size`
/// bytes; unread bytes are zero.
pub fn read_file_c(path: &str) -> Vec<u8> {
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated; the other arguments are plain values.
    let h = unsafe {
        CreateFileW(w.as_ptr(), GENERIC_READ, FILE_SHARE_READ, ptr::null_mut(), OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, ptr::null_mut())
    };
    // SAFETY: GetFileSize accepts any handle value; a null high-part
    // pointer is allowed.
    let size = unsafe { GetFileSize(h, ptr::null_mut()) } as usize;
    let mut data = vec![0u8; size];
    let mut read = 0u32;
    // SAFETY: `data` is writable for `size` bytes and the length matches.
    unsafe { ReadFile(h, data.as_mut_ptr().cast(), size as u32, &mut read, ptr::null_mut()) };
    // SAFETY: closes the handle opened above (a failed open fails here too).
    unsafe { CloseHandle(h) };
    data
}

/// Shows an error box, as `ASSERT_F` does in a `VERBOSE` C build.
pub fn message_box(text: &str, caption: &str) {
    let t = wide(text);
    let c = wide(caption);
    // SAFETY: `t` and `c` are NUL-terminated wide strings that outlive the
    // call. A null owner window is allowed.
    unsafe {
        MessageBoxW(ptr::null_mut(), t.as_ptr(), c.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

/// Milliseconds since boot (`GetTickCount`).
pub fn tick_count() -> u32 {
    // SAFETY: GetTickCount has no preconditions.
    unsafe { GetTickCount() }
}

/// `GetCurrentThreadId`.
pub fn current_thread_id() -> u32 {
    // SAFETY: GetCurrentThreadId has no preconditions.
    unsafe { GetCurrentThreadId() }
}

/// Terminates the process with `code`. Does not return.
pub fn exit_process(code: u32) -> ! {
    // SAFETY: `ExitProcess` has no preconditions; it ends the process.
    unsafe { ExitProcess(code) }
}

/// Calls address 0, as the C loader does when it calls a runtime function
/// pointer that `dlsym` left NULL. The process faults at RIP 0 exactly as the
/// C build would; this never returns.
pub fn call_null() -> ! {
    // SAFETY: deliberately transfers control to address 0, reproducing the C
    // call through a NULL function pointer. The resulting access violation
    // is the intended outcome; no Rust state is observed afterwards.
    unsafe {
        core::arch::asm!("call {0}", in(reg) 0usize, options(noreturn));
    }
}

/// Reads address 0, as the C loader does in `strlen(NULL)`. Never returns.
pub fn read_null() -> ! {
    // SAFETY: deliberately faults like the C `strlen(NULL)`; the volatile
    // read cannot be removed by the compiler.
    unsafe {
        core::arch::asm!("mov {0}, qword ptr [{0}]", "ud2", in(reg) 0usize, options(noreturn));
    }
}
