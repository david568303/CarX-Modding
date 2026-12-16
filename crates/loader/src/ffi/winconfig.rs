//! Win32-backed primitives for the configuration, command-line and path code.
//!
//! The C loader (`src/windows/config.c`, `src/windows/util.c`) gets these
//! behaviours from the OS: `GetPrivateProfileStringW` for
//! `doorstop_config.ini`, `CommandLineToArgvW` for argv, `GetFullPathNameW`
//! for paths and `lstrcmpiW` for every case-insensitive compare. Calling the
//! same functions is the only way to get the same answers for every input
//! (BOMs, quotes, code pages, device names, linguistic case folding, ...).
//!
//! The pure modules (`ini`, `cmdline`, `winpath`, `config`) call into this
//! file on Windows and keep their pure versions for other hosts and tests.
//!
//! Strings cross the API as UTF-16 and are decoded with
//! `String::from_utf16_lossy`. The only difference from the C, which keeps the
//! raw UTF-16, is that an unpaired surrogate becomes U+FFFD.

use core::ffi::c_void;
use core::ptr;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetPrivateProfileStringW(
        app_name: *const u16,
        key_name: *const u16,
        default: *const u16,
        returned: *mut u16,
        size: u32,
        file_name: *const u16,
    ) -> u32;
    fn GetFullPathNameW(name: *const u16, size: u32, buf: *mut u16, file_part: *mut *mut u16) -> u32;
    fn lstrcmpiW(a: *const u16, b: *const u16) -> i32;
    fn GetCommandLineW() -> *const u16;
    fn GetCurrentDirectoryW(size: u32, buf: *mut u16) -> u32;
    fn GetFileAttributesW(path: *const u16) -> u32;
    fn GetEnvironmentVariableW(name: *const u16, buf: *mut u16, size: u32) -> u32;
    fn LocalFree(mem: *mut c_void) -> *mut c_void;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn CommandLineToArgvW(cmd_line: *const u16, argc: *mut i32) -> *mut *mut u16;
}

const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// `MAX_PATH` as `crt.h` redefines it (1024) for `get_ini_entry`.
const C_MAX_PATH: u32 = 1024;
/// Buffer size of `load_bool_file` (`char_t enabled_string[256]`).
const BOOL_BUFFER: u32 = 256;

/// NUL-terminated UTF-16. A Rust string with an interior NUL is cut there by
/// the API, as a C string would be.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Decodes `buf` up to its first NUL (or its end).
fn until_nul(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Reads a NUL-terminated wide string.
///
/// # Safety
/// `p` must be non-null and point to a NUL-terminated UTF-16 string that stays
/// valid for the duration of the call.
unsafe fn read_wide(p: *const u16) -> String {
    let mut len = 0usize;
    // SAFETY: the caller guarantees a NUL terminator; we stop at it.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units before the terminator were just read.
    String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(p, len) })
}

/// `lstrcmpiW(a, b) == 0`: the C `STR_EQUAL` / `strcmpi`.
pub(crate) fn lstrcmpi_eq(a: &str, b: &str) -> bool {
    let (wa, wb) = (wide(a), wide(b));
    // SAFETY: both pointers are NUL-terminated wide strings that outlive the call.
    unsafe { lstrcmpiW(wa.as_ptr(), wb.as_ptr()) == 0 }
}

/// `get_full_path` (`util.c`): `GetFullPathNameW(path, 0)` for the size, then
/// a second call into a buffer of that size.
///
/// When the first call fails (for example for `""` or `" "`), the C allocates
/// zero bytes, the second call writes nothing, and the C then reads heap memory
/// it never wrote. That is undefined behaviour, so this returns `""` instead.
/// The second call can only fail if the working directory changes between the
/// two calls; the zeroed buffer then also gives `""`.
pub(crate) fn get_full_path(path: &str) -> String {
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated; a zero size with null buffer and null
    // file part only asks for the required size.
    let needed = unsafe { GetFullPathNameW(w.as_ptr(), 0, ptr::null_mut(), ptr::null_mut()) };
    if needed == 0 {
        return String::new();
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` is writable for `needed` units, the size passed. The file
    // part out-pointer is null, which the API allows.
    unsafe { GetFullPathNameW(w.as_ptr(), needed, buf.as_mut_ptr(), ptr::null_mut()) };
    until_nul(&buf)
}

/// The current directory (`GetCurrentDirectoryW`), sized exactly. `None` if
/// the call fails.
pub(crate) fn current_dir() -> Option<String> {
    // SAFETY: a zero size with a null buffer only returns the required size.
    let needed = unsafe { GetCurrentDirectoryW(0, ptr::null_mut()) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` is writable for `needed` units, the size passed.
    let n = unsafe { GetCurrentDirectoryW(needed, buf.as_mut_ptr()) };
    if n == 0 || n >= needed {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..n as usize]))
}

/// `file_exists` (`util.c`): attributes readable and not a directory.
pub(crate) fn file_exists(path: &str) -> bool {
    let w = wide(path);
    // SAFETY: `w` is a NUL-terminated wide string that outlives the call.
    let attr = unsafe { GetFileAttributesW(w.as_ptr()) };
    attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0
}

/// `getenv_wide` (`wincrt.c`): `None` only when `GetEnvironmentVariableW`
/// reports size 0 (variable missing). A variable set to the empty string has
/// size 1 and gives `Some("")`, as in C.
pub(crate) fn getenv(name: &str) -> Option<String> {
    let w = wide(name);
    // SAFETY: `w` is NUL-terminated; a null buffer of size 0 only asks for
    // the required size.
    let size = unsafe { GetEnvironmentVariableW(w.as_ptr(), ptr::null_mut(), 0) };
    if size == 0 {
        return None;
    }
    // C: calloc(size + 1) and GetEnvironmentVariable(name, buf, size + 1).
    let mut buf = vec![0u16; size as usize + 1];
    // SAFETY: `buf` is writable for `size + 1` units, the size passed.
    unsafe { GetEnvironmentVariableW(w.as_ptr(), buf.as_mut_ptr(), size + 1) };
    Some(until_nul(&buf))
}

/// One `GetPrivateProfileStringW` call with a buffer of `size` units.
/// Returns the string and the count the API returned.
fn profile_string(path: &str, section: &str, key: &str, default: Option<&str>, size: u32) -> (String, u32) {
    let (wp, ws, wk) = (wide(path), wide(section), wide(key));
    let wd = default.map(wide);
    let dp = wd.as_ref().map_or(ptr::null(), |d| d.as_ptr());
    let mut buf = vec![0u16; size as usize];
    // SAFETY: section, key, file name and (when non-null) default are
    // NUL-terminated wide strings that outlive the call; a null default is
    // allowed and means "". `buf` is writable for `size` units, the size passed.
    let read = unsafe { GetPrivateProfileStringW(ws.as_ptr(), wk.as_ptr(), dp, buf.as_mut_ptr(), size, wp.as_ptr()) };
    (until_nul(&buf), read)
}

/// `load_bool_file`'s read: a 256-unit buffer.
pub(crate) fn profile_bool_value(path: &str, section: &str, key: &str, default: &str) -> String {
    profile_string(path, section, key, Some(default), BOOL_BUFFER).0
}

/// `get_ini_entry`: grows the buffer by `MAX_PATH` (1024) units while the
/// API reports a truncated read (`read == size - 1`).
pub(crate) fn profile_entry(path: &str, section: &str, key: &str, default: Option<&str>) -> String {
    let mut i: u32 = 0;
    loop {
        i += 1;
        let size = i.saturating_mul(C_MAX_PATH).saturating_add(1);
        let (value, read) = profile_string(path, section, key, default, size);
        if read != size - 1 || size == u32::MAX {
            return value;
        }
    }
}

/// `CommandLineToArgvW(cmd)`. A failed call (NULL) gives no arguments, as the
/// C loop then runs zero times. An empty `cmd` gives the executable path, as
/// the API documents.
pub(crate) fn command_line_to_argv(cmd: &str) -> Vec<String> {
    argv_of(wide(cmd).as_ptr())
}

/// `CommandLineToArgvW(GetCommandLineW())`, as `init_cmd_args` calls it.
pub(crate) fn process_args() -> Vec<String> {
    // SAFETY: GetCommandLineW has no preconditions; it returns the process's
    // own NUL-terminated command line, valid for the process lifetime.
    let cmd = unsafe { GetCommandLineW() };
    if cmd.is_null() {
        return Vec::new();
    }
    argv_of(cmd)
}

fn argv_of(cmd: *const u16) -> Vec<String> {
    let mut argc: i32 = 0;
    // SAFETY: `cmd` is a NUL-terminated wide string that outlives the call;
    // `argc` is a valid out-pointer.
    let argv = unsafe { CommandLineToArgvW(cmd, &mut argc) };
    if argv.is_null() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(argc.max(0) as usize);
    for i in 0..argc.max(0) as usize {
        // SAFETY: the API returned `argc` valid pointers in one LocalAlloc
        // block; each points to a NUL-terminated string in that block.
        let arg = unsafe { *argv.add(i) };
        if !arg.is_null() {
            // SAFETY: as above, `arg` is a NUL-terminated string in the block.
            out.push(unsafe { read_wide(arg) });
        }
    }
    // SAFETY: `argv` was allocated by CommandLineToArgvW with LocalAlloc and is
    // freed exactly once, after its last use.
    unsafe { LocalFree(argv.cast()) };
    out
}
