//! The Doorstop file logger of a `VERBOSE` C build (`src/windows/logger.h`,
//! `logger.c`), behind the `verbose` Cargo feature.
//!
//! * `init_logger`: `wsprintf("doorstop_%lx.log", GetTickCount())`, then one
//!   `CreateFileW(GENERIC_WRITE, FILE_SHARE_READ, CREATE_ALWAYS,
//!   FILE_ATTRIBUTE_NORMAL)` relative to the current directory. The handle is
//!   kept for the process.
//! * `LOG(message, ...)`: `wsprintfW(buffer, message "\n", ...)`, `narrow`
//!   (UTF-8), then `WriteFile` of `len` bytes, where `len` is the number of
//!   UTF-16 units `wsprintfW` wrote (as in C).
//! * `free_logger`: closes the handle; later `LOG` writes fail silently.
//!
//! `clog!` formats through the real `user32!wsprintfW`, with the C format
//! strings, so `%s`, `%S`, `%p`, `%d`, `%x` render exactly as in C. Without
//! the feature every `clog!` is a constant-false branch: nothing is formatted
//! or written, as the release C build has no logger.
//!
//! `replay_load_config` reproduces the `LOG` lines of `load_config`
//! (`src/windows/config.c`) for the verbose build. The configuration values
//! themselves come from `crate::config`; this only writes the log text.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::win;

/// One `wsprintfW` argument.
pub enum Arg<'a> {
    /// `%s`: a wide string.
    W(&'a str),
    /// `%s` with a NULL pointer (`wsprintfW` prints `(null)`).
    Null,
    /// `%S` (or a narrow buffer passed to `%s`, as C does in one place): the
    /// bytes, NUL-terminated (and padded with NULs) before the call.
    N(&'a [u8]),
    /// `%d`, `%x`, `%p`, `%lx`: an integer or pointer value.
    U(usize),
}

#[link(name = "user32")]
unsafe extern "C" {
    fn wsprintfW(buf: *mut u16, fmt: *const u16, ...) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(name: *const u16, access: u32, share: u32, sa: *mut c_void, disp: u32, flags: u32, tmpl: *mut c_void) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetPrivateProfileStringW(section: *const u16, key: *const u16, def: *const u16, buf: *mut u16, size: u32, path: *const u16) -> u32;
}

/// `log_handle`. `usize::MAX` (`INVALID_HANDLE_VALUE`) until `init_logger`.
static LOG_HANDLE: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Logs through the C format. Expands to nothing observable unless the
/// `verbose` feature is on.
macro_rules! clog {
    ($fmt:literal $(, $arg:expr)* $(,)?) => {
        if cfg!(feature = "verbose") {
            $crate::ffi::clog::log($fmt, &[$($arg),*]);
        }
    };
}
pub(crate) use clog;

/// `init_logger`.
pub fn init_logger() {
    if !cfg!(feature = "verbose") {
        return;
    }
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x1;
    const CREATE_ALWAYS: u32 = 2;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    let name = win::wide(&crate::log::log_file_name(win::tick_count()));
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let h = unsafe {
        CreateFileW(name.as_ptr(), GENERIC_WRITE, FILE_SHARE_READ, ptr::null_mut(), CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, ptr::null_mut())
    };
    LOG_HANDLE.store(h as usize, Ordering::Release);
}

/// `free_logger`.
pub fn free_logger() {
    if !cfg!(feature = "verbose") {
        return;
    }
    let h = LOG_HANDLE.swap(usize::MAX, Ordering::AcqRel);
    // SAFETY: closes the handle `init_logger` opened (a failed or repeated
    // close just fails).
    unsafe { CloseHandle(h as *mut c_void) };
}

/// The `LOG` body: format with `wsprintfW`, narrow to UTF-8, write `len`
/// bytes.
pub fn log(message: &str, args: &[Arg<'_>]) {
    let handle = LOG_HANDLE.load(Ordering::Acquire);
    let fmt = win::wide(&format!("{message}\n"));
    // Keep every converted argument alive until the call returns.
    let mut owned: Vec<Vec<u16>> = Vec::new();
    let mut narrow: Vec<Vec<u8>> = Vec::new();
    let mut values: Vec<usize> = Vec::with_capacity(args.len());
    for a in args {
        match a {
            Arg::W(s) => {
                owned.push(win::wide(s));
                values.push(owned.last().map_or(0, |v| v.as_ptr() as usize));
            }
            Arg::Null => values.push(0),
            Arg::N(b) => {
                let mut v = b.to_vec();
                v.extend_from_slice(&[0, 0, 0, 0]);
                narrow.push(v);
                values.push(narrow.last().map_or(0, |v| v.as_ptr() as usize));
            }
            Arg::U(u) => values.push(*u),
        }
    }
    let mut buffer = vec![0u16; 4096];
    let b = buffer.as_mut_ptr();
    let f = fmt.as_ptr();
    let v = |i: usize| values.get(i).copied().unwrap_or(0);
    // SAFETY: `buffer` holds 4096 units, more than the 1024 that wsprintfW
    // ever writes. `fmt` is NUL-terminated. Each argument is a pointer to a
    // NUL-terminated string kept alive in `owned`/`narrow`, or a plain value,
    // matching the conversion the C format string gives it.
    let len = unsafe {
        match values.len() {
            0 => wsprintfW(b, f),
            1 => wsprintfW(b, f, v(0)),
            2 => wsprintfW(b, f, v(0), v(1)),
            3 => wsprintfW(b, f, v(0), v(1), v(2)),
            _ => wsprintfW(b, f, v(0), v(1), v(2), v(3)),
        }
    };
    let end = buffer.iter().position(|&u| u == 0).unwrap_or(buffer.len());
    let data = String::from_utf16_lossy(&buffer[..end]).into_bytes();
    let n = (len.max(0) as usize).min(data.len());
    win::write_handle(handle as *mut c_void, &data[..n]);
}

/// `GetPrivateProfileStringW` into a buffer of `size` units.
fn profile_string(path: &str, section: &str, key: &str, def: Option<&str>, size: u32) -> (String, u32) {
    let p = win::wide(path);
    let s = win::wide(section);
    let k = win::wide(key);
    let d = def.map(win::wide);
    let mut buf = vec![0u16; size as usize];
    // SAFETY: all strings are NUL-terminated and outlive the call; `buf` is
    // writable for `size` units and the size matches. A null default is
    // allowed.
    let read = unsafe {
        GetPrivateProfileStringW(
            s.as_ptr(),
            k.as_ptr(),
            d.as_ref().map_or(ptr::null(), |d| d.as_ptr()),
            buf.as_mut_ptr(),
            size,
            p.as_ptr(),
        )
    };
    let end = buf.iter().position(|&u| u == 0).unwrap_or(buf.len());
    (String::from_utf16_lossy(&buf[..end]), read)
}

/// `load_bool_file`'s `LOG`.
fn bool_file(path: &str, section: &str, key: &str, def: &str) {
    let (value, _) = profile_string(path, section, key, Some(def), 256);
    clog!("CONFIG: %s.%s = %s", Arg::W(section), Arg::W(key), Arg::W(&value));
}

/// `get_ini_entry` + `load_str_file`'s `LOG`. Returns the value when
/// `load_str_file` returns TRUE.
fn str_file(path: &str, section: &str, key: &str, def: Option<&str>) -> Option<String> {
    let mut i = 0u32;
    let value = loop {
        i += 1;
        let size = i * 1024 + 1;
        let (value, read) = profile_string(path, section, key, def, size);
        if read != size - 1 {
            break value;
        }
    };
    clog!("CONFIG: %s.%s = %s", Arg::W(section), Arg::W(key), Arg::W(&value));
    (!value.is_empty()).then_some(value)
}

/// `load_path_file`'s `LOG` lines.
fn path_file(path: &str, section: &str, key: &str, def: Option<&str>) {
    if let Some(tmp) = str_file(path, section, key, def) {
        let full = win::full_path_name(&tmp);
        clog!("(%s.%s) %s => %s", Arg::W(section), Arg::W(key), Arg::W(&tmp), Arg::W(&full));
    }
}

/// The `LOG` lines of `load_config` (`init_config_file`, `init_cmd_args`,
/// `init_env_vars`), in C order. `ignore_disabled_env` is the loaded value.
pub fn replay_load_config(ignore_disabled_env: bool) {
    if !cfg!(feature = "verbose") {
        return;
    }
    if win::file_exists("doorstop_config.ini") {
        let p = win::full_path_name("doorstop_config.ini");
        bool_file(&p, "General", "enabled", "true");
        bool_file(&p, "General", "ignore_disable_switch", "false");
        bool_file(&p, "General", "redirect_output_log", "false");
        path_file(&p, "General", "target_assembly", Some("Doorstop.dll"));
        path_file(&p, "General", "boot_config_override", None);
        str_file(&p, "UnityMono", "dll_search_path_override", Some(""));
        bool_file(&p, "UnityMono", "debug_enabled", "false");
        bool_file(&p, "UnityMono", "debug_suspend", "false");
        str_file(&p, "UnityMono", "debug_address", Some("127.0.0.1:10000"));
        path_file(&p, "Il2Cpp", "coreclr_path", None);
        path_file(&p, "Il2Cpp", "corlib_dir", None);
    }

    // init_cmd_args: PARSE_ARG order; bool = 0, str = 1, path = 2.
    const ARGS: [(&str, u8); 10] = [
        ("--doorstop-enabled", 0),
        ("--doorstop-redirect-output-log", 0),
        ("--doorstop-target-assembly", 2),
        ("--doorstop-boot-config-override", 2),
        ("--doorstop-mono-dll-search-path-override", 2),
        ("--doorstop-mono-debug-enabled", 0),
        ("--doorstop-mono-debug-suspend", 0),
        ("--doorstop-mono-debug-address", 1),
        ("--doorstop-clr-corlib-dir", 2),
        ("--doorstop-clr-runtime-coreclr-path", 2),
    ];
    let argv = win::command_line_to_argv(&win::command_line());
    let argc = argv.len();
    let mut i = 0usize;
    'outer: while i < argc {
        for (name, kind) in ARGS {
            if !win::strcmpi_eq(&argv[i], name) {
                continue;
            }
            i += 1;
            let par = argv.get(i);
            match (kind, par) {
                (0, Some(p)) => clog!("ARGV: %s = %s", Arg::W(name), Arg::W(p)),
                (0, None) => clog!("ARGV: %s = %s", Arg::W(name), Arg::Null),
                (1, Some(p)) => clog!("ARGV: %s = %s", Arg::W(name), Arg::W(p)),
                (_, Some(p)) => {
                    clog!("ARGV: %s = %s", Arg::W(name), Arg::W(p));
                    let full = win::full_path_name(p);
                    clog!("(%s) %s => %s", Arg::W(name), Arg::W(p), Arg::W(&full));
                }
                // C reads argv[argc] (NULL) with strlen and faults; the
                // configuration code decides that case, not the log replay.
                (_, None) => {}
            }
            i += 1;
            continue 'outer;
        }
        i += 1;
    }

    if !ignore_disabled_env && win::env_get("DOORSTOP_DISABLE").is_some() {
        clog!("DOORSTOP_DISABLE is set! Disabling Doorstop!");
    }
}
