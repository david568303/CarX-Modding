//! Operating-system services the managed bootstrap used through .NET, here
//! taken from Windows itself (no third-party code):
//!
//! * [`product_version`] is `FileVersionInfo.GetVersionInfo(path).ProductVersion`
//!   through the system `version.dll`, with .NET's code-page fallback order.
//! * [`now_round_trip`] is `DateTimeOffset.Now.ToString("O")`.
//!
//! The system DLLs are loaded by full path from `System32`, so a
//! `version.dll` proxy in the game folder is never picked up.
//!
//! Downloads are not here: `UnityBaseLibraries.Download` runs as the
//! original IL on .NET's own `HttpClient` inside the generated shim
//! (`boot_platform::managed_download`).

use core::ffi::c_void;
use core::ptr;

use super::win;
use crate::dotnet;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn system_module(name: &str) -> Option<win::Module> {
    let dir = win::system_dir()?;
    win::load_library(&format!("{}\\{}", dir.trim_end_matches('\\'), name))
}

macro_rules! bind {
    ($module:expr, $name:literal, $ty:ty) => {{
        let addr = win::proc_address($module, $name)?;
        // SAFETY: `addr` is the export `$name` of the system DLL; `$ty` is its
        // documented signature. fn pointer and usize have the same size.
        unsafe { core::mem::transmute::<usize, $ty>(addr) }
    }};
}

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemTimePreciseAsFileTime(ft: *mut u64);
    fn FileTimeToLocalFileTime(utc: *const u64, local: *mut u64) -> i32;
}

/// `DateTimeOffset.Now.ToString("O")`.
pub fn now_round_trip() -> String {
    let mut utc: u64 = 0;
    let mut local: u64 = 0;
    // SAFETY: both are valid out-pointers to FILETIME-sized (u64) storage.
    unsafe {
        GetSystemTimePreciseAsFileTime(&mut utc);
        if FileTimeToLocalFileTime(&utc, &mut local) == 0 {
            local = utc;
        }
    }
    let offset_ticks = local as i64 - utc as i64;
    let offset_minutes = (offset_ticks as f64 / 600_000_000.0).round() as i32;
    dotnet::round_trip_timestamp(local, offset_minutes)
}

// ---------------------------------------------------------------------------
// FileVersionInfo
// ---------------------------------------------------------------------------

type GetFileVersionInfoSizeW = unsafe extern "system" fn(*const u16, *mut u32) -> u32;
type GetFileVersionInfoW = unsafe extern "system" fn(*const u16, u32, u32, *mut c_void) -> i32;
type VerQueryValueW = unsafe extern "system" fn(*const c_void, *const u16, *mut *mut c_void, *mut u32) -> i32;

/// `FileVersionInfo.GetVersionInfo(path).ProductVersion`. `Ok(None)` is a
/// file without a version resource (`ProductVersion == null`). `Err` is the
/// `FileNotFoundException` .NET throws for a missing file.
pub fn product_version(path: &str) -> Result<Option<String>, String> {
    if !win::file_exists(path) {
        return Err(path.to_string());
    }
    let Some(version) = system_module("version.dll") else { return Ok(None) };
    let Some(result) = (|| -> Option<Option<String>> {
        let size_fn = bind!(version, "GetFileVersionInfoSizeW", GetFileVersionInfoSizeW);
        let info_fn = bind!(version, "GetFileVersionInfoW", GetFileVersionInfoW);
        let query_fn = bind!(version, "VerQueryValueW", VerQueryValueW);
        let wpath = wide(path);
        let mut handle = 0u32;
        // SAFETY: `wpath` is NUL-terminated; `handle` is a valid out-pointer.
        let size = unsafe { size_fn(wpath.as_ptr(), &mut handle) };
        if size == 0 {
            return Some(None);
        }
        let mut buf = vec![0u8; size as usize];
        // SAFETY: `buf` has exactly `size` writable bytes.
        if unsafe { info_fn(wpath.as_ptr(), 0, size, buf.as_mut_ptr().cast()) } == 0 {
            return Some(None);
        }
        let query = |name: &str| -> Option<(*mut c_void, u32)> {
            let w = wide(name);
            let mut p: *mut c_void = ptr::null_mut();
            let mut len = 0u32;
            // SAFETY: `buf` is the block GetFileVersionInfoW filled; `w` is
            // NUL-terminated; `p` and `len` are valid out-pointers.
            let ok = unsafe { query_fn(buf.as_ptr().cast(), w.as_ptr(), &mut p, &mut len) };
            (ok != 0 && !p.is_null()).then_some((p, len))
        };
        // `GetFileVersionString`: the NUL-terminated UTF-16 value, or "".
        let string = |name: &str| -> String {
            match query(name) {
                Some((p, _)) => {
                    let mut units = Vec::new();
                    let base = p.cast::<u16>().cast_const();
                    let end = buf.as_ptr_range().end.cast::<u16>();
                    let mut i = 0usize;
                    loop {
                        // SAFETY: VerQueryValueW returns a pointer into `buf`;
                        // the walk stops at the first NUL or the end of `buf`.
                        let cur = unsafe { base.add(i) };
                        if cur >= end {
                            break;
                        }
                        // SAFETY: `cur` is below `end`, inside `buf`.
                        let u = unsafe { cur.read_unaligned() };
                        if u == 0 {
                            break;
                        }
                        units.push(u);
                        i += 1;
                    }
                    String::from_utf16_lossy(&units)
                }
                None => String::new(),
            }
        };
        // `GetVarEntry`: (language << 16) | code page of the first translation,
        // else 0x040904E4.
        let lcid = match query("\\VarFileInfo\\Translation") {
            Some((p, len)) if len >= 4 => {
                // SAFETY: at least four bytes are available at `p`.
                let lang = unsafe { p.cast::<u16>().read_unaligned() } as u32;
                // SAFETY: as above; bytes 2..4 of the four available.
                let cp = unsafe { p.cast::<u16>().add(1).read_unaligned() } as u32;
                (lang << 16) | cp
            }
            _ => 0x0409_04E4,
        };
        // `GetVersionInfoForCodePage` succeeds when FileVersion is non-empty;
        // the fields of the last attempt are the ones that remain.
        let attempt = |code: u32| -> (bool, String) {
            let hex = format!("{code:08X}");
            let file_version = string(&format!("\\StringFileInfo\\{hex}\\FileVersion"));
            let product = string(&format!("\\StringFileInfo\\{hex}\\ProductVersion"));
            (!file_version.is_empty(), product)
        };
        let (ok, mut product) = attempt(lcid);
        if !ok {
            for code in [0x0409_04B0u32, 0x0409_04E4, 0x0409_0000] {
                if code == lcid {
                    continue;
                }
                let (ok, p) = attempt(code);
                product = p;
                if ok {
                    break;
                }
            }
        }
        Some(Some(product))
    })() else {
        return Ok(None);
    };
    Ok(result)
}
