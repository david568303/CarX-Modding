//! Port of the body of `prepare_once`, `publish_map` and `log_refresh` in
//! `src/Doorstop/src/windows/map_refresh.c`.
//!
//! `il2cpp::prepare_api_map` holds the C guard and once logic
//! (`doorstop_prepare_api_map`: GameAssembly only, lacking `il2cpp_init`, not
//! on the preparing thread, `InitOnceExecuteOnce`) and calls
//! [`ensure_once`] from the once callback. [`ensure_once`] does what the C
//! callback does between taking and releasing its module references:
//!
//! 1. `GetModuleHandleExW(0, "UnityPlayer.dll")`; the game directory is the
//!    folder of UnityPlayer's path.
//! 2. `[Compatibility] auto_refresh` from `doorstop_config.ini` there, read
//!    with `GetPrivateProfileStringW` into 8 units, default `true`; anything
//!    but `true` (`lstrcmpiW`) or `1` (`lstrcmpW`) stops here without a log.
//! 3. Discovery over the live UnityPlayer and GameAssembly images
//!    (`discovery::native`), then `doorstop_api.ini` through
//!    `GetTempFileNameW(dir, "dsa")`, `FlushFileBuffers` and
//!    `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`.
//! 4. The map is published to the loader (`il2cpp::store_alias_ini`, and
//!    [`find_native_api`]) only when the file was published.
//! 5. `BepInEx\api-refresh.log` with the C texts and the elapsed
//!    `GetTickCount64` milliseconds.
//!
//! The C code loads `BepInEx\core\CarX.Capstone.dll` as its decoder. The port
//! decodes with `carx_disasm::capstone`, so that file is neither loaded nor
//! required; the C path-length check on it is kept.

use core::ffi::c_void;
use core::ptr;
use std::sync::OnceLock;

use super::native_image::LiveImage;
use super::{il2cpp, win};
use crate::apimap::render_map_lines;
use crate::discovery::native::{discover_native_apis, NativeApiBinding, NativeApiMap};
use crate::ini::Ini;

const MAX_PATH: usize = 260;
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x4;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 0x1;
const FILE_SHARE_DELETE: u32 = 0x4;
const CREATE_ALWAYS: u32 = 2;
const TRUNCATE_EXISTING: u32 = 5;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
const ERROR_ALREADY_EXISTS: u32 = 183;
const INVALID_HANDLE_VALUE: *mut c_void = usize::MAX as *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut win::Module) -> i32;
    fn FreeLibrary(module: win::Module) -> i32;
    fn GetModuleFileNameW(module: win::Module, buf: *mut u16, size: u32) -> u32;
    fn GetPrivateProfileStringW(
        app: *const u16,
        key: *const u16,
        default: *const u16,
        out: *mut u16,
        size: u32,
        file: *const u16,
    ) -> u32;
    fn lstrcmpiW(a: *const u16, b: *const u16) -> i32;
    fn lstrcmpW(a: *const u16, b: *const u16) -> i32;
    fn GetTickCount64() -> u64;
    fn GetTempFileNameW(path: *const u16, prefix: *const u16, unique: u32, out: *mut u16) -> u32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;
    fn WriteFile(file: *mut c_void, buf: *const c_void, len: u32, written: *mut u32, overlapped: *mut c_void) -> i32;
    fn FlushFileBuffers(file: *mut c_void) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    fn DeleteFileW(name: *const u16) -> i32;
    fn CreateDirectoryW(name: *const u16, security: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

/// The verified map, set once and only after `doorstop_api.ini` was published
/// (`prepared_map` with `prepared_module` set).
static PUBLISHED: OnceLock<NativeApiMap> = OnceLock::new();

/// NUL-terminated UTF-16.
fn wz(units: &[u16]) -> Vec<u16> {
    units.iter().copied().chain(core::iter::once(0)).collect()
}

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// `append_path`: `"%ls\\%ls"` into a `MAX_PATH` buffer with `_TRUNCATE`;
/// `None` when it does not fit (the C `_snwprintf_s` returns -1).
fn append_path(directory: &[u16], suffix: &str) -> Option<Vec<u16>> {
    let mut path = directory.to_vec();
    path.push(u16::from(b'\\'));
    path.extend(w(suffix));
    if path.is_empty() || path.len() >= MAX_PATH { None } else { Some(path) }
}

/// `game_directory`: UnityPlayer's path without its last component.
fn game_directory(unity: win::Module) -> Option<Vec<u16>> {
    let mut buf = [0u16; MAX_PATH];
    // SAFETY: `buf` is writable for MAX_PATH units, the size passed.
    let length = unsafe { GetModuleFileNameW(unity, buf.as_mut_ptr(), MAX_PATH as u32) } as usize;
    if length == 0 || length >= MAX_PATH {
        return None;
    }
    let separator = buf[..length].iter().rposition(|&c| c == u16::from(b'\\'))?;
    Some(buf[..separator].to_vec())
}

/// `auto_refresh` is on: `GetPrivateProfileStringW` into `WCHAR option[8]`,
/// then `lstrcmpiW(option, L"true") == 0 || lstrcmpW(option, L"1") == 0`.
fn auto_refresh(config: &[u16]) -> bool {
    let (section, key, default, file) = (wz(&w("Compatibility")), wz(&w("auto_refresh")), wz(&w("true")), wz(config));
    let mut option = [0u16; 8];
    // SAFETY: all strings are NUL-terminated and outlive the call; `option`
    // is writable for the 8 units passed.
    unsafe {
        GetPrivateProfileStringW(section.as_ptr(), key.as_ptr(), default.as_ptr(), option.as_mut_ptr(), 8, file.as_ptr());
    }
    let (t, one) = (wz(&w("true")), wz(&w("1")));
    // SAFETY: `option` is NUL-terminated by the API (it always terminates
    // within the buffer); the literals are NUL-terminated.
    unsafe { lstrcmpiW(option.as_ptr(), t.as_ptr()) == 0 || lstrcmpW(option.as_ptr(), one.as_ptr()) == 0 }
}

/// `write_text`.
fn write_text(file: *mut c_void, text: &[u8]) -> bool {
    let mut written = 0u32;
    // SAFETY: `file` is an open handle with write access; `text` is readable
    // for its length; `written` is a valid out-pointer.
    let ok = unsafe { WriteFile(file, text.as_ptr().cast(), text.len() as u32, &mut written, ptr::null_mut()) != 0 };
    ok && written as usize == text.len()
}

/// `publish_map`.
fn publish_map(directory: &[u16], map: &NativeApiMap) -> bool {
    let Some(output) = append_path(directory, "doorstop_api.ini") else { return false };
    let dir = wz(directory);
    let prefix = wz(&w("dsa"));
    let mut temporary = [0u16; MAX_PATH];
    // SAFETY: `dir` and `prefix` are NUL-terminated; `temporary` is a
    // MAX_PATH buffer as the API requires.
    if unsafe { GetTempFileNameW(dir.as_ptr(), prefix.as_ptr(), 0, temporary.as_mut_ptr()) } == 0 {
        return false;
    }
    // SAFETY: `temporary` is NUL-terminated by GetTempFileNameW.
    let file = unsafe {
        CreateFileW(
            temporary.as_ptr(),
            GENERIC_WRITE,
            0,
            ptr::null_mut(),
            TRUNCATE_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    let mut ready = false;
    if file != INVALID_HANDLE_VALUE {
        let entries: Vec<(&[u8], &[u8], u32)> = map
            .entries
            .iter()
            .map(|b| (b.canonical.unwrap_or("").as_bytes(), b.actual.as_slice(), b.rva))
            .collect();
        if let Some(lines) = render_map_lines(map.timestamp, map.image_size, &entries) {
            ready = lines.iter().all(|line| write_text(file, line));
        }
        if ready {
            // SAFETY: `file` is an open handle.
            ready = unsafe { FlushFileBuffers(file) } != 0;
        }
        // SAFETY: `file` is an open handle, closed once.
        unsafe { CloseHandle(file) };
    }
    let out = wz(&output);
    // SAFETY: both paths are NUL-terminated.
    if ready && unsafe { MoveFileExW(temporary.as_ptr(), out.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) } != 0
    {
        return true;
    }
    // SAFETY: `temporary` is NUL-terminated.
    unsafe { DeleteFileW(temporary.as_ptr()) };
    false
}

/// The `api-refresh.log` text (`snprintf` into `char line[512]`).
pub(crate) fn refresh_log_text(failure: Option<&[u8]>, count: usize, elapsed: u64) -> Vec<u8> {
    let mut line = match failure {
        Some(f) => {
            let mut t = b"Native API discovery failed: ".to_vec();
            t.extend_from_slice(f);
            t.extend_from_slice(format!(" ({elapsed} ms).\r\nOriginal game API calls are preserved.\r\n").as_bytes());
            t
        }
        None => format!(
            "Verified {count} API bindings directly from native binaries; no symbol files used.\r\n\
             Native discovery and map publication completed in {elapsed} ms.\r\n"
        )
        .into_bytes(),
    };
    line.truncate(511);
    line
}

/// A line after [`refresh_log_text`] with the APIs whose code was not recognized
/// although the map is in use. Empty for a build that passes every check.
pub(crate) fn unconfirmed_log_text(unconfirmed: &[&str]) -> String {
    if unconfirmed.is_empty() {
        return String::new();
    }
    format!(
        "This game version has {} of the checked functions written in a new way: {}. The functions before and after them were confirmed.\r\n",
        unconfirmed.len(),
        unconfirmed.join(", ")
    )
}

/// `log_refresh`.
fn log_refresh(directory: &[u16], failure: Option<&[u8]>, count: usize, elapsed: u64, unconfirmed: &[&str]) {
    let Some(folder) = append_path(directory, "BepInEx") else { return };
    let folder = wz(&folder);
    // SAFETY: `folder` is NUL-terminated; a null security descriptor is allowed.
    if unsafe { CreateDirectoryW(folder.as_ptr(), ptr::null_mut()) } == 0 && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
        return;
    }
    let Some(path) = append_path(directory, "BepInEx\\api-refresh.log") else { return };
    let path = wz(&path);
    // SAFETY: `path` is NUL-terminated; the other arguments are plain values.
    let file = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            ptr::null_mut(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if file == INVALID_HANDLE_VALUE {
        return;
    }
    write_text(file, &refresh_log_text(failure, count, elapsed));
    if failure.is_none() {
        write_text(file, unconfirmed_log_text(unconfirmed).as_bytes());
    }
    // SAFETY: `file` is an open handle, closed once.
    unsafe { CloseHandle(file) };
}

/// The body of `prepare_once` for the GameAssembly module `game` (the
/// `parameter` of the C callback). `_app_dir` is unused: as in C, the game
/// directory is UnityPlayer's folder.
///
/// On success the map is stored with `il2cpp::store_alias_ini` and kept for
/// [`find_native_api`]; that happens only after `doorstop_api.ini` was
/// published.
pub fn ensure_once(game: win::Module, _app_dir: &str) {
    let mut unity: win::Module = ptr::null_mut();
    let name = wz(&w("UnityPlayer.dll"));
    // SAFETY: `name` is NUL-terminated; `unity` is a valid out-pointer. Flags 0
    // take a reference, released below.
    if unsafe { GetModuleHandleExW(0, name.as_ptr(), &mut unity) } == 0 {
        return;
    }
    run(unity, game);
    // SAFETY: releases the reference taken above.
    unsafe { FreeLibrary(unity) };
}

fn run(unity: win::Module, game_address: win::Module) {
    let Some(directory) = game_directory(unity) else { return };
    let Some(config) = append_path(&directory, "doorstop_config.ini") else { return };
    if !auto_refresh(&config) {
        return;
    }
    // SAFETY: no arguments.
    let start = unsafe { GetTickCount64() };
    let mut failure: Option<Vec<u8>> = None;
    let mut count = 0usize;
    let mut unconfirmed = Vec::new();
    let mut game: win::Module = ptr::null_mut();
    // SAFETY: with FROM_ADDRESS the name is an address, only compared with
    // module ranges; `game` is a valid out-pointer. The reference is released
    // below (the caller pins the module when the map is used).
    if unsafe { GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, game_address.cast(), &mut game) } == 0 {
        failure = Some(b"could not retain the loaded GameAssembly module".to_vec());
        game = ptr::null_mut();
    } else if append_path(&directory, "BepInEx\\core\\CarX.Capstone.dll").is_none() {
        failure = Some(b"the packaged decoder path is too long".to_vec());
    } else {
        // SAFETY: both modules are loaded and referenced for the whole call.
        let (unity_view, game_view) = unsafe { (LiveImage::new(unity), LiveImage::new(game)) };
        match discover_native_apis(&unity_view, &game_view) {
            Ok(map) => {
                count = map.entries.len();
                unconfirmed.clone_from(&map.unconfirmed);
                if publish_map(&directory, &map) {
                    let text = render_text(&map);
                    let _ = PUBLISHED.set(map);
                    il2cpp::store_alias_ini(Ini::parse(&text));
                } else {
                    failure = Some(b"could not publish the verified map for the managed bootstrap".to_vec());
                }
            }
            Err(f) => failure = Some(f.map_or_else(|| b"(null)".to_vec(), String::into_bytes)),
        }
    }
    // SAFETY: no arguments.
    let elapsed = unsafe { GetTickCount64() }.wrapping_sub(start);
    log_refresh(&directory, failure.as_deref(), count, elapsed, &unconfirmed);
    if !game.is_null() {
        // SAFETY: releases the reference taken above.
        unsafe { FreeLibrary(game) };
    }
}

fn render_text(map: &NativeApiMap) -> String {
    let entries: Vec<(&[u8], &[u8], u32)> =
        map.entries.iter().map(|b| (b.canonical.unwrap_or("").as_bytes(), b.actual.as_slice(), b.rva)).collect();
    let lines = render_map_lines(map.timestamp, map.image_size, &entries).unwrap_or_default();
    String::from_utf8_lossy(&lines.concat()).into_owned()
}

/// `doorstop_find_native_api` over the published map, without the module
/// check (the caller compares the module with `prepared_module`): the first
/// binding whose canonical name equals `canonical` (`strcmp`).
#[allow(dead_code)] // For `il2cpp::find_native_api` (writer A's file).
pub fn find_native_api(canonical: &[u8]) -> Option<&'static NativeApiBinding> {
    PUBLISHED.get()?.entries.iter().find(|b| b.canonical.is_some_and(|c| c.as_bytes() == canonical))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::native::NativeApiBinding;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("carx-apimap-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn wpath(p: &std::path::Path) -> Vec<u16> {
        w(p.to_str().unwrap())
    }

    #[test]
    fn auto_refresh_reads_like_map_refresh_c() {
        let d = temp_dir("auto");
        let ini = d.join("doorstop_config.ini");
        let cases: [(Option<&str>, bool); 10] = [
            (None, true),
            (Some("[Compatibility]\r\nauto_refresh=true\r\n"), true),
            (Some("[Compatibility]\r\nauto_refresh=TRUE\r\n"), true),
            (Some("[Compatibility]\r\nauto_refresh=1\r\n"), true),
            (Some("[Compatibility]\r\nauto_refresh=false\r\n"), false),
            (Some("[Compatibility]\r\nauto_refresh=0\r\n"), false),
            (Some("[Compatibility]\r\nauto_refresh=yes\r\n"), false),
            // Read into 8 units: "truexxxx" becomes "truexxx".
            (Some("[Compatibility]\r\nauto_refresh=truexxxx\r\n"), false),
            (Some("[Compatibility]\r\nauto_refresh=\r\n"), false),
            (Some("[Other]\r\nauto_refresh=false\r\n"), true),
        ];
        for (text, expected) in cases {
            let _ = std::fs::remove_file(&ini);
            if let Some(t) = text {
                std::fs::write(&ini, t).unwrap();
            }
            assert_eq!(auto_refresh(&wpath(&ini)), expected, "{text:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn append_path_limits_like_snwprintf_truncate() {
        let dir: Vec<u16> = std::iter::repeat_n(u16::from(b'a'), 250).collect();
        assert!(append_path(&dir, "123456789").is_none()); // 260 units: no room for NUL
        assert_eq!(append_path(&dir, "12345678").map(|p| p.len()), Some(259));
    }

    #[test]
    fn publish_map_writes_schema_order_and_no_temp_left() {
        let d = temp_dir("publish");
        let map = NativeApiMap {
            timestamp: 0xABCDEF01,
            image_size: 0x1234000,
            entries: vec![
                NativeApiBinding { canonical: Some("il2cpp_z"), actual: b"q1".to_vec(), actual_rva: 1, rva: 0x10, address: 0 },
                NativeApiBinding { canonical: Some("il2cpp_a"), actual: b"q2".to_vec(), actual_rva: 2, rva: 0xFF, address: 0 },
            ],
            unconfirmed: Vec::new(),
        };
        assert!(publish_map(&wpath(&d), &map));
        let text = std::fs::read(d.join("doorstop_api.ini")).unwrap();
        assert_eq!(
            text,
            b"; Generated by Doorstop from the loaded UnityPlayer and GameAssembly.\r\n[Target]\r\nFormat=2\r\n\
              Discovery=binary-loader-schema\r\nTimeDateStamp=abcdef01\r\nSizeOfImage=1234000\r\n\r\n[Exports]\r\n\
              il2cpp_z=q1,10\r\nil2cpp_a=q2,ff\r\n"
                .to_vec()
        );
        let names: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "{names:?}");
        // A line that does not fit the 512-byte buffer fails and leaves no file.
        let long = NativeApiMap {
            entries: vec![NativeApiBinding { canonical: Some("il2cpp_a"), actual: vec![b'x'; 600], actual_rva: 1, rva: 1, address: 0 }],
            ..map
        };
        std::fs::remove_file(d.join("doorstop_api.ini")).unwrap();
        assert!(!publish_map(&wpath(&d), &long));
        // A scanner (antivirus, indexer) that still holds the just-closed
        // temporary file can delay its removal by a moment; the C code makes
        // the same single DeleteFileW call.
        let mut left = usize::MAX;
        for _ in 0..50 {
            left = std::fs::read_dir(&d).unwrap().count();
            if left == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(left, 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unconfirmed_functions_are_told_only_if_there_are_any() {
        assert_eq!(unconfirmed_log_text(&[]), "");
        assert_eq!(
            unconfirmed_log_text(&["il2cpp_a", "il2cpp_b"]),
            "This game version has 2 of the checked functions written in a new way: il2cpp_a, il2cpp_b. \
             The functions before and after them were confirmed.\r\n"
        );
    }

    #[test]
    fn refresh_log_texts() {
        assert_eq!(
            refresh_log_text(Some(b"il2cpp_object_get_class"), 0, 42),
            b"Native API discovery failed: il2cpp_object_get_class (42 ms).\r\nOriginal game API calls are preserved.\r\n"
                .to_vec()
        );
        assert_eq!(
            refresh_log_text(None, 234, 7),
            b"Verified 234 API bindings directly from native binaries; no symbol files used.\r\n\
              Native discovery and map publication completed in 7 ms.\r\n"
                .to_vec()
        );
        assert_eq!(refresh_log_text(Some(&[b'y'; 600]), 0, 1).len(), 511);
        let d = temp_dir("log");
        log_refresh(&wpath(&d), None, 3, 5, &[]);
        assert_eq!(
            std::fs::read(d.join("BepInEx").join("api-refresh.log")).unwrap(),
            refresh_log_text(None, 3, 5)
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
