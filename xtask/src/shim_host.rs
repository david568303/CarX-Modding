//! `xtask shim-host`: runs a Doorstop-style target on a real CoreCLR, for the
//! runtime test of the generated `BepInEx.MetadataBootstrap.dll` (see
//! `shim.rs`) and of the original C# bootstrap on the same runtime.
//!
//! It does what the loader does after CoreCLR is chosen: `coreclr_initialize`
//! with `APP_PATHS` (`<dotnet>;<target dir>`) and `CARX_BOOTSTRAP_API`,
//! `coreclr_create_delegate` for `Doorstop.Entrypoint.Start` in the target
//! assembly, and the call. The bootstrap API is a fake of the loader's
//! (`ffi::il2cpp::bootstrap_api`), driven by environment variables:
//!
//! * `CARX_FAKE_ICED=<path>`: first call the shim's `Assembly.LoadFrom`
//!   callback with `path` and print `iced: ok` or
//!   `iced: <type>|<message>`, its `ToString()` and stack trace;
//! * `CARX_FAKE_RESULT=0`: report failure (the shim writes
//!   `CARX_FAKE_CONSOLE`, if set, to standard error and returns);
//! * otherwise return `CARX_FAKE_LOG` and `CARX_FAKE_ASSEMBLY` as the log and
//!   BepInEx paths.
//!
//! After `Start` returns the host prints `host: Start returned`, so a
//! scenario that ends the process is visible. One CoreCLR per process: run
//! one scenario per invocation. Use a copy of the game's `dotnet` folder
//! (.NET 6.0.7), never the game folder itself.

use std::ffi::{c_void, CString};
use std::path::Path;

#[allow(non_snake_case)]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

type InitFn = unsafe extern "system" fn(*const i8, *const i8, i32, *const *const i8, *const *const i8, *mut *mut c_void, *mut u32) -> i32;
type CreateFn = unsafe extern "system" fn(*mut c_void, u32, *const i8, *const i8, *const i8, *mut *mut c_void) -> i32;
type StartFn = unsafe extern "system" fn();
type LoadFromFn = unsafe extern "system" fn(*const u16, *mut *mut u16, *mut *mut u16, *mut *mut u16, *mut *mut u16) -> i32;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// A NUL-terminated UTF-16 string that lives for the rest of the process.
fn leak(s: &str) -> *const u16 {
    Box::leak(wide(s).into_boxed_slice()).as_ptr()
}

/// Reads a NUL-terminated UTF-16 string; `None` for a null pointer.
///
/// # Safety
/// `p` is null or points at a NUL-terminated UTF-16 string.
unsafe fn read_wide(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    // SAFETY: the caller guarantees a terminator.
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: `n` units were just read.
    Some(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) }))
}

/// The fake bootstrap API (see the module documentation), with the shim's
/// `bootstrap_api` signature.
#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn fake_bootstrap(
    load_from: *const c_void,
    _load_by_name: *const c_void,
    _http_client: *const c_void,
    _download: *const c_void,
    _copy: *const c_void,
    _describe: *const c_void,
    log: *mut *const u16,
    assembly: *mut *const u16,
    console_line: *mut *const u16,
) -> i32 {
    if let Ok(path) = std::env::var("CARX_FAKE_ICED") {
        // SAFETY: the shim passes its [UnmanagedCallersOnly] LoadAssemblyForLoader.
        let f: LoadFromFn = unsafe { std::mem::transmute(load_from) };
        let w = wide(&path);
        let (mut t, mut m, mut n, mut st) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: `w` is NUL-terminated; the out-pointers are valid.
        let r = unsafe { f(w.as_ptr(), &mut t, &mut m, &mut n, &mut st) };
        if r == 0 {
            println!("iced: ok");
        } else {
            // SAFETY: Marshal.StringToHGlobalUni strings or null.
            let (t, m, n) = unsafe { (read_wide(t), read_wide(m), read_wide(n)) };
            println!("iced: {}|{}", t.unwrap_or_default(), m.unwrap_or_default());
            println!("iced text:\n{}", n.unwrap_or_default());
            // SAFETY: as above.
            println!("iced stack:\n{}", unsafe { read_wide(st) }.unwrap_or_default());
        }
    }
    if std::env::var("CARX_FAKE_RESULT").as_deref() == Ok("0") {
        if let Ok(line) = std::env::var("CARX_FAKE_CONSOLE") {
            // SAFETY: the shim passes a valid out-pointer.
            unsafe { *console_line = leak(&line) };
        }
        return 0;
    }
    // SAFETY: the shim passes two valid out-pointers.
    unsafe {
        *log = leak(&std::env::var("CARX_FAKE_LOG").unwrap_or_default());
        *assembly = leak(&std::env::var("CARX_FAKE_ASSEMBLY").unwrap_or_default());
    }
    1
}

/// Hosts CoreCLR from `dotnet` and runs `Doorstop.Entrypoint.Start` of
/// `assembly` (a simple name found in `target_dir`).
pub fn run(dotnet: &Path, target_dir: &Path, assembly: &str) -> Result<(), String> {
    let coreclr = wide(&dotnet.join("coreclr.dll").to_string_lossy());
    let c = |s: &str| CString::new(s).map_err(|e| e.to_string());
    // SAFETY: plain Win32 calls with NUL-terminated arguments; the function
    // pointers are coreclr's documented exports.
    unsafe {
        let module = LoadLibraryW(coreclr.as_ptr());
        if module.is_null() {
            return Err("cannot load coreclr.dll".into());
        }
        let init = GetProcAddress(module, c"coreclr_initialize".as_ptr().cast());
        let create = GetProcAddress(module, c"coreclr_create_delegate".as_ptr().cast());
        if init.is_null() || create.is_null() {
            return Err("coreclr exports missing".into());
        }
        let init: InitFn = std::mem::transmute(init);
        let create: CreateFn = std::mem::transmute(create);
        let exe = c(&std::env::current_exe().map_err(|e| e.to_string())?.to_string_lossy())?;
        let friendly = c("Doorstop Domain")?;
        let k1 = c("APP_PATHS")?;
        let v1 = c(&format!("{};{}", dotnet.display(), target_dir.display()))?;
        let k2 = c("CARX_BOOTSTRAP_API")?;
        let v2 = c(&format!("{:X}", fake_bootstrap as *const () as usize))?;
        let keys = [k1.as_ptr(), k2.as_ptr()];
        let values = [v1.as_ptr(), v2.as_ptr()];
        let (mut host, mut id) = (std::ptr::null_mut(), 0u32);
        let r = init(exe.as_ptr(), friendly.as_ptr(), 2, keys.as_ptr(), values.as_ptr(), &mut host, &mut id);
        if r != 0 {
            return Err(format!("coreclr_initialize: 0x{:08x}", r as u32));
        }
        let (a, t, m) = (c(assembly)?, c("Doorstop.Entrypoint")?, c("Start")?);
        let mut start = std::ptr::null_mut();
        let r = create(host, id, a.as_ptr(), t.as_ptr(), m.as_ptr(), &mut start);
        if r != 0 {
            return Err(format!("coreclr_create_delegate: 0x{:08x}", r as u32));
        }
        let start: StartFn = std::mem::transmute(start);
        start();
    }
    println!("host: Start returned");
    Ok(())
}
