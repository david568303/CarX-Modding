//! Windows services for the managed bootstrap port (`managed_boot`,
//! `unity_libs`): what the C# `Entrypoint.Start` took from .NET.
//!
//! * `fetch`: `HttpClient.GetAsync` + `ReadAsync` with the 15 s token and the
//!   64 MiB cap, through `sysapi::http_get`, with the .NET exception messages
//!   (a timeout before the headers is the `HttpClient.Timeout` text, one
//!   during the body the token's "The operation was canceled.").
//! * `log`: `Bootstrap.Log` to `<BepInEx>\metadata-bootstrap.log`.
//! * `command_line_args`: `Environment.GetCommandLineArgs()`, the process
//!   command line split by `CommandLineToArgvW`.
//! * `env`: `Environment.GetEnvironmentVariable` (an empty value is `""`).
//! * `stderr_line`: `Console.Error.WriteLine` (UTF-8, CRLF), errors ignored.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::sysapi::{self, HttpError};
use super::win;
use crate::managed_boot::{self, Platform};
use crate::unity_libs::{DownloadError, Host, MAXIMUM_ARCHIVE_BYTES, REQUEST_TIMEOUT};

/// The platform for one bootstrap run.
pub struct NativePlatform {
    started: Instant,
    log_path: PathBuf,
    managed: Managed,
    /// With the shim, the standard-error line is handed to it
    /// (`Console.Error.WriteLine`, the console's encoding) instead.
    console: std::cell::RefCell<Option<String>>,
}

/// The generated `BepInEx.MetadataBootstrap.dll`'s services for the loader
/// (`[UnmanagedCallersOnly]` function pointers; 0 when absent).
#[derive(Debug, Clone, Copy, Default)]
pub struct Managed {
    /// `int LoadAssemblyForLoader(char* path, char** typeName, char** message, char** text, char** stackTrace)`
    pub load_from: usize,
    /// `void LoadAssemblyByName(char* name)`
    pub load_by_name: usize,
    /// `void HttpClientForLoader(int open)`
    pub http_client: usize,
    /// `int DownloadForLoader(char* url, int* length, char** typeName, char** message, int* caught)`
    pub download: usize,
    /// `void CopyForLoader(byte* destination)`
    pub copy: usize,
    /// `void DescribeForLoader(char** text, char** stackTrace)`
    pub describe: usize,
}

type LoadFromFn = unsafe extern "system" fn(*const u16, *mut *mut u16, *mut *mut u16, *mut *mut u16, *mut *mut u16) -> i32;
type LoadByNameFn = unsafe extern "system" fn(*const u16);
type HttpClientFn = unsafe extern "system" fn(i32);
type DownloadFn = unsafe extern "system" fn(*const u16, *mut i32, *mut *mut u16, *mut *mut u16, *mut i32) -> i32;
type CopyFn = unsafe extern "system" fn(*mut u8);
type DescribeFn = unsafe extern "system" fn(*mut *mut u16, *mut *mut u16);

/// The exception strings a service returns (`Marshal.StringToHGlobalUni`,
/// owned by the loader afterwards; read and not freed: one failure per
/// process at most).
struct Reported {
    kind: *mut u16,
    message: *mut u16,
    text: *mut u16,
    stack: *mut u16,
}

impl Reported {
    fn new() -> Self {
        let null = core::ptr::null_mut();
        Reported { kind: null, message: null, text: null, stack: null }
    }

    /// The exception's type and message; `head` and the stack trace come
    /// from [`Reported::describe`].
    fn error(&self) -> crate::unity_libs::BootError {
        let kind: &'static str = Box::leak(text(self.kind).unwrap_or_default().into_boxed_str());
        crate::unity_libs::BootError::new(kind, text(self.message).unwrap_or_default())
    }

    /// Fills `error` from `ToString()` and `StackTrace`: the stack trace
    /// is cut after the frame starting with `marker` (the original's own
    /// frame, or the API it called) and continued with `outer` (the shadow
    /// stack in place of the shim's service frame).
    fn describe(&self, error: &mut crate::unity_libs::BootError, marker: &str, outer: Option<String>) {
        let stack = text(self.stack).unwrap_or_default();
        let full = text(self.text).unwrap_or_default();
        // `ToString()` is the head, then "\r\n" and `StackTrace` when there is one.
        let suffix = format!("\r\n{stack}");
        let head = if !stack.is_empty() && full.ends_with(&suffix) { &full[..full.len() - suffix.len()] } else { full.as_str() };
        error.head = Some(head.to_string());
        error.stack_trace = managed_stack(&stack, marker, outer);
        error.pending = false;
    }
}

/// A NUL-terminated UTF-16 string from the shim, `None` for null.
fn text(p: *mut u16) -> Option<String> {
    // SAFETY: the shim returns null or a NUL-terminated UTF-16 string.
    if p.is_null() { None } else { Some(unsafe { win::wide_ptr_to_string(p) }) }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    fn GetLastError() -> u32;
    fn FormatMessageW(flags: u32, source: *const core::ffi::c_void, id: u32, lang: u32, buf: *mut u16, size: u32, args: *mut core::ffi::c_void)
    -> u32;
}

/// `PathInternal.EnsureExtendedPrefixIfNeeded`: `\\?\` (or `\\?\UNC\`) for
/// paths of `MAX_PATH` characters or more.
fn extended(path: &Path) -> Vec<u16> {
    let s = path.to_string_lossy();
    let prefixed = if s.encode_utf16().count() < 260 || s.starts_with("\\\\?\\") || s.starts_with("\\\\.\\") {
        s.into_owned()
    } else if let Some(rest) = s.strip_prefix("\\\\") {
        format!("\\\\?\\UNC\\{rest}")
    } else {
        format!("\\\\?\\{s}")
    };
    win::wide(&prefixed)
}

/// `Interop.Kernel32.MoveFile(source, destination, overwrite: true)`:
/// `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)`, `Err`
/// with `GetLastError()`.
pub fn native_move(from: &Path, to: &Path) -> Result<(), u32> {
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_COPY_ALLOWED: u32 = 0x2;
    let (f, t) = (extended(from), extended(to));
    // SAFETY: both strings are NUL-terminated and outlive the call.
    if unsafe { MoveFileExW(f.as_ptr(), t.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED) } != 0 {
        return Ok(());
    }
    // SAFETY: no preconditions.
    Err(unsafe { GetLastError() })
}

/// `Marshal.GetPInvokeErrorMessage(code)`: `FormatMessageW(FROM_SYSTEM |
/// IGNORE_INSERTS)` with trailing white space trimmed, or "Unknown error
/// (0x…)".
pub fn native_message(code: u32) -> String {
    const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x200;
    const FORMAT_MESSAGE_FROM_SYSTEM: u32 = 0x1000;
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` is writable for its length; no source or arguments.
    let n = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            core::ptr::null(),
            code,
            0,
            buf.as_mut_ptr(),
            buf.len() as u32,
            core::ptr::null_mut(),
        )
    };
    if n == 0 {
        return format!("Unknown error (0x{code:x})");
    }
    String::from_utf16_lossy(&buf[..n as usize]).trim_end().to_string()
}

/// The frame the original's download exceptions are cut after.
const DOWNLOAD_FRAME: &str = "at BepInEx.MetadataBootstrap.UnityBaseLibraries.Download(";

/// A managed stack trace up to and including the line starting with
/// `marker`, followed by `outer`; `outer` alone when the marker is missing.
fn managed_stack(managed: &str, marker: &str, outer: Option<String>) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    let mut found = false;
    for line in managed.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        out.push(line);
        if line.trim_start().starts_with(marker) {
            found = true;
            break;
        }
    }
    if !found {
        return outer;
    }
    let mut s = out.join("\r\n");
    if let Some(o) = outer {
        s.push_str("\r\n");
        s.push_str(&o);
    }
    Some(s)
}

impl NativePlatform {
    /// `core_directory` is the folder of the target assembly (`BepInEx\core`).
    pub fn new(core_directory: &Path) -> Self {
        NativePlatform {
            started: Instant::now(),
            log_path: managed_boot::log_path(core_directory),
            managed: Managed::default(),
            console: std::cell::RefCell::new(None),
        }
    }

    /// The standard-error line kept for the shim (see `stderr_line`).
    pub fn take_console_line(&self) -> Option<String> {
        self.console.borrow_mut().take()
    }

    /// Uses the shim's services.
    pub fn with_managed(mut self, managed: Managed) -> Self {
        self.managed = managed;
        self
    }
}

static LOAD_BY_NAME: AtomicUsize = AtomicUsize::new(0);

/// `Assembly.Load(name)` through the shim (`carx_il2cpp::frames::load`).
fn load_by_name(name: &str) {
    let f = LOAD_BY_NAME.load(Ordering::Acquire);
    if f == 0 {
        return;
    }
    // SAFETY: `f` is the shim's non-zero [UnmanagedCallersOnly] pointer.
    let f = unsafe { core::mem::transmute::<usize, LoadByNameFn>(f) };
    let w = win::wide(name);
    // SAFETY: `w` is NUL-terminated and outlives the call.
    unsafe { f(w.as_ptr()) };
}

/// Routes `carx_il2cpp::frames::load` to the shim's `LoadAssemblyByName`
/// (`0` detaches it).
pub fn attach_assembly_loader(load_by_name_fn: usize) {
    LOAD_BY_NAME.store(load_by_name_fn, Ordering::Release);
    carx_il2cpp::frames::set_assembly_loader((load_by_name_fn != 0).then_some(load_by_name as fn(&str)));
}

/// Calls the shim's `Assembly.LoadFrom` for `path`.
fn managed_load_from(f: usize, path: &Path) -> Result<(), crate::unity_libs::BootError> {
    // SAFETY: `f` is the non-zero [UnmanagedCallersOnly] pointer the shim
    // passed to `bootstrap_api`; fn pointer and usize have the same size.
    let f = unsafe { core::mem::transmute::<usize, LoadFromFn>(f) };
    let w = win::wide(&path.to_string_lossy());
    let mut r = Reported::new();
    // SAFETY: `w` is NUL-terminated and outlives the call; the out-pointers are valid.
    if unsafe { f(w.as_ptr(), &mut r.kind, &mut r.message, &mut r.text, &mut r.stack) } == 0 {
        return Ok(());
    }
    // Caught in Entrypoint.Start: RunDecoder, Prepare, Start follow the runtime's frames.
    let mut error = r.error();
    r.describe(&mut error, "at System.Reflection.Assembly.LoadFrom(", carx_il2cpp::frames::trace(&[]));
    Err(error)
}

/// Calls the shim's `Download(client, uri)` for `url`.
fn managed_download(m: &Managed, url: &str) -> Result<Option<Vec<u8>>, DownloadError> {
    // SAFETY: non-zero [UnmanagedCallersOnly] pointers from the shim.
    let (download, copy) =
        unsafe { (core::mem::transmute::<usize, DownloadFn>(m.download), core::mem::transmute::<usize, CopyFn>(m.copy)) };
    let w = win::wide(url);
    let mut length = 0i32;
    let mut caught = 0i32;
    let mut r = Reported::new();
    // SAFETY: `w` is NUL-terminated and outlives the call; the out-pointers are valid.
    let status = unsafe { download(w.as_ptr(), &mut length, &mut r.kind, &mut r.message, &mut caught) };
    match status {
        0 => {
            let mut bytes = vec![0u8; usize::try_from(length).unwrap_or(0)];
            // SAFETY: `bytes` holds exactly the `length` bytes the shim copies.
            unsafe { copy(bytes.as_mut_ptr()) };
            Ok(Some(bytes))
        }
        2 => Ok(None),
        _ => {
            use carx_il2cpp::frames;
            let caught = caught != 0;
            // The lambda and Prepare (where the filter catches it), or on to Start.
            let outer = if caught { frames::trace_until(&[], frames::UBL_PREPARE) } else { frames::trace(&[]) };
            let mut error = r.error();
            error.stack_trace = outer;
            error.pending = true;
            Err(DownloadError::Exception { error, caught })
        }
    }
}

/// The message of the .NET exception for a failed download.
pub fn download_error_message(e: HttpError) -> String {
    match e {
        HttpError::Status(code, reason) => format!("Response status code does not indicate success: {code} ({reason})."),
        HttpError::TooLarge => "Unity library archive exceeds the download limit.".to_string(),
        // Measured on .NET 6.0.7 with the original Download: a stall in the TCP
        // connect, the proxy CONNECT or the TLS handshake.
        HttpError::ConnectTimeout => "A task was canceled.".to_string(),
        HttpError::Timeout => {
            // The per-download token and HttpClient.Timeout are both 15 s; .NET
            // reports the token's cancellation.
            "The operation was canceled.".to_string()
        }
        HttpError::Canceled => "The operation was canceled.".to_string(),
        HttpError::Transport(m) => m,
    }
}

impl Host for NativePlatform {
    fn fetch(&mut self, url: &str) -> Result<Option<Vec<u8>>, DownloadError> {
        if self.managed.download != 0 && self.managed.copy != 0 {
            return managed_download(&self.managed, url);
        }
        sysapi::http_get(url, REQUEST_TIMEOUT, MAXIMUM_ARCHIVE_BYTES).map_err(|e| DownloadError::Message(download_error_message(e)))
    }

    fn describe(&mut self, error: &mut crate::unity_libs::BootError) {
        if !error.pending || self.managed.describe == 0 {
            return;
        }
        // SAFETY: the shim's non-zero [UnmanagedCallersOnly] pointer.
        let f = unsafe { core::mem::transmute::<usize, DescribeFn>(self.managed.describe) };
        let mut r = Reported::new();
        // SAFETY: valid out-pointers.
        unsafe { f(&mut r.text, &mut r.stack) };
        let outer = error.stack_trace.take();
        r.describe(error, DOWNLOAD_FRAME, outer);
    }

    fn http_client(&mut self, open: bool) {
        if self.managed.http_client != 0 {
            // SAFETY: the shim's non-zero [UnmanagedCallersOnly] pointer.
            let f = unsafe { core::mem::transmute::<usize, HttpClientFn>(self.managed.http_client) };
            // SAFETY: plain integer argument.
            unsafe { f(i32::from(open)) };
        }
    }

    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    fn log(&mut self, message: &str) -> io::Result<()> {
        managed_boot::append_log(&self.log_path, &sysapi::now_round_trip(), message)
    }

    fn command_line_args(&self) -> Vec<String> {
        // SAFETY: GetCommandLineW returns this process's NUL-terminated
        // command line (coreclr's view, never the loader's rewrite).
        let cmd = unsafe { win::wide_ptr_to_string(win::original_command_line_w()) };
        win::command_line_to_argv(&cmd)
    }
}

impl Platform for NativePlatform {
    fn timestamp(&self) -> String {
        sysapi::now_round_trip()
    }

    fn product_version(&self, path: &Path) -> Result<Option<String>, String> {
        sysapi::product_version(&path.to_string_lossy())
    }

    fn env(&self, name: &str) -> Option<String> {
        win::env_get(name)
    }

    fn current_dir(&self) -> PathBuf {
        PathBuf::from(win::current_dir().unwrap_or_default())
    }

    fn stderr_line(&self, line: &str) {
        if self.managed.load_by_name != 0 {
            *self.console.borrow_mut() = Some(line.to_string());
        } else {
            win::write_handle(win::std_error_handle(), format!("{line}\r\n").as_bytes());
        }
    }

    fn assembly_loader(&self) -> Option<Box<crate::metadata::LoadFrom<'static>>> {
        let f = self.managed.load_from;
        (f != 0).then(|| Box::new(move |path: &Path| managed_load_from(f, path)) as Box<crate::metadata::LoadFrom<'static>>)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_errors_use_the_dotnet_messages() {
        assert_eq!(
            download_error_message(HttpError::Status(503, "Service Unavailable".into())),
            "Response status code does not indicate success: 503 (Service Unavailable)."
        );
        assert_eq!(download_error_message(HttpError::TooLarge), "Unity library archive exceeds the download limit.");
        assert_eq!(
            download_error_message(HttpError::Timeout),
            "The operation was canceled."
        );
        assert_eq!(download_error_message(HttpError::Canceled), "The operation was canceled.");
        assert_eq!(download_error_message(HttpError::ConnectTimeout), "A task was canceled.");
        assert_eq!(download_error_message(HttpError::Transport("x".into())), "x");
    }

    unsafe extern "system" fn fake_load_from(
        path: *const u16,
        kind: *mut *mut u16,
        message: *mut *mut u16,
        text: *mut *mut u16,
        stack: *mut *mut u16,
    ) -> i32 {
        // SAFETY: test caller passes a NUL-terminated path and valid out-pointers.
        let p = unsafe { win::wide_ptr_to_string(path) };
        if p.ends_with("good.dll") {
            return 0;
        }
        let leak = |s: &str| Box::leak(win::wide(s).into_boxed_slice()).as_mut_ptr();
        // SAFETY: valid out-pointers.
        unsafe {
            let st = "   at System.Runtime.Loader.AssemblyLoadContext.LoadFromAssemblyPath(String assemblyPath)\r\n   at System.Reflection.Assembly.LoadFrom(String assemblyFile)\r\n   at BepInEx.MetadataBootstrap.Bootstrap.LoadAssemblyForLoader(Char* path, Char** typeName, Char** message, Char** text, Char** stackTrace)";
            *kind = leak("System.BadImageFormatException");
            *message = leak("Bad IL format.");
            *text = if p.ends_with("named.dll") {
                leak(&format!("System.BadImageFormatException: Bad IL format.\r\nFile name: '{p}'\r\n{st}"))
            } else {
                leak(&format!("System.BadImageFormatException: Bad IL format.\r\n{st}"))
            };
            *stack = leak(st);
        }
        1
    }

    #[test]
    fn managed_load_from_builds_the_exception() {
        let _start = carx_il2cpp::frames::enter(carx_il2cpp::frames::START);
        let _prepare = carx_il2cpp::frames::enter(carx_il2cpp::frames::PREPARE);
        let _run = carx_il2cpp::frames::enter(carx_il2cpp::frames::RUN_DECODER);
        let p = NativePlatform::new(Path::new("C:\\G\\BepInEx\\core"))
            .with_managed(Managed { load_from: fake_load_from as *const () as usize, ..Managed::default() });
        let load = p.assembly_loader().unwrap();
        assert_eq!(load(Path::new("C:\\x\\good.dll")), Ok(()));
        let e = load(Path::new("C:\\x\\bad.dll")).unwrap_err();
        assert_eq!((e.kind, e.message.as_str()), ("System.BadImageFormatException", "Bad IL format."));
        let e = load(Path::new("C:\\x\\named.dll")).unwrap_err();
        assert_eq!(
            e.to_string(),
            "System.BadImageFormatException: Bad IL format.\r\nFile name: 'C:\\x\\named.dll'\r\n   at System.Runtime.Loader.AssemblyLoadContext.LoadFromAssemblyPath(String assemblyPath)\r\n   at System.Reflection.Assembly.LoadFrom(String assemblyFile)\r\n   at BepInEx.MetadataBootstrap.Bootstrap.RunDecoder(BootstrapContext context, String temporaryOutput, String logPath)\r\n   at BepInEx.MetadataBootstrap.Bootstrap.Prepare(BootstrapContext context, String logPath, Action`3 decode)\r\n   at Doorstop.Entrypoint.Start()"
        );
        assert!(NativePlatform::new(Path::new("C:\\G")).assembly_loader().is_none());
    }

    #[test]
    fn managed_traces_are_cut_at_the_original_frame() {
        let managed = "   at X.Y()\r\n   at BepInEx.MetadataBootstrap.UnityBaseLibraries.Download(HttpClient client, Uri uri)\r\n   at BepInEx.MetadataBootstrap.Bootstrap.DownloadForLoader(Char* url)";
        assert_eq!(
            managed_stack(managed, DOWNLOAD_FRAME, Some("   at Outer()".into())).unwrap(),
            "   at X.Y()\r\n   at BepInEx.MetadataBootstrap.UnityBaseLibraries.Download(HttpClient client, Uri uri)\r\n   at Outer()"
        );
        assert_eq!(managed_stack("   at X.Y()", DOWNLOAD_FRAME, Some("   at Outer()".into())).unwrap(), "   at Outer()");
    }

    #[test]
    fn moves_use_movefileex_semantics() {
        let dir = std::env::temp_dir().join(format!("carx-move-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::write(dir.join("a"), b"1").unwrap();
        std::fs::write(dir.join("b"), b"2").unwrap();
        assert_eq!(native_move(&dir.join("a"), &dir.join("b")), Ok(()));
        assert_eq!(std::fs::read(dir.join("b")).unwrap(), b"1");
        std::fs::write(dir.join("a"), b"1").unwrap();
        assert_eq!(native_move(&dir.join("a"), &dir.join("d")), Err(5)); // ERROR_ACCESS_DENIED
        assert_eq!(native_move(&dir.join("a"), &dir.join("x").join("y")), Err(3)); // ERROR_PATH_NOT_FOUND
        assert!(!native_message(5).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_goes_next_to_core() {
        let p = NativePlatform::new(Path::new("C:\\G\\BepInEx\\core"));
        assert_eq!(p.log_path, Path::new("C:\\G\\BepInEx").join("metadata-bootstrap.log"));
    }
}
