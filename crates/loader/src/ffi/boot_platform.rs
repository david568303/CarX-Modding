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
use std::time::{Duration, Instant};

use super::sysapi::{self, HttpError};
use super::win;
use crate::managed_boot::{self, Platform};
use crate::unity_libs::{DownloadError, Host, MAXIMUM_ARCHIVE_BYTES, REQUEST_TIMEOUT};

/// The platform for one bootstrap run.
pub struct NativePlatform {
    started: Instant,
    log_path: PathBuf,
    /// The shim's `LoadAssemblyForLoader` (`[UnmanagedCallersOnly]`), if any.
    load_from: usize,
}

/// `int LoadAssemblyForLoader(char* path, char** typeName, char** message,
/// char** fileName, char** stackTrace)` in the generated
/// `BepInEx.MetadataBootstrap.dll`.
type LoadFromFn = unsafe extern "system" fn(*const u16, *mut *mut u16, *mut *mut u16, *mut *mut u16, *mut *mut u16) -> i32;

/// The frames of the original's `Bootstrap.RunDecoder` call chain below
/// `Assembly.LoadFrom` (`Bootstrap.cs`, `Entrypoint.cs`).
const RUN_DECODER_FRAMES: &str = "   at BepInEx.MetadataBootstrap.Bootstrap.RunDecoder(BootstrapContext context, String temporaryOutput, String logPath)\r\n   at BepInEx.MetadataBootstrap.Bootstrap.Prepare(BootstrapContext context, String logPath, Action`3 decode)\r\n   at Doorstop.Entrypoint.Start()";

/// The original's stack trace for a failed `Assembly.LoadFrom` in
/// `RunDecoder`: the runtime's frames up to and including
/// `Assembly.LoadFrom`, as the shim's exception reports them, then the
/// original's own frames in place of the shim's callback.
fn run_decoder_stack(managed: &str) -> Option<String> {
    let marker = "at System.Reflection.Assembly.LoadFrom(";
    let mut out = Vec::new();
    for line in managed.split("\r\n") {
        out.push(line);
        if line.trim_start().starts_with(marker) {
            return Some(format!("{}\r\n{RUN_DECODER_FRAMES}", out.join("\r\n")));
        }
    }
    None
}

impl NativePlatform {
    /// `core_directory` is the folder of the target assembly (`BepInEx\core`).
    pub fn new(core_directory: &Path) -> Self {
        NativePlatform { started: Instant::now(), log_path: managed_boot::log_path(core_directory), load_from: 0 }
    }

    /// Uses the shim's managed `Assembly.LoadFrom` (a function pointer, or 0).
    pub fn with_load_from(mut self, load_from: usize) -> Self {
        self.load_from = load_from;
        self
    }
}

/// Calls the shim's `Assembly.LoadFrom` for `path`. The strings it returns
/// (`Marshal.StringToHGlobalUni`) belong to the loader afterwards; they are
/// read and not freed (one failure per process at most).
fn managed_load_from(f: usize, path: &Path) -> Result<(), crate::unity_libs::BootError> {
    // SAFETY: `f` is the non-zero [UnmanagedCallersOnly] pointer the shim
    // passed to `bootstrap_api`; fn pointer and usize have the same size.
    let f = unsafe { core::mem::transmute::<usize, LoadFromFn>(f) };
    let w = win::wide(&path.to_string_lossy());
    let (mut kind, mut message, mut file, mut stack) =
        (core::ptr::null_mut(), core::ptr::null_mut(), core::ptr::null_mut(), core::ptr::null_mut());
    // SAFETY: `w` is NUL-terminated and outlives the call; the four
    // out-pointers are valid.
    if unsafe { f(w.as_ptr(), &mut kind, &mut message, &mut file, &mut stack) } == 0 {
        return Ok(());
    }
    // SAFETY: each pointer is null or a NUL-terminated UTF-16 string.
    let text = |p: *mut u16| if p.is_null() { None } else { Some(unsafe { win::wide_ptr_to_string(p) }) };
    let kind: &'static str = Box::leak(text(kind).unwrap_or_default().into_boxed_str());
    let mut error = crate::unity_libs::BootError::new(kind, text(message).unwrap_or_default());
    if let Some(name) = text(file) {
        error = error.with_file_name(name);
    }
    if let Some(trace) = text(stack).as_deref().and_then(run_decoder_stack) {
        error = error.with_stack_trace(trace);
    }
    Err(error)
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
        sysapi::http_get(url, REQUEST_TIMEOUT, MAXIMUM_ARCHIVE_BYTES).map_err(|e| DownloadError(download_error_message(e)))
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
        win::write_handle(win::std_error_handle(), format!("{line}\r\n").as_bytes());
    }

    fn assembly_loader(&self) -> Option<Box<crate::metadata::LoadFrom<'static>>> {
        let f = self.load_from;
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
        file: *mut *mut u16,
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
            *kind = leak("System.BadImageFormatException");
            *message = leak("Bad IL format.");
            *file = if p.ends_with("named.dll") { leak(&p) } else { core::ptr::null_mut() };
            *stack = leak("   at System.Runtime.Loader.AssemblyLoadContext.LoadFromAssemblyPath(String assemblyPath)\r\n   at System.Reflection.Assembly.LoadFrom(String assemblyFile)\r\n   at BepInEx.MetadataBootstrap.Bootstrap.LoadAssemblyForLoader(Char* path, Char** typeName, Char** message, Char** fileName, Char** stackTrace)");
        }
        1
    }

    #[test]
    fn managed_load_from_builds_the_exception() {
        let p = NativePlatform::new(Path::new("C:\\G\\BepInEx\\core")).with_load_from(fake_load_from as *const () as usize);
        let load = p.assembly_loader().unwrap();
        assert_eq!(load(Path::new("C:\\x\\good.dll")), Ok(()));
        let e = load(Path::new("C:\\x\\bad.dll")).unwrap_err();
        assert_eq!((e.kind, e.message.as_str(), e.file_name.as_deref()), ("System.BadImageFormatException", "Bad IL format.", None));
        let e = load(Path::new("C:\\x\\named.dll")).unwrap_err();
        assert_eq!(e.file_name.as_deref(), Some("C:\\x\\named.dll"));
        assert_eq!(
            e.to_string(),
            "System.BadImageFormatException: Bad IL format.\r\nFile name: 'C:\\x\\named.dll'\r\n   at System.Runtime.Loader.AssemblyLoadContext.LoadFromAssemblyPath(String assemblyPath)\r\n   at System.Reflection.Assembly.LoadFrom(String assemblyFile)\r\n   at BepInEx.MetadataBootstrap.Bootstrap.RunDecoder(BootstrapContext context, String temporaryOutput, String logPath)\r\n   at BepInEx.MetadataBootstrap.Bootstrap.Prepare(BootstrapContext context, String logPath, Action`3 decode)\r\n   at Doorstop.Entrypoint.Start()"
        );
        assert!(NativePlatform::new(Path::new("C:\\G")).assembly_loader().is_none());
    }

    #[test]
    fn log_goes_next_to_core() {
        let p = NativePlatform::new(Path::new("C:\\G\\BepInEx\\core"));
        assert_eq!(p.log_path, Path::new("C:\\G\\BepInEx").join("metadata-bootstrap.log"));
    }
}
