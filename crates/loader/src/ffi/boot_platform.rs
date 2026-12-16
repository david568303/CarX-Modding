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
}

impl NativePlatform {
    /// `core_directory` is the folder of the target assembly (`BepInEx\core`).
    pub fn new(core_directory: &Path) -> Self {
        NativePlatform { started: Instant::now(), log_path: managed_boot::log_path(core_directory) }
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

    #[test]
    fn log_goes_next_to_core() {
        let p = NativePlatform::new(Path::new("C:\\G\\BepInEx\\core"));
        assert_eq!(p.log_path, Path::new("C:\\G\\BepInEx").join("metadata-bootstrap.log"));
    }
}
