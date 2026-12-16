//! Pure parts of the Doorstop logger (`src/Doorstop/src/windows/logger.{c,h}`).
//!
//! The C logger is compiled out unless `VERBOSE` is set; the port mirrors
//! that with the `verbose` Cargo feature (off by default). The writer itself
//! (one `CreateFileW` handle, `wsprintfW` formatting with the C format
//! strings, `\n` line ends) is `ffi::clog`, because it needs Win32 calls.
//!
//! [`Level`] is kept for the internal diagnostics of other modules
//! (`ffi::trace`). The C loader has no such messages, so `trace` writes
//! nothing in any build; only the C `LOG` texts reach the log file.

use std::path::{Path, PathBuf};

/// `true` when the crate is built with the `verbose` feature.
pub const ENABLED: bool = cfg!(feature = "verbose");

/// Severity of an internal diagnostic (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

/// File name the C logger creates: `doorstop_<tick in lowercase hex>.log`
/// (`wsprintf("doorstop_%lx.log", GetTickCount())`).
pub fn log_file_name(tick: u32) -> String {
    format!("doorstop_{tick:x}.log")
}

/// [`log_file_name`] joined onto `dir`.
pub fn log_file_path(dir: &Path, tick: u32) -> PathBuf {
    dir.join(log_file_name(tick))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_name_is_lowercase_hex_like_c() {
        assert_eq!(log_file_name(0), "doorstop_0.log");
        assert_eq!(log_file_name(0xdead_beef), "doorstop_deadbeef.log");
        assert_eq!(log_file_name(0x1a2b), "doorstop_1a2b.log");
        assert_eq!(log_file_name(u32::MAX), "doorstop_ffffffff.log");
    }

    #[test]
    fn file_path_joins_directory() {
        let dir = Path::new("game").join("dir");
        assert_eq!(log_file_path(&dir, 0xff), Path::new("game").join("dir").join("doorstop_ff.log"));
    }

    #[test]
    fn enabled_follows_the_feature() {
        assert_eq!(ENABLED, cfg!(feature = "verbose"));
    }
}
