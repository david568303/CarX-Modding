//! Port of the Doorstop logger (`src/Doorstop/src/windows/logger.{c,h}`).
//!
//! The C logger is compiled out unless `VERBOSE` is set. This port mirrors
//! that with the `verbose` Cargo feature (off by default). With the feature
//! off, [`doorstop_log!`] expands to a branch on the constant [`ENABLED`]
//! that is never taken, so the message is type-checked but never formatted,
//! written, or allocated, and no file is touched.
//!
//! The module is split into:
//!
//! * [`format_line`] and [`log_file_name`]/[`log_file_path`]: pure functions
//!   with no I/O. They are always compiled and tested on any host.
//! * [`create_log`] and [`append_line`]: a thin `std::fs` sink that takes
//!   explicit paths. It is plain I/O and contains no `unsafe`.
//! * [`write_message`]: the glue used by the macro. It only exists to keep
//!   the macro short.
//!
//! The C logger writes `doorstop_<GetTickCount in hex>.log` in the current
//! directory. The integrator is expected to run `fix_cwd` first, as the C
//! does, and pass the game directory (or the current directory) to
//! [`log_file_path`].

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// `true` when the crate is built with the `verbose` feature.
pub const ENABLED: bool = cfg!(feature = "verbose");

/// Severity label. The C logger has no levels, so every existing `LOG` call
/// maps to [`Level::Info`]. [`Level::Warn`] and [`Level::Error`] are for the
/// `Failed ...` and `Error ...` messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    /// Fixed-width (5 column) label used in the line prefix.
    pub const fn label(self) -> &'static str {
        match self {
            Level::Info => "INFO ",
            Level::Warn => "WARN ",
            Level::Error => "ERROR",
        }
    }
}

/// Formats one log line, including the trailing `\n`.
///
/// `tick` is the caller-supplied tick count in milliseconds (`GetTickCount`
/// on Windows). It is printed as a decimal field, so the caller controls the
/// time source and tests can use fixed values.
///
/// Output shape: `[{tick:>10}] {LEVEL} {message}\n`.
pub fn format_line(tick: u32, level: Level, message: &str) -> String {
    format!("[{tick:>10}] {} {message}\n", level.label())
}

/// File name the C logger creates: `doorstop_<tick in lowercase hex>.log`.
/// This matches C `wsprintf("doorstop_%lx.log", GetTickCount())`.
pub fn log_file_name(tick: u32) -> String {
    format!("doorstop_{tick:x}.log")
}

/// [`log_file_name`] joined onto `dir`.
pub fn log_file_path(dir: &Path, tick: u32) -> PathBuf {
    dir.join(log_file_name(tick))
}

/// Creates (or truncates) the log file at `path`, as the C
/// `CreateFile(..., CREATE_ALWAYS, ...)` does.
pub fn create_log(path: &Path) -> io::Result<()> {
    File::create(path).map(drop)
}

/// Appends `line` to the file at `path`, creating it if needed.
pub fn append_line(path: &Path, line: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())
}

/// Formats and appends one message. Used by [`doorstop_log!`] only when
/// [`ENABLED`] is true. Errors are ignored, as the C `WriteFile` result is.
pub fn write_message(path: &Path, tick: u32, level: Level, message: &str) {
    let _ = append_line(path, &format_line(tick, level, message));
}

/// Logs a formatted message to `$path` with `$tick` and `$level`.
///
/// `$path` is a `&Path`, `$tick` is a `u32`, and `$level` is a [`Level`].
/// The rest is a `format!` string. With the `verbose` feature off, the whole
/// call compiles to a branch on a `false` constant.
///
/// ```ignore
/// doorstop_log!(&path, tick, Level::Info, "Config loaded: {}", name);
/// ```
#[macro_export]
macro_rules! doorstop_log {
    ($path:expr, $tick:expr, $level:expr, $($arg:tt)+) => {
        if $crate::log::ENABLED {
            $crate::log::write_message($path, $tick, $level, &format!($($arg)+));
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_line_pads_tick_and_appends_newline() {
        assert_eq!(
            format_line(1234, Level::Info, "Config loaded"),
            "[      1234] INFO  Config loaded\n"
        );
    }

    #[test]
    fn format_line_levels_have_equal_width() {
        let info = format_line(0, Level::Info, "x");
        let warn = format_line(0, Level::Warn, "x");
        let err = format_line(0, Level::Error, "x");
        assert_eq!(info, "[         0] INFO  x\n");
        assert_eq!(warn, "[         0] WARN  x\n");
        assert_eq!(err, "[         0] ERROR x\n");
        assert_eq!(info.find('x'), err.find('x'));
    }

    #[test]
    fn format_line_max_tick_and_empty_message() {
        assert_eq!(
            format_line(u32::MAX, Level::Warn, ""),
            "[4294967295] WARN  \n"
        );
    }

    #[test]
    fn format_line_keeps_message_verbatim() {
        let msg = "Got Il2CppFoo at 0x7ff600 %s {} \"q\"";
        assert_eq!(
            format_line(7, Level::Info, msg),
            format!("[         7] INFO  {msg}\n")
        );
    }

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
        assert_eq!(
            log_file_path(&dir, 0xff),
            Path::new("game").join("dir").join("doorstop_ff.log")
        );
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "carx-log-test-{}-{}",
            std::process::id(),
            tag
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sink_creates_truncates_and_appends() {
        let dir = scratch_dir("sink");
        let path = log_file_path(&dir, 0xabc);
        create_log(&path).unwrap();
        append_line(&path, &format_line(1, Level::Info, "first")).unwrap();
        append_line(&path, &format_line(2, Level::Error, "second")).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            "[         1] INFO  first\n[         2] ERROR second\n"
        );
        create_log(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_message_appends_one_line() {
        let dir = scratch_dir("write");
        let path = log_file_path(&dir, 0x10);
        create_log(&path).unwrap();
        write_message(&path, 5, Level::Warn, "Failed to load");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "[         5] WARN  Failed to load\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn macro_matches_feature_state() {
        let dir = scratch_dir("macro");
        let path = log_file_path(&dir, 0x20);
        create_log(&path).unwrap();
        doorstop_log!(&path, 9, Level::Info, "Proxy loaded {}", 1);
        let text = std::fs::read_to_string(&path).unwrap();
        if ENABLED {
            assert_eq!(text, "[         9] INFO  Proxy loaded 1\n");
        } else {
            assert_eq!(text, "");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
