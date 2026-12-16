//! Win32 layer of the loader. Windows only.
//!
//! This is the only module that contains `unsafe`. It holds:
//!
//! * `win`: the `kernel32` imports and safe wrappers around them.
//! * `proxy`: the table of original export addresses and the loader for the
//!   real DLL (`<stem>_alt.dll` next to the game, else `System32\<stem>.dll`).
//! * `proxy_exports`: 87 naked tail-jump stubs generated from `proxylist.txt`.
//! * `entry`: `DllMain`, the Doorstop startup order from `DllEntry` in
//!   `src/windows/entrypoint.c`.
//!
//! Exports are listed in `dll.def`, which `build.rs` passes to the linker.

mod api_map;
mod coreclr_iat;
mod entry;
mod hooks;
mod iat;
mod il2cpp;
mod inject;
mod proxy;
mod proxy_exports;
pub(crate) mod sysapi;
mod win;
pub(crate) mod winconfig;

use std::path::PathBuf;
use std::sync::OnceLock;

use crate::log::Level;

/// The Doorstop log file, set once by `entry` when logging is enabled.
static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Records the log file path. Called once from `DllMain` attach. A later call
/// is ignored.
pub(crate) fn set_log_path(path: PathBuf) {
    let _ = LOG_PATH.set(path);
}

/// Writes one message to the Doorstop log through `log::doorstop_log!`. With
/// the `verbose` feature off this is a no-op (the macro's branch is constant
/// false), so no file is touched.
pub(crate) fn trace(level: Level, msg: &str) {
    if let Some(path) = LOG_PATH.get() {
        let tick = win::tick_count();
        crate::doorstop_log!(path.as_path(), tick, level, "{}", msg);
    }
}
