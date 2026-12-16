//! Original-DLL loading for the proxy exports.
//!
//! Mirrors `load_proxy` in `src/windows/proxy/proxy.h`:
//!
//! 1. `<stem>_alt.dll` in the game directory, where `<stem>` is this DLL's own
//!    file name without `.dll` (so `winhttp.dll` looks for `winhttp_alt.dll`).
//! 2. Otherwise `<System32>\<stem>.dll`, loaded by full path.
//!
//! Each export's slot gets the original's address, or the trap stub if the
//! real DLL does not export that name (the DXGI and version names are not in
//! `winhttp.dll`). The export stubs in `proxy_exports.rs` jump through these
//! slots.

use core::sync::atomic::{AtomicUsize, Ordering};

use super::win;
use crate::proxy_names::{PROXY_COUNT, PROXY_NAMES};
use crate::winpath::{file_name, full_path};

// Defined by `global_asm!` in `proxy_exports.rs`. Only its address is taken.
unsafe extern "C" {
    fn doorstop_proxy_missing();
}

/// Slot `N` holds the address that export `PROXY_NAMES[N]` jumps to. Filled
/// by `load` before the loader hands control to any caller.
///
/// Atomics rather than `static mut`: the stubs read these from any thread.
pub static PROXY_SLOTS: [AtomicUsize; PROXY_COUNT] = [const { AtomicUsize::new(0) }; PROXY_COUNT];

/// Finds the original DLL and fills every slot. Returns `false` if neither
/// candidate loads; the caller then reports the fatal error.
///
/// `self_path` is this module's full path. `game_dir` is the directory that
/// `_alt.dll` is searched in (the current directory, which `DllMain` has set
/// to the executable's folder).
pub fn load(self_path: &str, game_dir: &str) -> bool {
    let stem = file_name(self_path, false);

    let alt = full_path(game_dir, &format!("{stem}_alt.dll"));
    if let Some(module) = win::load_library(&alt) {
        fill_slots(module);
        return true;
    }

    let sys_dir = win::system_dir().unwrap_or_default();
    let sys = full_path(&sys_dir, &format!("{stem}.dll"));
    match win::load_library(&sys) {
        Some(module) => {
            fill_slots(module);
            true
        }
        None => false,
    }
}

/// Writes the address of each export of `module` into its slot. Names the
/// module does not export point at the trap stub.
fn fill_slots(module: win::Module) {
    let trap = doorstop_proxy_missing as *const () as usize;
    for (slot, name) in PROXY_SLOTS.iter().zip(PROXY_NAMES.iter()) {
        let addr = win::proc_address(module, name).unwrap_or(trap);
        slot.store(addr, Ordering::Release);
    }
}
