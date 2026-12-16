//! Original-DLL loading for the proxy exports: `load_proxy` in
//! `src/windows/proxy/proxy.h` and the generated `load_functions`.
//!
//! 1. `get_full_path("<name>_alt.dll")` (relative to the current directory,
//!    which `fix_cwd` set to the game folder), loaded with `LoadLibrary`.
//! 2. Otherwise `GetSystemDirectory` + `\<name>.dll`.
//! 3. `ASSERT_F(handle != NULL, ...)`: only a `VERBOSE` build shows the box
//!    and exits. A release build continues with a NULL handle.
//! 4. `load_functions(handle)`: every slot is `GetProcAddress(handle, name)`,
//!    NULL when the export is missing (a call through it faults at 0, as in
//!    C, whose stub jumps through the NULL pointer).
//!
//! `<name>` is `paths->doorstop_filename`: `get_file_name(module path, FALSE)`.

use core::sync::atomic::{AtomicUsize, Ordering};

use super::clog::{clog, Arg};
use super::win;
use crate::proxy_names::{PROXY_COUNT, PROXY_NAMES};

/// Slot `N` holds the address that export `PROXY_NAMES[N]` jumps to
/// (`proxy_<name>` in C). Filled by `load` from `DllMain`.
pub static PROXY_SLOTS: [AtomicUsize; PROXY_COUNT] = [const { AtomicUsize::new(0) }; PROXY_COUNT];

/// `load_proxy(module_name)`.
pub fn load(module_name: &str) {
    let alt_full_path = win::full_path_name(&format!("{module_name}_alt.dll"));
    clog!("Looking for original DLL from %s", Arg::W(&alt_full_path));
    let mut handle = win::load_library(&alt_full_path);

    if handle.is_none() {
        // C: GetSystemDirectory, then '\\' over the NUL, then name + ".dll".
        let sys = win::system_dir().unwrap_or_default();
        let sys_full_path = format!("{sys}\\{module_name}.dll");
        clog!("Looking for original DLL from %s", Arg::W(&sys_full_path));
        handle = win::load_library(&sys_full_path);
    }

    if cfg!(feature = "verbose") && handle.is_none() {
        // ASSERT_F: printf(buff, "Unable to load original %s.dll!\n", ...).
        win::message_box(&format!("Unable to load original {module_name}.dll!\n"), "Doorstop: Fatal");
        win::exit_process(1);
    }

    load_functions(handle.unwrap_or(core::ptr::null_mut()));
}

/// `load_functions(dll)`: `proxy_<name> = GetProcAddress(dll, "<name>")`.
fn load_functions(module: win::Module) {
    for (slot, name) in PROXY_SLOTS.iter().zip(PROXY_NAMES.iter()) {
        let addr = win::proc_address(module, name).unwrap_or(0);
        slot.store(addr, Ordering::Release);
    }
}
