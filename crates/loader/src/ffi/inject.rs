//! `inject()` from `src/windows/entrypoint.c`.
//!
//! In C order, with `ok &= iat_hook(mod, "kernel32.dll", &from, &to)`:
//!
//! 1. `GetProcAddress` and `CloseHandle` in the target module (UnityPlayer,
//!    or the executable when UnityPlayer is not loaded).
//! 2. If `boot_config_override` is set and names an existing file:
//!    `CreateFileW` and `CreateFileA` in the target module.
//! 3. `GetCommandLineW` and `GetCommandLineA` in the executable.
//! 4. The same two in the target module, when it is not the executable.
//!
//! A failed hook does not undo the others; each successful one stays live.
//! `DOORSTOP_DISABLE=TRUE` is set only when all succeeded.

use core::ffi::c_void;

use super::clog::{clog, free_logger, Arg};
use super::{hooks, iat, win};
use crate::bootstrap::c_file_name;
use crate::config::Config;

/// `HOOK_SYS(mod, from, to)`: `iat_hook(mod, "kernel32.dll", &from, &to)`.
fn hook_sys(module: *mut c_void, from: &str, to: usize) -> bool {
    let Some(target) = win::proc_address_in_loader("kernel32.dll", from) else {
        return false;
    };
    // SAFETY: `module` is a loaded module (GetModuleHandle); `iat_hook`
    // reads its import table and rewrites at most one slot, as in C.
    unsafe { iat::iat_hook(module, c"kernel32.dll", target, to) }
}

/// `inject(paths)`.
pub fn inject(config: &Config) {
    if !config.enabled {
        clog!("Doorstop disabled!");
        free_logger();
        return;
    }

    clog!("Doorstop enabled!");
    let mut target_module = win::module_handle_loaded("UnityPlayer").unwrap_or(core::ptr::null_mut());
    let app_module = win::module_handle_exe().unwrap_or(core::ptr::null_mut());

    if target_module.is_null() {
        clog!("No UnityPlayer module found! Using executable as the hook target.\n");
        target_module = app_module;
    }

    clog!("Installing IAT hooks");
    let mut ok = true;

    ok &= hook_sys(target_module, "GetProcAddress", hooks::get_proc_address_detour as *const () as usize);
    ok &= hook_sys(target_module, "CloseHandle", hooks::close_handle_detour as *const () as usize);
    if let Some(over) = config.boot_config_override.as_deref() {
        if win::file_exists(over) {
            let program = win::module_file_name(core::ptr::null_mut()).unwrap_or_default();
            let default = format!(
                "{}\\{}_Data\\boot.config",
                win::current_dir().unwrap_or_default(),
                c_file_name(&program, false)
            );
            hooks::set_boot_config(default, over.to_string());
            ok &= hook_sys(target_module, "CreateFileW", hooks::create_file_w_detour as *const () as usize);
            ok &= hook_sys(target_module, "CreateFileA", hooks::create_file_a_detour as *const () as usize);
        } else {
            clog!("The boot.config file won't be overriden because the provided one does not exist: %s", Arg::W(over));
        }
    }

    ok &= hook_sys(app_module, "GetCommandLineW", hooks::get_command_line_w_detour as *const () as usize);
    ok &= hook_sys(app_module, "GetCommandLineA", hooks::get_command_line_a_detour as *const () as usize);

    // New Unity with a separate UnityPlayer.dll.
    if target_module != app_module {
        ok &= hook_sys(target_module, "GetCommandLineW", hooks::get_command_line_w_detour as *const () as usize);
        ok &= hook_sys(target_module, "GetCommandLineA", hooks::get_command_line_a_detour as *const () as usize);
    }

    if !ok {
        clog!("Failed to install IAT hook!");
        free_logger();
    } else {
        clog!("Hooks installed, marking DOORSTOP_DISALBE = TRUE");
        win::env_set("DOORSTOP_DISABLE", Some("TRUE"));
    }
}
