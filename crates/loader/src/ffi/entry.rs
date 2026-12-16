//! `DllMain`: `DllEntry` of `src/windows/entrypoint.c`, in the same order.
//!
//! * `DLL_PROCESS_DETACH`: clears `DOORSTOP_DISABLE`.
//! * `DLL_PROCESS_ATTACH`: `fix_cwd`, `init_logger`, `paths_init`,
//!   `stdout_handle`, `load_proxy`, `load_config`, the
//!   `ignore_disable_switch` clear, `redirect_output_log`, the target check,
//!   then `inject`. Nothing returns early: like the release C build, a
//!   missing original DLL or a failed Win32 query does not stop startup.
//!
//! Metadata preparation does not run here; it runs inside
//! `il2cpp_doorstop_bootstrap` (`ffi::il2cpp`), where the C# bootstrap ran.

use core::ffi::c_void;

use super::clog::{self, clog, Arg};
use super::{hooks, il2cpp, inject, proxy, win};
use crate::bootstrap::{c_file_name, c_folder_name};
use crate::config::Config;

const DLL_PROCESS_ATTACH: u32 = 1;
const DLL_PROCESS_DETACH: u32 = 0;

/// `DllMain`. Returns `TRUE` (1) on every path, as `DllEntry` does.
#[unsafe(no_mangle)]
pub extern "system" fn DllMain(hinst: *mut c_void, reason: u32, _reserved: *mut c_void) -> i32 {
    if reason == DLL_PROCESS_DETACH {
        win::env_set("DOORSTOP_DISABLE", None);
    }
    if reason != DLL_PROCESS_ATTACH {
        return 1;
    }
    attach(hinst);
    1
}

/// `fix_cwd`: moves the working directory to the executable's folder when
/// `lstrcmpiW` says they differ. Returns whether it changed.
fn fix_cwd() -> bool {
    let app_path = win::module_file_name(core::ptr::null_mut()).unwrap_or_default();
    let app_dir = c_folder_name(&app_path);
    let working_dir = win::current_dir().unwrap_or_default();
    if !win::strcmpi_eq(&app_dir, &working_dir) {
        win::set_current_dir(&app_dir);
        return true;
    }
    false
}

fn attach(hinst: *mut c_void) {
    let fixed_cwd = fix_cwd();
    clog::init_logger();

    // paths_init.
    let app_path = win::module_file_name(core::ptr::null_mut()).unwrap_or_default();
    let app_dir = c_folder_name(&app_path);
    let working_dir = win::current_dir().unwrap_or_default();
    let doorstop_path = win::module_file_name(hinst).unwrap_or_default();
    let doorstop_filename = c_file_name(&doorstop_path, false);
    clog!("Doorstop started!");
    clog!("Executable path: %s", Arg::W(&app_path));
    clog!("Application dir: %s", Arg::W(&app_dir));
    clog!("Working dir: %s", Arg::W(&working_dir));
    clog!("Doorstop library path: %s", Arg::W(&doorstop_path));
    clog!("Doorstop library name: %s", Arg::W(&doorstop_filename));
    if fixed_cwd {
        clog!("WARN: Working directory was not the same as app directory, fixed it automatically.\n");
    }

    let stdout_handle = win::std_output_handle();
    hooks::set_stdout_handle(stdout_handle);
    if cfg!(feature = "verbose") {
        clog!("Standard output handle at %p", Arg::U(stdout_handle as usize));
        let handle_path = win::final_path_name(stdout_handle);
        clog!("Standard output handle path: %s", Arg::W(&handle_path));
    }

    proxy::load(&doorstop_filename);
    clog!("Proxy loaded");

    let mut config = load_config(&working_dir);
    clog::replay_load_config(config.ignore_disabled_env);
    clog!("Config loaded");
    if config.ignore_disabled_env {
        win::env_set("DOORSTOP_INITIALIZED", None);
        win::env_set("DOORSTOP_DISABLE", None);
        clog!("Cleared inherited DOORSTOP_INITIALIZED / DOORSTOP_DISABLE");
    }

    if config.redirect_output_log {
        hooks::redirect_output_log(&app_dir);
    }

    if !config.target_assembly.as_deref().is_some_and(win::file_exists) {
        clog!("Could not find target assembly!");
        config.enabled = false;
    }

    il2cpp::publish(config.clone(), doorstop_path);
    inject::inject(&config);
}

/// `load_config()`: `doorstop_config.ini` in the current directory, the
/// command line, and `DOORSTOP_DISABLE`, through `crate::config`.
///
/// `DOORSTOP_DISABLE` is read as `getenv` does: any set variable, even an
/// empty one, counts. The value itself is never used by C, so a set variable
/// is passed on as a non-empty marker.
fn load_config(cwd: &str) -> Config {
    let ini_bytes = if win::file_exists("doorstop_config.ini") {
        std::fs::read(win::full_path_name("doorstop_config.ini")).ok()
    } else {
        None
    };
    let args = crate::cmdline::split_args(&win::command_line());
    let disable = win::env_get("DOORSTOP_DISABLE").map(|_| "TRUE");
    Config::load_bytes(cwd, ini_bytes.as_deref(), &args, disable)
}
