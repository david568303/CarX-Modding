//! `DllMain`: the startup order of `DllEntry` in `src/windows/entrypoint.c`.
//!
//! In C order:
//!
//! * `DLL_PROCESS_DETACH`: clears `DOORSTOP_DISABLE`.
//! * `DLL_PROCESS_ATTACH`: `fix_cwd`, load the original DLL (`proxy::load`),
//!   read the config (`Config::load`), clear inherited `DOORSTOP_INITIALIZED`
//!   and `DOORSTOP_DISABLE` when `ignore_disable_switch` is set, decide
//!   (`bootstrap::decide`), then `inject`.
//! * `inject` publishes the IL2CPP state, prepares the boot.config and
//!   command-line rewrites (`hooks::prepare`), and installs the IAT hooks in
//!   C order (`inject::install`). It sets `DOORSTOP_DISABLE=TRUE` only if all
//!   hooks succeed.
//!
//! Not ported: the CoreCLR `GetProcAddress` resolver (`iat_hook` on
//! `coreclr.dll`), and the Mono path. See the module docs of `il2cpp.rs`.

use core::ffi::c_void;
use std::path::Path;

use super::{hooks, il2cpp, inject, proxy, win};
use crate::bootstrap::{decide, Decision};
use crate::config::Config;
use crate::metadata;
use crate::winpath::{file_name, folder_name, full_path};

const DLL_PROCESS_ATTACH: u32 = 1;
const DLL_PROCESS_DETACH: u32 = 0;

/// `DllMain`. Returns `TRUE` (1) on every path, as the C `DllEntry` does.
///
/// The loader holds the loader lock during this call. This function creates
/// no threads and waits on none. Its Win32 calls are the wrappers in `win`,
/// each with its own `SAFETY` note.
#[unsafe(no_mangle)]
pub extern "system" fn DllMain(hinst: *mut c_void, reason: u32, _reserved: *mut c_void) -> i32 {
    match reason {
        DLL_PROCESS_DETACH => {
            // C: SetEnvironmentVariableW(L"DOORSTOP_DISABLE", NULL).
            win::env_set("DOORSTOP_DISABLE", None);
        }
        DLL_PROCESS_ATTACH => attach(hinst),
        _ => {}
    }
    1
}

fn attach(hinst: *mut c_void) {
    let self_path = match win::module_file_name(hinst) {
        Some(p) => p,
        None => return,
    };

    // C: fix_cwd() runs first. It moves the working directory to the game
    // folder so relative paths (the proxy's _alt.dll, doorstop_config.ini)
    // resolve against the executable's directory.
    let exe_path = win::module_file_name(core::ptr::null_mut()).unwrap_or_default();
    let app_dir = folder_name(&exe_path);
    // L1: an empty app_dir means the executable path is unknown. Refuse to
    // continue rather than run with the wrong working directory.
    if app_dir.is_empty() {
        return;
    }
    let working_dir = win::current_dir().unwrap_or_default();
    if !crate::winpath::eq_ci(&app_dir, &working_dir) {
        win::set_current_dir(&app_dir);
    }
    let cwd = win::current_dir().unwrap_or(app_dir.clone());
    // The Doorstop log goes to the game folder, as the C logger does after
    // fix_cwd. It is only written when the `verbose` feature is on.
    trace_path_init(&cwd);

    // C: load_proxy(paths->doorstop_filename) runs before load_config().
    // A missing original is fatal, as ASSERT_F in the C code: show the error
    // and exit the process.
    if !proxy::load(&self_path, &cwd) {
        win::message_box(
            &format!("Unable to load original {}.dll!", file_name(&self_path, false)),
            "Doorstop: Fatal",
        );
        win::exit_process(1);
    }

    let ini_path = full_path(&cwd, "doorstop_config.ini");
    // Raw bytes, decoded by `Ini::parse_bytes` (UTF-16 LE with BOM, UTF-8 with
    // or without BOM). No lossy UTF-8 read.
    let ini_bytes = if win::file_exists(&ini_path) { read_bytes(&ini_path) } else { None };
    let args = crate::cmdline::split_args(&win::command_line());
    let disable = win::env_get("DOORSTOP_DISABLE");

    let config = Config::load_bytes(&cwd, ini_bytes.as_deref(), &args, disable.as_deref());

    if config.ignore_disabled_env {
        // C: clears inherited DOORSTOP_INITIALIZED / DOORSTOP_DISABLE.
        win::env_set("DOORSTOP_INITIALIZED", None);
        win::env_set("DOORSTOP_DISABLE", None);
    }

    // C: a missing target assembly sets enabled = FALSE. `decide` does this.
    let target_exists = config.target_assembly.as_deref().is_some_and(win::file_exists);
    match decide(&config, target_exists) {
        Decision::Disabled(_) => {}
        Decision::Inject => {
            // C: Entrypoint prepares metadata before BepInEx starts. On failure
            // the plugin loader is not started, so the hooks are not installed.
            if prepare_metadata(&exe_path, &self_path) {
                inject(&config, &cwd, &exe_path);
            }
        }
    }
}

/// Runs `metadata::prepare` before `inject`. Returns `false` if preparation
/// failed; the failure is logged and the loader is not started, as in
/// `Entrypoint.cs`.
fn prepare_metadata(exe_path: &str, self_path: &str) -> bool {
    // Layout from the C# tests and BootstrapContext: <game>\BepInEx is the
    // root and <game>\BepInEx\core holds the bootstrap and Iced.dll.
    let game_dir = folder_name(exe_path);
    if game_dir.is_empty() {
        return false;
    }
    let bepinex_root = format!("{game_dir}\\BepInEx");
    let paths = metadata::paths_for(
        Path::new(&game_dir),
        &file_name(exe_path, false),
        win::env_get("BEPINEX_GAME_ASSEMBLY_PATH").as_deref(),
        Path::new(self_path),
        Path::new(&bepinex_root),
    );
    match metadata::prepare(&paths) {
        Ok(metadata::Prepared::Cached) => {
            super::trace(crate::log::Level::Info, "metadata: validated the cache against all input and output fingerprints");
            true
        }
        Ok(metadata::Prepared::Published) => {
            super::trace(crate::log::Level::Info, "metadata: published a validated metadata cache");
            true
        }
        Err(e) => {
            super::trace(
                crate::log::Level::Error,
                &format!("metadata preparation failed; the plugin loader was not started. {e}"),
            );
            false
        }
    }
}

/// `inject(paths)` in C, after the `enabled` check. Order as in C:
///
/// 1. `redirect_output_log` (the command line is rewritten before the hooks
///    that read it are installed). `hooks::prepare` builds it.
/// 2. The IAT hooks (`inject.rs`), then `DOORSTOP_DISABLE=TRUE` if all of
///    them succeeded.
///
/// The IL2CPP state is published before any hook is installed, so the
/// `GetProcAddress` detour never sees an unpublished configuration.
fn inject(config: &Config, cwd: &str, exe_path: &str) {
    let app_dir = folder_name(exe_path);
    let exe_stem = file_name(exe_path, false);
    let working_dir = win::current_dir().unwrap_or_else(|| cwd.to_string());

    // C: `DoorstopPaths` and the globals are set before any hook runs.
    il2cpp::publish(config.clone(), exe_path.to_string());

    let plan = hooks::Plan {
        config,
        working_dir: &working_dir,
        exe_stem: &exe_stem,
        app_dir: &app_dir,
    };
    // C: stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE), read before the hooks.
    hooks::set_stdout_handle(win::std_output_handle());

    let boot_config_on = hooks::prepare(&plan).boot_config;
    match inject::install(boot_config_on, config.clr_runtime_coreclr_path.as_deref()) {
        inject::Outcome::Installed => {
            super::trace(crate::log::Level::Info, "inject: all hooks installed, DOORSTOP_DISABLE set");
        }
        inject::Outcome::Failed => {
            super::trace(crate::log::Level::Error, "inject: install failed, DOORSTOP_DISABLE not set");
        }
    }
}

/// Points the Doorstop log at `dir` (`doorstop_<tick>.log`). Tick is read once.
fn trace_path_init(dir: &str) {
    // Without the `verbose` feature no log file is created or touched.
    if !crate::log::ENABLED {
        return;
    }
    let path = crate::log::log_file_path(std::path::Path::new(dir), win::tick_count());
    let _ = crate::log::create_log(&path);
    super::set_log_path(path);
}

/// Reads a file's raw bytes. `None` if the read fails. The bytes are decoded
/// by `Ini::parse_bytes`, so no encoding is assumed here.
fn read_bytes(path: &str) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}
