//! `inject()` from `src/windows/entrypoint.c`: installs the IAT hooks in C
//! order and reports whether they all succeeded.
//!
//! The C code hooks, in this order (`HOOK_SYS`):
//!
//! 1. `GetProcAddress` and `CloseHandle` in the target module (UnityPlayer,
//!    or the executable when UnityPlayer is absent).
//! 2. If `boot_config_override` names an existing file: `CreateFileW` and
//!    `CreateFileA` in the target module.
//! 3. `GetCommandLineW` and `GetCommandLineA` in the executable.
//! 4. The same two in the target module, when it is not the executable.
//!
//! 5. The CoreCLR `GetProcAddress` hook (`coreclr_iat`), only if coreclr.dll
//!    is already loaded. In C this is applied by `il2cpp_doorstop_bootstrap`,
//!    which runs later. Here it is tried after the kernel32 hooks succeed.
//!    If coreclr.dll is not loaded, this step is a logged no-op and is not a
//!    failure.
//!
//! If every hook succeeds, the IL2CPP redirect is armed and
//! `DOORSTOP_DISABLE=TRUE` is set. Otherwise every slot written so far is
//! restored, the redirect stays disarmed, and the variable is not set.

use core::ffi::c_void;

use super::coreclr_iat;
use super::hooks;
use super::iat;
use super::il2cpp;
use super::win;
use crate::bootstrap::hooks_installed_env;
use crate::log::Level;
use crate::winpath::file_name;

/// File name of the CoreCLR runtime used when the config does not name one.
const DEFAULT_CORECLR: &str = "coreclr.dll";

/// Outcome of `install`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Every hook is in place. The redirect is armed and the `DOORSTOP_DISABLE`
    /// guard is set.
    Installed,
    /// A hook failed. Every hook written so far was rolled back. The guard is
    /// not set, as in C.
    Failed,
}

/// Installs every hook. Mirrors `inject()` after the `enabled` check.
///
/// `coreclr_path` is `config.clr_runtime_coreclr_path`, if the config sets one.
/// It only selects which loaded module the CoreCLR hook looks for.
///
/// Each hook is attempted even after an earlier failure, as the C code does
/// (`ok &= iat_hook(...)`). If any fails, the slots that were written are
/// restored in reverse order before returning.
pub fn install(boot_config_on: bool, coreclr_path: Option<&str>) -> Outcome {
    let exe = win::module_handle_exe();
    let unity = win::module_handle_loaded("UnityPlayer.dll");
    // C: `target_module` is UnityPlayer when it is loaded, else the exe.
    let target = unity.or(exe);
    let (Some(exe), Some(target)) = (exe, target) else {
        trace(Level::Error, "inject: executable or target module not found; no hooks installed");
        return Outcome::Failed;
    };
    let target_is_exe = target == exe;

    // C order. Each entry is (module, API name, detour address).
    let mut plan: Vec<(*mut c_void, &str, usize)> = Vec::new();
    // C: GetProcAddress and CloseHandle first, in the target module.
    plan.push((target, "GetProcAddress", hooks::get_proc_address_detour as *const () as usize));
    plan.push((target, "CloseHandle", hooks::close_handle_detour as *const () as usize));
    if boot_config_on {
        plan.push((target, "CreateFileW", hooks::create_file_w_detour as *const () as usize));
        plan.push((target, "CreateFileA", hooks::create_file_a_detour as *const () as usize));
    }
    // C: GetCommandLineW/A in the executable, then in UnityPlayer when it is a
    // separate module.
    plan.push((exe, "GetCommandLineW", hooks::get_command_line_w_detour as *const () as usize));
    plan.push((exe, "GetCommandLineA", hooks::get_command_line_a_detour as *const () as usize));
    if !target_is_exe {
        plan.push((target, "GetCommandLineW", hooks::get_command_line_w_detour as *const () as usize));
        plan.push((target, "GetCommandLineA", hooks::get_command_line_a_detour as *const () as usize));
    }

    // Every slot written so far, with the value it held before, for rollback.
    let mut done: Vec<(*mut c_void, iat::Written)> = Vec::new();
    let mut failures = 0usize;
    for (module, func, detour) in plan {
        match hook_kernel32(module, func, detour) {
            Ok(written) => {
                trace(Level::Info, &format!("hooked {func}"));
                done.push((module, written));
            }
            Err(e) => {
                failures += 1;
                trace(Level::Error, &format!("hook {func} failed: {e}"));
            }
        }
    }

    // The CoreCLR hook runs only after the kernel32 hooks have all succeeded,
    // as the spec requires. Its write is recorded in `done`, the same list as
    // the kernel32 hooks, so a failure here rolls it back (H2).
    if failures == 0 {
        match install_coreclr(coreclr_path) {
            CoreclrStep::NotLoaded => {
                trace(
                    Level::Info,
                    "coreclr.dll not loaded at inject time; CoreCLR GetProcAddress hook not installed (no-op)",
                );
            }
            CoreclrStep::Hooked { module, written } => {
                trace(Level::Info, "hooked coreclr GetProcAddress");
                done.push((module, written));
            }
            CoreclrStep::Failed(e) => {
                failures += 1;
                trace(Level::Error, &format!("hook coreclr GetProcAddress failed: {e}"));
            }
        }
    }

    if failures > 0 {
        rollback(&done);
        trace(Level::Error, &format!("install failed: {failures} hook(s) failed; {} slot(s) restored", done.len()));
        return Outcome::Failed;
    }

    // Only a complete install arms the IL2CPP redirect. `il2cpp::bind` refuses
    // until this point.
    il2cpp::arm();
    for (name, value) in hooks_installed_env() {
        win::env_set(name, Some(value));
    }
    trace(Level::Info, "install complete: all IAT hooks in place");
    Outcome::Installed
}

/// Result of the CoreCLR step.
enum CoreclrStep {
    /// coreclr.dll is not loaded in this process yet. Nothing is written.
    NotLoaded,
    /// The coreclr slot was written. `module` is the handle to restore it on.
    Hooked { module: *mut c_void, written: iat::Written },
    /// coreclr.dll is loaded, but the hook could not be installed.
    Failed(iat::IatError),
}

/// Looks up the already-loaded CoreCLR module and installs its hook.
///
/// The module is never loaded here. Loading it is the bootstrap's job. If it is
/// not loaded, the result is `NotLoaded`, which is not a failure.
fn install_coreclr(coreclr_path: Option<&str>) -> CoreclrStep {
    let name = coreclr_path.map_or_else(|| DEFAULT_CORECLR.to_string(), |p| file_name(p, true));
    let Some(module) = win::module_handle_loaded(&name) else {
        return CoreclrStep::NotLoaded;
    };
    // SAFETY: `module` is a live handle from GetModuleHandle for a module that is
    // loaded. DllMain holds the loader lock during `install`, so it cannot be
    // unloaded while the hook is written.
    match unsafe { coreclr_iat::install(module) } {
        Ok(written) => CoreclrStep::Hooked { module, written },
        Err(e) => CoreclrStep::Failed(e),
    }
}

/// Restores the recorded slots in reverse order. Each restore writes back the
/// value the slot held before our write.
fn rollback(done: &[(*mut c_void, iat::Written)]) {
    for (module, written) in done.iter().rev() {
        // SAFETY: `module` is a module handle that `install` resolved and hooked
        // earlier in this call, and it is still loaded (DllMain holds the loader
        // lock). `written.slot_rva` was computed from that module's image, so the
        // 8 bytes are inside it. The verify closure accepts any value, because
        // this restores the value we read before our own write.
        let r = unsafe { iat::write_slot(*module as *mut u8, written.slot_rva, written.previous, |_| Ok(())) };
        if let Err(e) = r {
            trace(Level::Error, &format!("rollback of slot {:#x} failed: {e}", written.slot_rva));
        }
    }
}

/// Hooks `kernel32.dll!func` in `module`. Returns the slot's previous value and
/// its RVA, for rollback.
///
/// Ordering: the original is stored by `hooks::record_original` inside
/// `before_write`, which `hook_import` calls after it has read the slot and
/// verified it, and before the slot is written. A detour therefore never runs
/// before its original is set.
fn hook_kernel32(module: *mut c_void, func: &str, detour: usize) -> Result<iat::Written, iat::IatError> {
    // The expected value is the loader's own kernel32 export. The slot must hold
    // exactly this value before it is overwritten (H1). Import-by-name RVAs never
    // match it.
    let expected = win::proc_address_in_loader("kernel32.dll", func).map(|a| a as u64);
    // SAFETY: `module` is a live module handle from GetModuleHandle, which
    // `install` resolved just above. `hook_import` reads and verifies one IAT
    // slot, then writes it under VirtualProtect and restores the protection.
    // Nothing else is written.
    unsafe {
        iat::hook_import(module, "kernel32.dll", func, expected, detour, |previous| {
            hooks::record_original(func, previous, detour)
        })
    }
}

/// Logs through the crate logger. A no-op unless the `verbose` feature is on.
fn trace(level: Level, msg: &str) {
    super::trace(level, msg);
}
