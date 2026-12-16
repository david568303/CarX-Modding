//! In-memory alias map for `il2cpp_init`, and publication of `doorstop_api.ini`.
//!
//! Port of the `prepare_once` and `publish_map` path in
//! `src/Doorstop/src/windows/map_refresh.c`, under this condition: the map is
//! built only when GameAssembly does not export `il2cpp_init`.
//!
//! The map is built from the mapped modules, read through `iat::module_image`
//! and rebuilt into file layout by `iat::file_image`. `discovery::discover_map`
//! then does the analysis. The result is stored in `State.alias_ini` and used
//! in memory. `doorstop_api.ini` is written for the record. It is never read
//! back.
//!
//! Failures are logged through `ffi::trace`. Nothing here is fatal: on any
//! failure the loader keeps the canonical-only `il2cpp_init` behaviour.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{iat, il2cpp, trace, win};
use crate::discovery::discover_map;
use crate::ini::Ini;
use crate::log::Level;

/// Name of the published map, written next to the game executable.
pub const API_INI_NAME: &str = "doorstop_api.ini";
/// Suffix of the temporary file that is renamed over `API_INI_NAME`.
const TEMP_SUFFIX: &str = ".tmp";
/// The Unity player module whose exports are part of the analysis.
const UNITY_PLAYER: &str = "UnityPlayer.dll";
/// The IL2CPP game module. The map is built only when it lacks `il2cpp_init`.
pub const GAME_ASSEMBLY: &str = "GameAssembly.dll";

/// Set on the first attempt. The map is built at most once per process, even
/// if `GetProcAddress` asks for `il2cpp_init` again.
static ATTEMPTED: AtomicBool = AtomicBool::new(false);

/// Builds the alias map for `game` (the module `GetProcAddress` was called on),
/// stores it in memory, and writes `doorstop_api.ini` into `app_dir`.
///
/// Runs at most once. Errors are logged and not returned.
pub fn ensure_once(game: win::Module, app_dir: &str) {
    if ATTEMPTED.swap(true, Ordering::AcqRel) {
        return;
    }
    match build(game) {
        Ok(text) => {
            // The in-memory map is the rendered text parsed back. It is the
            // same text that `publish` writes.
            if il2cpp::store_alias_ini(Ini::parse(&text)) {
                trace(Level::Info, "api map built in memory; alias lookup enabled");
            } else {
                trace(Level::Warn, "api map built but the loader state is not published; not used");
                return;
            }
            match publish(app_dir, &text) {
                Ok(()) => trace(Level::Info, &format!("wrote {API_INI_NAME}")),
                Err(e) => trace(Level::Error, &format!("could not write {API_INI_NAME}: {e}; in-memory map still used")),
            }
        }
        Err(reason) => {
            trace(Level::Error, &format!("api map not built: {reason}; canonical il2cpp_init only"));
        }
    }
}

/// Runs discovery over the two mapped modules and returns the rendered INI.
fn build(game: win::Module) -> Result<String, String> {
    if game.is_null() {
        return Err("GameAssembly module handle is null".to_string());
    }
    let unity = win::module_handle_loaded(UNITY_PLAYER).ok_or_else(|| format!("{UNITY_PLAYER} is not loaded"))?;
    let unity_bytes = module_file_bytes(unity)?;
    let game_bytes = module_file_bytes(game)?;
    let map = discover_map(&unity_bytes, &game_bytes).map_err(|e| e.to_string())?;
    Ok(map.render_ini())
}

/// The file-layout bytes of a loaded module, rebuilt from its mapped image.
fn module_file_bytes(module: win::Module) -> Result<Vec<u8>, String> {
    // SAFETY: `module` is a non-null module handle from GetModuleHandle for a
    // module that is loaded. `module_image` reads only the header span and the
    // section spans of that image, and the module stays mapped for the call.
    let mapped = unsafe { iat::module_image(module as *const u8) }.map_err(|e| e.to_string())?;
    iat::file_image(&mapped).map_err(|e| e.to_string())
}

/// Writes `text` to `dir\doorstop_api.ini` through a temporary file in the same
/// directory, then renames it over the target. The rename replaces an existing
/// file, as `publish_map` in `map_refresh.c` does.
fn publish(dir: &str, text: &str) -> std::io::Result<()> {
    let final_path = Path::new(dir).join(API_INI_NAME);
    let tmp_path = Path::new(dir).join(format!("{API_INI_NAME}{TEMP_SUFFIX}"));
    if let Err(e) = std::fs::write(&tmp_path, text) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    match std::fs::rename(&tmp_path, &final_path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}
