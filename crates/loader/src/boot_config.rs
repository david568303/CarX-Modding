//! `boot.config` redirection. When `boot_config_override` names an existing file,
//! reads of `<working dir>\<exe name>_Data\boot.config` are redirected to it.
//! This is the path logic of `create_file_hook` and `create_file_hook_narrow`.

use crate::winpath::{eq_ci, normalise_separators};

/// The path Unity opens for its boot config, from the working directory and the
/// executable's file stem.
pub fn default_path(working_dir: &str, exe_stem: &str) -> String {
    format!("{working_dir}\\{exe_stem}_Data\\boot.config")
}

/// Returns `override_path` when `requested` names the default boot config, and
/// `None` otherwise. `/` is replaced with `\` and the paths are compared with
/// `strcmpi` (`lstrcmpiW` on Windows, see [`eq_ci`]), as `create_file_hook`
/// does.
pub fn redirect(requested: &str, default: &str, override_path: &str) -> Option<String> {
    let normalised = normalise_separators(requested);
    if eq_ci(&normalised, default) {
        Some(override_path.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_path_layout() {
        assert_eq!(default_path("C:\\Games\\CarX", "CarX"), "C:\\Games\\CarX\\CarX_Data\\boot.config");
    }

    #[test]
    fn redirects_only_the_default_file() {
        let def = "C:\\G\\CarX_Data\\boot.config";
        assert_eq!(
            redirect("c:/g/carx_data/BOOT.config", def, "D:\\o.config").as_deref(),
            Some("D:\\o.config")
        );
        assert_eq!(redirect("C:\\G\\CarX_Data\\other.config", def, "D:\\o.config"), None);
    }
}
