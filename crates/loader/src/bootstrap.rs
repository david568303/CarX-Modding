//! Bootstrap decisions: whether to inject, what to publish, and the
//! `DOORSTOP_*` environment that the managed side reads. Pure logic; the FFI
//! layer performs the actual `SetEnvironmentVariable` calls.
//!
//! Matches `DllEntry`, `inject` and `il2cpp_doorstop_bootstrap` in the C code.

use crate::config::Config;

/// Name of the managed entry point the bootstrap invokes.
pub const ENTRYPOINT_TYPE: &str = "Doorstop.Entrypoint";
/// Name of the managed entry method.
pub const ENTRYPOINT_METHOD: &str = "Start";

/// Outcome of the inject decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Doorstop does nothing for this process.
    Disabled(DisableReason),
    /// Proceed with the IAT patches and the runtime bootstrap.
    Inject,
}

/// Why Doorstop stays inactive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisableReason {
    /// `enabled=false`, or the config asked for nothing.
    ConfigDisabled,
    /// `DOORSTOP_DISABLE` was set and not ignored.
    EnvironmentSwitch,
    /// The target assembly does not exist. The C code sets `enabled = FALSE`.
    MissingTargetAssembly,
}

/// Decides whether to inject. `target_exists` is whether the target assembly
/// is present on disk.
pub fn decide(config: &Config, target_exists: bool) -> Decision {
    if !config.enabled {
        return Decision::Disabled(DisableReason::ConfigDisabled);
    }
    if !target_exists {
        return Decision::Disabled(DisableReason::MissingTargetAssembly);
    }
    Decision::Inject
}

/// Environment variables set when the hooks are installed. The C code sets
/// `DOORSTOP_DISABLE=TRUE` so a child process spawned by the game does not
/// re-inject.
pub fn hooks_installed_env() -> [(&'static str, &'static str); 1] {
    [("DOORSTOP_DISABLE", "TRUE")]
}

/// Environment published to the managed bootstrap before the entry point is
/// invoked. Names and meanings follow the README table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedEnv {
    pub initialized: &'static str,
    pub invoke_dll_path: String,
    pub process_path: String,
    pub managed_folder_dir: String,
    pub dll_search_dirs: String,
}

/// Builds the managed environment for the IL2CPP/CoreCLR path.
///
/// * `process_path` is the game executable, absolute.
/// * `corlib_dir` is `Il2Cpp.corlib_dir`; `target_assembly` is the configured
///   entry DLL.
///
/// `DOORSTOP_DLL_SEARCH_DIRS` joins the corlib dir and the target's directory
/// with `;`, as the C code does.
pub fn managed_env(config: &Config, process_path: &str, corlib_dir: &str) -> Option<ManagedEnv> {
    let target = config.target_assembly.as_deref()?;
    let target_dir = c_folder_name(target);
    Some(ManagedEnv {
        initialized: "TRUE",
        invoke_dll_path: target.to_string(),
        process_path: process_path.to_string(),
        managed_folder_dir: corlib_dir.to_string(),
        dll_search_dirs: format!("{corlib_dir};{target_dir}"),
    })
}

/// Returns the managed entry point's assembly name (the target file name
/// without its extension), which CoreCLR's `create_delegate` takes.
pub fn target_assembly_name(target: &str) -> String {
    c_file_name(target, false)
}

/// `PathParts` of `split_path` in `src/windows/util.c`, in UTF-16 units:
/// `(ext, parent, len)`.
///
/// The C loop runs `for (i = len - 1; i > 0; i--)`: index 0 is never
/// inspected, and `parent` is 0 when no separator was found. The first `.`
/// seen from the end (before any separator) is the extension start.
fn c_split_path(path: &[u16]) -> (usize, usize, usize) {
    let len = path.len();
    let mut ext = len;
    let mut i = len.saturating_sub(1);
    while i > 0 {
        let c = path[i];
        if c == u16::from(b'.') && ext == len {
            ext = i;
        } else if c == u16::from(b'\\') || c == u16::from(b'/') {
            break;
        }
        i -= 1;
    }
    (ext, i, len)
}

/// `get_folder_name` (`src/windows/util.c`): the units before the last
/// separator, or the empty string when there is none. Separators are kept as
/// they are (a `/` stays a `/`).
pub fn c_folder_name(path: &str) -> String {
    let units: Vec<u16> = path.encode_utf16().collect();
    let (_, parent, _) = c_split_path(&units);
    String::from_utf16_lossy(&units[..parent])
}

/// `get_file_name` (`src/windows/util.c`). Copies from `parent + 1`, so a
/// path with no separator loses its first unit (`"winhttp.dll"` gives
/// `"inhttp"`, as in C), and a dotfile has an empty stem.
pub fn c_file_name(path: &str, with_ext: bool) -> String {
    let units: Vec<u16> = path.encode_utf16().collect();
    let (ext, parent, len) = c_split_path(&units);
    let end = if with_ext { len } else { ext };
    let result_len = end - parent;
    if result_len <= 1 {
        return String::new();
    }
    String::from_utf16_lossy(&units[parent + 1..parent + result_len])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_config() -> Config {
        Config {
            enabled: true,
            target_assembly: Some("C:\\Game\\Mods\\Entry.dll".into()),
            ..Config::default()
        }
    }

    #[test]
    fn disabled_config_does_nothing() {
        let c = Config::default();
        assert_eq!(decide(&c, true), Decision::Disabled(DisableReason::ConfigDisabled));
    }

    #[test]
    fn missing_target_disables_like_the_c_loader() {
        assert_eq!(
            decide(&enabled_config(), false),
            Decision::Disabled(DisableReason::MissingTargetAssembly)
        );
    }

    #[test]
    fn enabled_with_target_injects() {
        assert_eq!(decide(&enabled_config(), true), Decision::Inject);
    }

    #[test]
    fn hook_install_sets_disable_guard() {
        assert_eq!(hooks_installed_env(), [("DOORSTOP_DISABLE", "TRUE")]);
    }

    #[test]
    fn managed_env_matches_documented_variables() {
        let env = managed_env(&enabled_config(), "C:\\Game\\CarX.exe", "C:\\Game\\CarX_Data\\Managed").unwrap();
        assert_eq!(env.initialized, "TRUE");
        assert_eq!(env.invoke_dll_path, "C:\\Game\\Mods\\Entry.dll");
        assert_eq!(env.process_path, "C:\\Game\\CarX.exe");
        assert_eq!(env.managed_folder_dir, "C:\\Game\\CarX_Data\\Managed");
        assert_eq!(env.dll_search_dirs, "C:\\Game\\CarX_Data\\Managed;C:\\Game\\Mods");
    }

    #[test]
    fn managed_env_needs_a_target() {
        assert!(managed_env(&Config::default(), "C:\\G\\x.exe", "C:\\c").is_none());
    }

    #[test]
    fn c_path_helpers_match_util_c() {
        assert_eq!(c_folder_name("C:\\Game\\CarX.exe"), "C:\\Game");
        assert_eq!(c_folder_name("C:/Game/x.dll"), "C:/Game");
        assert_eq!(c_folder_name("x.dll"), "");
        assert_eq!(c_file_name("C:\\Game\\winhttp.dll", false), "winhttp");
        assert_eq!(c_file_name("C:\\Game\\winhttp.dll", true), "winhttp.dll");
        assert_eq!(c_file_name("winhttp.dll", false), "inhttp");
        assert_eq!(c_file_name("winhttp.dll", true), "inhttp.dll");
        assert_eq!(c_file_name("C:\\d\\.name", false), "");
        assert_eq!(c_file_name("C:\\d\\a.b.c", false), "a.b");
        assert_eq!(c_file_name("C:\\d.x\\name", false), "name");
        assert_eq!(c_file_name("\\foo", true), "foo");
        assert_eq!(c_file_name("a", false), "");
    }

    #[test]
    fn assembly_name_drops_extension() {
        assert_eq!(target_assembly_name("C:\\Game\\Mods\\Entry.dll"), "Entry");
        assert_eq!(ENTRYPOINT_TYPE, "Doorstop.Entrypoint");
        assert_eq!(ENTRYPOINT_METHOD, "Start");
    }
}
