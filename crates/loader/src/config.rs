//! Doorstop configuration: defaults, `doorstop_config.ini`, `--doorstop-*`
//! command-line arguments, and the `DOORSTOP_DISABLE` environment switch.
//!
//! Precedence follows `load_config()` in `src/windows/config.c`: defaults, then
//! the INI file, then the command line. The environment switch is applied last
//! and can disable Doorstop unless `ignore_disable_switch` is set in the INI.
//!
//! The `[UnityMono]` keys and `--doorstop-mono-*` arguments are parsed so that
//! existing configs keep loading. The Rust loader has no Mono path and does not
//! act on them (see README.md).

use crate::ini::Ini;
use crate::winpath::{eq_ci, full_path};

/// Default target assembly when the INI file omits `target_assembly`.
pub const DEFAULT_TARGET_ASSEMBLY: &str = "Doorstop.dll";
/// Default Mono debugger address (parsed only).
pub const DEFAULT_MONO_DEBUG_ADDRESS: &str = "127.0.0.1:10000";

/// Loader configuration. Optional values are `None` when unset, as the C
/// `NULL` pointers are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    pub ignore_disabled_env: bool,
    pub redirect_output_log: bool,
    pub target_assembly: Option<String>,
    pub boot_config_override: Option<String>,
    pub mono_dll_search_path_override: Option<String>,
    pub mono_debug_enabled: bool,
    pub mono_debug_suspend: bool,
    pub mono_debug_address: Option<String>,
    pub clr_runtime_coreclr_path: Option<String>,
    pub clr_corlib_dir: Option<String>,
}

/// Parses a boolean. `true` and `false` in any ASCII case are accepted. Any
/// other value keeps the current setting, as `load_bool_file` does.
fn parse_bool(value: &str, current: bool) -> bool {
    if eq_ci(value, "true") {
        true
    } else if eq_ci(value, "false") {
        false
    } else {
        current
    }
}

/// A boolean argument's value. A missing value keeps the current setting.
fn bool_arg(value: Option<&str>, current: bool) -> bool {
    value.map_or(current, |v| parse_bool(v, current))
}

/// A path argument, resolved against `cwd`. Empty or missing values leave the
/// previous setting in place.
fn path_arg(value: Option<&str>, cwd: &str, previous: Option<String>) -> Option<String> {
    match value.filter(|v| !v.is_empty()) {
        Some(v) => Some(full_path(cwd, v)),
        None => previous,
    }
}

/// Every `--doorstop-*` name the C loader recognises (`init_cmd_args`).
const KNOWN_FLAGS: &[&str] = &[
    "--doorstop-enabled",
    "--doorstop-redirect-output-log",
    "--doorstop-target-assembly",
    "--doorstop-boot-config-override",
    "--doorstop-mono-dll-search-path-override",
    "--doorstop-mono-debug-enabled",
    "--doorstop-mono-debug-suspend",
    "--doorstop-mono-debug-address",
    "--doorstop-clr-corlib-dir",
    "--doorstop-clr-runtime-coreclr-path",
];

impl Config {
    /// Builds the configuration in the order the C loader applies it.
    ///
    /// * `ini_text` is `doorstop_config.ini` if it exists. A missing file
    ///   leaves `enabled` false, as in C.
    /// * `args` is the full argv, including the executable name.
    /// * `disable_env` is the value of `DOORSTOP_DISABLE`, if set.
    pub fn load(cwd: &str, ini_text: Option<&str>, args: &[String], disable_env: Option<&str>) -> Self {
        Self::load_parsed(cwd, ini_text.map(Ini::parse), args, disable_env)
    }

    /// Same as [`Config::load`], but takes the raw bytes of `doorstop_config.ini`.
    /// The encoding (UTF-16 LE with BOM, UTF-8 with BOM, or plain UTF-8) is
    /// detected by [`Ini::parse_bytes`]. Use this for the file-read path, so a
    /// UTF-16 config is not mangled by a lossy UTF-8 read.
    pub fn load_bytes(cwd: &str, ini_bytes: Option<&[u8]>, args: &[String], disable_env: Option<&str>) -> Self {
        Self::load_parsed(cwd, ini_bytes.map(Ini::parse_bytes), args, disable_env)
    }

    fn load_parsed(cwd: &str, ini: Option<Ini>, args: &[String], disable_env: Option<&str>) -> Self {
        let mut config = Self::default();
        if let Some(ini) = ini {
            config.apply_parsed(&ini, cwd);
        }
        config.apply_args(args, cwd);
        config.apply_disable_env(disable_env);
        config
    }

    /// Applies `doorstop_config.ini` text. Relative paths resolve against `cwd`.
    pub fn apply_ini(&mut self, text: &str, cwd: &str) {
        self.apply_parsed(&Ini::parse(text), cwd);
    }

    fn apply_parsed(&mut self, ini: &Ini, cwd: &str) {
        let bool_key = |section: &str, key: &str, def: &str, current: bool| {
            parse_bool(ini.get(section, key).unwrap_or(def), current)
        };
        let raw_key = |section: &str, key: &str| -> Option<String> {
            ini.get(section, key).filter(|v| !v.is_empty()).map(str::to_owned)
        };
        let path_key = |section: &str, key: &str, def: Option<&str>| -> Option<String> {
            let value = ini.get(section, key).or(def).filter(|v| !v.is_empty())?;
            Some(full_path(cwd, value))
        };

        self.enabled = bool_key("General", "enabled", "true", self.enabled);
        self.ignore_disabled_env = bool_key("General", "ignore_disable_switch", "false", self.ignore_disabled_env);
        self.redirect_output_log = bool_key("General", "redirect_output_log", "false", self.redirect_output_log);
        if let Some(p) = path_key("General", "target_assembly", Some(DEFAULT_TARGET_ASSEMBLY)) {
            self.target_assembly = Some(p);
        }
        if let Some(p) = path_key("General", "boot_config_override", None) {
            self.boot_config_override = Some(p);
        }

        if let Some(v) = raw_key("UnityMono", "dll_search_path_override") {
            self.mono_dll_search_path_override = Some(v);
        }
        self.mono_debug_enabled = bool_key("UnityMono", "debug_enabled", "false", self.mono_debug_enabled);
        self.mono_debug_suspend = bool_key("UnityMono", "debug_suspend", "false", self.mono_debug_suspend);
        if let Some(v) = raw_key("UnityMono", "debug_address") {
            self.mono_debug_address = Some(v);
        } else if self.mono_debug_address.is_none() {
            self.mono_debug_address = Some(DEFAULT_MONO_DEBUG_ADDRESS.to_string());
        }

        if let Some(p) = path_key("Il2Cpp", "coreclr_path", None) {
            self.clr_runtime_coreclr_path = Some(p);
        }
        if let Some(p) = path_key("Il2Cpp", "corlib_dir", None) {
            self.clr_corlib_dir = Some(p);
        }
    }

    /// Applies `--doorstop-*` arguments. Names are case-insensitive. A flag
    /// takes the next argument as its value even if that value is itself a
    /// flag, as the C parser does.
    ///
    /// A flag with no following value is ignored. The C code reads past the end
    /// of argv in that case, so this is a deliberate fix.
    pub fn apply_args(&mut self, args: &[String], cwd: &str) {
        let mut i = 0;
        while i < args.len() {
            let flag = args[i].as_str();
            let value = args.get(i + 1).map(String::as_str);
            // Only a recognised flag consumes a value. An unknown flag is
            // skipped by itself, as the C PARSE_ARG chain does.
            let takes_value = value.is_some() && KNOWN_FLAGS.iter().any(|name| eq_ci(flag, name));
            if takes_value {
                self.apply_one(flag, value, cwd);
            }
            i += if takes_value { 2 } else { 1 };
        }
    }

    fn apply_one(&mut self, flag: &str, value: Option<&str>, cwd: &str) {
        let is = |name: &str| eq_ci(flag, name);
        if is("--doorstop-enabled") {
            self.enabled = bool_arg(value, self.enabled);
        } else if is("--doorstop-redirect-output-log") {
            self.redirect_output_log = bool_arg(value, self.redirect_output_log);
        } else if is("--doorstop-target-assembly") {
            self.target_assembly = path_arg(value, cwd, self.target_assembly.take());
        } else if is("--doorstop-boot-config-override") {
            self.boot_config_override = path_arg(value, cwd, self.boot_config_override.take());
        } else if is("--doorstop-mono-dll-search-path-override") {
            self.mono_dll_search_path_override = path_arg(value, cwd, self.mono_dll_search_path_override.take());
        } else if is("--doorstop-mono-debug-enabled") {
            self.mono_debug_enabled = bool_arg(value, self.mono_debug_enabled);
        } else if is("--doorstop-mono-debug-suspend") {
            self.mono_debug_suspend = bool_arg(value, self.mono_debug_suspend);
        } else if is("--doorstop-mono-debug-address") {
            if let Some(v) = value.filter(|v| !v.is_empty()) {
                self.mono_debug_address = Some(v.to_string());
            }
        } else if is("--doorstop-clr-corlib-dir") {
            self.clr_corlib_dir = path_arg(value, cwd, self.clr_corlib_dir.take());
        } else if is("--doorstop-clr-runtime-coreclr-path") {
            self.clr_runtime_coreclr_path = path_arg(value, cwd, self.clr_runtime_coreclr_path.take());
        }
    }

    /// Applies the `DOORSTOP_DISABLE` value. An empty value counts as unset, as
    /// `GetEnvironmentVariable` reports an empty variable the same as a missing
    /// one. `ignore_disabled_env` makes the switch a no-op.
    pub fn apply_disable_env(&mut self, disable_value: Option<&str>) {
        let set = disable_value.is_some_and(|v| !v.is_empty());
        if set && !self.ignore_disabled_env {
            self.enabled = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CWD: &str = "C:\\Game";

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_are_disabled_and_unset() {
        let c = Config::default();
        assert!(!c.enabled);
        assert!(c.target_assembly.is_none());
        assert!(c.clr_runtime_coreclr_path.is_none());
    }

    #[test]
    fn utf16_config_reaches_load_through_bytes() {
        // A UTF-16 LE file with BOM, as Windows Notepad saves it. The lossy
        // UTF-8 read used to turn this into NULs and lose every key.
        let text = "[General]\r\nenabled=false\r\ntarget_assembly=Mods\\Entry.dll\r\n[Il2Cpp]\r\ncorlib_dir=runtime\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let from_bytes = Config::load_bytes(CWD, Some(&bytes), &args(&["Game.exe"]), None);
        let from_text = Config::load(CWD, Some(text), &args(&["Game.exe"]), None);
        assert_eq!(from_bytes, from_text);
        assert!(!from_bytes.enabled);
        assert_eq!(from_bytes.target_assembly.as_deref(), Some("C:\\Game\\Mods\\Entry.dll"));
        assert_eq!(from_bytes.clr_corlib_dir.as_deref(), Some("C:\\Game\\runtime"));
    }

    #[test]
    fn missing_ini_bytes_leaves_loader_disabled() {
        let c = Config::load_bytes(CWD, None, &args(&["Game.exe"]), None);
        assert!(!c.enabled);
    }

    #[test]
    fn missing_ini_leaves_loader_disabled() {
        let c = Config::load(CWD, None, &args(&["Game.exe"]), None);
        assert!(!c.enabled);
    }

    #[test]
    fn ini_defaults_apply_when_keys_missing() {
        let mut c = Config::default();
        c.apply_ini("[General]\n", CWD);
        assert!(c.enabled, "enabled defaults to true when the file exists");
        assert_eq!(c.target_assembly.as_deref(), Some("C:\\Game\\Doorstop.dll"));
        assert!(!c.ignore_disabled_env);
        assert!(!c.redirect_output_log);
        assert!(c.boot_config_override.is_none());
        assert!(c.clr_corlib_dir.is_none());
        assert_eq!(c.mono_debug_address.as_deref(), Some(DEFAULT_MONO_DEBUG_ADDRESS));
    }

    #[test]
    fn ini_values_are_parsed_and_paths_resolved() {
        let text = "[General]\nenabled=FALSE\ntarget_assembly=Mods\\Entry.dll\n\
                    redirect_output_log=true\nboot_config_override=..\\boot.config\n\
                    ignore_disable_switch=True\n[Il2Cpp]\ncoreclr_path=runtime\\coreclr.dll\n\
                    corlib_dir=runtime\n";
        let mut c = Config::default();
        c.apply_ini(text, CWD);
        assert!(!c.enabled);
        assert!(c.ignore_disabled_env);
        assert!(c.redirect_output_log);
        assert_eq!(c.target_assembly.as_deref(), Some("C:\\Game\\Mods\\Entry.dll"));
        assert_eq!(c.boot_config_override.as_deref(), Some("C:\\boot.config"));
        assert_eq!(c.clr_runtime_coreclr_path.as_deref(), Some("C:\\Game\\runtime\\coreclr.dll"));
        assert_eq!(c.clr_corlib_dir.as_deref(), Some("C:\\Game\\runtime"));
    }

    #[test]
    fn unrecognised_bool_keeps_current_value() {
        let mut c = Config { enabled: true, ..Config::default() };
        c.apply_ini("[General]\nenabled=maybe\n", CWD);
        assert!(c.enabled);
    }

    #[test]
    fn empty_optional_path_stays_unset() {
        let mut c = Config::default();
        c.apply_ini("[General]\nboot_config_override=\n[Il2Cpp]\ncorlib_dir=\n", CWD);
        assert!(c.boot_config_override.is_none());
        assert!(c.clr_corlib_dir.is_none());
    }

    #[test]
    fn args_override_ini() {
        let mut c = Config::load(
            CWD,
            Some("[General]\nenabled=false\n"),
            &args(&["Game.exe", "--doorstop-enabled", "true", "--DOORSTOP-target-assembly", "x.dll"]),
            None,
        );
        assert!(c.enabled);
        assert_eq!(c.target_assembly.as_deref(), Some("C:\\Game\\x.dll"));
        c.apply_disable_env(None);
        assert!(c.enabled);
    }

    #[test]
    fn arg_without_value_is_ignored() {
        let mut c = Config::default();
        c.apply_args(&args(&["Game.exe", "--doorstop-enabled"]), CWD);
        assert!(!c.enabled);
    }

    #[test]
    fn bad_bool_arg_is_consumed_and_keeps_value() {
        let mut c = Config { enabled: true, ..Config::default() };
        c.apply_args(&args(&["--doorstop-enabled", "nope", "--doorstop-redirect-output-log", "true"]), CWD);
        assert!(c.enabled);
        assert!(c.redirect_output_log);
    }

    #[test]
    fn unknown_doorstop_flag_does_not_eat_next_argument() {
        // C: an unrecognised --doorstop-* name matches no PARSE_ARG and
        // advances by one, so the following flag is still parsed.
        let mut c = Config::default();
        c.apply_args(&args(&["--doorstop-foo", "--doorstop-enabled", "true"]), CWD);
        assert!(c.enabled);
    }

    #[test]
    fn non_ascii_flag_does_not_panic() {
        // "--doorstop" is 10 bytes; the 2-byte 'é' straddles byte 11, which
        // used to make the prefix slice panic on a non-char boundary.
        let mut c = Config::default();
        c.apply_args(&args(&["--doorstop\u{e9}", "x", "--doorstop-enabled", "true"]), CWD);
        assert!(c.enabled);
    }

    #[test]
    fn unknown_args_are_skipped() {
        let mut c = Config::default();
        c.apply_args(&args(&["--something", "--doorstop-redirect-output-log", "true"]), CWD);
        assert!(c.redirect_output_log);
    }

    #[test]
    fn value_that_looks_like_a_flag_is_consumed() {
        // C takes the next argv entry as the value whatever it contains.
        let mut c = Config::default();
        c.apply_args(&args(&["--doorstop-target-assembly", "--doorstop-enabled", "true"]), CWD);
        assert_eq!(c.target_assembly.as_deref(), Some("C:\\Game\\--doorstop-enabled"));
        assert!(!c.enabled);
    }

    #[test]
    fn disable_env_disables_unless_ignored() {
        let mut c = Config { enabled: true, ..Config::default() };
        c.apply_disable_env(Some("TRUE"));
        assert!(!c.enabled);

        let mut ignored = Config { enabled: true, ignore_disabled_env: true, ..Config::default() };
        ignored.apply_disable_env(Some("TRUE"));
        assert!(ignored.enabled);
    }

    #[test]
    fn empty_disable_env_is_unset() {
        let mut c = Config { enabled: true, ..Config::default() };
        c.apply_disable_env(Some(""));
        assert!(c.enabled);
        c.apply_disable_env(None);
        assert!(c.enabled);
    }

    #[test]
    fn environment_is_applied_after_arguments() {
        let c = Config::load(
            CWD,
            Some("[General]\n"),
            &args(&["Game.exe", "--doorstop-enabled", "true"]),
            Some("1"),
        );
        assert!(!c.enabled);
    }
}
