//! Doorstop configuration: defaults, `doorstop_config.ini`, `--doorstop-*`
//! command-line arguments, and the `DOORSTOP_DISABLE` environment switch.
//!
//! Precedence follows `load_config()` in `src/windows/config.c`: defaults, then
//! the INI file, then the command line. The environment switch is applied last
//! and can disable Doorstop unless `ignore_disable_switch` is set in the INI.
//!
//! On Windows the INI is read with `GetPrivateProfileStringW`, paths go
//! through `GetFullPathNameW`, argv comes from `CommandLineToArgvW` and names
//! and booleans are compared with `lstrcmpiW`, exactly as in C (see
//! [`Config::load_process`] and [`Config::load_bytes`]). The pure path
//! ([`Config::load_bytes_pure`], [`Config::load`]) models those APIs for
//! other hosts and tests.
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
/// `CONFIG_NAME` in `config.c`.
pub const CONFIG_NAME: &str = "doorstop_config.ini";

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
    /// `[Compatibility] metadata_bootstrap` (not in UnityDoorstop): set only by
    /// the CarX package. It stands for the original package's target,
    /// `BepInEx.MetadataBootstrap.dll`, whose work the loader now does
    /// natively before starting `BepInEx.Unity.IL2CPP.dll`. Off: plain
    /// Doorstop behaviour for every target.
    pub metadata_bootstrap: bool,
}

/// Where the INI values come from.
enum Source<'a> {
    /// The pure model of `GetPrivateProfileStringW`.
    Parsed(&'a Ini),
    /// `GetPrivateProfileStringW` on this full path.
    #[cfg(windows)]
    Win32(&'a str),
}

impl Source<'_> {
    /// `load_bool_file`'s read (256-unit buffer). In the pure model a value
    /// longer than 255 units would be truncated by Win32, but such a value can
    /// never equal `true` or `false`, so no truncation is needed.
    fn bool_value(&self, section: &str, key: &str, def: &str) -> String {
        match self {
            Source::Parsed(ini) => ini.get(section, key).unwrap_or(def).to_string(),
            #[cfg(windows)]
            Source::Win32(path) => crate::ffi::winconfig::profile_bool_value(path, section, key, def),
        }
    }

    /// `get_ini_entry`'s read. A `None` default is the C `NULL` (empty).
    fn str_value(&self, section: &str, key: &str, def: Option<&str>) -> String {
        match self {
            Source::Parsed(ini) => ini.get(section, key).or(def).unwrap_or("").to_string(),
            #[cfg(windows)]
            Source::Win32(path) => crate::ffi::winconfig::profile_entry(path, section, key, def),
        }
    }
}

/// `STR_EQUAL(value, "true")` / `"false"`: other values keep the setting.
fn parse_bool(value: &str, current: bool) -> bool {
    if eq_ci(value, "true") {
        true
    } else if eq_ci(value, "false") {
        false
    } else {
        current
    }
}

/// How a flag's value is stored (`load_bool_argv`, `load_str_argv`,
/// `load_path_argv`).
#[derive(Clone, Copy)]
enum Kind {
    Bool,
    Str,
    Path,
}

/// The `PARSE_ARG` chain of `init_cmd_args`, in C order.
const FLAGS: &[(&str, Kind)] = &[
    ("--doorstop-enabled", Kind::Bool),
    ("--doorstop-redirect-output-log", Kind::Bool),
    ("--doorstop-target-assembly", Kind::Path),
    ("--doorstop-boot-config-override", Kind::Path),
    ("--doorstop-mono-dll-search-path-override", Kind::Path),
    ("--doorstop-mono-debug-enabled", Kind::Bool),
    ("--doorstop-mono-debug-suspend", Kind::Bool),
    ("--doorstop-mono-debug-address", Kind::Str),
    ("--doorstop-clr-corlib-dir", Kind::Path),
    ("--doorstop-clr-runtime-coreclr-path", Kind::Path),
];

impl Config {
    /// `load_config()` on the live process, exactly as C: defaults; then, if
    /// `doorstop_config.ini` exists in the working directory, the INI through
    /// `GetPrivateProfileStringW` on `GetFullPathNameW("doorstop_config.ini")`;
    /// then `CommandLineToArgvW(GetCommandLineW())`; then `DOORSTOP_DISABLE`
    /// read as `getenv_wide` does (an empty variable counts as set).
    #[cfg(windows)]
    pub fn load_process() -> Self {
        let args = crate::cmdline::process_args();
        let disable = crate::ffi::winconfig::getenv("DOORSTOP_DISABLE");
        Self::load_live(&args, disable.as_deref())
    }

    /// `load_config()` with the INI and paths from the OS and the given argv
    /// and `DOORSTOP_DISABLE` value. Every path resolves with
    /// `GetFullPathNameW` against the process's working directory.
    #[cfg(windows)]
    fn load_live(args: &[String], disable_env: Option<&str>) -> Self {
        use crate::ffi::winconfig;
        let resolve = |p: &str| winconfig::get_full_path(p);
        let mut config = Self::default();
        if winconfig::file_exists(CONFIG_NAME) {
            let path = winconfig::get_full_path(CONFIG_NAME);
            config.apply_source(&Source::Win32(&path), &resolve);
        }
        config.apply_args_with(args, &resolve);
        config.apply_disable_env(disable_env);
        config
    }

    /// Builds the configuration from decoded INI text (pure profile model,
    /// see [`Ini::parse_profile`]).
    ///
    /// * `ini_text` is `doorstop_config.ini` if it exists. A missing file
    ///   leaves `enabled` false, as in C.
    /// * `args` is the full argv, including the executable name.
    /// * `disable_env` is the value of `DOORSTOP_DISABLE`, if set.
    pub fn load(cwd: &str, ini_text: Option<&str>, args: &[String], disable_env: Option<&str>) -> Self {
        Self::load_parsed(cwd, ini_text.map(Ini::parse_profile), args, disable_env)
    }

    /// Same as [`Config::load`], but takes the raw bytes of
    /// `doorstop_config.ini`.
    ///
    /// On Windows, when `cwd` is the process's current directory (the
    /// run-time case), `ini_bytes` is not parsed: the file
    /// `doorstop_config.ini` in that directory is read with
    /// `GetPrivateProfileStringW` exactly as C reads it, after C's own
    /// `file_exists` check. `args` and `disable_env` are used as given.
    /// Any other `cwd` uses [`Config::load_bytes_pure`].
    pub fn load_bytes(cwd: &str, ini_bytes: Option<&[u8]>, args: &[String], disable_env: Option<&str>) -> Self {
        #[cfg(windows)]
        {
            if crate::winpath::is_process_cwd(cwd) {
                return Self::load_live(args, disable_env);
            }
        }
        Self::load_bytes_pure(cwd, ini_bytes, args, disable_env)
    }

    /// The pure model: `ini_bytes` decoded by [`Ini::parse_profile_bytes`],
    /// paths resolved by `full_path(cwd, ..)`.
    pub fn load_bytes_pure(cwd: &str, ini_bytes: Option<&[u8]>, args: &[String], disable_env: Option<&str>) -> Self {
        Self::load_parsed(cwd, ini_bytes.map(Ini::parse_profile_bytes), args, disable_env)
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

    /// Applies `doorstop_config.ini` text (profile model). Relative paths
    /// resolve against `cwd`.
    pub fn apply_ini(&mut self, text: &str, cwd: &str) {
        self.apply_parsed(&Ini::parse_profile(text), cwd);
    }

    fn apply_parsed(&mut self, ini: &Ini, cwd: &str) {
        self.apply_source(&Source::Parsed(ini), &|p| full_path(cwd, p));
    }

    /// `init_config_file` after the existence check, key for key.
    fn apply_source(&mut self, src: &Source<'_>, resolve: &dyn Fn(&str) -> String) {
        // load_bool_file: unrecognised values keep the current setting.
        let load_bool = |section: &str, key: &str, def: &str, value: &mut bool| {
            *value = parse_bool(&src.bool_value(section, key, def), *value);
        };
        // load_str_file: an empty result (key present but empty, or absent
        // with an empty default) leaves the value as it was.
        let load_str = |section: &str, key: &str, def: Option<&str>, value: &mut Option<String>| -> bool {
            let v = src.str_value(section, key, def);
            if v.is_empty() {
                return false;
            }
            *value = Some(v);
            true
        };
        // load_path_file: load_str_file, then get_full_path.
        let load_path = |section: &str, key: &str, def: Option<&str>, value: &mut Option<String>| {
            if load_str(section, key, def, value) {
                *value = value.as_deref().map(resolve);
            }
        };

        load_bool("General", "enabled", "true", &mut self.enabled);
        load_bool("General", "ignore_disable_switch", "false", &mut self.ignore_disabled_env);
        load_bool("General", "redirect_output_log", "false", &mut self.redirect_output_log);
        load_path("General", "target_assembly", Some(DEFAULT_TARGET_ASSEMBLY), &mut self.target_assembly);
        load_path("General", "boot_config_override", None, &mut self.boot_config_override);

        load_str("UnityMono", "dll_search_path_override", Some(""), &mut self.mono_dll_search_path_override);
        load_bool("UnityMono", "debug_enabled", "false", &mut self.mono_debug_enabled);
        load_bool("UnityMono", "debug_suspend", "false", &mut self.mono_debug_suspend);
        // The default applies only when the key is absent; `debug_address=`
        // leaves the address unset, as in C.
        load_str("UnityMono", "debug_address", Some(DEFAULT_MONO_DEBUG_ADDRESS), &mut self.mono_debug_address);

        load_path("Il2Cpp", "coreclr_path", None, &mut self.clr_runtime_coreclr_path);
        load_path("Il2Cpp", "corlib_dir", None, &mut self.clr_corlib_dir);

        load_bool("Compatibility", "metadata_bootstrap", "false", &mut self.metadata_bootstrap);
    }

    /// Applies `--doorstop-*` arguments (`init_cmd_args`). Path values resolve
    /// with `full_path(cwd, ..)`.
    pub fn apply_args(&mut self, args: &[String], cwd: &str) {
        self.apply_args_with(args, &|p| full_path(cwd, p));
    }

    /// The `init_cmd_args` loop. Every argv entry, argv[0] included, is
    /// compared with the flag names (`lstrcmpi`). A recognised flag takes the
    /// next entry as its value, whatever it contains, and the scan continues
    /// after it. An unknown entry advances by one.
    ///
    /// Values, as in C:
    /// * bool: `true`/`false` in any case; other values keep the setting.
    /// * string: stored as given, the empty string included.
    /// * path: `get_full_path(value)`. For `""` the C reads an unwritten heap
    ///   block (undefined); here the value becomes `""`.
    ///
    /// A flag that is the last argument has no value. For a bool flag C
    /// compares argv[argc] (NULL) and changes nothing, as here. For a string
    /// or path flag C calls `strlen(NULL)` and crashes the process; here the
    /// flag is ignored and the previous value is kept, the safe choice.
    fn apply_args_with(&mut self, args: &[String], resolve: &dyn Fn(&str) -> String) {
        let mut i = 0;
        while i < args.len() {
            let found = FLAGS.iter().find(|(name, _)| eq_ci(&args[i], name));
            if let Some(&(name, kind)) = found {
                i += 1;
                if let Some(value) = args.get(i) {
                    self.set_flag(name, kind, value, resolve);
                }
            }
            i += 1;
        }
    }

    fn set_flag(&mut self, name: &str, kind: Kind, value: &str, resolve: &dyn Fn(&str) -> String) {
        match kind {
            Kind::Bool => {
                let slot = match name {
                    "--doorstop-enabled" => &mut self.enabled,
                    "--doorstop-redirect-output-log" => &mut self.redirect_output_log,
                    "--doorstop-mono-debug-enabled" => &mut self.mono_debug_enabled,
                    _ => &mut self.mono_debug_suspend,
                };
                *slot = parse_bool(value, *slot);
            }
            Kind::Str | Kind::Path => {
                let slot = match name {
                    "--doorstop-target-assembly" => &mut self.target_assembly,
                    "--doorstop-boot-config-override" => &mut self.boot_config_override,
                    "--doorstop-mono-dll-search-path-override" => &mut self.mono_dll_search_path_override,
                    "--doorstop-mono-debug-address" => &mut self.mono_debug_address,
                    "--doorstop-clr-corlib-dir" => &mut self.clr_corlib_dir,
                    _ => &mut self.clr_runtime_coreclr_path,
                };
                *slot = Some(if matches!(kind, Kind::Path) { resolve(value) } else { value.to_string() });
            }
        }
    }

    /// Applies the `DOORSTOP_DISABLE` value (`init_env_vars`). Any value,
    /// the empty string included, disables Doorstop unless
    /// `ignore_disabled_env` is set: C tests `getenv(...) != NULL`, and
    /// `getenv_wide` returns non-NULL for a variable set to `""`.
    pub fn apply_disable_env(&mut self, disable_value: Option<&str>) {
        if disable_value.is_some() && !self.ignore_disabled_env {
            self.enabled = false;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn metadata_bootstrap_key_defaults_off() {
        let mut c = Config::default();
        c.apply_ini("[Compatibility]\r\nauto_refresh=true\r\nmetadata_bootstrap=true\r\n", "C:\\Game");
        assert!(c.metadata_bootstrap);
        let mut c = Config::default();
        c.apply_ini("[Compatibility]\r\nauto_refresh=true\r\n", "C:\\Game");
        assert!(!c.metadata_bootstrap);
    }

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
        let from_bytes = Config::load_bytes_pure(CWD, Some(&bytes), &args(&["Game.exe"]), None);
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
        // C crashes on a trailing string flag (strlen(NULL)); we keep the value.
        let mut c = Config { mono_debug_address: Some("a".into()), ..Config::default() };
        c.apply_args(&args(&["Game.exe", "--doorstop-mono-debug-address"]), CWD);
        assert_eq!(c.mono_debug_address.as_deref(), Some("a"));
    }

    #[test]
    fn empty_string_args_are_set() {
        let mut c = Config { target_assembly: Some("x".into()), ..Config::default() };
        c.apply_args(&args(&["G.exe", "--doorstop-target-assembly", "", "--doorstop-mono-debug-address", ""]), CWD);
        assert_eq!(c.target_assembly.as_deref(), Some(""));
        assert_eq!(c.mono_debug_address.as_deref(), Some(""));
    }

    #[test]
    fn argv0_is_scanned_too() {
        let mut c = Config::default();
        c.apply_args(&args(&["--doorstop-enabled", "true"]), CWD);
        assert!(c.enabled);
    }

    #[test]
    fn empty_debug_address_key_leaves_it_unset() {
        let mut c = Config::default();
        c.apply_ini("[UnityMono]\ndebug_address=\n", CWD);
        assert_eq!(c.mono_debug_address, None);
        c.apply_ini("[UnityMono]\n", CWD);
        assert_eq!(c.mono_debug_address.as_deref(), Some(DEFAULT_MONO_DEBUG_ADDRESS));
    }

    #[test]
    fn mono_search_path_from_ini_is_not_resolved() {
        // load_str_file in the INI, load_path_argv on the command line.
        let mut c = Config::default();
        c.apply_ini("[UnityMono]\ndll_search_path_override=rel\n", CWD);
        assert_eq!(c.mono_dll_search_path_override.as_deref(), Some("rel"));
        c.apply_args(&args(&["G.exe", "--doorstop-mono-dll-search-path-override", "rel"]), CWD);
        assert_eq!(c.mono_dll_search_path_override.as_deref(), Some("C:\\Game\\rel"));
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
    fn empty_disable_env_counts_as_set() {
        // getenv_wide returns "" (non-NULL) for a variable set to empty.
        let mut c = Config { enabled: true, ..Config::default() };
        c.apply_disable_env(None);
        assert!(c.enabled);
        c.apply_disable_env(Some(""));
        assert!(!c.enabled);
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
