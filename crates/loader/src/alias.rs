//! Renamed-export alias resolution for the IL2CPP API, read from the
//! `[Exports]` section of `doorstop_api.ini`.
//!
//! Port of the alias logic in the Doorstop C loader:
//!
//! * `doorstop_find_native_api` (`map_refresh.c`): finds the binding whose
//!   canonical name equals the request. Here: [`alias_for`].
//! * `doorstop_export_alias` (`windows/il2cpp_resolver.c`): copies the actual
//!   export name into a caller buffer of `capacity` bytes, failing when the
//!   buffer is too small. Here: [`export_alias`].
//! * `doorstop_resolve_export` and `doorstop_get_proc_address`
//!   (`windows/il2cpp_resolver.c`): query the requested name first, then fall
//!   back to the binding's address. The alias step is [`resolve_name`]. When no
//!   binding exists it returns the requested name unchanged, as the C does.
//! * `get_proc_address_detour` (`windows/entrypoint.c`): accepts a request for
//!   `il2cpp_init` or for the alias of `il2cpp_init`. [`is_alias_of`] covers
//!   this check.
//!
//! The RVA check ([`rva_matches`]) mirrors the stale-export test in
//! `ApiMap::new` and `lookup_export` in `native_api_discovery.c`.
//!
//! The value format is the one [`ApiMap::render_ini`] writes: `actual,hex_rva`.
//! Parsing reuses [`Ini`] and [`valid_alias`]. Nothing here reads a game binary.
//!
//! Case: the C lookup is `strcmp` (case-sensitive). `Ini::get` matches keys
//! case-insensitively, but every key of the rendered map is a canonical
//! schema name, all lowercase; so a request matches exactly when it matches
//! `Ini::get` and has no ASCII uppercase letter. [`alias_for`] applies that.
//!
//! No `unsafe`. Pure and platform-independent.

use crate::apimap::valid_alias;
use crate::ini::Ini;

/// Section name the map is written under.
pub const EXPORTS_SECTION: &str = "Exports";

/// One resolved binding: canonical name, actual export name, and its RVA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    /// Canonical SDK name, for example `il2cpp_init`.
    pub canonical: String,
    /// Export name the game actually exports.
    pub actual: String,
    /// RVA of that export.
    pub export_rva: u32,
}

/// Parses an `[Exports]` value of the form `actual,hex_rva`.
///
/// Returns `None` when the value has no comma, the alias is not a plain
/// identifier (see [`valid_alias`]), or the RVA is not hexadecimal and fits in
/// `u32`.
pub fn parse_export_value(value: &str) -> Option<(&str, u32)> {
    let (actual, rva) = value.split_once(',')?;
    if !valid_alias(actual) {
        return None;
    }
    let rva = u32::from_str_radix(rva, 16).ok()?;
    Some((actual, rva))
}

/// Looks up the alias for `canonical` in the `[Exports]` section.
///
/// Mirrors `doorstop_find_native_api` (`map_refresh.c`). Returns `None` when
/// there is no entry or the entry is malformed.
pub fn alias_for(ini: &Ini, canonical: &str) -> Option<Alias> {
    if canonical.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let value = ini.get(EXPORTS_SECTION, canonical)?;
    let (actual, export_rva) = parse_export_value(value)?;
    Some(Alias { canonical: canonical.to_string(), actual: actual.to_string(), export_rva })
}

/// Returns the alias name for `canonical`, copied only if it fits in a buffer
/// of `capacity` bytes including the terminating NUL.
///
/// Mirrors `doorstop_export_alias` (`windows/il2cpp_resolver.c`): a capacity
/// below 2 fails, and so does an alias whose length is `>= capacity`.
pub fn export_alias(ini: &Ini, canonical: &str, capacity: usize) -> Option<String> {
    if capacity < 2 {
        return None;
    }
    let alias = alias_for(ini, canonical)?;
    if alias.actual.len() >= capacity {
        return None;
    }
    Some(alias.actual)
}

/// Resolves a requested export name to the name that should be queried.
///
/// Mirrors the alias step of `doorstop_resolve_export` and
/// `doorstop_get_proc_address` (`windows/il2cpp_resolver.c`). Returns the alias
/// when one exists, and `requested` unchanged otherwise.
pub fn resolve_name<'a>(ini: &'a Ini, requested: &'a str) -> &'a str {
    ini.get(EXPORTS_SECTION, requested)
        .and_then(|value| parse_export_value(value).map(|(actual, _)| actual))
        .unwrap_or(requested)
}

/// True when `requested` is `canonical` itself, or the alias of `canonical`.
///
/// Mirrors the init test in `get_proc_address_detour` (`windows/entrypoint.c`):
/// `lstrcmpA(name, "il2cpp_init") == 0 || lstrcmpA(name, init_alias) == 0`.
/// `lstrcmpA` is case-sensitive; for these identifier names it is plain
/// equality. (The runtime detour calls `lstrcmpA` itself.)
pub fn is_alias_of(ini: &Ini, canonical: &str, requested: &str) -> bool {
    if requested == canonical {
        return true;
    }
    match alias_for(ini, canonical) {
        Some(alias) => requested == alias.actual,
        None => false,
    }
}

/// Which export `bind` should use for `il2cpp_init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitTarget {
    /// The canonical `il2cpp_init` export is present. Use it.
    Canonical,
    /// Canonical is absent. Use this alias export name.
    Alias(String),
    /// Canonical is absent and no alias is known. Bind must fail.
    Missing,
}

/// Decides which `il2cpp_init` export to bind.
///
/// Canonical wins when present. Otherwise the alias from the published ini is
/// used, if there is one. With no alias the answer is `Missing`, so the bind
/// fails rather than succeeding silently. `ini` is `None` when no alias text is
/// available in the loader state.
pub fn init_target(ini: Option<&Ini>, canonical: &str, canonical_present: bool) -> InitTarget {
    if canonical_present {
        return InitTarget::Canonical;
    }
    match ini.and_then(|ini| alias_for(ini, canonical)) {
        Some(alias) => InitTarget::Alias(alias.actual),
        None => InitTarget::Missing,
    }
}

/// True when the alias's RVA equals `expected_rva`.
///
/// Mirrors the stale-export check in `ApiMap::new` (`apimap.rs`) and the
/// `lookup_export` result comparison in `native_api_discovery.c`.
pub fn rva_matches(alias: &Alias, expected_rva: u32) -> bool {
    alias.export_rva == expected_rva
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "; synthetic\r\n[Target]\r\nFormat=2\r\n\r\n[Exports]\r\n\
        il2cpp_init=x_init_9,1000\r\n\
        il2cpp_method_get_name=x_mgn,20\r\n\
        il2cpp_bad=bad-name,30\r\n\
        il2cpp_norva=x_norva,zz\r\n\
        il2cpp_nocomma=justname\r\n\
        il2cpp_empty=\r\n";

    fn ini() -> Ini {
        Ini::parse(TEXT)
    }

    #[test]
    fn parses_value_and_rejects_bad_ones() {
        assert_eq!(parse_export_value("x_init_9,1000"), Some(("x_init_9", 0x1000)));
        assert_eq!(parse_export_value("bad-name,30"), None);
        assert_eq!(parse_export_value("x_norva,zz"), None);
        assert_eq!(parse_export_value("nocomma"), None);
        assert_eq!(parse_export_value(",10"), None);
        assert_eq!(parse_export_value("x,100000000"), None);
    }

    #[test]
    fn alias_for_reads_exports_section_only() {
        let a = alias_for(&ini(), "il2cpp_init").unwrap();
        assert_eq!(a.actual, "x_init_9");
        assert_eq!(a.export_rva, 0x1000);
        assert!(alias_for(&ini(), "il2cpp_missing").is_none());
        assert!(alias_for(&ini(), "il2cpp_bad").is_none());
        assert!(alias_for(&ini(), "IL2CPP_INIT").is_none());
        let plain = Ini::parse("[Target]\nil2cpp_init=x,10\n");
        assert!(alias_for(&plain, "il2cpp_init").is_none());
    }

    #[test]
    fn export_alias_honours_capacity() {
        // "x_init_9" is 8 bytes, so it needs capacity >= 9.
        assert_eq!(export_alias(&ini(), "il2cpp_init", 9).as_deref(), Some("x_init_9"));
        assert_eq!(export_alias(&ini(), "il2cpp_init", 8), None);
        assert_eq!(export_alias(&ini(), "il2cpp_init", 1), None);
        assert_eq!(export_alias(&ini(), "il2cpp_init", 0), None);
        assert_eq!(export_alias(&ini(), "il2cpp_missing", 256), None);
    }

    #[test]
    fn resolve_name_falls_back_to_request() {
        let ini = ini();
        assert_eq!(resolve_name(&ini, "il2cpp_init"), "x_init_9");
        assert_eq!(resolve_name(&ini, "il2cpp_missing"), "il2cpp_missing");
        assert_eq!(resolve_name(&ini, "il2cpp_bad"), "il2cpp_bad");
        assert_eq!(resolve_name(&ini, "x_init_9"), "x_init_9");
    }

    #[test]
    fn is_alias_of_matches_canonical_or_alias() {
        let ini = ini();
        assert!(is_alias_of(&ini, "il2cpp_init", "il2cpp_init"));
        assert!(is_alias_of(&ini, "il2cpp_init", "x_init_9"));
        assert!(!is_alias_of(&ini, "il2cpp_init", "X_INIT_9"));
        assert!(!is_alias_of(&ini, "il2cpp_init", "IL2CPP_INIT"));
        assert!(!is_alias_of(&ini, "il2cpp_init", "other"));
        assert!(!is_alias_of(&ini, "il2cpp_missing", "x_init_9"));
    }

    #[test]
    fn init_target_prefers_canonical() {
        let ini = ini();
        assert_eq!(init_target(Some(&ini), "il2cpp_init", true), InitTarget::Canonical);
        assert_eq!(init_target(None, "il2cpp_init", true), InitTarget::Canonical);
    }

    #[test]
    fn init_target_uses_alias_when_canonical_absent() {
        let ini = ini();
        assert_eq!(
            init_target(Some(&ini), "il2cpp_init", false),
            InitTarget::Alias("x_init_9".to_string())
        );
    }

    #[test]
    fn init_target_is_missing_without_alias() {
        // No ini at all, no entry, and a malformed entry all fail closed.
        assert_eq!(init_target(None, "il2cpp_init", false), InitTarget::Missing);
        let ini = ini();
        assert_eq!(init_target(Some(&ini), "il2cpp_missing", false), InitTarget::Missing);
        assert_eq!(init_target(Some(&ini), "il2cpp_bad", false), InitTarget::Missing);
        let plain = Ini::parse("[Target]\nil2cpp_init=x_init_9,1000\n");
        assert_eq!(init_target(Some(&plain), "il2cpp_init", false), InitTarget::Missing);
    }

    /// A map with 20 bindings. Canonical `il2cpp_init` is bound to alias
    /// `x_init_9`. The others are fillers so `ApiMap::new` accepts it.
    fn rendered_map() -> crate::apimap::ApiMap {
        use crate::apimap::{ApiMap, Binding};
        use std::collections::BTreeMap;
        let mut bindings = vec![Binding {
            canonical: "il2cpp_init".into(),
            actual: "x_init_9".into(),
            export_rva: 0x1000,
        }];
        let mut exports = BTreeMap::new();
        exports.insert("x_init_9".to_string(), 0x1000u32);
        for i in 1..20u32 {
            let actual = format!("x_api_{i}");
            let rva = 0x2000 + 0x10 * i;
            exports.insert(actual.clone(), rva);
            bindings.push(Binding { canonical: format!("il2cpp_c{i}"), actual, export_rva: rva });
        }
        ApiMap::new(0xABCD, 0x9000, bindings, &exports).unwrap()
    }

    #[test]
    fn rendered_ini_alias_is_used_by_init_target() {
        // The text the loader writes to doorstop_api.ini, read back the way the
        // in-memory state reads it. The canonical name is absent in the game.
        let text = rendered_map().render_ini();
        let ini = Ini::parse(&text);
        assert_eq!(
            init_target(Some(&ini), "il2cpp_init", false),
            InitTarget::Alias("x_init_9".to_string())
        );
        assert_eq!(resolve_name(&ini, "il2cpp_init"), "x_init_9");
        assert!(is_alias_of(&ini, "il2cpp_init", "x_init_9"));
        assert_eq!(init_target(Some(&ini), "il2cpp_init", true), InitTarget::Canonical);
    }

    #[test]
    fn rendered_ini_text_is_unchanged() {
        // Golden text of the doorstop_api.ini rendering. The format is the one
        // `publish_map` in map_refresh.c writes. A change to it must be
        // deliberate, so this test fails first.
        let text = rendered_map().render_ini();
        let head = "; Generated by Doorstop from the loaded UnityPlayer and GameAssembly.\r\n\
                    [Target]\r\nFormat=2\r\nDiscovery=binary-loader-schema\r\n\
                    TimeDateStamp=abcd\r\nSizeOfImage=9000\r\n\r\n[Exports]\r\n";
        assert!(text.starts_with(head), "header changed:\n{text}");
        assert!(text.contains("il2cpp_init=x_init_9,1000\r\n"));
        assert!(text.contains("il2cpp_c1=x_api_1,2010\r\n"));
        // Keys keep map (binder) order, as `publish_map` in map_refresh.c writes them.
        assert!(text.find("il2cpp_init=").unwrap() < text.find("il2cpp_c1=").unwrap());
        assert!(text.ends_with("\r\n"));
    }

    #[test]
    fn rva_check_is_exact() {
        let a = alias_for(&ini(), "il2cpp_init").unwrap();
        assert!(rva_matches(&a, 0x1000));
        assert!(!rva_matches(&a, 0x1010));
    }
}
