//! Native IL2CPP API alias map: validation, lookup, and the `doorstop_api.ini`
//! format consumed by the managed metadata bootstrap.
//!
//! Discovery itself runs through `carx-disasm` (see `discovery.rs`). This module
//! holds the result as data and enforces the rules that the C code enforces in
//! `il2cpp_resolver.c` and `native_api_discovery.c`:
//!
//! * a canonical name maps to exactly one validated alias;
//! * the alias must be a plain identifier (`[A-Za-z0-9_]+`);
//! * an alias must be a real export of the game image;
//! * canonical names and aliases are each unique;
//! * the map is used only for the module it was built from.

use std::collections::{BTreeMap, BTreeSet};

/// One validated binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// Canonical SDK name (for example `il2cpp_init`).
    pub canonical: String,
    /// Export name the game actually exports (the alias).
    pub actual: String,
    /// RVA of that export in the game image.
    pub export_rva: u32,
}

/// A validated alias map for one `GameAssembly.dll` identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiMap {
    /// PE `TimeDateStamp` of the game image.
    pub timestamp: u32,
    /// PE `SizeOfImage` of the game image.
    pub size_of_image: u32,
    bindings: Vec<Binding>,
}

/// Why a map is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapError {
    /// The alias is not a plain identifier.
    InvalidAlias(String),
    /// The same canonical name appears twice.
    DuplicateCanonical(String),
    /// The same alias appears twice.
    DuplicateAlias(String),
    /// The alias is not an export of the image.
    NotAnExport(String),
    /// The export RVA disagrees with the image's export table.
    StaleExport(String),
    /// Too few bindings to trust the map.
    TooFewBindings(usize),
}

impl std::fmt::Display for MapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MapError::InvalidAlias(a) => write!(f, "invalid alias {a:?}"),
            MapError::DuplicateCanonical(c) => write!(f, "duplicate canonical name {c}"),
            MapError::DuplicateAlias(a) => write!(f, "duplicate alias {a}"),
            MapError::NotAnExport(a) => write!(f, "alias {a} is not an export of the image"),
            MapError::StaleExport(a) => write!(f, "export address of {a} is stale"),
            MapError::TooFewBindings(n) => write!(f, "only {n} bindings; a map needs at least 20"),
        }
    }
}

impl std::error::Error for MapError {}

/// Minimum binding count, matching `MIN_REFERENCES` / `MIN_EXPORTS` in carx-disasm.
pub const MIN_BINDINGS: usize = 20;

/// Returns true for an alias the C loader accepts: `[A-Za-z0-9_]+`.
pub fn valid_alias(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl ApiMap {
    /// Validates `bindings` against the game's export inventory.
    ///
    /// `exports` maps every named export of the game image to its RVA.
    pub fn new(
        timestamp: u32,
        size_of_image: u32,
        bindings: Vec<Binding>,
        exports: &BTreeMap<String, u32>,
    ) -> Result<Self, MapError> {
        if bindings.len() < MIN_BINDINGS {
            return Err(MapError::TooFewBindings(bindings.len()));
        }
        let mut canon = BTreeSet::new();
        let mut alias = BTreeSet::new();
        for b in &bindings {
            if !valid_alias(&b.actual) {
                return Err(MapError::InvalidAlias(b.actual.clone()));
            }
            if !canon.insert(b.canonical.as_str()) {
                return Err(MapError::DuplicateCanonical(b.canonical.clone()));
            }
            if !alias.insert(b.actual.as_str()) {
                return Err(MapError::DuplicateAlias(b.actual.clone()));
            }
            match exports.get(&b.actual) {
                None => return Err(MapError::NotAnExport(b.actual.clone())),
                Some(rva) if *rva != b.export_rva => return Err(MapError::StaleExport(b.actual.clone())),
                Some(_) => {}
            }
        }
        Ok(Self { timestamp, size_of_image, bindings })
    }

    /// Alias for a canonical name, if the map has one.
    pub fn alias_for(&self, canonical: &str) -> Option<&Binding> {
        self.bindings.iter().find(|b| b.canonical == canonical)
    }

    /// Number of bindings.
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    /// True when there are no bindings. Such a map is never produced by
    /// [`ApiMap::new`].
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// All bindings, in discovery order.
    pub fn bindings(&self) -> &[Binding] {
        &self.bindings
    }

    /// Renders the `doorstop_api.ini` text in the format the C
    /// `publish_map` wrote. Keys are sorted by canonical name, which makes the
    /// output deterministic.
    pub fn render_ini(&self) -> String {
        let mut out = String::new();
        out.push_str("; Generated by Doorstop from the loaded UnityPlayer and GameAssembly.\r\n");
        out.push_str("[Target]\r\nFormat=2\r\nDiscovery=binary-loader-schema\r\n");
        out.push_str(&format!("TimeDateStamp={:x}\r\nSizeOfImage={:x}\r\n\r\n[Exports]\r\n", self.timestamp, self.size_of_image));
        let mut sorted: Vec<&Binding> = self.bindings.iter().collect();
        sorted.sort_by(|a, b| a.canonical.cmp(&b.canonical));
        for b in sorted {
            out.push_str(&format!("{}={},{:x}\r\n", b.canonical, b.actual, b.export_rva));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(n: usize) -> (Vec<Binding>, BTreeMap<String, u32>) {
        let mut bindings = Vec::new();
        let mut exports = BTreeMap::new();
        for i in 0..n {
            let actual = format!("x_api_{i}");
            let rva = 0x1000 + 0x20 * i as u32;
            exports.insert(actual.clone(), rva);
            bindings.push(Binding { canonical: format!("il2cpp_c{i}"), actual, export_rva: rva });
        }
        (bindings, exports)
    }

    #[test]
    fn valid_map_round_trips_lookup() {
        let (b, e) = fixture(20);
        let map = ApiMap::new(0xABCD, 0x9000, b, &e).unwrap();
        assert_eq!(map.len(), 20);
        assert_eq!(map.alias_for("il2cpp_c3").unwrap().actual, "x_api_3");
        assert!(map.alias_for("missing").is_none());
    }

    #[test]
    fn rejects_small_maps() {
        let (b, e) = fixture(19);
        assert_eq!(ApiMap::new(0, 0, b, &e), Err(MapError::TooFewBindings(19)));
    }

    #[test]
    fn rejects_non_identifier_aliases() {
        let (mut b, e) = fixture(20);
        b[0].actual = "bad-name".into();
        assert!(matches!(ApiMap::new(0, 0, b, &e), Err(MapError::InvalidAlias(_))));
    }

    #[test]
    fn rejects_empty_alias() {
        assert!(!valid_alias(""));
        assert!(valid_alias("il2cpp_init"));
        assert!(!valid_alias("il2cpp init"));
    }

    #[test]
    fn rejects_duplicates() {
        let (mut b, e) = fixture(20);
        b[1].canonical = b[0].canonical.clone();
        assert!(matches!(ApiMap::new(0, 0, b, &e), Err(MapError::DuplicateCanonical(_))));

        let (mut b, e) = fixture(20);
        b[1].actual = b[0].actual.clone();
        b[1].export_rva = b[0].export_rva;
        assert!(matches!(ApiMap::new(0, 0, b, &e), Err(MapError::DuplicateAlias(_))));
    }

    #[test]
    fn rejects_alias_that_is_not_an_export() {
        let (b, mut e) = fixture(20);
        e.remove("x_api_5");
        assert!(matches!(ApiMap::new(0, 0, b, &e), Err(MapError::NotAnExport(_))));
    }

    #[test]
    fn rejects_stale_export_address() {
        let (mut b, e) = fixture(20);
        b[2].export_rva += 0x10;
        assert!(matches!(ApiMap::new(0, 0, b, &e), Err(MapError::StaleExport(_))));
    }

    #[test]
    fn ini_is_sorted_and_hex() {
        let (b, e) = fixture(20);
        let map = ApiMap::new(0xABCD, 0x9000, b, &e).unwrap();
        let ini = map.render_ini();
        assert!(ini.contains("[Target]\r\nFormat=2\r\nDiscovery=binary-loader-schema\r\n"));
        assert!(ini.contains("TimeDateStamp=abcd\r\nSizeOfImage=9000\r\n"));
        let first = ini.find("il2cpp_c0=").unwrap();
        let second = ini.find("il2cpp_c1=").unwrap();
        assert!(first < second);
        assert!(ini.contains("il2cpp_c0=x_api_0,1000\r\n"));
    }
}
