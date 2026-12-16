//! Native IL2CPP API discovery.
//!
//! * [`native`], [`image`], [`semantics`] and [`schema`] are the direct port
//!   of the shipped C loader (`native_api_discovery.c`, `native_api_image.c`,
//!   `native_api_semantics.c`, `native_api_schema.h`). The loader runs this
//!   over the live mapped UnityPlayer and GameAssembly images
//!   (`ffi::api_map`), with `carx_disasm::capstone` in place of Capstone.
//! * [`discover_map`] is the offline Python reference algorithm
//!   (`src/ApiResolver`) over file bytes, through `carx-disasm`. It is kept
//!   for the offline tools and tests; the loader does not use it.
//!
//! Safe code only.

pub mod image;
pub mod native;
pub mod schema;
pub mod semantics;
#[cfg(test)]
mod native_tests;

use carx_disasm::{
    discover::{discover, ImageDigests},
    load_schema,
    pe_source::PeSource,
    prepare, Error as DisasmError,
};

use crate::apimap::{ApiMap, Binding, MapError};

/// Embedded SDK declaration list (public declarations only). It names the
/// canonical API for each binding. Compiled in, so the loader never reads it
/// from disk at run time.
pub const SCHEMA_JSON: &str = include_str!("../data/il2cpp-api-schema.json");

/// Why discovery did not produce a map. The text is what the diagnostic log
/// records.
#[derive(Debug)]
pub enum DiscoveryError {
    /// A PE image could not be read or decoded.
    Image(String),
    /// Binder discovery or the semantic checks rejected the images.
    Analysis(String),
    /// The produced map failed the loader's own validation.
    Map(MapError),
}

impl std::fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DiscoveryError::Image(m) => write!(f, "could not read the native images: {m}"),
            DiscoveryError::Analysis(m) => write!(f, "{m}"),
            DiscoveryError::Map(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DiscoveryError {}

fn analysis(e: DisasmError) -> DiscoveryError {
    DiscoveryError::Analysis(e.to_string())
}

/// Discovers the alias map from the bytes of `UnityPlayer.dll` and
/// `GameAssembly.dll`.
///
/// `unity` and `game` must be the exact files the process has mapped. The
/// digests recorded during discovery are compared with the supplied bytes, so
/// a substituted file is rejected.
pub fn discover_map(unity: &[u8], game: &[u8]) -> Result<ApiMap, DiscoveryError> {
    let unity_src = PeSource::new(unity).map_err(|e| DiscoveryError::Image(format!("UnityPlayer: {e}")))?;
    let game_src = PeSource::new(game).map_err(|e| DiscoveryError::Image(format!("GameAssembly: {e}")))?;
    let digests = ImageDigests {
        unity_sha256: carx_disasm::sha256::sha256_hex(unity),
        game_sha256: carx_disasm::sha256::sha256_hex(game),
    };
    let found = discover(&unity_src, &game_src, digests.clone()).map_err(analysis)?;
    let schema = load_schema(SCHEMA_JSON).map_err(analysis)?;
    let prepared = prepare(
        &game_src,
        &found,
        &schema,
        ("UnityPlayer.dll", "GameAssembly.dll"),
        &digests,
    )
    .map_err(analysis)?;

    let rva_of = |alias: &str| -> Result<u64, DiscoveryError> {
        found
            .bindings
            .iter()
            .find(|b| b.actual == alias)
            .map(|b| b.export_rva)
            .ok_or_else(|| DiscoveryError::Analysis(format!("mapped alias {alias} has no binding record")))
    };
    let mut bindings = Vec::with_capacity(prepared.map.mapping.len());
    for (canonical, alias) in &prepared.map.mapping {
        bindings.push(Binding {
            canonical: canonical.clone(),
            actual: alias.clone(),
            export_rva: rva_of(alias)? as u32,
        });
    }

    let image = game_src.image();
    let exports = carx_disasm::discover::all_named_exports(&carx_disasm::Image::new(&game_src)).map_err(analysis)?;
    let exports: std::collections::BTreeMap<String, u32> =
        exports.into_iter().map(|(name, rva)| (name, rva as u32)).collect();
    ApiMap::new(image.timestamp, image.size_of_image, bindings, &exports).map_err(DiscoveryError::Map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_schema_is_present_and_loads() {
        let schema = load_schema(SCHEMA_JSON).expect("embedded schema loads");
        assert!(schema.functions.len() >= 100);
    }

    #[test]
    fn garbage_images_fail_cleanly() {
        assert!(matches!(discover_map(&[], &[]), Err(DiscoveryError::Image(_))));
        assert!(matches!(discover_map(b"MZ", b"MZ"), Err(DiscoveryError::Image(_))));
    }

    #[test]
    fn analysis_errors_keep_their_text() {
        let e = DiscoveryError::Analysis("x".into());
        assert_eq!(e.to_string(), "x");
    }
}
