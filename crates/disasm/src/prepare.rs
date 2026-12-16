//! Port of `prepare_api_map.prepare`: the pure part of map preparation, from a
//! finished discovery to the INI text and the published JSON.
//!
//! File reads, hashing of the inputs, command-line parsing, and the atomic
//! writes belong to the caller (xtask or the loader). This module only takes the
//! decoded game image, the discovery, the schema, and the digests the caller
//! computed after discovery.

use crate::canonical::{CanonicalMap, ensure_digests_stable, prepare_map, publication_json, render_ini};
use crate::discover::{Discovery, ImageDigests, all_named_exports};
use crate::image::Image;
use crate::insn::InstructionSource;
use crate::json::Json;
use crate::schema::ApiSchema;
use crate::Result;

/// The two published artifacts plus the validated map they came from.
#[derive(Debug, Clone, PartialEq)]
pub struct Prepared {
    pub map: CanonicalMap,
    /// Contents of `doorstop_api.ini`.
    pub ini: String,
    /// Contents of `api-map.json` (before pretty printing).
    pub json: Json,
}

/// Port of `prepare(unity_path, game_path)` after discovery.
///
/// * `game` is the decoded GameAssembly image.
/// * `paths` are the resolved `(unity_player, game_assembly)` paths, recorded
///   verbatim in the JSON.
/// * `digests_after` are the digests the caller took after discovery; they must
///   equal `discovery.digests`, or the binaries changed mid-run.
///
/// Order follows Python: canonicalize and semantic checks, publication
/// invariants, per-alias executable-local-code check, then the stability check,
/// then rendering.
pub fn prepare(
    game: &dyn InstructionSource,
    discovery: &Discovery,
    schema: &ApiSchema,
    paths: (&str, &str),
    digests_after: &ImageDigests,
) -> Result<Prepared> {
    let image = Image::new(game);
    let map = prepare_map(&image, discovery, schema)?;
    ensure_digests_stable(&discovery.digests, digests_after)?;
    let exports = all_named_exports(&image)?;
    let target = (image.timestamp(), image.size());
    let ini = render_ini(&map, &exports, target.0, target.1)?;
    let json = publication_json(discovery, &map, target, paths);
    Ok(Prepared { map, ini, json })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discover::discover;
    use crate::schema::load_schema;
    use crate::testkit::{BinderOpts, api_names, binder_fixture, synthetic_schema_text};

    #[test]
    fn prepare_refuses_a_binder_without_native_anchor_bodies() {
        // A synthetic binder has no getter or init bodies, so the anchor stage
        // refuses before any output is rendered. Nothing is produced on refusal.
        let digests = ImageDigests { unity_sha256: "u".repeat(64), game_sha256: "g".repeat(64) };
        let names = api_names(100);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        let d = discover(&unity, &game, digests.clone()).unwrap();
        let schema = load_schema(&synthetic_schema_text(105, 5)).unwrap();
        let err = prepare(&game, &d, &schema, ("u.dll", "g.dll"), &digests).unwrap_err();
        assert!(err.to_string().contains("Missing native anchor API"), "{err}");
    }
}
