//! Port of `canonicalize_bindings` and `prepare_api_map.py`'s `prepare` /
//! `validate_map`: assign canonical `il2cpp_*` identities to the loader's
//! bindings only after the compiler-feature profile, declaration order,
//! getter contracts, and critical anchors agree, and build the published map.

use std::collections::{BTreeMap, BTreeSet};

use crate::anchors::validate_critical_anchors;
use crate::discover::{Binding, Discovery, Exports, ImageDigests, Rejection};
use crate::evidence::Check;
use crate::getters::Semantic;
use crate::image::Image;
use crate::json::{self, Json, arr, hex, num, obj, s};
use crate::schema::{ApiSchema, Declaration};
use crate::{Error, Result};

/// Required APIs for publication, from `prepare_api_map.REQUIRED_APIS`.
pub const PUBLISH_REQUIRED: [&str; 3] = ["il2cpp_init", "il2cpp_runtime_invoke", "il2cpp_method_get_name"];
/// Largest allowed run of consecutive declarations without an anchor.
pub const MAX_UNANCHORED_INTERVAL: usize = 20;
/// Discovery method string written to publications.
pub const DISCOVERY_METHOD: &str = "binary-loader-schema-and-native-semantics";

fn map_error<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Map(message.into()))
}

/// One binding joined with its canonical declaration.
#[derive(Debug, Clone, PartialEq)]
pub struct Witness {
    pub canonical: String,
    /// The loader binding this witness joins. Its fields are serialized first,
    /// as Python's `dict(binding, canonical=..., ...)` did.
    pub binding: Binding,
    pub return_type: String,
    pub parameters: String,
    pub group: String,
}

impl Witness {
    fn to_json(&self) -> Json {
        let b = &self.binding;
        obj(vec![
            ("actual", s(&b.actual)),
            ("export_rva", hex(b.export_rva)),
            ("slot_rva", hex(b.slot_rva)),
            ("string_rva", hex(b.string_rva)),
            ("load_rva", hex(b.load_rva)),
            ("call_rva", hex(b.call_rva)),
            ("store_rva", hex(b.store_rva)),
            ("call_target", b.call_target.to_json()),
            ("index", num(b.index as u64)),
            ("canonical", s(&self.canonical)),
            ("prototype", obj(vec![("return_type", s(&self.return_type)), ("parameters", s(&self.parameters))])),
            ("declaration_group", s(&self.group)),
        ])
    }
}

/// Identity of the SDK schema the map was built against.
#[derive(Debug, Clone, PartialEq)]
pub struct SchemaInfo {
    pub contract: String,
    /// Provenance records, verbatim from the schema file.
    pub sources: Json,
    pub compile_profile_enabled: bool,
    pub declaration_count: usize,
    pub schema_sha256: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SemanticValidation {
    pub check_count: usize,
    pub anchored_api_count: usize,
    pub maximum_unanchored_interval: usize,
    pub anchored_apis: Vec<String>,
    pub checks: Vec<Check>,
}

/// The canonical result, before publication.
#[derive(Debug, Clone, PartialEq)]
pub struct CanonicalMap {
    /// canonical `il2cpp_*` -> export name.
    pub mapping: BTreeMap<String, String>,
    /// Witnesses in declaration order.
    pub witnesses: Vec<Witness>,
    pub semantic: SemanticValidation,
    pub schema: SchemaInfo,
    /// Recorded `canonical_slot_count` (bindings the loader declared).
    pub canonical_slot_count: usize,
    /// Recorded `mapping_count`. Kept separate from `mapping.len()` so that a
    /// corrupt record is refused by [`validate_map`], as in Python.
    pub mapping_count: usize,
    /// Binding sites that were recognized but not validated. Always empty for a
    /// map produced by [`canonicalize`]; non-empty means the map is incomplete.
    pub rejected: Vec<Rejection>,
    /// Declarations with no binding. Always empty for a map produced by [`canonicalize`].
    pub unmapped: Vec<String>,
}

impl CanonicalMap {
    /// `mapping` in declaration order, as Python's dict preserved it.
    fn mapping_json(&self) -> Json {
        let mut seen: BTreeSet<&String> = BTreeSet::new();
        let mut fields: Vec<(String, Json)> = Vec::new();
        for witness in &self.witnesses {
            if let Some(alias) = self.mapping.get(&witness.canonical) {
                if seen.insert(&witness.canonical) {
                    fields.push((witness.canonical.clone(), s(alias)));
                }
            }
        }
        for (canonical, alias) in &self.mapping {
            if !seen.contains(canonical) {
                fields.push((canonical.clone(), s(alias)));
            }
        }
        Json::Object(fields)
    }

    pub fn to_json(&self) -> Json {
        let checks = self.semantic.checks.iter().map(Check::to_json).collect();
        let rejected = self
            .rejected
            .iter()
            .map(|r| {
                let mut fields = vec![("actual", s(&r.actual))];
                if let Some(load) = r.load_rva {
                    fields.push(("load_rva", hex(load)));
                }
                fields.push(("reason", s(&r.reason)));
                obj(fields)
            })
            .collect();
        obj(vec![
            ("mapping", self.mapping_json()),
            ("witnesses", arr(self.witnesses.iter().map(Witness::to_json).collect())),
            (
                "semantic_validation",
                obj(vec![
                    ("passed", Json::Bool(true)),
                    ("check_count", num(self.semantic.check_count as u64)),
                    ("anchored_api_count", num(self.semantic.anchored_api_count as u64)),
                    ("maximum_unanchored_interval", num(self.semantic.maximum_unanchored_interval as u64)),
                    ("anchored_apis", arr(self.semantic.anchored_apis.iter().map(|a| s(a)).collect())),
                    ("checks", arr(checks)),
                ]),
            ),
            (
                "schema",
                // Key order matches the Python dict literal.
                obj(vec![
                    ("contract", s(&self.schema.contract)),
                    ("compile_features", obj(vec![("IL2CPP_ENABLE_PROFILER", Json::Bool(self.schema.compile_profile_enabled))])),
                    ("declaration_count", num(self.schema.declaration_count as u64)),
                    ("sources", self.schema.sources.clone()),
                    ("schema_sha256", s(&self.schema.schema_sha256)),
                ]),
            ),
            ("mapping_count", num(self.mapping_count as u64)),
            ("canonical_slot_count", num(self.canonical_slot_count as u64)),
            ("unmapped", arr(self.unmapped.iter().map(|u| s(u)).collect())),
            ("rejected", arr(rejected)),
            ("uses_symbols", Json::Bool(false)),
        ])
    }
}

/// Select the one declaration profile whose size equals the binding count.
fn select_profile(schema: &ApiSchema, binding_count: usize) -> Result<(bool, Vec<Declaration>)> {
    let candidates: Vec<_> = schema.profiles().into_iter().filter(|p| p.functions.len() == binding_count).collect();
    if candidates.len() != 1 {
        return Err(Error::Schema(
            "The native API binder does not match one unambiguous declared compiler-feature profile".into(),
        ));
    }
    let profile = candidates.into_iter().next().map(|p| (p.profiler_enabled, p.functions));
    profile.ok_or_else(|| Error::Schema("profile selection failed".into()))
}

/// Port of the identity check at the start of `canonicalize_bindings`: the
/// supplied image bytes must hash to the digests recorded in the discovery.
/// The caller reads the files; this crate never writes to them.
pub fn check_image_bytes(discovery: &Discovery, unity: &[u8], game: &[u8]) -> Result<()> {
    if crate::sha256::sha256_hex(unity) != discovery.digests.unity_sha256
        || crate::sha256::sha256_hex(game) != discovery.digests.game_sha256
    {
        return Err(Error::Schema("Native binding evidence does not match the supplied binary images".into()));
    }
    Ok(())
}

/// Port of the "binaries changed while discovery was running" check in `prepare`:
/// the digests taken before and after discovery must be equal.
pub fn ensure_digests_stable(before: &ImageDigests, after: &ImageDigests) -> Result<()> {
    if before != after {
        return map_error("Game binaries changed while API discovery was running");
    }
    Ok(())
}

/// Port of `canonicalize_bindings` (minus file re-hashing, which the caller does:
/// [`check_image_bytes`] must already have passed for `discovery.digests`).
///
/// `game_exports` is the local, executable export inventory of the game image.
pub fn canonicalize(
    game: &Image,
    discovery: &Discovery,
    schema: &ApiSchema,
    game_exports: &Exports,
) -> Result<CanonicalMap> {
    if discovery.binding_count != discovery.bindings.len() {
        return Err(Error::Schema("Native binding count is inconsistent".into()));
    }
    let (profiler_enabled, functions) = select_profile(schema, discovery.bindings.len())?;

    let mut mapping: BTreeMap<String, String> = BTreeMap::new();
    let mut witnesses = Vec::new();
    let mut last_call: Option<u64> = None;
    for (index, (function, binding)) in functions.iter().zip(discovery.bindings.iter()).enumerate() {
        if binding.index != index || last_call.is_some_and(|c| binding.call_rva <= c) {
            return Err(Error::Schema("Native API bindings are not in validated loader declaration order".into()));
        }
        last_call = Some(binding.call_rva);
        let alias = &binding.actual;
        if game_exports.get(alias) != Some(&binding.export_rva) {
            return Err(Error::Schema("A native binding export address is stale or inconsistent".into()));
        }
        mapping.insert(function.name.clone(), alias.clone());
        witnesses.push(Witness {
            canonical: function.name.clone(),
            binding: binding.clone(),
            return_type: function.return_type.clone(),
            parameters: function.parameters.clone(),
            group: function.group.clone(),
        });
    }
    let aliases: BTreeSet<&String> = mapping.values().collect();
    if aliases.len() != mapping.len() {
        return Err(Error::Schema("Canonical API bindings contain duplicate aliases".into()));
    }

    // Getter contracts and critical anchors.
    let mut semantic = Semantic::new(game, game_exports, &mapping);
    semantic.validate_getter_anchors()?;
    let mut checks = std::mem::take(&mut semantic.checks);
    let critical = validate_critical_anchors(game, game_exports, &mapping)?;
    for mut check in critical {
        if check.api.as_deref() == Some("il2cpp_memory_pool_get_region_size") {
            check.apis = vec!["il2cpp_memory_pool_get_region_size".into(), "il2cpp_memory_pool_set_region_size".into()];
        } else if let Some(api) = check.api.clone() {
            check.apis = vec![api];
        }
        checks.push(check);
    }

    // Distribution: no run of more than MAX_UNANCHORED_INTERVAL declarations without an anchor.
    let covered: BTreeSet<String> = checks.iter().flat_map(|c| c.apis.iter().cloned()).collect();
    let mut gap = 0usize;
    let mut maximum_gap = 0usize;
    for function in &functions {
        if covered.contains(&function.name) {
            maximum_gap = maximum_gap.max(gap);
            gap = 0;
        } else {
            gap += 1;
        }
    }
    maximum_gap = maximum_gap.max(gap);
    if maximum_gap > MAX_UNANCHORED_INTERVAL {
        return Err(Error::Schema("The API contract does not have sufficiently distributed semantic anchors".into()));
    }

    let check_count = checks.len();
    let anchored_apis: Vec<String> = covered.iter().cloned().collect();
    let mapping_count = mapping.len();
    Ok(CanonicalMap {
        mapping,
        witnesses,
        semantic: SemanticValidation {
            check_count,
            anchored_api_count: covered.len(),
            maximum_unanchored_interval: maximum_gap,
            anchored_apis,
            checks,
        },
        schema: SchemaInfo {
            contract: schema.contract.clone(),
            sources: schema.sources.clone(),
            compile_profile_enabled: profiler_enabled,
            declaration_count: functions.len(),
            schema_sha256: schema.sha256.clone(),
        },
        canonical_slot_count: discovery.bindings.len(),
        mapping_count,
        rejected: Vec::new(),
        unmapped: Vec::new(),
    })
}

/// Port of `prepare_api_map.validate_map`: publication invariants on a map.
pub fn validate_map(map: &CanonicalMap, exports: &Exports) -> Result<()> {
    // Python reports every missing name, sorted and comma-joined.
    let mut missing: Vec<&str> = PUBLISH_REQUIRED.iter().copied().filter(|n| !map.mapping.contains_key(*n)).collect();
    if !missing.is_empty() {
        missing.sort_unstable();
        return map_error(format!("Required APIs are missing: {}", missing.join(", ")));
    }
    if !map.rejected.is_empty() || !map.unmapped.is_empty() || map.mapping_count != map.canonical_slot_count {
        return map_error("API recovery was incomplete; no runtime map will be written");
    }
    let aliases: BTreeSet<&String> = map.mapping.values().collect();
    if map.mapping.len() != map.mapping_count || aliases.len() != map.mapping.len() {
        return map_error("Invalid or ambiguous API mapping count");
    }
    let witness_names: BTreeSet<&str> = map.witnesses.iter().map(|w| w.canonical.as_str()).collect();
    let mapping_names: BTreeSet<&str> = map.mapping.keys().map(String::as_str).collect();
    if witness_names.len() != map.witnesses.len() || witness_names != mapping_names {
        return map_error("Every API must have one unique native binding witness");
    }
    for (canonical, alias) in &map.mapping {
        if !valid_canonical(canonical) {
            return map_error(format!("Invalid canonical API name: {canonical:?}"));
        }
        if !valid_alias(alias) || !exports.contains_key(alias) {
            return map_error(format!("Invalid or absent export for {canonical}"));
        }
        let witness = map.witnesses.iter().find(|w| &w.canonical == canonical);
        match witness {
            Some(w) if &w.binding.actual == alias && exports.get(alias) == Some(&w.binding.export_rva) => {}
            _ => return map_error(format!("Missing or inconsistent loader witness for {canonical}")),
        }
    }
    Ok(())
}

/// `il2cpp_[A-Za-z0-9_]+`
pub fn valid_canonical(name: &str) -> bool {
    name.strip_prefix("il2cpp_").is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// `[A-Za-z0-9_]+`
pub fn valid_alias(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Rendered `[Exports]` INI text, as `prepare_api_map.prepare` produced it.
/// Sorted by canonical name. `target` supplies the PE identity.
pub fn render_ini(map: &CanonicalMap, exports: &Exports, timestamp: u32, size_of_image: u64) -> Result<String> {
    let mut out = String::new();
    out.push_str("; Generated offline from native binder dataflow, SDK declarations, and native semantics.\n");
    out.push_str("; Regenerated automatically when target inputs change.\n");
    out.push_str("[Target]\nFormat=2\nDiscovery=binary-loader-schema\n");
    out.push_str(&format!("TimeDateStamp={timestamp:x}\nSizeOfImage={size_of_image:x}\n\n[Exports]\n"));
    for (name, alias) in &map.mapping {
        let rva = exports.get(alias).copied().ok_or_else(|| Error::Map(format!("absent export {alias}")))?;
        out.push_str(&format!("{name}={alias},{rva:x}\n"));
    }
    Ok(out)
}

/// Full published-map JSON, as `prepare` produced it: discovery evidence merged
/// with the canonical map, plus format-2 markers and the target identity.
///
/// Key order follows Python's `dict.update` sequence. `paths` are the resolved
/// input paths, which the caller supplies (this crate does not resolve paths).
pub fn publication_json(discovery: &Discovery, map: &CanonicalMap, target: (u32, u64), paths: (&str, &str)) -> Json {
    let mut fields = match discovery.to_json() {
        Json::Object(fields) => fields,
        other => vec![("discovery".to_string(), other)],
    };
    // Python's `dict(discovery)` lists the input paths directly after `method`.
    let at = fields.iter().position(|(k, _)| k == "method").map_or(0, |i| i + 1);
    fields.insert(at, ("unity_player".to_string(), s(paths.0)));
    fields.insert(at + 1, ("game_assembly".to_string(), s(paths.1)));
    let mut out = Json::Object(fields);
    if let Json::Object(canonical_fields) = map.to_json() {
        for (key, value) in canonical_fields {
            out = json::merged(out, vec![(key.as_str(), value)]);
        }
    }
    json::merged(
        out,
        vec![
            ("format", num(2)),
            ("method", s(DISCOVERY_METHOD)),
            ("uses_symbols", Json::Bool(false)),
            ("pdb_used", Json::Bool(false)),
            ("canonical_slot_count", num(discovery.binding_count as u64)),
            ("mapping_count", num(map.mapping.len() as u64)),
            ("rejected", arr(vec![])),
            ("unmapped", arr(vec![])),
            ("target", obj(vec![("timestamp", num(u64::from(target.0))), ("size_of_image", num(target.1))])),
        ],
    )
}

/// True when `rva` is executable local code: not inside the export directory,
/// and inside an executable section. Port of the per-alias check in `prepare`.
pub fn executable_local_code(game: &Image, rva: u64) -> bool {
    let Some(table) = game.export_table() else { return false };
    let (dir_rva, dir_size) = table.directory;
    let in_directory = rva >= dir_rva && rva - dir_rva < dir_size;
    !in_directory && game.section(rva).is_some_and(|sec| sec.executable)
}

/// Build the map from a discovery plus schema, then validate it (`prepare`).
///
/// Checks that the semantic validation passed with evidence, that every alias is
/// an executable, non-directory local export, and then the publication invariants.
pub fn prepare_map(game: &Image, discovery: &Discovery, schema: &ApiSchema) -> Result<CanonicalMap> {
    let all = crate::discover::all_named_exports(game)?;
    let local = crate::discover::export_inventory(game)?;
    let map = canonicalize(game, discovery, schema, &local)?;
    if map.semantic.checks.is_empty() {
        return map_error("Native API semantic validation did not establish a complete match");
    }
    validate_map(&map, &all)?;
    for alias in map.mapping.values() {
        let Some(&rva) = all.get(alias) else {
            return map_error(format!("Invalid or absent export for {alias}"));
        };
        if !executable_local_code(game, rva) {
            return map_error(format!("API export is not executable local code: {alias}"));
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discover::{CallTarget, ImageDigests, discover};
    use crate::image::Image;
    use crate::insn::ExportTable;
    use crate::schema::load_schema;
    use crate::testkit::{BinderOpts, FakeImage, api_names, binder_fixture, synthetic_schema_text};

    fn binding(index: usize, actual: &str, export_rva: u64) -> Binding {
        Binding {
            index,
            actual: actual.into(),
            export_rva,
            slot_rva: 0,
            string_rva: 0,
            load_rva: 0,
            call_rva: 0,
            store_rva: 0,
            call_target: CallTarget::Direct(0),
        }
    }

    fn witness(canonical: &str, index: usize, actual: &str, export_rva: u64) -> Witness {
        Witness {
            canonical: canonical.into(),
            binding: binding(index, actual, export_rva),
            return_type: "int".into(),
            parameters: "void".into(),
            group: "g".into(),
        }
    }

    /// A self-consistent map of `n` (>= 3) entries. Declaration order is
    /// `canonical`, which is deliberately not sorted, so the witness order
    /// differs from the `BTreeMap` order. Slot `i` maps to alias `il2cpp_fn_i`.
    /// The first three canonical names are the publication-required APIs.
    fn sample_map(n: usize) -> (CanonicalMap, Exports) {
        assert!(n >= 3);
        let names = api_names(n);
        let canonical: Vec<String> = ["il2cpp_init", "il2cpp_runtime_invoke", "il2cpp_method_get_name"]
            .iter()
            .map(|s| s.to_string())
            .chain((3..n).map(|i| format!("il2cpp_c{i}")))
            .collect();
        let exports: Exports = names.iter().enumerate().map(|(i, a)| (a.clone(), 0x1000 + 0x20 * i as u64)).collect();
        let mapping: BTreeMap<String, String> = canonical.iter().cloned().zip(names.iter().cloned()).collect();
        let witnesses = canonical
            .iter()
            .zip(names.iter())
            .enumerate()
            .map(|(i, (c, a))| witness(c, i, a, exports[a]))
            .collect();
        let map = CanonicalMap {
            mapping,
            witnesses,
            semantic: SemanticValidation {
                check_count: 0,
                anchored_api_count: 0,
                maximum_unanchored_interval: 0,
                anchored_apis: vec![],
                checks: vec![],
            },
            schema: SchemaInfo {
                contract: "c".into(),
                sources: Json::Array(vec![]),
                compile_profile_enabled: false,
                declaration_count: n,
                schema_sha256: "0".repeat(64),
            },
            canonical_slot_count: n,
            mapping_count: n,
            rejected: vec![],
            unmapped: vec![],
        };
        (map, exports)
    }

    fn keys(value: &Json) -> Vec<&str> {
        match value {
            Json::Object(fields) => fields.iter().map(|(k, _)| k.as_str()).collect(),
            _ => panic!("not an object"),
        }
    }

    fn digests() -> ImageDigests {
        ImageDigests { unity_sha256: "u".repeat(64), game_sha256: "g".repeat(64) }
    }

    #[test]
    fn complete_unique_witnesses_are_accepted() {
        let (map, exports) = sample_map(4);
        validate_map(&map, &exports).unwrap();
    }

    #[test]
    fn critical_api_cannot_be_omitted() {
        for name in PUBLISH_REQUIRED {
            let (mut map, exports) = sample_map(4);
            map.mapping.remove(name);
            let err = validate_map(&map, &exports).unwrap_err();
            assert!(err.to_string().contains("Required APIs"), "{name}: {err}");
        }
    }

    #[test]
    fn duplicate_aliases_and_inconsistent_counts_are_rejected() {
        let (mut map, exports) = sample_map(4);
        let first = map.mapping.keys().next().unwrap().clone();
        let second = map.mapping.keys().nth(1).unwrap().clone();
        let alias = map.mapping[&second].clone();
        map.mapping.insert(first, alias);
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("ambiguous"));

        let (mut map, exports) = sample_map(4);
        map.canonical_slot_count += 1;
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("incomplete"));

        let (mut map, exports) = sample_map(4);
        map.mapping_count += 1;
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("incomplete"));
    }

    #[test]
    fn partial_discovery_is_refused_by_rejected_or_unmapped_records() {
        let (mut map, exports) = sample_map(4);
        map.rejected.push(Rejection { actual: "undetermined".into(), load_rva: None, reason: "r".into() });
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("incomplete"));

        let (mut map, exports) = sample_map(4);
        map.unmapped.push("il2cpp_missing".into());
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("incomplete"));
    }

    #[test]
    fn missing_duplicate_or_extra_witnesses_are_rejected() {
        let (mut map, exports) = sample_map(4);
        map.witnesses.pop();
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("unique native binding witness"));

        let (mut map, exports) = sample_map(4);
        let dup = map.witnesses[0].clone();
        map.witnesses.push(dup);
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("unique native binding witness"));

        let (mut map, exports) = sample_map(4);
        map.witnesses.push(witness("il2cpp_extra", 99, "Extra", 0x1000));
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("unique native binding witness"));
    }

    #[test]
    fn mismatched_alias_rva_or_nonexported_alias_is_rejected() {
        let (mut map, exports) = sample_map(4);
        map.witnesses[0].binding.actual = "UnrelatedAlias".into();
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("inconsistent loader witness"));

        let (mut map, exports) = sample_map(4);
        map.witnesses[0].binding.export_rva += 1;
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("inconsistent loader witness"));

        let (map, mut exports) = sample_map(4);
        let first = exports.keys().next().unwrap().clone();
        exports.remove(&first);
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("absent export"));
    }

    #[test]
    fn partial_discovery_and_unsafe_names_are_rejected() {
        let (mut map, exports) = sample_map(4);
        map.canonical_slot_count = 99;
        assert!(validate_map(&map, &exports).is_err());

        let (mut map, exports) = sample_map(4);
        let alias = map.mapping["il2cpp_init"].clone();
        map.mapping.insert("il2cpp_init".into(), format!("{alias}\nOther=Value"));
        assert!(validate_map(&map, &exports).unwrap_err().to_string().contains("Invalid or absent export"));
    }

    #[test]
    fn canonical_and_alias_name_rules() {
        assert!(valid_canonical("il2cpp_init"));
        assert!(!valid_canonical("init"));
        assert!(!valid_canonical("il2cpp_"));
        assert!(!valid_canonical("il2cpp_a-b"));
        assert!(valid_alias("ABC_123"));
        assert!(!valid_alias("A B"));
        assert!(!valid_alias(""));
    }

    #[test]
    fn ini_renders_target_and_sorted_exports() {
        let (map, exports) = sample_map(4);
        let ini = render_ini(&map, &exports, 0xabc, 0x1f000).unwrap();
        assert!(ini.contains("[Target]\nFormat=2\nDiscovery=binary-loader-schema\n"));
        assert!(ini.contains("TimeDateStamp=abc\nSizeOfImage=1f000\n\n[Exports]\n"));
        let lines: Vec<&str> = ini.lines().skip_while(|l| *l != "[Exports]").skip(1).collect();
        let mut sorted = lines.clone();
        sorted.sort_unstable();
        assert_eq!(lines, sorted);
        assert!(lines.iter().all(|l| l.contains(',')));
    }

    #[test]
    fn profile_selection_requires_one_matching_count() {
        // 100 unguarded + 5 guarded: profiles of size 100 and 105 are distinct, so 105 selects the enabled profile.
        let schema = load_schema(&synthetic_schema_text(105, 5)).unwrap();
        let (enabled, functions) = select_profile(&schema, 105).unwrap();
        assert!(enabled);
        assert_eq!(functions.len(), 105);
        let (enabled, _) = select_profile(&schema, 100).unwrap();
        assert!(!enabled);
        assert!(select_profile(&schema, 101).is_err());
    }

    #[test]
    fn binary_identity_change_is_refused() {
        let names = api_names(100);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        let d = discover(&unity, &game, ImageDigests { unity_sha256: crate::sha256::sha256_hex(b"u"), game_sha256: crate::sha256::sha256_hex(b"g") }).unwrap();
        check_image_bytes(&d, b"u", b"g").unwrap();
        let err = check_image_bytes(&d, b"u", b"tampered").unwrap_err();
        assert!(err.to_string().contains("binary images"), "{err}");
    }

    #[test]
    fn binaries_changing_during_discovery_is_refused() {
        let before = digests();
        ensure_digests_stable(&before, &before.clone()).unwrap();
        let mut after = before.clone();
        after.game_sha256 = "0".repeat(64);
        let err = ensure_digests_stable(&before, &after).unwrap_err();
        assert!(err.to_string().contains("changed while API discovery was running"), "{err}");
    }

    #[test]
    fn corrupt_export_witness_is_refused() {
        let names = api_names(100);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        let mut d = discover(&unity, &game, digests()).unwrap();
        d.bindings[0].export_rva += 1;
        let game_img = Image::new(&game);
        let exports = crate::discover::export_inventory(&game_img).unwrap();
        let schema = load_schema(&synthetic_schema_text(105, 5)).unwrap();
        let err = canonicalize(&game_img, &d, &schema, &exports).unwrap_err();
        assert!(err.to_string().contains("export address"), "{err}");
    }

    #[test]
    fn out_of_order_bindings_are_refused() {
        // Port of the "same count, wrong order" refusal: the loader's declaration
        // order must match the schema order, not be re-sorted.
        let names = api_names(100);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        let mut d = discover(&unity, &game, digests()).unwrap();
        d.bindings.swap(0, 1);
        let game_img = Image::new(&game);
        let exports = crate::discover::export_inventory(&game_img).unwrap();
        let schema = load_schema(&synthetic_schema_text(105, 5)).unwrap();
        let err = canonicalize(&game_img, &d, &schema, &exports).unwrap_err();
        assert!(err.to_string().contains("declaration order"), "{err}");
    }

    #[test]
    fn unknown_count_is_not_guessed() {
        // Counts matching neither profile must be refused, not rounded to one.
        let schema = load_schema(&synthetic_schema_text(105, 5)).unwrap();
        assert!(matches!(select_profile(&schema, 104), Err(Error::Schema(_))));
    }

    #[test]
    fn canonicalize_refuses_swapped_order_and_bad_exports() {
        // 100 bindings match the 100-declaration profile. This fixture has no
        // native getter/init bodies, so canonicalization must refuse at the first
        // anchor it cannot find, rather than assigning names by position.
        let names = api_names(100);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        let d = discover(&unity, &game, digests()).unwrap();
        let game_img = Image::new(&game);
        let exports = crate::discover::export_inventory(&game_img).unwrap();
        // 100 unguarded + 5 guarded: the disabled profile has 100 declarations, so the
        // binder count selects it unambiguously.
        let schema = load_schema(&synthetic_schema_text(105, 5)).unwrap();
        let err = canonicalize(&game_img, &d, &schema, &exports).unwrap_err();
        assert!(matches!(err, Error::Schema(_)), "{err:?}");
        assert!(err.to_string().contains("Missing native anchor API"), "{err}");
    }

    #[test]
    fn recorded_count_must_match_bindings() {
        let names = api_names(100);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        let mut d = discover(&unity, &game, digests()).unwrap();
        d.binding_count = 99;
        let game_img = Image::new(&game);
        let exports = crate::discover::export_inventory(&game_img).unwrap();
        let schema = load_schema(&synthetic_schema_text(105, 5)).unwrap();
        let err = canonicalize(&game_img, &d, &schema, &exports).unwrap_err();
        assert!(err.to_string().contains("binding count is inconsistent"), "{err}");
    }

    #[test]
    fn canonical_json_carries_schema_provenance_and_no_symbols() {
        let (map, _) = sample_map(4);
        let j = map.to_json();
        assert_eq!(j.get("uses_symbols").and_then(Json::as_bool), Some(false));
        let schema = j.get("schema").unwrap();
        assert!(schema.get("sources").is_some());
        assert_eq!(schema.get("declaration_count").and_then(Json::as_u64), Some(4));
        assert!(j.get("semantic_validation").and_then(|v| v.get("checks")).is_some());
    }

    #[test]
    fn mapping_json_is_in_declaration_order_not_sorted_order() {
        // Python's dict kept insertion (declaration) order; BTreeMap would sort.
        let (map, _) = sample_map(4);
        let j = map.to_json();
        let Some(Json::Object(mapping)) = j.get("mapping") else { panic!("mapping missing") };
        let order: Vec<&str> = mapping.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(order, ["il2cpp_init", "il2cpp_runtime_invoke", "il2cpp_method_get_name", "il2cpp_c3"]);
    }

    #[test]
    fn witness_json_has_the_full_binding_then_canonical_fields() {
        let mut w = witness("il2cpp_init", 7, "Alias", 0x1230);
        w.binding.slot_rva = 0x9000;
        w.binding.call_target = CallTarget::Indirect(0x2000);
        let j = w.to_json();
        assert_eq!(
            keys(&j),
            [
                "actual", "export_rva", "slot_rva", "string_rva", "load_rva", "call_rva", "store_rva", "call_target",
                "index", "canonical", "prototype", "declaration_group",
            ]
        );
        assert_eq!(j.get("slot_rva").and_then(Json::as_str), Some("0x9000"));
        assert_eq!(j.get("index").and_then(Json::as_u64), Some(7));
        assert_eq!(j.get("call_target").and_then(|c| c.get("kind")).and_then(Json::as_str), Some("indirect"));
    }

    #[test]
    fn publication_json_key_order_matches_python_dict_update_sequence() {
        let names = api_names(24);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        let d = discover(&unity, &game, digests()).unwrap();
        let (map, _) = sample_map(4);
        let j = publication_json(&d, &map, (0xabc, 0x1f000), ("C:/u.dll", "C:/g.dll"));
        assert_eq!(
            keys(&j),
            [
                "format", "method", "unity_player", "game_assembly", "unity_player_sha256", "game_assembly_sha256",
                "loader", "binding_count", "bindings", "resolver_import_witness", "rejected", "pdb_used", "mapping",
                "witnesses", "semantic_validation", "schema", "mapping_count", "canonical_slot_count", "unmapped",
                "uses_symbols", "target",
            ]
        );
        assert_eq!(j.get("format").and_then(Json::as_u64), Some(2));
        assert_eq!(j.get("method").and_then(Json::as_str), Some(DISCOVERY_METHOD));
        assert_eq!(j.get("uses_symbols").and_then(Json::as_bool), Some(false));
        assert_eq!(j.get("pdb_used").and_then(Json::as_bool), Some(false));
        assert_eq!(j.get("target").and_then(|t| t.get("size_of_image")).and_then(Json::as_u64), Some(0x1f000));
    }

    #[test]
    fn executable_local_code_excludes_export_directory_and_data() {
        let mut img = FakeImage::new(0x1_4000_0000, 0x10000)
            .section(0x1000, 0x1000, true, false)
            .section(0x2000, 0x1000, false, false)
            .section(0x3000, 0x1000, true, false);
        img.exports = Some(ExportTable { directory: (0x3000, 0x100), entries: vec![] });
        let image = Image::new(&img);
        assert!(executable_local_code(&image, 0x1000));
        assert!(!executable_local_code(&image, 0x2000)); // non-executable section
        assert!(!executable_local_code(&image, 0x3010)); // inside the export directory
        assert!(executable_local_code(&image, 0x3200)); // executable, outside the directory
        assert!(!executable_local_code(&image, 0x9000)); // no section
    }
}
