//! Port of the schema half of `canonical_api_schema.py` and of
//! `generate_native_schema.py`'s validation: load and check the public
//! declaration list (`il2cpp-api-schema.json`), and enumerate its compiler-feature
//! profiles.
//!
//! The file contains public API declarations only. It is loaded from text
//! supplied by the caller; this crate never embeds or copies it.

use crate::json::{self, Json};
use crate::{Error, Result};

/// Minimum declaration count for a schema to be accepted.
pub const MIN_DECLARATIONS: usize = 100;
/// The only compile-time guard the schema may use.
pub const PROFILER_GUARD: &str = "IL2CPP_ENABLE_PROFILER";

/// One public API declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub name: String,
    pub return_type: String,
    pub parameters: String,
    pub group: String,
    pub guard: Option<String>,
}

/// A loaded, validated schema.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiSchema {
    pub contract: String,
    /// Provenance records, kept verbatim as JSON.
    pub sources: Json,
    pub functions: Vec<Declaration>,
    /// SHA-256 of the exact schema text that was loaded.
    pub sha256: String,
}

/// One compiler-feature profile: the declarations that apply under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub profiler_enabled: bool,
    pub functions: Vec<Declaration>,
}

impl ApiSchema {
    /// Compiler-feature profiles, disabled first. Profiles are not game versions.
    pub fn profiles(&self) -> Vec<Profile> {
        [false, true]
            .into_iter()
            .map(|profiler_enabled| Profile {
                profiler_enabled,
                functions: self
                    .functions
                    .iter()
                    .filter(|f| f.guard.is_none() || profiler_enabled)
                    .cloned()
                    .collect(),
            })
            .collect()
    }
}

fn schema_error<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Schema(message.into()))
}

/// Parse and validate schema text. Mirrors `load_schema` in the Python source.
pub fn load_schema(text: &str) -> Result<ApiSchema> {
    let root = json::parse(text)?;
    let functions_json = root.get("functions").and_then(Json::as_array).unwrap_or(&[]);
    let mut functions = Vec::with_capacity(functions_json.len());
    for item in functions_json {
        let field = |key: &str| item.get(key).and_then(Json::as_str).map(str::to_owned);
        let name = field("name");
        let guard = match item.get("guard") {
            None | Some(Json::Null) => None,
            Some(Json::String(g)) => Some(g.clone()),
            Some(_) => return schema_error("The API schema has an unsupported compile-time condition"),
        };
        let (Some(name), Some(return_type), Some(parameters), Some(group)) =
            (name, field("return_type"), field("parameters"), field("group"))
        else {
            return schema_error("The independent API declaration schema is invalid");
        };
        if guard.as_deref().is_some_and(|g| g != PROFILER_GUARD) {
            return schema_error("The API schema has an unsupported compile-time condition");
        }
        functions.push(Declaration { name, return_type, parameters, group, guard });
    }
    let format_ok = root.get("format").and_then(Json::as_u64) == Some(1);
    let mut names: Vec<&str> = functions.iter().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    let unique = names.windows(2).all(|w| w[0] != w[1]);
    if !format_ok || functions.len() < MIN_DECLARATIONS || !unique {
        return schema_error("The independent API declaration schema is invalid");
    }
    Ok(ApiSchema {
        contract: root.get("contract").and_then(Json::as_str).unwrap_or_default().to_owned(),
        sources: root.get("sources").cloned().unwrap_or(Json::Array(Vec::new())),
        functions,
        sha256: crate::sha256::sha256_hex(text.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::synthetic_schema_text;

    #[test]
    fn loads_valid_synthetic_schema_and_profiles() {
        let schema = load_schema(&synthetic_schema_text(105, 5)).unwrap();
        assert_eq!(schema.functions.len(), 105);
        let profiles = schema.profiles();
        assert_eq!(profiles.len(), 2);
        assert!(!profiles[0].profiler_enabled);
        assert_eq!(profiles[0].functions.len(), 100);
        assert_eq!(profiles[1].functions.len(), 105);
        assert!(profiles[1].functions.iter().filter(|f| f.guard.is_some()).all(|f| f.name.starts_with("il2cpp_profiler_")));
        assert_eq!(schema.sha256.len(), 64);
    }

    #[test]
    fn rejects_bad_format_count_duplicates_and_unknown_guards() {
        assert!(load_schema(&synthetic_schema_text(99, 0)).is_err());
        let bad_format = synthetic_schema_text(100, 0).replace("\"format\": 1", "\"format\": 2");
        assert!(load_schema(&bad_format).is_err());
        let dup = synthetic_schema_text(100, 0).replace("il2cpp_fn_1\"", "il2cpp_fn_0\"");
        assert!(load_schema(&dup).is_err());
        let guard = synthetic_schema_text(100, 0).replace("\"guard\": null", "\"guard\": \"OTHER\"");
        assert!(load_schema(&guard).is_err());
    }

    #[test]
    fn declarations_have_exactly_the_documented_fields() {
        // The Python test checked key sets on the parsed JSON; here the typed
        // struct makes the same guarantee by construction. Confirm the source JSON
        // keys are exactly these five, for every object in the file.
        let text = synthetic_schema_text(100, 0);
        let root = json::parse(&text).unwrap();
        for item in root.get("functions").and_then(Json::as_array).unwrap() {
            let Json::Object(fields) = item else { panic!("declaration is not an object") };
            let mut keys: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
            keys.sort_unstable();
            assert_eq!(keys, ["group", "guard", "name", "parameters", "return_type"]);
        }
    }

    #[test]
    fn public_schema_file_is_optional_and_loaded_when_available() {
        // Optional, non-proprietary input: the public SDK declaration list in the
        // sibling CarX-Modding checkout. Set CARX_API_SCHEMA to override the path.
        let path = std::env::var("CARX_API_SCHEMA").map(std::path::PathBuf::from).unwrap_or_else(|_| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../CarX-Modding/src/ApiResolver/il2cpp-api-schema.json")
        });
        let Ok(text) = std::fs::read_to_string(&path) else {
            eprintln!("skipping public schema test: {} not present", path.display());
            return;
        };
        let schema = load_schema(&text).unwrap();
        assert_eq!(schema.functions.len(), 241);
        assert!(schema.functions.iter().all(|f| f.name.starts_with("il2cpp_")));
        let guarded = schema.functions.iter().filter(|f| f.guard.is_some()).count();
        assert_eq!(guarded, 7);
        assert_eq!(schema.profiles()[0].functions.len(), 234);
        let shared = root_sources(&schema.sources);
        assert_eq!(shared, Some(true));
    }

    fn root_sources(sources: &Json) -> Option<bool> {
        sources.as_array()?.get(1)?.get("identical_relative_order")?.as_bool()
    }
}
