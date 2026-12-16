//! Evidence records emitted by the semantic checks, rendered as the
//! `semantic_validation.checks` entries of the published map.

use crate::json::{Json, arr, s};

/// One passed semantic check.
#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    /// Single API name (critical-anchor checks).
    pub api: Option<String>,
    /// Full `il2cpp_*` names covered. Empty until the canonical stage fills it.
    pub apis: Vec<String>,
    pub check: String,
    pub fields: Vec<(String, Json)>,
}

pub fn kv(key: &str, value: Json) -> (String, Json) {
    (key.to_string(), value)
}

impl Check {
    /// Key order matches the Python evidence dicts:
    /// * getter checks: `apis`, `check`, evidence;
    /// * critical-anchor checks (`api` set): `api`, `check`, evidence, then `apis`,
    ///   which the Python code appended with `dict(check, apis=names)`.
    pub fn to_json(&self) -> Json {
        let apis = kv("apis", arr(self.apis.iter().map(|a| s(a)).collect()));
        let mut fields = Vec::new();
        match &self.api {
            Some(api) => {
                fields.push(kv("api", s(api)));
                fields.push(kv("check", s(&self.check)));
                fields.extend(self.fields.iter().cloned());
                fields.push(apis);
            }
            None => {
                fields.push(apis);
                fields.push(kv("check", s(&self.check)));
                fields.extend(self.fields.iter().cloned());
            }
        }
        Json::Object(fields)
    }
}
