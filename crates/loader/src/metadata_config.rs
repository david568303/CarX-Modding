//! Pure parts of the managed bootstrap's file-side steps, from
//! `MetadataBootstrap/Bootstrap.cs` and `MetadataNormalizer.cs`:
//!
//! * `UpdateConfigSetting` / `UpdateMetadataConfig`: rewrites one `key = value`
//!   line in the `[IL2CPP]` section of `BepInEx.cfg`. The caller does the file I/O.
//! * The `.evidence.json` sidecar text, as `System.Text.Json` with
//!   `WriteIndented = true` would write it, followed by a newline.
//!
//! Not ported (not in this module, and not in `metadata.rs`):
//!
//! * HTTP download of the Unity base libraries (`UnityBaseLibraries.Prepare`:
//!   `HttpClient`, `Download`, `WriteArchive`). The loader has no network code,
//!   and this module adds no network dependency. Porting it needs a machine
//!   with network access and a choice of HTTP crate.
//! * The `.carx-base-libraries.json` selection-state file and the
//!   `UnityBaseLibrariesSource` rewrite. `update_config_setting` is generic
//!   over the key, so the rewrite can reuse it.
//! * The `native_validation` block of the sidecar. The Rust normalizer does not
//!   return the native header and section facts that block is built from.
//!
//! No `unsafe`. std and the `carx-il2cpp` crate only.

use carx_il2cpp::cache::hash_hex;
use carx_il2cpp::{Evidence, Validation, NAMES, VALIDATION_CHECKS};

/// The metadata path key in `[IL2CPP]`.
pub const GLOBAL_METADATA_PATH: &str = "GlobalMetadataPath";

/// The value written for the cache path: `{BepInEx}/` plus the path relative to the
/// BepInEx root, with `/` separators (`Bootstrap.Prepare`).
pub fn metadata_path_value(relative_with_slashes: &str) -> String {
    format!("{{BepInEx}}/{relative_with_slashes}")
}

/// How the metadata was produced. Mirrors the two branches of `MetadataNormalizer.Decode`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trace {
    /// Metadata that was already standard, validated in place.
    Standard(Validation),
    /// Metadata reconstructed by the normalizer.
    Normalized(Evidence),
}

/// Splits `s` after each `\n`, keeping the terminator. The last piece may have none.
/// Matches `Regex.Split(content, "(?<=\n)")` with empty pieces dropped.
fn split_keep_newlines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    for (i, b) in s.bytes().enumerate() {
        if b == b'\n' {
            out.push(&s[start..=i]);
            start = i + 1;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn ensure_newline(result: &mut String, newline: &str) {
    if !result.is_empty() && !result.ends_with('\n') {
        result.push_str(newline);
    }
}

fn insert_key(result: &mut String, newline: &str, key: &str, value: &str) {
    ensure_newline(result, newline);
    result.push_str(key);
    result.push_str(" = ");
    result.push_str(value);
    result.push_str(newline);
}

/// Sets `key = value` in the `[IL2CPP]` section, following `Bootstrap.UpdateConfigSetting`.
///
/// * The newline is `\r\n` if the content has any `\r\n`, otherwise `\n`.
/// * Every `key` line in `[IL2CPP]` is rewritten as `key = value`. The text
///   before `=` is kept, with one space after it. The line terminator is kept.
/// * A missing key is inserted at the end of an existing `[IL2CPP]` section.
/// * A missing section is appended after a blank line, with the key.
///
/// Pure: the caller reads the file, and writes the result only if it differs.
pub fn update_config_setting(content: &str, key: &str, value: &str) -> String {
    let newline = if content.contains("\r\n") { "\r\n" } else { "\n" };
    let mut result = String::new();
    let mut in_section = false;
    let mut found_section = false;
    let mut found_key_in_section = false;

    for line in split_keep_newlines(content) {
        let body = line.trim_end_matches(['\r', '\n']);
        let trimmed = body.trim();
        let end = &line[body.len()..];
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_section && !found_key_in_section {
                insert_key(&mut result, newline, key, value);
            }
            in_section = trimmed == "[IL2CPP]";
            found_section |= in_section;
            found_key_in_section = false;
        }
        match body.find('=') {
            Some(equals) if in_section && body[..equals].trim() == key => {
                result.push_str(&body[..=equals]);
                result.push(' ');
                result.push_str(value);
                result.push_str(end);
                found_key_in_section = true;
            }
            _ => result.push_str(line),
        }
    }
    if in_section && !found_key_in_section {
        insert_key(&mut result, newline, key, value);
    }
    if !found_section {
        ensure_newline(&mut result, newline);
        if !result.is_empty() {
            result.push_str(newline);
        }
        result.push_str("[IL2CPP]");
        result.push_str(newline);
        insert_key(&mut result, newline, key, value);
    }
    result
}

/// A JSON value, in the shape the sidecar needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Json {
    Str(String),
    Int(i64),
    Uint(u64),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

fn obj(fields: Vec<(&str, Json)>) -> Json {
    Json::Obj(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn s(text: &str) -> Json {
    Json::Str(text.to_string())
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            // System.Text.Json also escapes these by default.
            '<' | '>' | '&' | '\'' | '+' | '`' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn indent(depth: usize, out: &mut String) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_json(value: &Json, depth: usize, out: &mut String) {
    match value {
        Json::Str(text) => write_string(text, out),
        Json::Int(n) => out.push_str(&n.to_string()),
        Json::Uint(n) => out.push_str(&n.to_string()),
        Json::Arr(items) if items.is_empty() => out.push_str("[]"),
        Json::Arr(items) => {
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                indent(depth + 1, out);
                write_json(item, depth + 1, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            indent(depth, out);
            out.push(']');
        }
        Json::Obj(fields) if fields.is_empty() => out.push_str("{}"),
        Json::Obj(fields) => {
            out.push_str("{\n");
            for (i, (key, item)) in fields.iter().enumerate() {
                indent(depth + 1, out);
                write_string(key, out);
                out.push_str(": ");
                write_json(item, depth + 1, out);
                if i + 1 < fields.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            indent(depth, out);
            out.push('}');
        }
    }
}

/// Serializes like `JsonSerializer.Serialize(value, WriteIndented = true)`:
/// two-space indent, `": "` after keys, `{}` and `[]` when empty. No trailing newline.
pub fn to_pretty_json(value: &Json) -> String {
    let mut out = String::new();
    write_json(value, 0, &mut out);
    out
}

/// Inputs to the sidecar. The hashes are computed here.
pub struct Sidecar<'a> {
    pub unity_version: &'a str,
    pub metadata_version: u32,
    pub input: &'a [u8],
    pub output: &'a [u8],
    /// Lowercase hex SHA-256 of the game assembly.
    pub game_sha256: &'a str,
    pub trace: &'a Trace,
}

fn lower_sha256(data: &[u8]) -> String {
    hash_hex(data).to_ascii_lowercase()
}

fn validation_json(v: &Validation) -> Json {
    obj(vec![
        ("type_definitions", Json::Uint(v.type_definitions)),
        ("methods", Json::Uint(v.methods)),
        ("fields", Json::Uint(v.fields)),
        ("images", Json::Uint(v.images)),
        ("assemblies", Json::Uint(v.assemblies)),
        ("string_literals", Json::Uint(v.string_literals)),
        ("checks", Json::Arr(VALIDATION_CHECKS.iter().map(|c| s(c)).collect())),
    ])
}

/// Builds the `.evidence.json` text, with keys in the order `MetadataNormalizer.Decode` adds them.
pub fn evidence_json(sidecar: &Sidecar) -> String {
    let mut fields: Vec<(&str, Json)> = Vec::new();
    match sidecar.trace {
        Trace::Standard(validation) => {
            fields.push(("method", s("already-standard-validated")));
            fields.push(("validation", validation_json(validation)));
        }
        Trace::Normalized(e) => {
            fields.push(("method", s("structural-and-native-validated")));
            fields.push(("header_length", Json::Uint(e.header_length)));
            fields.push(("header_xor_key", Json::Uint(u64::from(e.header_xor_key))));
            fields.push(("header_xor_direction", Json::Int(e.header_xor_direction)));
            fields.push((
                "triple_order",
                obj(vec![
                    ("offset", Json::Uint(e.triple_order[0] as u64)),
                    ("size", Json::Uint(e.triple_order[1] as u64)),
                    ("count", Json::Uint(e.triple_order[2] as u64)),
                ]),
            ));
            fields.push((
                "index_widths",
                obj(vec![
                    ("type", Json::Uint(e.widths.ty)),
                    ("type_definition", Json::Uint(e.widths.type_definition)),
                    ("generic_container", Json::Uint(e.widths.generic_container)),
                    ("parameter", Json::Uint(e.widths.parameter)),
                ]),
            ));
            fields.push((
                "section_xor",
                obj(vec![
                    ("component", s(e.section_xor.component)),
                    ("addend", Json::Uint(u64::from(e.section_xor.addend))),
                    (
                        "keys",
                        Json::Obj(
                            e.section_xor
                                .keys
                                .iter()
                                .map(|(index, key)| (NAMES[*index].to_string(), Json::Uint(u64::from(*key))))
                                .collect(),
                        ),
                    ),
                ]),
            ));
            fields.push(("validation", validation_json(&e.validation)));
            fields.push((
                "sections",
                Json::Arr(
                    e.sections
                        .iter()
                        .map(|sec| {
                            obj(vec![
                                ("name", s(sec.name)),
                                ("source_start", Json::Uint(sec.source_start)),
                                ("source_claimed_offset", Json::Uint(sec.source_claimed_offset)),
                                ("source_offset_delta", Json::Int(sec.source_offset_delta)),
                                ("source_header_slot", Json::Uint(sec.source_header_slot as u64)),
                                ("size", Json::Uint(sec.size)),
                                ("count", Json::Uint(sec.count)),
                            ])
                        })
                        .collect(),
                ),
            ));
        }
    }
    fields.push(("schema_version", Json::Uint(1)));
    fields.push(("metadata_version", Json::Uint(u64::from(sidecar.metadata_version))));
    fields.push(("unity_version", s(sidecar.unity_version)));
    fields.push(("input_size", Json::Uint(sidecar.input.len() as u64)));
    fields.push(("output_size", Json::Uint(sidecar.output.len() as u64)));
    fields.push(("input_sha256", Json::Str(lower_sha256(sidecar.input))));
    fields.push(("output_sha256", Json::Str(lower_sha256(sidecar.output))));
    fields.push(("game_sha256", s(sidecar.game_sha256)));
    let mut text = to_pretty_json(&obj(fields));
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use carx_il2cpp::{EvidenceSection, IndexWidths, KeyFamily};
    use std::collections::BTreeMap;

    const V: &str = "{BepInEx}/cache/metadata/global-metadata.dat";

    #[test]
    fn rewrites_existing_key_keeping_crlf_and_terminator() {
        let text = "[Other]\r\nx = 1\r\n[IL2CPP]\r\nGlobalMetadataPath=old\r\nFoo = 2\r\n";
        let out = update_config_setting(text, GLOBAL_METADATA_PATH, V);
        // Matches the original: the text up to and including '=' is kept, then one space.
        assert_eq!(out, format!("[Other]\r\nx = 1\r\n[IL2CPP]\r\nGlobalMetadataPath= {V}\r\nFoo = 2\r\n"));
    }

    #[test]
    fn inserts_missing_key_at_end_of_existing_section() {
        let text = "[IL2CPP]\na = 1\n[Other]\nb = 2\n";
        let out = update_config_setting(text, GLOBAL_METADATA_PATH, V);
        assert_eq!(out, format!("[IL2CPP]\na = 1\nGlobalMetadataPath = {V}\n[Other]\nb = 2\n"));
    }

    #[test]
    fn ignores_same_key_in_other_section_and_appends_to_il2cpp() {
        let text = "[Foo]\nGlobalMetadataPath = keep\n[IL2CPP]\n";
        let out = update_config_setting(text, GLOBAL_METADATA_PATH, V);
        assert_eq!(out, format!("[Foo]\nGlobalMetadataPath = keep\n[IL2CPP]\nGlobalMetadataPath = {V}\n"));
    }

    #[test]
    fn appends_missing_section_after_blank_line_like_the_original() {
        let out = update_config_setting("[Other]\nb = 2\n", GLOBAL_METADATA_PATH, V);
        assert_eq!(out, format!("[Other]\nb = 2\n\n[IL2CPP]\nGlobalMetadataPath = {V}\n"));
    }

    #[test]
    fn empty_content_gets_only_the_section() {
        let out = update_config_setting("", GLOBAL_METADATA_PATH, V);
        assert_eq!(out, format!("[IL2CPP]\nGlobalMetadataPath = {V}\n"));
    }

    #[test]
    fn section_without_trailing_newline_is_terminated() {
        let out = update_config_setting("[IL2CPP]\na = 1", GLOBAL_METADATA_PATH, V);
        assert_eq!(out, format!("[IL2CPP]\na = 1\nGlobalMetadataPath = {V}\n"));
    }

    #[test]
    fn lf_content_stays_lf_and_keeps_leading_whitespace() {
        let out = update_config_setting("[IL2CPP]\n  GlobalMetadataPath   =   x  \n", GLOBAL_METADATA_PATH, V);
        assert_eq!(out, format!("[IL2CPP]\n  GlobalMetadataPath   = {V}\n"));
    }

    #[test]
    fn is_idempotent() {
        let once = update_config_setting("[IL2CPP]\na = 1\n", GLOBAL_METADATA_PATH, V);
        assert_eq!(update_config_setting(&once, GLOBAL_METADATA_PATH, V), once);
    }

    #[test]
    fn json_shape_matches_system_text_json() {
        let value = obj(vec![
            ("empty_arr", Json::Arr(vec![])),
            ("empty_obj", Json::Obj(vec![])),
            ("nested", Json::Arr(vec![obj(vec![("a", Json::Int(-1))])])),
            ("text", s("q\"\\\n<é")),
        ]);
        let expected = "{\n  \"empty_arr\": [],\n  \"empty_obj\": {},\n  \"nested\": [\n    {\n      \"a\": -1\n    }\n  ],\n  \"text\": \"q\\\"\\\\\\n\\u003c\\u00e9\"\n}";
        assert_eq!(to_pretty_json(&value), expected);
    }

    fn validation() -> Validation {
        Validation { type_definitions: 3, methods: 5, fields: 7, images: 1, assemblies: 2, string_literals: 9 }
    }

    #[test]
    fn standard_sidecar_has_method_validation_then_common_keys() {
        let trace = Trace::Standard(validation());
        let text = evidence_json(&Sidecar {
            unity_version: "2022.3.62f1",
            metadata_version: 24,
            input: b"",
            output: b"abc",
            game_sha256: "00aa",
            trace: &trace,
        });
        let keys = [
            "\"method\": \"already-standard-validated\"",
            "\"validation\": {",
            "\"type_definitions\": 3",
            "\"checks\": [",
            "\"schema_version\": 1",
            "\"metadata_version\": 24",
            "\"unity_version\": \"2022.3.62f1\"",
            "\"input_size\": 0",
            "\"output_size\": 3",
            "\"input_sha256\": \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"",
            "\"output_sha256\": \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"",
            "\"game_sha256\": \"00aa\"",
        ];
        let mut at = 0;
        for key in keys {
            let found = text[at..].find(key).unwrap_or_else(|| panic!("missing or out of order: {key}"));
            at += found + key.len();
        }
        assert!(text.ends_with("\"game_sha256\": \"00aa\"\n}\n"));
        assert!(!text.contains("native_validation"));
    }

    #[test]
    fn normalized_sidecar_maps_trace_fields() {
        let mut strides = BTreeMap::new();
        strides.insert(0usize, 8u64);
        let evidence = Evidence {
            metadata_version: 27,
            header_length: 260,
            header_xor_key: 0x5a,
            header_xor_direction: -1,
            triple_order: [2, 0, 1],
            widths: IndexWidths { ty: 4, type_definition: 4, generic_container: 2, parameter: 2, strides },
            section_xor: KeyFamily { component: "size", addend: 3, keys: BTreeMap::from([(1usize, 7u8)]) },
            validation: validation(),
            sections: vec![EvidenceSection {
                name: "StringLiterals",
                source_start: 100,
                source_claimed_offset: 96,
                source_offset_delta: 4,
                source_header_slot: 0,
                size: 12,
                count: 2,
            }],
        };
        let trace = Trace::Normalized(evidence);
        let text = evidence_json(&Sidecar {
            unity_version: "u",
            metadata_version: 27,
            input: b"in",
            output: b"out",
            game_sha256: "ff",
            trace: &trace,
        });
        for key in [
            "\"method\": \"structural-and-native-validated\"",
            "\"header_length\": 260",
            "\"header_xor_key\": 90",
            "\"header_xor_direction\": -1",
            "\"triple_order\": {\n    \"offset\": 2,\n    \"size\": 0,\n    \"count\": 1\n  }",
            "\"index_widths\": {\n    \"type\": 4,",
            "\"component\": \"size\"",
            "\"addend\": 3",
            "\"StringLiteralData\": 7",
            "\"name\": \"StringLiterals\"",
            "\"source_offset_delta\": 4",
            "\"schema_version\": 1",
        ] {
            assert!(text.contains(key), "missing {key} in\n{text}");
        }
        assert!(text.find("\"sections\"").unwrap() < text.find("\"schema_version\"").unwrap());
    }
}
