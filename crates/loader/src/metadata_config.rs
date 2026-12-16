//! `Bootstrap.UpdateConfigSetting` / `UpdateMetadataConfig` from
//! `MetadataBootstrap/Bootstrap.cs`: rewrites one `key = value` line in the
//! `[IL2CPP]` section of `BepInEx.cfg`. Pure; `metadata.rs` does the file I/O
//! (`File.ReadAllText` decoding, UTF-8 without a BOM on write) and builds the
//! evidence and descriptor JSON through `carx_il2cpp::netjson`.
//!
//! No `unsafe`. std only.

/// The metadata path key in `[IL2CPP]`.
pub const GLOBAL_METADATA_PATH: &str = "GlobalMetadataPath";

/// The value written for the cache path: `{BepInEx}/` plus the path relative to the
/// BepInEx root, with `/` separators (`Bootstrap.Prepare`).
pub fn metadata_path_value(relative_with_slashes: &str) -> String {
    format!("{{BepInEx}}/{relative_with_slashes}")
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
