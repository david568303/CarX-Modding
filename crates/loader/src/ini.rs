//! Read-only INI parser with the lookup rules of `GetPrivateProfileString`, as
//! the C loader calls it (`windows/config.c`: `get_ini_entry`, `load_bool_file`,
//! `load_str_file`). The C build defines `UNICODE` (`xmake.lua`), so the wide
//! API is the one in use.
//!
//! # Decoding ([`Ini::parse_bytes`])
//!
//! * `FF FE` prefix: UTF-16 LE. The BOM is dropped. A trailing odd byte is
//!   ignored. Unpaired surrogates become U+FFFD.
//! * `EF BB BF` prefix: UTF-8 with the BOM dropped.
//! * No BOM: UTF-8. Invalid sequences become U+FFFD.
//!
//! Choices where the C is ambiguous or not verified:
//! * A UTF-16 BE BOM (`FE FF`) is not recognised. It falls through to the
//!   UTF-8 path, and the file yields no valid entries.
//! * A BOM-less UTF-16 file is not detected. Win32 may use the active code
//!   page here, which is not reproducible in pure Rust. Doorstop configs are
//!   ASCII, so the UTF-8 path gives the same answer for real files.
//!
//! # Parsing rules
//!
//! * Lines end at `\n`. A trailing `\r` is removed.
//! * Trimming uses only space and tab, not Unicode whitespace. This is the
//!   set the task specifies for `GetPrivateProfileString`. Other whitespace
//!   characters such as NBSP are kept.
//! * A line whose first non-blank character is `;` is a comment. `#` is not a
//!   comment. Inline comments are not stripped: `a=b ; c` has the value
//!   `b ; c`. This is the documented `GetPrivateProfileString` behaviour as
//!   far as known, and it is not verified against a Windows run here.
//! * Sections are `[name]`. Text after `]` is ignored. An unterminated `[`
//!   line is ignored.
//! * Entries are `key=value`. The key ends at the first `=`. Lines without `=`
//!   and lines with an empty key are ignored.
//! * Section and key lookup is ASCII case-insensitive. The first matching
//!   entry wins. Repeated `[section]` blocks are merged here. Win32 behaviour
//!   for repeated blocks is not verified, so that merge is unconfirmed.
//! * Values are not unquoted.

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    section: String,
    key: String,
    value: String,
}

/// A parsed INI document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ini {
    entries: Vec<Entry>,
}

/// Trims spaces and tabs only, as `GetPrivateProfileString` does.
fn trim_c(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

/// Decodes raw file bytes per the module-level rules.
fn decode(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units = rest
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

impl Ini {
    /// Parses INI text. Never fails: lines that are not recognised are ignored,
    /// as Win32 ignores them. A leading U+FEFF is skipped.
    pub fn parse(text: &str) -> Self {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut entries = Vec::new();
        let mut section = String::new();
        for raw in text.split('\n') {
            let line = trim_c(raw.strip_suffix('\r').unwrap_or(raw));
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            if let Some(rest) = line.strip_prefix('[') {
                if let Some(end) = rest.find(']') {
                    section = trim_c(&rest[..end]).to_string();
                }
                continue;
            }
            if let Some(eq) = line.find('=') {
                let key = trim_c(&line[..eq]);
                if key.is_empty() {
                    continue;
                }
                entries.push(Entry {
                    section: section.clone(),
                    key: key.to_string(),
                    value: trim_c(&line[eq + 1..]).to_string(),
                });
            }
        }
        Self { entries }
    }

    /// Parses raw file bytes, detecting the encoding from the BOM as described
    /// in the module docs. This is the entry point for reading a file.
    pub fn parse_bytes(bytes: &[u8]) -> Self {
        Self::parse(&decode(bytes))
    }

    /// Value of `key` in `section`, or `None` when absent. An empty value
    /// (`key=`) is `Some("")`.
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.section.eq_ignore_ascii_case(section) && e.key.eq_ignore_ascii_case(key))
            .map(|e| e.value.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le_bom(text: &str) -> Vec<u8> {
        let mut out = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    #[test]
    fn parses_sections_keys_and_values() {
        let ini = Ini::parse("[General]\r\nenabled = false \r\ntarget_assembly=Doorstop.dll\n");
        assert_eq!(ini.get("General", "enabled"), Some("false"));
        assert_eq!(ini.get("General", "target_assembly"), Some("Doorstop.dll"));
    }

    #[test]
    fn lookups_are_case_insensitive() {
        let ini = Ini::parse("[General]\nEnabled=TRUE\n");
        assert_eq!(ini.get("general", "ENABLED"), Some("TRUE"));
        assert_eq!(ini.get("GENERAL", "enabled"), Some("TRUE"));
    }

    #[test]
    fn empty_value_is_some_empty() {
        let ini = Ini::parse("[Il2Cpp]\ncoreclr_path=\n");
        assert_eq!(ini.get("Il2Cpp", "coreclr_path"), Some(""));
        assert_eq!(ini.get("Il2Cpp", "corlib_dir"), None);
    }

    #[test]
    fn comments_and_stray_lines_are_ignored() {
        let ini = Ini::parse(
            "; enabled=false\n# not a comment in Win32\nnoequals\n[General]\n  ; x=1\nx=2\n",
        );
        assert_eq!(ini.get("General", "enabled"), None);
        assert_eq!(ini.get("General", "x"), Some("2"));
    }

    #[test]
    fn inline_comments_are_not_stripped() {
        // The C does not strip them, so the value keeps them.
        let ini = Ini::parse("[General]\ntarget_assembly=a.dll ; note\nx=b # note\n");
        assert_eq!(ini.get("General", "target_assembly"), Some("a.dll ; note"));
        assert_eq!(ini.get("General", "x"), Some("b # note"));
    }

    #[test]
    fn first_occurrence_wins() {
        let ini = Ini::parse("[General]\nenabled=false\nenabled=true\n");
        assert_eq!(ini.get("General", "enabled"), Some("false"));
    }

    #[test]
    fn keys_outside_a_section_do_not_match() {
        let ini = Ini::parse("enabled=false\n[General]\n");
        assert_eq!(ini.get("General", "enabled"), None);
    }

    #[test]
    fn missing_section_or_key_is_none() {
        let ini = Ini::parse("[General]\nenabled=false\n");
        assert_eq!(ini.get("UnityMono", "enabled"), None);
        assert_eq!(ini.get("General", "debug_enabled"), None);
    }

    #[test]
    fn bom_is_skipped() {
        let ini = Ini::parse("\u{feff}[General]\nenabled=false\n");
        assert_eq!(ini.get("General", "enabled"), Some("false"));
    }

    #[test]
    fn spaces_and_tabs_are_trimmed_around_section_key_and_value() {
        let ini = Ini::parse("\t[ General\t]\r\n \t enabled \t= \t false \t\r\n");
        assert_eq!(ini.get("General", "enabled"), Some("false"));
    }

    #[test]
    fn value_may_contain_equals() {
        let ini = Ini::parse("[General]\nx=a=b\n");
        assert_eq!(ini.get("General", "x"), Some("a=b"));
    }

    #[test]
    fn unicode_whitespace_is_not_trimmed() {
        // The old reader used str::trim, which removed NBSP and other
        // Unicode whitespace. The C only trims space and tab.
        let ini = Ini::parse("[General]\nx=\u{a0}v\u{a0}\u{b}\n");
        assert_eq!(ini.get("General", "x"), Some("\u{a0}v\u{a0}\u{b}"));
    }

    #[test]
    fn utf16_le_bom_file_is_decoded() {
        let bytes = utf16le_bom("[General]\r\nenabled=false\r\ntarget_assembly = Ünï.dll\r\n");
        let ini = Ini::parse_bytes(&bytes);
        assert_eq!(ini.get("General", "enabled"), Some("false"));
        assert_eq!(ini.get("general", "TARGET_ASSEMBLY"), Some("Ünï.dll"));
    }

    #[test]
    fn utf16_le_odd_trailing_byte_is_ignored() {
        let mut bytes = utf16le_bom("[General]\nenabled=true\n");
        bytes.push(0x41);
        let ini = Ini::parse_bytes(&bytes);
        assert_eq!(ini.get("General", "enabled"), Some("true"));
    }

    #[test]
    fn utf16_le_unpaired_surrogate_becomes_replacement() {
        // 0xD800 alone is not a valid code point.
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "[General]\nx=".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&0xD800u16.to_le_bytes());
        bytes.extend_from_slice(&[b'\n', 0]);
        let ini = Ini::parse_bytes(&bytes);
        assert_eq!(ini.get("General", "x"), Some("\u{FFFD}"));
    }

    #[test]
    fn utf8_bom_file_is_decoded() {
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(b"[General]\r\nenabled=false\r\n");
        let ini = Ini::parse_bytes(&bytes);
        assert_eq!(ini.get("General", "enabled"), Some("false"));
    }

    #[test]
    fn utf8_without_bom_is_decoded() {
        let ini = Ini::parse_bytes(b"[General]\nenabled=false\n");
        assert_eq!(ini.get("General", "enabled"), Some("false"));
    }

    #[test]
    fn invalid_utf8_does_not_drop_valid_lines() {
        let bytes = b"[General]\nbad=\xFF\xFE\nenabled=false\n";
        let ini = Ini::parse_bytes(bytes);
        assert_eq!(ini.get("General", "enabled"), Some("false"));
        assert!(ini.get("General", "bad").unwrap().contains('\u{FFFD}'));
    }

    #[test]
    fn utf16_be_bom_is_not_recognised() {
        // Documented choice: FE FF falls through to UTF-8, so no entries.
        let ini = Ini::parse_bytes(&[0xFE, 0xFF, 0x00, b'[', 0x00, b']']);
        assert_eq!(ini.get("", ""), None);
    }
}
