//! Read-only INI parser.
//!
//! Two modes:
//!
//! * The legacy mode ([`Ini::parse`], [`Ini::parse_bytes`]) is used for the
//!   in-memory API alias map (`alias.rs`, `ffi/api_map.rs`). Its rules are
//!   below and are unchanged.
//! * Profile mode ([`Ini::parse_profile_bytes`]) models
//!   `GetPrivateProfileStringW`, which the C uses for `doorstop_config.ini`
//!   (`windows/config.c`). On Windows the loader does not use it at run time:
//!   `config.rs` calls the API itself. See the last section.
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
//!   entry wins. Repeated `[section]` blocks are merged (Win32 does not merge
//!   them; profile mode does not either).
//! * Values are not unquoted.
//!
//! # Profile mode ([`Ini::parse_profile_bytes`], [`Ini::parse_profile`])
//!
//! `doorstop_config.ini` is read by the C through `GetPrivateProfileStringW`.
//! On Windows the loader calls that API itself (`config.rs`). Profile mode is
//! the pure model of it for other hosts and tests, checked against the API:
//!
//! * `FF FE`: UTF-16 LE, BOM dropped. Anything else, including a UTF-8 BOM,
//!   is decoded with the ANSI code page, assumed to be Windows-1252 here. So a
//!   UTF-8 BOM becomes `ï»¿` and hides a `[General]` on the first line, and
//!   UTF-8 text is read as cp1252, as Win32 does.
//! * No BOM but ASCII text in UTF-16 LE (second byte zero): UTF-16 LE, an
//!   approximation of the `IsTextUnicode` test Win32 runs.
//! * `\r`, `\n` and `\r\n` all end a line.
//! * A `[` line without `]` is a header running to the end of the line.
//! * One pair of matching outer quotes (`"..."` or `'...'`) is removed from a
//!   value after trimming.
//! * Only the first section with a matching name is searched; later
//!   sections with the same name are ignored.

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    section: String,
    /// 0 before the first header, else the 1-based index of the header.
    section_ord: usize,
    key: String,
    value: String,
}

/// A parsed INI document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ini {
    entries: Vec<Entry>,
    /// Section headers in file order (repeats included).
    sections: Vec<String>,
    /// Profile mode: lookups use only the first matching section.
    first_section_only: bool,
}

/// Windows-1252 for bytes 0x80..=0x9F. The five unassigned bytes map to the
/// same code point, as `MultiByteToWideChar` does.
const CP1252_HIGH: [u16; 32] = [
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D,
    0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
    0x0153, 0x009D, 0x017E, 0x0178,
];

/// Decodes bytes as Windows-1252.
fn decode_cp1252(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| match b {
            0x80..=0x9F => char::from_u32(u32::from(CP1252_HIGH[usize::from(b - 0x80)])).unwrap_or('\u{FFFD}'),
            _ => char::from(b),
        })
        .collect()
}

/// Profile-mode decoding (see the module docs).
fn decode_profile(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units = rest.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        return char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)).collect();
    }
    // Win32 runs IsTextUnicode on a file without BOM. Its statistics are not
    // modelled; a first unit with a zero high byte and a non-zero low byte
    // (ASCII text in UTF-16 LE) is the case that matters for INI files.
    if bytes.len() >= 2 && bytes.len().is_multiple_of(2) && bytes[0] != 0 && bytes[1] == 0 {
        let units = bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        return char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)).collect();
    }
    decode_cp1252(bytes)
}

/// Removes one pair of matching outer `"` or `'`.
fn unquote(value: &str) -> &str {
    let b = value.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        &value[1..value.len() - 1]
    } else {
        value
    }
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
        let lines = text.split('\n').map(|raw| raw.strip_suffix('\r').unwrap_or(raw));
        Self::parse_lines(lines, false)
    }

    /// Profile mode on already-decoded text (see the module docs). A leading
    /// U+FEFF is kept as data, as Win32 keeps it.
    pub fn parse_profile(text: &str) -> Self {
        Self::parse_lines(text.split(['\r', '\n']), true)
    }

    /// Profile mode on raw file bytes: the pure model of how
    /// `GetPrivateProfileStringW` reads `doorstop_config.ini`.
    pub fn parse_profile_bytes(bytes: &[u8]) -> Self {
        Self::parse_profile(&decode_profile(bytes))
    }

    fn parse_lines<'a>(lines: impl Iterator<Item = &'a str>, profile: bool) -> Self {
        let mut entries = Vec::new();
        let mut sections = Vec::new();
        let mut section = String::new();
        for raw in lines {
            let line = trim_c(raw);
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            if let Some(rest) = line.strip_prefix('[') {
                match rest.find(']') {
                    Some(end) => {
                        section = trim_c(&rest[..end]).to_string();
                        sections.push(section.clone());
                    }
                    // Win32 reads an unterminated header to the end of the line.
                    None if profile => {
                        section = trim_c(rest).to_string();
                        sections.push(section.clone());
                    }
                    None => {}
                }
                continue;
            }
            if let Some(eq) = line.find('=') {
                let key = trim_c(&line[..eq]);
                if key.is_empty() {
                    continue;
                }
                let value = trim_c(&line[eq + 1..]);
                let value = if profile { unquote(value) } else { value };
                entries.push(Entry {
                    section: section.clone(),
                    section_ord: sections.len(),
                    key: key.to_string(),
                    value: value.to_string(),
                });
            }
        }
        Self { entries, sections, first_section_only: profile }
    }

    /// Parses raw file bytes, detecting the encoding from the BOM as described
    /// in the module docs. This is the entry point for reading a file.
    pub fn parse_bytes(bytes: &[u8]) -> Self {
        Self::parse(&decode(bytes))
    }

    /// Value of `key` in `section`, or `None` when absent. An empty value
    /// (`key=`) is `Some("")`.
    ///
    /// In profile mode only the first section named `section` is searched.
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        if self.first_section_only {
            let ord = self.sections.iter().position(|s| s.eq_ignore_ascii_case(section))? + 1;
            return self
                .entries
                .iter()
                .find(|e| e.section_ord == ord && e.key.eq_ignore_ascii_case(key))
                .map(|e| e.value.as_str());
        }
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

    #[test]
    fn profile_utf8_bom_is_data() {
        let ini = Ini::parse_profile_bytes(b"\xEF\xBB\xBF[General]\r\nenabled=false\r\n[UnityMono]\r\nx=1\r\n");
        assert_eq!(ini.get("General", "enabled"), None);
        assert_eq!(ini.get("UnityMono", "x"), Some("1"));
    }

    #[test]
    fn profile_ansi_decoding() {
        let ini = Ini::parse_profile_bytes("[General]\r\nt=M\u{f3}dulos\r\nu=\u{20ac}\r\n".as_bytes());
        assert_eq!(ini.get("General", "t"), Some("M\u{c3}\u{b3}dulos"));
        assert_eq!(ini.get("General", "u"), Some("\u{e2}\u{201a}\u{ac}"));
    }

    #[test]
    fn profile_utf16_bom() {
        let ini = Ini::parse_profile_bytes(&utf16le_bom("[General]\r\nenabled=false\r\n"));
        assert_eq!(ini.get("General", "enabled"), Some("false"));
    }

    #[test]
    fn profile_quotes_are_stripped_once() {
        let ini = Ini::parse_profile("[G]\na=\"x y\"\nb='z'\nc=\"q'\nd=\"\"\"\"\ne=\"\n");
        assert_eq!(ini.get("G", "a"), Some("x y"));
        assert_eq!(ini.get("G", "b"), Some("z"));
        assert_eq!(ini.get("G", "c"), Some("\"q'"));
        assert_eq!(ini.get("G", "d"), Some("\"\""));
        assert_eq!(ini.get("G", "e"), Some("\""));
    }

    #[test]
    fn profile_first_section_only() {
        let ini = Ini::parse_profile("[General]\nenabled=true\n[Il2Cpp]\na=1\n[General]\nredirect_output_log=true\n");
        assert_eq!(ini.get("General", "enabled"), Some("true"));
        assert_eq!(ini.get("General", "redirect_output_log"), None);
        // The legacy parser merges repeated sections.
        let legacy = Ini::parse("[General]\nenabled=true\n[General]\nredirect_output_log=true\n");
        assert_eq!(legacy.get("General", "redirect_output_log"), Some("true"));
    }

    #[test]
    fn profile_cr_only_lines() {
        let ini = Ini::parse_profile_bytes(b"[General]\renabled=false\rtarget_assembly=cr.dll\r");
        assert_eq!(ini.get("General", "enabled"), Some("false"));
        assert_eq!(ini.get("General", "target_assembly"), Some("cr.dll"));
    }

    #[test]
    fn profile_unterminated_header_and_bomless_utf16() {
        let ini = Ini::parse_profile("[General\nenabled=false\n[General]\nx=1\n");
        assert_eq!(ini.get("General", "enabled"), Some("false"));
        assert_eq!(ini.get("General", "x"), None);
        let bytes: Vec<u8> = "[General]\r\nenabled=false\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(Ini::parse_profile_bytes(&bytes).get("General", "enabled"), Some("false"));
    }
}
