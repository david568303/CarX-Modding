//! Exact re-implementations of the .NET base-library behaviour that the
//! managed bootstrap (`MetadataBootstrap/*.cs`) relies on. Each function names
//! the .NET API it reproduces. Pure logic, no I/O, no `unsafe`.

/// `File.ReadAllText(path)`: detects a UTF-8, UTF-16 LE/BE or UTF-32 LE/BE
/// byte order mark and strips it; without one the bytes are UTF-8. Invalid
/// sequences become U+FFFD, one per maximal invalid subpart, as .NET Core's
/// decoders do (the same rule `String::from_utf8_lossy` follows).
pub fn read_all_text(bytes: &[u8]) -> String {
    // `StreamReader.DetectEncoding` order: FE FF, FF FE (then 00 00 for
    // UTF-32 LE), EF BB BF, 00 00 FE FF.
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        return utf16(&bytes[2..], true);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        if bytes.len() >= 4 && bytes[2] == 0 && bytes[3] == 0 {
            return utf32(&bytes[4..], false);
        }
        return utf16(&bytes[2..], false);
    }
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if bytes.len() >= 4 && bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0xFE && bytes[3] == 0xFF {
        return utf32(&bytes[4..], true);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

fn utf16(bytes: &[u8], big_endian: bool) -> String {
    let units = bytes.chunks_exact(2).map(|c| {
        if big_endian { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) }
    });
    let mut out: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    // A trailing odd byte is an incomplete code unit: one U+FFFD.
    if bytes.len() % 2 == 1 {
        out.push(char::REPLACEMENT_CHARACTER);
    }
    out
}

fn utf32(bytes: &[u8], big_endian: bool) -> String {
    let mut out = String::new();
    for c in bytes.chunks(4) {
        if c.len() < 4 {
            out.push(char::REPLACEMENT_CHARACTER);
            break;
        }
        let v = if big_endian {
            u32::from_be_bytes([c[0], c[1], c[2], c[3]])
        } else {
            u32::from_le_bytes([c[0], c[1], c[2], c[3]])
        };
        out.push(char::from_u32(v).unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    out
}

/// `char.IsWhiteSpace`, the set `string.Trim()` removes. It is the Unicode
/// `White_Space` property, which is what Rust's `char::is_whitespace` tests.
pub fn is_white_space(c: char) -> bool {
    c.is_whitespace()
}

/// `string.Trim()`.
pub fn trim(s: &str) -> &str {
    s.trim_matches(is_white_space)
}

/// A `System.Version` as parsed by `Version.TryParse`: two to four
/// components; `build` and `revision` are `None` (-1 in .NET) when absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: i32,
    pub minor: i32,
    pub build: Option<i32>,
    pub revision: Option<i32>,
}

impl Version {
    pub fn three(major: i32, minor: i32, build: i32) -> Version {
        Version { major, minor, build: Some(build), revision: None }
    }

    /// `Version.CompareTo`: component-wise, with an absent component (-1)
    /// ordering before any present one.
    pub fn compare(&self, other: &Version) -> core::cmp::Ordering {
        let key = |v: &Version| (v.major, v.minor, v.build.unwrap_or(-1), v.revision.unwrap_or(-1));
        key(self).cmp(&key(other))
    }
}

impl core::fmt::Display for Version {
    /// `Version.ToString()`: only the components that are present.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)?;
        if let Some(b) = self.build {
            write!(f, ".{b}")?;
            if let Some(r) = self.revision {
                write!(f, ".{r}")?;
            }
        }
        Ok(())
    }
}

/// `Version.TryParse(string)`. Splits on `.`; needs two to four parts, each
/// accepted by `int.TryParse(part, NumberStyles.Integer,
/// CultureInfo.InvariantCulture)` and not negative.
pub fn version_try_parse(text: &str) -> Option<Version> {
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return None;
    }
    let mut values = [0i32; 4];
    for (i, part) in parts.iter().enumerate() {
        let v = int_try_parse_integer_style(part)?;
        if v < 0 {
            return None;
        }
        values[i] = v;
    }
    Some(Version {
        major: values[0],
        minor: values[1],
        build: (parts.len() >= 3).then_some(values[2]),
        revision: (parts.len() == 4).then_some(values[3]),
    })
}

/// `int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture)`:
/// optional leading and trailing white space (U+0009..U+000D and U+0020),
/// an optional leading `+` or `-`, ASCII digits, no overflow. Trailing NUL
/// characters are ignored, as in .NET's number parser.
pub fn int_try_parse_integer_style(s: &str) -> Option<i32> {
    let s = s.trim_end_matches('\0');
    let ws = |c: char| matches!(c, '\u{9}'..='\u{d}' | ' ');
    let s = s.trim_start_matches(ws).trim_end_matches(ws);
    let (negative, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut value: i64 = 0;
    for b in digits.bytes() {
        value = value * 10 + i64::from(b - b'0');
        if value > i64::from(i32::MAX) + 1 {
            return None;
        }
    }
    let value = if negative { -value } else { value };
    i32::try_from(value).ok()
}

/// `Version.Parse` of the text matched by `^(\d+)\.(\d+)\.(\d+)` in
/// `Entrypoint.Start`. `Err` carries the reason the C# code would throw.
pub fn unity_version_from_product_version(product_version: &str) -> Result<Version, String> {
    // Regex `\d` matches any Unicode decimal digit; `Version.Parse` then
    // rejects non-ASCII digits with a FormatException.
    let mut groups: Vec<&str> = Vec::with_capacity(3);
    let mut rest = product_version;
    for i in 0..3 {
        let end = rest.char_indices().find(|(_, c)| !is_decimal_digit(*c)).map_or(rest.len(), |(i, _)| i);
        if end == 0 {
            return Err("UnityPlayer has no recognized Unity version.".into());
        }
        groups.push(&rest[..end]);
        rest = &rest[end..];
        if i < 2 {
            match rest.strip_prefix('.') {
                Some(r) => rest = r,
                None => return Err("UnityPlayer has no recognized Unity version.".into()),
            }
        }
    }
    let matched = groups.join(".");
    let parse = |g: &str| -> Result<i32, String> {
        if !g.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("Input string was not in a correct format. ({matched})"));
        }
        int_try_parse_integer_style(g)
            .ok_or_else(|| "Value was either too large or too small for an Int32.".to_string())
    };
    Ok(Version::three(parse(groups[0])?, parse(groups[1])?, parse(groups[2])?))
}

/// Unicode general category Nd, the set .NET regex `\d` matches. Rust has no
/// direct test; ASCII is checked first and this table covers the other
/// decimal digit blocks (each block is 10 consecutive code points).
fn is_decimal_digit(c: char) -> bool {
    if c.is_ascii_digit() {
        return true;
    }
    const ZEROS: &[u32] = &[
        0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6,
        0x0D66, 0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0,
        0x1A80, 0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0,
        0xAA50, 0xABF0, 0xFF10, 0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0,
        0x11450, 0x114D0, 0x11650, 0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50, 0x11DA0,
        0x16A60, 0x16AC0, 0x16B50, 0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0,
        0x1E950, 0x1FBF0,
    ];
    let v = c as u32;
    ZEROS.iter().any(|&z| v >= z && v < z + 10)
}

/// `System.Text.Json` string literal with the default
/// `JavaScriptEncoder`: `\b \t \n \f \r \\` use short escapes; other control
/// characters, `"`, `&`, `'`, `+`, `<`, `>`, `` ` ``, DEL and every non-ASCII
/// UTF-16 unit are written as `\uXXXX` with uppercase hex.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7E || "\"&'+<>`".contains(c) => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04X}", unit));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `Convert.ToHexString`: uppercase hex.
pub fn to_hex_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02X}"));
    }
    s
}

/// `DateTimeOffset.Now.ToString("O")`: `yyyy-MM-ddTHH:mm:ss.fffffff+hh:mm`.
/// `local_ticks` counts 100 ns intervals since 1601-01-01 in local time (a
/// local `FILETIME`); `offset_minutes` is local minus UTC.
pub fn round_trip_timestamp(local_ticks: u64, offset_minutes: i32) -> String {
    let fraction = local_ticks % 10_000_000;
    let seconds = local_ticks / 10_000_000;
    let (sec, min, hour) = (seconds % 60, (seconds / 60) % 60, (seconds / 3600) % 24);
    let days_since_1601 = (seconds / 86_400) as i64;
    // 1601-01-01 is 134774 days before 1970-01-01.
    let (y, m, d) = civil_from_days(days_since_1601 - 134_774);
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let off = offset_minutes.unsigned_abs();
    format!(
        "{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{fraction:07}{sign}{:02}:{:02}",
        off / 60,
        off % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `Guid.NewGuid().ToString("N")`: 32 lowercase hex digits of a version-4
/// GUID built from `random` (16 bytes from the OS generator).
pub fn guid_n(mut random: [u8; 16]) -> String {
    random[7] = (random[7] & 0x0F) | 0x40; // version 4 (in the .NET byte layout)
    random[8] = (random[8] & 0x3F) | 0x80; // RFC 4122 variant
    // `ToString("N")` prints Data1 (LE u32), Data2 (LE u16), Data3 (LE u16),
    // then bytes 8..16 in order.
    let d1 = u32::from_le_bytes([random[0], random[1], random[2], random[3]]);
    let d2 = u16::from_le_bytes([random[4], random[5]]);
    let d3 = u16::from_le_bytes([random[6], random[7]]);
    let mut s = format!("{d1:08x}{d2:04x}{d3:04x}");
    for b in &random[8..] {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// A fresh `Guid.NewGuid().ToString("N")`. The 128 random bits come from
/// std's per-process OS-seeded SipHash keys (`RandomState`), which advance on
/// every call; the value only has to be unique, as for the C# temporary names.
pub fn new_guid_n() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut bytes = [0u8; 16];
    for (i, half) in bytes.chunks_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(n);
        h.write_usize(i);
        half.copy_from_slice(&h.finish().to_le_bytes());
    }
    guid_n(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_all_text_boms() {
        assert_eq!(read_all_text(b"\xEF\xBB\xBFa=b"), "a=b");
        assert_eq!(read_all_text(b"\xFF\xFEa\0b\0"), "ab");
        assert_eq!(read_all_text(b"\xFE\xFF\0a\0b"), "ab");
        assert_eq!(read_all_text(b"\xFF\xFE\0\0a\0\0\0"), "a");
        assert_eq!(read_all_text(b"\0\0\xFE\xFF\0\0\0a"), "a");
        assert_eq!(read_all_text(b"a\xFFb"), "a\u{FFFD}b");
        assert_eq!(read_all_text(b""), "");
    }

    #[test]
    fn version_parse_matches_dotnet() {
        assert_eq!(version_try_parse("2022.3.5"), Some(Version::three(2022, 3, 5)));
        assert_eq!(version_try_parse(" 2022 .+3.05\t"), Some(Version::three(2022, 3, 5)));
        assert_eq!(version_try_parse("-0.0.0"), Some(Version::three(0, 0, 0)));
        assert_eq!(version_try_parse("1.-1.0"), None);
        assert_eq!(version_try_parse("2022"), None);
        assert_eq!(version_try_parse("1.2.3.4.5"), None);
        assert_eq!(version_try_parse("1..3"), None);
        assert_eq!(version_try_parse("1.2.2147483648"), None);
        assert_eq!(version_try_parse("1.2.2147483647").unwrap().build, Some(i32::MAX));
        assert_eq!(version_try_parse("1.2.3").unwrap().revision, None);
        assert_eq!(version_try_parse("1.2").unwrap().build, None);
        assert_eq!(version_try_parse("1.2.3\0\0"), Some(Version::three(1, 2, 3)));
        assert_eq!(version_try_parse("1.2.\u{a0}3"), None);
        assert_eq!(Version::three(1, 2, 3).to_string(), "1.2.3");
    }

    #[test]
    fn product_version() {
        assert_eq!(unity_version_from_product_version("2022.3.62f1 (4af31df58517)").unwrap(), Version::three(2022, 3, 62));
        assert!(unity_version_from_product_version("v2022.3.6").is_err());
        assert!(unity_version_from_product_version("2022.3").is_err());
        assert!(unity_version_from_product_version("2022.3.99999999999").is_err());
        // Arabic-Indic digits match `\d` but fail Version.Parse.
        assert!(unity_version_from_product_version("2022.3.\u{0661}").is_err());
    }

    #[test]
    fn json_escapes_like_system_text_json() {
        assert_eq!(json_string("a\"b\\c\n<+>&'`\u{7f}\u{e9}"), r#""a\u0022b\\c\n\u003C\u002B\u003E\u0026\u0027\u0060\u007F\u00E9""#);
        assert_eq!(json_string("\u{1F600}"), r#""\uD83D\uDE00""#);
        assert_eq!(json_string("https://unity.bepinex.dev/libraries/{VERSION}.zip"), "\"https://unity.bepinex.dev/libraries/{VERSION}.zip\"");
    }

    #[test]
    fn timestamp_round_trip_format() {
        // 2026-12-16T01:02:03.1234567 local = ticks since 1601.
        let days = 134_774 + days_from_civil(2026, 12, 16);
        let ticks = ((days as u64 * 86_400 + 3723) * 10_000_000) + 1_234_567;
        assert_eq!(round_trip_timestamp(ticks, 60), "2026-12-16T01:02:03.1234567+01:00");
        assert_eq!(round_trip_timestamp(ticks, -330), "2026-12-16T01:02:03.1234567-05:30");
        assert_eq!(round_trip_timestamp(ticks, 0), "2026-12-16T01:02:03.1234567+00:00");
    }

    fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = (y - era * 400) as u64;
        let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
        let doy = (153 * mp + 2) / 5 + d as u64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe as i64 - 719_468
    }

    #[test]
    fn guid_format() {
        let g = guid_n([0u8; 16]);
        assert_eq!(g.len(), 32);
        assert_eq!(g, "00000000000040008000000000000000");
    }
}
