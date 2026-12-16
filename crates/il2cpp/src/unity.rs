//! Unity product-version detection from `UnityPlayer.dll` bytes.
//!
//! Port of `get_unity_version` in `normalize_metadata.py`. Reads only the
//! bytes it is given; locating the file is the caller's job.

use crate::{err, Result};

/// Returns `(version string, metadata schema version)` for the Unity
/// release that built `player_dll`. Only schemas 38 and 39 are supported.
pub fn metadata_schema_for_player(player_dll: &[u8]) -> Result<(String, u32)> {
    let units: Vec<u16> = player_dll
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    // Matches Python's decode("utf-16le", errors="ignore"): invalid units are dropped.
    let text: Vec<char> = char::decode_utf16(units).filter_map(|r| r.ok()).collect();

    let Some(found) = find_version(&text) else {
        return err("Cannot read a Unity product version from UnityPlayer.dll");
    };

    let number = |s: &str| s.parse::<u64>().ok();
    let (Some(major), Some(minor), Some(patch), Some(build)) = (
        number(&found.major),
        number(&found.minor),
        number(&found.patch),
        number(&found.build),
    ) else {
        return err("Unity product version is out of range");
    };
    let kind = "abfp".find(found.kind).unwrap_or(0) as u64;
    let parsed = (major, minor, patch, kind, build);

    if parsed < (6000, 3, 0, 0, 5) {
        return err("This normalizer requires metadata schema 38 or 39");
    }
    let schema = if parsed < (6000, 3, 0, 1, 1) {
        38
    } else if parsed < (6000, 5, 0, 0, 3) {
        39
    } else {
        return err("This Unity release uses a newer metadata schema; refusing to guess its layout");
    };
    Ok((
        format!("{}.{}.{}{}{}", found.major, found.minor, found.patch, found.kind, found.build),
        schema,
    ))
}

struct VersionMatch {
    major: String,
    minor: String,
    patch: String,
    kind: char,
    build: String,
}

/// Finds the first `M.m.pKb` pattern, as `(?<![0-9])([0-9]{4}|[0-9]{1,2})\.([0-9]+)\.([0-9]+)([abfp])([0-9]+)`.
fn find_version(text: &[char]) -> Option<VersionMatch> {
    for start in 0..text.len() {
        if !text[start].is_ascii_digit() || (start > 0 && text[start - 1].is_ascii_digit()) {
            continue;
        }
        for major_len in [4usize, 2, 1] {
            let major_end = start + major_len;
            if !text.get(start..major_end).is_some_and(|s| s.iter().all(|c| c.is_ascii_digit())) {
                continue;
            }
            if text.get(major_end) != Some(&'.') {
                continue;
            }
            let Some((minor, after_minor)) = digits(text, major_end + 1) else { continue };
            if text.get(after_minor) != Some(&'.') {
                continue;
            }
            let Some((patch, after_patch)) = digits(text, after_minor + 1) else { continue };
            let Some(&kind) = text.get(after_patch) else { continue };
            if !"abfp".contains(kind) {
                continue;
            }
            let Some((build, _)) = digits(text, after_patch + 1) else { continue };
            return Some(VersionMatch {
                major: text[start..major_end].iter().collect(),
                minor,
                patch,
                kind,
                build,
            });
        }
    }
    None
}

/// Reads a maximal run of ASCII digits (at least one) starting at `from`.
fn digits(text: &[char], from: usize) -> Option<(String, usize)> {
    let end = (from..text.len()).find(|&i| !text[i].is_ascii_digit()).unwrap_or(text.len());
    if end == from {
        None
    } else {
        Some((text[from..end].iter().collect(), end))
    }
}

#[cfg(test)]
mod tests {
    use super::metadata_schema_for_player;

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn schema_38_for_early_6000_3_alpha() {
        let bytes = utf16le("junk 6000.3.0a5 more");
        assert_eq!(metadata_schema_for_player(&bytes).unwrap(), ("6000.3.0a5".to_string(), 38));
    }

    #[test]
    fn schema_39_for_6000_3_final() {
        let bytes = utf16le("x6000.3.0f1y");
        assert_eq!(metadata_schema_for_player(&bytes).unwrap(), ("6000.3.0f1".to_string(), 39));
    }

    #[test]
    fn rejects_older_and_newer_releases() {
        assert!(metadata_schema_for_player(&utf16le("2022.3.12f1")).is_err());
        assert!(metadata_schema_for_player(&utf16le("6000.3.0a4")).is_err());
        assert!(metadata_schema_for_player(&utf16le("6000.5.0f3")).is_err());
    }

    #[test]
    fn rejects_missing_version() {
        assert!(metadata_schema_for_player(&utf16le("no version here")).is_err());
    }

    #[test]
    fn does_not_match_inside_longer_digit_runs() {
        // "12345.3.0f1": no 4- or 1-2-digit major is followed by '.', so no match.
        assert!(metadata_schema_for_player(&utf16le("12345.3.0f1")).is_err());
    }
}
