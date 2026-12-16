//! Pure Windows path helpers. No filesystem access, so every function can be
//! tested on any host.
//!
//! These mirror the path helpers in `src/util/util.h` of the C loader
//! (`get_full_path`, `get_folder_name`, `get_file_name`) for the inputs the
//! loader uses: drive-absolute, rooted, UNC, and relative paths, with `/` or
//! `\` separators.

/// Replaces every `/` with `\`.
pub fn normalise_separators(path: &str) -> String {
    path.replace('/', "\\")
}

/// ASCII case-insensitive equality, the behaviour of `lstrcmpi` for the ASCII
/// paths and option names the loader handles.
pub fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// True for drive-absolute (`C:\...`) and UNC (`\\server\...`) paths.
pub fn is_absolute(path: &str) -> bool {
    let p = path.as_bytes();
    let unc = p.len() >= 2 && is_sep(p[0]) && is_sep(p[1]);
    let drive = p.len() >= 3 && p[0].is_ascii_alphabetic() && p[1] == b':' && is_sep(p[2]);
    unc || drive
}

fn is_sep(b: u8) -> bool {
    b == b'\\' || b == b'/'
}

/// Drive prefix (`C:`) of `base`, or the empty string.
fn drive_prefix(base: &str) -> &str {
    let b = base.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        &base[..2]
    } else {
        ""
    }
}

/// Resolves `rel` against `base` and normalises `.` and `..` segments.
///
/// * Absolute `rel` (drive or UNC) is used as it is.
/// * Rooted `rel` (`\foo`) takes the drive of `base`.
/// * Otherwise `rel` is appended to `base`.
pub fn full_path(base: &str, rel: &str) -> String {
    let rel = normalise_separators(rel);
    let joined = if is_absolute(&rel) {
        rel
    } else if rel.starts_with('\\') {
        format!("{}{}", drive_prefix(base), rel)
    } else {
        let base = normalise_separators(base);
        let base = base.trim_end_matches('\\');
        if base.is_empty() {
            rel
        } else {
            format!("{base}\\{rel}")
        }
    };
    canonicalise(&joined)
}

/// Removes `.` and empty segments and resolves `..` (clamped at the root).
fn canonicalise(path: &str) -> String {
    let (prefix, rest, rooted, unc) = if path.len() >= 2 && path.as_bytes()[1] == b':' {
        (path[..2].to_string(), &path[2..], true, false)
    } else if let Some(stripped) = path.strip_prefix("\\\\") {
        ("\\\\".to_string(), stripped, true, true)
    } else if let Some(stripped) = path.strip_prefix('\\') {
        (String::new(), stripped, true, false)
    } else {
        (String::new(), path, false, false)
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('\\') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = prefix;
    if unc {
        // `\\server\share\...` keeps its two leading separators.
    } else if rooted {
        out.push('\\');
    }
    out.push_str(&parts.join("\\"));
    out
}

/// Directory part of `path`: everything before the last separator, or the
/// empty string when there is none (as the C helper returns).
pub fn folder_name(path: &str) -> String {
    let p = normalise_separators(path);
    match p.rfind('\\') {
        Some(idx) => p[..idx].to_string(),
        None => String::new(),
    }
}

/// File-name part of `path`. With `with_ext == false` the extension (from the
/// last `.` of the file name) is removed.
pub fn file_name(path: &str, with_ext: bool) -> String {
    let p = normalise_separators(path);
    let base = match p.rfind('\\') {
        Some(idx) => &p[idx + 1..],
        None => &p[..],
    };
    if with_ext {
        return base.to_string();
    }
    match base.rfind('.') {
        Some(idx) if idx > 0 => base[..idx].to_string(),
        _ => base.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_path_joins_relative_to_base() {
        assert_eq!(full_path("C:\\Game", "Doorstop.dll"), "C:\\Game\\Doorstop.dll");
        assert_eq!(full_path("C:\\Game\\", "sub/x.ini"), "C:\\Game\\sub\\x.ini");
    }

    #[test]
    fn full_path_normalises_dot_segments() {
        assert_eq!(full_path("C:\\a\\b", "..\\c\\.\\d.dll"), "C:\\a\\c\\d.dll");
        assert_eq!(full_path("C:\\a", "..\\..\\..\\x"), "C:\\x");
    }

    #[test]
    fn full_path_absolute_rooted_and_unc() {
        assert_eq!(full_path("C:\\a", "D:\\x\\y.dll"), "D:\\x\\y.dll");
        assert_eq!(full_path("C:\\a", "\\root.dll"), "C:\\root.dll");
        assert_eq!(full_path("C:\\a", "\\\\srv\\share\\f"), "\\\\srv\\share\\f");
    }

    #[test]
    fn folder_and_file_names() {
        assert_eq!(folder_name("C:\\Game\\Unity.exe"), "C:\\Game");
        assert_eq!(folder_name("Unity.exe"), "");
        assert_eq!(file_name("C:\\Game\\Unity.exe", true), "Unity.exe");
        assert_eq!(file_name("C:\\Game\\Unity.exe", false), "Unity");
        assert_eq!(file_name("C:/Game/Doorstop.dll", false), "Doorstop");
        assert_eq!(file_name(".hidden", false), ".hidden");
        assert_eq!(file_name("noext", false), "noext");
    }

    #[test]
    fn absolute_detection() {
        assert!(is_absolute("C:\\x"));
        assert!(is_absolute("c:/x"));
        assert!(is_absolute("\\\\srv\\s"));
        assert!(!is_absolute("\\rooted"));
        assert!(!is_absolute("C:relative"));
        assert!(!is_absolute("rel\\x"));
    }

    #[test]
    fn case_insensitive_compare() {
        assert!(eq_ci("C:\\Game", "c:\\GAME"));
        assert!(!eq_ci("C:\\Game", "C:\\Game2"));
    }
}
