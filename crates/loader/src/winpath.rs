//! Path helpers of the C loader (`src/windows/util.c`): `get_full_path`,
//! `split_path`, `get_folder_name`, `get_file_name`, and the `lstrcmpi`
//! compare.
//!
//! On Windows, [`full_path`] and [`eq_ci`] call the same Win32 functions as
//! the C (`GetFullPathNameW`, `lstrcmpiW`), so the results are the OS's. The
//! pure versions ([`full_path_pure`], [`eq_ci_ascii`]) are used on other hosts
//! and in tests; they reproduce `GetFullPathNameW` for the cases listed in
//! their docs. [`folder_name`] and [`file_name`] are exact ports of the C
//! string code on every host.

/// Replaces every `/` with `\`.
pub fn normalise_separators(path: &str) -> String {
    path.replace('/', "\\")
}

/// `lstrcmpi(a, b) == 0`, the C `STR_EQUAL` / `strcmpi`.
///
/// On Windows this calls `lstrcmpiW`, a linguistic, locale-aware compare. On
/// other hosts it is [`eq_ci_ascii`].
pub fn eq_ci(a: &str, b: &str) -> bool {
    #[cfg(windows)]
    {
        crate::ffi::winconfig::lstrcmpi_eq(a, b)
    }
    #[cfg(not(windows))]
    {
        eq_ci_ascii(a, b)
    }
}

/// ASCII case-insensitive equality: `lstrcmpi` for the ASCII paths and option
/// names the loader handles.
pub fn eq_ci_ascii(a: &str, b: &str) -> bool {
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

fn is_sep_char(c: char) -> bool {
    c == '\\' || c == '/'
}

/// True when `base` is the process's current directory (Windows only).
#[cfg(windows)]
pub(crate) fn is_process_cwd(base: &str) -> bool {
    crate::ffi::winconfig::current_dir().is_some_and(|cwd| cwd == base)
}

/// `get_full_path(rel)` as the C calls it, with `base` the working directory.
///
/// On Windows, when `base` is the process's current directory (the only way
/// the C ever calls it), this is `GetFullPathNameW(rel)`. Any other `base`
/// (tests, the system directory) uses [`full_path_pure`].
///
/// A path `GetFullPathNameW` rejects (`""`, `" "`) gives `""`: the C reads an
/// unwritten zero-byte heap block there, which is undefined behaviour.
pub fn full_path(base: &str, rel: &str) -> String {
    #[cfg(windows)]
    {
        if is_process_cwd(base) {
            return crate::ffi::winconfig::get_full_path(rel);
        }
    }
    full_path_pure(base, rel)
}

/// DOS device names that `GetFullPathNameW` maps to `\\.\NAME` when given as a
/// bare relative name.
fn is_dos_device(name: &str) -> bool {
    const NAMES: &[&str] = &["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    if NAMES.iter().any(|n| n.eq_ignore_ascii_case(name)) {
        return true;
    }
    let mut chars = name.chars();
    let prefix: String = chars.by_ref().take(3).collect();
    let digit = chars.next();
    let rest = chars.next();
    (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
        && rest.is_none()
        && matches!(digit, Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'))
}

/// Pure model of `GetFullPathNameW(rel)` with `base` as the current directory
/// (Windows 11 rules, checked against the API):
///
/// * `""` or only spaces: failure, `""` (see [`full_path`]).
/// * A bare device name (`con`, `NUL.`, `aux:`, `com1 `): `\\.\name`.
/// * `\\?\` and `\\.\` keep their prefix as the root.
/// * `\\server\share` is the root of a UNC path; `..` does not climb above it.
/// * `X:\...` is absolute; `\...` takes the drive of `base`.
/// * `X:rel` is relative to `base` when `X` is `base`'s drive, else to `X:\`
///   (the per-drive directory of another drive is not modelled).
/// * `.` and `..` are resolved; repeated separators collapse; `/` becomes `\`.
/// * Final component: trailing dots and spaces are removed. Other components:
///   one trailing dot is removed when the character before it is not a dot.
/// * A trailing separator is kept.
pub fn full_path_pure(base: &str, rel: &str) -> String {
    if rel.chars().all(|c| c == ' ') {
        return String::new();
    }
    let bytes = rel.as_bytes();
    let drive_prefixed = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if !drive_prefixed && !rel.contains(is_sep_char) {
        let name = rel.trim_end_matches([' ', '.']);
        let name = name.strip_suffix(':').unwrap_or(name);
        if is_dos_device(name) {
            return format!("\\\\.\\{name}");
        }
    }

    // Root and the part to collapse.
    if bytes.len() >= 2 && is_sep(bytes[0]) && is_sep(bytes[1]) {
        if bytes.len() >= 4 && (bytes[2] == b'?' || bytes[2] == b'.') && is_sep(bytes[3]) {
            let root = format!("\\\\{}\\", bytes[2] as char);
            return collapse(&root, &rel[4..], false);
        }
        // UNC: \\server\share
        let after = &rel[2..];
        let (server, rest) = split_component(after);
        let mut root = format!("\\\\{server}");
        let rest = match rest {
            Some(r) => {
                let (share, rest) = split_component(r);
                root.push('\\');
                root.push_str(share);
                rest.map_or(String::new(), |r| format!("\\{r}"))
            }
            None => String::new(),
        };
        return collapse(&root, &rest, true);
    }
    if drive_prefixed {
        if bytes.len() >= 3 && is_sep(bytes[2]) {
            return collapse(&format!("{}\\", &rel[..2]), &rel[3..], false);
        }
        let rest = &rel[2..];
        if drive_of(base).is_some_and(|d| d.eq_ignore_ascii_case(&rel[..1])) {
            return if rest.is_empty() { full_path_pure(base, ".") } else { join_base(base, rest) };
        }
        return collapse(&format!("{}:\\", rel[..1].to_ascii_uppercase()), rest, false);
    }
    if is_sep(bytes[0]) {
        return match drive_of(base) {
            Some(d) => collapse(&format!("{d}:\\"), &rel[1..], false),
            None => collapse("\\", &rel[1..], false),
        };
    }
    join_base(base, rel)
}

/// Resolves a relative `rel` under `base`.
fn join_base(base: &str, rel: &str) -> String {
    if base.is_empty() {
        return collapse("", rel, false);
    }
    full_path_pure("", &format!("{base}\\{rel}"))
}

fn drive_of(base: &str) -> Option<&str> {
    let b = base.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then(|| &base[..1])
}

/// Splits off the first component: `("srv", Some("share\x"))`.
fn split_component(s: &str) -> (&str, Option<&str>) {
    match s.find(is_sep_char) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    }
}

/// Collapses `rest` under `root`. `unc` roots have no trailing separator, so
/// each component is preceded by one.
fn collapse(root: &str, rest: &str, unc: bool) -> String {
    let segs: Vec<&str> = rest.split(is_sep_char).collect();
    let mut parts: Vec<&str> = Vec::new();
    let mut trailing = rest.ends_with(is_sep_char);
    for (i, seg) in segs.iter().enumerate() {
        let last = i + 1 == segs.len();
        match *seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s if last => {
                let s = s.trim_end_matches([' ', '.']);
                if s.is_empty() {
                    trailing = true;
                } else {
                    parts.push(s);
                }
            }
            s => {
                let b = s.as_bytes();
                if b.len() >= 2 && b[b.len() - 1] == b'.' && b[b.len() - 2] != b'.' {
                    parts.push(&s[..s.len() - 1]);
                } else {
                    parts.push(s);
                }
            }
        }
    }
    let mut out = root.to_string();
    if unc {
        for p in &parts {
            out.push('\\');
            out.push_str(p);
        }
        if trailing {
            out.push('\\');
        }
    } else {
        out.push_str(&parts.join("\\"));
        if trailing && !parts.is_empty() {
            out.push('\\');
        }
    }
    out
}

/// `PathParts` of `split_path` (`util.c`), in UTF-16 units.
struct PathParts {
    ext: usize,
    parent: usize,
    len: usize,
}

/// `split_path`: scans from the last unit down to index 1. The first `.`
/// seen sets `ext`; the first separator stops the scan, and `parent` is where
/// the scan stopped (0 when no separator was found at index 1 or above).
fn split_path(path: &[u16]) -> PathParts {
    let len = path.len();
    let mut ext = len;
    let mut i = len - 1;
    while i > 0 {
        let c = path[i];
        if c == u16::from(b'.') && ext == len {
            ext = i;
        } else if c == u16::from(b'\\') || c == u16::from(b'/') {
            break;
        }
        i -= 1;
    }
    PathParts { ext, parent: i, len }
}

/// `get_folder_name`: the units before `parent`. Separators are kept as they
/// are (`/` is not rewritten). With no separator this is `""`.
///
/// For `""` the C computes `len - 1` on a `size_t` and reads far out of
/// bounds; this returns `""` instead.
pub fn folder_name(path: &str) -> String {
    let w: Vec<u16> = path.encode_utf16().collect();
    if w.is_empty() {
        return String::new();
    }
    let parts = split_path(&w);
    String::from_utf16_lossy(&w[..parts.parent])
}

/// `get_file_name`: copies `(with_ext ? len : ext) - parent - 1` units
/// starting at `parent + 1`. C quirks kept:
///
/// * With no separator, `parent` is 0 and the copy starts at index 1:
///   `"winhttp.dll"` gives `"inhttp"`.
/// * A name that starts with a dot has an empty stem: `"C:\a\.cfg"` gives
///   `""` without extension.
/// * A `.` at index 0 is never seen as the extension.
///
/// For `""` the C reads out of bounds (see [`folder_name`]); this returns `""`.
pub fn file_name(path: &str, with_ext: bool) -> String {
    let w: Vec<u16> = path.encode_utf16().collect();
    if w.is_empty() {
        return String::new();
    }
    let parts = split_path(&w);
    let end = if with_ext { parts.len } else { parts.ext };
    // `end > parent` always holds (see split_path), so this is at least 1.
    let result_len = end - parts.parent;
    let start = parts.parent + 1;
    String::from_utf16_lossy(&w[start..start + result_len - 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_path_joins_relative_to_base() {
        assert_eq!(full_path_pure("C:\\Game", "Doorstop.dll"), "C:\\Game\\Doorstop.dll");
        assert_eq!(full_path_pure("C:\\Game\\", "sub/x.ini"), "C:\\Game\\sub\\x.ini");
        assert_eq!(full_path("C:\\Game", "Doorstop.dll"), "C:\\Game\\Doorstop.dll");
    }

    #[test]
    fn full_path_normalises_dot_segments() {
        assert_eq!(full_path_pure("C:\\a\\b", "..\\c\\.\\d.dll"), "C:\\a\\c\\d.dll");
        assert_eq!(full_path_pure("C:\\a", "..\\..\\..\\x"), "C:\\x");
    }

    #[test]
    fn full_path_absolute_rooted_and_unc() {
        assert_eq!(full_path_pure("C:\\a", "D:\\x\\y.dll"), "D:\\x\\y.dll");
        assert_eq!(full_path_pure("C:\\a", "\\root.dll"), "C:\\root.dll");
        assert_eq!(full_path_pure("C:\\a", "\\\\srv\\share\\f"), "\\\\srv\\share\\f");
    }

    #[test]
    fn full_path_win32_quirks() {
        // Each expected value was observed from GetFullPathNameW.
        let b = "C:\\G";
        assert_eq!(full_path_pure(b, "x. "), "C:\\G\\x");
        assert_eq!(full_path_pure(b, "dir.\\f"), "C:\\G\\dir\\f");
        assert_eq!(full_path_pure(b, "dir..\\f"), "C:\\G\\dir..\\f");
        assert_eq!(full_path_pure(b, "dir. .\\f"), "C:\\G\\dir. \\f");
        assert_eq!(full_path_pure(b, "..."), "C:\\G\\");
        assert_eq!(full_path_pure(b, "...\\x"), "C:\\G\\...\\x");
        assert_eq!(full_path_pure(b, "C:rel"), "C:\\G\\rel");
        assert_eq!(full_path_pure(b, "c:rel"), "C:\\G\\rel");
        assert_eq!(full_path_pure(b, "D:rel"), "D:\\rel");
        assert_eq!(full_path_pure(b, "a:b"), "A:\\b");
        assert_eq!(full_path_pure(b, "C:"), "C:\\G");
        assert_eq!(full_path_pure(b, "D:"), "D:\\");
        assert_eq!(full_path_pure(b, "\\\\srv\\share\\..\\x"), "\\\\srv\\share\\x");
        assert_eq!(full_path_pure(b, "\\\\srv\\..\\x"), "\\\\srv\\..\\x");
        assert_eq!(full_path_pure(b, "\\\\srv\\share\\"), "\\\\srv\\share\\");
        assert_eq!(full_path_pure(b, "\\\\?\\C:\\a\\..\\b"), "\\\\?\\C:\\b");
        assert_eq!(full_path_pure(b, "\\\\?\\x\\..\\.."), "\\\\?\\");
        assert_eq!(full_path_pure(b, "con"), "\\\\.\\con");
        assert_eq!(full_path_pure(b, "aux:"), "\\\\.\\aux");
        assert_eq!(full_path_pure(b, "lpt1.."), "\\\\.\\lpt1");
        assert_eq!(full_path_pure(b, "com0"), "C:\\G\\com0");
        assert_eq!(full_path_pure(b, "a\\con"), "C:\\G\\a\\con");
        assert_eq!(full_path_pure(b, "x\\"), "C:\\G\\x\\");
        assert_eq!(full_path_pure(b, "x\\."), "C:\\G\\x");
        assert_eq!(full_path_pure(b, "a\\.. "), "C:\\G\\a\\");
        assert_eq!(full_path_pure(b, "C:\\a\\b\\..\\..\\.."), "C:\\");
        assert_eq!(full_path_pure(b, ""), "");
        assert_eq!(full_path_pure(b, " "), "");
    }

    #[test]
    fn folder_and_file_names() {
        assert_eq!(folder_name("C:\\Game\\Unity.exe"), "C:\\Game");
        assert_eq!(folder_name("Unity.exe"), "");
        assert_eq!(folder_name("C:/Game/Unity.exe"), "C:/Game");
        assert_eq!(file_name("C:\\Game\\Unity.exe", true), "Unity.exe");
        assert_eq!(file_name("C:\\Game\\Unity.exe", false), "Unity");
        assert_eq!(file_name("C:/Game/Doorstop.dll", false), "Doorstop");
        assert_eq!(file_name("C:\\Game\\Game.Client.exe", false), "Game.Client");
        assert_eq!(file_name("C:\\a.b\\noext", false), "noext");
    }

    #[test]
    fn c_quirks_of_file_name() {
        // No separator: the copy starts at index 1.
        assert_eq!(file_name("winhttp.dll", false), "inhttp");
        assert_eq!(file_name("winhttp.dll", true), "inhttp.dll");
        assert_eq!(file_name("noext", false), "oext");
        // A leading dot is not an extension, and a dotfile has an empty stem.
        assert_eq!(file_name(".hidden", false), "hidden");
        assert_eq!(file_name("C:\\a\\.hidden", false), "");
        assert_eq!(file_name("C:\\a\\.hidden", true), ".hidden");
        // One-unit paths and the memory-unsafe empty path.
        assert_eq!(file_name("a", true), "");
        assert_eq!(folder_name("\\x"), "");
        assert_eq!(folder_name("C:\\x"), "C:");
        assert_eq!(file_name("", false), "");
        assert_eq!(folder_name(""), "");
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
        assert!(eq_ci_ascii("C:\\Game", "c:\\GAME"));
        assert!(!eq_ci_ascii("C:\\Game", "C:\\Game2"));
    }
}
