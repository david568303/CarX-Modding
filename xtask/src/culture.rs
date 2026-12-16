//! String orders that the PowerShell scripts relied on implicitly.
//!
//! * [`culture_cmp`]: `Sort-Object FullName` compares strings with the current
//!   culture, case-insensitively. PowerShell 7 runs on .NET with ICU, whose
//!   root collation (used by en and es alike for these characters) gives
//!   every printable ASCII character a primary weight in the order below
//!   (punctuation and symbols are not ignorable), and upper/lower case share
//!   a primary weight. With `IgnoreCase` the comparison is therefore the
//!   lexicographic order of primary weights. Characters outside printable
//!   ASCII are ranked after `z` by code point, which only approximates ICU.
//! * [`ntfs_cmp`]: `Get-ChildItem` returns NTFS directory order: names
//!   compared as upcased UTF-16 code units.

use std::cmp::Ordering;

/// ICU/CLDR root primary order of printable ASCII (letters fold case).
const ROOT_ORDER: &str = " _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789abcdefghijklmnopqrstuvwxyz";

fn primary(c: char) -> u32 {
    let lower = c.to_ascii_lowercase();
    if lower.is_ascii() {
        if let Some(i) = ROOT_ORDER.find(lower) {
            return i as u32 + 1;
        }
        // Control characters are completely ignorable in ICU; keep them first.
        return 0;
    }
    0x100 + c.to_lowercase().next().unwrap_or(c) as u32
}

/// `string.Compare(a, b, CurrentCulture, IgnoreCase)` for the ASCII paths the
/// packagers sort. Control characters are ignored, as ICU does.
pub fn culture_cmp(a: &str, b: &str) -> Ordering {
    let ka = a.chars().map(primary).filter(|w| *w != 0);
    let kb = b.chars().map(primary).filter(|w| *w != 0);
    ka.cmp(kb)
}

fn upcase(u: u16) -> u16 {
    if let Some(c) = char::from_u32(u as u32) {
        let mut up = c.to_uppercase();
        if let (Some(x), None) = (up.next(), up.next()) {
            if (x as u32) <= 0xffff {
                return x as u32 as u16;
            }
        }
    }
    u
}

/// NTFS name order: ordinal comparison of upcased UTF-16 units.
pub fn ntfs_cmp(a: &str, b: &str) -> Ordering {
    let ka = a.encode_utf16().map(upcase);
    let kb = b.encode_utf16().map(upcase);
    ka.cmp(kb)
}

/// Sort relative `/`-separated paths as `Sort-Object FullName` sorts the full
/// Windows paths of a staging directory (separators become `\`).
pub fn sort_like_full_names(paths: &mut [String]) {
    paths.sort_by(|a, b| culture_cmp(&a.replace('/', "\\"), &b.replace('/', "\\")));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn culture_order_examples() {
        let mut v: Vec<String> = [
            "winhttp.dll",
            "dotnet\\System.IO.dll",
            "BepInEx\\core\\package-manifest.json",
            "LICENSES",
            ".doorstop_version",
            "doorstop_config.ini",
            "dotnet\\System.IO.Compression.dll",
            "BepInEx\\core\\Il2CppInterop.Common.dll",
            "dotnet\\api-ms-win-core.dll",
            "BepInEx\\core\\_x.dll",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        v.sort_by(|a, b| culture_cmp(a, b));
        assert_eq!(
            v,
            [
                ".doorstop_version",
                "BepInEx\\core\\_x.dll",
                "BepInEx\\core\\Il2CppInterop.Common.dll",
                "BepInEx\\core\\package-manifest.json",
                "doorstop_config.ini",
                "dotnet\\api-ms-win-core.dll",
                "dotnet\\System.IO.Compression.dll",
                "dotnet\\System.IO.dll",
                "LICENSES",
                "winhttp.dll",
            ]
        );
    }

    #[test]
    fn case_is_ignored_and_punctuation_counts() {
        assert_eq!(culture_cmp("ABC", "abc"), Ordering::Equal);
        assert_eq!(culture_cmp("a-b", "ab"), Ordering::Less);
        assert_eq!(culture_cmp("a_b", "a-b"), Ordering::Less);
        assert_eq!(culture_cmp("a.b", "a\\b"), Ordering::Less);
        assert_eq!(culture_cmp("a9", "aa"), Ordering::Less);
    }

    #[test]
    fn ntfs_order_examples() {
        let mut v = vec!["dotnet-LICENSE.txt", "Dobby-Apache-2.0.txt", "MSVC-x.txt", "Microsoft.y.txt", "pefile-MIT.txt", "Python-LICENSE.txt", "Capstone.NET-MIT.txt", "Capstone-LLVM.txt"];
        v.sort_by(|a, b| ntfs_cmp(a, b));
        assert_eq!(
            v,
            ["Capstone-LLVM.txt", "Capstone.NET-MIT.txt", "Dobby-Apache-2.0.txt", "dotnet-LICENSE.txt", "Microsoft.y.txt", "MSVC-x.txt", "pefile-MIT.txt", "Python-LICENSE.txt"]
        );
    }
    /// Prints `$XTASK_SORT_LIST` (one relative path per line) in package
    /// order, for comparison with .NET's `CurrentCultureIgnoreCase` sort.
    #[test]
    #[ignore]
    fn print_sorted_list() {
        let Some(p) = std::env::var_os("XTASK_SORT_LIST") else { return };
        let text = std::fs::read_to_string(p).unwrap();
        let mut v: Vec<String> = text.lines().filter(|l| !l.is_empty()).map(|l| l.replace('\\', "/")).collect();
        sort_like_full_names(&mut v);
        let out = std::env::var_os("XTASK_SORT_OUT").unwrap();
        std::fs::write(out, v.join("\n")).unwrap();
    }
}
