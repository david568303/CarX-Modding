//! Export-table check for a Rust-built loader `winhttp.dll`.
//!
//! The PE reader is std-only and bounds-checked on every read, so a malformed
//! or truncated file returns an error and never panics. The expected names are
//! parsed from `crates/loader/src/proxy_names.rs` (the single source of truth),
//! not copied here. `DllMain` is the only export allowed outside that list, as
//! documented in `tools/README.md` and `tools/verify-windows.ps1`.

use crate::package::{read_regular_file, Res};
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Exports allowed outside PROXY_NAMES. Keep in sync with tools/README.md.
pub const ALLOWED_EXTRA_EXPORTS: [&str; 1] = ["DllMain"];

const MACHINE_X64: u16 = 0x8664;
const MAGIC_PE32_PLUS: u16 = 0x20B;
/// Data directory 0 (export table) sits at this offset in a PE32+ optional header.
const EXPORT_DIR_OFFSET: usize = 112;
const SECTION_HEADER_LEN: usize = 40;
const MAX_EXPORT_NAME_LEN: usize = 512;

/// Path to proxy_names.rs, resolved from the xtask crate (`carx-rs/xtask/..`).
pub fn proxy_names_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("crates").join("loader").join("src").join("proxy_names.rs")
}

/// Read PROXY_NAMES from the loader crate source.
pub fn load_expected_names() -> Res<Vec<String>> {
    let path = proxy_names_path();
    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    parse_proxy_names(&text)
}

/// Parse `PROXY_COUNT` and the `PROXY_NAMES` string array from Rust source.
/// Only the literal form generated for proxy_names.rs is accepted.
pub fn parse_proxy_names(src: &str) -> Res<Vec<String>> {
    let mut declared: Option<usize> = None;
    let mut in_list = false;
    let mut closed = false;
    let mut names: Vec<String> = Vec::new();
    for line in src.lines() {
        let t = line.trim();
        if !in_list {
            if let Some(rest) = t.strip_prefix("pub const PROXY_COUNT: usize =") {
                let n = rest.trim().trim_end_matches(';').trim();
                declared = Some(n.parse().map_err(|_| format!("PROXY_COUNT is not a number: '{n}'"))?);
            } else if t.starts_with("pub const PROXY_NAMES") {
                in_list = true;
            }
            continue;
        }
        if t == "];" {
            closed = true;
            break;
        }
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        let name = t
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix("\","))
            .ok_or_else(|| format!("unexpected line in PROXY_NAMES: '{t}'"))?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(format!("invalid export name in PROXY_NAMES: '{name}'"));
        }
        names.push(name.to_string());
    }
    if !in_list || !closed {
        return Err("PROXY_NAMES array not found in proxy_names.rs".into());
    }
    if names.is_empty() {
        return Err("PROXY_NAMES is empty".into());
    }
    if let Some(n) = declared {
        if n != names.len() {
            return Err(format!("PROXY_COUNT is {n} but PROXY_NAMES has {} entries", names.len()));
        }
    }
    let unique: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    if unique.len() != names.len() {
        return Err("PROXY_NAMES contains a duplicate name".into());
    }
    Ok(names)
}

// ------------------------------------------------------------------ PE reader

/// Export data read from a PE32+ image.
#[derive(Debug, PartialEq, Eq)]
pub struct PeExports {
    pub machine: u16,
    pub has_export_dir: bool,
    /// Named exports in the order the name table lists them.
    pub named: Vec<String>,
    /// Functions with no name (ordinal-only exports).
    pub unnamed: u32,
}

struct Section {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
}

fn bytes_at(b: &[u8], off: usize, len: usize) -> Res<&[u8]> {
    off.checked_add(len)
        .and_then(|end| b.get(off..end))
        .ok_or_else(|| format!("truncated PE file: {len} bytes needed at offset {off:#x}"))
}

fn arr_at<const N: usize>(b: &[u8], off: usize) -> Res<[u8; N]> {
    bytes_at(b, off, N)?.try_into().map_err(|_| "internal: slice length mismatch".to_string())
}

fn u16_at(b: &[u8], off: usize) -> Res<u16> {
    Ok(u16::from_le_bytes(arr_at::<2>(b, off)?))
}

fn u32_at(b: &[u8], off: usize) -> Res<u32> {
    Ok(u32::from_le_bytes(arr_at::<4>(b, off)?))
}

fn rva_to_offset(sections: &[Section], rva: u32) -> Res<usize> {
    for s in sections {
        let span = u64::from(s.virtual_size.max(s.raw_size));
        if rva >= s.virtual_address {
            let delta = rva - s.virtual_address;
            if u64::from(delta) < span {
                return Ok(s.raw_pointer as usize + delta as usize);
            }
        }
    }
    Err(format!("RVA {rva:#x} is not inside any section"))
}

/// Read the export directory of a PE32+ image held in memory.
pub fn read_pe_exports(b: &[u8]) -> Res<PeExports> {
    if bytes_at(b, 0, 2)? != b"MZ" {
        return Err("not a PE file (no MZ header)".into());
    }
    let pe = u32_at(b, 0x3C)? as usize;
    if bytes_at(b, pe, 4)? != b"PE\0\0" {
        return Err("bad PE signature".into());
    }
    let coff = pe + 4;
    let machine = u16_at(b, coff)?;
    let section_count = u16_at(b, coff + 2)? as usize;
    let optional_size = u16_at(b, coff + 16)? as usize;
    let opt = coff + 20;
    let magic = u16_at(b, opt)?;
    if magic != MAGIC_PE32_PLUS {
        return Err(format!("not PE32+ (optional header magic {magic:#x})"));
    }
    let export_rva = u32_at(b, opt + EXPORT_DIR_OFFSET)?;
    if export_rva == 0 {
        return Ok(PeExports { machine, has_export_dir: false, named: Vec::new(), unnamed: 0 });
    }

    let section_table = opt + optional_size;
    let mut sections = Vec::with_capacity(section_count.min(96));
    for i in 0..section_count {
        let o = section_table + i * SECTION_HEADER_LEN;
        sections.push(Section {
            virtual_size: u32_at(b, o + 8)?,
            virtual_address: u32_at(b, o + 12)?,
            raw_size: u32_at(b, o + 16)?,
            raw_pointer: u32_at(b, o + 20)?,
        });
    }

    let dir = rva_to_offset(&sections, export_rva)?;
    let num_functions = u32_at(b, dir + 20)?;
    let num_names = u32_at(b, dir + 24)?;
    let names_rva = u32_at(b, dir + 32)?;
    if num_names > num_functions {
        return Err("export name count exceeds export function count".into());
    }
    let names_off = rva_to_offset(&sections, names_rva)?;

    // Capacity is bounded by the file size, so a hostile NumberOfNames cannot
    // force a huge allocation before the bounds checks fail.
    let mut named = Vec::with_capacity((num_names as usize).min(b.len() / 4));
    for i in 0..num_names as usize {
        let name_rva = u32_at(b, names_off + 4 * i)?;
        let start = rva_to_offset(&sections, name_rva)?;
        let mut end = start;
        loop {
            let c = *b.get(end).ok_or("export name runs past the end of the file")?;
            if c == 0 {
                break;
            }
            if end - start >= MAX_EXPORT_NAME_LEN {
                return Err("export name is too long".into());
            }
            end += 1;
        }
        let raw = bytes_at(b, start, end - start)?;
        if !raw.iter().all(|c| c.is_ascii_graphic()) {
            return Err("export name is not printable ASCII".into());
        }
        named.push(String::from_utf8(raw.to_vec()).map_err(|_| "export name is not UTF-8".to_string())?);
    }
    Ok(PeExports { machine, has_export_dir: true, named, unnamed: num_functions - num_names })
}

// ------------------------------------------------------------- comparison

/// Result of comparing a DLL's export names with the expected set.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    pub machine: u16,
    pub has_export_dir: bool,
    pub expected_count: usize,
    pub dll_main_present: bool,
    pub duplicates: Vec<String>,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
    pub unnamed: u32,
}

/// Set comparison, independent of export order. Duplicates are counted per name.
pub fn compare_exports(exp: &PeExports, expected: &[String]) -> ExportReport {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for n in &exp.named {
        *counts.entry(n.as_str()).or_insert(0) += 1;
    }
    let want: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    ExportReport {
        machine: exp.machine,
        has_export_dir: exp.has_export_dir,
        expected_count: want.len(),
        dll_main_present: counts.contains_key("DllMain"),
        duplicates: counts.iter().filter(|(_, c)| **c > 1).map(|(n, _)| n.to_string()).collect(),
        missing: want.iter().filter(|n| !counts.contains_key(**n)).map(|n| n.to_string()).collect(),
        extra: counts
            .keys()
            .filter(|n| !want.contains(*n) && !ALLOWED_EXTRA_EXPORTS.contains(n))
            .map(|n| n.to_string())
            .collect(),
        unnamed: exp.unnamed,
    }
}

impl ExportReport {
    /// Every reason this DLL must not be packaged. Empty means it passes.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.machine != MACHINE_X64 {
            out.push(format!("machine {:#06x} is not x86-64 ({MACHINE_X64:#06x})", self.machine));
        }
        if !self.has_export_dir {
            out.push("the DLL has no export directory".into());
        }
        if self.unnamed > 0 {
            out.push(format!("{} export(s) have no name (ordinal-only)", self.unnamed));
        }
        if !self.duplicates.is_empty() {
            out.push(format!("duplicate export(s): {}", self.duplicates.join(", ")));
        }
        if !self.missing.is_empty() {
            out.push(format!("missing export(s): {}", self.missing.join(", ")));
        }
        if !self.extra.is_empty() {
            out.push(format!("unexpected export(s): {}", self.extra.join(", ")));
        }
        out
    }
}

/// Names of the DLLs in the import directory of a PE32+ image (data
/// directory 1), in table order. An image without imports gives an empty list.
pub fn read_pe_imports(b: &[u8]) -> Res<Vec<String>> {
    let pe = u32_at(b, 0x3C)? as usize;
    let coff = pe + 4;
    let section_count = u16_at(b, coff + 2)? as usize;
    let optional_size = u16_at(b, coff + 16)? as usize;
    let opt = coff + 20;
    let import_rva = u32_at(b, opt + EXPORT_DIR_OFFSET + 8)?;
    if import_rva == 0 {
        return Ok(Vec::new());
    }
    let section_table = opt + optional_size;
    let mut sections = Vec::with_capacity(section_count.min(96));
    for i in 0..section_count {
        let o = section_table + i * SECTION_HEADER_LEN;
        sections.push(Section {
            virtual_size: u32_at(b, o + 8)?,
            virtual_address: u32_at(b, o + 12)?,
            raw_size: u32_at(b, o + 16)?,
            raw_pointer: u32_at(b, o + 20)?,
        });
    }
    let mut dir = rva_to_offset(&sections, import_rva)?;
    let mut names = Vec::new();
    loop {
        let name_rva = u32_at(b, dir + 12)?;
        if name_rva == 0 {
            break;
        }
        let start = rva_to_offset(&sections, name_rva)?;
        let len = b.get(start..).and_then(|t| t.iter().take(MAX_EXPORT_NAME_LEN).position(|&c| c == 0)).ok_or("import name is unterminated")?;
        names.push(String::from_utf8_lossy(&b[start..start + len]).into_owned());
        if names.len() > 4096 {
            return Err("import directory is too long".into());
        }
        dir += 20;
    }
    Ok(names)
}

/// Import names the loader must not have. The original UnityDoorstop DLL was
/// built without the C runtime and imported only KERNEL32 and SHELL32; a
/// Rust loader linked against the dynamic CRT would fail to load (and the
/// game with it) where the Visual C++ Redistributable is not installed.
/// `.cargo/config.toml` links the CRT statically.
pub fn redistributable_imports(imports: &[String]) -> Vec<String> {
    imports
        .iter()
        .filter(|n| {
            let l = n.to_ascii_lowercase();
            l.starts_with("vcruntime") || l.starts_with("msvcp") || l.starts_with("ucrtbase") || l.starts_with("api-ms-win-crt-")
        })
        .cloned()
        .collect()
}

/// Read the exports of `bytes` and compare them with `expected`.
pub fn check_loader_bytes(bytes: &[u8], expected: &[String]) -> Res<ExportReport> {
    let exp = read_pe_exports(bytes)?;
    let report = compare_exports(&exp, expected);
    let mut problems = report.problems();
    let crt = redistributable_imports(&read_pe_imports(bytes)?);
    if !crt.is_empty() {
        problems.push(format!(
            "imports the Visual C++ runtime ({}); build with the static CRT (.cargo/config.toml)",
            crt.join(", ")
        ));
    }
    if problems.is_empty() { Ok(report) } else { Err(problems.join("; ")) }
}

/// Gate used by the package step. Returns the file bytes when the DLL passes.
#[allow(dead_code)]
pub fn verify_loader_file_for_package(path: &Path) -> Res<Vec<u8>> {
    let bytes = read_regular_file(path)?;
    let expected = load_expected_names()?;
    check_loader_bytes(&bytes, &expected)
        .map_err(|e| format!("loader DLL rejected, not packaging {}: {e}", path.display()))?;
    Ok(bytes)
}

/// `verify-loader-dll --dll <path>` subcommand.
pub fn cmd_verify_loader_dll(path: &Path) -> Res<()> {
    let bytes = read_regular_file(path)?;
    let expected = load_expected_names()?;
    let report = check_loader_bytes(&bytes, &expected)?;
    println!(
        "verify-loader-dll: OK {}  {}  ({} proxy exports matched; DllMain {})",
        sha256_hex(&bytes),
        path.display(),
        report.expected_count,
        if report.dll_main_present { "present" } else { "absent" }
    );
    Ok(())
}

#[cfg(test)]
mod import_tests {
    use super::redistributable_imports;

    #[test]
    fn dynamic_crt_imports_are_flagged() {
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(redistributable_imports(&names(&["KERNEL32.dll", "SHELL32.dll", "ntdll.dll"])).is_empty());
        assert_eq!(
            redistributable_imports(&names(&["KERNEL32.dll", "VCRUNTIME140.dll", "api-ms-win-crt-heap-l1-1-0.dll", "api-ms-win-core-synch-l1-2-0.dll"])),
            names(&["VCRUNTIME140.dll", "api-ms-win-crt-heap-l1-1-0.dll"])
        );
    }
}

#[cfg(test)]
pub(crate) mod synth {
    /// Build a minimal in-memory PE32+ image. `names` go in the name table;
    /// `n_functions` may exceed `names.len()` to create ordinal-only exports.
    /// With `with_export_dir` false the image has no export directory.
    pub fn pe(names: &[&str], n_functions: u32, machine: u16, magic: u16, with_export_dir: bool) -> Vec<u8> {
        const E_LFANEW: usize = 0x80;
        const RAW_PTR: usize = 0x200;
        const VA: u32 = 0x1000;
        let coff = E_LFANEW + 4;
        let opt = coff + 20;
        let sec_hdr = opt + 240;

        // Export section, RVAs relative to VA. Directory (40 bytes), then the
        // name-pointer array, then the name strings.
        let mut sec = vec![0u8; 40];
        let names_arr = 40usize;
        let strings_start = names_arr + 4 * names.len();
        let mut strings = Vec::new();
        let mut rvas = Vec::new();
        for n in names {
            rvas.push(VA + (strings_start + strings.len()) as u32);
            strings.extend_from_slice(n.as_bytes());
            strings.push(0);
        }
        for r in &rvas {
            sec.extend_from_slice(&r.to_le_bytes());
        }
        sec.extend_from_slice(&strings);
        if with_export_dir {
            sec[20..24].copy_from_slice(&n_functions.to_le_bytes());
            sec[24..28].copy_from_slice(&(names.len() as u32).to_le_bytes());
            sec[32..36].copy_from_slice(&(VA + names_arr as u32).to_le_bytes());
        }
        let raw_size = sec.len().div_ceil(0x200).max(1) * 0x200;

        let mut img = vec![0u8; RAW_PTR + raw_size];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&(E_LFANEW as u32).to_le_bytes());
        img[E_LFANEW..E_LFANEW + 4].copy_from_slice(b"PE\0\0");
        img[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
        img[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        img[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        img[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        let (dir_rva, dir_size) = if with_export_dir { (VA, sec.len() as u32) } else { (0, 0) };
        img[opt + 112..opt + 116].copy_from_slice(&dir_rva.to_le_bytes());
        img[opt + 116..opt + 120].copy_from_slice(&dir_size.to_le_bytes());
        img[sec_hdr..sec_hdr + 6].copy_from_slice(b".edata");
        img[sec_hdr + 8..sec_hdr + 12].copy_from_slice(&(sec.len() as u32).to_le_bytes());
        img[sec_hdr + 12..sec_hdr + 16].copy_from_slice(&VA.to_le_bytes());
        img[sec_hdr + 16..sec_hdr + 20].copy_from_slice(&(raw_size as u32).to_le_bytes());
        img[sec_hdr + 20..sec_hdr + 24].copy_from_slice(&(RAW_PTR as u32).to_le_bytes());
        img[RAW_PTR..RAW_PTR + sec.len()].copy_from_slice(&sec);
        img
    }
}

#[cfg(test)]
mod tests {
    use super::synth::pe;
    use super::*;

    const X64: u16 = MACHINE_X64;
    const PE32P: u16 = MAGIC_PE32_PLUS;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_proxy_names_source_form() {
        let src = "pub const PROXY_COUNT: usize = 2;\n\
                   pub const PROXY_NAMES: [&str; PROXY_COUNT] = [\n    \"Alpha\",\n    // comment\n    \"Beta_2\",\n];\n";
        assert_eq!(parse_proxy_names(src).unwrap(), names(&["Alpha", "Beta_2"]));
    }

    #[test]
    fn rejects_bad_proxy_names_source() {
        let head = "pub const PROXY_COUNT: usize = 2;\npub const PROXY_NAMES: [&str; PROXY_COUNT] = [\n";
        assert!(parse_proxy_names(&format!("{head}    \"A\",\n];\n")).is_err(), "count mismatch");
        assert!(parse_proxy_names(&format!("{head}    \"A\",\n    \"A\",\n];\n")).is_err(), "duplicate");
        assert!(parse_proxy_names(&format!("{head}    \"A\",\n    \"B\"\n];\n")).is_err(), "no comma");
        assert!(parse_proxy_names(&format!("{head}    \"A-b\",\n    \"B\",\n];\n")).is_err(), "bad char");
        assert!(parse_proxy_names(&format!("{head}    \"A\",\n    \"B\",\n")).is_err(), "unclosed");
        assert!(parse_proxy_names("no list here").is_err());
    }

    #[test]
    fn real_proxy_names_source_parses_to_the_declared_count() {
        let n = load_expected_names().expect("proxy_names.rs parses");
        assert_eq!(n.len(), 87);
        assert!(n.iter().any(|s| s == "WinHttpOpen"));
        assert!(!n.iter().any(|s| s == "DllMain"));
    }

    #[test]
    fn exact_match_passes_regardless_of_order() {
        let expected = names(&["WinHttpOpen", "CreateDXGIFactory", "VerQueryValueA"]);
        let img = pe(&["VerQueryValueA", "WinHttpOpen", "CreateDXGIFactory"], 3, X64, PE32P, true);
        let r = check_loader_bytes(&img, &expected).unwrap();
        assert_eq!(r.expected_count, 3);
        assert!(!r.dll_main_present);
    }

    #[test]
    fn dllmain_is_the_only_allowed_extra() {
        let expected = names(&["A", "B"]);
        let img = pe(&["DllMain", "B", "A"], 3, X64, PE32P, true);
        let r = check_loader_bytes(&img, &expected).unwrap();
        assert!(r.dll_main_present);
    }

    #[test]
    fn full_proxy_list_plus_dllmain_passes() {
        let expected = load_expected_names().unwrap();
        let mut all: Vec<&str> = expected.iter().map(String::as_str).collect();
        all.push("DllMain");
        let img = pe(&all, all.len() as u32, X64, PE32P, true);
        let r = check_loader_bytes(&img, &expected).unwrap();
        assert!(r.dll_main_present);
        assert_eq!(r.expected_count, 87);
    }

    #[test]
    fn missing_name_is_reported() {
        let img = pe(&["A", "B"], 2, X64, PE32P, true);
        let err = check_loader_bytes(&img, &names(&["A", "B", "C"])).unwrap_err();
        assert!(err.contains("missing export(s): C"), "{err}");
    }

    #[test]
    fn extra_name_other_than_dllmain_is_reported() {
        let img = pe(&["A", "B", "Stray", "DllMain"], 4, X64, PE32P, true);
        let err = check_loader_bytes(&img, &names(&["A", "B"])).unwrap_err();
        assert!(err.contains("unexpected export(s): Stray"), "{err}");
        assert!(!err.contains("DllMain"), "{err}");
    }

    #[test]
    fn duplicate_names_are_reported_including_dllmain() {
        let img = pe(&["A", "A", "B"], 3, X64, PE32P, true);
        let err = check_loader_bytes(&img, &names(&["A", "B"])).unwrap_err();
        assert!(err.contains("duplicate export(s): A"), "{err}");

        let img = pe(&["A", "DllMain", "DllMain"], 3, X64, PE32P, true);
        let err = check_loader_bytes(&img, &names(&["A"])).unwrap_err();
        assert!(err.contains("duplicate export(s): DllMain"), "{err}");
    }

    #[test]
    fn ordinal_only_exports_are_reported() {
        let img = pe(&["A", "B"], 3, X64, PE32P, true);
        let err = check_loader_bytes(&img, &names(&["A", "B"])).unwrap_err();
        assert!(err.contains("1 export(s) have no name"), "{err}");
    }

    #[test]
    fn wrong_machine_and_missing_export_directory_fail() {
        let img = pe(&["A"], 1, 0xAA64, PE32P, true);
        let err = check_loader_bytes(&img, &names(&["A"])).unwrap_err();
        assert!(err.contains("not x86-64"), "{err}");

        let img = pe(&[], 0, X64, PE32P, false);
        let err = check_loader_bytes(&img, &names(&["A"])).unwrap_err();
        assert!(err.contains("no export directory"), "{err}");
    }

    #[test]
    fn pe32_and_non_pe_inputs_are_rejected() {
        let img = pe(&["A"], 1, X64, 0x10B, true);
        assert!(read_pe_exports(&img).unwrap_err().contains("not PE32+"));
        assert!(read_pe_exports(b"hello").is_err());
        let mut img = pe(&["A"], 1, X64, PE32P, true);
        img[0x80..0x84].copy_from_slice(b"XX\0\0");
        assert!(read_pe_exports(&img).unwrap_err().contains("bad PE signature"));
    }

    #[test]
    fn rva_outside_any_section_is_rejected() {
        let mut img = pe(&["A"], 1, X64, PE32P, true);
        // Point the export directory RVA past the only section.
        let opt = 0x80 + 4 + 20;
        img[opt + 112..opt + 116].copy_from_slice(&0x9000u32.to_le_bytes());
        assert!(read_pe_exports(&img).unwrap_err().contains("not inside any section"));
    }

    #[test]
    fn truncated_images_never_panic() {
        let img = pe(&["Alpha", "Beta"], 2, X64, PE32P, true);
        for len in 0..img.len() {
            // Either a clean error or a parse; never a panic.
            let _ = read_pe_exports(&img[..len]);
        }
        assert!(read_pe_exports(&img[..0x100]).is_err());
    }

    #[test]
    fn hostile_name_count_fails_cleanly() {
        let mut img = pe(&["A"], 1, X64, PE32P, true);
        // Export directory sits at file offset 0x200 in the synthetic image.
        img[0x200 + 24..0x200 + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        img[0x200 + 20..0x200 + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read_pe_exports(&img).is_err());
    }

    #[test]
    fn package_gate_refuses_bad_loader_before_other_inputs() {
        let dir = std::env::temp_dir().join(format!("xtask-loader-gate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("bad.dll");
        std::fs::write(&bad, pe(&["Stray"], 1, X64, PE32P, true)).unwrap();
        let good = dir.join("good.dll");
        let expected = load_expected_names().unwrap();
        let mut all: Vec<&str> = expected.iter().map(String::as_str).collect();
        all.push("DllMain");
        std::fs::write(&good, pe(&all, all.len() as u32, X64, PE32P, true)).unwrap();

        let err = verify_loader_file_for_package(&bad).unwrap_err();
        assert!(err.starts_with("loader DLL rejected, not packaging"), "{err}");
        assert!(verify_loader_file_for_package(&good).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
