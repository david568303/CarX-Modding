//! Checks that the proxy export list agrees across its three copies:
//! `proxylist.txt` (the C source of truth), `src/proxy_names.rs`, and the
//! generated `src/ffi/dll.def` and `src/ffi/proxy_exports.rs`.
//!
//! The C list is read from the sibling checkout when it is present. The
//! generated files are always checked. This runs on Linux, so the export
//! table is verified without a Windows build.

use std::fs;
use std::path::PathBuf;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    fs::read_to_string(crate_dir().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// Names from `proxylist.txt`, if the C checkout is present.
fn c_list() -> Option<Vec<String>> {
    // crates/loader -> carx-rs -> open-terminal
    let home = crate_dir().parent()?.parent()?.parent()?.to_path_buf();
    let p: PathBuf = home.join("CarX-Modding/src/Doorstop/src/windows/proxy/proxylist.txt");
    let text = fs::read_to_string(p).ok()?;
    Some(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
}

fn proxy_names_rs() -> Vec<String> {
    read("src/proxy_names.rs")
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            t.strip_prefix('"')?.strip_suffix("\",").map(String::from)
        })
        .collect()
}

fn def_names() -> Vec<String> {
    let text = read("src/ffi/dll.def");
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    assert_eq!(lines.next(), Some("EXPORTS"), "dll.def must start with EXPORTS");
    lines.map(String::from).collect()
}

fn stub_names() -> Vec<(String, usize)> {
    read("src/ffi/proxy_exports.rs")
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            let rest = t.strip_prefix("export_stub!(\"")?;
            let (name, rest) = rest.split_once('"')?;
            let off = rest.strip_prefix(", ")?.strip_suffix(");")?;
            Some((name.to_string(), off.parse().ok()?))
        })
        .collect()
}

#[test]
fn rust_list_matches_proxylist_when_available() {
    if let Some(c) = c_list() {
        assert_eq!(proxy_names_rs(), c, "proxy_names.rs differs from proxylist.txt");
    }
}

#[test]
fn rust_list_is_the_pub_const_array() {
    use carx_loader::{PROXY_COUNT, PROXY_NAMES};
    assert_eq!(PROXY_COUNT, 87);
    assert_eq!(PROXY_NAMES.len(), PROXY_COUNT);
    assert_eq!(PROXY_NAMES.to_vec(), proxy_names_rs());
}

#[test]
fn def_file_exports_the_same_names_in_order() {
    assert_eq!(def_names(), proxy_names_rs());
}

#[test]
fn stubs_cover_every_name_in_order_with_slot_offsets() {
    let stubs = stub_names();
    let names: Vec<String> = stubs.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(names, proxy_names_rs());
    for (i, (_, off)) in stubs.iter().enumerate() {
        assert_eq!(*off, i * 8, "stub {i} must jump through slot {i}");
    }
}

#[test]
fn no_duplicate_export_names() {
    let mut names = proxy_names_rs();
    let n = names.len();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), n);
}
