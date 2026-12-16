//! Port of package.ps1, package-licenses.ps1 and export-source.ps1.
//!
//! The staged runtime is kept in memory (a BTreeMap of ZIP paths to bytes)
//! rather than in a scratch directory. Every path is checked with the same
//! rules as `Assert-RuntimePath`, and the written ZIP is re-read and verified
//! member by member before it is moved into place.

use crate::json::{self, Value};
use crate::loader_dll;
use crate::pinned;
use crate::sha256::{file_sha256_hex, sha256_hex};
use crate::zip::{Archive, Writer};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

pub type Res<T> = Result<T, String>;

// ---------------------------------------------------------------- helpers

pub fn validate_version(v: &str) -> Res<()> {
    let parts: Vec<&str> = v.split('.').collect();
    let ok = (3..=4).contains(&parts.len())
        && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if ok { Ok(()) } else { Err(format!("version must look like 2.0.0 or 2.0.0.1, got '{v}'")) }
}

/// Plain release-name check used by export-source (`^[A-Za-z0-9][A-Za-z0-9._-]*$`).
pub fn validate_plain_name(v: &str) -> Res<()> {
    let mut chars = v.chars();
    let first_ok = matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric());
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if first_ok && rest_ok { Ok(()) } else { Err("use a plain release version without paths".into()) }
}

/// Port of Assert-RuntimePath. Rejects unsafe names and any file that must
/// never ship in the installable runtime.
pub fn assert_runtime_path(name: &str) -> Res<()> {
    let bad = |why: &str| Err(format!("unsafe or unexpected package path '{name}': {why}"));
    if name.starts_with('/') || name.contains(':') || name.contains('\\') {
        return bad("absolute or Windows-style path");
    }
    if name.split('/').any(|s| s == "." || s == ".." || s.is_empty()) {
        return bad("empty or traversal segment");
    }
    let lower = name.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    const BAD_EXT: [&str; 10] = ["exe", "bat", "cmd", "msi", "py", "pyc", "pyd", "whl", "zip", "rar"];
    const BAD_EXT2: [&str; 3] = ["7z", "pdb", "log"];
    if let Some((_, ext)) = base.rsplit_once('.') {
        if BAD_EXT.contains(&ext) || BAD_EXT2.contains(&ext) {
            return bad("forbidden file extension");
        }
    }
    const BAD_DIR: [&str; 7] =
        ["compatibility", "python", "__pycache__", "cache", "interop", "unity-libs", "downloads"];
    if lower.split('/').any(|s| BAD_DIR.contains(&s)) {
        return bad("forbidden directory");
    }
    const BAD_BASE: [&str; 5] =
        ["gameassembly.dll", "unityplayer.dll", "global-metadata.dat", "doorstop_api.ini", "carx.bepinex.verification.dll"];
    if BAD_BASE.contains(&base) || is_python_runtime_file(base) {
        return bad("forbidden runtime file");
    }
    Ok(())
}

/// Matches `python[0-9]*\.dll` and `python[0-9]*\._pth`, case-insensitively.
fn is_python_runtime_file(base: &str) -> bool {
    let Some(rest) = base.strip_prefix("python") else { return false };
    let digits_end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    matches!(&rest[digits_end..], ".dll" | "._pth")
}

/// Reject symlinks and non-regular files before reading.
pub(crate) fn read_regular_file(path: &Path) -> Res<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("missing package input {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("package input is not an ordinary file: {}", path.display()));
    }
    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn git(dir: &Path, args: &[&str]) -> Res<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !out.status.success() {
        return Err(format!("git {} failed in {}: {}", args.join(" "), dir.display(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Port of Get-Revision: HEAD must be a full SHA-1 and the tree must be clean.
fn clean_revision(dir: &Path) -> Res<String> {
    let rev = git(dir, &["rev-parse", "HEAD"])?.trim().to_string();
    if rev.len() != 40 || !rev.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("cannot identify source in {}", dir.display()));
    }
    let changes = git(dir, &["status", "--porcelain", "--untracked-files=normal"])?;
    if !changes.trim().is_empty() {
        return Err(format!("commit source changes before packaging: {}", dir.display()));
    }
    Ok(rev)
}

/// Verify that the Doorstop submodule checkout is exactly the committed pin.
fn check_doorstop_pin(root: &Path, doorstop: &Path, doorstop_rev: &str) -> Res<()> {
    let pinned = git(root, &["rev-parse", "HEAD:src/Doorstop"])?.trim().to_string();
    if pinned != doorstop_rev {
        return Err("commit the matching Doorstop submodule revision first".into());
    }
    let _ = doorstop;
    Ok(())
}

/// Recursively list regular files under `dir`, sorted, refusing symlinks.
fn walk_files(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) -> Res<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let path = e.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!("release licenses must be ordinary files, not links: {}", path.display()));
        }
        if meta.is_dir() {
            walk_files(&path, root, out)?;
        } else {
            let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
            out.push((rel_string(rel)?, path));
        }
    }
    Ok(())
}

fn rel_string(p: &Path) -> Res<String> {
    let mut parts = Vec::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => parts.push(s.to_str().ok_or("non-UTF-8 path")?.to_string()),
            _ => return Err(format!("unexpected path component in {}", p.display())),
        }
    }
    Ok(parts.join("/"))
}

// ---------------------------------------------------------- package-licenses

/// Port of Get-PackageLicenseFiles. Returns (entry name, source path) pairs.
pub fn package_license_files(root: &Path) -> Res<Vec<(String, PathBuf)>> {
    let mut items = Vec::new();
    for name in ["LICENSE", "THIRD-PARTY-NOTICES.md"] {
        let p = root.join(name);
        if !p.is_file() {
            return Err(format!("required release licensing file is missing: {name}"));
        }
        items.push((name.to_string(), p));
    }
    let license_root = root.join("licenses");
    if !license_root.is_dir() {
        return Err("the third-party licenses directory is missing".into());
    }
    let mut found = Vec::new();
    walk_files(&license_root, root, &mut found)?;
    if found.is_empty() {
        return Err("the third-party licenses directory is empty".into());
    }
    items.extend(found);
    Ok(items)
}

/// Run `package-licenses`: verify the manifest checksums and list the files.
pub fn cmd_package_licenses(root: &Path) -> Res<()> {
    let items = package_license_files(root)?;
    let manifest = load_license_manifest(root)?;
    verify_notice_hashes(root, &manifest)?;
    for (entry, _) in &items {
        println!("license: {entry}");
    }
    println!("package-licenses: {} file(s) OK", items.len());
    Ok(())
}

fn load_license_manifest(root: &Path) -> Res<Value> {
    let text = fs::read_to_string(root.join("licenses/manifest.json")).map_err(|e| format!("manifest.json: {e}"))?;
    json::parse(&text)
}

/// Keep only notices not in the legacy list, as package.ps1 does.
fn filtered_manifest(mut manifest: Value) -> Value {
    if let Value::Object(items) = &mut manifest {
        for (k, v) in items.iter_mut() {
            if k == "notices" {
                if let Value::Array(list) = v {
                    list.retain(|n| {
                        n.get("file").and_then(Value::as_str).map(|f| !pinned::LEGACY_NOTICES.contains(&f)).unwrap_or(true)
                    });
                }
            }
        }
    }
    manifest
}

fn verify_notice_hashes(root: &Path, manifest: &Value) -> Res<()> {
    let notices = manifest.get("notices").and_then(Value::as_array).ok_or("manifest has no notices array")?;
    for n in notices {
        let file = n.get("file").and_then(Value::as_str).ok_or("notice without file")?;
        let want = n.get("sha256").and_then(Value::as_str).ok_or("notice without sha256")?;
        let got = file_sha256_hex(&root.join("licenses").join(file)).map_err(|e| format!("{file}: {e}"))?;
        if got != want {
            return Err(format!("license checksum mismatch: {file}"));
        }
    }
    Ok(())
}

// --------------------------------------------------------------- package

/// Manifest label for a winhttp.dll built from crates/loader. Not a pinned hash.
pub const LOADER_LABEL_RUST: &str = "rust-loader-dll (crates/loader, unpinned)";

pub struct PackageInputs {
    pub project_root: PathBuf,
    pub version: String,
    pub destination: PathBuf,
    pub bepinex_archive: PathBuf,
    /// Expected SHA-256 of the BepInEx archive. CLI passes the pinned value;
    /// tests pass the hash of a synthetic archive.
    pub bepinex_sha256: String,
    /// Directory containing `winhttp.dll` and `.doorstop_version` (build output).
    /// `winhttp.dll` comes from here unless `loader_dll` is set.
    pub doorstop_build_dir: PathBuf,
    /// Optional Rust-built loader DLL (crates/loader). When set it is checked
    /// by `loader_dll::verify_loader_file_for_package` and packaged as
    /// `winhttp.dll` in place of the C build's file. `.doorstop_version` is still
    /// read from `doorstop_build_dir`.
    pub loader_dll: Option<PathBuf>,
    /// `src/Doorstop` submodule checkout.
    pub doorstop_source_dir: PathBuf,
    pub metadata_bootstrap_dll: PathBuf,
    pub il2cpp_common_dll: PathBuf,
    pub dobby_dll: PathBuf,
    pub capstone_dll: PathBuf,
}

pub struct PackageReport {
    pub zip_path: PathBuf,
    pub sha256: String,
    pub file_count: usize,
}

/// Build the release ZIP. Returns the path, hash and member count.
pub fn package(inp: &PackageInputs) -> Res<PackageReport> {
    validate_version(&inp.version)?;
    if inp.destination.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("zip")) != Some(true)
        || fs::symlink_metadata(&inp.destination).is_ok()
    {
        return Err("destination must be a new ZIP file".into());
    }
    if let Some(parent) = inp.destination.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let root_rev = clean_revision(&inp.project_root)?;
    let native_rev = clean_revision(&inp.doorstop_source_dir)?;
    check_doorstop_pin(&inp.project_root, &inp.doorstop_source_dir, &native_rev)?;

    // 0. Loader DLL. A Rust-built DLL must pass the export check before the
    // BepInEx archive or any runtime file is read. The checked bytes are the ones packaged.
    let rust_loader: Option<Vec<u8>> = match &inp.loader_dll {
        Some(path) => Some(loader_dll::verify_loader_file_for_package(path)?),
        None => None,
    };

    // 1. Official BepInEx archive: verify hash, then take only core/ and dotnet/.
    let archive_bytes = read_regular_file(&inp.bepinex_archive)?;
    let got = sha256_hex(&archive_bytes);
    if got != inp.bepinex_sha256 {
        return Err("the pinned official BepInEx archive checksum does not match".into());
    }
    let official = Archive::parse(archive_bytes).map_err(|e| e.to_string())?;
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for entry in &official.entries {
        let name = &entry.name;
        let included = (name.starts_with("BepInEx/core/") || name.starts_with("dotnet/"))
            && !name.ends_with('/')
            && !name.ends_with(".pdb");
        if !included {
            continue;
        }
        assert_runtime_path(name)?;
        let data = official.read(entry).map_err(|e| e.to_string())?;
        files.insert(name.clone(), data);
    }

    // 2. Our own runtime files. Later inserts replace earlier ones, matching Copy-Item -Force.
    let adds: [(&str, PathBuf); 5] = [
        ("BepInEx/core/Il2CppInterop.Common.dll", inp.il2cpp_common_dll.clone()),
        ("BepInEx/core/dobby.dll", inp.dobby_dll.clone()),
        ("BepInEx/core/CarX.Capstone.dll", inp.capstone_dll.clone()),
        (".doorstop_version", inp.doorstop_build_dir.join(".doorstop_version")),
        ("BepInEx/core/BepInEx.MetadataBootstrap.dll", inp.metadata_bootstrap_dll.clone()),
    ];
    for (name, path) in adds {
        files.insert(name.to_string(), read_regular_file(&path)?);
    }
    match rust_loader {
        Some(bytes) => {
            files.insert("winhttp.dll".into(), bytes);
        }
        None => {
            files.insert("winhttp.dll".into(), read_regular_file(&inp.doorstop_build_dir.join("winhttp.dll"))?);
        }
    }

    // 3. Config.
    files.insert("doorstop_config.ini".into(), pinned::DOORSTOP_CONFIG.as_bytes().to_vec());

    // 4. Licenses and LICENSES text.
    let manifest = filtered_manifest(load_license_manifest(&inp.project_root)?);
    verify_notice_hashes(&inp.project_root, &manifest)?;
    let licenses_text = build_licenses_text(inp, &manifest, &root_rev, &native_rev)?;
    files.insert("LICENSES".into(), licenses_text.into_bytes());

    // 5. Required entries.
    for name in pinned::REQUIRED_RUNTIME_FILES {
        if !files.contains_key(name) {
            return Err(format!("missing required runtime file: {name}"));
        }
    }
    for name in files.keys() {
        assert_runtime_path(name)?;
    }

    // 6. Package manifest.
    let manifest_json = package_manifest_json(inp, &files, &root_rev, &native_rev, inp.loader_dll.is_some());
    let manifest_bytes = manifest_json.to_pretty().into_bytes();

    // 7. ZIP: two directories, every file, then the manifest. Stored members.
    let mut w = Writer::new();
    w.add_dir("BepInEx/plugins/").map_err(|e| e.to_string())?;
    w.add_dir("BepInEx/patchers/").map_err(|e| e.to_string())?;
    for (name, data) in &files {
        w.add_file(name, data).map_err(|e| e.to_string())?;
    }
    w.add_file(pinned::MANIFEST_PATH, &manifest_bytes).map_err(|e| e.to_string())?;
    let bytes = w.finish().map_err(|e| e.to_string())?;

    // 8. Re-read the bytes we produced and check every member before publishing.
    let check = Archive::parse(bytes.clone()).map_err(|e| e.to_string())?;
    if check.entries.len() != files.len() + 3 {
        return Err("unexpected number of ZIP entries".into());
    }
    for (name, data) in &files {
        let e = check.find(name).ok_or_else(|| format!("missing ZIP member: {name}"))?;
        if e.size != data.len() as u64 || sha256_hex(&check.read(e).map_err(|e| e.to_string())?) != sha256_hex(data) {
            return Err(format!("ZIP checksum mismatch: {name}"));
        }
    }

    // 9. Atomic publish: write .partial, then rename into place.
    let partial = with_suffix(&inp.destination, &format!(".{}.partial", std::process::id()));
    {
        let mut f = fs::File::create(&partial).map_err(|e| e.to_string())?;
        f.write_all(&bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    if fs::symlink_metadata(&inp.destination).is_ok() {
        let _ = fs::remove_file(&partial);
        return Err("destination appeared during packaging; not overwriting".into());
    }
    fs::rename(&partial, &inp.destination).map_err(|e| e.to_string())?;
    let hash = sha256_hex(&bytes);
    let name = inp.destination.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    write_sidecar(&inp.destination, &hash, &name)?;
    Ok(PackageReport { zip_path: inp.destination.clone(), sha256: hash, file_count: files.len() + 1 })
}

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn write_sidecar(zip: &Path, hash: &str, name: &str) -> Res<()> {
    let sidecar = with_suffix(zip, ".sha256");
    fs::write(&sidecar, format!("{hash}  {name}\n")).map_err(|e| e.to_string())
}

fn sources_list(root_rev: &str, native_rev: &str) -> Vec<(&'static str, &'static str, String)> {
    vec![
        ("CarX compatibility and build scripts", "david568303/CarX-Modding", root_rev.to_string()),
        ("Modified UnityDoorstop", "david568303/UnityDoorstop", native_rev.to_string()),
        ("BepInEx", "BepInEx/BepInEx", pinned::BEPINEX_COMMIT.to_string()),
        ("Il2CppInterop", "BepInEx/Il2CppInterop", pinned::IL2CPP_COMMIT.to_string()),
        ("Capstone", "capstone-engine/capstone", pinned::CAPSTONE_COMMIT.to_string()),
        ("Dobby", "BepInEx/Dobby", pinned::DOBBY_COMMIT.to_string()),
    ]
}

fn build_licenses_text(inp: &PackageInputs, manifest: &Value, root_rev: &str, native_rev: &str) -> Res<String> {
    let mut out = String::new();
    let mut push = |s: &str| {
        out.push_str(s);
        out.push('\n');
    };
    push("CarX Drift Racing Online 2 runtime licenses and notices");
    push("Section labels identify the original notice paths. All notices are included in this file.");
    let legacy_names = pinned::LEGACY_NOTICES;
    for (entry, path) in package_license_files(&inp.project_root)? {
        let base = entry.rsplit('/').next().unwrap_or(&entry);
        if legacy_names.contains(&base) || entry == "licenses/manifest.json" || entry == "licenses/SOURCE-COMPLIANCE.txt" {
            continue;
        }
        let mut text = fs::read_to_string(&path).map_err(|e| format!("{entry}: {e}"))?;
        if entry == "THIRD-PARTY-NOTICES.md" {
            text = text.replace("each runtime's SOURCE-DOWNLOADS.txt", "the exact corresponding source section below");
        }
        push("");
        push(&format!("===== {entry} ====="));
        push(text.trim_end_matches('\n'));
    }
    let doorstop_license = fs::read_to_string(inp.doorstop_source_dir.join("LICENSE")).map_err(|e| e.to_string())?;
    push("");
    push("===== licenses/UnityDoorstop-fork-LGPL.txt =====");
    push(doorstop_license.trim_end_matches('\n'));
    push("");
    push("===== licenses/manifest.json =====");
    push(manifest.to_pretty().trim_end_matches('\n'));
    push("");
    push("===== licenses/SOURCE-COMPLIANCE.txt =====");
    let compliance = fs::read_to_string(inp.project_root.join("licenses/SOURCE-COMPLIANCE.txt")).map_err(|e| e.to_string())?;
    let compliance = compliance
        .replace("SOURCE-DOWNLOADS.txt at the root of the runtime ZIP", "The exact corresponding source section below")
        .replace("SOURCE-DOWNLOADS.txt", "the exact corresponding source section below");
    push(compliance.trim_end_matches('\n'));

    push("");
    push("");
    push("EXACT CORRESPONDING SOURCE FOR THE WINDOWS X64 RUNTIME");
    push("");
    for (component, repo, commit) in sources_list(root_rev, native_rev) {
        push(component);
        push(&format!("https://codeload.github.com/{repo}/zip/{commit}"));
        push("");
    }
    push("The CarX source and UnityDoorstop submodule are separate downloads.");
    push("The CarX repository contains the Capstone and Dobby patches, build scripts and notices.");
    push(&format!("Build instructions: https://github.com/david568303/CarX-Modding/blob/{root_rev}/docs/SOURCE-BUILDS.md"));
    Ok(out)
}

fn package_manifest_json(
    inp: &PackageInputs,
    files: &BTreeMap<String, Vec<u8>>,
    root_rev: &str,
    native_rev: &str,
    rust_loader: bool,
) -> Value {
    let file_values: Vec<Value> = files
        .iter()
        .map(|(path, data)| {
            Value::obj(vec![
                ("path", Value::s(path.clone())),
                ("length", Value::n(data.len() as u64)),
                ("sha256", Value::s(sha256_hex(data))),
            ])
        })
        .collect();
    let sources: Vec<Value> = sources_list(root_rev, native_rev)
        .into_iter()
        .map(|(component, repo, commit)| {
            Value::obj(vec![
                ("component", Value::s(component)),
                ("repository", Value::s(repo)),
                ("commit", Value::s(commit.clone())),
                ("url", Value::s(format!("https://codeload.github.com/{repo}/zip/{commit}"))),
            ])
        })
        .collect();
    let mut items = vec![
        ("format", Value::n(1)),
        ("version", Value::s(inp.version.clone())),
        ("profile", Value::s("python-free-runtime")),
        ("sourceRevision", Value::obj(vec![("commit", Value::s(root_rev)), ("dirty", Value::Bool(false))])),
        ("doorstopRevision", Value::obj(vec![("commit", Value::s(native_rev)), ("dirty", Value::Bool(false))])),
        ("correspondingSources", Value::Array(sources)),
        ("initialApiMapIncluded", Value::Bool(false)),
        ("testPluginsIncluded", Value::Bool(false)),
        ("files", Value::Array(file_values)),
    ];
    if rust_loader {
        // Own label, not a pinned value. Only present when the Rust loader was packaged.
        let data = files.get("winhttp.dll").map(Vec::as_slice).unwrap_or_default();
        items.push((
            "loader",
            Value::obj(vec![
                ("label", Value::s(LOADER_LABEL_RUST)),
                ("path", Value::s("winhttp.dll")),
                ("length", Value::n(data.len() as u64)),
                ("sha256", Value::s(sha256_hex(data))),
                ("exportCheck", Value::s("verify-loader-dll: PROXY_NAMES + DllMain")),
            ]),
        ));
    }
    Value::obj(items)
}

// ----------------------------------------------------------- export-source

pub struct ExportInputs {
    pub project_root: PathBuf,
    pub submodule_root: PathBuf,
    pub version: String,
    /// Output ZIP. Must not exist.
    pub output: PathBuf,
}

/// Port of export-source.ps1: tracked files of the root repo and the Doorstop
/// submodule, plus SOURCE-REVISION.json, written as stored ZIP members.
pub fn export_source(inp: &ExportInputs) -> Res<(PathBuf, String)> {
    validate_plain_name(&inp.version)?;
    let revision = git(&inp.project_root, &["rev-parse", "HEAD"])?.trim().to_string();
    let doorstop_rev = git(&inp.submodule_root, &["rev-parse", "HEAD"])?.trim().to_string();
    check_doorstop_pin(&inp.project_root, &inp.submodule_root, &doorstop_rev)?;
    for dir in [&inp.project_root, &inp.submodule_root] {
        let changes = git(dir, &["status", "--porcelain", "--untracked-files=normal"])?;
        if !changes.trim().is_empty() {
            return Err(format!("commit all source changes before exporting: {}", dir.display()));
        }
    }
    if fs::symlink_metadata(&inp.output).is_ok() {
        return Err(format!("output already exists, not overwriting: {}", inp.output.display()));
    }

    let mut w = Writer::new();
    let sources = [(&inp.project_root, ""), (&inp.submodule_root, "src/Doorstop/")];
    for (root, prefix) in sources {
        let listing = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["-c", "core.quotepath=false", "ls-files", "-z"])
            .output()
            .map_err(|e| e.to_string())?;
        if !listing.status.success() {
            return Err("cannot enumerate tracked source".into());
        }
        for rel in listing.stdout.split(|b| *b == 0).filter(|s| !s.is_empty()) {
            let rel = std::str::from_utf8(rel).map_err(|_| "non-UTF-8 tracked path")?;
            if prefix.is_empty() && rel == "src/Doorstop" {
                continue; // the submodule gitlink; its files come from the second root
            }
            let file = root.join(rel);
            let meta = fs::symlink_metadata(&file).map_err(|_| format!("missing source: {rel}"))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!("tracked source is not an ordinary file: {rel}"));
            }
            let data = fs::read(&file).map_err(|e| format!("{rel}: {e}"))?;
            w.add_file(&format!("{prefix}{rel}"), &data).map_err(|e| e.to_string())?;
        }
    }
    let meta = Value::obj(vec![
        ("repository", Value::s("https://github.com/david568303/CarX-Modding")),
        ("revision", Value::s(revision)),
        ("doorstopRevision", Value::s(doorstop_rev)),
        ("version", Value::s(inp.version.clone())),
    ]);
    w.add_file("SOURCE-REVISION.json", meta.to_pretty().as_bytes()).map_err(|e| e.to_string())?;
    let bytes = w.finish().map_err(|e| e.to_string())?;
    if let Some(parent) = inp.output.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let partial = with_suffix(&inp.output, &format!(".{}.partial", std::process::id()));
    fs::write(&partial, &bytes).map_err(|e| e.to_string())?;
    fs::rename(&partial, &inp.output).map_err(|e| e.to_string())?;
    let hash = sha256_hex(&bytes);
    let name = inp.output.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    write_sidecar(&inp.output, &hash, &name)?;
    Ok((inp.output.clone(), hash))
}

// ------------------------------------------------------------- verify-zip

/// Check a release ZIP against its package manifest and SHA-256 sidecar.
/// This is the pure-data part of test-release.ps1; it does not launch a game.
pub fn verify_zip(zip_path: &Path) -> Res<String> {
    let bytes = read_regular_file(zip_path)?;
    let hash = sha256_hex(&bytes);
    let sidecar = with_suffix(zip_path, ".sha256");
    if let Ok(text) = fs::read_to_string(&sidecar) {
        let first = text.split_whitespace().next().unwrap_or("");
        if first.to_ascii_lowercase() != hash {
            return Err("the release ZIP does not match its SHA-256 sidecar".into());
        }
    }
    let archive = Archive::parse(bytes).map_err(|e| e.to_string())?;
    for e in &archive.entries {
        let lower = e.name.to_ascii_lowercase();
        if lower.starts_with("bepinex/compatibility/") || lower == "bepinex/compatibility" {
            return Err(format!("the release ZIP contains the legacy compatibility directory: {}", e.name));
        }
        if !e.is_dir() {
            assert_runtime_path(&e.name)?;
        }
    }
    let manifest_entry = archive.find(pinned::MANIFEST_PATH).ok_or("package manifest is missing")?;
    let text = String::from_utf8(archive.read(manifest_entry).map_err(|e| e.to_string())?)
        .map_err(|_| "manifest is not UTF-8")?;
    let manifest = json::parse(&text)?;
    if manifest.get("format") != Some(&Value::Number(1.0))
        || manifest.get("initialApiMapIncluded").and_then(Value::as_bool) != Some(false)
        || manifest.get("testPluginsIncluded").and_then(Value::as_bool) != Some(false)
        || manifest.get("profile").and_then(Value::as_str) != Some("python-free-runtime")
    {
        return Err("the package manifest does not describe a clean Python-free first-launch release".into());
    }
    let files = manifest.get("files").and_then(Value::as_array).ok_or("manifest has no files")?;
    let mut listed = std::collections::HashSet::new();
    for f in files {
        let path = f.get("path").and_then(Value::as_str).ok_or("manifest entry without path")?;
        if !listed.insert(path.to_string()) {
            return Err(format!("manifest entry is duplicated: {path}"));
        }
        let entry = archive.find(path).ok_or_else(|| format!("manifest entry is absent from ZIP: {path}"))?;
        let data = archive.read(entry).map_err(|e| e.to_string())?;
        let want_len = match f.get("length") {
            Some(Value::Number(n)) => *n as u64,
            _ => return Err(format!("manifest entry without length: {path}")),
        };
        let want_hash = f.get("sha256").and_then(Value::as_str).ok_or("manifest entry without sha256")?;
        if data.len() as u64 != want_len || sha256_hex(&data) != want_hash {
            return Err(format!("package manifest verification failed: {path}"));
        }
    }
    let file_count = archive.entries.iter().filter(|e| !e.is_dir()).count();
    if file_count != listed.len() + 1 || !archive.entries.iter().any(|e| e.name == pinned::MANIFEST_PATH) {
        return Err("the ZIP contains files not accounted for by its package manifest".into());
    }
    for name in pinned::REQUIRED_RUNTIME_FILES {
        if !listed.contains(name) {
            return Err(format!("missing required runtime file: {name}"));
        }
    }
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_patterns() {
        assert!(validate_version("2.0.0").is_ok());
        assert!(validate_version("2.0.0.1").is_ok());
        assert!(validate_version("2.0").is_err());
        assert!(validate_version("2.0.0.0.1").is_err());
        assert!(validate_version("2..0").is_err());
        assert!(validate_version("2.0.x").is_err());
    }

    #[test]
    fn plain_name_patterns() {
        assert!(validate_plain_name("2.0.0-rc_1").is_ok());
        assert!(validate_plain_name("../x").is_err());
        assert!(validate_plain_name("-x").is_err());
        assert!(validate_plain_name("").is_err());
    }

    #[test]
    fn runtime_path_rules() {
        for ok in ["BepInEx/core/Iced.dll", "dotnet/coreclr.dll", "winhttp.dll", "LICENSES", "doorstop_config.ini"] {
            assert!(assert_runtime_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "../x", "/x", "C:/x", "a\\b", "BepInEx/core/tool.exe", "BepInEx/core/a.PDB", "x/python/y.txt",
            "BepInEx/cache/x.txt", "BepInEx/interop/a.dll", "dotnet/python311.dll", "dotnet/python3._pth",
            "GameAssembly.dll", "BepInEx/core/UnityPlayer.dll", "doorstop_api.ini", "BepInEx/core/CarX.BepInEx.Verification.dll",
            "a/__pycache__/x.pyc", "x.log", "downloads/a",
        ] {
            assert!(assert_runtime_path(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn python_runtime_file_names() {
        assert!(is_python_runtime_file("python3.dll"));
        assert!(is_python_runtime_file("python311._pth"));
        assert!(is_python_runtime_file("python.dll"));
        assert!(!is_python_runtime_file("pythonic.dll"));
        assert!(!is_python_runtime_file("python3.exe.txt"));
    }

    #[test]
    fn manifest_filter_removes_legacy_notices() {
        let m = json::parse(r#"{"notices":[{"file":"Python-LICENSE.txt"},{"file":"Iced-MIT.txt"}]}"#).unwrap();
        let f = filtered_manifest(m);
        let notices = f.get("notices").unwrap().as_array().unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].get("file").unwrap().as_str(), Some("Iced-MIT.txt"));
    }
}

#[cfg(test)]
mod loader_label_tests {
    use super::*;

    #[test]
    fn rust_loader_is_labelled_not_pinned() {
        let mut files = BTreeMap::new();
        files.insert("winhttp.dll".to_string(), b"MZ-fake".to_vec());
        let inp = PackageInputs {
            project_root: PathBuf::new(),
            version: "2.0.0".into(),
            destination: PathBuf::new(),
            bepinex_archive: PathBuf::new(),
            bepinex_sha256: String::new(),
            doorstop_build_dir: PathBuf::new(),
            loader_dll: None,
            doorstop_source_dir: PathBuf::new(),
            metadata_bootstrap_dll: PathBuf::new(),
            il2cpp_common_dll: PathBuf::new(),
            dobby_dll: PathBuf::new(),
            capstone_dll: PathBuf::new(),
        };
        let with = package_manifest_json(&inp, &files, "a", "b", true);
        let loader = with.get("loader").expect("loader entry present");
        assert_eq!(loader.get("label").and_then(Value::as_str), Some(LOADER_LABEL_RUST));
        assert_eq!(loader.get("sha256").and_then(Value::as_str), Some(sha256_hex(b"MZ-fake").as_str()));
        assert_eq!(loader.get("length"), Some(&Value::Number(7.0)));

        // The C build path adds no loader entry, so its manifest is unchanged.
        let without = package_manifest_json(&inp, &files, "a", "b", false);
        assert!(without.get("loader").is_none());
    }
}

#[cfg(test)]
mod pipeline_tests {
    use super::*;
    use crate::zip::Archive as ZipArchive;

    /// Packages a synthetic runtime from fixtures under `$XT_FIXTURE` (created
    /// by the end-to-end script). Skipped when the fixture is absent.
    #[test]
    fn end_to_end_package_and_verify_when_fixture_present() {
        let Some(base) = std::env::var_os("XT_FIXTURE").map(PathBuf::from) else {
            eprintln!("XT_FIXTURE not set; skipping end-to-end packaging test");
            return;
        };
        let art = base.join("art");
        let archive = base.join("bepinex.zip");
        let dest = base.join("out").join(format!("r-{}.zip", std::process::id()));
        let _ = fs::remove_dir_all(base.join("out"));
        let bep_hash = file_sha256_hex(&archive).unwrap();
        let inp = PackageInputs {
            project_root: base.join("proj"),
            version: "2.0.0".into(),
            destination: dest.clone(),
            bepinex_archive: archive,
            bepinex_sha256: bep_hash,
            doorstop_build_dir: art.clone(),
            loader_dll: None,
            doorstop_source_dir: base.join("proj/src/Doorstop"),
            metadata_bootstrap_dll: art.join("md.dll"),
            il2cpp_common_dll: art.join("il2cpp-common.dll"),
            dobby_dll: art.join("dobby.dll"),
            capstone_dll: art.join("capstone.dll"),
        };
        let report = package(&inp).expect("package");
        assert_eq!(report.zip_path, dest);
        // The sidecar and hash agree with the file on disk.
        let on_disk = file_sha256_hex(&dest).unwrap();
        assert_eq!(on_disk, report.sha256);
        let side = fs::read_to_string(with_suffix(&dest, ".sha256")).unwrap();
        assert!(side.starts_with(&on_disk));
        // Full verification: manifest, per-file hashes, required files, no extras.
        assert_eq!(verify_zip(&dest).unwrap(), on_disk);
        // Official compatibility dir / excluded .pdb never leaks in.
        let bytes = fs::read(&dest).unwrap();
        let z = ZipArchive::parse(bytes).unwrap();
        assert!(z.find("BepInEx/core/x.pdb").is_none());
        assert!(z.find("README.txt").is_none());
        assert!(z.find("BepInEx/core/BepInEx.Unity.IL2CPP.dll").is_some());
        assert!(z.find("dotnet/coreclr.dll").is_some());
        assert!(z.find("winhttp.dll").is_some());
        // Refuse to overwrite an existing destination.
        assert!(package(&inp).is_err());
    }
}
