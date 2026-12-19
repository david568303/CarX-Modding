//! Ports of prepare-bepinex.ps1, package-licenses.ps1, package.ps1 and
//! export-source.ps1.
//!
//! Paths follow the scripts exactly, relative to the CarX-Modding project root
//! (`.work/downloads`, `.work/vendor/BepInEx`, `.work/package/stage-<guid>`,
//! `.work/build/doorstop-x64`, `release/`). The runtime layout changes only
//! where the Rust loader replaces C/C# parts:
//! * `winhttp.dll` is the Rust `carx-loader` build (staged by `build-doorstop`);
//! * `BepInEx.MetadataBootstrap.dll` is the shim `shim.rs` generates (written
//!   where package.ps1 took the C# build from,
//!   `.work/build/MetadataBootstrap/Release/net6.0/`); `CarX.Capstone.dll` is
//!   not shipped;
//! * `doorstop_config.ini` is package.ps1's, byte for byte;
//! * the Capstone native notices leave LICENSES, and the Rust loader source
//!   (the carx-rs repository) is listed as a corresponding source.
//!
//! Byte-level fidelity: member order (`Sort-Object FullName`, see
//! `culture.rs`), DOS timestamps (staged file times; `CreateEntry` uses now),
//! .NET ZIP header layout (`zip.rs`), CRLF from `Set-Content`, and
//! Newtonsoft JSON layout are reproduced, and so is the DEFLATE data
//! (`deflate.rs`, the zlib-ng 2.2.5 compressor of .NET 10). Only key orders the
//! original took from unordered hashtables differ: .NET randomizes them per
//! process.

use crate::culture::{ntfs_cmp, sort_like_full_names};
use crate::json::{self, Value};
use crate::localtime;
use crate::pinned;
use crate::sha256::sha256_hex;
use crate::util::{WinJoin, self, file_sha256, full_path, get_revision, git_opt, guid_n, read_text, set_content};
use crate::zip::{Archive, Writer};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub use crate::util::Res;

// ---------------------------------------------------------------- helpers

/// `[ValidatePattern('^[0-9]+(\.[0-9]+){2,3}$')]`.
pub fn validate_version(v: &str) -> Res<()> {
    let parts: Vec<&str> = v.split('.').collect();
    let ok = (3..=4).contains(&parts.len()) && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if ok {
        Ok(())
    } else {
        Err(format!("Cannot validate argument on parameter 'Version'. The argument \"{v}\" does not match the \"^[0-9]+(\\.[0-9]+){{2,3}}$\" pattern."))
    }
}

/// export-source.ps1: `^[A-Za-z0-9][A-Za-z0-9._-]*$`.
pub fn validate_plain_name(v: &str) -> Res<()> {
    let mut chars = v.chars();
    let first_ok = matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric());
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if first_ok && rest_ok { Ok(()) } else { Err("Use a plain release version without paths.".into()) }
}

/// Port of `Assert-RuntimePath`. `-match` is case-insensitive.
pub fn assert_runtime_path(name: &str) -> Res<()> {
    let bad = || Err(format!("Unexpected file in the installable runtime: {name}"));
    let segs: Vec<&str> = name.split('/').collect();
    if segs.iter().any(|s| *s == "." || *s == "..") || name.starts_with('/') || name.contains(':') || name.contains('\\') {
        return Err(format!("Unsafe package path: {name}"));
    }
    let lower = name.to_ascii_lowercase();
    const BAD_EXT: [&str; 13] = ["exe", "bat", "cmd", "msi", "py", "pyc", "pyd", "whl", "zip", "rar", "7z", "pdb", "log"];
    if let Some((_, ext)) = lower.rsplit_once('.') {
        if BAD_EXT.contains(&ext) {
            return bad();
        }
    }
    const BAD_DIR: [&str; 7] = ["compatibility", "python", "__pycache__", "cache", "interop", "unity-libs", "downloads"];
    // `(^|/)(dir)(/|$)`: any segment, including the last one.
    if lower.split('/').any(|s| BAD_DIR.contains(&s)) {
        return bad();
    }
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    const BAD_BASE: [&str; 5] =
        ["gameassembly.dll", "unityplayer.dll", "global-metadata.dat", "doorstop_api.ini", "carx.bepinex.verification.dll"];
    if BAD_BASE.contains(&base) || is_python_runtime_file(base) {
        return bad();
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

fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// `"$hash  $name" | Set-Content -Encoding ascii`.
fn write_sidecar(zip: &Path, hash: &str) -> Res<()> {
    set_content(&with_suffix(zip, ".sha256"), &[format!("{hash}  {}", file_name(zip))], true)
}

/// `Get-ChildItem -LiteralPath <dir> -Recurse -Force`: each directory's
/// entries in NTFS order, then its subdirectories recursively.
fn child_items(dir: &Path, out: &mut Vec<(PathBuf, fs::Metadata)>) -> Res<()> {
    let mut entries: Vec<(String, PathBuf, fs::Metadata)> = Vec::new();
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?;
        entries.push((e.file_name().to_string_lossy().into_owned(), e.path(), meta));
    }
    entries.sort_by(|a, b| ntfs_cmp(&a.0, &b.0));
    let mut subdirs = Vec::new();
    for (_, path, meta) in entries {
        if meta.is_dir() && !util::is_reparse_point(&meta) {
            subdirs.push(path.clone());
        }
        out.push((path, meta));
    }
    for d in subdirs {
        child_items(&d, out)?;
    }
    Ok(())
}

fn relative_slash(base: &Path, p: &Path) -> Res<String> {
    let rel = p.strip_prefix(base).map_err(|e| e.to_string())?;
    Ok(rel.to_string_lossy().replace('\\', "/"))
}

// ---------------------------------------------------------- prepare-bepinex

/// Port of prepare-bepinex.ps1. Downloads the pinned archive when it is
/// absent, checks its SHA-256, and either returns the archive path
/// (`-ArchiveOnly`) or expands it into `.work/vendor/BepInEx` with
/// `Expand-Archive -Force` and returns that directory.
pub fn prepare_bepinex(project_root: &Path, archive_only: bool) -> Res<PathBuf> {
    prepare_bepinex_with(project_root, archive_only, pinned::BEPINEX_URL, pinned::BEPINEX_ARCHIVE_SHA256)
}

pub fn prepare_bepinex_with(project_root: &Path, archive_only: bool, url: &str, expected: &str) -> Res<PathBuf> {
    let download_root = project_root.wjoin(".work/downloads");
    let runtime_root = project_root.wjoin(".work/vendor/BepInEx");
    let archive = download_root.join(pinned::BEPINEX_ARCHIVE_NAME);
    fs::create_dir_all(&download_root).map_err(|e| format!("{}: {e}", download_root.display()))?;
    if !archive.exists() {
        util::download(url, &archive)?;
    }
    if file_sha256(&archive)? != expected {
        return Err("The pinned official BepInEx archive checksum does not match.".into());
    }
    if archive_only {
        return Ok(archive);
    }
    fs::create_dir_all(&runtime_root).map_err(|e| format!("{}: {e}", runtime_root.display()))?;
    util::expand_archive(&archive, &runtime_root, true)?;
    if !runtime_root.wjoin("BepInEx/core/BepInEx.Unity.IL2CPP.dll").exists() || !runtime_root.wjoin("dotnet/coreclr.dll").exists() {
        return Err("The pinned BepInEx archive is missing its IL2CPP loader or portable runtime.".into());
    }
    Ok(runtime_root)
}

// ---------------------------------------------------------- package-licenses

/// Port of `Get-PackageLicenseFiles`. Returns (entry name, source path) pairs.
pub fn package_license_files(root: &Path) -> Res<Vec<(String, PathBuf)>> {
    let mut items = Vec::new();
    for name in ["LICENSE", "THIRD-PARTY-NOTICES.md"] {
        if !root.join(name).is_file() {
            return Err(format!("Required release licensing file is missing: {name}"));
        }
        items.push((name.to_string(), root.join(name)));
    }
    let license_root = root.join("licenses");
    if !license_root.is_dir() {
        return Err("The third-party licenses directory is missing.".into());
    }
    let mut all = Vec::new();
    child_items(&license_root, &mut all)?;
    let mut count = 0;
    for (path, meta) in all {
        if util::is_reparse_point(&meta) {
            return Err("Release licenses must be ordinary files, not links.".into());
        }
        if meta.is_dir() {
            continue;
        }
        items.push((relative_slash(root, &path)?, path));
        count += 1;
    }
    if count == 0 {
        return Err("The third-party licenses directory is empty.".into());
    }
    Ok(items)
}

/// `package-licenses`: list the license files (and check the manifest hashes
/// package.ps1 checks).
pub fn cmd_package_licenses(root: &Path) -> Res<()> {
    let items = package_license_files(root)?;
    let manifest = filtered_manifest(load_license_manifest(root)?);
    verify_notice_hashes(root, &manifest)?;
    for (entry, _) in &items {
        println!("{entry}");
    }
    Ok(())
}

fn load_license_manifest(root: &Path) -> Res<Value> {
    json::parse(&read_text(&root.wjoin("licenses/manifest.json"))?)
}

/// The Capstone notices stay: the Rust loader links carx-disasm, whose
/// validity tables were generated from Capstone (crates/disasm/NOTICE).
fn excluded_notice(file: &str) -> bool {
    pinned::LEGACY_NOTICES.iter().any(|n| n.eq_ignore_ascii_case(file))
}

/// `$licenses.notices = @($licenses.notices | Where-Object file -NotIn $legacyNotices)`,
/// with the Il2CppInterop and BepInEx notices (version, url, upstream) and the
/// BepInEx corresponding source as CarX-Modding's current
/// licenses/manifest.json records them for the shipped Il2CppInterop 1.6.0
/// Runtime and Common and the be.793 BepInEx with its modified Core (the
/// project root may be a checkout from before those changes).
fn filtered_manifest(mut manifest: Value) -> Value {
    fn set_fields(item: &mut Value, fields: &[(&str, &str)]) {
        if let Value::Object(entries) = item {
            for (field, value) in entries.iter_mut() {
                if let Some((_, new)) = fields.iter().find(|(name, _)| name == field) {
                    *value = Value::s(*new);
                }
            }
        }
    }
    if let Value::Object(items) = &mut manifest {
        for (k, v) in items.iter_mut() {
            if k == "notices" {
                if let Value::Array(list) = v {
                    list.retain(|n| n.get("file").and_then(Value::as_str).map(|f| !excluded_notice(f)).unwrap_or(true));
                    for notice in list.iter_mut() {
                        match notice.get("component").and_then(Value::as_str) {
                            Some("Il2CppInterop") => set_fields(
                                notice,
                                &[
                                    ("version", pinned::IL2CPP_NOTICE_VERSION),
                                    ("url", pinned::IL2CPP_NOTICE_URL),
                                    ("upstream", pinned::IL2CPP_NOTICE_UPSTREAM),
                                ],
                            ),
                            Some("BepInEx") => set_fields(
                                notice,
                                &[
                                    ("version", pinned::BEPINEX_NOTICE_VERSION),
                                    ("url", pinned::BEPINEX_NOTICE_URL),
                                    ("upstream", pinned::BEPINEX_NOTICE_UPSTREAM),
                                ],
                            ),
                            _ => {}
                        }
                    }
                }
            } else if k == "correspondingSources" {
                if let Value::Array(list) = v {
                    for source in list.iter_mut() {
                        if source.get("component").and_then(Value::as_str) == Some("BepInEx/BepInEx") {
                            set_fields(
                                source,
                                &[
                                    ("commit", pinned::BEPINEX_COMMIT),
                                    ("file", pinned::BEPINEX_SOURCE_FILE),
                                    ("url", pinned::BEPINEX_SOURCE_URL),
                                    ("sha256", pinned::BEPINEX_SOURCE_SHA256),
                                    ("archiveRoot", pinned::BEPINEX_SOURCE_ARCHIVE_ROOT),
                                ],
                            );
                        }
                    }
                }
            }
        }
    }
    manifest
}

fn verify_notice_hashes(root: &Path, manifest: &Value) -> Res<()> {
    for n in manifest.get("notices").and_then(Value::as_array).unwrap_or(&[]) {
        let file = n.get("file").and_then(Value::as_str).unwrap_or("");
        let want = n.get("sha256").and_then(Value::as_str).unwrap_or("");
        if file_sha256(&root.join("licenses").join(file)).ok().as_deref() != Some(want) {
            return Err(format!("License checksum mismatch: {file}"));
        }
    }
    Ok(())
}

// --------------------------------------------------------------- package

pub struct PackageInputs {
    /// CarX-Modding checkout (licenses, notices, Doorstop submodule, `.work`).
    pub project_root: PathBuf,
    /// carx-rs checkout: the Rust loader source.
    pub loader_root: PathBuf,
    /// GitHub `owner/repo` of the Rust loader source.
    pub loader_repository: String,
    pub version: String,
    pub destination: Option<PathBuf>,
    pub dobby_dll: PathBuf,
    /// Il2CppInterop Runtime and Common 1.6.0 from build-il2cppinterop.
    pub il2cpp_runtime_dll: PathBuf,
    pub il2cpp_common_dll: PathBuf,
    /// BepInEx.Core (be.793 with the CarX change) from build-bepinex-core.
    pub bepinex_core_dll: PathBuf,
    /// Pinned BepInEx archive download (tests substitute a local fixture).
    pub bepinex_url: String,
    pub bepinex_sha256: String,
}

#[derive(Debug)]
pub struct PackageReport {
    pub zip_path: PathBuf,
    pub stage_path: PathBuf,
    pub sha256: String,
    pub file_count: usize,
}

/// GitHub `owner/repo` from a remote URL.
pub fn github_repository(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://github.com/")
        .or_else(|| url.strip_prefix("http://github.com/"))
        .or_else(|| url.strip_prefix("git@github.com:"))
        .or_else(|| url.strip_prefix("ssh://git@github.com/"))?;
    let rest = rest.trim_end_matches('/').trim_end_matches(".git");
    let mut parts = rest.split('/');
    let (owner, repo) = (parts.next()?, parts.next()?);
    (parts.next().is_none() && !owner.is_empty() && !repo.is_empty()).then(|| format!("{owner}/{repo}"))
}

/// The loader repository from `--loader-repository`, else the carx-rs `origin` remote.
pub fn loader_repository(loader_root: &Path, explicit: Option<&str>) -> Res<String> {
    if let Some(r) = explicit {
        return github_repository(&format!("https://github.com/{r}")).ok_or_else(|| format!("invalid --loader-repository '{r}'"));
    }
    git_opt(loader_root, &["remote", "get-url", "origin"])
        .and_then(|u| github_repository(&u))
        .ok_or_else(|| "The Rust loader source has no GitHub origin remote; pass --loader-repository owner/repo so LICENSES can link its exact source.".into())
}

struct Source {
    component: &'static str,
    repository: String,
    commit: String,
}

impl Source {
    fn url(&self) -> String {
        format!("https://codeload.github.com/{}/zip/{}", self.repository, self.commit)
    }
}

fn sources(root_rev: &str, native_rev: &str, loader_repo: &str, loader_rev: &str) -> Vec<Source> {
    let s = |component, repository: &str, commit: &str| Source { component, repository: repository.into(), commit: commit.into() };
    vec![
        s("CarX compatibility and build scripts", "david568303/CarX-Modding", root_rev),
        s("Modified UnityDoorstop", "david568303/UnityDoorstop", native_rev),
        s("CarX Rust loader (port of the modified UnityDoorstop and metadata bootstrap)", loader_repo, loader_rev),
        s(
            "BepInEx 6.0.0-be.793, base of the modified BepInEx.Core (CarX changes: xtask/bepinex-carx in the Rust loader source)",
            "BepInEx/BepInEx",
            pinned::BEPINEX_COMMIT,
        ),
        s(
            "Il2CppInterop 1.6.0, base of the modified Il2CppInterop.Runtime and Il2CppInterop.Common (CarX changes: xtask/il2cppinterop-carx in the Rust loader source)",
            "BepInEx/Il2CppInterop",
            pinned::IL2CPP_COMMIT,
        ),
        s(
            "Il2CppInterop 1.5.3 (official Il2CppInterop.Generator and Il2CppInterop.HarmonySupport)",
            "BepInEx/Il2CppInterop",
            pinned::IL2CPP_OFFICIAL_COMMIT,
        ),
        s("Dobby", "BepInEx/Dobby", pinned::DOBBY_COMMIT),
    ]
}

/// `Add-PackageFile`: `Copy-Item -Force` keeps the source's last-write time.
fn add_package_file(source: &Path, stage: &Path, relative: &str) -> Res<()> {
    if !source.is_file() {
        return Err(format!("Missing package input: {}", source.display()));
    }
    let target = stage.join(relative);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let bytes = fs::read(source).map_err(|e| format!("{}: {e}", source.display()))?;
    let mtime = fs::metadata(source).and_then(|m| m.modified()).map_err(|e| e.to_string())?;
    util::write_with_time(&target, &bytes, mtime)
}

fn licenses_lines(inp: &PackageInputs, manifest: &Value, srcs: &[Source], loader_rev: &str) -> Res<Vec<String>> {
    let root = &inp.project_root;
    let doorstop_root = root.wjoin("src/Doorstop");
    let source_compliance = "licenses/SOURCE-COMPLIANCE.txt";
    let mut lines = vec![
        "CarX Drift Racing Online 2 runtime licenses and notices".to_string(),
        "Section labels identify the original notice paths. All notices are included in this file.".to_string(),
    ];
    for (entry, source) in package_license_files(root)? {
        let base = entry.rsplit('/').next().unwrap_or(&entry);
        if excluded_notice(base) || entry.eq_ignore_ascii_case("licenses/manifest.json") || entry.eq_ignore_ascii_case(source_compliance) {
            continue;
        }
        lines.push(String::new());
        lines.push(format!("===== {entry} ====="));
        let mut text = read_text(&source)?;
        if entry == "THIRD-PARTY-NOTICES.md" {
            text = text.replace("each runtime's SOURCE-DOWNLOADS.txt", "the exact corresponding source section below");
        }
        lines.push(text);
    }
    lines.push(String::new());
    lines.push("===== licenses/UnityDoorstop-fork-LGPL.txt =====".into());
    lines.push(read_text(&doorstop_root.join("LICENSE"))?);
    lines.push(String::new());
    lines.push("===== licenses/manifest.json =====".into());
    lines.push(manifest.to_dotnet());
    lines.push(String::new());
    lines.push(format!("===== {source_compliance} ====="));
    // The Rust loader's own compliance text (its replacement paths differ
    // from the C loader's); the original's is used only if it is absent.
    let rust_compliance = inp.loader_root.join("licenses").join("SOURCE-COMPLIANCE.txt");
    let compliance = if rust_compliance.is_file() {
        read_text(&rust_compliance)?
    } else {
        read_text(&root.join(source_compliance))?
    };
    lines.push(
        compliance
            .replace("SOURCE-DOWNLOADS.txt at the root of the runtime ZIP", "The exact corresponding source section below")
            .replace("SOURCE-DOWNLOADS.txt", "the exact corresponding source section below"),
    );
    lines.extend([String::new(), "EXACT CORRESPONDING SOURCE FOR THE WINDOWS X64 RUNTIME".into(), String::new()]);
    for s in srcs {
        lines.extend([s.component.to_string(), s.url(), String::new()]);
    }
    lines.push("The CarX source, UnityDoorstop submodule and Rust loader source are separate downloads.".into());
    lines.push("The CarX repository contains the Dobby patches and notices; the Rust loader repository contains the loader, its build tool (xtask) and the CarX changes to Il2CppInterop and BepInEx.Core.".into());
    lines.push(format!("Build instructions: https://github.com/{}/blob/{loader_rev}/tools/README.md", inp.loader_repository));
    Ok(lines)
}

/// Port of package.ps1.
pub fn package(inp: &PackageInputs) -> Res<PackageReport> {
    validate_version(&inp.version)?;
    let project_root = &inp.project_root;
    let doorstop_root = project_root.wjoin("src/Doorstop");
    let root_rev = get_revision(project_root)?;
    let native_rev = get_revision(&doorstop_root)?;
    let pinned_native = git_opt(project_root, &["rev-parse", "HEAD:src/Doorstop"]).map(|s| s.trim().to_string());
    if pinned_native.as_deref() != Some(native_rev.as_str()) {
        return Err("Commit the matching Doorstop submodule revision first.".into());
    }
    let loader_rev = get_revision(&inp.loader_root)?;

    let destination = inp.destination.clone().unwrap_or_else(|| {
        project_root.wjoin(format!("release/CarX-Drift-Racing-Online-2-BepInEx-Runtime-{}.zip", inp.version))
    });
    let zip_path = full_path(&destination);
    let ext_ok = zip_path.extension().map(|e| e.to_string_lossy().eq_ignore_ascii_case("zip")).unwrap_or(false);
    if !ext_ok || zip_path.exists() {
        return Err("Destination must be a new ZIP file.".into());
    }
    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let stage = project_root.wjoin(".work/package").join(format!("stage-{}", guid_n()));
    fs::create_dir_all(&stage).map_err(|e| format!("{}: {e}", stage.display()))?;

    let official_path = prepare_bepinex_with(project_root, true, &inp.bepinex_url, &inp.bepinex_sha256)?;
    let official = Archive::parse_unchecked(fs::read(&official_path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    for entry in &official.entries {
        let name = &entry.name;
        let lower = name.to_ascii_lowercase();
        if !(lower.starts_with("bepinex/core/") || lower.starts_with("dotnet/")) || name.ends_with('/') || name.ends_with(".pdb") {
            continue;
        }
        assert_runtime_path(name)?;
        let target = stage.join(name);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        if target.exists() {
            return Err(format!("The file '{}' already exists.", target.display()));
        }
        let bytes = official.read(entry).map_err(|e| e.to_string())?;
        util::write_with_time(&target, &bytes, localtime::system_time_of_dos(entry.modified))?;
    }
    let build = project_root.wjoin(".work/build/doorstop-x64");
    // BepInEx.Core (be.793 with the CarX change) replaces the official file;
    // every other BepInEx file stays the official be.793 one.
    add_package_file(&inp.bepinex_core_dll, &stage, "BepInEx/core/BepInEx.Core.dll")?;
    // Il2CppInterop Runtime and Common 1.6.0 replace the official 1.5.3 files;
    // Generator and HarmonySupport stay the official ones.
    add_package_file(&inp.il2cpp_runtime_dll, &stage, "BepInEx/core/Il2CppInterop.Runtime.dll")?;
    add_package_file(&inp.il2cpp_common_dll, &stage, "BepInEx/core/Il2CppInterop.Common.dll")?;
    add_package_file(&inp.dobby_dll, &stage, "BepInEx/core/dobby.dll")?;
    add_package_file(&build.join("winhttp.dll"), &stage, "winhttp.dll")?;
    add_package_file(&build.join(".doorstop_version"), &stage, ".doorstop_version")?;
    let bootstrap = project_root.wjoin(".work/build/MetadataBootstrap/Release/net6.0/BepInEx.MetadataBootstrap.dll");
    if let Some(parent) = bootstrap.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&bootstrap, crate::shim::bootstrap_dll()).map_err(|e| format!("{}: {e}", bootstrap.display()))?;
    add_package_file(&bootstrap, &stage, "BepInEx/core/BepInEx.MetadataBootstrap.dll")?;

    fs::write(stage.join("doorstop_config.ini"), pinned::DOORSTOP_CONFIG).map_err(|e| e.to_string())?;

    let licenses = filtered_manifest(load_license_manifest(project_root)?);
    verify_notice_hashes(project_root, &licenses)?;
    let srcs = sources(&root_rev, &native_rev, &inp.loader_repository, &loader_rev);
    let license_lines = licenses_lines(inp, &licenses, &srcs, &loader_rev)?;
    set_content(&stage.join("LICENSES"), &license_lines, false)?;

    // Get-ChildItem -File -Recurse | Sort-Object FullName
    let mut all = Vec::new();
    child_items(&stage, &mut all)?;
    let mut names: Vec<String> = Vec::new();
    for (path, meta) in &all {
        if meta.is_file() {
            names.push(relative_slash(&stage, path)?);
        }
    }
    sort_like_full_names(&mut names);
    let mut records = Vec::new();
    for name in &names {
        assert_runtime_path(name)?;
        let bytes = fs::read(stage.join(name)).map_err(|e| e.to_string())?;
        records.push((name.clone(), bytes.len() as u64, sha256_hex(&bytes)));
    }
    for required in pinned::REQUIRED_RUNTIME_FILES {
        if !records.iter().any(|(n, _, _)| n == required) {
            return Err(format!("Missing required runtime file: {required}"));
        }
    }
    let manifest = package_manifest(&inp.version, &root_rev, &native_rev, &srcs, &records);
    let manifest_path = stage.join(pinned::MANIFEST_PATH);
    set_content(&manifest_path, &[manifest.to_dotnet()], false)?;

    let temporary = with_suffix(&zip_path, &format!(".{}.partial", guid_n()));
    let bytes = runtime_zip_bytes(&stage, &names, localtime::dos_now())?;
    fs::write(&temporary, &bytes).map_err(|e| format!("{}: {e}", temporary.display()))?;

    let check = Archive::parse_unchecked(fs::read(&temporary).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    if check.entries.len() != records.len() + 3 {
        return Err("Unexpected number of ZIP entries.".into());
    }
    for (name, length, hash) in &records {
        let ok = check.find(name).filter(|e| e.size == *length);
        let Some(entry) = ok else { return Err(format!("Invalid ZIP member: {name}")) };
        if sha256_hex(&check.read(entry).map_err(|e| e.to_string())?) != *hash {
            return Err(format!("ZIP checksum mismatch: {name}"));
        }
    }
    if zip_path.exists() {
        return Err(format!("Cannot create a file when that file already exists: {}", zip_path.display()));
    }
    fs::rename(&temporary, &zip_path).map_err(|e| e.to_string())?;
    let hash = file_sha256(&zip_path)?;
    write_sidecar(&zip_path, &hash)?;
    Ok(PackageReport { zip_path, stage_path: stage, sha256: hash, file_count: records.len() + 1 })
}

/// The ZIP package.ps1 writes from the staging directory: the two directory
/// entries (`CreateEntry`, current time), every staged file in `names` order,
/// then the manifest (`CreateEntryFromFile(..., Optimal)`, file time).
pub fn runtime_zip_bytes(stage: &Path, names: &[String], dir_time: crate::zip::DosTime) -> Res<Vec<u8>> {
    let mut w = Writer::new();
    for dir in ["BepInEx/plugins/", "BepInEx/patchers/"] {
        w.add_dir(dir, dir_time).map_err(|e| e.to_string())?;
    }
    for name in names.iter().map(String::as_str).chain([pinned::MANIFEST_PATH]) {
        let path = stage.join(name);
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mtime = fs::metadata(&path).and_then(|m| m.modified()).map_err(|e| e.to_string())?;
        w.add_file(name, &bytes, localtime::dos_time(mtime)).map_err(|e| e.to_string())?;
    }
    w.finish().map_err(|e| e.to_string())
}

fn package_manifest(version: &str, root_rev: &str, native_rev: &str, srcs: &[Source], records: &[(String, u64, String)]) -> Value {
    let files = records
        .iter()
        .map(|(path, length, sha)| Value::obj(vec![("path", Value::s(path.clone())), ("length", Value::n(*length)), ("sha256", Value::s(sha.clone()))]))
        .collect();
    let sources = srcs
        .iter()
        .map(|s| {
            Value::obj(vec![
                ("component", Value::s(s.component)),
                ("repository", Value::s(s.repository.clone())),
                ("commit", Value::s(s.commit.clone())),
                ("url", Value::s(s.url())),
            ])
        })
        .collect();
    Value::obj(vec![
        ("format", Value::n(1)),
        ("version", Value::s(version)),
        ("profile", Value::s("python-free-runtime")),
        ("sourceRevision", Value::obj(vec![("commit", Value::s(root_rev)), ("dirty", Value::Bool(false))])),
        ("doorstopRevision", Value::obj(vec![("commit", Value::s(native_rev)), ("dirty", Value::Bool(false))])),
        ("correspondingSources", Value::Array(sources)),
        ("initialApiMapIncluded", Value::Bool(false)),
        ("testPluginsIncluded", Value::Bool(false)),
        ("files", Value::Array(files)),
    ])
}

// ----------------------------------------------------------- export-source

pub struct ExportInputs {
    pub project_root: PathBuf,
    /// carx-rs checkout (Rust loader and xtask source).
    pub loader_root: PathBuf,
    pub version: String,
}

/// Port of export-source.ps1. The CarX repository and its Doorstop
/// submodule are exported exactly as before; the Rust loader source, which
/// the runtime is now built from, is added under `carx-rs/`, and
/// SOURCE-REVISION.json records its revision as `loaderRevision`.
pub fn export_source(inp: &ExportInputs) -> Res<PathBuf> {
    validate_plain_name(&inp.version)?;
    let project_root = full_path(&inp.project_root);
    let submodule_root = project_root.wjoin("src/Doorstop");
    let loader_root = full_path(&inp.loader_root);
    let release_root = project_root.join("release");
    fs::create_dir_all(&release_root).map_err(|e| e.to_string())?;
    let revision = git_opt(&project_root, &["rev-parse", "HEAD"]).ok_or("Commit the source before exporting.")?.trim().to_string();
    let doorstop_revision =
        git_opt(&submodule_root, &["rev-parse", "HEAD"]).ok_or("Initialize the Doorstop submodule first.")?.trim().to_string();
    let pinned_revision = git_opt(&project_root, &["rev-parse", "HEAD:src/Doorstop"]).map(|s| s.trim().to_string());
    if pinned_revision.as_deref() != Some(doorstop_revision.as_str()) {
        return Err("Doorstop must match the committed submodule revision.".into());
    }
    let loader_revision = git_opt(&loader_root, &["rev-parse", "HEAD"]).ok_or("Commit the Rust loader source before exporting.")?.trim().to_string();
    for directory in [&project_root, &submodule_root, &loader_root] {
        match git_opt(directory, &["status", "--porcelain", "--untracked-files=normal"]) {
            Some(c) if c.lines().all(|l| l.is_empty()) => {}
            _ => return Err(format!("Commit all source changes before exporting: {}", directory.display())),
        }
    }
    let output = release_root.join(format!("CarX-Modding-Source-{}.zip", inp.version));
    let mut zip = Writer::new();
    for (root, prefix) in [(&project_root, ""), (&submodule_root, "src/Doorstop/"), (&loader_root, "carx-rs/")] {
        let listing = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["-c", "core.quotepath=false", "ls-files", "-z"])
            .output()
            .map_err(|e| e.to_string())?;
        if !listing.status.success() {
            return Err("Cannot enumerate tracked source.".into());
        }
        for rel in listing.stdout.split(|b| *b == 0).filter(|s| !s.is_empty()) {
            let rel = String::from_utf8_lossy(rel).into_owned();
            if prefix.is_empty() && rel == "src/Doorstop" {
                continue;
            }
            let file = root.join(&rel);
            if !file.is_file() {
                return Err(format!("Missing source: {rel}"));
            }
            let bytes = fs::read(&file).map_err(|e| format!("{rel}: {e}"))?;
            let mtime = fs::metadata(&file).and_then(|m| m.modified()).map_err(|e| e.to_string())?;
            zip.add_file(&format!("{prefix}{rel}"), &bytes, localtime::dos_time(mtime)).map_err(|e| e.to_string())?;
        }
    }
    let revision_json = Value::obj(vec![
        ("repository", Value::s("https://github.com/david568303/CarX-Modding")),
        ("revision", Value::s(revision)),
        ("doorstopRevision", Value::s(doorstop_revision)),
        ("loaderRevision", Value::s(loader_revision)),
        ("version", Value::s(inp.version.clone())),
    ]);
    zip.add_text("SOURCE-REVISION.json", &revision_json.to_dotnet(), localtime::dos_now()).map_err(|e| e.to_string())?;
    let bytes = zip.finish().map_err(|e| e.to_string())?;
    fs::write(&output, &bytes).map_err(|e| format!("{}: {e}", output.display()))?;
    write_sidecar(&output, &sha256_hex(&bytes))?;
    Ok(output)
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
            return Err("The release ZIP does not match its SHA-256 sidecar.".into());
        }
    }
    let archive = Archive::parse(bytes).map_err(|e| e.to_string())?;
    for e in &archive.entries {
        let lower = e.name.to_ascii_lowercase();
        if lower.starts_with("bepinex/compatibility/") || lower == "bepinex/compatibility" {
            return Err(format!("The release ZIP contains the legacy compatibility directory: {}", e.name));
        }
        if !e.is_dir() {
            assert_runtime_path(&e.name)?;
        }
    }
    let manifest_entry = archive.find(pinned::MANIFEST_PATH).ok_or("package manifest is missing")?;
    let text = util::decode_text(&archive.read(manifest_entry).map_err(|e| e.to_string())?);
    let manifest = json::parse(&text)?;
    if manifest.get("format") != Some(&Value::Number(1.0))
        || manifest.get("initialApiMapIncluded").and_then(Value::as_bool) != Some(false)
        || manifest.get("testPluginsIncluded").and_then(Value::as_bool) != Some(false)
        || manifest.get("profile").and_then(Value::as_str) != Some("python-free-runtime")
    {
        return Err("The package manifest does not describe a clean Python-free first-launch release.".into());
    }
    let files = manifest.get("files").and_then(Value::as_array).ok_or("manifest has no files")?;
    let mut listed = std::collections::HashSet::new();
    for f in files {
        let path = f.get("path").and_then(Value::as_str).ok_or("manifest entry without path")?;
        if !listed.insert(path.to_string()) {
            return Err(format!("Manifest entry is absent or duplicated: {path}"));
        }
        let entry = archive.find(path).ok_or_else(|| format!("Manifest entry is absent or duplicated: {path}"))?;
        let data = archive.read(entry).map_err(|e| e.to_string())?;
        let want_len = match f.get("length") {
            Some(Value::Number(n)) => *n as u64,
            _ => return Err(format!("Package manifest verification failed: {path}")),
        };
        let want_hash = f.get("sha256").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        if data.len() as u64 != want_len || sha256_hex(&data) != want_hash {
            return Err(format!("Package manifest verification failed: {path}"));
        }
    }
    let file_count = archive.entries.iter().filter(|e| !e.is_dir()).count();
    if file_count != listed.len() + 1 {
        return Err("The ZIP contains files not accounted for by its package manifest.".into());
    }
    for name in pinned::REQUIRED_RUNTIME_FILES {
        if !listed.contains(name) {
            return Err(format!("Missing required runtime file: {name}"));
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
        for ok in ["BepInEx/core/Iced.dll", "dotnet/coreclr.dll", "winhttp.dll", "LICENSES", "doorstop_config.ini", ".doorstop_version"] {
            assert!(assert_runtime_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "../x", "/x", "C:/x", "a\\b", "BepInEx/core/tool.exe", "BepInEx/core/a.PDB", "x/python/y.txt",
            "BepInEx/cache/x.txt", "BepInEx/interop/a.dll", "dotnet/python311.dll", "dotnet/python3._pth",
            "GameAssembly.dll", "BepInEx/core/UnityPlayer.dll", "doorstop_api.ini", "BepInEx/core/CarX.BepInEx.Verification.dll",
            "a/__pycache__/x.pyc", "x.log", "downloads/a", "x/Cache",
        ] {
            assert!(assert_runtime_path(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn manifest_filter_removes_legacy_and_capstone_notices() {
        let m = json::parse(r#"{"notices":[{"file":"Python-LICENSE.txt"},{"file":"Iced-MIT.txt"},{"file":"Capstone-LLVM.txt"},{"file":"Capstone.NET-MIT.txt"}]}"#).unwrap();
        let f = filtered_manifest(m);
        let names: Vec<&str> = f.get("notices").unwrap().as_array().unwrap().iter().map(|n| n.get("file").unwrap().as_str().unwrap()).collect();
        assert_eq!(names, ["Iced-MIT.txt", "Capstone-LLVM.txt", "Capstone.NET-MIT.txt"]);
    }

    #[test]
    fn github_repository_forms() {
        assert_eq!(github_repository("https://github.com/a/b.git").as_deref(), Some("a/b"));
        assert_eq!(github_repository("git@github.com:a/b.git\n").as_deref(), Some("a/b"));
        assert_eq!(github_repository("https://example.com/a/b"), None);
    }

    #[test]
    fn doorstop_config_bytes() {
        let c = pinned::DOORSTOP_CONFIG;
        assert_eq!(
            c,
            "[General]\nenabled=true\ntarget_assembly=BepInEx\\core\\BepInEx.MetadataBootstrap.dll\nredirect_output_log=false\nignore_disable_switch=true\n\n[Il2Cpp]\ncoreclr_path=dotnet\\coreclr.dll\ncorlib_dir=dotnet\n\n[Compatibility]\nauto_refresh=true\r\n"
        );
        assert_eq!(c.matches('\r').count(), 1);
    }
    fn run_git(dir: &Path, args: &[&str]) {
        let st = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=xtask", "-c", "user.email=xtask@example.invalid", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(st.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&st.stderr));
    }

    fn write(p: &Path, bytes: &[u8]) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    /// Builds a CarX-Modding-like repository (with a Doorstop gitlink), a
    /// loader repository and a fake official archive, then packages and
    /// exports them and checks the byte-level rules of package.ps1.
    #[test]
    fn end_to_end_package_and_export_source() {
        let base = std::env::temp_dir().join(format!("xtask-e2e-{}", guid_n()));
        let proj = base.join("CarX-Modding");
        let door = proj.wjoin("src/Doorstop");
        let rs = base.join("carx-rs");
        write(&door.join("LICENSE"), b"LGPL fork text\n");
        run_git(&door, &["init", "-q"]);
        run_git(&door, &["add", "-A"]);
        run_git(&door, &["commit", "-q", "-m", "d"]);
        write(&proj.join(".gitignore"), b".work/\nrelease/\n");
        write(&proj.join("LICENSE"), b"MIT\n");
        write(&proj.join("THIRD-PARTY-NOTICES.md"), b"See each runtime's SOURCE-DOWNLOADS.txt.\n");
        let iced = b"iced license\n";
        let cap = b"capstone llvm\n";
        let lgpl = b"il2cppinterop lgpl\n";
        let bep = b"bepinex lgpl\n";
        let manifest = format!(
            "{{\n  \"format\": 1,\n  \"notices\": [\n    {{ \"file\": \"Iced-MIT.txt\", \"sha256\": \"{}\" }},\n    {{ \"file\": \"Capstone-LLVM.txt\", \"sha256\": \"{}\" }},\n    {{ \"component\": \"BepInEx\", \"version\": \"6.0.0-be.791+b782da4\", \"file\": \"BepInEx-LGPL-2.1.txt\", \"url\": \"old\", \"upstream\": \"old\", \"sha256\": \"{}\" }},\n    {{ \"component\": \"Il2CppInterop\", \"version\": \"1.5.3+dbda1cb\", \"file\": \"Il2CppInterop-LGPL-3.0-and-GPL-3.0.txt\", \"url\": \"old\", \"upstream\": \"old\", \"sha256\": \"{}\" }},\n    {{ \"file\": \"pefile-MIT.txt\", \"sha256\": \"x\" }}\n  ],\n  \"correspondingSources\": [\n    {{ \"component\": \"BepInEx/BepInEx\", \"commit\": \"oldcommit\", \"file\": \"old.zip\", \"url\": \"old\", \"sha256\": \"oldsha\", \"archiveRoot\": \"old/\" }}\n  ]\n}}\n",
            sha256_hex(iced),
            sha256_hex(cap),
            sha256_hex(bep),
            sha256_hex(lgpl)
        );
        write(&proj.wjoin("licenses/manifest.json"), manifest.as_bytes());
        write(&proj.wjoin("licenses/Iced-MIT.txt"), iced);
        write(&proj.wjoin("licenses/Capstone-LLVM.txt"), cap);
        write(&proj.wjoin("licenses/Il2CppInterop-LGPL-3.0-and-GPL-3.0.txt"), lgpl);
        write(&proj.wjoin("licenses/BepInEx-LGPL-2.1.txt"), bep);
        write(&proj.wjoin("licenses/dotnet-LICENSE.txt"), b"dotnet\n");
        write(&proj.wjoin("licenses/SOURCE-COMPLIANCE.txt"), b"Read SOURCE-DOWNLOADS.txt at the root of the runtime ZIP.\n");
        run_git(&proj, &["init", "-q"]);
        run_git(&proj, &["add", "-A"]);
        run_git(&proj, &["commit", "-q", "-m", "p"]);
        write(&rs.wjoin("src/lib.rs"), b"// loader\n");
        write(
            &rs.wjoin("licenses/SOURCE-COMPLIANCE.txt"),
            &std::fs::read(super::super::commands::workspace_root().join("licenses").join("SOURCE-COMPLIANCE.txt")).unwrap(),
        );
        run_git(&rs, &["init", "-q"]);
        run_git(&rs, &["add", "-A"]);
        run_git(&rs, &["commit", "-q", "-m", "r"]);

        let mut w = Writer::new();
        let t = crate::zip::DosTime::from_parts(2024, 5, 6, 7, 8, 10);
        for (name, data) in [
            ("BepInEx/core/", &b""[..]),
            ("BepInEx/core/BepInEx.Core.dll", b"official core"),
            ("BepInEx/core/BepInEx.Unity.IL2CPP.dll", b"il2cpp loader"),
            ("BepInEx/core/Iced.dll", b"iced"),
            ("BepInEx/core/x.pdb", b"pdb"),
            ("BepInEx/core/_y.dll", b"y"),
            ("dotnet/coreclr.dll", b"coreclr"),
            ("dotnet/System.IO.Compression.dll", b"c"),
            ("dotnet/System.IO.dll", b"io"),
            ("README.txt", b"readme"),
        ] {
            if name.ends_with('/') { w.add_dir(name, t).unwrap() } else { w.add_file(name, data, t).unwrap() }
        }
        let archive = w.finish().unwrap();
        write(&proj.wjoin(".work/downloads").join(pinned::BEPINEX_ARCHIVE_NAME), &archive);
        write(&proj.wjoin(".work/build/doorstop-x64/winhttp.dll"), b"MZ rust loader");
        write(&proj.wjoin(".work/build/doorstop-x64/.doorstop_version"), b"4.6.0-binary-api-compatibility\r\n");
        write(&base.wjoin("in/dobby.dll"), b"dobby");
        write(&base.wjoin("in/common.dll"), b"common");
        write(&base.wjoin("in/runtime.dll"), b"runtime");
        write(&base.wjoin("in/core.dll"), b"carx core");

        let inp = PackageInputs {
            project_root: proj.clone(),
            loader_root: rs.clone(),
            loader_repository: "owner/carx-rs".into(),
            version: "2.0.0".into(),
            destination: None,
            dobby_dll: base.wjoin("in/dobby.dll"),
            il2cpp_runtime_dll: base.wjoin("in/runtime.dll"),
            il2cpp_common_dll: base.wjoin("in/common.dll"),
            bepinex_core_dll: base.wjoin("in/core.dll"),
            bepinex_url: "http://127.0.0.1:9/unused".into(),
            bepinex_sha256: sha256_hex(&archive),
        };
        let report = package(&inp).expect("package");
        assert_eq!(report.zip_path, proj.wjoin("release/CarX-Drift-Racing-Online-2-BepInEx-Runtime-2.0.0.zip"));
        assert_eq!(verify_zip(&report.zip_path).unwrap(), report.sha256);
        let side = fs::read(with_suffix(&report.zip_path, ".sha256")).unwrap();
        assert_eq!(side, format!("{}  CarX-Drift-Racing-Online-2-BepInEx-Runtime-2.0.0.zip\r\n", report.sha256).into_bytes());

        let z = Archive::parse(fs::read(&report.zip_path).unwrap()).unwrap();
        let names: Vec<&str> = z.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "BepInEx/plugins/",
                "BepInEx/patchers/",
                ".doorstop_version",
                "BepInEx/core/_y.dll",
                "BepInEx/core/BepInEx.Core.dll",
                "BepInEx/core/BepInEx.MetadataBootstrap.dll",
                "BepInEx/core/BepInEx.Unity.IL2CPP.dll",
                "BepInEx/core/dobby.dll",
                "BepInEx/core/Iced.dll",
                "BepInEx/core/Il2CppInterop.Common.dll",
                "BepInEx/core/Il2CppInterop.Runtime.dll",
                "doorstop_config.ini",
                "dotnet/coreclr.dll",
                "dotnet/System.IO.Compression.dll",
                "dotnet/System.IO.dll",
                "LICENSES",
                "winhttp.dll",
                "BepInEx/core/package-manifest.json",
            ]
        );
        // Official members keep their archive timestamps.
        assert_eq!(z.find("dotnet/coreclr.dll").unwrap().modified, t);
        let read = |n: &str| z.read(z.find(n).unwrap()).unwrap();
        assert_eq!(read("doorstop_config.ini"), pinned::DOORSTOP_CONFIG.as_bytes());
        let licenses = String::from_utf8(read("LICENSES")).unwrap();
        assert!(licenses.starts_with("CarX Drift Racing Online 2 runtime licenses and notices\r\nSection labels"));
        assert!(licenses.contains("\r\n\r\n===== LICENSE =====\r\nMIT\n\r\n"));
        assert!(licenses.contains("See the exact corresponding source section below."));
        assert!(licenses.contains("===== licenses/dotnet-LICENSE.txt =====\r\ndotnet\n\r\n\r\n===== licenses/Iced-MIT.txt ====="));
        // Capstone notices are kept (carx-disasm's tables; crates/disasm/NOTICE).
        assert!(licenses.contains("===== licenses/Capstone-LLVM.txt"));
        assert!(licenses.contains("===== licenses/UnityDoorstop-fork-LGPL.txt =====\r\nLGPL fork text\n\r\n"));
        assert!(licenses.contains("{\r\n  \"format\": 1,\r\n  \"notices\": [\r\n    {\r\n      \"file\": \"Iced-MIT.txt\""));
        assert!(licenses.contains("\"Capstone-LLVM.txt\""));
        // Il2CppInterop: the shipped 1.6.0 Runtime and Common and the official 1.5.3 files.
        assert_eq!(read("BepInEx/core/Il2CppInterop.Runtime.dll"), b"runtime");
        assert_eq!(read("BepInEx/core/Il2CppInterop.Common.dll"), b"common");
        assert!(licenses.contains(&format!("\"version\": \"{}\"", pinned::IL2CPP_NOTICE_VERSION)));
        assert!(licenses.contains(&format!("\"url\": \"{}\"", pinned::IL2CPP_NOTICE_URL)));
        assert!(!licenses.contains("\"version\": \"1.5.3+dbda1cb\"") && !licenses.contains("\"old\""));
        assert!(licenses.contains(&format!("https://codeload.github.com/BepInEx/Il2CppInterop/zip/{}", pinned::IL2CPP_COMMIT)));
        assert!(licenses.contains(&format!("https://codeload.github.com/BepInEx/Il2CppInterop/zip/{}", pinned::IL2CPP_OFFICIAL_COMMIT)));
        // BepInEx: the CarX BepInEx.Core replaces the official one; the notice
        // and corresponding source name be.793 (dbc82f0).
        assert_eq!(read("BepInEx/core/BepInEx.Core.dll"), b"carx core");
        assert!(licenses.contains(&format!("\"version\": \"{}\"", pinned::BEPINEX_NOTICE_VERSION)));
        assert!(licenses.contains(&format!("\"url\": \"{}\"", pinned::BEPINEX_NOTICE_URL)));
        assert!(licenses.contains(&format!("\"sha256\": \"{}\"", pinned::BEPINEX_SOURCE_SHA256)));
        assert!(licenses.contains(&format!("\"archiveRoot\": \"{}\"", pinned::BEPINEX_SOURCE_ARCHIVE_ROOT)));
        assert!(!licenses.contains("be.791") && !licenses.contains("oldcommit") && !licenses.contains("oldsha"));
        assert!(licenses.contains(&format!("BepInEx 6.0.0-be.793, base of the modified BepInEx.Core (CarX changes: xtask/bepinex-carx in the Rust loader source)\r\nhttps://codeload.github.com/BepInEx/BepInEx/zip/{}", pinned::BEPINEX_COMMIT)));
        // The Rust loader's own compliance text replaces the C loader's.
        assert!(licenses.contains("===== licenses/SOURCE-COMPLIANCE.txt =====\r\nCORRESPONDING SOURCE AND REPLACEMENT INSTRUCTIONS"));
        assert!(licenses.contains("The exact corresponding source section below identifies the complete,"));
        assert!(!licenses.contains("BepInEx/core/CarX.Capstone.dll"));
        assert!(licenses.contains("https://codeload.github.com/owner/carx-rs/zip/"));
        assert!(!licenses.contains("capstone-engine"));
        assert!(licenses.ends_with("/tools/README.md\r\n"));
        let manifest = String::from_utf8(read("BepInEx/core/package-manifest.json")).unwrap();
        assert!(manifest.starts_with("{\r\n  \"format\": 1,\r\n  \"version\": \"2.0.0\",\r\n  \"profile\": \"python-free-runtime\",\r\n"));
        assert!(manifest.ends_with("\r\n  ]\r\n}\r\n"));
        assert!(!manifest.contains("\"loader\""));
        assert_eq!(read("BepInEx/core/BepInEx.MetadataBootstrap.dll"), crate::shim::bootstrap_dll());
        assert!(z.find("BepInEx/core/CarX.Capstone.dll").is_none());
        // A second run refuses the existing destination.
        assert!(package(&inp).is_err());

        let out = export_source(&ExportInputs { project_root: proj.clone(), loader_root: rs.clone(), version: "2.0.0".into() }).expect("export");
        let z = Archive::parse(fs::read(&out).unwrap()).unwrap();
        let names: Vec<&str> = z.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"licenses/Iced-MIT.txt"));
        assert!(names.contains(&"src/Doorstop/LICENSE"));
        assert!(names.contains(&"carx-rs/src/lib.rs"));
        assert!(!names.contains(&"src/Doorstop"));
        assert_eq!(names.last(), Some(&"SOURCE-REVISION.json"));
        let rev = String::from_utf8(z.read(z.entries.last().unwrap()).unwrap()).unwrap();
        assert!(rev.starts_with("{\r\n  \"repository\": \"https://github.com/david568303/CarX-Modding\",\r\n"));
        assert!(rev.ends_with("\"version\": \"2.0.0\"\r\n}"));
        let _ = fs::remove_dir_all(&base);
    }
    /// Whole-archive differential check against .NET 10 (`XTASK_ZIP_DIFF`
    /// holds `stage/`, `pkg-net.zip(.names)`, `export.list`, `rev.txt` and
    /// `exp-net.zip` written by a scratch C# program).
    #[test]
    #[ignore]
    fn archives_match_dotnet() {
        let Some(base) = std::env::var_os("XTASK_ZIP_DIFF").map(PathBuf::from) else { return };
        let net = fs::read(base.join("pkg-net.zip")).unwrap();
        let dir_time = Archive::parse_unchecked(net.clone()).unwrap().entries[0].modified;
        let stage = base.join("stage");
        let mut all = Vec::new();
        child_items(&stage, &mut all).unwrap();
        let mut names: Vec<String> = all
            .iter()
            .filter(|(_, m)| m.is_file())
            .map(|(p, _)| relative_slash(&stage, p).unwrap())
            .filter(|n| n != pinned::MANIFEST_PATH)
            .collect();
        crate::culture::sort_like_full_names(&mut names);
        let net_names: Vec<String> = fs::read_to_string(base.join("pkg-net.zip.names")).unwrap().lines().map(str::to_string).collect();
        assert_eq!(names, net_names);
        let ours = runtime_zip_bytes(&stage, &names, dir_time).unwrap();
        let at = ours.iter().zip(&net).position(|(a, b)| a != b);
        assert!(ours == net, "package zip differs: {} vs {} bytes, first difference at {at:?}", ours.len(), net.len());

        let net = fs::read(base.join("exp-net.zip")).unwrap();
        let rev_time = Archive::parse_unchecked(net.clone()).unwrap().entries.last().unwrap().modified;
        let mut w = Writer::new();
        for line in fs::read_to_string(base.join("export.list")).unwrap().lines() {
            let (path, entry) = line.split_once('|').unwrap();
            let bytes = fs::read(path).unwrap();
            let mtime = fs::metadata(path).unwrap().modified().unwrap();
            w.add_file(entry, &bytes, localtime::dos_time(mtime)).unwrap();
        }
        w.add_text("SOURCE-REVISION.json", &fs::read_to_string(base.join("rev.txt")).unwrap(), rev_time).unwrap();
        let ours = w.finish().unwrap();
        let (za, zb) = (Archive::parse_unchecked(ours.clone()).unwrap(), Archive::parse_unchecked(net.clone()).unwrap());
        for (a, b) in za.entries.iter().zip(&zb.entries) {
            if (a.name.as_str(), a.crc, a.compressed_size, a.size, a.modified) != (b.name.as_str(), b.crc, b.compressed_size, b.size, b.modified) {
                eprintln!("entry {} ours ({}, {}, {:?}) net {} ({}, {}, {:?})", a.name, a.compressed_size, a.size, a.modified, b.name, b.compressed_size, b.size, b.modified);
            }
        }
        let at = ours.iter().zip(&net).position(|(a, b)| a != b);
        assert!(ours == net, "export zip differs: {} vs {} bytes, first difference at {at:?}", ours.len(), net.len());
    }
}
