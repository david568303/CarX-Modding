//! Subcommand dispatch and argument parsing.
//!
//! Steps that the PowerShell tooling ran through MSVC, dotnet or the Windows
//! game process are not silently skipped. They return an error whose message
//! starts with `not ported:` and the exit code is nonzero, so a release can
//! never be produced by accident without its third-party inputs.

use crate::loader_dll;
use crate::package::{self, ExportInputs, PackageInputs, Res};
use crate::pinned;
use crate::sha256::{file_sha256_hex, sha256_hex};
use crate::zip::Archive;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Parsed `--flag value` options. Bare flags are stored with an empty value.
struct Opts {
    map: HashMap<String, String>,
}

impl Opts {
    fn parse(args: &[String]) -> Res<Opts> {
        let mut map = HashMap::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            let key = a.strip_prefix("--").ok_or_else(|| format!("unexpected argument '{a}'"))?;
            if key.is_empty() {
                return Err("empty option name".into());
            }
            let takes_value = args.get(i + 1).map(|v| !v.starts_with("--")).unwrap_or(false);
            if takes_value {
                map.insert(key.to_string(), args[i + 1].clone());
                i += 2;
            } else {
                map.insert(key.to_string(), String::new());
                i += 1;
            }
        }
        Ok(Opts { map })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.map.get(key).map(|s| s.as_str())
    }

    fn req(&self, key: &str) -> Res<&str> {
        self.get(key).filter(|s| !s.is_empty()).ok_or_else(|| format!("missing required option --{key}"))
    }

    fn path_or(&self, key: &str, default: PathBuf) -> PathBuf {
        match self.get(key) {
            Some(v) if !v.is_empty() => PathBuf::from(v),
            _ => default,
        }
    }

    fn check_known(&self, allowed: &[&str]) -> Res<()> {
        for k in self.map.keys() {
            if !allowed.contains(&k.as_str()) {
                return Err(format!("unknown option --{k}"));
            }
        }
        Ok(())
    }
}

/// The CarX-Modding repository root. Defaults to `$CARX_MODDING_ROOT`, then
/// `$HOME/CarX-Modding`. Override with `--project-root`.
fn default_root() -> PathBuf {
    if let Ok(v) = std::env::var("CARX_MODDING_ROOT") {
        return PathBuf::from(v);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join("CarX-Modding")
}

fn root_of(opts: &Opts) -> PathBuf {
    opts.path_or("project-root", default_root())
}

/// Port of `not ported:` steps. Returns an error so the exit code is nonzero.
fn not_ported(step: &str, reason: &str) -> Res<()> {
    Err(format!("not ported: {step}: {reason}"))
}

pub fn dispatch(args: &[String]) -> Res<()> {
    let Some((cmd, rest)) = args.split_first() else {
        crate::print_usage();
        return Err("no subcommand given".into());
    };
    let opts = Opts::parse(rest)?;
    match cmd.as_str() {
        "help" | "-h" | "--help" => {
            crate::print_usage();
            Ok(())
        }
        "list" => {
            list();
            Ok(())
        }
        "prepare-bepinex" => {
            opts.check_known(&["project-root", "archive", "extract-to"])?;
            cmd_prepare_bepinex(&opts)
        }
        "verify-inputs" => {
            opts.check_known(&["project-root", "capstone-source", "dobby-source", "il2cpp-source", "il2cpp-runtime"])?;
            cmd_verify_inputs(&opts)
        }
        "package-licenses" => {
            opts.check_known(&["project-root"])?;
            package::cmd_package_licenses(&root_of(&opts))
        }
        "package" => {
            opts.check_known(&[
                "project-root", "version", "destination", "archive", "doorstop-dir", "doorstop-source",
                "metadata-bootstrap-dll", "il2cpp-common-dll", "dobby-dll", "capstone-dll", "loader-dll",
            ])?;
            cmd_package(&opts)
        }
        "export-source" => {
            opts.check_known(&["project-root", "submodule-root", "version", "output"])?;
            cmd_export_source(&opts)
        }
        "verify-loader-dll" => {
            opts.check_known(&["dll"])?;
            loader_dll::cmd_verify_loader_dll(Path::new(opts.req("dll")?))
        }
        "normalize-metadata" => {
            opts.check_known(&["metadata", "output", "version"])?;
            crate::normalize::cmd_normalize_metadata(
                Path::new(opts.req("metadata")?),
                Path::new(opts.req("output")?),
                opts.get("version"),
            )
        }
        "verify-zip" => {
            opts.check_known(&["zip"])?;
            let zip = PathBuf::from(opts.req("zip")?);
            let hash = package::verify_zip(&zip)?;
            println!("verify-zip: OK {hash}  {}", zip.display());
            Ok(())
        }
        "build-release" => {
            opts.check_known(&["project-root", "version", "destination", "reviewed-runtime-zip", "capstone-include-dir"])?;
            cmd_build_release(&opts)
        }
        "build" => not_ported("build (build.ps1)", "it runs `dotnet build` for MetadataBootstrap and the MSVC Doorstop build; no dotnet/MSVC here"),
        "build-doorstop" => not_ported(
            "build-doorstop (build-doorstop.ps1)",
            "it delegates to src/Doorstop/build-msvc.ps1, which needs Visual Studio C++ tools",
        ),
        "build-dobby" => not_ported(
            "build-dobby (build-dobby.ps1)",
            "third-party Dobby C++ compiled with MSVC/CMake/NMake; xtask does not reimplement it",
        ),
        "build-capstone" => not_ported(
            "build-capstone (build-capstone.ps1)",
            "third-party Capstone C compiled with MSVC/CMake/NMake; xtask does not reimplement it",
        ),
        "build-il2cpp-common" => not_ported(
            "build-il2cpp-common (build-il2cpp-common.ps1)",
            "third-party Il2CppInterop.Common built with dotnet SDK; not available here",
        ),
        "test-release" => not_ported(
            "test-release (test-release.ps1)",
            "launches the Windows game process against a local game install; use `verify-zip` for the pure-data checks",
        ),
        other => {
            crate::print_usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

fn list() {
    let rows = [
        ("help", "ported"),
        ("list", "ported"),
        ("prepare-bepinex", "ported (download replaced by --archive; SHA-256 checked)"),
        ("verify-inputs", "ported (pinned patch/resource checks and local source-archive checks)"),
        ("package-licenses", "ported"),
        ("package", "ported (native/.NET inputs must be supplied as files)"),
        ("export-source", "ported"),
        ("verify-loader-dll", "new: PE export check of a Rust-built winhttp.dll against PROXY_NAMES (+DllMain)"),
        ("normalize-metadata", "new: offline normalization of global-metadata.dat (no native-json input)"),
        ("verify-zip", "ported (new; pure-data part of test-release.ps1)"),
        ("build-release", "partial: orchestrates ported steps, reports the rest as not ported"),
        ("build", "not ported (dotnet + MSVC)"),
        ("build-doorstop", "not ported (MSVC)"),
        ("build-dobby", "not ported (third-party C++, MSVC)"),
        ("build-capstone", "not ported (third-party C, MSVC)"),
        ("build-il2cpp-common", "not ported (third-party .NET, dotnet SDK)"),
        ("test-release", "not ported (Windows game launch); see verify-zip"),
    ];
    for (name, status) in rows {
        println!("{name:<20} {status}");
    }
}

/// Port of prepare-bepinex.ps1. The download is replaced by a local archive
/// path. The archive must match the pinned SHA-256 before anything is extracted.
fn cmd_prepare_bepinex(opts: &Opts) -> Res<()> {
    let root = root_of(opts);
    let archive = opts.path_or("archive", root.join(".work/downloads").join(pinned::BEPINEX_ARCHIVE_NAME));
    if !archive.is_file() {
        return Err(format!(
            "BepInEx archive not found at {}. Download {} manually and pass it with --archive; xtask does not download.",
            archive.display(),
            pinned::BEPINEX_URL
        ));
    }
    let got = file_sha256_hex(&archive).map_err(|e| e.to_string())?;
    if got != pinned::BEPINEX_ARCHIVE_SHA256 {
        return Err("the pinned official BepInEx archive checksum does not match".into());
    }
    println!("prepare-bepinex: archive SHA-256 OK {}", archive.display());
    if let Some(dest) = opts.get("extract-to").filter(|s| !s.is_empty()) {
        let dest = PathBuf::from(dest);
        extract_all(&archive, &dest)?;
        for rel in ["BepInEx/core/BepInEx.Unity.IL2CPP.dll", "dotnet/coreclr.dll"] {
            if !dest.join(rel).is_file() {
                return Err(format!("the pinned BepInEx archive is missing {rel}"));
            }
        }
        println!("prepare-bepinex: extracted to {}", dest.display());
    }
    Ok(())
}

/// Pre-build input checks that build-capstone.ps1, build-dobby.ps1 and
/// build-il2cpp-common.ps1 run before compiling. Source archives are read from
/// local paths only. Nothing is downloaded and nothing is compiled here.
fn cmd_verify_inputs(opts: &Opts) -> Res<()> {
    let root = root_of(opts);
    let mut failures: Vec<String> = Vec::new();
    let mut check_file = |label: &str, rel: &str, want: &str| {
        let path = root.join(rel);
        match file_sha256_hex(&path) {
            Ok(got) if got == want => println!("verify-inputs: OK   {label}: {rel}"),
            Ok(_) => failures.push(format!("{label}: {rel} does not match its pinned SHA-256")),
            Err(e) => failures.push(format!("{label}: {rel}: {e}")),
        }
    };
    check_file("capstone patch", pinned::CAPSTONE_PATCH, pinned::CAPSTONE_PATCH_SHA256);
    check_file("capstone resource", pinned::CAPSTONE_RESOURCE, pinned::CAPSTONE_RESOURCE_SHA256);
    check_file("capstone integration", pinned::CAPSTONE_INTEGRATION, pinned::CAPSTONE_INTEGRATION_SHA256);
    check_file("dobby resource", pinned::DOBBY_RESOURCE, pinned::DOBBY_RESOURCE_SHA256);
    check_file("dobby integration", pinned::DOBBY_INTEGRATION, pinned::DOBBY_INTEGRATION_SHA256);

    let sources = [
        ("capstone-source", "Capstone source archive", pinned::CAPSTONE_SOURCE_SHA256),
        ("dobby-source", "Dobby source archive", pinned::DOBBY_SOURCE_SHA256),
        ("il2cpp-source", "Il2CppInterop source archive", pinned::IL2CPP_SOURCE_SHA256),
        ("il2cpp-runtime", "audited runtime ZIP", pinned::IL2CPP_AUDITED_RUNTIME_SHA256),
    ];
    for (key, label, want) in sources {
        let Some(path) = opts.get(key).filter(|s| !s.is_empty()) else {
            println!("verify-inputs: skip {label}: not supplied (--{key})");
            continue;
        };
        match file_sha256_hex(Path::new(path)) {
            Ok(got) if got == want => println!("verify-inputs: OK   {label}"),
            Ok(_) => failures.push(format!("{label} does not match its pinned SHA-256")),
            Err(e) => failures.push(format!("{label}: {e}")),
        }
    }
    if failures.is_empty() {
        println!("verify-inputs: all supplied inputs match their pins");
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// Extract an archive into a new or empty directory. Member names were
/// validated when parsed; symlinks are refused.
fn extract_all(archive: &Path, dest: &Path) -> Res<()> {
    if dest.exists() {
        let empty = dest.is_dir() && fs::read_dir(dest).map_err(|e| e.to_string())?.next().is_none();
        if !empty {
            return Err(format!("extraction target must be new or empty: {}", dest.display()));
        }
    }
    let data = fs::read(archive).map_err(|e| e.to_string())?;
    let zip = Archive::parse(data).map_err(|e| e.to_string())?;
    fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    for entry in &zip.entries {
        let target = dest.join(&entry.name);
        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let bytes = zip.read(entry).map_err(|e| e.to_string())?;
        fs::write(&target, bytes).map_err(|e| format!("{}: {e}", target.display()))?;
    }
    Ok(())
}

/// Runtime inputs. Each path may be supplied with an option. Defaults follow
/// the layout the PowerShell scripts used under `.work/`.
fn cmd_package(opts: &Opts) -> Res<()> {
    let root = root_of(opts);
    let version = opts.req("version")?.to_string();
    let destination = PathBuf::from(opts.req("destination")?);
    let work = root.join(".work");
    let inp = PackageInputs {
        project_root: root.clone(),
        version,
        destination,
        bepinex_archive: opts.path_or("archive", work.join("downloads").join(pinned::BEPINEX_ARCHIVE_NAME)),
        bepinex_sha256: pinned::BEPINEX_ARCHIVE_SHA256.to_string(),
        doorstop_build_dir: opts.path_or("doorstop-dir", work.join("build/doorstop-x64")),
        loader_dll: opts.get("loader-dll").filter(|s| !s.is_empty()).map(PathBuf::from),
        doorstop_source_dir: opts.path_or("doorstop-source", root.join("src/Doorstop")),
        metadata_bootstrap_dll: opts.path_or(
            "metadata-bootstrap-dll",
            work.join("build/MetadataBootstrap/Release/net6.0/BepInEx.MetadataBootstrap.dll"),
        ),
        il2cpp_common_dll: opts.req("il2cpp-common-dll")?.into(),
        dobby_dll: opts.req("dobby-dll")?.into(),
        capstone_dll: opts.req("capstone-dll")?.into(),
    };
    let report = package::package(&inp)?;
    println!("package: wrote {} ({} files)", report.zip_path.display(), report.file_count);
    println!("package: sha256 {}  {}", report.sha256, report.zip_path.file_name().unwrap_or_default().to_string_lossy());
    Ok(())
}

fn cmd_export_source(opts: &Opts) -> Res<()> {
    let root = root_of(opts);
    let version = opts.req("version")?.to_string();
    let output = opts.path_or("output", root.join("release").join(format!("CarX-Modding-Source-{version}.zip")));
    let inp = ExportInputs {
        submodule_root: opts.path_or("submodule-root", root.join("src/Doorstop")),
        project_root: root,
        version,
        output,
    };
    let (path, hash) = package::export_source(&inp)?;
    println!("export-source: wrote {}", path.display());
    println!("export-source: sha256 {hash}  {}", path.file_name().unwrap_or_default().to_string_lossy());
    Ok(())
}

/// Orchestrates the release the way build-release.ps1 did. Every step either
/// runs (ported) or is reported as not ported. The release is refused unless
/// all steps run, so a partial build can't be mistaken for a release.
fn cmd_build_release(opts: &Opts) -> Res<()> {
    let version = opts.req("version")?;
    package::validate_version(version)?;
    let reviewed = opts.get("reviewed-runtime-zip").filter(|s| !s.is_empty());
    let capstone_include = opts.get("capstone-include-dir").filter(|s| !s.is_empty());
    if reviewed.is_some() != capstone_include.is_some() {
        return Err("pass both --reviewed-runtime-zip and --capstone-include-dir, or neither".into());
    }
    let mut blocked: Vec<String> = Vec::new();
    if let Some(zip) = reviewed {
        let bytes = fs::read(zip).map_err(|e| format!("reviewed runtime ZIP: {e}"))?;
        if sha256_hex(&bytes) != pinned::REVIEWED_RUNTIME_SHA256 {
            return Err("ReviewedRuntimeZip is not the immutable 2026.11.07.2 dependency source".into());
        }
        let archive = Archive::parse(bytes).map_err(|e| e.to_string())?;
        for (_, member) in pinned::REVIEWED_RUNTIME_DEPENDENCIES {
            if archive.find(member).is_none() {
                return Err(format!("reviewed runtime is missing {member}"));
            }
        }
        let common = archive
            .find("BepInEx/core/Il2CppInterop.Common.dll")
            .ok_or("reviewed runtime is missing Il2CppInterop.Common.dll")?;
        let common_bytes = archive.read(common).map_err(|e| e.to_string())?;
        if sha256_hex(&common_bytes) != pinned::IL2CPP_ORIGINAL_COMMON_SHA256 {
            return Err("reviewed Il2CppInterop.Common.dll does not match the audited upstream file".into());
        }
        println!("build-release: reviewed runtime verified; dependency DLLs can be extracted by the caller");
    } else {
        blocked.push("build the Capstone, Dobby and Il2CppInterop.Common dependencies from source (C/C++ and .NET toolchains)".into());
    }
    blocked.push("build the Doorstop and MetadataBootstrap (MSVC and dotnet)".into());
    blocked.push("run the release test (Windows game launch)".into());
    for b in &blocked {
        println!("not ported: {b}");
    }
    let dest = opts.get("destination").filter(|s| !s.is_empty()).map(PathBuf::from);
    if let Some(d) = dest {
        println!("build-release: destination {} would be written only after the steps above are provided", d.display());
    }
    Err(format!(
        "build-release cannot complete: {} step group(s) are not ported; no release was produced",
        blocked.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn option_parsing() {
        let args: Vec<String> = ["--version", "2.0.0", "--flag", "--x", "y"].iter().map(|s| s.to_string()).collect();
        let o = Opts::parse(&args).unwrap();
        assert_eq!(o.get("version"), Some("2.0.0"));
        assert_eq!(o.get("flag"), Some(""));
        assert_eq!(o.get("x"), Some("y"));
    }

    #[test]
    fn not_ported_is_an_error_with_prefix() {
        let err = dispatch(&["build-dobby".to_string()]).unwrap_err();
        assert!(err.starts_with("not ported: build-dobby"), "{err}");
    }

    #[test]
    fn unknown_option_rejected() {
        let args: Vec<String> = ["--bogus", "1"].iter().map(|s| s.to_string()).collect();
        let o = Opts::parse(&args).unwrap();
        assert!(o.check_known(&["version"]).is_err());
    }
}
