//! Subcommand dispatch and `--flag value` parsing for the PowerShell ports.
//! (The Python ports parse their arguments with `pyclis::parse_args`.)

use crate::builds::{self, DobbyOptions, ReleaseOptions};
use crate::loader_dll;
use crate::package::{self, ExportInputs, PackageInputs};
use crate::pinned;
use crate::pyclis;
use crate::release_test::{self, TestOptions};
use crate::util::Res;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Parsed `--flag value` options. Switches are stored with an empty value.
struct Opts {
    map: HashMap<String, String>,
}

impl Opts {
    fn parse(args: &[String], switches: &[&str]) -> Res<Opts> {
        let mut map = HashMap::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            let key = a.strip_prefix("--").ok_or_else(|| format!("unexpected argument '{a}'"))?;
            if key.is_empty() {
                return Err("empty option name".into());
            }
            if switches.contains(&key) {
                map.insert(key.to_string(), String::new());
                i += 1;
                continue;
            }
            let value = args.get(i + 1).ok_or_else(|| format!("Missing an argument for parameter '{key}'."))?;
            map.insert(key.to_string(), value.clone());
            i += 2;
        }
        Ok(Opts { map })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.map.get(key).map(|s| s.as_str()).filter(|s| !s.is_empty())
    }

    fn has(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    fn req(&self, key: &str) -> Res<&str> {
        self.get(key).ok_or_else(|| format!("missing required option --{key}"))
    }

    fn path(&self, key: &str) -> Option<PathBuf> {
        self.get(key).map(PathBuf::from)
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

/// The carx-rs workspace (Rust loader source), from this crate's location.
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().map(Path::to_path_buf).unwrap_or_default()
}

/// The CarX-Modding checkout the scripts ran in (`Split-Path $PSScriptRoot
/// -Parent`): `--project-root`, else `$CARX_MODDING_ROOT`, else the
/// `CarX-Modding` directory beside the carx-rs workspace.
fn project_root(opts: &Opts) -> PathBuf {
    if let Some(p) = opts.path("project-root") {
        return p;
    }
    if let Some(v) = std::env::var_os("CARX_MODDING_ROOT").filter(|v| !v.is_empty()) {
        return PathBuf::from(v);
    }
    workspace_root().parent().map(|p| p.join("CarX-Modding")).unwrap_or_else(|| PathBuf::from("CarX-Modding"))
}

fn loader_repo(opts: &Opts) -> Res<String> {
    package::loader_repository(&workspace_root(), opts.get("loader-repository"))
}

/// Run a subcommand. Returns the process exit code.
pub fn dispatch(args: &[String]) -> Res<u8> {
    let Some((cmd, rest)) = args.split_first() else {
        crate::print_usage();
        return Err("no subcommand given".into());
    };
    // Python CLI ports parse their own arguments (argparse rules, exit 2).
    match cmd.as_str() {
        "normalize-metadata" => return Ok(pyclis::normalize_metadata_main(rest)),
        "infer-native-decoder" => return Ok(pyclis::infer_native_decoder_main(rest)),
        "discover-api-bindings" => return Ok(pyclis::discover_api_bindings_main(rest)),
        "prepare-api-map" | "recover-api-map" => return Ok(pyclis::prepare_api_map_main(rest)),
        _ => {}
    }
    let switches = ["archive-only", "debug-native", "release", "strip-debug-directories"];
    let opts = Opts::parse(rest, &switches)?;
    match cmd.as_str() {
        "help" | "-h" | "--help" => crate::print_usage(),
        "prepare-bepinex" => {
            opts.check_known(&["project-root", "archive-only"])?;
            let out = package::prepare_bepinex(&project_root(&opts), opts.has("archive-only"))?;
            println!("{}", out.display());
        }
        "package-licenses" => {
            opts.check_known(&["project-root"])?;
            package::cmd_package_licenses(&project_root(&opts))?;
        }
        "build" => {
            opts.check_known(&["project-root", "debug-native"])?;
            builds::build(&project_root(&opts), &workspace_root(), opts.has("debug-native"))?;
        }
        "build-doorstop" => {
            opts.check_known(&["project-root", "release"])?;
            builds::build_doorstop(&project_root(&opts), &workspace_root(), opts.has("release"))?;
        }
        "build-capstone" => {
            return Err("build-capstone has no port: CarX.Capstone.dll was the C loader's x86 decoder. The Rust loader decodes with \
                        carx-disasm, so the runtime no longer builds or ships Capstone."
                .into());
        }
        "build-dobby" => {
            opts.check_known(&["project-root", "build-root", "source-archive", "cmake-path"])?;
            let o = DobbyOptions {
                build_root: PathBuf::from(opts.req("build-root")?),
                source_archive: opts.path("source-archive"),
                cmake_path: opts.path("cmake-path"),
            };
            builds::build_dobby(&project_root(&opts), &o)?;
        }
        "build-il2cppinterop" => {
            opts.check_known(&["project-root", "source-zip", "build-root"])?;
            let source_zip = PathBuf::from(opts.req("source-zip")?);
            builds::build_il2cppinterop(&project_root(&opts), &source_zip, opts.path("build-root").as_deref())?;
        }
        "build-bepinex-core" => {
            opts.check_known(&["project-root", "source-zip", "build-root"])?;
            let source_zip = PathBuf::from(opts.req("source-zip")?);
            builds::build_bepinex_core(&project_root(&opts), &source_zip, opts.path("build-root").as_deref())?;
        }
        "package" => {
            opts.check_known(&[
                "project-root",
                "version",
                "destination",
                "dobby-dll",
                "il2cpp-runtime-dll",
                "il2cpp-common-dll",
                "bepinex-core-dll",
                "loader-repository",
            ])?;
            let report = package::package(&PackageInputs {
                project_root: project_root(&opts),
                loader_root: workspace_root(),
                loader_repository: loader_repo(&opts)?,
                version: opts.req("version")?.to_string(),
                destination: opts.path("destination"),
                dobby_dll: PathBuf::from(opts.req("dobby-dll")?),
                il2cpp_runtime_dll: PathBuf::from(opts.req("il2cpp-runtime-dll")?),
                il2cpp_common_dll: PathBuf::from(opts.req("il2cpp-common-dll")?),
                bepinex_core_dll: PathBuf::from(opts.req("bepinex-core-dll")?),
                bepinex_url: pinned::BEPINEX_URL.into(),
                bepinex_sha256: pinned::BEPINEX_ARCHIVE_SHA256.into(),
            })?;
            builds::print_package_report(&report);
        }
        "export-source" => {
            opts.check_known(&["project-root", "version"])?;
            let out = package::export_source(&ExportInputs {
                project_root: project_root(&opts),
                loader_root: workspace_root(),
                version: opts.req("version")?.to_string(),
            })?;
            println!("{}", out.display());
        }
        "build-release" => {
            opts.check_known(&["project-root", "version", "destination", "reviewed-runtime-zip", "loader-repository"])?;
            let o = ReleaseOptions {
                version: opts.req("version")?.to_string(),
                destination: opts.path("destination"),
                reviewed_runtime_zip: opts.path("reviewed-runtime-zip"),
                loader_repository: loader_repo(&opts)?,
            };
            builds::build_release(&project_root(&opts), &workspace_root(), &o)?;
        }
        "test-release" => {
            opts.check_known(&[
                "project-root", "zip-path", "game-directory", "run-base", "reuse-game-copy-from", "timeout-seconds",
                "strip-debug-directories",
            ])?;
            let timeout = match opts.get("timeout-seconds") {
                Some(t) => t.parse::<u64>().map_err(|_| format!("Cannot convert value \"{t}\" to type \"System.Int32\"."))?,
                None => 300,
            };
            release_test::test_release(
                &project_root(&opts),
                &TestOptions {
                    zip_path: PathBuf::from(opts.req("zip-path")?),
                    game_directory: opts.path("game-directory"),
                    run_base: opts.path("run-base"),
                    reuse_game_copy_from: opts.path("reuse-game-copy-from"),
                    timeout_seconds: timeout,
                    strip_debug_directories: opts.has("strip-debug-directories"),
                },
            )?;
        }
        "verify-zip" => {
            opts.check_known(&["zip"])?;
            let zip = PathBuf::from(opts.req("zip")?);
            let hash = package::verify_zip(&zip)?;
            println!("verify-zip: OK {hash}  {}", zip.display());
        }
        "emit-bootstrap" => {
            opts.check_known(&["out"])?;
            let out = PathBuf::from(opts.req("out")?);
            let bytes = crate::shim::bootstrap_dll();
            std::fs::write(&out, &bytes).map_err(|e| format!("{}: {e}", out.display()))?;
            println!("emit-bootstrap: {} bytes  {}", bytes.len(), out.display());
        }
        "shim-host" => {
            opts.check_known(&["dotnet", "target-dir", "assembly"])?;
            crate::shim_host::run(Path::new(opts.req("dotnet")?), Path::new(opts.req("target-dir")?), opts.req("assembly")?)?;
        }
        "verify-loader-dll" => {
            opts.check_known(&["dll"])?;
            loader_dll::cmd_verify_loader_dll(Path::new(opts.req("dll")?))?;
        }
        other => {
            crate::print_usage();
            return Err(format!("unknown subcommand '{other}'"));
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn option_parsing() {
        let o = Opts::parse(&strings(&["--version", "2.0.0", "--release", "--x", "y"]), &["release"]).unwrap();
        assert_eq!(o.get("version"), Some("2.0.0"));
        assert!(o.has("release"));
        assert_eq!(o.get("x"), Some("y"));
        assert!(Opts::parse(&strings(&["--version"]), &[]).is_err());
    }

    #[test]
    fn build_capstone_explains_removal() {
        let err = dispatch(&strings(&["build-capstone"])).unwrap_err();
        assert!(err.contains("carx-disasm"), "{err}");
    }

    #[test]
    fn build_il2cppinterop_replaces_build_il2cpp_common() {
        let err = dispatch(&strings(&["build-il2cppinterop"])).unwrap_err();
        assert!(err.contains("--source-zip"), "{err}");
        let err = dispatch(&strings(&["build-il2cppinterop", "--runtime-zip", "x"])).unwrap_err();
        assert!(err.contains("--runtime-zip"), "{err}");
        let err = dispatch(&strings(&["build-il2cpp-common", "--source-zip", "x"])).unwrap_err();
        assert!(err.contains("unknown subcommand"), "{err}");
    }

    #[test]
    fn package_requires_the_il2cppinterop_runtime() {
        let err = dispatch(&strings(&["package", "--version", "2.0.0", "--dobby-dll", "d", "--il2cpp-common-dll", "c", "--loader-repository", "o/r"])).unwrap_err();
        assert!(err.contains("--il2cpp-runtime-dll"), "{err}");
    }

    #[test]
    fn package_requires_the_bepinex_core() {
        let err = dispatch(&strings(&[
            "package", "--version", "2.0.0", "--dobby-dll", "d", "--il2cpp-runtime-dll", "r", "--il2cpp-common-dll", "c", "--loader-repository", "o/r",
        ]))
        .unwrap_err();
        assert!(err.contains("--bepinex-core-dll"), "{err}");
    }

    #[test]
    fn build_bepinex_core_requires_a_source_zip() {
        let err = dispatch(&strings(&["build-bepinex-core"])).unwrap_err();
        assert!(err.contains("--source-zip"), "{err}");
        let err = dispatch(&strings(&["build-bepinex-core", "--source-zip", "x", "--archive", "y"])).unwrap_err();
        assert!(err.contains("--archive"), "{err}");
    }

    #[test]
    fn unknown_option_rejected() {
        let err = dispatch(&strings(&["package-licenses", "--bogus", "1"])).unwrap_err();
        assert!(err.contains("--bogus"), "{err}");
    }

    #[test]
    fn python_cli_usage_errors_exit_2() {
        assert_eq!(dispatch(&strings(&["normalize-metadata"])).unwrap(), 2);
        assert_eq!(dispatch(&strings(&["prepare-api-map", "--bogus", "x"])).unwrap(), 2);
    }
}
