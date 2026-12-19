//! `xtask`: build, package, test and offline-analysis commands for the
//! CarX-Modding runtime, ported from the PowerShell scripts in
//! `CarX-Modding/tools/` and the Python command-line tools in
//! `CarX-Modding/src/{ApiResolver,MetadataNormalizer}/`.
//!
//! Standard library only (plus the workspace's own crates). External tools
//! are invoked exactly where the scripts invoked them: git, cargo (for the
//! Rust loader that replaces the C build), the installed MSVC/CMake and
//! dotnet SDK for the pinned third-party Dobby, Il2CppInterop Runtime and
//! Common, and BepInEx.Core builds, and Windows PowerShell's `Invoke-WebRequest` for pinned,
//! SHA-256-checked downloads.

#![deny(unsafe_code)]

mod builds;
mod commands;
mod crc32;
mod culture;
mod deflate;
mod json;
mod loader_dll;
#[allow(unsafe_code)]
mod localtime;
mod package;
#[allow(dead_code)] // keeps the Capstone pins of the original scripts on record
mod pinned;
mod pyclis;
mod release_test;
mod sha256;
mod shim;
#[allow(unsafe_code)]
mod shim_host;
mod util;
mod zip;

use std::process::ExitCode;

fn usage() -> &'static str {
    "\
usage: cargo xtask <subcommand> [options]

PowerShell ports (CarX-Modding/tools/*.ps1; --project-root defaults to
$CARX_MODDING_ROOT, else ../CarX-Modding beside this workspace):
  prepare-bepinex       [--archive-only]
  package-licenses
  build                 [--debug-native]
  build-doorstop        [--release]
  build-capstone        (no port: the Rust loader does not use Capstone)
  build-dobby           --build-root <dir> [--source-archive <zip>] [--cmake-path <exe>]
  build-il2cppinterop   --source-zip <upstream v1.6.0 zip> [--build-root <dir>]
  build-bepinex-core    --source-zip <upstream dbc82f0 zip> [--build-root <dir>]
  package               --version <v> --dobby-dll <dll> --il2cpp-runtime-dll <dll>
                        --il2cpp-common-dll <dll> --bepinex-core-dll <dll>
                        [--destination <zip>] [--loader-repository <owner/repo>]
  export-source         --version <v>
  build-release         --version <v> [--destination <zip>] [--reviewed-runtime-zip <zip>]
                        [--loader-repository <owner/repo>]
  test-release          --zip-path <zip> [--game-directory <dir>] [--run-base <dir>]
                        [--reuse-game-copy-from <result.json>] [--timeout-seconds <1-300>]
                        [--strip-debug-directories]

Python CLI ports (same arguments as the scripts):
  normalize-metadata    --game <GameAssembly.dll> --metadata <file> --output <file> [--api-map <file>]
  infer-native-decoder  --game <dll> [--api-map <file>] [--output <json>] [--metadata <file>] [--decoded-dir <dir>]
  discover-api-bindings --unity <UnityPlayer.dll> --game <GameAssembly.dll> [--output <json>]
  prepare-api-map       [--unity <dll>] [--game <dll>] [--output <ini>] [--json <json>]
  recover-api-map       (alias of prepare-api-map, as recover_api_map.py)

Checks:
  verify-zip            --zip <zip>   (manifest and sidecar part of test-release)
  verify-loader-dll     --dll <dll>   (export table of the built loader)
  emit-bootstrap        --out <dll>   (the generated BepInEx.MetadataBootstrap.dll shim)
  shim-host             --dotnet <dir> --target-dir <dir> --assembly <name>
                        (runtime test host: CoreCLR + Doorstop.Entrypoint.Start
                        with a fake loader bootstrap API; see shim_host.rs)
"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match commands::dispatch(&args) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("xtask: error: {e}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn print_usage() {
    print!("{}", usage());
}
