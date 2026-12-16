//! `xtask`: build, package, and test orchestration for the CarX-Modding
//! runtime. Ported from the PowerShell scripts in `CarX-Modding/tools/`.
//!
//! Standard library only. No network access: every download in the original
//! scripts is replaced by a local archive path that is checked against a
//! pinned SHA-256 value implemented in `sha256.rs`.
//!
//! Steps that need third-party native or .NET toolchains (Dobby, Capstone,
//! Il2CppInterop.Common, the Doorstop MSVC build, the MetadataBootstrap
//! dotnet build, and the Windows game launch) are reported as
//! `not ported:` and are never silently skipped.

#![forbid(unsafe_code)]

mod commands;
mod crc32;
mod inflate;
mod json;
mod normalize;
mod loader_dll;
mod package;
mod pinned;
mod sha256;
mod zip;

use std::process::ExitCode;

fn usage() -> &'static str {
    "\
usage: cargo xtask <subcommand> [options]

Subcommands:
  help                     Show this message
  list                     List subcommands and their port status
  prepare-bepinex          Verify the pinned official BepInEx archive
                           (--archive <path>)
  package-licenses         Check and list license files for the runtime
                           (--project-root <dir>)
  verify-loader-dll        Check a Rust-built winhttp.dll's exports against
                           PROXY_NAMES (+ DllMain only) (--dll <path>)
  package                  Assemble the runtime ZIP (--version, --destination,
                           --project-root <dir>, --archive <path>,
                           --doorstop-dir <dir>, --loader-dll <path>,
                           --il2cpp-common-dll <path>, --dobby-dll <path>,
                           --capstone-dll <path>, --metadata-bootstrap-dll <path>)
  export-source            Write the source ZIP (--version, --project-root,
                           --submodule-root)
  normalize-metadata       Normalize an encrypted global-metadata.dat offline
                           (--metadata <file> --output <file> [--version 38|39]).
                           Native-json input is NOT supported. Writes <output>.evidence.txt
  verify-zip               Check a release ZIP against its package manifest
                           and SHA-256 sidecar (--zip <path>)
  build-release            Orchestrate the release; reports unported steps
                           (--version, --reviewed-runtime-zip, --capstone-include-dir)
  build                    Not ported (needs MSVC/dotnet): reports and exits
  build-doorstop           Not ported (needs MSVC): reports and exits
  build-dobby              Not ported (third-party C++ via MSVC): reports and exits
  build-capstone           Not ported (third-party C via MSVC): reports and exits
  build-il2cpp-common      Not ported (third-party .NET build): reports and exits
  test-release             Not ported (launches the Windows game): reports and exits
"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match commands::dispatch(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: error: {e}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn print_usage() {
    print!("{}", usage());
}
