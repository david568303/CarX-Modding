# carx-rs Windows verification kit and release tooling

This kit checks that the workspace builds on Windows and that the proxy DLL
exports the expected names. It does **not** check runtime behaviour. A passing
run means the build and export table are as expected. It does not mean the
loader works in a game.

Building, packaging and testing a release is done by `xtask` (section 7),
the Rust port of the CarX-Modding PowerShell and Python tools.

Files:

| File | Runs on | Purpose |
|---|---|---|
| `verify-windows.ps1` | Windows, PowerShell 7 | Prerequisites, tests, build, export check |
| `check-pins.sh` | Linux (bash) | Checks SHA-256 pins against repo files. Does not download. |
| `../xtask` | Windows | Build, package, release test and analysis commands (section 7) |
| `README.md` | - | This file |

The script downloads nothing. Cargo runs with `--locked --offline`, and it
writes only under `target\` (logs in `target\verify-windows\`).

## 1. Install the prerequisites

### 1a. Rust (rustup)

1. Go to <https://rustup.rs> and run `rustup-init.exe` with the default
   options (stable toolchain, MSVC host).
2. Open a new terminal and confirm:

   ```powershell
   cargo --version
   rustup --version
   ```

3. Add the target (this is a manual step; the script does not do it):

   ```powershell
   rustup target add x86_64-pc-windows-msvc
   ```

### 1b. Visual Studio Build Tools with C++

1. Download "Build Tools for Visual Studio" from
   <https://visualstudio.microsoft.com/downloads/>.
2. In the installer, select the workload **Desktop development with C++**.
   It must include the MSVC x64/x86 build tools and a Windows SDK.
3. Finish the install. The script finds it through `vswhere.exe`.

### 1c. PowerShell 7

Run the script with `pwsh` (PowerShell 7), not Windows PowerShell 5.1.
Install it with `winget install Microsoft.PowerShell` if needed.

## 2. Get the source

Use the `carx-rs` folder you were given. The script expects this layout:

```
carx-rs\
  Cargo.toml  Cargo.lock
  crates\loader\src\proxy_names.rs
  tools\verify-windows.ps1
```

## 3. Run the verification

From the `carx-rs` folder:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tools\verify-windows.ps1
```

Options:

- `-SkipTests`: skip `cargo test --workspace` and only build and check exports.
- `-Target <triple>`: use a different target (default `x86_64-pc-windows-msvc`).
- `-PackageZip <zip>`: also check a release ZIP made by `xtask package`
  (`xtask verify-zip`, and the Rust-loader layout described in section 7).

The first build can take several minutes.

## 4. Reading the output

The script prints one line per check, then a summary table and a `RESULT`
line. Exit codes:

| Exit | Meaning |
|---|---|
| `0` | All checks PASS. Build and export checks only. |
| `1` | A check FAILED: tests, build, or exports. See the `Detail` column and the logs. |
| `2` | A prerequisite is missing (cargo, rustup target, or link.exe). Nothing was built. |

Checks:

- **cargo** / **rustup target** / **MSVC link.exe**: prerequisites.
- **cargo test --workspace**: all workspace tests pass. Log: `target\verify-windows\test.log`.
- **cargo build carx-loader**: release build for the MSVC target. Log: `target\verify-windows\build.log`.
- **DLL produced**: `target\x86_64-pc-windows-msvc\release\carx_loader.dll` exists (or `winhttp.dll`).
- **PROXY_NAMES source**: 87 names parsed from `proxy_names.rs`, matching `PROXY_COUNT`, no duplicates.
- **DLL machine**: the DLL is x86-64.
- **DLL exports == PROXY_NAMES**: the DLL's named exports match `PROXY_NAMES`, plus the allowed extras listed in the next section. Missing names, unexpected extra names, unnamed (ordinal-only) exports, and duplicates all FAIL. Exports are read with `dumpbin /exports` if present (Visual Studio), otherwise with a built-in PE reader.
- **export reader cross-check** (WARN): `dumpbin` and the built-in reader disagree.
- **xtask verify-zip** / **package layout** (only with `-PackageZip`): the ZIP's
  manifest, hashes and sidecar agree; `winhttp.dll` is present;
  `BepInEx.MetadataBootstrap.dll` and `CarX.Capstone.dll` are absent; and
  `doorstop_config.ini` targets `BepInEx\core\BepInEx.Unity.IL2CPP.dll`.

### Expected extra export: `DllMain`

`DllMain` is the only export allowed outside `PROXY_NAMES`. It is the Rust
entry point in `crates\loader\src\ffi\entry.rs` (`#[unsafe(no_mangle)] pub
extern "system" fn DllMain`). It is not a proxy, so it is not in
`crates\loader\src\ffi\dll.def` or `PROXY_NAMES`.

- **Expected:** `DllMain` appears as a named export of the built DLL. rustc
  exports `#[no_mangle] pub extern` functions from a cdylib, and `dll.def`
  does not list it. The PASS line then reads `allowed extra: DllMain`.
- **Also accepted:** if `DllMain` is absent from the export table, the check
  still passes. The Windows loader calls the PE entry point, not a named
  export, so its absence does not break the DLL.
- **Not expected:** any other extra export still FAILS. The allowed list is
  `$AllowedExtraExports` at the top of `verify-windows.ps1`. Do not add a
  name there without documenting it here.

This expectation is from reading the source. It has not been confirmed with
`dumpbin /exports` on a built DLL. Only that run can confirm it. The script
reports what the DLL actually contains.

## 5. Checking the pinned inputs (optional, on Linux)

```bash
bash tools/check-pins.sh
```

It checks the SHA-256 pins in `xtask/src/pinned.rs` against files present in
the repository.

- `MATCH`: the file exists and its hash matches the pin.
- `MISMATCH`: the file exists and its hash differs. Exit 1.
- `ABSENT`: the file is not in the repository. It was not downloaded or checked.
- `NOPATH`: the pin has no repository path recorded.
- `RESULT: INCONCLUSIVE`: no pinned file was present, so nothing was verified.

## 6. What the Windows script does NOT verify

The script does not check the following. Each needs a separate manual check.

- **Runtime hooking.** The IAT hooks (`GetProcAddress` detour, `CreateFile` and
  `GetCommandLine` hooks) and the `DllMain` startup order are not run. The
  script only checks that the DLL builds and its export table matches.
- **The game.** Nothing starts the game, loads the loader into it, or runs a mod.
- **The CoreCLR path.** The `coreclr.dll` `GetProcAddress` resolver is not
  tested, and the script does not exercise any CoreCLR code path.
- **The alias map.** The API alias map is not checked.

The rest of this section gives the manual checks for these items.

The script verifies build and export table only. You must check these yourself:

1. **Load the DLL in a test process.** Copy the built DLL into a scratch
   folder, load it in a small test program (for example a PowerShell
   `[System.Runtime.InteropServices.NativeLibrary]::Load(...)`) and confirm
   it loads without error. Do this outside the game.
2. **Run the game with a mod.** `cargo run -p xtask -- test-release --zip-path <zip>
   --game-directory <game>` does this in an isolated copy (section 7). Or install
   the packaged runtime into a copy of the game, start the game, and confirm the
   loader starts and your mod loads. Check the BepInEx log for errors.
3. **Confirm the forwarded WinHTTP calls still work.** The DLL forwards the
   real `winhttp.dll` exports. Only a runtime test can confirm this.

Do this in a copy of the game folder, not the only installation.

## 7. Release tooling (`xtask`)

`xtask` reproduces the CarX-Modding scripts with the Rust loader in place of
the C loader and the C# metadata bootstrap. It uses the standard library and
this workspace's crates only. External programs are run where the scripts ran
them: `git`, `cargo` (Rust loader), the installed MSVC/CMake (Dobby) and dotnet
SDK (Il2CppInterop Runtime and Common, BepInEx.Core), and Windows PowerShell's
`Invoke-WebRequest` for the pinned downloads, which are SHA-256 checked before
use. `build-bepinex-core` also reads the built DLL's assembly identity through
Windows PowerShell, as the script does in process.

Run it as `cargo run -p xtask -- <subcommand> [options]`. Script parameters
become `--kebab-case` options (`-Version` is `--version`, `-ArchiveOnly` is
`--archive-only`). The CarX-Modding checkout is the project root, as
`Split-Path $PSScriptRoot -Parent` was: `--project-root`, else
`$CARX_MODDING_ROOT`, else `..\CarX-Modding` beside this workspace. All
`.work\` and `release\` paths are under it, exactly as in the scripts.

| Original | xtask | Notes |
|---|---|---|
| `prepare-bepinex.ps1 [-ArchiveOnly]` | `prepare-bepinex [--archive-only]` | Downloads when absent, checks the pin, `Expand-Archive -Force` into `.work\vendor\BepInEx`. |
| `build-doorstop.ps1 [-Release]` | `build-doorstop [--release]` | `cargo build -p carx-loader --release` (`--features verbose` without `--release`, as `/DVERBOSE=1`); stages `winhttp.dll`, `.doorstop_version`, `build-result.json` in `.work\build\doorstop-x64`. |
| `build.ps1 [-DebugNative]` | `build [--debug-native]` | prepare-bepinex, then build-doorstop. No MetadataBootstrap build. |
| `build-capstone.ps1` | none | `CarX.Capstone.dll` was the C loader's decoder; the Rust loader uses `carx-disasm`. |
| `build-dobby.ps1` | `build-dobby --build-root <dir> [--source-archive] [--cmake-path]` | Same pins, CMake arguments, MSVC environment (VsDevCmd `-arch=x64 -host_arch=x64`) and `build-provenance.json`. |
| `build-il2cppinterop.ps1` (CarX-Modding `main`; replaced `build-il2cpp-common.ps1`) | `build-il2cppinterop --source-zip <zip> [--build-root]` | The script builds the committed `src/Il2CppInterop` (Il2CppInterop v1.6.0 `d4535df` with upstream #301 and #290 and the CarX changes). xtask takes the upstream v1.6.0 archive (`build-release` downloads it), checks its 269 files against a content pin, lays the CarX files of `xtask/il2cppinterop-carx` over it, and refuses any tree that differs from that `src/Il2CppInterop`. Then the same checks, dotnet arguments, `<BuildRoot>\Il2CppInterop` layout and `build-record.json` outputs; the Runtime and Common DLLs are byte-identical to the script's. |
| `build-bepinex-core.ps1` (CarX-Modding `main`) | `build-bepinex-core --source-zip <zip> [--build-root]` | The script builds `BepInEx.Core` (netstandard2.0) from the committed `src/BepInEx` (BepInEx 6.0.0-be.793, `dbc82f0`, with the CarX change that reverts the Harmony patches of a plugin whose `Load` throws). xtask takes the upstream `dbc82f0` archive (`build-release` downloads it), checks its 166 files against a content pin, lays the CarX files of `xtask/bepinex-carx` over it, and refuses any tree that differs from that `src/BepInEx`. Then the same checks, dotnet arguments (`VersionSuffix` `be.793`, `SourceRevisionId` `<commit>.carx`), `<BuildRoot>\BepInEx` layout, identity check (assembly version 6.0.0.0 as the official Core, informational version `6.0.0-be.793+<commit>.carx`) and `build-record.json` outputs; the DLL is byte-identical to the script's. |
| `package.ps1` | `package --version --dobby-dll --il2cpp-runtime-dll --il2cpp-common-dll --bepinex-core-dll [--destination] [--loader-repository]` | See the layout below. |
| `package-licenses.ps1` | `package-licenses` | Lists the license files in package order. |
| `export-source.ps1` | `export-source --version` | Also exports this workspace under `carx-rs/`. |
| `build-release.ps1` | `build-release --version [--destination] [--reviewed-runtime-zip] [--loader-repository]` | `-CapstoneIncludeDir` is gone with Capstone. Il2CppInterop Runtime and Common and BepInEx.Core are always built, also with a reviewed runtime ZIP. |
| `test-release.ps1` | `test-release --zip-path [--game-directory] [--run-base] [--reuse-game-copy-from] [--timeout-seconds] [--strip-debug-directories]` | Needs the game and `.work\build\VerificationPlugin\...\CarX.BepInEx.Verification.dll`; fails with the script's messages without them. |
| `normalize_metadata.py` | `normalize-metadata` | Same arguments, outputs and messages. |
| `infer_native_decoder.py` | `infer-native-decoder` | |
| `discover_api_bindings.py` | `discover-api-bindings` | |
| `prepare_api_map.py`, `recover_api_map.py` | `prepare-api-map`, `recover-api-map` | `canonical_api_schema.py` has no CLI. |

### Runtime package layout

Everything the original package shipped, except:

- `winhttp.dll` is `carx_loader.dll` from `crates\loader`.
- The official BepInEx archive is 6.0.0-be.793 (`dbc82f0`), as in
  CarX-Modding `main`. `BepInEx\core\BepInEx.Core.dll` is the build from
  `build-bepinex-core`; every other BepInEx file is the official be.793 file.
  The BepInEx notice and corresponding source in `LICENSES` get the values of
  CarX-Modding `main`'s licenses/manifest.json, also with an older checkout.
- `BepInEx\core\Il2CppInterop.Runtime.dll` and `Il2CppInterop.Common.dll` are
  the 1.6.0 builds from `build-il2cppinterop`, as in CarX-Modding `main`;
  Generator and HarmonySupport stay the official be.793 1.5.3 files. The
  Il2CppInterop notice in `LICENSES` gets the version, URL and upstream of
  CarX-Modding `main`'s licenses/manifest.json, also with an older checkout.
- `BepInEx\core\BepInEx.MetadataBootstrap.dll` is not shipped: the loader runs
  the metadata step natively. `doorstop_config.ini` is byte-for-byte the
  original except `target_assembly=BepInEx\core\BepInEx.Unity.IL2CPP.dll`.
- `BepInEx\core\CarX.Capstone.dll` is not shipped, and the two Capstone native
  notices (`Capstone-BSD-3-Clause.txt`, `Capstone-LLVM.txt`) leave `LICENSES`
  and its manifest copy.
- `LICENSES` and the package manifest list the Rust loader source (this
  repository at its packaged commit) as a corresponding source. Its GitHub
  `owner/repo` comes from `--loader-repository` or the `origin` remote. The
  UnityDoorstop notices stay: the Rust loader is a port of that LGPL code.

### Byte-level fidelity with the PowerShell output

The original scripts run under PowerShell 7 on .NET 10, whose
`System.IO.Compression` bundles zlib-ng 2.2.5. `xtask/src/deflate.rs` is a
translation of that compressor (level 6, `deflate_medium`, windowBits -15,
memLevel 8) together with the exact `deflate()` call sequence of .NET's
`DeflateStream` (8 KiB output buffer; input as `Stream.CopyTo` or
`StreamWriter` delivers it). The ZIP header layout (.NET `ZipArchive`), member
order (`Sort-Object FullName`, ICU culture order), timestamps, CRLF line endings
from `Set-Content`, and Newtonsoft JSON layout are reproduced as well. Checked
against .NET 10.0.14: 719 deflate streams (empty to 3 MB, random, repetitive,
text, System32 DLLs, fuzzed) and two whole archives (a 229-file runtime staged
from the real BepInEx archive, and an export-source archive with
SOURCE-REVISION.json) are byte-identical, so the ZIPs and their `.sha256`
sidecars match for the same inputs and timestamps. (.NET 8 used zlib 1.2.13
and compresses differently; PowerShell 7.4 on .NET 8 is not the target.)

What still cannot be identical:

- Key order of objects built from unordered PowerShell hashtables
  (`sourceRevision`, `doorstopRevision`, `correspondingSources` entries,
  SOURCE-REVISION.json): .NET randomizes it per process, so the original has
  no fixed order. `xtask` writes the order of the script source.
- Timestamps that are "now" (`CreateEntry` directory entries,
  SOURCE-REVISION.json, generated files) naturally differ between runs, as they
  did between two runs of the scripts.
## Troubleshooting

- `cargo not on PATH`: open a new terminal after rustup installs, or add
  `%USERPROFILE%\.cargo\bin` to PATH.
- `link.exe` errors at link time: run the script from an **x64 Native Tools
  Command Prompt for VS**, or from a PowerShell started by it.
- `vswhere found no install`: the C++ workload is missing. Re-run the Build
  Tools installer and select "Desktop development with C++".
- Build fails with "offline" or "lock" errors: `Cargo.lock` must be present and
  consistent. Do not delete it.
