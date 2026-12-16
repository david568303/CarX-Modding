# carx-rs Windows verification kit

This kit checks that the workspace builds on Windows and that the proxy DLL
exports the expected names. It does **not** check runtime behaviour. A passing
run means the build and export table are as expected. It does not mean the
loader works in a game.

Files:

| File | Runs on | Purpose |
|---|---|---|
| `verify-windows.ps1` | Windows, PowerShell 7 | Prerequisites, tests, build, export check |
| `check-pins.sh` | Linux (bash) | Checks SHA-256 pins against repo files. Does not download. |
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
2. **Run the game with a mod.** Install the packaged runtime into a copy of
   the game, start the game, and confirm the loader starts and your mod
   loads. Check the BepInEx log for errors.
3. **Confirm the forwarded WinHTTP calls still work.** The DLL forwards the
   real `winhttp.dll` exports. Only a runtime test can confirm this.

Do this in a copy of the game folder, not the only installation.

## Troubleshooting

- `cargo not on PATH`: open a new terminal after rustup installs, or add
  `%USERPROFILE%\.cargo\bin` to PATH.
- `link.exe` errors at link time: run the script from an **x64 Native Tools
  Command Prompt for VS**, or from a PowerShell started by it.
- `vswhere found no install`: the C++ workload is missing. Re-run the Build
  Tools installer and select "Desktop development with C++".
- Build fails with "offline" or "lock" errors: `Cargo.lock` must be present and
  consistent. Do not delete it.
