# carx-rs status

Rust port of the CarX-Modding toolchain and native loader. Source of truth
for behaviour: the CarX-Modding checkout beside this folder (C UnityDoorstop
fork in `src/Doorstop`, C# `src/MetadataBootstrap`, Python reference tools,
PowerShell `tools/`). No third-party crates: std and Windows system DLLs only.

The full verification record is `.work/parity-report.md` (pass 1, 2a, 3;
untracked).

## What replaces what

| Original | Rust |
|---|---|
| UnityDoorstop C loader (`winhttp.dll`) | `crates/loader` (cdylib, shipped as `winhttp.dll`; the name only makes the game load it, its exports forward to the system DLL) |
| C# `BepInEx.MetadataBootstrap.dll` | native code inside the loader (`managed_boot`, `unity_libs`, `metadata`) — no longer shipped |
| `CarX.Capstone.dll` (Capstone 5.0.9) | `crates/disasm` (`capstone.rs` view over the in-house decoder) — no longer shipped |
| Iced (C# metadata decoding) | `crates/il2cpp` native decoder port over `crates/disasm` |
| PowerShell `tools/*.ps1`, Python CLIs | `xtask` subcommands |

The package's `doorstop_config.ini` targets `BepInEx\core\BepInEx.Unity.IL2CPP.dll`
and sets `[Compatibility] metadata_bootstrap=true`; with that key the loader
runs the metadata bootstrap natively after CoreCLR starts and then calls
BepInEx's `Doorstop.Entrypoint.Start`, as the C# bootstrap did. Without the
key the loader behaves as plain UnityDoorstop for any target.

## Verification (pass 3, plus fixes after it)

- `cargo test --workspace`: 665 tests, all passing (the `carx-hook` binary
  needs an antivirus exclusion for `target\`, see `tools/README.md`).
- Pass-1 rows: 46 MATCH, 6 PARTIAL (log/message text only), 10
  UNVERIFIABLE-HERE, 0 MISMATCH, 0 MISSING.
- Differential evidence: config/argv/paths against Win32 (450 + 3,000 + 65
  cases); runtime metadata path against the original C# with Iced (134 + 166
  cases, byte-identical outputs, evidence and logs); Unity library
  preparation (22 scenarios); HTTP against a local server (18); decoder
  against Capstone: 0 differences on ~3.0M instructions from 7 system DLLs
  and ~4.8M enumerated/fuzzed encodings.
- Release DLL: 87 proxy exports + `DllMain` (`xtask verify-loader-dll`).

## Known differences (intended or unavoidable)

- Not run inside the game here (no game install): live discovery on CarX
  binaries, BepInEx start and `test-release` are unverified end to end.
- An exception thrown by BepInEx's own `Start` is no longer caught by the
  C# wrapper (BepInEx catches its own startup errors).
- Entry-point load failures are all logged as `MissingMethodException`;
  .NET stack traces are absent from the log text.
- Cache fingerprint "Decoder" hashes the loader's own DLL file, because the
  decoder code moved there from `BepInEx.MetadataBootstrap.dll` (the C# hashed
  its own assembly file). The file name plays no part: one cache rebuild after
  upgrading.
- Package ZIPs: DEFLATE bytes (hence ZIP SHA-256) differ from .NET's zlib;
  contents, order and metadata match. Key order of PowerShell-hashtable JSON
  objects was random in the original; xtask uses the script order.
- Where the C has undefined behaviour or crashes (NULL `strlen`, empty
  `GetFullPathNameW` result), the port takes the safe path, documented inline.

## Licensing

- `crates/loader`: LGPL-2.1-only (translation of UnityDoorstop; `NOTICE`, `LICENSE`).
- `crates/disasm`: MIT; carries Capstone BSD-3/LLVM notices for its
  generated validity tables (`NOTICE`, `licenses/`), kept in the package.
- Everything else: MIT (`LICENSE`).
- `licenses/SOURCE-COMPLIANCE.txt` is the Rust-layout LGPL replacement text
  that `xtask package` ships.
