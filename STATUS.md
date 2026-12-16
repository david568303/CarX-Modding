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
| C# `BepInEx.MetadataBootstrap.dll` | a generated managed shim of the same name (`xtask/src/shim.rs`, 5.5 KB, emitted by our own Rust code) for the managed steps of `Entrypoint.Start`, plus native code inside the loader (`managed_boot`, `unity_libs`, `metadata`) for `FromEnvironment` through `Bootstrap.Prepare` |
| `CarX.Capstone.dll` (Capstone 5.0.9) | `crates/disasm` (`capstone.rs` view over the in-house decoder) — no longer shipped |
| Iced (C# metadata decoding) | `crates/il2cpp` native decoder port over `crates/disasm` |
| PowerShell `tools/*.ps1`, Python CLIs | `xtask` subcommands |

The package's `doorstop_config.ini` is package.ps1's, byte for byte: it targets
`BepInEx\core\BepInEx.MetadataBootstrap.dll`. The loader is plain
UnityDoorstop for every target (the C flow); its one addition is the CoreCLR
property `CARX_BOOTSTRAP_API`, the address of its bootstrap function. The
generated `BepInEx.MetadataBootstrap.dll` has the original's `Doorstop.Entrypoint.Start`
and `BepInEx.MetadataBootstrap.Bootstrap.Log` (same names, parameters and
catch), calls that function for `BootstrapContext.FromEnvironment` through
`Bootstrap.Prepare` (which logs its own failures), and then does
`Assembly.LoadFrom`, `GetType`, `GetMethod` and `Invoke` of BepInEx in
managed code inside the original's `try`/`catch`. The Iced
`Assembly.LoadFrom` of `Bootstrap.RunDecoder` is also real managed code (an
`[UnmanagedCallersOnly]` callback the shim passes to the loader).

Runtime test (not part of `cargo test`; needs a copy of the game's `dotnet`
and `BepInEx\core`): `cargo run -p xtask -- shim-host --dotnet <copy>\dotnet
--target-dir <fixture>\BepInEx\core --assembly BepInEx.MetadataBootstrap`
hosts CoreCLR with a fake bootstrap API (see `xtask/src/shim_host.rs`);
`.work/verify-d/shim_drive.py` runs the original DLL and the shim on the same
fixtures and compares logs, stdout, stderr and exit codes. On .NET 6.0.7, 10
BepInEx scenarios (start, `Start` throwing, `Start(int)`+`Start()`, `int Start()`,
assembly name ≠ file name, missing type, missing method, missing dependency,
corrupt DLL, missing DLL) are byte-identical including stack frames, and 5
corrupt `Iced.dll` files give the original's failure entry byte for byte.

## Verification (passes 1-5)

- `cargo test --workspace`: about 675 tests, all passing (the `carx-hook`
  binary may need an antivirus exclusion for `target\`, see `tools/README.md`).
- Differential evidence against the originals:
  - config/argv/paths against Win32 (450 + 3,000 + 65 cases);
  - metadata path against the original C# with Iced (134 + 166 cases);
  - ZIP/PE/metadata validation messages (529 + 21,000 fuzz cases, 0 differences);
  - HTTP, including environment-variable proxies, against the original
    `Download` hosted on BepInEx's own .NET 6.0.7;
  - decoder against Capstone: 0 differences on ~3.0M instructions and ~4.8M
    enumerated/fuzzed encodings;
  - package and source ZIPs byte-identical to .NET 10 `ZipArchive` (zlib-ng
    2.2.5 port; 719 streams and 2 full archives).
- Real game (pass 5; copies of the installed CarX build of 2026-12-05,
  nothing written to the game folder):
  - the original C discovery (rebuilt with MSVC against the game's
    `CarX.Capstone.dll`) and the Rust port produce byte-identical results;
  - the original C# `Bootstrap.Prepare`, on the game's .NET 6.0.7, and the
    Rust `metadata::prepare` produce byte-identical outputs, cache files,
    `BepInEx.cfg` and log lines;
  - Unity library selection offline matches (531/531 archive validations on
    .NET 6, .NET 8 and Rust).
- Release DLL: 87 proxy exports + `DllMain`; imports KERNEL32 and SHELL32
  like the original, plus Rust-std OS built-ins (`ntdll`, `bcryptprimitives`,
  `api-ms-win-core-synch`) that `UnityPlayer.dll` already loads. No Visual C++
  runtime (static CRT; `xtask verify-loader-dll` rejects it).

## Current game build

On the CarX build installed on 2026-12-05 the **original** toolchain fails:
- API-map discovery stops at `il2cpp_method_get_flags`;
- metadata inference stops at "Unknown section XOR expression at RVA 0xc76989.".

The port fails at the same points with the same messages, so neither starts
BepInEx on this build. Making it work needs new discovery/decoder logic, which
is a change to the original algorithms, not part of the port.

## Known differences (intended or unavoidable)

- `coreclr_initialize` gets a second property, `CARX_BOOTSTRAP_API`, next to
  UnityDoorstop's `APP_PATHS`. An old `[Compatibility] metadata_bootstrap`
  key is ignored, as C ignores unknown keys.
- Failures in the natively ported steps (`FromEnvironment` through
  `Bootstrap.Prepare`) are logged without the original's .NET stack frames;
  the exception type, message, `File name` and inner exception are the
  original's. A failed Iced `Assembly.LoadFrom` is the exception: its frames
  come from the real managed call plus the original's fixed
  `RunDecoder`/`Prepare`/`Start` frames, byte-identical.
- The generated `BepInEx.MetadataBootstrap.dll` contains only the members
  above (no version resource, no other types); nothing reads them.
- Cache fingerprint "Decoder" hashes the loader's own DLL file, because the
  decoder code moved there from `BepInEx.MetadataBootstrap.dll` (the C# hashed
  its own assembly file). The file name plays no part: one cache rebuild after
  upgrading.
- Downloads use Windows WinHTTP instead of .NET's sockets, so the loader stays
  free of third-party code: WinHTTP never proxies loopback targets, retries a
  failed TLS handshake once on the wire, and the Windows IE/PAC proxy path is
  only unit-tested.
- Package ZIPs match .NET 10 (PowerShell 7.6) byte for byte, not .NET 8
  (PowerShell 7.4). Key order of PowerShell-hashtable JSON objects was random
  in the original; xtask uses the script order.
- Python CLI ports (`xtask discover-api-bindings`, `prepare-api-map`,
  `infer-native-decoder`, `normalize-metadata`): stdout, files and exit codes
  byte-identical to the scripts (144 comparisons); where a script dies with an
  uncaught exception, xtask prints only the traceback's last line.
- Where the C has undefined behaviour or crashes (NULL `strlen`, empty
  `GetFullPathNameW` result), the port takes the safe path, documented inline.

## Licensing

- `crates/loader`: LGPL-2.1-only (translation of UnityDoorstop; `NOTICE`, `LICENSE`).
- `crates/disasm`: MIT; carries Capstone BSD-3/LLVM notices for its
  generated validity tables (`NOTICE`, `licenses/`), kept in the package.
- Everything else: MIT (`LICENSE`).
- `licenses/SOURCE-COMPLIANCE.txt` is the Rust-layout LGPL replacement text
  that `xtask package` ships.
