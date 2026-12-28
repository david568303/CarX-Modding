# CarX Drift Racing Online 2

**BepInEx 6.0.0-be.793**\
&\
**UnityDoorstop 4.6.0** Rust port

A Rust rewrite of the CarX Drift Racing Online 2 (Steam, Windows x64) loader
and its build tools. It replaces the C UnityDoorstop fork, the C#
metadata bootstrap and the PowerShell/Python tools from the
[`main`](https://github.com/david568303/CarX-Modding/tree/main) branch.
It uses only the Rust standard library and Windows system DLLs, no
third-party crates.

**Supported game versions: stable and alpha.** Release
[2.2.0](https://github.com/david568303/CarX-Modding/releases/tag/v2.2.0) runs
BepInEx on both, from a clean installation:

| Steam branch | Game | Steam build | Tested in the game |
| --- | --- | --- | --- |
| stable (no beta chosen) | 0.22.1 | 27733467 | 2026-12-28 |
| alpha (`alpha-test`) | 0.22.1_alpha | 27735629 | 2026-12-28 |

> **Status: experimental.** Release 2.1.0 does not start BepInEx on this alpha
> build. See [STATUS.md](STATUS.md) for what has been verified and the known
> differences.

## When the game is updated

The loader finds the game's functions and decodes its metadata anew for every
build; nothing about a build is stored in it. What it does not recognize no
longer has to stop it:

- **Metadata.** The game's own decoding code and the contents of the tables are
  read independently. If the two disagree, or the code is not recognized, the
  contents decide: every token, name, literal, count and range has to fit.
- **API map.** About 60 checks confirm that the functions are in their places.
  Up to six may fail, if confirmed functions stand before and after them.

`BepInEx\metadata-bootstrap.log` and `BepInEx\api-refresh.log` say when that
happened. A new Unity version or a new kind of obfuscation can still need a new
release. To see whether this loader supports a build, without starting the game:

```powershell
cargo run --release -p carx-loader --example check_game -- "<game folder>"
```

## What each part rewrites

Every crate is version 0.1.0 of this workspace. The "Rewritten version"
column is the version of the original whose behaviour the crate reproduces.
"CarX-Modding v2.0.2" means the release tag
[v2.0.2](https://github.com/david568303/CarX-Modding/tree/v2.0.2)
(commit `0682acd80a48c72e556264daa4da6566bc2bb9ff`), the package the port was
written and verified against.

| Part | Rewrite of | Rewritten version | Based on (release and commit) |
| --- | --- | --- | --- |
| `crates/loader` (built as `winhttp.dll`) | UnityDoorstop C loader, CarX fork: proxy exports, `il2cpp_init` hook, CoreCLR start, config, API-map discovery | UnityDoorstop **4.6.0** (`4.6.0-CarX-compatibility`, same version resource as the C build) | Upstream [NeighTools/UnityDoorstop v4.6.0](https://github.com/NeighTools/UnityDoorstop/tree/v4.6.0) `1c3ece1f1e6c20f4aa74d5402baabf8a0098d282`; CarX fork [david568303/UnityDoorstop](https://github.com/david568303/UnityDoorstop) `26b780840019c2b36cee93158688ab423ffd8887` (shipped in CarX-Modding v2.0.2; later fork commits up to `774b6f8` change only the README) |
| `crates/loader` (`managed_boot`, `metadata`, `unity_libs`) and the generated shim `xtask/src/shim.rs` (shipped as `BepInEx.MetadataBootstrap.dll`) | C# `BepInEx.MetadataBootstrap.dll` (`src/MetadataBootstrap`): `Entrypoint.Start`, `Bootstrap.Prepare`, `UnityBaseLibraries` | MetadataBootstrap **1.0.0** (`1.0.0+0682acd`), on the game's .NET 6.0.7 | CarX-Modding v2.0.2, `0682acd` |
| `crates/il2cpp` | C# `MetadataNormalizer.cs` and `NativeMetadataDecoder.cs` (runtime path); Python `src/MetadataNormalizer` tools (`native.rs`, offline) | MetadataBootstrap **1.0.0**; Python tools of v2.0.2 (capstone 5.0.6, pefile 2024.8.26) | CarX-Modding v2.0.2, `0682acd` |
| `crates/disasm` | Capstone x86-64 decoding as used through `CarX.Capstone.dll`; Python `src/ApiResolver` | Capstone **5.0.9** with the CarX `X86_immediate_size` fix | [capstone-engine/capstone 5.0.9](https://github.com/capstone-engine/capstone/tree/5.0.9) `022575848782a4801fd150fdbc927effcbca0864`; ApiResolver from CarX-Modding v2.0.2, `0682acd` |
| `crates/pe` | PE reading with System.Reflection.Metadata `PEReader` semantics (used by the metadata decoder) | System.Reflection.Metadata **6.0** (.NET 6.0.7) | .NET 6.0.7 as shipped in the game's `dotnet` folder |
| `crates/inflate` | DEFLATE decoding for Unity base-library archives and pinned archives | RFC 1951, checked against .NET 6.0.7 `ZipArchive` | Own implementation (no line-by-line source) |
| `crates/hook` | Nothing; an in-house x86-64 hook planner, not used by the loader | — | Own implementation |
| `xtask` | PowerShell `tools/*.ps1` and the Python command-line tools in `src/ApiResolver` and `src/MetadataNormalizer` | CarX-Modding **v2.0.2** tools, plus the Il2CppInterop 1.6.0 and BepInEx.Core builds of `main` [`2b2144b`](https://github.com/david568303/CarX-Modding/commit/2b2144b2 | CarX-Modding v2.0.2, `0682acd`; `xtask/src/deflate.rs` is a line-by-line port of [zlib-ng 2.2.5](https://github.com/zlib-ng/zlib-ng/tree/2.2.5) (the compressor .NET 10 `ZipArchive` uses) |

Not rewritten, shipped as built by the `main` pipeline:

| Component | Version | Based on (release and commit) |
| --- | --- | --- |
| BepInEx | **6.0.0-be.793** (official bleeding-edge build) | [BepInEx/BepInEx](https://github.com/BepInEx/BepInEx/tree/dbc82f05b8ea34833de5b6a723eb60dd8398e0b1) `dbc82f05b8ea34833de5b6a723eb60dd8398e0b1` |
| BepInEx.Core | **6.0.0-be.793, modified** (`6.0.0-be.793+dbc82f05.carx`): reverts a plugin's Harmony patches when its `Load` fails | BepInEx/BepInEx `dbc82f05` plus the CarX change; source in `main` `src/BepInEx` |
| Il2CppInterop.Runtime and .Common | **1.6.0, modified** (`1.6.0+d4535df.carx`) | [BepInEx/Il2CppInterop v1.6.0](https://github.com/BepInEx/Il2CppInterop/tree/v1.6.0) `d4535df0840963916a6bd2df2d935453e035b9eb`, plus `06f1b3e` (#301) and `0d422e3` (#290) and the CarX hook fixes for Unity 6000.3; source in `main` `src/Il2CppInterop` |
| Il2CppInterop.Generator and .HarmonySupport | **1.5.3** (from BepInEx be.793, unchanged since be.791) | BepInEx/Il2CppInterop v1.5.3 `dbda1cb353b0f4253345dc45136d170b9e50a5a0` |
| Dobby (`dobby.dll`) | **1.0.5** | [BepInEx/Dobby](https://github.com/BepInEx/Dobby/tree/888d971214900374edbca6206fad6ded8a2c1311) `888d971214900374edbca6206fad6ded8a2c1311` |

## Layout

- `crates/loader`: the loader DLL (UnityDoorstop translation, API discovery, metadata bootstrap).
- `crates/disasm`: x86-64 instruction decoder and offline API-map analysis (port of `src/ApiResolver`).
- `crates/il2cpp`: IL2CPP metadata decoding and normalization.
- `crates/pe`: PE file reading (headers, imports, exports, unwind data).
- `crates/inflate`: DEFLATE decompression.
- `crates/hook`: function hooking.
- `xtask`: build, package, release-test and analysis commands.
- `tools`: Windows verification script and pin checks; see [tools/README.md](tools/README.md).

## Build and test

On Windows with Rust (MSVC toolchain) and the Visual Studio C++ build tools:

```powershell
cargo test --workspace
cargo run -p xtask -- build-doorstop --release
```

[tools/README.md](tools/README.md) covers the prerequisites, the verification
script and every `xtask` command. Release packaging (`xtask package` and
`export-source`) still reads licenses and notices from a CarX-Modding checkout
with the older layout (Doorstop as a submodule) beside this workspace, so it
does not work from this branch alone yet.

## Licensing

Original code is offered under the [MIT license](LICENSE). `crates/loader` is
a translation of UnityDoorstop and is distributed under LGPL-2.1-only; see
[its NOTICE](crates/loader/NOTICE). `crates/disasm` keeps Capstone's notices
for its generated tables, and `xtask` keeps zlib-ng's notice for its DEFLATE
port. See [licenses/SOURCE-COMPLIANCE.txt](licenses/SOURCE-COMPLIANCE.txt).
This project is unofficial and grants no rights in CarX, Unity or BepInEx names.
