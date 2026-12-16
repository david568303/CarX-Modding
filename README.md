# CarX Drift Racing Online 2

**BepInEx 6.0.0-be.791**\
&\
**UnityDoorstop 4.6.0** Rust port

A Rust rewrite of the CarX Drift Racing Online 2 (Steam, Windows x64) loader
and its build tools. It replaces the C UnityDoorstop fork, the C#
metadata bootstrap and the PowerShell/Python tools from the
[`main`](https://github.com/david568303/CarX-Modding/tree/main) branch.
It uses only the Rust standard library and Windows system DLLs, no
third-party crates.

> **Status: experimental, not tested in a real game session yet.** The game
> build of 2026-12-05 breaks the original loader (API discovery stops at
> `il2cpp_method_get_flags`; metadata decoding stops at a section XOR loop).
> This port handles both. On copies of that build's files the API map and the
> metadata cache are now produced. See [STATUS.md](STATUS.md) for what has
> been verified and the known differences.

## What replaces what

| Original (`main`) | Rust |
| --- | --- |
| UnityDoorstop C loader (`winhttp.dll`) | `crates/loader`, built as `winhttp.dll` |
| C# `BepInEx.MetadataBootstrap.dll` | a small generated managed shim (`xtask/src/shim.rs`) plus native code in the loader |
| `CarX.Capstone.dll` (Capstone 5.0.9) | `crates/disasm`, built into the loader; no longer shipped |
| Iced metadata decoding | `crates/il2cpp` |
| PowerShell `tools/*.ps1` and Python tools | `xtask` subcommands |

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
