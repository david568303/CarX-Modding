# CarX Drift Racing Online 2

**BepInEx 6.0.0-be.791** Fork\
&\
**UnityDoorstop 4.6.0** Fork

Loader compatibility fixes for **CarX Drift Racing Online 2 (Steam, Windows x64)**.
Includes the loader, compatibility tools, and build and test sources.

## Downloads

Download installable ZIPs from [Releases](https://github.com/david568303/CarX-Modding/releases).
Extract the loader ZIP beside `CarX Drift Racing Online 2.exe`, then launch through Steam.
The first start can take several minutes to generate interop assemblies.

If the Unity library server has not published the game's engine patch yet,
startup selects the closest available earlier patch in the same Unity branch.
Downloads are validated before BepInEx starts generating bindings. Later starts
check for the exact patch again. Custom library sources remain configurable.
The loader discovers native API aliases and normalizes supported metadata for
BepInEx 6 Unity IL2CPP x64. Setup requires only the game and the ZIP.
Install compatible plugins in `BepInEx/plugins`.
The release also provides a complete source ZIP, licenses and SHA-256 checksums.

## Sources

This repository holds the complete source of everything in the runtime ZIP,
with every modification committed in place:

| Path | Component | Based on | Changes |
| --- | --- | --- | --- |
| `src/Doorstop` | UnityDoorstop 4.6.0 fork | [NeighTools/UnityDoorstop 1c3ece1](https://github.com/NeighTools/UnityDoorstop/commit/1c3ece1f1e6c20f4aa74d5402baabf8a0098d282) | Native IL2CPP API discovery; see [COMPATIBILITY.md](src/Doorstop/COMPATIBILITY.md) |
| `src/BepInEx` | BepInEx 6.0.0-be.791 | [BepInEx/BepInEx b782da4](https://github.com/BepInEx/BepInEx/tree/b782da4ac54e1072d2857f4a2f77c80c3ef08005) | None; the official be.791 core files are shipped |
| `src/Il2CppInterop` | Il2CppInterop 1.5.3 | [BepInEx/Il2CppInterop dbda1cb](https://github.com/BepInEx/Il2CppInterop/tree/dbda1cb353b0f4253345dc45136d170b9e50a5a0) | `global.json` SDK roll-forward only |
| `src/Dobby` | Dobby 1.0.5 | [BepInEx/Dobby 888d971](https://github.com/BepInEx/Dobby/tree/888d971214900374edbca6206fad6ded8a2c1311) | Windows version resource and compiler protections |
| `src/Capstone` | Capstone 5.0.9 | [capstone-engine/capstone 0225758](https://github.com/capstone-engine/capstone/tree/022575848782a4801fd150fdbc927effcbca0864) | Encoding-size initialization fix, version resource and compiler protections |
| `src/MetadataBootstrap` | Metadata bootstrap | Original | — |

`src/Doorstop` was merged from the
[UnityDoorstop fork](https://github.com/david568303/UnityDoorstop) with its full commit
history. Each other upstream source was added unchanged in its own commit, and
the modifications follow in a separate commit, so `git log -- src/<component>`
shows exactly what changed. GitHub's automatic source ZIP contains everything.

## Build

```powershell
git clone https://github.com/david568303/CarX-Modding.git
cd CarX-Modding
.\tools\build-release.ps1 -Version 2.0.0
```

Use PowerShell 7, existing Visual Studio C++ x64 build tools, CMake, and a .NET SDK
that can target .NET 6. The release builder checks the hash of the official BepInEx ZIP
and builds the other runtime parts from `src/`.
Python is used only by developer reference tests.
See [third-party notices](THIRD-PARTY-NOTICES.md) for exact dependency versions and source.
See [source-built DLLs and runtime packaging](docs/SOURCE-BUILDS.md) for the reviewed source-build profile.

Original game binaries, metadata and generated interop assemblies are not distributed
in the repository or release assets.

## Compatibility and verification

The loader discovers and validates API assignments from the paired native game binaries.
The normalizer currently
supports recognized metadata schemas 38 and 39; a new schema or obfuscator redesign may
require further implementation.

Local checks cover API discovery, map validation, cache publication, metadata handling
and bootstrap behavior. Native regression tests use synthetic fixture DLLs.

Public CI runs tests that need no proprietary game files. Private-fixture tests report
skips when their inputs are absent; the full game-based checks are local-only.
See [testing instructions](docs/TESTING.md).

## Licensing and commercial use

Original integration code, scripts, tests and documentation are offered under [MIT](LICENSE).
Upstream components retain their own licenses: notably UnityDoorstop/BepInEx under
LGPL 2.1 and Il2CppInterop under LGPL 3. Their license, notice and corresponding-source
requirements still apply when redistributing them, including commercially.
MIT does not relicense third-party components or grant rights in CarX brands,
Unity SDK material or the proprietary game. This project is unofficial.
See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and [licenses/](licenses/).

## Maintained layout

- `src/MetadataBootstrap`: managed metadata discovery and normalization.
- `src/ApiResolver`, `src/MetadataNormalizer`: reference implementations for testing.
- `src/Doorstop`: UnityDoorstop fork, merged with its full history.
- `src/BepInEx`, `src/Il2CppInterop`, `src/Dobby`, `src/Capstone`: runtime dependency sources.
- `tests`, `tools`: relevant tests and build/package commands.
- `.work`, `release`: ignored dependencies, private test inputs and generated outputs.

Release assets exclude private game inputs, generated metadata and interop, and logs.
