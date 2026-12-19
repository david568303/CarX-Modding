# CarX Drift Racing Online 2

**BepInEx 6.0.0-be.793** Fork\
&\
**UnityDoorstop 4.6.0** Fork

Loader compatibility fixes for **CarX Drift Racing Online 2 (Steam, Windows x64)**.
Includes the loader, compatibility tools, and build and test sources.

## Sources

This repository holds the complete source of everything in the runtime ZIP,
with every modification committed in place:

| Path | Component | Based on | Changes |
| --- | --- | --- | --- |
| `src/Doorstop` | UnityDoorstop 4.6.0 fork | [NeighTools/UnityDoorstop 1c3ece1](https://github.com/NeighTools/UnityDoorstop/commit/1c3ece1f1e6c20f4aa74d5402baabf8a0098d282) | Native IL2CPP API discovery; see [COMPATIBILITY.md](src/Doorstop/COMPATIBILITY.md) |
| `src/BepInEx` | BepInEx 6.0.0-be.793 | [BepInEx/BepInEx dbc82f0](https://github.com/BepInEx/BepInEx/tree/dbc82f05b8ea34833de5b6a723eb60dd8398e0b1) | Harmony patches of a plugin whose `Load` throws are reverted. Builds the shipped `BepInEx.Core.dll` (informational version `6.0.0-be.793+<commit>.carx`); every other BepInEx file is the official be.793 build |
| `src/Il2CppInterop` | Il2CppInterop 1.6.0 | [BepInEx/Il2CppInterop v1.6.0, d4535df](https://github.com/BepInEx/Il2CppInterop/tree/d4535df0840963916a6bd2df2d935453e035b9eb) | Upstream fixes #301 and #290 cherry-picked; Unity 6000.3 hook-finder fixes; `VirtualQuery` without TerraFX; SDK roll-forward. Builds the shipped Runtime and Common DLLs; Generator and HarmonySupport stay the official be.793 1.5.3 files ([dbda1cb](https://github.com/BepInEx/Il2CppInterop/tree/dbda1cb353b0f4253345dc45136d170b9e50a5a0)) |
| `src/Dobby` | Dobby 1.0.5 | [BepInEx/Dobby 888d971](https://github.com/BepInEx/Dobby/tree/888d971214900374edbca6206fad6ded8a2c1311) | Windows version resource and compiler protections |
| `src/Capstone` | Capstone 5.0.9 | [capstone-engine/capstone 0225758](https://github.com/capstone-engine/capstone/tree/022575848782a4801fd150fdbc927effcbca0864) | Encoding-size initialization fix, version resource and compiler protections |
| `src/MetadataBootstrap` | Metadata bootstrap | Original | — |

`src/Doorstop` was merged from the
[UnityDoorstop fork](https://github.com/david568303/UnityDoorstop) with its full commit
history. Each other upstream source was added unchanged in its own commit, and
the modifications follow in a separate commit, so `git log -- src/<component>`
shows exactly what changed. Each modified component also has a `CARX-CHANGES.md`
(`COMPATIBILITY.md` for Doorstop). GitHub's automatic source ZIP contains everything.

## How it works

1. Doorstop (`winhttp.dll`) discovers the aliases used by Unity's loader and checks
   each one against the loaded GameAssembly. It uses the validated map in memory and
   publishes a copy for the metadata bootstrap. Its decoder is
   `BepInEx/core/CarX.Capstone.dll`.
2. After Unity's native initialization, the managed bootstrap checks the installed
   metadata against the paired binaries. It validates the decoded tables and checks
   the input hashes again before publishing the cache.
3. The bootstrap hands control to the stock BepInEx preloader. Later launches reuse
   the metadata only when the input and output hashes match.

The normalizer currently supports recognized metadata schemas 38 and 39; a new
schema or obfuscator redesign may require further implementation.

## Build

```powershell
git clone https://github.com/david568303/CarX-Modding.git
cd CarX-Modding
.\tools\build-release.ps1 -Version 2.0.0
```

Use PowerShell 7, existing Visual Studio C++ x64 build tools, CMake, and a .NET SDK
that can target .NET 6. The release builder downloads the official
[BepInEx 6.0.0-be.793 Windows x64 build](https://builds.bepinex.dev/projects/bepinex_be/793/BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.793%2Bdbc82f0.zip),
checks its SHA-256 and builds `BepInEx.Core` and every other runtime part from
`src/`. Each dependency builder copies its committed source to a new build
directory, refuses uncommitted changes, and records the source commit, output
SHA-256 and compiler in its build report. Native linker output may vary across
toolchains.

The build writes an installable runtime ZIP, a complete source ZIP of the repository
and SHA-256 files to `release/`. Both ZIPs include the licenses and notices, and the
runtime's LICENSES file names the exact source revision. Build releases from a clean
tagged checkout; the tag keeps providing the corresponding source.

Original game binaries, metadata and generated interop assemblies are not distributed
in the repository or release assets. See [tests/README.md](tests/README.md) for
testing; public CI runs the tests that need no game files.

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
- `tests`: tests; see [tests/README.md](tests/README.md).
- `tools`: build and package commands.
- `.work`, `release`: ignored dependencies, private test inputs and generated outputs.

Release assets exclude private game inputs, generated metadata and interop, and logs.
