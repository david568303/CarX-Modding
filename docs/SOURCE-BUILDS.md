# Building the runtime

The Windows x64 runtime uses Doorstop for native API discovery and a .NET
bootstrap for metadata normalization. The source build uses PowerShell 7,
installed Visual Studio x64 C++ tools, CMake and a .NET SDK that targets .NET 6.

## Startup sequence

1. Doorstop discovers the aliases used by Unity's loader and checks each one
   against the loaded GameAssembly. It uses the validated map in memory and
   publishes a copy for the metadata bootstrap. Its decoder is
   `BepInEx/core/CarX.Capstone.dll`.
2. After Unity's native initialization, the managed bootstrap checks the
   installed metadata against the paired binaries. It validates the decoded
   tables and checks the input hashes again before publishing the cache.
3. The bootstrap hands control to the stock BepInEx preloader. On later
   launches it reuses the metadata only when the input and output hashes match.

## Build

Clone the source and run:

```powershell
git clone https://github.com/david568303/CarX-Modding.git
cd CarX-Modding
.\tools\build-release.ps1 -Version 2.0.0
```

Use the release tag to reproduce a specific release. The source exporter
requires a clean Git checkout. The
release ZIP excludes build tools, source archives and game files. It includes
licenses, a file hash manifest and links to the exact corresponding sources.

The build obtains the pinned [BepInEx 6.0.0-be.791 Windows x64 release](https://builds.bepinex.dev/projects/bepinex_be/791/BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.791%2Bb782da4.zip)
and rebuilds the following parts from this repository. The source of that
BepInEx build is in src/BepInEx, unchanged from
[BepInEx b782da4](https://github.com/BepInEx/BepInEx/tree/b782da4ac54e1072d2857f4a2f77c80c3ef08005).

| Component | Source | Based on |
| --- | --- | --- |
| UnityDoorstop and native API discovery | src/Doorstop | [UnityDoorstop 1c3ece1](https://github.com/NeighTools/UnityDoorstop/commit/1c3ece1f1e6c20f4aa74d5402baabf8a0098d282) |
| Managed metadata bootstrap | src/MetadataBootstrap, using Iced from BepInEx | Original |
| Il2CppInterop.Common | src/Il2CppInterop | [Il2CppInterop dbda1cb](https://github.com/BepInEx/Il2CppInterop/tree/dbda1cb353b0f4253345dc45136d170b9e50a5a0) |
| Capstone 5.0.9 | src/Capstone | [Capstone 0225758](https://github.com/capstone-engine/capstone/tree/022575848782a4801fd150fdbc927effcbca0864) |
| Dobby 1.0.5 | src/Dobby | [Dobby 888d971](https://github.com/BepInEx/Dobby/tree/888d971214900374edbca6206fad6ded8a2c1311) |

The modifications are committed in those directories; `git log -- src/Capstone`
(or another directory) shows the unchanged upstream import and then each change.
Each dependency builder copies its committed source to a new build directory,
refuses uncommitted changes, and records the source commit, output SHA-256
and compiler in its build report. Use the same Capstone release headers
for compiling Doorstop. Native linker output may vary across toolchains.

For verification against the previous release, the build script can
take -ReviewedRuntimeZip with the exact 2026.11.07.2 archive and
-CapstoneIncludeDir pointing to the matching 5.0.9 include directory.
In that mode it reuses just the verified Capstone, Dobby and Common DLLs.
Doorstop and the metadata bootstrap are still rebuilt from current source.

See [testing](TESTING.md) and [publishing](PUBLISHING.md).
