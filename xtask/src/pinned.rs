//! Pinned inputs copied from the PowerShell tooling in
//! `CarX-Modding/tools/`. Every archive or patch the xtask consumes is checked
//! against these SHA-256 values before use. Values are transcribed from:
//!   prepare-bepinex.ps1, build-release.ps1, build-capstone.ps1,
//!   build-dobby.ps1, build-il2cppinterop.ps1, build-bepinex-core.ps1
//!   (CarX-Modding `main`), package.ps1.

/// Official BepInEx 6.0.0-be.793 Windows x64 IL2CPP release (prepare-bepinex.ps1).
/// The original script downloads it from BEPINEX_URL; xtask instead requires a
/// local copy at --archive or `<root>/.work/downloads/<BEPINEX_ARCHIVE_NAME>`.
/// 34339235 bytes.
pub const BEPINEX_ARCHIVE_NAME: &str = "BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.793+dbc82f0.zip";
pub const BEPINEX_ARCHIVE_SHA256: &str = "5b63d7d0e92a2448ccd13b738ff95ff1cc1026c6d718555d4df8e6c824953ac4";
pub const BEPINEX_URL: &str =
    "https://builds.bepinex.dev/projects/bepinex_be/793/BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.793%2Bdbc82f0.zip";
pub const BEPINEX_COMMIT: &str = "dbc82f05b8ea34833de5b6a723eb60dd8398e0b1";

/// BepInEx.Core (build-bepinex-core.ps1). The runtime ships BepInEx.Core.dll
/// built from upstream dbc82f0 (be.793) with the CarX change of CarX-Modding's
/// `src/BepInEx/CARX-CHANGES.md`; every other BepInEx file is the official
/// be.793 file.
pub const BEPINEX_VERSION_SUFFIX: &str = "be.793";
/// `-p:SourceRevisionId`: informational version `6.0.0-be.793+<commit>.carx`.
pub const BEPINEX_SOURCE_REVISION_ID: &str = "dbc82f05b8ea34833de5b6a723eb60dd8398e0b1.carx";
/// The official be.793 BepInEx.Core's assembly version, kept by the build.
pub const BEPINEX_CORE_ASSEMBLY_VERSION: &str = "6.0.0.0";
pub const BEPINEX_CORE_INFORMATIONAL_VERSION: &str = "6.0.0-be.793+dbc82f05b8ea34833de5b6a723eb60dd8398e0b1.carx";
/// Upstream source archive that build-release downloads.
pub const BEPINEX_SOURCE_URL: &str = "https://codeload.github.com/BepInEx/BepInEx/zip/dbc82f05b8ea34833de5b6a723eb60dd8398e0b1";
/// Content pin of that archive (`builds::source_content_sha256` over its 166
/// files); GitHub may regenerate archive bytes, so the files are pinned.
pub const BEPINEX_SOURCE_CONTENT_SHA256: &str = "0597a0fd576974e53a2bff239e17bc840321ca57a5c8233dc897fe4e4b49d648";
/// The CarX files laid over upstream (`xtask/bepinex-carx`, compiled into
/// xtask): CARX-CHANGES.md is new, BaseChainloader.cs replaces upstream's.
pub const BEPINEX_CARX_OVERLAY_DIR: &str = "xtask/bepinex-carx";
pub const BEPINEX_CARX_OVERLAY: [(&str, &str); 2] = [
    ("CARX-CHANGES.md", "6ae682626e59cb9e89ff333ae4266f506f89994aa97737aba80cb0cf7b33008f"),
    ("BepInEx.Core/Bootstrap/BaseChainloader.cs", "91bd3458777b1a1d194a8902ee2d904dcb4615d34170ddff40ae249a2b708fc1"),
];
/// The same content pin over CarX-Modding's `src/BepInEx` (167 files): the
/// patched tree must equal it before anything is built.
pub const BEPINEX_CARX_FILES: usize = 167;
pub const BEPINEX_CARX_CONTENT_SHA256: &str = "a16b00979caa5c46e96b76595b33de1f219f738907995a995c60f2cfaab62afb";
/// Built output: (file, target framework, path below the source root).
pub const BEPINEX_CORE_OUTPUT: (&str, &str, &str) =
    ("BepInEx.Core.dll", "netstandard2.0", "BepInEx.Core/bin/Release/netstandard2.0/BepInEx.Core.dll");
/// The BepInEx notice and corresponding source of CarX-Modding's licenses/manifest.json.
pub const BEPINEX_NOTICE_VERSION: &str = "6.0.0-be.793+dbc82f0; BepInEx.Core modified";
pub const BEPINEX_NOTICE_URL: &str = "https://raw.githubusercontent.com/BepInEx/BepInEx/dbc82f05b8ea34833de5b6a723eb60dd8398e0b1/LICENSE";
pub const BEPINEX_NOTICE_UPSTREAM: &str = "https://github.com/BepInEx/BepInEx/tree/dbc82f05b8ea34833de5b6a723eb60dd8398e0b1";
pub const BEPINEX_SOURCE_FILE: &str = "BepInEx-source-dbc82f0.zip";
pub const BEPINEX_SOURCE_SHA256: &str = "d81dba55f1e9d5c527d5d7ccf30e8f122f1771cdeff6a1f52b33d2659650e020";
pub const BEPINEX_SOURCE_ARCHIVE_ROOT: &str = "BepInEx-dbc82f05b8ea34833de5b6a723eb60dd8398e0b1/";

/// Reviewed 2026.11.07.2 runtime (build-release.ps1 -ReviewedRuntimeZip).
/// Its Il2CppInterop 1.5.3 files are no longer used: Runtime and Common are
/// always built by build-il2cppinterop.
pub const REVIEWED_RUNTIME_SHA256: &str = "6a308327941689f6899a73dc2592ffa8738298582e0a4ea445a723f9c671da59";
pub const REVIEWED_RUNTIME_DEPENDENCIES: [(&str, &str); 2] = [
    ("capstone.dll", "BepInEx/compatibility/python/Lib/site-packages/capstone/lib/capstone.dll"),
    ("dobby.dll", "BepInEx/core/dobby.dll"),
];

pub const DOBBY_COMMIT: &str = "888d971214900374edbca6206fad6ded8a2c1311";
pub const DOBBY_SOURCE_SHA256: &str = "00c0a582fc69efd52aa3a95449d27882384b653eb0e6524b79e796e8a8ef807d";
pub const DOBBY_RESOURCE: &str = "patches/dobby/1.0.5-version.rc";
pub const DOBBY_RESOURCE_SHA256: &str = "fd681551c72c1cbb19c4d09b3f3d6e193ab2c3fa1061ca1d212415edc893cb33";
pub const DOBBY_INTEGRATION: &str = "patches/dobby/1.0.5-msvc-provenance.cmake";
pub const DOBBY_INTEGRATION_SHA256: &str = "c2f7e62f87d4210c9fe55e01c442cf79bed66f6074b7cc30ff7da77b8f813c60";

pub const CAPSTONE_COMMIT: &str = "022575848782a4801fd150fdbc927effcbca0864";
pub const CAPSTONE_SOURCE_SHA256: &str = "eafc74835ab22d9745b29d4535c1723d6e0ddb79df840cf2f41125de9a441233";
pub const CAPSTONE_PATCH: &str = "patches/capstone/5.0.9-initialize-encoding-size.patch";
pub const CAPSTONE_PATCH_SHA256: &str = "7a286bb090bf07bf113f42b0abfc273eeed96a20e50b3a48ea2ec48179e90907";
pub const CAPSTONE_RESOURCE: &str = "patches/capstone/5.0.9-version.rc";
pub const CAPSTONE_RESOURCE_SHA256: &str = "14103cdb3967c5836dd0a9581a41122746afa71fea589e35a3637e8ccf5c7b74";
pub const CAPSTONE_INTEGRATION: &str = "patches/capstone/5.0.9-msvc-provenance.cmake";
pub const CAPSTONE_INTEGRATION_SHA256: &str = "3c4fa7ee9e07d3ecc97c6f07d24a15c520633f53f273d2c8ca644069554b0dd9";

/// Il2CppInterop (build-il2cppinterop.ps1). The runtime ships Runtime and
/// Common 1.6.0 built from upstream v1.6.0 with the two cherry-picks and the
/// CarX changes of CarX-Modding's `src/Il2CppInterop/CARX-CHANGES.md`;
/// Generator and HarmonySupport stay the official be.793 1.5.3 files
/// (IL2CPP_OFFICIAL_COMMIT).
pub const IL2CPP_TAG: &str = "v1.6.0";
pub const IL2CPP_COMMIT: &str = "d4535df0840963916a6bd2df2d935453e035b9eb";
pub const IL2CPP_CHERRY_PICKS: [&str; 2] = ["06f1b3efdc5d0928727813ade594e60911404f5e", "0d422e3339dc68af78ed8c34361f551bf91717b7"];
/// `-p:SourceRevisionId`: informational version `1.6.0+<commit>.carx`.
pub const IL2CPP_SOURCE_REVISION_ID: &str = "d4535df0840963916a6bd2df2d935453e035b9eb.carx";
/// Content pin of the upstream v1.6.0 source archive (`IL2CPP_SOURCE_URL`):
/// `builds::source_content_sha256` over its 269 files. GitHub may regenerate
/// archive bytes, so the files are pinned rather than the ZIP.
pub const IL2CPP_SOURCE_CONTENT_SHA256: &str = "e668bb44c26d3611007a36f07aca612e43f7347d1d40a562ecf04fb6136a2d6d";
/// The CarX files laid over upstream (`xtask/il2cppinterop-carx`, compiled
/// into xtask): CARX-CHANGES.md is new, the others replace upstream files.
pub const IL2CPP_CARX_OVERLAY_DIR: &str = "xtask/il2cppinterop-carx";
pub const IL2CPP_CARX_OVERLAY: [(&str, &str); 8] = [
    ("CARX-CHANGES.md", "cb7c053a79453c6141dd1ebcab56be05f71b55b045c03876b0119ad74ddf81ac"),
    ("global.json", "55882384ce8ee72f6149bcc80b8e0443409c20ca282e3e174a3edd2c874dcf6d"),
    ("Il2CppInterop.Runtime/Il2CppInterop.Runtime.csproj", "bff550989f5dab5aa089ddb97523616c3b0a3af33e438be5d19d1c709db7ac8c"),
    (
        "Il2CppInterop.Runtime/Injection/Hooks/Class_GetFieldDefaultValue_Hook.cs",
        "cf08a21b35a5362f46e47046bb0f185c28cff5e744e213ac6089aaf3e0d9fb3f",
    ),
    (
        "Il2CppInterop.Runtime/Injection/Hooks/GenericMethod_GetMethod_Unity6_Hook.cs",
        "6aafe9ca6adafcf03102f151acdca9148a6f37fdd21f1313b170ebc282bd42a6",
    ),
    (
        "Il2CppInterop.Runtime/Injection/Hooks/MetadataCache_GetTypeInfoFromTypeDefinitionIndex_Hook.cs",
        "749be488439b74e23c61e446f75f41346b8cc29e4df33258afca2fc9a498dbea",
    ),
    ("Il2CppInterop.Runtime/Injection/InjectorHelpers.cs", "7d86ef21a2566373763ee39cec8bc547251e3860e963a935616a1e17435043f8"),
    ("Il2CppInterop.Runtime/MemoryUtils.cs", "a8770212fd5f9edbc898f3f94c2dc78b50186c209f960d9f70f63c54612f3f59"),
];
/// The same content pin over CarX-Modding's `src/Il2CppInterop` (270 files):
/// the patched tree must equal it before anything is built.
pub const IL2CPP_CARX_FILES: usize = 270;
pub const IL2CPP_CARX_CONTENT_SHA256: &str = "2c754765c95f0003aaf2357ea0da1a567e45cca7a4f23be9227a71dc23808431";
/// Built outputs: (file, target framework, path below the source root).
pub const IL2CPP_OUTPUTS: [(&str, &str, &str); 2] = [
    ("Il2CppInterop.Runtime.dll", "net6.0", "bin/Il2CppInterop.Runtime/net6.0/Il2CppInterop.Runtime.dll"),
    ("Il2CppInterop.Common.dll", "netstandard2.0", "bin/Il2CppInterop.Common/netstandard2.0/Il2CppInterop.Common.dll"),
];
/// Upstream source of the official be.793 Il2CppInterop.Generator and
/// Il2CppInterop.HarmonySupport 1.5.3 files.
pub const IL2CPP_OFFICIAL_COMMIT: &str = "dbda1cb353b0f4253345dc45136d170b9e50a5a0";
/// The Il2CppInterop notice of CarX-Modding's licenses/manifest.json.
pub const IL2CPP_NOTICE_VERSION: &str = "Runtime and Common 1.6.0+d4535df, modified; Generator and HarmonySupport 1.5.3+dbda1cb";
pub const IL2CPP_NOTICE_URL: &str = "https://raw.githubusercontent.com/BepInEx/Il2CppInterop/d4535df0840963916a6bd2df2d935453e035b9eb/LICENSE";
pub const IL2CPP_NOTICE_UPSTREAM: &str = "https://github.com/BepInEx/Il2CppInterop/tree/d4535df0840963916a6bd2df2d935453e035b9eb";

/// Notices dropped from the package (package.ps1, `$legacyNotices`).
pub const LEGACY_NOTICES: [&str; 3] = ["Capstone-Python-BSD.txt", "Python-LICENSE.txt", "pefile-MIT.txt"];

/// Notices for the native Capstone DLL (`CarX.Capstone.dll`), which only the C
/// loader used. The Rust loader decodes x86 with `carx-disasm`, so that DLL is
/// no longer built or shipped and these notices leave the runtime LICENSES the
/// same way package.ps1 dropped `$legacyNotices`.
pub const CAPSTONE_NATIVE_NOTICES: [&str; 2] = ["Capstone-BSD-3-Clause.txt", "Capstone-LLVM.txt"];

/// Required entries of the installable runtime (package.ps1 `$required`,
/// without `CarX.Capstone.dll`, which the Rust loader's `carx-disasm`
/// replaces). `BepInEx.MetadataBootstrap.dll` is the generated shim
/// (`shim.rs`).
pub const REQUIRED_RUNTIME_FILES: [&str; 7] = [
    "LICENSES",
    "doorstop_config.ini",
    "winhttp.dll",
    "BepInEx/core/BepInEx.MetadataBootstrap.dll",
    "BepInEx/core/BepInEx.Unity.IL2CPP.dll",
    "BepInEx/core/Iced.dll",
    "dotnet/coreclr.dll",
];

pub const MANIFEST_PATH: &str = "BepInEx/core/package-manifest.json";

/// doorstop_config.ini exactly as package.ps1 writes it, byte for byte: the
/// here-string keeps the script's LF line breaks and `Set-Content` appends
/// CRLF. The target is the (generated) `BepInEx.MetadataBootstrap.dll`, as in
/// the original package.
pub const DOORSTOP_CONFIG: &str = "[General]\n\
enabled=true\n\
target_assembly=BepInEx\\core\\BepInEx.MetadataBootstrap.dll\n\
redirect_output_log=false\n\
ignore_disable_switch=true\n\
\n\
[Il2Cpp]\n\
coreclr_path=dotnet\\coreclr.dll\n\
corlib_dir=dotnet\n\
\n\
[Compatibility]\n\
auto_refresh=true\r\n";

/// build-msvc.ps1: `Set-Content .doorstop_version -Value '4.6.0-binary-api-compatibility' -Encoding ascii`.
pub const DOORSTOP_VERSION: &str = "4.6.0-binary-api-compatibility";

/// Upstream Il2CppInterop v1.6.0 source archive that build-release downloads.
pub const IL2CPP_SOURCE_URL: &str = "https://codeload.github.com/BepInEx/Il2CppInterop/zip/d4535df0840963916a6bd2df2d935453e035b9eb";