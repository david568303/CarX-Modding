//! Pinned inputs copied from the PowerShell tooling in
//! `CarX-Modding/tools/`. Every archive or patch the xtask consumes is checked
//! against these SHA-256 values before use. Values are transcribed from:
//!   prepare-bepinex.ps1, build-release.ps1, build-capstone.ps1,
//!   build-dobby.ps1, build-il2cppinterop.ps1 (CarX-Modding `main`), package.ps1.

/// Official BepInEx 6.0.0-be.791 Windows x64 IL2CPP release (prepare-bepinex.ps1).
/// The original script downloads it from BEPINEX_URL; xtask instead requires a
/// local copy at --archive or `<root>/.work/downloads/<BEPINEX_ARCHIVE_NAME>`.
pub const BEPINEX_ARCHIVE_NAME: &str = "BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.791+b782da4.zip";
pub const BEPINEX_ARCHIVE_SHA256: &str = "bb1c510909b69522733791f3a0817a487379a52da6468a492f1c9c19b3ec6f9a";
pub const BEPINEX_URL: &str =
    "https://builds.bepinex.dev/projects/bepinex_be/791/BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.791%2Bb782da4.zip";
pub const BEPINEX_COMMIT: &str = "b782da4ac54e1072d2857f4a2f77c80c3ef08005";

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
/// Generator and HarmonySupport stay the official be.791 1.5.3 files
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
    ("CARX-CHANGES.md", "80f5e1e4a085b006605133a7033215ebf81395ae701fb6f058d44ff8cf1c2799"),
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
pub const IL2CPP_CARX_CONTENT_SHA256: &str = "35c2966aa61a40445b157a10c2046678a5943c4db27db8354b1808209ffbe790";
/// Built outputs: (file, target framework, path below the source root).
pub const IL2CPP_OUTPUTS: [(&str, &str, &str); 2] = [
    ("Il2CppInterop.Runtime.dll", "net6.0", "bin/Il2CppInterop.Runtime/net6.0/Il2CppInterop.Runtime.dll"),
    ("Il2CppInterop.Common.dll", "netstandard2.0", "bin/Il2CppInterop.Common/netstandard2.0/Il2CppInterop.Common.dll"),
];
/// Upstream source of the official be.791 Il2CppInterop.Generator and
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