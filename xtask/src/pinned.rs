//! Pinned inputs copied from the PowerShell tooling in
//! `CarX-Modding/tools/`. Every archive or patch the xtask consumes is checked
//! against these SHA-256 values before use. Values are transcribed from:
//!   prepare-bepinex.ps1, build-release.ps1, build-capstone.ps1,
//!   build-dobby.ps1, build-il2cpp-common.ps1, package.ps1.

/// Official BepInEx 6.0.0-be.791 Windows x64 IL2CPP release (prepare-bepinex.ps1).
/// The original script downloads it from BEPINEX_URL; xtask instead requires a
/// local copy at --archive or `<root>/.work/downloads/<BEPINEX_ARCHIVE_NAME>`.
pub const BEPINEX_ARCHIVE_NAME: &str = "BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.791+b782da4.zip";
pub const BEPINEX_ARCHIVE_SHA256: &str = "bb1c510909b69522733791f3a0817a487379a52da6468a492f1c9c19b3ec6f9a";
pub const BEPINEX_URL: &str =
    "https://builds.bepinex.dev/projects/bepinex_be/791/BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.791%2Bb782da4.zip";
pub const BEPINEX_COMMIT: &str = "b782da4ac54e1072d2857f4a2f77c80c3ef08005";

/// Reviewed 2026.11.07.2 runtime (build-release.ps1 -ReviewedRuntimeZip).
pub const REVIEWED_RUNTIME_SHA256: &str = "6a308327941689f6899a73dc2592ffa8738298582e0a4ea445a723f9c671da59";
pub const REVIEWED_RUNTIME_DEPENDENCIES: [(&str, &str); 3] = [
    ("capstone.dll", "BepInEx/compatibility/python/Lib/site-packages/capstone/lib/capstone.dll"),
    ("dobby.dll", "BepInEx/core/dobby.dll"),
    ("Il2CppInterop.Common.dll", "BepInEx/core/Il2CppInterop.Common.dll"),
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

pub const IL2CPP_COMMIT: &str = "dbda1cb353b0f4253345dc45136d170b9e50a5a0";
pub const IL2CPP_SOURCE_SHA256: &str = "96d223a475c885ef08118a3adaee0c2ed5d65edd83fbea9987e5a305f1123ac5";
pub const IL2CPP_AUDITED_RUNTIME_SHA256: &str = "e5b17ff5e818e21d046f32de8fa86225425a7ddd57c6f8e55a3fb3f26d23c04e";
pub const IL2CPP_ORIGINAL_COMMON_SHA256: &str = "070e04f2276a8963a6d2a7eb52d43b644f3ae9aa3816c34541124d3862f1b37f";

/// Notices dropped from the package (package.ps1, `$legacyNotices`).
pub const LEGACY_NOTICES: [&str; 3] = ["Capstone-Python-BSD.txt", "Python-LICENSE.txt", "pefile-MIT.txt"];

/// Notices for the native Capstone DLL (`CarX.Capstone.dll`), which only the C
/// loader used. The Rust loader decodes x86 with `carx-disasm`, so that DLL is
/// no longer built or shipped and these notices leave the runtime LICENSES the
/// same way package.ps1 dropped `$legacyNotices`.
pub const CAPSTONE_NATIVE_NOTICES: [&str; 2] = ["Capstone-BSD-3-Clause.txt", "Capstone-LLVM.txt"];

/// Required entries of the installable runtime (package.ps1 `$required`,
/// without `CarX.Capstone.dll` and `BepInEx.MetadataBootstrap.dll`, which the
/// Rust loader replaces).
pub const REQUIRED_RUNTIME_FILES: [&str; 6] = [
    "LICENSES",
    "doorstop_config.ini",
    "winhttp.dll",
    "BepInEx/core/BepInEx.Unity.IL2CPP.dll",
    "BepInEx/core/Iced.dll",
    "dotnet/coreclr.dll",
];

pub const MANIFEST_PATH: &str = "BepInEx/core/package-manifest.json";

/// doorstop_config.ini exactly as package.ps1 writes it: the here-string keeps
/// the script's LF line breaks and `Set-Content` appends CRLF. Two changes:
/// `target_assembly` names the stock BepInEx IL2CPP loader, and
/// `[Compatibility] metadata_bootstrap=true` tells the Rust loader to do the
/// old `BepInEx.MetadataBootstrap.dll` target's work natively first (without
/// that key the loader behaves as plain Doorstop).
pub const DOORSTOP_CONFIG: &str = "[General]\n\
enabled=true\n\
target_assembly=BepInEx\\core\\BepInEx.Unity.IL2CPP.dll\n\
redirect_output_log=false\n\
ignore_disable_switch=true\n\
\n\
[Il2Cpp]\n\
coreclr_path=dotnet\\coreclr.dll\n\
corlib_dir=dotnet\n\
\n\
[Compatibility]\n\
auto_refresh=true\n\
metadata_bootstrap=true\r\n";

/// build-msvc.ps1: `Set-Content .doorstop_version -Value '4.6.0-binary-api-compatibility' -Encoding ascii`.
pub const DOORSTOP_VERSION: &str = "4.6.0-binary-api-compatibility";

/// Il2CppInterop source archive URL used by build-release.ps1.
pub const IL2CPP_SOURCE_URL: &str = "https://codeload.github.com/BepInEx/Il2CppInterop/zip/dbda1cb353b0f4253345dc45136d170b9e50a5a0";