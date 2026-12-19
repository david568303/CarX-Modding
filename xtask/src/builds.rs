//! Ports of build.ps1, build-doorstop.ps1, build-dobby.ps1,
//! build-il2cppinterop.ps1, build-bepinex-core.ps1 and build-release.ps1.
//!
//! * `build-doorstop` builds the Rust loader (`cargo build -p carx-loader
//!   --release`, plus the `verbose` feature where build-msvc.ps1 added
//!   `/DVERBOSE=1`) and stages it as `.work/build/doorstop-x64/winhttp.dll`
//!   with `.doorstop_version` and `build-result.json`, as build-msvc.ps1 did.
//! * `build` runs prepare-bepinex and build-doorstop. The C#
//!   MetadataBootstrap build is gone: `package` writes the generated shim
//!   (`shim.rs`) in its place.
//! * build-capstone.ps1 has no port: `CarX.Capstone.dll` was only the C
//!   loader's x86 decoder; the Rust loader uses `carx-disasm`.
//! * `build-dobby`, `build-il2cppinterop` and `build-bepinex-core` drive the
//!   installed MSVC/CMake and dotnet SDK with the same pinned, hash-checked inputs, arguments and
//!   provenance records as the scripts.

use crate::culture::{ntfs_cmp, sort_like_full_names};
use crate::json::{self, Value};
use crate::localtime;
use crate::package::{self, ExportInputs, PackageInputs};
use crate::pinned;
use crate::sha256::sha256_hex;
use crate::util::{WinJoin, self, file_sha256, full_path, read_text, set_content, Res};
use crate::zip::Archive;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Hash of this module, recorded where the scripts recorded `$PSCommandPath`.
fn build_helper_sha256() -> String {
    sha256_hex(include_bytes!("builds.rs"))
}

// ------------------------------------------------------------ Visual Studio

const VC_COMPONENT: &str = "Microsoft.VisualStudio.Component.VC.Tools.x86.x64";

fn vswhere_path() -> PathBuf {
    let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
    Path::new(&pf86).wjoin("Microsoft Visual Studio/Installer/vswhere.exe")
}

fn vswhere_property(vswhere: &Path, property: &str) -> Option<String> {
    let out = Command::new(vswhere)
        .args(["-latest", "-products", "*", "-requires", VC_COMPONENT, "-property", property])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!text.is_empty()).then_some(text)
}

pub struct VsShell {
    pub version: String,
    pub env: BTreeMap<String, String>,
}

impl VsShell {
    fn path_var(&self) -> Option<&str> {
        self.env.iter().find(|(k, _)| k.eq_ignore_ascii_case("PATH")).map(|(_, v)| v.as_str())
    }

    fn command(&self, program: &Path) -> Command {
        let mut c = Command::new(program);
        c.env_clear().envs(&self.env);
        c
    }

    fn which(&self, name: &str) -> Option<PathBuf> {
        util::which(name, self.path_var())
    }
}

/// `Enter-VsDevShell -DevCmdArguments '-arch=x64 -host_arch=x64'`: the
/// environment VsDevCmd.bat produces, captured for child processes.
fn enter_vs_dev_shell(missing_tools: &str) -> Res<VsShell> {
    let vswhere = vswhere_path();
    if !vswhere.is_file() {
        return Err(missing_tools.to_string());
    }
    let root = vswhere_property(&vswhere, "installationPath")
        .ok_or("Existing Visual Studio C++ x64 tools were not found. No compiler will be installed.")?;
    let version = vswhere_property(&vswhere, "installationVersion").unwrap_or_default();
    let devcmd = Path::new(&root).join(r"Common7\Tools\VsDevCmd.bat");
    let mut cmd = Command::new("cmd.exe");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.raw_arg(format!("/d /s /c \"\"{}\" -arch=x64 -host_arch=x64 -no_logo && set\"", devcmd.display()));
    }
    let out = cmd.output().map_err(|e| format!("cannot run VsDevCmd.bat: {e}"))?;
    if !out.status.success() {
        return Err("VsDevCmd.bat failed to set up the x64 MSVC environment.".into());
    }
    let mut env = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((k, v)) = line.split_once('=') {
            if !k.is_empty() {
                env.insert(k.to_string(), v.to_string());
            }
        }
    }
    Ok(VsShell { version, env })
}

// ---------------------------------------------------------- file listings

/// `Get-ChildItem -LiteralPath <dir> -File -Recurse` (no `-Force`: hidden and
/// system items are skipped), returned as full paths.
fn visible_files(dir: &Path, out: &mut Vec<PathBuf>) -> Res<()> {
    let mut entries: Vec<(String, PathBuf, fs::Metadata)> = Vec::new();
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?;
        if is_hidden(&meta) {
            continue;
        }
        entries.push((e.file_name().to_string_lossy().into_owned(), e.path(), meta));
    }
    entries.sort_by(|a, b| ntfs_cmp(&a.0, &b.0));
    let mut dirs = Vec::new();
    for (_, path, meta) in entries {
        if meta.is_dir() {
            dirs.push(path);
        } else {
            out.push(path);
        }
    }
    for d in dirs {
        visible_files(&d, out)?;
    }
    Ok(())
}

fn is_hidden(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x6 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// `New-Item`/"new or empty ordinary directory" rule of the dependency builders.
fn require_new_or_empty(dir: &Path) -> Res<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        let empty = meta.is_dir() && fs::read_dir(dir).map(|mut r| r.next().is_none()).unwrap_or(false);
        if !meta.is_dir() || util::is_reparse_point(&meta) || !empty {
            return Err("BuildRoot must be a new or empty ordinary directory; existing files are never overwritten.".into());
        }
    }
    Ok(())
}

fn copy_item(src: &Path, dst: &Path) -> Res<()> {
    let bytes = fs::read(src).map_err(|e| format!("{}: {e}", src.display()))?;
    let mtime = fs::metadata(src).and_then(|m| m.modified()).map_err(|e| e.to_string())?;
    util::write_with_time(dst, &bytes, mtime)
}

fn append_text(path: &Path, text: &str) -> Res<()> {
    let mut f = fs::OpenOptions::new().append(true).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

fn opt_str(v: Option<String>) -> Value {
    v.map(Value::s).unwrap_or(Value::Null)
}

fn path_value(p: &Path) -> Value {
    Value::s(p.to_string_lossy().into_owned())
}

// ----------------------------------------------------------- build-doorstop

/// The Cargo target directory the loader build writes to.
fn cargo_target_dir(workspace: &Path) -> PathBuf {
    match std::env::var_os("CARGO_TARGET_DIR") {
        Some(d) => full_path(Path::new(&d)),
        None => workspace.join("target"),
    }
}

/// Port of build-doorstop.ps1 / build-msvc.ps1 for the Rust loader.
pub fn build_doorstop(project_root: &Path, workspace: &Path, release: bool) -> Res<PathBuf> {
    let loader_manifest = workspace.wjoin("crates/loader/Cargo.toml");
    if !loader_manifest.is_file() {
        return Err("The Rust loader source (crates/loader) was not found.".into());
    }
    let build_root = full_path(&project_root.wjoin(".work/build/doorstop-x64"));
    fs::create_dir_all(&build_root).map_err(|e| format!("{}: {e}", build_root.display()))?;
    let vswhere = vswhere_path();
    let vs_root = vswhere_property(&vswhere, "installationPath")
        .ok_or("Existing Visual Studio C++ tools not found; no compiler will be installed.")?;
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(workspace).args(["build", "-p", "carx-loader", "--release", "--locked"]);
    if !release {
        cmd.args(["--features", "verbose"]);
    }
    util::run(&mut cmd, "Native DLL linking failed.")?;
    let built_dll = cargo_target_dir(workspace).wjoin("release/carx_loader.dll");
    if !built_dll.is_file() {
        return Err(format!("Native DLL linking failed: {} was not produced.", built_dll.display()));
    }
    let built = build_root.join("winhttp.dll");
    fs::copy(&built_dll, &built).map_err(|e| format!("{}: {e}", built.display()))?;
    set_content(&build_root.join(".doorstop_version"), &[pinned::DOORSTOP_VERSION], true)?;
    let bytes = fs::read(&built).map_err(|e| e.to_string())?;
    let result = Value::obj(vec![
        ("sourceRoot", path_value(workspace)),
        ("visualStudio", Value::s(vs_root.clone())),
        ("path", path_value(&built)),
        ("sha256", Value::s(sha256_hex(&bytes))),
        ("bytes", Value::n(bytes.len() as u64)),
    ]);
    set_content(&build_root.join("build-result.json"), &[result.to_dotnet()], false)?;
    println!("Built x64 Rust loader with {vs_root}");
    println!("{}", built.display());
    Ok(built)
}

/// Port of build.ps1: prepare the official runtime, then build the loader.
pub fn build(project_root: &Path, workspace: &Path, debug_native: bool) -> Res<()> {
    fs::create_dir_all(project_root.wjoin(".work/build")).map_err(|e| e.to_string())?;
    package::prepare_bepinex(project_root, false)?;
    build_doorstop(project_root, workspace, !debug_native)?;
    Ok(())
}

// -------------------------------------------------------------- build-dobby

pub struct DobbyOptions {
    pub build_root: PathBuf,
    pub source_archive: Option<PathBuf>,
    pub cmake_path: Option<PathBuf>,
}

/// Port of build-dobby.ps1. Returns the provenance report.
pub fn build_dobby(project_root: &Path, opts: &DobbyOptions) -> Res<Value> {
    let source_commit = pinned::DOBBY_COMMIT;
    let source_url = format!("https://codeload.github.com/BepInEx/Dobby/zip/{source_commit}");
    let resource = project_root.join(pinned::DOBBY_RESOURCE);
    let integration = project_root.join(pinned::DOBBY_INTEGRATION);
    let output_root = full_path(&opts.build_root);
    let long_include = output_root.wjoin(format!(
        "source/Dobby-{source_commit}/source/InstructionRelocation/x86/x86_insn_decode/x86_opcode_modrm_reg_group.c"
    ));
    if long_include.to_string_lossy().encode_utf16().count() >= 260 {
        return Err("BuildRoot is too long for MSVC source includes; choose a shorter isolated directory.".into());
    }
    require_new_or_empty(&output_root)?;
    for (path, hash) in [(&resource, pinned::DOBBY_RESOURCE_SHA256), (&integration, pinned::DOBBY_INTEGRATION_SHA256)] {
        if !path.is_file() || file_sha256(path)? != hash {
            return Err(format!("A pinned Dobby build input is missing or changed: {}", path.display()));
        }
    }
    let archive = full_path(
        &opts.source_archive.clone().unwrap_or_else(|| project_root.wjoin(format!(".work/downloads/Dobby-{source_commit}.zip"))),
    );
    fetch_pinned(&archive, &source_url, pinned::DOBBY_SOURCE_SHA256, "Downloaded Dobby archive checksum mismatch; the archive was not accepted.")?;
    if !archive.is_file() || file_sha256(&archive)? != pinned::DOBBY_SOURCE_SHA256 {
        return Err("Pinned Dobby source archive checksum mismatch.".into());
    }
    fs::create_dir_all(&output_root).map_err(|e| e.to_string())?;
    let source_parent = output_root.join("source");
    util::expand_archive(&archive, &source_parent, false)?;
    let source_root = source_parent.join(format!("Dobby-{source_commit}"));
    if !source_root.join("LICENSE").is_file() {
        return Err("Source license is missing.".into());
    }
    if source_root.join(".git").exists() {
        return Err("The pinned source archive must not contain Git metadata.".into());
    }
    copy_item(&resource, &source_root.join("dobby-version.rc"))?;
    copy_item(&integration, &source_root.join("msvc-provenance.cmake"))?;
    append_text(&source_root.join("CMakeLists.txt"), "\ninclude(\"${CMAKE_CURRENT_LIST_DIR}/msvc-provenance.cmake\")\n")?;

    let vs = enter_vs_dev_shell("Existing Visual Studio C++ tools are required. No compiler will be installed.")?;
    let cmake = resolve_cmake(&vs, opts.cmake_path.as_deref())?;
    let native_root = output_root.join("native");
    let s = |x: &str| x.to_string();
    let configure: Vec<String> = vec![
        s("-S"), source_root.to_string_lossy().into_owned(), s("-B"), native_root.to_string_lossy().into_owned(),
        s("-G"), s("NMake Makefiles"), s("-DCMAKE_SYSTEM_NAME=Windows"), s("-DCMAKE_SYSTEM_PROCESSOR=amd64"),
        s("-DCMAKE_BUILD_TYPE=Release"), s("-DDOBBY_GENERATE_SHARED=ON"), s("-DDOBBY_DEBUG=OFF"),
        s("-DDynamicBinaryInstrument=OFF"), s("-DPlugin.SymbolResolver=OFF"), s("-DNearBranch=ON"),
        s("-DFullFloatingPointRegisterPack=OFF"), s("-DEnableObfuscation=OFF"),
    ];
    // Upstream only queries git when source/.git exists; also bound discovery
    // during the build (the child environment is scoped, the parent's unchanged).
    let ceiling = source_root.to_string_lossy().into_owned();
    util::run(vs.command(&cmake).args(&configure).env("GIT_CEILING_DIRECTORIES", &ceiling), "Dobby CMake configuration failed.")?;
    util::run(
        vs.command(&cmake).arg("--build").arg(&native_root).args(["--target", "dobby"]).env("GIT_CEILING_DIRECTORIES", &ceiling),
        "Dobby compilation failed.",
    )?;
    let dll = native_root.join("dobby.dll");
    if !dll.is_file() {
        return Err("Compiled Dobby DLL was not produced.".into());
    }
    let compiler_text = first_file_named(&native_root.join("CMakeFiles"), "CMakeCXXCompiler.cmake")
        .map(|p| read_text(&p))
        .transpose()?
        .unwrap_or_default();
    let compiler_id = cmake_set_value(&compiler_text, "CMAKE_CXX_COMPILER_ID").unwrap_or_default();
    if compiler_id != "MSVC" {
        return Err("The requested MSVC compiler was not selected.".into());
    }
    let compiler = vs.which("cl.exe").ok_or("cl.exe was not found in the MSVC environment.")?;
    let mut files = Vec::new();
    visible_files(&source_root, &mut files)?;
    let mut rels: Vec<String> = files
        .iter()
        .map(|f| f.strip_prefix(&source_root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default())
        .collect();
    sort_like_full_names(&mut rels);
    let mut source_files = Vec::new();
    for rel in &rels {
        source_files.push(Value::obj(vec![("path", Value::s(rel.clone())), ("sha256", Value::s(file_sha256(&source_root.join(rel))?))]));
    }
    let source_manifest = output_root.join("source-file-hashes.json");
    set_content(&source_manifest, &[pipeline_json(&source_files)], false)?;
    let mut tool_records = Vec::new();
    for tool in ["cl.exe", "link.exe", "nmake.exe", "rc.exe"].map(PathBuf::from).into_iter().chain([cmake.clone()]) {
        let path = vs.which(&tool.to_string_lossy()).ok_or_else(|| format!("The term '{}' is not recognized.", tool.display()))?;
        tool_records.push(Value::obj(vec![
            ("name", Value::s(path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())),
            ("path", path_value(&path)),
            ("version", opt_str(util::file_version(&path))),
            ("sha256", Value::s(file_sha256(&path)?)),
        ]));
    }
    let cmake_version = first_line(vs.command(&cmake).arg("--version"));
    let dll_bytes = fs::metadata(&dll).map_err(|e| e.to_string())?.len();
    let report = Value::obj(vec![
        ("format", Value::n(1)),
        ("component", Value::s("Dobby (BepInEx fork)")),
        ("version", Value::s("1.0.5")),
        ("sourceCommit", Value::s(source_commit)),
        ("sourceUrl", Value::s(source_url.clone())),
        ("sourceArchiveSha256", Value::s(pinned::DOBBY_SOURCE_SHA256)),
        ("sourceResource", Value::s(pinned::DOBBY_RESOURCE)),
        ("sourceResourceSha256", Value::s(pinned::DOBBY_RESOURCE_SHA256)),
        ("sourceCMakeIntegration", Value::s(pinned::DOBBY_INTEGRATION)),
        ("sourceCMakeIntegrationSha256", Value::s(pinned::DOBBY_INTEGRATION_SHA256)),
        ("upstreamLicenseSha256", Value::s(file_sha256(&source_root.join("LICENSE"))?)),
        ("modifiedCMakeListsSha256", Value::s(file_sha256(&source_root.join("CMakeLists.txt"))?)),
        ("buildHelperSha256", Value::s(build_helper_sha256())),
        ("sourceFilesManifestSha256", Value::s(file_sha256(&source_manifest)?)),
        ("sourceFileCount", Value::n(source_files.len() as u64)),
        ("sourceRoot", path_value(&source_root)),
        ("buildRoot", path_value(&native_root)),
        ("runtimeSourceModified", Value::Bool(false)),
        ("featureProfileMatchesOfficialWindowsRelease", Value::Bool(true)),
        ("compiler", Value::s(compiler_id)),
        ("compilerVersion", opt_str(util::file_version(&compiler))),
        ("visualStudioVersion", Value::s(vs.version.clone())),
        ("cmakeVersion", Value::s(cmake_version)),
        ("tools", Value::Array(tool_records)),
        ("configureArguments", Value::Array(configure.iter().map(|a| Value::s(a.clone())).collect())),
        ("compilerMitigations", Value::Array(vec![Value::s("/GS"), Value::s("/guard:cf")])),
        (
            "linkerMitigations",
            Value::Array(["/guard:cf", "/DYNAMICBASE", "/NXCOMPAT", "/HIGHENTROPYVA"].iter().map(|m| Value::s(*m)).collect()),
        ),
        ("cetCompatibilityClaimed", Value::Bool(false)),
        ("archiveGitMetadataAbsent", Value::Bool(true)),
        ("gitDiscoveryCeilingScopedAndRestored", Value::Bool(true)),
        ("dll", path_value(&dll)),
        ("dllBytes", Value::n(dll_bytes)),
        ("dllSha256", Value::s(file_sha256(&dll)?)),
        ("byteIdenticalBuildsPromised", Value::Bool(false)),
    ]);
    set_content(&output_root.join("build-provenance.json"), &[report.to_dotnet()], false)?;
    println!("{}", report.to_dotnet());
    Ok(report)
}

/// `$items | ConvertTo-Json`: one object serializes alone, several as an array.
fn pipeline_json(items: &[Value]) -> String {
    match items {
        [one] => one.to_dotnet(),
        many => Value::Array(many.to_vec()).to_dotnet(),
    }
}

fn first_line(cmd: &mut Command) -> String {
    cmd.output().ok().map(|o| String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").to_string()).unwrap_or_default()
}

fn resolve_cmake(vs: &VsShell, explicit: Option<&Path>) -> Res<PathBuf> {
    let name = explicit.map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "cmake.exe".into());
    vs.which(&name).ok_or_else(|| format!("The term '{name}' is not recognized as a name of a cmdlet, function, script file, or executable program."))
}

fn first_file_named(dir: &Path, name: &str) -> Option<PathBuf> {
    let mut all = Vec::new();
    visible_files(dir, &mut all).ok()?;
    all.into_iter().find(|p| p.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case(name)).unwrap_or(false))
}

/// `[regex]::Match($text, 'set\(NAME "([^"]+)"\)').Groups[1].Value`.
fn cmake_set_value(text: &str, name: &str) -> Option<String> {
    let needle = format!("set({name} \"");
    let start = text.find(&needle)? + needle.len();
    let rest = &text[start..];
    let end = rest.find('"')?;
    let value = &rest[..end];
    (rest[end..].starts_with("\")") && !value.is_empty()).then(|| value.to_string())
}

/// Download to `<archive>.<guid>.partial`, check the hash, then move it into
/// place (build-dobby.ps1 / build-capstone.ps1 download step).
fn fetch_pinned(archive: &Path, url: &str, sha: &str, mismatch: &str) -> Res<()> {
    if archive.exists() {
        return Ok(());
    }
    if let Some(parent) = archive.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let partial = PathBuf::from(format!("{}.{}.partial", archive.display(), util::guid_n()));
    util::download(url, &partial)?;
    if file_sha256(&partial)? != sha {
        return Err(mismatch.to_string());
    }
    fs::rename(&partial, archive).map_err(|e| e.to_string())
}

// ------------------------------------------------------ build-il2cppinterop

/// `"<sha256>  <path>\n"` for every file, sorted by path (ordinal), hashed:
/// the content pin of an Il2CppInterop source tree (pinned.rs).
pub fn source_content_sha256(records: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> = records.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut text = String::new();
    for (path, sha) in sorted {
        text.push_str(sha);
        text.push_str("  ");
        text.push_str(path);
        text.push('\n');
    }
    sha256_hex(text.as_bytes())
}

/// The CarX files laid over upstream v1.6.0, compiled in from
/// `xtask/il2cppinterop-carx` (the same bytes as CarX-Modding's
/// `src/Il2CppInterop`). Their hashes are pinned in `IL2CPP_CARX_OVERLAY`.
pub const IL2CPP_CARX_OVERLAY_BYTES: [(&str, &[u8]); 8] = [
    ("CARX-CHANGES.md", include_bytes!("../il2cppinterop-carx/CARX-CHANGES.md")),
    ("global.json", include_bytes!("../il2cppinterop-carx/global.json")),
    (
        "Il2CppInterop.Runtime/Il2CppInterop.Runtime.csproj",
        include_bytes!("../il2cppinterop-carx/Il2CppInterop.Runtime/Il2CppInterop.Runtime.csproj"),
    ),
    (
        "Il2CppInterop.Runtime/Injection/Hooks/Class_GetFieldDefaultValue_Hook.cs",
        include_bytes!("../il2cppinterop-carx/Il2CppInterop.Runtime/Injection/Hooks/Class_GetFieldDefaultValue_Hook.cs"),
    ),
    (
        "Il2CppInterop.Runtime/Injection/Hooks/GenericMethod_GetMethod_Unity6_Hook.cs",
        include_bytes!("../il2cppinterop-carx/Il2CppInterop.Runtime/Injection/Hooks/GenericMethod_GetMethod_Unity6_Hook.cs"),
    ),
    (
        "Il2CppInterop.Runtime/Injection/Hooks/MetadataCache_GetTypeInfoFromTypeDefinitionIndex_Hook.cs",
        include_bytes!("../il2cppinterop-carx/Il2CppInterop.Runtime/Injection/Hooks/MetadataCache_GetTypeInfoFromTypeDefinitionIndex_Hook.cs"),
    ),
    (
        "Il2CppInterop.Runtime/Injection/InjectorHelpers.cs",
        include_bytes!("../il2cppinterop-carx/Il2CppInterop.Runtime/Injection/InjectorHelpers.cs"),
    ),
    ("Il2CppInterop.Runtime/MemoryUtils.cs", include_bytes!("../il2cppinterop-carx/Il2CppInterop.Runtime/MemoryUtils.cs")),
];

/// Every file of a source archive below `<archive_root>/`, as (relative path,
/// bytes). Members outside that root, with backslashes, links or paths that
/// would leave `build_root` are refused, as are duplicates (ignoring case).
fn read_source_archive(source_bytes: &[u8], archive_root: &str, build_root: &Path, source_root: &Path) -> Res<Vec<(String, Vec<u8>)>> {
    let source_archive = Archive::parse_unchecked(source_bytes.to_vec()).map_err(|e| e.to_string())?;
    let read_member = |archive: &Archive, name: &str| -> Res<Vec<u8>> {
        let entry = archive.find(name).ok_or_else(|| format!("Required archive member is missing: {name}"))?;
        archive.read(entry).map_err(|e| e.to_string())
    };
    let mut seen = HashSet::new();
    let prefix = format!("{}{}", build_root.display(), std::path::MAIN_SEPARATOR);
    let mut upstream: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in &source_archive.entries {
        let relative = entry.name.strip_prefix(&format!("{archive_root}/")).unwrap_or("");
        let destination = full_path(&source_root.join(relative));
        let inside = destination.to_string_lossy().to_lowercase().starts_with(&prefix.to_lowercase());
        if !inside || !entry.name.starts_with(&format!("{archive_root}/")) || entry.name.contains('\\') || entry.is_symlink() {
            return Err(format!("Unsafe source archive member: {}", entry.name));
        }
        if entry.name.ends_with('/') {
            continue;
        }
        if !seen.insert(entry.name.to_lowercase()) {
            return Err("Duplicate source archive member.".into());
        }
        upstream.push((relative.to_string(), read_member(&source_archive, &entry.name)?));
    }
    Ok(upstream)
}

/// Write (relative path, bytes) pairs below `source_root`.
fn write_source_files<'a>(source_root: &Path, files: impl Iterator<Item = (&'a str, &'a [u8])>) -> Res<()> {
    for (relative, bytes) in files {
        let destination = source_root.wjoin(relative);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&destination, bytes).map_err(|e| format!("{}: {e}", destination.display()))?;
    }
    Ok(())
}

/// `Get-ChildItem -LiteralPath $sourceRoot -File -Recurse -Force | Sort-Object FullName`
/// as (relative path with `/`, SHA-256) records.
fn source_records(source_root: &Path) -> Res<Vec<(String, String)>> {
    let mut files = Vec::new();
    all_files(source_root, &mut files)?;
    let mut names: Vec<String> = files.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    sort_like_full_names(&mut names);
    let mut records: Vec<(String, String)> = Vec::new();
    for name in &names {
        let relative = name[source_root.to_string_lossy().len() + 1..].replace('\\', "/");
        records.push((relative, file_sha256(Path::new(name))?));
    }
    Ok(records)
}

/// `Get-ChildItem -File -Recurse -Force`: every file below `dir`.
fn all_files(dir: &Path, out: &mut Vec<PathBuf>) -> Res<()> {
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?;
        if meta.is_dir() && !util::is_reparse_point(&meta) {
            all_files(&e.path(), out)?;
        } else if meta.is_file() {
            out.push(e.path());
        }
    }
    Ok(())
}

/// Port of build-il2cppinterop.ps1. The script copies the committed
/// `src/Il2CppInterop` of CarX-Modding (upstream v1.6.0 with two upstream
/// cherry-picks and the CarX changes). xtask builds the same tree from the
/// pinned upstream v1.6.0 source archive with the CarX files of
/// `xtask/il2cppinterop-carx` laid over it, and refuses any result whose
/// content differs from that `src/Il2CppInterop`. The dotnet arguments, the
/// `<BuildRoot>/Il2CppInterop` layout (and so the PathMap) and the outputs
/// are the script's. Returns the build record.
pub fn build_il2cppinterop(project_root: &Path, source_zip: &Path, build_root: Option<&Path>) -> Res<Value> {
    let build_root = full_path(&build_root.map(Path::to_path_buf).unwrap_or_else(|| project_root.wjoin(".work/build/Il2CppInterop-source")));
    if build_root.exists() {
        return Err("BuildRoot must be a new directory; existing inputs and outputs are never overwritten.".into());
    }
    let upstream_commit = pinned::IL2CPP_COMMIT;
    let archive_root = format!("Il2CppInterop-{upstream_commit}");
    let source_root = build_root.join("Il2CppInterop");

    // Validate all input bytes before creating a build directory or executing tools.
    let source_bytes = fs::read(full_path(source_zip)).map_err(|e| format!("{}: {e}", source_zip.display()))?;
    let upstream = read_source_archive(&source_bytes, &archive_root, &build_root, &source_root)?;
    let upstream_records: Vec<(String, String)> = upstream.iter().map(|(p, b)| (p.clone(), sha256_hex(b))).collect();
    if source_content_sha256(&upstream_records) != pinned::IL2CPP_SOURCE_CONTENT_SHA256 {
        return Err("SourceZip does not match the pinned upstream Il2CppInterop v1.6.0 source.".into());
    }
    for ((path, bytes), (pinned_path, sha)) in IL2CPP_CARX_OVERLAY_BYTES.iter().zip(pinned::IL2CPP_CARX_OVERLAY.iter()) {
        if path != pinned_path || sha256_hex(bytes) != *sha {
            return Err(format!("A pinned CarX Il2CppInterop file is missing or changed: {path}"));
        }
    }

    fs::create_dir_all(&build_root).map_err(|e| e.to_string())?;
    let input_root = build_root.join("inputs");
    fs::create_dir_all(&input_root).map_err(|e| e.to_string())?;
    fs::write(input_root.join(format!("Il2CppInterop-source-{}.zip", &upstream_commit[..7])), &source_bytes).map_err(|e| e.to_string())?;
    write_source_files(&source_root, upstream.iter().map(|(p, b)| (p.as_str(), b.as_slice())))?;
    write_source_files(&source_root, IL2CPP_CARX_OVERLAY_BYTES.iter().copied())?;

    // From here on, the steps of build-il2cppinterop.ps1 after Copy-CommittedSource.
    let props = read_text(&source_root.join("Directory.Build.props"))?;
    if !props.contains("<VersionPrefix>1.6.0</VersionPrefix>") {
        return Err("src/Il2CppInterop is not the Il2CppInterop 1.6.0 source this script builds.".into());
    }
    let global = json::parse(&read_text(&source_root.join("global.json"))?)?;
    let sdk_ok = global.get("sdk").map(|sdk| {
        let field = |k: &str| sdk.get(k).and_then(Value::as_str).map(str::to_lowercase);
        field("version").as_deref() == Some("8.0.0") && field("rollForward").as_deref() == Some("latestmajor")
    });
    if sdk_ok != Some(true) {
        return Err("Unexpected SDK selection in src/Il2CppInterop/global.json.".into());
    }
    let records = source_records(&source_root)?;
    if records.len() != pinned::IL2CPP_CARX_FILES || source_content_sha256(&records) != pinned::IL2CPP_CARX_CONTENT_SHA256 {
        return Err("The patched source does not match src/Il2CppInterop of CarX-Modding.".into());
    }

    // Building Runtime also builds Common through its project reference.
    let project = source_root.wjoin("Il2CppInterop.Runtime/Il2CppInterop.Runtime.csproj");
    let arguments: Vec<String> = vec![
        "build".into(),
        project.to_string_lossy().into_owned(),
        "-c".into(),
        "Release".into(),
        "--nologo".into(),
        "-p:ContinuousIntegrationBuild=true".into(),
        "-p:EnableSourceControlManagerQueries=false".into(),
        format!("-p:SourceRevisionId={}", pinned::IL2CPP_SOURCE_REVISION_ID),
        format!("-p:RepositoryCommit={upstream_commit}"),
        "-p:RepositoryUrl=https://github.com/BepInEx/Il2CppInterop".into(),
        format!("-p:PathMap={}=/_/Il2CppInterop", source_root.display()),
    ];
    let sdk_out = Command::new("dotnet").arg("--version").current_dir(&source_root).output();
    let sdk = match sdk_out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).lines().filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" "),
        _ => return Err("An existing dotnet SDK could not be selected. No compiler will be installed.".into()),
    };
    if !tee_command(Command::new("dotnet").args(&arguments).current_dir(&source_root), &build_root.join("build.log"))? {
        return Err("The Il2CppInterop Runtime project did not build successfully.".into());
    }

    // Guard against accidental source changes during the build.
    for (path, sha) in &records {
        if file_sha256(&source_root.wjoin(path))? != *sha {
            return Err(format!("A source file changed during the build: {path}"));
        }
    }
    let record_values: Vec<Value> =
        records.iter().map(|(p, s)| Value::obj(vec![("path", Value::s(p.clone())), ("sha256", Value::s(s.clone()))])).collect();
    set_content(&input_root.join("source-files.json"), &[pipeline_json(&record_values)], false)?;
    let candidate_root = build_root.join("candidate");
    fs::create_dir_all(&candidate_root).map_err(|e| e.to_string())?;
    let mut outputs = Vec::new();
    for (file, target_framework, built) in pinned::IL2CPP_OUTPUTS {
        let built_dll = source_root.wjoin(built);
        if !built_dll.is_file() {
            return Err(format!("Expected build output was not found: {built}"));
        }
        let candidate = candidate_root.join(file);
        copy_item(&built_dll, &candidate)?;
        let bytes = fs::read(&candidate).map_err(|e| e.to_string())?;
        outputs.push(Value::obj(vec![
            ("file", Value::s(file)),
            ("packagePath", Value::s(format!("BepInEx/core/{file}"))),
            ("targetFramework", Value::s(target_framework)),
            ("candidate", path_value(&candidate)),
            ("bytes", Value::n(bytes.len() as u64)),
            ("sha256", Value::s(sha256_hex(&bytes))),
        ]));
    }
    let mut command = vec![Value::s("dotnet")];
    command.extend(arguments.iter().map(|a| Value::s(a.clone())));
    let record = Value::obj(vec![
        ("component", Value::s("Il2CppInterop")),
        ("version", Value::s("1.6.0")),
        ("upstreamTag", Value::s(pinned::IL2CPP_TAG)),
        ("upstreamCommit", Value::s(upstream_commit)),
        ("upstreamUrl", Value::s(format!("https://github.com/BepInEx/Il2CppInterop/tree/{upstream_commit}"))),
        ("cherryPicks", Value::Array(pinned::IL2CPP_CHERRY_PICKS.iter().map(|c| Value::s(*c)).collect())),
        ("sourceRevisionId", Value::s(pinned::IL2CPP_SOURCE_REVISION_ID)),
        ("sourceArchiveUrl", Value::s(pinned::IL2CPP_SOURCE_URL)),
        ("sourceArchiveSha256", Value::s(sha256_hex(&source_bytes))),
        ("sourceContentSha256", Value::s(pinned::IL2CPP_SOURCE_CONTENT_SHA256)),
        ("carxFiles", Value::s(pinned::IL2CPP_CARX_OVERLAY_DIR)),
        ("carxContentSha256", Value::s(pinned::IL2CPP_CARX_CONTENT_SHA256)),
        ("sourceChanges", Value::s(format!("{}/CARX-CHANGES.md", pinned::IL2CPP_CARX_OVERLAY_DIR))),
        ("sdk", Value::s(sdk)),
        ("configuration", Value::s("Release")),
        ("debugType", Value::s("embedded")),
        ("sourceFilesVerified", Value::n(records.len() as u64)),
        ("command", Value::Array(command)),
        ("outputs", Value::Array(outputs)),
        ("note", Value::s("Generator and HarmonySupport are not built; the runtime keeps the official BepInEx 6.0.0-be.793 files.")),
    ]);
    set_content(&build_root.join("build-record.json"), &[record.to_dotnet()], false)?;
    println!("{}", record.to_dotnet());
    Ok(record)
}

/// The candidate path of one output in a build-il2cppinterop or
/// build-bepinex-core record.
pub fn il2cppinterop_candidate(record: &Value, file: &str) -> Res<PathBuf> {
    record
        .get("outputs")
        .and_then(Value::as_array)
        .and_then(|outputs| outputs.iter().find(|o| o.get("file").and_then(Value::as_str) == Some(file)))
        .and_then(|o| o.get("candidate").and_then(Value::as_str))
        .map(PathBuf::from)
        .ok_or_else(|| format!("build-record.json has no {file} candidate"))
}

// ------------------------------------------------------- build-bepinex-core

/// The CarX files laid over upstream BepInEx dbc82f0 (be.793), compiled in
/// from `xtask/bepinex-carx` (the same bytes as CarX-Modding's
/// `src/BepInEx`). Their hashes are pinned in `BEPINEX_CARX_OVERLAY`.
pub const BEPINEX_CARX_OVERLAY_BYTES: [(&str, &[u8]); 2] = [
    ("CARX-CHANGES.md", include_bytes!("../bepinex-carx/CARX-CHANGES.md")),
    ("BepInEx.Core/Bootstrap/BaseChainloader.cs", include_bytes!("../bepinex-carx/BepInEx.Core/Bootstrap/BaseChainloader.cs")),
];

/// Port of build-bepinex-core.ps1. The script copies the committed
/// `src/BepInEx` of CarX-Modding (upstream dbc82f0 with the CarX change).
/// xtask builds the same tree from the pinned upstream source archive with
/// the CarX files of `xtask/bepinex-carx` laid over it, and refuses any
/// result whose content differs from that `src/BepInEx`. The dotnet
/// arguments, the `<BuildRoot>/BepInEx` layout (and so the PathMap), the
/// identity check and the outputs are the script's. Returns the build record.
pub fn build_bepinex_core(project_root: &Path, source_zip: &Path, build_root: Option<&Path>) -> Res<Value> {
    let build_root = full_path(&build_root.map(Path::to_path_buf).unwrap_or_else(|| project_root.wjoin(".work/build/BepInEx-Core-source")));
    if build_root.exists() {
        return Err("BuildRoot must be a new directory; existing inputs and outputs are never overwritten.".into());
    }
    let upstream_commit = pinned::BEPINEX_COMMIT;
    let version_suffix = pinned::BEPINEX_VERSION_SUFFIX;
    let source_revision_id = pinned::BEPINEX_SOURCE_REVISION_ID;
    let archive_root = format!("BepInEx-{upstream_commit}");
    let source_root = build_root.join("BepInEx");

    // Validate all input bytes before creating a build directory or executing tools.
    let source_bytes = fs::read(full_path(source_zip)).map_err(|e| format!("{}: {e}", source_zip.display()))?;
    let upstream = read_source_archive(&source_bytes, &archive_root, &build_root, &source_root)?;
    let upstream_records: Vec<(String, String)> = upstream.iter().map(|(p, b)| (p.clone(), sha256_hex(b))).collect();
    if source_content_sha256(&upstream_records) != pinned::BEPINEX_SOURCE_CONTENT_SHA256 {
        return Err("SourceZip does not match the pinned upstream BepInEx dbc82f0 (6.0.0-be.793) source.".into());
    }
    for ((path, bytes), (pinned_path, sha)) in BEPINEX_CARX_OVERLAY_BYTES.iter().zip(pinned::BEPINEX_CARX_OVERLAY.iter()) {
        if path != pinned_path || sha256_hex(bytes) != *sha {
            return Err(format!("A pinned CarX BepInEx file is missing or changed: {path}"));
        }
    }

    fs::create_dir_all(&build_root).map_err(|e| e.to_string())?;
    let input_root = build_root.join("inputs");
    fs::create_dir_all(&input_root).map_err(|e| e.to_string())?;
    fs::write(input_root.join(pinned::BEPINEX_SOURCE_FILE), &source_bytes).map_err(|e| e.to_string())?;
    write_source_files(&source_root, upstream.iter().map(|(p, b)| (p.as_str(), b.as_slice())))?;
    write_source_files(&source_root, BEPINEX_CARX_OVERLAY_BYTES.iter().copied())?;

    // From here on, the steps of build-bepinex-core.ps1 after Copy-CommittedSource.
    let props = read_text(&source_root.join("Directory.Build.props"))?;
    if !props.to_lowercase().contains("<versionprefix>6.0.0</versionprefix>") {
        return Err("src/BepInEx is not the BepInEx 6.0.0 source this script builds.".into());
    }
    let core_project = read_text(&source_root.wjoin("BepInEx.Core/BepInEx.Core.csproj"))?.to_lowercase();
    if !core_project.contains("<targetframeworks>net35;netstandard2.0</targetframeworks>")
        || !core_project.contains("<packagereference include=\"harmonyx\" version=\"2.10.2\" />")
    {
        return Err("src/BepInEx/BepInEx.Core is not the BepInEx.Core project this script builds.".into());
    }
    if !source_root.join("CARX-CHANGES.md").is_file() {
        return Err("src/BepInEx/CARX-CHANGES.md is missing.".into());
    }
    if source_root.join("global.json").exists() {
        return Err("Unexpected SDK selection file in src/BepInEx.".into());
    }
    let records = source_records(&source_root)?;
    if records.len() != pinned::BEPINEX_CARX_FILES || source_content_sha256(&records) != pinned::BEPINEX_CARX_CONTENT_SHA256 {
        return Err("The patched source does not match src/BepInEx of CarX-Modding.".into());
    }

    // Only the netstandard2.0 BepInEx.Core that BepInEx.Unity.IL2CPP loads is built.
    let project = source_root.wjoin("BepInEx.Core/BepInEx.Core.csproj");
    let arguments: Vec<String> = vec![
        "build".into(),
        project.to_string_lossy().into_owned(),
        "-c".into(),
        "Release".into(),
        "-f".into(),
        "netstandard2.0".into(),
        "--nologo".into(),
        "-p:ContinuousIntegrationBuild=true".into(),
        "-p:EnableSourceControlManagerQueries=false".into(),
        "-p:GeneratePackageOnBuild=false".into(),
        format!("-p:VersionSuffix={version_suffix}"),
        format!("-p:SourceRevisionId={source_revision_id}"),
        format!("-p:RepositoryCommit={upstream_commit}"),
        "-p:RepositoryUrl=https://github.com/BepInEx/BepInEx".into(),
        format!("-p:PathMap={}=/_/BepInEx", source_root.display()),
    ];
    let sdk_out = Command::new("dotnet").arg("--version").current_dir(&source_root).output();
    let sdk = match sdk_out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).lines().filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" "),
        _ => return Err("An existing dotnet SDK could not be selected. No compiler will be installed.".into()),
    };
    if !tee_command(Command::new("dotnet").args(&arguments).current_dir(&source_root), &build_root.join("build.log"))? {
        return Err("The BepInEx.Core project did not build successfully.".into());
    }

    // Guard against accidental source changes during the build.
    for (path, sha) in &records {
        if file_sha256(&source_root.wjoin(path))? != *sha {
            return Err(format!("A source file changed during the build: {path}"));
        }
    }
    let record_values: Vec<Value> =
        records.iter().map(|(p, s)| Value::obj(vec![("path", Value::s(p.clone())), ("sha256", Value::s(s.clone()))])).collect();
    set_content(&input_root.join("source-files.json"), &[pipeline_json(&record_values)], false)?;
    let candidate_root = build_root.join("candidate");
    fs::create_dir_all(&candidate_root).map_err(|e| e.to_string())?;
    let (file, target_framework, built) = pinned::BEPINEX_CORE_OUTPUT;
    let built_dll = source_root.wjoin(built);
    if !built_dll.is_file() {
        return Err(format!("Expected build output was not found: {built}"));
    }
    let candidate = candidate_root.join(file);
    copy_item(&built_dll, &candidate)?;
    // The official be.793 BepInEx.Core has assembly version 6.0.0.0; plugins
    // and the other BepInEx assemblies bind to it.
    let identity = util::assembly_identity(&candidate).ok_or_else(|| format!("Cannot read the identity of the built {file}."))?;
    if identity.name != "BepInEx.Core"
        || identity.version != pinned::BEPINEX_CORE_ASSEMBLY_VERSION
        || identity.product_version != pinned::BEPINEX_CORE_INFORMATIONAL_VERSION
    {
        return Err(format!("Unexpected identity of the built {file}: {}, {}", identity.full_name, identity.product_version));
    }
    let bytes = fs::read(&candidate).map_err(|e| e.to_string())?;
    let outputs = vec![Value::obj(vec![
        ("file", Value::s(file)),
        ("packagePath", Value::s(format!("BepInEx/core/{file}"))),
        ("targetFramework", Value::s(target_framework)),
        ("candidate", path_value(&candidate)),
        ("bytes", Value::n(bytes.len() as u64)),
        ("sha256", Value::s(sha256_hex(&bytes))),
        ("assemblyVersion", Value::s(pinned::BEPINEX_CORE_ASSEMBLY_VERSION)),
        ("informationalVersion", Value::s(pinned::BEPINEX_CORE_INFORMATIONAL_VERSION)),
    ])];
    let mut command = vec![Value::s("dotnet")];
    command.extend(arguments.iter().map(|a| Value::s(a.clone())));
    let record = Value::obj(vec![
        ("component", Value::s("BepInEx.Core")),
        ("version", Value::s(format!("6.0.0-{version_suffix}"))),
        ("upstreamCommit", Value::s(upstream_commit)),
        ("upstreamUrl", Value::s(format!("https://github.com/BepInEx/BepInEx/tree/{upstream_commit}"))),
        ("sourceRevisionId", Value::s(source_revision_id)),
        ("sourceArchiveUrl", Value::s(pinned::BEPINEX_SOURCE_URL)),
        ("sourceArchiveSha256", Value::s(sha256_hex(&source_bytes))),
        ("sourceContentSha256", Value::s(pinned::BEPINEX_SOURCE_CONTENT_SHA256)),
        ("carxFiles", Value::s(pinned::BEPINEX_CARX_OVERLAY_DIR)),
        ("carxContentSha256", Value::s(pinned::BEPINEX_CARX_CONTENT_SHA256)),
        ("sourceChanges", Value::s(format!("{}/CARX-CHANGES.md", pinned::BEPINEX_CARX_OVERLAY_DIR))),
        ("sdk", Value::s(sdk)),
        ("configuration", Value::s("Release")),
        ("debugType", Value::s("embedded")),
        ("sourceFilesVerified", Value::n(records.len() as u64)),
        ("command", Value::Array(command)),
        ("outputs", Value::Array(outputs)),
        ("note", Value::s("Only BepInEx.Core is built; every other BepInEx file is the official 6.0.0-be.793 file.")),
    ]);
    set_content(&build_root.join("build-record.json"), &[record.to_dotnet()], false)?;
    println!("{}", record.to_dotnet());
    Ok(record)
}

/// `& cmd 2>&1 | Tee-Object -FilePath <log>`: stdout and stderr lines go to
/// the console and to the log (one line + CRLF each). Returns success.
fn tee_command(cmd: &mut Command, log: &Path) -> Res<bool> {
    let (reader, writer) = std::io::pipe().map_err(|e| e.to_string())?;
    let writer2 = writer.try_clone().map_err(|e| e.to_string())?;
    let mut child = cmd.stdin(Stdio::null()).stdout(writer).stderr(writer2).spawn().map_err(|e| e.to_string())?;
    // Drop our copies of the write end (moved into the Command) so EOF arrives.
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    let mut file = fs::File::create(log).map_err(|e| format!("{}: {e}", log.display()))?;
    let mut lines = BufReader::new(reader);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = lines.read_until(b'\n', &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let text = String::from_utf8_lossy(&buf);
        let line = text.trim_end_matches(['\r', '\n']);
        println!("{line}");
        file.write_all(line.as_bytes()).and_then(|_| file.write_all(b"\r\n")).map_err(|e| e.to_string())?;
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    Ok(status.success())
}

// ------------------------------------------------------------ build-release

pub struct ReleaseOptions {
    pub version: String,
    pub destination: Option<PathBuf>,
    pub reviewed_runtime_zip: Option<PathBuf>,
    pub loader_repository: String,
}

/// Port of build-release.ps1.
pub fn build_release(project_root: &Path, workspace: &Path, opts: &ReleaseOptions) -> Res<()> {
    package::validate_version(&opts.version)?;
    let scratch = std::env::temp_dir().join(format!("carx-{}", &util::guid_n()[..12]));
    fs::create_dir(&scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
    let dobby_dll = if let Some(zip) = &opts.reviewed_runtime_zip {
        let runtime = fs::canonicalize(zip).map(|p| util::strip_verbatim(&p)).map_err(|e| format!("{}: {e}", zip.display()))?;
        let bytes = fs::read(&runtime).map_err(|e| e.to_string())?;
        if !sha256_hex(&bytes).eq_ignore_ascii_case(pinned::REVIEWED_RUNTIME_SHA256) {
            return Err("ReviewedRuntimeZip is not the immutable 2026.11.07.2 dependency source.".into());
        }
        let archive = Archive::parse_unchecked(bytes).map_err(|e| e.to_string())?;
        // The Capstone DLL the script also extracted is no longer used.
        for (name, member) in pinned::REVIEWED_RUNTIME_DEPENDENCIES.iter().filter(|(n, _)| *n != "capstone.dll") {
            let entry = archive.find(member).ok_or_else(|| format!("Reviewed runtime is missing {name}."))?;
            let data = archive.read(entry).map_err(|e| e.to_string())?;
            let target = scratch.join(name);
            if target.exists() {
                return Err(format!("The file '{}' already exists.", target.display()));
            }
            util::write_with_time(&target, &data, localtime::system_time_of_dos(entry.modified))?;
        }
        scratch.join("dobby.dll")
    } else {
        let dobby_root = scratch.join("dobby");
        let dobby = build_dobby(project_root, &DobbyOptions { build_root: dobby_root, source_archive: None, cmake_path: None })?;
        PathBuf::from(dobby.get("dll").and_then(Value::as_str).ok_or("build-provenance.json has no dll")?)
    };
    // Il2CppInterop Runtime and Common are always built: the reviewed runtime
    // holds the 1.5.3 files they replace.
    let interop_root = scratch.join("il2cppinterop");
    let interop_zip = scratch.join("Il2CppInterop-source.zip");
    util::download(pinned::IL2CPP_SOURCE_URL, &interop_zip)?;
    let interop = build_il2cppinterop(project_root, &interop_zip, Some(&interop_root))?;
    let runtime_dll = il2cppinterop_candidate(&interop, "Il2CppInterop.Runtime.dll")?;
    let common_dll = il2cppinterop_candidate(&interop, "Il2CppInterop.Common.dll")?;
    // BepInEx.Core is always built: it replaces the official be.793 file
    // with the CarX change.
    let core_root = scratch.join("bepinex-core");
    let core_zip = scratch.join("BepInEx-source.zip");
    util::download(pinned::BEPINEX_SOURCE_URL, &core_zip)?;
    let core = build_bepinex_core(project_root, &core_zip, Some(&core_root))?;
    let bepinex_core_dll = il2cppinterop_candidate(&core, "BepInEx.Core.dll")?;
    build(project_root, workspace, false)?;
    let report = package::package(&PackageInputs {
        project_root: project_root.to_path_buf(),
        loader_root: workspace.to_path_buf(),
        loader_repository: opts.loader_repository.clone(),
        version: opts.version.clone(),
        destination: opts.destination.clone(),
        dobby_dll,
        il2cpp_runtime_dll: runtime_dll,
        il2cpp_common_dll: common_dll,
        bepinex_core_dll,
        bepinex_url: pinned::BEPINEX_URL.into(),
        bepinex_sha256: pinned::BEPINEX_ARCHIVE_SHA256.into(),
    })?;
    print_package_report(&report);
    let source = package::export_source(&ExportInputs {
        project_root: project_root.to_path_buf(),
        loader_root: workspace.to_path_buf(),
        version: opts.version.clone(),
    })?;
    println!("{}", source.display());
    Ok(())
}

/// The `[pscustomobject]` package.ps1 returns.
pub fn print_package_report(r: &package::PackageReport) {
    println!();
    println!("ZipPath   : {}", r.zip_path.display());
    println!("StagePath : {}", r.stage_path.display());
    println!("SHA256    : {}", r.sha256);
    println!("FileCount : {}", r.file_count);
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmake_compiler_id_regex() {
        let text = "set(CMAKE_CXX_COMPILER \"cl.exe\")\nset(CMAKE_CXX_COMPILER_ID \"MSVC\")\n";
        assert_eq!(cmake_set_value(text, "CMAKE_CXX_COMPILER_ID").as_deref(), Some("MSVC"));
        assert_eq!(cmake_set_value(text, "CMAKE_C_COMPILER_ID"), None);
    }

    #[test]
    fn pipeline_json_single_and_many() {
        let a = Value::obj(vec![("path", Value::s("a"))]);
        assert!(pipeline_json(std::slice::from_ref(&a)).starts_with('{'));
        assert!(pipeline_json(&[a.clone(), a]).starts_with('['));
    }

    #[test]
    fn il2cppinterop_rejects_wrong_source_before_creating_build_root() {
        let dir = std::env::temp_dir().join(format!("xtask-il2cppinterop-{}", util::guid_n()));
        fs::create_dir_all(&dir).unwrap();
        let root = dir.join("build");
        // Not a ZIP at all.
        let zip = dir.join("src.zip");
        fs::write(&zip, b"not the pinned archive").unwrap();
        assert!(build_il2cppinterop(&dir, &zip, Some(&root)).is_err());
        assert!(!root.exists());
        // A well-formed archive whose files are not upstream v1.6.0.
        let mut w = crate::zip::Writer::new();
        let t = crate::zip::DosTime::from_parts(2026, 12, 2, 0, 0, 0);
        let top = format!("Il2CppInterop-{}/", pinned::IL2CPP_COMMIT);
        w.add_dir(&top, t).unwrap();
        w.add_file(&format!("{top}global.json"), b"{}", t).unwrap();
        fs::write(&zip, w.finish().unwrap()).unwrap();
        let err = build_il2cppinterop(&dir, &zip, Some(&root)).unwrap_err();
        assert!(err.contains("pinned upstream Il2CppInterop v1.6.0 source"), "{err}");
        assert!(!root.exists());
        // Members outside the archive root are refused.
        let mut w = crate::zip::Writer::new();
        w.add_file("elsewhere/global.json", b"{}", t).unwrap();
        fs::write(&zip, w.finish().unwrap()).unwrap();
        let err = build_il2cppinterop(&dir, &zip, Some(&root)).unwrap_err();
        assert!(err.contains("Unsafe source archive member"), "{err}");
        assert!(!root.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn il2cppinterop_overlay_matches_pins() {
        assert_eq!(IL2CPP_CARX_OVERLAY_BYTES.len(), pinned::IL2CPP_CARX_OVERLAY.len());
        for ((path, bytes), (pinned_path, sha)) in IL2CPP_CARX_OVERLAY_BYTES.iter().zip(pinned::IL2CPP_CARX_OVERLAY.iter()) {
            assert_eq!(path, pinned_path);
            assert_eq!(sha256_hex(bytes), *sha, "{path}");
        }
        let notes = std::str::from_utf8(IL2CPP_CARX_OVERLAY_BYTES[0].1).unwrap();
        assert!(notes.contains(pinned::IL2CPP_COMMIT) && notes.contains(pinned::IL2CPP_SOURCE_REVISION_ID));
        assert!(pinned::IL2CPP_CHERRY_PICKS.iter().all(|c| notes.contains(c)));
        let global = std::str::from_utf8(IL2CPP_CARX_OVERLAY_BYTES[1].1).unwrap();
        assert!(global.contains("\"rollForward\": \"latestMajor\""));
        let project = std::str::from_utf8(IL2CPP_CARX_OVERLAY_BYTES[2].1).unwrap();
        assert!(!project.contains("TerraFX"));
    }

    #[test]
    fn bepinex_core_rejects_wrong_source_before_creating_build_root() {
        let dir = std::env::temp_dir().join(format!("xtask-bepinex-core-{}", util::guid_n()));
        fs::create_dir_all(&dir).unwrap();
        let root = dir.join("build");
        let zip = dir.join("src.zip");
        fs::write(&zip, b"not the pinned archive").unwrap();
        assert!(build_bepinex_core(&dir, &zip, Some(&root)).is_err());
        assert!(!root.exists());
        // A well-formed archive whose files are not upstream dbc82f0.
        let mut w = crate::zip::Writer::new();
        let t = crate::zip::DosTime::from_parts(2026, 12, 19, 0, 0, 0);
        let top = format!("BepInEx-{}/", pinned::BEPINEX_COMMIT);
        w.add_dir(&top, t).unwrap();
        w.add_file(&format!("{top}Directory.Build.props"), b"<Project />", t).unwrap();
        fs::write(&zip, w.finish().unwrap()).unwrap();
        let err = build_bepinex_core(&dir, &zip, Some(&root)).unwrap_err();
        assert!(err.contains("pinned upstream BepInEx dbc82f0"), "{err}");
        assert!(!root.exists());
        // Members outside the archive root, and duplicates, are refused.
        let mut w = crate::zip::Writer::new();
        w.add_file("elsewhere/Directory.Build.props", b"x", t).unwrap();
        fs::write(&zip, w.finish().unwrap()).unwrap();
        let err = build_bepinex_core(&dir, &zip, Some(&root)).unwrap_err();
        assert!(err.contains("Unsafe source archive member"), "{err}");
        let mut w = crate::zip::Writer::new();
        w.add_file(&format!("{top}a.txt"), b"x", t).unwrap();
        w.add_file(&format!("{top}A.TXT"), b"y", t).unwrap();
        fs::write(&zip, w.finish().unwrap()).unwrap();
        let err = build_bepinex_core(&dir, &zip, Some(&root)).unwrap_err();
        assert!(err.contains("Duplicate source archive member"), "{err}");
        assert!(!root.exists());
        // An existing build root is never reused.
        fs::create_dir_all(&root).unwrap();
        let err = build_bepinex_core(&dir, &zip, Some(&root)).unwrap_err();
        assert!(err.contains("BuildRoot must be a new directory"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bepinex_overlay_matches_pins() {
        assert_eq!(BEPINEX_CARX_OVERLAY_BYTES.len(), pinned::BEPINEX_CARX_OVERLAY.len());
        for ((path, bytes), (pinned_path, sha)) in BEPINEX_CARX_OVERLAY_BYTES.iter().zip(pinned::BEPINEX_CARX_OVERLAY.iter()) {
            assert_eq!(path, pinned_path);
            assert_eq!(sha256_hex(bytes), *sha, "{path}");
        }
        let notes = std::str::from_utf8(BEPINEX_CARX_OVERLAY_BYTES[0].1).unwrap();
        assert!(notes.contains(pinned::BEPINEX_COMMIT) && notes.contains(pinned::BEPINEX_CORE_INFORMATIONAL_VERSION));
        assert!(notes.contains("6.0.0-be.793") && notes.contains("BaseChainloader.cs"));
        // The chainloader change: a UTF-8 BOM and LF line endings as upstream,
        // the snapshot before the plugin's code, and the revert after the
        // unchanged error line.
        let chainloader = BEPINEX_CARX_OVERLAY_BYTES[1].1;
        assert!(chainloader.starts_with(b"\xef\xbb\xbf") && !chainloader.contains(&b'\r'));
        let text = std::str::from_utf8(&chainloader[3..]).unwrap();
        let snapshot = text.find("harmonyOwnersBeforeLoad = TryGetHarmonyPatchOwners();").unwrap();
        let module_ctor = text.find("TryRunModuleCtor(plugin, ass);").unwrap();
        let error = text.find("$\"Error loading [{plugin}]: ").unwrap();
        let revert = text.find("RevertHarmonyPatches(plugin, harmonyOwnersBeforeLoad);").unwrap();
        assert!(snapshot < module_ctor && error < revert);
        assert!(text.contains("HarmonyLib.Harmony.UnpatchID(owner);"));
        assert!(text.contains("$\"Reverted {applied - remaining} Harmony patch(es) from [{plugin}] after it failed to load\""));
        assert_eq!(pinned::BEPINEX_CORE_INFORMATIONAL_VERSION, format!("6.0.0-{}+{}", pinned::BEPINEX_VERSION_SUFFIX, pinned::BEPINEX_SOURCE_REVISION_ID));
        assert_eq!(pinned::BEPINEX_SOURCE_REVISION_ID, format!("{}.carx", pinned::BEPINEX_COMMIT));
        assert!(pinned::BEPINEX_URL.contains(&pinned::BEPINEX_COMMIT[..7]) && pinned::BEPINEX_ARCHIVE_NAME.contains(&pinned::BEPINEX_COMMIT[..7]));
        assert!(pinned::BEPINEX_SOURCE_URL.ends_with(pinned::BEPINEX_COMMIT));
    }

    #[test]
    fn source_content_digest_is_order_independent() {
        let a = vec![("b/x.cs".to_string(), "01".to_string()), ("a.txt".to_string(), "02".to_string())];
        let b = vec![a[1].clone(), a[0].clone()];
        assert_eq!(source_content_sha256(&a), source_content_sha256(&b));
        assert_eq!(source_content_sha256(&a), sha256_hex(b"02  a.txt\n01  b/x.cs\n"));
    }

    #[test]
    fn dobby_rejects_changed_pinned_inputs() {
        let dir = std::env::temp_dir().join(format!("xtask-dobby-{}", util::guid_n()));
        fs::create_dir_all(dir.wjoin("patches/dobby")).unwrap();
        fs::write(dir.join(pinned::DOBBY_RESOURCE), b"changed").unwrap();
        fs::write(dir.join(pinned::DOBBY_INTEGRATION), b"changed").unwrap();
        let err = build_dobby(&dir, &DobbyOptions { build_root: dir.join("b"), source_archive: None, cmake_path: None }).unwrap_err();
        assert!(err.contains("A pinned Dobby build input is missing or changed"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
