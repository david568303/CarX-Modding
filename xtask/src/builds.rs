//! Ports of build.ps1, build-doorstop.ps1, build-dobby.ps1,
//! build-il2cpp-common.ps1 and build-release.ps1.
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
//! * `build-dobby` and `build-il2cpp-common` drive the installed MSVC/CMake
//!   and dotnet SDK with the same pinned, hash-checked inputs, arguments and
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

// ------------------------------------------------------ build-il2cpp-common

pub enum CommonInput {
    SourceZip(PathBuf),
    RuntimeZip(PathBuf),
}

/// Port of build-il2cpp-common.ps1. Returns the build record.
pub fn build_il2cpp_common(project_root: &Path, input: &CommonInput, build_root: Option<&Path>) -> Res<Value> {
    let build_root = full_path(&build_root.map(Path::to_path_buf).unwrap_or_else(|| project_root.wjoin(".work/build/Il2CppInterop.Common-source")));
    if build_root.exists() {
        return Err("BuildRoot must be a new directory; existing inputs and outputs are never overwritten.".into());
    }
    let source_commit = pinned::IL2CPP_COMMIT;
    let archive_root = format!("Il2CppInterop-{source_commit}");
    let source_root = build_root.join(&archive_root);
    let mut original_common: Option<Vec<u8>> = None;
    let mut input_runtime_sha256: Option<String> = None;

    let read_member = |archive: &Archive, name: &str| -> Res<Vec<u8>> {
        let entry = archive.find(name).ok_or_else(|| format!("Required archive member is missing: {name}"))?;
        archive.read(entry).map_err(|e| e.to_string())
    };
    let source_bytes = match input {
        CommonInput::RuntimeZip(path) => {
            let path = full_path(path);
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let hash = sha256_hex(&bytes);
            if hash != pinned::IL2CPP_AUDITED_RUNTIME_SHA256 {
                return Err("RuntimeZip does not match the pinned audited build.".into());
            }
            input_runtime_sha256 = Some(hash);
            let runtime = Archive::parse_unchecked(bytes).map_err(|e| e.to_string())?;
            let source = read_member(&runtime, "BepInEx/compatibility/sources/Il2CppInterop-source-dbda1cb.zip")?;
            let common = read_member(&runtime, "BepInEx/core/Il2CppInterop.Common.dll")?;
            if sha256_hex(&common) != pinned::IL2CPP_ORIGINAL_COMMON_SHA256 {
                return Err("Original Common DLL does not match the audited upstream file.".into());
            }
            original_common = Some(common);
            source
        }
        CommonInput::SourceZip(path) => fs::read(full_path(path)).map_err(|e| format!("{}: {e}", path.display()))?,
    };
    if sha256_hex(&source_bytes) != pinned::IL2CPP_SOURCE_SHA256 {
        return Err("SourceZip does not match the pinned official corresponding source.".into());
    }
    let source_archive = Archive::parse_unchecked(source_bytes.clone()).map_err(|e| e.to_string())?;
    let mut seen = HashSet::new();
    let prefix = format!("{}{}", build_root.display(), std::path::MAIN_SEPARATOR);
    for entry in &source_archive.entries {
        let destination = full_path(&build_root.join(&entry.name));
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
    }
    fs::create_dir_all(&build_root).map_err(|e| e.to_string())?;
    let input_root = build_root.join("inputs");
    fs::create_dir_all(&input_root).map_err(|e| e.to_string())?;
    fs::write(input_root.join("Il2CppInterop-source-dbda1cb.zip"), &source_bytes).map_err(|e| e.to_string())?;
    if let Some(common) = &original_common {
        fs::write(input_root.join("Il2CppInterop.Common.original.dll"), common).map_err(|e| e.to_string())?;
    }
    let mut records: Vec<(String, String)> = Vec::new();
    for entry in &source_archive.entries {
        let destination = full_path(&build_root.join(&entry.name));
        if entry.name.ends_with('/') {
            fs::create_dir_all(&destination).map_err(|e| e.to_string())?;
            continue;
        }
        let bytes = read_member(&source_archive, &entry.name)?;
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&destination, &bytes).map_err(|e| format!("{}: {e}", destination.display()))?;
        records.push((entry.name[archive_root.len() + 1..].to_string(), sha256_hex(&bytes)));
    }

    // Supported SDK selection only: global.json rollForward latestFeature -> latestMajor.
    let global_path = source_root.join("global.json");
    let global_original = read_text(&global_path)?;
    set_content(&input_root.join("global.original.json"), &[global_original.as_str()], false)?;
    let mut global = json::parse(&global_original)?;
    let sdk_ok = global.get("sdk").map(|sdk| {
        let field = |k: &str| sdk.get(k).and_then(Value::as_str).map(str::to_lowercase);
        field("version").as_deref() == Some("8.0.0") && field("rollForward").as_deref() == Some("latestfeature")
    });
    if sdk_ok != Some(true) {
        return Err("Unexpected upstream SDK selection configuration.".into());
    }
    if let Value::Object(items) = &mut global {
        for (k, v) in items.iter_mut() {
            if k == "sdk" {
                if let Value::Object(sdk) = v {
                    for (sk, sv) in sdk.iter_mut() {
                        if sk == "rollForward" {
                            *sv = Value::s("latestMajor");
                        }
                    }
                }
            }
        }
    }
    set_content(&global_path, &[global.to_dotnet()], false)?;

    let project = source_root.wjoin("Il2CppInterop.Common/Il2CppInterop.Common.csproj");
    let arguments: Vec<String> = vec![
        "build".into(),
        project.to_string_lossy().into_owned(),
        "-c".into(),
        "Release".into(),
        "--nologo".into(),
        "-p:ContinuousIntegrationBuild=true".into(),
        "-p:EnableSourceControlManagerQueries=false".into(),
        format!("-p:SourceRevisionId={source_commit}"),
        format!("-p:RepositoryCommit={source_commit}"),
        "-p:RepositoryUrl=https://github.com/BepInEx/Il2CppInterop".into(),
        format!("-p:PathMap={}=/_/Il2CppInterop", source_root.display()),
    ];
    let sdk_out = Command::new("dotnet").arg("--version").current_dir(&source_root).output();
    let sdk = match sdk_out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).lines().filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" "),
        _ => return Err("An existing dotnet SDK could not be selected. No compiler will be installed.".into()),
    };
    if !tee_command(Command::new("dotnet").args(&arguments).current_dir(&source_root), &build_root.join("build.log"))? {
        return Err("The unchanged upstream Common project did not build successfully.".into());
    }
    for (path, sha) in &records {
        if path == "global.json" {
            continue;
        }
        if file_sha256(&source_root.join(path))? != *sha {
            return Err(format!("An upstream source file changed: {path}"));
        }
    }
    let record_values: Vec<Value> =
        records.iter().map(|(p, s)| Value::obj(vec![("path", Value::s(p.clone())), ("sha256", Value::s(s.clone()))])).collect();
    set_content(&input_root.join("source-files.json"), &[pipeline_json(&record_values)], false)?;
    let built_dll = source_root.wjoin("bin/Il2CppInterop.Common/netstandard2.0/Il2CppInterop.Common.dll");
    if !built_dll.is_file() {
        return Err("Expected upstream Common output was not found.".into());
    }
    let candidate_root = build_root.join("candidate");
    fs::create_dir_all(&candidate_root).map_err(|e| e.to_string())?;
    let candidate = candidate_root.join("Il2CppInterop.Common.dll");
    copy_item(&built_dll, &candidate)?;
    let candidate_bytes = fs::read(&candidate).map_err(|e| e.to_string())?;
    let mut command = vec![Value::s("dotnet")];
    command.extend(arguments.iter().map(|a| Value::s(a.clone())));
    let record = Value::obj(vec![
        ("sourceCommit", Value::s(source_commit)),
        ("sourceArchiveSha256", Value::s(pinned::IL2CPP_SOURCE_SHA256)),
        ("sourceArchiveUrl", Value::s(pinned::IL2CPP_SOURCE_URL)),
        ("inputRuntimeSha256", opt_str(input_runtime_sha256)),
        ("originalCommonSha256", Value::s(pinned::IL2CPP_ORIGINAL_COMMON_SHA256)),
        ("sdk", Value::s(sdk)),
        ("configuration", Value::s("Release")),
        ("targetFramework", Value::s("netstandard2.0")),
        ("debugType", Value::s("embedded")),
        ("sourceFilesVerified", Value::n(records.len() as u64)),
        ("sourceChanges", Value::Array(vec![Value::s("global.json: sdk.rollForward latestFeature -> latestMajor; SDK selection only")])),
        ("command", Value::Array(command)),
        ("candidate", path_value(&candidate)),
        ("bytes", Value::n(candidate_bytes.len() as u64)),
        ("sha256", Value::s(sha256_hex(&candidate_bytes))),
        ("note", Value::s("The DLL is a compatible source-build candidate; a scanner result must be verified separately.")),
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
    let (dobby_dll, common_dll) = if let Some(zip) = &opts.reviewed_runtime_zip {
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
        (scratch.join("dobby.dll"), scratch.join("Il2CppInterop.Common.dll"))
    } else {
        let dobby_root = scratch.join("dobby");
        let common_root = scratch.join("common");
        let dobby = build_dobby(project_root, &DobbyOptions { build_root: dobby_root, source_archive: None, cmake_path: None })?;
        let common_zip = scratch.join("Il2CppInterop-source.zip");
        util::download(pinned::IL2CPP_SOURCE_URL, &common_zip)?;
        let common = build_il2cpp_common(project_root, &CommonInput::SourceZip(common_zip), Some(&common_root))?;
        let dobby_dll = dobby.get("dll").and_then(Value::as_str).ok_or("build-provenance.json has no dll")?.to_string();
        let common_dll = common.get("candidate").and_then(Value::as_str).ok_or("build-record.json has no candidate")?.to_string();
        (PathBuf::from(dobby_dll), PathBuf::from(common_dll))
    };
    build(project_root, workspace, false)?;
    let report = package::package(&PackageInputs {
        project_root: project_root.to_path_buf(),
        loader_root: workspace.to_path_buf(),
        loader_repository: opts.loader_repository.clone(),
        version: opts.version.clone(),
        destination: opts.destination.clone(),
        dobby_dll,
        il2cpp_common_dll: common_dll,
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
    fn il2cpp_common_rejects_wrong_source_before_creating_build_root() {
        let dir = std::env::temp_dir().join(format!("xtask-common-{}", util::guid_n()));
        fs::create_dir_all(&dir).unwrap();
        let zip = dir.join("src.zip");
        fs::write(&zip, b"not the pinned archive").unwrap();
        let root = dir.join("build");
        let err = build_il2cpp_common(&dir, &CommonInput::SourceZip(zip), Some(&root)).unwrap_err();
        assert!(err.contains("pinned official corresponding source"), "{err}");
        assert!(!root.exists());
        let _ = fs::remove_dir_all(&dir);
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
