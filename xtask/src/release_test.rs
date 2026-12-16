//! Port of test-release.ps1: an opt-in, local-only, fresh-extraction game
//! launch test. Without a game installation (`--game-directory` or
//! `CARX_GAME_DIRECTORY`) and the built verification plugin it stops with the
//! same errors the script raised.
//!
//! The checks, staging rules, evidence files and `result.json` layout are the
//! script's. `result.json` is written with Newtonsoft layout (CRLF).

use crate::json::{self, Value};
use crate::localtime;
use crate::sha256::sha256_hex;
use crate::util::{WinJoin, self, file_sha256, full_path, set_content, Res};
use crate::zip::Archive;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime};

pub struct TestOptions {
    pub zip_path: PathBuf,
    pub game_directory: Option<PathBuf>,
    pub run_base: Option<PathBuf>,
    pub reuse_game_copy_from: Option<PathBuf>,
    pub timeout_seconds: u64,
    pub strip_debug_directories: bool,
}

const ROOT_BINARIES: [&str; 7] = [
    "CarX Drift Racing Online 2.exe",
    "UnityPlayer.dll",
    "GameAssembly.dll",
    "baselib.dll",
    "nvngx_dlss.dll",
    "NVUnityPlugin.dll",
    "UnityCrashHandler64.exe",
];
const METADATA_INPUT: &str = "CarX Drift Racing Online 2_Data\\il2cpp_data\\Metadata\\global-metadata.dat";
const GAME_TREES: [&str; 2] = ["CarX Drift Racing Online 2_Data", "D3D12"];
const PROCESS_NAME: &str = "CarX Drift Racing Online 2";

fn input_files() -> Vec<&'static str> {
    ROOT_BINARIES.iter().copied().chain([METADATA_INPUT]).collect()
}

fn trim_backslash(p: &Path) -> String {
    p.to_string_lossy().trim_end_matches('\\').to_string()
}

/// `Assert-ChildPath`: the full candidate path must lie below `base`.
fn assert_child_path(base: &Path, candidate: &Path) -> Res<PathBuf> {
    let base_full = trim_backslash(&full_path(base));
    let cand = full_path(candidate);
    if !cand.to_string_lossy().to_lowercase().starts_with(&format!("{}\\", base_full.to_lowercase())) {
        return Err(format!("Path escaped its intended directory: {}", cand.display()));
    }
    Ok(cand)
}

fn assert_ordinary_directory(p: &Path) -> Res<()> {
    let meta = fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !meta.is_dir() || util::is_reparse_point(&meta) {
        return Err(format!("Expected an ordinary directory: {}", p.display()));
    }
    Ok(())
}

fn assert_outside_game(dir: &Path, game_root: &str) -> Res<()> {
    let d = dir.to_string_lossy().to_lowercase();
    let g = game_root.to_lowercase();
    if d == g || d.starts_with(&format!("{g}\\")) {
        return Err("Test staging and evidence must be outside the original game installation.".into());
    }
    let mut cur = Some(dir.to_path_buf());
    while let Some(p) = cur {
        assert_ordinary_directory(&p)?;
        cur = p.parent().map(Path::to_path_buf);
    }
    Ok(())
}

fn copy_test_tree(source: &Path, destination: &Path, strip_pdb: bool) -> Res<()> {
    assert_ordinary_directory(source)?;
    if destination.exists() {
        return Err(format!("The staging destination already exists: {}", destination.display()));
    }
    fs::create_dir(destination).map_err(|e| format!("{}: {e}", destination.display()))?;
    let mut entries: Vec<_> = fs::read_dir(source).map_err(|e| e.to_string())?.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
    entries.sort_by(|a, b| crate::culture::ntfs_cmp(&a.file_name().to_string_lossy(), &b.file_name().to_string_lossy()));
    for item in entries {
        let meta = fs::symlink_metadata(item.path()).map_err(|e| e.to_string())?;
        if util::is_reparse_point(&meta) {
            return Err(format!("Cannot stage a linked game dependency: {}", item.path().display()));
        }
        let target = assert_child_path(destination, &destination.join(item.file_name()))?;
        if meta.is_dir() {
            copy_test_tree(&item.path(), &target, strip_pdb)?;
        } else {
            let is_pdb = item.path().extension().map(|e| e.to_string_lossy().eq_ignore_ascii_case("pdb")).unwrap_or(false);
            if !(strip_pdb && is_pdb) {
                if target.exists() {
                    return Err(format!("The file '{}' already exists.", target.display()));
                }
                fs::copy(item.path(), &target).map_err(|e| format!("{}: {e}", target.display()))?;
            }
        }
    }
    Ok(())
}

fn carx_process_running() -> bool {
    let out = Command::new("tasklist")
        .args(["/FI", &format!("IMAGENAME eq {PROCESS_NAME}.exe"), "/FO", "CSV", "/NH"])
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_lowercase().contains(&format!("\"{}.exe\"", PROCESS_NAME.to_lowercase())),
        Err(_) => false,
    }
}

fn assert_no_carx_process() -> Res<()> {
    if carx_process_running() {
        return Err("A CarX process is already running. The isolated game copy was not started.".into());
    }
    Ok(())
}

fn has_reparse_below(dir: &Path) -> Res<bool> {
    for e in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(e.path()).map_err(|e| e.to_string())?;
        if util::is_reparse_point(&meta) {
            return Ok(true);
        }
        if meta.is_dir() && has_reparse_below(&e.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn move_test_trees(from: &Path, to: &Path, names: &[&str]) -> Res<()> {
    for name in names {
        let source = assert_child_path(from, &from.join(name))?;
        let destination = assert_child_path(to, &to.join(name))?;
        assert_ordinary_directory(&source)?;
        if destination.exists() {
            return Err(format!("The staging destination already exists: {}", destination.display()));
        }
        if has_reparse_below(&source)? {
            return Err(format!("The prior staged game tree contains a link: {}", source.display()));
        }
    }
    let mut moved: Vec<&str> = Vec::new();
    for name in names {
        if let Err(e) = fs::rename(from.join(name), to.join(name)) {
            for m in &moved {
                let _ = fs::rename(to.join(m), from.join(m));
            }
            return Err(e.to_string());
        }
        moved.push(name);
    }
    Ok(())
}

/// `Get-InputSnapshot`: ordered relative path -> {sha256, length}.
fn input_snapshot(game_root: &Path) -> Res<Value> {
    let mut items = Vec::new();
    for relative in input_files() {
        let path = assert_child_path(game_root, &game_root.join(relative))?;
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_dir() || util::is_reparse_point(&meta) {
            return Err(format!("Expected an ordinary game input file: {relative}"));
        }
        items.push((relative.to_string(), Value::obj(vec![("sha256", Value::s(file_sha256(&path)?)), ("length", Value::n(meta.len()))])));
    }
    Ok(Value::Object(items))
}

fn convert_domain(v: Option<&Value>) -> Res<u64> {
    let text = match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => format!("{n}"),
        Some(Value::Bool(b)) => if *b { "True".into() } else { "False".into() },
        _ => String::new(),
    };
    let hex = text.strip_prefix("0x").filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()));
    match hex {
        Some(h) => u64::from_str_radix(h, 16).map_err(|_| format!("Invalid domain proof value: {text}")),
        None => Err(format!("Invalid domain proof value: {text}")),
    }
}

fn rd_u16(b: &[u8], o: usize) -> Res<u16> {
    b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]])).ok_or_else(|| "Unable to read beyond the end of the stream.".into())
}
fn rd_u32(b: &[u8], o: usize) -> Res<u32> {
    b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).ok_or_else(|| "Unable to read beyond the end of the stream.".into())
}

/// `Clear-TestDebugDirectory`: zero the CodeView records and the debug
/// directory of an isolated PE copy.
pub fn clear_test_debug_directory(path: &Path) -> Res<Value> {
    let mut b = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let len = b.len() as u64;
    let pe = rd_u32(&b, 0x3c)? as usize;
    if rd_u32(&b, pe)? != 0x4550 {
        return Err("A copied PE has an invalid signature.".into());
    }
    let section_count = rd_u16(&b, pe + 6)? as usize;
    let optional_size = rd_u16(&b, pe + 20)? as usize;
    let magic = rd_u16(&b, pe + 24)?;
    if magic != 0x20b {
        return Err("The debug-directory test requires a PE32+ input.".into());
    }
    let debug_directory = pe + 24 + 112 + 6 * 8;
    let section_table = pe + 24 + optional_size;
    if optional_size < 168 || section_count > 96 || (section_table + section_count * 40) as u64 > len {
        return Err("The copied PE section table is invalid.".into());
    }
    let debug_rva = rd_u32(&b, debug_directory)? as u64;
    let debug_size = rd_u32(&b, debug_directory + 4)? as u64;
    let mut debug_raw: Option<u64> = None;
    if debug_rva != 0 && debug_size != 0 {
        if debug_size % 28 != 0 || debug_size > 65536 {
            return Err("The copied PE debug directory is malformed.".into());
        }
        for index in 0..section_count {
            let at = section_table + index * 40 + 8;
            let virtual_rva = rd_u32(&b, at + 4)? as u64;
            let raw_size = rd_u32(&b, at + 8)? as u64;
            let raw_offset = rd_u32(&b, at + 12)? as u64;
            if debug_rva >= virtual_rva && debug_rva - virtual_rva < raw_size {
                debug_raw = Some(raw_offset + debug_rva - virtual_rva);
                break;
            }
        }
        if debug_raw.is_none_or(|r| r + debug_size > len) {
            return Err("The copied PE debug directory cannot be mapped.".into());
        }
    }
    let mut cleared = 0u64;
    if let Some(raw_dir) = debug_raw {
        let mut offset = 0;
        while offset < debug_size {
            let at = (raw_dir + offset + 12) as usize;
            let kind = rd_u32(&b, at)?;
            let size = rd_u32(&b, at + 4)? as u64;
            let raw = rd_u32(&b, at + 12)? as u64;
            if kind == 2 && size != 0 {
                if size > 1_048_576 || raw + size > len || (raw < raw_dir + debug_size && raw + size > raw_dir) {
                    return Err("The copied CodeView data is invalid.".into());
                }
                b[raw as usize..(raw + size) as usize].fill(0);
                cleared += 1;
            }
            offset += 28;
        }
        b[raw_dir as usize..(raw_dir + debug_size) as usize].fill(0);
    }
    b[debug_directory..debug_directory + 8].fill(0);
    fs::write(path, &b).map_err(|e| format!("{}: {e}", path.display()))?;
    if rd_u32(&fs::read(path).map_err(|e| e.to_string())?, debug_directory)? != 0 {
        return Err("The copied PE debug directory was not cleared.".into());
    }
    Ok(Value::obj(vec![
        ("file", Value::s(path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())),
        ("codeViewRecordsCleared", Value::n(cleared)),
        ("directoryCleared", Value::Bool(true)),
    ]))
}

/// Name checks of the release ZIP, before extraction.
fn check_archive_names(archive: &Archive, run_root: &Path) -> Res<HashSet<String>> {
    let mut files: HashSet<String> = HashSet::new();
    let mut names: HashSet<String> = HashSet::new();
    let mut lower_files: HashSet<String> = HashSet::new();
    for entry in &archive.entries {
        let name = &entry.name;
        let lower = name.to_ascii_lowercase();
        let segs: Vec<&str> = name.split('/').collect();
        let unsafe_name = name.starts_with('/')
            || segs.iter().any(|s| *s == "." || *s == "..")
            || name.contains(':')
            || name.contains('\\')
            || name.contains("//")
            || segs[..segs.len().saturating_sub(1)].iter().chain(segs.last().filter(|s| !s.is_empty())).any(|s| s.ends_with(' ') || s.ends_with('.'))
            || entry.is_symlink();
        if unsafe_name {
            return Err(format!("Unsafe ZIP entry: {name}"));
        }
        assert_child_path(run_root, &run_root.join(name.replace('/', "\\")))?;
        if !names.insert(lower.clone()) {
            return Err(format!("Duplicate ZIP entry: {name}"));
        }
        if lower == "bepinex/compatibility" || lower.starts_with("bepinex/compatibility/") {
            return Err(format!("The release ZIP contains the legacy compatibility directory: {name}"));
        }
        let lsegs: Vec<&str> = lower.split('/').collect();
        let base = lsegs.last().copied().unwrap_or("");
        let ext = base.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        let python_exe = base.strip_prefix("python").is_some_and(|rest| {
            let stem_end = rest.find('.').unwrap_or(rest.len());
            let stem = &rest[..stem_end];
            let ok_stem = stem.is_empty() || stem == "w" || stem.bytes().all(|c| c.is_ascii_digit());
            ok_stem && matches!(&rest[stem_end..], ".exe" | ".dll" | ".zip" | ".cat")
        });
        if lsegs.iter().any(|s| *s == "python" || *s == "__pycache__")
            || ["py", "pyw", "pyc", "pyo", "pyd", "whl", "_pth"].contains(&ext)
            || python_exe
        {
            return Err(format!("The release ZIP contains a Python artifact: {name}"));
        }
        if name.ends_with('/') {
            continue;
        }
        const BAD_BASE: [&str; 9] = [
            "gameassembly.dll", "unityplayer.dll", "carx drift racing online 2.exe", "global-metadata.dat", "doorstop_api.ini",
            "api-map.json", "verification-plugin.json", "verification.dll", "carx.bepinex.verification.dll",
        ];
        if BAD_BASE.contains(&base)
            || lsegs.iter().any(|s| ["interop", "unity-libs", "cache", "downloads"].contains(s))
            || ["exe", "bat", "cmd", "msi", "zip", "rar", "7z", "pdb", "log"].contains(&ext)
            || base.starts_with("pdbsymbols.")
            || base.starts_with("msdia")
        {
            return Err(format!("The release ZIP contains an unexpected runtime artifact: {name}"));
        }
        if lower_files.insert(lower) {
            files.insert(name.clone());
        }
    }
    Ok(files)
}

fn contains_ci(set: &HashSet<String>, name: &str) -> bool {
    set.iter().any(|n| n.eq_ignore_ascii_case(name))
}

fn last_log_line(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let text = util::decode_text(&bytes);
    text.lines().last().map(str::to_string)
}

struct RunState {
    exit_code: Option<i32>,
    process_id: Option<u32>,
    launch: Option<SystemTime>,
    timed_out: bool,
    manifest_verified: bool,
    isolated_copy_verified: bool,
    reused_from: Option<PathBuf>,
    interop_count: u64,
    stripped: Vec<Value>,
}

/// Port of test-release.ps1. Returns the result.json path.
pub fn test_release(project_root: &Path, opts: &TestOptions) -> Res<PathBuf> {
    let project_root = full_path(project_root);
    let zip = fs::canonicalize(&opts.zip_path).map(|p| util::strip_verbatim(&p)).map_err(|_| {
        format!("Cannot find path '{}' because it does not exist.", opts.zip_path.display())
    })?;
    let game_directory = opts
        .game_directory
        .clone()
        .or_else(|| std::env::var_os("CARX_GAME_DIRECTORY").filter(|v| !v.is_empty()).map(PathBuf::from))
        .ok_or("Pass -GameDirectory or set CARX_GAME_DIRECTORY to the installed game folder.")?;
    let game_root_path = fs::canonicalize(&game_directory)
        .map(|p| util::strip_verbatim(&p))
        .map_err(|_| format!("Cannot find path '{}' because it does not exist.", game_directory.display()))?;
    let game_root = trim_backslash(&game_root_path);
    let game_root_path = PathBuf::from(&game_root);
    if !zip.extension().map(|e| e.to_string_lossy().eq_ignore_ascii_case("zip")).unwrap_or(false) {
        return Err("ZipPath must identify the release ZIP.".into());
    }
    if !(1..=300).contains(&opts.timeout_seconds) {
        return Err("Cannot validate argument on parameter 'TimeoutSeconds'. The argument must be between 1 and 300.".into());
    }
    let plugin_source = project_root.wjoin(".work/build/VerificationPlugin/Release/net6.0/CarX.BepInEx.Verification.dll");
    if !plugin_source.is_file() {
        return Err("Build tests/VerificationPlugin before running the release test.".into());
    }
    let zip_hash_before = file_sha256(&zip)?;
    let sidecar = PathBuf::from(format!("{}.sha256", zip.display()));
    if sidecar.is_file() {
        let text = util::read_text(&sidecar)?;
        let first = text.trim().split(|c: char| c.is_whitespace()).next().unwrap_or("");
        if first.len() != 64 || !first.bytes().all(|b| b.is_ascii_hexdigit()) || first.to_ascii_lowercase() != zip_hash_before {
            return Err("The release ZIP does not match its SHA-256 sidecar.".into());
        }
    }
    assert_ordinary_directory(&game_root_path)?;
    let work_root = assert_child_path(&project_root, &project_root.join(".work"))?;
    let run_base_in = opts.run_base.clone().unwrap_or_else(std::env::temp_dir);
    let run_base = fs::canonicalize(&run_base_in).map(|p| util::strip_verbatim(&p)).map_err(|e| format!("{}: {e}", run_base_in.display()))?;
    assert_outside_game(&work_root, &game_root)?;
    assert_outside_game(&run_base, &game_root)?;
    let evidence_base = work_root.join("verification");
    if !evidence_base.exists() {
        fs::create_dir(&evidence_base).map_err(|e| e.to_string())?;
    }
    assert_ordinary_directory(&evidence_base)?;
    let run_id = util::guid_n();
    let run_root = assert_child_path(&run_base, &run_base.join(format!("CarX-{}", &run_id[..12])))?;
    let evidence_root = assert_child_path(&evidence_base, &evidence_base.join(format!("release-test-{run_id}")))?;
    let original_before = input_snapshot(&game_root_path)?;
    for d in [&run_root, &evidence_root] {
        fs::create_dir(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }

    let player_log = run_root.join("Player.release-test.log");
    let bep_log = run_root.wjoin("BepInEx/LogOutput.log");
    let proof_path = run_root.wjoin("BepInEx/verification-plugin.json");
    let metadata_log = run_root.wjoin("BepInEx/metadata-bootstrap.log");
    let api_log = run_root.wjoin("BepInEx/api-refresh.log");
    let mut st = RunState {
        exit_code: None,
        process_id: None,
        launch: None,
        timed_out: false,
        manifest_verified: false,
        isolated_copy_verified: false,
        reused_from: None,
        interop_count: 0,
        stripped: Vec::new(),
    };
    let mut child: Option<Child> = None;
    let outcome = run_test(
        opts, &project_root, &zip, &game_root_path, &game_root, &run_base, &evidence_base, &run_root, &plugin_source, &original_before,
        &bep_log, &proof_path, &player_log, &mut st, &mut child,
    );
    let mut failure: Option<String> = outcome.err();
    if let Some(c) = child.as_mut() {
        if matches!(c.try_wait(), Ok(None)) {
            let _ = c.kill();
            wait_timeout(c, Duration::from_secs(10));
        }
        if st.exit_code.is_none() {
            if let Ok(Some(s)) = c.try_wait() {
                st.exit_code = s.code();
            }
        }
    }
    let add_failure = |f: &mut Option<String>, msg: String| {
        *f = Some(match f.take() {
            Some(prev) => format!("{prev} {msg}"),
            None => msg,
        });
    };
    let mut original_after = Value::Null;
    let mut original_unchanged = false;
    let mut zip_hash_after: Option<String> = None;
    let mut zip_unchanged = false;
    match (|| -> Res<()> {
        original_after = input_snapshot(&game_root_path)?;
        original_unchanged = original_after == original_before;
        let h = file_sha256(&zip)?;
        zip_unchanged = h == zip_hash_before;
        zip_hash_after = Some(h);
        Ok(())
    })() {
        Ok(()) => {
            if !original_unchanged {
                add_failure(&mut failure, "Original game input SHA-256 values changed during the test.".into());
            }
            if !zip_unchanged {
                add_failure(&mut failure, "The release ZIP changed during the test.".into());
            }
        }
        Err(e) => add_failure(&mut failure, e),
    }
    for (source, name) in [
        (&proof_path, "plugin-proof.json"),
        (&bep_log, "BepInEx.log"),
        (&metadata_log, "metadata-bootstrap.log"),
        (&api_log, "api-refresh.log"),
        (&player_log, "Player.log"),
    ] {
        let target = assert_child_path(&evidence_root, &evidence_root.join(name))?;
        if source.is_file() {
            fs::copy(source, &target).map_err(|e| e.to_string())?;
        } else if name.ends_with(".json") {
            set_content(&target, &["null"], false)?;
        } else {
            set_content(&target, &["This file was not produced by the latest release-test run."], false)?;
        }
    }
    let opt_s = |v: Option<String>| v.map(Value::s).unwrap_or(Value::Null);
    let result = Value::obj(vec![
        ("success", Value::Bool(failure.is_none())),
        ("startedUtc", opt_s(st.launch.map(localtime::iso_utc))),
        ("finishedUtc", Value::s(localtime::iso_utc(SystemTime::now()))),
        ("zipPath", Value::s(zip.to_string_lossy().into_owned())),
        ("zipSha256Before", Value::s(zip_hash_before.clone())),
        ("zipSha256After", opt_s(zip_hash_after)),
        ("zipUnchanged", Value::Bool(zip_unchanged)),
        ("packageManifestVerified", Value::Bool(st.manifest_verified)),
        ("pythonFreePackageVerified", Value::Bool(st.manifest_verified)),
        ("isolatedGameCopyVerified", Value::Bool(st.isolated_copy_verified)),
        ("reusedGameCopyFrom", opt_s(st.reused_from.as_ref().map(|p| p.to_string_lossy().into_owned()))),
        ("runRoot", Value::s(run_root.to_string_lossy().into_owned())),
        ("processId", st.process_id.map(|p| Value::n(p as u64)).unwrap_or(Value::Null)),
        ("exitCode", st.exit_code.map(|c| Value::Number(c as f64)).unwrap_or(Value::Null)),
        ("timeoutSeconds", Value::n(opts.timeout_seconds)),
        ("timedOut", Value::Bool(st.timed_out)),
        ("originalInputsUnchanged", Value::Bool(original_unchanged)),
        ("originalInputsBefore", original_before.clone()),
        ("originalInputsAfter", original_after),
        ("generatedInteropAssemblyCount", Value::n(st.interop_count)),
        ("verificationPluginSha256", Value::s(file_sha256(&plugin_source)?)),
        ("copiedDebugDirectoriesStripped", Value::Bool(st.stripped.len() == 2)),
        ("copiedDebugRecords", Value::Array(st.stripped.clone())),
        ("evidenceDirectory", Value::s(evidence_root.to_string_lossy().into_owned())),
        ("error", opt_s(failure.clone())),
    ]);
    let result_path = evidence_root.join("result.json");
    set_content(&result_path, &[result.to_dotnet()], false)?;
    if let Some(f) = failure {
        return Err(format!("Release verification failed: {f} Evidence: {}", evidence_root.display()));
    }
    println!("PASS: clean release completed BepInEx startup and loaded the verification plugin; original game inputs and release ZIP are unchanged.");
    println!();
    println!("ResultPath : {}", result_path.display());
    println!("RunRoot    : {}", run_root.display());
    println!("ProcessId  : {}", st.process_id.map(|p| p.to_string()).unwrap_or_default());
    println!("ExitCode   : {}", st.exit_code.map(|c| c.to_string()).unwrap_or_default());
    Ok(result_path)
}

fn wait_timeout(c: &mut Child, limit: Duration) -> bool {
    let start = Instant::now();
    loop {
        if let Ok(Some(_)) = c.try_wait() {
            return true;
        }
        if start.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn modified(p: &Path) -> Res<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).map_err(|_| format!("Cannot find path '{}' because it does not exist.", p.display()))
}

#[allow(clippy::too_many_arguments)]
fn run_test(
    opts: &TestOptions,
    project_root: &Path,
    zip: &Path,
    game_root_path: &Path,
    game_root: &str,
    run_base: &Path,
    evidence_base: &Path,
    run_root: &Path,
    plugin_source: &Path,
    original_before: &Value,
    bep_log: &Path,
    proof_path: &Path,
    player_log: &Path,
    st: &mut RunState,
    child: &mut Option<Child>,
) -> Res<()> {
    let _ = project_root;
    let archive = Archive::parse_unchecked(fs::read(zip).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let archive_files = check_archive_names(&archive, run_root)?;
    util::expand_archive(zip, run_root, false)?;
    let manifest_relative = "BepInEx/core/package-manifest.json";
    let manifest = json::parse(&util::read_text(&run_root.join(manifest_relative))?)?;
    let num = |k: &str| manifest.get(k).cloned();
    if num("format") != Some(Value::Number(1.0))
        || num("initialApiMapIncluded") != Some(Value::Bool(false))
        || num("testPluginsIncluded") != Some(Value::Bool(false))
        || manifest.get("profile").and_then(Value::as_str) != Some("python-free-runtime")
    {
        return Err("The package manifest does not describe a clean Python-free first-launch release.".into());
    }
    let mut manifest_paths: HashSet<String> = HashSet::new();
    let files: Vec<Value> = match manifest.get("files") {
        Some(Value::Array(a)) => a.clone(),
        Some(Value::Null) | None => Vec::new(),
        Some(other) => vec![other.clone()],
    };
    for file in &files {
        let relative = match file.get("path") {
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        if !contains_ci(&archive_files, &relative) || !manifest_paths.insert(relative.to_lowercase()) {
            return Err(format!("Manifest entry is absent or duplicated: {relative}"));
        }
        let path = assert_child_path(run_root, &run_root.join(relative.replace('/', "\\")))?;
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        let want_len = match file.get("length") {
            Some(Value::Number(n)) => *n as u64,
            _ => u64::MAX,
        };
        let want_sha = file.get("sha256").and_then(Value::as_str).unwrap_or("").to_lowercase();
        if meta.is_dir() || util::is_reparse_point(&meta) || meta.len() != want_len || file_sha256(&path)? != want_sha {
            return Err(format!("Package manifest verification failed: {relative}"));
        }
    }
    if archive_files.len() != manifest_paths.len() + 1 || !contains_ci(&archive_files, manifest_relative) {
        return Err("The ZIP contains files not accounted for by its package manifest.".into());
    }
    st.manifest_verified = true;

    let before = |name: &str, key: &str| -> String {
        original_before.get(name).and_then(|v| v.get(key)).and_then(Value::as_str).unwrap_or("").to_string()
    };
    for name in ROOT_BINARIES {
        let source = assert_child_path(game_root_path, &game_root_path.join(name))?;
        let destination = assert_child_path(run_root, &run_root.join(name))?;
        if destination.exists() {
            return Err(format!("The ZIP unexpectedly included a game binary: {name}"));
        }
        fs::copy(&source, &destination).map_err(|e| format!("{}: {e}", destination.display()))?;
        if file_sha256(&destination)? != before(name, "sha256") {
            return Err(format!("The copied game input changed during staging: {name}"));
        }
    }
    if opts.strip_debug_directories {
        for name in ["UnityPlayer.dll", "GameAssembly.dll"] {
            st.stripped.push(clear_test_debug_directory(&assert_child_path(run_root, &run_root.join(name))?)?);
        }
    }
    if let Some(reuse) = &opts.reuse_game_copy_from {
        assert_no_carx_process()?;
        let prior_result = fs::canonicalize(reuse).map(|p| util::strip_verbatim(&p)).map_err(|e| format!("{}: {e}", reuse.display()))?;
        let prior_evidence = prior_result.parent().map(Path::to_path_buf).unwrap_or_default();
        let prior_name = prior_evidence.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let run_hex = prior_name.strip_prefix("release-test-").filter(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        let leaf_ok = prior_result.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case("result.json")).unwrap_or(false);
        let parent_ok = prior_evidence.parent().map(|p| util::same_path(p, evidence_base)).unwrap_or(false);
        let Some(run_hex) = run_hex.filter(|_| leaf_ok && parent_ok) else {
            return Err("ReuseGameCopyFrom must identify a prior result from this worktree.".into());
        };
        let prior_run_root = assert_child_path(run_base, &run_base.join(format!("CarX-{}", &run_hex[..12])))?;
        assert_ordinary_directory(&prior_evidence)?;
        assert_ordinary_directory(&prior_run_root)?;
        let prior = json::parse(&util::read_text(&prior_result)?)?;
        let prior_root_ok = prior.get("runRoot").and_then(Value::as_str).map(|r| r.eq_ignore_ascii_case(&prior_run_root.to_string_lossy())).unwrap_or(false);
        if !prior_root_ok
            || prior.get("isolatedGameCopyVerified") != Some(&Value::Bool(true))
            || prior.get("originalInputsUnchanged") != Some(&Value::Bool(true))
            || (opts.strip_debug_directories && prior.get("copiedDebugDirectoriesStripped") != Some(&Value::Bool(true)))
        {
            return Err("Prior evidence does not establish an isolated game copy for this test.".into());
        }
        for name in input_files() {
            let prior_sha = prior.get("originalInputsBefore").and_then(|o| o.get(name)).and_then(|v| v.get("sha256")).and_then(Value::as_str);
            if prior_sha != Some(before(name, "sha256").as_str()) {
                return Err(format!("The installed game inputs have changed since the prior run: {name}"));
            }
        }
        if file_sha256(&prior_run_root.join(METADATA_INPUT))? != before(METADATA_INPUT, "sha256") {
            return Err("The prior staged metadata differs from the original input.".into());
        }
        move_test_trees(&prior_run_root, run_root, &GAME_TREES)?;
        st.reused_from = Some(prior_run_root);
    } else {
        for name in GAME_TREES {
            let source = assert_child_path(game_root_path, &game_root_path.join(name))?;
            let destination = assert_child_path(run_root, &run_root.join(name))?;
            copy_test_tree(&source, &destination, opts.strip_debug_directories)?;
        }
    }
    let _ = game_root;
    if file_sha256(&run_root.join(METADATA_INPUT))? != before(METADATA_INPUT, "sha256") {
        return Err("The copied original metadata changed during staging.".into());
    }
    st.isolated_copy_verified = true;
    let plugin_directory = run_root.wjoin("BepInEx/plugins");
    fs::create_dir_all(&plugin_directory).map_err(|e| e.to_string())?;
    fs::copy(plugin_source, plugin_directory.join("CarX.BepInEx.Verification.dll")).map_err(|e| e.to_string())?;
    for relative in ["doorstop_api.ini", "BepInEx/cache", "BepInEx/interop", "BepInEx/unity-libs"] {
        if run_root.join(relative).exists() {
            return Err(format!("The fresh first-launch test contains an unexpected cache: {relative}"));
        }
    }
    let executable = run_root.join("CarX Drift Racing Online 2.exe");
    assert_no_carx_process()?;
    let mut cmd = Command::new(&executable);
    cmd.current_dir(run_root).arg("-batchmode").arg("-nographics").arg("-logFile").arg(player_log);
    for (name, _) in std::env::vars_os() {
        let n = name.to_string_lossy().to_ascii_uppercase();
        if n.starts_with("BEPINEX_") || n.starts_with("DOORSTOP_") {
            cmd.env_remove(&name);
        }
    }
    cmd.env("BEPINEX_VERIFY_EXIT", "1");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let launch = SystemTime::now();
    st.launch = Some(launch);
    let process = cmd.spawn().map_err(|e| format!("{}: {e}", executable.display()))?;
    st.process_id = Some(process.id());
    *child = Some(process);
    let c = child.as_mut().expect("child");
    println!("Testing clean release in {}", run_root.display());
    println!("Game process {}; first launch must generate its own API, metadata and interop caches.", c.id());
    let deadline = Instant::now() + Duration::from_secs(opts.timeout_seconds);
    let mut last_line: Option<String> = None;
    loop {
        let now = Instant::now();
        if now >= deadline {
            st.timed_out = true;
            if matches!(c.try_wait(), Ok(None)) {
                let _ = c.kill();
                wait_timeout(c, Duration::from_secs(10));
            }
            return Err(format!("The owned release-test process exceeded {} seconds.", opts.timeout_seconds));
        }
        let finished = wait_timeout(c, (deadline - now).min(Duration::from_secs(10)));
        if bep_log.is_file() {
            if let Some(line) = last_log_line(bep_log) {
                if last_line.as_deref() != Some(line.as_str()) {
                    println!("{line}");
                    last_line = Some(line);
                }
            }
        }
        if finished {
            break;
        }
    }
    let status = c.wait().map_err(|e| e.to_string())?;
    st.exit_code = status.code();
    if st.exit_code != Some(0) {
        return Err(format!("The release-test game process exited with code {}.", st.exit_code.unwrap_or(-1)));
    }
    let proof_time = modified(proof_path)?;
    let proof = json::parse(&util::read_text(proof_path)?)?;
    let proof_pid = match proof.get("processId") {
        Some(Value::Number(n)) => Some(*n as u64),
        _ => None,
    };
    let proof_exe = proof.get("processPath").and_then(Value::as_str).map(|p| full_path(Path::new(p)));
    if proof_time < launch
        || proof_pid != st.process_id.map(u64::from)
        || proof.get("BasePluginLoaded") != Some(&Value::Bool(true))
        || !proof_exe.map(|p| util::same_path(&p, &executable)).unwrap_or(false)
    {
        return Err("The BepInEx verification proof is stale or belongs to a different process.".into());
    }
    let native = convert_domain(proof.get("domainGetCanonicalNativeLibrary"))?;
    let pinvoke = convert_domain(proof.get("domainGetCanonicalPInvoke"))?;
    let interop = convert_domain(proof.get("domainGetIl2CppInteropRuntime"))?;
    if native == 0
        || native != pinvoke
        || native != interop
        || proof.get("nativeLibraryAndPInvokeAgree") != Some(&Value::Bool(true))
        || proof.get("nativeLibraryAndIl2CppInteropAgree") != Some(&Value::Bool(true))
    {
        return Err("NativeLibrary, P/Invoke and Il2CppInterop did not agree on a nonzero domain.".into());
    }
    let log_text = util::read_text(bep_log)?.to_lowercase();
    if !log_text.contains("chainloader startup complete") || !log_text.contains("carx_bepinex_verification_plugin_loaded") {
        return Err("The log does not prove both verification-plugin loading and completed BepInEx chainloader startup.".into());
    }
    for relative in [
        "doorstop_api.ini",
        "BepInEx/cache/metadata/global-metadata.dat",
        "BepInEx/cache/metadata/global-metadata.dat.fingerprint.json",
        "BepInEx/api-refresh.log",
    ] {
        if modified(&run_root.join(relative))? < launch {
            return Err(format!("Generated first-launch output is stale: {relative}"));
        }
    }
    for relative in ["BepInEx/compatibility", "BepInEx/cache/compatibility"] {
        if run_root.join(relative).exists() {
            return Err(format!("The runtime recreated a legacy compatibility directory: {relative}"));
        }
    }
    let interop_dir = run_root.wjoin("BepInEx/interop");
    st.interop_count = fs::read_dir(&interop_dir)
        .map_err(|_| format!("Cannot find path '{}' because it does not exist.", interop_dir.display()))?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file() && e.path().extension().map(|x| x.to_string_lossy().eq_ignore_ascii_case("dll")).unwrap_or(false))
        .count() as u64;
    if st.interop_count == 0 {
        return Err("BepInEx did not generate any interop assemblies.".into());
    }
    let _ = sha256_hex(b"");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_values() {
        assert_eq!(convert_domain(Some(&Value::s("0x1A"))).unwrap(), 26);
        assert!(convert_domain(Some(&Value::s("1A"))).is_err());
        assert!(convert_domain(None).is_err());
    }

    #[test]
    fn child_path_rule() {
        let base = std::env::temp_dir();
        assert!(assert_child_path(&base, &base.join("x")).is_ok());
        assert!(assert_child_path(&base.join("x"), &base).is_err());
    }

    #[test]
    fn missing_game_directory_is_reported() {
        let dir = std::env::temp_dir().join(format!("xtask-rt-{}", util::guid_n()));
        fs::create_dir_all(&dir).unwrap();
        let zip = dir.join("r.zip");
        fs::write(&zip, b"PK").unwrap();
        let prev = std::env::var_os("CARX_GAME_DIRECTORY");
        let opts = TestOptions {
            zip_path: zip,
            game_directory: Some(dir.join("no-such-game")),
            run_base: None,
            reuse_game_copy_from: None,
            timeout_seconds: 300,
            strip_debug_directories: false,
        };
        let err = test_release(&dir, &opts).unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
        let _ = prev;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_name_rules() {
        let mut w = crate::zip::Writer::new();
        let t = crate::zip::DosTime::MIN;
        w.add_file("BepInEx/core/ok.dll", b"x", t).unwrap();
        w.add_file("BepInEx/core/python311.dll", b"x", t).unwrap();
        let a = Archive::parse_unchecked(w.finish().unwrap()).unwrap();
        let err = check_archive_names(&a, &std::env::temp_dir().join("run")).unwrap_err();
        assert!(err.contains("Python artifact"), "{err}");
    }

    #[test]
    fn debug_directory_clearing() {
        // Minimal PE32+: header at 0x40, one section mapping RVA 0x1000 to file 0x200.
        let mut b = vec![0u8; 0x400];
        b[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        b[0x40..0x44].copy_from_slice(&0x4550u32.to_le_bytes());
        b[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        b[0x54..0x56].copy_from_slice(&240u16.to_le_bytes());
        b[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
        let dbg = 0x40 + 24 + 112 + 48;
        b[dbg..dbg + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        b[dbg + 4..dbg + 8].copy_from_slice(&28u32.to_le_bytes());
        let sec = 0x40 + 24 + 240;
        b[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        // Debug entry at file 0x200: type 2 (CodeView), size 16, raw 0x300.
        b[0x200 + 12..0x200 + 16].copy_from_slice(&2u32.to_le_bytes());
        b[0x200 + 16..0x200 + 20].copy_from_slice(&16u32.to_le_bytes());
        b[0x200 + 24..0x200 + 28].copy_from_slice(&0x300u32.to_le_bytes());
        b[0x300..0x310].fill(0xAB);
        let dir = std::env::temp_dir().join(format!("xtask-pe-{}", util::guid_n()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("GameAssembly.dll");
        fs::write(&p, &b).unwrap();
        let rec = clear_test_debug_directory(&p).unwrap();
        assert_eq!(rec.get("codeViewRecordsCleared"), Some(&Value::n(1)));
        let out = fs::read(&p).unwrap();
        assert!(out[0x300..0x310].iter().all(|x| *x == 0));
        assert!(out[dbg..dbg + 8].iter().all(|x| *x == 0));
        let _ = fs::remove_dir_all(&dir);
    }
}
