//! Shared helpers that reproduce PowerShell/.NET behaviour the scripts relied
//! on: `Set-Content` line endings, `Get-Content -Raw` decoding, `Get-Revision`,
//! GUID names, `Invoke-WebRequest`, `Expand-Archive`, and process helpers.

use crate::localtime;
use crate::sha256::sha256_hex;
use crate::zip::Archive;
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

pub type Res<T> = Result<T, String>;

/// `Set-Content` writes each element followed by `[Environment]::NewLine`.
pub const NEWLINE: &str = "\r\n";

/// Bytes `Set-Content -Encoding utf8|ascii` writes for a list of strings
/// (PowerShell 7: UTF-8 without BOM; ASCII replaces non-ASCII with `?`).
pub fn set_content_bytes<S: AsRef<str>>(lines: &[S], ascii: bool) -> Vec<u8> {
    let mut out = String::new();
    for l in lines {
        out.push_str(l.as_ref());
        out.push_str(NEWLINE);
    }
    if ascii {
        out.chars().map(|c| if c.is_ascii() { c as u8 } else { b'?' }).collect()
    } else {
        out.into_bytes()
    }
}

pub fn set_content<S: AsRef<str>>(path: &Path, lines: &[S], ascii: bool) -> Res<()> {
    fs::write(path, set_content_bytes(lines, ascii)).map_err(|e| format!("{}: {e}", path.display()))
}

/// `Get-Content -Raw` text decoding: BOM detection (UTF-8, UTF-16 LE/BE,
/// UTF-32 LE), otherwise UTF-8 with replacement characters.
pub fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE, 0, 0]) {
        return rest
            .chunks(4)
            .map(|c| {
                let mut b = [0u8; 4];
                b[..c.len()].copy_from_slice(c);
                char::from_u32(u32::from_le_bytes(b)).unwrap_or('\u{FFFD}')
            })
            .collect();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest.chunks(2).map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

pub fn read_text(path: &Path) -> Res<String> {
    fs::read(path).map(|b| decode_text(&b)).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn file_sha256(path: &Path) -> Res<String> {
    fs::read(path).map(|b| sha256_hex(&b)).map_err(|e| format!("{}: {e}", path.display()))
}

static GUID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// `[Guid]::NewGuid().ToString('N')`: 32 lowercase hex digits (version 4 layout).
pub fn guid_n() -> String {
    let mut words = [0u64; 2];
    for (i, w) in words.iter_mut().enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(GUID_COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
        h.write_u32(std::process::id());
        h.write_usize(i);
        *w = h.finish();
    }
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&words[0].to_le_bytes());
    bytes[8..].copy_from_slice(&words[1].to_le_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}


/// Like `git`, but returns `None` instead of an error (PowerShell's
/// `$LASTEXITCODE` checks).
pub fn git_opt(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn is_sha1_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// package.ps1 `Get-Revision`: HEAD must be a full SHA-1 and `git status
/// --porcelain` must print nothing.
pub fn get_revision(dir: &Path) -> Res<String> {
    let rev = git_opt(dir, &["rev-parse", "HEAD"]).map(|s| s.trim().to_string());
    let rev = match rev {
        Some(r) if is_sha1_hex(&r) => r,
        _ => return Err(format!("Cannot identify source in {}.", dir.display())),
    };
    match git_opt(dir, &["status", "--porcelain"]) {
        Some(c) if c.lines().all(|l| l.is_empty()) => Ok(rev),
        _ => Err(format!("Commit source changes before packaging: {}", dir.display())),
    }
}

/// `Join-Path` with a `/`-separated relative path: PowerShell normalizes the
/// separators, so the joined path uses `\` on Windows.
pub trait WinJoin {
    fn wjoin(&self, rel: impl AsRef<str>) -> PathBuf;
}

impl WinJoin for Path {
    fn wjoin(&self, rel: impl AsRef<str>) -> PathBuf {
        let mut p = self.to_path_buf();
        for c in rel.as_ref().split('/').filter(|c| !c.is_empty()) {
            p.push(c);
        }
        p
    }
}

/// `[IO.Path]::GetFullPath`: absolute, `.`/`..` collapsed, no symlink resolution.
pub fn full_path(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Python `Path.resolve()` (strict=False) on Windows: the final path of the
/// existing file, else the absolute path.
pub fn py_resolve(p: &Path) -> PathBuf {
    match fs::canonicalize(p) {
        Ok(c) => strip_verbatim(&c),
        Err(_) => full_path(p),
    }
}

/// Remove the `\\?\` prefix that `fs::canonicalize` adds on Windows.
pub fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

/// Windows path equality (`PureWindowsPath.__eq__`): case-insensitive.
pub fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
    norm(a) == norm(b)
}

/// `Invoke-WebRequest -Uri <url> -OutFile <path>`, run through Windows
/// PowerShell so the same OS HTTP stack downloads the file. The caller checks
/// the pinned SHA-256 afterwards, exactly as the scripts did.
pub fn download(url: &str, out: &Path) -> Res<()> {
    let status = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; Invoke-WebRequest -UseBasicParsing -Uri $env:XTASK_URL -OutFile $env:XTASK_OUT",
        ])
        .env("XTASK_URL", url)
        .env("XTASK_OUT", out)
        .status()
        .map_err(|e| format!("cannot start powershell.exe for Invoke-WebRequest: {e}"))?;
    if !status.success() {
        return Err(format!("Invoke-WebRequest failed for {url}"));
    }
    Ok(())
}

/// Joins a ZIP member name below `dest` (`Join-Path` + `GetFullPath`) and
/// refuses names that leave it, as Expand-Archive does.
fn member_target(dest: &Path, name: &str) -> Res<PathBuf> {
    let rel = Path::new(name);
    let mut out = dest.to_path_buf();
    for c in rel.components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() || !out.starts_with(dest) {
                    return Err(format!("The path '{name}' is outside of the destination directory."));
                }
            }
            _ => return Err(format!("The path '{name}' is outside of the destination directory.")),
        }
    }
    if !out.starts_with(dest) {
        return Err(format!("The path '{name}' is outside of the destination directory."));
    }
    Ok(out)
}

/// `Expand-Archive -LiteralPath <zip> -DestinationPath <dest> [-Force]`:
/// directory entries create directories; files are written with the entry's
/// timestamp (`ExtractToFile`). Without `force` an existing file is an error.
pub fn expand_archive(zip: &Path, dest: &Path, force: bool) -> Res<()> {
    let data = fs::read(zip).map_err(|e| format!("{}: {e}", zip.display()))?;
    let archive = Archive::parse_unchecked(data).map_err(|e| e.to_string())?;
    let dest = full_path(dest);
    fs::create_dir_all(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    for entry in &archive.entries {
        let target = member_target(&dest, &entry.name.replace('\\', "/"))?;
        if entry.name.ends_with('/') || entry.name.ends_with('\\') {
            fs::create_dir_all(&target).map_err(|e| format!("{}: {e}", target.display()))?;
            continue;
        }
        if target.exists() && !force {
            return Err(format!("Failed to create file '{}' while expanding the archive file '{}' contents as the file '{}' already exists.", target.display(), zip.display(), target.display()));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let bytes = archive.read(entry).map_err(|e| e.to_string())?;
        write_with_time(&target, &bytes, localtime::system_time_of_dos(entry.modified))?;
    }
    Ok(())
}

/// Write a file and set its last-write time.
pub fn write_with_time(path: &Path, bytes: &[u8], time: std::time::SystemTime) -> Res<()> {
    fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let f = fs::OpenOptions::new().write(true).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.set_modified(time).map_err(|e| format!("{}: {e}", path.display()))
}

/// File attribute check used by the scripts' `ReparsePoint` tests.
pub fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}


/// Run a program, inheriting stdio, and fail with `message` on a nonzero exit.
pub fn run(cmd: &mut Command, message: &str) -> Res<()> {
    let status = cmd.status().map_err(|e| format!("{message} ({e})"))?;
    if status.success() { Ok(()) } else { Err(message.to_string()) }
}


/// `(Get-Item path).VersionInfo.FileVersion`, read through Windows PowerShell.
pub fn file_version(path: &Path) -> Option<String> {
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; (Get-Item -LiteralPath $env:XTASK_PATH).VersionInfo.FileVersion"])
        .env("XTASK_PATH", path)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() && !text.is_empty() { Some(text) } else { None }
}

/// A managed assembly's identity as build-bepinex-core.ps1 reads it:
/// `[Reflection.AssemblyName]::GetAssemblyName(path)` (name, version,
/// full name) and `[Diagnostics.FileVersionInfo]::GetVersionInfo(path).ProductVersion`,
/// read through Windows PowerShell.
pub struct AssemblyIdentity {
    pub name: String,
    pub version: String,
    pub full_name: String,
    pub product_version: String,
}

pub fn assembly_identity(path: &Path) -> Option<AssemblyIdentity> {
    let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $n=[Reflection.AssemblyName]::GetAssemblyName($env:XTASK_PATH); \
                  $n.Name; $n.Version.ToString(); $n.FullName; [Diagnostics.FileVersionInfo]::GetVersionInfo($env:XTASK_PATH).ProductVersion";
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("XTASK_PATH", path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut lines = text.lines().map(|l| l.trim_start_matches('\u{feff}').trim_end_matches('\r').to_string());
    Some(AssemblyIdentity {
        name: lines.next()?,
        version: lines.next()?,
        full_name: lines.next()?,
        product_version: lines.next().unwrap_or_default(),
    })
}

/// `(Get-Command name).Source`: the first match on PATH (with PATHEXT for bare names).
pub fn which(name: &str, path_var: Option<&str>) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.components().count() > 1 || p.is_absolute() {
        return p.is_file().then(|| full_path(p));
    }
    let path_var = path_var.map(str::to_string).or_else(|| std::env::var("PATH").ok())?;
    for dir in path_var.split(';').filter(|d| !d.is_empty()) {
        let cand = Path::new(dir).join(name);
        if cand.is_file() {
            return Some(cand);
        }
        if Path::new(name).extension().is_none() {
            for ext in [".exe", ".cmd", ".bat", ".com"] {
                let c = Path::new(dir).join(format!("{name}{ext}"));
                if c.is_file() {
                    return Some(c);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_content_uses_crlf_after_every_line() {
        assert_eq!(set_content_bytes(&["a", "", "b\nc"], false), b"a\r\n\r\nb\nc\r\n");
        assert_eq!(set_content_bytes(&["\u{e9}"], true), b"?\r\n");
    }

    #[test]
    fn decodes_boms() {
        assert_eq!(decode_text(b"\xEF\xBB\xBFhi"), "hi");
        assert_eq!(decode_text(b"\xFF\xFEh\0i\0"), "hi");
        assert_eq!(decode_text(b"plain"), "plain");
    }

    #[test]
    fn guids_are_32_hex_and_distinct() {
        let a = guid_n();
        let b = guid_n();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn member_targets_stay_inside() {
        let d = Path::new(r"C:\x\dest");
        assert!(member_target(d, "a/b.txt").is_ok());
        assert!(member_target(d, "../b.txt").is_err());
        assert!(member_target(d, "a/../../b").is_err());
    }
    #[test]
    fn expand_archive_force_and_timestamps() {
        let dir = std::env::temp_dir().join(format!("xtask-expand-{}", guid_n()));
        fs::create_dir_all(&dir).unwrap();
        let t = crate::zip::DosTime::from_parts(2023, 3, 4, 5, 6, 8);
        let mut w = crate::zip::Writer::new();
        w.add_dir("d/", t).unwrap();
        w.add_file("d/f.txt", b"new", t).unwrap();
        let zip = dir.join("a.zip");
        fs::write(&zip, w.finish().unwrap()).unwrap();
        let dest = dir.join("out");
        fs::create_dir_all(dest.join("d")).unwrap();
        fs::write(dest.join("d/f.txt"), b"old").unwrap();
        assert!(expand_archive(&zip, &dest, false).is_err());
        expand_archive(&zip, &dest, true).unwrap();
        assert_eq!(fs::read(dest.join("d/f.txt")).unwrap(), b"new");
        let m = fs::metadata(dest.join("d/f.txt")).unwrap().modified().unwrap();
        assert_eq!(localtime::dos_time(m), t);
        let _ = fs::remove_dir_all(&dir);
    }
}
