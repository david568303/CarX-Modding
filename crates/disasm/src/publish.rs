//! Output-path rules and atomic publication (port of `prepare_api_map.py`'s
//! `atomic_write` and output guard).
//!
//! Publication writes to a uniquely named temporary file in the destination
//! directory, then renames it over the target. The rename replaces an existing
//! file on success. On failure the temporary file is removed and any existing
//! target is left unchanged.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// Refuse outputs that would overwrite the inputs or each other. `inputs` are the
/// binaries that must not be touched. Paths are compared after canonicalization
/// where the file exists, else by normalized absolute path.
pub fn check_output_paths(inputs: &[&Path], output: &Path, report: &Path) -> Result<()> {
    let norm = |p: &Path| -> PathBuf {
        match fs::canonicalize(p) {
            Ok(c) => c,
            Err(_) => {
                let abs = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    std::env::current_dir().map(|d| d.join(p)).unwrap_or_else(|_| p.to_path_buf())
                };
                abs
            }
        }
    };
    let out = norm(output);
    let rep = norm(report);
    let protected: Vec<PathBuf> = inputs.iter().map(|p| norm(p)).collect();
    if protected.contains(&out) || protected.contains(&rep) || out == rep {
        return Err(Error::Io("Map outputs must be separate from the game binaries and each other".into()));
    }
    Ok(())
}

/// Write `content` to `path` atomically. Creates parent directories.
pub fn atomic_write(path: &Path, content: &[u8]) -> Result<()> {
    let io = |e: std::io::Error| Error::Io(e.to_string());
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&dir).map_err(io)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "out".into());
    let mut counter = 0u32;
    let (temp_path, mut file) = loop {
        let candidate = dir.join(format!(".map-{}-{counter}-{name}.partial", std::process::id()));
        match fs::OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && counter < 1000 => counter += 1,
            Err(e) => return Err(io(e)),
        }
    };
    let result = (|| -> Result<()> {
        file.write_all(content).map_err(io)?;
        file.sync_all().map_err(io)?;
        drop(file);
        fs::rename(&temp_path, path).map_err(io)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("carx-disasm-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn creates_then_replaces_without_partials() {
        let dir = scratch("publish-create");
        let dest = dir.join("nested").join("map.ini");
        atomic_write(&dest, b"[Target]\nFormat=2\n").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"[Target]\nFormat=2\n");
        atomic_write(&dest, b"replacement\n").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"replacement\n");
        let partials: Vec<_> = fs::read_dir(dest.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".partial"))
            .collect();
        assert!(partials.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_publication_keeps_existing_file() {
        let dir = scratch("publish-fail");
        let dest = dir.join("map.ini");
        fs::write(&dest, b"existing\n").unwrap();
        // A directory at the destination makes the rename fail on every platform.
        let blocker = dir.join("blocked.ini");
        fs::create_dir_all(&blocker).unwrap();
        fs::write(blocker.join("keep"), b"x").unwrap();
        assert!(atomic_write(&blocker, b"replacement\n").is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"existing\n");
        let leftover = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".partial"))
            .count();
        assert_eq!(leftover, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn outputs_cannot_alias_inputs_or_each_other() {
        let dir = scratch("publish-paths");
        let unity = dir.join("UnityPlayer.dll");
        let game = dir.join("GameAssembly.dll");
        fs::write(&unity, b"u").unwrap();
        fs::write(&game, b"g").unwrap();
        let inputs = [unity.as_path(), game.as_path()];
        assert!(check_output_paths(&inputs, &game, &dir.join("report.json")).is_err());
        assert!(check_output_paths(&inputs, &dir.join("map.ini"), &unity).is_err());
        assert!(check_output_paths(&inputs, &dir.join("shared"), &dir.join("shared")).is_err());
        assert!(check_output_paths(&inputs, &dir.join("map.ini"), &dir.join("report.json")).is_ok());
        assert_eq!(fs::read(&unity).unwrap(), b"u");
        let _ = fs::remove_dir_all(&dir);
    }
}
