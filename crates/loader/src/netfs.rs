//! The .NET 6 `System.IO` calls the C# bootstrap made, with their exact
//! exceptions: `File.OpenRead`, `ReadAllBytes`, `ReadAllText`,
//! `WriteAllBytes`, `WriteAllText`, `File.Move(overwrite: true)`,
//! `File.Delete`, `Directory.CreateDirectory`, and `Bootstrap.AtomicWrite`.
//!
//! * Messages: `Win32Marshal.GetExceptionForWin32Error(code, path)` on the
//!   Win32 error the call failed with (`FileNotFoundException` with its
//!   `FileName`, `DirectoryNotFoundException`, `UnauthorizedAccessException`,
//!   sharing violation, path too long, otherwise the system message plus the
//!   path). `File.Move` reports `MoveFileEx` failures without a path, as .NET
//!   does.
//! * Stack traces: each error carries the API's .NET frames plus the shadow
//!   stack of `carx_il2cpp::frames`.
//! * `File.Move` is `MoveFileExW(MOVEFILE_REPLACE_EXISTING |
//!   MOVEFILE_COPY_ALLOWED)` once the loader installs it ([`set_native`]);
//!   without it (unit tests) `std::fs::rename` stands in. The system message
//!   for other error codes is `FormatMessageW`'s, likewise.
//!
//! No `unsafe`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use carx_il2cpp::frames;

use crate::dotnet;
use crate::unity_libs::BootError;

/// `MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)`:
/// `Err` is the Win32 error code.
pub type NativeMove = fn(&Path, &Path) -> Result<(), u32>;
/// `FormatMessageW` text of a Win32 error, trimmed as .NET trims it.
pub type NativeMessage = fn(u32) -> String;

static NATIVE: OnceLock<(NativeMove, NativeMessage)> = OnceLock::new();

/// Installs the Win32 `MoveFileExW` and `FormatMessageW` (loader start-up).
pub fn set_native(mover: NativeMove, message: NativeMessage) {
    let _ = NATIVE.set((mover, message));
}

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_SHARING_VIOLATION: u32 = 32;
const ERROR_FILE_EXISTS: u32 = 80;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_FILENAME_EXCED_RANGE: u32 = 206;
const ERROR_OPERATION_ABORTED: u32 = 995;

/// The system message for `code` (`Marshal.GetPInvokeErrorMessage`).
fn system_message(code: u32, fallback: &io::Error) -> String {
    match NATIVE.get() {
        Some((_, message)) => message(code),
        None => {
            let text = fallback.to_string();
            match text.rfind(" (os error ") {
                Some(i) => text[..i].to_string(),
                None => text,
            }
        }
    }
}

/// `Win32Marshal.GetExceptionForWin32Error(code, path)`; an empty `path` is
/// the variant without a path.
pub fn win32_exception(code: u32, path: &str, fallback: &io::Error) -> BootError {
    let with = !path.is_empty();
    match code {
        ERROR_FILE_NOT_FOUND => {
            let e = BootError::new(
                "System.IO.FileNotFoundException",
                if with { format!("Could not find file '{path}'.") } else { "Unable to find the specified file.".into() },
            );
            if with { e.with_file_name(path) } else { e }
        }
        ERROR_PATH_NOT_FOUND => BootError::new(
            "System.IO.DirectoryNotFoundException",
            if with { format!("Could not find a part of the path '{path}'.") } else { "Could not find a part of the path.".into() },
        ),
        ERROR_ACCESS_DENIED => BootError::new(
            "System.UnauthorizedAccessException",
            if with { format!("Access to the path '{path}' is denied.") } else { "Access to the path is denied.".into() },
        ),
        ERROR_ALREADY_EXISTS if with => {
            BootError::new("System.IO.IOException", format!("Cannot create '{path}' because a file or directory with the same name already exists."))
        }
        ERROR_FILENAME_EXCED_RANGE => BootError::new(
            "System.IO.PathTooLongException",
            if with {
                format!("The path '{path}' is too long, or a component of the specified path is too long.")
            } else {
                "The specified file name or path is too long, or a component of the specified path is too long.".into()
            },
        ),
        ERROR_SHARING_VIOLATION => BootError::new(
            "System.IO.IOException",
            if with {
                format!("The process cannot access the file '{path}' because it is being used by another process.")
            } else {
                "The process cannot access the file because it is being used by another process.".into()
            },
        ),
        ERROR_FILE_EXISTS if with => BootError::new("System.IO.IOException", format!("The file '{path}' already exists.")),
        ERROR_OPERATION_ABORTED => BootError::new("System.OperationCanceledException", "The operation was canceled."),
        _ => {
            let m = system_message(code, fallback);
            BootError::new("System.IO.IOException", if with { format!("{m} : '{path}'") } else { m })
        }
    }
}

/// The exception of a .NET file call on `path` that failed with `e`, thrown
/// by the API whose frames are `leaf`.
pub fn file_error(e: &io::Error, path: &Path, leaf: &[&str]) -> BootError {
    let path = full(path);
    let text = path.display().to_string();
    match e.raw_os_error() {
        Some(code) => win32_exception(code as u32, &text, e),
        None => match e.kind() {
            io::ErrorKind::NotFound => win32_exception(ERROR_FILE_NOT_FOUND, &text, e),
            io::ErrorKind::PermissionDenied => win32_exception(ERROR_ACCESS_DENIED, &text, e),
            _ => BootError::new("System.IO.IOException", e.to_string()),
        },
    }
    .at(leaf)
}

/// `Path.GetFullPath(path)` for the paths the bootstrap builds (already
/// absolute in practice).
fn full(path: &Path) -> PathBuf {
    if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(path) }
}

/// `File.Exists`.
pub fn exists(path: &Path) -> bool {
    path.is_file()
}

/// `File.OpenRead(path)` and reading it to the end (`HashFile`).
pub fn open_read_all(path: &Path) -> Result<Vec<u8>, BootError> {
    fs::read(path).map_err(|e| file_error(&e, path, frames::OPEN_READ))
}

/// `Bootstrap.HashFile`'s `SHA256.HashData(File.OpenRead(path))`: the file
/// streamed through `carx_il2cpp::sha256::hasher()` (CNG in the loader),
/// as uppercase hex.
pub fn open_read_sha256_hex(path: &Path) -> Result<String, BootError> {
    use std::io::Read;
    let mut file = fs::File::open(path).map_err(|e| file_error(&e, path, frames::OPEN_READ))?;
    let mut hasher = carx_il2cpp::sha256::hasher();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buffer[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(file_error(&e, path, &[])),
        }
    }
    Ok(carx_il2cpp::sha256::to_hex(&hasher.finish()).to_ascii_uppercase())
}

/// `File.ReadAllBytes(path)`.
pub fn read_all_bytes(path: &Path) -> Result<Vec<u8>, BootError> {
    fs::read(path).map_err(|e| file_error(&e, path, frames::READ_ALL_BYTES))
}

/// `File.ReadAllText(path)`.
pub fn read_all_text(path: &Path) -> Result<String, BootError> {
    fs::read(path).map(|b| dotnet::read_all_text(&b)).map_err(|e| file_error(&e, path, frames::READ_ALL_TEXT))
}

/// `File.WriteAllBytes(path, bytes)`.
pub fn write_all_bytes(path: &Path, bytes: &[u8]) -> Result<(), BootError> {
    fs::write(path, bytes).map_err(|e| file_error(&e, path, frames::WRITE_ALL_BYTES))
}

/// `File.WriteAllText(path, text)` (UTF-8 without a BOM).
pub fn write_all_text(path: &Path, text: &str) -> Result<(), BootError> {
    fs::write(path, text.as_bytes()).map_err(|e| file_error(&e, path, frames::WRITE_ALL_TEXT))
}

/// `File.WriteAllText(path, text, new UTF8Encoding(false))`.
pub fn write_all_text_utf8(path: &Path, text: &str) -> Result<(), BootError> {
    fs::write(path, text.as_bytes()).map_err(|e| file_error(&e, path, frames::WRITE_ALL_TEXT_ENCODING))
}

/// `Directory.CreateDirectory(path)`. A file in the way is the IOException
/// naming the deepest existing file on the path.
pub fn create_directory(path: &Path) -> Result<(), BootError> {
    let path = full(path);
    if path.is_dir() {
        return Ok(());
    }
    let mut p: &Path = &path;
    loop {
        if p.is_file() {
            return Err(BootError::new(
                "System.IO.IOException",
                format!("Cannot create '{}' because a file or directory with the same name already exists.", p.display()),
            )
            .at(frames::CREATE_DIRECTORY));
        }
        match p.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => p = parent,
            _ => break,
        }
    }
    fs::create_dir_all(&path).map_err(|e| file_error(&e, &path, frames::CREATE_DIRECTORY))
}

/// `File.Move(from, to, overwrite: true)`.
pub fn move_file(from: &Path, to: &Path) -> Result<(), BootError> {
    let from_full = full(from);
    if !exists(&from_full) {
        return Err(win32_exception(ERROR_FILE_NOT_FOUND, &from_full.display().to_string(), &io::Error::other("")).at(frames::MOVE));
    }
    let to_full = full(to);
    match NATIVE.get() {
        Some((mover, _)) => mover(&from_full, &to_full)
            .map_err(|code| win32_exception(code, "", &io::Error::from_raw_os_error(code as i32)).at(frames::MOVE_FILE)),
        None => fs::rename(&from_full, &to_full).map_err(|e| {
            let code = e.raw_os_error().map_or(ERROR_ACCESS_DENIED, |c| c as u32);
            win32_exception(code, "", &e).at(frames::MOVE_FILE)
        }),
    }
}

/// `File.Delete(path)` (a missing file is not an error).
pub fn delete(path: &Path) -> Result<(), BootError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => Ok(()),
        Err(e) => Err(file_error(&e, path, frames::DELETE)),
    }
}

/// `if (File.Exists(path)) File.Delete(path);`
pub fn delete_if_exists(path: &Path) -> Result<(), BootError> {
    if exists(path) { delete(path) } else { Ok(()) }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// `<path>.<Guid.NewGuid():N>.partial`.
pub fn partial(path: &Path) -> PathBuf {
    with_suffix(path, &format!(".{}.partial", dotnet::new_guid_n()))
}

/// `Bootstrap.AtomicWrite(path, text)`: `CreateDirectory` of the folder,
/// UTF-8 without a BOM to `<path>.<guid>.partial`, `File.Move` over `path`,
/// and the temporary file deleted in `finally`.
pub fn atomic_write(path: &Path, text: &str) -> Result<(), BootError> {
    let _frame = frames::enter(frames::ATOMIC_WRITE);
    if let Some(parent) = full(path).parent() {
        create_directory(parent)?;
    }
    let temporary = partial(path);
    let result = write_all_text_utf8(&temporary, text).and_then(|()| move_file(&temporary, path));
    // `finally`: an exception here replaces the pending one.
    delete_if_exists(&temporary)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win32_messages_follow_dotnet() {
        let none = io::Error::other("");
        assert_eq!(win32_exception(5, "", &none).message, "Access to the path is denied.");
        assert_eq!(win32_exception(3, "", &none).message, "Could not find a part of the path.");
        let e = win32_exception(2, "C:\\x", &none);
        assert_eq!((e.kind, e.message.as_str(), e.file_name.as_deref()), ("System.IO.FileNotFoundException", "Could not find file 'C:\\x'.", Some("C:\\x")));
        assert_eq!(win32_exception(2, "", &none).file_name, None);
    }

    #[test]
    fn streamed_file_hash_is_hash_file() {
        let path = std::env::temp_dir().join(format!("carx-hash-{}", dotnet::new_guid_n()));
        let data: Vec<u8> = (0..(3u32 << 20) + 17).map(|i| (i % 251) as u8).collect();
        fs::write(&path, &data).unwrap();
        assert_eq!(open_read_sha256_hex(&path).unwrap(), carx_il2cpp::cache::hash_hex(&data));
        fs::remove_file(&path).unwrap();
        assert_eq!(open_read_sha256_hex(&path).unwrap_err().kind, "System.IO.FileNotFoundException");
    }

    #[test]
    fn move_failures_have_no_path_and_dotnet_frames() {
        let dir = std::env::temp_dir().join(format!("carx-netfs-{}", dotnet::new_guid_n()));
        fs::create_dir_all(dir.join("target")).unwrap();
        fs::write(dir.join("src"), b"x").unwrap();
        let e = move_file(&dir.join("src"), &dir.join("target")).unwrap_err();
        assert_eq!((e.kind, e.message.as_str()), ("System.UnauthorizedAccessException", "Access to the path is denied."));
        assert!(e.stack_trace.unwrap().starts_with("   at System.IO.FileSystem.MoveFile("));
        let e = move_file(&dir.join("missing"), &dir.join("x")).unwrap_err();
        assert_eq!(e.kind, "System.IO.FileNotFoundException");
        assert_eq!(e.stack_trace.as_deref(), Some("   at System.IO.File.Move(String sourceFileName, String destFileName, Boolean overwrite)"));
        let file = dir.join("src");
        let e = create_directory(&file.join("sub")).unwrap_err();
        assert_eq!(e.message, format!("Cannot create '{}' because a file or directory with the same name already exists.", file.display()));
        let _ = fs::remove_dir_all(&dir);
    }
}
