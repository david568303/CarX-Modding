//! Port of the managed bootstrap entry (`MetadataBootstrap/Entrypoint.cs`,
//! `Doorstop.Entrypoint.Start`, and `BootstrapContext.FromEnvironment` and
//! `Bootstrap.Log` in `Bootstrap.cs`).
//!
//! The original is a .NET assembly that Doorstop runs as its target; it
//! prepares the Unity base libraries and the metadata, then loads
//! `BepInEx.Unity.IL2CPP.dll` and calls its `Doorstop.Entrypoint.Start`. The
//! package now ships a generated `BepInEx.MetadataBootstrap.dll`
//! (`xtask/src/shim.rs`) as the Doorstop target: its `Start` calls the
//! loader's bootstrap API (`ffi::il2cpp::bootstrap_api`), which runs
//! [`prepare`] natively, then loads and starts BepInEx in managed code inside
//! the original's `try`/`catch`. [`prepare`] returns the log and BepInEx
//! paths, or `None` after logging why the plugin loader must not start. The
//! log file, its line format and every message are the original's.
//!
//! No `unsafe`; the platform services come in through [`Platform`].

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use carx_il2cpp::frames;

use crate::dotnet;
use crate::metadata;
use crate::unity_libs::{self, BootError, Host};

/// Platform services the bootstrap needs beyond `std::fs`.
pub trait Platform: Host {
    /// `DateTimeOffset.Now.ToString("O")`.
    fn timestamp(&self) -> String;
    /// `FileVersionInfo.GetVersionInfo(path).ProductVersion`; `Err` when the
    /// file does not exist.
    fn product_version(&self, path: &Path) -> Result<Option<String>, String>;
    /// `Environment.GetEnvironmentVariable(name)`.
    fn env(&self, name: &str) -> Option<String>;
    /// `Environment.CurrentDirectory`.
    fn current_dir(&self) -> PathBuf;
    /// Writes one line to standard error (`Console.Error.WriteLine`).
    fn stderr_line(&self, line: &str);
    /// `Assembly.LoadFrom` done by the managed shim, when it supplied one.
    fn assembly_loader(&self) -> Option<Box<metadata::LoadFrom<'static>>> {
        None
    }
}

/// `BootstrapContext`: every path the bootstrap reads or writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    pub game_directory: PathBuf,
    pub core_directory: PathBuf,
    pub bepinex_root: PathBuf,
    pub metadata: metadata::Paths,
}

/// `BootstrapContext.FromEnvironment`. `core_directory` is the folder of the
/// configured target assembly (`BepInEx/core`), where the original found its
/// own assembly; `decoder` is this loader's module path, which plays the role
/// of the bootstrap assembly in the cache fingerprint.
pub fn context_from_environment(
    platform: &dyn Platform,
    core_directory: &Path,
    decoder: &Path,
) -> Result<Context, BootError> {
    let _frame = frames::enter(frames::FROM_ENVIRONMENT);
    let process_path = platform
        .env("DOORSTOP_PROCESS_PATH")
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| BootError::new("System.InvalidOperationException", "DOORSTOP_PROCESS_PATH was not supplied by Doorstop."))?;
    let process_path = full_path(&platform.current_dir(), Path::new(&process_path));
    let game_directory = process_path
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| BootError::new("System.InvalidOperationException", "The game executable has no containing directory."))?;
    let bepinex_root = core_directory
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| BootError::new("System.InvalidOperationException", "The BepInEx core directory has no parent."))?;
    let exe_stem = file_name_without_extension(&process_path);
    let configured = platform.env("BEPINEX_GAME_ASSEMBLY_PATH");
    let mut paths = metadata::paths_for(&game_directory, &exe_stem, None, decoder, &bepinex_root);
    // `Path.GetFullPath(configured or GameAssembly.dll, gameDirectory)`.
    paths.game_assembly = match configured.filter(|c| !c.trim().is_empty()) {
        Some(c) => full_path(&game_directory, Path::new(&c)),
        None => game_directory.join("GameAssembly.dll"),
    };
    // The original's disassembler is the Iced.dll beside the bootstrap.
    paths.disassembler = core_directory.join("Iced.dll");
    Ok(Context { game_directory, core_directory: core_directory.to_path_buf(), bepinex_root, metadata: paths })
}

/// `Path.GetFullPath(path, basePath)`: absolute paths are kept, relative ones
/// are resolved against `base`; `.` and `..` segments are collapsed.
fn full_path(base: &Path, path: &Path) -> PathBuf {
    let joined = if path.is_absolute() { path.to_path_buf() } else { base.join(path) };
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn file_name_without_extension(path: &Path) -> String {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match name.rfind('.') {
        Some(i) => name[..i].to_string(),
        None => name,
    }
}

/// `Bootstrap.Log`: `[<round-trip time>] <message>` + CRLF, appended as
/// UTF-8 without a BOM, creating the folder first.
pub fn append_log(path: &Path, timestamp: &str, message: &str) -> io::Result<()> {
    let full = full_path(&std::env::current_dir().unwrap_or_default(), path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(&full)?;
    f.write_all(format!("[{timestamp}] {message}\r\n").as_bytes())
}

/// The steps of `Entrypoint.Start` from `BootstrapContext.FromEnvironment`
/// through `Bootstrap.Prepare`. Returns the log path and the path of
/// `BepInEx.Unity.IL2CPP.dll`; the generated shim then checks that file,
/// sets `DOORSTOP_INVOKE_DLL_PATH` and starts BepInEx in managed code. Any
/// failure is logged (and written to standard error) as the C# `catch` does,
/// and `None` is returned.
///
/// A Rust panic during the preparation is handled like an unexpected .NET
/// exception in the original: caught, logged and written to standard error,
/// and `None` is returned so the game keeps running.
pub fn prepare(platform: &mut dyn Platform, core_directory: &Path, decoder: &Path) -> Option<(PathBuf, PathBuf)> {
    let _frame = frames::enter(frames::START);
    frames::load(frames::loads::START);
    let mut log_path: Option<PathBuf> = None;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(platform, core_directory, decoder, &mut log_path)));
    match outcome {
        Ok(Ok(path)) => Some((log_path.unwrap_or_default(), path)),
        Ok(Err(error)) => {
            report_failure(platform, log_path, &error);
            None
        }
        Err(payload) => {
            report_failure(platform, log_path, &panic_error(payload.as_ref()));
            None
        }
    }
}

/// The exception logged for a Rust panic: there is no .NET counterpart, so
/// it reads as an unexpected `System.Exception` thrown in `Start`.
pub fn panic_error(payload: &(dyn std::any::Any + Send)) -> BootError {
    let detail = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_string());
    BootError::new("System.Exception", format!("The CarX loader failed unexpectedly: {detail}"))
}

/// [`report_failure`] for a panic caught outside [`prepare`] (the log is
/// the BepInEx one next to `core_directory`).
pub fn report_panic(platform: &dyn Platform, core_directory: &Path, payload: &(dyn std::any::Any + Send)) {
    report_failure(platform, Some(log_path(core_directory)), &panic_error(payload));
}

/// The `catch` block of `Entrypoint.Start`, also used when the BepInEx entry
/// point cannot be created or found.
pub fn report_failure(platform: &dyn Platform, log_path: Option<PathBuf>, error: &BootError) {
    let message = format!("BepInEx metadata preparation failed; the plugin loader was not started. {error}");
    let path = log_path.unwrap_or_else(|| platform.current_dir().join("metadata-bootstrap.log"));
    let _ = append_log(&path, &platform.timestamp(), &message);
    platform.stderr_line(&message);
}

fn run(
    platform: &mut dyn Platform,
    core_directory: &Path,
    decoder: &Path,
    log_path_out: &mut Option<PathBuf>,
) -> Result<PathBuf, BootError> {
    let context = context_from_environment(platform, core_directory, decoder)?;
    let log_path = context.bepinex_root.join("metadata-bootstrap.log");
    *log_path_out = Some(log_path.clone());

    let player = &context.metadata.unity_player;
    let product = platform
        .product_version(player)
        .map_err(|p| BootError::new("System.IO.FileNotFoundException", p).at(frames::GET_VERSION_INFO))?
        .unwrap_or_default();
    let version = dotnet::unity_version_from_product_version(&product).map_err(|m| {
        if m.starts_with("UnityPlayer") {
            return BootError::new("System.IO.InvalidDataException", m);
        }
        let kind = if m.starts_with("Value was") { "System.OverflowException" } else { "System.FormatException" };
        BootError::new(kind, m).at(frames::VERSION_PARSE)
    })?;

    unity_libs::prepare(platform, &context.bepinex_root, &context.metadata.config, &log_path, version)?;
    log(platform, &log_path, "Preparing metadata before BepInEx startup.")?;
    let loader = platform.assembly_loader();
    metadata::prepare(&context.metadata, &product, loader.as_deref(), &mut |line| log(platform, &log_path, line))?;

    // `Path.Combine(context.CoreDirectory, "BepInEx.Unity.IL2CPP.dll")`; the
    // shim checks it exists.
    Ok(context.core_directory.join("BepInEx.Unity.IL2CPP.dll"))
}

/// `Path.Combine(context.BepInExRoot, "metadata-bootstrap.log")` for a core
/// directory: the log next to `BepInEx/core`.
pub fn log_path(core_directory: &Path) -> PathBuf {
    core_directory.parent().map(Path::to_path_buf).unwrap_or_default().join("metadata-bootstrap.log")
}

/// `Bootstrap.Log(logPath, message)`. A failure is `Directory.CreateDirectory`'s
/// when the log's folder is missing, else `File.AppendAllText`'s.
pub(crate) fn log(platform: &mut dyn Platform, log_path: &Path, message: &str) -> Result<(), BootError> {
    frames::load(frames::loads::LOG);
    let _frame = frames::enter(frames::LOG);
    platform.log(message).map_err(|e| log_error(&e, log_path))
}

/// The exception of a failed `Bootstrap.Log` write: `Directory.CreateDirectory`'s
/// when the log's folder cannot be created, else `File.AppendAllText`'s.
pub(crate) fn log_error(e: &io::Error, log_path: &Path) -> BootError {
    match log_path.parent().filter(|p| !p.as_os_str().is_empty() && !p.is_dir()) {
        Some(parent) => match crate::netfs::create_directory(parent) {
            Err(error) => error,
            Ok(()) => crate::netfs::file_error(e, log_path, frames::APPEND_ALL_TEXT),
        },
        None => crate::netfs::file_error(e, log_path, frames::APPEND_ALL_TEXT),
    }
}

/// Writes through [`append_log`] to `log_path`; the loader's [`Host::log`].
pub fn host_log(log_path: &Path, timestamp: &str, message: &str) -> io::Result<()> {
    append_log(log_path, timestamp, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unity_libs::DownloadError;
    use std::cell::RefCell;
    use std::time::Duration;

    struct Fake {
        env: Vec<(String, String)>,
        product: Result<Option<String>, String>,
        log_path: RefCell<Option<PathBuf>>,
        stderr: RefCell<Vec<String>>,
        cwd: PathBuf,
    }

    impl Host for Fake {
        fn fetch(&mut self, _url: &str) -> Result<Option<Vec<u8>>, DownloadError> {
            Err(DownloadError::Message("offline".into()))
        }
        fn elapsed(&self) -> Duration {
            Duration::ZERO
        }
        fn log(&mut self, message: &str) -> io::Result<()> {
            let p = self.log_path.borrow().clone().unwrap();
            append_log(&p, "T", message)
        }
        fn command_line_args(&self) -> Vec<String> {
            vec![]
        }
    }

    impl Platform for Fake {
        fn timestamp(&self) -> String {
            "T".into()
        }
        fn product_version(&self, _path: &Path) -> Result<Option<String>, String> {
            if self.product.as_ref().is_ok_and(|p| p.as_deref() == Some("panic")) {
                panic!("test panic");
            }
            self.product.clone()
        }
        fn env(&self, name: &str) -> Option<String> {
            self.env.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
        }
        fn current_dir(&self) -> PathBuf {
            self.cwd.clone()
        }
        fn stderr_line(&self, line: &str) {
            self.stderr.borrow_mut().push(line.to_string());
        }
    }


    #[test]
    fn missing_process_path_logs_in_current_directory() {
        let cwd = std::env::temp_dir().join(format!("carx-mb-{}", dotnet::new_guid_n()));
        fs::create_dir_all(&cwd).unwrap();
        let mut f = Fake { env: vec![], product: Ok(None), log_path: RefCell::new(None), stderr: RefCell::new(vec![]), cwd: cwd.clone() };
        assert!(prepare(&mut f, &cwd.join("BepInEx").join("core"), Path::new("winhttp.dll")).is_none());
        let text = fs::read_to_string(cwd.join("metadata-bootstrap.log")).unwrap();
        assert_eq!(
            text,
            "[T] BepInEx metadata preparation failed; the plugin loader was not started. System.InvalidOperationException: DOORSTOP_PROCESS_PATH was not supplied by Doorstop.\r\n   at BepInEx.MetadataBootstrap.BootstrapContext.FromEnvironment()\r\n   at Doorstop.Entrypoint.Start()\r\n"
        );
        assert_eq!(f.stderr.borrow().len(), 1);
        fs::remove_dir_all(&cwd).unwrap();
    }

    #[test]
    fn unrecognized_unity_version_logs_under_bepinex() {
        let game = std::env::temp_dir().join(format!("carx-mb-{}", dotnet::new_guid_n()));
        let core = game.join("BepInEx").join("core");
        fs::create_dir_all(&core).unwrap();
        let log = game.join("BepInEx").join("metadata-bootstrap.log");
        let mut f = Fake {
            env: vec![("DOORSTOP_PROCESS_PATH".into(), game.join("Game.exe").to_string_lossy().into_owned())],
            product: Ok(Some("unknown".into())),
            log_path: RefCell::new(Some(log.clone())),
            stderr: RefCell::new(vec![]),
            cwd: game.clone(),
        };
        assert!(prepare(&mut f, &core, Path::new("winhttp.dll")).is_none());
        let text = fs::read_to_string(&log).unwrap();
        assert!(text.ends_with("System.IO.InvalidDataException: UnityPlayer has no recognized Unity version.\r\n   at Doorstop.Entrypoint.Start()\r\n"));
        fs::remove_dir_all(&game).unwrap();
    }

    #[test]
    fn a_panic_is_reported_like_an_unexpected_exception() {
        let game = std::env::temp_dir().join(format!("carx-mb-{}", dotnet::new_guid_n()));
        let core = game.join("BepInEx").join("core");
        fs::create_dir_all(&core).unwrap();
        let log = game.join("BepInEx").join("metadata-bootstrap.log");
        let mut f = Fake {
            env: vec![("DOORSTOP_PROCESS_PATH".into(), game.join("Game.exe").to_string_lossy().into_owned())],
            product: Ok(Some("panic".into())),
            log_path: RefCell::new(Some(log.clone())),
            stderr: RefCell::new(vec![]),
            cwd: game.clone(),
        };
        let depth = frames::depth();
        assert!(prepare(&mut f, &core, Path::new("winhttp.dll")).is_none());
        assert_eq!(frames::depth(), depth);
        let text = fs::read_to_string(&log).unwrap();
        assert_eq!(
            text,
            "[T] BepInEx metadata preparation failed; the plugin loader was not started. System.Exception: The CarX loader failed unexpectedly: test panic\r\n   at Doorstop.Entrypoint.Start()\r\n"
        );
        assert_eq!(f.stderr.borrow().len(), 1);
        fs::remove_dir_all(&game).unwrap();
    }

    #[test]
    fn context_paths_match_from_environment() {
        let game = std::env::temp_dir().join(format!("carx-mb-{}", dotnet::new_guid_n()));
        fs::create_dir_all(game.join("Game_Data")).unwrap();
        let core = game.join("BepInEx").join("core");
        let f = Fake {
            env: vec![
                ("DOORSTOP_PROCESS_PATH".into(), game.join("x").join("..").join("Game.exe").to_string_lossy().into_owned()),
                ("BEPINEX_GAME_ASSEMBLY_PATH".into(), "sub\\GA.dll".into()),
            ],
            product: Ok(None),
            log_path: RefCell::new(None),
            stderr: RefCell::new(vec![]),
            cwd: game.clone(),
        };
        let c = context_from_environment(&f, &core, Path::new("C:\\l\\winhttp.dll")).unwrap();
        assert_eq!(c.game_directory, game);
        assert_eq!(c.bepinex_root, game.join("BepInEx"));
        assert_eq!(c.metadata.game_assembly, game.join("sub").join("GA.dll"));
        assert_eq!(c.metadata.metadata, game.join("Game_Data").join("il2cpp_data").join("Metadata").join("global-metadata.dat"));
        assert_eq!(c.metadata.disassembler, core.join("Iced.dll"));
        assert_eq!(c.metadata.output, game.join("BepInEx").join("cache").join("metadata").join("global-metadata.dat"));
        assert_eq!(c.metadata.config, game.join("BepInEx").join("config").join("BepInEx.cfg"));
        assert_eq!(c.metadata.api_map, game.join("doorstop_api.ini"));
        fs::remove_dir_all(&game).unwrap();
    }
}
