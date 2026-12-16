//! Port of the managed bootstrap entry (`MetadataBootstrap/Entrypoint.cs`,
//! `Doorstop.Entrypoint.Start`, and `BootstrapContext.FromEnvironment` and
//! `Bootstrap.Log` in `Bootstrap.cs`).
//!
//! The original is a .NET assembly that Doorstop runs as its target; it
//! prepares the Unity base libraries and the metadata, then loads
//! `BepInEx.Unity.IL2CPP.dll` and calls its `Doorstop.Entrypoint.Start`. The
//! Rust loader does the preparation natively, before it asks CoreCLR for the
//! BepInEx entry point: [`prepare`] returns the BepInEx assembly path to
//! start, or `None` after logging why the plugin loader must not start. The
//! log file, its line format and every message are the original's.
//!
//! No `unsafe`; the platform services come in through [`Platform`].

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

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

/// The steps of `Entrypoint.Start` up to loading BepInEx. Returns the path of
/// `BepInEx.Unity.IL2CPP.dll`; the caller sets `DOORSTOP_INVOKE_DLL_PATH` to
/// it, finds its `Doorstop.Entrypoint.Start`, calls [`announce_start`] and
/// runs it, in the C# order. Any failure is logged (and written to standard
/// error) as the C# `catch` does, and `None` is returned.
pub fn prepare(platform: &mut dyn Platform, core_directory: &Path, decoder: &Path) -> Option<PathBuf> {
    let mut log_path: Option<PathBuf> = None;
    match run(platform, core_directory, decoder, &mut log_path) {
        Ok(path) => Some(path),
        Err(error) => {
            report_failure(platform, log_path, &error);
            None
        }
    }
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
        .map_err(|p| BootError::new("System.IO.FileNotFoundException", p))?
        .unwrap_or_default();
    let version = dotnet::unity_version_from_product_version(&product).map_err(|m| {
        let kind = if m.starts_with("UnityPlayer") {
            "System.IO.InvalidDataException"
        } else if m.starts_with("Value was") {
            "System.OverflowException"
        } else {
            "System.FormatException"
        };
        BootError::new(kind, m)
    })?;

    unity_libs::prepare(platform, &context.bepinex_root, &context.metadata.config, &log_path, version)?;
    log(platform, &log_path, "Preparing metadata before BepInEx startup.")?;
    metadata::prepare(&context.metadata, &product, &mut |line| log(platform, &log_path, line))?;

    // BepInEx reads these variables inside its own Start(). Use its real
    // assembly path so its normal path discovery remains authoritative.
    let assembly_path = context.core_directory.join("BepInEx.Unity.IL2CPP.dll");
    if !fs::metadata(&assembly_path).map(|m| m.is_file()).unwrap_or(false) {
        return Err(BootError::new("System.IO.FileNotFoundException", "The BepInEx IL2CPP preloader is missing.")
            .with_file_name(assembly_path.to_string_lossy()));
    }
    Ok(assembly_path)
}

/// `Path.Combine(context.BepInExRoot, "metadata-bootstrap.log")` for a core
/// directory: the log next to `BepInEx/core`.
pub fn log_path(core_directory: &Path) -> PathBuf {
    core_directory.parent().map(Path::to_path_buf).unwrap_or_default().join("metadata-bootstrap.log")
}

/// `COR_E_TYPELOAD`: `coreclr_create_delegate` found the assembly but not
/// the type.
pub const COR_E_TYPELOAD: i32 = 0x8013_1522_u32 as i32;
/// `COR_E_MISSINGMETHOD`: no static method of that name.
pub const COR_E_MISSINGMETHOD: i32 = 0x8013_1513_u32 as i32;

/// The exception the C# `Entrypoint.Start` threw at the step where
/// `coreclr_create_delegate` failed with `hresult` (0 with a null delegate
/// counts as a missing method):
///
/// * `COR_E_TYPELOAD`: `GetType("Doorstop.Entrypoint", throwOnError: true)`'s
///   `TypeLoadException`, naming the assembly by its display name.
/// * `COR_E_MISSINGMETHOD`: the bootstrap's own `MissingMethodException`.
/// * Anything else: the runtime could not load the assembly by name (it
///   reports `0x80070002` for unreadable images too), so the file gets the
///   `Assembly.LoadFrom` check and its `BadImageFormatException`. A file that
///   passes it (for example one whose assembly name is not its file name)
///   gets `GetType`'s `TypeLoadException` when it lacks the type, and
///   otherwise keeps the `MissingMethodException`, where the C# would have
///   loaded it and gone on.
pub fn create_delegate_error(hresult: i32, assembly_path: &Path) -> BootError {
    let missing = || BootError::new("System.MissingMethodException", "BepInEx Doorstop.Entrypoint.Start was not found.");
    let bytes = fs::read(assembly_path).unwrap_or_default();
    let type_load = || match crate::clrmeta::assembly_display_name(&bytes) {
        Some(name) => BootError::new(
            "System.TypeLoadException",
            format!("Could not load type 'Doorstop.Entrypoint' from assembly '{name}'."),
        ),
        None => missing(),
    };
    match hresult {
        0 | COR_E_MISSINGMETHOD => missing(),
        COR_E_TYPELOAD => type_load(),
        _ => match crate::clrmeta::load_from_check(&bytes) {
            Err(e) => BootError::new("System.BadImageFormatException", e.message(&assembly_path.display().to_string())),
            // `LoadFrom` would have loaded it; then `GetType` decides.
            Ok(()) if crate::clrmeta::defines_type(&bytes, "Doorstop", "Entrypoint") == Some(false) => type_load(),
            Ok(()) => missing(),
        },
    }
}

/// `COR_E_AMBIGUOUSMATCH`: more than one method has the name.
pub const COR_E_AMBIGUOUSMATCH: i32 = 0x8000_211D_u32 as i32;

/// What the BepInEx branch does after `coreclr_create_delegate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryOutcome {
    /// Log "Metadata ready…" and call the delegate.
    Call,
    /// Report this exception; nothing else is logged (the C# failed at
    /// `LoadFrom`, `GetType` or `GetMethod`).
    Fail(BootError),
    /// Log "Metadata ready…", then report this exception without calling the
    /// delegate (the C# failed in or instead of `method.Invoke`).
    FailAfterReady(BootError),
}

/// The original's outcome for `Doorstop.Entrypoint.Start`, given
/// `coreclr_create_delegate`'s result. The runtime binds the first method
/// named `Start` (an inherited one too, any parameters), while the C# used
/// `GetMethod("Start", Public | NonPublic | Static, null, Type.EmptyTypes,
/// null)`: only static methods declared on the type, exact name, no
/// parameters. So the metadata decides (`clrmeta::static_parameterless_methods`),
/// once the runtime has shown the assembly and type load:
///
/// * none: the bootstrap's `MissingMethodException`;
/// * two or more (only `Start()` beside `Start<T>()`, or IL overloads):
///   `AmbiguousMatchException` quoting the first;
/// * a generic definition: `GetMethod` returns it and `Invoke` throws
///   `InvalidOperationException` after "Metadata ready…";
/// * `vararg`: likewise, `NotSupportedException`;
/// * otherwise the delegate is called. A return type that needs a return
///   buffer (a value type) cannot be called through the loader's `void()`
///   pointer; the C# would have run it. Not calling it is the safe choice, and
///   it is reported as a `NotSupportedException` of the loader's own after
///   "Metadata ready…" (BepInEx's `Start` returns `void`).
///
/// Unreadable metadata keeps the runtime's verdict. Known gap: when the type
/// has several methods named `Start` but exactly one static parameterless
/// one, the runtime refuses (`COR_E_AMBIGUOUSMATCH`) where the C# started
/// BepInEx; the loader has no other way to bind it and reports the
/// `MissingMethodException`.
pub fn entry_outcome(hresult: i32, delegate_null: bool, assembly_path: &Path) -> EntryOutcome {
    let bytes = fs::read(assembly_path).unwrap_or_default();
    let methods = crate::clrmeta::static_parameterless_methods(&bytes, "Doorstop", "Entrypoint", "Start");
    let created = hresult == 0 && !delegate_null;
    let type_found = created || matches!(hresult, 0 | COR_E_MISSINGMETHOD | COR_E_AMBIGUOUSMATCH);
    if !type_found {
        return EntryOutcome::Fail(create_delegate_error(hresult, assembly_path));
    }
    let missing = || BootError::new("System.MissingMethodException", "BepInEx Doorstop.Entrypoint.Start was not found.");
    let Some(methods) = methods else {
        return if created { EntryOutcome::Call } else { EntryOutcome::Fail(create_delegate_error(hresult, assembly_path)) };
    };
    match methods.as_slice() {
        [] => EntryOutcome::Fail(missing()),
        [first, _, ..] => EntryOutcome::Fail(BootError::new(
            "System.Reflection.AmbiguousMatchException",
            format!("Ambiguous match found for 'Doorstop.Entrypoint {}'.", first.display),
        )),
        [m] if m.generic => EntryOutcome::FailAfterReady(BootError::new(
            "System.InvalidOperationException",
            "Late bound operations cannot be performed on types or methods for which ContainsGenericParameters is true.",
        )),
        [m] if m.vararg => {
            EntryOutcome::FailAfterReady(BootError::new("System.NotSupportedException", "Specified method is not supported."))
        }
        [_] if !created => EntryOutcome::Fail(missing()),
        [m] if !m.register_return => EntryOutcome::FailAfterReady(BootError::new(
            "System.NotSupportedException",
            "BepInEx Doorstop.Entrypoint.Start returns a value type, which the native loader cannot call.",
        )),
        [_] => EntryOutcome::Call,
    }
}

/// The last step of the C# `try` before `method.Invoke`: logs "Metadata
/// ready; starting the BepInEx preloader." once the BepInEx entry point was
/// found. A log failure goes to the `catch` ([`report_failure`]) and the
/// preloader is not started (returns `false`).
pub fn announce_start(platform: &mut dyn Platform, core_directory: &Path) -> bool {
    let path = log_path(core_directory);
    match log(platform, &path, "Metadata ready; starting the BepInEx preloader.") {
        Ok(()) => true,
        Err(error) => {
            report_failure(platform, Some(path), &error);
            false
        }
    }
}

fn log(platform: &mut dyn Platform, log_path: &Path, message: &str) -> Result<(), BootError> {
    platform.log(message).map_err(|e| unity_libs::io_error(&e, log_path))
}

/// Writes through [`append_log`] to `log_path`; the loader's [`Host::log`].
pub fn host_log(log_path: &Path, timestamp: &str, message: &str) -> io::Result<()> {
    append_log(log_path, timestamp, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_outcome_follows_get_method() {
        use crate::clrmeta::tests::entry_dll;
        let dir = std::env::temp_dir().join(format!("carx-entry-{}", crate::dotnet::new_guid_n()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("BepInEx.Unity.IL2CPP.dll");
        let mut outcome = |methods: &[(&str, u16, &[u8])], hr: i32, null: bool| {
            fs::write(&path, entry_dll(methods)).unwrap();
            entry_outcome(hr, null, &path)
        };
        let void0: &[u8] = &[0x00, 0x00, 0x01];
        assert_eq!(outcome(&[("Start", 0x16, void0)], 0, false), EntryOutcome::Call);
        let missing = BootError::new("System.MissingMethodException", "BepInEx Doorstop.Entrypoint.Start was not found.");
        // The runtime binds Start(int); GetMethod does not.
        assert_eq!(outcome(&[("Start", 0x16, &[0x00, 0x01, 0x01, 0x08])], 0, false), EntryOutcome::Fail(missing.clone()));
        assert_eq!(outcome(&[("Start", 0x06, void0)], COR_E_MISSINGMETHOD, true), EntryOutcome::Fail(missing));
        match outcome(&[("Start", 0x16, &[0x10, 0x01, 0x00, 0x01])], COR_E_MISSINGMETHOD, true) {
            EntryOutcome::FailAfterReady(e) => assert_eq!(e.kind, "System.InvalidOperationException"),
            other => panic!("{other:?}"),
        }
        match outcome(&[("Start", 0x16, &[0x05, 0x00, 0x01])], 0, false) {
            EntryOutcome::FailAfterReady(e) => assert_eq!(e.message, "Specified method is not supported."),
            other => panic!("{other:?}"),
        }
        match outcome(&[("Start", 0x16, void0), ("Start", 0x16, &[0x10, 0x01, 0x00, 0x01])], COR_E_AMBIGUOUSMATCH, true) {
            EntryOutcome::Fail(e) => {
                assert_eq!(e.kind, "System.Reflection.AmbiguousMatchException");
                assert_eq!(e.message, "Ambiguous match found for 'Doorstop.Entrypoint Void Start()'.");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(outcome(&[("Start", 0x16, &[0x00, 0x00, 0x11, 0x04])], 0, false), EntryOutcome::FailAfterReady(_)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_delegate_failures_map_to_the_csharp_exceptions() {
        let dir = std::env::temp_dir().join(format!("carx-cderr-{}", crate::dotnet::new_guid_n()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("BepInEx.Unity.IL2CPP.dll");
        fs::write(&path, crate::clrmeta::tests::managed_dll("BepInEx.Unity.IL2CPP", 1)).unwrap();
        let e = create_delegate_error(COR_E_TYPELOAD, &path);
        assert_eq!(e.kind, "System.TypeLoadException");
        assert_eq!(
            e.message,
            "Could not load type 'Doorstop.Entrypoint' from assembly 'BepInEx.Unity.IL2CPP, Version=0.0.0.0, Culture=neutral, PublicKeyToken=null'."
        );
        assert_eq!(create_delegate_error(COR_E_MISSINGMETHOD, &path).message, "BepInEx Doorstop.Entrypoint.Start was not found.");
        fs::write(&path, b"not an assembly").unwrap();
        let e = create_delegate_error(0x8007_0002_u32 as i32, &path);
        assert_eq!(e.kind, "System.BadImageFormatException");
        assert_eq!(e.message, format!("Bad IL format. The format of the file '{}' is invalid.", path.display()));
        let _ = fs::remove_dir_all(&dir);
    }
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
            Err(DownloadError("offline".into()))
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
            "[T] BepInEx metadata preparation failed; the plugin loader was not started. System.InvalidOperationException: DOORSTOP_PROCESS_PATH was not supplied by Doorstop.\r\n"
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
        assert!(text.ends_with("System.IO.InvalidDataException: UnityPlayer has no recognized Unity version.\r\n"));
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
