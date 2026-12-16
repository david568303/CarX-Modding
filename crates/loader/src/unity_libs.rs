//! Port of `UnityBaseLibraries.Prepare` (`MetadataBootstrap/UnityBaseLibraries.cs`):
//! choose, download, validate and record the Unity base library archive that
//! BepInEx's interop generator unstrips against.
//!
//! The network, clock and log are passed in ([`Host`]), so the decision logic
//! is tested without a network; the loader supplies WinHTTP and the Windows
//! clock. File access is `std::fs`. No `unsafe`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::clrmeta::{validate_managed_assembly, ClrError};
use crate::dotnet::{self, Version};
use crate::metadata_config::update_config_setting;
use crate::zipread::ZipArchive;

/// `UnityBaseLibraries.DefaultSource`.
pub const DEFAULT_SOURCE: &str = "https://unity.bepinex.dev/libraries/{VERSION}.zip";
/// `MaximumArchiveBytes`: 64 MiB.
pub const MAXIMUM_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
/// The overall download deadline.
pub const DEADLINE: Duration = Duration::from_secs(45);
/// `HttpClient.Timeout` and the per-download cancellation.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// A failure of one download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadError {
    /// A native download's failure, by its .NET message (the C# filter
    /// takes it).
    Message(String),
    /// The exception the original `Download` code threw in managed code, and
    /// whether Prepare's `catch` filter takes it (otherwise it propagates).
    Exception { error: BootError, caught: bool },
}

impl DownloadError {
    /// The .NET exception type the C# `catch` saw for a native failure.
    fn kind(m: &str) -> &'static str {
        if m.starts_with("The request was canceled") || m == "A task was canceled." {
            "System.Threading.Tasks.TaskCanceledException"
        } else if m.starts_with("Unity library") {
            "System.IO.InvalidDataException"
        } else {
            "System.Net.Http.HttpRequestException"
        }
    }
}

/// What the bootstrap needs from its environment.
pub trait Host {
    /// `Download`: `Ok(None)` for HTTP 404, `Ok(Some(bytes))` for a success
    /// status, `Err` for any other failure (non-success status, network
    /// error, timeout, size limit). The 15 s timeout and 64 MiB limit are the
    /// implementation's to enforce.
    fn fetch(&mut self, url: &str) -> Result<Option<Vec<u8>>, DownloadError>;
    /// Prepare's `using var client = new HttpClient { ... }` (`open`), and
    /// its disposal when Prepare ends.
    fn http_client(&mut self, _open: bool) {}
    /// Completes a [`DownloadError::Exception`] whose `ToString()` and
    /// `StackTrace` are read only when the failure is reported (`pending`).
    fn describe(&mut self, _error: &mut BootError) {}
    /// Monotonic time since an arbitrary origin (`DateTime.UtcNow` deltas).
    fn elapsed(&self) -> Duration;
    /// `Bootstrap.Log(logPath, message)`. An error propagates, as in C#.
    fn log(&mut self, message: &str) -> io::Result<()>;
    /// `Environment.GetCommandLineArgs()`.
    fn command_line_args(&self) -> Vec<String>;
}

/// A bootstrap failure: the .NET exception type name and its message, so
/// the caller can log `Type: message` as `Exception.ToString()` begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootError {
    pub kind: &'static str,
    pub message: String,
    /// `FileNotFoundException.FileName`, printed as a `File name: '...'` line.
    pub file_name: Option<String>,
    /// `Exception.InnerException`.
    pub inner: Option<Box<BootError>>,
    /// `Exception.ToString()` up to the stack trace, as managed code
    /// reported it (inner exceptions included); replaces the parts above.
    pub head: Option<String>,
    /// A managed exception whose `head` is still to be read ([`Host::describe`]);
    /// `stack_trace` holds the frames that follow its own.
    pub pending: bool,
    /// `Exception.StackTrace`: the original's frames for this throw site
    /// (`carx_il2cpp::frames`), captured when the error is created.
    pub stack_trace: Option<String>,
}

impl BootError {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Self {
        BootError {
            kind,
            message: message.into(),
            file_name: None,
            inner: None,
            head: None,
            pending: false,
            stack_trace: carx_il2cpp::frames::trace(&[]),
        }
    }

    /// Thrown by the .NET API whose frames are `leaf` (innermost first),
    /// called from the current shadow stack.
    pub fn at(mut self, leaf: &[&str]) -> Self {
        self.stack_trace = carx_il2cpp::frames::trace(leaf);
        self
    }

    pub fn with_file_name(mut self, file_name: impl Into<String>) -> Self {
        self.file_name = Some(file_name.into());
        self
    }

    /// `Exception.StackTrace`, when the failure came from managed code.
    pub fn with_stack_trace(mut self, trace: impl Into<String>) -> Self {
        self.stack_trace = Some(trace.into());
        self
    }

    pub fn with_inner(mut self, inner: BootError) -> Self {
        self.inner = Some(Box::new(inner));
        self
    }
}

impl core::fmt::Display for BootError {
    /// `Exception.ToString()` without stack traces (native code has none):
    /// `Type: Message`, ` ---> inner`, the end-of-inner marker, and
    /// `File name: '...'` for a FileNotFoundException with a file name.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if let Some(head) = &self.head {
            f.write_str(head)?;
            if let Some(trace) = &self.stack_trace {
                write!(f, "\r\n{trace}")?;
            }
            return Ok(());
        }
        write!(f, "{}: {}", self.kind, self.message)?;
        if let Some(name) = &self.file_name {
            write!(f, "\r\nFile name: '{name}'")?;
        }
        if let Some(inner) = &self.inner {
            write!(f, "\r\n ---> {inner}\r\n   --- End of inner exception stack trace ---")?;
        }
        if let Some(trace) = &self.stack_trace {
            write!(f, "\r\n{trace}")?;
        }
        Ok(())
    }
}

/// An I/O error as the .NET exception it would have been.
pub fn io_error(e: &io::Error, what: &Path) -> BootError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => {
            BootError::new("System.UnauthorizedAccessException", format!("Access to the path '{}' is denied.", what.display()))
        }
        io::ErrorKind::NotFound => {
            BootError::new("System.IO.FileNotFoundException", format!("Could not find file '{}'.", what.display()))
        }
        _ => BootError::new("System.IO.IOException", e.to_string()),
    }
}

/// The selection-state record (`Selection` in C#). Field order is the
/// serialization order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selection {
    pub format: i32,
    pub target: Option<String>,
    pub version: Option<String>,
    pub archive: Option<String>,
    pub sha256: Option<String>,
    pub original_source: Option<String>,
    pub previous_archive: Option<String>,
}

impl Selection {
    /// `JsonSerializer.Serialize(selection)` with default options (compact,
    /// PascalCase names, nulls written).
    pub fn to_json(&self) -> String {
        let s = |v: &Option<String>| v.as_deref().map_or_else(|| "null".to_string(), dotnet::json_string);
        format!(
            "{{\"Format\":{},\"Target\":{},\"Version\":{},\"Archive\":{},\"Sha256\":{},\"OriginalSource\":{},\"PreviousArchive\":{}}}",
            self.format,
            s(&self.target),
            s(&self.version),
            s(&self.archive),
            s(&self.sha256),
            s(&self.original_source),
            s(&self.previous_archive)
        )
    }

    /// `JsonSerializer.Deserialize<Selection>(text)`. `Ok(None)` for the JSON
    /// literal `null`; `Err` where System.Text.Json throws `JsonException`.
    pub fn from_json(text: &str) -> Result<Option<Selection>, ()> {
        let value = json::parse(text)?;
        let fields = match value {
            json::Value::Null => return Ok(None),
            json::Value::Object(fields) => fields,
            _ => return Err(()),
        };
        let mut sel = Selection::default();
        // Property names are case-sensitive; unknown ones are skipped; a
        // repeated name overwrites the earlier value.
        for (name, value) in fields {
            let text = |v: json::Value| -> Result<Option<String>, ()> {
                match v {
                    json::Value::Null => Ok(None),
                    json::Value::String(s) => Ok(Some(s)),
                    _ => Err(()),
                }
            };
            match name.as_str() {
                "Format" => {
                    sel.format = match value {
                        json::Value::Number(n) => dotnet_int32(&n).ok_or(())?,
                        _ => return Err(()),
                    }
                }
                "Target" => sel.target = text(value)?,
                "Version" => sel.version = text(value)?,
                "Archive" => sel.archive = text(value)?,
                "Sha256" => sel.sha256 = text(value)?,
                "OriginalSource" => sel.original_source = text(value)?,
                "PreviousArchive" => sel.previous_archive = text(value)?,
                _ => {}
            }
        }
        Ok(Some(sel))
    }
}

/// Whether the C# `catch` around a validation (`TryValidate`, and the
/// download loop) catches this exception: `IOException`s,
/// `InvalidDataException` and `BadImageFormatException`. Anything else (an
/// `OverflowException` from System.Reflection.Metadata) propagates.
fn validation_caught(error: &BootError) -> bool {
    matches!(
        error.kind,
        "System.IO.InvalidDataException"
            | "System.BadImageFormatException"
            | "System.IO.IOException"
            | "System.IO.FileNotFoundException"
            | "System.IO.DirectoryNotFoundException"
            | "System.IO.EndOfStreamException"
    )
}

/// `Utf8JsonReader.TryGetInt32`: an integer literal with no fraction or
/// exponent that fits in `int`.
fn dotnet_int32(literal: &str) -> Option<i32> {
    if literal.contains(['.', 'e', 'E']) {
        return None;
    }
    literal.parse::<i32>().ok()
}

/// `ReadSetting`: the last `key = value` in `[IL2CPP]`, trimmed.
pub fn read_setting(config: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    let mut value = None;
    for raw in config.split('\n') {
        let line = dotnet::trim(raw);
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == "[IL2CPP]";
        }
        if !in_section {
            continue;
        }
        if let Some(eq) = line.find('=') {
            if dotnet::trim(&line[..eq]) == key {
                value = Some(dotnet::trim(&line[eq + 1..]).to_string());
            }
        }
    }
    value
}

/// `ParseArchiveVersion`: exactly three components.
pub fn parse_archive_version(path: &Path) -> Option<Version> {
    let stem = file_name_without_extension(path);
    let v = dotnet::version_try_parse(&stem)?;
    (v.revision.is_none() && v.build.is_some()).then_some(v)
}

/// `Path.GetFileNameWithoutExtension`.
fn file_name_without_extension(path: &Path) -> String {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match name.rfind('.') {
        Some(i) => name[..i].to_string(),
        None => name,
    }
}

/// `string.Equals(a, b, StringComparison.OrdinalIgnoreCase)`: per UTF-16 unit
/// simple upper-case mapping.
fn upper_key(s: &str) -> String {
    s.chars()
        .map(|c| {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

/// `Validate(bytes)`: the archive checks, then every member must be a
/// managed assembly with a name. `Err` is the exception .NET throws.
pub fn validate(bytes: &[u8]) -> Result<(), BootError> {
    carx_il2cpp::frames::load(carx_il2cpp::frames::loads::VALIDATE);
    let _frame = carx_il2cpp::frames::enter(carx_il2cpp::frames::UBL_VALIDATE);
    let invalid = |m: String| BootError::new("System.IO.InvalidDataException", m);
    if bytes.len() as u64 > MAXIMUM_ARCHIVE_BYTES {
        return Err(invalid("Unity library archive is too large.".into()));
    }
    let zip = ZipArchive::read(bytes).map_err(invalid)?;
    if zip.entries.is_empty() || zip.entries.len() > 512 {
        return Err(invalid("Unexpected number of Unity library files.".into()));
    }
    let mut names: Vec<String> = Vec::new();
    let mut total: i64 = 0;
    for entry in &zip.entries {
        let name = &entry.full_name;
        total = total.wrapping_add(entry.length as i64);
        let key = upper_key(name);
        let bad_name = name.contains(['/', '\\', ':']) || !upper_key(name).ends_with(".DLL");
        let duplicate = !bad_name && names.contains(&key);
        if bad_name || duplicate || entry.length > MAXIMUM_ARCHIVE_BYTES || total > 256 * 1024 * 1024 {
            return Err(invalid("Unity library archive contains an unexpected file.".into()));
        }
        names.push(key);
        let assembly = zip.open(entry).map_err(invalid)?;
        // `pe.HasMetadata` reads the PE headers (section names are decoded).
        carx_il2cpp::frames::load(carx_il2cpp::frames::loads::ZIP_ENTRIES);
        match validate_managed_assembly(&assembly) {
            Ok(_) => {}
            Err(ClrError::NotManaged) => return Err(invalid(format!("Unity library {name} is not a managed assembly."))),
            Err(ClrError::NoAssembly) => return Err(invalid(format!("Unity library {name} has no valid assembly definition."))),
            Err(ClrError::BadImage(msg)) => return Err(BootError::new("System.BadImageFormatException", msg)),
            Err(ClrError::Overflow) => {
                return Err(BootError::new("System.OverflowException", "Arithmetic operation resulted in an overflow."));
            }
        }
    }
    if !names.contains(&upper_key("UnityEngine.CoreModule.dll")) || !names.contains(&upper_key("UnityEngine.dll")) {
        return Err(invalid("Unity library archive is missing its core assemblies.".into()));
    }
    Ok(())
}

/// `TryValidate(path)`. I/O and format failures are `false`; access denied
/// propagates, as `UnauthorizedAccessException` is not in the C# filter.
fn try_validate(path: &Path) -> Result<bool, BootError> {
    let _frame = carx_il2cpp::frames::enter(carx_il2cpp::frames::UBL_TRY_VALIDATE);
    let meta = match fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        _ => return Ok(false),
    };
    if meta.len() > MAXIMUM_ARCHIVE_BYTES {
        return Ok(false);
    }
    match fs::read(path) {
        Ok(bytes) => match validate(&bytes) {
            Ok(()) => Ok(true),
            Err(e) if validation_caught(&e) => Ok(false),
            Err(e) => Err(e),
        },
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            Err(crate::netfs::file_error(&e, path, carx_il2cpp::frames::READ_ALL_BYTES))
        }
        Err(_) => Ok(false),
    }
}

/// `File.Exists`: true only for an existing file.
fn file_exists(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

/// `Bootstrap.AtomicWrite`: write UTF-8 (no BOM) to a GUID-named sibling,
/// then move it over `path`.
pub fn atomic_write(path: &Path, text: &str) -> Result<(), BootError> {
    crate::netfs::atomic_write(path, text)
}

/// `WriteArchive(path, bytes)`: `File.WriteAllBytes` to a GUID-named
/// sibling, `File.Move` over `path`, the sibling deleted in `finally`.
fn write_archive(path: &Path, bytes: &[u8]) -> Result<(), BootError> {
    let _frame = carx_il2cpp::frames::enter(carx_il2cpp::frames::UBL_WRITE_ARCHIVE);
    let temporary = crate::netfs::partial(path);
    let result = crate::netfs::write_all_bytes(&temporary, bytes).and_then(|()| crate::netfs::move_file(&temporary, path));
    crate::netfs::delete_if_exists(&temporary)?;
    result
}

fn log(host: &mut dyn Host, log_path: &Path, message: &str) -> Result<(), BootError> {
    carx_il2cpp::frames::load(carx_il2cpp::frames::loads::LOG);
    let _frame = carx_il2cpp::frames::enter(carx_il2cpp::frames::LOG);
    host.log(message).map_err(|e| crate::managed_boot::log_error(&e, log_path))
}

/// `UnityBaseLibraries.Prepare(context, logPath, version)`.
pub fn prepare(
    host: &mut dyn Host,
    bepinex_root: &Path,
    config_path: &Path,
    log_path: &Path,
    version: Version,
) -> Result<(), BootError> {
    carx_il2cpp::frames::load(carx_il2cpp::frames::loads::UBL_PREPARE);
    let _frame = carx_il2cpp::frames::enter(carx_il2cpp::frames::UBL_PREPARE);
    let mut client = false;
    let result = prepare_body(host, bepinex_root, config_path, log_path, version, &mut client);
    // `using var client`: disposed when Prepare ends, however it ends.
    if client {
        host.http_client(false);
    }
    result
}

fn prepare_body(
    host: &mut dyn Host,
    bepinex_root: &Path,
    config_path: &Path,
    log_path: &Path,
    version: Version,
    client: &mut bool,
) -> Result<(), BootError> {
    let directory = bepinex_root.join("unity-libs");
    let state_path = directory.join(".carx-base-libraries.json");
    let config = if file_exists(config_path) {
        crate::netfs::read_all_text(config_path)?
    } else {
        String::new()
    };
    let configured = read_setting(&config, "UnityBaseLibrariesSource");
    let interop_base = read_setting(&config, "IL2CPPInteropAssembliesPath");
    if interop_base.as_deref().is_some_and(|v| v != "{BepInEx}")
        || host.command_line_args().iter().any(|a| a == "--unhollowed-path")
    {
        return Ok(());
    }
    let previous = read_selection(&state_path)?;
    let managed = previous.as_ref().is_some_and(|p| {
        p.format == 1
            && (configured == p.archive || configured.is_some() && configured == p.previous_archive)
            && p.original_source.as_deref() == Some(DEFAULT_SOURCE)
    });
    if configured.as_deref().is_some_and(|c| c != DEFAULT_SOURCE) && !managed {
        return Ok(());
    }

    crate::netfs::create_directory(&directory)?;
    host.http_client(true);
    *client = true;
    let target = Version::three(version.major, version.minor, version.build.unwrap_or(0));
    let target_build = target.build.unwrap_or(0);
    let deadline = host.elapsed() + DEADLINE;
    let mut selected: Option<(PathBuf, Version)> = None;
    let mut download_error: Option<BootError> = None;

    let lowest = 0.max(target_build - 63);
    let mut patch = target_build;
    while patch >= lowest {
        let candidate = Version::three(target.major, target.minor, patch);
        let path = directory.join(format!("{candidate}.zip"));
        if try_validate(&path)? {
            selected = Some((path, candidate));
            break;
        }
        if host.elapsed() >= deadline {
            break;
        }
        let url = DEFAULT_SOURCE.replace("{VERSION}", &candidate.to_string());
        let fetched = {
            let _lambda = carx_il2cpp::frames::enter(carx_il2cpp::frames::UBL_FETCH_LAMBDA);
            host.fetch(&url)
        };
        let outcome: Result<bool, BootError> = match fetched {
            Ok(None) => Ok(false),
            Ok(Some(bytes)) => match validate(&bytes) {
                Err(e) if !validation_caught(&e) => return Err(e),
                Err(e) => Err(e),
                Ok(()) => match write_archive(&path, &bytes) {
                    Ok(()) => Ok(true),
                    Err(e) if !validation_caught(&e) => return Err(e),
                    Err(e) => Err(e),
                },
            },
            Err(DownloadError::Message(m)) => Err(BootError { stack_trace: None, ..BootError::new(DownloadError::kind(&m), m) }),
            Err(DownloadError::Exception { error, caught: true }) => Err(error),
            Err(DownloadError::Exception { mut error, caught: false }) => {
                host.describe(&mut error);
                return Err(error);
            }
        };
        match outcome {
            Ok(true) => {
                selected = Some((path, candidate));
                break;
            }
            Ok(false) => {}
            Err(mut error) => {
                // Caught in Prepare: its trace ends there.
                error.stack_trace = carx_il2cpp::frames::cut(error.stack_trace.take(), carx_il2cpp::frames::UBL_PREPARE);
                log(host, log_path, &format!("Could not obtain validated Unity libraries {candidate}: {}", error.message))?;
                download_error = Some(error);
                // An unavailable service should not cause dozens of timed-out requests.
                break;
            }
        }
        patch -= 1;
    }

    if selected.is_none() {
        let mut found: Vec<(PathBuf, Version)> = Vec::new();
        for entry in fs::read_dir(&directory).map_err(|e| io_error(&e, &directory))? {
            let entry = entry.map_err(|e| io_error(&e, &directory))?;
            let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_file || !upper_key(&name).ends_with(".ZIP") {
                continue;
            }
            let path = entry.path();
            if let Some(v) = parse_archive_version(&path) {
                if v.major == target.major && v.minor == target.minor && v.compare(&target).is_le() {
                    found.push((path, v));
                }
            }
        }
        // `OrderByDescending` is stable: equal versions keep enumeration order.
        found.sort_by(|a, b| b.1.compare(&a.1));
        for (path, v) in found {
            if try_validate(&path)? {
                selected = Some((path, v));
                break;
            }
        }
    }

    let Some((selected_path, selected_version)) = selected else {
        let error = BootError::new(
            "System.IO.IOException",
            format!(
                "No validated Unity base libraries are available for {target} or an earlier patch in the same Unity branch. Existing interop files were preserved."
            ),
        );
        return Err(match download_error {
            Some(mut inner) => {
                host.describe(&mut inner);
                error.with_inner(inner)
            }
            None => error,
        });
    };

    let archive = selected_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // `Bootstrap.HashFile`: uppercase hex SHA-256.
    let sha = {
        carx_il2cpp::frames::load(carx_il2cpp::frames::loads::HASH);
        let _frame = carx_il2cpp::frames::enter(carx_il2cpp::frames::HASH_FILE);
        carx_il2cpp::cache::hash_hex(&crate::netfs::open_read_all(&selected_path)?)
    };
    let selection = Selection {
        format: 1,
        target: Some(target.to_string()),
        version: Some(selected_version.to_string()),
        archive: Some(archive.clone()),
        sha256: Some(sha),
        original_source: Some(DEFAULT_SOURCE.to_string()),
        previous_archive: if managed { configured.clone() } else { None },
    };
    let interop_directory = bepinex_root.join("interop");
    let changed = match &previous {
        None => true,
        Some(p) => p.version != selection.version || p.sha256 != selection.sha256,
    };
    if changed || !file_exists(&interop_directory.join("UnityEngine.CoreModule.dll")) {
        // Upstream hashes extracted DLLs, not the selected archive or source setting.
        // Invalidate its marker so a newly available exact pack is actually used.
        let hash_path = interop_directory.join("assembly-hash.txt");
        if file_exists(&hash_path) {
            crate::netfs::delete(&hash_path)?;
        }
    }
    // Publish ownership first so interrupted configuration writes can be retried.
    carx_il2cpp::frames::load(carx_il2cpp::frames::loads::JSON_WRITE);
    atomic_write(&state_path, &(selection.to_json() + "\n"))?;
    let updated = update_config_setting(&config, "UnityBaseLibrariesSource", &archive);
    if config != updated {
        atomic_write(config_path, &updated)?;
    }
    let message = if selected_version == target {
        format!("Validated exact Unity base libraries {selected_version}.")
    } else {
        format!(
            "Unity base libraries {target} are unavailable; selected {selected_version} from the same Unity branch for interop unstripping. The exact version will be checked again at the next startup."
        )
    };
    log(host, log_path, &message)
}

/// `ReadSelection`: `null` for a missing file, an I/O error or a JSON error.
fn read_selection(path: &Path) -> Result<Option<Selection>, BootError> {
    if !file_exists(path) {
        return Ok(None);
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(io_error(&e, path)),
        Err(_) => return Ok(None),
    };
    let parsed = Selection::from_json(&dotnet::read_all_text(&bytes));
    carx_il2cpp::frames::load(if parsed.is_ok() {
        carx_il2cpp::frames::loads::JSON_READ
    } else {
        carx_il2cpp::frames::loads::JSON_READ_FAILED
    });
    Ok(parsed.unwrap_or(None))
}

/// A strict RFC 8259 reader with System.Text.Json's defaults: no comments, no
/// trailing commas, depth at most 64, nothing after the value but white space.
mod json {
    pub enum Value {
        Null,
        Bool,
        Number(String),
        String(String),
        Array,
        Object(Vec<(String, Value)>),
    }

    pub fn parse(text: &str) -> Result<Value, ()> {
        let mut p = P { s: text.as_bytes(), i: 0 };
        p.ws();
        let v = p.value(0)?;
        p.ws();
        if p.i != p.s.len() {
            return Err(());
        }
        Ok(v)
    }

    struct P<'a> {
        s: &'a [u8],
        i: usize,
    }

    impl P<'_> {
        fn ws(&mut self) {
            while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.i += 1;
            }
        }
        fn lit(&mut self, word: &[u8]) -> Result<(), ()> {
            if self.s.get(self.i..self.i + word.len()) == Some(word) {
                self.i += word.len();
                Ok(())
            } else {
                Err(())
            }
        }
        fn value(&mut self, depth: usize) -> Result<Value, ()> {
            match self.s.get(self.i).copied().ok_or(())? {
                b'n' => self.lit(b"null").map(|()| Value::Null),
                b't' => self.lit(b"true").map(|()| Value::Bool),
                b'f' => self.lit(b"false").map(|()| Value::Bool),
                b'"' => self.string().map(Value::String),
                b'[' => {
                    if depth >= 64 {
                        return Err(());
                    }
                    self.i += 1;
                    self.ws();
                    if self.s.get(self.i) == Some(&b']') {
                        self.i += 1;
                        return Ok(Value::Array);
                    }
                    loop {
                        self.ws();
                        self.value(depth + 1)?;
                        self.ws();
                        match self.s.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b']') => {
                                self.i += 1;
                                return Ok(Value::Array);
                            }
                            _ => return Err(()),
                        }
                    }
                }
                b'{' => {
                    if depth >= 64 {
                        return Err(());
                    }
                    self.i += 1;
                    let mut fields = Vec::new();
                    self.ws();
                    if self.s.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        return Ok(Value::Object(fields));
                    }
                    loop {
                        self.ws();
                        if self.s.get(self.i) != Some(&b'"') {
                            return Err(());
                        }
                        let key = self.string()?;
                        self.ws();
                        if self.s.get(self.i) != Some(&b':') {
                            return Err(());
                        }
                        self.i += 1;
                        self.ws();
                        let v = self.value(depth + 1)?;
                        fields.push((key, v));
                        self.ws();
                        match self.s.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b'}') => {
                                self.i += 1;
                                return Ok(Value::Object(fields));
                            }
                            _ => return Err(()),
                        }
                    }
                }
                b'-' | b'0'..=b'9' => self.number(),
                _ => Err(()),
            }
        }
        fn number(&mut self) -> Result<Value, ()> {
            let start = self.i;
            if self.s.get(self.i) == Some(&b'-') {
                self.i += 1;
            }
            match self.s.get(self.i) {
                Some(b'0') => self.i += 1,
                Some(b'1'..=b'9') => {
                    while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                        self.i += 1;
                    }
                }
                _ => return Err(()),
            }
            if self.s.get(self.i) == Some(&b'.') {
                self.i += 1;
                if !matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                    return Err(());
                }
                while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
                self.i += 1;
                if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
                    self.i += 1;
                }
                if !matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                    return Err(());
                }
                while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            Ok(Value::Number(String::from_utf8_lossy(&self.s[start..self.i]).into_owned()))
        }
        fn hex4(&mut self) -> Result<u16, ()> {
            let h = self.s.get(self.i..self.i + 4).ok_or(())?;
            let t = core::str::from_utf8(h).map_err(|_| ())?;
            let v = u16::from_str_radix(t, 16).map_err(|_| ())?;
            self.i += 4;
            Ok(v)
        }
        fn string(&mut self) -> Result<String, ()> {
            self.i += 1; // opening quote
            let mut units: Vec<u16> = Vec::new();
            loop {
                let b = *self.s.get(self.i).ok_or(())?;
                match b {
                    b'"' => {
                        self.i += 1;
                        // Invalid UTF-16 from escapes cannot be transcoded.
                        return String::from_utf16(&units).map_err(|_| ());
                    }
                    b'\\' => {
                        self.i += 1;
                        let e = *self.s.get(self.i).ok_or(())?;
                        self.i += 1;
                        let c = match e {
                            b'"' => '"' as u16,
                            b'\\' => '\\' as u16,
                            b'/' => '/' as u16,
                            b'b' => 8,
                            b'f' => 12,
                            b'n' => 10,
                            b'r' => 13,
                            b't' => 9,
                            b'u' => self.hex4()?,
                            _ => return Err(()),
                        };
                        units.push(c);
                    }
                    0x00..=0x1F => return Err(()),
                    _ => {
                        // Copy one UTF-8 character.
                        let len = match b {
                            0x00..=0x7F => 1,
                            0xC0..=0xDF => 2,
                            0xE0..=0xEF => 3,
                            _ => 4,
                        };
                        let chunk = self.s.get(self.i..self.i + len).ok_or(())?;
                        let ch = core::str::from_utf8(chunk).map_err(|_| ())?;
                        units.extend(ch.encode_utf16());
                        self.i += len;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clrmeta::tests::managed_dll;
    use crate::zipread::tests::zip_stored;
    use std::cell::Cell;

    struct FakeHost {
        responses: Vec<(String, Result<Option<Vec<u8>>, DownloadError>)>,
        requested: Vec<String>,
        logs: Vec<String>,
        time: Cell<u64>,
        step: u64,
        args: Vec<String>,
    }

    impl FakeHost {
        fn new() -> Self {
            FakeHost { responses: vec![], requested: vec![], logs: vec![], time: Cell::new(0), step: 0, args: vec![] }
        }
    }

    impl Host for FakeHost {
        fn fetch(&mut self, url: &str) -> Result<Option<Vec<u8>>, DownloadError> {
            self.requested.push(url.to_string());
            self.time.set(self.time.get() + self.step);
            for (u, r) in &self.responses {
                if u == url {
                    return r.clone();
                }
            }
            Ok(None)
        }
        fn elapsed(&self) -> Duration {
            Duration::from_secs(self.time.get())
        }
        fn log(&mut self, message: &str) -> io::Result<()> {
            self.logs.push(message.to_string());
            Ok(())
        }
        fn command_line_args(&self) -> Vec<String> {
            self.args.clone()
        }
    }

    fn good_zip() -> Vec<u8> {
        zip_stored(&[
            ("UnityEngine.dll", &managed_dll("UnityEngine", 1)),
            ("UnityEngine.CoreModule.dll", &managed_dll("UnityEngine.CoreModule", 1)),
        ])
    }

    fn url(v: &str) -> String {
        DEFAULT_SOURCE.replace("{VERSION}", v)
    }

    fn temp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("carx-unitylibs-{tag}-{}", dotnet::new_guid_n()));
        fs::create_dir_all(p.join("config")).unwrap();
        p
    }

    #[test]
    fn managed_exceptions_print_their_own_text() {
        let mut e = BootError::new("System.Net.Http.HttpRequestException", "outer");
        e.head = Some("System.Net.Http.HttpRequestException: outer\r\n ---> System.Net.Sockets.SocketException (10061): inner\r\n   --- End of inner exception stack trace ---".into());
        e.stack_trace = Some("   at A()".into());
        let wrapped = BootError { stack_trace: Some("   at B()".into()), ..BootError::new("System.IO.IOException", "none") }.with_inner(e);
        assert_eq!(
            wrapped.to_string(),
            "System.IO.IOException: none\r\n ---> System.Net.Http.HttpRequestException: outer\r\n ---> System.Net.Sockets.SocketException (10061): inner\r\n   --- End of inner exception stack trace ---\r\n   at A()\r\n   --- End of inner exception stack trace ---\r\n   at B()"
        );
    }

    #[test]
    fn validate_accepts_and_rejects() {
        assert_eq!(validate(&good_zip()), Ok(()));
        let only_core = zip_stored(&[("UnityEngine.dll", &managed_dll("UnityEngine", 1))]);
        assert_eq!(validate(&only_core).unwrap_err().message, "Unity library archive is missing its core assemblies.");
        let dir = zip_stored(&[("sub/UnityEngine.dll", &managed_dll("UnityEngine", 1))]);
        assert_eq!(validate(&dir).unwrap_err().message, "Unity library archive contains an unexpected file.");
        let dup = zip_stored(&[("a.dll", &managed_dll("a", 1)), ("A.DLL", &managed_dll("a", 1))]);
        assert_eq!(validate(&dup).unwrap_err().message, "Unity library archive contains an unexpected file.");
        let txt = zip_stored(&[("readme.txt", b"x")]);
        assert_eq!(validate(&txt).unwrap_err().message, "Unity library archive contains an unexpected file.");
        let native = zip_stored(&[("a.dll", b"MZ")]);
        assert!(validate(&native).is_err());
        assert_eq!(validate(&zip_stored(&[])).unwrap_err().message, "Unexpected number of Unity library files.");
    }

    #[test]
    fn overflow_from_metadata_reader_is_not_caught() {
        let mut dll = managed_dll("UnityEngine", 1);
        let md = 0x200 + 72;
        dll[md + 30..md + 32].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let zip = zip_stored(&[("UnityEngine.dll", &dll)]);
        let e = validate(&zip).unwrap_err();
        assert_eq!((e.kind, e.message.as_str()), ("System.OverflowException", "Arithmetic operation resulted in an overflow."));
        assert!(!validation_caught(&e));
    }

    #[test]
    fn read_setting_matches_csharp() {
        let cfg = "[General]\nUnityBaseLibrariesSource = x\n[IL2CPP]\r\n UnityBaseLibrariesSource = a = b \r\nUnityBaseLibrariesSource=c\n";
        assert_eq!(read_setting(cfg, "UnityBaseLibrariesSource").as_deref(), Some("c"));
        assert_eq!(read_setting("[IL2CPP]\nX = 1", "UnityBaseLibrariesSource"), None);
    }

    #[test]
    fn selection_json_round_trip() {
        let s = Selection {
            format: 1,
            target: Some("2022.3.62".into()),
            version: Some("2022.3.61".into()),
            archive: Some("2022.3.61.zip".into()),
            sha256: Some("AB".into()),
            original_source: Some(DEFAULT_SOURCE.into()),
            previous_archive: None,
        };
        let j = s.to_json();
        assert_eq!(
            j,
            "{\"Format\":1,\"Target\":\"2022.3.62\",\"Version\":\"2022.3.61\",\"Archive\":\"2022.3.61.zip\",\"Sha256\":\"AB\",\"OriginalSource\":\"https://unity.bepinex.dev/libraries/{VERSION}.zip\",\"PreviousArchive\":null}"
        );
        assert_eq!(Selection::from_json(&j), Ok(Some(s)));
        assert_eq!(Selection::from_json("null"), Ok(None));
        assert_eq!(Selection::from_json("{\"Format\":1.0}"), Err(()));
        assert_eq!(Selection::from_json("{\"Format\":\"1\"}"), Err(()));
        assert_eq!(Selection::from_json("{\"format\":1}").unwrap().unwrap().format, 0);
        assert_eq!(Selection::from_json("{\"Format\":1,}"), Err(()));
        assert_eq!(Selection::from_json("[]"), Err(()));
        assert_eq!(Selection::from_json(" {} x"), Err(()));
    }

    #[test]
    fn downloads_exact_version_and_records_selection() {
        let root = temp_root("exact");
        let mut host = FakeHost::new();
        host.responses.push((url("2022.3.62"), Ok(Some(good_zip()))));
        let cfg = root.join("config").join("BepInEx.cfg");
        prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 62)).unwrap();
        assert_eq!(host.requested, vec![url("2022.3.62")]);
        assert_eq!(host.logs, vec!["Validated exact Unity base libraries 2022.3.62.".to_string()]);
        assert!(root.join("unity-libs").join("2022.3.62.zip").is_file());
        let cfg_text = fs::read_to_string(&cfg).unwrap();
        assert_eq!(cfg_text, "[IL2CPP]\nUnityBaseLibrariesSource = 2022.3.62.zip\n");
        let state = fs::read_to_string(root.join("unity-libs").join(".carx-base-libraries.json")).unwrap();
        assert!(state.starts_with("{\"Format\":1,\"Target\":\"2022.3.62\",\"Version\":\"2022.3.62\""));
        assert!(state.ends_with("\"PreviousArchive\":null}\n"));
        // Second start: the local archive is reused without a request.
        let mut again = FakeHost::new();
        prepare(&mut again, &root, &cfg, &root.join("log"), Version::three(2022, 3, 62)).unwrap();
        assert!(again.requested.is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn walks_down_on_404_and_falls_back() {
        let root = temp_root("walk");
        let mut host = FakeHost::new();
        host.responses.push((url("2022.3.60"), Ok(Some(good_zip()))));
        let cfg = root.join("config").join("BepInEx.cfg");
        prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 62)).unwrap();
        assert_eq!(host.requested, vec![url("2022.3.62"), url("2022.3.61"), url("2022.3.60")]);
        assert!(host.logs[0].starts_with("Unity base libraries 2022.3.62 are unavailable; selected 2022.3.60"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stops_after_a_download_error_and_uses_older_local_archive() {
        let root = temp_root("err");
        fs::create_dir_all(root.join("unity-libs")).unwrap();
        fs::write(root.join("unity-libs").join("2022.3.10.zip"), good_zip()).unwrap();
        fs::write(root.join("unity-libs").join("2022.4.99.zip"), good_zip()).unwrap();
        let mut host = FakeHost::new();
        host.responses.push((url("2022.3.62"), Err(DownloadError::Message("boom".into()))));
        let cfg = root.join("config").join("BepInEx.cfg");
        prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 62)).unwrap();
        assert_eq!(host.requested.len(), 1);
        assert_eq!(host.logs[0], "Could not obtain validated Unity libraries 2022.3.62: boom");
        assert!(host.logs[1].contains("selected 2022.3.10"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn nothing_available_is_an_error() {
        let root = temp_root("none");
        let mut host = FakeHost::new();
        host.responses.push((url("2022.3.1"), Ok(Some(b"not a zip".to_vec()))));
        let cfg = root.join("config").join("BepInEx.cfg");
        let e = prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 1)).unwrap_err();
        assert_eq!(e.kind, "System.IO.IOException");
        assert!(e.message.starts_with("No validated Unity base libraries are available for 2022.3.1"));
        assert_eq!(host.requested.len(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn deadline_and_window() {
        let root = temp_root("deadline");
        let mut host = FakeHost::new();
        host.step = 10; // every request takes 10 s
        let cfg = root.join("config").join("BepInEx.cfg");
        assert!(prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 62)).is_err());
        // Requests at t=0,10,20,30,40; at t=50 the deadline (45) stops the walk.
        assert_eq!(host.requested.len(), 5);
        let mut host = FakeHost::new();
        assert!(prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 100)).is_err());
        assert_eq!(host.requested.len(), 64);
        assert_eq!(host.requested.last().unwrap(), &url("2022.3.37"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn custom_source_and_interop_path_skip() {
        let root = temp_root("skip");
        let cfg = root.join("config").join("BepInEx.cfg");
        fs::write(&cfg, "[IL2CPP]\nUnityBaseLibrariesSource = https://example.invalid/{VERSION}.zip\n").unwrap();
        let mut host = FakeHost::new();
        prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 62)).unwrap();
        assert!(host.requested.is_empty() && host.logs.is_empty());
        fs::write(&cfg, "[IL2CPP]\nIL2CPPInteropAssembliesPath = D:/x\n").unwrap();
        prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 62)).unwrap();
        assert!(host.requested.is_empty());
        fs::write(&cfg, "").unwrap();
        host.args = vec!["game.exe".into(), "--unhollowed-path".into()];
        prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 62)).unwrap();
        assert!(host.requested.is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn interop_marker_is_invalidated_on_change() {
        let root = temp_root("marker");
        fs::create_dir_all(root.join("interop")).unwrap();
        fs::write(root.join("interop").join("assembly-hash.txt"), "x").unwrap();
        fs::write(root.join("interop").join("UnityEngine.CoreModule.dll"), "x").unwrap();
        let mut host = FakeHost::new();
        host.responses.push((url("2022.3.5"), Ok(Some(good_zip()))));
        let cfg = root.join("config").join("BepInEx.cfg");
        prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 5)).unwrap();
        assert!(!root.join("interop").join("assembly-hash.txt").exists());
        // Unchanged selection with the core module present keeps the marker.
        fs::write(root.join("interop").join("assembly-hash.txt"), "x").unwrap();
        prepare(&mut host, &root, &cfg, &root.join("log"), Version::three(2022, 3, 5)).unwrap();
        assert!(root.join("interop").join("assembly-hash.txt").exists());
        fs::remove_dir_all(&root).unwrap();
    }
}
