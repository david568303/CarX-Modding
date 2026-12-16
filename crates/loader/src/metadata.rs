//! Startup metadata preparation: a port of `Bootstrap.Prepare`,
//! `Bootstrap.Fingerprint`, `CacheIsValid`, `ValidateMetadata`, `AtomicWrite`
//! and `RunDecoder` in `MetadataBootstrap/Bootstrap.cs`, with the decode step
//! `MetadataNormalizer.Decode` (`carx_il2cpp::normalizer` and
//! `carx_il2cpp::native_decoder` hold the algorithm).
//!
//! Order, as in the original:
//!
//! 1. Fingerprint the six inputs: game assembly, UnityPlayer, original
//!    metadata, API map (or `absent`), decoder and disassembler.
//! 2. Cache hit (`CacheIsValid`): log it. Miss: decode into
//!    `<output>.<guid>.partial` (plus its `.evidence.json`), check the header,
//!    re-fingerprint, move the files into place, write the descriptor, log it.
//!    The temporary files are removed whatever happens.
//! 3. Point `IL2CPP.GlobalMetadataPath` in `BepInEx.cfg` at the cache, and log it.
//!
//! Every failure is the .NET exception the C# would throw ([`BootError`]);
//! the caller logs it and does not start the plugin loader.
//!
//! Intended differences: the fingerprint's "Decoder" is this loader's module
//! (the C# hashes its own assembly), and `RunDecoder`'s
//! `Assembly.LoadFrom(Iced.dll)` is reproduced as the managed-assembly check
//! of `clrmeta` (the Rust decoder does not load Iced).
//!
//! File I/O only; no `unsafe`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use carx_il2cpp::cache::{self, InputFingerprint};
use carx_il2cpp::native_decoder;
use carx_il2cpp::net::NetError;
use carx_il2cpp::netjson::{self, Value};
use carx_il2cpp::normalizer;

use crate::dotnet;
use crate::metadata_config;
use crate::unity_libs::{io_error, BootError};

/// The file locations the original reads and writes, derived as in
/// `BootstrapContext.FromEnvironment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub game_assembly: PathBuf,
    pub unity_player: PathBuf,
    pub metadata: PathBuf,
    pub api_map: PathBuf,
    pub decoder: PathBuf,
    pub disassembler: PathBuf,
    pub output: PathBuf,
    /// `BepInEx` root. The config value is `output` relative to this.
    pub bepinex_root: PathBuf,
    /// `BepInEx/config/BepInEx.cfg`.
    pub config: PathBuf,
}

/// What `prepare` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prepared {
    /// The cache matched every fingerprint; the existing output is reused.
    Cached,
    /// The metadata was decoded and published with a new descriptor.
    Published,
}

/// `Bootstrap.Log` as the caller provides it. Its error propagates.
pub type Log<'a> = dyn FnMut(&str) -> Result<(), BootError> + 'a;

/// The decode step (`RunDecoder`): writes the decoded metadata to the
/// temporary path given, plus any sidecars.
pub type Decode<'a> = dyn FnMut(&Paths, &Path, &mut Log<'_>) -> Result<(), BootError> + 'a;

pub const CACHE_VALIDATED: &str = "Validated the metadata cache against all input and output SHA-256 fingerprints.";
pub const CACHE_PUBLISHED: &str = "Published a validated metadata cache and its input/output fingerprints.";
pub const CONFIGURED: &str = "Configured IL2CPP.GlobalMetadataPath for the validated cache.";
pub const INPUTS_CHANGED: &str =
    "Game inputs changed during metadata preparation; run the game again after the update finishes.";

/// Derives the paths from the game directory, executable stem, optional
/// `BEPINEX_GAME_ASSEMBLY_PATH` override, this loader's module path and the
/// BepInEx root.
pub fn paths_for(
    game_dir: &Path,
    exe_stem: &str,
    game_assembly_override: Option<&str>,
    decoder: &Path,
    bepinex_root: &Path,
) -> Paths {
    let data = game_dir.join(format!("{exe_stem}_Data"));
    let data = if data.is_dir() { data } else { game_dir.join("Data") };
    let game_assembly = match game_assembly_override.filter(|s| !s.trim().is_empty()) {
        Some(p) => game_dir.join(p),
        None => game_dir.join("GameAssembly.dll"),
    };
    Paths {
        game_assembly,
        unity_player: game_dir.join("UnityPlayer.dll"),
        metadata: data.join("il2cpp_data").join("Metadata").join("global-metadata.dat"),
        api_map: game_dir.join("doorstop_api.ini"),
        decoder: decoder.to_path_buf(),
        disassembler: bepinex_root.join("core").join("Iced.dll"),
        output: bepinex_root.join("cache").join("metadata").join("global-metadata.dat"),
        bepinex_root: bepinex_root.to_path_buf(),
        config: bepinex_root.join("config").join("BepInEx.cfg"),
    }
}

/// `Bootstrap.Prepare(context, logPath)` with the real decoder.
/// `product_version` is `FileVersionInfo.GetVersionInfo(UnityPlayer.dll).ProductVersion`
/// (`""` for none), which `MetadataNormalizer.GetSchema` reads.
pub fn prepare_logged(paths: &Paths, product_version: &str, log: &mut Log<'_>) -> Result<Prepared, BootError> {
    prepare_with(paths, log, &mut |p, temporary, log| run_decoder(p, product_version, temporary, log))
}

/// [`prepare_logged`] for the native entry (`ffi/entry.rs`), which has no
/// bootstrap log: reads the product version itself, discards the log lines,
/// and returns the exception as text.
pub fn prepare(paths: &Paths) -> Result<Prepared, String> {
    #[cfg(windows)]
    let product = crate::ffi::sysapi::product_version(&paths.unity_player.to_string_lossy())
        .ok()
        .flatten()
        .unwrap_or_default();
    #[cfg(not(windows))]
    let product = String::new();
    prepare_logged(paths, &product, &mut |_| Ok(())).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// .NET file semantics
// ---------------------------------------------------------------------------

/// The exception a `File` call on `path` throws for `e`.
fn file_error(e: &io::Error, path: &Path) -> BootError {
    if e.kind() == io::ErrorKind::NotFound {
        if path.parent().is_some_and(|p| !p.as_os_str().is_empty() && !p.is_dir()) {
            return BootError::new(
                "System.IO.DirectoryNotFoundException",
                format!("Could not find a part of the path '{}'.", path.display()),
            );
        }
        return BootError::new("System.IO.FileNotFoundException", format!("Could not find file '{}'.", path.display()))
            .with_file_name(path.display().to_string());
    }
    io_error(e, path)
}

fn net_error(e: NetError) -> BootError {
    let b = BootError::new(e.kind, e.message.clone());
    // A FileNotFoundException carried through a decoder callback keeps its file name.
    if e.kind == carx_il2cpp::net::FILE_NOT_FOUND
        && let (Some(a), Some(z)) = (e.message.find('\''), e.message.rfind('\''))
        && a < z
    {
        return b.with_file_name(&e.message[a + 1..z]);
    }
    b
}

fn read(path: &Path) -> Result<Vec<u8>, BootError> {
    fs::read(path).map_err(|e| file_error(&e, path))
}

/// `File.Exists`: a regular file that can be queried.
fn exists(path: &Path) -> bool {
    path.is_file()
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// `<path>.<Guid.NewGuid():N>.partial`.
fn partial(path: &Path) -> PathBuf {
    with_suffix(path, &format!(".{}.partial", dotnet::new_guid_n()))
}

fn create_parent(path: &Path) -> Result<(), BootError> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => fs::create_dir_all(parent).map_err(|e| file_error(&e, parent)),
        _ => Ok(()),
    }
}

/// `File.Move(from, to, overwrite: true)`.
fn move_file(from: &Path, to: &Path) -> Result<(), BootError> {
    fs::rename(from, to).map_err(|e| file_error(&e, from))
}

fn delete_if_exists(path: &Path) -> Result<(), BootError> {
    if exists(path) {
        fs::remove_file(path).map_err(|e| file_error(&e, path))?;
    }
    Ok(())
}

/// `Bootstrap.HashFile`: uppercase hex SHA-256.
fn hash_file(path: &Path) -> Result<String, BootError> {
    Ok(cache::hash_hex(&read(path)?))
}

/// `Bootstrap.AtomicWrite`: UTF-8 without a BOM to `<path>.<guid>.partial`,
/// then moved over `path`; the temporary file never survives.
pub fn atomic_write(path: &Path, text: &str) -> Result<(), BootError> {
    create_parent(path)?;
    let temporary = partial(path);
    let result = fs::write(&temporary, text.as_bytes())
        .map_err(|e| file_error(&e, &temporary))
        .and_then(|()| move_file(&temporary, path));
    let cleanup = delete_if_exists(&temporary);
    result.and(cleanup)
}

// ---------------------------------------------------------------------------
// Fingerprint and cache
// ---------------------------------------------------------------------------

/// `Bootstrap.Fingerprint(context)`.
pub fn fingerprint(paths: &Paths) -> Result<InputFingerprint, BootError> {
    let game_assembly = hash_file(&paths.game_assembly)?;
    let unity_player = hash_file(&paths.unity_player)?;
    let metadata = hash_file(&paths.metadata)?;
    let api_map = if exists(&paths.api_map) { Some(hash_file(&paths.api_map)?) } else { None };
    let decoder = hash_file(&paths.decoder)?;
    let disassembler = hash_file(&paths.disassembler)?;
    Ok(InputFingerprint::from_hashes(game_assembly, unity_player, metadata, api_map, decoder, disassembler))
}

/// `JsonSerializer.Serialize(new CacheFingerprint(inputs, output), WriteIndented)`.
pub fn descriptor_json(inputs: &InputFingerprint, output: &str) -> String {
    let v = Value::obj(vec![
        (
            "Inputs",
            Value::obj(vec![
                ("Format", Value::Int(inputs.format)),
                ("GameAssembly", Value::str(&inputs.game_assembly)),
                ("UnityPlayer", Value::str(&inputs.unity_player)),
                ("Metadata", Value::str(&inputs.metadata)),
                ("ApiMap", Value::str(&inputs.api_map)),
                ("Decoder", Value::str(&inputs.decoder)),
                ("Disassembler", Value::str(&inputs.disassembler)),
            ]),
        ),
        ("Output", Value::str(output)),
    ]);
    netjson::write_indented(&v)
}

/// A string property: `null` or a string; anything else is a `JsonException`.
fn json_string(v: &Value) -> Result<Option<String>, ()> {
    match v {
        Value::Null => Ok(None),
        Value::Str(s) => Ok(Some(s.clone())),
        _ => Err(()),
    }
}

/// `JsonSerializer.Deserialize<CacheFingerprint>(text)`: `Ok(None)` for a
/// `null` root, `Err` for a `JsonException`. Property names are matched
/// case-sensitively, unknown properties are skipped, the last duplicate wins,
/// and missing properties keep their defaults.
pub fn parse_descriptor(text: &str) -> Result<Option<(Option<InputFingerprint>, Option<String>)>, ()> {
    let root = netjson::parse(text).ok_or(())?;
    let fields = match root {
        Value::Null => return Ok(None),
        Value::Obj(fields) => fields,
        _ => return Err(()),
    };
    let mut inputs: Option<InputFingerprint> = None;
    let mut output: Option<String> = None;
    for (key, value) in &fields {
        match key.as_str() {
            "Inputs" => {
                inputs = match value {
                    Value::Null => None,
                    Value::Obj(props) => {
                        let mut f = InputFingerprint {
                            format: 0,
                            game_assembly: String::new(),
                            unity_player: String::new(),
                            metadata: String::new(),
                            api_map: String::new(),
                            decoder: String::new(),
                            disassembler: String::new(),
                        };
                        let mut strings: [Option<String>; 6] = Default::default();
                        for (k, v) in props {
                            let slot = match k.as_str() {
                                "Format" => {
                                    f.format = match v {
                                        Value::Number(n) => i64::from(netjson::number_as_i32(n).ok_or(())?),
                                        _ => return Err(()),
                                    };
                                    continue;
                                }
                                "GameAssembly" => 0,
                                "UnityPlayer" => 1,
                                "Metadata" => 2,
                                "ApiMap" => 3,
                                "Decoder" => 4,
                                "Disassembler" => 5,
                                _ => continue,
                            };
                            strings[slot] = json_string(v)?;
                        }
                        // A null string never equals a fingerprint hash; mark it unmatchable.
                        let s = |o: &Option<String>| o.clone().unwrap_or_else(|| "\u{0}null".to_string());
                        f.game_assembly = s(&strings[0]);
                        f.unity_player = s(&strings[1]);
                        f.metadata = s(&strings[2]);
                        f.api_map = s(&strings[3]);
                        f.decoder = s(&strings[4]);
                        f.disassembler = s(&strings[5]);
                        Some(f)
                    }
                    _ => return Err(()),
                };
            }
            "Output" => output = json_string(value)?,
            _ => {}
        }
    }
    Ok(Some((inputs, output)))
}

/// `Bootstrap.ValidateMetadata(path)`.
pub fn validate_metadata(path: &Path) -> Result<(), BootError> {
    let bytes = read(path)?;
    cache::validate_metadata_header(&bytes).map_err(|e| match e {
        cache::CacheError::InvalidMetadata(m) => BootError::new("System.IO.InvalidDataException", m),
        other => BootError::new("System.IO.InvalidDataException", other.to_string()),
    })
}

/// `Bootstrap.CacheIsValid(output, descriptorPath, expected)`. Every I/O,
/// JSON or header failure is a miss.
pub fn cache_is_valid(output: &Path, descriptor: &Path, expected: &InputFingerprint) -> bool {
    if !exists(output) || !exists(descriptor) {
        return false;
    }
    let Ok(bytes) = fs::read(descriptor) else { return false };
    let Ok(Some((Some(inputs), Some(stored)))) = parse_descriptor(&dotnet::read_all_text(&bytes)) else {
        return false;
    };
    if inputs != *expected {
        return false;
    }
    match hash_file(output) {
        Ok(actual) if actual == stored => validate_metadata(output).is_ok(),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Prepare
// ---------------------------------------------------------------------------

/// `Bootstrap.Prepare(context, logPath, decode)`.
pub fn prepare_with(paths: &Paths, log: &mut Log<'_>, decode: &mut Decode<'_>) -> Result<Prepared, BootError> {
    let fingerprint_before = fingerprint(paths)?;
    let descriptor_path = cache::descriptor_path(&paths.output);
    let prepared = if cache_is_valid(&paths.output, &descriptor_path, &fingerprint_before) {
        log(CACHE_VALIDATED)?;
        Prepared::Cached
    } else {
        create_parent(&paths.output)?;
        let temporary = partial(&paths.output);
        let result = (|| -> Result<(), BootError> {
            decode(paths, &temporary, &mut *log)?;
            validate_metadata(&temporary)?;
            // Never publish a cache produced while Steam or another process
            // was replacing an input file.
            if fingerprint_before != fingerprint(paths)? {
                return Err(BootError::new("System.IO.IOException", INPUTS_CHANGED));
            }
            let output_hash = hash_file(&temporary)?;
            move_file(&temporary, &paths.output)?;
            for suffix in cache::SIDECAR_SUFFIXES {
                let side = with_suffix(&temporary, suffix);
                if exists(&side) {
                    move_file(&side, &with_suffix(&paths.output, suffix))?;
                }
            }
            atomic_write(&descriptor_path, &(descriptor_json(&fingerprint_before, &output_hash) + "\n"))?;
            log(CACHE_PUBLISHED)
        })();
        // `finally`: an exception here replaces the pending one.
        let mut cleanup = delete_if_exists(&temporary);
        for suffix in cache::SIDECAR_SUFFIXES {
            if cleanup.is_ok() {
                cleanup = delete_if_exists(&with_suffix(&temporary, suffix));
            }
        }
        cleanup?;
        result?;
        Prepared::Published
    };
    configure_metadata_path(paths)?;
    log(CONFIGURED)?;
    Ok(prepared)
}

/// `Path.GetRelativePath(BepInExRoot, OutputPath).Replace('\\', '/')`.
fn relative_output(paths: &Paths) -> String {
    match paths.output.strip_prefix(&paths.bepinex_root) {
        Ok(rel) => rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
        Err(_) => paths.output.to_string_lossy().replace('\\', "/"),
    }
}

/// Points `IL2CPP.GlobalMetadataPath` at the cache: `File.ReadAllText`
/// decoding, rewritten (UTF-8, no BOM) only if the text changes.
fn configure_metadata_path(paths: &Paths) -> Result<(), BootError> {
    let value = metadata_config::metadata_path_value(&relative_output(paths));
    let original = if exists(&paths.config) { dotnet::read_all_text(&read(&paths.config)?) } else { String::new() };
    let updated = metadata_config::update_config_setting(&original, metadata_config::GLOBAL_METADATA_PATH, &value);
    if original != updated {
        atomic_write(&paths.config, &updated)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RunDecoder / MetadataNormalizer.Decode
// ---------------------------------------------------------------------------

/// `Bootstrap.RunDecoder`: loads the adjacent Iced assembly (here: checks it
/// is a managed assembly), then `MetadataNormalizer.Decode`.
pub fn run_decoder(paths: &Paths, product_version: &str, temporary: &Path, log: &mut Log<'_>) -> Result<(), BootError> {
    let iced = read(&paths.disassembler)?;
    if crate::clrmeta::validate_managed_assembly(&iced).is_err() {
        return Err(BootError::new(
            "System.BadImageFormatException",
            format!("Bad IL format. The format of the file '{}' is invalid.", paths.disassembler.display()),
        ));
    }
    decode(paths, product_version, temporary, log)
}

/// `MetadataNormalizer.Decode(context, output, log)`.
pub fn decode(paths: &Paths, product_version: &str, output: &Path, log: &mut Log<'_>) -> Result<(), BootError> {
    let mut read_player = || -> Result<Vec<u8>, NetError> {
        let len = fs::metadata(&paths.unity_player).map(|m| m.len()).map_err(|e| boot_to_net(file_error(&e, &paths.unity_player)))?;
        if len as i64 > normalizer::MAX_UNVERSIONED_PLAYER_SIZE {
            return Err(NetError::invalid(
                "UnityPlayer.dll has no PE product version and exceeds the fallback scan limit.",
            ));
        }
        read(&paths.unity_player).map_err(boot_to_net)
    };
    let (unity, version) = normalizer::get_schema(Some(product_version), &mut read_player).map_err(net_error)?;
    let raw = read(&paths.metadata)?;
    let (normalized, evidence) = if normalizer::is_standard(&raw) {
        let validation = normalizer::validate_standard(&raw, version).map_err(net_error)?;
        (raw.clone(), normalizer::standard_evidence(validation))
    } else {
        let game = read(&paths.game_assembly)?;
        let mut read_map = || -> Result<Option<String>, NetError> {
            if !exists(&paths.api_map) {
                return Ok(None);
            }
            Ok(Some(dotnet::read_all_text(&read(&paths.api_map).map_err(boot_to_net)?)))
        };
        let native = native_decoder::infer(&game, &mut read_map).map_err(net_error)?;
        normalizer::normalize(&raw, version, &native).map_err(net_error)?
    };
    let game_sha256 = hash_file(&paths.game_assembly)?.to_ascii_lowercase();
    let evidence = normalizer::finish_evidence(evidence, version, &unity, &raw, &normalized, &game_sha256);
    fs::write(output, &normalized).map_err(|e| file_error(&e, output))?;
    let evidence_path = with_suffix(output, ".evidence.json");
    fs::write(&evidence_path, netjson::write_indented(&evidence) + "\n").map_err(|e| file_error(&e, &evidence_path))?;
    log(&format!("Validated metadata schema {version} for Unity {unity} in process."))
}

/// Carries a file error through the `NetError`-typed decoder callbacks.
fn boot_to_net(e: BootError) -> NetError {
    let kind = match e.kind {
        "System.IO.FileNotFoundException" => carx_il2cpp::net::FILE_NOT_FOUND,
        "System.UnauthorizedAccessException" => carx_il2cpp::net::UNAUTHORIZED_ACCESS,
        "System.IO.DirectoryNotFoundException" => "System.IO.DirectoryNotFoundException",
        _ => carx_il2cpp::net::IO,
    };
    NetError::new(kind, e.message)
}

#[cfg(test)]
mod tests;
