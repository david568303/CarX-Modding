//! Metadata cache decisions ported from `MetadataBootstrap/Bootstrap.cs` and
//! `UnityBaseLibraries.cs` in CarX-Modding.
//!
//! Pure logic lives in the functions that take bytes, strings, or values.
//! File I/O is confined to the thin functions at the end of the module
//! ([`hash_file`], [`fingerprint_files`], [`cache_hit_on_disk`],
//! [`publish_files`], [`apply`]), which take explicit paths.
//!
//! Not ported here: the config-file rewrite (`UpdateConfigSetting`), the
//! Unity selection state file and its "managed source" rules, network
//! downloads and ZIP/PE validation, the 45 second deadline, and the
//! `Assembly.LoadFrom` call. Those belong to the caller.
//!
//! No `unsafe` code, no dependencies outside `std`.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::sha256;

/// Fingerprint format written by `Bootstrap.Fingerprint`.
pub const FINGERPRINT_FORMAT: i64 = 3;
/// Value recorded for an optional input (the API map) that is not a file.
pub const ABSENT: &str = "absent";
/// Suffix appended to the output path for the descriptor file.
pub const DESCRIPTOR_SUFFIX: &str = ".fingerprint.json";
/// Sidecar suffixes moved next to the published output, in C# order.
pub const SIDECAR_SUFFIXES: [&str; 2] = [".evidence.json", ".json"];
/// Suffix used for temporary files before they are renamed into place.
pub const PARTIAL_SUFFIX: &str = ".partial";
/// Number of patch numbers tried, counting down from the target (inclusive).
pub const PATCH_WINDOW: u32 = 64;

/// Errors from the pure decisions in this module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheError {
    /// The bytes are not a plausible standard IL2CPP metadata file.
    InvalidMetadata(&'static str),
    /// The game inputs changed while the metadata was being produced.
    InputsChanged,
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CacheError::InvalidMetadata(why) => write!(f, "invalid metadata: {why}"),
            CacheError::InputsChanged => write!(
                f,
                "Game inputs changed during metadata preparation; run the game again after the update finishes."
            ),
        }
    }
}

impl std::error::Error for CacheError {}

/// SHA-256 of each input, as uppercase hex (`Convert.ToHexString`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputFingerprint {
    pub format: i64,
    pub game_assembly: String,
    pub unity_player: String,
    pub metadata: String,
    pub api_map: String,
    pub decoder: String,
    pub disassembler: String,
}

impl InputFingerprint {
    /// Builds a fingerprint from already computed hashes. `api_map` of `None`
    /// means the file is absent and is recorded as [`ABSENT`].
    pub fn from_hashes(
        game_assembly: String,
        unity_player: String,
        metadata: String,
        api_map: Option<String>,
        decoder: String,
        disassembler: String,
    ) -> Self {
        InputFingerprint {
            format: FINGERPRINT_FORMAT,
            game_assembly,
            unity_player,
            metadata,
            api_map: api_map.unwrap_or_else(|| ABSENT.to_string()),
            decoder,
            disassembler,
        }
    }
}

/// Stored evidence: the input fingerprint plus the hash of the output it produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheFingerprint {
    pub inputs: InputFingerprint,
    pub output: String,
}

/// Uppercase hex SHA-256 of `data`, matching `Bootstrap.HashFile`.
pub fn hash_hex(data: &[u8]) -> String {
    sha256::hex(data).to_ascii_uppercase()
}

/// Checks the header of a decoded metadata file, matching `Bootstrap.ValidateMetadata`.
///
/// This is the cheap structural check the C# cache uses. It is separate from
/// the full table validation in `validate_standard`.
pub fn validate_metadata_header(data: &[u8]) -> Result<(), CacheError> {
    let len = data.len() as i64;
    if len < 20 {
        return Err(CacheError::InvalidMetadata("The decoder did not produce standard IL2CPP metadata."));
    }
    if u32::from_le_bytes(take4(data, 0)) != crate::MAGIC {
        return Err(CacheError::InvalidMetadata("The decoder did not produce standard IL2CPP metadata."));
    }
    let version = i32::from_le_bytes(take4(data, 4));
    if !(16..=10000).contains(&version) {
        return Err(CacheError::InvalidMetadata("The decoded metadata version is invalid."));
    }
    let first_offset = i32::from_le_bytes(take4(data, 8)) as i64;
    let first_size = i32::from_le_bytes(take4(data, 12)) as i64;
    if first_offset < 20 || first_offset > len || first_size < 0 || first_offset + first_size > len {
        return Err(CacheError::InvalidMetadata(
            "The decoded metadata's first section is outside its file.",
        ));
    }
    if version >= 38 {
        // The count directly follows firstSize at offset 16 (the file is >= 20 bytes).
        let count = i32::from_le_bytes(take4(data, 16)) as i64;
        if count < 0 || count > first_size {
            return Err(CacheError::InvalidMetadata(
                "The decoded metadata's first section count is invalid.",
            ));
        }
    }
    Ok(())
}

fn take4(data: &[u8], at: usize) -> [u8; 4] {
    // Callers guarantee at least `at + 4` bytes; checked by the length tests above.
    [data[at], data[at + 1], data[at + 2], data[at + 3]]
}

// ---------------------------------------------------------------------------
// Descriptor JSON (System.Text.Json, WriteIndented, PascalCase property names)
// ---------------------------------------------------------------------------

impl CacheFingerprint {
    /// Serializes the descriptor in the same layout as `JsonSerializer.Serialize`
    /// with `WriteIndented = true`. No trailing newline is added. String escaping
    /// covers only what the fields need. System.Text.Json also escapes non-ASCII
    /// and some HTML characters; the fields here are ASCII hex and fixed names.
    pub fn to_json(&self) -> String {
        let i = &self.inputs;
        let mut s = String::new();
        s.push_str("{\n  \"Inputs\": {\n");
        s.push_str(&format!("    \"Format\": {},\n", i.format));
        s.push_str(&format!("    \"GameAssembly\": {},\n", json_string(&i.game_assembly)));
        s.push_str(&format!("    \"UnityPlayer\": {},\n", json_string(&i.unity_player)));
        s.push_str(&format!("    \"Metadata\": {},\n", json_string(&i.metadata)));
        s.push_str(&format!("    \"ApiMap\": {},\n", json_string(&i.api_map)));
        s.push_str(&format!("    \"Decoder\": {},\n", json_string(&i.decoder)));
        s.push_str(&format!("    \"Disassembler\": {}\n", json_string(&i.disassembler)));
        s.push_str("  },\n");
        s.push_str(&format!("  \"Output\": {}\n}}", json_string(&self.output)));
        s
    }

    /// Parses a descriptor. Returns `None` for anything that is not exactly the
    /// expected shape. Stricter than C# (which ignores unknown keys), which is
    /// safe: a rejected descriptor means a cache miss, not a stale reuse.
    pub fn from_json(text: &str) -> Option<Self> {
        let mut reader = JsonReader { s: text, i: 0 };
        let value = reader.value()?;
        reader.skip_ws();
        if reader.i != text.len() {
            return None;
        }
        let Json::Obj(top) = value else { return None };
        let Json::Obj(inputs) = get(&top, "Inputs")? else { return None };
        let output = match get(&top, "Output")? {
            Json::Str(s) => s.clone(),
            _ => return None,
        };
        let format = match get(inputs, "Format")? {
            Json::Int(n) => *n,
            _ => return None,
        };
        let text_of = |key: &str| -> Option<String> {
            match get(inputs, key)? {
                Json::Str(s) => Some(s.clone()),
                _ => None,
            }
        };
        Some(CacheFingerprint {
            inputs: InputFingerprint {
                format,
                game_assembly: text_of("GameAssembly")?,
                unity_player: text_of("UnityPlayer")?,
                metadata: text_of("Metadata")?,
                api_map: text_of("ApiMap")?,
                decoder: text_of("Decoder")?,
                disassembler: text_of("Disassembler")?,
            },
            output,
        })
    }
}

/// Last value wins for duplicate keys.
fn get<'a>(fields: &'a [(String, Json)], key: &str) -> Option<&'a Json> {
    fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

enum Json {
    Str(String),
    Int(i64),
    Obj(Vec<(String, Json)>),
}

struct JsonReader<'a> {
    s: &'a str,
    i: usize,
}

impl JsonReader<'_> {
    fn skip_ws(&mut self) {
        while let Some(c) = self.s.as_bytes().get(self.i) {
            if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn eat(&mut self, c: u8) -> Option<()> {
        self.skip_ws();
        if self.s.as_bytes().get(self.i) == Some(&c) {
            self.i += 1;
            Some(())
        } else {
            None
        }
    }

    fn value(&mut self) -> Option<Json> {
        self.skip_ws();
        match *self.s.as_bytes().get(self.i)? {
            b'{' => self.object(),
            b'"' => self.string().map(Json::Str),
            b'-' | b'0'..=b'9' => self.int(),
            _ => None,
        }
    }

    fn object(&mut self) -> Option<Json> {
        self.eat(b'{')?;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.s.as_bytes().get(self.i) == Some(&b'}') {
            self.i += 1;
            return Some(Json::Obj(fields));
        }
        loop {
            let key = self.string()?;
            self.eat(b':')?;
            let value = self.value()?;
            fields.push((key, value));
            self.skip_ws();
            match *self.s.as_bytes().get(self.i)? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(Json::Obj(fields));
                }
                _ => return None,
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        self.skip_ws();
        if self.s.as_bytes().get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            let c = self.s[self.i..].chars().next()?;
            self.i += c.len_utf8();
            match c {
                '"' => return Some(out),
                '\\' => {
                    let e = self.s[self.i..].chars().next()?;
                    self.i += e.len_utf8();
                    match e {
                        '"' | '\\' | '/' => out.push(e),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'u' => {
                            let hex = self.s.get(self.i..self.i + 4)?;
                            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return None;
                            }
                            let code = u32::from_str_radix(hex, 16).ok()?;
                            self.i += 4;
                            out.push(char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                c if (c as u32) < 0x20 => return None,
                c => out.push(c),
            }
        }
    }

    fn int(&mut self) -> Option<Json> {
        let start = self.i;
        let bytes = self.s.as_bytes();
        if bytes.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        let digits = self.i;
        while bytes.get(self.i).is_some_and(|b| b.is_ascii_digit()) {
            self.i += 1;
        }
        if self.i == digits {
            return None;
        }
        self.s[start..self.i].parse::<i64>().ok().map(Json::Int)
    }
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Cache-hit rule
// ---------------------------------------------------------------------------

/// Reuse the cached metadata only when all of these hold (`Bootstrap.CacheIsValid`):
/// - the descriptor exists and parses,
/// - its inputs equal the current fingerprint exactly,
/// - its output hash equals the hash of the cached output,
/// - the cached output passes the header check.
///
/// `descriptor_json` and `output` are `None` when the file is missing.
pub fn cache_hit(expected: &InputFingerprint, descriptor_json: Option<&str>, output: Option<&[u8]>) -> bool {
    let (Some(json), Some(bytes)) = (descriptor_json, output) else {
        return false;
    };
    let Some(descriptor) = CacheFingerprint::from_json(json) else {
        return false;
    };
    descriptor.inputs == *expected
        && descriptor.output == hash_hex(bytes)
        && validate_metadata_header(bytes).is_ok()
}

// ---------------------------------------------------------------------------
// Publish step (pure decisions)
// ---------------------------------------------------------------------------

/// Decides whether a freshly decoded temporary output may be published.
///
/// Checks run in C# order: the header check first, then that the inputs are
/// unchanged between the start (`before`) and end (`after`) of preparation.
/// On success returns the descriptor to store.
pub fn publish_plan(
    before: &InputFingerprint,
    after: &InputFingerprint,
    temporary: &[u8],
) -> Result<CacheFingerprint, CacheError> {
    validate_metadata_header(temporary)?;
    if before != after {
        return Err(CacheError::InputsChanged);
    }
    Ok(CacheFingerprint { inputs: before.clone(), output: hash_hex(temporary) })
}

/// A single file-system step. Executed in order by [`apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileOp {
    /// Rename `from` to `to`, replacing `to` if present.
    Rename { from: PathBuf, to: PathBuf },
    /// Write `text` to `temporary`, then rename it to `path`.
    AtomicWrite { temporary: PathBuf, path: PathBuf, text: String },
    /// Remove `path` if it exists. A missing file is not an error.
    Remove { path: PathBuf },
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Temporary path for `target`: `<target>.<nonce>.partial`. The caller supplies
/// the nonce (C# uses a GUID).
pub fn partial_path(target: &Path, nonce: &str) -> PathBuf {
    with_suffix(target, &format!(".{nonce}{PARTIAL_SUFFIX}"))
}

/// Descriptor path for `output`: `<output>.fingerprint.json`.
pub fn descriptor_path(output: &Path) -> PathBuf {
    with_suffix(output, DESCRIPTOR_SUFFIX)
}

/// Operations that publish a validated temporary output (`Bootstrap.Prepare`).
///
/// Order: rename the output, move each sidecar that exists, then atomically
/// write the descriptor. `sidecars_present` is parallel to [`SIDECAR_SUFFIXES`].
pub fn publish_ops(
    output: &Path,
    temporary: &Path,
    sidecars_present: [bool; 2],
    descriptor: &CacheFingerprint,
    nonce: &str,
) -> Vec<FileOp> {
    let mut ops = vec![FileOp::Rename { from: temporary.to_path_buf(), to: output.to_path_buf() }];
    for (suffix, present) in SIDECAR_SUFFIXES.iter().zip(sidecars_present) {
        if present {
            ops.push(FileOp::Rename {
                from: with_suffix(temporary, suffix),
                to: with_suffix(output, suffix),
            });
        }
    }
    let descriptor_file = descriptor_path(output);
    ops.push(FileOp::AtomicWrite {
        temporary: partial_path(&descriptor_file, nonce),
        path: descriptor_file,
        text: descriptor.to_json() + "\n",
    });
    ops
}

/// Operations that clean up after a failed publish (the C# `finally` block).
/// Missing files are skipped by [`apply`].
pub fn cleanup_ops(temporary: &Path) -> Vec<FileOp> {
    let mut ops = vec![FileOp::Remove { path: temporary.to_path_buf() }];
    for suffix in SIDECAR_SUFFIXES {
        ops.push(FileOp::Remove { path: with_suffix(temporary, suffix) });
    }
    ops
}

// ---------------------------------------------------------------------------
// Unity base libraries: version and patch selection
// ---------------------------------------------------------------------------

/// A Unity version as `major.minor.patch` (the C# `Version` with build = patch).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnityVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl fmt::Display for UnityVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Parses the leading `^(\d+)\.(\d+)\.(\d+)` of a UnityPlayer product version.
/// Text after the third number (for example `f1`) is ignored.
pub fn parse_product_version(text: &str) -> Option<UnityVersion> {
    let mut parts = text.split('.');
    let major = all_digits(parts.next()?)?;
    let minor = all_digits(parts.next()?)?;
    let patch = leading_digits(parts.next()?)?;
    Some(UnityVersion { major, minor, patch })
}

/// Parses an archive file stem such as `2022.3.10`. Only exactly three
/// all-digit components are accepted (`Version.TryParse` with no revision).
pub fn parse_archive_stem(stem: &str) -> Option<UnityVersion> {
    let mut parts = stem.split('.');
    let major = all_digits(parts.next()?)?;
    let minor = all_digits(parts.next()?)?;
    let patch = all_digits(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(UnityVersion { major, minor, patch })
}

fn all_digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn leading_digits(s: &str) -> Option<u32> {
    let end = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    all_digits(&s[..end])
}

/// Result of an attempt to download an archive for one patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fetch {
    /// Downloaded and validated.
    Valid,
    /// The server does not have this patch (HTTP 404 / `None`). Try the next one.
    NotPublished,
    /// Any other download or validation failure. Stop trying further patches.
    Failed,
}

/// Where the selected archive came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The exact candidate already existed locally and was valid.
    LocalCache,
    /// The candidate was downloaded and validated in this run.
    Downloaded,
    /// No candidate patch was available; an earlier local archive in the same branch was used.
    SameBranchFallback,
}

/// The chosen Unity base library version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub version: UnityVersion,
    pub origin: Origin,
}

impl Selection {
    /// Whether the selection is the exact target version. When it is not, the
    /// C# code checks again for the exact patch at the next startup.
    pub fn is_exact(&self, target: UnityVersion) -> bool {
        self.version == target
    }
}

/// Chooses the base library version (`UnityBaseLibraries.Prepare`).
///
/// 1. Walk patches from `target.patch` down to `target.patch - 63` (not below 0).
///    For each: if `local_valid` says the archive is valid, use it. Otherwise
///    ask `fetch`. `NotPublished` moves on, `Failed` stops the walk, and
///    `Valid` selects the download.
/// 2. If nothing was selected, take the newest archive in `local_archives`
///    whose major and minor match `target` and whose version is ≤ `target`,
///    and which `local_valid` accepts.
///
/// Returns `None` when nothing usable exists. The caller keeps the existing
/// interop files in that case.
pub fn select_base_libraries(
    target: UnityVersion,
    mut local_valid: impl FnMut(UnityVersion) -> bool,
    mut fetch: impl FnMut(UnityVersion) -> Fetch,
    local_archives: &[UnityVersion],
) -> Option<Selection> {
    let lowest = target.patch.saturating_sub(PATCH_WINDOW - 1);
    for patch in (lowest..=target.patch).rev() {
        let candidate = UnityVersion { patch, ..target };
        if local_valid(candidate) {
            return Some(Selection { version: candidate, origin: Origin::LocalCache });
        }
        match fetch(candidate) {
            Fetch::Valid => return Some(Selection { version: candidate, origin: Origin::Downloaded }),
            Fetch::NotPublished => continue,
            Fetch::Failed => break,
        }
    }

    let mut fallback: Vec<UnityVersion> = local_archives
        .iter()
        .copied()
        .filter(|v| v.major == target.major && v.minor == target.minor && *v <= target)
        .collect();
    fallback.sort_unstable_by(|a, b| b.cmp(a));
    fallback.dedup();
    fallback
        .into_iter()
        .find(|v| local_valid(*v))
        .map(|version| Selection { version, origin: Origin::SameBranchFallback })
}

// ---------------------------------------------------------------------------
// Thin I/O layer. Every function takes explicit paths; decisions come from above.
// ---------------------------------------------------------------------------

/// Uppercase hex SHA-256 of a file's contents.
pub fn hash_file(path: &Path) -> io::Result<String> {
    Ok(hash_hex(&fs::read(path)?))
}

/// Fingerprints the six inputs. The API map is recorded as [`ABSENT`] unless it is a regular file.
pub fn fingerprint_files(
    game_assembly: &Path,
    unity_player: &Path,
    metadata: &Path,
    api_map: &Path,
    decoder: &Path,
    disassembler: &Path,
) -> io::Result<InputFingerprint> {
    let api_map_hash = if api_map.is_file() { Some(hash_file(api_map)?) } else { None };
    Ok(InputFingerprint::from_hashes(
        hash_file(game_assembly)?,
        hash_file(unity_player)?,
        hash_file(metadata)?,
        api_map_hash,
        hash_file(decoder)?,
        hash_file(disassembler)?,
    ))
}

/// Reads the descriptor and output from disk and applies [`cache_hit`].
/// Any read failure counts as a miss, as in `CacheIsValid`.
pub fn cache_hit_on_disk(output: &Path, descriptor: &Path, expected: &InputFingerprint) -> bool {
    if !output.is_file() || !descriptor.is_file() {
        return false;
    }
    let json = fs::read_to_string(descriptor).ok();
    let bytes = fs::read(output).ok();
    cache_hit(expected, json.as_deref(), bytes.as_deref())
}

/// Publishes a decoded `temporary` file to `output`, following `Bootstrap.Prepare`.
///
/// `before` is the fingerprint taken before decoding, and `after` is taken
/// after. `nonce` names the temporary descriptor file. On any failure the
/// temporary files are removed, and the error is returned as `io::Error`.
pub fn publish_files(
    output: &Path,
    temporary: &Path,
    before: &InputFingerprint,
    after: &InputFingerprint,
    nonce: &str,
) -> io::Result<()> {
    let result = (|| -> io::Result<()> {
        let bytes = fs::read(temporary)?;
        let descriptor = publish_plan(before, after, &bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let sidecars = [
            with_suffix(temporary, SIDECAR_SUFFIXES[0]).is_file(),
            with_suffix(temporary, SIDECAR_SUFFIXES[1]).is_file(),
        ];
        apply(&publish_ops(output, temporary, sidecars, &descriptor, nonce))
    })();
    // Mirrors the C# finally block: remove any temporary output or sidecar left behind.
    let _ = apply(&cleanup_ops(temporary));
    result
}

/// Runs file operations in order. `AtomicWrite` creates its parent directory.
pub fn apply(ops: &[FileOp]) -> io::Result<()> {
    for op in ops {
        match op {
            FileOp::Rename { from, to } => fs::rename(from, to)?,
            FileOp::AtomicWrite { temporary, path, text } => {
                let write = || -> io::Result<()> {
                    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(temporary, text)?;
                    fs::rename(temporary, path)
                };
                if let Err(e) = write() {
                    let _ = fs::remove_file(temporary);
                    return Err(e);
                }
            }
            FileOp::Remove { path } => match fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            },
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(version: i32, first_offset: i32, first_size: i32, count: Option<i32>) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&crate::MAGIC.to_le_bytes());
        v.extend_from_slice(&version.to_le_bytes());
        v.extend_from_slice(&first_offset.to_le_bytes());
        v.extend_from_slice(&first_size.to_le_bytes());
        if let Some(c) = count {
            v.extend_from_slice(&c.to_le_bytes());
        }
        let len = (first_offset + first_size).max(v.len() as i32) as usize;
        v.resize(len, 0xAA);
        v
    }

    fn inputs() -> InputFingerprint {
        InputFingerprint::from_hashes(
            "GA".into(),
            "UP".into(),
            "MD".into(),
            Some("API".into()),
            "DEC".into(),
            "DIS".into(),
        )
    }

    #[test]
    fn sha_is_uppercase_hex() {
        assert_eq!(hash_hex(b"abc"), "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD");
    }

    #[test]
    fn absent_api_map_is_recorded_as_absent() {
        let f = InputFingerprint::from_hashes("a".into(), "b".into(), "c".into(), None, "d".into(), "e".into());
        assert_eq!(f.api_map, ABSENT);
        assert_eq!(f.format, 3);
    }

    #[test]
    fn descriptor_matches_indented_layout_and_round_trips() {
        let d = CacheFingerprint { inputs: inputs(), output: "OUT".into() };
        let json = d.to_json();
        let expected = "{\n  \"Inputs\": {\n    \"Format\": 3,\n    \"GameAssembly\": \"GA\",\n    \"UnityPlayer\": \"UP\",\n    \"Metadata\": \"MD\",\n    \"ApiMap\": \"API\",\n    \"Decoder\": \"DEC\",\n    \"Disassembler\": \"DIS\"\n  },\n  \"Output\": \"OUT\"\n}";
        assert_eq!(json, expected);
        assert_eq!(CacheFingerprint::from_json(&json), Some(d));
        assert!(CacheFingerprint::from_json(&(json.clone() + "\n")).is_some());
    }

    #[test]
    fn descriptor_rejects_malformed_or_incomplete_input() {
        let good = CacheFingerprint { inputs: inputs(), output: "OUT".into() }.to_json();
        assert!(CacheFingerprint::from_json(&good.replace("\"Format\": 3", "\"Format\": \"3\"")).is_none());
        assert!(CacheFingerprint::from_json(&good.replace("\"Decoder\"", "\"Dec\"")).is_none());
        assert!(CacheFingerprint::from_json(&(good.clone() + "x")).is_none());
        assert!(CacheFingerprint::from_json(&good[..good.len() - 1]).is_none());
        assert!(CacheFingerprint::from_json("").is_none());
        assert!(CacheFingerprint::from_json("[]").is_none());
    }

    #[test]
    fn descriptor_escapes_round_trip() {
        let mut i = inputs();
        i.api_map = "a\"b\\c\nd\u{1}é".into();
        let d = CacheFingerprint { inputs: i, output: "O".into() };
        assert_eq!(CacheFingerprint::from_json(&d.to_json()), Some(d));
    }

    #[test]
    fn header_accepts_plausible_and_rejects_bad_fields() {
        assert!(validate_metadata_header(&header(24, 20, 8, None)).is_ok());
        assert!(validate_metadata_header(&header(38, 40, 8, Some(8))).is_ok());
        assert!(validate_metadata_header(&header(38, 40, 8, Some(9))).is_err()); // count > size
        assert!(validate_metadata_header(&header(38, 40, 8, Some(-1))).is_err());
        assert!(validate_metadata_header(&header(15, 20, 8, None)).is_err());
        assert!(validate_metadata_header(&header(10001, 20, 8, None)).is_err());
        assert!(validate_metadata_header(&header(24, 19, 8, None)).is_err());
        assert!(validate_metadata_header(&header(24, 20, -1, None)).is_err());
        let mut bad_magic = header(24, 20, 8, None);
        bad_magic[0] ^= 1;
        assert!(validate_metadata_header(&bad_magic).is_err());
        assert!(validate_metadata_header(&[0u8; 19]).is_err());
        // Version 38 with a 19-byte file: below the 20-byte minimum.
        assert!(validate_metadata_header(&header(38, 20, 0, None)[..19]).is_err());
    }

    #[test]
    fn cache_hit_requires_every_piece_of_evidence() {
        let bytes = header(24, 20, 8, None);
        let good = CacheFingerprint { inputs: inputs(), output: hash_hex(&bytes) }.to_json();
        assert!(cache_hit(&inputs(), Some(&good), Some(&bytes)));

        // Missing descriptor or output.
        assert!(!cache_hit(&inputs(), None, Some(&bytes)));
        assert!(!cache_hit(&inputs(), Some(&good), None));

        // Changed input.
        let mut changed = inputs();
        changed.disassembler = "OTHER".into();
        assert!(!cache_hit(&changed, Some(&good), Some(&bytes)));

        // Output hash mismatch: a different output with a valid header.
        let mut other = bytes.clone();
        other[bytes.len() - 1] ^= 0xFF;
        assert!(!cache_hit(&inputs(), Some(&good), Some(&other)));

        // Hash stored in lowercase does not match the uppercase digest.
        let lower = good.replace(&hash_hex(&bytes), &hash_hex(&bytes).to_lowercase());
        assert!(!cache_hit(&inputs(), Some(&lower), Some(&bytes)));

        // Matching hash, but the output is not valid metadata.
        let bad = header(15, 20, 8, None);
        let bad_good = CacheFingerprint { inputs: inputs(), output: hash_hex(&bad) }.to_json();
        assert!(!cache_hit(&inputs(), Some(&bad_good), Some(&bad)));
    }

    #[test]
    fn publish_plan_checks_header_then_inputs() {
        let bytes = header(24, 20, 8, None);
        let plan = publish_plan(&inputs(), &inputs(), &bytes).unwrap();
        assert_eq!(plan.output, hash_hex(&bytes));
        assert_eq!(plan.inputs, inputs());

        let mut after = inputs();
        after.metadata = "CHANGED".into();
        assert_eq!(publish_plan(&inputs(), &after, &bytes), Err(CacheError::InputsChanged));

        // Invalid output wins even if inputs changed too.
        let bad = header(15, 20, 8, None);
        assert!(matches!(publish_plan(&inputs(), &after, &bad), Err(CacheError::InvalidMetadata(_))));
    }

    #[test]
    fn publish_ops_order_and_paths() {
        let out = Path::new("/c/global-metadata.dat");
        let tmp = partial_path(out, "N1");
        assert_eq!(tmp, PathBuf::from("/c/global-metadata.dat.N1.partial"));
        let d = CacheFingerprint { inputs: inputs(), output: "O".into() };
        let ops = publish_ops(out, &tmp, [true, false], &d, "N1");
        assert_eq!(
            ops[0],
            FileOp::Rename { from: tmp.clone(), to: out.to_path_buf() }
        );
        assert_eq!(
            ops[1],
            FileOp::Rename {
                from: PathBuf::from("/c/global-metadata.dat.N1.partial.evidence.json"),
                to: PathBuf::from("/c/global-metadata.dat.evidence.json"),
            }
        );
        assert_eq!(ops.len(), 3, "the .json sidecar is absent, so it is not moved");
        match &ops[2] {
            FileOp::AtomicWrite { temporary, path, text } => {
                assert_eq!(path, &PathBuf::from("/c/global-metadata.dat.fingerprint.json"));
                assert_eq!(temporary, &PathBuf::from("/c/global-metadata.dat.fingerprint.json.N1.partial"));
                assert!(text.ends_with("}\n"));
            }
            other => panic!("unexpected op {other:?}"),
        }
        let cleanup = cleanup_ops(&tmp);
        assert_eq!(cleanup.len(), 3);
    }

    fn v(major: u32, minor: u32, patch: u32) -> UnityVersion {
        UnityVersion { major, minor, patch }
    }

    #[test]
    fn product_version_parsing() {
        assert_eq!(parse_product_version("2022.3.10f1"), Some(v(2022, 3, 10)));
        assert_eq!(parse_product_version("2022.3.10"), Some(v(2022, 3, 10)));
        assert_eq!(parse_product_version("2022.3.10.5"), Some(v(2022, 3, 10)));
        assert_eq!(parse_product_version("2022.3"), None);
        assert_eq!(parse_product_version("2022.3f1.10"), None);
        assert_eq!(parse_product_version("2022.3.f1"), None);
        assert_eq!(parse_product_version("x.3.1"), None);
        assert_eq!(parse_product_version("99999999999.1.1"), None);
    }

    #[test]
    fn archive_stem_parsing() {
        assert_eq!(parse_archive_stem("2022.3.10"), Some(v(2022, 3, 10)));
        assert_eq!(parse_archive_stem("2022.3.10.1"), None); // revision present
        assert_eq!(parse_archive_stem("2022.3"), None);
        assert_eq!(parse_archive_stem("2022.3.10f1"), None);
        assert_eq!(parse_archive_stem(""), None);
    }

    /// Selects with a set of "local valid", "published on server", and "archives on disk".
    fn run(
        target: UnityVersion,
        local: &[UnityVersion],
        published: &[UnityVersion],
        failing: Option<UnityVersion>,
    ) -> (Option<Selection>, Vec<UnityVersion>) {
        let mut asked = Vec::new();
        let sel = select_base_libraries(
            target,
            |c| local.contains(&c),
            |c| {
                asked.push(c);
                if Some(c) == failing {
                    Fetch::Failed
                } else if published.contains(&c) {
                    Fetch::Valid
                } else {
                    Fetch::NotPublished
                }
            },
            local,
        );
        (sel, asked)
    }

    #[test]
    fn exact_local_archive_wins_without_fetching() {
        let t = v(2022, 3, 10);
        let (sel, asked) = run(t, &[t], &[], None);
        assert_eq!(sel, Some(Selection { version: t, origin: Origin::LocalCache }));
        assert!(asked.is_empty());
        assert!(sel.unwrap().is_exact(t));
    }

    #[test]
    fn exact_download_is_preferred_over_earlier_patch() {
        let t = v(2022, 3, 10);
        let (sel, asked) = run(t, &[v(2022, 3, 5)], &[t], None);
        assert_eq!(sel, Some(Selection { version: t, origin: Origin::Downloaded }));
        assert_eq!(asked, vec![t]);
    }

    #[test]
    fn unpublished_patch_falls_back_to_closest_earlier_patch() {
        let t = v(2022, 3, 10);
        // Server has 9 and 8 but not 10. Patch 9 is tried first and is published.
        let (sel, asked) = run(t, &[], &[v(2022, 3, 9), v(2022, 3, 8)], None);
        assert_eq!(sel, Some(Selection { version: v(2022, 3, 9), origin: Origin::Downloaded }));
        assert_eq!(asked, vec![t, v(2022, 3, 9)]);
        assert!(!sel.unwrap().is_exact(t));
    }

    #[test]
    fn failure_stops_the_walk_but_local_fallback_still_runs() {
        let t = v(2022, 3, 10);
        // 10 is unpublished, 9 fails with a network or validation error, and
        // 8 is published but must not be reached.
        let (sel, asked) = run(t, &[v(2022, 3, 7)], &[v(2022, 3, 8)], Some(v(2022, 3, 9)));
        assert_eq!(asked, vec![t, v(2022, 3, 9)]);
        assert_eq!(sel, Some(Selection { version: v(2022, 3, 7), origin: Origin::SameBranchFallback }));
    }

    #[test]
    fn fallback_is_same_branch_and_not_newer_than_target() {
        // Target 2022.3.100: the walk covers patches 37..=100. Archive 30 lies
        // outside the window, so only the fallback can reach it.
        let t = v(2022, 3, 100);
        let archives = [v(2022, 3, 120), v(2022, 2, 99), v(2023, 1, 0), v(2022, 3, 30)];
        let sel = select_base_libraries(t, |c| archives.contains(&c), |_| Fetch::NotPublished, &archives);
        assert_eq!(sel, Some(Selection { version: v(2022, 3, 30), origin: Origin::SameBranchFallback }));
    }

    #[test]
    fn fallback_skips_invalid_archives_in_order() {
        let t = v(2022, 3, 100);
        let archives = [v(2022, 3, 30), v(2022, 3, 20)];
        let sel = select_base_libraries(t, |c| c == v(2022, 3, 20), |_| Fetch::NotPublished, &archives);
        assert_eq!(sel, Some(Selection { version: v(2022, 3, 20), origin: Origin::SameBranchFallback }));
    }

    #[test]
    fn local_archive_inside_window_is_taken_by_the_walk_not_the_fallback() {
        let t = v(2022, 3, 10);
        let (sel, _) = run(t, &[v(2022, 3, 7)], &[], None);
        assert_eq!(sel, Some(Selection { version: v(2022, 3, 7), origin: Origin::LocalCache }));
    }

    #[test]
    fn window_is_64_patches_and_stops_at_zero() {
        let t = v(2022, 3, 100);
        let mut asked = Vec::new();
        let sel = select_base_libraries(t, |_| false, |c| {
            asked.push(c.patch);
            Fetch::NotPublished
        }, &[]);
        assert_eq!(sel, None);
        assert_eq!(asked.len(), 64);
        assert_eq!(asked.first(), Some(&100));
        assert_eq!(asked.last(), Some(&37));

        let small = v(2022, 3, 5);
        let mut asked = Vec::new();
        let _ = select_base_libraries(small, |_| false, |c| {
            asked.push(c.patch);
            Fetch::NotPublished
        }, &[]);
        assert_eq!(asked, vec![5, 4, 3, 2, 1, 0]);
    }

    #[test]
    fn no_candidates_returns_none() {
        let t = v(2022, 3, 10);
        assert_eq!(run(t, &[v(2021, 3, 10)], &[], None).0, None);
    }
}
