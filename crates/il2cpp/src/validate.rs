//! Pure validation rules from the managed bootstrap in CarX-Modding:
//!
//! * ZIP archive checks from `UnityBaseLibraries.Validate` (entry count, member
//!   names, sizes, required core assemblies). The C# relies on
//!   `System.IO.Compression.ZipArchive`; the parser here reproduces the parts of
//!   that behaviour the C# depends on and rejects anything it cannot bound.
//! * Managed-DLL checks from `UnityBaseLibraries.Validate` (`PEReader` with
//!   `HasMetadata` and `CorHeader`), reduced to the header and CLI-metadata
//!   signature. The x64 check from `NativeMetadataDecoder.Image` is also here.
//! * Pure string rules: the archive URL and file name for a Unity patch
//!   version, the config-key lookup, and the "managed source" decision.
//!
//! Every function takes byte slices or values and returns an explicit result.
//! Reads are bounds-checked, and no input panics. There is no I/O, no network,
//! no timeouts and no deadline; see the module-level "Not ported" notes below.
//!
//! Not ported (I/O or framework-only):
//! * HTTP download, the 15 s per-request timeout, the 45 s overall deadline, and
//!   the `HttpStatusCode.NotFound` mapping. The caller maps a 404 to
//!   `Fetch::NotPublished` in `cache.rs`.
//! * Writing archives (`WriteArchive`), `File.Exists`, and the state file
//!   (`JsonSerializer` of the selection record). [`SelectionRecord`] is the
//!   already-parsed subset of the JSON fields.
//! * Decompressing DEFLATE members. `System.IO.Compression` inflates the
//!   members before the C# checks their PE contents. This module does not
//!   inflate: [`stored_entry`] returns the bytes of stored members only, and
//!   deflated members must be inflated by the caller before [`check_managed_dll`].
//! * The CLI metadata table walk. The C# reads the Assembly row through
//!   `System.Reflection.Metadata` to check that the name is non-empty. This
//!   module stops at the `BSJB` metadata root signature.
//! * CRC-32 verification. `ZipArchive` does not verify member CRCs when it
//!   reads entries, so this port does not check them either.
//!
//! No `unsafe` code, no dependencies outside `std`.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use crate::cache::UnityVersion;

/// Default source for base libraries; `{VERSION}` is replaced with the patch version.
pub const DEFAULT_SOURCE: &str = "https://unity.bepinex.dev/libraries/{VERSION}.zip";
/// Placeholder in [`DEFAULT_SOURCE`].
pub const VERSION_PLACEHOLDER: &str = "{VERSION}";
/// Maximum archive size accepted by download and validation (64 MiB).
pub const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of members in an archive (inclusive).
pub const MAX_ENTRIES: usize = 512;
/// Maximum uncompressed size of one member (64 MiB).
pub const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum total uncompressed size of all members (256 MiB).
pub const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Members that every base-library archive must contain (matched ignoring ASCII case).
pub const REQUIRED_ENTRIES: [&str; 2] = ["UnityEngine.CoreModule.dll", "UnityEngine.dll"];
/// Value of `IL2CPPInteropAssembliesPath` that means "use the default location".
pub const INTEROP_BASE_DEFAULT: &str = "{BepInEx}";
/// Config key read by [`read_setting`] for the archive selection.
pub const SOURCE_KEY: &str = "UnityBaseLibrariesSource";
/// Config section that holds the metadata and interop settings.
pub const IL2CPP_SECTION: &str = "[IL2CPP]";

const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
const EOCD_LEN: usize = 22;
const CENTRAL_LEN: usize = 46;
const LOCAL_LEN: usize = 30;
const MAX_COMMENT: usize = 0xffff;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_UTF8: u16 = 0x0800;

const DOS_MAGIC: &[u8; 2] = b"MZ";
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const PE32_MAGIC: u16 = 0x010b;
const PE32_PLUS_MAGIC: u16 = 0x020b;
const MACHINE_AMD64: u16 = 0x8664;
const CLI_DIRECTORY_INDEX: usize = 14;
const CLI_HEADER_LEN: usize = 72;
const METADATA_SIGNATURE: &[u8; 4] = b"BSJB";
const METADATA_ROOT_MIN: u32 = 16;
const SECTION_HEADER_LEN: usize = 40;

/// A validation failure. The message names the rule that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidateError(pub String);

impl fmt::Display for ValidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for ValidateError {}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, ValidateError>;

fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(ValidateError(message.into()))
}

// ---------------------------------------------------------------------------
// Bounded reads. Every access is checked; nothing indexes without a check.
// ---------------------------------------------------------------------------

fn slice(data: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    match offset.checked_add(len) {
        Some(end) if end <= data.len() => Ok(&data[offset..end]),
        _ => fail(format!("read of {len} bytes at {offset:#x} lies outside {} bytes", data.len())),
    }
}

fn u16_at(data: &[u8], offset: usize) -> Result<u16> {
    let b = slice(data, offset, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32> {
    let b = slice(data, offset, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn to_usize(value: u64, what: &str) -> Result<usize> {
    usize::try_from(value).or_else(|_| fail(format!("{what} {value:#x} does not fit in memory")))
}

// ---------------------------------------------------------------------------
// ZIP
// ---------------------------------------------------------------------------

/// One member from the central directory, after its local header has been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub name: String,
    /// 0 (stored) or 8 (deflate). Other methods are rejected.
    pub method: u16,
    /// Recorded CRC-32. Stored for information; not verified (see module notes).
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    /// Offset of the local file header in the archive.
    pub local_header_offset: u64,
    /// Offset of the member's data (after the local header's name and extra fields).
    pub data_offset: u64,
}

/// Rejects a member name that is absolute, has a drive letter, contains `..`,
/// or contains control characters. Applies to any archive member name.
pub fn check_member_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return fail("empty member name");
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return fail(format!("absolute path in member name: {name:?}"));
    }
    if name.contains(':') {
        return fail(format!("drive letter or colon in member name: {name:?}"));
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return fail(format!("control character in member name: {name:?}"));
    }
    if name.split(['/', '\\']).any(|segment| segment == "..") {
        return fail(format!("path traversal in member name: {name:?}"));
    }
    Ok(())
}

/// The C# member rule from `UnityBaseLibraries.Validate`: the name must be a
/// top-level `*.dll` file, with no `/`, `\` or `:` anywhere, and must pass
/// [`check_member_name`]. The `.dll` suffix is matched ignoring ASCII case.
pub fn check_dll_member_name(name: &str) -> Result<()> {
    check_member_name(name)?;
    if name.contains(['/', '\\']) {
        return fail(format!("member is not a top-level file: {name:?}"));
    }
    let bytes = name.as_bytes();
    if bytes.len() < 4 || !bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".dll") {
        return fail(format!("member is not a .dll: {name:?}"));
    }
    Ok(())
}

/// Rejects an archive whose size exceeds [`MAX_ARCHIVE_BYTES`].
pub fn check_archive_size(len: usize) -> Result<()> {
    if len > MAX_ARCHIVE_BYTES {
        return fail(format!("Unity library archive is too large: {len} bytes"));
    }
    Ok(())
}

/// Finds the end-of-central-directory record. Scans backwards over at most a
/// 64 KiB comment. A signature match counts only if its comment length fills
/// the rest of the file exactly, so a signature inside a comment is skipped.
fn find_eocd(data: &[u8]) -> Result<usize> {
    let last = data.len() - EOCD_LEN;
    let lowest = last.saturating_sub(MAX_COMMENT);
    let mut pos = last;
    loop {
        if u32_at(data, pos)? == EOCD_SIGNATURE {
            let comment_len = u16_at(data, pos + 20)? as usize;
            if pos + EOCD_LEN + comment_len == data.len() {
                return Ok(pos);
            }
        }
        if pos == lowest {
            return fail("end of central directory not found");
        }
        pos -= 1;
    }
}

/// Parses the central directory and checks each member's local header.
///
/// Checks, in order: the EOCD record (single disk, no ZIP64); the central
/// directory lies before the EOCD and its records fill it exactly; each
/// record has the right signature and bounded field lengths; the name is
/// valid and unique (ignoring ASCII case); the method is stored or deflate;
/// sizes are within limits; a stored member's compressed and uncompressed
/// sizes match; the local header is before the central directory and its
/// method and name match the central record; and the data lies before the
/// central directory.
///
/// Does not check the entry count range or the required names. Use
/// [`validate_unity_archive`] for those.
pub fn parse_directory(data: &[u8]) -> Result<Vec<ZipEntry>> {
    if data.len() < EOCD_LEN {
        return fail("file too small to be a ZIP archive");
    }
    let eocd = find_eocd(data)?;
    let disk = u16_at(data, eocd + 4)?;
    let cd_disk = u16_at(data, eocd + 6)?;
    let disk_entries = u16_at(data, eocd + 8)? as usize;
    let total = u16_at(data, eocd + 10)? as usize;
    let cd_size = u32_at(data, eocd + 12)? as u64;
    let cd_offset = u32_at(data, eocd + 16)? as u64;
    if disk != 0 || cd_disk != 0 || disk_entries != total {
        return fail("multi-disk archives are not supported");
    }
    if total == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        return fail("ZIP64 archives are not supported");
    }
    let cd_end = match cd_offset.checked_add(cd_size) {
        Some(end) if end <= eocd as u64 => end,
        _ => return fail("central directory lies outside the archive"),
    };
    let cd_offset = to_usize(cd_offset, "central directory offset")?;
    let cd_end = to_usize(cd_end, "central directory end")?;
    // All central-directory reads go through this slice, so they cannot leave it.
    let cd = slice(data, cd_offset, cd_end - cd_offset)?;

    let mut entries = Vec::with_capacity(total.min(MAX_ENTRIES));
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut total_bytes: u64 = 0;
    let mut pos = 0usize;
    for _ in 0..total {
        if u32_at(cd, pos)? != CENTRAL_SIGNATURE {
            return fail("bad central directory signature");
        }
        let flags = u16_at(cd, pos + 8)?;
        let method = u16_at(cd, pos + 10)?;
        let crc32 = u32_at(cd, pos + 16)?;
        let compressed = u32_at(cd, pos + 20)? as u64;
        let uncompressed = u32_at(cd, pos + 24)? as u64;
        let name_len = u16_at(cd, pos + 28)? as usize;
        let extra_len = u16_at(cd, pos + 30)? as usize;
        let comment_len = u16_at(cd, pos + 32)? as usize;
        let local_offset = u32_at(cd, pos + 42)? as u64;
        let name_bytes = slice(cd, pos + CENTRAL_LEN, name_len)?;
        // Checks that extra and comment fields also fit in the directory.
        let record_len = CENTRAL_LEN + name_len + extra_len + comment_len;
        slice(cd, pos, record_len)?;
        pos += record_len;

        if flags & FLAG_ENCRYPTED != 0 {
            return fail("encrypted members are not supported");
        }
        let name = if flags & FLAG_UTF8 != 0 {
            match std::str::from_utf8(name_bytes) {
                Ok(text) => text.to_string(),
                Err(_) => return fail("member name is not valid UTF-8"),
            }
        } else {
            // The C# reads these as code page 437. This port rejects them.
            if name_bytes.iter().any(|&b| b >= 0x80) {
                return fail("non-ASCII member name without the UTF-8 flag");
            }
            String::from_utf8_lossy(name_bytes).into_owned()
        };
        check_dll_member_name(&name)?;
        if !names.insert(name.to_ascii_lowercase()) {
            return fail(format!("duplicate member name: {name:?}"));
        }
        if method != METHOD_STORED && method != METHOD_DEFLATE {
            return fail(format!("unsupported compression method {method} for {name:?}"));
        }
        if uncompressed > MAX_ENTRY_BYTES {
            return fail(format!("member too large: {name:?}"));
        }
        total_bytes += uncompressed;
        if total_bytes > MAX_TOTAL_BYTES {
            return fail("archive uncompressed total is too large");
        }
        if method == METHOD_STORED && compressed != uncompressed {
            return fail(format!("stored member has mismatched sizes: {name:?}"));
        }

        // Local header: before the central directory, with matching name and method.
        let lh = to_usize(local_offset, "local header offset")?;
        if lh.checked_add(LOCAL_LEN).is_none_or(|end| end > cd_offset) {
            return fail(format!("local header lies outside the archive for {name:?}"));
        }
        if u32_at(data, lh)? != LOCAL_SIGNATURE {
            return fail(format!("bad local header signature for {name:?}"));
        }
        let local_method = u16_at(data, lh + 8)?;
        let local_name_len = u16_at(data, lh + 26)? as usize;
        let local_extra_len = u16_at(data, lh + 28)? as usize;
        if local_method != method {
            return fail(format!("local and central methods disagree for {name:?}"));
        }
        if slice(data, lh + LOCAL_LEN, local_name_len)? != name_bytes {
            return fail(format!("local and central names disagree for {name:?}"));
        }
        let data_offset = lh + LOCAL_LEN + local_name_len + local_extra_len;
        let compressed_usize = to_usize(compressed, "member size")?;
        match data_offset.checked_add(compressed_usize) {
            Some(end) if end <= cd_offset => {}
            _ => return fail(format!("member data lies outside the archive for {name:?}")),
        }

        entries.push(ZipEntry {
            name,
            method,
            crc32,
            compressed_size: compressed,
            uncompressed_size: uncompressed,
            local_header_offset: local_offset,
            data_offset: data_offset as u64,
        });
    }
    if pos != cd.len() {
        return fail("central directory has bytes beyond its declared entries");
    }
    Ok(entries)
}

/// Full archive validation as in `UnityBaseLibraries.Validate`: the size limit,
/// the directory rules in [`parse_directory`], an entry count of 1 to
/// [`MAX_ENTRIES`], and the required core assemblies.
pub fn validate_unity_archive(data: &[u8]) -> Result<Vec<ZipEntry>> {
    check_archive_size(data.len())?;
    let entries = parse_directory(data)?;
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return fail("unexpected number of Unity library files");
    }
    for required in REQUIRED_ENTRIES {
        if !entries.iter().any(|e| e.name.eq_ignore_ascii_case(required)) {
            return fail(format!("Unity library archive is missing {required}"));
        }
    }
    Ok(entries)
}

/// Returns the bytes of a stored (method 0) member. Deflated members are an
/// error here because they must be inflated first, which this port does not do.
pub fn stored_entry<'a>(data: &'a [u8], entry: &ZipEntry) -> Result<&'a [u8]> {
    if entry.method != METHOD_STORED {
        return fail(format!("member {:?} is deflated; inflate it before checking", entry.name));
    }
    let start = to_usize(entry.data_offset, "member data offset")?;
    let len = to_usize(entry.compressed_size, "member size")?;
    slice(data, start, len)
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

/// Header facts from a PE image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeInfo {
    /// COFF machine type. Not restricted for managed DLLs in the C#.
    pub machine: u16,
    /// Optional-header magic: `0x010b` (PE32) or `0x020b` (PE32+).
    pub optional_magic: u16,
    /// CLI header RVA from the data directory. Zero means there is none.
    pub cli_rva: u32,
    /// CLI header size from the data directory.
    pub cli_size: u32,
}

#[derive(Debug, Clone, Copy)]
struct PeLayout {
    info: PeInfo,
    sections_offset: usize,
    section_count: usize,
}

fn pe_layout(data: &[u8]) -> Result<PeLayout> {
    if slice(data, 0, 2)? != DOS_MAGIC {
        return fail("missing MZ DOS signature");
    }
    let e_lfanew = to_usize(u32_at(data, 0x3c)? as u64, "PE header offset")?;
    if slice(data, e_lfanew, 4)? != PE_SIGNATURE {
        return fail("missing PE signature");
    }
    let coff = e_lfanew + 4;
    let machine = u16_at(data, coff)?;
    let section_count = u16_at(data, coff + 2)? as usize;
    let optional_size = u16_at(data, coff + 16)? as usize;
    let optional = coff + 20;
    let optional_magic = u16_at(data, optional)?;
    let base = match optional_magic {
        PE32_MAGIC => 96usize,
        PE32_PLUS_MAGIC => 112usize,
        _ => return fail(format!("unknown optional-header magic {optional_magic:#x}")),
    };
    if optional_size < base {
        return fail("optional header is too small");
    }
    slice(data, optional, optional_size)?;
    // NumberOfRvaAndSizes is the last field before the data directories.
    let directory_count = u32_at(data, optional + base - 4)? as usize;
    if directory_count.checked_mul(8).and_then(|n| n.checked_add(base)).is_none_or(|n| n > optional_size) {
        return fail("data directories do not fit in the optional header");
    }
    let (cli_rva, cli_size) = if directory_count > CLI_DIRECTORY_INDEX {
        let dir = slice(data, optional + base + CLI_DIRECTORY_INDEX * 8, 8)?;
        (u32::from_le_bytes([dir[0], dir[1], dir[2], dir[3]]), u32::from_le_bytes([dir[4], dir[5], dir[6], dir[7]]))
    } else {
        (0, 0)
    };
    Ok(PeLayout {
        info: PeInfo { machine, optional_magic, cli_rva, cli_size },
        sections_offset: optional + optional_size,
        section_count,
    })
}

/// Reads the DOS and NT headers, the COFF machine and the optional-header magic.
/// Checks the signatures, the magic and the directory sizes. Does not look at
/// the CLI header.
pub fn parse_pe(data: &[u8]) -> Result<PeInfo> {
    Ok(pe_layout(data)?.info)
}

/// Maps `len` bytes at `rva` to the file. The range must lie in a section's
/// file-backed part (the smaller of virtual and raw size). Bytes that exist
/// only in memory are refused.
fn rva_slice<'a>(data: &'a [u8], layout: &PeLayout, rva: u32, len: usize) -> Result<&'a [u8]> {
    let table = slice(data, layout.sections_offset, layout.section_count * SECTION_HEADER_LEN)?;
    for header in table.chunks_exact(SECTION_HEADER_LEN) {
        let virtual_size = u32_at(header, 8)? as u64;
        let virtual_address = u32_at(header, 12)? as u64;
        let raw_size = u32_at(header, 16)? as u64;
        let raw_pointer = u32_at(header, 20)? as u64;
        let readable = if virtual_size == 0 { raw_size } else { virtual_size.min(raw_size) };
        let rva = rva as u64;
        if rva < virtual_address {
            continue;
        }
        let within = rva - virtual_address;
        if within.checked_add(len as u64).is_some_and(|end| end <= readable) {
            let offset = raw_pointer + within;
            return slice(data, to_usize(offset, "section offset")?, len);
        }
    }
    fail(format!("RVA {rva:#x} is not backed by file data"))
}

/// Checks that the image is a managed (CLI) assembly, as the C# does through
/// `PEReader.HasMetadata` and `CorHeader`. Checks the CLI directory, the
/// CLI header size, the metadata directory, and the `BSJB` metadata root
/// signature with its minimum size.
///
/// Does not walk the metadata tables, so the Assembly-row name check is not
/// done (see module notes).
pub fn check_managed_dll(data: &[u8]) -> Result<PeInfo> {
    let layout = pe_layout(data)?;
    let info = layout.info;
    if info.cli_rva == 0 || info.cli_size == 0 {
        return fail("not a managed assembly: no CLI header");
    }
    let cli = rva_slice(data, &layout, info.cli_rva, CLI_HEADER_LEN)?;
    if u32_at(cli, 0)? < CLI_HEADER_LEN as u32 {
        return fail("CLI header is too small");
    }
    let metadata_rva = u32_at(cli, 8)?;
    let metadata_size = u32_at(cli, 12)?;
    if metadata_rva == 0 || metadata_size < METADATA_ROOT_MIN {
        return fail("CLI header has no metadata directory");
    }
    let root = rva_slice(data, &layout, metadata_rva, METADATA_ROOT_MIN as usize)?;
    if &root[..4] != METADATA_SIGNATURE {
        return fail("metadata root signature is not BSJB");
    }
    Ok(info)
}

/// The x64 check from `NativeMetadataDecoder.Image`: PE32+ with an AMD64
/// machine. It applies to GameAssembly, not to the downloaded managed DLLs.
pub fn check_x64_native(info: &PeInfo) -> Result<()> {
    if info.optional_magic != PE32_PLUS_MAGIC || info.machine != MACHINE_AMD64 {
        return fail("native metadata inference requires an x64 GameAssembly");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// URLs, names and config
// ---------------------------------------------------------------------------

/// The download URL for one patch, from [`DEFAULT_SOURCE`]. The C# always uses
/// the default source for downloads, whatever the config says.
pub fn archive_url(version: UnityVersion) -> String {
    DEFAULT_SOURCE.replace(VERSION_PLACEHOLDER, &version.to_string())
}

/// The local archive file name for a patch version: `major.minor.patch.zip`.
pub fn archive_file_name(version: UnityVersion) -> String {
    format!("{version}.zip")
}

/// The fields of the selection-state record that the managed-source decision
/// reads. The JSON parser is not ported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionRecord {
    pub format: i64,
    pub archive: String,
    pub previous_archive: Option<String>,
    pub original_source: String,
}

/// Whether the bootstrap owns the configured source (`managed` in the C#).
/// The config must name this bootstrap's own archive, or its previous archive.
/// The record must be format 1 and must have been made from [`DEFAULT_SOURCE`].
pub fn is_managed_selection(record: Option<&SelectionRecord>, configured: Option<&str>) -> bool {
    let Some(record) = record else { return false };
    let Some(configured) = configured else { return false };
    let matches_archive = configured == record.archive
        || record.previous_archive.as_deref() == Some(configured);
    record.format == 1 && matches_archive && record.original_source == DEFAULT_SOURCE
}

/// Whether `UnityBaseLibraries.Prepare` may continue. It stops when the interop
/// path is set to something other than the default, or when the
/// `--unhollowed-path` argument is present. It also stops when the config names
/// a custom source that this bootstrap does not manage.
pub fn preparation_allowed(
    configured: Option<&str>,
    interop_base: Option<&str>,
    unhollowed_argument: bool,
    managed: bool,
) -> bool {
    let external_interop = interop_base.is_some_and(|base| base != INTEROP_BASE_DEFAULT);
    if external_interop || unhollowed_argument {
        return false;
    }
    let custom_unmanaged = configured.is_some_and(|source| source != DEFAULT_SOURCE) && !managed;
    !custom_unmanaged
}

/// Reads `key` from the `[IL2CPP]` section, as the C# `ReadSetting` does. The
/// config is split on `\n` and each line is trimmed. The last matching key wins,
/// and the value is trimmed.
pub fn read_setting(config: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    let mut value = None;
    for raw in config.split('\n') {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line == IL2CPP_SECTION;
        }
        if !in_section {
            continue;
        }
        if let Some(equals) = line.find('=') {
            if line[..equals].trim() == key {
                value = Some(line[equals + 1..].trim().to_string());
            }
        }
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only builders. They create synthetic bytes, never game files.

    struct Member<'a> {
        name: &'a str,
        method: u16,
        uncompressed: u32,
        payload: &'a [u8],
    }

    fn push16(v: &mut Vec<u8>, x: u16) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    fn push32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    fn build_zip(members: &[Member], comment: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for m in members {
            let local = out.len() as u32;
            push32(&mut out, LOCAL_SIGNATURE);
            push16(&mut out, 20);
            push16(&mut out, 0);
            push16(&mut out, m.method);
            push32(&mut out, 0); // time and date
            push32(&mut out, 0); // crc
            push32(&mut out, m.payload.len() as u32);
            push32(&mut out, m.uncompressed);
            push16(&mut out, m.name.len() as u16);
            push16(&mut out, 0);
            out.extend_from_slice(m.name.as_bytes());
            out.extend_from_slice(m.payload);

            push32(&mut central, CENTRAL_SIGNATURE);
            push16(&mut central, 20);
            push16(&mut central, 20);
            push16(&mut central, 0);
            push16(&mut central, m.method);
            push32(&mut central, 0);
            push32(&mut central, 0);
            push32(&mut central, m.payload.len() as u32);
            push32(&mut central, m.uncompressed);
            push16(&mut central, m.name.len() as u16);
            push16(&mut central, 0);
            push16(&mut central, 0);
            push16(&mut central, 0);
            push16(&mut central, 0);
            push32(&mut central, 0);
            push32(&mut central, local);
            central.extend_from_slice(m.name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        let cd_len = central.len() as u32;
        out.extend_from_slice(&central);
        push32(&mut out, EOCD_SIGNATURE);
        push16(&mut out, 0);
        push16(&mut out, 0);
        push16(&mut out, members.len() as u16);
        push16(&mut out, members.len() as u16);
        push32(&mut out, cd_len);
        push32(&mut out, cd_offset);
        push16(&mut out, comment.len() as u16);
        out.extend_from_slice(comment);
        out
    }

    fn stored(name: &str, payload: &[u8]) -> (String, u16, u32, Vec<u8>) {
        (name.to_string(), METHOD_STORED, payload.len() as u32, payload.to_vec())
    }

    fn good_zip() -> Vec<u8> {
        build_zip(
            &[
                Member { name: "UnityEngine.CoreModule.dll", method: 0, uncompressed: 5, payload: b"AAAAA" },
                Member { name: "UnityEngine.dll", method: 0, uncompressed: 3, payload: b"BBB" },
            ],
            b"",
        )
    }

    #[test]
    fn accepts_archive_with_required_entries() {
        let zip = good_zip();
        let entries = validate_unity_archive(&zip).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "UnityEngine.CoreModule.dll");
        assert_eq!(stored_entry(&zip, &entries[0]).unwrap(), b"AAAAA");
        assert_eq!(stored_entry(&zip, &entries[1]).unwrap(), b"BBB");
    }

    #[test]
    fn required_names_match_ignoring_case() {
        let zip = build_zip(
            &[
                Member { name: "unityengine.coremodule.DLL", method: 0, uncompressed: 1, payload: b"x" },
                Member { name: "UNITYENGINE.dll", method: 0, uncompressed: 1, payload: b"y" },
            ],
            b"",
        );
        assert!(validate_unity_archive(&zip).is_ok());
    }

    #[test]
    fn rejects_missing_required_entry() {
        let zip = build_zip(&[Member { name: "UnityEngine.dll", method: 0, uncompressed: 1, payload: b"x" }], b"");
        let err = validate_unity_archive(&zip).unwrap_err();
        assert!(err.0.contains("CoreModule"), "{err}");
    }

    #[test]
    fn rejects_traversal_absolute_and_drive_names() {
        for bad in ["../UnityEngine.CoreModule.dll", "..\\UnityEngine.dll", "/UnityEngine.dll", "\\x.dll", "C:UnityEngine.dll", "C:\\x.dll", "a/UnityEngine.dll", "sub\\x.dll", "x\u{1}.dll", "x.DLL.exe", "ok/../x.dll"] {
            let (name, method, size, payload) = stored(bad, b"Z");
            let zip = build_zip(&[Member { name: &name, method, uncompressed: size, payload: &payload }], b"");
            assert!(parse_directory(&zip).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn accepts_dotdot_inside_a_segment_and_mixed_case_suffix() {
        assert!(check_dll_member_name("x..y.dll").is_ok());
        assert!(check_dll_member_name("Lib.Dll").is_ok());
        assert!(check_member_name("a..b").is_ok());
    }

    #[test]
    fn rejects_non_dll_and_duplicate_names_ignoring_case() {
        assert!(check_dll_member_name("readme.txt").is_err());
        let zip = build_zip(
            &[
                Member { name: "A.dll", method: 0, uncompressed: 1, payload: b"x" },
                Member { name: "a.DLL", method: 0, uncompressed: 1, payload: b"y" },
            ],
            b"",
        );
        let err = parse_directory(&zip).unwrap_err();
        assert!(err.0.contains("duplicate"), "{err}");
    }

    #[test]
    fn rejects_bad_local_header_and_name_mismatch() {
        let zip = good_zip();
        let mut bad_sig = zip.clone();
        bad_sig[0] ^= 1;
        assert!(parse_directory(&bad_sig).is_err());

        // The local name starts at offset 30 and has the same length as the central name.
        let mut bad_name = zip.clone();
        bad_name[30] = b'X';
        let err = parse_directory(&bad_name).unwrap_err();
        assert!(err.0.contains("names disagree"), "{err}");
    }

    #[test]
    fn rejects_encrypted_zip64_multidisk_and_bad_method() {
        let zip = good_zip();
        let eocd = zip.len() - EOCD_LEN;

        let mut disk = zip.clone();
        disk[eocd + 4] = 1;
        assert!(parse_directory(&disk).unwrap_err().0.contains("multi-disk"));

        let mut zip64 = zip.clone();
        zip64[eocd + 12..eocd + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert!(parse_directory(&zip64).unwrap_err().0.contains("ZIP64"));

        let cd = u32::from_le_bytes([zip[eocd + 16], zip[eocd + 17], zip[eocd + 18], zip[eocd + 19]]) as usize;
        let mut encrypted = zip.clone();
        encrypted[cd + 8] |= 1;
        assert!(parse_directory(&encrypted).unwrap_err().0.contains("encrypted"));

        let mut method = zip.clone();
        method[cd + 10] = 12;
        assert!(parse_directory(&method).unwrap_err().0.contains("unsupported"));
    }

    #[test]
    fn rejects_stored_size_mismatch_and_oversized_member() {
        let zip = build_zip(&[Member { name: "A.dll", method: 0, uncompressed: 9, payload: b"x" }], b"");
        assert!(parse_directory(&zip).unwrap_err().0.contains("mismatched"));
        let big = build_zip(&[Member { name: "A.dll", method: 8, uncompressed: 0xffff_fff0, payload: b"x" }], b"");
        assert!(parse_directory(&big).unwrap_err().0.contains("too large"));
    }

    #[test]
    fn rejects_deflated_member_for_stored_read_without_panic() {
        let zip = build_zip(&[Member { name: "A.dll", method: 8, uncompressed: 4, payload: b"\x03\x00" }], b"");
        let entries = parse_directory(&zip).unwrap();
        assert!(stored_entry(&zip, &entries[0]).unwrap_err().0.contains("deflated"));
    }

    #[test]
    fn comment_containing_signature_is_skipped() {
        let mut fake = Vec::new();
        push32(&mut fake, EOCD_SIGNATURE);
        fake.extend_from_slice(&[0u8; 18]);
        // Trailing bytes stop the fake record from ending exactly at the file end.
        fake.extend_from_slice(b"tail");
        let zip = build_zip(
            &[
                Member { name: "UnityEngine.CoreModule.dll", method: 0, uncompressed: 1, payload: b"x" },
                Member { name: "UnityEngine.dll", method: 0, uncompressed: 1, payload: b"y" },
            ],
            &fake,
        );
        assert!(validate_unity_archive(&zip).is_ok());
    }

    #[test]
    fn rejects_too_many_entries_and_empty_archive() {
        let empty = build_zip(&[], b"");
        assert!(validate_unity_archive(&empty).is_err());
        let payload = b"";
        let names: Vec<String> = (0..MAX_ENTRIES + 1).map(|i| format!("m{i}.dll")).collect();
        let many: Vec<Member> = names
            .iter()
            .map(|n| Member { name: n.as_str(), method: 0, uncompressed: 0, payload })
            .collect();
        // Names are distinct, so only the count rule can reject this archive.
        let entries_zip = build_zip(&many, b"");
        assert!(parse_directory(&entries_zip).is_ok());
        let err = validate_unity_archive(&entries_zip).unwrap_err();
        assert!(err.0.contains("unexpected number"), "{err}");
    }

    #[test]
    fn archive_size_limit() {
        assert!(check_archive_size(MAX_ARCHIVE_BYTES).is_ok());
        assert!(check_archive_size(MAX_ARCHIVE_BYTES + 1).is_err());
    }

    #[test]
    fn every_truncation_is_an_error_and_nothing_panics() {
        let zip = good_zip();
        for len in 0..zip.len() {
            assert!(validate_unity_archive(&zip[..len]).is_err(), "prefix {len}");
        }
    }

    #[test]
    fn random_corruption_never_panics() {
        let base = good_zip();
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..4000 {
            let mut data = base.clone();
            for _ in 0..1 + (next() % 4) {
                let at = (next() as usize) % data.len();
                data[at] = next() as u8;
            }
            let _ = validate_unity_archive(&data);
            if let Ok(entries) = parse_directory(&data) {
                for e in &entries {
                    let _ = stored_entry(&data, e);
                }
            }
        }
    }

    // ----- PE builder: synthetic images, one section at RVA 0x1000 ----------

    /// `pe32plus` selects PE32+ (magic 0x20b, machine x64) instead of PE32 (magic 0x10b).
    /// `cli` fills the CLI directory. `signature` is the bytes at the metadata root.
    fn build_pe(pe32plus: bool, cli: bool, signature: &[u8; 4]) -> Vec<u8> {
        let mut f = vec![0u8; 0x600];
        f[0..2].copy_from_slice(b"MZ");
        f[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        f[0x80..0x84].copy_from_slice(PE_SIGNATURE);
        let machine: u16 = if pe32plus { MACHINE_AMD64 } else { 0x014c };
        f[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        f[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // one section
        let base: usize = if pe32plus { 112 } else { 96 };
        let optional_size = base + 16 * 8;
        f[0x94..0x96].copy_from_slice(&(optional_size as u16).to_le_bytes());
        let opt = 0x98;
        let magic = if pe32plus { PE32_PLUS_MAGIC } else { PE32_MAGIC };
        f[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
        f[opt + base - 4..opt + base].copy_from_slice(&16u32.to_le_bytes());
        let dir = opt + base + CLI_DIRECTORY_INDEX * 8;
        if cli {
            f[dir..dir + 4].copy_from_slice(&0x1000u32.to_le_bytes());
            f[dir + 4..dir + 8].copy_from_slice(&0x48u32.to_le_bytes());
        }
        // Section header at opt + optional_size.
        let sh = opt + optional_size;
        f[sh..sh + 5].copy_from_slice(b".text");
        f[sh + 8..sh + 12].copy_from_slice(&0x200u32.to_le_bytes()); // virtual size
        f[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // virtual address
        f[sh + 16..sh + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
        f[sh + 20..sh + 24].copy_from_slice(&0x400u32.to_le_bytes()); // raw pointer
        // CLI header at file 0x400 (RVA 0x1000).
        f[0x400..0x404].copy_from_slice(&72u32.to_le_bytes());
        f[0x408..0x40c].copy_from_slice(&0x1048u32.to_le_bytes());
        f[0x40c..0x410].copy_from_slice(&0x100u32.to_le_bytes());
        // Metadata root at file 0x448 (RVA 0x1048).
        f[0x448..0x44c].copy_from_slice(signature);
        f
    }

    #[test]
    fn accepts_synthetic_managed_pe32_and_pe32_plus() {
        let pe32 = build_pe(false, true, METADATA_SIGNATURE);
        let info = check_managed_dll(&pe32).unwrap();
        assert_eq!(info.optional_magic, PE32_MAGIC);
        assert_eq!((info.cli_rva, info.cli_size), (0x1000, 0x48));
        assert!(check_x64_native(&info).is_err());

        let pe64 = build_pe(true, true, METADATA_SIGNATURE);
        let info64 = check_managed_dll(&pe64).unwrap();
        assert_eq!(info64.optional_magic, PE32_PLUS_MAGIC);
        assert_eq!(info64.machine, MACHINE_AMD64);
        assert!(check_x64_native(&info64).is_ok());
    }

    #[test]
    fn parse_pe_reads_headers_without_cli() {
        let native = build_pe(false, false, METADATA_SIGNATURE);
        let info = parse_pe(&native).unwrap();
        assert_eq!(info.cli_rva, 0);
        assert!(check_managed_dll(&native).unwrap_err().0.contains("no CLI"));
    }

    #[test]
    fn rejects_bad_pe_signatures_and_magic() {
        let good = build_pe(false, true, METADATA_SIGNATURE);
        let mut no_mz = good.clone();
        no_mz[0] = b'X';
        assert!(parse_pe(&no_mz).unwrap_err().0.contains("MZ"));

        let mut no_pe = good.clone();
        no_pe[0x80] = b'Q';
        assert!(parse_pe(&no_pe).unwrap_err().0.contains("PE signature"));

        let mut bad_magic = good.clone();
        bad_magic[0x98..0x9a].copy_from_slice(&0x1234u16.to_le_bytes());
        assert!(parse_pe(&bad_magic).unwrap_err().0.contains("magic"));
    }

    #[test]
    fn rejects_bad_metadata_signature_and_unmapped_rva() {
        let bad_sig = build_pe(false, true, b"XXXX");
        assert!(check_managed_dll(&bad_sig).unwrap_err().0.contains("BSJB"));

        let mut unmapped = build_pe(false, true, METADATA_SIGNATURE);
        unmapped[0x408..0x40c].copy_from_slice(&0x9000u32.to_le_bytes());
        assert!(check_managed_dll(&unmapped).unwrap_err().0.contains("not backed"));
    }

    #[test]
    fn every_pe_truncation_is_an_error_and_nothing_panics() {
        let pe = build_pe(true, true, METADATA_SIGNATURE);
        // The metadata root ends at file offset 0x458. Shorter prefixes must fail.
        for len in 0..0x458 {
            assert!(check_managed_dll(&pe[..len]).is_err(), "prefix {len}");
        }
        for len in 0x458..pe.len() {
            assert!(check_managed_dll(&pe[..len]).is_ok(), "prefix {len}");
        }
    }

    // ----- URLs, selection and config ---------------------------------------

    #[test]
    fn archive_url_and_name_for_patch() {
        let v = UnityVersion { major: 2022, minor: 3, patch: 10 };
        assert_eq!(archive_url(v), "https://unity.bepinex.dev/libraries/2022.3.10.zip");
        assert_eq!(archive_file_name(v), "2022.3.10.zip");
    }

    #[test]
    fn managed_selection_rules() {
        let record = SelectionRecord {
            format: 1,
            archive: "2022.3.10.zip".into(),
            previous_archive: Some("2022.3.9.zip".into()),
            original_source: DEFAULT_SOURCE.into(),
        };
        assert!(is_managed_selection(Some(&record), Some("2022.3.10.zip")));
        assert!(is_managed_selection(Some(&record), Some("2022.3.9.zip")));
        assert!(!is_managed_selection(Some(&record), Some("other.zip")));
        assert!(!is_managed_selection(Some(&record), None));
        assert!(!is_managed_selection(None, Some("2022.3.10.zip")));

        let no_previous = SelectionRecord { previous_archive: None, ..record.clone() };
        assert!(!is_managed_selection(Some(&no_previous), None));

        let other_format = SelectionRecord { format: 2, ..record.clone() };
        assert!(!is_managed_selection(Some(&other_format), Some("2022.3.10.zip")));

        let custom_origin = SelectionRecord { original_source: "https://example.com/{VERSION}.zip".into(), ..record };
        assert!(!is_managed_selection(Some(&custom_origin), Some("2022.3.10.zip")));
    }

    #[test]
    fn preparation_gates() {
        // Default config, no external interop path, no flag: allowed.
        assert!(preparation_allowed(None, None, false, false));
        assert!(preparation_allowed(None, Some("{BepInEx}"), false, false));
        // External interop path or the unhollowed flag: stop.
        assert!(!preparation_allowed(None, Some("C:/x"), false, false));
        assert!(!preparation_allowed(None, None, true, false));
        // Custom source that is not managed: stop. Managed or default source: continue.
        assert!(!preparation_allowed(Some("https://example.com/a.zip"), None, false, false));
        assert!(preparation_allowed(Some("https://example.com/a.zip"), None, false, true));
        assert!(preparation_allowed(Some(DEFAULT_SOURCE), None, false, false));
    }

    #[test]
    fn read_setting_last_match_in_section_wins() {
        let config = "[Other]\nGlobalMetadataPath = wrong\n[IL2CPP]\n  GlobalMetadataPath =  {BepInEx}/a \r\nGlobalMetadataPath=b\n[Logging]\nGlobalMetadataPath=c\n";
        assert_eq!(read_setting(config, "GlobalMetadataPath").as_deref(), Some("b"));
        assert_eq!(read_setting(config, "Missing"), None);
        assert_eq!(read_setting("[IL2CPP]\nK = a=b", "K").as_deref(), Some("a=b"));
        assert_eq!(read_setting("", "K"), None);
    }
}
