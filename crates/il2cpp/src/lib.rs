//! IL2CPP metadata preparation, in two forms:
//!
//! * The runtime path the loader runs at game start, ported from the shipped
//!   C# bootstrap (`MetadataBootstrap/*.cs`): [`normalizer`]
//!   (`MetadataNormalizer.cs`), [`native_decoder`] (`NativeMetadataDecoder.cs`,
//!   decoding GameAssembly with `carx_disasm`), [`netjson`] (the
//!   `System.Text.Json` output and reader rules) and [`net`] (.NET exception
//!   kinds). `carx_loader::metadata` drives them as `Bootstrap.Prepare` does.
//! * The offline Python tool (`src/MetadataNormalizer/normalize_metadata.py`)
//!   at the crate root and in [`native`] and [`unity`], used by `xtask`.
//!
//! The crate does no I/O except the thin file helpers in [`cache`]; callers
//! pass bytes in and write the returned bytes.
//!
//! No `unsafe` code, no dependencies outside `std` and the workspace.

#![forbid(unsafe_code)]

pub mod cache;
pub mod native;
pub mod native_decoder;
pub mod net;
pub mod netjson;
pub mod fixtures;
pub mod frames;
pub mod normalizer;
pub mod sha256;
pub mod unity;
pub mod validate;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Magic value at the start of a standard IL2CPP metadata file.
pub const MAGIC: u32 = 0xFAB1_1BAF;

/// The 31 metadata tables, in on-disk header order.
pub const NAMES: [&str; 31] = [
    "StringLiterals",
    "StringLiteralData",
    "Strings",
    "Events",
    "Properties",
    "Methods",
    "ParameterDefaultValues",
    "FieldDefaultValues",
    "FieldAndParameterDefaultValueData",
    "FieldMarshaledSizes",
    "Parameters",
    "Fields",
    "GenericParameters",
    "GenericParameterConstraints",
    "GenericContainers",
    "NestedTypes",
    "Interfaces",
    "VtableMethods",
    "InterfaceOffsets",
    "TypeDefinitions",
    "Images",
    "Assemblies",
    "FieldRefs",
    "ReferencedAssemblies",
    "AttributeData",
    "AttributeDataRange",
    "UnresolvedVirtualCallParameterTypes",
    "UnresolvedVirtualCallParameterRanges",
    "WindowsRuntimeTypeNames",
    "WindowsRuntimeStrings",
    "ExportedTypeDefinitions",
];

/// Size of the standard header: magic, version, then 31 (offset, size, count) triples.
pub const HEADER_SIZE: usize = 8 + 12 * 31;

/// Indices of the tables whose contents are XOR-encrypted in MFuscator files.
pub const ENCRYPTED: [usize; 7] = [0, 1, 2, 4, 5, 11, 21];

/// Human-readable names for the checks run by [`validate_tables`].
pub const VALIDATION_CHECKS: [&str; 7] = [
    "all schema strides",
    "all literal offsets",
    "all type member totals",
    "image table totals",
    "attribute range coverage",
    "virtual-call range coverage",
    "all type/image/method/field name indices",
];

/// Permutations of the three header triple fields, in `itertools.permutations` order.
const PERMUTATIONS: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

/// Error for any input that is not recognized or fails validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub String);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DecodeError {}

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, DecodeError>;

pub(crate) fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(DecodeError(message.into()))
}

/// One table location: where the header claims it is, and where it was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    /// Offset as claimed by the (encrypted) header.
    pub claimed: u64,
    pub size: u64,
    pub count: u64,
    /// Byte offset of the triple within the header.
    pub slot: usize,
    /// Actual offset of the table within the input file.
    pub start: u64,
}

/// Index widths and record strides derived from the table counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexWidths {
    pub ty: u64,
    pub type_definition: u64,
    pub generic_container: u64,
    pub parameter: u64,
    /// Record stride in bytes for each table index that has a fixed stride.
    pub strides: BTreeMap<usize, u64>,
}

impl IndexWidths {
    fn stride(&self, index: usize) -> Result<u64> {
        match self.strides.get(&index) {
            Some(&stride) if stride > 0 => Ok(stride),
            _ => err(format!("No record stride for {}", NAMES.get(index).unwrap_or(&"?"))),
        }
    }
}

/// The XOR key family that decrypts the encrypted tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFamily {
    /// Which section field the keys are derived from: `"size"` or `"start"`.
    pub component: &'static str,
    pub addend: u8,
    /// Key per encrypted table index.
    pub keys: BTreeMap<usize, u8>,
}

/// Counts reported after validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validation {
    pub type_definitions: u64,
    pub methods: u64,
    pub fields: u64,
    pub images: u64,
    pub assemblies: u64,
    pub string_literals: u64,
}

/// One table's entry in the evidence record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceSection {
    pub name: &'static str,
    pub source_start: u64,
    pub source_claimed_offset: u64,
    pub source_offset_delta: i64,
    pub source_header_slot: usize,
    pub size: u64,
    pub count: u64,
}

/// How the reconstruction was derived. Mirrors the `.evidence.json` sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub metadata_version: u32,
    pub header_length: u64,
    pub header_xor_key: u8,
    /// `1` for a forward key stream, `-1` for a backward one.
    pub header_xor_direction: i64,
    pub triple_order: [usize; 3],
    pub widths: IndexWidths,
    pub section_xor: KeyFamily,
    pub validation: Validation,
    pub sections: Vec<EvidenceSection>,
}

/// Header facts from an independent native analysis, used only for cross-checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeHeader {
    pub length: u64,
    pub key: u8,
}

/// A native-decoded table range and the SHA-256 of its decrypted bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSection {
    pub file_offset: u64,
    pub byte_size: u64,
    pub offset_field: usize,
    pub size_field: usize,
    pub decoded_sha256: String,
}

/// Independent native decoder facts supplied by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeDecoder {
    pub header: NativeHeader,
    pub sections: Vec<NativeSection>,
}

/// A normalized metadata file and its evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Normalized {
    pub bytes: Vec<u8>,
    pub evidence: Evidence,
}

// ---------------------------------------------------------------------------
// Byte access helpers. Every read is bounds-checked and returns Err, never panics.
// ---------------------------------------------------------------------------

fn bytes_at(bytes: &[u8], start: u64, len: u64) -> Result<&[u8]> {
    match start.checked_add(len).filter(|&end| end <= bytes.len() as u64) {
        Some(end) => Ok(&bytes[start as usize..end as usize]),
        None => err(format!("range {start:#x}+{len:#x} lies outside {} bytes", bytes.len())),
    }
}

fn read_u16(bytes: &[u8], offset: u64) -> Result<u16> {
    let b = bytes_at(bytes, offset, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(bytes: &[u8], offset: u64) -> Result<u32> {
    let b = bytes_at(bytes, offset, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_i32(bytes: &[u8], offset: u64) -> Result<i32> {
    read_u32(bytes, offset).map(|v| v as i32)
}

/// Index width: smallest of 1, 2 or 4 bytes that can hold `count` values.
fn width(count: u64) -> u64 {
    if count <= 255 {
        1
    } else if count <= 65535 {
        2
    } else {
        4
    }
}

fn keystream(key: u8, sign: i64, index: usize) -> u8 {
    (key as i64 + sign * index as i64).rem_euclid(256) as u8
}

fn xor_keystream(bytes: &[u8], key: u8) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(i, &value)| value ^ (((key as usize + i) & 255) as u8))
        .collect()
}

// ---------------------------------------------------------------------------
// Header recognition
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct HeaderCandidate {
    score: usize,
    length: u64,
    key: u8,
    sign: i64,
    order: [usize; 3],
    sections: Vec<Section>,
}

fn plausible_triple(claimed: u64, size: u64, count: u64, length: u64, data_len: u64) -> bool {
    let (claimed_i, length_i, data_i) = (claimed as i64, length as i64, data_len as i64);
    claimed_i >= length_i - 128
        && claimed < data_len
        && size <= data_len
        && count <= size
        && (claimed + size) as i64 <= data_i + 128
        && ((size == 0 && count == 0) || (count > 0 && size <= 256 * count))
}

/// Upper bound on the byte operations [`find_headers`] may perform (2^31).
const HEADER_WORK_BUDGET: u64 = 1 << 31;

/// Finds rotating-XOR header candidates within a bounded prefix of `data`.
///
/// Returns an error when the search would exceed [`HEADER_WORK_BUDGET`] byte operations.
fn find_headers(data: &[u8]) -> Result<Vec<HeaderCandidate>> {
    find_headers_within(data, HEADER_WORK_BUDGET)
}

fn find_headers_within(data: &[u8], budget: u64) -> Result<Vec<HeaderCandidate>> {
    let mut candidates = Vec::new();
    let minimum = 12 * NAMES.len();
    let limit = 16384usize.min(data.len().saturating_sub(4));
    // Scratch buffers reused across every key attempt, instead of allocating per attempt.
    let mut clear: Vec<u8> = Vec::with_capacity(limit);
    let mut words: Vec<u64> = Vec::with_capacity(limit / 4);
    let mut work: u64 = 0;
    let mut length = minimum;
    while length <= limit {
        // The first string-literal offset is zero, so four consecutive key-stream bytes
        // follow the header. Only lengths that show that pattern are tried.
        let first = data[length];
        if (0..4).all(|i| data[length + i] == first.wrapping_add(i as u8)) {
            for key in 0..=255u8 {
                for sign in [1i64, -1] {
                    // Cost of one attempt: one decrypt pass plus one scan per permutation.
                    work = work.saturating_add(length as u64 * (1 + PERMUTATIONS.len() as u64));
                    if work > budget {
                        return err("Header search exceeded its work budget");
                    }
                    clear.clear();
                    clear.extend(
                        data[..length]
                            .iter()
                            .enumerate()
                            .map(|(i, &value)| value ^ keystream(key, sign, i)),
                    );
                    words.clear();
                    words.extend(
                        clear
                            .chunks_exact(4)
                            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64),
                    );
                    for order in PERMUTATIONS {
                        let mut sections = Vec::new();
                        for triple in 0..words.len() / 3 {
                            let position = triple * 3;
                            let claimed = words[position + order[0]];
                            let size = words[position + order[1]];
                            let count = words[position + order[2]];
                            if plausible_triple(claimed, size, count, length as u64, data.len() as u64) {
                                sections.push(Section { claimed, size, count, slot: position * 4, start: 0 });
                            }
                        }
                        if sections.len() >= NAMES.len() {
                            candidates.push(HeaderCandidate {
                                score: sections.len(),
                                length: length as u64,
                                key,
                                sign,
                                order,
                                sections,
                            });
                        }
                    }
                }
            }
        }
        length += 12;
    }
    candidates.sort_by(|a, b| b.score.cmp(&a.score).then(a.length.cmp(&b.length)));
    Ok(candidates)
}

// ---------------------------------------------------------------------------
// Layout search
// ---------------------------------------------------------------------------

fn fixed_stride(index: usize) -> Option<u64> {
    match index {
        0 => Some(4),
        4 => Some(20),
        8 => Some(1),
        14 => Some(16),
        15 => Some(4),
        17 => Some(4),
        21 => Some(68),
        23 => Some(4),
        25 => Some(8),
        27 => Some(8),
        30 => Some(4),
        _ => None,
    }
}

/// Upper bound on search-tree nodes visited by [`walk`].
const LAYOUT_NODE_BUDGET: u64 = 1_000_000;

struct LayoutSearch {
    ordered: Vec<Section>,
    data_len: u64,
    header_length: u64,
    results: Vec<Vec<Section>>,
    nodes: u64,
}

fn walk(
    search: &mut LayoutSearch,
    index: usize,
    position: u64,
    used: &mut Vec<usize>,
    sections: &mut Vec<Section>,
) -> Result<()> {
    // Partial matches can branch without producing results, so count every visit.
    search.nodes += 1;
    if search.nodes > LAYOUT_NODE_BUDGET {
        return err("Metadata layout search exceeded its node budget");
    }
    if search.results.len() > 256 {
        return err("Metadata layout is ambiguous: more than 256 candidate layouts");
    }
    if index == NAMES.len() {
        search.results.push(sections.clone());
        return Ok(());
    }
    let alignment: i64 = if index == 8 { 8 } else { 4 };
    let canonical = position as i64 + HEADER_SIZE as i64 - search.header_length as i64;
    let position = position + (-canonical).rem_euclid(alignment) as u64;

    for ci in 0..search.ordered.len() {
        let candidate = search.ordered[ci];
        if used.contains(&candidate.slot) {
            continue;
        }
        let delta = position as i64 - candidate.claimed as i64;
        if !(16..=64).contains(&delta.abs()) || position + candidate.size > search.data_len {
            continue;
        }
        // Nonempty early tables and basic public-format strides prune decoy paths.
        if index < 26 && (candidate.size == 0 || candidate.count == 0) {
            continue;
        }
        if let Some(fixed) = fixed_stride(index) {
            if candidate.size != candidate.count * fixed {
                continue;
            }
        }
        let section = Section {
            claimed: candidate.claimed,
            size: candidate.size,
            count: candidate.count,
            slot: candidate.slot,
            start: position,
        };
        used.push(candidate.slot);
        sections.push(section);
        walk(search, index + 1, position + candidate.size, used, sections)?;
        sections.pop();
        used.pop();
    }
    Ok(())
}

/// Assigns the header candidates to 31 consecutive tables, returning every distinct layout.
fn find_layouts(data_len: u64, header_length: u64, candidates: &[Section]) -> Result<Vec<Vec<Section>>> {
    let mut ordered = candidates.to_vec();
    ordered.sort_by_key(|s| (s.claimed, s.slot));
    let mut search = LayoutSearch { ordered, data_len, header_length, results: Vec::new(), nodes: 0 };
    walk(&mut search, 0, header_length, &mut Vec::new(), &mut Vec::new())?;

    let mut unique: Vec<(Vec<(u64, u64, u64)>, Vec<Section>)> = Vec::new();
    for result in search.results {
        let signature: Vec<(u64, u64, u64)> = result.iter().map(|s| (s.start, s.size, s.count)).collect();
        match unique.iter_mut().find(|(known, _)| *known == signature) {
            Some(entry) => entry.1 = result,
            None => unique.push((signature, result)),
        }
    }
    Ok(unique.into_iter().map(|(_, layout)| layout).collect())
}

// ---------------------------------------------------------------------------
// Strides and widths
// ---------------------------------------------------------------------------

fn stride_table(tw: u64, td: u64, gc: u64, param: u64) -> BTreeMap<usize, u64> {
    [
        (0, 4),
        (3, 20 + tw),
        (4, 20),
        (5, 20 + td + tw + param + gc),
        (6, param + tw + 4),
        (7, 8 + tw),
        (8, 1),
        (9, 8 + tw),
        (10, 8 + tw),
        (11, 8 + tw),
        (12, 12 + gc),
        (13, tw),
        (14, 16),
        (15, 4),
        (16, tw),
        (17, 4),
        (18, 4 + tw),
        (19, 68 + 3 * tw + gc),
        (20, 32 + 2 * td),
        (21, 68),
        (22, tw + 4),
        (23, 4),
        (25, 8),
        (26, tw),
        (27, 8),
        (28, 4 + tw),
        (30, 4),
    ]
    .into_iter()
    .collect()
}

fn check_strides(sections: &[Section], version: u32) -> Result<IndexWidths> {
    if sections.len() != NAMES.len() {
        return err("Expected 31 metadata sections");
    }
    let td = width(sections[19].count);
    let gc = width(sections[14].count);
    let param = if version >= 39 { width(sections[10].count) } else { 4 };

    let mut valid = Vec::new();
    for tw in [1u64, 2, 4] {
        let strides = stride_table(tw, td, gc, param);
        if strides.iter().all(|(&i, &stride)| sections[i].size == sections[i].count * stride) {
            valid.push(IndexWidths { ty: tw, type_definition: td, generic_container: gc, parameter: param, strides });
        }
    }
    if valid.len() != 1 {
        return err(format!("Variable-width schema has {} valid interpretations", valid.len()));
    }
    Ok(valid.remove(0))
}

fn looks_like_strings(probe: &[u8]) -> bool {
    probe.contains(&0) && probe.iter().all(|&v| v == 0 || (v >= 32 && v != 127))
}

fn component_value(section: &Section, component: &str) -> u64 {
    if component == "size" {
        section.size
    } else {
        section.start
    }
}

/// Byte offset and expected value of the token probe for an encrypted table.
fn token_probe(index: usize, widths: &IndexWidths) -> Option<(u64, u32)> {
    let (td, tw, param, gc) = (widths.type_definition, widths.ty, widths.parameter, widths.generic_container);
    match index {
        4 => Some((16, 0x1700_0001)),
        5 => Some((4 + td + tw + 4 + param + gc, 0x0600_0001)),
        11 => Some((4 + tw, 0x0400_0001)),
        _ => None,
    }
}

fn valid_probe(index: usize, probe: &[u8], widths: &IndexWidths) -> Result<bool> {
    match index {
        0 => Ok(probe.get(..4) == Some(&[0u8; 4][..])),
        1 => Ok(probe.get(..2) == Some(&[0u8; 2][..])),
        2 => Ok(looks_like_strings(probe)),
        _ => {
            if let Some((offset, expected)) = token_probe(index, widths) {
                return Ok(read_u32(probe, offset)? == expected);
            }
            Ok(read_u32(probe, 0)? == 0 && read_u32(probe, 4)? == 0x2000_0001)
        }
    }
}

// ---------------------------------------------------------------------------
// Decryption and validation
// ---------------------------------------------------------------------------

fn decrypt_sections(
    data: &[u8],
    sections: &[Section],
    widths: &IndexWidths,
) -> Result<(BTreeMap<usize, Vec<u8>>, KeyFamily)> {
    let literal_key = bytes_at(data, sections[0].start, 1)?[0];
    let mut families = Vec::new();

    for component in ["size", "start"] {
        for literal_sign in [1i64, -1] {
            let comp0 = component_value(&sections[0], component) as i64;
            let addend = (literal_sign * literal_key as i64 - comp0).rem_euclid(256) as u8;
            let mut keys = BTreeMap::new();
            let mut complete = true;
            for &index in ENCRYPTED.iter() {
                let section = sections[index];
                let probe = bytes_at(data, section.start, section.size.min(64))?;
                let mut possible = Vec::new();
                for sign in [1i64, -1] {
                    let key = (sign * (component_value(&section, component) as i64 + addend as i64)).rem_euclid(256) as u8;
                    if valid_probe(index, &xor_keystream(probe, key), widths)? {
                        possible.push(key);
                    }
                }
                possible.sort_unstable();
                possible.dedup();
                if possible.len() != 1 {
                    complete = false;
                    break;
                }
                keys.insert(index, possible[0]);
            }
            if complete {
                families.push(KeyFamily { component, addend, keys });
            }
        }
    }

    if families.is_empty() {
        return err("No common rotating section-key family passes all seven independent probes");
    }
    let mut outputs: BTreeMap<Vec<(usize, u8)>, KeyFamily> = BTreeMap::new();
    for family in families {
        let signature: Vec<(usize, u8)> = family.keys.iter().map(|(&i, &k)| (i, k)).collect();
        outputs.insert(signature, family);
    }
    if outputs.len() != 1 {
        return err("Section-key family remains ambiguous");
    }
    let family = match outputs.into_values().next() {
        Some(family) => family,
        None => return err("Section-key family remains ambiguous"),
    };

    let mut clear = BTreeMap::new();
    for (&index, &key) in &family.keys {
        let section = sections[index];
        clear.insert(index, xor_keystream(bytes_at(data, section.start, section.size)?, key));
    }
    Ok((clear, family))
}

/// Returns the bytes of table `index`, decrypted if it was encrypted.
fn table<'a>(data: &'a [u8], sections: &[Section], decrypted: &'a BTreeMap<usize, Vec<u8>>, index: usize) -> Result<&'a [u8]> {
    match decrypted.get(&index) {
        Some(bytes) => Ok(bytes.as_slice()),
        None => bytes_at(data, sections[index].start, sections[index].size),
    }
}

fn validate_tables(
    data: &[u8],
    sections: &[Section],
    decrypted: &BTreeMap<usize, Vec<u8>>,
    widths: &IndexWidths,
) -> Result<Validation> {
    // String literal offsets.
    let literals = table(data, sections, decrypted, 0)?;
    if literals.len() as u64 != 4 * sections[0].count {
        return err("String literal offset table has the wrong size");
    }
    let offsets: Vec<u32> = literals
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    let last_offset = offsets.last().copied().map(u64::from).unwrap_or(0);
    if sections[0].count != sections[1].count + 1
        || offsets.first() != Some(&0)
        || offsets.windows(2).any(|w| w[0] > w[1])
        || last_offset > sections[1].size
    {
        return err("String literal offsets/counts do not agree with literal data");
    }

    // Type-definition member totals.
    let types = table(data, sections, decrypted, 19)?;
    let stride = widths.stride(19)?;
    let mut sums = [0u64; 8];
    for offset in (0..types.len() as u64).step_by(stride as usize) {
        let base = offset + stride.saturating_sub(24);
        for (k, sum) in sums.iter_mut().enumerate() {
            *sum += read_u16(types, base + 2 * k as u64)? as u64;
        }
    }
    for (total, index) in sums.iter().zip([5usize, 4, 11, 3, 15, 17, 16, 18]) {
        if *total != sections[index].count {
            return err(format!(
                "Type-definition member counts disagree with {}: {} != {}",
                NAMES[index], total, sections[index].count
            ));
        }
    }

    // Image totals.
    let images = table(data, sections, decrypted, 20)?;
    let stride = widths.stride(20)?;
    let td = widths.type_definition;
    let (mut type_sum, mut export_sum, mut attribute_sum) = (0u64, 0u64, 0u64);
    for offset in (0..images.len() as u64).step_by(stride as usize) {
        type_sum += read_u32(images, offset + 8 + td)? as u64;
        export_sum += read_u32(images, offset + 12 + 2 * td)? as u64;
        attribute_sum += read_u32(images, offset + 28 + 2 * td)? as u64;
    }
    if type_sum != sections[19].count
        || sections[20].count != sections[21].count
        || export_sum != sections[30].count
        || attribute_sum + 1 != sections[25].count
    {
        return err("Image type/export/assembly/custom-attribute totals do not match their tables");
    }

    // Custom-attribute ranges must tile the attribute data.
    let ranges = table(data, sections, decrypted, 25)?;
    let mut starts = Vec::new();
    for offset in (0..ranges.len() as u64).step_by(8) {
        starts.push(read_u32(ranges, offset + 4)? as u64);
    }
    let tiled = match starts.last() {
        Some(&last) => {
            starts[0] == 0
                && starts.windows(2).all(|w| w[0] <= w[1])
                && last <= sections[24].size
                && sections[24].size <= last + 3
        }
        None => false,
    };
    if !tiled {
        return err("Custom-attribute ranges do not tile attribute data");
    }

    // Unresolved virtual-call ranges must cover the parameter types.
    let calls = table(data, sections, decrypted, 27)?;
    let mut next_index: i64 = 0;
    for offset in (0..calls.len() as u64).step_by(8) {
        let start = read_i32(calls, offset)? as i64;
        let length = read_i32(calls, offset + 4)? as i64;
        if start != next_index || length < 0 {
            return err("Unresolved virtual-call ranges are discontinuous");
        }
        next_index += length;
    }
    if next_index != sections[26].count as i64 {
        return err("Unresolved virtual-call ranges do not cover parameter types");
    }

    // Name indices must point at NUL-terminated strings.
    let strings = table(data, sections, decrypted, 2)?;
    for index in [19usize, 20, 5, 11] {
        let section = table(data, sections, decrypted, index)?;
        let record = widths.stride(index)?;
        for position in (0..section.len() as u64).step_by(record as usize) {
            let string_offset = read_u32(section, position)? as usize;
            if string_offset >= strings.len() || !strings[string_offset..].contains(&0) {
                return err(format!("{} contains an invalid string index", NAMES[index]));
            }
        }
    }

    Ok(Validation {
        type_definitions: sections[19].count,
        methods: sections[5].count,
        fields: sections[11].count,
        images: sections[20].count,
        assemblies: sections[21].count,
        string_literals: sections[1].count,
    })
}

fn validate_native(
    sections: &[Section],
    decrypted: &BTreeMap<usize, Vec<u8>>,
    header_length: u64,
    key: u8,
    sign: i64,
    order: [usize; 3],
    native: &NativeDecoder,
) -> Result<()> {
    if header_length != native.header.length || key != native.header.key || sign != 1 {
        return err("Reconstructed header disagrees with the game's independently inferred native decoder");
    }
    let mut matched = BTreeSet::new();
    for native_section in &native.sections {
        let matches: Vec<usize> = (0..sections.len())
            .filter(|&i| sections[i].start == native_section.file_offset && sections[i].size == native_section.byte_size)
            .collect();
        if matches.len() != 1 {
            return err("A native-decoded metadata range has no unique canonical section");
        }
        let index = matches[0];
        let section = sections[index];
        if section.slot + order[0] * 4 != native_section.offset_field
            || section.slot + order[1] * 4 != native_section.size_field
        {
            return err("Native and structural interpretations disagree on header field placement");
        }
        match decrypted.get(&index) {
            Some(bytes) if sha256::hex(bytes) == native_section.decoded_sha256 => {}
            _ => {
                return err(format!("{} disagrees byte-for-byte with native decoder semantics", NAMES[index]));
            }
        }
        matched.insert(index);
    }
    let expected: BTreeSet<usize> = ENCRYPTED.iter().copied().collect();
    if matched != expected {
        return err("Native and structural decoders disagree on which metadata tables are encrypted");
    }
    Ok(())
}

/// Copies one table into its slot of the rebuilt image. The slot is checked with `get_mut`,
/// so an out-of-range or mismatched section returns an error instead of panicking.
fn place_section(result: &mut [u8], start: u64, size: u64, payload: &[u8]) -> Result<()> {
    let out_of_range = || DecodeError("section lies outside the rebuilt image".into());
    let end = start.checked_add(size).ok_or_else(out_of_range)?;
    let slot = usize::try_from(start)
        .ok()
        .zip(usize::try_from(end).ok())
        .and_then(|(s, e)| result.get_mut(s..e))
        .ok_or_else(out_of_range)?;
    if payload.len() != slot.len() {
        return err("section payload length does not match its size");
    }
    slot.copy_from_slice(payload);
    Ok(())
}

fn try_layout(
    data: &[u8],
    version: u32,
    header: &HeaderCandidate,
    sections: &[Section],
    native: Option<&NativeDecoder>,
) -> Result<Normalized> {
    let widths = check_strides(sections, version)?;
    let (decrypted, family) = decrypt_sections(data, sections, &widths)?;
    if let Some(native) = native {
        validate_native(sections, &decrypted, header.length, header.key, header.sign, header.order, native)?;
    }
    let validation = validate_tables(data, sections, &decrypted, &widths)?;

    let header_length = header.length;
    // Rebasing from the claimed header length to the canonical one. Checked, so a
    // malformed layout returns an error instead of wrapping.
    let rebase = |offset: u64| -> Result<u64> {
        offset
            .checked_add(HEADER_SIZE as u64)
            .and_then(|v| v.checked_sub(header_length))
            .ok_or_else(|| DecodeError("section rebase underflow".into()))
    };
    let mut max_end = 0u64;
    for section in sections {
        let end = section.start.checked_add(section.size).ok_or_else(|| DecodeError("section overflows".into()))?;
        max_end = max_end.max(end);
    }
    let result_size = rebase(max_end)?.max(HEADER_SIZE as u64);
    let mut result = vec![0u8; result_size as usize];
    result[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    result[4..8].copy_from_slice(&version.to_le_bytes());

    let mut evidence_sections = Vec::with_capacity(sections.len());
    for (index, section) in sections.iter().enumerate() {
        let start = rebase(section.start)?;
        let entry = 8 + index * 12;
        let start32 = u32::try_from(start).or_else(|_| err("section offset exceeds 32 bits"))?;
        let size32 = u32::try_from(section.size).or_else(|_| err("section size exceeds 32 bits"))?;
        let count32 = u32::try_from(section.count).or_else(|_| err("section count exceeds 32 bits"))?;
        result[entry..entry + 4].copy_from_slice(&start32.to_le_bytes());
        result[entry + 4..entry + 8].copy_from_slice(&size32.to_le_bytes());
        result[entry + 8..entry + 12].copy_from_slice(&count32.to_le_bytes());

        let payload: &[u8] = match decrypted.get(&index) {
            Some(bytes) => bytes,
            None => bytes_at(data, section.start, section.size)?,
        };
        place_section(&mut result, start, section.size, payload)?;

        evidence_sections.push(EvidenceSection {
            name: NAMES[index],
            source_start: section.start,
            source_claimed_offset: section.claimed,
            source_offset_delta: section.start as i64 - section.claimed as i64,
            source_header_slot: section.slot,
            size: section.size,
            count: section.count,
        });
    }

    let evidence = Evidence {
        metadata_version: version,
        header_length,
        header_xor_key: header.key,
        header_xor_direction: header.sign,
        triple_order: header.order,
        widths,
        section_xor: family,
        validation,
        sections: evidence_sections,
    };
    Ok(Normalized { bytes: result, evidence })
}

/// Recognizes and rebuilds an MFuscator metadata file.
///
/// `native` is optional independent evidence. When given, the reconstruction
/// must agree with it on the header, field placement, table ranges and the
/// decrypted bytes of every encrypted table.
///
/// Returns an error unless exactly one reconstruction validates.
pub fn normalize(data: &[u8], version: u32, native: Option<&NativeDecoder>) -> Result<Normalized> {
    let headers = find_headers(data)?;
    if headers.is_empty() {
        return err("No rotating XOR header with a complete triple table was recognized");
    }

    let mut errors: Vec<String> = Vec::new();
    let mut successful: Vec<(String, Normalized)> = Vec::new();
    for header in &headers {
        if let Some(native) = native {
            if header.length != native.header.length || header.key != native.header.key || header.sign != 1 {
                continue;
            }
        }
        for sections in find_layouts(data.len() as u64, header.length, &header.sections)? {
            match try_layout(data, version, header, &sections, native) {
                Ok(candidate) => {
                    let digest = sha256::hex(&candidate.bytes);
                    match successful.iter_mut().find(|(known, _)| *known == digest) {
                        Some(entry) => entry.1 = candidate,
                        None => successful.push((digest, candidate)),
                    }
                }
                Err(error) => errors.push(error.0),
            }
        }
    }

    if successful.len() != 1 {
        let recent: Vec<String> = errors.iter().rev().take(5).rev().cloned().collect();
        return err(format!(
            "Expected one validated metadata reconstruction, found {}. Last rejections: {:?}",
            successful.len(),
            recent
        ));
    }
    Ok(successful.remove(0).1)
}

/// Validates an already-standard IL2CPP metadata file without changing it.
pub fn validate_standard(data: &[u8], version: u32) -> Result<Validation> {
    if data.len() < HEADER_SIZE || read_u32(data, 0)? != MAGIC || read_u32(data, 4)? != version {
        return err("Standard metadata header does not match the engine's schema");
    }
    let mut sections = Vec::with_capacity(NAMES.len());
    for index in 0..NAMES.len() {
        let entry = 8 + index as u64 * 12;
        let start = read_u32(data, entry)? as u64;
        let size = read_u32(data, entry + 4)? as u64;
        let count = read_u32(data, entry + 8)? as u64;
        let invalid = (size != 0 && (start < HEADER_SIZE as u64 || start + size > data.len() as u64))
            || (size == 0 && count != 0);
        if invalid {
            return err("Standard metadata section lies outside the file or has an invalid count");
        }
        sections.push(Section { claimed: start, size, count, slot: index * 12, start });
    }
    let widths = check_strides(&sections, version)?;
    validate_tables(data, &sections, &BTreeMap::new(), &widths)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift generator for fixtures.
    fn next(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    fn below(state: &mut u64, n: u64) -> u64 {
        next(state) % n
    }

    /// Builds a small, internally consistent schema-39 metadata file in clear form.
    ///
    /// Counts are distinct and every cross-table total is satisfied, so the
    /// layout is unambiguous, as in real files.
    fn synthetic_clear() -> Vec<u8> {
        // Counts per table, in NAMES order. All stay below 256 so index widths are 1.
        // Distinct sizes keep the layout search unambiguous, as in real files.
        // Constraints: counts[0] == counts[1] + 1, counts[20] == counts[21],
        // counts[25] == 1, counts[27] == 1, and the totals wired below.
        let counts: [u64; 31] = [
            2, 1, 16, 3, 2, 5, 4, 3, 6, 2, 7, 9, 2, 3, 1, 2, 4, 5, 6, 3, 5, 5, 6, 7, 2, 1, 1, 1, 5, 6, 7,
        ];
        // Sizes follow the schema strides at width 1. Index 2 (strings), 24 (attribute
        // data) and 1 (literal data) are free-form byte tables.
        let st = stride_table(1, 1, 1, 1);
        let sizes: Vec<u64> = (0..31)
            .map(|i| match i {
                1 => 8,
                2 => 18,
                24 => 2,
                29 => counts[29] * 4,
                _ => st.get(&i).copied().unwrap_or(0) * counts[i],
            })
            .collect();
        let mut bodies: Vec<Vec<u8>> = sizes.iter().map(|&s| vec![0u8; s as usize]).collect();

        // Literal offsets: [0, 3]; literal data: 8 bytes with a NUL-leading probe.
        bodies[0][0..4].copy_from_slice(&0u32.to_le_bytes());
        bodies[0][4..8].copy_from_slice(&3u32.to_le_bytes());
        bodies[1][2..5].copy_from_slice(b"ABC");
        bodies[2][..].copy_from_slice(b"\0Type\0Image\0Asm\0\0\0");
        // Probes for encrypted tables: token at fixed offsets, or 0 / 0x20000001.
        bodies[4][16..20].copy_from_slice(&0x1700_0001u32.to_le_bytes());
        bodies[5][12..16].copy_from_slice(&0x0600_0001u32.to_le_bytes());
        bodies[11][5..9].copy_from_slice(&0x0400_0001u32.to_le_bytes());
        bodies[21][4..8].copy_from_slice(&0x2000_0001u32.to_le_bytes());

        // Type definitions: member counts at stride-24 must sum to the member tables.
        // Order: methods(5), nested(4), fields(11), events(3), generic params(15),
        // vtable(17), interfaces(16), interface offsets(18).
        let member_totals = [counts[5], counts[4], counts[11], counts[3], counts[15], counts[17], counts[16], counts[18]];
        let stride19 = st[&19] as usize;
        for (k, &total) in member_totals.iter().enumerate() {
            // One record holds all members, so the per-record counts equal the totals.
            let at = stride19 - 24 + 2 * k;
            bodies[19][at..at + 2].copy_from_slice(&(total as u16).to_le_bytes());
        }

        // Images: type count (+9), export count (+14), attribute count (+30) per record.
        bodies[20][9..13].copy_from_slice(&(counts[19] as u32).to_le_bytes());
        bodies[20][14..18].copy_from_slice(&(counts[30] as u32).to_le_bytes());
        bodies[20][30..34].copy_from_slice(&0u32.to_le_bytes());

        // Attribute ranges: one range starting at 0, covering the attribute bytes.
        bodies[25][4..8].copy_from_slice(&0u32.to_le_bytes());

        // Virtual-call ranges: one range (start 0, length 1) covering one parameter type.
        bodies[27][4..8].copy_from_slice(&1i32.to_le_bytes());

        let mut header = vec![0u8; HEADER_SIZE];
        header[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        header[4..8].copy_from_slice(&39u32.to_le_bytes());
        let mut body = Vec::new();
        let mut position = HEADER_SIZE as u64;
        for index in 0..31 {
            let alignment = if index == 8 { 8 } else { 4 };
            let pad = (alignment - position % alignment) % alignment;
            body.extend(std::iter::repeat_n(0u8, pad as usize));
            position += pad;
            let entry = 8 + index * 12;
            header[entry..entry + 4].copy_from_slice(&(position as u32).to_le_bytes());
            header[entry + 4..entry + 8].copy_from_slice(&(sizes[index] as u32).to_le_bytes());
            header[entry + 8..entry + 12].copy_from_slice(&(counts[index] as u32).to_le_bytes());
            body.extend_from_slice(&bodies[index]);
            position += sizes[index];
        }
        header.extend(body);
        header
    }

    /// Independent fixture encoder: shuffles header triples and changes every key.
    fn mangle(clear: &[u8], seed: u64, order: [usize; 3], offset_keys: bool, header_sign: i64) -> (Vec<u8>, u64, u8) {
        let mut rng = seed | 1;
        let sections: Vec<(u64, u64, u64)> = (0..31)
            .map(|i| {
                let e = 8 + i as u64 * 12;
                (
                    read_u32(clear, e).unwrap() as u64,
                    read_u32(clear, e + 4).unwrap() as u64,
                    read_u32(clear, e + 8).unwrap() as u64,
                )
            })
            .collect();

        let decoy_count = 5 + below(&mut rng, 23) as usize;
        let header_length = 12 * (31 + decoy_count) as u64;
        let shift = header_length - HEADER_SIZE as u64;
        let body_end = clear.len() as u64 + shift;
        let mut output = vec![0u8; body_end as usize + 256];
        output[header_length as usize..body_end as usize].copy_from_slice(&clear[HEADER_SIZE..]);
        let addend = below(&mut rng, 256) as i64;

        let mut triples: Vec<[u64; 3]> = Vec::new();
        for (index, &(start, size, count)) in sections.iter().enumerate() {
            let actual = start + shift;
            let magnitude = (4 + below(&mut rng, 13)) as i64 * 4;
            let delta = if below(&mut rng, 2) == 0 { -magnitude } else { magnitude };
            let claimed = (actual as i64 - delta) as u64;
            let mut triple = [0u64; 3];
            triple[order[0]] = claimed;
            triple[order[1]] = size;
            triple[order[2]] = count;
            triples.push(triple);

            if ENCRYPTED.contains(&index) {
                let component = if offset_keys { actual } else { size } as i64;
                let sign = if below(&mut rng, 2) == 0 { -1 } else { 1 };
                let key = (sign * (component + addend)).rem_euclid(256) as usize;
                let payload = &clear[start as usize..(start + size) as usize];
                for (p, &value) in payload.iter().enumerate() {
                    output[actual as usize + p] = value ^ (((key + p) & 255) as u8);
                }
            }
        }
        let room = output.len() as u64;
        for _ in 0..decoy_count {
            triples.push([0; 3].map(|_| room + 1 + below(&mut rng, 0x7FFF_FFFF - room - 1)));
        }
        for i in (1..triples.len()).rev() {
            let j = below(&mut rng, i as u64 + 1) as usize;
            triples.swap(i, j);
        }

        let header_key = below(&mut rng, 256) as i64;
        let header: Vec<u8> = triples
            .iter()
            .flatten()
            .flat_map(|&v| (v as u32).to_le_bytes())
            .collect();
        for (position, &value) in header.iter().enumerate() {
            let key = (header_key + header_sign * position as i64).rem_euclid(256) as u8;
            output[position] = value ^ key;
        }
        (output, header_length, header_key as u8)
    }

    #[test]
    fn constants_are_consistent() {
        assert_eq!(NAMES.len(), 31);
        assert_eq!(HEADER_SIZE, 380);
        assert_eq!(NAMES[24], "AttributeData");
        assert_eq!(NAMES[30], "ExportedTypeDefinitions");
    }

    #[test]
    fn synthetic_standard_file_validates() {
        let clear = synthetic_clear();
        let validation = validate_standard(&clear, 39).expect("fixture must validate");
        assert_eq!(validation.type_definitions, 3);
        assert_eq!(validation.string_literals, 1);
    }

    #[test]
    fn every_header_field_permutation_with_new_keys_and_deltas() {
        let clear = synthetic_clear();
        for (index, order) in PERMUTATIONS.iter().copied().enumerate() {
            let header_sign = if index % 3 == 2 { -1 } else { 1 };
            let (encrypted, header_length, header_key) =
                mangle(&clear, 8019 + index as u64, order, index % 2 == 1, header_sign);
            let rebuilt = normalize(&encrypted, 39, None)
                .unwrap_or_else(|e| panic!("order {order:?}: {e}"));
            assert_eq!(rebuilt.bytes, clear, "order {order:?}");
            assert_eq!(rebuilt.evidence.header_length, header_length);
            assert_eq!(rebuilt.evidence.header_xor_key, header_key);
            assert_eq!(rebuilt.evidence.triple_order, order);
        }
    }

    #[test]
    fn malformed_header_is_rejected() {
        let junk = b"malformed header".repeat(256);
        assert!(normalize(&junk, 39, None).is_err());
    }

    #[test]
    fn standard_metadata_accepts_zero_offsets_for_empty_tables() {
        let mut plain = synthetic_clear();
        for index in 0..31 {
            let entry = 8 + index * 12;
            let size = read_u32(&plain, entry as u64 + 4).unwrap();
            let count = read_u32(&plain, entry as u64 + 8).unwrap();
            if size == 0 && count == 0 {
                plain[entry..entry + 4].copy_from_slice(&0u32.to_le_bytes());
            }
        }
        let result = validate_standard(&plain, 39).unwrap();
        assert!(result.type_definitions > 0);
        assert!(result.methods > 0);
    }

    #[test]
    fn truncated_input_is_rejected() {
        let clear = synthetic_clear();
        let (encrypted, _, _) = mangle(&clear, 441, [2, 0, 1], false, 1);
        assert!(normalize(&encrypted[..encrypted.len() / 2], 39, None).is_err());
    }

    #[test]
    fn incorrect_type_member_total_is_rejected() {
        let mut altered = synthetic_clear();
        let start = read_u32(&altered, 8 + 19 * 12).unwrap() as usize;
        altered[start + 48] ^= 1;

        // The check that matters: a standard file with a wrong member total is refused
        // with the member-count error, not accepted.
        let error = validate_standard(&altered, 39).unwrap_err();
        assert!(error.0.contains("member counts"), "unexpected error: {error}");

        // A mangled copy of the same corrupted file must also be refused. The error
        // comes from header recovery, not the member check, so only rejection is asserted.
        let (encrypted, _, _) = mangle(&altered, 671, [1, 2, 0], false, 1);
        assert!(normalize(&encrypted, 39, None).is_err());
    }

    #[test]
    fn ambiguous_unbounded_layout_is_rejected() {
        let clear = synthetic_clear();
        let mut candidates = Vec::new();
        for index in 0..28 {
            let e = 8 + index * 12;
            candidates.push(Section {
                claimed: read_u32(&clear, e as u64).unwrap() as u64 - 16,
                size: read_u32(&clear, e as u64 + 4).unwrap() as u64,
                count: read_u32(&clear, e as u64 + 8).unwrap() as u64,
                slot: index * 12,
                start: 0,
            });
        }
        let tail_start = read_u32(&clear, 8 + 28 * 12).unwrap() as u64;
        for index in 0..300 {
            candidates.push(Section {
                claimed: tail_start - 16,
                size: 0,
                count: 0,
                slot: (index + 1000) * 12,
                start: 0,
            });
        }
        let error = find_layouts(clear.len() as u64, HEADER_SIZE as u64, &candidates).unwrap_err();
        assert!(error.0.contains("ambiguous"), "unexpected error: {error}");
    }

    /// F1: this input passes the key-stream pattern test at every 12-byte-aligned length,
    /// so the unbounded search ran 512 key attempts at each of about 1330 lengths. The
    /// budget must stop it with an error. The budget is injected, so the test stays fast.
    #[test]
    fn header_search_stops_at_work_budget() {
        let data: Vec<u8> = (0..16388usize).map(|i| i as u8).collect();
        let error = find_headers_within(&data, 1 << 20).unwrap_err();
        assert!(error.0.contains("work budget"), "unexpected error: {error}");
    }

    #[test]
    fn header_search_without_header_is_empty_not_error() {
        let junk = vec![0x5Au8; 4096];
        assert!(find_headers(&junk).unwrap().is_empty());
    }

    /// F2: 40 identical candidates fit the first four tables, giving about 2.3 million
    /// partial matches (40*39*38*37 leaves). Index 4 needs size == count*20, so none
    /// completes. The node budget must stop the walk with an error.
    #[test]
    fn layout_walk_stops_at_node_budget() {
        let header_length = HEADER_SIZE as u64;
        let candidates: Vec<Section> = (0..40)
            .map(|i| Section {
                claimed: header_length - 32,
                size: 4,
                count: 1,
                slot: i * 12,
                start: 0,
            })
            .collect();
        let error = find_layouts(1 << 20, header_length, &candidates).unwrap_err();
        assert!(error.0.contains("node budget"), "unexpected error: {error}");
    }

    /// F7: a section that does not fit the rebuilt image is an error, not a panic.
    #[test]
    fn place_section_rejects_out_of_range_slots() {
        let mut image = vec![0u8; 16];
        assert!(place_section(&mut image, 12, 8, &[1; 8]).is_err());
        assert!(place_section(&mut image, u64::MAX - 2, 8, &[1; 8]).is_err());
        assert!(place_section(&mut image, 4, 4, &[1; 3]).is_err());
        assert_eq!(image, vec![0u8; 16]);
        place_section(&mut image, 8, 4, &[7; 4]).unwrap();
        assert_eq!(&image[8..12], &[7; 4]);
    }
}

