//! Port of `MetadataBootstrap/MetadataNormalizer.cs`, the in-process metadata
//! normalizer the managed bootstrap runs at game start (`Decode` and every
//! function it calls). This is the runtime algorithm; the crate root keeps the
//! port of the offline Python tool (`normalize_metadata.py`) for `xtask`.
//!
//! Integer types follow the C#: `U32` reads are `uint`, section fields are
//! `int`, and comparisons between them happen in `long`, so the bounds and
//! messages are the original's. Failures are [`NetError`]s with the
//! `InvalidDataException` messages the C# throws.
//!
//! Pure functions over bytes; the caller does the file I/O. No `unsafe`.

use crate::native_decoder::{NativeDecoder, NativeHeader, NativeSection};
use crate::net::{invalid, NetError, NetResult};
use crate::netjson::Value;
use crate::sha256;

pub const MAGIC: u32 = 0xFAB1_1BAF;
pub const HEADER_SIZE: i32 = 8 + 12 * 31;
/// `MaxUnversionedPlayerSize`: the largest UnityPlayer.dll the UTF-16 scan reads.
pub const MAX_UNVERSIONED_PLAYER_SIZE: i64 = 64 * 1024 * 1024;

pub const NAMES: [&str; 31] = crate::NAMES;
const ENCRYPTED: [usize; 7] = [0, 1, 2, 4, 5, 11, 21];
const FIXED_STRIDES: [i32; 31] = [
    4, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 16, 4, 0, 4, 0, 0, 0, 68, 0, 4, 0, 8, 0, 8, 0, 0, 4,
];
/// `(Offset, Size, Count)` word positions of a header triple, in trial order.
const ORDERS: [(i32, i32, i32); 6] = [(0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)];
const CHECKS: [&str; 7] = [
    "all schema strides",
    "all literal offsets",
    "all type member totals",
    "image table totals",
    "attribute range coverage",
    "virtual-call range coverage",
    "all type/image/method/field name indices",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Section {
    claimed: i32,
    size: i32,
    count: i32,
    slot: i32,
    start: i32,
}

struct Widths {
    ty: i32,
    type_definition: i32,
    generic_container: i32,
    parameter: i32,
    strides: [i32; 31],
}

struct KeyFamily {
    use_size: bool,
    addend: i32,
    keys: [i32; 31],
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn hex(value: i32) -> String {
    format!("0x{value:x}")
}

/// `Hash(bytes)`: lowercase SHA-256.
pub fn hash(bytes: &[u8]) -> String {
    sha256::hex(bytes)
}

/// `Xor(input, output, key, direction)`.
fn xor(input: &[u8], output: &mut [u8], mut key: i32, direction: i32) {
    for (o, i) in output.iter_mut().zip(input) {
        *o = i ^ key as u8;
        key = key.wrapping_add(direction);
    }
}

// ---------------------------------------------------------------------------
// GetSchema / ReadEmbeddedVersion
// ---------------------------------------------------------------------------

/// A match of the `UnityVersion` regex:
/// `(?<![0-9])([0-9]{4}|[0-9]{1,2})\.([0-9]{1,9})\.([0-9]{1,9})([abfp])([0-9]{1,9})(?![0-9])`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionMatch {
    pub index: usize,
    pub value: String,
    pub parts: (i32, i32, i32, i32, i32),
}

fn is_digit(u: u16) -> bool {
    (u16::from(b'0')..=u16::from(b'9')).contains(&u)
}

/// The length of the maximal run of ASCII digits at `at`.
fn digit_run(text: &[u16], at: usize) -> usize {
    text[at..].iter().take_while(|&&u| is_digit(u)).count()
}

fn number(text: &[u16], from: usize, len: usize) -> i32 {
    text[from..from + len].iter().fold(0i32, |n, &u| n * 10 + i32::from(u - u16::from(b'0')))
}

/// The regex at position `p`, if it matches there. The quantifiers and
/// look-arounds make every digit group a maximal run: group 1 is 4 or 1-2
/// digits, the others 1-9.
fn match_at(text: &[u16], p: usize) -> Option<VersionMatch> {
    if p > 0 && is_digit(text[p - 1]) {
        return None;
    }
    let d1 = digit_run(text, p);
    if !(d1 == 4 || d1 == 1 || d1 == 2) {
        return None;
    }
    let mut at = p + d1;
    if text.get(at) != Some(&u16::from(b'.')) {
        return None;
    }
    at += 1;
    let d2 = digit_run(text, at);
    if !(1..=9).contains(&d2) || text.get(at + d2) != Some(&u16::from(b'.')) {
        return None;
    }
    let at3 = at + d2 + 1;
    let d3 = digit_run(text, at3);
    if !(1..=9).contains(&d3) {
        return None;
    }
    let kind_at = at3 + d3;
    let kind = match text.get(kind_at).copied().and_then(|u| char::from_u32(u32::from(u))) {
        Some(c @ ('a' | 'b' | 'f' | 'p')) => c,
        _ => return None,
    };
    let at5 = kind_at + 1;
    let d5 = digit_run(text, at5);
    if !(1..=9).contains(&d5) {
        return None;
    }
    let end = at5 + d5;
    let value: String = text[p..end].iter().map(|&u| u as u8 as char).collect();
    Some(VersionMatch {
        index: p,
        value,
        parts: (
            number(text, p, d1),
            number(text, at, d2),
            number(text, at3, d3),
            "abfp".find(kind).unwrap() as i32,
            number(text, at5, d5),
        ),
    })
}

/// `Regex.Match(text, start)` scanning forward.
fn find_match(text: &[u16], from: usize) -> Option<VersionMatch> {
    (from..text.len()).find_map(|p| match_at(text, p))
}

/// `GetSchema` when `FileVersionInfo.ProductVersion?.Trim()` is not empty:
/// the first space-separated token must be exactly a Unity version.
pub fn schema_from_product_version(product_version: &str) -> NetResult<(String, i32)> {
    let token = product_version.split(' ').next().unwrap_or("");
    let units: Vec<u16> = token.encode_utf16().collect();
    match find_match(&units, 0) {
        Some(m) if m.value.len() == units.len() => schema_of(m),
        _ => invalid("UnityPlayer.dll has an unrecognized PE product version."),
    }
}

/// `ReadEmbeddedVersion` on the player's bytes (the caller has checked the
/// size limit): decodes them as UTF-16 LE and requires every match to equal
/// the first, then applies `GetSchema`'s rules.
pub fn schema_from_embedded(player: &[u8]) -> NetResult<(String, i32)> {
    // `Encoding.Unicode.GetString`: invalid units become U+FFFD, a trailing
    // odd byte one more U+FFFD. Neither is an ASCII character, so matching
    // over the raw units is the same.
    let first = embedded_match(player)?;
    match first {
        Some(m) => schema_of(m),
        None => invalid("Cannot read a Unity product version from UnityPlayer.dll."),
    }
}

/// The match `ReadEmbeddedVersion` returns: the first version in the UTF-16
/// text, rejecting a second, different one.
fn embedded_match(player: &[u8]) -> NetResult<Option<VersionMatch>> {
    let mut units: Vec<u16> = player.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    if player.len() % 2 == 1 {
        units.push(0xFFFD);
    }
    let first = find_match(&units, 0);
    if let Some(m) = &first {
        let mut next = m.index + m.value.len();
        while let Some(other) = find_match(&units, next) {
            if other.value != m.value {
                return invalid("UnityPlayer.dll has no PE product version and contains multiple embedded versions.");
            }
            next = other.index + other.value.len();
        }
    }
    Ok(first)
}

/// `GetSchema(playerPath)` given the trimmed `ProductVersion` and a reader for
/// the player's bytes (`ReadEmbeddedVersion`'s `File.OpenRead`, size check and
/// read; used only when the product version is empty).
pub fn get_schema(
    product_version: Option<&str>,
    read_player: &mut dyn FnMut() -> NetResult<Vec<u8>>,
) -> NetResult<(String, i32)> {
    let _frame = crate::frames::enter(crate::frames::GET_SCHEMA);
    let product = product_version.map(|p| p.trim_matches(char::is_whitespace)).unwrap_or("");
    if product.is_empty() {
        let first = {
            let _frame = crate::frames::enter(crate::frames::READ_EMBEDDED_VERSION);
            embedded_match(&read_player()?)?
        };
        match first {
            Some(m) => schema_of(m),
            None => invalid("Cannot read a Unity product version from UnityPlayer.dll."),
        }
    } else {
        schema_from_product_version(product)
    }
}

fn schema_of(m: VersionMatch) -> NetResult<(String, i32)> {
    let v = m.parts;
    if v < (6000, 3, 0, 0, 5) {
        return invalid("This normalizer requires metadata schema 38 or 39.");
    }
    if v >= (6000, 5, 0, 0, 3) {
        return invalid("This Unity release uses a newer metadata schema.");
    }
    Ok((m.value, if v < (6000, 3, 0, 1, 1) { 38 } else { 39 }))
}

// ---------------------------------------------------------------------------
// ValidateStandard
// ---------------------------------------------------------------------------

/// `ValidateStandard(raw, version)`: the `validation` evidence object.
pub fn validate_standard(raw: &[u8], version: i32) -> NetResult<Value> {
    let _frame = crate::frames::enter(crate::frames::VALIDATE_STANDARD);
    if (raw.len() as i64) < i64::from(HEADER_SIZE) || i64::from(u32_at(raw, 4)) != i64::from(version) {
        return invalid("Standard metadata header does not match the engine's schema.");
    }
    let len = raw.len() as i64;
    let mut sections = [Section { claimed: 0, size: 0, count: 0, slot: 0, start: 0 }; 31];
    for (i, section) in sections.iter_mut().enumerate() {
        let at = 8 + i * 12;
        let start = u32_at(raw, at);
        let size = u32_at(raw, at + 4);
        let count = u32_at(raw, at + 8);
        if (size != 0 && (i64::from(start) < i64::from(HEADER_SIZE) || i64::from(start) + i64::from(size) > len || count > size))
            || (size == 0 && count != 0)
        {
            return invalid(format!("Standard metadata section {} has an invalid range or count.", NAMES[i]));
        }
        let start = if size == 0 { 0 } else { start as i32 };
        *section = Section { claimed: start, size: size as i32, count: count as i32, slot: (i * 12) as i32, start };
    }
    let mut ordered: Vec<Section> = sections.iter().copied().filter(|s| s.size != 0).collect();
    ordered.sort_by_key(|s| s.start); // stable, as OrderBy
    let mut end = HEADER_SIZE;
    for section in ordered {
        if section.start < end {
            return invalid("Standard metadata sections overlap.");
        }
        end = section.start + section.size;
    }
    let widths = check_strides(&sections, version)?;
    validate_tables(raw, &sections, &vec![None; 31], &widths)
}

// ---------------------------------------------------------------------------
// Normalize
// ---------------------------------------------------------------------------

struct NativeRange<'a> {
    section: &'a NativeSection,
    start: i32,
    size: i32,
}

/// `Normalize(raw, version, native)`: the reconstructed metadata and the
/// evidence properties in the order the C# adds them.
pub fn normalize(raw: &[u8], version: i32, native: &NativeDecoder) -> NetResult<(Vec<u8>, Vec<(String, Value)>)> {
    let _frame = crate::frames::enter(crate::frames::NORMALIZE);
    let length = native.header.length;
    if length < 12 * 31 || length % 12 != 0 || i64::from(length) > raw.len() as i64 - 4 {
        return invalid("Native metadata header length is outside the expected triple table bounds.");
    }
    let l = length as usize;
    for i in 0..4 {
        if raw[l + i] != raw[l].wrapping_add(i as u8) {
            return invalid("The native header length does not lead to a rotating string literal offset.");
        }
    }

    let mut header = vec![0u8; l];
    xor(&raw[..l], &mut header, native.header.key, native.header.direction);
    // What the native code says about the tables confirms the structural
    // decoding, but is not needed for it: a compiler that writes one loop in
    // another way must not keep a game from starting whose tables all pass.
    let native_ranges = resolve_native_ranges(raw.len() as i32, &header, native);
    let mut output: Option<Vec<u8>> = None;
    let mut evidence: Option<Vec<(String, Value)>> = None;
    let mut output_confirmed = false;
    let mut last_error: Option<String> = None;
    let raw_len = raw.len() as i64;
    for order in ORDERS {
        let mut candidates = Vec::new();
        for at in (0..l).step_by(12) {
            let claimed = u32_at(&header, at + order.0 as usize * 4);
            let size = u32_at(&header, at + order.1 as usize * 4);
            let count = u32_at(&header, at + order.2 as usize * 4);
            if i64::from(claimed) < i64::from(length) - 128
                || i64::from(claimed) >= raw_len
                || count > size
                || i64::from(size) > raw_len
                || i64::from(claimed) + i64::from(size) > raw_len + 128
                || (size != 0 && (count == 0 || i64::from(count) * 256 < i64::from(size)))
            {
                continue;
            }
            candidates.push(Section { claimed: claimed as i32, size: size as i32, count: count as i32, slot: at as i32, start: 0 });
        }
        if candidates.len() < 31 {
            continue;
        }
        candidates.sort_by_key(|s| (s.claimed, s.slot));
        for sections in find_layouts(raw.len() as i32, length, &candidates)? {
            let attempt = (|| -> NetResult<(Vec<u8>, Vec<(String, Value)>, bool)> {
                let widths = check_strides(&sections, version)?;
                let family = match find_key_family(raw, &sections, &widths) {
                    Ok(family) => family,
                    Err(e) if e.is_invalid_data() => native_key_family(&sections, native_ranges.as_deref().unwrap_or(&[])).ok_or(e)?,
                    Err(e) => return Err(e),
                };
                let mut clear: Vec<Option<Vec<u8>>> = vec![None; 31];
                for index in ENCRYPTED {
                    let s = sections[index];
                    let mut decoded = vec![0u8; s.size as usize];
                    xor(&raw[s.start as usize..(s.start + s.size) as usize], &mut decoded, family.keys[index], 1);
                    clear[index] = Some(decoded);
                }
                let native_result = match &native_ranges {
                    Ok(ranges) => validate_native(raw, &sections, &clear, ranges, order.0, order.1),
                    Err(e) => Err(e.clone()),
                };
                let (native_evidence, unconfirmed) = match native_result {
                    Ok(evidence) => (evidence, None),
                    Err(e) if e.is_invalid_data() => {
                        // Without that second opinion every row has to fit.
                        validate_rows(raw, &sections, &clear, &widths)?;
                        (Vec::new(), Some(e.message))
                    }
                    Err(e) => return Err(e),
                };
                let confirmed = unconfirmed.is_none();
                let validation = validate_tables(raw, &sections, &clear, &widths)?;
                let reconstructed = reconstruct(raw, &sections, &clear, length, version);
                let trace = vec![
                    ("method".to_string(), Value::str("structural-and-native-validated")),
                    ("header_length".to_string(), Value::Int(length.into())),
                    ("header_xor_key".to_string(), Value::Int(native.header.key.into())),
                    ("header_xor_direction".to_string(), Value::Int(native.header.direction.into())),
                    (
                        "triple_order".to_string(),
                        Value::obj(vec![
                            ("offset", Value::Int(order.0.into())),
                            ("size", Value::Int(order.1.into())),
                            ("count", Value::Int(order.2.into())),
                        ]),
                    ),
                    (
                        "index_widths".to_string(),
                        Value::obj(vec![
                            ("type", Value::Int(widths.ty.into())),
                            ("type_definition", Value::Int(widths.type_definition.into())),
                            ("generic_container", Value::Int(widths.generic_container.into())),
                            ("parameter", Value::Int(widths.parameter.into())),
                        ]),
                    ),
                    (
                        "section_xor".to_string(),
                        Value::obj(vec![
                            ("component", Value::str(if family.use_size { "size" } else { "start" })),
                            ("addend", Value::Int(family.addend.into())),
                            (
                                "keys",
                                Value::Obj(
                                    ENCRYPTED
                                        .iter()
                                        .map(|&i| (NAMES[i].to_string(), Value::Int(family.keys[i].into())))
                                        .collect(),
                                ),
                            ),
                        ]),
                    ),
                    ("validation".to_string(), validation),
                    (
                        "sections".to_string(),
                        Value::Arr(
                            sections
                                .iter()
                                .enumerate()
                                .map(|(i, s)| {
                                    Value::obj(vec![
                                        ("name", Value::str(NAMES[i])),
                                        ("source_start", Value::Int(s.start.into())),
                                        ("source_claimed_offset", Value::Int(s.claimed.into())),
                                        ("source_offset_delta", Value::Int((s.start - s.claimed).into())),
                                        ("source_header_slot", Value::Int(s.slot.into())),
                                        ("size", Value::Int(s.size.into())),
                                        ("count", Value::Int(s.count.into())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "native_validation".to_string(),
                        if let Some(reason) = unconfirmed {
                            Value::obj(vec![("format", Value::Int(1)), (UNCONFIRMED, Value::Str(reason))])
                        } else { Value::obj(vec![
                            ("format", Value::Int(1)),
                            ("method", Value::str("verified-init-callgraph-and-native-decoder-dataflow")),
                            ("init_rva", Value::Str(hex(native.init_rva))),
                            ("function_rva", Value::Str(hex(native.function_rva))),
                            ("native_functions_examined", Value::Int(native.functions_examined.into())),
                            (
                                "header",
                                Value::obj(vec![
                                    ("length", Value::Int(length.into())),
                                    ("key", Value::Int(native.header.key.into())),
                                    ("direction", Value::Int(native.header.direction.into())),
                                    ("loop_rva", Value::Str(hex(native.header.loop_rva))),
                                ]),
                            ),
                            ("sections", Value::Arr(native_evidence)),
                        ]) },
                    ),
                ];
                Ok((reconstructed, trace, confirmed))
            })();
            let (reconstructed, trace, confirmed) = match attempt {
                Ok(v) => v,
                Err(e) if e.is_invalid_data() => {
                    last_error = Some(e.message);
                    continue;
                }
                Err(e) => return Err(e),
            };
            // A reconstruction the native code confirms counts more than one it does not.
            if output_confirmed && !confirmed {
                continue;
            }
            if confirmed == output_confirmed
                && let Some(previous) = &output
                && *previous != reconstructed
            {
                return invalid("Multiple distinct metadata reconstructions passed validation.");
            }
            output = Some(reconstructed);
            evidence = Some(trace);
            output_confirmed = confirmed;
        }
    }
    match (output, evidence) {
        (Some(o), Some(e)) => Ok((o, e)),
        _ => Err(NetError::invalid(format!(
            "No metadata reconstruction passed validation.{}",
            last_error.map(|m| format!(" Last rejection was {m}")).unwrap_or_default()
        ))),
    }
}

/// Property of the evidence's `native_validation` with the reason why the
/// native code did not confirm the tables, which passed all other checks.
pub const UNCONFIRMED: &str = "unconfirmed";

/// Why the native code did not confirm a reconstruction, from its evidence.
pub fn unconfirmed_reason(evidence: &[(String, Value)]) -> Option<&str> {
    let (_, Value::Obj(fields)) = evidence.iter().find(|(k, _)| k == "native_validation")? else { return None };
    fields.iter().find_map(|(k, v)| match v {
        Value::Str(reason) if k == UNCONFIRMED => Some(reason.as_str()),
        _ => None,
    })
}

/// Longest header [`normalize_without_native`] looks for.
const MAX_GUESSED_HEADER: usize = 4096;

/// [`normalize`] for a game whose decoder is not recognized in the native code
/// at all: the header's length, key and direction are found by trying them.
/// The tables have to pass the same checks, and only one result may.
pub fn normalize_without_native(raw: &[u8], version: i32, reason: &str) -> NetResult<(Vec<u8>, Vec<(String, Value)>)> {
    let mut found: Option<(Vec<u8>, Vec<(String, Value)>)> = None;
    for length in (12 * 31..=MAX_GUESSED_HEADER.min(raw.len().saturating_sub(4))).step_by(12) {
        if (0..4).any(|i| raw[length + i] != raw[length].wrapping_add(i as u8)) {
            continue;
        }
        for direction in [1, -1] {
            for key in 0..256 {
                let header = NativeHeader { length: length as i32, key, direction, loop_rva: 0 };
                let guess = NativeDecoder { header, sections: Vec::new(), function_rva: 0, init_rva: 0, functions_examined: 0 };
                let (output, mut evidence) = match normalize(raw, version, &guess) {
                    Ok(v) => v,
                    Err(e) if e.is_invalid_data() => continue,
                    Err(e) => return Err(e),
                };
                if let Some((previous, _)) = &found
                    && *previous != output
                {
                    return invalid("Multiple distinct metadata reconstructions passed validation.");
                }
                if let Some((_, value)) = evidence.iter_mut().find(|(k, _)| k == "native_validation") {
                    *value = Value::obj(vec![("format", Value::Int(1)), (UNCONFIRMED, Value::str(reason))]);
                }
                found = Some((output, evidence));
            }
        }
    }
    found.ok_or_else(|| NetError::invalid(reason.to_string()))
}

fn find_layouts(file_size: i32, header_length: i32, candidates: &[Section]) -> NetResult<Vec<[Section; 31]>> {
    let _frame = crate::frames::enter(crate::frames::FIND_LAYOUTS);
    struct Walker<'a> {
        file_size: i32,
        header_length: i32,
        candidates: &'a [Section],
        layouts: Vec<[Section; 31]>,
        sections: [Section; 31],
        used: Vec<bool>,
        visited: u32,
    }
    impl Walker<'_> {
        fn walk(&mut self, index: usize, position: i32) -> NetResult<()> {
            let _frame = crate::frames::enter(crate::frames::WALK);
            self.visited += 1;
            if self.visited > 100_000 || self.layouts.len() >= 256 {
                return invalid("Metadata layout exceeds its ambiguity bound.");
            }
            if index == 31 {
                self.layouts.push(self.sections);
                return Ok(());
            }
            let alignment: i64 = if index == 8 { 8 } else { 4 };
            let canonical = i64::from(position) + i64::from(HEADER_SIZE) - i64::from(self.header_length);
            let aligned = i64::from(position) + ((-canonical) & (alignment - 1));
            if aligned > i64::from(self.file_size) {
                return Ok(());
            }
            let position = aligned as i32;
            for k in 0..self.candidates.len() {
                let section = self.candidates[k];
                let delta = (i64::from(position) - i64::from(section.claimed)).abs();
                let slot = (section.slot / 12) as usize;
                if !(16..=64).contains(&delta)
                    || self.used[slot]
                    || i64::from(position) + i64::from(section.size) > i64::from(self.file_size)
                {
                    continue;
                }
                if index < 26 && section.count == 0 {
                    continue;
                }
                let fixed = FIXED_STRIDES[index];
                if fixed != 0 && i64::from(section.size) != i64::from(section.count) * i64::from(fixed) {
                    continue;
                }
                self.sections[index] = Section { start: position, ..section };
                self.used[slot] = true;
                let next = position + section.size;
                let r = self.walk(index + 1, next);
                self.used[slot] = false;
                r?;
            }
            Ok(())
        }
    }
    let mut w = Walker {
        file_size,
        header_length,
        candidates,
        layouts: Vec::new(),
        sections: [Section { claimed: 0, size: 0, count: 0, slot: 0, start: 0 }; 31],
        used: vec![false; (header_length / 12) as usize],
        visited: 0,
    };
    w.walk(0, header_length)?;
    Ok(w.layouts)
}

fn index_width(count: i32) -> i32 {
    if count <= 255 {
        1
    } else if count <= 65535 {
        2
    } else {
        4
    }
}

fn check_strides(sections: &[Section; 31], version: i32) -> NetResult<Widths> {
    let _frame = crate::frames::enter(crate::frames::CHECK_STRIDES);
    let td = index_width(sections[19].count);
    let gc = index_width(sections[14].count);
    let parameter = if version >= 39 { index_width(sections[10].count) } else { 4 };
    let mut result: Option<Widths> = None;
    for ty in [1, 2, 4] {
        let strides: [i32; 31] = [
            4, 0, 0, 20 + ty, 20, 20 + td + ty + parameter + gc, parameter + ty + 4, 8 + ty, 1, 8 + ty, 8 + ty,
            8 + ty, 12 + gc, ty, 16, 4, ty, 4, 4 + ty, 68 + 3 * ty + gc, 32 + 2 * td, 68, ty + 4, 4, 0, 8, ty, 8,
            4 + ty, 0, 4,
        ];
        if strides
            .iter()
            .enumerate()
            .any(|(i, &stride)| stride != 0 && i64::from(sections[i].size) != i64::from(sections[i].count) * i64::from(stride))
        {
            continue;
        }
        if result.is_some() {
            return invalid("Variable-width metadata schema is ambiguous.");
        }
        result = Some(Widths { ty, type_definition: td, generic_container: gc, parameter, strides });
    }
    result.ok_or_else(|| NetError::invalid("No variable-width metadata schema matches all table strides."))
}

fn find_key_family(raw: &[u8], sections: &[Section; 31], widths: &Widths) -> NetResult<KeyFamily> {
    let literal_key = i32::from(raw[sections[0].start as usize]);
    let mut result: Option<KeyFamily> = None;
    let mut probe = [0u8; 64];
    for use_size in [true, false] {
        for literal_sign in [1i32, -1] {
            let component = |s: &Section| if use_size { s.size } else { s.start };
            let addend = (literal_sign * literal_key - component(&sections[0])) & 255;
            let mut keys = [0i32; 31];
            let mut matches = true;
            for index in ENCRYPTED {
                let s = sections[index];
                let n = (s.size as usize).min(probe.len());
                let encrypted = &raw[s.start as usize..s.start as usize + n];
                let key = (component(&s).wrapping_add(addend)) & 255;
                xor(encrypted, &mut probe[..n], key, 1);
                let positive = valid_probe(index, &probe[..n], widths);
                let negative_key = key.wrapping_neg() & 255;
                xor(encrypted, &mut probe[..n], negative_key, 1);
                let negative = valid_probe(index, &probe[..n], widths);
                if (!positive && !negative) || (positive && negative && key != negative_key) {
                    matches = false;
                    break;
                }
                keys[index] = if positive { key } else { negative_key };
            }
            if !matches {
                continue;
            }
            if let Some(previous) = &result
                && previous.keys != keys
            {
                return invalid("Section-key family remains ambiguous.");
            }
            result = Some(KeyFamily { use_size, addend, keys });
        }
    }
    result.ok_or_else(|| NetError::invalid("No common rotating section-key family passed all seven probes."))
}

/// The keys the native code gives, where the tables' own do not follow one rule.
fn native_key_family(sections: &[Section; 31], ranges: &[NativeRange<'_>]) -> Option<KeyFamily> {
    let mut keys = [0i32; 31];
    for index in ENCRYPTED {
        let s = sections[index];
        let range = ranges.iter().find(|r| r.start == s.start && r.size == s.size)?;
        let key = range.section.size_coefficient.wrapping_mul(i64::from(s.size)).wrapping_add(range.section.constant);
        keys[index] = i32::from(key as u8);
    }
    Some(KeyFamily { use_size: true, addend: 0, keys })
}

/// Every row of the encrypted tables, for a reconstruction the native code does
/// not confirm: the tokens' kinds, names and literals that are text.
/// A key that is wrong, or that turns another way further on, fails here.
fn validate_rows(raw: &[u8], sections: &[Section; 31], clear: &[Option<Vec<u8>>], widths: &Widths) -> NetResult<()> {
    let method_token = 8 + widths.type_definition + widths.ty + widths.parameter + widths.generic_container;
    for (index, at, kind) in [(4, 16, 0x17), (5, method_token, 0x06), (11, 4 + widths.ty, 0x04), (21, 4, 0x20)] {
        let rows = table(raw, sections, clear, index);
        let stride = widths.strides[index] as usize;
        let fits = |row: &[u8]| row.get(at as usize + 3) == Some(&kind);
        if stride == 0 || !rows.chunks_exact(stride).all(fits) {
            return invalid(format!("{} contains a row with a foreign token.", NAMES[index]));
        }
    }
    // (the public key tokens of assemblies are among the names: a hundred bytes
    // in five million. A wrong key makes an eighth of all bytes control characters)
    let names = table(raw, sections, clear, 2);
    if names.iter().filter(|&&v| (v != 0 && v < 32) || v == 127).count() * 100 > names.len() {
        return invalid(format!("{} is not text.", NAMES[2]));
    }
    let (offsets, data) = (table(raw, sections, clear, 0), table(raw, sections, clear, 1));
    let (mut total, mut broken) = (0usize, 0usize);
    for at in (0..offsets.len().saturating_sub(4)).step_by(4) {
        let literal = data.get(u32_at(offsets, at) as usize..u32_at(offsets, at + 4) as usize);
        total += 1;
        broken += usize::from(literal.is_none_or(|l| std::str::from_utf8(l).is_err()));
    }
    // (a literal may hold half of a surrogate pair, which is no UTF-8)
    if broken * 100 > total {
        return invalid(format!("{} is not text.", NAMES[1]));
    }
    Ok(())
}

fn matches_word(data: &[u8], at: i32, expected: u32) -> bool {
    i64::from(at) <= data.len() as i64 - 4 && u32_at(data, at as usize) == expected
}

fn valid_probe(index: usize, probe: &[u8], widths: &Widths) -> bool {
    match index {
        0 => matches_word(probe, 0, 0),
        1 => probe.len() >= 2 && probe[0] == 0 && probe[1] == 0,
        2 => probe.iter().all(|&v| v == 0 || (v >= 32 && v != 127)) && probe.contains(&0),
        4 => matches_word(probe, 16, 0x1700_0001),
        5 => matches_word(
            probe,
            8 + widths.type_definition + widths.ty + widths.parameter + widths.generic_container,
            0x0600_0001,
        ),
        11 => matches_word(probe, 4 + widths.ty, 0x0400_0001),
        21 => matches_word(probe, 0, 0) && matches_word(probe, 4, 0x2000_0001),
        _ => unreachable!("Unknown metadata probe."),
    }
}

fn table<'a>(raw: &'a [u8], sections: &[Section; 31], clear: &'a [Option<Vec<u8>>], index: usize) -> &'a [u8] {
    match &clear[index] {
        Some(decoded) => decoded,
        None => &raw[sections[index].start as usize..(sections[index].start + sections[index].size) as usize],
    }
}

fn validate_tables(raw: &[u8], sections: &[Section; 31], clear: &[Option<Vec<u8>>], widths: &Widths) -> NetResult<Value> {
    let _frame = crate::frames::enter(crate::frames::VALIDATE_TABLES);
    let literals = table(raw, sections, clear, 0);
    if i64::from(sections[0].count) != i64::from(sections[1].count) + 1 || !matches_word(literals, 0, 0) {
        return invalid("String literal offsets and counts do not agree with literal data.");
    }
    let mut last = 0u32;
    for at in (4..literals.len()).step_by(4) {
        let offset = u32_at(literals, at);
        if offset < last || i64::from(offset) > i64::from(sections[1].size) {
            return invalid("String literal offsets are outside literal data or out of order.");
        }
        last = offset;
    }

    let types = table(raw, sections, clear, 19);
    let stride = widths.strides[19] as usize;
    let mut sums = [0i64; 8];
    for at in (0..types.len()).step_by(stride) {
        for (field, sum) in sums.iter_mut().enumerate() {
            let o = at + stride - 24 + field * 2;
            *sum += i64::from(u16::from_le_bytes([types[o], types[o + 1]]));
        }
    }
    let members = [5, 4, 11, 3, 15, 17, 16, 18];
    for (i, &m) in members.iter().enumerate() {
        if sums[i] != i64::from(sections[m].count) {
            return invalid(format!("Type member counts disagree with {}.", NAMES[m]));
        }
    }

    let images = table(raw, sections, clear, 20);
    let td = widths.type_definition as usize;
    let (mut type_sum, mut export_sum, mut attribute_sum) = (0i64, 0i64, 0i64);
    for at in (0..images.len()).step_by(widths.strides[20] as usize) {
        type_sum += i64::from(u32_at(images, at + 8 + td));
        export_sum += i64::from(u32_at(images, at + 12 + 2 * td));
        attribute_sum += i64::from(u32_at(images, at + 28 + 2 * td));
    }
    if type_sum != i64::from(sections[19].count)
        || sections[20].count != sections[21].count
        || export_sum != i64::from(sections[30].count)
        || attribute_sum + 1 != i64::from(sections[25].count)
    {
        return invalid("Image type, export, assembly, or attribute totals do not match their tables.");
    }

    let ranges = table(raw, sections, clear, 25);
    if !matches_word(ranges, 4, 0) {
        return invalid("Custom attribute ranges must begin at zero.");
    }
    last = 0;
    for at in (4..ranges.len()).step_by(8) {
        let start = u32_at(ranges, at);
        if start < last {
            return invalid("Custom attribute ranges are out of order.");
        }
        last = start;
    }
    if i64::from(last) > i64::from(sections[24].size) || i64::from(sections[24].size) > i64::from(last) + 3 {
        return invalid("Custom attribute ranges do not tile attribute data.");
    }

    let mut next = 0i64;
    let calls = table(raw, sections, clear, 27);
    for at in (0..calls.len()).step_by(8) {
        if i64::from(u32_at(calls, at)) != next || u32_at(calls, at + 4) > i32::MAX as u32 {
            return invalid("Unresolved virtual call ranges are discontinuous.");
        }
        next += i64::from(u32_at(calls, at + 4));
    }
    if next != i64::from(sections[26].count) {
        return invalid("Unresolved virtual call ranges do not cover parameter types.");
    }

    let strings = table(raw, sections, clear, 2);
    for index in [19, 20, 5, 11] {
        let t = table(raw, sections, clear, index);
        for at in (0..t.len()).step_by(widths.strides[index] as usize) {
            let offset = u32_at(t, at) as usize;
            if offset >= strings.len() || !strings[offset..].contains(&0) {
                return invalid(format!("{} contains an invalid string index.", NAMES[index]));
            }
        }
    }

    Ok(Value::obj(vec![
        ("type_definitions", Value::Int(sections[19].count.into())),
        ("methods", Value::Int(sections[5].count.into())),
        ("fields", Value::Int(sections[11].count.into())),
        ("images", Value::Int(sections[20].count.into())),
        ("assemblies", Value::Int(sections[21].count.into())),
        ("string_literals", Value::Int(sections[1].count.into())),
        ("checks", Value::Arr(CHECKS.iter().map(|c| Value::str(c)).collect())),
    ]))
}

fn resolve_native_ranges<'a>(raw_length: i32, header: &[u8], native: &'a NativeDecoder) -> NetResult<Vec<NativeRange<'a>>> {
    let _frame = crate::frames::enter(crate::frames::RESOLVE_NATIVE_RANGES);
    let mut ranges = Vec::new();
    let limit = header.len() as i64 - 4;
    for section in &native.sections {
        if section.size_field < 0 || section.size_field > limit || section.offset_field < 0 || section.offset_field > limit {
            return invalid("Native metadata field lies outside the inferred header.");
        }
        let size = i64::from(u32_at(header, section.size_field as usize));
        let start = i64::from(u32_at(header, section.offset_field as usize)).wrapping_add(section.adjustment);
        if start < header.len() as i64 || start.wrapping_add(size) > i64::from(raw_length) {
            return invalid("An inferred native section lies outside metadata.");
        }
        ranges.push(NativeRange { section, start: start as i32, size: size as i32 });
    }
    let mut ordered: Vec<&NativeRange> = ranges.iter().filter(|r| r.size != 0).collect();
    ordered.sort_by_key(|r| r.start);
    let mut end = header.len() as i32;
    for range in ordered {
        if range.start < end {
            return invalid("Inferred native metadata sections overlap.");
        }
        end = range.start + range.size;
    }
    Ok(ranges)
}

fn validate_native(
    raw: &[u8],
    sections: &[Section; 31],
    clear: &[Option<Vec<u8>>],
    ranges: &[NativeRange<'_>],
    offset_word: i32,
    size_word: i32,
) -> NetResult<Vec<Value>> {
    let mut matched: Vec<usize> = Vec::new();
    let mut evidence = Vec::new();
    for range in ranges {
        let mut index: Option<usize> = None;
        for (i, s) in sections.iter().enumerate() {
            if s.start != range.start || s.size != range.size {
                continue;
            }
            if index.is_some() {
                return invalid("An inferred native range matches multiple metadata tables.");
            }
            index = Some(i);
        }
        let decoded = match index {
            Some(i) if clear[i].is_some() && !matched.contains(&i) => {
                matched.push(i);
                clear[i].as_deref().unwrap()
            }
            _ => return invalid("Native and structural decoders disagree on encrypted table ranges."),
        };
        let index = index.unwrap();
        let native = range.section;
        let section = sections[index];
        if i64::from(section.slot + offset_word * 4) != native.offset_field
            || i64::from(section.slot + size_word * 4) != native.size_field
        {
            return invalid("Native and structural decoders disagree on header field placement.");
        }
        let key = native.size_coefficient.wrapping_mul(i64::from(range.size)).wrapping_add(native.constant);
        let encrypted = &raw[range.start as usize..(range.start + range.size) as usize];
        for (at, &e) in encrypted.iter().enumerate() {
            if decoded[at] != e ^ (key.wrapping_add(at as i64) as u8) {
                return invalid(format!("{} bytes disagree with native decoder semantics.", NAMES[index]));
            }
        }
        evidence.push(Value::obj(vec![
            ("name", Value::str(NAMES[index])),
            ("file_offset", Value::Int(range.start.into())),
            ("byte_size", Value::Int(range.size.into())),
            ("size_field", Value::Int(native.size_field)),
            ("offset_field", Value::Int(native.offset_field)),
            ("offset_adjustment", Value::Int(native.adjustment)),
            ("xor_index_coefficient", Value::Int(1)),
            ("xor_size_coefficient", Value::Int(native.size_coefficient)),
            ("xor_constant", Value::Int(native.constant)),
            ("allocation_rva", Value::Str(hex(native.allocation_rva))),
            ("copy_rva", Value::Str(hex(native.copy_rva))),
            ("xor_rva", Value::Str(hex(native.xor_rva))),
            ("decoded_sha256", Value::Str(hash(decoded))),
        ]));
    }
    if matched.len() != ENCRYPTED.len() {
        return invalid("Native and structural decoders disagree on which metadata tables are encrypted.");
    }
    Ok(evidence)
}

fn reconstruct(raw: &[u8], sections: &[Section; 31], clear: &[Option<Vec<u8>>], header_length: i32, version: i32) -> Vec<u8> {
    let shift = HEADER_SIZE - header_length;
    let max = sections.iter().map(|s| s.start + s.size).max().unwrap_or(0);
    let mut output = vec![0u8; (max + shift) as usize];
    put(&mut output, 0, MAGIC);
    put(&mut output, 4, version as u32);
    for (index, s) in sections.iter().enumerate() {
        let start = s.start + shift;
        let at = 8 + index * 12;
        put(&mut output, at, start as u32);
        put(&mut output, at + 4, s.size as u32);
        put(&mut output, at + 8, s.count as u32);
        let t = table(raw, sections, clear, index);
        output[start as usize..start as usize + t.len()].copy_from_slice(t);
    }
    output
}

// ---------------------------------------------------------------------------
// Decode evidence
// ---------------------------------------------------------------------------

/// The evidence dictionary for already-standard metadata.
pub fn standard_evidence(validation: Value) -> Vec<(String, Value)> {
    vec![
        ("method".to_string(), Value::str("already-standard-validated")),
        ("validation".to_string(), validation),
    ]
}

/// Appends the properties `Decode` adds after the method-specific ones and
/// returns the object.
pub fn finish_evidence(
    mut evidence: Vec<(String, Value)>,
    version: i32,
    unity: &str,
    raw: &[u8],
    normalized: &[u8],
    game_sha256_lower: &str,
) -> Value {
    let mut set = |key: &str, value: Value| {
        // `evidence[key] = value`: replaces an existing entry in place.
        match evidence.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value,
            None => evidence.push((key.to_string(), value)),
        }
    };
    set("schema_version", Value::Int(1));
    set("metadata_version", Value::Int(version.into()));
    set("unity_version", Value::str(unity));
    set("input_size", Value::Int(raw.len() as i64));
    set("output_size", Value::Int(normalized.len() as i64));
    set("input_sha256", Value::Str(hash(raw)));
    set("output_sha256", Value::Str(hash(normalized)));
    set("game_sha256", Value::str(game_sha256_lower));
    Value::Obj(evidence)
}

/// `raw.Length >= 8 && U32(raw, 0) == Magic`.
pub fn is_standard(raw: &[u8]) -> bool {
    raw.len() >= 8 && u32_at(raw, 0) == MAGIC
}

#[cfg(test)]
mod tests;
