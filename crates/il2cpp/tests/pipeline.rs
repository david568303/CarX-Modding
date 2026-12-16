//! End-to-end test of the metadata side of the IL2CPP pipeline, on synthetic
//! in-memory data only.
//!
//! What it exercises, in order:
//! 1. A synthetic schema-39 standard metadata file is built, then encoded with
//!    a MFuscator-style scheme (shuffled header triples, rotating-XOR header,
//!    per-table XOR keys, decoy header entries) using a fixed seed.
//! 2. `carx_il2cpp::normalize` recovers the clear file byte-for-byte, and the
//!    evidence (header length, header key, triple order, section placement)
//!    matches what the encoder chose.
//! 3. `carx_il2cpp::validate_standard` accepts the recovered file and reports
//!    the expected counts, which must also equal the evidence's validation.
//! 4. The public `cache` API builds a descriptor for these inputs, reports a
//!    cache hit, then refuses reuse after one output byte is flipped.
//! 5. `carx_il2cpp::unity::metadata_schema_for_player` maps a UTF-16 string
//!    containing `6000.3.0f1` to schema 39.
//!
//! What this test does NOT cover:
//! - No real game files. Nothing here reads or resembles a shipped binary or
//!   a real `global-metadata.dat`; every byte is generated in this file.
//! - No native decoder inference. `infer_native_decoder` needs the x86 decoder
//!   path, which this test does not exercise. `normalize` is always called with
//!   `native = None`, so the native cross-check is not tested here.
//! - No file I/O. The cache's on-disk functions (`cache_hit_on_disk`,
//!   `publish_files`, `apply`, ...) are not called.
//! - No managed runtime. Nothing here loads an assembly or runs managed code.
//!
//! Uses only `std` and the `carx_il2cpp` public API. No `unsafe`.

#![forbid(unsafe_code)]

use carx_il2cpp::cache::{self, CacheFingerprint, InputFingerprint};
use carx_il2cpp::{normalize, validate_standard, ENCRYPTED, HEADER_SIZE, MAGIC, NAMES};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Fixture builder (copied from the private test module in src/lib.rs)
// ---------------------------------------------------------------------------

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

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]])
}

/// Record strides per table at index width `tw` (type), `td`, `gc`, `param`.
/// Copy of the private `stride_table` in src/lib.rs.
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

/// Builds a small, internally consistent schema-39 metadata file in clear form.
/// Copy of the private `synthetic_clear` in src/lib.rs.
fn synthetic_clear() -> Vec<u8> {
    let counts: [u64; 31] = [
        2, 1, 16, 3, 2, 5, 4, 3, 6, 2, 7, 9, 2, 3, 1, 2, 4, 5, 6, 3, 5, 5, 6, 7, 2, 1, 1, 1, 5, 6, 7,
    ];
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

    bodies[0][0..4].copy_from_slice(&0u32.to_le_bytes());
    bodies[0][4..8].copy_from_slice(&3u32.to_le_bytes());
    bodies[1][2..5].copy_from_slice(b"ABC");
    bodies[2][..].copy_from_slice(b"\0Type\0Image\0Asm\0\0\0");
    bodies[4][16..20].copy_from_slice(&0x1700_0001u32.to_le_bytes());
    bodies[5][12..16].copy_from_slice(&0x0600_0001u32.to_le_bytes());
    bodies[11][5..9].copy_from_slice(&0x0400_0001u32.to_le_bytes());
    bodies[21][4..8].copy_from_slice(&0x2000_0001u32.to_le_bytes());

    let member_totals = [counts[5], counts[4], counts[11], counts[3], counts[15], counts[17], counts[16], counts[18]];
    let stride19 = st[&19] as usize;
    for (k, &total) in member_totals.iter().enumerate() {
        let at = stride19 - 24 + 2 * k;
        bodies[19][at..at + 2].copy_from_slice(&(total as u16).to_le_bytes());
    }

    bodies[20][9..13].copy_from_slice(&(counts[19] as u32).to_le_bytes());
    bodies[20][14..18].copy_from_slice(&(counts[30] as u32).to_le_bytes());
    bodies[20][30..34].copy_from_slice(&0u32.to_le_bytes());
    bodies[25][4..8].copy_from_slice(&0u32.to_le_bytes());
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

/// MFuscator-style encoder, copy of the private `mangle` in src/lib.rs.
/// Returns `(encoded bytes, header length, header key)`.
fn mangle(clear: &[u8], seed: u64, order: [usize; 3], offset_keys: bool, header_sign: i64) -> (Vec<u8>, u64, u8) {
    let mut rng = seed | 1;
    let sections: Vec<(u64, u64, u64)> = (0..31)
        .map(|i| {
            let e = 8 + i * 12;
            (
                u32_at(clear, e) as u64,
                u32_at(clear, e + 4) as u64,
                u32_at(clear, e + 8) as u64,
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

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// Fixed encoder parameters for the pipeline run.
const SEED: u64 = 8019;
const ORDER: [usize; 3] = [2, 0, 1];
const OFFSET_KEYS: bool = false;
const HEADER_SIGN: i64 = 1;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn metadata_pipeline_normalizes_validates_and_caches() {
    // Step 1: clear standard file, then the encoded form with a fixed seed.
    let clear = synthetic_clear();
    let clear_validation = validate_standard(&clear, 39).expect("synthetic clear file must validate");
    assert_eq!(clear_validation.type_definitions, 3);

    let (encoded, header_length, header_key) = mangle(&clear, SEED, ORDER, OFFSET_KEYS, HEADER_SIGN);
    assert_ne!(encoded, clear, "encoding must change the bytes");
    assert!(
        validate_standard(&encoded, 39).is_err(),
        "encoded file must not pass as standard metadata"
    );

    // Step 2: normalize with no native decoder.
    let normalized = normalize(&encoded, 39, None).expect("normalize must recover the clear file");
    assert_eq!(normalized.bytes, clear, "normalized output must equal the clear file byte-for-byte");

    let ev = &normalized.evidence;
    assert_eq!(ev.metadata_version, 39);
    assert_eq!(ev.header_length, header_length, "header length");
    assert_eq!(ev.header_xor_key, header_key, "header XOR key");
    assert_eq!(ev.header_xor_direction, HEADER_SIGN, "header XOR direction");
    assert_eq!(ev.triple_order, ORDER, "triple order");
    assert_eq!(ev.widths.ty, 1, "type index width");

    assert_eq!(ev.section_xor.keys.keys().copied().collect::<Vec<_>>(), ENCRYPTED.to_vec());
    assert_eq!(ev.sections.len(), NAMES.len());
    let shift = header_length - HEADER_SIZE as u64;
    for (index, section) in ev.sections.iter().enumerate() {
        let clear_start = u32_at(&clear, 8 + index * 12) as u64;
        assert_eq!(section.name, NAMES[index]);
        assert_eq!(section.source_start, clear_start + shift, "source offset of {}", NAMES[index]);
        assert_eq!(
            section.source_offset_delta,
            section.source_start as i64 - section.source_claimed_offset as i64,
            "offset delta of {}",
            NAMES[index]
        );
        // The header is shuffled, so the slot is wherever the triple landed. Decode the
        // three u32 values there with the header key. Per the evidence's triple order, the
        // claimed offset is at position order[0], size at order[1], count at order[2].
        let slot = section.source_header_slot;
        let decode = |at: usize| -> u32 {
            let mut raw = [0u8; 4];
            for (k, byte) in raw.iter_mut().enumerate() {
                let p = at + k;
                let key = (ev.header_xor_key as i64 + HEADER_SIGN * p as i64).rem_euclid(256) as u8;
                *byte = encoded[p] ^ key;
            }
            u32::from_le_bytes(raw)
        };
        let at = |pos: usize| decode(slot + 4 * pos) as u64;
        assert_eq!(at(ORDER[0]), section.source_claimed_offset, "claimed offset in header of {}", NAMES[index]);
        assert_eq!(at(ORDER[1]), section.size, "size in header of {}", NAMES[index]);
        assert_eq!(at(ORDER[2]), section.count, "count in header of {}", NAMES[index]);
    }

    // Step 3: validate the recovered file; counts must match the evidence.
    let validation = validate_standard(&normalized.bytes, 39).expect("normalized output must validate");
    assert_eq!(validation.type_definitions, 3);
    assert_eq!(validation.methods, 5);
    assert_eq!(validation.fields, 9);
    assert_eq!(validation.images, 5);
    assert_eq!(validation.assemblies, 5);
    assert_eq!(validation.string_literals, 1);
    assert_eq!(ev.validation, validation, "evidence validation must match validate_standard");

    // Step 4: cache rule, via the public API only.
    let hash = cache::hash_hex;
    let inputs = InputFingerprint::from_hashes(
        hash(b"synthetic GameAssembly"),
        hash(b"synthetic UnityPlayer"),
        hash(&encoded),
        None,
        hash(b"synthetic decoder"),
        hash(b"synthetic disassembler"),
    );
    let descriptor = cache::publish_plan(&inputs, &inputs, &normalized.bytes).expect("publish plan must accept");
    let json = descriptor.to_json();
    assert_eq!(CacheFingerprint::from_json(&json), Some(descriptor.clone()), "descriptor must round-trip");

    assert!(
        cache::cache_hit(&inputs, Some(&json), Some(&normalized.bytes)),
        "unchanged inputs and output must be a cache hit"
    );

    // A changed input (metadata hash) must miss.
    let mut other_inputs = inputs.clone();
    other_inputs.metadata = hash(b"different encoded file");
    assert!(
        !cache::cache_hit(&other_inputs, Some(&json), Some(&normalized.bytes)),
        "changed input must not be reused"
    );

    // Flip one byte of the output. The header check still passes, so the refusal
    // must come from the output hash comparison.
    let mut flipped = normalized.bytes.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0x01;
    assert!(
        cache::validate_metadata_header(&flipped).is_ok(),
        "flip must leave the header valid, so the hash rule is what refuses reuse"
    );
    assert!(
        !cache::cache_hit(&inputs, Some(&json), Some(&flipped)),
        "a one-byte change in the output must refuse cache reuse"
    );

    // Missing descriptor or output is a miss.
    assert!(!cache::cache_hit(&inputs, None, Some(&normalized.bytes)));
    assert!(!cache::cache_hit(&inputs, Some(&json), None));
}

#[test]
fn unity_6000_3_0f1_maps_to_schema_39() {
    // Step 5: synthetic UnityPlayer-like UTF-16LE blob with a version string.
    let mut player = utf16le("UnityPlayer junk \u{0}\u{0}");
    player.extend(utf16le("Unity 6000.3.0f1 (build)"));
    player.extend(utf16le("\u{0}tail"));

    let (version, schema) =
        carx_il2cpp::unity::metadata_schema_for_player(&player).expect("6000.3.0f1 must be recognized");
    assert_eq!(version, "6000.3.0f1");
    assert_eq!(schema, 39);
}
