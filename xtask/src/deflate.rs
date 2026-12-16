//! Raw DEFLATE (RFC 1951) encoder, standard library only.
//!
//! The PowerShell packagers wrote ZIP members with .NET's
//! `CompressionLevel.Optimal`, which is zlib (or zlib-ng) at level 6. This
//! encoder follows the same strategy (hash chains over a 32 KiB window, lazy
//! matching with zlib's level-6 parameters, 16 Ki-symbol blocks, and the
//! cheapest of stored, fixed and dynamic Huffman blocks), so the output has
//! a similar size. It is not byte-identical to zlib: zlib's Huffman tree
//! construction and block heuristics are not reproduced bit for bit. Any
//! conforming inflater (including .NET's) decodes it to the same bytes.

const WINDOW: usize = 1 << 15;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
/// zlib keeps MIN_LOOKAHEAD (MAX_MATCH + MIN_MATCH + 1) bytes free in the window.
const MAX_DIST: usize = WINDOW - (MAX_MATCH + MIN_MATCH + 1);
const HASH_BITS: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
/// Level 6 configuration from zlib's `configuration_table`.
const GOOD_LENGTH: usize = 8;
const MAX_LAZY: usize = 16;
const NICE_LENGTH: usize = 128;
const MAX_CHAIN: usize = 128;
/// zlib drops length-3 matches farther than this.
const TOO_FAR: usize = 4096;
/// zlib's `lit_bufsize - 1` for the default memLevel 8.
const BLOCK_SYMBOLS: usize = (1 << 14) - 1;

const LENGTH_BASE: [u16; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
/// Order in which code-length code lengths are sent.
const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

#[derive(Clone, Copy)]
enum Sym {
    Lit(u8),
    /// (length, distance)
    Match(u16, u16),
}

fn length_code(len: usize) -> usize {
    debug_assert!((MIN_MATCH..=MAX_MATCH).contains(&len));
    if len == 258 {
        return 28;
    }
    let mut code = 0;
    while code + 1 < 28 && LENGTH_BASE[code + 1] as usize <= len {
        code += 1;
    }
    code
}

fn dist_code(dist: usize) -> usize {
    debug_assert!((1..=WINDOW).contains(&dist));
    let mut code = 0;
    while code + 1 < 30 && DIST_BASE[code + 1] as usize <= dist {
        code += 1;
    }
    code
}

struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    nbits: u32,
}

impl BitWriter {
    fn new() -> Self {
        Self { out: Vec::new(), acc: 0, nbits: 0 }
    }

    fn put(&mut self, value: u32, bits: u32) {
        debug_assert!(bits <= 32);
        if bits == 0 {
            return;
        }
        self.acc |= ((value as u64) & ((1u64 << bits) - 1)) << self.nbits;
        self.nbits += bits;
        while self.nbits >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }

    fn align(&mut self) {
        if self.nbits > 0 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.nbits = 0;
        }
    }

    fn bit_len(&self) -> u64 {
        self.out.len() as u64 * 8 + self.nbits as u64
    }

    fn finish(mut self) -> Vec<u8> {
        self.align();
        self.out
    }
}

/// Length-limited Huffman code lengths by package-merge. Symbols with zero
/// frequency get length 0. At least two symbols always receive a code.
fn code_lengths(freq: &[u32], max_bits: usize) -> Vec<u8> {
    let mut lengths = vec![0u8; freq.len()];
    let mut used: Vec<(u64, usize)> = freq.iter().enumerate().filter(|(_, f)| **f > 0).map(|(i, f)| (*f as u64, i)).collect();
    // Like zlib, force at least two codes so every tree is decodable.
    let mut filler = 0;
    while used.len() < 2 {
        while filler < freq.len() && used.iter().any(|(_, s)| *s == filler) {
            filler += 1;
        }
        if filler >= freq.len() {
            break;
        }
        used.push((1, filler));
        filler += 1;
    }
    if used.len() == 1 {
        lengths[used[0].1] = 1;
        return lengths;
    }
    used.sort();
    let n = used.len();
    // Items carry their weight and per-leaf occurrence counts.
    #[derive(Clone)]
    struct Item {
        weight: u64,
        counts: Vec<u16>,
    }
    let leaves: Vec<Item> = (0..n)
        .map(|i| {
            let mut counts = vec![0u16; n];
            counts[i] = 1;
            Item { weight: used[i].0, counts }
        })
        .collect();
    let mut list = leaves.clone();
    for _ in 1..max_bits {
        let mut packages = Vec::with_capacity(list.len() / 2);
        for pair in list.chunks_exact(2) {
            let mut counts = pair[0].counts.clone();
            for (c, o) in counts.iter_mut().zip(&pair[1].counts) {
                *c += o;
            }
            packages.push(Item { weight: pair[0].weight + pair[1].weight, counts });
        }
        // Merge leaves and packages by weight; leaves first on ties.
        let mut merged = Vec::with_capacity(leaves.len() + packages.len());
        let (mut a, mut b) = (0, 0);
        while a < leaves.len() || b < packages.len() {
            if b >= packages.len() || (a < leaves.len() && leaves[a].weight <= packages[b].weight) {
                merged.push(leaves[a].clone());
                a += 1;
            } else {
                merged.push(packages[b].clone());
                b += 1;
            }
        }
        list = merged;
    }
    let mut totals = vec![0u32; n];
    for item in list.iter().take(2 * n - 2) {
        for (t, c) in totals.iter_mut().zip(&item.counts) {
            *t += *c as u32;
        }
    }
    for (i, (_, sym)) in used.iter().enumerate() {
        lengths[*sym] = totals[i] as u8;
    }
    lengths
}

/// Canonical codes, already bit-reversed for LSB-first output.
fn canonical_codes(lengths: &[u8]) -> Vec<u32> {
    let max = lengths.iter().copied().max().unwrap_or(0) as usize;
    let mut bl_count = vec![0u32; max + 1];
    for &l in lengths {
        if l > 0 {
            bl_count[l as usize] += 1;
        }
    }
    let mut next = vec![0u32; max + 2];
    let mut code = 0u32;
    for bits in 1..=max {
        code = (code + bl_count[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|&l| {
            if l == 0 {
                return 0;
            }
            let c = next[l as usize];
            next[l as usize] += 1;
            let mut rev = 0u32;
            for i in 0..l {
                if c & (1 << i) != 0 {
                    rev |= 1 << (l - 1 - i);
                }
            }
            rev
        })
        .collect()
}

fn fixed_lengths() -> (Vec<u8>, Vec<u8>) {
    let mut lit = vec![0u8; 288];
    for (i, l) in lit.iter_mut().enumerate() {
        *l = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    (lit, vec![5u8; 30])
}

/// Run-length encoded code-length sequence: (symbol, extra value, extra bits).
fn rle_lengths(lengths: &[u8]) -> Vec<(u8, u8, u8)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lengths.len() {
        let l = lengths[i];
        let mut run = 1;
        while i + run < lengths.len() && lengths[i + run] == l {
            run += 1;
        }
        let mut left = run;
        if l == 0 {
            while left >= 11 {
                let n = left.min(138);
                out.push((18, (n - 11) as u8, 7));
                left -= n;
            }
            if left >= 3 {
                out.push((17, (left - 3) as u8, 3));
                left = 0;
            }
            for _ in 0..left {
                out.push((0, 0, 0));
            }
        } else {
            out.push((l, 0, 0));
            left -= 1;
            while left >= 3 {
                let n = left.min(6);
                out.push((16, (n - 3) as u8, 2));
                left -= n;
            }
            for _ in 0..left {
                out.push((l, 0, 0));
            }
        }
        i += run;
    }
    out
}

struct DynamicHeader {
    lit_lengths: Vec<u8>,
    dist_lengths: Vec<u8>,
    hlit: usize,
    hdist: usize,
    cl_lengths: Vec<u8>,
    hclen: usize,
    rle: Vec<(u8, u8, u8)>,
}

impl DynamicHeader {
    fn new(lit_freq: &[u32; 286], dist_freq: &[u32; 30]) -> Self {
        let lit_lengths = code_lengths(lit_freq, 15);
        let dist_lengths = code_lengths(dist_freq, 15);
        let mut hlit = 286;
        while hlit > 257 && lit_lengths[hlit - 1] == 0 {
            hlit -= 1;
        }
        let mut hdist = 30;
        while hdist > 1 && dist_lengths[hdist - 1] == 0 {
            hdist -= 1;
        }
        let mut all = lit_lengths[..hlit].to_vec();
        all.extend_from_slice(&dist_lengths[..hdist]);
        let rle = rle_lengths(&all);
        let mut cl_freq = [0u32; 19];
        for (s, _, _) in &rle {
            cl_freq[*s as usize] += 1;
        }
        let cl_lengths = code_lengths(&cl_freq, 7);
        let mut hclen = 19;
        while hclen > 4 && cl_lengths[CL_ORDER[hclen - 1]] == 0 {
            hclen -= 1;
        }
        Self { lit_lengths, dist_lengths, hlit, hdist, cl_lengths, hclen, rle }
    }

    fn header_bits(&self) -> u64 {
        let mut bits = 5 + 5 + 4 + 3 * self.hclen as u64;
        for (s, _, extra) in &self.rle {
            bits += self.cl_lengths[*s as usize] as u64 + *extra as u64;
        }
        bits
    }

    fn write(&self, w: &mut BitWriter) {
        w.put((self.hlit - 257) as u32, 5);
        w.put((self.hdist - 1) as u32, 5);
        w.put((self.hclen - 4) as u32, 4);
        for &idx in CL_ORDER.iter().take(self.hclen) {
            w.put(self.cl_lengths[idx] as u32, 3);
        }
        let codes = canonical_codes(&self.cl_lengths);
        for (s, value, extra) in &self.rle {
            w.put(codes[*s as usize], self.cl_lengths[*s as usize] as u32);
            w.put(*value as u32, *extra as u32);
        }
    }
}

fn symbols_bits(symbols: &[Sym], lit: &[u8], dist: &[u8]) -> u64 {
    let mut bits = lit[256] as u64;
    for s in symbols {
        match *s {
            Sym::Lit(b) => bits += lit[b as usize] as u64,
            Sym::Match(len, d) => {
                let lc = length_code(len as usize);
                let dc = dist_code(d as usize);
                bits += lit[257 + lc] as u64 + LENGTH_EXTRA[lc] as u64 + dist[dc] as u64 + DIST_EXTRA[dc] as u64;
            }
        }
    }
    bits
}

fn write_symbols(w: &mut BitWriter, symbols: &[Sym], lit: &[u8], dist: &[u8]) {
    let lit_codes = canonical_codes(lit);
    let dist_codes = canonical_codes(dist);
    for s in symbols {
        match *s {
            Sym::Lit(b) => w.put(lit_codes[b as usize], lit[b as usize] as u32),
            Sym::Match(len, d) => {
                let lc = length_code(len as usize);
                w.put(lit_codes[257 + lc], lit[257 + lc] as u32);
                w.put((len - LENGTH_BASE[lc]) as u32, LENGTH_EXTRA[lc] as u32);
                let dc = dist_code(d as usize);
                w.put(dist_codes[dc], dist[dc] as u32);
                w.put((d - DIST_BASE[dc]) as u32, DIST_EXTRA[dc] as u32);
            }
        }
    }
    w.put(lit_codes[256], lit[256] as u32);
}

fn write_stored(w: &mut BitWriter, raw: &[u8], last: bool) {
    let mut chunks: Vec<&[u8]> = raw.chunks(65535).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let count = chunks.len();
    for (i, chunk) in chunks.into_iter().enumerate() {
        let final_chunk = last && i + 1 == count;
        w.put(final_chunk as u32, 1);
        w.put(0, 2);
        w.align();
        let len = chunk.len() as u16;
        w.put(len as u32, 16);
        w.put(!len as u32, 16);
        w.out.extend_from_slice(chunk);
    }
}

fn flush_block(w: &mut BitWriter, symbols: &[Sym], raw: &[u8], last: bool) {
    let mut lit_freq = [0u32; 286];
    let mut dist_freq = [0u32; 30];
    lit_freq[256] = 1;
    for s in symbols {
        match *s {
            Sym::Lit(b) => lit_freq[b as usize] += 1,
            Sym::Match(len, d) => {
                lit_freq[257 + length_code(len as usize)] += 1;
                dist_freq[dist_code(d as usize)] += 1;
            }
        }
    }
    let dynamic = DynamicHeader::new(&lit_freq, &dist_freq);
    let dynamic_bits = 3 + dynamic.header_bits() + symbols_bits(symbols, &dynamic.lit_lengths, &dynamic.dist_lengths);
    let (fixed_lit, fixed_dist) = fixed_lengths();
    let fixed_bits = 3 + symbols_bits(symbols, &fixed_lit, &fixed_dist);
    let chunks = raw.len().div_ceil(65535).max(1) as u64;
    // Worst-case alignment padding per stored chunk.
    let stored_bits = chunks * (3 + 7 + 32) + raw.len() as u64 * 8;
    let _ = w.bit_len();
    if stored_bits < dynamic_bits.min(fixed_bits) {
        write_stored(w, raw, last);
    } else if fixed_bits <= dynamic_bits {
        w.put(last as u32, 1);
        w.put(1, 2);
        write_symbols(w, symbols, &fixed_lit, &fixed_dist);
    } else {
        w.put(last as u32, 1);
        w.put(2, 2);
        dynamic.write(w);
        write_symbols(w, symbols, &dynamic.lit_lengths, &dynamic.dist_lengths);
    }
}

struct Matcher<'a> {
    data: &'a [u8],
    /// Most recent position + 1 for each hash (0 = none).
    head: Vec<u32>,
    /// Previous position + 1 in the chain, indexed by position & (WINDOW - 1).
    prev: Vec<u32>,
}

impl<'a> Matcher<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, head: vec![0; HASH_SIZE], prev: vec![0; WINDOW] }
    }

    fn hash(&self, pos: usize) -> usize {
        let d = self.data;
        (((d[pos] as usize) << 10) ^ ((d[pos + 1] as usize) << 5) ^ d[pos + 2] as usize) & (HASH_SIZE - 1)
    }

    /// Insert `pos` and return the previous head for its hash (position + 1).
    fn insert(&mut self, pos: usize) -> u32 {
        if pos + MIN_MATCH > self.data.len() {
            return 0;
        }
        let h = self.hash(pos);
        let old = self.head[h];
        self.prev[pos & (WINDOW - 1)] = old;
        self.head[h] = pos as u32 + 1;
        old
    }

    /// zlib's longest_match: returns (length, start).
    fn longest(&self, pos: usize, head: u32, prev_length: usize) -> (usize, usize) {
        let data = self.data;
        let avail = data.len() - pos;
        let max_len = avail.min(MAX_MATCH);
        let nice = NICE_LENGTH.min(max_len);
        let mut chain = if prev_length >= GOOD_LENGTH { MAX_CHAIN >> 2 } else { MAX_CHAIN };
        let limit = pos.saturating_sub(MAX_DIST);
        let mut best_len = prev_length;
        let mut best_start = 0;
        let mut cand = head;
        while cand != 0 {
            let c = (cand - 1) as usize;
            if c < limit || c >= pos {
                break;
            }
            if best_len < max_len && data[c + best_len] == data[pos + best_len] && data[c] == data[pos] {
                let mut len = 0;
                while len < max_len && data[c + len] == data[pos + len] {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    best_start = c;
                    if len >= nice {
                        break;
                    }
                }
            }
            chain -= 1;
            if chain == 0 {
                break;
            }
            let next = self.prev[c & (WINDOW - 1)];
            if next == 0 || (next - 1) as usize >= c {
                break;
            }
            cand = next;
        }
        (best_len, best_start)
    }
}

/// Compress `data` into a raw DEFLATE stream. Empty input yields one empty
/// final fixed block.
pub fn deflate(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new();
    let mut m = Matcher::new(data);
    let mut symbols: Vec<Sym> = Vec::with_capacity(BLOCK_SYMBOLS + 1);
    let mut block_start = 0usize;
    let mut covered = 0usize;

    let emit = |sym: Sym, len: usize, symbols: &mut Vec<Sym>, covered: &mut usize, block_start: &mut usize, w: &mut BitWriter| {
        symbols.push(sym);
        *covered += len;
        if symbols.len() >= BLOCK_SYMBOLS {
            flush_block(w, symbols, &data[*block_start..*covered], false);
            symbols.clear();
            *block_start = *covered;
        }
    };

    let mut pos = 0usize;
    let mut match_length = MIN_MATCH - 1;
    let mut match_start = 0usize;
    let mut match_available = false;
    while pos < data.len() {
        let head = m.insert(pos);
        let prev_length = match_length;
        let prev_match = match_start;
        match_length = MIN_MATCH - 1;
        if head != 0 && prev_length < MAX_LAZY && pos - (head - 1) as usize <= MAX_DIST {
            let (len, start) = m.longest(pos, head, prev_length);
            if len > prev_length {
                match_length = len;
                match_start = start;
            }
            if match_length == MIN_MATCH && pos - match_start > TOO_FAR {
                match_length = MIN_MATCH - 1;
            }
        }
        if prev_length >= MIN_MATCH && match_length <= prev_length {
            let start = pos - 1;
            let dist = start - prev_match;
            emit(Sym::Match(prev_length as u16, dist as u16), prev_length, &mut symbols, &mut covered, &mut block_start, &mut w);
            // Insert the remaining positions of the match (pos was inserted already).
            for p in pos + 1..start + prev_length {
                m.insert(p);
            }
            match_available = false;
            match_length = MIN_MATCH - 1;
            pos = start + prev_length;
        } else if match_available {
            emit(Sym::Lit(data[pos - 1]), 1, &mut symbols, &mut covered, &mut block_start, &mut w);
            pos += 1;
        } else {
            match_available = true;
            pos += 1;
        }
    }
    if match_available {
        emit(Sym::Lit(data[pos - 1]), 1, &mut symbols, &mut covered, &mut block_start, &mut w);
    }
    debug_assert_eq!(covered, data.len());
    flush_block(&mut w, &symbols, &data[block_start..covered], true);
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use carx_inflate::inflate;

    fn roundtrip(data: &[u8]) -> usize {
        let packed = deflate(data);
        let back = inflate(&packed, data.len() + 16).expect("inflate");
        assert_eq!(back, data);
        packed.len()
    }

    fn lcg(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *seed >> 33
    }

    #[test]
    fn empty_and_tiny() {
        roundtrip(b"");
        roundtrip(b"a");
        roundtrip(b"ab");
        roundtrip(b"abc");
        roundtrip(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    }

    #[test]
    fn text_compresses() {
        let text = b"CarX Drift Racing Online 2 runtime licenses and notices\r\n".repeat(500);
        let n = roundtrip(&text);
        assert!(n < text.len() / 20, "{n}");
    }

    #[test]
    fn random_data_falls_back_to_stored_size() {
        let mut seed = 7;
        let data: Vec<u8> = (0..200_000).map(|_| lcg(&mut seed) as u8).collect();
        let n = roundtrip(&data);
        assert!(n <= data.len() + data.len() / 1000 + 64, "{n}");
    }

    #[test]
    fn mixed_structured_data() {
        let mut seed = 99;
        let mut data = Vec::new();
        for i in 0..400_000u32 {
            let r = lcg(&mut seed);
            if r % 7 == 0 {
                data.extend_from_slice(&i.to_le_bytes());
            } else if r % 5 == 0 {
                data.extend_from_slice(b"il2cpp_");
            } else {
                data.push((r % 40) as u8);
            }
        }
        roundtrip(&data);
    }

    #[test]
    fn long_runs_and_far_matches() {
        let mut data = vec![0u8; 100_000];
        data.extend((0..70_000u32).map(|i| (i % 251) as u8));
        data.extend(vec![0xffu8; 1000]);
        data.extend((0..70_000u32).map(|i| (i % 251) as u8));
        roundtrip(&data);
    }

    #[test]
    fn package_merge_limits_lengths() {
        // Fibonacci frequencies force lengths beyond 15 without a limit.
        let mut freq = vec![0u32; 40];
        let (mut a, mut b) = (1u32, 1u32);
        for f in freq.iter_mut() {
            *f = a;
            let c = a.saturating_add(b);
            a = b;
            b = c;
        }
        let l = code_lengths(&freq, 15);
        assert!(l.iter().all(|&x| x >= 1 && x <= 15));
        let kraft: f64 = l.iter().map(|&x| 2f64.powi(-(x as i32))).sum();
        assert!((kraft - 1.0).abs() < 1e-9, "{kraft}");
    }
}
