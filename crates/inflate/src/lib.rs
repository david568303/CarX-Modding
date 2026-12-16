//! RFC 1951 DEFLATE decoder (stored, fixed and dynamic Huffman blocks).
//! Standard library only. Used by xtask (pinned archives) and by the loader
//! (Unity base library archives).

use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub struct InflateError(pub String);

impl fmt::Display for InflateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "deflate: {}", self.0)
    }
}

impl std::error::Error for InflateError {}

type Result<T> = std::result::Result<T, InflateError>;

fn err<T>(msg: &str) -> Result<T> {
    Err(InflateError(msg.to_string()))
}

const MAX_BITS: usize = 15;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LENGTH_ORDER: [usize; 19] =
    [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bitcnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bitbuf: 0, bitcnt: 0 }
    }

    fn bits(&mut self, need: u32) -> Result<u32> {
        while self.bitcnt < need {
            let byte = *self.data.get(self.pos).ok_or_else(|| InflateError(UNEXPECTED_END.into()))?;
            self.pos += 1;
            self.bitbuf |= (byte as u64) << self.bitcnt;
            self.bitcnt += 8;
        }
        let val = (self.bitbuf & ((1u64 << need) - 1)) as u32;
        self.bitbuf >>= need;
        self.bitcnt -= need;
        Ok(val)
    }

    /// Discard bits up to the next byte boundary.
    fn align(&mut self) {
        let drop = self.bitcnt % 8;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
    }
}

/// Canonical Huffman table in the representation used by zlib's `puff`.
struct Huffman {
    count: [u16; MAX_BITS + 1],
    symbol: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u16; MAX_BITS + 1];
        for &len in lengths {
            count[len as usize] += 1;
        }
        // Reject over-subscribed codes. Incomplete codes are tolerated, as
        // zlib does for single-code distance trees.
        let mut left: i32 = 1;
        for len in 1..=MAX_BITS {
            left <<= 1;
            left -= count[len] as i32;
            if left < 0 {
                return err("over-subscribed Huffman code");
            }
        }
        let mut offs = [0u16; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbol[offs[len as usize] as usize] = sym as u16;
                offs[len as usize] += 1;
            }
        }
        count[0] = 0;
        Ok(Self { count, symbol })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=MAX_BITS {
            code |= br.bits(1)? as i32;
            let count = self.count[len] as i32;
            if code < first + count {
                return Ok(self.symbol[(index + (code - first)) as usize]);
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        err("invalid Huffman code")
    }
}

/// Decompress a raw DEFLATE stream. `max_output` bounds the decoded size.
pub fn inflate(data: &[u8], max_output: usize) -> Result<Vec<u8>> {
    inflate_mode(data, max_output, false)
}

/// Decompress a Deflate64 ("enhanced deflate", ZIP method 9) stream: a 64 KiB
/// window, length symbol 285 = 3 + 16 extra bits, and distance symbols 30/31
/// (bases 32769/49153, 14 extra bits), as .NET's managed Deflate64 inflater.
pub fn inflate64(data: &[u8], max_output: usize) -> Result<Vec<u8>> {
    inflate_mode(data, max_output, true)
}

const LIMIT: &str = "output exceeds limit";

/// Decodes at most `max_output` bytes and stops there without error, as a
/// .NET `ZipArchiveEntry` stream stops at the entry's declared length.
/// Malformed data before that point is still an error.
pub fn inflate_prefix(data: &[u8], max_output: usize, deflate64: bool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match run(data, max_output, deflate64, &mut out) {
        Err(e) if e.0 == LIMIT => Ok(out),
        Err(e) => Err(e),
        Ok(()) => Ok(out),
    }
}

/// The message of the error a truncated stream ends with.
pub const UNEXPECTED_END: &str = "unexpected end of input";

/// Like [`inflate_prefix`], but returns the bytes decoded before an error
/// together with the error, as a streaming decoder would have delivered them.
pub fn inflate_partial(data: &[u8], max_output: usize, deflate64: bool) -> (Vec<u8>, Option<InflateError>) {
    let mut out = Vec::new();
    match run(data, max_output, deflate64, &mut out) {
        Err(e) if e.0 == LIMIT => (out, None),
        Err(e) => (out, Some(e)),
        Ok(()) => (out, None),
    }
}

fn inflate_mode(data: &[u8], max_output: usize, deflate64: bool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    run(data, max_output, deflate64, &mut out)?;
    Ok(out)
}

fn run(data: &[u8], max_output: usize, deflate64: bool, out: &mut Vec<u8>) -> Result<()> {
    let mut br = BitReader::new(data);
    let out = out;
    loop {
        let last = br.bits(1)?;
        match br.bits(2)? {
            0 => stored(&mut br, out, max_output)?,
            1 => {
                let (lit, dist) = fixed_tables(deflate64)?;
                codes(&mut br, out, &lit, &dist, max_output, deflate64)?;
            }
            2 => {
                let (lit, dist) = dynamic_tables(&mut br, deflate64)?;
                codes(&mut br, out, &lit, &dist, max_output, deflate64)?;
            }
            _ => return err("invalid block type"),
        }
        if last == 1 {
            break;
        }
    }
    Ok(())
}

fn stored(br: &mut BitReader<'_>, out: &mut Vec<u8>, max_output: usize) -> Result<()> {
    br.align();
    let len = br.bits(16)? as usize;
    let nlen = br.bits(16)? as usize;
    if len != (!nlen & 0xffff) {
        return err("stored block length check failed");
    }
    for _ in 0..len {
        let b = br.bits(8)? as u8;
        if out.len() >= max_output {
            return err(LIMIT);
        }
        out.push(b);
    }
    Ok(())
}

fn fixed_tables(deflate64: bool) -> Result<(Huffman, Huffman)> {
    let mut lengths = [0u8; 288];
    lengths[..144].fill(8);
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    lengths[280..].fill(8);
    let lit = Huffman::new(&lengths)?;
    let dist = if deflate64 { Huffman::new(&[5u8; 32])? } else { Huffman::new(&[5u8; 30])? };
    Ok((lit, dist))
}

fn dynamic_tables(br: &mut BitReader<'_>, deflate64: bool) -> Result<(Huffman, Huffman)> {
    let nlen = br.bits(5)? as usize + 257;
    let ndist = br.bits(5)? as usize + 1;
    let ncode = br.bits(4)? as usize + 4;
    if nlen > 286 || ndist > if deflate64 { 32 } else { 30 } {
        return err("too many length or distance codes");
    }
    let mut cl_lengths = [0u8; 19];
    for &idx in CODE_LENGTH_ORDER.iter().take(ncode) {
        cl_lengths[idx] = br.bits(3)? as u8;
    }
    let cl = Huffman::new(&cl_lengths)?;

    let mut lengths = vec![0u8; nlen + ndist];
    let mut i = 0;
    while i < nlen + ndist {
        let sym = cl.decode(br)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return err("repeat with no previous length");
                }
                let prev = lengths[i - 1];
                let rep = 3 + br.bits(2)? as usize;
                if i + rep > nlen + ndist {
                    return err("too many code lengths");
                }
                lengths[i..i + rep].fill(prev);
                i += rep;
            }
            17 => {
                let rep = 3 + br.bits(3)? as usize;
                if i + rep > nlen + ndist {
                    return err("too many code lengths");
                }
                i += rep;
            }
            18 => {
                let rep = 11 + br.bits(7)? as usize;
                if i + rep > nlen + ndist {
                    return err("too many code lengths");
                }
                i += rep;
            }
            _ => return err("invalid code length symbol"),
        }
    }
    if lengths[256] == 0 {
        return err("missing end-of-block code");
    }
    let lit = Huffman::new(&lengths[..nlen])?;
    let dist = Huffman::new(&lengths[nlen..])?;
    Ok((lit, dist))
}

fn codes(
    br: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    lit: &Huffman,
    dist: &Huffman,
    max_output: usize,
    deflate64: bool,
) -> Result<()> {
    loop {
        let sym = lit.decode(br)? as usize;
        if sym < 256 {
            if out.len() >= max_output {
                return err(LIMIT);
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let idx = sym - 257;
            if idx >= 29 {
                return err("invalid length symbol");
            }
            let len = if deflate64 && idx == 28 {
                3 + br.bits(16)? as usize
            } else {
                LENGTH_BASE[idx] as usize + br.bits(LENGTH_EXTRA[idx] as u32)? as usize
            };
            let dsym = dist.decode(br)? as usize;
            let d = match dsym {
                0..=29 => DIST_BASE[dsym] as usize + br.bits(DIST_EXTRA[dsym] as u32)? as usize,
                30 | 31 if deflate64 => [32_769usize, 49_153][dsym - 30] + br.bits(14)? as usize,
                _ => return err("invalid distance symbol"),
            };
            if d > out.len() {
                return err("distance too far back");
            }
            // Output up to the limit is kept, so a prefix decode returns
            // exactly `max_output` bytes.
            let start = out.len() - d;
            for k in 0..len {
                if out.len() >= max_output {
                    return err(LIMIT);
                }
                let b = out[start + k];
                out.push(b);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    const MAX: usize = 1 << 20;

    #[test]
    fn deflate64_extended_codes() {
        // Fixed block: literal 'a' (8-bit code 0x91), length symbol 285
        // (8-bit code 0xC5) with 16 extra bits = 297 (len 300), distance
        // symbol 0 (distance 1), end of block (7-bit code 0).
        let mut w = BitW::default();
        w.put(1, 1);
        w.put(1, 2);
        w.code(0x91, 8);
        w.code(0xC5, 8);
        w.put(297, 16);
        w.code(0, 5);
        w.code(0, 7);
        let out = inflate64(&w.finish(), MAX).unwrap();
        assert_eq!(out, vec![b'a'; 301]);
        assert!(inflate(&w.finish(), MAX).map_or(true, |o| o != out));
    }

    #[derive(Default)]
    struct BitW {
        bytes: Vec<u8>,
        acc: u64,
        n: u32,
    }

    impl BitW {
        fn put(&mut self, v: u32, bits: u32) {
            self.acc |= (v as u64) << self.n;
            self.n += bits;
            while self.n >= 8 {
                self.bytes.push(self.acc as u8);
                self.acc >>= 8;
                self.n -= 8;
            }
        }
        /// Huffman codes are sent most-significant bit first.
        fn code(&mut self, v: u32, bits: u32) {
            for i in (0..bits).rev() {
                self.put((v >> i) & 1, 1);
            }
        }
        fn finish(&self) -> Vec<u8> {
            let mut b = self.bytes.clone();
            if self.n > 0 {
                b.push(self.acc as u8);
            }
            b
        }
    }

    #[test]
    fn prefix_stops_at_limit() {
        let data = unhex("011400ebff73746f72656420626c6f636b207061796c6f6164");
        assert_eq!(inflate_prefix(&data, 6, false).unwrap(), b"stored");
        assert!(inflate(&data, 6).is_err());
    }

    #[test]
    fn stored_block() {
        let data = unhex("011400ebff73746f72656420626c6f636b207061796c6f6164");
        assert_eq!(inflate(&data, MAX).unwrap(), b"stored block payload");
    }

    #[test]
    fn fixed_huffman_block() {
        let data = unhex("cb48cdc9c957c84022cbf38b72527414d2322b525314324ad3d27213f300");
        assert_eq!(inflate(&data, MAX).unwrap(), b"hello hello hello world, fixed huffman");
    }

    #[test]
    fn dynamic_huffman_block_with_matches() {
        // zlib level 9, raw deflate, of b"carx xtask deflate test " * 20 + bytes(0..64)
        let expected: Vec<u8> = b"carx xtask deflate test ".repeat(20).into_iter().chain(0u8..64).collect();
        assert_eq!(expected.len(), 544);
        let data = unhex("4b4e2caa50a828492cce5648494dcb492c495528492d2e51481e151f16e20c8c4ccc2cac6cec1c9c5cdc3cbc7cfc028242c222a262e2129252d232b272f20a8a4aca2aaa6aea1a9a5ada3aba7afa068646c626a666e6169656d636b676f600");
        assert_eq!(data.len(), 95);
        assert_eq!(inflate(&data, MAX).unwrap(), expected);
    }

    #[test]
    fn rejects_bad_stored_length() {
        let data = unhex("011400ebfe73746f72656420626c6f636b207061796c6f6164");
        assert!(inflate(&data, MAX).is_err());
    }

    #[test]
    fn rejects_output_over_limit() {
        let data = unhex("011400ebff73746f72656420626c6f636b207061796c6f6164");
        assert!(inflate(&data, 4).is_err());
    }

    #[test]
    fn rejects_truncated_input() {
        let data = unhex("cb48cdc9c957c84022cbf38b72527414");
        assert!(inflate(&data, MAX).is_err());
    }
}
