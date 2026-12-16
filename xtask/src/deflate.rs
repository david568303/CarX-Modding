//! Raw DEFLATE exactly as PowerShell 7's `ZipArchive` writes it.
//!
//! PowerShell 7 runs on .NET 10, whose `System.IO.Compression.Native` bundles
//! zlib-ng 2.2.5. `CompressionLevel.Optimal` maps to `deflateInit2(level -1
//! (= 6), Z_DEFLATED, windowBits -15, memLevel 8, Z_DEFAULT_STRATEGY)`, and
//! zlib-ng runs level 6 through `deflate_medium` with the multiplicative
//! 4-byte hash, 64 Ki hash heads, a 32 KiB window and `LIT_MEM` symbol
//! buffers of 16383 symbols.
//!
//! This module is a line-by-line Rust translation of the parts of zlib-ng
//! 2.2.5 that path uses (`deflate.c` `deflate`/`fill_window`/`read_buf`/
//! `flush_pending`, `deflate_medium.c`, `deflate_p.h`, `insert_string_tpl.h`,
//! `match_tpl.h`, `trees.c`, `trees_emit.h`), plus the exact sequence of
//! `deflate()` calls .NET's `DeflateStream` makes (8192-byte output buffer,
//! input chunks as `Stream.CopyTo` or `StreamWriter` deliver them). zlib-ng's
//! output depends on that call sequence (`deflate_medium` forgets its
//! look-ahead match whenever it refills the window, and returns early when the
//! output buffer fills), so the driver is part of the port.
//!
//! zlib-ng is (C) 1995-2024 Jean-loup Gailly, Mark Adler and others, and
//! deflate_medium is (C) 2013 Intel Corporation; it is distributed under the
//! zlib license. See `xtask/NOTICE`.

const W_SIZE: usize = 1 << 15;
const W_MASK: usize = W_SIZE - 1;
const WINDOW_SIZE: usize = 2 * W_SIZE;
const HASH_SIZE: usize = 1 << 16;
const LIT_BUFSIZE: usize = 1 << 14;
const SYM_END: usize = LIT_BUFSIZE - 1;
const STD_MIN_MATCH: u32 = 3;
const STD_MAX_MATCH: u32 = 258;
const WANT_MIN_MATCH: u32 = 4;
const MIN_LOOKAHEAD: u32 = STD_MAX_MATCH + STD_MIN_MATCH + 1;
const MAX_DIST: u32 = W_SIZE as u32 - MIN_LOOKAHEAD;
const WIN_INIT: u32 = STD_MAX_MATCH;
/// Level 6 row of zlib-ng's configuration table.
const GOOD_MATCH: u32 = 8;
const MAX_INSERT_LENGTH: u32 = 16;
const NICE_MATCH: u32 = 128;
const MAX_CHAIN: u32 = 128;

const LITERALS: usize = 256;
const LENGTH_CODES: usize = 29;
const L_CODES: usize = LITERALS + 1 + LENGTH_CODES;
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP_SIZE: usize = 2 * L_CODES + 1;
const MAX_BITS: usize = 15;
const MAX_BL_BITS: usize = 7;
const END_BLOCK: usize = 256;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;
const STORED_BLOCK: u32 = 0;
const STATIC_TREES: u32 = 1;
const DYN_TREES: u32 = 2;

const EXTRA_LBITS: [u32; LENGTH_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const EXTRA_DBITS: [u32; D_CODES] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const EXTRA_BLBITS: [u32; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [usize; BL_CODES] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
const BASE_LENGTH: [u32; LENGTH_CODES] =
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 0];
const BASE_DIST: [u32; D_CODES] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192,
    12288, 16384, 24576,
];

// zlib return and flush codes.
pub const Z_NO_FLUSH: i32 = 0;
pub const Z_SYNC_FLUSH: i32 = 2;
pub const Z_FINISH: i32 = 4;
const Z_OK: i32 = 0;
const Z_STREAM_END: i32 = 1;
const Z_BUF_ERROR: i32 = -5;

const BUSY_STATE: i32 = 2;
const FINISH_STATE: i32 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockState {
    NeedMore,
    BlockDone,
    FinishStarted,
    FinishDone,
}

/// zlib `ct_data`: `fc` is Freq or Code, `dl` is Dad or Len.
#[derive(Clone, Copy, Default)]
struct Ct {
    fc: u16,
    dl: u16,
}

/// `length_code[lc]` for lc = match length - 3.
fn length_code(lc: u32) -> usize {
    if lc == 255 {
        return 28;
    }
    let mut code = 0;
    while code + 1 < 28 && BASE_LENGTH[code + 1] <= lc {
        code += 1;
    }
    code
}

/// `d_code(dist)` for dist = distance - 1.
fn d_code(dist: u32) -> usize {
    let mut code = 0;
    while code + 1 < D_CODES && BASE_DIST[code + 1] <= dist {
        code += 1;
    }
    code
}

fn bi_reverse(code: u32, len: u32) -> u16 {
    let mut res = 0u32;
    let mut c = code;
    for _ in 0..len {
        res = (res << 1) | (c & 1);
        c >>= 1;
    }
    res as u16
}

fn gen_codes(tree: &mut [Ct], max_code: i32, bl_count: &[u16; MAX_BITS + 1]) {
    let mut next_code = [0u16; MAX_BITS + 1];
    let mut code: u32 = 0;
    for bits in 1..=MAX_BITS {
        code = (code + bl_count[bits - 1] as u32) << 1;
        next_code[bits] = code as u16;
    }
    for n in 0..=max_code.max(-1) {
        if n < 0 {
            break;
        }
        let len = tree[n as usize].dl as usize;
        if len == 0 {
            continue;
        }
        tree[n as usize].fc = bi_reverse(next_code[len] as u32, len as u32);
        next_code[len] = next_code[len].wrapping_add(1);
    }
}

struct Static {
    ltree: Vec<Ct>,
    dtree: Vec<Ct>,
}

fn static_trees() -> Static {
    let mut ltree = vec![Ct::default(); L_CODES + 2];
    let mut bl_count = [0u16; MAX_BITS + 1];
    for (n, t) in ltree.iter_mut().enumerate() {
        let len = match n {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
        t.dl = len;
        bl_count[len as usize] += 1;
    }
    gen_codes(&mut ltree, (L_CODES + 1) as i32, &bl_count);
    let dtree = (0..D_CODES).map(|n| Ct { fc: bi_reverse(n as u32, 5), dl: 5 }).collect();
    Static { ltree, dtree }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TreeKind {
    L,
    D,
    Bl,
}

#[derive(Clone, Copy, Default)]
struct Match {
    match_start: u16,
    match_length: u16,
    strstart: u16,
    orgstart: u16,
}

/// zlib-ng 2.2.5 deflate state for raw deflate, level 6, memLevel 8.
pub struct Deflater {
    stat: Static,
    // stream
    input: Vec<u8>,
    next_in: usize,
    avail_in: usize,
    out: Vec<u8>,
    avail_out: usize,
    // deflate.c
    status: i32,
    last_flush: i32,
    pending_buf: Vec<u8>,
    pending: usize,
    pending_out: usize,
    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    lookahead: u32,
    high_water: u32,
    strstart: u32,
    block_start: i32,
    match_start: u32,
    prev_length: u32,
    insert: u32,
    // trees.c
    dyn_ltree: Vec<Ct>,
    dyn_dtree: Vec<Ct>,
    bl_tree: Vec<Ct>,
    l_max_code: i32,
    d_max_code: i32,
    bl_max_code: i32,
    bl_count: [u16; MAX_BITS + 1],
    heap: [i32; 2 * L_CODES + 1],
    heap_len: i32,
    heap_max: i32,
    depth: [u8; 2 * L_CODES + 1],
    d_buf: Vec<u16>,
    l_buf: Vec<u8>,
    sym_next: usize,
    /// `unsigned long` is 32 bits on Windows; keep its wrapping arithmetic.
    opt_len: u32,
    static_len: u32,
    bi_buf: u64,
    bi_valid: u32,
}

impl Default for Deflater {
    fn default() -> Self {
        Self::new()
    }
}

impl Deflater {
    /// `deflateInit2(strm, -1, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY)`.
    pub fn new() -> Self {
        let mut s = Deflater {
            stat: static_trees(),
            input: Vec::new(),
            next_in: 0,
            avail_in: 0,
            out: Vec::new(),
            avail_out: 0,
            status: BUSY_STATE,
            last_flush: -2,
            pending_buf: vec![0; LIT_BUFSIZE * 16],
            pending: 0,
            pending_out: 0,
            // Bytes past the data are never read before fill_window zeroes them.
            window: vec![0; WINDOW_SIZE + 512],
            prev: vec![0; W_SIZE],
            head: vec![0; HASH_SIZE],
            lookahead: 0,
            high_water: 0,
            strstart: 0,
            block_start: 0,
            match_start: 0,
            prev_length: 0,
            insert: 0,
            dyn_ltree: vec![Ct::default(); HEAP_SIZE],
            dyn_dtree: vec![Ct::default(); 2 * D_CODES + 1],
            bl_tree: vec![Ct::default(); 2 * BL_CODES + 1],
            l_max_code: 0,
            d_max_code: 0,
            bl_max_code: 0,
            bl_count: [0; MAX_BITS + 1],
            heap: [0; 2 * L_CODES + 1],
            heap_len: 0,
            heap_max: 0,
            depth: [0; 2 * L_CODES + 1],
            d_buf: vec![0; LIT_BUFSIZE],
            l_buf: vec![0; LIT_BUFSIZE],
            sym_next: 0,
            opt_len: 0,
            static_len: 0,
            bi_buf: 0,
            bi_valid: 0,
        };
        s.init_block();
        s
    }

    pub fn set_input(&mut self, data: &[u8]) {
        self.input = data.to_vec();
        self.next_in = 0;
        self.avail_in = data.len();
    }

    pub fn avail_in(&self) -> usize {
        self.avail_in
    }

    // ------------------------------------------------------------- output

    fn put_byte(&mut self, b: u8) {
        self.pending_buf[self.pending] = b;
        self.pending += 1;
    }

    fn put_bytes(&mut self, bytes: &[u8]) {
        self.pending_buf[self.pending..self.pending + bytes.len()].copy_from_slice(bytes);
        self.pending += bytes.len();
    }

    fn flush_bits(&mut self) {
        if self.bi_valid >= 48 {
            let b = self.bi_buf.to_le_bytes();
            self.put_bytes(&b[..6]);
            self.bi_buf >>= 48;
            self.bi_valid -= 48;
        } else if self.bi_valid >= 32 {
            let b = self.bi_buf.to_le_bytes();
            self.put_bytes(&b[..4]);
            self.bi_buf >>= 32;
            self.bi_valid -= 32;
        }
        if self.bi_valid >= 16 {
            let b = self.bi_buf.to_le_bytes();
            self.put_bytes(&b[..2]);
            self.bi_buf >>= 16;
            self.bi_valid -= 16;
        }
        if self.bi_valid >= 8 {
            self.put_byte(self.bi_buf as u8);
            self.bi_buf >>= 8;
            self.bi_valid -= 8;
        }
    }

    fn flush_pending(&mut self) {
        self.flush_bits();
        let len = self.pending.min(self.avail_out);
        if len == 0 {
            return;
        }
        let start = self.pending_out;
        self.out.extend_from_slice(&self.pending_buf[start..start + len]);
        self.pending_out += len;
        self.avail_out -= len;
        self.pending -= len;
        if self.pending == 0 {
            self.pending_out = 0;
        }
    }

    fn send_bits(&mut self, val: u64, len: u32) {
        let total = self.bi_valid + len;
        if total < 64 && self.bi_valid < 64 {
            self.bi_buf |= val << self.bi_valid;
            self.bi_valid = total;
        } else if self.bi_valid >= 64 {
            let b = self.bi_buf.to_le_bytes();
            self.put_bytes(&b);
            self.bi_buf = val;
            self.bi_valid = len;
        } else {
            self.bi_buf |= val << self.bi_valid;
            let b = self.bi_buf.to_le_bytes();
            self.put_bytes(&b);
            self.bi_buf = val >> (64 - self.bi_valid);
            self.bi_valid = total - 64;
        }
    }

    fn bi_windup(&mut self) {
        // bi_valid is an int32_t in zlib-ng and may go negative here.
        let mut valid = self.bi_valid as i32;
        if valid > 56 {
            let b = self.bi_buf.to_le_bytes();
            self.put_bytes(&b);
        } else {
            if valid > 24 {
                let b = self.bi_buf.to_le_bytes();
                self.put_bytes(&b[..4]);
                self.bi_buf >>= 32;
                valid -= 32;
            }
            if valid > 8 {
                let b = self.bi_buf.to_le_bytes();
                self.put_bytes(&b[..2]);
                self.bi_buf >>= 16;
                valid -= 16;
            }
            if valid > 0 {
                self.put_byte(self.bi_buf as u8);
            }
        }
        self.bi_buf = 0;
        self.bi_valid = 0;
    }

    // -------------------------------------------------------------- trees

    fn init_block(&mut self) {
        for n in 0..L_CODES {
            self.dyn_ltree[n].fc = 0;
        }
        for n in 0..D_CODES {
            self.dyn_dtree[n].fc = 0;
        }
        for n in 0..BL_CODES {
            self.bl_tree[n].fc = 0;
        }
        self.dyn_ltree[END_BLOCK].fc = 1;
        self.opt_len = 0;
        self.static_len = 0;
        self.sym_next = 0;
    }

    fn take_tree(&mut self, k: TreeKind) -> Vec<Ct> {
        match k {
            TreeKind::L => std::mem::take(&mut self.dyn_ltree),
            TreeKind::D => std::mem::take(&mut self.dyn_dtree),
            TreeKind::Bl => std::mem::take(&mut self.bl_tree),
        }
    }

    fn put_tree(&mut self, k: TreeKind, t: Vec<Ct>) {
        match k {
            TreeKind::L => self.dyn_ltree = t,
            TreeKind::D => self.dyn_dtree = t,
            TreeKind::Bl => self.bl_tree = t,
        }
    }

    fn smaller(tree: &[Ct], n: i32, m: i32, depth: &[u8]) -> bool {
        let (fn_, fm) = (tree[n as usize].fc, tree[m as usize].fc);
        fn_ < fm || (fn_ == fm && depth[n as usize] <= depth[m as usize])
    }

    fn pqdownheap(&mut self, tree: &[Ct], mut k: i32) {
        let v = self.heap[k as usize];
        let mut j = k << 1;
        while j <= self.heap_len {
            if j < self.heap_len && Self::smaller(tree, self.heap[(j + 1) as usize], self.heap[j as usize], &self.depth) {
                j += 1;
            }
            if Self::smaller(tree, v, self.heap[j as usize], &self.depth) {
                break;
            }
            self.heap[k as usize] = self.heap[j as usize];
            k = j;
            j <<= 1;
        }
        self.heap[k as usize] = v;
    }

    fn gen_bitlen(&mut self, tree: &mut [Ct], k: TreeKind, max_code: i32) {
        let (stree, extra, base, max_length): (Option<&[Ct]>, &[u32], i32, u32) = match k {
            TreeKind::L => (Some(&self.stat.ltree), &EXTRA_LBITS, (LITERALS + 1) as i32, MAX_BITS as u32),
            TreeKind::D => (Some(&self.stat.dtree), &EXTRA_DBITS, 0, MAX_BITS as u32),
            TreeKind::Bl => (None, &EXTRA_BLBITS, 0, MAX_BL_BITS as u32),
        };
        let mut opt_len = self.opt_len;
        let mut static_len = self.static_len;
        for c in self.bl_count.iter_mut() {
            *c = 0;
        }
        let mut overflow = 0i32;
        tree[self.heap[self.heap_max as usize] as usize].dl = 0;
        let mut h = self.heap_max + 1;
        while h < HEAP_SIZE as i32 {
            let n = self.heap[h as usize] as usize;
            let mut bits = tree[tree[n].dl as usize].dl as u32 + 1;
            if bits > max_length {
                bits = max_length;
                overflow += 1;
            }
            tree[n].dl = bits as u16;
            h += 1;
            if n as i32 > max_code {
                continue;
            }
            self.bl_count[bits as usize] += 1;
            let xbits = if n as i32 >= base { extra[(n as i32 - base) as usize] } else { 0 };
            let f = tree[n].fc as u32;
            opt_len = opt_len.wrapping_add(f.wrapping_mul(bits + xbits));
            if let Some(st) = stree {
                static_len = static_len.wrapping_add(f.wrapping_mul(st[n].dl as u32 + xbits));
            }
        }
        if overflow != 0 {
            loop {
                let mut bits = max_length as usize - 1;
                while self.bl_count[bits] == 0 {
                    bits -= 1;
                }
                self.bl_count[bits] -= 1;
                self.bl_count[bits + 1] += 2;
                self.bl_count[max_length as usize] -= 1;
                overflow -= 2;
                if overflow <= 0 {
                    break;
                }
            }
            let mut h = HEAP_SIZE as i32;
            let mut bits = max_length;
            while bits != 0 {
                let mut n = self.bl_count[bits as usize] as i32;
                while n != 0 {
                    h -= 1;
                    let m = self.heap[h as usize];
                    if m > max_code {
                        continue;
                    }
                    let m = m as usize;
                    if tree[m].dl as u32 != bits {
                        opt_len = opt_len.wrapping_add(bits.wrapping_mul(tree[m].fc as u32));
                        opt_len = opt_len.wrapping_sub((tree[m].dl as u32).wrapping_mul(tree[m].fc as u32));
                        tree[m].dl = bits as u16;
                    }
                    n -= 1;
                }
                bits -= 1;
            }
        }
        self.opt_len = opt_len;
        self.static_len = static_len;
    }

    fn build_tree(&mut self, k: TreeKind) {
        let mut tree = self.take_tree(k);
        let elems = match k {
            TreeKind::L => L_CODES,
            TreeKind::D => D_CODES,
            TreeKind::Bl => BL_CODES,
        } as i32;
        let mut max_code: i32 = -1;
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE as i32;
        for n in 0..elems {
            if tree[n as usize].fc != 0 {
                self.heap_len += 1;
                self.heap[self.heap_len as usize] = n;
                max_code = n;
                self.depth[n as usize] = 0;
            } else {
                tree[n as usize].dl = 0;
            }
        }
        while self.heap_len < 2 {
            let node = if max_code < 2 {
                max_code += 1;
                max_code
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len as usize] = node;
            tree[node as usize].fc = 1;
            self.depth[node as usize] = 0;
            self.opt_len = self.opt_len.wrapping_sub(1);
            match k {
                TreeKind::L => self.static_len = self.static_len.wrapping_sub(self.stat.ltree[node as usize].dl as u32),
                TreeKind::D => self.static_len = self.static_len.wrapping_sub(self.stat.dtree[node as usize].dl as u32),
                TreeKind::Bl => {}
            }
        }
        match k {
            TreeKind::L => self.l_max_code = max_code,
            TreeKind::D => self.d_max_code = max_code,
            TreeKind::Bl => self.bl_max_code = max_code,
        }
        let mut n = self.heap_len / 2;
        while n >= 1 {
            self.pqdownheap(&tree, n);
            n -= 1;
        }
        let mut node = elems;
        loop {
            // pqremove
            let n = self.heap[1];
            self.heap[1] = self.heap[self.heap_len as usize];
            self.heap_len -= 1;
            self.pqdownheap(&tree, 1);
            let m = self.heap[1];
            self.heap_max -= 1;
            self.heap[self.heap_max as usize] = n;
            self.heap_max -= 1;
            self.heap[self.heap_max as usize] = m;
            tree[node as usize].fc = tree[n as usize].fc.wrapping_add(tree[m as usize].fc);
            let (dn, dm) = (self.depth[n as usize], self.depth[m as usize]);
            self.depth[node as usize] = (if dn >= dm { dn } else { dm }).wrapping_add(1);
            tree[n as usize].dl = node as u16;
            tree[m as usize].dl = node as u16;
            self.heap[1] = node;
            node += 1;
            self.pqdownheap(&tree, 1);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max as usize] = self.heap[1];
        self.gen_bitlen(&mut tree, k, max_code);
        let bl_count = self.bl_count;
        gen_codes(&mut tree, max_code, &bl_count);
        self.put_tree(k, tree);
    }

    fn scan_tree(&mut self, k: TreeKind, max_code: i32) {
        let mut tree = self.take_tree(k);
        let mut prevlen: i32 = -1;
        let mut nextlen = tree[0].dl as i32;
        let mut count: u16 = 0;
        let (mut max_count, mut min_count): (u16, u16) = (7, 4);
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        }
        tree[(max_code + 1) as usize].dl = 0xffff;
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = tree[(n + 1) as usize].dl as i32;
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                self.bl_tree[curlen as usize].fc += count;
            } else if curlen != 0 {
                if curlen != prevlen {
                    self.bl_tree[curlen as usize].fc += 1;
                }
                self.bl_tree[REP_3_6].fc += 1;
            } else if count <= 10 {
                self.bl_tree[REPZ_3_10].fc += 1;
            } else {
                self.bl_tree[REPZ_11_138].fc += 1;
            }
            count = 0;
            prevlen = curlen;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
        self.put_tree(k, tree);
    }

    fn send_code_bl(&mut self, c: usize) {
        let (code, len) = (self.bl_tree[c].fc, self.bl_tree[c].dl);
        self.send_bits(code as u64, len as u32);
    }

    fn send_tree(&mut self, k: TreeKind, max_code: i32) {
        let tree = self.take_tree(k);
        let mut prevlen: i32 = -1;
        let mut nextlen = tree[0].dl as i32;
        let mut count: i32 = 0;
        let (mut max_count, mut min_count) = (7, 4);
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        }
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = tree[(n + 1) as usize].dl as i32;
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                loop {
                    self.send_code_bl(curlen as usize);
                    count -= 1;
                    if count == 0 {
                        break;
                    }
                }
            } else if curlen != 0 {
                if curlen != prevlen {
                    self.send_code_bl(curlen as usize);
                    count -= 1;
                }
                self.send_code_bl(REP_3_6);
                self.send_bits((count - 3) as u64, 2);
            } else if count <= 10 {
                self.send_code_bl(REPZ_3_10);
                self.send_bits((count - 3) as u64, 3);
            } else {
                self.send_code_bl(REPZ_11_138);
                self.send_bits((count - 11) as u64, 7);
            }
            count = 0;
            prevlen = curlen;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
        self.put_tree(k, tree);
    }

    fn build_bl_tree(&mut self) -> usize {
        self.scan_tree(TreeKind::L, self.l_max_code);
        self.scan_tree(TreeKind::D, self.d_max_code);
        self.build_tree(TreeKind::Bl);
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 {
            if self.bl_tree[BL_ORDER[max_blindex]].dl != 0 {
                break;
            }
            max_blindex -= 1;
        }
        self.opt_len = self.opt_len.wrapping_add(3 * (max_blindex as u32 + 1) + 5 + 5 + 4);
        max_blindex
    }

    fn send_all_trees(&mut self, lcodes: usize, dcodes: usize, blcodes: usize) {
        self.send_bits((lcodes - 257) as u64, 5);
        self.send_bits((dcodes - 1) as u64, 5);
        self.send_bits((blcodes - 4) as u64, 4);
        for &r in BL_ORDER.iter().take(blcodes) {
            self.send_bits(self.bl_tree[r].dl as u64, 3);
        }
        self.send_tree(TreeKind::L, lcodes as i32 - 1);
        self.send_tree(TreeKind::D, dcodes as i32 - 1);
    }

    fn emit_tree(&mut self, kind: u32, last: bool) {
        self.send_bits(((kind << 1) + last as u32) as u64, 3);
    }

    fn stored_block(&mut self, buf: Option<usize>, stored_len: u32, last: bool) {
        self.emit_tree(STORED_BLOCK, last);
        self.bi_windup();
        self.put_bytes(&(stored_len as u16).to_le_bytes());
        self.put_bytes(&(!(stored_len as u16)).to_le_bytes());
        if stored_len != 0 {
            let start = buf.unwrap_or(0);
            let data = self.window[start..start + stored_len as usize].to_vec();
            self.put_bytes(&data);
        }
    }

    fn compress_block(&mut self, use_static: bool) {
        let (ltree, dtree) = if use_static {
            (self.stat.ltree.clone(), self.stat.dtree.clone())
        } else {
            (self.dyn_ltree.clone(), self.dyn_dtree.clone())
        };
        for sx in 0..self.sym_next {
            let dist = self.d_buf[sx] as u32;
            let lc = self.l_buf[sx] as u32;
            if dist == 0 {
                self.send_bits(ltree[lc as usize].fc as u64, ltree[lc as usize].dl as u32);
            } else {
                let code = length_code(lc);
                let c = code + LITERALS + 1;
                let mut match_bits = ltree[c].fc as u64;
                let mut match_bits_len = ltree[c].dl as u32;
                let extra = EXTRA_LBITS[code];
                if extra != 0 {
                    match_bits |= ((lc - BASE_LENGTH[code]) as u64) << match_bits_len;
                    match_bits_len += extra;
                }
                let d = dist - 1;
                let dc = d_code(d);
                match_bits |= (dtree[dc].fc as u64) << match_bits_len;
                match_bits_len += dtree[dc].dl as u32;
                let extra = EXTRA_DBITS[dc];
                if extra != 0 {
                    match_bits |= ((d - BASE_DIST[dc]) as u64) << match_bits_len;
                    match_bits_len += extra;
                }
                self.send_bits(match_bits, match_bits_len);
            }
        }
        self.send_bits(ltree[END_BLOCK].fc as u64, ltree[END_BLOCK].dl as u32);
    }

    fn tr_flush_block(&mut self, buf: Option<usize>, stored_len: u32, last: bool) {
        let mut opt_lenb: u32;
        let static_lenb: u32;
        let mut max_blindex = 0;
        if self.sym_next == 0 {
            opt_lenb = 0;
            static_lenb = 0;
            self.static_len = 7;
        } else {
            self.build_tree(TreeKind::L);
            self.build_tree(TreeKind::D);
            max_blindex = self.build_bl_tree();
            opt_lenb = self.opt_len.wrapping_add(3 + 7) >> 3;
            static_lenb = self.static_len.wrapping_add(3 + 7) >> 3;
            if static_lenb <= opt_lenb {
                opt_lenb = static_lenb;
            }
        }
        if stored_len.wrapping_add(4) <= opt_lenb && buf.is_some() {
            self.stored_block(buf, stored_len, last);
        } else if static_lenb == opt_lenb {
            self.emit_tree(STATIC_TREES, last);
            self.compress_block(true);
        } else {
            self.emit_tree(DYN_TREES, last);
            let (l, d) = ((self.l_max_code + 1) as usize, (self.d_max_code + 1) as usize);
            self.send_all_trees(l, d, max_blindex + 1);
            self.compress_block(false);
        }
        self.init_block();
        if last {
            self.bi_windup();
        }
    }

    // ----------------------------------------------------------- matching

    fn read_u32(&self, at: u32) -> u32 {
        let a = at as usize;
        u32::from_le_bytes([self.window[a], self.window[a + 1], self.window[a + 2], self.window[a + 3]])
    }

    fn hash(&self, str: u32) -> usize {
        ((self.read_u32(str).wrapping_mul(2_654_435_761) >> 16) as usize) & (HASH_SIZE - 1)
    }

    fn quick_insert_string(&mut self, str: u32) -> u16 {
        let hm = self.hash(str);
        let head = self.head[hm];
        if head as u32 != str {
            self.prev[str as usize & W_MASK] = head;
            self.head[hm] = str as u16;
        }
        head
    }

    fn insert_string(&mut self, str: u32, count: u32) {
        let mut idx = str as u16;
        for p in str..str + count {
            let hm = self.hash(p);
            let head = self.head[hm];
            if head != idx {
                self.prev[idx as usize & W_MASK] = head;
                self.head[hm] = idx;
            }
            idx = idx.wrapping_add(1);
        }
    }

    /// `longest_match` (match_tpl.h, not the SLOW variant, early_exit off).
    fn longest_match(&mut self, mut cur_match: u16) -> u32 {
        let strstart = self.strstart;
        let lookahead = self.lookahead;
        let mut best_len = if self.prev_length != 0 { self.prev_length } else { STD_MIN_MATCH - 1 };
        let mut chain_length = MAX_CHAIN;
        if best_len >= GOOD_MATCH {
            chain_length >>= 2;
        }
        let limit: u16 = if strstart > MAX_DIST { (strstart - MAX_DIST) as u16 } else { 0 };
        let w = &self.window;
        let scan = strstart as usize;
        loop {
            if cur_match as u32 >= strstart {
                break;
            }
            let m = cur_match as usize;
            // Common prefix, at most STD_MAX_MATCH bytes (compare256 + 2).
            let mut len = 0usize;
            while len < STD_MAX_MATCH as usize && w[m + len] == w[scan + len] {
                len += 1;
            }
            let len = len as u32;
            if len > best_len {
                self.match_start = cur_match as u32;
                if len > lookahead {
                    return lookahead;
                }
                best_len = len;
                if best_len >= NICE_MATCH {
                    return best_len;
                }
            }
            chain_length -= 1;
            if chain_length == 0 {
                return best_len;
            }
            cur_match = self.prev[cur_match as usize & W_MASK];
            if cur_match <= limit {
                return best_len;
            }
        }
        best_len
    }

    // ------------------------------------------------------- fill_window

    fn read_buf(&mut self, at: usize, size: usize) -> usize {
        let len = self.avail_in.min(size);
        if len == 0 {
            return 0;
        }
        self.window[at..at + len].copy_from_slice(&self.input[self.next_in..self.next_in + len]);
        self.avail_in -= len;
        self.next_in += len;
        len
    }

    fn slide_hash(&mut self) {
        let wsize = W_SIZE as u16;
        for p in self.head.iter_mut() {
            *p = if *p >= wsize { *p - wsize } else { 0 };
        }
        for p in self.prev.iter_mut() {
            *p = if *p >= wsize { *p - wsize } else { 0 };
        }
    }

    fn fill_window(&mut self) {
        let wsize = W_SIZE as u32;
        loop {
            let mut more = WINDOW_SIZE as u32 - self.lookahead - self.strstart;
            if self.strstart >= wsize + MAX_DIST {
                self.window.copy_within(W_SIZE..2 * W_SIZE, 0);
                if self.match_start >= wsize {
                    self.match_start -= wsize;
                } else {
                    self.match_start = 0;
                    self.prev_length = 0;
                }
                self.strstart -= wsize;
                self.block_start -= wsize as i32;
                if self.insert > self.strstart {
                    self.insert = self.strstart;
                }
                self.slide_hash();
                more += wsize;
            }
            if self.avail_in == 0 {
                break;
            }
            let at = (self.strstart + self.lookahead) as usize;
            let n = self.read_buf(at, more as usize);
            self.lookahead += n as u32;
            if self.lookahead + self.insert >= STD_MIN_MATCH {
                let str = self.strstart - self.insert;
                if str >= 1 {
                    self.quick_insert_string(str + 2 - STD_MIN_MATCH);
                }
                let mut count = self.insert;
                if self.lookahead == 1 {
                    count = count.wrapping_sub(1);
                }
                if count > 0 {
                    self.insert_string(str, count);
                    self.insert -= count;
                }
            }
            if !(self.lookahead < MIN_LOOKAHEAD && self.avail_in != 0) {
                break;
            }
        }
        if self.high_water < WINDOW_SIZE as u32 {
            let curr = self.strstart + self.lookahead;
            if self.high_water < curr {
                let init = (WINDOW_SIZE as u32 - curr).min(WIN_INIT);
                self.window[curr as usize..(curr + init) as usize].fill(0);
                self.high_water = curr + init;
            } else if self.high_water < curr + WIN_INIT {
                let init = (curr + WIN_INIT - self.high_water).min(WINDOW_SIZE as u32 - self.high_water);
                self.window[self.high_water as usize..(self.high_water + init) as usize].fill(0);
                self.high_water += init;
            }
        }
    }

    // ------------------------------------------------------ deflate_medium

    fn tally_lit(&mut self, c: u8) -> bool {
        self.d_buf[self.sym_next] = 0;
        self.l_buf[self.sym_next] = c;
        self.sym_next += 1;
        self.dyn_ltree[c as usize].fc += 1;
        self.sym_next == SYM_END
    }

    fn tally_dist(&mut self, dist: u32, len: u32) -> bool {
        self.d_buf[self.sym_next] = dist as u16;
        self.l_buf[self.sym_next] = len as u8;
        self.sym_next += 1;
        self.dyn_ltree[length_code(len) + LITERALS + 1].fc += 1;
        self.dyn_dtree[d_code(dist - 1)].fc += 1;
        self.sym_next == SYM_END
    }

    fn emit_match(&mut self, mut m: Match) -> bool {
        let mut bflush = false;
        if (m.match_length as u32) < WANT_MIN_MATCH {
            while m.match_length != 0 {
                let c = self.window[m.strstart as usize];
                bflush |= self.tally_lit(c);
                self.lookahead -= 1;
                m.strstart = m.strstart.wrapping_add(1);
                m.match_length -= 1;
            }
            return bflush;
        }
        bflush |= self.tally_dist(m.strstart as u32 - m.match_start as u32, m.match_length as u32 - STD_MIN_MATCH);
        self.lookahead -= m.match_length as u32;
        bflush
    }

    fn insert_match(&mut self, mut m: Match) {
        if self.lookahead <= m.match_length as u32 + WANT_MIN_MATCH {
            return;
        }
        if (m.match_length as u32) < WANT_MIN_MATCH {
            m.strstart = m.strstart.wrapping_add(1);
            m.match_length = m.match_length.wrapping_sub(1);
            if m.match_length > 0 && m.strstart >= m.orgstart {
                let (ss, ml, og) = (m.strstart as i32, m.match_length as i32, m.orgstart as i32);
                if ss + ml - 1 >= og {
                    self.insert_string(ss as u32, ml as u32);
                } else {
                    self.insert_string(ss as u32, (og - ss + 1) as u32);
                }
            }
            return;
        }
        if (m.match_length as u32) <= 16 * MAX_INSERT_LENGTH && self.lookahead >= WANT_MIN_MATCH {
            m.match_length -= 1;
            m.strstart = m.strstart.wrapping_add(1);
            let (ss, ml, og) = (m.strstart as i32, m.match_length as i32, m.orgstart as i32);
            if ss >= og {
                if ss + ml - 1 >= og {
                    self.insert_string(ss as u32, ml as u32);
                } else {
                    self.insert_string(ss as u32, (og - ss + 1) as u32);
                }
            } else if og < ss + ml {
                self.insert_string(og as u32, (ss + ml - og) as u32);
            }
        } else {
            m.strstart = m.strstart.wrapping_add(m.match_length);
            if m.strstart as u32 >= STD_MIN_MATCH - 2 {
                self.quick_insert_string(m.strstart as u32 + 2 - STD_MIN_MATCH);
            }
        }
    }

    fn fizzle_matches(&self, current: &mut Match, next: &mut Match) {
        if current.match_length <= 1 {
            return;
        }
        if current.match_length as u32 > 1 + next.match_start as u32 {
            return;
        }
        if current.match_length as u32 > 1 + next.strstart as u32 {
            return;
        }
        let w = &self.window;
        let mi = next.match_start as usize + 1 - current.match_length as usize;
        let oi = next.strstart as usize + 1 - current.match_length as usize;
        if w[mi] != w[oi] {
            return;
        }
        let mut c = *current;
        let mut n = *next;
        let limit: u16 = if next.strstart as u32 > MAX_DIST { (next.strstart as u32 - MAX_DIST) as u16 } else { 0 };
        let mut mi = n.match_start as usize - 1;
        let mut oi = n.strstart as usize - 1;
        let mut changed = 0;
        while w[mi] == w[oi] {
            if c.match_length < 1 || n.strstart <= limit || n.match_length >= 256 || n.match_start <= 1 {
                break;
            }
            n.strstart -= 1;
            n.match_start -= 1;
            n.match_length += 1;
            c.match_length -= 1;
            mi -= 1;
            oi -= 1;
            changed += 1;
        }
        if changed == 0 {
            return;
        }
        if c.match_length <= 1 && n.match_length != 2 {
            n.orgstart = n.orgstart.wrapping_add(1);
            *current = c;
            *next = n;
        }
    }

    /// FLUSH_BLOCK_ONLY.
    fn flush_block_only(&mut self, last: bool) {
        let buf = if self.block_start >= 0 { Some(self.block_start as usize) } else { None };
        let stored_len = (self.strstart as i32 - self.block_start) as u32;
        self.tr_flush_block(buf, stored_len, last);
        self.block_start = self.strstart as i32;
        self.flush_pending();
    }

    fn find_match(&mut self, hash_head: u16, m: &mut Match, next: bool) {
        let dist = self.strstart as i64 - hash_head as i64;
        if dist <= MAX_DIST as i64 && dist > 0 && hash_head != 0 {
            m.match_length = self.longest_match(hash_head) as u16;
            m.match_start = self.match_start as u16;
            if next {
                if m.match_start >= m.strstart {
                    m.match_length = 1;
                }
            } else {
                if (m.match_length as u32) < WANT_MIN_MATCH {
                    m.match_length = 1;
                }
                if m.match_start >= m.strstart {
                    m.match_length = 1;
                }
            }
        } else {
            m.match_start = 0;
            m.match_length = 1;
        }
    }

    fn deflate_medium(&mut self, flush: i32) -> BlockState {
        let mut current = Match::default();
        let mut next = Match::default();
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead < MIN_LOOKAHEAD && flush == Z_NO_FLUSH {
                    return BlockState::NeedMore;
                }
                if self.lookahead == 0 {
                    break;
                }
                next.match_length = 0;
            }
            if next.match_length > 0 {
                current = next;
                next.match_length = 0;
            } else {
                let mut hash_head = 0;
                if self.lookahead >= WANT_MIN_MATCH {
                    hash_head = self.quick_insert_string(self.strstart);
                }
                current.strstart = self.strstart as u16;
                current.orgstart = current.strstart;
                self.find_match(hash_head, &mut current, false);
            }
            self.insert_match(current);
            if self.lookahead > MIN_LOOKAHEAD
                && (current.strstart as u32 + current.match_length as u32) < WINDOW_SIZE as u32 - MIN_LOOKAHEAD
            {
                self.strstart = current.strstart as u32 + current.match_length as u32;
                let hash_head = self.quick_insert_string(self.strstart);
                next.strstart = self.strstart as u16;
                next.orgstart = next.strstart;
                let dist = self.strstart as i64 - hash_head as i64;
                if dist <= MAX_DIST as i64 && dist > 0 && hash_head != 0 {
                    self.find_match(hash_head, &mut next, true);
                    if (next.match_length as u32) < WANT_MIN_MATCH {
                        next.match_length = 1;
                    } else {
                        let mut c = current;
                        let mut n = next;
                        self.fizzle_matches(&mut c, &mut n);
                        current = c;
                        next = n;
                    }
                } else {
                    next.match_start = 0;
                    next.match_length = 1;
                }
                self.strstart = current.strstart as u32;
            } else {
                next.match_length = 0;
            }
            let bflush = self.emit_match(current);
            self.strstart += current.match_length as u32;
            if bflush {
                self.flush_block_only(false);
                if self.avail_out == 0 {
                    return BlockState::NeedMore;
                }
            }
        }
        self.insert = if self.strstart < STD_MIN_MATCH - 1 { self.strstart } else { STD_MIN_MATCH - 1 };
        if flush == Z_FINISH {
            self.flush_block_only(true);
            if self.avail_out == 0 {
                return BlockState::FinishStarted;
            }
            return BlockState::FinishDone;
        }
        if self.sym_next != 0 {
            self.flush_block_only(false);
            if self.avail_out == 0 {
                return BlockState::NeedMore;
            }
        }
        BlockState::BlockDone
    }

    // ------------------------------------------------------------ deflate

    /// `deflate(strm, flush)` with `avail_out` bytes of output space.
    /// Returns the zlib result code; the produced bytes are appended to `out`.
    pub fn deflate(&mut self, flush: i32, avail_out: usize, out: &mut Vec<u8>) -> i32 {
        self.out.clear();
        self.avail_out = avail_out;
        let ret = self.deflate_inner(flush);
        out.extend_from_slice(&self.out);
        ret
    }

    fn deflate_inner(&mut self, flush: i32) -> i32 {
        let rank = |f: i32| f * 2 - if f > 4 { 9 } else { 0 };
        let old_flush = self.last_flush;
        self.last_flush = flush;
        if self.pending != 0 {
            self.flush_pending();
            if self.avail_out == 0 {
                self.last_flush = -1;
                return Z_OK;
            }
        } else if self.avail_in == 0 && rank(flush) <= rank(old_flush) && flush != Z_FINISH {
            return Z_BUF_ERROR;
        }
        if self.status == FINISH_STATE && self.avail_in != 0 {
            return Z_BUF_ERROR;
        }
        if self.avail_in != 0 || self.lookahead != 0 || (flush != Z_NO_FLUSH && self.status != FINISH_STATE) {
            let bstate = self.deflate_medium(flush);
            if bstate == BlockState::FinishStarted || bstate == BlockState::FinishDone {
                self.status = FINISH_STATE;
            }
            if bstate == BlockState::NeedMore || bstate == BlockState::FinishStarted {
                if self.avail_out == 0 {
                    self.last_flush = -1;
                }
                return Z_OK;
            }
            if bstate == BlockState::BlockDone {
                // Z_SYNC_FLUSH (and Z_FULL_FLUSH): an empty stored block.
                self.stored_block(None, 0, false);
                self.flush_pending();
                if self.avail_out == 0 {
                    self.last_flush = -1;
                    return Z_OK;
                }
            }
        }
        if flush != Z_FINISH {
            return Z_OK;
        }
        self.flush_pending();
        if self.pending == 0 { Z_STREAM_END } else { Z_OK }
    }
}

/// How the bytes reached .NET's `DeflateStream`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Feed {
    /// `ZipFileExtensions.CreateEntryFromFile`: `FileStream.CopyTo`, whose
    /// pooled buffer is `81920` (or the file length when smaller) rounded up to
    /// a power of two, then `Dispose` (Z_FINISH).
    CopyTo,
    /// `new StreamWriter(entry.Open(), UTF8)` + `Write(string)` + `Dispose`:
    /// 1024-character writes, then `Flush` (Z_SYNC_FLUSH) and `Dispose`.
    /// The text must be ASCII (one byte per character).
    StreamWriter,
}

/// `DeflateStream.DefaultBufferSize`.
const OUT_BUFFER: usize = 8192;

/// The chunk lengths `Stream.CopyTo` passes to `Write` for a file of `len` bytes.
fn copy_to_chunk(len: usize) -> usize {
    let size = len.clamp(1, 81920);
    size.next_power_of_two().max(16)
}

/// The raw deflate stream .NET 10's `DeflateStream(CompressionLevel.Optimal)`
/// writes for `data` delivered as `feed` describes. Empty data writes nothing.
pub fn deflate_dotnet(data: &[u8], feed: Feed) -> Vec<u8> {
    let mut z = Deflater::new();
    let mut out = Vec::new();
    if data.is_empty() {
        return out;
    }
    let chunk = match feed {
        Feed::CopyTo => copy_to_chunk(data.len()),
        Feed::StreamWriter => 1024,
    };
    for piece in data.chunks(chunk) {
        z.set_input(piece);
        while z.avail_in() != 0 {
            z.deflate(Z_NO_FLUSH, OUT_BUFFER, &mut out);
        }
    }
    if feed == Feed::StreamWriter {
        loop {
            let before = out.len();
            let ret = z.deflate(Z_SYNC_FLUSH, OUT_BUFFER, &mut out);
            if ret != Z_OK {
                out.truncate(before);
                break;
            }
        }
    }
    loop {
        if z.deflate(Z_FINISH, OUT_BUFFER, &mut out) == Z_STREAM_END {
            break;
        }
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;
    use carx_inflate::inflate;

    fn roundtrip(data: &[u8], feed: Feed) -> Vec<u8> {
        let packed = deflate_dotnet(data, feed);
        let back = inflate(&packed, data.len() + 16).expect("inflate");
        assert_eq!(back, data);
        packed
    }

    fn lcg(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *seed >> 33
    }

    /// Bytes produced by .NET 10 (zlib-ng 2.2.5) `CreateEntryFromFile(Optimal)`.
    #[test]
    fn matches_dotnet_on_small_known_inputs() {
        assert_eq!(roundtrip(b"hello hello hello hello\n", Feed::CopyTo), [0xCB, 0x48, 0xCD, 0xC9, 0xC9, 0x57, 0xC8, 0x40, 0x27, 0xB9, 0x00]);
        assert_eq!(roundtrip(b"{}", Feed::StreamWriter), [0xAA, 0xAE, 0x05, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00]);
    }

    #[test]
    fn roundtrips() {
        roundtrip(b"a", Feed::CopyTo);
        roundtrip(&b"CarX Drift Racing Online 2 runtime licenses and notices\r\n".repeat(5000), Feed::CopyTo);
        let mut seed = 7;
        let random: Vec<u8> = (0..300_000).map(|_| lcg(&mut seed) as u8).collect();
        roundtrip(&random, Feed::CopyTo);
        let mut mixed = Vec::new();
        for i in 0..400_000u32 {
            let r = lcg(&mut seed);
            if r % 7 == 0 {
                mixed.extend_from_slice(&i.to_le_bytes());
            } else if r % 5 == 0 {
                mixed.extend_from_slice(b"il2cpp_");
            } else {
                mixed.push((r % 40) as u8);
            }
        }
        roundtrip(&mixed, Feed::CopyTo);
        roundtrip(&vec![0u8; 1_100_000], Feed::CopyTo);
        roundtrip(&b"{\r\n  \"version\": \"2.0.0\"\r\n}".repeat(300), Feed::StreamWriter);
    }

    #[test]
    fn copy_to_chunk_sizes() {
        assert_eq!(copy_to_chunk(1), 16);
        assert_eq!(copy_to_chunk(100), 128);
        assert_eq!(copy_to_chunk(81920), 131072);
        assert_eq!(copy_to_chunk(5_000_000), 131072);
    }
    /// Differential check against files written by a .NET 10 oracle:
    /// `<name>.bin` with `<name>.bin.net` (CreateEntryFromFile) and optional
    /// `<name>.bin.sw.net` (StreamWriter). Run with `XTASK_DIFF_DIR` set.
    #[test]
    #[ignore]
    fn differential_against_dotnet() {
        let Some(dir) = std::env::var_os("XTASK_DIFF_DIR") else { return };
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "bin")).collect();
        names.sort();
        let (mut same, mut diff) = (0, 0);
        for p in names {
            let data = std::fs::read(&p).unwrap();
            for (suffix, feed) in [(".net", Feed::CopyTo), (".sw.net", Feed::StreamWriter)] {
                let mut o = p.as_os_str().to_owned();
                o.push(suffix);
                let Ok(want) = std::fs::read(&o) else { continue };
                let got = deflate_dotnet(&data, feed);
                if got == want {
                    same += 1;
                } else {
                    diff += 1;
                    let at = got.iter().zip(&want).position(|(a, b)| a != b).unwrap_or(got.len().min(want.len()));
                    eprintln!("DIFF {} {feed:?}: len {} vs {} first diff at {at}", p.display(), got.len(), want.len());
                }
            }
        }
        eprintln!("differential: {same} identical, {diff} different");
        assert_eq!(diff, 0);
    }
}
