//! [`InstructionSource`] over a parsed x64 (or x86) PE image.
//!
//! * Read-only and file-backed: the image is a byte slice the caller owns.
//!   Nothing here touches process memory or writes to disk.
//! * Image facts, sections, imports, exports, and the `.pdata` unwind index come
//!   from `carx-pe`. The chained unwind root logic (`UNW_FLAG_CHAININFO`, depth
//!   bound [`carx_pe::MAX_CHAIN_DEPTH`]) is resolved once in [`PeSource::new`],
//!   which fails if any chain is invalid, as the Python `NativeImage` did.
//! * Instructions are decoded with [`crate::x86`]. [`PeSource::decode_checked`]
//!   reports undecodable bytes as [`PeSourceError::Decode`]. The trait method
//!   [`InstructionSource::decode_function`] has no error channel, so it returns
//!   the instructions decoded before a failure. Its doc comment says exactly
//!   what it returns.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use carx_pe::{parse, Arch, ImportKind, PeError, PeImage, UnwindIndex, DIR_EXPORT};

use crate::insn::{ExportEntry, ExportTable, Instruction, InstructionSource, SectionInfo};
use crate::x86::{self, DecodeError, Insn};

/// Bytes read for a function with no unwind record. Mirrors the Python
/// `get_data(root, 256)`.
const LEAF_WINDOW: usize = 256;

/// `IMAGE_SCN_MEM_EXECUTE`.
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_MEM_WRITE`.
const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Errors from loading a PE image or from the decoder seam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeSourceError {
    /// The bytes are not a valid PE image, or the unwind chain is invalid.
    Pe(PeError),
    /// Reading the image file failed.
    Io(String),
    /// An instruction could not be decoded. `function_rva` is the function
    /// being decoded; `insn_rva` is the first byte of the failing instruction.
    Decode { function_rva: u64, insn_rva: u64, error: DecodeError },
}

impl fmt::Display for PeSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeSourceError::Pe(e) => write!(f, "PE parse error: {e}"),
            PeSourceError::Io(m) => write!(f, "I/O error: {m}"),
            PeSourceError::Decode { function_rva, insn_rva, error } => write!(
                f,
                "cannot decode instruction at RVA {insn_rva:#x} of function {function_rva:#x}: {error}"
            ),
        }
    }
}

impl std::error::Error for PeSourceError {}

impl From<PeError> for PeSourceError {
    fn from(e: PeError) -> Self {
        PeSourceError::Pe(e)
    }
}

/// The Python stop rule for functions without unwind data: `ret`, `jmp`, or
/// `int3`. `int3` decodes with mnemonic `int3` (class Other), but the check
/// reads its opcode byte (0xCC, at `prefix_len`) directly. `bytes` starts at
/// the instruction.
fn is_terminator(insn: &Insn, bytes: &[u8]) -> bool {
    matches!(insn.mnemonic, "ret" | "jmp") || bytes.get(insn.prefix_len) == Some(&0xCC)
}

/// Reads a whole image file. Read-only; the caller keeps the buffer alive and
/// passes it to [`PeSource::new`].
pub fn read_file(path: impl AsRef<Path>) -> Result<Vec<u8>, PeSourceError> {
    std::fs::read(path.as_ref()).map_err(|e| PeSourceError::Io(format!("{}: {e}", path.as_ref().display())))
}

/// A validated PE image exposed through the [`InstructionSource`] seam.
#[derive(Debug)]
pub struct PeSource<'a> {
    image: PeImage<'a>,
    unwind: UnwindIndex,
    /// IAT slot RVA -> imported name. Ordinal-only imports have no entry.
    imports: BTreeMap<u64, String>,
}

impl<'a> PeSource<'a> {
    /// Parses `bytes` and resolves every unwind chain. Fails if the headers are
    /// malformed or any `.pdata` chain is cyclic, dangling, or deeper than
    /// [`carx_pe::MAX_CHAIN_DEPTH`].
    pub fn new(bytes: &'a [u8]) -> Result<Self, PeSourceError> {
        let image = parse(bytes)?;
        let unwind = image.unwind_index()?;
        let mut imports = BTreeMap::new();
        for imp in &image.imports {
            if let ImportKind::ByName { name, .. } = &imp.kind {
                imports.insert(u64::from(imp.iat_rva), name.clone());
            }
        }
        Ok(PeSource { image, unwind, imports })
    }

    /// The underlying parsed image.
    pub fn image(&self) -> &PeImage<'a> {
        &self.image
    }

    /// The resolved unwind index.
    pub fn unwind(&self) -> &UnwindIndex {
        &self.unwind
    }

    /// Decodes the function at `rva` and reports any decode failure.
    ///
    /// * `rva` is an unwind root with ranges: every range is decoded whole, in
    ///   begin order. A `ret`, `jmp`, or `int3` in the middle does not stop it.
    /// * Otherwise (leaf, or any RVA without ranges): decodes up to 256 bytes
    ///   from `rva`, stopping after the first `ret`, `jmp`, or `int3`, which is
    ///   included.
    /// * Returns `Ok(vec![])` when no bytes are readable at `rva` (absent).
    /// * Returns `Err(PeSourceError::Decode { .. })` when an instruction cannot
    ///   be decoded (VEX, EVEX, XOP, REX2, PadLock, a 66-prefixed relative branch,
    ///   an invalid opcode, or an instruction longer than
    ///   15 bytes).
    ///
    /// Running out of the bounded read in the middle of an instruction is the
    /// end of the function, not an error. This matches capstone and the Python
    /// reference.
    pub fn decode_checked(&self, rva: u64) -> Result<Vec<Instruction>, PeSourceError> {
        match self.decode_parts(rva) {
            (instructions, None) => Ok(instructions),
            (_, Some(error)) => Err(error),
        }
    }

    /// Shared decode logic. Returns the instructions decoded in address order,
    /// and the first decode error if decoding stopped on one.
    fn decode_parts(&self, rva: u64) -> (Vec<Instruction>, Option<PeSourceError>) {
        let mut ranges = self.function_ranges(rva);
        if ranges.is_empty() {
            let bytes = self.read_bytes(rva, LEAF_WINDOW);
            return self.decode_run(rva, rva, &bytes, true);
        }
        ranges.sort_unstable();
        let mut out = Vec::new();
        for (begin, end) in ranges {
            let len = usize::try_from(end.saturating_sub(begin)).unwrap_or(usize::MAX);
            let bytes = self.read_bytes(begin, len);
            let (part, failure) = self.decode_run(rva, begin, &bytes, false);
            out.extend(part);
            if failure.is_some() {
                return (out, failure);
            }
        }
        (out, None)
    }

    /// Decodes `bytes`, which were read from RVA `start`, sequentially.
    fn decode_run(
        &self,
        function_rva: u64,
        start: u64,
        bytes: &[u8],
        stop_at_terminator: bool,
    ) -> (Vec<Instruction>, Option<PeSourceError>) {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off < bytes.len() {
            let insn_rva = start.wrapping_add(off as u64);
            let address = self.image.image_base.wrapping_add(insn_rva);
            match x86::decode(&bytes[off..], address) {
                Ok(insn) => {
                    let stop = stop_at_terminator && is_terminator(&insn, &bytes[off..]);
                    // `decode` never reports a length beyond the slice, and
                    // every instruction is at least one byte long.
                    off += insn.len;
                    out.push(insn.to_instruction());
                    if stop {
                        break;
                    }
                }
                // The bounded read ended inside this instruction.
                Err(DecodeError::Truncated) => break,
                Err(error) => {
                    return (out, Some(PeSourceError::Decode { function_rva, insn_rva, error }));
                }
            }
        }
        (out, None)
    }
}

impl InstructionSource for PeSource<'_> {
    fn image_base(&self) -> u64 {
        self.image.image_base
    }

    fn image_size(&self) -> u64 {
        u64::from(self.image.size_of_image)
    }

    fn is_x64(&self) -> bool {
        self.image.arch == Arch::X64
    }

    fn timestamp(&self) -> u32 {
        self.image.timestamp
    }

    fn sections(&self) -> Vec<SectionInfo> {
        self.image
            .sections
            .iter()
            .map(|s| SectionInfo {
                rva: u64::from(s.virtual_address),
                size: u64::from(s.virtual_size.max(s.size_of_raw_data)),
                executable: s.characteristics & SCN_MEM_EXECUTE != 0,
                writable: s.characteristics & SCN_MEM_WRITE != 0,
            })
            .collect()
    }

    /// Decoded instructions for the function at `rva`, in address order.
    ///
    /// Decoding rules are those of [`PeSource::decode_checked`]: a root decodes
    /// all of its ranges, and any other RVA decodes up to 256 bytes, stopping
    /// after `ret`, `jmp`, or `int3`.
    ///
    /// **On a decode error this does not panic and does not signal the error.**
    /// It returns the instructions decoded before the undecodable one, and
    /// nothing after it. The result is then an incomplete function. These are exactly the instructions `decode_checked` decodes before its error, since both share `decode_parts`. Callers who
    /// need to tell the cases apart must use [`PeSource::decode_checked`].
    ///
    /// Consequently the result is empty in two cases: the function is absent
    /// (no readable bytes), or its first instruction is undecodable. A
    /// non-empty result can still be truncated by an error.
    fn decode_function(&self, rva: u64) -> Vec<Instruction> {
        self.decode_parts(rva).0
    }

    fn function_root(&self, rva: u64) -> Option<u64> {
        let rva = u32::try_from(rva).ok()?;
        self.unwind.root_of(rva).map(u64::from)
    }

    fn function_ranges(&self, root: u64) -> Vec<(u64, u64)> {
        let Ok(root) = u32::try_from(root) else {
            return Vec::new();
        };
        self.unwind
            .ranges_of(root)
            .iter()
            .map(|&(b, e)| (u64::from(b), u64::from(e)))
            .collect()
    }

    /// Up to `len` file-backed bytes at `rva`. Shorter at a section or backing
    /// boundary, and empty when `rva` is not file-backed.
    fn read_bytes(&self, rva: u64, len: usize) -> Vec<u8> {
        u32::try_from(rva)
            .ok()
            .and_then(|r| self.image.get_data(r, len).ok())
            .map(<[u8]>::to_vec)
            .unwrap_or_default()
    }

    fn import_name(&self, rva: u64) -> Option<String> {
        self.imports.get(&rva).cloned()
    }

    /// Named exports only, in ordinal order. `None` when the image has no
    /// export directory.
    fn export_table(&self) -> Option<ExportTable> {
        let dir = self.image.data_directories[DIR_EXPORT];
        if dir.rva == 0 {
            return None;
        }
        let entries = self
            .image
            .exports
            .iter()
            .filter_map(|e| {
                let name = e.name.as_ref()?;
                Some(ExportEntry {
                    name: name.as_bytes().to_vec(),
                    rva: u64::from(e.rva),
                    forwarder: e.forwarder.is_some(),
                })
            })
            .collect();
        Some(ExportTable {
            directory: (u64::from(dir.rva), u64::from(dir.size)),
            entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::Image;
    use crate::insn::Operand;
    use carx_pe::MAX_CHAIN_DEPTH;

    const TIMESTAMP: u32 = 0x6000_0000;
    const SIZE_OF_IMAGE: u32 = 0x4000;
    const BASE64: u64 = 0x1_4000_0000;
    const BASE32: u32 = 0x0040_0000;
    /// Headers are padded to 0x400 so the section table always fits.
    const HEADERS: usize = 0x400;

    fn put16(b: &mut [u8], o: usize, v: u16) {
        b[o..o + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn align(v: usize, a: usize) -> usize {
        v.div_ceil(a) * a
    }

    /// One section for the in-memory image builder.
    struct Sec {
        name: &'static str,
        va: u32,
        chars: u32,
        body: Vec<u8>,
    }

    impl Sec {
        fn new(name: &'static str, va: u32, chars: u32) -> Self {
            Sec { name, va, chars, body: Vec::new() }
        }

        /// Writes `bytes` at `rva`, growing the body as needed.
        fn put(&mut self, rva: u32, bytes: &[u8]) {
            let off = (rva - self.va) as usize;
            if self.body.len() < off + bytes.len() {
                self.body.resize(off + bytes.len(), 0);
            }
            self.body[off..off + bytes.len()].copy_from_slice(bytes);
        }
    }

    /// Builds a valid PE image. `dirs` is `(index, rva, size)`.
    fn build(x64: bool, secs: &[Sec], dirs: &[(usize, u32, u32)]) -> Vec<u8> {
        let mut raw = Vec::new();
        let mut cursor = HEADERS;
        for s in secs {
            let size = align(s.body.len().max(1), 0x200);
            raw.push((cursor, size));
            cursor += size;
        }
        let mut f = vec![0u8; cursor];
        put16(&mut f, 0, 0x5A4D);
        put32(&mut f, 0x3C, 0x80);
        put32(&mut f, 0x80, 0x0000_4550);
        let fh = 0x84;
        let opt_size = if x64 { 240 } else { 224 };
        put16(&mut f, fh, if x64 { 0x8664 } else { 0x014C });
        put16(&mut f, fh + 2, secs.len() as u16);
        put32(&mut f, fh + 4, TIMESTAMP);
        put16(&mut f, fh + 16, opt_size);
        put16(&mut f, fh + 18, 0x2102);
        let oh = fh + 20;
        put16(&mut f, oh, if x64 { 0x20B } else { 0x10B });
        put32(&mut f, oh + 16, 0x1000);
        let fixed = if x64 { 112 } else { 96 };
        if x64 {
            put64(&mut f, oh + 24, BASE64);
        } else {
            put32(&mut f, oh + 28, BASE32);
        }
        put32(&mut f, oh + 32, 0x1000);
        put32(&mut f, oh + 36, 0x200);
        put32(&mut f, oh + 56, SIZE_OF_IMAGE);
        put32(&mut f, oh + 60, HEADERS as u32);
        put16(&mut f, oh + 68, 3);
        put32(&mut f, oh + fixed - 4, 16);
        for &(i, rva, size) in dirs {
            put32(&mut f, oh + fixed + i * 8, rva);
            put32(&mut f, oh + fixed + i * 8 + 4, size);
        }
        let table = oh + opt_size as usize;
        for (i, s) in secs.iter().enumerate() {
            let at = table + i * 40;
            f[at..at + s.name.len()].copy_from_slice(s.name.as_bytes());
            put32(&mut f, at + 8, s.body.len() as u32);
            put32(&mut f, at + 12, s.va);
            put32(&mut f, at + 16, raw[i].1 as u32);
            put32(&mut f, at + 20, raw[i].0 as u32);
            put32(&mut f, at + 36, s.chars);
            f[raw[i].0..raw[i].0 + s.body.len()].copy_from_slice(&s.body);
        }
        f
    }

    const EXEC_CODE: u32 = 0x6000_0020; // code, read, execute
    const READ_DATA: u32 = 0x4000_0040; // initialised data, read
    const WRITE_DATA: u32 = 0xC000_0040; // initialised data, read, write

    /// One RUNTIME_FUNCTION record.
    fn rf(begin: u32, end: u32, unwind: u32) -> [u8; 12] {
        let mut r = [0u8; 12];
        r[0..4].copy_from_slice(&begin.to_le_bytes());
        r[4..8].copy_from_slice(&end.to_le_bytes());
        r[8..12].copy_from_slice(&unwind.to_le_bytes());
        r
    }

    /// UNWIND_INFO with `count` zero-filled code slots, optionally chained.
    fn uw(chained: bool, count: u8) -> Vec<u8> {
        let flags: u8 = if chained { 0x4 } else { 0 };
        let mut v = vec![0x01 | (flags << 3), 0, count, 0];
        v.resize(4 + usize::from(count).div_ceil(2) * 4, 0);
        v
    }

    /// Full fixture: `.text` with three functions, `.rdata` with `.pdata`,
    /// exports (one named, one forwarder, one unnamed), and imports (one
    /// by name, two by ordinal); `.data` is writable.
    ///
    /// Unwind layout:
    /// * `C` 0x1000..0x1020 chained to root `R` (CHAININFO tail -> R)
    /// * `R` 0x1100..0x1140 unchained root
    /// * `D` 0x1200..0x1210 unchained leaf
    fn fixture(x64: bool) -> Vec<u8> {
        let mut text = Sec::new(".text", 0x1000, EXEC_CODE);
        text.put(0x1000, &[0xCC; 0x200]);

        let mut rdata = Sec::new(".rdata", 0x2000, READ_DATA);
        let mut pdata = Vec::new();
        pdata.extend(rf(0x1000, 0x1020, 0x2120)); // C
        pdata.extend(rf(0x1100, 0x1140, 0x2100)); // R
        pdata.extend(rf(0x1200, 0x1210, 0x2140)); // D
        rdata.put(0x2000, &pdata);
        rdata.put(0x2100, &uw(false, 0)); // R
        let mut c_info = uw(true, 0);
        c_info.extend(rf(0x1100, 0x1140, 0x2100)); // chain to R
        rdata.put(0x2120, &c_info);
        rdata.put(0x2140, &uw(false, 0)); // D

        // Export directory at 0x2200, size 0x100 (covers the forwarder string).
        let (funcs, names, ords) = (0x2240u32, 0x2250u32, 0x2258u32);
        let mut ed = [0u8; 40];
        ed[12..16].copy_from_slice(&0x2290u32.to_le_bytes()); // DLL name
        ed[16..20].copy_from_slice(&1u32.to_le_bytes()); // base
        ed[20..24].copy_from_slice(&3u32.to_le_bytes()); // NumberOfFunctions
        ed[24..28].copy_from_slice(&2u32.to_le_bytes()); // NumberOfNames
        ed[28..32].copy_from_slice(&funcs.to_le_bytes());
        ed[32..36].copy_from_slice(&names.to_le_bytes());
        ed[36..40].copy_from_slice(&ords.to_le_bytes());
        rdata.put(0x2200, &ed);
        for (i, f) in [0x1000u32, 0x2280, 0x1200].iter().enumerate() {
            rdata.put(funcs + 4 * i as u32, &f.to_le_bytes());
        }
        rdata.put(names, &0x2260u32.to_le_bytes());
        rdata.put(names + 4, &0x2270u32.to_le_bytes());
        rdata.put(ords, &0u16.to_le_bytes());
        rdata.put(ords + 2, &1u16.to_le_bytes());
        rdata.put(0x2260, b"ApiAlpha\0");
        rdata.put(0x2270, b"ApiFwd\0");
        rdata.put(0x2280, b"KERNEL32.Beep\0");
        rdata.put(0x2290, b"test.dll\0");

        // Import directory at 0x2400: one descriptor, then a null terminator.
        // Thunks (PE32+ 8-byte or PE32 4-byte) list by-name, ordinal, null.
        let flag: u64 = if x64 { 1 << 63 } else { 1 << 31 };
        let thunk = |v: u64| -> Vec<u8> {
            if x64 { v.to_le_bytes().to_vec() } else { (v as u32).to_le_bytes().to_vec() }
        };
        let mut oft = Vec::new();
        oft.extend(thunk(0x2500));
        oft.extend(thunk(flag | 7));
        oft.extend(thunk(0));
        let mut desc = [0u8; 20];
        desc[0..4].copy_from_slice(&0x2440u32.to_le_bytes());
        desc[12..16].copy_from_slice(&0x2480u32.to_le_bytes());
        desc[16..20].copy_from_slice(&0x2460u32.to_le_bytes());
        rdata.put(0x2400, &desc);
        rdata.put(0x2440, &oft);
        rdata.put(0x2460, &oft);
        let mut hn = 7u16.to_le_bytes().to_vec();
        hn.extend_from_slice(b"CreateFileW\0");
        rdata.put(0x2500, &hn);
        rdata.put(0x2480, b"KERNEL32.dll\0");

        let mut data = Sec::new(".data", 0x3000, WRITE_DATA);
        data.put(0x3000, &[0u8; 0x10]);

        build(
            x64,
            &[text, rdata, data],
            &[(0, 0x2200, 0x100), (1, 0x2400, 40), (3, 0x2000, 36)],
        )
    }

    /// `links` chained hops from function 0 to root `links`. Entry `i` is at
    /// 0x1000 + 0x10*i, with unwind info at 0x2200 + 0x20*i.
    fn chain_pe(links: usize) -> Vec<u8> {
        let begin = |i: usize| 0x1000u32 + 0x10 * i as u32;
        let unwind = |i: usize| 0x2200u32 + 0x20 * i as u32;
        let mut text = Sec::new(".text", 0x1000, EXEC_CODE);
        text.put(0x1000, &[0xCC; 0x200]);
        let mut rdata = Sec::new(".rdata", 0x2000, READ_DATA);
        let mut pdata = Vec::new();
        for i in 0..=links {
            pdata.extend(rf(begin(i), begin(i) + 0x10, unwind(i)));
            if i < links {
                let mut info = uw(true, 0);
                info.extend(rf(begin(i + 1), begin(i + 1) + 0x10, unwind(i + 1)));
                rdata.put(unwind(i), &info);
            } else {
                rdata.put(unwind(i), &uw(false, 0));
            }
        }
        rdata.put(0x2000, &pdata);
        build(true, &[text, rdata], &[(3, 0x2000, pdata.len() as u32)])
    }

    #[test]
    fn image_facts_are_reported() {
        let bytes = fixture(true);
        let src = PeSource::new(&bytes).unwrap();
        assert_eq!(src.image_base(), BASE64);
        assert_eq!(src.image_size(), u64::from(SIZE_OF_IMAGE));
        assert!(src.is_x64());
        assert_eq!(src.timestamp(), TIMESTAMP);

        let x86 = fixture(false);
        let src32 = PeSource::new(&x86).unwrap();
        assert!(!src32.is_x64());
        assert_eq!(src32.image_base(), u64::from(BASE32));
    }

    #[test]
    fn sections_carry_execute_and_write_flags() {
        let bytes = fixture(true);
        let src = PeSource::new(&bytes).unwrap();
        let secs = src.sections();
        assert_eq!(secs.len(), 3);
        assert_eq!(secs[0], SectionInfo { rva: 0x1000, size: 0x200, executable: true, writable: false });
        assert_eq!(secs[1].rva, 0x2000);
        assert!(!secs[1].executable && !secs[1].writable);
        assert_eq!(secs[2], SectionInfo { rva: 0x3000, size: 0x200, executable: false, writable: true });
    }

    #[test]
    fn unwind_root_follows_chaininfo_to_root() {
        let bytes = fixture(true);
        let src = PeSource::new(&bytes).unwrap();
        // C is chained, so its root is R. R and D are roots themselves.
        assert_eq!(src.function_root(0x1010), Some(0x1100));
        assert_eq!(src.function_root(0x1110), Some(0x1100));
        assert_eq!(src.function_root(0x1205), Some(0x1200));
        assert_eq!(src.function_root(0x1140), None, "R's end is exclusive");
        assert_eq!(src.function_root(0x1500), None);
        assert_eq!(
            src.function_ranges(0x1100),
            vec![(0x1000, 0x1020), (0x1100, 0x1140)]
        );
        assert_eq!(src.function_ranges(0x1000), Vec::new(), "C is not a root");
        // The analysis wrapper must agree.
        let img = Image::new(&src);
        assert_eq!(img.root_or_self(0x1010), 0x1100);
        assert_eq!(img.root_or_self(0x1500), 0x1500);
    }

    #[test]
    fn chain_at_depth_limit_resolves_and_beyond_is_rejected() {
        let ok = chain_pe(MAX_CHAIN_DEPTH);
        let src = PeSource::new(&ok).expect("chain of exactly the limit is accepted");
        let root = 0x1000 + 0x10 * MAX_CHAIN_DEPTH as u64;
        assert_eq!(src.function_root(0x1000), Some(root));
        assert_eq!(src.function_ranges(root).len(), MAX_CHAIN_DEPTH + 1);

        let too_deep = chain_pe(MAX_CHAIN_DEPTH + 1);
        match PeSource::new(&too_deep) {
            Err(PeSourceError::Pe(PeError::Invalid(msg))) => {
                assert_eq!(msg, "native unwind chaining exceeds its depth bound");
            }
            other => panic!("expected depth-bound error, got {other:?}"),
        }
    }

    #[test]
    fn read_bytes_is_bounded_and_file_backed() {
        let bytes = fixture(true);
        let src = PeSource::new(&bytes).unwrap();
        assert_eq!(src.read_bytes(0x1000, 4), vec![0xCC; 4]);
        // A read that starts inside a section but runs past its backing is truncated.
        let tail = src.read_bytes(0x23F0, 64);
        assert!(tail.len() <= 64 && !tail.is_empty());
        assert!(src.read_bytes(0x5000, 8).is_empty(), "unmapped RVA");
        assert!(src.read_bytes(u64::MAX, 8).is_empty(), "does not fit in u32");
        // The C string used by the analysis wrapper.
        let img = Image::new(&src);
        assert_eq!(img.read_c_string(0x2260).as_deref(), Some("ApiAlpha"));
    }

    #[test]
    fn import_name_maps_iat_slot_to_name() {
        let bytes = fixture(true);
        let src = PeSource::new(&bytes).unwrap();
        assert_eq!(src.import_name(0x2460).as_deref(), Some("CreateFileW"));
        assert_eq!(src.import_name(0x2468), None, "ordinal-only import");
        assert_eq!(src.import_name(0x2470), None);
        assert_eq!(src.import_name(0x9999), None);
    }

    #[test]
    fn export_table_lists_named_exports_with_forwarder_flag() {
        let bytes = fixture(true);
        let src = PeSource::new(&bytes).unwrap();
        let table = src.export_table().expect("has an export directory");
        assert_eq!(table.directory, (0x2200, 0x100));
        assert_eq!(table.entries.len(), 2, "unnamed export is skipped");
        assert_eq!(
            table.entries[0],
            ExportEntry { name: b"ApiAlpha".to_vec(), rva: 0x1000, forwarder: false }
        );
        assert_eq!(
            table.entries[1],
            ExportEntry { name: b"ApiFwd".to_vec(), rva: 0x2280, forwarder: true }
        );
    }

    /// Image with one `.text` section holding `code` fragments (RVA, bytes),
    /// and `.pdata` holding `records` (begin, end, unwind RVA). `blobs` are
    /// extra `.rdata` payloads (RVA, bytes) for unwind info. `.text` is 0x800
    /// bytes of `int3`, so a leaf RVA such as 0x1300 has `int3` after its code.
    fn code_pe(code: &[(u32, Vec<u8>)], records: &[(u32, u32, u32)], blobs: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut text = Sec::new(".text", 0x1000, EXEC_CODE);
        text.put(0x1000, &[0xCC; 0x800]);
        for (rva, bytes) in code {
            text.put(*rva, bytes);
        }
        let mut rdata = Sec::new(".rdata", 0x2000, READ_DATA);
        let mut pdata = Vec::new();
        for &(b, e, u) in records {
            pdata.extend(rf(b, e, u));
        }
        rdata.put(0x2000, &pdata);
        for (rva, bytes) in blobs {
            rdata.put(*rva, bytes);
        }
        build(true, &[text, rdata], &[(3, 0x2000, pdata.len() as u32)])
    }

    /// Function body used across the tests: push rbp; mov rbp,rsp;
    /// lea rax,[rip+0x10]; call rel32 (-0x100); ret.
    fn prologue_body() -> Vec<u8> {
        vec![
            0x55, // push rbp
            0x48, 0x89, 0xE5, // mov rbp, rsp
            0x48, 0x8D, 0x05, 0x10, 0, 0, 0, // lea rax, [rip+0x10]
            0xE8, 0x00, 0xFF, 0xFF, 0xFF, // call rel32 = -0x100
            0xC3, // ret
        ]
    }

    #[test]
    fn leaf_function_decodes_prologue_and_stops_at_ret() {
        // 0x1300 has no unwind record, so it is a leaf: decode up to ret.
        let bytes = code_pe(&[(0x1300, prologue_body())], &[], &[]);
        let src = PeSource::new(&bytes).unwrap();
        assert_eq!(src.function_root(0x1300), None);
        let ins = src.decode_checked(0x1300).unwrap();
        // The int3 padding after ret is not decoded.
        let mnems: Vec<&str> = ins.iter().map(|i| i.mnemonic.as_str()).collect();
        assert_eq!(mnems, vec!["push", "mov", "lea", "call", "ret"]);
        let sizes: Vec<u64> = ins.iter().map(|i| i.size).collect();
        assert_eq!(sizes, vec![1, 3, 7, 5, 1]);
        let base = BASE64;
        let addrs: Vec<u64> = ins.iter().map(|i| i.address).collect();
        assert_eq!(addrs, vec![base + 0x1300, base + 0x1301, base + 0x1304, base + 0x130B, base + 0x1310]);
        // push rbp: one register operand, not a write of an explicit operand.
        assert_eq!(ins[0].operands, vec![Operand::reg("rbp", 8)]);
        assert_eq!(ins[0].writes, vec!["rsp".to_string()]);
        // mov rbp, rsp: dst rbp, src rsp.
        assert_eq!(ins[1].operands, vec![Operand::reg("rbp", 8), Operand::reg("rsp", 8)]);
        // lea rax, [rip+0x10]: base rip, disp 0x10, no index.
        assert_eq!(ins[2].operands[0], Operand::reg("rax", 8));
        assert_eq!(ins[2].operands[1], Operand::mem(Some("rip"), None, 0x10, 0));
        // call rel32 resolves to base+0x1310-0x100 = 0x1210.
        assert_eq!(ins[3].mnemonic, "call");
        assert_eq!(ins[3].operands, vec![Operand::imm((base + 0x1310 - 0x100) as i64, 8)]);
        assert_eq!(ins[4].mnemonic, "ret");
    }

    #[test]
    fn decode_function_matches_checked_on_success() {
        let bytes = code_pe(&[(0x1300, prologue_body())], &[], &[]);
        let src = PeSource::new(&bytes).unwrap();
        assert_eq!(src.decode_function(0x1300), src.decode_checked(0x1300).unwrap());
    }

    #[test]
    fn leaf_stops_at_int3_and_at_jmp() {
        // A leaf that starts with int3 decodes exactly that one instruction.
        let bytes = code_pe(&[], &[], &[]);
        let src = PeSource::new(&bytes).unwrap();
        let ins = src.decode_checked(0x1300).unwrap();
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "int3");
        assert_eq!(ins[0].size, 1);

        // jmp rel8 stops the leaf, and the bytes after it are not decoded.
        let bytes = code_pe(&[(0x1300, vec![0x90, 0xEB, 0x00, 0x90, 0xC3])], &[], &[]);
        let src = PeSource::new(&bytes).unwrap();
        let mnems: Vec<String> = src.decode_checked(0x1300).unwrap().into_iter().map(|i| i.mnemonic).collect();
        assert_eq!(mnems, vec!["nop", "jmp"]);
    }

    #[test]
    fn leaf_is_capped_at_256_bytes() {
        // 256 one-byte nops with no terminator: decoding stops at the window.
        let bytes = code_pe(&[(0x1300, vec![0x90; 300])], &[], &[]);
        let src = PeSource::new(&bytes).unwrap();
        let ins = src.decode_checked(0x1300).unwrap();
        assert_eq!(ins.len(), 256);
        assert_eq!(ins.last().unwrap().address, BASE64 + 0x1300 + 255);
    }

    #[test]
    fn root_decodes_every_range_and_does_not_stop_at_ret_or_int3() {
        // R (0x1100..0x1140) unchained. C (0x1000..0x1020) is chained to R and
        // starts with `ret`. Unwind info: R at 0x2100, C's blob at 0x2120.
        let mut c_info = uw(true, 0);
        c_info.extend(rf(0x1100, 0x1140, 0x2100));
        let body_r = prologue_body(); // 0x1100..0x1111
        let bytes = code_pe(
            &[(0x1000, vec![0xC3, 0xCC, 0x55, 0xC3, 0xCC, 0xCC]), (0x1100, body_r.clone())],
            &[(0x1100, 0x1140, 0x2100), (0x1000, 0x1020, 0x2120)],
            &[(0x2100, uw(false, 0)), (0x2120, c_info)],
        );
        let src = PeSource::new(&bytes).unwrap();
        assert_eq!(src.function_root(0x1000), Some(0x1100));
        let ins = src.decode_checked(0x1100).unwrap();
        // Ranges in begin order: all of C (0x1000..0x1020, 32 bytes), then all
        // of R (0x1100..0x1140, 64 bytes). Nothing stops early. C decodes as
        // ret, int3, push, ret, int3, int3, then 26 int3s.
        assert_eq!(ins.len(), 32 + 64 - 17 + 5, "32 bytes of C, plus R's 17 bytes of code and 47 bytes of pad");
        let c_part = &ins[..32];
        assert_eq!(c_part[0].mnemonic, "ret");
        assert_eq!(c_part[2].mnemonic, "push");
        assert_eq!(c_part[3].mnemonic, "ret");
        let mut expected_addr = BASE64 + 0x1000;
        for i in c_part {
            assert_eq!(i.address, expected_addr, "contiguous inside C");
            expected_addr += i.size;
        }
        // R: push, mov, lea, call, ret, then R's own int3 pad (decoded too).
        let r_part: Vec<&str> = ins[32..].iter().map(|i| i.mnemonic.as_str()).collect();
        assert_eq!(&r_part[..5], ["push", "mov", "lea", "call", "ret"]);
        assert!(r_part[5..].iter().all(|m| *m == "int3"));
        assert_eq!(r_part.len(), 5 + 47);
    }

    #[test]
    fn range_truncated_mid_instruction_is_end_of_function_not_error() {
        // R at 0x1400..0x1403 holds a 3-byte prefix of `lea rax,[rip+x]`.
        let bytes = code_pe(
            &[(0x1400, vec![0x48, 0x8D, 0x05])],
            &[(0x1400, 0x1403, 0x2100)],
            &[(0x2100, uw(false, 0))],
        );
        let src = PeSource::new(&bytes).unwrap();
        assert_eq!(src.decode_checked(0x1400).unwrap(), Vec::new());
        assert!(src.decode_function(0x1400).is_empty());
    }

    #[test]
    fn invalid_opcode_is_an_explicit_decode_error() {
        // push rbp; D6 (invalid in 64-bit mode); ret
        let bytes = code_pe(&[(0x1300, vec![0x55, 0xD6, 0xC3])], &[], &[]);
        let src = PeSource::new(&bytes).unwrap();
        match src.decode_checked(0x1300) {
            Err(PeSourceError::Decode { function_rva, insn_rva, error }) => {
                assert_eq!(function_rva, 0x1300);
                assert_eq!(insn_rva, 0x1301, "D6 starts after push");
                assert_eq!(error, DecodeError::InvalidOpcode { map: crate::x86::OpcodeMap::OneByte, opcode: 0xD6 });
            }
            other => panic!("expected Decode error, got {other:?}"),
        }
        // The infallible path does not panic. It keeps the decoded prefix only.
        let partial = src.decode_function(0x1300);
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].mnemonic, "push");
    }

    #[test]
    fn undecodable_first_instruction_gives_empty_from_infallible_path() {
        // 0x06 (push es) is invalid in 64-bit mode.
        let bytes = code_pe(&[(0x1300, vec![0x06, 0xC3])], &[], &[]);
        let src = PeSource::new(&bytes).unwrap();
        assert_eq!(
            src.decode_checked(0x1300).unwrap_err(),
            PeSourceError::Decode {
                function_rva: 0x1300,
                insn_rva: 0x1300,
                error: DecodeError::InvalidOpcode { map: crate::x86::OpcodeMap::OneByte, opcode: 0x06 },
            }
        );
        assert!(src.decode_function(0x1300).is_empty());
    }

    #[test]
    fn decode_error_inside_a_later_range_keeps_earlier_ranges() {
        // C (0x1000..0x1002) is fine. R (0x1100..0x1102) starts with D6 (invalid).
        let mut c_info = uw(true, 0);
        c_info.extend(rf(0x1100, 0x1102, 0x2100));
        let bytes = code_pe(
            &[(0x1000, vec![0x90, 0x90]), (0x1100, vec![0xD6, 0xD6])],
            &[(0x1100, 0x1102, 0x2100), (0x1000, 0x1002, 0x2120)],
            &[(0x2100, uw(false, 0)), (0x2120, c_info)],
        );
        let src = PeSource::new(&bytes).unwrap();
        match src.decode_checked(0x1100) {
            Err(PeSourceError::Decode { insn_rva: 0x1100, .. }) => {}
            other => panic!("expected decode error at 0x1100, got {other:?}"),
        }
        let partial = src.decode_function(0x1100);
        assert_eq!(partial.len(), 2, "C's two nops survive; R's D6 is dropped");
        assert!(partial.iter().all(|i| i.mnemonic == "nop"));
    }

    #[test]
    fn absent_function_is_empty_not_error() {
        let bytes = code_pe(&[], &[], &[]);
        let src = PeSource::new(&bytes).unwrap();
        assert_eq!(src.decode_checked(0x5000).unwrap(), Vec::new());
        assert!(src.decode_function(0x5000).is_empty());
    }

    #[test]
    fn fixture_root_decodes_without_panicking() {
        // R and C in the shared fixture are int3 padding, one byte each.
        let bytes = fixture(true);
        let src = PeSource::new(&bytes).unwrap();
        let ins = src.decode_checked(0x1100).unwrap();
        assert_eq!(ins.len(), 0x20 + 0x40);
        assert!(ins.iter().all(|i| i.mnemonic == "int3" && i.size == 1));
        assert_eq!(src.decode_function(0x1100).len(), 0x20 + 0x40);
    }

    #[test]
    fn image_without_exception_or_export_directory() {
        let mut text = Sec::new(".text", 0x1000, EXEC_CODE);
        text.put(0x1000, &[0xC3; 16]);
        let bytes = build(true, &[text], &[]);
        let src = PeSource::new(&bytes).unwrap();
        assert!(src.export_table().is_none());
        assert_eq!(src.function_root(0x1000), None);
        assert!(src.function_ranges(0x1000).is_empty());
    }

    #[test]
    fn rejects_non_pe_bytes_and_missing_files() {
        assert_eq!(
            PeSource::new(&[1, 2, 3]).unwrap_err(),
            PeSourceError::Pe(PeError::BadDosSignature)
        );
        assert!(matches!(
            PeSource::new(&[]),
            Err(PeSourceError::Pe(PeError::OutOfBounds { .. }))
        ));
        let missing = std::env::temp_dir().join("carx-pe-source-does-not-exist.bin");
        assert!(matches!(read_file(&missing), Err(PeSourceError::Io(_))));
    }
}
