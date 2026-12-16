//! Unit tests using handcrafted buffers and a minimal in-memory PE builder.

use crate::{parse, Arch, ImportKind, OptionalKind, PeError, MAX_CHAIN_DEPTH};

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Description of a section for the builder.
struct Sec {
    name: &'static str,
    va: u32,
    vsize: u32,
    raw_ptr: u32,
    raw_size: u32,
    chars: u32,
}

/// Builds a minimal, valid PE with one section covering RVA 0x1000..
/// (file offset 0x400). `x64` selects PE32+; `data` fills the section body
/// and is written at section-relative offsets by the caller.
struct Builder {
    x64: bool,
    sections: Vec<Sec>,
    dirs: Vec<(usize, u32, u32)>,
    body: Vec<u8>,
    body_va: u32,
}

const HDR_SIZE: u32 = 0x200;
const BODY_RAW: u32 = 0x400;

impl Builder {
    fn new(x64: bool) -> Self {
        Builder {
            x64,
            sections: Vec::new(),
            dirs: Vec::new(),
            body: vec![0; 0x200],
            body_va: 0x1000,
        }
    }

    /// Places `bytes` at RVA `rva` inside the single data section.
    fn put(&mut self, rva: u32, bytes: &[u8]) {
        let off = (rva - self.body_va) as usize;
        if self.body.len() < off + bytes.len() {
            self.body.resize(off + bytes.len(), 0);
        }
        self.body[off..off + bytes.len()].copy_from_slice(bytes);
    }

    fn dir(&mut self, index: usize, rva: u32, size: u32) {
        self.dirs.push((index, rva, size));
    }

    fn build(mut self) -> Vec<u8> {
        let raw_size = align(self.body.len() as u32, 0x200);
        self.body.resize(raw_size as usize, 0);
        self.sections.push(Sec {
            name: ".rdata",
            va: self.body_va,
            vsize: self.body.len() as u32,
            raw_ptr: BODY_RAW,
            raw_size,
            chars: 0x4000_0040,
        });
        let mut f = vec![0u8; (BODY_RAW + raw_size) as usize];
        // DOS header.
        put16(&mut f, 0, 0x5A4D);
        put32(&mut f, 0x3C, 0x80);
        // NT signature + COFF header at 0x80.
        put32(&mut f, 0x80, 0x0000_4550);
        let opt_size: u16 = if self.x64 { 240 } else { 224 };
        let fh = 0x84;
        put16(&mut f, fh, if self.x64 { 0x8664 } else { 0x014C });
        put16(&mut f, fh + 2, self.sections.len() as u16);
        put32(&mut f, fh + 4, 0x6000_0000);
        put16(&mut f, fh + 16, opt_size);
        put16(&mut f, fh + 18, 0x2102);
        // Optional header.
        let oh = fh + 20;
        put16(&mut f, oh, if self.x64 { 0x20B } else { 0x10B });
        put32(&mut f, oh + 16, 0x1000); // entry point
        let fixed = if self.x64 { 112 } else { 96 };
        if self.x64 {
            put64(&mut f, oh + 24, 0x1_4000_0000);
        } else {
            put32(&mut f, oh + 28, 0x0040_0000);
        }
        put32(&mut f, oh + 32, 0x1000); // section alignment
        put32(&mut f, oh + 36, 0x200); // file alignment
        put32(&mut f, oh + 56, 0x2000); // size of image
        put32(&mut f, oh + 60, HDR_SIZE); // size of headers
        put16(&mut f, oh + 68, 3); // subsystem
        put32(&mut f, oh + fixed - 4, 16); // NumberOfRvaAndSizes
        for &(i, rva, size) in &self.dirs {
            put32(&mut f, oh + fixed + i * 8, rva);
            put32(&mut f, oh + fixed + i * 8 + 4, size);
        }
        // Section table.
        let st = oh + opt_size as usize;
        for (i, s) in self.sections.iter().enumerate() {
            let at = st + i * 40;
            let name = s.name.as_bytes();
            f[at..at + name.len()].copy_from_slice(name);
            put32(&mut f, at + 8, s.vsize);
            put32(&mut f, at + 12, s.va);
            put32(&mut f, at + 16, s.raw_size);
            put32(&mut f, at + 20, s.raw_ptr);
            put32(&mut f, at + 36, s.chars);
        }
        f[BODY_RAW as usize..].copy_from_slice(&self.body);
        f
    }
}

fn align(v: u32, a: u32) -> u32 {
    v.div_ceil(a) * a
}

/// Builds an export directory at RVA 0x1000 with the given names and
/// functions. Returns the builder and the directory size.
fn export_image(
    base: u32,
    funcs: &[u32],
    names: &[(&str, u16)],
    x64: bool,
) -> Vec<u8> {
    let mut b = Builder::new(x64);
    let dir_rva = 0x1000u32;
    let mut cur = dir_rva + 40;
    let funcs_rva = cur;
    cur += 4 * funcs.len() as u32;
    let names_rva = cur;
    cur += 4 * names.len() as u32;
    let ords_rva = cur;
    cur += 2 * names.len() as u32;
    let mut name_strs = Vec::new();
    for (n, _) in names {
        name_strs.push(cur);
        cur += n.len() as u32 + 1;
    }
    let dll_name_rva = cur;
    cur += 16;
    let dir_size = cur - dir_rva;

    let mut d = [0u8; 40];
    d[12..16].copy_from_slice(&dll_name_rva.to_le_bytes());
    d[16..20].copy_from_slice(&base.to_le_bytes());
    d[20..24].copy_from_slice(&(funcs.len() as u32).to_le_bytes());
    d[24..28].copy_from_slice(&(names.len() as u32).to_le_bytes());
    d[28..32].copy_from_slice(&funcs_rva.to_le_bytes());
    d[32..36].copy_from_slice(&names_rva.to_le_bytes());
    d[36..40].copy_from_slice(&ords_rva.to_le_bytes());
    b.put(dir_rva, &d);
    for (i, f) in funcs.iter().enumerate() {
        b.put(funcs_rva + 4 * i as u32, &f.to_le_bytes());
    }
    for (i, (_, ord)) in names.iter().enumerate() {
        b.put(names_rva + 4 * i as u32, &name_strs[i].to_le_bytes());
        b.put(ords_rva + 2 * i as u32, &ord.to_le_bytes());
    }
    for (i, (n, _)) in names.iter().enumerate() {
        let mut s = n.as_bytes().to_vec();
        s.push(0);
        b.put(name_strs[i], &s);
    }
    let mut dll = b"test.dll".to_vec();
    dll.push(0);
    b.put(dll_name_rva, &dll);
    b.dir(0, dir_rva, dir_size);
    b.build()
}

#[test]
fn rejects_empty_input() {
    assert_eq!(parse(&[]).unwrap_err(), PeError::OutOfBounds { offset: 0, len: 2 });
}

#[test]
fn rejects_bad_dos_signature() {
    let mut f = vec![0u8; 0x100];
    f[0] = b'Z';
    f[1] = b'M';
    assert_eq!(parse(&f).unwrap_err(), PeError::BadDosSignature);
}

#[test]
fn rejects_truncated_e_lfanew() {
    let mut f = vec![0u8; 0x40];
    put16(&mut f, 0, 0x5A4D);
    put32(&mut f, 0x3C, 0x1000);
    assert!(matches!(parse(&f), Err(PeError::OutOfBounds { .. })));
}

#[test]
fn rejects_bad_nt_signature() {
    let mut f = vec![0u8; 0x200];
    put16(&mut f, 0, 0x5A4D);
    put32(&mut f, 0x3C, 0x80);
    f[0x80..0x84].copy_from_slice(b"XX\0\0");
    assert_eq!(parse(&f).unwrap_err(), PeError::BadNtSignature);
}

#[test]
fn rejects_unsupported_machine() {
    let mut f = Builder::new(true).build();
    put16(&mut f, 0x84, 0xAA64); // ARM64
    assert_eq!(parse(&f).unwrap_err(), PeError::UnsupportedMachine(0xAA64));
}

#[test]
fn rejects_unsupported_optional_magic() {
    let mut f = Builder::new(true).build();
    put16(&mut f, 0x84 + 20, 0x0107); // ROM image
    assert_eq!(parse(&f).unwrap_err(), PeError::UnsupportedOptionalMagic(0x107));
}

#[test]
fn rejects_machine_magic_mismatch() {
    let mut f = Builder::new(true).build();
    put16(&mut f, 0x84, 0x014C); // x86 machine with PE32+ magic
    assert!(matches!(parse(&f), Err(PeError::InconsistentHeaders(_))));
}

#[test]
fn rejects_truncated_section_table() {
    let mut f = Builder::new(false).build();
    put16(&mut f, 0x84 + 2, 1000); // claim far more sections than exist
    assert!(matches!(parse(&f), Err(PeError::OutOfBounds { .. })));
}

#[test]
fn parses_minimal_pe32_and_pe32plus() {
    for x64 in [false, true] {
        let f = Builder::new(x64).build();
        let img = parse(&f).expect("minimal image parses");
        assert_eq!(img.arch, if x64 { Arch::X64 } else { Arch::X86 });
        assert_eq!(
            img.kind,
            if x64 { OptionalKind::Pe32Plus } else { OptionalKind::Pe32 }
        );
        assert_eq!(img.sections.len(), 1);
        assert_eq!(img.sections[0].name, ".rdata");
        assert_eq!(img.sections[0].virtual_address, 0x1000);
        assert_eq!(img.entry_point_rva, 0x1000);
        assert_eq!(img.image_base, if x64 { 0x1_4000_0000 } else { 0x40_0000 });
        assert!(img.exports.is_empty());
        assert!(img.imports.is_empty());
    }
}

#[test]
fn rva_to_offset_and_bytes() {
    let f = Builder::new(true).build();
    let img = parse(&f).unwrap();
    assert_eq!(img.rva_to_offset(0x1000), Some(0x400));
    assert_eq!(img.rva_to_offset(0x1010), Some(0x410));
    // Headers map identically to file offsets.
    assert_eq!(img.rva_to_offset(0x10), Some(0x10));
    // Unbacked RVAs.
    assert_eq!(img.rva_to_offset(0x5000), None);
    assert!(matches!(img.bytes_at_rva(0x5000, 1), Err(PeError::RvaUnmapped(0x5000))));
}

#[test]
fn exports_by_name_ordinal_and_forwarder() {
    // Ordinal base 1. Two functions: index 0 named "Alpha" (ord 0),
    // index 1 named "Beta" (ord 1), index 2 unnamed with ordinal 2.
    // Function RVAs point into the section (0x1100 etc.) and one is a
    // forwarder pointing inside the export directory.
    let mut b = Builder::new(true);
    let dir_rva = 0x1000u32;
    let fwd_str_rva = 0x1200u32;
    // Real code lives outside the export directory range (0x1000..0x1300).
    let funcs = [0x1400u32, fwd_str_rva, 0x1420];
    let funcs_rva = dir_rva + 40;
    let names_rva = funcs_rva + 12;
    let ords_rva = names_rva + 8;
    let alpha_rva = 0x1300u32;
    let fwd_rva = 0x1310u32;
    let dir_size = 0x300u32; // export range 0x1000..0x1300 covers fwd string at 0x1200
    let mut d = [0u8; 40];
    d[16..20].copy_from_slice(&1u32.to_le_bytes());
    d[20..24].copy_from_slice(&3u32.to_le_bytes());
    d[24..28].copy_from_slice(&2u32.to_le_bytes());
    d[28..32].copy_from_slice(&funcs_rva.to_le_bytes());
    d[32..36].copy_from_slice(&names_rva.to_le_bytes());
    d[36..40].copy_from_slice(&ords_rva.to_le_bytes());
    b.put(dir_rva, &d);
    for (i, f) in funcs.iter().enumerate() {
        b.put(funcs_rva + 4 * i as u32, &f.to_le_bytes());
    }
    b.put(names_rva, &alpha_rva.to_le_bytes());
    b.put(names_rva + 4, &fwd_rva.to_le_bytes());
    b.put(ords_rva, &0u16.to_le_bytes());
    b.put(ords_rva + 2, &1u16.to_le_bytes());
    b.put(alpha_rva, b"Alpha\0");
    b.put(fwd_rva, b"Fwd\0");
    b.put(fwd_str_rva, b"NTDLL.RtlAlloc\0");
    b.put(0x1420, &[0xC3]);
    b.put(0x1400, &[0xC3]);
    b.dir(0, dir_rva, dir_size);
    let f = b.build();
    let img = parse(&f).unwrap();

    assert_eq!(img.exports.len(), 3);
    let alpha = img.find_export("Alpha").expect("Alpha");
    assert_eq!(alpha.ordinal, 1);
    assert_eq!(alpha.rva, 0x1400);
    assert!(alpha.forwarder.is_none());

    let fwd = img.find_export("Fwd").expect("Fwd");
    assert_eq!(fwd.ordinal, 2);
    assert_eq!(fwd.forwarder.as_deref(), Some("NTDLL.RtlAlloc"));

    let unnamed = img.find_export_by_ordinal(3).expect("unnamed");
    assert_eq!(unnamed.name, None);
    assert_eq!(unnamed.rva, 0x1420);

    assert!(img.find_export("Missing").is_none());
    assert!(img.find_export("alpha").is_none(), "lookup is case-sensitive");
}

#[test]
fn export_names_exceeding_functions_is_error() {
    let mut b = Builder::new(false);
    let dir_rva = 0x1000u32;
    let mut d = [0u8; 40];
    d[20..24].copy_from_slice(&1u32.to_le_bytes());
    d[24..28].copy_from_slice(&5u32.to_le_bytes());
    b.put(dir_rva, &d);
    b.dir(0, dir_rva, 40);
    let f = b.build();
    assert!(matches!(parse(&f), Err(PeError::Invalid(_))));
}

#[test]
fn export_ordinal_out_of_range_is_error() {
    let mut b = Builder::new(false);
    let dir_rva = 0x1000u32;
    let funcs_rva = 0x1100u32;
    let names_rva = 0x1110u32;
    let ords_rva = 0x1120u32;
    let mut d = [0u8; 40];
    d[20..24].copy_from_slice(&1u32.to_le_bytes());
    d[24..28].copy_from_slice(&1u32.to_le_bytes());
    d[28..32].copy_from_slice(&funcs_rva.to_le_bytes());
    d[32..36].copy_from_slice(&names_rva.to_le_bytes());
    d[36..40].copy_from_slice(&ords_rva.to_le_bytes());
    b.put(dir_rva, &d);
    b.put(funcs_rva, &0x1200u32.to_le_bytes());
    b.put(names_rva, &0x1130u32.to_le_bytes());
    b.put(ords_rva, &7u16.to_le_bytes());
    b.put(0x1130, b"X\0");
    b.dir(0, dir_rva, 40);
    let f = b.build();
    assert!(matches!(parse(&f), Err(PeError::Invalid(_))));
}

#[test]
fn export_name_rva_unmapped_is_error() {
    let mut b = Builder::new(false);
    let dir_rva = 0x1000u32;
    let funcs_rva = 0x1100u32;
    let names_rva = 0x1110u32;
    let ords_rva = 0x1120u32;
    let mut d = [0u8; 40];
    d[20..24].copy_from_slice(&1u32.to_le_bytes());
    d[24..28].copy_from_slice(&1u32.to_le_bytes());
    d[28..32].copy_from_slice(&funcs_rva.to_le_bytes());
    d[32..36].copy_from_slice(&names_rva.to_le_bytes());
    d[36..40].copy_from_slice(&ords_rva.to_le_bytes());
    b.put(dir_rva, &d);
    b.put(funcs_rva, &0x1200u32.to_le_bytes());
    b.put(names_rva, &0x9000u32.to_le_bytes()); // unbacked
    b.put(ords_rva, &0u16.to_le_bytes());
    b.dir(0, dir_rva, 40);
    let f = b.build();
    assert!(matches!(parse(&f), Err(PeError::RvaUnmapped(0x9000))));
}

#[test]
fn unterminated_export_name_is_error() {
    // Name bytes run to the end of the section with no NUL.
    let mut b = Builder::new(false);
    let dir_rva = 0x1000u32;
    let funcs_rva = 0x1100u32;
    let names_rva = 0x1110u32;
    let ords_rva = 0x1120u32;
    // Last 12 bytes of the section: no NUL terminator anywhere after them.
    let name_rva = 0x1000u32 + 0x200 - 12;
    let mut d = [0u8; 40];
    d[20..24].copy_from_slice(&1u32.to_le_bytes());
    d[24..28].copy_from_slice(&1u32.to_le_bytes());
    d[28..32].copy_from_slice(&funcs_rva.to_le_bytes());
    d[32..36].copy_from_slice(&names_rva.to_le_bytes());
    d[36..40].copy_from_slice(&ords_rva.to_le_bytes());
    b.put(dir_rva, &d);
    b.put(funcs_rva, &0x1200u32.to_le_bytes());
    b.put(names_rva, &name_rva.to_le_bytes());
    b.put(ords_rva, &0u16.to_le_bytes());
    b.put(name_rva, b"NoTerminator");
    b.dir(0, dir_rva, 40);
    let f = b.build();
    assert_eq!(
        parse(&f).unwrap_err(),
        PeError::Invalid("unterminated string")
    );
}

fn import_image(x64: bool) -> Vec<u8> {
    // Import directory at 0x1000:
    //   desc[0]: OFT 0x1100, name 0x1200, FT 0x1140 (thunks: by-name, ordinal, null)
    //   desc[1]: null terminator
    let mut b = Builder::new(x64);
    let (tsize, flag): (usize, u64) = if x64 { (8, 1 << 63) } else { (4, 1 << 31) };
    let oft = 0x1100u32;
    let ft = 0x1140u32;
    let hn = 0x1180u32; // hint/name entry
    let ord_flag = flag;
    let thunk_val = |v: u64| -> Vec<u8> {
        if tsize == 8 {
            v.to_le_bytes().to_vec()
        } else {
            (v as u32).to_le_bytes().to_vec()
        }
    };
    let mut oft_bytes = Vec::new();
    oft_bytes.extend(thunk_val(hn as u64));
    oft_bytes.extend(thunk_val(ord_flag | 42));
    oft_bytes.extend(thunk_val(0));
    b.put(oft, &oft_bytes);
    b.put(ft, &oft_bytes);
    // hint/name: hint 0x0007, "CreateFileW"
    let mut hnb = 7u16.to_le_bytes().to_vec();
    hnb.extend_from_slice(b"CreateFileW\0");
    b.put(hn, &hnb);
    // desc[0]
    let mut desc = [0u8; 40];
    desc[0..4].copy_from_slice(&oft.to_le_bytes());
    desc[12..16].copy_from_slice(&0x1200u32.to_le_bytes());
    desc[16..20].copy_from_slice(&ft.to_le_bytes());
    b.put(0x1000, &desc);
    b.put(0x1200, b"KERNEL32.dll\0");
    b.dir(1, 0x1000, 40);
    b.build()
}

#[test]
fn imports_pe32_and_pe32plus() {
    for x64 in [false, true] {
        let f = import_image(x64);
        let img = parse(&f).unwrap();
        assert_eq!(img.imports.len(), 2, "x64={x64}");
        let a = &img.imports[0];
        assert_eq!(a.dll, "KERNEL32.dll");
        assert_eq!(
            a.kind,
            ImportKind::ByName {
                hint: 7,
                name: "CreateFileW".to_string()
            }
        );
        assert_eq!(a.iat_rva, 0x1140);
        let o = &img.imports[1];
        assert_eq!(o.kind, ImportKind::ByOrdinal(42));
        assert_eq!(o.iat_rva, 0x1140 + tsize(x64) as u32);
    }
}

fn tsize(x64: bool) -> usize {
    if x64 { 8 } else { 4 }
}

#[test]
fn import_thunk_pointing_outside_image_is_error() {
    let mut b = Builder::new(true);
    let mut desc = [0u8; 40];
    desc[0..4].copy_from_slice(&0x1100u32.to_le_bytes());
    desc[12..16].copy_from_slice(&0x1200u32.to_le_bytes());
    desc[16..20].copy_from_slice(&0x1140u32.to_le_bytes());
    b.put(0x1000, &desc);
    b.put(0x1200, b"K.dll\0");
    b.put(0x1100, &0x9999_0000u64.to_le_bytes());
    b.dir(1, 0x1000, 40);
    let f = b.build();
    assert!(matches!(parse(&f), Err(PeError::RvaUnmapped(_))));
}

#[test]
fn import_descriptor_past_end_is_error() {
    // Import directory claims a descriptor that extends past the section.
    let mut b = Builder::new(false);
    b.dir(1, 0x1FF0, 40);
    let f = b.build();
    assert!(matches!(parse(&f), Err(PeError::RvaUnmapped(_))));
}

#[test]
fn truncated_file_never_panics() {
    // Every prefix of a valid image must parse or return Err, never panic.
    let f = export_image(1, &[0x1000], &[("F", 0)], true);
    for n in 0..f.len() {
        let _ = parse(&f[..n]);
    }
}

#[test]
fn exported_image_round_trips() {
    let f = export_image(5, &[0x1000, 0x1004], &[("Second", 1)], false);
    let img = parse(&f).unwrap();
    assert_eq!(img.exports.len(), 2);
    assert_eq!(img.find_export("Second").unwrap().ordinal, 6);
    let unnamed = img.find_export_by_ordinal(5).unwrap();
    assert!(unnamed.name.is_none());
}

#[test]
fn reads_out_of_bounds_are_errors() {
    use crate::read::Reader;
    let r = Reader::new(&[1, 2, 3]);
    assert_eq!(r.u16(2), Err(PeError::OutOfBounds { offset: 2, len: 2 }));
    assert_eq!(r.u32(usize::MAX), Err(PeError::OutOfBounds { offset: usize::MAX, len: 4 }));
    assert_eq!(r.u16(0), Ok(0x0201));
}

// ---- x64 exception directory (.pdata) and chained unwind ----------------

/// One RUNTIME_FUNCTION record for the builder.
fn rf(begin: u32, end: u32, unwind: u32) -> [u8; 12] {
    let mut r = [0u8; 12];
    r[0..4].copy_from_slice(&begin.to_le_bytes());
    r[4..8].copy_from_slice(&end.to_le_bytes());
    r[8..12].copy_from_slice(&unwind.to_le_bytes());
    r
}

/// UNWIND_INFO header bytes: version 1, optional CHAININFO flag, `count`
/// unwind codes (one 2-byte code each, zero-filled).
fn unwind_info(chained: bool, count: u8) -> Vec<u8> {
    let flags: u8 = if chained { 0x4 } else { 0 };
    let mut v = vec![0x01 | (flags << 3), 0, count, 0];
    let slots = usize::from(count).div_ceil(2) * 2;
    v.resize(4 + slots * 2, 0);
    v
}

/// Builds an x64 image whose exception directory is at RVA 0x1000 and holds
/// `records`. Each `(begin, end, unwind_rva, bytes)` puts `bytes` at `unwind_rva`.
fn pdata_image(records: &[[u8; 12]], unwinds: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut b = Builder::new(true);
    let mut dir = Vec::new();
    for r in records {
        dir.extend_from_slice(r);
    }
    b.put(0x1000, &dir);
    for (rva, bytes) in unwinds {
        b.put(*rva, bytes);
    }
    b.dir(3, 0x1000, dir.len() as u32);
    b.build()
}

#[test]
fn pdata_parses_sorted_and_filters_invalid_records() {
    let records = [
        rf(0x1300, 0x1340, 0x1500), // valid, out of order
        rf(0, 0x10, 0x1500),        // zero begin: ignored
        rf(0x1400, 0x1400, 0x1500), // begin == end: ignored
        rf(0x1380, 0x3000, 0x1500), // end beyond SizeOfImage (0x2000): ignored
        rf(0x1100, 0x1140, 0x1500), // valid
        rf(0x1100, 0x1150, 0x1500), // duplicate begin: last valid wins
    ];
    let f = pdata_image(&records, &[(0x1500, unwind_info(false, 0))]);
    let img = parse(&f).unwrap();
    let got: Vec<(u32, u32)> = img
        .runtime_functions
        .iter()
        .map(|r| (r.begin_rva, r.end_rva))
        .collect();
    assert_eq!(got, vec![(0x1100, 0x1150), (0x1300, 0x1340)]);
    assert_eq!(img.runtime_function(0x1300).unwrap().end_rva, 0x1340);
    assert!(img.runtime_function(0x1301).is_none());
}

#[test]
fn pdata_empty_for_x86_and_missing_directory() {
    let mut b = Builder::new(false);
    b.put(0x1000, &rf(0x1100, 0x1140, 0x1500));
    b.dir(3, 0x1000, 12);
    let img_bytes = b.build();
    assert!(parse(&img_bytes).unwrap().runtime_functions.is_empty());

    let img_bytes = Builder::new(true).build();
    assert!(parse(&img_bytes).unwrap().runtime_functions.is_empty());
}

#[test]
fn pdata_unbacked_directory_is_error() {
    let mut b = Builder::new(true);
    b.dir(3, 0x9000, 24);
    let f = b.build();
    assert!(matches!(parse(&f), Err(PeError::RvaUnmapped(0x9000))));
}

#[test]
fn unwind_root_of_unchained_function_is_itself() {
    let records = [rf(0x1100, 0x1140, 0x1500)];
    let f = pdata_image(&records, &[(0x1500, unwind_info(false, 0))]);
    let img = parse(&f).unwrap();
    assert_eq!(img.unwind_chain_root(0x1100).unwrap(), 0x1100);
    let index = img.unwind_index().unwrap();
    assert_eq!(index.root_of(0x1110), Some(0x1100));
    assert_eq!(index.root_of(0x1140), None, "end is exclusive");
    assert_eq!(index.root_of(0x1050), None);
    assert_eq!(index.ranges_of(0x1100), &[(0x1100, 0x1140)]);
}

#[test]
fn unwind_chain_follows_chaininfo_to_parent() {
    // A (0x1100..0x1140) chained to parent P (0x1300..0x1340), with an odd
    // unwind code count so the tail is padded: 4 + ceil(3/2)*4 = 12 bytes.
    let a_unwind = 0x1200u32;
    let p_unwind = 0x1220u32;
    let mut a_bytes = unwind_info(true, 3); // header + 3 codes padded to 4 slots
    a_bytes.extend_from_slice(&rf(0x1300, 0x1340, p_unwind));
    let records = [rf(0x1100, 0x1140, a_unwind), rf(0x1300, 0x1340, p_unwind)];
    let f = pdata_image(
        &records,
        &[(a_unwind, a_bytes), (p_unwind, unwind_info(false, 0))],
    );
    let img = parse(&f).unwrap();
    assert_eq!(img.unwind_chain_root(0x1100).unwrap(), 0x1300);
    let index = img.unwind_index().unwrap();
    assert_eq!(index.root_of(0x1120), Some(0x1300), "A resolves to root P");
    assert_eq!(index.root_of(0x1320), Some(0x1300));
    assert_eq!(index.ranges_of(0x1300), &[(0x1100, 0x1140), (0x1300, 0x1340)]);
    assert!(index.ranges_of(0x1100).is_empty(), "A is not a root");
}

#[test]
fn unwind_chain_parent_end_mismatch_is_error() {
    let a_unwind = 0x1200u32;
    let p_unwind = 0x1220u32;
    let mut a_bytes = unwind_info(true, 0);
    a_bytes.extend_from_slice(&rf(0x1300, 0x1348, p_unwind)); // wrong end
    let records = [rf(0x1100, 0x1140, a_unwind), rf(0x1300, 0x1340, p_unwind)];
    let f = pdata_image(
        &records,
        &[(a_unwind, a_bytes), (p_unwind, unwind_info(false, 0))],
    );
    let img = parse(&f).unwrap();
    assert_eq!(
        img.unwind_chain_root(0x1100).unwrap_err(),
        PeError::Invalid("unwind chaining does not match the runtime directory")
    );
    assert!(img.unwind_index().is_err());
}

#[test]
fn unwind_chain_missing_parent_is_error() {
    let a_unwind = 0x1200u32;
    let mut a_bytes = unwind_info(true, 0);
    a_bytes.extend_from_slice(&rf(0x1300, 0x1340, 0x1220)); // no record at 0x1300
    let records = [rf(0x1100, 0x1140, a_unwind)];
    let f = pdata_image(&records, &[(a_unwind, a_bytes)]);
    let img = parse(&f).unwrap();
    assert_eq!(
        img.unwind_chain_root(0x1100).unwrap_err(),
        PeError::Invalid("unwind chaining does not match the runtime directory")
    );
}

#[test]
fn unwind_chain_cycle_is_error() {
    // A chains to itself.
    let a_unwind = 0x1200u32;
    let mut a_bytes = unwind_info(true, 0);
    a_bytes.extend_from_slice(&rf(0x1100, 0x1140, a_unwind));
    let records = [rf(0x1100, 0x1140, a_unwind)];
    let f = pdata_image(&records, &[(a_unwind, a_bytes)]);
    let img = parse(&f).unwrap();
    assert_eq!(
        img.unwind_chain_root(0x1100).unwrap_err(),
        PeError::Invalid("cyclic unwind chaining")
    );
}

/// Builds a linear chain of `links` CHAININFO hops: F0 -> F1 -> ... -> F_links,
/// where F_links is an unchained root. Returns the image.
fn linear_chain_image(links: usize) -> Vec<u8> {
    // Function i: code at 0x1200 + 0x10*i (end +0x10), unwind at 0x1400 + 0x20*i.
    let begin = |i: usize| 0x1200u32 + 0x10 * i as u32;
    let unwind = |i: usize| 0x1400u32 + 0x20 * i as u32;
    let count = links + 1;
    let mut records = Vec::new();
    let mut unwinds = Vec::new();
    for i in 0..count {
        records.push(rf(begin(i), begin(i) + 0x10, unwind(i)));
        if i < links {
            let mut bytes = unwind_info(true, 0);
            bytes.extend_from_slice(&rf(begin(i + 1), begin(i + 1) + 0x10, unwind(i + 1)));
            unwinds.push((unwind(i), bytes));
        } else {
            unwinds.push((unwind(i), unwind_info(false, 0)));
        }
    }
    pdata_image(&records, &unwinds)
}

#[test]
fn unwind_chain_at_depth_limit_resolves() {
    // MAX_CHAIN_DEPTH (20) links is still allowed; the root is at the end.
    let img_bytes = linear_chain_image(MAX_CHAIN_DEPTH);
    let img = parse(&img_bytes).unwrap();
    let root = 0x1200 + 0x10 * MAX_CHAIN_DEPTH as u32;
    assert_eq!(img.unwind_chain_root(0x1200).unwrap(), root);
    let index = img.unwind_index().unwrap();
    assert_eq!(index.root_of(0x1205), Some(root));
    assert_eq!(index.ranges_of(root).len(), MAX_CHAIN_DEPTH + 1);
}

#[test]
fn unwind_chain_beyond_depth_limit_is_error() {
    // One more link than the limit: the walk stops and reports the bound.
    let img_bytes = linear_chain_image(MAX_CHAIN_DEPTH + 1);
    let img = parse(&img_bytes).unwrap();
    assert_eq!(
        img.unwind_chain_root(0x1200).unwrap_err(),
        PeError::Invalid("native unwind chaining exceeds its depth bound")
    );
    assert!(img.unwind_index().is_err());
}

#[test]
fn get_data_truncates_but_rejects_unbacked_start() {
    let f = Builder::new(true).build();
    let img = parse(&f).unwrap();
    // Section body is 0x200 bytes: a request past the end is truncated.
    let tail = img.get_data(0x11F0, 64).unwrap();
    assert_eq!(tail.len(), 0x10);
    assert_eq!(img.get_data(0x1000, 4).unwrap().len(), 4);
    assert!(matches!(
        img.get_data(0x5000, 4),
        Err(PeError::RvaUnmapped(0x5000))
    ));
}
