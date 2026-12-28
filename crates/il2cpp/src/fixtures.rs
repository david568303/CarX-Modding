//! Test fixtures ported from `tests/MetadataBootstrap/Program.cs`
//! (`StandardMetadata`, `Obfuscate`). Public so the loader's tests and the
//! differential harness can build the same files; not used at runtime.

use crate::native_decoder::{NativeDecoder, NativeHeader, NativeSection};
use crate::normalizer::{HEADER_SIZE, MAGIC};

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn word(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// `StandardMetadata(version)`: the smallest standard file that passes `ValidateStandard`.
pub fn standard_metadata(version: i32) -> Vec<u8> {
    let sizes: [i32; 31] = [
        8, 2, 8, 21, 20, if version == 38 { 27 } else { 24 }, if version == 38 { 9 } else { 6 }, 9, 1, 9, 9, 9, 13, 1,
        16, 4, 1, 4, 5, 72, 34, 68, 5, 4, 1, 8, 1, 8, 5, 2, 4,
    ];
    let mut offsets = [0i32; 31];
    let mut at = HEADER_SIZE;
    for i in 0..31 {
        let alignment = if i == 8 { 8 } else { 4 };
        at += (-at) & (alignment - 1);
        offsets[i] = at;
        at += sizes[i];
    }
    let mut bytes = vec![0u8; at as usize];
    put(&mut bytes, 0, MAGIC);
    put(&mut bytes, 4, version as u32);
    for i in 0..31 {
        let at = offsets[i] as usize;
        put(&mut bytes, 8 + i * 12, at as u32);
        put(&mut bytes, 12 + i * 12, sizes[i] as u32);
        put(&mut bytes, 16 + i * 12, if i == 0 { 2 } else { 1 });
        match i {
            0 => put(&mut bytes, at + 4, 2),
            2 => bytes[at + 1] = b'A',
            4 => put(&mut bytes, at + 16, 0x1700_0001),
            5 => put(&mut bytes, at + if version == 38 { 15 } else { 12 }, 0x0600_0001),
            11 => put(&mut bytes, at + 5, 0x0400_0001),
            19 => {
                for member in 0..8 {
                    bytes[at + 48 + member * 2] = 1;
                }
            }
            20 => {
                put(&mut bytes, at + 9, 1);
                put(&mut bytes, at + 14, 1);
            }
            21 => put(&mut bytes, at + 4, 0x2000_0001),
            27 => put(&mut bytes, at + 4, 1),
            _ => {}
        }
    }
    bytes
}

/// `Obfuscate(standard, headerDirection)` with the test's constants
/// (header key 213, claimed offset delta 64, section key addend 37).
pub fn obfuscate(standard: &[u8], header_direction: i32) -> (Vec<u8>, NativeDecoder) {
    obfuscate_with(standard, header_direction, 213, 64, 37)
}

/// `Obfuscate` with chosen constants.
pub fn obfuscate_with(
    standard: &[u8],
    header_direction: i32,
    header_key: i32,
    claimed_offset_delta: i32,
    section_key_addend: i32,
) -> (Vec<u8>, NativeDecoder) {
    const HEADER_LENGTH: i32 = 31 * 12;
    let encrypted = [0, 1, 2, 4, 5, 11, 21];
    let shift = HEADER_LENGTH - HEADER_SIZE;
    let mut encoded = vec![0u8; (standard.len() as i32 + shift + 128) as usize];
    let mut sections = Vec::new();
    for i in 0..31usize {
        let clear_offset = word(standard, 8 + i * 12);
        let size = word(standard, 12 + i * 12);
        let count = word(standard, 16 + i * 12);
        let slot = ((i * 7 + 3) % 31 * 12) as i32;
        let raw_offset = clear_offset + shift;
        put(&mut encoded, slot as usize, count as u32);
        put(&mut encoded, slot as usize + 4, (raw_offset + claimed_offset_delta) as u32);
        put(&mut encoded, slot as usize + 8, size as u32);
        encoded[raw_offset as usize..(raw_offset + size) as usize]
            .copy_from_slice(&standard[clear_offset as usize..(clear_offset + size) as usize]);
        if !encrypted.contains(&i) {
            continue;
        }
        for j in 0..size {
            encoded[(raw_offset + j) as usize] ^= (size + section_key_addend + j) as u8;
        }
        sections.push(NativeSection {
            size_field: i64::from(slot + 8),
            offset_field: i64::from(slot + 4),
            adjustment: i64::from(-claimed_offset_delta),
            size_coefficient: 1,
            constant: i64::from(section_key_addend),
            allocation_rva: 0,
            copy_rva: 0,
            xor_rva: 0,
        });
    }
    for i in 0..HEADER_LENGTH {
        encoded[i as usize] ^= (header_key + header_direction * i) as u8;
    }
    let decoder = NativeDecoder {
        header: NativeHeader { length: HEADER_LENGTH, key: header_key, direction: header_direction, loop_rva: 0 },
        sections,
        function_rva: 0,
        init_rva: 0,
        functions_examined: 0,
    };
    (encoded, decoder)
}

// ---------------------------------------------------------------------------
// Synthetic x64 GameAssembly with a native metadata decoder
// ---------------------------------------------------------------------------

/// Options for [`game_assembly`].
#[derive(Clone, Debug)]
pub struct GameOptions {
    /// Name of the export that points at the init function.
    pub init_export: String,
    /// Header loop direction: 1 (`lea rax,[idx+key]`) or -1 (`mov al,key; sub al,dl`).
    pub direction: i32,
    pub header_key: u8,
    pub header_length: u32,
    /// `(size_field, offset_field)` header displacements of each section loop.
    pub sections: Vec<(i32, i32)>,
    pub adjustment: i8,
    pub constant: u8,
    /// Put the section loops after the fourth into a chained unwind fragment.
    pub chained: bool,
    /// Emit the decoder function twice (two matching decoders).
    pub duplicate: bool,
    /// Replace the first section's `movzx eax, cl` with `mov eax, ecx`.
    pub unknown_expression: bool,
    /// End the key with `dec al` or `inc al` in turns, as the CarX build of
    /// 2026-12-28 does, with the constant before it one off.
    pub stepped: bool,
    /// Insert VEX instructions (`vzeroupper`, `vmovdqu ymm0,[rsp]`) before the header loop.
    pub vex: bool,
    /// Prefix the first copy call with `66`.
    pub opsize_call: bool,
    pub time_date_stamp: u32,
}

impl GameOptions {
    /// Options matching [`obfuscate`]'s layout: section `i` lives in slot
    /// `(i * 7 + 3) % 31`, whose triple is (count, offset, size).
    pub fn for_obfuscated(direction: i32) -> GameOptions {
        let sections = [0usize, 1, 2, 4, 5, 11, 21]
            .iter()
            .map(|&i| {
                let slot = ((i * 7 + 3) % 31 * 12) as i32;
                (slot + 8, slot + 4)
            })
            .collect();
        GameOptions {
            init_export: "il2cpp_init".into(),
            direction,
            header_key: 213,
            header_length: 372,
            sections,
            adjustment: 64,
            constant: 37,
            chained: false,
            duplicate: false,
            unknown_expression: false,
            stepped: false,
            vex: false,
            opsize_call: false,
            time_date_stamp: 0x5F3E_2A10,
        }
    }
}

struct Asm {
    code: Vec<u8>,
    base: u32,
    fixups: Vec<(usize, u32)>,
}

impl Asm {
    fn b(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }
    fn rva(&self) -> u32 {
        self.base + self.code.len() as u32
    }
    /// A rel32 to an absolute RVA, resolved now.
    fn rel32(&mut self, target: u32) {
        let next = self.rva() + 4;
        let rel = target.wrapping_sub(next);
        self.b(&rel.to_le_bytes());
    }
    fn call(&mut self, target: u32) {
        self.b(&[0xE8]);
        self.rel32(target);
    }
    fn d32(&mut self, v: i32) {
        self.b(&v.to_le_bytes());
    }
}

const TEXT_RVA: u32 = 0x1000;
const RDATA_RVA: u32 = 0x3000;
const PDATA_RVA: u32 = 0x4000;
const ALLOC_RVA: u32 = 0x2F00;
const COPY_RVA: u32 = 0x2F10;

fn header_loop(a: &mut Asm, o: &GameOptions) {
    if o.vex {
        a.b(&[0xC5, 0xF8, 0x77, 0xC5, 0xFE, 0x6F, 0x04, 0x24]);
    }
    a.b(&[0xB9]);
    a.d32(o.header_length as i32); // mov ecx, length
    a.call(ALLOC_RVA);
    a.b(&[0x48, 0x89, 0xC3]); // mov rbx, rax
    a.b(&[0x31, 0xD2]); // xor edx, edx
    let top = a.code.len();
    if o.direction == 1 {
        a.b(&[0x48, 0x8D, 0x82]);
        a.d32(i32::from(o.header_key)); // lea rax, [rdx+key]
    } else {
        a.b(&[0xB0, o.header_key, 0x28, 0xD0]); // mov al, key; sub al, dl
    }
    a.b(&[0x30, 0x04, 0x13]); // xor [rbx+rdx], al
    a.b(&[0x48, 0xFF, 0xC2]); // inc rdx
    a.b(&[0x48, 0x81, 0xFA]);
    a.d32(o.header_length as i32); // cmp rdx, length
    let back = top as i64 - (a.code.len() as i64 + 2);
    a.b(&[0x72, back as i8 as u8]); // jb top
}

fn section_loop(a: &mut Asm, o: &GameOptions, size_field: i32, offset_field: i32, first: bool) {
    a.b(&[0x8B, 0x8B]);
    a.d32(size_field); // mov ecx, [rbx+size]
    a.call(ALLOC_RVA);
    a.b(&[0x48, 0x89, 0xC7]); // mov rdi, rax
    a.b(&[0x8B, 0x8B]);
    a.d32(offset_field); // mov ecx, [rbx+offset]
    a.b(&[0x48, 0x83, 0xE9, o.adjustment as u8]); // sub rcx, adjustment
    a.b(&[0x48, 0x89, 0xCA]); // mov rdx, rcx
    a.b(&[0x4C, 0x63, 0x83]);
    a.d32(size_field); // movsxd r8, [rbx+size]
    if first && o.opsize_call {
        a.b(&[0x66]);
    }
    a.call(COPY_RVA);
    a.b(&[0x31, 0xC9]); // xor ecx, ecx
    let top = a.code.len();
    if first && o.unknown_expression {
        a.b(&[0x89, 0xC8]); // mov eax, ecx
    } else {
        a.b(&[0x0F, 0xB6, 0xC1]); // movzx eax, cl
    }
    a.b(&[0x02, 0x83]);
    a.d32(size_field); // add al, [rbx+size]
    if o.stepped && size_field % 24 == 0 {
        a.b(&[0x04, o.constant + 1, 0xFE, 0xC8]); // add al, constant + 1; dec al
    } else if o.stepped {
        a.b(&[0x04, o.constant - 1, 0xFE, 0xC0]); // add al, constant - 1; inc al
    } else {
        a.b(&[0x04, o.constant]); // add al, constant
    }
    a.b(&[0x30, 0x04, 0x0F]); // xor [rdi+rcx], al
    a.b(&[0xFF, 0xC1]); // inc ecx
    a.b(&[0x3B, 0x8B]);
    a.d32(size_field); // cmp ecx, [rbx+size]
    let back = top as i64 - (a.code.len() as i64 + 2);
    a.b(&[0x72, back as i8 as u8]); // jb top
}

/// Emits one decoder function at the current position; returns its pdata
/// ranges as `(start, end, unwind_rva)` with the chained fragment last.
fn decoder_function(a: &mut Asm, o: &GameOptions, fragment_rva: u32, unwind: u32, chain_unwind: u32) -> Vec<(u32, u32, u32)> {
    let start = a.rva();
    header_loop(a, o);
    let split = if o.chained { 4.min(o.sections.len()) } else { o.sections.len() };
    for (k, &(s, f)) in o.sections[..split].iter().enumerate() {
        section_loop(a, o, s, f, k == 0);
    }
    if !o.chained {
        a.b(&[0xC3]);
        return vec![(start, a.rva(), unwind)];
    }
    a.b(&[0xE9]);
    a.rel32(fragment_rva); // jmp fragment
    let main_end = a.rva();
    while a.rva() < fragment_rva {
        a.b(&[0xCC]);
    }
    for &(s, f) in &o.sections[split..] {
        section_loop(a, o, s, f, false);
    }
    a.b(&[0xC3]);
    vec![(start, main_end, unwind), (fragment_rva, a.rva(), chain_unwind)]
}

/// Builds a PE32+ x64 DLL whose `init_export` calls a native metadata
/// decoder of the shape `NativeMetadataDecoder` recognizes.
pub fn game_assembly(o: &GameOptions) -> Vec<u8> {
    let mut a = Asm { code: Vec::new(), base: TEXT_RVA, fixups: Vec::new() };
    let _ = &a.fixups;
    // .rdata layout
    let export_dir = RDATA_RVA;
    let unwind_plain = RDATA_RVA + 0x400;
    let unwind_chain = RDATA_RVA + 0x410;
    // init at 0x1000: jmp +0; call decoder; ret
    let decoder_rva = TEXT_RVA + 0x100;
    let second_rva = TEXT_RVA + 0x900;
    a.b(&[0xEB, 0x00]);
    a.call(decoder_rva);
    if o.duplicate {
        a.call(second_rva);
    }
    a.b(&[0xC3]);
    let init_end = a.rva();
    while a.rva() < decoder_rva {
        a.b(&[0xCC]);
    }
    let mut pdata = vec![(TEXT_RVA, init_end, unwind_plain)];
    pdata.extend(decoder_function(&mut a, o, TEXT_RVA + 0x600, unwind_plain, unwind_chain));
    if o.duplicate {
        while a.rva() < second_rva {
            a.b(&[0xCC]);
        }
        let mut o2 = o.clone();
        o2.chained = false;
        pdata.extend(decoder_function(&mut a, &o2, 0, unwind_plain, unwind_chain));
    }
    while a.rva() < ALLOC_RVA {
        a.b(&[0xCC]);
    }
    a.b(&[0xC3]);
    while a.rva() < COPY_RVA {
        a.b(&[0xCC]);
    }
    a.b(&[0xC3]);
    let mut text = a.code;
    text.resize(0x2000, 0xCC);

    let mut rdata = vec![0u8; 0x1000];
    // Export directory: one function, one name.
    let functions = export_dir + 0x40;
    let names = export_dir + 0x50;
    let ordinals = export_dir + 0x60;
    let name_text = export_dir + 0x70;
    let dll_name = export_dir + 0x100;
    let r = |rva: u32| (rva - RDATA_RVA) as usize;
    put(&mut rdata, r(export_dir) + 12, dll_name);
    put(&mut rdata, r(export_dir) + 16, 1);
    put(&mut rdata, r(export_dir) + 20, 1);
    put(&mut rdata, r(export_dir) + 24, 1);
    put(&mut rdata, r(export_dir) + 28, functions);
    put(&mut rdata, r(export_dir) + 32, names);
    put(&mut rdata, r(export_dir) + 36, ordinals);
    put(&mut rdata, r(functions), TEXT_RVA);
    put(&mut rdata, r(names), name_text);
    let n = o.init_export.as_bytes();
    rdata[r(name_text)..r(name_text) + n.len()].copy_from_slice(n);
    rdata[r(dll_name)..r(dll_name) + 16].copy_from_slice(b"GameAssembly.dll");
    // Unwind info: version 1, no codes; the chained one has UNW_FLAG_CHAININFO
    // and the parent RUNTIME_FUNCTION after it.
    rdata[r(unwind_plain)] = 0x01;
    rdata[r(unwind_chain)] = 0x21;
    if o.chained {
        let (s, e, u) = pdata[1];
        put(&mut rdata, r(unwind_chain) + 4, s);
        put(&mut rdata, r(unwind_chain) + 8, e);
        put(&mut rdata, r(unwind_chain) + 12, u);
    }
    let mut pdata_bytes = vec![0u8; 0x1000];
    for (i, (s, e, u)) in pdata.iter().enumerate() {
        put(&mut pdata_bytes, i * 12, *s);
        put(&mut pdata_bytes, i * 12 + 4, *e);
        put(&mut pdata_bytes, i * 12 + 8, *u);
    }

    // Headers
    let mut file = vec![0u8; 0x400];
    file[0] = b'M';
    file[1] = b'Z';
    put(&mut file, 0x3C, 0x80);
    put(&mut file, 0x80, 0x4550);
    let coff = 0x84;
    file[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    file[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes());
    put(&mut file, coff + 4, o.time_date_stamp);
    file[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
    file[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());
    let opt = coff + 20;
    file[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    file[opt + 24..opt + 32].copy_from_slice(&0x1_8000_0000u64.to_le_bytes());
    put(&mut file, opt + 32, 0x1000); // SectionAlignment
    put(&mut file, opt + 36, 0x200); // FileAlignment
    file[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes());
    file[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes());
    put(&mut file, opt + 56, 0x5000); // SizeOfImage
    put(&mut file, opt + 60, 0x400); // SizeOfHeaders
    file[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem
    put(&mut file, opt + 108, 16); // NumberOfRvaAndSizes
    let dirs = opt + 112;
    put(&mut file, dirs, export_dir);
    put(&mut file, dirs + 4, 0x40);
    put(&mut file, dirs + 3 * 8, PDATA_RVA);
    put(&mut file, dirs + 3 * 8 + 4, (pdata.len() * 12) as u32);
    let sections = dirs + 16 * 8;
    let table: [(&[u8; 8], u32, u32, u32, u32); 3] = [
        (b".text\0\0\0", TEXT_RVA, 0x2000, 0x400, 0x6000_0020),
        (b".rdata\0\0", RDATA_RVA, 0x1000, 0x2400, 0x4000_0040),
        (b".pdata\0\0", PDATA_RVA, 0x1000, 0x3400, 0x4000_0040),
    ];
    for (i, (name, va, size, raw, flags)) in table.iter().enumerate() {
        let at = sections + i * 40;
        file[at..at + 8].copy_from_slice(*name);
        put(&mut file, at + 8, *size);
        put(&mut file, at + 12, *va);
        put(&mut file, at + 16, *size);
        put(&mut file, at + 20, *raw);
        put(&mut file, at + 36, *flags);
    }
    file.extend_from_slice(&text);
    file.extend_from_slice(&rdata);
    file.extend_from_slice(&pdata_bytes);
    file
}

/// The `doorstop_api.ini` identity and binding for [`game_assembly`].
pub fn api_map(o: &GameOptions) -> String {
    format!(
        "[Target]\r\nFormat=2\r\nDiscovery=binary-loader-schema\r\nTimeDateStamp={:08X}\r\nSizeOfImage=00005000\r\n\r\n[Exports]\r\nil2cpp_init={},0x1000\r\n",
        o.time_date_stamp, o.init_export
    )
}
