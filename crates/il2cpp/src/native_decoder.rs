//! Port of `MetadataBootstrap/NativeMetadataDecoder.cs` (`NativeMetadataDecoder.Infer`),
//! the runtime inference of the native metadata decoder from GameAssembly.
//!
//! The C# reads the image with `System.Reflection.Metadata.PEReader` and decodes
//! code with Iced. This port reads the same headers with the same rules
//! ([`PeHeaders`]) and decodes with the workspace decoder (`carx_disasm::x86`),
//! converting each instruction to the Iced facts the C# inspects ([`Ins`]):
//! the Iced mnemonic, the kinds of operands 0 and 1, full registers
//! (`GetFullRegister`), the memory base, index, displacement
//! (`MemoryDisplacement64`: the absolute target for RIP-relative operands,
//! zero-extended for 32-bit addressing) and size, immediates as
//! `GetImmediate(1)`, and `NearBranch64` targets.
//!
//! Iced results the workspace decoder does not give directly are reproduced
//! here: VEX, EVEX and XOP instructions decode to their length (they never
//! match a pattern), `66`-prefixed near branches decode as Intel does
//! (the prefix is ignored in 64-bit mode), and `FF /3` and `FF /5` are Iced's
//! far `call` and `jmp`. Encodings both decoders reject end the function's
//! instruction list, as an invalid Iced instruction does. Known residual
//! differences: Iced also decodes the Centaur PadLock instructions and the
//! undocumented x87 aliases `DC D0..DF`, which end the list here. Neither
//! occurs in MSVC-compiled IL2CPP code.
//!
//! No `unsafe`.

use std::collections::{HashMap, HashSet, VecDeque};

use carx_disasm::x86::{self, Insn, OperandKind};

use crate::net::{invalid, NetError, NetResult};

/// `NativeHeader(Length, Key, Direction, LoopRva)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeHeader {
    pub length: i32,
    pub key: i32,
    pub direction: i32,
    pub loop_rva: i32,
}

/// `NativeSection(SizeField, OffsetField, Adjustment, SizeCoefficient, Constant,
/// AllocationRva, CopyRva, XorRva)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeSection {
    pub size_field: i64,
    pub offset_field: i64,
    pub adjustment: i64,
    pub size_coefficient: i64,
    pub constant: i64,
    pub allocation_rva: i32,
    pub copy_rva: i32,
    pub xor_rva: i32,
}

/// `NativeDecoder(Header, Sections, FunctionRva, InitRva, FunctionsExamined)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeDecoder {
    pub header: NativeHeader,
    pub sections: Vec<NativeSection>,
    pub function_rva: i32,
    pub init_rva: i32,
    pub functions_examined: i32,
}

// ---------------------------------------------------------------------------
// PEHeaders / PEReader (System.Reflection.Metadata rules)
// ---------------------------------------------------------------------------

/// `IMAGE_SCN_MEM_EXECUTE`.
const MEM_EXECUTE: u32 = 0x2000_0000;

#[derive(Clone, Debug)]
pub struct SectionHeader {
    /// `Name` (`ReadNullPaddedUTF8(8)`).
    pub name: String,
    pub virtual_size: i32,
    pub virtual_address: i32,
    pub size_of_raw_data: i32,
    pub pointer_to_raw_data: i32,
    pub characteristics: u32,
}

/// The parts of `PEHeaders` the decoder reads.
#[derive(Clone, Debug)]
pub struct PeHeaders {
    pub machine: u16,
    pub time_date_stamp: i32,
    /// `None` for a COFF-only file (`PEHeaders.PEHeader == null`).
    pub pe: Option<PeHeader>,
    pub sections: Vec<SectionHeader>,
}

#[derive(Clone, Debug)]
pub struct PeHeader {
    pub magic: u16,
    pub image_base: u64,
    pub size_of_image: i32,
    /// The 16 data directories as (RVA, size).
    pub directories: [(i32, i32); 16],
}

/// `PEBinaryReader` (System.Reflection.Metadata 6.0) over the file: a
/// primitive read past the end throws "Image is too small." from the method
/// doing the read, a `Seek` or byte-array read out of range the
/// "invalid byte offset or count" message.
struct Cursor<'a> {
    d: &'a [u8],
    pos: usize,
    /// The SRM frames of the method reading (innermost first), below
    /// `PEReader.InitializePEHeaders()`.
    frames: &'static [&'static str],
}

const TOO_SMALL: &str = "Image is too small.";
const INVALID_OFFSET: &str = "Image is either too small or contains an invalid byte offset or count.";

/// A `BadImageFormatException` thrown in SRM by `frames` (innermost first)
/// under `PEReader.InitializePEHeaders()`.
fn srm(message: &str, frames: &[&str]) -> NetError {
    let leaf: Vec<&str> = frames.iter().copied().chain([crate::frames::srm::INIT_PE_HEADERS]).collect();
    NetError::bad_image(message).at(&leaf)
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> NetResult<&'a [u8]> {
        match self.pos.checked_add(n).filter(|&e| e <= self.d.len()) {
            Some(e) => {
                let s = &self.d[self.pos..e];
                self.pos = e;
                Ok(s)
            }
            None => Err(srm(TOO_SMALL, &[&[crate::frames::srm::THROW_TOO_SMALL], self.frames].concat())),
        }
    }
    /// `Seek(offset)`: `offset` may equal the length.
    fn seek(&mut self, offset: i64, frames: &[&str]) -> NetResult<()> {
        if offset < 0 || offset as u64 > self.d.len() as u64 {
            return Err(srm(INVALID_OFFSET, &[&[crate::frames::srm::THROW_INVALID_OFFSET], frames].concat()));
        }
        self.pos = offset as usize;
        Ok(())
    }
    /// `ReadNullPaddedUTF8(count)` (`ReadBytes` bounds) of a section name.
    fn name(&mut self, count: usize) -> NetResult<String> {
        if self.pos + count > self.d.len() {
            use crate::frames::srm;
            return Err(srm(
                INVALID_OFFSET,
                &[&[srm::THROW_INVALID_OFFSET, srm::READ_NULL_PADDED_UTF8], self.frames].concat(),
            ));
        }
        let b = &self.d[self.pos..self.pos + count];
        self.pos += count;
        let end = b.iter().position(|&c| c == 0).unwrap_or(count);
        Ok(String::from_utf8_lossy(&b[..end]).into_owned())
    }
    fn u16(&mut self) -> NetResult<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> NetResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> NetResult<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
}

impl PeHeaders {
    /// `new PEHeaders(stream)` (System.Reflection.Metadata 6.0): DOS header,
    /// COFF header, optional header with all 16 directories, the section
    /// table, the CLI header and the metadata location checks, each failure
    /// with the frames SRM throws it from.
    pub fn parse(bytes: &[u8]) -> NetResult<PeHeaders> {
        use crate::frames::srm::*;
        const SKIP_DOS: &[&str] = &[SKIP_DOS_HEADER, PE_HEADERS_CTOR];
        let mut r = Cursor { d: bytes, pos: 0, frames: SKIP_DOS };
        let dos = r.u16()?;
        let coff_only = if dos != 0x5A4D {
            if dos != 0 || r.u16()? != 0xFFFF {
                r.pos = 0;
                true
            } else {
                return Err(srm("Unknown file format.", SKIP_DOS));
            }
        } else {
            false
        };
        if !coff_only {
            r.seek(0x3C, SKIP_DOS)?;
            let nt = r.u32()? as i32;
            r.seek(i64::from(nt), SKIP_DOS)?;
            if r.u32()? != 0x0000_4550 {
                return Err(srm("Invalid PE signature.", SKIP_DOS));
            }
        }
        r.frames = &[COFF_HEADER_CTOR, PE_HEADERS_CTOR];
        let machine = r.u16()?;
        let number_of_sections = r.u16()? as i16;
        let time_date_stamp = r.u32()? as i32;
        r.take(4)?; // PointerToSymbolTable
        r.take(4)?; // NumberOfSymbols
        r.take(2)?; // SizeOfOptionalHeader
        r.take(2)?; // Characteristics
        let pe = if coff_only {
            None
        } else {
            r.frames = &[PE_HEADER_CTOR, PE_HEADERS_CTOR];
            let magic = r.u16()?;
            let plus = match magic {
                0x10B => false,
                0x20B => true,
                _ => return Err(srm("Unknown PE Magic value.", &[PE_HEADER_CTOR, PE_HEADERS_CTOR])),
            };
            r.take(2)?; // linker versions
            for _ in 0..5 {
                r.take(4)?; // code/data sizes, entry point, BaseOfCode
            }
            if !plus {
                r.take(4)?; // BaseOfData
            }
            let image_base = if plus { r.u64()? } else { u64::from(r.u32()?) };
            r.take(4)?; // SectionAlignment
            r.take(4)?; // FileAlignment
            for _ in 0..6 {
                r.take(2)?; // versions
            }
            r.take(4)?; // Win32VersionValue
            let size_of_image = r.u32()? as i32;
            r.take(4)?; // SizeOfHeaders
            r.take(4)?; // CheckSum
            r.take(2)?; // Subsystem
            r.take(2)?; // DllCharacteristics
            for _ in 0..4 {
                r.take(if plus { 8 } else { 4 })?; // stack/heap reserve/commit
            }
            r.take(4)?; // LoaderFlags
            r.take(4)?; // NumberOfRvaAndSizes
            let mut directories = [(0i32, 0i32); 16];
            for d in directories.iter_mut() {
                *d = (r.u32()? as i32, r.u32()? as i32);
            }
            Some(PeHeader { magic, image_base, size_of_image, directories })
        };
        if number_of_sections < 0 {
            return Err(srm("Invalid number of sections declared in PE header.", &[READ_SECTION_HEADERS, PE_HEADERS_CTOR]));
        }
        r.frames = &[SECTION_HEADER_CTOR, READ_SECTION_HEADERS, PE_HEADERS_CTOR];
        let mut sections = Vec::with_capacity(number_of_sections as usize);
        for _ in 0..number_of_sections {
            let name = r.name(8)?;
            let virtual_size = r.u32()? as i32;
            let virtual_address = r.u32()? as i32;
            let size_of_raw_data = r.u32()? as i32;
            let pointer_to_raw_data = r.u32()? as i32;
            r.take(4)?; // PointerToRelocations
            r.take(4)?; // PointerToLineNumbers
            r.take(2)?; // NumberOfRelocations
            r.take(2)?; // NumberOfLineNumbers
            let characteristics = r.u32()?;
            sections.push(SectionHeader {
                name,
                virtual_size,
                virtual_address,
                size_of_raw_data,
                pointer_to_raw_data,
                characteristics,
            });
        }
        let headers = PeHeaders { machine, time_date_stamp, pe, sections };
        let image = bytes.len() as i64;
        // TryCalculateCorHeaderOffset, the CorHeader, CalculateMetadataLocation.
        let (start, size) = match &headers.pe {
            None => match headers.sections.iter().find(|s| s.name == ".cormeta") {
                None => return Ok(headers),
                Some(s) => (i64::from(s.pointer_to_raw_data), i64::from(s.size_of_raw_data)),
            },
            Some(pe) => {
                let (cor_rva, cor_size) = pe.directories[14];
                let Some(cor_offset) = headers.directory_offset(cor_rva, cor_size, TRY_CALCULATE_COR_HEADER_OFFSET)? else {
                    return Ok(headers);
                };
                if cor_size < 72 {
                    return Err(srm("Invalid COR header size.", &[TRY_CALCULATE_COR_HEADER_OFFSET, PE_HEADERS_CTOR]));
                }
                let mut c = Cursor { d: bytes, pos: 0, frames: &[COR_HEADER_CTOR, PE_HEADERS_CTOR] };
                c.seek(cor_offset as i64, &[PE_HEADERS_CTOR])?;
                c.take(4)?; // cb
                c.take(2)?; // MajorRuntimeVersion
                c.take(2)?; // MinorRuntimeVersion
                let md_rva = c.u32()? as i32;
                let md_size = c.u32()? as i32;
                for _ in 0..2 {
                    c.take(4)?; // Flags, EntryPointTokenOrRelativeVirtualAddress
                }
                for _ in 0..12 {
                    c.take(4)?; // six directories
                }
                let Some(start) = headers.directory_offset(md_rva, md_size, CALCULATE_METADATA_LOCATION)? else {
                    return Err(srm("Missing data directory.", &[CALCULATE_METADATA_LOCATION, PE_HEADERS_CTOR]));
                };
                (start as i64, i64::from(md_size))
            }
        };
        if start < 0 || start >= image || size <= 0 || start > image - size {
            return Err(srm("Invalid metadata section span.", &[CALCULATE_METADATA_LOCATION, PE_HEADERS_CTOR]));
        }
        Ok(headers)
    }

    /// `PEHeaders.TryGetDirectoryOffset(..., canCrossSectionBoundary: false)`,
    /// called from `caller`.
    fn directory_offset(&self, rva: i32, size: i32, caller: &'static str) -> NetResult<Option<usize>> {
        let Some(i) = self.containing_section(rva) else { return Ok(None) };
        let s = &self.sections[i];
        let relative = i64::from(rva) - i64::from(s.virtual_address);
        if i64::from(size) > i64::from(s.virtual_size) - relative {
            use crate::frames::srm::*;
            return Err(srm("Section too small.", &[TRY_GET_DIRECTORY_OFFSET, caller, PE_HEADERS_CTOR]));
        }
        Ok(Some((i64::from(s.pointer_to_raw_data) + relative) as usize))
    }

    /// `PEHeaders.GetContainingSectionIndex`.
    pub fn containing_section(&self, rva: i32) -> Option<usize> {
        self.sections.iter().position(|s| {
            s.virtual_address <= rva && rva < s.virtual_address.wrapping_add(s.virtual_size)
        })
    }
}

/// `PEReader` over an in-memory file (`IsLoadedImage == false`).
pub struct PeFile<'a> {
    pub bytes: &'a [u8],
    pub headers: PeHeaders,
}

impl<'a> PeFile<'a> {
    pub fn new(bytes: &'a [u8]) -> NetResult<Self> {
        Ok(PeFile { bytes, headers: PeHeaders::parse(bytes)? })
    }

    /// `GetPESectionBlock(index)`: `min(VirtualSize, SizeOfRawData)` bytes at
    /// `PointerToRawData`, which must lie inside the file.
    fn section_block(&self, index: usize) -> NetResult<&'a [u8]> {
        let s = &self.headers.sections[index];
        let size = s.virtual_size.min(s.size_of_raw_data);
        let start = s.pointer_to_raw_data as u32 as u64;
        if start + u64::from(size as u32) > self.bytes.len() as u64 {
            use crate::frames::srm::*;
            return Err(NetError::bad_image(INVALID_OFFSET).at(&[
                THROW_INVALID_OFFSET,
                GET_MEMORY_BLOCK,
                GET_PE_SECTION_BLOCK,
                GET_SECTION_DATA,
            ]));
        }
        Ok(&self.bytes[start as usize..start as usize + size as usize])
    }

    /// `PEReader.GetSectionData(rva)`: the rest of the containing section's
    /// block from `rva`, or an empty block.
    pub fn section_data(&self, rva: i32) -> NetResult<&'a [u8]> {
        let Some(index) = self.headers.containing_section(rva) else { return Ok(&[]) };
        let block = self.section_block(index)?;
        let relative = (rva - self.headers.sections[index].virtual_address) as usize;
        if relative > block.len() {
            return Ok(&[]);
        }
        Ok(&block[relative..])
    }
}

// ---------------------------------------------------------------------------
// Instructions as Iced reports them
// ---------------------------------------------------------------------------

/// The Iced mnemonics the analysis distinguishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mn {
    Mov,
    Movsxd,
    Movzx,
    Lea,
    Cmp,
    Sub,
    Add,
    Xor,
    Inc,
    Dec,
    Not,
    Neg,
    Call,
    Jmp,
    Ret,
    Int3,
    Other,
}

/// `OpKind` of operand 0 or 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    None,
    /// A register: its name and `GetFullRegister()` name.
    Reg(&'static str, &'static str),
    Memory,
    /// An immediate, as `(long)GetImmediate(n)`.
    Imm(i64),
    /// `NearBranch64` with its target.
    Branch(u64),
}

/// The facts of one Iced `Instruction` the C# reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ins {
    pub ip: u64,
    pub len: usize,
    pub mn: Mn,
    pub op0: Op,
    pub op1: Op,
    /// `MemoryBase.GetFullRegister()`, `None` for `Register.None`.
    pub base: Option<&'static str>,
    /// `MemoryIndex.GetFullRegister()`.
    pub index: Option<&'static str>,
    /// `(long)MemoryDisplacement64`.
    pub disp: i64,
    /// `MemorySize.GetSize()`.
    pub mem_size: u8,
    /// `IsIPRelativeMemoryOperand`.
    pub ip_relative: bool,
}

impl Ins {
    fn other(ip: u64, len: usize) -> Ins {
        Ins {
            ip,
            len,
            mn: Mn::Other,
            op0: Op::None,
            op1: Op::None,
            base: None,
            index: None,
            disp: 0,
            mem_size: 0,
            ip_relative: false,
        }
    }
}

fn is_legacy_prefix(b: u8) -> bool {
    matches!(b, 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3)
}

/// Bytes of a ModRM-addressed operand after the ModRM byte (SIB and displacement).
fn modrm_tail(bytes: &[u8], at: usize) -> Option<usize> {
    let m = *bytes.get(at)?;
    let md = m >> 6;
    let rm = m & 7;
    if md == 3 {
        return Some(1);
    }
    let mut n = 1;
    let mut base5 = rm == 5;
    if rm == 4 {
        let sib = *bytes.get(at + 1)?;
        n += 1;
        base5 = sib & 7 == 5;
    }
    n += match md {
        0 if base5 => 4,
        0 => 0,
        1 => 1,
        _ => 4,
    };
    Some(n)
}

/// Length of a VEX (`C4`/`C5`), EVEX (`62`) or XOP (`8F`) instruction that
/// starts at `op` (after its legacy prefixes), or `None` where Iced reports
/// an invalid instruction.
fn vector_length(bytes: &[u8], prefixes: &[u8], op: usize) -> Option<usize> {
    // 66, F2, F3, LOCK and REX before these encodings are invalid.
    if prefixes.iter().any(|&b| matches!(b, 0x66 | 0xF0 | 0xF2 | 0xF3) || (0x40..=0x4F).contains(&b)) {
        return None;
    }
    let lead = bytes[op];
    let (map, opcode_at) = match lead {
        0xC5 => (1u8, op + 2),
        0xC4 => {
            let m = *bytes.get(op + 1)? & 0x1F;
            if !(1..=3).contains(&m) {
                return None;
            }
            (m, op + 3)
        }
        0x62 => {
            let p0 = *bytes.get(op + 1)?;
            let p1 = *bytes.get(op + 2)?;
            let m = p0 & 7;
            if p1 & 4 == 0 || !matches!(m, 1 | 2 | 3 | 5 | 6) {
                return None;
            }
            (m, op + 4)
        }
        0x8F => {
            let m = *bytes.get(op + 1)? & 0x1F;
            if !(8..=10).contains(&m) {
                return None;
            }
            (m, op + 3)
        }
        _ => return None,
    };
    let opcode = *bytes.get(opcode_at)?;
    let mut end = opcode_at + 1;
    let has_modrm = !(lead != 0x62 && lead != 0x8F && map == 1 && opcode == 0x77);
    if has_modrm {
        end += modrm_tail(bytes, end)?;
    }
    let imm = match (lead, map) {
        (0x8F, 8) => 1,
        (0x8F, 10) => 4,
        (0x8F, _) => 0,
        (_, 3) => 1,
        (_, 1) if matches!(opcode, 0x70..=0x73 | 0xC2 | 0xC4..=0xC6) => 1,
        _ => 0,
    };
    end += imm;
    (end <= bytes.len() && end <= 15).then_some(end)
}

fn op_of(insn: &Insn, n: usize) -> Op {
    match insn.operands.get(n).map(|o| &o.kind) {
        None => Op::None,
        Some(OperandKind::Reg(r)) => Op::Reg(r.name, r.canonical),
        Some(OperandKind::Mem(_)) => Op::Memory,
        Some(OperandKind::Imm(v)) => Op::Imm(*v),
        Some(OperandKind::Target(t)) => Op::Branch(*t),
    }
}

/// Converts one workspace-decoder instruction to its Iced facts.
fn iced_facts(insn: &Insn, bytes: &[u8]) -> Option<Ins> {
    let prefixes = &bytes[..insn.prefix_len];
    let opcode_at = insn.prefix_len;
    let opcode = bytes.get(opcode_at).copied().unwrap_or(0);
    let mut mn = match insn.mnemonic {
        "mov" | "movabs" => Mn::Mov,
        "movsxd" => Mn::Movsxd,
        "movzx" => Mn::Movzx,
        "lea" => Mn::Lea,
        "cmp" => Mn::Cmp,
        "sub" => Mn::Sub,
        "add" => Mn::Add,
        "xor" => Mn::Xor,
        "inc" => Mn::Inc,
        "dec" => Mn::Dec,
        "not" => Mn::Not,
        "neg" => Mn::Neg,
        "call" => Mn::Call,
        "jmp" => Mn::Jmp,
        "ret" => Mn::Ret,
        "int3" => Mn::Int3,
        _ => Mn::Other,
    };
    // Iced's far `call m16:64` (FF /3) and `jmp m16:64` (FF /5); the register
    // forms are invalid.
    if insn.mnemonic == "(unmodelled)" && opcode == 0xFF {
        let modrm = *bytes.get(opcode_at + 1)?;
        let reg = (modrm >> 3) & 7;
        if reg == 3 || reg == 5 {
            if modrm >> 6 == 3 {
                return None;
            }
            mn = if reg == 3 { Mn::Call } else { Mn::Jmp };
        }
    }
    let addr32 = prefixes.contains(&0x67);
    let mut ins = Ins {
        ip: insn.address,
        len: insn.len,
        mn,
        op0: op_of(insn, 0),
        op1: op_of(insn, 1),
        base: None,
        index: None,
        disp: 0,
        mem_size: 0,
        ip_relative: false,
    };
    if let Some(o) = insn.operands.iter().find(|o| matches!(o.kind, OperandKind::Mem(_))) {
        let OperandKind::Mem(m) = &o.kind else { unreachable!() };
        ins.mem_size = o.size;
        ins.base = m.base.map(|r| r.canonical);
        ins.index = m.index.map(|r| r.canonical);
        if m.rip_relative {
            ins.ip_relative = true;
            ins.base = Some("rip");
            let target = insn.end().wrapping_add_signed(m.disp);
            ins.disp = if addr32 { u64::from(target as u32) as i64 } else { target as i64 };
        } else if addr32 {
            ins.disp = i64::from(m.disp as u32);
        } else {
            ins.disp = m.disp;
        }
    }
    Some(ins)
}

/// Decodes one instruction at `bytes[pos..]` as Iced would; `None` is an
/// invalid instruction (which ends the list).
fn decode_one(bytes: &[u8], ip: u64) -> Option<Ins> {
    match x86::decode(bytes, ip) {
        Ok(insn) => iced_facts(&insn, bytes),
        Err(x86::DecodeError::Unsupported(what)) if what.starts_with("VEX") || what.starts_with("EVEX") || what.starts_with("XOP") => {
            let mut op = 0;
            while op < bytes.len() && op < 15 && (is_legacy_prefix(bytes[op]) || (0x40..=0x4F).contains(&bytes[op])) {
                op += 1;
            }
            if op >= bytes.len() {
                return None;
            }
            let len = vector_length(bytes, &bytes[..op], op)?;
            (len <= 15).then(|| Ins::other(ip, len))
        }
        Err(x86::DecodeError::Unsupported("66-prefixed relative branch")) => {
            // Intel decoding: `66` is ignored by near branches in 64-bit mode.
            let mut prefix_end = 0;
            while prefix_end < bytes.len()
                && prefix_end < 15
                && (is_legacy_prefix(bytes[prefix_end]) || (0x40..=0x4F).contains(&bytes[prefix_end]))
            {
                prefix_end += 1;
            }
            let removed = bytes[..prefix_end].iter().filter(|&&b| b == 0x66).count();
            let mut stripped: Vec<u8> = bytes[..prefix_end].iter().copied().filter(|&b| b != 0x66).collect();
            stripped.extend_from_slice(&bytes[prefix_end..bytes.len().min(prefix_end + 15)]);
            let insn = x86::decode(&stripped, ip).ok()?;
            if insn.len + removed > 15 {
                return None;
            }
            let mut ins = iced_facts(&insn, &stripped)?;
            ins.len = insn.len + removed;
            if let Op::Branch(t) = ins.op0 {
                ins.op0 = Op::Branch(t.wrapping_add(removed as u64));
            }
            Some(ins)
        }
        Err(_) => None,
    }
}

/// Decodes `bytes` at `ip` until the bytes run out or an instruction is
/// invalid. A leaf stops after `ret`, `int3` or `jmp`.
pub fn decode_range(bytes: &[u8], ip: u64, leaf: bool, out: &mut Vec<Ins>) {
    let mut pos = 0;
    while pos < bytes.len() {
        let Some(ins) = decode_one(&bytes[pos..], ip.wrapping_add(pos as u64)) else { break };
        pos += ins.len;
        let stop = leaf && matches!(ins.mn, Mn::Ret | Mn::Int3 | Mn::Jmp);
        out.push(ins);
        if stop {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Image
// ---------------------------------------------------------------------------

const MAX_FUNCTION_RANGE: i32 = 1024 * 1024;

#[derive(Clone, Copy, Debug)]
struct FunctionRange {
    start: i32,
    end: i32,
    unwind_rva: i32,
}

fn i32_at(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// `NativeMetadataDecoder.Image`.
pub struct Image<'a> {
    pe: PeFile<'a>,
    header: PeHeader,
    ranges: HashMap<i32, FunctionRange>,
    roots: HashMap<i32, i32>,
    groups: HashMap<i32, Vec<FunctionRange>>,
}

impl<'a> Image<'a> {
    pub fn new(bytes: &'a [u8]) -> NetResult<Self> {
        let _frame = crate::frames::enter(crate::frames::IMAGE_CTOR);
        let pe = PeFile::new(bytes)?;
        let Some(header) = pe.headers.pe.clone() else {
            return invalid("GameAssembly has no PE header.");
        };
        if header.magic != 0x20B || pe.headers.machine != 0x8664 {
            return invalid("Native metadata inference requires an x64 GameAssembly.");
        }
        let (exception_rva, exception_size) = header.directories[3];
        if exception_size <= 0 || exception_size % 12 != 0 || exception_size > 16 * 1024 * 1024 {
            return invalid("GameAssembly has an invalid x64 exception table.");
        }
        let mut image = Image { pe, header, ranges: HashMap::new(), roots: HashMap::new(), groups: HashMap::new() };
        let data = image.read(exception_rva, exception_size)?;
        for at in (0..data.len()).step_by(12) {
            let start = i32_at(data, at);
            let end = i32_at(data, at + 4);
            if start != 0 && end > start {
                image.ranges.insert(start, FunctionRange { start, end, unwind_rva: i32_at(data, at + 8) });
            }
        }
        let mut ordered: Vec<FunctionRange> = image.ranges.values().copied().collect();
        ordered.sort_by_key(|r| r.start);
        for range in ordered {
            let root = image.unwind_root(range.start)?;
            image.roots.insert(range.start, root);
            image.groups.entry(root).or_default().push(range);
        }
        Ok(image)
    }

    fn unwind_root(&self, mut rva: i32) -> NetResult<i32> {
        let _frame = crate::frames::enter(crate::frames::IMAGE_UNWIND_ROOT);
        for _ in 0..=20 {
            let Some(range) = self.ranges.get(&rva) else { return Ok(rva) };
            let info = self.read_unwind(range.unwind_rva, 4)?;
            if info[0] & (4 << 3) == 0 {
                return Ok(rva);
            }
            let tail = 4 + (i32::from(info[2]) + 1) / 2 * 4;
            let chained = range.unwind_rva.checked_add(tail).ok_or_else(NetError::overflow)?;
            rva = i32_at(self.read_unwind(chained, 12)?, 0);
        }
        invalid("Native unwind chaining exceeds its depth bound.")
    }

    fn read_unwind(&self, rva: i32, length: i32) -> NetResult<&'a [u8]> {
        let _frame = crate::frames::enter(crate::frames::IMAGE_READ_UNWIND);
        crate::frames::load(crate::frames::loads::IMAGE_READ);
        let Some(index) = self.pe.headers.containing_section(rva) else {
            return invalid(format!("Unwind data at RVA 0x{:x} has no PE section.", rva));
        };
        let section = self.pe.section_block(index)?;
        let offset = i64::from(rva) - i64::from(self.pe.headers.sections[index].virtual_address);
        if offset < 0 || offset > section.len() as i64 - i64::from(length) {
            return invalid(format!("Unwind data at RVA 0x{:x} is not backed by the file.", rva));
        }
        Ok(&section[offset as usize..])
    }

    /// `FunctionRoot(rva)`.
    pub fn function_root(&self, rva: i32) -> i32 {
        self.roots.get(&rva).copied().unwrap_or(rva)
    }

    /// `Rva(address)`: `checked((int)(address - ImageBase))`.
    pub fn rva(&self, address: u64) -> NetResult<i32> {
        i32::try_from(address.wrapping_sub(self.header.image_base)).map_err(|_| NetError::overflow())
    }

    /// `TryDirectTarget(instruction, out target)`.
    pub fn direct_target(&self, ins: &Ins) -> Option<i32> {
        let Op::Branch(target) = ins.op0 else { return None };
        if target < self.header.image_base {
            return None;
        }
        let relative = target - self.header.image_base;
        // `relative >= (ulong)SizeOfImage`, the int sign-extended.
        if relative >= self.header.size_of_image as i64 as u64 {
            return None;
        }
        Some(relative as i32)
    }

    /// `DecodeFunction(rva)`.
    pub fn decode_function(&self, rva: i32) -> NetResult<Vec<Ins>> {
        let _frame = crate::frames::enter(crate::frames::IMAGE_DECODE_FUNCTION);
        let mut instructions = Vec::new();
        if let Some(group) = self.groups.get(&rva) {
            for range in group {
                self.decode(range.start, range.end.wrapping_sub(range.start), false, &mut instructions)?;
            }
        } else if self.is_executable(rva) {
            let size = 256.min(self.pe.section_data(rva)?.len() as i32);
            self.decode(rva, size, true, &mut instructions)?;
        }
        Ok(instructions)
    }

    fn decode(&self, rva: i32, size: i32, leaf: bool, out: &mut Vec<Ins>) -> NetResult<()> {
        let _frame = crate::frames::enter(crate::frames::IMAGE_DECODE);
        if !self.is_executable(rva) || size <= 0 || size > MAX_FUNCTION_RANGE {
            return invalid(format!("Invalid native code range at RVA 0x{:x}.", rva));
        }
        let bytes = self.read(rva, size)?;
        decode_range(bytes, self.header.image_base.wrapping_add(u64::from(rva as u32)), leaf, out);
        Ok(())
    }

    fn is_executable(&self, rva: i32) -> bool {
        self.pe
            .headers
            .containing_section(rva)
            .is_some_and(|i| self.pe.headers.sections[i].characteristics & MEM_EXECUTE != 0)
    }

    /// `Read(rva, length)`.
    fn read(&self, rva: i32, length: i32) -> NetResult<&'a [u8]> {
        let _frame = crate::frames::enter(crate::frames::IMAGE_READ);
        crate::frames::load(crate::frames::loads::IMAGE_READ);
        if rva <= 0 || length <= 0 {
            return invalid("Invalid native image range.");
        }
        let block = self.pe.section_data(rva)?;
        if length as usize > block.len() {
            return invalid(format!("Native image range at RVA 0x{:x} is not backed by the file.", rva));
        }
        Ok(&block[..length as usize])
    }

    /// `ValidateInit(mapPath)`. `read_map` returns the API map's text, or
    /// `None` when the file does not exist (`File.Exists`).
    pub fn validate_init(&self, read_map: &mut dyn FnMut() -> NetResult<Option<String>>) -> NetResult<i32> {
        let _frame = crate::frames::enter(crate::frames::IMAGE_VALIDATE_INIT);
        let canonical = self.find_export("il2cpp_init")?;
        if canonical != 0 {
            return self.require_local(canonical);
        }
        let Some(text) = read_map()? else {
            return invalid("An obfuscated GameAssembly requires the verified Doorstop API map.");
        };
        let values = read_ini(&text)?;
        let format = values.get("Target.Format");
        let discovery = values.get("Target.Discovery");
        if format != Some("2")
            || discovery != Some("binary-loader-schema")
            || parse_hex(values.get("Target.TimeDateStamp"))? != self.pe.headers.time_date_stamp as u32
            || i64::from(parse_hex(values.get("Target.SizeOfImage"))?) != i64::from(self.header.size_of_image)
        {
            return invalid("Doorstop API map identity does not match GameAssembly.");
        }
        let fields: Option<Vec<&str>> = values.get("Exports.il2cpp_init").map(|v| v.split(',').map(net_trim).collect());
        let fields = match fields {
            Some(f) if f.len() == 2 && !f[0].is_empty() => f,
            _ => return invalid("Malformed il2cpp_init API binding."),
        };
        let rva = self.find_export(fields[0])?;
        if rva == 0 || i64::from(parse_hex(Some(fields[1]))?) != i64::from(rva) {
            return invalid("The verified init alias and RVA do not match the GameAssembly export.");
        }
        self.require_local(rva)
    }

    fn require_local(&self, rva: i32) -> NetResult<i32> {
        let _frame = crate::frames::enter(crate::frames::IMAGE_REQUIRE_LOCAL);
        let (export_rva, export_size) = self.header.directories[0];
        if !self.is_executable(rva) || (rva >= export_rva && rva.wrapping_sub(export_rva) < export_size) {
            return invalid("The verified init API does not point to local executable native code.");
        }
        Ok(rva)
    }

    /// `FindExport(name)`: the function RVA of the first export named `name`, or 0.
    pub fn find_export(&self, name: &str) -> NetResult<i32> {
        let _frame = crate::frames::enter(crate::frames::IMAGE_FIND_EXPORT);
        let (directory_rva, _) = self.header.directories[0];
        let table = self.read(directory_rva, 40)?;
        let functions = i32_at(table, 20);
        let names = i32_at(table, 24);
        if functions <= 0 || functions > 100_000 || !(0..=100_000).contains(&names) {
            return invalid("Invalid GameAssembly export counts.");
        }
        if names == 0 {
            return Ok(0);
        }
        let name_pointers = self.read(i32_at(table, 32), names * 4)?;
        let ordinals = self.read(i32_at(table, 36), names * 2)?;
        let function_pointers = self.read(i32_at(table, 28), functions * 4)?;
        // `Encoding.ASCII.GetString` maps every byte above 0x7F to '?'; a
        // name that is not ASCII can therefore never compare equal.
        let wanted_len = name.encode_utf16().count();
        for index in 0..names as usize {
            let rva = i32_at(name_pointers, index * 4);
            if rva <= 0 {
                return invalid("Invalid GameAssembly export name.");
            }
            let block = self.pe.section_data(rva)?;
            let text = &block[..block.len().min(4096)];
            let Some(end) = text.iter().position(|&b| b == 0) else {
                return invalid("Unterminated GameAssembly export name.");
            };
            if end != wanted_len {
                continue;
            }
            let ascii = text[..end].iter().map(|&b| if b < 0x80 { b as char } else { '?' });
            if !ascii.eq(name.chars()) {
                continue;
            }
            let ordinal = u16::from_le_bytes([ordinals[index * 2], ordinals[index * 2 + 1]]);
            if i32::from(ordinal) >= functions {
                return invalid("Invalid GameAssembly export ordinal.");
            }
            return Ok(i32_at(function_pointers, usize::from(ordinal) * 4));
        }
        Ok(0)
    }
}

/// `string.Trim()`: Unicode white space (`char.IsWhiteSpace`).
pub fn net_trim(s: &str) -> &str {
    s.trim_matches(char::is_whitespace)
}

/// `File.ReadLines` splitting of already decoded text: lines end at `\r\n`,
/// `\r` or `\n`; a final line without a terminator is kept, an empty one is not.
pub fn read_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let b = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\r' || b[i] == b'\n' {
            lines.push(&text[start..i]);
            if b[i] == b'\r' && b.get(i + 1) == Some(&b'\n') {
                i += 1;
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < b.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// `StringComparer.OrdinalIgnoreCase` key: simple upper-case mapping per character.
fn fold(s: &str) -> String {
    s.chars()
        .map(|c| {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

/// The parsed API map (`Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)`).
pub struct Ini {
    values: HashMap<String, String>,
}

impl Ini {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(&fold(key)).map(String::as_str)
    }
}

/// `ReadIni(path)` over the file's decoded text.
pub fn read_ini(text: &str) -> NetResult<Ini> {
    let _frame = crate::frames::enter(crate::frames::IMAGE_READ_INI);
    let mut values = HashMap::new();
    let mut section = String::new();
    for raw in read_lines(text) {
        let line = net_trim(raw);
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            // `line[1..^1]`; a lone "[" or "]" cannot satisfy both tests.
            section = line[1..line.len() - 1].to_string();
            continue;
        }
        let equal = line.find('=');
        let key = match equal {
            Some(e) if e > 0 => format!("{}.{}", section, net_trim(&line[..e])),
            _ => return invalid("Malformed or duplicate entry in Doorstop API map."),
        };
        let value = net_trim(&line[equal.unwrap() + 1..]).to_string();
        if values.insert(fold(&key), value).is_some() {
            return invalid("Malformed or duplicate entry in Doorstop API map.");
        }
    }
    Ok(Ini { values })
}

/// `ParseHex(value)`: optional `0x`/`0X`, then `uint.Parse(AllowHexSpecifier)`.
pub fn parse_hex(value: Option<&str>) -> NetResult<u32> {
    let _frame = crate::frames::enter(crate::frames::IMAGE_PARSE_HEX);
    let bad = || NetError::invalid("Missing or invalid hexadecimal value in Doorstop API map.");
    let mut v = value.ok_or_else(bad)?;
    // .NET number parsing accepts trailing NUL characters.
    v = v.trim_end_matches('\0');
    if v.len() >= 2 && v.as_bytes()[0] == b'0' && (v.as_bytes()[1] | 0x20) == b'x' {
        v = &v[2..];
    }
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let digits = v.trim_start_matches('0');
    if digits.len() > 8 {
        return Err(bad());
    }
    Ok(if digits.is_empty() { 0 } else { u32::from_str_radix(digits, 16).map_err(|_| bad())? })
}

// ---------------------------------------------------------------------------
// Inference
// ---------------------------------------------------------------------------

struct HeaderLoop {
    header: NativeHeader,
    loop_index: usize,
    allocator: i32,
}

fn is_byte_xor(i: &Ins) -> bool {
    i.mn == Mn::Xor && i.op0 == Op::Memory && i.mem_size == 1 && source(i) == Some("rax")
}

fn destination(i: &Ins) -> Option<&'static str> {
    match i.op0 {
        Op::Reg(_, full) => Some(full),
        _ => None,
    }
}

fn source(i: &Ins) -> Option<&'static str> {
    match i.op1 {
        Op::Reg(_, full) => Some(full),
        _ => None,
    }
}

fn immediate(i: &Ins) -> Option<i64> {
    match i.op1 {
        Op::Imm(v) => Some(v),
        _ => None,
    }
}

fn is_header_load(i: &Ins) -> bool {
    matches!(i.mn, Mn::Mov | Mn::Movsxd)
        && destination(i) == Some("rcx")
        && i.op1 == Op::Memory
        && i.mem_size == 4
        && !i.ip_relative
}

/// `FindHeaderLoops`, resumed from `*at` (the C# iterator is lazy).
fn next_header_loop(image: &Image<'_>, ins: &[Ins], at: &mut usize) -> NetResult<Option<HeaderLoop>> {
    let _frame = crate::frames::enter(crate::frames::FIND_HEADER_LOOPS);
    while *at < ins.len() {
        let here = *at;
        *at += 1;
        let xor = &ins[here];
        if !is_byte_xor(xor) {
            continue;
        }
        let mut length = 0i64;
        let mut index: Option<&'static str> = None;
        for cmp in &ins[here + 1..ins.len().min(here + 6)] {
            if cmp.mn != Mn::Cmp || !matches!(cmp.op0, Op::Reg(..)) {
                continue;
            }
            let Some(value) = immediate(cmp) else { continue };
            if !(128..=8192).contains(&value) {
                continue;
            }
            length = value;
            index = destination(cmp);
            break;
        }
        if length == 0 || (xor.base != index && xor.index != index) || xor.base == xor.index {
            continue;
        }

        let mut transform: Option<(i32, i32)> = None;
        for j in (here.saturating_sub(4)..here).rev() {
            let lea = &ins[j];
            if lea.mn != Mn::Lea
                || destination(lea) != Some("rax")
                || lea.op1 != Op::Memory
                || lea.base != index
                || lea.index.is_some()
            {
                continue;
            }
            transform = Some(((lea.disp & 255) as i32, 1));
            break;
        }
        if transform.is_none() && here >= 2 {
            // A descending stream materializes the key, then subtracts the loop index's low byte.
            let subtract = &ins[here - 1];
            let mov = &ins[here - 2];
            let sub_ok = subtract.mn == Mn::Sub
                && matches!(subtract.op0, Op::Reg("al", _))
                && source(subtract) == index
                && !matches!(subtract.op1, Op::Reg("ah" | "bh" | "ch" | "dh", _));
            let mov_ok = mov.mn == Mn::Mov && matches!(mov.op0, Op::Reg("al" | "ax" | "eax" | "rax", _));
            if sub_ok
                && mov_ok
                && let Some(key) = immediate(mov)
            {
                transform = Some(((key & 255) as i32, -1));
            }
        }
        let Some((key, direction)) = transform else { continue };

        let mut allocations = Vec::new();
        for j in 0..here {
            let call = &ins[j];
            if call.mn != Mn::Call {
                continue;
            }
            let Some(target) = image.direct_target(call) else { continue };
            for setup in ins[j.saturating_sub(5)..j].iter().rev() {
                if setup.mn != Mn::Mov || destination(setup) != Some("rcx") || immediate(setup) != Some(length) {
                    continue;
                }
                allocations.push(target);
                break;
            }
        }
        if allocations.len() == 1 {
            let header = NativeHeader { length: length as i32, key, direction, loop_rva: image.rva(xor.ip)? };
            return Ok(Some(HeaderLoop { header, loop_index: here, allocator: allocations[0] }));
        }
    }
    Ok(None)
}

fn find_sections(image: &Image<'_>, ins: &[Ins], header: &HeaderLoop) -> NetResult<Vec<NativeSection>> {
    let _frame = crate::frames::enter(crate::frames::FIND_SECTIONS);
    let mut allocations = Vec::new();
    for (j, call) in ins.iter().enumerate().skip(header.loop_index + 1) {
        if call.mn == Mn::Call && image.direct_target(call) == Some(header.allocator) {
            allocations.push(j);
        }
    }
    allocations.push(ins.len());

    let mut sections = Vec::new();
    for pair in allocations.windows(2) {
        let (at, end) = (pair[0], pair[1]);
        let mut size_field: Option<i64> = None;
        for load in ins[at.saturating_sub(5)..at].iter().rev() {
            if !is_header_load(load) {
                continue;
            }
            size_field = Some(load.disp);
            break;
        }
        let Some(size_field) = size_field else { continue };

        let mut copy = at + 1;
        while copy < end && !(ins[copy].mn == Mn::Call && image.direct_target(&ins[copy]).is_some()) {
            copy += 1;
        }
        if copy >= end {
            continue;
        }

        let mut offset_field: Option<i64> = None;
        let mut reads_copy_size = false;
        let mut adjustment = 0i64;
        for setup in &ins[at + 1..copy] {
            if setup.mn == Mn::Mov && is_header_load(setup) && offset_field.is_none() {
                offset_field = Some(setup.disp);
            }
            if setup.mn == Mn::Movsxd
                && destination(setup) == Some("r8")
                && setup.op1 == Op::Memory
                && setup.disp == size_field
            {
                reads_copy_size = true;
            }
            if matches!(setup.mn, Mn::Add | Mn::Sub)
                && destination(setup) == Some("rcx")
                && let Some(value) = immediate(setup)
            {
                adjustment = if setup.mn == Mn::Add { adjustment.wrapping_add(value) } else { adjustment.wrapping_sub(value) };
            }
        }
        let Some(offset_field) = offset_field else { continue };
        if !reads_copy_size {
            continue;
        }

        let mut xor = copy + 1;
        while xor < end && !is_byte_xor(&ins[xor]) {
            xor += 1;
        }
        if xor >= end {
            continue;
        }

        let mut expression: Option<(i64, i64)> = None;
        // The loop counter is rcx in the builds the original knew; the CarX
        // build of 2026-12-05 also counts in another register (`xor [rbx+rsi],
        // al`), which is the XOR's base register.
        let counter = ins[xor].base;
        let is_counter = |reg: Option<&'static str>| reg == Some("rcx") || (reg.is_some() && reg == counter);
        for setup in &ins[(copy + 1).max(xor.saturating_sub(8))..xor] {
            if destination(setup) != Some("rax") {
                continue;
            }
            if setup.mn == Mn::Lea && setup.op1 == Op::Memory && is_counter(setup.base) && setup.index.is_none() {
                expression = Some((0, setup.disp));
            } else if setup.mn == Mn::Movzx && is_counter(source(setup)) {
                expression = Some((0, 0));
            } else if matches!(setup.mn, Mn::Inc | Mn::Dec) {
                // `sub al, [size]; dec al` (CarX build of 2026-12-28) for the
                // key that `lea eax, [rcx-1]; sub al, [size]` gave before.
                let step = if setup.mn == Mn::Inc { 1 } else { -1 };
                expression = expression.map(|(size, constant)| (size, constant.wrapping_add(step)));
            } else if matches!(setup.mn, Mn::Not | Mn::Neg) {
                // The counter would run backwards: not a key this can express.
                expression = None;
            } else if matches!(setup.mn, Mn::Add | Mn::Sub)
                && let Some((size, constant)) = expression
            {
                let sign: i64 = if setup.mn == Mn::Add { 1 } else { -1 };
                expression = if let Some(value) = immediate(setup) {
                    Some((size, constant.wrapping_add(sign.wrapping_mul(value))))
                } else if setup.op1 == Op::Memory && setup.mem_size == 1 && setup.disp == size_field {
                    Some((size + sign, constant))
                } else {
                    None
                };
            }
        }
        let Some((size, constant)) = expression else {
            return invalid(format!("Unknown section XOR expression at RVA 0x{:x}.", image.rva(ins[xor].ip)?));
        };
        sections.push(NativeSection {
            size_field,
            offset_field,
            adjustment,
            size_coefficient: size,
            constant,
            allocation_rva: image.rva(ins[at].ip)?,
            copy_rva: image.rva(ins[copy].ip)?,
            xor_rva: image.rva(ins[xor].ip)?,
        });
    }
    Ok(sections)
}

/// Whether `il2cpp_init` of this game is known for certain (by its name, or by
/// an API map that belongs to these bytes): what [`infer`] starts from.
pub fn has_verified_init(game: &[u8], read_map: &mut dyn FnMut() -> NetResult<Option<String>>) -> bool {
    Image::new(game).and_then(|image| image.validate_init(read_map)).is_ok()
}

/// `NativeMetadataDecoder.Infer(gamePath, mapPath)` over the GameAssembly
/// bytes. `read_map` reads the API map when the canonical `il2cpp_init`
/// export is absent (see [`Image::validate_init`]).
pub fn infer(game: &[u8], read_map: &mut dyn FnMut() -> NetResult<Option<String>>) -> NetResult<NativeDecoder> {
    let _frame = crate::frames::enter(crate::frames::INFER);
    let image = Image::new(game)?;
    let start = image.validate_init(read_map)?;
    let mut queue: VecDeque<(i32, i32)> = VecDeque::new();
    let mut visited: HashSet<i32> = HashSet::new();
    let mut result: Option<NativeDecoder> = None;
    let enqueue = |rva: i32, depth: i32, visited: &mut HashSet<i32>, queue: &mut VecDeque<(i32, i32)>| -> NetResult<()> {
        let _frame = crate::frames::enter(crate::frames::INFER_ENQUEUE);
        let root = image.function_root(rva);
        if !visited.insert(root) {
            return Ok(());
        }
        if visited.len() > 10_000 {
            return invalid("Native metadata call graph exceeds its analysis bound.");
        }
        queue.push_back((root, depth));
        Ok(())
    };

    enqueue(start, 0, &mut visited, &mut queue)?;
    while let Some((rva, depth)) = queue.pop_front() {
        let instructions = image.decode_function(rva)?;
        let mut at = 0;
        while let Some(found) = next_header_loop(&image, &instructions, &mut at)? {
            let sections = find_sections(&image, &instructions, &found)?;
            if sections.len() < 3 {
                continue;
            }
            if result.is_some() {
                return invalid("Multiple native metadata decoders match the verified init call graph.");
            }
            result = Some(NativeDecoder {
                header: found.header,
                sections,
                function_rva: rva,
                init_rva: start,
                functions_examined: 0,
            });
        }
        if depth == 3 {
            continue;
        }
        for instruction in &instructions {
            if matches!(instruction.mn, Mn::Call | Mn::Jmp)
                && let Some(target) = image.direct_target(instruction)
            {
                enqueue(target, depth + 1, &mut visited, &mut queue)?;
            }
        }
    }

    match result {
        Some(mut decoder) => {
            decoder.functions_examined = visited.len() as i32;
            Ok(decoder)
        }
        None => invalid(format!(
            "No native metadata decoder matched among {} verified init call graph functions.",
            visited.len()
        )),
    }
}

#[cfg(test)]
mod srm_tests {
    use super::*;

    /// Message and frames of `new PEReader(File.OpenRead(path)).PEHeaders`
    /// on .NET 6.0.7 for crafted files (the SRM frames only; the caller's
    /// follow).
    fn failure(bytes: &[u8]) -> (String, Vec<String>) {
        let e = PeHeaders::parse(bytes).unwrap_err();
        let frames = e.stack_trace.unwrap_or_default().split("\r\n").map(|l| l.trim_start_matches("   at ").to_string()).collect();
        (e.message, frames)
    }

    fn mz(len: usize, lfanew: u32) -> Vec<u8> {
        let mut b = vec![0u8; len.max(0x40)];
        b[0] = 0x4D;
        b[1] = 0x5A;
        b[0x3C..0x40].copy_from_slice(&lfanew.to_le_bytes());
        b.truncate(len);
        b
    }

    #[test]
    fn pe_header_failures_carry_the_srm_frames() {
        use crate::frames::srm::*;
        let dos = |first: &str| vec![first.to_string(), SKIP_DOS_HEADER.into(), PE_HEADERS_CTOR.into(), INIT_PE_HEADERS.into()];
        assert_eq!(failure(&[0x4D]), ("Image is too small.".into(), dos(THROW_TOO_SMALL)));
        // Seek(0x3C) past the end, and to a negative e_lfanew.
        assert_eq!(failure(b"MZ"), ("Image is either too small or contains an invalid byte offset or count.".into(), dos(THROW_INVALID_OFFSET)));
        assert_eq!(failure(&mz(0x80, 0x8000_0000)).0, "Image is either too small or contains an invalid byte offset or count.");
        // e_lfanew == length: the seek succeeds, the signature read does not.
        assert_eq!(failure(&mz(0x40, 0x40)), ("Image is too small.".into(), dos(THROW_TOO_SMALL)));
        let (m, f) = failure(&[0, 0, 0xFF, 0xFF, 0, 0, 0, 0]);
        assert_eq!((m.as_str(), f), ("Unknown file format.", dos(SKIP_DOS_HEADER)[1..].to_vec()));
        // COFF-only: the section name is a byte-array read.
        let mut coff = vec![0x64, 0x86, 1, 0];
        coff.extend([0u8; 16]);
        coff.push(1);
        assert_eq!(
            failure(&coff),
            (
                "Image is either too small or contains an invalid byte offset or count.".into(),
                vec![
                    THROW_INVALID_OFFSET.to_string(),
                    READ_NULL_PADDED_UTF8.into(),
                    SECTION_HEADER_CTOR.into(),
                    READ_SECTION_HEADERS.into(),
                    PE_HEADERS_CTOR.into(),
                    INIT_PE_HEADERS.into()
                ]
            )
        );
        assert_eq!(failure(&[0x64, 0x86, 1, 0]).1[1], COFF_HEADER_CTOR);
        let mut sections = coff.clone();
        sections[2] = 0xFF;
        sections[3] = 0xFF;
        assert_eq!(
            failure(&sections),
            ("Invalid number of sections declared in PE header.".into(), vec![
                READ_SECTION_HEADERS.to_string(),
                PE_HEADERS_CTOR.into(),
                INIT_PE_HEADERS.into()
            ])
        );
    }
}
