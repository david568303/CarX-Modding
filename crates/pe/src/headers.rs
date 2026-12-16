//! DOS, NT, file, optional header, section table and data directory parsing.

use crate::error::PeError;
use crate::read::{add, Reader};
use crate::PeImage;

/// Number of data directory slots defined by the PE format.
pub const NUM_DATA_DIRS: usize = 16;
/// Index of the export directory.
pub const DIR_EXPORT: usize = 0;
/// Index of the import directory.
pub const DIR_IMPORT: usize = 1;
/// Index of the exception directory (x64 `.pdata`, RUNTIME_FUNCTION records).
pub const DIR_EXCEPTION: usize = 3;

const DOS_MAGIC: u16 = 0x5A4D; // "MZ"
const NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
const E_LFANEW_OFFSET: usize = 0x3C;
const FILE_HEADER_LEN: usize = 20;
const SECTION_HEADER_LEN: usize = 40;
const DATA_DIR_LEN: usize = 8;
const PE32_FIXED_LEN: usize = 96;
const PE32_PLUS_FIXED_LEN: usize = 112;
const MACHINE_I386: u16 = 0x014C;
const MACHINE_AMD64: u16 = 0x8664;
const MAGIC_PE32: u16 = 0x010B;
const MAGIC_PE32_PLUS: u16 = 0x020B;

/// Target architecture of the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86,
    X64,
}

/// Optional header flavour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionalKind {
    /// 32-bit optional header (magic 0x010B).
    Pe32,
    /// 64-bit optional header (magic 0x020B).
    Pe32Plus,
}

/// One data directory entry (RVA + size).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DataDirectory {
    pub rva: u32,
    pub size: u32,
}

/// One entry of the section table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionHeader {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

/// Parses everything up to (but not including) the export and import
/// directories, which need the layout this function establishes.
pub(crate) fn parse_headers(bytes: &[u8]) -> Result<PeImage<'_>, PeError> {
    let file = Reader::new(bytes);
    if file.u16(0)? != DOS_MAGIC {
        return Err(PeError::BadDosSignature);
    }
    let nt = usize::try_from(file.u32(E_LFANEW_OFFSET)?)
        .map_err(|_| PeError::Invalid("e_lfanew"))?;
    if file.u32(nt)? != NT_SIGNATURE {
        return Err(PeError::BadNtSignature);
    }

    // COFF file header.
    let fh = add(nt, 4)?;
    let fr = Reader::new(file.bytes(fh, FILE_HEADER_LEN)?);
    let machine = fr.u16(0)?;
    let arch = match machine {
        MACHINE_I386 => Arch::X86,
        MACHINE_AMD64 => Arch::X64,
        other => return Err(PeError::UnsupportedMachine(other)),
    };
    let num_sections = usize::from(fr.u16(2)?);
    let timestamp = fr.u32(4)?;
    let size_opt = usize::from(fr.u16(16)?);
    let characteristics = fr.u16(18)?;

    // Optional header (whole thing, bounds-checked as one slice).
    let opt_off = add(fh, FILE_HEADER_LEN)?;
    let opt = file.bytes(opt_off, size_opt)?;
    let o = Reader::new(opt);
    let kind = match o.u16(0)? {
        MAGIC_PE32 => OptionalKind::Pe32,
        MAGIC_PE32_PLUS => OptionalKind::Pe32Plus,
        other => return Err(PeError::UnsupportedOptionalMagic(other)),
    };
    match (arch, kind) {
        (Arch::X86, OptionalKind::Pe32) | (Arch::X64, OptionalKind::Pe32Plus) => {}
        _ => {
            return Err(PeError::InconsistentHeaders(
                "machine type and optional header magic disagree",
            ));
        }
    }
    let fixed_len = match kind {
        OptionalKind::Pe32 => PE32_FIXED_LEN,
        OptionalKind::Pe32Plus => PE32_PLUS_FIXED_LEN,
    };
    if size_opt < fixed_len {
        return Err(PeError::Invalid("SizeOfOptionalHeader smaller than fixed fields"));
    }
    let image_base = match kind {
        OptionalKind::Pe32 => u64::from(o.u32(28)?),
        OptionalKind::Pe32Plus => o.u64(24)?,
    };
    // NumberOfRvaAndSizes is the last fixed field; Windows honours at most 16.
    let num_rva_sizes = o.u32(fixed_len - 4)?;
    let count = (num_rva_sizes as usize).min(NUM_DATA_DIRS);
    let dir_table = Reader::new(o.bytes(fixed_len, count * DATA_DIR_LEN)?);
    let mut data_directories = [DataDirectory::default(); NUM_DATA_DIRS];
    for (i, slot) in data_directories.iter_mut().take(count).enumerate() {
        let off = i * DATA_DIR_LEN;
        *slot = DataDirectory {
            rva: dir_table.u32(off)?,
            size: dir_table.u32(off + 4)?,
        };
    }

    // Section table follows the optional header.
    let sec_off = add(opt_off, size_opt)?;
    let sec_table = Reader::new(file.bytes(sec_off, num_sections * SECTION_HEADER_LEN)?);
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = Reader::new(sec_table.bytes(i * SECTION_HEADER_LEN, SECTION_HEADER_LEN)?);
        let name: Vec<u8> = s
            .bytes(0, 8)?
            .iter()
            .copied()
            .take_while(|&b| b != 0)
            .collect();
        sections.push(SectionHeader {
            name: String::from_utf8_lossy(&name).into_owned(),
            virtual_size: s.u32(8)?,
            virtual_address: s.u32(12)?,
            size_of_raw_data: s.u32(16)?,
            pointer_to_raw_data: s.u32(20)?,
            characteristics: s.u32(36)?,
        });
    }

    Ok(PeImage {
        data: bytes,
        arch,
        kind,
        machine,
        timestamp,
        characteristics,
        entry_point_rva: o.u32(16)?,
        image_base,
        section_alignment: o.u32(32)?,
        file_alignment: o.u32(36)?,
        size_of_image: o.u32(56)?,
        size_of_headers: o.u32(60)?,
        checksum: o.u32(64)?,
        subsystem: o.u16(68)?,
        dll_characteristics: o.u16(70)?,
        data_directories,
        sections,
        exports: Vec::new(),
        imports: Vec::new(),
        runtime_functions: Vec::new(),
    })
}
