//! Import directory parsing: DLL names and imported names or ordinals.

use crate::error::PeError;
use crate::headers::{OptionalKind, DIR_IMPORT};
use crate::read::Reader;
use crate::PeImage;

const IMPORT_DESC_LEN: usize = 20;
/// Upper bound on import descriptors, to bound work on hostile input.
const MAX_DESCRIPTORS: usize = 4096;
/// Upper bound on thunks per DLL, to bound work on hostile input.
const MAX_THUNKS: usize = 1 << 20;

/// How an import is referenced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportKind {
    /// Imported by name, with the loader hint.
    ByName { hint: u16, name: String },
    /// Imported by ordinal.
    ByOrdinal(u16),
}

/// One imported symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeImport {
    /// Name of the DLL the symbol comes from.
    pub dll: String,
    pub kind: ImportKind,
    /// RVA of the IAT slot the loader fills in for this import.
    pub iat_rva: u32,
}

pub(crate) fn parse(image: &PeImage<'_>) -> Result<Vec<PeImport>, PeError> {
    let dir = image.data_directories[DIR_IMPORT];
    if dir.rva == 0 {
        return Ok(Vec::new());
    }
    let (thunk_size, ordinal_flag): (usize, u64) = match image.kind {
        OptionalKind::Pe32 => (4, 1 << 31),
        OptionalKind::Pe32Plus => (8, 1 << 63),
    };

    let mut out = Vec::new();
    let mut desc_rva = dir.rva;
    for _ in 0..MAX_DESCRIPTORS {
        let raw = image.bytes_at_rva(desc_rva, IMPORT_DESC_LEN)?;
        if raw.iter().all(|&b| b == 0) {
            return Ok(out);
        }
        let d = Reader::new(raw);
        let original_first_thunk = d.u32(0)?;
        let name_rva = d.u32(12)?;
        let first_thunk = d.u32(16)?;
        let dll = image.read_cstr_at_rva(name_rva)?;
        let lookup = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        if lookup != 0 {
            let thunks = Thunks {
                lookup,
                iat: first_thunk,
                size: thunk_size,
                ordinal_flag,
            };
            parse_thunks(image, &dll, thunks, &mut out)?;
        }
        desc_rva = desc_rva
            .checked_add(IMPORT_DESC_LEN as u32)
            .ok_or(PeError::RvaUnmapped(desc_rva))?;
    }
    Err(PeError::Invalid("too many import descriptors"))
}

/// Geometry of one DLL's thunk arrays.
#[derive(Clone, Copy)]
struct Thunks {
    lookup: u32,
    iat: u32,
    size: usize,
    ordinal_flag: u64,
}

fn parse_thunks(
    image: &PeImage<'_>,
    dll: &str,
    t: Thunks,
    out: &mut Vec<PeImport>,
) -> Result<(), PeError> {
    for index in 0..MAX_THUNKS {
        let value = read_thunk(image, thunk_rva(t.lookup, index, t.size)?, t.size)?;
        if value == 0 {
            return Ok(());
        }
        let iat_rva = thunk_rva(t.iat, index, t.size)?;
        let kind = if value & t.ordinal_flag != 0 {
            // The ordinal lives in the low 16 bits of the thunk.
            ImportKind::ByOrdinal((value & 0xFFFF) as u16)
        } else {
            let hint_name = u32::try_from(value)
                .map_err(|_| PeError::Invalid("import hint/name RVA out of range"))?;
            let hint = Reader::new(image.bytes_at_rva(hint_name, 2)?).u16(0)?;
            let name_at = hint_name
                .checked_add(2)
                .ok_or(PeError::Invalid("import hint/name RVA overflow"))?;
            ImportKind::ByName {
                hint,
                name: image.read_cstr_at_rva(name_at)?,
            }
        };
        out.push(PeImport {
            dll: dll.to_owned(),
            kind,
            iat_rva,
        });
    }
    Err(PeError::Invalid("too many import thunks"))
}

fn read_thunk(image: &PeImage<'_>, rva: u32, size: usize) -> Result<u64, PeError> {
    let raw = Reader::new(image.bytes_at_rva(rva, size)?);
    if size == 8 {
        raw.u64(0)
    } else {
        raw.u32(0).map(u64::from)
    }
}

/// RVA of thunk `index` in an array starting at `base`.
fn thunk_rva(base: u32, index: usize, size: usize) -> Result<u32, PeError> {
    index
        .checked_mul(size)
        .and_then(|off| u32::try_from(off).ok())
        .and_then(|off| base.checked_add(off))
        .ok_or(PeError::Invalid("import thunk RVA overflow"))
}
