//! Export directory parsing: names, ordinals, functions and forwarders.

use crate::error::PeError;
use crate::headers::DIR_EXPORT;
use crate::read::{table_len, Reader};
use crate::PeImage;

const EXPORT_DIR_LEN: usize = 40;

/// One exported symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeExport {
    /// Biased ordinal (`Base + index` into the function table).
    pub ordinal: u32,
    /// Export name, if the function has one.
    pub name: Option<String>,
    /// RVA of the function (or of the forwarder string).
    pub rva: u32,
    /// Forwarder string such as `"NTDLL.RtlAllocateHeap"`, if this export forwards.
    pub forwarder: Option<String>,
}

pub(crate) fn parse(image: &PeImage<'_>) -> Result<Vec<PeExport>, PeError> {
    let dir = image.data_directories[DIR_EXPORT];
    if dir.rva == 0 {
        return Ok(Vec::new());
    }
    let d = Reader::new(image.bytes_at_rva(dir.rva, EXPORT_DIR_LEN)?);
    let base = d.u32(16)?;
    let n_funcs = d.u32(20)?;
    let n_names = d.u32(24)?;
    let funcs_rva = d.u32(28)?;
    let names_rva = d.u32(32)?;
    let ords_rva = d.u32(36)?;

    if n_names > n_funcs {
        return Err(PeError::Invalid("export NumberOfNames exceeds NumberOfFunctions"));
    }
    if n_funcs == 0 {
        return Ok(Vec::new());
    }
    let funcs = Reader::new(image.bytes_at_rva(funcs_rva, table_len(n_funcs, 4)?)?);
    let n_names_usize = n_names as usize;
    let (names, ords) = if n_names == 0 {
        (None, None)
    } else {
        (
            Some(Reader::new(
                image.bytes_at_rva(names_rva, table_len(n_names, 4)?)?,
            )),
            Some(Reader::new(
                image.bytes_at_rva(ords_rva, table_len(n_names, 2)?)?,
            )),
        )
    };

    let export_start = u64::from(dir.rva);
    let export_end = export_start + u64::from(dir.size);
    let is_forwarder = |rva: u32| {
        let r = u64::from(rva);
        r >= export_start && r < export_end
    };

    let mut out = Vec::new();
    let mut named = vec![false; n_funcs as usize];

    if let (Some(names), Some(ords)) = (names, ords) {
        for j in 0..n_names_usize {
            let name_rva = names.u32(j * 4)?;
            let index = usize::from(ords.u16(j * 2)?);
            if index >= n_funcs as usize {
                return Err(PeError::Invalid("export ordinal index out of range"));
            }
            named[index] = true;
            let rva = funcs.u32(index * 4)?;
            if rva == 0 {
                continue;
            }
            let name = image.read_cstr_at_rva(name_rva)?;
            let forwarder = if is_forwarder(rva) {
                Some(image.read_cstr_at_rva(rva)?)
            } else {
                None
            };
            out.push(PeExport {
                ordinal: ordinal_for(base, index)?,
                name: Some(name),
                rva,
                forwarder,
            });
        }
    }

    for (index, _) in named.iter().enumerate().filter(|&(_, &n)| !n) {
        let rva = funcs.u32(index * 4)?;
        if rva == 0 {
            continue;
        }
        let forwarder = if is_forwarder(rva) {
            Some(image.read_cstr_at_rva(rva)?)
        } else {
            None
        };
        out.push(PeExport {
            ordinal: ordinal_for(base, index)?,
            name: None,
            rva,
            forwarder,
        });
    }

    out.sort_by_key(|e| e.ordinal);
    Ok(out)
}

fn ordinal_for(base: u32, index: usize) -> Result<u32, PeError> {
    u32::try_from(index)
        .ok()
        .and_then(|i| base.checked_add(i))
        .ok_or(PeError::Invalid("export ordinal overflow"))
}
