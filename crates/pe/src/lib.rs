//! Safe, read-only parser for PE/COFF images (x86 and x64 Windows binaries).
//!
//! The parser never writes to memory or other processes, uses no `unsafe`
//! and no external crates. Every read is bounds-checked; malformed input
//! yields a [`PeError`] rather than a panic.
//!
//! ```
//! let image = carx_pe::parse(&[]);
//! assert!(image.is_err());
//! ```

#![forbid(unsafe_code)]

mod error;
mod exports;
mod headers;
mod imports;
mod read;
mod unwind;

#[cfg(test)]
mod tests;

pub use error::PeError;
pub use exports::PeExport;
pub use headers::{
    Arch, DataDirectory, OptionalKind, SectionHeader, DIR_EXCEPTION, DIR_EXPORT, DIR_IMPORT,
    NUM_DATA_DIRS,
};
pub use imports::{ImportKind, PeImport};
pub use unwind::{
    RuntimeFunction, UnwindHeader, UnwindIndex, MAX_CHAIN_DEPTH, UNW_FLAG_CHAININFO,
};

/// A parsed PE image borrowing the input bytes.
#[derive(Debug, Clone)]
pub struct PeImage<'a> {
    data: &'a [u8],
    pub arch: Arch,
    pub kind: OptionalKind,
    pub machine: u16,
    pub timestamp: u32,
    pub characteristics: u16,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub data_directories: [DataDirectory; NUM_DATA_DIRS],
    pub sections: Vec<SectionHeader>,
    /// Exports sorted by ordinal. Empty if there is no export directory.
    pub exports: Vec<PeExport>,
    /// Imports in directory order. Empty if there is no import directory.
    pub imports: Vec<PeImport>,
    /// x64 exception directory entries (RUNTIME_FUNCTION), sorted by begin RVA,
    /// unique by begin RVA, and filtered as the Python reader did. Empty for x86.
    pub runtime_functions: Vec<RuntimeFunction>,
}

/// Parses a PE image from `bytes`. Read-only; never panics.
pub fn parse(bytes: &[u8]) -> Result<PeImage<'_>, PeError> {
    let mut image = headers::parse_headers(bytes)?;
    let exports = exports::parse(&image)?;
    let imports = imports::parse(&image)?;
    let runtime_functions = unwind::parse_runtime_functions(&image)?;
    image.exports = exports;
    image.imports = imports;
    image.runtime_functions = runtime_functions;
    Ok(image)
}

impl<'a> PeImage<'a> {
    /// Returns the contiguous file-backed run starting at `rva`:
    /// `(file offset, bytes available)`. `None` if the RVA is not backed.
    ///
    /// Section data beyond `SizeOfRawData` is zero-fill in memory and is
    /// reported as unbacked. RVAs below `SizeOfHeaders` that no section
    /// covers map identically to file offsets.
    fn backed_run(&self, rva: u32) -> Option<(usize, &'a [u8])> {
        let rva = u64::from(rva);
        for s in &self.sections {
            let va = u64::from(s.virtual_address);
            let span = u64::from(s.virtual_size.max(s.size_of_raw_data));
            if rva < va || rva - va >= span {
                continue;
            }
            let rel = usize::try_from(rva - va).ok()?;
            let raw = s.pointer_to_raw_data as usize;
            let raw_end = raw.checked_add(s.size_of_raw_data as usize)?.min(self.data.len());
            let start = raw.checked_add(rel)?;
            if start >= raw_end {
                return None;
            }
            return Some((start, self.data.get(start..raw_end)?));
        }
        if rva < u64::from(self.size_of_headers) {
            let start = usize::try_from(rva).ok()?;
            let end = (self.size_of_headers as usize).min(self.data.len());
            if start >= end {
                return None;
            }
            return Some((start, self.data.get(start..end)?));
        }
        None
    }

    /// Maps an RVA to a file offset, or `None` if the byte is not file-backed.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        self.backed_run(rva).map(|(offset, _)| offset)
    }

    /// Returns exactly `len` bytes at `rva`, all of which must be file-backed.
    pub fn bytes_at_rva(&self, rva: u32, len: usize) -> Result<&'a [u8], PeError> {
        let (_, run) = self.backed_run(rva).ok_or(PeError::RvaUnmapped(rva))?;
        run.get(..len).ok_or(PeError::RvaUnmapped(rva))
    }

    /// Returns up to `len` file-backed bytes at `rva`, truncated at the end of
    /// the backing run (like pefile's `get_data`). Errors only if `rva` itself
    /// is not file-backed. Use [`bytes_at_rva`](Self::bytes_at_rva) when the
    /// full length is required.
    pub fn get_data(&self, rva: u32, len: usize) -> Result<&'a [u8], PeError> {
        let (_, run) = self.backed_run(rva).ok_or(PeError::RvaUnmapped(rva))?;
        Ok(run.get(..len.min(run.len())).unwrap_or(run))
    }

    /// Reads a NUL-terminated string at `rva`. The terminator must lie
    /// within the same file-backed run. Invalid UTF-8 is replaced lossily.
    pub fn read_cstr_at_rva(&self, rva: u32) -> Result<String, PeError> {
        let (_, run) = self.backed_run(rva).ok_or(PeError::RvaUnmapped(rva))?;
        let end = run
            .iter()
            .position(|&b| b == 0)
            .ok_or(PeError::Invalid("unterminated string"))?;
        let text = run.get(..end).unwrap_or(&[]);
        Ok(String::from_utf8_lossy(text).into_owned())
    }

    /// Finds an export by exact (case-sensitive) name.
    pub fn find_export(&self, name: &str) -> Option<&PeExport> {
        self.exports
            .iter()
            .find(|e| e.name.as_deref() == Some(name))
    }

    /// Finds an export by biased ordinal.
    pub fn find_export_by_ordinal(&self, ordinal: u32) -> Option<&PeExport> {
        self.exports.iter().find(|e| e.ordinal == ordinal)
    }
}
