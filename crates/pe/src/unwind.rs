//! x64 exception directory (`.pdata`): RUNTIME_FUNCTION records, UNWIND_INFO
//! headers, and chained-unwind root resolution.
//!
//! Mirrors the Python `NativeImage` in
//! `CarX-Modding/src/ApiResolver/discover_api_bindings.py`:
//!
//! * Records are keyed by begin RVA. Entries with a zero begin, `begin >= end`,
//!   or `end > SizeOfImage` are ignored, and the last valid duplicate wins.
//! * An entry with `UNW_FLAG_CHAININFO` stores a parent RUNTIME_FUNCTION after
//!   its unwind codes. The parent must exist and have the same end RVA.
//! * Roots are followed for at most [`MAX_CHAIN_DEPTH`] links. Cycles are
//!   detected and reported as errors.

use std::collections::BTreeMap;

use crate::error::PeError;
use crate::headers::{Arch, DIR_EXCEPTION};
use crate::read::Reader;
use crate::PeImage;

/// Size of one RUNTIME_FUNCTION record on x64.
const RUNTIME_FUNCTION_LEN: usize = 12;
/// Fixed part of UNWIND_INFO, before the unwind code array.
const UNWIND_HEADER_LEN: usize = 4;
/// Size of one UNWIND_CODE slot.
const UNWIND_CODE_LEN: usize = 2;

/// `UNW_FLAG_CHAININFO`: this entry is a secondary record chained to a parent.
pub const UNW_FLAG_CHAININFO: u8 = 0x4;
/// Maximum number of chain links followed from a function to its root.
pub const MAX_CHAIN_DEPTH: usize = 20;

/// One RUNTIME_FUNCTION record of the x64 exception directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    /// RVA of the UNWIND_INFO structure.
    pub unwind_rva: u32,
}

/// Fixed fields of an UNWIND_INFO structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnwindHeader {
    pub version: u8,
    /// The 5-bit flags field (`UNW_FLAG_*`).
    pub flags: u8,
    pub size_of_prolog: u8,
    pub count_of_codes: u8,
    pub frame_register: u8,
    pub frame_offset: u8,
}

impl UnwindHeader {
    /// True when the entry is chained to a parent RUNTIME_FUNCTION.
    pub fn has_chain_info(&self) -> bool {
        self.flags & UNW_FLAG_CHAININFO != 0
    }

    /// Bytes used by the unwind code array, padded to an even slot count.
    pub fn codes_len(&self) -> usize {
        usize::from(self.count_of_codes).div_ceil(2) * 2 * UNWIND_CODE_LEN
    }
}

/// Resolved unwind roots and the ranges that share each root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindIndex {
    /// Valid records, sorted by begin RVA and unique by begin.
    functions: Vec<RuntimeFunction>,
    /// Root of each entry of `functions`, in the same order.
    roots: Vec<u32>,
    /// Root -> `(begin, end)` ranges, sorted by begin.
    groups: BTreeMap<u32, Vec<(u32, u32)>>,
}

impl UnwindIndex {
    /// All valid runtime functions, sorted by begin RVA.
    pub fn functions(&self) -> &[RuntimeFunction] {
        &self.functions
    }

    /// Root of the function whose record is the last one that begins at or
    /// before `rva`, if `rva` lies inside that record. Matches the Python
    /// `function_root`, which only checks the nearest preceding record.
    pub fn root_of(&self, rva: u32) -> Option<u32> {
        let pos = self.functions.partition_point(|f| f.begin_rva <= rva);
        let i = pos.checked_sub(1)?;
        let f = self.functions.get(i)?;
        if rva < f.end_rva {
            self.roots.get(i).copied()
        } else {
            None
        }
    }

    /// `(begin, end)` ranges of every record whose chain resolves to `root`.
    /// Empty when `root` is not a root.
    pub fn ranges_of(&self, root: u32) -> &[(u32, u32)] {
        self.groups.get(&root).map_or(&[], Vec::as_slice)
    }

    /// All distinct roots, in ascending order.
    pub fn roots(&self) -> impl Iterator<Item = u32> + '_ {
        self.groups.keys().copied()
    }
}

impl UnwindHeader {
    fn parse(raw: &[u8]) -> Result<Self, PeError> {
        let r = Reader::new(raw);
        let b0 = r.u8(0)?;
        let b3 = r.u8(3)?;
        Ok(UnwindHeader {
            version: b0 & 0x7,
            flags: b0 >> 3,
            size_of_prolog: r.u8(1)?,
            count_of_codes: r.u8(2)?,
            frame_register: b3 & 0xF,
            frame_offset: b3 >> 4,
        })
    }
}

/// Parses the exception directory into sorted, unique runtime functions.
/// Returns an empty list for non-x64 images or when no directory is present.
pub(crate) fn parse_runtime_functions(image: &PeImage<'_>) -> Result<Vec<RuntimeFunction>, PeError> {
    let dir = image.data_directories[DIR_EXCEPTION];
    if image.arch != Arch::X64 || dir.rva == 0 || (dir.size as usize) < RUNTIME_FUNCTION_LEN {
        return Ok(Vec::new());
    }
    // A trailing partial record is ignored, as the Python reader did.
    let len = (dir.size as usize / RUNTIME_FUNCTION_LEN) * RUNTIME_FUNCTION_LEN;
    let raw = Reader::new(image.bytes_at_rva(dir.rva, len)?);
    let size_of_image = u64::from(image.size_of_image);
    let mut by_begin: BTreeMap<u32, RuntimeFunction> = BTreeMap::new();
    for at in (0..len).step_by(RUNTIME_FUNCTION_LEN) {
        let begin_rva = raw.u32(at)?;
        let end_rva = raw.u32(at + 4)?;
        let unwind_rva = raw.u32(at + 8)?;
        if begin_rva != 0 && begin_rva < end_rva && u64::from(end_rva) <= size_of_image {
            // Last valid entry wins, as the Python dict assignment did.
            by_begin.insert(begin_rva, RuntimeFunction { begin_rva, end_rva, unwind_rva });
        }
    }
    Ok(by_begin.into_values().collect())
}

impl<'a> PeImage<'a> {
    /// The runtime function that begins exactly at `begin_rva`.
    pub fn runtime_function(&self, begin_rva: u32) -> Option<&RuntimeFunction> {
        self.runtime_functions
            .binary_search_by_key(&begin_rva, |f| f.begin_rva)
            .ok()
            .and_then(|i| self.runtime_functions.get(i))
    }

    /// Reads the fixed UNWIND_INFO header at `unwind_rva`.
    pub fn unwind_header(&self, unwind_rva: u32) -> Result<UnwindHeader, PeError> {
        UnwindHeader::parse(self.bytes_at_rva(unwind_rva, UNWIND_HEADER_LEN)?)
    }

    /// Follows UNW_FLAG_CHAININFO links from the runtime function that begins
    /// at `begin_rva` and returns the begin RVA of the root.
    ///
    /// Follows at most [`MAX_CHAIN_DEPTH`] links. A function that is still
    /// chained after that many links is an error, as is a cycle, a missing
    /// parent, or a parent whose end RVA differs from the chain entry's.
    pub fn unwind_chain_root(&self, begin_rva: u32) -> Result<u32, PeError> {
        let mut current = begin_rva;
        let mut seen: Vec<u32> = Vec::new();
        loop {
            if seen.contains(&current) {
                return Err(PeError::Invalid("cyclic unwind chaining"));
            }
            seen.push(current);
            let f = *self
                .runtime_function(current)
                .ok_or(PeError::Invalid("chained unwind function has no runtime entry"))?;
            let header = self.unwind_header(f.unwind_rva)?;
            if !header.has_chain_info() {
                return Ok(current);
            }
            // `seen.len()` counts nodes; the chain has `seen.len() - 1` links so far.
            if seen.len() > MAX_CHAIN_DEPTH {
                return Err(PeError::Invalid("native unwind chaining exceeds its depth bound"));
            }
            let parent = self.chain_parent(&f, &header)?;
            match self.runtime_function(parent.begin_rva) {
                Some(p) if p.end_rva == parent.end_rva => {}
                _ => {
                    return Err(PeError::Invalid(
                        "unwind chaining does not match the runtime directory",
                    ));
                }
            }
            current = parent.begin_rva;
        }
    }

    /// Reads the chained RUNTIME_FUNCTION that follows the unwind codes of `f`.
    fn chain_parent(
        &self,
        f: &RuntimeFunction,
        header: &UnwindHeader,
    ) -> Result<RuntimeFunction, PeError> {
        let tail = u32::try_from(UNWIND_HEADER_LEN + header.codes_len())
            .map_err(|_| PeError::Invalid("unwind info size overflow"))?;
        let at = f
            .unwind_rva
            .checked_add(tail)
            .ok_or(PeError::Invalid("unwind chain entry overflow"))?;
        let raw = Reader::new(self.bytes_at_rva(at, RUNTIME_FUNCTION_LEN)?);
        Ok(RuntimeFunction {
            begin_rva: raw.u32(0)?,
            end_rva: raw.u32(4)?,
            unwind_rva: raw.u32(8)?,
        })
    }

    /// Resolves the chain root of every runtime function. Fails if any chain
    /// is invalid, as the Python `NativeImage` constructor did.
    pub fn unwind_index(&self) -> Result<UnwindIndex, PeError> {
        let functions = self.runtime_functions.clone();
        let mut roots = Vec::with_capacity(functions.len());
        let mut groups: BTreeMap<u32, Vec<(u32, u32)>> = BTreeMap::new();
        for f in &functions {
            let root = self.unwind_chain_root(f.begin_rva)?;
            roots.push(root);
            groups.entry(root).or_default().push((f.begin_rva, f.end_rva));
        }
        Ok(UnwindIndex { functions, roots, groups })
    }
}
