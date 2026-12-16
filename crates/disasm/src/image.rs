//! Analysis view over an [`InstructionSource`]: RVA arithmetic, RIP-relative
//! targets, a per-address decode cache, and bounded string reads. This mirrors
//! the helper methods the Python `NativeImage` provided to the analysis.
//!
//! Two RVA conventions are used:
//! * `u64` helpers (`*_rva`, `rel_cell`) return `None` for targets below the
//!   image base. Discovery treats `None` as a failed match.
//! * `i64` helpers (`*_i`) keep the sign, as the Python code did, and the caller
//!   range-checks with [`Image::in_image_i`]. The semantic anchor code uses these.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use crate::insn::{ExportTable, Instruction, InstructionSource, Operand, SectionInfo};

pub struct Image<'a> {
    src: &'a dyn InstructionSource,
    sections: Vec<SectionInfo>,
    cache: RefCell<BTreeMap<u64, Rc<Vec<Instruction>>>>,
}

impl<'a> Image<'a> {
    pub fn new(src: &'a dyn InstructionSource) -> Self {
        Self { sections: src.sections(), src, cache: RefCell::new(BTreeMap::new()) }
    }

    pub fn base(&self) -> u64 {
        self.src.image_base()
    }

    pub fn size(&self) -> u64 {
        self.src.image_size()
    }

    pub fn is_x64(&self) -> bool {
        self.src.is_x64()
    }

    pub fn timestamp(&self) -> u32 {
        self.src.timestamp()
    }

    pub fn sections(&self) -> &[SectionInfo] {
        &self.sections
    }

    /// Section containing `rva`.
    pub fn section(&self, rva: u64) -> Option<SectionInfo> {
        self.sections.iter().copied().find(|s| s.contains(rva))
    }

    /// `absolute - base`, or `None` below the image base.
    pub fn to_rva(&self, absolute: u64) -> Option<u64> {
        absolute.checked_sub(self.base())
    }

    /// RVA read from an immediate operand interpreted as an absolute address.
    pub fn imm_rva(&self, op: &Operand) -> Option<u64> {
        let value = op.imm_value()?;
        u64::try_from(value).ok().and_then(|abs| self.to_rva(abs))
    }

    /// RVA targeted by a RIP-relative memory operand of `ins` (`end + disp - base`).
    pub fn rel_cell(&self, ins: &Instruction, op: &Operand) -> Option<u64> {
        let mem = op.mem_ref()?;
        if mem.base.as_deref() != Some("rip") {
            return None;
        }
        let target = ins.end().checked_add_signed(mem.disp)?;
        self.to_rva(target)
    }

    /// RVA of a direct `call imm` target.
    pub fn direct_call_target(&self, ins: &Instruction) -> Option<u64> {
        if ins.is("call") { self.imm_rva(ins.op(0)?) } else { None }
    }

    /// Aligned, writable image data (a pointer slot).
    pub fn writable_slot(&self, rva: u64) -> bool {
        rva % 8 == 0 && self.section(rva).is_some_and(|s| s.writable)
    }

    /// Non-empty NUL-terminated ASCII string at `rva`, at most 255 bytes.
    pub fn read_c_string(&self, rva: u64) -> Option<String> {
        if rva >= self.size() {
            return None;
        }
        let raw = self.src.read_bytes(rva, 256);
        let end = raw.iter().position(|&b| b == 0)?;
        if end == 0 || !raw[..end].is_ascii() {
            return None;
        }
        Some(String::from_utf8_lossy(&raw[..end]).into_owned())
    }

    pub fn read_bytes(&self, rva: u64, len: usize) -> Vec<u8> {
        self.src.read_bytes(rva, len)
    }

    pub fn function_root(&self, rva: u64) -> Option<u64> {
        self.src.function_root(rva)
    }

    /// Unwind root of `rva`, or `rva` itself when it has none.
    pub fn root_or_self(&self, rva: u64) -> u64 {
        self.function_root(rva).unwrap_or(rva)
    }

    pub fn function_ranges(&self, root: u64) -> Vec<(u64, u64)> {
        self.src.function_ranges(root)
    }

    /// Cached decode at `rva`.
    pub fn instructions(&self, rva: u64) -> Rc<Vec<Instruction>> {
        if let Some(hit) = self.cache.borrow().get(&rva) {
            return Rc::clone(hit);
        }
        let decoded = Rc::new(self.src.decode_function(rva));
        self.cache.borrow_mut().insert(rva, Rc::clone(&decoded));
        decoded
    }

    pub fn import_name(&self, rva: u64) -> Option<String> {
        self.src.import_name(rva)
    }

    pub fn export_table(&self) -> Option<ExportTable> {
        self.src.export_table()
    }

    // ---- signed (Python-faithful) helpers -------------------------------

    fn base_i(&self) -> Option<i64> {
        i64::try_from(self.base()).ok()
    }

    /// `imm - base` (signed).
    pub fn imm_i(&self, op: &Operand) -> Option<i64> {
        op.imm_value()?.checked_sub(self.base_i()?)
    }

    /// `end + disp - base` for a RIP-relative operand (signed).
    pub fn cell_i(&self, ins: &Instruction, op: &Operand) -> Option<i64> {
        let mem = op.mem_ref()?;
        if mem.base.as_deref() != Some("rip") {
            return None;
        }
        let target = i64::try_from(ins.end()).ok()?.checked_add(mem.disp)?;
        target.checked_sub(self.base_i()?)
    }

    /// Signed direct `call imm` target (`imm - base`).
    pub fn direct_call_i(&self, ins: &Instruction) -> Option<i64> {
        if ins.is("call") { self.imm_i(ins.op(0)?) } else { None }
    }

    /// True when `rva` (signed) names a byte of the image.
    pub fn in_image_i(&self, rva: i64) -> bool {
        rva >= 0 && (rva as u64) < self.size()
    }

    /// Section containing a signed RVA.
    pub fn section_i(&self, rva: i64) -> Option<SectionInfo> {
        if rva < 0 { None } else { self.section(rva as u64) }
    }

    /// Writable pointer slot at a signed RVA.
    pub fn writable_i(&self, rva: i64) -> bool {
        rva >= 0 && self.writable_slot(rva as u64)
    }
}
