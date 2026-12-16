//! Port of `native_api_image.c`: the loaded PE image view, `.pdata` roots and
//! chains, imports, and function disassembly into `NativeBody` records.
//!
//! The C code reads the mapped module through `image->base + rva`. Here every
//! read goes through [`ImageView::bytes`], and only for spans the C code reads
//! too: the headers inside the first `VirtualQuery` region, and ranges that
//! `native_range` approved (inside SizeOfImage, inside a readable,
//! non-discardable section). Capstone is replaced by
//! [`carx_disasm::capstone::disasm_iter`], which reports the same fields.

use carx_disasm::capstone::{disasm_iter, CsOpKind, CsOperand, InsnId};

/// `IMAGE_SCN_MEM_EXECUTE`.
pub const SCN_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_MEM_READ`.
pub const SCN_READ: u32 = 0x4000_0000;
/// `IMAGE_SCN_MEM_WRITE`.
pub const SCN_WRITE: u32 = 0x8000_0000;
/// `IMAGE_SCN_MEM_DISCARDABLE`.
pub const SCN_DISCARDABLE: u32 = 0x0200_0000;

/// Read access to a loaded module, at RVAs from its base.
pub trait ImageView {
    /// The base address (`HMODULE`).
    fn base(&self) -> usize;
    /// `RegionSize` of the first `VirtualQuery` region at the base, or
    /// `None` when `VirtualQuery` fails or the region is not the committed
    /// image allocation (`AllocationBase == module`, `MEM_IMAGE`,
    /// `MEM_COMMIT`).
    fn header_region(&self) -> Option<usize>;
    /// The bytes `[rva, rva + len)`. Called only for spans the C code reads.
    fn bytes(&self, rva: u32, len: usize) -> &[u8];
    /// `GetProcAddress(base, name)` as an address (0 for NULL).
    fn proc_address(&self, name: &[u8]) -> usize;
}

#[derive(Clone, Copy, Debug)]
pub struct Section {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct RuntimeFunction {
    pub begin: u32,
    pub end: u32,
    pub unwind_data: u32,
}

/// `NativeImage`.
pub struct NativeImage<'a> {
    pub view: &'a dyn ImageView,
    /// `SizeOfImage`.
    pub size: u32,
    pub timestamp: u32,
    pub sections: Vec<Section>,
    /// `OptionalHeader.DataDirectory` as `(VirtualAddress, Size)`.
    pub directories: [(u32, u32); 16],
    pub unwind: Vec<RuntimeFunction>,
    /// Indices plus one, reserving zero for no root or successor.
    pub roots: Vec<u32>,
    pub first: Vec<u32>,
    pub next: Vec<u32>,
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}

const DOS_HEADER: usize = 64;
const NT_HEADERS64: usize = 264;
const OPTIONAL_HEADER64: u16 = 240;
const SECTION_HEADER: usize = 40;
const RUNTIME_FUNCTION: u32 = 12;
const IMPORT_DESCRIPTOR: u32 = 20;
/// `UNW_FLAG_CHAININFO << 3`, the flag bit in the first unwind-info byte.
const CHAININFO_BIT: u8 = 0x04 << 3;

impl<'a> NativeImage<'a> {
    /// `native_image_open`. `None` where the C returns FALSE.
    pub fn open(view: &'a dyn ImageView) -> Option<NativeImage<'a>> {
        let region = view.header_region()?;
        if region < DOS_HEADER {
            return None;
        }
        let dos = view.bytes(0, DOS_HEADER);
        let e_lfanew = le32(dos, 0x3C) as i32;
        if le16(dos, 0) != 0x5A4D || e_lfanew <= 0 || e_lfanew as usize > region || NT_HEADERS64 > region - e_lfanew as usize
        {
            return None;
        }
        let nt_off = e_lfanew as u32;
        let nt = view.bytes(nt_off, NT_HEADERS64);
        let machine = le16(nt, 4);
        let sections_count = le16(nt, 6);
        let optional_size = le16(nt, 20);
        let opt = 24;
        let magic = le16(nt, opt);
        let rva_count = le32(nt, opt + 108);
        let size = le32(nt, opt + 56);
        if le32(nt, 0) != 0x0000_4550
            || machine != 0x8664
            || optional_size != OPTIONAL_HEADER64
            || magic != 0x20B
            || rva_count < 16
            || size == 0
            || sections_count == 0
            || sections_count > 96
        {
            return None;
        }
        let mut directories = [(0u32, 0u32); 16];
        for (i, d) in directories.iter_mut().enumerate() {
            *d = (le32(nt, opt + 112 + 8 * i), le32(nt, opt + 116 + 8 * i));
        }
        let section_offset = nt_off as usize + NT_HEADERS64;
        if usize::from(sections_count) * SECTION_HEADER > region - section_offset {
            return None;
        }
        let table = view.bytes(section_offset as u32, usize::from(sections_count) * SECTION_HEADER);
        let sections = (0..usize::from(sections_count))
            .map(|i| {
                let s = i * SECTION_HEADER;
                Section {
                    virtual_size: le32(table, s + 8),
                    virtual_address: le32(table, s + 12),
                    raw_size: le32(table, s + 16),
                    characteristics: le32(table, s + 36),
                }
            })
            .collect();
        let mut image = NativeImage {
            view,
            size,
            timestamp: le32(nt, 8),
            sections,
            directories,
            unwind: Vec::new(),
            roots: Vec::new(),
            first: Vec::new(),
            next: Vec::new(),
        };
        let (dir_rva, dir_size) = image.directories[3];
        if dir_rva == 0 || dir_size % RUNTIME_FUNCTION != 0 {
            return None;
        }
        let raw = image.range(dir_rva, dir_size as usize)?;
        let count = (dir_size / RUNTIME_FUNCTION) as usize;
        if count == 0 {
            return None;
        }
        image.unwind = (0..count)
            .map(|i| RuntimeFunction {
                begin: le32(raw, 12 * i),
                end: le32(raw, 12 * i + 4),
                unwind_data: le32(raw, 12 * i + 8),
            })
            .collect();
        for i in 0..count {
            let r = image.unwind[i];
            if r.begin == 0 || r.end <= r.begin || r.end > image.size || (i > 0 && r.begin < image.unwind[i - 1].end) {
                return None;
            }
        }
        image.roots = vec![0; count];
        image.first = vec![0; count];
        image.next = vec![0; count];
        let mut last = vec![0u32; count];
        for i in 1..=count as u32 {
            let root = image.function_root(i);
            if root == 0 {
                return None;
            }
            image.roots[i as usize - 1] = root;
            let r = root as usize - 1;
            if last[r] != 0 {
                image.next[last[r] as usize - 1] = i;
            } else {
                image.first[r] = i;
            }
            last[r] = i;
        }
        Some(image)
    }

    /// `native_section`: the first section containing `[rva, rva + length)`
    /// by `max(VirtualSize, SizeOfRawData)`.
    pub fn section(&self, rva: u32, length: usize) -> Option<&Section> {
        if rva >= self.size || length > (self.size - rva) as usize {
            return None;
        }
        self.sections.iter().find(|s| {
            let size = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address {
                let offset = rva - s.virtual_address;
                offset < size && length <= (size - offset) as usize
            } else {
                false
            }
        })
    }

    /// `native_range`: the bytes when they lie in a readable, non-discardable
    /// section.
    pub fn range(&self, rva: u32, length: usize) -> Option<&'a [u8]> {
        let s = self.section(rva, length)?;
        if s.characteristics & SCN_READ == 0 || s.characteristics & SCN_DISCARDABLE != 0 {
            return None;
        }
        Some(self.view.bytes(rva, length))
    }

    /// `native_writable_slot`.
    pub fn writable_slot(&self, rva: u32) -> bool {
        let section = self.section(rva, 8);
        rva != 0 && rva % 8 == 0 && section.is_some_and(|s| s.characteristics & SCN_WRITE != 0)
    }

    /// `native_function_index`: the `.pdata` interval index plus one.
    pub fn function_index(&self, rva: u32) -> u32 {
        let (mut left, mut right) = (0usize, self.unwind.len());
        while left < right {
            let middle = left + (right - left) / 2;
            if self.unwind[middle].begin <= rva {
                left = middle + 1;
            } else {
                right = middle;
            }
        }
        if left > 0 && rva < self.unwind[left - 1].end {
            left as u32
        } else {
            0
        }
    }

    /// `function_root`.
    fn function_root(&self, mut index: u32) -> u32 {
        for _ in 0..32 {
            let cached = self.roots[index as usize - 1];
            if cached != 0 {
                return cached;
            }
            let record = self.unwind[index as usize - 1];
            let Some(info) = self.range(record.unwind_data, 4) else { return 0 };
            if info[0] & CHAININFO_BIT == 0 {
                return index;
            }
            let tail = record.unwind_data.wrapping_add(4).wrapping_add(((u32::from(info[2]) + 1) / 2) * 4);
            let Some(parent) = self.range(tail, 12) else { return 0 };
            let (begin, end) = (le32(parent, 0), le32(parent, 4));
            index = self.function_index(begin);
            if index == 0 || self.unwind[index as usize - 1].begin != begin || self.unwind[index as usize - 1].end != end {
                return 0;
            }
        }
        0
    }

    /// `native_has_import`: the IAT slot at `iat_rva` is bound by name to
    /// `name`.
    pub fn has_import(&self, iat_rva: u32, name: &[u8]) -> bool {
        let (dir_rva, dir_size) = self.directories[1];
        let Some(entries) = self.range(dir_rva, dir_size as usize) else { return false };
        for i in 0..(dir_size / IMPORT_DESCRIPTOR) as usize {
            let e = 20 * i;
            let original_first_thunk = le32(entries, e);
            let entry_name = le32(entries, e + 12);
            let first_thunk = le32(entries, e + 16);
            if entry_name == 0 {
                break;
            }
            if original_first_thunk == 0 || original_first_thunk >= self.size || first_thunk == 0 || iat_rva < first_thunk {
                continue;
            }
            let offset = iat_rva - first_thunk;
            if offset % 8 != 0 || offset >= self.size - original_first_thunk {
                continue;
            }
            let Some(names) = self.range(original_first_thunk, offset as usize + 8) else { continue };
            let wanted = (offset / 8) as usize;
            let mut index = 0usize;
            while index < wanted && le64(names, 8 * index) != 0 {
                index += 1;
            }
            let value = le64(names, 8 * index);
            if index != wanted || value == 0 || value & (1 << 63) != 0 || value > u64::from(u32::MAX) - 2 {
                continue;
            }
            let length = name.len() + 1;
            if let Some(import_name) = self.range(value as u32 + 2, length) {
                if &import_name[..name.len()] == name && import_name[name.len()] == 0 {
                    return true;
                }
            }
        }
        false
    }
}

/// `cs_x86_op` as copied into `NativeInstruction` (unused slots are zero:
/// type invalid, register invalid, which is `""` here).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Op {
    pub kind: OpType,
    pub reg: &'static str,
    pub imm: i64,
    pub base: &'static str,
    pub index: &'static str,
    pub disp: i64,
    pub size: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OpType {
    #[default]
    Invalid,
    Reg,
    Imm,
    Mem,
}

impl Op {
    fn from_cs(o: &CsOperand) -> Op {
        let mut op = Op { size: o.size, ..Op::default() };
        match &o.kind {
            CsOpKind::Reg(r) => {
                op.kind = OpType::Reg;
                op.reg = r;
            }
            CsOpKind::Imm(v) => {
                op.kind = OpType::Imm;
                op.imm = *v;
            }
            CsOpKind::Mem(m) => {
                op.kind = OpType::Mem;
                op.base = m.base.unwrap_or("");
                op.index = m.index.unwrap_or("");
                op.disp = m.disp;
            }
        }
        op
    }
}

/// `NativeInstruction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeInstruction {
    pub id: InsnId,
    pub rva: u32,
    pub size: u8,
    pub operand_count: u8,
    pub jump: bool,
    pub writes_rdx: bool,
    pub operands: [Op; 3],
}

/// `NativeBody`.
#[derive(Clone, Debug, Default)]
pub struct NativeBody {
    pub instructions: Vec<NativeInstruction>,
    /// Allocation size of the C buffer (grows 32, 64, ...; at most 65536).
    capacity: usize,
    pub rva: u32,
}

impl NativeBody {
    pub fn count(&self) -> usize {
        self.instructions.len()
    }

    /// `native_body_close`.
    pub fn close(&mut self) {
        *self = NativeBody::default();
    }
}

/// `append_range`.
fn append_range(image: &NativeImage, body: &mut NativeBody, begin: u32, end: u32, leaf: bool) -> bool {
    let remaining = end.wrapping_sub(begin) as usize;
    let Some(code) = image.range(begin, remaining) else { return false };
    let mut offset = 0usize;
    while let Some(decoded) = disasm_iter(&code[offset..], u64::from(begin) + offset as u64) {
        offset += usize::from(decoded.size);
        if matches!(decoded.id, InsnId::Nop | InsnId::Endbr64 | InsnId::Int3) {
            if leaf && decoded.id == InsnId::Int3 {
                break;
            }
            continue;
        }
        if body.instructions.len() == body.capacity {
            let capacity = if body.capacity != 0 { body.capacity * 2 } else { 32 };
            // Reject implausibly large candidate functions without using unbounded memory.
            if capacity > 65536 {
                return false;
            }
            body.capacity = capacity;
            body.instructions.reserve(capacity - body.instructions.len());
        }
        let count = decoded.operands.len().min(3);
        let mut operands = [Op::default(); 3];
        for (slot, o) in operands.iter_mut().zip(decoded.operands.iter()) {
            *slot = Op::from_cs(o);
        }
        let ins = NativeInstruction {
            id: decoded.id,
            rva: decoded.address as u32,
            size: decoded.size,
            operand_count: count as u8,
            jump: decoded.groups.jump,
            writes_rdx: decoded.writes_rdx(),
            operands,
        };
        body.instructions.push(ins);
        if leaf && matches!(ins.id, InsnId::Ret | InsnId::Jmp) {
            break;
        }
    }
    true
}

/// `native_disassemble`.
pub fn disassemble(image: &NativeImage, rva: u32, body: &mut NativeBody) -> bool {
    let mut index = image.function_index(rva);
    if index != 0 {
        index = image.roots[index as usize - 1];
        body.rva = image.unwind[index as usize - 1].begin;
        index = image.first[index as usize - 1];
        while index != 0 {
            let entry = image.unwind[index as usize - 1];
            if !append_range(image, body, entry.begin, entry.end, false) {
                return false;
            }
            index = image.next[index as usize - 1];
        }
        return body.count() > 0;
    }
    let Some(section) = image.section(rva, 1) else { return false };
    if section.characteristics & SCN_EXECUTE == 0 {
        return false;
    }
    let section_size = section.virtual_size.max(section.raw_size);
    let remaining = section_size - (rva - section.virtual_address);
    body.rva = rva;
    append_range(image, body, rva, rva + remaining.min(256), true) && body.count() > 0
}

/// `native_rip_target`.
pub fn rip_target(instruction: &NativeInstruction, operand: usize) -> u32 {
    if operand >= usize::from(instruction.operand_count) {
        return 0;
    }
    let op = &instruction.operands[operand];
    if op.kind != OpType::Mem || op.base != "rip" || !op.index.is_empty() {
        return 0;
    }
    let target = i64::from(instruction.rva) + i64::from(instruction.size) + op.disp;
    if target > 0 && target <= i64::from(u32::MAX) {
        target as u32
    } else {
        0
    }
}

/// `native_direct_target`.
pub fn direct_target(instruction: &NativeInstruction) -> u32 {
    if !matches!(instruction.id, InsnId::Call | InsnId::Jmp)
        || instruction.operand_count == 0
        || instruction.operands[0].kind != OpType::Imm
    {
        return 0;
    }
    let target = instruction.operands[0].imm;
    if target > 0 && target <= i64::from(u32::MAX) {
        target as u32
    } else {
        0
    }
}
