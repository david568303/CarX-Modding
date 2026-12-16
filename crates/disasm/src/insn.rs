//! Decoded-instruction data model and the [`InstructionSource`] seam.
//!
//! The analysis never decodes bytes. A caller implements [`InstructionSource`]
//! over a PE image (a PE reader plus an x86-64 decoder, neither of which exists
//! in this crate yet) or over fixtures, and the analysis reads decoded records.
//!
//! Field semantics follow the capstone records the Python code consumed:
//!
//! * `address` is absolute (image base included); `size` is the encoded length.
//! * Register names are lowercase capstone names (`rax`, `eax`, `r8d`, `rip`, ...).
//! * A memory operand whose `base` is `rip` is RIP-relative; its target is
//!   `address + size + disp`.
//! * `writes` lists the registers the instruction writes, as capstone reports them.

/// A memory operand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemRef {
    pub base: Option<String>,
    pub index: Option<String>,
    pub disp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperandKind {
    Reg(String),
    Imm(i64),
    Mem(MemRef),
    Other,
}

/// One operand. `size` is the access width in bytes (0 when unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operand {
    pub kind: OperandKind,
    pub size: u8,
}

impl Operand {
    pub fn reg(name: &str, size: u8) -> Self {
        Self { kind: OperandKind::Reg(name.to_ascii_lowercase()), size }
    }

    pub fn imm(value: i64, size: u8) -> Self {
        Self { kind: OperandKind::Imm(value), size }
    }

    pub fn mem(base: Option<&str>, index: Option<&str>, disp: i64, size: u8) -> Self {
        Self {
            kind: OperandKind::Mem(MemRef {
                base: base.map(str::to_ascii_lowercase),
                index: index.map(str::to_ascii_lowercase),
                disp,
            }),
            size,
        }
    }

    pub fn other() -> Self {
        Self { kind: OperandKind::Other, size: 0 }
    }

    /// Raw (capstone-spelled) register name, if this is a register operand.
    pub fn raw_reg(&self) -> Option<&str> {
        match &self.kind {
            OperandKind::Reg(name) => Some(name),
            _ => None,
        }
    }

    pub fn imm_value(&self) -> Option<i64> {
        match self.kind {
            OperandKind::Imm(v) => Some(v),
            _ => None,
        }
    }

    pub fn mem_ref(&self) -> Option<&MemRef> {
        match &self.kind {
            OperandKind::Mem(m) => Some(m),
            _ => None,
        }
    }

    /// 64-bit family of a register operand (see [`canonical_register`]).
    pub fn canonical_reg(&self) -> Option<String> {
        self.raw_reg().map(canonical_register)
    }

    /// True when this is exactly the register `name` (raw spelling).
    pub fn is_reg(&self, name: &str) -> bool {
        self.raw_reg() == Some(name)
    }

    /// True when this is a memory operand with the given base register.
    pub fn is_mem_base(&self, base: &str) -> bool {
        self.mem_ref().is_some_and(|m| m.base.as_deref() == Some(base))
    }

    pub fn is_imm(&self) -> bool {
        matches!(self.kind, OperandKind::Imm(_))
    }
}

/// One decoded instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub address: u64,
    pub size: u64,
    pub mnemonic: String,
    pub operands: Vec<Operand>,
    /// Capstone `CS_GRP_JUMP` membership (jmp and conditional jumps).
    pub is_jump: bool,
    /// Registers written, as capstone reports them.
    pub writes: Vec<String>,
}

impl Instruction {
    /// Build a record. `is_jump` is derived from the mnemonic (`j*`, `loop*`).
    pub fn new(address: u64, size: u64, mnemonic: &str, operands: Vec<Operand>) -> Self {
        let mnemonic = mnemonic.to_ascii_lowercase();
        let is_jump = mnemonic.starts_with('j') || mnemonic.starts_with("loop");
        Self { address, size, mnemonic, operands, is_jump, writes: Vec::new() }
    }

    pub fn with_writes(mut self, writes: &[&str]) -> Self {
        self.writes = writes.iter().map(|w| w.to_ascii_lowercase()).collect();
        self
    }

    pub fn op(&self, index: usize) -> Option<&Operand> {
        self.operands.get(index)
    }

    pub fn end(&self) -> u64 {
        self.address + self.size
    }

    pub fn is(&self, mnemonic: &str) -> bool {
        self.mnemonic == mnemonic
    }
}

/// Section facts, with `rva` and `size` as in the PE section table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionInfo {
    pub rva: u64,
    pub size: u64,
    pub executable: bool,
    pub writable: bool,
}

impl SectionInfo {
    pub fn contains(&self, rva: u64) -> bool {
        rva >= self.rva && rva - self.rva < self.size
    }
}

/// One named export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportEntry {
    pub name: Vec<u8>,
    pub rva: u64,
    pub forwarder: bool,
}

/// Export directory `(rva, size)` and its entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportTable {
    pub directory: (u64, u64),
    pub entries: Vec<ExportEntry>,
}

/// Source of decoded instructions and image facts. All RVAs are relative to
/// [`image_base`](InstructionSource::image_base).
///
/// This is the seam where a PE reader and an x86-64 decoder would plug in.
/// Neither is implemented in this crate.
pub trait InstructionSource {
    fn image_base(&self) -> u64;
    fn image_size(&self) -> u64;
    /// PE machine is AMD64.
    fn is_x64(&self) -> bool;
    /// PE `TimeDateStamp`.
    fn timestamp(&self) -> u32;
    /// All sections of the image.
    fn sections(&self) -> Vec<SectionInfo>;
    /// Decoded instructions for the code at `rva`, in address order. When `rva`
    /// is an unwind root, covers all of that function's unwind ranges.
    /// Otherwise decodes from `rva` until `ret`, `int3`, or `jmp`. Empty when
    /// nothing decodes there.
    fn decode_function(&self, rva: u64) -> Vec<Instruction>;
    /// Unwind root containing `rva`, if any.
    fn function_root(&self, rva: u64) -> Option<u64>;
    /// Unwind `(begin, end)` RVA ranges of the function rooted at `root`.
    fn function_ranges(&self, root: u64) -> Vec<(u64, u64)>;
    /// Up to `len` bytes at `rva`; shorter (or empty) near the image end.
    fn read_bytes(&self, rva: u64, len: usize) -> Vec<u8>;
    /// Import name bound to the IAT slot at `rva`, if any.
    fn import_name(&self, rva: u64) -> Option<String>;
    /// Export directory, or `None` when the image has none.
    fn export_table(&self) -> Option<ExportTable>;
}

/// Map a register name to its 64-bit family, matching the Python
/// `register_name`: `eax/ax/al/ah -> rax`, `esi -> rsi`, `r8d/r8w/r8b -> r8`.
/// Other names pass through unchanged.
pub fn canonical_register(name: &str) -> String {
    match name {
        "rax" | "eax" | "ax" | "al" | "ah" => "rax".to_string(),
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "rcx".to_string(),
        "rdx" | "edx" | "dx" | "dl" | "dh" => "rdx".to_string(),
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "rbx".to_string(),
        _ => {
            if let Some(rest) = name.strip_prefix('e') {
                if matches!(rest, "si" | "di" | "sp" | "bp") {
                    return format!("r{rest}");
                }
            }
            let bytes = name.as_bytes();
            if bytes.len() > 2 && bytes[0] == b'r' && bytes[1].is_ascii_digit() {
                return name.trim_end_matches(['d', 'w', 'b']).to_string();
            }
            name.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_register_families() {
        assert_eq!(canonical_register("eax"), "rax");
        assert_eq!(canonical_register("ah"), "rax");
        assert_eq!(canonical_register("dl"), "rdx");
        assert_eq!(canonical_register("esi"), "rsi");
        assert_eq!(canonical_register("r8d"), "r8");
        assert_eq!(canonical_register("r10w"), "r10");
        assert_eq!(canonical_register("r11b"), "r11");
        assert_eq!(canonical_register("rsi"), "rsi");
        assert_eq!(canonical_register("xmm0"), "xmm0");
    }

    #[test]
    fn jump_flag_and_writes_follow_mnemonic() {
        let j = Instruction::new(0, 2, "JNE", vec![]);
        assert!(j.is_jump);
        assert_eq!(j.mnemonic, "jne");
        let l = Instruction::new(0, 2, "loopne", vec![]);
        assert!(l.is_jump);
        let m = Instruction::new(0, 3, "mov", vec![]).with_writes(&["RDX"]);
        assert!(!m.is_jump);
        assert_eq!(m.writes, vec!["rdx".to_string()]);
    }
}
