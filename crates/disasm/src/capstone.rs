//! Capstone 5.0.9 detail view over the [`crate::x86`] decoder.
//!
//! The shipped C loader (`native_api_image.c`, `native_api_discovery.c`,
//! `native_api_semantics.c`) decodes with Capstone 5.0.9 in 64-bit mode with
//! `CS_OPT_DETAIL` on, through `cs_disasm_iter`. It reads these fields of each
//! instruction:
//!
//! * `id`, compared with `X86_INS_CALL`, `JMP`, `LEA`, `MOV`, `MOVZX`,
//!   `MOVSX`, `MOVSXD`, `RET`, `TEST`, `NOP`, `ENDBR64`, `INT3`, `SHR`, `SAR`,
//!   `AND`, `CMP`, `SETE`, `INC`, `DEC`, `SUB` and `XOR`;
//! * `address` and `size`;
//! * `detail->x86.op_count` and the first three `cs_x86_op` records (type,
//!   register, immediate, memory base/index/displacement, access size);
//! * `detail->groups` (only `CS_GRP_JUMP`);
//! * `detail->regs_write` (only `X86_REG_RDX` and `X86_REG_EDX`) and the
//!   `CS_AC_WRITE` access bit of every register operand (only the RDX
//!   family: `rdx`, `edx`, `dx`, `dl`, `dh`).
//!
//! [`disasm_iter`] returns those fields with the values Capstone 5.0.9 reports,
//! and `None` where `cs_disasm_iter` fails. Ids outside the list above are
//! [`InsnId::Other`]; the C code never distinguishes them. Operand details are
//! Capstone's for every instruction whose id is in the list; for the other
//! ids only the register-write access bits are kept exact, because the C code
//! reads nothing else of them.
//!
//! The Capstone behaviour reproduced here was taken from Capstone 5.0.x
//! output (the `tests` module lists the byte sequences and Capstone's
//! results). Notable Capstone rules:
//!
//! * Immediates of the ALU, `mov` and `test` forms are reported at the
//!   destination width: masked to 8, 16 or 32 bits (so `and eax, -16` is
//!   `0xfffffff0`), sign-extended at 64 bits.
//! * Shift counts are 1-byte immediates; the shift-by-one forms (`D0`/`D1`)
//!   get an explicit immediate `1` at the destination width.
//! * Direct `call`/`jmp`/`jcc` targets are immediates holding the absolute
//!   target (`address + size + rel`), size 8 (4 with a `66` or `REX.W`).
//! * `FF /3` and `FF /5` are `X86_INS_CALL` and `X86_INS_JMP`.
//! * `CS_GRP_JUMP` covers `jmp`, `jcc`, `jrcxz`/`jecxz` and `xbegin`, but not
//!   `loop`, `loope` or `loopne`.
//! * `regs_write` lists implicit writes only, with Capstone's names (for
//!   example `cdq` writes `eax` and `edx`; `cwd` writes `ax` and `dx`).

use crate::x86::{self, Class, Insn, OperandKind};

/// `cs_ac_type`: operand read.
pub const CS_AC_READ: u8 = 1;
/// `cs_ac_type`: operand written.
pub const CS_AC_WRITE: u8 = 2;

/// Capstone instruction ids the C loader compares against. Every other id is
/// [`InsnId::Other`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsnId {
    Call,
    Jmp,
    Lea,
    Mov,
    Movabs,
    Movzx,
    Movsx,
    Movsxd,
    Ret,
    Test,
    Nop,
    Endbr64,
    Int3,
    Shr,
    Sar,
    And,
    Cmp,
    Sete,
    Inc,
    Dec,
    Sub,
    Xor,
    Other,
}

impl InsnId {
    /// Capstone's instruction name (`cs_insn_name`), or `"other"`.
    pub fn name(self) -> &'static str {
        match self {
            InsnId::Call => "call",
            InsnId::Jmp => "jmp",
            InsnId::Lea => "lea",
            InsnId::Mov => "mov",
            InsnId::Movabs => "movabs",
            InsnId::Movzx => "movzx",
            InsnId::Movsx => "movsx",
            InsnId::Movsxd => "movsxd",
            InsnId::Ret => "ret",
            InsnId::Test => "test",
            InsnId::Nop => "nop",
            InsnId::Endbr64 => "endbr64",
            InsnId::Int3 => "int3",
            InsnId::Shr => "shr",
            InsnId::Sar => "sar",
            InsnId::And => "and",
            InsnId::Cmp => "cmp",
            InsnId::Sete => "sete",
            InsnId::Inc => "inc",
            InsnId::Dec => "dec",
            InsnId::Sub => "sub",
            InsnId::Xor => "xor",
            InsnId::Other => "other",
        }
    }

    fn from_mnemonic(m: &str) -> InsnId {
        match m {
            "call" => InsnId::Call,
            "jmp" => InsnId::Jmp,
            "lea" => InsnId::Lea,
            "mov" => InsnId::Mov,
            "movabs" => InsnId::Movabs,
            "movzx" => InsnId::Movzx,
            "movsx" => InsnId::Movsx,
            "movsxd" => InsnId::Movsxd,
            "ret" => InsnId::Ret,
            "test" => InsnId::Test,
            "nop" => InsnId::Nop,
            "endbr64" => InsnId::Endbr64,
            "int3" => InsnId::Int3,
            "shr" => InsnId::Shr,
            "sar" => InsnId::Sar,
            "and" => InsnId::And,
            "cmp" => InsnId::Cmp,
            "setz" | "sete" => InsnId::Sete,
            "inc" => InsnId::Inc,
            "dec" => InsnId::Dec,
            "sub" => InsnId::Sub,
            "xor" => InsnId::Xor,
            _ => InsnId::Other,
        }
    }
}

/// `x86_op_mem`. Register names are Capstone's (`rip`, `eip`, `rax`, ...).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsMem {
    pub segment: Option<&'static str>,
    pub base: Option<&'static str>,
    pub index: Option<&'static str>,
    pub scale: u8,
    pub disp: i64,
}

/// `cs_x86_op` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CsOpKind {
    Reg(&'static str),
    Imm(i64),
    Mem(CsMem),
}

/// `cs_x86_op`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsOperand {
    pub kind: CsOpKind,
    /// `size`: access width in bytes.
    pub size: u8,
    /// `access`: [`CS_AC_READ`] | [`CS_AC_WRITE`].
    pub access: u8,
}

impl CsOperand {
    /// Register name for an `X86_OP_REG` operand.
    pub fn reg(&self) -> Option<&'static str> {
        match self.kind {
            CsOpKind::Reg(r) => Some(r),
            _ => None,
        }
    }

    /// Value of an `X86_OP_IMM` operand.
    pub fn imm(&self) -> Option<i64> {
        match self.kind {
            CsOpKind::Imm(v) => Some(v),
            _ => None,
        }
    }

    /// The `x86_op_mem` of an `X86_OP_MEM` operand.
    pub fn mem(&self) -> Option<&CsMem> {
        match &self.kind {
            CsOpKind::Mem(m) => Some(m),
            _ => None,
        }
    }
}

/// Capstone instruction groups the analysis can observe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Groups {
    /// `CS_GRP_JUMP`.
    pub jump: bool,
    /// `CS_GRP_CALL`.
    pub call: bool,
    /// `CS_GRP_RET`.
    pub ret: bool,
}

/// One decoded instruction with Capstone's detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsInsn {
    pub id: InsnId,
    pub address: u64,
    pub size: u8,
    /// All operands (`op_count` of them).
    pub operands: Vec<CsOperand>,
    pub groups: Groups,
    /// `regs_write`: implicit register writes, Capstone names.
    pub regs_write: Vec<&'static str>,
}

impl CsInsn {
    /// The `writes_rdx` rule of `append_range` in `native_api_image.c`: an
    /// implicit write of `rdx`/`edx`, or a register operand of the RDX family
    /// (`rdx`, `edx`, `dx`, `dl`, `dh`) with `CS_AC_WRITE`.
    pub fn writes_rdx(&self) -> bool {
        self.regs_write.iter().any(|r| matches!(*r, "rdx" | "edx"))
            || self.operands.iter().any(|o| {
                o.access & CS_AC_WRITE != 0 && matches!(o.reg(), Some("rdx" | "edx" | "dx" | "dl" | "dh"))
            })
    }
}

/// Decodes the instruction at the start of `code`, located at `address`, as
/// `cs_disasm_iter` does. `None` where Capstone reports no instruction.
pub fn disasm_iter(code: &[u8], address: u64) -> Option<CsInsn> {
    let insn = x86::decode(code, address).ok()?;
    let raw = &code[..insn.len];
    let facts = raw_facts(raw, insn.prefix_len);
    if !capstone_accepts(code, &facts) {
        return None;
    }
    let mut out = convert(&insn, raw);
    // 0F 1E with a register ModRM: Capstone accepts only F3 0F 1E FA/FB
    // (endbr64/endbr32) and F3 0F 1E /1 (rdsspd/rdsspq, no access recorded).
    if facts.opcode().starts_with(&[0x0F, 0x1E]) {
        let m = facts.modrm()?;
        if m >> 6 == 3 {
            let f3 = raw[..insn.prefix_len].contains(&0xF3);
            if !f3 {
                return None;
            }
            if m != 0xFA && m != 0xFB {
                if (m >> 3) & 7 != 1 {
                    return None;
                }
                let n = usize::from((m & 7) | ((facts.rex & 1) << 3));
                let name = if facts.rex_w() { R64[n] } else { R32[n] };
                out.id = InsnId::Other;
                out.operands = vec![CsOperand { kind: CsOpKind::Reg(name), size: if facts.rex_w() { 8 } else { 4 }, access: 0 }];
            }
        }
    }
    Some(out)
}

/// Applies the generated Capstone acceptance table (`capstone_valid`) to a
/// legacy-map instruction.
fn capstone_accepts(code: &[u8], facts: &Raw) -> bool {
    let op = facts.opcode();
    let locked = facts.bytes[..facts.prefix_len].contains(&0xF0);
    let (map, opcode, at) = match op {
        [0x0F, 0x0F, ..] if locked => return false,
        // 3DNow!: the suffix list is the decoder's; Capstone also rejects it
        // under prefix classes 16 and 17 (66 F2 / 66 F3 with 67, no REX.W).
        [0x0F, 0x0F, ..] => return !matches!(facts.class(), 16 | 17),
        // XOP: validated by the decoder's table.
        [0x8F, m, ..] if (m >> 3) & 7 != 0 => return true,
        [0x0F, 0x38, o, ..] => (2u8, *o, 3usize),
        [0x0F, 0x3A, o, ..] => (3, *o, 3),
        [0x0F, o, ..] => (1, *o, 2),
        [0xC4 | 0xC5 | 0x62, ..] => return true,
        [o, ..] => (0, *o, 1),
        [] => return true,
    };
    let modrm = code.get(facts.prefix_len + at).copied().unwrap_or(0);
    if locked {
        // An F2/F3 before the F0 does not select a mandatory-prefix class
        // (Capstone treats it as xacquire/xrelease); one after it does.
        let prefixes = &facts.bytes[..facts.prefix_len];
        let lock_at = prefixes.iter().position(|&b| b == 0xF0).unwrap_or(0);
        let rep_after = prefixes[lock_at..].iter().any(|&b| matches!(b, 0xF2 | 0xF3));
        let mut class = facts.class();
        if !rep_after && class % 6 >= 2 {
            class = class - class % 6 + if facts.opsize { 1 } else { 0 };
        }
        return crate::capstone_valid::accepts_locked(map, opcode, class, modrm);
    }
    crate::capstone_valid::accepts(map, opcode, facts.class(), modrm)
}

/// Offset of the ModRM byte within the opcode bytes of a legacy instruction.
fn modrm_offset(op: &[u8]) -> usize {
    match op {
        [0x0F, 0x38 | 0x3A, ..] => 3,
        [0x0F, ..] => 2,
        _ => 1,
    }
}

/// Prefix facts recovered from the raw bytes.
struct Raw<'a> {
    bytes: &'a [u8],
    prefix_len: usize,
    rex: u8,
    opsize: bool,
}

impl Raw<'_> {
    fn rex_w(&self) -> bool {
        self.rex & 8 != 0
    }

    /// Prefix class of the `capstone_valid` tables.
    fn class(&self) -> u32 {
        let prefixes = &self.bytes[..self.prefix_len];
        let rep = prefixes.iter().rev().find(|b| matches!(b, 0xF2 | 0xF3)).copied();
        let mandatory = match (self.opsize, rep) {
            (false, None) => 0,
            (true, None) => 1,
            (false, Some(0xF2)) => 2,
            (false, _) => 3,
            (true, Some(0xF2)) => 4,
            (true, _) => 5,
        };
        mandatory + 6 * u32::from(self.rex_w()) + 12 * u32::from(prefixes.contains(&0x67))
    }

    /// Opcode bytes after the prefixes.
    fn opcode(&self) -> &[u8] {
        &self.bytes[self.prefix_len..]
    }

    fn modrm(&self) -> Option<u8> {
        let o = self.opcode();
        match o.first() {
            Some(0x0F) => match o.get(1) {
                Some(0x38 | 0x3A) => o.get(3).copied(),
                _ => o.get(2).copied(),
            },
            _ => o.get(1).copied(),
        }
    }
}

fn raw_facts(bytes: &[u8], prefix_len: usize) -> Raw<'_> {
    let prefixes = &bytes[..prefix_len];
    let rex = match prefixes.last() {
        Some(&b) if (0x40..=0x4F).contains(&b) => b,
        _ => 0,
    };
    Raw { bytes, prefix_len, rex, opsize: prefixes.contains(&0x66) }
}

fn mask(v: i64, width: u8) -> i64 {
    match width {
        1 => v & 0xFF,
        2 => v & 0xFFFF,
        4 => v & 0xFFFF_FFFF,
        _ => v,
    }
}

fn access_bits(a: x86::Access) -> u8 {
    (if a.read { CS_AC_READ } else { 0 }) | (if a.write { CS_AC_WRITE } else { 0 })
}

fn convert(insn: &Insn, bytes: &[u8]) -> CsInsn {
    let raw = raw_facts(bytes, insn.prefix_len);
    let op = raw.opcode();
    let first = op.first().copied().unwrap_or(0);
    let modrm = raw.modrm();
    let reg3 = modrm.map(|m| (m >> 3) & 7);

    let mut id = InsnId::from_mnemonic(insn.mnemonic);
    let mut far_jump = false;
    // FF /3 (call far) and FF /5 (jmp far) are X86_INS_CALL / X86_INS_JMP
    // without 66 or REX.W (with them Capstone names lcall/ljmp; the jmp form
    // stays in CS_GRP_JUMP).
    if first == 0xFF && matches!(reg3, Some(3 | 5)) {
        far_jump = reg3 == Some(5);
        id = if raw.opsize || raw.rex_w() {
            InsnId::Other
        } else if reg3 == Some(3) {
            InsnId::Call
        } else {
            InsnId::Jmp
        };
    }
    // Hint-NOP space: Capstone's own split between nop and prefetch/MPX/CET.
    if let [0x0F, o @ (0x0D | 0x18..=0x1F), m, ..] = op {
        if insn.mnemonic == "nop" || id == InsnId::Other {
            id = if crate::capstone_valid::is_nop(*o, raw.class(), *m) { InsnId::Nop } else { InsnId::Other };
        }
    }

    let mut operands: Vec<CsOperand> = insn.operands.iter().map(|o| operand(o)).collect();
    let mut regs_write: Vec<&'static str> = Vec::new();

    // Destination width for immediate sizing: the first operand's width.
    let dest_width = insn.operands.first().map(|o| o.size).unwrap_or(0);

    for (k, (o, src)) in operands.iter_mut().zip(insn.operands.iter()).enumerate() {
        if let OperandKind::Target(t) = src.kind {
            o.kind = CsOpKind::Imm(t as i64);
            o.size = if raw.opsize || raw.rex_w() { 4 } else { 8 };
            o.access = 0;
            continue;
        }
        if let CsOpKind::Imm(v) = o.kind {
            o.access = 0;
            let alu = matches!(insn.mnemonic, "add" | "or" | "adc" | "sbb" | "and" | "sub" | "xor" | "cmp");
            if (alu || matches!(id, InsnId::Mov | InsnId::Movabs | InsnId::Test)) && k == 1 {
                // `83 /r ib` keeps the sign-extended value for the arithmetic
                // forms; every other form is reported at the destination width.
                let signed = first == 0x83 && matches!(insn.mnemonic, "add" | "adc" | "sbb" | "sub" | "cmp");
                // `F6 /1 ib` (the undocumented test alias): the byte sign-extended.
                let value = if first == 0xF6 && id == InsnId::Test && reg3 == Some(1) {
                    i64::from(v as u8 as i8)
                } else if signed {
                    v
                } else {
                    mask(v, dest_width)
                };
                o.kind = CsOpKind::Imm(value);
                o.size = dest_width;
            } else if id == InsnId::Ret {
                o.kind = CsOpKind::Imm(v & 0xFFFF);
                o.size = if raw.opsize || raw.rex_w() { 4 } else { 8 };
            } else if matches!(id, InsnId::Shr | InsnId::Sar) {
                o.size = 1;
            }
        }
    }
    if id == InsnId::Lea {
        if let Some(m) = operands.get_mut(1) {
            m.size = dest_width;
        }
    }
    // SIB index 100 without REX.X under 64-bit addressing: Capstone reports
    // the pseudo-register `riz` unless the SIB is the plain no-index form
    // (scale 1 with base rsp/r12, or with no base).
    let legacy_modrm = !matches!(first, 0xC4 | 0xC5 | 0x62) && !(first == 0x8F && reg3.is_some_and(|r| r != 0));
    // Opcodes without a ModRM byte (moffs, string, xlat, ins/outs) carry no SIB.
    let no_modrm = op.len() == 1 || matches!(first, 0xA0..=0xAF | 0xD7 | 0x6C..=0x6F);
    if let (true, Some(m)) = (legacy_modrm && !no_modrm && insn.mnemonic != "(xop)", modrm) {
        let at = modrm_offset(op) + 1;
        let addr32 = raw.bytes[..raw.prefix_len].contains(&0x67);
        if m >> 6 != 3 && m & 7 == 4 && !addr32 && raw.rex & 2 == 0 {
            if let Some(&sib) = op.get(at) {
                let plain = sib >> 6 == 0 && (sib & 7 == 4 || (sib & 7 == 5 && m >> 6 == 0));
                if (sib >> 3) & 7 == 4 && !plain {
                    for o in operands.iter_mut() {
                        if let CsOpKind::Mem(mem) = &mut o.kind {
                            mem.index = Some("riz");
                        }
                    }
                }
            }
        }
    }
    // Memory width Capstone reports: nop 8 for `REX.W 0F 1F`, else 2 with
    // 66, otherwise 4; indirect call/jmp always 8, through a 64-bit register.
    let nop_1f = op.starts_with(&[0x0F, 0x1F]);
    for (o, src) in operands.iter_mut().zip(insn.operands.iter()) {
        if o.mem().is_some() {
            match id {
                InsnId::Nop => o.size = if nop_1f && raw.rex_w() { 8 } else if raw.opsize { 2 } else { 4 },
                InsnId::Call | InsnId::Jmp => o.size = 8,
                _ => {}
            }
        } else if let (InsnId::Call | InsnId::Jmp, OperandKind::Reg(r)) = (id, &src.kind) {
            o.kind = CsOpKind::Reg(r.canonical);
            o.size = 8;
        }
    }
    if id != InsnId::Nop && insn.mnemonic == "nop" {
        operands.clear();
    }
    // bswap with 66 (`bswap dx`): Capstone records no access.
    if insn.mnemonic == "bswap" && raw.opsize && !raw.rex_w() {
        for o in operands.iter_mut() {
            o.access = 0;
        }
    }
    // mov to/from control and debug registers (0F 20-23): always a register
    // ModRM; the GPR is 64-bit.
    if let [0x0F, o @ 0x20..=0x23, m, ..] = op {
        let rex_r = (raw.rex >> 2) & 1;
        let n = usize::from((m & 7) | ((raw.rex & 1) << 3));
        let special = usize::from(((m >> 3) & 7) | (rex_r << 3));
        let sreg: &'static str = if o & 1 == 0 { CR[special] } else { DR[special] };
        let gpr = CsOperand { kind: CsOpKind::Reg(R64[n]), size: 8, access: 0 };
        let sop = CsOperand { kind: CsOpKind::Reg(sreg), size: 8, access: 0 };
        id = InsnId::Mov;
        operands = if *o < 0x22 {
            vec![CsOperand { access: CS_AC_WRITE, ..gpr }, CsOperand { access: CS_AC_READ, ..sop }]
        } else {
            vec![CsOperand { access: CS_AC_WRITE, ..sop }, CsOperand { access: CS_AC_READ, ..gpr }]
        };
    }

    // Shift by one (D0/D1): Capstone adds the count as an immediate.
    if matches!(first, 0xD0 | 0xD1) && operands.len() == 1 {
        operands.push(CsOperand { kind: CsOpKind::Imm(1), size: dest_width, access: 0 });
    }

    // Capstone's register-operand access for the forms where it differs:
    // `test eax, imm32` (A9 without 66 or REX.W) reports eax read and written.
    if id == InsnId::Test {
        let a9_eax = first == 0xA9 && !raw.opsize && !raw.rex_w();
        for o in &mut operands {
            if o.reg().is_some() {
                o.access = if a9_eax { CS_AC_READ | CS_AC_WRITE } else { CS_AC_READ };
            }
        }
    }

    // Implicit register writes (`regs_write`) for the forms that write a
    // register of the RDX family or that the analysis can observe.
    match insn.mnemonic {
        "cdq" => regs_write.extend(["eax", "edx"]),
        "cqo" => regs_write.extend(["rax", "rdx"]),
        "cwd" => regs_write.extend(["ax", "dx"]),
        "mul" | "imul" | "div" | "idiv" if insn.operands.len() == 1 => {
            match dest_width {
                1 => regs_write.extend(if insn.mnemonic.ends_with("div") { ["al", "ah"].as_slice() } else { ["ax"].as_slice() }),
                2 => regs_write.extend(["ax", "dx"]),
                4 => regs_write.extend(["eax", "edx"]),
                _ => regs_write.extend(["rax", "rdx"]),
            }
            regs_write.push("rflags");
        }
        "cpuid" => regs_write.extend(["eax", "ebx", "ecx", "edx"]),
        "rdtsc" => regs_write.extend(["rax", "rdx"]),
        "cmpxchg8b" => regs_write.extend(["eax", "edx"]),
        "cmpxchg16b" => regs_write.extend(["rax", "rdx"]),
        _ => {}
    }
    if insn.mnemonic == "(unmodelled)" {
        unmodelled_detail(&raw, &mut operands, &mut regs_write);
    }
    if matches!(insn.mnemonic, "(vex)" | "(xop)") {
        vex_detail(&raw, &mut operands);
    }
    if insn.mnemonic == "(evex)" {
        evex_detail(&raw, &mut operands);
    }

    let groups = Groups {
        jump: id == InsnId::Jmp
            || far_jump
            || insn.class == Class::Jcc
            || matches!(insn.mnemonic, "jrcxz" | "jecxz" | "xbegin"),
        call: id == InsnId::Call,
        ret: id == InsnId::Ret,
    };

    CsInsn { id, address: insn.address, size: insn.len as u8, operands, groups, regs_write }
}

fn operand(o: &x86::Operand) -> CsOperand {
    let kind = match &o.kind {
        OperandKind::Reg(r) => CsOpKind::Reg(r.name),
        OperandKind::Imm(v) => CsOpKind::Imm(*v),
        OperandKind::Target(t) => CsOpKind::Imm(*t as i64),
        OperandKind::Mem(m) => CsOpKind::Mem(CsMem {
            segment: m.segment,
            base: m.base.map(|b| b.name),
            index: m.index.map(|i| i.name),
            scale: m.scale,
            disp: m.disp,
        }),
    };
    CsOperand { kind, size: o.size, access: access_bits(o.access) }
}

const R32: [&str; 16] = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d",
    "r15d",
];
const CR: [&str; 16] = [
    "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7", "cr8", "cr9", "cr10", "cr11", "cr12", "cr13", "cr14",
    "cr15",
];
const DR: [&str; 16] = [
    "dr0", "dr1", "dr2", "dr3", "dr4", "dr5", "dr6", "dr7", "dr8", "dr9", "dr10", "dr11", "dr12", "dr13", "dr14",
    "dr15",
];
const R16: [&str; 16] = [
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w",
];
const R64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
];

/// Register-destination detail for valid forms that the x86 decoder leaves
/// unmodelled: the explicit GPR destinations and implicit writes Capstone
/// reports for them.
fn unmodelled_detail(raw: &Raw, operands: &mut Vec<CsOperand>, regs_write: &mut Vec<&'static str>) {
    let op = raw.opcode();
    match op {
        // 0F 01 D0 xgetbv, 0F 01 F9 rdtscp, 0F 32 rdmsr, 0F 33 rdpmc.
        [0x0F, 0x01, 0xD0, ..] => regs_write.extend(["edx", "eax"]),
        [0x0F, 0x01, 0xF9, ..] => regs_write.extend(["rax", "rcx", "rdx"]),
        [0x0F, 0x32, ..] => regs_write.extend(["eax", "edx"]),
        [0x0F, 0x33, ..] => regs_write.extend(["rax", "rdx"]),
        _ => {}
    }
    let Some(modrm) = raw.modrm() else { return };
    let rex_r = (raw.rex >> 2) & 1;
    let rex_b = raw.rex & 1;
    let reg = usize::from(((modrm >> 3) & 7) | (rex_r << 3));
    let rm = usize::from((modrm & 7) | (rex_b << 3));
    let md = modrm >> 6;
    let gpr = |n: usize, w64: bool| if w64 { R64[n] } else { R32[n] };
    // Operand-size register: 16-bit with 66, 64-bit with REX.W, else 32-bit.
    let gpr16 = |n: usize| if raw.rex_w() { R64[n] } else if raw.opsize { R16[n] } else { R32[n] };
    let dest = |name: &'static str| CsOperand { kind: CsOpKind::Reg(name), size: if name.starts_with('r') && !name.ends_with('d') { 8 } else { 4 }, access: CS_AC_WRITE };
    let prefixes = &raw.bytes[..raw.prefix_len];
    let f2 = prefixes.contains(&0xF2);
    match op {
        // rdrand / rdseed r (0F C7 /6, /7 with mod=3).
        [0x0F, 0xC7, ..] if md == 3 && matches!((modrm >> 3) & 7, 6 | 7) => {
            operands.insert(0, dest(gpr(rm, raw.rex_w())));
        }
        // crc32 r, r/m (F2 0F 38 F0/F1): destination read and written.
        [0x0F, 0x38, 0xF0 | 0xF1, ..] if f2 => {
            let mut d = dest(gpr(reg, raw.rex_w()));
            d.access |= CS_AC_READ;
            operands.insert(0, d);
        }
        // movmskps/pd r, xmm (0F 50), pextrw r, xmm (66 0F C5), pmovmskb
        // r, mm (0F D7), vmwrite r, r/m (0F 79).
        [0x0F, 0x50 | 0xC5 | 0xD7, ..] if md == 3 => {
            operands.insert(0, dest(gpr(reg, raw.rex_w())));
        }
        // vmwrite r64, r/m64 (0F 79): not the SSE4a reg forms (66/F2 0F 79,
        // and their REX.W variants), which have no GPR.
        [0x0F, 0x79, ..] if !(raw.opsize || f2) || (md != 3 && raw.rex_w()) => operands.insert(0, dest(R64[reg])),
        // vmread r/m64, r64 (0F 78, register form, not 66/F2 extrq/insertq).
        [0x0F, 0x78, ..] if md == 3 && !(raw.opsize || f2) => operands.insert(0, dest(R64[rm])),
        // F2 REX.W 0F 7E: Capstone decodes `movd r32, mm`.
        [0x0F, 0x7E, ..] if md == 3 && f2 => operands.insert(0, dest(R32[rm])),
        // rdfsbase/rdgsbase r (F3 0F AE /0, /1, register form).
        [0x0F, 0xAE, ..] if md == 3 && prefixes.contains(&0xF3) && (modrm >> 3) & 7 <= 1 => {
            operands.insert(0, dest(gpr(rm, raw.rex_w())));
        }
        // montmul (0F A6 C0) writes eax and edx.
        [0x0F, 0xA6, 0xC0, ..] => regs_write.extend(["eax", "edx"]),
        // lar/lsl (0F 02/03), lss/lfs/lgs (0F B2/B4/B5): register destination.
        [0x0F, 0x02 | 0x03 | 0xB2 | 0xB4 | 0xB5, ..] => {
            operands.insert(0, dest(gpr16(reg)));
        }
        // sldt/str r (0F 00 /0, /1) and smsw r (0F 01 /4), register forms.
        [0x0F, 0x00, ..] if md == 3 && (modrm >> 3) & 7 <= 1 => {
            operands.insert(0, dest(gpr16(rm)));
        }
        [0x0F, 0x01, ..] if md == 3 && (modrm >> 3) & 7 == 4 => {
            operands.insert(0, dest(gpr16(rm)));
        }
        // adcx/adox r, r/m (66/F3 0F 38 F6): destination read and written.
        [0x0F, 0x38, 0xF6, ..] if raw.opsize || prefixes.contains(&0xF3) => {
            let mut d = dest(gpr(reg, raw.rex_w()));
            d.access |= CS_AC_READ;
            operands.insert(0, d);
        }
        // movbe r, m (0F 38 F0 without F2).
        [0x0F, 0x38, 0xF0, ..] if !f2 && md != 3 => {
            operands.insert(0, dest(gpr16(reg)));
        }
        // pextrb/w/d/q and extractps r/m, xmm, imm8 (66 0F 3A 14-17).
        [0x0F, 0x3A, 0x14..=0x17, ..] if md == 3 => {
            operands.insert(0, dest(gpr(rm, raw.rex_w() && op[2] == 0x16)));
        }
        _ => {}
    }
}

/// General-purpose register destinations of VEX forms (BMI1/BMI2, `vmovd`,
/// `vpextr*`, `vmovmskp*`, `vpmovmskb`, `vcvt*2si`, `kmov*`), as listed in
/// the `writes` column of the VEX table.
fn vex_detail(raw: &Raw, operands: &mut Vec<CsOperand>) {
    let o = raw.opcode();
    let (map, r, b, w, vvvv, pp, rest) = match o {
        [0xC5, b1, rest @ ..] => (1u8, (!b1 >> 7) & 1, 0u8, 0u8, (!b1 >> 3) & 15, b1 & 3, rest),
        [0xC4 | 0x8F, b1, b2, rest @ ..] => (b1 & 0x1F, (!b1 >> 7) & 1, (!b1 >> 5) & 1, b2 >> 7, (!b2 >> 3) & 15, b2 & 3, rest),
        _ => return,
    };
    let (Some(&opcode), Some(&modrm)) = (rest.first(), rest.get(1)) else { return };
    let Some((_, writes, _, _)) = crate::x86_vex::lookup(map, pp, opcode) else { return };
    let name = |n: u8| if w != 0 { R64[usize::from(n)] } else { R32[usize::from(n)] };
    let size = if w != 0 { 8 } else { 4 };
    let mut push = |n: u8| operands.insert(0, CsOperand { kind: CsOpKind::Reg(name(n)), size, access: CS_AC_WRITE });
    if writes & 1 != 0 {
        push(((modrm >> 3) & 7) | (r << 3));
    }
    if writes & 2 != 0 && modrm >> 6 == 3 {
        push((modrm & 7) | (b << 3));
    }
    if writes & 4 != 0 {
        push(vvvv);
    }
}

/// General-purpose register destinations of EVEX forms (`vmovd`/`vmovq`,
/// `vpextr*`, `vextractps`, `vcvt*2si`/`vcvt*2usi`), from the `writes` column
/// of the EVEX table.
fn evex_detail(raw: &Raw, operands: &mut Vec<CsOperand>) {
    let [0x62, p0, p1, _p2, opcode, modrm, ..] = *raw.opcode() else { return };
    let Some((_, writes, _, _)) = crate::x86_evex::lookup(p0 & 3, p1 & 3, opcode) else { return };
    let w = p1 >> 7 != 0;
    let (r, b) = ((!p0 >> 7) & 1, (!p0 >> 5) & 1);
    let name = |n: u8| if w { R64[usize::from(n)] } else { R32[usize::from(n)] };
    let size = if w { 8 } else { 4 };
    if writes & 1 != 0 {
        operands.insert(0, CsOperand { kind: CsOpKind::Reg(name(((modrm >> 3) & 7) | (r << 3))), size, access: CS_AC_WRITE });
    }
    if writes & 2 != 0 && modrm >> 6 == 3 {
        operands.insert(0, CsOperand { kind: CsOpKind::Reg(name((modrm & 7) | (b << 3))), size, access: CS_AC_WRITE });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn d(s: &str) -> CsInsn {
        disasm_iter(&hex(s), 0x1000).unwrap_or_else(|| panic!("{s} did not decode"))
    }

    fn reg(name: &'static str, size: u8, access: u8) -> CsOperand {
        CsOperand { kind: CsOpKind::Reg(name), size, access }
    }

    fn imm(v: i64, size: u8) -> CsOperand {
        CsOperand { kind: CsOpKind::Imm(v), size, access: 0 }
    }

    fn mem(base: Option<&'static str>, index: Option<&'static str>, disp: i64, size: u8) -> (Option<&'static str>, Option<&'static str>, i64, u8) {
        (base, index, disp, size)
    }

    fn mem_of(o: &CsOperand) -> (Option<&'static str>, Option<&'static str>, i64, u8) {
        let m = o.mem().expect("memory operand");
        (m.base, m.index, m.disp, o.size)
    }

    // Expected values below are Capstone 5.0.x results (id, size, groups,
    // regs_write, operands) for each byte sequence.

    #[test]
    fn binder_window_forms() {
        // lea rdx, [rip+0]: reg rdx(8, write), mem rip disp 0 size 8.
        let i = d("488d1500000000");
        assert_eq!((i.id, i.size), (InsnId::Lea, 7));
        assert_eq!(i.operands[0], reg("rdx", 8, CS_AC_WRITE));
        assert_eq!(mem_of(&i.operands[1]), mem(Some("rip"), None, 0, 8));
        assert!(i.writes_rdx());
        // lea edx, [rip+0] reports edx; with 67 the base is eip.
        assert_eq!(d("8d1500000000").operands[0].reg(), Some("edx"));
        assert_eq!(d("67488d1500000000").operands[1].mem().unwrap().base, Some("eip"));
        // call rel32: imm = absolute target, size 8; groups call.
        let c = d("e800000000");
        assert_eq!((c.id, c.size), (InsnId::Call, 5));
        assert_eq!(c.operands, vec![imm(0x1005, 8)]);
        assert!(c.groups.call && !c.groups.jump);
        // REX.W call rel32: imm size 4.
        assert_eq!(d("48e800000000").operands, vec![imm(0x1006, 4)]);
        // call/jmp qword ptr [rip].
        let c = d("ff1500000000");
        assert_eq!(c.id, InsnId::Call);
        assert_eq!(mem_of(&c.operands[0]), mem(Some("rip"), None, 0, 8));
        let j = d("ff2500000000");
        assert_eq!(j.id, InsnId::Jmp);
        assert!(j.groups.jump);
        // Far forms FF /3 and FF /5 are call and jmp too.
        assert_eq!(d("ff1d00000000").id, InsnId::Call);
        let j = d("ff2d00000000");
        assert_eq!(j.id, InsnId::Jmp);
        assert!(j.groups.jump);
        // mov qword ptr [rip], rax.
        let s = d("48890500000000");
        assert_eq!(s.id, InsnId::Mov);
        assert_eq!(mem_of(&s.operands[0]), mem(Some("rip"), None, 0, 8));
        assert_eq!(s.operands[1], reg("rax", 8, CS_AC_READ));
        // test rax, rax: both read.
        let t = d("4885c0");
        assert_eq!(t.id, InsnId::Test);
        assert_eq!(t.operands, vec![reg("rax", 8, CS_AC_READ), reg("rax", 8, CS_AC_READ)]);
    }

    #[test]
    fn jump_group_membership() {
        assert!(d("eb00").groups.jump);
        assert!(d("7400").groups.jump);
        assert!(d("0f8400000000").groups.jump);
        assert!(d("e300").groups.jump);
        assert!(d("c7f800000000").groups.jump); // xbegin
        assert!(!d("e2fe").groups.jump); // loop
        assert!(!d("e1fe").groups.jump); // loope
        assert!(!d("e0fe").groups.jump); // loopne
        assert!(d("ffe2").groups.jump); // jmp rdx
        assert!(!d("c3").groups.jump);
        assert!(d("c3").groups.ret);
    }

    #[test]
    fn rdx_writes() {
        // Implicit writes.
        assert!(d("99").writes_rdx()); // cdq: eax, edx
        assert!(d("4899").writes_rdx()); // cqo: rax, rdx
        assert!(!d("6699").writes_rdx()); // cwd: ax, dx (not counted)
        assert!(d("f7f1").writes_rdx()); // div ecx
        assert!(d("48f7f1").writes_rdx()); // div rcx
        assert!(!d("f6f1").writes_rdx()); // div cl: al, ah
        assert!(!d("66f7f1").writes_rdx()); // div cx: ax, dx
        assert!(d("0fa2").writes_rdx()); // cpuid
        assert!(d("0f31").writes_rdx()); // rdtsc
        assert!(d("0f01d0").writes_rdx()); // xgetbv
        assert!(d("0f01f9").writes_rdx()); // rdtscp
        assert!(d("0f32").writes_rdx()); // rdmsr
        assert!(d("0f33").writes_rdx()); // rdpmc
        // Explicit register operands with CS_AC_WRITE.
        assert!(d("33d2").writes_rdx()); // xor edx, edx
        assert!(d("ba01000000").writes_rdx()); // mov edx, 1
        assert!(d("5a").writes_rdx()); // pop rdx
        assert!(d("0f4cd0").writes_rdx()); // cmovl edx, eax
        assert!(d("0f94c2").writes_rdx()); // sete dl
        assert!(d("0f94c6").writes_rdx()); // sete dh
        assert!(d("66ba0100").writes_rdx()); // mov dx, 1
        assert!(d("f20f38f1d0").writes_rdx()); // crc32 edx, eax
        assert!(d("660f3a16c201").writes_rdx()); // pextrd edx, xmm0, 1
        assert!(d("660fc5d001").writes_rdx()); // pextrw edx, xmm0, 1
        assert!(d("0f50d0").writes_rdx()); // movmskps edx, xmm0
        assert!(d("0fc7f2").writes_rdx()); // rdrand edx
        assert!(d("0fc7fa").writes_rdx()); // rdseed edx
        assert!(d("0f02d0").writes_rdx()); // lar edx, eax
        // Reads only.
        assert!(!d("85d2").writes_rdx()); // test edx, edx
        assert!(!d("3bd0").writes_rdx()); // cmp edx, eax
        assert!(!d("ffe2").writes_rdx()); // jmp rdx
        assert!(!d("ec").writes_rdx()); // in al, dx
        assert!(!d("488bc2").writes_rdx()); // mov rax, rdx
        assert!(!d("e800000000").writes_rdx());
    }

    #[test]
    fn immediates_follow_capstone() {
        assert_eq!(d("83e0f0").operands[1], imm(0xFFFF_FFF0, 4)); // and eax, 0xfffffff0
        assert_eq!(d("4883e0f0").operands[1], imm(-16, 8));
        assert_eq!(d("6683e0f0").operands[1], imm(0xFFF0, 2));
        assert_eq!(d("24f0").operands[1], imm(0xF0, 1));
        assert_eq!(d("83e001").operands[1], imm(1, 4));
        assert_eq!(d("2401").operands[1], imm(1, 1));
        assert_eq!(d("b8f0ffffff").operands[1], imm(0xFFFF_FFF0, 4));
        assert_eq!(d("48c7c010000000").operands[1], imm(16, 8));
        assert_eq!(d("b810000000").operands[1], imm(16, 4));
        assert_eq!(d("48b8f0ffffffffffffff").operands[1], imm(-16, 8));
        assert_eq!(d("48b8f0ffffffffffffff").id, InsnId::Movabs);
        assert_eq!(d("49c70100000000").operands[1], imm(0, 8));
        // Shifts: count is a 1-byte immediate; shift-by-one gets imm 1 at the
        // destination width.
        let s = d("c1e81d");
        assert_eq!((s.id, s.operands[1].clone()), (InsnId::Shr, imm(29, 1)));
        let s = d("c1f804");
        assert_eq!((s.id, s.operands[1].clone()), (InsnId::Sar, imm(4, 1)));
        assert_eq!(d("d1e8").operands, vec![reg("eax", 4, 3), imm(1, 4)]);
        assert_eq!(d("d0e8").operands, vec![reg("al", 1, 3), imm(1, 1)]);
        // cmp byte ptr [rcx+0xa], 0xf.
        let c = d("80790a0f");
        assert_eq!(c.id, InsnId::Cmp);
        assert_eq!(mem_of(&c.operands[0]), mem(Some("rcx"), None, 10, 1));
        assert_eq!(c.operands[1], imm(15, 1));
        // ret imm16.
        assert_eq!(d("c20800").operands, vec![imm(8, 8)]);
    }

    #[test]
    fn ids_and_skipped_forms() {
        assert_eq!(d("90").id, InsnId::Nop);
        assert_eq!(d("6690").id, InsnId::Nop);
        assert_eq!(d("4890").id, InsnId::Nop);
        assert_eq!(d("4190").id, InsnId::Other); // xchg r8d, eax
        assert_eq!(d("f390").id, InsnId::Other); // pause
        assert_eq!(d("0f1f00").id, InsnId::Nop);
        assert_eq!(d("660f1f440000").id, InsnId::Nop);
        assert_eq!(d("662e0f1f840000000000").id, InsnId::Nop);
        assert_eq!(d("0f1938").id, InsnId::Nop);
        assert_eq!(d("f30f1efa").id, InsnId::Endbr64);
        assert_eq!(d("cc").id, InsnId::Int3);
        assert_eq!(d("cd03").id, InsnId::Other);
        assert_eq!(d("c3").id, InsnId::Ret);
        assert_eq!(d("f3c3").id, InsnId::Ret);
        assert_eq!(d("f2c3").id, InsnId::Ret);
        assert_eq!(d("0f94c0").id, InsnId::Sete);
        assert_eq!(d("0fb6c0").id, InsnId::Movzx);
        assert_eq!(d("480fbec1").id, InsnId::Movsx);
        assert_eq!(d("4863c1").id, InsnId::Movsxd);
        assert_eq!(d("63c1").id, InsnId::Movsxd);
        assert_eq!(d("ff0500000000").id, InsnId::Inc);
        assert_eq!(d("f0ff0500000000").id, InsnId::Inc);
        assert_eq!(d("ff0d00000000").id, InsnId::Dec);
        assert_eq!(d("4883ec28").id, InsnId::Sub);
        assert_eq!(d("33c9").id, InsnId::Xor);
        assert_eq!(d("c1f005").id, InsnId::Other); // sal
        // Capstone rejects these.
        assert!(disasm_iter(&hex("66e80000"), 0).is_none());
        assert!(disasm_iter(&hex("0f1efa"), 0).is_none());
        assert!(disasm_iter(&hex("0f1ec0"), 0).is_none());
    }

    #[test]
    fn evex_xop_and_vex_follow_capstone() {
        // EVEX: vmovups zmm0, zmm1 (6), [rax] (6), [rip+0] (10).
        assert_eq!(d("62f17c4810c1").size, 6);
        assert_eq!(d("62f17c48100000000000").size, 6);
        assert_eq!(d("62f17c4810050000000000").size, 10);
        // EVEX GPR destinations: vmovd edx, xmm0; vpextrd edx, xmm0, 1.
        assert!(d("62f17d087ec2").writes_rdx());
        let p = d("62f37d0816c201");
        assert_eq!(p.size, 7);
        assert!(p.writes_rdx());
        // Capstone rejects: W1 vmovq-form D6 here, reserved P0/P1 bits, REX/F0 before EVEX.
        for bad in ["62f1fd48d6c2", "62f97c4810c1", "62f1784810c1", "4062f17c4810c1", "f062f17c4810c1"] {
            assert!(disasm_iter(&hex(bad), 0).is_none(), "{bad}");
        }
        // 66/F3/67 before EVEX are accepted; F0 followed by F3 too.
        assert_eq!(d("6662f17c4810c1").size, 7);
        assert_eq!(d("f0f362f17c4810c1").size, 8);
        // XOP: vprotd (map 8, imm8), vprotb (map 9), bextr (map 10, imm32).
        assert_eq!(d("8fe878c2c001").size, 6);
        assert_eq!(d("8fe9789000").size, 5);
        let b = d("8fea7810c00102030405");
        assert_eq!(b.size, 9);
        assert!(!b.writes_rdx());
        assert!(d("8fea7810d00102030405").writes_rdx()); // bextr edx, eax, imm32
        assert!(disasm_iter(&hex("408fe878c2c001"), 0).is_none());
        assert!(disasm_iter(&hex("8f08"), 0).is_none());
        assert_eq!(d("8f00").size, 2); // pop qword ptr [rax]
        // VEX opmask forms reject extended registers (kandb with VEX.R).
        assert!(disasm_iter(&hex("c50d41e137"), 0).is_none());
        assert_eq!(d("c5f877").size, 3);
        assert!(disasm_iter(&hex("f3f0c5f877"), 0).is_none());
        assert_eq!(d("f0f3c5f877").size, 5);
    }

    #[test]
    fn three_dnow_lock_and_sib_follow_capstone() {
        // 3DNow!: pi2fw is valid; an undefined suffix is not; 66 F2 + 67 is not.
        assert_eq!(d("0f0fc00c").size, 4);
        assert!(disasm_iter(&hex("0f0fc001"), 0).is_none());
        assert!(disasm_iter(&hex("66f2670f0fc00c"), 0).is_none());
        // lock: only lockable memory forms; F2/F3 after F0 select the
        // mandatory-prefix class, before it they do not.
        assert_eq!(d("f00100").size, 3);
        assert!(disasm_iter(&hex("f001c0"), 0).is_none());
        assert!(disasm_iter(&hex("f098"), 0).is_none()); // lock cwde
        assert_eq!(d("f2f00100").size, 4);
        assert!(disasm_iter(&hex("f2f004"), 0).is_none());
        // SIB index 100: riz unless plain [rsp]/[r12]/[disp32].
        let m = |s: &str| d(s).operands[1].mem().unwrap().index;
        assert_eq!(m("8b0424"), None);
        assert_eq!(m("418b0424"), None);
        assert_eq!(m("8b042500000000"), None);
        assert_eq!(m("8b0464"), Some("riz"));
        assert_eq!(m("8b0422"), Some("riz"));
        assert_eq!(m("678b0422"), None);
        // test r/m8, imm8: F6 /0 unsigned, F6 /1 sign-extended.
        assert_eq!(d("f600a1").operands[1].imm(), Some(0xA1));
        assert_eq!(d("f608a1").operands[1].imm(), Some(-95));
    }

    #[test]
    fn legacy_gpr_writes_follow_capstone() {
        assert!(d("f2480f7ec2").writes_rdx()); // movd edx, mm0 (F2 REX.W)
        assert!(disasm_iter(&hex("f20f7ec2"), 0).is_none());
        assert!(!d("660f79d0").writes_rdx()); // extrq xmm2, xmm0
        assert!(!d("f20f79d0").writes_rdx()); // insertq xmm2, xmm0
        assert!(d("0f79d0").writes_rdx()); // vmwrite rdx, rax
        assert!(d("66480f7910").writes_rdx()); // vmwrite rdx, [rax]
        assert!(d("0f78c2").writes_rdx()); // vmread rdx, rax
        assert!(d("f2480fd7d0").writes_rdx()); // pmovmskb edx, mm0
        assert!(disasm_iter(&hex("f30fd7d0"), 0).is_none());
    }

    #[test]
    fn member_load_forms() {
        // mov rax, qword ptr [rcx+0x10]
        let m = d("488b4110");
        assert_eq!(m.operands[0], reg("rax", 8, CS_AC_WRITE));
        assert_eq!(mem_of(&m.operands[1]), mem(Some("rcx"), None, 0x10, 8));
        // movzx eax, word ptr [rcx+0x48]
        let m = d("0fb74148");
        assert_eq!(mem_of(&m.operands[1]), mem(Some("rcx"), None, 0x48, 2));
        // movzx eax, byte ptr [rcx+0xa]
        assert_eq!(mem_of(&d("0fb6410a").operands[1]), mem(Some("rcx"), None, 10, 1));
        // movsxd rax, dword ptr [rcx+0x18]
        assert_eq!(mem_of(&d("48634118").operands[1]), mem(Some("rcx"), None, 0x18, 4));
        // lea rax, [rcx+0x14]
        let l = d("488d4114");
        assert_eq!(l.id, InsnId::Lea);
        assert_eq!(mem_of(&l.operands[1]).0, Some("rcx"));
        // mov qword ptr [rcx+0x20], rdx
        let s = d("48895120");
        assert_eq!(mem_of(&s.operands[0]), mem(Some("rcx"), None, 0x20, 8));
        assert_eq!(s.operands[1].reg(), Some("rdx"));
        // mov qword ptr [r9], 0
        let z = d("49c70100000000");
        assert_eq!(mem_of(&z.operands[0]), mem(Some("r9"), None, 0, 8));
        // movzx eax, al
        assert_eq!(d("0fb6c0").operands[1], reg("al", 1, CS_AC_READ));
    }
}
