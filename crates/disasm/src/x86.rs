//! x86-64 instruction decoder (64-bit mode) producing operand-level records.
//!
//! This is a standalone re-implementation. It does not depend on the hook
//! crate and shares no code with it.
//!
//! # Output
//!
//! [`decode`] returns an [`Insn`]: length, mnemonic class and mnemonic text,
//! and a list of [`Operand`]s. Each operand carries its kind (register,
//! memory, immediate, branch target), its access (read and/or written), and
//! its width in bytes. Memory operands carry base, index, scale, displacement,
//! a RIP-relative flag, the segment override (`fs`/`gs` only), and the
//! resolved absolute target when it can be computed statically.
//!
//! [`decode_instruction`] and [`Insn::to_instruction`] convert to the
//! analysis data model [`crate::insn::Instruction`].
//!
//! # Coverage
//!
//! * Every opcode the length decoder accepts is decoded to a correct length.
//! * Mnemonic classes are modelled with full operands for the one-byte map
//!   (ALU, mov, lea, push/pop, call/jmp/jcc/ret, test, group 1/2/3/5, moffs,
//!   immediates) and for the common two-byte forms (jcc rel32, setcc, cmovcc,
//!   movzx/movsx, nop space, endbr, imul, bt family, bswap, xadd, cmpxchg).
//! * Common SSE/SSE2 forms are modelled (see `sse`): full-width and scalar
//!   moves, movd/movq, packed logic, packed integer add/sub/compare, pack and
//!   unpack, pshufd, pmovmskb (register source only), SSE3 horizontal add/sub,
//!   scalar arithmetic and compares, and packed and scalar conversions. XMM
//!   operands are `xmm0`..`xmm15` (16 bytes).
//! * The x87 forms in `x87_mem` and `x87_reg_op` are modelled, except the
//!   slots listed below. x87 memory mnemonics carry objdump's size suffix
//!   (`fldl`, `fistpll`). x87 register operands are `st`/`st(i)` (10 bytes).
//!   Stack pops and pushes are only visible through the operands.
//! * int3, int1, hlt, in/out and ins/outs are class `Other` with their
//!   operands (port and pointer accesses) and implicit writes: rsp for the
//!   interrupt frame of int3 and int1, rsi/rdi for the string forms, and rcx
//!   too with a rep prefix.
//! * Every other valid opcode decodes with the correct length and class
//!   [`Class::Other`], mnemonic `"(unmodelled)"`, and only its ModRM memory
//!   operand (access read+write, width 0) and any immediate reported. The
//!   unmodelled valid forms include:
//!   * All `0F 38` and `0F 3A` forms; the MMX forms (no prefix, MMX registers,
//!     e.g. `0F 6F`, `0F EF`); 3DNow! (`0F 0F` with a defined suffix); and
//!     other `0F` groups such as `0F 01`, `0F 0D`, `0F 18`, `0F BA` /0-/3, and
//!     `0F C7` except cmpxchg8b/16b.
//!   * Other SSE/SSE2 forms, e.g. packed float arithmetic and logic (`0F 54`
//!     andps, `0F 58` addps, `66 0F 58` addpd), `0F C2` and `0F C6`, `0F 12`
//!     movlps, `0F E6`, and `F2 0F 5B` (no form).
//!   * x87 undefined or undocumented register slots: `D9` D1-DF, E2, E3, E6,
//!     E7, EF; `DA` E0-E8 and EA-FF; `DB` E0, E1, E4-E7 (legacy 8087 FENI,
//!     FDISI, FSETPM, and undefined slots), F8-FF; `DD` C8-CF and F0-FF; `DE`
//!     D0-D8 and DA-DF (`DE D9` fcompp is modelled); `DF` C0-DF, E1-E7, F8-FF.
//!   * x87 memory forms with no entry in `x87_mem`: `D9` /1, /4, /6; `DB` /4,
//!     /6; `DD` /4-/7; and the whole `DE` memory group (/0-/7, word-integer
//!     arithmetic).
//!
//! # VEX, EVEX and XOP
//!
//! `C4`/`C5` (VEX), `62` (EVEX) and `8F` with ModRM.reg != 0 (XOP) decode to
//! class [`Class::Other`] with mnemonic `"(vex)"`, `"(evex)"` or `"(xop)"`
//! and the ModRM memory operand. Which encodings are valid, and their
//! immediate length, come from tables generated against Capstone 5.0.x
//! (`x86_vex`, `x86_evex`), the decoder the shipped C loader uses.
//!
//! # Unsupported (returns `Err`)
//!
//! * APX REX2 (`D5`): `Unsupported("REX2 (APX)")`, not decoded.
//! * PadLock (`0F A6`, `0F A7`) with a memory ModRM: `Unsupported("PadLock")`.
//!   The register forms decode (3 bytes plus prefixes), as in Capstone.
//! * Undefined or invalid-in-64-bit-mode opcodes return
//!   [`DecodeError::InvalidOpcode`], including `LEA` with a register ModRM,
//!   `DC D0..=DF` (ModRM mod=3, reg 2 or 3; undefined in the x87 register
//!   forms), `0F 0F` (3DNow!) whose suffix byte is not in [`TDNOW_SUFFIXES`],
//!   and VEX/EVEX/XOP encodings Capstone rejects.
//! * `crate::capstone::disasm_iter` applies Capstone's own acceptance tables
//!   on top of this decoder (lock prefixes, prefix classes, ModRM forms).
//!
//! Standard library only. No `unsafe`.

use crate::insn::{Instruction, Operand as RecordOperand};
use core::fmt;

/// Architectural maximum instruction length in bytes.
pub const MAX_LEN: usize = 15;

/// Opcode map an instruction was decoded in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpcodeMap {
    OneByte,
    TwoByte,
    ThreeByte38,
    ThreeByte3A,
}

/// Decode failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The slice ended before the instruction was complete.
    Truncated,
    /// The instruction would exceed 15 bytes.
    TooLong,
    /// The opcode is undefined or invalid in 64-bit mode.
    InvalidOpcode { map: OpcodeMap, opcode: u8 },
    /// An encoding family this decoder refuses (VEX, EVEX, XOP, ...).
    Unsupported(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            DecodeError::Truncated => f.write_str("truncated instruction"),
            DecodeError::TooLong => f.write_str("instruction longer than 15 bytes"),
            DecodeError::InvalidOpcode { map, opcode } => {
                write!(f, "invalid opcode {opcode:02X} in {map:?} map")
            }
            DecodeError::Unsupported(what) => write!(f, "unsupported encoding: {what}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Mnemonic class used by the analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Mov,
    Lea,
    Call,
    Jmp,
    /// Conditional jump (`70+cc`, `0F 80+cc`).
    Jcc,
    Test,
    Xor,
    Cmp,
    Add,
    Sub,
    Ret,
    Push,
    Pop,
    Nop,
    /// Everything else, including unmodelled valid opcodes.
    Other,
}

/// Whether an operand is read and/or written by the instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub read: bool,
    pub write: bool,
}

impl Access {
    pub const NONE: Access = Access { read: false, write: false };
    pub const READ: Access = Access { read: true, write: false };
    pub const WRITE: Access = Access { read: false, write: true };
    pub const READ_WRITE: Access = Access { read: true, write: true };
}

/// A general-purpose register operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg {
    /// Capstone-style lowercase name at this width (`eax`, `r8d`, `sil`, `ah`).
    pub name: &'static str,
    /// Width in bytes.
    pub width: u8,
    /// Canonical 64-bit family name (`rax` for `eax`, `ah`, `al`; `r8` for `r8d`).
    pub canonical: &'static str,
}

/// A memory operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    pub base: Option<Reg>,
    pub index: Option<Reg>,
    /// 1, 2, 4 or 8.
    pub scale: u8,
    /// Sign-extended displacement as encoded.
    pub disp: i64,
    /// True for `[rip + disp32]`. `base` is then the `rip` register.
    pub rip_relative: bool,
    /// `fs` or `gs` segment override, if present. Other overrides are ignored
    /// in 64-bit mode and not reported.
    pub segment: Option<&'static str>,
    /// Absolute address when statically resolvable: `next_ip + disp` for
    /// RIP-relative, `disp` for an absolute (no base, no index) address.
    /// `None` with a segment override or when registers are involved.
    pub target: Option<u64>,
}

/// Operand payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperandKind {
    Reg(Reg),
    Mem(Mem),
    /// Immediate value. Sign-extended when the encoding sign-extends it
    /// (`83`, `6A`, `68`, `6B`, and `81`/`C7`/`F7`/`A9`/`69` at 64-bit width);
    /// otherwise zero-extended. Eight-byte immediates keep their bit pattern.
    Imm(i64),
    /// Absolute branch target (`address + len + rel`).
    Target(u64),
}

/// One operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operand {
    pub kind: OperandKind,
    pub access: Access,
    /// Access width in bytes. `0` when not applicable or unknown.
    pub size: u8,
}

/// One decoded instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Insn {
    /// Absolute address of the first byte.
    pub address: u64,
    /// Encoded length (1..=15).
    pub len: usize,
    pub class: Class,
    /// Lowercase mnemonic (`"mov"`, `"movabs"`, `"jz"`, `"nop"`, ...), or
    /// `"(unmodelled)"` for valid opcodes without operand semantics.
    pub mnemonic: &'static str,
    pub operands: Vec<Operand>,
    /// Registers written implicitly, in operation-width names (`"edx"` for
    /// `cdq`, `"rdx"` for `cqo`, `"al"` for `lodsb`). Covers the stack
    /// pointer of push/pop/call/ret and of int/int3/int1, rsp and rbp of
    /// `enter` and `leave`, the multiply and divide pairs, `cpuid`, `rdtsc`,
    /// `cmpxchg8b/16b`, the accumulator of `cmpxchg`, string instructions
    /// (`rep` adds `rcx`), `xlat` and `loop*`.
    /// Flag-only instructions and unmodelled opcodes report none.
    pub implicit_writes: Vec<&'static str>,
    /// `F0` lock prefix present.
    pub lock: bool,
    /// Bytes before the opcode: legacy prefixes plus REX if present.
    pub prefix_len: usize,
}

impl Insn {
    /// Address after the instruction.
    pub fn end(&self) -> u64 {
        self.address.wrapping_add(self.len as u64)
    }

    /// Absolute target of the first branch-target operand, if any.
    pub fn target(&self) -> Option<u64> {
        self.operands.iter().find_map(|o| match o.kind {
            OperandKind::Target(t) => Some(t),
            _ => None,
        })
    }

    /// Resolved target of the first RIP-relative memory operand, if any.
    pub fn rip_target(&self) -> Option<u64> {
        self.operands.iter().find_map(|o| match &o.kind {
            OperandKind::Mem(m) if m.rip_relative => m.target,
            _ => None,
        })
    }

    /// Raw names of registers written: explicit register operands with a write
    /// access, then implicit writes. Duplicates are removed.
    pub fn written_registers(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        let explicit = self.operands.iter().filter_map(|o| match (&o.kind, o.access.write) {
            (OperandKind::Reg(r), true) => Some(r.name),
            _ => None,
        });
        for name in explicit.chain(self.implicit_writes.iter().copied()) {
            if !out.contains(&name) {
                out.push(name);
            }
        }
        out
    }

    /// Convert to the analysis record.
    ///
    /// The record ([`Instruction`]) has no fields for the following, so they
    /// are dropped. Each one is shown by a test in `tests` (search for
    /// `to_instruction_drops`):
    ///
    /// * `class` (only the mnemonic is kept; `is_jump` is re-derived from it).
    /// * `lock` and `prefix_len`, and whether a `rep` prefix was present.
    /// * Memory `scale` and the `fs`/`gs` segment override. The record keeps
    ///   base, index and displacement only.
    /// * A memory operand's resolved `target` field. The record keeps base
    ///   (`rip` for RIP-relative) and `disp`, so a RIP-relative target can be
    ///   recomputed as `address + size + disp`. A segment-relative access with
    ///   no base or index looks like an absolute `[disp]`.
    /// * Per-operand access. Reads are not recorded at all, and a memory
    ///   operand has no read/write flag. Register writes survive through
    ///   `writes`, which lists explicit and implicit writes.
    /// * The distinction between a branch target and an immediate. A branch
    ///   target becomes `Imm(absolute address)` with size 8, which is how the
    ///   analysis reads direct call targets.
    /// * Immediate size. The record stores the encoded immediate length in
    ///   bytes, not the operand width (for example `add rax, -1` is `Imm(-1)`
    ///   with size 1).
    pub fn to_instruction(&self) -> Instruction {
        let ops = self.operands.iter().map(record_operand).collect();
        let ins = Instruction::new(self.address, self.len as u64, self.mnemonic, ops);
        let writes = self.written_registers();
        ins.with_writes(&writes)
    }
}

fn record_operand(op: &Operand) -> RecordOperand {
    match &op.kind {
        OperandKind::Reg(r) => RecordOperand::reg(r.name, r.width),
        OperandKind::Mem(m) => RecordOperand::mem(
            m.base.map(|b| b.name),
            m.index.map(|i| i.name),
            m.disp,
            op.size,
        ),
        OperandKind::Imm(v) => RecordOperand::imm(*v, op.size),
        OperandKind::Target(t) => RecordOperand::imm(*t as i64, 8),
    }
}

/// Decodes one instruction at the start of `bytes`, located at `address`.
pub fn decode(bytes: &[u8], address: u64) -> Result<Insn, DecodeError> {
    let mut cur = Cursor { bytes, pos: 0 };
    let mut p = Prefixes::default();

    // Legacy prefixes and REX. REX counts only when it is the last prefix
    // before the opcode; any later legacy prefix cancels it.
    loop {
        let b = cur.peek()?;
        match b {
            0x66 => {
                p.opsize = true;
                p.rex = 0;
            }
            0x67 => {
                p.addr32 = true;
                p.rex = 0;
            }
            0xF0 => {
                p.lock = true;
                p.rex = 0;
            }
            0xF2 | 0xF3 => {
                p.rep_after_lock |= p.lock;
                p.rep = b;
                p.rex = 0;
            }
            0x64 => {
                p.fs_gs = Some("fs");
                p.rex = 0;
            }
            0x65 => {
                p.fs_gs = Some("gs");
                p.rex = 0;
            }
            0x26 | 0x2E | 0x36 | 0x3E => p.rex = 0,
            0x40..=0x4F => p.rex = b,
            _ => break,
        }
        cur.skip(1)?;
    }
    let prefix_len = cur.pos;

    let op = cur.take()?;
    let (map, opcode) = match op {
        0xC4 | 0xC5 => return decode_vex(bytes, address, cur, p, prefix_len, op),
        0x62 => return decode_evex(bytes, address, cur, p, prefix_len),
        // 8F with ModRM.reg != 0 is XOP.
        0x8F if cur.peek().is_ok_and(|m| (m >> 3) & 7 != 0) => {
            return decode_vex(bytes, address, cur, p, prefix_len, op);
        }
        0x0F => {
            let o2 = cur.take()?;
            match o2 {
                0x38 => {
                    let o = cur.take()?;
                    if !valid_0f38(o) {
                        return Err(inv(OpcodeMap::ThreeByte38, o));
                    }
                    (OpcodeMap::ThreeByte38, o)
                }
                0x3A => {
                    let o = cur.take()?;
                    if !valid_0f3a(o) {
                        return Err(inv(OpcodeMap::ThreeByte3A, o));
                    }
                    (OpcodeMap::ThreeByte3A, o)
                }
                _ => (OpcodeMap::TwoByte, o2),
            }
        }
        _ => (OpcodeMap::OneByte, op),
    };

    let shape = shape(map, opcode)?;
    let modrm_raw = if shape.modrm { Some(cur.take()?) } else { None };
    // DB /6 with a memory operand (mod != 3) has no entry in the Intel SDM
    // opcode map (Vol. 2, Appendix A), and it is undefined in 64-bit mode.
    // objdump prints it as (bad). The register forms (DB F0-F7, fcomi) stay valid.
    if let Some(m) = modrm_raw {
        if matches!(map, OpcodeMap::OneByte) && opcode == 0xDB && (m >> 3) & 7 == 6 && m >> 6 != 3 {
            return Err(inv(map, opcode));
        }
    }
    let imm_kind = match modrm_raw {
        Some(m) if shape.group => group_imm(map, opcode, m)?,
        _ => shape.imm,
    };

    let rex = p.rex;
    let rex_r = (rex >> 2) & 1;
    let rex_b = rex & 1;
    let mut modrm = None;
    // mov to/from CR/DR (0F 20-23) always use the register form of ModRM.
    let force_reg = matches!(map, OpcodeMap::TwoByte) && (0x20..=0x23).contains(&opcode);
    // PadLock (0F A6 C0/C8/D0, 0F A7 C0-E8): register ModRM only.
    if matches!(map, OpcodeMap::TwoByte) && matches!(opcode, 0xA6 | 0xA7) && modrm_raw.is_some_and(|m| m >> 6 != 3) {
        return Err(DecodeError::Unsupported("PadLock"));
    }
    if let Some(raw) = modrm_raw {
        let md = if force_reg { 3 } else { raw >> 6 };
        let rm3 = raw & 7;
        let mut sib = None;
        let mut disp_len = 0usize;
        let mut rip = false;
        if md != 3 {
            disp_len = match md {
                1 => 1,
                2 => 4,
                _ => 0,
            };
            if rm3 == 4 {
                let s = cur.take()?;
                sib = Some(s);
                if md == 0 && s & 7 == 5 {
                    disp_len = 4;
                }
            } else if md == 0 && rm3 == 5 {
                rip = true;
                disp_len = 4;
            }
        }
        let disp_pos = cur.pos;
        cur.skip(disp_len)?;
        let disp = match disp_len {
            1 => i64::from(bytes[disp_pos] as i8),
            4 => i64::from(i32::from_le_bytes([
                bytes[disp_pos],
                bytes[disp_pos + 1],
                bytes[disp_pos + 2],
                bytes[disp_pos + 3],
            ])),
            _ => 0,
        };
        modrm = Some(Modrm {
            raw,
            md,
            reg: ((raw >> 3) & 7) | (rex_r << 3),
            rm: rm3 | (rex_b << 3),
            sib,
            disp,
            rip,
        });
    }

    let imm_start = cur.pos;
    let n = imm_len(imm_kind, &p)?;
    cur.skip(n)?;
    let len = cur.pos;
    let imm = &bytes[imm_start..len];

    let ctx = Ctx {
        address,
        len,
        p,
        modrm,
        imm_kind,
        imm,
    };
    let built = build(&ctx, map, opcode)?;

    Ok(Insn {
        address,
        len,
        class: built.class,
        mnemonic: built.mnemonic,
        operands: built.ops,
        implicit_writes: built.implicit,
        lock: p.lock,
        prefix_len,
    })
}

/// VEX (`C4`/`C5`) instructions. The opcode table (`x86_vex`) gives the
/// immediate length and which encodings Capstone 5 accepts; undefined
/// encodings are [`DecodeError::InvalidOpcode`]. The result has class
/// [`Class::Other`], mnemonic `"(vex)"` and, for a memory ModRM, the memory
/// operand (access read+write, width 0). A REX or `F0` prefix before VEX is
/// invalid.
fn decode_vex(
    bytes: &[u8],
    address: u64,
    mut cur: Cursor,
    mut p: Prefixes,
    prefix_len: usize,
    first: u8,
) -> Result<Insn, DecodeError> {
    let bad = || inv(OpcodeMap::OneByte, first);
    if p.rex != 0 || (p.lock && !p.rep_after_lock) {
        return Err(bad());
    }
    let (map, w, r, x, b, vvvv, l, pp);
    let b1 = cur.take()?;
    if first == 0xC5 {
        map = 1u8;
        w = 0u8;
        r = (!b1 >> 7) & 1;
        x = 0u8;
        b = 0u8;
        vvvv = (!b1 >> 3) & 15;
        l = (b1 >> 2) & 1;
        pp = b1 & 3;
    } else {
        let b2 = cur.take()?;
        map = b1 & 0x1F;
        r = (!b1 >> 7) & 1;
        x = (!b1 >> 6) & 1;
        b = (!b1 >> 5) & 1;
        w = b2 >> 7;
        vvvv = (!b2 >> 3) & 15;
        l = (b2 >> 2) & 1;
        pp = b2 & 3;
    }
    let maps = if first == 0x8F { 8..=10 } else { 1..=3 };
    if !maps.contains(&map) {
        return Err(bad());
    }
    let opcode = cur.take()?;
    let (imm, _writes, kills, valid) = crate::x86_vex::lookup(map, pp, opcode).ok_or_else(bad)?;
    let v = usize::from(vvvv != 0);
    let combo = (usize::from(l) * 2 + usize::from(w)) * 2 + v;
    p.rex = 0x40 | (w << 3) | (r << 2) | (x << 1) | b;
    let mut modrm = None;
    if map == 1 && opcode == 0x77 {
        if !crate::x86_vex::valid(&valid, combo * 24) {
            return Err(bad());
        }
    } else {
        let raw = cur.take()?;
        let md = raw >> 6;
        let rm3 = raw & 7;
        let mut sib = None;
        let mut disp_len = 0usize;
        let mut rip = false;
        if md != 3 {
            disp_len = match md {
                1 => 1,
                2 => 4,
                _ => 0,
            };
            if rm3 == 4 {
                let s = cur.take()?;
                sib = Some(s);
                if md == 0 && s & 7 == 5 {
                    disp_len = 4;
                }
            } else if md == 0 && rm3 == 5 {
                rip = true;
                disp_len = 4;
            }
        }
        let form = if md == 3 { 0 } else if sib.is_some() { 2 } else { 1 };
        if !crate::x86_vex::valid(&valid, (combo * 3 + form) * 8 + usize::from((raw >> 3) & 7)) {
            return Err(bad());
        }
        let kills = if form == 0 { kills & 15 } else { kills >> 4 };
        let conditions = [r != 0, x != 0, b != 0, vvvv >= 8];
        if conditions.iter().enumerate().any(|(i, &c)| c && kills >> i & 1 != 0) {
            return Err(bad());
        }
        let disp_pos = cur.pos;
        cur.skip(disp_len)?;
        let disp = match disp_len {
            1 => i64::from(bytes[disp_pos] as i8),
            4 => i64::from(i32::from_le_bytes([
                bytes[disp_pos],
                bytes[disp_pos + 1],
                bytes[disp_pos + 2],
                bytes[disp_pos + 3],
            ])),
            _ => 0,
        };
        modrm = Some(Modrm {
            raw,
            md,
            reg: ((raw >> 3) & 7) | (r << 3),
            rm: rm3 | (b << 3),
            sib,
            disp,
            rip,
        });
    }
    let imm_start = cur.pos;
    cur.skip(usize::from(imm))?;
    let len = cur.pos;
    let ctx = Ctx { address, len, p, modrm, imm_kind: Imm::Empty, imm: &bytes[imm_start..len] };
    let mut ops = Vec::new();
    if let Some(m) = modrm {
        if m.md != 3 {
            ops.push(ctx.mem_op(m, 0, Access::READ_WRITE));
        }
    }
    Ok(Insn {
        address,
        len,
        class: Class::Other,
        mnemonic: if first == 0x8F { "(xop)" } else { "(vex)" },
        operands: ops,
        implicit_writes: Vec::new(),
        lock: false,
        prefix_len,
    })
}

/// EVEX (`62`) instructions, validated and sized by the `x86_evex` table
/// (see there for the model). Class [`Class::Other`], mnemonic `"(evex)"`,
/// and the memory operand for a memory ModRM. A REX or `F0` prefix before
/// EVEX is invalid, as are the reserved bits of P0 (3:2) and P1 (bit 2 = 0).
fn decode_evex(bytes: &[u8], address: u64, mut cur: Cursor, mut p: Prefixes, prefix_len: usize) -> Result<Insn, DecodeError> {
    let bad = || inv(OpcodeMap::OneByte, 0x62);
    if p.rex != 0 || (p.lock && !p.rep_after_lock) {
        return Err(bad());
    }
    let p0 = cur.take()?;
    let p1 = cur.take()?;
    let p2 = cur.take()?;
    if p0 & 0x0C != 0 || p1 & 0x04 == 0 {
        return Err(bad());
    }
    let opcode = cur.take()?;
    let (imm, _writes, kills, valid) = crate::x86_evex::lookup(p0 & 3, p1 & 3, opcode).ok_or_else(bad)?;
    let raw = cur.take()?;
    let md = raw >> 6;
    let rm3 = raw & 7;
    let mut sib = None;
    let mut disp_len = 0usize;
    let mut rip = false;
    if md != 3 {
        disp_len = match md {
            1 => 1,
            2 => 4,
            _ => 0,
        };
        if rm3 == 4 {
            let s = cur.take()?;
            sib = Some(s);
            if md == 0 && s & 7 == 5 {
                disp_len = 4;
            }
        } else if md == 0 && rm3 == 5 {
            rip = true;
            disp_len = 4;
        }
    }
    let form = if md == 3 { 0 } else if sib.is_some() { 2 } else { 1 };
    let w = usize::from(p1 >> 7);
    let ll = usize::from((p2 >> 5) & 3);
    let b = usize::from((p2 >> 4) & 1);
    let bit = (((w * 4 + ll) * 2 + b) * 3 + form) * 8 + usize::from((raw >> 3) & 7);
    if valid[bit / 64] >> (bit % 64) & 1 == 0 {
        return Err(bad());
    }
    let aaa = p2 & 7;
    let conditions = [
        aaa == 0,
        p2 & 0x80 != 0,
        (!p1 >> 3) & 15 != 0,
        p2 & 0x08 == 0,
        p0 & 0x80 == 0,
        p0 & 0x10 == 0,
        p0 & 0x20 == 0,
        p0 & 0x40 == 0,
        aaa != 0,
    ];
    let kills = kills[usize::from((raw >> 3) & 7)];
    let kills = if form == 0 { kills & 0x1FF } else { kills >> 9 };
    if conditions.iter().enumerate().any(|(i, &c)| c && kills >> i & 1 != 0) {
        return Err(bad());
    }
    let disp_pos = cur.pos;
    cur.skip(disp_len)?;
    let disp = match disp_len {
        1 => i64::from(bytes[disp_pos] as i8),
        4 => i64::from(i32::from_le_bytes([bytes[disp_pos], bytes[disp_pos + 1], bytes[disp_pos + 2], bytes[disp_pos + 3]])),
        _ => 0,
    };
    let (r, x, bb) = ((!p0 >> 7) & 1, (!p0 >> 6) & 1, (!p0 >> 5) & 1);
    p.rex = 0x40 | ((p1 >> 7) << 3) | (r << 2) | (x << 1) | bb;
    let modrm = Modrm { raw, md, reg: ((raw >> 3) & 7) | (r << 3), rm: rm3 | (bb << 3), sib, disp, rip };
    let imm_start = cur.pos;
    cur.skip(usize::from(imm))?;
    let len = cur.pos;
    let ctx = Ctx { address, len, p, modrm: Some(modrm), imm_kind: Imm::Empty, imm: &bytes[imm_start..len] };
    let mut ops = Vec::new();
    if md != 3 {
        ops.push(ctx.mem_op(modrm, 0, Access::READ_WRITE));
    }
    Ok(Insn {
        address,
        len,
        class: Class::Other,
        mnemonic: "(evex)",
        operands: ops,
        implicit_writes: Vec::new(),
        lock: false,
        prefix_len,
    })
}

/// Decodes one instruction and converts it to the analysis record.
pub fn decode_instruction(bytes: &[u8], address: u64) -> Result<Instruction, DecodeError> {
    decode(bytes, address).map(|i| i.to_instruction())
}

// ---------------------------------------------------------------------------
// Decoder state
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
struct Prefixes {
    opsize: bool,
    addr32: bool,
    lock: bool,
    /// An F2/F3 prefix came after F0. Capstone then accepts VEX, EVEX and
    /// XOP despite the lock prefix.
    rep_after_lock: bool,
    /// 0, 0xF2 or 0xF3.
    rep: u8,
    fs_gs: Option<&'static str>,
    /// REX byte (0x40..=0x4F), or 0 when absent.
    rex: u8,
}

#[derive(Clone, Copy, Debug)]
struct Modrm {
    raw: u8,
    md: u8,
    /// ModRM.reg with REX.R applied (0..=15).
    reg: u8,
    /// ModRM.rm with REX.B applied (0..=15). For mod=3 this is the register.
    rm: u8,
    sib: Option<u8>,
    disp: i64,
    rip: bool,
}

impl Modrm {
    fn reg3(self) -> u8 {
        (self.raw >> 3) & 7
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Imm {
    Empty,
    /// imm8
    B,
    /// imm16
    W,
    /// imm16 with 66, otherwise imm32. Never widened by REX.W.
    Z,
    /// B8+r: imm64 with REX.W, imm16 with 66, otherwise imm32.
    Iv,
    /// A0..A3 moffs: 8 bytes, or 4 with 67.
    Moffs,
    /// C8 enter: imm16 + imm8.
    Enter,
    /// rel8
    Rel8,
    /// rel32
    Rel32,
    /// rel16 with 66, otherwise rel32 (`0F 80`-`8F` jcc and `C7 F8` xbegin;
    /// Capstone 5 honours 66 here but not for `E8`/`E9`).
    RelZ,
    /// `C2` ret imm16; Capstone 5 reads imm32 when both 66 and REX.W are set.
    RetW,
    /// `0F 78` register form: two imm8 bytes with 66 or F2 (extrq/insertq),
    /// none otherwise.
    Sse4a,
    /// `0F 78` memory form: as [`Imm::Sse4a`], but none with REX.W.
    Sse4aMem,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Result<u8, DecodeError> {
        self.bytes.get(self.pos).copied().ok_or(DecodeError::Truncated)
    }

    fn skip(&mut self, n: usize) -> Result<(), DecodeError> {
        let end = self.pos + n;
        if end > MAX_LEN {
            return Err(DecodeError::TooLong);
        }
        if end > self.bytes.len() {
            return Err(DecodeError::Truncated);
        }
        self.pos = end;
        Ok(())
    }

    fn take(&mut self) -> Result<u8, DecodeError> {
        let b = self.peek()?;
        self.skip(1)?;
        Ok(b)
    }
}

struct Built {
    class: Class,
    mnemonic: &'static str,
    ops: Vec<Operand>,
    implicit: Vec<&'static str>,
}

impl Built {
    fn new(class: Class, mnemonic: &'static str, ops: Vec<Operand>) -> Self {
        Built { class, mnemonic, ops, implicit: Vec::new() }
    }

    /// Adds implicit register writes, in the order given.
    fn with_implicit<S: AsRef<[&'static str]>>(mut self, regs: S) -> Self {
        self.implicit.extend_from_slice(regs.as_ref());
        self
    }

    /// Stack-pointer write of push, pop, call, ret and the other stack ops.
    fn with_rsp(self) -> Self {
        self.with_implicit(&["rsp"])
    }
}

struct Ctx<'a> {
    address: u64,
    len: usize,
    p: Prefixes,
    modrm: Option<Modrm>,
    imm_kind: Imm,
    imm: &'a [u8],
}

// ---------------------------------------------------------------------------
// Opcode tables
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Shape {
    modrm: bool,
    /// Immediate size depends on ModRM (see [`group_imm`]).
    group: bool,
    imm: Imm,
}

fn inv(map: OpcodeMap, opcode: u8) -> DecodeError {
    DecodeError::InvalidOpcode { map, opcode }
}

fn plain(modrm: bool, imm: Imm) -> Shape {
    Shape { modrm, group: false, imm }
}

fn group() -> Shape {
    Shape { modrm: true, group: true, imm: Imm::Empty }
}

fn shape(map: OpcodeMap, op: u8) -> Result<Shape, DecodeError> {
    match map {
        OpcodeMap::OneByte => one_byte_shape(op),
        OpcodeMap::TwoByte => two_byte_shape(op),
        OpcodeMap::ThreeByte38 => Ok(plain(true, Imm::Empty)),
        OpcodeMap::ThreeByte3A => Ok(plain(true, Imm::B)),
    }
}

fn one_byte_shape(op: u8) -> Result<Shape, DecodeError> {
    let bad = || inv(OpcodeMap::OneByte, op);
    let s = match op {
        0x00..=0x3F => match op & 7 {
            0..=3 => plain(true, Imm::Empty),
            4 => plain(false, Imm::B),
            5 => plain(false, Imm::Z),
            _ => return Err(bad()),
        },
        0x50..=0x5F => plain(false, Imm::Empty),
        0x60 | 0x61 => return Err(bad()),
        0x62 => return Err(DecodeError::Unsupported("EVEX (62)")),
        0x63 => plain(true, Imm::Empty),
        0x68 => plain(false, Imm::Z),
        0x69 => plain(true, Imm::Z),
        0x6A => plain(false, Imm::B),
        0x6B => plain(true, Imm::B),
        0x6C..=0x6F => plain(false, Imm::Empty),
        0x70..=0x7F => plain(false, Imm::Rel8),
        0x80 | 0x81 | 0x83 => group(),
        0x82 | 0x9A | 0xCE | 0xD4 | 0xD6 | 0xEA => return Err(bad()),
        0xD5 => return Err(DecodeError::Unsupported("REX2 (APX)")),
        0x84..=0x8E => plain(true, Imm::Empty),
        0x8F => group(),
        0x90..=0x99 | 0x9B..=0x9F => plain(false, Imm::Empty),
        0xA0..=0xA3 => plain(false, Imm::Moffs),
        0xA4..=0xA7 | 0xAA..=0xAF => plain(false, Imm::Empty),
        0xA8 => plain(false, Imm::B),
        0xA9 => plain(false, Imm::Z),
        0xB0..=0xB7 => plain(false, Imm::B),
        0xB8..=0xBF => plain(false, Imm::Iv),
        0xC0 | 0xC1 => plain(true, Imm::B),
        0xC2 => plain(false, Imm::RetW),
        0xC3 => plain(false, Imm::Empty),
        0xC4 | 0xC5 => return Err(DecodeError::Unsupported("VEX (C4/C5)")),
        0xC6 | 0xC7 => group(),
        0xC8 => plain(false, Imm::Enter),
        0xC9 | 0xCB | 0xCC | 0xCF => plain(false, Imm::Empty),
        0xCA => plain(false, Imm::W),
        0xCD => plain(false, Imm::B),
        0xD0..=0xD3 => plain(true, Imm::Empty),
        0xD7 => plain(false, Imm::Empty),
        0xD8..=0xDF => plain(true, Imm::Empty),
        0xE0..=0xE3 => plain(false, Imm::Rel8),
        0xE4..=0xE7 => plain(false, Imm::B),
        0xE8 | 0xE9 => plain(false, Imm::Rel32),
        0xEB => plain(false, Imm::Rel8),
        0xEC..=0xEF => plain(false, Imm::Empty),
        0xF1 | 0xF4 | 0xF5 | 0xF8..=0xFD => plain(false, Imm::Empty),
        0xF6 | 0xF7 => group(),
        0xFE | 0xFF => group(),
        // 0x0F and prefix bytes are handled by the caller and cannot reach here.
        _ => return Err(bad()),
    };
    Ok(s)
}

fn two_byte_shape(op: u8) -> Result<Shape, DecodeError> {
    let bad = || inv(OpcodeMap::TwoByte, op);
    let s = match op {
        0x00..=0x03 => plain(true, Imm::Empty),
        0x04 | 0x0A | 0x0C => return Err(bad()),
        0x05..=0x09 | 0x0B | 0x0E => plain(false, Imm::Empty),
        0x0D => plain(true, Imm::Empty),
        // 3DNow!: ModRM followed by an opcode-suffix byte (checked in `two_byte`).
        0x0F => plain(true, Imm::B),
        0x10..=0x23 => plain(true, Imm::Empty),
        0x24..=0x27 => return Err(bad()),
        0x28..=0x2F => plain(true, Imm::Empty),
        0x30..=0x35 => plain(false, Imm::Empty),
        0x36 => return Err(bad()),
        0x37 => plain(false, Imm::Empty),
        0x38..=0x3F => return Err(bad()),
        0x40..=0x6F => plain(true, Imm::Empty),
        0x70..=0x73 => plain(true, Imm::B),
        0x74..=0x76 => plain(true, Imm::Empty),
        0x77 => plain(false, Imm::Empty),
        // 66/F2 0F 78: SSE4a extrq/insertq with two imm8 bytes.
        0x78 => group(),
        0x79 => plain(true, Imm::Empty),
        0x7A | 0x7B => return Err(bad()),
        0x7C..=0x7F => plain(true, Imm::Empty),
        0x80 | 0x81 => plain(false, Imm::RelZ),
        0x82..=0x8F => plain(false, Imm::Rel32),
        0x90..=0x9F => plain(true, Imm::Empty),
        0xA0..=0xA2 => plain(false, Imm::Empty),
        0xA3 => plain(true, Imm::Empty),
        0xA4 => plain(true, Imm::B),
        0xA5 => plain(true, Imm::Empty),
        // PadLock (VIA xstore/xcrypt/xsha*/montmul), not decoded.
        // register-form ModRM selects the instruction (3 bytes in all).
        0xA6 | 0xA7 => plain(true, Imm::Empty),
        0xA8..=0xAA => plain(false, Imm::Empty),
        0xAB => plain(true, Imm::Empty),
        0xAC => plain(true, Imm::B),
        0xAD..=0xB8 => plain(true, Imm::Empty),
        // ud1 and ud0 decode without a ModRM byte (Capstone 5).
        0xB9 | 0xFF => plain(false, Imm::Empty),
        0xBA => group(),
        0xBB..=0xC1 => plain(true, Imm::Empty),
        0xC2 => plain(true, Imm::B),
        0xC3 => plain(true, Imm::Empty),
        0xC4..=0xC6 => plain(true, Imm::B),
        0xC7 => plain(true, Imm::Empty),
        0xC8..=0xCF => plain(false, Imm::Empty),
        0xD0..=0xFE => plain(true, Imm::Empty),
    };
    Ok(s)
}

/// Immediate kind for opcodes whose immediate depends on ModRM.
fn group_imm(map: OpcodeMap, op: u8, m: u8) -> Result<Imm, DecodeError> {
    let reg = (m >> 3) & 7;
    let bad = || inv(map, op);
    match (map, op) {
        (OpcodeMap::OneByte, 0x80 | 0x83) => Ok(Imm::B),
        (OpcodeMap::OneByte, 0x81) => Ok(Imm::Z),
        (OpcodeMap::OneByte, 0x8F) => {
            if reg == 0 {
                Ok(Imm::Empty)
            } else {
                Err(DecodeError::Unsupported("XOP (8F with ModRM.reg != 0)"))
            }
        }
        // C6 /0 mov imm8; C6 F8 ib = xabort.
        (OpcodeMap::OneByte, 0xC6) => {
            if reg == 0 || m == 0xF8 {
                Ok(Imm::B)
            } else {
                Err(bad())
            }
        }
        // C7 /0 mov imm32; C7 F8 rel32 = xbegin.
        (OpcodeMap::OneByte, 0xC7) => {
            if reg == 0 {
                Ok(Imm::Z)
            } else if m == 0xF8 {
                Ok(Imm::RelZ)
            } else {
                Err(bad())
            }
        }
        (OpcodeMap::OneByte, 0xF6) => Ok(if reg < 2 { Imm::B } else { Imm::Empty }),
        (OpcodeMap::OneByte, 0xF7) => Ok(if reg < 2 { Imm::Z } else { Imm::Empty }),
        (OpcodeMap::OneByte, 0xFE) => {
            if reg < 2 {
                Ok(Imm::Empty)
            } else {
                Err(bad())
            }
        }
        (OpcodeMap::OneByte, 0xFF) => {
            if reg < 7 {
                Ok(Imm::Empty)
            } else {
                Err(bad())
            }
        }
        // 0F 78 with 66 or F2: extrq/insertq imm8, imm8. Capstone 5 drops the
        // immediates for a REX.W memory form.
        (OpcodeMap::TwoByte, 0x78) => Ok(if m >> 6 == 3 { Imm::Sse4a } else { Imm::Sse4aMem }),
        // 0F BA /4-/7: bt, bts, btr, btc with imm8.
        (OpcodeMap::TwoByte, 0xBA) => {
            if reg >= 4 {
                Ok(Imm::B)
            } else {
                Err(bad())
            }
        }
        _ => Err(bad()),
    }
}

/// 3DNow! opcode suffixes accepted after `0F 0F /r`. The suffix is the last
/// byte of the instruction (the `ib` immediate, after any displacement). The
/// Intel SDM does not document 3DNow!, so this list is not SDM-sourced. It
/// was taken from objdump's table and matches objdump on all 256 suffix
/// values with `0F 0F C0`.
///
/// 0C PI2FW, 0D PI2FD, 1C PF2IW, 1D PF2ID, 8A PFNACC, 8E PFPNACC, 90 PFCMPGE,
/// 94 PFMIN, 96 PFRCP, 97 PFRSQRT, 9A PFSUB, 9E PFADD, A0 PFCMPGT, A4 PFMAX,
/// A6 PFRCPIT1, A7 PFRSQIT1, AA PFSUBR, AE PFACC, B0 PFCMPEQ, B4 PFMUL,
/// B6 PFRCPIT2, B7 PMULHRW, BB PSWAPD, BF PAVGUSB.
pub const TDNOW_SUFFIXES: [u8; 24] = [
    0x0C, 0x0D, 0x1C, 0x1D, 0x8A, 0x8E, 0x90, 0x94, 0x96, 0x97, 0x9A, 0x9E, 0xA0, 0xA4, 0xA6,
    0xA7, 0xAA, 0xAE, 0xB0, 0xB4, 0xB6, 0xB7, 0xBB, 0xBF,
];

fn valid_0f38(o: u8) -> bool {
    matches!(
        o,
        0x00..=0x0B
            | 0x10
            | 0x14
            | 0x15
            | 0x17
            | 0x1C..=0x1E
            | 0x20..=0x25
            | 0x28..=0x2B
            | 0x30..=0x35
            | 0x37..=0x41
            | 0x80..=0x82
            | 0xC8..=0xCD
            | 0xCF
            | 0xDB..=0xDF
            | 0xF0
            | 0xF1
            | 0xF5
            | 0xF6
            | 0xF8
            | 0xF9
    )
}

fn valid_0f3a(o: u8) -> bool {
    matches!(
        o,
        0x08..=0x0F
            | 0x14..=0x17
            | 0x20..=0x22
            | 0x40..=0x42
            | 0x44
            | 0x60..=0x63
            | 0xCC
            | 0xCE
            | 0xCF
            | 0xDF
    )
}

fn imm_len(kind: Imm, p: &Prefixes) -> Result<usize, DecodeError> {
    Ok(match kind {
        Imm::Empty => 0,
        Imm::B | Imm::Rel8 => 1,
        Imm::W => 2,
        // REX.W takes precedence over 66: imm32 (sign-extended to 64 bits).
        Imm::Z => {
            if p.opsize && p.rex & 8 == 0 {
                2
            } else {
                4
            }
        }
        Imm::Iv => {
            if p.rex & 8 != 0 {
                8
            } else if p.opsize {
                2
            } else {
                4
            }
        }
        Imm::Moffs => {
            if p.addr32 {
                4
            } else {
                8
            }
        }
        Imm::Enter => 3,
        // A 66 prefix does not shorten `E8`/`E9` rel32 in 64-bit mode
        // (Intel behaviour, which Capstone follows).
        Imm::Rel32 => 4,
        Imm::RelZ => {
            if p.opsize && p.rex & 8 == 0 {
                2
            } else {
                4
            }
        }
        Imm::Sse4a => {
            if p.opsize || p.rep == 0xF2 {
                2
            } else {
                0
            }
        }
        Imm::Sse4aMem => {
            if (p.opsize || p.rep == 0xF2) && p.rex & 8 == 0 {
                2
            } else {
                0
            }
        }
        Imm::RetW => {
            if p.opsize && p.rex & 8 != 0 {
                4
            } else {
                2
            }
        }
    })
}

// Register names by hardware number (0..=15).
const R64: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const R32: [&str; 16] = [
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d",
    "r13d", "r14d", "r15d",
];
const R16: [&str; 16] = [
    "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w", "r13w",
    "r14w", "r15w",
];
const R8_REX: [&str; 16] = [
    "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b",
    "r13b", "r14b", "r15b",
];
/// Byte registers without REX: 4..=7 are ah, ch, dh, bh.
const R8_LEGACY: [&str; 8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];

const RIP: Reg = Reg { name: "rip", width: 8, canonical: "rip" };
const EIP: Reg = Reg { name: "eip", width: 4, canonical: "eip" };

/// Hardware register `n` (0..=15) at `width` bytes.
fn gpr(n: u8, width: u8, rex_present: bool) -> Reg {
    let i = usize::from(n & 15);
    let canonical = R64[i];
    match width {
        8 => Reg { name: R64[i], width: 8, canonical },
        4 => Reg { name: R32[i], width: 4, canonical },
        2 => Reg { name: R16[i], width: 2, canonical },
        _ => {
            if rex_present || i >= 8 {
                Reg { name: R8_REX[i], width: 1, canonical }
            } else {
                // ah/ch/dh/bh belong to the rax/rcx/rdx/rbx families.
                let canonical = if i >= 4 { R64[i - 4] } else { R64[i] };
                Reg { name: R8_LEGACY[i], width: 1, canonical }
            }
        }
    }
}

const JCC: [&str; 16] = [
    "jo", "jno", "jb", "jnb", "jz", "jnz", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge",
    "jle", "jg",
];
const SETCC: [&str; 16] = [
    "seto", "setno", "setb", "setnb", "setz", "setnz", "setbe", "seta", "sets", "setns", "setp",
    "setnp", "setl", "setge", "setle", "setg",
];
const CMOVCC: [&str; 16] = [
    "cmovo", "cmovno", "cmovb", "cmovnb", "cmovz", "cmovnz", "cmovbe", "cmova", "cmovs", "cmovns",
    "cmovp", "cmovnp", "cmovl", "cmovge", "cmovle", "cmovg",
];
/// ALU group in opcode order (00, 08, 10, ... 38 and the 80/81/83 reg field).
const ALU: [(&str, Class); 8] = [
    ("add", Class::Add),
    ("or", Class::Other),
    ("adc", Class::Other),
    ("sbb", Class::Other),
    ("and", Class::Other),
    ("sub", Class::Sub),
    ("xor", Class::Xor),
    ("cmp", Class::Cmp),
];
/// Segment registers by ModRM.reg value (`mov Sreg`, 8C/8E). 6 and 7 are
/// reserved and have no name.
const SREG: [&str; 8] = ["es", "cs", "ss", "ds", "fs", "gs", "", ""];

fn sreg_name(reg: u8) -> Option<&'static str> {
    SREG.get(usize::from(reg)).copied().filter(|s| !s.is_empty())
}

/// Segment register operand: 16 bits wide.
fn sreg_op(name: &'static str, access: Access) -> Operand {
    Operand {
        kind: OperandKind::Reg(Reg { name, width: 2, canonical: name }),
        access,
        size: 2,
    }
}

const SHIFT: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];
const GROUP3: [&str; 8] = ["test", "test", "not", "neg", "mul", "imul", "div", "idiv"];
const BT_GROUP: [&str; 4] = ["bt", "bts", "btr", "btc"];

// ---------------------------------------------------------------------------
// Operand construction
// ---------------------------------------------------------------------------

/// Picks the name for a width of 1, 2, 4 or 8 bytes from `[b, w, d, q]`.
fn sized(names: [&'static str; 4], width: u8) -> &'static str {
    match width {
        1 => names[0],
        2 => names[1],
        4 => names[2],
        _ => names[3],
    }
}

/// Accumulator at `width` bytes: `al`, `ax`, `eax` or `rax`.
fn acc_name(width: u8) -> &'static str {
    sized(["al", "ax", "eax", "rax"], width)
}

/// RDX half of the `cwd`/`cdq`/`cqo` and `mul`/`div` pairs at `width` bytes.
fn dx_name(width: u8) -> &'static str {
    sized(["dl", "dx", "edx", "rdx"], width)
}

/// Implicit writes of one-operand `mul`/`imul`/`div`/`idiv` (F6/F7 /4-/7).
/// The byte forms write AX. The wider forms write the DX:AX pair.
fn muldiv_writes(width: u8) -> Vec<&'static str> {
    if width == 1 {
        vec!["ax"]
    } else {
        vec![acc_name(width), dx_name(width)]
    }
}

/// `xlat`: `AL <- [rbx + AL]`. Reads memory at rbx plus the AL index and
/// writes AL.
fn xlat(c: &Ctx) -> Built {
    let rex = c.rex_present();
    let mem = Mem {
        base: Some(gpr(3, c.addr_width(), rex)),
        index: Some(gpr(0, 1, rex)),
        scale: 1,
        disp: 0,
        rip_relative: false,
        segment: c.p.fs_gs,
        target: None,
    };
    let op = Operand { kind: OperandKind::Mem(mem), access: Access::READ, size: 1 };
    Built::new(Class::Other, "xlat", vec![op]).with_implicit(["al"])
}

/// String instructions `A4-A7` (movs, cmps) and `AA-AF` (stos, lods, scas).
///
/// Memory operands use the address-size registers (`rsi`/`rdi`, or `esi`/`edi`
/// with 67). The source operand takes the `fs`/`gs` override. Pointer
/// registers are written by movs, cmps, stos, lods and scas, and `rcx` is
/// written too when a `rep`, `repe` or `repne` prefix is present.
fn string_op(c: &Ctx, op: u8) -> Built {
    let (r, wr) = (Access::READ, Access::WRITE);
    let width = if op & 1 == 0 { 1 } else { c.opsize(false) };
    let rex = c.rex_present();
    let si = gpr(6, c.addr_width(), rex);
    let di = gpr(7, c.addr_width(), rex);
    let acc_reg = gpr(0, width, rex);
    let mem_at = |reg: Reg, access: Access, segment: Option<&'static str>| Operand {
        kind: OperandKind::Mem(Mem {
            base: Some(reg),
            index: None,
            scale: 1,
            disp: 0,
            rip_relative: false,
            segment,
            target: None,
        }),
        access,
        size: width,
    };
    let acc = |access: Access| Operand { kind: OperandKind::Reg(acc_reg), access, size: width };
    let src = c.p.fs_gs;
    // The class stays Other, as before this change (see the x86xcheck harness).
    let (name, ops, mut writes) = match op & 0xFE {
        0xA4 => (
            sized(["movsb", "movsw", "movsd", "movsq"], width),
            vec![mem_at(di, wr, None), mem_at(si, r, src)],
            vec![si.name, di.name],
        ),
        0xA6 => (
            sized(["cmpsb", "cmpsw", "cmpsd", "cmpsq"], width),
            vec![mem_at(si, r, src), mem_at(di, r, None)],
            vec![si.name, di.name],
        ),
        0xAA => (
            sized(["stosb", "stosw", "stosd", "stosq"], width),
            vec![mem_at(di, wr, None), acc(r)],
            vec![di.name],
        ),
        0xAC => (
            sized(["lodsb", "lodsw", "lodsd", "lodsq"], width),
            vec![acc(wr), mem_at(si, r, src)],
            vec![acc_reg.name, si.name],
        ),
        _ => (
            sized(["scasb", "scasw", "scasd", "scasq"], width),
            vec![acc(r), mem_at(di, r, None)],
            vec![di.name],
        ),
    };
    if c.p.rep != 0 {
        writes.push(c.addr_name(1));
    }
    Built::new(Class::Other, name, ops).with_implicit(writes)
}

/// INS and OUTS (6C-6F). INS stores the port value from DX to ES:[rdi]; the
/// ES segment is not reported. OUTS loads DS:[rsi] (the fs/gs override applies)
/// and writes it to the port in DX. Bit 1 of the opcode selects OUTS. 6C/6E are
/// bytes, 6D/6F are wider (66 selects 16 bits, otherwise 32). The pointer
/// register is written, and rcx too with a rep prefix.
fn io_string(c: &Ctx, op: u8) -> Built {
    let width = if op & 1 == 0 {
        1
    } else if c.p.opsize {
        2
    } else {
        4
    };
    let rex = c.rex_present();
    let dx = c.gpr_op(2, 2, Access::READ);
    let mem = |reg: Reg, access: Access, segment: Option<&'static str>| Operand {
        kind: OperandKind::Mem(Mem {
            base: Some(reg),
            index: None,
            scale: 1,
            disp: 0,
            rip_relative: false,
            segment,
            target: None,
        }),
        access,
        size: width,
    };
    let (name, ops, ptr) = if op & 2 == 0 {
        let di = gpr(7, c.addr_width(), rex);
        (
            sized(["insb", "insw", "insd", "insd"], width),
            vec![mem(di, Access::WRITE, None), dx],
            di.name,
        )
    } else {
        let si = gpr(6, c.addr_width(), rex);
        (
            sized(["outsb", "outsw", "outsd", "outsd"], width),
            vec![dx, mem(si, Access::READ, c.p.fs_gs)],
            si.name,
        )
    };
    let mut writes = vec![ptr];
    if c.p.rep != 0 {
        writes.push(c.addr_name(1));
    }
    Built::new(Class::Other, name, ops).with_implicit(writes)
}

/// IN and OUT. E4-E7 take an imm8 port, EC-EF take the port in DX. Bit 1 of
/// the opcode selects OUT and bit 3 selects the DX port. The accumulator is AL
/// for the byte forms, AX with 66, otherwise EAX. REX.W does not change it.
fn port_io(c: &Ctx, op: u8) -> Built {
    let width = if op & 1 == 0 {
        1
    } else if c.p.opsize {
        2
    } else {
        4
    };
    let is_out = op & 2 != 0;
    let acc = c.gpr_op(0, width, if is_out { Access::READ } else { Access::WRITE });
    let port = if op & 8 == 0 {
        c.imm_op(false)
    } else {
        c.gpr_op(2, 2, Access::READ)
    };
    if is_out {
        Built::new(Class::Other, "out", vec![port, acc])
    } else {
        Built::new(Class::Other, "in", vec![acc, port])
    }
}

fn read_unsigned(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0u64, |acc, &b| (acc << 8) | u64::from(b))
}

fn sign_extend(raw: u64, n: usize) -> i64 {
    if n == 0 {
        return 0;
    }
    let shift = (64 - 8 * n) as u32;
    ((raw << shift) as i64) >> shift
}

impl Ctx<'_> {
    fn rex_present(&self) -> bool {
        self.p.rex != 0
    }

    fn rex_b(&self) -> u8 {
        (self.p.rex & 1) << 3
    }

    /// Operand width: 1 for byte forms, else REX.W 8, 66 2, otherwise 4.
    fn opsize(&self, byte: bool) -> u8 {
        if byte {
            1
        } else if self.p.rex & 8 != 0 {
            8
        } else if self.p.opsize {
            2
        } else {
            4
        }
    }

    /// Default-64 operand width for push, pop, call and jmp indirect.
    fn stack(&self) -> u8 {
        if self.p.opsize { 2 } else { 8 }
    }

    fn mrm(&self) -> Result<Modrm, DecodeError> {
        self.modrm.ok_or(DecodeError::Truncated)
    }

    /// Width in bytes of the address registers: 4 with 67, otherwise 8.
    fn addr_width(&self) -> u8 {
        if self.p.addr32 { 4 } else { 8 }
    }

    /// Address-size name of GPR `n` (`rcx`, or `ecx` with 67).
    fn addr_name(&self, n: u8) -> &'static str {
        gpr(n, self.addr_width(), self.rex_present()).name
    }

    fn mask(&self, v: u64) -> u64 {
        if self.p.addr32 { v & 0xFFFF_FFFF } else { v }
    }

    fn gpr_op(&self, n: u8, width: u8, access: Access) -> Operand {
        Operand {
            kind: OperandKind::Reg(gpr(n, width, self.rex_present())),
            access,
            size: width,
        }
    }

    fn reg_op(&self, m: Modrm, width: u8, access: Access) -> Operand {
        self.gpr_op(m.reg, width, access)
    }

    fn rm_op(&self, m: Modrm, width: u8, access: Access) -> Operand {
        if m.md == 3 {
            self.gpr_op(m.rm, width, access)
        } else {
            self.mem_op(m, width, access)
        }
    }

    fn mem_op(&self, m: Modrm, size: u8, access: Access) -> Operand {
        Operand { kind: OperandKind::Mem(self.mem(m)), access, size }
    }

    fn mem(&self, m: Modrm) -> Mem {
        let aw: u8 = if self.p.addr32 { 4 } else { 8 };
        let rex_present = self.rex_present();
        let mut base = None;
        let mut index = None;
        let mut scale = 1u8;
        if m.rip {
            base = Some(if aw == 4 { EIP } else { RIP });
        } else if let Some(sib) = m.sib {
            scale = 1 << (sib >> 6);
            let rex_x = (self.p.rex >> 1) & 1;
            let idx = ((sib >> 3) & 7) | (rex_x << 3);
            // Index 100 without REX.X means "no index" (also with scale).
            if idx != 4 {
                index = Some(gpr(idx, aw, rex_present));
            }
            let b = sib & 7;
            // base 101 with mod 00 means disp32 and no base.
            if !(b == 5 && m.md == 0) {
                base = Some(gpr(b | self.rex_b(), aw, rex_present));
            }
        } else {
            base = Some(gpr(m.rm, aw, rex_present));
        }

        let seg = self.p.fs_gs;
        let target = if m.rip {
            if seg.is_none() {
                let end = self.address.wrapping_add(self.len as u64);
                Some(self.mask(end.wrapping_add_signed(m.disp)))
            } else {
                None
            }
        } else if base.is_none() && index.is_none() && seg.is_none() {
            Some(self.mask(m.disp as u64))
        } else {
            None
        };
        Mem {
            base,
            index,
            scale,
            disp: m.disp,
            rip_relative: m.rip,
            segment: seg,
            target,
        }
    }

    /// Moffs memory operand (A0..A3): absolute address, no registers.
    fn moffs_op(&self, size: u8, access: Access) -> Operand {
        let v = read_unsigned(self.imm);
        let seg = self.p.fs_gs;
        Operand {
            kind: OperandKind::Mem(Mem {
                base: None,
                index: None,
                scale: 1,
                disp: v as i64,
                rip_relative: false,
                segment: seg,
                target: if seg.is_none() { Some(v) } else { None },
            }),
            access,
            size,
        }
    }

    /// Immediate operand from the encoded immediate bytes.
    fn imm_op(&self, sign: bool) -> Operand {
        let n = self.imm.len();
        let raw = read_unsigned(self.imm);
        let v = if sign { sign_extend(raw, n) } else { raw as i64 };
        Operand {
            kind: OperandKind::Imm(v),
            access: Access::READ,
            size: n as u8,
        }
    }

    /// Absolute branch target from the rel8/rel32 bytes.
    fn target_op(&self) -> Operand {
        let rel = sign_extend(read_unsigned(self.imm), self.imm.len());
        let target = self
            .address
            .wrapping_add(self.len as u64)
            .wrapping_add_signed(rel);
        Operand { kind: OperandKind::Target(target), access: Access::NONE, size: 0 }
    }
}

/// Fallback for valid opcodes without operand semantics: the ModRM memory
/// operand (read and written, width unknown) and any non-branch immediate.
fn unmodelled(c: &Ctx) -> Built {
    let mut ops = Vec::new();
    if let Some(m) = c.modrm {
        if m.md != 3 {
            ops.push(c.mem_op(m, 0, Access::READ_WRITE));
        }
    }
    if !c.imm.is_empty() && !matches!(c.imm_kind, Imm::Rel8 | Imm::Rel32 | Imm::RelZ) {
        ops.push(c.imm_op(false));
    }
    Built::new(Class::Other, "(unmodelled)", ops)
}

fn build(c: &Ctx, map: OpcodeMap, op: u8) -> Result<Built, DecodeError> {
    match map {
        OpcodeMap::OneByte => one_byte(c, op),
        OpcodeMap::TwoByte => Ok(two_byte(c, op)?),
        OpcodeMap::ThreeByte38 | OpcodeMap::ThreeByte3A => Ok(unmodelled(c)),
    }
}

fn one_byte(c: &Ctx, op: u8) -> Result<Built, DecodeError> {
    let w = c.opsize(false);
    let stack = c.stack();
    let (r, wr, rw, none) = (Access::READ, Access::WRITE, Access::READ_WRITE, Access::NONE);
    let inv_op = || inv(OpcodeMap::OneByte, op);

    let built = match op {
        // ALU block. Low 3 bits 6/7 are invalid in 64-bit mode.
        0x00..=0x3F if op & 7 <= 5 => {
            let (mnem, class) = ALU[usize::from(op >> 3)];
            let dst = if class == Class::Cmp { r } else { rw };
            match op & 7 {
                0 | 1 => {
                    let width = if op & 1 == 0 { 1 } else { w };
                    let m = c.mrm()?;
                    Built::new(class, mnem, vec![c.rm_op(m, width, dst), c.reg_op(m, width, r)])
                }
                2 | 3 => {
                    let width = if op & 1 == 0 { 1 } else { w };
                    let m = c.mrm()?;
                    Built::new(class, mnem, vec![c.reg_op(m, width, dst), c.rm_op(m, width, r)])
                }
                4 => Built::new(class, mnem, vec![c.gpr_op(0, 1, dst), c.imm_op(false)]),
                _ => Built::new(class, mnem, vec![c.gpr_op(0, w, dst), c.imm_op(w == 8)]),
            }
        }
        0x50..=0x57 => {
            let reg = (op & 7) | c.rex_b();
            Built::new(Class::Push, "push", vec![c.gpr_op(reg, stack, r)]).with_rsp()
        }
        0x58..=0x5F => {
            let reg = (op & 7) | c.rex_b();
            Built::new(Class::Pop, "pop", vec![c.gpr_op(reg, stack, wr)]).with_rsp()
        }
        0x63 => {
            let m = c.mrm()?;
            Built::new(Class::Mov, "movsxd", vec![c.reg_op(m, w, wr), c.rm_op(m, 4, r)])
        }
        0x68 => Built::new(Class::Push, "push", vec![c.imm_op(true)]).with_rsp(),
        0x6A => Built::new(Class::Push, "push", vec![c.imm_op(true)]).with_rsp(),
        0x69 => {
            let m = c.mrm()?;
            Built::new(
                Class::Other,
                "imul",
                vec![c.reg_op(m, w, wr), c.rm_op(m, w, r), c.imm_op(w == 8)],
            )
        }
        0x6B => {
            let m = c.mrm()?;
            Built::new(
                Class::Other,
                "imul",
                vec![c.reg_op(m, w, wr), c.rm_op(m, w, r), c.imm_op(true)],
            )
        }
        0x6C..=0x6F => io_string(c, op),
        0x70..=0x7F => Built::new(Class::Jcc, JCC[usize::from(op & 0xF)], vec![c.target_op()]),
        // Group 1: 80 (byte), 81 (word/dword/qword), 83 (imm8 sign-extended).
        0x80 | 0x81 | 0x83 => {
            let m = c.mrm()?;
            let width = if op == 0x80 { 1 } else { w };
            let (mnem, class) = ALU[usize::from(m.reg3())];
            let dst = if class == Class::Cmp { r } else { rw };
            let sign = op == 0x83 || (op == 0x81 && width == 8);
            Built::new(class, mnem, vec![c.rm_op(m, width, dst), c.imm_op(sign)])
        }
        0x84 | 0x85 => {
            let width = if op == 0x84 { 1 } else { w };
            let m = c.mrm()?;
            Built::new(Class::Test, "test", vec![c.rm_op(m, width, r), c.reg_op(m, width, r)])
        }
        0x86 | 0x87 => {
            let width = if op == 0x86 { 1 } else { w };
            let m = c.mrm()?;
            Built::new(Class::Other, "xchg", vec![c.rm_op(m, width, rw), c.reg_op(m, width, rw)])
        }
        0x88 | 0x89 => {
            let width = if op == 0x88 { 1 } else { w };
            let m = c.mrm()?;
            Built::new(Class::Mov, "mov", vec![c.rm_op(m, width, wr), c.reg_op(m, width, r)])
        }
        0x8A | 0x8B => {
            let width = if op == 0x8A { 1 } else { w };
            let m = c.mrm()?;
            Built::new(Class::Mov, "mov", vec![c.reg_op(m, width, wr), c.rm_op(m, width, r)])
        }
        // mov r/m, Sreg (8C) and mov Sreg, r/m (8E). The segment register is
        // a 16-bit register operand (ModRM.reg). The memory form is 16-bit. The
        // register form uses the operand size, as objdump prints it (`%eax`).
        // reg 6 and 7 are not segment registers, so they stay unmodelled.
        0x8C | 0x8E if sreg_name(c.modrm.map_or(0, |m| m.reg3())).is_some() => {
            let m = c.mrm()?;
            let sr = SREG[usize::from(m.reg3())];
            let rm_width = if m.md == 3 { w } else { 2 };
            if op == 0x8C {
                Built::new(Class::Mov, "mov", vec![c.rm_op(m, rm_width, wr), sreg_op(sr, r)])
            } else {
                Built::new(Class::Mov, "mov", vec![sreg_op(sr, wr), c.rm_op(m, rm_width, r)])
            }
        }
        0x8D => {
            let m = c.mrm()?;
            if m.md == 3 {
                return Err(inv_op());
            }
            // The address is computed, not accessed.
            Built::new(Class::Lea, "lea", vec![c.reg_op(m, w, wr), c.mem_op(m, 0, none)])
        }
        0x8F => {
            let m = c.mrm()?;
            Built::new(Class::Pop, "pop", vec![c.rm_op(m, stack, wr)]).with_rsp()
        }
        0x90 => {
            if c.rex_b() != 0 {
                Built::new(Class::Other, "xchg", vec![c.gpr_op(8, w, rw), c.gpr_op(0, w, rw)])
            } else if c.p.rep == 0xF3 {
                Built::new(Class::Other, "pause", vec![])
            } else {
                Built::new(Class::Nop, "nop", vec![])
            }
        }
        0x91..=0x97 => Built::new(
            Class::Other,
            "xchg",
            vec![c.gpr_op((op & 7) | c.rex_b(), w, rw), c.gpr_op(0, w, rw)],
        ),
        0x98 => {
            let name = if c.p.rex & 8 != 0 {
                "cdqe"
            } else if c.p.opsize {
                "cbw"
            } else {
                "cwde"
            };
            Built::new(Class::Other, name, vec![]).with_implicit([acc_name(w)])
        }
        0x99 => {
            let name = if c.p.rex & 8 != 0 {
                "cqo"
            } else if c.p.opsize {
                "cwd"
            } else {
                "cdq"
            };
            Built::new(Class::Other, name, vec![]).with_implicit([dx_name(w)])
        }
        0x9B => Built::new(Class::Other, "fwait", vec![]),
        0x9C => Built::new(Class::Other, "pushf", vec![]).with_rsp(),
        0x9D => Built::new(Class::Other, "popf", vec![]).with_rsp(),
        0xA0..=0xA3 => {
            let size = if op & 1 == 0 { 1 } else { w };
            let name = if c.p.addr32 { "mov" } else { "movabs" };
            if op < 0xA2 {
                Built::new(Class::Mov, name, vec![c.gpr_op(0, size, wr), c.moffs_op(size, r)])
            } else {
                Built::new(Class::Mov, name, vec![c.moffs_op(size, wr), c.gpr_op(0, size, r)])
            }
        }
        0x9E => Built::new(Class::Other, "sahf", vec![]),
        0x9F => Built::new(Class::Other, "lahf", vec![]).with_implicit(["ah"]),
        0xA4..=0xA7 | 0xAA..=0xAF => string_op(c, op),
        0xA8 => Built::new(Class::Test, "test", vec![c.gpr_op(0, 1, r), c.imm_op(false)]),
        0xA9 => Built::new(Class::Test, "test", vec![c.gpr_op(0, w, r), c.imm_op(w == 8)]),
        0xB0..=0xB7 => {
            let reg = (op & 7) | c.rex_b();
            Built::new(Class::Mov, "mov", vec![c.gpr_op(reg, 1, wr), c.imm_op(false)])
        }
        0xB8..=0xBF => {
            let reg = (op & 7) | c.rex_b();
            let name = if c.p.rex & 8 != 0 { "movabs" } else { "mov" };
            Built::new(Class::Mov, name, vec![c.gpr_op(reg, w, wr), c.imm_op(false)])
        }
        0xC0 | 0xC1 => {
            let width = if op == 0xC0 { 1 } else { w };
            let m = c.mrm()?;
            Built::new(Class::Other, SHIFT[usize::from(m.reg3())], vec![c.rm_op(m, width, rw), c.imm_op(false)])
        }
        // DC /r with mod=3 and reg 2 or 3 is undefined (see `one_byte`).
        0xDC if c.modrm.is_some_and(|m| m.md == 3 && matches!(m.reg3(), 2 | 3)) => {
            return Err(inv_op());
        }
        0xD0..=0xD3 => {
            let width = if op & 1 == 0 { 1 } else { w };
            let m = c.mrm()?;
            let mut ops = vec![c.rm_op(m, width, rw)];
            if op >= 0xD2 {
                ops.push(c.gpr_op(1, 1, r));
            }
            Built::new(Class::Other, SHIFT[usize::from(m.reg3())], ops)
        }
        0xC2 => Built::new(Class::Ret, "ret", vec![c.imm_op(false)]).with_rsp(),
        0xC3 => Built::new(Class::Ret, "ret", vec![]).with_rsp(),
        // Group 11: C6 /0 mov byte, C6 F8 xabort; C7 /0 mov, C7 F8 xbegin.
        0xC6 | 0xC7 => {
            let m = c.mrm()?;
            if m.reg3() == 0 {
                let width = if op == 0xC6 { 1 } else { w };
                Built::new(Class::Mov, "mov", vec![c.rm_op(m, width, wr), c.imm_op(width == 8 && op == 0xC7)])
            } else if m.raw == 0xF8 && op == 0xC6 {
                Built::new(Class::Other, "xabort", vec![c.imm_op(false)])
            } else if m.raw == 0xF8 {
                Built::new(Class::Other, "xbegin", vec![c.target_op()])
            } else {
                unmodelled(c)
            }
        }
        0xC8 => {
            // enter imm16, imm8: frame size, then nesting level.
            let frame = Operand {
                kind: OperandKind::Imm(read_unsigned(&c.imm[..2]) as i64),
                access: r,
                size: 2,
            };
            let level = Operand { kind: OperandKind::Imm(i64::from(c.imm[2])), access: r, size: 1 };
            Built::new(Class::Other, "enter", vec![frame, level]).with_implicit(["rsp", "rbp"])
        }
        0xC9 => Built::new(Class::Other, "leave", vec![]).with_implicit(["rsp", "rbp"]),
        // int3 and int1 push a frame, so they write rsp like `int`.
        0xCC => Built::new(Class::Other, "int3", vec![]).with_rsp(),
        0xCD => Built::new(Class::Other, "int", vec![c.imm_op(false)]).with_rsp(),
        0xD7 => xlat(c),
        // x87 (D8-DF). Forms that are not modelled stay unmodelled.
        0xD8..=0xDF => x87(c, op).unwrap_or_else(|| unmodelled(c)),
        0xE4..=0xE7 | 0xEC..=0xEF => port_io(c, op),
        0xE0..=0xE2 => {
            let name = ["loopne", "loope", "loop"][usize::from(op - 0xE0)];
            Built::new(Class::Other, name, vec![c.target_op()]).with_implicit([c.addr_name(1)])
        }
        0xE3 => Built::new(Class::Other, "jrcxz", vec![c.target_op()]),
        0xE8 => Built::new(Class::Call, "call", vec![c.target_op()]).with_rsp(),
        0xE9 | 0xEB => Built::new(Class::Jmp, "jmp", vec![c.target_op()]),
        0xF1 => Built::new(Class::Other, "int1", vec![]).with_rsp(),
        0xF4 => Built::new(Class::Other, "hlt", vec![]),
        0xF5 => Built::new(Class::Other, "cmc", vec![]),
        0xF8 => Built::new(Class::Other, "clc", vec![]),
        0xF9 => Built::new(Class::Other, "stc", vec![]),
        0xFA => Built::new(Class::Other, "cli", vec![]),
        0xFB => Built::new(Class::Other, "sti", vec![]),
        0xFC => Built::new(Class::Other, "cld", vec![]),
        0xFD => Built::new(Class::Other, "std", vec![]),
        // Group 3: F6/F7 test (reg 0-1), not, neg, mul, imul, div, idiv.
        0xF6 | 0xF7 => {
            let width = if op == 0xF6 { 1 } else { w };
            let m = c.mrm()?;
            let reg = m.reg3();
            if reg < 2 {
                Built::new(Class::Test, "test", vec![c.rm_op(m, width, r), c.imm_op(op == 0xF7 && width == 8)])
            } else {
                let acc = if reg == 2 || reg == 3 { rw } else { r };
                let b = Built::new(Class::Other, GROUP3[usize::from(reg)], vec![c.rm_op(m, width, acc)]);
                if reg >= 4 {
                    b.with_implicit(muldiv_writes(width))
                } else {
                    b
                }
            }
        }
        // Group 4/5: inc/dec, indirect call/jmp, push.
        0xFE | 0xFF => {
            let width = if op == 0xFE { 1 } else { w };
            let m = c.mrm()?;
            match m.reg3() {
                0 => Built::new(Class::Other, "inc", vec![c.rm_op(m, width, rw)]),
                1 => Built::new(Class::Other, "dec", vec![c.rm_op(m, width, rw)]),
                2 if op == 0xFF => {
                    Built::new(Class::Call, "call", vec![c.rm_op(m, stack, r)]).with_rsp()
                }
                4 if op == 0xFF => Built::new(Class::Jmp, "jmp", vec![c.rm_op(m, stack, r)]),
                6 if op == 0xFF => Built::new(Class::Push, "push", vec![c.rm_op(m, stack, r)]).with_rsp(),
                _ => unmodelled(c),
            }
        }
        _ => unmodelled(c),
    };
    Ok(built)
}

fn two_byte(c: &Ctx, op: u8) -> Result<Built, DecodeError> {
    let w = c.opsize(false);
    let stack = c.stack();
    let (r, wr, rw, none) = (Access::READ, Access::WRITE, Access::READ_WRITE, Access::NONE);
    let built = match op {
        // Hint-NOP space. F3 0F 1E FA/FB are endbr64/endbr32.
        0x19..=0x1F => {
            if op == 0x1E && c.p.rep == 0xF3 {
                if let Some(m) = c.modrm {
                    if m.raw == 0xFA {
                        return Ok(Built::new(Class::Nop, "endbr64", vec![]));
                    }
                    if m.raw == 0xFB {
                        return Ok(Built::new(Class::Nop, "endbr32", vec![]));
                    }
                }
            }
            let m = c.mrm()?;
            Built::new(Class::Nop, "nop", vec![c.rm_op(m, w, none)])
        }
        0x40..=0x4F => {
            let m = c.mrm()?;
            Built::new(Class::Other, CMOVCC[usize::from(op & 0xF)], vec![c.reg_op(m, w, rw), c.rm_op(m, w, r)])
        }
        0x80..=0x8F => Built::new(Class::Jcc, JCC[usize::from(op & 0xF)], vec![c.target_op()]),
        // 0F 0F: 3DNow!. The last byte must be a defined 3DNow! suffix.
        0x0F => {
            if c.imm.first().is_some_and(|s| TDNOW_SUFFIXES.contains(s)) {
                unmodelled(c)
            } else {
                return Err(inv(OpcodeMap::TwoByte, op));
            }
        }
        0x90..=0x9F => {
            let m = c.mrm()?;
            Built::new(Class::Other, SETCC[usize::from(op & 0xF)], vec![c.rm_op(m, 1, wr)])
        }
        // cpuid writes eax, ebx, ecx, edx (32-bit names, as the SDM defines it).
        0xA2 => Built::new(Class::Other, "cpuid", vec![]).with_implicit(["eax", "ebx", "ecx", "edx"]),
        0xA0 => Built::new(Class::Push, "push", vec![]).with_rsp(),
        0xA8 => Built::new(Class::Push, "push", vec![]).with_rsp(),
        0xA1 | 0xA9 => Built::new(Class::Pop, "pop", vec![]).with_rsp(),
        // bt, bts, btr, btc with reg operand
        0xA3 | 0xAB | 0xB3 | 0xBB => {
            let (name, acc) = match op {
                0xA3 => ("bt", r),
                0xAB => ("bts", rw),
                0xB3 => ("btr", rw),
                _ => ("btc", rw),
            };
            let m = c.mrm()?;
            Built::new(Class::Other, name, vec![c.rm_op(m, w, acc), c.reg_op(m, w, r)])
        }
        0xA4 | 0xAC => {
            let name = if op == 0xA4 { "shld" } else { "shrd" };
            let m = c.mrm()?;
            Built::new(Class::Other, name, vec![c.rm_op(m, w, rw), c.reg_op(m, w, r), c.imm_op(false)])
        }
        0xA5 | 0xAD => {
            let name = if op == 0xA5 { "shld" } else { "shrd" };
            let m = c.mrm()?;
            Built::new(Class::Other, name, vec![c.rm_op(m, w, rw), c.reg_op(m, w, r), c.gpr_op(1, 1, r)])
        }
        0xAF => {
            let m = c.mrm()?;
            Built::new(Class::Other, "imul", vec![c.reg_op(m, w, wr), c.rm_op(m, w, r)])
        }
        0xB0 | 0xB1 => {
            let width = if op == 0xB0 { 1 } else { w };
            let m = c.mrm()?;
            // The accumulator is written when the compare fails, so it is listed.
            Built::new(Class::Other, "cmpxchg", vec![c.rm_op(m, width, rw), c.reg_op(m, width, r)])
                .with_implicit([acc_name(width)])
        }
        0xB6 | 0xB7 | 0xBE | 0xBF => {
            let src = if op & 1 == 0 { 1 } else { 2 };
            let name = if op < 0xBE { "movzx" } else { "movsx" };
            let m = c.mrm()?;
            Built::new(Class::Mov, name, vec![c.reg_op(m, w, wr), c.rm_op(m, src, r)])
        }
        0xB8 if c.p.rep == 0xF3 => {
            let m = c.mrm()?;
            Built::new(Class::Other, "popcnt", vec![c.reg_op(m, w, wr), c.rm_op(m, w, r)])
        }
        // Group 8: bt/bts/btr/btc with imm8 (reg 4..7).
        0xBA => {
            let m = c.mrm()?;
            let reg = m.reg3();
            if reg >= 4 {
                let acc = if reg == 4 { r } else { rw };
                Built::new(Class::Other, BT_GROUP[usize::from(reg - 4)], vec![c.rm_op(m, w, acc), c.imm_op(false)])
            } else {
                unmodelled(c)
            }
        }
        0xBC | 0xBD => {
            let rep = c.p.rep == 0xF3;
            let name = match (op, rep) {
                (0xBC, true) => "tzcnt",
                (0xBC, false) => "bsf",
                (_, true) => "lzcnt",
                (_, false) => "bsr",
            };
            let m = c.mrm()?;
            Built::new(Class::Other, name, vec![c.reg_op(m, w, wr), c.rm_op(m, w, r)])
        }
        // 0F 31 rdtsc writes edx:eax (32-bit names).
        0x31 => Built::new(Class::Other, "rdtsc", vec![]).with_implicit(["eax", "edx"]),
        // 0F C7 /1 with a memory operand: cmpxchg8b (REX.W clear) or cmpxchg16b
        // (REX.W set). The compare-exchange pair is rdx:rax, or edx:eax for 8b.
        // Other 0F C7 forms stay unmodelled.
        0xC7 => {
            let m = c.mrm()?;
            if m.reg3() == 1 && m.md != 3 {
                let (name, size, pair) = if c.p.rex & 8 != 0 {
                    ("cmpxchg16b", 16, ["rax", "rdx"])
                } else {
                    ("cmpxchg8b", 8, ["eax", "edx"])
                };
                Built::new(Class::Other, name, vec![c.mem_op(m, size, rw)]).with_implicit(pair)
            } else {
                unmodelled(c)
            }
        }
        0xC0 | 0xC1 => {
            let width = if op == 0xC0 { 1 } else { w };
            let m = c.mrm()?;
            Built::new(Class::Other, "xadd", vec![c.rm_op(m, width, rw), c.reg_op(m, width, rw)])
        }
        0xC8..=0xCF => {
            let reg = (op & 7) | c.rex_b();
            Built::new(Class::Other, "bswap", vec![c.gpr_op(reg, w, rw)])
        }
        // SSE/SSE2 forms (see `sse`). Anything else is unmodelled.
        _ => sse(c, op).unwrap_or_else(|| unmodelled(c)),
    };
    let _ = stack;
    Ok(built)
}

// ---------------------------------------------------------------------------
// SSE/SSE2 and x87 forms
// ---------------------------------------------------------------------------

/// XMM register names by hardware number (0..=15).
const XMM: [&str; 16] = [
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];

/// MMX register names (mm0..mm7).
const MM: [&str; 8] = ["mm0", "mm1", "mm2", "mm3", "mm4", "mm5", "mm6", "mm7"];

/// x87 stack register names. `st` is `st(0)`.
const ST: [&str; 8] = ["st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", "st(6)", "st(7)"];

/// x87 stack register `st(i)`, 10 bytes wide (extended precision). The
/// canonical name is `st` for every stack slot.
fn st_op(i: u8, access: Access) -> Operand {
    let name = ST[usize::from(i & 7)];
    Operand {
        kind: OperandKind::Reg(Reg { name, width: 10, canonical: "st" }),
        access,
        size: 10,
    }
}

impl Ctx<'_> {
    /// REX.W is set.
    fn rex_w(&self) -> bool {
        self.p.rex & 8 != 0
    }

    /// XMM register `n` (0..=15), 16 bytes wide.
    fn xmm_op(&self, n: u8, access: Access) -> Operand {
        let name = XMM[usize::from(n & 15)];
        Operand {
            kind: OperandKind::Reg(Reg { name, width: 16, canonical: name }),
            access,
            size: 16,
        }
    }

    /// MMX register `n` (mm0..mm7), 8 bytes wide. The field is masked to three
    /// bits; REX does not extend it.
    fn mm_op(&self, n: u8, access: Access) -> Operand {
        let name = MM[usize::from(n & 7)];
        Operand {
            kind: OperandKind::Reg(Reg { name, width: 8, canonical: name }),
            access,
            size: 8,
        }
    }

    /// ModRM.rm as an MMX register (mod 3) or a 64-bit memory operand.
    fn mm_rm_op(&self, m: Modrm, access: Access) -> Operand {
        if m.md == 3 {
            self.mm_op(m.rm, access)
        } else {
            self.mem_op(m, 8, access)
        }
    }

    /// ModRM.rm as an XMM register (mod 3) or a memory operand of `size` bytes.
    fn xmm_rm_op(&self, m: Modrm, size: u8, access: Access) -> Operand {
        if m.md == 3 {
            self.xmm_op(m.rm, access)
        } else {
            self.mem_op(m, size, access)
        }
    }
}

/// Packed move load (`movups`, `movaps`, `movdqa`, ...): xmm <- xmm/m128.
fn sse_move_load(c: &Ctx, m: Modrm, name: &'static str) -> Built {
    let ops = vec![c.xmm_op(m.reg, Access::WRITE), c.xmm_rm_op(m, 16, Access::READ)];
    Built::new(Class::Mov, name, ops)
}

/// Packed move store: xmm/m128 <- xmm.
fn sse_move_store(c: &Ctx, m: Modrm, name: &'static str) -> Built {
    let ops = vec![c.xmm_rm_op(m, 16, Access::WRITE), c.xmm_op(m.reg, Access::READ)];
    Built::new(Class::Mov, name, ops)
}

/// `movss`/`movsd` load. The memory form zeroes the upper bits, so it is a
/// plain move. The register form only replaces the low element: the
/// destination is read as well as written, and the class is Other.
fn sse_scalar_load(c: &Ctx, m: Modrm, name: &'static str, size: u8) -> Built {
    if m.md == 3 {
        let ops = vec![c.xmm_op(m.reg, Access::READ_WRITE), c.xmm_op(m.rm, Access::READ)];
        Built::new(Class::Other, name, ops)
    } else {
        let ops = vec![c.xmm_op(m.reg, Access::WRITE), c.mem_op(m, size, Access::READ)];
        Built::new(Class::Mov, name, ops)
    }
}

/// `movss`/`movsd` store. The register form merges into the destination.
fn sse_scalar_store(c: &Ctx, m: Modrm, name: &'static str, size: u8) -> Built {
    if m.md == 3 {
        let ops = vec![c.xmm_op(m.rm, Access::READ_WRITE), c.xmm_op(m.reg, Access::READ)];
        Built::new(Class::Other, name, ops)
    } else {
        let ops = vec![c.mem_op(m, size, Access::WRITE), c.xmm_op(m.reg, Access::READ)];
        Built::new(Class::Mov, name, ops)
    }
}

/// Packed integer or logic op: xmm <- xmm op xmm/m128.
fn sse_packed(c: &Ctx, m: Modrm, name: &'static str) -> Built {
    let ops = vec![c.xmm_op(m.reg, Access::READ_WRITE), c.xmm_rm_op(m, 16, Access::READ)];
    Built::new(Class::Other, name, ops)
}

/// Packed conversion: xmm <- xmm/m128. Every destination bit is written.
fn sse_convert(c: &Ctx, m: Modrm, name: &'static str) -> Built {
    let ops = vec![c.xmm_op(m.reg, Access::WRITE), c.xmm_rm_op(m, 16, Access::READ)];
    Built::new(Class::Other, name, ops)
}

/// Scalar arithmetic: the low element is replaced, so the destination is
/// read as well as written.
fn sse_scalar_arith(c: &Ctx, m: Modrm, name: &'static str, size: u8) -> Built {
    let ops = vec![c.xmm_op(m.reg, Access::READ_WRITE), c.xmm_rm_op(m, size, Access::READ)];
    Built::new(Class::Other, name, ops)
}

/// `ucomis*` and `comis*`: set EFLAGS only.
fn sse_compare(c: &Ctx, m: Modrm, name: &'static str, size: u8) -> Built {
    let ops = vec![c.xmm_op(m.reg, Access::READ), c.xmm_rm_op(m, size, Access::READ)];
    Built::new(Class::Cmp, name, ops)
}

/// `cvtsi2ss`/`cvtsi2sd`: low element of xmm <- r/m32, or r/m64 with REX.W.
fn sse_cvt_to_xmm(c: &Ctx, m: Modrm, name: &'static str) -> Built {
    let width = if c.rex_w() { 8 } else { 4 };
    let ops = vec![c.xmm_op(m.reg, Access::READ_WRITE), c.rm_op(m, width, Access::READ)];
    Built::new(Class::Other, name, ops)
}

/// `cvttss2si`/`cvttsd2si`: r32, or r64 with REX.W <- xmm/m of `size` bytes.
fn sse_cvt_to_gpr(c: &Ctx, m: Modrm, name: &'static str, size: u8) -> Built {
    let width = if c.rex_w() { 8 } else { 4 };
    let ops = vec![c.reg_op(m, width, Access::WRITE), c.xmm_rm_op(m, size, Access::READ)];
    Built::new(Class::Other, name, ops)
}

/// SSE/SSE2 register and memory forms, selected by the mandatory prefix and
/// the opcode. `None` means the form is not modelled and the caller decodes it
/// as unmodelled. The MMX forms are not modelled, except the moves below
/// (no prefix, MMX registers).
/// A 66 prefix together with F2 or F3 selects no form here, so it is not
/// modelled either.
fn sse(c: &Ctx, op: u8) -> Option<Built> {
    let m = c.modrm?;
    let pfx = match (c.p.opsize, c.p.rep) {
        (true, 0) => 0x66,
        (false, 0) => 0,
        (false, rep) => rep,
        (true, _) => return None,
    };
    let built = match (pfx, op) {
        // Full-width moves.
        (0x00, 0x10) => sse_move_load(c, m, "movups"),
        (0x00, 0x11) => sse_move_store(c, m, "movups"),
        (0x66, 0x10) => sse_move_load(c, m, "movupd"),
        (0x66, 0x11) => sse_move_store(c, m, "movupd"),
        (0x00, 0x28) => sse_move_load(c, m, "movaps"),
        (0x00, 0x29) => sse_move_store(c, m, "movaps"),
        (0x66, 0x28) => sse_move_load(c, m, "movapd"),
        (0x66, 0x29) => sse_move_store(c, m, "movapd"),
        (0x66, 0x6F) => sse_move_load(c, m, "movdqa"),
        (0x66, 0x7F) => sse_move_store(c, m, "movdqa"),
        (0xF3, 0x6F) => sse_move_load(c, m, "movdqu"),
        (0xF3, 0x7F) => sse_move_store(c, m, "movdqu"),
        // Scalar moves.
        (0xF3, 0x10) => sse_scalar_load(c, m, "movss", 4),
        (0xF3, 0x11) => sse_scalar_store(c, m, "movss", 4),
        (0xF2, 0x10) => sse_scalar_load(c, m, "movsd", 8),
        (0xF2, 0x11) => sse_scalar_store(c, m, "movsd", 8),
        // movd and movq between a GPR (or memory) and xmm. REX.W selects movq.
        (0x66, 0x6E) => {
            let (name, size) = if c.rex_w() { ("movq", 8) } else { ("movd", 4) };
            Built::new(Class::Mov, name, vec![c.xmm_op(m.reg, Access::WRITE), c.rm_op(m, size, Access::READ)])
        }
        (0x66, 0x7E) => {
            let (name, size) = if c.rex_w() { ("movq", 8) } else { ("movd", 4) };
            Built::new(Class::Mov, name, vec![c.rm_op(m, size, Access::WRITE), c.xmm_op(m.reg, Access::READ)])
        }
        // MMX moves (no prefix). movd/movq between mm and r/m32 or r/m64; REX.W
        // selects movq.
        (0x00, 0x6E) => {
            let (name, size) = if c.rex_w() { ("movq", 8) } else { ("movd", 4) };
            Built::new(Class::Mov, name, vec![c.mm_op(m.reg, Access::WRITE), c.rm_op(m, size, Access::READ)])
        }
        (0x00, 0x7E) => {
            let (name, size) = if c.rex_w() { ("movq", 8) } else { ("movd", 4) };
            Built::new(Class::Mov, name, vec![c.rm_op(m, size, Access::WRITE), c.mm_op(m.reg, Access::READ)])
        }
        // MMX movq: mm <- mm/m64 (0F 6F) and mm/m64 <- mm (0F 7F).
        (0x00, 0x6F) => Built::new(
            Class::Mov,
            "movq",
            vec![c.mm_op(m.reg, Access::WRITE), c.mm_rm_op(m, Access::READ)],
        ),
        (0x00, 0x7F) => Built::new(
            Class::Mov,
            "movq",
            vec![c.mm_rm_op(m, Access::WRITE), c.mm_op(m.reg, Access::READ)],
        ),
        // movq. The F3 form loads 64 bits and zeroes the rest of xmm. The 66
        // D6 form stores 64 bits; a register destination is zeroed above bit 63.
        (0xF3, 0x7E) => Built::new(
            Class::Mov,
            "movq",
            vec![c.xmm_op(m.reg, Access::WRITE), c.xmm_rm_op(m, 8, Access::READ)],
        ),
        (0x66, 0xD6) => Built::new(
            Class::Mov,
            "movq",
            vec![c.xmm_rm_op(m, 8, Access::WRITE), c.xmm_op(m.reg, Access::READ)],
        ),
        // Packed conversions (cvtdq2ps, cvtps2dq, cvttps2dq).
        (0x00, 0x5B) => sse_convert(c, m, "cvtdq2ps"),
        (0x66, 0x5B) => sse_convert(c, m, "cvtps2dq"),
        (0xF3, 0x5B) => sse_convert(c, m, "cvttps2dq"),
        // Horizontal add and subtract (SSE3).
        (0x66, 0x7C) => sse_packed(c, m, "haddpd"),
        (0x66, 0x7D) => sse_packed(c, m, "hsubpd"),
        (0xF2, 0x7C) => sse_packed(c, m, "haddps"),
        (0xF2, 0x7D) => sse_packed(c, m, "hsubps"),
        // Logic and packed compare.
        (0x66, 0xEF) => sse_packed(c, m, "pxor"),
        (0x66, 0xEB) => sse_packed(c, m, "por"),
        (0x66, 0xDB) => sse_packed(c, m, "pand"),
        (0x66, 0xDF) => sse_packed(c, m, "pandn"),
        (0x66, 0x74) => sse_packed(c, m, "pcmpeqb"),
        (0x66, 0x75) => sse_packed(c, m, "pcmpeqw"),
        (0x66, 0x76) => sse_packed(c, m, "pcmpeqd"),
        // Pack and packed compare (66 0F 63-67, 6B).
        (0x66, 0x63) => sse_packed(c, m, "packsswb"),
        (0x66, 0x64) => sse_packed(c, m, "pcmpgtb"),
        (0x66, 0x65) => sse_packed(c, m, "pcmpgtw"),
        (0x66, 0x66) => sse_packed(c, m, "pcmpgtd"),
        (0x66, 0x67) => sse_packed(c, m, "packuswb"),
        (0x66, 0x6B) => sse_packed(c, m, "packssdw"),
        // Packed add and subtract (wrapping, 8/16/32/64-bit lanes).
        (0x66, 0xF8) => sse_packed(c, m, "psubb"),
        (0x66, 0xF9) => sse_packed(c, m, "psubw"),
        (0x66, 0xFA) => sse_packed(c, m, "psubd"),
        (0x66, 0xFB) => sse_packed(c, m, "psubq"),
        (0x66, 0xFC) => sse_packed(c, m, "paddb"),
        (0x66, 0xFD) => sse_packed(c, m, "paddw"),
        (0x66, 0xFE) => sse_packed(c, m, "paddd"),
        (0x66, 0xD4) => sse_packed(c, m, "paddq"),
        // Unpack.
        (0x66, 0x60) => sse_packed(c, m, "punpcklbw"),
        (0x66, 0x61) => sse_packed(c, m, "punpcklwd"),
        (0x66, 0x62) => sse_packed(c, m, "punpckldq"),
        (0x66, 0x6C) => sse_packed(c, m, "punpcklqdq"),
        (0x66, 0x68) => sse_packed(c, m, "punpckhbw"),
        (0x66, 0x69) => sse_packed(c, m, "punpckhwd"),
        (0x66, 0x6A) => sse_packed(c, m, "punpckhdq"),
        (0x66, 0x6D) => sse_packed(c, m, "punpckhqdq"),
        (0x66, 0x70) => Built::new(
            Class::Other,
            "pshufd",
            vec![c.xmm_op(m.reg, Access::WRITE), c.xmm_rm_op(m, 16, Access::READ), c.imm_op(false)],
        ),
        // pmovmskb takes a register source only; the memory form is undefined.
        (0x66, 0xD7) if m.md == 3 => {
            let width = if c.rex_w() { 8 } else { 4 };
            Built::new(
                Class::Other,
                "pmovmskb",
                vec![c.gpr_op(m.reg, width, Access::WRITE), c.xmm_op(m.rm, Access::READ)],
            )
        }
        // Scalar arithmetic.
        (0xF3, 0x58) => sse_scalar_arith(c, m, "addss", 4),
        (0xF3, 0x59) => sse_scalar_arith(c, m, "mulss", 4),
        (0xF3, 0x5C) => sse_scalar_arith(c, m, "subss", 4),
        (0xF3, 0x5E) => sse_scalar_arith(c, m, "divss", 4),
        (0xF2, 0x58) => sse_scalar_arith(c, m, "addsd", 8),
        (0xF2, 0x59) => sse_scalar_arith(c, m, "mulsd", 8),
        (0xF2, 0x5C) => sse_scalar_arith(c, m, "subsd", 8),
        (0xF2, 0x5E) => sse_scalar_arith(c, m, "divsd", 8),
        // Scalar compares (EFLAGS only).
        (0x00, 0x2E) => sse_compare(c, m, "ucomiss", 4),
        (0x66, 0x2E) => sse_compare(c, m, "ucomisd", 8),
        (0x00, 0x2F) => sse_compare(c, m, "comiss", 4),
        (0x66, 0x2F) => sse_compare(c, m, "comisd", 8),
        // Conversions.
        (0xF3, 0x2A) => sse_cvt_to_xmm(c, m, "cvtsi2ss"),
        (0xF2, 0x2A) => sse_cvt_to_xmm(c, m, "cvtsi2sd"),
        (0xF3, 0x2C) => sse_cvt_to_gpr(c, m, "cvttss2si", 4),
        (0xF2, 0x2C) => sse_cvt_to_gpr(c, m, "cvttsd2si", 8),
        (0xF3, 0x2D) => sse_cvt_to_gpr(c, m, "cvtss2si", 4),
        (0xF2, 0x2D) => sse_cvt_to_gpr(c, m, "cvtsd2si", 8),
        _ => return None,
    };
    Some(built)
}

/// x87 memory forms that are modelled. `Arith` is `st(0) op= m`. `Compare`
/// reads `st(0)` and `m` and sets only the condition codes (class Cmp). `Load`
/// pushes `m`. `Store` writes `st(0)` to `m`, with or without a pop. `Control`
/// and `ControlStore` are the control word (`fldcw`, `fnstcw`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum X87Mem {
    Arith,
    Compare,
    Load,
    Store,
    Control,
    ControlStore,
}

/// Mnemonic, operand size and form for an x87 memory opcode (mod != 3).
/// Suffixes follow objdump: `s` single, `l` double or dword, `t` extended,
/// `ll` qword integer. Forms not listed here stay unmodelled. The `DE` memory
/// group (word-integer arithmetic) is one such group.
fn x87_mem(op: u8, reg: u8) -> Option<(&'static str, u8, X87Mem)> {
    use X87Mem::{Arith, Compare, Control, ControlStore, Load, Store};
    let entry = match (op, reg) {
        (0xD8, 0) => ("fadds", 4, Arith),
        (0xD8, 1) => ("fmuls", 4, Arith),
        (0xD8, 2) => ("fcoms", 4, Compare),
        (0xD8, 3) => ("fcomps", 4, Compare),
        (0xD8, 4) => ("fsubs", 4, Arith),
        (0xD8, 5) => ("fsubrs", 4, Arith),
        (0xD8, 6) => ("fdivs", 4, Arith),
        (0xD8, 7) => ("fdivrs", 4, Arith),
        (0xDA, 0) => ("fiaddl", 4, Arith),
        (0xDA, 1) => ("fimull", 4, Arith),
        (0xDA, 2) => ("ficoml", 4, Compare),
        (0xDA, 3) => ("ficompl", 4, Compare),
        (0xDA, 4) => ("fisubl", 4, Arith),
        (0xDA, 5) => ("fisubrl", 4, Arith),
        (0xDA, 6) => ("fidivl", 4, Arith),
        (0xDA, 7) => ("fidivrl", 4, Arith),
        (0xDC, 0) => ("faddl", 8, Arith),
        (0xDC, 1) => ("fmull", 8, Arith),
        (0xDC, 2) => ("fcoml", 8, Compare),
        (0xDC, 3) => ("fcompl", 8, Compare),
        (0xDC, 4) => ("fsubl", 8, Arith),
        (0xDC, 5) => ("fsubrl", 8, Arith),
        (0xDC, 6) => ("fdivl", 8, Arith),
        (0xDC, 7) => ("fdivrl", 8, Arith),
        (0xD9, 0) => ("flds", 4, Load),
        (0xD9, 2) => ("fsts", 4, Store),
        (0xD9, 3) => ("fstps", 4, Store),
        (0xD9, 5) => ("fldcw", 2, Control),
        (0xD9, 7) => ("fnstcw", 2, ControlStore),
        (0xDD, 0) => ("fldl", 8, Load),
        (0xDD, 1) => ("fisttpll", 8, Store),
        (0xDD, 2) => ("fstl", 8, Store),
        (0xDD, 3) => ("fstpl", 8, Store),
        (0xDB, 0) => ("fildl", 4, Load),
        (0xDB, 1) => ("fisttpl", 4, Store),
        (0xDB, 2) => ("fistl", 4, Store),
        (0xDB, 3) => ("fistpl", 4, Store),
        (0xDB, 5) => ("fldt", 10, Load),
        (0xDB, 7) => ("fstpt", 10, Store),
        (0xDF, 0) => ("filds", 2, Load),
        (0xDF, 1) => ("fisttps", 2, Store),
        (0xDF, 2) => ("fists", 2, Store),
        (0xDF, 3) => ("fistps", 2, Store),
        (0xDF, 4) => ("fbld", 10, Load),
        (0xDF, 5) => ("fildll", 8, Load),
        (0xDF, 6) => ("fbstp", 10, Store),
        (0xDF, 7) => ("fistpll", 8, Store),
        _ => return None,
    };
    Some(entry)
}

/// x87 memory operand forms (mod != 3).
fn x87_mem_op(c: &Ctx, m: Modrm, op: u8) -> Option<Built> {
    let (name, size, form) = x87_mem(op, m.reg3())?;
    let mem = |access: Access| c.mem_op(m, size, access);
    let class = if form == X87Mem::Compare { Class::Cmp } else { Class::Other };
    let ops = match form {
        X87Mem::Arith => vec![st_op(0, Access::READ_WRITE), mem(Access::READ)],
        X87Mem::Compare => vec![st_op(0, Access::READ), mem(Access::READ)],
        X87Mem::Load => vec![st_op(0, Access::WRITE), mem(Access::READ)],
        X87Mem::Store => vec![mem(Access::WRITE), st_op(0, Access::READ)],
        X87Mem::Control => vec![mem(Access::READ)],
        X87Mem::ControlStore => vec![mem(Access::WRITE)],
    };
    Some(Built::new(class, name, ops))
}

/// x87 register forms (mod = 3). The stack index is ModRM.rm's low three
/// bits; REX does not apply. Operands are `st(0)` and `st(i)`, with the
/// operand order as in the SDM (destination first).
fn x87_reg_op(m: Modrm, op: u8) -> Option<Built> {
    let (r, wr, rw) = (Access::READ, Access::WRITE, Access::READ_WRITE);
    let reg = m.reg3();
    let raw = m.raw;
    let i = raw & 7;
    let st0 = |access: Access| st_op(0, access);
    let sti = |access: Access| st_op(i, access);
    let built = match (op, reg) {
        // D8: st(0) op= st(i). fcom and fcomp only set the condition codes.
        (0xD8, 0..=7) => {
            let name = ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"]
                [usize::from(reg)];
            if reg == 2 || reg == 3 {
                Built::new(Class::Cmp, name, vec![st0(r), sti(r)])
            } else {
                Built::new(Class::Other, name, vec![st0(rw), sti(r)])
            }
        }
        // D9: fld pushes st(i); fxch swaps st(0) and st(i).
        (0xD9, 0) => Built::new(Class::Other, "fld", vec![st0(wr), sti(r)]),
        (0xD9, 1) => Built::new(Class::Other, "fxch", vec![st0(rw), sti(rw)]),
        (0xD9, 2) if raw == 0xD0 => Built::new(Class::Other, "fnop", vec![]),
        (0xD9, 4) => match i {
            0 => Built::new(Class::Other, "fchs", vec![st0(rw)]),
            1 => Built::new(Class::Other, "fabs", vec![st0(rw)]),
            4 => Built::new(Class::Cmp, "ftst", vec![st0(r)]),
            5 => Built::new(Class::Other, "fxam", vec![st0(r)]),
            _ => return None,
        },
        // Constants: push one value. E8+i for i = 0..=6 (E8+7 is undefined).
        (0xD9, 5) => {
            const CONSTS: [&str; 7] =
                ["fld1", "fldl2t", "fldl2e", "fldpi", "fldlg2", "fldln2", "fldz"];
            Built::new(Class::Other, *CONSTS.get(usize::from(i))?, vec![st0(wr)])
        }
        // Transcendental and scale forms, F0+i and F8+i.
        (0xD9, 6) | (0xD9, 7) => {
            const F0: [&str; 8] = [
                "f2xm1", "fyl2x", "fptan", "fpatan", "fxtract", "fprem1", "fdecstp", "fincstp",
            ];
            const F8: [&str; 8] = [
                "fprem", "fyl2xp1", "fsqrt", "fsincos", "frndint", "fscale", "fsin", "fcos",
            ];
            let name = if reg == 6 { F0[usize::from(i)] } else { F8[usize::from(i)] };
            let ops = match name {
                "fdecstp" | "fincstp" => vec![],
                // st(1) is replaced by the result, then popped into st(0).
                "fyl2x" | "fyl2xp1" | "fpatan" => vec![st0(r), st_op(1, rw)],
                // These read st(1) as the divisor or scale, and write st(0).
                "fprem" | "fprem1" | "fscale" => vec![st0(rw), st_op(1, r)],
                _ => vec![st0(rw)],
            };
            Built::new(Class::Other, name, ops)
        }
        // DC: st(i) op= st(0), with the SDM's Intel names: E0+i is fsubr, E8+i
        // is fsub, F0+i is fdivr and F8+i is fdiv. objdump's AT&T text swaps these.
        (0xDC, 0) => Built::new(Class::Other, "fadd", vec![sti(rw), st0(r)]),
        (0xDC, 1) => Built::new(Class::Other, "fmul", vec![sti(rw), st0(r)]),
        (0xDC, 4) => Built::new(Class::Other, "fsubr", vec![sti(rw), st0(r)]),
        (0xDC, 5) => Built::new(Class::Other, "fsub", vec![sti(rw), st0(r)]),
        (0xDC, 6) => Built::new(Class::Other, "fdivr", vec![sti(rw), st0(r)]),
        (0xDC, 7) => Built::new(Class::Other, "fdiv", vec![sti(rw), st0(r)]),
        // DD: fst and fstp st(i).
        (0xDD, 2) => Built::new(Class::Other, "fst", vec![sti(wr), st0(r)]),
        (0xDD, 3) => Built::new(Class::Other, "fstp", vec![sti(wr), st0(r)]),
        // DE: the same arithmetic as DC, with a pop. DE D9 is fcompp.
        (0xDE, 0) => Built::new(Class::Other, "faddp", vec![sti(rw), st0(r)]),
        (0xDE, 1) => Built::new(Class::Other, "fmulp", vec![sti(rw), st0(r)]),
        (0xDE, 4) => Built::new(Class::Other, "fsubrp", vec![sti(rw), st0(r)]),
        (0xDE, 5) => Built::new(Class::Other, "fsubp", vec![sti(rw), st0(r)]),
        (0xDE, 6) => Built::new(Class::Other, "fdivrp", vec![sti(rw), st0(r)]),
        (0xDE, 7) => Built::new(Class::Other, "fdivp", vec![sti(rw), st0(r)]),
        (0xDE, 3) if raw == 0xD9 => Built::new(Class::Cmp, "fcompp", vec![st0(r), st_op(1, r)]),
        // DA: fcmov on CF/ZF/PF (reg 0-3), and fucompp (DA E9). The move is
        // conditional, so st(0) is read as well as written, as for cmovcc.
        (0xDA, 0..=3) => {
            const NAMES: [&str; 4] = ["fcmovb", "fcmove", "fcmovbe", "fcmovu"];
            Built::new(Class::Other, NAMES[usize::from(reg)], vec![st0(rw), sti(r)])
        }
        (0xDA, 5) if raw == 0xE9 => Built::new(Class::Cmp, "fucompp", vec![st0(r), st_op(1, r)]),
        // DB: fcmov on the negated flags (reg 0-3). fnclex and fninit are the
        // only E0-E7 forms the SDM defines (E2, E3); FENI, FDISI and FSETPM are
        // 8087/287 forms, so E0, E1 and E4-E7 stay unmodelled. fucomi and fcomi
        // set EFLAGS from st(0) and st(i).
        (0xDB, 0..=3) => {
            const NAMES: [&str; 4] = ["fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu"];
            Built::new(Class::Other, NAMES[usize::from(reg)], vec![st0(rw), sti(r)])
        }
        (0xDB, 4) if raw == 0xE2 => Built::new(Class::Other, "fnclex", vec![]),
        (0xDB, 4) if raw == 0xE3 => Built::new(Class::Other, "fninit", vec![]),
        (0xDB, 5) => Built::new(Class::Cmp, "fucomi", vec![st0(r), sti(r)]),
        (0xDB, 6) => Built::new(Class::Cmp, "fcomi", vec![st0(r), sti(r)]),
        // DD: ffree marks st(i) empty (its tag changes, not its value). fucom
        // and fucomp compare st(0) with st(i), the latter popping.
        (0xDD, 0) => Built::new(Class::Other, "ffree", vec![sti(wr)]),
        (0xDD, 4) => Built::new(Class::Cmp, "fucom", vec![st0(r), sti(r)]),
        (0xDD, 5) => Built::new(Class::Cmp, "fucomp", vec![st0(r), sti(r)]),
        // DF: fnstsw ax (DF E0), and the EFLAGS compares that pop (fucomip,
        // fcomip). DF E1-E7 and the other DF register slots are not modelled.
        (0xDF, 4) if raw == 0xE0 => Built::new(
            Class::Other,
            "fnstsw",
            vec![Operand { kind: OperandKind::Reg(gpr(0, 2, false)), access: wr, size: 2 }],
        ),
        (0xDF, 5) => Built::new(Class::Cmp, "fucomip", vec![st0(r), sti(r)]),
        (0xDF, 6) => Built::new(Class::Cmp, "fcomip", vec![st0(r), sti(r)]),
        _ => return None,
    };
    Some(built)
}

/// x87 opcodes D8-DF. `None` means the form is not modelled.
fn x87(c: &Ctx, op: u8) -> Option<Built> {
    let m = c.modrm?;
    if m.md == 3 {
        x87_reg_op(m, op)
    } else {
        x87_mem_op(c, m, op)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(bytes: &[u8]) -> Insn {
        decode(bytes, 0x1000).unwrap_or_else(|e| panic!("{bytes:02X?}: {e}"))
    }

    fn reg_of(op: &Operand) -> &Reg {
        match &op.kind {
            OperandKind::Reg(r) => r,
            k => panic!("not a register: {k:?}"),
        }
    }

    fn mem_of(op: &Operand) -> &Mem {
        match &op.kind {
            OperandKind::Mem(m) => m,
            k => panic!("not a memory operand: {k:?}"),
        }
    }

    /// Table: (bytes, expected length, class, mnemonic, expected operand summary).
    /// Summary strings: `R:name` register, `M` memory, `I:v` immediate, `T:addr` target.
    fn summary(ins: &Insn) -> Vec<String> {
        ins.operands
            .iter()
            .map(|o| match &o.kind {
                OperandKind::Reg(r) => format!("R:{}", r.name),
                OperandKind::Mem(_) => "M".to_string(),
                OperandKind::Imm(v) => format!("I:{v}"),
                OperandKind::Target(t) => format!("T:{t:x}"),
            })
            .collect()
    }

    #[test]
    fn table_of_known_encodings() {
        #[rustfmt::skip]
        let cases: &[(&[u8], usize, Class, &str, &[&str])] = &[
            // lea rax,[rip+0x10]; disp 0x10 at 0x1000+7 -> 0x1017+0x10
            (&[0x48, 0x8D, 0x05, 0x10, 0, 0, 0], 7, Class::Lea, "lea", &["R:rax", "M"]),
            (&[0x48, 0x8B, 0x1D, 0x10, 0, 0, 0], 7, Class::Mov, "mov", &["R:rbx", "M"]),
            (&[0xFF, 0x15, 0x10, 0, 0, 0], 6, Class::Call, "call", &["M"]),
            (&[0xFF, 0x25, 0x10, 0, 0, 0], 6, Class::Jmp, "jmp", &["M"]),
            (&[0x31, 0xC0], 2, Class::Xor, "xor", &["R:eax", "R:eax"]),
            (&[0x48, 0x85, 0xC0], 3, Class::Test, "test", &["R:rax", "R:rax"]),
            (&[0xE8, 0x10, 0, 0, 0], 5, Class::Call, "call", &["T:1015"]),
            (&[0x0F, 0x84, 0x10, 0, 0, 0], 6, Class::Jcc, "jz", &["T:1016"]),
            (&[0x74, 0xFE], 2, Class::Jcc, "jz", &["T:1000"]),
            (&[0x55], 1, Class::Push, "push", &["R:rbp"]),
            (&[0x41, 0x57], 2, Class::Push, "push", &["R:r15"]),
            (&[0x5D], 1, Class::Pop, "pop", &["R:rbp"]),
            (&[0xC3], 1, Class::Ret, "ret", &[]),
            (&[0xC2, 0x08, 0x00], 3, Class::Ret, "ret", &["I:8"]),
            (&[0x90], 1, Class::Nop, "nop", &[]),
            (&[0x0F, 0x1F, 0x44, 0x00, 0x00], 5, Class::Nop, "nop", &["M"]),
            (&[0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00], 6, Class::Nop, "nop", &["M"]),
            (&[0xF3, 0x0F, 0x1E, 0xFA], 4, Class::Nop, "endbr64", &[]),
            (&[0x48, 0x83, 0xEC, 0x28], 4, Class::Sub, "sub", &["R:rsp", "I:40"]),
            (&[0x83, 0xF8, 0xFF], 3, Class::Cmp, "cmp", &["R:eax", "I:-1"]),
            (&[0x3C, 0x2A], 2, Class::Cmp, "cmp", &["R:al", "I:42"]),
            (&[0x01, 0xD8], 2, Class::Add, "add", &["R:eax", "R:ebx"]),
            (&[0x6A, 0x01], 2, Class::Push, "push", &["I:1"]),
            (&[0x68, 0x01, 0, 0, 0], 5, Class::Push, "push", &["I:1"]),
            (&[0xC7, 0x00, 0x01, 0, 0, 0], 6, Class::Mov, "mov", &["M", "I:1"]),
            (&[0xB8, 1, 0, 0, 0], 5, Class::Mov, "mov", &["R:eax", "I:1"]),
            (&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8], 10, Class::Mov, "movabs", &["R:rax", "I:578437695752307201"]),
            (&[0x0F, 0xB6, 0xC1], 3, Class::Mov, "movzx", &["R:eax", "R:cl"]),
            (&[0x48, 0x63, 0xC1], 3, Class::Mov, "movsxd", &["R:rax", "R:ecx"]),
            (&[0x40, 0x88, 0x07], 3, Class::Mov, "mov", &["M", "R:al"]),
            (&[0x88, 0xE0], 2, Class::Mov, "mov", &["R:al", "R:ah"]),
            (&[0x8D, 0x04, 0x24], 3, Class::Lea, "lea", &["R:eax", "M"]),
            (&[0x0F, 0x94, 0xC0], 3, Class::Other, "setz", &["R:al"]),
            (&[0x0F, 0x38, 0x00, 0xC1], 4, Class::Other, "(unmodelled)", &[]),
            (&[0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x08], 6, Class::Other, "(unmodelled)", &["I:8"]),
            // Flag and control opcodes (one byte, no operands).
            (&[0x9B], 1, Class::Other, "fwait", &[]),
            (&[0x9C], 1, Class::Other, "pushf", &[]),
            (&[0x9D], 1, Class::Other, "popf", &[]),
            (&[0x9E], 1, Class::Other, "sahf", &[]),
            (&[0x9F], 1, Class::Other, "lahf", &[]),
            (&[0xF5], 1, Class::Other, "cmc", &[]),
            (&[0xF8], 1, Class::Other, "clc", &[]),
            (&[0xF9], 1, Class::Other, "stc", &[]),
            (&[0xFA], 1, Class::Other, "cli", &[]),
            (&[0xFB], 1, Class::Other, "sti", &[]),
            (&[0xFC], 1, Class::Other, "cld", &[]),
            (&[0xFD], 1, Class::Other, "std", &[]),
            (&[0xCD, 0x80], 2, Class::Other, "int", &["I:128"]),
            (&[0xCC], 1, Class::Other, "int3", &[]),
            (&[0xC8, 0x10, 0x00, 0x02], 4, Class::Other, "enter", &["I:16", "I:2"]),
            (&[0xC9], 1, Class::Other, "leave", &[]),
            // Sign-extending accumulator forms and the string instructions.
            (&[0x99], 1, Class::Other, "cdq", &[]),
            (&[0x48, 0x99], 2, Class::Other, "cqo", &[]),
            (&[0x66, 0x99], 2, Class::Other, "cwd", &[]),
            (&[0x98], 1, Class::Other, "cwde", &[]),
            (&[0x48, 0x98], 2, Class::Other, "cdqe", &[]),
            (&[0x66, 0x98], 2, Class::Other, "cbw", &[]),
            (&[0xD7], 1, Class::Other, "xlat", &["M"]),
            (&[0xA4], 1, Class::Other, "movsb", &["M", "M"]),
            (&[0x48, 0xA5], 2, Class::Other, "movsq", &["M", "M"]),
            (&[0xA6], 1, Class::Other, "cmpsb", &["M", "M"]),
            (&[0xAA], 1, Class::Other, "stosb", &["M", "R:al"]),
            (&[0xAB], 1, Class::Other, "stosd", &["M", "R:eax"]),
            (&[0xAC], 1, Class::Other, "lodsb", &["R:al", "M"]),
            (&[0x48, 0xAD], 2, Class::Other, "lodsq", &["R:rax", "M"]),
            (&[0xAE], 1, Class::Other, "scasb", &["R:al", "M"]),
            (&[0x48, 0xAF], 2, Class::Other, "scasq", &["R:rax", "M"]),
            // One-operand multiply and divide (group 3 /4-/7).
            (&[0xF7, 0xE1], 2, Class::Other, "mul", &["R:ecx"]),
            (&[0x48, 0xF7, 0xF9], 3, Class::Other, "idiv", &["R:rcx"]),
            (&[0xF6, 0xE1], 2, Class::Other, "mul", &["R:cl"]),
            // System and atomic opcodes with implicit register results.
            (&[0x0F, 0xA2], 2, Class::Other, "cpuid", &[]),
            (&[0x0F, 0x31], 2, Class::Other, "rdtsc", &[]),
            (&[0x0F, 0xC7, 0x08], 3, Class::Other, "cmpxchg8b", &["M"]),
            (&[0x48, 0x0F, 0xC7, 0x08], 4, Class::Other, "cmpxchg16b", &["M"]),
        ];
        for (bytes, len, class, mnem, ops) in cases {
            let ins = dec(bytes);
            assert_eq!(ins.len, *len, "len {bytes:02X?}");
            assert_eq!(ins.class, *class, "class {bytes:02X?}");
            assert_eq!(ins.mnemonic, *mnem, "mnemonic {bytes:02X?}");
            assert_eq!(summary(&ins), ops.to_vec(), "operands {bytes:02X?}");
        }
    }

    #[test]
    fn lea_rip_relative_resolves_target() {
        let ins = decode(&[0x48, 0x8D, 0x05, 0x10, 0, 0, 0], 0x40_1000).unwrap();
        let m = mem_of(&ins.operands[1]);
        assert!(m.rip_relative);
        assert_eq!(m.base.map(|b| b.name), Some("rip"));
        assert_eq!(m.disp, 0x10);
        assert_eq!(m.target, Some(0x40_1000 + 7 + 0x10));
        assert_eq!(ins.operands[1].access, Access::NONE);
        assert_eq!(ins.rip_target(), Some(0x40_1017));
        assert_eq!(reg_of(&ins.operands[0]).canonical, "rax");
    }

    #[test]
    fn negative_rip_displacement_wraps_correctly() {
        // jmp [rip-6] at 0x1000 with len 6 -> 0x1000
        let ins = dec(&[0xFF, 0x25, 0xFA, 0xFF, 0xFF, 0xFF]);
        assert_eq!(ins.rip_target(), Some(0x1000));
        assert_eq!(ins.class, Class::Jmp);
        assert!(ins.operands[0].access.read && !ins.operands[0].access.write);
    }

    #[test]
    fn call_rel32_absolute_target() {
        let ins = decode(&[0xE8, 0xFB, 0xFF, 0xFF, 0xFF], 0x2000).unwrap();
        assert_eq!(ins.target(), Some(0x2000));
        assert_eq!(ins.operands[0].kind, OperandKind::Target(0x2000));
        assert_eq!(ins.implicit_writes, vec!["rsp"]);
    }

    #[test]
    fn fs_segment_absolute_has_no_target() {
        let bytes = [0x64, 0x48, 0x8B, 0x1C, 0x25, 0x28, 0, 0, 0];
        let ins = dec(&bytes);
        assert_eq!(ins.len, 9);
        assert_eq!(ins.class, Class::Mov);
        assert_eq!(ins.mnemonic, "mov");
        assert_eq!(reg_of(&ins.operands[0]).name, "rbx");
        let m = mem_of(&ins.operands[1]);
        assert_eq!(m.segment, Some("fs"));
        assert_eq!(m.base, None);
        assert_eq!(m.index, None);
        assert_eq!(m.disp, 0x28);
        assert_eq!(m.target, None);
        assert!(ins.operands[1].access.read);
        assert_eq!(ins.prefix_len, 2);
    }

    #[test]
    fn absolute_without_segment_has_target() {
        // mov eax,[0x601040] via SIB no-base no-index
        let ins = dec(&[0x8B, 0x04, 0x25, 0x40, 0x10, 0x60, 0x00]);
        let m = mem_of(&ins.operands[1]);
        assert_eq!(m.target, Some(0x601040));
        assert!(!m.rip_relative);
    }

    #[test]
    fn sib_scale_index_base_fields() {
        // mov eax,[rdx+rcx*4+8] : 8B 44 8A 08
        let ins = dec(&[0x8B, 0x44, 0x8A, 0x08]);
        let m = mem_of(&ins.operands[1]);
        assert_eq!(m.base.map(|b| b.name), Some("rdx"));
        assert_eq!(m.index.map(|b| b.name), Some("rcx"));
        assert_eq!(m.scale, 4);
        assert_eq!(m.disp, 8);
        assert_eq!(m.target, None);
    }

    #[test]
    fn rex_x_enables_r12_index_and_r13_base() {
        // lea rax,[r13+r12*2] : 4A 8D 04 65 ... use base 101 with mod 01 for r13
        // REX.X=1 (0x42), REX.B=1 (0x41) combined = 0x43: SIB 0x65 -> index r12, base r13
        let ins = dec(&[0x4B, 0x8D, 0x44, 0x65, 0x00]);
        let m = mem_of(&ins.operands[1]);
        assert_eq!(m.index.map(|r| r.name), Some("r12"));
        assert_eq!(m.base.map(|r| r.name), Some("r13"));
        assert_eq!(m.scale, 2);
    }

    #[test]
    fn xor_writes_destination_register() {
        let ins = dec(&[0x31, 0xC0]);
        assert!(ins.operands[0].access.write);
        assert_eq!(ins.written_registers(), vec!["eax"]);
        let rec = ins.to_instruction();
        assert_eq!(rec.writes, vec!["eax".to_string()]);
    }

    #[test]
    fn cmp_and_test_do_not_write() {
        let c = dec(&[0x48, 0x83, 0xF8, 0x01]);
        assert_eq!(c.class, Class::Cmp);
        assert!(c.written_registers().is_empty());
        let t = dec(&[0x48, 0x85, 0xC0]);
        assert!(t.written_registers().is_empty());
    }

    #[test]
    fn mov_load_and_store_access() {
        let load = dec(&[0x48, 0x8B, 0x05, 0, 0, 0, 0]);
        assert!(load.operands[1].access.read && !load.operands[1].access.write);
        assert_eq!(load.written_registers(), vec!["rax"]);
        let store = dec(&[0x48, 0x89, 0x05, 0, 0, 0, 0]);
        assert!(store.operands[0].access.write && !store.operands[0].access.read);
        assert!(store.written_registers().is_empty());
    }

    #[test]
    fn push_pop_record_implicit_rsp() {
        assert_eq!(dec(&[0x55]).implicit_writes, vec!["rsp"]);
        assert_eq!(dec(&[0x5D]).implicit_writes, vec!["rsp"]);
        assert_eq!(dec(&[0x5D]).written_registers(), vec!["rbp", "rsp"]);
    }

    #[test]
    fn register_widths_and_canonical_names() {
        let r = gpr(0, 4, false);
        assert_eq!((r.name, r.width, r.canonical), ("eax", 4, "rax"));
        let r = gpr(12, 4, true);
        assert_eq!((r.name, r.width, r.canonical), ("r12d", 4, "r12"));
        let r = gpr(6, 1, true);
        assert_eq!((r.name, r.width, r.canonical), ("sil", 1, "rsi"));
        let r = gpr(6, 1, false);
        assert_eq!((r.name, r.width, r.canonical), ("dh", 1, "rdx"));
        let r = gpr(4, 1, false);
        assert_eq!((r.name, r.width, r.canonical), ("ah", 1, "rax"));
        let r = gpr(11, 2, false);
        assert_eq!((r.name, r.width, r.canonical), ("r11w", 2, "r11"));
    }

    #[test]
    fn ah_is_not_reachable_with_rex() {
        // 40 88 E0 is mov al,spl; 88 E0 is mov al,ah
        assert_eq!(reg_of(&dec(&[0x40, 0x88, 0xE0]).operands[1]).name, "spl");
        assert_eq!(reg_of(&dec(&[0x88, 0xE0]).operands[1]).name, "ah");
    }

    #[test]
    fn group1_writes_and_reads_per_operation() {
        // add dword [rax],1 : 83 00 01 -> rm RW
        let ins = dec(&[0x83, 0x00, 0x01]);
        assert_eq!(ins.class, Class::Add);
        assert!(ins.operands[0].access.read && ins.operands[0].access.write);
        // cmp dword [rax],1 : 83 38 01 -> rm read only
        let ins = dec(&[0x83, 0x38, 0x01]);
        assert_eq!(ins.class, Class::Cmp);
        assert!(ins.operands[0].access.read && !ins.operands[0].access.write);
    }

    #[test]
    fn immediate_sign_extension() {
        // 48 83 C0 FF: add rax,-1
        assert_eq!(summary(&dec(&[0x48, 0x83, 0xC0, 0xFF])), vec!["R:rax", "I:-1"]);
        // 83 C0 FF: add eax,-1 (sign-extended to the operand width, kept as -1)
        assert_eq!(summary(&dec(&[0x83, 0xC0, 0xFF])), vec!["R:eax", "I:-1"]);
        // 05 FF FF FF FF: add eax,0xffffffff stays unsigned at 32 bits
        assert_eq!(summary(&dec(&[0x05, 0xFF, 0xFF, 0xFF, 0xFF])), vec!["R:eax", "I:4294967295"]);
        // 48 05 FF FF FF FF: add rax,-1 (sign-extended at 64 bits)
        assert_eq!(summary(&dec(&[0x48, 0x05, 0xFF, 0xFF, 0xFF, 0xFF])), vec!["R:rax", "I:-1"]);
    }

    #[test]
    fn group3_test_and_mul_access() {
        // test cl,1 : F6 C1 01 -> read only
        let ins = dec(&[0xF6, 0xC1, 0x01]);
        assert_eq!(ins.class, Class::Test);
        assert!(!ins.operands[0].access.write);
        // neg ecx : F7 D9 -> written
        let ins = dec(&[0xF7, 0xD9]);
        assert_eq!(ins.mnemonic, "neg");
        assert!(ins.operands[0].access.write);
    }

    #[test]
    fn moffs_absolute_operands() {
        // movabs eax, [0x1122334455667788] : A1 + 8 bytes
        let ins = dec(&[0xA1, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(ins.len, 9);
        assert_eq!(ins.mnemonic, "movabs");
        let m = mem_of(&ins.operands[1]);
        assert_eq!(m.target, Some(0x0807_0605_0403_0201));
    }

    #[test]
    fn unmodelled_valid_opcodes_keep_length() {
        // SSE: F2 0F 5B has no 0F 5B form (F2 is not a valid prefix here) -> class Other, mem RW
        let ins = dec(&[0xF2, 0x0F, 0x5B, 0x00]);
        assert_eq!(ins.len, 4);
        assert_eq!(ins.class, Class::Other);
        assert_eq!(ins.mnemonic, "(unmodelled)");
        assert!(mem_of(&ins.operands[0]).base.is_some());
        assert!(ins.operands[0].access.read && ins.operands[0].access.write);
    }

    #[test]
    fn decode_instruction_produces_analysis_record() {
        let rec = decode_instruction(&[0x48, 0x8B, 0x1D, 0x10, 0, 0, 0], 0x1000).unwrap();
        assert_eq!(rec.address, 0x1000);
        assert_eq!(rec.size, 7);
        assert_eq!(rec.mnemonic, "mov");
        assert!(!rec.is_jump);
        assert!(rec.operands[1].is_mem_base("rip"));
        assert_eq!(rec.operands[1].mem_ref().map(|m| m.disp), Some(0x10));
        assert_eq!(rec.writes, vec!["rbx".to_string()]);

        let call = decode_instruction(&[0xE8, 0x10, 0, 0, 0], 0x1000).unwrap();
        assert_eq!(call.op(0).and_then(|o| o.imm_value()), Some(0x1015));
        let jz = decode_instruction(&[0x0F, 0x84, 0x10, 0, 0, 0], 0x1000).unwrap();
        assert!(jz.is_jump);
    }

    #[test]
    fn unsupported_encodings_return_err() {
        for bytes in [&[0xD5u8, 0x00, 0xC0][..], &[0x0F, 0xA7, 0x00][..]] {
            assert!(
                matches!(decode(bytes, 0), Err(DecodeError::Unsupported(_))),
                "{bytes:02X?}"
            );
        }
    }

    #[test]
    fn truncation_and_length_errors() {
        assert_eq!(decode(&[], 0), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0xE8, 1, 2], 0), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0x48, 0x8B, 0x05, 1], 0), Err(DecodeError::Truncated));
        let mut v = vec![0x66u8; 15];
        v.push(0x90);
        assert_eq!(decode(&v, 0), Err(DecodeError::TooLong));
    }

    #[test]
    fn invalid_opcodes_return_err() {
        for op in [0x06u8, 0x0E, 0x27, 0x60, 0x82, 0x9A, 0xD6, 0xEA] {
            assert!(
                matches!(decode(&[op, 0, 0, 0, 0, 0], 0), Err(DecodeError::InvalidOpcode { .. })),
                "{op:02X}"
            );
        }
        // LEA with a register ModRM is #UD.
        assert!(matches!(decode(&[0x8D, 0xC0], 0), Err(DecodeError::InvalidOpcode { .. })));
    }

    #[test]
    fn lock_and_rep_prefixes_are_recorded() {
        let ins = dec(&[0xF0, 0x0F, 0xB1, 0x0A]);
        assert!(ins.lock);
        assert_eq!(ins.len, 4);
        assert_eq!(ins.mnemonic, "cmpxchg");
    }

    #[test]
    fn display_is_informative() {
        assert!(DecodeError::Unsupported("VEX (C4/C5)").to_string().contains("VEX"));
        assert!(DecodeError::InvalidOpcode { map: OpcodeMap::OneByte, opcode: 0x06 }
            .to_string()
            .contains("06"));
    }

    #[test]
    fn mov_sreg_is_mov_class_reg_form() {
        // objdump: mov %es,%eax  (8C C0)
        let ins = dec(&[0x8C, 0xC0]);
        assert_eq!(ins.class, Class::Mov);
        assert_eq!(ins.mnemonic, "mov");
        assert_eq!(ins.len, 2);
        assert_eq!(summary(&ins), vec!["R:eax", "R:es"]);
        assert!(ins.operands[0].access.write && !ins.operands[0].access.read);
        assert!(ins.operands[1].access.read && !ins.operands[1].access.write);
        assert_eq!(reg_of(&ins.operands[1]).width, 2);
        assert_eq!(ins.written_registers(), vec!["eax"]);

        // objdump: mov %eax,%ds  (8E D8)
        let ins = dec(&[0x8E, 0xD8]);
        assert_eq!(ins.class, Class::Mov);
        assert_eq!(summary(&ins), vec!["R:ds", "R:eax"]);
        assert!(ins.operands[0].access.write && !ins.operands[0].access.read);
        assert_eq!(reg_of(&ins.operands[0]).width, 2);
        assert_eq!(ins.written_registers(), vec!["ds"]);

        // REX.W selects 64-bit r/m, the segment register stays 16-bit.
        let ins = dec(&[0x48, 0x8C, 0xD8]);
        assert_eq!(summary(&ins), vec!["R:rax", "R:ds"]);
    }

    #[test]
    fn mov_sreg_is_mov_class_memory_form() {
        // objdump: mov %ds,(%rax)  (8C 18)
        let ins = dec(&[0x8C, 0x18]);
        assert_eq!(ins.class, Class::Mov);
        assert_eq!(ins.mnemonic, "mov");
        assert_eq!(summary(&ins), vec!["M", "R:ds"]);
        assert_eq!(mem_of(&ins.operands[0]).base.map(|b| b.name), Some("rax"));
        assert_eq!(ins.operands[0].size, 2);
        assert!(ins.operands[0].access.write && !ins.operands[0].access.read);
        assert!(ins.written_registers().is_empty());

        // objdump: mov (%rax),%ds  (8E 18)
        let ins = dec(&[0x8E, 0x18]);
        assert_eq!(ins.class, Class::Mov);
        assert_eq!(summary(&ins), vec!["R:ds", "M"]);
        assert_eq!(ins.operands[1].size, 2);
        assert!(ins.operands[1].access.read && !ins.operands[1].access.write);
        assert_eq!(ins.written_registers(), vec!["ds"]);
    }

    #[test]
    fn mov_sreg_reserved_reg_stays_unmodelled() {
        // 8C F0 / 8E F0: ModRM.reg 6 is not a segment register.
        for bytes in [&[0x8Cu8, 0xF0][..], &[0x8E, 0xF0][..]] {
            let ins = dec(bytes);
            assert_eq!(ins.class, Class::Other, "{bytes:02X?}");
            assert_eq!(ins.mnemonic, "(unmodelled)");
            assert_eq!(ins.len, 2);
        }
    }

    #[test]
    fn dc_undefined_register_forms_are_invalid() {
        // DC D0..=D7 (reg 2) and DC D8..=DF (reg 3), mod=3: undefined.
        for m in 0xD0u8..=0xDF {
            assert_eq!(
                decode(&[0xDC, m, 0, 0, 0, 0], 0),
                Err(DecodeError::InvalidOpcode { map: OpcodeMap::OneByte, opcode: 0xDC }),
                "DC {m:02X}"
            );
        }
    }

    #[test]
    fn dc_defined_neighbours_still_decode() {
        // Defined register forms: DC C0..=CF (fadd, fmul), DC E0..=FF (fsub*, fdiv*).
        for m in (0xC0u8..=0xCF).chain(0xE0..=0xFF) {
            let ins = decode(&[0xDC, m], 0).unwrap_or_else(|e| panic!("DC {m:02X}: {e}"));
            assert_eq!(ins.len, 2);
        }
        // fadd st(0), st(0): objdump `fadd %st,%st(0)`.
        assert_eq!(dec(&[0xDC, 0xC0]).len, 2);
        // Memory form of DC /2 (fcom m64fp) is defined: DC 10 = [rax].
        let ins = dec(&[0xDC, 0x10]);
        assert_eq!(ins.len, 2);
        assert_eq!(ins.class, Class::Cmp);
        assert_eq!(ins.mnemonic, "fcoml");
        assert_eq!(ins.operands.len(), 2);
        // Memory form of DC /3 (fcomp m64fp) is defined: DC 18 = [rax].
        assert_eq!(dec(&[0xDC, 0x18]).len, 2);
        assert_eq!(dec(&[0xDC, 0x18]).mnemonic, "fcompl");
    }

    #[test]
    fn three_dnow_bad_suffix_is_invalid() {
        // objdump: (bad) for 0F 0F C0 FF and 0F 0F C0 00.
        for suffix in [0x00u8, 0x01, 0x0B, 0x0E, 0x0F, 0x99, 0xFF] {
            assert_eq!(
                decode(&[0x0F, 0x0F, 0xC0, suffix, 0, 0, 0, 0], 0),
                Err(DecodeError::InvalidOpcode { map: OpcodeMap::TwoByte, opcode: 0x0F }),
                "suffix {suffix:02X}"
            );
        }
        // Memory form with a bad suffix: 0F 0F 00 00 ([rax], suffix 00).
        assert!(matches!(
            decode(&[0x0F, 0x0F, 0x00, 0x00], 0),
            Err(DecodeError::InvalidOpcode { .. })
        ));
    }

    #[test]
    fn three_dnow_defined_suffix_still_decodes() {
        // objdump: pi2fw %mm0,%mm0 (0F 0F C0 0C); pfadd (9E); pavgusb (BF).
        for suffix in TDNOW_SUFFIXES {
            let ins = decode(&[0x0F, 0x0F, 0xC0, suffix, 0, 0, 0, 0], 0)
                .unwrap_or_else(|e| panic!("suffix {suffix:02X}: {e}"));
            assert_eq!(ins.len, 4, "suffix {suffix:02X}");
        }
        // Memory form with a valid suffix: 0F 0F 00 BF ([rax], pavgusb).
        let ins = dec(&[0x0F, 0x0F, 0x00, 0xBF]);
        assert_eq!(ins.len, 4);
        assert_eq!(ins.class, Class::Other);
        assert!(mem_of(&ins.operands[0]).base.is_some());
    }

    #[test]
    fn three_dnow_suffix_list_is_exactly_24_objdump_values() {
        assert_eq!(TDNOW_SUFFIXES.len(), 24);
        let mut sorted = TDNOW_SUFFIXES;
        sorted.sort_unstable();
        assert_eq!(sorted, TDNOW_SUFFIXES, "list is kept sorted");
        assert!(TDNOW_SUFFIXES.iter().all(|s| decode(&[0x0F, 0x0F, 0xC0, *s, 0, 0, 0, 0], 0).is_ok()));
    }

    #[test]
    fn padlock_register_forms_decode_memory_forms_do_not() {
        // xstore-rng (0F A7 C0), xcrypt-ecb (0F A7 C8), xsha1 (0F A6 C8),
        // and the F3-prefixed forms (repz xsha1 F3 0F A6 C8): 3 bytes plus
        // prefixes, as Capstone 5 decodes them.
        for bytes in [
            &[0x0Fu8, 0xA7, 0xC0][..],
            &[0x0F, 0xA7, 0xC8][..],
            &[0x0F, 0xA6, 0xC8][..],
            &[0xF3, 0x0F, 0xA6, 0xC8][..],
            &[0xF3, 0x0F, 0xA7, 0xC8][..],
        ] {
            assert_eq!(decode(bytes, 0).map(|i| i.len), Ok(bytes.len()), "{bytes:02X?}");
        }
        assert_eq!(decode(&[0x0F, 0xA7, 0x00], 0), Err(DecodeError::Unsupported("PadLock")));
        assert!(DecodeError::Unsupported("PadLock").to_string().contains("PadLock"));
    }

    #[test]
    fn rex2_is_explicitly_unsupported() {
        // D5 is REX2 (APX). Not decoded.
        assert_eq!(
            decode(&[0xD5, 0xC0, 0x00], 0),
            Err(DecodeError::Unsupported("REX2 (APX)"))
        );
        assert!(DecodeError::Unsupported("REX2 (APX)").to_string().contains("REX2"));
    }

    /// Table: (bytes, expected implicit_writes). Names are operation width,
    /// as for explicit operands (`edx` for cdq, `al` for lodsb).
    #[test]
    fn implicit_writes_table() {
        #[rustfmt::skip]
        let cases: &[(&[u8], &[&str])] = &[
            // Sign-extension into the DX (or AX) half of a pair.
            (&[0x48, 0x99], &["rdx"]),
            (&[0x99], &["edx"]),
            (&[0x66, 0x99], &["dx"]),
            (&[0x98], &["eax"]),
            (&[0x48, 0x98], &["rax"]),
            (&[0x66, 0x98], &["ax"]),
            // One-operand mul/imul (F6/F7 /4, /5) and div/idiv (/6, /7) write the pair.
            (&[0xF7, 0xE1], &["eax", "edx"]),
            (&[0xF7, 0xE9], &["eax", "edx"]),
            (&[0xF7, 0xF1], &["eax", "edx"]),
            (&[0x48, 0xF7, 0xF9], &["rax", "rdx"]),
            (&[0x66, 0xF7, 0xE1], &["ax", "dx"]),
            (&[0xF6, 0xE1], &["ax"]),
            (&[0xF6, 0xF9], &["ax"]),
            // neg and not write only their operand.
            (&[0xF7, 0xD9], &[]),
            (&[0xF7, 0xD1], &[]),
            // Two- and three-operand imul write only the destination.
            (&[0x0F, 0xAF, 0xC1], &[]),
            (&[0x6B, 0xC0, 0x03], &[]),
            // System and atomic opcodes.
            (&[0x0F, 0xA2], &["eax", "ebx", "ecx", "edx"]),
            (&[0x0F, 0x31], &["eax", "edx"]),
            (&[0x0F, 0xC7, 0x08], &["eax", "edx"]),
            (&[0x48, 0x0F, 0xC7, 0x08], &["rax", "rdx"]),
            (&[0x0F, 0xB1, 0x08], &["eax"]),
            (&[0x0F, 0xB0, 0x08], &["al"]),
            // xlat writes AL.
            (&[0xD7], &["al"]),
            // Plain string instructions: source and destination pointers.
            (&[0xA4], &["rsi", "rdi"]),
            (&[0xA6], &["rsi", "rdi"]),
            (&[0xAA], &["rdi"]),
            (&[0xAB], &["rdi"]),
            (&[0xAC], &["al", "rsi"]),
            (&[0x48, 0xAD], &["rax", "rsi"]),
            (&[0xAE], &["rdi"]),
            (&[0x48, 0xAF], &["rdi"]),
            // With a rep prefix, rcx is written too.
            (&[0xF3, 0xA4], &["rsi", "rdi", "rcx"]),
            (&[0xF3, 0x48, 0xA5], &["rsi", "rdi", "rcx"]),
            (&[0xF3, 0xA6], &["rsi", "rdi", "rcx"]),
            (&[0xF3, 0x48, 0xAB], &["rdi", "rcx"]),
            (&[0xF2, 0xAE], &["rdi", "rcx"]),
            // 67 prefix: the address-size names.
            (&[0x67, 0xA4], &["esi", "edi"]),
            (&[0x67, 0xE2, 0x00], &["ecx"]),
            // Loops write rcx (ecx with 67). jrcxz writes nothing.
            (&[0xE2, 0x00], &["rcx"]),
            (&[0xE1, 0x00], &["rcx"]),
            (&[0xE3, 0x00], &[]),
            // Stack and frame instructions.
            (&[0x50], &["rsp"]),
            (&[0x9C], &["rsp"]),
            (&[0x9D], &["rsp"]),
            (&[0xC9], &["rsp", "rbp"]),
            (&[0xC8, 0x10, 0x00, 0x00], &["rsp", "rbp"]),
            (&[0xCD, 0x80], &["rsp"]),
            // Flag-only and flag-to-AH instructions.
            (&[0x9E], &[]),
            (&[0x9F], &["ah"]),
            (&[0xF8], &[]),
            (&[0xFD], &[]),
            (&[0x9B], &[]),
            (&[0xF5], &[]),
        ];
        for (bytes, want) in cases {
            let ins = dec(bytes);
            assert_eq!(ins.implicit_writes, *want, "implicit_writes {bytes:02X?}");
        }
    }

    #[test]
    fn implicit_writes_reach_the_record() {
        // cdq: edx is in the record's writes list, as capstone would report it.
        let rec = decode_instruction(&[0x99], 0).unwrap();
        assert_eq!(rec.writes, vec!["edx".to_string()]);
        // rep movsb: rsi, rdi and rcx.
        let rec = decode_instruction(&[0xF3, 0xA4], 0).unwrap();
        assert_eq!(rec.writes, vec!["rsi", "rdi", "rcx"]);
        // idiv rcx: explicit writes first (none), then rax and rdx.
        let rec = decode_instruction(&[0x48, 0xF7, 0xF9], 0).unwrap();
        assert_eq!(rec.writes, vec!["rax", "rdx"]);
    }

    /// Records only carry what `to_instruction` keeps. These tests show each
    /// field it drops by decoding two encodings that differ only in that field.
    #[test]
    fn to_instruction_drops_memory_scale() {
        // mov eax,[rdx+rcx*1+8] and mov eax,[rdx+rcx*8+8]: same record.
        let a = decode_instruction(&[0x8B, 0x44, 0x0A, 0x08], 0).unwrap();
        let b = decode_instruction(&[0x8B, 0x44, 0xCA, 0x08], 0).unwrap();
        assert_eq!(mem_of(&dec(&[0x8B, 0x44, 0xCA, 0x08]).operands[1]).scale, 8);
        assert_eq!(mem_of(&dec(&[0x8B, 0x44, 0x0A, 0x08]).operands[1]).scale, 1);
        assert_eq!(a, b, "scale is dropped by to_instruction");
    }

    #[test]
    fn to_instruction_drops_segment_override() {
        // mov rbx,fs:[0x28] and mov rbx,cs:[0x28]: same length, same operand
        // shape. Only the fs one has a segment and no resolved target.
        let fs = decode(&[0x64, 0x48, 0x8B, 0x1C, 0x25, 0x28, 0, 0, 0], 0).unwrap();
        let cs = decode(&[0x2E, 0x48, 0x8B, 0x1C, 0x25, 0x28, 0, 0, 0], 0).unwrap();
        assert_eq!(mem_of(&fs.operands[1]).segment, Some("fs"));
        assert_eq!(mem_of(&fs.operands[1]).target, None);
        assert_eq!(mem_of(&cs.operands[1]).segment, None);
        assert_eq!(mem_of(&cs.operands[1]).target, Some(0x28));
        // The record shows an absolute [0x28] for both: segment and target are gone.
        assert_eq!(fs.to_instruction(), cs.to_instruction(), "segment is dropped");
    }

    #[test]
    fn to_instruction_drops_prefix_len() {
        // rep ret (F3 C3) has prefix_len 1, the record has no such field: the
        // prefix bytes are only counted in `size`, same as `ret` plus one byte.
        let ins = decode(&[0xF3, 0xC3], 0).unwrap();
        assert_eq!(ins.prefix_len, 1);
        let rec = ins.to_instruction();
        assert_eq!(rec.size, 2, "prefix bytes are inside size");
        assert_eq!(rec.mnemonic, "ret");
    }

    #[test]
    fn to_instruction_drops_lock_and_rep_flags() {
        // lock cmpxchg [rcx],edx and cmpxchg [rcx],edx: same record, lock is lost.
        // The one byte of difference is in `size` (the prefix is inside it).
        let locked = decode_instruction(&[0xF0, 0x0F, 0xB1, 0x11], 0).unwrap();
        let plain = decode_instruction(&[0x0F, 0xB1, 0x11], 0).unwrap();
        assert_eq!(locked.size, plain.size + 1);
        assert_eq!(
            Instruction { size: 0, ..locked.clone() },
            Instruction { size: 0, ..plain.clone() },
            "lock is dropped"
        );
        assert!(decode(&[0xF0, 0x0F, 0xB1, 0x11], 0).unwrap().lock);
        // rep movsb: the rep prefix is not stored, only its effect on rcx survives.
        let rep = decode_instruction(&[0xF3, 0xA4], 0).unwrap();
        let once = decode_instruction(&[0xA4], 0).unwrap();
        assert_eq!(rep.operands, once.operands);
        assert_eq!(rep.writes.len(), once.writes.len() + 1);
        assert_eq!(rep.writes.last().map(String::as_str), Some("rcx"));
    }

    #[test]
    fn to_instruction_drops_access_and_class() {
        // add [rax],1 (read and write) and cmp [rax],1 (read only): the record
        // operands are identical. Only the mnemonic tells them apart.
        let add = decode_instruction(&[0x83, 0x00, 0x01], 0).unwrap();
        let cmp = decode_instruction(&[0x83, 0x38, 0x01], 0).unwrap();
        assert_eq!(add.operands, cmp.operands, "access is dropped");
        assert_ne!(add.mnemonic, cmp.mnemonic);
        assert!(add.writes.is_empty() && cmp.writes.is_empty());
    }

    #[test]
    fn to_instruction_drops_branch_target_kind() {
        // call rel32 to 0x1015 and movabs rax,0x1015: the branch target becomes
        // an 8-byte immediate, the same shape as a 64-bit constant.
        let call = decode_instruction(&[0xE8, 0x10, 0, 0, 0], 0x1000).unwrap();
        let movabs = decode_instruction(&[0x48, 0xB8, 0x15, 0x10, 0, 0, 0, 0, 0, 0], 0x1000).unwrap();
        assert_eq!(call.operands[0], movabs.operands[1]);
        assert_eq!(call.operands[0].imm_value(), Some(0x1015));
        assert_eq!(call.operands[0].size, 8);
    }

    #[test]
    fn to_instruction_keeps_immediate_encoded_size_not_width() {
        // add rax,-1 with imm8 and with imm32: both give Imm(-1), sizes 1 and 4.
        let short = decode_instruction(&[0x48, 0x83, 0xC0, 0xFF], 0).unwrap();
        let long = decode_instruction(&[0x48, 0x05, 0xFF, 0xFF, 0xFF, 0xFF], 0).unwrap();
        assert_eq!(short.operands[1].imm_value(), Some(-1));
        assert_eq!(long.operands[1].imm_value(), Some(-1));
        assert_eq!(short.operands[1].size, 1);
        assert_eq!(long.operands[1].size, 4);
    }

    #[test]
    fn to_instruction_keeps_rip_base_and_derivable_target() {
        // The record keeps base "rip" and disp; its target is address+size+disp.
        let ins = decode(&[0x48, 0x8D, 0x05, 0x10, 0, 0, 0], 0x40_1000).unwrap();
        let rec = ins.to_instruction();
        assert!(rec.operands[1].is_mem_base("rip"));
        assert_eq!(rec.operands[1].mem_ref().map(|m| m.disp), Some(0x10));
        assert_eq!(rec.address + rec.size + 0x10, ins.rip_target().unwrap());
    }

    #[test]
    fn addr32_rip_base_is_eip_and_not_rip_in_record() {
        // 67 lea eax,[rip+0x10]: the base is eip, so is_mem_base("rip") is false
        // even though the operand is RIP-relative.
        let ins = decode(&[0x67, 0x8D, 0x05, 0x10, 0, 0, 0], 0x1000).unwrap();
        assert!(mem_of(&ins.operands[1]).rip_relative);
        let rec = ins.to_instruction();
        assert!(!rec.operands[1].is_mem_base("rip"));
        assert!(rec.operands[1].is_mem_base("eip"));
    }
}

/// SSE/SSE2 and x87 forms: bytes, length, class, mnemonic and operands. Each
/// operand is `kind/access/size`, where access is `-`, `r`, `w` or `rw`.
#[cfg(test)]
mod sse_x87_tests {
    use super::*;

    fn dec(bytes: &[u8]) -> Insn {
        decode(bytes, 0x1000).unwrap_or_else(|e| panic!("{bytes:02X?}: {e}"))
    }

    fn acc_str(a: Access) -> &'static str {
        match (a.read, a.write) {
            (false, false) => "-",
            (true, false) => "r",
            (false, true) => "w",
            (true, true) => "rw",
        }
    }

    fn full(ins: &Insn) -> Vec<String> {
        ins.operands
            .iter()
            .map(|o| {
                let kind = match &o.kind {
                    OperandKind::Reg(r) => format!("R:{}", r.name),
                    OperandKind::Mem(_) => "M".to_string(),
                    OperandKind::Imm(v) => format!("I:{v}"),
                    OperandKind::Target(t) => format!("T:{t:x}"),
                };
                format!("{kind}/{}/{}", acc_str(o.access), o.size)
            })
            .collect()
    }

    fn check(cases: &[(&[u8], usize, Class, &str, &[&str])]) {
        for (bytes, len, class, mnem, ops) in cases {
            let ins = dec(bytes);
            assert_eq!(ins.len, *len, "len {bytes:02X?}");
            assert_eq!(ins.class, *class, "class {bytes:02X?}");
            assert_eq!(ins.mnemonic, *mnem, "mnemonic {bytes:02X?}");
            assert_eq!(full(&ins), ops.to_vec(), "operands {bytes:02X?}");
            assert!(ins.implicit_writes.is_empty(), "implicit {bytes:02X?}");
        }
    }

    #[test]
    fn mmx_movd_load_0f6e() {
        #[rustfmt::skip]
        check(&[
            (&[0x0F, 0x6E, 0xC0], 3, Class::Mov, "movd", &["R:mm0/w/8", "R:eax/r/4"]),
        ]);
    }

    #[test]
    fn mmx_movq_load_rex_w_0f6e() {
        #[rustfmt::skip]
        check(&[
            (&[0x48, 0x0F, 0x6E, 0xC8], 4, Class::Mov, "movq", &["R:mm1/w/8", "R:rax/r/8"]),
        ]);
    }

    #[test]
    fn mmx_movd_store_0f7e() {
        #[rustfmt::skip]
        check(&[
            (&[0x0F, 0x7E, 0xC2], 3, Class::Mov, "movd", &["R:edx/w/4", "R:mm0/r/8"]),
        ]);
    }

    #[test]
    fn mmx_movq_store_rex_w_0f7e_memory() {
        #[rustfmt::skip]
        check(&[
            (&[0x48, 0x0F, 0x7E, 0x44, 0x24, 0x08], 6, Class::Mov, "movq", &["M/w/8", "R:mm0/r/8"]),
        ]);
    }

    #[test]
    fn mmx_movq_load_0f6f() {
        #[rustfmt::skip]
        check(&[
            (&[0x0F, 0x6F, 0xC1], 3, Class::Mov, "movq", &["R:mm0/w/8", "R:mm1/r/8"]),
        ]);
    }

    #[test]
    fn mmx_movq_store_0f7f_memory() {
        #[rustfmt::skip]
        check(&[
            (&[0x0F, 0x7F, 0x00], 3, Class::Mov, "movq", &["M/w/8", "R:mm0/r/8"]),
        ]);
    }

    #[test]
    fn db_slash6_memory_is_invalid() {
        // DB 30 = reg 6, [rax]; DB 75 08 = reg 6, [rbp+8].
        for bytes in [&[0xDB, 0x30][..], &[0xDB, 0x75, 0x08][..]] {
            assert!(
                matches!(decode(bytes, 0x1000), Err(DecodeError::InvalidOpcode { map: OpcodeMap::OneByte, opcode: 0xDB })),
                "{bytes:02X?}"
            );
        }
    }

    #[test]
    fn db_neighbours_still_decode() {
        #[rustfmt::skip]
        check(&[
            // DB /5 (fldt m80) and DB /7 (fstp m80) memory forms.
            (&[0xDB, 0x28], 2, Class::Other, "fldt", &["R:st/w/10", "M/r/10"]),
            (&[0xDB, 0x38], 2, Class::Other, "fstpt", &["M/w/10", "R:st/r/10"]),
            // DB F1 = fcomi st, st(1): the register form of /6 is valid.
            (&[0xDB, 0xF1], 2, Class::Cmp, "fcomi", &["R:st/r/10", "R:st(1)/r/10"]),
        ]);
    }

    #[test]
    fn sse_full_width_moves() {
        #[rustfmt::skip]
        check(&[
            (&[0x0F, 0x10, 0xC1], 3, Class::Mov, "movups", &["R:xmm0/w/16", "R:xmm1/r/16"]),
            (&[0x0F, 0x11, 0x00], 3, Class::Mov, "movups", &["M/w/16", "R:xmm0/r/16"]),
            (&[0x44, 0x0F, 0x28, 0xC1], 4, Class::Mov, "movaps", &["R:xmm8/w/16", "R:xmm1/r/16"]),
            (&[0x0F, 0x29, 0x00], 3, Class::Mov, "movaps", &["M/w/16", "R:xmm0/r/16"]),
            (&[0x66, 0x0F, 0x28, 0x00], 4, Class::Mov, "movapd", &["R:xmm0/w/16", "M/r/16"]),
            (&[0x66, 0x0F, 0x6F, 0x00], 4, Class::Mov, "movdqa", &["R:xmm0/w/16", "M/r/16"]),
            (&[0x66, 0x0F, 0x7F, 0x00], 4, Class::Mov, "movdqa", &["M/w/16", "R:xmm0/r/16"]),
            (&[0xF3, 0x0F, 0x6F, 0xC1], 4, Class::Mov, "movdqu", &["R:xmm0/w/16", "R:xmm1/r/16"]),
            (&[0xF3, 0x0F, 0x7F, 0x4C, 0x24, 0x10], 6, Class::Mov, "movdqu", &["M/w/16", "R:xmm1/r/16"]),
        ]);
    }

    #[test]
    fn sse_movd_movq() {
        #[rustfmt::skip]
        check(&[
            (&[0x66, 0x0F, 0x6E, 0xC0], 4, Class::Mov, "movd", &["R:xmm0/w/16", "R:eax/r/4"]),
            (&[0x66, 0x48, 0x0F, 0x6E, 0xC0], 5, Class::Mov, "movq", &["R:xmm0/w/16", "R:rax/r/8"]),
            (&[0x66, 0x0F, 0x6E, 0x00], 4, Class::Mov, "movd", &["R:xmm0/w/16", "M/r/4"]),
            (&[0x66, 0x0F, 0x7E, 0xC0], 4, Class::Mov, "movd", &["R:eax/w/4", "R:xmm0/r/16"]),
            (&[0x66, 0x48, 0x0F, 0x7E, 0xC0], 5, Class::Mov, "movq", &["R:rax/w/8", "R:xmm0/r/16"]),
            (&[0x66, 0x48, 0x0F, 0x7E, 0x00], 5, Class::Mov, "movq", &["M/w/8", "R:xmm0/r/16"]),
        ]);
    }

    #[test]
    fn sse_packed_logic_and_compare() {
        #[rustfmt::skip]
        check(&[
            (&[0x66, 0x0F, 0xEF, 0xC0], 4, Class::Other, "pxor", &["R:xmm0/rw/16", "R:xmm0/r/16"]),
            (&[0x66, 0x0F, 0xEB, 0xC1], 4, Class::Other, "por", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0xDB, 0x08], 4, Class::Other, "pand", &["R:xmm1/rw/16", "M/r/16"]),
            (&[0x66, 0x0F, 0xDF, 0xC1], 4, Class::Other, "pandn", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x74, 0xC1], 4, Class::Other, "pcmpeqb", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x75, 0xC1], 4, Class::Other, "pcmpeqw", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x76, 0x00], 4, Class::Other, "pcmpeqd", &["R:xmm0/rw/16", "M/r/16"]),
            (&[0x66, 0x0F, 0xD7, 0xC1], 4, Class::Other, "pmovmskb", &["R:eax/w/4", "R:xmm1/r/16"]),
            (&[0x66, 0x48, 0x0F, 0xD7, 0xC1], 5, Class::Other, "pmovmskb", &["R:rax/w/8", "R:xmm1/r/16"]),
        ]);
    }

    #[test]
    fn sse_unpack_and_shuffle() {
        #[rustfmt::skip]
        check(&[
            (&[0x66, 0x0F, 0x60, 0xC1], 4, Class::Other, "punpcklbw", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x61, 0xC1], 4, Class::Other, "punpcklwd", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x62, 0xC1], 4, Class::Other, "punpckldq", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x6C, 0xC1], 4, Class::Other, "punpcklqdq", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x68, 0xC1], 4, Class::Other, "punpckhbw", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x69, 0xC1], 4, Class::Other, "punpckhwd", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x6A, 0xC1], 4, Class::Other, "punpckhdq", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x6D, 0x00], 4, Class::Other, "punpckhqdq", &["R:xmm0/rw/16", "M/r/16"]),
            (&[0x66, 0x0F, 0x70, 0xC1, 0x1B], 5, Class::Other, "pshufd", &["R:xmm0/w/16", "R:xmm1/r/16", "I:27/r/1"]),
        ]);
    }

    #[test]
    fn sse_scalar_arithmetic() {
        #[rustfmt::skip]
        check(&[
            (&[0xF3, 0x0F, 0x58, 0xC1], 4, Class::Other, "addss", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0xF3, 0x0F, 0x59, 0x00], 4, Class::Other, "mulss", &["R:xmm0/rw/16", "M/r/4"]),
            (&[0xF3, 0x0F, 0x5C, 0xC1], 4, Class::Other, "subss", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0xF3, 0x0F, 0x5E, 0xC1], 4, Class::Other, "divss", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0xF2, 0x0F, 0x58, 0xC1], 4, Class::Other, "addsd", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0xF2, 0x0F, 0x59, 0x00], 4, Class::Other, "mulsd", &["R:xmm0/rw/16", "M/r/8"]),
            (&[0xF2, 0x0F, 0x5C, 0xC1], 4, Class::Other, "subsd", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0xF2, 0x0F, 0x5E, 0xC1], 4, Class::Other, "divsd", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
        ]);
    }

    #[test]
    fn sse_scalar_compares() {
        #[rustfmt::skip]
        check(&[
            (&[0x0F, 0x2E, 0xC1], 3, Class::Cmp, "ucomiss", &["R:xmm0/r/16", "R:xmm1/r/16"]),
            (&[0x66, 0x0F, 0x2E, 0xC1], 4, Class::Cmp, "ucomisd", &["R:xmm0/r/16", "R:xmm1/r/16"]),
            (&[0x0F, 0x2F, 0x00], 3, Class::Cmp, "comiss", &["R:xmm0/r/16", "M/r/4"]),
            (&[0x66, 0x0F, 0x2F, 0x00], 4, Class::Cmp, "comisd", &["R:xmm0/r/16", "M/r/8"]),
        ]);
    }

    #[test]
    fn sse_scalar_conversions() {
        #[rustfmt::skip]
        check(&[
            (&[0xF3, 0x0F, 0x2A, 0xC0], 4, Class::Other, "cvtsi2ss", &["R:xmm0/rw/16", "R:eax/r/4"]),
            (&[0xF3, 0x48, 0x0F, 0x2A, 0xC0], 5, Class::Other, "cvtsi2ss", &["R:xmm0/rw/16", "R:rax/r/8"]),
            (&[0xF2, 0x0F, 0x2A, 0x00], 4, Class::Other, "cvtsi2sd", &["R:xmm0/rw/16", "M/r/4"]),
            (&[0xF2, 0x48, 0x0F, 0x2A, 0x00], 5, Class::Other, "cvtsi2sd", &["R:xmm0/rw/16", "M/r/8"]),
            (&[0xF3, 0x0F, 0x2C, 0xC0], 4, Class::Other, "cvttss2si", &["R:eax/w/4", "R:xmm0/r/16"]),
            (&[0xF3, 0x48, 0x0F, 0x2C, 0xC0], 5, Class::Other, "cvttss2si", &["R:rax/w/8", "R:xmm0/r/16"]),
            (&[0xF2, 0x0F, 0x2C, 0xC1], 4, Class::Other, "cvttsd2si", &["R:eax/w/4", "R:xmm1/r/16"]),
            (&[0xF2, 0x48, 0x0F, 0x2C, 0x00], 5, Class::Other, "cvttsd2si", &["R:rax/w/8", "M/r/8"]),
        ]);
    }

    #[test]
    fn sse_scalar_moves() {
        #[rustfmt::skip]
        check(&[
            // Register forms merge the low element, so they are not plain moves.
            (&[0xF3, 0x0F, 0x10, 0xC1], 4, Class::Other, "movss", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            (&[0xF3, 0x0F, 0x11, 0xC1], 4, Class::Other, "movss", &["R:xmm1/rw/16", "R:xmm0/r/16"]),
            (&[0xF2, 0x0F, 0x10, 0xC1], 4, Class::Other, "movsd", &["R:xmm0/rw/16", "R:xmm1/r/16"]),
            // Memory forms are plain moves.
            (&[0xF3, 0x0F, 0x10, 0x00], 4, Class::Mov, "movss", &["R:xmm0/w/16", "M/r/4"]),
            (&[0xF3, 0x0F, 0x11, 0x00], 4, Class::Mov, "movss", &["M/w/4", "R:xmm0/r/16"]),
            (&[0xF2, 0x0F, 0x10, 0x00], 4, Class::Mov, "movsd", &["R:xmm0/w/16", "M/r/8"]),
            (&[0xF2, 0x0F, 0x11, 0x00], 4, Class::Mov, "movsd", &["M/w/8", "R:xmm0/r/16"]),
        ]);
    }

    #[test]
    fn sse_prefix_rules_and_unmodelled_forms() {
        // 66 together with F3 selects no form. It stays unmodelled, length kept.
        let ins = dec(&[0x66, 0xF3, 0x0F, 0x10, 0xC1]);
        assert_eq!((ins.len, ins.class, ins.mnemonic), (5, Class::Other, "(unmodelled)"));
        // pmovmskb has no memory form. The memory form stays unmodelled.
        let ins = dec(&[0x66, 0x0F, 0xD7, 0x00]);
        assert_eq!((ins.len, ins.mnemonic), (4, "(unmodelled)"));
        assert_eq!(full(&ins), vec!["M/rw/0"]);
        // 0F 5B with F2 selects no form.
        let ins = dec(&[0xF2, 0x0F, 0x5B, 0x00]);
        assert_eq!((ins.len, ins.mnemonic), (4, "(unmodelled)"));
        // Undefined x87 register form D9 EF.
        let ins = dec(&[0xD9, 0xEF]);
        assert_eq!((ins.len, ins.mnemonic), (2, "(unmodelled)"));
        // DE memory group (word-integer arithmetic) is not modelled.
        let ins = dec(&[0xDE, 0x00]);
        assert_eq!((ins.len, ins.mnemonic), (2, "(unmodelled)"));
        assert_eq!(full(&ins), vec!["M/rw/0"]);
    }

    #[test]
    fn x87_memory_transfers() {
        #[rustfmt::skip]
        check(&[
            (&[0xD9, 0x00], 2, Class::Other, "flds", &["R:st/w/10", "M/r/4"]),
            (&[0xDD, 0x00], 2, Class::Other, "fldl", &["R:st/w/10", "M/r/8"]),
            (&[0xDB, 0x28], 2, Class::Other, "fldt", &["R:st/w/10", "M/r/10"]),
            (&[0xDB, 0x00], 2, Class::Other, "fildl", &["R:st/w/10", "M/r/4"]),
            (&[0xDF, 0x00], 2, Class::Other, "filds", &["R:st/w/10", "M/r/2"]),
            (&[0xDF, 0x28], 2, Class::Other, "fildll", &["R:st/w/10", "M/r/8"]),
            (&[0xD9, 0x10], 2, Class::Other, "fsts", &["M/w/4", "R:st/r/10"]),
            (&[0xD9, 0x18], 2, Class::Other, "fstps", &["M/w/4", "R:st/r/10"]),
            (&[0xDD, 0x10], 2, Class::Other, "fstl", &["M/w/8", "R:st/r/10"]),
            (&[0xDD, 0x18], 2, Class::Other, "fstpl", &["M/w/8", "R:st/r/10"]),
            (&[0xDB, 0x38], 2, Class::Other, "fstpt", &["M/w/10", "R:st/r/10"]),
            (&[0xDB, 0x10], 2, Class::Other, "fistl", &["M/w/4", "R:st/r/10"]),
            (&[0xDB, 0x18], 2, Class::Other, "fistpl", &["M/w/4", "R:st/r/10"]),
            (&[0xDF, 0x10], 2, Class::Other, "fists", &["M/w/2", "R:st/r/10"]),
            (&[0xDF, 0x18], 2, Class::Other, "fistps", &["M/w/2", "R:st/r/10"]),
            (&[0xDF, 0x38], 2, Class::Other, "fistpll", &["M/w/8", "R:st/r/10"]),
            (&[0xDB, 0x08], 2, Class::Other, "fisttpl", &["M/w/4", "R:st/r/10"]),
            (&[0xDF, 0x08], 2, Class::Other, "fisttps", &["M/w/2", "R:st/r/10"]),
            (&[0xDD, 0x08], 2, Class::Other, "fisttpll", &["M/w/8", "R:st/r/10"]),
            (&[0xD9, 0x28], 2, Class::Other, "fldcw", &["M/r/2"]),
            (&[0xD9, 0x38], 2, Class::Other, "fnstcw", &["M/w/2"]),
        ]);
    }

    #[test]
    fn x87_memory_arithmetic() {
        #[rustfmt::skip]
        check(&[
            (&[0xD8, 0x00], 2, Class::Other, "fadds", &["R:st/rw/10", "M/r/4"]),
            (&[0xD8, 0x08], 2, Class::Other, "fmuls", &["R:st/rw/10", "M/r/4"]),
            (&[0xD8, 0x20], 2, Class::Other, "fsubs", &["R:st/rw/10", "M/r/4"]),
            (&[0xD8, 0x28], 2, Class::Other, "fsubrs", &["R:st/rw/10", "M/r/4"]),
            (&[0xD8, 0x30], 2, Class::Other, "fdivs", &["R:st/rw/10", "M/r/4"]),
            (&[0xD8, 0x38], 2, Class::Other, "fdivrs", &["R:st/rw/10", "M/r/4"]),
            (&[0xDC, 0x00], 2, Class::Other, "faddl", &["R:st/rw/10", "M/r/8"]),
            (&[0xDC, 0x08], 2, Class::Other, "fmull", &["R:st/rw/10", "M/r/8"]),
            (&[0xDC, 0x20], 2, Class::Other, "fsubl", &["R:st/rw/10", "M/r/8"]),
            (&[0xDC, 0x28], 2, Class::Other, "fsubrl", &["R:st/rw/10", "M/r/8"]),
            (&[0xDC, 0x30], 2, Class::Other, "fdivl", &["R:st/rw/10", "M/r/8"]),
            (&[0xDC, 0x38], 2, Class::Other, "fdivrl", &["R:st/rw/10", "M/r/8"]),
        ]);
    }

    #[test]
    fn x87_register_arithmetic_and_compares() {
        #[rustfmt::skip]
        check(&[
            // D8: st(0) op= st(i).
            (&[0xD8, 0xC1], 2, Class::Other, "fadd", &["R:st/rw/10", "R:st(1)/r/10"]),
            (&[0xD8, 0xC9], 2, Class::Other, "fmul", &["R:st/rw/10", "R:st(1)/r/10"]),
            (&[0xD8, 0xE1], 2, Class::Other, "fsub", &["R:st/rw/10", "R:st(1)/r/10"]),
            (&[0xD8, 0xE9], 2, Class::Other, "fsubr", &["R:st/rw/10", "R:st(1)/r/10"]),
            (&[0xD8, 0xF1], 2, Class::Other, "fdiv", &["R:st/rw/10", "R:st(1)/r/10"]),
            (&[0xD8, 0xF9], 2, Class::Other, "fdivr", &["R:st/rw/10", "R:st(1)/r/10"]),
            (&[0xD8, 0xD1], 2, Class::Cmp, "fcom", &["R:st/r/10", "R:st(1)/r/10"]),
            (&[0xD8, 0xD9], 2, Class::Cmp, "fcomp", &["R:st/r/10", "R:st(1)/r/10"]),
            // D9: loads, exchange, constants, and the single-operand group.
            (&[0xD9, 0xC1], 2, Class::Other, "fld", &["R:st/w/10", "R:st(1)/r/10"]),
            (&[0xD9, 0xC9], 2, Class::Other, "fxch", &["R:st/rw/10", "R:st(1)/rw/10"]),
            (&[0xD9, 0xD0], 2, Class::Other, "fnop", &[]),
            (&[0xD9, 0xE0], 2, Class::Other, "fchs", &["R:st/rw/10"]),
            (&[0xD9, 0xE1], 2, Class::Other, "fabs", &["R:st/rw/10"]),
            (&[0xD9, 0xE4], 2, Class::Cmp, "ftst", &["R:st/r/10"]),
            (&[0xD9, 0xE5], 2, Class::Other, "fxam", &["R:st/r/10"]),
            (&[0xD9, 0xE8], 2, Class::Other, "fld1", &["R:st/w/10"]),
            (&[0xD9, 0xEE], 2, Class::Other, "fldz", &["R:st/w/10"]),
            (&[0xD9, 0xF0], 2, Class::Other, "f2xm1", &["R:st/rw/10"]),
            (&[0xD9, 0xF1], 2, Class::Other, "fyl2x", &["R:st/r/10", "R:st(1)/rw/10"]),
            (&[0xD9, 0xF3], 2, Class::Other, "fpatan", &["R:st/r/10", "R:st(1)/rw/10"]),
            (&[0xD9, 0xF4], 2, Class::Other, "fxtract", &["R:st/rw/10"]),
            (&[0xD9, 0xF5], 2, Class::Other, "fprem1", &["R:st/rw/10", "R:st(1)/r/10"]),
            (&[0xD9, 0xF6], 2, Class::Other, "fdecstp", &[]),
            (&[0xD9, 0xF7], 2, Class::Other, "fincstp", &[]),
            (&[0xD9, 0xF8], 2, Class::Other, "fprem", &["R:st/rw/10", "R:st(1)/r/10"]),
            (&[0xD9, 0xF9], 2, Class::Other, "fyl2xp1", &["R:st/r/10", "R:st(1)/rw/10"]),
            (&[0xD9, 0xFA], 2, Class::Other, "fsqrt", &["R:st/rw/10"]),
            (&[0xD9, 0xFC], 2, Class::Other, "frndint", &["R:st/rw/10"]),
            (&[0xD9, 0xFD], 2, Class::Other, "fscale", &["R:st/rw/10", "R:st(1)/r/10"]),
            (&[0xD9, 0xFE], 2, Class::Other, "fsin", &["R:st/rw/10"]),
            (&[0xD9, 0xFF], 2, Class::Other, "fcos", &["R:st/rw/10"]),
            // DC: st(i) op= st(0). The SDM names: E0 fsubr, E8 fsub, F0 fdivr, F8 fdiv.
            (&[0xDC, 0xC1], 2, Class::Other, "fadd", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDC, 0xC9], 2, Class::Other, "fmul", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDC, 0xE1], 2, Class::Other, "fsubr", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDC, 0xE9], 2, Class::Other, "fsub", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDC, 0xF1], 2, Class::Other, "fdivr", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDC, 0xF9], 2, Class::Other, "fdiv", &["R:st(1)/rw/10", "R:st/r/10"]),
            // DD: fst and fstp st(i). DD D8 is fstp st(0).
            (&[0xDD, 0xD1], 2, Class::Other, "fst", &["R:st(1)/w/10", "R:st/r/10"]),
            (&[0xDD, 0xD9], 2, Class::Other, "fstp", &["R:st(1)/w/10", "R:st/r/10"]),
            (&[0xDD, 0xD8], 2, Class::Other, "fstp", &["R:st/w/10", "R:st/r/10"]),
            // DE: arithmetic with a pop. DE D9 is fcompp.
            (&[0xDE, 0xC1], 2, Class::Other, "faddp", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDE, 0xC9], 2, Class::Other, "fmulp", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDE, 0xE1], 2, Class::Other, "fsubrp", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDE, 0xE9], 2, Class::Other, "fsubp", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDE, 0xF1], 2, Class::Other, "fdivrp", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDE, 0xF9], 2, Class::Other, "fdivp", &["R:st(1)/rw/10", "R:st/r/10"]),
            (&[0xDE, 0xD9], 2, Class::Cmp, "fcompp", &["R:st/r/10", "R:st(1)/r/10"]),
        ]);
    }

    #[test]
    fn x87_undefined_register_forms_stay_unmodelled() {
        // DE D1 (fcomp-like, reg 2) is undefined, so it is not modelled.
        assert_eq!(dec(&[0xDE, 0xD1]).mnemonic, "(unmodelled)");
        assert_eq!(dec(&[0xDE, 0xD1]).len, 2);
        // DD C8 (reg 1, undocumented fxch4 slot) is not modelled.
        assert_eq!(dec(&[0xDD, 0xC8]).mnemonic, "(unmodelled)");
        // DB E0 (8087 feni) and DB E4 (8087 fsetpm slot) are not modelled.
        assert_eq!(dec(&[0xDB, 0xE0]).mnemonic, "(unmodelled)");
        assert_eq!(dec(&[0xDB, 0xE4]).mnemonic, "(unmodelled)");
        // DF E1 (undefined in the DF register group) is not modelled.
        assert_eq!(dec(&[0xDF, 0xE1]).mnemonic, "(unmodelled)");
    }

    #[test]
    fn sse_and_x87_writes_reach_the_record() {
        // addss and movd to eax write their destination. Stores and compares do not.
        assert_eq!(dec(&[0xF3, 0x0F, 0x58, 0xC1]).written_registers(), vec!["xmm0"]);
        assert_eq!(dec(&[0x66, 0x0F, 0x7E, 0xC0]).written_registers(), vec!["eax"]);
        assert!(dec(&[0x0F, 0x11, 0x00]).written_registers().is_empty());
        assert!(dec(&[0x0F, 0x2E, 0xC1]).written_registers().is_empty());
        // fadd st, st(1) writes st. fcom writes nothing.
        assert_eq!(dec(&[0xD8, 0xC1]).written_registers(), vec!["st"]);
        assert!(dec(&[0xD8, 0xD1]).written_registers().is_empty());
        let rec = decode_instruction(&[0xD8, 0xC1], 0).unwrap();
        assert_eq!(rec.mnemonic, "fadd");
        assert_eq!(rec.writes, vec!["st".to_string()]);
    }
}

/// Coverage for the SSE packed-integer, movq, x87 memory and register forms,
/// and int3, int1, hlt, in/out and ins/outs. Each case gives its bytes,
/// length, class, mnemonic, operand kind/access/width and implicit writes.
#[cfg(test)]
mod coverage_tests {
    use super::*;

    fn dec(bytes: &[u8]) -> Insn {
        decode(bytes, 0x1000).unwrap_or_else(|e| panic!("{bytes:02X?}: {e}"))
    }

    fn acc_str(a: Access) -> &'static str {
        match (a.read, a.write) {
            (false, false) => "-",
            (true, false) => "r",
            (false, true) => "w",
            (true, true) => "rw",
        }
    }

    fn full(ins: &Insn) -> Vec<String> {
        ins.operands
            .iter()
            .map(|o| {
                let kind = match &o.kind {
                    OperandKind::Reg(r) => format!("R:{}", r.name),
                    OperandKind::Mem(_) => "M".to_string(),
                    OperandKind::Imm(v) => format!("I:{v}"),
                    OperandKind::Target(t) => format!("T:{t:x}"),
                };
                format!("{kind}/{}/{}", acc_str(o.access), o.size)
            })
            .collect()
    }

    /// (bytes, length, class, mnemonic, operands, implicit writes).
    type Case = (&'static [u8], usize, Class, &'static str, &'static [&'static str], &'static [&'static str]);

    fn check(cases: &[Case]) {
        for (bytes, len, class, mnem, ops, implicit) in cases {
            let ins = dec(bytes);
            assert_eq!(ins.len, *len, "len {bytes:02X?}");
            assert_eq!(ins.class, *class, "class {bytes:02X?}");
            assert_eq!(ins.mnemonic, *mnem, "mnemonic {bytes:02X?}");
            assert_eq!(full(&ins), ops.to_vec(), "operands {bytes:02X?}");
            assert_eq!(ins.implicit_writes, implicit.to_vec(), "implicit {bytes:02X?}");
        }
    }

    #[test]
    fn sse_conversions_and_movq() {
        #[rustfmt::skip]
        check(&[
            (&[0x0F, 0x5B, 0xC1], 3, Class::Other, "cvtdq2ps", &["R:xmm0/w/16", "R:xmm1/r/16"], &[]),
            (&[0x0F, 0x5B, 0x00], 3, Class::Other, "cvtdq2ps", &["R:xmm0/w/16", "M/r/16"], &[]),
            (&[0x66, 0x0F, 0x5B, 0xC1], 4, Class::Other, "cvtps2dq", &["R:xmm0/w/16", "R:xmm1/r/16"], &[]),
            (&[0xF3, 0x0F, 0x5B, 0x00], 4, Class::Other, "cvttps2dq", &["R:xmm0/w/16", "M/r/16"], &[]),
            (&[0xF3, 0x0F, 0x5B, 0xC1], 4, Class::Other, "cvttps2dq", &["R:xmm0/w/16", "R:xmm1/r/16"], &[]),
            // movq load: xmm <- xmm/m64.
            (&[0xF3, 0x0F, 0x7E, 0xC1], 4, Class::Mov, "movq", &["R:xmm0/w/16", "R:xmm1/r/16"], &[]),
            (&[0xF3, 0x0F, 0x7E, 0x00], 4, Class::Mov, "movq", &["R:xmm0/w/16", "M/r/8"], &[]),
            // movq store: xmm/m64 <- xmm (66 0F D6).
            (&[0x66, 0x0F, 0xD6, 0x00], 4, Class::Mov, "movq", &["M/w/8", "R:xmm0/r/16"], &[]),
            (&[0x66, 0x0F, 0xD6, 0xC1], 4, Class::Mov, "movq", &["R:xmm1/w/16", "R:xmm0/r/16"], &[]),
        ]);
    }

    #[test]
    fn sse_pack_and_packed_compare() {
        #[rustfmt::skip]
        check(&[
            (&[0x66, 0x0F, 0x63, 0xC1], 4, Class::Other, "packsswb", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0x64, 0xC1], 4, Class::Other, "pcmpgtb", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0x65, 0x00], 4, Class::Other, "pcmpgtw", &["R:xmm0/rw/16", "M/r/16"], &[]),
            (&[0x66, 0x0F, 0x66, 0xC1], 4, Class::Other, "pcmpgtd", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0x67, 0xC1], 4, Class::Other, "packuswb", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0x6B, 0x00], 4, Class::Other, "packssdw", &["R:xmm0/rw/16", "M/r/16"], &[]),
            // Unpack-high forms (68-6A), already modelled, pinned here too.
            (&[0x66, 0x0F, 0x68, 0xC1], 4, Class::Other, "punpckhbw", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0x69, 0xC1], 4, Class::Other, "punpckhwd", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0x6A, 0xC1], 4, Class::Other, "punpckhdq", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
        ]);
    }

    #[test]
    fn sse_packed_add_sub() {
        #[rustfmt::skip]
        check(&[
            (&[0x66, 0x0F, 0xF8, 0xC1], 4, Class::Other, "psubb", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0xF9, 0xC1], 4, Class::Other, "psubw", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0xFA, 0x00], 4, Class::Other, "psubd", &["R:xmm0/rw/16", "M/r/16"], &[]),
            (&[0x66, 0x0F, 0xFB, 0xC1], 4, Class::Other, "psubq", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0xFC, 0xC1], 4, Class::Other, "paddb", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0xFD, 0xC1], 4, Class::Other, "paddw", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0xFE, 0x00], 4, Class::Other, "paddd", &["R:xmm0/rw/16", "M/r/16"], &[]),
            (&[0x66, 0x0F, 0xD4, 0xC1], 4, Class::Other, "paddq", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            // SSE3 horizontal forms.
            (&[0x66, 0x0F, 0x7C, 0xC1], 4, Class::Other, "haddpd", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0x66, 0x0F, 0x7D, 0xC1], 4, Class::Other, "hsubpd", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0xF2, 0x0F, 0x7C, 0xC1], 4, Class::Other, "haddps", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
            (&[0xF2, 0x0F, 0x7D, 0xC1], 4, Class::Other, "hsubps", &["R:xmm0/rw/16", "R:xmm1/r/16"], &[]),
        ]);
    }

    #[test]
    fn x87_memory_compares_and_integer_arithmetic() {
        #[rustfmt::skip]
        check(&[
            // fcom and fcomp, single and double real (D8 /2-3, DC /2-3).
            (&[0xD8, 0x10], 2, Class::Cmp, "fcoms", &["R:st/r/10", "M/r/4"], &[]),
            (&[0xD8, 0x18], 2, Class::Cmp, "fcomps", &["R:st/r/10", "M/r/4"], &[]),
            (&[0xDC, 0x10], 2, Class::Cmp, "fcoml", &["R:st/r/10", "M/r/8"], &[]),
            (&[0xDC, 0x18], 2, Class::Cmp, "fcompl", &["R:st/r/10", "M/r/8"], &[]),
            // DA group: 32-bit integer memory forms (m32int).
            (&[0xDA, 0x00], 2, Class::Other, "fiaddl", &["R:st/rw/10", "M/r/4"], &[]),
            (&[0xDA, 0x08], 2, Class::Other, "fimull", &["R:st/rw/10", "M/r/4"], &[]),
            (&[0xDA, 0x10], 2, Class::Cmp, "ficoml", &["R:st/r/10", "M/r/4"], &[]),
            (&[0xDA, 0x18], 2, Class::Cmp, "ficompl", &["R:st/r/10", "M/r/4"], &[]),
            (&[0xDA, 0x20], 2, Class::Other, "fisubl", &["R:st/rw/10", "M/r/4"], &[]),
            (&[0xDA, 0x28], 2, Class::Other, "fisubrl", &["R:st/rw/10", "M/r/4"], &[]),
            (&[0xDA, 0x30], 2, Class::Other, "fidivl", &["R:st/rw/10", "M/r/4"], &[]),
            (&[0xDA, 0x38], 2, Class::Other, "fidivrl", &["R:st/rw/10", "M/r/4"], &[]),
            // DF /4 fbld and /6 fbstp: 80-bit packed BCD.
            (&[0xDF, 0x20], 2, Class::Other, "fbld", &["R:st/w/10", "M/r/10"], &[]),
            (&[0xDF, 0x30], 2, Class::Other, "fbstp", &["M/w/10", "R:st/r/10"], &[]),
        ]);
    }

    #[test]
    fn x87_register_fcmov_compares_and_control() {
        #[rustfmt::skip]
        check(&[
            // DA: fcmov on CF, ZF, PF (conditional move, so st(0) is read too).
            (&[0xDA, 0xC1], 2, Class::Other, "fcmovb", &["R:st/rw/10", "R:st(1)/r/10"], &[]),
            (&[0xDA, 0xC9], 2, Class::Other, "fcmove", &["R:st/rw/10", "R:st(1)/r/10"], &[]),
            (&[0xDA, 0xD1], 2, Class::Other, "fcmovbe", &["R:st/rw/10", "R:st(1)/r/10"], &[]),
            (&[0xDA, 0xD9], 2, Class::Other, "fcmovu", &["R:st/rw/10", "R:st(1)/r/10"], &[]),
            (&[0xDA, 0xE9], 2, Class::Cmp, "fucompp", &["R:st/r/10", "R:st(1)/r/10"], &[]),
            // DB: fcmov on not-CF, not-ZF, not-PF.
            (&[0xDB, 0xC1], 2, Class::Other, "fcmovnb", &["R:st/rw/10", "R:st(1)/r/10"], &[]),
            (&[0xDB, 0xC9], 2, Class::Other, "fcmovne", &["R:st/rw/10", "R:st(1)/r/10"], &[]),
            (&[0xDB, 0xD1], 2, Class::Other, "fcmovnbe", &["R:st/rw/10", "R:st(1)/r/10"], &[]),
            (&[0xDB, 0xD9], 2, Class::Other, "fcmovnu", &["R:st/rw/10", "R:st(1)/r/10"], &[]),
            // DB E2 fnclex and DB E3 fninit: no operands.
            (&[0xDB, 0xE2], 2, Class::Other, "fnclex", &[], &[]),
            (&[0xDB, 0xE3], 2, Class::Other, "fninit", &[], &[]),
            // DB E8+i fucomi and DB F0+i fcomi: EFLAGS only.
            (&[0xDB, 0xE9], 2, Class::Cmp, "fucomi", &["R:st/r/10", "R:st(1)/r/10"], &[]),
            (&[0xDB, 0xF1], 2, Class::Cmp, "fcomi", &["R:st/r/10", "R:st(1)/r/10"], &[]),
            // DD: ffree marks the tag empty; fucom and fucomp compare st(0), st(i).
            (&[0xDD, 0xC0], 2, Class::Other, "ffree", &["R:st/w/10"], &[]),
            (&[0xDD, 0xC7], 2, Class::Other, "ffree", &["R:st(7)/w/10"], &[]),
            (&[0xDD, 0xE1], 2, Class::Cmp, "fucom", &["R:st/r/10", "R:st(1)/r/10"], &[]),
            (&[0xDD, 0xE9], 2, Class::Cmp, "fucomp", &["R:st/r/10", "R:st(1)/r/10"], &[]),
            // DF E0 fnstsw ax; DF E8+i fucomip; DF F0+i fcomip.
            (&[0xDF, 0xE0], 2, Class::Other, "fnstsw", &["R:ax/w/2"], &[]),
            (&[0xDF, 0xE9], 2, Class::Cmp, "fucomip", &["R:st/r/10", "R:st(1)/r/10"], &[]),
            (&[0xDF, 0xF1], 2, Class::Cmp, "fcomip", &["R:st/r/10", "R:st(1)/r/10"], &[]),
        ]);
        // fnstsw writes ax as a register result.
        assert_eq!(dec(&[0xDF, 0xE0]).written_registers(), vec!["ax"]);
    }

    #[test]
    fn int3_int1_hlt() {
        #[rustfmt::skip]
        check(&[
            (&[0xCC], 1, Class::Other, "int3", &[], &["rsp"]),
            (&[0xF1], 1, Class::Other, "int1", &[], &["rsp"]),
            (&[0xF4], 1, Class::Other, "hlt", &[], &[]),
        ]);
    }

    #[test]
    fn in_out_immediate_and_dx_ports() {
        #[rustfmt::skip]
        check(&[
            // in al/eax/ax, imm8 (E4, E5, 66 E5).
            (&[0xE4, 0x60], 2, Class::Other, "in", &["R:al/w/1", "I:96/r/1"], &[]),
            (&[0xE5, 0x60], 2, Class::Other, "in", &["R:eax/w/4", "I:96/r/1"], &[]),
            (&[0x66, 0xE5, 0x60], 3, Class::Other, "in", &["R:ax/w/2", "I:96/r/1"], &[]),
            // out imm8, al/eax (E6, E7).
            (&[0xE6, 0x60], 2, Class::Other, "out", &["I:96/r/1", "R:al/r/1"], &[]),
            (&[0xE7, 0x60], 2, Class::Other, "out", &["I:96/r/1", "R:eax/r/4"], &[]),
            // Port in DX (EC-EF).
            (&[0xEC], 1, Class::Other, "in", &["R:al/w/1", "R:dx/r/2"], &[]),
            (&[0xED], 1, Class::Other, "in", &["R:eax/w/4", "R:dx/r/2"], &[]),
            (&[0x66, 0xED], 2, Class::Other, "in", &["R:ax/w/2", "R:dx/r/2"], &[]),
            // REX.W has no effect on the port width.
            (&[0x48, 0xED], 2, Class::Other, "in", &["R:eax/w/4", "R:dx/r/2"], &[]),
            (&[0xEE], 1, Class::Other, "out", &["R:dx/r/2", "R:al/r/1"], &[]),
            (&[0xEF], 1, Class::Other, "out", &["R:dx/r/2", "R:eax/r/4"], &[]),
        ]);
    }

    #[test]
    fn ins_outs_string_forms() {
        #[rustfmt::skip]
        check(&[
            // INS writes ES:[rdi] (memory access write, width by opcode).
            (&[0x6C], 1, Class::Other, "insb", &["M/w/1", "R:dx/r/2"], &["rdi"]),
            (&[0x6D], 1, Class::Other, "insd", &["M/w/4", "R:dx/r/2"], &["rdi"]),
            (&[0x66, 0x6D], 2, Class::Other, "insw", &["M/w/2", "R:dx/r/2"], &["rdi"]),
            // OUTS reads DS:[rsi] and writes the port in DX.
            (&[0x6E], 1, Class::Other, "outsb", &["R:dx/r/2", "M/r/1"], &["rsi"]),
            (&[0x6F], 1, Class::Other, "outsd", &["R:dx/r/2", "M/r/4"], &["rsi"]),
            (&[0x66, 0x6F], 2, Class::Other, "outsw", &["R:dx/r/2", "M/r/2"], &["rsi"]),
            // rep adds rcx.
            (&[0xF3, 0x6C], 2, Class::Other, "insb", &["M/w/1", "R:dx/r/2"], &["rdi", "rcx"]),
            (&[0xF3, 0x6E], 2, Class::Other, "outsb", &["R:dx/r/2", "M/r/1"], &["rsi", "rcx"]),
            // 67 uses the 32-bit pointer register.
            (&[0x67, 0x6C], 2, Class::Other, "insb", &["M/w/1", "R:dx/r/2"], &["edi"]),
        ]);
        // The pointer operand is rdi for INS and rsi for OUTS.
        let ins = dec(&[0x6C]);
        assert_eq!(
            match &ins.operands[0].kind {
                OperandKind::Mem(m) => m.base.map(|b| b.name),
                _ => None,
            },
            Some("rdi")
        );
        // The fs override applies to OUTS' source and is reported.
        let outs = dec(&[0x64, 0x6E]);
        assert_eq!(outs.len, 2);
        match &outs.operands[1].kind {
            OperandKind::Mem(m) => {
                assert_eq!(m.segment, Some("fs"));
                assert_eq!(m.base.map(|b| b.name), Some("rsi"));
            }
            k => panic!("not memory: {k:?}"),
        }
    }
}
