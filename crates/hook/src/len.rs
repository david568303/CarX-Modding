//! x86-64 instruction length decoder (64-bit mode).
//!
//! Pure function over a byte slice. It never touches memory.
//!
//! Covered: legacy prefixes (F0 F2 F3 26 2E 36 3E 64 65 66 67), REX, the
//! one-byte opcode map, the 0F two-byte map, and the 0F 38 / 0F 3A three-byte
//! maps (legacy SSE through SSE4.2, AES, SHA, GFNI, MOVBE, CRC32, ADX).
//! ModRM, SIB, displacement and immediate sizes follow the Intel SDM rules.
//!
//! Not covered: VEX (C4/C5), EVEX (62) and XOP (8F with ModRM.reg != 0). These
//! return [`DecodeError::Unsupported`]. Undefined or invalid-in-64-bit-mode
//! opcodes return [`DecodeError::InvalidOpcode`].

use core::fmt;

/// Architectural maximum instruction length in bytes.
pub const MAX_INSN_LEN: usize = 15;

/// Opcode map an invalid opcode was found in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpcodeMap {
    /// One-byte map.
    OneByte,
    /// 0F two-byte map.
    TwoByte,
    /// 0F 38 three-byte map.
    ThreeByte38,
    /// 0F 3A three-byte map.
    ThreeByte3A,
}

/// Errors returned by [`decode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The slice ended before the instruction was complete.
    Truncated,
    /// The instruction would be longer than 15 bytes.
    TooLong,
    /// The opcode is undefined, or invalid in 64-bit mode.
    InvalidOpcode {
        /// Map the opcode was looked up in.
        map: OpcodeMap,
        /// The opcode byte.
        opcode: u8,
    },
    /// An encoding family this decoder deliberately does not handle.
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

impl core::error::Error for DecodeError {}

/// Kind of a relative branch. The condition or opcode is kept so it can be
/// re-encoded at a new location.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchKind {
    /// `70+cc rel8`. Holds `cc` (0..=15).
    Jcc8(u8),
    /// `0F 80+cc rel32`. Holds `cc` (0..=15).
    Jcc32(u8),
    /// `EB rel8`.
    Jmp8,
    /// `E9 rel32`.
    Jmp32,
    /// `E8 rel32`.
    Call32,
    /// `E0..=E3 rel8` (loopne, loope, loop, jrcxz). Holds the opcode.
    Loop(u8),
    /// `C7 F8 rel32` (xbegin, TSX).
    Xbegin,
}

impl BranchKind {
    /// Size of the relative displacement field in bytes (1 or 4).
    pub fn rel_len(self) -> usize {
        match self {
            BranchKind::Jcc8(_) | BranchKind::Jmp8 | BranchKind::Loop(_) => 1,
            BranchKind::Jcc32(_)
            | BranchKind::Jmp32
            | BranchKind::Call32
            | BranchKind::Xbegin => 4,
        }
    }
}

/// A relative branch found in an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Branch {
    /// Which branch form this is.
    pub kind: BranchKind,
    /// Signed displacement, relative to the end of the instruction.
    pub rel: i32,
}

/// Facts about one decoded instruction. All offsets are relative to the
/// instruction's first byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    /// Total length in bytes (1..=15).
    pub len: usize,
    /// Bytes before the opcode: legacy prefixes plus REX if present.
    pub prefix_len: usize,
    /// True if the 0x67 address-size prefix is present.
    pub addr32: bool,
    /// Offset of the 4-byte disp32 when ModRM encodes RIP-relative addressing
    /// (mod=00, rm=101 with no SIB).
    pub rip_disp: Option<usize>,
    /// Relative branch information, if the instruction is a relative branch.
    pub branch: Option<Branch>,
}

/// Decodes one instruction from the start of `bytes`.
pub fn decode(bytes: &[u8]) -> Result<Insn, DecodeError> {
    let mut c = Cur { bytes, pos: 0 };
    let mut opsize16 = false;
    let mut addr32 = false;
    let mut rex = 0u8;

    // Legacy prefixes and REX. A REX prefix only counts when it is
    // immediately before the opcode. Any later legacy prefix cancels it, as on
    // hardware.
    loop {
        match c.peek()? {
            0x66 => {
                opsize16 = true;
                rex = 0;
            }
            0x67 => {
                addr32 = true;
                rex = 0;
            }
            0xF0 | 0xF2 | 0xF3 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 => rex = 0,
            0x40..=0x4F => rex = c.peek()?,
            _ => break,
        }
        c.pos += 1;
        if c.pos == MAX_INSN_LEN {
            return Err(DecodeError::TooLong);
        }
    }
    let prefix_len = c.pos;
    let ctx = Ctx {
        opsize16,
        addr32,
        rex_w: rex & 0x08 != 0,
    };

    let op = c.take()?;
    let (map, opcode, info) = if op == 0x0F {
        let op2 = c.take()?;
        match op2 {
            0x38 => {
                let o = c.take()?;
                if !valid_0f38(o) {
                    return Err(inv(OpcodeMap::ThreeByte38, o));
                }
                (OpcodeMap::ThreeByte38, o, plain(true, Imm::Empty))
            }
            0x3A => {
                let o = c.take()?;
                if !valid_0f3a(o) {
                    return Err(inv(OpcodeMap::ThreeByte3A, o));
                }
                (OpcodeMap::ThreeByte3A, o, plain(true, Imm::B))
            }
            _ => (OpcodeMap::TwoByte, op2, two_byte(op2)?),
        }
    } else {
        (OpcodeMap::OneByte, op, one_byte(op)?)
    };

    let modrm = if info.modrm { Some(c.take()?) } else { None };
    let (imm, branch_kind) = match modrm {
        Some(m) if info.group => group_resolve(map, opcode, m)?,
        _ => (info.imm, info.branch),
    };

    let mut rip_disp = None;
    if let Some(m) = modrm {
        let md = m >> 6;
        let rm = m & 7;
        if md != 3 {
            let mut disp = match md {
                1 => 1,
                2 => 4,
                _ => 0,
            };
            if rm == 4 {
                // SIB byte. With mod=00 and base=101 the disp32 has no base.
                let sib = c.take()?;
                if md == 0 && sib & 7 == 5 {
                    disp = 4;
                }
            } else if md == 0 && rm == 5 {
                // RIP-relative: the disp32 is the field at the current position.
                rip_disp = Some(c.pos);
                disp = 4;
            }
            c.skip(disp)?;
        }
    }

    c.skip(imm_len(imm, ctx)?)?;
    let len = c.pos;
    if len > MAX_INSN_LEN {
        return Err(DecodeError::TooLong);
    }

    let branch = match branch_kind {
        None => None,
        Some(kind) => {
            let n = kind.rel_len();
            let rel = read_rel(&bytes[len - n..len], n);
            Some(Branch { kind, rel })
        }
    };

    // Length invariant relied on by callers (`reloc`, `tramp`):
    //   1 <= len <= MAX_INSN_LEN (15), and len <= bytes.len().
    // `c.skip` and `c.take` bound every read against `bytes`, and the length check
    // above enforces the upper bound, so this always holds. Callers may slice
    // `bytes[..len]` and the branch field `bytes[len - n..len]` without re-checking.
    debug_assert!(len >= 1 && len <= MAX_INSN_LEN && len <= bytes.len(), "insn length invariant violated: {len}");

    Ok(Insn {
        len,
        prefix_len,
        addr32,
        rip_disp,
        branch,
    })
}

/// Length of the instruction at the start of `bytes`.
pub fn insn_len(bytes: &[u8]) -> Result<usize, DecodeError> {
    decode(bytes).map(|i| i.len)
}

// ---------------------------------------------------------------------------
// Internal tables
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Imm {
    Empty,
    /// imm8
    B,
    /// imm16
    W,
    /// imm16 with 0x66, otherwise imm32 (sign-extended to 64 bits)
    Z,
    /// B8+r: imm64 with REX.W, imm16 with 0x66, otherwise imm32
    Iv,
    /// A0..A3 moffs: 8 bytes, or 4 with 0x67
    Moffs,
    /// C8 enter: imm16 + imm8
    Enter,
    /// rel8
    Rel8,
    /// rel32
    Rel32,
}

#[derive(Clone, Copy)]
struct Ctx {
    opsize16: bool,
    addr32: bool,
    rex_w: bool,
}

#[derive(Clone, Copy)]
struct OpInfo {
    modrm: bool,
    imm: Imm,
    branch: Option<BranchKind>,
    /// Immediate size depends on ModRM.reg (or the whole ModRM byte).
    group: bool,
}

const fn plain(modrm: bool, imm: Imm) -> OpInfo {
    OpInfo {
        modrm,
        imm,
        branch: None,
        group: false,
    }
}

const fn group() -> OpInfo {
    OpInfo {
        modrm: true,
        imm: Imm::Empty,
        branch: None,
        group: true,
    }
}

const fn branch(kind: BranchKind, imm: Imm) -> OpInfo {
    OpInfo {
        modrm: false,
        imm,
        branch: Some(kind),
        group: false,
    }
}

const fn inv(map: OpcodeMap, opcode: u8) -> DecodeError {
    DecodeError::InvalidOpcode { map, opcode }
}

fn one_byte(op: u8) -> Result<OpInfo, DecodeError> {
    let bad = || inv(OpcodeMap::OneByte, op);
    Ok(match op {
        // ALU block: 00-05, 08-0D, ..., 38-3D. The 06/07/0E/16/17/1E/1F/27/2F/37/3F
        // slots (low 3 bits 6 or 7) are invalid in 64-bit mode.
        0x00..=0x3F => match op & 7 {
            0..=3 => plain(true, Imm::Empty),
            4 => plain(false, Imm::B),
            5 => plain(false, Imm::Z),
            _ => return Err(bad()),
        },
        // REX is consumed by the prefix loop, so it cannot be an opcode here.
        0x40..=0x4F => return Err(bad()),
        0x50..=0x5F => plain(false, Imm::Empty),
        0x60 | 0x61 => return Err(bad()),
        0x62 => return Err(DecodeError::Unsupported("EVEX (0x62)")),
        0x63 => plain(true, Imm::Empty),
        0x64..=0x67 => return Err(bad()),
        0x68 => plain(false, Imm::Z),
        0x69 => plain(true, Imm::Z),
        0x6A => plain(false, Imm::B),
        0x6B => plain(true, Imm::B),
        0x6C..=0x6F => plain(false, Imm::Empty),
        0x70..=0x7F => branch(BranchKind::Jcc8(op & 0x0F), Imm::Rel8),
        0x80 | 0x81 | 0x83 => group(),
        0x82 => return Err(bad()),
        0x84..=0x8E => plain(true, Imm::Empty),
        0x8F => group(),
        0x90..=0x99 => plain(false, Imm::Empty),
        0x9A => return Err(bad()),
        0x9B..=0x9F => plain(false, Imm::Empty),
        0xA0..=0xA3 => plain(false, Imm::Moffs),
        0xA4..=0xA7 => plain(false, Imm::Empty),
        0xA8 => plain(false, Imm::B),
        0xA9 => plain(false, Imm::Z),
        0xAA..=0xAF => plain(false, Imm::Empty),
        0xB0..=0xB7 => plain(false, Imm::B),
        0xB8..=0xBF => plain(false, Imm::Iv),
        0xC0 | 0xC1 => plain(true, Imm::B),
        0xC2 => plain(false, Imm::W),
        0xC3 => plain(false, Imm::Empty),
        0xC4 | 0xC5 => return Err(DecodeError::Unsupported("VEX (0xC4/0xC5)")),
        0xC6 | 0xC7 => group(),
        0xC8 => plain(false, Imm::Enter),
        0xC9 | 0xCB | 0xCC | 0xCF => plain(false, Imm::Empty),
        0xCA => plain(false, Imm::W),
        0xCD => plain(false, Imm::B),
        0xCE => return Err(bad()),
        0xD0..=0xD3 => plain(true, Imm::Empty),
        0xD4..=0xD6 => return Err(bad()),
        0xD7 => plain(false, Imm::Empty),
        0xD8..=0xDF => plain(true, Imm::Empty),
        0xE0..=0xE3 => branch(BranchKind::Loop(op), Imm::Rel8),
        0xE4..=0xE7 => plain(false, Imm::B),
        0xE8 => branch(BranchKind::Call32, Imm::Rel32),
        0xE9 => branch(BranchKind::Jmp32, Imm::Rel32),
        0xEA => return Err(bad()),
        0xEB => branch(BranchKind::Jmp8, Imm::Rel8),
        0xEC..=0xEF => plain(false, Imm::Empty),
        0xF1 | 0xF4 | 0xF5 => plain(false, Imm::Empty),
        0xF6 | 0xF7 => group(),
        0xF8..=0xFD => plain(false, Imm::Empty),
        0xFE | 0xFF => group(),
        // 0x0F and the prefix bytes are handled by the caller.
        _ => return Err(bad()),
    })
}

fn two_byte(op: u8) -> Result<OpInfo, DecodeError> {
    let bad = || inv(OpcodeMap::TwoByte, op);
    Ok(match op {
        0x00..=0x03 => plain(true, Imm::Empty),
        0x04 | 0x0A | 0x0C => return Err(bad()),
        0x05..=0x09 | 0x0B | 0x0E => plain(false, Imm::Empty),
        0x0D => plain(true, Imm::Empty),
        // 3DNow!: ModRM followed by an opcode-suffix byte.
        0x0F => plain(true, Imm::B),
        0x10..=0x23 => plain(true, Imm::Empty),
        0x24..=0x27 => return Err(bad()),
        0x28..=0x2F => plain(true, Imm::Empty),
        0x30..=0x35 => plain(false, Imm::Empty),
        0x36 => return Err(bad()),
        0x37 => plain(false, Imm::Empty),
        0x38 | 0x39 | 0x3A | 0x3B..=0x3F => return Err(bad()),
        0x40..=0x6F => plain(true, Imm::Empty),
        0x70..=0x73 => plain(true, Imm::B),
        0x74..=0x76 => plain(true, Imm::Empty),
        0x77 => plain(false, Imm::Empty),
        0x78 | 0x79 => plain(true, Imm::Empty),
        0x7A | 0x7B => return Err(bad()),
        0x7C..=0x7F => plain(true, Imm::Empty),
        0x80..=0x8F => branch(BranchKind::Jcc32(op & 0x0F), Imm::Rel32),
        0x90..=0x9F => plain(true, Imm::Empty),
        0xA0..=0xA2 => plain(false, Imm::Empty),
        0xA3 => plain(true, Imm::Empty),
        0xA4 => plain(true, Imm::B),
        0xA5 => plain(true, Imm::Empty),
        0xA6 | 0xA7 => return Err(bad()),
        0xA8..=0xAA => plain(false, Imm::Empty),
        0xAB => plain(true, Imm::Empty),
        0xAC => plain(true, Imm::B),
        0xAD..=0xB9 => plain(true, Imm::Empty),
        0xBA => group(),
        0xBB..=0xC1 => plain(true, Imm::Empty),
        0xC2 => plain(true, Imm::B),
        0xC3 => plain(true, Imm::Empty),
        0xC4..=0xC6 => plain(true, Imm::B),
        0xC7 => plain(true, Imm::Empty),
        0xC8..=0xCF => plain(false, Imm::Empty),
        0xD0..=0xFF => plain(true, Imm::Empty),
    })
}

/// Opcodes with a ModRM byte whose immediate depends on ModRM.reg.
fn group_resolve(
    map: OpcodeMap,
    op: u8,
    m: u8,
) -> Result<(Imm, Option<BranchKind>), DecodeError> {
    let reg = (m >> 3) & 7;
    let bad = || inv(map, op);
    match (map, op) {
        (OpcodeMap::OneByte, 0x80 | 0x83) => Ok((Imm::B, None)),
        (OpcodeMap::OneByte, 0x81) => Ok((Imm::Z, None)),
        (OpcodeMap::OneByte, 0x8F) => {
            if reg == 0 {
                Ok((Imm::Empty, None))
            } else {
                Err(DecodeError::Unsupported("XOP (0x8F with ModRM.reg != 0)"))
            }
        }
        // C6 /0 = mov imm8; C6 F8 ib = xabort.
        (OpcodeMap::OneByte, 0xC6) => {
            if reg == 0 || m == 0xF8 {
                Ok((Imm::B, None))
            } else {
                Err(bad())
            }
        }
        // C7 /0 = mov imm32; C7 F8 rel32 = xbegin.
        (OpcodeMap::OneByte, 0xC7) => {
            if reg == 0 {
                Ok((Imm::Z, None))
            } else if m == 0xF8 {
                Ok((Imm::Rel32, Some(BranchKind::Xbegin)))
            } else {
                Err(bad())
            }
        }
        (OpcodeMap::OneByte, 0xF6) => Ok((if reg < 2 { Imm::B } else { Imm::Empty }, None)),
        (OpcodeMap::OneByte, 0xF7) => Ok((if reg < 2 { Imm::Z } else { Imm::Empty }, None)),
        (OpcodeMap::OneByte, 0xFE) => {
            if reg < 2 {
                Ok((Imm::Empty, None))
            } else {
                Err(bad())
            }
        }
        (OpcodeMap::OneByte, 0xFF) => {
            if reg < 7 {
                Ok((Imm::Empty, None))
            } else {
                Err(bad())
            }
        }
        // 0F BA /4-/7 = bt/bts/btr/btc with imm8.
        (OpcodeMap::TwoByte, 0xBA) => {
            if reg >= 4 {
                Ok((Imm::B, None))
            } else {
                Err(bad())
            }
        }
        _ => Err(bad()),
    }
}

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

fn imm_len(imm: Imm, ctx: Ctx) -> Result<usize, DecodeError> {
    Ok(match imm {
        Imm::Empty => 0,
        Imm::B | Imm::Rel8 => 1,
        Imm::W => 2,
        Imm::Z => {
            if ctx.opsize16 {
                2
            } else {
                4
            }
        }
        Imm::Iv => {
            if ctx.rex_w {
                8
            } else if ctx.opsize16 {
                2
            } else {
                4
            }
        }
        Imm::Moffs => {
            if ctx.addr32 {
                4
            } else {
                8
            }
        }
        Imm::Enter => 3,
        Imm::Rel32 => {
            if ctx.opsize16 {
                return Err(DecodeError::Unsupported("66-prefixed relative branch"));
            }
            4
        }
    })
}

fn read_rel(field: &[u8], n: usize) -> i32 {
    if n == 1 {
        i32::from(field[0] as i8)
    } else {
        i32::from_le_bytes([field[0], field[1], field[2], field[3]])
    }
}

struct Cur<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cur<'_> {
    fn peek(&self) -> Result<u8, DecodeError> {
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or(DecodeError::Truncated)
    }

    fn take(&mut self) -> Result<u8, DecodeError> {
        let b = self.peek()?;
        self.pos += 1;
        Ok(b)
    }

    fn skip(&mut self, n: usize) -> Result<(), DecodeError> {
        if self.bytes.len() - self.pos < n {
            return Err(DecodeError::Truncated);
        }
        self.pos += n;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn len_of(b: &[u8]) -> usize {
        insn_len(b).unwrap_or_else(|e| panic!("{b:02X?}: {e}"))
    }

    #[test]
    fn known_encodings() {
        let cases: &[(&[u8], usize)] = &[
            (&[0x55], 1),                               // push rbp
            (&[0x48, 0x89, 0xE5], 3),                   // mov rbp,rsp
            (&[0xE8, 1, 2, 3, 4], 5),                   // call rel32
            (&[0xFF, 0x25, 1, 2, 3, 4], 6),             // jmp [rip+disp32]
            (&[0x0F, 0x1F, 0x44, 0x00, 0x00], 5),       // nopd [rax+rax+0]
            (&[0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00], 6), // nopw [rax+rax+0]
            (&[0xC3], 1),                               // ret
            (&[0x48, 0x8B, 0x05, 1, 2, 3, 4], 7),       // mov rax,[rip+disp32]
            (&[0x90], 1),                               // nop
            (&[0xCC], 1),                               // int3
            (&[0x31, 0xC0], 2),                         // xor eax,eax
            (&[0x48, 0x83, 0xEC, 0x28], 4),             // sub rsp,0x28
            (&[0x48, 0x81, 0xEC, 0, 1, 0, 0], 7),       // sub rsp,0x100
            (&[0x50], 1),                               // push rax
            (&[0x41, 0x57], 2),                         // push r15
            (&[0x6A, 0x01], 2),                         // push 1
            (&[0x68, 1, 2, 3, 4], 5),                   // push imm32
            (&[0x74, 0x10], 2),                         // je rel8
            (&[0x0F, 0x84, 1, 2, 3, 4], 6),             // je rel32
            (&[0xEB, 0x10], 2),                         // jmp rel8
            (&[0xE9, 1, 2, 3, 4], 5),                   // jmp rel32
            (&[0xE3, 0x10], 2),                         // jrcxz
            (&[0xE2, 0x10], 2),                         // loop
            (&[0xB8, 1, 2, 3, 4], 5),                   // mov eax,imm32
            (&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8], 10), // movabs rax,imm64
            (&[0x66, 0xB8, 1, 2], 4),                   // mov ax,imm16
            (&[0xB0, 0x01], 2),                         // mov al,imm8
            (&[0xA1, 1, 2, 3, 4, 5, 6, 7, 8], 9),       // movabs eax,[moffs64]
            (&[0x67, 0xA1, 1, 2, 3, 4], 6),             // mov eax,[moffs32] (67 + A1 + 4)
            (&[0xC8, 1, 0, 0], 4),                      // enter 1,0
            (&[0xC2, 0x08, 0x00], 3),                   // ret 8
            (&[0xCD, 0x80], 2),                         // int 0x80
            (&[0x80, 0x3D, 1, 2, 3, 4, 0x00], 7),       // cmp byte [rip+d],0
            (&[0x81, 0xF9, 1, 2, 3, 4], 6),             // cmp ecx,imm32
            (&[0x83, 0xF8, 0x01], 3),                   // cmp eax,1
            (&[0x69, 0xC0, 1, 2, 3, 4], 6),             // imul eax,eax,imm32
            (&[0x66, 0x69, 0xC0, 1, 2], 5),             // imul ax,ax,imm16
            (&[0x6B, 0xC0, 0x03], 3),                   // imul eax,eax,imm8
            (&[0xF6, 0xC1, 0x01], 3),                   // test cl,1
            (&[0xF6, 0xD1], 2),                         // not cl
            (&[0xF7, 0xC1, 1, 2, 3, 4], 6),             // test ecx,imm32
            (&[0xF7, 0xD9], 2),                         // neg ecx
            (&[0xFF, 0xD0], 2),                         // call rax
            (&[0xFF, 0xE0], 2),                         // jmp rax
            (&[0xFF, 0x15, 1, 2, 3, 4], 6),             // call [rip+disp32]
            (&[0xFE, 0xC0], 2),                         // inc al
            (&[0x8F, 0x00], 2),                         // pop [rax]
            (&[0xC6, 0x00, 0x01], 3),                   // mov byte [rax],1
            (&[0xC7, 0x00, 1, 2, 3, 4], 6),             // mov dword [rax],imm32
            (&[0xC6, 0xF8, 0x00], 3),                   // xabort 0
            (&[0xC7, 0xF8, 1, 2, 3, 4], 6),             // xbegin rel32
            (&[0x63, 0xC1], 2),                         // movsxd eax,ecx
            (&[0x8D, 0x05, 1, 2, 3, 4], 6),             // lea eax,[rip+d]
            (&[0x8D, 0x04, 0x25, 1, 2, 3, 4], 7),       // lea eax,[abs32]
            (&[0x8B, 0x04, 0x24], 3),                   // mov eax,[rsp]
            (&[0x8B, 0x44, 0x24, 0x08], 4),             // mov eax,[rsp+8]
            (&[0x8B, 0x84, 0x24, 1, 2, 3, 4], 7),       // mov eax,[rsp+disp32]
            (&[0x8B, 0x04, 0x85, 1, 2, 3, 4], 7),       // mov eax,[rax*4+disp32]
            (&[0x48, 0x8D, 0x0C, 0x08], 4),             // lea rcx,[rax+rcx]
            (&[0x87, 0x08], 2),                         // xchg [rax],ecx
            (&[0xD1, 0xE0], 2),                         // shl eax,1
            (&[0xD9, 0x05, 1, 2, 3, 4], 6),             // fld dword [rip+d]
            (&[0xDD, 0xD8], 2),                         // fstp st(0)
            (&[0x9C], 1),                               // pushf
            (&[0xF3, 0xC3], 2),                         // rep ret
            (&[0xF0, 0x0F, 0xB1, 0x0A], 4),             // lock cmpxchg [rdx],ecx
            (&[0xF2, 0x0F, 0x10, 0x05, 1, 2, 3, 4], 8), // movsd xmm0,[rip+d]
            (&[0x66, 0x0F, 0x6F, 0x00], 4),             // movdqa xmm0,[rax]
            (&[0x0F, 0x05], 2),                         // syscall
            (&[0x0F, 0x0B], 2),                         // ud2
            (&[0x0F, 0xA2], 2),                         // cpuid
            (&[0x0F, 0x31], 2),                         // rdtsc
            (&[0x0F, 0xAE, 0xF0], 3),                   // mfence
            (&[0x0F, 0xB6, 0xC1], 3),                   // movzx eax,cl
            (&[0x48, 0x0F, 0xAF, 0xC1], 4),             // imul rax,rcx
            (&[0x0F, 0x94, 0xC0], 3),                   // sete al
            (&[0x0F, 0x4C, 0xC1], 3),                   // cmovl eax,ecx
            (&[0x0F, 0xBA, 0xE0, 0x03], 4),             // bt eax,3
            (&[0x0F, 0xC7, 0xF0], 3),                   // rdrand eax
            (&[0x0F, 0x18, 0x08], 3),                   // prefetcht0 [rax]
            (&[0x0F, 0x0D, 0x08], 3),                   // prefetchw [rax]
            (&[0x0F, 0x0F, 0xC1, 0x9E], 4),             // 3DNow! pfadd (suffix)
            (&[0x0F, 0x1E, 0xFA], 3),                   // nop edx (hint)
            (&[0xF3, 0x0F, 0x1E, 0xFA], 4),             // endbr64
            (&[0x66, 0x2E, 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0], 10), // cs nopw
            (&[0x0F, 0x80, 1, 2, 3, 4], 6),             // jo rel32
            (&[0x0F, 0x38, 0x00, 0xC1], 4),             // pshufb mm0,mm1
            (&[0x66, 0x0F, 0x38, 0x00, 0xC1], 5),       // pshufb xmm0,xmm1
            (&[0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x08], 6), // palignr xmm0,xmm1,8
            (&[0x66, 0x0F, 0x3A, 0x63, 0x04, 0x24, 0x1A], 7), // pcmpistri xmm0,[rsp],26
            (&[0xF2, 0x0F, 0x38, 0xF1, 0x08], 5),       // crc32 ecx,[rax]
            (&[0x0F, 0x38, 0xF0, 0x08], 4),             // movbe ecx,[rax]
            (&[0x0F, 0x38, 0xCF, 0xC1], 4),             // gf2p8mulb (GFNI, mm)
            (&[0x0F, 0x3A, 0xCC, 0xC1, 0x00], 5),       // sha1rnds4 (ModRM+ib)
            (&[0x40, 0x88, 0x07], 3),                   // mov [rdi],al (REX)
            (&[0x41, 0xFF, 0xD0], 3),                   // call r8
            (&[0x2E, 0x74, 0x10], 3),                   // je with cs hint
            (&[0x64, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0], 9), // mov rax,fs:[0x30]
            (&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x58, 0, 0, 0], 9), // mov rax,gs:[0x58]
            (&[0x67, 0x8B, 0x05, 1, 2, 3, 4], 7),       // mov eax,[eip+d]
            (&[0x9B], 1),                               // fwait
            (&[0xD9, 0xEE], 2),                         // fldz
            (&[0xF1], 1),                               // icebp
        ];
        for (bytes, want) in cases {
            assert_eq!(len_of(bytes), *want, "bytes {bytes:02X?}");
        }
    }

    #[test]
    fn prefix_bytes_are_counted() {
        let i = decode(&[0x66, 0x2E, 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(i.len, 10);
        assert_eq!(i.prefix_len, 2);
        let i = decode(&[0x48, 0x8B, 0x05, 1, 2, 3, 4]).unwrap();
        assert_eq!(i.prefix_len, 1);
    }

    #[test]
    fn rex_before_legacy_prefix_is_ignored() {
        // REX.W followed by 66: the REX is dropped, so B8 takes imm16 (5 bytes).
        let i = decode(&[0x48, 0x66, 0xB8, 1, 2]).unwrap();
        assert_eq!(i.len, 5);
        assert_eq!(i.prefix_len, 2);
        // 66 followed by REX.W: the REX is live, so B8 takes imm64 (11 bytes).
        let i = decode(&[0x66, 0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(i.len, 11);
    }

    #[test]
    fn rip_relative_field_is_reported() {
        let i = decode(&[0x48, 0x8B, 0x05, 1, 2, 3, 4]).unwrap();
        assert_eq!(i.rip_disp, Some(3));
        assert!(!i.addr32);
        // mov rax,[rip+d] with an immediate after the disp: disp still at offset 2.
        let i = decode(&[0x48, 0xC7, 0x05, 1, 2, 3, 4, 9, 0, 0, 0]).unwrap();
        assert_eq!(i.len, 11);
        assert_eq!(i.rip_disp, Some(3));
        // SIB with base=101 and mod=00 is absolute, not RIP-relative.
        let i = decode(&[0x8B, 0x04, 0x25, 1, 2, 3, 4]).unwrap();
        assert_eq!(i.rip_disp, None);
        // mod=01 rm=101 is [rbp+disp8], not RIP-relative.
        let i = decode(&[0x8B, 0x45, 0x10]).unwrap();
        assert_eq!(i.rip_disp, None);
    }

    #[test]
    fn addr32_is_reported() {
        let i = decode(&[0x67, 0x8B, 0x05, 1, 2, 3, 4]).unwrap();
        assert!(i.addr32);
        assert_eq!(i.rip_disp, Some(3));
    }

    #[test]
    fn relative_branches_are_reported() {
        let i = decode(&[0xE8, 0xFB, 0xFF, 0xFF, 0xFF]).unwrap();
        assert_eq!(
            i.branch,
            Some(Branch {
                kind: BranchKind::Call32,
                rel: -5
            })
        );
        let i = decode(&[0x74, 0x7F]).unwrap();
        assert_eq!(
            i.branch,
            Some(Branch {
                kind: BranchKind::Jcc8(4),
                rel: 127
            })
        );
        let i = decode(&[0x0F, 0x8C, 0x00, 0x01, 0x00, 0x00]).unwrap();
        assert_eq!(
            i.branch,
            Some(Branch {
                kind: BranchKind::Jcc32(0xC),
                rel: 256
            })
        );
        let i = decode(&[0xEB, 0x80]).unwrap();
        assert_eq!(
            i.branch,
            Some(Branch {
                kind: BranchKind::Jmp8,
                rel: -128
            })
        );
        let i = decode(&[0xE3, 0x02]).unwrap();
        assert_eq!(
            i.branch,
            Some(Branch {
                kind: BranchKind::Loop(0xE3),
                rel: 2
            })
        );
        let i = decode(&[0xC7, 0xF8, 0, 0, 0, 0]).unwrap();
        assert_eq!(
            i.branch,
            Some(Branch {
                kind: BranchKind::Xbegin,
                rel: 0
            })
        );
        assert_eq!(decode(&[0xFF, 0x25, 0, 0, 0, 0]).unwrap().branch, None);
        assert_eq!(decode(&[0x90]).unwrap().branch, None);
    }

    #[test]
    fn truncated_input_is_an_error() {
        assert_eq!(decode(&[]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0x0F]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0xE8, 1, 2]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0x48, 0x8B, 0x05, 1]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0x66]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0x48, 0xB8, 1, 2, 3]), Err(DecodeError::Truncated));
        assert_eq!(decode(&[0xC8, 1, 0]), Err(DecodeError::Truncated));
    }

    #[test]
    fn invalid_in_64_bit_mode_is_an_error() {
        for op in [
            0x06u8, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x1F, 0x27, 0x2F, 0x37, 0x3F, 0x60, 0x61,
            0x82, 0x9A, 0xCE, 0xD4, 0xD5, 0xD6, 0xEA,
        ] {
            assert_eq!(
                decode(&[op, 0, 0, 0, 0, 0, 0, 0]),
                Err(DecodeError::InvalidOpcode {
                    map: OpcodeMap::OneByte,
                    opcode: op
                }),
                "opcode {op:02X}"
            );
        }
    }

    #[test]
    fn invalid_group_members_are_errors() {
        // FE /2 and FF /7 are undefined.
        assert!(matches!(decode(&[0xFE, 0xD0]), Err(DecodeError::InvalidOpcode { .. })));
        assert!(matches!(decode(&[0xFF, 0xF8]), Err(DecodeError::InvalidOpcode { .. })));
        // C6 /1 is undefined (only /0 and xabort).
        assert!(matches!(decode(&[0xC6, 0x08, 0x00]), Err(DecodeError::InvalidOpcode { .. })));
        // C7 /1 is undefined (only /0 and xbegin).
        assert!(matches!(decode(&[0xC7, 0x08, 0, 0, 0, 0]), Err(DecodeError::InvalidOpcode { .. })));
        // 0F BA /0../3 are undefined.
        assert!(matches!(decode(&[0x0F, 0xBA, 0xC0, 0x01]), Err(DecodeError::InvalidOpcode { .. })));
    }

    #[test]
    fn invalid_two_byte_opcodes_are_errors() {
        for op in [0x04u8, 0x0A, 0x0C, 0x24, 0x25, 0x26, 0x27, 0x36, 0x39, 0x3B, 0x7A, 0x7B, 0xA6, 0xA7] {
            assert_eq!(
                decode(&[0x0F, op, 0, 0, 0, 0, 0, 0]),
                Err(DecodeError::InvalidOpcode {
                    map: OpcodeMap::TwoByte,
                    opcode: op
                }),
                "0F {op:02X}"
            );
        }
    }

    #[test]
    fn invalid_three_byte_opcodes_are_errors() {
        // 0F 38 FF and 0F 3A 00 (VEX-only encodings) are not legacy opcodes.
        assert_eq!(
            decode(&[0x0F, 0x38, 0xFF, 0xC0]),
            Err(DecodeError::InvalidOpcode {
                map: OpcodeMap::ThreeByte38,
                opcode: 0xFF
            })
        );
        assert_eq!(
            decode(&[0x0F, 0x3A, 0x00, 0xC0, 0x00]),
            Err(DecodeError::InvalidOpcode {
                map: OpcodeMap::ThreeByte3A,
                opcode: 0x00
            })
        );
    }

    #[test]
    fn vex_evex_xop_are_unsupported() {
        assert!(matches!(decode(&[0xC5, 0xF8, 0x77]), Err(DecodeError::Unsupported(_))));
        assert!(matches!(decode(&[0xC4, 0xE2, 0x79, 0x18, 0xC0]), Err(DecodeError::Unsupported(_))));
        assert!(matches!(decode(&[0x62, 0xF1, 0x7C, 0x48, 0x10, 0xC1]), Err(DecodeError::Unsupported(_))));
        assert!(matches!(decode(&[0x8F, 0xE8, 0, 0]), Err(DecodeError::Unsupported(_))));
    }

    #[test]
    fn length_over_15_bytes_is_an_error() {
        let mut v = vec![0x66u8; 15];
        v.push(0x90);
        assert_eq!(decode(&v), Err(DecodeError::TooLong));
        // 14 prefixes + a 1-byte opcode is exactly 15 bytes and valid.
        let mut v = vec![0x66u8; 14];
        v.push(0x90);
        assert_eq!(decode(&v).unwrap().len, 15);
        // movabs rax,imm64 is exactly 10 bytes; trailing bytes are not consumed.
        let v = [0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8, 0x90];
        assert_eq!(decode(&v).unwrap().len, 10);
        // 6 prefixes + movabs = 16 bytes, which is over the architectural limit.
        let mut v = vec![0x66u8; 6];
        v.extend_from_slice(&[0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(decode(&v), Err(DecodeError::TooLong));
    }

    #[test]
    fn decode_ignores_bytes_after_instruction() {
        let i = decode(&[0x55, 0xCC, 0xCC]).unwrap();
        assert_eq!(i.len, 1);
    }

    #[test]
    fn error_display_is_informative() {
        let s = DecodeError::InvalidOpcode {
            map: OpcodeMap::OneByte,
            opcode: 0x06,
        }
        .to_string();
        assert!(s.contains("06"));
        assert!(DecodeError::Unsupported("VEX").to_string().contains("VEX"));
    }
}
