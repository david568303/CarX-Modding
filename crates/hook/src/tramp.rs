//! Trampoline and patch byte generation. Pure logic over byte buffers.
//!
//! Output is a plain `Vec<u8>` (or a fixed array) plus the address it must be
//! written to. Nothing here touches memory. The apply step lives in `mem.rs`.

use crate::len::BranchKind;
use crate::reloc::{Reloc, RelocPlan};
use core::fmt;

/// Size of the absolute jump: `FF 25 00 00 00 00` + an 8-byte target.
pub const ABS_JUMP_LEN: usize = 14;

const NOP: u8 = 0x90;

/// Encodes an absolute indirect jump: `jmp qword ptr [rip+0]` followed by the
/// 8-byte target. It needs no register and works at any distance.
pub fn absolute_jump(target: u64) -> [u8; ABS_JUMP_LEN] {
    let mut out = [0u8; ABS_JUMP_LEN];
    out[0] = 0xFF;
    out[1] = 0x25;
    // disp32 = 0, so the target is at offset 6, right after the instruction.
    out[6..14].copy_from_slice(&target.to_le_bytes());
    out
}

/// Builds the bytes written over the original function. The result is exactly
/// `plan.covered_len()` bytes: the absolute jump to `detour`, padded with NOPs
/// up to the end of the last displaced instruction.
pub fn patch_bytes(plan: &RelocPlan, detour: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(plan.covered_len());
    out.extend_from_slice(&absolute_jump(detour));
    out.resize(plan.covered_len(), NOP);
    out
}

/// A relocated trampoline, ready to be written at `address`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trampoline {
    /// Address the bytes must be placed at.
    pub address: u64,
    /// Relocated instructions followed by the jump back to the original code.
    pub bytes: Vec<u8>,
}

/// Errors from [`build_trampoline`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrampError {
    /// A RIP-relative or near branch target is more than +/-2 GiB from the
    /// trampoline position, so it cannot be encoded.
    OutOfRange {
        /// Offset of the instruction in the original function.
        offset: usize,
    },
    /// The instruction has to be widened (for example, `jcc rel8` to
    /// `jcc rel32`) but has a prefix. The widened encoding is not modelled
    /// for prefixed branches, so it is rejected.
    WidenWithPrefix {
        /// Offset of the instruction in the original function.
        offset: usize,
    },
    /// The trampoline address range overflows `u64`.
    AddressOverflow,
    /// An instruction's byte range does not lie inside the plan's bytes. Only a
    /// hand-built or corrupted [`RelocPlan`] can produce this.
    InsnOutOfRange {
        /// Offset of the instruction in the original function.
        offset: usize,
    },
    /// A branch that cannot be narrowed was passed to the widening encoder. Only
    /// `jcc rel8`, `jmp rel8` and `loop`/`jrcxz` are widened; anything else is
    /// an internal inconsistency.
    NotWidenable {
        /// Offset of the instruction in the original function.
        offset: usize,
    },
}

impl fmt::Display for TrampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrampError::OutOfRange { offset } => write!(
                f,
                "target of instruction at +{offset:#x} is out of rel32 range from trampoline"
            ),
            TrampError::WidenWithPrefix { offset } => write!(
                f,
                "branch at +{offset:#x} needs widening but has prefixes"
            ),
            TrampError::AddressOverflow => f.write_str("trampoline address range overflows u64"),
            TrampError::InsnOutOfRange { offset } => {
                write!(f, "instruction at +{offset:#x} lies outside the plan's bytes")
            }
            TrampError::NotWidenable { offset } => write!(
                f,
                "branch at +{offset:#x} cannot be widened (internal inconsistency)"
            ),
        }
    }
}

impl core::error::Error for TrampError {}

/// Relocates the displaced instructions to `tramp_addr` and appends a jump
/// back to the original code after the patched region.
///
/// Layout is greedy and in order. A short branch keeps its short form when the
/// new displacement fits in i8. Otherwise it widens: `jcc rel8` becomes
/// `0F 8x rel32` (6 bytes) and `jmp rel8` becomes `E9 rel32` (5 bytes). A
/// `loop`/`jrcxz` cannot widen, so it becomes a 9-byte stub:
///
/// ```text
///   loopX +2        ; taken -> the E9 below
///   jmp  +5         ; not taken -> skip the E9
///   jmp  rel32 tgt  ; the real branch
/// ```
pub fn build_trampoline(plan: &RelocPlan, tramp_addr: u64) -> Result<Trampoline, TrampError> {
    // Reserve room for the final jump and verify no address wraps.
    let mut out: Vec<u8> = Vec::with_capacity(plan.covered_len() + 64);
    let mut cur = tramp_addr;

    for ins in &plan.insns {
        let orig = ins
            .offset
            .checked_add(ins.len)
            .and_then(|end| plan.bytes.get(ins.offset..end))
            .ok_or(TrampError::InsnOutOfRange { offset: ins.offset })?;
        let start = out.len();
        match ins.reloc {
            Reloc::Verbatim => out.extend_from_slice(orig),
            Reloc::RipRelative { disp_off, target } => {
                out.extend_from_slice(orig);
                let end = cur
                    .checked_add(ins.len as u64)
                    .ok_or(TrampError::AddressOverflow)?;
                let disp = disp32(target, end, ins.offset)?;
                out[start + disp_off..start + disp_off + 4].copy_from_slice(&disp.to_le_bytes());
            }
            Reloc::Branch {
                kind,
                prefix_len,
                target,
            } => {
                let end = cur
                    .checked_add(ins.len as u64)
                    .ok_or(TrampError::AddressOverflow)?;
                let narrow_ok = match kind.rel_len() {
                    1 => fits_i8(target, end),
                    _ => true,
                };
                if narrow_ok {
                    // Same length as the original. Rewrite the trailing rel field.
                    out.extend_from_slice(orig);
                    let n = kind.rel_len();
                    let rel = if n == 1 {
                        rel8(target, end, ins.offset)? as i32
                    } else {
                        disp32(target, end, ins.offset)?
                    };
                    let at = start + ins.len - n;
                    if n == 1 {
                        out[at] = rel as i8 as u8;
                    } else {
                        out[at..at + 4].copy_from_slice(&rel.to_le_bytes());
                    }
                } else {
                    if prefix_len != 0 {
                        return Err(TrampError::WidenWithPrefix {
                            offset: ins.offset,
                        });
                    }
                    emit_widened(&mut out, kind, cur, target, ins.offset)?;
                }
            }
        }
        cur = cur
            .checked_add((out.len() - start) as u64)
            .ok_or(TrampError::AddressOverflow)?;
    }

    // Jump back to the first instruction after the patched region.
    out.extend_from_slice(&absolute_jump(plan.resume_address()));
    tramp_addr
        .checked_add(out.len() as u64)
        .ok_or(TrampError::AddressOverflow)?;

    Ok(Trampoline {
        address: tramp_addr,
        bytes: out,
    })
}

/// Emits the widened form of a short branch at address `cur`.
fn emit_widened(
    out: &mut Vec<u8>,
    kind: BranchKind,
    cur: u64,
    target: u64,
    offset: usize,
) -> Result<(), TrampError> {
    match kind {
        BranchKind::Jcc8(cc) => {
            out.extend_from_slice(&[0x0F, 0x80 | cc]);
            let end = cur + 6;
            out.extend_from_slice(&disp32(target, end, offset)?.to_le_bytes());
        }
        BranchKind::Jmp8 => {
            out.push(0xE9);
            let end = cur + 5;
            out.extend_from_slice(&disp32(target, end, offset)?.to_le_bytes());
        }
        BranchKind::Loop(op) => {
            // Stub: loopX +2 ; jmp +5 ; jmp rel32 target
            out.extend_from_slice(&[op, 0x02, 0xEB, 0x05, 0xE9]);
            let end = cur + 9;
            out.extend_from_slice(&disp32(target, end, offset)?.to_le_bytes());
        }
        // Other kinds are never narrow-checked, so they never reach this arm.
        // Returning an error keeps a broken invariant from panicking the caller.
        _ => return Err(TrampError::NotWidenable { offset }),
    }
    Ok(())
}

fn disp32(target: u64, end: u64, offset: usize) -> Result<i32, TrampError> {
    let d = target as i128 - end as i128;
    i32::try_from(d).map_err(|_| TrampError::OutOfRange { offset })
}

fn rel8(target: u64, end: u64, offset: usize) -> Result<i8, TrampError> {
    let d = target as i128 - end as i128;
    i8::try_from(d).map_err(|_| TrampError::OutOfRange { offset })
}

fn fits_i8(target: u64, end: u64) -> bool {
    let d = target as i128 - end as i128;
    i8::try_from(d).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::len;
    use crate::reloc;

    fn plan_of(code: &[u8], addr: u64, size: usize) -> RelocPlan {
        reloc::plan(code, addr, size).unwrap()
    }

    #[test]
    fn absolute_jump_encoding() {
        let j = absolute_jump(0x1122_3344_5566_7788);
        assert_eq!(
            j,
            [0xFF, 0x25, 0, 0, 0, 0, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
        );
        assert_eq!(absolute_jump(0)[6..], [0u8; 8]);
        assert_eq!(absolute_jump(u64::MAX)[6..], [0xFF; 8]);
    }

    #[test]
    fn absolute_jump_decodes_as_one_instruction() {
        let j = absolute_jump(0x4000);
        // The instruction itself is 6 bytes; the 8-byte target is its data.
        assert_eq!(len::insn_len(&j).unwrap(), 6);
    }

    #[test]
    fn patch_bytes_is_jump_plus_nops() {
        // push rbp; mov rbp,rsp; sub rsp,0x20; nop... -> covers 14 bytes.
        let code = [0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3];
        let p = plan_of(&code, 0x1000, 14);
        let patch = patch_bytes(&p, 0xDEAD_0000);
        assert_eq!(patch.len(), p.covered_len());
        assert_eq!(&patch[..14], &absolute_jump(0xDEAD_0000));
    }

    #[test]
    fn patch_bytes_pads_to_instruction_boundary() {
        // call +0x20 (target outside the patch, 5 bytes) + sub (4 bytes) +
        // nops until the covered length reaches the 14-byte request.
        let code = [0xE8, 0x20, 0, 0, 0, 0x48, 0x83, 0xEC, 0x28, 0xC3, 0x90, 0x90, 0x90, 0x90];
        let p = plan_of(&code, 0x2000, 14);
        let patch = patch_bytes(&p, 0x1);
        assert_eq!(patch.len(), p.covered_len());
        assert!(patch.len() >= 14);
    }

    #[test]
    fn verbatim_copy_and_resume_jump() {
        let code = [0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x31, 0xC0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3];
        let p = plan_of(&code, 0x1000, 14);
        let t = build_trampoline(&p, 0x7000_0000).unwrap();
        assert_eq!(t.address, 0x7000_0000);
        // Relocated = the 14 covered bytes unchanged, then the 14-byte jump back.
        assert_eq!(&t.bytes[..14], &code[..14]);
        assert_eq!(&t.bytes[14..], &absolute_jump(0x1000 + 14));
    }

    #[test]
    fn rip_relative_is_rewritten_for_new_location() {
        // mov rax,[rip+0x100] at 0x1000 -> targets 0x1107.
        let mut code = vec![0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00];
        code.extend_from_slice(&[0x90; 8]);
        let p = plan_of(&code, 0x1000, 14);
        // New location 0x20000: end = 0x20007, disp = 0x1107 - 0x20007.
        let t = build_trampoline(&p, 0x20000).unwrap();
        let want = (0x1107i64 - 0x20007i64) as i32;
        assert_eq!(&t.bytes[0..3], &[0x48, 0x8B, 0x05]);
        assert_eq!(&t.bytes[3..7], &want.to_le_bytes());
    }

    #[test]
    fn jmp_indirect_rip_is_rewritten() {
        // jmp [rip+0] at 0x2000 with disp 0 targets 0x2006 (the next insn).
        let mut code = vec![0xFF, 0x25, 0, 0, 0, 0];
        code.extend_from_slice(&[0x90; 8]);
        let p = plan_of(&code, 0x2000, 14);
        let t = build_trampoline(&p, 0x9000).unwrap();
        // end = 0x9006, target = 0x2000 + 6 = 0x2006 -> disp = 0x2006 - 0x9006.
        let want = (0x2006i64 - 0x9006i64) as i32;
        assert_eq!(&t.bytes[2..6], &want.to_le_bytes());
    }

    #[test]
    fn rip_relative_out_of_range_is_rejected() {
        let mut code = vec![0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00];
        code.extend_from_slice(&[0x90; 8]);
        let p = plan_of(&code, 0x1000, 14);
        // Trampoline 4 GiB away: disp does not fit in i32.
        assert_eq!(
            build_trampoline(&p, 0x1_0000_1000),
            Err(TrampError::OutOfRange { offset: 0 })
        );
    }

    #[test]
    fn call_rel32_is_retargeted() {
        // call +0x10 at 0x4000 -> target 0x4015. Moved to 0x5000.
        let mut code = vec![0xE8, 0x10, 0, 0, 0];
        code.extend_from_slice(&[0x90; 9]);
        let p = plan_of(&code, 0x4000, 14);
        let t = build_trampoline(&p, 0x5000).unwrap();
        let rel = (0x4015i64 - 0x5005i64) as i32;
        assert_eq!(t.bytes[0], 0xE8);
        assert_eq!(&t.bytes[1..5], &rel.to_le_bytes());
    }

    #[test]
    fn jmp_rel32_is_retargeted() {
        // jmp -0x100 at 0x4000 -> target 0x4005 - 0x100 = 0x3F05.
        let mut code = vec![0xE9, 0x00, 0xFF, 0xFF, 0xFF];
        code.extend_from_slice(&[0x90; 9]);
        let p = plan_of(&code, 0x4000, 14);
        let t = build_trampoline(&p, 0x8000).unwrap();
        let rel = (0x3F05i64 - 0x8005i64) as i32;
        assert_eq!(t.bytes[0], 0xE9);
        assert_eq!(&t.bytes[1..5], &rel.to_le_bytes());
    }

    #[test]
    fn short_jcc_stays_short_when_it_fits() {
        // je +0x20 at 0x5000 (target 0x5022) moved to 0x5100: disp = 0x5022 - 0x5102 = -0xE0 -> no.
        // Moved to 0x5010: end 0x5012, disp = 0x5022 - 0x5012 = 0x10 -> fits, stays 2 bytes.
        let mut code = vec![0x74, 0x20];
        code.extend_from_slice(&[0x90; 12]);
        let p = plan_of(&code, 0x5000, 14);
        let t = build_trampoline(&p, 0x5010).unwrap();
        assert_eq!(t.bytes[0], 0x74);
        assert_eq!(t.bytes[1], 0x10);
    }

    #[test]
    fn short_jcc_widens_when_it_does_not_fit() {
        // je +0x20 at 0x5000 (target 0x5022) moved to 0x9000: disp too large for i8.
        let mut code = vec![0x74, 0x20];
        code.extend_from_slice(&[0x90; 12]);
        let p = plan_of(&code, 0x5000, 14);
        let t = build_trampoline(&p, 0x9000).unwrap();
        // 0F 84 rel32 (je): end = 0x9006, disp = 0x5022 - 0x9006.
        let rel = (0x5022i64 - 0x9006i64) as i32;
        assert_eq!(&t.bytes[0..2], &[0x0F, 0x84]);
        assert_eq!(&t.bytes[2..6], &rel.to_le_bytes());
        // Remaining bytes are the 12 NOPs and then the resume jump.
        assert_eq!(t.bytes.len(), 6 + 12 + 14);
    }

    #[test]
    fn short_jmp_widens_to_e9() {
        // jmp +0x40 at 0x5000 (target 0x5042) moved to 0x9000.
        let mut code = vec![0xEB, 0x40];
        code.extend_from_slice(&[0x90; 12]);
        let p = plan_of(&code, 0x5000, 14);
        let t = build_trampoline(&p, 0x9000).unwrap();
        let rel = (0x5042i64 - 0x9005i64) as i32;
        assert_eq!(t.bytes[0], 0xE9);
        assert_eq!(&t.bytes[1..5], &rel.to_le_bytes());
    }

    #[test]
    fn loop_widens_to_stub() {
        // loop +0x20 at 0x5000 (target 0x5022) moved to 0x9000.
        let mut code = vec![0xE2, 0x20];
        code.extend_from_slice(&[0x90; 12]);
        let p = plan_of(&code, 0x5000, 14);
        let t = build_trampoline(&p, 0x9000).unwrap();
        assert_eq!(&t.bytes[0..4], &[0xE2, 0x02, 0xEB, 0x05]);
        assert_eq!(t.bytes[4], 0xE9);
        // stub is 9 bytes; E9 ends at 0x9009.
        let rel = (0x5022i64 - 0x9009i64) as i32;
        assert_eq!(&t.bytes[5..9], &rel.to_le_bytes());
    }

    #[test]
    fn jrcxz_stays_short_when_it_fits() {
        // jrcxz +0x10 at 0x5000 targets 0x5012, just past the 14-byte patch.
        let mut code = vec![0xE3, 0x10];
        code.extend_from_slice(&[0x90; 12]);
        let p = plan_of(&code, 0x5000, 14);
        // Moved to 0x5040: end 0x5042, disp = 0x5012 - 0x5042 = -0x30 -> fits.
        let t = build_trampoline(&p, 0x5040).unwrap();
        assert_eq!(&t.bytes[0..2], &[0xE3, 0xD0]);
    }

    #[test]
    fn widening_with_prefix_is_rejected() {
        // 2E-hinted je rel8, which needs widening at a far trampoline.
        let mut code = vec![0x2E, 0x74, 0x20];
        code.extend_from_slice(&[0x90; 11]);
        let p = plan_of(&code, 0x5000, 14);
        assert_eq!(
            build_trampoline(&p, 0x9000),
            Err(TrampError::WidenWithPrefix { offset: 0 })
        );
    }

    #[test]
    fn prefixed_short_branch_that_fits_keeps_prefix() {
        let mut code = vec![0x2E, 0x74, 0x20];
        code.extend_from_slice(&[0x90; 11]);
        let p = plan_of(&code, 0x5000, 14);
        let t = build_trampoline(&p, 0x5010).unwrap();
        assert_eq!(&t.bytes[0..3], &[0x2E, 0x74, 0x10]);
    }

    #[test]
    fn relocated_branches_decode_with_correct_lengths() {
        // A mixed prologue with several kinds of branch and RIP-relative operands.
        let mut code = vec![
            0x74, 0x20, // je +0x20
            0xE8, 0x10, 0, 0, 0, // call +0x10
            0x48, 0x8B, 0x05, 0x10, 0, 0, 0, // mov rax,[rip+0x10]
        ];
        code.extend_from_slice(&[0x90; 8]);
        let p = plan_of(&code, 0x6000, 14);
        let t = build_trampoline(&p, 0xA000).unwrap();
        // Walk the relocated stream and check each instruction decodes to its planned length.
        let mut pos = 0usize;
        let mut expected_lens = Vec::new();
        for ins in &p.insns {
            expected_lens.push(ins.len);
        }
        // Covered region is exactly 2 + 5 + 7 = 14 bytes (no padding).
        // je widens to 6 bytes; call and mov keep their length: 6 + 5 + 7 + resume 14.
        assert_eq!(p.covered_len(), 14);
        assert_eq!(t.bytes.len(), 6 + 5 + 7 + 14);
        while pos < t.bytes.len() - ABS_JUMP_LEN {
            let l = len::insn_len(&t.bytes[pos..]).unwrap();
            pos += l;
        }
        assert_eq!(pos, t.bytes.len() - ABS_JUMP_LEN);
    }

    #[test]
    fn trampoline_address_overflow_is_rejected() {
        let code = [0x90u8; 16];
        let p = plan_of(&code, 0x1000, 14);
        assert_eq!(
            build_trampoline(&p, u64::MAX - 4),
            Err(TrampError::AddressOverflow)
        );
    }

    #[test]
    fn build_is_deterministic() {
        let code = [0x55, 0x48, 0x89, 0xE5, 0x74, 0x20, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3];
        let p = plan_of(&code, 0x1000, 14);
        assert_eq!(build_trampoline(&p, 0x3000), build_trampoline(&p, 0x3000));
    }

    #[test]
    fn error_display_is_informative() {
        assert!(TrampError::OutOfRange { offset: 0x10 }.to_string().contains("+0x10"));
        assert!(TrampError::WidenWithPrefix { offset: 2 }.to_string().contains("prefix"));
        assert!(TrampError::InsnOutOfRange { offset: 0x20 }.to_string().contains("+0x20"));
        assert!(TrampError::NotWidenable { offset: 3 }.to_string().contains("+0x3"));
    }

    /// F3: an instruction whose byte range runs past the plan's bytes must return an
    /// error, not panic. The plan is hand-built because the planner never produces one.
    #[test]
    fn instruction_range_past_plan_bytes_is_error() {
        let plan = RelocPlan {
            address: 0x1000,
            bytes: vec![0x90; 4],
            insns: vec![reloc::PlannedInsn { offset: 2, len: 5, reloc: reloc::Reloc::Verbatim }],
        };
        assert_eq!(
            build_trampoline(&plan, 0x7000),
            Err(TrampError::InsnOutOfRange { offset: 2 })
        );
        // An offset near usize::MAX must not overflow while the range is checked.
        let plan = RelocPlan {
            address: 0x1000,
            bytes: vec![0x90; 4],
            insns: vec![reloc::PlannedInsn { offset: usize::MAX, len: 2, reloc: reloc::Reloc::Verbatim }],
        };
        assert_eq!(
            build_trampoline(&plan, 0x7000),
            Err(TrampError::InsnOutOfRange { offset: usize::MAX })
        );
    }

    /// F4: the widening encoder must return an error for a branch kind it cannot widen,
    /// instead of panicking.
    #[test]
    fn widening_non_widenable_kind_is_error() {
        let mut out = Vec::new();
        assert_eq!(
            emit_widened(&mut out, BranchKind::Jmp32, 0x9000, 0x5000, 0x10),
            Err(TrampError::NotWidenable { offset: 0x10 })
        );
        assert!(out.is_empty());
    }
}
