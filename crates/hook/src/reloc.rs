//! Relocation planner: picks the whole-instruction prefix that an absolute jump
//! will overwrite, and records what each displaced instruction needs when it is
//! copied to a trampoline.
//!
//! Pure logic. Input is a byte slice and its address. Nothing is read from or
//! written to memory.
//!
//! Caller contract: the planner sees only the function's own bytes. Branches
//! from outside the function into the patched prefix are not detected. The
//! caller must check that separately, or the hook is unsafe.

use crate::len::{self, BranchKind, DecodeError};
use core::fmt;

/// Minimum patch size: an `FF 25 00 00 00 00` + 8-byte absolute jump.
pub const MIN_PATCH_LEN: usize = 14;

/// How one displaced instruction must be treated when it moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reloc {
    /// Position-independent. Copy the bytes unchanged.
    Verbatim,
    /// RIP-relative memory operand. The disp32 at `disp_off` (relative to the
    /// instruction start) points at the absolute address `target`.
    RipRelative {
        /// Offset of disp32 from the instruction start.
        disp_off: usize,
        /// Absolute address the operand refers to, computed at the original site.
        target: u64,
    },
    /// Relative branch. Its target is the absolute address `target`.
    Branch {
        /// Which branch form this is.
        kind: BranchKind,
        /// Length of legacy prefixes and REX before the opcode.
        prefix_len: usize,
        /// Absolute branch target, computed at the original site.
        target: u64,
    },
}

/// One displaced instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlannedInsn {
    /// Offset of the instruction from the function start.
    pub offset: usize,
    /// Length of the instruction in bytes.
    pub len: usize,
    /// Relocation requirement.
    pub reloc: Reloc,
}

/// A plan for overwriting the first bytes of a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocPlan {
    /// Address of the function start (the original site).
    pub address: u64,
    /// Copy of the displaced bytes (whole instructions only).
    pub bytes: Vec<u8>,
    /// Displaced instructions in order.
    pub insns: Vec<PlannedInsn>,
}

impl RelocPlan {
    /// Number of bytes that the patch overwrites. This is a whole-instruction
    /// count and is at least the requested patch size.
    pub fn covered_len(&self) -> usize {
        self.bytes.len()
    }

    /// Address of the first instruction after the patched region. The
    /// trampoline jumps back here.
    pub fn resume_address(&self) -> u64 {
        // Checked in `plan`, so this cannot overflow.
        self.address + self.bytes.len() as u64
    }
}

/// Errors from [`plan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Requested patch size is below [`MIN_PATCH_LEN`].
    PatchTooSmall(usize),
    /// The address range would wrap past the end of the address space.
    AddressOverflow,
    /// An instruction could not be decoded (unknown opcode, unsupported
    /// encoding, or the slice ended early).
    Decode {
        /// Offset of the failing instruction from the function start.
        offset: usize,
        /// Decoder error.
        error: DecodeError,
    },
    /// A branch inside the displaced region targets the patched region. Once
    /// the bytes are overwritten, that target would no longer be valid.
    BranchIntoPatch {
        /// Offset of the branch instruction.
        insn_offset: usize,
        /// Offset of the target, relative to the function start.
        target_offset: i64,
    },
    /// The instruction uses a 0x67 prefix with RIP-relative addressing. In
    /// 64-bit mode that form wraps at 32 bits, which this planner does not model.
    AddrSizeRip {
        /// Offset of the instruction.
        offset: usize,
    },
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::PatchTooSmall(n) => {
                write!(f, "patch size {n} is below the minimum of {MIN_PATCH_LEN}")
            }
            PlanError::AddressOverflow => f.write_str("address range overflows u64"),
            PlanError::Decode { offset, error } => {
                write!(f, "cannot decode instruction at +{offset:#x}: {error}")
            }
            PlanError::BranchIntoPatch {
                insn_offset,
                target_offset,
            } => write!(
                f,
                "branch at +{insn_offset:#x} targets patched region at {target_offset:+#x}"
            ),
            PlanError::AddrSizeRip { offset } => write!(
                f,
                "RIP-relative instruction with 0x67 prefix at +{offset:#x} cannot be relocated"
            ),
        }
    }
}

impl core::error::Error for PlanError {}

/// Plans the overwrite of at least `patch_size` bytes at the start of a
/// function.
///
/// `bytes` must start at `address`. Only the bytes needed to cover
/// `patch_size` are read. Instructions are taken whole, so the result may be
/// longer than `patch_size`.
pub fn plan(bytes: &[u8], address: u64, patch_size: usize) -> Result<RelocPlan, PlanError> {
    if patch_size < MIN_PATCH_LEN {
        return Err(PlanError::PatchTooSmall(patch_size));
    }

    // Pass 1: decode whole instructions until the patch is covered.
    let mut decoded = Vec::new();
    let mut covered = 0usize;
    while covered < patch_size {
        let insn = len::decode(&bytes[covered.min(bytes.len())..]).map_err(|error| {
            PlanError::Decode {
                offset: covered,
                error,
            }
        })?;
        decoded.push((covered, insn));
        covered += insn.len;
    }

    // Overflow check for `resume_address`.
    if address.checked_add(covered as u64).is_none() {
        return Err(PlanError::AddressOverflow);
    }

    // Pass 2: compute relocation info and reject unsafe cases. Targets are
    // checked against the whole covered region, not just earlier instructions.
    let mut insns = Vec::with_capacity(decoded.len());
    for &(offset, insn) in &decoded {
        let end_addr = address as i128 + (offset + insn.len) as i128;
        let reloc = if let Some(disp_off) = insn.rip_disp {
            if insn.addr32 {
                return Err(PlanError::AddrSizeRip { offset });
            }
            let disp = field_i32(&bytes[offset + disp_off..offset + disp_off + 4]);
            Reloc::RipRelative {
                disp_off,
                target: to_u64(end_addr + disp as i128)?,
            }
        } else if let Some(br) = insn.branch {
            let target = end_addr + br.rel as i128;
            let target_offset = target - address as i128;
            if (0..covered as i128).contains(&target_offset) {
                return Err(PlanError::BranchIntoPatch {
                    insn_offset: offset,
                    target_offset: target_offset as i64,
                });
            }
            Reloc::Branch {
                kind: br.kind,
                prefix_len: insn.prefix_len,
                target: to_u64(target)?,
            }
        } else {
            Reloc::Verbatim
        };
        insns.push(PlannedInsn {
            offset,
            len: insn.len,
            reloc,
        });
    }

    Ok(RelocPlan {
        address,
        bytes: bytes[..covered].to_vec(),
        insns,
    })
}

fn field_i32(b: &[u8]) -> i32 {
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn to_u64(v: i128) -> Result<u64, PlanError> {
    u64::try_from(v).map_err(|_| PlanError::AddressOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Standard prologue: push rbp; mov rbp,rsp; sub rsp,0x20; (then body).
    // 1 + 3 + 4 = 8 bytes, so 14 bytes needs a second instruction.
    const PROLOGUE: &[u8] = &[
        0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x31, 0xC0, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0xC3,
    ];

    #[test]
    fn covers_whole_instructions_only() {
        let p = plan(PROLOGUE, 0x1000, 14).unwrap();
        // push(1) + mov(3) + sub(4) + xor(2) = 10, then nops until >= 14.
        // Nops: 10..14 gives 4 more bytes, so the total is 14. Nops are 1 byte.
        assert_eq!(p.covered_len(), 14);
        assert_eq!(p.insns.len(), 14 - 10 + 4);
        assert_eq!(p.insns.iter().map(|i| i.len).sum::<usize>(), 14);
        assert_eq!(p.resume_address(), 0x1000 + 14);
        assert_eq!(p.bytes, &PROLOGUE[..14]);
        assert!(p.insns.iter().all(|i| i.reloc == Reloc::Verbatim));
    }

    #[test]
    fn overshoots_to_instruction_boundary() {
        // 5-byte jmp (target far away), 4-byte sub, then 7-byte mov (rip).
        // A patch of 14 needs whole instructions: 5 + 4 + 7 = 16.
        let mut code = vec![0xE9, 0x40, 0, 0, 0, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x05, 0, 0, 0, 0];
        code.extend_from_slice(&[0xC3; 4]);
        let p = plan(&code, 0x2000, 14).unwrap();
        assert_eq!(p.covered_len(), 16);
        assert_eq!(p.insns.len(), 3);
        assert_eq!(p.insns[0].offset, 0);
        assert_eq!(p.insns[1].offset, 5);
        assert_eq!(p.insns[2].offset, 9);
    }

    #[test]
    fn exact_boundary_is_not_extended() {
        // 14 bytes exactly from whole instructions: 7 + 7.
        let code = [
            0x48, 0x8B, 0x05, 1, 2, 3, 4, // mov rax,[rip+d]
            0x48, 0x8B, 0x0D, 1, 2, 3, 4, // mov rcx,[rip+d]
            0xC3,
        ];
        let p = plan(&code, 0x3000, 14).unwrap();
        assert_eq!(p.covered_len(), 14);
        assert_eq!(p.insns.len(), 2);
    }

    #[test]
    fn rip_relative_is_detected_with_absolute_target() {
        // mov rax,[rip+0x100] at 0x1000: end 0x1007, target 0x1107.
        let mut code = vec![0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00];
        code.extend_from_slice(&[0x90; 8]);
        let p = plan(&code, 0x1000, 14).unwrap();
        assert_eq!(
            p.insns[0].reloc,
            Reloc::RipRelative {
                disp_off: 3,
                target: 0x1107
            }
        );
    }

    #[test]
    fn jmp_indirect_rip_is_rip_relative() {
        // jmp [rip-6] at 0x2000 points at 0x2000 (itself).
        let mut code = vec![0xFF, 0x25, 0xFA, 0xFF, 0xFF, 0xFF];
        code.extend_from_slice(&[0xCC; 8]);
        let p = plan(&code, 0x2000, 14).unwrap();
        assert_eq!(
            p.insns[0].reloc,
            Reloc::RipRelative {
                disp_off: 2,
                target: 0x2000
            }
        );
    }

    #[test]
    fn branches_record_absolute_targets() {
        // call +0x10 at 0x4000: end 0x4005, target 0x4015.
        let mut code = vec![0xE8, 0x10, 0, 0, 0];
        code.extend_from_slice(&[0x90; 9]);
        let p = plan(&code, 0x4000, 14).unwrap();
        assert_eq!(
            p.insns[0].reloc,
            Reloc::Branch {
                kind: BranchKind::Call32,
                prefix_len: 0,
                target: 0x4015
            }
        );
    }

    #[test]
    fn short_branch_past_patch_is_allowed() {
        // je +0x20 at offset 0 of a 14-byte patch targets offset 0x22: outside.
        let mut code = vec![0x74, 0x20];
        code.extend_from_slice(&[0x90; 12]);
        let p = plan(&code, 0x5000, 14).unwrap();
        assert!(matches!(
            p.insns[0].reloc,
            Reloc::Branch {
                kind: BranchKind::Jcc8(4),
                target: 0x5022,
                ..
            }
        ));
    }

    #[test]
    fn backward_branch_before_function_is_allowed() {
        // jmp -0x20 at offset 0 targets address A-0x1E: outside the patch.
        let mut code = vec![0xEB, 0xE0];
        code.extend_from_slice(&[0x90; 12]);
        let p = plan(&code, 0x6000, 14).unwrap();
        assert!(matches!(
            p.insns[0].reloc,
            Reloc::Branch {
                kind: BranchKind::Jmp8,
                target: 0x5FE2,
                ..
            }
        ));
    }

    #[test]
    fn branch_into_patched_region_is_rejected() {
        // Instruction 0 is a 5-byte nop; instruction 1 jumps back to offset 0.
        // jmp rel8 -7 at offset 5: end offset 7, target offset 0.
        let code = [0x0F, 0x1F, 0x44, 0x00, 0x00, 0xEB, 0xF9, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
        assert_eq!(
            plan(&code, 0x7000, 14),
            Err(PlanError::BranchIntoPatch {
                insn_offset: 5,
                target_offset: 0
            })
        );
    }

    #[test]
    fn branch_to_middle_of_patch_is_rejected() {
        // 2-byte nop at 0 (66 90), a 2-byte jcc at 2 targeting offset 4,
        // which is inside the 14-byte patch because the patch covers 14 bytes.
        let mut code = vec![0x66, 0x90, 0x74, 0x00];
        code.extend_from_slice(&[0x90; 10]);
        assert_eq!(
            plan(&code, 0x8000, 14),
            Err(PlanError::BranchIntoPatch {
                insn_offset: 2,
                target_offset: 4
            })
        );
    }

    #[test]
    fn branch_to_exact_end_of_patch_is_allowed() {
        // Jump to the first instruction after the patch (offset 14).
        // jmp rel8 at offset 0 with rel = 12: end 2, target 14.
        let mut code = vec![0xEB, 12];
        code.extend_from_slice(&[0x90; 12]);
        let p = plan(&code, 0x9000, 14).unwrap();
        assert!(matches!(
            p.insns[0].reloc,
            Reloc::Branch {
                target: 0x900E,
                ..
            }
        ));
    }

    #[test]
    fn unknown_opcode_is_rejected_with_offset() {
        let code = [0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x06];
        let e = plan(&code, 0xA000, 14).unwrap_err();
        assert!(matches!(
            e,
            PlanError::Decode {
                offset: 13,
                error: DecodeError::InvalidOpcode { .. }
            }
        ));
    }

    #[test]
    fn vex_is_rejected_as_unsupported() {
        let mut code = vec![0x90; 13];
        code.extend_from_slice(&[0xC5, 0xF8, 0x77]);
        assert!(matches!(
            plan(&code, 0xB000, 14),
            Err(PlanError::Decode {
                error: DecodeError::Unsupported(_),
                ..
            })
        ));
    }

    #[test]
    fn short_input_is_rejected() {
        assert!(matches!(
            plan(&[0x90; 10], 0xC000, 14),
            Err(PlanError::Decode {
                offset: 10,
                error: DecodeError::Truncated
            })
        ));
        // Instruction straddles the end of the slice.
        assert!(matches!(
            plan(&[0x90; 12].iter().copied().chain([0x48, 0x8B]).collect::<Vec<u8>>(), 0xC000, 14),
            Err(PlanError::Decode {
                error: DecodeError::Truncated,
                ..
            })
        ));
    }

    #[test]
    fn patch_size_below_minimum_is_rejected() {
        assert_eq!(plan(PROLOGUE, 0, 13), Err(PlanError::PatchTooSmall(13)));
        assert_eq!(plan(PROLOGUE, 0, 0), Err(PlanError::PatchTooSmall(0)));
    }

    #[test]
    fn address_overflow_is_rejected() {
        let mut code = vec![0x90; 14];
        code.push(0xC3);
        assert_eq!(
            plan(&code, u64::MAX - 5, 14),
            Err(PlanError::AddressOverflow)
        );
    }

    #[test]
    fn addr32_rip_is_rejected() {
        let mut code = vec![0x67, 0x8B, 0x05, 1, 2, 3, 4];
        code.extend_from_slice(&[0x90; 8]);
        assert_eq!(
            plan(&code, 0xD000, 14),
            Err(PlanError::AddrSizeRip { offset: 0 })
        );
    }

    #[test]
    fn rip_relative_with_negative_disp_resolves_below_function() {
        // lea rax,[rip-0x100] at 0x10000: end 0x10007, target 0xFF07.
        let mut code = vec![0x48, 0x8D, 0x05, 0x00, 0xFF, 0xFF, 0xFF];
        code.extend_from_slice(&[0x90; 8]);
        let p = plan(&code, 0x10000, 14).unwrap();
        assert_eq!(
            p.insns[0].reloc,
            Reloc::RipRelative {
                disp_off: 3,
                target: 0xFF07
            }
        );
    }

    #[test]
    fn plan_is_pure_and_repeatable() {
        let a = plan(PROLOGUE, 0x1234, 14).unwrap();
        let b = plan(PROLOGUE, 0x1234, 14).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn error_display_is_informative() {
        let s = PlanError::PatchTooSmall(3).to_string();
        assert!(s.contains('3') && s.contains("14"));
        let s = PlanError::BranchIntoPatch {
            insn_offset: 5,
            target_offset: 0,
        }
        .to_string();
        assert!(s.contains("+0x5"));
    }
}
