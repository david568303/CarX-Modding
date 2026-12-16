//! In-process x86-64 Windows hooking layer.
//!
//! The pipeline is split so almost all of it is pure and testable on byte
//! buffers:
//!
//! 1. [`len`]: instruction length decoder (64-bit mode).
//! 2. [`reloc`]: picks the whole-instruction prefix to overwrite and records
//!    RIP-relative operands and relative branches.
//! 3. [`tramp`]: builds the absolute-jump patch and the relocated trampoline.
//! 4. [`mem`]: the only unsafe module. It writes bytes with `VirtualProtect`.
//!
//! [`HookPlan::new`] runs steps 1 to 3 and performs no I/O. Writing the result
//! is a separate `unsafe` call, [`mem::write_code`], which should run only while the
//! target is quiesced.
//!
//! Supported: legacy one-byte, 0F, 0F38 and 0F3A opcode maps (integer, SSE
//! through SSE4.2, AES/SHA/GFNI, x87), with RIP-relative operands and relative
//! branches (including xbegin) relocated. Not supported: VEX, EVEX and XOP
//! encodings, which return an error. See `len.rs` for the exact limits.

#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod len;
pub mod reloc;
pub mod tramp;

#[allow(unsafe_code)]
pub mod mem;

pub use len::{DecodeError, Insn};
pub use reloc::{PlanError, RelocPlan};
pub use tramp::{ABS_JUMP_LEN, TrampError, Trampoline, absolute_jump};

/// Everything needed to install one hook, computed without touching memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookPlan {
    /// Address of the hooked function.
    pub target: u64,
    /// Address of the detour the patched entry jumps to.
    pub detour: u64,
    /// Bytes to write at `target`. Length is the whole-instruction prefix.
    pub patch: Vec<u8>,
    /// Relocated original code, to be written at `trampoline.address`.
    pub trampoline: Trampoline,
    /// Displacement plan, kept for diagnostics.
    pub relocation: RelocPlan,
}

/// Errors from [`HookPlan::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookError {
    /// Planning the overwrite failed.
    Plan(PlanError),
    /// Building the trampoline failed.
    Trampoline(TrampError),
}

impl core::fmt::Display for HookError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HookError::Plan(e) => write!(f, "plan: {e}"),
            HookError::Trampoline(e) => write!(f, "trampoline: {e}"),
        }
    }
}

impl core::error::Error for HookError {}

impl From<PlanError> for HookError {
    fn from(e: PlanError) -> Self {
        HookError::Plan(e)
    }
}

impl From<TrampError> for HookError {
    fn from(e: TrampError) -> Self {
        HookError::Trampoline(e)
    }
}

impl HookPlan {
    /// Plans a hook without touching memory.
    ///
    /// * `code` holds the target's bytes, starting at `target`. It must be at
    ///   least as long as the displaced instructions.
    /// * `patch_size` is the minimum number of bytes to overwrite. It must be
    ///   at least [`ABS_JUMP_LEN`].
    /// * `detour` is the address the patched entry jumps to.
    /// * `trampoline_addr` is where the relocated original code will live. The
    ///   caller must allocate it with enough room, which is the returned
    ///   `trampoline.bytes.len()`.
    pub fn new(
        code: &[u8],
        target: u64,
        patch_size: usize,
        detour: u64,
        trampoline_addr: u64,
    ) -> Result<Self, HookError> {
        let relocation = reloc::plan(code, target, patch_size)?;
        let patch = tramp::patch_bytes(&relocation, detour);
        let trampoline = tramp::build_trampoline(&relocation, trampoline_addr)?;
        Ok(HookPlan {
            target,
            detour,
            patch,
            trampoline,
            relocation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // push rbp; mov rbp,rsp; sub rsp,0x20; xor eax,eax; nop*6; ret
    const FN: [u8; 17] = [
        0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x31, 0xC0, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0xC3,
    ];

    #[test]
    fn plan_produces_patch_and_trampoline() {
        let h = HookPlan::new(&FN, 0x1000, 14, 0xD000, 0x8000).unwrap();
        assert_eq!(h.patch.len(), 14);
        assert_eq!(&h.patch[..6], &[0xFF, 0x25, 0, 0, 0, 0]);
        assert_eq!(&h.patch[6..14], &0xD000u64.to_le_bytes());
        assert_eq!(h.trampoline.address, 0x8000);
        assert_eq!(&h.trampoline.bytes[..14], &FN[..14]);
        assert_eq!(&h.trampoline.bytes[14..], &absolute_jump(0x100E));
    }

    #[test]
    fn plan_propagates_errors() {
        assert!(matches!(
            HookPlan::new(&FN, 0x1000, 13, 0xD000, 0x8000),
            Err(HookError::Plan(PlanError::PatchTooSmall(13)))
        ));
        let mut bad = FN;
        bad[12] = 0x06; // invalid in 64-bit mode, inside the patch region
        assert!(matches!(
            HookPlan::new(&bad, 0x1000, 14, 0xD000, 0x8000),
            Err(HookError::Plan(PlanError::Decode { .. }))
        ));
    }

    #[test]
    fn trampoline_range_errors_are_propagated() {
        let mut code = vec![0x48, 0x8B, 0x05, 0x00, 0x01, 0x00, 0x00];
        code.extend_from_slice(&[0x90; 8]);
        assert!(matches!(
            HookPlan::new(&code, 0x1000, 14, 0xD000, 0x1_0000_0000),
            Err(HookError::Trampoline(TrampError::OutOfRange { .. }))
        ));
    }

    #[test]
    fn hook_error_display_and_from() {
        let e: HookError = PlanError::PatchTooSmall(1).into();
        assert!(e.to_string().starts_with("plan:"));
        let e: HookError = TrampError::AddressOverflow.into();
        assert!(e.to_string().starts_with("trampoline:"));
    }

}
