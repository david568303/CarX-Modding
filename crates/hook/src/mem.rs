//! The only module in this crate that writes to process memory.
//!
//! Everything here is `unsafe`. The crate root denies `unsafe_code`, and this
//! module is the single exception. Callers reach it through [`write_code`],
//! which is `unsafe` because the caller must guarantee the target range.
//!
//! The Windows FFI is hand-declared (no `windows` crate). It uses only
//! `VirtualQuery`, `VirtualProtect`, `FlushInstructionCache`,
//! `GetCurrentProcess` and `GetLastError` from kernel32.

use core::fmt;

/// The state and type of one memory region, as reported by `VirtualQuery`.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RegionInfo {
    state: u32,
    region_type: u32,
    base: usize,
    size: usize,
}

/// Decides whether a `VirtualQuery` result for `cursor` proves that the bytes at
/// `cursor` are committed image memory, and returns the next address to check.
/// Pure, so it is tested on every host.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn image_region_step(info: RegionInfo, cursor: usize) -> Result<usize, MemError> {
    const MEM_COMMIT: u32 = 0x0000_1000;
    const MEM_IMAGE: u32 = 0x0100_0000;
    if info.state != MEM_COMMIT || info.region_type != MEM_IMAGE {
        return Err(MemError::NotCommittedImage);
    }
    // The region must contain `cursor` and must move the cursor forward, or the
    // caller's loop would not terminate.
    let region_end = info.base.checked_add(info.size).ok_or(MemError::NotCommittedImage)?;
    if info.base > cursor || region_end <= cursor {
        return Err(MemError::NotCommittedImage);
    }
    Ok(region_end)
}

/// Errors from [`write_code`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemError {
    /// Writing code is not implemented on this target.
    Unsupported,
    /// Address is null or the length is zero.
    InvalidArgument,
    /// `VirtualProtect` failed. Holds `GetLastError()`.
    ProtectFailed(u32),
    /// Restoring the original protection failed. The bytes were written.
    RestoreFailed(u32),
    /// `VirtualQuery` failed. Holds `GetLastError()`.
    QueryFailed(u32),
    /// Part of the range is not committed, or is not part of a loaded image
    /// (`MEM_IMAGE`). Nothing was written.
    NotCommittedImage,
}

impl fmt::Display for MemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemError::Unsupported => f.write_str("code patching is only implemented for Windows"),
            MemError::InvalidArgument => f.write_str("null address or empty write"),
            MemError::ProtectFailed(e) => write!(f, "VirtualProtect failed (error {e})"),
            MemError::RestoreFailed(e) => {
                write!(f, "restoring page protection failed (error {e})")
            }
            MemError::QueryFailed(e) => write!(f, "VirtualQuery failed (error {e})"),
            MemError::NotCommittedImage => {
                f.write_str("target range is not committed image memory")
            }
        }
    }
}

impl core::error::Error for MemError {}

/// Writes `bytes` to `address`, making the range writable and executable
/// while it is written, then flushes the instruction cache.
///
/// # Safety
///
/// The caller must guarantee all of the following:
///
/// * `[address, address + bytes.len())` is mapped, committed memory that
///   belongs to this process and is not Rust-owned data that is borrowed
///   elsewhere.
/// * No other thread is executing or reading the range while it is written,
///   or the result is undefined. Suspend or quiesce the process first.
/// * The bytes form valid code at the target. The planner in this crate
///   guarantees instruction boundaries; the caller guarantees the function is
///   not already patched.
///
/// On non-Windows targets this returns [`MemError::Unsupported`] and does not
/// touch memory.
pub unsafe fn write_code(address: usize, bytes: &[u8]) -> Result<(), MemError> {
    if address == 0 || bytes.is_empty() {
        return Err(MemError::InvalidArgument);
    }
    #[cfg(windows)]
    {
        // SAFETY: the caller upholds this function's contract, which covers the
        // range and the concurrency requirements. This call only forwards them.
        unsafe { imp::write(address, bytes) }
    }
    #[cfg(not(windows))]
    {
        Err(MemError::Unsupported)
    }
}

#[cfg(windows)]
mod imp {
    use super::{MemError, RegionInfo, image_region_step};
    use core::ffi::c_void;

    const PAGE_EXECUTE_READWRITE: u32 = 0x40;

    /// Layout of the Win32 `MEMORY_BASIC_INFORMATION` structure. `repr(C)` gives the
    /// same field offsets as the C declaration on each target.
    #[repr(C)]
    #[allow(dead_code)]
    struct MemoryBasicInformation {
        base_address: *mut c_void,
        allocation_base: *mut c_void,
        allocation_protect: u32,
        partition_id: u16,
        region_size: usize,
        state: u32,
        protect: u32,
        region_type: u32,
    }

    // SAFETY: these declarations match the Win32 documentation for these
    // kernel32 exports (signatures, calling convention, and pointer types).
    // Calling them is unsafe, and each call site below carries its own SAFETY.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualProtect(
            lp_address: *mut c_void,
            dw_size: usize,
            fl_new_protect: u32,
            lpfl_old_protect: *mut u32,
        ) -> i32;
        fn FlushInstructionCache(
            h_process: *mut c_void,
            lp_base_address: *const c_void,
            dw_size: usize,
        ) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn GetLastError() -> u32;
        fn VirtualQuery(
            lp_address: *const c_void,
            lp_buffer: *mut MemoryBasicInformation,
            dw_length: usize,
        ) -> usize;
    }

    /// Checks that every byte of `[address, address + len)` lies in committed
    /// `MEM_IMAGE` memory, walking the regions that `VirtualQuery` reports.
    /// Reads region metadata only. It never dereferences `address`.
    fn check_committed_image(address: usize, len: usize) -> Result<(), MemError> {
        let end = address.checked_add(len).ok_or(MemError::InvalidArgument)?;
        let mut cursor = address;
        while cursor < end {
            let mut info = MemoryBasicInformation {
                base_address: core::ptr::null_mut(),
                allocation_base: core::ptr::null_mut(),
                allocation_protect: 0,
                partition_id: 0,
                region_size: 0,
                state: 0,
                protect: 0,
                region_type: 0,
            };
            // SAFETY: `info` is a valid, writable structure, and its size is passed
            // exactly. `cursor` is a query address only and is never dereferenced.
            let written = unsafe {
                VirtualQuery(
                    cursor as *const c_void,
                    &mut info,
                    core::mem::size_of::<MemoryBasicInformation>(),
                )
            };
            if written == 0 {
                // SAFETY: GetLastError has no preconditions.
                return Err(MemError::QueryFailed(unsafe { GetLastError() }));
            }
            let region = RegionInfo {
                state: info.state,
                region_type: info.region_type,
                base: info.base_address as usize,
                size: info.region_size,
            };
            cursor = image_region_step(region, cursor)?;
        }
        Ok(())
    }

    /// # Safety
    /// Same as [`super::write_code`].
    pub(super) unsafe fn write(address: usize, bytes: &[u8]) -> Result<(), MemError> {
        let len = bytes.len();
        // Refuse heap, stack, free and reserved memory before changing protection.
        check_committed_image(address, len)?;
        let mut old: u32 = 0;
        // SAFETY: `address` and `len` describe the caller's range. `old` is a
        // valid, writable u32 that lives for the whole call.
        let ok = unsafe {
            VirtualProtect(
                address as *mut c_void,
                len,
                PAGE_EXECUTE_READWRITE,
                &mut old,
            )
        };
        if ok == 0 {
            // SAFETY: GetLastError has no preconditions.
            return Err(MemError::ProtectFailed(unsafe { GetLastError() }));
        }

        // SAFETY: the range was made writable above. The caller guarantees it
        // is mapped, owned by this process, and not accessed concurrently.
        // `bytes` is a valid slice that does not overlap the target, because
        // it is a Rust-owned buffer and the caller guarantees the target is
        // not Rust-owned.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, len);
        }

        let mut unused: u32 = 0;
        // SAFETY: the same range is restored to the `old` protection returned
        // by the successful VirtualProtect call above. `unused` is a valid,
        // writable u32 that lives for the whole call.
        let restored = unsafe { VirtualProtect(address as *mut c_void, len, old, &mut unused) };

        // SAFETY: the current process handle is a pseudo-handle and needs no
        // cleanup. The flush covers the range just written.
        unsafe {
            FlushInstructionCache(GetCurrentProcess(), address as *const c_void, len);
        }

        if restored == 0 {
            // SAFETY: GetLastError has no preconditions.
            return Err(MemError::RestoreFailed(unsafe { GetLastError() }));
        }
        Ok(())
    }
}

// The tests never call `write_code` on a real address. Argument rejection is
// checked with a null address and an empty slice, which return before any
// memory access.
#[cfg(test)]
mod tests {
    use super::*;

    /// F12: only committed `MEM_IMAGE` regions that contain the cursor are accepted,
    /// and the cursor always moves forward.
    #[test]
    fn image_region_check_accepts_only_committed_image() {
        const MEM_COMMIT: u32 = 0x1000;
        const MEM_IMAGE: u32 = 0x0100_0000;
        const MEM_PRIVATE: u32 = 0x0002_0000;
        const MEM_FREE: u32 = 0x10000;
        let image = |state, region_type| RegionInfo { state, region_type, base: 0x1000, size: 0x2000 };

        // Committed image region containing the cursor: next address is region end.
        assert_eq!(image_region_step(image(MEM_COMMIT, MEM_IMAGE), 0x1800), Ok(0x3000));
        // Heap, stack, free and reserved memory are refused.
        assert_eq!(
            image_region_step(image(MEM_COMMIT, MEM_PRIVATE), 0x1800),
            Err(MemError::NotCommittedImage)
        );
        assert_eq!(
            image_region_step(image(MEM_FREE, MEM_IMAGE), 0x1800),
            Err(MemError::NotCommittedImage)
        );
        assert_eq!(
            image_region_step(image(0x2000, MEM_IMAGE), 0x1800),
            Err(MemError::NotCommittedImage)
        );
        // A region that does not contain the cursor is refused.
        assert_eq!(
            image_region_step(image(MEM_COMMIT, MEM_IMAGE), 0x0800),
            Err(MemError::NotCommittedImage)
        );
        assert_eq!(
            image_region_step(image(MEM_COMMIT, MEM_IMAGE), 0x3000),
            Err(MemError::NotCommittedImage)
        );
        // A region whose end overflows is refused rather than wrapping.
        let wrapping = RegionInfo { state: MEM_COMMIT, region_type: MEM_IMAGE, base: usize::MAX - 1, size: 0x10 };
        assert_eq!(image_region_step(wrapping, usize::MAX - 1), Err(MemError::NotCommittedImage));
    }

    #[test]
    fn new_error_variants_display() {
        assert!(MemError::QueryFailed(5).to_string().contains("error 5"));
        assert!(MemError::NotCommittedImage.to_string().contains("committed image"));
    }

    #[test]
    fn invalid_arguments_are_rejected() {
        // SAFETY: both calls return InvalidArgument before touching memory.
        assert_eq!(unsafe { write_code(0, &[0x90]) }, Err(MemError::InvalidArgument));
        // SAFETY: as above; the empty write returns before touching memory.
        assert_eq!(unsafe { write_code(0x1000, &[]) }, Err(MemError::InvalidArgument));
    }
}
