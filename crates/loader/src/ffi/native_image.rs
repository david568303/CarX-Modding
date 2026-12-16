//! The live mapped module as a `discovery::image::ImageView`: the
//! `VirtualQuery` checks of `native_image_open`, reads at `base + rva`, and
//! `GetProcAddress(base, name)`.

use core::ffi::c_void;

use crate::discovery::image::ImageView;

use super::win::Module;

/// `MEMORY_BASIC_INFORMATION` (64-bit layout).
#[repr(C)]
struct MemoryBasicInformation {
    base_address: *mut c_void,
    allocation_base: *mut c_void,
    allocation_protect: u32,
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

const MEM_COMMIT: u32 = 0x1000;
const MEM_IMAGE: u32 = 0x0100_0000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualQuery(address: *const c_void, buffer: *mut MemoryBasicInformation, length: usize) -> usize;
    fn GetProcAddress(module: Module, name: *const u8) -> *mut c_void;
}

/// A module that stays loaded for the lifetime of the value (the caller holds
/// a reference taken with `GetModuleHandleExW`).
pub struct LiveImage {
    module: Module,
}

impl LiveImage {
    /// # Safety
    /// `module` must be null or the base of a loaded module that stays loaded
    /// while the value is used.
    pub unsafe fn new(module: Module) -> LiveImage {
        LiveImage { module }
    }
}

impl ImageView for LiveImage {
    fn base(&self) -> usize {
        self.module as usize
    }

    fn header_region(&self) -> Option<usize> {
        if self.module.is_null() {
            return None;
        }
        let mut region = core::mem::MaybeUninit::<MemoryBasicInformation>::zeroed();
        let size = core::mem::size_of::<MemoryBasicInformation>();
        // SAFETY: `region` is a writable buffer of exactly `size` bytes.
        // VirtualQuery only inspects the address space at `module`.
        let n = unsafe { VirtualQuery(self.module.cast_const(), region.as_mut_ptr(), size) };
        if n != size {
            return None;
        }
        // SAFETY: VirtualQuery filled all `size` bytes (it returned `size`),
        // and the struct was zero-initialised before.
        let region = unsafe { region.assume_init() };
        if region.allocation_base != self.module || region.kind != MEM_IMAGE || region.state != MEM_COMMIT {
            return None;
        }
        Some(region.region_size)
    }

    fn bytes(&self, rva: u32, len: usize) -> &[u8] {
        // SAFETY: `NativeImage` asks only for spans the C code reads: the DOS
        // and NT headers and the section table inside the first committed
        // image region (checked against `header_region`), or ranges that
        // `native_range` approved, which lie inside SizeOfImage and inside a
        // section mapped readable (IMAGE_SCN_MEM_READ, not discardable). The
        // module stays loaded while `self` is used (constructor contract).
        unsafe { core::slice::from_raw_parts((self.module as *const u8).add(rva as usize), len) }
    }

    fn proc_address(&self, name: &[u8]) -> usize {
        let mut z = name.to_vec();
        z.push(0);
        // SAFETY: `z` is NUL-terminated and outlives the call; `module` is a
        // loaded module handle.
        unsafe { GetProcAddress(self.module, z.as_ptr()) as usize }
    }
}
