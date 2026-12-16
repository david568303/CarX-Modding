//! SHA-256 through Windows CNG (`bcrypt.dll`), the implementation .NET's
//! `SHA256` used on Windows, for the bootstrap's file hashes
//! (`carx_il2cpp::sha256::set_accelerator`).
//!
//! `bcrypt.dll` is loaded from the system directory on first use and its
//! functions are looked up with `GetProcAddress`, so the loader's import
//! table does not change. When it is unavailable the portable SHA-256 is
//! used; the digests are identical.

use core::ffi::c_void;
use std::sync::OnceLock;

use carx_il2cpp::sha256::Hasher;

use super::win;

type Handle = *mut c_void;
type OpenFn = unsafe extern "system" fn(*mut Handle, *const u16, *const u16, u32) -> i32;
type CreateFn = unsafe extern "system" fn(Handle, *mut Handle, *mut u8, u32, *mut u8, u32, u32) -> i32;
type HashDataFn = unsafe extern "system" fn(Handle, *const u8, u32, u32) -> i32;
type FinishFn = unsafe extern "system" fn(Handle, *mut u8, u32, u32) -> i32;
type DestroyFn = unsafe extern "system" fn(Handle) -> i32;

/// The SHA-256 provider and the functions used with it.
struct Cng {
    algorithm: usize,
    create: CreateFn,
    hash_data: HashDataFn,
    finish: FinishFn,
    destroy: DestroyFn,
}

static CNG: OnceLock<Option<Cng>> = OnceLock::new();

fn cng() -> Option<&'static Cng> {
    CNG.get_or_init(|| {
        let dir = win::system_dir()?;
        let module = win::load_library(&format!("{dir}\\bcrypt.dll"))?;
        let f = |name: &str| win::proc_address(module, name);
        let (open, create, hash_data, finish, destroy) = (
            f("BCryptOpenAlgorithmProvider")?,
            f("BCryptCreateHash")?,
            f("BCryptHashData")?,
            f("BCryptFinishHash")?,
            f("BCryptDestroyHash")?,
        );
        // SAFETY: the addresses are bcrypt.dll's exports with these signatures.
        let (open, create, hash_data, finish, destroy) = unsafe {
            (
                core::mem::transmute::<usize, OpenFn>(open),
                core::mem::transmute::<usize, CreateFn>(create),
                core::mem::transmute::<usize, HashDataFn>(hash_data),
                core::mem::transmute::<usize, FinishFn>(finish),
                core::mem::transmute::<usize, DestroyFn>(destroy),
            )
        };
        let mut algorithm: Handle = core::ptr::null_mut();
        let name = win::wide("SHA256");
        // SAFETY: valid out-pointer and NUL-terminated algorithm id; the
        // provider stays open for the process lifetime.
        if unsafe { open(&mut algorithm, name.as_ptr(), core::ptr::null(), 0) } != 0 || algorithm.is_null() {
            return None;
        }
        Some(Cng { algorithm: algorithm as usize, create, hash_data, finish, destroy })
    })
    .as_ref()
}

/// One CNG hash object (`BCryptCreateHash` with a provider-allocated object).
struct CngHash {
    cng: &'static Cng,
    handle: Handle,
}

// SAFETY: a CNG hash handle may be used from any thread, one at a time.
unsafe impl Send for CngHash {}

impl Hasher for CngHash {
    fn update(&mut self, data: &[u8]) {
        for chunk in data.chunks(u32::MAX as usize) {
            // SAFETY: `handle` is a live hash object and `chunk` is readable.
            let status = unsafe { (self.cng.hash_data)(self.handle, chunk.as_ptr(), chunk.len() as u32, 0) };
            // Only invalid arguments make it fail, and these are valid.
            debug_assert_eq!(status, 0);
        }
    }

    fn finish(self: Box<Self>) -> [u8; 32] {
        let mut out = [0u8; 32];
        // SAFETY: `out` holds the 32-byte SHA-256 result.
        let status = unsafe { (self.cng.finish)(self.handle, out.as_mut_ptr(), 32, 0) };
        debug_assert_eq!(status, 0);
        out
    }
}

impl Drop for CngHash {
    fn drop(&mut self) {
        // SAFETY: `handle` came from BCryptCreateHash and is destroyed once.
        unsafe { (self.cng.destroy)(self.handle) };
    }
}

/// The accelerator: a CNG SHA-256 hash object, or `None` without CNG.
pub fn hasher() -> Option<Box<dyn Hasher>> {
    let cng = cng()?;
    let mut handle: Handle = core::ptr::null_mut();
    // SAFETY: valid out-pointer; a null object buffer lets CNG allocate it
    // (Windows 7 and later); no secret.
    let status =
        unsafe { (cng.create)(cng.algorithm as Handle, &mut handle, core::ptr::null_mut(), 0, core::ptr::null_mut(), 0, 0) };
    if status != 0 || handle.is_null() {
        return None;
    }
    Some(Box::new(CngHash { cng, handle }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use carx_il2cpp::sha256::portable_digest;

    #[test]
    fn cng_digests_equal_the_portable_ones() {
        let data: Vec<u8> = (0..3_000_017u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        for len in [0usize, 1, 55, 56, 64, 1000, data.len()] {
            let mut h = hasher().expect("CNG SHA-256");
            for chunk in data[..len].chunks(65_537) {
                h.update(chunk);
            }
            assert_eq!(h.finish(), portable_digest(&data[..len]), "length {len}");
        }
    }
}
