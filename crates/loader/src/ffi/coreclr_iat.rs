//! CoreCLR IAT hook: the `kernel32!GetProcAddress` redirect that the C
//! Doorstop installs in `il2cpp_doorstop_bootstrap` (`src/bootstrap.c`).
//!
//! C call site (bootstrap.c, after `dlopen` of coreclr, before
//! `load_coreclr_funcs`):
//!
//! ```c
//! if (iat_hook(coreclr_module, "kernel32.dll", &GetProcAddress,
//!              &doorstop_get_proc_address)) { LOG(...installed...); }
//! ```
//!
//! Two layers, as in `iat.rs`:
//!
//! * Pure functions over the bytes of the coreclr image (index == RVA). They
//!   decide which import names are hooked, and find the IAT slot to write.
//!   They are tested on synthetic PE slices by `tests/coreclr_iat.rs`.
//! * `install` (Windows only). It reads the live image, finds the slot, and
//!   writes it with `iat::write_slot`.
//!
//! `doorstop_get_proc_address` is the detour from `windows/il2cpp_resolver.c`.
//! Only its forwarding part is ported here: `get_proc_address_detour` calls the
//! loader's own kernel32 `GetProcAddress`. The native-binding fallback of the C
//! detour is not ported (see `il2cpp.rs`), so this hook changes no lookup
//! result. It is called by `inject::install` once coreclr is loaded.
//!
//! Mirrored from the C:
//!
//! * `iat_hook` (windows/hook.h). The slot is found by the address currently
//!   stored in the IAT. That is `iat::find_slot_by_value`, which runs only
//!   over descriptors whose DLL name matches case-insensitively (`lstrcmpiA`).
//!   The first match wins. Scanning stops at a zero thunk.
//! * The single hook in `il2cpp_doorstop_bootstrap`: `kernel32.dll`,
//!   `GetProcAddress`. That is `HOOKED_IMPORTS`.
//!
//! Known difference: the C loop ends at a descriptor whose `Characteristics`
//! is zero. `iat::imports` ends at an all-zero descriptor. For a well-formed
//! import directory these are the same.

#[cfg(windows)]
use core::ffi::c_void;
#[cfg(windows)]
use core::sync::atomic::{AtomicUsize, Ordering};

use super::iat::{find_import_slot, find_slot_by_value, IatError};
#[cfg(windows)]
use super::{iat, win};

/// The DLL whose `GetProcAddress` is redirected. C: `"kernel32.dll"`.
pub const KERNEL32_DLL: &str = "kernel32.dll";
/// The export that is redirected. C: `&GetProcAddress`.
pub const GET_PROC_ADDRESS: &str = "GetProcAddress";

/// Every `(dll, function)` import that the C bootstrap hooks in coreclr.dll.
/// C: the single `iat_hook` call in `il2cpp_doorstop_bootstrap`.
pub const HOOKED_IMPORTS: [(&str, &str); 1] = [(KERNEL32_DLL, GET_PROC_ADDRESS)];

/// True if `dll!func` is one of the imports the C bootstrap hooks. The DLL
/// name is compared ASCII case-insensitively, as `lstrcmpiA` does. The
/// function name is compared exactly.
pub fn is_hooked_import(dll: &str, func: &str) -> bool {
    HOOKED_IMPORTS.iter().any(|(d, f)| d.eq_ignore_ascii_case(dll) && *f == func)
}

/// The entries of `HOOKED_IMPORTS` that `img` imports by name. An entry that
/// the image does not import is left out, and is not an error. Only a
/// truncated or malformed image is an error.
pub fn hooked_names_in(img: &[u8]) -> Result<Vec<(&'static str, &'static str)>, IatError> {
    let mut out = Vec::new();
    for &(dll, func) in HOOKED_IMPORTS.iter() {
        match find_import_slot(img, dll, func) {
            Ok(_) => out.push((dll, func)),
            Err(IatError::ModuleNotImported(_)) | Err(IatError::FunctionNotImported { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// RVA of the IAT slot in `img` (the coreclr image) that the C `iat_hook`
/// would overwrite. `original` is the address of `kernel32!GetProcAddress` in
/// this process. The slot is the first `kernel32.dll` thunk whose current
/// value equals `original`.
///
/// Returns `FunctionNotImported` if no such slot exists. That is the C
/// `return FALSE` path.
pub fn plan_hook_slot(img: &[u8], original: u64) -> Result<u32, IatError> {
    find_slot_by_value(img, KERNEL32_DLL, original).map_err(|e| match e {
        IatError::ModuleNotImported(_) | IatError::FunctionNotImported { .. } => {
            IatError::FunctionNotImported {
                dll: KERNEL32_DLL.to_string(),
                func: GET_PROC_ADDRESS.to_string(),
            }
        }
        other => other,
    })
}

/// The loader's own kernel32 `GetProcAddress`, read by the detour. It is the
/// address the hook plan resolved, not the IAT slot value, so the detour can
/// never call itself through a patched slot (review M7). Zero until `install`.
#[cfg(windows)]
static KERNEL32_GET_PROC_ADDRESS: AtomicUsize = AtomicUsize::new(0);

/// `GetProcAddress` signature.
#[cfg(windows)]
type GetProcAddressFn = unsafe extern "system" fn(*mut c_void, *const u8) -> *mut c_void;

/// Replacement for `GetProcAddress` in coreclr.dll. It forwards every call to
/// the loader's kernel32 export recorded by `install`. The native-binding
/// fallback of `doorstop_get_proc_address` is not ported, so the result is
/// always the one kernel32 gives.
///
/// # Safety
/// Called through coreclr's IAT with the arguments of `GetProcAddress`.
#[cfg(windows)]
pub unsafe extern "system" fn get_proc_address_detour(module: *mut c_void, name: *const u8) -> *mut c_void {
    let orig = KERNEL32_GET_PROC_ADDRESS.load(Ordering::Acquire);
    if orig == 0 {
        // Not installed yet. Only reachable if the slot was written without
        // `install`, so fail closed with a null address.
        return core::ptr::null_mut();
    }
    // SAFETY: `orig` is the kernel32 `GetProcAddress` address read by `install`
    // from the loader's own kernel32 handle. The transmute is between a fn
    // pointer and usize of the same size.
    let f = unsafe { core::mem::transmute::<usize, GetProcAddressFn>(orig) };
    // SAFETY: the arguments are forwarded unchanged from the caller.
    unsafe { f(module, name) }
}

/// The detour to write for `dll!func`, or `None` if the plan does not hook it.
/// The only planned import is `kernel32!GetProcAddress`, which maps to
/// `get_proc_address_detour`.
#[cfg(windows)]
pub fn detour_for(dll: &str, func: &str) -> Option<usize> {
    is_hooked_import(dll, func).then_some(get_proc_address_detour as *const () as usize)
}

/// Installs the GetProcAddress redirect in the coreclr module at `coreclr`,
/// as the C `iat_hook` does. Returns the slot and its previous value, so the
/// caller can roll the write back (the same record `inject` keeps for the
/// kernel32 hooks).
///
/// The detour is `get_proc_address_detour`. The original address is read from
/// this process's kernel32 through `proc_address_in_loader`, which is the
/// address the C `&GetProcAddress` refers to. It is stored inside `verify`,
/// before the slot is overwritten, so the detour never runs before its original
/// is recorded. If the write fails the slot is not patched, so the recorded
/// original is harmless.
///
/// SAFETY (caller): `coreclr` is a live module handle (not null), and it stays
/// loaded while this runs. DllMain holds the loader lock, so no other thread
/// loads or unloads it.
#[cfg(windows)]
pub unsafe fn install(coreclr: *mut c_void) -> Result<iat::Written, IatError> {
    if coreclr.is_null() {
        return Err(IatError::Truncated);
    }
    let detour = detour_for(KERNEL32_DLL, GET_PROC_ADDRESS).ok_or_else(|| IatError::FunctionNotImported {
        dll: KERNEL32_DLL.to_string(),
        func: GET_PROC_ADDRESS.to_string(),
    })?;
    // The C code takes the address of its own `GetProcAddress` import. That is
    // the kernel32 export, which the loader's kernel32 handle gives us.
    let original = win::proc_address_in_loader(KERNEL32_DLL, GET_PROC_ADDRESS).ok_or_else(|| {
        IatError::FunctionNotImported {
            dll: KERNEL32_DLL.to_string(),
            func: GET_PROC_ADDRESS.to_string(),
        }
    })?;
    // SAFETY: `coreclr` is non-null and live (caller contract), so
    // `module_image` reads a valid PE header and returns the mapped sections.
    let img = unsafe { iat::module_image(coreclr as *const u8)? };
    if !hooked_names_in(&img)?.contains(&(KERNEL32_DLL, GET_PROC_ADDRESS)) {
        return Err(IatError::FunctionNotImported {
            dll: KERNEL32_DLL.to_string(),
            func: GET_PROC_ADDRESS.to_string(),
        });
    }
    let slot = plan_hook_slot(&img, original as u64)?;
    let verify = move |prev: usize| -> Result<(), IatError> {
        if iat::is_self_hook(prev, detour) {
            return Err(IatError::AlreadyHooked);
        }
        iat::check_previous(prev, Some(original as u64))?;
        KERNEL32_GET_PROC_ADDRESS.store(original, Ordering::Release);
        Ok(())
    };
    // SAFETY: `slot` was computed from this module's image just above, so it
    // is inside the mapping. The module is live (caller contract). `verify`
    // runs before the write, rejects a slot that already holds the detour or
    // does not hold the expected original, and stores the original before the
    // slot is overwritten.
    let previous = unsafe { iat::write_slot(coreclr as *mut u8, slot, detour, verify)? };
    Ok(iat::Written { slot_rva: slot, previous })
}
