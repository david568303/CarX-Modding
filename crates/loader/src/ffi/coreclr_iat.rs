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
//! It lives in `il2cpp.rs` (next to the native API binding it reads) and is
//! passed to `install`, which `il2cpp::bootstrap_coreclr` calls right after
//! loading coreclr, as C does.
//!
//! Mirrored from the C:
//!
//! * `iat_hook` (windows/hook.h): `iat::iat_hook` over the live image. The
//!   slot is found by the address currently stored in the IAT, only in
//!   descriptors whose DLL name matches with `lstrcmpiA`. The first match
//!   wins. `plan_hook_slot` is the same rule over an image copy, for tests.
//! * The single hook in `il2cpp_doorstop_bootstrap`: `kernel32.dll`,
//!   `GetProcAddress`. That is `HOOKED_IMPORTS`.

#[cfg(windows)]
use core::ffi::c_void;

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

/// `iat_hook(coreclr_module, "kernel32.dll", &GetProcAddress, detour)` from
/// `il2cpp_doorstop_bootstrap`. `detour` is `doorstop_get_proc_address`
/// (`il2cpp::doorstop_get_proc_address`). Returns the C `iat_hook` result.
///
/// The original is this process's `kernel32!GetProcAddress`, the value the C
/// `&GetProcAddress` refers to; the slot holding it is found by value.
///
/// SAFETY (caller): `coreclr` is a live module handle that stays loaded.
#[cfg(windows)]
pub unsafe fn install(coreclr: *mut c_void, detour: usize) -> bool {
    let Some(original) = win::proc_address_in_loader(KERNEL32_DLL, GET_PROC_ADDRESS) else {
        return false;
    };
    // SAFETY: `coreclr` is live (caller contract); `iat_hook` reads its
    // import table and writes one slot, as the C `iat_hook` does.
    unsafe { iat::iat_hook(coreclr, c"kernel32.dll", original, detour) }
}
