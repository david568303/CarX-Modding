//! Win32 layer of the loader. Windows only.
//!
//! This is the only module that contains `unsafe`. It holds:
//!
//! * `win`: the `kernel32`/`user32`/`shell32` imports and wrappers.
//! * `proxy`: `load_proxy` (`src/windows/proxy/proxy.h`) and the table of
//!   original export addresses.
//! * `proxy_exports`: 87 naked tail-jump stubs generated from `proxylist.txt`.
//! * `entry`: `DllMain` = `DllEntry` in `src/windows/entrypoint.c`.
//! * `inject`: `inject()`; `hooks`: the IAT detours of `entrypoint.c`.
//! * `iat`: `iat_hook` (`src/windows/hook.h`); `coreclr_iat`: the CoreCLR
//!   `GetProcAddress` hook of `il2cpp_doorstop_bootstrap`.
//! * `il2cpp`: `init_il2cpp`, `il2cpp_doorstop_bootstrap`, and the export
//!   resolver of `il2cpp_resolver.c`; `mono`: the Mono runtime path of
//!   `bootstrap.c`.
//! * `boot_platform`: the Windows services of the managed bootstrap port
//!   (`managed_boot`), run from `il2cpp_doorstop_bootstrap`.
//! * `clog`: the `VERBOSE` file logger (`verbose` feature).
//! * `api_map`, `sysapi`: native API map preparation and system services.
//!
//! Exports are listed in `dll.def`, which `build.rs` passes to the linker.

mod api_map;
mod boot_platform;
pub(crate) mod clog;
// The pure import walkers in `iat`/`coreclr_iat` serve `tests/` and planning.
#[allow(dead_code)]
mod coreclr_iat;
mod entry;
mod hooks;
#[allow(dead_code)]
mod iat;
mod il2cpp;
mod inject;
mod mono;
mod native_image;
mod proxy;
mod proxy_exports;
pub(crate) mod sysapi;
mod win;
pub(crate) mod winconfig;

use crate::log::Level;

/// Internal diagnostic sink kept for the modules that report through it
/// (`api_map`). The C loader has no such messages, so nothing is written in
/// any build; the `VERBOSE` log holds exactly the C `LOG` lines (`clog`).
pub(crate) fn trace(_level: Level, _msg: &str) {}
