//! Native loader: a Rust port of the Doorstop fork used by CarX (see
//! `README.md` in this crate for the feature list and the open items).
//!
//! The crate is a Windows x64 `cdylib` named `winhttp.dll`. It is a proxy: it
//! forwards every export of the real `winhttp.dll` and then runs the Doorstop
//! startup sequence from `DllMain`.
//!
//! Layout:
//!
//! * The pure, platform-independent modules are [`winpath`], [`ini`],
//!   [`config`], [`cmdline`], [`boot_config`], [`bootstrap`], [`apimap`] and
//!   [`discovery`]. They contain no `unsafe` and are tested on any host.
//! * [`ffi`] is the Win32 layer (Windows only). It holds the only `unsafe`
//!   code in the crate. It loads the original DLL, forwards the 87 exports
//!   with naked stubs, and runs `DllMain`.
//!
//! `unsafe` is denied crate-wide. It is allowed only in `ffi`.

#![deny(unsafe_code)]

pub mod alias;
pub mod apimap;
pub mod bootstrap;
pub mod boot_config;
pub mod clrmeta;
pub mod cmdline;
pub mod config;
pub mod discovery;
pub mod dotnet;
pub mod ini;
pub mod log;
pub mod managed_boot;
pub mod metadata;
pub mod metadata_config;
pub mod netfs;
pub mod unity_libs;
pub mod version_resource;
pub mod winpath;
pub mod zipread;

mod proxy_names;

#[cfg(windows)]
#[allow(unsafe_code)]
pub mod ffi;

pub use apimap::{ApiMap, Binding, MapError};
pub use config::Config;
pub use proxy_names::{PROXY_COUNT, PROXY_NAMES};
