//! Passes the export list to the linker for the Windows DLL.
//!
//! `src/ffi/dll.def` names the 87 proxied exports (generated from
//! `proxylist.txt`). Rust's cdylib does not export `global_asm!` symbols by
//! itself, so the `.def` is required. Only the `msvc` and `gnu` Windows
//! targets are handled. Other targets get no link arg.

fn main() {
    println!("cargo:rerun-if-changed=src/ffi/dll.def");
    println!("cargo:rerun-if-changed=build.rs");

    let target = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target != "windows" {
        return;
    }

    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let def = std::path::Path::new(&manifest).join("src/ffi/dll.def");
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if env == "msvc" {
        println!("cargo:rustc-cdylib-link-arg=/DEF:{}", def.display());
    } else {
        // mingw ld takes a .def as an input file, as xmake does for mingw.
        println!("cargo:rustc-cdylib-link-arg=-Wl,{}", def.display());
    }
}
