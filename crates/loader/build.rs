//! Passes the export list and the version resource to the linker for the
//! Windows DLL.
//!
//! `src/ffi/dll.def` names the 87 proxied exports (generated from
//! `proxylist.txt`). Rust's cdylib does not export `global_asm!` symbols by
//! itself, so the `.def` is required.
//!
//! `src/version_resource.rs` builds the `VS_VERSIONINFO` the C build gets from
//! `info.rc.in` and `rc.exe`; it is written to `OUT_DIR` as a `.res` file,
//! which `link.exe` accepts as an input. Only the `msvc` and `gnu` Windows
//! targets are handled (the `.res` only for `msvc`; mingw `ld` needs a COFF
//! object from `windres` instead). Other targets get no link arg.

#[path = "src/version_resource.rs"]
#[allow(dead_code)]
mod version_resource;

fn main() {
    println!("cargo:rerun-if-changed=src/ffi/dll.def");
    println!("cargo:rerun-if-changed=src/version_resource.rs");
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
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
        let res = out.join("winhttp-version.res");
        std::fs::write(&res, version_resource::res_file()).expect("write the version resource");
        println!("cargo:rustc-cdylib-link-arg={}", res.display());
    } else {
        // mingw ld takes a .def as an input file, as xmake does for mingw.
        println!("cargo:rustc-cdylib-link-arg=-Wl,{}", def.display());
    }
}
