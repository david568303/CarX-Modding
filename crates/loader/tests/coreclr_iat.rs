//! Offline tests for `ffi/coreclr_iat.rs`, the CoreCLR GetProcAddress hook.
//!
//! `ffi` is `cfg(windows)`, so the two files are compiled here by `#[path]`
//! as sibling modules of this crate root. `coreclr_iat` reaches the walker as
//! `super::iat`, which resolves to the `iat` module below. Images are synthetic
//! PE32+ byte slices. No game binary or metadata is read.
//!
//! On a Windows target this file also compiles `install` and `win`, so
//! `cargo check --tests --target x86_64-pc-windows-gnu` type-checks the
//! Windows-only wrapper.

#[path = "../src/ffi/iat.rs"]
#[allow(dead_code)]
mod iat;

#[path = "../src/ffi/coreclr_iat.rs"]
#[allow(dead_code)]
mod coreclr_iat;

#[cfg(windows)]
#[path = "../src/ffi/win.rs"]
#[allow(dead_code)]
mod win;

use coreclr_iat::{hooked_names_in, is_hooked_import, plan_hook_slot, HOOKED_IMPORTS};
use iat::IatError;

const IMPORT_RVA: u32 = 0x2000;
const SIZE: usize = 0x4000;

struct Image {
    b: Vec<u8>,
}

impl Image {
    fn new() -> Self {
        let mut img = Image { b: vec![0u8; SIZE] };
        img.put16(0, 0x5A4D);
        img.put32(0x3C, 0x80);
        img.put32(0x80, 0x0000_4550);
        img.put16(0x84, 0x8664);
        img.put16(0x86, 1);
        img.put16(0x94, 240);
        img.put16(0x98, 0x020B);
        img.put32(0x98 + 56, SIZE as u32);
        img.put32(0x98 + 108, 16);
        img.put32(0x98 + 112 + 8, IMPORT_RVA);
        img.put32(0x98 + 112 + 12, 0x200);
        img
    }
    fn put16(&mut self, rva: usize, v: u16) {
        self.b[rva..rva + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(&mut self, rva: usize, v: u32) {
        self.b[rva..rva + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(&mut self, rva: usize, v: u64) {
        self.b[rva..rva + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put_str(&mut self, rva: usize, s: &str) {
        self.b[rva..rva + s.len()].copy_from_slice(s.as_bytes());
        self.b[rva + s.len()] = 0;
    }
    fn descriptor(&mut self, i: usize, ilt: u32, name: u32, iat: u32) {
        let d = IMPORT_RVA as usize + i * 20;
        self.put32(d, ilt);
        self.put32(d + 12, name);
        self.put32(d + 16, iat);
    }
}

const K32_ILT: u32 = 0x2400;
const K32_IAT: u32 = 0x2600;
const USER_ILT: u32 = 0x2420;
const USER_IAT: u32 = 0x2620;

/// coreclr-like image: kernel32 first, then USER32.
/// kernel32 IAT: [GetProcAddress, CreateFileW, 0]. USER32 IAT: [MessageBoxW, 0].
/// `GetProcAddress` IAT value is `gpa_value`, so tests can match it by value.
fn coreclr_image(gpa_value: u64) -> Image {
    let mut img = Image::new();
    img.descriptor(0, K32_ILT, 0x2500, K32_IAT);
    img.descriptor(1, USER_ILT, 0x2530, USER_IAT);
    img.put_str(0x2500, "kernel32.dll");
    img.put_str(0x2530, "USER32.dll");

    img.put64(0x2400, 0x2700);
    img.put64(0x2408, 0x2710);
    img.put64(0x2410, 0);
    img.put16(0x2700, 0);
    img.put_str(0x2702, "GetProcAddress");
    img.put16(0x2710, 0);
    img.put_str(0x2712, "CreateFileW");
    img.put64(K32_IAT as usize, gpa_value);
    img.put64(K32_IAT as usize + 8, 0x7FF0_0002_0000);
    img.put64(K32_IAT as usize + 16, 0);

    img.put64(0x2420, 0x2720);
    img.put64(0x2428, 0);
    img.put16(0x2720, 0);
    img.put_str(0x2722, "MessageBoxW");
    img.put64(USER_IAT as usize, 0x7FF0_0100_0000);
    img.put64(USER_IAT as usize + 8, 0);
    img
}

const GPA: u64 = 0x7FF8_1234_0000;

#[test]
fn hooked_list_is_exactly_kernel32_getprocaddress() {
    // C: the one iat_hook call in il2cpp_doorstop_bootstrap.
    assert_eq!(HOOKED_IMPORTS, [("kernel32.dll", "GetProcAddress")]);
}

#[test]
fn is_hooked_import_matches_dll_case_insensitively_and_name_exactly() {
    assert!(is_hooked_import("kernel32.dll", "GetProcAddress"));
    assert!(is_hooked_import("KERNEL32.DLL", "GetProcAddress"));
    assert!(is_hooked_import("Kernel32.Dll", "GetProcAddress"));
    assert!(!is_hooked_import("kernel32.dll", "getprocaddress"));
    assert!(!is_hooked_import("kernel32.dll", "GetProcAddressA"));
    assert!(!is_hooked_import("kernel32.dll", "LoadLibraryW"));
    assert!(!is_hooked_import("USER32.dll", "GetProcAddress"));
    assert!(!is_hooked_import("kernelbase.dll", "GetProcAddress"));
}

#[test]
fn hooked_names_lists_only_imports_the_image_has() {
    let img = coreclr_image(GPA);
    assert_eq!(
        hooked_names_in(&img.b).unwrap(),
        vec![("kernel32.dll", "GetProcAddress")]
    );
}

#[test]
fn hooked_names_is_empty_without_kernel32_getprocaddress() {
    // An image that imports USER32 only.
    let mut img = Image::new();
    img.descriptor(0, USER_ILT, 0x2530, USER_IAT);
    img.put_str(0x2530, "USER32.dll");
    img.put64(0x2420, 0x2720);
    img.put64(0x2428, 0);
    img.put16(0x2720, 0);
    img.put_str(0x2722, "MessageBoxW");
    img.put64(USER_IAT as usize, 0x7FF0_0100_0000);
    img.put64(USER_IAT as usize + 8, 0);
    assert_eq!(hooked_names_in(&img.b).unwrap(), Vec::new());
}

#[test]
fn hooked_names_is_empty_for_a_pe_with_no_import_directory() {
    let mut img = Image::new();
    img.put32(0x98 + 112 + 8, 0);
    assert_eq!(hooked_names_in(&img.b).unwrap(), Vec::new());
}

#[test]
fn hooked_names_rejects_a_non_pe_image() {
    let img = vec![0u8; 0x100];
    assert_eq!(hooked_names_in(&img), Err(IatError::NotPe64));
}

#[test]
fn plan_finds_the_slot_holding_the_original_getprocaddress() {
    let img = coreclr_image(GPA);
    // The C iat_hook returns the thunk address, here as an RVA.
    assert_eq!(plan_hook_slot(&img.b, GPA), Ok(K32_IAT));
}

#[test]
fn plan_ignores_a_matching_value_in_another_dll() {
    // USER32 holds the value, kernel32 does not.
    let mut img = coreclr_image(0x1111);
    img.put64(USER_IAT as usize, GPA);
    assert!(matches!(
        plan_hook_slot(&img.b, GPA),
        Err(IatError::FunctionNotImported { .. })
    ));
}

#[test]
fn plan_stops_at_the_first_zero_thunk_like_the_c_loop() {
    // C: `for (; *thunk; thunk++)`. A value after a zero thunk is not reached.
    let mut img = coreclr_image(0x1111);
    img.put64(K32_IAT as usize, 0);
    img.put64(K32_IAT as usize + 8, 0);
    img.put64(K32_IAT as usize + 16, GPA);
    assert!(matches!(
        plan_hook_slot(&img.b, GPA),
        Err(IatError::FunctionNotImported { .. })
    ));
}

#[test]
fn plan_takes_the_first_matching_thunk() {
    let mut img = coreclr_image(GPA);
    img.put64(K32_IAT as usize + 8, GPA);
    assert_eq!(plan_hook_slot(&img.b, GPA), Ok(K32_IAT));
}

#[test]
fn plan_fails_when_kernel32_is_absent() {
    let mut img = Image::new();
    img.descriptor(0, USER_ILT, 0x2530, USER_IAT);
    img.put_str(0x2530, "USER32.dll");
    img.put64(USER_IAT as usize, GPA);
    img.put64(USER_IAT as usize + 8, 0);
    assert_eq!(
        plan_hook_slot(&img.b, GPA),
        Err(IatError::FunctionNotImported {
            dll: "kernel32.dll".to_string(),
            func: "GetProcAddress".to_string(),
        })
    );
}

#[test]
fn plan_fails_on_a_truncated_image() {
    let img = coreclr_image(GPA);
    assert!(plan_hook_slot(&img.b[..0x100], GPA).is_err());
}
