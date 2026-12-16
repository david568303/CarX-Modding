//! Offline tests for the pure import-walk functions in `ffi/iat.rs`.
//!
//! The `ffi` module is `cfg(windows)`, so it is compiled here by `#[path]`.
//! Images are built in memory in the layout a loader maps (index == RVA).
//! No file is read from disk. The `#[cfg(windows)]` items are excluded from
//! this host build.
//!
//! The layout is the minimum a real import directory needs:
//!
//! * DOS header with `e_lfanew`, NT signature, file header (x64), PE32+
//!   optional header with 16 data directories.
//! * Import directory with descriptors, each naming a DLL and pointing at an
//!   ILT and an IAT.
//! * ILT/IAT thunks of 8 bytes. A name entry is `IMAGE_IMPORT_BY_NAME`:
//!   a 2-byte hint and a NUL-terminated name. An ordinal entry has bit 63 set.

#[path = "../src/ffi/iat.rs"]
#[allow(dead_code)]
mod iat;

use iat::{find_import_slot, find_slot, find_slot_by_value, import_directory, imports, size_of_image, IatError};

const IMPORT_RVA: u32 = 0x2000;
const SIZE: usize = 0x4000;

/// Little builder over a byte buffer addressed by RVA.
struct Image {
    b: Vec<u8>,
}

impl Image {
    fn new() -> Self {
        let mut img = Image { b: vec![0u8; SIZE] };
        // DOS header.
        img.put16(0, 0x5A4D);
        img.put32(0x3C, 0x80);
        // NT headers at 0x80.
        img.put32(0x80, 0x0000_4550);
        img.put16(0x84, 0x8664); // Machine = AMD64
        img.put16(0x86, 1); // NumberOfSections (unused by the walker)
        img.put16(0x94, 240); // SizeOfOptionalHeader for PE32+
        // Optional header at 0x98.
        img.put16(0x98, 0x020B); // PE32+ magic
        img.put32(0x98 + 56, SIZE as u32); // SizeOfImage
        img.put32(0x98 + 108, 16); // NumberOfRvaAndSizes
        // DataDirectory[1] = import directory.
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
    /// One import descriptor at index `i`.
    fn descriptor(&mut self, i: usize, ilt: u32, name: u32, iat: u32) {
        let d = IMPORT_RVA as usize + i * 20;
        self.put32(d, ilt);
        self.put32(d + 12, name);
        self.put32(d + 16, iat);
    }
}

/// Builds the standard fixture:
///
/// * `kernel32.dll` (descriptor 0): names `GetProcAddress` at IAT index 0,
///   `CreateFileW` at index 1, and an ordinal import at index 2.
/// * `USER32.dll` (descriptor 1): `MessageBoxW` at index 0.
/// * `bound.dll` (descriptor 2): ILT RVA is 0 (bound, no name table). Its IAT
///   holds `0xABCD_0000` at index 0.
fn fixture() -> Image {
    let mut img = Image::new();
    // Descriptors: 0 and 1 are real, 2 is bound, 3 is the terminator.
    img.descriptor(0, 0x2400, 0x2500, 0x2600);
    img.descriptor(1, 0x2420, 0x2530, 0x2620);
    img.descriptor(2, 0, 0x2540, 0x2640);

    // ILT for kernel32 at 0x2400: GetProcAddress, CreateFileW, ordinal, end.
    img.put64(0x2400, 0x2700);
    img.put64(0x2408, 0x2710);
    img.put64(0x2410, (1u64 << 63) | 42);
    img.put64(0x2418, 0);
    // IAT for kernel32 at 0x2600: same initial values (loader fills them).
    img.put64(0x2600, 0x7FF0_0001_0000);
    img.put64(0x2608, 0x7FF0_0002_0000);
    img.put64(0x2610, 0x7FF0_0003_0000);
    img.put64(0x2618, 0);

    // ILT for USER32 at 0x2420: MessageBoxW, end.
    img.put64(0x2420, 0x2720);
    img.put64(0x2428, 0);
    img.put64(0x2620, 0x7FF0_0100_0000);
    img.put64(0x2628, 0);

    // Bound import: IAT only, no ILT. Entry 0 is the address of the function.
    img.put64(0x2640, 0xABCD_0000);
    img.put64(0x2648, 0);

    // Names.
    img.put_str(0x2500, "kernel32.dll");
    img.put_str(0x2530, "USER32.dll");
    img.put_str(0x2540, "bound.dll");
    img.put16(0x2700, 0);
    img.put_str(0x2702, "GetProcAddress");
    img.put16(0x2710, 0);
    img.put_str(0x2712, "CreateFileW");
    img.put16(0x2720, 0);
    img.put_str(0x2722, "MessageBoxW");
    img
}

#[test]
fn reads_size_and_import_directory() {
    let img = fixture();
    assert_eq!(size_of_image(&img.b).unwrap(), SIZE as u32);
    assert_eq!(import_directory(&img.b).unwrap(), Some((IMPORT_RVA, 0x200)));
}

#[test]
fn lists_descriptors_in_order() {
    let img = fixture();
    let mods = imports(&img.b).unwrap();
    let names: Vec<&str> = mods.iter().map(|m| m.dll.as_str()).collect();
    // C stops at the first descriptor with a zero OriginalFirstThunk, so the
    // bound descriptor (ILT 0) ends the list.
    assert_eq!(names, vec!["kernel32.dll", "USER32.dll"]);
    assert_eq!(mods[0].iat_rva, 0x2600);
}

#[test]
fn stops_at_zero_original_first_thunk_like_c() {
    let mut img = fixture();
    // Make the USER32 descriptor's ILT zero. The walk must stop before it,
    // even though it has a valid name and IAT.
    img.descriptor(1, 0, 0x2530, 0x2620);
    let names: Vec<String> = imports(&img.b).unwrap().into_iter().map(|m| m.dll).collect();
    assert_eq!(names, vec!["kernel32.dll".to_string()]);
}

#[test]
fn zero_name_rva_is_rejected() {
    let mut img = fixture();
    // A descriptor with an ILT but no name is malformed, not skipped.
    img.descriptor(1, 0x2420, 0, 0x2620);
    assert_eq!(imports(&img.b), Err(IatError::MalformedImport));
}

#[test]
fn bound_import_is_reached_by_address_fallback_only() {
    let img = fixture();
    // The bound descriptor is past the ILT-zero stop in `imports`, but the
    // address fallback still finds it, as the C value match does.
    assert_eq!(find_slot(&img.b, "bound.dll", "Anything", Some(0xABCD_0000)).unwrap(), 0x2640);
}

#[test]
fn check_previous_requires_expected_nonzero_value() {
    // Accepts only the loader's own export address.
    assert_eq!(iat::check_previous(0x7FF0_1234, Some(0x7FF0_1234)), Ok(()));
    // An import-by-name RVA (small number) is never an original.
    assert!(matches!(iat::check_previous(0x2700, Some(0x7FF0_1234)), Err(IatError::UnexpectedValue(_))));
    assert!(matches!(iat::check_previous(0, Some(0)), Err(IatError::UnexpectedValue(0))));
    assert_eq!(iat::check_previous(0x7FF0_1234, None), Err(IatError::NoExpectedAddress));
}

#[test]
fn self_hook_is_detected() {
    assert!(iat::is_self_hook(0xDEAD, 0xDEAD));
    assert!(!iat::is_self_hook(0xBEEF, 0xDEAD));
}

#[test]
fn section_layout_skips_gaps_and_bounds_sections() {
    // Header: SizeOfImage 0x4000, SizeOfHeaders 0x400, two sections:
    // .text at RVA 0x1000 size 0x800, .data at RVA 0x3000 size 0x100.
    // Gap 0x1800..0x3000 is not mapped and must not be in the spans.
    let mut img = fixture();
    img.put32(0x98 + 60, 0x400); // SizeOfHeaders
    img.put16(0x86, 2); // NumberOfSections
    img.put16(0x94, 240);
    let table = 0x98 + 240;
    img.put32(table + 8, 0x800);
    img.put32(table + 12, 0x1000);
    img.put32(table + 40 + 8, 0x100);
    img.put32(table + 40 + 12, 0x3000);
    let layout = iat::section_layout(&img.b).unwrap();
    assert_eq!(layout.size_of_image, SIZE as u32);
    let spans: Vec<(u32, u32)> = layout.spans.iter().map(|s| (s.rva, s.len)).collect();
    assert_eq!(spans, vec![(0, 0x400), (0x1000, 0x800), (0x3000, 0x100)]);
}

#[test]
fn section_past_size_of_image_is_rejected() {
    let mut img = fixture();
    img.put16(0x86, 1);
    let table = 0x98 + 240;
    img.put32(table + 8, 0x100);
    img.put32(table + 12, 0x3F01); // 0x3F01 + 0x100 > SIZE (0x4000)
    assert_eq!(iat::section_layout(&img.b), Err(IatError::Truncated));
}

#[test]
fn finds_named_import_slot_case_insensitively() {
    let img = fixture();
    assert_eq!(find_import_slot(&img.b, "KERNEL32.DLL", "GetProcAddress").unwrap(), 0x2600);
    assert_eq!(find_import_slot(&img.b, "kernel32.dll", "CreateFileW").unwrap(), 0x2608);
    assert_eq!(find_import_slot(&img.b, "user32.dll", "MessageBoxW").unwrap(), 0x2620);
}

#[test]
fn ordinal_imports_are_not_matched_by_name() {
    let img = fixture();
    // The ordinal entry at index 2 has no name, so no name matches it.
    assert!(matches!(
        find_import_slot(&img.b, "kernel32.dll", "42"),
        Err(IatError::FunctionNotImported { .. })
    ));
}

#[test]
fn missing_function_and_missing_module_are_distinct_errors() {
    let img = fixture();
    assert!(matches!(
        find_import_slot(&img.b, "kernel32.dll", "NoSuchFunction"),
        Err(IatError::FunctionNotImported { .. })
    ));
    assert_eq!(
        find_import_slot(&img.b, "ntdll.dll", "GetProcAddress"),
        Err(IatError::ModuleNotImported("ntdll.dll".into()))
    );
}

#[test]
fn bound_import_is_found_only_by_address() {
    let img = fixture();
    // No name table, so a name lookup fails.
    assert!(find_import_slot(&img.b, "bound.dll", "Anything").is_err());
    // Address match finds the slot at IAT index 0.
    assert_eq!(find_slot_by_value(&img.b, "bound.dll", 0xABCD_0000).unwrap(), 0x2640);
    // A wrong address does not match.
    assert!(find_slot_by_value(&img.b, "bound.dll", 0x1).is_err());
}

#[test]
fn find_slot_prefers_name_then_falls_back_to_address() {
    let img = fixture();
    // Name hit ignores the fallback value.
    assert_eq!(find_slot(&img.b, "kernel32.dll", "GetProcAddress", Some(0)).unwrap(), 0x2600);
    // Bound import: name fails, the address fallback succeeds.
    assert_eq!(find_slot(&img.b, "bound.dll", "Anything", Some(0xABCD_0000)).unwrap(), 0x2640);
    // No fallback: the name error is returned.
    assert!(find_slot(&img.b, "bound.dll", "Anything", None).is_err());
}

#[test]
fn rejects_non_pe64_images() {
    let mut img = fixture();
    img.put16(0, 0x0000); // bad DOS signature
    assert_eq!(size_of_image(&img.b), Err(IatError::NotPe64));

    let mut img = fixture();
    img.put16(0x84, 0x014C); // i386 machine
    assert_eq!(imports(&img.b), Err(IatError::NotPe64));

    let mut img = fixture();
    img.put16(0x98, 0x010B); // PE32, not PE32+
    assert_eq!(size_of_image(&img.b), Err(IatError::NotPe64));
}

#[test]
fn truncated_image_is_an_error_not_a_panic() {
    let img = fixture();
    assert_eq!(size_of_image(&img.b[..0x40]), Err(IatError::Truncated));
    // The import directory starts at 0x2000. Cut the image right there, so the
    // first descriptor read is out of range.
    assert_eq!(imports(&img.b[..0x2000]), Err(IatError::Truncated));
    // A name pointer past the end of a short image must fail cleanly.
    let short = &img.b[..0x2510];
    assert!(find_import_slot(short, "kernel32.dll", "GetProcAddress").is_err());
}

#[test]
fn module_without_import_directory_has_no_imports() {
    let mut img = fixture();
    img.put32(0x98 + 112 + 8, 0);
    assert_eq!(import_directory(&img.b).unwrap(), None);
    assert!(imports(&img.b).unwrap().is_empty());
}
