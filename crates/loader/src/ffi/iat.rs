//! IAT patching. Port of `iat_hook` in `src/windows/hook.h`.
//!
//! Two layers:
//!
//! * Pure functions over the bytes of a PE image laid out as in memory (index
//!   == RVA). They read the DOS and NT headers, walk the import directory,
//!   and find the IAT slot of a named import. They have no Win32 calls, so
//!   `tests/iat_walk.rs` checks them on any host.
//! * `hook_import` and `write_slot` (Windows only). They change one 8-byte
//!   slot under `VirtualProtect` and nothing else.
//!
//! Differences from `iat_hook`: the C code matches only by the address
//! currently stored in the IAT. This port first matches by the imported name
//! (from the import name table, `OriginalFirstThunk`). If the name is not
//! found, and the caller passes the expected address, it falls back to the
//! C address match. That covers bound imports with no name table. Only PE32+
//! x64 images are accepted, which is the only target.

use core::fmt;

const DOS_SIGNATURE: u16 = 0x5A4D;
const PE_SIGNATURE: u32 = 0x0000_4550;
const MACHINE_AMD64: u16 = 0x8664;
const PE32_PLUS_MAGIC: u16 = 0x020B;
/// Offset of `NumberOfRvaAndSizes` inside the PE32+ optional header.
const OPT_NUMBER_OF_RVA_AND_SIZES: usize = 108;
/// Offset of `DataDirectory[0]` inside the PE32+ optional header.
const OPT_DATA_DIRECTORY: usize = 112;
const OPT_SIZE_OF_IMAGE: usize = 56;
const IMPORT_DIRECTORY_INDEX: usize = 1;
const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const THUNK_SIZE: usize = 8;
/// Set on an import lookup entry that names an ordinal rather than a name.
const ORDINAL_FLAG: u64 = 1 << 63;
/// Longest import or DLL name read. Real names are far shorter.
const MAX_NAME: usize = 512;

/// Why an import lookup or a hook failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IatError {
    /// The image is too short for the offset being read.
    Truncated,
    /// Not a PE32+ x64 image (bad DOS or NT signature, machine, or magic).
    NotPe64,
    /// No descriptor names this DLL.
    ModuleNotImported(String),
    /// The DLL imports something, but not this function.
    FunctionNotImported { dll: String, func: String },
    /// The IAT slot is not 8-byte aligned, so it cannot be written atomically.
    Misaligned,
    /// `VirtualProtect` failed. The value is `GetLastError`.
    Win32(u32),
    /// An import descriptor names no DLL (`Name` RVA is zero) but has a lookup table.
    MalformedImport,
    /// No expected (kernel32) address was supplied, so the slot cannot be verified.
    NoExpectedAddress,
    /// The IAT slot holds this value, which is not the expected original.
    UnexpectedValue(usize),
    /// The slot already holds our detour. Recording it as the original would loop.
    AlreadyHooked,
}

impl fmt::Display for IatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IatError::Truncated => write!(f, "image is truncated"),
            IatError::NotPe64 => write!(f, "not a PE32+ x64 image"),
            IatError::ModuleNotImported(d) => write!(f, "{d} is not imported"),
            IatError::FunctionNotImported { dll, func } => write!(f, "{dll} does not import {func}"),
            IatError::Misaligned => write!(f, "IAT slot is not 8-byte aligned"),
            IatError::Win32(code) => write!(f, "VirtualProtect failed: {code}"),
            IatError::MalformedImport => write!(f, "import descriptor has no name"),
            IatError::NoExpectedAddress => write!(f, "no expected original address"),
            IatError::UnexpectedValue(v) => write!(f, "IAT slot holds {v:#x}, not the expected original"),
            IatError::AlreadyHooked => write!(f, "IAT slot already holds the detour"),
        }
    }
}

impl std::error::Error for IatError {}

/// One import descriptor: the DLL it names and the two tables it points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportModule {
    pub dll: String,
    /// RVA of the import lookup table (`OriginalFirstThunk`). Zero for a
    /// bound import that has no name table.
    pub ilt_rva: u32,
    /// RVA of the import address table (`FirstThunk`).
    pub iat_rva: u32,
}

fn bytes<const N: usize>(img: &[u8], off: usize) -> Result<[u8; N], IatError> {
    let end = off.checked_add(N).ok_or(IatError::Truncated)?;
    let src = img.get(off..end).ok_or(IatError::Truncated)?;
    let mut out = [0u8; N];
    out.copy_from_slice(src);
    Ok(out)
}

fn le16(img: &[u8], off: usize) -> Result<u16, IatError> {
    Ok(u16::from_le_bytes(bytes(img, off)?))
}

fn le32(img: &[u8], off: usize) -> Result<u32, IatError> {
    Ok(u32::from_le_bytes(bytes(img, off)?))
}

fn le64(img: &[u8], off: usize) -> Result<u64, IatError> {
    Ok(u64::from_le_bytes(bytes(img, off)?))
}

/// Checks the DOS and NT headers. Returns the offset of the optional header.
fn optional_header(img: &[u8]) -> Result<usize, IatError> {
    if le16(img, 0)? != DOS_SIGNATURE {
        return Err(IatError::NotPe64);
    }
    let nt = le32(img, 0x3C)? as usize;
    if le32(img, nt)? != PE_SIGNATURE {
        return Err(IatError::NotPe64);
    }
    if le16(img, nt + 4)? != MACHINE_AMD64 {
        return Err(IatError::NotPe64);
    }
    // The file header is 20 bytes after the 4-byte signature.
    let opt = nt + 24;
    if le16(img, opt)? != PE32_PLUS_MAGIC {
        return Err(IatError::NotPe64);
    }
    Ok(opt)
}

/// `SizeOfImage` from the optional header. The mapped image is this long.
#[cfg_attr(windows, allow(dead_code))]
pub fn size_of_image(img: &[u8]) -> Result<u32, IatError> {
    let opt = optional_header(img)?;
    le32(img, opt + OPT_SIZE_OF_IMAGE)
}

/// `(RVA, size)` of the import directory, or `None` if the image has none.
pub fn import_directory(img: &[u8]) -> Result<Option<(u32, u32)>, IatError> {
    let opt = optional_header(img)?;
    let count = le32(img, opt + OPT_NUMBER_OF_RVA_AND_SIZES)? as usize;
    if count <= IMPORT_DIRECTORY_INDEX {
        return Ok(None);
    }
    let entry = opt + OPT_DATA_DIRECTORY + 8 * IMPORT_DIRECTORY_INDEX;
    let rva = le32(img, entry)?;
    let size = le32(img, entry + 4)?;
    if rva == 0 {
        Ok(None)
    } else {
        Ok(Some((rva, size)))
    }
}

/// Reads a NUL-terminated string at `rva`. Fails if no NUL occurs within
/// `max` bytes or the string runs past the image.
fn read_cstr(img: &[u8], rva: u32, max: usize) -> Result<String, IatError> {
    let start = rva as usize;
    let rest = img.get(start..).ok_or(IatError::Truncated)?;
    let n = rest.iter().take(max).position(|&b| b == 0).ok_or(IatError::Truncated)?;
    Ok(String::from_utf8_lossy(&rest[..n]).into_owned())
}

/// Lists the import descriptors the C `iat_hook` loop sees. Stops at the first
/// descriptor whose `OriginalFirstThunk` (ILT) is zero, as C does. A
/// descriptor with a zero `Name` RVA is rejected as malformed.
pub fn imports(img: &[u8]) -> Result<Vec<ImportModule>, IatError> {
    walk_descriptors(img, true)
}

/// Lists every descriptor up to the all-zero terminator. Unlike `imports`, a
/// bound descriptor (ILT zero) is kept. Used only by the address fallback,
/// which is what reaches bound imports.
fn all_descriptors(img: &[u8]) -> Result<Vec<ImportModule>, IatError> {
    walk_descriptors(img, false)
}

fn walk_descriptors(img: &[u8], stop_at_zero_ilt: bool) -> Result<Vec<ImportModule>, IatError> {
    let Some((rva, _)) = import_directory(img)? else {
        return Ok(Vec::new());
    };
    let base = rva as usize;
    let mut out = Vec::new();
    for i in 0..img.len() / IMPORT_DESCRIPTOR_SIZE {
        let d = base.checked_add(i * IMPORT_DESCRIPTOR_SIZE).ok_or(IatError::Truncated)?;
        let ilt_rva = le32(img, d)?;
        let name_rva = le32(img, d + 12)?;
        let iat_rva = le32(img, d + 16)?;
        if stop_at_zero_ilt && ilt_rva == 0 {
            break;
        }
        if !stop_at_zero_ilt && ilt_rva == 0 && name_rva == 0 && iat_rva == 0 {
            break;
        }
        if name_rva == 0 {
            return Err(IatError::MalformedImport);
        }
        let dll = read_cstr(img, name_rva, MAX_NAME)?;
        out.push(ImportModule { dll, ilt_rva, iat_rva });
    }
    Ok(out)
}

/// Finds the RVA of the IAT slot for `dll!func`, using the name table.
///
/// Ordinal imports are skipped. A bound descriptor (no name table) cannot be
/// matched here. The DLL name is matched ASCII
/// case-insensitively, as `lstrcmpiA` does in the C code.
pub fn find_import_slot(img: &[u8], dll: &str, func: &str) -> Result<u32, IatError> {
    let mut matched_module = false;
    for m in imports(img)?.iter().filter(|m| m.dll.eq_ignore_ascii_case(dll)) {
        matched_module = true;
        for idx in 0..img.len() / THUNK_SIZE {
            let entry = le64(img, m.ilt_rva as usize + idx * THUNK_SIZE)?;
            if entry == 0 {
                break;
            }
            if entry & ORDINAL_FLAG != 0 {
                continue;
            }
            let Ok(name_rva) = u32::try_from(entry) else {
                continue;
            };
            // IMAGE_IMPORT_BY_NAME: a 2-byte hint, then the name.
            let Some(name_at) = name_rva.checked_add(2) else {
                continue;
            };
            if read_cstr(img, name_at, MAX_NAME)? == func {
                let slot = m.iat_rva as usize + idx * THUNK_SIZE;
                // The slot itself must be inside the image.
                le64(img, slot)?;
                return u32::try_from(slot).map_err(|_| IatError::Truncated);
            }
        }
    }
    if matched_module {
        Err(IatError::FunctionNotImported { dll: dll.to_string(), func: func.to_string() })
    } else {
        Err(IatError::ModuleNotImported(dll.to_string()))
    }
}

/// Finds the RVA of the IAT slot of `dll` whose current value is `value`.
/// This is the C `iat_hook` match, and works for bound imports.
pub fn find_slot_by_value(img: &[u8], dll: &str, value: u64) -> Result<u32, IatError> {
    let mut matched_module = false;
    for m in all_descriptors(img)?.iter().filter(|m| m.dll.eq_ignore_ascii_case(dll)) {
        matched_module = true;
        for idx in 0..img.len() / THUNK_SIZE {
            let slot = m.iat_rva as usize + idx * THUNK_SIZE;
            let current = le64(img, slot)?;
            if current == 0 {
                break;
            }
            if current == value {
                return u32::try_from(slot).map_err(|_| IatError::Truncated);
            }
        }
    }
    if matched_module {
        Err(IatError::FunctionNotImported { dll: dll.to_string(), func: String::new() })
    } else {
        Err(IatError::ModuleNotImported(dll.to_string()))
    }
}

/// Name lookup first. If that fails and `fallback` gives the expected
/// address, the C-style address match is tried.
pub fn find_slot(img: &[u8], dll: &str, func: &str, fallback: Option<u64>) -> Result<u32, IatError> {
    match find_import_slot(img, dll, func) {
        Ok(slot) => Ok(slot),
        Err(e) => match fallback {
            Some(value) => find_slot_by_value(img, dll, value).map_err(|_| e),
            None => Err(e),
        },
    }
}

/// Pure check of the value read from a slot before it is overwritten.
///
/// The slot must hold exactly the loader's own kernel32 export `expected`,
/// and that value must be non-zero. An import-by-name RVA can never pass,
/// because it is not a function address.
pub fn check_previous(previous: usize, expected: Option<u64>) -> Result<(), IatError> {
    let Some(exp) = expected else {
        return Err(IatError::NoExpectedAddress);
    };
    if previous == 0 || previous as u64 != exp {
        return Err(IatError::UnexpectedValue(previous));
    }
    Ok(())
}

/// True when `previous` is our own `detour`, so storing it as the original
/// would make the detour call itself.
pub fn is_self_hook(previous: usize, detour: usize) -> bool {
    previous == detour
}

/// One section or header span to copy when building a module image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub rva: u32,
    pub len: u32,
}

/// The parts of a PE image that are mapped and readable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// `SizeOfImage`: the length of the image as laid out by RVA.
    pub size_of_image: u32,
    /// The header span (RVA 0, `SizeOfHeaders`) followed by each section's
    /// `VirtualSize` span. Only these ranges are copied from a live module.
    pub spans: Vec<Span>,
}

const SECTION_HEADER_SIZE: usize = 40;

/// Computes the mapped spans from the header bytes of an image. Sections with
/// no virtual size are skipped. A span that runs past `SizeOfImage` is an
/// error.
pub fn section_layout(head: &[u8]) -> Result<Layout, IatError> {
    let opt = optional_header(head)?;
    let nt = opt - 24;
    let nsec = le16(head, nt + 6)? as usize;
    let opt_size = le16(head, nt + 20)? as usize;
    let size_of_image = le32(head, opt + OPT_SIZE_OF_IMAGE)?;
    let size_of_headers = le32(head, opt + 60)?;
    if size_of_headers > size_of_image {
        return Err(IatError::Truncated);
    }
    let mut spans = vec![Span { rva: 0, len: size_of_headers }];
    let table = opt.checked_add(opt_size).ok_or(IatError::Truncated)?;
    for i in 0..nsec {
        let h = table.checked_add(i * SECTION_HEADER_SIZE).ok_or(IatError::Truncated)?;
        let vsize = le32(head, h + 8)?;
        let va = le32(head, h + 12)?;
        if vsize == 0 {
            continue;
        }
        let end = va.checked_add(vsize).ok_or(IatError::Truncated)?;
        if end > size_of_image {
            return Err(IatError::Truncated);
        }
        spans.push(Span { rva: va, len: vsize });
    }
    Ok(Layout { size_of_image, spans })
}

/// Largest file image accepted from a module header. Real game images are far
/// smaller, so this only bounds a corrupt `SizeOfRawData`.
// Caps the allocation made from a corrupt `SizeOfRawData`.
const MAX_FILE_IMAGE: usize = 1 << 28;

/// Rebuilds the on-disk (file-layout) image of a module from its mapped image.
///
/// `mapped` is the RVA-indexed buffer that [`module_image`] returns (length
/// `SizeOfImage`). `carx_pe::parse` resolves RVAs through each section's
/// `PointerToRawData`, so it needs this layout. The header span is copied
/// unchanged. Each section's first `min(VirtualSize, SizeOfRawData)` bytes are
/// copied from its RVA to its raw offset. The rest is zero, as in the file.
///
/// Pure and host-testable. The result is not the on-disk file byte for byte,
/// because the in-memory copy may differ from the file (for example after
/// relocation). Callers must not treat it as a file digest.
pub fn file_image(mapped: &[u8]) -> Result<Vec<u8>, IatError> {
    let opt = optional_header(mapped)?;
    let nt = opt - 24;
    let nsec = le16(mapped, nt + 6)? as usize;
    let opt_size = le16(mapped, nt + 20)? as usize;
    let size_of_image = le32(mapped, opt + OPT_SIZE_OF_IMAGE)? as usize;
    let headers = le32(mapped, opt + 60)? as usize;
    if headers > size_of_image || mapped.len() < size_of_image {
        return Err(IatError::Truncated);
    }
    let table = opt.checked_add(opt_size).ok_or(IatError::Truncated)?;
    // (VirtualAddress, VirtualSize, SizeOfRawData, PointerToRawData)
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let h = table.checked_add(i * SECTION_HEADER_SIZE).ok_or(IatError::Truncated)?;
        let vsize = le32(mapped, h + 8)? as usize;
        let va = le32(mapped, h + 12)? as usize;
        let raw_size = le32(mapped, h + 16)? as usize;
        let raw_ptr = le32(mapped, h + 20)? as usize;
        sections.push((va, vsize, raw_size, raw_ptr));
    }
    let mut len = headers;
    for &(_, _, raw_size, raw_ptr) in &sections {
        if raw_size == 0 {
            continue;
        }
        let end = raw_ptr.checked_add(raw_size).ok_or(IatError::Truncated)?;
        len = len.max(end);
    }
    if len > MAX_FILE_IMAGE {
        return Err(IatError::Truncated);
    }
    let mut out = vec![0u8; len];
    out[..headers].copy_from_slice(&mapped[..headers]);
    for &(va, vsize, raw_size, raw_ptr) in &sections {
        let n = vsize.min(raw_size);
        if n == 0 || raw_ptr == 0 {
            continue;
        }
        let end = va.checked_add(n).ok_or(IatError::Truncated)?;
        let src = mapped.get(va..end).ok_or(IatError::Truncated)?;
        let end_raw = raw_ptr.checked_add(n).ok_or(IatError::Truncated)?;
        let dst = out.get_mut(raw_ptr..end_raw).ok_or(IatError::Truncated)?;
        dst.copy_from_slice(src);
    }
    Ok(out)
}

#[cfg(test)]
mod file_image_tests {
    use super::*;

    /// A one-section PE32+ image in mapped layout. The header is 0x200 bytes,
    /// `.text` is at RVA 0x1000 with VirtualSize 0x100 and raw data at 0x200
    /// (SizeOfRawData 0x200).
    fn mapped_image() -> Vec<u8> {
        let mut m = vec![0u8; 0x2000];
        let put16 = |m: &mut Vec<u8>, o: usize, v: u16| m[o..o + 2].copy_from_slice(&v.to_le_bytes());
        let put32 = |m: &mut Vec<u8>, o: usize, v: u32| m[o..o + 4].copy_from_slice(&v.to_le_bytes());
        put16(&mut m, 0, 0x5A4D);
        put32(&mut m, 0x3C, 0x80);
        put32(&mut m, 0x80, 0x0000_4550);
        put16(&mut m, 0x84, 0x8664);
        put16(&mut m, 0x86, 1);
        put16(&mut m, 0x94, 240);
        put16(&mut m, 0x98, 0x020B);
        put32(&mut m, 0x98 + 56, 0x2000);
        put32(&mut m, 0x98 + 60, 0x200);
        let sec = 0x98 + 240;
        m[sec..sec + 5].copy_from_slice(b".text");
        put32(&mut m, sec + 8, 0x100);
        put32(&mut m, sec + 12, 0x1000);
        put32(&mut m, sec + 16, 0x200);
        put32(&mut m, sec + 20, 0x200);
        for (i, b) in m[0x1000..0x1100].iter_mut().enumerate() {
            *b = (i as u8) ^ 0xA5;
        }
        m[0x1100] = 0xEE; // past VirtualSize: must not reach the file image
        m
    }

    #[test]
    fn section_body_moves_to_its_raw_offset() {
        let m = mapped_image();
        let f = file_image(&m).unwrap();
        assert_eq!(f.len(), 0x400);
        assert_eq!(&f[0..0x200], &m[0..0x200], "headers are copied unchanged");
        assert_eq!(&f[0x200..0x300], &m[0x1000..0x1100]);
        assert!(f[0x300..0x400].iter().all(|&b| b == 0), "raw tail beyond VirtualSize is zero");
    }

    #[test]
    fn file_image_is_parsable_by_pe_layout_walker() {
        // The header span and section table survive, so the file-layout walker
        // still reads the same SizeOfImage and section count.
        let m = mapped_image();
        let f = file_image(&m).unwrap();
        assert_eq!(size_of_image(&f).unwrap(), 0x2000);
        assert_eq!(section_layout(&f).unwrap().spans.len(), 2);
    }

    #[test]
    fn truncated_mapping_is_rejected() {
        let m = mapped_image();
        assert_eq!(file_image(&m[..0x1800]), Err(IatError::Truncated));
        assert!(file_image(&[0u8; 16]).is_err());
    }
}

/// Where a hook wrote, for rollback: the slot's RVA and the value it held
/// before the write.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    pub slot_rva: u32,
    pub previous: usize,
}

#[cfg(windows)]
use core::ffi::c_void;

#[cfg(windows)]
unsafe extern "system" {
    fn VirtualProtect(addr: *mut c_void, size: usize, new_protect: u32, old: *mut u32) -> i32;
    fn GetLastError() -> u32;
}

#[cfg(windows)]
const PAGE_READWRITE: u32 = 0x04;

/// Bytes read from the module base to find the section table. A mapped PE
/// always has its first page of headers committed.
#[cfg(windows)]
const HEADER_PROBE: usize = 0x1000;

/// Copies the mapped image of the module at `base` into an owned buffer
/// indexed by RVA, of length `SizeOfImage`.
///
/// Only the header span and the `VirtualSize` span of each section are read.
/// Gaps between sections (and the tail past the last section) are not mapped
/// and are left zero. The result is therefore never a view over unmapped
/// memory.
///
/// SAFETY (caller): `base` is a live module handle from `GetModuleHandle` or
/// `LoadLibrary`, and the module is not unloaded during this call.
#[cfg(windows)]
pub unsafe fn module_image(base: *const u8) -> Result<Vec<u8>, IatError> {
    // SAFETY: a loaded PE image has its first page (headers) committed, so
    // HEADER_PROBE bytes from `base` are readable. The caller guarantees the
    // module is live.
    let head = unsafe { core::slice::from_raw_parts(base, HEADER_PROBE) };
    let layout = section_layout(head)?;
    let mut out = vec![0u8; layout.size_of_image as usize];
    for span in &layout.spans {
        let start = span.rva as usize;
        let end = start.checked_add(span.len as usize).ok_or(IatError::Truncated)?;
        let dst = out.get_mut(start..end).ok_or(IatError::Truncated)?;
        // SAFETY: `span` is the header span or a section's VirtualSize, and
        // `section_layout` checked it lies inside SizeOfImage. Those bytes
        // are committed in the live module (caller contract), so reading
        // them is valid. Nothing outside the spans is read.
        let src = unsafe { core::slice::from_raw_parts(base.add(start), span.len as usize) };
        dst.copy_from_slice(src);
    }
    Ok(out)
}

/// Writes `new` into the 8-byte slot at `slot_rva` of the module at `base`.
///
/// Order: the page is made writable, the previous value is read, and
/// `verify(previous)` runs. If `verify` fails, nothing is written. Otherwise
/// the slot is written and the protection restored. The previous value is
/// returned.
///
/// `verify` is where the caller stores the original address. It runs before
/// the write, so no detour can run before its original is stored.
///
/// SAFETY (caller): `base` is a live module, and `slot_rva` came from
/// `find_slot` on that module's image, so the 8 bytes are inside it. No
/// concurrent writer is expected at DllMain time (the loader lock is held).
#[cfg(windows)]
pub unsafe fn write_slot(
    base: *mut u8,
    slot_rva: u32,
    new: usize,
    verify: impl FnOnce(usize) -> Result<(), IatError>,
) -> Result<usize, IatError> {
    // SAFETY: `slot_rva` is inside the image (caller contract), so this
    // offset stays inside the module's mapping.
    let p = unsafe { base.add(slot_rva as usize) };
    if (p as usize) % THUNK_SIZE != 0 {
        return Err(IatError::Misaligned);
    }
    let mut old_protect = 0u32;
    // SAFETY: p..p+8 is inside the image and 8-byte aligned, which keeps it
    // within one page. `old_protect` is a valid out pointer.
    if unsafe { VirtualProtect(p as *mut c_void, THUNK_SIZE, PAGE_READWRITE, &mut old_protect) } == 0 {
        // SAFETY: GetLastError has no preconditions.
        return Err(IatError::Win32(unsafe { GetLastError() }));
    }
    let slot = p as *mut usize;
    // SAFETY: the page is now PAGE_READWRITE and the slot is aligned, so the
    // read is valid.
    let previous = unsafe { slot.read_volatile() };
    let verified = verify(previous);
    if let Err(e) = verified {
        let mut ignored = 0u32;
        // SAFETY: restores the protection that VirtualProtect returned, on
        // the same range. Nothing was written.
        unsafe { VirtualProtect(p as *mut c_void, THUNK_SIZE, old_protect, &mut ignored) };
        return Err(e);
    }
    // SAFETY: as above. An aligned 8-byte store is a single atomic move on
    // x64, so a thread that calls through this slot sees the old or the new
    // pointer, never a torn one.
    unsafe { slot.write_volatile(new) };
    let mut ignored = 0u32;
    // SAFETY: restores the protection that VirtualProtect returned. The
    // return value is not checked, as in the C `iat_hook`.
    unsafe { VirtualProtect(p as *mut c_void, THUNK_SIZE, old_protect, &mut ignored) };
    Ok(previous)
}

/// Replaces the import `dll!func` in the module at `module` with `detour`.
///
/// Before the write, the slot's current value is checked by `check_previous`
/// against `original` (the loader's own export), and it must not already be
/// `detour`. Then `before_write(previous)` runs, and only after it returns
/// `Ok` is the slot written. Callers store the original inside `before_write`
/// so no detour can run before its original is set.
///
/// SAFETY (caller): `module` is a live module handle (or null, which fails
/// without touching memory).
#[cfg(windows)]
pub unsafe fn hook_import(
    module: *mut c_void,
    dll: &str,
    func: &str,
    original: Option<u64>,
    detour: usize,
    before_write: impl FnOnce(usize) -> Result<(), IatError>,
) -> Result<Written, IatError> {
    if module.is_null() {
        return Err(IatError::Truncated);
    }
    // SAFETY: `module` is non-null and live (caller contract).
    let slot = {
        let img = unsafe { module_image(module as *const u8)? };
        find_slot(&img, dll, func, original)?
    };
    let verify = move |previous: usize| -> Result<(), IatError> {
        if is_self_hook(previous, detour) {
            return Err(IatError::AlreadyHooked);
        }
        check_previous(previous, original)?;
        before_write(previous)
    };
    // SAFETY: `slot` was computed from this module's image above, and the
    // module is live (caller contract).
    let previous = unsafe { write_slot(module as *mut u8, slot, detour, verify)? };
    Ok(Written { slot_rva: slot, previous })
}
