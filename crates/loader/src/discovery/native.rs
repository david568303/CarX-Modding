//! Port of `native_api_discovery.c`: find the unique native IL2CPP export
//! binder in UnityPlayer, extract its bindings, select the declaration
//! profile and validate the result (`semantics`).

use carx_disasm::capstone::InsnId;

use super::image::{self, ImageView, NativeBody, NativeImage, NativeInstruction, OpType, SCN_EXECUTE};
use super::schema::NATIVE_API_SCHEMA;
use super::semantics;

/// `NATIVE_API_CAPACITY`.
pub const NATIVE_API_CAPACITY: usize = 256;

/// `NativeApiBinding`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeApiBinding {
    /// Canonical name from the schema (`None` until the profile is selected).
    pub canonical: Option<&'static str>,
    /// The export name as it is in the game image.
    pub actual: Vec<u8>,
    /// RVA of the export name string in the game image. Two bindings with
    /// the same string RVA are the same `actual` pointer in the C code.
    pub actual_rva: u32,
    /// Export RVA.
    pub rva: u32,
    /// `GetProcAddress(game, actual)`.
    pub address: usize,
}

/// `NativeApiMap`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NativeApiMap {
    pub timestamp: u32,
    pub image_size: u32,
    pub entries: Vec<NativeApiBinding>,
    /// APIs whose code the semantic checks did not recognize (a few may).
    pub unconfirmed: Vec<&'static str>,
}

/// `NativeExports`.
struct NativeExports<'i, 'a> {
    image: &'i NativeImage<'a>,
    number_of_functions: u32,
    number_of_names: u32,
    names: &'a [u8],
    ordinals: &'a [u8],
    functions: &'a [u8],
    range: (u32, u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct NativeCallTarget {
    rva: u32,
    indirect: bool,
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// `image_string`: a non-empty NUL-terminated string of at most 256 bytes
/// (terminator included) at `rva`, without its terminator.
pub(crate) fn image_string<'a>(image: &NativeImage<'a>, rva: u32) -> Option<(&'a [u8], u32)> {
    let section = image.section(rva, 1)?;
    let size = section.virtual_size.max(section.raw_size);
    let maximum = 256usize.min(((image.size - rva) as usize).min((size - (rva - section.virtual_address)) as usize));
    let string = image.range(rva, maximum)?;
    let end = string.iter().position(|&b| b == 0)?;
    if end == 0 {
        return None;
    }
    Some((&string[..end], rva))
}

/// `export_table`.
fn export_table<'i, 'a>(image: &'i NativeImage<'a>) -> Option<NativeExports<'i, 'a>> {
    let range = image.directories[0];
    if range.1 < 40 {
        return None;
    }
    let dir = image.range(range.0, range.1 as usize)?;
    let number_of_functions = le32(dir, 20);
    let number_of_names = le32(dir, 24);
    if number_of_names < 20 || number_of_names > number_of_functions {
        return None;
    }
    let names = image.range(le32(dir, 32), number_of_names as usize * 4);
    let ordinals = image.range(le32(dir, 36), number_of_names as usize * 2);
    let functions = image.range(le32(dir, 28), number_of_functions as usize * 4);
    Some(NativeExports {
        image,
        number_of_functions,
        number_of_names,
        names: names?,
        ordinals: ordinals?,
        functions: functions?,
        range,
    })
}

/// `lookup_export`: the export RVA (0 when absent, a forwarder, or not in an
/// executable section) and the matched name with its string RVA.
fn lookup_export<'a>(exports: &NativeExports<'_, 'a>, name: Option<&[u8]>) -> (u32, Option<(&'a [u8], u32)>) {
    let Some(name) = name else { return (0, None) };
    let (mut first, mut end) = (0u32, exports.number_of_names);
    while first < end {
        let index = first + (end - first) / 2;
        let Some(candidate) = image_string(exports.image, le32(exports.names, 4 * index as usize)) else {
            return (0, None);
        };
        match name.cmp(candidate.0) {
            core::cmp::Ordering::Greater => first = index + 1,
            core::cmp::Ordering::Less => end = index,
            core::cmp::Ordering::Equal => {
                let o = 2 * index as usize;
                let ordinal = u16::from_le_bytes([exports.ordinals[o], exports.ordinals[o + 1]]);
                if u32::from(ordinal) >= exports.number_of_functions {
                    return (0, None);
                }
                let rva = le32(exports.functions, 4 * usize::from(ordinal));
                if rva >= exports.range.0 && rva - exports.range.0 < exports.range.1 {
                    return (0, None);
                }
                let executable = exports.image.section(rva, 1).is_some_and(|s| s.characteristics & SCN_EXECUTE != 0);
                if !executable {
                    return (0, None);
                }
                return (rva, Some(candidate));
            }
        }
    }
    (0, None)
}

/// `valid_alias`.
fn valid_alias(name: &[u8]) -> bool {
    name.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

/// `find_binder_candidates`.
fn find_binder_candidates(image: &NativeImage, exports: &NativeExports, references: &mut [u32]) {
    for section in &image.sections {
        if section.characteristics & SCN_EXECUTE == 0 {
            continue;
        }
        let begin = section.virtual_address;
        let size = section.virtual_size.min(section.raw_size);
        let Some(code) = image.range(begin, size as usize) else { continue };
        if size < 7 {
            continue;
        }
        for offset in 0..=(size - 7) as usize {
            // LEA RDX,[RIP+disp32] loads the second Win64 argument. These
            // candidate byte matches are verified at instruction boundaries.
            if code[offset] != 0x48 || code[offset + 1] != 0x8D || code[offset + 2] != 0x15 {
                continue;
            }
            let displacement = i32::from_le_bytes([code[offset + 3], code[offset + 4], code[offset + 5], code[offset + 6]]);
            let load = begin + offset as u32;
            let string = i64::from(load) + 7 + i64::from(displacement);
            if string <= 0 || string >= i64::from(image.size) {
                continue;
            }
            let text = image_string(image, string as u32).map(|s| s.0);
            if lookup_export(exports, text).0 == 0 {
                continue;
            }
            let function = image.function_index(load);
            if function != 0 {
                let root = image.roots[function as usize - 1] as usize;
                references[root - 1] = references[root - 1].wrapping_add(1);
            }
        }
    }
}

fn register_is(ins: &NativeInstruction, operand: usize, reg: &str) -> bool {
    let op = &ins.operands[operand];
    op.kind == OpType::Reg && op.reg == reg
}

/// `prove_resolver_import`.
fn prove_resolver_import(image: &NativeImage, target: NativeCallTarget) -> bool {
    if target.indirect {
        return image.has_import(target.rva, b"GetProcAddress");
    }
    const PENDING: usize = 512;
    let mut pending: Vec<(u32, u32)> = vec![(target.rva, 0)];
    let mut i = 0;
    while i < pending.len() {
        let mut body = NativeBody::default();
        if !image::disassemble(image, pending[i].0, &mut body) {
            i += 1;
            continue;
        }
        for instruction in &body.instructions {
            if !matches!(instruction.id, InsnId::Call | InsnId::Jmp) {
                continue;
            }
            let imported = image::rip_target(instruction, 0);
            if imported != 0 && image.has_import(imported, b"GetProcAddress") {
                return true;
            }
            let mut called = image::direct_target(instruction);
            if called == 0 || called >= image.size || pending.len() == PENDING || pending[i].1 >= 6 {
                continue;
            }
            let index = image.function_index(called);
            if index != 0 {
                called = image.unwind[image.roots[index as usize - 1] as usize - 1].begin;
            }
            if pending.iter().any(|p| p.0 == called) {
                continue;
            }
            let depth = pending[i].1 + 1;
            pending.push((called, depth));
        }
        i += 1;
    }
    false
}

/// `extract_bindings`.
fn extract_bindings(unity: &NativeImage, exports: &NativeExports, body: &NativeBody, map: &mut NativeApiMap) -> bool {
    let mut shared = NativeCallTarget::default();
    let mut slots: Vec<u32> = Vec::new();
    let count = body.count();
    let ins = &body.instructions;
    for i in 0..count {
        let lea = &ins[i];
        if lea.id != InsnId::Lea || lea.operand_count != 2 || !register_is(lea, 0, "rdx") {
            continue;
        }
        let target = image::rip_target(lea, 1);
        let text = image_string(unity, target).map(|s| s.0);
        let (export_rva, alias) = lookup_export(exports, text);
        if export_rva == 0 {
            continue;
        }
        let Some((alias, alias_rva)) = alias else { continue };
        if !valid_alias(alias) || map.entries.len() == NATIVE_API_CAPACITY {
            return false;
        }

        let mut call_index = i + 1;
        while call_index < (i + 9).min(count) {
            let candidate = &ins[call_index];
            if candidate.id == InsnId::Call {
                break;
            }
            if candidate.id == InsnId::Ret || candidate.jump || candidate.writes_rdx {
                return false;
            }
            call_index += 1;
        }
        if call_index >= i + 9 || call_index + 2 >= count {
            return false;
        }
        let call = &ins[call_index];
        let store = &ins[call_index + 1];
        let test = &ins[call_index + 2];
        if call.id != InsnId::Call
            || store.id != InsnId::Mov
            || store.operand_count != 2
            || store.operands[0].size != 8
            || !register_is(store, 1, "rax")
            || test.id != InsnId::Test
            || test.operand_count != 2
            || !register_is(test, 0, "rax")
            || !register_is(test, 1, "rax")
        {
            return false;
        }
        let slot = image::rip_target(store, 0);
        if !unity.writable_slot(slot) {
            return false;
        }
        let mut resolver = NativeCallTarget { rva: image::direct_target(call), indirect: false };
        if resolver.rva == 0 {
            resolver.rva = image::rip_target(call, 0);
            resolver.indirect = true;
        }
        if resolver.rva == 0 {
            return false;
        }
        if map.entries.is_empty() {
            shared = resolver;
        }
        if resolver != shared {
            return false;
        }
        for (previous, entry) in map.entries.iter().enumerate() {
            if slots[previous] == slot || entry.actual_rva == alias_rva {
                return false;
            }
        }
        let game = exports.image;
        let address = game.view.proc_address(alias);
        if address != game.view.base().wrapping_add(export_rva as usize) {
            return false;
        }
        slots.push(slot);
        map.entries.push(NativeApiBinding {
            canonical: None,
            actual: alias.to_vec(),
            actual_rva: alias_rva,
            rva: export_rva,
            address,
        });
    }
    map.entries.len() >= 20 && prove_resolver_import(unity, shared)
}

/// `select_declaration_profile`.
fn select_declaration_profile(map: &mut NativeApiMap) -> bool {
    let without_profiler = NATIVE_API_SCHEMA.iter().filter(|e| !e.1).count();
    let with_profiler = map.entries.len() == NATIVE_API_SCHEMA.len();
    if !with_profiler && map.entries.len() != without_profiler {
        return false;
    }
    let mut index = 0;
    for &(canonical, profiler_only) in NATIVE_API_SCHEMA {
        if with_profiler || !profiler_only {
            map.entries[index].canonical = Some(canonical);
            index += 1;
        }
    }
    true
}

/// Failure texts of `doorstop_discover_native_apis`.
pub const FAIL_IMAGE: &str = "unrecognized loaded x64 PE image or unwind directory";
pub const FAIL_EXPORTS: &str = "could not read the native runtime export table";
pub const FAIL_BINDER: &str = "could not establish a unique native IL2CPP export binder";
pub const FAIL_PROFILE: &str = "native binder does not match a supported IL2CPP API declaration profile";

/// `doorstop_discover_native_apis(unity, game, decoder_path, result, failure)`.
///
/// Returns the verified map, or the failure text. `Err(None)` is the C
/// `failure == NULL` case (a semantic check failed before naming an API;
/// it cannot happen with the current checks). The decoder is built in, so the
/// C step "could not load the packaged x64 Capstone 5 decoder" has no
/// counterpart here.
pub fn discover_native_apis(unity_view: &dyn ImageView, game_view: &dyn ImageView) -> Result<NativeApiMap, Option<String>> {
    let fail = |s: &str| Err(Some(s.to_string()));
    let Some(unity) = NativeImage::open(unity_view) else { return fail(FAIL_IMAGE) };
    let Some(game) = NativeImage::open(game_view) else { return fail(FAIL_IMAGE) };
    let Some(exports) = export_table(&game) else { return fail(FAIL_EXPORTS) };
    let mut references = vec![0u32; unity.unwind.len()];
    find_binder_candidates(&unity, &exports, &mut references);
    let mut result = NativeApiMap::default();
    let mut found = false;
    for (i, &refs) in references.iter().enumerate() {
        if refs < 20 {
            continue;
        }
        if found {
            return fail(FAIL_BINDER);
        }
        let mut body = NativeBody::default();
        let root = unity.unwind[i].begin;
        found = image::disassemble(&unity, root, &mut body) && extract_bindings(&unity, &exports, &body, &mut result);
        if !found {
            return fail(FAIL_BINDER);
        }
    }
    if !found {
        return fail(FAIL_BINDER);
    }
    if !select_declaration_profile(&mut result) {
        return fail(FAIL_PROFILE);
    }
    result.unconfirmed = semantics::validate(&game, &result).map_err(|f| f.map(str::to_string))?;
    result.timestamp = game.timestamp;
    result.image_size = game.size;
    Ok(result)
}
