//! Port of `api_semantic_anchors.py`: independent native ABI anchors for the
//! critical APIs (init, memory pool, corlib, domain, runtime invoke).
//!
//! Each check reads decoded instructions from an [`Image`]. Inputs are the
//! canonical `il2cpp_*` -> export-name mapping and the game export table.

use std::collections::BTreeMap;

use crate::evidence::{Check, kv};
use crate::image::Image;
use crate::insn::{Instruction, Operand};
use crate::json::{hex, hex_i};
use crate::{Error, Result};

/// Critical APIs that must be mapped and must pass anchor checks.
pub const REQUIRED: [&str; 7] = [
    "il2cpp_init",
    "il2cpp_init_utf16",
    "il2cpp_domain_get",
    "il2cpp_get_corlib",
    "il2cpp_memory_pool_get_region_size",
    "il2cpp_memory_pool_set_region_size",
    "il2cpp_runtime_invoke",
];

fn anchor_error<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Anchor(message.into()))
}

/// Canonical register family of an operand, or `None` for non-register operands.
fn reg_of(op: &Operand) -> Option<String> {
    op.canonical_reg()
}

/// Follow ordinary tail jumps (`jmp imm`) from `rva` to the function that does
/// the work, skipping `nop`/`int3`/`endbr64`. Returns the root and the
/// significant instructions. Bounded to 12 hops.
pub fn function_body(image: &Image, rva: u64) -> Result<(u64, Vec<Instruction>)> {
    let mut visited = Vec::new();
    let mut current = rva;
    while !visited.contains(&current) && visited.len() < 12 {
        visited.push(current);
        let root = image.root_or_self(current);
        let instructions = image.instructions(root);
        let significant: Vec<Instruction> = instructions
            .iter()
            .filter(|i| !matches!(i.mnemonic.as_str(), "nop" | "int3" | "endbr64"))
            .cloned()
            .collect();
        let Some(first) = significant.first() else {
            return anchor_error("An expected API body contains no instructions");
        };
        if first.is("jmp") {
            if let Some(op) = first.op(0).filter(|o| o.is_imm()) {
                let Some(next) = image.imm_rva(op) else {
                    return anchor_error("An API export jumps outside its image");
                };
                if next >= image.size() {
                    return anchor_error("An API export jumps outside its image");
                }
                current = next;
                continue;
            }
        }
        return Ok((root, significant));
    }
    anchor_error("Cyclic or excessively deep API export tail jumps")
}

/// Direct `call imm` target as a signed RVA (the Python `_direct_target`).
fn direct_target(image: &Image, ins: &Instruction) -> Option<i64> {
    image.direct_call_i(ins)
}

/// Zeroing of the `rcx` category argument: `xor rcx, rcx` or `mov rcx, 0`.
fn category_zero(ins: &Instruction) -> bool {
    if ins.is("xor") && ins.operands.len() == 2 {
        let a = reg_of(&ins.operands[0]);
        let b = reg_of(&ins.operands[1]);
        if a.as_deref() == Some("rcx") && b.as_deref() == Some("rcx") {
            return true;
        }
    }
    if ins.is("mov") && ins.operands.len() == 2 {
        return reg_of(&ins.operands[0]).as_deref() == Some("rcx") && ins.operands[1].imm_value() == Some(0);
    }
    false
}

/// Result of recognizing `locale setup -> bool-returning Runtime::Init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleRuntime {
    pub locale_target: i64,
    pub locale_string: i64,
    pub locale_index: usize,
    pub runtime_target: i64,
    pub runtime_index: usize,
    pub runtime_call: u64,
}

/// Port of `_locale_and_runtime`.
pub fn locale_and_runtime(image: &Image, instructions: &[Instruction]) -> Result<LocaleRuntime> {
    let mut candidates = Vec::new();
    for (index, call) in instructions.iter().enumerate() {
        let Some(target) = direct_target(image, call) else { continue };
        let previous = &instructions[index.saturating_sub(5)..index];
        let has_zero = previous.iter().any(category_zero);
        let mut empty_locale: Vec<i64> = Vec::new();
        for ins in previous {
            if !ins.is("lea") || ins.operands.len() != 2 || reg_of(&ins.operands[0]).as_deref() != Some("rdx") {
                continue;
            }
            let Some(cell) = image.cell_i(ins, &ins.operands[1]) else { continue };
            // Python: section present, not writable, and `get_data(cell, 1) == b"\0"`.
            if let Some(section) = image.section_i(cell) {
                if !section.writable && image.read_bytes(cell as u64, 1) == [0u8] {
                    empty_locale.push(cell);
                }
            }
        }
        if !has_zero || empty_locale.len() != 1 {
            continue;
        }
        // The first direct call after this one, with its index.
        let following = instructions[index + 1..]
            .iter()
            .enumerate()
            .find_map(|(offset, ins)| direct_target(image, ins).map(|t| (index + 1 + offset, t)));
        let Some((at, runtime)) = following else { continue };
        if at > index + 8 {
            continue;
        }
        let invoke = &instructions[at];
        let bool_return = instructions[at + 1..(at + 5).min(instructions.len())].iter().any(|ins| {
            ins.is("movzx") && ins.operands.len() == 2 && ins.operands[1].raw_reg() == Some("al")
        });
        if bool_return {
            let runtime_call = image.to_rva(invoke.address).unwrap_or(0);
            candidates.push(LocaleRuntime {
                locale_target: target,
                locale_string: empty_locale[0],
                locale_index: index,
                runtime_target: runtime,
                runtime_index: at,
                runtime_call,
            });
        }
    }
    if candidates.len() != 1 {
        return anchor_error("Initialization did not establish one locale setup followed by a bool-returning Runtime::Init call");
    }
    Ok(candidates.swap_remove(0))
}

/// Port of `_preserves_ascii_domain_argument`: true when `rcx` still carries the
/// domain tag at `runtime_index`, after tracking moves, zeroing, address loads,
/// and calls (which clobber the volatile registers).
pub fn preserves_ascii_domain_argument(instructions: &[Instruction], runtime_index: usize) -> bool {
    let mut tags: BTreeMap<String, &'static str> = BTreeMap::new();
    tags.insert("rcx".to_string(), "domain");
    for (index, ins) in instructions.iter().enumerate().take(runtime_index + 1) {
        if index == runtime_index {
            return tags.get("rcx").copied() == Some("domain");
        }
        if ins.is("mov") && ins.operands.len() == 2 && ins.operands[0].raw_reg().is_some() {
            let dest = reg_of(&ins.operands[0]).unwrap_or_default();
            let src = reg_of(&ins.operands[1]).unwrap_or_default();
            match tags.get(&src).copied() {
                Some(tag) => {
                    tags.insert(dest, tag);
                }
                None => {
                    tags.remove(&dest);
                }
            }
        } else if (ins.is("xor") || ins.is("lea")) && !ins.operands.is_empty() && ins.operands[0].raw_reg().is_some() {
            tags.remove(&reg_of(&ins.operands[0]).unwrap_or_default());
        } else if ins.is("call") {
            for name in ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"] {
                tags.remove(name);
            }
        }
    }
    false
}

/// Port of `_global_getter`: a two-instruction `mov rax, [rip+cell]; ret`
/// returning the writable cell.
pub fn global_getter(image: &Image, body: &[Instruction]) -> Option<i64> {
    if body.len() != 2 || !body[0].is("mov") || !body[1].is("ret") {
        return None;
    }
    let mv = &body[0];
    if mv.operands.len() != 2 || reg_of(&mv.operands[0]).as_deref() != Some("rax") || mv.operands[1].size != 8 {
        return None;
    }
    let cell = image.cell_i(mv, &mv.operands[1])?;
    if image.writable_i(cell) { Some(cell) } else { None }
}

/// The critical-anchor semantic validation. Mirrors `_validate_loaded_anchors`.
///
/// `mapping` maps canonical names to export names. `exports` maps export names to RVAs.
pub fn validate_critical_anchors(image: &Image, exports: &BTreeMap<String, u64>, mapping: &BTreeMap<String, String>) -> Result<Vec<Check>> {
    let missing: Vec<&str> = REQUIRED
        .iter()
        .copied()
        .filter(|name| !mapping.get(*name).is_some_and(|alias| exports.contains_key(alias)))
        .collect();
    if !missing.is_empty() {
        return anchor_error(format!("Critical native API anchors are missing: {}", missing.join(", ")));
    }
    let mut bodies: BTreeMap<&str, (u64, Vec<Instruction>)> = BTreeMap::new();
    for name in REQUIRED {
        let rva = exports[&mapping[name]];
        bodies.insert(name, function_body(image, rva)?);
    }
    let mut evidence = Vec::new();

    let (ascii_root, ascii_body) = bodies["il2cpp_init"].clone();
    let (utf_root, utf_body) = bodies["il2cpp_init_utf16"].clone();
    let ascii_init = locale_and_runtime(image, &ascii_body)?;
    let utf_init = locale_and_runtime(image, &utf_body)?;
    if ascii_init.locale_target != utf_init.locale_target || ascii_init.runtime_target != utf_init.runtime_target {
        return anchor_error("ASCII and UTF16 initialization do not share their locale and runtime initialization functions");
    }
    if !preserves_ascii_domain_argument(&ascii_body, ascii_init.runtime_index) {
        return anchor_error("ASCII initialization does not forward its original domain-name argument");
    }
    if !utf_body[..utf_init.locale_index].iter().any(|ins| direct_target(image, ins).is_some()) {
        return anchor_error("UTF16 initialization has no string conversion before shared initialization");
    }
    evidence.push(Check {
        api: Some("il2cpp_init".into()),
        apis: vec![],
        check: "forwards-domain-through-locale-setup-to-bool-runtime-init".into(),
        fields: vec![
            kv("function_rva", hex(ascii_root)),
            kv("runtime_init_rva", hex_i(ascii_init.runtime_target)),
            kv("locale_function_rva", hex_i(ascii_init.locale_target)),
        ],
    });
    evidence.push(Check {
        api: Some("il2cpp_init_utf16".into()),
        apis: vec![],
        check: "converts-string-and-shares-ascii-runtime-init".into(),
        fields: vec![kv("function_rva", hex(utf_root))],
    });

    // Memory pool: paired getter/setter over one global.
    let (getter_root, getter) = bodies["il2cpp_memory_pool_get_region_size"].clone();
    let (setter_root, setter) = bodies["il2cpp_memory_pool_set_region_size"].clone();
    let pool_cell = global_getter(image, &getter);
    let mut setter_cell: Option<i64> = None;
    if setter.len() == 2
        && setter[0].is("mov")
        && setter[1].is("ret")
        && setter[0].operands.len() == 2
        && setter[0].operands[0].size == 8
        && reg_of(&setter[0].operands[1]).as_deref() == Some("rcx")
    {
        setter_cell = image.cell_i(&setter[0], &setter[0].operands[0]);
    }
    let Some(pool_cell) = pool_cell.filter(|c| Some(*c) == setter_cell) else {
        return anchor_error("Memory-pool size setter/getter do not access the same writable native value");
    };
    evidence.push(Check {
        api: Some("il2cpp_memory_pool_get_region_size".into()),
        apis: vec![],
        check: "paired-size-getter-setter-share-global".into(),
        fields: vec![
            kv("getter_rva", hex(getter_root)),
            kv("setter_rva", hex(setter_root)),
            kv("global_rva", hex_i(pool_cell)),
        ],
    });

    // Corlib: pointer singleton distinct from the pool, initialized by Runtime::Init.
    let (corlib_root, corlib_body) = bodies["il2cpp_get_corlib"].clone();
    let corlib_cell = global_getter(image, &corlib_body);
    let Some(corlib_cell) = corlib_cell.filter(|c| *c != pool_cell) else {
        return anchor_error("The corlib getter is not a distinct pointer singleton getter");
    };
    let runtime_target = u64::try_from(ascii_init.runtime_target).ok();
    let (runtime_root, runtime_body) = match runtime_target {
        Some(rva) => function_body(image, rva)?,
        None => return anchor_error("Runtime initialization target is outside the image"),
    };
    let writes_corlib = runtime_body.iter().any(|ins| {
        ins.is("mov") && ins.operands.len() == 2 && image.cell_i(ins, &ins.operands[0]) == Some(corlib_cell)
    });
    if !writes_corlib {
        return anchor_error("Runtime initialization does not initialize the corlib singleton returned by its API");
    }
    evidence.push(Check {
        api: Some("il2cpp_get_corlib".into()),
        apis: vec![],
        check: "pointer-singleton-initialized-by-runtime-init".into(),
        fields: vec![
            kv("function_rva", hex(corlib_root)),
            kv("global_rva", hex_i(corlib_cell)),
            kv("writer_rva", hex(runtime_root)),
        ],
    });

    // Domain: either a lazily-initialized pointer singleton or a static address.
    let (domain_root, domain_body) = bodies["il2cpp_domain_get"].clone();
    let mut global_loads: Vec<i64> = Vec::new();
    let mut global_stores: Vec<i64> = Vec::new();
    for ins in &domain_body {
        if ins.is("mov") && ins.operands.len() == 2 {
            let (dest, src) = (&ins.operands[0], &ins.operands[1]);
            if let Some(cell) = image.cell_i(ins, src) {
                if reg_of(dest).as_deref() == Some("rax") {
                    global_loads.push(cell);
                }
            }
            if let Some(cell) = image.cell_i(ins, dest) {
                if reg_of(src).as_deref() == Some("rax") {
                    global_stores.push(cell);
                }
            }
        }
    }
    let mut shared: Vec<i64> = global_loads.iter().copied().filter(|c| global_stores.contains(c)).collect();
    shared.sort_unstable();
    shared.dedup();
    let guarded = domain_body.iter().any(|ins| {
        ins.is("test")
            && ins.operands.len() == 2
            && reg_of(&ins.operands[0]).as_deref() == Some("rax")
            && reg_of(&ins.operands[1]).as_deref() == Some("rax")
    });
    let (domain_cell, domain_kind) = if shared.len() == 1 && guarded {
        let cell = shared[0];
        if !image.writable_i(cell) || global_loads.last().copied() != Some(cell) {
            return anchor_error("Domain singleton return does not match the initialized value");
        }
        (cell, "lazily-initialized-pointer-singleton")
    } else if domain_body.len() == 2
        && domain_body[0].is("lea")
        && domain_body[1].is("ret")
        && domain_body[0].op(0).and_then(reg_of).as_deref() == Some("rax")
    {
        let cell = image.cell_i(&domain_body[0], &domain_body[0].operands[1]);
        match cell {
            Some(c) if image.writable_i(c) => (c, "static-domain-singleton-address"),
            _ => return anchor_error("Static domain API does not return writable native singleton storage"),
        }
    } else {
        return anchor_error("Domain getter does not match a supported native singleton implementation");
    };
    if domain_cell == pool_cell || domain_cell == corlib_cell {
        return anchor_error("Domain, corlib, and allocator configuration globals are not distinct");
    }
    evidence.push(Check {
        api: Some("il2cpp_domain_get".into()),
        apis: vec![],
        check: domain_kind.into(),
        fields: vec![kv("function_rva", hex(domain_root)), kv("global_rva", hex_i(domain_cell))],
    });

    // Runtime::Invoke: null-guarded clear of the exception output, then forwarding.
    let (invoke_root, invoke_body) = bodies["il2cpp_runtime_invoke"].clone();
    let clear_index = invoke_body.iter().position(|ins| {
        ins.is("mov")
            && ins.operands.len() == 2
            && ins.operands[0].is_mem_base("r9")
            && ins.operands[0].mem_ref().is_some_and(|m| m.disp == 0)
            && ins.operands[0].size == 8
            && ins.operands[1].imm_value() == Some(0)
    });
    let Some(clear_index) = clear_index else {
        return anchor_error("Runtime::Invoke does not clear its fourth exception-output argument");
    };
    let preceding = &invoke_body[clear_index.saturating_sub(5)..clear_index];
    if !preceding.iter().any(|ins| {
        ins.is("test")
            && ins.operands.len() == 2
            && reg_of(&ins.operands[0]).as_deref() == Some("r9")
            && reg_of(&ins.operands[1]).as_deref() == Some("r9")
    }) {
        return anchor_error("Runtime::Invoke exception-output clear is not null-guarded");
    }
    let mut forward = false;
    for index in clear_index + 1..invoke_body.len() {
        if direct_target(image, &invoke_body[index]).is_none() {
            continue;
        }
        let before = &invoke_body[(clear_index + 1).max(index.saturating_sub(4))..index];
        let setup: Vec<String> = before
            .iter()
            .filter(|p| p.is("mov") && p.operands.len() == 2 && p.operands[0].raw_reg().is_some() && p.operands[1].raw_reg().is_some())
            .filter_map(|p| reg_of(&p.operands[0]))
            .collect();
        if ["rcx", "rdx", "r8"].iter().all(|r| setup.iter().any(|s| s == r)) {
            forward = true;
            break;
        }
    }
    if !forward {
        return anchor_error("Runtime::Invoke does not forward method, receiver, and argument pointers together");
    }
    evidence.push(Check {
        api: Some("il2cpp_runtime_invoke".into()),
        apis: vec![],
        check: "four-pointer-ABI-null-guarded-exception-output-and-forwarding".into(),
        fields: vec![kv("function_rva", hex(invoke_root))],
    });
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insn::Operand;
    use crate::testkit::{FakeImage};

    const BASE: u64 = 0x1_4000_0000;

    fn ins(addr: u64, size: u64, m: &str, ops: Vec<Operand>) -> Instruction {
        Instruction::new(BASE + addr, size, m, ops)
    }

    /// `xor ecx,ecx; lea rdx,[empty]; call locale; call runtime; movzx eax,al; ret`
    /// with `empty` a non-writable, NUL-filled cell.
    fn locale_body() -> (FakeImage, Vec<Instruction>) {
        let empty = 0x5000u64;
        let lea_at = 0x1002u64;
        let disp = empty as i64 - (lea_at as i64 + 7);
        let img = FakeImage::new(BASE, 0x10000)
            .section(0x1000, 0x1000, true, false)
            .section(0x5000, 0x100, false, false)
            .put_bytes(0x5000, &[0u8; 16]);
        let body = vec![
            ins(0x1000, 2, "xor", vec![Operand::reg("ecx", 4), Operand::reg("ecx", 4)]),
            ins(lea_at, 7, "lea", vec![Operand::reg("rdx", 8), Operand::mem(Some("rip"), None, disp, 0)]),
            ins(0x1009, 5, "call", vec![Operand::imm((BASE + 0x2000) as i64, 8)]),
            ins(0x100e, 5, "call", vec![Operand::imm((BASE + 0x3000) as i64, 8)]),
            ins(0x1013, 3, "movzx", vec![Operand::reg("eax", 4), Operand::reg("al", 1)]),
            ins(0x1016, 1, "ret", vec![]),
        ];
        (img, body)
    }

    #[test]
    fn locale_then_bool_runtime_init_is_recognized() {
        let (img, body) = locale_body();
        let image = Image::new(&img);
        let found = locale_and_runtime(&image, &body).unwrap();
        assert_eq!(found.locale_target, 0x2000);
        assert_eq!(found.runtime_target, 0x3000);
        assert_eq!(found.locale_index, 2);
        assert_eq!(found.runtime_index, 3);
    }

    #[test]
    fn locale_without_bool_return_is_refused() {
        let (img, mut body) = locale_body();
        body[4] = ins(0x1013, 3, "mov", vec![Operand::reg("eax", 4), Operand::reg("ebx", 4)]);
        let image = Image::new(&img);
        let err = locale_and_runtime(&image, &body).unwrap_err();
        assert!(matches!(err, Error::Anchor(_)));
    }

    #[test]
    fn domain_argument_survives_only_without_clobber() {
        // Untouched rcx is still the domain argument at the runtime call.
        let keep = vec![
            ins(0x1000, 2, "xor", vec![Operand::reg("eax", 4), Operand::reg("eax", 4)]),
            ins(0x1002, 5, "call", vec![Operand::imm(0, 8)]),
        ];
        assert!(preserves_ascii_domain_argument(&keep, 1));
        // `mov rcx, rdx` replaces the domain pointer with an untagged value.
        let clobber = vec![
            ins(0x1000, 3, "mov", vec![Operand::reg("rcx", 8), Operand::reg("rdx", 8)]),
            ins(0x1003, 5, "call", vec![Operand::imm(0, 8)]),
        ];
        assert!(!preserves_ascii_domain_argument(&clobber, 1));
        // A call clobbers rcx before the runtime call.
        let call_first = vec![
            ins(0x1000, 5, "call", vec![Operand::imm(0, 8)]),
            ins(0x1005, 5, "call", vec![Operand::imm(0, 8)]),
        ];
        assert!(!preserves_ascii_domain_argument(&call_first, 1));
    }

    #[test]
    fn global_getter_needs_a_writable_pointer_cell() {
        let rva = 0x1000u64;
        let cell = 0x9000i64;
        let img = FakeImage::new(BASE, 0x10000)
            .section(0x1000, 0x1000, true, false)
            .section(0x9000, 0x100, false, true);
        let image = Image::new(&img);
        let getter = vec![
            ins(rva, 7, "mov", vec![Operand::reg("rax", 8), Operand::mem(Some("rip"), None, cell - (rva as i64 + 7), 8)]),
            ins(rva + 7, 1, "ret", vec![]),
        ];
        assert_eq!(global_getter(&image, &getter), Some(cell));
        // Same shape, but the cell is read-only: not a singleton.
        let img_ro = FakeImage::new(BASE, 0x10000)
            .section(0x1000, 0x1000, true, false)
            .section(0x9000, 0x100, false, false);
        assert_eq!(global_getter(&Image::new(&img_ro), &getter), None);
    }

    #[test]
    fn missing_critical_anchor_is_named_in_the_refusal() {
        let img = FakeImage::new(BASE, 0x10000).section(0x1000, 0x1000, true, false);
        let image = Image::new(&img);
        let exports = BTreeMap::new();
        let mapping = BTreeMap::new();
        let err = validate_critical_anchors(&image, &exports, &mapping).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("Critical native API anchors are missing"), "{text}");
        assert!(text.contains("il2cpp_init"), "{text}");
        assert!(text.contains("il2cpp_runtime_invoke"), "{text}");
    }
}

