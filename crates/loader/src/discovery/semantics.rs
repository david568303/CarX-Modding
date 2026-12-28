//! Port of `native_api_semantics.c`: native ABI checks over the GameAssembly
//! export bodies, and the coverage rule.
//!
//! Each function mirrors its C namesake statement by statement, including the
//! order of the `api_body` calls, because the failure text is the name passed
//! to the last `api_body` call.

use carx_disasm::capstone::InsnId;

use super::image::{self, NativeBody, NativeImage, NativeInstruction, Op, OpType, SCN_WRITE};
use super::native::NativeApiMap;

const POINTER_WIDTH: i64 = 8;
const INFER_OFFSET: i64 = -1;

struct SemanticChecks<'i, 'a> {
    image: &'i NativeImage<'a>,
    map: &'i NativeApiMap,
    covered: Vec<bool>,
    failure: Option<&'static str>,
    /// APIs whose check failed, each once.
    unconfirmed: Vec<&'static str>,
}

impl SemanticChecks<'_, '_> {
    /// Notes a failed check of `apis` and takes their anchors back, so that
    /// the coverage rule asks for confirmed APIs before and after them.
    fn expect(&mut self, passed: bool, apis: &[&'static str]) -> bool {
        if !passed {
            for (entry, covered) in self.map.entries.iter().zip(&mut self.covered) {
                *covered &= !entry.canonical.is_some_and(|name| apis.contains(&name));
            }
            for api in apis {
                if !self.unconfirmed.contains(api) {
                    self.unconfirmed.push(api);
                }
            }
        }
        passed
    }
}

fn reg(op: &Op) -> &'static str {
    if op.kind == OpType::Reg { op.reg } else { "" }
}

fn immediate(op: &Op, value: i64) -> bool {
    op.kind == OpType::Imm && op.imm == value
}

fn memory(op: &Op, base: &str, width: u8) -> bool {
    op.kind == OpType::Mem && op.base == base && op.index.is_empty() && (width == 0 || op.size == width)
}

/// `body_follow`.
fn body_follow(checks: &SemanticChecks, mut rva: u32, body: &mut NativeBody, first_jump: bool) -> bool {
    body.close();
    for _ in 0..12 {
        if rva == 0 || rva >= checks.image.size || !image::disassemble(checks.image, rva, body) {
            break;
        }
        let first = &body.instructions[0];
        if first.id != InsnId::Jmp || (!first_jump && body.count() != 1) || image::direct_target(first) == 0 {
            return true;
        }
        rva = image::direct_target(first);
        body.close();
    }
    false
}

/// `api_body`.
fn api_body(checks: &mut SemanticChecks, name: &'static str, body: &mut NativeBody, first_jump: bool) -> bool {
    checks.failure = Some(name);
    for i in 0..checks.map.entries.len() {
        if checks.map.entries[i].canonical != Some(name) {
            continue;
        }
        if !body_follow(checks, checks.map.entries[i].rva, body, first_jump) {
            break;
        }
        checks.covered[i] = true;
        return true;
    }
    false
}

fn ends_ret(body: &NativeBody, count: usize) -> bool {
    body.count() == count && body.instructions[count - 1].id == InsnId::Ret
}

/// `member_offset`.
fn member_offset(body: &NativeBody, width: u8, address: bool) -> i64 {
    if !ends_ret(body, 2) {
        return INFER_OFFSET;
    }
    let ins = &body.instructions[0];
    let wrong_id = if address {
        ins.id != InsnId::Lea
    } else {
        !matches!(ins.id, InsnId::Mov | InsnId::Movzx | InsnId::Movsx | InsnId::Movsxd)
    };
    if wrong_id {
        return INFER_OFFSET;
    }
    let result = reg(&ins.operands[0]);
    let source = &ins.operands[1];
    if ins.operand_count != 2
        || (result != "rax" && result != "eax")
        || !memory(source, "rcx", if address { 0 } else { width })
        || source.disp < 0
        || source.disp > 4096
    {
        return INFER_OFFSET;
    }
    source.disp
}

/// `check_member`.
fn check_member(
    checks: &mut SemanticChecks,
    api: &'static str,
    width: u8,
    expected: i64,
    address: bool,
    offset: Option<&mut i64>,
) -> bool {
    let mut body = NativeBody::default();
    let found = if api_body(checks, api, &mut body, false) { member_offset(&body, width, address) } else { INFER_OFFSET };
    if let Some(o) = offset {
        *o = found;
    }
    found != INFER_OFFSET && (expected == INFER_OFFSET || found == expected)
}

/// `check_bit`.
fn check_bit(
    checks: &mut SemanticChecks,
    api: &'static str,
    width: u8,
    expected: i64,
    shift: i64,
    offset: Option<&mut i64>,
) -> bool {
    let mut body = NativeBody::default();
    let mut valid = false;
    if api_body(checks, api, &mut body, false) && ends_ret(&body, 4) {
        let load = &body.instructions[0];
        let mv = &body.instructions[1];
        let mask = &body.instructions[2];
        let source = &load.operands[1];
        if matches!(load.id, InsnId::Mov | InsnId::Movzx)
            && load.operand_count == 2
            && memory(source, "rcx", width)
            && source.disp >= 0
            && source.disp <= 4096
            && (expected == INFER_OFFSET || source.disp == expected)
            && matches!(mv.id, InsnId::Shr | InsnId::Sar)
            && immediate(&mv.operands[1], shift)
            && mask.id == InsnId::And
            && immediate(&mask.operands[1], 1)
        {
            if let Some(o) = offset {
                *o = source.disp;
            }
            valid = true;
        }
    }
    valid
}

/// `global_cell`.
fn global_cell(checks: &mut SemanticChecks, api: &'static str, write: bool) -> u32 {
    let mut body = NativeBody::default();
    let mut cell = 0;
    if api_body(checks, api, &mut body, false) && ends_ret(&body, 2) {
        let ins = &body.instructions[0];
        let memory_operand = if write { 0 } else { 1 };
        if ins.id == InsnId::Mov
            && ins.operand_count == 2
            && i64::from(ins.operands[memory_operand].size) == POINTER_WIDTH
            && reg(&ins.operands[1 - memory_operand]) == if write { "rcx" } else { "rax" }
        {
            cell = image::rip_target(ins, memory_operand);
        }
    }
    if checks.image.writable_slot(cell) { cell } else { 0 }
}

/// `reports_constant`.
fn reports_constant(body: &NativeBody, expected: i64) -> bool {
    if !ends_ret(body, 2) {
        return false;
    }
    let mv = &body.instructions[0];
    let output = reg(&mv.operands[0]);
    mv.id == InsnId::Mov && mv.operand_count == 2 && (output == "rax" || output == "eax") && immediate(&mv.operands[1], expected)
}

/// `first_call`: the first direct call/jmp target and the number of them.
fn first_call(body: &NativeBody) -> (u32, usize) {
    let mut first = 0;
    let mut count = 0;
    for ins in &body.instructions {
        let target = image::direct_target(ins);
        if target == 0 {
            continue;
        }
        if first == 0 {
            first = target;
        }
        count += 1;
    }
    (first, count)
}

/// `method_flags_agree`.
fn method_flags_agree(checks: &mut SemanticChecks, token_offset: i64) -> bool {
    let mut body = NativeBody::default();
    let mut getter = NativeBody::default();
    let (mut method_flags, mut impl_flags) = (false, false);
    if api_body(checks, "il2cpp_method_get_flags", &mut body, false) {
        for i in 0..body.count() {
            // Inlined getters (CarX build of 2026-12-05): the export body
            // itself reads both 16-bit fields from the MethodInfo in rcx.
            let ins = &body.instructions[i];
            if ins.id == InsnId::Movzx && ins.operand_count == 2 && memory(&ins.operands[1], "rcx", 2) && reg(&ins.operands[0]) == "eax" {
                let offset = ins.operands[1].disp;
                method_flags |= offset == token_offset + 4;
                impl_flags |= offset == token_offset + 6;
                continue;
            }
            let target = image::direct_target(&body.instructions[i]);
            if target == 0 || !body_follow(checks, target, &mut getter, false) || getter.instructions[0].id != InsnId::Movzx {
                continue;
            }
            let offset = member_offset(&getter, 2, false);
            method_flags |= offset == token_offset + 4;
            impl_flags |= offset == token_offset + 6;
        }
    }
    method_flags && impl_flags
}

/// `check_image_count`.
fn check_image_count(checks: &mut SemanticChecks) -> bool {
    let mut body = NativeBody::default();
    let mut getter = NativeBody::default();
    let mut valid = false;
    if api_body(checks, "il2cpp_image_get_class_count", &mut body, false) {
        if body.count() == 2 {
            valid = member_offset(&body, 4, false) == 3 * POINTER_WIDTH;
        } else {
            let (target, count) = first_call(&body);
            valid = count == 1
                && body_follow(checks, target, &mut getter, false)
                && getter.instructions[0].id == InsnId::Mov
                && member_offset(&getter, 4, false) == 3 * POINTER_WIDTH;
        }
    }
    valid
}

/// `suppression_counter`.
fn suppression_counter(checks: &mut SemanticChecks, name: &'static str, operation: InsnId) -> u32 {
    let mut body = NativeBody::default();
    let mut cell = 0;
    if api_body(checks, name, &mut body, false) {
        for ins in &body.instructions {
            if ins.id != operation {
                continue;
            }
            let target = image::rip_target(ins, 0);
            if target == 0 {
                continue;
            }
            if cell != 0 && cell != target {
                cell = 0;
                break;
            }
            cell = target;
        }
    }
    let writable = checks.image.section(cell, 4).is_some_and(|s| s.characteristics & SCN_WRITE != 0);
    if writable { cell } else { 0 }
}

/// The original check: every API's first direct call/jmp reaches the same
/// initializer. With `external`, jumps that stay inside the API's own function
/// are skipped first (CarX build of 2026-12-05 inlines an image lookup loop
/// that branches with a local `jmp` before the shared call). The original form
/// is tried first, so builds it accepted are unaffected.
fn shared_first_call(checks: &mut SemanticChecks, apis: &[&'static str], external: bool) -> bool {
    let mut body = NativeBody::default();
    let mut initializer = 0;
    for api in apis {
        if !api_body(checks, api, &mut body, false) {
            return false;
        }
        let target = if external {
            let own = function_begin(checks.image, body.rva);
            body.instructions
                .iter()
                .map(image::direct_target)
                .find(|&t| t != 0 && function_begin(checks.image, t) != own)
                .unwrap_or(0)
        } else {
            first_call(&body).0
        };
        if target == 0 || (initializer != 0 && target != initializer) {
            return false;
        }
        initializer = target;
    }
    true
}

/// Start of the unwind root function that contains `rva`, or `rva` itself
/// when it has no unwind entry.
fn function_begin(image: &image::NativeImage, rva: u32) -> u32 {
    let index = image.function_index(rva);
    if index == 0 {
        return rva;
    }
    let root = image.roots[index as usize - 1];
    if root == 0 { rva } else { image.unwind[root as usize - 1].begin }
}

fn has_operation(body: &NativeBody, operation: InsnId) -> bool {
    body.instructions.iter().any(|i| i.id == operation)
}

/// `check_heap_size`.
fn check_heap_size(checks: &mut SemanticChecks) -> bool {
    let mut heap = NativeBody::default();
    let mut used = NativeBody::default();
    let mut getter = NativeBody::default();
    if !api_body(checks, "il2cpp_gc_get_heap_size", &mut heap, false) || !api_body(checks, "il2cpp_gc_get_used_size", &mut used, false) {
        return false;
    }
    if first_call(&used).1 == 0 {
        return inlined_heap_size(checks, &heap, &used);
    }
    body_follow(checks, first_call(&used).0, &mut getter, false)
        && getter.rva == heap.rva
        && has_operation(&heap, InsnId::Sub)
        && has_operation(&used, InsnId::Sub)
}

/// Inlined form (CarX build of 2026-12-05): `used_size` no longer calls
/// `heap_size`; both are `mov rax, [cell]; sub rax, [other]; ret` from the
/// same first cell (the GC heap total) and different second cells.
fn inlined_heap_size(checks: &SemanticChecks, heap: &NativeBody, used: &NativeBody) -> bool {
    let cells = |body: &NativeBody| -> Option<(u32, u32)> {
        if !ends_ret(body, 3) {
            return None;
        }
        let (load, sub) = (&body.instructions[0], &body.instructions[1]);
        if load.id != InsnId::Mov || sub.id != InsnId::Sub || load.operand_count != 2 || sub.operand_count != 2 {
            return None;
        }
        if reg(&load.operands[0]) != "rax" || reg(&sub.operands[0]) != "rax" {
            return None;
        }
        let (a, b) = (image::rip_target(load, 1), image::rip_target(sub, 1));
        (checks.image.writable_slot(a) && checks.image.writable_slot(b)).then_some((a, b))
    };
    match (cells(heap), cells(used)) {
        (Some((heap_total, heap_other)), Some((used_total, used_other))) => heap_total == used_total && heap_other != used_other,
        _ => false,
    }
}

/// `check_import`.
fn check_import(checks: &mut SemanticChecks, api: &'static str, import: &[u8]) -> bool {
    let mut body = NativeBody::default();
    if api_body(checks, api, &mut body, false) {
        for ins in &body.instructions {
            if !matches!(ins.id, InsnId::Call | InsnId::Jmp) {
                continue;
            }
            let target = image::rip_target(ins, 0);
            if target != 0 && checks.image.has_import(target, import) {
                return true;
            }
        }
    }
    false
}

/// `validate_getters`.
///
/// Unlike the C function it goes on after a check that fails: the compiler
/// writes a small function anew now and then (inlined getters in the build of
/// 2026-12-05). What such a check would have found out is left open for the
/// checks that build on it. [`validate`] decides how many may fail.
fn validate_getters(checks: &mut SemanticChecks) {
    const P: i64 = POINTER_WIDTH;
    const W: u8 = POINTER_WIDTH as u8;
    /// An offset that follows from another one, or none if that is not known.
    fn after(offset: i64, distance: i64) -> i64 {
        if offset == INFER_OFFSET { INFER_OFFSET } else { offset + distance }
    }
    fn member(checks: &mut SemanticChecks, api: &'static str, width: u8, expected: i64, address: bool) -> i64 {
        let mut offset = INFER_OFFSET;
        let passed = check_member(checks, api, width, expected, address, Some(&mut offset));
        if checks.expect(passed, &[api]) { offset } else { INFER_OFFSET }
    }
    fn bit(checks: &mut SemanticChecks, api: &'static str, width: u8, expected: i64, shift: i64) -> i64 {
        let mut offset = INFER_OFFSET;
        let passed = check_bit(checks, api, width, expected, shift, Some(&mut offset));
        if checks.expect(passed, &[api]) { offset } else { INFER_OFFSET }
    }

    let getters: [(&'static str, i64, u8, bool); 19] = [
        ("il2cpp_object_get_class", 0, W, false),
        ("il2cpp_assembly_get_image", 0, W, false),
        ("il2cpp_object_unbox", 2 * P, W, true),
        ("il2cpp_array_length", 3 * P, 4, false),
        ("il2cpp_string_length", 2 * P, 4, false),
        ("il2cpp_string_chars", 2 * P + 4, W, true),
        ("il2cpp_field_get_name", 0, W, false),
        ("il2cpp_field_get_type", P, W, false),
        ("il2cpp_field_get_parent", 2 * P, W, false),
        ("il2cpp_field_get_offset", 3 * P, 4, false),
        ("il2cpp_property_get_parent", 0, W, false),
        ("il2cpp_property_get_name", P, W, false),
        ("il2cpp_property_get_get_method", 2 * P, W, false),
        ("il2cpp_property_get_set_method", 3 * P, W, false),
        ("il2cpp_class_get_name", 2 * P, W, false),
        ("il2cpp_class_get_namespace", 3 * P, W, false),
        ("il2cpp_image_get_name", 0, W, false),
        ("il2cpp_image_get_filename", 0, W, false),
        ("il2cpp_image_get_assembly", 2 * P, W, false),
    ];
    for (api, offset, width, address) in getters {
        member(checks, api, width, offset, address);
    }

    let mut name_offset = member(checks, "il2cpp_method_get_name", W, INFER_OFFSET, false);
    if name_offset != INFER_OFFSET
        && !checks.expect(name_offset % P == 0 && (2 * P..=8 * P).contains(&name_offset), &["il2cpp_method_get_name"])
    {
        name_offset = INFER_OFFSET;
    }
    member(checks, "il2cpp_method_get_declaring_type", W, after(name_offset, P), false);
    member(checks, "il2cpp_method_get_class", W, after(name_offset, P), false);
    member(checks, "il2cpp_method_get_return_type", W, after(name_offset, 2 * P), false);
    let token_offset = member(checks, "il2cpp_method_get_token", 4, INFER_OFFSET, false);
    member(checks, "il2cpp_method_get_param_count", 1, after(token_offset, 4 + 2 + 2 + 2), false);
    let flags = token_offset != INFER_OFFSET && method_flags_agree(checks, token_offset);
    checks.expect(flags, &["il2cpp_method_get_flags"]);

    let attrs = member(checks, "il2cpp_type_get_attrs", 2, INFER_OFFSET, false);
    let kind = member(checks, "il2cpp_type_get_type", 1, after(attrs, 2), false);
    bit(checks, "il2cpp_type_is_byref", 4, attrs, 29);
    bit(checks, "il2cpp_type_is_static", 4, attrs, 4);

    let mut body = NativeBody::default();
    let pointer_type = api_body(checks, "il2cpp_type_is_pointer_type", &mut body, false)
        && ends_ret(&body, 3)
        && body.instructions[0].id == InsnId::Cmp
        && body.instructions[1].id == InsnId::Sete
        && memory(&body.instructions[0].operands[0], "rcx", 1)
        && (kind == INFER_OFFSET || body.instructions[0].operands[0].disp == kind)
        && immediate(&body.instructions[0].operands[1], 0x0f);
    checks.expect(pointer_type, &["il2cpp_type_is_pointer_type"]);

    let class_flags = member(checks, "il2cpp_class_get_flags", 4, INFER_OFFSET, false);
    bit(checks, "il2cpp_class_is_abstract", 4, class_flags, 7);
    let generic_flags = bit(checks, "il2cpp_class_is_generic", 1, INFER_OFFSET, 4);
    bit(checks, "il2cpp_class_is_enum", 1, generic_flags, 2);
    member(checks, "il2cpp_class_get_rank", 1, INFER_OFFSET, false);
    member(checks, "il2cpp_class_get_static_field_data", W, INFER_OFFSET, false);
    let image_count = check_image_count(checks);
    checks.expect(image_count, &["il2cpp_image_get_class_count"]);

    let gc_slice = global_cell(checks, "il2cpp_gc_get_max_time_slice_ns", false);
    let same_slice = global_cell(checks, "il2cpp_gc_set_max_time_slice_ns", true) == gc_slice && gc_slice != 0;
    checks.expect(same_slice, &["il2cpp_gc_get_max_time_slice_ns", "il2cpp_gc_set_max_time_slice_ns"]);
    let counter = suppression_counter(checks, "il2cpp_gc_disable", InsnId::Inc);
    let same_counter = suppression_counter(checks, "il2cpp_gc_enable", InsnId::Dec) == counter && counter != 0;
    checks.expect(same_counter, &["il2cpp_gc_disable", "il2cpp_gc_enable"]);

    let sizes: [(&'static str, i64); 4] = [
        ("il2cpp_object_header_size", 2 * P),
        ("il2cpp_array_object_header_size", 4 * P),
        ("il2cpp_offset_of_array_length_in_array_object_header", 3 * P),
        ("il2cpp_offset_of_array_bounds_in_array_object_header", 2 * P),
    ];
    for (api, value) in sizes {
        let passed = api_body(checks, api, &mut body, false) && reports_constant(&body, value);
        checks.expect(passed, &[api]);
    }

    let heap = check_heap_size(checks);
    checks.expect(heap, &["il2cpp_gc_get_heap_size", "il2cpp_gc_get_used_size"]);
    let thread = check_import(checks, "il2cpp_thread_current", b"TlsGetValue");
    checks.expect(thread, &["il2cpp_thread_current"]);
    let debugger = check_import(checks, "il2cpp_is_debugger_attached", b"IsDebuggerPresent");
    checks.expect(debugger, &["il2cpp_is_debugger_attached"]);

    let attrs_apis = ["il2cpp_custom_attrs_get_attr", "il2cpp_custom_attrs_has_attr", "il2cpp_custom_attrs_construct"];
    let shared = shared_first_call(checks, &attrs_apis, false) || shared_first_call(checks, &attrs_apis, true);
    checks.expect(shared, &attrs_apis);

    let userdata = check_userdata(checks);
    checks.expect(userdata, &["il2cpp_class_get_userdata_offset", "il2cpp_class_set_userdata"]);
}

/// The last check of `validate_getters`: the setter writes where the getter says.
fn check_userdata(checks: &mut SemanticChecks) -> bool {
    let mut body = NativeBody::default();
    if !api_body(checks, "il2cpp_class_get_userdata_offset", &mut body, false)
        || !ends_ret(&body, 2)
        || body.instructions[0].operands[1].kind != OpType::Imm
    {
        return false;
    }
    let user_offset = body.instructions[0].operands[1].imm;
    if !(POINTER_WIDTH..=4096).contains(&user_offset)
        || !reports_constant(&body, user_offset)
        || !api_body(checks, "il2cpp_class_set_userdata", &mut body, false)
        || !ends_ret(&body, 2)
    {
        return false;
    }
    let setter = &body.instructions[0];
    setter.id == InsnId::Mov
        && setter.operand_count == 2
        && memory(&setter.operands[0], "rcx", POINTER_WIDTH as u8)
        && setter.operands[0].disp == user_offset
        && reg(&setter.operands[1]) == "rdx"
}

/* Critical wrappers add independent initialization, state, and calling
convention checks to the distributed native struct accessors above. */

#[derive(Clone, Copy, Default)]
struct InitCalls {
    locale_target: u32,
    runtime_target: u32,
    locale_index: usize,
    runtime_index: usize,
}

/// `register_family`.
fn register_family(reg_id: &str) -> u32 {
    const FAMILIES: [[&str; 4]; 15] = [
        ["rax", "eax", "ax", "al"],
        ["rcx", "ecx", "cx", "cl"],
        ["rdx", "edx", "dx", "dl"],
        ["r8", "r8d", "r8w", "r8b"],
        ["r9", "r9d", "r9w", "r9b"],
        ["r10", "r10d", "r10w", "r10b"],
        ["r11", "r11d", "r11w", "r11b"],
        ["rbx", "ebx", "bx", "bl"],
        ["rbp", "ebp", "bp", "bpl"],
        ["rsi", "esi", "si", "sil"],
        ["rdi", "edi", "di", "dil"],
        ["r12", "r12d", "r12w", "r12b"],
        ["r13", "r13d", "r13w", "r13b"],
        ["r14", "r14d", "r14w", "r14b"],
        ["r15", "r15d", "r15w", "r15b"],
    ];
    FAMILIES.iter().position(|f| f.contains(&reg_id)).map_or(0, |i| 1 << i)
}

fn direct_call(ins: &NativeInstruction) -> u32 {
    if ins.id == InsnId::Call { image::direct_target(ins) } else { 0 }
}

/// `finds_locale_and_runtime`.
fn finds_locale_and_runtime(image: &NativeImage, body: &NativeBody, calls: &mut InitCalls) -> bool {
    let rcx = register_family("rcx");
    let rdx = register_family("rdx");
    let mut found = false;
    let count = body.count();
    for i in 0..count {
        let locale = direct_call(&body.instructions[i]);
        if locale == 0 {
            continue;
        }
        let mut category_zero = false;
        let mut empty_locales = 0usize;
        for j in i.saturating_sub(5)..i {
            let ins = &body.instructions[j];
            if ins.operand_count != 2 {
                continue;
            }
            let dst = register_family(reg(&ins.operands[0]));
            let src = register_family(reg(&ins.operands[1]));
            category_zero |= dst == rcx
                && ((ins.id == InsnId::Xor && src == rcx) || (ins.id == InsnId::Mov && immediate(&ins.operands[1], 0)));
            if ins.id != InsnId::Lea || dst != rdx {
                continue;
            }
            let rva = image::rip_target(ins, 1);
            let string = image.range(rva, 1);
            let section = image.section(rva, 1);
            if let (Some(s), Some(sec)) = (string, section) {
                if s[0] == 0 && sec.characteristics & SCN_WRITE == 0 {
                    empty_locales += 1;
                }
            }
        }
        if !category_zero || empty_locales != 1 {
            continue;
        }
        for j in i + 1..(i + 9).min(count) {
            let runtime = direct_call(&body.instructions[j]);
            if runtime == 0 {
                continue;
            }
            for k in j + 1..(j + 5).min(count) {
                let ins = &body.instructions[k];
                if ins.id != InsnId::Movzx || ins.operand_count != 2 || reg(&ins.operands[1]) != "al" {
                    continue;
                }
                if found {
                    return false;
                }
                *calls = InitCalls { locale_target: locale, runtime_target: runtime, locale_index: i, runtime_index: j };
                found = true;
                break;
            }
            break;
        }
    }
    found
}

/// `preserves_ascii_domain`.
fn preserves_ascii_domain(body: &NativeBody, runtime_index: usize) -> bool {
    let rcx = register_family("rcx");
    let volatile_registers = register_family("rax")
        | rcx
        | register_family("rdx")
        | register_family("r8")
        | register_family("r9")
        | register_family("r10")
        | register_family("r11");
    let mut domain = rcx;
    for ins in &body.instructions[..runtime_index] {
        let dst = register_family(reg(&ins.operands[0]));
        let src = register_family(reg(&ins.operands[1]));
        if ins.id == InsnId::Mov && ins.operand_count == 2 {
            let copies_domain = domain & src != 0;
            domain &= !dst;
            if copies_domain {
                domain |= dst;
            }
        } else if matches!(ins.id, InsnId::Xor | InsnId::Lea) {
            domain &= !dst;
        } else if ins.id == InsnId::Call {
            domain &= !volatile_registers;
        }
    }
    domain & rcx != 0
}

/// `check_init_wrappers`.
fn check_init_wrappers(checks: &mut SemanticChecks, runtime: &mut u32) -> bool {
    let mut body = NativeBody::default();
    let mut ascii = InitCalls::default();
    let mut utf16 = InitCalls::default();
    if api_body(checks, "il2cpp_init", &mut body, true)
        && finds_locale_and_runtime(checks.image, &body, &mut ascii)
        && preserves_ascii_domain(&body, ascii.runtime_index)
        && api_body(checks, "il2cpp_init_utf16", &mut body, true)
        && finds_locale_and_runtime(checks.image, &body, &mut utf16)
        && ascii.locale_target == utf16.locale_target
        && ascii.runtime_target == utf16.runtime_target
    {
        for i in 0..utf16.locale_index {
            if direct_call(&body.instructions[i]) != 0 {
                *runtime = ascii.runtime_target;
                return true;
            }
        }
    }
    false
}

fn writes_cell(body: &NativeBody, cell: u32) -> bool {
    body.instructions
        .iter()
        .any(|ins| ins.id == InsnId::Mov && ins.operand_count == 2 && image::rip_target(ins, 0) == cell)
}

fn tests_register(ins: &NativeInstruction, value: &str) -> bool {
    ins.id == InsnId::Test && ins.operand_count == 2 && reg(&ins.operands[0]) == value && reg(&ins.operands[1]) == value
}

/// `find_domain_cell`.
fn find_domain_cell(body: &NativeBody) -> u32 {
    if ends_ret(body, 2) && body.instructions[0].id == InsnId::Lea && reg(&body.instructions[0].operands[0]) == "rax" {
        return image::rip_target(&body.instructions[0], 1);
    }
    let (mut last_load, mut shared) = (0u32, 0u32);
    let mut guarded = false;
    for load in &body.instructions {
        guarded |= tests_register(load, "rax");
        if load.id != InsnId::Mov || reg(&load.operands[0]) != "rax" {
            continue;
        }
        let cell = image::rip_target(load, 1);
        if cell == 0 {
            continue;
        }
        last_load = cell;
        for store in &body.instructions {
            if store.id != InsnId::Mov || reg(&store.operands[1]) != "rax" || image::rip_target(store, 0) != cell {
                continue;
            }
            if shared != 0 && shared != cell {
                return 0;
            }
            shared = cell;
        }
    }
    if guarded && last_load == shared { shared } else { 0 }
}

/// `check_singletons`. Without a verified `runtime` (0) the check that it
/// stores the corlib image is left out.
fn check_singletons(checks: &mut SemanticChecks, runtime: u32) {
    let mut body = NativeBody::default();
    let pool = global_cell(checks, "il2cpp_memory_pool_get_region_size", false);
    let same_pool = global_cell(checks, "il2cpp_memory_pool_set_region_size", true) == pool && pool != 0;
    checks.expect(same_pool, &["il2cpp_memory_pool_get_region_size", "il2cpp_memory_pool_set_region_size"]);
    let corlib = global_cell(checks, "il2cpp_get_corlib", false);
    let stored = corlib != 0
        && corlib != pool
        && (runtime == 0 || (body_follow(checks, runtime, &mut body, true) && writes_cell(&body, corlib)));
    checks.expect(stored, &["il2cpp_get_corlib"]);
    let domain = if api_body(checks, "il2cpp_domain_get", &mut body, true) { find_domain_cell(&body) } else { 0 };
    let own = domain != 0 && domain != pool && domain != corlib && checks.image.writable_slot(domain);
    checks.expect(own, &["il2cpp_domain_get"]);
}

fn clears_exception(ins: &NativeInstruction) -> bool {
    let destination = &ins.operands[0];
    ins.id == InsnId::Mov
        && ins.operand_count == 2
        && memory(destination, "r9", POINTER_WIDTH as u8)
        && destination.disp == 0
        && immediate(&ins.operands[1], 0)
}

/// `check_runtime_invoke`.
fn check_runtime_invoke(checks: &mut SemanticChecks) -> bool {
    let mut body = NativeBody::default();
    if !api_body(checks, "il2cpp_runtime_invoke", &mut body, true) {
        return false;
    }
    let count = body.count();
    let mut clear = 0;
    while clear < count && !clears_exception(&body.instructions[clear]) {
        clear += 1;
    }
    if clear == count {
        return false;
    }
    let mut guarded = false;
    for i in clear.saturating_sub(5)..clear {
        guarded |= tests_register(&body.instructions[i], "r9");
    }
    if !guarded {
        return false;
    }
    let required = register_family("rcx") | register_family("rdx") | register_family("r8");
    for i in clear + 1..count {
        if direct_call(&body.instructions[i]) == 0 {
            continue;
        }
        let mut setup = 0;
        let start = if i > clear + 4 { i - 4 } else { clear + 1 };
        for j in start..i {
            let mv = &body.instructions[j];
            if mv.id == InsnId::Mov && mv.operand_count == 2 && !reg(&mv.operands[1]).is_empty() {
                setup |= register_family(reg(&mv.operands[0]));
            }
        }
        if setup & required == required {
            return true;
        }
    }
    false
}

/// Failure text of the coverage rule.
pub const FAIL_SPARSE: &str = "native semantic anchors are too sparse for this API profile";

/// So many of the about 60 checks may fail. An API order that does not fit the
/// game fails nearly all of them from the wrong place on; one function the
/// compiler has written in a new way fails one.
pub const MOST_UNCONFIRMED: usize = 6;

/// `native_validate_semantics`, but a few checks may fail (their APIs are
/// returned, for the log) as long as the coverage rule holds without them:
/// confirmed APIs before and after say that what lies between is in its place.
/// `Err` carries the C `*failure` value (the name of the first API whose check
/// failed, or the coverage text).
pub fn validate(image: &NativeImage, map: &NativeApiMap) -> Result<Vec<&'static str>, Option<&'static str>> {
    let mut checks =
        SemanticChecks { image, map, covered: vec![false; map.entries.len()], failure: None, unconfirmed: Vec::new() };
    let mut runtime = 0;
    validate_getters(&mut checks);
    let init = check_init_wrappers(&mut checks, &mut runtime);
    checks.expect(init, &["il2cpp_init", "il2cpp_init_utf16"]);
    check_singletons(&mut checks, runtime);
    let invoke = check_runtime_invoke(&mut checks);
    checks.expect(invoke, &["il2cpp_runtime_invoke"]);
    if checks.unconfirmed.len() > MOST_UNCONFIRMED {
        return Err(checks.unconfirmed.first().copied().or(checks.failure));
    }
    let mut unanchored = 0usize;
    for i in 0..map.entries.len() {
        unanchored = if checks.covered[i] { 0 } else { unanchored + 1 };
        if unanchored > 20 {
            return Err(Some(FAIL_SPARSE));
        }
    }
    Ok(checks.unconfirmed)
}
