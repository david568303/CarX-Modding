//! Port of `SemanticImage` and `_validate_getter_anchors` from
//! `canonical_api_schema.py`: native member accessors, flag bits, pointer
//! type tests, GC controls, object-layout reports, and the Windows import and
//! attribute-data relationships.
//!
//! RVAs are signed (`i64`) to match the Python arithmetic, which can produce
//! negative values before the in-image range check.

use std::collections::{BTreeMap, BTreeSet};

use crate::evidence::{Check, kv};
use crate::image::Image;
use crate::insn::Instruction;
use crate::json::{hex_i, int, num};
use crate::{Error, Result};

const POINTER: u64 = 8;
const RET: &str = "ret";

fn schema_error<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Schema(message.into()))
}

/// `api` or `il2cpp_api`.
pub fn full_name(api: &str) -> String {
    if api.starts_with("il2cpp_") { api.to_string() } else { format!("il2cpp_{api}") }
}

pub struct Semantic<'i, 'a> {
    image: &'i Image<'a>,
    exports: &'i BTreeMap<String, u64>,
    mapping: &'i BTreeMap<String, String>,
    pub checks: Vec<Check>,
}

impl<'i, 'a> Semantic<'i, 'a> {
    pub fn new(image: &'i Image<'a>, exports: &'i BTreeMap<String, u64>, mapping: &'i BTreeMap<String, String>) -> Self {
        Self { image, exports, mapping, checks: Vec::new() }
    }

    /// Body of the export for canonical `api`, after tail jumps.
    pub fn body(&self, api: &str) -> Result<(i64, Vec<Instruction>)> {
        let name = full_name(api);
        match self.mapping.get(&name).and_then(|alias| self.exports.get(alias)) {
            Some(&rva) => self.follow(rva as i64),
            None => schema_error(format!("Missing native anchor API: {name}")),
        }
    }

    /// Follow a `jmp imm` tail chain (single significant instruction) up to 12 hops.
    /// Returns the final RVA and its significant instructions.
    pub fn follow(&self, start: i64) -> Result<(i64, Vec<Instruction>)> {
        let mut seen = BTreeSet::new();
        let mut rva = start;
        for _ in 0..12 {
            if !self.image.in_image_i(rva) || !seen.insert(rva) {
                return schema_error("Invalid native API tail-call chain");
            }
            let significant: Vec<Instruction> = self
                .image
                .instructions(rva as u64)
                .iter()
                .filter(|i| !matches!(i.mnemonic.as_str(), "nop" | "endbr64"))
                .cloned()
                .collect();
            if significant.len() == 1 && significant[0].is("jmp") {
                if let Some(op) = significant[0].op(0).filter(|o| o.is_imm()) {
                    if let Some(next) = self.image.imm_i(op) {
                        rva = next;
                        continue;
                    }
                }
            }
            if significant.is_empty() {
                return schema_error("Native API body is empty");
            }
            return Ok((rva, significant));
        }
        schema_error("Native API tail-call chain is too deep")
    }

    /// Record a passed check.
    pub fn record(&mut self, names: &[&str], check: &str, fields: Vec<(&str, crate::json::Json)>) {
        self.checks.push(Check {
            api: None,
            apis: names.iter().map(|n| full_name(n)).collect(),
            check: check.to_string(),
            fields: fields.into_iter().map(|(k, v)| kv(k, v)).collect(),
        });
    }

    /// Direct `call`/`jmp imm` targets (signed) in `ins`.
    pub fn direct_calls(&self, ins: &[Instruction]) -> Vec<i64> {
        ins.iter()
            .filter(|i| (i.is("call") || i.is("jmp")) && i.op(0).is_some_and(|o| o.is_imm()))
            .filter_map(|i| self.image.imm_i(i.op(0)?))
            .collect()
    }

    /// Native member accessor `mov/movzx/... rax, [rcx+disp]; ret` (or `lea`
    /// for address accessors). Returns the displacement.
    pub fn member(&mut self, api: &str, size: u64, offset: Option<i64>, address: bool) -> Result<i64> {
        let (rva, ins) = self.body(api)?;
        if ins.len() != 2 || !ins[1].is(RET) {
            return schema_error(format!("{api} is not a pure native member accessor"));
        }
        let value = &ins[0];
        let allowed: &[&str] = if address { &["lea"] } else { &["mov", "movzx", "movsx", "movsxd"] };
        if !allowed.contains(&value.mnemonic.as_str()) || value.operands.len() != 2 {
            return schema_error(format!("{api} does not have the expected accessor operation"));
        }
        let (dest, src) = (&value.operands[0], &value.operands[1]);
        let Some(mem) = src.mem_ref() else {
            return schema_error(format!("{api} does not match its standard native member contract"));
        };
        let dest_ok = matches!(dest.raw_reg(), Some("rax" | "eax"));
        let base_ok = mem.base.as_deref() == Some("rcx") && mem.index.is_none();
        let width_ok = address || u64::from(src.size) == size;
        let offset_ok = offset.is_none_or(|o| mem.disp == o);
        if !dest_ok || !base_ok || !width_ok || !offset_ok {
            return schema_error(format!("{api} does not match its standard native member contract"));
        }
        let displacement = mem.disp;
        if !(0..=4096).contains(&displacement) {
            return schema_error(format!("{api} has an implausible native member displacement"));
        }
        let check = if address { "pure-member-address" } else { "pure-member-load" };
        self.record(
            &[api],
            check,
            vec![
                ("body_rva", hex_i(rva)),
                ("displacement", int(displacement)),
                ("width", num(size)),
            ],
        );
        Ok(displacement)
    }

    /// Native flag accessor `mov; shr/sar; and 1; ret`. Returns the displacement.
    pub fn bit(&mut self, api: &str, shift: i64, offset: Option<i64>, width: Option<u64>) -> Result<i64> {
        let (rva, ins) = self.body(api)?;
        if ins.len() != 4 || !ins[3].is(RET) {
            return schema_error(format!("{api} is not a pure native flag accessor"));
        }
        let (load, mv, mask) = (&ins[0], &ins[1], &ins[2]);
        if !matches!(load.mnemonic.as_str(), "mov" | "movzx") || load.operands.len() != 2 {
            return schema_error(format!("{api} has no flag load"));
        }
        let source = &load.operands[1];
        let Some(mem) = source.mem_ref() else {
            return schema_error(format!("{api} does not extract its documented flag bit"));
        };
        let ok = mem.base.as_deref() == Some("rcx")
            && mem.index.is_none()
            && offset.is_none_or(|o| mem.disp == o)
            && width.is_none_or(|w| u64::from(source.size) == w)
            && matches!(mv.mnemonic.as_str(), "shr" | "sar")
            && mv.op(1).and_then(|o| o.imm_value()) == Some(shift)
            && mask.is("and")
            && mask.op(1).and_then(|o| o.imm_value()) == Some(1);
        if !ok {
            return schema_error(format!("{api} does not extract its documented flag bit"));
        }
        self.record(
            &[api],
            "native-flag-bit",
            vec![
                ("body_rva", hex_i(rva)),
                ("displacement", int(mem.disp)),
                ("width", num(u64::from(source.size))),
                ("shift", int(shift)),
            ],
        );
        Ok(mem.disp)
    }

    /// `mov rax, [rip+cell]` (read) or `mov [rip+cell], rcx` (write). Returns the
    /// writable cell RVA (signed).
    pub fn global_access(&self, api: &str, write: bool, size: u8) -> Result<i64> {
        let (_, ins) = self.body(api)?;
        if ins.len() != 2 || !ins[1].is(RET) || !ins[0].is("mov") || ins[0].operands.len() != 2 {
            return schema_error(format!("{api} is not a pure global accessor"));
        }
        let (dest, src) = (&ins[0].operands[0], &ins[0].operands[1]);
        let (memory, register) = if write { (dest, src) } else { (src, dest) };
        let want_reg = if write { "rcx" } else { "rax" };
        let ok = memory.mem_ref().is_some_and(|m| m.base.as_deref() == Some("rip") && m.index.is_none())
            && memory.size == size
            && register.is_reg(want_reg);
        if !ok {
            return schema_error(format!("{api} does not match its native global contract"));
        }
        let cell = self.image.cell_i(&ins[0], memory).ok_or_else(|| Error::Schema(format!("{api} has no cell")))?;
        if !self.image.section_i(cell).is_some_and(|s| s.writable) {
            return schema_error(format!("{api} does not access writable runtime state"));
        }
        Ok(cell)
    }

    /// Port of `_validate_getter_anchors`.
    pub fn validate_getter_anchors(&mut self) -> Result<()> {
        let p = POINTER as i64;
        self.member("object_get_class", POINTER, Some(0), false)?;
        self.member("assembly_get_image", POINTER, Some(0), false)?;
        self.member("object_unbox", POINTER, Some(2 * p), true)?;
        self.member("array_length", 4, Some(3 * p), false)?;
        self.member("string_length", 4, Some(2 * p), false)?;
        self.member("string_chars", POINTER, Some(2 * p + 4), true)?;

        let fixed: [(&str, i64, u64); 13] = [
            ("field_get_name", 0, POINTER),
            ("field_get_type", p, POINTER),
            ("field_get_parent", 2 * p, POINTER),
            ("field_get_offset", 3 * p, 4),
            ("property_get_parent", 0, POINTER),
            ("property_get_name", p, POINTER),
            ("property_get_get_method", 2 * p, POINTER),
            ("property_get_set_method", 3 * p, POINTER),
            ("class_get_name", 2 * p, POINTER),
            ("class_get_namespace", 3 * p, POINTER),
            ("image_get_name", 0, POINTER),
            ("image_get_filename", 0, POINTER),
            ("image_get_assembly", 2 * p, POINTER),
        ];
        for (name, offset, size) in fixed {
            self.member(name, size, Some(offset), false)?;
        }

        // MethodInfo: infer the name prefix, then check adjacent members.
        let name_offset = self.member("method_get_name", POINTER, None, false)?;
        if name_offset % p != 0 || !(2 * p..=8 * p).contains(&name_offset) {
            return schema_error("MethodInfo name prefix is not a recognized native pointer layout");
        }
        self.member("method_get_declaring_type", POINTER, Some(name_offset + p), false)?;
        self.member("method_get_class", POINTER, Some(name_offset + p), false)?;
        self.member("method_get_return_type", POINTER, Some(name_offset + 2 * p), false)?;
        let token_offset = self.member("method_get_token", 4, None, false)?;
        let parameter_count = self.member("method_get_param_count", 1, None, false)?;
        if parameter_count != token_offset + 4 + 2 + 2 + 2 {
            return schema_error("MethodInfo token/flags/slot/parameter-count layout does not agree");
        }

        // Flags getters must refer to the token prefix.
        let (_, flags_body) = self.body("method_get_flags")?;
        let mut offsets: Vec<i64> = Vec::new();
        for target in self.direct_calls(&flags_body) {
            let (_, getter) = self.follow(target)?;
            if getter.len() == 2 && getter[1].is(RET) && getter[0].is("movzx") && getter[0].operands.len() == 2 {
                let src = &getter[0].operands[1];
                if let Some(mem) = src.mem_ref() {
                    if mem.base.as_deref() == Some("rcx") && mem.index.is_none() && src.size == 2 {
                        offsets.push(mem.disp);
                    }
                }
            }
        }
        if !offsets.contains(&(token_offset + 4)) || !offsets.contains(&(token_offset + 6)) {
            return schema_error("Method flag and implementation-flag getters do not agree with MethodInfo");
        }
        self.record(
            &["method_get_flags"],
            "method-flags-follow-token",
            vec![
                ("token_displacement", int(token_offset)),
                ("getter_displacements", crate::json::arr(offsets.iter().map(|o| int(*o)).collect())),
            ],
        );

        let type_attrs = self.member("type_get_attrs", 2, None, false)?;
        let type_kind = self.member("type_get_type", 1, Some(type_attrs + 2), false)?;
        self.bit("type_is_byref", 29, Some(type_attrs), Some(4))?;
        self.bit("type_is_static", 4, Some(type_attrs), Some(4))?;

        let (rva, pointer_body) = self.body("type_is_pointer_type")?;
        let ok_shape = pointer_body.len() == 3
            && pointer_body[0].is("cmp")
            && pointer_body[1].is("sete")
            && pointer_body[2].is(RET);
        if !ok_shape {
            return schema_error("Pointer-type test is not a native comparison");
        }
        let source = pointer_body[0].op(0);
        let constant = pointer_body[0].op(1);
        let src_ok = source.and_then(|s| s.mem_ref()).is_some_and(|m| {
            m.base.as_deref() == Some("rcx") && m.index.is_none() && m.disp == type_kind
        }) && source.is_some_and(|s| s.size == 1);
        let const_ok = constant.and_then(|c| c.imm_value()) == Some(0x0F);
        if !src_ok || !const_ok {
            return schema_error("Pointer-type test does not compare IL2CPP_TYPE_PTR");
        }
        self.record(
            &["type_is_pointer_type"],
            "native-type-enum-comparison",
            vec![("body_rva", hex_i(rva)), ("type_value", num(0x0F))],
        );

        let class_flags = self.member("class_get_flags", 4, None, false)?;
        self.bit("class_is_abstract", 7, Some(class_flags), Some(4))?;
        let generic_flags = self.bit("class_is_generic", 4, None, Some(1))?;
        self.bit("class_is_enum", 2, Some(generic_flags), Some(1))?;
        self.member("class_get_rank", 1, None, false)?;
        self.member("class_get_static_field_data", POINTER, None, false)?;

        // Class-count wrapper: direct load, or zero-extended call to a member getter.
        let (rva, count_body) = self.body("image_get_class_count")?;
        if count_body.len() == 2 {
            self.member("image_get_class_count", 4, Some(3 * p), false)?;
        } else {
            let targets = self.direct_calls(&count_body);
            if targets.len() != 1 {
                return schema_error("Image class-count wrapper has an unexpected call graph");
            }
            let (_, getter) = self.follow(targets[0])?;
            if getter.len() != 2 || !getter[1].is(RET) || !getter[0].is("mov") || getter[0].operands.len() != 2 {
                return schema_error("Image class count is not a native integer member getter");
            }
            let member = &getter[0].operands[1];
            let ok = member.mem_ref().is_some_and(|m| {
                m.base.as_deref() == Some("rcx") && m.index.is_none() && m.disp == 3 * p
            }) && member.size == 4;
            if !ok {
                return schema_error("Image class-count member does not match the image prefix");
            }
            self.record(&["image_get_class_count"], "zero-extended-member-count", vec![("body_rva", hex_i(rva))]);
        }

        // GC time-slice state shared by getter and setter.
        let read = self.global_access("gc_get_max_time_slice_ns", false, 8)?;
        let write = self.global_access("gc_set_max_time_slice_ns", true, 8)?;
        if read != write {
            return schema_error("GC time-slice getter/setter do not address the same native state");
        }
        self.record(
            &["gc_get_max_time_slice_ns", "gc_set_max_time_slice_ns"],
            "shared-gc-time-slice-state",
            vec![("state_rva", hex_i(read))],
        );

        // GC suppression counter: unique inc (disable) and dec (enable) target.
        let mut counters = Vec::new();
        for (name, operation) in [("gc_disable", "inc"), ("gc_enable", "dec")] {
            let (_, body) = self.body(name)?;
            let mut cells = BTreeSet::new();
            for ins in &body {
                if !ins.is(operation) {
                    continue;
                }
                let Some(op) = ins.op(0) else { continue };
                if op.mem_ref().is_some_and(|m| m.base.as_deref() == Some("rip") && m.index.is_none()) {
                    if let Some(cell) = self.image.cell_i(ins, op) {
                        cells.insert(cell);
                    }
                }
            }
            if cells.len() != 1 {
                return schema_error(format!("{name} has no unique native GC suppression counter"));
            }
            counters.push(*cells.iter().next().unwrap_or(&0));
        }
        if counters[0] != counters[1] {
            return schema_error("GC enable/disable controls do not share a counter");
        }
        self.record(&["gc_disable", "gc_enable"], "balanced-gc-suppression-counter", vec![("state_rva", hex_i(counters[0]))]);

        // Self-reported object/array ABI constants.
        for (name, expected) in [
            ("object_header_size", 2 * p),
            ("array_object_header_size", 4 * p),
            ("offset_of_array_length_in_array_object_header", 3 * p),
            ("offset_of_array_bounds_in_array_object_header", 2 * p),
        ] {
            let (rva, body) = self.body(name)?;
            let ok = body.len() == 2
                && body[1].is(RET)
                && body[0].is("mov")
                && body[0].op(1).and_then(|o| o.imm_value()) == Some(expected);
            if !ok {
                return schema_error(format!("{name} disagrees with the declared native object ABI"));
            }
            self.record(&[name], "self-reported-native-object-layout", vec![("body_rva", hex_i(rva)), ("value", num(expected as u64))]);
        }

        // Used GC bytes = heap size minus free space.
        let (heap_root, heap_body) = self.body("gc_get_heap_size")?;
        let (_, used_body) = self.body("gc_get_used_size")?;
        let calls = self.direct_calls(&used_body);
        let calls_heap = match calls.first() {
            Some(&first) => self.follow(first)?.0 == heap_root,
            None => false,
        };
        if !calls_heap || !used_body.iter().any(|i| i.is("sub")) {
            return schema_error("Used GC bytes do not derive from heap size minus free space");
        }
        if !heap_body.iter().any(|i| i.is("sub")) {
            return schema_error("The native GC heap-size computation is unrecognized");
        }
        self.record(
            &["gc_get_heap_size", "gc_get_used_size"],
            "used-bytes-derived-from-heap-and-free-space",
            vec![("heap_function_rva", hex_i(heap_root))],
        );

        // Windows runtime imports.
        for (name, required) in [("thread_current", "TlsGetValue"), ("is_debugger_attached", "IsDebuggerPresent")] {
            let (rva, body) = self.body(name)?;
            let mut imports: Vec<String> = Vec::new();
            for ins in &body {
                if !(ins.is("call") || ins.is("jmp")) {
                    continue;
                }
                let Some(op) = ins.op(0) else { continue };
                if op.mem_ref().is_some_and(|m| m.base.as_deref() == Some("rip")) {
                    if let Some(cell) = self.image.cell_i(ins, op).and_then(|c| u64::try_from(c).ok()) {
                        if let Some(imported) = self.image.import_name(cell) {
                            imports.push(imported);
                        }
                    }
                }
            }
            if !imports.iter().any(|i| i == required) {
                return schema_error(format!("{name} does not reach its expected Windows runtime operation"));
            }
            self.record(
                &[name],
                "windows-runtime-import",
                vec![("body_rva", hex_i(rva)), ("imported_function", crate::json::s(required))],
            );
        }

        // Custom-attribute APIs share one data initializer.
        let attr_names = ["custom_attrs_get_attr", "custom_attrs_has_attr", "custom_attrs_construct"];
        let mut initializers = Vec::new();
        for name in attr_names {
            let (_, body) = self.body(name)?;
            match self.direct_calls(&body).first() {
                Some(&target) => initializers.push(target),
                None => return schema_error(format!("{name} has no attribute-data initialization call")),
            }
        }
        if initializers.iter().collect::<BTreeSet<_>>().len() != 1 {
            return schema_error("Custom attribute APIs do not share their native data initializer");
        }
        self.record(&attr_names, "shared-custom-attribute-data-initializer", vec![("target_rva", hex_i(initializers[0]))]);

        // GetComponent user-data offset: constant offset and matching setter.
        let (rva, offset_body) = self.body("class_get_userdata_offset")?;
        let offset_ok = offset_body.len() == 2
            && offset_body[1].is(RET)
            && offset_body[0].is("mov")
            && offset_body[0].op(1).is_some_and(|o| o.is_imm());
        if !offset_ok {
            return schema_error("The class user-data offset API is not a constant offset");
        }
        let user_offset = offset_body[0].op(1).and_then(|o| o.imm_value()).unwrap_or(0);
        let (_, setter) = self.body("class_set_userdata")?;
        if setter.len() != 2 || !setter[1].is(RET) || !setter[0].is("mov") || setter[0].operands.len() != 2 {
            return schema_error("The class user-data API is not a native pointer setter");
        }
        let (dst, src) = (&setter[0].operands[0], &setter[0].operands[1]);
        let dst_ok = dst.mem_ref().is_some_and(|m| {
            m.base.as_deref() == Some("rcx") && m.index.is_none() && m.disp == user_offset
        }) && u64::from(dst.size) == POINTER
            && src.is_reg("rdx")
            && (p..=4096).contains(&user_offset);
        if !dst_ok {
            return schema_error("The class user-data setter disagrees with its offset API");
        }
        self.record(
            &["class_get_userdata_offset", "class_set_userdata"],
            "self-described-class-user-data-offset",
            vec![("body_rva", hex_i(rva)), ("displacement", int(user_offset))],
        );
        Ok(())
    }
}

/// Entry used by callers that only need the getter checks.
pub fn validate_getter_anchors(image: &Image, exports: &BTreeMap<String, u64>, mapping: &BTreeMap<String, String>) -> Result<Vec<Check>> {
    let mut semantic = Semantic::new(image, exports, mapping);
    semantic.validate_getter_anchors()?;
    Ok(semantic.checks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::insn::Operand;
    use crate::json::Json;
    use crate::testkit::FakeImage;

    const BASE: u64 = 0x1_4000_0000;

    /// Build a fake image with one `api` body at `rva`, and a mapping `il2cpp_<api>` -> export.
    fn one(rva: u64, body: Vec<Instruction>) -> (FakeImage, BTreeMap<String, u64>, BTreeMap<String, String>) {
        let mut img = FakeImage::new(BASE, 0x10000).section(0x1000, 0x8000, true, false).section(0x9000, 0x1000, false, true);
        img = img.put_code(rva, body);
        let exports = BTreeMap::from([("ExportA".to_string(), rva)]);
        let mapping = BTreeMap::from([("il2cpp_object_get_class".to_string(), "ExportA".to_string())]);
        (img, exports, mapping)
    }

    fn ins(addr: u64, size: u64, m: &str, ops: Vec<Operand>) -> Instruction {
        Instruction::new(BASE + addr, size, m, ops)
    }

    #[test]
    fn full_name_adds_prefix_once() {
        assert_eq!(full_name("init"), "il2cpp_init");
        assert_eq!(full_name("il2cpp_init"), "il2cpp_init");
    }

    #[test]
    fn member_accepts_the_standard_contract_and_records_it() {
        let body = vec![
            ins(0x1000, 3, "mov", vec![Operand::reg("rax", 8), Operand::mem(Some("rcx"), None, 0, 8)]),
            ins(0x1003, 1, "ret", vec![]),
        ];
        let (img, exports, mapping) = one(0x1000, body);
        let image = Image::new(&img);
        let mut s = Semantic::new(&image, &exports, &mapping);
        assert_eq!(s.member("object_get_class", 8, Some(0), false).unwrap(), 0);
        assert_eq!(s.checks.len(), 1);
        assert_eq!(s.checks[0].check, "pure-member-load");
    }

    #[test]
    fn member_refuses_wrong_base_width_or_offset() {
        for (base, size, disp) in [("rdx", 8u8, 0i64), ("rcx", 4u8, 0), ("rcx", 8u8, 8)] {
            let body = vec![
                ins(0x1000, 3, "mov", vec![Operand::reg("rax", 8), Operand::mem(Some(base), None, disp, size)]),
                ins(0x1003, 1, "ret", vec![]),
            ];
            let (img, exports, mapping) = one(0x1000, body);
            let image = Image::new(&img);
            let mut s = Semantic::new(&image, &exports, &mapping);
            assert!(s.member("object_get_class", 8, Some(0), false).is_err(), "{base} {size} {disp}");
        }
    }

    #[test]
    fn tail_jump_is_followed_to_the_real_body() {
        let target = 0x2000u64;
        let (mut img, _, _) = (FakeImage::new(BASE, 0x10000).section(0x1000, 0x8000, true, false), (), ());
        img = img
            .put_code(0x1000, vec![ins(0x1000, 5, "jmp", vec![Operand::imm((BASE + target) as i64, 8)])])
            .put_code(target, vec![
                ins(0x2000, 3, "mov", vec![Operand::reg("rax", 8), Operand::mem(Some("rcx"), None, 0, 8)]),
                ins(0x2003, 1, "ret", vec![]),
            ]);
        let image = Image::new(&img);
        let exports = BTreeMap::new();
        let mapping = BTreeMap::new();
        let s = Semantic::new(&image, &exports, &mapping);
        let (rva, body) = s.follow(0x1000).unwrap();
        assert_eq!(rva, target as i64);
        assert_eq!(body.len(), 2);
    }

    #[test]
    fn tail_jump_cycle_is_refused() {
        let (mut img, _, _) = (FakeImage::new(BASE, 0x10000).section(0x1000, 0x8000, true, false), (), ());
        img = img.put_code(0x1000, vec![ins(0x1000, 5, "jmp", vec![Operand::imm((BASE + 0x1000) as i64, 8)])]);
        let image = Image::new(&img);
        let exports = BTreeMap::new();
        let mapping = BTreeMap::new();
        let s = Semantic::new(&image, &exports, &mapping);
        assert!(s.follow(0x1000).is_err());
    }

    #[test]
    fn flag_bit_extracts_the_documented_bit() {
        let body = vec![
            ins(0x1000, 4, "movzx", vec![Operand::reg("rax", 4), Operand::mem(Some("rcx"), None, 8, 4)]),
            ins(0x1004, 3, "shr", vec![Operand::reg("eax", 4), Operand::imm(4, 1)]),
            ins(0x1007, 3, "and", vec![Operand::reg("eax", 4), Operand::imm(1, 4)]),
            ins(0x100a, 1, "ret", vec![]),
        ];
        let (img, exports, mapping) = one(0x1000, body);
        let image = Image::new(&img);
        let mut s = Semantic::new(&image, &exports, &mapping);
        assert_eq!(s.bit("object_get_class", 4, Some(8), Some(4)).unwrap(), 8);
    }

    #[test]
    fn signed_evidence_fields_serialize_negative_values() {
        // Python wrote negative displacements as negative integers. An unsigned
        // conversion would wrap them to large positive numbers.
        assert_eq!(crate::json::int(-8), Json::Number(-8.0));
        assert_eq!(crate::json::hex_i(-8), Json::String("-0x8".into()));
    }

    #[test]
    fn global_access_requires_writable_storage() {
        // mov rax, [rip+cell]; ret — cell in a writable section.
        let rva = 0x1000u64;
        let cell = 0x9000i64;
        let disp = cell - (rva as i64 + 7);
        let body = vec![
            ins(rva, 7, "mov", vec![Operand::reg("rax", 8), Operand::mem(Some("rip"), None, disp, 8)]),
            ins(rva + 7, 1, "ret", vec![]),
        ];
        let (img, exports, mapping) = one(rva, body);
        let image = Image::new(&img);
        let s = Semantic::new(&image, &exports, &mapping);
        assert_eq!(s.global_access("object_get_class", false, 8).unwrap(), cell);
    }

    #[test]
    fn missing_mapping_is_reported_by_name() {
        let (img, exports, _) = one(0x1000, vec![]);
        let image = Image::new(&img);
        let empty = BTreeMap::new();
        let s = Semantic::new(&image, &exports, &empty);
        let err = s.body("object_get_class").unwrap_err();
        assert!(err.to_string().contains("Missing native anchor API: il2cpp_object_get_class"));
    }
}
