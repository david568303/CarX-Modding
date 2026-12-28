//! End-to-end tests of the `native_api_*.c` port on synthetic images in
//! mapped layout (RVA = offset), shaped like a UnityPlayer binder and a
//! GameAssembly whose exports satisfy every semantic check.

use super::image::{ImageView, SCN_EXECUTE, SCN_READ, SCN_WRITE};
use super::image::NativeImage;
use super::semantics;
use super::native::{discover_native_apis, NativeApiMap, FAIL_BINDER, FAIL_EXPORTS, FAIL_IMAGE, FAIL_PROFILE};
use super::schema::NATIVE_API_SCHEMA;
use crate::apimap::render_map_lines;

const BASE: usize = 0x7FF6_0000_0000;

struct TestView {
    image: Vec<u8>,
    base: usize,
    /// Simulated `GetProcAddress` results by name.
    exports: Vec<(Vec<u8>, usize)>,
}

impl ImageView for TestView {
    fn base(&self) -> usize {
        self.base
    }
    fn header_region(&self) -> Option<usize> {
        Some(0x1000)
    }
    fn bytes(&self, rva: u32, len: usize) -> &[u8] {
        &self.image[rva as usize..rva as usize + len]
    }
    fn proc_address(&self, name: &[u8]) -> usize {
        self.exports.iter().find(|e| e.0 == name).map_or(0, |e| e.1)
    }
}

fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// Sections are fixed: .text 0x1000 (0x20000), .rdata 0x21000 (0x10000),
/// .data 0x31000 (0x1000). SizeOfImage 0x32000.
const TEXT: u32 = 0x1000;
const RDATA: u32 = 0x21000;
const DATA: u32 = 0x31000;
const SIZE: u32 = 0x32000;

fn image_with(dirs: &[(usize, u32, u32)]) -> Vec<u8> {
    let mut b = vec![0u8; SIZE as usize];
    put16(&mut b, 0, 0x5A4D);
    put32(&mut b, 0x3C, 0x80);
    let nt = 0x80;
    put32(&mut b, nt, 0x4550);
    put16(&mut b, nt + 4, 0x8664);
    put16(&mut b, nt + 6, 3);
    put32(&mut b, nt + 8, 0x6543_2100);
    put16(&mut b, nt + 20, 240);
    let opt = nt + 24;
    put16(&mut b, opt, 0x20B);
    put32(&mut b, opt + 56, SIZE);
    put32(&mut b, opt + 108, 16);
    for &(i, rva, size) in dirs {
        put32(&mut b, opt + 112 + 8 * i, rva);
        put32(&mut b, opt + 116 + 8 * i, size);
    }
    let secs = [
        (TEXT, 0x20000u32, SCN_EXECUTE | SCN_READ),
        (RDATA, 0x10000, SCN_READ),
        (DATA, 0x1000, SCN_READ | SCN_WRITE),
    ];
    for (i, (va, size, ch)) in secs.iter().enumerate() {
        let s = opt + 240 + 40 * i;
        put32(&mut b, s + 8, *size);
        put32(&mut b, s + 12, *va);
        put32(&mut b, s + 16, *size);
        put32(&mut b, s + 20, *va);
        put32(&mut b, s + 36, *ch);
    }
    b
}

/// A tiny assembler at a fixed RVA.
struct Asm {
    at: u32,
    code: Vec<u8>,
}

impl Asm {
    fn new(at: u32) -> Asm {
        Asm { at, code: Vec::new() }
    }
    fn here(&self) -> u32 {
        self.at + self.code.len() as u32
    }
    fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.code.extend_from_slice(b);
        self
    }
    /// `opcode disp32 imm` with a RIP-relative displacement to `target`.
    fn rip(&mut self, opcode: &[u8], target: u32, imm: &[u8]) -> &mut Self {
        let next = self.here() + opcode.len() as u32 + 4 + imm.len() as u32;
        let disp = target.wrapping_sub(next);
        self.code.extend_from_slice(opcode);
        self.code.extend_from_slice(&disp.to_le_bytes());
        self.code.extend_from_slice(imm);
        self
    }
    fn call(&mut self, target: u32) -> &mut Self {
        self.rip(&[0xE8], target, &[])
    }
    fn ret(&mut self) -> &mut Self {
        self.raw(&[0xC3])
    }
    fn store(&self, image: &mut [u8]) {
        image[self.at as usize..self.at as usize + self.code.len()].copy_from_slice(&self.code);
    }
}

fn profile_names(with_profiler: bool) -> Vec<&'static str> {
    NATIVE_API_SCHEMA.iter().filter(|e| with_profiler || !e.1).map(|e| e.0).collect()
}

/// Options that break one rule.
#[derive(Default, Clone)]
struct Faults {
    bad_getter: bool,
    wrong_proc_address: bool,
    rdx_write: bool,
    second_binder: bool,
    drop_last_site: bool,
    no_pdata_game: bool,
    no_exports: bool,
    /// Bodies shaped like the CarX build of 2026-12-05 (inlined getters).
    inlined: bool,
    /// With `inlined`: `used_size` subtracts from a different first cell.
    inlined_bad_heap: bool,
}

/// Import table with one entry `name` (dll `KERNEL32.dll`) at `at` in .rdata;
/// returns the IAT slot RVA and the directory size.
fn add_imports(b: &mut [u8], at: u32, names: &[&str]) -> (Vec<u32>, u32) {
    let desc = at as usize;
    let oft = at + 0x40;
    let iat = at + 0x80;
    let strings = at + 0xC0;
    let dll = strings;
    b[dll as usize..dll as usize + 13].copy_from_slice(b"KERNEL32.dll\0");
    let mut hint = strings + 0x10;
    let mut slots = Vec::new();
    for (i, n) in names.iter().enumerate() {
        put16(b, hint as usize, 0);
        b[hint as usize + 2..hint as usize + 2 + n.len()].copy_from_slice(n.as_bytes());
        put64(b, (oft + 8 * i as u32) as usize, u64::from(hint));
        put64(b, (iat + 8 * i as u32) as usize, u64::from(hint));
        slots.push(iat + 8 * i as u32);
        hint += 0x20;
    }
    put32(b, desc, oft);
    put32(b, desc + 12, dll);
    put32(b, desc + 16, iat);
    (slots, 40)
}

/// Game image: exports `e000`.. in binder order, bodies per canonical name.
fn game(faults: &Faults) -> TestView {
    let names = profile_names(false);
    let mut b = image_with(&[]);
    let (slots, import_size) = add_imports(&mut b, RDATA + 0x8000, &["TlsGetValue", "IsDebuggerPresent"]);
    let (tls, dbg) = (slots[0], slots[1]);
    // Cells in .data.
    let (gc_slice, counter, pool, corlib, domain) = (DATA + 0x10, DATA + 0x20, DATA + 0x30, DATA + 0x40, DATA + 0x50);
    // Read-only empty string.
    let empty = RDATA + 0x7000;
    // Helper bodies at the end of .text.
    let helpers = TEXT + 0x10000;
    let flags_getter = helpers;
    let iflags_getter = helpers + 0x40;
    let init_attrs = helpers + 0x80;
    let locale = helpers + 0xC0;
    let runtime = helpers + 0x100;
    let conv = helpers + 0x140;
    let any = helpers + 0x180;
    Asm::new(flags_getter).raw(&[0x0F, 0xB7, 0x41, 0x4C]).ret().store(&mut b);
    Asm::new(iflags_getter).raw(&[0x0F, 0xB7, 0x41, 0x4E]).ret().store(&mut b);
    Asm::new(init_attrs).ret().store(&mut b);
    Asm::new(locale).ret().store(&mut b);
    Asm::new(runtime).rip(&[0x48, 0x89, 0x05], corlib, &[]).ret().store(&mut b);
    Asm::new(conv).ret().store(&mut b);
    Asm::new(any).ret().store(&mut b);

    let body_at = |i: usize| TEXT + 0x40 * i as u32;
    let index_of = |n: &str| names.iter().position(|x| *x == n).unwrap();
    for (i, &name) in names.iter().enumerate() {
        let mut a = Asm::new(body_at(i));
        let load8 = |a: &mut Asm, off: u8| {
            a.raw(&[0x48, 0x8B, 0x41, off]).ret();
        };
        let load4 = |a: &mut Asm, off: u8| {
            a.raw(&[0x8B, 0x41, off]).ret();
        };
        let lea = |a: &mut Asm, off: u8| {
            a.raw(&[0x48, 0x8D, 0x41, off]).ret();
        };
        match name {
            "il2cpp_object_get_class" if faults.bad_getter => load8(&mut a, 8),
            "il2cpp_object_get_class" | "il2cpp_assembly_get_image" | "il2cpp_field_get_name"
            | "il2cpp_property_get_parent" | "il2cpp_image_get_name" | "il2cpp_image_get_filename" => load8(&mut a, 0),
            "il2cpp_object_unbox" => lea(&mut a, 16),
            "il2cpp_array_length" => load4(&mut a, 24),
            "il2cpp_string_length" => load4(&mut a, 16),
            "il2cpp_string_chars" => lea(&mut a, 20),
            "il2cpp_field_get_type" | "il2cpp_property_get_name" => load8(&mut a, 8),
            "il2cpp_field_get_parent" | "il2cpp_property_get_get_method" | "il2cpp_class_get_name"
            | "il2cpp_image_get_assembly" | "il2cpp_method_get_name" => load8(&mut a, 16),
            "il2cpp_field_get_offset" => load4(&mut a, 24),
            "il2cpp_property_get_set_method" | "il2cpp_class_get_namespace" => load8(&mut a, 24),
            "il2cpp_method_get_declaring_type" | "il2cpp_method_get_class" => load8(&mut a, 24),
            "il2cpp_method_get_return_type" => load8(&mut a, 32),
            "il2cpp_method_get_token" => load4(&mut a, 0x48),
            "il2cpp_method_get_param_count" => {
                a.raw(&[0x0F, 0xB6, 0x41, 0x52]).ret();
            }
            "il2cpp_method_get_flags" if faults.inlined => {
                // test rdx,rdx; je +6; movzx eax,word [rcx+0x4e]; mov [rdx],eax; movzx eax,word [rcx+0x4c]; ret
                a.raw(&[0x48, 0x85, 0xD2, 0x74, 0x06, 0x0F, 0xB7, 0x41, 0x4E, 0x89, 0x02, 0x0F, 0xB7, 0x41, 0x4C]).ret();
            }
            "il2cpp_method_get_flags" => {
                a.call(flags_getter).call(iflags_getter).ret();
            }
            "il2cpp_type_get_attrs" => {
                a.raw(&[0x0F, 0xB7, 0x41, 0x0A]).ret();
            }
            "il2cpp_type_get_type" => {
                a.raw(&[0x0F, 0xB6, 0x41, 0x0C]).ret();
            }
            "il2cpp_type_is_byref" => {
                a.raw(&[0x8B, 0x41, 0x0A, 0xC1, 0xE8, 0x1D, 0x83, 0xE0, 0x01]).ret();
            }
            "il2cpp_type_is_static" => {
                a.raw(&[0x8B, 0x41, 0x0A, 0xC1, 0xE8, 0x04, 0x83, 0xE0, 0x01]).ret();
            }
            "il2cpp_type_is_pointer_type" => {
                a.raw(&[0x80, 0x79, 0x0C, 0x0F, 0x0F, 0x94, 0xC0]).ret();
            }
            "il2cpp_class_get_flags" => load4(&mut a, 0x40),
            "il2cpp_class_is_abstract" => {
                a.raw(&[0x8B, 0x41, 0x40, 0xC1, 0xE8, 0x07, 0x83, 0xE0, 0x01]).ret();
            }
            "il2cpp_class_is_generic" => {
                a.raw(&[0x0F, 0xB6, 0x41, 0x50, 0xC1, 0xE8, 0x04, 0x83, 0xE0, 0x01]).ret();
            }
            "il2cpp_class_is_enum" => {
                a.raw(&[0x0F, 0xB6, 0x41, 0x50, 0xC1, 0xE8, 0x02, 0x83, 0xE0, 0x01]).ret();
            }
            "il2cpp_class_get_rank" => {
                a.raw(&[0x0F, 0xB6, 0x41, 0x51]).ret();
            }
            "il2cpp_class_get_static_field_data" => load8(&mut a, 0x58),
            "il2cpp_image_get_class_count" => load4(&mut a, 24),
            "il2cpp_gc_get_max_time_slice_ns" => {
                a.rip(&[0x48, 0x8B, 0x05], gc_slice, &[]).ret();
            }
            "il2cpp_gc_set_max_time_slice_ns" => {
                a.rip(&[0x48, 0x89, 0x0D], gc_slice, &[]).ret();
            }
            "il2cpp_gc_disable" => {
                a.rip(&[0xF0, 0xFF, 0x05], counter, &[]).ret();
            }
            "il2cpp_gc_enable" => {
                a.rip(&[0xF0, 0xFF, 0x0D], counter, &[]).ret();
            }
            "il2cpp_object_header_size" => {
                a.raw(&[0xB8, 0x10, 0, 0, 0]).ret();
            }
            "il2cpp_array_object_header_size" => {
                a.raw(&[0xB8, 0x20, 0, 0, 0]).ret();
            }
            "il2cpp_offset_of_array_length_in_array_object_header" => {
                a.raw(&[0xB8, 0x18, 0, 0, 0]).ret();
            }
            "il2cpp_offset_of_array_bounds_in_array_object_header" => {
                a.raw(&[0xB8, 0x10, 0, 0, 0]).ret();
            }
            // mov rax,[total]; sub rax,[other]; ret
            "il2cpp_gc_get_heap_size" if faults.inlined => {
                a.rip(&[0x48, 0x8B, 0x05], DATA + 0x60, &[]).rip(&[0x48, 0x2B, 0x05], DATA + 0x68, &[]).ret();
            }
            "il2cpp_gc_get_used_size" if faults.inlined => {
                let total = if faults.inlined_bad_heap { DATA + 0x78 } else { DATA + 0x60 };
                a.rip(&[0x48, 0x8B, 0x05], total, &[]).rip(&[0x48, 0x2B, 0x05], DATA + 0x70, &[]).ret();
            }
            "il2cpp_custom_attrs_get_attr" | "il2cpp_custom_attrs_has_attr" | "il2cpp_custom_attrs_construct" if faults.inlined => {
                // test rcx,rcx; je L; jmp L; L: call init_attrs; ret (one unwind range)
                a.raw(&[0x48, 0x85, 0xC9, 0x74, 0x02, 0xEB, 0x00]).call(init_attrs).ret();
            }
            "il2cpp_gc_get_heap_size" => {
                a.raw(&[0x48, 0x8B, 0xC1, 0x48, 0x2B, 0xC2]).ret();
            }
            "il2cpp_gc_get_used_size" => {
                a.call(body_at(index_of("il2cpp_gc_get_heap_size"))).raw(&[0x48, 0x2B, 0xC1]).ret();
            }
            "il2cpp_thread_current" => {
                a.rip(&[0xFF, 0x25], tls, &[]);
            }
            "il2cpp_is_debugger_attached" => {
                a.rip(&[0xFF, 0x25], dbg, &[]);
            }
            "il2cpp_custom_attrs_get_attr" | "il2cpp_custom_attrs_has_attr" | "il2cpp_custom_attrs_construct" => {
                a.call(init_attrs).ret();
            }
            "il2cpp_class_get_userdata_offset" => {
                a.raw(&[0xB8, 0x30, 0, 0, 0]).ret();
            }
            "il2cpp_class_set_userdata" => {
                a.raw(&[0x48, 0x89, 0x51, 0x30]).ret();
            }
            "il2cpp_init" | "il2cpp_init_utf16" => {
                if name == "il2cpp_init_utf16" {
                    a.call(conv);
                }
                a.raw(&[0x48, 0x8B, 0xD9, 0x33, 0xC9])
                    .rip(&[0x48, 0x8D, 0x15], empty, &[])
                    .call(locale)
                    .raw(&[0x48, 0x8B, 0xCB])
                    .call(runtime)
                    .raw(&[0x0F, 0xB6, 0xC0])
                    .ret();
            }
            "il2cpp_memory_pool_get_region_size" => {
                a.rip(&[0x48, 0x8B, 0x05], pool, &[]).ret();
            }
            "il2cpp_memory_pool_set_region_size" => {
                a.rip(&[0x48, 0x89, 0x0D], pool, &[]).ret();
            }
            "il2cpp_get_corlib" => {
                a.rip(&[0x48, 0x8B, 0x05], corlib, &[]).ret();
            }
            "il2cpp_domain_get" => {
                a.rip(&[0x48, 0x8D, 0x05], domain, &[]).ret();
            }
            "il2cpp_runtime_invoke" => {
                a.raw(&[0x4D, 0x85, 0xC9])
                    .raw(&[0x49, 0xC7, 0x01, 0, 0, 0, 0])
                    .raw(&[0x49, 0x8B, 0xCA, 0x49, 0x8B, 0xD3, 0x4C, 0x8B, 0xC3])
                    .call(any)
                    .ret();
            }
            _ => {
                a.ret();
            }
        }
        a.store(&mut b);
    }

    // Export directory in .rdata.
    let n = names.len() as u32;
    let dir = RDATA;
    let functions = RDATA + 0x100;
    let name_ptrs = functions + 4 * n;
    let ordinals = name_ptrs + 4 * n;
    let mut strings = RDATA + 0x2000;
    let mut exports = Vec::new();
    for i in 0..n as usize {
        let alias = format!("e{i:03}");
        b[strings as usize..strings as usize + 4].copy_from_slice(alias.as_bytes());
        put32(&mut b, (functions + 4 * i as u32) as usize, body_at(i));
        put32(&mut b, (name_ptrs + 4 * i as u32) as usize, strings);
        put16(&mut b, (ordinals + 2 * i as u32) as usize, i as u16);
        let mut address = BASE + body_at(i) as usize;
        if faults.wrong_proc_address && i == 7 {
            address += 1;
        }
        exports.push((alias.into_bytes(), address));
        strings += 8;
    }
    put32(&mut b, dir as usize + 20, n);
    put32(&mut b, dir as usize + 24, n);
    put32(&mut b, dir as usize + 28, functions);
    put32(&mut b, dir as usize + 32, name_ptrs);
    put32(&mut b, dir as usize + 36, ordinals);
    // .pdata: the helper `any` (and, inlined, the three custom-attribute
    // bodies so their local jump stays inside one function), sorted by RVA.
    let pdata = RDATA + 0x9000;
    let unwind = RDATA + 0x9100;
    let mut functions_with_unwind = Vec::new();
    if faults.inlined {
        for api in ["il2cpp_custom_attrs_get_attr", "il2cpp_custom_attrs_has_attr", "il2cpp_custom_attrs_construct"] {
            let at = body_at(index_of(api));
            functions_with_unwind.push((at, at + 13));
        }
        functions_with_unwind.sort();
    }
    functions_with_unwind.push((any, any + 1));
    for (i, (begin, end)) in functions_with_unwind.iter().enumerate() {
        put32(&mut b, pdata as usize + 12 * i, *begin);
        put32(&mut b, pdata as usize + 12 * i + 4, *end);
        put32(&mut b, pdata as usize + 12 * i + 8, unwind);
    }
    let pdata_size = 12 * functions_with_unwind.len() as u32;
    b[unwind as usize] = 1;
    let opt = 0x80 + 24;
    let set_dir = |b: &mut Vec<u8>, i: usize, rva: u32, size: u32| {
        put32(b, opt + 112 + 8 * i, rva);
        put32(b, opt + 116 + 8 * i, size);
    };
    if !faults.no_exports {
        set_dir(&mut b, 0, dir, 0x100 + 10 * n);
    }
    set_dir(&mut b, 1, RDATA + 0x8000, import_size);
    if !faults.no_pdata_game {
        set_dir(&mut b, 3, pdata, pdata_size);
    }
    TestView { image: b, base: BASE, exports }
}

/// Unity image: one binder function with one site per declared API, a
/// resolver that jumps through the GetProcAddress IAT slot.
fn unity(faults: &Faults, sites: usize) -> TestView {
    let mut b = image_with(&[]);
    let (slots, import_size) = add_imports(&mut b, RDATA + 0x8000, &["GetProcAddress"]);
    let resolver = TEXT + 0x100;
    Asm::new(resolver).rip(&[0xFF, 0x25], slots[0], &[]).store(&mut b);
    let strings = RDATA + 0x1000;
    let binder_at = |k: u32| TEXT + 0x1000 + k * 0x4000;
    let binders = if faults.second_binder { 2 } else { 1 };
    let mut pdata = Vec::new();
    for k in 0..binders {
        let mut a = Asm::new(binder_at(k));
        for i in 0..sites {
            let s = strings + 8 * i as u32;
            a.rip(&[0x48, 0x8D, 0x15], s, &[]).raw(&[0x48, 0x8B, 0xCB]);
            if faults.rdx_write && i == 3 {
                a.raw(&[0x33, 0xD2]);
            }
            a.call(resolver)
                .rip(&[0x48, 0x89, 0x05], DATA + 0x100 + 8 * i as u32, &[])
                .raw(&[0x48, 0x85, 0xC0]);
        }
        a.ret();
        a.store(&mut b);
        pdata.push((binder_at(k), a.here()));
    }
    for i in 0..sites {
        let s = (strings + 8 * i as u32) as usize;
        b[s..s + 4].copy_from_slice(format!("e{i:03}").as_bytes());
    }
    let table = RDATA + 0x9000;
    let unwind = RDATA + 0x9100;
    b[unwind as usize] = 1;
    pdata.insert(0, (resolver, resolver + 6));
    for (i, (begin, end)) in pdata.iter().enumerate() {
        put32(&mut b, table as usize + 12 * i, *begin);
        put32(&mut b, table as usize + 12 * i + 4, *end);
        put32(&mut b, table as usize + 12 * i + 8, unwind);
    }
    let opt = 0x80 + 24;
    put32(&mut b, opt + 112 + 8, RDATA + 0x8000);
    put32(&mut b, opt + 116 + 8, import_size);
    put32(&mut b, opt + 112 + 24, table);
    put32(&mut b, opt + 116 + 24, 12 * pdata.len() as u32);
    TestView { image: b, base: 0x7FF7_0000_0000, exports: Vec::new() }
}

fn run(faults: &Faults) -> Result<NativeApiMap, Option<String>> {
    let sites = profile_names(false).len() - usize::from(faults.drop_last_site);
    discover_native_apis(&unity(faults, sites), &game(faults))
}

#[test]
fn discovers_and_verifies_the_synthetic_pair() {
    let map = run(&Faults::default()).expect("discovery succeeds");
    let names = profile_names(false);
    assert_eq!(map.entries.len(), names.len());
    assert_eq!(map.entries.len(), 234);
    for (i, entry) in map.entries.iter().enumerate() {
        assert_eq!(entry.canonical, Some(names[i]));
        assert_eq!(entry.actual, format!("e{i:03}").into_bytes());
        assert_eq!(entry.rva, TEXT + 0x40 * i as u32);
        assert_eq!(entry.address, BASE + entry.rva as usize);
    }
    assert_eq!((map.timestamp, map.image_size), (0x6543_2100, SIZE));

    // doorstop_api.ini bytes, schema (binder) order.
    let entries: Vec<(&[u8], &[u8], u32)> =
        map.entries.iter().map(|b| (b.canonical.unwrap().as_bytes(), b.actual.as_slice(), b.rva)).collect();
    let text = render_map_lines(map.timestamp, map.image_size, &entries).unwrap().concat();
    let text = String::from_utf8(text).unwrap();
    assert!(text.starts_with(
        "; Generated by Doorstop from the loaded UnityPlayer and GameAssembly.\r\n[Target]\r\nFormat=2\r\n\
         Discovery=binary-loader-schema\r\nTimeDateStamp=65432100\r\nSizeOfImage=32000\r\n\r\n[Exports]\r\n\
         il2cpp_init=e000,1000\r\nil2cpp_init_utf16=e001,1040\r\nil2cpp_shutdown=e002,1080\r\n"
    ));
    assert!(text.ends_with("il2cpp_unity_set_android_network_up_state_func=e233,4a40\r\n"));
}

#[test]
fn discovers_the_inlined_forms_of_the_2026_12_05_build() {
    let inlined = run(&Faults { inlined: true, ..Faults::default() }).expect("discovery succeeds");
    assert_eq!(inlined, run(&Faults::default()).unwrap());
    assert!(inlined.unconfirmed.is_empty());
}

/// One function in a form no check knows: the map is used, and it says which.
#[test]
fn single_unknown_functions_are_noted_not_fatal() {
    let good = run(&Faults::default()).unwrap();
    let heap = run(&Faults { inlined: true, inlined_bad_heap: true, ..Faults::default() }).expect("neighbours confirm it");
    assert_eq!(heap.unconfirmed, ["il2cpp_gc_get_heap_size", "il2cpp_gc_get_used_size"]);
    assert_eq!(heap.entries, good.entries);
    let getter = run(&Faults { bad_getter: true, ..Faults::default() }).expect("neighbours confirm it");
    assert_eq!(getter.unconfirmed, ["il2cpp_object_get_class"]);
    assert_eq!(getter.entries, good.entries);
}

/// An order of the APIs that does not fit the game: refused, whatever single checks say.
#[test]
fn a_shifted_map_is_refused() {
    let (view, good) = (game(&Faults::default()), run(&Faults::default()).unwrap());
    let image = NativeImage::open(&view).unwrap();
    assert_eq!(semantics::validate(&image, &good), Ok(Vec::new()));
    let names: Vec<_> = good.entries.iter().map(|e| e.canonical).collect();
    for from in [0, 40, 80, 120] {
        let mut shifted = good.clone();
        for i in from..names.len() {
            shifted.entries[i].canonical = names[(i + 1).min(names.len() - 1)];
        }
        assert!(semantics::validate(&image, &shifted).is_err(), "shifted from {from}");
    }
}

#[test]
fn binder_rejections() {
    for f in [
        Faults { wrong_proc_address: true, ..Faults::default() },
        Faults { rdx_write: true, ..Faults::default() },
        Faults { second_binder: true, ..Faults::default() },
    ] {
        assert_eq!(run(&f), Err(Some(FAIL_BINDER.to_string())));
    }
}

#[test]
fn profile_and_image_rejections() {
    assert_eq!(run(&Faults { drop_last_site: true, ..Faults::default() }), Err(Some(FAIL_PROFILE.to_string())));
    assert_eq!(run(&Faults { no_pdata_game: true, ..Faults::default() }), Err(Some(FAIL_IMAGE.to_string())));
    assert_eq!(run(&Faults { no_exports: true, ..Faults::default() }), Err(Some(FAIL_EXPORTS.to_string())));
    let bad = TestView { image: vec![0; 0x2000], base: BASE, exports: Vec::new() };
    assert_eq!(discover_native_apis(&bad, &game(&Faults::default())), Err(Some(FAIL_IMAGE.to_string())));
}
