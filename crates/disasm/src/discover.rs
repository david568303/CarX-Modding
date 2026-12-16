//! Port of `discover_api_bindings.py`: find the native export-binding routine
//! from decoded instruction records, unwind-root grouping, and the resolver's
//! call graph.
//!
//! Inputs are an [`InstructionSource`] for the engine image (the binder) and
//! one for the game image (the export inventory). The PE layer and x86 decoder
//! that produce these sources are not part of this crate.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::image::Image;
use crate::insn::{Instruction, InstructionSource};
use crate::json::{Json, arr, hex, num, obj, s};
use crate::{Error, Result};

/// Minimum local exports required for an inventory to be trusted.
pub const MIN_EXPORTS: usize = 20;
/// Minimum `lea rdx, [rip+name]` references for a candidate binder.
pub const MIN_REFERENCES: usize = 20;
/// Bound on the resolver call-graph walk.
pub const MAX_RESOLVER_NODES: usize = 512;
/// Bound on resolver call-chain depth.
pub const MAX_RESOLVER_DEPTH: usize = 7;

/// Export name -> RVA, for named, non-forwarded, executable, non-directory exports.
pub type Exports = BTreeMap<String, u64>;

/// SHA-256 hex digests of the two exact input images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageDigests {
    pub unity_sha256: String,
    pub game_sha256: String,
}

/// Where a binder's pointer-resolver call goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CallTarget {
    /// `call imm` to a fixed RVA.
    Direct(u64),
    /// `call [rip+slot]` through an indirect cell.
    Indirect(u64),
}

impl CallTarget {
    pub fn kind(&self) -> &'static str {
        match self {
            CallTarget::Direct(_) => "direct",
            CallTarget::Indirect(_) => "indirect",
        }
    }

    pub fn rva(&self) -> u64 {
        match *self {
            CallTarget::Direct(r) | CallTarget::Indirect(r) => r,
        }
    }

    /// `{"kind": .., "rva": ..}`, as in the published `call_target` field.
    pub fn to_json(self) -> Json {
        obj(vec![("kind", s(self.kind())), ("rva", hex(self.rva()))])
    }
}

/// One validated export-binding site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// Loader declaration order, set by [`discover`].
    pub index: usize,
    pub actual: String,
    pub export_rva: u64,
    pub slot_rva: u64,
    pub string_rva: u64,
    pub load_rva: u64,
    pub call_rva: u64,
    pub store_rva: u64,
    pub call_target: CallTarget,
}

/// A recognized but unvalidated binding site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub actual: String,
    pub load_rva: Option<u64>,
    pub reason: String,
}

/// Evidence that the resolver reaches `GetProcAddress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportWitness {
    pub import_rva: u64,
    /// The `call` instruction that reaches the import (absent for an indirect resolver).
    pub call_rva: Option<u64>,
    /// Unwind roots on the path from the resolver to the import.
    pub functions: Vec<u64>,
}

/// Result of a successful binder discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub digests: ImageDigests,
    pub loader_rva: u64,
    pub loader_length: u64,
    /// Unwind `(begin, end)` ranges of the loader, sorted.
    pub loader_ranges: Vec<(u64, u64)>,
    /// Recorded binding count. Kept separate from `bindings.len()` so that
    /// consistency can be checked when evidence is edited.
    pub binding_count: usize,
    pub bindings: Vec<Binding>,
    pub witness: ImportWitness,
}

impl Discovery {
    pub fn to_json(&self) -> Json {
        let bindings = self
            .bindings
            .iter()
            .map(|b| {
                obj(vec![
                    ("actual", s(&b.actual)),
                    ("export_rva", hex(b.export_rva)),
                    ("slot_rva", hex(b.slot_rva)),
                    ("string_rva", hex(b.string_rva)),
                    ("load_rva", hex(b.load_rva)),
                    ("call_rva", hex(b.call_rva)),
                    ("store_rva", hex(b.store_rva)),
                    ("call_target", b.call_target.to_json()),
                    ("index", num(b.index as u64)),
                ])
            })
            .collect();
        obj(vec![
            ("format", num(1)),
            ("method", s("native-unwind-and-export-binding-dataflow")),
            ("unity_player_sha256", s(&self.digests.unity_sha256)),
            ("game_assembly_sha256", s(&self.digests.game_sha256)),
            (
                "loader",
                obj(vec![
                    ("rva", hex(self.loader_rva)),
                    ("length", num(self.loader_length)),
                    (
                        "ranges",
                        arr(self
                            .loader_ranges
                            .iter()
                            .map(|(b, e)| obj(vec![("begin", hex(*b)), ("end", hex(*e))]))
                            .collect()),
                    ),
                ]),
            ),
            ("binding_count", num(self.binding_count as u64)),
            ("bindings", arr(bindings)),
            ("resolver_import_witness", self.witness.to_json()),
            ("rejected", arr(vec![])),
            ("pdb_used", Json::Bool(false)),
        ])
    }
}

impl ImportWitness {
    pub fn to_json(&self) -> Json {
        let mut fields = vec![("import_rva", hex(self.import_rva))];
        if let Some(call) = self.call_rva {
            fields.push(("call_rva", hex(call)));
        }
        fields.push(("functions", arr(self.functions.iter().map(|f| hex(*f)).collect())));
        obj(fields)
    }
}

fn discovery_error<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Discovery(message.into()))
}

/// Read the export directory of the game image into a name map.
///
/// Mirrors `export_inventory`: skips unnamed, non-ASCII, forwarded, non-code,
/// and export-directory entries, and requires at least [`MIN_EXPORTS`].
pub fn export_inventory(game: &Image) -> Result<Exports> {
    if !game.is_x64() {
        return discovery_error("GameAssembly is not x64");
    }
    let Some(table) = game.export_table() else {
        return discovery_error("GameAssembly has no export directory");
    };
    let (dir_rva, dir_size) = table.directory;
    let mut exports = Exports::new();
    for entry in &table.entries {
        if entry.name.is_empty() || entry.forwarder || !entry.name.is_ascii() {
            continue;
        }
        if !game.section(entry.rva).is_some_and(|sec| sec.executable) {
            continue;
        }
        if entry.rva >= dir_rva && entry.rva - dir_rva < dir_size {
            continue;
        }
        let name = String::from_utf8_lossy(&entry.name).into_owned();
        exports.insert(name, entry.rva);
    }
    if exports.len() < MIN_EXPORTS {
        return discovery_error("Too few local executable GameAssembly exports");
    }
    Ok(exports)
}

/// Every named export of `game`, unfiltered (the map used for final publication
/// checks, mirroring `prepare_api_map.prepare`).
pub fn all_named_exports(game: &Image) -> Result<Exports> {
    let Some(table) = game.export_table() else {
        return discovery_error("GameAssembly has no export directory");
    };
    let mut exports = Exports::new();
    for entry in &table.entries {
        if entry.name.is_empty() {
            continue;
        }
        if !entry.name.is_ascii() {
            return Err(Error::Map("export name is not ASCII".into()));
        }
        exports.insert(String::from_utf8_lossy(&entry.name).into_owned(), entry.rva);
    }
    Ok(exports)
}

/// Locate `lea rdx, [rip+disp32]` byte patterns in executable sections whose
/// target string names an export. Returns `(unwind_root, load_rvas)` in first-seen
/// root order. Instruction boundaries are confirmed later by decoding.
pub fn candidate_functions(image: &Image, exports: &Exports) -> Vec<(u64, BTreeSet<u64>)> {
    let mut groups: Vec<(u64, BTreeSet<u64>)> = Vec::new();
    for section in image.sections().iter().filter(|s| s.executable) {
        let data = image.read_bytes(section.rva, section.size as usize);
        // Non-overlapping scan, like Python's `re.finditer`.
        let mut p = 0usize;
        while p + 7 <= data.len() {
            if data[p..p + 3] != [0x48, 0x8d, 0x15] {
                p += 1;
                continue;
            }
            let disp = i32::from_le_bytes([data[p + 3], data[p + 4], data[p + 5], data[p + 6]]) as i64;
            let at = p;
            p += 7;
            let load_rva = section.rva + at as u64;
            let string = load_rva as i64 + 7 + disp;
            if string < 0 {
                continue;
            }
            let Some(name) = image.read_c_string(string as u64) else { continue };
            if !exports.contains_key(&name) {
                continue;
            }
            let Some(root) = image.function_root(load_rva) else { continue };
            match groups.iter_mut().find(|(r, _)| *r == root) {
                Some((_, set)) => {
                    set.insert(load_rva);
                }
                None => groups.push((root, BTreeSet::from([load_rva]))),
            }
        }
    }
    groups
}

/// Look for the first call within the next eight instructions, stopping at a
/// `ret`, a jump, or a write to the full 64-bit `rdx`.
///
/// Mirrors `extract_function_bindings` in `discover_api_bindings.py`:
/// * window and order: `range(index + 1, min(index + 9, len))` (line 190), with
///   the `call` test first (line 192), then `ret` / jump (line 195), then the
///   write test;
/// * write test: `if X86_REG_RDX in writes` (line 198), where `writes` is the
///   capstone `regs_access()` write set (line 197).
///
/// The test is on the exact register name `rdx`, not on `edx`. Capstone reports
/// a 32-bit write by its own register (`xor edx, edx` -> `X86_REG_EDX`, not
/// `X86_REG_RDX`), so an `edx` write does not match in Python and must not stop
/// the search here either. The Rust decoder keeps the operand's own name
/// (`x86.rs` `written_registers`), so `"edx"` stays distinct from `"rdx"`.
/// Open item: this relies on capstone reporting 32-bit writes under the 32-bit
/// register ID. Verified only on capstone 5.0.7 (`xor edx,edx` -> `edx` id 24;
/// RDX id 40); other capstone versions were not checked.
fn find_lookup_call(instructions: &[Instruction], index: usize) -> Option<usize> {
    let end = (index + 9).min(instructions.len());
    for current in index + 1..end {
        let following = &instructions[current];
        if following.is("call") {
            return Some(current);
        }
        if following.is("ret") || following.is_jump {
            return None;
        }
        if following.writes.iter().any(|w| w == "rdx") {
            return None;
        }
    }
    None
}

/// Validate the export-binding sites inside one unwind root.
///
/// Each site is `lea rdx,[name]` (the export name) followed within 8 instructions
/// by a `call` (the resolver), `mov [slot], rax` (store of the result), and
/// `test rax, rax` (missing-export check). Returns validated bindings and
/// rejections for sites that matched the name but failed a later check.
pub fn extract_function_bindings(image: &Image, root: u64, exports: &Exports) -> (Vec<Binding>, Vec<Rejection>) {
    let instructions = image.instructions(root);
    let mut bindings = Vec::new();
    let mut rejected = Vec::new();
    for (index, ins) in instructions.iter().enumerate() {
        if !ins.is("lea") || ins.operands.len() != 2 {
            continue;
        }
        let (dest, src) = (&ins.operands[0], &ins.operands[1]);
        if !dest.is_reg("rdx") || !src.is_mem_base("rip") {
            continue;
        }
        let Some(load_rva) = image.to_rva(ins.address) else { continue };
        let Some(name_rva) = image.rel_cell(ins, src) else { continue };
        let Some(name) = image.read_c_string(name_rva) else { continue };
        let Some(&export_rva) = exports.get(&name) else { continue };

        let reject = |reason: &str, rejected: &mut Vec<Rejection>| {
            rejected.push(Rejection { actual: name.clone(), load_rva: Some(load_rva), reason: reason.to_string() });
        };

        let Some(call_index) = find_lookup_call(&instructions, index) else {
            reject("no unambiguous export lookup call", &mut rejected);
            continue;
        };
        if call_index + 2 >= instructions.len() {
            reject("no unambiguous export lookup call", &mut rejected);
            continue;
        }
        let call = &instructions[call_index];
        let store = &instructions[call_index + 1];
        let test = &instructions[call_index + 2];

        let store_ok = store.is("mov")
            && store.operands.len() == 2
            && store.operands[0].is_mem_base("rip")
            && store.operands[0].size == 8
            && store.operands[1].is_reg("rax");
        if !store_ok {
            reject("lookup result is not immediately stored in an API pointer slot", &mut rejected);
            continue;
        }
        let test_ok = test.is("test") && test.operands.len() == 2 && test.operands.iter().all(|op| op.is_reg("rax"));
        if !test_ok {
            reject("lookup result does not have the required missing-export check", &mut rejected);
            continue;
        }
        let slot = image.rel_cell(store, &store.operands[0]);
        let Some(slot_rva) = slot.filter(|rva| image.writable_slot(*rva)) else {
            reject("API pointer slot is not aligned writable image data", &mut rejected);
            continue;
        };
        let target = match call.operands.first() {
            Some(op) if op.is_imm() => image.imm_rva(op).map(CallTarget::Direct),
            Some(op) if op.is_mem_base("rip") => image.rel_cell(call, op).map(CallTarget::Indirect),
            _ => None,
        };
        let Some(call_target) = target else {
            reject("export resolver call target cannot be established", &mut rejected);
            continue;
        };
        let (Some(call_rva), Some(store_rva)) = (image.to_rva(call.address), image.to_rva(store.address)) else {
            continue;
        };
        bindings.push(Binding {
            index: 0,
            actual: name.clone(),
            export_rva,
            slot_rva,
            string_rva: name_rva,
            load_rva,
            call_rva,
            store_rva,
            call_target,
        });
    }
    (bindings, rejected)
}

/// Resolve the binder's resolver to `GetProcAddress`.
///
/// A direct `call imm` is followed breadth-first through the resolver's call
/// graph, bounded by [`MAX_RESOLVER_NODES`] and [`MAX_RESOLVER_DEPTH`], until a
/// `call`/`jmp` through an IAT cell naming `GetProcAddress` is found.
pub fn resolver_import_witness(image: &Image, target: CallTarget) -> Result<ImportWitness> {
    let start = match target {
        CallTarget::Indirect(rva) => {
            if image.import_name(rva).as_deref() == Some("GetProcAddress") {
                return Ok(ImportWitness { import_rva: rva, call_rva: None, functions: Vec::new() });
            }
            return discovery_error("The binder's indirect resolver is not GetProcAddress");
        }
        CallTarget::Direct(rva) => rva,
    };
    let mut pending: VecDeque<(u64, Vec<u64>)> = VecDeque::from([(start, Vec::new())]);
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    while let Some((rva, path)) = pending.pop_front() {
        let root = image.root_or_self(rva);
        if !seen.insert(root) {
            continue;
        }
        if seen.len() > MAX_RESOLVER_NODES || path.len() >= MAX_RESOLVER_DEPTH {
            continue;
        }
        let mut current_path = path.clone();
        current_path.push(root);
        for ins in image.instructions(root).iter() {
            if !(ins.is("call") || ins.is("jmp")) {
                continue;
            }
            let Some(op) = ins.operands.first() else { continue };
            if op.is_mem_base("rip") {
                if let Some(imported) = image.rel_cell(ins, op) {
                    if image.import_name(imported).as_deref() == Some("GetProcAddress") {
                        return Ok(ImportWitness {
                            import_rva: imported,
                            call_rva: image.to_rva(ins.address),
                            functions: current_path,
                        });
                    }
                }
            } else if op.is_imm() {
                if let Some(child) = image.imm_rva(op) {
                    if child < image.size() {
                        pending.push_back((child, current_path.clone()));
                    }
                }
            }
        }
    }
    discovery_error("The shared native API resolver could not be connected to GetProcAddress")
}

/// Full binder discovery over the two images. Mirrors `discover_bindings`.
///
/// Exactly one candidate root must yield a complete, consistent binder.
pub fn discover(unity: &dyn InstructionSource, game: &dyn InstructionSource, digests: ImageDigests) -> Result<Discovery> {
    let unity_image = Image::new(unity);
    let game_image = Image::new(game);
    if !unity_image.is_x64() {
        return discovery_error("Only x64 PE images are supported");
    }
    let exports = export_inventory(&game_image)?;
    let candidates = candidate_functions(&unity_image, &exports);
    let mut results: Vec<(u64, Vec<Binding>, ImportWitness)> = Vec::new();
    for (root, references) in candidates {
        if references.len() < MIN_REFERENCES {
            continue;
        }
        let (bindings, rejected) = extract_function_bindings(&unity_image, root, &exports);
        if bindings.len() < MIN_REFERENCES {
            continue;
        }
        if !rejected.is_empty() {
            let reasons: Vec<String> = rejected.iter().take(3).map(|r| format!("{}: {}", r.actual, r.reason)).collect();
            return discovery_error(format!("A candidate API binder has unvalidated export references: {reasons:?}"));
        }
        let targets: BTreeSet<CallTarget> = bindings.iter().map(|b| b.call_target).collect();
        if targets.len() != 1 {
            return discovery_error("The API binder uses inconsistent native export resolvers");
        }
        let slots: BTreeSet<u64> = bindings.iter().map(|b| b.slot_rva).collect();
        let names: BTreeSet<&str> = bindings.iter().map(|b| b.actual.as_str()).collect();
        if slots.len() != bindings.len() || names.len() != bindings.len() {
            return discovery_error("The API binder has duplicate pointer slots or export names");
        }
        let witness = resolver_import_witness(&unity_image, bindings[0].call_target)?;
        results.push((root, bindings, witness));
    }
    if results.len() != 1 {
        return discovery_error(format!("Expected exactly one complete native API binder, found {}", results.len()));
    }
    let Some((root, mut bindings, witness)) = results.pop() else {
        return discovery_error("Expected exactly one complete native API binder, found 0");
    };
    for (index, binding) in bindings.iter_mut().enumerate() {
        binding.index = index;
    }
    let mut ranges = unity_image.function_ranges(root);
    if ranges.is_empty() {
        return discovery_error("The API binder has no unwind ranges");
    }
    ranges.sort_unstable();
    let loader_length = ranges.iter().map(|(b, e)| e - b).sum();
    Ok(Discovery {
        digests,
        loader_rva: root,
        loader_length,
        loader_ranges: ranges,
        binding_count: bindings.len(),
        bindings,
        witness,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{BINDER_RVA, BinderOpts, GAME_BASE, IMPORT_RVA, RESOLVER_RVA, TEXT_RVA, UNITY_BASE, api_names, binder_fixture};

    fn digests() -> ImageDigests {
        ImageDigests { unity_sha256: "u".repeat(64), game_sha256: "g".repeat(64) }
    }

    #[test]
    fn export_inventory_requires_twenty_local_code_exports() {
        let (_, game) = binder_fixture(&api_names(19), &BinderOpts::default());
        assert!(export_inventory(&Image::new(&game)).is_err());
        let (_, game) = binder_fixture(&api_names(20), &BinderOpts::default());
        let exports = export_inventory(&Image::new(&game)).unwrap();
        assert_eq!(exports.len(), 20);
        assert_eq!(exports["il2cpp_fn_000"], TEXT_RVA);
    }

    #[test]
    fn export_inventory_skips_forwarders_and_non_code() {
        // 23 exports; 3 are filtered out, leaving 20 (the minimum).
        let names = api_names(23);
        let (_, mut game) = binder_fixture(&names, &BinderOpts::default());
        let mut table = game.exports.clone().unwrap();
        table.entries[0].forwarder = true; // dropped
        table.entries[1].rva = 0x40000; // inside export directory: dropped
        table.entries[2].name = b"caf\xc3\xa9".to_vec(); // non-ASCII: dropped
        game.exports = Some(table);
        let exports = export_inventory(&Image::new(&game)).unwrap();
        assert_eq!(exports.len(), 20);
        assert!(!exports.contains_key("il2cpp_fn_000"));
        assert!(!exports.contains_key("il2cpp_fn_001"));
        assert!(!exports.contains_key("il2cpp_fn_002"));
    }

    #[test]
    fn discovers_one_complete_binder_with_loader_order() {
        let names = api_names(24);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        let d = discover(&unity, &game, digests()).unwrap();
        assert_eq!(d.binding_count, 24);
        assert_eq!(d.bindings.len(), 24);
        assert_eq!(d.loader_rva, BINDER_RVA);
        for (i, b) in d.bindings.iter().enumerate() {
            assert_eq!(b.index, i);
            assert_eq!(b.actual, names[i]);
            assert_eq!(b.export_rva, TEXT_RVA + 0x10 * i as u64);
            assert_eq!(b.call_target, CallTarget::Direct(RESOLVER_RVA));
        }
        assert_eq!(d.witness.import_rva, IMPORT_RVA);
        assert_eq!(d.witness.functions, vec![RESOLVER_RVA]);
        assert_eq!(d.loader_length, 24 * 0x20);
    }

    #[test]
    fn non_rax_store_is_rejected() {
        let names = api_names(24);
        let opts = BinderOpts { store_reg: "rcx", ..Default::default() };
        let (unity, game) = binder_fixture(&names, &opts);
        let err = discover(&unity, &game, digests()).unwrap_err();
        assert!(matches!(err, Error::Discovery(_)), "{err:?}");
    }

    #[test]
    fn read_only_pointer_slots_are_rejected() {
        let names = api_names(24);
        let opts = BinderOpts { data_writable: false, ..Default::default() };
        let (unity, game) = binder_fixture(&names, &opts);
        assert!(matches!(discover(&unity, &game, digests()), Err(Error::Discovery(_))));
    }

    #[test]
    fn resolver_import_mismatch_is_rejected() {
        let names = api_names(24);
        let opts = BinderOpts { import: "GetProcAddressX", ..Default::default() };
        let (unity, game) = binder_fixture(&names, &opts);
        assert!(matches!(discover(&unity, &game, digests()), Err(Error::Discovery(_))));
    }

    #[test]
    fn inconsistent_resolvers_are_rejected() {
        let names = api_names(24);
        let opts = BinderOpts { odd_resolver_at: Some(5), ..Default::default() };
        let (unity, game) = binder_fixture(&names, &opts);
        assert!(matches!(discover(&unity, &game, digests()), Err(Error::Discovery(_))));
    }

    #[test]
    fn too_few_bindings_means_no_binder() {
        let names = api_names(10);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        assert!(matches!(discover(&unity, &game, digests()), Err(Error::Discovery(_))));
    }

    #[test]
    fn obfuscated_export_names_do_not_matter() {
        // Names change, addresses and slots stay the same: discovery follows the
        // dataflow, not any fixed name list.
        let original = api_names(24);
        let renamed: Vec<String> = original.iter().map(|n| format!("Q{}", &n[1..])).collect();
        let (u1, g1) = binder_fixture(&original, &BinderOpts::default());
        let (u2, g2) = binder_fixture(&renamed, &BinderOpts::default());
        let d1 = discover(&u1, &g1, digests()).unwrap();
        let d2 = discover(&u2, &g2, digests()).unwrap();
        assert_eq!(d1.binding_count, d2.binding_count);
        for (a, b) in d1.bindings.iter().zip(&d2.bindings) {
            assert_eq!(b.actual, format!("Q{}", &a.actual[1..]));
            assert_eq!(a.slot_rva, b.slot_rva);
            assert_eq!(a.export_rva, b.export_rva);
        }
        let _ = (UNITY_BASE, GAME_BASE);
    }

    fn lookup_window(middle: Instruction) -> Vec<Instruction> {
        vec![
            Instruction::new(0, 7, "lea", vec![]),
            middle,
            Instruction::new(0x10, 2, "call", vec![]),
        ]
    }

    #[test]
    fn edx_write_does_not_stop_lookup_search() {
        // Python: `X86_REG_RDX in writes` (discover_api_bindings.py:198) is false
        // for `xor edx,edx`, so the search continues to the call.
        let ins = lookup_window(Instruction::new(0x8, 2, "xor", vec![]).with_writes(&["edx"]));
        assert_eq!(find_lookup_call(&ins, 0), Some(2));
    }

    #[test]
    fn rdx_write_stops_lookup_search() {
        let ins = lookup_window(Instruction::new(0x8, 3, "xor", vec![]).with_writes(&["rdx"]));
        assert_eq!(find_lookup_call(&ins, 0), None);
    }

    #[test]
    fn ret_and_jump_stop_lookup_search() {
        let ret = lookup_window(Instruction::new(0x8, 1, "ret", vec![]));
        assert_eq!(find_lookup_call(&ret, 0), None);
        let jmp = lookup_window(Instruction::new(0x8, 2, "jmp", vec![]));
        assert_eq!(find_lookup_call(&jmp, 0), None);
    }

    #[test]
    fn publication_json_matches_discovery_shape() {
        let names = api_names(24);
        let (unity, game) = binder_fixture(&names, &BinderOpts::default());
        let d = discover(&unity, &game, digests()).unwrap();
        let j = d.to_json();
        assert_eq!(j.get("binding_count").and_then(crate::json::Json::as_u64), Some(24));
        assert_eq!(j.get("pdb_used").and_then(crate::json::Json::as_bool), Some(false));
        assert_eq!(j.get("bindings").and_then(crate::json::Json::as_array).map(|a| a.len()), Some(24));
    }
}
