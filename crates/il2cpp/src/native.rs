//! Port of `src/MetadataNormalizer/infer_native_decoder.py`.
//!
//! Infers the metadata header transform and per-section XOR expressions from
//! the x86-64 native code of a GameAssembly PE, starting from the verified
//! `il2cpp_init` API. No game version, RVA, field offset or key is embedded;
//! every instruction shape is checked and ambiguous results are rejected.
//!
//! Differences from the Python original, all deliberate:
//!
//! * No file I/O. Callers pass the PE bytes and the API map text.
//! * Addresses are `u64`. Python's `hex(...)` strings are not produced;
//!   callers format the numbers themselves.
//! * The Python `pefile` / capstone pair is replaced by `carx_pe` and
//!   `carx_disasm::x86::decode`. Capstone's operand model is mapped onto the
//!   `carx_disasm` operand model (see [`header_loops`] for the register and
//!   memory conventions). Capstone's `X86_OP_IMM` branch target is
//!   `OperandKind::Target` here.
//! * Init-API INI parsing is a small subset of `configparser`: `[section]`
//!   headers, `key = value` / `key: value`, full-line `#` and `;` comments,
//!   indented continuation lines, and strict duplicate detection. Inline
//!   comments are not supported (configparser does not support them by
//!   default either).
//! * Section containment for the init API uses
//!   `max(VirtualSize, SizeOfRawData)`. This approximates `pefile`'s
//!   `get_section_by_rva`.
//!
//! No `unsafe`, no external crates.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use carx_disasm::json::{self, Json};
use carx_disasm::x86::{self, Insn, Mem, Operand, OperandKind};
use carx_pe::{Arch, PeImage, SectionHeader, DIR_EXPORT};

use crate::sha256;

/// `format` value written by the Python tool.
pub const FORMAT: u32 = 1;
/// `method` value written by the Python tool.
pub const METHOD: &str = "verified-init-callgraph-and-native-decoder-dataflow";
/// Canonical name of the init API whose export anchors discovery.
pub const INIT_EXPORT: &str = "il2cpp_init";

/// Maximum number of distinct native functions visited before failing.
pub const MAX_VISITED: usize = 10_000;
/// Maximum call depth followed from the init export.
pub const MAX_DEPTH: usize = 3;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// Error for any inference failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeError(pub String);

impl fmt::Display for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NativeError {}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, NativeError>;

fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(NativeError(message.into()))
}

fn malformed<T>(what: &str) -> Result<T> {
    fail(format!("Malformed API map: {what}"))
}

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

/// The header-decoding loop found in native code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderLoop {
    /// Number of header bytes the loop decodes.
    pub length: u64,
    /// Rotating key: the displacement of the `lea` before the loop, modulo 256.
    pub key: u8,
    /// Index register of the loop (full 64-bit name, e.g. `rdx`).
    pub index_reg: String,
    /// The other register of the loop's memory operand (the header base).
    pub header_reg: String,
    /// Position in the instruction list of the single matching allocation call.
    pub allocation_index: usize,
    /// RVA of the allocation function.
    pub allocator: u64,
    /// Position in the instruction list of the XOR loop.
    pub loop_index: usize,
    /// RVA of the XOR loop instruction.
    pub loop_rva: u64,
}

/// One section's decoding facts, as read from native code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionInfo {
    /// Header offset of the size field.
    pub size_field: i64,
    /// Header offset of the offset field.
    pub offset_field: i64,
    /// Added to the offset field to obtain the file offset.
    pub offset_adjustment: i64,
    /// Coefficient of the byte index in the XOR key.
    pub xor_index_coefficient: i64,
    /// Coefficient of the section size in the XOR key.
    pub xor_size_coefficient: i64,
    /// Constant term of the XOR key (only the low byte is used).
    pub xor_constant: i64,
    /// RVA of the allocation call.
    pub allocation_rva: u64,
    /// RVA of the copy call.
    pub copy_rva: u64,
    /// Target RVA of the copy call.
    pub copy_function_rva: u64,
    /// RVA of the XOR instruction.
    pub xor_rva: u64,
    /// RVAs of globals that store the runtime pointer for this section.
    pub runtime_pointer_globals: Vec<u64>,
}

/// A discovered decoder: the function, the call path to it, and its sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub function_rva: u64,
    pub call_path: Vec<u64>,
    pub header: HeaderLoop,
    pub sections: Vec<SectionInfo>,
}

/// Full inference result, with the GameAssembly SHA-256 it was computed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inference {
    pub function_rva: u64,
    pub call_path: Vec<u64>,
    pub header: HeaderLoop,
    pub sections: Vec<SectionInfo>,
    pub game_assembly_sha256: String,
    pub native_functions_examined: usize,
}

/// A section's file range after decoding the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSection {
    pub section: SectionInfo,
    pub file_offset: u64,
    pub byte_size: u64,
}

/// A decoded eager section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EagerSection {
    pub section: SectionInfo,
    pub file_offset: u64,
    pub byte_size: u64,
    pub data: Vec<u8>,
    pub decoded_sha256: String,
}

/// Where the init API binding comes from. The caller picks the format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiMap<'a> {
    /// The JSON diagnostic report (identity-bound by SHA-256).
    Json(&'a str),
    /// The generated INI file (identity-bound by TimeDateStamp and SizeOfImage).
    Ini(&'a str),
}

// ---------------------------------------------------------------------------
// Register and operand helpers
// ---------------------------------------------------------------------------

/// Normalizes a register name to its 64-bit family name. Mirrors Python `full()`.
pub fn full(reg: &str) -> String {
    match reg {
        "" => return String::new(),
        "eax" | "ax" | "al" | "ah" => return "rax".to_string(),
        "ecx" | "cx" | "cl" | "ch" => return "rcx".to_string(),
        "edx" | "dx" | "dl" | "dh" => return "rdx".to_string(),
        "ebx" | "bx" | "bl" | "bh" => return "rbx".to_string(),
        _ => {}
    }
    if let Some(rest) = reg.strip_prefix('e') {
        if matches!(rest, "si" | "di" | "sp" | "bp") {
            return format!("r{rest}");
        }
    }
    let bytes = reg.as_bytes();
    if reg.starts_with('r') && bytes.len() > 2 && bytes[1].is_ascii_digit() {
        return reg.trim_end_matches(['d', 'w', 'b']).to_string();
    }
    reg.to_string()
}

fn reg_full_of(op: Option<&Operand>) -> Option<String> {
    match op.map(|o| &o.kind) {
        Some(OperandKind::Reg(r)) => Some(full(r.name)),
        _ => None,
    }
}

fn mem_of(op: Option<&Operand>) -> Option<&Mem> {
    match op.map(|o| &o.kind) {
        Some(OperandKind::Mem(m)) => Some(m),
        _ => None,
    }
}

fn imm_of(op: Option<&Operand>) -> Option<i64> {
    match op.map(|o| &o.kind) {
        Some(OperandKind::Imm(v)) => Some(*v),
        _ => None,
    }
}

fn target_of(op: Option<&Operand>) -> Option<u64> {
    match op.map(|o| &o.kind) {
        Some(OperandKind::Target(t)) => Some(*t),
        _ => None,
    }
}

/// A memory operand of exactly `size == 4` (a dword access).
fn dword_mem(op: Option<&Operand>) -> Option<&Mem> {
    let op = op?;
    if op.size != 4 {
        return None;
    }
    mem_of(Some(op))
}

/// Whether the memory base is the RIP register.
fn is_rip(m: &Mem) -> bool {
    m.base.as_ref().is_some_and(|b| b.name == "rip")
}

/// Full name of the base (`index == false`) or index register. Empty if absent,
/// as Python's `memreg` returns `''` when capstone reports no register.
fn memreg(m: &Mem, index: bool) -> String {
    let reg = if index { m.index.as_ref() } else { m.base.as_ref() };
    reg.map(|r| full(r.name)).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// Linear sweep of `bytes` starting at `address`, stopping at the first
/// undecodable instruction (capstone's `disasm` behaviour).
pub fn decode_all(bytes: &[u8], address: u64) -> Vec<Insn> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let Ok(insn) = x86::decode(&bytes[offset..], address.wrapping_add(offset as u64)) else {
            break;
        };
        if insn.len == 0 {
            break;
        }
        offset += insn.len;
        out.push(insn);
    }
    out
}

/// Decodes a leaf function: stops after the first `ret`, `int3` or `jmp`.
pub fn decode_leaf(bytes: &[u8], address: u64) -> Vec<Insn> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let Ok(insn) = x86::decode(&bytes[offset..], address.wrapping_add(offset as u64)) else {
            break;
        };
        if insn.len == 0 {
            break;
        }
        offset += insn.len;
        let stop = matches!(insn.mnemonic, "ret" | "int3" | "jmp");
        out.push(insn);
        if stop {
            break;
        }
    }
    out
}

/// Direct `call`/`jmp` targets that fall inside the image, as RVAs.
pub fn direct_calls(image_base: u64, size_of_image: u64, ins: &[Insn]) -> Vec<u64> {
    ins.iter()
        .filter(|i| i.mnemonic == "call" || i.mnemonic == "jmp")
        .filter_map(|i| target_of(i.operands.first()))
        .map(|t| t.wrapping_sub(image_base))
        .filter(|&rva| rva < size_of_image)
        .collect()
}

// ---------------------------------------------------------------------------
// Pattern matching
// ---------------------------------------------------------------------------

/// `cmp <reg>, <imm>` with an immediate in 128..=8192. Returns (index, length).
fn compare_pattern(x: &Insn) -> Option<(String, i64)> {
    if x.mnemonic != "cmp" {
        return None;
    }
    let index = reg_full_of(x.operands.first())?;
    let length = imm_of(x.operands.get(1))?;
    (128..=8192).contains(&length).then_some((index, length))
}

/// `lea rax, [index + disp]` with no index register. Returns the displacement.
fn lea_of_index(x: &Insn, index: &str) -> Option<i64> {
    if x.mnemonic != "lea" || reg_full_of(x.operands.first()).as_deref() != Some("rax") {
        return None;
    }
    let m = mem_of(x.operands.get(1))?;
    (memreg(m, false) == index && m.index.is_none()).then_some(m.disp)
}

/// Finds header-decoding loops: `xor byte [base+index], al` followed closely by a
/// bounded `cmp index, length`, preceded by a `lea rax,[index+key]` and by
/// exactly one allocation call whose setup loads `length` into `ecx`.
///
/// Register names are normalized by [`full`]. `image_base` converts absolute
/// call targets and addresses to RVAs.
pub fn header_loops(image_base: u64, ins: &[Insn]) -> Vec<HeaderLoop> {
    let mut result = Vec::new();
    for (k, i) in ins.iter().enumerate() {
        if i.mnemonic != "xor" || i.operands.len() != 2 {
            continue;
        }
        let Some(dst_mem) = mem_of(i.operands.first()) else {
            continue;
        };
        if i.operands[0].size != 1 || reg_full_of(i.operands.get(1)).as_deref() != Some("rax") {
            continue;
        }

        let end = (k + 6).min(ins.len());
        let Some((index, length)) = ins[k + 1..end].iter().find_map(compare_pattern) else {
            continue;
        };

        let lea_start = k.saturating_sub(4);
        let Some(disp) = ins[lea_start..k]
            .iter()
            .rev()
            .find_map(|x| lea_of_index(x, &index))
        else {
            continue;
        };

        let mut allocations: Vec<(usize, u64)> = Vec::new();
        for (n, x) in ins[..k].iter().enumerate() {
            if x.mnemonic != "call" {
                continue;
            }
            let Some(target) = target_of(x.operands.first()) else {
                continue;
            };
            let setup_start = n.saturating_sub(5);
            let has_setup = ins[setup_start..n].iter().rev().any(|p| {
                p.mnemonic == "mov"
                    && reg_full_of(p.operands.first()).as_deref() == Some("rcx")
                    && imm_of(p.operands.get(1)) == Some(length)
            });
            if has_setup {
                allocations.push((n, target));
            }
        }
        if allocations.len() != 1 {
            continue;
        }
        let (allocation_index, alloc_target) = allocations[0];

        let mut regs: BTreeSet<String> =
            BTreeSet::from([memreg(dst_mem, false), memreg(dst_mem, true)]);
        if !regs.contains(&index) {
            continue;
        }
        regs.remove(&index);
        let mut rest = regs.into_iter();
        let (Some(header_reg), None) = (rest.next(), rest.next()) else {
            continue;
        };

        result.push(HeaderLoop {
            length: length as u64,
            key: (disp & 255) as u8,
            index_reg: index,
            header_reg,
            allocation_index,
            allocator: alloc_target.wrapping_sub(image_base),
            loop_index: k,
            loop_rva: i.address.wrapping_sub(image_base),
        });
    }
    result
}

/// A dword memory operand whose base is not RIP, loaded into `rcx`.
fn is_rcx_dword_load(x: &Insn) -> bool {
    (x.mnemonic == "mov" || x.mnemonic == "movsxd")
        && reg_full_of(x.operands.first()).as_deref() == Some("rcx")
        && dword_mem(x.operands.get(1)).is_some_and(|m| !is_rip(m))
}

/// Extracts the section descriptors that follow a header loop. Each section is
/// `[size load] call alloc; [offset load, size load, delta, call copy;]
/// [XOR expression]; xor [mem], al`. Any shape mismatch in the XOR expression
/// is an error, as in the Python original.
pub fn extract_sections(
    image_base: u64,
    ins: &[Insn],
    header: &HeaderLoop,
) -> Result<Vec<SectionInfo>> {
    let allocations: Vec<usize> = ins
        .iter()
        .enumerate()
        .filter(|(k, x)| {
            *k > header.loop_index
                && x.mnemonic == "call"
                && target_of(x.operands.first())
                    .is_some_and(|t| t.wrapping_sub(image_base) == header.allocator)
        })
        .map(|(k, _)| k)
        .collect();
    let ends: Vec<usize> = allocations
        .iter()
        .skip(1)
        .copied()
        .chain(std::iter::once(ins.len()))
        .collect();

    let mut sections = Vec::new();
    for (&at, &next_at) in allocations.iter().zip(&ends) {
        let Some(load) = ins[at.saturating_sub(5)..at]
            .iter()
            .rev()
            .find(|x| is_rcx_dword_load(x))
        else {
            continue;
        };
        let size_field = match mem_of(load.operands.get(1)) {
            Some(m) => m.disp,
            None => continue,
        };

        let span = &ins[at + 1..next_at];
        let Some((copy_at, copy_target)) = span.iter().enumerate().find_map(|(n, x)| {
            if x.mnemonic == "call" {
                target_of(x.operands.first()).map(|t| (n, t))
            } else {
                None
            }
        }) else {
            continue;
        };
        let setup = &span[..copy_at];
        let copy = &span[copy_at];

        let offset_load = setup.iter().find(|x| {
            x.mnemonic == "mov"
                && reg_full_of(x.operands.first()).as_deref() == Some("rcx")
                && dword_mem(x.operands.get(1)).is_some_and(|m| !is_rip(m))
        });
        let size_load = setup.iter().find(|x| {
            x.mnemonic == "movsxd"
                && reg_full_of(x.operands.first()).as_deref() == Some("r8")
                && mem_of(x.operands.get(1)).is_some_and(|m| m.disp == size_field)
        });
        let (Some(offset_load), Some(_)) = (offset_load, size_load) else {
            continue;
        };
        let offset_field = match mem_of(offset_load.operands.get(1)) {
            Some(m) => m.disp,
            None => continue,
        };

        let mut delta: i64 = 0;
        for x in setup {
            if (x.mnemonic == "add" || x.mnemonic == "sub")
                && reg_full_of(x.operands.first()).as_deref() == Some("rcx")
            {
                if let Some(v) = imm_of(x.operands.get(1)) {
                    let term = if x.mnemonic == "add" { v } else { v.wrapping_neg() };
                    delta = delta.wrapping_add(term);
                }
            }
        }

        let Some(xor_at) = span
            .iter()
            .enumerate()
            .skip(copy_at + 1)
            .find(|(_, x)| {
                x.mnemonic == "xor"
                    && x.operands.first().is_some_and(|o| o.size == 1 && mem_of(Some(o)).is_some())
                    && reg_full_of(x.operands.get(1)).as_deref() == Some("rax")
            })
            .map(|(n, _)| n)
        else {
            continue;
        };

        // Affine XOR expression: [index coefficient, size coefficient, constant].
        let mut expression: Option<[i64; 3]> = None;
        let lo = (copy_at + 1).max(xor_at.saturating_sub(8));
        // The loop counter is rcx in the builds the original knew; the CarX
        // build of 2026-12-05 also counts in the XOR's base register (rbx).
        let counter = mem_of(span[xor_at].operands.first()).map(|m| memreg(m, false));
        let is_counter = |reg: &str| reg == "rcx" || counter.as_deref() == Some(reg);
        for x in &span[lo..xor_at] {
            let Some(dst) = x.operands.first() else {
                continue;
            };
            let dst_reg = reg_full_of(Some(dst));
            if x.mnemonic == "lea" && dst_reg.as_deref() == Some("rax") {
                if let Some(m) = mem_of(x.operands.get(1)) {
                    if is_counter(&memreg(m, false)) && m.index.is_none() {
                        expression = Some([1, 0, m.disp]);
                    }
                }
            } else if x.mnemonic == "movzx"
                && dst_reg.as_deref() == Some("rax")
                && reg_full_of(x.operands.get(1)).as_deref().is_some_and(is_counter)
            {
                expression = Some([1, 0, 0]);
            } else if (x.mnemonic == "inc" || x.mnemonic == "dec") && dst_reg.as_deref() == Some("rax") {
                // (`sub al, [size]; dec al` in the CarX build of 2026-12-28)
                if let Some(e) = expression.as_mut() {
                    e[2] = e[2].wrapping_add(if x.mnemonic == "inc" { 1 } else { -1 });
                }
            } else if (x.mnemonic == "add" || x.mnemonic == "sub")
                && dst_reg.as_deref() == Some("rax")
                && expression.is_some()
            {
                let sign: i64 = if x.mnemonic == "add" { 1 } else { -1 };
                match x.operands.get(1).map(|o| (&o.kind, o.size)) {
                    Some((OperandKind::Imm(v), _)) => {
                        if let Some(e) = expression.as_mut() {
                            e[2] = e[2].wrapping_add(sign.wrapping_mul(*v));
                        }
                    }
                    Some((OperandKind::Mem(m), 1)) if m.disp == size_field => {
                        if let Some(e) = expression.as_mut() {
                            e[1] = e[1].wrapping_add(sign);
                        }
                    }
                    _ => expression = None,
                }
            }
        }
        let Some(expr) = expression else {
            return fail(format!(
                "Unknown section XOR arithmetic at {:x}",
                span[xor_at].address.wrapping_sub(image_base)
            ));
        };

        let mut globals = Vec::new();
        for x in setup {
            if x.mnemonic != "mov" || reg_full_of(x.operands.get(1)).as_deref() != Some("rax") {
                continue;
            }
            if let Some(m) = mem_of(x.operands.first()) {
                if is_rip(m) {
                    let target = x
                        .address
                        .wrapping_add(x.len as u64)
                        .wrapping_add(m.disp as u64);
                    globals.push(target.wrapping_sub(image_base));
                }
            }
        }

        sections.push(SectionInfo {
            size_field,
            offset_field,
            offset_adjustment: delta,
            xor_index_coefficient: expr[0],
            xor_size_coefficient: expr[1],
            xor_constant: expr[2],
            allocation_rva: ins[at].address.wrapping_sub(image_base),
            copy_rva: copy.address.wrapping_sub(image_base),
            copy_function_rva: copy_target.wrapping_sub(image_base),
            xor_rva: span[xor_at].address.wrapping_sub(image_base),
            runtime_pointer_globals: globals,
        });
    }
    Ok(sections)
}

// ---------------------------------------------------------------------------
// Callgraph discovery
// ---------------------------------------------------------------------------

/// Source of native functions. The PE-backed [`NativeImage`] implements it;
/// tests implement it over synthetic code.
pub trait FunctionSource {
    /// Preferred load address of the image.
    fn image_base(&self) -> u64;
    /// `SizeOfImage` of the image.
    fn size_of_image(&self) -> u64;
    /// Chain root of the function beginning at `rva` (identity if none).
    fn root_of(&self, rva: u64) -> u64;
    /// Decoded instructions of the function rooted at `root`.
    fn function(&self, root: u64) -> Result<Vec<Insn>>;
}

/// Breadth-first search from `start` (depth limit [`MAX_DEPTH`], visited limit
/// [`MAX_VISITED`]). Returns the single candidate decoder and the number of
/// distinct roots visited. Zero or several candidates is an error.
pub fn discover(source: &dyn FunctionSource, start: u64) -> Result<(Candidate, usize)> {
    let base = source.image_base();
    let mut visited: BTreeSet<u64> = BTreeSet::new();
    let mut queue: VecDeque<(u64, usize, Vec<u64>)> = VecDeque::from([(start, 0, Vec::new())]);
    let mut candidates: Vec<Candidate> = Vec::new();

    while let Some((rva, depth, path)) = queue.pop_front() {
        let root = source.root_of(rva);
        if visited.contains(&root) {
            continue;
        }
        visited.insert(root);
        if visited.len() > MAX_VISITED {
            return fail("Native callgraph exceeds diagnostic bound");
        }

        let ins = source.function(root)?;
        let mut call_path = path.clone();
        call_path.push(root);
        for header in header_loops(base, &ins) {
            let sections = extract_sections(base, &ins, &header)?;
            if sections.len() >= 3 {
                candidates.push(Candidate {
                    function_rva: root,
                    call_path: call_path.clone(),
                    header,
                    sections,
                });
            }
        }

        if depth < MAX_DEPTH {
            for target in direct_calls(base, source.size_of_image(), &ins) {
                if !visited.contains(&target) {
                    queue.push_back((target, depth + 1, call_path.clone()));
                }
            }
        }
    }

    let count = candidates.len();
    if count != 1 {
        return fail(format!(
            "Expected one unambiguous metadata decoder; found {count} among {} native functions",
            visited.len()
        ));
    }
    let candidate = candidates
        .pop()
        .ok_or_else(|| NativeError("internal: candidate vanished".to_string()))?;
    Ok((candidate, visited.len()))
}

// ---------------------------------------------------------------------------
// PE-backed function source
// ---------------------------------------------------------------------------

/// A PE image prepared for discovery: exception-directory chains resolved and
/// every function's unwind ranges grouped under its root.
pub struct NativeImage<'a> {
    pe: PeImage<'a>,
    /// Record begin RVA -> chain root RVA (only for exact record begins).
    to_root: BTreeMap<u64, u64>,
    /// Root RVA -> `(begin, end)` ranges that share that root.
    groups: BTreeMap<u64, Vec<(u64, u64)>>,
}

impl<'a> NativeImage<'a> {
    /// Parses `bytes` as an x64 PE with an exception directory.
    pub fn new(bytes: &'a [u8]) -> Result<Self> {
        let pe = carx_pe::parse(bytes).map_err(|e| NativeError(format!("PE parse failed: {e}")))?;
        if pe.arch != Arch::X64 {
            return fail("Native metadata inference currently supports x64 PE images");
        }
        if !pe.sections.iter().any(|s| s.name.starts_with(".pdata")) {
            return fail("PE image has no .pdata section");
        }
        let index = pe
            .unwind_index()
            .map_err(|e| NativeError(format!("Invalid unwind information: {e}")))?;

        let mut to_root = BTreeMap::new();
        for f in index.functions() {
            let begin = u64::from(f.begin_rva);
            let root = index.root_of(f.begin_rva).map_or(begin, u64::from);
            to_root.insert(begin, root);
        }
        let mut groups = BTreeMap::new();
        for root in index.roots() {
            let ranges: Vec<(u64, u64)> = index
                .ranges_of(root)
                .iter()
                .map(|&(a, b)| (u64::from(a), u64::from(b)))
                .collect();
            groups.insert(u64::from(root), ranges);
        }
        Ok(Self { pe, to_root, groups })
    }

    /// The underlying parsed PE.
    pub fn pe(&self) -> &PeImage<'a> {
        &self.pe
    }

    fn get_data(&self, rva: u64, len: usize) -> Result<&'a [u8]> {
        let rva32 = u32::try_from(rva)
            .map_err(|_| NativeError(format!("RVA {rva:#x} exceeds 32 bits")))?;
        self.pe
            .get_data(rva32, len)
            .map_err(|e| NativeError(format!("RVA {rva:#x} is not file-backed: {e}")))
    }
}

impl FunctionSource for NativeImage<'_> {
    fn image_base(&self) -> u64 {
        self.pe.image_base
    }

    fn size_of_image(&self) -> u64 {
        u64::from(self.pe.size_of_image)
    }

    fn root_of(&self, rva: u64) -> u64 {
        self.to_root.get(&rva).copied().unwrap_or(rva)
    }

    fn function(&self, root: u64) -> Result<Vec<Insn>> {
        let root = self.root_of(root);
        let base = self.image_base();
        match self.groups.get(&root) {
            Some(ranges) => {
                let mut ranges = ranges.clone();
                ranges.sort_unstable();
                let mut out = Vec::new();
                for (a, b) in ranges {
                    let bytes = self.get_data(a, b.saturating_sub(a) as usize)?;
                    out.extend(decode_all(bytes, base.wrapping_add(a)));
                }
                Ok(out)
            }
            None => {
                // Leaf API wrappers have no unwind record. Stop at their tail jump.
                let bytes = self.get_data(root, 256)?;
                Ok(decode_leaf(bytes, base.wrapping_add(root)))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Init API validation
// ---------------------------------------------------------------------------

fn parse_hex(text: &str) -> Option<u64> {
    let t = text.trim();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    u64::from_str_radix(t, 16).ok()
}

/// Section containing `rva`, approximating `pefile`'s `get_section_by_rva`.
fn section_containing<'s>(pe: &'s PeImage<'_>, rva: u64) -> Option<&'s SectionHeader> {
    pe.sections.iter().find(|s| {
        let start = u64::from(s.virtual_address);
        let span = u64::from(s.virtual_size.max(s.size_of_raw_data));
        start <= rva && rva < start.saturating_add(span)
    })
}

/// Ordered INI document: section name -> (key -> value).
type IniDoc = BTreeMap<String, BTreeMap<String, String>>;

/// Minimal `configparser` subset. See the module docs for the exact scope.
fn parse_ini(text: &str) -> Result<IniDoc> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut doc: IniDoc = BTreeMap::new();
    let mut section: Option<String> = None;
    let mut last_key: Option<String> = None;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if raw.starts_with(char::is_whitespace) {
            let (Some(s), Some(k)) = (section.as_ref(), last_key.as_ref()) else {
                return fail("INI continuation line without a key");
            };
            let Some(value) = doc.get_mut(s).and_then(|m| m.get_mut(k)) else {
                return fail("INI continuation line without a key");
            };
            value.push('\n');
            value.push_str(trimmed);
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some(name) = rest.strip_suffix(']') else {
                return fail("Malformed INI section header");
            };
            if doc.contains_key(name) {
                return fail(format!("Duplicate INI section {name}"));
            }
            doc.insert(name.to_string(), BTreeMap::new());
            section = Some(name.to_string());
            last_key = None;
            continue;
        }
        let Some(pos) = trimmed.find(['=', ':']) else {
            return fail("Malformed INI line");
        };
        let key = trimmed[..pos].trim().to_string();
        let value = trimmed[pos + 1..].trim().to_string();
        let Some(s) = section.as_ref() else {
            return fail("INI option before any section");
        };
        let Some(map) = doc.get_mut(s) else {
            return fail("INI option before any section");
        };
        if map.contains_key(&key) {
            return fail(format!("Duplicate INI option {key}"));
        }
        map.insert(key.clone(), value);
        last_key = Some(key);
    }
    Ok(doc)
}

fn json_start(pe: &PeImage<'_>, text: &str, actual: &str) -> Result<u64> {
    // Python reads this file as utf-8-sig, so a leading BOM is ignored.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Ok(api) = json::parse(text) else {
        return malformed("JSON does not parse");
    };
    let Some(sha) = api.get("game_assembly_sha256").and_then(Json::as_str) else {
        return malformed("missing game_assembly_sha256");
    };
    if sha.to_ascii_lowercase() != actual {
        return fail("API map does not match GameAssembly SHA256");
    }
    let Some(alias) = api
        .get("mapping")
        .and_then(|m| m.get(INIT_EXPORT))
        .and_then(Json::as_str)
    else {
        return malformed("missing mapping.il2cpp_init");
    };
    let witness = api
        .get("witnesses")
        .and_then(Json::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.get("canonical").and_then(Json::as_str) == Some(INIT_EXPORT))
        });
    let start = pe.find_export(alias).map(|e| u64::from(e.rva));
    let (Some(start), Some(witness)) = (start, witness) else {
        return fail("Init API witness does not match the native export");
    };
    let witness_actual = witness.get("actual").and_then(Json::as_str);
    let witness_rva = witness
        .get("export_rva")
        .and_then(Json::as_str)
        .and_then(parse_hex);
    if witness_actual != Some(alias) || witness_rva != Some(start) {
        return fail("Init API witness does not match the native export");
    }
    Ok(start)
}

fn ini_start(pe: &PeImage<'_>, text: &str) -> Result<u64> {
    let ini = parse_ini(text)?;
    let Some(target) = ini.get("Target") else {
        return malformed("missing [Target]");
    };
    let timestamp = target.get("TimeDateStamp").and_then(|v| parse_hex(v));
    let size = target.get("SizeOfImage").and_then(|v| parse_hex(v));
    if timestamp != Some(u64::from(pe.timestamp))
        || size != Some(u64::from(pe.size_of_image))
    {
        return fail("API map target identity does not match GameAssembly");
    }
    let Some(value) = ini.get("Exports").and_then(|e| e.get(INIT_EXPORT)) else {
        return malformed("missing [Exports] il2cpp_init");
    };
    let parts: Vec<&str> = value.split(',').collect();
    if parts.len() != 2 {
        return fail("Malformed il2cpp_init API binding");
    }
    let (alias, expected) = (parts[0], parts[1]);
    let start = pe.find_export(alias).map(|e| u64::from(e.rva));
    match start {
        Some(start) if parse_hex(expected) == Some(start) => Ok(start),
        _ => fail("Init API alias/RVA does not match GameAssembly export"),
    }
}

/// Validates the init API binding and returns the init RVA.
pub fn validate_init(pe: &PeImage<'_>, api: ApiMap<'_>, actual_sha256: &str) -> Result<u64> {
    let start = match api {
        ApiMap::Json(text) => json_start(pe, text, actual_sha256)?,
        ApiMap::Ini(text) => ini_start(pe, text)?,
    };
    let section = section_containing(pe, start);
    let dir = pe.data_directories[DIR_EXPORT];
    let dir_start = u64::from(dir.rva);
    let in_export = dir_start <= start && start < dir_start.saturating_add(u64::from(dir.size));
    match section {
        Some(s) if s.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 && !in_export => Ok(start),
        _ => fail("Init API is not executable local native code"),
    }
}

// ---------------------------------------------------------------------------
// Top-level inference and decoding
// ---------------------------------------------------------------------------

/// Infers the decoder from GameAssembly bytes and an init API binding.
pub fn infer_decoder(game: &[u8], api_map: ApiMap<'_>) -> Result<Inference> {
    let actual = sha256::hex(game);
    let image = NativeImage::new(game)?;
    let start = validate_init(image.pe(), api_map, &actual)?;
    let (candidate, visited) = discover(&image, start)?;
    Ok(Inference {
        function_rva: candidate.function_rva,
        call_path: candidate.call_path,
        header: candidate.header,
        sections: candidate.sections,
        game_assembly_sha256: actual,
        native_functions_examined: visited,
    })
}

/// Reads a little-endian u32 at `offset`, as Python `struct.unpack_from('<I',
/// header, offset)`: a negative offset counts from the end of the buffer.
/// Errors when the 4-byte read would fall outside the buffer.
fn read_header_u32(header: &[u8], offset: i64) -> Result<u32> {
    let len = header.len() as i64;
    let start = if offset < 0 { len.saturating_add(offset) } else { offset };
    let bytes = usize::try_from(start)
        .ok()
        .and_then(|s| header.get(s..s.saturating_add(4)))
        .ok_or_else(|| NativeError(format!("header offset {offset:#x} is outside the header")))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Applies the inferred native header transform without mutating the input.
pub fn decode_header(metadata: &[u8], inference: &Inference) -> Result<Vec<u8>> {
    let length = inference.header.length as usize;
    if metadata.len() < length {
        return fail("Metadata is shorter than the inferred native header");
    }
    let key = u64::from(inference.header.key);
    Ok(metadata[..length]
        .iter()
        .enumerate()
        .map(|(index, &value)| value ^ ((((index as u64) + key) & 255) as u8))
        .collect())
}

/// Validates section headers against the metadata length and annotates them
/// with file ranges.
pub fn resolve_section_ranges(
    metadata: &[u8],
    inference: &Inference,
) -> Result<Vec<ResolvedSection>> {
    let header = decode_header(metadata, inference)?;
    let header_length = i128::from(inference.header.length);
    let mut result = Vec::new();
    for (index, section) in inference.sections.iter().enumerate() {
        let size = read_header_u32(&header, section.size_field)?;
        let offset = i128::from(read_header_u32(&header, section.offset_field)?)
            + i128::from(section.offset_adjustment);
        if offset < header_length || offset + i128::from(size) > metadata.len() as i128 {
            return fail(format!(
                "Inferred section {index} lies outside metadata: {offset:x}+{size:x}"
            ));
        }
        result.push(ResolvedSection {
            section: section.clone(),
            file_offset: offset as u64,
            byte_size: u64::from(size),
        });
    }
    let mut ranges: Vec<(u64, u64)> = result
        .iter()
        .filter(|r| r.byte_size != 0)
        .map(|r| (r.file_offset, r.file_offset + r.byte_size))
        .collect();
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[0].1 > w[1].0) {
        return fail("Inferred eager metadata sections overlap");
    }
    Ok(result)
}

/// Decodes every inferred eager section's bytes with its affine XOR expression.
pub fn decode_eager_sections(metadata: &[u8], inference: &Inference) -> Result<Vec<EagerSection>> {
    let mut result = Vec::new();
    for resolved in resolve_section_ranges(metadata, inference)? {
        let size = resolved.byte_size;
        let start = resolved.file_offset as usize;
        let end = start + size as usize;
        let s = &resolved.section;
        let data: Vec<u8> = metadata[start..end]
            .iter()
            .enumerate()
            .map(|(index, &value)| {
                let key = (index as i64)
                    .wrapping_mul(s.xor_index_coefficient)
                    .wrapping_add((size as i64).wrapping_mul(s.xor_size_coefficient))
                    .wrapping_add(s.xor_constant)
                    & 255;
                value ^ (key as u8)
            })
            .collect();
        let decoded_sha256 = sha256::hex(&data);
        result.push(EagerSection {
            section: resolved.section,
            file_offset: resolved.file_offset,
            byte_size: size,
            data,
            decoded_sha256,
        });
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1_4000_0000;
    const INIT_RVA: u64 = 0x1000;
    const DECODER_RVA: u64 = 0x1100;
    const ALLOC_RVA: u64 = 0x1300;
    const COPY_RVA: u64 = 0x1310;

    /// Byte assembler with RVA-aware `call rel32`.
    struct Asm {
        code_rva: u64,
        bytes: Vec<u8>,
    }

    impl Asm {
        fn new(code_rva: u64) -> Self {
            Self { code_rva, bytes: Vec::new() }
        }

        fn raw(&mut self, b: &[u8]) -> &mut Self {
            self.bytes.extend_from_slice(b);
            self
        }

        fn call(&mut self, target_rva: u64) -> &mut Self {
            let next = BASE + self.code_rva + self.bytes.len() as u64 + 5;
            let rel = (BASE + target_rva) as i64 - next as i64;
            self.bytes.push(0xE8);
            self.bytes.extend_from_slice(&(rel as i32).to_le_bytes());
            self
        }
    }

    /// `xor edx,edx; mov ecx,0x200; call alloc; lea rax,[rdx+0x5a];
    /// xor [rcx+rdx],al; add edx,1; cmp edx,0x200; jb loop; ret`.
    fn header_block(a: &mut Asm, alloc: u64) {
        a.raw(&[0x31, 0xD2]);
        a.raw(&[0xB9, 0x00, 0x02, 0x00, 0x00]);
        a.call(alloc);
        a.raw(&[0x48, 0x8D, 0x42, 0x5A]);
        a.raw(&[0x30, 0x04, 0x11]);
        a.raw(&[0x83, 0xC2, 0x01]);
        a.raw(&[0x81, 0xFA, 0x00, 0x02, 0x00, 0x00]);
        a.raw(&[0x72, 0xF2]);
        a.raw(&[0xC3]);
    }

    /// One section: size load, allocation, offset load, size load, delta, copy,
    /// affine expression, xor.
    fn section_block(a: &mut Asm, alloc: u64, copy: u64, p: [i8; 5]) {
        let [sz, off, delta, expr, addk] = p;
        a.raw(&[0x8B, 0x4B, sz as u8]); // mov ecx,[rbx+sz]
        a.call(alloc);
        a.raw(&[0x8B, 0x4B, off as u8]); // mov ecx,[rbx+off]
        a.raw(&[0x4C, 0x63, 0x43, sz as u8]); // movsxd r8,[rbx+sz]
        a.raw(&[0x48, 0x83, 0xC1, delta as u8]); // add rcx,delta
        a.call(copy);
        a.raw(&[0x48, 0x8D, 0x41, expr as u8]); // lea rax,[rcx+expr]
        a.raw(&[0x48, 0x83, 0xC0, addk as u8]); // add rax,addk
        a.raw(&[0x30, 0x04, 0x11]); // xor [rcx+rdx],al
    }

    fn decoder_code(alloc: u64, copy: u64) -> Vec<u8> {
        let mut a = Asm::new(DECODER_RVA);
        header_block(&mut a, alloc);
        section_block(&mut a, alloc, copy, [0x10, 0x14, 0x20, 0x33, 0x11]);
        section_block(&mut a, alloc, copy, [0x18, 0x1C, -8, 0x10, 0x05]);
        section_block(&mut a, alloc, copy, [0x20, 0x24, 0x04, 0x00, 0x7F]);
        a.bytes
    }

    fn fake_function(rva: u64, bytes: &[u8]) -> Vec<Insn> {
        decode_all(bytes, BASE + rva)
    }

    #[test]
    fn full_normalizes_register_aliases() {
        assert_eq!(full("eax"), "rax");
        assert_eq!(full("ah"), "rax");
        assert_eq!(full("cl"), "rcx");
        assert_eq!(full("dx"), "rdx");
        assert_eq!(full("bh"), "rbx");
        assert_eq!(full("esi"), "rsi");
        assert_eq!(full("bp"), "bp");
        assert_eq!(full("r8d"), "r8");
        assert_eq!(full("r10w"), "r10");
        assert_eq!(full("r15b"), "r15");
        assert_eq!(full("r8"), "r8");
        assert_eq!(full("rsp"), "rsp");
        assert_eq!(full("sil"), "sil");
        assert_eq!(full(""), "");
    }

    #[test]
    fn decoder_instruction_shapes_are_recognized() {
        let code = decoder_code(ALLOC_RVA, COPY_RVA);
        let ins = decode_all(&code, BASE + DECODER_RVA);
        let mnems: Vec<&str> = ins.iter().map(|i| i.mnemonic).collect();
        assert!(mnems.contains(&"xor"), "{mnems:?}");
        assert!(mnems.contains(&"movsxd"), "{mnems:?}");
        assert!(mnems.contains(&"lea"), "{mnems:?}");
        assert!(mnems.contains(&"cmp"), "{mnems:?}");
        let total: usize = ins.iter().map(|i| i.len).sum();
        assert_eq!(total, code.len(), "linear sweep must cover the whole block");
    }

    #[test]
    fn header_loop_is_found_with_expected_fields() {
        let mut a = Asm::new(DECODER_RVA);
        header_block(&mut a, ALLOC_RVA);
        let ins = decode_all(&a.bytes, BASE + DECODER_RVA);
        let loops = header_loops(BASE, &ins);
        assert_eq!(loops.len(), 1, "{loops:?}");
        let h = &loops[0];
        assert_eq!(h.length, 0x200);
        assert_eq!(h.key, 0x5A);
        assert_eq!(h.index_reg, "rdx");
        assert_eq!(h.header_reg, "rcx");
        assert_eq!(h.allocator, ALLOC_RVA);
        assert_eq!(h.allocation_index, 2);
        assert_eq!(h.loop_index, 4);
        assert_eq!(h.loop_rva, DECODER_RVA + 0x10);
    }

    #[test]
    fn header_loop_rejects_two_allocations() {
        let mut a = Asm::new(DECODER_RVA);
        a.raw(&[0xB9, 0x00, 0x02, 0x00, 0x00]);
        a.call(ALLOC_RVA);
        header_block(&mut a, ALLOC_RVA);
        let ins = decode_all(&a.bytes, BASE + DECODER_RVA);
        assert!(header_loops(BASE, &ins).is_empty());
    }

    #[test]
    fn header_loop_rejects_out_of_range_length() {
        let mut a = Asm::new(DECODER_RVA);
        header_block(&mut a, ALLOC_RVA);
        // Patch the cmp edx, 0x200 immediate (81 FA 00 02 00 00) to 127, below the 128..=8192 range.
        let pos = a
            .bytes
            .windows(2)
            .position(|w| w == [0x81, 0xFA])
            .expect("cmp encoding present");
        a.bytes[pos + 2] = 0x7F;
        a.bytes[pos + 3] = 0x00;
        let ins = decode_all(&a.bytes, BASE + DECODER_RVA);
        assert!(header_loops(BASE, &ins).is_empty());
    }

    #[test]
    fn extract_sections_reads_three_blocks() {
        let code = decoder_code(ALLOC_RVA, COPY_RVA);
        let ins = decode_all(&code, BASE + DECODER_RVA);
        let loops = header_loops(BASE, &ins);
        assert_eq!(loops.len(), 1);
        let sections = extract_sections(BASE, &ins, &loops[0]).expect("sections");
        assert_eq!(sections.len(), 3, "{sections:?}");

        let a = &sections[0];
        assert_eq!(a.size_field, 0x10);
        assert_eq!(a.offset_field, 0x14);
        assert_eq!(a.offset_adjustment, 0x20);
        assert_eq!(
            (a.xor_index_coefficient, a.xor_size_coefficient, a.xor_constant),
            (1, 0, 0x33 + 0x11)
        );
        assert_eq!(a.copy_function_rva, COPY_RVA);
        assert!(a.runtime_pointer_globals.is_empty());

        let b = &sections[1];
        assert_eq!(b.size_field, 0x18);
        assert_eq!(b.offset_field, 0x1C);
        assert_eq!(b.offset_adjustment, -8);
        assert_eq!(b.xor_constant, 0x10 + 0x05);

        let c = &sections[2];
        assert_eq!(c.size_field, 0x20);
        assert_eq!(c.offset_adjustment, 0x04);
        assert_eq!(c.xor_constant, 0x7F);
        assert!(c.allocation_rva > b.allocation_rva);
    }

    #[test]
    fn extract_sections_rejects_unknown_xor_expression() {
        // Same block, but the lea uses rdx instead of rcx: expression is None.
        let mut a = Asm::new(DECODER_RVA);
        header_block(&mut a, ALLOC_RVA);
        a.raw(&[0x8B, 0x4B, 0x10]);
        a.call(ALLOC_RVA);
        a.raw(&[0x8B, 0x4B, 0x14]);
        a.raw(&[0x4C, 0x63, 0x43, 0x10]);
        a.call(COPY_RVA);
        a.raw(&[0x48, 0x8D, 0x42, 0x33]); // lea rax,[rdx+0x33]
        a.raw(&[0x30, 0x04, 0x11]);
        let ins = decode_all(&a.bytes, BASE + DECODER_RVA);
        let loops = header_loops(BASE, &ins);
        assert_eq!(loops.len(), 1);
        let err = extract_sections(BASE, &ins, &loops[0]).unwrap_err();
        assert!(err.0.contains("Unknown section XOR arithmetic"), "{err}");
    }

    struct FakeSource {
        functions: BTreeMap<u64, Vec<Insn>>,
        size: u64,
    }

    impl FunctionSource for FakeSource {
        fn image_base(&self) -> u64 {
            BASE
        }
        fn size_of_image(&self) -> u64 {
            self.size
        }
        fn root_of(&self, rva: u64) -> u64 {
            rva
        }
        fn function(&self, root: u64) -> Result<Vec<Insn>> {
            Ok(self.functions.get(&root).cloned().unwrap_or_default())
        }
    }

    fn fake_with_decoders(decoder_rvas: &[u64]) -> FakeSource {
        let mut functions = BTreeMap::new();
        let mut init = Asm::new(INIT_RVA);
        for &d in decoder_rvas {
            init.call(d);
        }
        init.raw(&[0xC3]);
        functions.insert(INIT_RVA, fake_function(INIT_RVA, &init.bytes));
        for &d in decoder_rvas {
            let code = {
                let mut a = Asm::new(d);
                header_block(&mut a, ALLOC_RVA);
                section_block(&mut a, ALLOC_RVA, COPY_RVA, [0x10, 0x14, 0x20, 0x33, 0x11]);
                section_block(&mut a, ALLOC_RVA, COPY_RVA, [0x18, 0x1C, -8, 0x10, 0x05]);
                section_block(&mut a, ALLOC_RVA, COPY_RVA, [0x20, 0x24, 0x04, 0x00, 0x7F]);
                a.bytes
            };
            functions.insert(d, fake_function(d, &code));
        }
        functions.insert(ALLOC_RVA, fake_function(ALLOC_RVA, &[0xC3]));
        functions.insert(COPY_RVA, fake_function(COPY_RVA, &[0xC3]));
        FakeSource { functions, size: 0x4000 }
    }

    #[test]
    fn discover_finds_single_decoder_through_init() {
        let src = fake_with_decoders(&[DECODER_RVA]);
        let (candidate, visited) = discover(&src, INIT_RVA).expect("one decoder");
        assert_eq!(candidate.function_rva, DECODER_RVA);
        assert_eq!(candidate.call_path, vec![INIT_RVA, DECODER_RVA]);
        assert_eq!(candidate.sections.len(), 3);
        assert_eq!(candidate.header.length, 0x200);
        // init, decoder, allocator stub, copy stub.
        assert_eq!(visited, 4);
    }

    #[test]
    fn discover_rejects_two_decoders() {
        let src = fake_with_decoders(&[0x2000, 0x3000]);
        let err = discover(&src, INIT_RVA).unwrap_err();
        assert!(err.0.contains("found 2"), "{err}");
    }

    #[test]
    fn discover_rejects_no_decoder() {
        let src = FakeSource {
            functions: BTreeMap::from([(INIT_RVA, fake_function(INIT_RVA, &[0xC3]))]),
            size: 0x4000,
        };
        let err = discover(&src, INIT_RVA).unwrap_err();
        assert!(err.0.contains("found 0"), "{err}");
    }

    // -- Synthetic PE built in memory --------------------------------------

    fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
        buf[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn put_u16(buf: &mut [u8], at: usize, v: u16) {
        put(buf, at, &v.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], at: usize, v: u32) {
        put(buf, at, &v.to_le_bytes());
    }

    const TIMESTAMP: u32 = 0x6500_0000;
    const SIZE_OF_IMAGE: u32 = 0x4000;

    /// Builds a PE32+ image: .text (init + decoder + stubs), .pdata, .rdata (exports).
    fn build_pe() -> Vec<u8> {
        // .text
        let mut text = vec![0xCCu8; 0x400];
        let mut init = Asm::new(INIT_RVA);
        init.call(DECODER_RVA);
        init.raw(&[0xC3]);
        put(&mut text, 0, &init.bytes);
        let decoder = decoder_code(ALLOC_RVA, COPY_RVA);
        put(&mut text, (DECODER_RVA - INIT_RVA) as usize, &decoder);
        put(&mut text, (ALLOC_RVA - INIT_RVA) as usize, &[0xC3]);
        put(&mut text, (COPY_RVA - INIT_RVA) as usize, &[0xC3]);

        // .pdata: two RUNTIME_FUNCTION entries and their UNWIND_INFO (4 bytes each).
        let pdata_rva = 0x2000u32;
        let mut pdata = vec![0u8; 0x400];
        let unwind_a = pdata_rva + 0x40;
        let unwind_b = pdata_rva + 0x44;
        let entries = [
            (INIT_RVA as u32, INIT_RVA as u32 + init.bytes.len() as u32, unwind_a),
            (DECODER_RVA as u32, DECODER_RVA as u32 + decoder.len() as u32, unwind_b),
        ];
        for (n, (begin, end, unwind)) in entries.iter().enumerate() {
            put_u32(&mut pdata, n * 12, *begin);
            put_u32(&mut pdata, n * 12 + 4, *end);
            put_u32(&mut pdata, n * 12 + 8, *unwind);
        }
        put(&mut pdata, 0x40, &[0x01, 0, 0, 0]);
        put(&mut pdata, 0x44, &[0x01, 0, 0, 0]);

        // .rdata: export directory with one named export "il2cpp_init" at INIT_RVA.
        let rdata_rva = 0x3000u32;
        let mut rdata = vec![0u8; 0x400];
        let dll_name_rva = rdata_rva + 0x140;
        let eat = rdata_rva + 0x100;
        let enpt = rdata_rva + 0x110;
        let eot = rdata_rva + 0x120;
        let name_rva = rdata_rva + 0x130;
        put_u32(&mut rdata, 12, dll_name_rva);
        put_u32(&mut rdata, 16, 1); // Base
        put_u32(&mut rdata, 20, 1); // NumberOfFunctions
        put_u32(&mut rdata, 24, 1); // NumberOfNames
        put_u32(&mut rdata, 28, eat);
        put_u32(&mut rdata, 32, enpt);
        put_u32(&mut rdata, 36, eot);
        put_u32(&mut rdata, 0x100, INIT_RVA as u32);
        put_u32(&mut rdata, 0x110, name_rva);
        put_u16(&mut rdata, 0x120, 0);
        put(&mut rdata, 0x130, b"il2cpp_init\0");
        put(&mut rdata, 0x140, b"GameAssembly.dll\0");
        let export_size = 0x150u32;

        // Headers.
        let mut out = vec![0u8; 0x200 + 0x400 * 3];
        put(&mut out, 0, b"MZ");
        put_u32(&mut out, 0x3C, 0x40);
        put(&mut out, 0x40, b"PE\0\0");
        let coff = 0x44;
        put_u16(&mut out, coff, 0x8664);
        put_u16(&mut out, coff + 2, 3);
        put_u32(&mut out, coff + 4, TIMESTAMP);
        put_u16(&mut out, coff + 16, 240); // SizeOfOptionalHeader
        put_u16(&mut out, coff + 18, 0x0022);
        let opt = 0x58;
        put_u16(&mut out, opt, 0x20B);
        put_u32(&mut out, opt + 16, INIT_RVA as u32);
        out[opt + 24..opt + 32].copy_from_slice(&BASE.to_le_bytes());
        put_u32(&mut out, opt + 32, 0x1000);
        put_u32(&mut out, opt + 36, 0x200);
        put_u32(&mut out, opt + 56, SIZE_OF_IMAGE);
        put_u32(&mut out, opt + 60, 0x200);
        put_u16(&mut out, opt + 68, 3);
        put_u32(&mut out, opt + 108, 16);
        // Data directory 0 (export) at opt+112, directory 3 (exception) at opt+112+24.
        put_u32(&mut out, opt + 112, rdata_rva);
        put_u32(&mut out, opt + 116, export_size);
        put_u32(&mut out, opt + 112 + 24, pdata_rva);
        put_u32(&mut out, opt + 112 + 28, 24);

        let sections: [(&str, u32, &Vec<u8>, u32); 3] = [
            (".text", 0x1000, &text, 0x6000_0020),
            (".pdata", pdata_rva, &pdata, 0x4000_0040),
            (".rdata", rdata_rva, &rdata, 0x4000_0040),
        ];
        let mut table = 0x148;
        for (i, (name, rva, data, chars)) in sections.iter().enumerate() {
            let raw = 0x200 + 0x400 * i;
            put(&mut out, table, name.as_bytes());
            put_u32(&mut out, table + 8, 0x1000);
            put_u32(&mut out, table + 12, *rva);
            put_u32(&mut out, table + 16, 0x400);
            put_u32(&mut out, table + 20, raw as u32);
            put_u32(&mut out, table + 36, *chars);
            put(&mut out, raw, data);
            table += 40;
        }
        out
    }

    fn ini_text() -> String {
        format!(
            "[Target]\nTimeDateStamp = 0x{TIMESTAMP:x}\nSizeOfImage = 0x{SIZE_OF_IMAGE:x}\n\
             [Exports]\nil2cpp_init = il2cpp_init,0x{INIT_RVA:x}\n"
        )
    }

    #[test]
    fn infer_decoder_on_synthetic_pe_via_ini() {
        let pe = build_pe();
        let ini = ini_text();
        let inference = infer_decoder(&pe, ApiMap::Ini(&ini)).expect("inference");
        assert_eq!(inference.function_rva, DECODER_RVA);
        assert_eq!(inference.call_path, vec![INIT_RVA, DECODER_RVA]);
        assert_eq!(inference.header.length, 0x200);
        assert_eq!(inference.header.key, 0x5A);
        assert_eq!(inference.sections.len(), 3);
        assert_eq!(inference.native_functions_examined, 4);
        assert_eq!(inference.game_assembly_sha256, sha256::hex(&pe));
    }

    #[test]
    fn infer_decoder_on_synthetic_pe_via_json() {
        let pe = build_pe();
        let json_text = format!(
            "{{\"game_assembly_sha256\":\"{}\",\"mapping\":{{\"il2cpp_init\":\"il2cpp_init\"}},\
             \"witnesses\":[{{\"canonical\":\"il2cpp_init\",\"actual\":\"il2cpp_init\",\
             \"export_rva\":\"0x{INIT_RVA:x}\"}}]}}",
            sha256::hex(&pe)
        );
        let inference = infer_decoder(&pe, ApiMap::Json(&json_text)).expect("inference");
        assert_eq!(inference.function_rva, DECODER_RVA);
    }

    #[test]
    fn json_with_wrong_hash_is_rejected() {
        let pe = build_pe();
        let json_text = "{\"game_assembly_sha256\":\"00\",\"mapping\":{\"il2cpp_init\":\"il2cpp_init\"},\
             \"witnesses\":[]}";
        let err = infer_decoder(&pe, ApiMap::Json(json_text)).unwrap_err();
        assert!(err.0.contains("SHA256"), "{err}");
    }

    #[test]
    fn ini_with_wrong_identity_is_rejected() {
        let pe = build_pe();
        let ini = ini_text().replace(&format!("0x{TIMESTAMP:x}"), "0x1");
        let err = infer_decoder(&pe, ApiMap::Ini(&ini)).unwrap_err();
        assert!(err.0.contains("identity"), "{err}");
    }

    #[test]
    fn ini_with_wrong_export_rva_is_rejected() {
        let pe = build_pe();
        let ini = ini_text().replace("0x1000", "0x1010");
        let err = infer_decoder(&pe, ApiMap::Ini(&ini)).unwrap_err();
        assert!(err.0.contains("does not match"), "{err}");
    }

    #[test]
    fn ini_parser_rejects_duplicates_and_stray_keys() {
        assert!(parse_ini("k = v\n").is_err());
        assert!(parse_ini("[a]\nk = 1\nk = 2\n").is_err());
        assert!(parse_ini("[a]\n[a]\n").is_err());
        let doc = parse_ini("; c\n[a]\nk = 1\n# c\nn: two\n").expect("ok");
        assert_eq!(doc["a"]["k"], "1");
        assert_eq!(doc["a"]["n"], "two");
    }

    #[test]
    fn non_pe_input_is_rejected() {
        let ini = ini_text();
        assert!(infer_decoder(b"not a pe", ApiMap::Ini(&ini)).is_err());
    }

    /// Replaces the first occurrence of `from` in `code` with `to`.
    fn replace_once(code: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let pos = code
            .windows(from.len())
            .position(|w| w == from)
            .expect("pattern present");
        let mut out = code[..pos].to_vec();
        out.extend_from_slice(to);
        out.extend_from_slice(&code[pos + from.len()..]);
        out
    }

    /// Header block followed by `tail`; returns the extracted sections.
    fn sections_after_header(tail: impl FnOnce(&mut Asm)) -> Result<Vec<SectionInfo>> {
        let mut a = Asm::new(DECODER_RVA);
        header_block(&mut a, ALLOC_RVA);
        tail(&mut a);
        let ins = decode_all(&a.bytes, BASE + DECODER_RVA);
        let loops = header_loops(BASE, &ins);
        assert_eq!(loops.len(), 1, "{loops:?}");
        extract_sections(BASE, &ins, &loops[0])
    }

    /// `mov ecx,[rbx+0x10]; call alloc; mov ecx,[rbx+0x14]; movsxd r8,[rbx+size];
    /// call copy; <expr>; xor [rcx+rdx],al`.
    fn plain_section(a: &mut Asm, size_disp: u8, expr: &[u8]) {
        a.raw(&[0x8B, 0x4B, 0x10]);
        a.call(ALLOC_RVA);
        a.raw(&[0x8B, 0x4B, 0x14]);
        a.raw(&[0x4C, 0x63, 0x43, size_disp]);
        a.call(COPY_RVA);
        a.raw(expr);
        a.raw(&[0x30, 0x04, 0x11]);
    }

    #[test]
    fn header_xor_must_be_byte_sized_and_rax_family() {
        let mut a = Asm::new(DECODER_RVA);
        header_block(&mut a, ALLOC_RVA);
        // xor [rcx+rdx],eax: operand size 4, rejected.
        let code = replace_once(&a.bytes, &[0x30, 0x04, 0x11], &[0x31, 0x04, 0x11]);
        assert!(header_loops(BASE, &decode_all(&code, BASE + DECODER_RVA)).is_empty());
        // xor [rcx+rdx],cl: byte-sized but not rax, rejected.
        let code = replace_once(&a.bytes, &[0x30, 0x04, 0x11], &[0x30, 0x0C, 0x11]);
        assert!(header_loops(BASE, &decode_all(&code, BASE + DECODER_RVA)).is_empty());
        // xor [rcx+rdx],ah: `ah` normalizes to rax, accepted as in Python `full()`.
        let code = replace_once(&a.bytes, &[0x30, 0x04, 0x11], &[0x30, 0x24, 0x11]);
        let loops = header_loops(BASE, &decode_all(&code, BASE + DECODER_RVA));
        assert_eq!(loops.len(), 1);
        assert_eq!(loops[0].header_reg, "rcx");
        assert_eq!(loops[0].index_reg, "rdx");
    }

    #[test]
    fn header_lea_must_have_no_index_register() {
        let mut a = Asm::new(DECODER_RVA);
        header_block(&mut a, ALLOC_RVA);
        // lea rax,[rdx+rdx+0x5a] has an index register: the key lea is rejected.
        let code = replace_once(&a.bytes, &[0x48, 0x8D, 0x42, 0x5A], &[0x48, 0x8D, 0x44, 0x12, 0x5A]);
        assert!(header_loops(BASE, &decode_all(&code, BASE + DECODER_RVA)).is_empty());
    }

    #[test]
    fn load_must_be_non_rip_dword_and_missing_xor_is_skipped() {
        // RIP-relative load before the allocation: no size load, section skipped.
        let secs = sections_after_header(|a| {
            a.raw(&[0x8B, 0x0D, 0x00, 0x00, 0x00, 0x00]); // mov ecx,[rip+0]
            a.call(ALLOC_RVA);
            a.raw(&[0x8B, 0x4B, 0x14]);
            a.raw(&[0x4C, 0x63, 0x43, 0x10]);
            a.call(COPY_RVA);
            a.raw(&[0x48, 0x8D, 0x41, 0x33]);
            a.raw(&[0x30, 0x04, 0x11]);
        })
        .expect("skipped, not an error");
        assert!(secs.is_empty());

        // No xor after the copy call: skipped, not an error.
        let secs = sections_after_header(|a| {
            a.raw(&[0x8B, 0x4B, 0x10]);
            a.call(ALLOC_RVA);
            a.raw(&[0x8B, 0x4B, 0x14]);
            a.raw(&[0x4C, 0x63, 0x43, 0x10]);
            a.call(COPY_RVA);
        })
        .expect("skipped, not an error");
        assert!(secs.is_empty());
    }

    #[test]
    fn size_load_must_match_size_field() {
        // movsxd r8,[rbx+0x18] does not match the load of size field 0x10.
        let secs = sections_after_header(|a| plain_section(a, 0x18, &[0x48, 0x8D, 0x41, 0x33])).expect("ok");
        assert!(secs.is_empty());
    }

    #[test]
    fn expression_byte_arithmetic_on_al_is_affine() {
        // lea rax,[rcx+0x33]; add al,[rbx+0x10] (byte at the size field: size coefficient +1);
        // sub al,5 (constant -5). Expected coefficients (1, 1, 0x33-5).
        let secs = sections_after_header(|a| {
            plain_section(a, 0x10, &[0x48, 0x8D, 0x41, 0x33, 0x02, 0x43, 0x10, 0x2C, 0x05]);
        })
        .expect("sections");
        assert_eq!(secs.len(), 1);
        assert_eq!(
            (secs[0].xor_index_coefficient, secs[0].xor_size_coefficient, secs[0].xor_constant),
            (1, 1, 0x33 - 5)
        );
    }

    #[test]
    fn expression_byte_operand_for_other_field_is_unknown() {
        // add al,[rbx+0x18] reads a byte that is not the size field: expression None.
        let err = sections_after_header(|a| {
            plain_section(a, 0x10, &[0x48, 0x8D, 0x41, 0x33, 0x02, 0x43, 0x18]);
        })
        .unwrap_err();
        assert!(err.0.contains("Unknown section XOR arithmetic"), "{err}");
    }

    /// Replaces the length of the header `cmp` (`81 FA imm32`) and returns the loops found.
    fn header_loops_with_length(length: u32, nops_before_xor: usize, nops_before_call: usize) -> usize {
        let mut a = Asm::new(DECODER_RVA);
        a.raw(&[0x31, 0xD2]);
        a.raw(&[0xB9]); // mov ecx,length (must match the cmp for the allocation to count)
        a.raw(&length.to_le_bytes());
        a.raw(&vec![0x90; nops_before_call]);
        a.call(ALLOC_RVA);
        a.raw(&[0x48, 0x8D, 0x42, 0x5A]); // lea rax,[rdx+0x5a]
        a.raw(&vec![0x90; nops_before_xor]);
        a.raw(&[0x30, 0x04, 0x11]);
        a.raw(&[0x83, 0xC2, 0x01]);
        a.raw(&[0x81, 0xFA]);
        a.raw(&length.to_le_bytes());
        a.raw(&[0x72, 0xF2]);
        let ins = decode_all(&a.bytes, BASE + DECODER_RVA);
        header_loops(BASE, &ins).len()
    }

    #[test]
    fn header_cmp_range_boundaries_are_inclusive() {
        assert_eq!(header_loops_with_length(128, 0, 0), 1);
        assert_eq!(header_loops_with_length(8192, 0, 0), 1);
        assert_eq!(header_loops_with_length(127, 0, 0), 0);
        assert_eq!(header_loops_with_length(8193, 0, 0), 0);
    }

    #[test]
    fn header_search_windows_have_python_bounds() {
        // mov ecx is at most 5 instructions before the call (Python ins[n-5:n]).
        assert_eq!(header_loops_with_length(0x200, 0, 4), 1);
        assert_eq!(header_loops_with_length(0x200, 0, 5), 0);
        // lea rax is at most 4 instructions before the xor (Python ins[k-4:k]).
        assert_eq!(header_loops_with_length(0x200, 3, 0), 1);
        assert_eq!(header_loops_with_length(0x200, 4, 0), 0);
    }

    #[test]
    fn full_and_memreg_handle_non_register_operands() {
        // mov eax,[0x1000]: absolute address, no base register.
        let ins = decode_all(&[0x8B, 0x04, 0x25, 0x00, 0x10, 0x00, 0x00], BASE);
        let m = mem_of(ins[0].operands.get(1)).expect("mem");
        assert_eq!(memreg(m, false), "");
        assert_eq!(memreg(m, true), "");
        // mov eax,5: the source is an immediate, so reg_full_of is None.
        let ins = decode_all(&[0xB8, 0x05, 0x00, 0x00, 0x00], BASE);
        assert_eq!(reg_full_of(ins[0].operands.get(1)), None);
        assert_eq!(full(""), "");
    }

    /// `init -> hop0 -> .. -> hop(hops-1) -> decoder`.
    fn chain_source(hops: u64) -> FakeSource {
        let mut path = vec![INIT_RVA];
        path.extend((0..hops).map(|n| 0x1800 + 0x100 * n));
        path.push(DECODER_RVA);
        let mut functions = BTreeMap::new();
        for pair in path.windows(2) {
            let (from, to) = (pair[0], pair[1]);
            let mut a = Asm::new(from);
            a.call(to);
            a.raw(&[0xC3]);
            functions.insert(from, fake_function(from, &a.bytes));
        }
        functions.insert(DECODER_RVA, fake_function(DECODER_RVA, &decoder_code(ALLOC_RVA, COPY_RVA)));
        functions.insert(ALLOC_RVA, fake_function(ALLOC_RVA, &[0xC3]));
        functions.insert(COPY_RVA, fake_function(COPY_RVA, &[0xC3]));
        FakeSource { functions, size: 0x4000 }
    }

    #[test]
    fn discover_call_depth_limit_is_three() {
        // Decoder at depth 3 (parent at depth 2 < 3) is enqueued and examined.
        let (candidate, _) = discover(&chain_source(2), INIT_RVA).expect("depth 3 is examined");
        assert_eq!(candidate.function_rva, DECODER_RVA);
        assert_eq!(candidate.call_path.len(), 4);
        // Decoder at depth 4 is never enqueued: no candidate.
        let err = discover(&chain_source(3), INIT_RVA).unwrap_err();
        assert!(err.0.contains("found 0"), "{err}");
    }

    #[test]
    fn read_header_u32_matches_python_unpack_from_offsets() {
        let header: Vec<u8> = (0u8..16).collect();
        let at = |v: i64| read_header_u32(&header, v);
        // Non-negative offsets.
        assert_eq!(at(0).unwrap(), 0x03020100);
        assert_eq!(at(12).unwrap(), 0x0F0E0D0C);
        assert!(at(13).is_err());
        // Negative offsets count from the end, as struct.unpack_from does.
        assert_eq!(at(-16).unwrap(), 0x03020100);
        assert_eq!(at(-4).unwrap(), 0x0F0E0D0C);
        assert!(at(-3).is_err());
        assert!(at(-17).is_err());
    }

    #[test]
    fn negative_section_size_field_reads_from_header_end() {
        // size_field = -4 reads the last 4 bytes of the decoded header, as Python does.
        let mut clear_header = vec![0u8; 0x200];
        put_u32(&mut clear_header, 0x1FC, 0x10);
        let header = read_header_u32(&clear_header, -4).expect("in range");
        assert_eq!(header, 0x10);
    }

    #[test]
    fn decode_header_and_eager_sections_roundtrip() {
        let key = 0x5Au8;
        let header_len = 0x200usize;
        let mut clear_header = vec![0u8; header_len];
        // Section 0 fields: size at 0x10, offset at 0x14 (offset + adjustment = file offset).
        put_u32(&mut clear_header, 0x10, 0x10);
        put_u32(&mut clear_header, 0x14, 0x220);
        let mut metadata = vec![0u8; 0x400];
        for (i, &v) in clear_header.iter().enumerate() {
            metadata[i] = v ^ (((i as u8).wrapping_add(key)) & 0xFF);
        }
        // Section plaintext at file offset 0x240 = 0x220 + adjustment 0x20.
        let plain: Vec<u8> = (0u8..0x10).map(|v| v.wrapping_mul(7).wrapping_add(1)).collect();
        let xic = 1i64;
        let xsc = 0i64;
        let xc = 0x44i64;
        for (i, &p) in plain.iter().enumerate() {
            let k = ((i as i64) * xic + (0x10i64) * xsc + xc) & 255;
            metadata[0x240 + i] = p ^ (k as u8);
        }
        let inference = Inference {
            function_rva: 0,
            call_path: Vec::new(),
            header: HeaderLoop {
                length: header_len as u64,
                key,
                index_reg: "rdx".into(),
                header_reg: "rcx".into(),
                allocation_index: 0,
                allocator: 0,
                loop_index: 0,
                loop_rva: 0,
            },
            sections: vec![SectionInfo {
                size_field: 0x10,
                offset_field: 0x14,
                offset_adjustment: 0x20,
                xor_index_coefficient: xic,
                xor_size_coefficient: xsc,
                xor_constant: xc,
                allocation_rva: 0,
                copy_rva: 0,
                copy_function_rva: 0,
                xor_rva: 0,
                runtime_pointer_globals: Vec::new(),
            }],
            game_assembly_sha256: String::new(),
            native_functions_examined: 0,
        };

        let header = decode_header(&metadata, &inference).expect("header");
        assert_eq!(header, clear_header);
        let eager = decode_eager_sections(&metadata, &inference).expect("eager");
        assert_eq!(eager.len(), 1);
        assert_eq!(eager[0].file_offset, 0x240);
        assert_eq!(eager[0].byte_size, 0x10);
        assert_eq!(eager[0].data, plain);
        assert_eq!(eager[0].decoded_sha256, sha256::hex(&plain));

        // Section pointing outside the file is rejected.
        let mut bad = clear_header.clone();
        put_u32(&mut bad, 0x14, 0x3F0);
        let mut bad_metadata = metadata.clone();
        for (i, &v) in bad.iter().enumerate() {
            bad_metadata[i] = v ^ (((i as u8).wrapping_add(key)) & 0xFF);
        }
        assert!(decode_eager_sections(&bad_metadata, &inference).is_err());
    }
}
