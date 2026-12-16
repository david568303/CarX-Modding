//! Synthetic, in-memory [`InstructionSource`] used by the unit tests.
//!
//! No game binary, PE file, or decoder is involved. Tests describe an image as
//! sections, decoded functions, imports, and an export table.

use std::collections::BTreeMap;

use crate::insn::{ExportTable, Instruction, InstructionSource, SectionInfo};
use crate::schema::PROFILER_GUARD;

#[derive(Default, Clone)]
pub struct FakeImage {
    pub base: u64,
    pub size: u64,
    pub x64: bool,
    pub timestamp: u32,
    pub sections: Vec<SectionInfo>,
    /// Decoded code keyed by start RVA.
    pub code: BTreeMap<u64, Vec<Instruction>>,
    /// Unwind root -> member `(begin, end)` ranges; `function_root` maps each member begin to the root.
    pub unwind: BTreeMap<u64, Vec<(u64, u64)>>,
    pub memory: Vec<(u64, Vec<u8>)>,
    pub imports: BTreeMap<u64, String>,
    pub exports: Option<ExportTable>,
}

impl FakeImage {
    pub fn new(base: u64, size: u64) -> Self {
        Self { base, size, x64: true, timestamp: 0x1234_5678, ..Default::default() }
    }

    pub fn section(mut self, rva: u64, size: u64, executable: bool, writable: bool) -> Self {
        self.sections.push(SectionInfo { rva, size, executable, writable });
        self
    }

    pub fn put_bytes(mut self, rva: u64, bytes: &[u8]) -> Self {
        self.memory.push((rva, bytes.to_vec()));
        self
    }

    pub fn put_code(mut self, rva: u64, instructions: Vec<Instruction>) -> Self {
        self.code.insert(rva, instructions);
        self
    }

    pub fn put_unwind(mut self, root: u64, ranges: Vec<(u64, u64)>) -> Self {
        self.unwind.insert(root, ranges);
        self
    }
}

impl InstructionSource for FakeImage {
    fn image_base(&self) -> u64 {
        self.base
    }
    fn image_size(&self) -> u64 {
        self.size
    }
    fn is_x64(&self) -> bool {
        self.x64
    }
    fn timestamp(&self) -> u32 {
        self.timestamp
    }
    fn sections(&self) -> Vec<SectionInfo> {
        self.sections.clone()
    }
    fn decode_function(&self, rva: u64) -> Vec<Instruction> {
        if let Some(ranges) = self.unwind.get(&rva) {
            let mut out = Vec::new();
            for (begin, _) in ranges {
                if let Some(code) = self.code.get(begin) {
                    out.extend(code.iter().cloned());
                }
            }
            return out;
        }
        self.code.get(&rva).cloned().unwrap_or_default()
    }
    fn function_root(&self, rva: u64) -> Option<u64> {
        for (root, ranges) in &self.unwind {
            if ranges.iter().any(|(b, e)| rva >= *b && rva < *e) {
                return Some(*root);
            }
        }
        None
    }
    fn function_ranges(&self, root: u64) -> Vec<(u64, u64)> {
        self.unwind.get(&root).cloned().unwrap_or_default()
    }
    fn read_bytes(&self, rva: u64, len: usize) -> Vec<u8> {
        for (start, bytes) in &self.memory {
            if rva >= *start && rva < *start + bytes.len() as u64 {
                let off = (rva - start) as usize;
                let end = (off + len).min(bytes.len());
                return bytes[off..end].to_vec();
            }
        }
        Vec::new()
    }
    fn import_name(&self, rva: u64) -> Option<String> {
        self.imports.get(&rva).cloned()
    }
    fn export_table(&self) -> Option<ExportTable> {
        self.exports.clone()
    }
}

// ---- synthetic binder fixture ----------------------------------------------

use crate::insn::Operand;

pub const UNITY_BASE: u64 = 0x1_8000_0000;
pub const GAME_BASE: u64 = 0x1_4000_0000;
/// Code section of the binder image.
pub const TEXT_RVA: u64 = 0x1000;
/// Root of the binder's unwind range.
pub const BINDER_RVA: u64 = 0x2000;
/// Resolver function (calls GetProcAddress through an IAT slot).
pub const RESOLVER_RVA: u64 = 0x3000;
/// IAT slot for GetProcAddress.
pub const IMPORT_RVA: u64 = 0x3100;
pub const RDATA_RVA: u64 = 0x20000;
pub const DATA_RVA: u64 = 0x30000;
pub const EXPORT_DIR_RVA: u64 = 0x40000;

/// Knobs that break the otherwise valid fixture in one controlled way.
#[derive(Clone)]
pub struct BinderOpts {
    /// Register stored after the lookup call (valid: "rax").
    pub store_reg: &'static str,
    /// Whether the pointer-slot section is writable (valid: true).
    pub data_writable: bool,
    /// Import behind the resolver's IAT slot (valid: "GetProcAddress").
    pub import: &'static str,
    /// If set, binding at this index calls a different resolver (inconsistent).
    pub odd_resolver_at: Option<usize>,
}

impl Default for BinderOpts {
    fn default() -> Self {
        Self { store_reg: "rax", data_writable: true, import: "GetProcAddress", odd_resolver_at: None }
    }
}

fn poke(buf: &mut [u8], rva: u64, bytes: &[u8]) {
    let off = (rva - TEXT_RVA) as usize;
    buf[off..off + bytes.len()].copy_from_slice(bytes);
}

fn rel32(target: u64, next: u64) -> [u8; 4] {
    ((target as i64 - next as i64) as i32).to_le_bytes()
}

/// Build (unity_binder, game_exports) for `names`. Each name gets one
/// `lea rdx,[name]; call resolver; mov [slot],rax; test rax,rax` site.
/// Layout is fixed (see the RVA constants above), so tests can edit it directly.
pub fn binder_fixture(names: &[String], opts: &BinderOpts) -> (FakeImage, FakeImage) {
    let n = names.len();
    let mut buf = vec![0u8; (DATA_RVA + 0x1000 - TEXT_RVA) as usize];
    let mut code = Vec::new();
    let abs = |rva: u64| UNITY_BASE + rva;
    for (i, name) in names.iter().enumerate() {
        let lea = BINDER_RVA + (i as u64) * 0x20;
        let string = RDATA_RVA + (i as u64) * 0x40;
        let slot = DATA_RVA + (i as u64) * 8;
        let resolver = match opts.odd_resolver_at {
            Some(j) if j == i => RESOLVER_RVA + 0x200,
            _ => RESOLVER_RVA,
        };
        // lea rdx,[rip+string]
        let disp = rel32(string, lea + 7);
        let mut lea_bytes = vec![0x48, 0x8d, 0x15];
        lea_bytes.extend_from_slice(&disp);
        poke(&mut buf, lea, &lea_bytes);
        // string
        let mut name_bytes = name.as_bytes().to_vec();
        name_bytes.push(0);
        poke(&mut buf, string, &name_bytes);
        // call resolver; mov [rip+slot], reg; test rax,rax
        let call_at = lea + 7;
        let store_at = call_at + 5;
        let test_at = store_at + 7;
        code.push(Instruction::new(abs(lea), 7, "lea", vec![
            Operand::reg("rdx", 8),
            Operand::mem(Some("rip"), None, string as i64 - (lea as i64 + 7), 0),
        ]));
        code.push(Instruction::new(abs(call_at), 5, "call", vec![Operand::imm(abs(resolver) as i64, 8)]));
        code.push(Instruction::new(abs(store_at), 7, "mov", vec![
            Operand::mem(Some("rip"), None, slot as i64 - (store_at as i64 + 7), 8),
            Operand::reg(opts.store_reg, 8),
        ]));
        code.push(Instruction::new(abs(test_at), 3, "test", vec![Operand::reg("rax", 8), Operand::reg("rax", 8)]));
    }
    // Resolver: call [rip+IAT]
    let resolver_call = Instruction::new(abs(RESOLVER_RVA), 6, "call", vec![
        Operand::mem(Some("rip"), None, IMPORT_RVA as i64 - (RESOLVER_RVA as i64 + 6), 8),
    ]);
    let mut unity = FakeImage::new(UNITY_BASE, 0x80000)
        .section(TEXT_RVA, 0x8000, true, false)
        .section(RDATA_RVA, 0x4000, false, false)
        .section(DATA_RVA, 0x1000, false, opts.data_writable)
        .put_bytes(TEXT_RVA, &buf)
        .put_code(BINDER_RVA, code)
        .put_unwind(BINDER_RVA, vec![(BINDER_RVA, BINDER_RVA + n as u64 * 0x20)])
        .put_code(RESOLVER_RVA, vec![resolver_call])
        .put_code(RESOLVER_RVA + 0x200, vec![Instruction::new(abs(RESOLVER_RVA + 0x200), 6, "call", vec![
            Operand::mem(Some("rip"), None, IMPORT_RVA as i64 - (RESOLVER_RVA as i64 + 0x200 + 6), 8),
        ])]);
    unity.imports.insert(IMPORT_RVA, opts.import.to_string());

    // Game image: executable exports at TEXT_RVA + 0x10*i.
    let mut game = FakeImage::new(GAME_BASE, 0x80000).section(TEXT_RVA, 0x8000, true, false).section(EXPORT_DIR_RVA, 0x1000, false, false);
    let entries = names
        .iter()
        .enumerate()
        .map(|(i, name)| crate::insn::ExportEntry {
            name: name.as_bytes().to_vec(),
            rva: TEXT_RVA + 0x10 * i as u64,
            forwarder: false,
        })
        .collect();
    game.exports = Some(ExportTable { directory: (EXPORT_DIR_RVA, 0x1000), entries });
    (unity, game)
}

/// `n` export names: `il2cpp_fn_000` ...
pub fn api_names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("il2cpp_fn_{i:03}")).collect()
}

// ---- synthetic schema --------------------------------------------------------

/// Synthetic schema: `count` declarations, the first `guarded` under the profiler guard.
pub fn synthetic_schema_text(count: usize, guarded: usize) -> String {
    let mut entries = Vec::new();
    for i in 0..count {
        let guard = if i >= count - guarded { format!("\"{PROFILER_GUARD}\"") } else { "null".to_string() };
        let prefix = if i >= count - guarded { "il2cpp_profiler_fn" } else { "il2cpp_fn" };
        entries.push(format!(
            "{{\"name\": \"{prefix}_{i}\", \"return_type\": \"int\", \"parameters\": \"void\", \"group\": \"g\", \"guard\": {guard}}}"
        ));
    }
    format!(
        "{{\"format\": 1, \"contract\": \"synthetic\", \"sources\": [{{\"role\": \"r\", \"url\": \"u\", \"sha256\": \"0\"}}], \"functions\": [{}]}}",
        entries.join(", ")
    )
}

