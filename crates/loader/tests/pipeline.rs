//! End-to-end offline pipeline test on synthetic, in-memory PE images.
//!
//! Chain exercised:
//!
//! 1. Two synthetic x64 PE files are built in memory (`UnityPlayer`-like with a
//!    binder routine, a resolver that calls `GetProcAddress` through the IAT,
//!    and `.pdata`; `GameAssembly`-like with a named export directory). No file
//!    is read from disk and no game binary or metadata is used.
//! 2. `carx_disasm::discover::discover` runs over the two images, and the
//!    loader's own `carx_loader::discovery::discover_map` glue runs over the same bytes.
//! 3. `carx_disasm::prepare::prepare` is run directly on the discovery.
//! 4. The loader's `apimap` validates a map built from the discovery, and its
//!    rendered INI text is read back by a small parser in this test.
//! 5. A `doorstop_config.ini` text goes through `config`, `bootstrap`, and
//!    `boot_config`, and the target assembly name and paths are asserted.
//!
//! The loader crate is `cdylib`-only, so its pure modules are compiled into
//! this test with `#[path]`. The source files are read, not edited.
//!
//! # What this test proves
//!
//! * The binder discovery in `carx-disasm` accepts a synthetic image built to
//!   its documented shape: one unwind root with 234 `lea rdx / call / mov
//!   [slot],rax / test rax,rax` sites, a single resolver that calls
//!   `GetProcAddress`, and exports that match the embedded SDK declaration
//!   count.
//! * The loader's `discover_map` and a direct `prepare` both reject that image
//!   with a specific, named anchor error. The test asserts the exact message.
//! * `ApiMap` validation accepts the discovery's bindings, and the rendered
//!   `[Exports]` text reads back to the same canonical-to-alias pairs.
//! * The DOORSTOP config path resolves the target assembly name and the
//!   corlib, boot config, and managed search paths as the C loader would.
//!
//! # What this test does NOT cover
//!
//! * No Windows: everything runs on Linux, and `winpath` is pure string logic.
//! * No real binary. The PE files are synthetic and carry no real code or
//!   metadata. Nothing from a game install is read or copied.
//! * No DLL load: `LoadLibrary`, `GetProcAddress`, export forwarding, and
//!   `DllMain` are not run.
//! * No hook install: no IAT patch, no detour, no `SetEnvironmentVariable`.
//! * `prepare` does not produce a `doorstop_api.ini`. The synthetic exports
//!   have no getter or critical-anchor bodies, so the pipeline stops at the
//!   first getter check (see the refusal test). The INI-like text in the
//!   apimap test is rendered from the discovery bindings and bypasses those
//!   semantic checks, so it is not the published artifact.
//! * `apimap` has no INI parser. The read-back in test 4 is a parser in this
//!   file, not the loader's.
//! * No `il2cpp` native decoder flow. `carx-il2cpp` is not a dependency of the
//!   loader, and building a metadata-free image for it was not cheap.
//! * No runtime: no CoreCLR, no managed entry point, no Mono.

use std::collections::BTreeMap;

use carx_disasm::discover::{all_named_exports, discover, ImageDigests};
use carx_disasm::pe_source::PeSource;
use carx_disasm::{load_schema, Image};

use carx_loader::apimap::{ApiMap, Binding};
use carx_loader::bootstrap::{decide, managed_env, target_assembly_name, Decision};
use carx_loader::config::Config;

// ---------------------------------------------------------------------------
// Synthetic PE builder (layout follows carx-disasm's `pe_source` test builder).
// ---------------------------------------------------------------------------

const HEADERS: usize = 0x400;
const EXEC_CODE: u32 = 0x6000_0020;
const READ_DATA: u32 = 0x4000_0040;
const WRITE_DATA: u32 = 0xC000_0040;

const UNITY_BASE: u64 = 0x1_8000_0000;
const GAME_BASE: u64 = 0x1_4000_0000;
const UNITY_TIMESTAMP: u32 = 0x6000_0001;
const GAME_TIMESTAMP: u32 = 0x6000_0002;

// UnityPlayer-like layout.
const U_TEXT: u32 = 0x1000;
const U_RDATA: u32 = 0x3000;
const U_DATA: u32 = 0x8000;
const BINDER: u32 = U_TEXT;
/// Bytes per binder site: lea(7) + call(5) + mov(7) + test(3).
const SITE: u32 = 22;
const PDATA: u32 = U_RDATA;
const UNWIND: u32 = U_RDATA + 0x10;
const IMPORT_DIR: u32 = U_RDATA + 0x20;
const OFT: u32 = U_RDATA + 0x60;
const IAT: u32 = U_RDATA + 0x80;
const HINT: u32 = U_RDATA + 0xA0;
const DLL_NAME: u32 = U_RDATA + 0xC0;
const STR0: u32 = U_RDATA + 0x100;
const STR_STRIDE: u32 = 0x40;

// GameAssembly-like layout.
const G_TEXT: u32 = 0x1000;
const G_RDATA: u32 = 0x2000;
const G_EXPORT_DIR: u32 = G_RDATA;
const G_DLL_NAME: u32 = G_RDATA + 0x80;
const G_FUNCS: u32 = G_RDATA + 0x100;
const G_NAMES: u32 = G_RDATA + 0x600;
const G_ORDS: u32 = G_RDATA + 0xA00;
const G_STR0: u32 = G_RDATA + 0xC00;
const G_EXPORT_STRIDE: u32 = 0x10;

/// One section for the in-memory builder.
struct Sec {
    name: &'static str,
    va: u32,
    chars: u32,
    body: Vec<u8>,
}

impl Sec {
    fn new(name: &'static str, va: u32, chars: u32, size: usize, fill: u8) -> Self {
        Sec { name, va, chars, body: vec![fill; size] }
    }

    fn put(&mut self, rva: u32, bytes: &[u8]) {
        let off = (rva - self.va) as usize;
        self.body[off..off + bytes.len()].copy_from_slice(bytes);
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

fn align(v: usize, a: usize) -> usize {
    v.div_ceil(a) * a
}

/// Builds an x64 PE. `dirs` is `(index, rva, size)`.
fn build(base: u64, timestamp: u32, secs: &[Sec], dirs: &[(usize, u32, u32)]) -> Vec<u8> {
    let size_of_image = align(secs.iter().map(|s| s.va as usize + s.body.len()).max().unwrap_or(0), 0x1000);
    let mut raw = Vec::new();
    let mut cursor = HEADERS;
    for s in secs {
        let size = align(s.body.len(), 0x200);
        raw.push((cursor, size));
        cursor += size;
    }
    let mut f = vec![0u8; cursor];
    put16(&mut f, 0, 0x5A4D);
    put32(&mut f, 0x3C, 0x80);
    put32(&mut f, 0x80, 0x0000_4550);
    let fh = 0x84;
    let opt_size: usize = 240;
    put16(&mut f, fh, 0x8664);
    put16(&mut f, fh + 2, secs.len() as u16);
    put32(&mut f, fh + 4, timestamp);
    put16(&mut f, fh + 16, opt_size as u16);
    put16(&mut f, fh + 18, 0x2102);
    let oh = fh + 20;
    put16(&mut f, oh, 0x20B);
    put32(&mut f, oh + 16, 0x1000);
    put64(&mut f, oh + 24, base);
    put32(&mut f, oh + 32, 0x1000);
    put32(&mut f, oh + 36, 0x200);
    put32(&mut f, oh + 56, size_of_image as u32);
    put32(&mut f, oh + 60, HEADERS as u32);
    put16(&mut f, oh + 68, 3);
    put32(&mut f, oh + 108, 16);
    for &(i, rva, size) in dirs {
        put32(&mut f, oh + 112 + i * 8, rva);
        put32(&mut f, oh + 112 + i * 8 + 4, size);
    }
    let table = oh + opt_size;
    for (i, s) in secs.iter().enumerate() {
        let at = table + i * 40;
        f[at..at + s.name.len()].copy_from_slice(s.name.as_bytes());
        put32(&mut f, at + 8, s.body.len() as u32);
        put32(&mut f, at + 12, s.va);
        put32(&mut f, at + 16, raw[i].1 as u32);
        put32(&mut f, at + 20, raw[i].0 as u32);
        put32(&mut f, at + 36, s.chars);
        f[raw[i].0..raw[i].0 + s.body.len()].copy_from_slice(&s.body);
    }
    f
}

/// Signed 32-bit displacement from `next` (the end of the instruction) to `target`.
fn rel(target: u32, next: u32) -> [u8; 4] {
    ((i64::from(target) - i64::from(next)) as i32).to_le_bytes()
}

/// The schema's profile-0 declaration names, in declaration order. These are
/// the names the synthetic game image exports, and the binder looks up.
fn schema_names() -> Vec<String> {
    let schema = load_schema(carx_loader::discovery::SCHEMA_JSON).expect("embedded schema loads");
    let profiles = schema.profiles();
    let names: Vec<String> = profiles[0].functions.iter().map(|f| f.name.clone()).collect();
    assert!(names.iter().all(|n| n.len() < STR_STRIDE as usize));
    names
}

/// UnityPlayer-like image: one binder root with one site per name, a resolver
/// that calls `GetProcAddress` through the IAT, and `.pdata` for the binder.
fn unity_image(names: &[String]) -> Vec<u8> {
    let n = names.len() as u32;
    let resolver = align((BINDER + SITE * n) as usize, 0x10) as u32;

    let mut text = Sec::new(".text", U_TEXT, EXEC_CODE, 0x2000, 0xCC);
    for i in 0..n {
        let lea = BINDER + SITE * i;
        let call = lea + 7;
        let store = call + 5;
        let test = store + 7;
        // lea rdx, [rip + name]
        text.put(lea, &[0x48, 0x8D, 0x15]);
        text.put(lea + 3, &rel(STR0 + STR_STRIDE * i, lea + 7));
        // call resolver (rel32)
        text.put(call, &[0xE8]);
        text.put(call + 1, &rel(resolver, call + 5));
        // mov [rip + slot], rax
        text.put(store, &[0x48, 0x89, 0x05]);
        text.put(store + 3, &rel(U_DATA + 8 * i, store + 7));
        // test rax, rax
        text.put(test, &[0x48, 0x85, 0xC0]);
    }
    // resolver: call [rip + IAT(GetProcAddress)]
    text.put(resolver, &[0xFF, 0x15]);
    text.put(resolver + 2, &rel(IAT, resolver + 6));

    let mut rdata = Sec::new(".rdata", U_RDATA, READ_DATA, 0x4000, 0);
    // RUNTIME_FUNCTION { begin, end, unwind } for the binder.
    let mut pdata = Vec::new();
    pdata.extend_from_slice(&BINDER.to_le_bytes());
    pdata.extend_from_slice(&(BINDER + SITE * n).to_le_bytes());
    pdata.extend_from_slice(&UNWIND.to_le_bytes());
    rdata.put(PDATA, &pdata);
    // UNWIND_INFO: version 1, no flags, no prolog, no codes.
    rdata.put(UNWIND, &[0x01, 0, 0, 0]);
    // Import descriptor for KERNEL32 (one name), then a null descriptor.
    let mut desc = [0u8; 20];
    desc[0..4].copy_from_slice(&OFT.to_le_bytes());
    desc[12..16].copy_from_slice(&DLL_NAME.to_le_bytes());
    desc[16..20].copy_from_slice(&IAT.to_le_bytes());
    rdata.put(IMPORT_DIR, &desc);
    rdata.put(OFT, &u64::from(HINT).to_le_bytes());
    rdata.put(IAT, &u64::from(HINT).to_le_bytes());
    rdata.put(HINT, &[0, 0]);
    rdata.put(HINT + 2, b"GetProcAddress\0");
    rdata.put(DLL_NAME, b"KERNEL32.dll\0");
    for (i, name) in names.iter().enumerate() {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        rdata.put(STR0 + STR_STRIDE * i as u32, &bytes);
    }

    let data = Sec::new(".data", U_DATA, WRITE_DATA, 0x1000, 0);
    build(
        UNITY_BASE,
        UNITY_TIMESTAMP,
        &[text, rdata, data],
        &[(1, IMPORT_DIR, 40), (3, PDATA, 12)],
    )
}

/// GameAssembly-like image: one `ret` body per name, with a named export table.
fn game_image(names: &[String]) -> Vec<u8> {
    let n = names.len() as u32;
    let mut text = Sec::new(".text", G_TEXT, EXEC_CODE, 0x1000, 0xCC);
    let mut rdata = Sec::new(".rdata", G_RDATA, READ_DATA, 0x6000, 0);

    // IMAGE_EXPORT_DIRECTORY
    let mut dir = [0u8; 40];
    dir[12..16].copy_from_slice(&G_DLL_NAME.to_le_bytes());
    dir[16..20].copy_from_slice(&1u32.to_le_bytes());
    dir[20..24].copy_from_slice(&n.to_le_bytes());
    dir[24..28].copy_from_slice(&n.to_le_bytes());
    dir[28..32].copy_from_slice(&G_FUNCS.to_le_bytes());
    dir[32..36].copy_from_slice(&G_NAMES.to_le_bytes());
    dir[36..40].copy_from_slice(&G_ORDS.to_le_bytes());
    rdata.put(G_EXPORT_DIR, &dir);
    rdata.put(G_DLL_NAME, b"GameAssembly.dll\0");

    for (i, name) in names.iter().enumerate() {
        let i32_ = i as u32;
        let body = G_TEXT + G_EXPORT_STRIDE * i32_;
        text.put(body, &[0xC3]);
        rdata.put(G_FUNCS + 4 * i32_, &body.to_le_bytes());
        rdata.put(G_NAMES + 4 * i32_, &(G_STR0 + STR_STRIDE * i32_).to_le_bytes());
        rdata.put(G_ORDS + 2 * i32_, &(i as u16).to_le_bytes());
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        rdata.put(G_STR0 + STR_STRIDE * i32_, &bytes);
    }

    build(GAME_BASE, GAME_TIMESTAMP, &[text, rdata], &[(0, G_EXPORT_DIR, 0x6000)])
}

fn digests(unity: &[u8], game: &[u8]) -> ImageDigests {
    ImageDigests {
        unity_sha256: carx_disasm::sha256::sha256_hex(unity),
        game_sha256: carx_disasm::sha256::sha256_hex(game),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Step 1: `carx-disasm` binder discovery succeeds on the synthetic image.
#[test]
fn discovery_binds_every_declared_site_on_the_synthetic_image() {
    let names = schema_names();
    assert_eq!(names.len(), 234, "profile 0 of the embedded schema");
    let unity = unity_image(&names);
    let game = game_image(&names);
    let unity_src = PeSource::new(&unity).expect("synthetic UnityPlayer parses");
    let game_src = PeSource::new(&game).expect("synthetic GameAssembly parses");

    let found = discover(&unity_src, &game_src, digests(&unity, &game)).expect("discovery accepts the synthetic binder");

    assert_eq!(found.binding_count, names.len());
    assert_eq!(found.loader_rva, u64::from(BINDER));
    assert_eq!(found.witness.import_rva, u64::from(IAT));
    for (i, (binding, name)) in found.bindings.iter().zip(&names).enumerate() {
        assert_eq!(binding.index, i);
        assert_eq!(&binding.actual, name);
        assert_eq!(binding.export_rva, u64::from(G_TEXT + G_EXPORT_STRIDE * i as u32));
        assert_eq!(binding.slot_rva, u64::from(U_DATA + 8 * i as u32));
    }
}

/// Step 2 (blocked): the loader's `discover_map` and `carx_disasm::prepare`
/// both refuse the synthetic image at the first getter anchor. Discovery passes,
/// then `getters::Semantic::member` requires the body of `il2cpp_object_get_class`
/// to be exactly `mov reg,[base+off]; ret`. The synthetic export is a bare `ret`,
/// so it fails with the message asserted below. This is a real rejection, not
/// a weakened check: a realistic accessor body would need to be synthesized for
/// every getter and critical anchor, which is out of scope here.
#[test]
fn prepare_refuses_the_synthetic_image_at_the_getter_anchor() {
    let names = schema_names();
    let unity = unity_image(&names);
    let game = game_image(&names);
    let expected = "object_get_class is not a pure native member accessor";

    match carx_loader::discovery::discover_map(&unity, &game) {
        Err(carx_loader::discovery::DiscoveryError::Analysis(msg)) => assert_eq!(msg, format!("schema error: {expected}")),
        other => panic!("discover_map: expected analysis refusal, got {other:?}"),
    }

    let unity_src = PeSource::new(&unity).expect("parses");
    let game_src = PeSource::new(&game).expect("parses");
    let digests = digests(&unity, &game);
    let found = discover(&unity_src, &game_src, digests.clone()).expect("discovery passes");
    let schema = load_schema(carx_loader::discovery::SCHEMA_JSON).expect("schema loads");
    match carx_disasm::prepare::prepare(
        &game_src,
        &found,
        &schema,
        ("UnityPlayer.dll", "GameAssembly.dll"),
        &digests,
    ) {
        Err(e) => assert_eq!(e.to_string(), format!("schema error: {expected}")),
        Ok(_) => panic!("prepare: expected refusal on a synthetic image"),
    }
}

/// Step 3 (partial): a map built from the discovery bindings validates in the
/// loader's `apimap`, and the rendered `[Exports]` text reads back to the same
/// canonical-to-alias pairs. This bypasses `prepare`'s semantic checks, so it
/// is a check of the map shape only, not of the published INI.
#[test]
fn apimap_from_discovery_validates_and_renders_a_readable_exports_table() {
    let names = schema_names();
    let unity = unity_image(&names);
    let game = game_image(&names);
    let unity_src = PeSource::new(&unity).expect("parses");
    let game_src = PeSource::new(&game).expect("parses");
    let found = discover(&unity_src, &game_src, digests(&unity, &game)).expect("discovery passes");

    let game_image_view = Image::new(&game_src);
    let exports: BTreeMap<String, u32> = all_named_exports(&game_image_view)
        .expect("exports read")
        .into_iter()
        .map(|(name, rva)| (name, rva as u32))
        .collect();
    let bindings: Vec<Binding> = found
        .bindings
        .iter()
        .zip(&names)
        .map(|(b, canonical)| Binding {
            canonical: canonical.clone(),
            actual: b.actual.clone(),
            export_rva: b.export_rva as u32,
        })
        .collect();
    let info = game_src.image();
    let map = ApiMap::new(info.timestamp, info.size_of_image, bindings, &exports).expect("loader accepts the map");
    assert_eq!(map.len(), names.len());

    // Read the rendered text back with a small parser in this test. The
    // loader's apimap has no parser of its own.
    let text = map.render_ini();
    let mut section = String::new();
    let mut target = BTreeMap::new();
    let mut parsed = BTreeMap::new();
    for line in text.lines().map(|l| l.trim_end_matches('\r')) {
        if let Some(s) = line.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            section = s.to_string();
        } else if let Some((k, v)) = line.split_once('=') {
            if section == "Target" {
                target.insert(k.to_string(), v.to_string());
            } else if section == "Exports" {
                let (alias, rva) = v.split_once(',').expect("alias,rva");
                parsed.insert(k.to_string(), (alias.to_string(), u32::from_str_radix(rva, 16).expect("hex rva")));
            }
        }
    }
    assert_eq!(target.get("TimeDateStamp").map(String::as_str), Some(format!("{:x}", GAME_TIMESTAMP).as_str()));
    assert_eq!(target.get("Format").map(String::as_str), Some("2"));
    assert_eq!(parsed.len(), names.len());
    for (i, name) in names.iter().enumerate() {
        let (alias, rva) = &parsed[name];
        assert_eq!(alias, name);
        assert_eq!(*rva, G_TEXT + G_EXPORT_STRIDE * i as u32);
    }
}

/// Step 4: a DOORSTOP config text resolves the target assembly and paths the
/// way the C loader's `load_config` and the bootstrap helpers do.
#[test]
fn doorstop_config_resolves_target_assembly_and_paths() {
    let ini = "[General]\r\nenabled=true\r\ntarget_assembly=Mods\\Entry.dll\r\n\
               [Il2Cpp]\r\ncorlib_dir=CarX_Data\\Managed\r\n";
    let args = vec!["CarX.exe".to_string()];
    let config = Config::load("C:\\Game", Some(ini), &args, None);

    assert!(config.enabled);
    assert_eq!(config.target_assembly.as_deref(), Some("C:\\Game\\Mods\\Entry.dll"));
    assert_eq!(config.clr_corlib_dir.as_deref(), Some("C:\\Game\\CarX_Data\\Managed"));

    let target = config.target_assembly.as_deref().expect("target set");
    assert_eq!(target_assembly_name(target), "Entry");
    assert_eq!(decide(&config, true), Decision::Inject);

    let corlib = config.clr_corlib_dir.as_deref().expect("corlib set");
    let env = managed_env(&config, "C:\\Game\\CarX.exe", corlib).expect("managed env");
    assert_eq!(env.invoke_dll_path, "C:\\Game\\Mods\\Entry.dll");
    assert_eq!(env.dll_search_dirs, "C:\\Game\\CarX_Data\\Managed;C:\\Game\\Mods");
    assert_eq!(
        carx_loader::boot_config::default_path("C:\\Game", "CarX"),
        "C:\\Game\\CarX_Data\\boot.config"
    );

    // Missing target file disables injection, as in C.
    assert_eq!(
        decide(&config, false),
        Decision::Disabled(carx_loader::bootstrap::DisableReason::MissingTargetAssembly)
    );
}
