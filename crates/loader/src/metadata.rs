//! Startup metadata preparation: a port of `Bootstrap.Prepare` in
//! `MetadataBootstrap/Bootstrap.cs`, with the decode step from
//! `MetadataNormalizer.Decode`.
//!
//! Order, as in the original:
//!
//! 1. Fingerprint the six inputs: game assembly, UnityPlayer, original
//!    metadata, API map (or `absent`), decoder and disassembler.
//! 2. Cache hit: if the descriptor matches the fingerprint and the output's
//!    hash and header are valid, reuse the output and stop.
//! 3. Miss: read the schema version from UnityPlayer, then decode. Metadata
//!    that is already standard is validated in place. Anything else is
//!    normalized. The result must pass the header check.
//! 4. Write the result to a temporary file, with its `.evidence.json`
//!    sidecar beside it. Re-fingerprint, and publish through
//!    `cache::publish_files`. That rejects the output if any input changed
//!    while decoding.
//! 5. Rewrite `IL2CPP.GlobalMetadataPath` in `BepInEx.cfg` to point at the
//!    cache, on both the cache-hit and publish paths, as the original does.
//! 6. The caller then hands off to BepInEx.
//!
//! Failure: every error is returned as `Err` before anything is published.
//! The original metadata is never modified, and any previous cache is left
//! as it was. The caller must not start the loader, as `Entrypoint.cs` does.
//!
//! Pure text pieces (the config rewrite and the sidecar JSON) live in
//! `metadata_config`. This module does the file I/O.
//!
//! Not ported here: the Unity base library download from
//! `UnityBaseLibraries.Prepare`. The loader has no network code, so the
//! `BepInEx` libraries it selects are not fetched.
//!
//! This module is file I/O and contains no `unsafe`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use carx_il2cpp::cache::{self, InputFingerprint};
use carx_il2cpp::unity::metadata_schema_for_player;
use crate::metadata_config::{self, Trace};
use carx_il2cpp::native::{decode_eager_sections, infer_decoder, ApiMap, EagerSection, Inference};
use carx_il2cpp::{normalize, validate_standard, NativeDecoder, NativeHeader, NativeSection, MAGIC};

/// The file locations the original reads and writes, derived as in
/// `BootstrapContext.FromEnvironment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub game_assembly: PathBuf,
    pub unity_player: PathBuf,
    pub metadata: PathBuf,
    pub api_map: PathBuf,
    pub decoder: PathBuf,
    pub disassembler: PathBuf,
    pub output: PathBuf,
    /// `BepInEx` root. The config value is `output` relative to this.
    pub bepinex_root: PathBuf,
    /// `BepInEx/config/BepInEx.cfg`.
    pub config: PathBuf,
}

/// What `prepare` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prepared {
    /// The cache matched every fingerprint; the existing output is reused.
    Cached,
    /// The metadata was decoded and published with a new descriptor.
    Published,
}

/// Derives the paths from the game directory, executable stem, optional
/// `BEPINEX_GAME_ASSEMBLY_PATH` override, this loader's module path and the
/// BepInEx root.
pub fn paths_for(
    game_dir: &Path,
    exe_stem: &str,
    game_assembly_override: Option<&str>,
    decoder: &Path,
    bepinex_root: &Path,
) -> Paths {
    let data = game_dir.join(format!("{exe_stem}_Data"));
    let data = if data.is_dir() { data } else { game_dir.join("Data") };
    let game_assembly = match game_assembly_override.filter(|s| !s.trim().is_empty()) {
        Some(p) => game_dir.join(p),
        None => game_dir.join("GameAssembly.dll"),
    };
    Paths {
        game_assembly,
        unity_player: game_dir.join("UnityPlayer.dll"),
        metadata: data.join("il2cpp_data").join("Metadata").join("global-metadata.dat"),
        api_map: game_dir.join("doorstop_api.ini"),
        decoder: decoder.to_path_buf(),
        disassembler: bepinex_root.join("core").join("Iced.dll"),
        output: bepinex_root.join("cache").join("metadata").join("global-metadata.dat"),
        bepinex_root: bepinex_root.to_path_buf(),
        config: bepinex_root.join("config").join("BepInEx.cfg"),
    }
}

/// Runs the preparation with the real schema lookup and decoder.
pub fn prepare(paths: &Paths) -> Result<Prepared, String> {
    prepare_with(
        paths,
        |player| metadata_schema_for_player(player).map_err(|e| e.to_string()),
        |raw, version| decode(raw, version, paths),
    )
}

/// Preparation with the schema lookup and the decode step injected. `prepare`
/// passes the real ones; tests pass synthetic ones.
pub fn prepare_with<S, D>(paths: &Paths, schema: S, decode: D) -> Result<Prepared, String>
where
    S: FnOnce(&[u8]) -> Result<(String, u32), String>,
    D: FnOnce(&[u8], u32) -> Result<(Vec<u8>, Trace), String>,
{
    let before = fingerprint(paths)?;
    let descriptor = cache::descriptor_path(&paths.output);
    if cache::cache_hit_on_disk(&paths.output, &descriptor, &before) {
        configure_metadata_path(paths)?;
        return Ok(Prepared::Cached);
    }

    let player = fs::read(&paths.unity_player)
        .map_err(|e| format!("read UnityPlayer.dll: {e}"))?;
    let (unity, version) = schema(&player)?;
    let raw = fs::read(&paths.metadata).map_err(|e| format!("read global-metadata.dat: {e}"))?;
    let (bytes, trace) = decode(&raw, version)?;
    cache::validate_metadata_header(&bytes).map_err(|e| e.to_string())?;

    if let Some(parent) = paths.output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("create cache directory: {e}"))?;
    }
    let nonce = nonce();
    let temporary = cache::partial_path(&paths.output, &nonce);
    let result = (|| -> Result<(), String> {
        fs::write(&temporary, &bytes).map_err(|e| format!("write temporary metadata: {e}"))?;
        let sidecar = metadata_config::evidence_json(&metadata_config::Sidecar {
            unity_version: &unity,
            metadata_version: version,
            input: &raw,
            output: &bytes,
            game_sha256: &before.game_assembly.to_ascii_lowercase(),
            trace: &trace,
        });
        fs::write(sidecar_path(&temporary), sidecar)
            .map_err(|e| format!("write temporary evidence: {e}"))?;
        let after = fingerprint(paths)?;
        cache::publish_files(&paths.output, &temporary, &before, &after, &nonce)
            .map_err(|e| format!("publish metadata cache: {e}"))
    })();
    if result.is_err() {
        let _ = cache::apply(&cache::cleanup_ops(&temporary));
    }
    result?;
    configure_metadata_path(paths)?;
    Ok(Prepared::Published)
}

/// `<temporary>.evidence.json`, the sidecar name `cache::publish_files` moves.
fn sidecar_path(temporary: &Path) -> PathBuf {
    let mut s = temporary.as_os_str().to_owned();
    s.push(cache::SIDECAR_SUFFIXES[0]);
    PathBuf::from(s)
}

/// Points `IL2CPP.GlobalMetadataPath` at the cache, as `Bootstrap.Prepare` does.
/// A missing config is treated as empty. The file is rewritten only if the text changes.
fn configure_metadata_path(paths: &Paths) -> Result<(), String> {
    let relative: Vec<String> = paths
        .output
        .strip_prefix(&paths.bepinex_root)
        .map_err(|_| "cache output is outside the BepInEx root".to_string())?
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let value = metadata_config::metadata_path_value(&relative.join("/"));
    let original = match fs::read(&paths.config) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("read BepInEx.cfg: {e}")),
    };
    let updated = metadata_config::update_config_setting(&original, metadata_config::GLOBAL_METADATA_PATH, &value);
    if updated == original {
        return Ok(());
    }
    let nonce = nonce();
    cache::apply(&[cache::FileOp::AtomicWrite {
        temporary: cache::partial_path(&paths.config, &nonce),
        path: paths.config.clone(),
        text: updated,
    }])
    .map_err(|e| format!("write BepInEx.cfg: {e}"))
}

/// Standard metadata is validated as is. Anything else is normalized with the
/// native decoder inferred from GameAssembly and the API map, as
/// `MetadataNormalizer.Decode` does. Inference only runs on the non-standard path.
fn decode(raw: &[u8], version: u32, paths: &Paths) -> Result<(Vec<u8>, Trace), String> {
    if raw.len() >= 8 && u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) == MAGIC {
        let validation = validate_standard(raw, version).map_err(|e| e.to_string())?;
        return Ok((raw.to_vec(), Trace::Standard(validation)));
    }
    let game = fs::read(&paths.game_assembly).map_err(|e| format!("read GameAssembly: {e}"))?;
    // The original reads the API map from disk (`ApiMapPath`) and fails when it is absent.
    let map = fs::read(&paths.api_map).map_err(|e| format!("read doorstop_api.ini: {e}"))?;
    let map = String::from_utf8(map).map_err(|e| format!("doorstop_api.ini is not UTF-8: {e}"))?;
    let inference = infer_decoder(&game, ApiMap::Ini(&map))
        .map_err(|e| format!("native decoder inference: {}", e.0))?;
    let eager = decode_eager_sections(raw, &inference)
        .map_err(|e| format!("native section decode: {}", e.0))?;
    let native = native_decoder(&inference, &eager)?;
    let n = normalize(raw, version, Some(&native)).map_err(|e| e.to_string())?;
    Ok((n.bytes, Trace::Normalized(n.evidence)))
}

/// Converts the inferred decoder and its decoded eager sections into the facts
/// `normalize` cross-checks. Sections keep the inference order. A negative
/// header field is rejected, as the original's `ResolveNativeRanges` rejects it.
fn native_decoder(inference: &Inference, eager: &[EagerSection]) -> Result<NativeDecoder, String> {
    if eager.len() != inference.sections.len() {
        return Err("native section count changed during decoding".to_string());
    }
    let mut sections = Vec::with_capacity(eager.len());
    for e in eager {
        let field = |v: i64, what: &str| {
            usize::try_from(v).map_err(|_| format!("native {what} field is negative: {v}"))
        };
        sections.push(NativeSection {
            file_offset: e.file_offset,
            byte_size: e.byte_size,
            offset_field: field(e.section.offset_field, "offset")?,
            size_field: field(e.section.size_field, "size")?,
            decoded_sha256: e.decoded_sha256.clone(),
        });
    }
    Ok(NativeDecoder {
        header: NativeHeader { length: inference.header.length, key: inference.header.key },
        sections,
    })
}

fn fingerprint(paths: &Paths) -> Result<InputFingerprint, String> {
    cache::fingerprint_files(
        &paths.game_assembly,
        &paths.unity_player,
        &paths.metadata,
        &paths.api_map,
        &paths.decoder,
        &paths.disassembler,
    )
    .map_err(|e| format!("fingerprint inputs: {e}"))
}

/// Unique enough for a temporary file name within one process start.
fn nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}-{:x}", std::process::id(), nanos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use carx_il2cpp::cache::CacheFingerprint;
    use carx_il2cpp::native::{HeaderLoop, SectionInfo};
    use std::cell::Cell;

    /// A 20-byte standard header with an empty first section at offset 20.
    /// Version 24 is below 38, so no section count is read. `payload` only
    /// changes the bytes so that different outputs have different hashes.
    fn standard(payload: u8) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&MAGIC.to_le_bytes());
        v.extend_from_slice(&24i32.to_le_bytes());
        v.extend_from_slice(&20i32.to_le_bytes());
        v.extend_from_slice(&0i32.to_le_bytes());
        v.extend_from_slice(&[payload; 4]);
        v
    }

    struct Fixture {
        dir: PathBuf,
        paths: Paths,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn fixture(tag: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("carx-metadata-{tag}-{}", nonce()));
        let core = dir.join("BepInEx").join("core");
        fs::create_dir_all(&core).unwrap();
        let game = dir.join("game");
        fs::create_dir_all(&game).unwrap();
        fs::write(game.join("GameAssembly.dll"), b"game-assembly").unwrap();
        fs::write(game.join("UnityPlayer.dll"), b"unity-player").unwrap();
        fs::create_dir_all(game.join("Game_Data").join("il2cpp_data").join("Metadata")).unwrap();
        fs::write(
            game.join("Game_Data").join("il2cpp_data").join("Metadata").join("global-metadata.dat"),
            b"raw-metadata-v1",
        )
        .unwrap();
        fs::write(core.join("Iced.dll"), b"iced").unwrap();
        let decoder = dir.join("carx_loader.dll");
        fs::write(&decoder, b"decoder").unwrap();
        let paths = paths_for(
            &game,
            "Game",
            None,
            &decoder,
            &dir.join("BepInEx"),
        );
        Fixture { dir, paths }
    }

    /// Writes a descriptor and output that match the current inputs, as a
    /// previous successful run would.
    fn seed_cache(p: &Paths, out: &[u8]) {
        let inputs = fingerprint(p).unwrap();
        fs::create_dir_all(p.output.parent().unwrap()).unwrap();
        fs::write(&p.output, out).unwrap();
        let descriptor = CacheFingerprint { inputs, output: cache::hash_hex(out) };
        fs::write(cache::descriptor_path(&p.output), descriptor.to_json()).unwrap();
    }

    fn no_schema(_: &[u8]) -> Result<(String, u32), String> {
        panic!("schema must not be read on a cache hit");
    }

    fn schema24() -> Result<(String, u32), String> {
        Ok(("2022.3.62f1".to_string(), 24))
    }

    fn std_trace() -> Trace {
        Trace::Standard(carx_il2cpp::Validation {
            type_definitions: 0,
            methods: 0,
            fields: 0,
            images: 0,
            assemblies: 0,
            string_literals: 0,
        })
    }

    #[test]
    fn publish_writes_sidecar_and_points_config_at_cache() {
        let f = fixture("sidecar");
        fs::create_dir_all(f.paths.config.parent().unwrap()).unwrap();
        fs::write(&f.paths.config, "[IL2CPP]\r\nGlobalMetadataPath = old\r\n").unwrap();
        let r = prepare_with(&f.paths, |_| schema24(), |_, _| Ok((standard(9), std_trace())));
        assert_eq!(r, Ok(Prepared::Published));
        let sidecar = fs::read_to_string(format!("{}.evidence.json", f.paths.output.display())).unwrap();
        assert!(sidecar.contains("\"unity_version\": \"2022.3.62f1\""));
        assert!(sidecar.contains("\"method\": \"already-standard-validated\""));
        let cfg = fs::read_to_string(&f.paths.config).unwrap();
        assert_eq!(
            cfg,
            "[IL2CPP]\r\nGlobalMetadataPath = {BepInEx}/cache/metadata/global-metadata.dat\r\n"
        );
        // The temporary sidecar is gone after publish.
        let leftovers = fs::read_dir(f.paths.output.parent().unwrap())
            .unwrap()
            .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().contains(".partial"))
            .count();
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn cache_hit_still_points_config_at_cache() {
        let f = fixture("hit-cfg");
        seed_cache(&f.paths, &standard(7));
        assert!(!f.paths.config.exists());
        assert_eq!(prepare_with(&f.paths, no_schema, |_, _| panic!()), Ok(Prepared::Cached));
        let cfg = fs::read_to_string(&f.paths.config).unwrap();
        assert!(cfg.contains("GlobalMetadataPath = {BepInEx}/cache/metadata/global-metadata.dat"));
    }

    fn synthetic_section(size_field: i64, offset_field: i64) -> SectionInfo {
        SectionInfo {
            size_field,
            offset_field,
            offset_adjustment: 0,
            xor_index_coefficient: 1,
            xor_size_coefficient: 0,
            xor_constant: 0,
            allocation_rva: 0,
            copy_rva: 0,
            copy_function_rva: 0,
            xor_rva: 0,
            runtime_pointer_globals: Vec::new(),
        }
    }

    #[test]
    fn native_decoder_conversion_keeps_facts() {
        let inference = Inference {
            function_rva: 0x1000,
            call_path: vec![0x900],
            header: HeaderLoop {
                length: 0x40,
                key: 0x5a,
                index_reg: "rdx".into(),
                header_reg: "rcx".into(),
                allocation_index: 3,
                allocator: 0x2000,
                loop_index: 9,
                loop_rva: 0x1100,
            },
            sections: vec![synthetic_section(0x10, 0x8), synthetic_section(0x14, 0xc)],
            game_assembly_sha256: "00".into(),
            native_functions_examined: 4,
        };
        let eager = vec![
            EagerSection {
                section: inference.sections[0].clone(),
                file_offset: 0x100,
                byte_size: 0x20,
                data: vec![0; 0x20],
                decoded_sha256: "aa".into(),
            },
            EagerSection {
                section: inference.sections[1].clone(),
                file_offset: 0x200,
                byte_size: 0,
                data: Vec::new(),
                decoded_sha256: "bb".into(),
            },
        ];
        let native = native_decoder(&inference, &eager).unwrap();
        assert_eq!(native.header, NativeHeader { length: 0x40, key: 0x5a });
        assert_eq!(
            native.sections,
            vec![
                NativeSection { file_offset: 0x100, byte_size: 0x20, offset_field: 0x8, size_field: 0x10, decoded_sha256: "aa".into() },
                NativeSection { file_offset: 0x200, byte_size: 0, offset_field: 0xc, size_field: 0x14, decoded_sha256: "bb".into() },
            ]
        );
    }

    #[test]
    fn native_decoder_conversion_rejects_negative_fields() {
        let mut inference = Inference {
            function_rva: 0,
            call_path: Vec::new(),
            header: HeaderLoop {
                length: 0x40,
                key: 0,
                index_reg: String::new(),
                header_reg: String::new(),
                allocation_index: 0,
                allocator: 0,
                loop_index: 0,
                loop_rva: 0,
            },
            sections: vec![synthetic_section(-4, 8)],
            game_assembly_sha256: String::new(),
            native_functions_examined: 0,
        };
        let eager = vec![EagerSection {
            section: inference.sections[0].clone(),
            file_offset: 0x100,
            byte_size: 4,
            data: vec![0; 4],
            decoded_sha256: String::new(),
        }];
        assert!(native_decoder(&inference, &eager).unwrap_err().contains("negative"));
        inference.sections.clear();
        assert!(native_decoder(&inference, &eager).unwrap_err().contains("count"));
    }

    #[test]
    fn cache_hit_reuses_output_without_decoding() {
        let f = fixture("hit");
        seed_cache(&f.paths, &standard(7));
        let decoded = Cell::new(false);
        let r = prepare_with(&f.paths, no_schema, |_, _| {
            decoded.set(true);
            Ok((standard(9), std_trace()))
        });
        assert_eq!(r, Ok(Prepared::Cached));
        assert!(!decoded.get());
        assert_eq!(fs::read(&f.paths.output).unwrap(), standard(7));
    }

    #[test]
    fn miss_when_metadata_input_changed_decodes_and_publishes() {
        let f = fixture("input");
        seed_cache(&f.paths, &standard(7));
        fs::write(&f.paths.metadata, b"raw-metadata-v2").unwrap();
        let r = prepare_with(&f.paths, |_| schema24(), |_, _| Ok((standard(9), std_trace())));
        assert_eq!(r, Ok(Prepared::Published));
        assert_eq!(fs::read(&f.paths.output).unwrap(), standard(9));
        let descriptor = fs::read_to_string(cache::descriptor_path(&f.paths.output)).unwrap();
        assert!(descriptor.contains(&cache::hash_hex(&standard(9))));
    }

    #[test]
    fn miss_when_output_tampered_decodes_and_publishes() {
        let f = fixture("tamper");
        seed_cache(&f.paths, &standard(7));
        fs::write(&f.paths.output, standard(3)).unwrap();
        let r = prepare_with(&f.paths, |_| schema24(), |_, _| Ok((standard(9), std_trace())));
        assert_eq!(r, Ok(Prepared::Published));
        assert_eq!(fs::read(&f.paths.output).unwrap(), standard(9));
    }

    #[test]
    fn miss_without_any_cache_publishes() {
        let f = fixture("cold");
        let r = prepare_with(&f.paths, |_| schema24(), |_, _| Ok((standard(1), std_trace())));
        assert_eq!(r, Ok(Prepared::Published));
        assert!(cache::descriptor_path(&f.paths.output).is_file());
    }

    #[test]
    fn decode_failure_publishes_nothing_and_keeps_original() {
        let f = fixture("fail");
        let r = prepare_with(&f.paths, |_| schema24(), |_, _| Err("no header".to_string()));
        assert_eq!(r, Err("no header".to_string()));
        assert!(!f.paths.output.exists());
        assert_eq!(fs::read(&f.paths.metadata).unwrap(), b"raw-metadata-v1");
    }

    #[test]
    fn invalid_header_is_refused_before_writing() {
        let f = fixture("badhdr");
        let r = prepare_with(&f.paths, |_| schema24(), |_, _| Ok((b"not metadata".to_vec(), std_trace())));
        assert!(r.is_err());
        assert!(!f.paths.output.exists());
        assert!(!cache::descriptor_path(&f.paths.output).exists());
    }

    #[test]
    fn input_changed_during_decode_is_not_published() {
        let f = fixture("race");
        let game_assembly = f.paths.game_assembly.clone();
        let r = prepare_with(&f.paths, |_| schema24(), move |_, _| {
            fs::write(&game_assembly, b"updated-by-steam").unwrap();
            Ok((standard(5), std_trace()))
        });
        assert!(r.is_err());
        assert!(!f.paths.output.exists());
        assert!(!cache::descriptor_path(&f.paths.output).exists());
    }

    #[test]
    fn paths_fall_back_to_data_and_honour_override() {
        let dir = std::env::temp_dir().join(format!("carx-paths-{}", nonce()));
        let game = dir.join("game");
        fs::create_dir_all(&game).unwrap();
        let root = dir.join("BepInEx");
        let p = paths_for(&game, "Game", Some("Managed/Alt.dll"), &dir.join("d.dll"), &root);
        assert_eq!(p.game_assembly, game.join("Managed/Alt.dll"));
        assert_eq!(
            p.metadata,
            game.join("Data").join("il2cpp_data").join("Metadata").join("global-metadata.dat")
        );
        assert_eq!(p.disassembler, root.join("core").join("Iced.dll"));
        assert_eq!(
            p.output,
            root.join("cache").join("metadata").join("global-metadata.dat")
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
