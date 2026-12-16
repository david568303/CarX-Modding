//! Ports of `tests/MetadataBootstrap/Program.cs`, plus the log and error
//! shapes of `Bootstrap.Prepare`.

use super::*;
use carx_il2cpp::fixtures::{self, GameOptions};
use std::cell::Cell;

fn valid_metadata() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(&0xFAB1_1BAFu32.to_le_bytes());
    b[4..8].copy_from_slice(&39i32.to_le_bytes());
    b[8..12].copy_from_slice(&20i32.to_le_bytes());
    b[12..16].copy_from_slice(&12i32.to_le_bytes());
    b[16..20].copy_from_slice(&3i32.to_le_bytes());
    b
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
    let dir = std::env::temp_dir().join(format!("carx-metadata-{tag}-{}", dotnet::new_guid_n()));
    let bepin = dir.join("BepInEx");
    let core = bepin.join("core");
    fs::create_dir_all(&core).unwrap();
    let paths = Paths {
        game_assembly: dir.join("GameAssembly.dll"),
        unity_player: dir.join("UnityPlayer.dll"),
        metadata: dir.join("original-metadata.dat"),
        api_map: dir.join("doorstop_api.ini"),
        decoder: core.join("bootstrap.dll"),
        disassembler: core.join("Iced.dll"),
        output: bepin.join("cache").join("metadata").join("global-metadata.dat"),
        bepinex_root: bepin.clone(),
        config: bepin.join("config").join("BepInEx.cfg"),
    };
    fs::write(&paths.game_assembly, "inert game fingerprint fixture").unwrap();
    fs::write(&paths.unity_player, "inert Unity fingerprint fixture").unwrap();
    fs::write(&paths.metadata, "inert metadata fixture").unwrap();
    fs::write(&paths.api_map, "[Exports]\ninert=fixture\n").unwrap();
    fs::write(&paths.decoder, "inert decoder fingerprint fixture").unwrap();
    fs::write(&paths.disassembler, "inert Iced fingerprint fixture").unwrap();
    Fixture { dir, paths }
}

fn append(path: &Path, data: &str) {
    let mut b = fs::read(path).unwrap();
    b.extend_from_slice(data.as_bytes());
    fs::write(path, b).unwrap();
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// `MetadataNormalizer.Decode` without `RunDecoder`'s Iced load (no Iced.dll in the repository).
fn real_decode(p: &Paths, temporary: &Path, log: &mut Log<'_>) -> Result<(), BootError> {
    decode(p, "", temporary, log)
}

#[test]
fn cache_reuse_requires_input_and_output_identities() {
    let f = fixture("identity");
    let calls = Cell::new(0);
    let mut lines: Vec<String> = Vec::new();
    let run = |lines: &mut Vec<String>| {
        prepare_with(&f.paths, &mut |m| {
            lines.push(m.to_string());
            Ok(())
        }, &mut |_, out, _| {
            calls.set(calls.get() + 1);
            fs::write(out, valid_metadata()).map_err(|e| crate::netfs::file_error(&e, out, &[]))
        })
        .unwrap()
    };
    assert_eq!(run(&mut lines), Prepared::Published);
    assert_eq!(run(&mut lines), Prepared::Cached);
    assert_eq!(calls.get(), 1);
    assert_eq!(lines, [CACHE_PUBLISHED, CONFIGURED, CACHE_VALIDATED, CONFIGURED]);
    let mutations: [&dyn Fn(); 5] = [
        &|| append(&f.paths.game_assembly, " changed"),
        &|| append(&f.paths.output, "corruption"),
        &|| append(&f.paths.decoder, " changed"),
        &|| append(&f.paths.api_map, " changed"),
        &|| append(&f.paths.disassembler, " changed"),
    ];
    for (i, m) in mutations.iter().enumerate() {
        m();
        run(&mut lines);
        assert_eq!(calls.get(), i + 2);
    }
    let descriptor = fs::read_to_string(cache::descriptor_path(&f.paths.output)).unwrap();
    assert!(descriptor.starts_with("{\r\n  \"Inputs\": {\r\n    \"Format\": 3,\r\n") && descriptor.ends_with("\"\r\n}\n"));
    let cfg = fs::read_to_string(&f.paths.config).unwrap();
    assert_eq!(cfg, "[IL2CPP]\nGlobalMetadataPath = {BepInEx}/cache/metadata/global-metadata.dat\n");
}

#[test]
fn bad_decoder_output_cannot_publish_config_or_cache() {
    let f = fixture("invalid");
    let e = prepare_with(&f.paths, &mut |_| Ok(()), &mut |_, out, _| fs::write(out, "invalid").map_err(|e| crate::netfs::file_error(&e, out, &[])))
        .unwrap_err();
    assert_eq!(e.kind, "System.IO.InvalidDataException");
    assert_eq!(e.message, "The decoder did not produce standard IL2CPP metadata.");
    assert!(!f.paths.config.exists() && !f.paths.output.exists());
    assert_eq!(fs::read_dir(f.paths.output.parent().unwrap()).unwrap().count(), 0);
}

#[test]
fn inputs_changing_during_decode_cannot_publish_cache() {
    let f = fixture("race");
    let metadata = f.paths.metadata.clone();
    let e = prepare_with(&f.paths, &mut |_| Ok(()), &mut |_, out, _| {
        fs::write(out, valid_metadata()).unwrap();
        append(&metadata, " update");
        Ok(())
    })
    .unwrap_err();
    assert_eq!((e.kind, e.message.as_str()), ("System.IO.IOException", INPUTS_CHANGED));
    assert!(!f.paths.config.exists() && !f.paths.output.exists());
    assert_eq!(fs::read_dir(f.paths.output.parent().unwrap()).unwrap().count(), 0);
}

#[test]
fn standard_schema_bootstrap_with_no_generated_api_map() {
    for version in [38, 39] {
        let f = fixture("standard");
        fs::remove_file(&f.paths.api_map).unwrap();
        fs::write(&f.paths.unity_player, utf16(if version == 38 { "6000.3.0a5" } else { "6000.3.0b1" })).unwrap();
        let original = fixtures::standard_metadata(version);
        fs::write(&f.paths.metadata, &original).unwrap();
        let mut lines = Vec::new();
        let mut log = |m: &str| {
            lines.push(m.to_string());
            Ok(())
        };
        prepare_with(&f.paths, &mut log, &mut real_decode).unwrap();
        assert_eq!(fs::read(&f.paths.output).unwrap(), original);
        let evidence = fs::read_to_string(with_suffix(&f.paths.output, ".evidence.json")).unwrap();
        assert!(evidence.starts_with("{\r\n  \"method\": \"already-standard-validated\",\r\n"));
        assert!(evidence.ends_with("\r\n}\n"));
        prepare_with(&f.paths, &mut log, &mut real_decode).unwrap();
        let unity = if version == 38 { "6000.3.0a5" } else { "6000.3.0b1" };
        assert_eq!(
            lines,
            [
                format!("Validated metadata schema {version} for Unity {unity} in process."),
                CACHE_PUBLISHED.to_string(),
                CONFIGURED.to_string(),
                CACHE_VALIDATED.to_string(),
                CONFIGURED.to_string(),
            ]
        );
        fs::write(&f.paths.unity_player, utf16("6000.5.0a3")).unwrap();
        let e = prepare_with(&f.paths, &mut |_| Ok(()), &mut real_decode).unwrap_err();
        assert!(e.message.contains("newer metadata schema"));
        assert_eq!(fs::read(&f.paths.output).unwrap(), original);
        assert!(!cache_is_valid(&f.paths.output, &cache::descriptor_path(&f.paths.output), &fingerprint(&f.paths).unwrap()));
    }
}

#[test]
fn overlapping_standard_sections_cannot_publish() {
    let f = fixture("overlap");
    fs::write(&f.paths.unity_player, utf16("6000.3.0b1")).unwrap();
    let mut original = fixtures::standard_metadata(39);
    let start7 = original[8 + 7 * 12..8 + 7 * 12 + 4].to_vec();
    original[8 + 9 * 12..8 + 9 * 12 + 4].copy_from_slice(&start7);
    fs::write(&f.paths.metadata, &original).unwrap();
    let e = prepare_with(&f.paths, &mut |_| Ok(()), &mut real_decode).unwrap_err();
    assert_eq!(e.message, "Standard metadata sections overlap.");
    assert!(!f.paths.config.exists() && !f.paths.output.exists());
}

#[test]
fn ambiguous_embedded_unity_versions_are_rejected() {
    let f = fixture("ambiguous");
    fs::write(&f.paths.unity_player, utf16("6000.3.0a5\0 6000.3.0b1")).unwrap();
    fs::write(&f.paths.metadata, fixtures::standard_metadata(39)).unwrap();
    let e = prepare_with(&f.paths, &mut |_| Ok(()), &mut real_decode).unwrap_err();
    assert!(e.message.contains("multiple embedded versions"));
    assert!(!f.paths.config.exists() && !f.paths.output.exists());
}

#[test]
fn obfuscated_metadata_with_native_inference_and_api_map() {
    for direction in [1, -1] {
        let f = fixture("native");
        let mut o = GameOptions::for_obfuscated(direction);
        o.init_export = "xq_ab12".into();
        fs::write(&f.paths.game_assembly, fixtures::game_assembly(&o)).unwrap();
        fs::write(&f.paths.api_map, fixtures::api_map(&o)).unwrap();
        fs::write(&f.paths.unity_player, utf16("6000.3.2f1")).unwrap();
        let standard = fixtures::standard_metadata(39);
        fs::write(&f.paths.metadata, fixtures::obfuscate(&standard, direction).0).unwrap();
        // The C# cold-fixture map rejections.
        let good = fixtures::api_map(&o);
        for (map, message) in [
            (good.replace(&format!("TimeDateStamp={:08X}", o.time_date_stamp), "TimeDateStamp=0"), "identity does not match"),
            (good.replace("il2cpp_init=xq_ab12,", "il2cpp_init=NoMatchingExport,"), "alias and RVA do not match"),
        ] {
            fs::write(&f.paths.api_map, map).unwrap();
            let e = prepare_with(&f.paths, &mut |_| Ok(()), &mut real_decode).unwrap_err();
            assert!(e.message.contains(message), "{e}");
            assert!(!f.paths.output.exists() && !f.paths.config.exists());
        }
        fs::write(&f.paths.api_map, good).unwrap();
        prepare_with(&f.paths, &mut |_| Ok(()), &mut real_decode).unwrap();
        assert_eq!(fs::read(&f.paths.output).unwrap(), standard);
        let evidence = fs::read_to_string(with_suffix(&f.paths.output, ".evidence.json")).unwrap();
        assert!(evidence.contains(&format!("\"header_xor_direction\": {direction},")));
        assert!(evidence.contains("\"native_validation\": {\r\n    \"format\": 1,"));
        assert_eq!(prepare_with(&f.paths, &mut |_| Ok(()), &mut real_decode).unwrap(), Prepared::Cached);
    }
}

#[test]
fn log_failure_propagates_and_missing_input_is_file_not_found() {
    let f = fixture("logfail");
    let e = prepare_with(&f.paths, &mut |_| Err(BootError::new("System.IO.IOException", "log")), &mut |_, out, _| {
        fs::write(out, valid_metadata()).map_err(|e| crate::netfs::file_error(&e, out, &[]))
    })
    .unwrap_err();
    assert_eq!(e.message, "log");
    fs::remove_file(&f.paths.game_assembly).unwrap();
    let e = prepare_with(&f.paths, &mut |_| Ok(()), &mut |_, _, _| unreachable!()).unwrap_err();
    assert_eq!(e.kind, "System.IO.FileNotFoundException");
    assert_eq!(e.file_name.as_deref(), Some(f.paths.game_assembly.display().to_string().as_str()));
}

#[test]
fn descriptor_parsing_follows_system_text_json() {
    let fp = InputFingerprint::from_hashes("A".into(), "B".into(), "C".into(), None, "D".into(), "E".into());
    let text = descriptor_json(&fp, "F");
    let (inputs, output) = parse_descriptor(&text).unwrap().unwrap();
    assert_eq!((inputs.unwrap(), output.as_deref()), (fp.clone(), Some("F")));
    assert_eq!(parse_descriptor("null"), Ok(None));
    assert!(parse_descriptor("[]").is_err());
    assert!(parse_descriptor(&text.replace("\"Format\": 3", "\"Format\": 3.0")).is_err());
    let (_, output) = parse_descriptor(&(text.clone() + "").replace("\"Output\": \"F\"", "\"Output\": \"F\", \"Output\": \"G\"")).unwrap().unwrap();
    assert_eq!(output.as_deref(), Some("G"));
}

#[test]
fn paths_fall_back_to_data_and_honour_override() {
    let dir = std::env::temp_dir().join(format!("carx-paths-{}", dotnet::new_guid_n()));
    let game = dir.join("game");
    fs::create_dir_all(&game).unwrap();
    let root = dir.join("BepInEx");
    let p = paths_for(&game, "Game", Some("Managed/Alt.dll"), &dir.join("d.dll"), &root);
    assert_eq!(p.game_assembly, game.join("Managed/Alt.dll"));
    assert_eq!(p.metadata, game.join("Data").join("il2cpp_data").join("Metadata").join("global-metadata.dat"));
    assert_eq!(p.disassembler, root.join("core").join("Iced.dll"));
    assert_eq!(p.output, root.join("cache").join("metadata").join("global-metadata.dat"));
    let _ = fs::remove_dir_all(&dir);
}
