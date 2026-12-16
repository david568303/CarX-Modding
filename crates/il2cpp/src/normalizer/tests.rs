use super::*;
use crate::fixtures::{api_map, game_assembly, obfuscate, standard_metadata, GameOptions};
use crate::native_decoder::infer;

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

#[test]
fn obfuscated_fixture_round_trips_in_both_header_directions() {
    for version in [38, 39] {
        for direction in [1, -1] {
            let standard = standard_metadata(version);
            let (encoded, native) = obfuscate(&standard, direction);
            let (normalized, evidence) = normalize(&encoded, version, &native).unwrap();
            assert_eq!(normalized, standard);
            assert!(evidence.iter().any(|(k, _)| k == "native_validation"));
            let mut bad = native.clone();
            bad.sections[0].constant += 1;
            let e = normalize(&encoded, version, &bad).unwrap_err();
            assert!(e.message.contains("disagree with native decoder semantics"), "{e}");
        }
    }
}

#[test]
fn standard_checks_overlap_and_count() {
    let ok = standard_metadata(39);
    assert!(validate_standard(&ok, 39).is_ok());
    let mut overlap = ok.clone();
    let start7 = u32_at(&ok, 8 + 7 * 12);
    put(&mut overlap, 8 + 9 * 12, start7);
    assert_eq!(validate_standard(&overlap, 39).unwrap_err().message, "Standard metadata sections overlap.");
    let mut count = ok.clone();
    put(&mut count, 8 + 29 * 12 + 4, 1);
    put(&mut count, 8 + 29 * 12 + 8, 2);
    assert!(validate_standard(&count, 39).unwrap_err().message.contains("WindowsRuntimeStrings has an invalid range or count"));
    assert!(validate_standard(&ok, 38).is_err());
}

#[test]
fn schema_rules() {
    assert_eq!(schema_from_embedded(&utf16("6000.3.0a5")).unwrap(), ("6000.3.0a5".into(), 38));
    assert_eq!(schema_from_embedded(&utf16("6000.3.0b1")).unwrap(), ("6000.3.0b1".into(), 39));
    assert!(schema_from_embedded(&utf16("6000.5.0a3")).unwrap_err().message.contains("newer metadata schema"));
    assert!(schema_from_embedded(&utf16("6000.3.0a5\0 6000.3.0b1")).unwrap_err().message.contains("multiple embedded versions"));
    assert!(schema_from_embedded(&utf16("6000.3.2f1234567890")).is_err());
    assert_eq!(schema_from_embedded(&utf16("x6000.3.2f1 6000.3.2f1")).unwrap().1, 39);
    assert_eq!(schema_from_product_version("6000.3.2f1 (abc)").unwrap(), ("6000.3.2f1".into(), 39));
    assert!(schema_from_product_version("6000.3.2f1x").unwrap_err().message.contains("unrecognized PE product version"));
    assert!(schema_from_product_version("v6000.3.2f1").is_err());
    assert!(schema_from_product_version("2022.3.62f1").unwrap_err().message.contains("38 or 39"));
}

fn no_map() -> crate::net::NetResult<Option<String>> {
    Ok(None)
}

#[test]
fn inferred_native_decoder_normalizes() {
    for direction in [1, -1] {
        for chained in [false, true] {
            let mut o = GameOptions::for_obfuscated(direction);
            o.chained = chained;
            o.vex = chained;
            let game = game_assembly(&o);
            let native = infer(&game, &mut no_map).unwrap();
            assert_eq!(native.header.direction, direction);
            assert_eq!(native.header.key, 213);
            assert_eq!(native.sections.len(), 7);
            let standard = standard_metadata(39);
            let (encoded, _) = obfuscate(&standard, direction);
            let (normalized, _) = normalize(&encoded, 39, &native).unwrap();
            assert_eq!(normalized, standard);
        }
    }
}

#[test]
fn api_map_identity() {
    let mut o = GameOptions::for_obfuscated(1);
    o.init_export = "xq_ab12".into();
    let game = game_assembly(&o);
    let err = infer(&game, &mut no_map).unwrap_err();
    assert!(err.message.contains("requires the verified Doorstop API map"));
    let map = api_map(&o);
    assert!(infer(&game, &mut || Ok(Some(map.clone()))).is_ok());
    let lower = map.replace("[Exports]", "[exports]").replace("Format", "format");
    assert!(infer(&game, &mut || Ok(Some(lower.clone()))).is_ok());
    let bad_format = map.replace("Format=2", "Format=3");
    assert!(infer(&game, &mut || Ok(Some(bad_format.clone()))).unwrap_err().message.contains("identity does not match"));
    let dup = map.clone() + "il2cpp_INIT=x,1\r\n";
    assert!(infer(&game, &mut || Ok(Some(dup.clone()))).unwrap_err().message.contains("duplicate"));
    let spaced = map.replace("il2cpp_init=xq_ab12,0x1000", "il2cpp_init = xq_ab12 , 0x1000 ");
    assert!(infer(&game, &mut || Ok(Some(spaced.clone()))).is_ok());
    let alias = map.replace("xq_ab12", "nothing");
    assert!(infer(&game, &mut || Ok(Some(alias.clone()))).unwrap_err().message.contains("alias and RVA"));
}
