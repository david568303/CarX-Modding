//! `normalize-metadata`: offline normalization of an encrypted
//! `global-metadata.dat`. Native-json input is NOT supported.
//!
//! Files starting with the standard magic 0xFAB11BAF are only validated (the
//! bytes are copied unchanged). Anything else goes through
//! `carx_il2cpp::normalize`. Output is written to a temp file in the output
//! directory and renamed over the target. `<output>.evidence.txt` is written
//! alongside it as `key=value` lines.

use crate::package::Res;
use carx_il2cpp::{Validation, HEADER_SIZE, MAGIC};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub(crate) fn cmd_normalize_metadata(input: &Path, output: &Path, version: Option<&str>) -> Res<()> {
    let version: u32 = match version {
        None => 39,
        Some("38") => 38,
        Some("39") => 39,
        Some(other) => return Err(format!("--version must be 38 or 39, got '{other}'")),
    };
    if canonical_target(input)? == canonical_target(output)? {
        return Err("output path equals input path; refusing to overwrite the input".into());
    }
    let bytes = fs::read(input).map_err(|e| format!("reading {}: {e}", input.display()))?;
    let is_standard = bytes.len() >= 4 && u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) == MAGIC;

    let (out_bytes, evidence) = if is_standard {
        println!("normalize-metadata: magic 0xFAB11BAF present; validating as standard metadata");
        let v = carx_il2cpp::validate_standard(&bytes, version)
            .map_err(|e| format!("standard metadata validation failed: {e}"))?;
        let ev = evidence_text(
            version,
            &HEADER_SIZE.to_string(),
            "none",
            "none",
            &v,
        );
        (bytes, ev)
    } else {
        let n = carx_il2cpp::normalize(&bytes, version, None)
            .map_err(|e| format!("normalization failed: {e}"))?;
        let e = &n.evidence;
        let ev = evidence_text(
            e.metadata_version,
            &e.header_length.to_string(),
            &e.header_xor_key.to_string(),
            &format!("{},{},{}", e.triple_order[0], e.triple_order[1], e.triple_order[2]),
            &e.validation,
        );
        (n.bytes, ev)
    };

    write_atomic(output, &out_bytes)?;
    let evidence_path = append_suffix(output, ".evidence.txt");
    fs::write(&evidence_path, evidence).map_err(|e| format!("writing {}: {e}", evidence_path.display()))?;
    println!(
        "normalize-metadata: wrote {} ({} bytes) and {}",
        output.display(),
        out_bytes.len(),
        evidence_path.display()
    );
    Ok(())
}

/// Formats the evidence record as `key=value` lines.
fn evidence_text(version: u32, header_length: &str, xor_key: &str, triple_order: &str, v: &Validation) -> String {
    format!(
        "metadata_version={version}\n\
         header_length={header_length}\n\
         header_xor_key={xor_key}\n\
         triple_order={triple_order}\n\
         validation_type_definitions={}\n\
         validation_methods={}\n\
         validation_fields={}\n\
         validation_images={}\n\
         validation_assemblies={}\n\
         validation_string_literals={}\n",
        v.type_definitions, v.methods, v.fields, v.images, v.assemblies, v.string_literals
    )
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// Absolute path for comparison. Uses the parent directory when the file does not exist yet.
fn canonical_target(p: &Path) -> Res<PathBuf> {
    if let Ok(c) = fs::canonicalize(p) {
        return Ok(c);
    }
    let name = p.file_name().ok_or_else(|| format!("path has no file name: {}", p.display()))?;
    let dir = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let dir = fs::canonicalize(dir).map_err(|e| format!("resolving {}: {e}", dir.display()))?;
    Ok(dir.join(name))
}

/// Writes `data` to a temp file in the destination directory, then renames it over `output`.
fn write_atomic(output: &Path, data: &[u8]) -> Res<()> {
    let name = output.file_name().ok_or_else(|| format!("output has no file name: {}", output.display()))?;
    let dir = match output.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let mut tmp_name = name.to_os_string();
    tmp_name.push(format!(".tmp-{}", std::process::id()));
    let tmp = dir.join(tmp_name);
    let result = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, output)
    })();
    result.map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("writing {}: {e}", output.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("xtask-normalize-{}-{nanos}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn evidence_lines_are_key_value() {
        let v = Validation {
            type_definitions: 1,
            methods: 2,
            fields: 3,
            images: 4,
            assemblies: 5,
            string_literals: 6,
        };
        let text = evidence_text(39, "40", "170", "0,2,1", &v);
        let expected = "metadata_version=39\nheader_length=40\nheader_xor_key=170\ntriple_order=0,2,1\n\
                        validation_type_definitions=1\nvalidation_methods=2\nvalidation_fields=3\n\
                        validation_images=4\nvalidation_assemblies=5\nvalidation_string_literals=6\n";
        assert_eq!(text, expected);
    }

    #[test]
    fn refuses_output_equal_to_input() {
        let dir = scratch("same");
        let input = dir.join("global-metadata.dat");
        fs::write(&input, [0u8; 64]).unwrap();
        let err = cmd_normalize_metadata(&input, &input, None).unwrap_err();
        assert!(err.contains("equals input"), "{err}");
        assert_eq!(fs::read(&input).unwrap(), vec![0u8; 64]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_bad_version() {
        let dir = scratch("ver");
        let input = dir.join("in.dat");
        fs::write(&input, [0u8; 64]).unwrap();
        let out = dir.join("out.dat");
        let err = cmd_normalize_metadata(&input, &out, Some("40")).unwrap_err();
        assert!(err.contains("38 or 39"), "{err}");
        assert!(!out.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn garbage_input_writes_nothing() {
        let dir = scratch("garbage");
        let input = dir.join("in.dat");
        fs::write(&input, [0x12u8; 200]).unwrap();
        let out = dir.join("out.dat");
        assert!(cmd_normalize_metadata(&input, &out, None).is_err());
        assert!(!out.exists());
        assert!(!append_suffix(&out, ".evidence.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn magic_with_truncated_header_is_rejected_by_validation() {
        let dir = scratch("magic");
        let input = dir.join("in.dat");
        let mut data = MAGIC.to_le_bytes().to_vec();
        data.extend_from_slice(&39u32.to_le_bytes());
        fs::write(&input, &data).unwrap();
        let out = dir.join("out.dat");
        let err = cmd_normalize_metadata(&input, &out, None).unwrap_err();
        assert!(err.contains("standard metadata validation failed"), "{err}");
        assert!(!out.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_json_is_not_accepted() {
        let args: Vec<String> = ["normalize-metadata", "--metadata", "a", "--output", "b", "--native-json", "c"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let err = crate::commands::dispatch(&args).unwrap_err();
        assert!(err.contains("native-json"), "{err}");
    }
}
