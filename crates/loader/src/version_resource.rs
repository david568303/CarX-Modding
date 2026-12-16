//! The `VS_VERSIONINFO` resource of the C build's `winhttp.dll`.
//!
//! The C build expands `src/windows/build_tools/info.rc.in` with the values in
//! `build-msvc.ps1` (version from `info.lua`) and compiles it with `rc.exe`.
//! This module produces the same bytes without `rc.exe`: `build.rs` includes
//! it to write a `.res` file for the MSVC linker, and the unit test compares
//! the result with the resource taken from the original `winhttp.dll`.
//!
//! Layout rules (`rc.exe`): every node is `wLength, wValueLength, wType`, a
//! NUL-terminated UTF-16 key, padding to 4 bytes, the value, padding to 4
//! bytes, then its children, each starting on a 4-byte boundary. `wLength`
//! does not count padding after the node's last byte. String values report
//! `wValueLength` in UTF-16 units including the NUL; binary values in bytes.

/// `info.lua`: `version = { major = 4, minor = 6, patch = 0 }`.
pub const VERSION: (u16, u16, u16) = (4, 6, 0);

/// `build-msvc.ps1` `$values`: `NAME`, `DESCRIPTION`, `ORGANIZATION`, `RELEASE`.
pub const COMPANY_NAME: &str = "Doorstop";
pub const FILE_DESCRIPTION: &str = "UnityDoorstop compatibility loader for CarX Drift Racing Online 2";
pub const PRODUCT_NAME: &str = "NeighTools / CarX-Modding";
pub const RELEASE: &str = "-CarX-compatibility";

/// `rc.exe` default language when the script names none (`/l 0x409`).
pub const LANGUAGE_ID: u16 = 0x0409;

fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

fn pad4(bytes: &mut Vec<u8>) {
    while bytes.len() % 4 != 0 {
        bytes.push(0);
    }
}

enum Value<'a> {
    None,
    Text(&'a str),
    Binary(&'a [u8]),
}

fn node(key: &str, value: Value<'_>, children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0; 6];
    out.extend(utf16z(key));
    pad4(&mut out);
    let (value_length, kind) = match value {
        Value::None => (0, 1),
        Value::Text(text) => {
            let encoded = utf16z(text);
            out.extend(&encoded);
            (encoded.len() / 2, 1)
        }
        Value::Binary(bytes) => {
            out.extend(bytes);
            (bytes.len(), 0)
        }
    };
    for child in children {
        pad4(&mut out);
        out.extend(child);
    }
    let length = out.len() as u16;
    out[0..2].copy_from_slice(&length.to_le_bytes());
    out[2..4].copy_from_slice(&(value_length as u16).to_le_bytes());
    out[4..6].copy_from_slice(&(kind as u16).to_le_bytes());
    out
}

/// `VS_FIXEDFILEINFO` from `info.rc.in`: FILEVERSION and PRODUCTVERSION
/// `MAJOR,MINOR,PATCH,0`, FILEFLAGSMASK 0x3f, FILEFLAGS 0, FILEOS 0x40004
/// (`VOS_NT_WINDOWS32`), FILETYPE 2 (`VFT_DLL`), FILESUBTYPE 0, no date.
fn fixed_file_info() -> Vec<u8> {
    let (major, minor, patch) = VERSION;
    let most = (u32::from(major) << 16) | u32::from(minor);
    let least = u32::from(patch) << 16;
    [0xFEEF_04BD, 0x0001_0000, most, least, most, least, 0x3F, 0, 0x0004_0004, 2, 0, 0, 0]
        .iter()
        .flat_map(|v: &u32| v.to_le_bytes())
        .collect()
}

/// The `VS_VERSIONINFO` resource data (what `rc.exe` stores for `VS_VERSION_INFO`).
pub fn version_info() -> Vec<u8> {
    let (major, minor, patch) = VERSION;
    let file_version = format!("{major}.{minor}.{patch}.0");
    let product_version = format!("{major}.{minor}.{patch}{RELEASE}");
    let strings = [
        node("CompanyName", Value::Text(COMPANY_NAME), &[]),
        node("FileDescription", Value::Text(FILE_DESCRIPTION), &[]),
        node("FileVersion", Value::Text(&file_version), &[]),
        node("ProductName", Value::Text(PRODUCT_NAME), &[]),
        node("ProductVersion", Value::Text(&product_version), &[]),
    ];
    let table = node("040004b0", Value::None, &strings);
    let string_file_info = node("StringFileInfo", Value::None, &[table]);
    // `VALUE "Translation", 0x400, 1200`: two WORDs.
    let translation = node("Translation", Value::Binary(&[0x00, 0x04, 0xB0, 0x04]), &[]);
    let var_file_info = node("VarFileInfo", Value::None, &[translation]);
    let fixed = fixed_file_info();
    node("VS_VERSION_INFO", Value::Binary(&fixed), &[string_file_info, var_file_info])
}

/// A `.res` file (the format `rc.exe` writes and `link.exe` accepts) holding
/// the version resource: the 32-byte empty leading entry, then `RT_VERSION`
/// (16), name 1, `MOVEABLE | PURE` (0x30), [`LANGUAGE_ID`].
pub fn res_file() -> Vec<u8> {
    fn header(data_size: u32, kind: u16, name: u16, flags: u16, language: u16) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.extend(data_size.to_le_bytes());
        out.extend(32u32.to_le_bytes());
        out.extend([0xFF, 0xFF]);
        out.extend(kind.to_le_bytes());
        out.extend([0xFF, 0xFF]);
        out.extend(name.to_le_bytes());
        out.extend(0u32.to_le_bytes()); // DataVersion
        out.extend(flags.to_le_bytes());
        out.extend(language.to_le_bytes());
        out.extend(0u32.to_le_bytes()); // Version
        out.extend(0u32.to_le_bytes()); // Characteristics
        out
    }
    let data = version_info();
    let mut out = header(0, 0, 0, 0, 0);
    out.extend(header(data.len() as u32, 16, 1, 0x30, LANGUAGE_ID));
    out.extend(&data);
    pad4(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The RT_VERSION data of the C build's winhttp.dll (package v2.0.2).
    const ORIGINAL: &[u8] = include_bytes!("../data/doorstop-winhttp-version.bin");

    #[test]
    fn matches_the_c_build_byte_for_byte() {
        assert_eq!(version_info(), ORIGINAL);
    }

    #[test]
    fn res_file_wraps_the_resource() {
        let res = res_file();
        assert_eq!(&res[..8], &[0, 0, 0, 0, 32, 0, 0, 0]);
        assert_eq!(u32::from_le_bytes(res[32..36].try_into().unwrap()) as usize, ORIGINAL.len());
        assert_eq!(&res[40..44], &[0xFF, 0xFF, 16, 0]);
        assert_eq!(&res[52..56], &[0x30, 0, 0x09, 0x04]);
        assert_eq!(&res[64..64 + ORIGINAL.len()], ORIGINAL);
    }
}
