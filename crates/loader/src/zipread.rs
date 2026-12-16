//! ZIP reading as `System.IO.Compression.ZipArchive` (read mode) does it, for
//! `UnityBaseLibraries.Validate`: end-of-central-directory search, optional
//! Zip64 record, central directory entries (`FullName`, `Length`), and
//! `Entry.Open()` for stored and deflated members. Pure, no `unsafe`.
//!
//! Every failure is an `InvalidDataException` in .NET; it is reported here
//! as `Err(message)` with the .NET message text.

use carx_inflate::{inflate_partial, UNEXPECTED_END};

pub struct ZipEntry {
    /// `ZipArchiveEntry.FullName`: the name decoded as UTF-8.
    pub full_name: String,
    /// `ZipArchiveEntry.Length`: the declared uncompressed size.
    pub length: u64,
    compressed_size: u64,
    method: u16,
    local_header_offset: u64,
}

pub struct ZipArchive<'a> {
    data: &'a [u8],
    pub entries: Vec<ZipEntry>,
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o.checked_add(2)?).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o.checked_add(4)?).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn u64_at(d: &[u8], o: usize) -> Option<u64> {
    let b = d.get(o..o.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Some(u64::from_le_bytes(a))
}

const EOCD_SIG: u32 = 0x0605_4B50;
const ZIP64_LOCATOR_SIG: u32 = 0x0706_4B50;
const ZIP64_EOCD_SIG: u32 = 0x0606_4B50;
const CENTRAL_SIG: u32 = 0x0201_4B50;
const LOCAL_SIG: u32 = 0x0403_4B50;

const EOCD_NOT_FOUND: &str = "End of Central Directory record could not be found.";
const SPANNED: &str = "Split or spanned archives are not supported.";
const CD_CORRUPT: &str = "Central Directory corrupt.";
/// `SR.CentralDirectoryInvalid`: an `EndOfStreamException` while reading the central directory.
const CD_INVALID: &str = "Central Directory is invalid.";
const NUM_ENTRIES_WRONG: &str = "Number of entries expected in End Of Central Directory does not correspond to number of entries in Central Directory.";
const LOCAL_CORRUPT: &str = "A local file header is corrupt.";

impl<'a> ZipArchive<'a> {
    /// `new ZipArchive(stream, ZipArchiveMode.Read)`.
    pub fn read(data: &'a [u8]) -> Result<ZipArchive<'a>, String> {
        // Search backwards for the EOCD signature (comment up to 64 KiB).
        if data.len() < 18 {
            return Err(CD_CORRUPT.into());
        }
        if data.len() < 22 {
            return Err(EOCD_NOT_FOUND.into());
        }
        let lowest = data.len().saturating_sub(22 + 0xFFFF);
        let mut eocd = None;
        let mut i = data.len() - 22;
        loop {
            if u32_at(data, i) == Some(EOCD_SIG) {
                eocd = Some(i);
                break;
            }
            if i == lowest {
                break;
            }
            i -= 1;
        }
        let eocd = eocd.ok_or_else(|| EOCD_NOT_FOUND.to_string())?;
        let disk = u16_at(data, eocd + 4).unwrap();
        let cd_disk = u16_at(data, eocd + 6).unwrap();
        let entries_disk = u16_at(data, eocd + 8).unwrap();
        let entries_total = u16_at(data, eocd + 10).unwrap();
        let cd_size = u32_at(data, eocd + 12).unwrap();
        let cd_offset = u32_at(data, eocd + 16).unwrap();
        // `ReadEndOfCentralDirectory`: the 32-bit record's own checks first.
        if disk != cd_disk {
            return Err(SPANNED.into());
        }
        if entries_disk != entries_total {
            return Err(SPANNED.into());
        }
        let mut this_disk = u32::from(disk);
        let mut expected = u64::from(entries_total);
        let mut cd_start = u64::from(cd_offset);

        // `TryReadZip64EndOfCentralDirectory`: tried when any field that has a
        // Zip64 counterpart is saturated.
        if disk == 0xFFFF || cd_disk == 0xFFFF || entries_disk == 0xFFFF || entries_total == 0xFFFF
            || cd_offset == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF
        {
            if eocd >= 20 && u32_at(data, eocd - 20) == Some(ZIP64_LOCATOR_SIG) {
                let rec = usize::try_from(u64_at(data, eocd - 20 + 8).unwrap()).unwrap_or(usize::MAX);
                if u32_at(data, rec) != Some(ZIP64_EOCD_SIG) {
                    return Err("Zip 64 End of Central Directory Record not where indicated.".into());
                }
                let z_disk = u32_at(data, rec + 16).ok_or(CD_CORRUPT)?;
                let z_cd_disk = u32_at(data, rec + 20).ok_or(CD_CORRUPT)?;
                let z_entries_disk = u64_at(data, rec + 24).ok_or(CD_CORRUPT)?;
                let z_total = u64_at(data, rec + 32).ok_or(CD_CORRUPT)?;
                let z_off = u64_at(data, rec + 48).ok_or(CD_CORRUPT)?;
                if z_disk != z_cd_disk || z_entries_disk != z_total {
                    return Err(SPANNED.into());
                }
                this_disk = z_disk;
                expected = z_total;
                cd_start = z_off;
            }
        }
        if cd_start > data.len() as u64 {
            return Err("Offset to Central Directory cannot be held in an Int64.".into());
        }

        // Central directory: `TryReadBlock` until the signature stops matching.
        // The fixed fields are `BinaryReader` reads (end of data is an
        // `EndOfStreamException`, reported as "Central Directory is invalid.");
        // the name is `ReadBytes` (short at the end of data), and the extra
        // field and comment are skipped by moving the position, possibly past
        // the end, so the next signature read fails.
        let mut entries = Vec::new();
        let mut p = cd_start as usize;
        loop {
            let sig = u32_at(data, p).ok_or(CD_INVALID)?;
            if sig != CENTRAL_SIG {
                break;
            }
            if p + 46 > data.len() {
                return Err(CD_INVALID.into());
            }
            let method = u16_at(data, p + 10).unwrap();
            let mut compressed = u64::from(u32_at(data, p + 20).unwrap());
            let mut uncompressed = u64::from(u32_at(data, p + 24).unwrap());
            let name_len = u16_at(data, p + 28).unwrap() as usize;
            let extra_len = u16_at(data, p + 30).unwrap() as usize;
            let comment_len = u16_at(data, p + 32).unwrap() as usize;
            let mut disk_start = u32::from(u16_at(data, p + 34).unwrap());
            let mut local = u64::from(u32_at(data, p + 42).unwrap());
            let clamp = |from: usize, len: usize| &data[from.min(data.len())..(from + len).min(data.len())];
            let name_start = p + 46;
            let name = clamp(name_start, name_len);
            let extra = clamp(name_start + name_len, extra_len);
            // Zip64 extended information (header id 1): only the fields whose
            // 32-bit value is saturated are present, in this order.
            let mut x = 0;
            while x + 4 <= extra.len() {
                let id = u16_at(extra, x).unwrap();
                let size = u16_at(extra, x + 2).unwrap() as usize;
                let body = extra.get(x + 4..x + 4 + size);
                if id == 1 {
                    if let Some(body) = body {
                        let mut q = 0;
                        if uncompressed == 0xFFFF_FFFF {
                            if let Some(v) = u64_at(body, q) {
                                uncompressed = v;
                                q += 8;
                            }
                        }
                        if compressed == 0xFFFF_FFFF {
                            if let Some(v) = u64_at(body, q) {
                                compressed = v;
                                q += 8;
                            }
                        }
                        if local == 0xFFFF_FFFF {
                            if let Some(v) = u64_at(body, q) {
                                local = v;
                                q += 8;
                            }
                        }
                        if disk_start == 0xFFFF {
                            if let Some(v) = u32_at(body, q) {
                                disk_start = v;
                            }
                        }
                    }
                }
                x += 4 + size;
            }
            if disk_start != this_disk {
                return Err(SPANNED.into());
            }
            entries.push(ZipEntry {
                full_name: String::from_utf8_lossy(name).into_owned(),
                length: uncompressed,
                compressed_size: compressed,
                method,
                local_header_offset: local,
            });
            p = name_start + name_len + extra_len + comment_len;
            if p > data.len() {
                // The next signature read is past the end of the stream.
                return Err(CD_INVALID.into());
            }
        }
        if entries.len() as u64 != expected {
            return Err(NUM_ENTRIES_WRONG.into());
        }
        Ok(ZipArchive { data, entries })
    }

    /// `entry.Open()` then `CopyTo`: the member's bytes. Deflate output is
    /// bounded by the declared `Length`, as .NET's decompressor is given it.
    pub fn open(&self, entry: &ZipEntry) -> Result<Vec<u8>, String> {
        // .NET ignores the encryption flag and supports stored, deflate and
        // Deflate64; others are reported by name where .NET knows it.
        match entry.method {
            0 | 8 | 9 => {}
            12 => return Err("The archive entry was compressed using BZip2 and is not supported.".into()),
            14 => return Err("The archive entry was compressed using LZMA and is not supported.".into()),
            _ => return Err("The archive entry was compressed using an unsupported compression method.".into()),
        }
        let off = usize::try_from(entry.local_header_offset).map_err(|_| LOCAL_CORRUPT.to_string())?;
        if u32_at(self.data, off) != Some(LOCAL_SIG) {
            return Err(LOCAL_CORRUPT.into());
        }
        let name_len = u16_at(self.data, off + 26).ok_or(LOCAL_CORRUPT)? as usize;
        let extra_len = u16_at(self.data, off + 28).ok_or(LOCAL_CORRUPT)? as usize;
        let start = off + 30 + name_len + extra_len;
        let size = usize::try_from(entry.compressed_size).map_err(|_| LOCAL_CORRUPT.to_string())?;
        let body = start
            .checked_add(size)
            .and_then(|end| self.data.get(start..end))
            .ok_or_else(|| "A local file header is corrupt.".to_string())?;
        if entry.method == 0 {
            return Ok(body.to_vec());
        }
        let limit = usize::try_from(entry.length).unwrap_or(usize::MAX);
        // The entry stream ends at the declared length (`Length`). A stream
        // that runs out of input ends there, as .NET's decompressors return
        // end of stream; malformed data is zlib's `Z_DATA_ERROR` (Deflate) or
        // the managed Deflate64 inflater's generic error.
        let (decoded, error) = inflate_partial(body, limit, entry.method == 9);
        match error {
            None => Ok(decoded),
            Some(e) if e.0 == UNEXPECTED_END => Ok(decoded),
            Some(_) if entry.method == 9 => Err("Found invalid data while decoding.".into()),
            Some(_) => Err("The archive entry was compressed using an unsupported compression method.".into()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Stored-only ZIP writer for tests.
    pub(crate) fn zip_stored(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in files {
            let off = out.len() as u32;
            let crc = 0u32;
            out.extend_from_slice(&LOCAL_SIG.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
            central.extend_from_slice(&CENTRAL_SIG.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0u8; 12]);
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn reads_stored_members() {
        let z = zip_stored(&[("a.dll", b"hello"), ("b.dll", b"")]);
        let a = ZipArchive::read(&z).unwrap();
        assert_eq!(a.entries.len(), 2);
        assert_eq!(a.entries[0].full_name, "a.dll");
        assert_eq!(a.entries[0].length, 5);
        assert_eq!(a.open(&a.entries[0]).unwrap(), b"hello");
        assert_eq!(a.open(&a.entries[1]).unwrap(), b"");
    }

    #[test]
    fn rejects_non_zip_and_wrong_counts() {
        assert!(ZipArchive::read(b"not a zip").is_err());
        let mut z = zip_stored(&[("a.dll", b"x")]);
        let n = z.len();
        z[n - 12] = 2; // total entries = 2, disk entries = 1
        assert_eq!(ZipArchive::read(&z).err().unwrap(), SPANNED);
        let mut d = zip_stored(&[("a.dll", b"x")]);
        let m = d.len();
        d[m - 22 + 4] = 0xFF;
        d[m - 22 + 5] = 0xFF;
        d[m - 22 + 6] = 0xFF;
        d[m - 22 + 7] = 0xFF;
        assert_eq!(ZipArchive::read(&d).err().unwrap(), SPANNED);
        z[n - 14] = 2; // both = 2, but only one record
        assert_eq!(ZipArchive::read(&z).err().unwrap(), NUM_ENTRIES_WRONG);
    }

    #[test]
    fn empty_archive_has_no_entries() {
        let z = zip_stored(&[]);
        assert_eq!(ZipArchive::read(&z).unwrap().entries.len(), 0);
    }

    #[test]
    fn dotnet_central_directory_and_deflate_messages() {
        let mut zip = zip_stored(&[("a.dll", b"abc")]);
        let eocd = zip.len() - 22;
        let len = zip.len() as u32;
        zip[eocd + 16..eocd + 20].copy_from_slice(&len.to_le_bytes());
        assert_eq!(ZipArchive::read(&zip).err().as_deref(), Some("Central Directory is invalid."));
        assert_eq!(ZipArchive::read(&[0u8; 17]).err().as_deref(), Some("Central Directory corrupt."));
    }
}
