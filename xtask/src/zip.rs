//! Minimal ZIP reader (stored + deflate members) and a writer that lays out
//! members the way .NET's `System.IO.Compression.ZipArchive` does in
//! `ZipArchiveMode.Create` on a seekable Windows stream, which is what the
//! PowerShell packagers used (`CreateEntryFromFile(..., Optimal)` and
//! `CreateEntry`). Standard library only.
//!
//! Writer layout, per member, as .NET writes it:
//! * local header: version needed 20, flags 0 (0x0800 when the name is not
//!   ASCII), method 8 (deflate) or 0 for empty files and directory entries,
//!   DOS time/date, CRC-32, sizes, no extra field;
//! * central header: version made by 20 / platform 0 (Windows), version
//!   needed 20, same fields, no comment, internal and external attributes 0;
//! * end of central directory with no comment.
//!
//! The deflate bytes come from `deflate.rs`, a port of the zlib-ng 2.2.5
//! compressor .NET 10 uses, driven the way `DeflateStream` drives it.

use crate::crc32::crc32;
use crate::deflate::{deflate_dotnet, Feed};
use carx_inflate::inflate;
use std::collections::HashSet;
use std::fmt;

#[derive(Debug)]
pub struct ZipError(pub String);

impl fmt::Display for ZipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "zip: {}", self.0)
    }
}

impl std::error::Error for ZipError {}

type Result<T> = std::result::Result<T, ZipError>;

fn zerr<T>(msg: impl Into<String>) -> Result<T> {
    Err(ZipError(msg.into()))
}

/// Maximum decompressed size of one member (512 MiB).
pub const MAX_MEMBER: usize = 512 * 1024 * 1024;

/// MS-DOS date and time fields as stored in ZIP headers (local time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DosTime {
    pub date: u16,
    pub time: u16,
}

impl DosTime {
    /// 1980-01-01 00:00:00, the value .NET substitutes for unrepresentable times.
    pub const MIN: DosTime = DosTime { date: (1 << 5) | 1, time: 0 };

    /// .NET `ZipHelper.DateTimeToDosTime` for a local calendar time.
    /// Years outside 1980..=2107 become [`DosTime::MIN`], as `CreateEntryFromFile` does.
    pub fn from_parts(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> DosTime {
        if !(1980..=2107).contains(&year) {
            return DosTime::MIN;
        }
        let date = (((year - 1980) as u32 & 0x7f) << 9) | (month << 5) | day;
        let time = (hour << 11) | (minute << 5) | (second / 2);
        DosTime { date: date as u16, time: time as u16 }
    }

    /// Calendar fields, or `None` when the stored value is not a valid date
    /// (.NET then reports 1980-01-01 00:00:00).
    pub fn parts(self) -> Option<(i32, u32, u32, u32, u32, u32)> {
        let year = 1980 + (self.date >> 9) as i32;
        let month = ((self.date >> 5) & 0xf) as u32;
        let day = (self.date & 0x1f) as u32;
        let hour = (self.time >> 11) as u32;
        let minute = ((self.time >> 5) & 0x3f) as u32;
        let second = ((self.time & 0x1f) * 2) as u32;
        let dim = crate::localtime::days_in_month(year, month);
        if !(1..=12).contains(&month) || day == 0 || day > dim || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        Some((year, month, day, hour, minute, second))
    }

}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub method: u16,
    pub crc: u32,
    pub compressed_size: u64,
    pub size: u64,
    pub external_attributes: u32,
    pub modified: DosTime,
    local_header_offset: u64,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }

    pub fn is_symlink(&self) -> bool {
        ((self.external_attributes >> 16) & 0xF000) == 0xA000
    }
}

pub struct Archive {
    data: Vec<u8>,
    pub entries: Vec<Entry>,
}

fn u16_at(d: &[u8], o: usize) -> Result<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(|| ZipError("truncated".into()))
}

fn u32_at(d: &[u8], o: usize) -> Result<u32> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| ZipError("truncated".into()))
}

/// Validate a member name from an archive. Returns it unchanged if safe.
pub fn check_member_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return zerr("empty member name");
    }
    if name.starts_with('/') || name.contains('\\') || name.contains(':') || name.contains("//") {
        return zerr(format!("unsafe member name: {name}"));
    }
    for part in name.split('/') {
        if part == ".." || part == "." {
            return zerr(format!("unsafe member name: {name}"));
        }
        if part.is_empty() && !name.ends_with('/') {
            return zerr(format!("unsafe member name: {name}"));
        }
        if part.ends_with(' ') || part.ends_with('.') {
            return zerr(format!("unsafe member name: {name}"));
        }
        if part.chars().any(|c| c.is_control()) {
            return zerr(format!("control character in member name: {name}"));
        }
    }
    Ok(())
}

impl Archive {
    /// Parse a ZIP from memory and validate every central-directory entry.
    pub fn parse(data: Vec<u8>) -> Result<Archive> {
        Self::parse_with(data, true)
    }

    /// Parse without the member-name safety rules (callers apply their own,
    /// as the PowerShell scripts did before extracting).
    pub fn parse_unchecked(data: Vec<u8>) -> Result<Archive> {
        Self::parse_with(data, false)
    }

    fn parse_with(data: Vec<u8>, check_names: bool) -> Result<Archive> {
        // Locate the end-of-central-directory record, scanning backwards over
        // at most a 64 KiB comment.
        if data.len() < 22 {
            return zerr("file too small to be a ZIP");
        }
        let min = data.len().saturating_sub(22 + 0xffff);
        let mut eocd = None;
        let mut i = data.len() - 22;
        loop {
            if u32_at(&data, i)? == 0x0605_4b50 {
                eocd = Some(i);
                break;
            }
            if i == min {
                break;
            }
            i -= 1;
        }
        let eocd = eocd.ok_or_else(|| ZipError("end of central directory not found".into()))?;
        let disk = u16_at(&data, eocd + 4)?;
        let cd_disk = u16_at(&data, eocd + 6)?;
        let count_disk = u16_at(&data, eocd + 8)? as usize;
        let count = u16_at(&data, eocd + 10)? as usize;
        let cd_size = u32_at(&data, eocd + 12)? as usize;
        let cd_offset = u32_at(&data, eocd + 16)? as usize;
        if disk != 0 || cd_disk != 0 || count_disk != count {
            return zerr("multi-disk archives are not supported");
        }
        if count == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
            return zerr("ZIP64 archives are not supported");
        }
        if cd_offset.checked_add(cd_size).is_none_or(|end| end > eocd) {
            return zerr("central directory out of range");
        }

        let mut entries = Vec::with_capacity(count);
        let mut names = HashSet::new();
        let mut pos = cd_offset;
        for _ in 0..count {
            if u32_at(&data, pos)? != 0x0201_4b50 {
                return zerr("bad central directory signature");
            }
            let flags = u16_at(&data, pos + 8)?;
            let method = u16_at(&data, pos + 10)?;
            let time = u16_at(&data, pos + 12)?;
            let date = u16_at(&data, pos + 14)?;
            let crc = u32_at(&data, pos + 16)?;
            let csize = u32_at(&data, pos + 20)? as u64;
            let usize_ = u32_at(&data, pos + 24)? as u64;
            let name_len = u16_at(&data, pos + 28)? as usize;
            let extra_len = u16_at(&data, pos + 30)? as usize;
            let comment_len = u16_at(&data, pos + 32)? as usize;
            let external = u32_at(&data, pos + 38)?;
            let local = u32_at(&data, pos + 42)? as u64;
            let name_bytes = data
                .get(pos + 46..pos + 46 + name_len)
                .ok_or_else(|| ZipError("truncated name".into()))?;
            if flags & 0x0001 != 0 {
                return zerr("encrypted members are not supported");
            }
            if check_names && flags & 0x0800 == 0 && name_bytes.iter().any(|b| *b >= 0x80) {
                return zerr("non-UTF-8 member name");
            }
            let name = String::from_utf8(name_bytes.to_vec()).map_err(|_| ZipError("invalid UTF-8 name".into()))?;
            if check_names {
                check_member_name(name.trim_end_matches('/'))?;
                if !names.insert(name.to_ascii_lowercase()) {
                    return zerr(format!("duplicate member name: {name}"));
                }
            }
            if method != 0 && method != 8 {
                return zerr(format!("unsupported compression method {method} for {name}"));
            }
            if usize_ as usize > MAX_MEMBER {
                return zerr(format!("member too large: {name}"));
            }
            entries.push(Entry {
                name,
                method,
                crc,
                compressed_size: csize,
                size: usize_,
                external_attributes: external,
                modified: DosTime { date, time },
                local_header_offset: local,
            });
            pos += 46 + name_len + extra_len + comment_len;
        }
        Ok(Archive { data, entries })
    }

    pub fn find(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Read and verify (CRC-32 and size) a member's decompressed bytes.
    pub fn read(&self, entry: &Entry) -> Result<Vec<u8>> {
        if entry.is_symlink() {
            return zerr(format!("refusing symlink member: {}", entry.name));
        }
        let lh = entry.local_header_offset as usize;
        if u32_at(&self.data, lh)? != 0x0403_4b50 {
            return zerr(format!("bad local header for {}", entry.name));
        }
        let name_len = u16_at(&self.data, lh + 26)? as usize;
        let extra_len = u16_at(&self.data, lh + 28)? as usize;
        let start = lh + 30 + name_len + extra_len;
        let csize = entry.compressed_size as usize;
        let raw = self
            .data
            .get(start..start + csize)
            .ok_or_else(|| ZipError(format!("member data out of range: {}", entry.name)))?;
        let out = match entry.method {
            0 => raw.to_vec(),
            8 => inflate(raw, MAX_MEMBER).map_err(|e| ZipError(format!("{}: {e}", entry.name)))?,
            m => return zerr(format!("unsupported method {m}")),
        };
        if out.len() as u64 != entry.size {
            return zerr(format!("size mismatch for {}", entry.name));
        }
        if crc32(&out) != entry.crc {
            return zerr(format!("CRC-32 mismatch for {}", entry.name));
        }
        Ok(out)
    }
}

/// Writer with .NET `ZipArchive` (Create mode, seekable stream) layout.
pub struct Writer {
    out: Vec<u8>,
    central: Vec<u8>,
    count: usize,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

const VERSION_20: u16 = 20;
/// Version made by: specification 2.0, platform 0 (Windows / FAT).
const MADE_BY_WINDOWS_20: u16 = 20;

impl Writer {
    pub fn new() -> Self {
        Self { out: Vec::new(), central: Vec::new(), count: 0 }
    }

    fn push_u16(v: &mut Vec<u8>, x: u16) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn push_u32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    /// `ZipArchive.CreateEntry(name)` that is never opened: an empty stored entry.
    pub fn add_dir(&mut self, name: &str, modified: DosTime) -> Result<()> {
        self.add_raw(name, &[], modified, Feed::CopyTo)
    }

    /// `CreateEntryFromFile(..., Optimal)` or a written `CreateEntry` stream:
    /// deflate, except that empty data is stored (.NET writes no deflate
    /// stream for an entry that received no bytes).
    pub fn add_file(&mut self, name: &str, data: &[u8], modified: DosTime) -> Result<()> {
        self.add_fed(name, data, modified, Feed::CopyTo)
    }

    /// Like [`Writer::add_file`], for data written through a `StreamWriter`
    /// on `entry.Open()` (export-source.ps1's SOURCE-REVISION.json).
    pub fn add_text(&mut self, name: &str, text: &str, modified: DosTime) -> Result<()> {
        self.add_fed(name, text.as_bytes(), modified, Feed::StreamWriter)
    }

    fn add_fed(&mut self, name: &str, data: &[u8], modified: DosTime, feed: Feed) -> Result<()> {
        if data.len() > MAX_MEMBER {
            return zerr(format!("member too large: {name}"));
        }
        self.add_raw(name, data, modified, feed)
    }

    fn add_raw(&mut self, name: &str, data: &[u8], modified: DosTime, feed: Feed) -> Result<()> {
        if self.count >= 0xffff {
            return zerr("too many entries");
        }
        let offset = self.out.len();
        if offset > u32::MAX as usize {
            return zerr("archive too large");
        }
        let (method, payload) = if data.is_empty() { (0u16, Vec::new()) } else { (8u16, deflate_dotnet(data, feed)) };
        if payload.len() > u32::MAX as usize {
            return zerr("member too large");
        }
        let crc = if data.is_empty() { 0 } else { crc32(data) };
        let csize = payload.len() as u32;
        let size = data.len() as u32;
        let name_bytes = name.as_bytes();
        if name_bytes.len() > 0xffff {
            return zerr("member name too long");
        }
        let flags: u16 = if name.is_ascii() { 0 } else { 0x0800 };

        Self::push_u32(&mut self.out, 0x0403_4b50);
        Self::push_u16(&mut self.out, VERSION_20);
        Self::push_u16(&mut self.out, flags);
        Self::push_u16(&mut self.out, method);
        Self::push_u16(&mut self.out, modified.time);
        Self::push_u16(&mut self.out, modified.date);
        Self::push_u32(&mut self.out, crc);
        Self::push_u32(&mut self.out, csize);
        Self::push_u32(&mut self.out, size);
        Self::push_u16(&mut self.out, name_bytes.len() as u16);
        Self::push_u16(&mut self.out, 0);
        self.out.extend_from_slice(name_bytes);
        self.out.extend_from_slice(&payload);

        let c = &mut self.central;
        Self::push_u32(c, 0x0201_4b50);
        Self::push_u16(c, MADE_BY_WINDOWS_20);
        Self::push_u16(c, VERSION_20);
        Self::push_u16(c, flags);
        Self::push_u16(c, method);
        Self::push_u16(c, modified.time);
        Self::push_u16(c, modified.date);
        Self::push_u32(c, crc);
        Self::push_u32(c, csize);
        Self::push_u32(c, size);
        Self::push_u16(c, name_bytes.len() as u16);
        Self::push_u16(c, 0); // extra
        Self::push_u16(c, 0); // comment
        Self::push_u16(c, 0); // disk number start
        Self::push_u16(c, 0); // internal attributes
        Self::push_u32(c, 0); // external attributes
        Self::push_u32(c, offset as u32);
        c.extend_from_slice(name_bytes);
        self.count += 1;
        Ok(())
    }

    /// Finish and return the archive bytes.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        let cd_offset = self.out.len();
        if cd_offset + self.central.len() > u32::MAX as usize {
            return zerr("archive too large");
        }
        let cd_size = self.central.len() as u32;
        self.out.extend_from_slice(&self.central);
        Self::push_u32(&mut self.out, 0x0605_4b50);
        Self::push_u16(&mut self.out, 0);
        Self::push_u16(&mut self.out, 0);
        Self::push_u16(&mut self.out, self.count as u16);
        Self::push_u16(&mut self.out, self.count as u16);
        Self::push_u32(&mut self.out, cd_size);
        Self::push_u32(&mut self.out, cd_offset as u32);
        Self::push_u16(&mut self.out, 0);
        Ok(self.out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: DosTime = DosTime { date: 0x5b8f, time: 0x6a21 };

    #[test]
    fn roundtrip() {
        let mut w = Writer::new();
        w.add_dir("BepInEx/", T).unwrap();
        w.add_file("BepInEx/core/a.txt", &b"alpha ".repeat(100), T).unwrap();
        w.add_file("LICENSES", b"", T).unwrap();
        let bytes = w.finish().unwrap();
        let a = Archive::parse(bytes).unwrap();
        assert_eq!(a.entries.len(), 3);
        let e = a.find("BepInEx/core/a.txt").unwrap();
        assert_eq!(e.method, 8);
        assert_eq!(e.modified, T);
        assert_eq!(a.read(e).unwrap(), b"alpha ".repeat(100));
        assert!(a.find("BepInEx/").unwrap().is_dir());
        assert_eq!(a.find("BepInEx/").unwrap().method, 0);
        let empty = a.find("LICENSES").unwrap();
        assert_eq!((empty.method, empty.crc, empty.compressed_size), (0, 0, 0));
        assert_eq!(a.read(empty).unwrap(), b"");
    }

    #[test]
    fn header_fields_match_dotnet_layout() {
        let mut w = Writer::new();
        w.add_file("é.txt", b"x", T).unwrap();
        let bytes = w.finish().unwrap();
        // Local header: version 20, UTF-8 flag for the non-ASCII name, deflate.
        assert_eq!(&bytes[4..10], &[20, 0, 0x00, 0x08, 8, 0]);
        let cd = bytes.windows(4).position(|w| w == [0x50, 0x4b, 1, 2]).unwrap();
        // Made by 2.0 / Windows, needed 2.0, flags, method.
        assert_eq!(&bytes[cd + 4..cd + 12], &[20, 0, 20, 0, 0x00, 0x08, 8, 0]);
        // External attributes are zero.
        assert_eq!(&bytes[cd + 38..cd + 42], &[0, 0, 0, 0]);
        // EOCD without comment ends the file.
        assert_eq!(&bytes[bytes.len() - 2..], &[0, 0]);
    }

    #[test]
    fn dos_time_rules() {
        assert_eq!(DosTime::from_parts(1979, 12, 31, 23, 59, 59), DosTime::MIN);
        let t = DosTime::from_parts(2026, 12, 16, 2, 20, 59);
        assert_eq!(t.parts(), Some((2026, 12, 16, 2, 20, 58)));
        assert_eq!(DosTime { date: 0, time: 0 }.parts(), None);
    }

    #[test]
    fn reads_deflate_member_produced_by_zip_tool() {
        // Raw DEFLATE produced by zlib (level 9), wrapped in a hand-built ZIP.
        let payload: Vec<u8> = b"carx xtask deflate test ".repeat(20).into_iter().chain(0u8..64).collect();
        let deflated = hex_to_bytes("4b4e2caa50a828492cce5648494dcb492c495528492d2e51481e151f16e20c8c4ccc2cac6cec1c9c5cdc3cbc7cfc028242c222a262e2129252d232b272f20a8a4aca2aaa6aea1a9a5ada3aba7afa068646c626a666e6169656d636b676f600");
        let name = b"x.txt";
        let mut zipb = Vec::new();
        let crc = crc32(&payload);
        zipb.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        zipb.extend_from_slice(&20u16.to_le_bytes());
        zipb.extend_from_slice(&0u16.to_le_bytes());
        zipb.extend_from_slice(&8u16.to_le_bytes());
        zipb.extend_from_slice(&[0, 0, 0, 0]);
        zipb.extend_from_slice(&crc.to_le_bytes());
        zipb.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        zipb.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zipb.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zipb.extend_from_slice(&0u16.to_le_bytes());
        zipb.extend_from_slice(name);
        zipb.extend_from_slice(&deflated);
        let cd_off = zipb.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&[20, 3, 20, 0]);
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&8u16.to_le_bytes());
        cd.extend_from_slice(&[0, 0, 0, 0]);
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0; 8]);
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(name);
        zipb.extend_from_slice(&cd);
        zipb.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        zipb.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
        zipb.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        zipb.extend_from_slice(&cd_off.to_le_bytes());
        zipb.extend_from_slice(&0u16.to_le_bytes());
        let a = Archive::parse(zipb).unwrap();
        assert_eq!(a.read(&a.entries[0]).unwrap(), payload);
    }

    #[test]
    fn rejects_traversal_and_absolute_names() {
        for bad in ["../x", "a/../b", "/abs", "a\\b", "C:x", "a//b", "a/./b", "trail "] {
            assert!(check_member_name(bad).is_err(), "{bad} should be rejected");
        }
        assert!(check_member_name("BepInEx/core/x.dll").is_ok());
    }

    #[test]
    fn detects_crc_corruption() {
        let mut w = Writer::new();
        w.add_file("f", &b"data".repeat(50), T).unwrap();
        let mut bytes = w.finish().unwrap();
        let off = 30 + 1;
        bytes[off] ^= 0x01;
        let a = Archive::parse(bytes).unwrap();
        assert!(a.read(&a.entries[0]).is_err());
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
