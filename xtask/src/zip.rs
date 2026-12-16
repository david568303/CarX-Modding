//! Minimal ZIP reader (stored + deflate members) and writer (stored members).
//! Standard library only. The reader enforces the path and size rules the
//! PowerShell packager relied on: no absolute, traversing or backslash names,
//! no duplicates, no symlinks, and bounded decompressed size.

use crate::crc32::crc32;
use crate::inflate::inflate;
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

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub method: u16,
    pub crc: u32,
    pub compressed_size: u64,
    pub size: u64,
    pub external_attributes: u32,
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
            if flags & 0x0800 == 0 && name_bytes.iter().any(|b| *b >= 0x80) {
                return zerr("non-UTF-8 member name");
            }
            let name = String::from_utf8(name_bytes.to_vec()).map_err(|_| ZipError("invalid UTF-8 name".into()))?;
            check_member_name(name.trim_end_matches('/'))?;
            if !names.insert(name.to_ascii_lowercase()) {
                return zerr(format!("duplicate member name: {name}"));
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

/// Writer that produces stored (uncompressed) members, which keeps output
/// deterministic and free of any compressor dependency.
pub struct Writer {
    out: Vec<u8>,
    central: Vec<u8>,
    count: u16,
    names: HashSet<String>,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer {
    pub fn new() -> Self {
        Self { out: Vec::new(), central: Vec::new(), count: 0, names: HashSet::new() }
    }

    fn push_u16(v: &mut Vec<u8>, x: u16) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn push_u32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    /// Add a directory entry (name must end with '/').
    pub fn add_dir(&mut self, name: &str) -> Result<()> {
        if !name.ends_with('/') {
            return zerr("directory names must end with '/'");
        }
        self.add_raw(name, &[], true)
    }

    /// Add a file member with stored data. Names are validated.
    pub fn add_file(&mut self, name: &str, data: &[u8]) -> Result<()> {
        check_member_name(name)?;
        if data.len() > MAX_MEMBER {
            return zerr(format!("member too large: {name}"));
        }
        self.add_raw(name, data, false)
    }

    fn add_raw(&mut self, name: &str, data: &[u8], dir: bool) -> Result<()> {
        if !self.names.insert(name.to_ascii_lowercase()) {
            return zerr(format!("duplicate member name: {name}"));
        }
        if self.count == u16::MAX {
            return zerr("too many entries");
        }
        let offset = self.out.len();
        if offset > u32::MAX as usize {
            return zerr("archive too large");
        }
        let crc = crc32(data);
        let size = data.len() as u32;
        let name_bytes = name.as_bytes();
        // Local file header. Version 2.0, UTF-8 flag, stored, fixed DOS time.
        Self::push_u32(&mut self.out, 0x0403_4b50);
        Self::push_u16(&mut self.out, 20);
        Self::push_u16(&mut self.out, 0x0800);
        Self::push_u16(&mut self.out, 0);
        Self::push_u16(&mut self.out, DOS_TIME);
        Self::push_u16(&mut self.out, DOS_DATE);
        Self::push_u32(&mut self.out, crc);
        Self::push_u32(&mut self.out, size);
        Self::push_u32(&mut self.out, size);
        Self::push_u16(&mut self.out, name_bytes.len() as u16);
        Self::push_u16(&mut self.out, 0);
        self.out.extend_from_slice(name_bytes);
        self.out.extend_from_slice(data);

        // Central directory header.
        let ext_attr: u32 = if dir { (0o40755u32 << 16) | 0x10 } else { 0o100644u32 << 16 };
        let c = &mut self.central;
        Self::push_u32(c, 0x0201_4b50);
        Self::push_u16(c, 0x031e); // made by Unix, version 3.0
        Self::push_u16(c, 20);
        Self::push_u16(c, 0x0800);
        Self::push_u16(c, 0);
        Self::push_u16(c, DOS_TIME);
        Self::push_u16(c, DOS_DATE);
        Self::push_u32(c, crc);
        Self::push_u32(c, size);
        Self::push_u32(c, size);
        Self::push_u16(c, name_bytes.len() as u16);
        Self::push_u16(c, 0);
        Self::push_u16(c, 0);
        Self::push_u16(c, 0);
        Self::push_u16(c, 0);
        Self::push_u32(c, ext_attr);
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
        Self::push_u16(&mut self.out, self.count);
        Self::push_u16(&mut self.out, self.count);
        Self::push_u32(&mut self.out, cd_size);
        Self::push_u32(&mut self.out, cd_offset as u32);
        Self::push_u16(&mut self.out, 0);
        Ok(self.out)
    }
}

/// Fixed timestamp (1980-01-01 00:00:00) so archives are reproducible.
const DOS_DATE: u16 = (1 << 5) | 1;
const DOS_TIME: u16 = 0;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut w = Writer::new();
        w.add_dir("BepInEx/").unwrap();
        w.add_file("BepInEx/core/a.txt", b"alpha").unwrap();
        w.add_file("LICENSES", b"").unwrap();
        let bytes = w.finish().unwrap();
        let a = Archive::parse(bytes).unwrap();
        assert_eq!(a.entries.len(), 3);
        let e = a.find("BepInEx/core/a.txt").unwrap();
        assert_eq!(a.read(e).unwrap(), b"alpha");
        assert!(a.find("BepInEx/").unwrap().is_dir());
        assert_eq!(a.read(a.find("LICENSES").unwrap()).unwrap(), b"");
    }

    #[test]
    fn reads_deflate_member_produced_by_zip_tool() {
        // Raw DEFLATE produced by zlib (level 9) for the same payload as
        // inflate.rs's dynamic-block test, wrapped in a hand-built ZIP.
        let payload: Vec<u8> = b"carx xtask deflate test ".repeat(20).into_iter().chain(0u8..64).collect();
        let deflated = hex_to_bytes("4b4e2caa50a828492cce5648494dcb492c495528492d2e51481e151f16e20c8c4ccc2cac6cec1c9c5cdc3cbc7cfc028242c222a262e2129252d232b272f20a8a4aca2aaa6aea1a9a5ada3aba7afa068646c626a666e6169656d636b676f600");
        let name = b"x.txt";
        let mut zipb = Vec::new();
        let crc = crc32(&payload);
        zipb.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        zipb.extend_from_slice(&20u16.to_le_bytes());
        zipb.extend_from_slice(&0u16.to_le_bytes());
        zipb.extend_from_slice(&8u16.to_le_bytes()); // method: deflate
        zipb.extend_from_slice(&[0, 0, 0, 0]); // mod time, mod date
        zipb.extend_from_slice(&crc.to_le_bytes());
        zipb.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        zipb.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zipb.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zipb.extend_from_slice(&0u16.to_le_bytes()); // extra length
        zipb.extend_from_slice(name);
        zipb.extend_from_slice(&deflated);
        let cd_off = zipb.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&[20, 3, 20, 0]); // made by / needed version
        cd.extend_from_slice(&0u16.to_le_bytes()); // flags
        cd.extend_from_slice(&8u16.to_le_bytes()); // method: deflate
        cd.extend_from_slice(&[0, 0, 0, 0]);
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
        // extra len, comment len, disk start, internal attrs (8 bytes),
        // external attrs (4 bytes), local header offset (4 bytes) = 16 bytes.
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
    fn writer_rejects_duplicates_case_insensitively() {
        let mut w = Writer::new();
        w.add_file("A.txt", b"1").unwrap();
        assert!(w.add_file("a.TXT", b"2").is_err());
    }

    #[test]
    fn detects_crc_corruption() {
        let mut w = Writer::new();
        w.add_file("f", b"data").unwrap();
        let mut bytes = w.finish().unwrap();
        let off = 30 + 1; // data starts after 30-byte header + 1-byte name
        bytes[off] ^= 0xff;
        let a = Archive::parse(bytes).unwrap();
        assert!(a.read(&a.entries[0]).is_err());
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
}
