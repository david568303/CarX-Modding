//! The managed-assembly check from `UnityBaseLibraries.Validate`:
//!
//! ```csharp
//! using var pe = new PEReader(assembly);
//! if (!pe.HasMetadata || pe.PEHeaders.CorHeader == null) throw InvalidData("... is not a managed assembly.");
//! var metadata = pe.GetMetadataReader();
//! if (!metadata.IsAssembly || string.IsNullOrEmpty(metadata.GetString(metadata.GetAssemblyDefinition().Name)))
//!     throw InvalidData("... has no valid assembly definition.");
//! ```
//!
//! Reproduces the `System.Reflection.Metadata` (.NET 8) rules and messages
//! those calls apply:
//!
//! * `PEHeaders` through `PEBinaryReader`: fixed-size reads past the end are
//!   "Image is too small.", `Seek` and `ReadBytes` past the end are "Image is
//!   either too small or contains an invalid byte offset or count."; the
//!   DOS/COFF/optional headers, section table, CLI header and
//!   `CalculateMetadataLocation`.
//! * The `MetadataReader` constructor: metadata root, stream headers (no name
//!   length limit, `TryAlign(4)` and at least one byte left),
//!   `InitializeStreamReaders` (only the streams it knows, `#US` reporting the
//!   Blob message, `GetMemoryBlockAt` bounds as "Read out of bounds."), the
//!   `#~`/`#-` table header (unknown tables, illegal tables in a compressed
//!   stream, row counts), each table's block in turn, and a Module table with
//!   at least one row.
//! * `IsAssembly`, the Assembly row's name reference (`PeekHeapReference`) and
//!   `GetString` over the `#Strings` heap with its trailing padding trimmed.
//!
//! Not modelled: Windows Runtime metadata projections (a version string with
//! `WindowsRuntime`), the standalone `#Pdb` stream's contents beyond its
//! bounds, and the `MetadataTableNotSorted` check for tables whose header
//! does not declare them sorted (compilers always declare them). Pure, no
//! `unsafe`.

/// Why the bytes were rejected. `BadImage` is a `BadImageFormatException`
/// with its message and `Overflow` the `OverflowException` a negative stream
/// count causes (`new StreamHeader[count]`), which `Validate`'s callers do
/// not catch. `NotManaged` and `NoAssembly` are the two
/// `InvalidDataException`s `Validate` throws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClrError {
    BadImage(String),
    Overflow,
    NotManaged,
    NoAssembly,
}

type R<T> = Result<T, ClrError>;

fn bad<T>(msg: impl Into<String>) -> R<T> {
    Err(ClrError::BadImage(msg.into()))
}

const IMAGE_TOO_SMALL: &str = "Image is too small.";
const IMAGE_TOO_SMALL_OR_INVALID: &str = "Image is either too small or contains an invalid byte offset or count.";
const OUT_OF_BOUNDS: &str = "Read out of bounds.";

/// `PEBinaryReader` over the whole file.
struct PeReader<'a> {
    d: &'a [u8],
    pos: u64,
}

impl<'a> PeReader<'a> {
    /// `CheckBounds(uint count)`: the fixed-size reads.
    fn fixed(&mut self, n: u64) -> R<&'a [u8]> {
        if self.pos + n > self.d.len() as u64 {
            return bad(IMAGE_TOO_SMALL);
        }
        let s = &self.d[self.pos as usize..(self.pos + n) as usize];
        self.pos += n;
        Ok(s)
    }
    /// `ReadBytes(count)`: `CheckBounds(position, count)`.
    fn bytes(&mut self, n: i32) -> R<&'a [u8]> {
        if self.pos + u64::from(n as u32) > self.d.len() as u64 {
            return bad(IMAGE_TOO_SMALL_OR_INVALID);
        }
        let s = &self.d[self.pos as usize..self.pos as usize + n as usize];
        self.pos += n as u64;
        Ok(s)
    }
    /// `Seek(offset)`: `CheckBounds(0, offset)`.
    fn seek(&mut self, offset: i32) -> R<()> {
        if u64::from(offset as u32) > self.d.len() as u64 {
            return bad(IMAGE_TOO_SMALL_OR_INVALID);
        }
        self.pos = u64::from(offset as u32);
        Ok(())
    }
    fn u16(&mut self) -> R<u16> {
        let b = self.fixed(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> R<u32> {
        let b = self.fixed(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
}

#[derive(Clone, Copy)]
struct Section {
    virtual_size: i32,
    virtual_address: i32,
    size_of_raw_data: i32,
    pointer_to_raw_data: i32,
}

/// Returns the assembly's simple name when `bytes` passes every check.
pub fn validate_managed_assembly(bytes: &[u8]) -> Result<String, ClrError> {
    let Some((start, size)) = metadata_block(bytes)? else {
        return Err(ClrError::NotManaged);
    };
    let block = &bytes[start..start + size];
    let tables = MetadataTables::read(block)?;
    // `MetadataReader.IsAssembly`: the Assembly table has rows; the
    // definition is row 1.
    if tables.rows[ASSEMBLY] == 0 {
        return Err(ClrError::NoAssembly);
    }
    let name = tables.assembly_name(block)?;
    if name.is_empty() {
        return Err(ClrError::NoAssembly);
    }
    Ok(name)
}

/// How `Assembly.LoadFrom` (the CoreCLR loader, not System.Reflection.Metadata)
/// rejects a file, approximated from the same checks: a PE problem or a
/// missing CLI header is "Bad IL format", a metadata root with an unsupported
/// version is `CLDB_E_FILE_OLDVER`, any other metadata problem
/// `CLDB_E_FILE_CORRUPT`. CoreCLR's own PE and metadata validation is
/// stricter in places this does not model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadFromError {
    BadIlFormat,
    OldVersion,
    Corrupt,
}

impl LoadFromError {
    /// The `BadImageFormatException` message for the file at `path`.
    pub fn message(self, path: &str) -> String {
        match self {
            LoadFromError::BadIlFormat => format!("Bad IL format. The format of the file '{path}' is invalid."),
            LoadFromError::OldVersion => "Old version error. (0x80131107)".to_string(),
            LoadFromError::Corrupt => "File is corrupt. (0x8013110E)".to_string(),
        }
    }
}

/// `Assembly.LoadFrom` acceptance of `bytes` (see [`LoadFromError`]).
pub fn load_from_check(bytes: &[u8]) -> Result<(), LoadFromError> {
    let (start, size) = match metadata_block(bytes) {
        Ok(Some(span)) => span,
        _ => return Err(LoadFromError::BadIlFormat),
    };
    // CoreCLR maps the image: every section's raw data must be in the file.
    if !sections_in_file(bytes) {
        return Err(LoadFromError::BadIlFormat);
    }
    let block = &bytes[start..start + size];
    if block.len() >= 8 && block[..4] == 0x424A_5342u32.to_le_bytes() {
        let major = u16::from_le_bytes([block[4], block[5]]);
        let minor = u16::from_le_bytes([block[6], block[7]]);
        if (major, minor) != (1, 1) && (major, minor) != (0, 19) {
            return Err(LoadFromError::OldVersion);
        }
    }
    // The table stream's schema version (`CMiniMdSchema`): 2.0, or 1.x.
    let mut in_tables = false;
    let result = MetadataTables::read_phased(block, &mut in_tables);
    if !in_tables {
        // The metadata root and stream headers are part of CoreCLR's image check.
        return Err(LoadFromError::BadIlFormat);
    }
    match result {
        Ok(t) => {
            let (major, minor) = (block[t.header_start + 4], block[t.header_start + 5]);
            if !matches!((major, minor), (2, 0) | (1, 0) | (1, 1)) {
                return Err(LoadFromError::OldVersion);
            }
            if t.rows[ASSEMBLY] > 0 { Ok(()) } else { Err(LoadFromError::Corrupt) }
        }
        Err(_) => Err(LoadFromError::Corrupt),
    }
}

/// Whether every section's raw data lies inside the file (`bytes` has
/// already passed `metadata_block`).
fn sections_in_file(bytes: &[u8]) -> bool {
    let lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let count = usize::from(u16::from_le_bytes([bytes[lfanew + 6], bytes[lfanew + 7]]));
    let optional = usize::from(u16::from_le_bytes([bytes[lfanew + 20], bytes[lfanew + 21]]));
    let first = lfanew + 24 + optional;
    (0..count).all(|i| {
        let at = first + i * 40;
        let Some(h) = bytes.get(at..at + 40) else { return false };
        let raw = u64::from(u32::from_le_bytes([h[16], h[17], h[18], h[19]]));
        let pointer = u64::from(u32::from_le_bytes([h[20], h[21], h[22], h[23]]));
        raw == 0 || pointer + raw <= bytes.len() as u64
    })
}

/// `AssemblyName.FullName` of the assembly definition:
/// `Name, Version=a.b.c.d, Culture=neutral|xx, PublicKeyToken=null|hex`.
pub fn assembly_display_name(bytes: &[u8]) -> Option<String> {
    let (start, size) = metadata_block(bytes).ok()??;
    let block = &bytes[start..start + size];
    let t = MetadataTables::read(block).ok()?;
    if t.rows[ASSEMBLY] == 0 {
        return None;
    }
    let mut offset = t.tables_start;
    for table in 0..ASSEMBLY {
        offset += t.rows[table] as usize * t.row_size(table);
    }
    let row = block.get(offset..offset + t.row_size(ASSEMBLY))?;
    let u16_at = |o: usize| u16::from_le_bytes([row[o], row[o + 1]]);
    let index = |o: usize, w: usize| if w == 4 { u32::from_le_bytes([row[o], row[o + 1], row[o + 2], row[o + 3]]) as usize } else { usize::from(u16_at(o)) };
    let version = [u16_at(4), u16_at(6), u16_at(8), u16_at(10)];
    let blob = index(16, t.blob_idx);
    let name = t.string_at(block, index(16 + t.blob_idx, t.string_idx))?;
    let culture = t.string_at(block, index(16 + t.blob_idx + t.string_idx, t.string_idx))?;
    let key = t.blob_at(block, blob).unwrap_or_default();
    let token = if key.is_empty() {
        "null".to_string()
    } else {
        let digest = sha1(&key);
        digest[12..].iter().rev().map(|b| format!("{b:02x}")).collect()
    };
    let culture = if culture.is_empty() { "neutral".to_string() } else { culture };
    Some(format!(
        "{name}, Version={}.{}.{}.{}, Culture={culture}, PublicKeyToken={token}",
        version[0], version[1], version[2], version[3]
    ))
}

/// A parsed metadata block with row access, for the entry-point lookups.
struct MetaView<'a> {
    block: &'a [u8],
    t: MetadataTables,
}

impl<'a> MetaView<'a> {
    fn open(bytes: &'a [u8]) -> Option<MetaView<'a>> {
        let (start, size) = metadata_block(bytes).ok()??;
        let block = &bytes[start..start + size];
        let t = MetadataTables::read(block).ok()?;
        Some(MetaView { block, t })
    }

    /// File offset of row `row` (1-based) of `table`, and the row's bytes.
    fn row(&self, table: usize, row: usize) -> Option<&'a [u8]> {
        if row == 0 || row > self.t.rows[table] as usize {
            return None;
        }
        let size = self.t.row_size(table);
        let at = self.t.tables_start
            + (0..table).map(|i| self.t.rows[i] as usize * self.t.row_size(i)).sum::<usize>()
            + (row - 1) * size;
        self.block.get(at..at + size)
    }

    fn index(row: &[u8], at: usize, width: usize) -> Option<usize> {
        let b = row.get(at..at + width)?;
        Some(if width == 4 { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize } else { usize::from(u16::from_le_bytes([b[0], b[1]])) })
    }

    fn string(&self, row: &[u8], at: usize) -> Option<String> {
        self.t.string_at(self.block, Self::index(row, at, self.t.string_idx)?)
    }

    /// Rows of `NestedClass` naming `type_row` as the nested type.
    fn is_nested(&self, type_row: usize) -> Option<bool> {
        let w = self.t.reference_size(0x29, TYPE_DEF);
        for r in 1..=self.t.rows[0x29] as usize {
            if Self::index(self.row(0x29, r)?, 0, w)? == type_row {
                return Some(true);
            }
        }
        Some(false)
    }

    /// The 1-based TypeDef row of the top-level type `namespace.name`.
    fn find_type(&self, namespace: &str, name: &str) -> Option<Option<usize>> {
        let s = self.t.string_idx;
        for r in 1..=self.t.rows[TYPE_DEF] as usize {
            let row = self.row(TYPE_DEF, r)?;
            if self.string(row, 4)? == name && self.string(row, 4 + s)? == namespace && !self.is_nested(r)? {
                return Some(Some(r));
            }
        }
        Some(None)
    }

    /// The MethodDef rows a TypeDef owns (its `MethodList` run, through
    /// `MethodPtr` when present).
    fn methods_of(&self, type_row: usize) -> Option<Vec<usize>> {
        let s = self.t.string_idx;
        let list_at = 4 + 2 * s + self.t.col_size(TYPE_DEF, TYPE_DEF_OR_REF) + self.t.col_size(TYPE_DEF, Col::List(0x03, FIELD));
        let list_w = self.t.col_size(TYPE_DEF, Col::List(0x05, METHOD_DEF));
        let first = Self::index(self.row(TYPE_DEF, type_row)?, list_at, list_w)?;
        let ptr_rows = self.t.rows[0x05] as usize;
        let limit = if ptr_rows > 0 { ptr_rows } else { self.t.rows[METHOD_DEF] as usize } + 1;
        let end = match self.row(TYPE_DEF, type_row + 1) {
            Some(next) => Self::index(next, list_at, list_w)?,
            None => limit,
        };
        let mut out = Vec::new();
        for i in first..end.min(limit) {
            if ptr_rows > 0 {
                out.push(Self::index(self.row(0x05, i)?, 0, self.t.reference_size(0x05, METHOD_DEF))?);
            } else {
                out.push(i);
            }
        }
        Some(out)
    }

    /// The generic parameter names of MethodDef `method`, by number.
    fn method_generic_names(&self, method: usize) -> Option<Vec<String>> {
        let owner_w = self.t.col_size(0x2A, Col::Coded(1, &[TYPE_DEF, METHOD_DEF]));
        let mut names = Vec::new();
        for r in 1..=self.t.rows[0x2A] as usize {
            let row = self.row(0x2A, r)?;
            let owner = Self::index(row, 4, owner_w)?;
            if owner & 1 == 1 && owner >> 1 == method {
                names.push((u16::from_le_bytes([row[0], row[1]]), self.string(row, 4 + owner_w)?));
            }
        }
        names.sort_by_key(|n| n.0);
        Some(names.into_iter().map(|n| n.1).collect())
    }

    /// `FormatTypeName` of a TypeDefOrRef coded token: the simple name for a
    /// nested type, otherwise `Namespace.Name`.
    fn type_name(&self, coded: usize) -> Option<String> {
        let (table, row) = match coded & 3 {
            0 => (TYPE_DEF, coded >> 2),
            1 => (TYPE_REF, coded >> 2),
            _ => return Some("?".into()),
        };
        let r = self.row(table, row)?;
        let s = self.t.string_idx;
        let (name_at, nested) = if table == TYPE_DEF {
            (4, self.is_nested(row)?)
        } else {
            let scope_w = self.t.col_size(TYPE_REF, RESOLUTION_SCOPE);
            (scope_w, Self::index(r, 0, scope_w)? & 3 == 3)
        };
        let name = self.string(r, name_at)?;
        let namespace = self.string(r, name_at + s)?;
        Some(if nested || namespace.is_empty() { name } else { format!("{namespace}.{name}") })
    }
}

/// Compressed unsigned integer (ECMA-335 II.23.2).
fn compressed(sig: &[u8], at: &mut usize) -> Option<usize> {
    let b0 = *sig.get(*at)?;
    let (v, n) = if b0 & 0x80 == 0 {
        (usize::from(b0), 1)
    } else if b0 & 0xC0 == 0x80 {
        ((usize::from(b0 & 0x3F) << 8) | usize::from(*sig.get(*at + 1)?), 2)
    } else {
        let b = sig.get(*at..*at + 4)?;
        ((usize::from(b[0] & 0x1F) << 24) | (usize::from(b[1]) << 16) | (usize::from(b[2]) << 8) | usize::from(b[3]), 4)
    };
    *at += n;
    Some(v)
}

/// A static, parameterless method named like the entry point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryMethod {
    /// A generic method definition (`Start<T>()`).
    pub generic: bool,
    /// `vararg` calling convention (`Start(__arglist)`).
    pub vararg: bool,
    /// Returns in a register (or nothing), so a native `void()` call is safe:
    /// `void`, primitives, pointers and references. A value-type or typed
    /// reference return needs a return buffer.
    pub register_return: bool,
    /// `MethodInfo.ToString()`, as `AmbiguousMatchException` quotes it.
    pub display: String,
}

/// The methods `Type.GetMethod(method, Public | NonPublic | Static, null,
/// Type.EmptyTypes, null)` chooses from on the top-level type
/// `namespace.type_name`: those declared on the type itself (no
/// `FlattenHierarchy`), static, named exactly `method`, with no parameters,
/// generic definitions and `vararg` included, in declaration order. `None`
/// when the metadata or the type cannot be read.
pub fn static_parameterless_methods(bytes: &[u8], namespace: &str, type_name: &str, method: &str) -> Option<Vec<EntryMethod>> {
    let v = MetaView::open(bytes)?;
    let type_row = v.find_type(namespace, type_name)??;
    let s = v.t.string_idx;
    let mut out = Vec::new();
    for m in v.methods_of(type_row)? {
        let row = v.row(METHOD_DEF, m)?;
        let flags = u16::from_le_bytes([row[6], row[7]]);
        if flags & 0x0010 == 0 || v.string(row, 8)? != method {
            continue;
        }
        let sig = v.t.blob_at(v.block, MetaView::index(row, 8 + s, v.t.blob_idx)?)?;
        let mut at = 0;
        let conv = *sig.first()?;
        at += 1;
        let generic = conv & 0x10 != 0;
        if generic {
            compressed(&sig, &mut at)?;
        }
        if compressed(&sig, &mut at)? != 0 {
            continue;
        }
        // Return type, after any custom modifiers.
        while matches!(sig.get(at), Some(0x1F | 0x20)) {
            at += 1;
            compressed(&sig, &mut at)?;
        }
        let element = *sig.get(at)?;
        let register_return = match element {
            0x01..=0x0E | 0x0F | 0x10 | 0x12 | 0x14 | 0x18 | 0x19 | 0x1B | 0x1C | 0x1D => true,
            0x15 => sig.get(at + 1) == Some(&0x12),
            _ => false,
        };
        let generic_names = if generic { v.method_generic_names(m)? } else { Vec::new() };
        let ret = format_return(&v, &sig, at, &generic_names).unwrap_or_else(|| "?".into());
        let mut display = format!("{ret} {method}");
        if generic {
            display.push_str(&format!("[{}]", generic_names.join(",")));
        }
        display.push_str(if conv & 0x0F == 5 { "(...)" } else { "()" });
        out.push(EntryMethod { generic, vararg: conv & 0x0F == 5, register_return, display });
    }
    Some(out)
}

/// `Type.FormatTypeName()` of the type at `sig[at]`: primitives, `void`
/// and nested types by `Name`, others by their full name.
fn format_return(v: &MetaView<'_>, sig: &[u8], mut at: usize, generics: &[String]) -> Option<String> {
    let element = *sig.get(at)?;
    at += 1;
    Some(match element {
        0x01 => "Void".into(),
        0x02 => "Boolean".into(),
        0x03 => "Char".into(),
        0x04 => "SByte".into(),
        0x05 => "Byte".into(),
        0x06 => "Int16".into(),
        0x07 => "UInt16".into(),
        0x08 => "Int32".into(),
        0x09 => "UInt32".into(),
        0x0A => "Int64".into(),
        0x0B => "UInt64".into(),
        0x0C => "Single".into(),
        0x0D => "Double".into(),
        0x0E => "System.String".into(),
        0x16 => "TypedReference".into(),
        0x18 => "IntPtr".into(),
        0x19 => "UIntPtr".into(),
        0x1C => "System.Object".into(),
        0x0F => format!("{}*", format_return(v, sig, at, generics)?),
        0x10 => format!("{}&", format_return(v, sig, at, generics)?),
        0x1D => format!("{}[]", format_return(v, sig, at, generics)?),
        0x11 | 0x12 => v.type_name(compressed(sig, &mut at)?)?,
        0x1E => generics.get(compressed(sig, &mut at)?)?.clone(),
        _ => return None,
    })
}

/// Whether the assembly defines the top-level type `namespace.name`
/// (`Assembly.GetType` without nested types), or `None` when the metadata
/// cannot be read.
pub fn defines_type(bytes: &[u8], namespace: &str, name: &str) -> Option<bool> {
    Some(MetaView::open(bytes)?.find_type(namespace, name)?.is_some())
}

/// SHA-1 (FIPS 180-4), for the public key token.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// `PEHeaders`, `HasMetadata` and `CorHeader`: the metadata block's file
/// offset and size, or `None` when there is no metadata or no CLI header.
fn metadata_block(bytes: &[u8]) -> R<Option<(usize, usize)>> {
    let mut r = PeReader { d: bytes, pos: 0 };
    let image = bytes.len() as i64;
    // SkipDosHeader.
    let dos = r.u16()?;
    let coff_only = if dos != 0x5A4D {
        if dos != 0 || r.u16()? != 0xFFFF {
            r.seek(0)?;
            true
        } else {
            return bad("Unknown file format.");
        }
    } else {
        false
    };
    if !coff_only {
        r.seek(0x3C)?;
        let nt = r.u32()? as i32;
        r.seek(nt)?;
        if r.u32()? != 0x0000_4550 {
            return bad("Invalid PE signature.");
        }
    }
    // CoffHeader.
    let _machine = r.u16()?;
    let number_of_sections = r.u16()? as i16;
    r.fixed(12)?; // TimeDateStamp, PointerToSymbolTable, NumberOfSymbols
    let _size_of_optional_header = r.u16()?;
    let _characteristics = r.u16()?;
    // PEHeader: read field by field, as its constructor does (fixed layout,
    // all 16 directories, independent of SizeOfOptionalHeader).
    let mut dirs = [(0i32, 0i32); 16];
    if !coff_only {
        let magic = r.u16()?;
        let pe32_plus = match magic {
            0x10B => false,
            0x20B => true,
            _ => return bad("Unknown PE Magic value."),
        };
        r.fixed(2 + 4 * 5)?; // linker versions, code/data sizes, entry point, BaseOfCode
        if !pe32_plus {
            r.fixed(4)?; // BaseOfData
        }
        r.fixed(if pe32_plus { 8 } else { 4 })?; // ImageBase
        r.fixed(4 * 2 + 2 * 6 + 4 * 4 + 2 * 2)?; // alignments .. DllCharacteristics
        r.fixed(if pe32_plus { 32 } else { 16 })?; // stack/heap reserve/commit
        r.fixed(4)?; // LoaderFlags
        let _rva_count = r.u32()?;
        for d in dirs.iter_mut() {
            *d = (r.u32()? as i32, r.u32()? as i32);
        }
    }
    // ReadSectionHeaders.
    if number_of_sections < 0 {
        return bad("Invalid number of sections declared in PE header.");
    }
    let mut sections = Vec::with_capacity(number_of_sections as usize);
    let mut cormeta = None;
    for _ in 0..number_of_sections {
        let name = r.bytes(8)?;
        let virtual_size = r.u32()? as i32;
        let virtual_address = r.u32()? as i32;
        let size_of_raw_data = r.u32()? as i32;
        let pointer_to_raw_data = r.u32()? as i32;
        r.fixed(4 + 4 + 2 + 2 + 4)?;
        let name_end = name.iter().position(|&b| b == 0).unwrap_or(8);
        if cormeta.is_none() && &name[..name_end] == b".cormeta" {
            cormeta = Some(sections.len());
        }
        sections.push(Section { virtual_size, virtual_address, size_of_raw_data, pointer_to_raw_data });
    }

    // CalculateMetadataLocation; a COFF object never has a CorHeader.
    let span = |start: i32, size: i32| -> R<()> {
        if start < 0 || i64::from(start) >= image || size <= 0 || i64::from(start) > image - i64::from(size) {
            return bad("Invalid metadata section span.");
        }
        Ok(())
    };
    if coff_only {
        if let Some(i) = cormeta {
            span(sections[i].pointer_to_raw_data, sections[i].size_of_raw_data)?;
        }
        return Ok(None);
    }
    // TryCalculateCorHeaderOffset, then the CorHeader.
    let (cor_rva, cor_size) = dirs[14];
    let Some(cor_offset) = directory_offset(&sections, cor_rva, cor_size)? else {
        return Ok(None);
    };
    if cor_size < 72 {
        return bad("Invalid COR header size.");
    }
    r.seek(cor_offset)?;
    r.fixed(8)?; // cb, major, minor
    let md_rva = r.u32()? as i32;
    let md_size = r.u32()? as i32;
    r.fixed(72 - 16)?;
    let Some(start) = directory_offset(&sections, md_rva, md_size)? else {
        return bad("Missing data directory.");
    };
    span(start, md_size)?;
    Ok(Some((start as usize, md_size as usize)))
}

/// `PEHeaders.TryGetDirectoryOffset(..., canCrossSectionBoundary: false)`, in
/// `int` arithmetic.
fn directory_offset(sections: &[Section], rva: i32, size: i32) -> R<Option<i32>> {
    let Some(s) = sections
        .iter()
        .find(|s| s.virtual_address <= rva && rva < s.virtual_address.wrapping_add(s.virtual_size))
    else {
        return Ok(None);
    };
    let relative = rva.wrapping_sub(s.virtual_address);
    if size > s.virtual_size.wrapping_sub(relative) {
        return bad("Section too small.");
    }
    Ok(Some(s.pointer_to_raw_data.wrapping_add(relative)))
}

// Table numbers used below.
const MODULE: usize = 0x00;
const TYPE_REF: usize = 0x01;
const TYPE_DEF: usize = 0x02;
const FIELD: usize = 0x04;
const METHOD_DEF: usize = 0x06;
const PARAM: usize = 0x08;
const INTERFACE_IMPL: usize = 0x09;
const MEMBER_REF: usize = 0x0A;
const DECL_SECURITY: usize = 0x0E;
const STAND_ALONE_SIG: usize = 0x11;
const EVENT: usize = 0x14;
const PROPERTY: usize = 0x17;
const MODULE_REF: usize = 0x1A;
const TYPE_SPEC: usize = 0x1B;
const ASSEMBLY: usize = 0x20;
const ASSEMBLY_REF: usize = 0x23;
const FILE: usize = 0x26;
const EXPORTED_TYPE: usize = 0x27;
const MANIFEST_RESOURCE: usize = 0x28;
const GENERIC_PARAM: usize = 0x2A;
const METHOD_SPEC: usize = 0x2B;
const GENERIC_PARAM_CONSTRAINT: usize = 0x2C;
const DOCUMENT: usize = 0x30;
const LOCAL_SCOPE: usize = 0x32;
const LOCAL_VARIABLE: usize = 0x33;
const LOCAL_CONSTANT: usize = 0x34;
const IMPORT_SCOPE: usize = 0x35;
const TABLE_COUNT: usize = 0x38;

/// A column of a table row.
#[derive(Clone, Copy)]
enum Col {
    Fixed(usize),
    Str,
    Guid,
    Blob,
    Table(usize),
    /// A list column of a table that may have a pointer table (`ptr`):
    /// large when the pointer table's references are large.
    List(usize, usize),
    Coded(u32, &'static [usize]),
}

const RESOLUTION_SCOPE: Col = Col::Coded(2, &[MODULE, MODULE_REF, ASSEMBLY_REF, TYPE_REF]);
const TYPE_DEF_OR_REF: Col = Col::Coded(2, &[TYPE_DEF, TYPE_REF, TYPE_SPEC]);
const MEMBER_REF_PARENT: Col = Col::Coded(3, &[TYPE_DEF, TYPE_REF, MODULE_REF, METHOD_DEF, TYPE_SPEC]);
const HAS_CONSTANT: Col = Col::Coded(2, &[FIELD, PARAM, PROPERTY]);
const HAS_CUSTOM_ATTRIBUTE: Col = Col::Coded(
    5,
    &[
        METHOD_DEF, FIELD, TYPE_REF, TYPE_DEF, PARAM, INTERFACE_IMPL, MEMBER_REF, MODULE,
        DECL_SECURITY, PROPERTY, EVENT, STAND_ALONE_SIG, MODULE_REF, TYPE_SPEC, ASSEMBLY,
        ASSEMBLY_REF, FILE, EXPORTED_TYPE, MANIFEST_RESOURCE, GENERIC_PARAM,
        GENERIC_PARAM_CONSTRAINT, METHOD_SPEC,
    ],
);
const CUSTOM_ATTRIBUTE_TYPE: Col = Col::Coded(3, &[METHOD_DEF, MEMBER_REF]);
const HAS_FIELD_MARSHAL: Col = Col::Coded(1, &[FIELD, PARAM]);
const HAS_DECL_SECURITY: Col = Col::Coded(2, &[TYPE_DEF, METHOD_DEF, ASSEMBLY]);
const HAS_SEMANTICS: Col = Col::Coded(1, &[EVENT, PROPERTY]);
const METHOD_DEF_OR_REF: Col = Col::Coded(1, &[METHOD_DEF, MEMBER_REF]);
const MEMBER_FORWARDED: Col = Col::Coded(1, &[FIELD, METHOD_DEF]);
const IMPLEMENTATION: Col = Col::Coded(2, &[FILE, ASSEMBLY_REF, EXPORTED_TYPE]);
const TYPE_OR_METHOD_DEF: Col = Col::Coded(1, &[TYPE_DEF, METHOD_DEF]);
const HAS_CUSTOM_DEBUG_INFORMATION: Col = Col::Coded(
    5,
    &[
        METHOD_DEF, FIELD, TYPE_REF, TYPE_DEF, PARAM, INTERFACE_IMPL, MEMBER_REF, MODULE,
        DECL_SECURITY, PROPERTY, EVENT, STAND_ALONE_SIG, MODULE_REF, TYPE_SPEC, ASSEMBLY,
        ASSEMBLY_REF, FILE, EXPORTED_TYPE, MANIFEST_RESOURCE, GENERIC_PARAM,
        GENERIC_PARAM_CONSTRAINT, METHOD_SPEC, DOCUMENT, LOCAL_SCOPE, LOCAL_VARIABLE,
        LOCAL_CONSTANT, IMPORT_SCOPE,
    ],
);

/// ECMA-335 II.22 and the portable PDB tables: the columns of every table.
fn schema(table: usize) -> &'static [Col] {
    use Col::*;
    match table {
        0x00 => &[Fixed(2), Str, Guid, Guid, Guid],
        0x01 => &[RESOLUTION_SCOPE, Str, Str],
        0x02 => &[Fixed(4), Str, Str, TYPE_DEF_OR_REF, List(0x03, FIELD), List(0x05, METHOD_DEF)],
        0x03 => &[Table(FIELD)],
        0x04 => &[Fixed(2), Str, Blob],
        0x05 => &[Table(METHOD_DEF)],
        0x06 => &[Fixed(4), Fixed(2), Fixed(2), Str, Blob, List(0x07, PARAM)],
        0x07 => &[Table(PARAM)],
        0x08 => &[Fixed(2), Fixed(2), Str],
        0x09 => &[Table(TYPE_DEF), TYPE_DEF_OR_REF],
        0x0A => &[MEMBER_REF_PARENT, Str, Blob],
        0x0B => &[Fixed(2), HAS_CONSTANT, Blob],
        0x0C => &[HAS_CUSTOM_ATTRIBUTE, CUSTOM_ATTRIBUTE_TYPE, Blob],
        0x0D => &[HAS_FIELD_MARSHAL, Blob],
        0x0E => &[Fixed(2), HAS_DECL_SECURITY, Blob],
        0x0F => &[Fixed(2), Fixed(4), Table(TYPE_DEF)],
        0x10 => &[Fixed(4), Table(FIELD)],
        0x11 => &[Blob],
        0x12 => &[Table(TYPE_DEF), List(0x13, EVENT)],
        0x13 => &[Table(EVENT)],
        0x14 => &[Fixed(2), Str, TYPE_DEF_OR_REF],
        0x15 => &[Table(TYPE_DEF), List(0x16, PROPERTY)],
        0x16 => &[Table(PROPERTY)],
        0x17 => &[Fixed(2), Str, Blob],
        0x18 => &[Fixed(2), Table(METHOD_DEF), HAS_SEMANTICS],
        0x19 => &[Table(TYPE_DEF), METHOD_DEF_OR_REF, METHOD_DEF_OR_REF],
        0x1A => &[Str],
        0x1B => &[Blob],
        0x1C => &[Fixed(2), MEMBER_FORWARDED, Str, Table(MODULE_REF)],
        0x1D => &[Fixed(4), Table(FIELD)],
        0x1E => &[Fixed(4), Fixed(4)],
        0x1F => &[Fixed(4)],
        0x20 => &[Fixed(4), Fixed(2), Fixed(2), Fixed(2), Fixed(2), Fixed(4), Blob, Str, Str],
        0x21 => &[Fixed(4)],
        0x22 => &[Fixed(4), Fixed(4), Fixed(4)],
        0x23 => &[Fixed(2), Fixed(2), Fixed(2), Fixed(2), Fixed(4), Blob, Str, Str, Blob],
        0x24 => &[Fixed(4), Table(ASSEMBLY_REF)],
        0x25 => &[Fixed(4), Fixed(4), Fixed(4), Table(ASSEMBLY_REF)],
        0x26 => &[Fixed(4), Str, Blob],
        0x27 => &[Fixed(4), Fixed(4), Str, Str, IMPLEMENTATION],
        0x28 => &[Fixed(4), Fixed(4), Str, IMPLEMENTATION],
        0x29 => &[Table(TYPE_DEF), Table(TYPE_DEF)],
        0x2A => &[Fixed(2), Fixed(2), TYPE_OR_METHOD_DEF, Str],
        0x2B => &[METHOD_DEF_OR_REF, Blob],
        0x2C => &[Table(GENERIC_PARAM), TYPE_DEF_OR_REF],
        0x30 => &[Blob, Guid, Blob, Guid],
        0x31 => &[Table(DOCUMENT), Blob],
        0x32 => &[Table(METHOD_DEF), Table(IMPORT_SCOPE), Table(LOCAL_VARIABLE), Table(LOCAL_CONSTANT), Fixed(4), Fixed(4)],
        0x33 => &[Fixed(2), Fixed(2), Str],
        0x34 => &[Str, Blob],
        0x35 => &[Table(IMPORT_SCOPE), Blob],
        0x36 => &[Table(METHOD_DEF), Table(METHOD_DEF)],
        0x37 => &[HAS_CUSTOM_DEBUG_INFORMATION, Guid, Blob],
        _ => &[],
    }
}

/// `TableMask.TypeSystemTables | TableMask.DebugTables` (.NET 8): 0x00..0x2C
/// without AssemblyProcessor, AssemblyOS, AssemblyRefProcessor and
/// AssemblyRefOS (0x21, 0x22, 0x24, 0x25), and the portable PDB tables.
const VALID_TABLES: u64 = 0x0000_1FC9_FFFF_FFFF | 0x00FF_0000_0000_0000;
/// `TableMask.PtrTables | TableMask.EnCMap`: not allowed in a `#~` stream.
const COMPRESSED_ILLEGAL: u64 = (1 << 0x03) | (1 << 0x05) | (1 << 0x07) | (1 << 0x13) | (1 << 0x16) | (1 << 0x1F);

struct MetadataTables {
    rows: [u32; 64],
    tables_start: usize,
    string_idx: usize,
    guid_idx: usize,
    blob_idx: usize,
    minimal_delta: bool,
    /// Row counts of the type-system tables a standalone `#Pdb` stream refers to.
    external: Option<[u32; 64]>,
    /// The `#Strings` heap after `StringHeap.TrimEnd`.
    strings: (usize, usize),
    /// The `#Blob` heap.
    blobs: (usize, usize),
    /// Offset of the table stream header in the block.
    header_start: usize,
}

/// `TableMask.ValidPortablePdbExternalTables`.
const VALID_PDB_EXTERNAL_TABLES: u64 = 0x0000_1FC9_3FB7_FF57;

/// `ReadMetadataTableRowCounts`.
fn read_row_counts(r: &mut BlobReader<'_>, present: u64) -> R<[u32; 64]> {
    let mut rows = [0u32; 64];
    for (i, row) in rows.iter_mut().enumerate() {
        if present & (1u64 << i) != 0 {
            if r.remaining() < 4 {
                return bad("Table row count space to small.");
            }
            let n = r.u32()?;
            if n > 0x00FF_FFFF {
                return bad(format!("Invalid row count: {n}"));
            }
            *row = n;
        }
    }
    Ok(rows)
}

/// `BlobReader` over the metadata block.
struct BlobReader<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> BlobReader<'a> {
    fn remaining(&self) -> usize {
        self.d.len() - self.pos
    }
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        if n > self.remaining() {
            return bad(OUT_OF_BOUNDS);
        }
        let s = &self.d[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> R<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> R<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> R<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
}

/// `MemoryBlock.GetMemoryBlockAt(offset, length)` bounds:
/// `(uint)offset + (uint)length > Length` is "Read out of bounds.".
fn check_bounds(len: usize, offset: i32, length: i32) -> R<()> {
    if u64::from(offset as u32) + u64::from(length as u32) > len as u64 {
        return bad(OUT_OF_BOUNDS);
    }
    Ok(())
}

impl MetadataTables {
    /// The `MetadataReader` constructor.
    fn read(block: &[u8]) -> R<MetadataTables> {
        Self::read_phased(block, &mut false)
    }

    /// [`read`](Self::read); `in_tables` is set once the metadata root and
    /// stream headers have been read and the table stream header is next.
    fn read_phased(block: &[u8], in_tables: &mut bool) -> R<MetadataTables> {
        // ReadMetadataHeader.
        let mut r = BlobReader { d: block, pos: 0 };
        if r.remaining() < 16 {
            return bad("Metadata header too small.");
        }
        if r.u32()? != 0x424A_5342 {
            return bad("Invalid COR20 header signature.");
        }
        r.take(2 + 2 + 4)?; // major, minor, reserved
        let version_len = r.u32()? as i32;
        if (r.remaining() as i64) < i64::from(version_len) {
            return bad("Not enough space for version string.");
        }
        check_bounds(block.len(), r.pos as i32, version_len)?;
        r.pos += version_len as usize;

        // ReadStreamHeaders.
        let _flags = r.u16()?;
        let stream_count = r.u16()? as i16;
        if stream_count < 0 {
            return Err(ClrError::Overflow);
        }
        let mut headers: Vec<(u32, i32, &[u8])> = Vec::new();
        for _ in 0..stream_count {
            if r.remaining() < 8 {
                return bad("Stream header too small.");
            }
            let offset = r.u32()?;
            let size = r.u32()? as i32;
            // `ReadUtf8NullTerminated`: up to the NUL or the end of the block.
            let rest = &block[r.pos..];
            let end = rest.iter().position(|&b| b == 0);
            let name = &rest[..end.unwrap_or(rest.len())];
            r.pos += name.len() + usize::from(end.is_some());
            // `TryAlign(4)` and at least one byte left.
            let pad = (4 - r.pos % 4) % 4;
            if pad > r.remaining() || r.remaining() - pad == 0 {
                return bad("Not enough space for stream header name.");
            }
            r.pos += pad;
            headers.push((offset, size, name));
        }

        // InitializeStreamReaders: the streams it knows, in order; a later
        // stream of the same name replaces an earlier one.
        let mut tables: Option<(usize, usize, bool)> = None;
        let mut pdb: Option<(usize, usize)> = None;
        let mut strings: Option<(usize, usize)> = None;
        let mut blobs: Option<(usize, usize)> = None;
        let mut minimal_delta = false;
        for &(offset, size, name) in &headers {
            let message = match name {
                b"#Strings" => "Not enough space for String stream.",
                b"#Blob" | b"#US" => "Not enough space for Blob stream.",
                b"#GUID" => "Not enough space for GUID stream.",
                b"#~" | b"#-" | b"#JTD" | b"#Pdb" => "Not enough space for Metadata stream.",
                _ => continue,
            };
            if (block.len() as i64) < i64::from(offset) + i64::from(size) {
                return bad(message);
            }
            if name != b"#JTD" {
                check_bounds(block.len(), offset as i32, size)?;
            }
            let span = (offset as usize, size as usize);
            match name {
                b"#Strings" => strings = Some(span),
                b"#Blob" => blobs = Some(span),
                b"#~" => tables = Some((span.0, span.1, true)),
                b"#-" => tables = Some((span.0, span.1, false)),
                b"#JTD" => minimal_delta = true,
                b"#Pdb" => pdb = Some(span),
                _ => {}
            }
        }
        if minimal_delta && !matches!(tables, Some((_, _, false))) {
            return bad("Invalid Metadata stream format.");
        }
        // `StringHeap.TrimEnd`: drop the zero padding after the last string,
        // keeping one terminator.
        let strings = strings.map_or((0, 0), |(s, n)| {
            let heap = &block[s..s + n];
            match heap.iter().rposition(|&b| b != 0) {
                Some(i) if i + 1 < n => (s, i + 2),
                Some(_) => (s, n),
                None if n == 0 => (s, 0),
                None => (s, 1),
            }
        });

        // ReadStandalonePortablePdbStream.
        let external = match pdb {
            Some((p_start, p_size)) if p_size > 0 => {
                let mut p = BlobReader { d: &block[p_start..p_start + p_size], pos: 0 };
                p.take(20)?; // PDB id
                let entry_point = p.u32()?;
                if entry_point != 0 && (entry_point & 0xFF00_0000 != 0x0600_0000 || entry_point & 0x00FF_FFFF == 0) {
                    // SR.InvalidEntryPointToken is "0x{0:8X}": "8X" is a custom format of two literals.
                    return bad("Invalid entry point token: 0x8X");
                }
                let mask = p.u64()?;
                if mask & !VALID_PDB_EXTERNAL_TABLES != 0 {
                    return bad(format!("Unknown tables: 0x{mask:016x}."));
                }
                Some(read_row_counts(&mut p, mask)?)
            }
            _ => None,
        };

        // ReadMetadataTableHeader.
        *in_tables = true;
        let (t_start, t_size, compressed) = tables.unwrap_or((0, 0, false));
        let mut t = BlobReader { d: &block[t_start..t_start + t_size], pos: 0 };
        if t.remaining() < 24 {
            return bad("Metadata table header too small.");
        }
        t.take(4)?; // reserved
        t.take(2)?; // major, minor
        let heap_sizes = t.u8()?;
        t.take(1)?;
        let present = t.u64()?;
        let _sorted = t.u64()?;
        if present & !VALID_TABLES != 0 {
            return bad(format!("Unknown tables: 0x{present:016x}."));
        }
        if compressed && present & COMPRESSED_ILLEGAL != 0 {
            return bad("Illegal tables in compressed metadata stream.");
        }
        let rows = read_row_counts(&mut t, present)?;
        if heap_sizes & 0x40 != 0 {
            t.u32()?; // extra data
        }
        let md = MetadataTables {
            rows,
            tables_start: t_start + t.pos,
            string_idx: if heap_sizes & 0x01 != 0 { 4 } else { 2 },
            guid_idx: if heap_sizes & 0x02 != 0 { 4 } else { 2 },
            blob_idx: if heap_sizes & 0x04 != 0 { 4 } else { 2 },
            minimal_delta,
            external,
            strings,
            blobs: blobs.unwrap_or((0, 0)),
            header_start: t_start,
        };
        // InitializeTableReaders: each table's block in turn.
        let available = t.remaining();
        let mut offset: i32 = 0;
        for table in 0..TABLE_COUNT {
            let length = (md.row_size(table) as i32).wrapping_mul(md.rows[table] as i32);
            check_bounds(available, offset, length)?;
            offset = offset.wrapping_add(length);
        }
        if md.external.is_none() && md.rows[MODULE] == 0 {
            return bad("Invalid number of rows of Module table: 0.");
        }
        Ok(md)
    }

    /// The row count used for references from `table`'s columns: debug
    /// tables of a standalone PDB see the external type-system counts
    /// (`CombineRowCounts`).
    fn count(&self, from: usize, table: usize) -> u32 {
        match &self.external {
            Some(ext) if from >= DOCUMENT && table < DOCUMENT => ext[table],
            _ => self.rows[table],
        }
    }

    /// `GetReferenceSize`.
    fn reference_size(&self, from: usize, table: usize) -> usize {
        if self.count(from, table) < 0x10000 && !self.minimal_delta { 2 } else { 4 }
    }

    fn col_size(&self, from: usize, col: Col) -> usize {
        match col {
            Col::Fixed(n) => n,
            Col::Str => self.string_idx,
            Col::Guid => self.guid_idx,
            Col::Blob => self.blob_idx,
            Col::Table(t) => self.reference_size(from, t),
            Col::List(ptr, t) => {
                if self.reference_size(from, ptr) > 2 { 4 } else { self.reference_size(from, t) }
            }
            Col::Coded(bits, tables) => {
                let limit = 1u32 << (16 - bits);
                if self.minimal_delta || tables.iter().any(|&t| self.count(from, t) >= limit) { 4 } else { 2 }
            }
        }
    }

    fn row_size(&self, table: usize) -> usize {
        schema(table).iter().map(|&c| self.col_size(table, c)).sum()
    }

    /// A `#Strings` entry by offset, or `None` outside the heap.
    fn string_at(&self, block: &[u8], index: usize) -> Option<String> {
        let (s_start, s_size) = self.strings;
        if index > s_size {
            return None;
        }
        let bytes = &block[s_start + index..s_start + s_size];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }

    /// A `#Blob` entry (compressed length prefix) by offset.
    fn blob_at(&self, block: &[u8], index: usize) -> Option<Vec<u8>> {
        let (b_start, b_size) = self.blobs;
        let heap = block.get(b_start..b_start + b_size)?;
        let first = *heap.get(index)?;
        let (len, skip) = if first & 0x80 == 0 {
            (usize::from(first), 1)
        } else if first & 0xC0 == 0x80 {
            ((usize::from(first & 0x3F) << 8) | usize::from(*heap.get(index + 1)?), 2)
        } else {
            let b = heap.get(index..index + 4)?;
            ((usize::from(b[0] & 0x1F) << 24) | (usize::from(b[1]) << 16) | (usize::from(b[2]) << 8) | usize::from(b[3]), 4)
        };
        heap.get(index + skip..index + skip + len).map(<[u8]>::to_vec)
    }

    /// `GetString(GetAssemblyDefinition().Name)`.
    fn assembly_name(&self, block: &[u8]) -> R<String> {
        let mut offset = self.tables_start;
        for table in 0..ASSEMBLY {
            offset += self.rows[table] as usize * self.row_size(table);
        }
        // HashAlgId, version (4 x u16), Flags, PublicKey (blob) precede Name.
        offset += 4 + 8 + 4 + self.blob_idx;
        let index = if self.string_idx == 4 {
            let v = u32::from_le_bytes([block[offset], block[offset + 1], block[offset + 2], block[offset + 3]]);
            // `PeekHeapReference`: bits 29-31 are reserved.
            if v & !0x1FFF_FFFF != 0 {
                return bad("Row ID or heap offset is too large.");
            }
            v as usize
        } else {
            usize::from(u16::from_le_bytes([block[offset], block[offset + 1]]))
        };
        // `PeekUtf8NullTerminated`: `CheckBounds(offset, 0)`.
        let (s_start, s_size) = self.strings;
        if index > s_size {
            return bad(OUT_OF_BOUNDS);
        }
        let bytes = &block[s_start + index..s_start + s_size];
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a minimal PE32 managed DLL with one Module row and `assembly_rows`
    /// Assembly rows named `name`.
    pub(crate) fn managed_dll(name: &str, assembly_rows: u32) -> Vec<u8> {
        // #Strings heap: "\0<module>\0<name>\0", padded to 4.
        let mut strings = vec![0u8];
        strings.extend_from_slice(b"m.dll\0");
        let name_index = strings.len() as u16;
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        while strings.len() % 4 != 0 {
            strings.push(0);
        }
        // #~ stream.
        let mut t = Vec::new();
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&[2, 0, 0, 1]);
        let present: u64 = 1 | if assembly_rows > 0 { 1 << 0x20 } else { 0 };
        t.extend_from_slice(&present.to_le_bytes());
        t.extend_from_slice(&0u64.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        if assembly_rows > 0 {
            t.extend_from_slice(&assembly_rows.to_le_bytes());
        }
        // Module row: Generation, Name, Mvid, EncId, EncBaseId (2-byte indexes).
        t.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
        for _ in 0..assembly_rows {
            t.extend_from_slice(&[0u8; 4 + 8 + 4 + 2]);
            t.extend_from_slice(&name_index.to_le_bytes());
            t.extend_from_slice(&[0, 0]);
        }
        while t.len() % 4 != 0 {
            t.push(0);
        }
        // Metadata root.
        let version = b"v4.0.30319\0\0";
        let mut md = Vec::new();
        md.extend_from_slice(&0x424A_5342u32.to_le_bytes());
        md.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0]);
        md.extend_from_slice(&(version.len() as u32).to_le_bytes());
        md.extend_from_slice(version);
        md.extend_from_slice(&[0, 0, 2, 0]);
        let headers_len = 8 + 4 + 8 + 12; // "#~\0\0" and "#Strings\0\0\0\0"
        let tables_off = md.len() + headers_len;
        let strings_off = tables_off + t.len();
        md.extend_from_slice(&(tables_off as u32).to_le_bytes());
        md.extend_from_slice(&(t.len() as u32).to_le_bytes());
        md.extend_from_slice(b"#~\0\0");
        md.extend_from_slice(&(strings_off as u32).to_le_bytes());
        md.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        md.extend_from_slice(b"#Strings\0\0\0\0");
        md.extend_from_slice(&t);
        md.extend_from_slice(&strings);

        wrap_pe(&md)
    }

    #[test]
    fn accepts_managed_assembly() {
        assert_eq!(validate_managed_assembly(&managed_dll("UnityEngine", 1)).unwrap(), "UnityEngine");
    }

    #[test]
    fn module_without_assembly_row_is_rejected() {
        assert_eq!(validate_managed_assembly(&managed_dll("X", 0)), Err(ClrError::NoAssembly));
        assert_eq!(validate_managed_assembly(&managed_dll("X", 2)).unwrap(), "X");
    }

    #[test]
    fn empty_name_is_rejected() {
        assert_eq!(validate_managed_assembly(&managed_dll("", 1)), Err(ClrError::NoAssembly));
    }

    #[test]
    fn native_dll_is_not_managed() {
        let mut pe = managed_dll("X", 1);
        let cli_dir = 0x84 + 20 + 96 + 14 * 8;
        pe[cli_dir..cli_dir + 8].fill(0);
        assert_eq!(validate_managed_assembly(&pe), Err(ClrError::NotManaged));
    }

    #[test]
    fn garbage_is_bad_image() {
        assert!(matches!(validate_managed_assembly(b"MZ"), Err(ClrError::BadImage(_))));
        assert!(matches!(validate_managed_assembly(&[0u8; 2]), Err(ClrError::BadImage(_))));
        let mut pe = managed_dll("X", 1);
        let md = 0x200 + 72;
        pe[md] ^= 0xFF;
        assert!(matches!(validate_managed_assembly(&pe), Err(ClrError::BadImage(_))));
        let truncated = &managed_dll("X", 1)[..0x200 + 72 + 40];
        assert!(validate_managed_assembly(truncated).is_err());
    }

    /// Offset of the `#~` stream in [`managed_dll`]'s output.
    fn tables_at(pe: &[u8]) -> usize {
        let md = 0x200 + 72;
        md + u32::from_le_bytes(pe[md + 32..md + 36].try_into().unwrap()) as usize
    }

    #[test]
    fn system_reflection_metadata_messages() {
        let bad = |m: &str| Err(ClrError::BadImage(m.to_string()));
        let md = 0x200 + 72;
        let mut pe = managed_dll("X", 1);
        pe[md + 30..md + 32].copy_from_slice(&0x8000u16.to_le_bytes());
        assert_eq!(validate_managed_assembly(&pe), Err(ClrError::Overflow));
        let mut pe = managed_dll("X", 1);
        let t = tables_at(&pe);
        pe[t + 8 + 4] |= 0x02; // AssemblyProcessor (0x21)
        assert_eq!(validate_managed_assembly(&pe), bad("Unknown tables: 0x0000000300000001."));
        let mut pe = managed_dll("X", 1);
        pe[t + 24..t + 28].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        assert_eq!(validate_managed_assembly(&pe), bad("Invalid row count: 16777216"));
        let mut pe = managed_dll("X", 1);
        pe[t + 24..t + 28].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(validate_managed_assembly(&pe), bad("Invalid number of rows of Module table: 0."));
        let mut pe = managed_dll("X", 1);
        pe[t + 24..t + 28].copy_from_slice(&5000u32.to_le_bytes());
        assert_eq!(validate_managed_assembly(&pe), bad("Read out of bounds."));
        assert_eq!(validate_managed_assembly(b"M"), bad("Image is too small."));
        assert_eq!(validate_managed_assembly(b"MZ"), bad("Image is either too small or contains an invalid byte offset or count."));
        let mut pe = managed_dll("X", 1);
        pe.truncate(0x7E);
        assert_eq!(validate_managed_assembly(&pe), bad("Image is either too small or contains an invalid byte offset or count."));
        let mut pe = managed_dll("X", 1);
        pe[0x86..0x88].copy_from_slice(&0x8000u16.to_le_bytes());
        assert_eq!(validate_managed_assembly(&pe), bad("Invalid number of sections declared in PE header."));
    }

    /// A PE32 DLL with one section holding a CLI header and `md`.
    pub(crate) fn wrap_pe(md: &[u8]) -> Vec<u8> {
        // PE: headers at 0..0x200, one section at RVA 0x2000 / file 0x200.
        let mut pe = vec![0u8; 0x200];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C] = 0x80;
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        pe[coff..coff + 2].copy_from_slice(&0x14Cu16.to_le_bytes());
        pe[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        pe[coff + 16..coff + 18].copy_from_slice(&224u16.to_le_bytes());
        let opt = coff + 20;
        pe[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        let cli_dir = opt + 96 + 14 * 8;
        pe[cli_dir..cli_dir + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[cli_dir + 4..cli_dir + 8].copy_from_slice(&72u32.to_le_bytes());
        let sec = opt + 224;
        let raw_size = 72 + md.len() as u32;
        pe[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        pe[sec + 8..sec + 12].copy_from_slice(&raw_size.to_le_bytes());
        pe[sec + 12..sec + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[sec + 16..sec + 20].copy_from_slice(&raw_size.to_le_bytes());
        pe[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        // CLI header at file 0x200.
        let mut cor = vec![0u8; 72];
        cor[0..4].copy_from_slice(&72u32.to_le_bytes());
        cor[8..12].copy_from_slice(&(0x2000u32 + 72).to_le_bytes());
        cor[12..16].copy_from_slice(&(md.len() as u32).to_le_bytes());
        pe.extend_from_slice(&cor);
        pe.extend_from_slice(md);
        pe
    }

    /// An assembly "E" with the top-level type `Doorstop.Entrypoint` owning
    /// `methods` as (name, flags, signature blob).
    pub(crate) fn entry_dll(methods: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut add = |s: &str, strings: &mut Vec<u8>| {
            let at = strings.len() as u16;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            at
        };
        let (module, e, ns, ty) = (add("m.dll", &mut strings), add("E", &mut strings), add("Doorstop", &mut strings), add("Entrypoint", &mut strings));
        let modname = add("<Module>", &mut strings);
        let names: Vec<u16> = methods.iter().map(|m| add(m.0, &mut strings)).collect();
        while strings.len() % 4 != 0 {
            strings.push(0);
        }
        let mut blob = vec![0u8];
        let sigs: Vec<u16> = methods
            .iter()
            .map(|m| {
                let at = blob.len() as u16;
                blob.push(m.2.len() as u8);
                blob.extend_from_slice(m.2);
                at
            })
            .collect();
        while blob.len() % 4 != 0 {
            blob.push(0);
        }
        let mut t = Vec::new();
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&[2, 0, 0, 1]);
        let present: u64 = 1 | (1 << 2) | (1 << 6) | (1 << 0x20);
        t.extend_from_slice(&present.to_le_bytes());
        t.extend_from_slice(&0u64.to_le_bytes());
        for n in [1u32, 2, methods.len() as u32, 1] {
            t.extend_from_slice(&n.to_le_bytes());
        }
        // Module: Generation, Name, Mvid, EncId, EncBaseId.
        t.extend_from_slice(&[0, 0]);
        t.extend_from_slice(&module.to_le_bytes());
        t.extend_from_slice(&[0; 6]);
        // TypeDef: Flags, Name, Namespace, Extends, FieldList, MethodList.
        for (name, namespace) in [(modname, 0u16), (ty, ns)] {
            t.extend_from_slice(&0u32.to_le_bytes());
            t.extend_from_slice(&name.to_le_bytes());
            t.extend_from_slice(&namespace.to_le_bytes());
            t.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
        }
        // MethodDef: RVA, ImplFlags, Flags, Name, Signature, ParamList.
        for (i, m) in methods.iter().enumerate() {
            t.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            t.extend_from_slice(&m.1.to_le_bytes());
            t.extend_from_slice(&names[i].to_le_bytes());
            t.extend_from_slice(&sigs[i].to_le_bytes());
            t.extend_from_slice(&[1, 0]);
        }
        // Assembly: HashAlgId, version, Flags, PublicKey, Name, Culture.
        t.extend_from_slice(&[0; 4 + 8 + 4 + 2]);
        t.extend_from_slice(&e.to_le_bytes());
        t.extend_from_slice(&[0, 0]);
        while t.len() % 4 != 0 {
            t.push(0);
        }
        let version = b"v4.0.30319\0\0";
        let mut md = Vec::new();
        md.extend_from_slice(&0x424A_5342u32.to_le_bytes());
        md.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0]);
        md.extend_from_slice(&(version.len() as u32).to_le_bytes());
        md.extend_from_slice(version);
        md.extend_from_slice(&[0, 0, 3, 0]);
        let headers_len = 12 + 20 + 16; // "#~", "#Strings", "#Blob"
        let tables_off = md.len() + headers_len;
        let strings_off = tables_off + t.len();
        let blob_off = strings_off + strings.len();
        for (off, len, name) in [
            (tables_off, t.len(), &b"#~\0\0"[..]),
            (strings_off, strings.len(), &b"#Strings\0\0\0\0"[..]),
            (blob_off, blob.len(), &b"#Blob\0\0\0"[..]),
        ] {
            md.extend_from_slice(&(off as u32).to_le_bytes());
            md.extend_from_slice(&(len as u32).to_le_bytes());
            md.extend_from_slice(name);
        }
        md.extend_from_slice(&t);
        md.extend_from_slice(&strings);
        md.extend_from_slice(&blob);
        wrap_pe(&md)
    }

    #[test]
    fn entry_methods_follow_get_method() {
        const STATIC: u16 = 0x0016; // Public | Static
        let ms = |m: &[(&str, u16, &[u8])]| static_parameterless_methods(&entry_dll(m), "Doorstop", "Entrypoint", "Start").unwrap();
        let void0: &[u8] = &[0x00, 0x00, 0x01];
        let found = ms(&[("Start", STATIC, void0)]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].display, "Void Start()");
        assert!(found[0].register_return && !found[0].generic && !found[0].vararg);
        assert!(ms(&[("Start", 0x0006, void0)]).is_empty()); // instance
        assert!(ms(&[("start", STATIC, void0)]).is_empty()); // case
        assert!(ms(&[("Start", STATIC, &[0x00, 0x01, 0x01, 0x08])]).is_empty()); // Start(int)
        let guid = ms(&[("Start", STATIC, &[0x00, 0x00, 0x11, 0x04])]);
        assert!(!guid[0].register_return);
        let vararg = ms(&[("Start", STATIC, &[0x05, 0x00, 0x01])]);
        assert!(vararg[0].vararg);
        let two = ms(&[("Start", STATIC, &[0x10, 0x01, 0x00, 0x08]), ("Start", STATIC, void0)]);
        assert_eq!(two.len(), 2);
        assert!(two[0].generic);
        assert!(two[0].display.starts_with("Int32 Start["));
    }
}
