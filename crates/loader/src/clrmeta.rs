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
//! Reproduces the `System.Reflection.Metadata` rules those calls apply:
//! `PEHeaders` (DOS/COFF/optional headers, section table, CLI header lookup),
//! `PEHeaders.MetadataSize`, and the `MetadataReader` constructor (metadata
//! root, stream headers, `#~`/`#-` table header, row counts, table sizes),
//! then the Assembly table row and its `#Strings` name. Pure, no `unsafe`.

/// Why the bytes were rejected. `BadImage` is a `BadImageFormatException`
/// from `System.Reflection.Metadata`; `NotManaged` and `NoAssembly` are the
/// two `InvalidDataException`s `Validate` throws. All three are caught by the
/// callers the same way; only the message text differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClrError {
    BadImage(&'static str),
    NotManaged,
    NoAssembly,
}

type R<T> = Result<T, ClrError>;

fn bad<T>(msg: &'static str) -> R<T> {
    Err(ClrError::BadImage(msg))
}

struct Reader<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn at(d: &'a [u8], pos: usize) -> Self {
        Reader { d, pos }
    }
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.d.len());
        match end {
            Some(e) => {
                let s = &self.d[self.pos..e];
                self.pos = e;
                Ok(s)
            }
            None => bad("Image is too small."),
        }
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

#[derive(Clone, Copy)]
struct Section {
    virtual_size: u32,
    virtual_address: u32,
    pointer_to_raw_data: u32,
}

/// Returns the assembly's simple name when `bytes` passes every check.
pub fn validate_managed_assembly(bytes: &[u8]) -> Result<String, ClrError> {
    let (start, size) = metadata_block(bytes)?;
    if size == 0 {
        return Err(ClrError::NotManaged);
    }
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

/// `PEHeaders`: returns the metadata block's file offset and size. A size of
/// zero means "no CLI header" (`HasMetadata == false`).
fn metadata_block(bytes: &[u8]) -> R<(usize, usize)> {
    let mut r = Reader::at(bytes, 0);
    // SkipDosHeader.
    let dos = r.u16()?;
    let coff_only = if dos != 0x5A4D {
        if dos != 0 || r.u16()? != 0xFFFF {
            r.pos = 0;
            true
        } else {
            return bad("Unknown file format.");
        }
    } else {
        false
    };
    if !coff_only {
        r.pos = 0x3C;
        let nt = r.u32()? as i32;
        if nt < 0 {
            return bad("Invalid PE signature.");
        }
        r.pos = nt as usize;
        if r.u32()? != 0x0000_4550 {
            return bad("Invalid PE signature.");
        }
    }
    // CoffHeader.
    let _machine = r.u16()?;
    let number_of_sections = r.u16()? as i16;
    r.take(12)?; // TimeDateStamp, PointerToSymbolTable, NumberOfSymbols
    let _size_of_optional_header = r.u16()?;
    let _characteristics = r.u16()?;
    if coff_only {
        // COFF object: section headers follow the COFF header; metadata, if
        // any, is the `.cormeta` section (`CalculateMetadataLocation`).
        if number_of_sections < 0 {
            return bad("Invalid number of sections in declared in PE header.");
        }
        let mut cormeta = None;
        for _ in 0..number_of_sections {
            let name = r.take(8)?;
            r.take(8)?; // VirtualSize, VirtualAddress
            let size_of_raw = r.u32()? as i32;
            let pointer = r.u32()? as i32;
            r.take(16)?;
            if cormeta.is_none() && name == b".cormeta" {
                cormeta = Some((pointer, size_of_raw));
            }
        }
        let Some((start, size)) = cormeta else { return Ok((0, 0)) };
        let image = bytes.len() as i64;
        if start < 0 || i64::from(start) >= image || size <= 0 || i64::from(start) > image - i64::from(size) {
            return bad("Invalid metadata section span.");
        }
        return Ok((start as usize, size as usize));
    }
    // PEHeader: read field by field, as its constructor does (fixed layout,
    // all 16 directories, independent of SizeOfOptionalHeader).
    let magic = r.u16()?;
    let pe32_plus = match magic {
        0x10B => false,
        0x20B => true,
        _ => return bad("Unknown PE Magic value."),
    };
    r.take(2 + 4 * 5)?; // linker versions, code/data sizes, entry point, BaseOfCode
    if !pe32_plus {
        r.take(4)?; // BaseOfData
    }
    r.take(if pe32_plus { 8 } else { 4 })?; // ImageBase
    r.take(4 * 2 + 2 * 6 + 4 * 4 + 2 * 2)?; // alignments .. DllCharacteristics
    r.take(if pe32_plus { 32 } else { 16 })?; // stack/heap reserve/commit
    r.take(4)?; // LoaderFlags
    let _rva_count = r.u32()?;
    let mut dirs = [(0u32, 0u32); 16];
    for d in dirs.iter_mut() {
        *d = (r.u32()?, r.u32()?);
    }
    // ReadSectionHeaders.
    if number_of_sections < 0 {
        return bad("Invalid number of sections in declared in PE header.");
    }
    let mut sections = Vec::with_capacity(number_of_sections as usize);
    for _ in 0..number_of_sections {
        r.take(8)?; // Name
        let virtual_size = r.u32()?;
        let virtual_address = r.u32()?;
        let _size_of_raw = r.u32()?;
        let pointer_to_raw_data = r.u32()?;
        r.take(16)?;
        sections.push(Section { virtual_size, virtual_address, pointer_to_raw_data });
    }

    // TryCalculateCorHeaderOffset.
    let (cor_rva, cor_size) = dirs[14];
    let Some(cor_offset) = directory_offset(&sections, cor_rva, cor_size)? else {
        return Ok((0, 0));
    };
    if cor_size < 72 {
        return bad("Invalid COR header size.");
    }
    // CorHeader: cb, major, minor, then the metadata directory.
    let mut c = Reader::at(bytes, cor_offset);
    c.take(4 + 2 + 2)?;
    let md_rva = c.u32()?;
    let md_size = c.u32()?;
    c.take(72 - 16)?;

    // CalculateMetadataLocation.
    let Some(start) = directory_offset(&sections, md_rva, md_size)? else {
        return bad("Missing data directory.");
    };
    let size = md_size as i32;
    let image = bytes.len() as i64;
    if (start as i64) >= image || size <= 0 || start as i64 > image - i64::from(size) {
        return bad("Invalid metadata section span.");
    }
    Ok((start, size as usize))
}

/// `PEHeaders.TryGetDirectoryOffset(..., canCrossSectionBoundary: false)`.
fn directory_offset(sections: &[Section], rva: u32, size: u32) -> R<Option<usize>> {
    let rva = rva as i32;
    let Some(s) = sections.iter().find(|s| {
        let va = s.virtual_address as i32;
        rva >= va && (rva as i64) < va as i64 + s.virtual_size as i32 as i64
    }) else {
        return Ok(None);
    };
    let relative = rva as i64 - s.virtual_address as i32 as i64;
    if size as i32 as i64 > s.virtual_size as i32 as i64 - relative {
        return bad("Section too small.");
    }
    Ok(Some((s.pointer_to_raw_data as i32 as i64 + relative) as usize))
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

/// Tables `System.Reflection.Metadata` knows: 0x00..0x2C and the portable
/// PDB tables 0x30..0x37. Any other bit is "unknown tables present".
const VALID_TABLES: u64 = ((1u64 << 0x2D) - 1) | (0xFFu64 << 0x30);

struct MetadataTables {
    rows: [u32; TABLE_COUNT],
    tables_start: usize,
    string_idx: usize,
    guid_idx: usize,
    blob_idx: usize,
    strings: (usize, usize),
}

/// A column of a table row.
#[derive(Clone, Copy)]
enum Col {
    Fixed(usize),
    Str,
    Guid,
    Blob,
    Table(usize),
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
        0x02 => &[Fixed(4), Str, Str, TYPE_DEF_OR_REF, Table(FIELD), Table(METHOD_DEF)],
        0x03 => &[Table(FIELD)],
        0x04 => &[Fixed(2), Str, Blob],
        0x05 => &[Table(METHOD_DEF)],
        0x06 => &[Fixed(4), Fixed(2), Fixed(2), Str, Blob, Table(PARAM)],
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
        0x12 => &[Table(TYPE_DEF), Table(EVENT)],
        0x13 => &[Table(EVENT)],
        0x14 => &[Fixed(2), Str, TYPE_DEF_OR_REF],
        0x15 => &[Table(TYPE_DEF), Table(PROPERTY)],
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

impl MetadataTables {
    /// The `MetadataReader` constructor's header, stream and table checks.
    fn read(block: &[u8]) -> R<MetadataTables> {
        // ReadMetadataHeader.
        if block.len() < 16 {
            return bad("Metadata header too small.");
        }
        let mut r = Reader::at(block, 0);
        if r.u32()? != 0x424A_5342 {
            return bad("Invalid COR20 header signature.");
        }
        r.take(2 + 2 + 4)?; // major, minor, reserved
        let version_len = r.u32()? as i32;
        if version_len < 0 || (block.len() - r.pos) < version_len as usize {
            return bad("Not enough space for version string.");
        }
        r.take(version_len as usize)?;

        // ReadStreamHeaders.
        if block.len() - r.pos < 4 {
            return bad("Metadata header too small.");
        }
        let _flags = r.u16()?;
        let stream_count = r.u16()? as i16;
        let mut tables: Option<(usize, usize)> = None;
        let mut strings: Option<(usize, usize)> = None;
        for _ in 0..stream_count.max(0) {
            if block.len() - r.pos < 8 {
                return bad("Stream header too small.");
            }
            let offset = r.u32()?;
            let size = r.u32()?;
            // Name: NUL-terminated, at most 32 bytes, padded to 4.
            let name_start = r.pos;
            let mut name_end = None;
            for i in 0..32 {
                match block.get(name_start + i) {
                    Some(0) => {
                        name_end = Some(name_start + i);
                        break;
                    }
                    Some(_) => {}
                    None => return bad("Not enough space for stream header name."),
                }
            }
            let Some(name_end) = name_end else {
                return bad("Not enough space for stream header name.");
            };
            let name = &block[name_start..name_end];
            r.pos = (name_end + 1 + 3) & !3;
            if r.pos > block.len() {
                return bad("Not enough space for stream header name.");
            }
            // `InitializeStreamReaders` checks the span of the streams it
            // uses; other stream headers are skipped.
            let (what, used): (&'static str, bool) = match name {
                b"#Strings" => ("Not enough space for String stream.", true),
                b"#US" => ("Not enough space for UserString stream.", true),
                b"#Blob" => ("Not enough space for Blob stream.", true),
                b"#GUID" => ("Not enough space for GUID stream.", true),
                b"#~" | b"#-" => ("Not enough space for Metadata stream.", true),
                b"#JTD" | b"#Pdb" => ("Stream header too small.", true),
                _ => ("", false),
            };
            if !used {
                continue;
            }
            if offset as usize > block.len() || size as usize > block.len() - offset as usize {
                return bad(what);
            }
            let span = (offset as usize, size as usize);
            match name {
                b"#Strings" => strings = Some(span),
                b"#~" | b"#-" => tables = Some(span),
                _ => {}
            }
        }
        let Some((t_start, t_size)) = tables else {
            return bad("Metadata table stream missing.");
        };
        let strings = strings.unwrap_or((0, 0));

        // ReadMetadataTableHeader.
        if t_size < 24 {
            return bad("Metadata table header too small.");
        }
        let mut t = Reader::at(&block[..t_start + t_size], t_start);
        t.take(4)?; // reserved
        t.take(2)?; // major, minor
        let heap_sizes = t.u8()?;
        t.take(1)?;
        let present = t.u64()?;
        let _sorted = t.u64()?;
        if present & !VALID_TABLES != 0 {
            return bad("Unknown tables present.");
        }
        let mut rows = [0u32; TABLE_COUNT];
        for (i, row) in rows.iter_mut().enumerate() {
            if present & (1u64 << i) != 0 {
                let n = t.u32()?;
                if n > 0x00FF_FFFF {
                    return bad("Invalid row count.");
                }
                *row = n;
            }
        }
        if heap_sizes & 0x40 != 0 {
            t.u32()?; // extra data
        }
        let tables_start = t.pos;
        let md = MetadataTables {
            rows,
            tables_start,
            string_idx: if heap_sizes & 0x01 != 0 { 4 } else { 2 },
            guid_idx: if heap_sizes & 0x02 != 0 { 4 } else { 2 },
            blob_idx: if heap_sizes & 0x04 != 0 { 4 } else { 2 },
            strings,
        };
        let mut required: u64 = 0;
        for table in 0..TABLE_COUNT {
            required += u64::from(md.rows[table]) * md.row_size(table) as u64;
        }
        if required > (t_start + t_size - tables_start) as u64 {
            return bad("Metadata table stream too small.");
        }
        Ok(md)
    }

    fn col_size(&self, col: Col) -> usize {
        match col {
            Col::Fixed(n) => n,
            Col::Str => self.string_idx,
            Col::Guid => self.guid_idx,
            Col::Blob => self.blob_idx,
            Col::Table(t) => if self.rows[t] > 0xFFFF { 4 } else { 2 },
            Col::Coded(bits, tables) => {
                let limit = 1u32 << (16 - bits);
                if tables.iter().any(|&t| self.rows[t] >= limit) { 4 } else { 2 }
            }
        }
    }

    fn row_size(&self, table: usize) -> usize {
        schema(table).iter().map(|&c| self.col_size(c)).sum()
    }

    /// `GetString(GetAssemblyDefinition().Name)`.
    fn assembly_name(&self, block: &[u8]) -> R<String> {
        let mut offset = self.tables_start;
        for table in 0..ASSEMBLY {
            offset += self.rows[table] as usize * self.row_size(table);
        }
        // HashAlgId, version (4 x u16), Flags, PublicKey (blob) precede Name.
        offset += 4 + 8 + 4 + self.blob_idx;
        let mut r = Reader::at(block, offset);
        let index = if self.string_idx == 4 { r.u32()? as usize } else { r.u16()? as usize };
        let (s_start, s_size) = self.strings;
        if index >= s_size {
            if index == 0 {
                return Ok(String::new());
            }
            return bad("Read out of bounds.");
        }
        let heap = &block[s_start..s_start + s_size];
        let bytes = &heap[index..];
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
        pe.extend_from_slice(&md);
        pe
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
}
