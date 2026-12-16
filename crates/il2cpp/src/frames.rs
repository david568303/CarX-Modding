//! .NET stack traces for the exceptions the ported bootstrap raises.
//!
//! The original C# bootstrap logged `Exception.ToString()`, which ends with
//! the stack trace. On the game's .NET 6.0.7 the frames are a fixed function
//! of the throw site and the call path, so the port keeps a shadow stack of
//! the C# methods it is "in" ([`enter`]) and, when it raises an exception,
//! takes the frames of the .NET API that threw (a leaf list below) plus the
//! shadow stack ([`trace`]).
//!
//! Every frame text here was taken from real runs of the original
//! `BepInEx.MetadataBootstrap.dll` (copied from the game) on the game's .NET
//! 6.0.7 runtime, or, for sites no fixture reaches, from the original's
//! method signatures with the same formatting (`System.Diagnostics.StackTrace`:
//! declaring type full name with `+` as `.`, method name, parameter type
//! short names and parameter names). Methods the JIT inlines in the original
//! do not appear in its traces and are not entered here.
//!
//! The shadow stack is per thread; a [`Guard`] pops its frame when dropped.
//!
//! The same runs also show which framework assemblies the original's code
//! loaded, and where (an `AppDomain.AssemblyLoad` trace). The [`loads`]
//! tables list them per site; [`load`] asks the managed side to load them
//! there, so `AppDomain.GetAssemblies()` lists the same assemblies in the
//! same order when BepInEx starts.

use std::cell::RefCell;
use std::sync::Mutex;

thread_local! {
    static STACK: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

/// Pops the frame pushed by [`enter`] when dropped.
#[must_use = "the frame is popped when the guard is dropped"]
pub struct Guard(());

impl Drop for Guard {
    fn drop(&mut self) {
        STACK.with(|s| {
            s.borrow_mut().pop();
        });
    }
}

/// Marks the start of a C# method's body (`frame` without `   at `).
pub fn enter(frame: &'static str) -> Guard {
    STACK.with(|s| s.borrow_mut().push(frame));
    Guard(())
}

/// The stack trace of an exception thrown now by the .NET code whose frames
/// are `leaf` (innermost first), called from the current shadow stack; `None`
/// when there are no frames at all.
pub fn trace(leaf: &[&str]) -> Option<String> {
    STACK.with(|s| {
        let s = s.borrow();
        let frames: Vec<String> =
            leaf.iter().copied().chain(s.iter().rev().copied()).map(|f| format!("   at {f}")).collect();
        (!frames.is_empty()).then(|| frames.join("\r\n"))
    })
}

/// [`trace`] for an exception caught in the frame `catcher`: only the frames
/// from the throw down to and including `catcher` (all of them when
/// `catcher` is not on the stack).
pub fn trace_until(leaf: &[&str], catcher: &str) -> Option<String> {
    STACK.with(|s| {
        let s = s.borrow();
        let mut outer: Vec<&str> = Vec::new();
        for f in s.iter().rev().copied() {
            outer.push(f);
            if f == catcher {
                break;
            }
        }
        let frames: Vec<String> = leaf.iter().copied().chain(outer).map(|f| format!("   at {f}")).collect();
        (!frames.is_empty()).then(|| frames.join("\r\n"))
    })
}

/// `trace` as it reads when the exception is caught in the frame `catcher`:
/// cut after that frame.
pub fn cut(trace: Option<String>, catcher: &str) -> Option<String> {
    let trace = trace?;
    let line = format!("   at {catcher}");
    let mut out: Vec<&str> = Vec::new();
    for l in trace.split("\r\n") {
        out.push(l);
        if l == line {
            break;
        }
    }
    Some(out.join("\r\n"))
}

/// The number of frames on the shadow stack (tests).
pub fn depth() -> usize {
    STACK.with(|s| s.borrow().len())
}

// ---------------------------------------------------------------- methods of BepInEx.MetadataBootstrap.dll

pub const START: &str = "Doorstop.Entrypoint.Start()";
pub const FROM_ENVIRONMENT: &str = "BepInEx.MetadataBootstrap.BootstrapContext.FromEnvironment()";
pub const LOG: &str = "BepInEx.MetadataBootstrap.Bootstrap.Log(String path, String message)";
pub const HASH_FILE: &str = "BepInEx.MetadataBootstrap.Bootstrap.HashFile(String path)";
pub const FINGERPRINT: &str = "BepInEx.MetadataBootstrap.Bootstrap.Fingerprint(BootstrapContext context)";
pub const PREPARE: &str = "BepInEx.MetadataBootstrap.Bootstrap.Prepare(BootstrapContext context, String logPath, Action`3 decode)";
pub const VALIDATE_METADATA: &str = "BepInEx.MetadataBootstrap.Bootstrap.ValidateMetadata(String path)";
pub const RUN_DECODER: &str =
    "BepInEx.MetadataBootstrap.Bootstrap.RunDecoder(BootstrapContext context, String temporaryOutput, String logPath)";
pub const ATOMIC_WRITE: &str = "BepInEx.MetadataBootstrap.Bootstrap.AtomicWrite(String path, String text)";
pub const UBL_PREPARE: &str =
    "BepInEx.MetadataBootstrap.UnityBaseLibraries.Prepare(BootstrapContext context, String logPath, Version version, Func`2 fetch)";
pub const UBL_DOWNLOAD: &str = "BepInEx.MetadataBootstrap.UnityBaseLibraries.Download(HttpClient client, Uri uri)";
pub const UBL_FETCH_LAMBDA: &str = "BepInEx.MetadataBootstrap.UnityBaseLibraries.<>c__DisplayClass3_0.<Prepare>b__0(Uri uri)";
pub const UBL_VALIDATE: &str = "BepInEx.MetadataBootstrap.UnityBaseLibraries.Validate(Byte[] bytes)";
pub const UBL_TRY_VALIDATE: &str = "BepInEx.MetadataBootstrap.UnityBaseLibraries.TryValidate(String path)";
pub const UBL_WRITE_ARCHIVE: &str = "BepInEx.MetadataBootstrap.UnityBaseLibraries.WriteArchive(String path, Byte[] bytes)";
pub const DECODE: &str = "BepInEx.MetadataBootstrap.MetadataNormalizer.Decode(BootstrapContext context, String output, String log)";
pub const GET_SCHEMA: &str = "BepInEx.MetadataBootstrap.MetadataNormalizer.GetSchema(String playerPath)";
pub const READ_EMBEDDED_VERSION: &str = "BepInEx.MetadataBootstrap.MetadataNormalizer.ReadEmbeddedVersion(String playerPath)";
pub const VALIDATE_STANDARD: &str = "BepInEx.MetadataBootstrap.MetadataNormalizer.ValidateStandard(Byte[] raw, Int32 version)";
pub const VALIDATE_TABLES: &str =
    "BepInEx.MetadataBootstrap.MetadataNormalizer.ValidateTables(Byte[] raw, Section[] sections, Byte[][] clear, Widths widths)";
pub const CHECK_STRIDES: &str = "BepInEx.MetadataBootstrap.MetadataNormalizer.CheckStrides(Section[] sections, Int32 version)";
pub const NORMALIZE: &str =
    "BepInEx.MetadataBootstrap.MetadataNormalizer.Normalize(Byte[] raw, Int32 version, NativeDecoder native)";
pub const FIND_LAYOUTS: &str =
    "BepInEx.MetadataBootstrap.MetadataNormalizer.FindLayouts(Int32 fileSize, Int32 headerLength, Section[] candidates)";
pub const WALK: &str =
    "BepInEx.MetadataBootstrap.MetadataNormalizer.<FindLayouts>g__Walk|17_0(Int32 index, Int32 position, <>c__DisplayClass17_0&)";
pub const RESOLVE_NATIVE_RANGES: &str =
    "BepInEx.MetadataBootstrap.MetadataNormalizer.ResolveNativeRanges(Int32 rawLength, Byte[] header, NativeDecoder native)";
pub const INFER: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Infer(String gamePath, String mapPath)";
pub const INFER_ENQUEUE: &str =
    "BepInEx.MetadataBootstrap.NativeMetadataDecoder.<Infer>g__Enqueue|2_0(Int32 rva, Int32 depth, <>c__DisplayClass2_0&)";
pub const FIND_SECTIONS: &str =
    "BepInEx.MetadataBootstrap.NativeMetadataDecoder.FindSections(Image image, List`1 instructions, HeaderLoop header)";
pub const FIND_HEADER_LOOPS: &str =
    "BepInEx.MetadataBootstrap.NativeMetadataDecoder.FindHeaderLoops(Image image, List`1 instructions)+MoveNext()";
pub const IMAGE_CTOR: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image..ctor(String path)";
pub const IMAGE_UNWIND_ROOT: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.UnwindRoot(Int32 rva)";
pub const IMAGE_READ_UNWIND: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.ReadUnwind(Int32 rva, Int32 length)";
pub const IMAGE_RVA: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.Rva(UInt64 address)";
pub const IMAGE_DECODE_FUNCTION: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.DecodeFunction(Int32 rva)";
pub const IMAGE_DECODE: &str =
    "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.Decode(Int32 rva, Int32 size, Boolean leaf, List`1 instructions)";
pub const IMAGE_READ: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.Read(Int32 rva, Int32 length)";
pub const IMAGE_VALIDATE_INIT: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.ValidateInit(String mapPath)";
pub const IMAGE_REQUIRE_LOCAL: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.RequireLocal(Int32 rva)";
pub const IMAGE_FIND_EXPORT: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.FindExport(String name)";
pub const IMAGE_READ_INI: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.ReadIni(String path)";
pub const IMAGE_PARSE_HEX: &str = "BepInEx.MetadataBootstrap.NativeMetadataDecoder.Image.ParseHex(String value)";

// ---------------------------------------------------------------- .NET 6.0.7 base library frames (innermost first)

const CREATE_FILE: &str =
    "Microsoft.Win32.SafeHandles.SafeFileHandle.CreateFile(String fullPath, FileMode mode, FileAccess access, FileShare share, FileOptions options)";
const SAFE_OPEN: &str = "Microsoft.Win32.SafeHandles.SafeFileHandle.Open(String fullPath, FileMode mode, FileAccess access, FileShare share, FileOptions options, Int64 preallocationSize)";
const OS_STRATEGY: &str = "System.IO.Strategies.OSFileStreamStrategy..ctor(String path, FileMode mode, FileAccess access, FileShare share, FileOptions options, Int64 preallocationSize)";
const CHOOSE_CORE: &str = "System.IO.Strategies.FileStreamHelpers.ChooseStrategyCore(String path, FileMode mode, FileAccess access, FileShare share, FileOptions options, Int64 preallocationSize)";
const CHOOSE: &str = "System.IO.Strategies.FileStreamHelpers.ChooseStrategy(FileStream fileStream, String path, FileMode mode, FileAccess access, FileShare share, Int32 bufferSize, FileOptions options, Int64 preallocationSize)";
const READER_OPEN: &str = "System.IO.StreamReader.ValidateArgsAndOpenPath(String path, Encoding encoding, Int32 bufferSize)";
const WRITER_OPEN: &str = "System.IO.StreamWriter.ValidateArgsAndOpenPath(String path, Boolean append, Encoding encoding, Int32 bufferSize)";

/// `File.OpenRead(path)` failing to open.
pub const OPEN_READ: &[&str] = &[CREATE_FILE, SAFE_OPEN, OS_STRATEGY, CHOOSE_CORE, CHOOSE, "System.IO.File.OpenRead(String path)"];
/// `File.ReadAllBytes(path)` failing to open.
pub const READ_ALL_BYTES: &[&str] =
    &[CREATE_FILE, SAFE_OPEN, OS_STRATEGY, CHOOSE_CORE, CHOOSE, "System.IO.File.ReadAllBytes(String path)"];
/// `File.ReadAllText(path)` failing to open.
pub const READ_ALL_TEXT: &[&str] = &[
    CREATE_FILE,
    SAFE_OPEN,
    OS_STRATEGY,
    CHOOSE_CORE,
    CHOOSE,
    READER_OPEN,
    "System.IO.File.InternalReadAllText(String path, Encoding encoding)",
    "System.IO.File.ReadAllText(String path)",
];
/// `File.ReadLines(path)` failing to open.
pub const READ_LINES: &[&str] =
    &[CREATE_FILE, SAFE_OPEN, OS_STRATEGY, CHOOSE_CORE, CHOOSE, READER_OPEN, "System.IO.File.ReadLines(String path)"];
/// `File.WriteAllBytes(path, bytes)` failing to open.
pub const WRITE_ALL_BYTES: &[&str] = &[
    CREATE_FILE,
    SAFE_OPEN,
    "System.IO.File.OpenHandle(String path, FileMode mode, FileAccess access, FileShare share, FileOptions options, Int64 preallocationSize)",
    "System.IO.File.WriteAllBytes(String path, Byte[] bytes)",
];
/// `File.WriteAllText(path, contents)` failing to open.
pub const WRITE_ALL_TEXT: &[&str] =
    &[CREATE_FILE, SAFE_OPEN, OS_STRATEGY, CHOOSE_CORE, CHOOSE, WRITER_OPEN, "System.IO.File.WriteAllText(String path, String contents)"];
/// `File.WriteAllText(path, contents, encoding)` failing to open.
pub const WRITE_ALL_TEXT_ENCODING: &[&str] = &[
    CREATE_FILE,
    SAFE_OPEN,
    OS_STRATEGY,
    CHOOSE_CORE,
    CHOOSE,
    WRITER_OPEN,
    "System.IO.File.WriteAllText(String path, String contents, Encoding encoding)",
];
/// `File.AppendAllText(path, contents, encoding)` failing to open.
pub const APPEND_ALL_TEXT: &[&str] = &[
    CREATE_FILE,
    SAFE_OPEN,
    OS_STRATEGY,
    CHOOSE_CORE,
    CHOOSE,
    WRITER_OPEN,
    "System.IO.File.AppendAllText(String path, String contents, Encoding encoding)",
];
/// `Directory.CreateDirectory(path)` failing.
pub const CREATE_DIRECTORY: &[&str] =
    &["System.IO.FileSystem.CreateDirectory(String fullPath, Byte[] securityDescriptor)", "System.IO.Directory.CreateDirectory(String path)"];
/// `File.Move(source, destination, overwrite)` with a missing source.
pub const MOVE: &[&str] = &["System.IO.File.Move(String sourceFileName, String destFileName, Boolean overwrite)"];
/// `File.Move(source, destination, overwrite)` failing in `MoveFileEx`.
pub const MOVE_FILE: &[&str] = &[
    "System.IO.FileSystem.MoveFile(String sourceFullPath, String destFullPath, Boolean overwrite)",
    "System.IO.File.Move(String sourceFileName, String destFileName, Boolean overwrite)",
];
/// `File.Delete(path)` failing.
pub const DELETE: &[&str] = &["System.IO.FileSystem.DeleteFile(String fullPath)", "System.IO.File.Delete(String path)"];
/// `FileVersionInfo.GetVersionInfo(fileName)` on a missing file.
pub const GET_VERSION_INFO: &[&str] = &["System.Diagnostics.FileVersionInfo.GetVersionInfo(String fileName)"];
/// `Version.Parse(input)` with a component out of range or not a number.
pub const VERSION_PARSE: &[&str] = &[
    "System.Number.ThrowOverflowOrFormatException(ParsingStatus status, TypeCode type)",
    "System.Version.TryParseComponent(ReadOnlySpan`1 component, String componentName, Boolean throwOnFailure, Int32& parsedComponent)",
    "System.Version.ParseVersion(ReadOnlySpan`1 input, Boolean throwOnFailure)",
    "System.Version.Parse(String input)",
];

/// System.Reflection.Metadata 6.0 frames of `PEReader` failures (the
/// original's `NativeMetadataDecoder.Image`), measured on .NET 6.0.7 with
/// crafted files.
pub mod srm {
    pub const THROW_TOO_SMALL: &str = "System.Reflection.Throw.ImageTooSmall()";
    pub const THROW_INVALID_OFFSET: &str = "System.Reflection.Throw.ImageTooSmallOrContainsInvalidOffsetOrCount()";
    pub const SKIP_DOS_HEADER: &str =
        "System.Reflection.PortableExecutable.PEHeaders.SkipDosHeader(PEBinaryReader& reader, Boolean& isCOFFOnly)";
    pub const PE_HEADERS_CTOR: &str =
        "System.Reflection.PortableExecutable.PEHeaders..ctor(Stream peStream, Int32 size, Boolean isLoadedImage)";
    pub const INIT_PE_HEADERS: &str = "System.Reflection.PortableExecutable.PEReader.InitializePEHeaders()";
    pub const COFF_HEADER_CTOR: &str = "System.Reflection.PortableExecutable.CoffHeader..ctor(PEBinaryReader& reader)";
    pub const PE_HEADER_CTOR: &str = "System.Reflection.PortableExecutable.PEHeader..ctor(PEBinaryReader& reader)";
    pub const READ_SECTION_HEADERS: &str = "System.Reflection.PortableExecutable.PEHeaders.ReadSectionHeaders(PEBinaryReader& reader)";
    pub const SECTION_HEADER_CTOR: &str = "System.Reflection.PortableExecutable.SectionHeader..ctor(PEBinaryReader& reader)";
    pub const READ_NULL_PADDED_UTF8: &str = "System.Reflection.PortableExecutable.PEBinaryReader.ReadNullPaddedUTF8(Int32 byteCount)";
    pub const TRY_GET_DIRECTORY_OFFSET: &str = "System.Reflection.PortableExecutable.PEHeaders.TryGetDirectoryOffset(DirectoryEntry directory, Int32& offset, Boolean canCrossSectionBoundary)";
    pub const TRY_CALCULATE_COR_HEADER_OFFSET: &str =
        "System.Reflection.PortableExecutable.PEHeaders.TryCalculateCorHeaderOffset(Int64 peStreamSize, Int32& startOffset)";
    pub const COR_HEADER_CTOR: &str = "System.Reflection.PortableExecutable.CorHeader..ctor(PEBinaryReader& reader)";
    pub const CALCULATE_METADATA_LOCATION: &str =
        "System.Reflection.PortableExecutable.PEHeaders.CalculateMetadataLocation(Int64 peImageSize, Int32& start, Int32& size)";
    pub const GET_MEMORY_BLOCK: &str = "System.Reflection.Internal.MemoryBlockProvider.GetMemoryBlock(Int32 start, Int32 size)";
    pub const GET_PE_SECTION_BLOCK: &str = "System.Reflection.PortableExecutable.PEReader.GetPESectionBlock(Int32 index)";
    pub const GET_SECTION_DATA: &str = "System.Reflection.PortableExecutable.PEReader.GetSectionData(Int32 relativeVirtualAddress)";
}

// ---------------------------------------------------------------- assembly loads

/// Where the original first loaded framework assemblies, in load order
/// (`AppDomain.AssemblyLoad` on .NET 6.0.7, `trace` of each path: rebuild,
/// cache hit, Unity libraries present / downloaded / older / skipped /
/// state missing or corrupt, fresh install, native metadata decoding).
/// Loads the network stack makes inside `HttpClient` are not listed: the
/// managed side runs the original's download code itself.
pub mod loads {
    /// `Entrypoint.Start` before `UnityBaseLibraries.Prepare` (its JIT,
    /// `FileVersionInfo`, `Regex`).
    pub const START: &[&str] = &[
        "System.Text.RegularExpressions",
        "System.Diagnostics.FileVersionInfo",
        "System.Console",
        "System.Runtime.InteropServices",
        "System.Collections.Concurrent",
        "System.Collections",
        "System.Memory",
        "System.Threading",
    ];
    /// The JIT of `UnityBaseLibraries.Prepare` (its closure, `HttpClient`,
    /// LINQ and `JsonSerializer` references).
    pub const UBL_PREPARE: &[&str] =
        &["System.Private.Uri", "System.Linq", "System.Net.Http", "System.Net.Primitives", "System.Text.Json"];
    const JSON: [&str; 6] = [
        "System.Reflection.Emit.Lightweight",
        "System.Reflection.Primitives",
        "System.Reflection.Emit.ILGeneration",
        "System.Text.Encodings.Web",
        "System.Runtime.Intrinsics",
        "System.Numerics.Vectors",
    ];
    /// `JsonSerializer.Deserialize` of a record that succeeds (or yields `null`).
    pub const JSON_READ: &[&str] = &[
        JSON[0],
        JSON[1],
        JSON[2],
        JSON[3],
        JSON[4],
        JSON[5],
        "System.Text.Encoding.Extensions",
        "System.Runtime.CompilerServices.Unsafe",
    ];
    /// `JsonSerializer.Deserialize` that throws a `JsonException`.
    pub const JSON_READ_FAILED: &[&str] =
        &[JSON[0], JSON[1], JSON[2], JSON[3], JSON[4], JSON[5], "System.Text.Encoding.Extensions", "System.Runtime.Loader"];
    /// `JsonSerializer.Serialize`.
    pub const JSON_WRITE: &[&str] = &JSON;
    /// The JIT of `Bootstrap.Log` (`UTF8Encoding`).
    pub const LOG: &[&str] = &["System.Text.Encoding.Extensions"];
    /// The JIT of `UnityBaseLibraries.Validate` (`ZipArchive`, `PEReader`).
    pub const VALIDATE: &[&str] = &["System.IO.Compression", "System.Reflection.Metadata", "System.Collections.Immutable"];
    /// `ZipArchive.Entries` read (entry names are decoded).
    pub const ZIP_ENTRIES: &[&str] = &["System.Text.Encoding.Extensions"];
    /// The JIT of `Bootstrap.HashFile` (`SHA256`).
    pub const HASH: &[&str] = &["System.Security.Cryptography.Algorithms", "System.Security.Cryptography.Primitives"];
    /// The JIT of `NativeMetadataDecoder.Infer` (Iced references netstandard).
    pub const INFER: &[&str] = &["netstandard"];
    /// The first section read of `NativeMetadataDecoder.Image` (`PEReader`
    /// maps the file).
    pub const IMAGE_READ: &[&str] = &["System.IO.MemoryMappedFiles"];
}

/// `Assembly.Load(name)` in the managed runtime, when one is attached.
pub type AssemblyLoader = fn(&str);

static LOADER: Mutex<Option<AssemblyLoader>> = Mutex::new(None);
static REQUESTED: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// Attaches (or detaches) the managed `Assembly.Load`.
pub fn set_assembly_loader(loader: Option<AssemblyLoader>) {
    *LOADER.lock().unwrap_or_else(|e| e.into_inner()) = loader;
}

/// Loads `names` in order, each at most once per process; nothing without a
/// managed runtime.
pub fn load(names: &[&'static str]) {
    let Some(loader) = *LOADER.lock().unwrap_or_else(|e| e.into_inner()) else { return };
    for name in names {
        let new = {
            let mut done = REQUESTED.lock().unwrap_or_else(|e| e.into_inner());
            if done.contains(name) {
                false
            } else {
                done.push(name);
                true
            }
        };
        if new {
            loader(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

    #[test]
    fn assemblies_are_requested_once_in_order() {
        set_assembly_loader(Some(|name| SEEN.lock().unwrap().push(name.to_string())));
        load(&["Test.Assembly.A", "Test.Assembly.B"]);
        load(&["Test.Assembly.B", "Test.Assembly.C", "Test.Assembly.A"]);
        set_assembly_loader(None);
        load(&["Test.Assembly.D"]);
        let seen: Vec<String> = SEEN.lock().unwrap().iter().filter(|n| n.starts_with("Test.Assembly.")).cloned().collect();
        assert_eq!(seen, ["Test.Assembly.A", "Test.Assembly.B", "Test.Assembly.C"]);
    }

    #[test]
    fn caught_traces_end_at_the_catcher() {
        let t = Some(format!("   at A()\r\n   at {UBL_PREPARE}\r\n   at {START}"));
        assert_eq!(cut(t, UBL_PREPARE).unwrap(), format!("   at A()\r\n   at {UBL_PREPARE}"));
    }

    #[test]
    fn shadow_stack_nests_and_pops() {
        assert_eq!(trace(&[]), None);
        let _a = enter(START);
        {
            let _b = enter(PREPARE);
            let _c = enter(FINGERPRINT);
            let _d = enter(HASH_FILE);
            assert_eq!(
                trace(OPEN_READ).unwrap().split("\r\n").skip(5).collect::<Vec<_>>(),
                [
                    "   at System.IO.File.OpenRead(String path)",
                    "   at BepInEx.MetadataBootstrap.Bootstrap.HashFile(String path)",
                    "   at BepInEx.MetadataBootstrap.Bootstrap.Fingerprint(BootstrapContext context)",
                    "   at BepInEx.MetadataBootstrap.Bootstrap.Prepare(BootstrapContext context, String logPath, Action`3 decode)",
                    "   at Doorstop.Entrypoint.Start()",
                ]
            );
        }
        assert_eq!(depth(), 1);
        assert_eq!(trace(&[]).unwrap(), "   at Doorstop.Entrypoint.Start()");
        let _b = enter(UBL_PREPARE);
        let _c = enter(UBL_FETCH_LAMBDA);
        assert_eq!(
            trace_until(&["X.Download()"], UBL_PREPARE).unwrap(),
            format!("   at X.Download()\r\n   at {UBL_FETCH_LAMBDA}\r\n   at {UBL_PREPARE}")
        );
    }
}
