//! Emits `BepInEx.MetadataBootstrap.dll`: a minimal .NET assembly (PE32,
//! ILONLY, AnyCPU) that takes the place of the original C# bootstrap the CarX
//! package's `doorstop_config.ini` targets. Doorstop (the Rust loader) runs
//! its `Doorstop.Entrypoint.Start` exactly as UnityDoorstop runs any target.
//!
//! # What it implements
//!
//! The managed part of `CarX-Modding/src/MetadataBootstrap/Entrypoint.cs`,
//! `Bootstrap.Log` and `UnityBaseLibraries.Download`, with the original's
//! namespaces, type, method and parameter names, so .NET stack traces print
//! the same frames (no PDB is shipped, as before). Everything else runs in
//! the loader, which this assembly calls once:
//!
//! ```csharp
//! namespace Doorstop;
//! public static class Entrypoint
//! {
//!     public static void Start()
//!     {
//!         string? logPath = null;
//!         try
//!         {
//!             var value = AppContext.GetData("CARX_BOOTSTRAP_API") as string;
//!             AppContext.SetData("CARX_BOOTSTRAP_API", null);
//!             if (!ulong.TryParse(value, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var api))
//!                 throw new InvalidOperationException("The CarX loader did not supply its bootstrap entry point (CARX_BOOTSTRAP_API).");
//!             char* nativeLog, nativeAssembly;
//!             // C#: BootstrapContext.FromEnvironment, the Unity version check,
//!             // UnityBaseLibraries.Prepare, Log("Preparing metadata before
//!             // BepInEx startup."), Bootstrap.Prepare. Here: the loader, which
//!             // logs its own failures as the catch below does and returns 0.
//!             if (((delegate* unmanaged[Stdcall]<nint, nint, nint, nint, nint, nint, char**, char**, int>)api)(
//!                     &Bootstrap.LoadAssemblyForLoader, &Bootstrap.LoadAssemblyByName,
//!                     &UnityBaseLibraries.HttpClientForLoader, &UnityBaseLibraries.DownloadForLoader,
//!                     &UnityBaseLibraries.CopyForLoader, &UnityBaseLibraries.DescribeForLoader,
//!                     &nativeLog, &nativeAssembly, &nativeError) == 0)
//!             {
//!                 if (nativeError != null) Bootstrap.WriteError(nativeError); // the loader's failure line
//!                 return;
//!             }
//!             logPath = new string(nativeLog);
//!             var assemblyPath = new string(nativeAssembly);
//!             if (!File.Exists(assemblyPath))
//!                 throw new FileNotFoundException("The BepInEx IL2CPP preloader is missing.", assemblyPath);
//!             Environment.SetEnvironmentVariable("DOORSTOP_INVOKE_DLL_PATH", assemblyPath);
//!             var assembly = Assembly.LoadFrom(assemblyPath);
//!             var method = assembly.GetType("Doorstop.Entrypoint", throwOnError: true)!
//!                 .GetMethod("Start", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static,
//!                     binder: null, types: Type.EmptyTypes, modifiers: null)
//!                 ?? throw new MissingMethodException("BepInEx Doorstop.Entrypoint.Start was not found.");
//!             BepInEx.MetadataBootstrap.Bootstrap.Log(logPath, "Metadata ready; starting the BepInEx preloader.");
//!             method.Invoke(null, null);
//!         }
//!         catch (Exception error) { BepInEx.MetadataBootstrap.Bootstrap.Fail(error, logPath); }
//!     }
//! }
//!
//! namespace BepInEx.MetadataBootstrap;
//! internal static class Bootstrap
//! {
//!     internal static void Log(string path, string message);      // as the original
//!     internal static void Fail(Exception error, string? logPath); // the original Start's catch block
//!     internal static void WriteError(char* line);                // try { Console.Error.WriteLine(line); } catch { }
//!
//!     // Services for the loader ([UnmanagedCallersOnly]); exceptions are
//!     // returned as Marshal.StringToHGlobalUni strings (type full name,
//!     // Message, ToString(), StackTrace) that the loader owns afterwards.
//!     static int LoadAssemblyForLoader(char* path, char** typeName, char** message, char** text, char** stackTrace); // Assembly.LoadFrom
//!     static void LoadAssemblyByName(char* name);                // Assembly.Load, errors ignored
//!     private static void Report(Exception error, char** typeName, char** message, char** text, char** stackTrace);
//! }
//!
//! internal static class UnityBaseLibraries
//! {
//!     private static HttpClient s_client; private static byte[] s_bytes; private static Exception s_error;
//!     // Services for the loader ([UnmanagedCallersOnly]), here so that
//!     // Download and the fields stay private as in the original.
//!     static void HttpClientForLoader(int open);                 // new HttpClient { Timeout = 15 s } / Dispose
//!     static int DownloadForLoader(char* url, int* length, char** typeName, char** message,
//!         int* caught);                                          // 0 bytes, 2 null (404), 1 exception (kept)
//!     static void CopyForLoader(byte* destination);             // the downloaded bytes
//!     static void DescribeForLoader(char** text, char** stackTrace); // the kept exception's ToString(), StackTrace
//!     private static byte[]? Download(HttpClient client, Uri uri); // the original's IL
//! }
//! ```
//!
//! # Loaded assemblies
//!
//! .NET loads an assembly the first time code that uses it is compiled or
//! run. `Start` only references `System.Runtime`, and each service method
//! only assemblies the original had loaded before the loader first calls it,
//! so the loader alone decides when every other framework assembly is loaded
//! (`LoadAssemblyByName`, at the points the original's code loaded it); the
//! network stack is loaded by the real `HttpClient`, as before.
//!
//! # Encoding
//!
//! The layout follows what Roslyn emits for a `net6.0` class library:
//! `.text` holds the import address table, the CLI header, the method bodies
//! (fat headers, exception clauses), the metadata, the import directory for
//! `mscoree.dll!_CorDllMain` and the entry stub; `.rsrc` holds the original
//! DLL's version resource; `.reloc` fixes the stub. The assembly attributes
//! are the original's. The bytes are deterministic: the module MVID and the
//! PE time stamp are taken from the SHA-256 of the image built with zeros
//! there.

use crate::sha256::sha256_hex;

// ------------------------------------------------------------------ heaps

#[derive(Default)]
struct Heaps {
    strings: Vec<u8>,
    us: Vec<u8>,
    blob: Vec<u8>,
    guid: Vec<u8>,
}

impl Heaps {
    fn new() -> Self {
        Heaps { strings: vec![0], us: vec![0], blob: vec![0], guid: Vec::new() }
    }

    fn string(&mut self, s: &str) -> u32 {
        if s.is_empty() {
            return 0;
        }
        let mut needle = s.as_bytes().to_vec();
        needle.push(0);
        if let Some(at) = find(&self.strings, &needle) {
            if at == 0 || self.strings[at - 1] == 0 {
                return at as u32;
            }
        }
        let at = self.strings.len() as u32;
        self.strings.extend_from_slice(&needle);
        at
    }

    fn blob(&mut self, b: &[u8]) -> u32 {
        if b.is_empty() {
            return 0;
        }
        let mut entry = compressed(b.len() as u32);
        entry.extend_from_slice(b);
        // Reuse an identical entry.
        let mut at = 1;
        while at < self.blob.len() {
            let (len, n) = read_compressed(&self.blob[at..]);
            if self.blob[at..at + n + len as usize] == entry[..] {
                return at as u32;
            }
            at += n + len as usize;
        }
        let at = self.blob.len() as u32;
        self.blob.extend_from_slice(&entry);
        at
    }

    /// A `#US` entry; returns the `ldstr` token.
    fn user_string(&mut self, s: &str) -> u32 {
        let units: Vec<u16> = s.encode_utf16().collect();
        let mut bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
        // ECMA-335 II.24.2.4: the final byte is 1 when any unit needs it.
        let special = units.iter().any(|&u| {
            u >= 0x100 || matches!(u, 0x01..=0x08 | 0x0E..=0x1F | 0x27 | 0x2D | 0x7F)
        });
        bytes.push(u8::from(special));
        let at = self.us.len() as u32;
        self.us.extend_from_slice(&compressed(bytes.len() as u32));
        self.us.extend_from_slice(&bytes);
        0x7000_0000 | at
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn compressed(v: u32) -> Vec<u8> {
    if v < 0x80 {
        vec![v as u8]
    } else if v < 0x4000 {
        vec![0x80 | (v >> 8) as u8, v as u8]
    } else {
        vec![0xC0 | (v >> 24) as u8, (v >> 16) as u8, (v >> 8) as u8, v as u8]
    }
}

fn read_compressed(b: &[u8]) -> (u32, usize) {
    if b[0] & 0x80 == 0 {
        (u32::from(b[0]), 1)
    } else if b[0] & 0xC0 == 0x80 {
        ((u32::from(b[0] & 0x3F) << 8) | u32::from(b[1]), 2)
    } else {
        ((u32::from(b[0] & 0x1F) << 24) | (u32::from(b[1]) << 16) | (u32::from(b[2]) << 8) | u32::from(b[3]), 4)
    }
}


// ------------------------------------------------------------------ tables

const TYPEREF_TAG: u32 = 1; // TypeDefOrRef: TypeRef
const ASSEMBLYREF_SCOPE: u32 = 2; // ResolutionScope: AssemblyRef

/// The referenced assemblies, rows 1.. in this order, with their public key
/// tokens (`System.Memory` is signed with the other .NET key).
const ASSEMBLY_REFS: [(&str, [u8; 8]); 7] = [
    ("System.Runtime", MS_KEY),
    ("System.Console", MS_KEY),
    ("System.Text.Encoding.Extensions", MS_KEY),
    ("System.Runtime.InteropServices", MS_KEY),
    ("System.Net.Http", MS_KEY),
    ("System.Memory", [0xCC, 0x7B, 0x13, 0xFF, 0xCD, 0x2D, 0xDD, 0x51]),
    ("System.Net.Primitives", MS_KEY),
];
const MS_KEY: [u8; 8] = [0xB0, 0x3F, 0x5F, 0x7F, 0x11, 0xD5, 0x0A, 0x3A];
const SYSTEM_RUNTIME: u32 = 1;
const SYSTEM_CONSOLE: u32 = 2;
const SYSTEM_TEXT_ENCODING_EXTENSIONS: u32 = 3;
const SYSTEM_RUNTIME_INTEROPSERVICES: u32 = 4;
const SYSTEM_NET_HTTP: u32 = 5;
const SYSTEM_MEMORY: u32 = 6;
const SYSTEM_NET_PRIMITIVES: u32 = 7;

struct TypeRef {
    /// ResolutionScope coded index (an AssemblyRef, or a TypeRef for a nested type).
    scope: u32,
    namespace: &'static str,
    name: &'static str,
}

struct MemberRef {
    /// MemberRefParent coded index (a TypeRef or a TypeSpec).
    parent: u32,
    name: &'static str,
    sig: Vec<u8>,
}

struct Method {
    flags: u16,
    name: &'static str,
    sig: Vec<u8>,
    params: Vec<&'static str>,
    body: Vec<u8>,
    /// Marked `[UnmanagedCallersOnly]`.
    unmanaged: bool,
}

struct Field {
    flags: u16,
    name: &'static str,
    sig: Vec<u8>,
}

/// A TypeDef with the methods and fields that follow it.
struct TypeDef {
    flags: u32,
    namespace: &'static str,
    name: &'static str,
    methods: Vec<Method>,
    fields: Vec<Field>,
}

/// Table builder with name-based row lookup.
struct Meta {
    heaps: Heaps,
    typerefs: Vec<TypeRef>,
    memberrefs: Vec<MemberRef>,
    typespecs: Vec<Vec<u8>>,
    methodspecs: Vec<(u32, Vec<u8>)>,
    sigs: Vec<Vec<u8>>,
    /// Assembly-level custom attributes: (constructor MemberRef token, value blob).
    assembly_attributes: Vec<(u32, Vec<u8>)>,
}

impl Meta {
    fn new() -> Self {
        Meta {
            heaps: Heaps::new(),
            typerefs: Vec::new(),
            memberrefs: Vec::new(),
            typespecs: Vec::new(),
            methodspecs: Vec::new(),
            sigs: Vec::new(),
            assembly_attributes: Vec::new(),
        }
    }

    /// The TypeRef row of `namespace.name` in AssemblyRef row `scope`.
    fn typeref(&mut self, scope: u32, namespace: &'static str, name: &'static str) -> u32 {
        let scope = (scope << 2) | ASSEMBLYREF_SCOPE;
        if let Some(i) = self.typerefs.iter().position(|t| t.scope == scope && t.namespace == namespace && t.name == name) {
            return i as u32 + 1;
        }
        self.typerefs.push(TypeRef { scope, namespace, name });
        self.typerefs.len() as u32
    }

    /// The TypeRef row of the nested type `name` of TypeRef row `outer`.
    fn nested_typeref(&mut self, outer: u32, name: &'static str) -> u32 {
        let scope = (outer << 2) | 3;
        if let Some(i) = self.typerefs.iter().position(|t| t.scope == scope && t.name == name) {
            return i as u32 + 1;
        }
        self.typerefs.push(TypeRef { scope, namespace: "", name });
        self.typerefs.len() as u32
    }

    /// The TypeRef token (for `isinst`, `newarr`, clauses).
    fn type_token(&mut self, scope: u32, namespace: &'static str, name: &'static str) -> u32 {
        0x0100_0000 | self.typeref(scope, namespace, name)
    }

    /// `CLASS` + TypeDefOrRef.
    fn class_in(&mut self, scope: u32, namespace: &'static str, name: &'static str) -> Vec<u8> {
        let row = self.typeref(scope, namespace, name);
        let mut v = vec![0x12];
        v.extend(compressed((row << 2) | TYPEREF_TAG));
        v
    }

    /// `VALUETYPE` + TypeDefOrRef.
    fn valuetype_in(&mut self, scope: u32, namespace: &'static str, name: &'static str) -> Vec<u8> {
        let row = self.typeref(scope, namespace, name);
        let mut v = vec![0x11];
        v.extend(compressed((row << 2) | TYPEREF_TAG));
        v
    }

    /// A System.Runtime class.
    fn class(&mut self, namespace: &'static str, name: &'static str) -> Vec<u8> {
        self.class_in(SYSTEM_RUNTIME, namespace, name)
    }

    /// A System.Runtime value type.
    fn valuetype(&mut self, namespace: &'static str, name: &'static str) -> Vec<u8> {
        self.valuetype_in(SYSTEM_RUNTIME, namespace, name)
    }

    /// `GENERICINST` of a System.Runtime generic type (`class` or value type) over `args`.
    fn generic(&mut self, value_type: bool, namespace: &'static str, name: &'static str, args: &[&[u8]]) -> Vec<u8> {
        let row = self.typeref(SYSTEM_RUNTIME, namespace, name);
        let mut v = vec![0x15, if value_type { 0x11 } else { 0x12 }];
        v.extend(compressed((row << 2) | TYPEREF_TAG));
        v.extend(compressed(args.len() as u32));
        for a in args {
            v.extend_from_slice(a);
        }
        v
    }

    /// The TypeSpec row of a type signature.
    fn typespec(&mut self, sig: Vec<u8>) -> u32 {
        if let Some(i) = self.typespecs.iter().position(|s| *s == sig) {
            return i as u32 + 1;
        }
        self.typespecs.push(sig);
        self.typespecs.len() as u32
    }

    fn memberref(&mut self, parent: u32, name: &'static str, sig: Vec<u8>) -> u32 {
        if let Some(i) = self.memberrefs.iter().position(|m| m.parent == parent && m.name == name && m.sig == sig) {
            return 0x0A00_0000 | (i as u32 + 1);
        }
        self.memberrefs.push(MemberRef { parent, name, sig });
        0x0A00_0000 | self.memberrefs.len() as u32
    }

    /// The MemberRef token of `name` on TypeRef row `parent` with `sig`.
    fn member(&mut self, parent: u32, name: &'static str, sig: Vec<u8>) -> u32 {
        self.memberref((parent << 3) | 1, name, sig)
    }

    /// The MemberRef token of `name` on the TypeSpec of `spec` with `sig`.
    fn spec_member(&mut self, spec: Vec<u8>, name: &'static str, sig: Vec<u8>) -> u32 {
        let row = self.typespec(spec);
        self.memberref((row << 3) | 4, name, sig)
    }

    /// A member of a System.Runtime type.
    fn rt(&mut self, namespace: &'static str, type_name: &'static str, name: &'static str, sig: Vec<u8>) -> u32 {
        let parent = self.typeref(SYSTEM_RUNTIME, namespace, type_name);
        self.member(parent, name, sig)
    }

    /// A member of a type in AssemblyRef row `scope`.
    fn in_asm(&mut self, scope: u32, namespace: &'static str, type_name: &'static str, name: &'static str, sig: Vec<u8>) -> u32 {
        let parent = self.typeref(scope, namespace, type_name);
        self.member(parent, name, sig)
    }

    /// The MethodSpec token instantiating MemberRef `method` with `instantiation`.
    fn methodspec(&mut self, method: u32, instantiation: Vec<u8>) -> u32 {
        self.methodspecs.push((((method & 0xFF_FFFF) << 1) | 1, instantiation));
        0x2B00_0000 | self.methodspecs.len() as u32
    }

    /// A StandAloneSig token.
    fn standalone(&mut self, sig: Vec<u8>) -> u32 {
        self.sigs.push(sig);
        0x1100_0000 | self.sigs.len() as u32
    }
}

fn sig(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

// ------------------------------------------------------------------ IL

#[derive(Clone, Copy)]
struct Label(usize);

struct Il {
    code: Vec<u8>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize)>, // (offset of int32, label)
}

impl Il {
    fn new() -> Self {
        Il { code: Vec::new(), labels: Vec::new(), fixups: Vec::new() }
    }
    fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }
    fn mark(&mut self, l: Label) {
        self.labels[l.0] = Some(self.code.len());
    }
    fn pos(&self) -> usize {
        self.code.len()
    }
    fn op(&mut self, b: &[u8]) -> &mut Self {
        self.code.extend_from_slice(b);
        self
    }
    fn tok(&mut self, opcode: &[u8], token: u32) -> &mut Self {
        self.code.extend_from_slice(opcode);
        self.code.extend_from_slice(&token.to_le_bytes());
        self
    }
    /// A long-form branch (`br`, `brtrue`, `brfalse`, `leave`).
    fn br(&mut self, opcode: u8, l: Label) -> &mut Self {
        self.code.push(opcode);
        self.fixups.push((self.code.len(), l.0));
        self.code.extend_from_slice(&[0; 4]);
        self
    }
    fn ldloc(&mut self, n: u8) -> &mut Self {
        match n {
            0..=3 => self.op(&[0x06 + n]),
            _ => self.op(&[0x11, n]),
        }
    }
    fn stloc(&mut self, n: u8) -> &mut Self {
        match n {
            0..=3 => self.op(&[0x0A + n]),
            _ => self.op(&[0x13, n]),
        }
    }
    fn ldloca(&mut self, n: u8) -> &mut Self {
        self.op(&[0x12, n])
    }
    fn finish(mut self) -> Vec<u8> {
        for &(at, l) in &self.fixups {
            let target = self.labels[l].expect("unmarked label") as i64;
            let rel = (target - (at as i64 + 4)) as i32;
            self.code[at..at + 4].copy_from_slice(&rel.to_le_bytes());
        }
        self.code
    }
}

const CALL: &[u8] = &[0x28];
const CALLVIRT: &[u8] = &[0x6F];
const NEWOBJ: &[u8] = &[0x73];
const LDSTR: &[u8] = &[0x72];
const ISINST: &[u8] = &[0x75];
const NEWARR: &[u8] = &[0x8D];
const LDSFLD: &[u8] = &[0x7E];
const LDFTN: &[u8] = &[0xFE, 0x06];
const CALLI: &[u8] = &[0x29];
const BR: u8 = 0x38;
const BRFALSE: u8 = 0x39;
const BRTRUE: u8 = 0x3A;
const LEAVE: u8 = 0xDD;
const LDNULL: &[u8] = &[0x14];
const POP: &[u8] = &[0x26];
const DUP: &[u8] = &[0x25];
const THROW: &[u8] = &[0x7A];
const RET: &[u8] = &[0x2A];
const LDARG_0: &[u8] = &[0x02];
const LDARG_1: &[u8] = &[0x03];
const LDARG_2: &[u8] = &[0x04];
const LDARG_3: &[u8] = &[0x05];
const LDC_I4_0: &[u8] = &[0x16];
const LDC_I4_1: &[u8] = &[0x17];
const STIND_I: &[u8] = &[0xDF];
const STELEM_REF: &[u8] = &[0xA2];
const CONV_U: &[u8] = &[0xE0];

const STSFLD: &[u8] = &[0x80];
const STIND_I4: &[u8] = &[0x54];
const LDLEN: &[u8] = &[0x8E];
const CONV_I4: &[u8] = &[0x69];
const CONV_I8: &[u8] = &[0x6A];
const ADD: &[u8] = &[0x58];
const AND: &[u8] = &[0x5F];
const CGT: &[u8] = &[0xFE, 0x02];
const ENDFINALLY: &[u8] = &[0xDC];
const BNE_UN: u8 = 0x40;
const BLE: u8 = 0x3E;

impl Il {
    fn ldc_i4(&mut self, v: i32) -> &mut Self {
        self.code.push(0x20);
        self.code.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn ldc_r8(&mut self, v: f64) -> &mut Self {
        self.code.push(0x23);
        self.code.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn ldarg(&mut self, n: u8) -> &mut Self {
        match n {
            0..=3 => self.op(&[0x02 + n]),
            _ => self.op(&[0x0E, n]),
        }
    }
}

/// One exception clause (fat form): `catch` of `class_token`, or `finally`.
struct Clause {
    try_start: usize,
    try_end: usize,
    handler_start: usize,
    handler_end: usize,
    /// 0 for `finally`.
    class_token: u32,
}

/// A fat method body: header, code, then the exception clause section
/// (innermost clauses first).
fn body(max_stack: u16, locals: u32, code: &[u8], clauses: &[Clause]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut flags: u16 = 0x3 | 0x10; // CorILMethod_FatFormat | InitLocals
    if !clauses.is_empty() {
        flags |= 0x08; // MoreSects
    }
    out.extend_from_slice(&(flags | (3 << 12)).to_le_bytes());
    out.extend_from_slice(&max_stack.to_le_bytes());
    out.extend_from_slice(&(code.len() as u32).to_le_bytes());
    out.extend_from_slice(&locals.to_le_bytes());
    out.extend_from_slice(code);
    if !clauses.is_empty() {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        let size = 4 + 24 * clauses.len() as u32;
        out.push(0x41); // EHTable | FatFormat
        out.extend_from_slice(&size.to_le_bytes()[..3]);
        for c in clauses {
            // COR_ILEXCEPTION_CLAUSE_EXCEPTION or _FINALLY
            let kind: u32 = if c.class_token == 0 { 2 } else { 0 };
            out.extend_from_slice(&kind.to_le_bytes());
            for v in [c.try_start, c.try_end - c.try_start, c.handler_start, c.handler_end - c.handler_start] {
                out.extend_from_slice(&(v as u32).to_le_bytes());
            }
            out.extend_from_slice(&c.class_token.to_le_bytes());
        }
    }
    out
}

// ------------------------------------------------------------------ methods

// MethodDef rows, in TypeDef order.
const MD_LOG: u32 = 0x0600_0002;
const MD_FAIL: u32 = 0x0600_0003;
const MD_REPORT: u32 = 0x0600_0004;
const MD_LOAD_FROM: u32 = 0x0600_0005;
const MD_LOAD_BY_NAME: u32 = 0x0600_0006;
const MD_WRITE_ERROR: u32 = 0x0600_0007;
// UnityBaseLibraries: the original's private Download, then the services
// that use it and its private fields.
const MD_DOWNLOAD: u32 = 0x0600_0008;
const MD_HTTP_CLIENT: u32 = 0x0600_0009;
const MD_DOWNLOAD_FOR_LOADER: u32 = 0x0600_000A;
const MD_COPY: u32 = 0x0600_000B;
const MD_DESCRIBE: u32 = 0x0600_000C;
// Field rows of UnityBaseLibraries.
const FD_CLIENT: u32 = 0x0400_0001;
const FD_BYTES: u32 = 0x0400_0002;
const FD_ERROR: u32 = 0x0400_0003;

/// The CoreCLR property naming the loader's bootstrap function.
pub const API_PROPERTY: &str = "CARX_BOOTSTRAP_API";

const STRING: &[u8] = &[0x0E];
const OBJECT: &[u8] = &[0x1C];
const CHAR_PTR: &[u8] = &[0x0F, 0x03];
const CHAR_PTR_PTR: &[u8] = &[0x0F, 0x0F, 0x03];
const BYTE_ARRAY: &[u8] = &[0x1D, 0x05];

/// `Doorstop.Entrypoint.Start`. Its body references `System.Runtime` only.
fn start_method(m: &mut Meta) -> Method {
    let t_assembly = m.class("System.Reflection", "Assembly");
    let t_type = m.class("System", "Type");
    let t_method_info = m.class("System.Reflection", "MethodInfo");
    let t_binding_flags = m.valuetype("System.Reflection", "BindingFlags");
    let t_binder = m.class("System.Reflection", "Binder");
    let t_parameter_modifier = m.valuetype("System.Reflection", "ParameterModifier");
    let t_number_styles = m.valuetype("System.Globalization", "NumberStyles");
    let t_format_provider = m.class("System", "IFormatProvider");
    let t_culture = m.class("System.Globalization", "CultureInfo");
    let t_exception = m.class("System", "Exception");

    let get_data = m.rt("System", "AppContext", "GetData", sig(&[&[0x00, 0x01], OBJECT, STRING]));
    let set_data = m.rt("System", "AppContext", "SetData", sig(&[&[0x00, 0x02, 0x01], STRING, OBJECT]));
    let invariant = m.rt("System.Globalization", "CultureInfo", "get_InvariantCulture", sig(&[&[0x00, 0x00], &t_culture]));
    let try_parse =
        m.rt("System", "UInt64", "TryParse", sig(&[&[0x00, 0x04, 0x02], STRING, &t_number_styles, &t_format_provider, &[0x10, 0x0B]]));
    let ioe_ctor = m.rt("System", "InvalidOperationException", ".ctor", vec![0x20, 0x01, 0x01, 0x0E]);
    let string_ctor = m.rt("System", "String", ".ctor", sig(&[&[0x20, 0x01, 0x01], CHAR_PTR]));
    let file_exists = m.rt("System.IO", "File", "Exists", vec![0x00, 0x01, 0x02, 0x0E]);
    let fnfe_ctor = m.rt("System.IO", "FileNotFoundException", ".ctor", vec![0x20, 0x02, 0x01, 0x0E, 0x0E]);
    let set_env = m.rt("System", "Environment", "SetEnvironmentVariable", vec![0x00, 0x02, 0x01, 0x0E, 0x0E]);
    let load_from = m.rt("System.Reflection", "Assembly", "LoadFrom", sig(&[&[0x00, 0x01], &t_assembly, STRING]));
    let get_type = m.rt("System.Reflection", "Assembly", "GetType", sig(&[&[0x20, 0x02], &t_type, STRING, &[0x02]]));
    let empty_types = m.rt("System", "Type", "EmptyTypes", sig(&[&[0x06, 0x1D], &t_type]));
    let get_method = m.rt(
        "System",
        "Type",
        "GetMethod",
        sig(&[&[0x20, 0x05], &t_method_info, STRING, &t_binding_flags, &t_binder, &[0x1D], &t_type, &[0x1D], &t_parameter_modifier]),
    );
    let mme_ctor = m.rt("System", "MissingMethodException", ".ctor", vec![0x20, 0x01, 0x01, 0x0E]);
    let invoke = m.rt("System.Reflection", "MethodBase", "Invoke", vec![0x20, 0x02, 0x1C, 0x1C, 0x1D, 0x1C]);
    let tr_string = m.type_token(SYSTEM_RUNTIME, "System", "String");
    let tr_exception = m.type_token(SYSTEM_RUNTIME, "System", "Exception");

    let locals = m.standalone(sig(&[
        &[0x07, 0x08],
        STRING,       // 0 logPath
        STRING,       // 1 assemblyPath
        &t_exception, // 2 error
        STRING,       // 3 property value
        &[0x0B],      // 4 api
        CHAR_PTR,     // 5 native log path
        CHAR_PTR,     // 6 native assembly path
        CHAR_PTR,     // 7 native standard-error line
    ]));
    let calli_sig =
        m.standalone(sig(&[&[0x02, 0x09, 0x08, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18], CHAR_PTR_PTR, CHAR_PTR_PTR, CHAR_PTR_PTR]));
    let s_property = m.heaps.user_string(API_PROPERTY);
    let s_no_api = m.heaps.user_string("The CarX loader did not supply its bootstrap entry point (CARX_BOOTSTRAP_API).");
    let s_missing = m.heaps.user_string("The BepInEx IL2CPP preloader is missing.");
    let s_invoke_env = m.heaps.user_string("DOORSTOP_INVOKE_DLL_PATH");
    let s_type = m.heaps.user_string("Doorstop.Entrypoint");
    let s_start = m.heaps.user_string("Start");
    let s_not_found = m.heaps.user_string("BepInEx Doorstop.Entrypoint.Start was not found.");
    let s_ready = m.heaps.user_string("Metadata ready; starting the BepInEx preloader.");

    let mut il = Il::new();
    let (have_api, go_on, exists, found, end) = (il.label(), il.label(), il.label(), il.label(), il.label());
    let quiet = il.label();
    il.op(LDNULL).stloc(0);
    let try0 = il.pos();
    il.tok(LDSTR, s_property).tok(CALL, get_data).tok(ISINST, tr_string).stloc(3);
    il.tok(LDSTR, s_property).op(LDNULL).tok(CALL, set_data);
    il.ldloc(3).ldc_i4(0x200).tok(CALL, invariant).ldloca(4).tok(CALL, try_parse).br(BRTRUE, have_api);
    il.tok(LDSTR, s_no_api).tok(NEWOBJ, ioe_ctor).op(THROW);
    il.mark(have_api);
    for f in [MD_LOAD_FROM, MD_LOAD_BY_NAME, MD_HTTP_CLIENT, MD_DOWNLOAD_FOR_LOADER, MD_COPY, MD_DESCRIBE] {
        il.tok(LDFTN, f);
    }
    il.ldloca(5).ldloca(6).ldloca(7).ldloc(4).op(CONV_U).tok(CALLI, calli_sig).br(BRTRUE, go_on);
    il.ldloc(7).br(BRFALSE, quiet).ldloc(7).tok(CALL, MD_WRITE_ERROR);
    il.mark(quiet);
    il.br(LEAVE, end);
    il.mark(go_on);
    il.ldloc(5).tok(NEWOBJ, string_ctor).stloc(0);
    il.ldloc(6).tok(NEWOBJ, string_ctor).stloc(1);
    il.ldloc(1).tok(CALL, file_exists).br(BRTRUE, exists);
    il.tok(LDSTR, s_missing).ldloc(1).tok(NEWOBJ, fnfe_ctor).op(THROW);
    il.mark(exists);
    il.tok(LDSTR, s_invoke_env).ldloc(1).tok(CALL, set_env);
    il.ldloc(1).tok(CALL, load_from);
    il.tok(LDSTR, s_type).op(LDC_I4_1).tok(CALLVIRT, get_type);
    il.tok(LDSTR, s_start).op(&[0x1F, 0x38]).op(LDNULL).tok(LDSFLD, empty_types).op(LDNULL).tok(CALLVIRT, get_method);
    il.op(DUP).br(BRTRUE, found).op(POP).tok(LDSTR, s_not_found).tok(NEWOBJ, mme_ctor).op(THROW);
    il.mark(found);
    il.ldloc(0).tok(LDSTR, s_ready).tok(CALL, MD_LOG);
    il.op(LDNULL).op(LDNULL).tok(CALLVIRT, invoke).op(POP);
    il.br(LEAVE, end);
    let handler0 = il.pos();
    il.stloc(2).ldloc(2).ldloc(0).tok(CALL, MD_FAIL).br(LEAVE, end);
    let handler0_end = il.pos();
    il.mark(end);
    il.op(RET);
    let code = il.finish();
    Method {
        flags: 0x0096,
        name: "Start",
        sig: vec![0x00, 0x00, 0x01],
        params: vec![],
        body: body(
            10,
            locals,
            &code,
            &[Clause { try_start: try0, try_end: handler0, handler_start: handler0, handler_end: handler0_end, class_token: tr_exception }],
        ),
        unmanaged: false,
    }
}

/// `Bootstrap.Log(path, message)`, as the original.
fn log_method(m: &mut Meta) -> Method {
    let t_directory_info = m.class("System.IO", "DirectoryInfo");
    let t_dto = m.valuetype("System", "DateTimeOffset");
    let t_encoding = m.class("System.Text", "Encoding");
    let get_full_path = m.rt("System.IO", "Path", "GetFullPath", vec![0x00, 0x01, 0x0E, 0x0E]);
    let get_directory_name = m.rt("System.IO", "Path", "GetDirectoryName", vec![0x00, 0x01, 0x0E, 0x0E]);
    let create_directory = m.rt("System.IO", "Directory", "CreateDirectory", sig(&[&[0x00, 0x01], &t_directory_info, STRING]));
    let now = m.rt("System", "DateTimeOffset", "get_Now", sig(&[&[0x00, 0x00], &t_dto]));
    let dto_to_string = m.rt("System", "DateTimeOffset", "ToString", vec![0x20, 0x01, 0x0E, 0x0E]);
    let concat_array = m.rt("System", "String", "Concat", vec![0x00, 0x01, 0x0E, 0x1D, 0x0E]);
    let new_line = m.rt("System", "Environment", "get_NewLine", vec![0x00, 0x00, 0x0E]);
    let utf8_ctor = m.in_asm(SYSTEM_TEXT_ENCODING_EXTENSIONS, "System.Text", "UTF8Encoding", ".ctor", vec![0x20, 0x01, 0x01, 0x02]);
    let append_all_text = m.rt("System.IO", "File", "AppendAllText", sig(&[&[0x00, 0x03, 0x01, 0x0E, 0x0E], &t_encoding]));
    let tr_string = m.type_token(SYSTEM_RUNTIME, "System", "String");

    let locals = m.standalone(sig(&[&[0x07, 0x01], &t_dto]));
    let s_open = m.heaps.user_string("[");
    let s_o = m.heaps.user_string("O");
    let s_close = m.heaps.user_string("] ");
    let mut il = Il::new();
    il.op(LDARG_0).tok(CALL, get_full_path).tok(CALL, get_directory_name).tok(CALL, create_directory).op(POP);
    il.op(LDARG_0).op(&[0x1B]).tok(NEWARR, tr_string);
    il.op(DUP).op(LDC_I4_0).tok(LDSTR, s_open).op(STELEM_REF);
    il.op(DUP).op(LDC_I4_1).tok(CALL, now).stloc(0).ldloca(0).tok(LDSTR, s_o).tok(CALL, dto_to_string).op(STELEM_REF);
    il.op(DUP).op(&[0x18]).tok(LDSTR, s_close).op(STELEM_REF);
    il.op(DUP).op(&[0x19]).op(LDARG_1).op(STELEM_REF);
    il.op(DUP).op(&[0x1A]).tok(CALL, new_line).op(STELEM_REF);
    il.tok(CALL, concat_array).op(LDC_I4_0).tok(NEWOBJ, utf8_ctor).tok(CALL, append_all_text).op(RET);
    Method {
        flags: 0x0093,
        name: "Log",
        sig: vec![0x00, 0x02, 0x01, 0x0E, 0x0E],
        params: vec!["path", "message"],
        body: body(6, locals, &il.finish(), &[]),
        unmanaged: false,
    }
}

/// `Bootstrap.Fail(error, logPath)`: the original `Start`'s `catch` block.
fn fail_method(m: &mut Meta) -> Method {
    let t_exception = m.class("System", "Exception");
    let t_tie = m.class("System.Reflection", "TargetInvocationException");
    let t_text_writer = m.class("System.IO", "TextWriter");
    let inner = m.rt("System", "Exception", "get_InnerException", sig(&[&[0x20, 0x00], &t_exception]));
    let to_string = m.rt("System", "Object", "ToString", vec![0x20, 0x00, 0x0E]);
    let concat2 = m.rt("System", "String", "Concat", vec![0x00, 0x02, 0x0E, 0x0E, 0x0E]);
    let current_dir = m.rt("System", "Environment", "get_CurrentDirectory", vec![0x00, 0x00, 0x0E]);
    let combine = m.rt("System.IO", "Path", "Combine", vec![0x00, 0x02, 0x0E, 0x0E, 0x0E]);
    let get_error = m.in_asm(SYSTEM_CONSOLE, "System", "Console", "get_Error", sig(&[&[0x00, 0x00], &t_text_writer]));
    let write_line = m.rt("System.IO", "TextWriter", "WriteLine", vec![0x20, 0x01, 0x01, 0x0E]);
    let tr_tie = m.type_token(SYSTEM_RUNTIME, "System.Reflection", "TargetInvocationException");
    let tr_object = m.type_token(SYSTEM_RUNTIME, "System", "Object");
    let s_failed = m.heaps.user_string("BepInEx metadata preparation failed; the plugin loader was not started. ");
    let s_log_name = m.heaps.user_string("metadata-bootstrap.log");

    let locals = m.standalone(sig(&[&[0x07, 0x03], &t_exception, &t_tie, STRING]));
    let mut il = Il::new();
    let (l_a, l_b, l_c, l_d, l_e, l_f, l_g, l_h) =
        (il.label(), il.label(), il.label(), il.label(), il.label(), il.label(), il.label(), il.label());
    il.op(LDARG_0).tok(ISINST, tr_tie).stloc(1);
    il.ldloc(1).br(BRFALSE, l_a);
    il.op(LDARG_0).tok(CALLVIRT, inner).br(BRTRUE, l_b);
    il.mark(l_a);
    il.op(LDARG_0).br(BR, l_c);
    il.mark(l_b);
    il.ldloc(1).tok(CALLVIRT, inner);
    il.mark(l_c);
    il.stloc(0);
    il.tok(LDSTR, s_failed).ldloc(0).op(DUP).br(BRTRUE, l_d).op(POP).op(LDNULL).br(BR, l_e);
    il.mark(l_d);
    il.tok(CALLVIRT, to_string);
    il.mark(l_e);
    il.tok(CALL, concat2).stloc(2);
    let try1 = il.pos();
    il.op(LDARG_1).br(BRTRUE, l_f);
    il.tok(CALL, current_dir).tok(LDSTR, s_log_name).tok(CALL, combine).op(&[0x10, 0x01]); // starg.s logPath
    il.mark(l_f);
    il.op(LDARG_1).ldloc(2).tok(CALL, MD_LOG).br(LEAVE, l_g);
    let handler1 = il.pos();
    il.op(POP).br(LEAVE, l_g);
    let handler1_end = il.pos();
    il.mark(l_g);
    let try2 = il.pos();
    il.tok(CALL, get_error).ldloc(2).tok(CALLVIRT, write_line).br(LEAVE, l_h);
    let handler2 = il.pos();
    il.op(POP).br(LEAVE, l_h);
    let handler2_end = il.pos();
    il.mark(l_h);
    il.op(RET);
    let code = il.finish();
    Method {
        flags: 0x0093,
        name: "Fail",
        sig: sig(&[&[0x00, 0x02, 0x01], &t_exception, STRING]),
        params: vec!["error", "logPath"],
        body: body(
            4,
            locals,
            &code,
            &[
                Clause { try_start: try1, try_end: handler1, handler_start: handler1, handler_end: handler1_end, class_token: tr_object },
                Clause { try_start: try2, try_end: handler2, handler_start: handler2, handler_end: handler2_end, class_token: tr_object },
            ],
        ),
        unmanaged: false,
    }
}

/// `Bootstrap.Report(error, typeName, message, text, stackTrace)`: the
/// exception's type full name, `Message`, `ToString()` and `StackTrace` as
/// `Marshal.StringToHGlobalUni` strings.
fn report_method(m: &mut Meta) -> Method {
    let t_exception = m.class("System", "Exception");
    let t_type = m.class("System", "Type");
    let get_type_of = m.rt("System", "Object", "GetType", sig(&[&[0x20, 0x00], &t_type]));
    let full_name = m.rt("System", "Type", "get_FullName", vec![0x20, 0x00, 0x0E]);
    let get_message = m.rt("System", "Exception", "get_Message", vec![0x20, 0x00, 0x0E]);
    let to_string = m.rt("System", "Object", "ToString", vec![0x20, 0x00, 0x0E]);
    let get_stack_trace = m.rt("System", "Exception", "get_StackTrace", vec![0x20, 0x00, 0x0E]);
    let to_hglobal = m.in_asm(
        SYSTEM_RUNTIME_INTEROPSERVICES,
        "System.Runtime.InteropServices",
        "Marshal",
        "StringToHGlobalUni",
        vec![0x00, 0x01, 0x18, 0x0E],
    );
    let mut il = Il::new();
    il.op(LDARG_1).op(LDARG_0).tok(CALLVIRT, get_type_of).tok(CALLVIRT, full_name).tok(CALL, to_hglobal).op(STIND_I);
    il.op(LDARG_2).op(LDARG_0).tok(CALLVIRT, get_message).tok(CALL, to_hglobal).op(STIND_I);
    il.op(LDARG_3).op(LDARG_0).tok(CALLVIRT, to_string).tok(CALL, to_hglobal).op(STIND_I);
    il.ldarg(4).op(LDARG_0).tok(CALLVIRT, get_stack_trace).tok(CALL, to_hglobal).op(STIND_I);
    il.op(RET);
    Method {
        flags: 0x0091,
        name: "Report",
        sig: sig(&[&[0x00, 0x05, 0x01], &t_exception, CHAR_PTR_PTR, CHAR_PTR_PTR, CHAR_PTR_PTR, CHAR_PTR_PTR]),
        params: vec!["error", "typeName", "message", "text", "stackTrace"],
        body: body(3, 0, &il.finish(), &[]),
        unmanaged: false,
    }
}

/// `Bootstrap.LoadAssemblyForLoader`: `Assembly.LoadFrom(path)` (RunDecoder's
/// load of Iced): 0, or 1 with the exception.
fn load_from_method(m: &mut Meta) -> Method {
    let t_assembly = m.class("System.Reflection", "Assembly");
    let t_exception = m.class("System", "Exception");
    let string_ctor = m.rt("System", "String", ".ctor", sig(&[&[0x20, 0x01, 0x01], CHAR_PTR]));
    let load_from = m.rt("System.Reflection", "Assembly", "LoadFrom", sig(&[&[0x00, 0x01], &t_assembly, STRING]));
    let tr_exception = m.type_token(SYSTEM_RUNTIME, "System", "Exception");
    let locals = m.standalone(sig(&[&[0x07, 0x02, 0x08], &t_exception]));
    let mut il = Il::new();
    let done = il.label();
    let try0 = il.pos();
    il.op(LDARG_0).tok(NEWOBJ, string_ctor).tok(CALL, load_from).op(POP).op(LDC_I4_0).stloc(0).br(LEAVE, done);
    let handler = il.pos();
    il.stloc(1).ldloc(1).op(LDARG_1).op(LDARG_2).op(LDARG_3).ldarg(4).tok(CALL, MD_REPORT);
    il.op(LDC_I4_1).stloc(0).br(LEAVE, done);
    let handler_end = il.pos();
    il.mark(done);
    il.ldloc(0).op(RET);
    let code = il.finish();
    Method {
        flags: 0x0093,
        name: "LoadAssemblyForLoader",
        sig: sig(&[&[0x00, 0x05, 0x08], CHAR_PTR, CHAR_PTR_PTR, CHAR_PTR_PTR, CHAR_PTR_PTR, CHAR_PTR_PTR]),
        params: vec!["path", "typeName", "message", "text", "stackTrace"],
        body: body(
            6,
            locals,
            &code,
            &[Clause { try_start: try0, try_end: handler, handler_start: handler, handler_end, class_token: tr_exception }],
        ),
        unmanaged: true,
    }
}

/// `Bootstrap.LoadAssemblyByName`: `Assembly.Load(name)`, errors ignored.
fn load_by_name_method(m: &mut Meta) -> Method {
    let t_assembly = m.class("System.Reflection", "Assembly");
    let string_ctor = m.rt("System", "String", ".ctor", sig(&[&[0x20, 0x01, 0x01], CHAR_PTR]));
    let load = m.rt("System.Reflection", "Assembly", "Load", sig(&[&[0x00, 0x01], &t_assembly, STRING]));
    let tr_object = m.type_token(SYSTEM_RUNTIME, "System", "Object");
    let mut il = Il::new();
    let done = il.label();
    let try0 = il.pos();
    il.op(LDARG_0).tok(NEWOBJ, string_ctor).tok(CALL, load).op(POP).br(LEAVE, done);
    let handler = il.pos();
    il.op(POP).br(LEAVE, done);
    let handler_end = il.pos();
    il.mark(done);
    il.op(RET);
    let code = il.finish();
    Method {
        flags: 0x0093,
        name: "LoadAssemblyByName",
        sig: sig(&[&[0x00, 0x01, 0x01], CHAR_PTR]),
        params: vec!["name"],
        body: body(
            2,
            0,
            &code,
            &[Clause { try_start: try0, try_end: handler, handler_start: handler, handler_end, class_token: tr_object }],
        ),
        unmanaged: true,
    }
}

/// `Bootstrap.HttpClientForLoader(open)`: UnityBaseLibraries.Prepare's
/// `using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) }`
/// (`open` non-zero), or its disposal.
fn http_client_method(m: &mut Meta) -> Method {
    let t_timespan = m.valuetype("System", "TimeSpan");
    let client_ctor = m.in_asm(SYSTEM_NET_HTTP, "System.Net.Http", "HttpClient", ".ctor", vec![0x20, 0x00, 0x01]);
    let set_timeout = m.in_asm(SYSTEM_NET_HTTP, "System.Net.Http", "HttpClient", "set_Timeout", sig(&[&[0x20, 0x01, 0x01], &t_timespan]));
    let from_seconds = m.rt("System", "TimeSpan", "FromSeconds", sig(&[&[0x00, 0x01], &t_timespan, &[0x0D]]));
    let dispose = m.rt("System", "IDisposable", "Dispose", vec![0x20, 0x00, 0x01]);
    let tr_object = m.type_token(SYSTEM_RUNTIME, "System", "Object");
    let mut il = Il::new();
    let (close, skip, done) = (il.label(), il.label(), il.label());
    let try0 = il.pos();
    il.op(LDARG_0).br(BRFALSE, close);
    il.tok(NEWOBJ, client_ctor).op(DUP).ldc_r8(15.0).tok(CALL, from_seconds).tok(CALLVIRT, set_timeout).tok(STSFLD, FD_CLIENT);
    il.br(LEAVE, done);
    il.mark(close);
    il.tok(LDSFLD, FD_CLIENT).br(BRFALSE, skip);
    il.tok(LDSFLD, FD_CLIENT).tok(CALLVIRT, dispose);
    il.mark(skip);
    il.op(LDNULL).tok(STSFLD, FD_CLIENT).br(LEAVE, done);
    let handler = il.pos();
    il.op(POP).br(LEAVE, done);
    let handler_end = il.pos();
    il.mark(done);
    il.op(RET);
    let code = il.finish();
    Method {
        flags: 0x0093,
        name: "HttpClientForLoader",
        sig: vec![0x00, 0x01, 0x01, 0x08],
        params: vec!["open"],
        body: body(
            3,
            0,
            &code,
            &[Clause { try_start: try0, try_end: handler, handler_start: handler, handler_end, class_token: tr_object }],
        ),
        unmanaged: true,
    }
}

/// `UnityBaseLibraries.DownloadForLoader`: the fetch lambda `uri => Download(client,
/// uri)`: 0 with the length (bytes kept for `CopyForLoader`), 2 for `null`,
/// or 1 with the exception's type and `Message` and whether Prepare's
/// `catch` filter takes it. The exception is kept for `DescribeForLoader`:
/// its `ToString()` and `StackTrace` load assemblies of their own, which
/// the original only did when it reported the failure.
fn download_for_loader_method(m: &mut Meta) -> Method {
    let t_exception = m.class("System", "Exception");
    let t_type = m.class("System", "Type");
    let get_type_of = m.rt("System", "Object", "GetType", sig(&[&[0x20, 0x00], &t_type]));
    let full_name = m.rt("System", "Type", "get_FullName", vec![0x20, 0x00, 0x0E]);
    let get_message = m.rt("System", "Exception", "get_Message", vec![0x20, 0x00, 0x0E]);
    let to_hglobal = m.in_asm(
        SYSTEM_RUNTIME_INTEROPSERVICES,
        "System.Runtime.InteropServices",
        "Marshal",
        "StringToHGlobalUni",
        vec![0x00, 0x01, 0x18, 0x0E],
    );
    let string_ctor = m.rt("System", "String", ".ctor", sig(&[&[0x20, 0x01, 0x01], CHAR_PTR]));
    let uri_ctor = m.rt("System", "Uri", ".ctor", vec![0x20, 0x01, 0x01, 0x0E]);
    let tr_exception = m.type_token(SYSTEM_RUNTIME, "System", "Exception");
    let caught_types = [
        m.type_token(SYSTEM_NET_HTTP, "System.Net.Http", "HttpRequestException"),
        m.type_token(SYSTEM_RUNTIME, "System.IO", "IOException"),
        m.type_token(SYSTEM_RUNTIME, "System.IO", "InvalidDataException"),
        m.type_token(SYSTEM_RUNTIME, "System", "OperationCanceledException"),
        m.type_token(SYSTEM_RUNTIME, "System", "BadImageFormatException"),
    ];
    let locals = m.standalone(sig(&[&[0x07, 0x03, 0x08], BYTE_ARRAY, &t_exception]));
    let mut il = Il::new();
    let (got, done, yes, store) = (il.label(), il.label(), il.label(), il.label());
    let try0 = il.pos();
    il.tok(LDSFLD, FD_CLIENT).op(LDARG_0).tok(NEWOBJ, string_ctor).tok(NEWOBJ, uri_ctor).tok(CALL, MD_DOWNLOAD).stloc(1);
    il.ldloc(1).br(BRTRUE, got);
    il.op(&[0x18]).stloc(0).br(LEAVE, done);
    il.mark(got);
    il.ldloc(1).tok(STSFLD, FD_BYTES);
    il.op(LDARG_1).ldloc(1).op(LDLEN).op(CONV_I4).op(STIND_I4);
    il.op(LDC_I4_0).stloc(0).br(LEAVE, done);
    let handler = il.pos();
    il.stloc(2).ldloc(2).tok(STSFLD, FD_ERROR);
    il.op(LDARG_2).ldloc(2).tok(CALLVIRT, get_type_of).tok(CALLVIRT, full_name).tok(CALL, to_hglobal).op(STIND_I);
    il.op(LDARG_3).ldloc(2).tok(CALLVIRT, get_message).tok(CALL, to_hglobal).op(STIND_I);
    il.ldarg(4);
    for t in caught_types {
        il.ldloc(2).tok(ISINST, t).br(BRTRUE, yes);
    }
    il.op(LDC_I4_0).br(BR, store);
    il.mark(yes);
    il.op(LDC_I4_1);
    il.mark(store);
    il.op(STIND_I4);
    il.op(LDC_I4_1).stloc(0).br(LEAVE, done);
    let handler_end = il.pos();
    il.mark(done);
    il.ldloc(0).op(RET);
    let code = il.finish();
    Method {
        flags: 0x0093,
        name: "DownloadForLoader",
        sig: sig(&[&[0x00, 0x05, 0x08], CHAR_PTR, &[0x0F, 0x08], CHAR_PTR_PTR, CHAR_PTR_PTR, &[0x0F, 0x08]]),
        params: vec!["url", "length", "typeName", "message", "caught"],
        body: body(
            6,
            locals,
            &code,
            &[Clause { try_start: try0, try_end: handler, handler_start: handler, handler_end, class_token: tr_exception }],
        ),
        unmanaged: true,
    }
}

/// `Bootstrap.CopyForLoader(destination)`: the last downloaded bytes.
fn copy_method(m: &mut Meta) -> Method {
    let copy = m.in_asm(
        SYSTEM_RUNTIME_INTEROPSERVICES,
        "System.Runtime.InteropServices",
        "Marshal",
        "Copy",
        vec![0x00, 0x04, 0x01, 0x1D, 0x05, 0x08, 0x18, 0x08],
    );
    let tr_object = m.type_token(SYSTEM_RUNTIME, "System", "Object");
    let mut il = Il::new();
    let done = il.label();
    let try0 = il.pos();
    il.tok(LDSFLD, FD_BYTES).op(LDC_I4_0).op(LDARG_0).tok(LDSFLD, FD_BYTES).op(LDLEN).op(CONV_I4).tok(CALL, copy);
    il.op(LDNULL).tok(STSFLD, FD_BYTES).br(LEAVE, done);
    let handler = il.pos();
    il.op(POP).br(LEAVE, done);
    let handler_end = il.pos();
    il.mark(done);
    il.op(RET);
    let code = il.finish();
    Method {
        flags: 0x0093,
        name: "CopyForLoader",
        sig: vec![0x00, 0x01, 0x01, 0x0F, 0x05],
        params: vec!["destination"],
        body: body(
            5,
            0,
            &code,
            &[Clause { try_start: try0, try_end: handler, handler_start: handler, handler_end, class_token: tr_object }],
        ),
        unmanaged: true,
    }
}

/// `Bootstrap.DescribeForLoader(text, stackTrace)`: `ToString()` and
/// `StackTrace` of the exception `DownloadForLoader` kept, which is released.
fn describe_method(m: &mut Meta) -> Method {
    let to_string = m.rt("System", "Object", "ToString", vec![0x20, 0x00, 0x0E]);
    let get_stack_trace = m.rt("System", "Exception", "get_StackTrace", vec![0x20, 0x00, 0x0E]);
    let to_hglobal = m.in_asm(
        SYSTEM_RUNTIME_INTEROPSERVICES,
        "System.Runtime.InteropServices",
        "Marshal",
        "StringToHGlobalUni",
        vec![0x00, 0x01, 0x18, 0x0E],
    );
    let tr_object = m.type_token(SYSTEM_RUNTIME, "System", "Object");
    let mut il = Il::new();
    let (done, none) = (il.label(), il.label());
    let try0 = il.pos();
    il.tok(LDSFLD, FD_ERROR).br(BRFALSE, none);
    il.op(LDARG_0).tok(LDSFLD, FD_ERROR).tok(CALLVIRT, to_string).tok(CALL, to_hglobal).op(STIND_I);
    il.op(LDARG_1).tok(LDSFLD, FD_ERROR).tok(CALLVIRT, get_stack_trace).tok(CALL, to_hglobal).op(STIND_I);
    il.op(LDNULL).tok(STSFLD, FD_ERROR);
    il.mark(none);
    il.br(LEAVE, done);
    let handler = il.pos();
    il.op(POP).br(LEAVE, done);
    let handler_end = il.pos();
    il.mark(done);
    il.op(RET);
    let code = il.finish();
    Method {
        flags: 0x0093,
        name: "DescribeForLoader",
        sig: sig(&[&[0x00, 0x02, 0x01], CHAR_PTR_PTR, CHAR_PTR_PTR]),
        params: vec!["text", "stackTrace"],
        body: body(
            3,
            0,
            &code,
            &[Clause { try_start: try0, try_end: handler, handler_start: handler, handler_end, class_token: tr_object }],
        ),
        unmanaged: true,
    }
}

/// `Bootstrap.WriteError(line)`: `try { Console.Error.WriteLine(line); }
/// catch { }` for a failure the loader reported.
fn write_error_method(m: &mut Meta) -> Method {
    let t_text_writer = m.class("System.IO", "TextWriter");
    let string_ctor = m.rt("System", "String", ".ctor", sig(&[&[0x20, 0x01, 0x01], CHAR_PTR]));
    let get_error = m.in_asm(SYSTEM_CONSOLE, "System", "Console", "get_Error", sig(&[&[0x00, 0x00], &t_text_writer]));
    let write_line = m.rt("System.IO", "TextWriter", "WriteLine", vec![0x20, 0x01, 0x01, 0x0E]);
    let tr_object = m.type_token(SYSTEM_RUNTIME, "System", "Object");
    let mut il = Il::new();
    let done = il.label();
    let try0 = il.pos();
    il.tok(CALL, get_error).op(LDARG_0).tok(NEWOBJ, string_ctor).tok(CALLVIRT, write_line).br(LEAVE, done);
    let handler = il.pos();
    il.op(POP).br(LEAVE, done);
    let handler_end = il.pos();
    il.mark(done);
    il.op(RET);
    let code = il.finish();
    Method {
        flags: 0x0093,
        name: "WriteError",
        sig: sig(&[&[0x00, 0x01, 0x01], CHAR_PTR]),
        params: vec!["line"],
        body: body(
            3,
            0,
            &code,
            &[Clause { try_start: try0, try_end: handler, handler_start: handler, handler_end, class_token: tr_object }],
        ),
        unmanaged: false,
    }
}

/// `UnityBaseLibraries.Download(client, uri)`, instruction for instruction
/// as Roslyn compiled the original (`UnityBaseLibraries.cs`).
fn download_method(m: &mut Meta) -> Method {
    let t_timespan = m.valuetype("System", "TimeSpan");
    let t_cts = m.class("System.Threading", "CancellationTokenSource");
    let t_ct = m.valuetype("System.Threading", "CancellationToken");
    let t_uri = m.class("System", "Uri");
    let t_stream = m.class("System.IO", "Stream");
    let t_memory_stream = m.class("System.IO", "MemoryStream");
    let t_client = m.class_in(SYSTEM_NET_HTTP, "System.Net.Http", "HttpClient");
    let t_response = m.class_in(SYSTEM_NET_HTTP, "System.Net.Http", "HttpResponseMessage");
    let t_content = m.class_in(SYSTEM_NET_HTTP, "System.Net.Http", "HttpContent");
    let t_headers = m.class_in(SYSTEM_NET_HTTP, "System.Net.Http.Headers", "HttpContentHeaders");
    let t_option = m.valuetype_in(SYSTEM_NET_HTTP, "System.Net.Http", "HttpCompletionOption");
    let t_status = m.valuetype_in(SYSTEM_NET_PRIMITIVES, "System.Net", "HttpStatusCode");
    let var0: &[u8] = &[0x13, 0x00];
    let task_response = m.generic(false, "System.Threading.Tasks", "Task`1", &[&t_response]);
    let task_stream = m.generic(false, "System.Threading.Tasks", "Task`1", &[&t_stream]);
    let awaiter_response = m.generic(true, "System.Runtime.CompilerServices", "TaskAwaiter`1", &[&t_response]);
    let awaiter_stream = m.generic(true, "System.Runtime.CompilerServices", "TaskAwaiter`1", &[&t_stream]);
    let awaiter_var = m.generic(true, "System.Runtime.CompilerServices", "TaskAwaiter`1", &[var0]);
    let nullable_long = m.generic(true, "System", "Nullable`1", &[&[0x0A]]);
    let value_task_int = m.generic(true, "System.Threading.Tasks", "ValueTask`1", &[&[0x08]]);
    let value_awaiter_int = m.generic(true, "System.Runtime.CompilerServices", "ValueTaskAwaiter`1", &[&[0x08]]);
    let value_awaiter_var = m.generic(true, "System.Runtime.CompilerServices", "ValueTaskAwaiter`1", &[var0]);
    let memory_byte = m.generic(true, "System", "Memory`1", &[&[0x05]]);
    let memory_mvar = m.generic(true, "System", "Memory`1", &[&[0x1E, 0x00]]);

    let from_seconds = m.rt("System", "TimeSpan", "FromSeconds", sig(&[&[0x00, 0x01], &t_timespan, &[0x0D]]));
    let cts_ctor = m.rt("System.Threading", "CancellationTokenSource", ".ctor", sig(&[&[0x20, 0x01, 0x01], &t_timespan]));
    let get_token = m.rt("System.Threading", "CancellationTokenSource", "get_Token", sig(&[&[0x20, 0x00], &t_ct]));
    let get_async =
        m.in_asm(SYSTEM_NET_HTTP, "System.Net.Http", "HttpClient", "GetAsync", sig(&[&[0x20, 0x03], &task_response, &t_uri, &t_option, &t_ct]));
    let await_response = m.spec_member(task_response.clone(), "GetAwaiter", sig(&[&[0x20, 0x00], &awaiter_var]));
    let result_response = m.spec_member(awaiter_response.clone(), "GetResult", vec![0x20, 0x00, 0x13, 0x00]);
    let get_status = m.in_asm(SYSTEM_NET_HTTP, "System.Net.Http", "HttpResponseMessage", "get_StatusCode", sig(&[&[0x20, 0x00], &t_status]));
    let ensure =
        m.in_asm(SYSTEM_NET_HTTP, "System.Net.Http", "HttpResponseMessage", "EnsureSuccessStatusCode", sig(&[&[0x20, 0x00], &t_response]));
    let get_content = m.in_asm(SYSTEM_NET_HTTP, "System.Net.Http", "HttpResponseMessage", "get_Content", sig(&[&[0x20, 0x00], &t_content]));
    let get_headers = m.in_asm(SYSTEM_NET_HTTP, "System.Net.Http", "HttpContent", "get_Headers", sig(&[&[0x20, 0x00], &t_headers]));
    let content_length = m.in_asm(
        SYSTEM_NET_HTTP,
        "System.Net.Http.Headers",
        "HttpContentHeaders",
        "get_ContentLength",
        sig(&[&[0x20, 0x00], &nullable_long]),
    );
    let value_or_default = m.spec_member(nullable_long.clone(), "GetValueOrDefault", vec![0x20, 0x00, 0x13, 0x00]);
    let has_value = m.spec_member(nullable_long.clone(), "get_HasValue", vec![0x20, 0x00, 0x02]);
    let ide_ctor = m.rt("System.IO", "InvalidDataException", ".ctor", vec![0x20, 0x01, 0x01, 0x0E]);
    let read_as_stream =
        m.in_asm(SYSTEM_NET_HTTP, "System.Net.Http", "HttpContent", "ReadAsStreamAsync", sig(&[&[0x20, 0x01], &task_stream, &t_ct]));
    let await_stream = m.spec_member(task_stream.clone(), "GetAwaiter", sig(&[&[0x20, 0x00], &awaiter_var]));
    let result_stream = m.spec_member(awaiter_stream.clone(), "GetResult", vec![0x20, 0x00, 0x13, 0x00]);
    let ms_ctor = m.rt("System.IO", "MemoryStream", ".ctor", vec![0x20, 0x00, 0x01]);
    let stream_length = m.rt("System.IO", "Stream", "get_Length", vec![0x20, 0x00, 0x0A]);
    let stream_write = m.rt("System.IO", "Stream", "Write", vec![0x20, 0x03, 0x01, 0x1D, 0x05, 0x08, 0x08]);
    let as_memory_ref =
        m.in_asm(SYSTEM_MEMORY, "System", "MemoryExtensions", "AsMemory", sig(&[&[0x10, 0x01, 0x01], &memory_mvar, &[0x1D, 0x1E, 0x00]]));
    let as_memory = m.methodspec(as_memory_ref, vec![0x0A, 0x01, 0x05]);
    let read_async = m.rt("System.IO", "Stream", "ReadAsync", sig(&[&[0x20, 0x02], &value_task_int, &memory_byte, &t_ct]));
    let value_await = m.spec_member(value_task_int.clone(), "GetAwaiter", sig(&[&[0x20, 0x00], &value_awaiter_var]));
    let value_result = m.spec_member(value_awaiter_int.clone(), "GetResult", vec![0x20, 0x00, 0x13, 0x00]);
    let to_array = m.rt("System.IO", "MemoryStream", "ToArray", vec![0x20, 0x00, 0x1D, 0x05]);
    let dispose = m.rt("System", "IDisposable", "Dispose", vec![0x20, 0x00, 0x01]);
    let tr_byte = m.type_token(SYSTEM_RUNTIME, "System", "Byte");
    let s_limit = m.heaps.user_string("Unity library archive exceeds the download limit.");
    const LIMIT: i32 = 64 * 1024 * 1024;

    let locals = m.standalone(sig(&[
        &[0x07, 0x0D],
        &t_cts,             // 0 timeout
        &t_response,        // 1 response
        &t_stream,          // 2 input
        &t_memory_stream,   // 3 output
        BYTE_ARRAY,         // 4 buffer
        &[0x08],            // 5 read
        &awaiter_response,  // 6
        BYTE_ARRAY,         // 7 result
        &nullable_long,     // 8
        &[0x0A],            // 9
        &awaiter_stream,    // 10
        &value_task_int,    // 11
        &value_awaiter_int, // 12
    ]));
    let mut il = Il::new();
    let (l46, l87, lbb, ld8, le3, ret) = (il.label(), il.label(), il.label(), il.label(), il.label(), il.label());
    let skips = [il.label(), il.label(), il.label(), il.label()];
    il.ldc_r8(15.0).tok(CALL, from_seconds).tok(NEWOBJ, cts_ctor).stloc(0);
    let try0 = il.pos();
    il.op(LDARG_0).op(LDARG_1).op(LDC_I4_1).ldloc(0).tok(CALLVIRT, get_token).tok(CALLVIRT, get_async);
    il.tok(CALLVIRT, await_response).stloc(6).ldloca(6).tok(CALL, result_response).stloc(1);
    let try1 = il.pos();
    il.ldloc(1).tok(CALLVIRT, get_status).ldc_i4(404).br(BNE_UN, l46);
    il.op(LDNULL).stloc(7).br(LEAVE, ret);
    il.mark(l46);
    il.ldloc(1).tok(CALLVIRT, ensure).op(POP);
    il.ldloc(1).tok(CALLVIRT, get_content).tok(CALLVIRT, get_headers).tok(CALLVIRT, content_length).stloc(8);
    il.ldc_i4(LIMIT).op(CONV_I8).stloc(9);
    il.ldloca(8).tok(CALL, value_or_default).ldloc(9).op(CGT).ldloca(8).tok(CALL, has_value).op(AND).br(BRFALSE, l87);
    il.tok(LDSTR, s_limit).tok(NEWOBJ, ide_ctor).op(THROW);
    il.mark(l87);
    il.ldloc(1).tok(CALLVIRT, get_content).ldloc(0).tok(CALLVIRT, get_token).tok(CALLVIRT, read_as_stream);
    il.tok(CALLVIRT, await_stream).stloc(10).ldloca(10).tok(CALL, result_stream).stloc(2);
    let try2 = il.pos();
    il.tok(NEWOBJ, ms_ctor).stloc(3);
    let try3 = il.pos();
    il.ldc_i4(81920).tok(NEWARR, tr_byte).stloc(4).br(BR, le3);
    il.mark(lbb);
    il.ldloc(3).tok(CALLVIRT, stream_length).ldloc(5).op(CONV_I8).op(ADD).ldc_i4(LIMIT).op(CONV_I8).br(BLE, ld8);
    il.tok(LDSTR, s_limit).tok(NEWOBJ, ide_ctor).op(THROW);
    il.mark(ld8);
    il.ldloc(3).ldloc(4).op(LDC_I4_0).ldloc(5).tok(CALLVIRT, stream_write);
    il.mark(le3);
    il.ldloc(2).ldloc(4).tok(CALL, as_memory).ldloc(0).tok(CALLVIRT, get_token).tok(CALLVIRT, read_async).stloc(11);
    il.ldloca(11).tok(CALL, value_await).stloc(12).ldloca(12).tok(CALL, value_result).op(DUP).stloc(5).br(BRTRUE, lbb);
    il.ldloc(3).tok(CALLVIRT, to_array).stloc(7).br(LEAVE, ret);
    // `finally { if (local != null) local.Dispose(); }`, innermost first.
    let mut handlers = Vec::new();
    for (local, skip) in [3u8, 2, 1, 0].into_iter().zip(skips) {
        let start = il.pos();
        il.ldloc(local).br(BRFALSE, skip).ldloc(local).tok(CALLVIRT, dispose);
        il.mark(skip);
        il.op(ENDFINALLY);
        handlers.push((start, il.pos()));
    }
    il.mark(ret);
    il.ldloc(7).op(RET);
    let code = il.finish();
    let clauses: Vec<Clause> = [try3, try2, try1, try0]
        .into_iter()
        .zip(handlers)
        .map(|(try_start, (handler_start, handler_end))| Clause {
            try_start,
            try_end: handler_start,
            handler_start,
            handler_end,
            class_token: 0,
        })
        .collect();
    Method {
        flags: 0x0091,
        name: "Download",
        sig: sig(&[&[0x00, 0x02], BYTE_ARRAY, &t_client, &t_uri]),
        params: vec!["client", "uri"],
        body: body(4, locals, &code, &clauses),
        unmanaged: false,
    }
}

/// The TypeDefs after `<Module>`, with their members, in row order.
fn build_types(m: &mut Meta) -> Vec<TypeDef> {
    let start = start_method(m);
    let bootstrap = vec![
        log_method(m),
        fail_method(m),
        report_method(m),
        load_from_method(m),
        load_by_name_method(m),
        write_error_method(m),
    ];
    let unity_base_libraries = vec![
        download_method(m),
        http_client_method(m),
        download_for_loader_method(m),
        copy_method(m),
        describe_method(m),
    ];
    let mut error_sig = vec![0x06];
    error_sig.extend(m.class("System", "Exception"));
    let mut client_sig = vec![0x06];
    client_sig.extend(m.class_in(SYSTEM_NET_HTTP, "System.Net.Http", "HttpClient"));
    vec![
        TypeDef { flags: 0x0010_0181, namespace: "Doorstop", name: "Entrypoint", methods: vec![start], fields: vec![] },
        TypeDef { flags: 0x0010_0180, namespace: "BepInEx.MetadataBootstrap", name: "Bootstrap", methods: bootstrap, fields: vec![] },
        TypeDef {
            flags: 0x0010_0180,
            namespace: "BepInEx.MetadataBootstrap",
            name: "UnityBaseLibraries",
            methods: unity_base_libraries,
            fields: vec![
                Field { flags: 0x0011, name: "s_client", sig: client_sig },
                Field { flags: 0x0011, name: "s_bytes", sig: vec![0x06, 0x1D, 0x05] },
                Field { flags: 0x0011, name: "s_error", sig: error_sig },
            ],
        },
    ]
}

// ------------------------------------------------------------------ image

fn u16le(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn u32le(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn pad(v: &mut Vec<u8>, align: usize) {
    while v.len() % align != 0 {
        v.push(0);
    }
}

const TEXT_RVA: u32 = 0x2000;
const IMAGE_BASE: u32 = 0x1000_0000;

/// The metadata block (root, streams) for `types`, whose methods are placed
/// at `method_rvas`. Every TypeRef, MemberRef, TypeSpec and MethodSpec exists
/// already.
fn metadata(m: &mut Meta, types: &[TypeDef], method_rvas: &[u32], mvid: [u8; 16]) -> Vec<u8> {
    let mut tables: Vec<(usize, u32, Vec<u8>)> = Vec::new(); // (table, rows, bytes)
    let assembly_attributes = std::mem::take(&mut m.assembly_attributes);
    let unmanaged_callers_only =
        m.in_asm(SYSTEM_RUNTIME_INTEROPSERVICES, "System.Runtime.InteropServices", "UnmanagedCallersOnlyAttribute", ".ctor", vec![0x20, 0x00, 0x01]);
    let typerefs = std::mem::take(&mut m.typerefs);
    let memberrefs = std::mem::take(&mut m.memberrefs);
    let typespecs = std::mem::take(&mut m.typespecs);
    let methodspecs = std::mem::take(&mut m.methodspecs);
    let sigs = std::mem::take(&mut m.sigs);
    let h = &mut m.heaps;

    // Module
    let mut module = Vec::new();
    u16le(&mut module, 0);
    let module_name = h.string("BepInEx.MetadataBootstrap.dll");
    u16le(&mut module, module_name as u16);
    h.guid.extend_from_slice(&mvid);
    u16le(&mut module, 1);
    u16le(&mut module, 0);
    u16le(&mut module, 0);
    tables.push((0x00, 1, module));

    // TypeRef
    let mut typeref = Vec::new();
    for t in &typerefs {
        u16le(&mut typeref, t.scope as u16);
        let name = h.string(t.name) as u16;
        let ns = h.string(t.namespace) as u16;
        u16le(&mut typeref, name);
        u16le(&mut typeref, ns);
    }
    tables.push((0x01, typerefs.len() as u32, typeref));

    // TypeDef: <Module>, then `types`, each owning the fields and methods
    // that follow its FieldList and MethodList.
    let object_row = typerefs.iter().position(|t| t.name == "Object" && t.namespace == "System").unwrap() as u32 + 1;
    let mut typedef = Vec::new();
    let (mut field_list, mut method_list) = (1u16, 1u16);
    let mut rows = vec![(0u32, "<Module>", "", 0u32, 1u16, 1u16)];
    for t in types {
        rows.push((t.flags, t.name, t.namespace, (object_row << 2) | TYPEREF_TAG, field_list, method_list));
        field_list += t.fields.len() as u16;
        method_list += t.methods.len() as u16;
    }
    for (flags, name, ns, extends, fields, methods) in &rows {
        u32le(&mut typedef, *flags);
        let n = h.string(name) as u16;
        let s = h.string(ns) as u16;
        u16le(&mut typedef, n);
        u16le(&mut typedef, s);
        u16le(&mut typedef, *extends as u16);
        u16le(&mut typedef, *fields);
        u16le(&mut typedef, *methods);
    }
    tables.push((0x02, rows.len() as u32, typedef));

    // Field
    let mut field = Vec::new();
    let mut field_rows = 0;
    for f in types.iter().flat_map(|t| &t.fields) {
        u16le(&mut field, f.flags);
        let n = h.string(f.name) as u16;
        let s = h.blob(&f.sig) as u16;
        u16le(&mut field, n);
        u16le(&mut field, s);
        field_rows += 1;
    }
    tables.push((0x04, field_rows, field));

    // MethodDef + Param
    let methods: Vec<&Method> = types.iter().flat_map(|t| &t.methods).collect();
    let mut methoddef = Vec::new();
    let mut param = Vec::new();
    let mut param_rows = 0u16;
    for (method, rva) in methods.iter().zip(method_rvas) {
        u32le(&mut methoddef, *rva);
        u16le(&mut methoddef, 0);
        u16le(&mut methoddef, method.flags);
        let n = h.string(method.name) as u16;
        let s = h.blob(&method.sig) as u16;
        u16le(&mut methoddef, n);
        u16le(&mut methoddef, s);
        u16le(&mut methoddef, param_rows + 1);
        for (i, p) in method.params.iter().enumerate() {
            u16le(&mut param, 0);
            u16le(&mut param, i as u16 + 1);
            let n = h.string(p) as u16;
            u16le(&mut param, n);
            param_rows += 1;
        }
    }
    tables.push((0x06, methods.len() as u32, methoddef));
    tables.push((0x08, u32::from(param_rows), param));

    // MemberRef
    let mut memberref = Vec::new();
    for r in &memberrefs {
        u16le(&mut memberref, r.parent as u16);
        let n = h.string(r.name) as u16;
        let s = h.blob(&r.sig) as u16;
        u16le(&mut memberref, n);
        u16le(&mut memberref, s);
    }
    tables.push((0x0A, memberrefs.len() as u32, memberref));

    // CustomAttribute (parent, constructor, value), sorted by parent.
    let assembly_parent = (1 << 5) | 14; // HasCustomAttribute: Assembly row 1
    let ctor_ref = |token: u32| ((token & 0xFF_FFFF) << 3) | 3; // CustomAttributeType: MemberRef
    let mut attributes: Vec<(u32, u32, Vec<u8>)> =
        assembly_attributes.into_iter().map(|(ctor, value)| (assembly_parent, ctor_ref(ctor), value)).collect();
    for (row, method) in methods.iter().enumerate() {
        if method.unmanaged {
            // HasCustomAttribute: MethodDef
            attributes.push(((row as u32 + 1) << 5, ctor_ref(unmanaged_callers_only), vec![1, 0, 0, 0]));
        }
    }
    attributes.sort_by_key(|a| a.0);
    let mut ca = Vec::new();
    for (parent, ctor, value) in &attributes {
        u16le(&mut ca, *parent as u16);
        u16le(&mut ca, *ctor as u16);
        let v = h.blob(value) as u16;
        u16le(&mut ca, v);
    }
    tables.push((0x0C, attributes.len() as u32, ca));

    // StandAloneSig
    let mut standalone = Vec::new();
    for s in &sigs {
        let b = h.blob(s) as u16;
        u16le(&mut standalone, b);
    }
    tables.push((0x11, sigs.len() as u32, standalone));

    // TypeSpec
    let mut typespec = Vec::new();
    for s in &typespecs {
        let b = h.blob(s) as u16;
        u16le(&mut typespec, b);
    }
    tables.push((0x1B, typespecs.len() as u32, typespec));

    // Assembly
    let mut assembly = Vec::new();
    u32le(&mut assembly, 0x8004); // SHA1
    for v in [1u16, 0, 0, 0] {
        u16le(&mut assembly, v);
    }
    u32le(&mut assembly, 0);
    u16le(&mut assembly, 0); // public key
    let n = h.string("BepInEx.MetadataBootstrap") as u16;
    u16le(&mut assembly, n);
    u16le(&mut assembly, 0);
    tables.push((0x20, 1, assembly));

    // AssemblyRef
    let mut asmref = Vec::new();
    for (name, key) in ASSEMBLY_REFS {
        for v in [6u16, 0, 0, 0] {
            u16le(&mut asmref, v);
        }
        u32le(&mut asmref, 0);
        let token = h.blob(&key) as u16;
        u16le(&mut asmref, token);
        let n = h.string(name) as u16;
        u16le(&mut asmref, n);
        u16le(&mut asmref, 0);
        u16le(&mut asmref, 0);
    }
    tables.push((0x23, ASSEMBLY_REFS.len() as u32, asmref));

    // MethodSpec
    let mut methodspec = Vec::new();
    for (method, instantiation) in &methodspecs {
        u16le(&mut methodspec, *method as u16);
        let b = h.blob(instantiation) as u16;
        u16le(&mut methodspec, b);
    }
    tables.push((0x2B, methodspecs.len() as u32, methodspec));

    // #~
    let mut t = Vec::new();
    u32le(&mut t, 0);
    t.extend_from_slice(&[2, 0, 0, 1]);
    let mut valid = 0u64;
    for (i, rows, _) in &tables {
        if *rows > 0 {
            valid |= 1 << i;
        }
    }
    t.extend_from_slice(&valid.to_le_bytes());
    t.extend_from_slice(&0x0000_1600_3301_FA00u64.to_le_bytes());
    for (_, rows, _) in &tables {
        if *rows > 0 {
            u32le(&mut t, *rows);
        }
    }
    for (_, rows, bytes) in &tables {
        if *rows > 0 {
            t.extend_from_slice(bytes);
        }
    }
    pad(&mut t, 4);
    pad(&mut h.strings, 4);
    pad(&mut h.us, 4);
    pad(&mut h.blob, 4);

    // Root and stream headers.
    let version = b"v4.0.30319\0\0";
    let mut md = Vec::new();
    u32le(&mut md, 0x424A_5342);
    u16le(&mut md, 1);
    u16le(&mut md, 1);
    u32le(&mut md, 0);
    u32le(&mut md, version.len() as u32);
    md.extend_from_slice(version);
    u16le(&mut md, 0);
    u16le(&mut md, 5);
    let streams: [(&[u8], &Vec<u8>); 5] =
        [(b"#~\0\0", &t), (b"#Strings\0\0\0\0", &h.strings), (b"#US\0", &h.us), (b"#GUID\0\0\0", &h.guid), (b"#Blob\0\0\0", &h.blob)];
    let headers_len: usize = streams.iter().map(|(n, _)| 8 + n.len()).sum();
    let mut offset = md.len() + headers_len;
    for (name, data) in &streams {
        u32le(&mut md, offset as u32);
        u32le(&mut md, data.len() as u32);
        md.extend_from_slice(name);
        offset += data.len();
    }
    for (_, data) in &streams {
        md.extend_from_slice(data);
    }
    md
}

/// A custom attribute blob with one string constructor argument and no
/// named arguments.
fn string_attribute(value: &str) -> Vec<u8> {
    let mut v = vec![1, 0];
    v.extend(compressed(value.len() as u32));
    v.extend_from_slice(value.as_bytes());
    v.extend_from_slice(&[0, 0]);
    v
}

/// The original assembly's attributes, values and order (`dotnet build -c
/// Release` of `MetadataBootstrap.csproj`, as shipped).
fn assembly_attributes(m: &mut Meta) {
    let string_ctor = vec![0x20, 0x01, 0x01, 0x0E];
    let add = |m: &mut Meta, namespace: &'static str, name: &'static str, sig: Vec<u8>, value: Vec<u8>| {
        let ctor = m.rt(namespace, name, ".ctor", sig);
        m.assembly_attributes.push((ctor, value));
    };
    add(m, "System.Runtime.CompilerServices", "CompilationRelaxationsAttribute", vec![0x20, 0x01, 0x01, 0x08], vec![1, 0, 8, 0, 0, 0, 0, 0]);
    let mut wrap = vec![1, 0, 1, 0, 0x54, 0x02];
    wrap.extend(compressed(22));
    wrap.extend_from_slice(b"WrapNonExceptionThrows");
    wrap.push(1);
    add(m, "System.Runtime.CompilerServices", "RuntimeCompatibilityAttribute", vec![0x20, 0x00, 0x01], wrap);
    let debuggable = m.typeref(SYSTEM_RUNTIME, "System.Diagnostics", "DebuggableAttribute");
    let modes = m.nested_typeref(debuggable, "DebuggingModes");
    let mut sig = vec![0x20, 0x01, 0x01, 0x11];
    sig.extend(compressed((modes << 2) | TYPEREF_TAG));
    let ctor = m.member(debuggable, ".ctor", sig);
    m.assembly_attributes.push((ctor, vec![1, 0, 2, 0, 0, 0, 0, 0])); // DebuggingModes.IgnoreSymbolStoreSequencePoints
    for friend in ["MetadataBootstrap.Tests", "UnityBaseLibraries.Tests"] {
        add(m, "System.Runtime.CompilerServices", "InternalsVisibleToAttribute", string_ctor.clone(), string_attribute(friend));
    }
    let mut framework = vec![1, 0];
    framework.extend(compressed(24));
    framework.extend_from_slice(b".NETCoreApp,Version=v6.0");
    framework.extend_from_slice(&[1, 0, 0x54, 0x0E]);
    framework.extend(compressed(20));
    framework.extend_from_slice(b"FrameworkDisplayName");
    framework.extend(compressed(8));
    framework.extend_from_slice(b".NET 6.0");
    add(m, "System.Runtime.Versioning", "TargetFrameworkAttribute", string_ctor.clone(), framework);
    for (name, value) in [
        ("AssemblyCompanyAttribute", "BepInEx.MetadataBootstrap"),
        ("AssemblyConfigurationAttribute", "Release"),
        ("AssemblyFileVersionAttribute", "1.0.0.0"),
        ("AssemblyInformationalVersionAttribute", INFORMATIONAL_VERSION),
        ("AssemblyProductAttribute", "BepInEx.MetadataBootstrap"),
        ("AssemblyTitleAttribute", "BepInEx.MetadataBootstrap"),
    ] {
        add(m, "System.Reflection", name, string_ctor.clone(), string_attribute(value));
    }
}

/// The original's `AssemblyInformationalVersion` (SourceLink adds the
/// CarX-Modding commit it was built from).
const INFORMATIONAL_VERSION: &str = "1.0.0+0682acd80a48c72e556264daa4da6566bc2bb9ff";

/// Builds the whole PE image with the given MVID and time stamp.
fn image(mvid: [u8; 16], time_stamp: u32) -> Vec<u8> {
    let mut meta = Meta::new();
    // System.Object first, as the base type of the classes.
    meta.typeref(SYSTEM_RUNTIME, "System", "Object");
    assembly_attributes(&mut meta);
    let types = build_types(&mut meta);

    // .text layout: IAT (8), CLI header (72), bodies, metadata, imports, stub.
    let iat_rva = TEXT_RVA;
    let cli_rva = TEXT_RVA + 8;
    let mut text = vec![0u8; 8 + 72];
    let mut method_rvas = Vec::new();
    for method in types.iter().flat_map(|t| &t.methods) {
        pad(&mut text, 4);
        method_rvas.push(TEXT_RVA + text.len() as u32);
        text.extend_from_slice(&method.body);
    }
    pad(&mut text, 4);
    let md = metadata(&mut meta, &types, &method_rvas, mvid);
    let md_rva = TEXT_RVA + text.len() as u32;
    text.extend_from_slice(&md);
    pad(&mut text, 4);
    // Import directory, import lookup table, hint/name, DLL name.
    let import_rva = TEXT_RVA + text.len() as u32;
    let ilt_rva = import_rva + 40;
    let hint_rva = ilt_rva + 8;
    let dll_name_rva = hint_rva + 14;
    u32le(&mut text, ilt_rva);
    u32le(&mut text, 0);
    u32le(&mut text, 0);
    u32le(&mut text, dll_name_rva);
    u32le(&mut text, iat_rva);
    text.extend_from_slice(&[0; 20]);
    u32le(&mut text, hint_rva);
    u32le(&mut text, 0);
    u16le(&mut text, 0);
    text.extend_from_slice(b"_CorDllMain\0");
    text.extend_from_slice(b"mscoree.dll\0");
    // Entry stub `jmp dword ptr [IAT]`, the operand 4-aligned.
    while (text.len() + 2) % 4 != 0 {
        text.push(0);
    }
    let stub_rva = TEXT_RVA + text.len() as u32;
    text.extend_from_slice(&[0xFF, 0x25]);
    u32le(&mut text, IMAGE_BASE + iat_rva);
    let fixup_rva = stub_rva + 2;
    let text_virtual = text.len() as u32;
    // IAT and CLI header.
    text[0..4].copy_from_slice(&hint_rva.to_le_bytes());
    let mut cli = Vec::new();
    u32le(&mut cli, 72);
    u16le(&mut cli, 2);
    u16le(&mut cli, 5);
    u32le(&mut cli, md_rva);
    u32le(&mut cli, md.len() as u32);
    u32le(&mut cli, 1); // COMIMAGE_FLAGS_ILONLY
    cli.resize(72, 0);
    text[8..80].copy_from_slice(&cli);
    let _ = cli_rva;
    pad(&mut text, 0x200);

    // .rsrc: the original's resource directory and VS_VERSIONINFO; its one
    // data entry holds an RVA into the section.
    let rsrc_rva = TEXT_RVA + align(text_virtual, 0x2000);
    let mut rsrc = VERSION_RESOURCE.to_vec();
    let data_at = u32::from_le_bytes([rsrc[0x48], rsrc[0x49], rsrc[0x4A], rsrc[0x4B]]) - ORIGINAL_RSRC_RVA;
    rsrc[0x48..0x4C].copy_from_slice(&(rsrc_rva + data_at).to_le_bytes());
    let rsrc_virtual = rsrc.len() as u32;
    pad(&mut rsrc, 0x200);

    let reloc_rva = rsrc_rva + align(rsrc_virtual, 0x2000);
    let page = fixup_rva & !0xFFF;
    let mut reloc = Vec::new();
    u32le(&mut reloc, page);
    u32le(&mut reloc, 12);
    u16le(&mut reloc, 0x3000 | (fixup_rva - page) as u16);
    u16le(&mut reloc, 0);
    let reloc_virtual = reloc.len() as u32;
    pad(&mut reloc, 0x200);
    let size_of_image = reloc_rva + align(reloc_virtual, 0x2000);

    // Headers.
    let mut pe = Vec::new();
    pe.extend_from_slice(&DOS_HEADER);
    pe.extend_from_slice(b"PE\0\0");
    u16le(&mut pe, 0x014C);
    u16le(&mut pe, 3);
    u32le(&mut pe, time_stamp);
    u32le(&mut pe, 0);
    u32le(&mut pe, 0);
    u16le(&mut pe, 0xE0);
    u16le(&mut pe, 0x2022);
    // Optional header (PE32).
    u16le(&mut pe, 0x010B);
    pe.extend_from_slice(&[48, 0]);
    u32le(&mut pe, text.len() as u32); // SizeOfCode
    u32le(&mut pe, (rsrc.len() + reloc.len()) as u32); // SizeOfInitializedData
    u32le(&mut pe, 0);
    u32le(&mut pe, stub_rva);
    u32le(&mut pe, TEXT_RVA);
    u32le(&mut pe, rsrc_rva); // BaseOfData
    u32le(&mut pe, IMAGE_BASE);
    u32le(&mut pe, 0x2000);
    u32le(&mut pe, 0x200);
    for v in [4u16, 0, 0, 0, 4, 0] {
        u16le(&mut pe, v);
    }
    u32le(&mut pe, 0);
    u32le(&mut pe, size_of_image);
    u32le(&mut pe, 0x200);
    u32le(&mut pe, 0);
    u16le(&mut pe, 3); // Windows CUI
    u16le(&mut pe, 0x8560);
    for v in [0x10_0000u32, 0x1000, 0x10_0000, 0x1000, 0, 16] {
        u32le(&mut pe, v);
    }
    let mut dirs = [(0u32, 0u32); 16];
    dirs[1] = (import_rva, 40 + 8 + 14 + 12); // directory, ILT, hint/name, DLL name
    dirs[2] = (rsrc_rva, rsrc_virtual);
    dirs[5] = (reloc_rva, reloc_virtual);
    dirs[12] = (iat_rva, 8);
    dirs[14] = (cli_rva, 72);
    for (rva, size) in dirs {
        u32le(&mut pe, rva);
        u32le(&mut pe, size);
    }
    let rsrc_at = 0x200 + text.len() as u32;
    let reloc_at = rsrc_at + rsrc.len() as u32;
    for (name, va, virtual_size, raw_size, raw_at, flags) in [
        (*b".text\0\0\0", TEXT_RVA, text_virtual, text.len() as u32, 0x200u32, 0x6000_0020u32),
        (*b".rsrc\0\0\0", rsrc_rva, rsrc_virtual, rsrc.len() as u32, rsrc_at, 0x4000_0040),
        (*b".reloc\0\0", reloc_rva, reloc_virtual, reloc.len() as u32, reloc_at, 0x4200_0040),
    ] {
        pe.extend_from_slice(&name);
        u32le(&mut pe, virtual_size);
        u32le(&mut pe, va);
        u32le(&mut pe, raw_size);
        u32le(&mut pe, raw_at);
        u32le(&mut pe, 0);
        u32le(&mut pe, 0);
        u16le(&mut pe, 0);
        u16le(&mut pe, 0);
        u32le(&mut pe, flags);
    }
    pad(&mut pe, 0x200);
    pe.extend_from_slice(&text);
    pe.extend_from_slice(&rsrc);
    pe.extend_from_slice(&reloc);
    pe
}

fn align(v: u32, a: u32) -> u32 {
    v.div_ceil(a) * a
}

/// The `.rsrc` section RVA in the original DLL, which its data entry's
/// `OffsetToData` (at 0x48) is relative to.
const ORIGINAL_RSRC_RVA: u32 = 0x1C000;

/// The `.rsrc` section of the game's `BepInEx.MetadataBootstrap.dll`
/// (1040 bytes): one RT_VERSION resource, language neutral, whose
/// VS_VERSIONINFO names BepInEx.MetadataBootstrap 1.0.0.0, product version
/// `1.0.0+0682acd80a48c72e556264daa4da6566bc2bb9ff`.
const VERSION_RESOURCE: [u8; 1040] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x10, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x80,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x80,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00, 0x00,
    0x58, 0xC0, 0x01, 0x00, 0xB4, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xB4, 0x03, 0x34, 0x00, 0x00, 0x00, 0x56, 0x00,
    0x53, 0x00, 0x5F, 0x00, 0x56, 0x00, 0x45, 0x00, 0x52, 0x00, 0x53, 0x00, 0x49, 0x00, 0x4F, 0x00, 0x4E, 0x00, 0x5F, 0x00, 0x49, 0x00, 0x4E, 0x00,
    0x46, 0x00, 0x4F, 0x00, 0x00, 0x00, 0x00, 0x00, 0xBD, 0x04, 0xEF, 0xFE, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x44, 0x00, 0x00, 0x00, 0x01, 0x00, 0x56, 0x00, 0x61, 0x00, 0x72, 0x00,
    0x46, 0x00, 0x69, 0x00, 0x6C, 0x00, 0x65, 0x00, 0x49, 0x00, 0x6E, 0x00, 0x66, 0x00, 0x6F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x00, 0x04, 0x00,
    0x00, 0x00, 0x54, 0x00, 0x72, 0x00, 0x61, 0x00, 0x6E, 0x00, 0x73, 0x00, 0x6C, 0x00, 0x61, 0x00, 0x74, 0x00, 0x69, 0x00, 0x6F, 0x00, 0x6E, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xB0, 0x04, 0x14, 0x03, 0x00, 0x00, 0x01, 0x00, 0x53, 0x00, 0x74, 0x00, 0x72, 0x00, 0x69, 0x00, 0x6E, 0x00,
    0x67, 0x00, 0x46, 0x00, 0x69, 0x00, 0x6C, 0x00, 0x65, 0x00, 0x49, 0x00, 0x6E, 0x00, 0x66, 0x00, 0x6F, 0x00, 0x00, 0x00, 0xF0, 0x02, 0x00, 0x00,
    0x01, 0x00, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0x34, 0x00, 0x62, 0x00, 0x30, 0x00, 0x00, 0x00, 0x54, 0x00, 0x1A, 0x00,
    0x01, 0x00, 0x43, 0x00, 0x6F, 0x00, 0x6D, 0x00, 0x70, 0x00, 0x61, 0x00, 0x6E, 0x00, 0x79, 0x00, 0x4E, 0x00, 0x61, 0x00, 0x6D, 0x00, 0x65, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x42, 0x00, 0x65, 0x00, 0x70, 0x00, 0x49, 0x00, 0x6E, 0x00, 0x45, 0x00, 0x78, 0x00, 0x2E, 0x00, 0x4D, 0x00, 0x65, 0x00,
    0x74, 0x00, 0x61, 0x00, 0x64, 0x00, 0x61, 0x00, 0x74, 0x00, 0x61, 0x00, 0x42, 0x00, 0x6F, 0x00, 0x6F, 0x00, 0x74, 0x00, 0x73, 0x00, 0x74, 0x00,
    0x72, 0x00, 0x61, 0x00, 0x70, 0x00, 0x00, 0x00, 0x5C, 0x00, 0x1A, 0x00, 0x01, 0x00, 0x46, 0x00, 0x69, 0x00, 0x6C, 0x00, 0x65, 0x00, 0x44, 0x00,
    0x65, 0x00, 0x73, 0x00, 0x63, 0x00, 0x72, 0x00, 0x69, 0x00, 0x70, 0x00, 0x74, 0x00, 0x69, 0x00, 0x6F, 0x00, 0x6E, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x42, 0x00, 0x65, 0x00, 0x70, 0x00, 0x49, 0x00, 0x6E, 0x00, 0x45, 0x00, 0x78, 0x00, 0x2E, 0x00, 0x4D, 0x00, 0x65, 0x00, 0x74, 0x00, 0x61, 0x00,
    0x64, 0x00, 0x61, 0x00, 0x74, 0x00, 0x61, 0x00, 0x42, 0x00, 0x6F, 0x00, 0x6F, 0x00, 0x74, 0x00, 0x73, 0x00, 0x74, 0x00, 0x72, 0x00, 0x61, 0x00,
    0x70, 0x00, 0x00, 0x00, 0x30, 0x00, 0x08, 0x00, 0x01, 0x00, 0x46, 0x00, 0x69, 0x00, 0x6C, 0x00, 0x65, 0x00, 0x56, 0x00, 0x65, 0x00, 0x72, 0x00,
    0x73, 0x00, 0x69, 0x00, 0x6F, 0x00, 0x6E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x31, 0x00, 0x2E, 0x00, 0x30, 0x00, 0x2E, 0x00, 0x30, 0x00, 0x2E, 0x00,
    0x30, 0x00, 0x00, 0x00, 0x5C, 0x00, 0x1E, 0x00, 0x01, 0x00, 0x49, 0x00, 0x6E, 0x00, 0x74, 0x00, 0x65, 0x00, 0x72, 0x00, 0x6E, 0x00, 0x61, 0x00,
    0x6C, 0x00, 0x4E, 0x00, 0x61, 0x00, 0x6D, 0x00, 0x65, 0x00, 0x00, 0x00, 0x42, 0x00, 0x65, 0x00, 0x70, 0x00, 0x49, 0x00, 0x6E, 0x00, 0x45, 0x00,
    0x78, 0x00, 0x2E, 0x00, 0x4D, 0x00, 0x65, 0x00, 0x74, 0x00, 0x61, 0x00, 0x64, 0x00, 0x61, 0x00, 0x74, 0x00, 0x61, 0x00, 0x42, 0x00, 0x6F, 0x00,
    0x6F, 0x00, 0x74, 0x00, 0x73, 0x00, 0x74, 0x00, 0x72, 0x00, 0x61, 0x00, 0x70, 0x00, 0x2E, 0x00, 0x64, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x00, 0x00,
    0x28, 0x00, 0x02, 0x00, 0x01, 0x00, 0x4C, 0x00, 0x65, 0x00, 0x67, 0x00, 0x61, 0x00, 0x6C, 0x00, 0x43, 0x00, 0x6F, 0x00, 0x70, 0x00, 0x79, 0x00,
    0x72, 0x00, 0x69, 0x00, 0x67, 0x00, 0x68, 0x00, 0x74, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x64, 0x00, 0x1E, 0x00, 0x01, 0x00, 0x4F, 0x00,
    0x72, 0x00, 0x69, 0x00, 0x67, 0x00, 0x69, 0x00, 0x6E, 0x00, 0x61, 0x00, 0x6C, 0x00, 0x46, 0x00, 0x69, 0x00, 0x6C, 0x00, 0x65, 0x00, 0x6E, 0x00,
    0x61, 0x00, 0x6D, 0x00, 0x65, 0x00, 0x00, 0x00, 0x42, 0x00, 0x65, 0x00, 0x70, 0x00, 0x49, 0x00, 0x6E, 0x00, 0x45, 0x00, 0x78, 0x00, 0x2E, 0x00,
    0x4D, 0x00, 0x65, 0x00, 0x74, 0x00, 0x61, 0x00, 0x64, 0x00, 0x61, 0x00, 0x74, 0x00, 0x61, 0x00, 0x42, 0x00, 0x6F, 0x00, 0x6F, 0x00, 0x74, 0x00,
    0x73, 0x00, 0x74, 0x00, 0x72, 0x00, 0x61, 0x00, 0x70, 0x00, 0x2E, 0x00, 0x64, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x00, 0x00, 0x54, 0x00, 0x1A, 0x00,
    0x01, 0x00, 0x50, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x64, 0x00, 0x75, 0x00, 0x63, 0x00, 0x74, 0x00, 0x4E, 0x00, 0x61, 0x00, 0x6D, 0x00, 0x65, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x42, 0x00, 0x65, 0x00, 0x70, 0x00, 0x49, 0x00, 0x6E, 0x00, 0x45, 0x00, 0x78, 0x00, 0x2E, 0x00, 0x4D, 0x00, 0x65, 0x00,
    0x74, 0x00, 0x61, 0x00, 0x64, 0x00, 0x61, 0x00, 0x74, 0x00, 0x61, 0x00, 0x42, 0x00, 0x6F, 0x00, 0x6F, 0x00, 0x74, 0x00, 0x73, 0x00, 0x74, 0x00,
    0x72, 0x00, 0x61, 0x00, 0x70, 0x00, 0x00, 0x00, 0x82, 0x00, 0x2F, 0x00, 0x01, 0x00, 0x50, 0x00, 0x72, 0x00, 0x6F, 0x00, 0x64, 0x00, 0x75, 0x00,
    0x63, 0x00, 0x74, 0x00, 0x56, 0x00, 0x65, 0x00, 0x72, 0x00, 0x73, 0x00, 0x69, 0x00, 0x6F, 0x00, 0x6E, 0x00, 0x00, 0x00, 0x31, 0x00, 0x2E, 0x00,
    0x30, 0x00, 0x2E, 0x00, 0x30, 0x00, 0x2B, 0x00, 0x30, 0x00, 0x36, 0x00, 0x38, 0x00, 0x32, 0x00, 0x61, 0x00, 0x63, 0x00, 0x64, 0x00, 0x38, 0x00,
    0x30, 0x00, 0x61, 0x00, 0x34, 0x00, 0x38, 0x00, 0x63, 0x00, 0x37, 0x00, 0x32, 0x00, 0x65, 0x00, 0x35, 0x00, 0x35, 0x00, 0x36, 0x00, 0x32, 0x00,
    0x36, 0x00, 0x34, 0x00, 0x64, 0x00, 0x61, 0x00, 0x61, 0x00, 0x34, 0x00, 0x64, 0x00, 0x61, 0x00, 0x36, 0x00, 0x35, 0x00, 0x36, 0x00, 0x36, 0x00,
    0x62, 0x00, 0x63, 0x00, 0x32, 0x00, 0x62, 0x00, 0x62, 0x00, 0x39, 0x00, 0x66, 0x00, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x08, 0x00,
    0x01, 0x00, 0x41, 0x00, 0x73, 0x00, 0x73, 0x00, 0x65, 0x00, 0x6D, 0x00, 0x62, 0x00, 0x6C, 0x00, 0x79, 0x00, 0x20, 0x00, 0x56, 0x00, 0x65, 0x00,
    0x72, 0x00, 0x73, 0x00, 0x69, 0x00, 0x6F, 0x00, 0x6E, 0x00, 0x00, 0x00, 0x31, 0x00, 0x2E, 0x00, 0x30, 0x00, 0x2E, 0x00, 0x30, 0x00, 0x2E, 0x00,
    0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// The standard DOS header and stub ("This program cannot be run in DOS mode.").
const DOS_HEADER: [u8; 128] = [
    0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xB8, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C,
    0xCD, 0x21, 0x54, 0x68, 0x69, 0x73, 0x20, 0x70, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x20, 0x63, 0x61, 0x6E, 0x6E,
    0x6F, 0x74, 0x20, 0x62, 0x65, 0x20, 0x72, 0x75, 0x6E, 0x20, 0x69, 0x6E, 0x20, 0x44, 0x4F, 0x53, 0x20, 0x6D, 0x6F,
    0x64, 0x65, 0x2E, 0x0D, 0x0D, 0x0A, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// The shim's bytes: deterministic, with the MVID and PE time stamp taken
/// from the SHA-256 of the image built with zeros in both.
pub fn bootstrap_dll() -> Vec<u8> {
    let draft = image([0; 16], 0);
    let hash = sha256_hex(&draft);
    let bytes: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&hash[2 * i..2 * i + 2], 16).unwrap()).collect();
    let mut mvid = [0u8; 16];
    mvid.copy_from_slice(&bytes[..16]);
    // RFC 4122 version 4 / variant bits, as Roslyn sets on its content GUID.
    mvid[7] = (mvid[7] & 0x0F) | 0x40;
    mvid[8] = (mvid[8] & 0x3F) | 0x80;
    let stamp = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]) | 0x8000_0000;
    image(mvid, stamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_parses_as_the_bootstrap_assembly() {
        let a = bootstrap_dll();
        assert_eq!(a, bootstrap_dll());
        assert_eq!(carx_loader::clrmeta::validate_managed_assembly(&a).unwrap(), "BepInEx.MetadataBootstrap");
        assert_eq!(carx_loader::clrmeta::load_from_check(&a), Ok(()));
        assert_eq!(a.len() % 0x200, 0);
    }
}
