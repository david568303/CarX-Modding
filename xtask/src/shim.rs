//! Emits `BepInEx.MetadataBootstrap.dll`: a minimal .NET assembly (PE32,
//! ILONLY, AnyCPU) that takes the place of the original C# bootstrap the CarX
//! package's `doorstop_config.ini` targets. Doorstop (the Rust loader) runs
//! its `Doorstop.Entrypoint.Start` exactly as UnityDoorstop runs any target.
//!
//! # What it implements
//!
//! The managed part of `CarX-Modding/src/MetadataBootstrap/Entrypoint.cs`
//! and `Bootstrap.Log` from `Bootstrap.cs`, with the same namespaces, type
//! names, method names and parameter names, so .NET stack traces of
//! managed-side failures print the same frames (no PDB is shipped, as before):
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
//!             // C#: BootstrapContext.FromEnvironment, the Unity version check,
//!             // UnityBaseLibraries.Prepare, Log("Preparing metadata before
//!             // BepInEx startup."), Bootstrap.Prepare. Here: one call into the
//!             // loader (CoreCLR property CARX_BOOTSTRAP_API, a hex address),
//!             // which logs its own failures as this catch does and returns 0.
//!             if (!ulong.TryParse(AppContext.GetData("CARX_BOOTSTRAP_API") as string,
//!                     NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var api))
//!                 throw new InvalidOperationException("The CarX loader did not supply its bootstrap entry point (CARX_BOOTSTRAP_API).");
//!             char* nativeLog, nativeAssembly;
//!             if (((delegate* unmanaged[Stdcall]<nint, char**, char**, int>)api)(
//!                     (nint)(delegate* unmanaged<char*, char**, char**, char**, int>)&Bootstrap.LoadAssemblyForLoader,
//!                     &nativeLog, &nativeAssembly) == 0)
//!                 return;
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
//!         catch (Exception error)
//!         {
//!             var actual = error is TargetInvocationException { InnerException: not null } invocation
//!                 ? invocation.InnerException : error;
//!             var message = "BepInEx metadata preparation failed; the plugin loader was not started. " + actual;
//!             try
//!             {
//!                 logPath ??= Path.Combine(Environment.CurrentDirectory, "metadata-bootstrap.log");
//!                 BepInEx.MetadataBootstrap.Bootstrap.Log(logPath, message);
//!             }
//!             catch { }
//!             try { Console.Error.WriteLine(message); } catch { }
//!         }
//!     }
//! }
//!
//! namespace BepInEx.MetadataBootstrap;
//! internal static class Bootstrap
//! {
//!     internal static void Log(string path, string message)
//!     {
//!         Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
//!         File.AppendAllText(path, $"[{DateTimeOffset.Now:O}] {message}{Environment.NewLine}", new UTF8Encoding(false));
//!     }
//!
//!     // Bootstrap.RunDecoder's Assembly.LoadFrom(Iced.dll), for the loader:
//!     // 0 when it loads; otherwise 1 with the exception's type full name,
//!     // Message, (FileNotFound/FileLoad/BadImageFormat) FileName and
//!     // StackTrace as Marshal.StringToHGlobalUni strings that the loader owns
//!     // afterwards.
//!     [UnmanagedCallersOnly]
//!     internal static int LoadAssemblyForLoader(char* path, char** typeName, char** message, char** fileName, char** stackTrace) { ... }
//! }
//! ```
//!
//! The file existence check and `DOORSTOP_INVOKE_DLL_PATH` are done here, in
//! `Start`, rather than in the loader: their failure then has the original's
//! exact text and frame (`at Doorstop.Entrypoint.Start()`).
//!
//! # Encoding
//!
//! The layout follows what Roslyn emits for a `net6.0` class library:
//! `.text` holds the import address table, the CLI header, the method bodies
//! (fat headers, exception clauses), the metadata, the import directory for
//! `mscoree.dll!_CorDllMain` and the entry stub; `.reloc` fixes the stub.
//! References are `System.Runtime`, `System.Console`,
//! `System.Text.Encoding.Extensions` and `System.Runtime.InteropServices`
//! 6.0.0.0 (token `b03f5f7f11d50a3a`), where the .NET 6 reference assemblies
//! put each type. The bytes are deterministic: the module MVID and the PE
//! time stamp are taken from the SHA-256 of the image built with zeros there.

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

struct TypeRef {
    scope: u32, // AssemblyRef row
    namespace: &'static str,
    name: &'static str,
}

struct MemberRef {
    parent: u32, // TypeRef row
    name: &'static str,
    sig: Vec<u8>,
}

struct Method {
    flags: u16,
    impl_flags: u16,
    name: &'static str,
    sig: Vec<u8>,
    params: Vec<&'static str>,
    body: Vec<u8>,
}

/// Table builder with name-based row lookup.
struct Meta {
    heaps: Heaps,
    typerefs: Vec<TypeRef>,
    memberrefs: Vec<MemberRef>,
    sigs: Vec<Vec<u8>>,
}

const SYSTEM_RUNTIME: u32 = 1;
const SYSTEM_CONSOLE: u32 = 2;
const SYSTEM_TEXT_ENCODING_EXTENSIONS: u32 = 3;
const SYSTEM_RUNTIME_INTEROPSERVICES: u32 = 4;
const ASSEMBLY_REFS: [&str; 4] =
    ["System.Runtime", "System.Console", "System.Text.Encoding.Extensions", "System.Runtime.InteropServices"];

impl Meta {
    /// The TypeRef row of `namespace.name` in assembly reference `scope`.
    fn typeref(&mut self, scope: u32, namespace: &'static str, name: &'static str) -> u32 {
        if let Some(i) = self.typerefs.iter().position(|t| t.namespace == namespace && t.name == name) {
            return i as u32 + 1;
        }
        self.typerefs.push(TypeRef { scope, namespace, name });
        self.typerefs.len() as u32
    }

    /// `CLASS` or `VALUETYPE` + TypeDefOrRef of a System.Runtime type.
    fn class(&mut self, namespace: &'static str, name: &'static str) -> Vec<u8> {
        let row = self.typeref(SYSTEM_RUNTIME, namespace, name);
        let mut v = vec![0x12];
        v.extend(compressed((row << 2) | TYPEREF_TAG));
        v
    }

    fn valuetype(&mut self, namespace: &'static str, name: &'static str) -> Vec<u8> {
        let row = self.typeref(SYSTEM_RUNTIME, namespace, name);
        let mut v = vec![0x11];
        v.extend(compressed((row << 2) | TYPEREF_TAG));
        v
    }

    /// The MemberRef token of `name` on `parent` with `sig`.
    fn member(&mut self, parent: u32, name: &'static str, sig: Vec<u8>) -> u32 {
        if let Some(i) = self.memberrefs.iter().position(|m| m.parent == parent && m.name == name && m.sig == sig) {
            return 0x0A00_0000 | (i as u32 + 1);
        }
        self.memberrefs.push(MemberRef { parent, name, sig });
        0x0A00_0000 | self.memberrefs.len() as u32
    }

    /// A member of a System.Runtime type.
    fn rt(&mut self, namespace: &'static str, type_name: &'static str, name: &'static str, sig: Vec<u8>) -> u32 {
        let parent = self.typeref(SYSTEM_RUNTIME, namespace, type_name);
        self.member(parent, name, sig)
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
const CASTCLASS: &[u8] = &[0x74];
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
const NOP: &[u8] = &[0x00];

/// One exception clause: `catch` of `class_token` (fat form).
struct Clause {
    try_start: usize,
    try_end: usize,
    handler_start: usize,
    handler_end: usize,
    class_token: u32,
}

/// A fat method body: header, code, then the exception clause section.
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
            out.extend_from_slice(&0u32.to_le_bytes()); // COR_ILEXCEPTION_CLAUSE_EXCEPTION
            for v in [c.try_start, c.try_end - c.try_start, c.handler_start, c.handler_end - c.handler_start] {
                out.extend_from_slice(&(v as u32).to_le_bytes());
            }
            out.extend_from_slice(&c.class_token.to_le_bytes());
        }
    }
    out
}

// ------------------------------------------------------------------ methods

const MD_LOG: u32 = 0x0600_0002;
const MD_LOAD: u32 = 0x0600_0003;

/// The CoreCLR property naming the loader's bootstrap function.
pub const API_PROPERTY: &str = "CARX_BOOTSTRAP_API";

fn build_methods(m: &mut Meta) -> Vec<Method> {
    let string = [0x0Eu8];
    let object = [0x1Cu8];
    let t_exception = m.class("System", "Exception");
    let t_type = m.class("System", "Type");
    let t_assembly = m.class("System.Reflection", "Assembly");
    let t_method_info = m.class("System.Reflection", "MethodInfo");
    let t_binding_flags = m.valuetype("System.Reflection", "BindingFlags");
    let t_binder = m.class("System.Reflection", "Binder");
    let t_parameter_modifier = m.valuetype("System.Reflection", "ParameterModifier");
    let t_tie = m.class("System.Reflection", "TargetInvocationException");
    let t_number_styles = m.valuetype("System.Globalization", "NumberStyles");
    let t_format_provider = m.class("System", "IFormatProvider");
    let t_culture = m.class("System.Globalization", "CultureInfo");
    let t_text_writer = m.class("System.IO", "TextWriter");
    let t_directory_info = m.class("System.IO", "DirectoryInfo");
    let t_dto = m.valuetype("System", "DateTimeOffset");
    let t_encoding = m.class("System.Text", "Encoding");
    let char_ptr: &[u8] = &[0x0F, 0x03];
    let char_ptr_ptr: &[u8] = &[0x0F, 0x0F, 0x03];

    // Members.
    let get_data = m.rt("System", "AppContext", "GetData", sig(&[&[0x00, 0x01], &object, &string]));
    let invariant = m.rt("System.Globalization", "CultureInfo", "get_InvariantCulture", sig(&[&[0x00, 0x00], &t_culture]));
    let try_parse =
        m.rt("System", "UInt64", "TryParse", sig(&[&[0x00, 0x04, 0x02], &string, &t_number_styles, &t_format_provider, &[0x10, 0x0B]]));
    let ioe_ctor = m.rt("System", "InvalidOperationException", ".ctor", vec![0x20, 0x01, 0x01, 0x0E]);
    let string_ctor = m.rt("System", "String", ".ctor", sig(&[&[0x20, 0x01, 0x01], char_ptr]));
    let file_exists = m.rt("System.IO", "File", "Exists", vec![0x00, 0x01, 0x02, 0x0E]);
    let fnfe_ctor = m.rt("System.IO", "FileNotFoundException", ".ctor", vec![0x20, 0x02, 0x01, 0x0E, 0x0E]);
    let set_env = m.rt("System", "Environment", "SetEnvironmentVariable", vec![0x00, 0x02, 0x01, 0x0E, 0x0E]);
    let load_from = m.rt("System.Reflection", "Assembly", "LoadFrom", sig(&[&[0x00, 0x01], &t_assembly, &string]));
    let get_type = m.rt("System.Reflection", "Assembly", "GetType", sig(&[&[0x20, 0x02], &t_type, &string, &[0x02]]));
    let empty_types = m.rt("System", "Type", "EmptyTypes", sig(&[&[0x06, 0x1D], &t_type]));
    let get_method = m.rt(
        "System",
        "Type",
        "GetMethod",
        sig(&[&[0x20, 0x05], &t_method_info, &string, &t_binding_flags, &t_binder, &[0x1D], &t_type, &[0x1D], &t_parameter_modifier]),
    );
    let mme_ctor = m.rt("System", "MissingMethodException", ".ctor", vec![0x20, 0x01, 0x01, 0x0E]);
    let invoke = m.rt("System.Reflection", "MethodBase", "Invoke", vec![0x20, 0x02, 0x1C, 0x1C, 0x1D, 0x1C]);
    let inner = m.rt("System", "Exception", "get_InnerException", sig(&[&[0x20, 0x00], &t_exception]));
    let to_string = m.rt("System", "Object", "ToString", vec![0x20, 0x00, 0x0E]);
    let concat2 = m.rt("System", "String", "Concat", vec![0x00, 0x02, 0x0E, 0x0E, 0x0E]);
    let current_dir = m.rt("System", "Environment", "get_CurrentDirectory", vec![0x00, 0x00, 0x0E]);
    let combine = m.rt("System.IO", "Path", "Combine", vec![0x00, 0x02, 0x0E, 0x0E, 0x0E]);
    let console = m.typeref(SYSTEM_CONSOLE, "System", "Console");
    let get_error = m.member(console, "get_Error", sig(&[&[0x00, 0x00], &t_text_writer]));
    let write_line = m.rt("System.IO", "TextWriter", "WriteLine", vec![0x20, 0x01, 0x01, 0x0E]);
    let tr_tie = m.typeref(SYSTEM_RUNTIME, "System.Reflection", "TargetInvocationException");
    let tr_exception = m.typeref(SYSTEM_RUNTIME, "System", "Exception");
    let tr_object = m.typeref(SYSTEM_RUNTIME, "System", "Object");
    let tr_string = m.typeref(SYSTEM_RUNTIME, "System", "String");
    let _ = &t_tie;

    let get_full_path = m.rt("System.IO", "Path", "GetFullPath", vec![0x00, 0x01, 0x0E, 0x0E]);
    let get_directory_name = m.rt("System.IO", "Path", "GetDirectoryName", vec![0x00, 0x01, 0x0E, 0x0E]);
    let create_directory = m.rt("System.IO", "Directory", "CreateDirectory", sig(&[&[0x00, 0x01], &t_directory_info, &string]));
    let now = m.rt("System", "DateTimeOffset", "get_Now", sig(&[&[0x00, 0x00], &t_dto]));
    let dto_to_string = m.rt("System", "DateTimeOffset", "ToString", vec![0x20, 0x01, 0x0E, 0x0E]);
    let concat_array = m.rt("System", "String", "Concat", vec![0x00, 0x01, 0x0E, 0x1D, 0x0E]);
    let new_line = m.rt("System", "Environment", "get_NewLine", vec![0x00, 0x00, 0x0E]);
    let utf8 = m.typeref(SYSTEM_TEXT_ENCODING_EXTENSIONS, "System.Text", "UTF8Encoding");
    let utf8_ctor = m.member(utf8, ".ctor", vec![0x20, 0x01, 0x01, 0x02]);
    let append_all_text = m.rt("System.IO", "File", "AppendAllText", sig(&[&[0x00, 0x03, 0x01, 0x0E, 0x0E], &t_encoding]));

    let get_type_of = m.rt("System", "Object", "GetType", sig(&[&[0x20, 0x00], &t_type]));
    let full_name = m.rt("System", "Type", "get_FullName", vec![0x20, 0x00, 0x0E]);
    let get_message = m.rt("System", "Exception", "get_Message", vec![0x20, 0x00, 0x0E]);
    let get_stack_trace = m.rt("System", "Exception", "get_StackTrace", vec![0x20, 0x00, 0x0E]);
    let marshal = m.typeref(SYSTEM_RUNTIME_INTEROPSERVICES, "System.Runtime.InteropServices", "Marshal");
    let to_hglobal = m.member(marshal, "StringToHGlobalUni", vec![0x00, 0x01, 0x18, 0x0E]);
    let file_name_types = [
        ("System.IO", "FileNotFoundException"),
        ("System.IO", "FileLoadException"),
        ("System", "BadImageFormatException"),
    ];

    // ---- Doorstop.Entrypoint.Start
    let start_locals = m.standalone(sig(&[
        &[0x07, 0x0A],
        &string, // 0 logPath
        &string, // 1 assemblyPath
        &t_exception, // 2 error
        &t_exception, // 3 actual
        &t_tie,  // 4 invocation
        &string, // 5 message
        &string, // 6 property value
        &[0x0B], // 7 api
        char_ptr, // 8 native log path
        char_ptr, // 9 native assembly path
    ]));
    let calli_sig = m.standalone(sig(&[&[0x02, 0x03, 0x08, 0x18], char_ptr_ptr, char_ptr_ptr]));
    let mut il = Il::new();
    let (have_api, go_on, exists, found, l_a, l_b, l_c, l_d, l_e, l_f, l_g, l_h, end) = (
        il.label(),
        il.label(),
        il.label(),
        il.label(),
        il.label(),
        il.label(),
        il.label(),
        il.label(),
        il.label(),
        il.label(),
        il.label(),
        il.label(),
        il.label(),
    );
    let s_property = m.heaps.user_string(API_PROPERTY);
    let s_no_api = m.heaps.user_string("The CarX loader did not supply its bootstrap entry point (CARX_BOOTSTRAP_API).");
    let s_missing = m.heaps.user_string("The BepInEx IL2CPP preloader is missing.");
    let s_invoke_env = m.heaps.user_string("DOORSTOP_INVOKE_DLL_PATH");
    let s_type = m.heaps.user_string("Doorstop.Entrypoint");
    let s_start = m.heaps.user_string("Start");
    let s_not_found = m.heaps.user_string("BepInEx Doorstop.Entrypoint.Start was not found.");
    let s_ready = m.heaps.user_string("Metadata ready; starting the BepInEx preloader.");
    let s_failed = m.heaps.user_string("BepInEx metadata preparation failed; the plugin loader was not started. ");
    let s_log_name = m.heaps.user_string("metadata-bootstrap.log");

    il.op(LDNULL).stloc(0);
    let try0 = il.pos();
    il.tok(LDSTR, s_property).tok(CALL, get_data).tok(ISINST, tr_string | 0x0100_0000).stloc(6);
    il.ldloc(6).tok(&[0x20], 0x200).tok(CALL, invariant).ldloca(7).tok(CALL, try_parse).br(BRTRUE, have_api);
    il.tok(LDSTR, s_no_api).tok(NEWOBJ, ioe_ctor).op(THROW);
    il.mark(have_api);
    il.tok(LDFTN, MD_LOAD).ldloca(8).ldloca(9).ldloc(7).op(CONV_U).tok(CALLI, calli_sig).br(BRTRUE, go_on);
    il.br(LEAVE, end);
    il.mark(go_on);
    il.ldloc(8).tok(NEWOBJ, string_ctor).stloc(0);
    il.ldloc(9).tok(NEWOBJ, string_ctor).stloc(1);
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
    il.stloc(2);
    il.ldloc(2).tok(ISINST, tr_tie | 0x0100_0000).stloc(4);
    il.ldloc(4).br(BRFALSE, l_a);
    il.ldloc(2).tok(CALLVIRT, inner).br(BRTRUE, l_b);
    il.mark(l_a);
    il.ldloc(2).br(BR, l_c);
    il.mark(l_b);
    il.ldloc(4).tok(CALLVIRT, inner);
    il.mark(l_c);
    il.stloc(3);
    il.tok(LDSTR, s_failed).ldloc(3).op(DUP).br(BRTRUE, l_d).op(POP).op(LDNULL).br(BR, l_e);
    il.mark(l_d);
    il.tok(CALLVIRT, to_string);
    il.mark(l_e);
    il.tok(CALL, concat2).stloc(5);
    let try1 = il.pos();
    il.ldloc(0).br(BRTRUE, l_f);
    il.tok(CALL, current_dir).tok(LDSTR, s_log_name).tok(CALL, combine).stloc(0);
    il.mark(l_f);
    il.ldloc(0).ldloc(5).tok(CALL, MD_LOG).br(LEAVE, l_g);
    let handler1 = il.pos();
    il.op(POP).br(LEAVE, l_g);
    let handler1_end = il.pos();
    il.mark(l_g);
    il.op(NOP);
    let try2 = il.pos();
    il.tok(CALL, get_error).ldloc(5).tok(CALLVIRT, write_line).br(LEAVE, l_h);
    let handler2 = il.pos();
    il.op(POP).br(LEAVE, l_h);
    let handler2_end = il.pos();
    il.mark(l_h);
    il.br(LEAVE, end);
    let handler0_end = il.pos();
    il.mark(end);
    il.op(RET);
    let start_code = il.finish();
    let start_body = body(
        6,
        start_locals,
        &start_code,
        &[
            Clause { try_start: try1, try_end: handler1, handler_start: handler1, handler_end: handler1_end, class_token: tr_object | 0x0100_0000 },
            Clause { try_start: try2, try_end: handler2, handler_start: handler2, handler_end: handler2_end, class_token: tr_object | 0x0100_0000 },
            Clause { try_start: try0, try_end: handler0, handler_start: handler0, handler_end: handler0_end, class_token: tr_exception | 0x0100_0000 },
        ],
    );

    // ---- BepInEx.MetadataBootstrap.Bootstrap.Log
    let log_locals = m.standalone(sig(&[&[0x07, 0x01], &t_dto]));
    let s_open = m.heaps.user_string("[");
    let s_o = m.heaps.user_string("O");
    let s_close = m.heaps.user_string("] ");
    let mut il = Il::new();
    il.op(LDARG_0).tok(CALL, get_full_path).tok(CALL, get_directory_name).tok(CALL, create_directory).op(POP);
    il.op(LDARG_0).op(&[0x1B]).tok(NEWARR, tr_string | 0x0100_0000);
    il.op(DUP).op(LDC_I4_0).tok(LDSTR, s_open).op(STELEM_REF);
    il.op(DUP).op(LDC_I4_1).tok(CALL, now).stloc(0).ldloca(0).tok(LDSTR, s_o).tok(CALL, dto_to_string).op(STELEM_REF);
    il.op(DUP).op(&[0x18]).tok(LDSTR, s_close).op(STELEM_REF);
    il.op(DUP).op(&[0x19]).op(LDARG_1).op(STELEM_REF);
    il.op(DUP).op(&[0x1A]).tok(CALL, new_line).op(STELEM_REF);
    il.tok(CALL, concat_array).op(LDC_I4_0).tok(NEWOBJ, utf8_ctor).tok(CALL, append_all_text).op(RET);
    let log_body = body(6, log_locals, &il.finish(), &[]);

    // ---- BepInEx.MetadataBootstrap.Bootstrap.LoadAssemblyForLoader
    let load_locals = m.standalone(sig(&[&[0x07, 0x03, 0x08], &t_exception, &string]));
    let mut il = Il::new();
    let done = il.label();
    let try_load = il.pos();
    il.op(LDARG_0).tok(NEWOBJ, string_ctor).tok(CALL, load_from).op(POP).op(LDC_I4_0).stloc(0).br(LEAVE, done);
    let catch_load = il.pos();
    il.stloc(1);
    il.op(LDARG_1).ldloc(1).tok(CALLVIRT, get_type_of).tok(CALLVIRT, full_name).tok(CALL, to_hglobal).op(STIND_I);
    il.op(LDARG_2).ldloc(1).tok(CALLVIRT, get_message).tok(CALL, to_hglobal).op(STIND_I);
    il.op(LDNULL).stloc(2);
    for (namespace, name) in file_name_types {
        let next = il.label();
        let tr = m.typeref(SYSTEM_RUNTIME, namespace, name);
        let getter = m.member(tr, "get_FileName", vec![0x20, 0x00, 0x0E]);
        il.ldloc(1).tok(ISINST, tr | 0x0100_0000).br(BRFALSE, next);
        il.ldloc(1).tok(CASTCLASS, tr | 0x0100_0000).tok(CALLVIRT, getter).stloc(2);
        il.mark(next);
    }
    il.op(LDARG_3).ldloc(2).tok(CALL, to_hglobal).op(STIND_I);
    il.op(&[0x0E, 4]).ldloc(1).tok(CALLVIRT, get_stack_trace).tok(CALL, to_hglobal).op(STIND_I);
    il.op(LDC_I4_1).stloc(0).br(LEAVE, done);
    let catch_end = il.pos();
    il.mark(done);
    il.ldloc(0).op(RET);
    let load_body = body(
        3,
        load_locals,
        &il.finish(),
        &[Clause { try_start: try_load, try_end: catch_load, handler_start: catch_load, handler_end: catch_end, class_token: tr_exception | 0x0100_0000 }],
    );

    vec![
        Method { flags: 0x0096, impl_flags: 0, name: "Start", sig: vec![0x00, 0x00, 0x01], params: vec![], body: start_body },
        Method {
            flags: 0x0093,
            impl_flags: 0,
            name: "Log",
            sig: vec![0x00, 0x02, 0x01, 0x0E, 0x0E],
            params: vec!["path", "message"],
            body: log_body,
        },
        Method {
            flags: 0x0093,
            impl_flags: 0,
            name: "LoadAssemblyForLoader",
            sig: sig(&[&[0x00, 0x05, 0x08], char_ptr, char_ptr_ptr, char_ptr_ptr, char_ptr_ptr, char_ptr_ptr]),
            params: vec!["path", "typeName", "message", "fileName", "stackTrace"],
            body: load_body,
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

/// The metadata block (root, streams) for methods placed at `method_rvas`.
/// Every TypeRef and MemberRef exists already.
fn metadata(m: &mut Meta, methods: &[Method], method_rvas: &[u32], mvid: [u8; 16]) -> Vec<u8> {
    let mut tables: Vec<(usize, u32, Vec<u8>)> = Vec::new(); // (table, rows, bytes)
    let attribute_ctors: Vec<u32> = ["CompilationRelaxationsAttribute", "RuntimeCompatibilityAttribute", "TargetFrameworkAttribute", "UnmanagedCallersOnlyAttribute"]
        .iter()
        .map(|a| m.member_index(a))
        .collect();
    let typerefs = std::mem::take(&mut m.typerefs);
    let memberrefs = std::mem::take(&mut m.memberrefs);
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
        u16le(&mut typeref, ((t.scope << 2) | ASSEMBLYREF_SCOPE) as u16);
        let name = h.string(t.name) as u16;
        let ns = h.string(t.namespace) as u16;
        u16le(&mut typeref, name);
        u16le(&mut typeref, ns);
    }
    tables.push((0x01, typerefs.len() as u32, typeref));

    // TypeDef: <Module>, Doorstop.Entrypoint, BepInEx.MetadataBootstrap.Bootstrap.
    let object_row = typerefs.iter().position(|t| t.name == "Object" && t.namespace == "System").unwrap() as u32 + 1;
    let mut typedef = Vec::new();
    for (flags, name, ns, extends, method_list) in [
        (0u32, "<Module>", "", 0u32, 1u16),
        (0x0010_0181, "Entrypoint", "Doorstop", (object_row << 2) | TYPEREF_TAG, 1),
        (0x0010_0180, "Bootstrap", "BepInEx.MetadataBootstrap", (object_row << 2) | TYPEREF_TAG, 2),
    ] {
        u32le(&mut typedef, flags);
        let n = h.string(name) as u16;
        let s = h.string(ns) as u16;
        u16le(&mut typedef, n);
        u16le(&mut typedef, s);
        u16le(&mut typedef, extends as u16);
        u16le(&mut typedef, 1); // FieldList (no fields)
        u16le(&mut typedef, method_list);
    }
    tables.push((0x02, 3, typedef));

    // MethodDef + Param
    let mut methoddef = Vec::new();
    let mut param = Vec::new();
    let mut param_rows = 0u16;
    for (method, rva) in methods.iter().zip(method_rvas) {
        u32le(&mut methoddef, *rva);
        u16le(&mut methoddef, method.impl_flags);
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
        u16le(&mut memberref, ((r.parent << 3) | 1) as u16); // MemberRefParent: TypeRef
        let n = h.string(r.name) as u16;
        let s = h.blob(&r.sig) as u16;
        u16le(&mut memberref, n);
        u16le(&mut memberref, s);
    }
    tables.push((0x0A, memberrefs.len() as u32, memberref));

    // CustomAttribute (parent, constructor, value), sorted by parent.
    let assembly_parent = (1 << 5) | 14; // HasCustomAttribute: Assembly row 1
    let method_parent = |row: u32| row << 5; // HasCustomAttribute: MethodDef
    let ctor_ref = |token: u32| ((token & 0xFF_FFFF) << 3) | 3; // CustomAttributeType: MemberRef
    let mut wrap = vec![1, 0, 1, 0, 0x54, 0x02];
    wrap.extend(compressed(22));
    wrap.extend_from_slice(b"WrapNonExceptionThrows");
    wrap.push(1);
    let mut framework = vec![1, 0];
    framework.extend(compressed(24));
    framework.extend_from_slice(b".NETCoreApp,Version=v6.0");
    framework.extend_from_slice(&[1, 0, 0x54, 0x0E]);
    framework.extend(compressed(20));
    framework.extend_from_slice(b"FrameworkDisplayName");
    framework.extend(compressed(8));
    framework.extend_from_slice(b".NET 6.0");
    let mut attributes: Vec<(u32, u32, Vec<u8>)> = vec![
        (assembly_parent, ctor_ref(attribute_ctors[0]), vec![1, 0, 8, 0, 0, 0, 0, 0]),
        (assembly_parent, ctor_ref(attribute_ctors[1]), wrap),
        (assembly_parent, ctor_ref(attribute_ctors[2]), framework),
        (method_parent(3), ctor_ref(attribute_ctors[3]), vec![1, 0, 0, 0]),
    ];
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
    let token = h.blob(&[0xB0, 0x3F, 0x5F, 0x7F, 0x11, 0xD5, 0x0A, 0x3A]) as u16;
    let mut asmref = Vec::new();
    for name in ASSEMBLY_REFS {
        for v in [6u16, 0, 0, 0] {
            u16le(&mut asmref, v);
        }
        u32le(&mut asmref, 0);
        u16le(&mut asmref, token);
        let n = h.string(name) as u16;
        u16le(&mut asmref, n);
        u16le(&mut asmref, 0);
        u16le(&mut asmref, 0);
    }
    tables.push((0x23, ASSEMBLY_REFS.len() as u32, asmref));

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

impl Meta {
    /// The MemberRef row of the constructor of an attribute type (added on
    /// first use).
    fn member_index(&mut self, attribute: &'static str) -> u32 {
        let (scope, namespace, sig): (u32, &'static str, Vec<u8>) = match attribute {
            "CompilationRelaxationsAttribute" => (SYSTEM_RUNTIME, "System.Runtime.CompilerServices", vec![0x20, 0x01, 0x01, 0x08]),
            "RuntimeCompatibilityAttribute" => (SYSTEM_RUNTIME, "System.Runtime.CompilerServices", vec![0x20, 0x00, 0x01]),
            "TargetFrameworkAttribute" => (SYSTEM_RUNTIME, "System.Runtime.Versioning", vec![0x20, 0x01, 0x01, 0x0E]),
            "UnmanagedCallersOnlyAttribute" => (SYSTEM_RUNTIME_INTEROPSERVICES, "System.Runtime.InteropServices", vec![0x20, 0x00, 0x01]),
            _ => unreachable!(),
        };
        let parent = self.typeref(scope, namespace, attribute);
        self.member(parent, ".ctor", sig)
    }
}

/// Builds the whole PE image with the given MVID and time stamp.
fn image(mvid: [u8; 16], time_stamp: u32) -> Vec<u8> {
    let mut meta = Meta { heaps: Heaps::new(), typerefs: Vec::new(), memberrefs: Vec::new(), sigs: Vec::new() };
    // System.Object first, as the base type of both classes.
    meta.typeref(SYSTEM_RUNTIME, "System", "Object");
    for a in ["CompilationRelaxationsAttribute", "RuntimeCompatibilityAttribute", "TargetFrameworkAttribute"] {
        meta.member_index(a);
    }
    let methods = build_methods(&mut meta);
    meta.member_index("UnmanagedCallersOnlyAttribute");

    // .text layout: IAT (8), CLI header (72), bodies, metadata, imports, stub.
    let iat_rva = TEXT_RVA;
    let cli_rva = TEXT_RVA + 8;
    let mut text = vec![0u8; 8 + 72];
    let mut method_rvas = Vec::new();
    for method in &methods {
        pad(&mut text, 4);
        method_rvas.push(TEXT_RVA + text.len() as u32);
        text.extend_from_slice(&method.body);
    }
    pad(&mut text, 4);
    let md = metadata(&mut meta, &methods, &method_rvas, mvid);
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

    let reloc_rva = TEXT_RVA + align(text_virtual, 0x2000);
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
    u16le(&mut pe, 2);
    u32le(&mut pe, time_stamp);
    u32le(&mut pe, 0);
    u32le(&mut pe, 0);
    u16le(&mut pe, 0xE0);
    u16le(&mut pe, 0x2022);
    // Optional header (PE32).
    u16le(&mut pe, 0x010B);
    pe.extend_from_slice(&[48, 0]);
    u32le(&mut pe, text.len() as u32); // SizeOfCode
    u32le(&mut pe, reloc.len() as u32); // SizeOfInitializedData
    u32le(&mut pe, 0);
    u32le(&mut pe, stub_rva);
    u32le(&mut pe, TEXT_RVA);
    u32le(&mut pe, reloc_rva); // BaseOfData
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
    dirs[5] = (reloc_rva, reloc_virtual);
    dirs[12] = (iat_rva, 8);
    dirs[14] = (cli_rva, 72);
    for (rva, size) in dirs {
        u32le(&mut pe, rva);
        u32le(&mut pe, size);
    }
    for (name, va, virtual_size, raw_size, raw_at, flags) in [
        (*b".text\0\0\0", TEXT_RVA, text_virtual, text.len() as u32, 0x200u32, 0x6000_0020u32),
        (*b".reloc\0\0", reloc_rva, reloc_virtual, reloc.len() as u32, 0x200 + text.len() as u32, 0x4200_0040),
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
    pe.extend_from_slice(&reloc);
    pe
}

fn align(v: u32, a: u32) -> u32 {
    v.div_ceil(a) * a
}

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
