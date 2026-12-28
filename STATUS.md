# carx-rs status

Rust port of the CarX-Modding toolchain and native loader. Source of truth
for behaviour: the CarX-Modding checkout beside this folder (C UnityDoorstop
fork in `src/Doorstop`, C# `src/MetadataBootstrap`, Python reference tools,
PowerShell `tools/`). No third-party crates: std and Windows system DLLs only.

The full verification record is `.work/parity-report.md` (passes 1-9;
untracked).

## What replaces what

| Original | Rust |
|---|---|
| UnityDoorstop C loader (`winhttp.dll`) | `crates/loader` (cdylib, shipped as `winhttp.dll`; the name only makes the game load it, its exports forward to the system DLL) |
| C# `BepInEx.MetadataBootstrap.dll` | a generated managed shim of the same name (`xtask/src/shim.rs`, 10.5 KB, emitted by our own Rust code, with the original's version resource and assembly attributes) for the managed steps of `Entrypoint.Start`, plus native code inside the loader (`managed_boot`, `unity_libs`, `metadata`) for `FromEnvironment` through `Bootstrap.Prepare` |
| `CarX.Capstone.dll` (Capstone 5.0.9) | `crates/disasm` (`capstone.rs` view over the in-house decoder) — no longer shipped |
| Iced (C# metadata decoding) | `crates/il2cpp` native decoder port over `crates/disasm` |
| PowerShell `tools/*.ps1`, Python CLIs | `xtask` subcommands |

The package's `doorstop_config.ini` is package.ps1's, byte for byte: it targets
`BepInEx\core\BepInEx.MetadataBootstrap.dll`. The loader is plain
UnityDoorstop for every target (the C flow); its one addition is the CoreCLR
property `CARX_BOOTSTRAP_API`, the address of its bootstrap function. The
generated `BepInEx.MetadataBootstrap.dll` has the original's `Doorstop.Entrypoint.Start`
and `BepInEx.MetadataBootstrap.Bootstrap.Log` (same names, parameters and
catch), calls that function for `BootstrapContext.FromEnvironment` through
`Bootstrap.Prepare` (which logs its own failures), and then does
`Assembly.LoadFrom`, `GetType`, `GetMethod` and `Invoke` of BepInEx in
managed code inside the original's `try`/`catch`. The shim reads
`CARX_BOOTSTRAP_API` and clears it (`AppContext.SetData(key, null)`), so
`AppContext.GetData` returns `null` afterwards as in the original. It passes
the loader `[UnmanagedCallersOnly]` services that run real managed code: the
Iced `Assembly.LoadFrom` of `Bootstrap.RunDecoder`, `Assembly.Load` by name,
the original `UnityBaseLibraries.Download` (its IL, with `HttpClient`), and
`Console.Error.WriteLine` of a failure line.

Stack traces: the loader keeps a shadow stack of the C# methods it is in
(`carx_il2cpp::frames`) and gives every exception the original's frames:
the .NET API's own frames (tables measured on .NET 6.0.7: `File.*`,
`Directory.CreateDirectory`, `File.Move`, `FileVersionInfo`, `Version.Parse`,
System.Reflection.Metadata's `PEReader`), then the original's methods up to
the catching frame; exceptions from managed services keep their real frames.

Loaded assemblies: `Start` references only `System.Runtime`, every service
only assemblies the original had loaded before; the loader asks for the
other framework assemblies by name at the points where the original's code
loaded them (`frames::loads`, from `AppDomain.AssemblyLoad` traces of the
original), so `AppDomain.GetAssemblies()` at BepInEx start has the same set
in the same order.

Panics: the release profile unwinds; `managed_boot::prepare` and
`bootstrap_api` catch a panic and report it like an unexpected exception
(logged, standard error, the game keeps running). A panic at any other
`extern` boundary aborts, as before.

Runtime test (not part of `cargo test`; needs a copy of the game's `dotnet`
and `BepInEx\core`): `cargo run -p xtask -- shim-host --dotnet <copy>\dotnet
--target-dir <fixture>\BepInEx\core --assembly BepInEx.MetadataBootstrap`
hosts CoreCLR with a fake bootstrap API (see `xtask/src/shim_host.rs`);
`.work/verify-d/shim_drive.py` runs the original DLL and the shim on the same
fixtures and compares logs, stdout, stderr and exit codes. On .NET 6.0.7, 10
BepInEx scenarios (start, `Start` throwing, `Start(int)`+`Start()`, `int Start()`,
assembly name ≠ file name, missing type, missing method, missing dependency,
corrupt DLL, missing DLL) are byte-identical including stack frames, and 5
corrupt `Iced.dll` files give the original's failure entry byte for byte.

## Verification (passes 1-9)

- End to end (passes 6-7): the real release loader + generated shim against
  the original C `winhttp.dll` + C# `BepInEx.MetadataBootstrap.dll`, both
  booting a copy of the game's .NET 6.0.7 from a fake game (Rust test host,
  fake `GameAssembly`, fake BepInEx that reports its start state). Identical
  on 46 startup scenarios (logs including stack frames, standard error,
  cache/config/unity-libs files, exit and survival), 6 IO-failure cases,
  12 proxy/download failures (including what the proxy received), 18 Unity
  library/config edge cases, the start state BepInEx sees (DOORSTOP_*
  variables, AppContext, culture, Console, loaded assemblies in order), the
  shim's FileVersionInfo and assembly attributes, upgrade/downgrade, and an
  original install with only `winhttp.dll` swapped. Startup time: cache hit
  about 0.35 s on both.
- `cargo test --workspace` (at that time): 691 tests, all passing (the `carx-hook`
  binary may need an antivirus exclusion for `target\`, see `tools/README.md`).
- Differential evidence against the originals:
  - config/argv/paths against Win32 (450 + 3,000 + 65 cases);
  - metadata path against the original C# with Iced (134 + 166 cases);
  - ZIP/PE/metadata validation messages (529 + 21,000 fuzz cases, 0 differences);
  - HTTP: downloads now run the original `Download` IL on .NET's own
    `HttpClient` inside the shim;
  - decoder against Capstone: 0 differences on ~3.0M instructions and ~4.8M
    enumerated/fuzzed encodings;
  - package and source ZIPs byte-identical to .NET 10 `ZipArchive` (zlib-ng
    2.2.5 port; 719 streams and 2 full archives).
- Real game (pass 5; copies of the installed CarX build of 2026-12-05,
  nothing written to the game folder):
  - the original C discovery (rebuilt with MSVC against the game's
    `CarX.Capstone.dll`) and the Rust port produce byte-identical results;
  - the original C# `Bootstrap.Prepare`, on the game's .NET 6.0.7, and the
    Rust `metadata::prepare` produce byte-identical outputs, cache files,
    `BepInEx.cfg` and log lines;
  - Unity library selection offline matches (531/531 archive validations on
    .NET 6, .NET 8 and Rust).
- Release DLL: the C build's `VS_VERSIONINFO` (4.6.0, byte-identical,
  `src/version_resource.rs`); 87 proxy exports + `DllMain`; imports KERNEL32 and SHELL32
  like the original, plus Rust-std OS built-ins (`ntdll`, `bcryptprimitives`,
  `api-ms-win-core-synch`) that `UnityPlayer.dll` already loads. No Visual C++
  runtime (static CRT; `xtask verify-loader-dll` rejects it).

## Current game build

On the CarX build installed on 2026-12-05 the **original** toolchain fails:
- API-map discovery stops at `il2cpp_method_get_flags`;
- metadata inference stops at "Unknown section XOR expression at RVA 0xc76989.".

The original never handles this build. The port now does. The changes below
add new accepted forms and leave every original check in place, so builds the
original accepted give the same results:
- **API map.** The build inlines three getters that the checks expected as
  calls:
  - `il2cpp_method_get_flags` reads `[rcx+token+4]` and `[rcx+token+6]` itself;
  - `il2cpp_gc_get_used_size` repeats `heap_size`'s `mov rax, [total]; sub rax,
    [other]` instead of calling it;
  - the three `il2cpp_custom_attrs_*` APIs run an image lookup loop with a
    local `jmp` before their shared initializer call.

  `discovery/semantics.rs` accepts these forms. For the custom-attribute
  APIs it tries them only after the original check fails.
- **Metadata.** One section XOR loop counts in `rbx` instead of `rcx` (`lea
  eax, [rbx-0x79]; add al, [size]; xor [rbx+rsi], al`). The recognizer in
  `native_decoder.rs` and the offline `native.rs` now also accept the XOR's
  base register as the counter.

Result on copies of the 2026-12-05 binaries:
- `doorstop_api.ini` is published with 234 verified bindings, identical to the
  positional assignment;
- the real encrypted `global-metadata.dat` decodes, validates as schema 39 for
  Unity 6000.3.28f1 and is published (header key 0x4b, length 0x2c4, 7
  sections; `xtask infer-native-decoder` agrees).

In the game, BepInEx then started and generated its interop assemblies, but
loading a plugin that injects its own classes ended the process with
"Internal CLR error (0x80131506)" in `GameObject.AddComponent`. The cause is
in Il2CppInterop, not the loader: version 1.5.3 (shipped with BepInEx
be.791) hooks the wrong native functions on this build:
- `MetadataCache::GetTypeInfoFromTypeDefinitionIndex`: a pointer-to-index
  helper (0xc775d0) instead of 0xc77610;
- `Class::GetDefaultFieldValue`: the middle of an epilogue (0xc740cd) instead
  of 0xc77940.

The package now ships Il2CppInterop.Runtime and .Common 1.6.0 with CarX fixes,
built from `main`'s `src/Il2CppInterop` (`xtask build-il2cppinterop` builds
the same bytes as `tools/build-il2cppinterop.ps1`). Run against a copy of
the game's GameAssembly, every injection hook now resolves to the true
function (pass 8).

In the game (Steam build 27476265, game 0.22.0, 2026-12-19) the loader, the
metadata cache, BepInEx and plugins with injected classes now load
without errors. The DLSS DX11 plugin 1.1.0 failed in `Load` but left a
Harmony patch that threw about 7 times a second, because BepInEx keeps a
failed plugin's patches. The package now ships BepInEx 6.0.0-be.793 with a
CarX `BepInEx.Core.dll` that reverts them (`main` `src/BepInEx`,
`xtask build-bepinex-core`, byte-identical to `tools/build-bepinex-core.ps1`;
pass 9), and the plugin was ported to 0.22.0 as version 1.2.0.

## Game build of 2026-12-28 (0.22.1)

Stable (Steam build 27733467) and alpha (`alpha-test`, 27735629) are separate
compilations of nearly the same game. Release 2.1.0 stopped on alpha with
"Fields bytes disagree with native decoder semantics": three of the seven
section keys end with an instruction of their own,

    movzx eax, cl
    sub   al, [rbx+size]
    dec   al              ; was part of a lea before
    xor   [rcx+rdi], al

and the native analysis ignored `dec`, so its key was off by one. The
structural decoder had read the tables correctly, but both had to agree.
Stable ends none of its keys that way (they are plus or minus `size - 37`), so
nothing in its files should have stopped 2.1.0 there; 2.1.0 was not run on it.

What changed in the port (beyond the original's behaviour):
- `inc` and `dec` are part of a key's expression.
- `normalizer::normalize` takes a reconstruction the native code does not
  confirm if every row of the encrypted tables fits too (`validate_rows`: token
  kinds, names and literals that are text), besides all checks there were. A
  confirmed one always comes first, and two different ones are still refused.
- `normalizer::normalize_without_native` finds the header's length, key and
  direction from the data when no decoder is recognized. It needs a verified
  `il2cpp_init`, as before.
- `discovery::semantics::validate` goes on after a failed check. Up to six APIs
  may stay unconfirmed; they do not count as anchors, so confirmed ones have to
  stand within 20 places. A shifted map fails nearly all checks and is refused.
- `metadata-bootstrap.log` and `api-refresh.log` name what was not recognized.

Results with `check_game` on copies of both builds: 234 bindings, no API
unconfirmed, metadata confirmed by the native code, and the same metadata from
the data alone. `cargo test --workspace`: 696 tests, all passing.

In the game, 2026-12-28, BepInEx be.793, no error or warning in its log:
- stable: a clean installation from the ZIP into a game folder without any
  BepInEx file (266 interop files made, chainloader complete, start screen
  reached), then a start with two plugins, one of which injects a class;
- alpha: the same clean installation, from the ZIP downloaded from release
  2.2.0, and an installation updated from 2.1.0 (first start and cached start,
  with the same plugins).

## Known differences (intended or unavoidable)

- `coreclr_initialize` gets a second property, `CARX_BOOTSTRAP_API`, next to
  UnityDoorstop's `APP_PATHS`. An old `[Compatibility] metadata_bootstrap`
  key is ignored, as C ignores unknown keys.
- Stack frames are reproduced per throw site (see above) and checked against
  the original on 63 failure scenarios. Not reproduced: the
  `System.IO.Compression`/System.Reflection.Metadata frames inside
  `UnityBaseLibraries.Validate` (they print only when a downloaded archive is
  corrupt and no older archive exists; the original's own frames are there),
  and frames of decoder failures past `Image`/`ValidateInit` that no
  available GameAssembly reaches (derived from the original's call chain).
- `AppDomain.GetAssemblies()` at BepInEx start matches on 16 paths. Two
  assemblies are only approximated by data: the JSON deserializer's
  `System.Runtime.CompilerServices.Unsafe`/`System.Runtime.Loader` choice
  follows success/`JsonException`, and a successful native metadata decode
  is assumed to load nothing past `netstandard` and
  `System.IO.MemoryMappedFiles` (no matching API map was available to trace
  one).
- The generated `BepInEx.MetadataBootstrap.dll` has the original's version
  resource and assembly attributes but not its other types and members, nor
  its debug directory; the services above are extra members (internal, in
  `Bootstrap` and `UnityBaseLibraries`; `Download`, `Report` and the fields
  are private, `Download` as in the original). The emptied
  `CARX_BOOTSTRAP_API` key stays in the AppContext store with a `null` value
  (only reflection over `AppContext` internals can see it).
- File hashes stream through Windows CNG SHA-256 (`bcrypt.dll` from System32,
  loaded at run time, as .NET's `SHA256` does); the portable SHA-256 is the
  fallback and the digests are the same. Startup time matches the original
  (cache hit about 0.35 s on both in the test tree).
- While the bootstrap runs, the process panic hook is swapped for one that
  silences panics on the bootstrap thread only (others go to the previous
  hook); the previous hook's behaviour is restored when the window ends,
  normally or by a caught panic.
- Cache fingerprint "Decoder" hashes the loader's own DLL file, because the
  decoder code moved there from `BepInEx.MetadataBootstrap.dll` (the C# hashed
  its own assembly file). The file name plays no part: one cache rebuild after
  upgrading.
- Downloads run the original's `Download` IL on .NET's `HttpClient` through
  the shim (identical by construction, including IE/PAC proxies and proxy
  authentication). Without the shim's downloader a download fails with a
  `DownloadError` naming it; the loader has no network code of its own.
- `CarX.Capstone.dll` is not shipped (the decoder is native); unpacking the
  package over an original install leaves the old file in `BepInEx\core`,
  where nothing loads it.
- Package ZIPs match .NET 10 (PowerShell 7.6) byte for byte, not .NET 8
  (PowerShell 7.4). Key order of PowerShell-hashtable JSON objects was random
  in the original; xtask uses the script order.
- Python CLI ports (`xtask discover-api-bindings`, `prepare-api-map`,
  `infer-native-decoder`, `normalize-metadata`): stdout, files and exit codes
  byte-identical to the scripts (144 comparisons); where a script dies with an
  uncaught exception, xtask prints only the traceback's last line.
- Where the C has undefined behaviour or crashes (NULL `strlen`, empty
  `GetFullPathNameW` result), the port takes the safe path, documented inline.

## Licensing

- `crates/loader`: LGPL-2.1-only (translation of UnityDoorstop; `NOTICE`, `LICENSE`).
- `crates/disasm`: MIT; carries Capstone BSD-3/LLVM notices for its
  generated validity tables (`NOTICE`, `licenses/`), kept in the package.
- Everything else: MIT (`LICENSE`).
- `licenses/SOURCE-COMPLIANCE.txt` is the Rust-layout LGPL replacement text
  that `xtask package` ships.
