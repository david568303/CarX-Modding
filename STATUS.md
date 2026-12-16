# carx-rs status

Rust port of the CarX-Modding toolchain and native loader.
Source of truth for behaviour: `/home/open-terminal/CarX-Modding` (C, C#, Python).

## Done and tested on Linux

`cargo test --workspace`: 544 tests pass (summed from `test result` lines; exit 0).

| Crate | Contents | Status |
|---|---|---|
| carx-pe | PE/COFF parser, exports, imports, .pdata unwind chains | Tested on synthetic images only |
| carx-disasm | x86-64 decoder, offline API-resolver analysis, PE source adapter, rdx/edx rule | Decoder cross-checked against objdump (lengths, branch and RIP targets agree on all 287M decoded instructions). Unprefixed MMX moves (0F 6E/6F/7E/7F) are modelled. DB /6 with a memory operand is rejected. Class/refusal gaps listed below |
| carx-hook | Length decoder, relocation planner, trampolines, `mem::write_code` (VirtualQuery-guarded) | Tested on Linux; the Windows write path is untested |
| carx-il2cpp | MFuscator metadata normalizer, native decoder inference, managed cache/publish/Unity-selection logic | Tested on synthetic inputs only |
| carx-loader | Config, command line, paths (pure logic) | Pure logic tested; Win32 layer not run (see below) |
| xtask | Build/package/verify orchestrator (replaces PowerShell scripts); offline `normalize-metadata` subcommand | Tested; MSVC and dotnet steps reported as not ported |

Tools: `tools/verify-windows.ps1` (build, tests, export check), `tools/check-pins.sh` (pin check).

## Type-checked only for Windows

`cargo check -p carx-loader --target x86_64-pc-windows-gnu`: clean. Nothing is linked, loaded, or run. This covers:

- Loader startup in `crates/loader/src/ffi/` (`entry.rs`, `inject.rs`): IAT hooks in C order, `GetProcAddress` detour, `CreateFile` and `GetCommandLine` hooks, and `DllMain` wiring from `DllEntry`.
- CoreCLR IAT hook: `coreclr_iat::install` is called from `bootstrap_coreclr` (`il2cpp.rs`) after `coreclr.dll` loads.
- API map: built in memory by `api_map::ensure_once` (called from `bind`). `doorstop_api.ini` is written only after a successful build. It is never read back.

## Not done

1. **Metadata pipeline is not connected to loader startup.** The loader does not call `carx_il2cpp`. Only xtask uses it, through `normalize-metadata`.
2. **Logger.** Still listed as in progress in earlier notes. Not re-checked in this update.
3. **Managed bootstrap network and validation steps.** Downloads, ZIP and PE validation, timeouts, and the config rewrite are not ported (I/O and HTTP, out of the pure-logic scope).
4. **Decoder gaps.** Most SSE and x87 forms, MMX forms other than the moves above, `int3` (CC, blocked by tests in `pe_source.rs`), `hlt`, `in`/`out`, `ins`/`outs`. Undefined encodings objdump rejects are still accepted in 18 cases; PadLock and APX REX2 are refused.
5. **Security budgets.** The 2^31 work budget in the metadata header search is a fixed constant, not measured against a real file.
6. **Pinned hashes.** Upstream SHA-256 values in `xtask/src/pinned.rs` are not verified against upstream; several pinned files are absent from the repo.
7. **Windows verification.** Nothing has been linked, loaded, or run against the game. Use `tools/README.md`.

## Open decisions

- **rdx/edx rule.** Checked against capstone 5.0.7 only.
- **`doorstop_api.ini`.** Written for the record only. Decide whether it should be read back or kept as output only.
- **Extra export.** `dll.def` lists the 87 proxy exports and not `DllMain`. `DllMain` (`entry.rs`) is the one documented extra export, and `tools/verify-windows.ps1` allows it (`$AllowedExtraExports`). Not yet confirmed with `dumpbin /exports` on a built DLL.
- **Metadata budget.** Keep the fixed 2^31 constant, or measure it against a real file.
- **Metadata pipeline at startup.** Decide whether the loader should call `carx_il2cpp`, or whether normalization stays offline in xtask.

## Known source issues

- The loader's module docs cite a `README.md` that does not exist in the crate.
- The C INI reader uses `GetPrivateProfileString`; the Rust reader is UTF-8 only, so UTF-16 or BOM-prefixed config files may parse differently.

## Estimate

About 65% of the planned port exists and is tested on synthetic inputs. Less than half has run on Windows. The startup port, the in-memory alias map, and the CoreCLR IAT hook are in place. The project still cannot start BepInEx or run mods: the logger is unfinished and the metadata pipeline is not connected to startup. The percentage was not re-estimated in this update.

## Pin check (`tools/check-pins.sh`, run under bash)

Output summary: `summary: match=0 mismatch=0 absent=5 nopath=7 bad-pin=0 unmapped=0`

`RESULT: INCONCLUSIVE (no pinned file present to verify; nothing was checked)`, exit 0.

No pinned file is in the repo to hash against. The 5 ABSENT files are the Dobby resource and integration files and the Capstone patch, resource and integration files. The 7 NOPATH pins have no repo path recorded. Pins are not verified against upstream.
