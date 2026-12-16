//! Export stubs for the proxy DLL (Win32 only; see `ffi/mod.rs`).
//!
//! Each export is a naked tail-jump through its slot in `PROXY_SLOTS`:
//! `jmp qword ptr [rip + PROXY_SLOTS + 8*N]`. There is no prologue, no stack
//! adjustment and no register is touched, so register arguments, stack
//! arguments, shadow space and the return address reach the original export
//! unchanged, and it returns directly to our caller.
//!
//! GENERATED from `CarX-Modding/src/Doorstop/src/windows/proxy/proxylist.txt`,
//! in the same order as `PROXY_NAMES` (`proxy_names.rs`) and `dll.def`.

use super::proxy::PROXY_SLOTS;

/// One naked export. `$name` is the exported symbol and `$off` the byte offset
/// of its slot inside `PROXY_SLOTS` (index * 8).
macro_rules! export_stub {
    ($name:literal, $off:literal) => {
        core::arch::global_asm!(
            ".text",
            concat!(".globl ", $name),
            concat!($name, ":"),
            concat!("jmp qword ptr [rip + {slots} + ", $off, "]"),
            slots = sym PROXY_SLOTS,
        );
    };
}

// Target of every slot whose export the real DLL does not provide. The caller
// asked for something the real library does not have, so this traps. It does
// not return a fake value.
core::arch::global_asm!(
    ".text",
    ".globl doorstop_proxy_missing",
    "doorstop_proxy_missing:",
    "ud2",
);

export_stub!("GetFileVersionInfoA", 0);
export_stub!("GetFileVersionInfoByHandle", 8);
export_stub!("GetFileVersionInfoExA", 16);
export_stub!("GetFileVersionInfoExW", 24);
export_stub!("GetFileVersionInfoSizeA", 32);
export_stub!("GetFileVersionInfoSizeExA", 40);
export_stub!("GetFileVersionInfoSizeExW", 48);
export_stub!("GetFileVersionInfoSizeW", 56);
export_stub!("GetFileVersionInfoW", 64);
export_stub!("VerFindFileA", 72);
export_stub!("VerFindFileW", 80);
export_stub!("VerInstallFileA", 88);
export_stub!("VerInstallFileW", 96);
export_stub!("VerLanguageNameA", 104);
export_stub!("VerLanguageNameW", 112);
export_stub!("VerQueryValueA", 120);
export_stub!("VerQueryValueW", 128);
export_stub!("Private1", 136);
export_stub!("SvchostPushServiceGlobals", 144);
export_stub!("WinHttpAddRequestHeaders", 152);
export_stub!("WinHttpAutoProxySvcMain", 160);
export_stub!("WinHttpCheckPlatform", 168);
export_stub!("WinHttpCloseHandle", 176);
export_stub!("WinHttpConnect", 184);
export_stub!("WinHttpConnectionDeletePolicyEntries", 192);
export_stub!("WinHttpConnectionDeleteProxyInfo", 200);
export_stub!("WinHttpConnectionFreeNameList", 208);
export_stub!("WinHttpConnectionFreeProxyInfo", 216);
export_stub!("WinHttpConnectionFreeProxyList", 224);
export_stub!("WinHttpConnectionGetNameList", 232);
export_stub!("WinHttpConnectionGetProxyInfo", 240);
export_stub!("WinHttpConnectionGetProxyList", 248);
export_stub!("WinHttpConnectionSetPolicyEntries", 256);
export_stub!("WinHttpConnectionSetProxyInfo", 264);
export_stub!("WinHttpConnectionUpdateIfIndexTable", 272);
export_stub!("WinHttpCrackUrl", 280);
export_stub!("WinHttpCreateProxyResolver", 288);
export_stub!("WinHttpCreateUrl", 296);
export_stub!("WinHttpDetectAutoProxyConfigUrl", 304);
export_stub!("WinHttpFreeProxyResult", 312);
export_stub!("WinHttpFreeProxyResultEx", 320);
export_stub!("WinHttpFreeProxySettings", 328);
export_stub!("WinHttpGetDefaultProxyConfiguration", 336);
export_stub!("WinHttpGetIEProxyConfigForCurrentUser", 344);
export_stub!("WinHttpGetProxyForUrl", 352);
export_stub!("WinHttpGetProxyForUrlEx", 360);
export_stub!("WinHttpGetProxyForUrlEx2", 368);
export_stub!("WinHttpGetProxyForUrlHvsi", 376);
export_stub!("WinHttpGetProxyResult", 384);
export_stub!("WinHttpGetProxyResultEx", 392);
export_stub!("WinHttpGetProxySettingsVersion", 400);
export_stub!("WinHttpGetTunnelSocket", 408);
export_stub!("WinHttpOpen", 416);
export_stub!("WinHttpOpenRequest", 424);
export_stub!("WinHttpPacJsWorkerMain", 432);
export_stub!("WinHttpProbeConnectivity", 440);
export_stub!("WinHttpQueryAuthSchemes", 448);
export_stub!("WinHttpQueryDataAvailable", 456);
export_stub!("WinHttpQueryHeaders", 464);
export_stub!("WinHttpQueryOption", 472);
export_stub!("WinHttpReadData", 480);
export_stub!("WinHttpReadProxySettings", 488);
export_stub!("WinHttpReadProxySettingsHvsi", 496);
export_stub!("WinHttpReceiveResponse", 504);
export_stub!("WinHttpResetAutoProxy", 512);
export_stub!("WinHttpSaveProxyCredentials", 520);
export_stub!("WinHttpSendRequest", 528);
export_stub!("WinHttpSetCredentials", 536);
export_stub!("WinHttpSetDefaultProxyConfiguration", 544);
export_stub!("WinHttpSetOption", 552);
export_stub!("WinHttpSetStatusCallback", 560);
export_stub!("WinHttpSetTimeouts", 568);
export_stub!("WinHttpTimeFromSystemTime", 576);
export_stub!("WinHttpTimeToSystemTime", 584);
export_stub!("WinHttpWebSocketClose", 592);
export_stub!("WinHttpWebSocketCompleteUpgrade", 600);
export_stub!("WinHttpWebSocketQueryCloseStatus", 608);
export_stub!("WinHttpWebSocketReceive", 616);
export_stub!("WinHttpWebSocketSend", 624);
export_stub!("WinHttpWebSocketShutdown", 632);
export_stub!("WinHttpWriteData", 640);
export_stub!("WinHttpWriteProxySettings", 648);
export_stub!("CreateDXGIFactory", 656);
export_stub!("CreateDXGIFactory1", 664);
export_stub!("CreateDXGIFactory2", 672);
export_stub!("DXGIDeclareAdapterRemovalSupport", 680);
export_stub!("DXGIGetDebugInterface1", 688);
