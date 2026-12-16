//! Operating-system services the managed bootstrap used through .NET, here
//! taken from Windows itself (no third-party code):
//!
//! * [`http_get`]: `HttpClient.GetAsync` + bounded read (`UnityBaseLibraries.Download`)
//!   through the system `winhttp.dll`.
//! * [`product_version`]: `FileVersionInfo.GetVersionInfo(path).ProductVersion`
//!   through the system `version.dll`, with .NET's code-page fallback order.
//! * [`now_round_trip`]: `DateTimeOffset.Now.ToString("O")`.
//!
//! The system DLLs are loaded by full path from `System32`, so the loader's
//! own `winhttp.dll` proxy (or a `version.dll` proxy) is never picked up.

use core::ffi::c_void;
use core::ptr;
use std::time::{Duration, Instant};

use super::win;
use crate::dotnet;

type Handle = *mut c_void;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn system_module(name: &str) -> Option<win::Module> {
    let dir = win::system_dir()?;
    win::load_library(&format!("{}\\{}", dir.trim_end_matches('\\'), name))
}

macro_rules! bind {
    ($module:expr, $name:literal, $ty:ty) => {{
        let addr = win::proc_address($module, $name)?;
        // SAFETY: `addr` is the export `$name` of the system DLL; `$ty` is its
        // documented signature. fn pointer and usize have the same size.
        unsafe { core::mem::transmute::<usize, $ty>(addr) }
    }};
}

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemTimePreciseAsFileTime(ft: *mut u64);
    fn FileTimeToLocalFileTime(utc: *const u64, local: *mut u64) -> i32;
}

/// `DateTimeOffset.Now.ToString("O")`.
pub fn now_round_trip() -> String {
    let mut utc: u64 = 0;
    let mut local: u64 = 0;
    // SAFETY: both are valid out-pointers to FILETIME-sized (u64) storage.
    unsafe {
        GetSystemTimePreciseAsFileTime(&mut utc);
        if FileTimeToLocalFileTime(&utc, &mut local) == 0 {
            local = utc;
        }
    }
    let offset_ticks = local as i64 - utc as i64;
    let offset_minutes = (offset_ticks as f64 / 600_000_000.0).round() as i32;
    dotnet::round_trip_timestamp(local, offset_minutes)
}

// ---------------------------------------------------------------------------
// FileVersionInfo
// ---------------------------------------------------------------------------

type GetFileVersionInfoSizeW = unsafe extern "system" fn(*const u16, *mut u32) -> u32;
type GetFileVersionInfoW = unsafe extern "system" fn(*const u16, u32, u32, *mut c_void) -> i32;
type VerQueryValueW = unsafe extern "system" fn(*const c_void, *const u16, *mut *mut c_void, *mut u32) -> i32;

/// `FileVersionInfo.GetVersionInfo(path).ProductVersion`. `Ok(None)` is a
/// file without a version resource (`ProductVersion == null`). `Err` is the
/// `FileNotFoundException` .NET throws for a missing file.
pub fn product_version(path: &str) -> Result<Option<String>, String> {
    if !win::file_exists(path) {
        return Err(path.to_string());
    }
    let Some(version) = system_module("version.dll") else { return Ok(None) };
    let Some(result) = (|| -> Option<Option<String>> {
        let size_fn = bind!(version, "GetFileVersionInfoSizeW", GetFileVersionInfoSizeW);
        let info_fn = bind!(version, "GetFileVersionInfoW", GetFileVersionInfoW);
        let query_fn = bind!(version, "VerQueryValueW", VerQueryValueW);
        let wpath = wide(path);
        let mut handle = 0u32;
        // SAFETY: `wpath` is NUL-terminated; `handle` is a valid out-pointer.
        let size = unsafe { size_fn(wpath.as_ptr(), &mut handle) };
        if size == 0 {
            return Some(None);
        }
        let mut buf = vec![0u8; size as usize];
        // SAFETY: `buf` has exactly `size` writable bytes.
        if unsafe { info_fn(wpath.as_ptr(), 0, size, buf.as_mut_ptr().cast()) } == 0 {
            return Some(None);
        }
        let query = |name: &str| -> Option<(*mut c_void, u32)> {
            let w = wide(name);
            let mut p: *mut c_void = ptr::null_mut();
            let mut len = 0u32;
            // SAFETY: `buf` is the block GetFileVersionInfoW filled; `w` is
            // NUL-terminated; `p` and `len` are valid out-pointers.
            let ok = unsafe { query_fn(buf.as_ptr().cast(), w.as_ptr(), &mut p, &mut len) };
            (ok != 0 && !p.is_null()).then_some((p, len))
        };
        // `GetFileVersionString`: the NUL-terminated UTF-16 value, or "".
        let string = |name: &str| -> String {
            match query(name) {
                Some((p, _)) => {
                    let mut units = Vec::new();
                    let base = p.cast::<u16>().cast_const();
                    let end = buf.as_ptr_range().end.cast::<u16>();
                    let mut i = 0usize;
                    loop {
                        // SAFETY: VerQueryValueW returns a pointer into `buf`;
                        // the walk stops at the first NUL or the end of `buf`.
                        let cur = unsafe { base.add(i) };
                        if cur >= end {
                            break;
                        }
                        let u = unsafe { cur.read_unaligned() };
                        if u == 0 {
                            break;
                        }
                        units.push(u);
                        i += 1;
                    }
                    String::from_utf16_lossy(&units)
                }
                None => String::new(),
            }
        };
        // `GetVarEntry`: (language << 16) | code page of the first translation,
        // else 0x040904E4.
        let lcid = match query("\\VarFileInfo\\Translation") {
            Some((p, len)) if len >= 4 => {
                // SAFETY: at least four bytes are available at `p`.
                let lang = unsafe { p.cast::<u16>().read_unaligned() } as u32;
                let cp = unsafe { p.cast::<u16>().add(1).read_unaligned() } as u32;
                (lang << 16) | cp
            }
            _ => 0x0409_04E4,
        };
        // `GetVersionInfoForCodePage` succeeds when FileVersion is non-empty;
        // the fields of the last attempt are the ones that remain.
        let attempt = |code: u32| -> (bool, String) {
            let hex = format!("{code:08X}");
            let file_version = string(&format!("\\StringFileInfo\\{hex}\\FileVersion"));
            let product = string(&format!("\\StringFileInfo\\{hex}\\ProductVersion"));
            (!file_version.is_empty(), product)
        };
        let (ok, mut product) = attempt(lcid);
        if !ok {
            for code in [0x0409_04B0u32, 0x0409_04E4, 0x0409_0000] {
                if code == lcid {
                    continue;
                }
                let (ok, p) = attempt(code);
                product = p;
                if ok {
                    break;
                }
            }
        }
        Some(Some(product))
    })() else {
        return Ok(None);
    };
    Ok(result)
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

type WinHttpOpen = unsafe extern "system" fn(*const u16, u32, *const u16, *const u16, u32) -> Handle;
type WinHttpConnect = unsafe extern "system" fn(Handle, *const u16, u16, u32) -> Handle;
type WinHttpOpenRequest =
    unsafe extern "system" fn(Handle, *const u16, *const u16, *const u16, *const u16, *const *const u16, u32) -> Handle;
type WinHttpSetOption = unsafe extern "system" fn(Handle, u32, *const c_void, u32) -> i32;
type WinHttpSetTimeouts = unsafe extern "system" fn(Handle, i32, i32, i32, i32) -> i32;
type WinHttpSendRequest = unsafe extern "system" fn(Handle, *const u16, u32, *const c_void, u32, u32, usize) -> i32;
type WinHttpReceiveResponse = unsafe extern "system" fn(Handle, *mut c_void) -> i32;
type WinHttpQueryHeaders = unsafe extern "system" fn(Handle, u32, *const u16, *mut c_void, *mut u32, *mut u32) -> i32;
type WinHttpReadData = unsafe extern "system" fn(Handle, *mut c_void, u32, *mut u32) -> i32;
type WinHttpCloseHandle = unsafe extern "system" fn(Handle) -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
}

const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_OPTION_RECEIVE_TIMEOUT: u32 = 7;
const WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS: u32 = 89;
const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_STATUS_TEXT: u32 = 20;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

/// Outcome of [`http_get`], mapped by the caller onto the C# behaviour.
pub enum HttpError {
    /// A non-success status other than 404: `HttpRequestException`.
    Status(u32, String),
    /// The body or Content-Length is over the limit: `InvalidDataException`.
    TooLarge,
    /// The 15 s budget elapsed: `TaskCanceledException`.
    Timeout,
    /// Any transport failure: `HttpRequestException` with this message.
    Transport(String),
}

struct Handles {
    close: WinHttpCloseHandle,
    list: Vec<Handle>,
}

impl Drop for Handles {
    fn drop(&mut self) {
        for h in self.list.drain(..).rev() {
            // SAFETY: each handle came from a successful WinHttp* open call
            // and is closed exactly once, children before parents.
            unsafe { (self.close)(h) };
        }
    }
}

/// `GET url` with an overall `timeout` and a `limit` on the body. `Ok(None)`
/// is HTTP 404.
pub fn http_get(url: &str, timeout: Duration, limit: u64) -> Result<Option<Vec<u8>>, HttpError> {
    let started = Instant::now();
    let (secure, host, port, path) = split_url(url).ok_or_else(|| HttpError::Transport(format!("Invalid URI: {url}")))?;
    let module = system_module("winhttp.dll").ok_or_else(|| HttpError::Transport("winhttp.dll could not be loaded.".into()))?;
    let api = (|| {
        Some((
            bind!(module, "WinHttpOpen", WinHttpOpen),
            bind!(module, "WinHttpConnect", WinHttpConnect),
            bind!(module, "WinHttpOpenRequest", WinHttpOpenRequest),
            bind!(module, "WinHttpSetOption", WinHttpSetOption),
            bind!(module, "WinHttpSetTimeouts", WinHttpSetTimeouts),
            bind!(module, "WinHttpSendRequest", WinHttpSendRequest),
            bind!(module, "WinHttpReceiveResponse", WinHttpReceiveResponse),
            bind!(module, "WinHttpQueryHeaders", WinHttpQueryHeaders),
            bind!(module, "WinHttpReadData", WinHttpReadData),
            bind!(module, "WinHttpCloseHandle", WinHttpCloseHandle),
        ))
    })()
    .ok_or_else(|| HttpError::Transport("winhttp.dll is missing an export.".into()))?;
    let (open, connect, open_request, set_option, set_timeouts, send, receive, query, read, close) = api;
    let mut handles = Handles { close, list: Vec::new() };
    let fail = |what: &str| -> HttpError {
        // SAFETY: reads the calling thread's last-error value.
        let code = unsafe { GetLastError() };
        transport_error(code, what, &host, port)
    };
    let remaining_ms = |started: Instant| -> Result<i32, HttpError> {
        let left = timeout.checked_sub(started.elapsed()).ok_or(HttpError::Timeout)?;
        Ok(left.as_millis().clamp(1, i32::MAX as u128) as i32)
    };

    // HttpClient uses the system proxy settings and sends no User-Agent.
    // SAFETY: null strings are allowed for agent, proxy name and bypass.
    let mut session = unsafe { open(ptr::null(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, ptr::null(), ptr::null(), 0) };
    if session.is_null() {
        // Before Windows 8.1: the WinHTTP default proxy configuration.
        // SAFETY: as above.
        session = unsafe { open(ptr::null(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, ptr::null(), ptr::null(), 0) };
    }
    if session.is_null() {
        return Err(fail("open"));
    }
    handles.list.push(session);
    let ms = remaining_ms(started)?;
    // SAFETY: `session` is a live session handle.
    unsafe { set_timeouts(session, ms, ms, ms, ms) };
    // HttpClient follows up to 50 redirects (never HTTPS to HTTP, which is
    // also WinHTTP's default policy).
    let redirects: u32 = 50;
    // SAFETY: the option buffer is a u32 of the size given.
    unsafe { set_option(session, WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS, (&redirects as *const u32).cast(), 4) };

    let whost = wide(&host);
    // SAFETY: `whost` is NUL-terminated and outlives the call.
    let conn = unsafe { connect(session, whost.as_ptr(), port, 0) };
    if conn.is_null() {
        return Err(fail("connect"));
    }
    handles.list.push(conn);
    let verb = wide("GET");
    let wpath = wide(&path);
    // SAFETY: verb and path are NUL-terminated; null version, referrer and
    // accept types select the defaults (HTTP/1.1, none, none).
    let request = unsafe {
        open_request(conn, verb.as_ptr(), wpath.as_ptr(), ptr::null(), ptr::null(), ptr::null(), if secure { WINHTTP_FLAG_SECURE } else { 0 })
    };
    if request.is_null() {
        return Err(fail("request"));
    }
    handles.list.push(request);
    // SAFETY: `request` is live; no extra headers or body.
    if unsafe { send(request, ptr::null(), 0, ptr::null(), 0, 0, 0) } == 0 {
        return Err(fail("send"));
    }
    // SAFETY: `request` is live; the reserved argument must be null.
    if unsafe { receive(request, ptr::null_mut()) } == 0 {
        return Err(fail("receive"));
    }

    let mut status: u32 = 0;
    let mut len: u32 = 4;
    // SAFETY: `status` is a u32 out-buffer of `len` bytes.
    let ok = unsafe {
        query(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, ptr::null(), (&mut status as *mut u32).cast(), &mut len, ptr::null_mut())
    };
    if ok == 0 {
        return Err(fail("status"));
    }
    let header_text = |info: u32| -> Option<String> {
        let mut buf = vec![0u16; 512];
        let mut bytes = (buf.len() * 2) as u32;
        // SAFETY: `buf` has `bytes` writable bytes.
        let ok = unsafe { query(request, info, ptr::null(), buf.as_mut_ptr().cast(), &mut bytes, ptr::null_mut()) };
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..(bytes as usize / 2)]))
    };
    if status == 404 {
        return Ok(None);
    }
    if !(200..=299).contains(&status) {
        let reason = header_text(WINHTTP_QUERY_STATUS_TEXT).unwrap_or_default();
        return Err(HttpError::Status(status, reason));
    }
    if let Some(cl) = header_text(WINHTTP_QUERY_CONTENT_LENGTH) {
        if let Ok(n) = cl.trim().parse::<u64>() {
            if n > limit {
                return Err(HttpError::TooLarge);
            }
        }
    }

    let mut body: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 81_920];
    loop {
        let ms = remaining_ms(started)?;
        // SAFETY: the option buffer is an i32 of the size given.
        unsafe { set_option(request, WINHTTP_OPTION_RECEIVE_TIMEOUT, (&ms as *const i32).cast(), 4) };
        let mut got: u32 = 0;
        // SAFETY: `chunk` has `chunk.len()` writable bytes; `got` is an out-pointer.
        if unsafe { read(request, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut got) } == 0 {
            return Err(fail("read"));
        }
        if got == 0 {
            break;
        }
        if body.len() as u64 + u64::from(got) > limit {
            return Err(HttpError::TooLarge);
        }
        body.extend_from_slice(&chunk[..got as usize]);
    }
    Ok(Some(body))
}

/// `https://host[:port]/path` → (secure, host, port, path-and-query).
fn split_url(url: &str) -> Option<(bool, String, u16, String)> {
    let (secure, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rfind(':') {
        Some(i) => (authority[..i].to_string(), authority[i + 1..].parse().ok()?),
        None => (authority.to_string(), if secure { 443 } else { 80 }),
    };
    if host.is_empty() {
        return None;
    }
    Some((secure, host, port, path))
}

/// The .NET 6 `HttpRequestException` / `TaskCanceledException` message for
/// the common WinHTTP failures.
fn transport_error(code: u32, what: &str, host: &str, port: u16) -> HttpError {
    match code {
        12002 => HttpError::Timeout,
        12007 => HttpError::Transport(format!("No such host is known. ({host}:{port})")),
        12029 => HttpError::Transport(format!(
            "No connection could be made because the target machine actively refused it. ({host}:{port})"
        )),
        12030 => HttpError::Transport("An error occurred while sending the request.".into()),
        12175 | 12045 | 12044 | 12057 | 12037 | 12038 => HttpError::Transport(
            "The SSL connection could not be established, see inner exception.".into(),
        ),
        _ => HttpError::Transport(format!("An error occurred while sending the request. (WinHTTP {what} error {code})")),
    }
}
