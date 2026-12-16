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
const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_STATUS_TEXT: u32 = 20;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

/// Outcome of [`http_get`], mapped by the caller onto the C# behaviour.
pub enum HttpError {
    /// A non-success status other than 404 (after redirects):
    /// `HttpRequestException` from `EnsureSuccessStatusCode`.
    Status(u32, String),
    /// The body or Content-Length is over the limit: `InvalidDataException`.
    TooLarge,
    /// The 15 s budget elapsed before the response headers:
    /// `TaskCanceledException` (`HttpClient.Timeout`).
    Timeout,
    /// The 15 s token was canceled while the body was read: the
    /// `OperationCanceledException` of `ReadAsync` ("The operation was
    /// canceled.").
    Canceled,
    /// Any transport failure: `HttpRequestException`/`IOException` with this
    /// message.
    Transport(String),
}

/// `ERROR_WINHTTP_*` codes used below.
const ERROR_WINHTTP_TIMEOUT: u32 = 12002;
const ERROR_WINHTTP_NAME_NOT_RESOLVED: u32 = 12007;
const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
const ERROR_WINHTTP_CONNECTION_ERROR: u32 = 12030;
const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
const WINHTTP_OPTION_REDIRECT_POLICY_NEVER: u32 = 0;
const WINHTTP_QUERY_LOCATION: u32 = 33;
/// `HttpClientHandler.MaxAutomaticRedirections` default.
const MAX_REDIRECTS: u32 = 50;

/// The live request handle and whether the deadline watchdog closed it.
/// Closing the request handle is the documented way to cancel a
/// synchronous WinHTTP call that is in progress.
struct Watched {
    request: usize,
    fired: bool,
}

type Shared = std::sync::Arc<(std::sync::Mutex<Watched>, std::sync::Condvar)>;

/// Stops the watchdog thread when the download ends.
struct Watchdog {
    shared: Shared,
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Watchdog {
    fn start(deadline: Instant, close: WinHttpCloseHandle) -> Self {
        let shared: Shared = std::sync::Arc::new((std::sync::Mutex::new(Watched { request: 0, fired: false }), std::sync::Condvar::new()));
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (s, d) = (shared.clone(), done.clone());
        std::thread::spawn(move || {
            let (lock, cv) = &*s;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if d.load(std::sync::atomic::Ordering::SeqCst) {
                    return;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                g = cv.wait_timeout(g, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
            }
            g.fired = true;
            if g.request != 0 {
                // SAFETY: the request handle is live (the owner clears it
                // under this lock before closing it itself), and is closed
                // here exactly once.
                unsafe { close(g.request as Handle) };
                g.request = 0;
            }
        });
        Watchdog { shared, done }
    }

    /// Publishes the current request handle. False when the deadline
    /// already passed (the handle is then closed here).
    fn watch(&self, request: Handle, close: WinHttpCloseHandle) -> bool {
        let mut g = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.fired {
            // SAFETY: `request` is a live handle owned by the caller.
            unsafe { close(request) };
            return false;
        }
        g.request = request as usize;
        true
    }

    /// Takes the request back and closes it (unless the watchdog did).
    fn release(&self, close: WinHttpCloseHandle) {
        let mut g = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.request != 0 {
            // SAFETY: the handle is live and owned by this hop.
            unsafe { close(g.request as Handle) };
            g.request = 0;
        }
    }

    fn fired(&self) -> bool {
        self.shared.0.lock().unwrap_or_else(|e| e.into_inner()).fired
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
        self.shared.1.notify_all();
    }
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

/// The response of one hop: status, reason phrase, Location, Content-Length.
struct Head {
    status: u32,
    reason: String,
    location: Option<String>,
    content_length: Option<u64>,
}

/// `GET url` as `UnityBaseLibraries.Download` does it with `HttpClient`:
/// redirects followed by hand (at most 50, never HTTPS to HTTP), a 15 s
/// budget for the whole call (headers and body), and a `limit` on the body.
/// `Ok(None)` is HTTP 404.
pub fn http_get(url: &str, timeout: Duration, limit: u64) -> Result<Option<Vec<u8>>, HttpError> {
    let started = Instant::now();
    let deadline = started + timeout;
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
    let remaining_ms = || -> Result<i32, HttpError> {
        let left = deadline.checked_duration_since(Instant::now()).ok_or(HttpError::Timeout)?;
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
        // SAFETY: reads the calling thread's last-error value.
        return Err(transport_error(unsafe { GetLastError() }, "open", "", 0));
    }
    handles.list.push(session);
    let ms = remaining_ms()?;
    // SAFETY: `session` is a live session handle.
    unsafe { set_timeouts(session, ms, ms, ms, ms) };

    let watchdog = Watchdog::start(deadline, close);
    let mut current = url.to_string();
    let mut redirects = 0u32;
    loop {
        let (secure, host, port, path) =
            split_url(&current).ok_or_else(|| HttpError::Transport(format!("Invalid URI: {current}")))?;
        let fail = |what: &str, body: bool| -> HttpError {
            if watchdog.fired() {
                return if body { HttpError::Canceled } else { HttpError::Timeout };
            }
            // SAFETY: reads the calling thread's last-error value.
            let code = unsafe { GetLastError() };
            if body && code == ERROR_WINHTTP_TIMEOUT {
                return HttpError::Canceled;
            }
            transport_error(code, what, &host, port)
        };
        let whost = wide(&host);
        // SAFETY: `whost` is NUL-terminated and outlives the call.
        let conn = unsafe { connect(session, whost.as_ptr(), port, 0) };
        if conn.is_null() {
            return Err(fail("connect", false));
        }
        handles.list.push(conn);
        let verb = wide("GET");
        let wpath = wide(&path);
        // SAFETY: verb and path are NUL-terminated; null version, referrer
        // and accept types select the defaults.
        let request = unsafe {
            open_request(conn, verb.as_ptr(), wpath.as_ptr(), ptr::null(), ptr::null(), ptr::null(), if secure { WINHTTP_FLAG_SECURE } else { 0 })
        };
        if request.is_null() {
            return Err(fail("request", false));
        }
        if !watchdog.watch(request, close) {
            return Err(HttpError::Timeout);
        }
        let policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        // SAFETY: the option buffer is a u32 of the size given.
        unsafe { set_option(request, WINHTTP_OPTION_REDIRECT_POLICY, (&policy as *const u32).cast(), 4) };
        let result = (|| -> Result<Head, HttpError> {
            let ms = remaining_ms()?;
            // SAFETY: `request` is live (the watchdog closes it only under
            // its lock, after which every call below fails cleanly).
            unsafe { set_timeouts(request, ms, ms, ms, ms) };
            // SAFETY: `request` is live; no extra headers or body.
            if unsafe { send(request, ptr::null(), 0, ptr::null(), 0, 0, 0) } == 0 {
                return Err(fail("send", false));
            }
            // SAFETY: `request` is live; the reserved argument must be null.
            if unsafe { receive(request, ptr::null_mut()) } == 0 {
                return Err(fail("receive", false));
            }
            let mut status: u32 = 0;
            let mut len: u32 = 4;
            // SAFETY: `status` is a u32 out-buffer of `len` bytes.
            let ok = unsafe {
                query(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, ptr::null(), (&mut status as *mut u32).cast(), &mut len, ptr::null_mut())
            };
            if ok == 0 {
                return Err(fail("status", false));
            }
            let header_text = |info: u32| -> Option<String> {
                let mut buf = vec![0u16; 4096];
                let mut bytes = (buf.len() * 2) as u32;
                // SAFETY: `buf` has `bytes` writable bytes.
                let ok = unsafe { query(request, info, ptr::null(), buf.as_mut_ptr().cast(), &mut bytes, ptr::null_mut()) };
                (ok != 0).then(|| String::from_utf16_lossy(&buf[..(bytes as usize / 2)]))
            };
            Ok(Head {
                status,
                reason: header_text(WINHTTP_QUERY_STATUS_TEXT).unwrap_or_default(),
                location: header_text(WINHTTP_QUERY_LOCATION),
                content_length: header_text(WINHTTP_QUERY_CONTENT_LENGTH).and_then(|c| c.trim().parse::<u64>().ok()),
            })
        })();
        let head = match result {
            Ok(h) => h,
            Err(e) => {
                watchdog.release(close);
                return Err(e);
            }
        };

        // SocketsHttpHandler's RedirectHandler: 300, 301, 302, 303, 307, 308
        // with a Location, at most 50 hops, never HTTPS to HTTP. Otherwise the
        // 3xx response itself is returned (and fails EnsureSuccessStatusCode).
        if matches!(head.status, 300 | 301 | 302 | 303 | 307 | 308) {
            if let Some(next) = head.location.as_deref().and_then(|l| resolve_location(&current, l)) {
                let downgrade = secure && next.starts_with("http://");
                if redirects < MAX_REDIRECTS && !downgrade {
                    redirects += 1;
                    watchdog.release(close);
                    current = next;
                    continue;
                }
            }
        }

        if head.status == 404 {
            watchdog.release(close);
            return Ok(None);
        }
        if !(200..=299).contains(&head.status) {
            watchdog.release(close);
            return Err(HttpError::Status(head.status, head.reason));
        }
        if head.content_length.is_some_and(|n| n > limit) {
            watchdog.release(close);
            return Err(HttpError::TooLarge);
        }

        let mut body: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 81_920];
        let outcome = loop {
            if watchdog.fired() || Instant::now() >= deadline {
                break Err(HttpError::Canceled);
            }
            let mut got: u32 = 0;
            // SAFETY: `chunk` has `chunk.len()` writable bytes; `got` is an
            // out-pointer. A handle closed by the watchdog makes this fail.
            if unsafe { read(request, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut got) } == 0 {
                break Err(fail("read", true));
            }
            if got == 0 {
                // ContentLengthReadStream: an early end is an IOException.
                if let Some(n) = head.content_length {
                    if (body.len() as u64) < n {
                        break Err(HttpError::Transport(format!(
                            "The response ended prematurely, with at least {} additional bytes expected.",
                            n - body.len() as u64
                        )));
                    }
                }
                break Ok(());
            }
            if body.len() as u64 + u64::from(got) > limit {
                break Err(HttpError::TooLarge);
            }
            body.extend_from_slice(&chunk[..got as usize]);
        };
        watchdog.release(close);
        return outcome.map(|()| Some(body));
    }
}

/// Resolves a `Location` value against the current URL (absolute,
/// scheme-relative, rooted or relative). `None` for an unsupported scheme.
fn resolve_location(current: &str, location: &str) -> Option<String> {
    let location = location.trim();
    let lower = location.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(location.to_string());
    }
    if location.contains("://") {
        return None;
    }
    let (scheme, rest) = current.split_once("://")?;
    if let Some(r) = location.strip_prefix("//") {
        return Some(format!("{scheme}://{r}"));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if location.starts_with('/') {
        return Some(format!("{scheme}://{authority}{location}"));
    }
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let dir = &path[..path.rfind('/').map_or(0, |i| i + 1)];
    Some(format!("{scheme}://{authority}{dir}{location}"))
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

/// The .NET 6 message for a WinHTTP failure. Socket-level failures carry
/// the OS text of the matching Winsock error (in the system language, as
/// `SocketException.Message` does) plus ` (host:port)`.
fn transport_error(code: u32, what: &str, host: &str, port: u16) -> HttpError {
    let socket = |wsa: u32| HttpError::Transport(format!("{} ({host}:{port})", system_message(wsa)));
    match code {
        ERROR_WINHTTP_TIMEOUT => HttpError::Timeout,
        ERROR_WINHTTP_NAME_NOT_RESOLVED => socket(11001), // WSAHOST_NOT_FOUND
        ERROR_WINHTTP_CANNOT_CONNECT => socket(10061),    // WSAECONNREFUSED
        ERROR_WINHTTP_CONNECTION_ERROR => HttpError::Transport("An error occurred while sending the request.".into()),
        12175 | 12045 | 12044 | 12057 | 12037 | 12038 => {
            HttpError::Transport("The SSL connection could not be established, see inner exception.".into())
        }
        _ => HttpError::Transport(format!("An error occurred while sending the request. (WinHTTP {what} error {code})")),
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn FormatMessageW(flags: u32, source: *const c_void, id: u32, lang: u32, buf: *mut u16, size: u32, args: *mut c_void) -> u32;
}

/// `Interop.Kernel32.GetMessage(code)`: `FormatMessageW(FROM_SYSTEM |
/// IGNORE_INSERTS)`, trailing whitespace trimmed; "Unknown error (0x…)" when
/// the system has no text.
fn system_message(code: u32) -> String {
    const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x200;
    const FORMAT_MESSAGE_FROM_SYSTEM: u32 = 0x1000;
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` is writable for its length and the size matches; no
    // source or arguments are used with these flags.
    let n = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            ptr::null(),
            code,
            0,
            buf.as_mut_ptr(),
            buf.len() as u32,
            ptr::null_mut(),
        )
    };
    if n == 0 {
        return format!("Unknown error (0x{code:x})");
    }
    String::from_utf16_lossy(&buf[..n as usize]).trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_resolve_like_uri() {
        let base = "https://h.example/libraries/6000.zip?x=1";
        assert_eq!(resolve_location(base, "https://o.example/a").as_deref(), Some("https://o.example/a"));
        assert_eq!(resolve_location(base, "//c.example/z").as_deref(), Some("https://c.example/z"));
        assert_eq!(resolve_location(base, "/root.zip").as_deref(), Some("https://h.example/root.zip"));
        assert_eq!(resolve_location(base, "rel.zip").as_deref(), Some("https://h.example/libraries/rel.zip"));
        assert_eq!(resolve_location(base, "ftp://x/y"), None);
    }

    #[test]
    fn winsock_text_comes_from_the_system() {
        let m = system_message(11001);
        assert!(!m.is_empty() && !m.ends_with('\n'));
        match transport_error(ERROR_WINHTTP_NAME_NOT_RESOLVED, "connect", "h", 443) {
            HttpError::Transport(t) => assert_eq!(t, format!("{m} (h:443)")),
            _ => panic!("expected a transport error"),
        }
    }

    /// A one-shot local HTTP server: answers each accepted connection with the
    /// next script entry (`(head, body chunks, delay between chunks)`).
    fn serve(script: Vec<(String, Vec<Vec<u8>>, u64)>) -> u16 {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for (head, chunks, delay) in script {
                let Ok((mut c, _)) = listener.accept() else { return };
                let mut buf = [0u8; 4096];
                let _ = c.read(&mut buf);
                let _ = c.write_all(head.as_bytes());
                for ch in chunks {
                    std::thread::sleep(Duration::from_millis(delay));
                    if c.write_all(&ch).is_err() {
                        break;
                    }
                }
            }
        });
        port
    }

    #[test]
    fn body_deadline_cancels_a_trickling_download() {
        let chunks = (0..40).map(|_| vec![b'x']).collect();
        let port = serve(vec![("HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n".into(), chunks, 200)]);
        let t = Instant::now();
        let r = http_get(&format!("http://127.0.0.1:{port}/a.zip"), Duration::from_millis(1500), 1 << 20);
        assert!(matches!(r, Err(HttpError::Canceled)), "expected Canceled");
        assert!(t.elapsed() < Duration::from_millis(3000), "took {:?}", t.elapsed());
    }

    #[test]
    fn redirects_are_followed_and_short_bodies_fail() {
        let port = serve(vec![
            ("HTTP/1.1 302 Found\r\nLocation: /b.zip\r\nContent-Length: 0\r\n\r\n".into(), vec![], 0),
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n".into(), vec![b"abc".to_vec()], 0),
        ]);
        let r = http_get(&format!("http://127.0.0.1:{port}/a.zip"), Duration::from_secs(10), 1 << 20);
        assert_eq!(r.ok().flatten().as_deref(), Some(&b"abc"[..]));

        let port = serve(vec![("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n".into(), vec![b"abc".to_vec()], 0)]);
        match http_get(&format!("http://127.0.0.1:{port}/a.zip"), Duration::from_secs(10), 1 << 20) {
            Err(HttpError::Transport(m)) => {
                assert_eq!(m, "The response ended prematurely, with at least 7 additional bytes expected.")
            }
            Err(HttpError::Status(c, _)) => panic!("status {c}"),
            Err(_) => panic!("unexpected error kind"),
            Ok(_) => panic!("short body accepted"),
        }

        let port = serve(vec![("HTTP/1.1 301 Moved\r\nContent-Length: 0\r\n\r\n".into(), vec![], 0)]);
        match http_get(&format!("http://127.0.0.1:{port}/a.zip"), Duration::from_secs(10), 1 << 20) {
            Err(HttpError::Status(301, reason)) => assert_eq!(reason, "Moved"),
            _ => panic!("a 3xx without Location must fail as its status"),
        }
    }
}

