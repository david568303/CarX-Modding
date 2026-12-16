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
                        // SAFETY: `cur` is below `end`, inside `buf`.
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
                // SAFETY: as above; bytes 2..4 of the four available.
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
    /// The 15 s budget elapsed before the connection was ready to carry the
    /// request: the TCP connect (to the origin or the proxy), the proxy
    /// CONNECT, or the TLS handshake. .NET 6.0.7 reports "A task was
    /// canceled." there (measured with the original `Download`).
    ConnectTimeout,
    /// The 15 s budget elapsed after the request started to be sent, before
    /// the response headers: "The operation was canceled." on .NET 6.0.7.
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

type WinHttpQueryOption = unsafe extern "system" fn(Handle, u32, *mut c_void, *mut u32) -> i32;
type WinHttpQueryAuthSchemes = unsafe extern "system" fn(Handle, *mut u32, *mut u32, *mut u32) -> i32;
type WinHttpSetCredentials = unsafe extern "system" fn(Handle, u32, u32, *const u16, *const u16, *mut c_void) -> i32;
type StatusCallback = unsafe extern "system" fn(Handle, usize, u32, *mut c_void, u32);
type WinHttpSetStatusCallback = unsafe extern "system" fn(Handle, Option<StatusCallback>, u32, usize) -> usize;

/// The WinHTTP exports `http_get` uses.
#[derive(Clone, Copy)]
struct Api {
    open: WinHttpOpen,
    connect: WinHttpConnect,
    open_request: WinHttpOpenRequest,
    set_option: WinHttpSetOption,
    set_timeouts: WinHttpSetTimeouts,
    send: WinHttpSendRequest,
    receive: WinHttpReceiveResponse,
    query: WinHttpQueryHeaders,
    read: WinHttpReadData,
    close: WinHttpCloseHandle,
    query_option: WinHttpQueryOption,
    query_auth: WinHttpQueryAuthSchemes,
    set_credentials: WinHttpSetCredentials,
    set_status_callback: WinHttpSetStatusCallback,
}

/// The system `winhttp.dll` and its exports.
fn winhttp_api() -> Option<(win::Module, Api)> {
    let module = system_module("winhttp.dll")?;
    Some((
        module,
        Api {
            open: bind!(module, "WinHttpOpen", WinHttpOpen),
            connect: bind!(module, "WinHttpConnect", WinHttpConnect),
            open_request: bind!(module, "WinHttpOpenRequest", WinHttpOpenRequest),
            set_option: bind!(module, "WinHttpSetOption", WinHttpSetOption),
            set_timeouts: bind!(module, "WinHttpSetTimeouts", WinHttpSetTimeouts),
            send: bind!(module, "WinHttpSendRequest", WinHttpSendRequest),
            receive: bind!(module, "WinHttpReceiveResponse", WinHttpReceiveResponse),
            query: bind!(module, "WinHttpQueryHeaders", WinHttpQueryHeaders),
            read: bind!(module, "WinHttpReadData", WinHttpReadData),
            close: bind!(module, "WinHttpCloseHandle", WinHttpCloseHandle),
            query_option: bind!(module, "WinHttpQueryOption", WinHttpQueryOption),
            query_auth: bind!(module, "WinHttpQueryAuthSchemes", WinHttpQueryAuthSchemes),
            set_credentials: bind!(module, "WinHttpSetCredentials", WinHttpSetCredentials),
            set_status_callback: bind!(module, "WinHttpSetStatusCallback", WinHttpSetStatusCallback),
        },
    ))
}

const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const WINHTTP_ACCESS_TYPE_NAMED_PROXY: u32 = 3;
const WINHTTP_OPTION_PROXY: u32 = 38;
const WINHTTP_OPTION_SERVER_CERT_CONTEXT: u32 = 78;
const WINHTTP_AUTH_TARGET_PROXY: u32 = 1;
const WINHTTP_AUTH_SCHEME_BASIC: u32 = 0x1;
const WINHTTP_AUTH_SCHEME_NTLM: u32 = 0x2;
const WINHTTP_AUTH_SCHEME_DIGEST: u32 = 0x8;
const WINHTTP_AUTH_SCHEME_NEGOTIATE: u32 = 0x10;
const HTTP_STATUS_PROXY_AUTH_REQ: u32 = 407;
const WINHTTP_OPTION_CONTEXT_VALUE: u32 = 45;
const WINHTTP_OPTION_DISABLE_SECURE_PROTOCOL_FALLBACK: u32 = 144;
const WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER: u32 = 0x8;
const WINHTTP_CALLBACK_STATUS_SENDING_REQUEST: u32 = 0x10;
const PROGRESS_CONNECTED: u32 = 1;
const PROGRESS_SENDING: u32 = 2;

/// Records which steps a request reached, so a failure can be classified
/// as .NET's connection stages would (proxy unreachable, tunnel refused,
/// TLS failed, timeout before or after the connection was ready).
/// `context` is the address of the request's progress flags.
///
/// Observed WinHTTP order (Windows 11, synchronous handles): CONNECTED_TO_SERVER
/// when the TCP connection (to the origin or the proxy) is up; SENDING_REQUEST
/// only once the connection can carry the request, i.e. after the proxy
/// CONNECT and the TLS handshake for HTTPS. A TLS stall, a CONNECT stall and
/// a TCP stall never reach SENDING_REQUEST; a server that never answers the
/// headers does. The flags are set before the watchdog closes the handle, so
/// they stay valid after a timeout.
unsafe extern "system" fn progress_callback(_h: Handle, context: usize, status: u32, _info: *mut c_void, _len: u32) {
    if context == 0 {
        return;
    }
    // SAFETY: `context` is the address of a leaked (never freed) AtomicU32
    // that `send_hop` registered for this request.
    let flags = unsafe { &*(context as *const core::sync::atomic::AtomicU32) };
    let bit = match status {
        WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER => PROGRESS_CONNECTED,
        WINHTTP_CALLBACK_STATUS_SENDING_REQUEST => PROGRESS_SENDING,
        _ => 0,
    };
    flags.fetch_or(bit, core::sync::atomic::Ordering::SeqCst);
}

/// `WINHTTP_PROXY_INFO`.
#[repr(C)]
struct WinHttpProxyInfo {
    access_type: u32,
    proxy: *mut u16,
    bypass: *mut u16,
}

/// A failed request: the error, and whether `SocketsHttpHandler` would try
/// the next proxy of a `MultiProxy` (`RequestRetryType.RetryOnNextProxy`: the
/// TCP connection to the proxy could not be made).
struct HopError {
    error: HttpError,
    connect_failure: bool,
}

/// The proxy credential lookup of one request (`_proxy.Credentials`).
type CredentialFn = dyn Fn(&proxy::ProxyUri) -> Option<proxy::Credential>;

/// `GET url` as `UnityBaseLibraries.Download` does it with `HttpClient`
/// (`SocketsHttpHandler` with `UseProxy = true` and `HttpClient.DefaultProxy`):
/// each request picks its proxy as .NET 6 does (environment variables, then
/// the Windows settings; see `system_proxy`), redirects are followed by hand
/// (at most 50, never HTTPS to HTTP) and pick their proxy again, a 15 s
/// budget covers the whole call (headers and body), and `limit` caps the
/// body. `Ok(None)` is HTTP 404.
pub fn http_get(url: &str, timeout: Duration, limit: u64) -> Result<Option<Vec<u8>>, HttpError> {
    let started = Instant::now();
    let deadline = started + timeout;
    let (_module, api) = winhttp_api().ok_or_else(|| HttpError::Transport("winhttp.dll could not be loaded.".into()))?;
    let mut handles = Handles { close: api.close, list: Vec::new() };
    let remaining_ms = || -> Result<i32, HttpError> {
        // Out of time before a request is started: nothing is connected yet.
        let left = deadline.checked_duration_since(Instant::now()).ok_or(HttpError::ConnectTimeout)?;
        Ok(left.as_millis().clamp(1, i32::MAX as u128) as i32)
    };

    // The proxy is set per request (WINHTTP_OPTION_PROXY); the session itself
    // uses none. HttpClient sends no User-Agent.
    // SAFETY: null strings are allowed for agent, proxy name and bypass.
    let session = unsafe { (api.open)(ptr::null(), WINHTTP_ACCESS_TYPE_NO_PROXY, ptr::null(), ptr::null(), 0) };
    if session.is_null() {
        // SAFETY: reads the calling thread's last-error value.
        return Err(transport_error(unsafe { GetLastError() }, "open", "", 0));
    }
    handles.list.push(session);
    let ms = remaining_ms()?;
    // SAFETY: `session` is a live session handle.
    unsafe { (api.set_timeouts)(session, ms, ms, ms, ms) };
    // One TLS attempt per connection, as SslStream makes: by default WinHTTP
    // retries a failed handshake with a second, reduced ClientHello (secure
    // protocol fallback), which .NET never sends. Session-level option.
    let no_fallback: u32 = 1;
    // SAFETY: the option buffer is a BOOL of the size given.
    unsafe { (api.set_option)(session, WINHTTP_OPTION_DISABLE_SECURE_PROTOCOL_FALLBACK, (&no_fallback as *const u32).cast(), 4) };

    let watchdog = Watchdog::start(deadline, api.close);
    let system = system_proxy::get();
    let mut current = url.to_string();
    let mut redirects = 0u32;
    loop {
        let target = proxy::target(&current).ok_or_else(|| HttpError::Transport(format!("Invalid URI: {current}")))?;
        let route = system.route(&target, &current);
        let mut cursor = system_proxy::Cursor::new(route.proxies, route.multi);
        let mut via = cursor.read_next();
        let (mut got, head) = loop {
            let ms = remaining_ms()?;
            let attempt = match via.as_ref() {
                // WinHTTP will not send a loopback target to a proxy.
                Some(p) if target.loopback => {
                    let credential = route.credentials.as_deref().and_then(|f| f(p));
                    raw::send_hop(&target, p, credential, deadline).map(|(r, status, reason, location, content_length)| {
                        (Got::Raw(Box::new(r)), Head { status, reason, location, content_length })
                    })
                }
                _ => send_hop(&api, session, &mut handles, &watchdog, &target, via.as_ref(), route.credentials.as_deref(), ms)
                    .map(|(h, head)| (Got::Win(h), head)),
            };
            match attempt {
                Ok(done) => break done,
                Err(e) if e.connect_failure && cursor.multi => match cursor.read_next_after_failure() {
                    Some(next) => via = Some(next),
                    None => return Err(e.error),
                },
                Err(e) => return Err(e.error),
            }
        };

        // SocketsHttpHandler's RedirectHandler: 300, 301, 302, 303, 307, 308
        // with a Location, at most 50 hops, never HTTPS to HTTP. Otherwise the
        // 3xx response itself is returned (and fails EnsureSuccessStatusCode).
        if matches!(head.status, 300 | 301 | 302 | 303 | 307 | 308) {
            if let Some(next) = head.location.as_deref().and_then(|l| resolve_location(&current, l)) {
                let downgrade = target.secure && next.to_ascii_lowercase().starts_with("http://");
                if redirects < MAX_REDIRECTS && !downgrade {
                    redirects += 1;
                    watchdog.release(api.close);
                    current = next;
                    continue;
                }
            }
        }

        if head.status == 404 {
            watchdog.release(api.close);
            return Ok(None);
        }
        if !(200..=299).contains(&head.status) {
            watchdog.release(api.close);
            return Err(HttpError::Status(head.status, head.reason));
        }
        if head.content_length.is_some_and(|n| n > limit) {
            watchdog.release(api.close);
            return Err(HttpError::TooLarge);
        }

        let fail = |what: &str| -> HttpError {
            if watchdog.fired() {
                return HttpError::Canceled;
            }
            // SAFETY: reads the calling thread's last-error value.
            let code = unsafe { GetLastError() };
            if code == ERROR_WINHTTP_TIMEOUT {
                return HttpError::Canceled;
            }
            transport_error(code, what, &target.idn_host, target.port)
        };
        let mut body: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 81_920];
        let outcome = loop {
            if watchdog.fired() || Instant::now() >= deadline {
                break Err(HttpError::Canceled);
            }
            let got: u32 = match &mut got {
                Got::Raw(r) => match r.read(&mut chunk) {
                    Ok(n) => n as u32,
                    Err(e) => break Err(e),
                },
                Got::Win(request) => {
                    let mut n: u32 = 0;
                    // SAFETY: `chunk` has `chunk.len()` writable bytes; `n` is
                    // an out-pointer. A handle closed by the watchdog makes
                    // this fail.
                    if unsafe { (api.read)(*request, chunk.as_mut_ptr().cast(), chunk.len() as u32, &mut n) } == 0 {
                        break Err(fail("read"));
                    }
                    n
                }
            };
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
        watchdog.release(api.close);
        return outcome.map(|()| Some(body));
    }
}

/// The response being read: a WinHTTP request, or the raw connection used
/// for a loopback target through a proxy.
enum Got {
    Win(Handle),
    Raw(Box<raw::Response>),
}

/// One request through `via` (or direct): connect, open, set the proxy,
/// send, receive, answer a proxy challenge, and check the CONNECT tunnel.
/// On success, the request handle (owned by the watchdog) and its head.
#[allow(clippy::too_many_arguments)]
fn send_hop(
    api: &Api,
    session: Handle,
    handles: &mut Handles,
    watchdog: &Watchdog,
    target: &proxy::Target,
    via: Option<&proxy::ProxyUri>,
    credential: Option<&CredentialFn>,
    ms: i32,
) -> Result<(Handle, Head), HopError> {
    // A failure to reach the proxy names the proxy's endpoint, as .NET's
    // ConnectToTcpHostAsync does; otherwise the origin's.
    let (err_host, err_port) = match via {
        Some(p) => (p.idn_host.clone(), p.port),
        None => (target.idn_host.clone(), target.port),
    };
    // Progress of the request (see `progress_callback`); leaked so a late
    // notification can never see freed memory.
    let progress: &'static core::sync::atomic::AtomicU32 = Box::leak(Box::new(core::sync::atomic::AtomicU32::new(0)));
    let live_request = core::cell::Cell::new(ptr::null_mut::<c_void>());
    // A timeout before SENDING_REQUEST is .NET's connect-phase cancellation.
    let timeout = || {
        if progress.load(core::sync::atomic::Ordering::SeqCst) & PROGRESS_SENDING == 0 {
            HttpError::ConnectTimeout
        } else {
            HttpError::Timeout
        }
    };
    let fail = |what: &str| -> HopError {
        // SAFETY: reads the calling thread's last-error value.
        let code = unsafe { GetLastError() };
        if watchdog.fired() || code == ERROR_WINHTTP_TIMEOUT {
            return HopError { error: timeout(), connect_failure: false };
        }
        let reached = progress.load(core::sync::atomic::Ordering::SeqCst);
        let connected = reached & PROGRESS_CONNECTED != 0;
        let unreachable = matches!(code, ERROR_WINHTTP_CANNOT_CONNECT | ERROR_WINHTTP_NAME_NOT_RESOLVED);
        if unreachable && !connected {
            // ConnectToTcpHostAsync failed (for a proxy: RetryOnNextProxy).
            return HopError { error: transport_error(code, what, &err_host, err_port), connect_failure: via.is_some() };
        }
        // The TCP connection was made but no TLS session: through a proxy
        // (WinHTTP does not report the CONNECT exchange; a refused tunnel is
        // surfaced as a response and handled after `exchange`), or directly.
        // A proxy that drops the CONNECT without answering lands here too,
        // where .NET would report the tunnel I/O error instead.
        let request = live_request.get();
        if target.secure && connected && matches!(code, ERROR_WINHTTP_CANNOT_CONNECT | ERROR_WINHTTP_CONNECTION_ERROR) && !request.is_null() {
            let mut cert: *mut c_void = ptr::null_mut();
            let mut len = size_of::<*mut c_void>() as u32;
            // SAFETY: the buffer is one pointer, of the size given.
            let tls = unsafe { (api.query_option)(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, (&mut cert as *mut *mut c_void).cast(), &mut len) } != 0;
            if tls && !cert.is_null() {
                // SAFETY: a duplicated CERT_CONTEXT, freed once.
                unsafe { CertFreeCertificateContext(cert) };
            } else {
                return HopError { error: HttpError::Transport("The SSL connection could not be established, see inner exception.".into()), connect_failure: false };
            }
        }
        HopError { error: transport_error(code, what, &err_host, err_port), connect_failure: false }
    };
    let plain = |error: HttpError| HopError { error, connect_failure: false };

    let whost = wide(target.host.trim_start_matches('[').trim_end_matches(']'));
    // SAFETY: `whost` is NUL-terminated and outlives the call.
    let conn = unsafe { (api.connect)(session, whost.as_ptr(), target.port, 0) };
    if conn.is_null() {
        return Err(fail("connect"));
    }
    handles.list.push(conn);
    let verb = wide("GET");
    let wpath = wide(&target.path);
    // SAFETY: verb and path are NUL-terminated; null version, referrer and
    // accept types select the defaults.
    let request = unsafe {
        (api.open_request)(conn, verb.as_ptr(), wpath.as_ptr(), ptr::null(), ptr::null(), ptr::null(), if target.secure { WINHTTP_FLAG_SECURE } else { 0 })
    };
    if request.is_null() {
        return Err(fail("request"));
    }
    live_request.set(request);
    // SAFETY: `progress_callback` has the WINHTTP_STATUS_CALLBACK signature;
    // the context is the leaked progress flags, valid for the process.
    unsafe {
        (api.set_status_callback)(request, Some(progress_callback), WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER | WINHTTP_CALLBACK_STATUS_SENDING_REQUEST, 0);
        let context = progress as *const core::sync::atomic::AtomicU32 as usize;
        (api.set_option)(request, WINHTTP_OPTION_CONTEXT_VALUE, (&context as *const usize).cast(), size_of::<usize>() as u32);
    }
    if !watchdog.watch(request, api.close) {
        return Err(plain(HttpError::ConnectTimeout));
    }
    let result = (|| -> Result<Head, HopError> {
        let policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        // SAFETY: the option buffer is a u32 of the size given.
        unsafe { (api.set_option)(request, WINHTTP_OPTION_REDIRECT_POLICY, (&policy as *const u32).cast(), 4) };
        let mut name = via.map(|p| wide(&p.winhttp_name()));
        // WinHTTP goes direct to loopback hosts on its own; "<-loopback>"
        // asks it not to (.NET decides bypassing itself). Windows 11 still
        // goes direct for 127.0.0.0/8, localhost and [::1]; see the notes.
        let mut no_implicit_bypass = wide("<-loopback>");
        let info = WinHttpProxyInfo {
            access_type: if via.is_some() { WINHTTP_ACCESS_TYPE_NAMED_PROXY } else { WINHTTP_ACCESS_TYPE_NO_PROXY },
            proxy: name.as_mut().map_or(ptr::null_mut(), |n| n.as_mut_ptr()),
            bypass: if via.is_some() { no_implicit_bypass.as_mut_ptr() } else { ptr::null_mut() },
        };
        // SAFETY: `info` is a WINHTTP_PROXY_INFO whose strings outlive the
        // call (WinHTTP copies them).
        let set = unsafe {
            (api.set_option)(request, WINHTTP_OPTION_PROXY, (&info as *const WinHttpProxyInfo).cast(), size_of::<WinHttpProxyInfo>() as u32)
        };
        if set == 0 {
            return Err(fail("proxy"));
        }
        // SAFETY: `request` is live (the watchdog closes it only under its
        // lock, after which every call below fails cleanly).
        unsafe { (api.set_timeouts)(request, ms, ms, ms, ms) };
        let exchange = || -> Result<u32, HopError> {
            // SAFETY: `request` is live; no extra headers or body.
            if unsafe { (api.send)(request, ptr::null(), 0, ptr::null(), 0, 0, 0) } == 0 {
                return Err(fail("send"));
            }
            // SAFETY: `request` is live; the reserved argument must be null.
            if unsafe { (api.receive)(request, ptr::null_mut()) } == 0 {
                return Err(fail("receive"));
            }
            let mut status: u32 = 0;
            let mut len: u32 = 4;
            // SAFETY: `status` is a u32 out-buffer of `len` bytes.
            let ok = unsafe {
                (api.query)(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, ptr::null(), (&mut status as *mut u32).cast(), &mut len, ptr::null_mut())
            };
            if ok == 0 {
                return Err(fail("status"));
            }
            Ok(status)
        };
        let mut status = exchange()?;

        // AuthenticationHelper.SendWithProxyAuthAsync: a 407 is answered once
        // with the proxy credential, preferring Negotiate, NTLM, Digest, then
        // Basic among the offered schemes.
        if status == HTTP_STATUS_PROXY_AUTH_REQ {
            if let (Some(p), Some(get)) = (via, credential) {
                if let Some(cred) = get(p) {
                    let (mut supported, mut first, mut auth_target) = (0u32, 0u32, 0u32);
                    // SAFETY: three u32 out-pointers.
                    let ok = unsafe { (api.query_auth)(request, &mut supported, &mut first, &mut auth_target) } != 0;
                    let scheme = [WINHTTP_AUTH_SCHEME_NEGOTIATE, WINHTTP_AUTH_SCHEME_NTLM, WINHTTP_AUTH_SCHEME_DIGEST, WINHTTP_AUTH_SCHEME_BASIC]
                        .into_iter()
                        .find(|s| ok && supported & s != 0);
                    if let Some(scheme) = scheme {
                        let user = wide(&cred.qualified_user());
                        let pass = wide(&cred.password);
                        // SAFETY: both strings are NUL-terminated and outlive
                        // the call; the reserved parameter must be null.
                        let set = unsafe { (api.set_credentials)(request, WINHTTP_AUTH_TARGET_PROXY, scheme, user.as_ptr(), pass.as_ptr(), ptr::null_mut()) };
                        if set != 0 {
                            status = exchange()?;
                        }
                    }
                }
            }
        }

        // An HTTPS request through a proxy goes through CONNECT. When the
        // proxy refuses the tunnel there is no TLS session, and .NET throws
        // net_http_proxy_tunnel_returned_failure_status_code (its 6.0 text
        // ends with a stray quote).
        if target.secure {
            if let Some(p) = via {
                let mut cert: *mut c_void = ptr::null_mut();
                let mut len = size_of::<*mut c_void>() as u32;
                // SAFETY: the buffer is one pointer, of the size given.
                let tls = unsafe { (api.query_option)(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, (&mut cert as *mut *mut c_void).cast(), &mut len) } != 0;
                if tls && !cert.is_null() {
                    // SAFETY: WinHTTP returned a duplicated CERT_CONTEXT that
                    // the caller frees.
                    unsafe { CertFreeCertificateContext(cert) };
                } else {
                    return Err(plain(HttpError::Transport(format!(
                        "The proxy tunnel request to proxy '{}' failed with status code '{status}'.\"",
                        p.display()
                    ))));
                }
            }
        }

        let header_text = |info: u32| -> Option<String> {
            let mut buf = vec![0u16; 4096];
            let mut bytes = (buf.len() * 2) as u32;
            // SAFETY: `buf` has `bytes` writable bytes.
            let ok = unsafe { (api.query)(request, info, ptr::null(), buf.as_mut_ptr().cast(), &mut bytes, ptr::null_mut()) };
            (ok != 0).then(|| String::from_utf16_lossy(&buf[..(bytes as usize / 2)]))
        };
        Ok(Head {
            status,
            reason: header_text(WINHTTP_QUERY_STATUS_TEXT).unwrap_or_default(),
            location: header_text(WINHTTP_QUERY_LOCATION),
            content_length: header_text(WINHTTP_QUERY_CONTENT_LENGTH).and_then(|c| c.trim().parse::<u64>().ok()),
        })
    })();
    match result {
        Ok(head) => Ok((request, head)),
        Err(e) => {
            watchdog.release(api.close);
            Err(e)
        }
    }
}

/// `crypt32!CertFreeCertificateContext`, from System32's `crypt32.dll`
/// loaded on first use: the original loader imported only `kernel32` and
/// `shell32`, so the game process loads no other DLL at startup because of it.
///
/// # Safety
/// `cert` is a `CERT_CONTEXT` owned by the caller, freed once.
#[allow(non_snake_case)]
unsafe fn CertFreeCertificateContext(cert: *mut c_void) -> i32 {
    type CertFree = unsafe extern "system" fn(*mut c_void) -> i32;
    static FREE: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    let addr = *FREE.get_or_init(|| win::proc_address(system_module("crypt32.dll")?, "CertFreeCertificateContext"));
    let Some(addr) = addr else { return 0 };
    // SAFETY: `addr` is crypt32's `CertFreeCertificateContext`, with this
    // documented signature; fn pointer and usize have the same size.
    let f = unsafe { core::mem::transmute::<usize, CertFree>(addr) };
    // SAFETY: forwarded from the caller.
    unsafe { f(cert) }
}

/// `HttpClient.DefaultProxy` on Windows: `SystemProxyInfo.ConstructSystemProxy`
/// builds it once per process (environment variables first, then the
/// Windows settings), and `HttpConnectionPoolManager.SendAsync` asks it for a
/// proxy on every request.
mod system_proxy {
    use super::proxy::{self, Choice, EnvProxy, IeConfig, ProxyUri, Target};
    use super::{wide, win, winhttp_api, GetLastError, Handle, Handles, WinHttpProxyInfo, WINHTTP_ACCESS_TYPE_NO_PROXY};
    use core::ffi::c_void;
    use core::ptr;
    use std::sync::{Mutex, OnceLock};

    type WinHttpGetIEProxyConfigForCurrentUser = unsafe extern "system" fn(*mut IeProxyConfig) -> i32;
    type WinHttpGetProxyForUrl = unsafe extern "system" fn(Handle, *const u16, *mut AutoProxyOptions, *mut WinHttpProxyInfo) -> i32;

    /// `WINHTTP_CURRENT_USER_IE_PROXY_CONFIG`.
    #[repr(C)]
    struct IeProxyConfig {
        auto_detect: i32,
        auto_config_url: *mut u16,
        proxy: *mut u16,
        proxy_bypass: *mut u16,
    }

    /// `WINHTTP_AUTOPROXY_OPTIONS`.
    #[repr(C)]
    struct AutoProxyOptions {
        flags: u32,
        auto_detect_flags: u32,
        auto_config_url: *const u16,
        reserved1: *mut c_void,
        reserved2: u32,
        auto_logon_if_challenged: i32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalFree(mem: *mut c_void) -> *mut c_void;
        fn GetTickCount64() -> u64;
    }

    const WINHTTP_AUTOPROXY_AUTO_DETECT: u32 = 1;
    const WINHTTP_AUTOPROXY_CONFIG_URL: u32 = 2;
    const WINHTTP_AUTO_DETECT_TYPE_DHCP: u32 = 1;
    const WINHTTP_AUTO_DETECT_TYPE_DNS_A: u32 = 2;
    const ERROR_WINHTTP_LOGIN_FAILURE: u32 = 12015;
    const ERROR_WINHTTP_AUTODETECTION_FAILED: u32 = 12180;
    /// `WinInetProxyHelper.RecentAutoDetectionInterval`.
    const RECENT_AUTO_DETECTION_MS: u64 = 120_000;
    /// `FailedProxyCache.FailureTimeoutInMilliseconds`.
    const FAILURE_TIMEOUT_MS: u64 = 30 * 60 * 1000;

    /// Reads and frees a WinHTTP-allocated string.
    fn take_global(p: *mut u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        // SAFETY: WinHTTP returned a NUL-terminated string allocated with
        // GlobalAlloc; it is read once and freed once.
        let s = unsafe { win::wide_ptr_to_string(p) };
        // SAFETY: as above.
        unsafe { GlobalFree(p.cast()) };
        Some(s)
    }

    /// `HttpWindowsProxy` and its `WinInetProxyHelper`.
    pub struct WindowsProxy {
        cfg: IeConfig,
        /// `_lastTimeAutoDetectionFailed` while `_autoDetectionFailed`.
        auto_failed_at: Mutex<Option<u64>>,
        /// `FailedProxyCache`: renew time per proxy.
        failed: Mutex<Vec<(ProxyUri, u64)>>,
    }

    /// The process's default proxy.
    pub enum SystemProxy {
        Env(EnvProxy),
        Windows(WindowsProxy),
        None,
    }

    /// The proxies for one request.
    pub struct Route {
        pub proxies: Vec<ProxyUri>,
        /// `IMultiWebProxy` (the Windows proxy): retry on the next proxy.
        pub multi: bool,
        /// `_proxy.Credentials` (environment proxy only).
        pub credentials: Option<Box<super::CredentialFn>>,
    }

    static PROXY: OnceLock<SystemProxy> = OnceLock::new();

    /// `SystemProxyInfo.Proxy` (built on first use).
    pub fn get() -> &'static SystemProxy {
        PROXY.get_or_init(construct)
    }

    fn now() -> u64 {
        // SAFETY: no preconditions.
        unsafe { GetTickCount64() }
    }

    /// `SystemProxyInfo.ConstructSystemProxy`.
    fn construct() -> SystemProxy {
        if let Some(env) = EnvProxy::from_env(win::env_get) {
            return SystemProxy::Env(env);
        }
        let Some((module, _)) = winhttp_api() else { return SystemProxy::None };
        let Some(addr) = win::proc_address(module, "WinHttpGetIEProxyConfigForCurrentUser") else { return SystemProxy::None };
        // SAFETY: the export's documented signature; usize and fn pointer
        // have the same size.
        let f = unsafe { core::mem::transmute::<usize, WinHttpGetIEProxyConfigForCurrentUser>(addr) };
        let mut raw = IeProxyConfig { auto_detect: 0, auto_config_url: ptr::null_mut(), proxy: ptr::null_mut(), proxy_bypass: ptr::null_mut() };
        // SAFETY: `raw` is a valid out-structure.
        let ok = unsafe { f(&mut raw) } != 0;
        let (url, proxy, bypass) = (take_global(raw.auto_config_url), take_global(raw.proxy), take_global(raw.proxy_bypass));
        let cfg = if ok { IeConfig { auto_detect: raw.auto_detect != 0, auto_config_url: url, proxy, proxy_bypass: bypass } } else { IeConfig::default() };
        // HttpWindowsProxy.TryCreate.
        let manual_only = !cfg.auto_settings_used() && cfg.manual_settings_used();
        if !manual_only && !cfg.auto_settings_used() {
            return SystemProxy::None;
        }
        SystemProxy::Windows(WindowsProxy { cfg, auto_failed_at: Mutex::new(None), failed: Mutex::new(Vec::new()) })
    }

    impl SystemProxy {
        /// The proxy lookup of `HttpConnectionPoolManager.SendAsync` for
        /// `target`; `url` is its `AbsoluteUri`.
        pub fn route(&'static self, target: &Target, url: &str) -> Route {
            match self {
                SystemProxy::None => Route { proxies: Vec::new(), multi: false, credentials: None },
                SystemProxy::Env(env) => Route {
                    proxies: env.proxy_for(target).into_iter().collect(),
                    multi: false,
                    credentials: Some(Box::new(move |p: &ProxyUri| env.credential_for(p))),
                },
                SystemProxy::Windows(w) => {
                    let auto = if w.cfg.auto_settings_used() && !w.recent_auto_failure() { Some(w.get_proxy_for_url(url)) } else { None };
                    match proxy::windows_choice(&w.cfg, auto, target, &local_ips) {
                        Choice::Direct => Route { proxies: Vec::new(), multi: true, credentials: None },
                        Choice::List(list) => Route { proxies: list, multi: true, credentials: None },
                    }
                }
            }
        }
    }

    impl WindowsProxy {
        fn recent_auto_failure(&self) -> bool {
            self.auto_failed_at.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|t| now() - t <= RECENT_AUTO_DETECTION_MS)
        }

        /// `WinInetProxyHelper.GetProxyForUrl`: `None` when it returns false,
        /// else the proxy and bypass strings of its `WINHTTP_PROXY_INFO`
        /// (the manual settings when auto-proxy found nothing).
        fn get_proxy_for_url(&self, url: &str) -> Option<(Option<String>, Option<String>)> {
            let found = (|| {
                let (module, api) = winhttp_api()?;
                let addr = win::proc_address(module, "WinHttpGetProxyForUrl")?;
                // SAFETY: the export's documented signature.
                let f = unsafe { core::mem::transmute::<usize, WinHttpGetProxyForUrl>(addr) };
                // SAFETY: null strings are allowed for agent, proxy, bypass.
                let session = unsafe { (api.open)(ptr::null(), WINHTTP_ACCESS_TYPE_NO_PROXY, ptr::null(), ptr::null(), 0) };
                if session.is_null() {
                    return None;
                }
                let _guard = Handles { close: api.close, list: vec![session] };
                let config_url = self.cfg.auto_config_url.as_deref().filter(|u| !u.is_empty()).map(wide);
                let mut options = AutoProxyOptions {
                    flags: (if self.cfg.auto_detect { WINHTTP_AUTOPROXY_AUTO_DETECT } else { 0 })
                        | (if config_url.is_some() { WINHTTP_AUTOPROXY_CONFIG_URL } else { 0 }),
                    auto_detect_flags: if self.cfg.auto_detect { WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A } else { 0 },
                    auto_config_url: config_url.as_ref().map_or(ptr::null(), |u| u.as_ptr()),
                    reserved1: ptr::null_mut(),
                    reserved2: 0,
                    auto_logon_if_challenged: 0,
                };
                let destination = wide(url);
                let mut repeat = false;
                loop {
                    *self.auto_failed_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    let mut info = WinHttpProxyInfo { access_type: WINHTTP_ACCESS_TYPE_NO_PROXY, proxy: ptr::null_mut(), bypass: ptr::null_mut() };
                    // SAFETY: every pointer is valid for the call; the strings
                    // WinHTTP returns in `info` are freed by `take_global`.
                    if unsafe { f(session, destination.as_ptr(), &mut options, &mut info) } != 0 {
                        return Some((take_global(info.proxy), take_global(info.bypass)));
                    }
                    // SAFETY: reads the calling thread's last-error value.
                    let error = unsafe { GetLastError() };
                    if error == ERROR_WINHTTP_LOGIN_FAILURE && !repeat {
                        repeat = true;
                        options.auto_logon_if_challenged = 1;
                        continue;
                    }
                    if error == ERROR_WINHTTP_AUTODETECTION_FAILED {
                        *self.auto_failed_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(now());
                    }
                    return None;
                }
            })();
            if found.is_some() {
                return found;
            }
            self.cfg
                .proxy
                .as_deref()
                .filter(|p| !p.is_empty())
                .map(|p| (Some(p.to_string()), self.cfg.proxy_bypass.clone().filter(|b| !b.is_empty())))
        }
    }

    /// The unicast addresses of `NetworkInterface.GetAllNetworkInterfaces()`
    /// (`GetAdaptersAddresses`), with the IPv6 scope id.
    fn local_ips() -> proxy::LocalIps {
        // System32's `iphlpapi.dll`, loaded on first use (see
        // `CertFreeCertificateContext`): not a load-time import.
        type GetAdaptersAddressesFn = unsafe extern "system" fn(u32, u32, *mut c_void, *mut u8, *mut u32) -> u32;
        static GAA: OnceLock<Option<usize>> = OnceLock::new();
        let Some(gaa) = *GAA.get_or_init(|| win::proc_address(super::system_module("iphlpapi.dll")?, "GetAdaptersAddresses"))
        else {
            return proxy::LocalIps::default();
        };
        // SAFETY: `gaa` is iphlpapi's `GetAdaptersAddresses`, with this
        // documented signature; fn pointer and usize have the same size.
        #[allow(non_snake_case)]
        let GetAdaptersAddresses = unsafe { core::mem::transmute::<usize, GetAdaptersAddressesFn>(gaa) };
        const AF_UNSPEC: u32 = 0;
        const GAA_FLAG_INCLUDE_WINS_INFO: u32 = 0x40;
        const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x80;
        const ERROR_BUFFER_OVERFLOW: u32 = 111;
        let mut size: u32 = 16 * 1024;
        let mut buf: Vec<u64> = Vec::new();
        let mut ok = false;
        for _ in 0..4 {
            buf = vec![0u64; size as usize / 8 + 1];
            // SAFETY: `buf` is writable (and 8-byte aligned) for `size` bytes.
            let r = unsafe {
                GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_WINS_INFO | GAA_FLAG_INCLUDE_GATEWAYS, ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size)
            };
            if r == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            ok = r == 0;
            break;
        }
        let mut out = Vec::new();
        if !ok {
            return out;
        }
        let mut adapter = buf.as_ptr() as *const u8;
        // SAFETY: walks the IP_ADAPTER_ADDRESSES chain GetAdaptersAddresses
        // wrote into `buf` (x64: Next at 8, FirstUnicastAddress at 24;
        // IP_ADAPTER_UNICAST_ADDRESS: Next at 8, Address.lpSockaddr at 16;
        // sockaddr_in address at 4, sockaddr_in6 address at 8, scope at 24).
        unsafe {
            while !adapter.is_null() {
                let mut unicast = (adapter.add(24) as *const *const u8).read_unaligned();
                while !unicast.is_null() {
                    let sa = (unicast.add(16) as *const *const u8).read_unaligned();
                    if !sa.is_null() {
                        let family = (sa as *const u16).read_unaligned();
                        if family == 2 {
                            let o = core::slice::from_raw_parts(sa.add(4), 4);
                            out.push((std::net::IpAddr::from([o[0], o[1], o[2], o[3]]), 0));
                        } else if family == 23 {
                            let mut o = [0u8; 16];
                            o.copy_from_slice(core::slice::from_raw_parts(sa.add(8), 16));
                            let scope = (sa.add(24) as *const u32).read_unaligned();
                            out.push((std::net::IpAddr::from(o), scope));
                        }
                    }
                    unicast = (unicast.add(8) as *const *const u8).read_unaligned();
                }
                adapter = (adapter.add(8) as *const *const u8).read_unaligned();
            }
        }
        out
    }

    fn windows() -> Option<&'static WindowsProxy> {
        match get() {
            SystemProxy::Windows(w) => Some(w),
            _ => None,
        }
    }

    /// `FailedProxyCache.GetProxyRenewTicks`: 0 for "use now".
    fn renew_ticks(p: &ProxyUri) -> u64 {
        let Some(w) = windows() else { return 0 };
        let mut failed = w.failed.lock().unwrap_or_else(|e| e.into_inner());
        let Some(i) = failed.iter().position(|(u, _)| u.same_endpoint(p)) else { return 0 };
        if now() < failed[i].1 {
            return failed[i].1;
        }
        failed.remove(i);
        0
    }

    /// `FailedProxyCache.SetProxyFailed`.
    fn set_failed(p: &ProxyUri) {
        if let Some(w) = windows() {
            let mut failed = w.failed.lock().unwrap_or_else(|e| e.into_inner());
            failed.retain(|(u, _)| !u.same_endpoint(p));
            failed.push((p.clone(), now() + FAILURE_TIMEOUT_MS));
        }
    }

    /// `FailedProxyCache.TryRenewProxy`.
    fn renew(p: &ProxyUri) {
        if let Some(w) = windows() {
            w.failed.lock().unwrap_or_else(|e| e.into_inner()).retain(|(u, _)| !u.same_endpoint(p));
        }
    }

    /// `MultiProxy.ReadNext` over one request's proxy list.
    pub struct Cursor {
        list: Vec<ProxyUri>,
        pub multi: bool,
        index: usize,
        current: Option<ProxyUri>,
    }

    impl Cursor {
        pub fn new(list: Vec<ProxyUri>, multi: bool) -> Self {
            Cursor { list, multi, index: 0, current: None }
        }

        /// The first `ReadNext` (in `SendAsync`). When it yields the last
        /// proxy of the list (`isFinalProxy`), .NET does not retry.
        pub fn read_next(&mut self) -> Option<ProxyUri> {
            let r = self.read();
            if self.index >= self.list.len() {
                self.multi = false;
            }
            r
        }

        /// The `ReadNext` of `SendAsyncMultiProxy` after a failure.
        pub fn read_next_after_failure(&mut self) -> Option<ProxyUri> {
            self.read()
        }

        fn read(&mut self) -> Option<ProxyUri> {
            if let Some(c) = &self.current {
                set_failed(c);
            }
            let mut oldest: Option<(ProxyUri, u64)> = None;
            while self.index < self.list.len() {
                let uri = self.list[self.index].clone();
                self.index += 1;
                let t = renew_ticks(&uri);
                if t == 0 {
                    self.current = Some(uri.clone());
                    return Some(uri);
                }
                if oldest.as_ref().is_none_or(|(_, o)| t < *o) {
                    oldest = Some((uri, t));
                }
            }
            if self.current.is_none() {
                if let Some((uri, _)) = oldest {
                    renew(&uri);
                    self.current = Some(uri.clone());
                    return Some(uri);
                }
            }
            None
        }
    }
}

/// HTTP/1.1 over a plain socket and Schannel, for the one request shape
/// WinHTTP refuses to send: a **loopback** target through a proxy. WinHTTP
/// always goes direct to 127.0.0.0/8, `localhost` and `[::1]`, with no
/// option or bypass token to stop it (every option 1..199 and the
/// `<-loopback>`, `<-local>`, `-<loopback>` tokens were tried on the wire),
/// while .NET 6 sends such requests to the proxy like any other.
///
/// This follows what `SocketsHttpHandler` puts on the wire (captured from
/// the original `Download` on .NET 6.0.7):
///
/// * HTTP target: `GET http://host[:port]/path HTTP/1.1`, `Host: host[:port]`,
///   nothing else, to the proxy.
/// * HTTPS target: `CONNECT idnhost:port HTTP/1.1`, `Host: idnhost:port`
///   (the IPv6 `IdnHost` has no brackets), then TLS through the tunnel with
///   the host as the TLS target name, then `GET /path` with `Host`.
/// * Proxy authentication on 407 with the environment credential: Negotiate,
///   NTLM (SSPI), Digest (`AuthenticationHelper.Digest`), Basic, in that
///   order; Digest retried once on `stale=true`.
/// * Timeouts by phase as `http_get` reports them; socket errors as the OS
///   text plus ` (host:port)`; TLS failures as .NET's message.
mod raw {
    use super::proxy::{Credential, ProxyUri, Target};
    use super::{system_message, wide, win, HopError, HttpError};
    use core::ffi::c_void;
    use core::ptr;
    use std::io;
    use std::time::Instant;

    const SSL_FAILED: &str = "The SSL connection could not be established, see inner exception.";
    const PREMATURE: &str = "The response ended prematurely.";

    /// Where the request is, to classify a timeout as `http_get` does.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Phase {
        /// TCP connect, proxy CONNECT, TLS handshake: "A task was canceled."
        Connecting,
        /// Request sent, waiting for the response head.
        Waiting,
        /// Reading the body.
        Body,
    }

    fn fail(error: HttpError) -> HopError {
        HopError { error, connect_failure: false }
    }

    fn timeout_for(phase: Phase) -> HttpError {
        match phase {
            Phase::Connecting => HttpError::ConnectTimeout,
            Phase::Waiting => HttpError::Timeout,
            Phase::Body => HttpError::Canceled,
        }
    }

    /// Remaining time, or the phase's timeout error.
    fn left(deadline: Instant, phase: Phase) -> Result<std::time::Duration, HttpError> {
        deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(|| timeout_for(phase))
    }

    fn is_timeout(e: &io::Error) -> bool {
        matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
    }

    // -----------------------------------------------------------------------
    // Schannel (SSPI)
    // -----------------------------------------------------------------------

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SecHandle {
        lower: usize,
        upper: usize,
    }

    #[repr(C)]
    struct SecBuffer {
        cb: u32,
        kind: u32,
        pv: *mut c_void,
    }

    #[repr(C)]
    struct SecBufferDesc {
        version: u32,
        count: u32,
        buffers: *mut SecBuffer,
    }

    /// `SCH_CREDENTIALS` (version 5), as SslStream uses on Windows versions
    /// with TLS 1.3.
    #[repr(C)]
    struct SchCredentials {
        version: u32,
        cred_format: u32,
        creds: u32,
        pa_cred: *mut c_void,
        root_store: *mut c_void,
        mappers: u32,
        aph_mappers: *mut c_void,
        session_lifespan: u32,
        flags: u32,
        tls_parameters: u32,
        p_tls_parameters: *mut c_void,
    }

    /// `SEC_WINNT_AUTH_IDENTITY_W`.
    #[repr(C)]
    struct AuthIdentity {
        user: *const u16,
        user_length: u32,
        domain: *const u16,
        domain_length: u32,
        password: *const u16,
        password_length: u32,
        flags: u32,
    }

    #[repr(C)]
    struct StreamSizes {
        header: u32,
        trailer: u32,
        max_message: u32,
        buffers: u32,
        block_size: u32,
    }

    type AcquireFn = unsafe extern "system" fn(*const u16, *const u16, u32, *mut c_void, *mut c_void, *mut c_void, *mut c_void, *mut SecHandle, *mut i64) -> i32;
    type InitFn = unsafe extern "system" fn(
        *mut SecHandle,
        *mut SecHandle,
        *const u16,
        u32,
        u32,
        u32,
        *mut SecBufferDesc,
        u32,
        *mut SecHandle,
        *mut SecBufferDesc,
        *mut u32,
        *mut i64,
    ) -> i32;
    type QueryFn = unsafe extern "system" fn(*mut SecHandle, u32, *mut c_void) -> i32;
    type EncryptFn = unsafe extern "system" fn(*mut SecHandle, u32, *mut SecBufferDesc, u32) -> i32;
    type DecryptFn = unsafe extern "system" fn(*mut SecHandle, *mut SecBufferDesc, u32, *mut u32) -> i32;
    type FreeBufferFn = unsafe extern "system" fn(*mut c_void) -> i32;
    type HandleFn = unsafe extern "system" fn(*mut SecHandle) -> i32;
    type ApplyFn = unsafe extern "system" fn(*mut SecHandle, *mut SecBufferDesc) -> i32;
    type GenRandomFn = unsafe extern "system" fn(*mut c_void, *mut u8, u32, u32) -> i32;

    /// SSPI from the system `secur32.dll`, loaded on first use (the loader
    /// adds no static import for this rarely used path).
    struct Sspi {
        acquire: AcquireFn,
        init: InitFn,
        query: QueryFn,
        encrypt: EncryptFn,
        decrypt: DecryptFn,
        free_buffer: FreeBufferFn,
        delete_context: HandleFn,
        free_credentials: HandleFn,
        apply_control: ApplyFn,
    }

    fn sspi() -> Option<&'static Sspi> {
        static SSPI: std::sync::OnceLock<Option<Sspi>> = std::sync::OnceLock::new();
        SSPI.get_or_init(|| {
            let m = super::system_module("secur32.dll")?;
            Some(Sspi {
                acquire: bind!(m, "AcquireCredentialsHandleW", AcquireFn),
                init: bind!(m, "InitializeSecurityContextW", InitFn),
                query: bind!(m, "QueryContextAttributesW", QueryFn),
                encrypt: bind!(m, "EncryptMessage", EncryptFn),
                decrypt: bind!(m, "DecryptMessage", DecryptFn),
                free_buffer: bind!(m, "FreeContextBuffer", FreeBufferFn),
                delete_context: bind!(m, "DeleteSecurityContext", HandleFn),
                free_credentials: bind!(m, "FreeCredentialsHandle", HandleFn),
                apply_control: bind!(m, "ApplyControlToken", ApplyFn),
            })
        })
        .as_ref()
    }

    /// `SEC_E_INTERNAL_ERROR`, when `secur32.dll` cannot be loaded.
    const SEC_E_UNAVAILABLE: i32 = 0x8009_0304u32 as i32;

    #[allow(non_snake_case, clippy::too_many_arguments)]
    unsafe fn AcquireCredentialsHandleW(
        principal: *const u16,
        package: *const u16,
        use_: u32,
        logon_id: *mut c_void,
        auth_data: *mut c_void,
        get_key: *mut c_void,
        get_key_arg: *mut c_void,
        cred: *mut SecHandle,
        expiry: *mut i64,
    ) -> i32 {
        // SAFETY: forwarded unchanged to the documented export (caller contract).
        sspi().map_or(SEC_E_UNAVAILABLE, |s| unsafe { (s.acquire)(principal, package, use_, logon_id, auth_data, get_key, get_key_arg, cred, expiry) })
    }

    #[allow(non_snake_case, clippy::too_many_arguments)]
    unsafe fn InitializeSecurityContextW(
        cred: *mut SecHandle,
        context: *mut SecHandle,
        target: *const u16,
        req: u32,
        reserved1: u32,
        data_rep: u32,
        input: *mut SecBufferDesc,
        reserved2: u32,
        new_context: *mut SecHandle,
        output: *mut SecBufferDesc,
        attrs: *mut u32,
        expiry: *mut i64,
    ) -> i32 {
        // SAFETY: forwarded unchanged to the documented export (caller contract).
        sspi().map_or(SEC_E_UNAVAILABLE, |s| unsafe {
            (s.init)(cred, context, target, req, reserved1, data_rep, input, reserved2, new_context, output, attrs, expiry)
        })
    }

    #[allow(non_snake_case)]
    unsafe fn QueryContextAttributesW(context: *mut SecHandle, attribute: u32, buffer: *mut c_void) -> i32 {
        // SAFETY: forwarded unchanged (caller contract).
        sspi().map_or(SEC_E_UNAVAILABLE, |s| unsafe { (s.query)(context, attribute, buffer) })
    }

    #[allow(non_snake_case)]
    unsafe fn EncryptMessage(context: *mut SecHandle, qop: u32, message: *mut SecBufferDesc, seq: u32) -> i32 {
        // SAFETY: forwarded unchanged (caller contract).
        sspi().map_or(SEC_E_UNAVAILABLE, |s| unsafe { (s.encrypt)(context, qop, message, seq) })
    }

    #[allow(non_snake_case)]
    unsafe fn DecryptMessage(context: *mut SecHandle, message: *mut SecBufferDesc, seq: u32, qop: *mut u32) -> i32 {
        // SAFETY: forwarded unchanged (caller contract).
        sspi().map_or(SEC_E_UNAVAILABLE, |s| unsafe { (s.decrypt)(context, message, seq, qop) })
    }

    #[allow(non_snake_case)]
    unsafe fn FreeContextBuffer(buffer: *mut c_void) -> i32 {
        // SAFETY: forwarded unchanged (caller contract).
        sspi().map_or(SEC_E_UNAVAILABLE, |s| unsafe { (s.free_buffer)(buffer) })
    }

    #[allow(non_snake_case)]
    unsafe fn DeleteSecurityContext(context: *mut SecHandle) -> i32 {
        // SAFETY: forwarded unchanged (caller contract).
        sspi().map_or(SEC_E_UNAVAILABLE, |s| unsafe { (s.delete_context)(context) })
    }

    #[allow(non_snake_case)]
    unsafe fn FreeCredentialsHandle(cred: *mut SecHandle) -> i32 {
        // SAFETY: forwarded unchanged (caller contract).
        sspi().map_or(SEC_E_UNAVAILABLE, |s| unsafe { (s.free_credentials)(cred) })
    }

    #[allow(non_snake_case)]
    unsafe fn ApplyControlToken(context: *mut SecHandle, input: *mut SecBufferDesc) -> i32 {
        // SAFETY: forwarded unchanged (caller contract).
        sspi().map_or(SEC_E_UNAVAILABLE, |s| unsafe { (s.apply_control)(context, input) })
    }

    /// `BCryptGenRandom` from the system `bcrypt.dll` (loaded on use).
    #[allow(non_snake_case)]
    unsafe fn BCryptGenRandom(alg: *mut c_void, buffer: *mut u8, len: u32, flags: u32) -> i32 {
        static GEN: std::sync::OnceLock<Option<GenRandomFn>> = std::sync::OnceLock::new();
        let f = GEN.get_or_init(|| {
            let m = super::system_module("bcrypt.dll")?;
            Some(bind!(m, "BCryptGenRandom", GenRandomFn))
        });
        // SAFETY: forwarded unchanged (caller contract).
        f.map_or(-1, |f| unsafe { f(alg, buffer, len, flags) })
    }

    /// The start of `CERT_CONTEXT` (encoding, encoded bytes, info, store).
    #[repr(C)]
    struct CertContext {
        encoding: u32,
        encoded: *mut u8,
        encoded_len: u32,
        info: *mut c_void,
        store: *mut c_void,
    }

    /// `CERT_CHAIN_PARA` with `RequestedUsage` inlined: `CERT_USAGE_MATCH`
    /// and its `CERT_ENHKEY_USAGE` are 8-byte aligned (x64), hence the
    /// padding.
    #[repr(C)]
    struct CertChainPara {
        size: u32,
        _pad0: u32,
        usage_type: u32,
        _pad1: u32,
        usage_count: u32,
        usage: *mut *mut u8,
    }

    /// The start of `CERT_CHAIN_CONTEXT` (size, then `CERT_TRUST_STATUS`).
    #[repr(C)]
    struct CertChainContext {
        size: u32,
        error_status: u32,
        info_status: u32,
    }

    #[repr(C)]
    struct SslExtraPolicyPara {
        size: u32,
        auth_type: u32,
        checks: u32,
        server_name: *mut u16,
    }

    #[repr(C)]
    struct ChainPolicyPara {
        size: u32,
        flags: u32,
        extra: *mut c_void,
    }

    #[repr(C)]
    struct ChainPolicyStatus {
        size: u32,
        error: u32,
        chain_index: i32,
        element_index: i32,
        extra: *mut c_void,
    }

    // -----------------------------------------------------------------------
    // Winsock, from System32's ws2_32.dll loaded on first use (std::net would
    // add a load-time import; the original loader imported only kernel32 and
    // shell32).
    // -----------------------------------------------------------------------

    type Socket = usize;
    const INVALID_SOCKET: Socket = usize::MAX;

    /// `ADDRINFOW`.
    #[repr(C)]
    struct AddrInfoW {
        flags: i32,
        family: i32,
        socktype: i32,
        protocol: i32,
        addrlen: usize,
        canonname: *mut u16,
        addr: *mut c_void,
        next: *mut AddrInfoW,
    }

    /// `fd_set` for one socket.
    #[repr(C)]
    struct FdSet {
        count: u32,
        sockets: [Socket; 1],
    }

    #[repr(C)]
    struct TimeVal {
        sec: i32,
        usec: i32,
    }

    struct Ws2 {
        startup: unsafe extern "system" fn(u16, *mut u8) -> i32,
        getaddrinfo: unsafe extern "system" fn(*const u16, *const u16, *const AddrInfoW, *mut *mut AddrInfoW) -> i32,
        freeaddrinfo: unsafe extern "system" fn(*mut AddrInfoW),
        socket: unsafe extern "system" fn(i32, i32, i32) -> Socket,
        connect: unsafe extern "system" fn(Socket, *const c_void, i32) -> i32,
        ioctlsocket: unsafe extern "system" fn(Socket, i32, *mut u32) -> i32,
        select: unsafe extern "system" fn(i32, *mut FdSet, *mut FdSet, *mut FdSet, *const TimeVal) -> i32,
        getsockopt: unsafe extern "system" fn(Socket, i32, i32, *mut u8, *mut i32) -> i32,
        setsockopt: unsafe extern "system" fn(Socket, i32, i32, *const u8, i32) -> i32,
        send: unsafe extern "system" fn(Socket, *const u8, i32, i32) -> i32,
        recv: unsafe extern "system" fn(Socket, *mut u8, i32, i32) -> i32,
        closesocket: unsafe extern "system" fn(Socket) -> i32,
        last_error: unsafe extern "system" fn() -> i32,
    }

    fn ws2() -> Option<&'static Ws2> {
        static WS2: std::sync::OnceLock<Option<Ws2>> = std::sync::OnceLock::new();
        WS2.get_or_init(|| {
            let m = super::system_module("ws2_32.dll")?;
            let w = Ws2 {
                startup: bind!(m, "WSAStartup", unsafe extern "system" fn(u16, *mut u8) -> i32),
                getaddrinfo: bind!(m, "GetAddrInfoW", unsafe extern "system" fn(*const u16, *const u16, *const AddrInfoW, *mut *mut AddrInfoW) -> i32),
                freeaddrinfo: bind!(m, "FreeAddrInfoW", unsafe extern "system" fn(*mut AddrInfoW)),
                socket: bind!(m, "socket", unsafe extern "system" fn(i32, i32, i32) -> Socket),
                connect: bind!(m, "connect", unsafe extern "system" fn(Socket, *const c_void, i32) -> i32),
                ioctlsocket: bind!(m, "ioctlsocket", unsafe extern "system" fn(Socket, i32, *mut u32) -> i32),
                select: bind!(m, "select", unsafe extern "system" fn(i32, *mut FdSet, *mut FdSet, *mut FdSet, *const TimeVal) -> i32),
                getsockopt: bind!(m, "getsockopt", unsafe extern "system" fn(Socket, i32, i32, *mut u8, *mut i32) -> i32),
                setsockopt: bind!(m, "setsockopt", unsafe extern "system" fn(Socket, i32, i32, *const u8, i32) -> i32),
                send: bind!(m, "send", unsafe extern "system" fn(Socket, *const u8, i32, i32) -> i32),
                recv: bind!(m, "recv", unsafe extern "system" fn(Socket, *mut u8, i32, i32) -> i32),
                closesocket: bind!(m, "closesocket", unsafe extern "system" fn(Socket) -> i32),
                last_error: bind!(m, "WSAGetLastError", unsafe extern "system" fn() -> i32),
            };
            let mut data = [0u8; 512];
            // SAFETY: `data` is larger than WSADATA; version 2.2.
            (unsafe { (w.startup)(0x0202, data.as_mut_ptr()) } == 0).then_some(w)
        })
        .as_ref()
    }

    const SOCK_STREAM: i32 = 1;
    const IPPROTO_TCP: i32 = 6;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_ERROR: i32 = 0x1007;
    const SO_SNDTIMEO: i32 = 0x1005;
    const SO_RCVTIMEO: i32 = 0x1006;
    const TCP_NODELAY: i32 = 1;
    const FIONBIO: i32 = 0x8004_667Eu32 as i32;
    const WSAEWOULDBLOCK: i32 = 10035;
    const WSAETIMEDOUT: i32 = 10060;
    const WSAHOST_NOT_FOUND: u32 = 11001;

    /// A connected TCP socket with the reads and writes `raw` needs. Errors
    /// are `io::Error`s of the Winsock codes (10060 is `TimedOut`).
    struct Sock {
        s: Socket,
        w: &'static Ws2,
    }

    impl Drop for Sock {
        fn drop(&mut self) {
            // SAFETY: the socket was opened by `connect` and is closed once.
            unsafe { (self.w.closesocket)(self.s) };
        }
    }

    enum ConnectError {
        /// The phase deadline passed.
        Timeout,
        /// Name resolution or every address failed: the Winsock code.
        Failed(u32),
    }

    impl Sock {
        fn last(&self) -> io::Error {
            // SAFETY: no preconditions.
            io::Error::from_raw_os_error(unsafe { (self.w.last_error)() })
        }

        /// `Socket.ConnectAsync(DnsEndPoint)`: resolve, then each address in
        /// turn within the deadline; the last failure is reported.
        fn connect(host: &str, port: u16, deadline: Instant) -> Result<Sock, ConnectError> {
            let w = ws2().ok_or(ConnectError::Failed(WSAHOST_NOT_FOUND))?;
            let node = wide(host);
            let service = wide(&port.to_string());
            let hints = AddrInfoW { flags: 0, family: 0, socktype: SOCK_STREAM, protocol: IPPROTO_TCP, addrlen: 0, canonname: ptr::null_mut(), addr: ptr::null_mut(), next: ptr::null_mut() };
            let mut list: *mut AddrInfoW = ptr::null_mut();
            // SAFETY: strings are NUL-terminated; `list` receives the result.
            let r = unsafe { (w.getaddrinfo)(node.as_ptr(), service.as_ptr(), &hints, &mut list) };
            if r != 0 {
                return Err(ConnectError::Failed(r as u32));
            }
            let mut last = 10061u32;
            let mut ai = list;
            let mut result = Err(ConnectError::Failed(last));
            while !ai.is_null() {
                // SAFETY: `ai` walks the list GetAddrInfoW returned.
                let info = unsafe { &*ai };
                ai = info.next;
                let Some(remain) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                    result = Err(ConnectError::Timeout);
                    break;
                };
                // SAFETY: plain arguments.
                let s = unsafe { (w.socket)(info.family, SOCK_STREAM, IPPROTO_TCP) };
                if s == INVALID_SOCKET {
                    continue;
                }
                let sock = Sock { s, w };
                let mut on = 1u32;
                // SAFETY: non-blocking connect, waited with select below.
                unsafe { (w.ioctlsocket)(s, FIONBIO, &mut on) };
                // SAFETY: `addr`/`addrlen` come from GetAddrInfoW.
                let c = unsafe { (w.connect)(s, info.addr, info.addrlen as i32) };
                // SAFETY: no preconditions.
                let code = if c == 0 { 0 } else { unsafe { (w.last_error)() } };
                if c != 0 && code != WSAEWOULDBLOCK {
                    last = code as u32;
                    result = Err(ConnectError::Failed(last));
                    continue;
                }
                if c != 0 {
                    let mut wfds = FdSet { count: 1, sockets: [s] };
                    let mut efds = FdSet { count: 1, sockets: [s] };
                    let tv = TimeVal { sec: remain.as_secs().min(i32::MAX as u64) as i32, usec: remain.subsec_micros() as i32 };
                    // SAFETY: both sets hold the one socket; `tv` is valid.
                    let n = unsafe { (w.select)(0, ptr::null_mut(), &mut wfds, &mut efds, &tv) };
                    if n == 0 {
                        result = Err(ConnectError::Timeout);
                        break;
                    }
                    if efds.count > 0 || n < 0 {
                        let mut err = 0i32;
                        let mut len = 4i32;
                        // SAFETY: SO_ERROR into an int.
                        unsafe { (w.getsockopt)(s, SOL_SOCKET, SO_ERROR, (&mut err as *mut i32).cast(), &mut len) };
                        last = if err != 0 { err as u32 } else { 10061 };
                        result = Err(ConnectError::Failed(last));
                        continue;
                    }
                }
                let mut off = 0u32;
                let one = 1i32;
                // SAFETY: back to blocking; TCP_NODELAY as SocketsHttpHandler sets it.
                unsafe {
                    (w.ioctlsocket)(s, FIONBIO, &mut off);
                    (w.setsockopt)(s, IPPROTO_TCP, TCP_NODELAY, (&one as *const i32).cast(), 4);
                }
                result = Ok(sock);
                break;
            }
            // SAFETY: frees the list from GetAddrInfoW.
            unsafe { (w.freeaddrinfo)(list) };
            result
        }

        fn timeout(&self, opt: i32, d: Option<std::time::Duration>) -> io::Result<()> {
            let ms: u32 = d.map_or(0, |d| d.as_millis().clamp(1, u32::MAX as u128) as u32);
            // SAFETY: a DWORD option value.
            unsafe { (self.w.setsockopt)(self.s, SOL_SOCKET, opt, (&ms as *const u32).cast(), 4) };
            Ok(())
        }

        fn set_read_timeout(&mut self, d: Option<std::time::Duration>) -> io::Result<()> {
            self.timeout(SO_RCVTIMEO, d)
        }

        fn set_write_timeout(&mut self, d: Option<std::time::Duration>) -> io::Result<()> {
            self.timeout(SO_SNDTIMEO, d)
        }

        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // SAFETY: `buf` is writable for its length.
            let n = unsafe { (self.w.recv)(self.s, buf.as_mut_ptr(), buf.len().min(i32::MAX as usize) as i32, 0) };
            if n < 0 { Err(self.last()) } else { Ok(n as usize) }
        }

        fn write_all(&mut self, mut data: &[u8]) -> io::Result<()> {
            while !data.is_empty() {
                // SAFETY: `data` is readable for its length.
                let n = unsafe { (self.w.send)(self.s, data.as_ptr(), data.len().min(i32::MAX as usize) as i32, 0) };
                if n <= 0 {
                    return Err(self.last());
                }
                data = &data[n as usize..];
            }
            Ok(())
        }
    }

    // `WSAETIMEDOUT` maps to `io::ErrorKind::TimedOut`.
    const _: i32 = WSAETIMEDOUT;

    type CertGetChainFn = unsafe extern "system" fn(
        *mut c_void,
        *mut CertContext,
        *mut c_void,
        *mut c_void,
        *const CertChainPara,
        u32,
        *mut c_void,
        *mut *mut CertChainContext,
    ) -> i32;
    type CertVerifyPolicyFn = unsafe extern "system" fn(*const u8, *mut CertChainContext, *const ChainPolicyPara, *mut ChainPolicyStatus) -> i32;
    type CertFreeChainFn = unsafe extern "system" fn(*mut CertChainContext);

    /// crypt32's chain functions, loaded on first use.
    struct Crypt {
        get_chain: CertGetChainFn,
        verify_policy: CertVerifyPolicyFn,
        free_chain: CertFreeChainFn,
    }

    fn crypt() -> Option<&'static Crypt> {
        static CRYPT: std::sync::OnceLock<Option<Crypt>> = std::sync::OnceLock::new();
        CRYPT
            .get_or_init(|| {
                let m = super::system_module("crypt32.dll")?;
                Some(Crypt {
                    get_chain: bind!(m, "CertGetCertificateChain", CertGetChainFn),
                    verify_policy: bind!(m, "CertVerifyCertificateChainPolicy", CertVerifyPolicyFn),
                    free_chain: bind!(m, "CertFreeCertificateChain", CertFreeChainFn),
                })
            })
            .as_ref()
    }

    #[allow(non_snake_case, clippy::too_many_arguments)]
    unsafe fn CertGetCertificateChain(
        engine: *mut c_void,
        cert: *mut CertContext,
        time: *mut c_void,
        additional: *mut c_void,
        para: *const CertChainPara,
        flags: u32,
        reserved: *mut c_void,
        chain: *mut *mut CertChainContext,
    ) -> i32 {
        // SAFETY: forwarded unchanged (caller contract).
        crypt().map_or(0, |c| unsafe { (c.get_chain)(engine, cert, time, additional, para, flags, reserved, chain) })
    }

    #[allow(non_snake_case)]
    unsafe fn CertVerifyCertificateChainPolicy(oid: *const u8, chain: *mut CertChainContext, para: *const ChainPolicyPara, status: *mut ChainPolicyStatus) -> i32 {
        // SAFETY: forwarded unchanged (caller contract).
        crypt().map_or(0, |c| unsafe { (c.verify_policy)(oid, chain, para, status) })
    }

    #[allow(non_snake_case)]
    unsafe fn CertFreeCertificateChain(chain: *mut CertChainContext) {
        if let Some(c) = crypt() {
            // SAFETY: forwarded unchanged (caller contract).
            unsafe { (c.free_chain)(chain) }
        }
    }

    const SECPKG_CRED_OUTBOUND: u32 = 2;
    const SCH_CREDENTIALS_VERSION: u32 = 5;
    const SCH_CRED_NO_DEFAULT_CREDS: u32 = 0x10;
    const SCH_USE_STRONG_CRYPTO: u32 = 0x0040_0000;
    const SCH_CRED_MANUAL_CRED_VALIDATION: u32 = 0x8;
    const SECPKG_ATTR_REMOTE_CERT_CONTEXT: u32 = 0x53;
    const ISC_REQ_REPLAY_DETECT: u32 = 0x4;
    const ISC_REQ_SEQUENCE_DETECT: u32 = 0x8;
    const ISC_REQ_CONFIDENTIALITY: u32 = 0x10;
    const ISC_REQ_ALLOCATE_MEMORY: u32 = 0x100;
    const ISC_REQ_CONNECTION: u32 = 0x800;
    const ISC_REQ_EXTENDED_ERROR: u32 = 0x4000;
    const ISC_REQ_STREAM: u32 = 0x8000;
    const SEC_E_OK: i32 = 0;
    const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312;
    const SEC_I_COMPLETE_NEEDED: i32 = 0x0009_0313;
    const SEC_I_COMPLETE_AND_CONTINUE: i32 = 0x0009_0314;
    const SEC_I_CONTEXT_EXPIRED: i32 = 0x0009_0317;
    const SEC_I_INCOMPLETE_CREDENTIALS: i32 = 0x0009_0320;
    const SEC_I_RENEGOTIATE: i32 = 0x0009_0321;
    const SEC_E_INCOMPLETE_MESSAGE: i32 = 0x8009_0318u32 as i32;
    const SECBUFFER_EMPTY: u32 = 0;
    const SECBUFFER_DATA: u32 = 1;
    const SECBUFFER_TOKEN: u32 = 2;
    const SECBUFFER_EXTRA: u32 = 5;
    const SECBUFFER_STREAM_TRAILER: u32 = 6;
    const SECBUFFER_STREAM_HEADER: u32 = 7;
    const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
    const SEC_WINNT_AUTH_IDENTITY_UNICODE: u32 = 2;

    fn empty_buffer() -> SecBuffer {
        SecBuffer { cb: 0, kind: SECBUFFER_EMPTY, pv: ptr::null_mut() }
    }

    /// Takes the token SSPI allocated in `out` (ISC_REQ_ALLOCATE_MEMORY).
    fn take_token(out: &mut SecBuffer) -> Vec<u8> {
        if out.pv.is_null() || out.cb == 0 {
            return Vec::new();
        }
        // SAFETY: SSPI allocated `cb` bytes at `pv`; they are copied, then
        // freed once with FreeContextBuffer.
        let v = unsafe { core::slice::from_raw_parts(out.pv as *const u8, out.cb as usize) }.to_vec();
        // SAFETY: as above.
        unsafe { FreeContextBuffer(out.pv) };
        out.pv = ptr::null_mut();
        v
    }

    /// A Schannel client session over a TCP stream.
    struct Tls {
        cred: SecHandle,
        ctx: SecHandle,
        sizes: StreamSizes,
        /// Received ciphertext not yet decrypted.
        enc: Vec<u8>,
        /// Decrypted plaintext not yet returned.
        plain: Vec<u8>,
        eof: bool,
    }

    impl Drop for Tls {
        fn drop(&mut self) {
            // SAFETY: both handles were created by this session and are
            // released once.
            unsafe {
                DeleteSecurityContext(&mut self.ctx);
                FreeCredentialsHandle(&mut self.cred);
            }
        }
    }

    impl Tls {
        /// `SslStream.AuthenticateAsClient(targetHost)`. Errors are the TLS
        /// failure (or the phase's timeout / socket error as `HttpError`).
        fn handshake(sock: &mut Sock, target: &str, deadline: Instant) -> Result<Tls, HttpError> {
            let mut creds = SchCredentials {
                version: SCH_CREDENTIALS_VERSION,
                cred_format: 0,
                creds: 0,
                pa_cred: ptr::null_mut(),
                root_store: ptr::null_mut(),
                mappers: 0,
                aph_mappers: ptr::null_mut(),
                session_lifespan: 0,
                // Validation after the handshake, as SslStream does it.
                flags: SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO,
                tls_parameters: 0,
                p_tls_parameters: ptr::null_mut(),
            };
            let package = wide("Microsoft Unified Security Protocol Provider");
            let mut cred = SecHandle { lower: 0, upper: 0 };
            let mut expiry = 0i64;
            // SAFETY: every pointer is valid for the call; `creds` is a
            // SCH_CREDENTIALS of version 5.
            let r = unsafe {
                AcquireCredentialsHandleW(
                    ptr::null(),
                    package.as_ptr(),
                    SECPKG_CRED_OUTBOUND,
                    ptr::null_mut(),
                    (&mut creds as *mut SchCredentials).cast(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut cred,
                    &mut expiry,
                )
            };
            if r != SEC_E_OK {
                return Err(HttpError::Transport(SSL_FAILED.into()));
            }
            let mut tls = Tls {
                cred,
                ctx: SecHandle { lower: 0, upper: 0 },
                sizes: StreamSizes { header: 0, trailer: 0, max_message: 0, buffers: 0, block_size: 0 },
                enc: Vec::new(),
                plain: Vec::new(),
                eof: false,
            };
            let name = wide(target);
            let req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_EXTENDED_ERROR;
            let mut first = true;
            let mut input: Vec<u8> = Vec::new();
            loop {
                let mut in_bufs = [
                    SecBuffer { cb: input.len() as u32, kind: SECBUFFER_TOKEN, pv: input.as_mut_ptr().cast() },
                    empty_buffer(),
                ];
                let mut in_desc = SecBufferDesc { version: 0, count: 2, buffers: in_bufs.as_mut_ptr() };
                let mut out_bufs = [SecBuffer { cb: 0, kind: SECBUFFER_TOKEN, pv: ptr::null_mut() }];
                let mut out_desc = SecBufferDesc { version: 0, count: 1, buffers: out_bufs.as_mut_ptr() };
                let mut attrs = 0u32;
                let ctx_in: *mut SecHandle = if first { ptr::null_mut() } else { &mut tls.ctx };
                // SAFETY: the handles, buffers and target name are valid for
                // the call; SSPI allocates the output token.
                let status = unsafe {
                    InitializeSecurityContextW(
                        &mut tls.cred,
                        ctx_in,
                        name.as_ptr(),
                        req,
                        0,
                        0,
                        if first { ptr::null_mut() } else { &mut in_desc },
                        0,
                        &mut tls.ctx,
                        &mut out_desc,
                        &mut attrs,
                        &mut expiry,
                    )
                };
                first = false;
                let token = take_token(&mut out_bufs[0]);
                if !token.is_empty() {
                    write_all(sock, &token, deadline, Phase::Connecting)?;
                }
                match status {
                    SEC_E_OK => {
                        tls.enc = if in_bufs[1].kind == SECBUFFER_EXTRA { input[input.len() - in_bufs[1].cb as usize..].to_vec() } else { Vec::new() };
                        // SAFETY: `sizes` is a SecPkgContext_StreamSizes.
                        let r = unsafe { QueryContextAttributesW(&mut tls.ctx, SECPKG_ATTR_STREAM_SIZES, (&mut tls.sizes as *mut StreamSizes).cast()) };
                        if r != SEC_E_OK {
                            return Err(HttpError::Transport(SSL_FAILED.into()));
                        }
                        if let Err(alert) = tls.server_certificate(target) {
                            tls.send_alert(sock, target, alert, deadline);
                            return Err(HttpError::Transport(SSL_FAILED.into()));
                        }
                        return Ok(tls);
                    }
                    SEC_I_CONTINUE_NEEDED => {
                        input = if in_bufs[1].kind == SECBUFFER_EXTRA { input[input.len() - in_bufs[1].cb as usize..].to_vec() } else { Vec::new() };
                        if input.is_empty() {
                            read_more(sock, &mut input, deadline, Phase::Connecting)?;
                        }
                    }
                    SEC_E_INCOMPLETE_MESSAGE => {
                        read_more(sock, &mut input, deadline, Phase::Connecting)?;
                    }
                    SEC_I_INCOMPLETE_CREDENTIALS => {}
                    _ => return Err(HttpError::Transport(SSL_FAILED.into())),
                }
            }
        }

        /// SslStream's validation once the handshake is done
        /// (`CertificateValidationPal.VerifyCertificateProperties`): the
        /// chain of the presented certificate (its store as extra
        /// certificates) for server authentication with no revocation check
        /// (`X509Chain.Build`), and the SSL policy with every check but the
        /// name ignored. `Err` carries the fatal alert
        /// `CreateFatalHandshakeAlertToken` picks.
        fn server_certificate(&mut self, target: &str) -> Result<(), u32> {
            const BAD_CERTIFICATE: u32 = 42;
            const UNSUPPORTED_CERT: u32 = 43;
            const CERTIFICATE_REVOKED: u32 = 44;
            const CERTIFICATE_EXPIRED: u32 = 45;
            const CERTIFICATE_UNKNOWN: u32 = 46;
            const UNKNOWN_CA: u32 = 48;
            let mut cert: *mut CertContext = ptr::null_mut();
            // SAFETY: the attribute is a PCCERT_CONTEXT out-pointer.
            if unsafe { QueryContextAttributesW(&mut self.ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, (&mut cert as *mut *mut CertContext).cast()) } != SEC_E_OK
                || cert.is_null()
            {
                // RemoteCertificateNotAvailable.
                return Err(CERTIFICATE_UNKNOWN);
            }
            let mut oid = *b"1.3.6.1.5.5.7.3.1\0";
            let mut usage = [oid.as_mut_ptr()];
            let para = CertChainPara { size: size_of::<CertChainPara>() as u32, _pad0: 0, usage_type: 0, _pad1: 0, usage_count: 1, usage: usage.as_mut_ptr() };
            let mut chain: *mut CertChainContext = ptr::null_mut();
            // SAFETY: `cert` is the server certificate context; its store
            // carries the intermediates the server sent.
            let built = unsafe { CertGetCertificateChain(ptr::null_mut(), cert, ptr::null_mut(), (*cert).store, &para, 0, ptr::null_mut(), &mut chain) } != 0;
            let (mut chain_errors, mut name_mismatch) = (u32::MAX, false);
            if built && !chain.is_null() {
                // SAFETY: `chain` is a valid chain context; its trust status
                // starts with the error status DWORD.
                chain_errors = unsafe { (*chain).error_status };
                let mut name = wide(target);
                let mut extra = SslExtraPolicyPara { size: size_of::<SslExtraPolicyPara>() as u32, auth_type: 2, checks: 0, server_name: name.as_mut_ptr() };
                // CERT_CHAIN_POLICY_IGNORE_ALL without IGNORE_INVALID_NAME.
                let policy = ChainPolicyPara { size: size_of::<ChainPolicyPara>() as u32, flags: 0x0FFF & !0x40, extra: (&mut extra as *mut SslExtraPolicyPara).cast() };
                let mut status = ChainPolicyStatus { size: size_of::<ChainPolicyStatus>() as u32, error: 0, chain_index: 0, element_index: 0, extra: ptr::null_mut() };
                const CERT_CHAIN_POLICY_SSL: usize = 4;
                const CERT_E_CN_NO_MATCH: u32 = 0x800B_010F;
                // SAFETY: the chain was just built; the parameter structures
                // are valid for the call.
                unsafe { CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL as *const u8, chain, &policy, &mut status) };
                name_mismatch = status.error == CERT_E_CN_NO_MATCH;
                // SAFETY: frees the chain built above.
                unsafe { CertFreeCertificateChain(chain) };
            }
            // SAFETY: frees the context SSPI returned.
            unsafe { super::CertFreeCertificateContext(cert.cast()) };
            match (chain_errors != 0, name_mismatch) {
                (false, false) => Ok(()),
                (false, true) => Err(BAD_CERTIFICATE),
                (true, true) => Err(CERTIFICATE_UNKNOWN),
                (true, false) => {
                    // GetAlertMessageFromChain: the first chain status, in
                    // flag order (its last test is always true in 6.0).
                    let first = if chain_errors == u32::MAX { 0 } else { chain_errors & chain_errors.wrapping_neg() };
                    Err(match first {
                        0x20 | 0x80 | 0x1_0000 => UNKNOWN_CA,
                        0x4 | 0x100_0000 => CERTIFICATE_REVOKED,
                        0x1 | 0x2 | 0x2_0000 => CERTIFICATE_EXPIRED,
                        0x8_0000 => UNSUPPORTED_CERT,
                        0 => CERTIFICATE_UNKNOWN,
                        _ => BAD_CERTIFICATE,
                    })
                }
            }
        }

        /// `CreateFatalHandshakeAlertToken` + `SendAuthResetSignal`: the
        /// fatal alert, sent before the stream is dropped.
        fn send_alert(&mut self, sock: &mut Sock, target: &str, alert: u32, deadline: Instant) {
            let mut token = [2u32, 2u32, alert]; // SCHANNEL_ALERT, TLS1_ALERT_FATAL
            let mut bufs = [SecBuffer { cb: 12, kind: SECBUFFER_TOKEN, pv: token.as_mut_ptr().cast() }];
            let mut desc = SecBufferDesc { version: 0, count: 1, buffers: bufs.as_mut_ptr() };
            // SAFETY: the context exists; `desc` holds a SCHANNEL_ALERT_TOKEN.
            if unsafe { ApplyControlToken(&mut self.ctx, &mut desc) } != SEC_E_OK {
                return;
            }
            let name = wide(target);
            let mut out_bufs = [SecBuffer { cb: 0, kind: SECBUFFER_TOKEN, pv: ptr::null_mut() }];
            let mut out_desc = SecBufferDesc { version: 0, count: 1, buffers: out_bufs.as_mut_ptr() };
            let (mut attrs, mut expiry) = (0u32, 0i64);
            let req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_EXTENDED_ERROR;
            // SAFETY: handles and buffers are valid; SSPI allocates the alert.
            unsafe {
                InitializeSecurityContextW(&mut self.cred, &mut self.ctx, name.as_ptr(), req, 0, 0, ptr::null_mut(), 0, &mut self.ctx, &mut out_desc, &mut attrs, &mut expiry)
            };
            let bytes = take_token(&mut out_bufs[0]);
            if !bytes.is_empty() {
                let _ = write_all(sock, &bytes, deadline, Phase::Connecting);
            }
        }

        fn encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, HttpError> {
            let mut out = Vec::new();
            for part in data.chunks(self.sizes.max_message.max(1) as usize) {
                let (h, t) = (self.sizes.header as usize, self.sizes.trailer as usize);
                let mut buf = vec![0u8; h + part.len() + t];
                buf[h..h + part.len()].copy_from_slice(part);
                let base = buf.as_mut_ptr();
                // SAFETY: the three regions lie inside `buf`.
                let mut bufs = unsafe {
                    [
                        SecBuffer { cb: h as u32, kind: SECBUFFER_STREAM_HEADER, pv: base.cast() },
                        SecBuffer { cb: part.len() as u32, kind: SECBUFFER_DATA, pv: base.add(h).cast() },
                        SecBuffer { cb: t as u32, kind: SECBUFFER_STREAM_TRAILER, pv: base.add(h + part.len()).cast() },
                        empty_buffer(),
                    ]
                };
                let mut desc = SecBufferDesc { version: 0, count: 4, buffers: bufs.as_mut_ptr() };
                // SAFETY: the context is established; `desc` describes `buf`.
                if unsafe { EncryptMessage(&mut self.ctx, 0, &mut desc, 0) } != SEC_E_OK {
                    return Err(HttpError::Transport(SSL_FAILED.into()));
                }
                let total = (bufs[0].cb + bufs[1].cb + bufs[2].cb) as usize;
                out.extend_from_slice(&buf[..total]);
            }
            Ok(out)
        }

        /// Decrypts what `enc` holds; `Ok(false)` when more ciphertext is
        /// needed.
        fn decrypt(&mut self, sock: &mut Sock, deadline: Instant, phase: Phase) -> Result<bool, HttpError> {
            if self.enc.is_empty() {
                return Ok(false);
            }
            let mut bufs = [
                SecBuffer { cb: self.enc.len() as u32, kind: SECBUFFER_DATA, pv: self.enc.as_mut_ptr().cast() },
                empty_buffer(),
                empty_buffer(),
                empty_buffer(),
            ];
            let mut desc = SecBufferDesc { version: 0, count: 4, buffers: bufs.as_mut_ptr() };
            // SAFETY: `desc` describes `enc`, decrypted in place.
            let status = unsafe { DecryptMessage(&mut self.ctx, &mut desc, 0, ptr::null_mut()) };
            if status == SEC_E_INCOMPLETE_MESSAGE {
                return Ok(false);
            }
            let mut extra: Vec<u8> = Vec::new();
            for b in &bufs {
                if b.kind == SECBUFFER_DATA && b.cb > 0 {
                    // SAFETY: SSPI points the DATA buffer at plaintext inside `enc`.
                    self.plain.extend_from_slice(unsafe { core::slice::from_raw_parts(b.pv as *const u8, b.cb as usize) });
                }
                if b.kind == SECBUFFER_EXTRA && b.cb > 0 {
                    // SAFETY: SSPI points the EXTRA buffer at unprocessed input inside `enc`.
                    extra = unsafe { core::slice::from_raw_parts(b.pv as *const u8, b.cb as usize) }.to_vec();
                }
            }
            self.enc = extra;
            match status {
                SEC_E_OK => Ok(true),
                SEC_I_CONTEXT_EXPIRED => {
                    self.eof = true;
                    Ok(true)
                }
                SEC_I_RENEGOTIATE => {
                    // TLS 1.3 post-handshake message (session ticket): hand
                    // it back to the context.
                    let mut input = core::mem::take(&mut self.enc);
                    let mut in_bufs = [SecBuffer { cb: input.len() as u32, kind: SECBUFFER_TOKEN, pv: input.as_mut_ptr().cast() }, empty_buffer()];
                    let mut in_desc = SecBufferDesc { version: 0, count: 2, buffers: in_bufs.as_mut_ptr() };
                    let mut out_bufs = [SecBuffer { cb: 0, kind: SECBUFFER_TOKEN, pv: ptr::null_mut() }];
                    let mut out_desc = SecBufferDesc { version: 0, count: 1, buffers: out_bufs.as_mut_ptr() };
                    let (mut attrs, mut expiry) = (0u32, 0i64);
                    let req = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_EXTENDED_ERROR;
                    // SAFETY: as in the handshake.
                    let r = unsafe {
                        InitializeSecurityContextW(&mut self.cred, &mut self.ctx, ptr::null(), req, 0, 0, &mut in_desc, 0, &mut self.ctx, &mut out_desc, &mut attrs, &mut expiry)
                    };
                    let token = take_token(&mut out_bufs[0]);
                    if !token.is_empty() {
                        write_all(sock, &token, deadline, phase)?;
                    }
                    if in_bufs[1].kind == SECBUFFER_EXTRA {
                        self.enc = input[input.len() - in_bufs[1].cb as usize..].to_vec();
                    }
                    if r != SEC_E_OK && r != SEC_I_CONTINUE_NEEDED {
                        return Err(HttpError::Transport(PREMATURE.into()));
                    }
                    Ok(true)
                }
                _ => Err(HttpError::Transport(PREMATURE.into())),
            }
        }
    }

    /// Reads more bytes into `buf`; EOF during the handshake is a TLS failure.
    fn read_more(sock: &mut Sock, buf: &mut Vec<u8>, deadline: Instant, phase: Phase) -> Result<usize, HttpError> {
        sock.set_read_timeout(Some(left(deadline, phase)?)).ok();
        let mut chunk = [0u8; 16 * 1024];
        match sock.read(&mut chunk) {
            Ok(0) => Err(HttpError::Transport(if phase == Phase::Connecting { SSL_FAILED } else { PREMATURE }.into())),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                Ok(n)
            }
            Err(e) if is_timeout(&e) => Err(timeout_for(phase)),
            Err(_) => Err(HttpError::Transport(if phase == Phase::Connecting { SSL_FAILED } else { PREMATURE }.into())),
        }
    }

    fn write_all(sock: &mut Sock, data: &[u8], deadline: Instant, phase: Phase) -> Result<(), HttpError> {
        sock.set_write_timeout(Some(left(deadline, phase)?)).ok();
        match sock.write_all(data) {
            Ok(()) => Ok(()),
            Err(e) if is_timeout(&e) => Err(timeout_for(phase)),
            Err(_) => Err(HttpError::Transport("An error occurred while sending the request.".into())),
        }
    }

    // -----------------------------------------------------------------------
    // Connection
    // -----------------------------------------------------------------------

    /// A TCP connection, optionally wrapped in TLS, with a read buffer.
    pub struct Conn {
        sock: Sock,
        tls: Option<Tls>,
        buf: Vec<u8>,
        deadline: Instant,
        /// The socket reached EOF.
        closed: bool,
    }

    impl Conn {
        /// `ConnectToTcpHostAsync`: each resolved address in turn; the last
        /// error names `host:port`.
        fn open(host: &str, port: u16, deadline: Instant) -> Result<Conn, HopError> {
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            match Sock::connect(bare, port, deadline) {
                Ok(sock) => Ok(Conn { sock, tls: None, buf: Vec::new(), deadline, closed: false }),
                Err(ConnectError::Timeout) => Err(fail(HttpError::ConnectTimeout)),
                Err(ConnectError::Failed(code)) => {
                    Err(HopError { error: HttpError::Transport(format!("{} ({bare}:{port})", system_message(code))), connect_failure: true })
                }
            }
        }

        fn send(&mut self, data: &[u8], phase: Phase) -> Result<(), HttpError> {
            let wire = match &mut self.tls {
                Some(t) => t.encrypt(data)?,
                None => data.to_vec(),
            };
            write_all(&mut self.sock, &wire, self.deadline, phase)
        }

        /// Fills `buf` with at least one more byte; `Ok(false)` at EOF.
        fn fill(&mut self, phase: Phase) -> Result<bool, HttpError> {
            match &mut self.tls {
                None => {
                    self.sock.set_read_timeout(Some(left(self.deadline, phase)?)).ok();
                    let mut chunk = [0u8; 64 * 1024];
                    match self.sock.read(&mut chunk) {
                        Ok(0) => {
                            self.closed = true;
                            Ok(false)
                        }
                        Ok(n) => {
                            self.buf.extend_from_slice(&chunk[..n]);
                            Ok(true)
                        }
                        Err(e) if is_timeout(&e) => Err(timeout_for(phase)),
                        Err(_) => Err(HttpError::Transport(PREMATURE.into())),
                    }
                }
                Some(tls) => loop {
                    if !tls.plain.is_empty() {
                        self.buf.append(&mut tls.plain);
                        return Ok(true);
                    }
                    if tls.eof {
                        self.closed = true;
                        return Ok(false);
                    }
                    if tls.decrypt(&mut self.sock, self.deadline, phase)? {
                        continue;
                    }
                    let mut more = Vec::new();
                    match read_more(&mut self.sock, &mut more, self.deadline, phase) {
                        Ok(_) => tls.enc.extend_from_slice(&more),
                        Err(HttpError::Transport(_)) => {
                            self.closed = true;
                            return Ok(false);
                        }
                        Err(e) => return Err(e),
                    }
                },
            }
        }

        /// Reads one response head (skipping 1xx).
        fn read_head(&mut self, phase: Phase) -> Result<RawHead, HttpError> {
            loop {
                let end = loop {
                    if let Some(i) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i;
                    }
                    if !self.fill(phase)? {
                        return Err(HttpError::Transport(PREMATURE.into()));
                    }
                };
                let text = String::from_utf8_lossy(&self.buf[..end]).into_owned();
                self.buf.drain(..end + 4);
                let mut lines = text.split("\r\n");
                let status_line = lines.next().unwrap_or("");
                let mut parts = status_line.splitn(3, ' ');
                let version = parts.next().unwrap_or("");
                let status: u32 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(|| {
                    HttpError::Transport(format!("Received an invalid status line: '{status_line}'."))
                })?;
                let reason = parts.next().unwrap_or("").to_string();
                let headers: Vec<(String, String)> = lines
                    .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
                    .collect();
                if (100..200).contains(&status) && status != 101 {
                    continue;
                }
                return Ok(RawHead { status, reason, headers, http10: version == "HTTP/1.0" });
            }
        }
    }

    struct RawHead {
        status: u32,
        reason: String,
        headers: Vec<(String, String)>,
        http10: bool,
    }

    impl RawHead {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }
        fn all(&self, name: &str) -> Vec<&str> {
            self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
        }
        fn content_length(&self) -> Option<u64> {
            self.header("Content-Length").and_then(|v| v.trim().parse().ok())
        }
        fn chunked(&self) -> bool {
            self.header("Transfer-Encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        }
        fn closes(&self) -> bool {
            self.http10 || self.header("Connection").is_some_and(|v| v.to_ascii_lowercase().contains("close"))
        }
    }

    enum Framing {
        Length(u64),
        Chunked { remaining: u64, done: bool },
        UntilClose,
    }

    /// A response being read through the raw connection.
    pub struct Response {
        conn: Conn,
        framing: Framing,
    }

    impl Response {
        fn new(conn: Conn, head: &RawHead, no_body: bool) -> Response {
            let framing = if no_body {
                Framing::Length(0)
            } else if head.chunked() {
                Framing::Chunked { remaining: 0, done: false }
            } else if let Some(n) = head.content_length() {
                Framing::Length(n)
            } else {
                Framing::UntilClose
            };
            Response { conn, framing }
        }

        /// The next body bytes; `Ok(0)` at the end.
        pub fn read(&mut self, out: &mut [u8]) -> Result<usize, HttpError> {
            loop {
                match &mut self.framing {
                    Framing::Length(0) => return Ok(0),
                    Framing::Length(n) => {
                        if self.conn.buf.is_empty() && !self.conn.fill(Phase::Body)? {
                            return Err(HttpError::Transport(format!(
                                "The response ended prematurely, with at least {n} additional bytes expected."
                            )));
                        }
                        let take = (*n as usize).min(self.conn.buf.len()).min(out.len());
                        out[..take].copy_from_slice(&self.conn.buf[..take]);
                        self.conn.buf.drain(..take);
                        *n -= take as u64;
                        return Ok(take);
                    }
                    Framing::UntilClose => {
                        if self.conn.buf.is_empty() && !self.conn.fill(Phase::Body)? {
                            return Ok(0);
                        }
                        let take = self.conn.buf.len().min(out.len());
                        out[..take].copy_from_slice(&self.conn.buf[..take]);
                        self.conn.buf.drain(..take);
                        return Ok(take);
                    }
                    Framing::Chunked { done: true, .. } => return Ok(0),
                    Framing::Chunked { remaining, done } => {
                        if *remaining == 0 {
                            // Chunk-size line (extensions ignored).
                            let line_end = loop {
                                if let Some(i) = self.conn.buf.windows(2).position(|w| w == b"\r\n") {
                                    break i;
                                }
                                if !self.conn.fill(Phase::Body)? {
                                    return Err(HttpError::Transport(PREMATURE.into()));
                                }
                            };
                            let line = String::from_utf8_lossy(&self.conn.buf[..line_end]).into_owned();
                            self.conn.buf.drain(..line_end + 2);
                            let size = line.split(';').next().unwrap_or("").trim();
                            let size = u64::from_str_radix(size, 16)
                                .map_err(|_| HttpError::Transport(format!("Received chunk header length could not be parsed: '{line}'.")))?;
                            if size == 0 {
                                // Trailers up to the blank line.
                                loop {
                                    if let Some(i) = self.conn.buf.windows(2).position(|w| w == b"\r\n") {
                                        let blank = i == 0;
                                        self.conn.buf.drain(..i + 2);
                                        if blank {
                                            break;
                                        }
                                        continue;
                                    }
                                    if !self.conn.fill(Phase::Body)? {
                                        break;
                                    }
                                }
                                *done = true;
                                return Ok(0);
                            }
                            *remaining = size;
                        }
                        if self.conn.buf.is_empty() && !self.conn.fill(Phase::Body)? {
                            return Err(HttpError::Transport(PREMATURE.into()));
                        }
                        let take = (*remaining as usize).min(self.conn.buf.len()).min(out.len());
                        out[..take].copy_from_slice(&self.conn.buf[..take]);
                        self.conn.buf.drain(..take);
                        *remaining -= take as u64;
                        if *remaining == 0 {
                            while self.conn.buf.len() < 2 {
                                if !self.conn.fill(Phase::Body)? {
                                    return Err(HttpError::Transport(PREMATURE.into()));
                                }
                            }
                            self.conn.buf.drain(..2);
                        }
                        return Ok(take);
                    }
                }
            }
        }

        /// Reads and discards the rest of the body (for a 407 retry).
        fn drain(&mut self) -> Result<(), HttpError> {
            let mut sink = [0u8; 16 * 1024];
            while self.read(&mut sink)? > 0 {}
            Ok(())
        }
    }

    // -----------------------------------------------------------------------
    // Proxy authentication
    // -----------------------------------------------------------------------

    /// The challenge data for `scheme` among the `Proxy-Authenticate` values
    /// (`TryGetChallengeDataForScheme`).
    fn challenge<'a>(head: &'a RawHead, scheme: &str) -> Option<&'a str> {
        head.all("Proxy-Authenticate").into_iter().find_map(|v| {
            let (s, rest) = match v.split_once([' ', '\t']) {
                Some((s, r)) => (s, r.trim()),
                None => (v, ""),
            };
            s.eq_ignore_ascii_case(scheme).then_some(rest)
        })
    }

    fn base64(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in data.chunks(3) {
            let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
            out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
        }
        out
    }

    fn unbase64(s: &str) -> Vec<u8> {
        let val = |c: u8| match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        };
        let v: Vec<u8> = s.bytes().filter_map(val).collect();
        let mut out = Vec::new();
        for c in v.chunks(4) {
            let n = c.iter().enumerate().fold(0u32, |a, (i, &x)| a | (u32::from(x) << (18 - 6 * i)));
            out.push((n >> 16) as u8);
            if c.len() > 2 {
                out.push((n >> 8) as u8);
            }
            if c.len() > 3 {
                out.push(n as u8);
            }
        }
        out
    }

    /// RFC 1321 MD5 (Digest's default algorithm).
    pub fn md5(data: &[u8]) -> [u8; 16] {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11,
            16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        let k: Vec<u32> = (0..64).map(|i| ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32).collect();
        let (mut a0, mut b0, mut c0, mut d0) = (0x6745_2301u32, 0xefcd_ab89u32, 0x98ba_dcfeu32, 0x1032_5476u32);
        let mut msg = data.to_vec();
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_le_bytes());
        for block in msg.chunks(64) {
            let m: Vec<u32> = block.chunks(4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]])).collect();
            let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
            for i in 0..64 {
                let (f, g) = match i / 16 {
                    0 => ((b & c) | (!b & d), i),
                    1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                    2 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | !d), (7 * i) % 16),
                };
                let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
                a = d;
                d = c;
                c = b;
                b = b.wrapping_add(f.rotate_left(S[i]));
            }
            a0 = a0.wrapping_add(a);
            b0 = b0.wrapping_add(b);
            c0 = c0.wrapping_add(c);
            d0 = d0.wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for (i, v) in [a0, b0, c0, d0].iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }

    fn hex_lower(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// `ComputeHash`: SHA-256 for `SHA-256*`, else MD5; lowercase hex.
    fn digest_hash(data: &str, algorithm: &str) -> String {
        if algorithm.len() >= 7 && algorithm[..7].eq_ignore_ascii_case("SHA-256") {
            hex_lower(&carx_il2cpp::sha256::digest(data.as_bytes()))
        } else {
            hex_lower(&md5(data.as_bytes()))
        }
    }

    /// `DigestResponse.Parse`: parameters, keys case-insensitive, first wins
    /// as `Dictionary.Add` would throw (the parse then stops).
    pub fn digest_params(challenge: &str) -> Vec<(String, String)> {
        let d: Vec<char> = challenge.chars().collect();
        let sp = |c: char| c == ' ' || c == '\t';
        let mut out: Vec<(String, String)> = Vec::new();
        let mut i = 0usize;
        while i < d.len() {
            // GetNextKey
            while i < d.len() && sp(d[i]) {
                i += 1;
            }
            let start = i;
            while i < d.len() && d[i] != '=' && !sp(d[i]) {
                i += 1;
            }
            if i == d.len() {
                break;
            }
            let key: String = d[start..i].iter().collect();
            if sp(d[i]) {
                while i < d.len() && sp(d[i]) {
                    i += 1;
                }
                if i == d.len() || d[i] != '=' {
                    break;
                }
            }
            while i < d.len() && (sp(d[i]) || d[i] == '=') {
                i += 1;
            }
            if key.is_empty() || i >= d.len() {
                break;
            }
            // GetNextValue
            let must_quote = ["realm", "nonce", "opaque", "qop"].iter().any(|k| k.eq_ignore_ascii_case(&key));
            let quoted = d[i] == '"';
            if quoted {
                i += 1;
            }
            if must_quote && !quoted {
                break;
            }
            let mut value = String::new();
            let mut ok = true;
            while i < d.len() && ((quoted && d[i] != '"') || (!quoted && d[i] != ',')) {
                value.push(d[i]);
                i += 1;
                if i == d.len() {
                    break;
                }
                if !quoted && sp(d[i]) {
                    break;
                }
                if quoted && d[i] == '"' && d[i - 1] == '\\' {
                    value.push(d[i]);
                    i += 1;
                }
            }
            if quoted {
                i += 1;
            }
            while i < d.len() && sp(d[i]) {
                i += 1;
            }
            if i < d.len() {
                if d[i] != ',' {
                    ok = false;
                }
                i += 1;
                while i < d.len() && sp(d[i]) {
                    i += 1;
                }
            }
            if !ok {
                break;
            }
            if value.is_empty() && !["opaque", "domain", "realm"].iter().any(|k| k.eq_ignore_ascii_case(&key)) {
                break;
            }
            if out.iter().any(|(k, _)| k.eq_ignore_ascii_case(&key)) {
                break;
            }
            out.push((key, value));
        }
        out
    }

    fn append_kv(sb: &mut String, key: &str, value: &str, quotes: bool, comma: bool) {
        sb.push_str(key);
        sb.push('=');
        if quotes {
            sb.push('"');
            for c in value.chars() {
                if c == '"' || c == '\\' {
                    sb.push('\\');
                }
                sb.push(c);
            }
            sb.push('"');
        } else {
            sb.push_str(value);
        }
        if comma {
            sb.push_str(", ");
        }
    }

    fn random_alnum() -> String {
        let mut r = [0u8; 32];
        // SAFETY: `r` is writable for 32 bytes; the system-preferred RNG.
        unsafe { BCryptGenRandom(ptr::null_mut(), r.as_mut_ptr(), 32, 2) };
        let mut s = String::new();
        for p in r.chunks(2) {
            let range = p[0] % 3;
            let v = p[1] % if range == 0 { 10 } else { 26 };
            s.push((([48u8, 65, 97][range as usize]) + v) as char);
        }
        s
    }

    /// `GetDigestTokenForCredential` for a request with `method` and `uri`
    /// (`PathAndQuery`; for CONNECT the proxy URI's).
    pub fn digest_token(cred: &Credential, method: &str, uri: &str, params: &[(String, String)], cnonce: &str) -> Option<String> {
        let get = |k: &str| params.iter().find(|(x, _)| x.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str());
        let algorithm_given = get("algorithm");
        let algorithm = match algorithm_given {
            Some(a) => {
                if !["SHA-256", "MD5", "SHA-256-sess", "MD5-sess"].iter().any(|x| x.eq_ignore_ascii_case(a)) {
                    return None;
                }
                a
            }
            None => "MD5",
        };
        let nonce = get("nonce")?;
        let opaque = get("opaque");
        let realm = get("realm")?;
        let mut sb = String::new();
        if get("userhash") == Some("true") {
            append_kv(&mut sb, "username", &digest_hash(&format!("{}:{realm}", cred.user), algorithm), true, true);
            append_kv(&mut sb, "userhash", "true", false, true);
        } else if !cred.user.is_ascii() {
            let enc: String = cred
                .user
                .bytes()
                .map(|b| if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
                .collect();
            append_kv(&mut sb, "username*", &format!("utf-8''{enc}"), false, true);
        } else {
            append_kv(&mut sb, "username", &cred.user, true, true);
        }
        append_kv(&mut sb, "realm", realm, true, true);
        append_kv(&mut sb, "nonce", nonce, true, true);
        append_kv(&mut sb, "uri", uri, true, true);
        let qop_given = get("qop");
        let mut qop = "auth";
        if let Some(q) = qop_given {
            if let Some(i1) = q.find("auth-int") {
                let i2 = q.find("auth");
                if i2 == Some(i1) && q[i1 + 8..].find("auth").is_none() {
                    qop = "auth-int";
                }
            }
        }
        let mut a1 = format!("{}:{realm}:{}", cred.user, cred.password);
        if algorithm.len() >= 4 && algorithm[algorithm.len() - 4..].eq_ignore_ascii_case("sess") {
            a1 = format!("{}:{nonce}:{cnonce}", digest_hash(&a1, algorithm));
        }
        let mut a2 = format!("{method}:{uri}");
        if qop == "auth-int" {
            a2 = format!("{a2}:{}", digest_hash("", algorithm));
        }
        let response = if qop_given.is_some() {
            digest_hash(&format!("{}:{nonce}:00000001:{cnonce}:{qop}:{}", digest_hash(&a1, algorithm), digest_hash(&a2, algorithm)), algorithm)
        } else {
            digest_hash(&format!("{}:{nonce}:{}", digest_hash(&a1, algorithm), digest_hash(&a2, algorithm)), algorithm)
        };
        append_kv(&mut sb, "response", &response, true, opaque.is_some() || algorithm_given.is_some() || qop_given.is_some());
        if let Some(o) = opaque {
            append_kv(&mut sb, "opaque", o, true, algorithm_given.is_some() || qop_given.is_some());
        }
        if algorithm_given.is_some() {
            append_kv(&mut sb, "algorithm", algorithm, false, qop_given.is_some());
        }
        if qop_given.is_some() {
            append_kv(&mut sb, "qop", qop, false, true);
            append_kv(&mut sb, "nc", "00000001", false, true);
            append_kv(&mut sb, "cnonce", cnonce, true, false);
        }
        Some(sb)
    }

    /// An SSPI client context for NTLM or Negotiate proxy authentication.
    struct NtAuth {
        cred: SecHandle,
        ctx: SecHandle,
        started: bool,
        spn: Vec<u16>,
    }

    impl Drop for NtAuth {
        fn drop(&mut self) {
            // SAFETY: handles created by this context, released once.
            unsafe {
                if self.started {
                    DeleteSecurityContext(&mut self.ctx);
                }
                FreeCredentialsHandle(&mut self.cred);
            }
        }
    }

    impl NtAuth {
        fn new(package: &str, cred: &Credential, proxy_host: &str) -> Option<NtAuth> {
            let user: Vec<u16> = cred.user.encode_utf16().collect();
            let pass: Vec<u16> = cred.password.encode_utf16().collect();
            let dom: Vec<u16> = cred.domain.clone().unwrap_or_default().encode_utf16().collect();
            let mut id = AuthIdentity {
                user: user.as_ptr(),
                user_length: user.len() as u32,
                domain: dom.as_ptr(),
                domain_length: dom.len() as u32,
                password: pass.as_ptr(),
                password_length: pass.len() as u32,
                flags: SEC_WINNT_AUTH_IDENTITY_UNICODE,
            };
            let pkg = wide(package);
            let mut handle = SecHandle { lower: 0, upper: 0 };
            let mut expiry = 0i64;
            // SAFETY: the identity strings outlive the call (SSPI copies them).
            let r = unsafe {
                AcquireCredentialsHandleW(
                    ptr::null(),
                    pkg.as_ptr(),
                    SECPKG_CRED_OUTBOUND,
                    ptr::null_mut(),
                    (&mut id as *mut AuthIdentity).cast(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut handle,
                    &mut expiry,
                )
            };
            (r == SEC_E_OK).then(|| NtAuth { cred: handle, ctx: SecHandle { lower: 0, upper: 0 }, started: false, spn: wide(&format!("HTTP/{proxy_host}")) })
        }

        /// The next token for `input` (the server's challenge, empty first).
        fn step(&mut self, input: &[u8]) -> Option<Vec<u8>> {
            let mut inp = input.to_vec();
            let mut in_bufs = [SecBuffer { cb: inp.len() as u32, kind: SECBUFFER_TOKEN, pv: inp.as_mut_ptr().cast() }];
            let mut in_desc = SecBufferDesc { version: 0, count: 1, buffers: in_bufs.as_mut_ptr() };
            let mut out_bufs = [SecBuffer { cb: 0, kind: SECBUFFER_TOKEN, pv: ptr::null_mut() }];
            let mut out_desc = SecBufferDesc { version: 0, count: 1, buffers: out_bufs.as_mut_ptr() };
            let (mut attrs, mut expiry) = (0u32, 0i64);
            let ctx_in: *mut SecHandle = if self.started { &mut self.ctx } else { ptr::null_mut() };
            // SAFETY: handles and buffers are valid for the call.
            let r = unsafe {
                InitializeSecurityContextW(
                    &mut self.cred,
                    ctx_in,
                    self.spn.as_ptr(),
                    ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONNECTION,
                    0,
                    0,
                    if self.started { &mut in_desc } else { ptr::null_mut() },
                    0,
                    &mut self.ctx,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            };
            self.started = true;
            let token = take_token(&mut out_bufs[0]);
            matches!(r, SEC_E_OK | SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE).then_some(token)
        }
    }

    // -----------------------------------------------------------------------
    // One hop
    // -----------------------------------------------------------------------

    fn authority(target: &Target) -> String {
        let default = if target.secure { 443 } else { 80 };
        if target.port == default { target.host.clone() } else { format!("{}:{}", target.host, target.port) }
    }

    /// Sends `head_text` (without the final blank line) plus an optional
    /// `Proxy-Authorization`, and reads the response head.
    fn exchange(conn: &mut Conn, head_text: &str, auth: Option<&str>) -> Result<RawHead, HttpError> {
        let mut req = String::from(head_text);
        if let Some(a) = auth {
            req.push_str(&format!("Proxy-Authorization: {a}\r\n"));
        }
        req.push_str("\r\n");
        conn.send(req.as_bytes(), Phase::Connecting)?;
        conn.read_head(Phase::Waiting)
    }

    /// Sends one proxied request (`GET` absolute-form, or `CONNECT`) and
    /// answers a 407 as `SendWithProxyAuthAsync` does. Returns the final
    /// head and the connection it arrived on.
    fn proxied(
        proxy: &ProxyUri,
        head_text: &str,
        method: &str,
        auth_uri: &str,
        is_connect: bool,
        credential: Option<Credential>,
        deadline: Instant,
    ) -> Result<(Conn, RawHead), HopError> {
        let mut conn = Conn::open(&proxy.idn_host, proxy.port, deadline)?;
        let map_phase = |e: HttpError, connect: bool| -> HttpError {
            // A CONNECT not yet answered is still the connect phase.
            match e {
                HttpError::Timeout if connect => HttpError::ConnectTimeout,
                other => other,
            }
        };
        let mut head = exchange(&mut conn, head_text, None).map_err(|e| fail(map_phase(e, is_connect)))?;
        if head.status != 407 {
            return Ok((conn, head));
        }
        let Some(cred) = credential else { return Ok((conn, head)) };
        // Drains the 407 body; reconnects when the proxy closes.
        let reuse = |conn: Conn, head: &RawHead| -> Result<Conn, HopError> {
            let keep = !head.closes() && (head.content_length().is_some() || head.chunked());
            let mut r = Response::new(conn, head, false);
            if keep && r.drain().is_ok() && !r.conn.closed {
                return Ok(r.conn);
            }
            Conn::open(&proxy.idn_host, proxy.port, deadline)
        };
        for scheme in ["Negotiate", "NTLM", "Digest", "Basic"] {
            let Some(data) = challenge(&head, scheme).map(str::to_string) else { continue };
            match scheme {
                "Basic" => {
                    let token = format!("Basic {}", base64(format!("{}:{}", cred.qualified_user(), cred.password).as_bytes()));
                    conn = reuse(conn, &head)?;
                    head = exchange(&mut conn, head_text, Some(&token)).map_err(|e| fail(map_phase(e, is_connect)))?;
                }
                "Digest" => {
                    let cnonce = random_alnum();
                    let Some(token) = digest_token(&cred, method, auth_uri, &digest_params(&data), &cnonce) else { break };
                    conn = reuse(conn, &head)?;
                    head = exchange(&mut conn, head_text, Some(&format!("Digest {token}"))).map_err(|e| fail(map_phase(e, is_connect)))?;
                    if head.status == 407 {
                        if let Some(again) = challenge(&head, "Digest").map(digest_params) {
                            if again.iter().any(|(k, v)| k.eq_ignore_ascii_case("stale") && v == "true") {
                                let cnonce = random_alnum();
                                if let Some(token) = digest_token(&cred, method, auth_uri, &again, &cnonce) {
                                    conn = reuse(conn, &head)?;
                                    head = exchange(&mut conn, head_text, Some(&format!("Digest {token}"))).map_err(|e| fail(map_phase(e, is_connect)))?;
                                }
                            }
                        }
                    }
                }
                _ => {
                    let Some(mut nt) = NtAuth::new(scheme, &cred, &proxy.idn_host) else { continue };
                    let mut input = Vec::new();
                    loop {
                        let Some(token) = nt.step(&input) else { break };
                        if token.is_empty() {
                            break;
                        }
                        conn = reuse(conn, &head)?;
                        head = exchange(&mut conn, head_text, Some(&format!("{scheme} {}", base64(&token)))).map_err(|e| fail(map_phase(e, is_connect)))?;
                        match challenge(&head, scheme) {
                            Some(c) if head.status == 407 && !c.is_empty() => input = unbase64(c),
                            _ => break,
                        }
                    }
                }
            }
            break;
        }
        Ok((conn, head))
    }

    /// One request for a loopback `target` through `proxy`.
    pub fn send_hop(
        target: &Target,
        proxy: &ProxyUri,
        credential: Option<Credential>,
        deadline: Instant,
    ) -> Result<(Response, u32, String, Option<String>, Option<u64>), HopError> {
        let auth = authority(target);
        if !target.secure {
            let absolute = format!("http://{auth}{}", target.path);
            let head_text = format!("GET {absolute} HTTP/1.1\r\nHost: {auth}\r\n");
            let (conn, head) = proxied(proxy, &head_text, "GET", &target.path, false, credential, deadline)?;
            let (status, reason) = (head.status, head.reason.clone());
            let location = head.header("Location").map(str::to_string);
            let length = head.content_length();
            return Ok((Response::new(conn, &head, false), status, reason, location, length));
        }
        let connect_auth = format!("{}:{}", target.idn_host, target.port);
        let head_text = format!("CONNECT {connect_auth} HTTP/1.1\r\nHost: {connect_auth}\r\n");
        let (mut conn, head) = proxied(proxy, &head_text, "CONNECT", &proxy.path, true, credential, deadline)?;
        if head.status != 200 {
            return Err(fail(HttpError::Transport(format!(
                "The proxy tunnel request to proxy '{}' failed with status code '{}'.\"",
                proxy.display(),
                head.status
            ))));
        }
        // Nothing can follow the 200 before our ClientHello.
        conn.buf.clear();
        let tls = Tls::handshake(&mut conn.sock, &target.idn_host, deadline).map_err(fail)?;
        conn.tls = Some(tls);
        let request = format!("GET {} HTTP/1.1\r\nHost: {auth}\r\n\r\n", target.path);
        conn.send(request.as_bytes(), Phase::Connecting).map_err(fail)?;
        let head = conn.read_head(Phase::Waiting).map_err(fail)?;
        let (status, reason) = (head.status, head.reason.clone());
        let location = head.header("Location").map(str::to_string);
        let length = head.content_length();
        Ok((Response::new(conn, &head, false), status, reason, location, length))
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

    // Expected values below are the outputs of the .NET 6 source
    // (release/6.0, transcribed) on the .NET 8 `Uri`, from the differential
    // run documented in the module notes.
    fn env(v: &str) -> String {
        match super::proxy::env_uri(Some(v)) {
            None => "null".into(),
            Some(u) => {
                let c = super::proxy::credential_from_user_info(&u.user_info)
                    .map_or("nocred".to_string(), |c| format!("{}/{}/{}", c.user, c.password, c.domain.unwrap_or_default()));
                format!("{}|{}|{}|{}|{}", u.idn_host, u.port, u.user_info, u.display(), c)
            }
        }
    }

    #[test]
    fn env_proxy_values_parse_like_dotnet6() {
        let cases = [
            ("proxy", "proxy|80||http://proxy/|nocred"),
            ("HTTP://Proxy.Example.COM:3128", "proxy.example.com|3128||http://proxy.example.com:3128/|nocred"),
            ("proxy/path:8080", "proxy|80||http://proxy/path:8080/|nocred"),
            ("https://proxy:8080", "null"),
            ("socks5://proxy:1080", "null"),
            ("user:pass@proxy:8080", "proxy|8080|user:pass|http://user:pass@proxy:8080/|user/pass/"),
            (":pass@proxy:2", "null"),
            ("dom\\user:pw@proxy:5", "proxy|5|dom%5Cuser:pw|http://dom%5Cuser:pw@proxy:5/|user/pw/dom"),
            ("u:p@w@proxy:6", "proxy|6|u:p%40w|http://u:p%40w@proxy:6/|u/p@w/"),
            ("proxy:", "null"),
            ("proxy:65536", "null"),
            ("127.1:8888", "127.0.0.1|8888||http://127.0.0.1:8888/|nocred"),
            ("[::1]:8080", "::1|8080||http://[::1]:8080/|nocred"),
            ("ÜBER.example:80", "xn--ber-goa.example|80||http://über.example/|nocred"),
            ("proxy:80abc", "proxy|80||http://proxy/|nocred"),
            ("  proxy:80", "null"),
            ("u%C3%A9:p@proxy:80", "proxy|80|u%C3%A9:p|http://ué:p@proxy/|ué/p/"),
        ];
        for (input, want) in cases {
            assert_eq!(env(input), want, "{input}");
        }
    }

    #[test]
    fn manual_proxy_lists_bypass_lists_and_matching() {
        use super::proxy::*;
        let names = |c: &str, s: bool| multi_parse(c, s).iter().map(|u| format!("{}:{}", u.idn_host, u.port)).collect::<Vec<_>>().join(",");
        assert_eq!(names("http=p1:80;https=p2:443", false), "p1:80");
        assert_eq!(names("http=p1:80;https=p2:443", true), "p2:443");
        assert_eq!(names("p1:80 p2:81\tp3:82", true), "p1:80,p2:81,p3:82");
        assert_eq!(names("socks=s:1080;p:80", true), "p:80");
        assert_eq!(names("HTTP=p1:80", false), "");
        assert_eq!(names("https://p2:81", false), "");
        assert_eq!(names("p1:abc;p2:80", false), "p2:80");
        let (l, local) = parse_bypass_list("http://a.com;https://b.com;[::1];[fe80::1]x;y");
        assert_eq!(l.unwrap(), ["a.com", "b.com", "::1", "fe80::1", "y"]);
        assert!(!local);
        assert_eq!(parse_bypass_list("<LOCAL>x"), (None, true));
        assert_eq!(parse_bypass_list("foo bar;baz").0.unwrap(), ["foo", "baz"]);
        let np = |l: &str| l.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>();
        assert!(no_proxy_match(&np(".example.com"), "example.com"));
        assert!(no_proxy_match(&np(".example.com"), "a.example.com"));
        assert!(!no_proxy_match(&np(".example.com"), "aexample.com"));
        assert!(!no_proxy_match(&np("*"), "x.com"));
        assert!(!no_proxy_match(&np("::1"), "[::1]"));
        assert!(star_match("x.example.com", "*.example.com"));
        assert!(!star_match("example.com", "*.example.com"));
        assert!(star_match("über", "ÜBER"));
        assert!(!star_match("abc", ""));
    }

    #[test]
    fn environment_proxy_selection() {
        use super::proxy::*;
        let vars = |pairs: &'static [(&'static str, &'static str)]| move |n: &str| pairs.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string());
        let t = |u: &str| target(u).unwrap();
        // GATEWAY_INTERFACE disables HTTP_PROXY only; ALL_PROXY fills in.
        let e = EnvProxy::from_env(vars(&[("HTTP_PROXY", "a:1"), ("ALL_PROXY", "b:2"), ("GATEWAY_INTERFACE", "")])).unwrap();
        assert_eq!(e.proxy_for(&t("http://h/")).unwrap().idn_host, "b");
        assert_eq!(e.proxy_for(&t("https://h/")).unwrap().idn_host, "b");
        let e = EnvProxy::from_env(vars(&[("HTTPS_PROXY", "s:1")])).unwrap();
        assert!(e.proxy_for(&t("http://h/")).is_none());
        assert_eq!(e.proxy_for(&t("https://h/")).unwrap().port, 1);
        assert!(EnvProxy::from_env(vars(&[("HTTP_PROXY", "https://x:1")])).is_none());
        let e = EnvProxy::from_env(vars(&[("HTTPS_PROXY", "p:1"), ("NO_PROXY", " .bepinex.dev ,x")])).unwrap();
        assert!(e.proxy_for(&t("https://unity.bepinex.dev/libraries/x.zip")).is_none());
        // Credentials: the proxy is compared without user info, HTTP first.
        let e = EnvProxy::from_env(vars(&[("HTTP_PROXY", "u:1@p:8"), ("HTTPS_PROXY", "v:2@p:8")])).unwrap();
        let via = e.proxy_for(&t("https://h/")).unwrap();
        assert_eq!(e.credential_for(&via).unwrap().user, "u");
    }

    #[test]
    fn windows_proxy_choice() {
        use super::proxy::*;
        let none = || -> LocalIps { vec![("10.1.2.3".parse().unwrap(), 0)] };
        let cfg = IeConfig { proxy: Some("http=p1:80;https=p2:81;https=p3:82".into()), proxy_bypass: Some("<local>;*.corp".into()), ..IeConfig::default() };
        let pick = |c: &IeConfig, url: &str, auto| match windows_choice(c, auto, &target(url).unwrap(), &none) {
            Choice::Direct => "direct".to_string(),
            Choice::List(l) => l.iter().map(|u| format!("{}:{}", u.idn_host, u.port)).collect::<Vec<_>>().join(","),
        };
        assert_eq!(pick(&cfg, "https://unity.bepinex.dev/x", None), "p2:81,p3:82");
        assert_eq!(pick(&cfg, "http://unity.bepinex.dev/x", None), "p1:80");
        assert_eq!(pick(&cfg, "https://intranet/x", None), "direct");
        assert_eq!(pick(&cfg, "https://a.corp/x", None), "direct");
        assert_eq!(pick(&cfg, "https://127.0.0.1/x", None), "direct");
        assert_eq!(pick(&cfg, "https://10.1.2.3/x", None), "direct");
        assert_eq!(pick(&cfg, "https://10.1.2.4/x", None), "p2:81,p3:82");
        // Auto-proxy results: a PAC answer without bypass is used as it is;
        // a failed lookup means no proxy; a manual fallback with a bypass
        // list goes through the manual rules.
        assert_eq!(pick(&cfg, "https://a.corp/x", Some(Some((Some("pac:3128".into()), None)))), "pac:3128");
        assert_eq!(pick(&cfg, "https://h.example/x", Some(None)), "direct");
        assert_eq!(pick(&cfg, "https://a.corp/x", Some(Some((Some("x".into()), Some("b".into()))))), "direct");
        // Without <local>, a loopback target is proxied like any other (and
        // `http_get` sends it through `raw`, since WinHTTP would go direct).
        let no_local = IeConfig { proxy: Some("p:8080".into()), ..IeConfig::default() };
        assert_eq!(pick(&no_local, "https://127.0.0.1/x", None), "p:8080");
        assert_eq!(pick(&no_local, "http://localhost/x", None), "p:8080");
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        let h = |s: &str| super::raw::md5(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(h(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(h("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(h("12345678901234567890123456789012345678901234567890123456789012345678901234567890"), "57edf4a22be3c955ac49da2e2107b67a");
    }

    #[test]
    fn digest_parse_and_token_follow_dotnet6() {
        use super::raw::{digest_params, digest_token};
        let p = digest_params(r#"realm="carx", qop="auth", nonce="abc", opaque="5ccc""#);
        assert_eq!(p.len(), 4);
        assert_eq!(p[1], ("qop".to_string(), "auth".to_string()));
        // An unquoted realm stops the parse (MustValueBeQuoted).
        assert!(digest_params("realm=carx, nonce=\"n\"").is_empty());
        let cred = super::proxy::Credential { user: "user".into(), password: "pw".into(), domain: None };
        let t = digest_token(&cred, "GET", "/x", &p, "CN0nce").unwrap();
        assert_eq!(
            t,
            "username=\"user\", realm=\"carx\", nonce=\"abc\", uri=\"/x\", response=\"f7465a2ef8de4e3c0f88abd5f40c38df\", opaque=\"5ccc\", qop=auth, nc=00000001, cnonce=\"CN0nce\""
        );
        let p = digest_params(r#"realm="carx", nonce="abc", algorithm=SHA-256"#);
        let t = digest_token(&cred, "CONNECT", "/", &p, "x").unwrap();
        assert_eq!(t, "username=\"user\", realm=\"carx\", nonce=\"abc\", uri=\"/\", response=\"5195d3bc84af5a527f6dcf59531ac30e1b1637e3a939415c184a8d6639b6ab26\", algorithm=SHA-256");
        assert!(digest_token(&cred, "GET", "/", &digest_params(r#"realm="r", nonce="n", algorithm=SHA-512"#), "x").is_none());
    }

    /// Schannel path through a CONNECT tunnel against a real server
    /// (`CARX_RAW_URL` through the proxy `CARX_RAW_PROXY`). Run with
    /// `--ignored`.
    #[test]
    #[ignore]
    fn raw_tls_probe() {
        let (Ok(url), Ok(px)) = (std::env::var("CARX_RAW_URL"), std::env::var("CARX_RAW_PROXY")) else { return };
        let t = super::proxy::target(&url).unwrap();
        let p = super::proxy::parse_http_uri(&format!("http://{px}")).unwrap();
        match super::raw::send_hop(&t, &p, None, Instant::now() + Duration::from_secs(15)) {
            Ok((mut r, status, reason, _, len)) => {
                let mut total = 0usize;
                let mut buf = vec![0u8; 65536];
                loop {
                    match r.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(e) => {
                            println!("RAW body error {}", super::super::boot_platform::download_error_message(e));
                            return;
                        }
                    }
                }
                println!("RAW status {status} {reason} content-length {len:?} body {total}");
            }
            Err(e) => println!("RAW error {}", super::super::boot_platform::download_error_message(e.error)),
        }
    }

    /// End-to-end probe for the proxy differential: downloads
    /// `CARX_PROBE_URL` with the process environment and prints the outcome
    /// as the C# `Download` caller would log it. Run with `--ignored`.
    #[test]
    #[ignore]
    fn http_probe() {
        let Ok(url) = std::env::var("CARX_PROBE_URL") else { return };
        let line = match http_get(&url, Duration::from_secs(15), 64 << 20) {
            Ok(None) => "NULL".to_string(),
            Ok(Some(b)) => format!("OK {}", String::from_utf8_lossy(&b)),
            Err(e) => format!("ERR {}", super::super::boot_platform::download_error_message(e)),
        };
        println!("PROBE-RESULT {line}");
    }

    /// Differential runner: reads the corpus named by `CARX_PROXY_CORPUS`
    /// and writes the same report format as the .NET oracle to
    /// `CARX_PROXY_OUT`. Run with `--ignored`.
    #[test]
    #[ignore]
    fn proxy_corpus_report() {
        use super::proxy::*;
        let (Ok(corpus), Ok(out)) = (std::env::var("CARX_PROXY_CORPUS"), std::env::var("CARX_PROXY_OUT")) else { return };
        let text = std::fs::read_to_string(corpus).unwrap();
        let un = |s: &str| s.replace("\\t", "\t").replace("\\n", "\n").replace("\\r", "\r");
        let esc = |s: &str| s.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n").replace('\r', "\\r");
        let mut report = String::new();
        for raw in text.lines() {
            if raw.is_empty() || raw.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = raw.split('\t').collect();
            let r = match f[0] {
                "env" => match env_uri(Some(&un(f[1]))) {
                    None => "null".to_string(),
                    Some(u) => {
                        let c = match credential_from_user_info(&u.user_info) {
                            None => "nocred".to_string(),
                            Some(c) => format!("{}/{}/{}", c.user, c.password, c.domain.unwrap_or_default()),
                        };
                        format!("{}|{}|{}|{}|{}", u.idn_host, u.port, u.user_info, u.display(), c)
                    }
                },
                "multi" => multi_parse(&un(f[2]), f[1] == "1").iter().map(|u| format!("{}:{}", u.idn_host, u.port)).collect::<Vec<_>>().join(","),
                "bypass" => {
                    let (l, local) = parse_bypass_list(&un(f[1]));
                    format!("{} local={}", l.map_or("<null>".to_string(), |l| l.join(" | ")), if local { "True" } else { "False" })
                }
                "noproxy" => {
                    let list: Vec<String> = un(f[1]).split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                    (if no_proxy_match(&list, &un(f[2])) { "True" } else { "False" }).to_string()
                }
                "star" => (if star_match(&un(f[1]), &un(f[2])) { "True" } else { "False" }).to_string(),
                "uri" => match target(&un(f[1])) {
                    None => "null".to_string(),
                    Some(t) => format!(
                        "{}|{}|{}|{}|{:?}|{}|{}",
                        if t.secure { "https" } else { "http" },
                        t.idn_host,
                        t.host,
                        t.port,
                        t.kind,
                        if t.loopback { "True" } else { "False" },
                        t.path
                    ),
                },
                _ => "?".to_string(),
            };
            report.push_str(&format!("{raw}\t=>\t{}\n", esc(&r)));
        }
        std::fs::write(out, report).unwrap();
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


// ---------------------------------------------------------------------------
// Proxy selection (.NET 6 `HttpClient.DefaultProxy` on Windows), pure parts
// ---------------------------------------------------------------------------

/// Port of the proxy decisions `SocketsHttpHandler` makes with
/// `HttpClient.DefaultProxy` on .NET 6 for Windows
/// (`SystemProxyInfo.ConstructSystemProxy`): `HttpEnvironmentProxy` first,
/// then `HttpWindowsProxy` (`WinInetProxyHelper`, `MultiProxy`,
/// `FailedProxyCache`, `SimpleRegex`). Everything here is string logic; the
/// Win32 queries are in `system_proxy`, and `http_get` applies the result
/// per request with `WINHTTP_OPTION_PROXY` (named proxy or none).
///
/// Source: dotnet/runtime `release/6.0`, `System.Net.Http` (the files named
/// above) and `Common/src/System/Text/SimpleRegex.cs`. The `Uri` behaviour
/// the environment parser relies on (`UriBuilder` + `new Uri`) is emulated
/// by `parse_uri`/`canonical_host`.
///
/// What .NET 6 does, and so this port:
///
/// * Environment (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`; the
///   names are case-insensitive on Windows): `HTTP_PROXY` is ignored when
///   `GATEWAY_INTERFACE` is set (even empty); `ALL_PROXY` fills whichever
///   of the two is missing. Only an `http://` prefix is understood: any
///   other scheme (`https://`, `socks5://`, ...) ends up inside the host and
///   the value is ignored, so 6.0 never uses SOCKS or TLS to the proxy.
///   `user:password@` (escaped or not) becomes the proxy credential, a
///   `domain\user` user gives a domain. `NO_PROXY` is a comma list matched
///   against `Uri.Host` exactly or, for `.suffix`, as a domain suffix; no
///   wildcards, no ports. The credential of the HTTP proxy wins when the
///   HTTPS proxy has the same endpoint (`Uri.Equals` ignores user info).
/// * Windows settings (`WinHttpGetIEProxyConfigForCurrentUser`, read once):
///   auto-detect / PAC through `WinHttpGetProxyForUrl` (retried with
///   auto-logon on 12015; a 12180 auto-detect failure is remembered for 2
///   minutes), falling back to the manual proxy; the manual list parsed by
///   `MultiProxy` (`http=`/`https=` entries, `http://`/`https://` prefixes,
///   always plain HTTP to the proxy) with failover to the next entry when
///   the TCP connection to a proxy fails, and a 30-minute failed-proxy
///   cache; the manual bypass list parsed as .NET does, `*` wildcards,
///   `<local>` (loopback, local interface addresses, dot-less hosts). Windows
///   proxies carry no credentials (`DefaultProxyCredentials` is null).
/// * Proxy authentication (environment credentials only): no pre-emptive
///   header; on 407 the challenge is answered once, preferring Negotiate,
///   NTLM, Digest, then Basic (`WinHttpSetCredentials` on the proxy target,
///   which also covers the CONNECT of an HTTPS request).
/// * HTTPS through a proxy uses CONNECT. A non-200 answer to the CONNECT is
///   the 6.0 message "The proxy tunnel request to proxy '{proxy}' failed
///   with status code '{code}'.\"" (the stray quote is in the 6.0 and 8.0
///   resources). For plain HTTP through a proxy the proxy's 407/502 is the
///   response, and fails `EnsureSuccessStatusCode` as usual.
/// * A proxy that cannot be reached gives the OS socket text followed by
///   ` (proxyhost:port)`, as for an origin.
///
/// Limits of doing this with WinHTTP (no third-party code):
///
/// * WinHTTP always goes direct to loopback hosts (127.0.0.0/8, `localhost`,
///   `[::1]`), whatever the bypass list (`<-loopback>` included) or option
///   (all of 1..199 tried on the wire). A loopback target with a proxy is
///   therefore sent by `raw` (sockets + Schannel), which reproduces .NET's
///   requests byte for byte.
/// * When an HTTPS request through a proxy fails after the TCP connection
///   to the proxy, WinHTTP reports the same error whether the TLS handshake
///   failed or the proxy dropped the CONNECT without an answer; both give
///   the TLS message here, while .NET reports the second as a tunnel I/O
///   error. (WinHTTP's second, reduced ClientHello after a failed handshake
///   is switched off with `WINHTTP_OPTION_DISABLE_SECURE_PROTOCOL_FALLBACK`.)
/// * Basic credentials are encoded by WinHTTP; for non-ASCII user names or
///   passwords that may differ from .NET's UTF-8 (not tested).
/// * A non-ASCII proxy host ending in `-` makes .NET's `Uri.IdnHost` throw
///   at request time; here the value is ignored (no proxy).
pub(crate) mod proxy {
    /// A parsed `http://` proxy URI, as the parts `SocketsHttpHandler` uses:
    /// `IdnHost`, `Port`, `UserInfo`, and `ToString()` for messages.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProxyUri {
        /// `Uri.Host`: lowercase DNS name (Unicode), dotted IPv4, or `[IPv6]`.
        pub host: String,
        /// `Uri.IdnHost`: punycode DNS name, IPv4, or IPv6 without brackets
        /// (with an escaped `%25zone`).
        pub idn_host: String,
        pub port: u16,
        /// `Uri.UserInfo` (escaped form), empty when absent.
        pub user_info: String,
        /// Path, query and fragment as parsed (for `ToString`).
        pub path: String,
    }

    impl ProxyUri {
        /// `Uri.ToString()`: `http://[userinfo@]host[:port]path`, the port
        /// only when it is not 80, non-ASCII escapes shown as characters.
        pub fn display(&self) -> String {
            // User info is shown unescaped only when it holds IRI (non-ASCII)
            // escapes; otherwise as it is.
            let ui = if self.user_info.is_empty() {
                String::new()
            } else if unescape_data_string(&self.user_info).is_ascii() {
                format!("{}@", self.user_info)
            } else {
                format!("{}@", safe_unescaped(&self.user_info, Part::UserInfo))
            };
            let port = if self.port == 80 { String::new() } else { format!(":{}", self.port) };
            let (rest, fragment) = match self.path.split_once('#') {
                Some((r, f)) => (r, Some(f)),
                None => (self.path.as_str(), None),
            };
            let (path, query) = match rest.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (rest, None),
            };
            let mut out = format!("http://{ui}{}{port}{}", self.host, safe_unescaped(path, Part::Path));
            if let Some(q) = query {
                out.push('?');
                out.push_str(&safe_unescaped(q, Part::Query));
            }
            if let Some(f) = fragment {
                out.push('#');
                out.push_str(&safe_unescaped(f, Part::Fragment));
            }
            out
        }

        /// `Uri.Equals`: user info is not compared.
        pub fn same_endpoint(&self, other: &ProxyUri) -> bool {
            self.idn_host == other.idn_host && self.port == other.port && self.path == other.path
        }

        /// The `host:port` form WinHTTP takes for `WINHTTP_OPTION_PROXY`.
        pub fn winhttp_name(&self) -> String {
            let host = if self.host.starts_with('[') { format!("[{}]", self.idn_host.split('%').next().unwrap_or("")) } else { self.idn_host.clone() };
            format!("{host}:{}", self.port)
        }
    }

    /// The `HostNameType` of a request host.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum HostKind {
        Dns,
        IPv4,
        IPv6,
    }

    /// A request URL as `Uri` sees it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Target {
        pub secure: bool,
        /// `Uri.Host` (`[...]` for IPv6).
        pub host: String,
        /// `Uri.IdnHost`.
        pub idn_host: String,
        pub port: u16,
        pub kind: HostKind,
        /// `Uri.IsLoopback`.
        pub loopback: bool,
        /// `PathAndQuery`.
        pub path: String,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Part {
        UserInfo,
        Path,
        Query,
        Fragment,
    }

    /// One component as `Uri.ToString()` (`UriFormat.SafeUnescaped`) shows
    /// it: escapes of unreserved ASCII and of non-ASCII UTF-8 are decoded,
    /// reserved escapes kept, a stray `%` becomes `%25`; in the path `\` is
    /// `/`; in the fragment a further `#` is `%23`.
    fn safe_unescaped(s: &str, part: Part) -> String {
        const RESERVED: &str = ":/?#[]@!$&'()*+,;=%";
        let b = s.as_bytes();
        let hex = |i: usize| -> Option<u8> { s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()).filter(|_| b.get(i) == Some(&b'%')) };
        // A fragment is re-escaped ('#' as %23) only when it needed escaping.
        let stray_percent = (0..b.len()).any(|i| b[i] == b'%' && hex(i).is_none());
        let mut out = String::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' {
                match hex(i) {
                    Some(v) if v < 0x80 => {
                        let c = v as char;
                        if RESERVED.contains(c) || v < 0x20 || v == 0x7F {
                            out.push_str(&s[i..i + 3]);
                        } else {
                            out.push(c);
                        }
                        i += 3;
                    }
                    Some(_) => {
                        let mut j = i;
                        let mut bytes = Vec::new();
                        while let Some(v) = hex(j).filter(|v| *v >= 0x80) {
                            bytes.push(v);
                            j += 3;
                        }
                        match String::from_utf8(bytes) {
                            Ok(t) => out.push_str(&t),
                            Err(_) => out.push_str(&s[i..j]),
                        }
                        i = j;
                    }
                    None => {
                        out.push_str("%25");
                        i += 1;
                    }
                }
                continue;
            }
            let c = s[i..].chars().next().unwrap_or('\0');
            match c {
                '\\' if part == Part::Path => out.push('/'),
                '#' if part == Part::Fragment && stray_percent => out.push_str("%23"),
                _ => out.push(c),
            }
            i += c.len_utf8();
        }
        out
    }

    /// Characters .NET's `Uri` accepts in a DNS host label.
    fn dns_char(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '-' || c == '_' || (!c.is_ascii() && c.is_alphanumeric())
    }

    /// Dotted IPv4 in canonical form, as `IPv4AddressHelper` accepts it
    /// (1 to 4 parts, decimal, `0x` hex or `0` octal).
    fn ipv4(host: &str) -> Option<String> {
        let parts: Vec<&str> = host.split('.').collect();
        if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
            return None;
        }
        let mut nums = Vec::new();
        for p in &parts {
            let v = if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).ok()?
            } else if p.len() > 1 && p.starts_with('0') {
                u64::from_str_radix(&p[1..], 8).ok()?
            } else {
                p.parse::<u64>().ok()?
            };
            nums.push(v);
        }
        let last = *nums.last()?;
        let head = &nums[..nums.len() - 1];
        if head.iter().any(|&n| n > 255) {
            return None;
        }
        let rest_bits = 8 * (4 - head.len() as u32);
        if rest_bits < 64 && last >= (1u64 << rest_bits) {
            return None;
        }
        let mut v: u32 = 0;
        for (i, n) in head.iter().enumerate() {
            v |= (*n as u32) << (24 - 8 * i as u32);
        }
        v |= last as u32;
        let o = v.to_be_bytes();
        Some(format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]))
    }

    /// RFC 3492 punycode of one label (lowercase input).
    fn punycode(label: &str) -> Option<String> {
        let (base, tmin, tmax, skew, damp) = (36u32, 1u32, 26u32, 38u32, 700u32);
        let input: Vec<u32> = label.chars().map(|c| c as u32).collect();
        let mut out: String = label.chars().filter(char::is_ascii).collect();
        let basic = out.len() as u32;
        let mut h = basic;
        if basic > 0 {
            out.push('-');
        }
        let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
        let digit = |d: u32| -> char { if d < 26 { (b'a' + d as u8) as char } else { (b'0' + (d - 26) as u8) as char } };
        while (h as usize) < input.len() {
            let m = *input.iter().filter(|&&c| c >= n).min()?;
            delta = delta.checked_add((m - n).checked_mul(h + 1)?)?;
            n = m;
            for &c in &input {
                if c < n {
                    delta = delta.checked_add(1)?;
                }
                if c == n {
                    let mut q = delta;
                    let mut k = base;
                    loop {
                        let t = if k <= bias { tmin } else if k >= bias + tmax { tmax } else { k - bias };
                        if q < t {
                            break;
                        }
                        out.push(digit(t + (q - t) % (base - t)));
                        q = (q - t) / (base - t);
                        k += base;
                    }
                    out.push(digit(q));
                    // adapt
                    let mut d = if h == basic { delta / damp } else { delta / 2 };
                    d += d / (h + 1);
                    let mut k = 0;
                    while d > ((base - tmin) * tmax) / 2 {
                        d /= base - tmin;
                        k += base;
                    }
                    bias = k + (base - tmin + 1) * d / (d + skew);
                    delta = 0;
                    h += 1;
                }
            }
            delta += 1;
            n += 1;
        }
        Some(format!("xn--{out}"))
    }

    /// Canonical `Host`, `IdnHost`, kind and `IsLoopback`, or `None` when
    /// `Uri` would reject the host.
    fn canonical_host(host: &str) -> Option<(String, String, HostKind, bool)> {
        if let Some(inner) = host.strip_prefix('[') {
            let inner = inner.strip_suffix(']')?;
            let (addr, zone) = match inner.split_once('%') {
                Some((a, z)) => (a, Some(z)),
                None => (inner, None),
            };
            let a: std::net::Ipv6Addr = addr.parse().ok()?;
            let idn = match zone {
                Some(z) => format!("{a}%{}", z),
                None => a.to_string(),
            };
            return Some((format!("[{a}]"), idn, HostKind::IPv6, a.is_loopback()));
        }
        if host.is_empty() {
            return None;
        }
        if host.bytes().next()?.is_ascii_digit() {
            if let Some(v4) = ipv4(host) {
                let loopback = v4.starts_with("127.");
                return Some((v4.clone(), v4, HostKind::IPv4, loopback));
            }
        }
        if host == "loopback" {
            return Some(("localhost".into(), "localhost".into(), HostKind::Dns, true));
        }
        // Labels: no empty label except a single trailing dot.
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        if trimmed.is_empty() || trimmed.split('.').any(|l| l.is_empty() || !l.chars().all(dns_char)) {
            return None;
        }
        let lower = host.to_lowercase();
        // A label that starts with '-' or '_' makes Uri keep the Unicode
        // host; a non-ASCII label that ends with '-' is rejected.
        let idna_ok = !lower.split('.').any(|l| l.starts_with(['-', '_']));
        if !lower.is_ascii() && idna_ok && lower.split('.').any(|l| !l.is_ascii() && l.ends_with('-')) {
            return None;
        }
        let idn = if lower.is_ascii() || !idna_ok {
            lower.clone()
        } else {
            lower
                .split('.')
                .map(|l| if l.is_ascii() { Some(l.to_string()) } else { punycode(l) })
                .collect::<Option<Vec<_>>>()?
                .join(".")
        };
        Some((lower, idn, HostKind::Dns, host == "localhost"))
    }

    /// `new Uri(s)` for an `http://` or `https://` string, reduced to the
    /// parts used here. `None` where the constructor throws.
    fn parse_uri(s: &str) -> Option<(bool, String, String, u16, HostKind, bool, String, String)> {
        let lower = s.get(..8).map(str::to_ascii_lowercase).unwrap_or_else(|| s.to_ascii_lowercase());
        let (secure, rest) = if lower.starts_with("https://") {
            (true, &s[8..])
        } else if lower.starts_with("http://") {
            (false, &s[7..])
        } else {
            return None;
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let (user_info, hostport) = match authority.rfind('@') {
            // "[v6]text@" has no host after '@': the bracketed host stands.
            Some(i) if i + 1 == authority.len() && authority.starts_with('[') => ("", authority),
            Some(i) => (&authority[..i], &authority[i + 1..]),
            None => ("", authority),
        };
        if user_info.contains(['@', ' ', '\\']) {
            return None;
        }
        let mut tail = tail.to_string();
        let (host, port) = if hostport.starts_with('[') {
            let close = hostport.find(']')?;
            let after = &hostport[close + 1..];
            let port = if let Some(p) = after.strip_prefix(':') {
                Some(p)
            } else {
                if !after.is_empty() {
                    tail = format!("/{after}{tail}");
                }
                None
            };
            (&hostport[..=close], port)
        } else {
            match hostport.find(':') {
                Some(i) => (&hostport[..i], Some(&hostport[i + 1..])),
                None => (hostport, None),
            }
        };
        let port = match port {
            None | Some("") => {
                if secure {
                    443
                } else {
                    80
                }
            }
            Some(p) => {
                if !p.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                let v: u64 = p.trim_start_matches('0').parse().unwrap_or(0);
                if p.len() > 10 || v > 65535 {
                    return None;
                }
                v as u16
            }
        };
        let (host, idn, kind, loopback) = canonical_host(host)?;
        let path = if tail.starts_with('/') { tail } else { format!("/{tail}") };
        Some((secure, host, idn, port, kind, loopback, user_info.to_string(), path))
    }

    /// The request target of a `Download` URL (or a redirect).
    pub fn target(url: &str) -> Option<Target> {
        let (secure, host, idn_host, port, kind, loopback, _, path) = parse_uri(url)?;
        // PathAndQuery: no fragment; '\' in the path is '/'; non-ASCII and
        // characters not allowed in a URI are %-escaped (UTF-8).
        let raw = path.split('#').next().unwrap_or("/");
        let (p, q) = match raw.split_once('?') {
            Some((p, q)) => (p.replace('\\', "/"), Some(q)),
            None => (raw.replace('\\', "/"), None),
        };
        let esc = |t: &str| -> String {
            let mut o = String::new();
            for c in t.chars() {
                if !c.is_ascii() || " \"<>`{}|^".contains(c) {
                    let mut buf = [0u8; 4];
                    for byte in c.encode_utf8(&mut buf).bytes() {
                        o.push_str(&format!("%{byte:02X}"));
                    }
                } else {
                    o.push(c);
                }
            }
            o
        };
        let path = match q {
            Some(q) => format!("{}?{}", esc(&p), esc(q)),
            None => esc(&p),
        };
        Some(Target { secure, host, idn_host, port, kind, loopback, path })
    }

    /// `Uri.TryCreate(s, UriKind.Absolute)` for `http://` proxy strings.
    pub fn parse_http_uri(s: &str) -> Option<ProxyUri> {
        let (secure, host, idn_host, port, _, _, user_info, path) = parse_uri(s)?;
        if secure {
            return None;
        }
        Some(ProxyUri { host, idn_host, port, user_info, path })
    }

    /// `Uri.EscapeDataString`: everything but RFC 3986 unreserved characters,
    /// as `%XX` of the UTF-8 bytes.
    pub fn escape_data_string(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    /// `Uri.UnescapeDataString`: `%XX` runs that decode to valid UTF-8 are
    /// replaced; anything else is kept as it is.
    pub fn unescape_data_string(s: &str) -> String {
        let b = s.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(b.len());
        let mut i = 0;
        let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                    // Collect one UTF-8 sequence of escapes.
                    let first = h * 16 + l;
                    let need = match first {
                        0x00..=0x7F => 1,
                        0xC2..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        0xF0..=0xF4 => 4,
                        _ => 0,
                    };
                    let mut seq = vec![first];
                    let mut j = i + 3;
                    while need > 0 && seq.len() < need && b.get(j) == Some(&b'%') {
                        match (b.get(j + 1).and_then(|&c| hex(c)), b.get(j + 2).and_then(|&c| hex(c))) {
                            (Some(h), Some(l)) => {
                                seq.push(h * 16 + l);
                                j += 3;
                            }
                            _ => break,
                        }
                    }
                    if need > 0 && seq.len() == need && std::str::from_utf8(&seq).is_ok() {
                        out.extend_from_slice(&seq);
                        i = j;
                        continue;
                    }
                }
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// `HttpEnvironmentProxy.GetUriFromString` (.NET 6): only an `http://`
    /// prefix is stripped; `user[:password]@` before the last `@`; the port
    /// after the last `:` (outside `[...]`), trailing non-digits dropped;
    /// then `new UriBuilder("http", host, port)` with the escaped user and
    /// password. Any other scheme ends up inside the host and is rejected.
    pub fn env_uri(value: Option<&str>) -> Option<ProxyUri> {
        let mut value = value.filter(|v| !v.is_empty())?.to_string();
        if value.len() >= 7 && value.is_char_boundary(7) && value[..7].eq_ignore_ascii_case("http://") {
            value = value[7..].to_string();
        }
        let mut user: Option<String> = None;
        let mut password: Option<String> = None;
        if let Some(sep) = value.rfind('@') {
            let auth = unescape_data_string(&value[..sep]);
            value = value[sep + 1..].to_string();
            match auth.find(':') {
                None => user = Some(auth),
                Some(i) => {
                    user = Some(auth[..i].to_string());
                    password = Some(auth[i + 1..].to_string());
                }
            }
        }
        let ipv6_end = value.find(']');
        let sep = value.rfind(':');
        let (host, port) = match sep {
            Some(s) if !ipv6_end.is_some_and(|e| s < e) => {
                let digits: String = value[s + 1..].chars().take_while(char::is_ascii_digit).collect();
                let next = value[s + 1 + digits.len()..].chars().next();
                if next.is_some_and(|c| c.is_numeric()) {
                    return None;
                }
                let port: u16 = digits.parse().ok()?;
                (value[..s].to_string(), port)
            }
            _ => (value.clone(), 80),
        };
        // UriBuilder.Host wraps a value that contains ':' in brackets.
        let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host };
        let user = user.map(|u| escape_data_string(&u)).unwrap_or_default();
        let password = password.map(|p| escape_data_string(&p)).unwrap_or_default();
        // UriBuilder.Uri: "The username:password construct is badly formed."
        if user.is_empty() && !password.is_empty() {
            return None;
        }
        let ui = if user.is_empty() && password.is_empty() {
            String::new()
        } else if password.is_empty() {
            format!("{user}@")
        } else {
            format!("{user}:{password}@")
        };
        parse_http_uri(&format!("http://{ui}{host}:{port}/"))
    }

    /// A proxy credential (`NetworkCredential`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Credential {
        pub user: String,
        pub password: String,
        pub domain: Option<String>,
    }

    impl Credential {
        /// The user name as Basic and WinHTTP take it: `domain\user` when a
        /// domain is set.
        pub fn qualified_user(&self) -> String {
            match self.domain.as_deref().filter(|d| !d.is_empty()) {
                Some(d) => format!("{d}\\{}", self.user),
                None => self.user.clone(),
            }
        }
    }

    /// `HttpEnvironmentProxyCredentials.GetCredentialsFromString(UserInfo)`.
    pub fn credential_from_user_info(user_info: &str) -> Option<Credential> {
        if user_info.trim().is_empty() {
            return None;
        }
        let mut value = unescape_data_string(user_info);
        let mut password = String::new();
        if let Some(i) = value.find(':') {
            password = value[i + 1..].to_string();
            value.truncate(i);
        }
        let mut domain = None;
        if let Some(i) = value.find('\\') {
            domain = Some(value[..i].to_string());
            value = value[i + 1..].to_string();
        }
        Some(Credential { user: value, password, domain })
    }

    /// `HttpEnvironmentProxy`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct EnvProxy {
        pub http: Option<ProxyUri>,
        pub https: Option<ProxyUri>,
        pub bypass: Option<Vec<String>>,
    }

    impl EnvProxy {
        /// `HttpEnvironmentProxy.TryCreate` with `get` as
        /// `Environment.GetEnvironmentVariable` (an empty value is `Some("")`).
        pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Option<EnvProxy> {
            let mut http = if get("GATEWAY_INTERFACE").is_none() { env_uri(get("HTTP_PROXY").as_deref()) } else { None };
            let mut https = env_uri(get("HTTPS_PROXY").as_deref());
            if http.is_none() || https.is_none() {
                let all = env_uri(get("ALL_PROXY").as_deref());
                if http.is_none() {
                    http = all.clone();
                }
                if https.is_none() {
                    https = all;
                }
            }
            if http.is_none() && https.is_none() {
                return None;
            }
            let bypass = get("NO_PROXY").map(|v| {
                v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>()
            });
            Some(EnvProxy { http, https, bypass })
        }

        /// `IsBypassed` then `GetProxy`: the proxy for `target`, or `None`.
        pub fn proxy_for(&self, target: &Target) -> Option<ProxyUri> {
            let proxy = if target.secure { self.https.clone() } else { self.http.clone() }?;
            if self.bypass.as_deref().is_some_and(|b| no_proxy_match(b, &target.host)) {
                return None;
            }
            Some(proxy)
        }

        /// `HttpEnvironmentProxyCredentials.GetCredential(proxyUri)`: the
        /// HTTP proxy's credential when the proxy equals it (user info not
        /// compared), else the HTTPS proxy's.
        pub fn credential_for(&self, proxy: &ProxyUri) -> Option<Credential> {
            let http = self.http.as_ref().and_then(|p| credential_from_user_info(&p.user_info));
            let https = self.https.as_ref().and_then(|p| credential_from_user_info(&p.user_info));
            if http.is_none() && https.is_none() {
                return None;
            }
            if self.http.as_ref().is_some_and(|p| p.same_endpoint(proxy)) {
                return http;
            }
            if self.https.as_ref().is_some_and(|p| p.same_endpoint(proxy)) {
                return https;
            }
            None
        }
    }

    /// `string.Equals(a, b, OrdinalIgnoreCase)` (simple upper-case mapping).
    fn eq_ordinal_ci(a: &str, b: &str) -> bool {
        let up = |c: char| {
            let mut u = c.to_uppercase();
            match (u.next(), u.next()) {
                (Some(x), None) => x,
                _ => c,
            }
        };
        a.chars().count() == b.chars().count() && a.chars().zip(b.chars()).all(|(x, y)| x == y || up(x) == up(y))
    }

    /// `HttpEnvironmentProxy.IsMatchInBypassList` for one host.
    pub fn no_proxy_match(bypass: &[String], host: &str) -> bool {
        bypass.iter().any(|s| {
            if let Some(rest) = s.strip_prefix('.') {
                if rest.chars().count() == host.chars().count() && eq_ordinal_ci(rest, host) {
                    return true;
                }
                let (hn, sn) = (host.chars().count(), s.chars().count());
                hn >= sn && eq_ordinal_ci(&host.chars().skip(hn - sn).collect::<String>(), s)
            } else {
                eq_ordinal_ci(s, host)
            }
        })
    }

    /// `SimpleRegex.IsMatchWithStarWildcard`.
    pub fn star_match(input: &str, pattern: &str) -> bool {
        let input: Vec<char> = input.chars().collect();
        let pattern: Vec<char> = pattern.chars().collect();
        let up = |c: char| {
            let mut u = c.to_uppercase();
            match (u.next(), u.next()) {
                (Some(x), None) => x,
                _ => c,
            }
        };
        let (mut ip, mut ips): (usize, Option<usize>) = (0, None);
        let (mut pp, mut pps): (usize, Option<usize>) = (0, None);
        while ip < input.len() {
            if pp < pattern.len() && pattern[pp] == '*' {
                ips = Some(ip);
                pp += 1;
                pps = Some(pp);
            } else if pp < pattern.len() && (pattern[pp] == input[ip] || up(pattern[pp]) == up(input[ip])) {
                ip += 1;
                pp += 1;
            } else if let (Some(saved_i), Some(saved_p)) = (ips, pps) {
                ip = saved_i + 1;
                ips = Some(ip);
                pp = saved_p;
            } else {
                return false;
            }
        }
        while pp < pattern.len() && pattern[pp] == '*' {
            pp += 1;
        }
        pp == pattern.len()
    }

    /// The bypass list parser of the `HttpWindowsProxy` constructor: the
    /// entries, and whether `<local>` was present.
    pub fn parse_bypass_list(list: &str) -> (Option<Vec<String>>, bool) {
        if list.trim().is_empty() {
            return (None, false);
        }
        let s: Vec<char> = list.chars().collect();
        let starts_ci = |at: usize, lit: &str| -> bool {
            let l: Vec<char> = lit.chars().collect();
            at + l.len() <= s.len() && s[at..at + l.len()].iter().zip(&l).all(|(a, b)| a.eq_ignore_ascii_case(b))
        };
        let mut out = Vec::new();
        let mut local = false;
        let mut idx = 0;
        while idx < s.len() {
            while idx < s.len() && s[idx] == ' ' {
                idx += 1;
            }
            if starts_ci(idx, "http://") {
                idx += 7;
            } else if starts_ci(idx, "https://") {
                idx += 8;
            }
            if idx < s.len() && s[idx] == '[' {
                idx += 1;
            }
            let start = idx;
            while idx < s.len() && s[idx] != ' ' && s[idx] != ';' && s[idx] != ']' {
                idx += 1;
            }
            let tmp = if idx == start {
                None
            } else if starts_ci(start, "<local>") {
                local = true;
                None
            } else {
                Some(s[start..idx].iter().collect::<String>())
            };
            if idx < s.len() && s[idx] != ';' {
                while idx < s.len() && s[idx] != ';' {
                    idx += 1;
                }
            }
            if idx < s.len() && s[idx] == ';' {
                idx += 1;
            }
            if let Some(t) = tmp {
                out.push(t);
            }
        }
        ((!out.is_empty()).then_some(out), local)
    }

    const DELIMITERS: [char; 5] = [';', ' ', '\n', '\r', '\t'];

    /// `MultiProxy.TryParseProxyConfigPart`: the next proxy for the wanted
    /// kind, and the characters consumed.
    pub fn parse_proxy_config_part(s: &[char], secure: bool) -> (Option<ProxyUri>, usize) {
        const SECURE: u8 = 1;
        const INSECURE: u8 = 2;
        let wanted = if secure { SECURE } else { INSECURE };
        let original = s.len();
        let mut p = s;
        let starts = |p: &[char], lit: &str| p.len() >= lit.len() && p.iter().zip(lit.chars()).all(|(a, b)| *a == b);
        loop {
            let skip = p.iter().take_while(|c| DELIMITERS.contains(c)).count();
            if skip == p.len() {
                break;
            }
            p = &p[skip..];
            let mut kind = SECURE | INSECURE;
            if starts(p, "http=") {
                kind = INSECURE;
                p = &p[5..];
            } else if starts(p, "https=") {
                kind = SECURE;
                p = &p[6..];
            }
            if starts(p, "http://") {
                kind = INSECURE;
                p = &p[7..];
            } else if starts(p, "https://") {
                kind = SECURE;
                p = &p[8..];
            }
            let iter = p.iter().position(|c| DELIMITERS.contains(c)).unwrap_or(p.len());
            if kind & wanted != 0 {
                let token: String = p[..iter].iter().collect();
                if let Some(uri) = parse_http_uri(&format!("http://{token}")) {
                    return (Some(uri), original - p.len() + iter);
                }
            }
            p = &p[iter..];
        }
        (None, original)
    }

    /// `MultiProxy.Parse`: every proxy of the wanted kind, in order.
    pub fn multi_parse(config: &str, secure: bool) -> Vec<ProxyUri> {
        let chars: Vec<char> = config.chars().collect();
        let mut at = 0;
        let mut out = Vec::new();
        while let (Some(u), n) = parse_proxy_config_part(&chars[at..], secure) {
            out.push(u);
            at += n;
        }
        out
    }

    /// The IE proxy settings (`WinInetProxyHelper`).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct IeConfig {
        pub auto_detect: bool,
        pub auto_config_url: Option<String>,
        pub proxy: Option<String>,
        pub proxy_bypass: Option<String>,
    }

    impl IeConfig {
        pub fn auto_settings_used(&self) -> bool {
            self.auto_detect || self.auto_config_url.as_deref().is_some_and(|u| !u.is_empty())
        }
        pub fn manual_settings_used(&self) -> bool {
            self.proxy.as_deref().is_some_and(|p| !p.is_empty())
        }
    }

    /// What `HttpWindowsProxy.GetMultiProxy` does for one request, given the
    /// result of the auto-proxy step (`auto`: `None` when that step did not
    /// run; `Some(None)` when `GetProxyForUrl` returned false;
    /// `Some(Some((proxy, bypass)))` for its `WINHTTP_PROXY_INFO`).
    pub enum Choice {
        /// No proxy (`MultiProxy.Empty`).
        Direct,
        /// A list to try in order (`MultiProxy` from the manual settings, or
        /// a lazy one from an auto-proxy result).
        List(Vec<ProxyUri>),
    }

    /// The local unicast addresses, for `<local>` (`_localIp`).
    pub type LocalIps = Vec<(std::net::IpAddr, u32)>;

    /// `HttpWindowsProxy.GetMultiProxy` after the auto-proxy step.
    pub fn windows_choice(
        cfg: &IeConfig,
        auto: Option<Option<(Option<String>, Option<String>)>>,
        target: &Target,
        local_ips: &dyn Fn() -> LocalIps,
    ) -> Choice {
        match auto {
            Some(None) => return Choice::Direct,
            Some(Some((proxy, None))) => {
                return match proxy {
                    Some(p) if !p.is_empty() => Choice::List(multi_parse(&p, target.secure)),
                    _ => Choice::Direct,
                };
            }
            Some(Some((_, Some(_)))) | None => {}
        }
        if !cfg.manual_settings_used() {
            return Choice::Direct;
        }
        let (bypass, local) = parse_bypass_list(cfg.proxy_bypass.as_deref().unwrap_or(""));
        if local {
            if target.loopback {
                return Choice::Direct;
            }
            if matches!(target.kind, HostKind::IPv4 | HostKind::IPv6) {
                if let Ok(ip) = target.idn_host.parse::<std::net::IpAddr>() {
                    if local_ips().iter().any(|(a, scope)| *a == ip && (ip.is_ipv4() || *scope == 0)) {
                        return Choice::Direct;
                    }
                }
            }
            if target.kind != HostKind::IPv6 && !target.idn_host.contains('.') {
                return Choice::Direct;
            }
        }
        if let Some(b) = &bypass {
            if b.iter().any(|e| star_match(&target.idn_host, e)) {
                return Choice::Direct;
            }
        }
        Choice::List(multi_parse(cfg.proxy.as_deref().unwrap_or(""), target.secure))
    }
}
