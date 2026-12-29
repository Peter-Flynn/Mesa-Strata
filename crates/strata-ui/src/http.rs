// SPDX-License-Identifier: CC0-1.0

//! Zero-dependency loopback-only HTTP/1.1 server for the MesaStrata dashboard.
//!
//! Security invariants:
//! - Binds strictly to `127.0.0.1:0` (OS ephemeral port).
//! - Rejects any request whose `Host` header does not exactly match `127.0.0.1:<port>` (`403`).
//! - Exchanges single-use 60s launch tokens at `GET /auth?token=...` for a port-qualified,
//!   path-scoped `strata_session_<port>` `HttpOnly; SameSite=Strict; Path=/s/<path_scope>/` cookie
//!   and redirects (`303`) to `/s/<path_scope>/`; unauthenticated requests fail with `401` and
//!   authenticated routes are gated strictly under `/s/<path_scope>/`.
//! - Every `POST /s/<path_scope>/api/*` mutation requires valid `X-Strata-Csrf`, `Origin` (if
//!   present), and `Sec-Fetch-Site` (if present) headers (`403`).
//! - Caps concurrent connections at `MAX_HTTP_CONNS = 8`, headers at 8 KiB, bodies at 16 KiB,
//!   socket I/O timeouts at 5s, and emits strict CSP/anti-framing/no-store headers on every reply.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use strata_proto::local::ConnSemaphore;
use strata_proto::msg::SnapshotInfo;
use zeroize::Zeroizing;

use crate::auth::{AuthManager, session_cookie_name, validate_host};
use crate::backend::{ActionOutcome, DashboardSnapshot, SnapshotOutcome, UiBackend};
use crate::state::{TrayHealth, compute_health, validate_source_name, validate_target_dir};

pub const MAX_HTTP_CONNS: usize = 8;
pub const MAX_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const OVERLOAD_WRITE_TIMEOUT: Duration = Duration::from_millis(100);
const SHUTDOWN_WAKE_TIMEOUT: Duration = Duration::from_millis(200);

const CSP_HEADER: &str = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const ASSET_INDEX_HTML: &[u8] = include_bytes!("../assets/index.html");
const ASSET_APP_CSS: &[u8] = include_bytes!("../assets/app.css");
const ASSET_APP_JS: &[u8] = include_bytes!("../assets/app.js");

pub struct LoopbackServer {
    port: u16,
    auth: Arc<AuthManager>,
    stopped: Arc<AtomicBool>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl LoopbackServer {
    pub fn start(backend: Arc<dyn UiBackend>, auth: Arc<AuthManager>) -> anyhow::Result<Self> {
        Self::start_with_io_timeout(backend, auth, IO_TIMEOUT)
    }

    fn start_with_io_timeout(
        backend: Arc<dyn UiBackend>,
        auth: Arc<AuthManager>,
        io_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let listener =
            TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).context("binding loopback HTTP listener")?;
        let port = listener.local_addr().context("querying bound loopback port")?.port();
        let stopped = Arc::new(AtomicBool::new(false));
        let conns = ConnSemaphore::new(MAX_HTTP_CONNS);

        let stopped_bg = Arc::clone(&stopped);
        let auth_bg = Arc::clone(&auth);
        let handle = thread::Builder::new()
            .name("strata-ui-http".to_string())
            .spawn(move || {
                accept_loop(listener, port, io_timeout, backend, auth_bg, stopped_bg, conns);
            })
            .context("spawning loopback HTTP accept thread")?;

        Ok(Self { port, auth, stopped, accept_thread: Mutex::new(Some(handle)) })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn launch_url(&self) -> anyhow::Result<Zeroizing<String>> {
        let token = self.auth.mint_launch_token()?;
        Ok(Zeroizing::new(format!("http://127.0.0.1:{}/auth?token={}", self.port, token.as_str())))
    }

    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let mut woken = false;
        for attempt in 0..2 {
            if TcpStream::connect_timeout(&addr, SHUTDOWN_WAKE_TIMEOUT).is_ok() {
                woken = true;
                break;
            }
            if attempt == 0 {
                thread::sleep(Duration::from_millis(25));
            }
        }
        if let Some(handle) = self.accept_thread.lock().unwrap_or_else(|p| p.into_inner()).take() {
            if woken {
                let _ = handle.join();
            } else {
                // Avoid blocking `WM_CLOSE` past the installer's 5s shutdown window if loopback wake failed.
                log::warn!("loopback HTTP shutdown wake connect failed; detaching accept thread");
            }
        }
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn accept_loop(
    listener: TcpListener,
    port: u16,
    io_timeout: Duration,
    backend: Arc<dyn UiBackend>,
    auth: Arc<AuthManager>,
    stopped: Arc<AtomicBool>,
    conns: Arc<ConnSemaphore>,
) {
    for incoming in listener.incoming() {
        if stopped.load(Ordering::Acquire) {
            break;
        }
        let mut stream = match incoming {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                if !stopped.load(Ordering::Acquire) {
                    log::warn!("loopback HTTP accept error: {e}");
                }
                break;
            }
        };
        if stopped.load(Ordering::Acquire) {
            break;
        }

        let Some(permit) = conns.try_acquire() else {
            let _ = stream.set_write_timeout(Some(OVERLOAD_WRITE_TIMEOUT));
            let _ = write_response(
                &mut stream,
                &HttpResponse::error(503, "Service Unavailable", "too many concurrent requests"),
            );
            continue;
        };

        let backend = Arc::clone(&backend);
        let auth = Arc::clone(&auth);
        if let Err(e) = thread::Builder::new().name("strata-ui-conn".to_string()).spawn(move || {
            let _permit = permit;
            handle_connection(stream, port, io_timeout, &backend, &auth);
        }) {
            log::warn!("failed to spawn HTTP connection worker: {e}");
        }
    }
}

struct HttpRequest<'a> {
    method: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    cookies: Vec<&'a str>,
    origin: Option<&'a str>,
    sec_fetch_site: Option<&'a str>,
    csrf: Option<&'a str>,
    body: Vec<u8>,
}

enum ResponseBody {
    Static(&'static [u8]),
    Owned(Zeroizing<Vec<u8>>),
}

impl ResponseBody {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Static(b) => b,
            Self::Owned(b) => b.as_slice(),
        }
    }
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    extra_headers: Vec<(&'static str, Zeroizing<String>)>,
    body: ResponseBody,
}

impl HttpResponse {
    fn static_bytes(status: u16, reason: &'static str, content_type: &'static str, body: &'static [u8]) -> Self {
        Self { status, reason, content_type, extra_headers: Vec::new(), body: ResponseBody::Static(body) }
    }

    fn json_owned(status: u16, reason: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body: ResponseBody::Owned(Zeroizing::new(body)),
        }
    }

    fn json_value<T: Serialize>(status: u16, reason: &'static str, val: &T) -> Self {
        match serde_json::to_vec(val) {
            Ok(bytes) => Self::json_owned(status, reason, bytes),
            Err(_) => Self::static_bytes(
                500,
                "Internal Server Error",
                "application/json; charset=utf-8",
                br#"{"error":"serialization failed"}"#,
            ),
        }
    }

    fn error(status: u16, reason: &'static str, message: &str) -> Self {
        Self::json_value(status, reason, &ErrorResponse { error: message })
    }

    fn with_header(mut self, name: &'static str, value: Zeroizing<String>) -> Self {
        self.extra_headers.push((name, value));
        self
    }
}

enum ParseError {
    Empty,
    BadRequest(&'static str),
    RequestTimeout,
    HeadersTooLarge,
    PayloadTooLarge,
    HostForbidden,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|idx| idx + 4)
}

fn remaining_read_timeout(deadline: Instant) -> Result<Duration, ParseError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(ParseError::RequestTimeout);
    }
    Ok(deadline.saturating_duration_since(now).max(Duration::from_millis(1)))
}

fn read_and_parse_request<'a>(
    stream: &mut TcpStream,
    raw: &'a mut [u8; MAX_HEADER_BYTES],
    port: u16,
    io_timeout: Duration,
) -> Result<HttpRequest<'a>, ParseError> {
    let deadline = Instant::now() + io_timeout;
    let mut len = 0usize;
    let mut scan_from = 0usize;
    let header_end = loop {
        if let Some(rel) = find_header_end(&raw[scan_from..len]) {
            break scan_from + rel;
        }
        scan_from = len.saturating_sub(3);
        if len >= MAX_HEADER_BYTES {
            return Err(ParseError::HeadersTooLarge);
        }
        let rem = remaining_read_timeout(deadline)?;
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut raw[len..]) {
            Ok(0) => {
                if len == 0 {
                    return Err(ParseError::Empty);
                }
                return Err(ParseError::BadRequest("truncated request headers"));
            }
            Ok(n) => {
                len += n;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(ParseError::RequestTimeout);
            }
            Err(_) => return Err(ParseError::BadRequest("request read failed")),
        }
    };

    let raw: &'a [u8] = &raw[..len];
    let header_bytes = &raw[..header_end - 4];
    if header_bytes.contains(&0) {
        return Err(ParseError::BadRequest("NUL in headers"));
    }
    let header_str = std::str::from_utf8(header_bytes).map_err(|_| ParseError::BadRequest("non-UTF-8 headers"))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or(ParseError::BadRequest("missing request line"))?;
    if req_line.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err(ParseError::BadRequest("control character in request line"));
    }
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or(ParseError::BadRequest("missing method"))?;
    let target = parts.next().ok_or(ParseError::BadRequest("missing target"))?;
    let version = parts.next().ok_or(ParseError::BadRequest("missing version"))?;
    if parts.next().is_some()
        || method.is_empty()
        || !target.starts_with('/')
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err(ParseError::BadRequest("malformed request line"));
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };

    let mut host: Option<&'a str> = None;
    let mut cookies: Vec<&'a str> = Vec::new();
    let mut origin: Option<&'a str> = None;
    let mut sec_fetch_site: Option<&'a str> = None;
    let mut csrf: Option<&'a str> = None;
    let mut content_length: Option<usize> = None;
    let mut header_count = 0usize;

    for line in lines {
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(ParseError::BadRequest("too many headers"));
        }
        if line.bytes().any(|b| (b < b' ' && b != b'\t') || b == 0x7f) {
            return Err(ParseError::BadRequest("control character in header"));
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(ParseError::BadRequest("malformed header"));
        };
        if name.is_empty() || name.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err(ParseError::BadRequest("invalid header name"));
        }
        let val = raw_val.trim_matches([' ', '\t']);

        if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return Err(ParseError::BadRequest("duplicate Host header"));
            }
            host = Some(val);
        } else if name.eq_ignore_ascii_case("cookie") {
            cookies.push(val);
        } else if name.eq_ignore_ascii_case("origin") {
            if origin.is_some() {
                return Err(ParseError::BadRequest("duplicate Origin header"));
            }
            origin = Some(val);
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            if sec_fetch_site.is_some() {
                return Err(ParseError::BadRequest("duplicate Sec-Fetch-Site header"));
            }
            sec_fetch_site = Some(val);
        } else if name.eq_ignore_ascii_case("x-strata-csrf") {
            if csrf.is_some() {
                return Err(ParseError::BadRequest("duplicate X-Strata-Csrf header"));
            }
            csrf = Some(val);
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(ParseError::BadRequest("duplicate Content-Length header"));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError::BadRequest("invalid Content-Length"));
            }
            let parsed = val.parse::<usize>().map_err(|_| ParseError::BadRequest("invalid Content-Length"))?;
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ParseError::BadRequest("Transfer-Encoding not supported"));
        }
    }

    // Enforce Host pinning before reading any request body (blocks DNS rebinding on all routes).
    if !validate_host(host, port) {
        return Err(ParseError::HostForbidden);
    }

    let want_len = content_length.unwrap_or(0);
    if want_len > MAX_BODY_BYTES {
        return Err(ParseError::PayloadTooLarge);
    }

    let mut body = vec![0u8; want_len];
    let already = &raw[header_end..];
    let mut written = already.len().min(want_len);
    if written > 0 {
        body[..written].copy_from_slice(&already[..written]);
    }
    while written < want_len {
        let rem_timeout = remaining_read_timeout(deadline)?;
        let _ = stream.set_read_timeout(Some(rem_timeout));
        match stream.read(&mut body[written..]) {
            Ok(0) => return Err(ParseError::BadRequest("truncated request body")),
            Ok(n) => written += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(ParseError::RequestTimeout);
            }
            Err(_) => return Err(ParseError::BadRequest("request body read failed")),
        }
    }

    Ok(HttpRequest { method, path, query, cookies, origin, sec_fetch_site, csrf, body })
}

fn percent_decode(s: &str) -> Option<Zeroizing<String>> {
    let bytes = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let b = ((hi << 4) | lo) as u8;
            if b == 0 {
                return None;
            }
            out.push(b);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    match String::from_utf8(std::mem::take(&mut *out)) {
        Ok(decoded) => Some(Zeroizing::new(decoded)),
        Err(e) => {
            let _scrub = Zeroizing::new(e.into_bytes());
            None
        }
    }
}

fn query_param(query: Option<&str>, key: &str) -> Option<Zeroizing<String>> {
    let q = query?;
    for pair in q.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == key {
            return percent_decode(v);
        }
    }
    None
}

fn parse_json_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, HttpResponse> {
    serde_json::from_slice(body).map_err(|_| HttpResponse::error(400, "Bad Request", "invalid JSON body"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StateResponse<'a> {
    csrf_token: &'a str,
    elevated: bool,
    health: TrayHealth,
    dashboard: DashboardSnapshot,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotsResponse<'a> {
    source: &'a str,
    elevation_required: bool,
    snapshots: Vec<SnapshotInfo>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupRequest {
    source: String,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ExportRecoveryRequest {
    target_dir: String,
    #[serde(default = "default_true")]
    include_drivers: bool,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct ActionResponse {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    elevation_required: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    cancelled: bool,
}

#[derive(Serialize)]
struct ErrorResponse<'a> {
    error: &'a str,
}

fn action_to_response(outcome: ActionOutcome) -> HttpResponse {
    match outcome {
        ActionOutcome::Accepted(msg) => HttpResponse::json_value(
            202,
            "Accepted",
            &ActionResponse { status: "accepted", message: Some(msg), ..Default::default() },
        ),
        ActionOutcome::Completed(msg) => HttpResponse::json_value(
            200,
            "OK",
            &ActionResponse { status: "completed", message: Some(msg), ..Default::default() },
        ),
        ActionOutcome::ElevationRequired => HttpResponse::json_value(
            403,
            "Forbidden",
            &ActionResponse {
                status: "elevation_required",
                error: Some("Administrator privileges required".to_string()),
                elevation_required: true,
                ..Default::default()
            },
        ),
        ActionOutcome::Cancelled => HttpResponse::json_value(
            200,
            "OK",
            &ActionResponse {
                status: "cancelled",
                message: Some("Elevation prompt was cancelled".to_string()),
                cancelled: true,
                ..Default::default()
            },
        ),
        ActionOutcome::Failed(err) => HttpResponse::json_value(
            500,
            "Internal Server Error",
            &ActionResponse { status: "failed", error: Some(err), ..Default::default() },
        ),
    }
}

fn dispatch(req: &HttpRequest<'_>, port: u16, backend: &Arc<dyn UiBackend>, auth: &AuthManager) -> HttpResponse {
    if req.path == "/auth" {
        if req.method != "GET" {
            return HttpResponse::error(405, "Method Not Allowed", "method not allowed");
        }
        let Some(token) = query_param(req.query, "token") else {
            return HttpResponse::error(401, "Unauthorized", "missing launch token");
        };
        let Some(session) = auth.exchange_launch_token(&token) else {
            return HttpResponse::error(401, "Unauthorized", "invalid or expired launch token");
        };
        let scope_path = auth.scope_prefix();
        let cookie_name = session_cookie_name(port);
        let cookie = Zeroizing::new(format!(
            "{cookie_name}={}; HttpOnly; SameSite=Strict; Path={}",
            session.as_str(),
            scope_path.as_str(),
        ));
        return HttpResponse::static_bytes(303, "See Other", "text/plain; charset=utf-8", b"")
            .with_header("Location", scope_path)
            .with_header("Set-Cookie", cookie);
    }

    // Validate the port-qualified session cookie before checking the path scope so unauthenticated
    // probes to `/`, `/api/*`, or `/s/<scope>/*` consistently return 401.
    if !auth.validate_session(req.cookies.iter().copied(), port) {
        return HttpResponse::error(401, "Unauthorized", "authentication required");
    }

    let Some(route) = auth.strip_scope(req.path) else {
        return HttpResponse::error(404, "Not Found", "not found");
    };

    match (req.method, route) {
        ("GET", "/") => HttpResponse::static_bytes(200, "OK", "text/html; charset=utf-8", ASSET_INDEX_HTML),
        ("GET", "/app.css") => HttpResponse::static_bytes(200, "OK", "text/css; charset=utf-8", ASSET_APP_CSS),
        ("GET", "/app.js") => {
            HttpResponse::static_bytes(200, "OK", "application/javascript; charset=utf-8", ASSET_APP_JS)
        }
        ("GET", "/favicon.ico") => HttpResponse::static_bytes(204, "No Content", "image/x-icon", b""),
        ("GET", "/api/state") => {
            let dashboard = backend.fetch_dashboard();
            let health = compute_health(&dashboard);
            HttpResponse::json_value(
                200,
                "OK",
                &StateResponse { csrf_token: auth.csrf_token(), elevated: backend.is_elevated(), health, dashboard },
            )
        }
        ("GET", "/api/snapshots") => {
            let Some(source) = query_param(req.query, "source") else {
                return HttpResponse::error(400, "Bad Request", "missing source");
            };
            if !validate_source_name(&source) {
                return HttpResponse::error(400, "Bad Request", "invalid source name");
            }
            match backend.fetch_snapshots(&source) {
                SnapshotOutcome::Ok(snapshots) => HttpResponse::json_value(
                    200,
                    "OK",
                    &SnapshotsResponse { source: &source, elevation_required: false, snapshots },
                ),
                SnapshotOutcome::ElevationRequired => HttpResponse::json_value(
                    200,
                    "OK",
                    &SnapshotsResponse { source: &source, elevation_required: true, snapshots: Vec::new() },
                ),
                SnapshotOutcome::Busy(err) => HttpResponse::error(503, "Service Unavailable", &err),
                SnapshotOutcome::Failed(err) => HttpResponse::error(502, "Bad Gateway", &err),
            }
        }
        ("POST", "/api/backup" | "/api/reload" | "/api/export-recovery" | "/api/open-admin") => {
            if !auth.validate_csrf(req.origin, req.sec_fetch_site, req.csrf, port) {
                return HttpResponse::error(403, "Forbidden", "CSRF validation failed");
            }
            match route {
                "/api/backup" => {
                    let parsed: BackupRequest = match parse_json_body(&req.body) {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    if !validate_source_name(&parsed.source) {
                        return HttpResponse::error(400, "Bad Request", "invalid source name");
                    }
                    action_to_response(backend.trigger_backup(&parsed.source))
                }
                "/api/reload" => action_to_response(backend.reload_config()),
                "/api/export-recovery" => {
                    let parsed: ExportRecoveryRequest = match parse_json_body(&req.body) {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    let target_dir = parsed.target_dir.trim();
                    if !validate_target_dir(target_dir) {
                        return HttpResponse::error(400, "Bad Request", "invalid target directory");
                    }
                    action_to_response(backend.export_recovery(target_dir, parsed.include_drivers))
                }
                "/api/open-admin" => action_to_response(backend.open_admin_dashboard()),
                _ => unreachable!(),
            }
        }
        (
            _,
            "/"
            | "/app.css"
            | "/app.js"
            | "/favicon.ico"
            | "/api/state"
            | "/api/snapshots"
            | "/api/backup"
            | "/api/reload"
            | "/api/export-recovery"
            | "/api/open-admin",
        ) => HttpResponse::error(405, "Method Not Allowed", "method not allowed"),
        _ => HttpResponse::error(404, "Not Found", "not found"),
    }
}

fn write_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let body = resp.body.as_slice();
    let extra_len: usize = resp.extra_headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
    // Fixed headers are ~420 B; pre-sizing past 512 + extra_headers (min 1024 B) ensures `/auth`
    // 303 responses never reallocate a heap buffer containing `Set-Cookie`.
    let mut head = Zeroizing::new(String::with_capacity(512usize.saturating_add(extra_len).max(1024)));
    use std::fmt::Write as _;
    let _ = write!(head, "HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    if resp.status != 204 {
        let _ = write!(
            head,
            "Content-Type: {}\r\n\
             Content-Length: {}\r\n",
            resp.content_type,
            body.len(),
        );
    }
    let _ = write!(
        head,
        "Content-Security-Policy: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n",
        CSP_HEADER,
    );
    for (name, val) in &resp.extra_headers {
        let _ = write!(head, "{name}: {}\r\n", val.as_str());
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes())?;
    if resp.status != 204 && !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn handle_connection(
    mut stream: TcpStream,
    port: u16,
    io_timeout: Duration,
    backend: &Arc<dyn UiBackend>,
    auth: &AuthManager,
) {
    let _ = stream.set_write_timeout(Some(io_timeout));
    let _ = stream.set_nodelay(true);

    // Fixed-capacity boxed buffer owned here so `HttpRequest` borrows directly into `raw` without
    // allocating unzeroized copies of `path_scope`, `Cookie`, `X-Strata-Csrf`, or `/auth?token=...`.
    let mut raw = Box::new(Zeroizing::new([0u8; MAX_HEADER_BYTES]));
    let resp = match read_and_parse_request(&mut stream, &mut raw, port, io_timeout) {
        Ok(req) => dispatch(&req, port, backend, auth),
        Err(ParseError::Empty) => return,
        Err(ParseError::HostForbidden) => HttpResponse::error(403, "Forbidden", "invalid Host header"),
        Err(ParseError::RequestTimeout) => HttpResponse::error(408, "Request Timeout", "request timed out"),
        Err(ParseError::HeadersTooLarge) => {
            HttpResponse::error(431, "Request Header Fields Too Large", "request headers exceed 8 KiB limit")
        }
        Err(ParseError::PayloadTooLarge) => {
            HttpResponse::error(413, "Payload Too Large", "request body exceeds 16 KiB limit")
        }
        Err(ParseError::BadRequest(msg)) => HttpResponse::error(400, "Bad Request", msg),
    };
    // Scrub raw request headers as soon as dispatch completes, before writing the response.
    drop(raw);

    let _ = write_response(&mut stream, &resp);
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use strata_svc::ipc::{ServiceSummary, SourceRunState, SourceStatus};

    struct MockBackend {
        elevated: bool,
        backups: Mutex<Vec<String>>,
        reloads: AtomicUsize,
        exports: Mutex<Vec<(String, bool)>>,
    }

    impl MockBackend {
        fn new(elevated: bool) -> Self {
            Self {
                elevated,
                backups: Mutex::new(Vec::new()),
                reloads: AtomicUsize::new(0),
                exports: Mutex::new(Vec::new()),
            }
        }
    }

    impl UiBackend for MockBackend {
        fn is_elevated(&self) -> bool {
            self.elevated
        }

        fn fetch_dashboard(&self) -> DashboardSnapshot {
            DashboardSnapshot {
                service_reachable: true,
                service_error: None,
                service: Some(ServiceSummary {
                    configured: true,
                    config_path: r"C:\ProgramData\Strata\config.json".into(),
                    server: Some("backup.lan:7420".into()),
                    client_name: Some("win11".into()),
                    driver_available: true,
                    driver_tracking_volumes: 1,
                    driver_degraded_volumes: 0,
                }),
                sources: vec![SourceStatus {
                    name: "sys".into(),
                    volume: "disk:system".into(),
                    state: SourceRunState::Idle,
                    last_run_unix: Some(1_795_000_000),
                    next_run_unix: Some(1_795_003_600),
                    last_snapshot: Some("strata-20261225T000000Z-g1".into()),
                    last_error: None,
                    mode: Some("cbt".into()),
                    progress: None,
                }],
                driver: None,
                driver_volumes: Vec::new(),
                events: Vec::new(),
                export_job: Default::default(),
            }
        }

        fn fetch_snapshots(&self, source: &str) -> SnapshotOutcome {
            if !self.elevated {
                return SnapshotOutcome::ElevationRequired;
            }
            SnapshotOutcome::Ok(vec![SnapshotInfo {
                name: format!("strata-20261225T000000Z-g1-{source}"),
                guid: 42,
                generation: 1,
                unix_time: 1_795_000_000,
                used_bytes: 1024 * 1024,
            }])
        }

        fn trigger_backup(&self, source: &str) -> ActionOutcome {
            self.backups.lock().unwrap().push(source.to_string());
            ActionOutcome::Accepted(format!("started {source}"))
        }

        fn reload_config(&self) -> ActionOutcome {
            self.reloads.fetch_add(1, Ordering::Relaxed);
            ActionOutcome::Completed("reloaded".into())
        }

        fn export_recovery(&self, target_dir: &str, include_drivers: bool) -> ActionOutcome {
            self.exports.lock().unwrap().push((target_dir.to_string(), include_drivers));
            ActionOutcome::Accepted(format!("exporting to {target_dir}"))
        }

        fn open_admin_dashboard(&self) -> ActionOutcome {
            ActionOutcome::Accepted("opening admin".into())
        }
    }

    struct RawReply {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl RawReply {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }
    }

    fn send_raw(port: u16, req: &str) -> RawReply {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8(resp).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap();
        let status = status_line.split_whitespace().nth(1).unwrap().parse::<u16>().unwrap();
        let headers = lines
            .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string())))
            .collect();
        RawReply { status, headers, body: body.to_string() }
    }

    fn assert_security_headers(reply: &RawReply) {
        assert_eq!(reply.header("content-security-policy"), Some(CSP_HEADER));
        assert_eq!(reply.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(reply.header("x-frame-options"), Some("DENY"));
        assert_eq!(reply.header("referrer-policy"), Some("no-referrer"));
        assert_eq!(reply.header("cache-control"), Some("no-store"));
    }

    #[test]
    fn auth_host_pinning_scope_csrf_and_api_routes() {
        let backend = Arc::new(MockBackend::new(true));
        let auth = Arc::new(AuthManager::new().unwrap());
        let server = LoopbackServer::start(backend.clone(), auth.clone()).unwrap();
        let port = server.port();
        let scope_base = format!("/s/{}", auth.path_scope());
        let expected_cookie_name = session_cookie_name(port);

        // Preserve unauthenticated VERIFY.md probes (`Host` -> 403, missing session -> 401).
        let bad_host_root = send_raw(port, &format!("GET / HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n"));
        assert_eq!(bad_host_root.status, 403);
        assert_security_headers(&bad_host_root);

        for req in [
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("GET /app.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("POST /api/backup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\n\r\n"),
            format!("GET {scope_base}/api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        ] {
            let r = send_raw(port, &req);
            assert_eq!(r.status, 401, "expected 401 for {req:?}");
            assert_security_headers(&r);
        }

        let launch_tok = auth.mint_launch_token().unwrap();
        let bad_host = send_raw(
            port,
            &format!("GET /auth?token={} HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n", launch_tok.as_str()),
        );
        assert_eq!(bad_host.status, 403);
        assert_security_headers(&bad_host);

        let auth_ok = send_raw(
            port,
            &format!("GET /auth?token={} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n", launch_tok.as_str()),
        );
        assert_eq!(auth_ok.status, 303);
        let expected_loc = format!("{scope_base}/");
        assert_eq!(auth_ok.header("location"), Some(expected_loc.as_str()));
        let set_cookie = auth_ok.header("set-cookie").expect("Set-Cookie missing");
        assert!(set_cookie.starts_with(&format!("{expected_cookie_name}=")));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains(&format!("Path={expected_loc}")));
        assert_security_headers(&auth_ok);

        let replay = send_raw(
            port,
            &format!("GET /auth?token={} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n", launch_tok.as_str()),
        );
        assert_eq!(replay.status, 401);

        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
        let sess_val = cookie_pair.split_once('=').unwrap().1;

        // Cross-port cookie carrying even the real session value must fail with 401.
        let other_port = port.wrapping_add(1).max(1);
        let cross_port = send_raw(
            port,
            &format!(
                "GET {scope_base}/api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: strata_session_{other_port}={sess_val}\r\n\r\n"
            ),
        );
        assert_eq!(cross_port.status, 401);

        // Authenticated requests outside `/s/<path_scope>/` or with a wrong scope fail with 404.
        for bad_path in ["/", "/api/state", "/s/00000000000000000000000000000000/api/state"] {
            let r = send_raw(
                port,
                &format!("GET {bad_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"),
            );
            assert_eq!(r.status, 404, "expected 404 for {bad_path}");
        }

        let bad_host_cookie = send_raw(
            port,
            &format!(
                "GET {scope_base}/api/state HTTP/1.1\r\nHost: evil.example:{port}\r\nCookie: {cookie_pair}\r\n\r\n"
            ),
        );
        assert_eq!(bad_host_cookie.status, 403);

        let state_r = send_raw(
            port,
            &format!("GET {scope_base}/api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"),
        );
        assert_eq!(state_r.status, 200);
        assert_security_headers(&state_r);
        let state_json: serde_json::Value = serde_json::from_str(&state_r.body).unwrap();
        let csrf = state_json["csrfToken"].as_str().unwrap().to_string();
        assert_eq!(state_json["health"], "healthy");
        assert_eq!(state_json["elevated"], true);

        let multi_cookie_ok = send_raw(
            port,
            &format!(
                "GET {scope_base}/api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: theme=dark\r\nCookie: {cookie_pair}\r\n\r\n"
            ),
        );
        assert_eq!(multi_cookie_ok.status, 200);
        let multi_cookie_dup = send_raw(
            port,
            &format!(
                "GET {scope_base}/api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nCookie: {cookie_pair}\r\n\r\n"
            ),
        );
        assert_eq!(multi_cookie_dup.status, 401);

        let idx_r = send_raw(
            port,
            &format!("GET {scope_base}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"),
        );
        assert_eq!(idx_r.status, 200);
        assert_eq!(idx_r.header("content-type"), Some("text/html; charset=utf-8"));
        assert!(idx_r.body.contains("href=\"app.css\"") && idx_r.body.contains("src=\"app.js\""));
        assert_security_headers(&idx_r);

        let fav_r = send_raw(
            port,
            &format!(
                "GET {scope_base}/favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"
            ),
        );
        assert_eq!(fav_r.status, 204);
        assert_eq!(fav_r.header("content-length"), None);
        assert!(fav_r.body.is_empty());
        assert_security_headers(&fav_r);

        let fav_post = send_raw(
            port,
            &format!(
                "POST {scope_base}/favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"
            ),
        );
        assert_eq!(fav_post.status, 405);

        let snaps_r = send_raw(
            port,
            &format!(
                "GET {scope_base}/api/snapshots?source=sys HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"
            ),
        );
        assert_eq!(snaps_r.status, 200);
        let snaps_json: serde_json::Value = serde_json::from_str(&snaps_r.body).unwrap();
        assert_eq!(snaps_json["elevationRequired"], false);
        assert_eq!(snaps_json["snapshots"].as_array().unwrap().len(), 1);

        let bad_snap = send_raw(
            port,
            &format!(
                "GET {scope_base}/api/snapshots?source=../bad HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"
            ),
        );
        assert_eq!(bad_snap.status, 400);

        let body = r#"{"source":"sys"}"#;
        let missing_csrf = send_raw(
            port,
            &format!(
                "POST {scope_base}/api/backup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(missing_csrf.status, 403);

        let wrong_csrf = send_raw(
            port,
            &format!(
                "POST {scope_base}/api/backup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nX-Strata-Csrf: wrong\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(wrong_csrf.status, 403);

        let bad_origin = send_raw(
            port,
            &format!(
                "POST {scope_base}/api/backup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nOrigin: http://evil.example\r\nX-Strata-Csrf: {csrf}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(bad_origin.status, 403);

        let bad_fetch_site = send_raw(
            port,
            &format!(
                "POST {scope_base}/api/backup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nSec-Fetch-Site: cross-site\r\nX-Strata-Csrf: {csrf}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(bad_fetch_site.status, 403);

        let post_ok = |route: &str, payload: &str| {
            send_raw(
                port,
                &format!(
                    "POST {scope_base}{route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nX-Strata-Csrf: {csrf}\r\nContent-Length: {}\r\n\r\n{payload}",
                    payload.len()
                ),
            )
        };

        let invalid_src = post_ok("/api/backup", r#"{"source":"_Bad!"}"#);
        assert_eq!(invalid_src.status, 400);

        let backup_ok = post_ok("/api/backup", body);
        assert_eq!(backup_ok.status, 202);
        assert_security_headers(&backup_ok);
        assert_eq!(backend.backups.lock().unwrap().as_slice(), &["sys"]);

        let reload_ok = post_ok("/api/reload", "{}");
        assert_eq!(reload_ok.status, 200);
        assert_security_headers(&reload_ok);
        assert_eq!(backend.reloads.load(Ordering::Relaxed), 1);

        let export_ok =
            post_ok("/api/export-recovery", r#"{"targetDir":"  E:\\StrataRecovery  ","includeDrivers":false}"#);
        assert_eq!(export_ok.status, 202);
        assert_security_headers(&export_ok);
        assert_eq!(backend.exports.lock().unwrap().as_slice(), &[(r"E:\StrataRecovery".to_string(), false)]);

        for bad_dir in [
            r#"{"targetDir":"   ","includeDrivers":true}"#,
            r#"{"targetDir":"\\\\server\\share\\rec","includeDrivers":true}"#,
            r#"{"targetDir":"relative\\dir","includeDrivers":true}"#,
            r#"{"targetDir":"--config=C:\\evil","includeDrivers":true}"#,
        ] {
            let r = post_ok("/api/export-recovery", bad_dir);
            assert_eq!(r.status, 400, "expected 400 for {bad_dir}");
        }

        let open_admin = post_ok("/api/open-admin", "{}");
        assert_eq!(open_admin.status, 202);
        assert_security_headers(&open_admin);

        // Concurrent Standard + Admin instances carry distinct port-qualified cookies and scopes.
        let std_auth = Arc::new(AuthManager::new().unwrap());
        let std_server = LoopbackServer::start(Arc::new(MockBackend::new(false)), std_auth.clone()).unwrap();
        let sp = std_server.port();
        assert_ne!(sp, port);
        let std_scope_base = format!("/s/{}", std_auth.path_scope());
        let tok = std_auth.mint_launch_token().unwrap();
        let r = send_raw(sp, &format!("GET /auth?token={} HTTP/1.1\r\nHost: 127.0.0.1:{sp}\r\n\r\n", tok.as_str()));
        assert_eq!(r.status, 303);
        let c = r.header("set-cookie").unwrap().split(';').next().unwrap().to_string();
        assert!(c.starts_with(&format!("strata_session_{sp}=")));

        let cross_srv = send_raw(
            port,
            &format!("GET {scope_base}/api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {c}\r\n\r\n"),
        );
        assert_eq!(cross_srv.status, 401);

        let snaps = send_raw(
            sp,
            &format!(
                "GET {std_scope_base}/api/snapshots?source=sys HTTP/1.1\r\nHost: 127.0.0.1:{sp}\r\nCookie: {c}\r\n\r\n"
            ),
        );
        assert_eq!(snaps.status, 200);
        let snaps_json: serde_json::Value = serde_json::from_str(&snaps.body).unwrap();
        assert_eq!(snaps_json["elevationRequired"], true);

        std_server.shutdown();
        server.shutdown();
    }

    #[test]
    fn strict_http_parser_and_slowloris_deadline() {
        let backend = Arc::new(MockBackend::new(true));
        let auth = Arc::new(AuthManager::new().unwrap());
        let server = LoopbackServer::start_with_io_timeout(backend, auth, Duration::from_millis(200)).unwrap();
        let port = server.port();

        // Reject obs-fold, space-before-colon, and signed Content-Length.
        for bad_req in [
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n Folded: value\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost : 127.0.0.1:{port}\r\n\r\n"),
            format!("POST /api/reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: +10\r\n\r\n0123456789"),
        ] {
            let r = send_raw(port, &bad_req);
            assert_eq!(r.status, 400, "expected 400 for {bad_req:?}");
        }

        // Headers up to exact 8 KiB parse cleanly (401 unauthenticated); 8 KiB without terminator returns 431.
        let exact_prefix = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: ");
        let exact_ok = format!("{exact_prefix}{}\r\n\r\n", "a".repeat(MAX_HEADER_BYTES - exact_prefix.len() - 4));
        assert_eq!(exact_ok.len(), MAX_HEADER_BYTES);
        assert_eq!(send_raw(port, &exact_ok).status, 401);

        let too_large_req = format!("{exact_prefix}{}", "a".repeat(MAX_HEADER_BYTES - exact_prefix.len()));
        assert_eq!(too_large_req.len(), MAX_HEADER_BYTES);
        assert_eq!(send_raw(port, &too_large_req).status, 431);

        // Slow-drip headers past the end-to-end deadline must time out with 408.
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        for _ in 0..8 {
            thread::sleep(Duration::from_millis(40));
            if stream.write_all(b"X-Drip: a\r\n").is_err() {
                break;
            }
        }
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).unwrap();
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 408 Request Timeout\r\n"), "unexpected reply: {text:?}");

        server.shutdown();
    }

    #[test]
    fn snapshot_concurrency_cap_returns_503_without_starving_state() {
        use std::sync::Condvar;

        struct CappedSnapshotsBackend {
            sem: Arc<ConnSemaphore>,
            gate: Arc<(Mutex<(usize, bool)>, Condvar)>,
        }

        impl UiBackend for CappedSnapshotsBackend {
            fn is_elevated(&self) -> bool {
                true
            }
            fn fetch_dashboard(&self) -> DashboardSnapshot {
                MockBackend::new(true).fetch_dashboard()
            }
            fn fetch_snapshots(&self, source: &str) -> SnapshotOutcome {
                let Some(_permit) = self.sem.try_acquire() else {
                    return SnapshotOutcome::Busy("snapshot query busy".to_string());
                };
                let (lock, cv) = &*self.gate;
                let mut st = lock.lock().unwrap();
                st.0 += 1;
                cv.notify_all();
                while !st.1 {
                    st = cv.wait(st).unwrap();
                }
                SnapshotOutcome::Ok(vec![SnapshotInfo {
                    name: format!("snap-{source}"),
                    guid: 1,
                    generation: 1,
                    unix_time: 1_795_000_000,
                    used_bytes: 65_536,
                }])
            }
            fn trigger_backup(&self, _source: &str) -> ActionOutcome {
                ActionOutcome::Cancelled
            }
            fn reload_config(&self) -> ActionOutcome {
                ActionOutcome::Cancelled
            }
            fn export_recovery(&self, _target_dir: &str, _include_drivers: bool) -> ActionOutcome {
                ActionOutcome::Cancelled
            }
            fn open_admin_dashboard(&self) -> ActionOutcome {
                ActionOutcome::Cancelled
            }
        }

        let gate = Arc::new((Mutex::new((0usize, false)), Condvar::new()));
        let backend = Arc::new(CappedSnapshotsBackend { sem: ConnSemaphore::new(2), gate: Arc::clone(&gate) });
        let auth = Arc::new(AuthManager::new().unwrap());
        let server = LoopbackServer::start(backend, auth.clone()).unwrap();
        let port = server.port();
        let scope_base = format!("/s/{}", auth.path_scope());

        let tok = auth.mint_launch_token().unwrap();
        let auth_r =
            send_raw(port, &format!("GET /auth?token={} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n", tok.as_str()));
        let cookie = auth_r.header("set-cookie").unwrap().split(';').next().unwrap().to_string();

        let snap_req = format!(
            "GET {scope_base}/api/snapshots?source=sys HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n"
        );
        let h1 = thread::spawn({
            let req = snap_req.clone();
            move || send_raw(port, &req)
        });
        let h2 = thread::spawn({
            let req = snap_req.clone();
            move || send_raw(port, &req)
        });

        {
            let (lock, cv) = &*gate;
            let mut st = lock.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while st.0 < 2 {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "expected 2 in-flight snapshot queries");
                st = cv.wait_timeout(st, rem).unwrap().0;
            }
        }

        // 3rd concurrent snapshot query fails fast with 503 while `/api/state` still returns 200.
        let busy_r = send_raw(port, &snap_req);
        assert_eq!(busy_r.status, 503);
        assert_security_headers(&busy_r);

        let state_r = send_raw(
            port,
            &format!("GET {scope_base}/api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n"),
        );
        assert_eq!(state_r.status, 200);
        assert_security_headers(&state_r);

        {
            let (lock, cv) = &*gate;
            lock.lock().unwrap().1 = true;
            cv.notify_all();
        }
        assert_eq!(h1.join().unwrap().status, 200);
        assert_eq!(h2.join().unwrap().status, 200);

        server.shutdown();
    }
}
