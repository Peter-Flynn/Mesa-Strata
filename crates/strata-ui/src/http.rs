// SPDX-License-Identifier: CC0-1.0

//! Zero-dependency loopback-only HTTP/1.1 server for the MesaStrata dashboard.
//!
//! Security invariants:
//! - Binds strictly to `127.0.0.1:0` (OS ephemeral port).
//! - Rejects any request whose `Host` header does not exactly match `127.0.0.1:<port>` (`403`).
//! - Exchanges single-use 60s launch tokens at `GET /auth?token=...` for an `HttpOnly; SameSite=Strict`
//!   session cookie; every other route requires a valid session cookie (`401`).
//! - Every `POST /api/*` mutation requires valid `X-Strata-Csrf`, `Origin` (if present), and
//!   `Sec-Fetch-Site` (if present) headers (`403`).
//! - Caps concurrent connections at `MAX_HTTP_CONNS = 8`, headers at 8 KiB, bodies at 16 KiB,
//!   socket I/O timeouts at 5s, and emits strict CSP/anti-framing/no-store headers on every reply.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use strata_proto::msg::SnapshotInfo;
use zeroize::Zeroizing;

use crate::auth::{AuthManager, SESSION_COOKIE_NAME, validate_host};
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
        let active_conns = Arc::new(AtomicUsize::new(0));

        let stopped_bg = Arc::clone(&stopped);
        let auth_bg = Arc::clone(&auth);
        let handle = thread::Builder::new()
            .name("strata-ui-http".to_string())
            .spawn(move || {
                accept_loop(listener, port, io_timeout, backend, auth_bg, stopped_bg, active_conns);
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

struct ConnGuard(Arc<AtomicUsize>);

impl ConnGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= MAX_HTTP_CONNS {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn accept_loop(
    listener: TcpListener,
    port: u16,
    io_timeout: Duration,
    backend: Arc<dyn UiBackend>,
    auth: Arc<AuthManager>,
    stopped: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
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

        let Some(guard) = ConnGuard::try_acquire(&active_conns) else {
            let _ = stream.set_write_timeout(Some(OVERLOAD_WRITE_TIMEOUT));
            let _ = write_response(
                &mut stream,
                &HttpResponse::json(503, "Service Unavailable", r#"{"error":"too many concurrent requests"}"#),
            );
            continue;
        };

        let backend = Arc::clone(&backend);
        let auth = Arc::clone(&auth);
        if let Err(e) = thread::Builder::new().name("strata-ui-conn".to_string()).spawn(move || {
            let _guard = guard;
            handle_connection(stream, port, io_timeout, &backend, &auth);
        }) {
            log::warn!("failed to spawn HTTP connection worker: {e}");
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: Option<Zeroizing<String>>,
    cookie: Option<Zeroizing<String>>,
    origin: Option<String>,
    sec_fetch_site: Option<String>,
    csrf: Option<Zeroizing<String>>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    extra_headers: Vec<(String, Zeroizing<String>)>,
    body: Zeroizing<Vec<u8>>,
}

impl HttpResponse {
    fn new(status: u16, reason: &'static str, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self { status, reason, content_type, extra_headers: Vec::new(), body: Zeroizing::new(body.into()) }
    }

    fn json(status: u16, reason: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self::new(status, reason, "application/json; charset=utf-8", body)
    }

    fn json_value<T: Serialize>(status: u16, reason: &'static str, val: &T) -> Self {
        match serde_json::to_vec(val) {
            Ok(bytes) => Self::json(status, reason, bytes),
            Err(_) => Self::json(500, "Internal Server Error", r#"{"error":"serialization failed"}"#),
        }
    }

    fn with_header(mut self, name: &str, value: Zeroizing<String>) -> Self {
        self.extra_headers.push((name.to_string(), value));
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

fn read_and_parse_request(stream: &mut TcpStream, port: u16, io_timeout: Duration) -> Result<HttpRequest, ParseError> {
    let deadline = Instant::now() + io_timeout;
    let mut raw = Zeroizing::new(Vec::with_capacity(1024));
    let mut chunk = Zeroizing::new([0u8; 2048]);
    let mut scan_from = 0usize;
    let header_end = loop {
        if let Some(rel) = find_header_end(&raw[scan_from..]) {
            let end = scan_from + rel;
            if end > MAX_HEADER_BYTES {
                return Err(ParseError::HeadersTooLarge);
            }
            break end;
        }
        scan_from = raw.len().saturating_sub(3);
        if raw.len() >= MAX_HEADER_BYTES {
            return Err(ParseError::HeadersTooLarge);
        }
        let rem = remaining_read_timeout(deadline)?;
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut *chunk) {
            Ok(0) => {
                if raw.is_empty() {
                    return Err(ParseError::Empty);
                }
                return Err(ParseError::BadRequest("truncated request headers"));
            }
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(ParseError::RequestTimeout);
            }
            Err(_) => return Err(ParseError::BadRequest("request read failed")),
        }
    };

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
        Some((p, q)) => (p.to_string(), Some(Zeroizing::new(q.to_string()))),
        None => (target.to_string(), None),
    };

    let mut host: Option<String> = None;
    let mut cookie: Option<Zeroizing<String>> = None;
    let mut origin: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut csrf: Option<Zeroizing<String>> = None;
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
            host = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("cookie") {
            match &mut cookie {
                Some(existing) => {
                    existing.push_str("; ");
                    existing.push_str(val);
                }
                None => cookie = Some(Zeroizing::new(val.to_string())),
            }
        } else if name.eq_ignore_ascii_case("origin") {
            if origin.is_some() {
                return Err(ParseError::BadRequest("duplicate Origin header"));
            }
            origin = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            if sec_fetch_site.is_some() {
                return Err(ParseError::BadRequest("duplicate Sec-Fetch-Site header"));
            }
            sec_fetch_site = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("x-strata-csrf") {
            if csrf.is_some() {
                return Err(ParseError::BadRequest("duplicate X-Strata-Csrf header"));
            }
            csrf = Some(Zeroizing::new(val.to_string()));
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
    if !validate_host(host.as_deref(), port) {
        return Err(ParseError::HostForbidden);
    }

    let want_len = content_length.unwrap_or(0);
    if want_len > MAX_BODY_BYTES {
        return Err(ParseError::PayloadTooLarge);
    }

    let mut body = Vec::with_capacity(want_len);
    let already = &raw[header_end..];
    if !already.is_empty() {
        let take = already.len().min(want_len);
        body.extend_from_slice(&already[..take]);
    }
    while body.len() < want_len {
        let rem_timeout = remaining_read_timeout(deadline)?;
        let _ = stream.set_read_timeout(Some(rem_timeout));
        let rem = want_len - body.len();
        let to_read = rem.min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => return Err(ParseError::BadRequest("truncated request body")),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(ParseError::RequestTimeout);
            }
            Err(_) => return Err(ParseError::BadRequest("request body read failed")),
        }
    }

    Ok(HttpRequest { method: method.to_string(), path, query, cookie, origin, sec_fetch_site, csrf, body })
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

#[derive(Serialize)]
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
            &ActionResponse {
                status: "accepted",
                message: Some(msg),
                error: None,
                elevation_required: false,
                cancelled: false,
            },
        ),
        ActionOutcome::Completed(msg) => HttpResponse::json_value(
            200,
            "OK",
            &ActionResponse {
                status: "completed",
                message: Some(msg),
                error: None,
                elevation_required: false,
                cancelled: false,
            },
        ),
        ActionOutcome::ElevationRequired => HttpResponse::json_value(
            403,
            "Forbidden",
            &ActionResponse {
                status: "elevation_required",
                message: None,
                error: Some("Administrator privileges required".to_string()),
                elevation_required: true,
                cancelled: false,
            },
        ),
        ActionOutcome::Cancelled => HttpResponse::json_value(
            200,
            "OK",
            &ActionResponse {
                status: "cancelled",
                message: Some("Elevation prompt was cancelled".to_string()),
                error: None,
                elevation_required: false,
                cancelled: true,
            },
        ),
        ActionOutcome::Failed(err) => HttpResponse::json_value(
            500,
            "Internal Server Error",
            &ActionResponse {
                status: "failed",
                message: None,
                error: Some(err),
                elevation_required: false,
                cancelled: false,
            },
        ),
    }
}

fn dispatch(req: &HttpRequest, port: u16, backend: &Arc<dyn UiBackend>, auth: &AuthManager) -> HttpResponse {
    if req.path == "/auth" {
        if req.method != "GET" {
            return HttpResponse::json_value(405, "Method Not Allowed", &ErrorResponse { error: "method not allowed" });
        }
        let Some(token) = query_param(req.query.as_deref().map(String::as_str), "token") else {
            return HttpResponse::json_value(401, "Unauthorized", &ErrorResponse { error: "missing launch token" });
        };
        let Some(session) = auth.exchange_launch_token(&token) else {
            return HttpResponse::json_value(
                401,
                "Unauthorized",
                &ErrorResponse { error: "invalid or expired launch token" },
            );
        };
        let cookie =
            Zeroizing::new(format!("{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/", session.as_str()));
        return HttpResponse::new(303, "See Other", "text/plain; charset=utf-8", Vec::new())
            .with_header("Location", Zeroizing::new("/".to_string()))
            .with_header("Set-Cookie", cookie);
    }

    if !auth.validate_session(req.cookie.as_deref().map(String::as_str)) {
        return HttpResponse::json_value(401, "Unauthorized", &ErrorResponse { error: "authentication required" });
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => HttpResponse::new(200, "OK", "text/html; charset=utf-8", ASSET_INDEX_HTML),
        ("GET", "/app.css") => HttpResponse::new(200, "OK", "text/css; charset=utf-8", ASSET_APP_CSS),
        ("GET", "/app.js") => HttpResponse::new(200, "OK", "application/javascript; charset=utf-8", ASSET_APP_JS),
        ("GET", "/favicon.ico") => HttpResponse::new(204, "No Content", "image/x-icon", Vec::new()),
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
            let Some(source) = query_param(req.query.as_deref().map(String::as_str), "source") else {
                return HttpResponse::json_value(400, "Bad Request", &ErrorResponse { error: "missing source" });
            };
            if !validate_source_name(&source) {
                return HttpResponse::json_value(400, "Bad Request", &ErrorResponse { error: "invalid source name" });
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
                SnapshotOutcome::Failed(err) => {
                    HttpResponse::json_value(502, "Bad Gateway", &ErrorResponse { error: &err })
                }
            }
        }
        ("POST", "/api/backup" | "/api/reload" | "/api/export-recovery" | "/api/open-admin") => {
            if !auth.validate_csrf(
                req.origin.as_deref(),
                req.sec_fetch_site.as_deref(),
                req.csrf.as_deref().map(String::as_str),
                port,
            ) {
                return HttpResponse::json_value(403, "Forbidden", &ErrorResponse { error: "CSRF validation failed" });
            }
            match req.path.as_str() {
                "/api/backup" => {
                    let parsed: BackupRequest = match serde_json::from_slice(&req.body) {
                        Ok(v) => v,
                        Err(_) => {
                            return HttpResponse::json_value(
                                400,
                                "Bad Request",
                                &ErrorResponse { error: "invalid JSON body" },
                            );
                        }
                    };
                    if !validate_source_name(&parsed.source) {
                        return HttpResponse::json_value(
                            400,
                            "Bad Request",
                            &ErrorResponse { error: "invalid source name" },
                        );
                    }
                    action_to_response(backend.trigger_backup(&parsed.source))
                }
                "/api/reload" => action_to_response(backend.reload_config()),
                "/api/export-recovery" => {
                    let parsed: ExportRecoveryRequest = match serde_json::from_slice(&req.body) {
                        Ok(v) => v,
                        Err(_) => {
                            return HttpResponse::json_value(
                                400,
                                "Bad Request",
                                &ErrorResponse { error: "invalid JSON body" },
                            );
                        }
                    };
                    let target_dir = parsed.target_dir.trim();
                    if !validate_target_dir(target_dir) {
                        return HttpResponse::json_value(
                            400,
                            "Bad Request",
                            &ErrorResponse { error: "invalid target directory" },
                        );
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
        ) => HttpResponse::json_value(405, "Method Not Allowed", &ErrorResponse { error: "method not allowed" }),
        _ => HttpResponse::json_value(404, "Not Found", &ErrorResponse { error: "not found" }),
    }
}

fn write_response(stream: &mut TcpStream, resp: &HttpResponse) -> std::io::Result<()> {
    let mut head = Zeroizing::new(String::with_capacity(512));
    use std::fmt::Write as _;
    let _ = write!(head, "HTTP/1.1 {} {}\r\n", resp.status, resp.reason);
    if resp.status != 204 {
        let _ = write!(
            head,
            "Content-Type: {}\r\n\
             Content-Length: {}\r\n",
            resp.content_type,
            resp.body.len(),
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
    if resp.status != 204 && !resp.body.is_empty() {
        stream.write_all(&resp.body)?;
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

    let resp = match read_and_parse_request(&mut stream, port, io_timeout) {
        Ok(req) => dispatch(&req, port, backend, auth),
        Err(ParseError::Empty) => return,
        Err(ParseError::HostForbidden) => {
            HttpResponse::json_value(403, "Forbidden", &ErrorResponse { error: "invalid Host header" })
        }
        Err(ParseError::RequestTimeout) => {
            HttpResponse::json_value(408, "Request Timeout", &ErrorResponse { error: "request timed out" })
        }
        Err(ParseError::HeadersTooLarge) => HttpResponse::json_value(
            431,
            "Request Header Fields Too Large",
            &ErrorResponse { error: "request headers exceed 8 KiB limit" },
        ),
        Err(ParseError::PayloadTooLarge) => HttpResponse::json_value(
            413,
            "Payload Too Large",
            &ErrorResponse { error: "request body exceeds 16 KiB limit" },
        ),
        Err(ParseError::BadRequest(msg)) => HttpResponse::json_value(400, "Bad Request", &ErrorResponse { error: msg }),
    };

    let _ = write_response(&mut stream, &resp);
}

#[cfg(test)]
mod tests {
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
    fn auth_host_pinning_csrf_and_api_routes() {
        let backend = Arc::new(MockBackend::new(true));
        let auth = Arc::new(AuthManager::new().unwrap());
        let server = LoopbackServer::start(backend.clone(), auth.clone()).unwrap();
        let port = server.port();

        for path in ["/", "/app.js", "/api/state"] {
            let r = send_raw(port, &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
            assert_eq!(r.status, 401, "expected 401 for {path}");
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
        assert_eq!(auth_ok.header("location"), Some("/"));
        let set_cookie = auth_ok.header("set-cookie").expect("Set-Cookie missing");
        assert!(set_cookie.starts_with("strata_session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("Path=/"));
        assert_security_headers(&auth_ok);

        let replay = send_raw(
            port,
            &format!("GET /auth?token={} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n", launch_tok.as_str()),
        );
        assert_eq!(replay.status, 401);

        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        let bad_host_cookie = send_raw(
            port,
            &format!("GET /api/state HTTP/1.1\r\nHost: evil.example:{port}\r\nCookie: {cookie_pair}\r\n\r\n"),
        );
        assert_eq!(bad_host_cookie.status, 403);

        let state_r = send_raw(
            port,
            &format!("GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"),
        );
        assert_eq!(state_r.status, 200);
        assert_security_headers(&state_r);
        let state_json: serde_json::Value = serde_json::from_str(&state_r.body).unwrap();
        let csrf = state_json["csrfToken"].as_str().unwrap().to_string();
        assert_eq!(state_json["health"], "healthy");
        assert_eq!(state_json["elevated"], true);

        let idx_r =
            send_raw(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"));
        assert_eq!(idx_r.status, 200);
        assert_eq!(idx_r.header("content-type"), Some("text/html; charset=utf-8"));
        assert_security_headers(&idx_r);

        let fav_r = send_raw(
            port,
            &format!("GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"),
        );
        assert_eq!(fav_r.status, 204);
        assert_eq!(fav_r.header("content-length"), None);
        assert!(fav_r.body.is_empty());
        assert_security_headers(&fav_r);

        let fav_post = send_raw(
            port,
            &format!("POST /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"),
        );
        assert_eq!(fav_post.status, 405);

        let snaps_r = send_raw(
            port,
            &format!(
                "GET /api/snapshots?source=sys HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"
            ),
        );
        assert_eq!(snaps_r.status, 200);
        let snaps_json: serde_json::Value = serde_json::from_str(&snaps_r.body).unwrap();
        assert_eq!(snaps_json["elevationRequired"], false);
        assert_eq!(snaps_json["snapshots"].as_array().unwrap().len(), 1);

        let bad_snap = send_raw(
            port,
            &format!(
                "GET /api/snapshots?source=../bad HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n"
            ),
        );
        assert_eq!(bad_snap.status, 400);

        let body = r#"{"source":"sys"}"#;
        let missing_csrf = send_raw(
            port,
            &format!(
                "POST /api/backup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(missing_csrf.status, 403);

        let wrong_csrf = send_raw(
            port,
            &format!(
                "POST /api/backup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nX-Strata-Csrf: wrong\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(wrong_csrf.status, 403);

        let bad_origin = send_raw(
            port,
            &format!(
                "POST /api/backup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nOrigin: http://evil.example\r\nX-Strata-Csrf: {csrf}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(bad_origin.status, 403);

        let bad_fetch_site = send_raw(
            port,
            &format!(
                "POST /api/backup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nSec-Fetch-Site: cross-site\r\nX-Strata-Csrf: {csrf}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        );
        assert_eq!(bad_fetch_site.status, 403);

        let post_ok = |path: &str, payload: &str| {
            send_raw(
                port,
                &format!(
                    "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nX-Strata-Csrf: {csrf}\r\nContent-Length: {}\r\n\r\n{payload}",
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

        server.shutdown();

        let std_auth = Arc::new(AuthManager::new().unwrap());
        let std_server = LoopbackServer::start(Arc::new(MockBackend::new(false)), std_auth.clone()).unwrap();
        let sp = std_server.port();
        let tok = std_auth.mint_launch_token().unwrap();
        let r = send_raw(sp, &format!("GET /auth?token={} HTTP/1.1\r\nHost: 127.0.0.1:{sp}\r\n\r\n", tok.as_str()));
        assert_eq!(r.status, 303);
        let c = r.header("set-cookie").unwrap().split(';').next().unwrap().to_string();
        let snaps = send_raw(
            sp,
            &format!("GET /api/snapshots?source=sys HTTP/1.1\r\nHost: 127.0.0.1:{sp}\r\nCookie: {c}\r\n\r\n"),
        );
        assert_eq!(snaps.status, 200);
        let snaps_json: serde_json::Value = serde_json::from_str(&snaps.body).unwrap();
        assert_eq!(snaps_json["elevationRequired"], true);
        std_server.shutdown();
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
}
