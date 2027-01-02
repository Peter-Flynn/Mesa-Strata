//! Post-handshake TLS 1.3 transport with buffered I/O, parallel zstd compression and
//! decompression pools, and explicit compression profiles (`off`, `fast`, `wan`).
//!
//! Layers on top of the TLS 1.3 byte stream:
//! - batches: `kind u8 (0 raw, 1 zstd) || raw_len u32 LE || enc_len u32 LE || enc_len bytes`.
//! - messages inside a batch's raw bytes: `len u32 LE || postcard(Msg)`. A message never
//!   spans two batches.
//!
//! Concurrency lock order on `TlsCore` is strictly `write_sock` then `conn`. Socket reads
//! run without holding either lock so concurrent reads and writes cannot deadlock while
//! preserving strict TLS 1.3 record ordering on the wire.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, BufWriter, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::msg::{self, ErrorCode, MAX_MSG, Msg};
use crate::{Error, Result};

pub const BATCH_TARGET: usize = 1 << 20;
pub const MAX_BATCH_RAW: usize = BATCH_TARGET + MAX_MSG + 64;
const BATCH_HEADER: usize = 9;
/// Batches below this size are control traffic and always go raw.
const MIN_COMPRESS: usize = 4096;
const RAW_PAUSE_BATCHES: u64 = 64;
const IO_BUF_SIZE: usize = 256 * 1024;
const MAX_CODEC_THREADS: usize = 8;
#[cfg(any(unix, windows))]
const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
#[cfg(any(unix, windows))]
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(any(unix, windows))]
const KEEPALIVE_PROBES: u32 = 6;
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub const ABORT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_STALL: Duration = DEFAULT_IDLE_TIMEOUT;
const RECOVER_ERR_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(windows)]
const SHUTDOWN_IO_TIMEOUT: Duration = Duration::from_millis(50);
// Bounded poll slice so drop/close unblocks within 50 ms without setting SO_RCVTIMEO.
#[cfg(windows)]
const WSAPOLL_SLICE_MS: u64 = 50;
// winsock2.h: POLLRDNORM
#[cfg(windows)]
const POLLRDNORM: i16 = 0x0100;
// mstcpip.h: SIO_KEEPALIVE_VALS = IOC_IN | IOC_VENDOR | 4
#[cfg(windows)]
const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;
// winsock2.h / ws2ipdef.h
#[cfg(windows)]
const IPPROTO_TCP: i32 = 6;
#[cfg(windows)]
const TCP_KEEPCNT: i32 = 16;

#[derive(Clone)]
struct SharedTcp(Arc<TcpStream>);

impl Read for SharedTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for SharedTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

/// TCP stream wrapper enforcing a total wall-clock deadline across every read and write syscall.
#[derive(Clone)]
pub(crate) struct DeadlineTcp {
    stream: Arc<TcpStream>,
    deadline: Instant,
}

impl DeadlineTcp {
    pub(crate) fn new(stream: TcpStream, deadline: Instant) -> Self {
        Self { stream: Arc::new(stream), deadline }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "pre-auth handshake timed out"));
        }
        Ok(rem)
    }

    fn into_inner(self) -> Arc<TcpStream> {
        self.stream
    }
}

impl Read for DeadlineTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let rem = self.remaining()?;
            self.stream.set_read_timeout(Some(rem))?;
            match (&*self.stream).read(buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    return Err(io::Error::new(ErrorKind::TimedOut, "pre-auth handshake timed out"));
                }
                other => return other,
            }
        }
    }
}

impl Write for DeadlineTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let rem = self.remaining()?;
            self.stream.set_write_timeout(Some(rem))?;
            match (&*self.stream).write(buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    return Err(io::Error::new(ErrorKind::TimedOut, "pre-auth handshake timed out"));
                }
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.stream).flush()
    }
}

#[cfg(windows)]
fn cancel_socket_io(sock: &TcpStream) {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawSocket;

    // SAFETY: `CancelIoEx` is a standard `kernel32.dll` export matching this exact Win32 ABI signature.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CancelIoEx(file_handle: *mut c_void, overlapped: *mut c_void) -> i32;
    }

    // SAFETY: `sock` is a live `TcpStream` owned by `Arc<TcpStream>`; Winsock `SOCKET`
    // handles are valid kernel file handles for `CancelIoEx`, and a null `OVERLAPPED` pointer
    // cancels all pending I/O on this handle across all threads in the process.
    unsafe {
        CancelIoEx(sock.as_raw_socket() as *mut c_void, std::ptr::null_mut());
    }
}

#[cfg(windows)]
#[repr(C)]
struct WsaPollFd {
    fd: usize,
    events: i16,
    revents: i16,
}

#[cfg(windows)]
#[repr(C)]
struct TcpKeepalive {
    onoff: u32,
    keepalivetime: u32,
    keepaliveinterval: u32,
}

// SAFETY: `WSAPoll`, `WSAIoctl`, and `setsockopt` are standard `ws2_32.dll` exports matching these
// exact Win32 ABI signatures and `WSAPOLLFD` / `tcp_keepalive` layouts.
#[cfg(windows)]
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAPoll(fd_array: *mut WsaPollFd, fds: u32, timeout: i32) -> i32;
    fn WSAIoctl(
        s: usize,
        io_control_code: u32,
        in_buffer: *const std::ffi::c_void,
        in_buffer_len: u32,
        out_buffer: *mut std::ffi::c_void,
        out_buffer_len: u32,
        bytes_returned: *mut u32,
        overlapped: *mut std::ffi::c_void,
        completion_routine: Option<unsafe extern "system" fn(u32, u32, *mut std::ffi::c_void, u32)>,
    ) -> i32;
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const std::ffi::c_void, optlen: i32) -> i32;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Compression {
    Off,
    #[default]
    Fast,
    Wan,
}

impl Compression {
    fn to_u8(self) -> u8 {
        match self {
            Compression::Off => 0,
            Compression::Fast => 1,
            Compression::Wan => 2,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            0 => Compression::Off,
            2 => Compression::Wan,
            _ => Compression::Fast,
        }
    }

    pub fn level(self) -> Option<i32> {
        match self {
            Compression::Off => None,
            Compression::Fast => Some(1),
            Compression::Wan => Some(3),
        }
    }
}

impl std::fmt::Display for Compression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Compression::Off => "off",
            Compression::Fast => "fast",
            Compression::Wan => "wan",
        })
    }
}

impl std::str::FromStr for Compression {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Compression::Off),
            "fast" => Ok(Compression::Fast),
            "wan" => Ok(Compression::Wan),
            other => Err(format!("invalid compression profile {other:?} (expected off, fast, or wan)")),
        }
    }
}

struct TlsCore {
    conn: Mutex<rustls::Connection>,
    write_sock: Mutex<BufWriter<SharedTcp>>,
    base: Instant,
    last_io_us: AtomicU64,
    idle_timeout: Option<Duration>,
}

impl TlsCore {
    fn record_io(&self) {
        let us = u64::try_from(self.base.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.last_io_us.fetch_max(us, Ordering::Relaxed);
    }

    fn elapsed_since_io(&self) -> Duration {
        let now_us = u64::try_from(self.base.elapsed().as_micros()).unwrap_or(u64::MAX);
        let last_us = self.last_io_us.load(Ordering::Relaxed);
        Duration::from_micros(now_us.saturating_sub(last_us))
    }

    fn remaining_idle(&self) -> Option<Duration> {
        let limit = self.idle_timeout?;
        Some(limit.saturating_sub(self.elapsed_since_io()))
    }

    // Peer-triggered TLS control replies (e.g. KeyUpdate) must not refresh `last_io_us`.
    fn flush_tls_out(&self, ct_buf: &mut Vec<u8>, flush_sock: bool) -> io::Result<()> {
        let mut sock = self.write_sock.lock().unwrap();
        {
            let mut conn = self.conn.lock().unwrap();
            ct_buf.clear();
            while conn.wants_write() {
                conn.write_tls(ct_buf)?;
            }
        }
        if !ct_buf.is_empty() {
            sock.write_all(ct_buf)?;
            ct_buf.clear();
        }
        if flush_sock {
            sock.flush()?;
        }
        Ok(())
    }

    fn write_plaintext(&self, mut data: &[u8], ct_buf: &mut Vec<u8>, flush_sock: bool) -> io::Result<()> {
        while !data.is_empty() {
            let mut sock = self.write_sock.lock().unwrap();
            {
                let mut conn = self.conn.lock().unwrap();
                ct_buf.clear();
                while !data.is_empty() && ct_buf.len() < IO_BUF_SIZE {
                    let n = conn.writer().write(data)?;
                    if n == 0 && !conn.wants_write() {
                        return Err(io::Error::new(ErrorKind::WriteZero, "tls writer accepted 0 bytes"));
                    }
                    data = &data[n..];
                    while conn.wants_write() {
                        conn.write_tls(ct_buf)?;
                    }
                }
            }
            if !ct_buf.is_empty() {
                sock.write_all(ct_buf)?;
                ct_buf.clear();
                self.record_io();
            }
            if data.is_empty() && flush_sock {
                sock.flush()?;
                self.record_io();
            }
        }
        Ok(())
    }

    fn send_close_notify(&self) -> io::Result<()> {
        let mut ct_buf = Vec::with_capacity(128);
        let mut sock = self.write_sock.lock().unwrap();
        {
            let mut conn = self.conn.lock().unwrap();
            conn.send_close_notify();
            while conn.wants_write() {
                conn.write_tls(&mut ct_buf)?;
            }
        }
        if !ct_buf.is_empty() {
            sock.write_all(&ct_buf)?;
        }
        sock.flush()
    }
}

pub(crate) struct TlsWriteHalf {
    core: Arc<TlsCore>,
    ct_buf: Vec<u8>,
}

impl TlsWriteHalf {
    fn write_all_and_flush(&mut self, data: &[u8], flush_sock: bool) -> io::Result<()> {
        self.core.write_plaintext(data, &mut self.ct_buf, flush_sock)
    }
}

fn ceil_ms(d: Duration) -> u64 {
    let ns = d.as_nanos();
    u64::try_from(ns.saturating_add(999_999) / 1_000_000).unwrap_or(u64::MAX).max(1)
}

#[cfg(not(windows))]
fn rcvtimeo_needs_update(current: Option<Duration>, target: Duration) -> bool {
    let tol = (target / 16).min(Duration::from_secs(5));
    current.is_none_or(|cur| cur > target.saturating_add(tol) || cur < target.saturating_sub(tol))
}

pub(crate) struct TlsReadHalf {
    core: Arc<TlsCore>,
    read_sock: BufReader<SharedTcp>,
    ct_out: Vec<u8>,
    eof: bool,
    closed: Option<Arc<AtomicBool>>,
    #[cfg(not(windows))]
    current_rcvtimeo: Option<Duration>,
}

impl TlsReadHalf {
    fn is_closed(&self) -> bool {
        self.closed.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
    }

    fn remaining_timeout(&self, deadline: Option<Instant>) -> Option<Duration> {
        match deadline {
            Some(dl) => Some(dl.saturating_duration_since(Instant::now())),
            None => self.core.remaining_idle(),
        }
    }

    fn timeout_err(deadline: Option<Instant>) -> io::Error {
        io::Error::new(
            ErrorKind::TimedOut,
            if deadline.is_some() { "batch read timed out" } else { "session idle timeout" },
        )
    }

    // Winsock2 leaves a TCP socket in an indeterminate state after `SO_RCVTIMEO`
    // (`WSAETIMEDOUT`) due to `afd.sys` IRP cancellation, which corrupts TLS 1.3 record
    // framing if reading resumes. Poll non-destructively in <=50 ms slices instead so live
    // Windows sockets never set `SO_RCVTIMEO`.
    #[cfg(windows)]
    fn wait_readable(&self, deadline: Option<Instant>) -> io::Result<()> {
        use std::os::windows::io::AsRawSocket;

        let fd = self.read_sock.get_ref().0.as_raw_socket() as usize;
        loop {
            if self.is_closed() {
                return Err(io::Error::new(ErrorKind::BrokenPipe, "session closed"));
            }
            let slice_ms = match self.remaining_timeout(deadline) {
                Some(rem) if rem.is_zero() => return Err(Self::timeout_err(deadline)),
                Some(rem) => ceil_ms(rem).min(WSAPOLL_SLICE_MS) as i32,
                None => WSAPOLL_SLICE_MS as i32,
            };
            let mut pfd = WsaPollFd { fd, events: POLLRDNORM, revents: 0 };
            // SAFETY: `self.read_sock` holds an `Arc<TcpStream>` keeping `fd` valid for the
            // entire `WSAPoll` call, `WsaPollFd` matches Winsock2 `WSAPOLLFD` (`#[repr(C)]`,
            // `SOCKET = usize`, `short = i16`), and `&mut pfd` points to 1 valid element.
            let rc = unsafe { WSAPoll(&mut pfd, 1, slice_ms) };
            let err = if rc < 0 { Some(io::Error::last_os_error()) } else { None };
            if self.is_closed() {
                return Err(io::Error::new(ErrorKind::BrokenPipe, "session closed"));
            }
            if let Some(err) = err {
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc > 0 {
                return Ok(());
            }
            if matches!(self.remaining_timeout(deadline), Some(rem) if rem.is_zero()) {
                return Err(Self::timeout_err(deadline));
            }
        }
    }

    // Reads decrypted application plaintext while enforcing either a fixed `batch_deadline`
    // (`Some`) or the idle window since the last outbound write or completed inbound batch (`None`).
    // Never calls `core.record_io()` so partial ciphertext, 0-byte TLS records, KeyUpdate, and
    // mid-batch trickles cannot extend deadlines.
    fn read_until(&mut self, out: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.eof {
                return Ok(0);
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return Err(Self::timeout_err(deadline));
            }
            // Drain any plaintext already decrypted inside rustls before blocking on the socket.
            {
                let mut conn = self.core.conn.lock().unwrap();
                match conn.reader().read(out) {
                    Ok(0) => {
                        self.eof = true;
                        return Ok(0);
                    }
                    Ok(n) => return Ok(n),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }

            if self.is_closed() {
                self.eof = true;
                return Ok(0);
            }

            if let Some(rem) = self.remaining_timeout(deadline) {
                if rem.is_zero() {
                    return Err(Self::timeout_err(deadline));
                }
                #[cfg(not(windows))]
                if self.read_sock.buffer().is_empty() {
                    let target = Duration::from_millis(ceil_ms(rem));
                    if rcvtimeo_needs_update(self.current_rcvtimeo, target) {
                        let _ = self.read_sock.get_ref().0.set_read_timeout(Some(target));
                        self.current_rcvtimeo = Some(target);
                    }
                }
            }

            #[cfg(windows)]
            if self.read_sock.buffer().is_empty() {
                self.wait_readable(deadline)?;
            }

            let raw_empty = match self.read_sock.fill_buf() {
                Ok(b) => b.is_empty(),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                #[cfg(not(windows))]
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if self.is_closed() {
                        self.eof = true;
                        return Ok(0);
                    }
                    // Keep the reader alive across long unidirectional writes (e.g. >15 min
                    // backups/restores) when waiting for byte 0 (`deadline == None`) as long as
                    // outbound writes refreshed `last_io_us`; mid-batch reads use a fixed deadline.
                    if let Some(rem) = self.remaining_timeout(deadline) {
                        if !rem.is_zero() {
                            continue;
                        }
                        return Err(Self::timeout_err(deadline));
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            };
            if raw_empty {
                self.eof = true;
                return Ok(0);
            }
            let raw_buf = self.read_sock.buffer();
            let (consumed, got, wants_write, peer_closed) = {
                let mut conn = self.core.conn.lock().unwrap();
                let mut slice = raw_buf;
                let n = conn.read_tls(&mut slice)?;
                let state = conn.process_new_packets().map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
                let got = if state.plaintext_bytes_to_read() > 0 { conn.reader().read(out)? } else { 0 };
                (n, got, conn.wants_write(), state.peer_has_closed())
            };
            self.read_sock.consume(consumed);
            if wants_write {
                self.core.flush_tls_out(&mut self.ct_out, true)?;
            }
            if got > 0 {
                return Ok(got);
            }
            if peer_closed {
                self.eof = true;
                return Ok(0);
            }
            if consumed == 0 {
                return Err(io::Error::new(ErrorKind::InvalidData, "tls reader made no progress"));
            }
        }
    }

    fn read_exact_until(&mut self, mut buf: &mut [u8], deadline: Option<Instant>) -> io::Result<()> {
        while !buf.is_empty() {
            match self.read_until(buf, deadline)? {
                0 => return Err(io::Error::new(ErrorKind::UnexpectedEof, "failed to fill whole buffer")),
                n => buf = &mut buf[n..],
            }
        }
        Ok(())
    }
}

/// Lightweight single-threaded TLS 1.3 transport used during pre-auth before spawning session
/// compression/decompression worker pools.
pub(crate) struct TlsPreAuth {
    io: DeadlineTcp,
    conn: rustls::Connection,
    eof: bool,
}

const MAX_PREAUTH_FRAME: usize = 4096;

impl Read for TlsPreAuth {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.eof {
                return Ok(0);
            }
            match self.conn.reader().read(out) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(0);
                }
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            let n = self.conn.read_tls(&mut self.io)?;
            if n == 0 {
                self.eof = true;
                return Ok(0);
            }
            let state = self.conn.process_new_packets().map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;
            if self.conn.wants_write() {
                let mut ct = Vec::with_capacity(256);
                while self.conn.wants_write() {
                    self.conn.write_tls(&mut ct)?;
                }
                if !ct.is_empty() {
                    self.io.write_all(&ct)?;
                }
            }
            if state.plaintext_bytes_to_read() > 0 {
                let got = self.conn.reader().read(out)?;
                if got > 0 {
                    return Ok(got);
                }
            }
            if state.peer_has_closed() {
                self.eof = true;
                return Ok(0);
            }
        }
    }
}

impl TlsPreAuth {
    pub(crate) fn new(io: DeadlineTcp, conn: rustls::Connection) -> Self {
        Self { io, conn, eof: false }
    }

    fn write_all_plaintext(&mut self, mut data: &[u8]) -> io::Result<()> {
        let mut ct = Vec::with_capacity(data.len() + 64);
        while !data.is_empty() {
            let n = self.conn.writer().write(data)?;
            if n == 0 && !self.conn.wants_write() {
                return Err(io::Error::new(ErrorKind::WriteZero, "tls writer accepted 0 bytes"));
            }
            data = &data[n..];
            ct.clear();
            while self.conn.wants_write() {
                self.conn.write_tls(&mut ct)?;
            }
            if !ct.is_empty() {
                self.io.write_all(&ct)?;
            }
        }
        self.io.flush()
    }

    pub(crate) fn send_msg(&mut self, msg: &Msg) -> Result<()> {
        let mut buf = Vec::with_capacity(256);
        buf.resize(BATCH_HEADER, 0);
        msg::encode(msg, &mut buf);
        let raw_len = (buf.len() - BATCH_HEADER) as u32;
        write_batch_header(&mut buf[..BATCH_HEADER], 0, raw_len, raw_len);
        self.write_all_plaintext(&buf)?;
        Ok(())
    }

    pub(crate) fn recv_msg(&mut self) -> Result<Msg> {
        let mut hdr = [0u8; BATCH_HEADER];
        self.read_exact(&mut hdr)?;
        let (kind, raw_len, enc_len) = parse_batch_header(&hdr)?;
        if kind != 0 || enc_len != raw_len {
            return Err(Error::Protocol("pre-auth message must be uncompressed".into()));
        }
        if raw_len > MAX_PREAUTH_FRAME {
            return Err(Error::Protocol(format!("pre-auth frame too large: {raw_len}")));
        }
        let mut body = vec![0u8; raw_len];
        self.read_exact(&mut body)?;
        decode_single_msg(&body)
    }

    pub(crate) fn into_session(
        self,
        compression: Compression,
        threads: usize,
        read_timeout: Option<Duration>,
    ) -> io::Result<Session> {
        let stream = self.io.into_inner();
        let idle_timeout = configure_session_socket(&stream, read_timeout)?;
        let shared_tcp = SharedTcp(Arc::clone(&stream));
        let core = Arc::new(TlsCore {
            conn: Mutex::new(self.conn),
            write_sock: Mutex::new(BufWriter::with_capacity(IO_BUF_SIZE, shared_tcp.clone())),
            base: Instant::now(),
            last_io_us: AtomicU64::new(0),
            idle_timeout,
        });
        let read = TlsReadHalf {
            core: Arc::clone(&core),
            read_sock: BufReader::with_capacity(IO_BUF_SIZE, shared_tcp),
            ct_out: Vec::with_capacity(1024),
            eof: self.eof,
            closed: None,
            #[cfg(not(windows))]
            current_rcvtimeo: idle_timeout,
        };
        let write = TlsWriteHalf { core: Arc::clone(&core), ct_buf: Vec::with_capacity(IO_BUF_SIZE + 4096) };
        let reader_shutdown = Arc::clone(&stream);
        let writer_shutdown = Arc::clone(&stream);
        Ok(Session {
            reader: MsgReader::parallel(read, reader_shutdown, threads),
            writer: MsgWriter::new(write, writer_shutdown, compression, threads),
            core,
            stream,
        })
    }
}

fn apply_session_read_timeout(stream: &TcpStream, timeout: Option<Duration>) -> io::Result<Option<Duration>> {
    #[cfg(not(windows))]
    {
        stream.set_read_timeout(timeout)?;
        Ok(stream.read_timeout().ok().flatten().or(timeout))
    }
    #[cfg(windows)]
    {
        if matches!(timeout, Some(d) if d.is_zero()) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "cannot set a 0 duration timeout"));
        }
        // Clear any pre-auth `DeadlineTcp` `SO_RCVTIMEO` and keep it unset on live Windows
        // sockets; `TlsReadHalf::wait_readable` enforces `idle_timeout` via `WSAPoll`.
        stream.set_read_timeout(None)?;
        Ok(timeout)
    }
}

fn configure_session_socket(stream: &TcpStream, read_timeout: Option<Duration>) -> io::Result<Option<Duration>> {
    stream.set_nodelay(true).ok();
    // A peer that loses power leaves the connection half-open; keepalive probes end it
    // within KEEPALIVE_IDLE + KEEPALIVE_INTERVAL * KEEPALIVE_PROBES (2 minutes), which
    // frees the server's per-source session for the peer's next run and avoids stalling
    // Windows VSS snapshots or WinRE restores for the full idle timeout.
    #[cfg(unix)]
    {
        use rustix::net::sockopt;
        sockopt::set_socket_keepalive(stream, true).ok();
        sockopt::set_tcp_keepidle(stream, KEEPALIVE_IDLE).ok();
        sockopt::set_tcp_keepintvl(stream, KEEPALIVE_INTERVAL).ok();
        sockopt::set_tcp_keepcnt(stream, KEEPALIVE_PROBES).ok();
    }
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use std::os::windows::io::AsRawSocket;
        use std::ptr::null_mut;

        let fd = stream.as_raw_socket() as usize;
        let ka = TcpKeepalive {
            onoff: 1,
            keepalivetime: KEEPALIVE_IDLE.as_millis() as u32,
            keepaliveinterval: KEEPALIVE_INTERVAL.as_millis() as u32,
        };
        let mut bytes_returned = 0u32;
        // SAFETY: `stream` is a live TCP `SOCKET`, `ka` matches `mstcpip.h::tcp_keepalive` for
        // `SIO_KEEPALIVE_VALS`, and `bytes_returned` is a writable out-parameter for a synchronous call.
        unsafe {
            WSAIoctl(
                fd,
                SIO_KEEPALIVE_VALS,
                (&raw const ka).cast(),
                size_of::<TcpKeepalive>() as u32,
                null_mut(),
                0,
                &mut bytes_returned,
                null_mut(),
                None,
            );
        }
        let keepcnt = KEEPALIVE_PROBES;
        // Best-effort Windows 10 1703+ / Windows 11 probe count for exact 2-minute parity with Linux.
        // SAFETY: `stream` is a live TCP `SOCKET` and `keepcnt` is a 4-byte `DWORD` for `TCP_KEEPCNT`.
        unsafe {
            setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, (&raw const keepcnt).cast(), size_of::<u32>() as i32);
        }
    }
    // Keepalive probes only run while nothing is unacknowledged, and a peer that stops
    // reading keeps acknowledging. Without a send timeout the writer thread would block forever.
    stream.set_write_timeout(Some(WRITE_STALL))?;
    apply_session_read_timeout(stream, read_timeout)
}

// Leaf lock (never held across I/O or other locks) bounding cached batch buffers to `max_inflight`
// slots so 1 MiB batches avoid glibc mmap/munmap churn without unbounded RSS growth.
struct BufPool {
    bufs: Mutex<Vec<Vec<u8>>>,
    max_slots: usize,
}

impl BufPool {
    fn new(max_slots: usize) -> Self {
        Self { bufs: Mutex::new(Vec::with_capacity(max_slots)), max_slots }
    }

    fn take(&self, min_cap: usize) -> Vec<u8> {
        let mut v = {
            let mut guard = self.bufs.lock().unwrap();
            if let Some(idx) = guard.iter().position(|b| b.capacity() >= min_cap) {
                guard.swap_remove(idx)
            } else {
                guard.pop().unwrap_or_else(|| Vec::with_capacity(min_cap))
            }
        };
        v.clear();
        if v.capacity() < min_cap {
            v.reserve(min_cap);
        }
        v
    }

    fn put(&self, mut buf: Vec<u8>) {
        // Allow a single 2x Vec growth past BATCH_TARGET + MAX_MSG (~2 MiB) while still dropping
        // abnormally oversized buffers.
        const MAX_POOLED_BUF_CAP: usize = 4 * 1024 * 1024;
        let cap = buf.capacity();
        if cap == 0 || cap > MAX_POOLED_BUF_CAP {
            return;
        }
        buf.clear();
        let mut guard = self.bufs.lock().unwrap();
        if guard.len() < self.max_slots {
            guard.push(buf);
        }
    }
}

struct BoundedWriteBuf<'a> {
    buf: &'a mut Vec<u8>,
    start: usize,
    max_len: usize,
}

impl<'a> BoundedWriteBuf<'a> {
    fn new(buf: &'a mut Vec<u8>, start: usize, max_len: usize) -> Self {
        assert!(start <= buf.len(), "BoundedWriteBuf start past initialized prefix");
        let end = start.checked_add(max_len).expect("BoundedWriteBuf range overflow");
        assert!(end <= buf.capacity(), "BoundedWriteBuf exceeds Vec capacity");
        Self { buf, start, max_len }
    }
}

// SAFETY: `BoundedWriteBuf::new` enforces `start <= buf.len()` (prefix `0..start` is initialized)
// and `start + max_len <= buf.capacity()`, so `as_mut_ptr()` points to `max_len` writable bytes
// inside `buf`'s allocation, `as_slice()` exposes only initialized bytes within `start..start+max_len`,
// and `filled_until(n)` asserts `n <= max_len` before setting `buf`'s length to `start + n`.
unsafe impl zstd::zstd_safe::WriteBuf for BoundedWriteBuf<'_> {
    fn as_slice(&self) -> &[u8] {
        let end = self.buf.len().min(self.start + self.max_len);
        &self.buf[self.start..end]
    }

    fn capacity(&self) -> usize {
        self.max_len
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        // SAFETY: `self.start <= self.buf.len() <= self.buf.capacity()`, so offsetting by
        // `self.start` stays within (or one past the end of) `self.buf`'s allocation.
        unsafe { self.buf.as_mut_ptr().add(self.start) }
    }

    /// # Safety
    /// Callers must have initialized `self.start..self.start + n` with `n <= self.max_len`.
    unsafe fn filled_until(&mut self, n: usize) {
        assert!(n <= self.max_len, "zstd filled past BoundedWriteBuf limit");
        // SAFETY: Prefix `0..self.start` was already initialized before construction, the
        // `WriteBuf::filled_until` contract guarantees `self.start..self.start + n` is now
        // initialized, and `self.start + n <= self.start + self.max_len <= self.buf.capacity()`.
        unsafe { self.buf.set_len(self.start + n) };
    }
}

fn take_batch_buf(pool: &BufPool) -> Vec<u8> {
    let mut v = pool.take(BATCH_HEADER + BATCH_TARGET + 1024);
    v.resize(BATCH_HEADER, 0);
    v
}

fn write_batch_header(dst: &mut [u8], kind: u8, raw_len: u32, enc_len: u32) {
    dst[0] = kind;
    dst[1..5].copy_from_slice(&raw_len.to_le_bytes());
    dst[5..9].copy_from_slice(&enc_len.to_le_bytes());
}

fn parse_batch_header(hdr: &[u8; BATCH_HEADER]) -> Result<(u8, usize, usize)> {
    let kind = hdr[0];
    let raw_len = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let enc_len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
    if raw_len == 0 || enc_len == 0 || raw_len > MAX_BATCH_RAW || enc_len > raw_len {
        return Err(Error::Protocol(format!("bad batch header: raw {raw_len}, encoded {enc_len}")));
    }
    match kind {
        0 if enc_len == raw_len => Ok((0, raw_len, enc_len)),
        1 => Ok((1, raw_len, enc_len)),
        _ => Err(Error::Protocol(format!("bad batch kind {kind}"))),
    }
}

fn decode_single_msg(batch: &[u8]) -> Result<Msg> {
    if batch.len() < 4 {
        return Err(Error::Protocol("truncated message length".into()));
    }
    let len = u32::from_le_bytes(batch[..4].try_into().unwrap()) as usize;
    if len > MAX_MSG || len != batch.len() - 4 {
        return Err(Error::Protocol(format!("bad pre-auth message length {len}")));
    }
    msg::decode(&batch[4..]).map_err(|e| Error::Protocol(format!("bad message: {e}")))
}

struct WState {
    written: u64,
    error: Option<(ErrorKind, String)>,
}

struct WShared {
    state: Mutex<WState>,
    cv: Condvar,
    compression: AtomicU8,
    raw_until: AtomicU64,
    closed: AtomicBool,
    pool: BufPool,
}

struct WriteJob {
    seq: u64,
    /// First `BATCH_HEADER` bytes are reserved so the raw path prepends the header in place.
    buf: Vec<u8>,
}

fn encode_batch(mut job: WriteJob, shared: &WShared, z: &mut Option<zstd::bulk::Compressor<'static>>) -> Vec<u8> {
    let raw_len = job.buf.len() - BATCH_HEADER;
    let level = Compression::from_u8(shared.compression.load(Ordering::Relaxed)).level();
    let try_compress =
        level.is_some() && raw_len >= MIN_COMPRESS && job.seq >= shared.raw_until.load(Ordering::Relaxed);
    if let (true, Some(lvl)) = (try_compress, level) {
        if z.is_none()
            && let Ok(c) = zstd::bulk::Compressor::new(lvl)
        {
            *z = Some(c);
        }
        if let Some(comp) = z.as_mut() {
            let limit = raw_len - raw_len * 3 / 100;
            let mut out = shared.pool.take(BATCH_HEADER + limit);
            out.resize(BATCH_HEADER, 0);
            let res = comp.set_compression_level(lvl).and_then(|_| {
                comp.compress_to_buffer(
                    &job.buf[BATCH_HEADER..],
                    &mut BoundedWriteBuf::new(&mut out, BATCH_HEADER, limit - 1),
                )
            });
            match res {
                Ok(n) if n < limit => {
                    write_batch_header(&mut out[..BATCH_HEADER], 1, raw_len as u32, n as u32);
                    shared.pool.put(job.buf);
                    return out;
                }
                _ => {
                    shared.pool.put(out);
                    shared.raw_until.fetch_max(job.seq + 1 + RAW_PAUSE_BATCHES, Ordering::Relaxed);
                }
            }
        }
    }
    write_batch_header(&mut job.buf[..BATCH_HEADER], 0, raw_len as u32, raw_len as u32);
    job.buf
}

fn writer_thread(mut tw: TlsWriteHalf, results: Receiver<(u64, Vec<u8>)>, shared: Arc<WShared>) {
    let mut pending: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut next = 0u64;
    loop {
        if shared.closed.load(Ordering::Acquire) {
            return;
        }
        while let Some(data) = pending.remove(&next) {
            if shared.closed.load(Ordering::Acquire) {
                return;
            }
            let flush = !pending.contains_key(&(next + 1));
            let r = tw.write_all_and_flush(&data, flush);
            shared.pool.put(data);
            let mut st = shared.state.lock().unwrap();
            if let Err(e) = r {
                st.error.get_or_insert_with(|| (e.kind(), format!("send failed: {e}")));
                shared.cv.notify_all();
                return;
            }
            next += 1;
            st.written = next;
            shared.cv.notify_all();
        }
        match results.recv() {
            Ok((seq, data)) => {
                pending.insert(seq, data);
            }
            Err(_) => return,
        }
    }
}

pub struct MsgWriter {
    batch: Vec<u8>,
    next_seq: u64,
    max_inflight: u64,
    shared: Arc<WShared>,
    shutdown_sock: Arc<TcpStream>,
    clean_close: bool,
    jobs: Option<SyncSender<WriteJob>>,
    threads: Vec<JoinHandle<()>>,
}

impl MsgWriter {
    fn new(tw: TlsWriteHalf, shutdown_sock: Arc<TcpStream>, compression: Compression, threads: usize) -> MsgWriter {
        let threads = threads.clamp(1, MAX_CODEC_THREADS);
        let max_inflight = threads as u64 * 2 + 2;
        let shared = Arc::new(WShared {
            state: Mutex::new(WState { written: 0, error: None }),
            cv: Condvar::new(),
            compression: AtomicU8::new(compression.to_u8()),
            raw_until: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            pool: BufPool::new(max_inflight as usize),
        });
        let (job_tx, job_rx) = mpsc::sync_channel::<WriteJob>(threads * 2);
        let job_rx = Arc::new(Mutex::new(job_rx));
        let (res_tx, res_rx) = mpsc::channel();
        let mut handles = Vec::with_capacity(threads + 1);
        for _ in 0..threads {
            let rx = job_rx.clone();
            let tx = res_tx.clone();
            let sh = shared.clone();
            handles.push(std::thread::spawn(move || {
                let mut z: Option<zstd::bulk::Compressor<'static>> = None;
                loop {
                    if sh.closed.load(Ordering::Acquire) {
                        return;
                    }
                    let job = match rx.lock().unwrap().recv() {
                        Ok(j) => j,
                        Err(_) => return,
                    };
                    if sh.closed.load(Ordering::Acquire) {
                        sh.pool.put(job.buf);
                        return;
                    }
                    let seq = job.seq;
                    let enc = encode_batch(job, &sh, &mut z);
                    if tx.send((seq, enc)).is_err() {
                        return;
                    }
                }
            }));
        }
        drop(res_tx);
        let sh = shared.clone();
        handles.push(std::thread::spawn(move || writer_thread(tw, res_rx, sh)));
        let batch = take_batch_buf(&shared.pool);
        MsgWriter {
            batch,
            next_seq: 0,
            max_inflight,
            shared,
            shutdown_sock,
            clean_close: false,
            jobs: Some(job_tx),
            threads: handles,
        }
    }

    pub fn set_compression(&self, mode: Compression) {
        self.shared.compression.store(mode.to_u8(), Ordering::Relaxed);
        self.shared.raw_until.store(0, Ordering::Relaxed);
    }

    fn check(&self) -> Result<()> {
        match &self.shared.state.lock().unwrap().error {
            Some((kind, msg)) => Err(Error::Io(io::Error::new(*kind, msg.clone()))),
            None => Ok(()),
        }
    }

    fn submit(&mut self) -> Result<()> {
        if self.batch.len() <= BATCH_HEADER {
            return Ok(());
        }
        {
            let mut st = self.shared.state.lock().unwrap();
            while st.error.is_none() && self.next_seq - st.written >= self.max_inflight {
                st = self.shared.cv.wait(st).unwrap();
            }
        }
        self.check()?;
        let buf = std::mem::replace(&mut self.batch, take_batch_buf(&self.shared.pool));
        let job = WriteJob { seq: self.next_seq, buf };
        self.next_seq += 1;
        self.jobs.as_ref().expect("writer finished").send(job).map_err(|_| {
            self.check().err().unwrap_or_else(|| Error::Io(io::Error::new(ErrorKind::BrokenPipe, "writer stopped")))
        })
    }

    pub fn send(&mut self, m: &Msg) -> Result<()> {
        self.check()?;
        let prev_len = self.batch.len();
        msg::encode(m, &mut self.batch);
        let msg_len = self.batch.len() - prev_len - 4;
        if msg_len > MAX_MSG {
            self.batch.truncate(prev_len);
            return Err(Error::Protocol(format!("outgoing message length {msg_len} exceeds {MAX_MSG}")));
        }
        if self.batch.len() - BATCH_HEADER >= BATCH_TARGET {
            self.submit()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.submit()?;
        let mut st = self.shared.state.lock().unwrap();
        while st.error.is_none() && st.written < self.next_seq {
            st = self.shared.cv.wait(st).unwrap();
        }
        drop(st);
        self.check()
    }

    pub fn send_now(&mut self, m: &Msg) -> Result<()> {
        self.send(m)?;
        self.flush()
    }
}

impl Drop for MsgWriter {
    fn drop(&mut self) {
        if !self.clean_close {
            self.shared.closed.store(true, Ordering::Release);
            // Unblock writer_thread immediately if a stalled peer filled the send buffer.
            // On Windows, set a 50ms timeout BEFORE `CancelIoEx` so any `send()` entered after
            // `CancelIoEx` returns is bounded instead of blocking for `WRITE_STALL`.
            #[cfg(windows)]
            let _ = self.shutdown_sock.set_write_timeout(Some(SHUTDOWN_IO_TIMEOUT));
            let _ = self.shutdown_sock.shutdown(Shutdown::Both);
            #[cfg(windows)]
            cancel_socket_io(&self.shutdown_sock);
        }
        self.jobs.take();
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
struct SyncReader {
    stream: Box<dyn Read + Send>,
    enc: Vec<u8>,
    unzstd: Option<zstd::bulk::Decompressor<'static>>,
}

#[cfg(any(test, feature = "test-support"))]
impl SyncReader {
    fn next_batch(&mut self, out: &mut Vec<u8>) -> Result<()> {
        let mut hdr = [0u8; BATCH_HEADER];
        self.stream.read_exact(&mut hdr)?;
        let (kind, raw_len, enc_len) = parse_batch_header(&hdr)?;
        self.enc.resize(enc_len, 0);
        self.stream.read_exact(&mut self.enc)?;
        match kind {
            0 => std::mem::swap(out, &mut self.enc),
            1 => {
                out.clear();
                out.reserve(raw_len);
                if self.unzstd.is_none() {
                    self.unzstd = Some(zstd::bulk::Decompressor::new()?);
                }
                let n = self
                    .unzstd
                    .as_mut()
                    .unwrap()
                    .decompress_to_buffer(&self.enc, &mut BoundedWriteBuf::new(out, 0, raw_len))
                    .map_err(|e| Error::Protocol(format!("zstd: {e}")))?;
                if n != raw_len {
                    return Err(Error::Protocol("batch decompressed to the wrong length".into()));
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

struct RState {
    consumed: u64,
    closed: bool,
}

struct RShared {
    state: Mutex<RState>,
    cv: Condvar,
    closed: Arc<AtomicBool>,
    pool: BufPool,
}

struct ReadJob {
    seq: u64,
    raw_len: usize,
    payload: Vec<u8>,
}

struct ParallelReader {
    next_seq: u64,
    pending: BTreeMap<u64, Result<Vec<u8>>>,
    res_rx: Receiver<(u64, Result<Vec<u8>>)>,
    shared: Arc<RShared>,
    shutdown_sock: Arc<TcpStream>,
    clean_close: bool,
    threads: Vec<JoinHandle<()>>,
}

fn tls_reader_thread(
    mut tr: TlsReadHalf,
    job_tx: SyncSender<ReadJob>,
    res_tx: Sender<(u64, Result<Vec<u8>>)>,
    shared: Arc<RShared>,
    max_inflight: u64,
) {
    let mut seq = 0u64;
    let mut hdr = [0u8; BATCH_HEADER];
    loop {
        {
            let mut st = shared.state.lock().unwrap();
            while !st.closed && seq - st.consumed >= max_inflight {
                st = shared.cv.wait(st).unwrap();
            }
            if st.closed {
                return;
            }
        }
        if shared.closed.load(Ordering::Acquire) {
            return;
        }
        let first_n = match tr.read_until(&mut hdr, None) {
            Ok(0) => {
                if !shared.closed.load(Ordering::Acquire) {
                    let _ = res_tx.send((
                        seq,
                        Err(Error::Io(io::Error::new(ErrorKind::UnexpectedEof, "failed to fill whole buffer"))),
                    ));
                }
                return;
            }
            Ok(n) => n,
            Err(e) => {
                if !shared.closed.load(Ordering::Acquire) {
                    let _ = res_tx.send((seq, Err(Error::Io(e))));
                }
                return;
            }
        };
        let batch_deadline = tr.core.idle_timeout.map(|t| Instant::now() + t);
        if first_n < BATCH_HEADER
            && let Err(e) = tr.read_exact_until(&mut hdr[first_n..], batch_deadline)
        {
            if !shared.closed.load(Ordering::Acquire) {
                let _ = res_tx.send((seq, Err(Error::Io(e))));
            }
            return;
        }
        let (kind, raw_len, enc_len) = match parse_batch_header(&hdr) {
            Ok(v) => v,
            Err(e) => {
                let _ = res_tx.send((seq, Err(e)));
                return;
            }
        };
        if shared.closed.load(Ordering::Acquire) {
            return;
        }
        let mut payload = shared.pool.take(enc_len);
        payload.resize(enc_len, 0);
        if let Err(e) = tr.read_exact_until(&mut payload, batch_deadline) {
            shared.pool.put(payload);
            if !shared.closed.load(Ordering::Acquire) {
                let _ = res_tx.send((seq, Err(Error::Io(e))));
            }
            return;
        }
        // Only record inbound I/O once a complete batch finishes so partial ciphertext,
        // 0-byte TLS records, KeyUpdate, and mid-batch trickles cannot extend `idle_timeout`.
        tr.core.record_io();
        if kind == 0 {
            if res_tx.send((seq, Ok(payload))).is_err() {
                return;
            }
        } else if job_tx.send(ReadJob { seq, raw_len, payload }).is_err() {
            return;
        }
        seq += 1;
    }
}

impl ParallelReader {
    fn recycle(&self, buf: Vec<u8>) {
        self.shared.pool.put(buf);
    }

    fn recv_batch(&mut self, timeout: Option<Duration>) -> Result<Vec<u8>> {
        let deadline = timeout.map(|t| Instant::now() + t);
        loop {
            if let Some(res) = self.pending.remove(&self.next_seq) {
                self.next_seq += 1;
                let mut st = self.shared.state.lock().unwrap();
                st.consumed = self.next_seq;
                self.shared.cv.notify_all();
                return res;
            }
            let (seq, res) = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(Error::Io(io::Error::new(ErrorKind::TimedOut, "reader timed out")));
                    }
                    match self.res_rx.recv_timeout(rem) {
                        Ok(item) => item,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            return Err(Error::Io(io::Error::new(ErrorKind::TimedOut, "reader timed out")));
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return Err(Error::Io(io::Error::new(ErrorKind::UnexpectedEof, "reader stopped")));
                        }
                    }
                }
                None => match self.res_rx.recv() {
                    Ok(item) => item,
                    Err(_) => return Err(Error::Io(io::Error::new(ErrorKind::UnexpectedEof, "reader stopped"))),
                },
            };
            self.pending.insert(seq, res);
        }
    }
}

impl Drop for ParallelReader {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Release);
        {
            let mut st = self.shared.state.lock().unwrap();
            st.closed = true;
            self.shared.cv.notify_all();
        }
        // On abnormal drop, shut down both directions so tls_reader_thread wakes whether
        // blocked in TCP read() or in flush_tls_out() write() (e.g. TLS 1.3 KeyUpdate).
        let how = if self.clean_close { Shutdown::Read } else { Shutdown::Both };
        #[cfg(windows)]
        {
            // Winsock `shutdown` does not unblock a pending `recv()`. Setting a 50ms timeout
            // BEFORE `CancelIoEx` guarantees both already-blocked reads (cancelled immediately)
            // and reads entered after `CancelIoEx` (bounded by 50ms) terminate cleanly.
            let _ = self.shutdown_sock.set_read_timeout(Some(SHUTDOWN_IO_TIMEOUT));
            if !self.clean_close {
                let _ = self.shutdown_sock.set_write_timeout(Some(SHUTDOWN_IO_TIMEOUT));
            }
        }
        let _ = self.shutdown_sock.shutdown(how);
        #[cfg(windows)]
        cancel_socket_io(&self.shutdown_sock);
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

enum ReaderBackend {
    #[cfg(any(test, feature = "test-support"))]
    Sync(SyncReader),
    Parallel(ParallelReader),
}

pub struct MsgReader {
    backend: ReaderBackend,
    batch: Vec<u8>,
    pos: usize,
}

impl MsgReader {
    /// Synchronous batch/message reader over any byte source (fuzzing, unit tests).
    #[cfg(any(test, feature = "test-support"))]
    pub fn plain(r: impl Read + Send + 'static) -> MsgReader {
        MsgReader {
            backend: ReaderBackend::Sync(SyncReader { stream: Box::new(r), enc: Vec::new(), unzstd: None }),
            batch: Vec::new(),
            pos: 0,
        }
    }

    fn parallel(mut tr: TlsReadHalf, shutdown_sock: Arc<TcpStream>, threads: usize) -> MsgReader {
        let threads = threads.clamp(1, MAX_CODEC_THREADS);
        let max_inflight = threads as u64 * 2 + 2;
        let closed = Arc::new(AtomicBool::new(false));
        tr.closed = Some(Arc::clone(&closed));
        let shared = Arc::new(RShared {
            state: Mutex::new(RState { consumed: 0, closed: false }),
            cv: Condvar::new(),
            closed,
            pool: BufPool::new(max_inflight as usize),
        });
        let (job_tx, job_rx) = mpsc::sync_channel::<ReadJob>(threads * 2);
        let job_rx = Arc::new(Mutex::new(job_rx));
        let (res_tx, res_rx) = mpsc::channel();
        let mut handles = Vec::with_capacity(threads + 1);
        for _ in 0..threads {
            let rx = job_rx.clone();
            let tx = res_tx.clone();
            let sh = shared.clone();
            handles.push(std::thread::spawn(move || {
                let mut z: Option<zstd::bulk::Decompressor<'static>> = None;
                loop {
                    if sh.closed.load(Ordering::Acquire) {
                        return;
                    }
                    let job = match rx.lock().unwrap().recv() {
                        Ok(j) => j,
                        Err(_) => return,
                    };
                    if sh.closed.load(Ordering::Acquire) {
                        sh.pool.put(job.payload);
                        return;
                    }
                    let decomp = match z.as_mut() {
                        Some(d) => Ok(d),
                        None => zstd::bulk::Decompressor::new()
                            .map(|d| z.insert(d))
                            .map_err(|e| Error::Protocol(format!("zstd: {e}"))),
                    };
                    let res = match decomp {
                        Ok(d) => {
                            let mut out = sh.pool.take(job.raw_len);
                            let r = d.decompress_to_buffer(
                                &job.payload,
                                &mut BoundedWriteBuf::new(&mut out, 0, job.raw_len),
                            );
                            match r {
                                Ok(n) if n == job.raw_len => Ok(out),
                                Ok(_) => {
                                    sh.pool.put(out);
                                    Err(Error::Protocol("batch decompressed to the wrong length".into()))
                                }
                                Err(e) => {
                                    sh.pool.put(out);
                                    Err(Error::Protocol(format!("zstd: {e}")))
                                }
                            }
                        }
                        Err(e) => Err(e),
                    };
                    sh.pool.put(job.payload);
                    if tx.send((job.seq, res)).is_err() {
                        return;
                    }
                }
            }));
        }
        let sh = shared.clone();
        handles.push(std::thread::spawn(move || tls_reader_thread(tr, job_tx, res_tx, sh, max_inflight)));
        MsgReader {
            backend: ReaderBackend::Parallel(ParallelReader {
                next_seq: 0,
                pending: BTreeMap::new(),
                res_rx,
                shared,
                shutdown_sock,
                clean_close: false,
                threads: handles,
            }),
            batch: Vec::new(),
            pos: 0,
        }
    }

    fn mark_clean_close(&mut self) {
        match &mut self.backend {
            #[cfg(any(test, feature = "test-support"))]
            ReaderBackend::Sync(_) => {}
            ReaderBackend::Parallel(pr) => pr.clean_close = true,
        }
    }

    fn read_batch(&mut self, timeout: Option<Duration>) -> Result<()> {
        self.pos = 0;
        match &mut self.backend {
            #[cfg(any(test, feature = "test-support"))]
            ReaderBackend::Sync(sr) => {
                self.batch.clear();
                sr.next_batch(&mut self.batch)?;
            }
            ReaderBackend::Parallel(pr) => {
                let old = std::mem::take(&mut self.batch);
                pr.recycle(old);
                self.batch = pr.recv_batch(timeout)?;
            }
        }
        Ok(())
    }

    fn decode_next_in_batch(&mut self) -> Result<Msg> {
        let rest = &self.batch[self.pos..];
        if rest.len() < 4 {
            return Err(Error::Protocol("truncated message length".into()));
        }
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        if len > MAX_MSG || len > rest.len() - 4 {
            return Err(Error::Protocol(format!("bad message length {len}")));
        }
        let m = msg::decode(&rest[4..4 + len]).map_err(|e| Error::Protocol(format!("bad message: {e}")))?;
        self.pos += 4 + len;
        Ok(m)
    }

    pub fn recv(&mut self) -> Result<Msg> {
        if self.pos >= self.batch.len() {
            self.read_batch(None)?;
        }
        self.decode_next_in_batch()
    }

    pub fn recv_timeout(&mut self, timeout: Duration) -> Result<Msg> {
        if self.pos >= self.batch.len() {
            self.read_batch(Some(timeout))?;
        }
        self.decode_next_in_batch()
    }

    pub fn expect(&mut self) -> Result<Msg> {
        match self.recv()? {
            Msg::Error { code, message } => Err(Error::Remote { code, message }),
            m => Ok(m),
        }
    }
}

pub enum RestoreChunk {
    Extent { offset: u64, data: Vec<u8>, hashes: Vec<[u8; 16]> },
    Discard { offset: u64, len: u64 },
}

pub enum RestoreStreamOutcome<E> {
    Done,
    SinkError(E),
    Unexpected(Msg),
}

pub struct Session {
    pub reader: MsgReader,
    pub writer: MsgWriter,
    core: Arc<TlsCore>,
    stream: Arc<TcpStream>,
}

impl Session {
    pub fn close(mut self) -> Result<()> {
        self.writer.flush()?;
        let _ = self.core.send_close_notify();
        self.stream.shutdown(Shutdown::Write).ok();
        self.writer.clean_close = true;
        self.reader.mark_clean_close();
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn call(&mut self, msg: &Msg) -> Result<Msg> {
        self.writer.send_now(msg)?;
        self.reader.expect()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn call_raw(&mut self, msg: &Msg) -> Result<Msg> {
        self.writer.send_now(msg)?;
        self.reader.recv()
    }

    pub fn try_recover_remote_err(&mut self, err: &Error) -> Option<(ErrorCode, String)> {
        let broken = matches!(
            err,
            Error::Io(ioe)
                if matches!(
                    ioe.kind(),
                    ErrorKind::BrokenPipe
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::UnexpectedEof
                )
        );
        if broken && let Ok(Msg::Error { code, message }) = self.reader.recv_timeout(RECOVER_ERR_TIMEOUT) {
            return Some((code, message));
        }
        None
    }

    /// On peer-closed write errors, checks whether the server already queued a structured
    /// `Msg::Error` before closing so callers surface the real `ErrorCode` rather than `BrokenPipe`.
    pub fn recover_write_err(&mut self, err: Error) -> (ErrorCode, String) {
        if let Some(remote) = self.try_recover_remote_err(&err) {
            return remote;
        }
        (err.error_code(), format!("sending block data: {err}"))
    }

    /// Sends `msg` and reads the reply via `expect`, recovering any queued server `Msg::Error`
    /// if the write fails because the server closed the connection after sending an error.
    pub fn call_or_recover(&mut self, msg: &Msg) -> Result<Msg> {
        if let Err(e) = self.writer.send_now(msg) {
            if let Some((code, message)) = self.try_recover_remote_err(&e) {
                return Err(Error::Remote { code, message });
            }
            return Err(e);
        }
        self.reader.expect()
    }

    /// Sends `Msg::Abort` and waits up to `timeout` for clean server EOF so callers only treat
    /// the abort as complete once `strata-netd`/`strata-zfsd` have finished rollback and released
    /// the per-source session slot.
    pub fn abort_and_wait(&mut self, timeout: Duration) -> Result<()> {
        self.writer.send_now(&Msg::Abort)?;
        match self.reader.recv_timeout(timeout) {
            Err(Error::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => Ok(()),
            Ok(Msg::Error { code, message }) => Err(Error::Remote { code, message }),
            Ok(other) => Err(Error::Protocol(format!("unexpected reply to Abort: {other:?}"))),
            Err(e) => Err(e),
        }
    }

    pub fn forward_restore_stream<E>(
        &mut self,
        on_chunk: impl FnMut(RestoreChunk) -> std::result::Result<(), E>,
    ) -> Result<RestoreStreamOutcome<E>> {
        self.forward_restore_stream_with(|r| r.recv(), on_chunk)
    }

    pub fn forward_restore_stream_with<R, E>(
        &mut self,
        mut recv_fn: impl FnMut(&mut MsgReader) -> std::result::Result<Msg, R>,
        mut on_chunk: impl FnMut(RestoreChunk) -> std::result::Result<(), E>,
    ) -> std::result::Result<RestoreStreamOutcome<E>, R>
    where
        R: From<Error>,
    {
        loop {
            match recv_fn(&mut self.reader)? {
                Msg::Extent { offset, data, hashes } => {
                    if data.is_empty() || hashes.is_empty() {
                        return Err(Error::Protocol("zero-length restore extent".into()).into());
                    }
                    if let Err(e) = on_chunk(RestoreChunk::Extent { offset, data, hashes }) {
                        return Ok(RestoreStreamOutcome::SinkError(e));
                    }
                }
                Msg::Discard { offset, len } => {
                    if len == 0 {
                        return Err(Error::Protocol("zero-length restore discard".into()).into());
                    }
                    if let Err(e) = on_chunk(RestoreChunk::Discard { offset, len }) {
                        return Ok(RestoreStreamOutcome::SinkError(e));
                    }
                }
                Msg::RestoreDone => return Ok(RestoreStreamOutcome::Done),
                other => return Ok(RestoreStreamOutcome::Unexpected(other)),
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BusyBackoff {
    attempt: u32,
    max_retries: u32,
    exponential: bool,
    jitter_fraction: f64,
    scale: f64,
}

impl BusyBackoff {
    pub fn backup(scale: f64) -> Self {
        Self { attempt: 0, max_retries: 40, exponential: false, jitter_fraction: 0.5, scale: scale.max(0.0) }
    }

    pub fn restore(scale: f64) -> Self {
        Self { attempt: 0, max_retries: 20, exponential: true, jitter_fraction: 0.25, scale: scale.max(0.0) }
    }

    pub fn next_delay(&mut self, retry_after_ms: u32) -> Option<Duration> {
        if self.attempt >= self.max_retries {
            return None;
        }
        let clamped_ms = u64::from(retry_after_ms.clamp(50, 60_000));
        let base_ms =
            if self.exponential { (250u64 << self.attempt.min(5)).min(5_000).min(clamped_ms) } else { clamped_ms };
        self.attempt += 1;
        let jitter = crate::crypto::random32()[0] as f64 / 255.0 * self.jitter_fraction;
        Some(Duration::from_secs_f64(base_ms as f64 / 1000.0 * (1.0 + jitter) * self.scale))
    }

    pub fn retry<T, E>(
        &mut self,
        mut attempt: impl FnMut() -> std::result::Result<std::result::Result<T, u32>, E>,
        mut on_wait: impl FnMut(Duration, u32) -> std::result::Result<(), E>,
        on_exhausted: impl FnOnce(u32) -> E,
    ) -> std::result::Result<T, E> {
        loop {
            match attempt()? {
                Ok(v) => return Ok(v),
                Err(retry_after_ms) => {
                    let Some(wait) = self.next_delay(retry_after_ms) else {
                        return Err(on_exhausted(retry_after_ms));
                    };
                    on_wait(wait, self.attempt)?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Ed25519Seed, client_tls_config, server_tls_config};
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, Connection, ServerConnection};
    use std::net::TcpListener;

    fn tls_pair(c_mode: Compression, s_mode: Compression) -> (Session, Session) {
        tls_pair_with_timeouts(c_mode, s_mode, None, None)
    }

    fn tls_pair_with_timeouts(
        c_mode: Compression,
        s_mode: Compression,
        c_timeout: Option<Duration>,
        s_timeout: Option<Duration>,
    ) -> (Session, Session) {
        let srv_seed = Ed25519Seed::generate();
        let srv_pk = srv_seed.public_key();
        let scfg = server_tls_config(srv_pk, move |m| Ok(srv_seed.sign(m)));
        let ccfg = client_tls_config(srv_pk);

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let st = std::thread::spawn(move || {
            let (tcp, _) = l.accept().unwrap();
            let mut io = DeadlineTcp::new(tcp, deadline);
            let mut conn = Connection::Server(ServerConnection::new(scfg).unwrap());
            while conn.is_handshaking() {
                conn.complete_io(&mut io).unwrap();
            }
            TlsPreAuth::new(io, conn).into_session(s_mode, 2, s_timeout).unwrap()
        });
        let ctcp = TcpStream::connect(addr).unwrap();
        let mut cio = DeadlineTcp::new(ctcp, deadline);
        let mut cconn =
            Connection::Client(ClientConnection::new(ccfg, ServerName::try_from("strata.local").unwrap()).unwrap());
        while cconn.is_handshaking() {
            cconn.complete_io(&mut cio).unwrap();
        }
        assert_eq!(cconn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(cconn.negotiated_key_exchange_group().map(|g| g.name()), Some(rustls::NamedGroup::X25519MLKEM768));
        assert_eq!(
            cconn.negotiated_cipher_suite().map(|c| c.suite()),
            Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        let cs = TlsPreAuth::new(cio, cconn).into_session(c_mode, 2, c_timeout).unwrap();
        (cs, st.join().unwrap())
    }

    #[test]
    fn tls_parallel_roundtrip_and_profiles() {
        let (mut a, mut b) = tls_pair(Compression::Fast, Compression::Wan);
        let mut sent = Vec::new();
        for i in 0..80u32 {
            let data: Vec<u8> = if i % 3 == 0 {
                (0..msg::ZFS_CHUNK).map(|x| (x % 7) as u8).collect()
            } else {
                (0..40_000u32).map(|x| (x.wrapping_mul(2_654_435_761) >> 13) as u8 ^ i as u8).collect()
            };
            sent.push(data);
        }
        let s2 = sent.clone();
        let t = std::thread::spawn(move || {
            for (idx, d) in s2.into_iter().enumerate() {
                if idx == 40 {
                    a.writer.set_compression(Compression::Off);
                }
                a.writer.send(&Msg::ZfsChunk(d)).unwrap();
            }
            a.writer.send(&Msg::Checkpoint { seq: 1 }).unwrap();
            a.close().unwrap();
        });
        for d in sent {
            assert_eq!(b.reader.recv().unwrap(), Msg::ZfsChunk(d));
        }
        assert_eq!(b.reader.recv().unwrap(), Msg::Checkpoint { seq: 1 });
        assert!(b.reader.recv().is_err());
        t.join().unwrap();
    }

    #[test]
    fn drop_and_close_against_silent_peer_do_not_hang() {
        let (a, _peer_held_open) = tls_pair(Compression::Fast, Compression::Fast);
        let t0 = Instant::now();
        drop(a);
        assert!(t0.elapsed() < Duration::from_secs(2), "abnormal drop hung: {:?}", t0.elapsed());

        let (a2, _peer_held_open2) = tls_pair(Compression::Fast, Compression::Fast);
        let t1 = Instant::now();
        a2.close().unwrap();
        assert!(t1.elapsed() < Duration::from_secs(2), "clean close hung: {:?}", t1.elapsed());
    }

    #[test]
    fn busy_backoff_bounds_and_exhaustion() {
        let mut b = BusyBackoff::backup(1.0);
        for i in 1..=40 {
            let d = b.next_delay(1_000).unwrap();
            assert_eq!(b.attempt, i);
            assert!(d >= Duration::from_millis(1_000) && d <= Duration::from_millis(1_501));
        }
        assert!(b.next_delay(1_000).is_none());

        // Wire retry_after_ms is clamped to [50ms, 60_000ms] so peers cannot spin or stall backups.
        let mut clamped = BusyBackoff::backup(1.0);
        let min_d = clamped.next_delay(0).unwrap();
        assert!(min_d >= Duration::from_millis(50) && min_d <= Duration::from_millis(76));
        let max_d = clamped.next_delay(u32::MAX).unwrap();
        assert!(max_d >= Duration::from_millis(60_000) && max_d <= Duration::from_millis(90_001));

        let mut r = BusyBackoff::restore(1.0);
        for i in 1..=20 {
            let d = r.next_delay(30_000).unwrap();
            assert_eq!(r.attempt, i);
            let expected_base = (250u64 << (i - 1).min(5)).min(5_000);
            assert!(d >= Duration::from_millis(expected_base));
            assert!(d <= Duration::from_millis(expected_base * 125 / 100 + 2));
        }
        assert!(r.next_delay(30_000).is_none());
    }

    #[test]
    fn incompressible_batches_pause_and_off_skips_compression() {
        assert_eq!("OFF".parse::<Compression>().unwrap(), Compression::Off);
        assert_eq!("Fast".parse::<Compression>().unwrap(), Compression::Fast);
        assert_eq!("wan".parse::<Compression>().unwrap(), Compression::Wan);
        assert!("bogus".parse::<Compression>().is_err());
        assert_eq!(Compression::Wan.to_string(), "wan");

        let shared = WShared {
            state: Mutex::new(WState { written: 0, error: None }),
            cv: Condvar::new(),
            compression: AtomicU8::new(Compression::Off.to_u8()),
            raw_until: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            pool: BufPool::new(4),
        };
        let mut z: Option<zstd::bulk::Compressor<'static>> = None;
        let zeros_off = encode_batch(WriteJob { seq: 0, buf: vec![0u8; BATCH_HEADER + 100_000] }, &shared, &mut z);
        assert_eq!(zeros_off[0], 0, "Compression::Off never compresses");
        assert!(z.is_none(), "Compressor must stay lazily uninitialized until first compressed attempt");

        shared.compression.store(Compression::Fast.to_u8(), Ordering::Relaxed);
        let mut noise = vec![0u8; BATCH_HEADER + 100_000];
        getrandom::fill(&mut noise[BATCH_HEADER..]).unwrap();
        let out = encode_batch(WriteJob { seq: 5, buf: noise }, &shared, &mut z);
        assert_eq!(out[0], 0);
        assert!(z.is_some());
        assert_eq!(shared.raw_until.load(Ordering::Relaxed), 5 + 1 + RAW_PAUSE_BATCHES);

        let zeros = encode_batch(WriteJob { seq: 10, buf: vec![0u8; BATCH_HEADER + 100_000] }, &shared, &mut z);
        assert_eq!(zeros[0], 0, "paused batches go raw");

        let zeros = encode_batch(WriteJob { seq: 70, buf: vec![0u8; BATCH_HEADER + 100_000] }, &shared, &mut z);
        assert_eq!(zeros[0], 1, "compression probes again after the pause");
    }

    #[test]
    fn preauth_rejects_oversized_frame() {
        let srv_seed = Ed25519Seed::generate();
        let srv_pk = srv_seed.public_key();
        let scfg = server_tls_config(srv_pk, move |m| Ok(srv_seed.sign(m)));
        let ccfg = client_tls_config(srv_pk);

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let st = std::thread::spawn(move || {
            let (tcp, _) = l.accept().unwrap();
            let mut io = DeadlineTcp::new(tcp, deadline);
            let mut conn = Connection::Server(ServerConnection::new(scfg).unwrap());
            while conn.is_handshaking() {
                conn.complete_io(&mut io).unwrap();
            }
            let mut pre = TlsPreAuth::new(io, conn);
            pre.recv_msg()
        });
        let ctcp = TcpStream::connect(addr).unwrap();
        let mut cio = DeadlineTcp::new(ctcp, deadline);
        let mut cconn =
            Connection::Client(ClientConnection::new(ccfg, ServerName::try_from("strata.local").unwrap()).unwrap());
        while cconn.is_handshaking() {
            cconn.complete_io(&mut cio).unwrap();
        }
        let mut pre = TlsPreAuth::new(cio, cconn);
        let mut hdr = [0u8; BATCH_HEADER];
        let over = (MAX_PREAUTH_FRAME + 1) as u32;
        write_batch_header(&mut hdr, 0, over, over);
        pre.write_all_plaintext(&hdr).unwrap();

        let err = st.join().unwrap().unwrap_err();
        assert!(matches!(err, Error::Protocol(m) if m.contains("too large")));
    }

    #[test]
    fn deadline_tcp_bounds_trickling_peer() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            for _ in 0..20 {
                if s.write_all(&[0x42]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });

        let tcp = TcpStream::connect(addr).unwrap();
        let t0 = Instant::now();
        let mut io = DeadlineTcp::new(tcp, t0 + Duration::from_millis(150));
        let mut buf = [0u8; 64];
        let err = io.read_exact(&mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut);
        assert!(t0.elapsed() < Duration::from_secs(1), "trickle read exceeded deadline: {:?}", t0.elapsed());
        drop(io);
        let _ = peer.join();
    }

    #[test]
    fn writer_rejects_oversized_msg_and_reader_recv_timeout_bounds_silent_peer() {
        let (mut a, mut b) = tls_pair(Compression::Off, Compression::Off);

        // Queue a normal message, then attempt an oversized one; batch must truncate cleanly.
        a.writer.send(&Msg::ListSources).unwrap();
        let err = a.writer.send(&Msg::ZfsChunk(vec![0u8; MAX_MSG + 1])).unwrap_err();
        assert!(matches!(err, Error::Protocol(m) if m.contains("exceeds")));
        a.writer.flush().unwrap();
        assert_eq!(b.reader.recv().unwrap(), Msg::ListSources);

        // Silent peer must hit TimedOut instead of hanging indefinitely.
        let t0 = Instant::now();
        let terr = b.reader.recv_timeout(Duration::from_millis(100)).unwrap_err();
        assert!(matches!(terr, Error::Io(ref e) if e.kind() == ErrorKind::TimedOut));
        assert!(t0.elapsed() < Duration::from_secs(1));

        // Queued Msg::Error is recovered immediately on BrokenPipe/ConnectionAborted; TimedOut skips waiting.
        a.writer.send_now(&Msg::Error { code: ErrorCode::Validation, message: "bad block".into() }).unwrap();
        let (code, msg) = b.recover_write_err(Error::Io(io::Error::new(ErrorKind::BrokenPipe, "closed")));
        assert_eq!((code, msg.as_str()), (ErrorCode::Validation, "bad block"));
        a.writer.send_now(&Msg::Error { code: ErrorCode::Validation, message: "aborted".into() }).unwrap();
        let (code, msg) =
            b.recover_write_err(Error::Io(io::Error::new(ErrorKind::ConnectionAborted, "wsaeconnaborted")));
        assert_eq!((code, msg.as_str()), (ErrorCode::Validation, "aborted"));
        let t1 = Instant::now();
        let (code, _) = b.recover_write_err(Error::Io(io::Error::new(ErrorKind::TimedOut, "stall")));
        assert_eq!(code, ErrorCode::Internal);
        assert!(t1.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn unidirectional_writes_keep_reader_alive_until_idle() {
        let idle = Duration::from_millis(150);
        let (mut a, mut b) = tls_pair_with_timeouts(Compression::Off, Compression::Off, Some(idle), None);
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let chunks = 14usize;
        let peer = std::thread::spawn(move || {
            for _ in 0..chunks {
                assert!(matches!(b.reader.recv().unwrap(), Msg::ZfsChunk(d) if d.len() == 1024));
            }
            b.writer.send_now(&Msg::CheckpointAck { seq: 42 }).unwrap();
            let _ = stop_rx.recv();
            drop(b);
        });

        let payload = vec![0xAB; 1024];
        for _ in 0..chunks {
            a.writer.send_now(&Msg::ZfsChunk(payload.clone())).unwrap();
            std::thread::sleep(Duration::from_millis(30));
        }
        assert_eq!(a.reader.recv().unwrap(), Msg::CheckpointAck { seq: 42 });

        let t_idle = Instant::now();
        let err = a.reader.recv().unwrap_err();
        assert!(
            matches!(err, Error::Io(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)),
            "expected idle timeout once both sides stop, got {err:?}"
        );
        assert!(t_idle.elapsed() >= Duration::from_millis(100), "expired too early: {:?}", t_idle.elapsed());
        assert!(t_idle.elapsed() < Duration::from_secs(2), "expired too slowly: {:?}", t_idle.elapsed());

        let _ = stop_tx.send(());
        peer.join().unwrap();
    }

    #[test]
    fn abort_and_wait_handles_clean_eof_timeout_and_unexpected_reply() {
        let (mut c, mut s) = tls_pair(Compression::Off, Compression::Off);
        let peer = std::thread::spawn(move || {
            assert_eq!(s.reader.recv().unwrap(), Msg::Abort);
            s.close().unwrap();
        });
        c.abort_and_wait(Duration::from_secs(2)).unwrap();
        peer.join().unwrap();

        let (mut c2, mut s2) = tls_pair(Compression::Off, Compression::Off);
        let peer2 = std::thread::spawn(move || {
            assert_eq!(s2.reader.recv().unwrap(), Msg::Abort);
            s2.writer.send_now(&Msg::Error { code: ErrorCode::Conflict, message: "busy".into() }).unwrap();
            s2
        });
        let err = c2.abort_and_wait(Duration::from_secs(2)).unwrap_err();
        assert!(matches!(err, Error::Remote { code: ErrorCode::Conflict, .. }), "{err:?}");
        drop(peer2.join().unwrap());

        let (mut c3, _silent) = tls_pair(Compression::Off, Compression::Off);
        let terr = c3.abort_and_wait(Duration::from_millis(80)).unwrap_err();
        assert!(matches!(terr, Error::Io(ref e) if e.kind() == ErrorKind::TimedOut), "{terr:?}");
    }

    #[test]
    fn call_or_recover_surfaces_remote_error_and_error_code() {
        let (mut c, mut s) = tls_pair(Compression::Off, Compression::Off);
        let peer = std::thread::spawn(move || {
            assert_eq!(s.reader.recv().unwrap(), Msg::ListSources);
            s.writer.send_now(&Msg::Error { code: ErrorCode::Forbidden, message: "denied".into() }).unwrap();
            s
        });
        let err = c.call_or_recover(&Msg::ListSources).unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::Forbidden);
        assert!(matches!(err, Error::Remote { code: ErrorCode::Forbidden, ref message } if message == "denied"));
        drop(peer.join().unwrap());

        assert_eq!(Error::Rejected(crate::msg::RejectReason::AuthFailed).error_code(), ErrorCode::Forbidden);
        assert_eq!(Error::Protocol("x".into()).error_code(), ErrorCode::Internal);
    }

    #[test]
    fn bounded_zstd_rejects_bomb_into_oversized_recycled_buffer_and_empty_enc() {
        let mut bad_hdr = [0u8; BATCH_HEADER];
        write_batch_header(&mut bad_hdr, 1, 64, 0);
        assert!(matches!(parse_batch_header(&bad_hdr), Err(Error::Protocol(_))));

        // Streaming zstd frame omits pledged content size so libzstd must enforce dstCapacity live.
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc.write_all(&vec![0u8; 256 * 1024]).unwrap();
        let bomb = enc.finish().unwrap();
        let small_raw = bomb.len().max(64);
        assert!(small_raw < 4096);

        let mut recycled = Vec::with_capacity(4 * 1024 * 1024);
        let mut decomp = zstd::bulk::Decompressor::new().unwrap();
        assert!(decomp.decompress_to_buffer(&bomb, &mut BoundedWriteBuf::new(&mut recycled, 0, small_raw)).is_err());
        assert_eq!(recycled.len(), 0);

        // Prime SyncReader's batch buffer with a large raw batch, then feed the small-raw_len bomb:
        // decompression must fail inside zstd at `small_raw`, never expanding to 256 KiB.
        let mut wire = Vec::new();
        let mut raw_msg = Vec::new();
        msg::encode(&Msg::ZfsChunk(vec![0u8; 256 * 1024]), &mut raw_msg);
        let mut hdr = [0u8; BATCH_HEADER];
        write_batch_header(&mut hdr, 0, raw_msg.len() as u32, raw_msg.len() as u32);
        wire.extend_from_slice(&hdr);
        wire.extend_from_slice(&raw_msg);
        write_batch_header(&mut hdr, 1, small_raw as u32, bomb.len() as u32);
        wire.extend_from_slice(&hdr);
        wire.extend_from_slice(&bomb);

        let mut reader = MsgReader::plain(io::Cursor::new(wire));
        assert!(matches!(reader.recv().unwrap(), Msg::ZfsChunk(d) if d.len() == 256 * 1024));
        assert!(reader.batch.capacity() >= 256 * 1024);
        let err = reader.recv().unwrap_err();
        assert!(matches!(err, Error::Protocol(ref m) if m.starts_with("zstd:")), "unexpected error: {err:?}");
        assert_eq!(reader.batch.len(), 0);
    }

    #[test]
    fn forward_restore_stream_rejects_zero_length_chunks() {
        let (mut c, mut s) = tls_pair(Compression::Off, Compression::Off);
        let peer = std::thread::spawn(move || {
            s.writer.send_now(&Msg::Extent { offset: 0, data: vec![], hashes: vec![[1; 16]] }).unwrap();
            s.writer.send_now(&Msg::Extent { offset: 0, data: vec![0xAA; 4], hashes: vec![] }).unwrap();
            s.writer.send_now(&Msg::Discard { offset: 0, len: 0 }).unwrap();
            s.writer.send_now(&Msg::Extent { offset: 0, data: vec![0xBB; 4], hashes: vec![[2; 16]] }).unwrap();
            s.writer.send_now(&Msg::RestoreDone).unwrap();
            s
        });

        let mut forwarded = 0usize;
        for _ in 0..3 {
            let err = c
                .forward_restore_stream(|_| -> std::result::Result<(), ()> {
                    forwarded += 1;
                    Ok(())
                })
                .err()
                .expect("zero-length restore chunk must fail");
            assert!(matches!(err, Error::Protocol(ref m) if m.contains("zero-length")), "{err:?}");
            assert_eq!(forwarded, 0, "zero-length chunk must not reach sink");
        }
        let out = c
            .forward_restore_stream(|_| -> std::result::Result<(), ()> {
                forwarded += 1;
                Ok(())
            })
            .unwrap();
        assert!(matches!(out, RestoreStreamOutcome::Done));
        assert_eq!(forwarded, 1);
        drop(peer.join().unwrap());
    }

    #[test]
    fn busy_backoff_retry_handles_success_cancel_and_exhaustion() {
        let mut calls = 0u32;
        let mut waits = Vec::new();
        let mut b = BusyBackoff::restore(0.0);
        let val = b
            .retry(
                || -> std::result::Result<std::result::Result<&str, u32>, String> {
                    calls += 1;
                    if calls < 3 { Ok(Err(100)) } else { Ok(Ok("ready")) }
                },
                |wait, attempt| {
                    waits.push((wait, attempt));
                    Ok(())
                },
                |ms| format!("exhausted:{ms}"),
            )
            .unwrap();
        assert_eq!(val, "ready");
        assert_eq!(b.attempt, 2);
        assert_eq!(waits, vec![(Duration::ZERO, 1), (Duration::ZERO, 2)]);

        // Fallible on_wait aborts immediately without retrying further.
        let mut aborted_calls = 0u32;
        let err = BusyBackoff::backup(0.0)
            .retry::<(), &str>(
                || {
                    aborted_calls += 1;
                    Ok(Err(500))
                },
                |_, _| Err("cancelled"),
                |_| "exhausted",
            )
            .unwrap_err();
        assert_eq!(err, "cancelled");
        assert_eq!(aborted_calls, 1);

        // Exhaustion surfaces the last retry_after_ms.
        let mut ex_calls = 0u32;
        let err = BusyBackoff::restore(0.0)
            .retry::<(), u32>(
                || {
                    ex_calls += 1;
                    Ok(Err(1000 + ex_calls))
                },
                |_, _| Ok(()),
                |ms| ms,
            )
            .unwrap_err();
        assert_eq!(ex_calls, 21);
        assert_eq!(err, 1021);
    }

    #[test]
    fn forward_restore_stream_with_and_try_recover_remote_err() {
        let (mut c, mut s) = tls_pair(Compression::Off, Compression::Off);
        let peer = std::thread::spawn(move || {
            s.writer.send_now(&Msg::Error { code: ErrorCode::NotFound, message: "gone".into() }).unwrap();
            s.writer.send_now(&Msg::Discard { offset: 0, len: 0 }).unwrap();
            s.writer.send_now(&Msg::Discard { offset: 4096, len: 4096 }).unwrap();
            s.writer.send_now(&Msg::RestoreDone).unwrap();
            s
        });

        let recovered = c.try_recover_remote_err(&Error::Io(io::Error::new(ErrorKind::BrokenPipe, "eof")));
        assert_eq!(recovered, Some((ErrorCode::NotFound, "gone".into())));

        #[derive(Debug)]
        enum CustomErr {
            Proto(Error),
            Cancelled,
        }
        impl From<Error> for CustomErr {
            fn from(e: Error) -> Self {
                Self::Proto(e)
            }
        }

        let mut seen = 0usize;
        let err = c
            .forward_restore_stream_with(
                |_| -> std::result::Result<Msg, CustomErr> { Err(CustomErr::Cancelled) },
                |_| -> std::result::Result<(), ()> {
                    seen += 1;
                    Ok(())
                },
            )
            .err()
            .expect("custom recv error should propagate");
        assert!(matches!(err, CustomErr::Cancelled));
        assert_eq!(seen, 0);

        let err = c
            .forward_restore_stream_with(
                |r| r.recv_timeout(Duration::from_secs(2)).map_err(CustomErr::from),
                |_| -> std::result::Result<(), ()> {
                    seen += 1;
                    Ok(())
                },
            )
            .err()
            .expect("zero-length chunk must convert via From<Error>");
        assert!(matches!(err, CustomErr::Proto(Error::Protocol(ref m)) if m.contains("zero-length")), "{err:?}");
        assert_eq!(seen, 0);

        let out = c
            .forward_restore_stream_with(
                |r| r.recv_timeout(Duration::from_secs(2)).map_err(CustomErr::from),
                |chunk| -> std::result::Result<(), ()> {
                    assert!(matches!(chunk, RestoreChunk::Discard { offset: 4096, len: 4096 }));
                    seen += 1;
                    Ok(())
                },
            )
            .unwrap();
        assert!(matches!(out, RestoreStreamOutcome::Done));
        assert_eq!(seen, 1);
        drop(peer.join().unwrap());
    }

    fn raw_client_and_server_session(s_timeout: Duration) -> (TcpStream, Connection, Session) {
        let srv_seed = Ed25519Seed::generate();
        let srv_pk = srv_seed.public_key();
        let scfg = server_tls_config(srv_pk, move |m| Ok(srv_seed.sign(m)));
        let ccfg = client_tls_config(srv_pk);

        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let st = std::thread::spawn(move || {
            let (tcp, _) = l.accept().unwrap();
            let mut io = DeadlineTcp::new(tcp, deadline);
            let mut conn = Connection::Server(ServerConnection::new(scfg).unwrap());
            while conn.is_handshaking() {
                conn.complete_io(&mut io).unwrap();
            }
            TlsPreAuth::new(io, conn).into_session(Compression::Off, 1, Some(s_timeout)).unwrap()
        });
        let ctcp = TcpStream::connect(addr).unwrap();
        let mut cio = DeadlineTcp::new(ctcp, deadline);
        let mut cconn =
            Connection::Client(ClientConnection::new(ccfg, ServerName::try_from("strata.local").unwrap()).unwrap());
        while cconn.is_handshaking() {
            cconn.complete_io(&mut cio).unwrap();
        }
        let raw_tcp = cio.into_inner().try_clone().unwrap();
        raw_tcp.set_read_timeout(None).unwrap();
        raw_tcp.set_write_timeout(None).unwrap();
        (raw_tcp, cconn, st.join().unwrap())
    }

    #[test]
    fn slowloris_trickles_and_key_updates_do_not_extend_idle_timeout() {
        let idle = Duration::from_millis(200);
        let step = Duration::from_millis(40);
        let max_wait = Duration::from_millis(900);

        let mut valid_batch = vec![0u8; BATCH_HEADER];
        msg::encode(&Msg::ZfsChunk(vec![0x5A; 32]), &mut valid_batch);
        let raw_len = (valid_batch.len() - BATCH_HEADER) as u32;
        write_batch_header(&mut valid_batch[..BATCH_HEADER], 0, raw_len, raw_len);

        enum Mode {
            CiphertextByte,
            KeyUpdate,
            HeaderPlaintextByte,
            PayloadPlaintextByte,
        }

        for (label, mode) in [
            ("ciphertext_1byte", Mode::CiphertextByte),
            ("key_update", Mode::KeyUpdate),
            ("header_plaintext_1byte", Mode::HeaderPlaintextByte),
            ("payload_plaintext_1byte", Mode::PayloadPlaintextByte),
        ] {
            let (mut ctcp, mut cconn, mut srv) = raw_client_and_server_session(idle);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let batch = valid_batch.clone();
            let attacker = std::thread::spawn(move || {
                let flush_tls = |conn: &mut Connection, tcp: &mut TcpStream| -> bool {
                    let mut ct = Vec::new();
                    while conn.wants_write() {
                        if conn.write_tls(&mut ct).is_err() {
                            return false;
                        }
                    }
                    ct.is_empty() || tcp.write_all(&ct).is_ok()
                };
                match mode {
                    Mode::CiphertextByte => {
                        cconn.writer().write_all(&batch).unwrap();
                        let mut ct = Vec::new();
                        while cconn.wants_write() {
                            cconn.write_tls(&mut ct).unwrap();
                        }
                        for &b in ct.iter().take(25) {
                            if stop_bg.load(Ordering::Acquire) || ctcp.write_all(&[b]).is_err() {
                                break;
                            }
                            std::thread::sleep(step);
                        }
                    }
                    Mode::KeyUpdate => {
                        for _ in 0..25 {
                            if stop_bg.load(Ordering::Acquire) {
                                break;
                            }
                            if cconn.refresh_traffic_keys().is_err() || !flush_tls(&mut cconn, &mut ctcp) {
                                break;
                            }
                            std::thread::sleep(step);
                        }
                    }
                    Mode::HeaderPlaintextByte => {
                        for &b in &batch {
                            if stop_bg.load(Ordering::Acquire) {
                                break;
                            }
                            if cconn.writer().write_all(&[b]).is_err() || !flush_tls(&mut cconn, &mut ctcp) {
                                break;
                            }
                            std::thread::sleep(step);
                        }
                    }
                    Mode::PayloadPlaintextByte => {
                        if cconn.writer().write_all(&batch[..BATCH_HEADER]).is_ok() && flush_tls(&mut cconn, &mut ctcp)
                        {
                            for &b in &batch[BATCH_HEADER..] {
                                if stop_bg.load(Ordering::Acquire) {
                                    break;
                                }
                                if cconn.writer().write_all(&[b]).is_err() || !flush_tls(&mut cconn, &mut ctcp) {
                                    break;
                                }
                                std::thread::sleep(step);
                            }
                        }
                    }
                }
            });

            let t0 = Instant::now();
            let err = srv.reader.recv().unwrap_err();
            let elapsed = t0.elapsed();
            stop.store(true, Ordering::Release);
            drop(srv);
            attacker.join().unwrap();

            assert!(
                matches!(err, Error::Io(ref e) if e.kind() == ErrorKind::TimedOut),
                "{label}: expected TimedOut, got {err:?} after {elapsed:?}"
            );
            assert!(
                elapsed >= Duration::from_millis(140) && elapsed < max_wait,
                "{label}: expected timeout near {idle:?}, got {elapsed:?}"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn rcvtimeo_slack_avoids_hot_path_churn_and_tightens_near_deadline() {
        let idle = Duration::from_secs(900);
        assert!(rcvtimeo_needs_update(None, idle));
        assert!(!rcvtimeo_needs_update(Some(idle), Duration::from_millis(899_999)));
        assert!(!rcvtimeo_needs_update(Some(idle), Duration::from_secs(895)));
        assert!(rcvtimeo_needs_update(Some(idle), Duration::from_millis(894_999)));

        // Slack shrinks proportionally (target / 16) as remaining time approaches 0.
        assert!(!rcvtimeo_needs_update(Some(Duration::from_millis(170)), Duration::from_millis(160)));
        assert!(rcvtimeo_needs_update(Some(Duration::from_millis(171)), Duration::from_millis(160)));
        assert!(rcvtimeo_needs_update(Some(Duration::from_millis(11)), Duration::from_millis(10)));
        assert!(rcvtimeo_needs_update(Some(Duration::from_millis(2)), Duration::from_millis(1)));

        // Recovers upward once a fresh batch resets remaining timeout.
        assert!(rcvtimeo_needs_update(Some(Duration::from_millis(20)), idle));
    }
}
