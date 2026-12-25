//! Overlapped `PIPE_TYPE_BYTE` named-pipe wrappers for Session-0 AppContainer IPC
//! (`LocalSystem` parent <-> `--net-child`), the `\\.\pipe\strata-svc` admin pipe,
//! and the `\\.\pipe\strata-svc-status` read-only status pipe.

use std::cell::UnsafeCell;
use std::io::{self, ErrorKind, Read, Write};
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use strata_proto::local::{LOCAL_MSG, LocalBuf};
use strata_proto::msg::{SnapshotInfo, SourceInfo};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, GetHandleInformation,
    HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_ANONYMOUS,
    SECURITY_SQOS_PRESENT, SYNCHRONIZE, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};
use zeroize::Zeroizing;

use crate::ipc::{
    ADMIN_PIPE_NAME, ActivityEvent, BackupDoneInfo, CliReq, CliResp, DriverStatusSnapshot, STATUS_PIPE_NAME,
    ServiceStatusSnapshot, cli_call_list, cli_call_one, parse_backup_done_response, parse_driver_status_responses,
    parse_recent_events_responses, parse_snapshots_responses, parse_sources_responses, parse_status_responses,
};
use crate::win::{
    OwnedHandle, SecurityDescriptor, create_manual_reset_event, last_os_error, last_win32_error, to_wide,
    win32_io_error,
};

pub const MAX_CONCURRENT_CLI: usize = 16;
pub const MAX_CONCURRENT_STATUS: usize = 8;

const SESSION_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)";
const ADMIN_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
// Interactive users (`IU`) receive `0x0012019B` (`FILE_GENERIC_READ | FILE_WRITE_DATA |
// FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES`), explicitly omitting `0x0004`
// (`FILE_CREATE_PIPE_INSTANCE` / `FILE_APPEND_DATA`) so interactive desktop users can connect as
// clients but cannot create rogue server instances of `\\.\pipe\strata-svc-status`.
pub const STATUS_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)";
// Request individual pipe read/write/attribute/synchronize rights instead of
// `GENERIC_READ | GENERIC_WRITE`: Windows maps `GENERIC_WRITE` to `FILE_GENERIC_WRITE`, which
// includes `FILE_CREATE_PIPE_INSTANCE` (`0x0004`) and would fail with `ERROR_ACCESS_DENIED` for
// non-admin interactive users connecting under `STATUS_PIPE_SDDL`.
const CLIENT_PIPE_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE;
const ADMIN_PIPE_BUF_SIZE: u32 = 64 * 1024;
// Headroom above concurrency caps keeps extra listening instances open so excess clients receive
// an explicit busy error instead of triggering `CreateNamedPipeW` retries.
const ADMIN_PIPE_MAX_INSTANCES: u32 = (MAX_CONCURRENT_CLI + 4) as u32;
const STATUS_PIPE_MAX_INSTANCES: u32 = (MAX_CONCURRENT_STATUS + 4) as u32;
const CANCEL_POLL_MS: u32 = 100;
const ADMIN_WAIT_MS: u32 = 5_000;
const ADMIN_CONNECT_RETRIES: usize = 5;

/// Cancels a pending overlapped operation on `handle` and blocks until the kernel finishes
/// touching `ov` and its associated I/O buffer.
///
/// # Safety
///
/// `handle` must be a valid overlapped Win32 handle, and `ov` must point to the live, pinned
/// `UnsafeCell<OVERLAPPED>` submitted for the pending operation on `handle`.
unsafe fn cancel_and_drain(handle: HANDLE, ov: *mut OVERLAPPED) -> Result<u32, u32> {
    // SAFETY: Caller guarantees `handle` and `ov` are valid; `GetOverlappedResult(..., bWait = 1)`
    // drains the canceled IRP before `ov` or the caller's I/O buffer can go out of scope.
    unsafe {
        CancelIoEx(handle, ov);
        let mut transferred = 0u32;
        if GetOverlappedResult(handle, ov, &mut transferred, 1) != 0 {
            Ok(transferred)
        } else {
            Err(last_win32_error())
        }
    }
}

/// Waits for a pending overlapped operation on `handle` to complete, polling `cancel` via `event`
/// and draining via `CancelIoEx` on cancellation without forming `&OVERLAPPED` while I/O is live.
///
/// # Safety
///
/// `handle` must be a valid overlapped Win32 handle, `event` must be the manual-reset event in
/// `(*ov).hEvent`, and `ov` must point to the live, pinned `UnsafeCell<OVERLAPPED>` for the
/// pending operation.
unsafe fn wait_overlapped(
    handle: HANDLE,
    event: HANDLE,
    ov: *mut OVERLAPPED,
    cancel: Option<&AtomicBool>,
) -> Result<u32, u32> {
    let mut transferred = 0u32;
    let Some(flag) = cancel else {
        // SAFETY: Caller guarantees `handle` and `ov` remain pinned until `GetOverlappedResult` completes.
        return unsafe {
            if GetOverlappedResult(handle, ov, &mut transferred, 1) != 0 {
                Ok(transferred)
            } else {
                Err(last_win32_error())
            }
        };
    };

    loop {
        if flag.load(Ordering::Acquire) {
            // SAFETY: Forwarding caller's invariants for `handle` and `ov`.
            return unsafe { cancel_and_drain(handle, ov) };
        }
        // SAFETY: `event` is a valid manual-reset event bound to `(*ov).hEvent`.
        let wait = unsafe { WaitForSingleObject(event, CANCEL_POLL_MS) };
        match wait {
            WAIT_OBJECT_0 => {
                // SAFETY: Event signaled; retrieve completion status without forming `&OVERLAPPED`.
                return unsafe {
                    if GetOverlappedResult(handle, ov, &mut transferred, 1) != 0 {
                        Ok(transferred)
                    } else {
                        Err(last_win32_error())
                    }
                };
            }
            WAIT_TIMEOUT => continue,
            _ => {
                let err = last_win32_error();
                // SAFETY: Drain pending kernel I/O before returning so `ov`/buffers are not freed live.
                let _ = unsafe { cancel_and_drain(handle, ov) };
                return Err(err);
            }
        }
    }
}

/// Waits for a pending overlapped operation on `handle` until `deadline` or `cancel`, canceling and
/// draining via `CancelIoEx` before returning so stack buffers cannot be freed while I/O is live.
///
/// # Safety
///
/// Same invariants as [`wait_overlapped`].
unsafe fn wait_overlapped_until(
    handle: HANDLE,
    event: HANDLE,
    ov: *mut OVERLAPPED,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<u32, u32> {
    let mut transferred = 0u32;
    loop {
        if cancel.load(Ordering::Acquire) {
            // SAFETY: Forwarding caller's invariants to drain kernel I/O before returning.
            let _ = unsafe { cancel_and_drain(handle, ov) };
            return Err(ERROR_OPERATION_ABORTED);
        }
        let now = Instant::now();
        if now >= deadline {
            // SAFETY: Forwarding caller's invariants; if the IRP completed just before `CancelIoEx`,
            // `cancel_and_drain` returns its transferred byte count cleanly.
            return match unsafe { cancel_and_drain(handle, ov) } {
                Ok(n) => Ok(n),
                Err(_) => Err(WAIT_TIMEOUT),
            };
        }
        let slice_ms = (deadline - now).as_millis().min(u128::from(CANCEL_POLL_MS)).max(1) as u32;
        // SAFETY: `event` is a valid manual-reset event bound to `(*ov).hEvent`.
        match unsafe { WaitForSingleObject(event, slice_ms) } {
            WAIT_OBJECT_0 => {
                // SAFETY: Event signaled; retrieve completion status without forming `&OVERLAPPED`.
                return unsafe {
                    if GetOverlappedResult(handle, ov, &mut transferred, 1) != 0 {
                        Ok(transferred)
                    } else {
                        Err(last_win32_error())
                    }
                };
            }
            WAIT_TIMEOUT => continue,
            _ => {
                let err = last_win32_error();
                // SAFETY: Drain pending kernel I/O before returning so `ov`/buffers are not freed live.
                let _ = unsafe { cancel_and_drain(handle, ov) };
                return Err(err);
            }
        }
    }
}

/// Completes or waits on an overlapped `ReadFile`/`WriteFile` call on `handle`.
///
/// # Safety
///
/// `handle` must be a valid overlapped Win32 handle, `event` must be the manual-reset event in
/// `(*ov).hEvent`, and `ov` (plus its associated I/O buffer) must remain pinned and live until
/// this function returns.
unsafe fn finish_overlapped_io(
    handle: HANDLE,
    event: HANDLE,
    ov: *mut OVERLAPPED,
    ok: i32,
    cancel: Option<&AtomicBool>,
) -> Result<u32, u32> {
    if ok != 0 {
        let mut n = 0u32;
        // SAFETY: Synchronous completion on overlapped handle; fetch exact byte count via raw pointer.
        return unsafe {
            if GetOverlappedResult(handle, ov, &mut n, 1) != 0 { Ok(n) } else { Err(last_win32_error()) }
        };
    }
    let err = last_win32_error();
    if err == ERROR_IO_PENDING {
        // SAFETY: Forwarding caller's invariants to `wait_overlapped`, which drains before returning.
        unsafe { wait_overlapped(handle, event, ov, cancel) }
    } else {
        Err(err)
    }
}

pub struct PipeEnd {
    handle: OwnedHandle,
    read_event: OwnedHandle,
    write_event: OwnedHandle,
    cancel: Option<Arc<AtomicBool>>,
}

pub type NamedPipeClient = PipeEnd;

impl PipeEnd {
    pub fn from_handle(handle: OwnedHandle) -> io::Result<Self> {
        let read_event = create_manual_reset_event()?;
        let write_event = create_manual_reset_event()?;
        Ok(Self { handle, read_event, write_event, cancel: None })
    }

    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    pub fn as_raw_handle(&self) -> HANDLE {
        self.handle.as_raw()
    }

    /// Adopts a pre-opened `FILE_FLAG_OVERLAPPED` named-pipe handle inherited via
    /// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, verifying handle validity and clearing `HANDLE_FLAG_INHERIT`.
    pub fn adopt_inherited_handle(raw: usize) -> anyhow::Result<Self> {
        if raw == 0 {
            bail!("inherited pipe handle is null");
        }
        let h = raw as HANDLE;
        if h == INVALID_HANDLE_VALUE {
            bail!("inherited pipe handle is INVALID_HANDLE_VALUE");
        }
        let mut flags = 0u32;
        // SAFETY: `GetHandleInformation` safely probes whether `h` refers to an open kernel handle.
        if unsafe { GetHandleInformation(h, &mut flags) } == 0 {
            return Err(last_os_error()).with_context(|| format!("invalid inherited pipe handle {raw}"));
        }
        // SAFETY: `h` was verified open above; clearing inherit flag prevents accidental re-inheritance.
        if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(last_os_error()).context("SetHandleInformation(clear HANDLE_FLAG_INHERIT)");
        }
        // SAFETY: `h` is a valid uniquely owned handle transferred to this child process.
        let owned = unsafe { OwnedHandle::from_raw(h) }.context("adopting inherited pipe handle")?;
        Self::from_handle(owned).context("initializing PipeEnd for inherited handle")
    }

    pub fn disconnect_server(&self) {
        // Never call `FlushFileBuffers` here: on a named pipe it blocks until the remote peer
        // drains every byte, allowing a stalled CLI client to freeze the acceptor or SCM shutdown.
        // SAFETY: Best-effort disconnect on a valid server pipe handle during teardown.
        unsafe {
            DisconnectNamedPipe(self.handle.as_raw());
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.as_deref().is_some_and(|c| c.load(Ordering::Acquire))
    }

    fn read_chunk_until(
        &self,
        event: &OwnedHandle,
        buf: &mut [u8],
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if cancel.load(Ordering::Acquire) {
            return Err(io::Error::other("pipe read cancelled"));
        }
        let to_read = buf.len().min(u32::MAX as usize) as u32;
        // SAFETY: `event` is a valid manual-reset event.
        unsafe {
            ResetEvent(event.as_raw());
        }
        let ov = UnsafeCell::new(OVERLAPPED { hEvent: event.as_raw(), ..Default::default() });
        let ov_ptr = ov.get();

        // SAFETY: `handle` is opened with `FILE_FLAG_OVERLAPPED`, `buf` is writable for `to_read`
        // bytes, and `ov` stays pinned behind `UnsafeCell` until drained below.
        let ok = unsafe { ReadFile(self.handle.as_raw(), buf.as_mut_ptr(), to_read, null_mut(), ov_ptr) };
        let res = if ok != 0 {
            let mut n = 0u32;
            // SAFETY: Synchronous completion on overlapped handle.
            unsafe {
                if GetOverlappedResult(self.handle.as_raw(), ov_ptr, &mut n, 1) != 0 {
                    Ok(n)
                } else {
                    Err(last_win32_error())
                }
            }
        } else {
            let err = last_win32_error();
            if err == ERROR_IO_PENDING {
                // SAFETY: `ov` and `buf` remain live on this stack frame until `wait_overlapped_until` drains.
                unsafe { wait_overlapped_until(self.handle.as_raw(), event.as_raw(), ov_ptr, deadline, cancel) }
            } else {
                Err(err)
            }
        };

        match res {
            Ok(n) => Ok(n as usize),
            Err(ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF) => Ok(0),
            Err(WAIT_TIMEOUT) => Err(io::Error::new(ErrorKind::TimedOut, "pipe read timed out")),
            Err(ERROR_OPERATION_ABORTED) if cancel.load(Ordering::Acquire) => {
                Err(io::Error::other("pipe read cancelled"))
            }
            Err(err) => Err(win32_io_error(err)),
        }
    }

    /// Reads one canonical `LOCAL_MSG` frame within a single end-to-end `timeout`, canceling any
    /// stalled kernel IRP via `CancelIoEx` so unprivileged status-pipe callers cannot hold slots.
    pub fn read_frame_with_timeout(&self, timeout: Duration, cancel: &AtomicBool) -> io::Result<Option<LocalBuf>> {
        let event = create_manual_reset_event()?;
        let deadline = Instant::now() + timeout;

        let mut hdr = [0u8; 4];
        let mut got = 0usize;
        while got < 4 {
            let n = self.read_chunk_until(&event, &mut hdr[got..], deadline, cancel)?;
            if n == 0 {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "truncated local frame length"));
            }
            got += n;
        }
        let len = u32::from_le_bytes(hdr) as usize;
        if len != LOCAL_MSG {
            return Err(io::Error::new(ErrorKind::InvalidData, format!("invalid local frame length {len}")));
        }
        let mut buf = LocalBuf::zeroed();
        let mut read_body = 0usize;
        while read_body < LOCAL_MSG {
            let n = self.read_chunk_until(&event, &mut buf[read_body..], deadline, cancel)?;
            if n == 0 {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "truncated local frame body"));
            }
            read_body += n;
        }
        Ok(Some(buf))
    }

    /// Writes one canonical `LOCAL_MSG` frame within a single end-to-end `timeout`, canceling any
    /// stalled write via `CancelIoEx` so a non-reading unprivileged peer cannot pin a status slot.
    pub fn write_frame_with_timeout(&self, buf: &LocalBuf, timeout: Duration, cancel: &AtomicBool) -> io::Result<()> {
        let event = create_manual_reset_event()?;
        let deadline = Instant::now() + timeout;
        let mut frame = Zeroizing::new([0u8; 4 + LOCAL_MSG]);
        frame[0..4].copy_from_slice(&(LOCAL_MSG as u32).to_le_bytes());
        frame[4..].copy_from_slice(&buf[..]);

        let mut written = 0usize;
        while written < frame.len() {
            if cancel.load(Ordering::Acquire) {
                return Err(io::Error::other("pipe write cancelled"));
            }
            let chunk = &frame[written..];
            // SAFETY: `event` is a valid manual-reset event.
            unsafe {
                ResetEvent(event.as_raw());
            }
            let ov = UnsafeCell::new(OVERLAPPED { hEvent: event.as_raw(), ..Default::default() });
            let ov_ptr = ov.get();

            // SAFETY: `handle` is overlapped, `chunk` is readable, and `ov` stays pinned until drained.
            let ok = unsafe { WriteFile(self.handle.as_raw(), chunk.as_ptr(), chunk.len() as u32, null_mut(), ov_ptr) };
            let res = if ok != 0 {
                let mut n = 0u32;
                // SAFETY: Synchronous completion on overlapped handle.
                unsafe {
                    if GetOverlappedResult(self.handle.as_raw(), ov_ptr, &mut n, 1) != 0 {
                        Ok(n)
                    } else {
                        Err(last_win32_error())
                    }
                }
            } else {
                let err = last_win32_error();
                if err == ERROR_IO_PENDING {
                    // SAFETY: `ov` and `frame` remain live until `wait_overlapped_until` drains.
                    unsafe { wait_overlapped_until(self.handle.as_raw(), event.as_raw(), ov_ptr, deadline, cancel) }
                } else {
                    Err(err)
                }
            };

            match res {
                Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "zero-byte pipe write")),
                Ok(n) => written += n as usize,
                Err(ERROR_BROKEN_PIPE | ERROR_NO_DATA) => {
                    return Err(io::Error::new(ErrorKind::BrokenPipe, "named pipe closed by peer"));
                }
                Err(WAIT_TIMEOUT) => return Err(io::Error::new(ErrorKind::TimedOut, "pipe write timed out")),
                Err(ERROR_OPERATION_ABORTED) if cancel.load(Ordering::Acquire) => {
                    return Err(io::Error::other("pipe write cancelled"));
                }
                Err(err) => return Err(win32_io_error(err)),
            }
        }
        Ok(())
    }
}

impl Read for PipeEnd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.is_cancelled() {
            // Never return `ErrorKind::Interrupted`: `read_exact` / `read_local_frame` retry it forever.
            return Err(io::Error::other("pipe read cancelled"));
        }

        let to_read = buf.len().min(u32::MAX as usize) as u32;
        // SAFETY: `read_event` is a valid manual-reset event.
        unsafe {
            ResetEvent(self.read_event.as_raw());
        }
        let ov = UnsafeCell::new(OVERLAPPED { hEvent: self.read_event.as_raw(), ..Default::default() });
        let ov_ptr = ov.get();

        // SAFETY: `handle` is opened with `FILE_FLAG_OVERLAPPED`, `buf` is writable for `to_read` bytes,
        // and `ov` stays pinned behind `UnsafeCell` until `finish_overlapped_io` completes or cancels below.
        let ok = unsafe { ReadFile(self.handle.as_raw(), buf.as_mut_ptr(), to_read, null_mut(), ov_ptr) };
        // SAFETY: `ov` and `buf` stay live on this stack frame until `finish_overlapped_io` returns.
        let res = unsafe {
            finish_overlapped_io(self.handle.as_raw(), self.read_event.as_raw(), ov_ptr, ok, self.cancel.as_deref())
        };

        match res {
            Ok(n) => Ok(n as usize),
            Err(ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF) => Ok(0),
            Err(ERROR_OPERATION_ABORTED) if self.is_cancelled() => Err(io::Error::other("pipe read cancelled")),
            Err(err) => Err(win32_io_error(err)),
        }
    }
}

impl Write for PipeEnd {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.is_cancelled() {
            return Err(io::Error::other("pipe write cancelled"));
        }

        let to_write = buf.len().min(u32::MAX as usize) as u32;
        // SAFETY: `write_event` is a valid manual-reset event.
        unsafe {
            ResetEvent(self.write_event.as_raw());
        }
        let ov = UnsafeCell::new(OVERLAPPED { hEvent: self.write_event.as_raw(), ..Default::default() });
        let ov_ptr = ov.get();

        // SAFETY: `handle` is opened with `FILE_FLAG_OVERLAPPED`, `buf` is readable for `to_write` bytes,
        // and `ov` stays pinned behind `UnsafeCell` until `finish_overlapped_io` completes or cancels below.
        let ok = unsafe { WriteFile(self.handle.as_raw(), buf.as_ptr(), to_write, null_mut(), ov_ptr) };
        // SAFETY: `ov` and `buf` stay live on this stack frame until `finish_overlapped_io` returns.
        let res = unsafe {
            finish_overlapped_io(self.handle.as_raw(), self.write_event.as_raw(), ov_ptr, ok, self.cancel.as_deref())
        };

        match res {
            Ok(n) => Ok(n as usize),
            Err(ERROR_BROKEN_PIPE | ERROR_NO_DATA) => {
                Err(io::Error::new(ErrorKind::BrokenPipe, "named pipe closed by peer"))
            }
            Err(ERROR_OPERATION_ABORTED) if self.is_cancelled() => Err(io::Error::other("pipe write cancelled")),
            Err(err) => Err(win32_io_error(err)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // `WriteFile` already delivers bytes into the kernel pipe buffer; calling `FlushFileBuffers`
        // on a Windows named pipe blocks until the remote peer drains every byte, which would deadlock.
        Ok(())
    }
}

/// Creates a connected overlapped byte-mode pipe pair for a single `--net-child` session:
/// - Server end has a SYSTEM-only DACL (`D:P(A;;GA;;;SY)`), `FILE_FLAG_FIRST_PIPE_INSTANCE`,
///   and `PIPE_REJECT_REMOTE_CLIENTS`.
/// - Client end is opened inside the privileged parent with `bInheritHandle = 1` and
///   `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` for selective inheritance via
///   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
pub fn create_session_pipe_pair(buf_size: u32) -> anyhow::Result<(PipeEnd, OwnedHandle)> {
    let mut rnd = [0u8; 16];
    getrandom::fill(&mut rnd).map_err(|e| anyhow::anyhow!("getrandom for session pipe name failed: {e}"))?;
    let name = format!(r"\\.\pipe\strata-{}", hex::encode(rnd));
    let name_w = to_wide(&name);

    let sd = SecurityDescriptor::from_sddl(SESSION_PIPE_SDDL)?;
    let sa_sys_only = sd.security_attributes(false);

    // SAFETY: `name_w` is NUL-terminated UTF-16 and `sa_sys_only` references live `sd`.
    let raw_server = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            buf_size,
            buf_size,
            0,
            &sa_sys_only,
        )
    };
    // SAFETY: `CreateNamedPipeW` returns either `INVALID_HANDLE_VALUE` or a newly owned pipe handle.
    let server = unsafe { OwnedHandle::from_raw(raw_server) }
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context("CreateNamedPipeW(session)"))?;

    let connect_event = create_manual_reset_event().context("CreateEventW(session pipe connect)")?;
    let ov = UnsafeCell::new(OVERLAPPED { hEvent: connect_event.as_raw(), ..Default::default() });
    let ov_ptr = ov.get();

    // SAFETY: `server` is an overlapped pipe handle and `ov` remains pinned behind `UnsafeCell`
    // until completed or canceled below.
    let ok = unsafe { ConnectNamedPipe(server.as_raw(), ov_ptr) };
    let pending = if ok != 0 {
        false
    } else {
        match last_win32_error() {
            ERROR_IO_PENDING => true,
            ERROR_PIPE_CONNECTED => false,
            err => bail!("ConnectNamedPipe(session) failed (win32 error {err})"),
        }
    };

    let sa_inherit = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: `name_w` is NUL-terminated UTF-16; `sa_inherit` enables selective inheritance into `--net-child`.
    let raw_client = unsafe {
        CreateFileW(
            name_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &sa_inherit,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            null_mut(),
        )
    };
    // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned pipe client handle.
    let Some(client) = (unsafe { OwnedHandle::from_raw(raw_client) }) else {
        let open_err = last_os_error();
        if pending {
            // SAFETY: `server` and `ov_ptr` are valid for the pending `ConnectNamedPipe`.
            let _ = unsafe { cancel_and_drain(server.as_raw(), ov_ptr) };
        }
        return Err(open_err).context("CreateFileW(session pipe client)");
    };

    if pending {
        let mut transferred = 0u32;
        // SAFETY: Client handle is already open, so the pending `ConnectNamedPipe` completes immediately.
        if unsafe { GetOverlappedResult(server.as_raw(), ov_ptr, &mut transferred, 1) } == 0 {
            return Err(last_os_error()).context("GetOverlappedResult(ConnectNamedPipe)");
        }
    }

    let server_end = PipeEnd::from_handle(server).context("initializing session server PipeEnd")?;
    Ok((server_end, client))
}

fn create_pipe_impl(name: &str, sddl: &str, max_instances: u32, first_instance: bool) -> anyhow::Result<OwnedHandle> {
    let name_w = to_wide(name);
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.security_attributes(false);
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    // SAFETY: `name_w` is NUL-terminated UTF-16 and `sa` references live `sd`.
    let raw = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            max_instances,
            ADMIN_PIPE_BUF_SIZE,
            ADMIN_PIPE_BUF_SIZE,
            0,
            &sa,
        )
    };
    // SAFETY: `CreateNamedPipeW` returns either `INVALID_HANDLE_VALUE` or a newly owned pipe handle.
    unsafe { OwnedHandle::from_raw(raw) }
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context(format!("CreateNamedPipeW({name})")))
}

pub fn create_admin_pipe_server(name: &str) -> anyhow::Result<OwnedHandle> {
    create_pipe_impl(name, ADMIN_PIPE_SDDL, ADMIN_PIPE_MAX_INSTANCES, true)
}

pub fn create_admin_pipe_instance(name: &str) -> anyhow::Result<OwnedHandle> {
    create_pipe_impl(name, ADMIN_PIPE_SDDL, ADMIN_PIPE_MAX_INSTANCES, false)
}

pub fn create_status_pipe_server(name: &str) -> anyhow::Result<OwnedHandle> {
    create_pipe_impl(name, STATUS_PIPE_SDDL, STATUS_PIPE_MAX_INSTANCES, true)
}

pub fn create_status_pipe_next(name: &str) -> anyhow::Result<OwnedHandle> {
    create_pipe_impl(name, STATUS_PIPE_SDDL, STATUS_PIPE_MAX_INSTANCES, false)
}

/// Waits asynchronously for a client to connect to `server`, honoring `cancel` via `CancelIoEx`.
/// Returns `Ok(None)` if cancelled before a client connected.
pub fn accept_admin_client(server: OwnedHandle, cancel: &AtomicBool) -> anyhow::Result<Option<PipeEnd>> {
    if cancel.load(Ordering::Acquire) {
        return Ok(None);
    }
    let event = create_manual_reset_event().context("CreateEventW(accept_admin_client)")?;
    let ov = UnsafeCell::new(OVERLAPPED { hEvent: event.as_raw(), ..Default::default() });
    let ov_ptr = ov.get();

    // SAFETY: `server` is an overlapped named pipe handle and `ov` stays pinned behind `UnsafeCell`
    // until completed or canceled below.
    let ok = unsafe { ConnectNamedPipe(server.as_raw(), ov_ptr) };
    if ok != 0 {
        return Ok(Some(PipeEnd::from_handle(server)?));
    }

    match last_win32_error() {
        ERROR_PIPE_CONNECTED => Ok(Some(PipeEnd::from_handle(server)?)),
        // SAFETY: `server` and `ov_ptr` remain live until `wait_overlapped` drains.
        ERROR_IO_PENDING => match unsafe { wait_overlapped(server.as_raw(), event.as_raw(), ov_ptr, Some(cancel)) } {
            Ok(_) => {
                if cancel.load(Ordering::Acquire) {
                    // SAFETY: Best-effort disconnect if a client raced with shutdown cancellation.
                    unsafe {
                        DisconnectNamedPipe(server.as_raw());
                    }
                    Ok(None)
                } else {
                    Ok(Some(PipeEnd::from_handle(server)?))
                }
            }
            Err(ERROR_OPERATION_ABORTED) if cancel.load(Ordering::Acquire) => Ok(None),
            Err(err) => Err(win32_io_error(err)).context("ConnectNamedPipe"),
        },
        err => Err(win32_io_error(err)).context("ConnectNamedPipe"),
    }
}

/// Non-connecting probe for whether a named pipe exists (returns `false` only when
/// `WaitNamedPipeW` fails with `ERROR_FILE_NOT_FOUND`).
pub fn pipe_exists(name: &str) -> bool {
    let name_w = to_wide(name);
    // SAFETY: `name_w` is NUL-terminated UTF-16; 1 ms timeout probes without opening a connection.
    if unsafe { WaitNamedPipeW(name_w.as_ptr(), 1) } != 0 {
        return true;
    }
    last_win32_error() != ERROR_FILE_NOT_FOUND
}

pub fn admin_pipe_exists(name: &str) -> bool {
    pipe_exists(name)
}

pub fn connect_pipe_named(name: &str) -> anyhow::Result<NamedPipeClient> {
    let name_w = to_wide(name);
    for attempt in 0..=ADMIN_CONNECT_RETRIES {
        // SAFETY: `name_w` is NUL-terminated UTF-16; `SECURITY_ANONYMOUS` prevents server impersonation of client.
        let raw = unsafe {
            CreateFileW(
                name_w.as_ptr(),
                CLIENT_PIPE_ACCESS,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                null_mut(),
            )
        };
        // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned pipe handle.
        if let Some(handle) = unsafe { OwnedHandle::from_raw(raw) } {
            return PipeEnd::from_handle(handle).with_context(|| format!("initializing PipeEnd({name})"));
        }
        let err = last_win32_error();
        if err == ERROR_PIPE_BUSY && attempt < ADMIN_CONNECT_RETRIES {
            // SAFETY: `name_w` is NUL-terminated UTF-16.
            let _ = unsafe { WaitNamedPipeW(name_w.as_ptr(), ADMIN_WAIT_MS) };
            continue;
        }
        return Err(win32_io_error(err)).with_context(|| format!("CreateFileW({name})"));
    }
    bail!("timed out waiting for pipe {name}")
}

pub fn connect_admin_pipe(name: &str) -> anyhow::Result<PipeEnd> {
    connect_pipe_named(name)
}

pub fn connect_status_pipe() -> anyhow::Result<NamedPipeClient> {
    connect_pipe_named(STATUS_PIPE_NAME)
}

pub fn is_pipe_not_found(err: &anyhow::Error) -> bool {
    err.chain()
        .find_map(|c| c.downcast_ref::<io::Error>())
        .is_some_and(|ioe| ioe.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32))
}

pub fn is_pipe_access_denied(err: &anyhow::Error) -> bool {
    err.chain()
        .find_map(|c| c.downcast_ref::<io::Error>())
        .is_some_and(|ioe| ioe.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32))
}

fn call_pipe_list(pipe_name: &str, req: &CliReq) -> anyhow::Result<Vec<CliResp>> {
    let mut p =
        connect_pipe_named(pipe_name).context("connecting to strata-svc (is the MesaStrata service running?)")?;
    cli_call_list(&mut p, req)
}

fn call_pipe_one(pipe_name: &str, req: &CliReq) -> anyhow::Result<CliResp> {
    let mut p =
        connect_pipe_named(pipe_name).context("connecting to strata-svc (is the MesaStrata service running?)")?;
    cli_call_one(&mut p, req)
}

pub fn query_status_on(pipe_name: &str) -> anyhow::Result<ServiceStatusSnapshot> {
    parse_status_responses(call_pipe_list(pipe_name, &CliReq::Status)?)
}

pub fn query_status() -> anyhow::Result<ServiceStatusSnapshot> {
    query_status_on(STATUS_PIPE_NAME)
}

pub fn query_driver_status_on(pipe_name: &str) -> anyhow::Result<DriverStatusSnapshot> {
    parse_driver_status_responses(call_pipe_list(pipe_name, &CliReq::DriverStatus)?)
}

pub fn query_driver_status() -> anyhow::Result<DriverStatusSnapshot> {
    query_driver_status_on(STATUS_PIPE_NAME)
}

pub fn query_recent_events_on(pipe_name: &str) -> anyhow::Result<Vec<ActivityEvent>> {
    parse_recent_events_responses(call_pipe_list(pipe_name, &CliReq::RecentEvents)?)
}

pub fn query_recent_events() -> anyhow::Result<Vec<ActivityEvent>> {
    query_recent_events_on(STATUS_PIPE_NAME)
}

pub fn query_sources() -> anyhow::Result<Vec<SourceInfo>> {
    parse_sources_responses(call_pipe_list(ADMIN_PIPE_NAME, &CliReq::ListSources)?)
}

pub fn query_snapshots(source: &str) -> anyhow::Result<Vec<SnapshotInfo>> {
    parse_snapshots_responses(call_pipe_list(ADMIN_PIPE_NAME, &CliReq::ListSnapshots { source: source.to_string() })?)
}

pub fn trigger_backup(source: &str) -> anyhow::Result<BackupDoneInfo> {
    parse_backup_done_response(call_pipe_one(ADMIN_PIPE_NAME, &CliReq::RunBackup { source: source.to_string() })?)
}

pub fn request_reload() -> anyhow::Result<()> {
    match call_pipe_one(ADMIN_PIPE_NAME, &CliReq::ReloadConfig)? {
        CliResp::Ok => Ok(()),
        other => bail!("unexpected reload reply from strata-svc: {other:?}"),
    }
}
