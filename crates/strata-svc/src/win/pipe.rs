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
use strata_proto::local::LocalBuf;
use strata_proto::msg::{SnapshotInfo, SourceInfo};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, GetHandleInformation,
    HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_TYPE_PIPE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, GetFileType, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    READ_CONTROL, ReadFile, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, SYNCHRONIZE, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};

use crate::ipc::{
    ADMIN_PIPE_NAME, ActivityEvent, BackupDoneInfo, CliReq, CliResp, DriverStatusSnapshot, STATUS_PIPE_NAME,
    ServiceStatusSnapshot, cli_call_list, cli_call_one, parse_backup_done_response, parse_driver_status_responses,
    parse_recent_events_responses, parse_snapshots_responses, parse_sources_responses, parse_status_responses,
    read_local_frame, write_local_frame,
};
use crate::win::{
    OwnedHandle, SecurityDescriptor, create_manual_reset_event, is_win32_error, last_os_error, last_win32_error,
    to_wide, verify_handle_admin_owner, win32_io_error,
};

pub const MAX_CONCURRENT_CLI: usize = 16;
pub const MAX_CONCURRENT_STATUS: usize = 8;

const SESSION_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)";
const ADMIN_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
// Interactive users (`IU`) receive `0x0012019B` (`FILE_GENERIC_READ | FILE_WRITE_DATA |
// FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES`, which includes `READ_CONTROL`), explicitly omitting
// `0x0004` (`FILE_CREATE_PIPE_INSTANCE` / `FILE_APPEND_DATA`) so interactive desktop users can
// connect as clients but cannot create rogue server instances of `\\.\pipe\strata-svc-status`.
pub const STATUS_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)";
// Request individual pipe read/write/attribute/read-control/synchronize rights instead of
// `GENERIC_READ | GENERIC_WRITE`: Windows maps `GENERIC_WRITE` to `FILE_GENERIC_WRITE`, which
// includes `FILE_CREATE_PIPE_INSTANCE` (`0x0004`) and would fail with `ERROR_ACCESS_DENIED` for
// non-admin interactive users connecting under `STATUS_PIPE_SDDL`. `READ_CONTROL` permits
// verifying the server pipe's owner SID via `GetKernelObjectSecurity`.
const CLIENT_PIPE_ACCESS: u32 =
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
const ADMIN_PIPE_BUF_SIZE: u32 = 64 * 1024;
const CANCEL_POLL_MS: u32 = 100;
const ADMIN_WAIT_MS: u32 = 5_000;
const ADMIN_CONNECT_RETRIES: usize = 5;
const STATUS_QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const METADATA_QUERY_TIMEOUT: Duration = Duration::from_secs(30);
const RELOAD_TIMEOUT: Duration = Duration::from_secs(10);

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

/// # Safety
///
/// `handle` must be a valid overlapped Win32 handle, `event` must be the manual-reset event in
/// `(*ov).hEvent`, and `ov` must point to the live, pinned `UnsafeCell<OVERLAPPED>` for the
/// pending operation.
unsafe fn wait_overlapped(
    handle: HANDLE,
    event: HANDLE,
    ov: *mut OVERLAPPED,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
) -> Result<u32, u32> {
    let mut transferred = 0u32;
    if deadline.is_none() && cancel.is_none() {
        // SAFETY: Caller guarantees `handle` and `ov` remain pinned until `GetOverlappedResult` completes.
        return unsafe {
            if GetOverlappedResult(handle, ov, &mut transferred, 1) != 0 {
                Ok(transferred)
            } else {
                Err(last_win32_error())
            }
        };
    }

    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            // SAFETY: Forwarding caller's invariants to drain kernel I/O before returning.
            return unsafe { cancel_and_drain(handle, ov) };
        }
        let slice_ms = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    // SAFETY: Forwarding caller's invariants; preserve completed bytes or real
                    // Win32 errors, mapping only our own `CancelIoEx` abort to `WAIT_TIMEOUT`.
                    return match unsafe { cancel_and_drain(handle, ov) } {
                        Ok(n) => Ok(n),
                        Err(ERROR_OPERATION_ABORTED) => Err(WAIT_TIMEOUT),
                        Err(err) => Err(err),
                    };
                }
                let rem_ms = (dl - now).as_millis().max(1);
                if cancel.is_some() {
                    rem_ms.min(u128::from(CANCEL_POLL_MS)) as u32
                } else {
                    rem_ms.min(u128::from(u32::MAX - 1)) as u32
                }
            }
            None => CANCEL_POLL_MS,
        };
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
    deadline: Option<Instant>,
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
        unsafe { wait_overlapped(handle, event, ov, deadline, cancel) }
    } else {
        Err(err)
    }
}

struct TimeoutPipe<'a> {
    inner: &'a mut PipeEnd,
    deadline: Instant,
    cancel: Option<&'a AtomicBool>,
}

impl Read for TimeoutPipe<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_chunk(buf, Some(self.deadline), self.cancel)
    }
}

impl Write for TimeoutPipe<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write_chunk(buf, Some(self.deadline), self.cancel)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn earliest_deadline(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

pub struct PipeEnd {
    handle: OwnedHandle,
    read_event: OwnedHandle,
    write_event: OwnedHandle,
    cancel: Option<Arc<AtomicBool>>,
    deadline: Option<Instant>,
}

impl PipeEnd {
    pub fn from_handle(handle: OwnedHandle) -> io::Result<Self> {
        let read_event = create_manual_reset_event()?;
        let write_event = create_manual_reset_event()?;
        Ok(Self { handle, read_event, write_event, cancel: None, deadline: None })
    }

    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// # Safety
    ///
    /// `raw` must be a valid, uniquely owned Win32 named-pipe handle inherited by this process
    /// (not aliased by any other `OwnedHandle` or `PipeEnd`).
    pub unsafe fn adopt_inherited_handle(raw: usize) -> anyhow::Result<Self> {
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
        // SAFETY: `h` was verified open above; confirm it is a pipe before taking ownership.
        if unsafe { GetFileType(h) } != FILE_TYPE_PIPE {
            bail!("inherited handle {raw} is not a named pipe");
        }
        // SAFETY: `h` was verified open above; clearing inherit flag prevents accidental re-inheritance.
        if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(last_os_error()).context("SetHandleInformation(clear HANDLE_FLAG_INHERIT)");
        }
        // SAFETY: Caller guarantees `h` is a uniquely owned handle transferred to this child process.
        let owned = unsafe { OwnedHandle::from_raw(h) }.context("adopting inherited pipe handle")?;
        Self::from_handle(owned).context("initializing PipeEnd for inherited handle")
    }

    pub fn disconnect_server(&self) {
        // Never call `FlushFileBuffers` here: on a named pipe it blocks until the remote peer
        // drains every byte, allowing a stalled CLI client to freeze the acceptor or SCM shutdown.
        disconnect_raw_server(&self.handle);
    }

    fn read_chunk(
        &mut self,
        buf: &mut [u8],
        deadline: Option<Instant>,
        cancel: Option<&AtomicBool>,
    ) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = earliest_deadline(deadline, self.deadline);
        let cancel = cancel.or(self.cancel.as_deref());
        let cancelled = || cancel.is_some_and(|c| c.load(Ordering::Acquire));
        if cancelled() {
            // Never return `ErrorKind::Interrupted`: `read_exact` / `read_local_frame` retry it forever.
            return Err(io::Error::other("pipe read cancelled"));
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(io::Error::new(ErrorKind::TimedOut, "pipe read timed out"));
        }
        let to_read = buf.len().min(u32::MAX as usize) as u32;
        // SAFETY: `read_event` is a valid manual-reset event uniquely borrowed via `&mut self`.
        unsafe {
            ResetEvent(self.read_event.as_raw());
        }
        let ov = UnsafeCell::new(OVERLAPPED { hEvent: self.read_event.as_raw(), ..Default::default() });
        let ov_ptr = ov.get();

        // SAFETY: `handle` is opened with `FILE_FLAG_OVERLAPPED`, `buf` is writable for `to_read`
        // bytes, and `ov` stays pinned behind `UnsafeCell` until `finish_overlapped_io` drains.
        let ok = unsafe { ReadFile(self.handle.as_raw(), buf.as_mut_ptr(), to_read, null_mut(), ov_ptr) };
        // SAFETY: `ov` and `buf` stay live on this stack frame until `finish_overlapped_io` returns.
        let res = unsafe {
            finish_overlapped_io(self.handle.as_raw(), self.read_event.as_raw(), ov_ptr, ok, deadline, cancel)
        };

        match res {
            Ok(n) => Ok(n as usize),
            Err(ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF) => Ok(0),
            Err(WAIT_TIMEOUT) if deadline.is_some() => Err(io::Error::new(ErrorKind::TimedOut, "pipe read timed out")),
            Err(ERROR_OPERATION_ABORTED) if cancelled() => Err(io::Error::other("pipe read cancelled")),
            Err(err) => Err(win32_io_error(err)),
        }
    }

    fn write_chunk(&mut self, buf: &[u8], deadline: Option<Instant>, cancel: Option<&AtomicBool>) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let deadline = earliest_deadline(deadline, self.deadline);
        let cancel = cancel.or(self.cancel.as_deref());
        let cancelled = || cancel.is_some_and(|c| c.load(Ordering::Acquire));
        if cancelled() {
            return Err(io::Error::other("pipe write cancelled"));
        }
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(io::Error::new(ErrorKind::TimedOut, "pipe write timed out"));
        }
        let to_write = buf.len().min(u32::MAX as usize) as u32;
        // SAFETY: `write_event` is a valid manual-reset event uniquely borrowed via `&mut self`.
        unsafe {
            ResetEvent(self.write_event.as_raw());
        }
        let ov = UnsafeCell::new(OVERLAPPED { hEvent: self.write_event.as_raw(), ..Default::default() });
        let ov_ptr = ov.get();

        // SAFETY: `handle` is opened with `FILE_FLAG_OVERLAPPED`, `buf` is readable for `to_write`
        // bytes, and `ov` stays pinned behind `UnsafeCell` until `finish_overlapped_io` drains.
        let ok = unsafe { WriteFile(self.handle.as_raw(), buf.as_ptr(), to_write, null_mut(), ov_ptr) };
        // SAFETY: `ov` and `buf` stay live on this stack frame until `finish_overlapped_io` returns.
        let res = unsafe {
            finish_overlapped_io(self.handle.as_raw(), self.write_event.as_raw(), ov_ptr, ok, deadline, cancel)
        };

        match res {
            Ok(n) => Ok(n as usize),
            Err(ERROR_BROKEN_PIPE | ERROR_NO_DATA) => {
                Err(io::Error::new(ErrorKind::BrokenPipe, "named pipe closed by peer"))
            }
            Err(WAIT_TIMEOUT) if deadline.is_some() => Err(io::Error::new(ErrorKind::TimedOut, "pipe write timed out")),
            Err(ERROR_OPERATION_ABORTED) if cancelled() => Err(io::Error::other("pipe write cancelled")),
            Err(err) => Err(win32_io_error(err)),
        }
    }

    pub fn read_frame_until(&mut self, deadline: Instant, cancel: &AtomicBool) -> io::Result<Option<LocalBuf>> {
        read_local_frame(&mut TimeoutPipe { inner: self, deadline, cancel: Some(cancel) })
    }

    pub fn write_frame_until(&mut self, buf: &LocalBuf, deadline: Instant, cancel: &AtomicBool) -> io::Result<()> {
        write_local_frame(&mut TimeoutPipe { inner: self, deadline, cancel: Some(cancel) }, buf)
    }
}

impl Read for PipeEnd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_chunk(buf, None, None)
    }
}

impl Write for PipeEnd {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_chunk(buf, None, None)
    }

    fn flush(&mut self) -> io::Result<()> {
        // `WriteFile` already delivers bytes into the kernel pipe buffer; calling `FlushFileBuffers`
        // on a Windows named pipe blocks until the remote peer drains every byte, which would deadlock.
        Ok(())
    }
}

pub fn disconnect_raw_server(handle: &OwnedHandle) {
    // SAFETY: Best-effort disconnect on a valid server pipe handle.
    unsafe {
        DisconnectNamedPipe(handle.as_raw());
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

fn create_pipe_impl(name: &str, sddl: &str, first_instance: bool) -> anyhow::Result<OwnedHandle> {
    let name_w = to_wide(name);
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.security_attributes(false);
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    // Use `PIPE_UNLIMITED_INSTANCES` (255): in `npfs.sys`, closed server `NP_CCB`s stay counted
    // against `CurrentInstances` while clients keep their handles open, so a finite `nMaxInstances`
    // would let a local client DoS `create_next()` by holding open client handles. Concurrency is
    // capped in userspace (`MAX_CONCURRENT_CLI` / `MAX_CONCURRENT_STATUS`), and `STATUS_PIPE_SDDL`
    // withholds `FILE_CREATE_PIPE_INSTANCE` (`0x0004`) from `IU`.
    // SAFETY: `name_w` is NUL-terminated UTF-16 and `sa` references live `sd`.
    let raw = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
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
    create_pipe_impl(name, ADMIN_PIPE_SDDL, true)
}

pub fn create_admin_pipe_instance(name: &str) -> anyhow::Result<OwnedHandle> {
    create_pipe_impl(name, ADMIN_PIPE_SDDL, false)
}

pub fn create_status_pipe_server(name: &str) -> anyhow::Result<OwnedHandle> {
    create_pipe_impl(name, STATUS_PIPE_SDDL, true)
}

pub fn create_status_pipe_next(name: &str) -> anyhow::Result<OwnedHandle> {
    create_pipe_impl(name, STATUS_PIPE_SDDL, false)
}

/// Accepts one client on `server` without dropping `*server` on any error so the caller can
/// allocate a replacement instance before closing a failed handle (preventing the kernel pipe
/// instance refcount from reaching 0 and allowing unprivileged DACL takeover).
pub fn accept_pipe_client(server: &mut Option<OwnedHandle>, cancel: &AtomicBool) -> anyhow::Result<Option<PipeEnd>> {
    let raw = server.as_ref().context("accept_pipe_client called without server handle")?.as_raw();
    if cancel.load(Ordering::Acquire) {
        return Ok(None);
    }
    let event = create_manual_reset_event().context("CreateEventW(accept_pipe_client)")?;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Ok(None);
        }
        // SAFETY: `event` is a valid manual-reset event created above.
        unsafe {
            ResetEvent(event.as_raw());
        }
        let ov = UnsafeCell::new(OVERLAPPED { hEvent: event.as_raw(), ..Default::default() });
        let ov_ptr = ov.get();

        // SAFETY: `raw` is an overlapped server pipe handle owned by `server`, and `ov` stays
        // pinned behind `UnsafeCell` until completed or canceled below.
        let ok = unsafe { ConnectNamedPipe(raw, ov_ptr) };
        let connected = if ok != 0 {
            true
        } else {
            match last_win32_error() {
                ERROR_PIPE_CONNECTED => true,
                ERROR_NO_DATA => {
                    // Client connected and disconnected before `ConnectNamedPipe` completed;
                    // reset and reuse the same server handle in place so refcount never drops to 0.
                    // SAFETY: `raw` is a valid server pipe handle.
                    unsafe {
                        DisconnectNamedPipe(raw);
                    }
                    continue;
                }
                ERROR_IO_PENDING => {
                    // SAFETY: `raw` and `ov_ptr` remain live until `wait_overlapped` drains.
                    match unsafe { wait_overlapped(raw, event.as_raw(), ov_ptr, None, Some(cancel)) } {
                        Ok(_) => {
                            if cancel.load(Ordering::Acquire) {
                                // SAFETY: Best-effort disconnect if a client raced with shutdown cancellation.
                                unsafe {
                                    DisconnectNamedPipe(raw);
                                }
                                return Ok(None);
                            }
                            true
                        }
                        Err(ERROR_NO_DATA) => {
                            // SAFETY: `raw` is a valid server pipe handle.
                            unsafe {
                                DisconnectNamedPipe(raw);
                            }
                            continue;
                        }
                        Err(ERROR_OPERATION_ABORTED) if cancel.load(Ordering::Acquire) => return Ok(None),
                        Err(err) => return Err(win32_io_error(err)).context("ConnectNamedPipe"),
                    }
                }
                err => return Err(win32_io_error(err)).context("ConnectNamedPipe"),
            }
        };

        if connected {
            // Allocate PipeEnd events before moving `*server` out so an event-creation failure
            // leaves the server handle intact in `*server` for safe replacement by the caller.
            let read_event = create_manual_reset_event().context("CreateEventW(pipe read)")?;
            let write_event = create_manual_reset_event().context("CreateEventW(pipe write)")?;
            let handle = server.take().expect("checked Some");
            return Ok(Some(PipeEnd { handle, read_event, write_event, cancel: None, deadline: None }));
        }
    }
}

/// Non-connecting probe for whether a named pipe exists (`false` only on `ERROR_FILE_NOT_FOUND`).
pub fn pipe_exists(name: &str) -> bool {
    let name_w = to_wide(name);
    // SAFETY: `name_w` is NUL-terminated UTF-16; 1 ms timeout probes without opening a connection.
    if unsafe { WaitNamedPipeW(name_w.as_ptr(), 1) } != 0 {
        return true;
    }
    last_win32_error() != ERROR_FILE_NOT_FOUND
}

pub fn connect_pipe_named_until(name: &str, deadline: Option<Instant>) -> anyhow::Result<PipeEnd> {
    let name_w = to_wide(name);
    let mut attempt = 0usize;
    loop {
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
            verify_handle_admin_owner(&handle, false, &format!("named pipe {name}"))?;
            return PipeEnd::from_handle(handle).with_context(|| format!("initializing PipeEnd({name})"));
        }
        let err = last_win32_error();
        if err == ERROR_PIPE_BUSY {
            let wait_ms = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(
                            io::Error::new(ErrorKind::TimedOut, format!("timed out waiting for pipe {name}")).into()
                        );
                    }
                    (dl - now).as_millis().clamp(1, u128::from(ADMIN_WAIT_MS)) as u32
                }
                None if attempt < ADMIN_CONNECT_RETRIES => ADMIN_WAIT_MS,
                None => return Err(win32_io_error(err)).with_context(|| format!("CreateFileW({name})")),
            };
            attempt += 1;
            // SAFETY: `name_w` is NUL-terminated UTF-16.
            let _ = unsafe { WaitNamedPipeW(name_w.as_ptr(), wait_ms) };
            continue;
        }
        return Err(win32_io_error(err)).with_context(|| format!("CreateFileW({name})"));
    }
}

pub fn connect_pipe_named(name: &str) -> anyhow::Result<PipeEnd> {
    connect_pipe_named_until(name, None)
}

pub fn is_pipe_not_found(err: &anyhow::Error) -> bool {
    is_win32_error(err, ERROR_FILE_NOT_FOUND)
}

pub fn is_pipe_access_denied(err: &anyhow::Error) -> bool {
    is_win32_error(err, ERROR_ACCESS_DENIED)
}

fn call_pipe_list_timeout(pipe_name: &str, req: &CliReq, timeout: Duration) -> anyhow::Result<Vec<CliResp>> {
    let deadline = Instant::now() + timeout;
    let mut p = connect_pipe_named_until(pipe_name, Some(deadline))
        .context("connecting to strata-svc (is the MesaStrata service running?)")?;
    let mut io = TimeoutPipe { inner: &mut p, deadline, cancel: None };
    cli_call_list(&mut io, req)
}

fn call_pipe_one(pipe_name: &str, req: &CliReq) -> anyhow::Result<CliResp> {
    let mut p =
        connect_pipe_named(pipe_name).context("connecting to strata-svc (is the MesaStrata service running?)")?;
    cli_call_one(&mut p, req)
}

fn call_pipe_one_timeout(pipe_name: &str, req: &CliReq, timeout: Duration) -> anyhow::Result<CliResp> {
    let deadline = Instant::now() + timeout;
    let mut p = connect_pipe_named_until(pipe_name, Some(deadline))
        .context("connecting to strata-svc (is the MesaStrata service running?)")?;
    let mut io = TimeoutPipe { inner: &mut p, deadline, cancel: None };
    cli_call_one(&mut io, req)
}

pub fn query_status_on(pipe_name: &str) -> anyhow::Result<ServiceStatusSnapshot> {
    parse_status_responses(call_pipe_list_timeout(pipe_name, &CliReq::Status, STATUS_QUERY_TIMEOUT)?)
}

pub fn query_status() -> anyhow::Result<ServiceStatusSnapshot> {
    query_status_on(STATUS_PIPE_NAME)
}

pub fn query_driver_status() -> anyhow::Result<DriverStatusSnapshot> {
    parse_driver_status_responses(call_pipe_list_timeout(
        STATUS_PIPE_NAME,
        &CliReq::DriverStatus,
        STATUS_QUERY_TIMEOUT,
    )?)
}

pub fn query_recent_events() -> anyhow::Result<Vec<ActivityEvent>> {
    parse_recent_events_responses(call_pipe_list_timeout(
        STATUS_PIPE_NAME,
        &CliReq::RecentEvents,
        STATUS_QUERY_TIMEOUT,
    )?)
}

pub fn query_sources() -> anyhow::Result<Vec<SourceInfo>> {
    parse_sources_responses(call_pipe_list_timeout(ADMIN_PIPE_NAME, &CliReq::ListSources, METADATA_QUERY_TIMEOUT)?)
}

pub fn query_snapshots(source: &str) -> anyhow::Result<Vec<SnapshotInfo>> {
    parse_snapshots_responses(call_pipe_list_timeout(
        ADMIN_PIPE_NAME,
        &CliReq::ListSnapshots { source: source.to_string() },
        METADATA_QUERY_TIMEOUT,
    )?)
}

pub fn trigger_backup(source: &str) -> anyhow::Result<BackupDoneInfo> {
    parse_backup_done_response(call_pipe_one(ADMIN_PIPE_NAME, &CliReq::RunBackup { source: source.to_string() })?)
}

pub fn request_reload() -> anyhow::Result<()> {
    match call_pipe_one_timeout(ADMIN_PIPE_NAME, &CliReq::ReloadConfig, RELOAD_TIMEOUT)? {
        CliResp::Ok => Ok(()),
        other => bail!("unexpected reload reply from strata-svc: {other:?}"),
    }
}
