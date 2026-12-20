//! Overlapped `PIPE_TYPE_BYTE` named-pipe wrappers for Session-0 AppContainer IPC
//! (`LocalSystem` parent <-> `--net-child`) and the `\\.\pipe\strata-svc` admin pipe.

use std::io::{self, ErrorKind, Read, Write};
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail};
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FlushFileBuffers, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};

use crate::win::{
    OwnedHandle, SecurityDescriptor, create_manual_reset_event, last_os_error, last_win32_error, to_wide,
};

const SESSION_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)";
const ADMIN_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const ADMIN_PIPE_BUF_SIZE: u32 = 64 * 1024;
const ADMIN_PIPE_MAX_INSTANCES: u32 = 16;
const CANCEL_POLL_MS: u32 = 100;
const ADMIN_WAIT_MS: u32 = 5_000;
const ADMIN_CONNECT_RETRIES: usize = 5;

fn cancel_and_drain(handle: HANDLE, ov: &OVERLAPPED) -> Result<u32, u32> {
    // SAFETY: `handle` and `ov` are valid; canceling this specific pending overlapped op and
    // blocking in `GetOverlappedResult` guarantees the kernel finishes touching `ov`/buffers
    // before the caller's stack frame returns.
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

fn wait_overlapped(handle: HANDLE, event: HANDLE, ov: &OVERLAPPED, cancel: Option<&AtomicBool>) -> Result<u32, u32> {
    let mut transferred = 0u32;
    let Some(flag) = cancel else {
        // SAFETY: `handle` and `ov` are valid and stay pinned until `GetOverlappedResult` completes.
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
            return cancel_and_drain(handle, ov);
        }
        // SAFETY: `event` is a valid manual-reset event bound to `ov.hEvent`.
        let wait = unsafe { WaitForSingleObject(event, CANCEL_POLL_MS) };
        match wait {
            WAIT_OBJECT_0 => {
                // SAFETY: Event signaled; retrieve completion status without blocking further.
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
                let _ = cancel_and_drain(handle, ov);
                return Err(err);
            }
        }
    }
}

pub struct PipeEnd {
    handle: OwnedHandle,
    read_event: OwnedHandle,
    write_event: OwnedHandle,
    cancel: Option<Arc<AtomicBool>>,
}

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
        // SAFETY: Best-effort flush and disconnect on a valid server pipe handle during shutdown.
        unsafe {
            FlushFileBuffers(self.handle.as_raw());
            DisconnectNamedPipe(self.handle.as_raw());
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.as_deref().is_some_and(|c| c.load(Ordering::Acquire))
    }
}

impl Read for PipeEnd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.is_cancelled() {
            return Err(io::Error::new(ErrorKind::Interrupted, "pipe read cancelled"));
        }

        let to_read = buf.len().min(u32::MAX as usize) as u32;
        // SAFETY: `read_event` is a valid manual-reset event.
        unsafe {
            ResetEvent(self.read_event.as_raw());
        }
        let mut ov = OVERLAPPED { hEvent: self.read_event.as_raw(), ..Default::default() };

        // SAFETY: `handle` is opened with `FILE_FLAG_OVERLAPPED`, `buf` is writable for `to_read` bytes,
        // and `ov` stays pinned until `GetOverlappedResult` completes or cancels below.
        let ok = unsafe { ReadFile(self.handle.as_raw(), buf.as_mut_ptr(), to_read, null_mut(), &mut ov) };
        let res = if ok != 0 {
            let mut n = 0u32;
            // SAFETY: Synchronous completion on overlapped handle; fetch exact byte count.
            unsafe {
                if GetOverlappedResult(self.handle.as_raw(), &ov, &mut n, 1) != 0 {
                    Ok(n)
                } else {
                    Err(last_win32_error())
                }
            }
        } else {
            let err = last_win32_error();
            if err == ERROR_IO_PENDING {
                wait_overlapped(self.handle.as_raw(), self.read_event.as_raw(), &ov, self.cancel.as_deref())
            } else {
                Err(err)
            }
        };

        match res {
            Ok(n) => Ok(n as usize),
            Err(ERROR_BROKEN_PIPE | ERROR_HANDLE_EOF) => Ok(0),
            Err(ERROR_OPERATION_ABORTED) if self.is_cancelled() => {
                Err(io::Error::new(ErrorKind::Interrupted, "pipe read cancelled"))
            }
            Err(err) => Err(io::Error::from_raw_os_error(err as i32)),
        }
    }
}

impl Write for PipeEnd {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.is_cancelled() {
            return Err(io::Error::new(ErrorKind::Interrupted, "pipe write cancelled"));
        }

        let to_write = buf.len().min(u32::MAX as usize) as u32;
        // SAFETY: `write_event` is a valid manual-reset event.
        unsafe {
            ResetEvent(self.write_event.as_raw());
        }
        let mut ov = OVERLAPPED { hEvent: self.write_event.as_raw(), ..Default::default() };

        // SAFETY: `handle` is opened with `FILE_FLAG_OVERLAPPED`, `buf` is readable for `to_write` bytes,
        // and `ov` stays pinned until `GetOverlappedResult` completes or cancels below.
        let ok = unsafe { WriteFile(self.handle.as_raw(), buf.as_ptr(), to_write, null_mut(), &mut ov) };
        let res = if ok != 0 {
            let mut n = 0u32;
            // SAFETY: Synchronous completion on overlapped handle; fetch exact byte count.
            unsafe {
                if GetOverlappedResult(self.handle.as_raw(), &ov, &mut n, 1) != 0 {
                    Ok(n)
                } else {
                    Err(last_win32_error())
                }
            }
        } else {
            let err = last_win32_error();
            if err == ERROR_IO_PENDING {
                wait_overlapped(self.handle.as_raw(), self.write_event.as_raw(), &ov, self.cancel.as_deref())
            } else {
                Err(err)
            }
        };

        match res {
            Ok(n) => Ok(n as usize),
            Err(ERROR_BROKEN_PIPE | ERROR_NO_DATA) => {
                Err(io::Error::new(ErrorKind::BrokenPipe, "named pipe closed by peer"))
            }
            Err(ERROR_OPERATION_ABORTED) if self.is_cancelled() => {
                Err(io::Error::new(ErrorKind::Interrupted, "pipe write cancelled"))
            }
            Err(err) => Err(io::Error::from_raw_os_error(err as i32)),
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
    let mut ov = OVERLAPPED { hEvent: connect_event.as_raw(), ..Default::default() };

    // SAFETY: `server` is an overlapped pipe handle and `ov` remains pinned until completed or canceled below.
    let ok = unsafe { ConnectNamedPipe(server.as_raw(), &mut ov) };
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
            let _ = cancel_and_drain(server.as_raw(), &ov);
        }
        return Err(open_err).context("CreateFileW(session pipe client)");
    };

    if pending {
        let mut transferred = 0u32;
        // SAFETY: Client handle is already open, so the pending `ConnectNamedPipe` completes immediately.
        if unsafe { GetOverlappedResult(server.as_raw(), &ov, &mut transferred, 1) } == 0 {
            return Err(last_os_error()).context("GetOverlappedResult(ConnectNamedPipe)");
        }
    }

    let server_end = PipeEnd::from_handle(server).context("initializing session server PipeEnd")?;
    Ok((server_end, client))
}

fn create_admin_pipe_impl(name: &str, first_instance: bool) -> anyhow::Result<OwnedHandle> {
    let name_w = to_wide(name);
    let sd = SecurityDescriptor::from_sddl(ADMIN_PIPE_SDDL)?;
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
            ADMIN_PIPE_MAX_INSTANCES,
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

/// Creates the initial admin pipe server instance (`\\.\pipe\strata-svc`) with
/// `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and SYSTEM+Administrators DACL.
pub fn create_admin_pipe_server(name: &str) -> anyhow::Result<OwnedHandle> {
    create_admin_pipe_impl(name, true)
}

/// Creates an additional admin pipe server instance with the same SYSTEM+Administrators DACL
/// and `PIPE_REJECT_REMOTE_CLIENTS` for concurrent/pipelined CLI connections.
pub fn create_admin_pipe_instance(name: &str) -> anyhow::Result<OwnedHandle> {
    create_admin_pipe_impl(name, false)
}

/// Waits asynchronously for an admin client to connect to `server`, honoring `cancel` via `CancelIoEx`.
/// Returns `Ok(None)` if cancelled before a client connected.
pub fn accept_admin_client(server: OwnedHandle, cancel: &AtomicBool) -> anyhow::Result<Option<PipeEnd>> {
    if cancel.load(Ordering::Acquire) {
        return Ok(None);
    }
    let event = create_manual_reset_event().context("CreateEventW(accept_admin_client)")?;
    let mut ov = OVERLAPPED { hEvent: event.as_raw(), ..Default::default() };

    // SAFETY: `server` is an overlapped named pipe handle and `ov` stays pinned until completed or canceled.
    let ok = unsafe { ConnectNamedPipe(server.as_raw(), &mut ov) };
    if ok != 0 {
        return Ok(Some(PipeEnd::from_handle(server)?));
    }

    match last_win32_error() {
        ERROR_PIPE_CONNECTED => Ok(Some(PipeEnd::from_handle(server)?)),
        ERROR_IO_PENDING => match wait_overlapped(server.as_raw(), event.as_raw(), &ov, Some(cancel)) {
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
            Err(err) => Err(io::Error::from_raw_os_error(err as i32)).context("ConnectNamedPipe(admin)"),
        },
        err => Err(io::Error::from_raw_os_error(err as i32)).context("ConnectNamedPipe(admin)"),
    }
}

/// Connects to the `strata-svc` admin named pipe, retrying briefly on `ERROR_PIPE_BUSY`.
pub fn connect_admin_pipe(name: &str) -> anyhow::Result<PipeEnd> {
    let name_w = to_wide(name);
    for attempt in 0..=ADMIN_CONNECT_RETRIES {
        // SAFETY: `name_w` is NUL-terminated UTF-16; `SECURITY_ANONYMOUS` prevents server impersonation of CLI.
        let raw = unsafe {
            CreateFileW(
                name_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                null_mut(),
            )
        };
        // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned pipe handle.
        if let Some(handle) = unsafe { OwnedHandle::from_raw(raw) } {
            return PipeEnd::from_handle(handle).context("initializing admin client PipeEnd");
        }
        let err = last_win32_error();
        if err == ERROR_PIPE_BUSY && attempt < ADMIN_CONNECT_RETRIES {
            // SAFETY: `name_w` is NUL-terminated UTF-16.
            let _ = unsafe { WaitNamedPipeW(name_w.as_ptr(), ADMIN_WAIT_MS) };
            continue;
        }
        return Err(io::Error::from_raw_os_error(err as i32)).with_context(|| format!("CreateFileW({name})"));
    }
    bail!("timed out waiting for admin pipe {name}")
}
