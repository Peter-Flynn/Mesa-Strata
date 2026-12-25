// SPDX-License-Identifier: CC0-1.0

//! Shared WinRE-safe Win32 RAII handles, page-aligned DMA buffers, synchronous/overlapped
//! `DeviceIoControl` helpers, console Ctrl-C guard, and cancellable sleeps.

use std::cell::UnsafeCell;
use std::ffi::{OsStr, c_void};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{NonNull, null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_BEGIN, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FlushFileBuffers, OPEN_EXISTING,
    ReadFile, SetFilePointerEx, WriteFile,
};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Ioctl::{
    DISK_GEOMETRY, GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY, IOCTL_DISK_GET_LENGTH_INFO,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken, ResetEvent};
use windows_sys::core::{GUID, PCWSTR};

use crate::layout::guid_from_fields;

// Win32 `VirtualAlloc` always returns memory aligned to the 64 KiB allocation granularity.
const VIRTUAL_ALLOC_GRANULARITY: usize = 65_536;
const SLEEP_SLICE: Duration = Duration::from_millis(100);

pub const FILE_SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
pub const MAX_SECTOR_SIZE: u32 = 65_536;

pub struct OwnedHandle(HANDLE);

// SAFETY: Win32 kernel object handles are process-global opaque indices safe to move across threads.
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    /// # Safety
    ///
    /// `raw` must either be null, `INVALID_HANDLE_VALUE`, or a valid, uniquely owned Win32 kernel
    /// handle that can be closed with `CloseHandle`.
    pub unsafe fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE { None } else { Some(Self(raw)) }
    }

    pub fn as_raw(&self) -> HANDLE {
        self.0
    }

    pub fn into_raw(self) -> HANDLE {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid uniquely owned handle verified non-null and non-invalid on construction.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub struct OwnedRegKey(HKEY);

impl OwnedRegKey {
    /// # Safety
    ///
    /// `raw` must be null or a valid, uniquely owned `HKEY` that can be closed with `RegCloseKey`.
    pub unsafe fn from_raw(raw: HKEY) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    pub fn open_hklm_read(subkey: &str) -> Option<Self> {
        let wide = to_wide(subkey);
        // SAFETY: `HKEY_LOCAL_MACHINE` is a predefined root handle and `wide` is NUL-terminated UTF-16.
        unsafe { Self::open_read_raw(HKEY_LOCAL_MACHINE, wide.as_ptr()) }
    }

    pub fn open_subkey_read(&self, name_wide: &[u16]) -> Option<Self> {
        if name_wide.last() != Some(&0) {
            return None;
        }
        // SAFETY: `self.0` is an open registry key and `name_wide` is NUL-terminated UTF-16.
        unsafe { Self::open_read_raw(self.0, name_wide.as_ptr()) }
    }

    /// # Safety
    ///
    /// `root` must be a valid open or predefined `HKEY` and `subkey` must point to a NUL-terminated UTF-16 string.
    unsafe fn open_read_raw(root: HKEY, subkey: PCWSTR) -> Option<Self> {
        let mut hkey: HKEY = null_mut();
        // SAFETY: Caller guarantees `root` is valid and `subkey` is NUL-terminated UTF-16.
        let status = unsafe { RegOpenKeyExW(root, subkey, 0, KEY_READ, &mut hkey) };
        if status == ERROR_SUCCESS {
            // SAFETY: `RegOpenKeyExW` succeeded and returned an owned registry key handle.
            unsafe { Self::from_raw(hkey) }
        } else {
            None
        }
    }

    pub fn as_raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid uniquely owned `HKEY` verified non-null on construction.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

/// Page-aligned (minimum 64 KiB via `VirtualAlloc`) zero-initialized DMA/direct-I/O buffer.
pub struct PageAlignedBuf {
    base: NonNull<u8>,
    data_offset: usize,
    len: usize,
}

// SAFETY: `PageAlignedBuf` uniquely owns its `VirtualAlloc` region with no thread-local state.
unsafe impl Send for PageAlignedBuf {}
// SAFETY: Shared references only allow immutable reads of the owned memory region.
unsafe impl Sync for PageAlignedBuf {}

impl PageAlignedBuf {
    pub fn new(len: usize) -> std::io::Result<Self> {
        Self::new_aligned(len, 4096)
    }

    pub fn new_aligned(len: usize, align: usize) -> std::io::Result<Self> {
        let eff_align = align
            .max(4096)
            .checked_next_power_of_two()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "alignment overflow"))?;
        let extra = if eff_align > VIRTUAL_ALLOC_GRANULARITY { eff_align } else { 0 };
        let alloc_len = len
            .max(1)
            .checked_add(extra)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "buffer size overflow"))?;

        // SAFETY: Passing `null()` lets the OS choose a committed, zero-filled, 64 KiB-aligned region.
        let raw = unsafe { VirtualAlloc(null(), alloc_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        let Some(base) = NonNull::new(raw.cast::<u8>()) else {
            return Err(last_os_error());
        };
        let addr = base.as_ptr() as usize;
        let rem = addr & (eff_align - 1);
        let data_offset = if rem == 0 { 0 } else { eff_align - rem };
        let buf = Self { base, data_offset, len };
        if data_offset > extra {
            return Err(std::io::Error::other(format!(
                "VirtualAlloc alignment offset {data_offset} exceeds reserved padding {extra}"
            )));
        }
        Ok(buf)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_ptr(&self) -> *const u8 {
        // SAFETY: `data_offset + len` lies within the `VirtualAlloc` allocation.
        unsafe { self.base.as_ptr().add(self.data_offset) }
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        // SAFETY: `data_offset + len` lies within the uniquely owned `VirtualAlloc` allocation.
        unsafe { self.base.as_ptr().add(self.data_offset) }
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `VirtualAlloc(MEM_COMMIT)` zero-initializes the entire region.
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self` uniquely owns the zero-initialized region of at least `self.len` bytes.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr(), self.len) }
    }
}

impl Drop for PageAlignedBuf {
    fn drop(&mut self) {
        // SAFETY: `self.base` was returned by `VirtualAlloc(..., MEM_RESERVE | MEM_COMMIT, ...)` and
        // `dwSize = 0` with `MEM_RELEASE` releases the entire allocation once.
        unsafe {
            VirtualFree(self.base.as_ptr().cast(), 0, MEM_RELEASE);
        }
    }
}

pub fn create_manual_reset_event() -> std::io::Result<OwnedHandle> {
    // SAFETY: Anonymous manual-reset unsignaled event with default security attributes.
    let raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    // SAFETY: `CreateEventW` returns null on failure or a newly owned event handle.
    unsafe { OwnedHandle::from_raw(raw) }.ok_or_else(last_os_error)
}

pub fn open_existing_raw(path: &str, access: u32, share_mode: u32, flags: u32) -> Result<OwnedHandle, u32> {
    let wide = to_wide(path);
    // SAFETY: `wide` is NUL-terminated UTF-16; no security attributes or template handle are passed.
    let raw = unsafe { CreateFileW(wide.as_ptr(), access, share_mode, null(), OPEN_EXISTING, flags, null_mut()) };
    // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned kernel handle.
    unsafe { OwnedHandle::from_raw(raw) }.ok_or_else(last_win32_error)
}

pub fn open_device(path: &str, access: u32, share_mode: u32, flags: u32) -> anyhow::Result<OwnedHandle> {
    open_existing_raw(path, access, share_mode, flags)
        .map_err(|err| anyhow::Error::new(win32_io_error(err)).context(format!("CreateFileW({path})")))
}

/// # Safety
///
/// `handle` must be a valid open Win32 kernel handle compatible with `ioctl` (and opened with
/// `FILE_FLAG_OVERLAPPED` when `overlapped_event` is `Some`). `in_buf` must be null (when
/// `in_len == 0`) or readable for `in_len` bytes, and `out_buf` must be null (when `out_len == 0`)
/// or writable for `out_len` bytes, satisfying the layout and alignment expected by `ioctl`.
pub unsafe fn device_io_control_raw(
    handle: HANDLE,
    overlapped_event: Option<&OwnedHandle>,
    ioctl: u32,
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> Result<u32, (u32, u32)> {
    let mut returned = 0u32;
    let Some(event) = overlapped_event else {
        // SAFETY: Caller guarantees `handle` and `in_buf`/`out_buf` satisfy `ioctl` for `in_len`/`out_len`.
        let ok = unsafe { DeviceIoControl(handle, ioctl, in_buf, in_len, out_buf, out_len, &mut returned, null_mut()) };
        return if ok != 0 { Ok(returned) } else { Err((last_win32_error(), returned)) };
    };

    // SAFETY: `event` is a valid manual-reset event handle.
    unsafe {
        ResetEvent(event.as_raw());
    }
    let ov = UnsafeCell::new(OVERLAPPED { hEvent: event.as_raw(), ..Default::default() });
    let ov_ptr = ov.get();
    // Win32 requires `lpBytesReturned = NULL` on overlapped `DeviceIoControl`; actual byte count is
    // retrieved from `OVERLAPPED` via `GetOverlappedResult`.
    // SAFETY: Caller guarantees `handle` and `in_buf`/`out_buf` satisfy `ioctl`; `ov` stays pinned
    // behind `UnsafeCell` until `GetOverlappedResult` completes below.
    let ok = unsafe { DeviceIoControl(handle, ioctl, in_buf, in_len, out_buf, out_len, null_mut(), ov_ptr) };
    let err = if ok != 0 { 0 } else { last_win32_error() };
    if ok != 0 || err == ERROR_IO_PENDING {
        // SAFETY: `handle` and `ov_ptr` are valid; `bWait = 1` blocks until the kernel finishes touching `ov`/buffers.
        let res = unsafe { GetOverlappedResult(handle, ov_ptr, &mut returned, 1) };
        return if res != 0 { Ok(returned) } else { Err((last_win32_error(), returned)) };
    }
    if err == ERROR_MORE_DATA {
        // SAFETY: Synchronous `ERROR_MORE_DATA` populates `ov.InternalHigh`; `bWait = 0` reads it without blocking.
        unsafe {
            GetOverlappedResult(handle, ov_ptr, &mut returned, 0);
        }
    }
    Err((err, returned))
}

/// # Safety
///
/// `in_buf` must be null (when `in_len == 0`) or readable for `in_len` bytes, and `out_buf`
/// must be null (when `out_len == 0`) or writable for `out_len` bytes, satisfying the layout
/// and alignment expected by `ioctl`.
pub unsafe fn device_io_control(
    handle: &OwnedHandle,
    overlapped_event: Option<&OwnedHandle>,
    ioctl: u32,
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> Result<u32, (u32, u32)> {
    // SAFETY: `handle` is an open `OwnedHandle` and caller guarantees buffer/ioctl invariants.
    unsafe { device_io_control_raw(handle.as_raw(), overlapped_event, ioctl, in_buf, in_len, out_buf, out_len) }
}

pub fn ioctl_no_data(handle: &OwnedHandle, code: u32, overlapped_event: Option<&OwnedHandle>) -> Result<(), u32> {
    // SAFETY: `code` takes no input or output buffers.
    unsafe { device_io_control(handle, overlapped_event, code, null(), 0, null_mut(), 0) }
        .map(|_| ())
        .map_err(|(err, _)| err)
}

pub fn query_disk_length(
    handle: &OwnedHandle,
    overlapped_event: Option<&OwnedHandle>,
    label: &str,
) -> anyhow::Result<u64> {
    let mut len_info = GET_LENGTH_INFORMATION::default();
    // SAFETY: `len_info` is a writable `GET_LENGTH_INFORMATION` for `IOCTL_DISK_GET_LENGTH_INFO`.
    unsafe {
        device_io_control(
            handle,
            overlapped_event,
            IOCTL_DISK_GET_LENGTH_INFO,
            null(),
            0,
            (&raw mut len_info).cast(),
            size_of::<GET_LENGTH_INFORMATION>() as u32,
        )
    }
    .map_err(|(err, _)| {
        anyhow::Error::new(win32_io_error(err)).context(format!("IOCTL_DISK_GET_LENGTH_INFO({label})"))
    })?;
    if len_info.Length < 0 {
        bail!("IOCTL_DISK_GET_LENGTH_INFO({label}) returned negative length {}", len_info.Length);
    }
    Ok(len_info.Length as u64)
}

pub fn query_sector_size(handle: &OwnedHandle, overlapped_event: Option<&OwnedHandle>) -> u32 {
    let mut geom = DISK_GEOMETRY::default();
    // SAFETY: `geom` is a writable `DISK_GEOMETRY` for `IOCTL_DISK_GET_DRIVE_GEOMETRY`.
    let res = unsafe {
        device_io_control(
            handle,
            overlapped_event,
            IOCTL_DISK_GET_DRIVE_GEOMETRY,
            null(),
            0,
            (&raw mut geom).cast(),
            size_of::<DISK_GEOMETRY>() as u32,
        )
    };
    match res {
        Ok(_)
            if geom.BytesPerSector >= 512
                && geom.BytesPerSector <= MAX_SECTOR_SIZE
                && geom.BytesPerSector.is_power_of_two() =>
        {
            geom.BytesPerSector
        }
        _ => 512,
    }
}

pub fn seek_to(handle: &OwnedHandle, offset: u64) -> anyhow::Result<()> {
    let pos = i64::try_from(offset).context("disk seek offset overflows i64")?;
    let mut new_pos = 0i64;
    // SAFETY: `handle` is an open file/device handle and `new_pos` is a valid stack local.
    if unsafe { SetFilePointerEx(handle.as_raw(), pos, &mut new_pos, FILE_BEGIN) } == 0 {
        return Err(last_os_error()).with_context(|| format!("SetFilePointerEx({offset})"));
    }
    Ok(())
}

pub fn read_aligned(
    handle: &OwnedHandle,
    label: &str,
    offset: u64,
    buf: &mut PageAlignedBuf,
    aligned_len: usize,
) -> anyhow::Result<usize> {
    ensure!(aligned_len <= buf.len(), "aligned read length {aligned_len} exceeds buffer {} on {label}", buf.len());
    let aligned_len_u32 = u32::try_from(aligned_len)
        .with_context(|| format!("aligned read length {aligned_len} overflows u32 on {label}"))?;
    seek_to(handle, offset)?;
    let mut got = 0u32;
    // SAFETY: `handle` is open, `buf` is 64 KiB-aligned via `VirtualAlloc`, and `aligned_len <= buf.len()`.
    if unsafe { ReadFile(handle.as_raw(), buf.as_mut_ptr(), aligned_len_u32, &mut got, null_mut()) } == 0 {
        return Err(last_os_error()).with_context(|| format!("ReadFile({label}, offset={offset}, len={aligned_len})"));
    }
    Ok(got as usize)
}

pub fn write_aligned(
    handle: &OwnedHandle,
    label: &str,
    offset: u64,
    buf: &PageAlignedBuf,
    aligned_len: usize,
) -> anyhow::Result<()> {
    ensure!(aligned_len <= buf.len(), "aligned write length {aligned_len} exceeds buffer {} on {label}", buf.len());
    let aligned_len_u32 = u32::try_from(aligned_len)
        .with_context(|| format!("aligned write length {aligned_len} overflows u32 on {label}"))?;
    seek_to(handle, offset)?;
    let mut written = 0u32;
    // SAFETY: `handle` is open, `buf` is 64 KiB-aligned via `VirtualAlloc`, and `aligned_len <= buf.len()`.
    if unsafe { WriteFile(handle.as_raw(), buf.as_ptr(), aligned_len_u32, &mut written, null_mut()) } == 0 {
        return Err(last_os_error()).with_context(|| format!("WriteFile({label}, offset={offset}, len={aligned_len})"));
    }
    ensure!(
        written as usize == aligned_len,
        "short raw write on {label} at offset {offset}: wrote {written} of {aligned_len} bytes"
    );
    Ok(())
}

pub fn flush_file_buffers(handle: &OwnedHandle, label: &str) -> anyhow::Result<()> {
    // SAFETY: `handle` is a valid open writable Win32 handle.
    if unsafe { FlushFileBuffers(handle.as_raw()) } == 0 {
        return Err(last_os_error()).with_context(|| format!("FlushFileBuffers({label})"));
    }
    Ok(())
}

pub fn to_wide(s: &str) -> Vec<u16> {
    let mut out: Vec<u16> = s.encode_utf16().collect();
    out.push(0);
    out
}

pub fn to_wide_os(s: &OsStr) -> Vec<u16> {
    let mut out: Vec<u16> = s.encode_wide().collect();
    out.push(0);
    out
}

pub fn from_wide(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

/// # Safety
///
/// `ptr` must be null or point to a valid, properly aligned, NUL-terminated UTF-16 string.
pub unsafe fn from_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: Caller guarantees `ptr` is valid through its terminating NUL code unit.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `ptr` is valid for `len` contiguous `u16` elements.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

pub fn last_os_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

pub fn last_win32_error() -> u32 {
    // SAFETY: `GetLastError` has no preconditions.
    unsafe { GetLastError() }
}

pub fn win32_io_error(code: u32) -> std::io::Error {
    std::io::Error::from_raw_os_error(code as i32)
}

pub fn guid_to_bytes(g: GUID) -> [u8; 16] {
    guid_from_fields(g.data1, g.data2, g.data3, g.data4)
}

pub fn open_process_token(process: Option<&OwnedHandle>, access: u32) -> anyhow::Result<OwnedHandle> {
    // SAFETY: `process` is a valid owned process handle or `GetCurrentProcess()` pseudo-handle.
    let proc_h = process.map_or_else(|| unsafe { GetCurrentProcess() }, OwnedHandle::as_raw);
    let mut raw_token: HANDLE = null_mut();
    // SAFETY: `proc_h` is a valid process handle and `raw_token` is a writable out-pointer.
    if unsafe { OpenProcessToken(proc_h, access, &mut raw_token) } == 0 {
        return Err(last_os_error()).context("OpenProcessToken");
    }
    // SAFETY: `OpenProcessToken` succeeded and returned a newly owned token handle.
    unsafe { OwnedHandle::from_raw(raw_token) }.context("OpenProcessToken returned null handle")
}

pub fn enable_privilege(token: &OwnedHandle, name: &str) -> anyhow::Result<()> {
    let name_w = to_wide(name);
    let mut luid = LUID { LowPart: 0, HighPart: 0 };
    // SAFETY: `name_w` is a NUL-terminated UTF-16 privilege name and `luid` is a valid out-pointer.
    let ok = unsafe { LookupPrivilegeValueW(null(), name_w.as_ptr(), &mut luid) };
    if ok == 0 {
        return Err(last_os_error()).with_context(|| format!("LookupPrivilegeValueW({name})"));
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
    };
    // SAFETY: `token` is a valid token handle opened with `TOKEN_ADJUST_PRIVILEGES` and `tp` is initialized.
    let ok = unsafe { AdjustTokenPrivileges(token.as_raw(), 0, &tp, 0, null_mut(), null_mut()) };
    if ok == 0 {
        return Err(last_os_error()).with_context(|| format!("AdjustTokenPrivileges({name})"));
    }
    if last_win32_error() == ERROR_NOT_ALL_ASSIGNED {
        bail!("privilege {name} is not held by the current process token (ERROR_NOT_ALL_ASSIGNED)");
    }
    Ok(())
}

/// Calls `kernel32!GetSystemWindowsDirectoryW` directly so `strata-disk` stays strictly within its
/// minimal WinRE-safe `windows-sys` feature set.
pub fn system_windows_directory() -> anyhow::Result<String> {
    // SAFETY: `GetSystemWindowsDirectoryW` is a standard `kernel32.dll` export matching this exact Win32 ABI signature.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemWindowsDirectoryW(lpbuffer: *mut u16, usize: u32) -> u32;
    }

    let mut buf = vec![0u16; 260];
    loop {
        // SAFETY: `buf` is writable for `buf.len()` UTF-16 code units.
        let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 {
            return Err(last_os_error()).context("GetSystemWindowsDirectoryW");
        }
        if (n as usize) < buf.len() {
            return Ok(String::from_utf16_lossy(&buf[..n as usize]));
        }
        buf.resize((n as usize) + 1, 0);
    }
}

pub fn sleep_cancellable(wait: Duration, cancel: Option<&AtomicBool>) -> anyhow::Result<()> {
    let deadline = Instant::now() + wait;
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(strata_blockio::Error::Cancelled.into());
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        std::thread::sleep((deadline - now).min(SLEEP_SLICE));
    }
}

// Windows allows ~5 s before terminating a process on `CTRL_CLOSE_EVENT`, and terminates it as
// soon as the handler returns; waiting up to 4 s lets `ConsoleCtrlGuard::drop` complete after
// teardown (`DeleteVolumeMountPointW`, `DetachVirtualDisk`, temp `.vhdx` removal).
const CTRL_CLOSE_GRACE: Duration = Duration::from_secs(4);

struct ConsoleCtrlState {
    cancel: Option<Arc<AtomicBool>>,
    done: bool,
}

fn console_ctrl_state() -> &'static (Mutex<ConsoleCtrlState>, Condvar) {
    static STATE: OnceLock<(Mutex<ConsoleCtrlState>, Condvar)> = OnceLock::new();
    STATE.get_or_init(|| (Mutex::new(ConsoleCtrlState { cancel: None, done: true }), Condvar::new()))
}

/// # Safety
///
/// Must only be invoked by Windows on the OS console-control handler thread while registered via
/// `SetConsoleCtrlHandler`.
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => {
            let (lock, _) = console_ctrl_state();
            if let Some(flag) = lock.lock().unwrap_or_else(|e| e.into_inner()).cancel.as_ref() {
                flag.store(true, Ordering::Release);
            }
            1
        }
        CTRL_CLOSE_EVENT => {
            let (lock, cv) = console_ctrl_state();
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(flag) = st.cancel.as_ref() {
                flag.store(true, Ordering::Release);
            }
            let deadline = Instant::now() + CTRL_CLOSE_GRACE;
            while !st.done {
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                let (next, res) = cv.wait_timeout(st, rem).unwrap_or_else(|e| e.into_inner());
                st = next;
                if res.timed_out() {
                    break;
                }
            }
            1
        }
        _ => 0,
    }
}

pub struct ConsoleCtrlGuard {
    installed: bool,
}

impl ConsoleCtrlGuard {
    pub fn install(cancel: Arc<AtomicBool>) -> Self {
        let (lock, cv) = console_ctrl_state();
        {
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.cancel = Some(cancel);
            st.done = false;
        }
        // SAFETY: `console_ctrl_handler` matches `PHANDLER_ROUTINE` and only accesses the static mutex/condvar state.
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) };
        if ok == 0 {
            log::warn!("SetConsoleCtrlHandler(add) failed: {}", last_os_error());
            let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
            st.cancel = None;
            st.done = true;
            cv.notify_all();
            return Self { installed: false };
        }
        Self { installed: true }
    }
}

impl Drop for ConsoleCtrlGuard {
    fn drop(&mut self) {
        if self.installed {
            // Wake any `CTRL_CLOSE_EVENT` thread BEFORE removing the handler so Windows does not
            // deadlock handler unregistration against an active callback.
            let (lock, cv) = console_ctrl_state();
            {
                let mut st = lock.lock().unwrap_or_else(|e| e.into_inner());
                st.cancel = None;
                st.done = true;
                cv.notify_all();
            }
            // SAFETY: Removes the handler registered in `install`.
            unsafe {
                SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
            }
        }
    }
}
