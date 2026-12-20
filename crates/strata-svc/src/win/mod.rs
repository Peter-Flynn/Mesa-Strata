//! Shared Win32 RAII primitives, COM/privilege initialization, and I/O priority helpers.
//!
//! All imports stay strictly within `kernel32.dll`, `advapi32.dll`, `crypt32.dll`, `userenv.dll`,
//! `ole32.dll`, `oleaut32.dll`, and dynamically loaded `ntdll.dll` / `vssapi.dll` so
//! `strata-svc.exe` carries zero static imports of `user32.dll`, `gdi32.dll`, or `shell32.dll`
//! (required for Session-0 AppContainer).

pub mod appcontainer;
pub mod cbt;
pub mod dpapi;
pub mod eventlog;
pub mod exclusions_win;
pub mod iocp_reader;
pub mod pipe;
pub mod refusals;
pub mod scm;
pub mod vss;

use std::cell::UnsafeCell;
use std::ffi::{OsStr, c_void};
use std::marker::PhantomData;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{NonNull, null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, bail};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, LUID, LocalFree, RPC_E_CHANGED_MODE, RPC_E_TOO_LATE, S_FALSE, S_OK,
    SysAllocString, SysFreeString,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACL, AdjustTokenPrivileges, CreateWellKnownSid, EqualSid, GetSecurityDescriptorDacl, GetTokenInformation,
    IsWellKnownSid, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, PSECURITY_DESCRIPTOR, PSID, SE_BACKUP_NAME,
    SE_MANAGE_VOLUME_NAME, SE_PRIVILEGE_ENABLED, SECURITY_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoInitializeSecurity, CoUninitialize, EOAC_DYNAMIC_CLOAKING,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Ioctl::{
    DISK_GEOMETRY, GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY, IOCTL_DISK_GET_LENGTH_INFO,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentThread, OpenProcessToken, ResetEvent, SetThreadPriority,
    THREAD_PRIORITY_BELOW_NORMAL,
};
use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR, w};

// NT `THREADINFOCLASS::ThreadIoPriority` and `IO_PRIORITY_HINT::IoPriorityLow`.
const THREAD_IO_PRIORITY: u32 = 22;
const IO_PRIORITY_LOW: i32 = 1;
const VIRTUAL_ALLOC_GRANULARITY: usize = 65_536;

pub const FILE_SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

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

pub struct LocalFreePtr(NonNull<c_void>);

impl LocalFreePtr {
    /// # Safety
    ///
    /// `ptr` must be null or a valid, uniquely owned `LocalAlloc`-allocated pointer freed once via `LocalFree`.
    pub unsafe fn from_raw(ptr: *mut c_void) -> Option<Self> {
        NonNull::new(ptr).map(Self)
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

impl Drop for LocalFreePtr {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a uniquely owned `LocalAlloc` allocation freed once.
        unsafe {
            LocalFree(self.0.as_ptr());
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
        Ok(Self { base, data_offset, len })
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

#[repr(C)]
struct IUnknownVtbl {
    query_interface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

/// Generic RAII wrapper for COM interface pointers whose first vtable entries match `IUnknown`.
pub struct ComPtr<T>(NonNull<T>);

impl<T> ComPtr<T> {
    /// Takes ownership of an existing COM interface reference without calling `AddRef`.
    ///
    /// # Safety
    ///
    /// `ptr` must be null or point to a valid COM object whose first field is a pointer to a
    /// vtable starting with `IUnknown` (`QueryInterface`, `AddRef`, `Release`), and the caller
    /// must transfer one reference count to this `ComPtr`.
    pub unsafe fn from_raw(ptr: *mut T) -> Option<Self> {
        NonNull::new(ptr).map(Self)
    }

    pub fn as_raw(&self) -> *mut T {
        self.0.as_ptr()
    }
}

impl<T> Drop for ComPtr<T> {
    fn drop(&mut self) {
        // SAFETY: `from_raw` guarantees `self.0` points to a COM interface starting with an
        // `IUnknown`-compatible vtable pointer and that we hold one reference to release.
        unsafe {
            let vtbl = *(self.0.as_ptr() as *const *const IUnknownVtbl);
            ((*vtbl).release)(self.0.as_ptr().cast());
        }
    }
}

pub struct BStr(BSTR);

impl BStr {
    pub fn new(s: &str) -> anyhow::Result<Self> {
        let wide = to_wide(s);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string.
        let raw = unsafe { SysAllocString(wide.as_ptr()) };
        if raw.is_null() {
            bail!("SysAllocString failed (out of memory)");
        }
        Ok(Self(raw))
    }

    pub fn as_raw(&self) -> BSTR {
        self.0
    }
}

impl Drop for BStr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `SysAllocString` and is freed exactly once.
            unsafe {
                SysFreeString(self.0);
            }
        }
    }
}

pub struct SecurityDescriptor(LocalFreePtr);

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> anyhow::Result<Self> {
        let wide = to_wide(sddl);
        let mut raw: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `raw` receives a `LocalAlloc` descriptor freed by `LocalFreePtr`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(), SDDL_REVISION_1, &mut raw, null_mut())
        };
        if ok == 0 {
            return Err(last_os_error())
                .with_context(|| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW({sddl})"));
        }
        // SAFETY: `ConvertStringSecurityDescriptorToSecurityDescriptorW` succeeded and allocated `raw` via `LocalAlloc`.
        let ptr = unsafe { LocalFreePtr::from_raw(raw) }.ok_or_else(|| {
            anyhow::Error::new(last_os_error())
                .context(format!("ConvertStringSecurityDescriptorToSecurityDescriptorW({sddl})"))
        })?;
        Ok(Self(ptr))
    }

    pub fn security_attributes(&self, inherit_handle: bool) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.as_ptr(),
            bInheritHandle: i32::from(inherit_handle),
        }
    }

    /// Returns the DACL pointer inside this security descriptor; valid only while `self` is alive.
    pub fn dacl(&self) -> anyhow::Result<*mut ACL> {
        let mut present = 0i32;
        let mut dacl: *mut ACL = null_mut();
        let mut defaulted = 0i32;
        // SAFETY: `self.0` is a valid security descriptor allocated by Win32; out pointers are valid stack locals.
        let ok = unsafe { GetSecurityDescriptorDacl(self.0.as_ptr(), &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 {
            return Err(last_os_error()).context("GetSecurityDescriptorDacl");
        }
        if present == 0 || dacl.is_null() {
            bail!("security descriptor does not contain a DACL");
        }
        Ok(dacl)
    }
}

/// 8-byte aligned stack storage for a Win32 well-known SID (`SECURITY_MAX_SID_SIZE` = 68 bytes).
pub struct WellKnownSid([u64; 9]);

impl WellKnownSid {
    pub fn new(kind: WELL_KNOWN_SID_TYPE, label: &str) -> anyhow::Result<Self> {
        let mut buf = [0u64; 9];
        let mut cb = size_of_val(&buf) as u32;
        // SAFETY: `buf` is 8-byte aligned and 72 bytes (>= `SECURITY_MAX_SID_SIZE` = 68 bytes).
        if unsafe { CreateWellKnownSid(kind, null_mut(), buf.as_mut_ptr().cast(), &mut cb) } == 0 {
            return Err(last_os_error()).with_context(|| format!("CreateWellKnownSid({label})"));
        }
        Ok(Self(buf))
    }

    pub fn as_psid(&self) -> PSID {
        self.0.as_ptr() as PSID
    }

    pub fn as_mut_psid(&mut self) -> PSID {
        self.0.as_mut_ptr().cast()
    }

    /// # Safety
    ///
    /// `other` must be a valid non-null `PSID`.
    pub unsafe fn equals(&self, other: PSID) -> bool {
        // SAFETY: `self.0` was populated by `CreateWellKnownSid` and caller guarantees `other` is a valid `PSID`.
        unsafe { EqualSid(self.as_psid(), other) != 0 }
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

/// Issues `DeviceIoControl` on a raw Win32 `HANDLE`, executing synchronously when
/// `overlapped_event` is `None` or waiting on the manual-reset event when `handle` was opened
/// with `FILE_FLAG_OVERLAPPED`. Overlapped calls must run before associating `handle` with an IOCP.
///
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

/// Issues `DeviceIoControl` on an `OwnedHandle`.
///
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

// Matches `DEFAULT_BLOCK_SIZE` and Win32 `VirtualAlloc` 64 KiB allocation granularity,
// keeping `FILE_FLAG_NO_BUFFERING` I/O aligned and below `MAX_EXTENT_BYTES` / `SLOT_BUF_BYTES`.
pub const MAX_SECTOR_SIZE: u32 = 65_536;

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
        _ => 4096,
    }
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

pub fn format_hresult(hr: HRESULT) -> String {
    format!("0x{:08X}", hr as u32)
}

pub fn resolve_svc_exe_path() -> anyhow::Result<std::path::PathBuf> {
    let cur_exe = std::env::current_exe().context("resolving current executable path")?;
    if cur_exe.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.eq_ignore_ascii_case("strata-svc.exe")) {
        return Ok(cur_exe);
    }
    let sibling = cur_exe.with_file_name("strata-svc.exe");
    if !sibling.is_file() {
        bail!("strata-svc.exe not found adjacent to {} (expected {})", cur_exe.display(), sibling.display());
    }
    Ok(sibling)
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

fn enable_single_privilege(token: &OwnedHandle, name: PCWSTR, label: &str) -> anyhow::Result<()> {
    let mut luid = LUID { LowPart: 0, HighPart: 0 };
    // SAFETY: `name` is a static NUL-terminated privilege name and `luid` is a valid out-pointer.
    let ok = unsafe { LookupPrivilegeValueW(null(), name, &mut luid) };
    if ok == 0 {
        return Err(last_os_error()).with_context(|| format!("LookupPrivilegeValueW({label})"));
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
    };
    // SAFETY: `token` is a valid token handle opened with `TOKEN_ADJUST_PRIVILEGES` and `tp` is initialized.
    let ok = unsafe { AdjustTokenPrivileges(token.as_raw(), 0, &tp, 0, null_mut(), null_mut()) };
    if ok == 0 {
        return Err(last_os_error()).with_context(|| format!("AdjustTokenPrivileges({label})"));
    }
    if last_win32_error() == ERROR_NOT_ALL_ASSIGNED {
        bail!("privilege {label} is not held by the current process token (ERROR_NOT_ALL_ASSIGNED)");
    }
    Ok(())
}

pub fn enable_privileges() -> anyhow::Result<()> {
    let token = open_process_token(None, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    enable_single_privilege(&token, SE_BACKUP_NAME, "SeBackupPrivilege")?;
    enable_single_privilege(&token, SE_MANAGE_VOLUME_NAME, "SeManageVolumePrivilege")?;
    Ok(())
}

static COM_SECURITY_INIT: OnceLock<Result<(), HRESULT>> = OnceLock::new();

fn init_com_security() -> anyhow::Result<()> {
    let res = *COM_SECURITY_INIT.get_or_init(|| {
        // SAFETY: Standard process-wide COM security setup with default server auth and dynamic cloaking.
        let hr = unsafe {
            CoInitializeSecurity(
                null_mut(),
                -1,
                null(),
                null(),
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                null(),
                EOAC_DYNAMIC_CLOAKING as u32,
                null(),
            )
        };
        if hr >= 0 || hr == RPC_E_TOO_LATE { Ok(()) } else { Err(hr) }
    });
    res.map_err(|hr| anyhow::anyhow!("CoInitializeSecurity failed with HRESULT {}", format_hresult(hr)))
}

/// Per-thread COM MTA initialization guard calling `CoUninitialize` only when this guard initialized COM.
pub struct ComGuard {
    should_uninit: bool,
    // COM apartment lifetime is strictly thread-affine.
    _not_send: PhantomData<*mut ()>,
}

impl ComGuard {
    pub fn init() -> anyhow::Result<Self> {
        // SAFETY: Initializing COM in MTA mode on the current thread with reserved pointer null.
        let hr = unsafe { CoInitializeEx(null(), COINIT_MULTITHREADED as u32) };
        let should_uninit = match hr {
            S_OK | S_FALSE => true,
            // Thread already initialized COM in another apartment; Microsoft forbids calling CoUninitialize.
            RPC_E_CHANGED_MODE => false,
            other if other < 0 => {
                bail!("CoInitializeEx(COINIT_MULTITHREADED) failed with HRESULT {}", format_hresult(other));
            }
            _ => true,
        };
        let guard = Self { should_uninit, _not_send: PhantomData };
        init_com_security()?;
        Ok(guard)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Matches the successful `CoInitializeEx` call on this thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Lowers thread CPU and I/O priority without using `THREAD_MODE_BACKGROUND_BEGIN` / `IoPriorityVeryLow`,
/// which can starve on busy Windows volumes. Failures are non-fatal warnings.
pub fn set_low_io_priority() {
    type NtSetInformationThreadFn = unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> i32;

    // SAFETY: `ntdll.dll` is permanently loaded in every Win32 process; `GetModuleHandleW` does not increment refcount.
    let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) };
    if ntdll.is_null() {
        log::warn!("GetModuleHandleW(ntdll.dll) failed: {}", last_os_error());
    } else {
        // SAFETY: `ntdll` is a valid loaded module and the symbol name is NUL-terminated ASCII.
        let proc = unsafe { GetProcAddress(ntdll, c"NtSetInformationThread".as_ptr().cast()) };
        if let Some(raw_fn) = proc {
            // SAFETY: `NtSetInformationThread` has the standard NT `extern "system"` 4-arg signature.
            let nt_set_info: NtSetInformationThreadFn = unsafe { std::mem::transmute(raw_fn) };
            let prio = IO_PRIORITY_LOW;
            // SAFETY: Passing `ThreadIoPriority (22)` with a 4-byte `IO_PRIORITY_HINT` (`IoPriorityLow = 1`)
            // on the current thread pseudo-handle.
            let status = unsafe {
                nt_set_info(
                    GetCurrentThread(),
                    THREAD_IO_PRIORITY,
                    (&raw const prio).cast(),
                    std::mem::size_of::<i32>() as u32,
                )
            };
            if status < 0 {
                log::warn!("NtSetInformationThread(ThreadIoPriority=IoPriorityLow) returned 0x{:08X}", status as u32);
            }
        } else {
            log::warn!("NtSetInformationThread export not found in ntdll.dll");
        }
    }

    // SAFETY: `GetCurrentThread()` returns the current thread pseudo-handle; `THREAD_PRIORITY_BELOW_NORMAL` is valid.
    let ok = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) };
    if ok == 0 {
        log::warn!("SetThreadPriority(THREAD_PRIORITY_BELOW_NORMAL) failed: {}", last_os_error());
    }
}

pub fn is_local_system() -> bool {
    let Ok(token) = open_process_token(None, TOKEN_QUERY) else {
        return false;
    };

    let mut needed = 0u32;
    // SAFETY: Sizing query for `TokenUser`.
    let ok = unsafe { GetTokenInformation(token.as_raw(), TokenUser, null_mut(), 0, &mut needed) };
    if ok == 0 && last_win32_error() != ERROR_INSUFFICIENT_BUFFER {
        return false;
    }
    if (needed as usize) < size_of::<TOKEN_USER>() {
        return false;
    }

    let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    // SAFETY: `buf` is pointer-aligned and holds at least `needed` bytes for `TOKEN_USER`.
    if unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            (buf.len() * size_of::<usize>()) as u32,
            &mut needed,
        )
    } == 0
    {
        return false;
    }
    // SAFETY: `GetTokenInformation(TokenUser)` initialized a `TOKEN_USER` at the start of `buf`.
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    // SAFETY: `user.User.Sid` points into `buf`, which stays live for this call.
    unsafe { IsWellKnownSid(user.User.Sid, WinLocalSystemSid) != 0 }
}

static CONSOLE_CANCEL: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

/// # Safety
///
/// Must only be invoked by Windows on the OS console-control handler thread while registered via
/// `SetConsoleCtrlHandler`.
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT => {
            if let Some(flag) = CONSOLE_CANCEL.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                flag.store(true, Ordering::Release);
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
        *CONSOLE_CANCEL.lock().unwrap_or_else(|e| e.into_inner()) = Some(cancel);
        // SAFETY: `console_ctrl_handler` matches `PHANDLER_ROUTINE` and only accesses a mutex-guarded `AtomicBool`.
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) };
        if ok == 0 {
            log::warn!("SetConsoleCtrlHandler(add) failed: {}", last_os_error());
            *CONSOLE_CANCEL.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return Self { installed: false };
        }
        Self { installed: true }
    }
}

impl Drop for ConsoleCtrlGuard {
    fn drop(&mut self) {
        if self.installed {
            // SAFETY: Removes the handler registered in `install`.
            unsafe {
                SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
            }
            *CONSOLE_CANCEL.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
}
