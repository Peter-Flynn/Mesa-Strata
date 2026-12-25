//! Shared Win32 RAII primitives, COM/privilege initialization, and I/O priority helpers.
//!
//! All imports stay strictly within `kernel32.dll`, `advapi32.dll`, `crypt32.dll`, `userenv.dll`,
//! `ole32.dll`, `oleaut32.dll`, `virtdisk.dll`, and dynamically loaded `ntdll.dll` / `vssapi.dll`
//! so `strata-svc.exe` and `strata-cli.exe` carry zero static imports of `user32.dll`,
//! `gdi32.dll`, or `shell32.dll` (required for Session-0 AppContainer).

pub mod appcontainer;
pub mod cbt;
pub mod dpapi;
pub mod eventlog;
pub mod exclusions_win;
pub mod file;
pub mod iocp_reader;
pub mod pipe;
pub mod refusals;
pub mod scm;
pub mod vhdx_mount;
pub mod vss;

pub use strata_disk::win::raw_io::{
    ConsoleCtrlGuard, FILE_SHARE_ALL, MAX_SECTOR_SIZE, OwnedHandle, OwnedRegKey, PageAlignedBuf,
    create_manual_reset_event, device_io_control, device_io_control_raw, from_wide, from_wide_ptr, ioctl_no_data,
    last_os_error, last_win32_error, open_device, open_existing_raw, open_process_token, query_disk_length,
    query_sector_size, to_wide, to_wide_os, win32_io_error,
};

use std::ffi::c_void;
use std::marker::PhantomData;
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{NonNull, null, null_mut};
use std::sync::OnceLock;

use anyhow::{Context, bail, ensure};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, LocalFree, RPC_E_CHANGED_MODE, RPC_E_TOO_LATE, S_FALSE, S_OK,
    SysAllocString, SysFreeString,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_OBJECT_TYPE,
};
use windows_sys::Win32::Security::{
    ACL, CreateWellKnownSid, GetSecurityDescriptorDacl, GetTokenInformation, IsWellKnownSid,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY,
    TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, OPEN_EXISTING,
};
use windows_sys::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoInitializeSecurity, CoUninitialize, EOAC_DYNAMIC_CLOAKING,
    RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL};
use windows_sys::core::{BSTR, GUID, HRESULT, w};

// NT `THREADINFOCLASS::ThreadIoPriority` and `IO_PRIORITY_HINT::IoPriorityLow`.
const THREAD_IO_PRIORITY: u32 = 22;
const IO_PRIORITY_LOW: i32 = 1;
const MAX_FINAL_PATH_CHARS: usize = 32_768;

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

    pub fn as_mut_psid(&mut self) -> PSID {
        self.0.as_mut_ptr().cast()
    }
}

pub fn format_hresult(hr: HRESULT) -> String {
    format!("0x{:08X}", hr as u32)
}

pub fn flatten_err(e: &anyhow::Error) -> String {
    format!("{e:#}").replace(['\r', '\n'], " ")
}

pub fn win32_error_code(err: &anyhow::Error) -> Option<u32> {
    err.chain().find_map(|c| c.downcast_ref::<std::io::Error>()).and_then(|ioe| ioe.raw_os_error()).map(|c| c as u32)
}

pub fn is_win32_error(err: &anyhow::Error, code: u32) -> bool {
    win32_error_code(err) == Some(code)
}

// A trailing separator causes `CreateFileW` to traverse a reparse point even with
// `FILE_FLAG_OPEN_REPARSE_POINT`; strip non-root trailing separators before opening.
fn dir_wide_no_trailing_sep(dir: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    while wide.len() > 1 && matches!(wide.last().copied(), Some(0x5C | 0x2F)) && wide[wide.len() - 2] != u16::from(b':')
    {
        wide.pop();
    }
    wide.push(0);
    wide
}

/// Opens an existing directory with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`,
/// failing closed if the target is a reparse point (junction/symlink) or not a directory.
pub fn open_non_reparse_dir(dir: &Path, access: u32) -> anyhow::Result<OwnedHandle> {
    let wide = dir_wide_no_trailing_sep(dir);
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` prevents following
    // pre-created junctions or symlinks when opening the directory handle.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access | FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned handle.
    let handle = unsafe { OwnedHandle::from_raw(raw) }
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context(format!("CreateFileW({})", dir.display())))?;

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
        return Err(last_os_error()).with_context(|| format!("GetFileInformationByHandle({})", dir.display()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        bail!("refusing reparse point / junction / symlink directory {}", dir.display());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        bail!("path {} is not a directory", dir.display());
    }
    Ok(handle)
}

pub fn final_path_by_handle(handle: &OwnedHandle, flags: u32) -> anyhow::Result<String> {
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: `handle` is an open Win32 handle and `buf` holds `cap` writable `u16` units.
        let n = unsafe { GetFinalPathNameByHandleW(handle.as_raw(), buf.as_mut_ptr(), buf.len() as u32, flags) };
        if n == 0 {
            return Err(last_os_error()).context("GetFinalPathNameByHandleW");
        }
        let n = n as usize;
        if n >= buf.len() {
            ensure!(n < MAX_FINAL_PATH_CHARS, "GetFinalPathNameByHandleW path exceeds {MAX_FINAL_PATH_CHARS} chars");
            cap = n + 1;
            continue;
        }
        return Ok(String::from_utf16_lossy(&buf[..n]));
    }
}

/// Verifies that the kernel object opened with `READ_CONTROL` is owned by `LocalSystem` or
/// `BUILTIN\Administrators`.
pub fn verify_handle_admin_owner(handle: &OwnedHandle, object_type: SE_OBJECT_TYPE, label: &str) -> anyhow::Result<()> {
    let mut owner_sid: PSID = null_mut();
    let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is open with `READ_CONTROL`; `raw_sd` is freed via `LocalFreePtr` below.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw(),
            object_type,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut raw_sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_io_error(status)).with_context(|| format!("GetSecurityInfo({label})"));
    }
    // SAFETY: `GetSecurityInfo` succeeded and allocated `raw_sd` via `LocalAlloc`; `owner_sid` points inside `raw_sd`.
    let _owner_sd_guard = unsafe { LocalFreePtr::from_raw(raw_sd) };
    if owner_sid.is_null() {
        bail!("{label} has null owner SID");
    }
    // SAFETY: `owner_sid` is a non-null SID inside live `raw_sd`.
    let trusted = unsafe {
        IsWellKnownSid(owner_sid, WinLocalSystemSid) != 0 || IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid) != 0
    };
    if !trusted {
        bail!("refusing {label}: owner is neither LocalSystem nor Administrators");
    }
    Ok(())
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

pub fn enable_privileges() -> anyhow::Result<()> {
    let token = open_process_token(None, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    strata_disk::win::raw_io::enable_privilege(&token, "SeBackupPrivilege")?;
    strata_disk::win::raw_io::enable_privilege(&token, "SeManageVolumePrivilege")?;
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
