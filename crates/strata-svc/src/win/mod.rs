//! Shared Win32 RAII primitives, COM/privilege initialization, and I/O priority helpers.
//!
//! All static imports stay strictly within `kernel32.dll`, `ntdll.dll`, `advapi32.dll`,
//! `crypt32.dll`, `userenv.dll`, and `virtdisk.dll` (with `ole32.dll`, `oleaut32.dll`,
//! `vssapi.dll`, `NtQueryInformationThread`, and `NtSetInformationThread` resolved dynamically)
//! so `strata-svc.exe` and `strata-cli.exe` carry zero static or transitive imports of
//! `user32.dll`, `gdi32.dll`, or `shell32.dll` (`ole32.dll` transitively imports `user32.dll`
//! and `gdi32.dll`, whose `DllMain` fails with `0xC0000142` inside a Session-0 AppContainer).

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

pub use appcontainer::ProcThreadAttrList;
pub use strata_disk::win::raw_io::{
    ConsoleCtrlGuard, FILE_OPEN_FOR_BACKUP_INTENT, FILE_SEQUENTIAL_ONLY, FILE_SHARE_ALL, FILE_SYNCHRONOUS_IO_NONALERT,
    MAX_SECTOR_SIZE, OwnedHandle, OwnedRegKey, PageAlignedBuf, TokenDwordClass, TokenUserSid, VerifiedDir,
    atomic_copy_file_in_dir, atomic_write_file_in_dir, clear_readonly_on_handle, create_manual_reset_event,
    delete_regular_file_in_dir, device_io_control, from_wide, from_wide_ptr, ioctl_no_data, last_os_error,
    last_win32_error, mark_handle_for_deletion, open_child_dir_no_follow, open_child_dir_pinned_in_dir,
    open_child_dir_pinned_in_dir_with_access, open_device, open_existing_raw, open_non_reparse_file_under_root,
    open_process_token, open_regular_file_in_dir, open_verified_dir, open_verified_dir_strict_admin,
    open_verified_parent_and_leaf, open_verified_parent_and_leaf_strict_admin, query_disk_length, query_sector_size,
    query_token_dword, query_token_info_aligned, read_reparse_mount_target, system_windows_directory, to_wide,
    to_wide_os, verify_handle_admin_only_write_dacl, verify_handle_admin_owner, verify_handle_strict_admin_dacl,
    volume_has_persistent_acls, win32_io_error,
};
pub use strata_disk::win::{FindHandle, final_path_by_handle, query_storage_property};

use std::ffi::{CStr, c_void};
use std::marker::PhantomData;
use std::mem::{size_of, size_of_val};
use std::ptr::{NonNull, null, null_mut};
use std::sync::OnceLock;

use anyhow::{Context, anyhow, bail};
use windows_sys::Win32::Foundation::{HANDLE, HMODULE, LocalFree, RPC_E_CHANGED_MODE, RPC_E_TOO_LATE, S_FALSE, S_OK};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACL, CreateWellKnownSid, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::System::Com::{
    COINIT_MULTITHREADED, EOAC_DYNAMIC_CLOAKING, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetThreadPriority, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL,
};
use windows_sys::Win32::System::Variant::VARIANT;
use windows_sys::core::{BSTR, GUID, HRESULT, PCWSTR, w};

// NT `THREADINFOCLASS::ThreadIoPriority` (0x16), `IO_PRIORITY_HINT::IoPriorityLow`, and
// `winbase.h` `THREAD_PRIORITY_ERROR_RETURN` (`MAXLONG`).
const THREAD_IO_PRIORITY: u32 = 22;
const IO_PRIORITY_LOW: u32 = 1;
const THREAD_PRIORITY_ERROR_RETURN: i32 = i32::MAX;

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

type CoInitializeExFn = unsafe extern "system" fn(*const c_void, u32) -> HRESULT;
type CoUninitializeFn = unsafe extern "system" fn();
type CoInitializeSecurityFn = unsafe extern "system" fn(
    *const c_void,
    i32,
    *const c_void,
    *const c_void,
    u32,
    u32,
    *const c_void,
    u32,
    *const c_void,
) -> HRESULT;
type CoCreateInstanceFn =
    unsafe extern "system" fn(*const GUID, *mut c_void, u32, *const GUID, *mut *mut c_void) -> HRESULT;
type CoSetProxyBlanketFn =
    unsafe extern "system" fn(*mut c_void, u32, u32, PCWSTR, u32, u32, *const c_void, u32) -> HRESULT;

pub(crate) struct Ole32Api {
    pub co_initialize_ex: CoInitializeExFn,
    pub co_uninitialize: CoUninitializeFn,
    pub co_initialize_security: CoInitializeSecurityFn,
    pub co_create_instance: CoCreateInstanceFn,
    pub co_set_proxy_blanket: CoSetProxyBlanketFn,
}

type SysAllocStringFn = unsafe extern "system" fn(*const u16) -> BSTR;
type SysFreeStringFn = unsafe extern "system" fn(BSTR);
type VariantInitFn = unsafe extern "system" fn(*mut VARIANT);
type VariantClearFn = unsafe extern "system" fn(*mut VARIANT) -> HRESULT;

pub(crate) struct OleAut32Api {
    pub sys_alloc_string: SysAllocStringFn,
    pub sys_free_string: SysFreeStringFn,
    pub variant_init: VariantInitFn,
    pub variant_clear: VariantClearFn,
}

fn load_system32_dll(name_w: PCWSTR, label: &str) -> Result<HMODULE, String> {
    // SAFETY: `name_w` is a NUL-terminated static UTF-16 DLL name; module stays loaded for process
    // lifetime so resolved function pointers in `OnceLock` remain valid.
    let module = unsafe { LoadLibraryExW(name_w, null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(format!("LoadLibraryExW({label}) failed: {}", last_os_error()));
    }
    Ok(module)
}

/// # Safety
///
/// `module` must be a loaded DLL handle that stays loaded for `'static`, and `T` must be a
/// `Copy` `extern "system" fn` pointer whose ABI matches the exported symbol `symbol`.
unsafe fn resolve_dll_proc<T: Copy>(module: HMODULE, dll: &str, symbol: &CStr) -> Result<T, String> {
    // SAFETY: `module` is valid and `symbol` is NUL-terminated ASCII.
    let raw = unsafe { GetProcAddress(module, symbol.as_ptr().cast()) }
        .ok_or_else(|| format!("GetProcAddress({dll}, {}) failed: {}", symbol.to_string_lossy(), last_os_error()))?;
    // SAFETY: Caller guarantees `T` matches the exact Win32 ABI of `symbol`.
    Ok(unsafe { std::mem::transmute_copy(&raw) })
}

static OLE32_API: OnceLock<Result<Ole32Api, String>> = OnceLock::new();
static OLEAUT32_API: OnceLock<Result<OleAut32Api, String>> = OnceLock::new();

pub(crate) fn ole32() -> anyhow::Result<&'static Ole32Api> {
    OLE32_API
        .get_or_init(|| {
            let m = load_system32_dll(w!("ole32.dll"), "ole32.dll")?;
            // SAFETY: Each symbol matches the documented `ole32.dll` Win32 COM ABI signature.
            unsafe {
                Ok(Ole32Api {
                    co_initialize_ex: resolve_dll_proc(m, "ole32.dll", c"CoInitializeEx")?,
                    co_uninitialize: resolve_dll_proc(m, "ole32.dll", c"CoUninitialize")?,
                    co_initialize_security: resolve_dll_proc(m, "ole32.dll", c"CoInitializeSecurity")?,
                    co_create_instance: resolve_dll_proc(m, "ole32.dll", c"CoCreateInstance")?,
                    co_set_proxy_blanket: resolve_dll_proc(m, "ole32.dll", c"CoSetProxyBlanket")?,
                })
            }
        })
        .as_ref()
        .map_err(|e| anyhow!("{e}"))
}

pub(crate) fn oleaut32() -> anyhow::Result<&'static OleAut32Api> {
    OLEAUT32_API
        .get_or_init(|| {
            let m = load_system32_dll(w!("oleaut32.dll"), "oleaut32.dll")?;
            // SAFETY: Each symbol matches the documented `oleaut32.dll` Win32 Automation ABI signature.
            unsafe {
                Ok(OleAut32Api {
                    sys_alloc_string: resolve_dll_proc(m, "oleaut32.dll", c"SysAllocString")?,
                    sys_free_string: resolve_dll_proc(m, "oleaut32.dll", c"SysFreeString")?,
                    variant_init: resolve_dll_proc(m, "oleaut32.dll", c"VariantInit")?,
                    variant_clear: resolve_dll_proc(m, "oleaut32.dll", c"VariantClear")?,
                })
            }
        })
        .as_ref()
        .map_err(|e| anyhow!("{e}"))
}

pub struct BStr(BSTR);

impl BStr {
    pub fn new(s: &str) -> anyhow::Result<Self> {
        let api = oleaut32()?;
        let wide = to_wide(s);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string and `api` resolved `SysAllocString`.
        let raw = unsafe { (api.sys_alloc_string)(wide.as_ptr()) };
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
        if !self.0.is_null()
            && let Some(Ok(api)) = OLEAUT32_API.get()
        {
            // SAFETY: `self.0` was allocated by `SysAllocString` and is freed exactly once.
            unsafe {
                (api.sys_free_string)(self.0);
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

    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0.as_ptr()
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

fn init_com_security(api: &Ole32Api) -> anyhow::Result<()> {
    let res = *COM_SECURITY_INIT.get_or_init(|| {
        // SAFETY: Standard process-wide COM security setup with default server auth and dynamic cloaking.
        let hr = unsafe {
            (api.co_initialize_security)(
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
        let api = ole32()?;
        // SAFETY: Initializing COM in MTA mode on the current thread with reserved pointer null.
        let hr = unsafe { (api.co_initialize_ex)(null(), COINIT_MULTITHREADED as u32) };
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
        init_com_security(api)?;
        Ok(guard)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit
            && let Some(Ok(api)) = OLE32_API.get()
        {
            // SAFETY: Matches the successful `CoInitializeEx` call on this thread.
            unsafe {
                (api.co_uninitialize)();
            }
        }
    }
}

type NtQueryInformationThreadFn = unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
type NtSetInformationThreadFn = unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> i32;

fn resolve_ntdll_proc(name: &CStr) -> Option<unsafe extern "system" fn() -> isize> {
    // SAFETY: `ntdll.dll` is permanently loaded in every Win32 process; `GetModuleHandleW` does not increment refcount.
    let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) };
    if ntdll.is_null() {
        log::warn!("GetModuleHandleW(ntdll.dll) failed: {}", last_os_error());
        return None;
    }
    // SAFETY: `ntdll` is a valid loaded module and `name` is NUL-terminated ASCII.
    let proc = unsafe { GetProcAddress(ntdll, name.as_ptr().cast()) };
    if proc.is_none() {
        log::warn!("{} export not found in ntdll.dll", name.to_string_lossy());
    }
    proc
}

fn query_thread_io_priority() -> Option<u32> {
    let raw_fn = resolve_ntdll_proc(c"NtQueryInformationThread")?;
    // SAFETY: `NtQueryInformationThread` has the standard NT `extern "system"` 5-arg signature.
    let nt_query_info: NtQueryInformationThreadFn = unsafe { std::mem::transmute(raw_fn) };
    let mut prio = 0u32;
    // SAFETY: Querying `ThreadIoPriority (22)` into a 4-byte `IO_PRIORITY_HINT` (`u32`) on the
    // current thread pseudo-handle; `ReturnLength` is optional (`_Out_opt_`).
    let status = unsafe {
        nt_query_info(
            GetCurrentThread(),
            THREAD_IO_PRIORITY,
            (&raw mut prio).cast(),
            size_of::<u32>() as u32,
            null_mut(),
        )
    };
    if status < 0 {
        log::warn!("NtQueryInformationThread(ThreadIoPriority) returned 0x{:08X}", status as u32);
        return None;
    }
    Some(prio)
}

fn set_thread_io_priority(prio: u32) -> bool {
    let Some(raw_fn) = resolve_ntdll_proc(c"NtSetInformationThread") else {
        return false;
    };
    // SAFETY: `NtSetInformationThread` has the standard NT `extern "system"` 4-arg signature.
    let nt_set_info: NtSetInformationThreadFn = unsafe { std::mem::transmute(raw_fn) };
    // SAFETY: Passing `ThreadIoPriority (22)` with a 4-byte `IO_PRIORITY_HINT` (`u32`) on the
    // current thread pseudo-handle.
    let status = unsafe {
        nt_set_info(GetCurrentThread(), THREAD_IO_PRIORITY, (&raw const prio).cast(), size_of::<u32>() as u32)
    };
    if status < 0 {
        log::warn!("NtSetInformationThread(ThreadIoPriority={prio}) returned 0x{:08X}", status as u32);
        return false;
    }
    true
}

/// Scoped RAII guard lowering the current thread's I/O (`IoPriorityLow`, avoiding
/// `THREAD_MODE_BACKGROUND_BEGIN` / `IoPriorityVeryLow` starvation) and CPU priority for bulk
/// transfer work, restoring the saved priorities on drop.
pub struct LowPriorityGuard {
    prev_io: Option<u32>,
    prev_cpu: Option<i32>,
    // Thread priority applies strictly to the entering thread.
    _not_send: PhantomData<*mut ()>,
}

impl LowPriorityGuard {
    pub fn enter() -> Self {
        let prev_io = match query_thread_io_priority() {
            Some(p) if p > IO_PRIORITY_LOW && set_thread_io_priority(IO_PRIORITY_LOW) => Some(p),
            _ => None,
        };

        // SAFETY: `GetCurrentThread()` returns the current thread pseudo-handle.
        let prev_cpu_raw = unsafe { GetThreadPriority(GetCurrentThread()) };
        let prev_cpu = if prev_cpu_raw == THREAD_PRIORITY_ERROR_RETURN {
            log::warn!("GetThreadPriority failed: {}", last_os_error());
            None
        } else if prev_cpu_raw <= THREAD_PRIORITY_BELOW_NORMAL {
            None
        } else {
            // SAFETY: `GetCurrentThread()` returns the current thread pseudo-handle; `THREAD_PRIORITY_BELOW_NORMAL` is valid.
            if unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) } == 0 {
                log::warn!("SetThreadPriority(THREAD_PRIORITY_BELOW_NORMAL) failed: {}", last_os_error());
                None
            } else {
                Some(prev_cpu_raw)
            }
        };

        Self { prev_io, prev_cpu, _not_send: PhantomData }
    }
}

impl Drop for LowPriorityGuard {
    fn drop(&mut self) {
        if let Some(prev_io) = self.prev_io {
            let _ = set_thread_io_priority(prev_io);
        }
        if let Some(prev_cpu) = self.prev_cpu {
            // SAFETY: `GetCurrentThread()` returns the current thread pseudo-handle; `prev_cpu` came from `GetThreadPriority`.
            if unsafe { SetThreadPriority(GetCurrentThread(), prev_cpu) } == 0 {
                log::warn!("SetThreadPriority({prev_cpu}) restore failed: {}", last_os_error());
            }
        }
    }
}

pub fn is_local_system() -> bool {
    TokenUserSid::query_current_process().is_ok_and(|u| u.is_local_system())
}
