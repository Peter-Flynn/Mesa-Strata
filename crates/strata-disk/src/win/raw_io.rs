// SPDX-License-Identifier: CC0-1.0

//! Shared WinRE-safe Win32 RAII handles, page-aligned DMA buffers, synchronous/overlapped
//! `DeviceIoControl` helpers, aligned raw disk/volume I/O, volume lock/dismount helpers,
//! System32 executable resolution, and console Ctrl-C guard.

use std::cell::UnsafeCell;
use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io::{self, Write};
use std::mem::{MaybeUninit, align_of, offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{NonNull, null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_blockio::hash::MAX_EXTENT_BYTES;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
    ERROR_IO_PENDING, ERROR_LOCK_VIOLATION, ERROR_MORE_DATA, ERROR_MR_MID_NOT_FOUND, ERROR_NO_MORE_FILES,
    ERROR_NO_MORE_ITEMS, ERROR_NOT_ALL_ASSIGNED, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, LUID, NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError,
    STATUS_ACCESS_DENIED, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, UNICODE_STRING,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, AdjustTokenPrivileges,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetKernelObjectSecurity, GetLengthSid,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetSidIdentifierAuthority, GetSidSubAuthority,
    GetSidSubAuthorityCount, GetTokenInformation, INHERIT_ONLY_ACE, IsValidSid, IsWellKnownSid, LUID_AND_ATTRIBUTES,
    LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION, PSID, SE_PRIVILEGE_ENABLED, SECURITY_NT_AUTHORITY,
    SECURITY_QUALITY_OF_SERVICE, SECURITY_STATIC_TRACKING, SecurityAnonymous, TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE,
    TOKEN_INFORMATION_CLASS, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenElevationType,
    TokenIsAppContainer, TokenSessionId, TokenUser, WinBuiltinAdministratorsSid, WinCreatorOwnerSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DELETE_CHILD, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE,
    FILE_SHARE_NONE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, FIND_FIRST_EX_LARGE_FETCH, FINDEX_INFO_LEVELS, FileBasicInfo, FileDispositionInfo,
    FindClose, FindExInfoBasic, FindExInfoStandard, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
    FlushFileBuffers, GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, OPEN_EXISTING, READ_CONTROL, ReadFile, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
    SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_DOS, VOLUME_NAME_GUID, WIN32_FIND_DATAW, WRITE_DAC,
    WRITE_OWNER, WriteFile,
};
use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler};
use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, IO_STATUS_BLOCK, OVERLAPPED};
use windows_sys::Win32::System::Ioctl::{
    DEVICE_DATA_SET_RANGE, DEVICE_LB_PROVISIONING_DESCRIPTOR, DEVICE_MANAGE_DATA_SET_ATTRIBUTES, DISK_GEOMETRY,
    FSCTL_DISMOUNT_VOLUME, FSCTL_GET_REPARSE_POINT, FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME, GET_LENGTH_INFORMATION,
    IOCTL_DISK_GET_DRIVE_GEOMETRY, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
    IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_PROPERTY_ID, STORAGE_PROPERTY_QUERY,
    StorageDeviceLBProvisioningProperty,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess, OpenProcessToken, ResetEvent};
use windows_sys::core::PCWSTR;

pub use crate::layout::MAX_SECTOR_SIZE;
use crate::layout::{format_guid, new_guid_v4, read_u32_le, read_u64_le, valid_logical_sector_size};
pub(crate) use crate::plan::RzatTrimGeometry;
use crate::plan::{
    IO_REPARSE_TAG_MOUNT_POINT, MAX_WIN_PATH_COMPONENTS, ParsedReparsePoint, WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK,
    WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK, WIN_DACL_UNTRUSTED_WRITE_MASK, WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND,
    WIN_INHERIT_ONLY_ACE, WinLocalPath, ace_flags_inherit_only, dacl_inherit_only_allows_creator_owner,
    dacl_mask_matches, final_path_matches_verified_parent, has_win_device_prefix,
    is_allowed_compact_os_wof_reparse_buffer, parse_reparse_data_buffer, parse_win_local_abs_path,
    reject_unsafe_win_file_prefix, validate_win_path_component,
};

// Win32 `VirtualAlloc` always returns memory aligned to the 64 KiB allocation granularity.
const VIRTUAL_ALLOC_GRANULARITY: usize = 65_536;
const LOCK_RETRIES: usize = 5;
const LOCK_RETRY_WAIT: Duration = Duration::from_millis(200);
// Win32 `UNICODE_STRING` extended-length path cap (UTF-16 code units).
const MAX_FINAL_PATH_CHARS: usize = 32_768;
// Caps registry string allocations at 64 KiB against oversized values.
pub const MAX_REG_VALUE_BYTES: usize = 65_536;
// Windows registry key names cap at 255 UTF-16 code units plus the terminating NUL.
const INITIAL_REG_SUBKEY_CHARS: usize = 256;
const MAX_REG_STRING_RETRIES: usize = 4;
const MAX_SECURITY_DESCRIPTOR_BYTES: usize = 65_536;
const MAX_SECURITY_QUERY_RETRIES: usize = 3;
// `TOKEN_USER` plus a max-size Win32 SID (`SECURITY_MAX_SID_SIZE` = 68 bytes) fits well under 4 KiB.
const MAX_TOKEN_USER_BYTES: usize = 4_096;
const MAX_REPARSE_HOPS: usize = 8;
const MAX_TMP_CREATE_RETRIES: usize = 16;
// Windows `winnt.h` `MAXIMUM_REPARSE_DATA_BUFFER_SIZE` (16 KiB NTFS reparse buffer limit).
const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;
// `NT SERVICE\TrustedInstaller`: `S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`
// (`SECURITY_NT_AUTHORITY` + `SECURITY_SERVICE_ID_BASE_RID = 80` + SHA-1("TRUSTEDINSTALLER")).
const TRUSTED_INSTALLER_SUB_AUTHORITIES: [u32; 6] =
    [80, 956_008_885, 3_418_522_649, 1_831_038_044, 1_853_292_631, 2_271_478_464];

// Windows `winnt.h` DACL ACE type codes and minimum 8-byte Win32 `SID` header size.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 12;
const MIN_WIN32_SID_BYTES: usize = 8;

const _: () = {
    assert!(
        WIN_DACL_UNTRUSTED_WRITE_MASK
            == (FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_WRITE_EA
                | FILE_WRITE_ATTRIBUTES
                | FILE_DELETE_CHILD
                | DELETE
                | WRITE_DAC
                | WRITE_OWNER
                | GENERIC_WRITE
                | GENERIC_ALL)
    );
    assert!(0x0000_0004 == FILE_APPEND_DATA);
    assert!(0x0000_0006 == (FILE_WRITE_DATA | FILE_APPEND_DATA));
    assert!(WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND == (WIN_DACL_UNTRUSTED_WRITE_MASK & !FILE_APPEND_DATA));
    assert!(
        WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK
            == (FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL)
    );
    assert!(WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK == (WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK & !DELETE));
    assert!(WIN_INHERIT_ONLY_ACE == INHERIT_ONLY_ACE as u8);
};

// Windows WDK `wdm.h` `NtCreateFile` dispositions, `IO_STATUS_BLOCK.Information` values, create
// options, and `NtSetInformationFile` classes.
const FILE_OPEN: u32 = 0x0000_0001;
const FILE_CREATE: u32 = 0x0000_0002;
const FILE_CREATED: usize = 2;
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_SYNCHRONOUS_IO_ALERT: u32 = 0x0000_0010;
pub const FILE_SEQUENTIAL_ONLY: u32 = 0x0000_0004;
pub const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
pub const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x0000_4000;
const FILE_RENAME_INFORMATION_CLASS: u32 = 10;
// Windows `winnt.h` `FILE_PERSISTENT_ACLS` volume attribute flag.
const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;
// Windows `winnt.h` `NtLoadKeyEx` / `NtUnloadKey2` flags.
const REG_FORCE_UNLOAD: u32 = 0x0000_0001;
const REG_APP_HIVE: u32 = 0x0000_0010;
const REG_PROCESS_PRIVATE: u32 = 0x0000_0020;
const REG_HIVE_NO_RM: u32 = 0x0000_0100;
const REG_APP_HIVE_OPEN_READ_ONLY: u32 = 0x0000_2000;

pub const FILE_SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *const UNICODE_STRING,
    attributes: u32,
    security_descriptor: *const c_void,
    security_quality_of_service: *const c_void,
}

// SAFETY: `NtCreateFile`, `NtSetInformationFile`, `NtLoadKeyEx`, and `NtUnloadKey2` are standard
// `ntdll.dll` exports matching the Windows WDK/NT ABI signatures.
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *const ObjectAttributes,
        io_status_block: *mut IO_STATUS_BLOCK,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> NTSTATUS;
    fn NtSetInformationFile(
        file_handle: HANDLE,
        io_status_block: *mut IO_STATUS_BLOCK,
        file_information: *const c_void,
        length: u32,
        file_information_class: u32,
    ) -> NTSTATUS;
    fn NtLoadKeyEx(
        target_key: *const ObjectAttributes,
        source_file: *const ObjectAttributes,
        flags: u32,
        trust_class_key: HANDLE,
        event: HANDLE,
        desired_access: u32,
        root_handle: *mut HANDLE,
        io_status: *mut IO_STATUS_BLOCK,
    ) -> NTSTATUS;
    fn NtUnloadKey2(target_key: *const ObjectAttributes, flags: u32) -> NTSTATUS;
}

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
}

impl From<OwnedHandle> for File {
    fn from(handle: OwnedHandle) -> Self {
        let raw = handle.0;
        std::mem::forget(handle);
        // SAFETY: `raw` is a valid, uniquely owned Win32 file handle; `forget` transfers
        // ownership to `std::fs::File` so `CloseHandle` runs once on drop.
        unsafe { File::from_raw_handle(raw) }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegQueryError {
    Oversized { val_type: REG_VALUE_TYPE, len: u32 },
    UnexpectedType { val_type: REG_VALUE_TYPE, len: u32 },
    Win32(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegString {
    pub value: String,
    pub expand_sz: bool,
}

fn decode_reg_utf16_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> =
        bytes.as_chunks::<2>().0.iter().map(|&pair| u16::from_le_bytes(pair)).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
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
        if subkey.contains('\0') {
            return None;
        }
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

    pub fn query_value_type(&self, value_name: &str) -> Result<Option<REG_VALUE_TYPE>, u32> {
        if value_name.contains('\0') {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let name_w = to_wide(value_name);
        let mut val_type: REG_VALUE_TYPE = 0;
        // SAFETY: `self.0` is an open registry key, `name_w` is NUL-terminated UTF-16, `val_type`
        // is writable, and null `lpData` with null `lpcbData` is valid per Win32 docs.
        let rc = unsafe { RegQueryValueExW(self.0, name_w.as_ptr(), null(), &mut val_type, null_mut(), null_mut()) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA {
            return Ok(Some(val_type));
        }
        Err(rc)
    }

    pub fn query_dword(&self, value_name: &str) -> Result<Option<u32>, RegQueryError> {
        if value_name.contains('\0') {
            return Err(RegQueryError::Win32(ERROR_INVALID_PARAMETER));
        }
        let name_w = to_wide(value_name);
        let mut val_type: REG_VALUE_TYPE = 0;
        let mut buf = [0u8; size_of::<u32>()];
        let mut cb = buf.len() as u32;
        // SAFETY: `self.0` is an open registry key, `name_w` is NUL-terminated UTF-16, and `buf`
        // is writable for 4 bytes.
        let rc = unsafe { RegQueryValueExW(self.0, name_w.as_ptr(), null(), &mut val_type, buf.as_mut_ptr(), &mut cb) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc == ERROR_MORE_DATA {
            return Err(RegQueryError::Oversized { val_type, len: cb });
        }
        if rc != ERROR_SUCCESS {
            return Err(RegQueryError::Win32(rc));
        }
        if val_type != REG_DWORD || cb != size_of::<u32>() as u32 {
            return Err(RegQueryError::UnexpectedType { val_type, len: cb });
        }
        Ok(Some(u32::from_le_bytes(buf)))
    }

    pub fn query_string(&self, value_name: &str) -> Result<Option<RegString>, RegQueryError> {
        if value_name.contains('\0') {
            return Err(RegQueryError::Win32(ERROR_INVALID_PARAMETER));
        }
        let name_w = to_wide(value_name);
        let mut val_type: REG_VALUE_TYPE = 0;
        let mut cb = 0u32;
        // SAFETY: `self.0` is an open registry key, `name_w` is NUL-terminated UTF-16, and null
        // `lpData` with non-null `lpcbData` queries value type and byte length.
        let rc = unsafe { RegQueryValueExW(self.0, name_w.as_ptr(), null(), &mut val_type, null_mut(), &mut cb) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(RegQueryError::Win32(rc));
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Err(RegQueryError::UnexpectedType { val_type, len: cb });
        }
        if (cb as usize) > MAX_REG_VALUE_BYTES {
            return Err(RegQueryError::Oversized { val_type, len: cb });
        }
        if cb == 0 {
            return Ok(Some(RegString { value: String::new(), expand_sz: val_type == REG_EXPAND_SZ }));
        }

        let mut buf = vec![0u8; cb as usize];
        let mut out_cb = 0u32;
        for _ in 0..MAX_REG_STRING_RETRIES {
            out_cb = buf.len() as u32;
            val_type = 0;
            // SAFETY: `self.0` is an open registry key, `name_w` is NUL-terminated UTF-16, and
            // `buf` is writable for `out_cb` bytes.
            let rc = unsafe {
                RegQueryValueExW(self.0, name_w.as_ptr(), null(), &mut val_type, buf.as_mut_ptr(), &mut out_cb)
            };
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if rc == ERROR_MORE_DATA {
                if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
                    return Err(RegQueryError::UnexpectedType { val_type, len: out_cb });
                }
                let needed = out_cb as usize;
                if needed > MAX_REG_VALUE_BYTES {
                    return Err(RegQueryError::Oversized { val_type, len: out_cb });
                }
                let next_len = needed.max(buf.len().saturating_mul(2)).min(MAX_REG_VALUE_BYTES);
                if next_len <= buf.len() {
                    return Err(RegQueryError::Oversized { val_type, len: out_cb });
                }
                buf.resize(next_len, 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                return Err(RegQueryError::Win32(rc));
            }
            // Re-verify `val_type` and slice strictly to `out_cb` against concurrent type change,
            // shrink, missing NUL terminator, or odd byte length between the two Win32 queries.
            if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
                return Err(RegQueryError::UnexpectedType { val_type, len: out_cb });
            }
            let valid = &buf[..(out_cb as usize).min(buf.len())];
            return Ok(Some(RegString { value: decode_reg_utf16_bytes(valid), expand_sz: val_type == REG_EXPAND_SZ }));
        }
        Err(RegQueryError::Oversized { val_type, len: out_cb })
    }

    pub fn enum_subkey_into(&self, index: u32, buf: &mut Vec<u16>, max_chars: usize) -> Result<Option<usize>, u32> {
        let max_chars = max_chars.min(u32::MAX as usize);
        if max_chars < 2 {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let mut cap = buf.capacity().clamp(INITIAL_REG_SUBKEY_CHARS.min(max_chars), max_chars);
        loop {
            buf.resize(cap, 0);
            let mut name_len = buf.len() as u32;
            // SAFETY: `self.0` is an open registry key and `buf` is writable for `name_len` UTF-16 units.
            let rc = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    buf.as_mut_ptr(),
                    &mut name_len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                buf.clear();
                return Ok(None);
            }
            if rc == ERROR_MORE_DATA && cap < max_chars {
                cap = cap.saturating_mul(2).min(max_chars);
                continue;
            }
            if rc != ERROR_SUCCESS {
                buf.clear();
                return Err(rc);
            }
            let used = (name_len as usize).min(buf.len());
            // Guarantee a trailing NUL at `buf[used]` so callers can either decode `&buf[..used]`
            // or pass `&buf` directly to `open_subkey_read`.
            buf.truncate(used);
            buf.push(0);
            return Ok(Some(used));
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

fn encode_nt_wide_len(s: &str, label: &str) -> anyhow::Result<(Vec<u16>, u16, u16)> {
    ensure!(!s.contains('\0'), "{label} contains embedded NUL");
    let wide = to_wide(s);
    let byte_len = (wide.len() - 1)
        .checked_mul(size_of::<u16>())
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| anyhow::anyhow!("{label} exceeds UNICODE_STRING length limit"))?;
    let max_len = byte_len
        .checked_add(size_of::<u16>() as u16)
        .ok_or_else(|| anyhow::anyhow!("{label} exceeds UNICODE_STRING max length"))?;
    Ok((wide, byte_len, max_len))
}

/// Mounts `hive_file_path` as a process-private application hive under `\Registry\A\{<rand-guid>}`
/// via `NtLoadKeyEx`, returning `(root_key, unload_event)` where `unload_event` is signaled by the
/// kernel (`CMHIVE.UnloadEventArray`) once hive unload and backing file closure complete.
pub(crate) fn nt_load_private_app_hive(
    hive_file_path: &str,
    desired_access: u32,
    read_only: bool,
) -> anyhow::Result<(OwnedRegKey, OwnedHandle)> {
    let unload_event = create_manual_reset_event().context("CreateEventW(app hive unload event)")?;

    let guid_bytes = new_guid_v4().context("generating GUID for private app-hive mount point")?;
    let target_nt = format!(r"\Registry\A\{{{}}}", format_guid(&guid_bytes));
    let source_nt = format!(r"\??\{}", hive_file_path.strip_prefix(r"\\?\").unwrap_or(hive_file_path));

    let (mut target_w, target_len, target_max) = encode_nt_wide_len(&target_nt, "app-hive target key path")?;
    let (mut source_w, source_len, source_max) = encode_nt_wide_len(&source_nt, "app-hive source file path")?;

    let target_us = UNICODE_STRING { Length: target_len, MaximumLength: target_max, Buffer: target_w.as_mut_ptr() };
    let source_us = UNICODE_STRING { Length: source_len, MaximumLength: source_max, Buffer: source_w.as_mut_ptr() };
    let target_oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &raw const target_us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: null(),
        security_quality_of_service: null(),
    };
    let source_oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &raw const source_us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: null(),
        security_quality_of_service: null(),
    };

    let mut flags = REG_APP_HIVE | REG_PROCESS_PRIVATE | REG_HIVE_NO_RM;
    if read_only {
        flags |= REG_APP_HIVE_OPEN_READ_ONLY;
    }

    let mut root_raw: HANDLE = null_mut();
    // SAFETY: `target_oa` and `source_oa` reference live `UNICODE_STRING` buffers for the duration
    // of the call; `unload_event` is a valid manual-reset event handle; `root_raw` is writable;
    // `trust_class_key` and unused `io_status` are null per the `NtLoadKeyEx` app-hive contract.
    let status = unsafe {
        NtLoadKeyEx(
            &raw const target_oa,
            &raw const source_oa,
            flags,
            null_mut(),
            unload_event.as_raw(),
            desired_access,
            &mut root_raw,
            null_mut(),
        )
    };
    if status < 0 {
        // SAFETY: `RtlNtStatusToDosError` is a pure status-code lookup in `ntdll.dll`.
        let win32 = unsafe { RtlNtStatusToDosError(status) };
        return Err(win32_io_error(win32)).with_context(|| {
            format!("NtLoadKeyEx(app hive, {hive_file_path}, read_only={read_only}, status=0x{:08X})", status as u32)
        });
    }
    // SAFETY: `NtLoadKeyEx` returned `NT_SUCCESS(status)` and populated `root_raw` with an owned
    // registry root key handle closable via `RegCloseKey`.
    let root_key = unsafe { OwnedRegKey::from_raw(root_raw.cast()) }
        .with_context(|| format!("NtLoadKeyEx({hive_file_path}) succeeded with null root handle"))?;
    Ok((root_key, unload_event))
}

// Mounts a multi-SD system hive (e.g. offline `SYSTEM`) under a randomized `\Registry\Machine\`
// subkey with `REG_HIVE_NO_RM` (Windows `CmLoadAppKey` rejects real `SYSTEM` hives under
// `REG_APP_HIVE` with `STATUS_REGISTRY_CORRUPT`).
pub(crate) fn nt_load_hklm_hive_no_rm(hive_file_path: &str) -> anyhow::Result<String> {
    let guid_bytes = new_guid_v4().context("generating GUID for offline HKLM hive mount point")?;
    let subkey_name = format!("StrataPostRestore_{}", format_guid(&guid_bytes));
    let target_nt = format!(r"\Registry\Machine\{subkey_name}");
    let source_nt = format!(r"\??\{}", hive_file_path.strip_prefix(r"\\?\").unwrap_or(hive_file_path));

    let (mut target_w, target_len, target_max) = encode_nt_wide_len(&target_nt, "offline HKLM target key path")?;
    let (mut source_w, source_len, source_max) = encode_nt_wide_len(&source_nt, "offline HKLM source file path")?;

    let target_us = UNICODE_STRING { Length: target_len, MaximumLength: target_max, Buffer: target_w.as_mut_ptr() };
    let source_us = UNICODE_STRING { Length: source_len, MaximumLength: source_max, Buffer: source_w.as_mut_ptr() };
    let target_oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &raw const target_us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: null(),
        security_quality_of_service: null(),
    };
    let source_oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &raw const source_us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: null(),
        security_quality_of_service: null(),
    };

    // SAFETY: `target_oa` and `source_oa` reference live `UNICODE_STRING` buffers for the duration
    // of the call; non-`REG_APP_HIVE` `NtLoadKeyEx` requires null `event`/`root_handle`.
    let status = unsafe {
        NtLoadKeyEx(
            &raw const target_oa,
            &raw const source_oa,
            REG_HIVE_NO_RM,
            null_mut(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
        )
    };
    if status < 0 {
        // SAFETY: `RtlNtStatusToDosError` is a pure status-code lookup in `ntdll.dll`.
        let win32 = unsafe { RtlNtStatusToDosError(status) };
        return Err(win32_io_error(win32)).with_context(|| {
            format!("NtLoadKeyEx(HKLM REG_HIVE_NO_RM, {hive_file_path}, status=0x{:08X})", status as u32)
        });
    }
    Ok(subkey_name)
}

pub(crate) fn nt_unload_hklm_hive_force(subkey_name: &str) -> anyhow::Result<()> {
    let target_nt = format!(r"\Registry\Machine\{subkey_name}");
    let (mut target_w, target_len, target_max) = encode_nt_wide_len(&target_nt, "offline HKLM unload key path")?;
    let target_us = UNICODE_STRING { Length: target_len, MaximumLength: target_max, Buffer: target_w.as_mut_ptr() };
    let target_oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &raw const target_us,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: null(),
        security_quality_of_service: null(),
    };
    // SAFETY: `target_oa` references a live `UNICODE_STRING` buffer for the duration of `NtUnloadKey2`.
    let status = unsafe { NtUnloadKey2(&raw const target_oa, REG_FORCE_UNLOAD) };
    if status < 0 {
        // SAFETY: `RtlNtStatusToDosError` is a pure status-code lookup in `ntdll.dll`.
        let win32 = unsafe { RtlNtStatusToDosError(status) };
        return Err(win32_io_error(win32))
            .with_context(|| format!("NtUnloadKey2({target_nt}, REG_FORCE_UNLOAD, status=0x{:08X})", status as u32));
    }
    Ok(())
}

pub struct FindHandle(HANDLE);

impl FindHandle {
    fn open_with_level(pattern: &str, level: FINDEX_INFO_LEVELS, data: &mut WIN32_FIND_DATAW) -> Result<Self, u32> {
        if pattern.contains('\0') {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let pattern_w = to_wide(pattern);
        *data = WIN32_FIND_DATAW::default();
        // SAFETY: `pattern_w` is NUL-terminated UTF-16 and `data` is a writable `WIN32_FIND_DATAW`.
        let raw = unsafe {
            FindFirstFileExW(
                pattern_w.as_ptr(),
                level,
                std::ptr::from_mut(data).cast(),
                FindExSearchNameMatch,
                null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE { Err(last_win32_error()) } else { Ok(Self(raw)) }
    }

    pub fn open(pattern: &str, data: &mut WIN32_FIND_DATAW) -> Result<Self, u32> {
        Self::open_with_level(pattern, FindExInfoBasic, data)
    }

    // Populates `cAlternateFileName` (`FILE_NAME_DOS` 8.3 alias) for security-sensitive sweeps.
    pub fn open_standard(pattern: &str, data: &mut WIN32_FIND_DATAW) -> Result<Self, u32> {
        Self::open_with_level(pattern, FindExInfoStandard, data)
    }

    pub fn next(&self, data: &mut WIN32_FIND_DATAW) -> Result<bool, u32> {
        *data = WIN32_FIND_DATAW::default();
        // SAFETY: `self.0` is an open search handle from `FindFirstFileExW` and `data` is writable.
        if unsafe { FindNextFileW(self.0, data) } != 0 {
            return Ok(true);
        }
        let err = last_win32_error();
        if err == ERROR_NO_MORE_FILES { Ok(false) } else { Err(err) }
    }
}

impl Drop for FindHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `FindFirstFileExW` (non-null, non-invalid) and is closed once.
        unsafe {
            FindClose(self.0);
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
    pub fn new(len: usize) -> io::Result<Self> {
        Self::new_aligned(len, 4096)
    }

    pub fn new_aligned(len: usize, align: usize) -> io::Result<Self> {
        let eff_align = align
            .max(4096)
            .checked_next_power_of_two()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "alignment overflow"))?;
        let extra = if eff_align > VIRTUAL_ALLOC_GRANULARITY { eff_align } else { 0 };
        let alloc_len = len
            .max(1)
            .checked_add(extra)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "buffer size overflow"))?;
        if alloc_len > isize::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "buffer size exceeds isize::MAX"));
        }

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
            return Err(io::Error::other(format!(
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
        // SAFETY: `data_offset + len <= alloc_len <= isize::MAX` within the `VirtualAlloc` allocation.
        unsafe { self.base.as_ptr().add(self.data_offset) }
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        // SAFETY: `data_offset + len <= alloc_len <= isize::MAX` within the uniquely owned `VirtualAlloc` allocation.
        unsafe { self.base.as_ptr().add(self.data_offset) }
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `VirtualAlloc(MEM_COMMIT)` zero-initializes the region and `self.len <= isize::MAX`.
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self` uniquely owns the zero-initialized region and `self.len <= isize::MAX`.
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

pub fn create_manual_reset_event() -> io::Result<OwnedHandle> {
    // SAFETY: Anonymous manual-reset unsignaled event with default security attributes.
    let raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    // SAFETY: `CreateEventW` returns null on failure or a newly owned event handle.
    unsafe { OwnedHandle::from_raw(raw) }.ok_or_else(last_os_error)
}

pub fn open_existing_raw(path: &str, access: u32, share_mode: u32, flags: u32) -> Result<OwnedHandle, u32> {
    let wide = to_wide(path);
    let flags = flags | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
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
pub(crate) unsafe fn device_io_control_raw(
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
/// `handle` must be compatible with `ioctl` (and opened with `FILE_FLAG_OVERLAPPED` when
/// `overlapped_event` is `Some`). `in_buf` must be null (when `in_len == 0`) or readable for
/// `in_len` bytes, and `out_buf` must be null (when `out_len == 0`) or writable for `out_len`
/// bytes, satisfying the layout and alignment expected by `ioctl`.
pub unsafe fn device_io_control(
    handle: &OwnedHandle,
    overlapped_event: Option<&OwnedHandle>,
    ioctl: u32,
    in_buf: *const c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> Result<u32, (u32, u32)> {
    // SAFETY: `handle` is an open `OwnedHandle` and caller guarantees overlapped/buffer/ioctl invariants.
    unsafe { device_io_control_raw(handle.as_raw(), overlapped_event, ioctl, in_buf, in_len, out_buf, out_len) }
}

pub fn ioctl_no_data(handle: &OwnedHandle, code: u32, overlapped_event: Option<&OwnedHandle>) -> Result<(), u32> {
    // SAFETY: `handle` is open and passing null buffers with 0 byte lengths performs no user-buffer
    // memory access; the kernel validates buffer lengths before dereferencing and rejects ioctls
    // requiring non-empty buffers.
    unsafe { device_io_control(handle, overlapped_event, code, null(), 0, null_mut(), 0) }
        .map(|_| ())
        .map_err(|(err, _)| err)
}

pub fn query_storage_property(
    handle: &OwnedHandle,
    property_id: STORAGE_PROPERTY_ID,
    out: &mut [u8],
) -> Result<usize, (u32, u32)> {
    let mut query_raw = MaybeUninit::<STORAGE_PROPERTY_QUERY>::zeroed();
    let q = query_raw.as_mut_ptr();
    let out_len = u32::try_from(out.len()).unwrap_or(u32::MAX);
    // SAFETY: `query_raw` is zero-initialized in place (leaving no uninitialized tail padding)
    // before setting `PropertyId`/`QueryType`, and `out` is writable for `out_len` bytes.
    unsafe {
        (*q).PropertyId = property_id;
        (*q).QueryType = PropertyStandardQuery;
        device_io_control(
            handle,
            None,
            IOCTL_STORAGE_QUERY_PROPERTY,
            q.cast(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out.as_mut_ptr().cast(),
            out_len,
        )
    }
    .map(|n| (n as usize).min(out.len()))
}

/// # Safety
///
/// `handle` must be a valid open Win32 file or directory handle.
unsafe fn final_path_by_handle_raw(handle: HANDLE, flags: u32, label: &str) -> io::Result<String> {
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: Caller guarantees `handle` is an open file/directory handle and `buf` holds `cap` writable UTF-16 units.
        let n = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags) };
        if n == 0 {
            return Err(last_os_error());
        }
        let n = n as usize;
        if n >= buf.len() {
            if n >= MAX_FINAL_PATH_CHARS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("GetFinalPathNameByHandleW({label}) length {n} exceeds {MAX_FINAL_PATH_CHARS} chars"),
                ));
            }
            cap = n + 1;
            continue;
        }
        return Ok(String::from_utf16_lossy(&buf[..n]));
    }
}

pub fn final_path_by_handle(handle: &OwnedHandle, flags: u32, label: &str) -> anyhow::Result<String> {
    // SAFETY: `handle` is a valid open `OwnedHandle`.
    unsafe { final_path_by_handle_raw(handle.as_raw(), flags, label) }
        .with_context(|| format!("GetFinalPathNameByHandleW({label})"))
}

/// # Safety
///
/// `sid` must be a valid non-null Win32 `SID` (`IsValidSid(sid) != 0`) backed by live memory.
unsafe fn is_trusted_installer_sid(sid: PSID) -> bool {
    // SAFETY: Caller guarantees `sid` is a valid live SID.
    let auth = unsafe { GetSidIdentifierAuthority(sid) };
    // SAFETY: `auth` is checked non-null before dereferencing.
    if auth.is_null() || unsafe { (*auth).Value } != SECURITY_NT_AUTHORITY.Value {
        return false;
    }
    // SAFETY: Caller guarantees `sid` is a valid live SID.
    let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    // SAFETY: `count_ptr` is checked non-null before dereferencing.
    if count_ptr.is_null() || usize::from(unsafe { *count_ptr }) != TRUSTED_INSTALLER_SUB_AUTHORITIES.len() {
        return false;
    }
    for (i, &expected) in TRUSTED_INSTALLER_SUB_AUTHORITIES.iter().enumerate() {
        // SAFETY: `i < *count_ptr` and `sid` is a valid live SID.
        let sub_ptr = unsafe { GetSidSubAuthority(sid, i as u32) };
        // SAFETY: `sub_ptr` is checked non-null before dereferencing.
        if sub_ptr.is_null() || unsafe { *sub_ptr } != expected {
            return false;
        }
    }
    true
}

pub fn query_token_info_aligned(
    token: &OwnedHandle,
    class: TOKEN_INFORMATION_CLASS,
    min_bytes: usize,
    max_bytes: usize,
    label: &str,
) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: `token` is open with `TOKEN_QUERY`; sizing query passes null buffer with length 0.
    let ok = unsafe { GetTokenInformation(token.as_raw(), class, null_mut(), 0, &mut needed) };
    if ok != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("GetTokenInformation({label}) unexpectedly succeeded with zero-length buffer"),
        ));
    }
    let err = last_win32_error();
    if err != ERROR_INSUFFICIENT_BUFFER {
        return Err(win32_io_error(err));
    }
    let needed_usize = needed as usize;
    if needed_usize < min_bytes || needed_usize > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("GetTokenInformation({label}) buffer size {needed} out of bounds"),
        ));
    }

    let mut buf = vec![0u64; needed_usize.div_ceil(size_of::<u64>())];
    let buf_bytes = u32::try_from(buf.len() * size_of::<u64>()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("GetTokenInformation({label}) buffer size overflow"))
    })?;
    let mut ret_len = 0u32;
    // SAFETY: `token` is open with `TOKEN_QUERY` and `buf` is 8-byte aligned and writable for `buf_bytes`.
    if unsafe { GetTokenInformation(token.as_raw(), class, buf.as_mut_ptr().cast(), buf_bytes, &mut ret_len) } == 0 {
        return Err(last_os_error());
    }
    if (ret_len as usize) < min_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("GetTokenInformation({label}) returned truncated size {ret_len}"),
        ));
    }
    Ok(buf)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenDwordClass {
    SessionId,
    ElevationType,
    IsElevated,
    IsAppContainer,
}

pub fn query_token_dword(token: &OwnedHandle, class: TokenDwordClass) -> io::Result<u32> {
    const _: () = assert!(size_of::<TOKEN_ELEVATION>() == size_of::<u32>());
    const _: () = assert!(offset_of!(TOKEN_ELEVATION, TokenIsElevated) == 0);
    const _: () = assert!(size_of::<TOKEN_ELEVATION_TYPE>() == size_of::<u32>());

    let (info_class, label) = match class {
        TokenDwordClass::SessionId => (TokenSessionId, "TokenSessionId"),
        TokenDwordClass::ElevationType => (TokenElevationType, "TokenElevationType"),
        TokenDwordClass::IsElevated => (TokenElevation, "TokenElevation"),
        TokenDwordClass::IsAppContainer => (TokenIsAppContainer, "TokenIsAppContainer"),
    };
    let mut val = 0u32;
    let mut ret_len = 0u32;
    // SAFETY: `token` is open with `TOKEN_QUERY`; each `TokenDwordClass` variant writes one 4-byte DWORD/enum.
    if unsafe {
        GetTokenInformation(token.as_raw(), info_class, (&raw mut val).cast(), size_of::<u32>() as u32, &mut ret_len)
    } == 0
    {
        return Err(last_os_error());
    }
    if ret_len != size_of::<u32>() as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("GetTokenInformation({label}) returned unexpected size {ret_len}"),
        ));
    }
    Ok(val)
}

pub struct TokenUserSid {
    // 8-byte aligned backing storage for `TOKEN_USER` and its trailing SID.
    buf: Vec<u64>,
}

impl TokenUserSid {
    pub fn query(token: &OwnedHandle) -> io::Result<Self> {
        const _: () = assert!(align_of::<TOKEN_USER>() <= align_of::<u64>());
        let buf =
            query_token_info_aligned(token, TokenUser, size_of::<TOKEN_USER>(), MAX_TOKEN_USER_BYTES, "TokenUser")?;
        let user = Self { buf };
        let sid = user.sid();
        if sid.is_null() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "TokenUser returned null user SID"));
        }
        // SAFETY: `sid` was checked non-null and points inside live `user.buf`.
        if unsafe { IsValidSid(sid) } == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "TokenUser returned invalid user SID"));
        }
        Ok(user)
    }

    pub fn query_current_process() -> io::Result<Self> {
        let token = open_process_token_io(None, TOKEN_QUERY)?;
        Self::query(&token)
    }

    fn sid(&self) -> PSID {
        // SAFETY: `self.buf` is 8-byte aligned (`>= align_of::<TOKEN_USER>()`) and holds at least
        // `size_of::<TOKEN_USER>()` bytes initialized by `GetTokenInformation(TokenUser)`.
        unsafe { (*self.buf.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    pub fn is_local_system(&self) -> bool {
        // SAFETY: `Self::query` verified `self.sid()` is non-null and valid inside live `self.buf`.
        unsafe { IsWellKnownSid(self.sid(), WinLocalSystemSid) != 0 }
    }

    pub fn matches(&self, other: &Self) -> bool {
        // SAFETY: Both `TokenUserSid` values remain live and `Self::query` validated both SIDs.
        unsafe { EqualSid(self.sid(), other.sid()) != 0 }
    }
}

fn query_kernel_object_security(handle: &OwnedHandle, info: u32) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: `handle` is open with `READ_CONTROL`; sizing query passes null buffer with length 0.
    let ok = unsafe { GetKernelObjectSecurity(handle.as_raw(), info, null_mut(), 0, &mut needed) };
    if ok != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GetKernelObjectSecurity unexpectedly succeeded with zero-length buffer",
        ));
    }
    let err = last_win32_error();
    if err != ERROR_INSUFFICIENT_BUFFER {
        return Err(win32_io_error(err));
    }
    if needed == 0 || (needed as usize) > MAX_SECURITY_DESCRIPTOR_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("security descriptor size {needed} out of bounds (max {MAX_SECURITY_DESCRIPTOR_BYTES})"),
        ));
    }

    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..MAX_SECURITY_QUERY_RETRIES {
        let words = (needed as usize).div_ceil(size_of::<u64>());
        buf.resize(words, 0);
        let buf_bytes = buf.len() * size_of::<u64>();
        // SAFETY: `handle` is open with `READ_CONTROL` and `buf` is 8-byte aligned and writable for `buf_bytes`.
        let ok = unsafe {
            GetKernelObjectSecurity(handle.as_raw(), info, buf.as_mut_ptr().cast(), buf_bytes as u32, &mut needed)
        };
        if ok != 0 {
            return Ok(buf);
        }
        let err = last_win32_error();
        if err == ERROR_INSUFFICIENT_BUFFER && needed > 0 && (needed as usize) <= MAX_SECURITY_DESCRIPTOR_BYTES {
            continue;
        }
        return Err(win32_io_error(err));
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "GetKernelObjectSecurity failed to converge after retries"))
}

// `allow_trusted_installer` permits `NT SERVICE\TrustedInstaller` alongside `SYSTEM` and
// `BUILTIN\Administrators` for OS ancestor directories (`C:\`, `C:\Program Files`) while keeping
// strict `SYSTEM | Administrators` checks available for DPAPI/pipe/leaf custody.
pub fn verify_handle_admin_owner(handle: &OwnedHandle, allow_trusted_installer: bool, label: &str) -> io::Result<()> {
    let mut buf = query_kernel_object_security(handle, OWNER_SECURITY_INFORMATION)?;

    let mut owner_sid: PSID = null_mut();
    let mut defaulted = 0i32;
    // SAFETY: `buf` holds a valid self-relative `SECURITY_DESCRIPTOR` from `GetKernelObjectSecurity`.
    if unsafe { GetSecurityDescriptorOwner(buf.as_mut_ptr().cast(), &mut owner_sid, &mut defaulted) } == 0 {
        return Err(last_os_error());
    }
    // SAFETY: `owner_sid` is non-null inside live `buf`; `IsValidSid(owner_sid) != 0` short-circuits
    // before `IsWellKnownSid` or `is_trusted_installer_sid` inspect its sub-authorities.
    let is_admin = !owner_sid.is_null()
        && unsafe {
            IsValidSid(owner_sid) != 0
                && (IsWellKnownSid(owner_sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid) != 0
                    || (allow_trusted_installer && is_trusted_installer_sid(owner_sid)))
        };
    if is_admin {
        return Ok(());
    }
    let allowed = if allow_trusted_installer {
        "LocalSystem, Administrators, or TrustedInstaller"
    } else {
        "LocalSystem or Administrators"
    };
    Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("refusing {label}: owner is not {allowed}")))
}

#[derive(Clone, Copy)]
pub(crate) struct DaclPolicy {
    pub(crate) allow_trusted_installer: bool,
    pub(crate) allow_creator_owner_inherit_only: bool,
    pub(crate) allow_untrusted_inherit_only: bool,
    pub(crate) forbidden_mask: u32,
}

pub(crate) fn verify_handle_no_untrusted_dacl_mask(
    handle: &OwnedHandle,
    policy: DaclPolicy,
    label: &str,
) -> io::Result<()> {
    let mut buf = query_kernel_object_security(handle, DACL_SECURITY_INFORMATION)?;

    let mut dacl_present = 0i32;
    let mut dacl: *mut ACL = null_mut();
    let mut dacl_defaulted = 0i32;
    // SAFETY: `buf` holds a valid self-relative `SECURITY_DESCRIPTOR` from `GetKernelObjectSecurity`.
    if unsafe { GetSecurityDescriptorDacl(buf.as_mut_ptr().cast(), &mut dacl_present, &mut dacl, &mut dacl_defaulted) }
        == 0
    {
        return Err(last_os_error());
    }
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + buf.len() * size_of::<u64>();
    // A NULL or absent DACL grants Everyone Full Control on Windows.
    if dacl_present == 0 || dacl.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: object has NULL or absent DACL"),
        ));
    }
    let dacl_addr = dacl as usize;
    if dacl_addr < buf_start || dacl_addr.checked_add(size_of::<ACL>()).is_none_or(|e| e > buf_end) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("refusing {label}: DACL pointer out of security descriptor bounds"),
        ));
    }

    let mut size_info = ACL_SIZE_INFORMATION::default();
    // SAFETY: `dacl` points to a live `ACL` inside `buf` and `size_info` is writable for `ACL_SIZE_INFORMATION`.
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(last_os_error());
    }

    let sid_offset = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    let mask_offset = offset_of!(ACCESS_ALLOWED_ACE, Mask);
    for i in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = null_mut();
        // SAFETY: `dacl` is a valid live `ACL` in `buf` and `i < size_info.AceCount`.
        if unsafe { GetAce(dacl, i, &mut ace_ptr) } == 0 {
            return Err(last_os_error());
        }
        let ace_addr = ace_ptr as usize;
        if ace_ptr.is_null()
            || ace_addr < buf_start
            || ace_addr.checked_add(size_of::<ACE_HEADER>()).is_none_or(|e| e > buf_end)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("refusing {label}: DACL ACE[{i}] pointer out of bounds"),
            ));
        }
        // SAFETY: `ace_ptr` is within `[buf_start, buf_end - size_of::<ACE_HEADER>()]` in live `buf`.
        let header = unsafe { std::ptr::read_unaligned(ace_ptr.cast::<ACE_HEADER>()) };
        let ace_size = usize::from(header.AceSize);
        if ace_size < size_of::<ACE_HEADER>() || ace_addr.checked_add(ace_size).is_none_or(|e| e > buf_end) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("refusing {label}: DACL ACE[{i}] size {ace_size} out of bounds"),
            ));
        }
        let inherit_only = ace_flags_inherit_only(header.AceFlags);
        if inherit_only && policy.allow_untrusted_inherit_only {
            continue;
        }
        match header.AceType {
            ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => continue,
            ACCESS_ALLOWED_ACE_TYPE => {
                if ace_size < sid_offset + MIN_WIN32_SID_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing {label}: truncated ACCESS_ALLOWED_ACE[{i}] (size {ace_size})"),
                    ));
                }
                // SAFETY: `mask_offset + size_of::<u32>() <= sid_offset < ace_size` inside live `buf`.
                let mask = unsafe { std::ptr::read_unaligned(ace_ptr.cast::<u8>().add(mask_offset).cast::<u32>()) };
                if !dacl_mask_matches(mask, policy.forbidden_mask) {
                    continue;
                }
                // SAFETY: `sid_offset + MIN_WIN32_SID_BYTES <= ace_size` inside live `buf`.
                let sid: PSID = unsafe { ace_ptr.cast::<u8>().add(sid_offset).cast::<c_void>() };
                // SAFETY: At least 8 bytes (SID header) are live at `sid` inside `buf`.
                if unsafe { IsValidSid(sid) } == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing {label}: DACL ACE[{i}] carries invalid SID"),
                    ));
                }
                // SAFETY: `IsValidSid(sid)` succeeded; `GetLengthSid` reads only the validated header.
                let sid_len = unsafe { GetLengthSid(sid) } as usize;
                if sid_offset.checked_add(sid_len).is_none_or(|n| n > ace_size) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing {label}: DACL ACE[{i}] SID length {sid_len} exceeds ACE size {ace_size}"),
                    ));
                }
                let allow_creator_owner = policy.allow_creator_owner_inherit_only
                    && dacl_inherit_only_allows_creator_owner(inherit_only, policy.forbidden_mask);
                // SAFETY: `sid` passed `IsValidSid` and `sid_len` bytes fit inside the live ACE in `buf`.
                let trusted = unsafe {
                    IsWellKnownSid(sid, WinLocalSystemSid) != 0
                        || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                        || (allow_creator_owner && IsWellKnownSid(sid, WinCreatorOwnerSid) != 0)
                        || (policy.allow_trusted_installer && is_trusted_installer_sid(sid))
                };
                if !trusted {
                    let scope = if inherit_only { "inherit-only DACL" } else { "DACL" };
                    let access_desc =
                        if policy.forbidden_mask == u32::MAX { "access" } else { "write/delete/ACL-modify access" };
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing {label}: {scope} grants {access_desc} (mask 0x{mask:08X}) to untrusted principal"
                        ),
                    ));
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing {label}: unsupported DACL ACE type {other}"),
                ));
            }
        }
    }
    Ok(())
}

pub fn verify_handle_admin_only_write_dacl(
    handle: &OwnedHandle,
    allow_trusted_installer: bool,
    label: &str,
) -> io::Result<()> {
    verify_handle_no_untrusted_dacl_mask(
        handle,
        DaclPolicy {
            allow_trusted_installer,
            allow_creator_owner_inherit_only: true,
            allow_untrusted_inherit_only: false,
            forbidden_mask: WIN_DACL_UNTRUSTED_WRITE_MASK,
        },
        label,
    )
}

fn verify_handle_admin_immutable_dir(
    handle: &OwnedHandle,
    allow_trusted_installer: bool,
    is_volume_root: bool,
    label: &str,
) -> io::Result<()> {
    if !volume_has_persistent_acls(handle)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: hosting volume does not support persistent NTFS/ReFS ACLs"),
        ));
    }
    verify_handle_admin_owner(handle, allow_trusted_installer, label)?;
    let forbidden_mask =
        if is_volume_root { WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK } else { WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK };
    verify_handle_no_untrusted_dacl_mask(
        handle,
        DaclPolicy {
            allow_trusted_installer,
            allow_creator_owner_inherit_only: true,
            allow_untrusted_inherit_only: true,
            forbidden_mask,
        },
        label,
    )
}

pub fn verify_handle_strict_admin_dacl(handle: &OwnedHandle, forbidden_mask: u32, label: &str) -> anyhow::Result<()> {
    ensure!(
        volume_has_persistent_acls(handle).with_context(|| format!("querying volume ACL support for {label}"))?,
        "refusing {label}: hosting volume does not support persistent NTFS/ReFS ACLs"
    );
    verify_handle_no_untrusted_dacl_mask(
        handle,
        DaclPolicy {
            allow_trusted_installer: false,
            allow_creator_owner_inherit_only: false,
            allow_untrusted_inherit_only: false,
            forbidden_mask,
        },
        label,
    )
    .with_context(|| format!("verifying DACL of {label}"))
}

pub fn volume_has_persistent_acls(handle: &OwnedHandle) -> io::Result<bool> {
    let mut fs_flags = 0u32;
    // SAFETY: `handle` is a valid open file or directory handle, `fs_flags` is a writable
    // out-parameter, and all other `GetVolumeInformationByHandleW` output parameters are optional.
    if unsafe {
        GetVolumeInformationByHandleW(
            handle.as_raw(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut fs_flags,
            null_mut(),
            0,
        )
    } == 0
    {
        return Err(last_os_error());
    }
    Ok((fs_flags & FILE_PERSISTENT_ACLS) != 0)
}

fn validate_local_dos_final_path(dos: String, label: &str) -> io::Result<String> {
    if dos.get(..8).is_some_and(|s| s.eq_ignore_ascii_case(r"\\?\UNC\")) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: resolved path {dos:?} is on a UNC network share"),
        ));
    }
    let b = dos.as_bytes();
    if b.len() >= 7 && &b[..4] == br"\\?\" && b[4].is_ascii_alphabetic() && b[5] == b':' && b[6] == b'\\' {
        Ok(dos)
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: unexpected non-local resolved path {dos:?}"),
        ))
    }
}

fn validate_local_guid_final_path(path: String, label: &str) -> io::Result<String> {
    if path.get(..8).is_some_and(|s| s.eq_ignore_ascii_case(r"\\?\UNC\")) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: resolved path {path:?} is on a UNC network share"),
        ));
    }
    if path.get(..11).is_some_and(|s| s.eq_ignore_ascii_case(r"\\?\Volume{")) {
        return Ok(path);
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refusing {label}: unexpected VOLUME_NAME_GUID path {path:?}"),
    ))
}

fn canonical_local_dir_path(handle: &OwnedHandle, label: &str) -> io::Result<String> {
    // SAFETY: `handle` is a valid open directory `OwnedHandle`.
    match unsafe { final_path_by_handle_raw(handle.as_raw(), FILE_NAME_NORMALIZED | VOLUME_NAME_GUID, label) } {
        Ok(p) => validate_local_guid_final_path(p, label),
        Err(guid_err) => {
            // Fallback to `VOLUME_NAME_DOS` only for local drive-letter volumes lacking a MountMgr GUID
            // (e.g. subst drives or WinRE ramdisks), still rejecting `\\?\UNC\`.
            // SAFETY: `handle` is a valid open directory `OwnedHandle`.
            let dos =
                unsafe { final_path_by_handle_raw(handle.as_raw(), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, label) }
                    .map_err(|_| guid_err)?;
            validate_local_dos_final_path(dos, label)
        }
    }
}

/// # Safety
///
/// `handle` must be a valid open Win32 file or directory handle.
unsafe fn final_path_matching_namespace_raw(handle: HANDLE, parent_canon: &str, label: &str) -> io::Result<String> {
    if parent_canon.get(..11).is_some_and(|s| s.eq_ignore_ascii_case(r"\\?\Volume{")) {
        // SAFETY: Caller guarantees `handle` is a valid open Win32 handle.
        let p = unsafe { final_path_by_handle_raw(handle, FILE_NAME_NORMALIZED | VOLUME_NAME_GUID, label) }?;
        validate_local_guid_final_path(p, label)
    } else {
        // SAFETY: Caller guarantees `handle` is a valid open Win32 handle.
        let dos = unsafe { final_path_by_handle_raw(handle, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, label) }?;
        validate_local_dos_final_path(dos, label)
    }
}

fn final_path_matching_namespace(handle: &OwnedHandle, parent_canon: &str, label: &str) -> io::Result<String> {
    // SAFETY: `handle` is a valid open `OwnedHandle`.
    unsafe { final_path_matching_namespace_raw(handle.as_raw(), parent_canon, label) }
}

fn ntstatus_to_io_error(status: NTSTATUS) -> io::Error {
    // SAFETY: `RtlNtStatusToDosError` maps any `NTSTATUS` value with no preconditions.
    let win32 = unsafe { RtlNtStatusToDosError(status) };
    if win32 == ERROR_MR_MID_NOT_FOUND {
        io::Error::other(format!("NT syscall failed with NTSTATUS 0x{:08X}", status as u32))
    } else {
        win32_io_error(win32)
    }
}

fn validate_single_component(comp: &str) -> io::Result<()> {
    validate_win_path_component(comp).map_err(|reason| {
        let kind = if comp.contains(':') { io::ErrorKind::PermissionDenied } else { io::ErrorKind::InvalidInput };
        io::Error::new(kind, format!("invalid single path component {comp:?}: {reason}"))
    })
}

// NT `IoSetShareAccess` only enforces `ShareAccess` (omitting `FILE_SHARE_DELETE` to prevent
// concurrent directory rename/swap) when `DesiredAccess` includes a data right
// (`FILE_LIST_DIRECTORY == FILE_READ_DATA`). Never use `DIR_FALLBACK_ACCESS` for leaf `VerifiedDir`
// handles or non-admin-owned directories; only admin-owned intermediate traverse-only ancestors
// may fall back, and only after immediate owner and immutability DACL verification.
const DIR_PIN_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | READ_CONTROL | SYNCHRONIZE;
const DIR_FALLBACK_ACCESS: u32 = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | READ_CONTROL | SYNCHRONIZE;
const DIR_PIN_SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
const DIR_PIN_OPTS: u32 =
    FILE_OPEN_REPARSE_POINT | FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;

/// # Safety
///
/// `security_descriptor` must be null or point to a valid, properly aligned Win32
/// `SECURITY_DESCRIPTOR` that remains live for the duration of the call.
#[allow(clippy::too_many_arguments)]
unsafe fn nt_create_component_with_sd(
    parent: &OwnedHandle,
    comp: &str,
    desired_access: u32,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    security_descriptor: *const c_void,
) -> io::Result<Result<(OwnedHandle, usize), NTSTATUS>> {
    validate_single_component(comp)?;
    let mut units: Vec<u16> = comp.encode_utf16().collect();
    let byte_len = units
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("path component {comp:?} too long")))?;

    let name = UNICODE_STRING { Length: byte_len, MaximumLength: byte_len, Buffer: units.as_mut_ptr() };
    // Atomic `SecurityAnonymous` SQOS prevents named-pipe impersonation if `parent` is concurrently
    // converted into a reparse point pointing at `\Device\NamedPipe\` before `NtCreateFile` resolves `comp`.
    let sqos = SECURITY_QUALITY_OF_SERVICE {
        Length: size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32,
        ImpersonationLevel: SecurityAnonymous,
        ContextTrackingMode: u8::from(SECURITY_STATIC_TRACKING),
        EffectiveOnly: true,
    };
    let oa = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw(),
        object_name: &raw const name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor,
        security_quality_of_service: (&raw const sqos).cast(),
    };
    let mut iosb = IO_STATUS_BLOCK::default();
    let mut raw: HANDLE = null_mut();
    // SAFETY: `parent` is a valid open directory handle, `name.Buffer` points to live `units` for
    // `byte_len` bytes, `sqos`, `oa`, and `iosb` stay alive for the call, caller guarantees
    // `security_descriptor` is null or a valid live `SECURITY_DESCRIPTOR`, and no EA buffer is passed.
    let status = unsafe {
        NtCreateFile(
            &mut raw,
            desired_access,
            &raw const oa,
            &mut iosb,
            null(),
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            null(),
            0,
        )
    };
    if status < 0 {
        return Ok(Err(status));
    }
    // SAFETY: `NtCreateFile` returned `NT_SUCCESS(status)` and populated `raw` with an owned handle.
    let handle = unsafe { OwnedHandle::from_raw(raw) }
        .ok_or_else(|| io::Error::other("NtCreateFile succeeded with null handle"))?;
    Ok(Ok((handle, iosb.Information)))
}

fn nt_create_component_status(
    parent: &OwnedHandle,
    comp: &str,
    desired_access: u32,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
) -> io::Result<Result<(OwnedHandle, usize), NTSTATUS>> {
    // SAFETY: Passing null `security_descriptor` uses default NT security inheritance.
    unsafe {
        nt_create_component_with_sd(
            parent,
            comp,
            desired_access,
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            null(),
        )
    }
}

fn open_volume_root_dir(root: &str, access: u32) -> io::Result<OwnedHandle> {
    if root.is_empty() || root.contains('\0') || !root.ends_with('\\') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid volume root path {root:?}")));
    }
    // `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` prevents named-pipe impersonation even if a
    // caller ever passes an unexpected device namespace path.
    open_existing_raw(
        root,
        access,
        FILE_SHARE_ALL,
        SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(win32_io_error)
}

// Marks a freshly `FILE_CREATE`d handle for deletion on drop unless `disarm()` is called after
// post-creation attribute, owner, reparse, and canonical-parent containment checks succeed.
struct CreationGuard {
    handle: Option<OwnedHandle>,
    delete_on_drop: bool,
}

impl CreationGuard {
    fn new(handle: OwnedHandle, created: bool) -> Self {
        Self { handle: Some(handle), delete_on_drop: created }
    }

    fn handle(&self) -> &OwnedHandle {
        self.handle.as_ref().expect("creation guard handle still owned")
    }

    fn disarm(mut self) -> OwnedHandle {
        self.delete_on_drop = false;
        self.handle.take().expect("creation guard handle still owned")
    }
}

impl Drop for CreationGuard {
    fn drop(&mut self) {
        if self.delete_on_drop
            && let Some(h) = self.handle.as_ref()
        {
            let _ = mark_handle_for_deletion(h);
        }
    }
}

struct OpenedChildDir {
    handle: OwnedHandle,
    used_fallback: bool,
    created: bool,
    // True when `FILE_CREATE` added `DELETE` solely for creation rollback (not requested in `extra_access`).
    rollback_delete_added: bool,
}

/// # Safety
///
/// `create_sd` must be null or point to a valid, properly aligned Win32 `SECURITY_DESCRIPTOR`
/// that remains live for the duration of the call.
#[allow(clippy::too_many_arguments)]
unsafe fn open_child_dir_pinned(
    parent: &OwnedHandle,
    parent_label: &str,
    comp: &str,
    create_missing: bool,
    extra_access: u32,
    allow_admin_traverse_fallback: bool,
    create_sd: *const c_void,
    label: &str,
) -> io::Result<OpenedChildDir> {
    let pin_access = DIR_PIN_ACCESS | extra_access;
    let allow_fallback = allow_admin_traverse_fallback && extra_access == 0;

    // Try `FILE_OPEN` first so existing directories never request `DELETE` or apply `create_sd`.
    match nt_create_component_status(parent, comp, pin_access, 0, DIR_PIN_SHARE, FILE_OPEN, DIR_PIN_OPTS)? {
        Ok((handle, _)) => {
            return Ok(OpenedChildDir { handle, used_fallback: false, created: false, rollback_delete_added: false });
        }
        Err(STATUS_ACCESS_DENIED) if allow_fallback => {
            match nt_create_component_status(
                parent,
                comp,
                DIR_FALLBACK_ACCESS,
                0,
                DIR_PIN_SHARE,
                FILE_OPEN,
                DIR_PIN_OPTS,
            )? {
                Ok((handle, _)) => {
                    verify_handle_admin_immutable_dir(&handle, true, false, label)?;
                    return Ok(OpenedChildDir {
                        handle,
                        used_fallback: true,
                        created: false,
                        rollback_delete_added: false,
                    });
                }
                Err(STATUS_OBJECT_NAME_NOT_FOUND) if create_missing => {}
                Err(st) => return Err(ntstatus_to_io_error(st)),
            }
        }
        Err(STATUS_OBJECT_NAME_NOT_FOUND) if create_missing => {}
        Err(st) => return Err(ntstatus_to_io_error(st)),
    }

    ensure_dir_handle_not_reparse(parent, parent_label)?;

    let rollback_delete_added = (extra_access & DELETE) == 0;
    let create_share = if rollback_delete_added { FILE_SHARE_NONE } else { DIR_PIN_SHARE };
    // SAFETY: Caller guarantees `create_sd` is null or a valid live `SECURITY_DESCRIPTOR`.
    match unsafe {
        nt_create_component_with_sd(
            parent,
            comp,
            pin_access | DELETE,
            FILE_ATTRIBUTE_DIRECTORY,
            create_share,
            FILE_CREATE,
            DIR_PIN_OPTS,
            create_sd,
        )
    }? {
        Ok((handle, info)) => {
            Ok(OpenedChildDir { handle, used_fallback: false, created: info == FILE_CREATED, rollback_delete_added })
        }
        Err(STATUS_OBJECT_NAME_COLLISION) => {
            // A concurrent creator materialized `comp` between `FILE_OPEN` and `FILE_CREATE`;
            // retry `FILE_OPEN` once without `DELETE` (`created = false`).
            match nt_create_component_status(parent, comp, pin_access, 0, DIR_PIN_SHARE, FILE_OPEN, DIR_PIN_OPTS)? {
                Ok((handle, _)) => {
                    Ok(OpenedChildDir { handle, used_fallback: false, created: false, rollback_delete_added: false })
                }
                Err(STATUS_ACCESS_DENIED) if allow_fallback => {
                    let (handle, _) = nt_create_component_status(
                        parent,
                        comp,
                        DIR_FALLBACK_ACCESS,
                        0,
                        DIR_PIN_SHARE,
                        FILE_OPEN,
                        DIR_PIN_OPTS,
                    )?
                    .map_err(ntstatus_to_io_error)?;
                    verify_handle_admin_immutable_dir(&handle, true, false, label)?;
                    Ok(OpenedChildDir { handle, used_fallback: true, created: false, rollback_delete_added: false })
                }
                Err(st) => Err(ntstatus_to_io_error(st)),
            }
        }
        Err(STATUS_ACCESS_DENIED) if allow_fallback => {
            // Open existing only (never create with `DIR_FALLBACK_ACCESS`) in case a racing creator
            // materialized an admin-owned traverse-only ancestor between `FILE_OPEN` and `FILE_CREATE`.
            if let Ok((handle, _)) = nt_create_component_status(
                parent,
                comp,
                DIR_FALLBACK_ACCESS,
                0,
                DIR_PIN_SHARE,
                FILE_OPEN,
                DIR_PIN_OPTS,
            )? {
                verify_handle_admin_immutable_dir(&handle, true, false, label)?;
                Ok(OpenedChildDir { handle, used_fallback: true, created: false, rollback_delete_added: false })
            } else {
                Err(ntstatus_to_io_error(STATUS_ACCESS_DENIED))
            }
        }
        Err(st) => Err(ntstatus_to_io_error(st)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    volume_serial: u32,
    index_high: u32,
    index_low: u32,
}

impl FileIdentity {
    fn from_file_info(info: &BY_HANDLE_FILE_INFORMATION) -> Self {
        Self {
            volume_serial: info.dwVolumeSerialNumber,
            index_high: info.nFileIndexHigh,
            index_low: info.nFileIndexLow,
        }
    }
}

// Re-opens a freshly created directory via `FILE_OPEN` without `DELETE` after dropping the
// `FILE_CREATE` handle. NT `IoCheckShareAccess` rejects any non-`FILE_SHARE_DELETE` open (such as
// `pnputil` or another `VerifiedDir` pin) whenever an open handle holds `DELETE` (`Deleters > 0`),
// and `DuplicateHandle` shares the same `FILE_OBJECT` so closing and reopening is required to clear
// `ShareAccess->Deleters` while retaining the non-`FILE_SHARE_DELETE` directory pin.
fn reopen_verified_child_dir(
    parent: &OwnedHandle,
    parent_canon: &str,
    comp: &str,
    extra_access: u32,
    require_strict_admin_owner: bool,
    expected_id: FileIdentity,
    label: &str,
) -> io::Result<(OwnedHandle, String)> {
    ensure_dir_handle_not_reparse(parent, parent_canon)?;
    let (handle, _) = nt_create_component_status(
        parent,
        comp,
        DIR_PIN_ACCESS | extra_access,
        0,
        DIR_PIN_SHARE,
        FILE_OPEN,
        DIR_PIN_OPTS,
    )?
    .map_err(ntstatus_to_io_error)?;
    let (attrs, reopened_id) = query_dir_attributes(&handle, label)?;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing reparse point / junction / symlink directory {label}"),
        ));
    }
    if reopened_id != expected_id {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: directory identity changed across create-reopen"),
        ));
    }
    if require_strict_admin_owner {
        verify_handle_admin_immutable_dir(&handle, false, false, label)?;
    }
    let child_canon = final_path_matching_namespace(&handle, parent_canon, label)?;
    if !final_path_matches_verified_parent(&child_canon, parent_canon, Some(comp)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: resolved path {child_canon:?} escapes verified parent {parent_canon:?}"),
        ));
    }
    Ok((handle, child_canon))
}

fn query_dir_attributes(handle: &OwnedHandle, label: &str) -> io::Result<(u32, FileIdentity)> {
    // SAFETY: `handle` is an open Win32 handle.
    let file_type = unsafe { GetFileType(handle.as_raw()) };
    if file_type != FILE_TYPE_DISK {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-disk directory {label} (GetFileType={file_type})"),
        ));
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` is a writable stack local.
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
        return Err(last_os_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {label} is not a directory")));
    }
    Ok((info.dwFileAttributes, FileIdentity::from_file_info(&info)))
}

/// # Safety
///
/// `handle` must be a valid open Win32 file handle granted `FILE_READ_ATTRIBUTES`.
unsafe fn verify_regular_file_attrs_raw(handle: HANDLE, label: &str) -> io::Result<(FileIdentity, u32)> {
    // SAFETY: Caller guarantees `handle` is a valid open Win32 handle.
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-disk file target {label} (GetFileType={file_type})"),
        ));
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: Caller guarantees `handle` is open with `FILE_READ_ATTRIBUTES` and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(last_os_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing reparse point / symlink {label}"),
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path {label} is a directory, expected regular file"),
        ));
    }
    Ok((FileIdentity::from_file_info(&info), info.nNumberOfLinks))
}

fn verify_regular_file_attrs(handle: &OwnedHandle, label: &str) -> io::Result<(FileIdentity, u32)> {
    // SAFETY: `handle` is an open `OwnedHandle` granted `FILE_READ_ATTRIBUTES` by callers.
    unsafe { verify_regular_file_attrs_raw(handle.as_raw(), label) }
}

fn read_reparse_point_buffer(handle: &OwnedHandle, label: &str) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    // SAFETY: `handle` was opened with `FILE_FLAG_OPEN_REPARSE_POINT` / `FILE_OPEN_REPARSE_POINT`
    // and `buf` is writable for `MAXIMUM_REPARSE_DATA_BUFFER_SIZE` bytes (16 KiB NTFS limit).
    let returned = unsafe {
        device_io_control(handle, None, FSCTL_GET_REPARSE_POINT, null(), 0, buf.as_mut_ptr().cast(), buf.len() as u32)
    }
    .map_err(|(err, _)| {
        io::Error::new(
            win32_io_error(err).kind(),
            format!("FSCTL_GET_REPARSE_POINT({label}) failed: {}", win32_io_error(err)),
        )
    })?;
    buf.truncate((returned as usize).min(buf.len()));
    Ok(buf)
}

pub(crate) fn is_compact_os_wof_reparse(handle: &OwnedHandle, label: &str) -> io::Result<bool> {
    let buf = read_reparse_point_buffer(handle, label)?;
    Ok(is_allowed_compact_os_wof_reparse_buffer(&buf))
}

/// Returns the canonical `\\?\Volume{uuid}\` target if `handle` (opened with
/// `FILE_OPEN_REPARSE_POINT`) is a volume mount point, or `Ok(None)` if it is not a mount point.
pub fn read_reparse_mount_target(handle: &OwnedHandle) -> io::Result<Option<String>> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
        return Err(last_os_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
        return Ok(None);
    }
    let buf = read_reparse_point_buffer(handle, "volume mount point")?;
    if buf.len() < 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated reparse data buffer header"));
    }
    if read_u32_le(&buf, 0) != IO_REPARSE_TAG_MOUNT_POINT {
        return Ok(None);
    }
    match parse_reparse_data_buffer(&buf, "", &[])? {
        ParsedReparsePoint::Redirect(WinLocalPath { root, components })
            if components.is_empty() && root.starts_with(r"\\?\Volume{") =>
        {
            Ok(Some(root))
        }
        _ => Ok(None),
    }
}

/// Pinned verified directory holding an open handle (without `FILE_SHARE_DELETE` on non-root
/// directories), its canonical local path (`\\?\Volume{uuid}\...` or `\\?\X:\...`), and pinned
/// handles for any reparse points / volume mount points crossed to reach it.
pub struct VerifiedDir {
    handle: OwnedHandle,
    canonical_path: PathBuf,
    _prefix_pins: Vec<OwnedHandle>,
}

impl VerifiedDir {
    pub fn handle(&self) -> &OwnedHandle {
        &self.handle
    }

    pub fn canonical_path(&self) -> &Path {
        &self.canonical_path
    }
}

fn verified_parent_str(parent: &VerifiedDir) -> io::Result<&str> {
    parent.canonical_path().to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("verified parent path {} is not valid UTF-8", parent.canonical_path().display()),
        )
    })
}

fn resolve_win_local_path(path: &Path, allow_bare_root: bool, reject_trailing_sep: bool) -> io::Result<WinLocalPath> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() || raw_bytes.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path must be non-empty and contain no NUL"));
    }
    if reject_trailing_sep && matches!(raw_bytes.last().copied(), Some(b'\\' | b'/')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing file path {} with trailing separator", path.display()),
        ));
    }
    let raw_str = path.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("path {} is not valid UTF-8", path.display()))
    })?;

    if raw_str.starts_with(r"\\?\") {
        parse_win_local_abs_path(raw_str, allow_bare_root)
    } else {
        reject_unsafe_win_file_prefix(raw_str)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:#}")))?;
        if has_win_device_prefix(raw_str) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing Win32 device path {raw_str:?}"),
            ));
        }
        let abs = std::path::absolute(path)?;
        let abs_str = abs.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("resolved path {} is not valid UTF-8", abs.display()))
        })?;
        parse_win_local_abs_path(abs_str, allow_bare_root)
    }
}

/// # Safety
///
/// `create_sd` must be null or point to a valid, properly aligned Win32 `SECURITY_DESCRIPTOR`
/// that remains live for the duration of the call.
#[allow(clippy::too_many_arguments)]
unsafe fn walk_dir_chain(
    target: &WinLocalPath,
    create_missing: bool,
    allow_leaf_reparse: bool,
    extra_leaf_access: u32,
    require_admin_ancestors: bool,
    create_sd: *const c_void,
    hops: usize,
    prefix_pins: &mut Vec<OwnedHandle>,
) -> io::Result<(OwnedHandle, PathBuf)> {
    if hops > MAX_REPARSE_HOPS || prefix_pins.len() > MAX_REPARSE_HOPS {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing path under {}: exceeded maximum of {MAX_REPARSE_HOPS} reparse hops", target.root),
        ));
    }

    let root_access = FILE_READ_ATTRIBUTES
        | FILE_TRAVERSE
        | READ_CONTROL
        | SYNCHRONIZE
        | if target.components.is_empty() { extra_leaf_access } else { 0 };
    let root_h = open_volume_root_dir(&target.root, root_access)?;
    let (root_attrs, _) = query_dir_attributes(&root_h, &target.root)?;
    let mut verified_count = 0usize;
    if require_admin_ancestors {
        verify_handle_admin_immutable_dir(&root_h, true, true, &target.root)?;
        verified_count = 1;
    }
    if (root_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        if target.components.is_empty() && !allow_leaf_reparse {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing volume root {} with reparse point", target.root),
            ));
        }
        if verified_count == 0 {
            verify_handle_admin_immutable_dir(&root_h, true, true, &target.root)?;
            verified_count = 1;
        }
        let raw_buf = read_reparse_point_buffer(&root_h, &target.root)?;
        if matches!(parse_reparse_data_buffer(&raw_buf, &target.root, &[])?, ParsedReparsePoint::Redirect(_)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing volume root {} with redirecting reparse point", target.root),
            ));
        }
    }

    let root_canon = canonical_local_dir_path(&root_h, &target.root)?;
    let mut cur_comps: Vec<String> = Vec::new();
    let mut ancestors: Vec<(String, OwnedHandle, String)> = vec![(target.root.clone(), root_h, root_canon)];

    for (idx, comp) in target.components.iter().enumerate() {
        let is_last = idx + 1 == target.components.len();
        let allow_reparse = !is_last || allow_leaf_reparse;
        let leaf_extra_access = if is_last { extra_leaf_access } else { 0 };
        let comp_path = if cur_comps.is_empty() {
            format!("{}{comp}", target.root)
        } else {
            format!("{}{}\\{comp}", target.root, cur_comps.join("\\"))
        };

        let (_, parent_h, parent_canon) = ancestors.last().expect("volume root handle always present");
        // SAFETY: Caller guarantees `create_sd` is null or a valid live `SECURITY_DESCRIPTOR`.
        let opened = unsafe {
            open_child_dir_pinned(
                parent_h,
                parent_canon,
                comp,
                create_missing,
                leaf_extra_access,
                !is_last,
                create_sd,
                &comp_path,
            )
        }?;
        let dir_guard = CreationGuard::new(opened.handle, opened.created);
        let mut dir_verified = opened.used_fallback;
        if opened.used_fallback {
            for (anc_idx, (anc_path, anc_h, _)) in ancestors.iter().enumerate().skip(verified_count) {
                verify_handle_admin_immutable_dir(anc_h, true, anc_idx == 0, anc_path)?;
            }
            verified_count = ancestors.len();
        }
        let (attrs, dir_id) = query_dir_attributes(dir_guard.handle(), &comp_path)?;

        if require_admin_ancestors {
            if opened.created {
                verify_handle_admin_immutable_dir(dir_guard.handle(), false, false, &comp_path)?;
                dir_verified = true;
            } else if !dir_verified {
                verify_handle_admin_immutable_dir(dir_guard.handle(), true, false, &comp_path)?;
                dir_verified = true;
            }
        }

        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            if !allow_reparse || opened.created {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing reparse point / junction / symlink directory {comp_path}"),
                ));
            }
            if !dir_verified {
                verify_handle_admin_immutable_dir(dir_guard.handle(), true, false, &comp_path)?;
                dir_verified = true;
            }
            verify_handle_admin_only_write_dacl(dir_guard.handle(), true, &comp_path)?;
            for (anc_idx, (anc_path, anc_h, _)) in ancestors.iter().enumerate().skip(verified_count) {
                verify_handle_admin_immutable_dir(anc_h, true, anc_idx == 0, anc_path)?;
            }
            verified_count = ancestors.len();

            let raw_buf = read_reparse_point_buffer(dir_guard.handle(), &comp_path)?;
            if let ParsedReparsePoint::Redirect(redirected) =
                parse_reparse_data_buffer(&raw_buf, &target.root, &cur_comps)?
            {
                // Retain the reparse point's non-`FILE_SHARE_DELETE` handle so the source-volume
                // ancestor chain stays pinned across cross-volume redirects; earlier same-volume
                // `ancestors` handles can be released because NTFS pins ancestors of any open handle.
                prefix_pins.push(dir_guard.disarm());
                drop(ancestors);
                if is_last {
                    // SAFETY: Passing null `create_sd` with `create_missing = false` performs `FILE_OPEN` only.
                    return unsafe {
                        walk_dir_chain(
                            &redirected,
                            false,
                            allow_leaf_reparse,
                            extra_leaf_access,
                            require_admin_ancestors,
                            null(),
                            hops + 1,
                            prefix_pins,
                        )
                    };
                }
                // SAFETY: Passing null `create_sd` with `create_missing = false` performs `FILE_OPEN` only.
                let (target_handle, target_canon) = unsafe {
                    walk_dir_chain(&redirected, false, true, 0, require_admin_ancestors, null(), hops + 1, prefix_pins)
                }?;
                let canon_str = target_canon.to_str().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "resolved reparse target is not valid UTF-8")
                })?;
                let mut next_target = parse_win_local_abs_path(canon_str, true)?;
                drop(target_handle);
                next_target.components.extend(target.components[idx + 1..].iter().cloned());
                // SAFETY: Caller guarantees `create_sd` is null or a valid live `SECURITY_DESCRIPTOR`.
                return unsafe {
                    walk_dir_chain(
                        &next_target,
                        create_missing,
                        allow_leaf_reparse,
                        extra_leaf_access,
                        require_admin_ancestors,
                        create_sd,
                        hops + 1,
                        prefix_pins,
                    )
                };
            }
        }

        let child_canon = final_path_matching_namespace(dir_guard.handle(), parent_canon, &comp_path)?;
        if !final_path_matches_verified_parent(&child_canon, parent_canon, Some(comp)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing {comp_path}: resolved path {child_canon:?} escapes verified parent {parent_canon:?}"),
            ));
        }
        let dir_h = dir_guard.disarm();
        let (dir_h, child_canon) = if opened.rollback_delete_added {
            drop(dir_h);
            reopen_verified_child_dir(
                parent_h,
                parent_canon,
                comp,
                leaf_extra_access,
                require_admin_ancestors,
                dir_id,
                &comp_path,
            )?
        } else {
            (dir_h, child_canon)
        };
        cur_comps.push(comp.clone());
        ancestors.push((comp_path, dir_h, child_canon));
        if dir_verified {
            verified_count = ancestors.len();
        }
    }

    let (_, handle, canonical_path) = ancestors.pop().expect("volume root handle always present");
    Ok((handle, PathBuf::from(canonical_path)))
}

/// # Safety
///
/// `create_sd` must be null or point to a valid, properly aligned Win32 `SECURITY_DESCRIPTOR`
/// that remains live for the duration of the call.
unsafe fn walk_verified_dir(
    target: &WinLocalPath,
    create_missing: bool,
    allow_leaf_reparse: bool,
    extra_leaf_access: u32,
    require_admin_ancestors: bool,
    create_sd: *const c_void,
) -> io::Result<VerifiedDir> {
    let mut prefix_pins = Vec::new();
    // SAFETY: Caller guarantees `create_sd` is null or a valid live `SECURITY_DESCRIPTOR`.
    let (handle, canonical_path) = unsafe {
        walk_dir_chain(
            target,
            create_missing,
            allow_leaf_reparse,
            extra_leaf_access,
            require_admin_ancestors,
            create_sd,
            0,
            &mut prefix_pins,
        )
    }?;
    Ok(VerifiedDir { handle, canonical_path, _prefix_pins: prefix_pins })
}

/// Walks `path` from the volume root downward on a persistent-ACL volume, requiring every existing
/// directory component to be owned by `LocalSystem`, `BUILTIN\Administrators`, or
/// `NT SERVICE\TrustedInstaller` without untrusted directory-mutation ACEs (and any followed
/// reparse point to carry an admin-only write DACL), and every newly created directory component to
/// be created with `create_sd` and owned strictly by `LocalSystem` or `BUILTIN\Administrators`.
///
/// # Safety
///
/// `create_sd` must be null or point to a valid, properly aligned Win32 `SECURITY_DESCRIPTOR`
/// that remains live for the duration of the call (used in `OBJECT_ATTRIBUTES.SecurityDescriptor`
/// when `create_missing` creates missing directory components).
pub unsafe fn open_verified_dir_strict_admin(
    path: &Path,
    create_missing: bool,
    allow_leaf_reparse: bool,
    extra_leaf_access: u32,
    create_sd: *mut c_void,
) -> io::Result<VerifiedDir> {
    let target = resolve_win_local_path(path, true, false)?;
    let sd = if create_missing { create_sd.cast_const() } else { null() };
    // SAFETY: Caller guarantees `create_sd` is null or a valid live `SECURITY_DESCRIPTOR`.
    unsafe { walk_verified_dir(&target, create_missing, allow_leaf_reparse, extra_leaf_access, true, sd) }
}

pub fn open_verified_dir(path: &Path, create_missing: bool, allow_leaf_reparse: bool) -> io::Result<VerifiedDir> {
    let target = resolve_win_local_path(path, true, false)?;
    // SAFETY: Passing null `create_sd` uses default NT security inheritance.
    unsafe { walk_verified_dir(&target, create_missing, allow_leaf_reparse, 0, false, null()) }
}

fn open_verified_parent_and_leaf_inner(
    path: &Path,
    create_missing: bool,
    require_admin_ancestors: bool,
) -> io::Result<(VerifiedDir, String)> {
    let mut parsed = resolve_win_local_path(path, false, true)?;
    let leaf = parsed.components.pop().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("path {} has no parent directory", path.display()))
    })?;
    // SAFETY: Passing null `create_sd` uses default NT security inheritance (and `FILE_OPEN` only when `!create_missing`).
    let parent = unsafe { walk_verified_dir(&parsed, create_missing, true, 0, require_admin_ancestors, null()) }?;
    Ok((parent, leaf))
}

pub fn open_verified_parent_and_leaf(path: &Path, create_missing: bool) -> io::Result<(VerifiedDir, String)> {
    open_verified_parent_and_leaf_inner(path, create_missing, false)
}

pub fn open_verified_parent_and_leaf_strict_admin(path: &Path) -> io::Result<(VerifiedDir, String)> {
    open_verified_parent_and_leaf_inner(path, false, true)
}

fn ensure_dir_handle_not_reparse(handle: &OwnedHandle, label: &str) -> io::Result<()> {
    // `ShareAccess` does not block `FILE_WRITE_ATTRIBUTES` / `FSCTL_SET_REPARSE_POINT` on an empty
    // directory, and `FILE_OPEN_REPARSE_POINT` only suppresses reparse on the final component, not
    // on `RelatedFileObject`.
    if (query_dir_attributes(handle, label)?.0 & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing reparse point on verified parent directory {label:?}"),
        ));
    }
    Ok(())
}

fn ensure_parent_not_reparse(parent: &VerifiedDir) -> io::Result<()> {
    ensure_dir_handle_not_reparse(parent.handle(), verified_parent_str(parent)?)
}

pub fn open_regular_file_in_dir(
    parent: &VerifiedDir,
    leaf: &str,
    access: u32,
    share: u32,
    create: bool,
    extra_options: u32,
) -> io::Result<OwnedHandle> {
    let parent_str = verified_parent_str(parent)?;
    let label = format!("{}\\{leaf}", parent_str.trim_end_matches('\\'));
    // `FILE_SYNCHRONOUS_IO_NONALERT` requires `SYNCHRONIZE` in `DesiredAccess`.
    let desired_access = access | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    let options = FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | extra_options;

    ensure_dir_handle_not_reparse(parent.handle(), parent_str)?;
    let (handle, created, rollback_delete_added) =
        match nt_create_component_status(parent.handle(), leaf, desired_access, 0, share, FILE_OPEN, options)? {
            Ok((h, _)) => (h, false, false),
            Err(STATUS_OBJECT_NAME_NOT_FOUND) if create => {
                ensure_dir_handle_not_reparse(parent.handle(), parent_str)?;
                let added_delete = (access & DELETE) == 0;
                let create_share = if added_delete { FILE_SHARE_NONE } else { share };
                match nt_create_component_status(
                    parent.handle(),
                    leaf,
                    desired_access | DELETE,
                    FILE_ATTRIBUTE_NORMAL,
                    create_share,
                    FILE_CREATE,
                    options,
                )? {
                    Ok((h, info)) => (h, info == FILE_CREATED, added_delete),
                    Err(STATUS_OBJECT_NAME_COLLISION) => {
                        ensure_dir_handle_not_reparse(parent.handle(), parent_str)?;
                        let (h, _) = nt_create_component_status(
                            parent.handle(),
                            leaf,
                            desired_access,
                            0,
                            share,
                            FILE_OPEN,
                            options,
                        )?
                        .map_err(ntstatus_to_io_error)?;
                        (h, false, false)
                    }
                    Err(st) => return Err(ntstatus_to_io_error(st)),
                }
            }
            Err(st) => return Err(ntstatus_to_io_error(st)),
        };

    let guard = CreationGuard::new(handle, created);
    let (expected_id, n_links) = verify_regular_file_attrs(guard.handle(), &label)?;
    if (created || rollback_delete_added) && n_links != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing newly created file {label}: unexpected link count {n_links}"),
        ));
    }

    let final_path = final_path_matching_namespace(guard.handle(), parent_str, &label)?;
    if !final_path_matches_verified_parent(&final_path, parent_str, Some(leaf)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: resolved path {final_path:?} escapes verified parent {parent_str:?}"),
        ));
    }
    let handle = guard.disarm();
    if rollback_delete_added {
        // Release `DELETE` (`ShareAccess->Deleters`) and `FILE_SHARE_NONE` before returning so the
        // caller's requested `access` and `share` contract is preserved under `IoCheckShareAccess`.
        drop(handle);
        ensure_dir_handle_not_reparse(parent.handle(), parent_str)?;
        let (reopened, _) =
            nt_create_component_status(parent.handle(), leaf, desired_access, 0, share, FILE_OPEN, options)?
                .map_err(ntstatus_to_io_error)?;
        let (reopened_id, reopened_links) = verify_regular_file_attrs(&reopened, &label)?;
        if reopened_id != expected_id {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing {label}: file identity changed across create-reopen"),
            ));
        }
        if reopened_links != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing {label}: unexpected link count {reopened_links} after create-reopen"),
            ));
        }
        let reopened_path = final_path_matching_namespace(&reopened, parent_str, &label)?;
        if !final_path_matches_verified_parent(&reopened_path, parent_str, Some(leaf)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing {label}: resolved path {reopened_path:?} escapes verified parent {parent_str:?}"),
            ));
        }
        return Ok(reopened);
    }
    Ok(handle)
}

/// Opens an existing child directory entry relative to a pinned `VerifiedDir` without following
/// reparse points (allowing callers such as `vhdx_mount` to inspect a bound volume mount point
/// via `read_reparse_mount_target` before unmounting).
pub fn open_child_dir_no_follow(parent: &VerifiedDir, leaf: &str) -> io::Result<OwnedHandle> {
    let parent_str = verified_parent_str(parent)?;
    let label = format!("{}\\{leaf}", parent_str.trim_end_matches('\\'));
    // SAFETY: Passing null `create_sd` with `create_missing = false` performs `FILE_OPEN` only.
    let opened = unsafe { open_child_dir_pinned(parent.handle(), parent_str, leaf, false, 0, false, null(), &label) }?;
    let _ = query_dir_attributes(&opened.handle, &label)?;
    let final_path = final_path_matching_namespace(&opened.handle, parent_str, &label)?;
    if !final_path_matches_verified_parent(&final_path, parent_str, Some(leaf)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: resolved path {final_path:?} escapes verified parent {parent_str:?}"),
        ));
    }
    Ok(opened.handle)
}

/// Opens or creates a non-reparse child subdirectory purely handle-relative under `parent` and
/// returns it as a pinned `VerifiedDir` with `extra_access` merged into `DesiredAccess`
/// (refusing any reparse point on `leaf`).
pub fn open_child_dir_pinned_in_dir_with_access(
    parent: &VerifiedDir,
    leaf: &str,
    create_missing: bool,
    extra_access: u32,
) -> io::Result<VerifiedDir> {
    let parent_str = verified_parent_str(parent)?;
    let label = format!("{}\\{leaf}", parent_str.trim_end_matches('\\'));
    // SAFETY: Passing null `create_sd` uses default NT security inheritance.
    let opened = unsafe {
        open_child_dir_pinned(parent.handle(), parent_str, leaf, create_missing, extra_access, false, null(), &label)
    }?;
    let guard = CreationGuard::new(opened.handle, opened.created);
    let (attrs, dir_id) = query_dir_attributes(guard.handle(), &label)?;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing reparse point / junction / symlink directory {label}"),
        ));
    }
    let final_path = final_path_matching_namespace(guard.handle(), parent_str, &label)?;
    if !final_path_matches_verified_parent(&final_path, parent_str, Some(leaf)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {label}: resolved path {final_path:?} escapes verified parent {parent_str:?}"),
        ));
    }
    let handle = guard.disarm();
    if opened.rollback_delete_added {
        drop(handle);
        let (reopened_h, reopened_path) =
            reopen_verified_child_dir(parent.handle(), parent_str, leaf, extra_access, false, dir_id, &label)?;
        return Ok(VerifiedDir {
            handle: reopened_h,
            canonical_path: PathBuf::from(reopened_path),
            _prefix_pins: Vec::new(),
        });
    }
    Ok(VerifiedDir { handle, canonical_path: PathBuf::from(final_path), _prefix_pins: Vec::new() })
}

pub fn open_child_dir_pinned_in_dir(parent: &VerifiedDir, leaf: &str, create_missing: bool) -> io::Result<VerifiedDir> {
    open_child_dir_pinned_in_dir_with_access(parent, leaf, create_missing, 0)
}

/// # Safety
///
/// `handle` must be a valid open Win32 kernel handle.
unsafe fn mark_raw_handle_for_deletion(handle: HANDLE) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: Caller guarantees `handle` is a valid open kernel handle and `info` matches
    // `FileDispositionInfo` (the kernel returns an error if `handle` lacks `DELETE`).
    if unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(last_os_error());
    }
    Ok(())
}

pub fn mark_handle_for_deletion(handle: &OwnedHandle) -> io::Result<()> {
    // SAFETY: `handle` is a valid open `OwnedHandle`.
    unsafe { mark_raw_handle_for_deletion(handle.as_raw()) }
}

pub fn clear_readonly_on_handle(handle: &OwnedHandle, attrs: u32) -> io::Result<()> {
    if (attrs & FILE_ATTRIBUTE_READONLY) == 0 {
        return Ok(());
    }
    // `wdm.h` `FILE_ATTRIBUTE_VALID_SET_FLAGS` (0x31A7) minus `FILE_ATTRIBUTE_READONLY` (0x1);
    // masking excludes non-settable flags such as `FILE_ATTRIBUTE_DIRECTORY` or `COMPRESSED`.
    const SETTABLE_NON_READONLY_ATTRS: u32 = 0x0000_31A6;
    let cleared = attrs & SETTABLE_NON_READONLY_ATTRS;
    // `SetFileInformationByHandle(FileBasicInfo)` ignores `FileAttributes == 0`.
    let next_attrs = if cleared == 0 { FILE_ATTRIBUTE_NORMAL } else { cleared };
    let info = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: 0,
        LastWriteTime: 0,
        ChangeTime: 0,
        FileAttributes: next_attrs,
    };
    // SAFETY: `handle` is a valid open `OwnedHandle` and `info` matches `FileBasicInfo`
    // (zero timestamps leave existing file times unchanged; the kernel fails if
    // `FILE_WRITE_ATTRIBUTES` was not granted).
    if unsafe {
        SetFileInformationByHandle(
            handle.as_raw(),
            FileBasicInfo,
            (&raw const info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    } == 0
    {
        return Err(last_os_error());
    }
    Ok(())
}

/// # Safety
///
/// `handle` must be a valid open synchronous Win32 file handle (`FILE_SYNCHRONOUS_IO_NONALERT`)
/// granted `DELETE` access on the same volume as `parent`.
unsafe fn rename_handle_in_dir(handle: HANDLE, parent: &VerifiedDir, leaf: &str) -> io::Result<()> {
    const _: () = {
        assert!(align_of::<FILE_RENAME_INFO>() <= align_of::<u64>());
        assert!(offset_of!(FILE_RENAME_INFO, FileName).is_multiple_of(align_of::<u16>()));
    };

    validate_single_component(leaf)?;
    let leaf_utf16: Vec<u16> = leaf.encode_utf16().collect();
    let name_bytes = leaf_utf16
        .len()
        .checked_mul(size_of::<u16>())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("file name {leaf:?} too long")))?;
    let name_off = offset_of!(FILE_RENAME_INFO, FileName);
    // Reserve space for a trailing NUL `u16` and satisfy `>= size_of::<FILE_RENAME_INFO>()` even for 1-char names.
    let buf_bytes = name_off
        .checked_add((leaf_utf16.len() + 1) * size_of::<u16>())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("file name {leaf:?} too long")))?
        .max(size_of::<FILE_RENAME_INFO>());
    let buf_bytes_u32 = u32::try_from(buf_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("file name {leaf:?} too long")))?;

    let mut raw_buf = vec![0u64; buf_bytes.div_ceil(size_of::<u64>())];
    let info_ptr = raw_buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `raw_buf` is 8-byte aligned (`>= align_of::<FILE_RENAME_INFO>()`), zero-initialized,
    // and large enough for `FILE_RENAME_INFO` plus `leaf_utf16` and a trailing NUL code unit.
    unsafe {
        (*info_ptr).Anonymous.ReplaceIfExists = true;
        (*info_ptr).RootDirectory = parent.handle().as_raw();
        (*info_ptr).FileNameLength = name_bytes;
        let dst = raw_buf.as_mut_ptr().cast::<u8>().add(name_off).cast::<u16>();
        std::ptr::copy_nonoverlapping(leaf_utf16.as_ptr(), dst, leaf_utf16.len());
    }
    // Win32 `SetFileInformationByHandle(FileRenameInfo)` runs `RtlDosPathNameToNtPathName_U` on
    // `FileName` before invoking the kernel, which fails with `ERROR_INVALID_NAME` (123) whenever
    // `RootDirectory` is non-null. Call `NtSetInformationFile(FileRenameInformation)` directly;
    // WDK `FILE_RENAME_INFORMATION` has the exact same `#[repr(C)]` layout as `FILE_RENAME_INFO`.
    let mut iosb = IO_STATUS_BLOCK::default();
    // SAFETY: Caller guarantees `handle` is open synchronously with `DELETE` on `parent`'s volume;
    // `raw_buf` holds a valid `FILE_RENAME_INFORMATION` payload of `buf_bytes_u32` bytes and `iosb`
    // stays live through the synchronous syscall.
    let status = unsafe {
        NtSetInformationFile(handle, &mut iosb, raw_buf.as_ptr().cast(), buf_bytes_u32, FILE_RENAME_INFORMATION_CLASS)
    };
    if status < 0 {
        return Err(ntstatus_to_io_error(status));
    }
    Ok(())
}

pub fn delete_regular_file_in_dir(parent: &VerifiedDir, leaf: &str) -> io::Result<()> {
    let handle = open_regular_file_in_dir(parent, leaf, DELETE, FILE_SHARE_ALL, false, 0)?;
    // Mark for deletion only after verifying `handle` is a regular non-reparse disk file inside `parent`.
    mark_handle_for_deletion(&handle)
}

struct TempFileCleanup {
    file: File,
    disarmed: bool,
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if !self.disarmed {
            // SAFETY: Rust drops fields after `Drop::drop`, so `self.file` is still open with `DELETE`.
            let _ = unsafe { mark_raw_handle_for_deletion(self.file.as_raw_handle()) };
        }
    }
}

fn atomic_stage_and_rename_in_dir(
    parent: &VerifiedDir,
    leaf: &str,
    write_fn: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    validate_single_component(leaf)?;
    let parent_str = verified_parent_str(parent)?;
    ensure_parent_not_reparse(parent)?;
    let pid = std::process::id();
    let mut created = None;
    for _ in 0..MAX_TMP_CREATE_RETRIES {
        let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut rnd = [0u8; 4];
        let tag = if getrandom::fill(&mut rnd).is_ok() { u32::from_le_bytes(rnd) } else { 0 };
        let tmp_name = format!(".strata-tmp-{pid}-{seq}-{tag:08x}");
        match nt_create_component_status(
            parent.handle(),
            &tmp_name,
            FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | SYNCHRONIZE,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_NONE,
            FILE_CREATE,
            FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        )? {
            Ok((h, _)) => {
                created = Some((h, tmp_name));
                break;
            }
            Err(STATUS_OBJECT_NAME_COLLISION) => continue,
            Err(st) => return Err(ntstatus_to_io_error(st)),
        }
    }
    let (tmp_handle, tmp_name) = created.ok_or_else(|| {
        io::Error::new(io::ErrorKind::AlreadyExists, "exhausted retries creating staging file in verified directory")
    })?;

    // Arm cleanup immediately so any verification failure deletes the empty temp file. Once
    // verified inside `parent` with `FILE_SHARE_NONE`, `parent` is non-empty and NTFS refuses
    // `FSCTL_SET_REPARSE_POINT` on `parent` with `STATUS_DIRECTORY_NOT_EMPTY` through rename.
    let mut staged = TempFileCleanup { file: File::from(tmp_handle), disarmed: false };
    let tmp_label = format!("{}\\{tmp_name}", parent_str.trim_end_matches('\\'));
    let raw_tmp = staged.file.as_raw_handle();
    // SAFETY: `staged.file` was opened with `FILE_GENERIC_READ` (which includes `FILE_READ_ATTRIBUTES`).
    let (_, tmp_links) = unsafe { verify_regular_file_attrs_raw(raw_tmp, &tmp_label) }?;
    if tmp_links != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing staging file {tmp_label}: unexpected link count {tmp_links}"),
        ));
    }
    // SAFETY: `staged.file` is a valid open `File` handle.
    let tmp_final = unsafe { final_path_matching_namespace_raw(raw_tmp, parent_str, &tmp_label) }?;
    if !final_path_matches_verified_parent(&tmp_final, parent_str, Some(&tmp_name)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing {tmp_label}: resolved path {tmp_final:?} escapes verified parent {parent_str:?}"),
        ));
    }

    write_fn(&mut staged.file)?;
    staged.file.sync_all()?;
    // SAFETY: `staged.file` was created synchronously inside `parent` with `DELETE` access.
    unsafe { rename_handle_in_dir(raw_tmp, parent, leaf) }?;
    staged.disarmed = true;
    Ok(())
}

pub fn atomic_write_file_in_dir(parent: &VerifiedDir, leaf: &str, bytes: &[u8]) -> io::Result<()> {
    atomic_stage_and_rename_in_dir(parent, leaf, |file| file.write_all(bytes))
}

pub fn atomic_copy_file_in_dir(parent: &VerifiedDir, leaf: &str, src: &mut File) -> io::Result<()> {
    atomic_stage_and_rename_in_dir(parent, leaf, |file| io::copy(src, file).map(|_| ()))
}

/// Walks every intermediate directory component and opens the regular leaf file handle-relative
/// under `root_path` (e.g. `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\`), refusing ANY
/// `FILE_ATTRIBUTE_REPARSE_POINT` on the root, intermediate directories, or leaf before
/// `STATUS_REPARSE` can escape to `\Device\NamedPipe\` or `\Device\Mup\`.
pub fn open_non_reparse_file_under_root(
    root_path: &str,
    rel_path: &str,
    access: u32,
    share: u32,
    extra_options: u32,
) -> io::Result<OwnedHandle> {
    if rel_path.contains('\0') || rel_path.contains('/') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid relative file path {rel_path:?}")));
    }
    let rel = rel_path.trim_start_matches('\\');
    if rel.is_empty() || rel.ends_with('\\') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid relative file path {rel_path:?}")));
    }
    let mut components: Vec<&str> = Vec::new();
    for seg in rel.split('\\') {
        validate_single_component(seg)?;
        if components.len() >= MAX_WIN_PATH_COMPONENTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("relative path {rel_path:?} exceeds maximum depth of {MAX_WIN_PATH_COMPONENTS} components"),
            ));
        }
        components.push(seg);
    }
    let leaf = components.pop().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("invalid relative file path {rel_path:?}"))
    })?;

    let mut cur_h = open_volume_root_dir(root_path, FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE)?;
    let (root_attrs, _) = query_dir_attributes(&cur_h, root_path)?;
    if (root_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing reparse point on root {root_path:?}"),
        ));
    }

    let mut walked = root_path.trim_end_matches('\\').to_string();
    for comp in components {
        walked.push('\\');
        walked.push_str(comp);
        let (next_h, _) = nt_create_component_status(
            &cur_h,
            comp,
            FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE,
            0,
            FILE_SHARE_ALL,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT,
        )?
        .map_err(ntstatus_to_io_error)?;
        let (attrs, _) = query_dir_attributes(&next_h, &walked)?;
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing reparse point directory {walked:?}"),
            ));
        }
        cur_h = next_h;
    }

    walked.push('\\');
    walked.push_str(leaf);
    let sync_bit =
        if (extra_options & (FILE_SYNCHRONOUS_IO_NONALERT | FILE_SYNCHRONOUS_IO_ALERT)) != 0 { SYNCHRONIZE } else { 0 };
    let (leaf_h, _) = nt_create_component_status(
        &cur_h,
        leaf,
        access | FILE_READ_ATTRIBUTES | sync_bit,
        0,
        share,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT | extra_options,
    )?
    .map_err(ntstatus_to_io_error)?;
    let _ = verify_regular_file_attrs(&leaf_h, &walked)?;
    Ok(leaf_h)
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
        Ok(_) if valid_logical_sector_size(geom.BytesPerSector) => geom.BytesPerSector,
        _ => 512,
    }
}

fn sync_overlapped(offset: u64) -> OVERLAPPED {
    let mut ov = OVERLAPPED::default();
    ov.Anonymous.Anonymous.Offset = offset as u32;
    ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    ov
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
    let ov = UnsafeCell::new(sync_overlapped(offset));
    let mut got = 0u32;
    // SAFETY: `handle` is an open Win32 handle, `buf` is 64 KiB-aligned via `VirtualAlloc` with
    // `aligned_len <= buf.len()`, and `ov` stays pinned behind `UnsafeCell`; if `handle` was
    // opened with `FILE_FLAG_OVERLAPPED` and returns `ERROR_IO_PENDING`, we block in
    // `GetOverlappedResult(..., bWait = 1)` below before releasing `ov` or `buf`.
    let ok = unsafe { ReadFile(handle.as_raw(), buf.as_mut_ptr(), aligned_len_u32, &mut got, ov.get()) };
    if ok == 0 {
        let err = last_win32_error();
        if err == ERROR_IO_PENDING {
            // SAFETY: `handle` and `ov.get()` are valid; `bWait = 1` blocks until the pending
            // kernel I/O completes and no longer references `ov` or `buf`.
            if unsafe { GetOverlappedResult(handle.as_raw(), ov.get(), &mut got, 1) } == 0 {
                return Err(last_os_error()).with_context(|| {
                    format!("GetOverlappedResult(ReadFile {label}, offset={offset}, len={aligned_len})")
                });
            }
        } else {
            return Err(win32_io_error(err))
                .with_context(|| format!("ReadFile({label}, offset={offset}, len={aligned_len})"));
        }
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
    let ov = UnsafeCell::new(sync_overlapped(offset));
    let mut written = 0u32;
    // SAFETY: `handle` is an open Win32 handle, `buf` is 64 KiB-aligned via `VirtualAlloc` with
    // `aligned_len <= buf.len()`, and `ov` stays pinned behind `UnsafeCell`; if `handle` was
    // opened with `FILE_FLAG_OVERLAPPED` and returns `ERROR_IO_PENDING`, we block in
    // `GetOverlappedResult(..., bWait = 1)` below before releasing `ov` or `buf`.
    let ok = unsafe { WriteFile(handle.as_raw(), buf.as_ptr(), aligned_len_u32, &mut written, ov.get()) };
    if ok == 0 {
        let err = last_win32_error();
        if err == ERROR_IO_PENDING {
            // SAFETY: `handle` and `ov.get()` are valid; `bWait = 1` blocks until the pending
            // kernel I/O completes and no longer references `ov` or `buf`.
            if unsafe { GetOverlappedResult(handle.as_raw(), ov.get(), &mut written, 1) } == 0 {
                return Err(last_os_error()).with_context(|| {
                    format!("GetOverlappedResult(WriteFile {label}, offset={offset}, len={aligned_len})")
                });
            }
        } else {
            return Err(win32_io_error(err))
                .with_context(|| format!("WriteFile({label}, offset={offset}, len={aligned_len})"));
        }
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

pub fn lock_volume_with_retry(handle: &OwnedHandle, label: &str, cancel: &AtomicBool) -> anyhow::Result<()> {
    let mut last_err = 0u32;
    for attempt in 0..=LOCK_RETRIES {
        if cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled.into());
        }
        match ioctl_no_data(handle, FSCTL_LOCK_VOLUME, None) {
            Ok(()) => return Ok(()),
            Err(e @ (ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION))
                if attempt < LOCK_RETRIES =>
            {
                last_err = e;
                strata_blockio::sleep_cancellable(LOCK_RETRY_WAIT, cancel)?;
            }
            Err(e) => {
                return Err(win32_io_error(e))
                    .with_context(|| format!("FSCTL_LOCK_VOLUME({label}): volume may be in use"));
            }
        }
    }
    Err(win32_io_error(last_err)).with_context(|| format!("FSCTL_LOCK_VOLUME({label}) failed after retries"))
}

pub fn lock_and_dismount_handle(handle: &OwnedHandle, label: &str, cancel: &AtomicBool) -> anyhow::Result<()> {
    lock_volume_with_retry(handle, label, cancel)?;
    if let Err(err) = ioctl_no_data(handle, FSCTL_DISMOUNT_VOLUME, None) {
        let _ = ioctl_no_data(handle, FSCTL_UNLOCK_VOLUME, None);
        return Err(win32_io_error(err)).with_context(|| format!("FSCTL_DISMOUNT_VOLUME({label})"));
    }
    Ok(())
}

pub(crate) fn backend_io_err(e: anyhow::Error) -> strata_blockio::Error {
    if e.chain()
        .any(|cause| matches!(cause.downcast_ref::<strata_blockio::Error>(), Some(strata_blockio::Error::Cancelled)))
    {
        return strata_blockio::Error::Cancelled;
    }
    strata_blockio::Error::Io(io::Error::other(format!("{e:#}")))
}

/// Sector-aligned `FILE_FLAG_NO_BUFFERING` I/O core shared by `WinRawDiskBackend` and
/// `WinVolumeRestoreTarget`.
pub(crate) struct AlignedRawIo {
    handle: OwnedHandle,
    device_path: String,
    size_bytes: u64,
    bytes_per_sector: usize,
    io_buf: PageAlignedBuf,
    zero_buf: PageAlignedBuf,
    cancel: Arc<AtomicBool>,
}

impl AlignedRawIo {
    pub(crate) fn new(
        handle: OwnedHandle,
        device_path: String,
        size_bytes: u64,
        logical_sector_size: u32,
        cancel: Arc<AtomicBool>,
    ) -> anyhow::Result<Self> {
        ensure!(valid_logical_sector_size(logical_sector_size), "invalid logical sector size {logical_sector_size}");
        let io_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating aligned raw I/O buffer")?;
        let zero_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating aligned raw zero buffer")?;
        Ok(Self {
            handle,
            device_path,
            size_bytes,
            bytes_per_sector: logical_sector_size as usize,
            io_buf,
            zero_buf,
            cancel,
        })
    }

    pub(crate) fn handle(&self) -> &OwnedHandle {
        &self.handle
    }

    pub(crate) fn device_path(&self) -> &str {
        &self.device_path
    }

    pub(crate) fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    pub(crate) fn logical_sector_size(&self) -> u32 {
        self.bytes_per_sector as u32
    }

    pub(crate) fn cancel(&self) -> &AtomicBool {
        &self.cancel
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    pub(crate) fn check_cancel(&self) -> anyhow::Result<()> {
        if self.is_cancelled() {
            return Err(strata_blockio::Error::Cancelled.into());
        }
        Ok(())
    }

    pub(crate) fn read_exact(&mut self, mut offset: u64, mut dst: &mut [u8]) -> anyhow::Result<()> {
        let sector = self.bytes_per_sector;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned read offset {offset}");
        let max_chunk = (self.io_buf.len() / sector) * sector;

        while !dst.is_empty() {
            self.check_cancel()?;
            let want = dst.len().min(max_chunk);
            let aligned_len = want.next_multiple_of(sector);
            ensure!(
                offset.saturating_add(aligned_len as u64) <= self.size_bytes,
                "aligned read {offset}..+{aligned_len} exceeds target size {}",
                self.size_bytes
            );
            let got = read_aligned(&self.handle, &self.device_path, offset, &mut self.io_buf, aligned_len)?;
            ensure!(got >= want, "short raw read on {} at offset {offset}: got {got} of {want}", self.device_path);
            dst[..want].copy_from_slice(&self.io_buf.as_slice()[..want]);
            offset += want as u64;
            dst = &mut dst[want..];
        }
        Ok(())
    }

    pub(crate) fn read_padded(&mut self, mut offset: u64, mut dst: &mut [u8]) -> anyhow::Result<()> {
        self.check_cancel()?;
        let sector = self.bytes_per_sector;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned read offset {offset}");
        let max_chunk = (self.io_buf.len() / sector) * sector;

        while !dst.is_empty() {
            self.check_cancel()?;
            if offset >= self.size_bytes {
                dst.fill(0);
                return Ok(());
            }
            let want = dst.len().min(max_chunk);
            let avail = usize::try_from(self.size_bytes - offset).unwrap_or(want).min(want);
            let aligned_len = avail.next_multiple_of(sector);
            let got = read_aligned(&self.handle, &self.device_path, offset, &mut self.io_buf, aligned_len)?;
            ensure!(
                got >= avail,
                "short raw read on {} at offset {offset}: got {got} of {avail} bytes",
                self.device_path
            );
            dst[..avail].copy_from_slice(&self.io_buf.as_slice()[..avail]);
            if avail < want {
                dst[avail..want].fill(0);
            }
            offset += want as u64;
            dst = &mut dst[want..];
        }
        Ok(())
    }

    pub(crate) fn write_bytes(&mut self, mut offset: u64, mut src: &[u8]) -> anyhow::Result<()> {
        self.check_cancel()?;
        let sector = self.bytes_per_sector;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned write offset {offset}");
        let max_chunk = (self.io_buf.len() / sector) * sector;

        while !src.is_empty() {
            self.check_cancel()?;
            let chunk_len = src.len().min(max_chunk);
            let aligned_len = chunk_len.next_multiple_of(sector);
            ensure!(
                offset.saturating_add(aligned_len as u64) <= self.size_bytes,
                "aligned write {offset}..+{aligned_len} exceeds target size {}",
                self.size_bytes
            );
            let buf = self.io_buf.as_mut_slice();
            buf[..chunk_len].copy_from_slice(&src[..chunk_len]);
            if aligned_len > chunk_len {
                buf[chunk_len..aligned_len].fill(0);
            }
            write_aligned(&self.handle, &self.device_path, offset, &self.io_buf, aligned_len)?;
            offset += chunk_len as u64;
            src = &src[chunk_len..];
        }
        Ok(())
    }

    pub(crate) fn zero_bytes(&mut self, mut offset: u64, mut len: u64) -> anyhow::Result<()> {
        self.check_cancel()?;
        let sector = self.bytes_per_sector;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned zero offset {offset}");
        let max_chunk = (self.zero_buf.len() / sector) * sector;

        while len > 0 {
            self.check_cancel()?;
            let chunk_len = usize::try_from(len.min(max_chunk as u64)).unwrap_or(max_chunk);
            let aligned_len = chunk_len.next_multiple_of(sector);
            ensure!(
                offset.saturating_add(aligned_len as u64) <= self.size_bytes,
                "aligned zero {offset}..+{aligned_len} exceeds target size {}",
                self.size_bytes
            );
            write_aligned(&self.handle, &self.device_path, offset, &self.zero_buf, aligned_len)?;
            offset += chunk_len as u64;
            len -= chunk_len as u64;
        }
        Ok(())
    }

    pub(crate) fn flush(&self) -> anyhow::Result<()> {
        flush_file_buffers(&self.handle, &self.device_path)
    }
}

// Windows SDK `winioctl.h`: `DeviceDsmAction_Trim = 1`.
const DEVICE_DSM_ACTION_TRIM: u32 = 1;
// `DEVICE_LB_PROVISIONING_DESCRIPTOR` LSB-first bitfield (`winioctl.h`):
// bit 0 = ThinProvisioningEnabled, bit 1 = ThinProvisioningReadZeros,
// bits 2..=4 = AnchorSupported, bit 5 = UnmapGranularityAlignmentValid.
const LB_PROVISIONING_ENABLED_BIT: u8 = 1 << 0;
const LB_PROVISIONING_READ_ZEROS_BIT: u8 = 1 << 1;
const LB_PROVISIONING_RZAT_MASK: u8 = LB_PROVISIONING_ENABLED_BIT | LB_PROVISIONING_READ_ZEROS_BIT;
const LB_PROVISIONING_ALIGNMENT_VALID_BIT: u8 = 1 << 5;

#[repr(C)]
struct TrimRequest {
    header: DEVICE_MANAGE_DATA_SET_ATTRIBUTES,
    _pad: u32,
    range: DEVICE_DATA_SET_RANGE,
}

const _: () = {
    assert!(offset_of!(TrimRequest, range) == 32);
    assert!(
        size_of::<TrimRequest>()
            == size_of::<DEVICE_MANAGE_DATA_SET_ATTRIBUTES>() + size_of::<u32>() + size_of::<DEVICE_DATA_SET_RANGE>()
    );
};

pub(crate) fn query_rzat_trim_geometry(handle: &OwnedHandle, logical_sector_size: u32) -> Option<RzatTrimGeometry> {
    let mut buf = [0u8; size_of::<DEVICE_LB_PROVISIONING_DESCRIPTOR>()];
    let returned = query_storage_property(handle, StorageDeviceLBProvisioningProperty, &mut buf).ok()?;

    let v1_min = offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, UnmapGranularityAlignment) + size_of::<u64>();
    let desc_size = read_u32_le(&buf, offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, Size)) as usize;
    if returned < v1_min || desc_size < v1_min {
        return None;
    }
    let bitfield = buf[offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, _bitfield)];
    let optimal_gran = read_u64_le(&buf, offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, OptimalUnmapGranularity));
    if (bitfield & LB_PROVISIONING_RZAT_MASK) != LB_PROVISIONING_RZAT_MASK || optimal_gran == 0 {
        return None;
    }

    let sector = u64::from(logical_sector_size);
    let granularity_bytes = optimal_gran.checked_mul(sector)?;
    if granularity_bytes == 0 {
        return None;
    }
    let alignment_bytes = if (bitfield & LB_PROVISIONING_ALIGNMENT_VALID_BIT) != 0 {
        let raw_align = read_u64_le(&buf, offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, UnmapGranularityAlignment));
        raw_align.checked_mul(sector)?
    } else {
        0
    };
    let v2_min = size_of::<DEVICE_LB_PROVISIONING_DESCRIPTOR>();
    let max_bytes = if returned >= v2_min && desc_size >= v2_min {
        let max_lbas = read_u32_le(&buf, offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, MaxUnmapLbaCount));
        if max_lbas > 0 {
            let raw_max = u64::from(max_lbas).checked_mul(sector)?;
            let aligned_max = (raw_max / granularity_bytes) * granularity_bytes;
            if aligned_max == 0 {
                return None;
            }
            Some(aligned_max)
        } else {
            None
        }
    } else {
        None
    };
    Some(RzatTrimGeometry { granularity_bytes, alignment_bytes, max_bytes })
}

// Attempts to RZAT-TRIM an already-aligned `offset..offset+len` span in granularity-aligned chunks
// `<= chunk_cap_bytes()`. Returns the prefix length (in bytes) trimmed; on Win32 error, disables
// future TRIMs (`*rzat_trim = None`) so the caller zero-writes the remaining tail.
pub(crate) fn try_trim_range(
    io: &AlignedRawIo,
    rzat_trim: &mut Option<RzatTrimGeometry>,
    offset: u64,
    len: u64,
) -> anyhow::Result<u64> {
    let Some(geom) = *rzat_trim else {
        return Ok(0);
    };
    let chunk_cap = geom.chunk_cap_bytes();
    if len == 0 || chunk_cap == 0 {
        return Ok(0);
    }
    debug_assert_eq!(geom.aligned_interior(offset, len), Some((offset, offset + len)));

    let mut trimmed = 0u64;
    while trimmed < len {
        io.check_cancel()?;
        let cur_off = offset + trimmed;
        let cur_len = (len - trimmed).min(chunk_cap);
        let Ok(start_i64) = i64::try_from(cur_off) else {
            return Ok(trimmed);
        };
        let req = TrimRequest {
            header: DEVICE_MANAGE_DATA_SET_ATTRIBUTES {
                Size: size_of::<DEVICE_MANAGE_DATA_SET_ATTRIBUTES>() as u32,
                Action: DEVICE_DSM_ACTION_TRIM,
                // Keep Flags = 0 (no `DEVICE_DSM_FLAG_TRIM_BYPASS_RZAT`) so non-RZAT devices
                // fall back to deterministic aligned zero writes instead of leaving stale data.
                Flags: 0,
                ParameterBlockOffset: 0,
                ParameterBlockLength: 0,
                DataSetRangesOffset: offset_of!(TrimRequest, range) as u32,
                DataSetRangesLength: size_of::<DEVICE_DATA_SET_RANGE>() as u32,
            },
            _pad: 0,
            range: DEVICE_DATA_SET_RANGE { StartingOffset: start_i64, LengthInBytes: cur_len },
        };

        // SAFETY: `io.handle()` is an open writable disk/volume handle and `req` is a fully
        // initialized `DEVICE_MANAGE_DATA_SET_ATTRIBUTES` + explicit zero pad + `DEVICE_DATA_SET_RANGE`.
        match unsafe {
            device_io_control(
                io.handle(),
                None,
                IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
                (&raw const req).cast(),
                size_of::<TrimRequest>() as u32,
                null_mut(),
                0,
            )
        } {
            Ok(_) => trimmed += cur_len,
            Err((err, _)) => {
                log::debug!(
                    "DeviceDsmAction_Trim on {} at {cur_off}..+{cur_len} returned win32 error {err}; \
                     falling back to aligned zero writes for remaining {} bytes",
                    io.device_path(),
                    len - trimmed
                );
                *rzat_trim = None;
                return Ok(trimmed);
            }
        }
    }
    Ok(trimmed)
}

pub(crate) fn zero_range_or_rzat_trim(
    io: &mut AlignedRawIo,
    rzat_trim: &mut Option<RzatTrimGeometry>,
    offset: u64,
    len: u64,
    delta: bool,
) -> anyhow::Result<()> {
    io.check_cancel()?;
    if len == 0 {
        return Ok(());
    }
    let end = offset.checked_add(len).context("zero range overflow")?;
    ensure!(end <= io.size_bytes(), "zero range {offset}..{end} exceeds target size {}", io.size_bytes());
    // In Delta mode (and volatile CBT store zeroing), always write deterministic zeros; only
    // use RZAT TRIM on aligned interior spans of Full-mode holes.
    if !delta
        && let Some(geom) = *rzat_trim
        && let Some((trim_start, trim_end)) = geom.aligned_interior(offset, len)
    {
        if trim_start > offset {
            io.zero_bytes(offset, trim_start - offset)?;
        }
        let trim_len = trim_end - trim_start;
        let trimmed = try_trim_range(io, rzat_trim, trim_start, trim_len)?;
        let tail_start = trim_start + trimmed;
        if tail_start < end {
            io.zero_bytes(tail_start, end - tail_start)?;
        }
        return Ok(());
    }
    io.zero_bytes(offset, len)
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
/// `ptr` must be null or point to a valid, properly aligned, NUL-terminated UTF-16 string within a
/// single allocated object whose byte length does not exceed `isize::MAX`.
pub unsafe fn from_wide_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: Caller guarantees `ptr` is valid through its terminating NUL within one allocation <= `isize::MAX`.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `ptr` is valid for `len` contiguous `u16` elements within `isize::MAX` bytes.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

pub fn last_os_error() -> io::Error {
    io::Error::last_os_error()
}

pub fn last_win32_error() -> u32 {
    // SAFETY: `GetLastError` has no preconditions.
    unsafe { GetLastError() }
}

pub fn win32_io_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

fn open_process_token_io(process: Option<&OwnedHandle>, access: u32) -> io::Result<OwnedHandle> {
    let proc_h = match process {
        Some(h) => h.as_raw(),
        // SAFETY: `GetCurrentProcess` has no preconditions and returns the current process pseudo-handle.
        None => unsafe { GetCurrentProcess() },
    };
    let mut raw_token: HANDLE = null_mut();
    // SAFETY: `proc_h` is a valid process handle and `raw_token` is a writable out-pointer.
    if unsafe { OpenProcessToken(proc_h, access, &mut raw_token) } == 0 {
        return Err(last_os_error());
    }
    // SAFETY: `OpenProcessToken` succeeded and returned a newly owned token handle.
    unsafe { OwnedHandle::from_raw(raw_token) }.ok_or_else(|| io::Error::other("OpenProcessToken returned null handle"))
}

pub fn open_process_token(process: Option<&OwnedHandle>, access: u32) -> anyhow::Result<OwnedHandle> {
    open_process_token_io(process, access).context("OpenProcessToken")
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
        let n_usize = n as usize;
        if n_usize < buf.len() {
            let dir =
                String::from_utf16(&buf[..n_usize]).context("GetSystemWindowsDirectoryW returned invalid UTF-16")?;
            if dir.is_empty() || dir.contains(['"', '\0']) {
                bail!("GetSystemWindowsDirectoryW returned invalid directory");
            }
            return Ok(dir);
        }
        if n_usize >= MAX_FINAL_PATH_CHARS {
            bail!("GetSystemWindowsDirectoryW length {n} exceeds {MAX_FINAL_PATH_CHARS} chars");
        }
        buf.resize(n_usize + 1, 0);
    }
}

pub fn system32_exe(exe_name: &str) -> PathBuf {
    let win_dir = system_windows_directory()
        .ok()
        .or_else(|| std::env::var_os("SystemRoot").filter(|s| !s.is_empty()).map(|v| v.to_string_lossy().into_owned()))
        .unwrap_or_else(|| r"C:\Windows".to_string());
    PathBuf::from(win_dir).join("System32").join(exe_name)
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
