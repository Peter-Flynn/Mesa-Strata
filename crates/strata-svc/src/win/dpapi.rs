//! Machine-scope DPAPI key custody (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`)
//! and protected `%ProgramData%\Strata` directory ACL enforcement (`SYSTEM + Administrators`).

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use anyhow::{Context, bail};
use strata_proto::crypto::Ed25519Seed;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, GetFileInformationByHandle,
    OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::core::w;
use zeroize::{Zeroize, Zeroizing};

use crate::win::{
    FILE_SHARE_ALL, LocalFreePtr, OwnedHandle, SecurityDescriptor, WellKnownSid, last_os_error, last_win32_error,
    to_wide_os, win32_io_error,
};

const PROTECTED_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const DPAPI_ENTROPY: &[u8; 21] = b"strata-ed25519-key-v1";
const DPAPI_FLAGS: u32 = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;
const MAX_KEY_FILE_BYTES: usize = 64 * 1024;

struct DpapiBlob {
    ptr: *mut u8,
    len: usize,
    zeroize_on_drop: bool,
}

impl DpapiBlob {
    fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            // SAFETY: `self.ptr` was populated by `CryptProtectData`/`CryptUnprotectData` for `self.len` bytes.
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }
}

impl Drop for DpapiBlob {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            if self.zeroize_on_drop && self.len > 0 {
                // SAFETY: `self.ptr` points to a uniquely owned `LocalAlloc` plaintext buffer of `self.len` bytes.
                let slice = unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) };
                slice.zeroize();
            }
            // SAFETY: DPAPI allocates output `pbData` via `LocalAlloc`; caller must release it once with `LocalFree`.
            unsafe {
                LocalFree(self.ptr.cast());
            }
        }
    }
}

// A trailing backslash causes `CreateFileW` to traverse a reparse point even with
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

fn create_dir_all_with_sa(dir: &Path, sa: &SECURITY_ATTRIBUTES) -> anyhow::Result<()> {
    let mut missing: Vec<&Path> = Vec::new();
    let mut cur = dir;
    loop {
        let wide = to_wide_os(cur.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` points to a valid `SECURITY_ATTRIBUTES`.
        if unsafe { CreateDirectoryW(wide.as_ptr(), sa) } != 0 {
            break;
        }
        let err = last_win32_error();
        if err == ERROR_ALREADY_EXISTS {
            break;
        }
        if err == ERROR_PATH_NOT_FOUND {
            let Some(parent) = cur.parent().filter(|p| !p.as_os_str().is_empty() && *p != cur) else {
                return Err(win32_io_error(err)).with_context(|| format!("CreateDirectoryW({})", cur.display()));
            };
            missing.push(cur);
            cur = parent;
            continue;
        }
        return Err(win32_io_error(err)).with_context(|| format!("CreateDirectoryW({})", cur.display()));
    }

    while let Some(child) = missing.pop() {
        let wide = to_wide_os(child.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` points to a valid `SECURITY_ATTRIBUTES`.
        if unsafe { CreateDirectoryW(wide.as_ptr(), sa) } == 0 {
            let err = last_win32_error();
            if err != ERROR_ALREADY_EXISTS {
                return Err(win32_io_error(err)).with_context(|| format!("CreateDirectoryW({})", child.display()));
            }
        }
    }
    Ok(())
}

/// Ensures `dir` exists as a non-reparse directory owned by `LocalSystem` or `BUILTIN\Administrators`
/// and applies a protected DACL (`SYSTEM` + `Administrators` only) via the verified directory handle.
///
/// Checking NTFS ownership defeats `C:\ProgramData` pre-creation attacks where a non-admin owner
/// retains implicit `WRITE_DAC` regardless of the DACL and could expose machine-scoped DPAPI keys.
pub fn ensure_protected_dir(dir: &Path) -> anyhow::Result<()> {
    let sd = SecurityDescriptor::from_sddl(PROTECTED_DIR_SDDL)?;
    let sa = sd.security_attributes(false);
    create_dir_all_with_sa(dir, &sa)?;

    let wide = dir_wide_no_trailing_sep(dir);
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` prevents following
    // pre-created junctions or symlinks when opening the directory handle.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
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
        bail!("refusing reparse point as protected directory {}", dir.display());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        bail!("protected path {} is not a directory", dir.display());
    }

    let mut owner_sid: PSID = null_mut();
    let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is open with `READ_CONTROL`; `raw_sd` is freed via `LocalFreePtr` below.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut raw_sd,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_io_error(status)).with_context(|| format!("GetSecurityInfo({})", dir.display()));
    }
    // SAFETY: `GetSecurityInfo` succeeded and allocated `raw_sd` via `LocalAlloc`; `owner_sid` points inside `raw_sd`.
    let _owner_sd_guard = unsafe { LocalFreePtr::from_raw(raw_sd) };
    if owner_sid.is_null() {
        bail!("protected directory {} has null NTFS owner SID", dir.display());
    }

    let sys_sid = WellKnownSid::new(WinLocalSystemSid, "WinLocalSystemSid")?;
    let adm_sid = WellKnownSid::new(WinBuiltinAdministratorsSid, "WinBuiltinAdministratorsSid")?;
    // SAFETY: `owner_sid` is a non-null SID inside live `raw_sd`.
    let trusted_owner = unsafe { sys_sid.equals(owner_sid) || adm_sid.equals(owner_sid) };
    if !trusted_owner {
        bail!("refusing protected directory {}: NTFS owner is neither LocalSystem nor Administrators", dir.display());
    }

    let dacl = sd.dacl()?;
    // SAFETY: `handle` is open with `WRITE_DAC` and `dacl` points inside live `sd`.
    let status = unsafe {
        SetSecurityInfo(
            handle.as_raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_io_error(status)).with_context(|| format!("SetSecurityInfo({})", dir.display()));
    }
    Ok(())
}

pub fn protect_seed(seed: &Ed25519Seed) -> anyhow::Result<Vec<u8>> {
    let mut plain = Zeroizing::new(*seed.as_bytes());
    let mut entropy_bytes = *DPAPI_ENTROPY;
    let data_in = CRYPT_INTEGER_BLOB { cbData: plain.len() as u32, pbData: plain.as_mut_ptr() };
    let entropy = CRYPT_INTEGER_BLOB { cbData: entropy_bytes.len() as u32, pbData: entropy_bytes.as_mut_ptr() };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `data_in` and `entropy` point to initialized byte slices for the call duration;
    // `data_out.pbData` is wrapped immediately in `DpapiBlob` so it is freed via `LocalFree`.
    let ok = unsafe {
        CryptProtectData(
            &data_in,
            w!("MesaStrata Ed25519 Client Key"),
            &entropy,
            null(),
            null(),
            DPAPI_FLAGS,
            &mut data_out,
        )
    };
    if ok == 0 {
        return Err(last_os_error()).context("CryptProtectData");
    }
    let out_guard = DpapiBlob { ptr: data_out.pbData, len: data_out.cbData as usize, zeroize_on_drop: false };
    Ok(out_guard.as_slice().to_vec())
}

pub fn unprotect_seed(blob: &[u8]) -> anyhow::Result<Ed25519Seed> {
    if blob.is_empty() || blob.len() > MAX_KEY_FILE_BYTES {
        bail!("DPAPI key blob has invalid length {}", blob.len());
    }
    let mut cipher = blob.to_vec();
    let mut entropy_bytes = *DPAPI_ENTROPY;
    let data_in = CRYPT_INTEGER_BLOB { cbData: cipher.len() as u32, pbData: cipher.as_mut_ptr() };
    let entropy = CRYPT_INTEGER_BLOB { cbData: entropy_bytes.len() as u32, pbData: entropy_bytes.as_mut_ptr() };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `data_in` and `entropy` point to valid initialized buffers; `ppszDataDescr = null_mut()`
    // omits description allocation; output plaintext is immediately wrapped in `DpapiBlob` which
    // explicitly zeroizes all bytes before `LocalFree`. `CryptUnprotectData` only accepts
    // `CRYPTPROTECT_UI_FORBIDDEN` (machine scope is encoded in the DPAPI blob itself).
    let ok = unsafe {
        CryptUnprotectData(&data_in, null_mut(), &entropy, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut data_out)
    };
    if ok == 0 {
        return Err(last_os_error()).context("CryptUnprotectData");
    }
    let plain_guard = DpapiBlob { ptr: data_out.pbData, len: data_out.cbData as usize, zeroize_on_drop: true };
    let bytes = plain_guard.as_slice();
    if bytes.len() != 32 {
        bail!("unprotected DPAPI key has unexpected length {} (expected 32)", bytes.len());
    }
    let mut seed_bytes = Zeroizing::new([0u8; 32]);
    seed_bytes.copy_from_slice(bytes);
    Ok(Ed25519Seed::from_bytes(*seed_bytes))
}

pub fn save_key_file(path: &Path, seed: &Ed25519Seed) -> anyhow::Result<()> {
    let parent =
        path.parent().filter(|p| !p.as_os_str().is_empty()).context("key file path has no parent directory")?;
    ensure_protected_dir(parent)?;

    let blob = protect_seed(seed)?;
    crate::config::atomic_write_bytes(path, &blob)
}

pub fn load_key_file(path: &Path) -> anyhow::Result<Ed25519Seed> {
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.len() == 0 || meta.len() > MAX_KEY_FILE_BYTES as u64 {
        bail!("key file {} has unexpected size {} bytes", path.display(), meta.len());
    }
    let blob = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    unprotect_seed(&blob).with_context(|| format!("unprotecting {}", path.display()))
}
