//! Machine-scope DPAPI key custody (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`)
//! and protected `%ProgramData%\Strata` directory ACL enforcement (`SYSTEM + Administrators`).

use std::path::Path;
use std::ptr::{null, null_mut};

use anyhow::{Context, bail, ensure};
use strata_proto::crypto::Ed25519Seed;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, READ_CONTROL, VOLUME_NAME_DOS, WRITE_DAC,
};
use windows_sys::core::w;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{MAX_KEY_FILE_BYTES, read_bounded_key_file};
use crate::win::{
    LocalFreePtr, SecurityDescriptor, final_path_by_handle, last_os_error, last_win32_error, open_non_reparse_dir,
    to_wide_os, verify_handle_admin_owner, win32_io_error,
};

const PROTECTED_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const DPAPI_ENTROPY: &[u8; 21] = b"strata-ed25519-key-v1";
const DPAPI_FLAGS: u32 = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;

struct DpapiBlob {
    ptr: Option<LocalFreePtr>,
    len: usize,
    zeroize_on_drop: bool,
}

impl DpapiBlob {
    /// # Safety
    ///
    /// `raw` must be null or a `LocalAlloc`-allocated DPAPI output buffer readable/writable for `len` bytes.
    unsafe fn from_raw(raw: *mut u8, len: usize, zeroize_on_drop: bool) -> Self {
        // SAFETY: Caller guarantees `raw` is a uniquely owned `LocalAlloc` buffer from DPAPI.
        let ptr = unsafe { LocalFreePtr::from_raw(raw.cast()) };
        Self { ptr, len, zeroize_on_drop }
    }

    fn as_slice(&self) -> &[u8] {
        match self.ptr.as_ref() {
            Some(p) if self.len > 0 => {
                // SAFETY: `p` was populated by `CryptProtectData`/`CryptUnprotectData` for `self.len` bytes.
                unsafe { std::slice::from_raw_parts(p.as_ptr().cast::<u8>(), self.len) }
            }
            _ => &[],
        }
    }
}

impl Drop for DpapiBlob {
    fn drop(&mut self) {
        if self.zeroize_on_drop
            && self.len > 0
            && let Some(p) = self.ptr.as_ref()
        {
            // SAFETY: `p` points to a uniquely owned `LocalAlloc` plaintext buffer of `self.len` bytes;
            // zeroized here before `self.ptr` drops and releases it via `LocalFree`.
            let slice = unsafe { std::slice::from_raw_parts_mut(p.as_ptr().cast::<u8>(), self.len) };
            slice.zeroize();
        }
    }
}

fn canonical_dos_cmp(s: &str) -> String {
    let s = s.strip_prefix(r"\\?\").unwrap_or(s).replace('/', "\\");
    let trimmed = s.trim_end_matches('\\');
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' { format!(r"{trimmed}\") } else { trimmed.to_string() }
}

fn verify_and_harden_dir(dir: &Path, sd: &SecurityDescriptor) -> anyhow::Result<()> {
    let expected_str = dir.to_str().with_context(|| format!("directory path {} is not valid UTF-8", dir.display()))?;
    let handle = open_non_reparse_dir(dir, FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)?;

    let final_dos = final_path_by_handle(&handle, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)
        .with_context(|| format!("resolving canonical path for protected directory {}", dir.display()))?;
    ensure!(
        canonical_dos_cmp(&final_dos).eq_ignore_ascii_case(&canonical_dos_cmp(expected_str)),
        "refusing protected directory {}: resolved path {final_dos:?} differs from expected {expected_str:?} (possible ancestor junction or symlink)",
        dir.display()
    );

    verify_handle_admin_owner(&handle, SE_FILE_OBJECT, &format!("protected directory {}", dir.display()))?;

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

fn create_dir_all_with_sa(abs_dir: &Path, sd: &SecurityDescriptor) -> anyhow::Result<()> {
    let sa = sd.security_attributes(false);
    let mut missing: Vec<&Path> = Vec::new();
    let mut cur = abs_dir;
    let shallowest_created;
    loop {
        let wide = to_wide_os(cur.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` points to a valid `SECURITY_ATTRIBUTES`.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &sa) } != 0 {
            shallowest_created = Some(cur);
            break;
        }
        let err = last_win32_error();
        if err == ERROR_ALREADY_EXISTS {
            shallowest_created = None;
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

    if let Some(anc) = shallowest_created
        && anc != abs_dir
        && anc.parent().is_some()
    {
        verify_and_harden_dir(anc, sd)?;
    }

    while let Some(child) = missing.pop() {
        let wide = to_wide_os(child.as_os_str());
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sa` points to a valid `SECURITY_ATTRIBUTES`.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &sa) } == 0 {
            let err = last_win32_error();
            if err != ERROR_ALREADY_EXISTS {
                return Err(win32_io_error(err)).with_context(|| format!("CreateDirectoryW({})", child.display()));
            }
        }
        if child != abs_dir && child.parent().is_some() {
            verify_and_harden_dir(child, sd)?;
        }
    }
    Ok(())
}

/// Ensures `dir` exists as a non-reparse directory matching its canonical DOS path, owned by
/// `LocalSystem` or `BUILTIN\Administrators`, with a protected DACL (`SYSTEM` + `Administrators`).
///
/// Checking NTFS ownership defeats `C:\ProgramData` pre-creation attacks where a non-admin owner
/// retains implicit `WRITE_DAC` regardless of the DACL and could expose machine-scoped DPAPI keys.
pub fn ensure_protected_dir(dir: &Path) -> anyhow::Result<()> {
    let abs_dir = std::path::absolute(dir).with_context(|| format!("resolving absolute path for {}", dir.display()))?;
    let sd = SecurityDescriptor::from_sddl(PROTECTED_DIR_SDDL)?;
    create_dir_all_with_sa(&abs_dir, &sd)?;
    verify_and_harden_dir(&abs_dir, &sd)
}

pub fn protect_seed(seed: &Ed25519Seed) -> anyhow::Result<Vec<u8>> {
    let plain = Zeroizing::new(*seed.as_bytes());
    // `CryptProtectData` treats `pDataIn` and `pOptionalEntropy` as strictly read-only (`_In_`).
    let data_in = CRYPT_INTEGER_BLOB { cbData: plain.len() as u32, pbData: plain.as_ptr().cast_mut() };
    let entropy = CRYPT_INTEGER_BLOB { cbData: DPAPI_ENTROPY.len() as u32, pbData: DPAPI_ENTROPY.as_ptr().cast_mut() };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `data_in` and `entropy` point to valid initialized read-only slices for the call
    // duration; `data_out.pbData` is wrapped immediately in `DpapiBlob` so it is freed via `LocalFree`.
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
    // SAFETY: `CryptProtectData` succeeded and allocated `data_out.pbData` via `LocalAlloc`.
    let out_guard = unsafe { DpapiBlob::from_raw(data_out.pbData, data_out.cbData as usize, false) };
    Ok(out_guard.as_slice().to_vec())
}

pub fn unprotect_seed(blob: &[u8]) -> anyhow::Result<Ed25519Seed> {
    if blob.is_empty() || blob.len() > MAX_KEY_FILE_BYTES {
        bail!("DPAPI key blob has invalid length {}", blob.len());
    }
    // `CryptUnprotectData` treats `pDataIn` and `pOptionalEntropy` as strictly read-only (`_In_`).
    let data_in = CRYPT_INTEGER_BLOB { cbData: blob.len() as u32, pbData: blob.as_ptr().cast_mut() };
    let entropy = CRYPT_INTEGER_BLOB { cbData: DPAPI_ENTROPY.len() as u32, pbData: DPAPI_ENTROPY.as_ptr().cast_mut() };
    let mut data_out = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `data_in` and `entropy` point to valid initialized read-only slices; `ppszDataDescr = null_mut()`
    // omits description allocation; output plaintext is immediately wrapped in `DpapiBlob` which
    // explicitly zeroizes all bytes before `LocalFree`. `CryptUnprotectData` only accepts
    // `CRYPTPROTECT_UI_FORBIDDEN` (machine scope is encoded in the DPAPI blob itself).
    let ok = unsafe {
        CryptUnprotectData(&data_in, null_mut(), &entropy, null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut data_out)
    };
    if ok == 0 {
        return Err(last_os_error()).context("CryptUnprotectData");
    }
    // SAFETY: `CryptUnprotectData` succeeded and allocated `data_out.pbData` via `LocalAlloc`.
    let plain_guard = unsafe { DpapiBlob::from_raw(data_out.pbData, data_out.cbData as usize, true) };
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
    let blob = read_bounded_key_file(path, MAX_KEY_FILE_BYTES)?;
    unprotect_seed(&blob).with_context(|| format!("unprotecting {}", path.display()))
}
