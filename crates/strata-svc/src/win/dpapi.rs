//! Machine-scope DPAPI key custody (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`)
//! and protected `%ProgramData%\Strata` directory ACL enforcement (`SYSTEM + Administrators`).

use std::io::Read;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use anyhow::{Context, bail, ensure};
use strata_proto::crypto::Ed25519Seed;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, GENERIC_READ,
};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_NAME_NORMALIZED,
    FILE_READ_ATTRIBUTES, FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType, READ_CONTROL, ReadFile,
    VOLUME_NAME_DOS, WRITE_DAC,
};
use windows_sys::core::w;
use zeroize::{Zeroize, Zeroizing};

use crate::config::MAX_KEY_FILE_BYTES;
use crate::win::{
    FILE_SHARE_ALL, LocalFreePtr, OwnedHandle, SecurityDescriptor, final_path_by_handle, last_os_error,
    last_win32_error, open_existing_raw, open_non_reparse_dir, to_wide_os, verify_handle_admin_owner, win32_io_error,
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
    s.strip_prefix(r"\\?\").unwrap_or(s).replace('/', "\\").trim_end_matches('\\').to_string()
}

fn verify_dir_handle(handle: &OwnedHandle, dir: &Path) -> anyhow::Result<String> {
    let expected_str = dir.to_str().with_context(|| format!("directory path {} is not valid UTF-8", dir.display()))?;
    let final_dos = final_path_by_handle(handle, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, expected_str)
        .with_context(|| format!("resolving canonical path for protected directory {}", dir.display()))?;
    let final_canon = canonical_dos_cmp(&final_dos);
    ensure!(
        final_canon.eq_ignore_ascii_case(&canonical_dos_cmp(expected_str)),
        "refusing protected directory {}: resolved path {final_dos:?} differs from expected {expected_str:?} (possible ancestor junction or symlink)",
        dir.display()
    );
    verify_handle_admin_owner(handle, SE_FILE_OBJECT, &format!("protected directory {}", dir.display()))?;
    Ok(final_canon)
}

fn verify_protected_dir_canonical(dir: &Path) -> anyhow::Result<(OwnedHandle, String)> {
    let abs_dir = std::path::absolute(dir).with_context(|| format!("resolving absolute path for {}", dir.display()))?;
    let handle = open_non_reparse_dir(&abs_dir, FILE_READ_ATTRIBUTES | READ_CONTROL)?;
    let canon = verify_dir_handle(&handle, &abs_dir)?;
    Ok((handle, canon))
}

fn verify_and_harden_dir(dir: &Path, sd: &SecurityDescriptor) -> anyhow::Result<()> {
    let handle = open_non_reparse_dir(dir, FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC)?;
    verify_dir_handle(&handle, dir)?;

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
        if child != abs_dir {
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
    ensure!(abs_dir.parent().is_some(), "refusing to apply protected DACL to drive root {}", abs_dir.display());
    let sd = SecurityDescriptor::from_sddl(PROTECTED_DIR_SDDL)?;
    create_dir_all_with_sa(&abs_dir, &sd)?;
    verify_and_harden_dir(&abs_dir, &sd)
}

pub fn verify_protected_dir(dir: &Path) -> anyhow::Result<()> {
    verify_protected_dir_canonical(dir).map(|_| ())
}

struct HandleReader<'a>(&'a OwnedHandle);

impl Read for HandleReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk = buf.len().min(u32::MAX as usize) as u32;
        let mut n = 0u32;
        // SAFETY: `self.0` is a valid synchronous file handle opened for reading and `buf` is writable for `chunk` bytes.
        let ok = unsafe { ReadFile(self.0.as_raw(), buf.as_mut_ptr(), chunk, &mut n, null_mut()) };
        if ok == 0 {
            return Err(last_os_error());
        }
        Ok(n as usize)
    }
}

fn open_protected_file_optional(path: &Path) -> anyhow::Result<Option<(OwnedHandle, u64, PathBuf)>> {
    let raw = path.as_os_str().as_encoded_bytes();
    ensure!(!raw.is_empty() && !raw.contains(&0), "protected file path must be non-empty and contain no NUL");
    ensure!(
        !matches!(raw.last().copied(), Some(b'\\' | b'/')),
        "refusing protected file path {} with trailing separator",
        path.display()
    );

    let abs_path =
        std::path::absolute(path).with_context(|| format!("resolving absolute path for {}", path.display()))?;
    let expected_str =
        abs_path.to_str().with_context(|| format!("protected file path {} is not valid UTF-8", abs_path.display()))?;
    let parent = abs_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .with_context(|| format!("protected file path {} has no parent directory", abs_path.display()))?;
    let leaf = abs_path
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("protected file path {} has no valid file name", abs_path.display()))?;
    ensure!(!leaf.contains(':'), "refusing Alternate Data Stream path {}", abs_path.display());

    let (_parent_handle, parent_canon) = verify_protected_dir_canonical(parent)?;

    // `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` opens both file symlinks and
    // directory junctions without traversing them so the attribute checks below fail closed.
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN;
    let handle = match open_existing_raw(
        expected_str,
        GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_ALL,
        flags,
    ) {
        Ok(h) => h,
        Err(ERROR_FILE_NOT_FOUND) => return Ok(None),
        Err(err) => {
            return Err(win32_io_error(err)).with_context(|| format!("CreateFileW({})", abs_path.display()));
        }
    };

    // SAFETY: `handle` is an open Win32 handle.
    let file_type = unsafe { GetFileType(handle.as_raw()) };
    ensure!(file_type == FILE_TYPE_DISK, "refusing non-disk protected file {}", abs_path.display());

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` is a writable stack local.
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
        return Err(last_os_error()).with_context(|| format!("GetFileInformationByHandle({})", abs_path.display()));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        bail!("refusing reparse point / symlink {}", abs_path.display());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        bail!("path {} is a directory, expected regular file", abs_path.display());
    }

    let final_dos = final_path_by_handle(&handle, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, expected_str)
        .with_context(|| format!("resolving canonical path for protected file {}", abs_path.display()))?;
    let file_canon = canonical_dos_cmp(&final_dos);
    let Some((file_parent, file_leaf)) = file_canon.rsplit_once('\\') else {
        bail!("refusing protected file {}: unexpected canonical path {final_dos:?}", abs_path.display());
    };
    ensure!(
        file_parent.eq_ignore_ascii_case(&parent_canon)
            && !file_leaf.is_empty()
            && file_canon.eq_ignore_ascii_case(&canonical_dos_cmp(expected_str)),
        "refusing protected file {}: resolved path {final_dos:?} escapes verified parent directory {parent_canon:?}",
        abs_path.display()
    );

    verify_handle_admin_owner(&handle, SE_FILE_OBJECT, &format!("protected file {}", abs_path.display()))?;

    let file_size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    Ok(Some((handle, file_size, abs_path)))
}

pub fn read_protected_file_optional(path: &Path, max_bytes: usize) -> anyhow::Result<Option<Vec<u8>>> {
    let Some((handle, file_size, abs_path)) = open_protected_file_optional(path)? else {
        return Ok(None);
    };
    ensure!(file_size <= max_bytes as u64, "{} exceeds maximum size of {max_bytes} bytes", abs_path.display());
    let mut buf = Vec::with_capacity((file_size as usize).min(max_bytes).saturating_add(1));
    HandleReader(&handle)
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("reading protected file {}", abs_path.display()))?;
    ensure!(buf.len() <= max_bytes, "{} exceeds maximum size of {max_bytes} bytes", abs_path.display());
    Ok(Some(buf))
}

pub fn read_protected_file(path: &Path, max_bytes: usize) -> anyhow::Result<Vec<u8>> {
    match read_protected_file_optional(path, max_bytes)? {
        Some(bytes) => Ok(bytes),
        None => Err(win32_io_error(ERROR_FILE_NOT_FOUND))
            .with_context(|| format!("reading protected file {}", path.display())),
    }
}

pub fn read_protected_secret_optional(path: &Path, max_bytes: usize) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    let Some((handle, file_size, abs_path)) = open_protected_file_optional(path)? else {
        return Ok(None);
    };
    ensure!(file_size <= max_bytes as u64, "{} exceeds maximum size of {max_bytes} bytes", abs_path.display());
    let buf =
        strata_proto::fs::read_bounded_secret_from(HandleReader(&handle), max_bytes, &abs_path.display().to_string())
            .with_context(|| format!("reading protected file {}", abs_path.display()))?;
    Ok(Some(buf))
}

pub fn read_protected_secret(path: &Path, max_bytes: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    match read_protected_secret_optional(path, max_bytes)? {
        Some(bytes) => Ok(bytes),
        None => Err(win32_io_error(ERROR_FILE_NOT_FOUND))
            .with_context(|| format!("reading protected file {}", path.display())),
    }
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

pub fn load_key_file_optional(path: &Path) -> anyhow::Result<Option<Ed25519Seed>> {
    let Some(blob) = read_protected_secret_optional(path, MAX_KEY_FILE_BYTES)? else {
        return Ok(None);
    };
    if blob.is_empty() {
        bail!("key file {} is empty", path.display());
    }
    unprotect_seed(&blob).with_context(|| format!("unprotecting {}", path.display())).map(Some)
}

pub fn load_key_file(path: &Path) -> anyhow::Result<Ed25519Seed> {
    let blob = read_protected_secret(path, MAX_KEY_FILE_BYTES)?;
    if blob.is_empty() {
        bail!("key file {} is empty", path.display());
    }
    unprotect_seed(&blob).with_context(|| format!("unprotecting {}", path.display()))
}
