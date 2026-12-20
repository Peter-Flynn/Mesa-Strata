//! Machine-scope DPAPI key custody (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`)
//! and protected `%ProgramData%\Strata` directory ACL enforcement (`SYSTEM + Administrators`).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::ptr::{null, null_mut};

use anyhow::{Context, bail};
use strata_proto::crypto::Ed25519Seed;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW};
use windows_sys::core::w;
use zeroize::{Zeroize, Zeroizing};

use crate::win::{SecurityDescriptor, last_os_error, to_wide_os};

const PROTECTED_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const DPAPI_ENTROPY: &[u8; 21] = b"strata-ed25519-key-v1";
// `CRYPTPROTECT_LOCAL_MACHINE (0x4) | CRYPTPROTECT_UI_FORBIDDEN (0x1) == 0x5`.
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

/// Ensures `dir` exists and applies a protected DACL granting full access strictly to
/// `LocalSystem` (`SY`) and `BUILTIN\Administrators` (`BA`), with object/container inheritance.
pub fn ensure_protected_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let sd = SecurityDescriptor::from_sddl(PROTECTED_DIR_SDDL)?;
    let dacl = sd.dacl()?;
    let wide = to_wide_os(dir.as_os_str());
    // SAFETY: `wide` is NUL-terminated UTF-16 and `dacl` points inside `sd`, which stays alive for this call.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .with_context(|| format!("SetNamedSecurityInfoW({})", dir.display()));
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

pub fn atomic_write_file(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).context("target path has no parent directory")?;
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| anyhow::anyhow!("getrandom for temp filename failed: {e}"))?;
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("strata");
    let tmp = parent.join(format!(".{fname}.{}.tmp", hex::encode(rnd)));

    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("creating temp file {}", tmp.display()))?;
        if let Err(e) = f.write_all(data).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("writing temp file {}", tmp.display()));
        }
    }

    let tmp_w = to_wide_os(tmp.as_os_str());
    let dst_w = to_wide_os(path.as_os_str());
    // SAFETY: Both paths are NUL-terminated UTF-16; replaces target atomically and flushes directory entry.
    let ok = unsafe { MoveFileExW(tmp_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
    if ok == 0 {
        let err = last_os_error();
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("MoveFileExW({} -> {})", tmp.display(), path.display()));
    }
    Ok(())
}

pub fn save_key_file(path: &Path, seed: &Ed25519Seed) -> anyhow::Result<()> {
    let parent =
        path.parent().filter(|p| !p.as_os_str().is_empty()).context("key file path has no parent directory")?;
    ensure_protected_dir(parent)?;

    let blob = protect_seed(seed)?;
    atomic_write_file(path, &blob)
}

pub fn load_key_file(path: &Path) -> anyhow::Result<Ed25519Seed> {
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.len() == 0 || meta.len() > MAX_KEY_FILE_BYTES as u64 {
        bail!("key file {} has unexpected size {} bytes", path.display(), meta.len());
    }
    let blob = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    unprotect_seed(&blob).with_context(|| format!("unprotecting {}", path.display()))
}
