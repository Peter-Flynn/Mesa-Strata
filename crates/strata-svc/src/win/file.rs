// SPDX-License-Identifier: CC0-1.0

//! Windows file-source hosting-volume resolution, cluster-size/file-info queries, and
//! shadow-copy file reader (`ShadowFileReader`).
//!
//! All Win32 imports remain strictly within `kernel32.dll` (`Win32::Storage::FileSystem`) so
//! `strata-svc.exe` and `strata-cli.exe` retain zero `user32`/`gdi32`/`shell32` imports.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
use strata_blockio::resync::ResyncSource;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GENERIC_READ};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_NAME_NORMALIZED,
    FILE_READ_ATTRIBUTES, FILE_TYPE_DISK, GetDiskFreeSpaceW, GetFileInformationByHandle, GetFileType,
    GetFinalPathNameByHandleW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW, ReadFile, VOLUME_NAME_DOS,
    VOLUME_NAME_GUID,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::bitmap::BlockMask;
use crate::config::{normalize_file_path, normalize_volume};
use crate::file_cbt::FileIdentity;
use crate::win::{
    FILE_SHARE_ALL, OwnedHandle, from_wide, last_os_error, last_win32_error, open_existing_raw, refusals, to_wide,
    win32_io_error,
};

const MAX_FINAL_PATH_CHARS: usize = 32_768;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFileSource {
    pub hosting_vol_guid: String,
    pub vol_rel_path: String,
    pub canonical_dedup_key: String,
    pub stored_path: String,
    pub is_dynamic: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowFileInfo {
    pub file_size: u64,
    pub file_attributes: u32,
    pub identity: FileIdentity,
}

fn reject_raw_unsafe_path(raw: &str) -> anyhow::Result<()> {
    if raw.is_empty() || raw.trim().is_empty() || raw.contains('\0') {
        bail!("file path must be non-empty and contain no NUL");
    }
    let norm = raw.replace('/', "\\");
    if norm.starts_with(r"\??\") {
        bail!("refusing NT object path {raw:?}: file sources must be local filesystem paths");
    }
    if norm.starts_with(r"\\.\") {
        bail!("refusing Win32 device path {raw:?}: file sources must be local filesystem paths");
    }
    if let Some(rest) = norm.strip_prefix(r"\\?\") {
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case(r"UNC\") {
            bail!("refusing UNC network path {raw:?}: file sources must reside on a local volume");
        }
        if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(r"Pipe\") {
            bail!("refusing Win32 pipe device path {raw:?}: file sources must be local filesystem paths");
        }
        return Ok(());
    }
    if norm.starts_with(r"\\") {
        bail!("refusing UNC network path {raw:?}: file sources must reside on a local volume");
    }
    Ok(())
}

fn final_path_by_handle(handle: &OwnedHandle, flags: u32) -> anyhow::Result<String> {
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: `handle` is an open Win32 file handle and `buf` holds `cap` writable `u16` units.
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

fn query_volume_path_name(path: &str) -> anyhow::Result<String> {
    let wide = to_wide(path);
    let mut cap = (wide.len() + 16).max(260);
    loop {
        let mut buf = vec![0u16; cap];
        // SAFETY: `wide` is NUL-terminated UTF-16 and `buf` holds `cap` writable `u16` units.
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if ok != 0 {
            return Ok(from_wide(&buf));
        }
        let err = last_win32_error();
        if err == ERROR_INSUFFICIENT_BUFFER && cap < MAX_FINAL_PATH_CHARS {
            cap = (cap * 2).min(MAX_FINAL_PATH_CHARS);
            continue;
        }
        return Err(anyhow::Error::new(win32_io_error(err)).context(format!("GetVolumePathNameW({path})")));
    }
}

fn query_volume_guid_for_mount_point(mount_point: &str) -> anyhow::Result<String> {
    let with_slash = if mount_point.ends_with('\\') { mount_point.to_string() } else { format!(r"{mount_point}\") };
    let wide = to_wide(&with_slash);
    let mut out = [0u16; 128];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `out` has capacity `out.len()` code units.
    let ok = unsafe { GetVolumeNameForVolumeMountPointW(wide.as_ptr(), out.as_mut_ptr(), out.len() as u32) };
    if ok == 0 {
        return Err(last_os_error()).with_context(|| format!("GetVolumeNameForVolumeMountPointW({with_slash})"));
    }
    normalize_volume(&from_wide(&out))
}

fn parse_guid_final_path(final_path: &str) -> anyhow::Result<(String, String)> {
    if final_path.len() >= 8 && final_path[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
        bail!("refusing file resolving to UNC network path {final_path:?}");
    }
    let rest =
        final_path.strip_prefix(r"\\?\").with_context(|| format!("unexpected VOLUME_NAME_GUID path {final_path:?}"))?;
    let sep = rest
        .find('\\')
        .with_context(|| format!("VOLUME_NAME_GUID path {final_path:?} missing volume-relative separator"))?;
    let guid_root = normalize_volume(&format!(r"\\?\{}\", &rest[..sep]))
        .with_context(|| format!("invalid volume GUID in {final_path:?}"))?;
    let vol_rel = rest[sep + 1..].trim_start_matches('\\').to_string();
    ensure!(!vol_rel.is_empty(), "path {final_path:?} resolves to a volume root, not a regular file");
    Ok((guid_root, vol_rel))
}

pub fn query_file_info(handle: &OwnedHandle) -> anyhow::Result<ShadowFileInfo> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is a valid Win32 file handle and `info` is a writable stack local.
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
        return Err(last_os_error()).context("GetFileInformationByHandle");
    }
    let file_size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    let file_index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok(ShadowFileInfo {
        file_size,
        file_attributes: info.dwFileAttributes,
        identity: FileIdentity { volume_serial: info.dwVolumeSerialNumber, file_index },
    })
}

pub fn query_cluster_size(volume_root: &str) -> anyhow::Result<u64> {
    let with_slash = if volume_root.ends_with('\\') { volume_root.to_string() } else { format!(r"{volume_root}\") };
    let wide = to_wide(&with_slash);
    let mut sectors_per_cluster = 0u32;
    let mut bytes_per_sector = 0u32;
    let mut free_clusters = 0u32;
    let mut total_clusters = 0u32;
    // SAFETY: `wide` is NUL-terminated UTF-16 and all four out-pointers are valid stack locals.
    let ok = unsafe {
        GetDiskFreeSpaceW(
            wide.as_ptr(),
            &mut sectors_per_cluster,
            &mut bytes_per_sector,
            &mut free_clusters,
            &mut total_clusters,
        )
    };
    if ok == 0 {
        return Err(last_os_error()).with_context(|| format!("GetDiskFreeSpaceW({with_slash})"));
    }
    let cluster_size = u64::from(sectors_per_cluster)
        .checked_mul(u64::from(bytes_per_sector))
        .context("cluster size multiplication overflow")?;
    ensure!(cluster_size > 0, "GetDiskFreeSpaceW({with_slash}) reported 0-byte cluster size");
    Ok(cluster_size)
}

pub fn resolve_file_hosting_volume(path: &Path) -> anyhow::Result<ResolvedFileSource> {
    let raw_str = path.to_str().context("file path is not valid UTF-8")?;
    reject_raw_unsafe_path(raw_str)?;

    let abs = std::path::absolute(path).with_context(|| format!("resolving absolute path for {}", path.display()))?;
    let abs_str = abs.to_str().context("resolved file path is not valid UTF-8")?;
    let stored_path = normalize_file_path(abs_str)?;

    // Open without `FILE_FLAG_OPEN_REPARSE_POINT` so junctions/symlinks resolve to the real target
    // file, using `FILE_READ_ATTRIBUTES` so locked VM images (e.g. Hyper-V / WSL2 VHDX) succeed.
    let handle = open_existing_raw(&stored_path, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, FILE_FLAG_BACKUP_SEMANTICS)
        .map_err(|err| anyhow::Error::new(win32_io_error(err)).context(format!("opening file {stored_path}")))?;

    // SAFETY: `handle` is an open Win32 file handle.
    let file_type = unsafe { GetFileType(handle.as_raw()) };
    ensure!(file_type == FILE_TYPE_DISK, "refusing non-disk file target {stored_path:?} (GetFileType={file_type})");

    let info = query_file_info(&handle)?;
    if (info.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        bail!("refusing directory {stored_path:?}: file sources must target a regular file");
    }
    if (info.file_attributes & FILE_ATTRIBUTE_ENCRYPTED) != 0 {
        bail!("refusing EFS-encrypted file {stored_path:?} (FILE_ATTRIBUTE_ENCRYPTED)");
    }

    let final_guid_path = final_path_by_handle(&handle, FILE_NAME_NORMALIZED | VOLUME_NAME_GUID)
        .with_context(|| format!("resolving hosting volume GUID for {stored_path}"))?;
    let (guid_from_handle, vol_rel_path) = parse_guid_final_path(&final_guid_path)?;

    // Cross-check hosting volume via `GetVolumePathNameW` + `GetVolumeNameForVolumeMountPointW`
    // against the normalized final DOS path (handles NTFS directory mount points & junctions).
    let hosting_vol_guid = match final_path_by_handle(&handle, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS)
        .ok()
        .and_then(|dos| query_volume_path_name(&dos).ok())
        .and_then(|mp| query_volume_guid_for_mount_point(&mp).ok())
    {
        Some(mp_guid) => {
            ensure!(
                mp_guid.eq_ignore_ascii_case(&guid_from_handle),
                "hosting volume mismatch for {stored_path:?}: mount point resolved {mp_guid} vs handle {guid_from_handle}"
            );
            mp_guid
        }
        None => guid_from_handle,
    };

    let check = refusals::check_volume(&hosting_vol_guid)
        .with_context(|| format!("hosting volume {hosting_vol_guid} for file {stored_path:?} refused"))?;
    let canonical_dedup_key = format!("{}{}", check.volume_guid, vol_rel_path.to_ascii_lowercase());

    Ok(ResolvedFileSource {
        hosting_vol_guid: check.volume_guid,
        vol_rel_path,
        canonical_dedup_key,
        stored_path,
        is_dynamic: check.is_dynamic,
    })
}

pub fn open_shadow_file(shadow_dev: &str, vol_rel_path: &str) -> anyhow::Result<(OwnedHandle, ShadowFileInfo)> {
    let shadow_path = format!(r"{}\{}", shadow_dev.trim_end_matches('\\'), vol_rel_path.trim_start_matches('\\'));
    // `FILE_FLAG_OPEN_REPARSE_POINT` prevents a TOCTOU symlink replacement from escaping the shadow copy.
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN;
    let handle = open_existing_raw(&shadow_path, GENERIC_READ, FILE_SHARE_ALL, flags)
        .map_err(|err| anyhow::Error::new(win32_io_error(err)).context(format!("opening shadow file {shadow_path}")))?;

    // SAFETY: `handle` is an open Win32 file handle.
    let file_type = unsafe { GetFileType(handle.as_raw()) };
    ensure!(file_type == FILE_TYPE_DISK, "shadow file {shadow_path:?} is not a regular disk file");

    let info = query_file_info(&handle)?;
    if (info.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        bail!("shadow target {shadow_path:?} is a directory, not a regular file");
    }
    if (info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        bail!("refusing reparse point inside shadow copy at {shadow_path:?}");
    }
    if (info.file_attributes & FILE_ATTRIBUTE_ENCRYPTED) != 0 {
        bail!("refusing EFS-encrypted file {shadow_path:?} (FILE_ATTRIBUTE_ENCRYPTED)");
    }
    Ok((handle, info))
}

pub struct ShadowFileReader {
    handle: OwnedHandle,
    file_size: u64,
    block_size: u32,
    allocated_mask: Option<BlockMask>,
    cancel: Arc<AtomicBool>,
}

impl ShadowFileReader {
    pub fn new(
        handle: OwnedHandle,
        file_size: u64,
        block_size: u32,
        allocated_mask: Option<BlockMask>,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        Self { handle, file_size, block_size, allocated_mask, cancel }
    }
}

impl ResyncSource for ShadowFileReader {
    fn is_zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<bool> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Io(io::Error::other("file backup cancelled")));
        }
        if len == 0 {
            return Ok(true);
        }
        let Some(mask) = self.allocated_mask.as_ref() else {
            return Ok(false);
        };
        let bs = u64::from(self.block_size);
        let end = offset.saturating_add(len).min(self.file_size);
        if end <= offset || bs == 0 {
            return Ok(true);
        }
        let first_blk = offset / bs;
        let last_blk = (end - 1) / bs;
        Ok(mask.iter_set_in_range(first_blk, last_blk.saturating_add(1)).next().is_none())
    }

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> strata_blockio::Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("file read offset overflow".into()))?;
        if end > self.file_size {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "file read {offset}..{end} exceeds file size {}",
                self.file_size
            )));
        }
        while !buf.is_empty() {
            if self.cancel.load(Ordering::Acquire) {
                return Err(strata_blockio::Error::Io(io::Error::other("file backup cancelled")));
            }
            let want = buf.len().min(u32::MAX as usize) as u32;
            let mut ov = OVERLAPPED::default();
            ov.Anonymous.Anonymous.Offset = offset as u32;
            ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
            let mut got = 0u32;
            // SAFETY: `self.handle` is a valid synchronous handle; passing `OVERLAPPED` with
            // `hEvent == 0` performs a positioned read at `offset`, and `buf` is writable for `want` bytes.
            let ok = unsafe { ReadFile(self.handle.as_raw(), buf.as_mut_ptr(), want, &mut got, &mut ov) };
            if ok == 0 {
                return Err(strata_blockio::Error::Io(last_os_error()));
            }
            if got == 0 {
                return Err(strata_blockio::Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("short shadow file read at offset {offset} (wanted {want} bytes)"),
                )));
            }
            offset += u64::from(got);
            buf = &mut buf[got as usize..];
        }
        Ok(())
    }
}
