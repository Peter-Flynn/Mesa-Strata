// SPDX-License-Identifier: CC0-1.0

//! Windows file-source hosting-volume resolution, cluster-size/VDL/file-info queries, and
//! shadow-copy file reader (`ShadowFileReader`).
//!
//! All Win32 imports remain strictly within `kernel32.dll` and `advapi32.dll` so
//! `strata-svc.exe` and `strata-cli.exe` retain zero `user32`/`gdi32`/`shell32` imports.

use std::io;
use std::mem::{MaybeUninit, offset_of, size_of};
use std::path::Path;
use std::ptr::null;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
use strata_blockio::resync::ResyncSource;
use strata_disk::win::probe::volume_guid_for_mount_point;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, GENERIC_READ,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, FILE_NAME_NORMALIZED,
    FILE_READ_ATTRIBUTES, FILE_TYPE_DISK, GetDiskFreeSpaceW, GetFileInformationByHandle, GetFileType,
    GetVolumePathNameW, ReadFile, VOLUME_NAME_DOS, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Ioctl::{
    FILE_REGION_INFO, FILE_REGION_INPUT, FILE_REGION_OUTPUT, FILE_REGION_USAGE_VALID_CACHED_DATA,
    FILE_REGION_USAGE_VALID_NONCACHED_DATA, FSCTL_QUERY_FILE_REGIONS,
};

use crate::bitmap::BlockMask;
use crate::config::{normalize_file_path, normalize_volume, reject_unsafe_file_prefix};
use crate::file_cbt::FileIdentity;
use crate::win::{
    FILE_SHARE_ALL, OwnedHandle, device_io_control, final_path_by_handle, from_wide, last_os_error, last_win32_error,
    open_existing_raw, refusals, to_wide, verify_ancestors_no_untrusted_reparse, verify_regular_file_handle,
    win32_io_error,
};

const MAX_FINAL_PATH_CHARS: usize = 32_768;
const MAX_FILE_REGION_ENTRIES: usize = 65_536;
const INIT_FILE_REGION_WORDS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFileLocation {
    pub hosting_vol_guid: String,
    pub vol_rel_path: String,
    pub canonical_dedup_key: String,
    pub stored_path: String,
}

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

fn parse_guid_final_path(final_path: &str) -> anyhow::Result<(String, String)> {
    if final_path.get(..8).is_some_and(|p| p.eq_ignore_ascii_case(r"\\?\UNC\")) {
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

fn strip_globalroot_prefix(shadow_dev: &str) -> &str {
    const PREFIX: &str = r"\\?\GLOBALROOT";
    if shadow_dev.get(..PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(PREFIX)) {
        &shadow_dev[PREFIX.len()..]
    } else {
        shadow_dev
    }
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

/// Queries the exact `ValidDataLength` of `handle` via `FSCTL_QUERY_FILE_REGIONS` (`[MS-FSA]`
/// §2.1.5.10.24) uniformly across NTFS and ReFS. Any failure or malformed reply returns `Err`
/// so callers fail closed to full XXH3-128 checksum resync.
pub fn query_valid_data_length(handle: &OwnedHandle, file_size: u64) -> anyhow::Result<u64> {
    if file_size == 0 {
        return Ok(0);
    }

    const VALID_USAGE: u32 = FILE_REGION_USAGE_VALID_CACHED_DATA | FILE_REGION_USAGE_VALID_NONCACHED_DATA;
    let header_len = offset_of!(FILE_REGION_OUTPUT, Region);
    let elem_len = size_of::<FILE_REGION_INFO>();
    let min_out_bytes = size_of::<FILE_REGION_OUTPUT>();

    let region_len = i64::try_from(file_size).context("file_size overflows i64 for FSCTL_QUERY_FILE_REGIONS")?;
    let mut explicit_input = MaybeUninit::<FILE_REGION_INPUT>::zeroed();
    let p = explicit_input.as_mut_ptr();
    // SAFETY: `explicit_input` is zero-initialized in place (including its 4-byte tail padding)
    // so no uninitialized bytes are exposed to `DeviceIoControl(FSCTL_QUERY_FILE_REGIONS)`.
    unsafe {
        (&raw mut (*p).FileOffset).write(0);
        (&raw mut (*p).Length).write(region_len);
        (&raw mut (*p).DesiredUsage).write(VALID_USAGE);
    }
    let mut use_explicit_input = false;
    let mut buf = vec![0u64; INIT_FILE_REGION_WORDS];

    for _attempt in 0..3 {
        let buf_bytes = std::mem::size_of_val(buf.as_slice());
        let (in_ptr, in_len) = if use_explicit_input {
            (explicit_input.as_ptr().cast(), size_of::<FILE_REGION_INPUT>() as u32)
        } else {
            (null(), 0)
        };
        // SAFETY: `buf` is 8-byte aligned and writable for `buf_bytes >= size_of::<FILE_REGION_OUTPUT>()`;
        // `in_ptr` is either null with `in_len == 0` (per `[MS-FSA]` §2.1.5.10.24) or points to
        // `explicit_input`, whose fields and 4-byte tail padding are fully initialized in place.
        let res = unsafe {
            device_io_control(
                handle,
                None,
                FSCTL_QUERY_FILE_REGIONS,
                in_ptr,
                in_len,
                buf.as_mut_ptr().cast(),
                buf_bytes as u32,
            )
        };
        let (returned, overflow) = match res {
            Ok(n) => (n as usize, false),
            Err((ERROR_INVALID_PARAMETER, _)) if !use_explicit_input => {
                use_explicit_input = true;
                continue;
            }
            Err((ERROR_MORE_DATA, n)) => (n as usize, true),
            Err((err, _)) => {
                return Err(anyhow::Error::new(win32_io_error(err)).context("FSCTL_QUERY_FILE_REGIONS"));
            }
        };

        ensure!(
            returned >= header_len && returned <= buf_bytes,
            "FSCTL_QUERY_FILE_REGIONS returned invalid byte count {returned} (buf={buf_bytes})"
        );
        let base = buf.as_ptr().cast::<u8>();
        // SAFETY: `returned >= header_len` (16 bytes) covers `TotalRegionEntryCount` (offset 4)
        // and `RegionEntryCount` (offset 8) inside `FILE_REGION_OUTPUT`.
        let total_count = unsafe {
            std::ptr::read_unaligned(base.add(offset_of!(FILE_REGION_OUTPUT, TotalRegionEntryCount)).cast::<u32>())
        } as usize;
        // SAFETY: `offset_of!(FILE_REGION_OUTPUT, RegionEntryCount) + 4 <= header_len <= returned`.
        let entry_count = unsafe {
            std::ptr::read_unaligned(base.add(offset_of!(FILE_REGION_OUTPUT, RegionEntryCount)).cast::<u32>())
        } as usize;

        if overflow || total_count > entry_count {
            ensure!(
                total_count <= MAX_FILE_REGION_ENTRIES,
                "FSCTL_QUERY_FILE_REGIONS reported {total_count} regions (limit {MAX_FILE_REGION_ENTRIES})"
            );
            let need_bytes = header_len
                .checked_add(total_count.checked_mul(elem_len).context("file region buffer overflow")?)
                .context("file region buffer overflow")?
                .max(min_out_bytes);
            let need_words = need_bytes.div_ceil(size_of::<u64>());
            ensure!(need_words > buf.len(), "FSCTL_QUERY_FILE_REGIONS overflowed without requiring larger buffer");
            buf.resize(need_words, 0);
            continue;
        }

        let max_fit = (returned - header_len) / elem_len;
        ensure!(
            entry_count <= max_fit,
            "FSCTL_QUERY_FILE_REGIONS entry_count {entry_count} exceeds returned capacity {max_fit}"
        );

        let mut max_valid_end = 0u64;
        for i in 0..entry_count {
            // SAFETY: `i < entry_count <= max_fit` implies `header_len + (i + 1) * elem_len <= returned <= buf_bytes`.
            let region =
                unsafe { std::ptr::read_unaligned(base.add(header_len + i * elem_len).cast::<FILE_REGION_INFO>()) };
            ensure!(
                region.FileOffset >= 0 && region.Length >= 0,
                "FSCTL_QUERY_FILE_REGIONS returned negative region ({}, {})",
                region.FileOffset,
                region.Length
            );
            if (region.Usage & VALID_USAGE) != 0 {
                let end = (region.FileOffset as u64)
                    .checked_add(region.Length as u64)
                    .context("FSCTL_QUERY_FILE_REGIONS range overflow")?;
                max_valid_end = max_valid_end.max(end);
            }
        }
        return Ok(max_valid_end.min(file_size));
    }
    bail!("FSCTL_QUERY_FILE_REGIONS failed to converge after buffer growth")
}

/// Lightweight read-only file location resolution (prefix checks + untrusted-ancestor reparse
/// rejection + `FILE_FLAG_OPEN_REPARSE_POINT` regular-file verification + mount-point cross-check)
/// without WMI or raw-disk refusal probes, suitable for status-pipe polling and source dedup.
pub fn resolve_file_location(path: &Path) -> anyhow::Result<ResolvedFileLocation> {
    let raw_str = path.to_str().context("file path is not valid UTF-8")?;
    reject_unsafe_file_prefix(raw_str)?;

    let abs = std::path::absolute(path).with_context(|| format!("resolving absolute path for {}", path.display()))?;
    let abs_str = abs.to_str().context("resolved file path is not valid UTF-8")?;
    let stored_path = normalize_file_path(abs_str)?;

    // Reject unprivileged intermediate junctions/symlinks before opening the leaf, while
    // preserving admin-created NTFS volume mount points and junctions.
    let verified_parent = verify_ancestors_no_untrusted_reparse(Path::new(&stored_path), false)
        .with_context(|| format!("verifying ancestor directories for {stored_path}"))?;
    let (_, expected_leaf) = stored_path
        .rsplit_once('\\')
        .filter(|(_, leaf)| !leaf.is_empty())
        .with_context(|| format!("file path {stored_path:?} has no leaf file name"))?;
    let open_path = verified_parent.join(expected_leaf);
    let open_path_str =
        open_path.to_str().with_context(|| format!("verified file path {} is not valid UTF-8", open_path.display()))?;

    // Open with `FILE_FLAG_OPEN_REPARSE_POINT` so leaf file symlinks and reparse points are never
    // followed, using `FILE_READ_ATTRIBUTES` so locked VM images (Hyper-V / WSL2 VHDX) succeed.
    let handle = open_existing_raw(
        open_path_str,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_ALL,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    )
    .map_err(|err| anyhow::Error::new(win32_io_error(err)).context(format!("opening file {stored_path}")))?;

    let final_guid_path = verify_regular_file_handle(&handle, &verified_parent, Some(expected_leaf), &stored_path)
        .with_context(|| format!("verifying regular file handle for {stored_path}"))?;

    let info = query_file_info(&handle)?;
    if (info.file_attributes & FILE_ATTRIBUTE_ENCRYPTED) != 0 {
        bail!("refusing EFS-encrypted file {stored_path:?} (FILE_ATTRIBUTE_ENCRYPTED)");
    }

    let (guid_from_handle, vol_rel_path) = parse_guid_final_path(&final_guid_path)?;

    // Cross-check hosting volume via `GetVolumePathNameW` + `GetVolumeNameForVolumeMountPointW`
    // against the normalized final DOS path (handles NTFS directory mount points & junctions).
    let hosting_vol_guid = match final_path_by_handle(&handle, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, &stored_path)
        .ok()
        .and_then(|dos| query_volume_path_name(&dos).ok())
        .and_then(|mp| volume_guid_for_mount_point(&mp).ok())
        .and_then(|guid| normalize_volume(&guid).ok())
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

    let canonical_dedup_key = format!("{}{}", hosting_vol_guid, vol_rel_path.to_ascii_lowercase());
    Ok(ResolvedFileLocation { hosting_vol_guid, vol_rel_path, canonical_dedup_key, stored_path })
}

pub fn resolve_file_hosting_volume(path: &Path) -> anyhow::Result<ResolvedFileSource> {
    let loc = resolve_file_location(path)?;
    let check = refusals::check_volume(&loc.hosting_vol_guid)
        .with_context(|| format!("hosting volume {} for file {:?} refused", loc.hosting_vol_guid, loc.stored_path))?;
    let canonical_dedup_key = format!("{}{}", check.volume_guid, loc.vol_rel_path.to_ascii_lowercase());

    Ok(ResolvedFileSource {
        hosting_vol_guid: check.volume_guid,
        vol_rel_path: loc.vol_rel_path,
        canonical_dedup_key,
        stored_path: loc.stored_path,
        is_dynamic: check.is_dynamic,
    })
}

pub fn open_shadow_file(shadow_dev: &str, vol_rel_path: &str) -> anyhow::Result<(OwnedHandle, ShadowFileInfo)> {
    let shadow_path = format!(r"{}\{}", shadow_dev.trim_end_matches('\\'), vol_rel_path.trim_start_matches('\\'));
    // `FILE_FLAG_OPEN_REPARSE_POINT` prevents a leaf symlink replacement from escaping the shadow
    // copy, and the `VOLUME_NAME_NT` check below closes intermediate-directory junction escapes.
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

    let final_nt = final_path_by_handle(&handle, FILE_NAME_NORMALIZED | VOLUME_NAME_NT, &shadow_path)
        .with_context(|| format!("verifying canonical NT path for shadow file {shadow_path:?}"))?;
    let expected_dev = strip_globalroot_prefix(shadow_dev).trim_end_matches('\\');
    let expected_nt = format!(r"{expected_dev}\{}", vol_rel_path.trim_start_matches('\\'));
    ensure!(
        final_nt.eq_ignore_ascii_case(&expected_nt) || final_nt.to_lowercase() == expected_nt.to_lowercase(),
        "refusing shadow file {shadow_path:?}: canonical NT path {final_nt:?} does not match expected {expected_nt:?}"
    );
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
            return Err(strata_blockio::Error::Cancelled);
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
                return Err(strata_blockio::Error::Cancelled);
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
