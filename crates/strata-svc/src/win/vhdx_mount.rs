// SPDX-License-Identifier: CC0-1.0

//! Windows native read-only VHDX attachment (`virtdisk.dll`), bounded volume discovery,
//! optional empty-directory mount-point binding, and fail-closed RAII teardown.
//!
//! `AttachVirtualDisk` deliberately omits `ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME` so
//! `vhdmp.sys` automatically detaches the virtual disk if this process exits or crashes.

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_disk::plan::parse_physical_drive_number;
use strata_disk::win::probe::{VolumeOnDisk, enumerate_volumes_on_disk};
use strata_disk::win::raw_io::sleep_cancellable;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, DeleteVolumeMountPointW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    GetFileInformationByHandle, OPEN_EXISTING, SetVolumeMountPointW,
};
use windows_sys::Win32::Storage::Vhd::{
    ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER, ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY, ATTACH_VIRTUAL_DISK_PARAMETERS,
    ATTACH_VIRTUAL_DISK_VERSION_1, AttachVirtualDisk, DETACH_VIRTUAL_DISK_FLAG_NONE, DetachVirtualDisk,
    GetVirtualDiskPhysicalPath, OPEN_VIRTUAL_DISK_FLAG_NONE, OPEN_VIRTUAL_DISK_PARAMETERS,
    OPEN_VIRTUAL_DISK_PARAMETERS_0_1, OPEN_VIRTUAL_DISK_VERSION_2, OpenVirtualDisk, VIRTUAL_DISK_ACCESS_NONE,
    VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
};
use windows_sys::core::GUID;

use crate::win::{FILE_SHARE_ALL, OwnedHandle, from_wide, last_os_error, to_wide, to_wide_os, win32_io_error};

const VOLUME_POLL_TIMEOUT: Duration = Duration::from_secs(5);
const VOLUME_POLL_INTERVAL: Duration = Duration::from_millis(150);
const DELETE_RETRY_ATTEMPTS: usize = 10;
const DELETE_RETRY_WAIT: Duration = Duration::from_millis(100);

// A trailing separator causes `CreateFileW` to follow a reparse point even when
// `FILE_FLAG_OPEN_REPARSE_POINT` is set; strip non-root trailing separators before probing.
fn dir_wide_no_trailing_sep(dir: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    while wide.len() > 1 && matches!(wide.last().copied(), Some(0x5C | 0x2F)) && wide[wide.len() - 2] != u16::from(b':')
    {
        wide.pop();
    }
    wide.push(0);
    wide
}

// `SetVolumeMountPointW` and `DeleteVolumeMountPointW` require a trailing backslash.
fn mount_dir_wide_with_trailing_sep(dir: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    for ch in &mut wide {
        if *ch == u16::from(b'/') {
            *ch = u16::from(b'\\');
        }
    }
    while wide.last() == Some(&u16::from(b'\\')) {
        wide.pop();
    }
    wide.push(u16::from(b'\\'));
    wide.push(0);
    wide
}

pub fn remove_file_with_retry(path: &Path) -> std::io::Result<()> {
    for attempt in 0..DELETE_RETRY_ATTEMPTS {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e)
                if attempt + 1 < DELETE_RETRY_ATTEMPTS
                    && (e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
                        || e.kind() == std::io::ErrorKind::PermissionDenied) =>
            {
                std::thread::sleep(DELETE_RETRY_WAIT);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn validate_mount_dir(dir: &Path) -> anyhow::Result<PathBuf> {
    let abs = std::path::absolute(dir).with_context(|| format!("resolving --mount-dir {}", dir.display()))?;
    ensure!(abs.parent().is_some(), "--mount-dir {} must be an empty subdirectory, not a drive root", abs.display());

    let wide = dir_wide_no_trailing_sep(&abs);
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_OPEN_REPARSE_POINT` prevents traversing
    // junctions or symlinks when checking directory attributes.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_ALL,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned handle.
    let handle = unsafe { OwnedHandle::from_raw(raw) }.ok_or_else(|| {
        anyhow::Error::new(last_os_error())
            .context(format!("--mount-dir {} must be an existing directory", abs.display()))
    })?;

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
        return Err(last_os_error()).with_context(|| format!("GetFileInformationByHandle({})", abs.display()));
    }
    drop(handle);

    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        bail!("refusing reparse point / junction / symlink as --mount-dir: {}", abs.display());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        bail!("--mount-dir {} is not a directory", abs.display());
    }

    let mut entries = std::fs::read_dir(&abs).with_context(|| format!("reading --mount-dir {}", abs.display()))?;
    if entries.next().transpose().with_context(|| format!("reading --mount-dir {}", abs.display()))?.is_some() {
        bail!("--mount-dir {} must be an empty directory", abs.display());
    }
    Ok(abs)
}

fn select_mount_volume(volumes: &[VolumeOnDisk]) -> Option<&VolumeOnDisk> {
    volumes
        .iter()
        .filter(|v| {
            v.filesystem.as_deref().is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS") || fs.eq_ignore_ascii_case("ReFS"))
        })
        .max_by_key(|v| v.extent_length)
        .or_else(|| volumes.iter().filter(|v| v.filesystem.is_some()).max_by_key(|v| v.extent_length))
        .or_else(|| volumes.first())
}

fn query_physical_path(handle: &OwnedHandle) -> anyhow::Result<String> {
    let mut buf = vec![0u16; 260];
    loop {
        let mut cb = (buf.len() * 2) as u32;
        // SAFETY: `handle` is an open attached virtual disk handle and `buf` is writable for `cb` bytes.
        let rc = unsafe { GetVirtualDiskPhysicalPath(handle.as_raw(), &mut cb, buf.as_mut_ptr()) };
        if rc == ERROR_SUCCESS {
            return Ok(from_wide(&buf));
        }
        if rc == ERROR_INSUFFICIENT_BUFFER && (cb as usize) > buf.len() * 2 && cb <= 65_536 {
            buf.resize((cb as usize).div_ceil(2), 0);
            continue;
        }
        return Err(win32_io_error(rc)).context("GetVirtualDiskPhysicalPath");
    }
}

fn poll_attached_volumes(
    disk_number: u32,
    expect_drive_letters: bool,
    expected_volumes: usize,
    cancel: &AtomicBool,
) -> anyhow::Result<Vec<VolumeOnDisk>> {
    let deadline = Instant::now() + VOLUME_POLL_TIMEOUT;
    let target_count = expected_volumes.max(1);
    let mut latest = Vec::new();
    loop {
        if cancel.load(Ordering::Acquire) {
            bail!("cancelled while waiting for virtual disk volumes on PhysicalDrive{disk_number}");
        }
        if let Ok(vols) = enumerate_volumes_on_disk(disk_number) {
            latest = vols;
            // Require all expected volumes to have recognized filesystems so fast FAT32 ESP/WinRE
            // partitions cannot satisfy polling before the NTFS OS partition finishes mounting.
            let fs_ready = latest.iter().filter(|v| v.filesystem.is_some()).count() >= target_count;
            let settled = if expect_drive_letters {
                fs_ready && latest.iter().any(|v| !v.mount_points.is_empty())
            } else {
                fs_ready
            };
            if settled {
                return Ok(latest);
            }
        }
        if Instant::now() >= deadline {
            return Ok(latest);
        }
        sleep_cancellable(VOLUME_POLL_INTERVAL, Some(cancel))?;
    }
}

pub struct AttachedVhdx {
    handle: Option<OwnedHandle>,
    attached: bool,
    vhdx_path: PathBuf,
    physical_path: String,
    disk_number: u32,
    volumes: Vec<VolumeOnDisk>,
    mount_dir: Option<PathBuf>,
    mount_dir_wide: Option<Vec<u16>>,
    mounted_volume_guid: Option<String>,
    keep_file: bool,
}

impl AttachedVhdx {
    pub fn attach(
        vhdx_path: PathBuf,
        mount_dir: Option<&Path>,
        keep_file: bool,
        expected_volumes: usize,
        cancel: &AtomicBool,
    ) -> anyhow::Result<Self> {
        if cancel.load(Ordering::Acquire) {
            bail!("cancelled before attaching VHDX {}", vhdx_path.display());
        }
        let abs_vhdx =
            std::path::absolute(&vhdx_path).with_context(|| format!("resolving VHDX path {}", vhdx_path.display()))?;
        let validated_mount = mount_dir.map(validate_mount_dir).transpose()?;

        let storage_type = VIRTUAL_STORAGE_TYPE {
            DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
            VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
        };
        let mut open_params =
            OPEN_VIRTUAL_DISK_PARAMETERS { Version: OPEN_VIRTUAL_DISK_VERSION_2, ..Default::default() };
        open_params.Anonymous.Version2 =
            OPEN_VIRTUAL_DISK_PARAMETERS_0_1 { GetInfoOnly: 0, ReadOnly: 1, ResiliencyGuid: GUID::from_u128(0) };

        let vhdx_wide = to_wide_os(abs_vhdx.as_os_str());
        let mut raw_handle: HANDLE = null_mut();
        // SAFETY: `storage_type`, `vhdx_wide`, and `open_params` are initialized and valid for the call;
        // `VIRTUAL_DISK_ACCESS_NONE` is required by Win32 when using `OPEN_VIRTUAL_DISK_VERSION_2`.
        let rc = unsafe {
            OpenVirtualDisk(
                &storage_type,
                vhdx_wide.as_ptr(),
                VIRTUAL_DISK_ACCESS_NONE,
                OPEN_VIRTUAL_DISK_FLAG_NONE,
                &open_params,
                &mut raw_handle,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(win32_io_error(rc)).with_context(|| format!("OpenVirtualDisk({})", abs_vhdx.display()));
        }
        // SAFETY: `OpenVirtualDisk` succeeded and returned a newly owned virtual disk handle.
        let handle = unsafe { OwnedHandle::from_raw(raw_handle) }
            .context("OpenVirtualDisk succeeded but returned a null handle")?;

        let mut attach_flags = ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY;
        if validated_mount.is_some() {
            attach_flags |= ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER;
        }
        // Never set `ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME`: handle-scoped lifetime ensures
        // `vhdmp.sys` automatically detaches the virtual disk on unexpected process termination.
        let attach_params =
            ATTACH_VIRTUAL_DISK_PARAMETERS { Version: ATTACH_VIRTUAL_DISK_VERSION_1, ..Default::default() };
        // SAFETY: `handle` is an open VHDX handle and `attach_params` is initialized for Version 1.
        let rc = unsafe { AttachVirtualDisk(handle.as_raw(), null_mut(), attach_flags, 0, &attach_params, null()) };
        if rc != ERROR_SUCCESS {
            return Err(win32_io_error(rc)).with_context(|| format!("AttachVirtualDisk({})", abs_vhdx.display()));
        }

        // Keep `keep_file = true` during setup so an error before `attach()` returns only detaches
        // without double-deleting a temp file owned by the caller's pre-attach cleanup guard.
        let mut guard = Self {
            handle: Some(handle),
            attached: true,
            vhdx_path: abs_vhdx,
            physical_path: String::new(),
            disk_number: 0,
            volumes: Vec::new(),
            mount_dir: None,
            mount_dir_wide: None,
            mounted_volume_guid: None,
            keep_file: true,
        };

        let physical_path = query_physical_path(guard.handle.as_ref().expect("handle open"))?;
        let disk_number = parse_physical_drive_number(&physical_path)
            .ok_or_else(|| anyhow::anyhow!("GetVirtualDiskPhysicalPath returned unexpected path {physical_path:?}"))?;
        guard.physical_path = physical_path;
        guard.disk_number = disk_number;

        let volumes = poll_attached_volumes(disk_number, validated_mount.is_none(), expected_volumes, cancel)?;
        guard.volumes = volumes;

        if let Some(dir) = validated_mount {
            let dir = validate_mount_dir(&dir)?;
            let selected = select_mount_volume(&guard.volumes).ok_or_else(|| {
                anyhow::anyhow!(
                    "no volume appeared on {} (PhysicalDrive{disk_number}) to bind at {}",
                    guard.physical_path,
                    dir.display()
                )
            })?;
            let vol_guid = selected.volume_guid.clone();
            let dir_wide = mount_dir_wide_with_trailing_sep(&dir);
            let vol_wide = to_wide(&vol_guid);
            // SAFETY: Both `dir_wide` and `vol_wide` are NUL-terminated UTF-16 paths with trailing backslashes.
            if unsafe { SetVolumeMountPointW(dir_wide.as_ptr(), vol_wide.as_ptr()) } == 0 {
                return Err(last_os_error())
                    .with_context(|| format!("SetVolumeMountPointW({}, {vol_guid})", dir.display()));
            }
            guard.mount_dir = Some(dir);
            guard.mount_dir_wide = Some(dir_wide);
            guard.mounted_volume_guid = Some(vol_guid);
        }

        guard.keep_file = keep_file;
        Ok(guard)
    }

    pub fn vhdx_path(&self) -> &Path {
        &self.vhdx_path
    }

    pub fn physical_path(&self) -> &str {
        &self.physical_path
    }

    pub fn disk_number(&self) -> u32 {
        self.disk_number
    }

    pub fn volumes(&self) -> &[VolumeOnDisk] {
        &self.volumes
    }

    pub fn mount_dir(&self) -> Option<&Path> {
        self.mount_dir.as_deref()
    }

    pub fn mounted_volume_guid(&self) -> Option<&str> {
        self.mounted_volume_guid.as_deref()
    }

    fn teardown(&mut self) -> anyhow::Result<()> {
        let mut first_err: Option<anyhow::Error> = None;

        if let Some(mount_wide) = self.mount_dir_wide.take() {
            // SAFETY: `mount_wide` is a valid NUL-terminated UTF-16 mount point we bound in `attach`.
            if unsafe { DeleteVolumeMountPointW(mount_wide.as_ptr()) } == 0 {
                let dir_disp = self.mount_dir.as_deref().map(|p| p.display().to_string()).unwrap_or_default();
                let err = anyhow::Error::new(last_os_error()).context(format!("DeleteVolumeMountPointW({dir_disp})"));
                log::warn!("{err:#}");
                first_err.get_or_insert(err);
            }
        }

        if self.attached {
            self.attached = false;
            if let Some(handle) = self.handle.as_ref() {
                // SAFETY: `handle` is an open attached virtual disk handle.
                let rc = unsafe { DetachVirtualDisk(handle.as_raw(), DETACH_VIRTUAL_DISK_FLAG_NONE, 0) };
                if rc != ERROR_SUCCESS {
                    let err = anyhow::Error::new(win32_io_error(rc))
                        .context(format!("DetachVirtualDisk({})", self.vhdx_path.display()));
                    log::warn!("{err:#}");
                    first_err.get_or_insert(err);
                }
            }
        }

        // Close the virtual disk handle BEFORE attempting to delete a temporary `.vhdx` file.
        drop(self.handle.take());

        if !self.keep_file {
            // Mark kept so a subsequent `Drop` after explicit `detach()` will not retry deletion.
            self.keep_file = true;
            if let Err(e) = remove_file_with_retry(&self.vhdx_path) {
                let err =
                    anyhow::Error::new(e).context(format!("removing temporary VHDX {}", self.vhdx_path.display()));
                log::warn!("{err:#}");
                first_err.get_or_insert(err);
            }
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn detach(mut self) -> anyhow::Result<()> {
        self.teardown()
    }
}

impl Drop for AttachedVhdx {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}
