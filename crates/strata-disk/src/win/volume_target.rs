// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe raw Windows volume restore target (`WinVolumeRestoreTarget`) with lock/dismount,
//! fail-closed `strata-drv` CBT suppression/baseline reset, Model 1B store invalidation, and
//! post-remount `FSCTL_EXTEND_VOLUME` filesystem extension using only `kernel32.dll` and
//! `advapi32.dll` APIs (zero COM/WMI/GUI dependencies).

use std::collections::BTreeSet;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
use strata_blockio::restore::RestoreTarget;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_READY, ERROR_NOT_SUPPORTED, ERROR_UNRECOGNIZED_VOLUME,
    GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_EXTEND_VOLUME, FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_UNLOCK_VOLUME,
    NTFS_VOLUME_DATA_BUFFER,
};

use crate::plan::{normalize_win_volume_device, plan_non_ntfs_extend_sectors, plan_ntfs_extend_sectors};
use crate::win::cbt::{RestoreSuppressionGuard, invalidate_cbt_stores_for_restore};
use crate::win::probe::{
    boot_drive_letters, drive_letter_from_path, query_sector_sizes, query_volume_extents_by_handle,
    resolve_drive_volume_guid,
};
use crate::win::raw_io::{
    AlignedRawIo, FILE_SHARE_ALL, OwnedHandle, RzatTrimGeometry, backend_io_err, device_io_control, flush_file_buffers,
    ioctl_no_data, lock_and_dismount_handle, open_device, query_disk_length, query_rzat_trim_geometry, win32_io_error,
    zero_range_or_rzat_trim,
};

fn drive_letter_of_device(dev: &str) -> Option<char> {
    let rest = dev.strip_prefix(r"\\.\")?;
    if rest.len() == 2 { drive_letter_from_path(rest) } else { None }
}

fn resolve_volume_guid_for_device(device_path: &str) -> Option<String> {
    if let Some(dev) = normalize_win_volume_device(device_path)
        && dev.starts_with(r"\\?\Volume{")
    {
        return Some(format!(r"{dev}\"));
    }
    resolve_drive_volume_guid(drive_letter_of_device(device_path)?)
}

fn check_not_boot_volume(device_path: &str) -> anyhow::Result<Option<String>> {
    let target_guid = resolve_volume_guid_for_device(device_path);
    let target_letter = drive_letter_of_device(device_path);

    for (letter, reason) in boot_drive_letters() {
        if target_letter == Some(letter) {
            bail!("refusing {device_path}: target is the {reason}");
        }
        if let (Some(tgt), Some(prot_guid)) = (&target_guid, resolve_drive_volume_guid(letter))
            && tgt.eq_ignore_ascii_case(&prot_guid)
        {
            bail!("refusing {device_path}: target is the {reason}");
        }
    }
    Ok(target_guid)
}

// Enable volume RZAT TRIM only on single-extent basic volumes, translating physical granularity
// alignment by the extent's `StartingOffset` so volume-relative TRIMs land on physical boundaries.
fn query_volume_rzat_trim(
    handle: &OwnedHandle,
    device_path: &str,
    logical_sector_size: u32,
) -> Option<RzatTrimGeometry> {
    let disk_geom = query_rzat_trim_geometry(handle, logical_sector_size)?;
    let extents = query_volume_extents_by_handle(handle, device_path).ok()?;
    if extents.len() != 1 {
        return None;
    }
    let part_start = extents[0].starting_offset;
    if !part_start.is_multiple_of(u64::from(logical_sector_size)) {
        return None;
    }
    disk_geom.for_partition_offset(part_start)
}

fn issue_extend_volume(handle: &OwnedHandle, new_sectors: i64) -> Result<(), u32> {
    // SAFETY: `handle` is an open writable mounted volume handle and `new_sectors` is an
    // initialized 8-byte `LONGLONG` matching `FSCTL_EXTEND_VOLUME`'s input contract.
    unsafe {
        device_io_control(
            handle,
            None,
            FSCTL_EXTEND_VOLUME,
            (&raw const new_sectors).cast(),
            size_of::<i64>() as u32,
            null_mut(),
            0,
        )
    }
    .map(|_| ())
    .map_err(|(err, _)| err)
}

fn extend_volume_filesystem(
    device_path: &str,
    volume_size: u64,
    logical_sector_size: u32,
    cbt_note: &str,
) -> anyhow::Result<()> {
    let handle = open_device(device_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_ALL, 0).with_context(|| {
        format!(
            "volume image on {device_path} was restored{cbt_note}, \
             but reopening the mounted volume to extend the filesystem failed"
        )
    })?;

    let mut ntfs = NTFS_VOLUME_DATA_BUFFER::default();
    // SAFETY: `handle` is an open mounted volume handle and `ntfs` is a writable
    // `NTFS_VOLUME_DATA_BUFFER` matching `FSCTL_GET_NTFS_VOLUME_DATA`.
    let ntfs_res = unsafe {
        device_io_control(
            &handle,
            None,
            FSCTL_GET_NTFS_VOLUME_DATA,
            null(),
            0,
            (&raw mut ntfs).cast(),
            size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
        )
    };

    match ntfs_res {
        Ok(returned) if (returned as usize) >= size_of::<NTFS_VOLUME_DATA_BUFFER>() => {
            let current_clusters = u64::try_from(ntfs.TotalClusters).map_err(|_| {
                anyhow::anyhow!(
                    "volume image on {device_path} was restored{cbt_note}, \
                     but FSCTL_GET_NTFS_VOLUME_DATA reported negative TotalClusters ({})",
                    ntfs.TotalClusters
                )
            })?;
            let Some(new_sectors) =
                plan_ntfs_extend_sectors(volume_size, ntfs.BytesPerSector, ntfs.BytesPerCluster, current_clusters)
                    .with_context(|| {
                        format!(
                            "volume image on {device_path} was restored{cbt_note}, \
                             but planning NTFS extension failed"
                        )
                    })?
            else {
                log::info!(
                    "NTFS volume on {device_path} has less than one full cluster of unallocated headroom; skipping FSCTL_EXTEND_VOLUME"
                );
                return Ok(());
            };
            issue_extend_volume(&handle, new_sectors).map_err(win32_io_error).with_context(|| {
                format!(
                    "volume image on {device_path} was restored{cbt_note}, \
                     but FSCTL_EXTEND_VOLUME to {new_sectors} sectors failed; inspect or extend the filesystem manually"
                )
            })?;
            log::info!("extended NTFS filesystem on {device_path} to {new_sectors} sectors ({volume_size} bytes)");
            Ok(())
        }
        Ok(returned) => {
            bail!(
                "volume image on {device_path} was restored{cbt_note}, \
                 but FSCTL_GET_NTFS_VOLUME_DATA returned truncated buffer ({returned} bytes)"
            );
        }
        Err((
            ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER | ERROR_UNRECOGNIZED_VOLUME,
            _,
        )) => {
            let Some(new_sectors) =
                plan_non_ntfs_extend_sectors(volume_size, logical_sector_size).with_context(|| {
                    format!(
                        "volume image on {device_path} was restored{cbt_note}, \
                     but planning filesystem extension failed"
                    )
                })?
            else {
                return Ok(());
            };
            match issue_extend_volume(&handle, new_sectors) {
                Ok(()) => {
                    log::info!("extended filesystem on {device_path} to {new_sectors} sectors ({volume_size} bytes)");
                    Ok(())
                }
                Err(
                    err @ (ERROR_INVALID_FUNCTION
                    | ERROR_NOT_SUPPORTED
                    | ERROR_INVALID_PARAMETER
                    | ERROR_UNRECOGNIZED_VOLUME),
                ) => {
                    log::warn!(
                        "FSCTL_EXTEND_VOLUME on non-NTFS volume {device_path} returned win32 error {err}; \
                         volume image was restored{cbt_note} without extending the filesystem"
                    );
                    Ok(())
                }
                Err(err) => Err(win32_io_error(err)).with_context(|| {
                    format!(
                        "volume image on {device_path} was restored{cbt_note}, \
                         but FSCTL_EXTEND_VOLUME to {new_sectors} sectors failed; inspect or extend the filesystem manually"
                    )
                }),
            }
        }
        Err((err, _)) => Err(win32_io_error(err)).with_context(|| {
            format!(
                "volume image on {device_path} was restored{cbt_note}, \
                 but FSCTL_GET_NTFS_VOLUME_DATA failed; inspect or extend the filesystem manually"
            )
        }),
    }
}

pub struct WinVolumeRestoreTarget {
    io: Option<AlignedRawIo>,
    device_path: String,
    volume_size: u64,
    logical_sector_size: u32,
    cancel: Arc<AtomicBool>,
    volume_guid: Option<String>,
    suppression: Option<RestoreSuppressionGuard>,
    locked: bool,
    delta: bool,
    restored_size: Option<u64>,
    rzat_trim: Option<RzatTrimGeometry>,
    backing_disks: Vec<u32>,
}

impl WinVolumeRestoreTarget {
    pub fn open_with_device(device_path: String, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let volume_guid = check_not_boot_volume(&device_path)?;

        // `FILE_FLAG_NO_BUFFERING` without `FILE_FLAG_WRITE_THROUGH` avoids per-write FUA flushes;
        // `finish`, `finish_verified`, and `Drop` call `FlushFileBuffers` once all extents are written.
        let handle = open_device(
            &device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_FLAG_NO_BUFFERING,
        )?;
        let volume_size = query_disk_length(&handle, None, &device_path)?;
        let (logical_sector, _) = query_sector_sizes(&handle);
        let rzat_trim = query_volume_rzat_trim(&handle, &device_path, logical_sector);
        let backing_disks = query_volume_extents_by_handle(&handle, &device_path)
            .map(|extents| extents.into_iter().map(|e| e.disk_number).collect::<BTreeSet<_>>().into_iter().collect())
            .unwrap_or_default();
        let io = AlignedRawIo::new(handle, device_path.clone(), volume_size, logical_sector, Arc::clone(&cancel))?;

        Ok(Self {
            io: Some(io),
            device_path,
            volume_size,
            logical_sector_size: logical_sector,
            cancel,
            volume_guid,
            suppression: None,
            locked: false,
            delta: true,
            restored_size: None,
            rzat_trim,
            backing_disks,
        })
    }

    fn check_cancel(&self) -> anyhow::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled.into());
        }
        Ok(())
    }

    fn io_mut(&mut self) -> anyhow::Result<&mut AlignedRawIo> {
        self.io.as_mut().with_context(|| format!("volume restore target {} already finalized", self.device_path))
    }

    fn flush_volume(&self) -> anyhow::Result<()> {
        let Some(io) = &self.io else {
            return Ok(());
        };
        match io.flush() {
            Ok(()) => Ok(()),
            // `fastfat.sys` rejects `IRP_MJ_FLUSH_BUFFERS` with `ERROR_NOT_READY` on a dismounted
            // FAT volume handle after `FSCTL_DISMOUNT_VOLUME`; flush each backing `PhysicalDriveN`
            // directly so `SYNCHRONIZE_CACHE` still reaches disk.
            Err(err)
                if !self.backing_disks.is_empty()
                    && err
                        .chain()
                        .find_map(|c| c.downcast_ref::<std::io::Error>())
                        .and_then(std::io::Error::raw_os_error)
                        == Some(ERROR_NOT_READY as i32) =>
            {
                for &disk_number in &self.backing_disks {
                    let disk_path = format!(r"\\.\PhysicalDrive{disk_number}");
                    let disk_handle = open_device(&disk_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_ALL, 0)
                        .with_context(|| {
                            format!("opening {disk_path} to flush dismounted volume {}", self.device_path)
                        })?;
                    flush_file_buffers(&disk_handle, &disk_path)?;
                }
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn unlock(&mut self) {
        if self.locked {
            if let Some(io) = &self.io {
                let _ = ioctl_no_data(io.handle(), FSCTL_UNLOCK_VOLUME, None);
            }
            self.locked = false;
        }
    }

    fn prepare_inner(&mut self, size_bytes: u64, delta: bool) -> anyhow::Result<()> {
        self.check_cancel()?;
        ensure!(
            self.volume_size >= size_bytes,
            "target volume {} ({} bytes) is smaller than snapshot ({size_bytes} bytes)",
            self.device_path,
            self.volume_size
        );
        self.delta = delta;
        self.restored_size = Some(size_bytes);
        if self.locked {
            return Ok(());
        }
        let io = self
            .io
            .as_ref()
            .with_context(|| format!("volume restore target {} already finalized", self.device_path))?;

        match ioctl_no_data(io.handle(), FSCTL_ALLOW_EXTENDED_DASD_IO, None) {
            Ok(()) => {}
            Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER) => {}
            Err(err) => {
                return Err(win32_io_error(err))
                    .with_context(|| format!("FSCTL_ALLOW_EXTENDED_DASD_IO({})", self.device_path));
            }
        }

        lock_and_dismount_handle(io.handle(), &self.device_path, &self.cancel)?;
        self.locked = true;

        // Acquire CBT suppression strictly after lock/dismount so no concurrent filesystem writes
        // can land while tracking is suppressed, and fail closed if suppression or Model 1B store
        // invalidation fails.
        if let Some(guid) = &self.volume_guid {
            let guard = RestoreSuppressionGuard::acquire(guid)
                .with_context(|| format!("suppressing strata-drv CBT tracking for {} ({guid})", self.device_path))?;
            if guard.is_some() {
                log::info!("suppressed strata-drv CBT tracking during restore to {}", self.device_path);
            }
            self.suppression = guard;
        }
        invalidate_cbt_stores_for_restore(None, &self.cancel)
            .with_context(|| format!("invalidating Model 1B CBT store before restoring {}", self.device_path))?;
        Ok(())
    }

    fn finish_inner(&mut self, size_bytes: u64) -> anyhow::Result<()> {
        self.check_cancel()?;
        self.restored_size = Some(size_bytes);
        if self.io.is_none() {
            bail!("volume restore target {} already finalized", self.device_path);
        }
        self.flush_volume()
    }

    fn finish_verified_inner(&mut self) -> anyhow::Result<()> {
        self.check_cancel()?;
        if self.io.is_none() {
            return Ok(());
        }

        // Flush and reset CBT baseline while the volume is still locked and dismounted so
        // `strata-drv` is already tracking before unlock, remount, and `FSCTL_EXTEND_VOLUME`
        // write `$Boot`, `$Bitmap`, and the new backup boot sector.
        if let Err(e) = self.flush_volume() {
            // Drop any suppression guard without resetting so `EvtFileCleanup` marks `RESYNC_REQUIRED`.
            drop(self.suppression.take());
            return Err(e);
        }

        let cbt_note = match self.suppression.take() {
            None => "",
            Some(guard) => match guard.finish_reset_baseline() {
                Ok(()) => " and CBT baseline reset",
                Err(e) => {
                    log::warn!(
                        "strata-drv baseline reset after restore to {} failed ({e:#}); next backup will resync",
                        self.device_path
                    );
                    " (CBT baseline reset failed; next backup will resync)"
                }
            },
        };

        // Unlock and drop the dismounted raw handle so Windows remounts the restored filesystem;
        // `Drop` is now a clean no-op even if `FSCTL_EXTEND_VOLUME` fails below.
        self.unlock();
        self.io = None;

        if self.restored_size.is_some_and(|rs| rs < self.volume_size) {
            self.check_cancel()?;
            extend_volume_filesystem(&self.device_path, self.volume_size, self.logical_sector_size, cbt_note)?;
        }
        Ok(())
    }
}

impl RestoreTarget for WinVolumeRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        self.prepare_inner(size_bytes, delta).map_err(backend_io_err)
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.io_mut().and_then(|io| io.read_padded(offset, buf)).map_err(backend_io_err)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.io_mut().and_then(|io| io.write_bytes(offset, data)).map_err(backend_io_err)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        let delta = self.delta;
        let Some(io) = self.io.as_mut() else {
            return Err(backend_io_err(anyhow::anyhow!(
                "volume restore target {} already finalized",
                self.device_path
            )));
        };
        zero_range_or_rzat_trim(io, &mut self.rzat_trim, offset, len, delta).map_err(backend_io_err)
    }

    fn finish(&mut self, size_bytes: u64) -> strata_blockio::Result<()> {
        self.finish_inner(size_bytes).map_err(backend_io_err)
    }

    fn finish_verified(&mut self) -> strata_blockio::Result<()> {
        self.finish_verified_inner().map_err(backend_io_err)
    }
}

impl Drop for WinVolumeRestoreTarget {
    fn drop(&mut self) {
        if self.locked {
            let _ = self.flush_volume();
        }
        // Release any unfinished suppression guard strictly before `FSCTL_UNLOCK_VOLUME` so
        // `EvtFileCleanup` marks `RESYNC_REQUIRED` before Windows remounts the volume.
        drop(self.suppression.take());
        self.unlock();
    }
}
