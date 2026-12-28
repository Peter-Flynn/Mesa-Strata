// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe raw Windows volume restore target (`WinVolumeRestoreTarget`) using only `kernel32.dll`
//! and `advapi32.dll` APIs (zero COM/WMI/GUI/driver dependencies).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, bail, ensure};
use strata_blockio::restore::RestoreTarget;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::Win32::System::Ioctl::{FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_UNLOCK_VOLUME};

use crate::plan::normalize_win_volume_device;
use crate::win::probe::{
    boot_drive_letters, drive_letter_from_path, query_sector_sizes, query_volume_extents_by_handle,
    resolve_drive_volume_guid,
};
use crate::win::raw_io::{
    AlignedRawIo, OwnedHandle, RzatTrimGeometry, backend_io_err, ioctl_no_data, lock_and_dismount_handle, open_device,
    query_disk_length, query_rzat_trim_geometry, win32_io_error, zero_range_or_rzat_trim,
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

fn check_not_boot_volume(device_path: &str) -> anyhow::Result<()> {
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
    Ok(())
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

pub struct WinVolumeRestoreTarget {
    io: AlignedRawIo,
    locked: bool,
    delta: bool,
    rzat_trim: Option<RzatTrimGeometry>,
}

impl WinVolumeRestoreTarget {
    pub fn open(volume: &str, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let device_path = normalize_win_volume_device(volume)
            .ok_or_else(|| anyhow::anyhow!("invalid Windows volume target {volume:?}"))?;
        Self::open_with_device(device_path, cancel)
    }

    pub fn open_with_device(device_path: String, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        check_not_boot_volume(&device_path)?;

        // `FILE_FLAG_NO_BUFFERING` without `FILE_FLAG_WRITE_THROUGH` avoids per-write FUA flushes;
        // `finish` / `flush` and `Drop` call `FlushFileBuffers` once all extents are written.
        let handle = open_device(
            &device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_FLAG_NO_BUFFERING,
        )?;
        let volume_size = query_disk_length(&handle, None, &device_path)?;
        let (logical_sector, _) = query_sector_sizes(&handle);
        let rzat_trim = query_volume_rzat_trim(&handle, &device_path, logical_sector);
        let io = AlignedRawIo::new(handle, device_path, volume_size, logical_sector, cancel)?;

        Ok(Self { io, locked: false, delta: true, rzat_trim })
    }

    pub fn device_path(&self) -> &str {
        self.io.device_path()
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn set_cancel(&mut self, cancel: Arc<AtomicBool>) {
        self.io.set_cancel(cancel);
    }

    pub fn flush(&self) -> anyhow::Result<()> {
        self.io.flush()
    }

    /// Releases the volume lock without flushing, allowing higher-level wrappers (such as
    /// `strata-svc`'s CBT suppression guard) to enforce `flush() -> drop(suppression) -> unlock()`.
    pub fn unlock(&mut self) {
        if self.locked {
            let _ = ioctl_no_data(self.io.handle(), FSCTL_UNLOCK_VOLUME, None);
            self.locked = false;
        }
    }

    fn prepare_inner(&mut self, size_bytes: u64, delta: bool) -> anyhow::Result<()> {
        self.io.check_cancel()?;
        ensure!(
            self.io.size_bytes() >= size_bytes,
            "target volume {} ({} bytes) is smaller than snapshot ({size_bytes} bytes)",
            self.io.device_path(),
            self.io.size_bytes()
        );
        self.delta = delta;
        if self.locked {
            return Ok(());
        }

        match ioctl_no_data(self.io.handle(), FSCTL_ALLOW_EXTENDED_DASD_IO, None) {
            Ok(()) => {}
            Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER) => {}
            Err(err) => {
                return Err(win32_io_error(err))
                    .with_context(|| format!("FSCTL_ALLOW_EXTENDED_DASD_IO({})", self.io.device_path()));
            }
        }

        lock_and_dismount_handle(self.io.handle(), self.io.device_path(), self.io.cancel())?;
        self.locked = true;
        Ok(())
    }

    fn finish_inner(&mut self) -> anyhow::Result<()> {
        self.io.check_cancel()?;
        self.io.flush()
    }
}

impl RestoreTarget for WinVolumeRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        self.prepare_inner(size_bytes, delta).map_err(backend_io_err)
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.io.read_padded(offset, buf).map_err(backend_io_err)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.io.write_bytes(offset, data).map_err(backend_io_err)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        zero_range_or_rzat_trim(&mut self.io, &mut self.rzat_trim, offset, len, self.delta).map_err(backend_io_err)
    }

    fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
        self.finish_inner().map_err(backend_io_err)
    }
}

impl Drop for WinVolumeRestoreTarget {
    fn drop(&mut self) {
        if self.locked {
            let _ = self.flush();
            self.unlock();
        }
    }
}
