// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe raw physical disk restore target (`WinRawDiskBackend`) with boot-medium and
//! read-only attribute refusal, volume lock/dismount, GPT/MBR wipe & rewrite, and RZAT-verified
//! chunked `DeviceDsmAction_Trim` on aligned interior spans in Full mode with deterministic
//! zero-write fallback for unaligned edges and failures.

use std::collections::BTreeSet;
use std::mem::size_of;
use std::ptr::null;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, bail, ensure};
use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::Win32::System::Ioctl::{
    DISK_ATTRIBUTE_READ_ONLY, FSCTL_UNLOCK_VOLUME, GET_DISK_ATTRIBUTES, IOCTL_DISK_DELETE_DRIVE_LAYOUT,
    IOCTL_DISK_GET_DISK_ATTRIBUTES, IOCTL_DISK_UPDATE_PROPERTIES,
};

use crate::gpt::read_partition_layout;
use crate::layout::{DiskLayout, PartitionRecord};
use crate::plan::{PartitionSliceTarget, RawDiskBackend, RawDiskSliceIo, gpt_wipe_ranges, write_layout_tables};
use crate::win::post_restore::{detect_post_restore_mode, run_post_restore};
use crate::win::probe::{detect_boot_disk_numbers, enumerate_volumes_on_disk, query_sector_sizes};
use crate::win::raw_io::{
    AlignedRawIo, OwnedHandle, RzatTrimGeometry, backend_io_err, device_io_control, ioctl_no_data,
    lock_and_dismount_handle, open_device, query_disk_length, query_rzat_trim_geometry, win32_io_error,
    zero_range_or_rzat_trim,
};

pub(crate) fn query_disk_attributes(handle: &OwnedHandle) -> Result<Option<u64>, u32> {
    let mut attrs = GET_DISK_ATTRIBUTES { Version: 0, Reserved1: 0, Attributes: 0 };
    // SAFETY: `handle` is an open disk handle and `attrs` is writable storage for `GET_DISK_ATTRIBUTES`.
    match unsafe {
        device_io_control(
            handle,
            None,
            IOCTL_DISK_GET_DISK_ATTRIBUTES,
            null(),
            0,
            (&raw mut attrs).cast(),
            size_of::<GET_DISK_ATTRIBUTES>() as u32,
        )
    } {
        Ok(returned) if (returned as usize) >= size_of::<GET_DISK_ATTRIBUTES>() => Ok(Some(attrs.Attributes)),
        Ok(_) => Ok(None),
        Err((ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED, _)) => Ok(None),
        Err((err, _)) => Err(err),
    }
}

pub(crate) fn update_disk_properties(handle: &OwnedHandle, device_path: &str) -> anyhow::Result<()> {
    match ioctl_no_data(handle, IOCTL_DISK_UPDATE_PROPERTIES, None) {
        Ok(()) => Ok(()),
        Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => {
            log::warn!("IOCTL_DISK_UPDATE_PROPERTIES({device_path}) unsupported");
            Ok(())
        }
        Err(err) => Err(win32_io_error(err)).with_context(|| format!("IOCTL_DISK_UPDATE_PROPERTIES({device_path})")),
    }
}

pub struct WinRawDiskBackend {
    disk_number: u32,
    io: AlignedRawIo,
    locked_volumes: Vec<OwnedHandle>,
    rzat_trim: Option<RzatTrimGeometry>,
}

impl WinRawDiskBackend {
    pub fn open(disk_number: u32, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let boot_disks = detect_boot_disk_numbers();
        ensure!(
            !boot_disks.contains(&disk_number),
            "refusing PhysicalDrive{disk_number}: disk is a live Windows OS or WinRE boot medium"
        );

        // Open the physical disk and verify `DISK_ATTRIBUTE_READ_ONLY` + geometry BEFORE
        // enumerating or dismounting volumes so read-only disks fail cleanly instead of hitting
        // raw `ERROR_WRITE_PROTECT` or dismounting live volumes prematurely.
        let device_path = format!(r"\\.\PhysicalDrive{disk_number}");
        let handle = open_device(
            &device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_FLAG_NO_BUFFERING,
        )?;
        match query_disk_attributes(&handle) {
            Ok(Some(attrs)) if (attrs & DISK_ATTRIBUTE_READ_ONLY) != 0 => {
                bail!(
                    "refusing {device_path}: disk has DISK_ATTRIBUTE_READ_ONLY set \
                     (clear read-only via `diskpart`: `select disk {disk_number}` -> \
                     `attributes disk clear readonly`, or disable hardware write-protect)"
                );
            }
            Ok(_) => {}
            Err(err) => {
                log::debug!("IOCTL_DISK_GET_DISK_ATTRIBUTES({device_path}) returned win32 error {err}; continuing");
            }
        }

        let disk_size_bytes = query_disk_length(&handle, None, &device_path)?;
        let (logical_sector_size, _) = query_sector_sizes(&handle);
        let rzat_trim = query_rzat_trim_geometry(&handle, logical_sector_size);
        let io = AlignedRawIo::new(handle, device_path, disk_size_bytes, logical_sector_size, cancel)?;

        io.check_cancel()?;
        let volumes = enumerate_volumes_on_disk(disk_number)
            .with_context(|| format!("enumerating volumes on PhysicalDrive{disk_number}"))?;
        let mut seen_devs = BTreeSet::new();
        let mut locked_volumes = Vec::new();
        for vol in volumes {
            if seen_devs.insert(vol.volume_device.to_ascii_lowercase()) {
                let h = open_device(
                    &vol.volume_device,
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    0,
                )?;
                lock_and_dismount_handle(&h, &vol.volume_device, io.cancel())?;
                locked_volumes.push(h);
            }
        }

        Ok(Self { disk_number, io, locked_volumes, rzat_trim })
    }
}

impl RawDiskSliceIo for WinRawDiskBackend {
    fn is_cancelled(&self) -> bool {
        self.io.is_cancelled()
    }

    fn read_disk_slice(&mut self, disk_offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.io.read_exact(disk_offset, buf).map_err(backend_io_err)
    }

    fn write_disk_slice(&mut self, disk_offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.io.write_bytes(disk_offset, data).map_err(backend_io_err)
    }

    fn zero_disk_slice(&mut self, disk_offset: u64, len: u64, delta: bool) -> strata_blockio::Result<()> {
        zero_range_or_rzat_trim(&mut self.io, &mut self.rzat_trim, disk_offset, len, delta).map_err(backend_io_err)
    }
}

impl RawDiskBackend for WinRawDiskBackend {
    type PartitionTarget<'a> = PartitionSliceTarget<'a, Self>;

    fn disk_size_bytes(&self) -> u64 {
        self.io.size_bytes()
    }

    fn logical_sector_size(&self) -> u32 {
        self.io.logical_sector_size()
    }

    fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
        let sector_size = self.io.logical_sector_size();
        let disk_size = self.io.size_bytes();
        read_partition_layout(sector_size, disk_size, |off, buf| self.io.read_exact(off, buf))
    }

    fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
        self.io.check_cancel()?;
        if let Err(err) = ioctl_no_data(self.io.handle(), IOCTL_DISK_DELETE_DRIVE_LAYOUT, None) {
            log::debug!(
                "IOCTL_DISK_DELETE_DRIVE_LAYOUT({}) returned win32 error {err}; zeroing raw LBAs",
                self.io.device_path()
            );
        }

        for (off, len) in gpt_wipe_ranges(self.io.logical_sector_size(), self.io.size_bytes()) {
            self.io.zero_bytes(off, len).context("zeroing partition table region")?;
        }

        self.io.flush()?;
        // Drop old locked volume handles strictly before `IOCTL_DISK_UPDATE_PROPERTIES` so
        // `partmgr` can tear down stale partition device objects during the rescan.
        self.locked_volumes.clear();
        let _ = ioctl_no_data(self.io.handle(), IOCTL_DISK_UPDATE_PROPERTIES, None);
        Ok(())
    }

    fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
        let size = self.io.size_bytes();
        PartitionSliceTarget::open(self, size, part)
    }

    fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
        self.io.check_cancel()?;
        let disk_size = self.io.size_bytes();
        write_layout_tables(layout, disk_size, |off, data| self.io.write_bytes(off, data))?;
        self.io.flush()?;
        update_disk_properties(self.io.handle(), self.io.device_path())
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        self.io.flush()
    }

    fn post_restore_os(&mut self, layout: &DiskLayout, cancel: &AtomicBool) -> anyhow::Result<()> {
        // Flush raw disk writes BEFORE unlocking and closing volume handles so Windows cannot
        // remount and touch volumes before the final disk flush lands.
        self.io.flush()?;
        for vol in self.locked_volumes.drain(..) {
            let _ = ioctl_no_data(&vol, FSCTL_UNLOCK_VOLUME, None);
        }
        run_post_restore(self.disk_number, layout, cancel, detect_post_restore_mode())
    }
}

impl Drop for WinRawDiskBackend {
    fn drop(&mut self) {
        let _ = self.io.flush();
        for vol in self.locked_volumes.drain(..) {
            let _ = ioctl_no_data(&vol, FSCTL_UNLOCK_VOLUME, None);
        }
    }
}
