// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe raw physical disk restore target (`WinRawDiskBackend` and offset-scoped
//! `WinPartitionSliceTarget`) with boot-medium refusal, volume lock/dismount, GPT/MBR wipe &
//! rewrite, and RZAT-verified `DeviceDsmAction_Trim` in Full mode with deterministic zero writes.

use std::collections::BTreeSet;
use std::io;
use std::mem::{offset_of, size_of};
use std::ptr::null_mut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, ensure};
use strata_blockio::hash::MAX_EXTENT_BYTES;
use strata_blockio::restore::RestoreTarget;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_IO_DEVICE, ERROR_LOCK_VIOLATION,
    ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::Win32::System::Ioctl::{
    DEVICE_DATA_SET_RANGE, DEVICE_LB_PROVISIONING_DESCRIPTOR, DEVICE_MANAGE_DATA_SET_ATTRIBUTES, FSCTL_DISMOUNT_VOLUME,
    FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME, IOCTL_DISK_DELETE_DRIVE_LAYOUT, IOCTL_DISK_UPDATE_PROPERTIES,
    IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
    STORAGE_PROPERTY_QUERY, StorageDeviceLBProvisioningProperty,
};

use crate::gpt::{build_gpt_tables, build_mbr_sector, parse_gpt_from_sectors, parse_mbr_sector};
use crate::layout::{DiskLayout, PartitionRecord, PartitionStyle, gpt_backup_reserved_sectors, gpt_first_usable_lba};
use crate::plan::RawDiskBackend;
use crate::win::post_restore::run_post_restore;
use crate::win::probe::{detect_boot_disk_numbers, enumerate_volumes_on_disk, query_sector_sizes};
use crate::win::raw_io::{
    OwnedHandle, PageAlignedBuf, device_io_control, flush_file_buffers, ioctl_no_data, open_device, query_disk_length,
    read_aligned, sleep_cancellable, win32_io_error, write_aligned,
};

const LOCK_RETRIES: usize = 5;
const LOCK_RETRY_WAIT: Duration = Duration::from_millis(200);
// Windows SDK `winioctl.h`: `DeviceDsmAction_Trim = 1`.
const DEVICE_DSM_ACTION_TRIM: u32 = 1;
// `DEVICE_LB_PROVISIONING_DESCRIPTOR` LSB-first bitfield (`winioctl.h`):
// bit 0 = ThinProvisioningEnabled, bit 1 = ThinProvisioningReadZeros,
// bits 2..=4 = AnchorSupported, bit 5 = UnmapGranularityAlignmentValid.
const LB_PROVISIONING_READ_ZEROS_BIT: u8 = 1 << 1;
const LB_PROVISIONING_ALIGNMENT_VALID_BIT: u8 = 1 << 5;

#[repr(C)]
struct TrimRequest {
    header: DEVICE_MANAGE_DATA_SET_ATTRIBUTES,
    range: DEVICE_DATA_SET_RANGE,
}

#[derive(Debug, Clone, Copy)]
struct RzatTrimGeometry {
    granularity_bytes: u64,
    alignment_bytes: u64,
    max_bytes: Option<u64>,
}

impl RzatTrimGeometry {
    fn is_eligible(&self, disk_offset: u64, len: u64) -> bool {
        if len == 0 || !len.is_multiple_of(self.granularity_bytes) {
            return false;
        }
        if self.max_bytes.is_some_and(|max_b| len > max_b) {
            return false;
        }
        disk_offset.checked_sub(self.alignment_bytes).is_some_and(|rel| rel.is_multiple_of(self.granularity_bytes))
    }
}

fn query_rzat_trim_geometry(handle: &OwnedHandle, logical_sector_size: u32) -> Option<RzatTrimGeometry> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceLBProvisioningProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut desc = DEVICE_LB_PROVISIONING_DESCRIPTOR::default();
    // SAFETY: `query` is initialized and `desc` is writable storage for its exact size.
    let returned = unsafe {
        device_io_control(
            handle,
            None,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&raw const query).cast(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            (&raw mut desc).cast(),
            size_of::<DEVICE_LB_PROVISIONING_DESCRIPTOR>() as u32,
        )
    }
    .ok()? as usize;

    let v1_min = offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, UnmapGranularityAlignment) + size_of::<u64>();
    if returned < v1_min || (desc.Size as usize) < v1_min {
        return None;
    }
    if (desc._bitfield & LB_PROVISIONING_READ_ZEROS_BIT) == 0 || desc.OptimalUnmapGranularity == 0 {
        return None;
    }
    let sector = u64::from(logical_sector_size);
    let granularity_bytes = desc.OptimalUnmapGranularity.checked_mul(sector)?;
    if granularity_bytes == 0 {
        return None;
    }
    let alignment_bytes = if (desc._bitfield & LB_PROVISIONING_ALIGNMENT_VALID_BIT) != 0 {
        desc.UnmapGranularityAlignment.checked_mul(sector)?
    } else {
        0
    };
    let v2_min = size_of::<DEVICE_LB_PROVISIONING_DESCRIPTOR>();
    let max_bytes = if returned >= v2_min && (desc.Size as usize) >= v2_min && desc.MaxUnmapLbaCount > 0 {
        u64::from(desc.MaxUnmapLbaCount).checked_mul(sector)
    } else {
        None
    };
    Some(RzatTrimGeometry { granularity_bytes, alignment_bytes, max_bytes })
}

fn backend_io_err(e: anyhow::Error) -> strata_blockio::Error {
    if e.chain()
        .any(|cause| matches!(cause.downcast_ref::<strata_blockio::Error>(), Some(strata_blockio::Error::Cancelled)))
    {
        return strata_blockio::Error::Cancelled;
    }
    strata_blockio::Error::Io(io::Error::other(format!("{e:#}")))
}

fn lock_and_dismount_volume(volume_device: &str, cancel: &AtomicBool) -> anyhow::Result<OwnedHandle> {
    let handle = open_device(volume_device, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0)?;

    let mut locked = false;
    let mut last_err = 0u32;
    for attempt in 0..=LOCK_RETRIES {
        if cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled.into());
        }
        match ioctl_no_data(&handle, FSCTL_LOCK_VOLUME, None) {
            Ok(()) => {
                locked = true;
                break;
            }
            Err(e @ (ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION))
                if attempt < LOCK_RETRIES =>
            {
                last_err = e;
                sleep_cancellable(LOCK_RETRY_WAIT, Some(cancel))?;
            }
            Err(e) => {
                return Err(win32_io_error(e))
                    .with_context(|| format!("FSCTL_LOCK_VOLUME({volume_device}): volume may be in use"));
            }
        }
    }
    if !locked {
        return Err(win32_io_error(last_err))
            .with_context(|| format!("FSCTL_LOCK_VOLUME({volume_device}) failed after retries"));
    }

    ioctl_no_data(&handle, FSCTL_DISMOUNT_VOLUME, None).map_err(|e| {
        anyhow::Error::new(win32_io_error(e)).context(format!("FSCTL_DISMOUNT_VOLUME({volume_device})"))
    })?;
    Ok(handle)
}

pub struct WinRawDiskBackend {
    disk_number: u32,
    device_path: String,
    handle: OwnedHandle,
    disk_size_bytes: u64,
    logical_sector_size: u32,
    locked_volumes: Vec<OwnedHandle>,
    io_buf: PageAlignedBuf,
    zero_buf: PageAlignedBuf,
    rzat_trim: Option<RzatTrimGeometry>,
    cancel: Arc<AtomicBool>,
}

impl WinRawDiskBackend {
    pub fn open(disk_number: u32, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let boot_disks = detect_boot_disk_numbers();
        ensure!(
            !boot_disks.contains(&disk_number),
            "refusing PhysicalDrive{disk_number}: disk is a live Windows OS or WinRE boot medium"
        );

        let volumes = enumerate_volumes_on_disk(disk_number)
            .with_context(|| format!("enumerating volumes on PhysicalDrive{disk_number}"))?;
        let mut seen_devs = BTreeSet::new();
        let mut locked_volumes = Vec::new();
        for vol in volumes {
            if seen_devs.insert(vol.volume_device.to_ascii_lowercase()) {
                let h = lock_and_dismount_volume(&vol.volume_device, &cancel)?;
                locked_volumes.push(h);
            }
        }

        let device_path = format!(r"\\.\PhysicalDrive{disk_number}");
        let handle = open_device(
            &device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_FLAG_NO_BUFFERING,
        )?;
        let disk_size_bytes = query_disk_length(&handle, None, &device_path)?;
        let (logical_sector_size, _) = query_sector_sizes(&handle);
        let rzat_trim = query_rzat_trim_geometry(&handle, logical_sector_size);
        let io_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating aligned disk I/O buffer")?;
        let zero_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating aligned disk zero buffer")?;

        Ok(Self {
            disk_number,
            device_path,
            handle,
            disk_size_bytes,
            logical_sector_size,
            locked_volumes,
            io_buf,
            zero_buf,
            rzat_trim,
            cancel,
        })
    }

    pub fn disk_number(&self) -> u32 {
        self.disk_number
    }

    fn check_cancel(&self) -> anyhow::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled.into());
        }
        Ok(())
    }

    fn read_disk_bytes(&mut self, mut offset: u64, mut dst: &mut [u8]) -> anyhow::Result<()> {
        let sector = self.logical_sector_size as usize;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned disk read offset {offset}");
        let max_chunk = (self.io_buf.len() / sector) * sector;

        while !dst.is_empty() {
            self.check_cancel()?;
            let want = dst.len().min(max_chunk);
            let aligned_len = want.next_multiple_of(sector);
            ensure!(
                offset.saturating_add(aligned_len as u64) <= self.disk_size_bytes,
                "aligned read {offset}..+{} exceeds disk size {}",
                aligned_len,
                self.disk_size_bytes
            );
            let got = read_aligned(&self.handle, &self.device_path, offset, &mut self.io_buf, aligned_len)?;
            ensure!(got >= want, "short raw read on {} at offset {offset}: got {got} of {want}", self.device_path);
            dst[..want].copy_from_slice(&self.io_buf.as_slice()[..want]);
            offset += want as u64;
            dst = &mut dst[want..];
        }
        Ok(())
    }

    fn write_disk_bytes(&mut self, mut offset: u64, mut src: &[u8]) -> anyhow::Result<()> {
        let sector = self.logical_sector_size as usize;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned disk write offset {offset}");
        let max_chunk = (self.io_buf.len() / sector) * sector;

        while !src.is_empty() {
            self.check_cancel()?;
            let chunk_len = src.len().min(max_chunk);
            let aligned_len = chunk_len.next_multiple_of(sector);
            ensure!(
                offset.saturating_add(aligned_len as u64) <= self.disk_size_bytes,
                "aligned write {offset}..+{} exceeds disk size {}",
                aligned_len,
                self.disk_size_bytes
            );
            let buf = self.io_buf.as_mut_slice();
            buf[..chunk_len].copy_from_slice(&src[..chunk_len]);
            if aligned_len > chunk_len {
                buf[chunk_len..aligned_len].fill(0);
            }
            write_aligned(&self.handle, &self.device_path, offset, &self.io_buf, aligned_len)?;
            offset += chunk_len as u64;
            src = &src[chunk_len..];
        }
        Ok(())
    }

    fn zero_disk_bytes(&mut self, mut offset: u64, mut len: u64) -> anyhow::Result<()> {
        let sector = self.logical_sector_size as usize;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned disk zero offset {offset}");
        let max_chunk = (self.zero_buf.len() / sector) * sector;

        while len > 0 {
            self.check_cancel()?;
            let chunk_len = usize::try_from(len.min(max_chunk as u64)).unwrap_or(max_chunk);
            let aligned_len = chunk_len.next_multiple_of(sector);
            ensure!(
                offset.saturating_add(aligned_len as u64) <= self.disk_size_bytes,
                "aligned zero {offset}..+{} exceeds disk size {}",
                aligned_len,
                self.disk_size_bytes
            );
            write_aligned(&self.handle, &self.device_path, offset, &self.zero_buf, aligned_len)?;
            offset += chunk_len as u64;
            len -= chunk_len as u64;
        }
        Ok(())
    }

    fn try_trim_disk_range(&mut self, offset: u64, len: u64) -> anyhow::Result<bool> {
        let Some(geom) = self.rzat_trim else {
            return Ok(false);
        };
        if !geom.is_eligible(offset, len) {
            return Ok(false);
        }
        let Ok(start_i64) = i64::try_from(offset) else {
            return Ok(false);
        };
        let req = TrimRequest {
            header: DEVICE_MANAGE_DATA_SET_ATTRIBUTES {
                Size: size_of::<DEVICE_MANAGE_DATA_SET_ATTRIBUTES>() as u32,
                Action: DEVICE_DSM_ACTION_TRIM,
                // Keep Flags = 0 (no `DEVICE_DSM_FLAG_TRIM_BYPASS_RZAT`) so non-RZAT devices
                // fall back to deterministic aligned zero writes instead of leaving stale data.
                Flags: 0,
                ParameterBlockOffset: 0,
                ParameterBlockLength: 0,
                DataSetRangesOffset: offset_of!(TrimRequest, range) as u32,
                DataSetRangesLength: size_of::<DEVICE_DATA_SET_RANGE>() as u32,
            },
            range: DEVICE_DATA_SET_RANGE { StartingOffset: start_i64, LengthInBytes: len },
        };

        // SAFETY: `self.handle` is an open writable disk handle and `req` is a properly packed
        // `DEVICE_MANAGE_DATA_SET_ATTRIBUTES` followed by one `DEVICE_DATA_SET_RANGE`.
        match unsafe {
            device_io_control(
                &self.handle,
                None,
                IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
                (&raw const req).cast(),
                size_of::<TrimRequest>() as u32,
                null_mut(),
                0,
            )
        } {
            Ok(_) => Ok(true),
            Err((ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER | ERROR_IO_DEVICE, _)) => {
                log::debug!(
                    "DeviceDsmAction_Trim unsupported on {}; falling back to aligned zero writes",
                    self.device_path
                );
                self.rzat_trim = None;
                Ok(false)
            }
            Err((err, _)) => {
                log::debug!(
                    "DeviceDsmAction_Trim on {} returned win32 error {err}; falling back to aligned zero writes",
                    self.device_path
                );
                self.rzat_trim = None;
                Ok(false)
            }
        }
    }
}

pub struct WinPartitionSliceTarget<'a> {
    backend: &'a mut WinRawDiskBackend,
    part_offset: u64,
    part_len: u64,
    delta: bool,
}

impl WinPartitionSliceTarget<'_> {
    fn check_cancel(&self) -> strata_blockio::Result<()> {
        if self.backend.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        Ok(())
    }
}

impl RestoreTarget for WinPartitionSliceTarget<'_> {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if size_bytes != self.part_len {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "partition stream size {size_bytes} != layout partition length {}",
                self.part_len
            )));
        }
        self.delta = delta;
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if offset >= self.part_len {
            buf.fill(0);
            return Ok(());
        }
        let avail = usize::try_from(self.part_len - offset).unwrap_or(buf.len()).min(buf.len());
        let disk_off = self
            .part_offset
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition read offset overflow".into()))?;
        self.backend.read_disk_bytes(disk_off, &mut buf[..avail]).map_err(backend_io_err)?;
        buf[avail..].fill(0);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition write overflow".into()))?;
        if end > self.part_len {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "partition write {offset}..{end} exceeds partition length {}",
                self.part_len
            )));
        }
        let disk_off = self
            .part_offset
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition write disk offset overflow".into()))?;
        self.backend.write_disk_bytes(disk_off, data).map_err(backend_io_err)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if len == 0 {
            return Ok(());
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition zero overflow".into()))?;
        if end > self.part_len {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "partition zero {offset}..{end} exceeds partition length {}",
                self.part_len
            )));
        }
        let disk_off = self
            .part_offset
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition zero disk offset overflow".into()))?;
        // In Delta mode, always write deterministic zeros; only use RZAT trim on aligned Full-mode holes.
        if !self.delta && self.backend.try_trim_disk_range(disk_off, len).map_err(backend_io_err)? {
            return Ok(());
        }
        self.backend.zero_disk_bytes(disk_off, len).map_err(backend_io_err)
    }

    fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
        self.check_cancel()
    }
}

impl RawDiskBackend for WinRawDiskBackend {
    type PartitionTarget<'a> = WinPartitionSliceTarget<'a>;

    fn disk_size_bytes(&self) -> u64 {
        self.disk_size_bytes
    }

    fn logical_sector_size(&self) -> u32 {
        self.logical_sector_size
    }

    fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
        let sector = u64::from(self.logical_sector_size);
        let pri_bytes = (gpt_first_usable_lba(self.logical_sector_size) * sector) as usize;
        let bkp_bytes = (gpt_backup_reserved_sectors(self.logical_sector_size) * sector) as usize;
        let mut pri = vec![0u8; pri_bytes.min(self.disk_size_bytes as usize)];
        self.read_disk_bytes(0, &mut pri).context("reading primary partition table sectors")?;

        let has_protective =
            pri.len() >= 512 && pri[510] == 0x55 && pri[511] == 0xaa && (0..4).any(|s| pri[446 + s * 16 + 4] == 0xee);
        if has_protective && self.disk_size_bytes >= bkp_bytes as u64 {
            let mut bkp = vec![0u8; bkp_bytes];
            let bkp_off = self.disk_size_bytes - bkp_bytes as u64;
            self.read_disk_bytes(bkp_off, &mut bkp).context("reading backup GPT sectors")?;
            parse_gpt_from_sectors(self.logical_sector_size, self.disk_size_bytes, &pri, &bkp)
        } else {
            parse_mbr_sector(self.logical_sector_size, self.disk_size_bytes, &pri)
        }
    }

    fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
        self.check_cancel()?;
        if let Err(err) = ioctl_no_data(&self.handle, IOCTL_DISK_DELETE_DRIVE_LAYOUT, None) {
            log::debug!(
                "IOCTL_DISK_DELETE_DRIVE_LAYOUT({}) returned win32 error {err}; zeroing raw LBAs",
                self.device_path
            );
        }

        let sector = u64::from(self.logical_sector_size);
        let pri_bytes = (gpt_first_usable_lba(self.logical_sector_size) * sector).min(self.disk_size_bytes);
        self.zero_disk_bytes(0, pri_bytes).context("zeroing primary GPT/MBR region")?;

        let bkp_bytes = (gpt_backup_reserved_sectors(self.logical_sector_size) * sector).min(self.disk_size_bytes);
        let bkp_off = self.disk_size_bytes - bkp_bytes;
        self.zero_disk_bytes(bkp_off, bkp_bytes).context("zeroing backup GPT region")?;

        flush_file_buffers(&self.handle, &self.device_path)?;
        // Drop old locked volume handles strictly before `IOCTL_DISK_UPDATE_PROPERTIES` so
        // `partmgr` can tear down stale partition device objects during the rescan.
        self.locked_volumes.clear();
        let _ = ioctl_no_data(&self.handle, IOCTL_DISK_UPDATE_PROPERTIES, None);
        Ok(())
    }

    fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
        let end = part.end_offset()?;
        ensure!(
            end <= self.disk_size_bytes,
            "partition {:?} ({}..{end}) exceeds target disk {} ({} bytes)",
            part.part_name,
            part.start_offset,
            self.device_path,
            self.disk_size_bytes
        );
        Ok(WinPartitionSliceTarget {
            backend: self,
            part_offset: part.start_offset,
            part_len: part.length_bytes,
            delta: true,
        })
    }

    fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
        self.check_cancel()?;
        match layout.style {
            PartitionStyle::Gpt => {
                let tables = build_gpt_tables(layout, self.disk_size_bytes)?;
                self.write_disk_bytes(0, &tables.primary_region()).context("writing primary GPT region")?;
                self.write_disk_bytes(tables.backup_entries_offset, &tables.backup_region())
                    .context("writing backup GPT region")?;
            }
            PartitionStyle::Mbr => {
                let mbr = build_mbr_sector(layout)?;
                self.write_disk_bytes(0, &mbr).context("writing MBR sector")?;
            }
        }
        flush_file_buffers(&self.handle, &self.device_path)?;
        match ioctl_no_data(&self.handle, IOCTL_DISK_UPDATE_PROPERTIES, None) {
            Ok(()) => {}
            Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => {
                log::warn!("IOCTL_DISK_UPDATE_PROPERTIES({}) unsupported", self.device_path);
            }
            Err(err) => {
                return Err(win32_io_error(err))
                    .with_context(|| format!("IOCTL_DISK_UPDATE_PROPERTIES({})", self.device_path));
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        flush_file_buffers(&self.handle, &self.device_path)
    }

    fn post_restore_os(&mut self, layout: &DiskLayout, cancel: &AtomicBool) -> anyhow::Result<()> {
        self.locked_volumes.clear();
        flush_file_buffers(&self.handle, &self.device_path)?;
        run_post_restore(self.disk_number, layout, cancel)
    }
}

impl Drop for WinRawDiskBackend {
    fn drop(&mut self) {
        let _ = flush_file_buffers(&self.handle, &self.device_path);
        for vol in self.locked_volumes.drain(..) {
            let _ = ioctl_no_data(&vol, FSCTL_UNLOCK_VOLUME, None);
        }
    }
}
