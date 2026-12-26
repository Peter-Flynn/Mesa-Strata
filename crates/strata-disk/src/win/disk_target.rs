// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe raw physical disk restore target (`WinRawDiskBackend`) with boot-medium and
//! read-only attribute refusal, volume lock/dismount, GPT/MBR wipe & rewrite, and RZAT-verified
//! chunked `DeviceDsmAction_Trim` on aligned interior spans in Full mode with deterministic
//! zero-write fallback for unaligned edges and failures.

use std::collections::BTreeSet;
use std::mem::{offset_of, size_of};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, bail, ensure};
use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::Win32::System::Ioctl::{
    DEVICE_DATA_SET_RANGE, DEVICE_LB_PROVISIONING_DESCRIPTOR, DEVICE_MANAGE_DATA_SET_ATTRIBUTES,
    DISK_ATTRIBUTE_READ_ONLY, FSCTL_UNLOCK_VOLUME, GET_DISK_ATTRIBUTES, IOCTL_DISK_DELETE_DRIVE_LAYOUT,
    IOCTL_DISK_GET_DISK_ATTRIBUTES, IOCTL_DISK_UPDATE_PROPERTIES, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
    StorageDeviceLBProvisioningProperty,
};

use crate::gpt::read_partition_layout;
use crate::layout::{DiskLayout, PartitionRecord, read_u32_le, read_u64_le};
use crate::plan::{PartitionSliceTarget, RawDiskBackend, RawDiskSliceIo, gpt_wipe_ranges, write_layout_tables};
use crate::win::post_restore::run_post_restore;
use crate::win::probe::{detect_boot_disk_numbers, enumerate_volumes_on_disk, query_sector_sizes};
use crate::win::raw_io::{
    AlignedRawIo, OwnedHandle, backend_io_err, device_io_control, ioctl_no_data, lock_and_dismount_handle, open_device,
    query_disk_length, query_storage_property, win32_io_error,
};

// Windows SDK `winioctl.h`: `DeviceDsmAction_Trim = 1`.
const DEVICE_DSM_ACTION_TRIM: u32 = 1;
// `DEVICE_LB_PROVISIONING_DESCRIPTOR` LSB-first bitfield (`winioctl.h`):
// bit 0 = ThinProvisioningEnabled, bit 1 = ThinProvisioningReadZeros,
// bits 2..=4 = AnchorSupported, bit 5 = UnmapGranularityAlignmentValid.
const LB_PROVISIONING_ENABLED_BIT: u8 = 1 << 0;
const LB_PROVISIONING_READ_ZEROS_BIT: u8 = 1 << 1;
const LB_PROVISIONING_RZAT_MASK: u8 = LB_PROVISIONING_ENABLED_BIT | LB_PROVISIONING_READ_ZEROS_BIT;
const LB_PROVISIONING_ALIGNMENT_VALID_BIT: u8 = 1 << 5;
const DEFAULT_TRIM_CHUNK_BYTES: u64 = 64 * 1024 * 1024;

#[repr(C)]
struct TrimRequest {
    header: DEVICE_MANAGE_DATA_SET_ATTRIBUTES,
    _pad: u32,
    range: DEVICE_DATA_SET_RANGE,
}

const _: () = {
    assert!(offset_of!(TrimRequest, range) == 32);
    assert!(
        size_of::<TrimRequest>()
            == size_of::<DEVICE_MANAGE_DATA_SET_ATTRIBUTES>() + size_of::<u32>() + size_of::<DEVICE_DATA_SET_RANGE>()
    );
};

#[derive(Debug, Clone, Copy)]
struct RzatTrimGeometry {
    granularity_bytes: u64,
    alignment_bytes: u64,
    max_bytes: Option<u64>,
}

impl RzatTrimGeometry {
    fn aligned_interior(&self, disk_offset: u64, len: u64) -> Option<(u64, u64)> {
        let gran = self.granularity_bytes;
        if len == 0 || gran == 0 {
            return None;
        }
        let end = disk_offset.checked_add(len)?;
        if end <= self.alignment_bytes {
            return None;
        }
        let trim_start = if disk_offset <= self.alignment_bytes {
            self.alignment_bytes
        } else {
            let rem = (disk_offset - self.alignment_bytes) % gran;
            if rem == 0 { disk_offset } else { disk_offset.checked_add(gran - rem)? }
        };
        let trim_end = end - ((end - self.alignment_bytes) % gran);
        (trim_start < trim_end).then_some((trim_start, trim_end))
    }

    fn chunk_cap_bytes(&self) -> u64 {
        if self.granularity_bytes == 0 {
            return 0;
        }
        let default_cap = DEFAULT_TRIM_CHUNK_BYTES.max(self.granularity_bytes);
        let raw_cap = self.max_bytes.map_or(default_cap, |m| m.min(default_cap));
        (raw_cap / self.granularity_bytes) * self.granularity_bytes
    }
}

fn query_rzat_trim_geometry(handle: &OwnedHandle, logical_sector_size: u32) -> Option<RzatTrimGeometry> {
    let mut buf = [0u8; size_of::<DEVICE_LB_PROVISIONING_DESCRIPTOR>()];
    let returned = query_storage_property(handle, StorageDeviceLBProvisioningProperty, &mut buf).ok()?;

    let v1_min = offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, UnmapGranularityAlignment) + size_of::<u64>();
    let desc_size = read_u32_le(&buf, offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, Size)) as usize;
    if returned < v1_min || desc_size < v1_min {
        return None;
    }
    let bitfield = buf[offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, _bitfield)];
    let optimal_gran = read_u64_le(&buf, offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, OptimalUnmapGranularity));
    if (bitfield & LB_PROVISIONING_RZAT_MASK) != LB_PROVISIONING_RZAT_MASK || optimal_gran == 0 {
        return None;
    }

    let sector = u64::from(logical_sector_size);
    let granularity_bytes = optimal_gran.checked_mul(sector)?;
    if granularity_bytes == 0 {
        return None;
    }
    let alignment_bytes = if (bitfield & LB_PROVISIONING_ALIGNMENT_VALID_BIT) != 0 {
        let raw_align = read_u64_le(&buf, offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, UnmapGranularityAlignment));
        raw_align.checked_mul(sector)?
    } else {
        0
    };
    let v2_min = size_of::<DEVICE_LB_PROVISIONING_DESCRIPTOR>();
    let max_bytes = if returned >= v2_min && desc_size >= v2_min {
        let max_lbas = read_u32_le(&buf, offset_of!(DEVICE_LB_PROVISIONING_DESCRIPTOR, MaxUnmapLbaCount));
        if max_lbas > 0 {
            let raw_max = u64::from(max_lbas).checked_mul(sector)?;
            let aligned_max = (raw_max / granularity_bytes) * granularity_bytes;
            if aligned_max == 0 {
                return None;
            }
            Some(aligned_max)
        } else {
            None
        }
    } else {
        None
    };
    Some(RzatTrimGeometry { granularity_bytes, alignment_bytes, max_bytes })
}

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

    /// Attempts to RZAT-TRIM an already-aligned `offset..offset+len` span in granularity-aligned
    /// chunks `<= chunk_cap_bytes()`. Returns the prefix length (in bytes) trimmed; on failure,
    /// disables future TRIMs and returns the trimmed prefix so the caller zero-writes the tail.
    fn try_trim_disk_range(&mut self, offset: u64, len: u64) -> anyhow::Result<u64> {
        let Some(geom) = self.rzat_trim else {
            return Ok(0);
        };
        let chunk_cap = geom.chunk_cap_bytes();
        if len == 0 || chunk_cap == 0 {
            return Ok(0);
        }
        debug_assert_eq!(geom.aligned_interior(offset, len), Some((offset, offset + len)));

        let mut trimmed = 0u64;
        while trimmed < len {
            self.io.check_cancel()?;
            let cur_off = offset + trimmed;
            let cur_len = (len - trimmed).min(chunk_cap);
            let Ok(start_i64) = i64::try_from(cur_off) else {
                return Ok(trimmed);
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
                _pad: 0,
                range: DEVICE_DATA_SET_RANGE { StartingOffset: start_i64, LengthInBytes: cur_len },
            };

            // SAFETY: `self.io.handle()` is an open writable disk handle and `req` is a fully
            // initialized `DEVICE_MANAGE_DATA_SET_ATTRIBUTES` + explicit zero pad + `DEVICE_DATA_SET_RANGE`.
            match unsafe {
                device_io_control(
                    self.io.handle(),
                    None,
                    IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES,
                    (&raw const req).cast(),
                    size_of::<TrimRequest>() as u32,
                    null_mut(),
                    0,
                )
            } {
                Ok(_) => trimmed += cur_len,
                Err((err, _)) => {
                    log::debug!(
                        "DeviceDsmAction_Trim on {} at {cur_off}..+{cur_len} returned win32 error {err}; \
                         falling back to aligned zero writes for remaining {} bytes",
                        self.io.device_path(),
                        len - trimmed
                    );
                    self.rzat_trim = None;
                    return Ok(trimmed);
                }
            }
        }
        Ok(trimmed)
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
        if len == 0 {
            return Ok(());
        }
        // In Delta mode (and volatile CBT store zeroing), always write deterministic zeros; only
        // use RZAT TRIM on aligned interior spans of Full-mode holes.
        if !delta
            && let Some(geom) = self.rzat_trim
            && let Some((trim_start, trim_end)) = geom.aligned_interior(disk_offset, len)
        {
            if trim_start > disk_offset {
                self.io.zero_bytes(disk_offset, trim_start - disk_offset).map_err(backend_io_err)?;
            }
            let trim_len = trim_end - trim_start;
            let trimmed = self.try_trim_disk_range(trim_start, trim_len).map_err(backend_io_err)?;
            let tail_start = trim_start + trimmed;
            let disk_end = disk_offset + len;
            if tail_start < disk_end {
                self.io.zero_bytes(tail_start, disk_end - tail_start).map_err(backend_io_err)?;
            }
            return Ok(());
        }
        self.io.zero_bytes(disk_offset, len).map_err(backend_io_err)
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
        run_post_restore(self.disk_number, layout, cancel)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::ONE_MIB;

    #[test]
    fn aligned_interior_odd_mib_and_unaligned_edges() {
        let g2 = RzatTrimGeometry { granularity_bytes: 2 * ONE_MIB, alignment_bytes: 0, max_bytes: None };

        // Odd-MiB partition starting at 1 MiB on a 2 MiB-granularity drive trims interior [2, 10) MiB.
        assert_eq!(g2.aligned_interior(ONE_MIB, 10 * ONE_MIB), Some((2 * ONE_MIB, 10 * ONE_MIB)));
        // Prefix only (1 MiB..4 MiB -> trim 2..4 MiB); suffix only (2 MiB..5 MiB -> trim 2..4 MiB).
        assert_eq!(g2.aligned_interior(ONE_MIB, 3 * ONE_MIB), Some((2 * ONE_MIB, 4 * ONE_MIB)));
        assert_eq!(g2.aligned_interior(2 * ONE_MIB, 3 * ONE_MIB), Some((2 * ONE_MIB, 4 * ONE_MIB)));
        // Exact alignment trims the entire span.
        assert_eq!(g2.aligned_interior(2 * ONE_MIB, 4 * ONE_MIB), Some((2 * ONE_MIB, 6 * ONE_MIB)));
        // Span straddling only one boundary (1..3 MiB) has no full 2 MiB interior granule.
        assert_eq!(g2.aligned_interior(ONE_MIB, 2 * ONE_MIB), None);
        assert_eq!(g2.aligned_interior(ONE_MIB, 65_536), None);

        // Non-zero alignment offset (4 KiB) with 1 MiB granularity.
        let g1_off =
            RzatTrimGeometry { granularity_bytes: ONE_MIB, alignment_bytes: 4096, max_bytes: Some(4 * ONE_MIB) };
        assert_eq!(g1_off.aligned_interior(0, 3 * ONE_MIB), Some((4096, 2 * ONE_MIB + 4096)));
        assert_eq!(g1_off.aligned_interior(65_536, 2 * ONE_MIB), Some((ONE_MIB + 4096, 2 * ONE_MIB + 4096)));
        assert_eq!(g1_off.aligned_interior(4096, ONE_MIB + 65_536), Some((4096, ONE_MIB + 4096)));
        assert_eq!(g1_off.aligned_interior(0, 4096), None);
        assert_eq!(g1_off.aligned_interior(0, ONE_MIB), None);
        assert_eq!(g1_off.chunk_cap_bytes(), 4 * ONE_MIB);

        // Degenerate and overflow edge cases return None without panicking.
        assert_eq!(g2.aligned_interior(2 * ONE_MIB, 0), None);
        assert_eq!(g2.aligned_interior(u64::MAX - 4096, 4096), None);
        assert_eq!(g2.aligned_interior(u64::MAX - 4096, 8192), None);
        let zero_gran = RzatTrimGeometry { granularity_bytes: 0, alignment_bytes: 0, max_bytes: None };
        assert_eq!(zero_gran.aligned_interior(0, 4 * ONE_MIB), None);
        assert_eq!(zero_gran.chunk_cap_bytes(), 0);
    }
}
