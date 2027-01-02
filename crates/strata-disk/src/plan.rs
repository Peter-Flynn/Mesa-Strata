// SPDX-License-Identifier: CC0-1.0

//! Portable multi-partition disk restore engine (`Full` and `Delta`), `RawDiskBackend` /
//! `DiskRestoreTransport` traits, shared `PartitionSliceTarget`, positioned sparse file I/O
//! helpers, and `FileDiskBackend` / `FileRestoreTarget`.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
use strata_blockio::restore::{
    BlockRestoreStats, BlockVerifyStats, RestoreTarget, RestoreTransport, restore_delta, restore_full, verify_target,
};
use strata_blockio::{read_exact_at, write_all_at};

use crate::cbt_ioctl::{STRATA_STORE_PAGE_SIZE, plan_slot_header_invalidations, store_slot_header_offsets};
use crate::gpt::{build_gpt_tables, build_mbr_sector, read_partition_layout};
use crate::layout::{
    DiskLayout, PartitionRecord, PartitionRole, PartitionStyle, gpt_backup_reserved_sectors, gpt_first_usable_lba,
    parse_guid, valid_logical_sector_size,
};
#[cfg(any(windows, test))]
use crate::layout::{read_u16_le, read_u32_le};

pub(crate) static ZERO_CHUNK: [u8; 65_536] = [0u8; 65_536];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskRestoreMode {
    Full,
    Delta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskRestoreOptions {
    pub mode: DiskRestoreMode,
    pub verify: bool,
    pub keep_guids: bool,
    pub run_post_restore: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskRestoreStats {
    pub partitions_restored: usize,
    pub total_restore: BlockRestoreStats,
    pub total_verify: Option<BlockVerifyStats>,
    pub applied_layout: DiskLayout,
}

pub trait RawDiskBackend {
    type PartitionTarget<'a>: RestoreTarget
    where
        Self: 'a;

    fn disk_size_bytes(&self) -> u64;
    fn logical_sector_size(&self) -> u32;

    fn existing_layout(&mut self) -> anyhow::Result<DiskLayout>;
    fn wipe_partition_tables(&mut self) -> anyhow::Result<()>;
    fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>>;
    fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()>;
    fn flush(&mut self) -> anyhow::Result<()>;

    fn finish_restore(&mut self, _mode: DiskRestoreMode) -> anyhow::Result<()> {
        Ok(())
    }

    fn post_restore_os(&mut self, _layout: &DiskLayout, _cancel: &AtomicBool) -> anyhow::Result<()> {
        Ok(())
    }
}

pub trait DiskRestoreTransport {
    type PartTransport<'a>: RestoreTransport
    where
        Self: 'a;

    fn partition_transport(&mut self, part_name: &str) -> anyhow::Result<Self::PartTransport<'_>>;
}

pub(crate) trait RawDiskSliceIo {
    fn is_cancelled(&self) -> bool;
    fn read_disk_slice(&mut self, disk_offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()>;
    fn write_disk_slice(&mut self, disk_offset: u64, data: &[u8]) -> strata_blockio::Result<()>;
    fn zero_disk_slice(&mut self, disk_offset: u64, len: u64, delta: bool) -> strata_blockio::Result<()>;
}

/// Partition-scoped `RestoreTarget` forwarding bounded slice I/O into any raw-disk backend.
pub struct PartitionSliceTarget<'a, B> {
    backend: &'a mut B,
    part_offset: u64,
    part_len: u64,
    delta: bool,
}

impl<'a, B> PartitionSliceTarget<'a, B> {
    pub(crate) fn open(backend: &'a mut B, disk_size_bytes: u64, part: &PartitionRecord) -> anyhow::Result<Self> {
        let end = part.end_offset()?;
        ensure!(
            end <= disk_size_bytes,
            "partition {:?} ({}..{end}) exceeds target disk size {disk_size_bytes}",
            part.part_name,
            part.start_offset,
        );
        Ok(Self { backend, part_offset: part.start_offset, part_len: part.length_bytes, delta: true })
    }
}

fn check_slice_cancel<B: RawDiskSliceIo>(backend: &B) -> strata_blockio::Result<()> {
    if backend.is_cancelled() {
        return Err(strata_blockio::Error::Cancelled);
    }
    Ok(())
}

impl<B: RawDiskSliceIo> RestoreTarget for PartitionSliceTarget<'_, B> {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        check_slice_cancel(self.backend)?;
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
        check_slice_cancel(self.backend)?;
        if offset >= self.part_len {
            buf.fill(0);
            return Ok(());
        }
        let avail = usize::try_from(self.part_len - offset).unwrap_or(buf.len()).min(buf.len());
        let disk_off = self
            .part_offset
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition read offset overflow".into()))?;
        self.backend.read_disk_slice(disk_off, &mut buf[..avail])?;
        buf[avail..].fill(0);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        check_slice_cancel(self.backend)?;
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
        self.backend.write_disk_slice(disk_off, data)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        check_slice_cancel(self.backend)?;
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
        self.backend.zero_disk_slice(disk_off, len, self.delta)
    }

    fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
        check_slice_cancel(self.backend)
    }
}

pub(crate) fn gpt_wipe_ranges(logical_sector_size: u32, disk_size_bytes: u64) -> [(u64, u64); 2] {
    let sector = u64::from(logical_sector_size);
    let pri_bytes = (gpt_first_usable_lba(logical_sector_size) * sector).min(disk_size_bytes);
    let bkp_bytes = (gpt_backup_reserved_sectors(logical_sector_size) * sector).min(disk_size_bytes);
    let bkp_off = disk_size_bytes - bkp_bytes;
    [(0, pri_bytes), (bkp_off, bkp_bytes)]
}

pub(crate) fn write_layout_tables<E: Into<anyhow::Error>>(
    layout: &DiskLayout,
    disk_size_bytes: u64,
    mut write_at: impl FnMut(u64, &[u8]) -> Result<(), E>,
) -> anyhow::Result<()> {
    match layout.style {
        PartitionStyle::Gpt => {
            let tables = build_gpt_tables(layout, disk_size_bytes)?;
            write_at(0, &tables.primary_region()).map_err(Into::into).context("writing primary GPT region")?;
            write_at(tables.backup_entries_offset, &tables.backup_region())
                .map_err(Into::into)
                .context("writing backup GPT region")?;
        }
        PartitionStyle::Mbr => {
            let mbr = build_mbr_sector(layout)?;
            write_at(0, &mbr).map_err(Into::into).context("writing MBR sector")?;
        }
    }
    Ok(())
}

fn check_cancel(cancel: &AtomicBool) -> anyhow::Result<()> {
    if cancel.load(Ordering::Acquire) {
        bail!("disk restore cancelled");
    }
    Ok(())
}

fn accumulate_restore(total: &mut BlockRestoreStats, part: BlockRestoreStats) {
    total.size_bytes = total.size_bytes.saturating_add(part.size_bytes);
    if part.block_size != 0 {
        total.block_size = part.block_size;
    }
    total.blocks_written = total.blocks_written.saturating_add(part.blocks_written);
    total.blocks_discarded = total.blocks_discarded.saturating_add(part.blocks_discarded);
    total.blocks_unchanged = total.blocks_unchanged.saturating_add(part.blocks_unchanged);
    total.extents_received = total.extents_received.saturating_add(part.extents_received);
}

fn accumulate_verify(total: &mut BlockVerifyStats, part: BlockVerifyStats) {
    total.blocks_checked = total.blocks_checked.saturating_add(part.blocks_checked);
    total.bytes_checked = total.bytes_checked.saturating_add(part.bytes_checked);
    total.l1_groups_checked = total.l1_groups_checked.saturating_add(part.l1_groups_checked);
}

fn zero_volatile_partition<B: RawDiskBackend>(
    backend: &mut B,
    part: &PartitionRecord,
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    if part.role == PartitionRole::StrataCbtStore
        && let Some((slot_a_rel, slot_b_rel)) = store_slot_header_offsets(part.length_bytes)
    {
        let planned = {
            let mut target = backend
                .partition_target(part)
                .with_context(|| format!("opening partition target {:?}", part.part_name))?;
            target
                .prepare(part.length_bytes, true)
                .with_context(|| format!("preparing volatile partition {:?}", part.part_name))?;
            let mut slot_a = [0u8; STRATA_STORE_PAGE_SIZE];
            let mut slot_b = [0u8; STRATA_STORE_PAGE_SIZE];
            target
                .read_padded(slot_a_rel, &mut slot_a)
                .with_context(|| format!("reading StrataCbtStore Slot A header on {:?}", part.part_name))?;
            target
                .read_padded(slot_b_rel, &mut slot_b)
                .with_context(|| format!("reading StrataCbtStore Slot B header on {:?}", part.part_name))?;
            target
                .finish(part.length_bytes)
                .with_context(|| format!("finishing slot-header read on {:?}", part.part_name))?;
            plan_slot_header_invalidations(&slot_a, &slot_b, slot_a_rel, slot_b_rel)
        };
        for off in planned {
            check_cancel(cancel)?;
            {
                let mut target = backend
                    .partition_target(part)
                    .with_context(|| format!("opening partition target {:?}", part.part_name))?;
                target
                    .prepare(part.length_bytes, true)
                    .with_context(|| format!("preparing volatile partition {:?}", part.part_name))?;
                // Zero and durably flush each VALID_SHUTDOWN header in lower-SlotSeq-first order
                // before linear zeroing so a crash or device reordering cannot clear a newer slot
                // ahead of an older VALID_SHUTDOWN slot and resurrect stale CBT state.
                target
                    .write_at(off, &ZERO_CHUNK[..STRATA_STORE_PAGE_SIZE])
                    .with_context(|| format!("zeroing StrataCbtStore slot header {:?}@{off}", part.part_name))?;
                target
                    .finish(part.length_bytes)
                    .with_context(|| format!("finishing slot-header invalidation on {:?}", part.part_name))?;
            }
            // Drop `target` before calling `backend.flush()`: `PartitionSliceTarget::finish` does
            // not flush the underlying disk handle.
            backend.flush().with_context(|| {
                format!("flushing invalidated StrataCbtStore slot header {:?}@{off}", part.part_name)
            })?;
        }
    }

    check_cancel(cancel)?;
    let mut target =
        backend.partition_target(part).with_context(|| format!("opening partition target {:?}", part.part_name))?;
    // Pass `delta = true` so backends always perform deterministic zero writes rather than TRIM,
    // preventing stale Model 1B CBT Store headers from surviving on drives with flaky TRIM firmware.
    target
        .prepare(part.length_bytes, true)
        .with_context(|| format!("preparing volatile partition {:?}", part.part_name))?;
    target
        .zero_range(0, part.length_bytes)
        .with_context(|| format!("zeroing volatile partition {:?}", part.part_name))?;
    target.finish(part.length_bytes).with_context(|| format!("finishing volatile partition {:?}", part.part_name))?;
    Ok(())
}

fn restore_data_partitions<'a, B: RawDiskBackend, X: DiskRestoreTransport>(
    backend: &mut B,
    transport: &mut X,
    partitions: &'a [PartitionRecord],
    mode: DiskRestoreMode,
    cancel: &AtomicBool,
    total_restore: &mut BlockRestoreStats,
    restored_geoms: &mut Vec<(&'a PartitionRecord, u64, u32)>,
) -> anyhow::Result<()> {
    for part in partitions.iter().filter(|p| p.role.has_backup_data()) {
        check_cancel(cancel)?;
        let st = {
            let mut target = backend
                .partition_target(part)
                .with_context(|| format!("opening partition target {:?}", part.part_name))?;
            let mut tx = transport
                .partition_transport(&part.part_name)
                .with_context(|| format!("opening restore transport for {:?}", part.part_name))?;
            match mode {
                DiskRestoreMode::Full => restore_full(&mut tx, &mut target, Some(cancel))
                    .with_context(|| format!("full restore of {:?}", part.part_name))?,
                DiskRestoreMode::Delta => restore_delta(&mut tx, &mut target, Some(cancel))
                    .with_context(|| format!("delta restore of {:?}", part.part_name))?,
            }
        };
        ensure!(
            st.size_bytes == part.length_bytes,
            "partition {:?} restored size {} does not match layout length {}",
            part.part_name,
            st.size_bytes,
            part.length_bytes
        );
        accumulate_restore(total_restore, st);
        restored_geoms.push((part, st.size_bytes, st.block_size));
    }
    Ok(())
}

pub struct DiskRestoreEngine;

impl DiskRestoreEngine {
    pub fn restore<B, X>(
        backend: &mut B,
        transport: &mut X,
        layout: &DiskLayout,
        opts: &DiskRestoreOptions,
        cancel: &AtomicBool,
    ) -> anyhow::Result<DiskRestoreStats>
    where
        B: RawDiskBackend,
        X: DiskRestoreTransport,
    {
        check_cancel(cancel)?;
        layout.check_target_compatibility(backend.disk_size_bytes(), backend.logical_sector_size())?;

        let mut total_restore = BlockRestoreStats::default();
        let mut restored_geoms: Vec<(&PartitionRecord, u64, u32)> = Vec::with_capacity(layout.partitions.len());

        let verify_partitions = |backend: &mut B,
                                 transport: &mut X,
                                 restored_geoms: &[(&PartitionRecord, u64, u32)]|
         -> anyhow::Result<Option<BlockVerifyStats>> {
            if !opts.verify {
                return Ok(None);
            }
            let mut vtotal = BlockVerifyStats::default();
            for &(part, size_bytes, block_size) in restored_geoms {
                check_cancel(cancel)?;
                let mut target = backend
                    .partition_target(part)
                    .with_context(|| format!("opening partition target {:?} for verify", part.part_name))?;
                let mut tx = transport
                    .partition_transport(&part.part_name)
                    .with_context(|| format!("opening transport for {:?} verify", part.part_name))?;
                let vst = verify_target(&mut tx, &mut target, size_bytes, block_size, cancel)
                    .with_context(|| format!("verifying partition {:?}", part.part_name))?;
                accumulate_verify(&mut vtotal, vst);
            }
            Ok(Some(vtotal))
        };

        let (applied_layout, total_verify) = match opts.mode {
            DiskRestoreMode::Full => {
                // Wipe both primary and backup partition tables before writing any partition data
                // so a crash or error mid-restore never leaves a half-written disk looking valid.
                backend.wipe_partition_tables().context("wiping target disk partition tables")?;

                for part in layout.partitions.iter().filter(|p| !p.role.has_backup_data()) {
                    check_cancel(cancel)?;
                    zero_volatile_partition(backend, part, cancel)?;
                }

                restore_data_partitions(
                    backend,
                    transport,
                    &layout.partitions,
                    DiskRestoreMode::Full,
                    cancel,
                    &mut total_restore,
                    &mut restored_geoms,
                )?;

                // Flush and run optional read-back verification while partition tables remain wiped
                // so the OS cannot auto-mount restored volumes during verify and a failed/cancelled
                // verify leaves the target disk wiped and unbootable.
                backend.flush().context("flushing restored partition data")?;
                let total_verify = verify_partitions(backend, transport, &restored_geoms)?;

                check_cancel(cancel)?;
                let mut applied = if opts.keep_guids {
                    layout.clone()
                } else {
                    layout.with_fresh_guids().context("generating fresh disk/partition GUIDs")?
                };
                applied.disk_size_bytes = backend.disk_size_bytes();
                backend.write_partition_tables(&applied).context("writing target disk partition tables")?;
                backend.flush().context("flushing restored disk")?;
                (applied, total_verify)
            }
            DiskRestoreMode::Delta => {
                let existing =
                    backend.existing_layout().context("reading existing target partition layout for delta restore")?;
                ensure!(
                    existing.style == layout.style,
                    "delta restore style mismatch: target disk is {:?}, snapshot layout is {:?}",
                    existing.style,
                    layout.style
                );
                ensure!(
                    existing.logical_sector_size == layout.logical_sector_size,
                    "delta restore logical sector size mismatch: target {} != layout {}",
                    existing.logical_sector_size,
                    layout.logical_sector_size
                );
                for want in layout.partitions.iter().filter(|p| p.role.has_backup_data()) {
                    let matched = existing.partitions.iter().any(|cur| {
                        cur.role.has_backup_data()
                            && cur.start_offset == want.start_offset
                            && cur.length_bytes == want.length_bytes
                            && cur.gpt_type_guid == want.gpt_type_guid
                            && cur.mbr_type == want.mbr_type
                            && (layout.style != PartitionStyle::Mbr || cur.mbr_bootable == want.mbr_bootable)
                    });
                    ensure!(
                        matched,
                        "delta restore refused: target disk lacks matching partition {:?} at range {}..+{} \
                         with expected partition type{}",
                        want.part_name,
                        want.start_offset,
                        want.length_bytes,
                        if layout.style == PartitionStyle::Mbr {
                            " and MBR active/bootable flag (use full restore to rewrite the MBR partition table)"
                        } else {
                            ""
                        }
                    );
                }
                if layout.style == PartitionStyle::Mbr {
                    let expected_active =
                        layout.partitions.iter().filter(|p| p.role.has_backup_data() && p.mbr_bootable).count();
                    let existing_active = existing.partitions.iter().filter(|p| p.mbr_bootable).count();
                    ensure!(
                        existing_active == expected_active,
                        "delta restore refused: target MBR disk has {existing_active} active/bootable partition(s), \
                         expected {expected_active} from snapshot layout (use full restore to rewrite the MBR \
                         partition table)"
                    );
                }

                // Invalidate live VALID_SHUTDOWN headers (lower-SlotSeq-first with per-slot flush),
                // then linearly zero and flush any co-resident volatile partitions (such as Model 1B
                // CBT Store) BEFORE writing delta extents so a cancelled or failed Delta restore
                // can never resurrect an older slot or leave stale slots paired with rolled-back data.
                let mut zeroed_volatile = false;
                for part in existing.partitions.iter().filter(|p| !p.role.has_backup_data()) {
                    check_cancel(cancel)?;
                    zero_volatile_partition(backend, part, cancel)?;
                    zeroed_volatile = true;
                }
                if zeroed_volatile {
                    backend.flush().context("flushing zeroed volatile partitions before delta restore")?;
                }

                restore_data_partitions(
                    backend,
                    transport,
                    &layout.partitions,
                    DiskRestoreMode::Delta,
                    cancel,
                    &mut total_restore,
                    &mut restored_geoms,
                )?;

                backend.flush().context("flushing delta-restored disk")?;
                let total_verify = verify_partitions(backend, transport, &restored_geoms)?;
                (existing, total_verify)
            }
        };

        check_cancel(cancel)?;
        backend.finish_restore(opts.mode).context("finalizing target disk restore")?;

        if opts.run_post_restore {
            check_cancel(cancel)?;
            // In Delta mode, `applied_layout` is re-parsed from raw GPT/MBR headers (which cannot
            // distinguish `WindowsOs` from `Data`); pass the snapshot `layout` so post-restore
            // retains partition roles while `stats.applied_layout` still reports on-disk GUIDs.
            let post_layout = if opts.mode == DiskRestoreMode::Full { &applied_layout } else { layout };
            backend.post_restore_os(post_layout, cancel).context("running post-restore OS configuration")?;
        }

        Ok(DiskRestoreStats { partitions_restored: restored_geoms.len(), total_restore, total_verify, applied_layout })
    }
}

pub fn file_read_padded_at(
    file: &File,
    mut offset: u64,
    mut buf: &mut [u8],
    cancel: Option<&AtomicBool>,
) -> strata_blockio::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::FileExt;
    #[cfg(windows)]
    use std::os::windows::fs::FileExt;

    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(strata_blockio::Error::Cancelled);
    }
    while !buf.is_empty() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(strata_blockio::Error::Cancelled);
        }
        #[cfg(unix)]
        let res = file.read_at(buf, offset);
        #[cfg(windows)]
        let res = file.seek_read(buf, offset);
        match res {
            Ok(0) => {
                buf.fill(0);
                return Ok(());
            }
            Ok(n) => {
                offset += n as u64;
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn set_file_sparse(file: &File) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED};
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

    // SAFETY: `file` is an open writable Win32 handle; `FSCTL_SET_SPARSE` takes no input/output buffers.
    match unsafe {
        crate::win::raw_io::device_io_control_raw(
            file.as_raw_handle(),
            None,
            FSCTL_SET_SPARSE,
            null(),
            0,
            null_mut(),
            0,
        )
    } {
        Ok(_) => Ok(true),
        Err((ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER, _)) => Ok(false),
        Err((err, _)) => Err(crate::win::raw_io::win32_io_error(err)),
    }
}

#[cfg(windows)]
fn set_file_zero_data(file: &File, offset: u64, len: u64) -> io::Result<bool> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED};
    use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_ZERO_DATA};

    let end = offset.checked_add(len).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "zero overflow"))?;
    let start_i64 =
        i64::try_from(offset).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zero offset overflow"))?;
    let end_i64 = i64::try_from(end).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zero end overflow"))?;
    let info = FILE_ZERO_DATA_INFORMATION { FileOffset: start_i64, BeyondFinalZero: end_i64 };
    // SAFETY: `file` is an open writable Win32 handle and `info` is an initialized `FILE_ZERO_DATA_INFORMATION`.
    match unsafe {
        crate::win::raw_io::device_io_control_raw(
            file.as_raw_handle(),
            None,
            FSCTL_SET_ZERO_DATA,
            (&raw const info).cast(),
            size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
            null_mut(),
            0,
        )
    } {
        Ok(_) => Ok(true),
        Err((ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER, _)) => Ok(false),
        Err((err, _)) => Err(crate::win::raw_io::win32_io_error(err)),
    }
}

pub(crate) fn enable_file_sparse(file: &File) -> io::Result<bool> {
    #[cfg(windows)]
    {
        set_file_sparse(file)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = file;
        Ok(true)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = file;
        Ok(false)
    }
}

pub fn sparse_zero_file(
    file: &File,
    sparse: &mut bool,
    mut offset: u64,
    mut len: u64,
    cancel: Option<&AtomicBool>,
) -> strata_blockio::Result<()> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(strata_blockio::Error::Cancelled);
    }
    if len == 0 {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if *sparse {
        use rustix::fs::FallocateFlags;
        use rustix::io::Errno;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(strata_blockio::Error::Cancelled);
            }
            match rustix::fs::fallocate(file, FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE, offset, len) {
                Ok(()) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL) => {
                    *sparse = false;
                    break;
                }
                Err(e) => return Err(io::Error::from(e).into()),
            }
        }
    }
    #[cfg(windows)]
    if *sparse {
        if set_file_zero_data(file, offset, len)? {
            return Ok(());
        }
        *sparse = false;
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = sparse;

    while len > 0 {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(strata_blockio::Error::Cancelled);
        }
        let n = usize::try_from(len.min(ZERO_CHUNK.len() as u64)).unwrap_or(ZERO_CHUNK.len());
        write_all_at(file, offset, &ZERO_CHUNK[..n])?;
        offset += n as u64;
        len -= n as u64;
    }
    Ok(())
}

/// Portable sparse-aware regular-file raw-disk backend useful for tests and offline disk-image restores.
pub struct FileDiskBackend {
    file: File,
    disk_size_bytes: u64,
    logical_sector_size: u32,
    sparse: bool,
    cancel: Arc<AtomicBool>,
}

impl FileDiskBackend {
    pub fn new(
        file: File,
        disk_size_bytes: u64,
        logical_sector_size: u32,
        cancel: Arc<AtomicBool>,
    ) -> anyhow::Result<Self> {
        ensure!(valid_logical_sector_size(logical_sector_size), "invalid logical_sector_size {logical_sector_size}");
        ensure!(
            disk_size_bytes > 0 && disk_size_bytes.is_multiple_of(u64::from(logical_sector_size)),
            "disk_size_bytes {disk_size_bytes} not aligned to {logical_sector_size}"
        );
        let sparse = enable_file_sparse(&file).context("configuring sparse disk image file")?;
        file.set_len(disk_size_bytes).context("sizing target disk image file")?;
        Ok(Self { file, disk_size_bytes, logical_sector_size, sparse, cancel })
    }
}

impl RawDiskSliceIo for FileDiskBackend {
    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    fn read_disk_slice(&mut self, disk_offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        read_exact_at(&self.file, disk_offset, buf)?;
        Ok(())
    }

    fn write_disk_slice(&mut self, disk_offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        write_all_at(&self.file, disk_offset, data)?;
        Ok(())
    }

    fn zero_disk_slice(&mut self, disk_offset: u64, len: u64, _delta: bool) -> strata_blockio::Result<()> {
        sparse_zero_file(&self.file, &mut self.sparse, disk_offset, len, Some(&self.cancel))
    }
}

impl RawDiskBackend for FileDiskBackend {
    type PartitionTarget<'a> = PartitionSliceTarget<'a, Self>;

    fn disk_size_bytes(&self) -> u64 {
        self.disk_size_bytes
    }

    fn logical_sector_size(&self) -> u32 {
        self.logical_sector_size
    }

    fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
        read_partition_layout(self.logical_sector_size, self.disk_size_bytes, |off, buf| {
            read_exact_at(&self.file, off, buf)
        })
    }

    fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
        for (off, len) in gpt_wipe_ranges(self.logical_sector_size, self.disk_size_bytes) {
            sparse_zero_file(&self.file, &mut self.sparse, off, len, Some(&self.cancel))
                .context("zeroing partition table region")?;
        }
        self.flush()
    }

    fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
        let size = self.disk_size_bytes;
        PartitionSliceTarget::open(self, size, part)
    }

    fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
        write_layout_tables(layout, self.disk_size_bytes, |off, data| write_all_at(&self.file, off, data))
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        self.file.sync_all().context("syncing disk image file")
    }
}

/// Opens (or creates when `create` is true) a regular target file without following symlinks or
/// untrusted Windows ancestor reparse points and without pre-verification truncation.
#[cfg(windows)]
pub fn open_regular_target_file(path: &Path, create: bool) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ};

    let (parent, leaf) = crate::win::raw_io::open_verified_parent_and_leaf(path, create)?;
    let handle = crate::win::raw_io::open_regular_file_in_dir(
        &parent,
        &leaf,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
        FILE_SHARE_READ,
        create,
        0,
    )?;
    Ok(File::from(handle))
}

#[cfg(target_os = "linux")]
pub fn open_regular_target_file(path: &Path, create: bool) -> io::Result<File> {
    crate::linux::open_regular_target_file(path, create)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn open_regular_target_file(path: &Path, create: bool) -> io::Result<File> {
    use std::fs::OpenOptions;

    if create
        && let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(create);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if create {
            opts.mode(0o600);
        }
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink target {}", path.display()),
            ));
        }
    }
    let f = opts.open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target {} is not a regular file", path.display()),
        ));
    }
    Ok(f)
}

/// Portable sparse-aware regular-file `RestoreTarget` for single-volume and single-partition restores.
pub struct FileRestoreTarget {
    path: PathBuf,
    file: Option<File>,
    sparse: bool,
    cancel: Arc<AtomicBool>,
}

impl FileRestoreTarget {
    pub fn new(path: impl Into<PathBuf>, cancel: Arc<AtomicBool>) -> Self {
        Self { path: path.into(), file: None, sparse: false, cancel }
    }

    fn check_cancel(&self) -> strata_blockio::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        Ok(())
    }

    fn file_ref(&self) -> strata_blockio::Result<&File> {
        self.file.as_ref().ok_or_else(|| strata_blockio::Error::Io(io::Error::other("FileRestoreTarget not prepared")))
    }
}

impl RestoreTarget for FileRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let f = open_regular_target_file(&self.path, true)?;
        if !delta {
            f.set_len(0)?;
        }
        self.sparse = enable_file_sparse(&f)?;
        if !delta {
            f.set_len(size_bytes)?;
        }
        self.file = Some(f);
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let f = self.file_ref()?;
        file_read_padded_at(f, offset, buf, Some(&self.cancel))
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let f = self.file_ref()?;
        write_all_at(f, offset, data)?;
        Ok(())
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let f = self
            .file
            .as_ref()
            .ok_or_else(|| strata_blockio::Error::Io(io::Error::other("FileRestoreTarget not prepared")))?;
        sparse_zero_file(f, &mut self.sparse, offset, len, Some(&self.cancel))
    }

    fn finish(&mut self, size_bytes: u64) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let f = self.file_ref()?;
        f.set_len(size_bytes)?;
        f.sync_data()?;
        Ok(())
    }
}

pub fn parse_drive_digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u32>().ok()
}

fn parse_bare_physical_drive(rest: &str) -> Option<u32> {
    const PREFIX: &str = "PhysicalDrive";
    if rest.len() <= PREFIX.len() || !rest.get(..PREFIX.len())?.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    parse_drive_digits(&rest[PREFIX.len()..])
}

pub fn parse_physical_drive_path(spec: &str) -> Option<u32> {
    let rest = spec.strip_prefix(r"\\.\")?;
    parse_bare_physical_drive(rest)
}

// Accepts `\\.\PhysicalDrive<N>` and bare `PhysicalDrive<N>` (as returned by `QueryDosDeviceW`),
// while rejecting leading zeros and `\\?\` / forward-slash variants.
pub fn parse_physical_drive_number(spec: &str) -> Option<u32> {
    let trimmed = spec.trim();
    let rest = trimmed.strip_prefix(r"\\.\").unwrap_or(trimmed);
    parse_bare_physical_drive(rest)
}

// Parses a leading `Volume{<36-char-uuid>}` prefix (case-insensitive) into
// `(canonical_root_with_backslash, remaining_tail)`.
fn parse_volume_guid_prefix(s: &str) -> Option<Result<(String, &str), ()>> {
    if !s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("Volume{")) {
        return None;
    }
    let b = s.as_bytes();
    if b.len() < 44 || b[43] != b'}' {
        return Some(Err(()));
    }
    let uuid = &s[7..43];
    if uuid.len() != 36 || parse_guid(uuid).is_err() {
        return Some(Err(()));
    }
    Some(Ok((format!(r"\\?\Volume{{{}}}\", uuid.to_ascii_lowercase()), &s[44..])))
}

fn split_win_verbatim_root(raw: &str, allow_bare_root: bool) -> io::Result<(String, String)> {
    let Some(raw_tail) = raw.strip_prefix(r"\\?\") else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-verbatim Win32/NT device path {raw:?}"),
        ));
    };
    let tail = raw_tail.replace('/', "\\");
    if tail.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(r"UNC\")) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing UNC network path {raw:?}: target must reside on a local volume"),
        ));
    }
    if tail.get(..5).is_some_and(|p| p.eq_ignore_ascii_case(r"Pipe\")) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing Win32 pipe path {raw:?}: target must reside on a local volume"),
        ));
    }
    let tb = tail.as_bytes();
    if tb.len() >= 2 && tb[0].is_ascii_alphabetic() && tb[1] == b':' {
        let drive = (tb[0] as char).to_ascii_uppercase();
        let rest = if tb.len() == 2 && allow_bare_root {
            String::new()
        } else if tb.get(2) == Some(&b'\\') {
            tail[3..].to_string()
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid verbatim drive path {raw:?}")));
        };
        return Ok((format!(r"\\?\{drive}:\"), rest));
    }
    if let Some(res) = parse_volume_guid_prefix(&tail) {
        let (root, after) =
            res.map_err(|()| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid volume GUID path {raw:?}")))?;
        let rest = if after.is_empty() && allow_bare_root {
            String::new()
        } else if let Some(rest) = after.strip_prefix('\\') {
            rest.to_string()
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid volume GUID path {raw:?}")));
        };
        return Ok((root, rest));
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("refusing unsupported Win32 extended/device path {raw:?}"),
    ))
}

pub fn normalize_win_volume_root(raw: &str) -> anyhow::Result<String> {
    if raw.is_empty() || raw.contains('\0') {
        bail!("volume path must be non-empty and contain no NUL");
    }
    let bytes = raw.as_bytes();
    if (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/'))
    {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        return Ok(format!("{drive}:\\"));
    }

    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let rest = rest.strip_suffix('\\').unwrap_or(rest);
        if let Some(Ok((root, ""))) = parse_volume_guid_prefix(rest) {
            return Ok(root);
        }
    }

    bail!("invalid Windows volume {raw:?}: expected drive root (e.g. C:\\) or \\\\?\\Volume{{uuid}}\\")
}

pub fn win_volume_drive_letter(normalized_volume: &str) -> Option<char> {
    let b = normalized_volume.as_bytes();
    if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

pub fn win_volume_device_path(volume: &str) -> anyhow::Result<String> {
    let norm = normalize_win_volume_root(volume)?;
    if let Some(drive) = win_volume_drive_letter(&norm) {
        Ok(format!(r"\\.\{drive}:"))
    } else {
        Ok(norm.trim_end_matches('\\').to_string())
    }
}

fn parse_win_volume_target(raw: &str) -> Option<String> {
    if let Some(rest) = raw.strip_prefix(r"\\.\") {
        let trimmed = rest.strip_suffix(['\\', '/']).unwrap_or(rest);
        let b = trimmed.as_bytes();
        if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return normalize_win_volume_root(trimmed).ok();
        }
        return None;
    }
    normalize_win_volume_root(raw).ok()
}

pub fn normalize_win_volume_device(spec: &str) -> Option<String> {
    let root = parse_win_volume_target(spec.trim())?;
    win_volume_device_path(&root).ok()
}

// Win32 `CreateFileW` normalizes `/` to `\` in device namespace prefixes; checking `\\.\`, `\\?\`,
// and `\??\` after separator normalization stops forward-slash or NT device paths from falling
// through into regular file I/O.
pub fn has_win_device_prefix(spec: &str) -> bool {
    let b = spec.trim().as_bytes();
    if b.len() < 4 {
        return false;
    }
    let sep = |c: u8| matches!(c, b'\\' | b'/');
    (sep(b[0]) && sep(b[1]) && matches!(b[2], b'.' | b'?') && sep(b[3]))
        || (sep(b[0]) && b[1] == b'?' && b[2] == b'?' && sep(b[3]))
}

fn collapse_rel_backslashes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch == '\\' {
            if !prev_sep && !out.is_empty() {
                out.push('\\');
            }
            prev_sep = true;
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    while out.ends_with('\\') {
        out.pop();
    }
    out
}

fn is_win_reserved_dos_device_stem(stem: &str) -> bool {
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
        || stem.eq_ignore_ascii_case("CONIN$")
        || stem.eq_ignore_ascii_case("CONOUT$")
    {
        return true;
    }
    if stem.len() >= 4 && stem.is_char_boundary(3) {
        let (prefix, suffix) = stem.split_at(3);
        if prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT") {
            let mut chars = suffix.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                // Windows `RtlIsDosDeviceName_U` also matches Unicode superscripts ¹²³ (`U+00B9..=U+00B3`).
                return matches!(c, '0'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}');
            }
        }
    }
    false
}

pub(crate) fn validate_win_path_component(comp: &str) -> Result<(), &'static str> {
    if comp.is_empty() {
        return Err("empty path component");
    }
    if comp == "." || comp == ".." {
        return Err("dot traversal segment");
    }
    if comp.contains('\0') {
        return Err("path component contains NUL");
    }
    if comp.contains(['\\', '/']) {
        return Err("path component contains separator");
    }
    if comp.contains(':') {
        return Err("Alternate Data Stream or drive colon in path component");
    }
    // Win32 `RtlDosPathNameToNtPathName_U` strips trailing dots/spaces when `\\?\` is absent.
    if comp.ends_with('.') || comp.ends_with(' ') {
        return Err("path component ends with dot or space");
    }
    let stem = comp.split_once('.').map_or(comp, |(s, _)| s).trim_end_matches(' ');
    if is_win_reserved_dos_device_stem(stem) {
        return Err("reserved Win32 DOS device name");
    }
    Ok(())
}

fn validate_win_file_rel(raw: &str, rel_raw: &str) -> anyhow::Result<String> {
    let rel = collapse_rel_backslashes(rel_raw);
    ensure!(!rel.is_empty(), "file path {raw:?} cannot be a bare volume root");
    ensure!(
        !rel.contains(':'),
        "refusing Alternate Data Stream path {raw:?}: file target must use the default data stream"
    );
    for seg in rel.split('\\') {
        if let Err(reason) = validate_win_path_component(seg) {
            bail!("refusing invalid Windows path segment {seg:?} in {raw:?}: {reason}");
        }
    }
    Ok(rel)
}

pub fn reject_unsafe_win_file_prefix(raw: &str) -> anyhow::Result<String> {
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
        if rest.get(..4).is_some_and(|p| p.eq_ignore_ascii_case(r"UNC\")) {
            bail!("refusing UNC network path {raw:?}: file sources must reside on a local volume");
        }
        if rest.get(..5).is_some_and(|p| p.eq_ignore_ascii_case(r"Pipe\")) {
            bail!("refusing Win32 pipe device path {raw:?}: file sources must be local filesystem paths");
        }
        return Ok(norm);
    }
    if norm.starts_with(r"\\") {
        bail!("refusing UNC network path {raw:?}: file sources must reside on a local volume");
    }
    Ok(norm)
}

// Accepts only verbatim local filesystem paths (`\\?\X:\<rel>` or `\\?\Volume{uuid}\<rel>`);
// rejects UNC (`\\?\UNC\`), pipes (`\\?\Pipe\`), raw devices, bare roots, and ADS (`:`).
pub fn normalize_win_verbatim_file_path(raw: &str) -> anyhow::Result<String> {
    if raw.contains('\0') {
        bail!("file path must be non-empty and contain no NUL");
    }
    let (root, rest) = split_win_verbatim_root(raw, false).map_err(anyhow::Error::new)?;
    let rel = validate_win_file_rel(raw, &rest)?;
    Ok(format!("{root}{rel}"))
}

pub fn normalize_win_file_path(raw: &str) -> anyhow::Result<String> {
    let norm = reject_unsafe_win_file_prefix(raw)?;
    if norm.starts_with(r"\\?\") {
        return normalize_win_verbatim_file_path(&norm);
    }
    let b = norm.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        let rel = validate_win_file_rel(raw, &norm[3..])?;
        let drive = (b[0] as char).to_ascii_uppercase();
        return Ok(format!(r"{drive}:\{rel}"));
    }
    bail!("invalid Windows file path {raw:?}: expected absolute local path (e.g. D:\\vms\\disk.vhdx)")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinRestoreTarget {
    Disk(u32),
    Volume(String),
    File(PathBuf),
}

pub fn classify_win_restore_target(raw: &str) -> anyhow::Result<WinRestoreTarget> {
    if raw.is_empty() || raw.trim().is_empty() || raw.contains('\0') {
        bail!("restore target must be non-empty and contain no NUL");
    }
    if let Some(disk_num) = parse_physical_drive_path(raw) {
        return Ok(WinRestoreTarget::Disk(disk_num));
    }
    if let Some(vol) = parse_win_volume_target(raw) {
        return Ok(WinRestoreTarget::Volume(vol));
    }
    if has_win_device_prefix(raw) {
        if let Ok(file_path) = normalize_win_verbatim_file_path(raw) {
            return Ok(WinRestoreTarget::File(PathBuf::from(file_path)));
        }
        bail!(
            "unrecognized Windows device path {raw:?}: raw restore targets must be a drive root (E:\\), \\\\.\\X:, \\\\?\\Volume{{uuid}}\\, or \\\\.\\PhysicalDrive<N>"
        );
    }
    Ok(WinRestoreTarget::File(PathBuf::from(raw)))
}

#[cfg(any(windows, test))]
pub(crate) fn is_fat_filesystem(fs: Option<&str>) -> bool {
    fs.is_some_and(|f| {
        f.eq_ignore_ascii_case("FAT")
            || f.eq_ignore_ascii_case("FAT12")
            || f.eq_ignore_ascii_case("FAT16")
            || f.eq_ignore_ascii_case("FAT32")
    })
}

#[cfg(any(windows, test))]
pub(crate) fn is_non_acl_filesystem(fs: &str) -> bool {
    is_fat_filesystem(Some(fs)) || fs.eq_ignore_ascii_case("exFAT")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostRestoreMode {
    BareMetalWinRe,
    LiveSecondary,
}

#[cfg(any(windows, test))]
pub(crate) fn build_bcdboot_args(
    os_letter: char,
    boot_letter: char,
    style: PartitionStyle,
    mode: PostRestoreMode,
) -> Vec<String> {
    let firmware = match style {
        PartitionStyle::Gpt => "UEFI",
        PartitionStyle::Mbr => "BIOS",
    };
    let mut args = vec![
        format!("{os_letter}:\\Windows"),
        "/s".to_string(),
        format!("{boot_letter}:"),
        "/f".to_string(),
        firmware.to_string(),
    ];
    // Preserve the live host's UEFI `BootOrder` NVRAM when repairing a secondary disk outside WinRE.
    if mode == PostRestoreMode::LiveSecondary && style == PartitionStyle::Gpt {
        args.push("/d".to_string());
    }
    args
}

#[cfg(any(windows, test))]
pub(crate) fn validate_post_restore_os_fs(
    mode: PostRestoreMode,
    os_vol_guid: &str,
    os_fs: Option<&str>,
) -> anyhow::Result<()> {
    if mode == PostRestoreMode::LiveSecondary && os_fs.is_none_or(|f| f.is_empty() || is_non_acl_filesystem(f)) {
        bail!(
            "refusing post-restore boot repair on live host for OS volume {os_vol_guid} ({os_fs:?}): \
             non-ACL filesystems (FAT/exFAT) lack persistent ACLs so assigning a temporary drive letter exposes the OS \
             volume to unprivileged local users (rerun with --no-bcd or restore from WinRE)"
        );
    }
    Ok(())
}

#[cfg(any(windows, test))]
pub(crate) fn validate_post_restore_boot_fs(
    style: PartitionStyle,
    mode: PostRestoreMode,
    boot_vol_guid: &str,
    boot_fs: Option<&str>,
) -> anyhow::Result<bool> {
    let boot_is_fat = is_fat_filesystem(boot_fs);
    if style == PartitionStyle::Gpt {
        ensure!(
            boot_is_fat,
            "GPT ESP volume {boot_vol_guid} reports non-FAT filesystem {boot_fs:?}; refusing post-restore boot repair"
        );
    }
    if mode == PostRestoreMode::LiveSecondary
        && style == PartitionStyle::Mbr
        && boot_fs.is_none_or(|f| f.is_empty() || is_non_acl_filesystem(f))
    {
        bail!(
            "refusing post-restore boot repair on live host for MBR boot volume {boot_vol_guid} ({boot_fs:?}): \
             non-ACL filesystems (FAT/exFAT) lack persistent ACLs so assigning a temporary drive letter exposes the boot \
             partition to unprivileged local users (rerun with --no-bcd or restore from WinRE)"
        );
    }
    Ok(boot_is_fat)
}

// Windows `winnt.h` file/object write, delete, and ACL-modification access mask bits:
// `FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD | FILE_WRITE_ATTRIBUTES
//  | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL`.
// Deliberately omits `STANDARD_RIGHTS_WRITE` (`0x0002_0000`), which aliases `READ_CONTROL`.
#[cfg(any(windows, test))]
pub(crate) const WIN_DACL_UNTRUSTED_WRITE_MASK: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0040
    | 0x0000_0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x4000_0000
    | 0x1000_0000;
// Excludes only `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY` (`0x0000_0004`) so stock Windows 11
// `C:\` root (`Authenticated Users:(AD)` + `INHERIT_ONLY_ACE`) passes while file creation,
// deletion, attribute/EA writes, and ACL takeover remain forbidden.
#[cfg(any(windows, test))]
pub(crate) const WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND: u32 = WIN_DACL_UNTRUSTED_WRITE_MASK & !0x0000_0004;
// Non-root traversed ancestor immutability mask (`FILE_DELETE_CHILD | DELETE | WRITE_DAC |
// WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL` = `0x500D_0040`). Permits stock Windows 11
// `C:\ProgramData` (`Users:(CI)(WD,AD,WEA,WA)` = `0x0000_0116`, non-empty so NTFS rejects
// `FSCTL_SET_REPARSE_POINT`) while rejecting non-root directories inheriting
// `Authenticated Users:(M)` (`0x0013_01BF`, which grants `DELETE`).
#[cfg(any(windows, test))]
pub(crate) const WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK: u32 =
    0x0000_0040 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x4000_0000 | 0x1000_0000;
// Volume-root ancestor immutability mask (`FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER |
// GENERIC_WRITE | GENERIC_ALL` = `0x500C_0040`). NTFS forbids deleting or renaming a volume root
// even when `DELETE` is granted, so stock secondary NTFS roots (`D:\` with
// `Authenticated Users:(M)` = `0x0013_01BF`) pass while `Everyone:(F)` (`0x001F_01FF`) fails.
#[cfg(any(windows, test))]
pub(crate) const WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK: u32 = WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK & !0x0001_0000;
// Windows `winnt.h` `INHERIT_ONLY_ACE` (`0x08`).
#[cfg(any(windows, test))]
pub(crate) const WIN_INHERIT_ONLY_ACE: u8 = 0x08;

#[cfg(any(windows, test))]
pub(crate) const fn dacl_mask_matches(mask: u32, forbidden_mask: u32) -> bool {
    (mask & forbidden_mask) != 0
}

#[cfg(any(windows, test))]
pub(crate) const fn ace_flags_inherit_only(flags: u8) -> bool {
    (flags & WIN_INHERIT_ONLY_ACE) != 0
}

#[cfg(any(windows, test))]
pub(crate) const fn dacl_inherit_only_allows_creator_owner(inherit_only: bool, forbidden_mask: u32) -> bool {
    // `FILE_WRITE_DATA | FILE_APPEND_DATA` (`0x0000_0006`): permit `CREATOR OWNER` (`S-1-3-0`) on
    // inherit-only ACEs only when active ACEs forbid both file and subdirectory creation.
    inherit_only && (forbidden_mask & 0x0000_0006) == 0x0000_0006
}

#[cfg(any(windows, test))]
pub(crate) const fn single_volume_mbr_root_allows_os_acl(
    same_volume: bool,
    boot_dir_present: bool,
    has_bootmgr: bool,
    has_source_bootnxt: bool,
    has_dest_bootnxt: bool,
) -> bool {
    same_volume && boot_dir_present && has_bootmgr && (!has_source_bootnxt || has_dest_bootnxt)
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HiveCompanionKind {
    Primary,
    StandardLog,
    TxrClfs,
    OtherDotted,
    Unrelated,
}

#[cfg(any(windows, test))]
impl HiveCompanionKind {
    fn severity(self) -> u8 {
        match self {
            Self::Unrelated => 0,
            Self::Primary => 1,
            Self::OtherDotted => 2,
            Self::StandardLog => 3,
            Self::TxrClfs => 4,
        }
    }
}

#[cfg(any(windows, test))]
pub(crate) fn classify_hive_companion(stem: &str, entry_name: &str) -> HiveCompanionKind {
    if entry_name.eq_ignore_ascii_case(stem) {
        return HiveCompanionKind::Primary;
    }
    let Some(prefix) = entry_name.get(..stem.len()) else {
        return HiveCompanionKind::Unrelated;
    };
    if !prefix.eq_ignore_ascii_case(stem) {
        return HiveCompanionKind::Unrelated;
    }
    let tail = &entry_name[stem.len()..];
    if tail.starts_with('{') {
        return HiveCompanionKind::TxrClfs;
    }
    let Some(dot_tail) = tail.strip_prefix('.') else {
        return HiveCompanionKind::Unrelated;
    };
    if dot_tail.eq_ignore_ascii_case("LOG")
        || dot_tail.eq_ignore_ascii_case("LOG1")
        || dot_tail.eq_ignore_ascii_case("LOG2")
    {
        return HiveCompanionKind::StandardLog;
    }
    let ends_ci = |suffix: &str| {
        let sb = dot_tail.as_bytes();
        let suf = suffix.as_bytes();
        sb.len() > suf.len() && sb[sb.len() - suf.len()..].eq_ignore_ascii_case(suf)
    };
    if dot_tail.eq_ignore_ascii_case("blf")
        || dot_tail.eq_ignore_ascii_case("regtrans-ms")
        || ends_ci(".blf")
        || ends_ci(".regtrans-ms")
    {
        return HiveCompanionKind::TxrClfs;
    }
    HiveCompanionKind::OtherDotted
}

// Classifies both the Win32 long name and optional 8.3 DOS short name (`cAlternateFileName`),
// merging fail-closed by severity (`TxrClfs > StandardLog > OtherDotted > Primary > Unrelated`)
// so a crafted 8.3 alias cannot disguise a hive log or TxR/CLFS companion.
#[cfg(any(windows, test))]
pub(crate) fn classify_hive_companion_names(stem: &str, name: &str, short_name: &str) -> HiveCompanionKind {
    let primary = classify_hive_companion(stem, name);
    if short_name.is_empty() {
        return primary;
    }
    let alt = classify_hive_companion(stem, short_name);
    if alt.severity() > primary.severity() { alt } else { primary }
}

// Windows `regf` `_HBASE_BLOCK` header layout (offsets covered by the 508-byte XOR-32 `CheckSum`
// at `+0x1FC`, per the `regf` specification and `HvpHeaderCheckSum`).
#[cfg(any(windows, test))]
pub(crate) const HIVE_BASE_BLOCK_HEADER_BYTES: usize = 512;
#[cfg(any(windows, test))]
pub(crate) const HIVE_FLAG_PENDING_TRANSACTIONS: u32 = 0x0000_0001;
#[cfg(any(windows, test))]
pub(crate) const HIVE_FLAG_DIFFERENCING: u32 = 0x0000_0002;

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HiveBaseBlockSummary {
    pub(crate) signature: [u8; 4],
    pub(crate) sequence1: u32,
    pub(crate) sequence2: u32,
    pub(crate) major: u32,
    pub(crate) minor: u32,
    pub(crate) file_type: u32,
    pub(crate) flags: u32,
    pub(crate) guid_signature: [u8; 4],
    pub(crate) checksum_valid: bool,
}

#[cfg(any(windows, test))]
impl HiveBaseBlockSummary {
    pub(crate) fn has_regf_signature(&self) -> bool {
        self.signature == *b"regf"
    }

    pub(crate) fn is_clean_sequence(&self) -> bool {
        self.sequence1 == self.sequence2
    }

    // `Flags` (`+0x90`) only carries live KTM/TxR state when `GuidSignature` (`+0xA4`) is `"rmtm"`;
    // pre-Vista or `NtFreezeRegistry`-frozen hives can leave unrelated bytes in `0x70..0xA4`.
    pub(crate) fn has_pending_txr(&self) -> bool {
        self.guid_signature == *b"rmtm" && (self.flags & HIVE_FLAG_PENDING_TRANSACTIONS) != 0
    }

    pub(crate) fn is_differencing(&self) -> bool {
        self.file_type != 0 || ((self.major, self.minor) >= (1, 6) && (self.flags & HIVE_FLAG_DIFFERENCING) != 0)
    }
}

#[cfg(any(windows, test))]
pub(crate) fn compute_hive_header_checksum(header: &[u8]) -> Option<u32> {
    if header.len() < HIVE_BASE_BLOCK_HEADER_BYTES {
        return None;
    }
    let mut xor = 0u32;
    for &chunk in header[..0x1FC].as_chunks::<4>().0 {
        xor ^= u32::from_le_bytes(chunk);
    }
    Some(match xor {
        0xFFFF_FFFF => 0xFFFF_FFFE,
        0 => 1,
        v => v,
    })
}

#[cfg(any(windows, test))]
pub(crate) fn parse_hive_base_block(header: &[u8]) -> Option<HiveBaseBlockSummary> {
    let expected_checksum = compute_hive_header_checksum(header)?;
    let stored_checksum = read_u32_le(header, 0x1FC);
    Some(HiveBaseBlockSummary {
        signature: [header[0], header[1], header[2], header[3]],
        sequence1: read_u32_le(header, 0x004),
        sequence2: read_u32_le(header, 0x008),
        major: read_u32_le(header, 0x014),
        minor: read_u32_le(header, 0x018),
        file_type: read_u32_le(header, 0x01C),
        flags: read_u32_le(header, 0x090),
        guid_signature: [header[0x0A4], header[0x0A5], header[0x0A6], header[0x0A7]],
        checksum_valid: stored_checksum == expected_checksum,
    })
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HiveBaseBlockCheck {
    pub(crate) dirty_checksum: bool,
    pub(crate) needs_log_recovery: bool,
    pub(crate) warn_pending_txr: bool,
}

#[cfg(any(windows, test))]
pub(crate) fn validate_hive_base_block(
    summary: &HiveBaseBlockSummary,
    label: &str,
    verbatim_path: &str,
    reject_pending_txr: bool,
    require_clean_checksum: bool,
    has_standard_log: bool,
) -> anyhow::Result<HiveBaseBlockCheck> {
    if require_clean_checksum {
        ensure!(
            !has_standard_log,
            "offline registry hive {label} ({verbatim_path:?}) carries unexpected standard .LOG/.LOG1/.LOG2 companion"
        );
    }
    let must_be_clean = require_clean_checksum || !has_standard_log;
    if must_be_clean {
        ensure!(
            summary.has_regf_signature(),
            "offline registry hive {label} ({verbatim_path:?}) has invalid regf signature {:02X?}",
            summary.signature
        );
        ensure!(
            summary.checksum_valid,
            "offline registry hive {label} ({verbatim_path:?}) failed _HBASE_BLOCK checksum{}",
            if require_clean_checksum { "" } else { " with no standard log companion for recovery" }
        );
        ensure!(
            summary.is_clean_sequence(),
            "offline registry hive {label} ({verbatim_path:?}) has mismatched sequences ({} != {}){}",
            summary.sequence1,
            summary.sequence2,
            if require_clean_checksum { "" } else { " with no standard log companion for recovery" }
        );
        ensure!(
            !summary.is_differencing(),
            "refusing differencing/layered offline registry hive {label} ({verbatim_path:?}) (FileType={}, Major={}, Minor={}, Flags=0x{:08X})",
            summary.file_type,
            summary.major,
            summary.minor,
            summary.flags
        );
    } else if summary.checksum_valid {
        ensure!(
            summary.has_regf_signature(),
            "offline registry hive {label} ({verbatim_path:?}) has invalid regf signature {:02X?}",
            summary.signature
        );
        ensure!(
            !summary.is_differencing(),
            "refusing differencing/layered offline registry hive {label} ({verbatim_path:?}) (FileType={}, Major={}, Minor={}, Flags=0x{:08X})",
            summary.file_type,
            summary.major,
            summary.minor,
            summary.flags
        );
    }

    let warn_pending_txr = if summary.checksum_valid && summary.has_regf_signature() && summary.has_pending_txr() {
        if reject_pending_txr {
            bail!(
                "refusing offline registry hive {label} ({verbatim_path:?}): _HBASE_BLOCK marks pending KTM/TxR transactions (Flags=0x{:08X})",
                summary.flags
            );
        }
        true
    } else {
        false
    };

    // Windows 10/11 `HvLE` `.LOG1`/`.LOG2` logs at `Seq = N + 1` replay on RW load even when the
    // primary hive reports a valid checksum and `Sequence1 == Sequence2 == N`.
    Ok(HiveBaseBlockCheck {
        dirty_checksum: !summary.checksum_valid,
        needs_log_recovery: !summary.checksum_valid || !summary.is_clean_sequence() || has_standard_log,
        warn_pending_txr,
    })
}

#[cfg(any(windows, test))]
pub(crate) fn final_path_within_volume_guid(final_path: &str, volume_guid: &str) -> bool {
    if final_path.is_empty() || final_path.contains('\0') {
        return false;
    }
    let Ok(expected_root) = normalize_win_volume_root(volume_guid) else {
        return false;
    };
    if !expected_root.starts_with(r"\\?\Volume{") {
        return false;
    }
    let Some(prefix) = final_path.get(..expected_root.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(&expected_root) {
        return false;
    }
    let tail = &final_path[expected_root.len()..];
    !tail.contains('/') && !tail.split('\\').any(|seg| seg == "..")
}

#[cfg(any(windows, test))]
pub(crate) const MAX_WIN_PATH_COMPONENTS: usize = 256;
// Windows WDK `winnt.h` / `ntifs.h` reparse tag and buffer constants.
#[cfg(any(windows, test))]
pub(crate) const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
#[cfg(any(windows, test))]
pub(crate) const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
#[cfg(any(windows, test))]
pub(crate) const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
#[cfg(any(windows, test))]
pub(crate) const WOF_CURRENT_VERSION: u32 = 1;
#[cfg(any(windows, test))]
pub(crate) const WOF_PROVIDER_FILE: u32 = 2;
#[cfg(any(windows, test))]
pub(crate) const REPARSE_TAG_NAME_SURROGATE_BIT: u32 = 0x2000_0000;
#[cfg(any(windows, test))]
pub(crate) const SYMLINK_FLAG_RELATIVE: u32 = 0x0000_0001;

// Windows 11 CompactOS marks individual OS boot files with `IO_REPARSE_TAG_WOF` (`0x8000_0017`)
// carrying `WOF_EXTERNAL_INFO { Version = 1, Provider = WOF_PROVIDER_FILE (2) }` at offset 8 of
// `REPARSE_DATA_BUFFER`; reject `WOF_PROVIDER_WIM` (1), `WOF_PROVIDER_CLOUD` (3), and other tags.
#[cfg(any(windows, test))]
pub(crate) fn is_allowed_compact_os_wof_reparse_buffer(buf: &[u8]) -> bool {
    if buf.len() < 16 || read_u32_le(buf, 0) != IO_REPARSE_TAG_WOF {
        return false;
    }
    let data_len = usize::from(read_u16_le(buf, 4));
    if data_len < 8 || 8usize.checked_add(data_len).is_none_or(|end| end > buf.len()) {
        return false;
    }
    read_u32_le(buf, 8) == WOF_CURRENT_VERSION && read_u32_le(buf, 12) == WOF_PROVIDER_FILE
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WinLocalPath {
    /// Canonical verbatim volume root with trailing backslash (`\\?\X:\` or `\\?\Volume{uuid}\`).
    pub(crate) root: String,
    /// Validated relative path components below `root`.
    pub(crate) components: Vec<String>,
}

#[cfg(any(windows, test))]
pub(crate) fn parse_win_local_abs_path(abs: &str, allow_bare_root: bool) -> io::Result<WinLocalPath> {
    if abs.is_empty() || abs.trim().is_empty() || abs.contains('\0') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "path must be non-empty and contain no NUL"));
    }

    let (root, rest) = if abs.starts_with(r"\\?\") {
        split_win_verbatim_root(abs, allow_bare_root)?
    } else {
        let norm = reject_unsafe_win_file_prefix(abs)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:#}")))?;
        let nb = norm.as_bytes();
        if nb.len() >= 3 && nb[0].is_ascii_alphabetic() && nb[1] == b':' && nb[2] == b'\\' {
            let drive = (nb[0] as char).to_ascii_uppercase();
            (format!(r"\\?\{drive}:\"), norm[3..].to_string())
        } else if nb.len() == 2 && nb[0].is_ascii_alphabetic() && nb[1] == b':' && allow_bare_root {
            let drive = (nb[0] as char).to_ascii_uppercase();
            (format!(r"\\?\{drive}:\"), String::new())
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid Windows local path {abs:?}: expected drive-letter or Volume{{uuid}} path"),
            ));
        }
    };

    let mut components = Vec::new();
    for seg in rest.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if let Err(reason) = validate_win_path_component(seg) {
            let kind = if seg.contains(':') { io::ErrorKind::PermissionDenied } else { io::ErrorKind::InvalidInput };
            return Err(io::Error::new(kind, format!("refusing invalid path segment {seg:?} in {abs:?}: {reason}")));
        }
        if components.len() >= MAX_WIN_PATH_COMPONENTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("path {abs:?} exceeds maximum depth of {MAX_WIN_PATH_COMPONENTS} components"),
            ));
        }
        components.push(seg.to_string());
    }

    if !allow_bare_root && components.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {abs:?} cannot be a bare volume root")));
    }

    Ok(WinLocalPath { root, components })
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedReparsePoint {
    Redirect(WinLocalPath),
    NonNameSurrogate(u32),
}

#[cfg(any(windows, test))]
fn decode_reparse_utf16(path_buf: &[u8], off: usize, len: usize) -> io::Result<String> {
    if len == 0 || !off.is_multiple_of(2) || !len.is_multiple_of(2) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid reparse point substitute name offset/length"));
    }
    let end = off
        .checked_add(len)
        .filter(|&e| e <= path_buf.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "reparse point substitute name out of bounds"))?;
    let units: Vec<u16> = path_buf[off..end].as_chunks::<2>().0.iter().map(|&p| u16::from_le_bytes(p)).collect();
    let s = String::from_utf16(&units)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "reparse point substitute name is invalid UTF-16"))?;
    if s.is_empty() || s.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reparse point substitute name is empty or contains NUL",
        ));
    }
    Ok(s)
}

#[cfg(any(windows, test))]
pub(crate) fn parse_reparse_data_buffer(
    buf: &[u8],
    parent_root: &str,
    parent_components: &[String],
) -> io::Result<ParsedReparsePoint> {
    if buf.len() < 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated reparse data buffer header"));
    }
    let tag = read_u32_le(buf, 0);
    let data_len = usize::from(read_u16_le(buf, 4));
    let payload_end = 8usize
        .checked_add(data_len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "reparse data length exceeds buffer"))?;
    let payload = &buf[8..payload_end];

    match tag {
        IO_REPARSE_TAG_MOUNT_POINT => {
            if payload.len() < 8 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated mount point reparse buffer"));
            }
            let sub_off = usize::from(read_u16_le(payload, 0));
            let sub_len = usize::from(read_u16_le(payload, 2));
            let sub = decode_reparse_utf16(&payload[8..], sub_off, sub_len)?;
            let Some(nt_tail) = sub.strip_prefix(r"\??\") else {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing mount point with non-\\??\\ target {sub:?}"),
                ));
            };
            let converted = format!(r"\\?\{nt_tail}");
            Ok(ParsedReparsePoint::Redirect(parse_win_local_abs_path(&converted, true)?))
        }
        IO_REPARSE_TAG_SYMLINK => {
            if payload.len() < 12 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated symlink reparse buffer"));
            }
            let sub_off = usize::from(read_u16_le(payload, 0));
            let sub_len = usize::from(read_u16_le(payload, 2));
            let flags = read_u32_le(payload, 8);
            let sub = decode_reparse_utf16(&payload[12..], sub_off, sub_len)?;
            if (flags & SYMLINK_FLAG_RELATIVE) != 0 {
                let norm = sub.replace('/', "\\");
                if norm.starts_with(r"\\") || norm.contains(':') {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing relative symlink with unsafe target {sub:?}"),
                    ));
                }
                let (mut comps, rel) = if let Some(rooted) = norm.strip_prefix('\\') {
                    (Vec::new(), rooted)
                } else {
                    (parent_components.to_vec(), norm.as_str())
                };
                for seg in rel.split('\\') {
                    if seg.is_empty() || seg == "." {
                        continue;
                    }
                    if seg == ".." {
                        if comps.pop().is_none() {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("refusing relative symlink {sub:?} escaping volume root"),
                            ));
                        }
                        continue;
                    }
                    if let Err(reason) = validate_win_path_component(seg) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("refusing relative symlink {sub:?} with invalid segment {seg:?}: {reason}"),
                        ));
                    }
                    if comps.len() >= MAX_WIN_PATH_COMPONENTS {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("relative symlink {sub:?} exceeds maximum depth"),
                        ));
                    }
                    comps.push(seg.to_string());
                }
                Ok(ParsedReparsePoint::Redirect(WinLocalPath { root: parent_root.to_string(), components: comps }))
            } else if let Some(nt_tail) = sub.strip_prefix(r"\??\") {
                let converted = format!(r"\\?\{nt_tail}");
                Ok(ParsedReparsePoint::Redirect(parse_win_local_abs_path(&converted, true)?))
            } else {
                let b = sub.as_bytes();
                if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/') {
                    Ok(ParsedReparsePoint::Redirect(parse_win_local_abs_path(&sub, true)?))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing absolute symlink with non-local target {sub:?}"),
                    ))
                }
            }
        }
        other if (other & REPARSE_TAG_NAME_SURROGATE_BIT) != 0 => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing unsupported name-surrogate reparse tag 0x{other:08X}"),
        )),
        other => Ok(ParsedReparsePoint::NonNameSurrogate(other)),
    }
}

#[cfg(any(windows, test))]
pub(crate) fn final_path_matches_verified_parent(
    final_path: &str,
    verified_parent: &str,
    expected_leaf: Option<&str>,
) -> bool {
    if final_path.is_empty() || final_path.contains('\0') || final_path.contains('/') {
        return false;
    }
    if verified_parent.is_empty() || verified_parent.contains('\0') || verified_parent.contains('/') {
        return false;
    }
    let Some((actual_parent, actual_leaf)) = final_path.rsplit_once('\\') else {
        return false;
    };
    if actual_leaf.is_empty() || actual_leaf == "." || actual_leaf == ".." {
        return false;
    }
    let expected_parent = verified_parent.trim_end_matches('\\');
    if expected_parent.is_empty() || !actual_parent.eq_ignore_ascii_case(expected_parent) {
        return false;
    }
    if let Some(exp) = expected_leaf
        && !exp.contains('~')
        && !actual_leaf.eq_ignore_ascii_case(exp)
        && actual_leaf.to_lowercase() != exp.to_lowercase()
    {
        return false;
    }
    true
}

#[cfg(any(windows, test))]
const DEFAULT_TRIM_CHUNK_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RzatTrimGeometry {
    pub(crate) granularity_bytes: u64,
    pub(crate) alignment_bytes: u64,
    pub(crate) max_bytes: Option<u64>,
}

#[cfg(any(windows, test))]
impl RzatTrimGeometry {
    pub(crate) fn aligned_interior(&self, offset: u64, len: u64) -> Option<(u64, u64)> {
        let gran = self.granularity_bytes;
        if len == 0 || gran == 0 {
            return None;
        }
        let end = offset.checked_add(len)?;
        if end <= self.alignment_bytes {
            return None;
        }
        let trim_start = if offset <= self.alignment_bytes {
            self.alignment_bytes
        } else {
            let rem = (offset - self.alignment_bytes) % gran;
            if rem == 0 { offset } else { offset.checked_add(gran - rem)? }
        };
        let trim_end = end - ((end - self.alignment_bytes) % gran);
        (trim_start < trim_end).then_some((trim_start, trim_end))
    }

    // Translates physical disk TRIM geometry into volume-relative coordinates for a single-extent
    // partition starting at `part_start`, keeping `(part_start + v)` on physical granularity boundaries.
    pub(crate) fn for_partition_offset(self, part_start: u64) -> Option<Self> {
        let gran = self.granularity_bytes;
        if gran == 0 {
            return None;
        }
        let alignment_bytes = if part_start <= self.alignment_bytes {
            self.alignment_bytes - part_start
        } else {
            let rem = (part_start - self.alignment_bytes) % gran;
            if rem == 0 { 0 } else { gran - rem }
        };
        Some(Self { granularity_bytes: gran, alignment_bytes, max_bytes: self.max_bytes })
    }

    pub(crate) fn chunk_cap_bytes(&self) -> u64 {
        if self.granularity_bytes == 0 {
            return 0;
        }
        let default_cap = DEFAULT_TRIM_CHUNK_BYTES.max(self.granularity_bytes);
        let raw_cap = self.max_bytes.map_or(default_cap, |m| m.min(default_cap));
        (raw_cap / self.granularity_bytes) * self.granularity_bytes
    }
}

#[cfg(any(windows, test))]
pub(crate) fn plan_ntfs_extend_sectors(
    volume_size: u64,
    bytes_per_sector: u32,
    bytes_per_cluster: u32,
    current_total_clusters: u64,
) -> anyhow::Result<Option<i64>> {
    ensure!(
        bytes_per_sector > 0
            && bytes_per_cluster >= bytes_per_sector
            && bytes_per_cluster.is_multiple_of(bytes_per_sector),
        "invalid NTFS volume geometry (bytes_per_sector={bytes_per_sector}, bytes_per_cluster={bytes_per_cluster})"
    );
    ensure!(current_total_clusters > 0, "invalid NTFS volume geometry (current_total_clusters=0)");

    let sectors_per_cluster = u64::from(bytes_per_cluster / bytes_per_sector);
    let target_total_sectors = volume_size / u64::from(bytes_per_sector);
    // NTFS reserves the final partition sector for the backup boot sector.
    let target_usable_sectors = target_total_sectors.saturating_sub(1);
    let target_clusters = target_usable_sectors / sectors_per_cluster;
    // Microsoft `FSCTL_EXTEND_VOLUME` requires at least one full cluster of growth.
    if target_clusters <= current_total_clusters {
        return Ok(None);
    }
    let new_sectors = i64::try_from(target_total_sectors)
        .with_context(|| format!("target sector count {target_total_sectors} exceeds i64::MAX"))?;
    Ok(Some(new_sectors))
}

#[cfg(any(windows, test))]
pub(crate) fn plan_non_ntfs_extend_sectors(volume_size: u64, logical_sector_size: u32) -> anyhow::Result<Option<i64>> {
    ensure!(logical_sector_size > 0, "invalid logical sector size 0");
    let total_sectors = volume_size / u64::from(logical_sector_size);
    if total_sectors == 0 {
        return Ok(None);
    }
    let new_sectors = i64::try_from(total_sectors)
        .with_context(|| format!("target sector count {total_sectors} exceeds i64::MAX"))?;
    Ok(Some(new_sectors))
}

#[cfg(test)]
pub(crate) mod test_mock {
    use std::collections::BTreeMap;

    use strata_blockio::hash::{GROUP_BLOCKS, HASH_ZERO, block_count, block_len, canonical_hash, group_hash};
    use strata_blockio::pipe::ReadOp;
    use strata_blockio::restore::{RestoreEvent, RestoreTransport};

    use super::DiskRestoreTransport;

    pub(crate) const TEST_BS: u32 = 65_536;

    pub(crate) struct MemPartTransport<'a> {
        pub(crate) data: &'a [u8],
        pub(crate) fail_mid_stream: bool,
    }

    impl<'a> MemPartTransport<'a> {
        pub(crate) fn new(data: &'a [u8]) -> Self {
            Self { data, fail_mid_stream: false }
        }

        fn l0(&self) -> Vec<[u8; 16]> {
            let bs = TEST_BS as usize;
            let n = block_count(self.data.len() as u64, TEST_BS) as usize;
            (0..n).map(|i| canonical_hash(&self.data[i * bs..((i + 1) * bs).min(self.data.len())])).collect()
        }
    }

    impl RestoreTransport for MemPartTransport<'_> {
        fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
            let l0 = self.l0();
            let s = start_index as usize;
            let c = count as usize;
            if level == 0 {
                Ok(l0[s..(s + c).min(l0.len())].to_vec())
            } else {
                let l1: Vec<[u8; 16]> = l0.chunks(GROUP_BLOCKS as usize).map(group_hash).collect();
                Ok(l1[s..(s + c).min(l1.len())].to_vec())
            }
        }

        fn stream_full(
            &mut self,
            on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
        ) -> strata_blockio::Result<()> {
            let sz = self.data.len() as u64;
            on_event(RestoreEvent::Ready { size_bytes: sz, block_size: TEST_BS })?;
            let l0 = self.l0();
            let bs = TEST_BS as usize;
            for (i, &h) in l0.iter().enumerate() {
                if self.fail_mid_stream && i == 1 {
                    return Err(strata_blockio::Error::Transport("injected mid-stream failure".into()));
                }
                let off = (i as u64) * u64::from(TEST_BS);
                if h == HASH_ZERO {
                    on_event(RestoreEvent::Op(ReadOp::Discard {
                        offset: off,
                        len: block_len(sz, TEST_BS, i as u64) as u64,
                    }))?;
                } else {
                    let chunk = self.data[i * bs..((i + 1) * bs).min(self.data.len())].to_vec();
                    on_event(RestoreEvent::Op(ReadOp::Extent { offset: off, hashes: vec![h], data: chunk }))?;
                }
            }
            Ok(())
        }

        fn stream_ranges(
            &mut self,
            ranges: &[(u64, u32)],
            on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
        ) -> strata_blockio::Result<()> {
            let sz = self.data.len() as u64;
            on_event(RestoreEvent::Ready { size_bytes: sz, block_size: TEST_BS })?;
            let l0 = self.l0();
            let bs = TEST_BS as usize;
            for &(start, count) in ranges {
                for i in 0..count {
                    if self.fail_mid_stream {
                        return Err(strata_blockio::Error::Transport("injected mid-stream delta failure".into()));
                    }
                    let b = (start + u64::from(i)) as usize;
                    let off = (b as u64) * u64::from(TEST_BS);
                    let h = l0[b];
                    if h == HASH_ZERO {
                        on_event(RestoreEvent::Op(ReadOp::Discard {
                            offset: off,
                            len: block_len(sz, TEST_BS, b as u64) as u64,
                        }))?;
                    } else {
                        let chunk = self.data[b * bs..((b + 1) * bs).min(self.data.len())].to_vec();
                        on_event(RestoreEvent::Op(ReadOp::Extent { offset: off, hashes: vec![h], data: chunk }))?;
                    }
                }
            }
            Ok(())
        }
    }

    pub(crate) struct MemDiskTransport {
        pub(crate) parts: BTreeMap<String, Vec<u8>>,
        pub(crate) fail_part: Option<String>,
    }

    impl MemDiskTransport {
        pub(crate) fn new(parts: BTreeMap<String, Vec<u8>>) -> Self {
            Self { parts, fail_part: None }
        }
    }

    impl DiskRestoreTransport for MemDiskTransport {
        type PartTransport<'a> = MemPartTransport<'a>;

        fn partition_transport(&mut self, part_name: &str) -> anyhow::Result<Self::PartTransport<'_>> {
            let data = self.parts.get(part_name).ok_or_else(|| anyhow::anyhow!("missing partition {part_name}"))?;
            let fail = self.fail_part.as_deref() == Some(part_name);
            Ok(MemPartTransport { data, fail_mid_stream: fail })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::test_mock::{MemDiskTransport, TEST_BS};
    use super::*;
    use crate::layout::{DISK_LAYOUT_VERSION, GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_WINRE, ONE_MIB, new_guid_v4};

    fn make_test_disk() -> (DiskLayout, MemDiskTransport) {
        let mut p1 = vec![0u8; ONE_MIB as usize];
        p1[..TEST_BS as usize].fill(0x11);
        p1[3 * TEST_BS as usize..4 * TEST_BS as usize].fill(0x22);

        let mut p2 = vec![0u8; (2 * ONE_MIB) as usize];
        p2[..TEST_BS as usize].fill(0xaa);
        p2[15 * TEST_BS as usize..16 * TEST_BS as usize].fill(0xbb);
        p2[31 * TEST_BS as usize..32 * TEST_BS as usize].fill(0xcc);

        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: 8 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some(new_guid_v4().unwrap()),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![
                PartitionRecord {
                    part_name: "p1_esp".into(),
                    partition_number: 1,
                    role: PartitionRole::Esp,
                    start_offset: ONE_MIB,
                    length_bytes: ONE_MIB,
                    filesystem: Some("FAT32".into()),
                    gpt_type_guid: Some(GPT_TYPE_ESP),
                    gpt_part_guid: Some(new_guid_v4().unwrap()),
                    gpt_attributes: 0,
                    gpt_name: "EFI".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p2_os".into(),
                    partition_number: 2,
                    role: PartitionRole::WindowsOs,
                    start_offset: 2 * ONE_MIB,
                    length_bytes: 2 * ONE_MIB,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                    gpt_part_guid: Some(new_guid_v4().unwrap()),
                    gpt_attributes: 0,
                    gpt_name: "Windows".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
            ],
        };
        let mut parts = BTreeMap::new();
        parts.insert("p1_esp".into(), p1);
        parts.insert("p2_os".into(), p2);
        (layout, MemDiskTransport::new(parts))
    }

    #[test]
    fn full_restore_to_larger_disk_fresh_guids_verify_and_delta_rollback() {
        let (layout, mut transport) = make_test_disk();
        let tmp = tempfile::tempfile().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let target_size = 16 * ONE_MIB;
        let mut backend = FileDiskBackend::new(tmp, target_size, 512, Arc::clone(&cancel)).unwrap();

        let opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: true,
            keep_guids: false,
            run_post_restore: false,
        };
        let stats = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel).unwrap();
        assert_eq!(stats.partitions_restored, 2);
        assert_ne!(stats.applied_layout.disk_guid, layout.disk_guid);
        assert_eq!(stats.applied_layout.disk_size_bytes, target_size);
        assert!(stats.total_verify.is_some());
        assert_eq!(stats.total_verify.unwrap().bytes_checked, 3 * ONE_MIB);

        // Verify on-disk primary + backup GPT headers and CRC32s parse cleanly at the larger target size.
        let parsed = backend.existing_layout().unwrap();
        assert_eq!(parsed.disk_guid, stats.applied_layout.disk_guid);
        assert_eq!(parsed.disk_size_bytes, target_size);
        assert_eq!(parsed.partitions.len(), 2);

        // Verify exact partition bytes on disk.
        let mut got_p2 = vec![0u8; (2 * ONE_MIB) as usize];
        read_exact_at(&backend.file, 2 * ONE_MIB, &mut got_p2).unwrap();
        assert_eq!(got_p2, transport.parts["p2_os"]);

        // Delta rollback: mutate one block in p2_os, run Delta restore with --verify, confirm only 1 block written.
        write_all_at(&backend.file, 2 * ONE_MIB + 5 * u64::from(TEST_BS), &vec![0x55u8; TEST_BS as usize]).unwrap();
        let delta_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Delta,
            verify: true,
            keep_guids: false,
            run_post_restore: false,
        };
        let dstats = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).unwrap();
        assert_eq!(dstats.total_restore.blocks_written, 0);
        assert_eq!(dstats.total_restore.blocks_discarded, 1);
        assert!(dstats.total_restore.blocks_unchanged > 0);
        // Delta keeps existing GUIDs untouched.
        assert_eq!(dstats.applied_layout.disk_guid, parsed.disk_guid);

        // Corrupt one non-zero block and confirm Delta fetches exactly 1 block.
        write_all_at(&backend.file, 2 * ONE_MIB, &vec![0x77u8; TEST_BS as usize]).unwrap();
        let dstats2 = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).unwrap();
        assert_eq!(dstats2.total_restore.blocks_written, 1);

        // Mismatched partition offsets must fail loudly in Delta mode.
        let mut shifted = layout.clone();
        shifted.partitions[1].start_offset += ONE_MIB;
        assert!(DiskRestoreEngine::restore(&mut backend, &mut transport, &shifted, &delta_opts, &cancel).is_err());

        // Mismatched partition type GUID at identical offset/length must also fail in Delta mode.
        let mut wrong_type = layout.clone();
        wrong_type.partitions[1].gpt_type_guid = Some(GPT_TYPE_WINRE);
        wrong_type.partitions[1].role = PartitionRole::WinRe;
        assert!(DiskRestoreEngine::restore(&mut backend, &mut transport, &wrong_type, &delta_opts, &cancel).is_err());
    }

    #[test]
    fn mbr_delta_restore_verifies_bootable_flag() {
        let mut p1 = vec![0u8; ONE_MIB as usize];
        p1[..TEST_BS as usize].fill(0x11);
        let mut p2 = vec![0u8; (2 * ONE_MIB) as usize];
        p2[..TEST_BS as usize].fill(0xaa);

        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Mbr,
            disk_size_bytes: 8 * ONE_MIB,
            logical_sector_size: 512,
            physical_sector_size: 512,
            disk_guid: None,
            mbr_signature: Some(0x1234_5678),
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![
                PartitionRecord {
                    part_name: "p1_data".into(),
                    partition_number: 1,
                    role: PartitionRole::Data,
                    start_offset: ONE_MIB,
                    length_bytes: ONE_MIB,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: None,
                    gpt_part_guid: None,
                    gpt_attributes: 0,
                    gpt_name: String::new(),
                    mbr_type: Some(0x07),
                    mbr_bootable: true,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p2_os".into(),
                    partition_number: 2,
                    role: PartitionRole::WindowsOs,
                    start_offset: 2 * ONE_MIB,
                    length_bytes: 2 * ONE_MIB,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: None,
                    gpt_part_guid: None,
                    gpt_attributes: 0,
                    gpt_name: String::new(),
                    mbr_type: Some(0x07),
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
            ],
        };
        let mut parts = BTreeMap::new();
        parts.insert("p1_data".into(), p1);
        parts.insert("p2_os".into(), p2);
        let mut transport = MemDiskTransport::new(parts);

        let cancel = Arc::new(AtomicBool::new(false));
        let mut backend =
            FileDiskBackend::new(tempfile::tempfile().unwrap(), 8 * ONE_MIB, 512, Arc::clone(&cancel)).unwrap();
        let full_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: false,
            keep_guids: true,
            run_post_restore: false,
        };
        DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &full_opts, &cancel).unwrap();

        let delta_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Delta,
            verify: true,
            keep_guids: false,
            run_post_restore: false,
        };

        write_all_at(&backend.file, 2 * ONE_MIB, &vec![0x77u8; TEST_BS as usize]).unwrap();
        let dstats = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).unwrap();
        assert_eq!(dstats.total_restore.blocks_written, 1);

        let mut cleared = layout.clone();
        cleared.partitions[0].mbr_bootable = false;
        backend.write_partition_tables(&cleared).unwrap();
        let err = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel)
            .expect_err("Delta must refuse when active flag is cleared");
        assert!(format!("{err:#}").contains("active/bootable"), "{err:#}");

        let mut moved = layout.clone();
        moved.partitions[0].mbr_bootable = false;
        moved.partitions[1].mbr_bootable = true;
        backend.write_partition_tables(&moved).unwrap();
        let err = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel)
            .expect_err("Delta must refuse when active flag moved to another partition");
        assert!(format!("{err:#}").contains("active/bootable"), "{err:#}");

        let mut dup_matched = layout.clone();
        dup_matched.partitions[1].mbr_bootable = true;
        backend.write_partition_tables(&dup_matched).unwrap();
        let err = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel)
            .expect_err("Delta must refuse when active flag is duplicated on a matched partition");
        assert!(format!("{err:#}").contains("active/bootable"), "{err:#}");

        let mut extra_active = layout.clone();
        extra_active.partitions.push(PartitionRecord {
            part_name: "p3_data".into(),
            partition_number: 3,
            role: PartitionRole::Data,
            start_offset: 4 * ONE_MIB,
            length_bytes: ONE_MIB,
            filesystem: Some("NTFS".into()),
            gpt_type_guid: None,
            gpt_part_guid: None,
            gpt_attributes: 0,
            gpt_name: String::new(),
            mbr_type: Some(0x07),
            mbr_bootable: true,
            backup_volume_guid: None,
        });
        backend.write_partition_tables(&extra_active).unwrap();
        let err = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel)
            .expect_err("Delta must refuse when an extra unmatched MBR partition carries active flag");
        let msg = format!("{err:#}");
        assert!(msg.contains("active/bootable") && msg.contains("full restore"), "{msg}");

        extra_active.partitions[2].mbr_bootable = false;
        backend.write_partition_tables(&extra_active).unwrap();
        DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).unwrap();
    }

    #[test]
    fn verify_detects_on_disk_corruption() {
        struct CorruptOnFlush {
            inner: FileDiskBackend,
            corrupt_offset: u64,
        }

        impl RawDiskBackend for CorruptOnFlush {
            type PartitionTarget<'a> = PartitionSliceTarget<'a, FileDiskBackend>;
            fn disk_size_bytes(&self) -> u64 {
                self.inner.disk_size_bytes()
            }
            fn logical_sector_size(&self) -> u32 {
                self.inner.logical_sector_size()
            }
            fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
                self.inner.existing_layout()
            }
            fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
                self.inner.wipe_partition_tables()
            }
            fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
                self.inner.partition_target(part)
            }
            fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
                self.inner.write_partition_tables(layout)
            }
            fn flush(&mut self) -> anyhow::Result<()> {
                write_all_at(&self.inner.file, self.corrupt_offset, &[0xff])?;
                self.inner.flush()
            }
        }

        let (layout, mut transport) = make_test_disk();
        let cancel = Arc::new(AtomicBool::new(false));
        let inner = FileDiskBackend::new(tempfile::tempfile().unwrap(), 8 * ONE_MIB, 512, Arc::clone(&cancel)).unwrap();
        let mut backend = CorruptOnFlush { inner, corrupt_offset: 2 * ONE_MIB + 123 };
        let opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: true,
            keep_guids: false,
            run_post_restore: false,
        };
        let err = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel)
            .expect_err("verify must catch on-disk bit flip");
        assert!(format!("{err:#}").contains("verification mismatch"), "{err:#}");
        assert!(backend.existing_layout().is_err(), "failed verify in Full mode must leave partition tables wiped");
    }

    #[test]
    fn mid_write_failure_leaves_gpt_wiped() {
        let (layout, mut transport) = make_test_disk();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut backend =
            FileDiskBackend::new(tempfile::tempfile().unwrap(), 8 * ONE_MIB, 512, Arc::clone(&cancel)).unwrap();

        // Seed a valid pre-existing GPT on the target disk first.
        backend.write_partition_tables(&layout).unwrap();
        assert!(backend.existing_layout().is_ok());

        transport.fail_part = Some("p2_os".into());
        let opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: false,
            keep_guids: false,
            run_post_restore: false,
        };
        assert!(DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel).is_err());
        assert!(backend.existing_layout().is_err(), "failed full restore must leave partition tables wiped");
    }

    #[test]
    fn full_and_delta_restore_skip_cbt_store_data_and_recreate_zeroed() {
        let (mut layout, mut transport) = make_test_disk();
        let orig_store_guid = new_guid_v4().unwrap();
        layout.partitions.push(PartitionRecord {
            part_name: "p3_cbtstore".into(),
            partition_number: 3,
            role: PartitionRole::StrataCbtStore,
            start_offset: 4 * ONE_MIB,
            length_bytes: ONE_MIB,
            filesystem: None,
            gpt_type_guid: Some(crate::layout::STRATA_CBT_STORE_TYPE_GUID),
            gpt_part_guid: Some(orig_store_guid),
            gpt_attributes: 0,
            gpt_name: "StrataCBT".into(),
            mbr_type: None,
            mbr_bootable: false,
            backup_volume_guid: None,
        });
        // Note: `transport.parts` intentionally has NO "p3_cbtstore" entry.

        let cancel = Arc::new(AtomicBool::new(false));
        let mut backend =
            FileDiskBackend::new(tempfile::tempfile().unwrap(), 8 * ONE_MIB, 512, Arc::clone(&cancel)).unwrap();
        // Pre-fill the CBT store range with non-zero stale bytes to prove Full restore zeroes it.
        write_all_at(&backend.file, 4 * ONE_MIB, &vec![0xABu8; ONE_MIB as usize]).unwrap();

        let full_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: true,
            keep_guids: false,
            run_post_restore: false,
        };
        let stats = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &full_opts, &cancel).unwrap();
        assert_eq!(stats.partitions_restored, 2);
        assert_eq!(stats.total_verify.unwrap().bytes_checked, 3 * ONE_MIB);

        let parsed = backend.existing_layout().unwrap();
        assert_eq!(parsed.partitions.len(), 3);
        let store_part = parsed.partitions.iter().find(|p| p.role == PartitionRole::StrataCbtStore).unwrap();
        assert_eq!(store_part.gpt_type_guid, Some(crate::layout::STRATA_CBT_STORE_TYPE_GUID));
        assert_ne!(store_part.gpt_part_guid, Some(orig_store_guid));
        assert_eq!(store_part.start_offset, 4 * ONE_MIB);
        assert_eq!(store_part.length_bytes, ONE_MIB);

        let mut store_bytes = vec![0xffu8; ONE_MIB as usize];
        read_exact_at(&backend.file, 4 * ONE_MIB, &mut store_bytes).unwrap();
        assert!(store_bytes.iter().all(|&b| b == 0), "Full restore must zero recreated StrataCbtStore partition");

        // Delta restore must zero co-resident StrataCbtStore partitions (even if absent from the
        // older snapshot layout) without invoking transport so stale VALID_SHUTDOWN slots cannot survive.
        write_all_at(&backend.file, 4 * ONE_MIB, &vec![0x5Au8; ONE_MIB as usize]).unwrap();
        let delta_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Delta,
            verify: true,
            keep_guids: false,
            run_post_restore: false,
        };
        let dstats = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).unwrap();
        assert_eq!(dstats.partitions_restored, 2);
        read_exact_at(&backend.file, 4 * ONE_MIB, &mut store_bytes).unwrap();
        assert!(store_bytes.iter().all(|&b| b == 0), "Delta restore must zero co-resident StrataCbtStore partition");

        // Also verify when the snapshot layout pre-dates the StrataCbtStore partition on disk.
        let mut older_layout = layout.clone();
        older_layout.partitions.retain(|p| p.role.has_backup_data());
        write_all_at(&backend.file, 4 * ONE_MIB, &[0xC3u8; 4096]).unwrap();
        let dstats2 =
            DiskRestoreEngine::restore(&mut backend, &mut transport, &older_layout, &delta_opts, &cancel).unwrap();
        assert_eq!(dstats2.partitions_restored, 2);
        let mut head = [0xffu8; 4096];
        read_exact_at(&backend.file, 4 * ONE_MIB, &mut head).unwrap();
        assert!(head.iter().all(|&b| b == 0), "Delta restore must zero existing StrataCbtStore absent from snapshot");

        // Even when a subsequent partition delta restore fails mid-stream, StrataCbtStore must
        // ALREADY be zeroed and flushed before any delta extents are written.
        write_all_at(&backend.file, 4 * ONE_MIB, &vec![0xE5u8; ONE_MIB as usize]).unwrap();
        write_all_at(&backend.file, 2 * ONE_MIB, &vec![0x77u8; TEST_BS as usize]).unwrap();
        transport.fail_part = Some("p2_os".into());
        assert!(DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).is_err());
        transport.fail_part = None;
        read_exact_at(&backend.file, 4 * ONE_MIB, &mut store_bytes).unwrap();
        assert!(
            store_bytes.iter().all(|&b| b == 0),
            "StrataCbtStore must be zeroed BEFORE restore_delta so failed Delta restores cannot leave stale slots"
        );

        // Delta mode must refuse restoring a backup-data partition onto a target StrataCbtStore slot.
        let mut bad_layout = layout.clone();
        bad_layout.partitions[2].role = PartitionRole::Data;
        bad_layout.partitions[2].gpt_type_guid = Some(GPT_TYPE_BASIC_DATA);
        let err = DiskRestoreEngine::restore(&mut backend, &mut transport, &bad_layout, &delta_opts, &cancel)
            .expect_err("Delta restore must not match a target StrataCbtStore partition as backup data");
        assert!(format!("{err:#}").contains("delta restore refused"), "{err:#}");
    }

    #[test]
    fn delta_restore_invalidates_cbt_store_slots_lower_seq_first_with_flushes() {
        use crate::cbt_ioctl::{STRATA_STORE_STATE_VALID_SHUTDOWN, build_consumed_slot_header};

        #[derive(Debug, PartialEq, Eq)]
        enum DiskOp {
            Write(u64, usize),
            Zero(u64, u64),
            Flush,
        }

        struct TraceBackend {
            inner: FileDiskBackend,
            ops: Vec<DiskOp>,
        }

        impl RawDiskSliceIo for TraceBackend {
            fn is_cancelled(&self) -> bool {
                self.inner.is_cancelled()
            }
            fn read_disk_slice(&mut self, disk_offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
                self.inner.read_disk_slice(disk_offset, buf)
            }
            fn write_disk_slice(&mut self, disk_offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
                self.ops.push(DiskOp::Write(disk_offset, data.len()));
                self.inner.write_disk_slice(disk_offset, data)
            }
            fn zero_disk_slice(&mut self, disk_offset: u64, len: u64, delta: bool) -> strata_blockio::Result<()> {
                self.ops.push(DiskOp::Zero(disk_offset, len));
                self.inner.zero_disk_slice(disk_offset, len, delta)
            }
        }

        impl RawDiskBackend for TraceBackend {
            type PartitionTarget<'a> = PartitionSliceTarget<'a, Self>;
            fn disk_size_bytes(&self) -> u64 {
                self.inner.disk_size_bytes()
            }
            fn logical_sector_size(&self) -> u32 {
                self.inner.logical_sector_size()
            }
            fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
                self.inner.existing_layout()
            }
            fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
                self.inner.wipe_partition_tables()
            }
            fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
                let size = self.inner.disk_size_bytes();
                PartitionSliceTarget::open(self, size, part)
            }
            fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
                self.inner.write_partition_tables(layout)
            }
            fn flush(&mut self) -> anyhow::Result<()> {
                self.ops.push(DiskOp::Flush);
                self.inner.flush()
            }
        }

        let (mut layout, mut transport) = make_test_disk();
        let store_guid = new_guid_v4().unwrap();
        let store_start = 4 * ONE_MIB;
        let store_len = ONE_MIB;
        let (slot_a_rel, slot_b_rel) = store_slot_header_offsets(store_len).unwrap();
        let slot_a_off = store_start + slot_a_rel;
        let slot_b_off = store_start + slot_b_rel;
        layout.partitions.push(PartitionRecord {
            part_name: "p3_cbtstore".into(),
            partition_number: 3,
            role: PartitionRole::StrataCbtStore,
            start_offset: store_start,
            length_bytes: store_len,
            filesystem: None,
            gpt_type_guid: Some(crate::layout::STRATA_CBT_STORE_TYPE_GUID),
            gpt_part_guid: Some(store_guid),
            gpt_attributes: 0,
            gpt_name: "StrataCBT".into(),
            mbr_type: None,
            mbr_bootable: false,
            backup_volume_guid: None,
        });

        let cancel = Arc::new(AtomicBool::new(false));
        let inner = FileDiskBackend::new(tempfile::tempfile().unwrap(), 8 * ONE_MIB, 512, Arc::clone(&cancel)).unwrap();
        let mut backend = TraceBackend { inner, ops: Vec::new() };
        let full_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: false,
            keep_guids: true,
            run_post_restore: false,
        };
        DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &full_opts, &cancel).unwrap();

        let make_valid_shutdown = |seq: u64| {
            let mut hdr = build_consumed_slot_header(store_guid, seq);
            hdr[16..20].copy_from_slice(&STRATA_STORE_STATE_VALID_SHUTDOWN.to_le_bytes());
            hdr
        };

        // Case 1: Dual VALID_SHUTDOWN (Slot A seq 10, Slot B seq 9) + 1 dirty p2_os block.
        // Slot B (seq 9) MUST be zeroed + flushed strictly before Slot A (seq 10), strictly
        // before full linear zeroing, and strictly before any Delta data write.
        write_all_at(&backend.inner.file, slot_a_off, &make_valid_shutdown(10)).unwrap();
        write_all_at(&backend.inner.file, slot_b_off, &make_valid_shutdown(9)).unwrap();
        write_all_at(&backend.inner.file, 2 * ONE_MIB, &vec![0x77u8; TEST_BS as usize]).unwrap();
        backend.ops.clear();

        let delta_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Delta,
            verify: false,
            keep_guids: false,
            run_post_restore: false,
        };
        DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).unwrap();
        assert_eq!(
            backend.ops,
            vec![
                DiskOp::Write(slot_b_off, STRATA_STORE_PAGE_SIZE),
                DiskOp::Flush,
                DiskOp::Write(slot_a_off, STRATA_STORE_PAGE_SIZE),
                DiskOp::Flush,
                DiskOp::Zero(store_start, store_len),
                DiskOp::Flush,
                DiskOp::Write(2 * ONE_MIB, TEST_BS as usize),
                DiskOp::Flush,
            ]
        );
        let mut store_bytes = vec![0xffu8; store_len as usize];
        read_exact_at(&backend.inner.file, store_start, &mut store_bytes).unwrap();
        assert!(store_bytes.iter().all(|&b| b == 0));

        // Case 2: Slot A = CONSUMED (seq 5), Slot B = VALID_SHUTDOWN (seq 4).
        // Slot B MUST be zeroed + flushed strictly before linear zeroing touches Slot A.
        write_all_at(&backend.inner.file, slot_a_off, &build_consumed_slot_header(store_guid, 5)).unwrap();
        write_all_at(&backend.inner.file, slot_b_off, &make_valid_shutdown(4)).unwrap();
        backend.ops.clear();

        DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).unwrap();
        assert_eq!(
            backend.ops,
            vec![
                DiskOp::Write(slot_b_off, STRATA_STORE_PAGE_SIZE),
                DiskOp::Flush,
                DiskOp::Zero(store_start, store_len),
                DiskOp::Flush,
                DiskOp::Flush,
            ]
        );
        read_exact_at(&backend.inner.file, store_start, &mut store_bytes).unwrap();
        assert!(store_bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn delta_restore_post_restore_preserves_snapshot_roles_and_on_disk_guids() {
        struct RecordingBackend {
            inner: FileDiskBackend,
            post_restore_layout: Option<DiskLayout>,
        }

        impl RawDiskBackend for RecordingBackend {
            type PartitionTarget<'a> = PartitionSliceTarget<'a, FileDiskBackend>;
            fn disk_size_bytes(&self) -> u64 {
                self.inner.disk_size_bytes()
            }
            fn logical_sector_size(&self) -> u32 {
                self.inner.logical_sector_size()
            }
            fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
                self.inner.existing_layout()
            }
            fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
                self.inner.wipe_partition_tables()
            }
            fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
                self.inner.partition_target(part)
            }
            fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
                self.inner.write_partition_tables(layout)
            }
            fn flush(&mut self) -> anyhow::Result<()> {
                self.inner.flush()
            }
            fn post_restore_os(&mut self, layout: &DiskLayout, _cancel: &AtomicBool) -> anyhow::Result<()> {
                self.post_restore_layout = Some(layout.clone());
                Ok(())
            }
        }

        let (layout, mut transport) = make_test_disk();
        let cancel = Arc::new(AtomicBool::new(false));
        let inner = FileDiskBackend::new(tempfile::tempfile().unwrap(), 8 * ONE_MIB, 512, Arc::clone(&cancel)).unwrap();
        let mut backend = RecordingBackend { inner, post_restore_layout: None };

        // Seed target with fresh on-disk GUIDs via Full restore (no post-restore yet).
        let full_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: false,
            keep_guids: false,
            run_post_restore: false,
        };
        let fstats = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &full_opts, &cancel).unwrap();
        assert!(backend.post_restore_layout.is_none());
        assert_ne!(fstats.applied_layout.disk_guid, layout.disk_guid);
        assert!(backend.existing_layout().unwrap().partitions.iter().all(|p| p.role != PartitionRole::WindowsOs));

        // Delta with run_post_restore=true passes snapshot roles to post_restore_os while
        // reporting the preserved on-disk GUIDs in stats.applied_layout.
        let delta_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Delta,
            verify: false,
            keep_guids: false,
            run_post_restore: true,
        };
        let dstats = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).unwrap();
        let post = backend.post_restore_layout.take().expect("Delta with run_post_restore must call post_restore_os");
        assert!(post.partitions.iter().any(|p| p.role == PartitionRole::WindowsOs));
        assert!(post.partitions.iter().any(|p| p.role == PartitionRole::Esp));
        assert_eq!(dstats.applied_layout.disk_guid, fstats.applied_layout.disk_guid);
        assert_ne!(dstats.applied_layout.disk_guid, layout.disk_guid);

        // Delta with run_post_restore=false skips post_restore_os.
        let skip_opts = DiskRestoreOptions { run_post_restore: false, ..delta_opts };
        DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &skip_opts, &cancel).unwrap();
        assert!(backend.post_restore_layout.is_none());
    }

    #[test]
    fn finish_restore_lifecycle_ordering_and_cancel_skip() {
        #[derive(Debug, PartialEq, Eq)]
        enum Event {
            Wipe,
            WriteTables,
            Flush,
            FinishRestore(DiskRestoreMode),
            PostRestoreOs,
        }

        struct LifecycleBackend {
            inner: FileDiskBackend,
            events: Vec<Event>,
            cancel_on_flush: Option<Arc<AtomicBool>>,
        }

        impl RawDiskBackend for LifecycleBackend {
            type PartitionTarget<'a> = PartitionSliceTarget<'a, FileDiskBackend>;
            fn disk_size_bytes(&self) -> u64 {
                self.inner.disk_size_bytes()
            }
            fn logical_sector_size(&self) -> u32 {
                self.inner.logical_sector_size()
            }
            fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
                self.inner.existing_layout()
            }
            fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
                self.events.push(Event::Wipe);
                self.inner.wipe_partition_tables()
            }
            fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
                self.inner.partition_target(part)
            }
            fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
                self.events.push(Event::WriteTables);
                self.inner.write_partition_tables(layout)
            }
            fn flush(&mut self) -> anyhow::Result<()> {
                self.events.push(Event::Flush);
                self.inner.flush()?;
                if let Some(flag) = self.cancel_on_flush.take() {
                    flag.store(true, Ordering::SeqCst);
                }
                Ok(())
            }
            fn finish_restore(&mut self, mode: DiskRestoreMode) -> anyhow::Result<()> {
                self.events.push(Event::FinishRestore(mode));
                Ok(())
            }
            fn post_restore_os(&mut self, _layout: &DiskLayout, _cancel: &AtomicBool) -> anyhow::Result<()> {
                self.events.push(Event::PostRestoreOs);
                Ok(())
            }
        }

        let (layout, mut transport) = make_test_disk();
        let cancel = Arc::new(AtomicBool::new(false));
        let inner = FileDiskBackend::new(tempfile::tempfile().unwrap(), 8 * ONE_MIB, 512, Arc::clone(&cancel)).unwrap();
        let mut backend = LifecycleBackend { inner, events: Vec::new(), cancel_on_flush: None };

        // Full + post-restore: Wipe -> Flush -> WriteTables -> Flush -> FinishRestore(Full) -> PostRestoreOs.
        let full_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: false,
            keep_guids: false,
            run_post_restore: true,
        };
        DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &full_opts, &cancel).unwrap();
        assert_eq!(
            backend.events,
            vec![
                Event::Wipe,
                Event::Flush,
                Event::WriteTables,
                Event::Flush,
                Event::FinishRestore(DiskRestoreMode::Full),
                Event::PostRestoreOs,
            ]
        );

        // Delta + verify + post-restore: Flush -> FinishRestore(Delta) -> PostRestoreOs.
        backend.events.clear();
        let delta_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Delta,
            verify: true,
            keep_guids: false,
            run_post_restore: true,
        };
        DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &delta_opts, &cancel).unwrap();
        assert_eq!(
            backend.events,
            vec![Event::Flush, Event::FinishRestore(DiskRestoreMode::Delta), Event::PostRestoreOs]
        );

        // Delta + --no-bcd (run_post_restore=false): FinishRestore(Delta) still runs without PostRestoreOs.
        backend.events.clear();
        let no_bcd_opts = DiskRestoreOptions { run_post_restore: false, verify: false, ..delta_opts };
        DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &no_bcd_opts, &cancel).unwrap();
        assert_eq!(backend.events, vec![Event::Flush, Event::FinishRestore(DiskRestoreMode::Delta)]);

        // Cancel tripped right before finish_restore must skip FinishRestore and PostRestoreOs.
        backend.events.clear();
        backend.cancel_on_flush = Some(Arc::clone(&cancel));
        assert!(DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &no_bcd_opts, &cancel).is_err());
        assert_eq!(backend.events, vec![Event::Flush]);
        cancel.store(false, Ordering::SeqCst);

        // Mid-stream transport error must skip FinishRestore and PostRestoreOs.
        backend.events.clear();
        transport.fail_part = Some("p2_os".into());
        assert!(DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &full_opts, &cancel).is_err());
        assert!(!backend.events.contains(&Event::FinishRestore(DiskRestoreMode::Full)));
        assert!(!backend.events.contains(&Event::PostRestoreOs));
    }

    #[test]
    fn has_win_device_prefix_matches_win32_nt_and_forward_slash_forms() {
        for dev in [
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{11111111-2222-3333-4444-555555555555}\",
            "//./PhysicalDrive0",
            "//./C:",
            "//?/Volume{11111111-2222-3333-4444-555555555555}",
            "//?/GLOBALROOT/Device/Harddisk0/DR0",
            r"\??\PhysicalDrive0",
            "/??/PhysicalDrive0",
            r"  \/.\PhysicalDrive1  ",
            r"\\.\GLOBALROOT\Device\HarddiskVolume1",
        ] {
            assert!(has_win_device_prefix(dev), "expected device prefix for {dev:?}");
        }

        for non_dev in [
            "",
            "//.",
            r"\\.",
            "/?/disk.img",
            "C:\\backups\\disk.img",
            "D:/images/vol.img",
            "/tmp/disk.img",
            "//server/share/disk.img",
            "./disk.img",
            "PhysicalDrive0",
        ] {
            assert!(!has_win_device_prefix(non_dev), "unexpected device prefix for {non_dev:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_restore_target_creates_0600_and_preserves_existing_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));

        let fresh = dir.path().join("fresh.img");
        let mut target = FileRestoreTarget::new(&fresh, Arc::clone(&cancel));
        target.prepare(65_536, false).unwrap();
        target.finish(65_536).unwrap();
        assert_eq!(std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o600);

        let existing = dir.path().join("existing.img");
        std::fs::write(&existing, [0u8; 65_536]).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o640)).unwrap();
        let mut target2 = FileRestoreTarget::new(&existing, cancel);
        target2.prepare(65_536, false).unwrap();
        target2.finish(65_536).unwrap();
        assert_eq!(std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777, 0o640);
    }

    #[cfg(unix)]
    #[test]
    fn file_restore_target_refuses_leaf_symlink_without_truncating_target() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));

        let victim = dir.path().join("victim.bin");
        let original = b"precious-untouched-target-payload";
        std::fs::write(&victim, original).unwrap();

        let link = dir.path().join("link.img");
        symlink(&victim, &link).unwrap();

        for delta in [false, true] {
            let mut target = FileRestoreTarget::new(&link, Arc::clone(&cancel));
            assert!(target.prepare(65_536, delta).is_err(), "expected symlink refusal for delta={delta}");
            assert_eq!(std::fs::read(&victim).unwrap(), original, "symlink target was modified/truncated!");
        }

        let dangling_dst = dir.path().join("must-not-exist.bin");
        let dangling_link = dir.path().join("dangling.img");
        symlink(&dangling_dst, &dangling_link).unwrap();
        let mut target_dangling = FileRestoreTarget::new(&dangling_link, Arc::clone(&cancel));
        assert!(target_dangling.prepare(65_536, false).is_err());
        assert!(!dangling_dst.exists(), "dangling symlink target must not be created");

        // Regular files preserve full (truncate + zero-extend) vs delta (in-place) semantics.
        let reg = dir.path().join("regular.img");
        std::fs::write(&reg, [0xAA; 128]).unwrap();
        let mut t_delta = FileRestoreTarget::new(&reg, Arc::clone(&cancel));
        t_delta.prepare(64, true).unwrap();
        let mut probe = [0u8; 64];
        t_delta.read_padded(0, &mut probe).unwrap();
        assert_eq!(probe, [0xAA; 64]);

        let mut t_full = FileRestoreTarget::new(&reg, cancel);
        t_full.prepare(64, false).unwrap();
        t_full.read_padded(0, &mut probe).unwrap();
        assert_eq!(probe, [0u8; 64]);
        assert_eq!(std::fs::metadata(&reg).unwrap().len(), 64);
    }

    #[test]
    fn win_reparse_buffer_and_verified_parent_checks() {
        fn build_reparse(tag: u32, flags: Option<u32>, sub: &str) -> Vec<u8> {
            let sub_bytes: Vec<u8> = sub.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let hdr_extra = if flags.is_some() { 12usize } else { 8usize };
            let data_len = hdr_extra + sub_bytes.len();
            let mut buf = Vec::with_capacity(8 + data_len);
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&(data_len as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&(sub_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            if let Some(f) = flags {
                buf.extend_from_slice(&f.to_le_bytes());
            }
            buf.extend_from_slice(&sub_bytes);
            buf
        }

        let guid = "1234abcd-5678-90ab-cdef-1234567890ab";
        let vol_root = format!(r"\\?\Volume{{{guid}}}\");
        assert_eq!(
            parse_win_local_abs_path(r"d:\VMs\out.img", false).unwrap(),
            WinLocalPath { root: r"\\?\D:\".into(), components: vec!["VMs".into(), "out.img".into()] }
        );
        assert_eq!(
            parse_win_local_abs_path(&format!("{vol_root}VMs\\out.img"), false).unwrap(),
            WinLocalPath { root: vol_root.clone(), components: vec!["VMs".into(), "out.img".into()] }
        );
        for bad in [
            r"\\server\share\out.img",
            r"\\?\UNC\server\share\out.img",
            r"\\.\PhysicalDrive0",
            r"\\?\Pipe\strata-svc",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\a",
            r"\??\C:\out.img",
            r"\\?\D:\VMs\..\out.img",
            r"D:\VMs\out.img:ads",
            r"D:\",
        ] {
            assert!(parse_win_local_abs_path(bad, false).is_err(), "expected rejection for {bad:?}");
        }

        let mp_vol = build_reparse(IO_REPARSE_TAG_MOUNT_POINT, None, &format!(r"\??\Volume{{{guid}}}\"));
        assert_eq!(
            parse_reparse_data_buffer(&mp_vol, r"\\?\C:\", &[]).unwrap(),
            ParsedReparsePoint::Redirect(WinLocalPath { root: vol_root.clone(), components: vec![] })
        );
        let mp_junc = build_reparse(IO_REPARSE_TAG_MOUNT_POINT, None, r"\??\D:\VMs");
        assert_eq!(
            parse_reparse_data_buffer(&mp_junc, r"\\?\C:\", &[]).unwrap(),
            ParsedReparsePoint::Redirect(WinLocalPath { root: r"\\?\D:\".into(), components: vec!["VMs".into()] })
        );
        let rel_sym = build_reparse(IO_REPARSE_TAG_SYMLINK, Some(SYMLINK_FLAG_RELATIVE), r"..\Other\Sub");
        assert_eq!(
            parse_reparse_data_buffer(&rel_sym, &vol_root, &["DirA".into()]).unwrap(),
            ParsedReparsePoint::Redirect(WinLocalPath {
                root: vol_root.clone(),
                components: vec!["Other".into(), "Sub".into()],
            })
        );
        let root_rel_sym = build_reparse(IO_REPARSE_TAG_SYMLINK, Some(SYMLINK_FLAG_RELATIVE), r"\Shared\VMs");
        assert_eq!(
            parse_reparse_data_buffer(&root_rel_sym, &vol_root, &["DirA".into()]).unwrap(),
            ParsedReparsePoint::Redirect(WinLocalPath {
                root: vol_root.clone(),
                components: vec!["Shared".into(), "VMs".into()],
            })
        );
        // Non-name-surrogate tag (e.g. WIM `0x8000_0008`) passes without redirecting; unknown name-surrogate fails.
        let non_surr = [0x08, 0x00, 0x00, 0x80, 0, 0, 0, 0];
        assert_eq!(
            parse_reparse_data_buffer(&non_surr, r"\\?\C:\", &[]).unwrap(),
            ParsedReparsePoint::NonNameSurrogate(0x8000_0008)
        );
        let unknown_surr = [0x1D, 0x00, 0x00, 0xA0, 0, 0, 0, 0];
        assert!(parse_reparse_data_buffer(&unknown_surr, r"\\?\C:\", &[]).is_err());

        for bad_buf in [
            build_reparse(IO_REPARSE_TAG_MOUNT_POINT, None, r"\??\UNC\evil\share"),
            build_reparse(IO_REPARSE_TAG_SYMLINK, Some(0), r"\??\UNC\evil\share"),
            build_reparse(IO_REPARSE_TAG_SYMLINK, Some(0), r"\Device\HarddiskVolume1\Windows"),
            build_reparse(IO_REPARSE_TAG_SYMLINK, Some(SYMLINK_FLAG_RELATIVE), r"..\..\escape"),
            vec![0x03, 0x00, 0x00, 0xA0, 2, 0, 0, 0],
        ] {
            assert!(parse_reparse_data_buffer(&bad_buf, &vol_root, &["DirA".into()]).is_err());
        }

        assert!(final_path_matches_verified_parent(&format!("{vol_root}vm.vhdx"), &vol_root, Some("VM.VHDX")));
        assert!(final_path_matches_verified_parent(
            &format!("{vol_root}VMs\\vm.vhdx"),
            &format!("{vol_root}vms"),
            Some("vm.vhdx")
        ));
        assert!(final_path_matches_verified_parent(
            &format!("{vol_root}VMs\\LongName.vhdx"),
            &format!("{vol_root}VMs"),
            Some("LONGNA~1.VHD")
        ));
        assert!(!final_path_matches_verified_parent(
            &format!("{vol_root}Windows\\System32\\vm.vhdx"),
            &format!("{vol_root}VMs"),
            Some("vm.vhdx")
        ));
        assert!(!final_path_matches_verified_parent(
            &format!("{vol_root}VMs_evil\\vm.vhdx"),
            &format!("{vol_root}VMs"),
            Some("vm.vhdx")
        ));
        assert!(!final_path_matches_verified_parent(
            &format!("{vol_root}VMs\\sub\\vm.vhdx"),
            &format!("{vol_root}VMs"),
            Some("vm.vhdx")
        ));
    }

    #[test]
    fn windows_drive_volume_and_restore_target_classification() {
        assert_eq!(parse_physical_drive_number(r"\\.\PhysicalDrive0"), Some(0));
        assert_eq!(parse_physical_drive_number("physicaldrive12"), Some(12));
        assert_eq!(parse_physical_drive_path(r"\\.\PhysicalDrive0"), Some(0));
        assert_eq!(parse_physical_drive_path(r"\\.\physicaldrive12"), Some(12));
        assert_eq!(parse_physical_drive_path("PhysicalDrive0"), None);
        for bad in [
            r"\\.\PhysicalDrive",
            r"\\.\PhysicalDrive00",
            r"\\.\PhysicalDrive01",
            "PhysicalDrive00",
            "PhysicalDrive01",
            r"\\?\PhysicalDrive0",
            r"//./PhysicalDrive0",
            r"\\.\PhysicalDrive0\",
            r"\\.\PhysicalDrive999999999999",
            "/tmp/disk.img",
        ] {
            assert_eq!(parse_physical_drive_number(bad), None, "expected None for {bad:?}");
            assert_eq!(parse_physical_drive_path(bad), None, "expected None for {bad:?}");
        }

        let guid = r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}";
        let norm_guid = r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}\";
        assert_eq!(normalize_win_volume_root("c:").unwrap(), r"C:\");
        assert_eq!(normalize_win_volume_root(r"C:\").unwrap(), r"C:\");
        assert_eq!(normalize_win_volume_root("d:/").unwrap(), r"D:\");
        assert_eq!(normalize_win_volume_root(guid).unwrap(), norm_guid);
        assert_eq!(win_volume_device_path("c:").unwrap(), r"\\.\C:");
        assert_eq!(win_volume_device_path(norm_guid).unwrap(), r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}");
        assert_eq!(win_volume_drive_letter(r"C:\"), Some('C'));
        assert_eq!(win_volume_drive_letter(norm_guid), None);
        assert!(normalize_win_volume_root(r"C:\Windows").is_err());
        assert!(normalize_win_volume_root(r"\\.\C:").is_err());
        assert!(normalize_win_volume_root(r"\\?\C:\").is_err());
        assert!(normalize_win_volume_root(r"\\?\Volume{not-a-guid}\").is_err());

        assert_eq!(classify_win_restore_target(r"\\.\PhysicalDrive0").unwrap(), WinRestoreTarget::Disk(0));
        assert_eq!(classify_win_restore_target(r"\\.\physicaldrive12").unwrap(), WinRestoreTarget::Disk(12));
        assert_eq!(classify_win_restore_target(r"E:\").unwrap(), WinRestoreTarget::Volume(r"E:\".into()));
        assert_eq!(classify_win_restore_target(r"\\.\e:").unwrap(), WinRestoreTarget::Volume(r"E:\".into()));
        assert_eq!(classify_win_restore_target(guid).unwrap(), WinRestoreTarget::Volume(norm_guid.into()));
        assert_eq!(
            classify_win_restore_target(r"C:\restore\disk.img").unwrap(),
            WinRestoreTarget::File(PathBuf::from(r"C:\restore\disk.img"))
        );
        assert_eq!(
            classify_win_restore_target(r"\\?\d:\VMs\disk.img").unwrap(),
            WinRestoreTarget::File(PathBuf::from(r"\\?\D:\VMs\disk.img"))
        );
        assert_eq!(
            classify_win_restore_target(r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\VMs\disk.img").unwrap(),
            WinRestoreTarget::File(PathBuf::from(r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}\VMs\disk.img"))
        );

        for rejected in [
            "",
            "   ",
            "C:\\bad\0.img",
            r"//./PhysicalDrive0",
            r"\\.\PhysicalDrive0\",
            r"\\.\PhysicalDrive00",
            r"\\?\PhysicalDrive0",
            r"\\?\UNC\server\share\disk.img",
            r"\\?\Pipe\strata-svc",
            r"\\?\GLOBALROOT\Device\Harddisk0\DR0",
            r"\\?\Volume{not-a-guid}\",
            r"\\?\D:\",
            r"\\?\D:\VMs\disk.img:ads",
            r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\VMs\disk.img:ads",
            r"//?/D:/VMs/disk.img",
            r"//?/Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}",
            r"\??\PhysicalDrive0",
            r"/??/PhysicalDrive0",
            r"\\.\HarddiskVolume1",
        ] {
            assert!(classify_win_restore_target(rejected).is_err(), "expected rejection for {rejected:?}");
        }
    }

    #[test]
    fn post_restore_fat_and_volume_guid_containment_helpers() {
        for fs in ["FAT", "fat", "FAT12", "fat16", "FAT32", "Fat32"] {
            assert!(is_fat_filesystem(Some(fs)), "expected FAT for {fs:?}");
            assert!(is_non_acl_filesystem(fs), "expected non-ACL FS for {fs:?}");
        }
        for fs in ["exFAT", "EXFAT", "exfat"] {
            assert!(!is_fat_filesystem(Some(fs)), "unexpected FAT match for {fs:?}");
            assert!(is_non_acl_filesystem(fs), "expected non-ACL FS for {fs:?}");
        }
        for fs in [None, Some(""), Some("NTFS"), Some("ReFS"), Some("exFAT"), Some("RAW")] {
            assert!(!is_fat_filesystem(fs), "unexpected FAT match for {fs:?}");
        }
        for fs in ["", "NTFS", "ReFS", "RAW"] {
            assert!(!is_non_acl_filesystem(fs), "unexpected non-ACL match for {fs:?}");
        }

        let vol = r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\";
        let vol_no_slash = r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}";
        assert!(final_path_within_volume_guid(vol, vol));
        assert!(final_path_within_volume_guid(
            r"\\?\volume{1234abcd-5678-90ab-cdef-1234567890ab}\Windows\System32\config\SYSTEM",
            vol
        ));
        assert!(final_path_within_volume_guid(
            r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\Windows\Boot\EFI",
            vol_no_slash
        ));

        for escaped in [
            "",
            r"\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\Windows\System32\config\SYSTEM",
            r"\\?\C:\Windows\System32\config\SYSTEM",
            r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}",
            r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}evil\Windows",
            r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\Windows\..\System32",
            r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\Windows/Boot",
        ] {
            assert!(!final_path_within_volume_guid(escaped, vol), "expected containment failure for {escaped:?}");
        }
        assert!(!final_path_within_volume_guid(r"\\?\C:\Windows", r"C:\"));
        assert!(!final_path_within_volume_guid(r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\Windows", ""));
    }

    #[test]
    fn win_file_path_normalization_and_prefix_checks() {
        assert_eq!(parse_drive_digits("0"), Some(0));
        assert_eq!(parse_drive_digits("12"), Some(12));
        for bad in ["", "00", "01", "-1", "1a", "999999999999"] {
            assert_eq!(parse_drive_digits(bad), None, "expected None for {bad:?}");
        }

        // UTF-8 boundary checks on `UNC\` (4 bytes) and `Pipe\` (5 bytes) prefix slicing.
        assert_eq!(reject_unsafe_win_file_prefix(r"\\?\abcé").unwrap(), r"\\?\abcé");
        assert_eq!(reject_unsafe_win_file_prefix(r"\\?\abcdé").unwrap(), r"\\?\abcdé");
        assert_eq!(reject_unsafe_win_file_prefix("relative/disk.vhdx").unwrap(), r"relative\disk.vhdx");

        assert_eq!(normalize_win_file_path(r"d:/VMs//win11.vhdx").unwrap(), r"D:\VMs\win11.vhdx");
        assert_eq!(normalize_win_file_path(r"D:\VMs\win11.vhdx\").unwrap(), r"D:\VMs\win11.vhdx");
        assert_eq!(normalize_win_file_path(r"\\?\d:\VMs\\Win11.VHDX").unwrap(), r"\\?\D:\VMs\Win11.VHDX");
        assert_eq!(normalize_win_file_path(r"//?/d:/VMs/Win11.VHDX").unwrap(), r"\\?\D:\VMs\Win11.VHDX");
        assert_eq!(
            normalize_win_file_path(r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\VMs\\disk.vhdx").unwrap(),
            r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}\VMs\disk.vhdx"
        );

        assert_eq!(normalize_win_verbatim_file_path(r"\\?\d:\VMs/win11.vhdx").unwrap(), r"\\?\D:\VMs\win11.vhdx");
        assert!(normalize_win_verbatim_file_path(r"//?/d:/VMs/win11.vhdx").is_err());
        assert!(normalize_win_verbatim_file_path("\\\\?\\D:\\bad\0.vhdx").is_err());

        for bad_guid in [
            r"\\?\Volume{{1234ABCD-5678-90AB-CDEF-1234567890AB}}\",
            r"\\?\Volume{{1234ABCD-5678-90AB-CDEF-1234567890}}\",
        ] {
            assert!(normalize_win_volume_root(bad_guid).is_err(), "expected GUID rejection for {bad_guid:?}");
        }

        for rejected in [
            "",
            "   ",
            "D:\\VMs\\bad\0.vhdx",
            r"\\server\share\disk.vhdx",
            r"//server/share/disk.vhdx",
            r"\\?\UNC\server\share\disk.vhdx",
            r"//?/UNC/server/share/disk.vhdx",
            r"\\.\PhysicalDrive0",
            r"//./PhysicalDrive0",
            r"\\?\Pipe\strata-svc",
            r"//?/Pipe/strata-svc",
            r"\\?\abcé\disk.vhdx",
            r"\\?\GLOBALROOT\Device\Harddisk0\DR0",
            r"\??\C:\disk.vhdx",
            r"/??/C:/disk.vhdx",
            r"D:\",
            r"\\?\D:\",
            r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\",
            r"\\?\Volume{{1234ABCD-5678-90AB-CDEF-1234567890AB}}\disk.vhdx",
            r"\\?\Volume{{1234ABCD-5678-90AB-CDEF-1234567890}}\disk.vhdx",
            r"relative\disk.vhdx",
            r"D:\VMs\disk.vhdx:secret",
            r"\\?\D:\VMs\disk.vhdx:$DATA",
            r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\VMs\disk.vhdx:ads",
        ] {
            assert!(normalize_win_file_path(rejected).is_err(), "expected rejection for {rejected:?}");
        }
    }

    #[test]
    fn rzat_trim_geometry_aligned_interior_and_partition_offset() {
        let g2 = RzatTrimGeometry { granularity_bytes: 2 * ONE_MIB, alignment_bytes: 0, max_bytes: None };
        assert_eq!(g2.aligned_interior(ONE_MIB, 10 * ONE_MIB), Some((2 * ONE_MIB, 10 * ONE_MIB)));
        assert_eq!(g2.aligned_interior(ONE_MIB, 3 * ONE_MIB), Some((2 * ONE_MIB, 4 * ONE_MIB)));
        assert_eq!(g2.aligned_interior(2 * ONE_MIB, 3 * ONE_MIB), Some((2 * ONE_MIB, 4 * ONE_MIB)));
        assert_eq!(g2.aligned_interior(2 * ONE_MIB, 4 * ONE_MIB), Some((2 * ONE_MIB, 6 * ONE_MIB)));
        assert_eq!(g2.aligned_interior(ONE_MIB, 2 * ONE_MIB), None);
        assert_eq!(g2.aligned_interior(ONE_MIB, 65_536), None);

        let g1_off =
            RzatTrimGeometry { granularity_bytes: ONE_MIB, alignment_bytes: 4096, max_bytes: Some(4 * ONE_MIB) };
        assert_eq!(g1_off.aligned_interior(0, 3 * ONE_MIB), Some((4096, 2 * ONE_MIB + 4096)));
        assert_eq!(g1_off.aligned_interior(65_536, 2 * ONE_MIB), Some((ONE_MIB + 4096, 2 * ONE_MIB + 4096)));
        assert_eq!(g1_off.aligned_interior(4096, ONE_MIB + 65_536), Some((4096, ONE_MIB + 4096)));
        assert_eq!(g1_off.aligned_interior(0, 4096), None);
        assert_eq!(g1_off.aligned_interior(0, ONE_MIB), None);
        assert_eq!(g1_off.chunk_cap_bytes(), 4 * ONE_MIB);

        assert_eq!(g2.aligned_interior(2 * ONE_MIB, 0), None);
        assert_eq!(g2.aligned_interior(u64::MAX - 4096, 4096), None);
        assert_eq!(g2.aligned_interior(u64::MAX - 4096, 8192), None);
        let zero_gran = RzatTrimGeometry { granularity_bytes: 0, alignment_bytes: 0, max_bytes: None };
        assert_eq!(zero_gran.aligned_interior(0, 4 * ONE_MIB), None);
        assert_eq!(zero_gran.for_partition_offset(ONE_MIB), None);
        assert_eq!(zero_gran.chunk_cap_bytes(), 0);

        // Single-extent volume at odd-MiB `StartingOffset` (1 MiB) on a 2 MiB-granularity drive:
        // volume `[0, 10 MiB)` maps to physical `[1, 11 MiB)` -> trims volume `[1, 9 MiB)` (physical `[2, 10 MiB)`).
        let vol_odd = g2.for_partition_offset(ONE_MIB).unwrap();
        assert_eq!(vol_odd.alignment_bytes, ONE_MIB);
        assert_eq!(vol_odd.aligned_interior(0, 10 * ONE_MIB), Some((ONE_MIB, 9 * ONE_MIB)));
        assert_eq!(vol_odd.aligned_interior(0, 2 * ONE_MIB), None);

        // Legacy MBR LBA-63 partition start (32_256 bytes) on a 1 MiB-granularity drive.
        let g1 = RzatTrimGeometry { granularity_bytes: ONE_MIB, alignment_bytes: 0, max_bytes: None };
        let lba63 = 63 * 512;
        let vol_mbr = g1.for_partition_offset(lba63).unwrap();
        assert_eq!(vol_mbr.alignment_bytes, ONE_MIB - lba63);
        assert_eq!(vol_mbr.aligned_interior(0, 3 * ONE_MIB), Some((ONE_MIB - lba63, 3 * ONE_MIB - lba63)));

        // Equivalence invariant: volume-relative `aligned_interior` matches disk-relative shifted by `part_start`.
        let g_hi_align = RzatTrimGeometry { granularity_bytes: ONE_MIB, alignment_bytes: 2 * ONE_MIB, max_bytes: None };
        for geom in [g2, g1_off, g_hi_align] {
            for part_start in [0, 4096, lba63, ONE_MIB, 2 * ONE_MIB, 3 * ONE_MIB + 65_536, 4 * ONE_MIB] {
                let vgeom = geom.for_partition_offset(part_start).unwrap();
                for (v, len) in
                    [(0, 65_536), (0, ONE_MIB), (0, 5 * ONE_MIB), (65_536, 4 * ONE_MIB), (ONE_MIB, 3 * ONE_MIB + 4096)]
                {
                    let expected =
                        geom.aligned_interior(part_start + v, len).map(|(s, e)| (s - part_start, e - part_start));
                    assert_eq!(
                        vgeom.aligned_interior(v, len),
                        expected,
                        "mismatch for geom={geom:?} part_start={part_start} v={v} len={len}"
                    );
                }
            }
        }
    }

    #[test]
    fn compact_os_wof_reparse_buffer_requires_wof_provider_file() {
        fn build_wof(tag: u32, declared_len: u16, version: u32, provider: u32, extra: &[u8]) -> Vec<u8> {
            let mut buf = Vec::with_capacity(16 + extra.len());
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&declared_len.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&version.to_le_bytes());
            buf.extend_from_slice(&provider.to_le_bytes());
            buf.extend_from_slice(extra);
            buf
        }

        // Minimal 8-byte WOF_EXTERNAL_INFO and realistic 16-byte CompactOS FILE_PROVIDER payload.
        assert!(is_allowed_compact_os_wof_reparse_buffer(&build_wof(
            IO_REPARSE_TAG_WOF,
            8,
            WOF_CURRENT_VERSION,
            WOF_PROVIDER_FILE,
            &[],
        )));
        assert!(is_allowed_compact_os_wof_reparse_buffer(&build_wof(
            IO_REPARSE_TAG_WOF,
            16,
            WOF_CURRENT_VERSION,
            WOF_PROVIDER_FILE,
            &[1, 0, 0, 0, 0, 0, 0, 0],
        )));

        // Reject WOF_PROVIDER_WIM (1), WOF_PROVIDER_CLOUD (3), unknown providers, wrong versions,
        // truncated/inconsistent buffers, and non-WOF reparse tags (symlinks, mount points, etc.).
        for rejected in [
            build_wof(IO_REPARSE_TAG_WOF, 8, WOF_CURRENT_VERSION, 1, &[]), // WOF_PROVIDER_WIM
            build_wof(IO_REPARSE_TAG_WOF, 8, WOF_CURRENT_VERSION, 3, &[]), // WOF_PROVIDER_CLOUD
            build_wof(IO_REPARSE_TAG_WOF, 8, WOF_CURRENT_VERSION, 0, &[]),
            build_wof(IO_REPARSE_TAG_WOF, 8, 0, WOF_PROVIDER_FILE, &[]),
            build_wof(IO_REPARSE_TAG_WOF, 8, 2, WOF_PROVIDER_FILE, &[]),
            build_wof(IO_REPARSE_TAG_WOF, 4, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE, &[]),
            build_wof(IO_REPARSE_TAG_WOF, 16, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE, &[]),
            build_wof(IO_REPARSE_TAG_SYMLINK, 8, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE, &[]),
            build_wof(IO_REPARSE_TAG_MOUNT_POINT, 8, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE, &[]),
            build_wof(0x8000_0008, 8, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE, &[]),
            build_wof(0x9000_001A, 8, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE, &[]),
            build_wof(0x8000_001B, 8, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE, &[]),
            build_wof(0xA000_001D, 8, WOF_CURRENT_VERSION, WOF_PROVIDER_FILE, &[]),
            vec![],
            vec![0x17, 0x00, 0x00, 0x80, 8, 0, 0, 0],
            vec![0x17, 0x00, 0x00, 0x80, 8, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0],
        ] {
            assert!(
                !is_allowed_compact_os_wof_reparse_buffer(&rejected),
                "unexpectedly accepted reparse buffer {rejected:02X?}"
            );
        }
    }

    #[test]
    fn win_path_component_rejects_trailing_dot_space_and_dos_devices() {
        for ok in [
            "ext4.vhdx",
            "console.txt",
            ".hidden",
            "a.b.c",
            "com10.vhdx",
            "lpt10",
            "COM.txt",
            "LPT.img",
            "conin.txt",
            "éé.vhdx",
            "日本語.img",
        ] {
            assert!(validate_win_path_component(ok).is_ok(), "unexpectedly rejected {ok:?}");
            assert!(
                parse_win_local_abs_path(&format!(r"D:\VMs\{ok}"), false).is_ok(),
                "parse_win_local_abs_path rejected valid leaf {ok:?}"
            );
        }

        let mut bad: Vec<String> = vec![
            "".into(),
            ".".into(),
            "..".into(),
            "...".into(),
            "a\\b".into(),
            "a/b".into(),
            "a:b".into(),
            "a\0b".into(),
            "foo.".into(),
            "foo ".into(),
            "foo. ".into(),
            "foo .".into(),
            "CON".into(),
            "con.txt".into(),
            "Con .vhdx".into(),
            "PRN".into(),
            "prn.log".into(),
            "AUX".into(),
            "aux.img".into(),
            "NUL".into(),
            "nul.vhdx".into(),
            "NUL   .bin".into(),
            "CONIN$".into(),
            "conin$.txt".into(),
            "CONOUT$".into(),
            "conout$.log".into(),
            "COM\u{00B9}".into(),
            "com\u{00B2}.vhdx".into(),
            "COM\u{00B3}".into(),
            "LPT\u{00B9}".into(),
            "lpt\u{00B2}.img".into(),
            "LPT\u{00B3}".into(),
        ];
        for d in '0'..='9' {
            bad.push(format!("COM{d}"));
            bad.push(format!("com{d}.vhdx"));
            bad.push(format!("LPT{d}"));
            bad.push(format!("lpt{d}.img"));
        }
        for seg in &bad {
            assert!(validate_win_path_component(seg).is_err(), "expected rejection for component {seg:?}");
            if !seg.is_empty() && !seg.contains(['\\', '/', '\0']) {
                assert!(
                    parse_win_local_abs_path(&format!(r"D:\VMs\{seg}"), false).is_err(),
                    "parse_win_local_abs_path unexpectedly accepted {seg:?}"
                );
                assert!(
                    parse_win_local_abs_path(&format!(r"\\?\D:\{seg}\disk.vhdx"), false).is_err(),
                    "parse_win_local_abs_path unexpectedly accepted ancestor {seg:?}"
                );
            }
        }
    }

    #[test]
    fn dacl_write_mask_and_inherit_only_helpers() {
        assert_eq!(WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK, 0x500D_0040);
        assert_eq!(WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK, 0x500C_0040);

        // Read + Execute + READ_CONTROL (== STANDARD_RIGHTS_WRITE) + SYNCHRONIZE + GENERIC_READ/EXECUTE
        // must never trip any forbidden mask.
        for benign in [
            0,
            0x0012_0089,               // FILE_GENERIC_READ
            0x0012_00A9,               // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
            0x8000_0000 | 0x2000_0000, // GENERIC_READ | GENERIC_EXECUTE
            0x0002_0000,               // READ_CONTROL / STANDARD_RIGHTS_WRITE
        ] {
            assert!(!dacl_mask_matches(benign, WIN_DACL_UNTRUSTED_WRITE_MASK));
            assert!(!dacl_mask_matches(benign, WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND));
            assert!(!dacl_mask_matches(benign, WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK));
            assert!(!dacl_mask_matches(benign, WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK));
        }

        // `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY` (`0x0000_0004`) is forbidden by the strict
        // mask but tolerated by `WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND` for stock Windows `C:\`.
        assert!(dacl_mask_matches(0x0000_0004, WIN_DACL_UNTRUSTED_WRITE_MASK));
        assert!(!dacl_mask_matches(0x0000_0004, WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND));
        assert!(!dacl_mask_matches(0x0012_00A9 | 0x0000_0004, WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND));

        // Stock Windows 11 active untrusted ACEs on `C:\` (`Users:(RX)` + `Authenticated Users:(AD)`),
        // `C:\ProgramData` (`Users:(RX)` + `Users:(CI)(WD,AD,WEA,WA)`), and `C:\Windows` (`Users:(RX)`)
        // must pass both ancestor immutability masks.
        for stock_ancestor in [
            0x0012_00A9, // Users:(OI)(CI)(RX) on C:\, C:\ProgramData, C:\Windows
            0x0000_0004, // Authenticated Users:(AD) on C:\
            0x0000_0116, // Users:(CI)(WD,AD,WEA,WA) on C:\ProgramData
            0x0010_0116, // Users:(CI)(S,WD,AD,WEA,WA)
        ] {
            assert!(
                !dacl_mask_matches(stock_ancestor, WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK),
                "stock Windows 11 ancestor mask 0x{stock_ancestor:08X} unexpectedly rejected"
            );
            assert!(
                !dacl_mask_matches(stock_ancestor, WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK),
                "stock Windows 11 root mask 0x{stock_ancestor:08X} unexpectedly rejected"
            );
        }

        // Stock secondary NTFS volume root `D:\` grants active `Authenticated Users:(M)` (`0x0013_01BF`),
        // which passes the root mask (NTFS forbids deleting/renaming a volume root) while `Everyone:(F)`
        // (`0x001F_01FF`) fails; non-root `D:\Temp` / `C:\Temp` inheriting `0x0013_01BF` fails the dir mask.
        assert!(!dacl_mask_matches(0x0013_01BF, WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK));
        assert!(dacl_mask_matches(0x001F_01FF, WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK));
        assert!(dacl_mask_matches(0x0013_01BF, WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK));

        for bit in [
            0x0000_0002, // FILE_WRITE_DATA / FILE_ADD_FILE
            0x0000_0010, // FILE_WRITE_EA
            0x0000_0040, // FILE_DELETE_CHILD
            0x0000_0100, // FILE_WRITE_ATTRIBUTES
            0x0001_0000, // DELETE
            0x0004_0000, // WRITE_DAC
            0x0008_0000, // WRITE_OWNER
            0x4000_0000, // GENERIC_WRITE
            0x1000_0000, // GENERIC_ALL
        ] {
            assert!(dacl_mask_matches(bit, WIN_DACL_UNTRUSTED_WRITE_MASK), "expected write bit 0x{bit:08X} to match");
            assert!(
                dacl_mask_matches(bit, WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND),
                "expected write bit 0x{bit:08X} to remain forbidden under ALLOW_APPEND"
            );
        }

        for bit in [
            0x0000_0040, // FILE_DELETE_CHILD
            0x0001_0000, // DELETE
            0x0004_0000, // WRITE_DAC
            0x0008_0000, // WRITE_OWNER
            0x4000_0000, // GENERIC_WRITE
            0x1000_0000, // GENERIC_ALL
        ] {
            assert!(
                dacl_mask_matches(bit, WIN_DACL_UNTRUSTED_DIR_MUTATE_MASK),
                "expected dir mutate bit 0x{bit:08X} to match"
            );
            assert_eq!(
                dacl_mask_matches(bit, WIN_DACL_UNTRUSTED_ROOT_MUTATE_MASK),
                bit != 0x0001_0000,
                "unexpected root mutate match for bit 0x{bit:08X}"
            );
        }

        assert!(!ace_flags_inherit_only(0x00));
        assert!(!ace_flags_inherit_only(0x03)); // OBJECT_INHERIT | CONTAINER_INHERIT
        assert!(ace_flags_inherit_only(WIN_INHERIT_ONLY_ACE));
        assert!(ace_flags_inherit_only(0x03 | WIN_INHERIT_ONLY_ACE));

        // `CREATOR OWNER` on inherit-only ACEs is allowed only when active ACEs forbid both
        // `FILE_WRITE_DATA` and `FILE_APPEND_DATA` (i.e. strict admin mask, never `ALLOW_APPEND`).
        assert!(dacl_inherit_only_allows_creator_owner(true, WIN_DACL_UNTRUSTED_WRITE_MASK));
        assert!(!dacl_inherit_only_allows_creator_owner(false, WIN_DACL_UNTRUSTED_WRITE_MASK));
        assert!(!dacl_inherit_only_allows_creator_owner(true, WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND));
        assert!(!dacl_inherit_only_allows_creator_owner(false, WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND));
    }

    #[test]
    fn single_volume_mbr_root_os_acl_policy() {
        // Requires same volume + existing `\Boot` + existing `\bootmgr` + existing `\BOOTNXT` when
        // `\Windows\Boot\PCAT\bootnxt` is present.
        assert!(single_volume_mbr_root_allows_os_acl(true, true, true, true, true));
        assert!(single_volume_mbr_root_allows_os_acl(true, true, true, false, false));
        assert!(!single_volume_mbr_root_allows_os_acl(false, true, true, true, true));
        assert!(!single_volume_mbr_root_allows_os_acl(true, false, true, true, true));
        assert!(!single_volume_mbr_root_allows_os_acl(true, true, false, true, true));
        assert!(!single_volume_mbr_root_allows_os_acl(true, true, true, true, false));
    }

    #[test]
    fn hive_companion_classification() {
        assert_eq!(classify_hive_companion("SYSTEM", "system"), HiveCompanionKind::Primary);
        assert_eq!(classify_hive_companion("SYSTEM", "SYSTEM.LOG"), HiveCompanionKind::StandardLog);
        assert_eq!(classify_hive_companion("SYSTEM", "SYSTEM.LOG1"), HiveCompanionKind::StandardLog);
        assert_eq!(classify_hive_companion("SYSTEM", "system.log2"), HiveCompanionKind::StandardLog);
        assert_eq!(
            classify_hive_companion("SYSTEM", "SYSTEM{12345678-1234-1234-1234-1234567890ab}.TM.blf"),
            HiveCompanionKind::TxrClfs
        );
        assert_eq!(
            classify_hive_companion(
                "BCD",
                "BCD{12345678-1234-1234-1234-1234567890ab}.TMContainer00000000000000000001.regtrans-ms"
            ),
            HiveCompanionKind::TxrClfs
        );
        assert_eq!(classify_hive_companion("BCD-Template", "bcd-template{abcd}.TM.BLF"), HiveCompanionKind::TxrClfs);
        assert_eq!(classify_hive_companion("BCD", "BCD.custom.blf"), HiveCompanionKind::TxrClfs);
        assert_eq!(classify_hive_companion("BCD", "BCD.regtrans-ms"), HiveCompanionKind::TxrClfs);
        assert_eq!(classify_hive_companion("SYSTEM", "SYSTEM.SAV"), HiveCompanionKind::OtherDotted);
        assert_eq!(classify_hive_companion("BCD", "BCD.bak"), HiveCompanionKind::OtherDotted);
        // Non-ASCII names near suffix boundary must not panic or misclassify.
        assert_eq!(classify_hive_companion("BCD", "BCD.éééé"), HiveCompanionKind::OtherDotted);
        assert_eq!(classify_hive_companion("BCD", "BCD.é.blf"), HiveCompanionKind::TxrClfs);
        // Prefix collisions without `.` or `{` must remain unrelated.
        assert_eq!(classify_hive_companion("SYSTEM", "systemprofile"), HiveCompanionKind::Unrelated);
        assert_eq!(classify_hive_companion("BCD", "BCD-Template"), HiveCompanionKind::Unrelated);
        assert_eq!(classify_hive_companion("SYSTEM", "SOFTWARE"), HiveCompanionKind::Unrelated);

        // 8.3 DOS short-name (`cAlternateFileName`) aliases merge fail-closed by severity.
        assert_eq!(
            classify_hive_companion_names("SYSTEM", "innocent.dat", "SYSTEM.LOG"),
            HiveCompanionKind::StandardLog
        );
        assert_eq!(classify_hive_companion_names("BCD", "innocent.dat", "BCD.BLF"), HiveCompanionKind::TxrClfs);
        assert_eq!(classify_hive_companion_names("BCD", "innocent.dat", "BCD{1234.BLF"), HiveCompanionKind::TxrClfs);
        assert_eq!(classify_hive_companion_names("SYSTEM", "SYSTEM", "SYSTEM.LOG"), HiveCompanionKind::StandardLog);
        assert_eq!(classify_hive_companion_names("SYSTEM", "SYSTEM.LOG1", "SYSTEM.BLF"), HiveCompanionKind::TxrClfs);
        assert_eq!(
            classify_hive_companion_names("SYSTEM", "SYSTEM.SAV", "SYSTEM~1.SAV"),
            HiveCompanionKind::OtherDotted
        );
        assert_eq!(classify_hive_companion_names("SYSTEM", "SYSTEM", ""), HiveCompanionKind::Primary);
    }

    #[test]
    fn hive_base_block_parsing_and_checksum() {
        let make_header =
            |seq1: u32, seq2: u32, major: u32, minor: u32, file_type: u32, flags: u32, guid_sig: [u8; 4]| {
                let mut h = [0u8; HIVE_BASE_BLOCK_HEADER_BYTES];
                h[0..4].copy_from_slice(b"regf");
                h[0x004..0x008].copy_from_slice(&seq1.to_le_bytes());
                h[0x008..0x00C].copy_from_slice(&seq2.to_le_bytes());
                h[0x014..0x018].copy_from_slice(&major.to_le_bytes());
                h[0x018..0x01C].copy_from_slice(&minor.to_le_bytes());
                h[0x01C..0x020].copy_from_slice(&file_type.to_le_bytes());
                h[0x090..0x094].copy_from_slice(&flags.to_le_bytes());
                h[0x0A4..0x0A8].copy_from_slice(&guid_sig);
                let sum = compute_hive_header_checksum(&h).unwrap();
                h[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
                h
            };

        assert!(parse_hive_base_block(&[0u8; 511]).is_none());

        // Checksum special values: all-zero XOR -> 1, all-ones XOR -> 0xFFFF_FFFE.
        let zeros = [0u8; HIVE_BASE_BLOCK_HEADER_BYTES];
        assert_eq!(compute_hive_header_checksum(&zeros), Some(1));
        let mut all_ones = [0u8; HIVE_BASE_BLOCK_HEADER_BYTES];
        all_ones[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert_eq!(compute_hive_header_checksum(&all_ones), Some(0xFFFF_FFFE));

        // Clean primary hive with active RM (`rmtm`) and no pending TxR transactions.
        let clean = make_header(42, 42, 1, 5, 0, 0, *b"rmtm");
        let s = parse_hive_base_block(&clean).unwrap();
        assert!(s.has_regf_signature() && s.checksum_valid && s.is_clean_sequence());
        assert!(!s.has_pending_txr() && !s.is_differencing());

        // Active RM (`rmtm`) with pending TxR bit (`0x01`) is detected.
        let pending = make_header(42, 42, 1, 5, 0, HIVE_FLAG_PENDING_TRANSACTIONS, *b"rmtm");
        let s = parse_hive_base_block(&pending).unwrap();
        assert!(s.checksum_valid && s.has_pending_txr() && !s.is_differencing());

        // Pre-Vista or `NtFreezeRegistry`-frozen hive without `"rmtm"` ignores non-RM bytes at `+0x90`.
        let non_rm = make_header(7, 7, 1, 3, 0, 0x0031_0035, [0; 4]);
        let s = parse_hive_base_block(&non_rm).unwrap();
        assert!(s.checksum_valid && !s.has_pending_txr() && !s.is_differencing());

        // Differencing hive via `FileType = 6` or Win10+ (`(Major, Minor) >= (1, 6)`) `Flags & 0x02`.
        let diff_type = make_header(1, 1, 1, 5, 6, 0, *b"rmtm");
        assert!(parse_hive_base_block(&diff_type).unwrap().is_differencing());
        let diff_flag = make_header(1, 1, 1, 6, 0, HIVE_FLAG_DIFFERENCING, *b"rmtm");
        assert!(parse_hive_base_block(&diff_flag).unwrap().is_differencing());
        let diff_major2 = make_header(1, 1, 2, 0, 0, HIVE_FLAG_DIFFERENCING, *b"rmtm");
        assert!(parse_hive_base_block(&diff_major2).unwrap().is_differencing());
        // Win8 (`1.5`) or `Major == 0` with `Flags & 0x02` is not a v1.6+ layered differencing hive.
        let win8_defrag = make_header(1, 1, 1, 5, 0, HIVE_FLAG_DIFFERENCING, *b"rmtm");
        assert!(!parse_hive_base_block(&win8_defrag).unwrap().is_differencing());
        let major0 = make_header(1, 1, 0, 6, 0, HIVE_FLAG_DIFFERENCING, *b"rmtm");
        assert!(!parse_hive_base_block(&major0).unwrap().is_differencing());

        // Corrupt checksum and dirty sequence detection.
        let mut bad = make_header(10, 9, 1, 5, 0, 0, *b"rmtm");
        bad[0x1FC] ^= 0x01;
        let s = parse_hive_base_block(&bad).unwrap();
        assert!(!s.checksum_valid && !s.is_clean_sequence());

        // `BCD-Template` (`require_clean_checksum = true, reject_pending_txr = true`) fails closed
        // on corrupt checksum, mismatched sequence, differencing hive, or pending TxR even if logs exist.
        let clean_s = parse_hive_base_block(&clean).unwrap();
        let pending_s = parse_hive_base_block(&pending).unwrap();
        let diff_s = parse_hive_base_block(&diff_flag).unwrap();
        let dirty_seq_s = parse_hive_base_block(&make_header(10, 9, 1, 5, 0, 0, *b"rmtm")).unwrap();
        assert_eq!(
            validate_hive_base_block(&clean_s, "BCD-Template", "tpl", true, true, false).unwrap(),
            HiveBaseBlockCheck { dirty_checksum: false, needs_log_recovery: false, warn_pending_txr: false }
        );
        // Clean static `BCD-Template` must still reject standard `.LOG*` companions (Win11 `HvLE`).
        assert!(validate_hive_base_block(&clean_s, "BCD-Template", "tpl", true, true, true).is_err());
        assert!(validate_hive_base_block(&s, "BCD-Template", "tpl", true, true, true).is_err());
        assert!(validate_hive_base_block(&dirty_seq_s, "BCD-Template", "tpl", true, true, true).is_err());
        assert!(validate_hive_base_block(&pending_s, "BCD-Template", "tpl", true, true, false).is_err());
        assert!(validate_hive_base_block(&diff_s, "BCD-Template", "tpl", true, true, true).is_err());

        // Pre-load `SYSTEM` / `BCD` fails closed on corrupt checksum or mismatched sequence when no
        // standard `.LOG`/`.LOG1`/`.LOG2` companion exists, and requests RW log recovery whenever a
        // standard log exists (even with clean `Seq1 == Seq2` to catch Win11 `HvLE` `Seq = N + 1`).
        assert!(validate_hive_base_block(&s, "BCD", "bcd", false, false, false).is_err());
        assert!(validate_hive_base_block(&dirty_seq_s, "BCD", "bcd", false, false, false).is_err());
        assert_eq!(
            validate_hive_base_block(&clean_s, "BCD", "bcd", false, false, true).unwrap(),
            HiveBaseBlockCheck { dirty_checksum: false, needs_log_recovery: true, warn_pending_txr: false }
        );
        assert_eq!(
            validate_hive_base_block(&s, "BCD", "bcd", false, false, true).unwrap(),
            HiveBaseBlockCheck { dirty_checksum: true, needs_log_recovery: true, warn_pending_txr: false }
        );
        assert_eq!(
            validate_hive_base_block(&dirty_seq_s, "BCD", "bcd", false, false, true).unwrap(),
            HiveBaseBlockCheck { dirty_checksum: false, needs_log_recovery: true, warn_pending_txr: false }
        );
        // Valid checksum with mismatched sequence still rejects differencing hives before log recovery.
        let dirty_diff_s =
            parse_hive_base_block(&make_header(10, 9, 1, 6, 0, HIVE_FLAG_DIFFERENCING, *b"rmtm")).unwrap();
        assert!(validate_hive_base_block(&dirty_diff_s, "BCD", "bcd", false, false, true).is_err());
        // Post-flush `SYSTEM`/`BCD` (`require_clean_checksum = true, reject_pending_txr = false`) warns on TxR.
        assert_eq!(
            validate_hive_base_block(&pending_s, "SYSTEM", "sys", false, true, false).unwrap(),
            HiveBaseBlockCheck { dirty_checksum: false, needs_log_recovery: false, warn_pending_txr: true }
        );
    }

    #[test]
    fn post_restore_mode_bcdboot_args_and_boot_fs_policy() {
        assert_eq!(
            build_bcdboot_args('W', 'S', PartitionStyle::Gpt, PostRestoreMode::LiveSecondary),
            vec!["W:\\Windows", "/s", "S:", "/f", "UEFI", "/d"]
        );
        assert_eq!(
            build_bcdboot_args('W', 'S', PartitionStyle::Gpt, PostRestoreMode::BareMetalWinRe),
            vec!["W:\\Windows", "/s", "S:", "/f", "UEFI"]
        );
        assert_eq!(
            build_bcdboot_args('W', 'S', PartitionStyle::Mbr, PostRestoreMode::LiveSecondary),
            vec!["W:\\Windows", "/s", "S:", "/f", "BIOS"]
        );
        assert_eq!(
            build_bcdboot_args('W', 'S', PartitionStyle::Mbr, PostRestoreMode::BareMetalWinRe),
            vec!["W:\\Windows", "/s", "S:", "/f", "BIOS"]
        );

        let vol = r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}\";
        // GPT requires FAT (not NTFS or exFAT) ESP in both modes.
        assert!(
            validate_post_restore_boot_fs(PartitionStyle::Gpt, PostRestoreMode::BareMetalWinRe, vol, Some("FAT32"))
                .unwrap()
        );
        assert!(
            validate_post_restore_boot_fs(PartitionStyle::Gpt, PostRestoreMode::LiveSecondary, vol, Some("FAT32"))
                .unwrap()
        );
        for non_fat in [Some("NTFS"), Some("exFAT"), None] {
            assert!(
                validate_post_restore_boot_fs(PartitionStyle::Gpt, PostRestoreMode::BareMetalWinRe, vol, non_fat)
                    .is_err()
            );
            assert!(
                validate_post_restore_boot_fs(PartitionStyle::Gpt, PostRestoreMode::LiveSecondary, vol, non_fat)
                    .is_err()
            );
        }

        // LiveSecondary rejects MBR FAT* and exFAT (no persistent ACLs), allows MBR NTFS/ReFS.
        for fat in ["FAT", "FAT12", "FAT16", "FAT32"] {
            let err =
                validate_post_restore_boot_fs(PartitionStyle::Mbr, PostRestoreMode::LiveSecondary, vol, Some(fat))
                    .expect_err("LiveSecondary must reject MBR FAT boot volume");
            assert!(err.to_string().contains("persistent ACLs"), "unexpected error: {err:#}");
            assert!(
                validate_post_restore_boot_fs(PartitionStyle::Mbr, PostRestoreMode::BareMetalWinRe, vol, Some(fat))
                    .unwrap()
            );
        }
        for non_acl in [Some("exFAT"), Some("EXFAT"), Some(""), None] {
            let err = validate_post_restore_boot_fs(PartitionStyle::Mbr, PostRestoreMode::LiveSecondary, vol, non_acl)
                .expect_err("LiveSecondary must reject non-ACL MBR boot volume");
            assert!(err.to_string().contains("persistent ACLs"), "unexpected error: {err:#}");
        }
        assert!(
            !validate_post_restore_boot_fs(PartitionStyle::Mbr, PostRestoreMode::BareMetalWinRe, vol, Some("exFAT"))
                .unwrap()
        );
        for acl_fs in ["NTFS", "ReFS"] {
            assert!(
                !validate_post_restore_boot_fs(PartitionStyle::Mbr, PostRestoreMode::LiveSecondary, vol, Some(acl_fs))
                    .unwrap()
            );
            assert!(
                !validate_post_restore_boot_fs(PartitionStyle::Mbr, PostRestoreMode::BareMetalWinRe, vol, Some(acl_fs))
                    .unwrap()
            );
        }

        // LiveSecondary rejects non-ACL OS volumes (FAT*, exFAT, empty/unknown); allows NTFS/ReFS.
        for bad_os in
            [Some("FAT"), Some("FAT12"), Some("FAT16"), Some("FAT32"), Some("exFAT"), Some("EXFAT"), Some(""), None]
        {
            let err = validate_post_restore_os_fs(PostRestoreMode::LiveSecondary, vol, bad_os)
                .expect_err("LiveSecondary must reject non-ACL OS volume");
            assert!(err.to_string().contains("persistent ACLs"), "unexpected error: {err:#}");
            validate_post_restore_os_fs(PostRestoreMode::BareMetalWinRe, vol, bad_os).unwrap();
        }
        for ok_os in ["NTFS", "ReFS"] {
            validate_post_restore_os_fs(PostRestoreMode::LiveSecondary, vol, Some(ok_os)).unwrap();
            validate_post_restore_os_fs(PostRestoreMode::BareMetalWinRe, vol, Some(ok_os)).unwrap();
        }
    }

    #[test]
    fn volume_extend_sector_planning() {
        // 100 MiB (512e, 4 KiB clusters -> 25,599 clusters) restored onto 200 MiB target.
        assert_eq!(plan_ntfs_extend_sectors(200 * ONE_MIB, 512, 4096, 25_599).unwrap(), Some(409_600));

        // 4Kn (1 sector/cluster): 1000 sectors -> 999 usable clusters; +1 sector reaches 1000 clusters.
        assert_eq!(plan_ntfs_extend_sectors(1000 * 4096, 4096, 4096, 999).unwrap(), None);
        assert_eq!(plan_ntfs_extend_sectors(1001 * 4096, 4096, 4096, 999).unwrap(), Some(1001));

        // Backup-boot-sector reservation & sub-cluster slack boundary (512e, 8 sectors/cluster):
        // 100 clusters needs 800 usable sectors + 1 backup boot sector = 801 sectors.
        // 808 sectors -> 807 usable -> still 100 clusters (no growth); 809 sectors -> 808 usable -> 101 clusters.
        assert_eq!(plan_ntfs_extend_sectors(801 * 512, 512, 4096, 100).unwrap(), None);
        assert_eq!(plan_ntfs_extend_sectors(808 * 512, 512, 4096, 100).unwrap(), None);
        assert_eq!(plan_ntfs_extend_sectors(809 * 512, 512, 4096, 100).unwrap(), Some(809));

        // 64 KiB clusters (128 sectors/cluster): 60 KiB extra is < 1 cluster; 64 KiB extra extends.
        assert_eq!(plan_ntfs_extend_sectors((128 * 10 + 1 + 120) * 512, 512, 65_536, 10).unwrap(), None);
        assert_eq!(plan_ntfs_extend_sectors((128 * 10 + 1 + 128) * 512, 512, 65_536, 10).unwrap(), Some(128 * 11 + 1));

        // Smaller or zero-sector targets yield None without error.
        assert_eq!(plan_ntfs_extend_sectors(512, 512, 4096, 10).unwrap(), None);
        assert_eq!(plan_ntfs_extend_sectors(0, 512, 4096, 10).unwrap(), None);

        // Invalid NTFS geometry and i64 overflow fail closed.
        assert!(plan_ntfs_extend_sectors(ONE_MIB, 0, 4096, 10).is_err());
        assert!(plan_ntfs_extend_sectors(ONE_MIB, 512, 256, 10).is_err());
        assert!(plan_ntfs_extend_sectors(ONE_MIB, 512, 1500, 10).is_err());
        assert!(plan_ntfs_extend_sectors(ONE_MIB, 512, 4096, 0).is_err());
        assert!(plan_ntfs_extend_sectors(u64::MAX, 1, 1, 1).is_err());

        // Non-NTFS fallback sector count planning.
        assert_eq!(plan_non_ntfs_extend_sectors(200 * ONE_MIB, 512).unwrap(), Some(409_600));
        assert_eq!(plan_non_ntfs_extend_sectors(200 * ONE_MIB, 4096).unwrap(), Some(51_200));
        assert_eq!(plan_non_ntfs_extend_sectors(511, 512).unwrap(), None);
        assert!(plan_non_ntfs_extend_sectors(ONE_MIB, 0).is_err());
        assert!(plan_non_ntfs_extend_sectors(u64::MAX, 1).is_err());
    }
}
