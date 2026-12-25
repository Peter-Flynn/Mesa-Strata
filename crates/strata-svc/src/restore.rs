//! Windows service block/partition/disk restore targets (`FileRestoreTarget` and
//! `VolumeRestoreTarget`) and `NetSession` transport adapters over `strata_blockio::restore`
//! and `strata_disk::plan`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::bail;
use strata_blockio::pipe::ReadOp;
pub use strata_blockio::restore::{BlockRestoreStats, RestoreTarget};
use strata_blockio::restore::{RestoreEvent, RestoreTransport, restore_delta, restore_full, verify_target};
use strata_disk::plan::{DiskRestoreEngine, DiskRestoreTransport, RawDiskBackend};
pub use strata_disk::plan::{DiskRestoreMode, DiskRestoreOptions, DiskRestoreStats, FileRestoreTarget};
use strata_disk::vhdx::{DiskVhdxBackend, VolumeVhdxTarget};
use strata_disk::{DiskLayout, PartitionRole};
use strata_proto::crypto::Role;
use strata_proto::msg::{SourceKind, select_snapshot};

use crate::backup::NetSession;
use crate::ipc::BlockRestoreMode;

fn transport_err(e: anyhow::Error) -> strata_blockio::Error {
    strata_blockio::Error::Transport(format!("{e:#}"))
}

fn pump_restore_stream<C: Read + Write, D: Read + Write>(
    session: &mut NetSession<C, D>,
    size_bytes: u64,
    block_size: u32,
    on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
) -> strata_blockio::Result<()> {
    on_event(RestoreEvent::Ready { size_bytes, block_size })?;
    let mut saw_done = false;
    while let Some(op) = ReadOp::read_from(session.data_mut())? {
        if matches!(op, ReadOp::Done) {
            saw_done = true;
            break;
        }
        on_event(RestoreEvent::Op(op))?;
    }
    session.finish_block_restore(saw_done).map_err(transport_err)
}

struct SessionRestoreTransport<'a, C: Read + Write, D: Read + Write> {
    session: &'a mut NetSession<C, D>,
    source: &'a str,
    snapshot: &'a str,
}

impl<C: Read + Write, D: Read + Write> SessionRestoreTransport<'_, C, D> {
    fn run_stream(
        &mut self,
        mode: BlockRestoreMode,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        let (size_bytes, block_size) =
            self.session.begin_block_restore(self.source, self.snapshot, mode).map_err(transport_err)?;
        pump_restore_stream(self.session, size_bytes, block_size, on_event)
    }
}

impl<C: Read + Write, D: Read + Write> RestoreTransport for SessionRestoreTransport<'_, C, D> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        self.session
            .hash_range(Some(self.source), Some(self.snapshot), level, start_index, count)
            .map_err(transport_err)
    }

    fn stream_full(
        &mut self,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(BlockRestoreMode::Full, on_event)
    }

    fn stream_ranges(
        &mut self,
        ranges: &[(u64, u32)],
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(BlockRestoreMode::Ranges { ranges: ranges.to_vec() }, on_event)
    }
}

pub struct SessionPartitionRestoreTransport<'a, C: Read + Write, D: Read + Write> {
    session: &'a mut NetSession<C, D>,
    source: &'a str,
    snapshot: &'a str,
    part: String,
}

impl<C: Read + Write, D: Read + Write> SessionPartitionRestoreTransport<'_, C, D> {
    fn run_stream(
        &mut self,
        mode: BlockRestoreMode,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        let (size_bytes, block_size) = self
            .session
            .begin_partition_restore(self.source, self.snapshot, &self.part, mode)
            .map_err(transport_err)?;
        pump_restore_stream(self.session, size_bytes, block_size, on_event)
    }
}

impl<C: Read + Write, D: Read + Write> RestoreTransport for SessionPartitionRestoreTransport<'_, C, D> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        self.session
            .hash_partition_range(self.source, self.snapshot, &self.part, level, start_index, count)
            .map_err(transport_err)
    }

    fn stream_full(
        &mut self,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(BlockRestoreMode::Full, on_event)
    }

    fn stream_ranges(
        &mut self,
        ranges: &[(u64, u32)],
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(BlockRestoreMode::Ranges { ranges: ranges.to_vec() }, on_event)
    }
}

pub struct SessionDiskRestoreTransport<'a, C: Read + Write, D: Read + Write> {
    session: &'a mut NetSession<C, D>,
    source: &'a str,
    snapshot: &'a str,
}

impl<'s, C: Read + Write, D: Read + Write> SessionDiskRestoreTransport<'s, C, D> {
    pub fn new(session: &'s mut NetSession<C, D>, source: &'s str, snapshot: &'s str) -> Self {
        Self { session, source, snapshot }
    }
}

impl<C: Read + Write, D: Read + Write> DiskRestoreTransport for SessionDiskRestoreTransport<'_, C, D> {
    type PartTransport<'a>
        = SessionPartitionRestoreTransport<'a, C, D>
    where
        Self: 'a;

    fn partition_transport(&mut self, part_name: &str) -> anyhow::Result<Self::PartTransport<'_>> {
        Ok(SessionPartitionRestoreTransport {
            session: self.session,
            source: self.source,
            snapshot: self.snapshot,
            part: part_name.to_string(),
        })
    }
}

fn ensure_replace_allowed(role: Role, replace: bool) -> anyhow::Result<()> {
    if replace && role == Role::RestoreOnly {
        bail!(
            "--replace requires a ReadWrite key to rebase server history; \
             restore without --replace or authenticate with a ReadWrite key"
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_block_restore<C, D, T>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    target: &mut T,
    delta: bool,
    verify: bool,
    replace: bool,
    cancel: &AtomicBool,
) -> anyhow::Result<BlockRestoreStats>
where
    C: Read + Write,
    D: Read + Write,
    T: RestoreTarget,
{
    ensure_replace_allowed(session.role(), replace)?;

    let stats = {
        let mut transport = SessionRestoreTransport { session, source, snapshot };
        let stats = if delta { restore_delta(&mut transport, target)? } else { restore_full(&mut transport, target)? };
        if verify {
            verify_target(&mut transport, target, stats.size_bytes, stats.block_size, cancel)?;
        }
        stats
    };

    if replace {
        session.rebase(source, snapshot)?;
    }

    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
pub fn run_partition_restore<C, D, T>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    part: &str,
    target: &mut T,
    delta: bool,
    verify: bool,
    cancel: &AtomicBool,
) -> anyhow::Result<BlockRestoreStats>
where
    C: Read + Write,
    D: Read + Write,
    T: RestoreTarget,
{
    let mut transport = SessionPartitionRestoreTransport { session, source, snapshot, part: part.to_string() };
    let stats = if delta { restore_delta(&mut transport, target)? } else { restore_full(&mut transport, target)? };
    if verify {
        verify_target(&mut transport, target, stats.size_bytes, stats.block_size, cancel)?;
    }
    Ok(stats)
}

pub fn run_disk_restore<C, D, B>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    backend: &mut B,
    opts: &DiskRestoreOptions,
    replace: bool,
    cancel: &AtomicBool,
) -> anyhow::Result<DiskRestoreStats>
where
    C: Read + Write,
    D: Read + Write,
    B: RawDiskBackend,
{
    ensure_replace_allowed(session.role(), replace)?;

    let layout_bytes = session.get_disk_layout(source, snapshot)?;
    let layout = DiskLayout::from_json_bytes(&layout_bytes)?;
    let stats = {
        let mut transport = SessionDiskRestoreTransport::new(session, source, snapshot);
        DiskRestoreEngine::restore(backend, &mut transport, &layout, opts, cancel)?
    };

    if replace {
        session.rebase(source, snapshot)?;
    }

    Ok(stats)
}

#[derive(Debug, Clone)]
pub struct BrowseMaterializeResult {
    pub source_kind: SourceKind,
    pub snapshot: String,
    pub partition: Option<String>,
    pub vhdx_path: PathBuf,
    pub virtual_disk_size: u64,
    pub expected_volumes: usize,
    pub restore_stats: BlockRestoreStats,
    pub verified: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn materialize_browse_vhdx<C, D>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot_arg: Option<&str>,
    partition: Option<&str>,
    sector_size: Option<u32>,
    vhdx_path: &Path,
    delta: bool,
    verify: bool,
    cancel: &Arc<AtomicBool>,
) -> anyhow::Result<BrowseMaterializeResult>
where
    C: Read + Write,
    D: Read + Write,
{
    if let Some(ss) = sector_size
        && ss != 512
        && ss != 4096
    {
        bail!("--sector-size must be 512 or 4096 (got {ss})");
    }
    let sources = session.list_sources()?;
    let src_info = sources
        .iter()
        .find(|s| s.name == source)
        .ok_or_else(|| anyhow::anyhow!("source {source:?} not found on server"))?;
    let snaps = session.list_snapshots(source)?;
    let want_snap = snapshot_arg.unwrap_or("latest");
    let snap_name = select_snapshot(&snaps, source, want_snap).map_err(anyhow::Error::msg)?.name.clone();

    match src_info.kind {
        SourceKind::Block => {
            if partition.is_some() {
                bail!("--partition only applies to Disk sources, not Block volume source {source:?}");
            }
            let logical_sector_size = sector_size.unwrap_or(512);
            let mut target = VolumeVhdxTarget::new(vhdx_path, logical_sector_size, Arc::clone(cancel));
            let stats = run_block_restore(session, source, &snap_name, &mut target, delta, verify, false, cancel)?;
            Ok(BrowseMaterializeResult {
                source_kind: SourceKind::Block,
                snapshot: snap_name,
                partition: None,
                vhdx_path: vhdx_path.to_path_buf(),
                virtual_disk_size: target.virtual_disk_size(),
                expected_volumes: 1,
                restore_stats: stats,
                verified: verify,
            })
        }
        SourceKind::Disk => {
            let layout_bytes = session.get_disk_layout(source, &snap_name)?;
            let layout = DiskLayout::from_json_bytes(&layout_bytes)?;
            if let Some(ss) = sector_size
                && ss != layout.logical_sector_size
            {
                bail!(
                    "--sector-size {ss} does not match recorded disk layout logical sector size {} for {source}@{snap_name}",
                    layout.logical_sector_size
                );
            }
            if let Some(part_name) = partition {
                let Some(part_rec) = layout.partitions.iter().find(|p| p.part_name == part_name) else {
                    let avail: Vec<&str> = layout
                        .partitions
                        .iter()
                        .filter(|p| p.role.has_backup_data())
                        .map(|p| p.part_name.as_str())
                        .collect();
                    bail!(
                        "partition {part_name:?} not found in {source}@{snap_name} (available: [{}])",
                        avail.join(", ")
                    );
                };
                if !part_rec.role.has_backup_data() {
                    bail!(
                        "partition {part_name:?} has role {:?} (volatile CBT store) and has no backed-up data to browse",
                        part_rec.role
                    );
                }
                let mut target = VolumeVhdxTarget::new(vhdx_path, layout.logical_sector_size, Arc::clone(cancel));
                let stats =
                    run_partition_restore(session, source, &snap_name, part_name, &mut target, delta, verify, cancel)?;
                Ok(BrowseMaterializeResult {
                    source_kind: SourceKind::Disk,
                    snapshot: snap_name,
                    partition: Some(part_name.to_string()),
                    vhdx_path: vhdx_path.to_path_buf(),
                    virtual_disk_size: target.virtual_disk_size(),
                    expected_volumes: 1,
                    restore_stats: stats,
                    verified: verify,
                })
            } else {
                let (mut backend, mode) = if delta && vhdx_path.exists() {
                    (DiskVhdxBackend::open_existing(vhdx_path, Arc::clone(cancel))?, DiskRestoreMode::Delta)
                } else {
                    (
                        DiskVhdxBackend::create(
                            vhdx_path,
                            layout.disk_size_bytes,
                            layout.logical_sector_size,
                            Arc::clone(cancel),
                        )?,
                        DiskRestoreMode::Full,
                    )
                };
                let opts = DiskRestoreOptions { mode, verify, keep_guids: false, run_post_restore: false };
                let mut transport = SessionDiskRestoreTransport::new(session, source, &snap_name);
                let st = DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, cancel)?;
                let expected_volumes = layout
                    .partitions
                    .iter()
                    .filter(|p| {
                        matches!(
                            p.role,
                            PartitionRole::WindowsOs | PartitionRole::Data | PartitionRole::Esp | PartitionRole::WinRe
                        )
                    })
                    .count()
                    .max(1);
                Ok(BrowseMaterializeResult {
                    source_kind: SourceKind::Disk,
                    snapshot: snap_name,
                    partition: None,
                    vhdx_path: vhdx_path.to_path_buf(),
                    virtual_disk_size: backend.disk_size_bytes(),
                    expected_volumes,
                    restore_stats: st.total_restore,
                    verified: st.total_verify.is_some(),
                })
            }
        }
        other => {
            bail!(
                "source {source:?} has unsupported kind {other:?} for VHDX browse (only Block and Disk are supported)"
            )
        }
    }
}

#[cfg(windows)]
pub use win_volume::VolumeRestoreTarget;

#[cfg(windows)]
mod win_volume {
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use anyhow::{Context, bail, ensure};
    use strata_blockio::hash::MAX_EXTENT_BYTES;
    use strata_disk::win::raw_io::{flush_file_buffers, read_aligned, write_aligned};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_LOCK_VIOLATION, ERROR_NOT_SUPPORTED,
        ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE};
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME,
    };

    use super::RestoreTarget;
    use crate::backup::sleep_cancellable;
    use crate::config::volume_device_path;
    use crate::win::{OwnedHandle, PageAlignedBuf, ioctl_no_data, open_device, query_disk_length, query_sector_size};

    const LOCK_RETRIES: usize = 5;
    const LOCK_RETRY_WAIT: Duration = Duration::from_millis(200);

    fn volume_err(e: anyhow::Error) -> strata_blockio::Error {
        strata_blockio::Error::Io(io::Error::other(format!("{e:#}")))
    }

    pub struct VolumeRestoreTarget {
        device_path: String,
        volume_guid: Option<String>,
        handle: OwnedHandle,
        volume_size: u64,
        bytes_per_sector: usize,
        locked: bool,
        suppression: Option<crate::win::cbt::RestoreSuppressionGuard>,
        io_buf: PageAlignedBuf,
        zero_buf: PageAlignedBuf,
        cancel: Option<Arc<AtomicBool>>,
    }

    impl VolumeRestoreTarget {
        pub fn open(volume: &str) -> anyhow::Result<Self> {
            let device_path = volume_device_path(volume)?;
            let volume_guid = crate::win::refusals::resolve_volume_guid(volume)
                .ok()
                .or_else(|| crate::config::normalize_volume(volume).ok().filter(|v| v.starts_with(r"\\?\Volume{")));
            // `FILE_FLAG_NO_BUFFERING` without `FILE_FLAG_WRITE_THROUGH` avoids per-write FUA flushes;
            // `finish_inner` and `Drop` call `FlushFileBuffers` once all extents are written.
            let handle = open_device(
                &device_path,
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_FLAG_NO_BUFFERING,
            )?;
            let volume_size = query_disk_length(&handle, None, &device_path)?;
            let bytes_per_sector = query_sector_size(&handle, None) as usize;

            let io_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore I/O buffer")?;
            let zero_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore zero buffer")?;

            Ok(Self {
                device_path,
                volume_guid,
                handle,
                volume_size,
                bytes_per_sector,
                locked: false,
                suppression: None,
                io_buf,
                zero_buf,
                cancel: None,
            })
        }

        pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
            self.cancel = Some(cancel);
            self
        }

        fn check_cancel(&self) -> anyhow::Result<()> {
            if self.cancel.as_deref().is_some_and(|c| c.load(Ordering::Acquire)) {
                bail!("volume restore cancelled");
            }
            Ok(())
        }

        fn prepare_inner(&mut self, size_bytes: u64) -> anyhow::Result<()> {
            self.check_cancel()?;
            ensure!(
                self.volume_size >= size_bytes,
                "target volume {} ({} bytes) is smaller than snapshot ({size_bytes} bytes)",
                self.device_path,
                self.volume_size
            );
            if self.locked {
                return Ok(());
            }

            match ioctl_no_data(&self.handle, FSCTL_ALLOW_EXTENDED_DASD_IO, None) {
                Ok(()) => {}
                Err(err @ (ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)) => {
                    log::debug!(
                        "FSCTL_ALLOW_EXTENDED_DASD_IO({}) unsupported on target volume (win32 error {err}); continuing",
                        self.device_path
                    );
                }
                Err(err) => {
                    bail!("FSCTL_ALLOW_EXTENDED_DASD_IO({}) failed (win32 error {err})", self.device_path);
                }
            }

            let mut lock_err = 0u32;
            for attempt in 0..=LOCK_RETRIES {
                self.check_cancel()?;
                match ioctl_no_data(&self.handle, FSCTL_LOCK_VOLUME, None) {
                    Ok(()) => {
                        self.locked = true;
                        break;
                    }
                    Err(e @ (ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION))
                        if attempt < LOCK_RETRIES =>
                    {
                        lock_err = e;
                        sleep_cancellable(LOCK_RETRY_WAIT, self.cancel.as_deref())?;
                    }
                    Err(e) => {
                        bail!("FSCTL_LOCK_VOLUME({}) failed (win32 error {e}): volume may be in use", self.device_path);
                    }
                }
            }
            if !self.locked {
                bail!(
                    "FSCTL_LOCK_VOLUME({}) failed after retries (win32 error {lock_err}): volume is in use",
                    self.device_path
                );
            }

            ioctl_no_data(&self.handle, FSCTL_DISMOUNT_VOLUME, None).map_err(|err| {
                anyhow::anyhow!("FSCTL_DISMOUNT_VOLUME({}) failed (win32 error {err})", self.device_path)
            })?;

            // Acquire CBT suppression only after the volume is locked and dismounted so no
            // concurrent filesystem writes can be missed while tracking is suppressed.
            if self.suppression.is_none()
                && let Some(guid) = &self.volume_guid
            {
                match crate::win::cbt::KernelCbtClient::begin_restore_suppression(guid) {
                    Ok(guard) => {
                        if guard.is_some() {
                            log::info!("suppressed strata-drv CBT tracking during restore to {}", self.device_path);
                        }
                        self.suppression = guard;
                    }
                    Err(e) => {
                        log::warn!(
                            "could not suppress strata-drv CBT tracking for {} ({e:#}); continuing without suppression",
                            self.device_path
                        );
                    }
                }
            }
            Ok(())
        }

        fn read_padded_inner(&mut self, mut offset: u64, mut buf: &mut [u8]) -> anyhow::Result<()> {
            self.check_cancel()?;
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume read offset {offset}");
            let max_chunk = (self.io_buf.len() / sector) * sector;
            while !buf.is_empty() {
                self.check_cancel()?;
                if offset >= self.volume_size {
                    buf.fill(0);
                    return Ok(());
                }
                let want = buf.len().min(max_chunk);
                let avail = usize::try_from(self.volume_size - offset).unwrap_or(want).min(want);
                let aligned_len = avail.next_multiple_of(sector);
                let got = read_aligned(&self.handle, &self.device_path, offset, &mut self.io_buf, aligned_len)?;
                ensure!(
                    got >= avail,
                    "short volume read on {} at offset {offset}: got {got} of {avail} bytes",
                    self.device_path
                );
                buf[..avail].copy_from_slice(&self.io_buf.as_slice()[..avail]);
                if avail < want {
                    buf[avail..want].fill(0);
                }
                offset += want as u64;
                buf = &mut buf[want..];
            }
            Ok(())
        }

        fn write_at_inner(&mut self, mut offset: u64, mut data: &[u8]) -> anyhow::Result<()> {
            self.check_cancel()?;
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume write offset {offset}");
            let max_chunk = (self.io_buf.len() / sector) * sector;
            while !data.is_empty() {
                self.check_cancel()?;
                let chunk_len = data.len().min(max_chunk);
                let aligned_len = chunk_len.next_multiple_of(sector);
                ensure!(
                    offset.saturating_add(aligned_len as u64) <= self.volume_size,
                    "aligned write {offset}..{} exceeds target volume size {}",
                    offset.saturating_add(aligned_len as u64),
                    self.volume_size
                );
                let io_slice = self.io_buf.as_mut_slice();
                io_slice[..chunk_len].copy_from_slice(&data[..chunk_len]);
                if aligned_len > chunk_len {
                    io_slice[chunk_len..aligned_len].fill(0);
                }
                write_aligned(&self.handle, &self.device_path, offset, &self.io_buf, aligned_len)?;
                offset += chunk_len as u64;
                data = &data[chunk_len..];
            }
            Ok(())
        }

        fn zero_range_inner(&mut self, mut offset: u64, mut len: u64) -> anyhow::Result<()> {
            self.check_cancel()?;
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume discard offset {offset}");
            let max_chunk = (self.zero_buf.len() / sector) * sector;
            while len > 0 {
                self.check_cancel()?;
                let chunk_len = usize::try_from(len.min(max_chunk as u64)).unwrap_or(max_chunk);
                let aligned_len = chunk_len.next_multiple_of(sector);
                ensure!(
                    offset.saturating_add(aligned_len as u64) <= self.volume_size,
                    "aligned zero {offset}..{} exceeds target volume size {}",
                    offset.saturating_add(aligned_len as u64),
                    self.volume_size
                );
                write_aligned(&self.handle, &self.device_path, offset, &self.zero_buf, aligned_len)?;
                offset += chunk_len as u64;
                len -= chunk_len as u64;
            }
            Ok(())
        }

        fn finish_inner(&mut self) -> anyhow::Result<()> {
            flush_file_buffers(&self.handle, &self.device_path)?;
            // Reset CBT baseline after flushing writes and BEFORE `Drop` unlocks/remounts the volume.
            if let Some(guard) = self.suppression.take()
                && let Err(e) = guard.finish_reset_baseline()
            {
                log::warn!(
                    "strata-drv baseline reset after restore to {} failed ({e:#}); next backup will resync",
                    self.device_path
                );
            }
            Ok(())
        }
    }

    impl RestoreTarget for VolumeRestoreTarget {
        fn prepare(&mut self, size_bytes: u64, _delta: bool) -> strata_blockio::Result<()> {
            self.prepare_inner(size_bytes).map_err(volume_err)
        }

        fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            self.read_padded_inner(offset, buf).map_err(volume_err)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
            self.write_at_inner(offset, data).map_err(volume_err)
        }

        fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
            self.zero_range_inner(offset, len).map_err(volume_err)
        }

        fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
            self.finish_inner().map_err(volume_err)
        }
    }

    impl Drop for VolumeRestoreTarget {
        fn drop(&mut self) {
            if self.locked {
                let _ = flush_file_buffers(&self.handle, &self.device_path);
            }
            // Release any unfinished suppression guard BEFORE `FSCTL_UNLOCK_VOLUME` so `EvtFileCleanup`
            // unsuppresses and marks RESYNC_REQUIRED before Windows remounts and writes to the volume.
            drop(self.suppression.take());
            if self.locked {
                let _ = ioctl_no_data(&self.handle, FSCTL_UNLOCK_VOLUME, None);
                self.locked = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn file_restore_target_honors_cancellation() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let path = std::env::temp_dir().join(format!("strata-restore-cancel-{}.img", hex::encode(rnd)));

        let cancel = Arc::new(AtomicBool::new(false));
        let mut target = FileRestoreTarget::new(&path, Arc::clone(&cancel));
        target.prepare(8192, false).unwrap();
        target.write_at(0, &[0xAB; 4096]).unwrap();

        cancel.store(true, Ordering::Release);
        let mut buf = [0u8; 4096];
        assert!(target.read_padded(0, &mut buf).is_err());
        assert!(target.write_at(4096, &[0xCD; 4096]).is_err());
        assert!(target.zero_range(0, 4096).is_err());

        drop(target);
        let _ = std::fs::remove_file(&path);
    }
}
