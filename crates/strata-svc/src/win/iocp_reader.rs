//! QD=32 `CreateIoCompletionPort` shadow-copy volume reader implementing
//! `strata_blockio::resync::ResyncSource`.
//!
//! Opens the VSS shadow-copy device with `FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED`,
//! immediately issues `FSCTL_ALLOW_EXTENDED_DASD_IO` so reads reach the partition-end NTFS
//! backup boot sector past volume EOF, queries volume geometry and `FSCTL_GET_VOLUME_BITMAP`
//! (falling back to `BlockMask::all_allocated` on ReFS/FAT), pipelines coalesced `<= 1 MiB`
//! runs at QD=32 with `IoPriorityLow` on a dedicated reader thread, reorders completions in
//! strict LBA order, masks sub-64 KiB exclusions, and splits media errors (`ERROR_CRC`,
//! `ERROR_IO_DEVICE`, `ERROR_SECTOR_NOT_FOUND`) down to 64 KiB blocks to fail loudly with
//! the exact byte offset.

use std::cell::UnsafeCell;
use std::collections::{BTreeMap, VecDeque};
use std::mem::{offset_of, size_of};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, bail};
use strata_blockio::resync::ResyncSource;
use windows_sys::Win32::Foundation::{
    ERROR_CRC, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_IO_DEVICE, ERROR_IO_PENDING, ERROR_MORE_DATA,
    ERROR_NOT_SUPPORTED, ERROR_OPERATION_ABORTED, ERROR_SECTOR_NOT_FOUND, GENERIC_READ, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED, ReadFile};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetOverlappedResult, GetQueuedCompletionStatus, OVERLAPPED,
    PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_VOLUME_BITMAP, NTFS_VOLUME_DATA_BUFFER,
    STARTING_LCN_INPUT_BUFFER, VOLUME_BITMAP_BUFFER,
};
use windows_sys::Win32::System::Threading::{INFINITE, ResetEvent};

use crate::bitmap::BlockMask;
use crate::coalesce::{DEFAULT_MAX_GAP_BYTES, DEFAULT_MAX_RUN_BYTES, ReadRun, coalesce_runs};
use crate::exclusions::ExclusionSet;
use crate::win::{
    FILE_SHARE_ALL, MAX_SECTOR_SIZE, OwnedHandle, PageAlignedBuf, create_manual_reset_event, device_io_control,
    ioctl_no_data, last_os_error, last_win32_error, open_device, query_disk_length, query_sector_size,
    set_low_io_priority,
};

pub const QUEUE_DEPTH: usize = 32;
const SLOT_BUF_BYTES: usize = DEFAULT_MAX_RUN_BYTES as usize;
const BITMAP_CHUNK_BYTES: usize = 1024 * 1024;
const READ_KEY: usize = 1;
const WAKE_KEY: usize = 2;
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeGeometry {
    pub logical_size: u64,
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u64,
    pub total_clusters: u64,
    pub is_ntfs: bool,
}

pub struct OpenedVolumeLayout {
    handle: OwnedHandle,
    event: OwnedHandle,
    geometry: VolumeGeometry,
    block_size: u32,
    allocated_mask: Option<BlockMask>,
}

impl OpenedVolumeLayout {
    pub fn geometry(&self) -> VolumeGeometry {
        self.geometry
    }

    pub fn take_allocated_mask(&mut self) -> Option<BlockMask> {
        self.allocated_mask.take()
    }
}

#[repr(C)]
struct SlotOverlapped {
    overlapped: OVERLAPPED,
    slot_idx: usize,
}

const _: () = {
    assert!(offset_of!(SlotOverlapped, overlapped) == 0);
};

struct ThreadSafeHandle(OwnedHandle);

// SAFETY: Overlapped volume and IOCP kernel handles are documented by Win32 as thread-safe for
// concurrent `ReadFile`, `CancelIoEx`, `GetQueuedCompletionStatus`, and `PostQueuedCompletionStatus`.
unsafe impl Sync for ThreadSafeHandle {}

impl ThreadSafeHandle {
    fn as_raw(&self) -> HANDLE {
        self.0.as_raw()
    }
}

struct CompletedRun {
    run: ReadRun,
    valid_bytes: usize,
    buf: PageAlignedBuf,
}

struct QueueState {
    free_bufs: Vec<PageAlignedBuf>,
    ready: VecDeque<CompletedRun>,
    eof: bool,
    error: Option<String>,
}

struct SharedState {
    mu: Mutex<QueueState>,
    cv: Condvar,
    cancel: AtomicBool,
    ext_cancel: Arc<AtomicBool>,
}

impl SharedState {
    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire) || self.ext_cancel.load(Ordering::Acquire)
    }
}

struct InFlightSlot {
    run_idx: usize,
    run: ReadRun,
    logical_len: usize,
    buf: PageAlignedBuf,
}

fn open_overlapped_shadow(shadow_dev: &str, event: &OwnedHandle) -> anyhow::Result<(OwnedHandle, Option<u32>)> {
    let trimmed = shadow_dev.trim_end_matches('\\');
    let handle = open_device(trimmed, GENERIC_READ, FILE_SHARE_ALL, FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED)?;

    // Must be issued before reading past NTFS volume EOF to reach the partition-end backup boot sector.
    // ReFS / FAT / RAW drivers may reject this FSCTL; defer failing until `query_geometry` confirms NTFS.
    let extended_dasd_err = match ioctl_no_data(&handle, FSCTL_ALLOW_EXTENDED_DASD_IO, Some(event)) {
        Ok(()) => None,
        Err(err @ (ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER)) => {
            log::debug!(
                "FSCTL_ALLOW_EXTENDED_DASD_IO({trimmed}) returned win32 error {err}; deferring until filesystem check"
            );
            Some(err)
        }
        Err(err) => bail!("FSCTL_ALLOW_EXTENDED_DASD_IO({trimmed}) failed (win32 error {err})"),
    };

    Ok((handle, extended_dasd_err))
}

fn query_geometry(handle: &OwnedHandle, event: &OwnedHandle, shadow_dev: &str) -> anyhow::Result<VolumeGeometry> {
    let logical_size = query_disk_length(handle, Some(event), shadow_dev)?;

    let mut ntfs = NTFS_VOLUME_DATA_BUFFER::default();
    // SAFETY: `handle` is open and `ntfs` is a writable `NTFS_VOLUME_DATA_BUFFER` matching `FSCTL_GET_NTFS_VOLUME_DATA`.
    match unsafe {
        device_io_control(
            handle,
            Some(event),
            FSCTL_GET_NTFS_VOLUME_DATA,
            null(),
            0,
            (&raw mut ntfs).cast(),
            size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
        )
    } {
        Ok(returned) if (returned as usize) >= size_of::<NTFS_VOLUME_DATA_BUFFER>() => {
            let bytes_per_sector = if ntfs.BytesPerSector >= 512
                && ntfs.BytesPerSector <= MAX_SECTOR_SIZE
                && ntfs.BytesPerSector.is_power_of_two()
            {
                ntfs.BytesPerSector
            } else {
                4096
            };
            let bytes_per_cluster = u64::from(ntfs.BytesPerCluster);
            let total_clusters = u64::try_from(ntfs.TotalClusters).unwrap_or(0);
            Ok(VolumeGeometry { logical_size, bytes_per_sector, bytes_per_cluster, total_clusters, is_ntfs: true })
        }
        Ok(returned) => bail!("FSCTL_GET_NTFS_VOLUME_DATA returned truncated buffer ({returned} bytes)"),
        Err((ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER, _)) => {
            let bytes_per_sector = query_sector_size(handle, Some(event));
            // Keep `bytes_per_cluster = 0` on non-NTFS volumes so cluster-level LCN exclusions are
            // disabled (prevents wrong-offset LCN zeroing and ReFS CoW shared-cluster corruption).
            Ok(VolumeGeometry {
                logical_size,
                bytes_per_sector,
                bytes_per_cluster: 0,
                total_clusters: 0,
                is_ntfs: false,
            })
        }
        Err((err, _)) => bail!("FSCTL_GET_NTFS_VOLUME_DATA failed (win32 error {err})"),
    }
}

fn query_volume_bitmap(
    handle: &OwnedHandle,
    event: &OwnedHandle,
    geom: VolumeGeometry,
    block_size: u32,
) -> anyhow::Result<BlockMask> {
    if geom.logical_size == 0 || block_size == 0 {
        return Ok(BlockMask::empty(0));
    }
    if !geom.is_ntfs || geom.bytes_per_cluster == 0 || geom.total_clusters == 0 {
        return Ok(BlockMask::all_allocated(geom.logical_size, block_size));
    }

    let header_len = offset_of!(VOLUME_BITMAP_BUFFER, Buffer);
    let out_len = header_len + BITMAP_CHUNK_BYTES;
    let mut out_words = vec![0u64; out_len.div_ceil(8)];
    let mut next_lcn = 0u64;
    let mut mask: Option<BlockMask> = None;

    loop {
        // Align `StartingLcn` to a multiple of 8 clusters per `FSCTL_GET_VOLUME_BITMAP` contract.
        let aligned_lcn = next_lcn & !7u64;
        let input =
            STARTING_LCN_INPUT_BUFFER { StartingLcn: i64::try_from(aligned_lcn).context("StartingLcn overflows i64")? };
        // SAFETY: `input` is initialized and `out_words` is 8-byte aligned and writable for `out_len` bytes.
        let (returned, more) = match unsafe {
            device_io_control(
                handle,
                Some(event),
                FSCTL_GET_VOLUME_BITMAP,
                (&raw const input).cast(),
                size_of::<STARTING_LCN_INPUT_BUFFER>() as u32,
                out_words.as_mut_ptr().cast(),
                out_len as u32,
            )
        } {
            Ok(n) => ((n as usize).min(out_len), false),
            Err((ERROR_MORE_DATA, n)) => ((n as usize).min(out_len), true),
            Err((ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED, _)) => {
                log::info!("FSCTL_GET_VOLUME_BITMAP unsupported on volume; falling back to all_allocated");
                return Ok(BlockMask::all_allocated(geom.logical_size, block_size));
            }
            Err((err, _)) => bail!("FSCTL_GET_VOLUME_BITMAP(lcn={aligned_lcn}) failed (win32 error {err})"),
        };

        if returned < header_len {
            bail!("FSCTL_GET_VOLUME_BITMAP returned truncated header ({returned} bytes)");
        }
        let base = out_words.as_ptr().cast::<u8>();
        // SAFETY: `out_words` holds `out_len >= returned >= header_len` (16 bytes), covering `StartingLcn` at offset 0.
        let actual_start = unsafe { std::ptr::read_unaligned(base.cast::<i64>()) };
        // SAFETY: `BitmapSize` (`i64`) occupies bytes 8..16, within `header_len <= returned <= out_len`.
        let bitmap_clusters = unsafe { std::ptr::read_unaligned(base.add(8).cast::<i64>()) };
        if actual_start < 0 || bitmap_clusters < 0 {
            bail!("FSCTL_GET_VOLUME_BITMAP returned negative metadata ({actual_start}, {bitmap_clusters})");
        }
        let actual_start_u64 = actual_start as u64;
        let max_buf_bytes = returned - header_len;
        let remaining_bytes = usize::try_from((bitmap_clusters as u64).div_ceil(8)).unwrap_or(max_buf_bytes);
        let valid_bytes = max_buf_bytes.min(remaining_bytes);
        // SAFETY: `base` points into `out_words` and `header_len + valid_bytes <= returned <= out_len`.
        let chunk = unsafe { std::slice::from_raw_parts(base.add(header_len), valid_bytes) };

        match &mut mask {
            None => {
                mask = Some(BlockMask::from_ntfs_volume_bitmap(
                    chunk,
                    actual_start_u64,
                    geom.bytes_per_cluster,
                    geom.total_clusters,
                    geom.logical_size,
                    block_size,
                ));
            }
            Some(m) => {
                m.mark_ntfs_clusters(
                    chunk,
                    actual_start_u64,
                    geom.bytes_per_cluster,
                    geom.total_clusters,
                    geom.logical_size,
                    block_size,
                );
            }
        }

        let advanced = actual_start_u64.saturating_add((valid_bytes as u64).saturating_mul(8)) & !7u64;
        if more && (valid_bytes == 0 || advanced <= aligned_lcn) {
            bail!(
                "FSCTL_GET_VOLUME_BITMAP made no progress with ERROR_MORE_DATA \
                 (aligned_lcn={aligned_lcn}, actual_start_u64={actual_start_u64}, \
                  valid_bytes={valid_bytes}, total_clusters={})",
                geom.total_clusters
            );
        }
        if !more || advanced >= geom.total_clusters {
            break;
        }
        next_lcn = advanced;
    }

    Ok(mask.unwrap_or_else(|| {
        BlockMask::from_ntfs_volume_bitmap(
            &[],
            0,
            geom.bytes_per_cluster,
            geom.total_clusters,
            geom.logical_size,
            block_size,
        )
    }))
}

pub fn query_volume_layout(shadow_dev: &str, block_size: u32) -> anyhow::Result<OpenedVolumeLayout> {
    let event = create_manual_reset_event().context("CreateEventW")?;
    let (handle, extended_dasd_err) = open_overlapped_shadow(shadow_dev, &event)?;
    let geometry = query_geometry(&handle, &event, shadow_dev)?;
    if geometry.is_ntfs
        && let Some(err) = extended_dasd_err
    {
        bail!("FSCTL_ALLOW_EXTENDED_DASD_IO({shadow_dev}) failed on NTFS volume (win32 error {err})");
    }
    let allocated_mask = query_volume_bitmap(&handle, &event, geometry, block_size)?;
    Ok(OpenedVolumeLayout { handle, event, geometry, block_size, allocated_mask: Some(allocated_mask) })
}

fn is_media_error(err: u32) -> bool {
    matches!(err, ERROR_CRC | ERROR_IO_DEVICE | ERROR_SECTOR_NOT_FOUND)
}

struct ReaderCtx {
    file: Arc<ThreadSafeHandle>,
    iocp: Arc<ThreadSafeHandle>,
    split_event: OwnedHandle,
    geom: VolumeGeometry,
    block_size: u32,
    allocated_mask: Arc<BlockMask>,
    exclusions: Arc<ExclusionSet>,
    shared: Arc<SharedState>,
}

fn overlaps_exclusion(exclusions: &ExclusionSet, start: u64, end: u64) -> bool {
    let ranges = exclusions.ranges();
    let idx = ranges.partition_point(|r| r.end <= start);
    ranges.get(idx).is_some_and(|r| r.start < end)
}

fn read_sync_range(
    file_handle: HANDLE,
    split_event: &OwnedHandle,
    no_iocp_event: HANDLE,
    file_off: u64,
    buf: &mut PageAlignedBuf,
    dst_off: usize,
    read_len: usize,
) -> Result<usize, u32> {
    assert!(dst_off.checked_add(read_len).is_some_and(|end| end <= buf.len()));
    // SAFETY: `split_event` is an owned manual-reset event handle.
    unsafe {
        ResetEvent(split_event.as_raw());
    }
    let mut ov_init = OVERLAPPED { hEvent: no_iocp_event, ..Default::default() };
    ov_init.Anonymous.Anonymous.Offset = file_off as u32;
    ov_init.Anonymous.Anonymous.OffsetHigh = (file_off >> 32) as u32;
    let ov = UnsafeCell::new(ov_init);
    let ov_ptr = ov.get();

    // SAFETY: `dst_off` is sector-aligned inside 64 KiB-aligned `buf`, `dst_off + read_len <= buf.len()`
    // was asserted above, `read_len` is sector-aligned, and `ov` stays pinned behind `UnsafeCell`
    // until `GetOverlappedResult` completes below.
    let ok = unsafe { ReadFile(file_handle, buf.as_mut_ptr().add(dst_off), read_len as u32, null_mut(), ov_ptr) };
    let err = if ok != 0 { 0 } else { last_win32_error() };
    if ok != 0 || err == ERROR_IO_PENDING {
        let mut transferred = 0u32;
        // SAFETY: `file_handle` is open, `ov_ptr` remains pinned in `UnsafeCell` until
        // `GetOverlappedResult(..., bWait = 1)` returns, and `transferred` is a writable stack local.
        if unsafe { GetOverlappedResult(file_handle, ov_ptr, &mut transferred, 1) } != 0 {
            Ok(transferred as usize)
        } else {
            Err(last_win32_error())
        }
    } else {
        Err(err)
    }
}

fn read_non_excluded_subranges(
    ctx: &ReaderCtx,
    no_iocp_event: HANDLE,
    blk: u64,
    blk_off: u64,
    blk_end: u64,
    dst_off: usize,
    buf: &mut PageAlignedBuf,
) -> Result<(), String> {
    let sector = ctx.geom.bytes_per_sector as usize;
    let sector_u64 = u64::from(ctx.geom.bytes_per_sector);
    let file_handle = ctx.file.as_raw();
    let blk_logical = (blk_end - blk_off) as usize;
    buf.as_mut_slice()[dst_off..dst_off + blk_logical].fill(0);

    let ranges = ctx.exclusions.ranges();
    let mut idx = ranges.partition_point(|r| r.end <= blk_off);
    let mut cur = blk_off;

    let read_piece = |buf: &mut PageAlignedBuf, start: u64, end: u64| -> Result<(), String> {
        let sub_logical = (end - start) as usize;
        let sub_read = sub_logical.next_multiple_of(sector);
        let sub_dst_off = dst_off + (start - blk_off) as usize;
        if sub_dst_off + sub_read > buf.len() {
            return Err(format!("split read buffer overflow at byte offset {start}"));
        }
        match read_sync_range(file_handle, &ctx.split_event, no_iocp_event, start, buf, sub_dst_off, sub_read) {
            Ok(n) if n >= sub_logical => Ok(()),
            Ok(n) => {
                Err(format!("short media read at byte offset {start} (block {blk}: got {n} of {sub_logical} bytes)"))
            }
            Err(err) => {
                Err(format!("unreported media read error at byte offset {start} (block {blk}, win32 error {err})"))
            }
        }
    };

    while let Some(r) = ranges.get(idx) {
        if r.start >= blk_end {
            break;
        }
        if ctx.shared.is_cancelled() {
            return Err("volume read cancelled during media-error split".into());
        }
        // NTFS cluster exclusions (including `$BadClus:$Bad`) are already sector-aligned; aligning
        // outward guarantees sector-aligned `FILE_FLAG_NO_BUFFERING` sub-reads around excluded bad sectors.
        let excl_start = r.start.max(blk_off) & !(sector_u64 - 1);
        let excl_end = r.end.min(blk_end).next_multiple_of(sector_u64).min(blk_end);
        if cur < excl_start {
            read_piece(buf, cur, excl_start)?;
        }
        cur = cur.max(excl_end);
        idx += 1;
    }
    if cur < blk_end {
        if ctx.shared.is_cancelled() {
            return Err("volume read cancelled during media-error split".into());
        }
        read_piece(buf, cur, blk_end)?;
    }
    Ok(())
}

fn split_media_error_read(
    ctx: &ReaderCtx,
    run: ReadRun,
    logical_len: usize,
    buf: &mut PageAlignedBuf,
    orig_err: u32,
) -> Result<(), String> {
    let run_start = run.byte_offset(ctx.block_size);
    let run_end = run_start.saturating_add(logical_len as u64);
    if run.block_count <= 1 && !overlaps_exclusion(&ctx.exclusions, run_start, run_end) {
        return Err(format!(
            "unreported media read error at byte offset {run_start} (block {}, win32 error {orig_err})",
            run.start_block
        ));
    }

    buf.as_mut_slice()[..logical_len].fill(0);
    // Low bit set on `hEvent` suppresses IOCP notification for synchronous split reads.
    let no_iocp_event = (ctx.split_event.as_raw() as usize | 1) as HANDLE;
    let sector = ctx.geom.bytes_per_sector as usize;
    let bs = u64::from(ctx.block_size);
    let file_handle = ctx.file.as_raw();

    for rel in 0..u64::from(run.block_count) {
        if ctx.shared.is_cancelled() {
            return Err("volume read cancelled during media-error split".into());
        }
        let blk = run.start_block + rel;
        let blk_off = blk * bs;
        let blk_logical_u64 = ctx.geom.logical_size.saturating_sub(blk_off).min(bs);
        if blk_logical_u64 == 0 || !ctx.allocated_mask.get(blk) || ctx.exclusions.is_full_skip(blk_off, blk_logical_u64)
        {
            continue;
        }
        let blk_end = blk_off + blk_logical_u64;
        let blk_logical = blk_logical_u64 as usize;
        let blk_read = blk_logical.next_multiple_of(sector);
        let dst_off = (rel as usize) * (ctx.block_size as usize);
        if dst_off + blk_read > buf.len() {
            return Err(format!("split read buffer overflow at byte offset {blk_off}"));
        }

        // Skip re-reading whole blocks overlapping exclusions (including `$BadClus:$Bad`) so
        // known bad sectors stay zeroed without triggering a redundant 5-30s media-retry timeout.
        if overlaps_exclusion(&ctx.exclusions, blk_off, blk_end) {
            read_non_excluded_subranges(ctx, no_iocp_event, blk, blk_off, blk_end, dst_off, buf)?;
            continue;
        }

        match read_sync_range(file_handle, &ctx.split_event, no_iocp_event, blk_off, buf, dst_off, blk_read) {
            Ok(n) if n >= blk_logical => {}
            Ok(n) => {
                return Err(format!(
                    "short media read at byte offset {blk_off} (block {blk}: got {n} of {blk_logical} bytes)"
                ));
            }
            Err(err) => {
                return Err(format!(
                    "unreported media read error at byte offset {blk_off} (block {blk}, win32 error {err})"
                ));
            }
        }
    }
    Ok(())
}

/// Ensures every in-flight kernel IRP is cancelled and drained (or its `OVERLAPPED` + DMA buffers
/// intentionally leaked on drain failure) on both normal return and unwind.
struct InFlightDrainGuard {
    file: Arc<ThreadSafeHandle>,
    iocp: Arc<ThreadSafeHandle>,
    // Heap-pinned `UnsafeCell<SlotOverlapped>` array; accessed strictly through shared indexing and
    // `UnsafeCell::get()` so submitting a free slot never forms `&mut [SlotOverlapped; QUEUE_DEPTH]`
    // while other slots are concurrently owned by in-flight kernel IRPs.
    ovs: Option<Box<[UnsafeCell<SlotOverlapped>; QUEUE_DEPTH]>>,
    in_flight_slots: [Option<InFlightSlot>; QUEUE_DEPTH],
    in_flight: usize,
}

impl InFlightDrainGuard {
    fn new(file: Arc<ThreadSafeHandle>, iocp: Arc<ThreadSafeHandle>) -> Self {
        let ovs = Box::new(std::array::from_fn(|slot_idx| {
            UnsafeCell::new(SlotOverlapped { overlapped: OVERLAPPED::default(), slot_idx })
        }));
        Self { file, iocp, ovs: Some(ovs), in_flight_slots: std::array::from_fn(|_| None), in_flight: 0 }
    }

    fn slot_ov_ptr(&self, slot_idx: usize) -> *mut OVERLAPPED {
        self.ovs.as_ref().expect("ovs live until Drop")[slot_idx].get().cast::<OVERLAPPED>()
    }
}

impl Drop for InFlightDrainGuard {
    fn drop(&mut self) {
        if self.in_flight > 0 {
            // SAFETY: `self.file` is an open Win32 handle; null `lpOverlapped` cancels all pending I/O on it.
            unsafe {
                CancelIoEx(self.file.as_raw(), null());
            }
            while self.in_flight > 0 {
                let mut transferred = 0u32;
                let mut key = 0usize;
                let mut ov_ptr: *mut OVERLAPPED = null_mut();
                // SAFETY: `self.iocp` is an open completion port and output pointers are writable stack locals.
                let ok = unsafe {
                    GetQueuedCompletionStatus(self.iocp.as_raw(), &mut transferred, &mut key, &mut ov_ptr, INFINITE)
                };
                if !ov_ptr.is_null() {
                    self.in_flight -= 1;
                    // SAFETY: `ov_ptr` is non-null, points to field 0 (`offset_of! == 0`) of a live
                    // `SlotOverlapped` in `self.ovs`, and kernel ownership of this slot ended on dequeue.
                    let slot_idx = unsafe { (*ov_ptr.cast::<SlotOverlapped>()).slot_idx };
                    self.in_flight_slots[slot_idx] = None;
                } else if ok == 0 && key != WAKE_KEY {
                    log::error!(
                        "GetQueuedCompletionStatus failed while draining {} in-flight reads: {}",
                        self.in_flight,
                        last_os_error()
                    );
                    break;
                }
            }
        }

        if self.in_flight > 0 {
            // Never free `OVERLAPPED` or DMA buffers while kernel IRPs may still write into them.
            log::error!("leaking OVERLAPPED table and {} in-flight DMA buffer(s) after drain failure", self.in_flight);
            if let Some(ovs) = self.ovs.take() {
                std::mem::forget(ovs);
            }
            for slot in &mut self.in_flight_slots {
                if let Some(s) = slot.take() {
                    std::mem::forget(s.buf);
                }
            }
        }
    }
}

struct EofGuard<'a> {
    shared: &'a SharedState,
    armed: bool,
}

impl Drop for EofGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut st = self.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
        if thread::panicking() && st.error.is_none() {
            st.error = Some("IOCP volume reader thread panicked".into());
        }
        st.eof = true;
        self.shared.cv.notify_all();
    }
}

fn iocp_reader_loop(ctx: ReaderCtx, runs: Arc<[ReadRun]>) {
    set_low_io_priority();

    // Declaration order is load-bearing on unwind: `guard` cancels and drains all kernel IRPs
    // before `eof_guard` wakes the consumer thread.
    let mut eof_guard = EofGuard { shared: &ctx.shared, armed: true };
    let mut guard = InFlightDrainGuard::new(Arc::clone(&ctx.file), Arc::clone(&ctx.iocp));

    let mut free_slot_ids: Vec<usize> = (0..QUEUE_DEPTH).rev().collect();
    let mut local_free_bufs: Vec<PageAlignedBuf> = Vec::with_capacity(QUEUE_DEPTH);
    let mut reordered: BTreeMap<usize, CompletedRun> = BTreeMap::new();
    let mut next_submit = 0usize;
    let mut next_deliver = 0usize;
    let mut fatal_err: Option<String> = None;

    let sector = ctx.geom.bytes_per_sector as usize;

    while fatal_err.is_none() && !ctx.shared.is_cancelled() {
        if local_free_bufs.is_empty() && next_submit < runs.len() && !free_slot_ids.is_empty() {
            let mut st = ctx.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
            local_free_bufs.append(&mut st.free_bufs);
        }

        while next_submit < runs.len() && !free_slot_ids.is_empty() && !ctx.shared.is_cancelled() {
            let Some(buf) = local_free_bufs.pop() else {
                break;
            };
            let slot_idx = free_slot_ids.pop().expect("non-empty free_slot_ids");
            let run = runs[next_submit];
            let byte_off = run.byte_offset(ctx.block_size);
            let logical_len = run.byte_len(ctx.block_size, ctx.geom.logical_size) as usize;
            let read_len = logical_len.next_multiple_of(sector);
            if read_len > buf.len() {
                let cap = buf.len();
                local_free_bufs.push(buf);
                free_slot_ids.push(slot_idx);
                fatal_err =
                    Some(format!("coalesced read size {read_len} exceeds {cap}-byte slot buffer at offset {byte_off}"));
                break;
            }

            let mut ov_init = OVERLAPPED::default();
            ov_init.Anonymous.Anonymous.Offset = byte_off as u32;
            ov_init.Anonymous.Anonymous.OffsetHigh = (byte_off >> 32) as u32;
            let ov_ptr = guard.slot_ov_ptr(slot_idx);
            // SAFETY: `slot_idx` was popped from `free_slot_ids` (no kernel IRP references this slot),
            // and `offset_of!(SlotOverlapped, overlapped) == 0` is asserted at compile time.
            unsafe {
                ov_ptr.write(ov_init);
            }
            guard.in_flight_slots[slot_idx] = Some(InFlightSlot { run_idx: next_submit, run, logical_len, buf });

            let buf_ptr = guard.in_flight_slots[slot_idx].as_mut().expect("just inserted").buf.as_mut_ptr();
            // SAFETY: `ctx.file` is open, `buf_ptr` points to 64 KiB-aligned memory owned by
            // `guard.in_flight_slots[slot_idx]` with `read_len <= buf.len()` checked above, `read_len`
            // is sector-aligned, and `ov_ptr` is heap-pinned inside `guard.ovs` until completion or drain.
            let ok = unsafe { ReadFile(ctx.file.as_raw(), buf_ptr, read_len as u32, null_mut(), ov_ptr) };
            // Without `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, both synchronous `ok != 0` and
            // `ERROR_IO_PENDING` post a completion packet to `iocp`.
            let err = if ok != 0 { 0 } else { last_win32_error() };
            if ok != 0 || err == ERROR_IO_PENDING {
                guard.in_flight += 1;
                next_submit += 1;
            } else {
                let mut slot = guard.in_flight_slots[slot_idx].take().expect("just inserted");
                free_slot_ids.push(slot_idx);
                if is_media_error(err) {
                    match split_media_error_read(&ctx, slot.run, slot.logical_len, &mut slot.buf, err) {
                        Ok(()) => {
                            reordered.insert(
                                slot.run_idx,
                                CompletedRun { run: slot.run, valid_bytes: slot.logical_len, buf: slot.buf },
                            );
                            next_submit += 1;
                        }
                        Err(msg) => {
                            local_free_bufs.push(slot.buf);
                            fatal_err = Some(msg);
                            break;
                        }
                    }
                } else {
                    local_free_bufs.push(slot.buf);
                    fatal_err = Some(format!("volume ReadFile failed at byte offset {byte_off} (win32 error {err})"));
                    break;
                }
            }
        }

        if reordered.contains_key(&next_deliver) {
            let mut st = ctx.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
            while let Some(done) = reordered.remove(&next_deliver) {
                st.ready.push_back(done);
                next_deliver += 1;
            }
            ctx.shared.cv.notify_all();
        }

        if fatal_err.is_some() || ctx.shared.is_cancelled() {
            break;
        }
        if next_submit == runs.len() && guard.in_flight == 0 {
            break;
        }

        if guard.in_flight > 0 {
            let mut transferred = 0u32;
            let mut key = 0usize;
            let mut ov_ptr: *mut OVERLAPPED = null_mut();
            // SAFETY: `ctx.iocp` is an open completion port and output pointers are writable stack locals.
            let ok = unsafe {
                GetQueuedCompletionStatus(ctx.iocp.as_raw(), &mut transferred, &mut key, &mut ov_ptr, INFINITE)
            };
            if key == WAKE_KEY && ov_ptr.is_null() {
                continue;
            }
            if ov_ptr.is_null() {
                fatal_err = Some(format!("GetQueuedCompletionStatus failed: {}", last_os_error()));
                break;
            }
            guard.in_flight -= 1;
            // SAFETY: `ov_ptr` is non-null, points to field 0 (`offset_of! == 0`) of a live
            // `SlotOverlapped` in `guard.ovs`, and kernel ownership of this slot ended on dequeue.
            let slot_idx = unsafe { (*ov_ptr.cast::<SlotOverlapped>()).slot_idx };
            let mut slot = guard.in_flight_slots[slot_idx].take().expect("completed slot must be in flight");
            free_slot_ids.push(slot_idx);

            if ok != 0 {
                if (transferred as usize) < slot.logical_len {
                    let off = slot.run.byte_offset(ctx.block_size);
                    local_free_bufs.push(slot.buf);
                    fatal_err = Some(format!(
                        "short volume read at byte offset {off}: got {transferred} of {} bytes",
                        slot.logical_len
                    ));
                    break;
                }
                reordered
                    .insert(slot.run_idx, CompletedRun { run: slot.run, valid_bytes: slot.logical_len, buf: slot.buf });
            } else {
                let err = last_win32_error();
                if ctx.shared.is_cancelled() && err == ERROR_OPERATION_ABORTED {
                    local_free_bufs.push(slot.buf);
                    break;
                }
                if is_media_error(err) {
                    match split_media_error_read(&ctx, slot.run, slot.logical_len, &mut slot.buf, err) {
                        Ok(()) => {
                            reordered.insert(
                                slot.run_idx,
                                CompletedRun { run: slot.run, valid_bytes: slot.logical_len, buf: slot.buf },
                            );
                        }
                        Err(msg) => {
                            local_free_bufs.push(slot.buf);
                            fatal_err = Some(msg);
                            break;
                        }
                    }
                } else {
                    let off = slot.run.byte_offset(ctx.block_size);
                    local_free_bufs.push(slot.buf);
                    fatal_err =
                        Some(format!("overlapped volume ReadFile failed at byte offset {off} (win32 error {err})"));
                    break;
                }
            }
        } else {
            let mut st = ctx.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
            while st.free_bufs.is_empty() && !ctx.shared.is_cancelled() {
                st = ctx.shared.cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            local_free_bufs.append(&mut st.free_bufs);
        }
    }

    // Drain all in-flight kernel IRPs before signaling EOF to the consumer thread.
    drop(guard);

    let mut st = ctx.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
    if fatal_err.is_none() && !ctx.shared.is_cancelled() {
        while let Some(done) = reordered.remove(&next_deliver) {
            st.ready.push_back(done);
            next_deliver += 1;
        }
    }
    if let Some(msg) = fatal_err {
        st.error = Some(msg);
    }
    st.eof = true;
    ctx.shared.cv.notify_all();
    eof_guard.armed = false;
}

pub struct IocpVolumeReader {
    geometry: VolumeGeometry,
    block_size: u32,
    allocated_mask: Arc<BlockMask>,
    exclusions: Arc<ExclusionSet>,
    runs: Arc<[ReadRun]>,
    zero_run_cursor: usize,
    shared: Arc<SharedState>,
    file: Arc<ThreadSafeHandle>,
    iocp: Option<Arc<ThreadSafeHandle>>,
    worker: Option<JoinHandle<()>>,
    current: Option<CompletedRun>,
    cursor: u64,
}

impl IocpVolumeReader {
    pub fn open_from_layout(
        layout: OpenedVolumeLayout,
        allocated_mask: BlockMask,
        exclusions: ExclusionSet,
        cancel: Arc<AtomicBool>,
    ) -> anyhow::Result<Self> {
        let OpenedVolumeLayout { handle, event: split_event, geometry, block_size, .. } = layout;
        if block_size == 0 || !block_size.is_power_of_two() || u64::from(block_size) > DEFAULT_MAX_RUN_BYTES {
            bail!("invalid block_size {block_size} for IocpVolumeReader");
        }
        if geometry.bytes_per_sector == 0
            || !geometry.bytes_per_sector.is_power_of_two()
            || geometry.bytes_per_sector > block_size
        {
            bail!(
                "invalid bytes_per_sector {} for block_size {block_size} in IocpVolumeReader",
                geometry.bytes_per_sector
            );
        }

        let runs: Arc<[ReadRun]> = Arc::from(coalesce_runs(
            &allocated_mask,
            &exclusions,
            block_size,
            geometry.logical_size,
            DEFAULT_MAX_RUN_BYTES,
            DEFAULT_MAX_GAP_BYTES,
        ));

        let file = Arc::new(ThreadSafeHandle(handle));
        let allocated_mask = Arc::new(allocated_mask);
        let exclusions = Arc::new(exclusions);

        if runs.is_empty() {
            let shared = Arc::new(SharedState {
                mu: Mutex::new(QueueState { free_bufs: Vec::new(), ready: VecDeque::new(), eof: true, error: None }),
                cv: Condvar::new(),
                cancel: AtomicBool::new(false),
                ext_cancel: cancel,
            });
            return Ok(Self {
                geometry,
                block_size,
                allocated_mask,
                exclusions,
                runs,
                zero_run_cursor: 0,
                shared,
                file,
                iocp: None,
                worker: None,
                current: None,
                cursor: 0,
            });
        }

        // SAFETY: `file` is an open `FILE_FLAG_OVERLAPPED` handle not yet bound to an IOCP;
        // null `ExistingCompletionPort` creates a new completion port.
        let raw_iocp = unsafe { CreateIoCompletionPort(file.as_raw(), null_mut(), READ_KEY, 1) };
        // SAFETY: `CreateIoCompletionPort` returns null on failure or a newly owned IOCP handle.
        let iocp_handle = unsafe { OwnedHandle::from_raw(raw_iocp) }
            .ok_or_else(|| anyhow::Error::new(last_os_error()).context("CreateIoCompletionPort"))?;

        let sector = geometry.bytes_per_sector as usize;
        let slot_count = runs.len().min(QUEUE_DEPTH);
        let max_run_read_len = runs
            .iter()
            .map(|r| (r.byte_len(block_size, geometry.logical_size) as usize).next_multiple_of(sector))
            .max()
            .unwrap_or(0)
            .clamp(sector, SLOT_BUF_BYTES);
        let mut free_bufs = Vec::with_capacity(slot_count);
        for _ in 0..slot_count {
            free_bufs.push(PageAlignedBuf::new(max_run_read_len).context("allocating IOCP slot buffer")?);
        }

        let iocp = Arc::new(ThreadSafeHandle(iocp_handle));
        let shared = Arc::new(SharedState {
            mu: Mutex::new(QueueState { free_bufs, ready: VecDeque::new(), eof: false, error: None }),
            cv: Condvar::new(),
            cancel: AtomicBool::new(false),
            ext_cancel: cancel,
        });

        let ctx = ReaderCtx {
            file: Arc::clone(&file),
            iocp: Arc::clone(&iocp),
            split_event,
            geom: geometry,
            block_size,
            allocated_mask: Arc::clone(&allocated_mask),
            exclusions: Arc::clone(&exclusions),
            shared: Arc::clone(&shared),
        };
        let worker_runs = Arc::clone(&runs);
        let worker = thread::Builder::new()
            .name("strata-iocp-reader".into())
            .spawn(move || {
                iocp_reader_loop(ctx, worker_runs);
            })
            .context("spawning strata-iocp-reader thread")?;

        Ok(Self {
            geometry,
            block_size,
            allocated_mask,
            exclusions,
            runs,
            zero_run_cursor: 0,
            shared,
            file,
            iocp: Some(iocp),
            worker: Some(worker),
            current: None,
            cursor: 0,
        })
    }

    fn cancel_worker(&self) {
        if self.worker.is_none() {
            return;
        }
        // Hold `shared.mu` across setting `cancel` and notifying `cv` so the worker cannot miss
        // the wakeup between checking `cancel` and entering `cv.wait` when `free_bufs` is empty.
        let first = {
            let _st = self.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
            let was_cancelled = self.shared.cancel.swap(true, Ordering::AcqRel);
            if !was_cancelled {
                self.shared.cv.notify_all();
            }
            !was_cancelled
        };
        if first {
            // SAFETY: `self.file` and `iocp` are valid Win32 handles kept alive until `Drop`
            // joins the worker thread and drains all in-flight I/O.
            unsafe {
                CancelIoEx(self.file.as_raw(), null());
                if let Some(iocp) = &self.iocp {
                    PostQueuedCompletionStatus(iocp.as_raw(), 0, WAKE_KEY, null());
                }
            }
        }
    }

    fn recycle_buf(&self, buf: PageAlignedBuf) {
        let should_wake = {
            let mut st = self.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
            let was_empty = st.free_bufs.is_empty();
            st.free_bufs.push(buf);
            if was_empty {
                self.shared.cv.notify_all();
            }
            was_empty
        };
        if should_wake && let Some(iocp) = &self.iocp {
            // SAFETY: `iocp` is a valid completion port kept alive until `Drop` joins the worker;
            // null `OVERLAPPED` is valid for `WAKE_KEY`.
            unsafe {
                PostQueuedCompletionStatus(iocp.as_raw(), 0, WAKE_KEY, null());
            }
        }
    }

    fn next_completed_run(&mut self) -> strata_blockio::Result<Option<CompletedRun>> {
        let mut st = self.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.shared.ext_cancel.load(Ordering::Acquire) {
                drop(st);
                self.cancel_worker();
                return Err(strata_blockio::Error::Cancelled);
            }
            if let Some(run) = st.ready.pop_front() {
                return Ok(Some(run));
            }
            if let Some(msg) = &st.error {
                return Err(strata_blockio::Error::Io(std::io::Error::other(msg.clone())));
            }
            if st.eof {
                return Ok(None);
            }
            let (guard, _) = self.shared.cv.wait_timeout(st, CANCEL_POLL_INTERVAL).unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
    }
}

impl ResyncSource for IocpVolumeReader {
    fn is_zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<bool> {
        if self.shared.ext_cancel.load(Ordering::Acquire) {
            self.cancel_worker();
            return Err(strata_blockio::Error::Cancelled);
        }
        let req_end = offset
            .checked_add(len)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("is_zero_range range overflow".into()))?;
        if req_end > self.geometry.logical_size {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "is_zero_range range {offset}..{req_end} exceeds logical_size {}",
                self.geometry.logical_size
            )));
        }
        if len == 0 {
            return Ok(true);
        }
        let bs = self.block_size;
        let logical_size = self.geometry.logical_size;
        if self.zero_run_cursor > 0 {
            let prev = self.runs[self.zero_run_cursor - 1];
            if prev.byte_offset(bs) + prev.byte_len(bs, logical_size) > offset {
                self.zero_run_cursor =
                    self.runs.partition_point(|r| r.byte_offset(bs) + r.byte_len(bs, logical_size) <= offset);
            }
        }
        while self.zero_run_cursor < self.runs.len() {
            let run = self.runs[self.zero_run_cursor];
            let run_start = run.byte_offset(bs);
            let run_end = run_start + run.byte_len(bs, logical_size);
            if run_end <= offset {
                self.zero_run_cursor += 1;
            } else {
                return Ok(run_start >= req_end);
            }
        }
        Ok(true)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        if self.shared.ext_cancel.load(Ordering::Acquire) {
            self.cancel_worker();
            return Err(strata_blockio::Error::Cancelled);
        }
        let req_end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("read_at range overflow".into()))?;
        if req_end > self.geometry.logical_size {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "read_at range {offset}..{req_end} exceeds logical_size {}",
                self.geometry.logical_size
            )));
        }
        if offset < self.cursor {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "IocpVolumeReader requires forward LBA order (offset {offset} < cursor {})",
                self.cursor
            )));
        }
        self.cursor = req_end;
        if buf.is_empty() {
            return Ok(());
        }

        let bs = u64::from(self.block_size);
        let logical_size = self.geometry.logical_size;
        let mut filled_to = 0usize;

        loop {
            if self.current.is_none() {
                self.current = self.next_completed_run()?;
                if self.current.is_none() {
                    break;
                }
            }

            let (run_start, run_end) = {
                let cur = self.current.as_ref().expect("checked Some");
                let start = cur.run.byte_offset(self.block_size);
                (start, start + cur.valid_bytes as u64)
            };

            if run_end <= offset {
                let old = self.current.take().expect("checked Some");
                self.recycle_buf(old.buf);
                continue;
            }
            if run_start >= req_end {
                break;
            }

            {
                let cur = self.current.as_ref().expect("checked Some");
                let src_bytes = cur.buf.as_slice();
                let start_blk = cur.run.start_block.max(offset / bs);
                let end_blk = cur.run.end_block().min(req_end.div_ceil(bs));
                for blk in start_blk..end_blk {
                    let blk_start = blk * bs;
                    let blk_end = blk_start.saturating_add(bs).min(logical_size);
                    if !self.allocated_mask.get(blk) || self.exclusions.is_full_skip(blk_start, blk_end - blk_start) {
                        continue;
                    }

                    let ov_start = blk_start.max(offset);
                    let ov_end = blk_end.min(req_end);
                    let src_off = (ov_start - run_start) as usize;
                    let dst_off = (ov_start - offset) as usize;
                    let copy_len = (ov_end - ov_start) as usize;
                    if dst_off > filled_to {
                        buf[filled_to..dst_off].fill(0);
                    }
                    let dst = &mut buf[dst_off..dst_off + copy_len];
                    dst.copy_from_slice(&src_bytes[src_off..src_off + copy_len]);
                    self.exclusions.mask_range(ov_start, dst);
                    filled_to = dst_off + copy_len;
                }
            }

            if run_end <= req_end {
                let done = self.current.take().expect("checked Some");
                self.recycle_buf(done.buf);
            } else {
                break;
            }
        }

        if filled_to < buf.len() {
            buf[filled_to..].fill(0);
        }

        Ok(())
    }
}

impl Drop for IocpVolumeReader {
    fn drop(&mut self) {
        if self.worker.is_none() {
            return;
        }
        if let Some(cur) = self.current.take() {
            let mut st = self.shared.mu.lock().unwrap_or_else(|e| e.into_inner());
            st.free_bufs.push(cur.buf);
        }
        self.cancel_worker();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
