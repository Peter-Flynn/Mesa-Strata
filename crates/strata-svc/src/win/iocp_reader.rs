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

use anyhow::{Context, bail};
use strata_blockio::resync::ResyncSource;
use windows_sys::Win32::Foundation::{
    ERROR_CRC, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_IO_DEVICE, ERROR_IO_PENDING, ERROR_MORE_DATA,
    ERROR_NOT_SUPPORTED, ERROR_OPERATION_ABORTED, ERROR_SECTOR_NOT_FOUND, GENERIC_READ, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, ReadFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, DeviceIoControl, GetOverlappedResult, GetQueuedCompletionStatus, OVERLAPPED,
    PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::Ioctl::{
    DISK_GEOMETRY, FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_VOLUME_BITMAP,
    GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY, IOCTL_DISK_GET_LENGTH_INFO, NTFS_VOLUME_DATA_BUFFER,
    STARTING_LCN_INPUT_BUFFER, VOLUME_BITMAP_BUFFER,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, ResetEvent};

use crate::bitmap::BlockMask;
use crate::coalesce::{DEFAULT_MAX_GAP_BYTES, DEFAULT_MAX_RUN_BYTES, ReadRun, coalesce_runs};
use crate::exclusions::{BlockExclusion, ExclusionSet};
use crate::win::{OwnedHandle, PageAlignedBuf, last_os_error, last_win32_error, set_low_io_priority, to_wide};

pub const QUEUE_DEPTH: usize = 32;
const SLOT_BUF_BYTES: usize = DEFAULT_MAX_RUN_BYTES as usize;
const BITMAP_CHUNK_BYTES: usize = 1024 * 1024;
const READ_KEY: usize = 1;
const WAKE_KEY: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeGeometry {
    pub logical_size: u64,
    pub bytes_per_sector: u32,
    pub bytes_per_cluster: u64,
    pub total_clusters: u64,
    pub is_ntfs: bool,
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
}

struct InFlightSlot {
    run_idx: usize,
    run: ReadRun,
    logical_len: usize,
    buf: PageAlignedBuf,
}

fn create_manual_reset_event() -> anyhow::Result<OwnedHandle> {
    // SAFETY: Anonymous manual-reset unsignaled event with default security attributes.
    let raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    // SAFETY: `CreateEventW` returns null on failure or a newly owned event handle.
    unsafe { OwnedHandle::from_raw(raw) }.ok_or_else(|| anyhow::Error::new(last_os_error()).context("CreateEventW"))
}

fn open_overlapped_shadow(shadow_dev: &str) -> anyhow::Result<OwnedHandle> {
    let trimmed = shadow_dev.trim_end_matches('\\');
    let wide = to_wide(trimmed);
    // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED` is required for IOCP.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned volume handle.
    let handle = unsafe { OwnedHandle::from_raw(raw) }
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context(format!("CreateFileW({trimmed})")))?;

    // Must be issued before reading past NTFS volume EOF to reach the partition-end backup boot sector.
    let event = create_manual_reset_event()?;
    device_io_control_overlapped(
        handle.as_raw(),
        event.as_raw(),
        FSCTL_ALLOW_EXTENDED_DASD_IO,
        null(),
        0,
        null_mut(),
        0,
    )
    .map_err(|(err, _)| anyhow::anyhow!("FSCTL_ALLOW_EXTENDED_DASD_IO({trimmed}) failed (win32 error {err})"))?;

    Ok(handle)
}

/// Runs `DeviceIoControl` synchronously on a `FILE_FLAG_OVERLAPPED` handle via a manual-reset event.
/// Must be called before associating `handle` with an IOCP (or with the event's low bit set).
fn device_io_control_overlapped(
    handle: HANDLE,
    event: HANDLE,
    ioctl: u32,
    in_buf: *const core::ffi::c_void,
    in_len: u32,
    out_buf: *mut core::ffi::c_void,
    out_len: u32,
) -> Result<u32, (u32, u32)> {
    // SAFETY: `event` is a valid manual-reset event handle.
    unsafe {
        ResetEvent(event);
    }
    let ov = UnsafeCell::new(OVERLAPPED { hEvent: event, ..Default::default() });
    let ov_ptr = ov.get();
    let mut returned = 0u32;
    // SAFETY: Caller supplies valid input/output pointers for `in_len`/`out_len`; `ov` stays pinned
    // behind `UnsafeCell` until `GetOverlappedResult` completes below.
    let ok = unsafe { DeviceIoControl(handle, ioctl, in_buf, in_len, out_buf, out_len, &mut returned, ov_ptr) };
    if ok != 0 {
        return Ok(returned);
    }
    let err = last_win32_error();
    if err != ERROR_IO_PENDING {
        return Err((err, returned));
    }
    // SAFETY: `handle` and `ov_ptr` are valid; `bWait = 1` blocks until the kernel finishes touching `ov`/buffers.
    let ok = unsafe { GetOverlappedResult(handle, ov_ptr, &mut returned, 1) };
    if ok != 0 { Ok(returned) } else { Err((last_win32_error(), returned)) }
}

fn query_geometry(handle: HANDLE, event: HANDLE) -> anyhow::Result<VolumeGeometry> {
    let mut len_info = GET_LENGTH_INFORMATION::default();
    device_io_control_overlapped(
        handle,
        event,
        IOCTL_DISK_GET_LENGTH_INFO,
        null(),
        0,
        (&raw mut len_info).cast(),
        size_of::<GET_LENGTH_INFORMATION>() as u32,
    )
    .map_err(|(err, _)| anyhow::anyhow!("IOCTL_DISK_GET_LENGTH_INFO failed (win32 error {err})"))?;
    if len_info.Length < 0 {
        bail!("IOCTL_DISK_GET_LENGTH_INFO returned negative length {}", len_info.Length);
    }
    let logical_size = len_info.Length as u64;

    let mut ntfs = NTFS_VOLUME_DATA_BUFFER::default();
    match device_io_control_overlapped(
        handle,
        event,
        FSCTL_GET_NTFS_VOLUME_DATA,
        null(),
        0,
        (&raw mut ntfs).cast(),
        size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
    ) {
        Ok(returned) if (returned as usize) >= size_of::<NTFS_VOLUME_DATA_BUFFER>() => {
            let bytes_per_sector = ntfs.BytesPerSector.max(512);
            let bytes_per_cluster = u64::from(ntfs.BytesPerCluster);
            let total_clusters = u64::try_from(ntfs.TotalClusters).unwrap_or(0);
            Ok(VolumeGeometry { logical_size, bytes_per_sector, bytes_per_cluster, total_clusters, is_ntfs: true })
        }
        Ok(returned) => bail!("FSCTL_GET_NTFS_VOLUME_DATA returned truncated buffer ({returned} bytes)"),
        Err((ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER, _)) => {
            let mut geom = DISK_GEOMETRY::default();
            let bytes_per_sector = match device_io_control_overlapped(
                handle,
                event,
                IOCTL_DISK_GET_DRIVE_GEOMETRY,
                null(),
                0,
                (&raw mut geom).cast(),
                size_of::<DISK_GEOMETRY>() as u32,
            ) {
                Ok(_) if geom.BytesPerSector >= 512 && geom.BytesPerSector.is_power_of_two() => geom.BytesPerSector,
                _ => 4096,
            };
            Ok(VolumeGeometry {
                logical_size,
                bytes_per_sector,
                bytes_per_cluster: u64::from(bytes_per_sector),
                total_clusters: 0,
                is_ntfs: false,
            })
        }
        Err((err, _)) => bail!("FSCTL_GET_NTFS_VOLUME_DATA failed (win32 error {err})"),
    }
}

fn query_volume_bitmap(
    handle: HANDLE,
    event: HANDLE,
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
        let (returned, more) = match device_io_control_overlapped(
            handle,
            event,
            FSCTL_GET_VOLUME_BITMAP,
            (&raw const input).cast(),
            size_of::<STARTING_LCN_INPUT_BUFFER>() as u32,
            out_words.as_mut_ptr().cast(),
            out_len as u32,
        ) {
            Ok(n) => (n as usize, false),
            Err((ERROR_MORE_DATA, n)) => {
                let bytes = if (n as usize) >= header_len { (n as usize).min(out_len) } else { out_len };
                (bytes, true)
            }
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
        // SAFETY: `returned >= header_len` (16 bytes), covering `StartingLcn` and `BitmapSize`.
        let actual_start = unsafe { std::ptr::read_unaligned(base.cast::<i64>()) };
        // SAFETY: Offset 8 holds `BitmapSize: i64` (remaining clusters from `actual_start` to volume end).
        let bitmap_clusters = unsafe { std::ptr::read_unaligned(base.add(8).cast::<i64>()) };
        if actual_start < 0 || bitmap_clusters < 0 {
            bail!("FSCTL_GET_VOLUME_BITMAP returned negative metadata ({actual_start}, {bitmap_clusters})");
        }
        let actual_start_u64 = actual_start as u64;
        let max_buf_bytes = returned - header_len;
        let remaining_bytes = usize::try_from((bitmap_clusters as u64).div_ceil(8)).unwrap_or(max_buf_bytes);
        let valid_bytes = max_buf_bytes.min(remaining_bytes);
        // SAFETY: `header_len + valid_bytes <= returned <= out_len`.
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

        if !more || valid_bytes == 0 {
            break;
        }
        let advanced = actual_start_u64.saturating_add((valid_bytes as u64).saturating_mul(8)) & !7u64;
        if advanced <= aligned_lcn || advanced >= geom.total_clusters {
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

/// Opens `shadow_dev` briefly to query `VolumeGeometry` and the NTFS allocated-cluster `BlockMask`
/// (with `FSCTL_ALLOW_EXTENDED_DASD_IO` and unconditional NTFS backup boot sector inclusion).
pub fn query_volume_layout(shadow_dev: &str, block_size: u32) -> anyhow::Result<(VolumeGeometry, BlockMask)> {
    let handle = open_overlapped_shadow(shadow_dev)?;
    let event = create_manual_reset_event()?;
    let geom = query_geometry(handle.as_raw(), event.as_raw())?;
    let mask = query_volume_bitmap(handle.as_raw(), event.as_raw(), geom, block_size)?;
    Ok((geom, mask))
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

fn split_media_error_read(
    ctx: &ReaderCtx,
    run: ReadRun,
    logical_len: usize,
    buf: &mut PageAlignedBuf,
    orig_err: u32,
) -> Result<(), String> {
    if run.block_count <= 1 {
        let off = run.byte_offset(ctx.block_size);
        return Err(format!(
            "unreported media read error at byte offset {off} (block {}, win32 error {orig_err})",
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
        if ctx.shared.cancel.load(Ordering::Acquire) {
            return Err("volume read cancelled during media-error split".into());
        }
        let blk = run.start_block + rel;
        if !ctx.allocated_mask.get(blk)
            || matches!(
                ctx.exclusions.classify_block(blk, ctx.block_size, ctx.geom.logical_size),
                BlockExclusion::FullSkip
            )
        {
            continue;
        }
        let blk_off = blk * bs;
        let blk_logical = ctx.geom.logical_size.saturating_sub(blk_off).min(bs) as usize;
        if blk_logical == 0 {
            continue;
        }
        let blk_read = blk_logical.next_multiple_of(sector);
        let dst_off = (rel as usize) * (ctx.block_size as usize);
        if dst_off + blk_read > buf.len() {
            return Err(format!("split read buffer overflow at byte offset {blk_off}"));
        }

        // SAFETY: `split_event` is a valid manual-reset event.
        unsafe {
            ResetEvent(ctx.split_event.as_raw());
        }
        let mut ov_init = OVERLAPPED { hEvent: no_iocp_event, ..Default::default() };
        ov_init.Anonymous.Anonymous.Offset = blk_off as u32;
        ov_init.Anonymous.Anonymous.OffsetHigh = (blk_off >> 32) as u32;
        let ov = UnsafeCell::new(ov_init);
        let ov_ptr = ov.get();

        // SAFETY: `dst_off` is a multiple of `block_size` (64 KiB/128 KiB) inside 64 KiB-aligned `buf`,
        // `blk_read` is sector-aligned, and `ov` stays pinned behind `UnsafeCell` until `GetOverlappedResult` completes.
        let ok = unsafe { ReadFile(file_handle, buf.as_mut_ptr().add(dst_off), blk_read as u32, null_mut(), ov_ptr) };
        let mut transferred = 0u32;
        let read_res = if ok != 0 {
            // SAFETY: Retrieve transferred byte count for the completed overlapped op via raw pointer.
            if unsafe { GetOverlappedResult(file_handle, ov_ptr, &mut transferred, 1) } != 0 {
                Ok(transferred as usize)
            } else {
                Err(last_win32_error())
            }
        } else {
            let err = last_win32_error();
            if err == ERROR_IO_PENDING {
                // SAFETY: Block until the kernel completes this single-block read.
                if unsafe { GetOverlappedResult(file_handle, ov_ptr, &mut transferred, 1) } != 0 {
                    Ok(transferred as usize)
                } else {
                    Err(last_win32_error())
                }
            } else {
                Err(err)
            }
        };

        match read_res {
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

fn iocp_reader_loop(ctx: ReaderCtx, runs: Arc<[ReadRun]>) {
    set_low_io_priority();

    // Heap-pinned `UnsafeCell<SlotOverlapped>` array; accessed strictly through shared indexing and
    // `UnsafeCell::get()` so submitting a free slot never forms `&mut [SlotOverlapped; QUEUE_DEPTH]`
    // while other slots are concurrently owned by in-flight kernel IRPs.
    let ovs: Box<[UnsafeCell<SlotOverlapped>; QUEUE_DEPTH]> = Box::new(std::array::from_fn(|slot_idx| {
        UnsafeCell::new(SlotOverlapped { overlapped: OVERLAPPED::default(), slot_idx })
    }));
    let mut in_flight_slots: [Option<InFlightSlot>; QUEUE_DEPTH] = std::array::from_fn(|_| None);
    let mut free_slot_ids: Vec<usize> = (0..QUEUE_DEPTH).rev().collect();
    let mut reordered: BTreeMap<usize, CompletedRun> = BTreeMap::new();
    let mut next_submit = 0usize;
    let mut next_deliver = 0usize;
    let mut in_flight = 0usize;
    let mut fatal_err: Option<String> = None;

    let sector = ctx.geom.bytes_per_sector as usize;

    while fatal_err.is_none() && !ctx.shared.cancel.load(Ordering::Acquire) {
        // Fill up to QD=32 in-flight reads while runs and preallocated buffers remain available.
        while next_submit < runs.len() && !free_slot_ids.is_empty() && !ctx.shared.cancel.load(Ordering::Acquire) {
            let maybe_buf = {
                let mut st = ctx.shared.mu.lock().expect("iocp queue lock");
                st.free_bufs.pop()
            };
            let Some(buf) = maybe_buf else {
                break;
            };
            let slot_idx = free_slot_ids.pop().expect("non-empty free_slot_ids");
            let run = runs[next_submit];
            let byte_off = run.byte_offset(ctx.block_size);
            let logical_len = run.byte_len(ctx.block_size, ctx.geom.logical_size) as usize;
            let read_len = logical_len.next_multiple_of(sector);
            if read_len > buf.len() {
                ctx.shared.mu.lock().expect("iocp queue lock").free_bufs.push(buf);
                free_slot_ids.push(slot_idx);
                fatal_err = Some(format!(
                    "coalesced read size {read_len} exceeds {SLOT_BUF_BYTES}-byte slot buffer at offset {byte_off}"
                ));
                break;
            }

            let mut ov_init = OVERLAPPED::default();
            ov_init.Anonymous.Anonymous.Offset = byte_off as u32;
            ov_init.Anonymous.Anonymous.OffsetHigh = (byte_off >> 32) as u32;
            let slot_ptr = ovs[slot_idx].get();
            let ov_ptr = slot_ptr.cast::<OVERLAPPED>();
            // SAFETY: `slot_idx` was popped from `free_slot_ids` (no kernel IRP references this slot),
            // and `offset_of!(SlotOverlapped, overlapped) == 0` is asserted at compile time.
            unsafe {
                ov_ptr.write(ov_init);
            }
            in_flight_slots[slot_idx] = Some(InFlightSlot { run_idx: next_submit, run, logical_len, buf });

            let buf_ptr = in_flight_slots[slot_idx].as_mut().expect("just inserted").buf.as_mut_ptr();
            // SAFETY: `file` is valid, `buf_ptr` points to 64 KiB-aligned memory owned by `in_flight_slots[slot_idx]`,
            // `read_len` is sector-aligned, and `ov_ptr` is heap-pinned inside `UnsafeCell` for the I/O duration.
            let ok = unsafe { ReadFile(ctx.file.as_raw(), buf_ptr, read_len as u32, null_mut(), ov_ptr) };
            // Without `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, both synchronous `ok != 0` and
            // `ERROR_IO_PENDING` post a completion packet to `iocp`.
            if ok != 0 || last_win32_error() == ERROR_IO_PENDING {
                in_flight += 1;
                next_submit += 1;
            } else {
                let err = last_win32_error();
                let mut slot = in_flight_slots[slot_idx].take().expect("just inserted");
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
                            ctx.shared.mu.lock().expect("iocp queue lock").free_bufs.push(slot.buf);
                            fatal_err = Some(msg);
                            break;
                        }
                    }
                } else {
                    ctx.shared.mu.lock().expect("iocp queue lock").free_bufs.push(slot.buf);
                    fatal_err = Some(format!("volume ReadFile failed at byte offset {byte_off} (win32 error {err})"));
                    break;
                }
            }
        }

        // Deliver any completed runs now contiguous in LBA order.
        if reordered.contains_key(&next_deliver) {
            let mut st = ctx.shared.mu.lock().expect("iocp queue lock");
            while let Some(done) = reordered.remove(&next_deliver) {
                st.ready.push_back(done);
                next_deliver += 1;
            }
            ctx.shared.cv.notify_all();
        }

        if fatal_err.is_some() || ctx.shared.cancel.load(Ordering::Acquire) {
            break;
        }
        if next_submit == runs.len() && in_flight == 0 {
            break;
        }

        if in_flight > 0 {
            let mut transferred = 0u32;
            let mut key = 0usize;
            let mut ov_ptr: *mut OVERLAPPED = null_mut();
            // SAFETY: `iocp` is a valid completion port; output pointers are valid stack locals.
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
            in_flight -= 1;
            // SAFETY: Every `OVERLAPPED` submitted to `iocp` is field 0 of `SlotOverlapped` inside `ovs`.
            let slot_idx = unsafe { (*ov_ptr.cast::<SlotOverlapped>()).slot_idx };
            let mut slot = in_flight_slots[slot_idx].take().expect("completed slot must be in flight");
            free_slot_ids.push(slot_idx);

            if ok != 0 {
                if (transferred as usize) < slot.logical_len {
                    let off = slot.run.byte_offset(ctx.block_size);
                    ctx.shared.mu.lock().expect("iocp queue lock").free_bufs.push(slot.buf);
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
                if ctx.shared.cancel.load(Ordering::Acquire) && err == ERROR_OPERATION_ABORTED {
                    ctx.shared.mu.lock().expect("iocp queue lock").free_bufs.push(slot.buf);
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
                            ctx.shared.mu.lock().expect("iocp queue lock").free_bufs.push(slot.buf);
                            fatal_err = Some(msg);
                            break;
                        }
                    }
                } else {
                    let off = slot.run.byte_offset(ctx.block_size);
                    ctx.shared.mu.lock().expect("iocp queue lock").free_bufs.push(slot.buf);
                    fatal_err =
                        Some(format!("overlapped volume ReadFile failed at byte offset {off} (win32 error {err})"));
                    break;
                }
            }
        } else {
            let mut st = ctx.shared.mu.lock().expect("iocp queue lock");
            while st.free_bufs.is_empty() && !ctx.shared.cancel.load(Ordering::Acquire) {
                st = ctx.shared.cv.wait(st).expect("iocp queue condvar");
            }
        }
    }

    // Drain any remaining in-flight kernel I/O before releasing `ovs` and `PageAlignedBuf` buffers.
    if in_flight > 0 {
        // SAFETY: `file` is valid; canceling all pending overlapped ops on this handle before draining.
        unsafe {
            CancelIoEx(ctx.file.as_raw(), null());
        }
        while in_flight > 0 {
            let mut transferred = 0u32;
            let mut key = 0usize;
            let mut ov_ptr: *mut OVERLAPPED = null_mut();
            // SAFETY: `iocp` is live until all completions drain.
            let ok = unsafe {
                GetQueuedCompletionStatus(ctx.iocp.as_raw(), &mut transferred, &mut key, &mut ov_ptr, INFINITE)
            };
            if !ov_ptr.is_null() {
                in_flight -= 1;
                // SAFETY: Every `OVERLAPPED` submitted to `iocp` is field 0 of `SlotOverlapped` inside `ovs`.
                let slot_idx = unsafe { (*ov_ptr.cast::<SlotOverlapped>()).slot_idx };
                in_flight_slots[slot_idx] = None;
            } else if ok == 0 && key != WAKE_KEY {
                log::error!(
                    "GetQueuedCompletionStatus failed while draining {in_flight} in-flight reads: {}",
                    last_os_error()
                );
                break;
            }
        }
    }

    if in_flight > 0 {
        // Never free `OVERLAPPED` or DMA buffers while kernel IRPs may still write into them.
        log::error!("leaking OVERLAPPED table and {in_flight} in-flight DMA buffer(s) after drain failure");
        std::mem::forget(ovs);
        for slot in &mut in_flight_slots {
            if let Some(s) = slot.take() {
                std::mem::forget(s.buf);
            }
        }
    }

    let mut st = ctx.shared.mu.lock().expect("iocp queue lock");
    while let Some(done) = reordered.remove(&next_deliver) {
        if fatal_err.is_none() && !ctx.shared.cancel.load(Ordering::Acquire) {
            st.ready.push_back(done);
            next_deliver += 1;
        }
    }
    if let Some(msg) = fatal_err {
        st.error = Some(msg);
    }
    st.eof = true;
    ctx.shared.cv.notify_all();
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
    iocp: Arc<ThreadSafeHandle>,
    worker: Option<JoinHandle<()>>,
    current: Option<CompletedRun>,
    cursor: u64,
}

impl IocpVolumeReader {
    pub fn open_with_bitmap(shadow_dev: &str, block_size: u32, exclusions: ExclusionSet) -> anyhow::Result<Self> {
        let handle = open_overlapped_shadow(shadow_dev)?;
        let event = create_manual_reset_event()?;
        let geometry = query_geometry(handle.as_raw(), event.as_raw())?;
        let mask = query_volume_bitmap(handle.as_raw(), event.as_raw(), geometry, block_size)?;
        Self::from_opened(handle, geometry, block_size, mask, exclusions)
    }

    pub fn open(
        shadow_dev: &str,
        block_size: u32,
        allocated_mask: BlockMask,
        exclusions: ExclusionSet,
    ) -> anyhow::Result<Self> {
        let handle = open_overlapped_shadow(shadow_dev)?;
        let event = create_manual_reset_event()?;
        let geometry = query_geometry(handle.as_raw(), event.as_raw())?;
        Self::from_opened(handle, geometry, block_size, allocated_mask, exclusions)
    }

    fn from_opened(
        handle: OwnedHandle,
        geometry: VolumeGeometry,
        block_size: u32,
        allocated_mask: BlockMask,
        exclusions: ExclusionSet,
    ) -> anyhow::Result<Self> {
        if block_size == 0 || !block_size.is_power_of_two() || u64::from(block_size) > DEFAULT_MAX_RUN_BYTES {
            bail!("invalid block_size {block_size} for IocpVolumeReader");
        }

        let runs: Arc<[ReadRun]> = Arc::from(coalesce_runs(
            &allocated_mask,
            &exclusions,
            block_size,
            geometry.logical_size,
            DEFAULT_MAX_RUN_BYTES,
            DEFAULT_MAX_GAP_BYTES,
        ));

        // SAFETY: Associates the overlapped shadow handle with a new IOCP (`NumberOfConcurrentThreads = 1`).
        let raw_iocp = unsafe { CreateIoCompletionPort(handle.as_raw(), null_mut(), READ_KEY, 1) };
        // SAFETY: `CreateIoCompletionPort` returns null on failure or a newly owned IOCP handle.
        let iocp_handle = unsafe { OwnedHandle::from_raw(raw_iocp) }
            .ok_or_else(|| anyhow::Error::new(last_os_error()).context("CreateIoCompletionPort"))?;

        let mut free_bufs = Vec::with_capacity(QUEUE_DEPTH);
        for _ in 0..QUEUE_DEPTH {
            free_bufs.push(PageAlignedBuf::new(SLOT_BUF_BYTES).context("allocating 1 MiB IOCP slot buffer")?);
        }

        let split_event = create_manual_reset_event()?;
        let file = Arc::new(ThreadSafeHandle(handle));
        let iocp = Arc::new(ThreadSafeHandle(iocp_handle));
        let allocated_mask = Arc::new(allocated_mask);
        let exclusions = Arc::new(exclusions);
        let shared = Arc::new(SharedState {
            mu: Mutex::new(QueueState { free_bufs, ready: VecDeque::new(), eof: false, error: None }),
            cv: Condvar::new(),
            cancel: AtomicBool::new(false),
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
            iocp,
            worker: Some(worker),
            current: None,
            cursor: 0,
        })
    }

    pub fn geometry(&self) -> VolumeGeometry {
        self.geometry
    }

    pub fn logical_size(&self) -> u64 {
        self.geometry.logical_size
    }

    pub fn allocated_mask(&self) -> &BlockMask {
        &self.allocated_mask
    }

    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    fn recycle_buf(&self, buf: PageAlignedBuf) {
        let should_wake = {
            let mut st = self.shared.mu.lock().expect("iocp queue lock");
            let was_empty = st.free_bufs.is_empty();
            st.free_bufs.push(buf);
            self.shared.cv.notify_all();
            was_empty
        };
        if should_wake {
            // SAFETY: `self.iocp` is live until `Drop` joins the worker thread.
            unsafe {
                PostQueuedCompletionStatus(self.iocp.as_raw(), 0, WAKE_KEY, null());
            }
        }
    }

    fn next_completed_run(&mut self) -> strata_blockio::Result<Option<CompletedRun>> {
        let mut st = self.shared.mu.lock().expect("iocp queue lock");
        loop {
            if let Some(run) = st.ready.pop_front() {
                return Ok(Some(run));
            }
            if let Some(msg) = &st.error {
                return Err(strata_blockio::Error::Io(std::io::Error::other(msg.clone())));
            }
            if st.eof {
                return Ok(None);
            }
            st = self.shared.cv.wait(st).expect("iocp queue condvar");
        }
    }
}

impl ResyncSource for IocpVolumeReader {
    fn is_zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<bool> {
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
        // Reset cursor via binary search only if queried behind the previous forward scan position.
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
                for blk in cur.run.start_block..cur.run.end_block() {
                    let blk_start = blk * bs;
                    let blk_end = blk_start.saturating_add(bs).min(logical_size);
                    if blk_end <= offset {
                        continue;
                    }
                    if blk_start >= req_end {
                        break;
                    }
                    if !self.allocated_mask.get(blk) {
                        continue;
                    }

                    let excl = self.exclusions.classify_block(blk, self.block_size, logical_size);
                    if matches!(excl, BlockExclusion::FullSkip) {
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

                    if let BlockExclusion::Partial(slices) = excl {
                        let rel_start = (ov_start - blk_start) as usize;
                        let rel_end = (ov_end - blk_start) as usize;
                        for r in slices {
                            let s = r.start.max(rel_start);
                            let e = r.end.min(rel_end);
                            if s < e {
                                dst[s - rel_start..e - rel_start].fill(0);
                            }
                        }
                    }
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
        self.shared.cancel.store(true, Ordering::Release);
        if let Some(cur) = self.current.take() {
            self.shared.mu.lock().expect("iocp queue lock").free_bufs.push(cur.buf);
        }
        self.shared.cv.notify_all();
        // SAFETY: Canceling pending I/O and posting a wake packet guarantees the reader thread exits and
        // drains `in_flight == 0` before `self.file` and `self.iocp` are closed.
        unsafe {
            CancelIoEx(self.file.as_raw(), null());
            PostQueuedCompletionStatus(self.iocp.as_raw(), 0, WAKE_KEY, null());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
