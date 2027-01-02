//! Portable block-restore engine (`Full` and windowed `< 1 MiB` RAM `Delta`).
//!
//! Every incoming block's canonical XXH3-128 hash is verified before any byte is written to
//! the target. Delta restores probe snapshot geometry via an empty `Ranges` request, stream
//! local target reads through a 256 KiB buffer in 256-group windows (4,096 blocks =
//! `MAX_HASH_RANGE`), prefetch remote L1 hashes in `MAX_HASH_RANGE` (4,096-group = 64 KiB)
//! chunks, batch contiguous differing non-zero groups into a single L0 `hash_range` call,
//! zero remote-zero runs locally without network transfer, and request only differing non-zero
//! block ranges while validating every received block against the snapshot manifest hashes.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::hash::{
    GROUP_BLOCKS, HASH_ZERO, L1HashCache, MAX_BLOCK_SIZE_BYTES, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, MAX_HASH_RANGE,
    MAX_RESTORE_RANGES, block_count, block_len, canonical_hash, group_count, group_hash, validate_block_geometry,
    validate_block_range,
};
use crate::pipe::ReadOp;
use crate::{Error, Result};

// 256 KiB read buffer + 256 groups * 16 L0 hashes (64 KiB) + 4096-group remote_l1 cache (64 KiB)
// + remote_l0 (64 KiB) + expected_blocks keeps delta scan RAM strictly below 1 MiB.
const DELTA_READ_BUF_BYTES: usize = 256 * 1024;
const DELTA_WINDOW_GROUPS: u64 = (MAX_HASH_RANGE / GROUP_BLOCKS) as u64;
// Defer >= 1 GiB discards until after `stream_full` drains so slow zero-writes cannot stall the
// server restore pipe past `DEFAULT_IDLE_TIMEOUT` (15 min); chunk <= 1 GiB and keepalive every 5 min.
const DEFER_DISCARD_THRESHOLD: u64 = 1024 * 1024 * 1024;
const DISCARD_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5 * 60);
// Caps deferred discard tracking to 256 KiB (16,384 x 16 B) so a hostile sparse restore cannot OOM WinRE.
// On overflow, evicting the smallest deferred hole bounds any inline zeroing to <= size_bytes / cap.
const MAX_DEFERRED_DISCARDS: usize = 16_384;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockRestoreStats {
    pub size_bytes: u64,
    pub block_size: u32,
    pub blocks_written: u64,
    pub blocks_discarded: u64,
    pub blocks_unchanged: u64,
    pub extents_received: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockVerifyStats {
    pub blocks_checked: u64,
    pub bytes_checked: u64,
    pub l1_groups_checked: u64,
}

#[derive(Debug)]
pub enum RestoreEvent {
    Ready { size_bytes: u64, block_size: u32 },
    Op(ReadOp),
}

pub trait RestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> Result<()>;
    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()>;
    fn zero_range(&mut self, offset: u64, len: u64) -> Result<()>;
    fn finish(&mut self, size_bytes: u64) -> Result<()>;
    fn finish_verified(&mut self) -> Result<()> {
        Ok(())
    }
}

pub trait RestoreTransport {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>>;
    fn stream_full(&mut self, on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>) -> Result<()>;
    fn stream_ranges(
        &mut self,
        ranges: &[(u64, u32)],
        on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>,
    ) -> Result<()>;
}

pub fn apply_extent<T: RestoreTarget + ?Sized>(
    target: &mut T,
    size_bytes: u64,
    block_size: u32,
    offset: u64,
    data: &[u8],
    hashes: &[[u8; 16]],
    mut expected_blocks: Option<&mut BTreeMap<u64, [u8; 16]>>,
) -> Result<u64> {
    if hashes.is_empty() {
        return Err(Error::InvalidGeometry("zero-length restore extent".into()));
    }
    if data.len() > MAX_EXTENT_BYTES {
        return Err(Error::InvalidGeometry(format!("extent length {} exceeds {MAX_EXTENT_BYTES}", data.len())));
    }
    let (first_block, n_blocks) = validate_block_range(offset, data.len() as u64, size_bytes, block_size, "extent")?;
    let n_blocks = n_blocks as usize;
    if hashes.len() != n_blocks {
        return Err(Error::InvalidGeometry(format!("extent hash count {} != block count {n_blocks}", hashes.len())));
    }
    let bs_u = block_size as usize;

    // Verify every block's canonical XXH3-128 (and manifest match in delta mode) before mutating target.
    for (i, &claimed) in hashes.iter().enumerate() {
        let b = first_block + i as u64;
        let start = i * bs_u;
        let stop = (start + bs_u).min(data.len());
        let actual = canonical_hash(&data[start..stop]);
        if actual != claimed {
            return Err(Error::HashMismatch { block: b });
        }
        if let Some(exp) = expected_blocks.as_deref_mut() {
            let Some(want) = exp.remove(&b) else {
                return Err(Error::Transport(format!("server sent unrequested block {b} during delta restore")));
            };
            if actual != want {
                return Err(Error::HashMismatch { block: b });
            }
        }
    }

    let mut i = 0usize;
    while i < n_blocks {
        if hashes[i] == HASH_ZERO {
            let run_start = i;
            while i < n_blocks && hashes[i] == HASH_ZERO {
                i += 1;
            }
            let byte_start = run_start * bs_u;
            let byte_end = (i * bs_u).min(data.len());
            target.zero_range(offset + byte_start as u64, (byte_end - byte_start) as u64)?;
        } else {
            let run_start = i;
            while i < n_blocks && hashes[i] != HASH_ZERO {
                i += 1;
            }
            let byte_start = run_start * bs_u;
            let byte_end = (i * bs_u).min(data.len());
            target.write_at(offset + byte_start as u64, &data[byte_start..byte_end])?;
        }
    }
    Ok(n_blocks as u64)
}

fn validate_discard(size_bytes: u64, block_size: u32, offset: u64, len: u64) -> Result<(u64, u64)> {
    if len > MAX_BLOCK_SIZE_BYTES {
        return Err(Error::InvalidGeometry(format!("discard length {len} exceeds {MAX_BLOCK_SIZE_BYTES}")));
    }
    validate_block_range(offset, len, size_bytes, block_size, "discard")
}

pub fn apply_discard<T: RestoreTarget + ?Sized>(
    target: &mut T,
    size_bytes: u64,
    block_size: u32,
    offset: u64,
    len: u64,
    expected_blocks: Option<&mut BTreeMap<u64, [u8; 16]>>,
) -> Result<u64> {
    let (first_block, n_blocks) = validate_discard(size_bytes, block_size, offset, len)?;
    if let Some(exp) = expected_blocks {
        if n_blocks > exp.len() as u64 {
            return Err(Error::Transport(format!(
                "server sent discard of {n_blocks} block(s) exceeding {} expected delta block(s)",
                exp.len()
            )));
        }
        for i in 0..n_blocks {
            let b = first_block + i;
            match exp.remove(&b) {
                Some(h) if h == HASH_ZERO => {}
                Some(_) => {
                    return Err(Error::Transport(format!("server discarded non-zero block {b} during delta restore")));
                }
                None => {
                    return Err(Error::Transport(format!("server sent unrequested discard for block {b}")));
                }
            }
        }
    }
    target.zero_range(offset, len)?;
    Ok(n_blocks)
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Acquire))
}

fn zero_range_chunked<T: RestoreTarget + ?Sized>(
    target: &mut T,
    off: u64,
    len: u64,
    chunk_max: u64,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let mut cur = off;
    let mut rem = len;
    while rem > 0 {
        if is_cancelled(cancel) {
            return Err(Error::Cancelled);
        }
        let step = rem.min(chunk_max);
        target.zero_range(cur, step)?;
        cur += step;
        rem -= step;
    }
    Ok(())
}

fn maybe_send_keepalive<X: RestoreTransport + ?Sized>(
    transport: &mut X,
    last_wire_activity: &mut Instant,
    keepalive_interval: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    if last_wire_activity.elapsed() >= keepalive_interval {
        if is_cancelled(cancel) {
            return Err(Error::Cancelled);
        }
        let _ = transport.hash_range(1, 0, 1)?;
        *last_wire_activity = Instant::now();
    }
    Ok(())
}

pub fn restore_full<X: RestoreTransport + ?Sized, T: RestoreTarget + ?Sized>(
    transport: &mut X,
    target: &mut T,
    cancel: Option<&AtomicBool>,
) -> Result<BlockRestoreStats> {
    restore_full_with_thresholds(
        transport,
        target,
        cancel,
        DEFER_DISCARD_THRESHOLD,
        DISCARD_KEEPALIVE_INTERVAL,
        MAX_DEFERRED_DISCARDS,
    )
}

fn restore_full_with_thresholds<X: RestoreTransport + ?Sized, T: RestoreTarget + ?Sized>(
    transport: &mut X,
    target: &mut T,
    cancel: Option<&AtomicBool>,
    defer_threshold: u64,
    keepalive_interval: Duration,
    max_deferred_discards: usize,
) -> Result<BlockRestoreStats> {
    if is_cancelled(cancel) {
        return Err(Error::Cancelled);
    }
    let mut stats = BlockRestoreStats::default();
    let mut prepared = false;
    let mut next_offset = 0u64;
    // Keep the active contiguous run in `pending_deferred` and finalized runs in a min-heap
    // (`heap_cap = max - 1`) so total deferred storage never exceeds `max_deferred_discards` (256 KiB).
    let heap_cap = max_deferred_discards.saturating_sub(1);
    let mut deferred_heap: BinaryHeap<Reverse<(u64, u64)>> = BinaryHeap::new();
    let mut pending_deferred: Option<(u64, u64)> = None;

    transport.stream_full(&mut |ev| {
        if is_cancelled(cancel) {
            return Err(Error::Cancelled);
        }
        match ev {
            RestoreEvent::Ready { size_bytes, block_size } => {
                if prepared {
                    return Err(Error::Transport("duplicate Ready event during full restore".into()));
                }
                validate_block_geometry(size_bytes, block_size)?;
                target.prepare(size_bytes, false)?;
                stats.size_bytes = size_bytes;
                stats.block_size = block_size;
                prepared = true;
                Ok(())
            }
            RestoreEvent::Op(op) => {
                if !prepared {
                    return Err(Error::Transport("restore stream sent data before geometry".into()));
                }
                match op {
                    ReadOp::Extent { offset, hashes, data } => {
                        if offset != next_offset {
                            return Err(Error::Transport(format!(
                                "non-contiguous full restore extent at offset {offset}, expected {next_offset}"
                            )));
                        }
                        let n = apply_extent(target, stats.size_bytes, stats.block_size, offset, &data, &hashes, None)?;
                        next_offset += data.len() as u64;
                        stats.blocks_written += n;
                        stats.extents_received += 1;
                    }
                    ReadOp::Discard { offset, len } => {
                        if offset != next_offset {
                            return Err(Error::Transport(format!(
                                "non-contiguous full restore discard at offset {offset}, expected {next_offset}"
                            )));
                        }
                        if max_deferred_discards > 0 && len >= defer_threshold {
                            let (_, n) = validate_discard(stats.size_bytes, stats.block_size, offset, len)?;
                            match pending_deferred.as_mut() {
                                Some((last_off, last_len)) if *last_off + *last_len == offset => *last_len += len,
                                _ => {
                                    if let Some((prev_off, prev_len)) = pending_deferred.replace((offset, len)) {
                                        let evict = if heap_cap == 0 {
                                            Some((prev_off, prev_len))
                                        } else if deferred_heap.len() < heap_cap {
                                            deferred_heap.push(Reverse((prev_len, prev_off)));
                                            None
                                        } else if deferred_heap
                                            .peek()
                                            .is_some_and(|&Reverse((min_len, _))| prev_len > min_len)
                                        {
                                            let Reverse((evict_len, evict_off)) = deferred_heap.pop().unwrap();
                                            deferred_heap.push(Reverse((prev_len, prev_off)));
                                            Some((evict_off, evict_len))
                                        } else {
                                            Some((prev_off, prev_len))
                                        };
                                        if let Some((evict_off, evict_len)) = evict {
                                            let bs = u64::from(stats.block_size);
                                            let chunk_max = (defer_threshold - (defer_threshold % bs)).max(bs);
                                            zero_range_chunked(target, evict_off, evict_len, chunk_max, cancel)?;
                                        }
                                    }
                                }
                            }
                            next_offset += len;
                            stats.blocks_discarded += n;
                        } else {
                            let n = apply_discard(target, stats.size_bytes, stats.block_size, offset, len, None)?;
                            next_offset += len;
                            stats.blocks_discarded += n;
                        }
                    }
                    ReadOp::Done => {}
                }
                Ok(())
            }
        }
    })?;

    if !prepared {
        return Err(Error::Transport("restore stream ended before geometry".into()));
    }
    if next_offset != stats.size_bytes {
        return Err(Error::Transport(format!(
            "incomplete full restore: received {next_offset} of {} bytes",
            stats.size_bytes
        )));
    }

    // Stream ops are strictly contiguous and non-overlapping, so zeroing deferred large holes
    // after `stream_full` drains cannot overlap any `Extent` already written to `target`.
    let mut deferred = deferred_heap.into_vec();
    if let Some((off, len)) = pending_deferred.take() {
        deferred.push(Reverse((len, off)));
    }
    if !deferred.is_empty() {
        deferred.sort_unstable_by_key(|&Reverse((_, off))| off);
        let bs = u64::from(stats.block_size);
        let chunk_max = (defer_threshold - (defer_threshold % bs)).max(bs);
        let mut last_keepalive = Instant::now();
        for Reverse((len, off)) in deferred {
            let mut cur = off;
            let mut rem = len;
            while rem > 0 {
                if is_cancelled(cancel) {
                    return Err(Error::Cancelled);
                }
                let step = rem.min(chunk_max);
                target.zero_range(cur, step)?;
                cur += step;
                rem -= step;
                maybe_send_keepalive(transport, &mut last_keepalive, keepalive_interval, cancel)?;
            }
        }
    }

    if is_cancelled(cancel) {
        return Err(Error::Cancelled);
    }
    target.finish(stats.size_bytes)?;
    Ok(stats)
}

fn flush_zero_run<T: RestoreTarget + ?Sized>(target: &mut T, pending: &mut Option<(u64, u64)>) -> Result<()> {
    if let Some((off, len)) = pending.take() {
        target.zero_range(off, len)?;
    }
    Ok(())
}

fn push_zero_run<T: RestoreTarget + ?Sized>(
    target: &mut T,
    pending: &mut Option<(u64, u64)>,
    mut off: u64,
    mut len: u64,
) -> Result<()> {
    while len > 0 {
        match pending {
            Some((s, l)) if *s + *l == off && *l < MAX_DISCARD_BYTES => {
                let take = len.min(MAX_DISCARD_BYTES - *l);
                *l += take;
                off += take;
                len -= take;
            }
            _ => {
                flush_zero_run(target, pending)?;
                let take = len.min(MAX_DISCARD_BYTES);
                *pending = Some((off, take));
                off += take;
                len -= take;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn fetch_delta_ranges<X: RestoreTransport + ?Sized, T: RestoreTarget + ?Sized>(
    transport: &mut X,
    target: &mut T,
    size_bytes: u64,
    block_size: u32,
    diff_ranges: &mut Vec<(u64, u32)>,
    expected_blocks: &mut BTreeMap<u64, [u8; 16]>,
    stats: &mut BlockRestoreStats,
    cancel: Option<&AtomicBool>,
) -> Result<bool> {
    if is_cancelled(cancel) {
        return Err(Error::Cancelled);
    }
    if diff_ranges.is_empty() {
        if !expected_blocks.is_empty() {
            return Err(Error::Transport("expected_blocks non-empty with no diff ranges".into()));
        }
        return Ok(false);
    }
    for chunk in diff_ranges.chunks(MAX_RESTORE_RANGES) {
        if is_cancelled(cancel) {
            return Err(Error::Cancelled);
        }
        let mut geom_checked = false;
        transport.stream_ranges(chunk, &mut |ev| {
            if is_cancelled(cancel) {
                return Err(Error::Cancelled);
            }
            match ev {
                RestoreEvent::Ready { size_bytes: sz, block_size: bs } => {
                    if sz != size_bytes || bs != block_size {
                        return Err(Error::Transport(format!(
                            "snapshot geometry changed mid-restore ({sz}/{bs} vs {size_bytes}/{block_size})"
                        )));
                    }
                    geom_checked = true;
                    Ok(())
                }
                RestoreEvent::Op(op) => {
                    if !geom_checked {
                        return Err(Error::Transport("restore stream sent data before geometry".into()));
                    }
                    match op {
                        ReadOp::Extent { offset, hashes, data } => {
                            let n = apply_extent(
                                target,
                                size_bytes,
                                block_size,
                                offset,
                                &data,
                                &hashes,
                                Some(expected_blocks),
                            )?;
                            stats.blocks_written += n;
                            stats.extents_received += 1;
                        }
                        ReadOp::Discard { offset, len } => {
                            let n = apply_discard(target, size_bytes, block_size, offset, len, Some(expected_blocks))?;
                            stats.blocks_discarded += n;
                        }
                        ReadOp::Done => {}
                    }
                    Ok(())
                }
            }
        })?;
        if !geom_checked {
            return Err(Error::Transport("restore stream ended before geometry".into()));
        }
    }
    if !expected_blocks.is_empty() {
        return Err(Error::Transport(format!(
            "server omitted {} requested block(s) during delta restore",
            expected_blocks.len()
        )));
    }
    diff_ranges.clear();
    Ok(true)
}

struct WindowScanner {
    size_bytes: u64,
    block_size: u32,
    n_blocks: u64,
    blocks_per_read: usize,
    read_buf: Vec<u8>,
    local_l0: Vec<[u8; 16]>,
    local_l1: Vec<[u8; 16]>,
}

impl WindowScanner {
    fn new(size_bytes: u64, block_size: u32, n_blocks: u64) -> Self {
        let bs_u = block_size as usize;
        let blocks_per_read = (DELTA_READ_BUF_BYTES / bs_u).max(1);
        let gb = u64::from(GROUP_BLOCKS);
        Self {
            size_bytes,
            block_size,
            n_blocks,
            blocks_per_read,
            read_buf: vec![0u8; blocks_per_read * bs_u],
            local_l0: Vec::with_capacity((DELTA_WINDOW_GROUPS * gb) as usize),
            local_l1: Vec::with_capacity(DELTA_WINDOW_GROUPS as usize),
        }
    }

    fn scan_window<T: RestoreTarget + ?Sized>(
        &mut self,
        target: &mut T,
        win_start_g: u64,
        win_end_g: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        let bs = u64::from(self.block_size);
        let bs_u = self.block_size as usize;
        let gb = u64::from(GROUP_BLOCKS);
        let gb_u = GROUP_BLOCKS as usize;
        let win_start_b = win_start_g * gb;
        let win_end_b = (win_end_g * gb).min(self.n_blocks);

        // Stream local target in <= 256 KiB chunks so scan RAM stays strictly < 1 MiB.
        self.local_l0.clear();
        let mut cur_b = win_start_b;
        while cur_b < win_end_b {
            if is_cancelled(cancel) {
                return Err(Error::Cancelled);
            }
            let chunk_b = (win_end_b - cur_b).min(self.blocks_per_read as u64);
            let chunk_off = cur_b * bs;
            let chunk_end = ((cur_b + chunk_b) * bs).min(self.size_bytes);
            let chunk_len = (chunk_end - chunk_off) as usize;
            target.read_padded(chunk_off, &mut self.read_buf[..chunk_len])?;
            for bi in 0..(chunk_b as usize) {
                let s = bi * bs_u;
                let e = (s + bs_u).min(chunk_len);
                self.local_l0.push(canonical_hash(&self.read_buf[s..e]));
            }
            cur_b += chunk_b;
        }

        self.local_l1.clear();
        let g_count = (win_end_g - win_start_g) as usize;
        for gi in 0..g_count {
            let b_start = gi * gb_u;
            let b_end = (b_start + gb_u).min(self.local_l0.len());
            self.local_l1.push(group_hash(&self.local_l0[b_start..b_end]));
        }
        Ok(())
    }
}

pub fn restore_delta<X: RestoreTransport + ?Sized, T: RestoreTarget + ?Sized>(
    transport: &mut X,
    target: &mut T,
    cancel: Option<&AtomicBool>,
) -> Result<BlockRestoreStats> {
    restore_delta_with_keepalive(transport, target, cancel, DISCARD_KEEPALIVE_INTERVAL)
}

fn restore_delta_with_keepalive<X: RestoreTransport + ?Sized, T: RestoreTarget + ?Sized>(
    transport: &mut X,
    target: &mut T,
    cancel: Option<&AtomicBool>,
    keepalive_interval: Duration,
) -> Result<BlockRestoreStats> {
    if is_cancelled(cancel) {
        return Err(Error::Cancelled);
    }
    // Empty `Ranges` probes exact `(size_bytes, block_size)` and warms the server's RO clone.
    let mut probed: Option<(u64, u32)> = None;
    transport.stream_ranges(&[], &mut |ev| {
        if is_cancelled(cancel) {
            return Err(Error::Cancelled);
        }
        match ev {
            RestoreEvent::Ready { size_bytes, block_size } => {
                validate_block_geometry(size_bytes, block_size)?;
                probed = Some((size_bytes, block_size));
                Ok(())
            }
            RestoreEvent::Op(ReadOp::Done) => Ok(()),
            RestoreEvent::Op(_) => {
                Err(Error::Transport("server sent unexpected block data during geometry probe".into()))
            }
        }
    })?;
    let mut last_wire_activity = Instant::now();
    let (size_bytes, block_size) =
        probed.ok_or_else(|| Error::Transport("geometry probe ended without Ready event".into()))?;
    if is_cancelled(cancel) {
        return Err(Error::Cancelled);
    }
    target.prepare(size_bytes, true)?;

    let mut stats = BlockRestoreStats { size_bytes, block_size, ..Default::default() };
    if size_bytes == 0 {
        if is_cancelled(cancel) {
            return Err(Error::Cancelled);
        }
        target.finish(0)?;
        return Ok(stats);
    }

    let bs = u64::from(block_size);
    let gb = u64::from(GROUP_BLOCKS);
    let gb_u = GROUP_BLOCKS as usize;
    let n_blocks = block_count(size_bytes, block_size);
    let n_groups = group_count(n_blocks, GROUP_BLOCKS);

    let mut scanner = WindowScanner::new(size_bytes, block_size, n_blocks);
    let mut remote_l1_cache = L1HashCache::new(n_groups);
    let mut diff_ranges: Vec<(u64, u32)> = Vec::new();
    let mut expected_blocks: BTreeMap<u64, [u8; 16]> = BTreeMap::new();
    let mut pending_zero: Option<(u64, u64)> = None;

    let mut win_start_g = 0u64;
    while win_start_g < n_groups {
        if is_cancelled(cancel) {
            return Err(Error::Cancelled);
        }
        let win_end_g = (win_start_g + DELTA_WINDOW_GROUPS).min(n_groups);
        let win_start_b = win_start_g * gb;
        let g_count = (win_end_g - win_start_g) as usize;
        scanner.scan_window(target, win_start_g, win_end_g, cancel)?;

        if is_cancelled(cancel) {
            return Err(Error::Cancelled);
        }
        let remote_l1 = remote_l1_cache.get_range(win_start_g, g_count, |start, count| {
            let hashes = transport.hash_range(1, start, count)?;
            last_wire_activity = Instant::now();
            Ok(hashes)
        })?;

        let mut gi = 0usize;
        while gi < g_count {
            if is_cancelled(cancel) {
                return Err(Error::Cancelled);
            }
            let b_rel_start = gi * gb_u;
            let b_rel_end = (b_rel_start + gb_u).min(scanner.local_l0.len());
            let b_count = b_rel_end - b_rel_start;
            let group_start_b = win_start_b + b_rel_start as u64;
            let l_l1 = scanner.local_l1[gi];
            let r_l1 = remote_l1[gi];

            if l_l1 == r_l1 {
                stats.blocks_unchanged += b_count as u64;
                gi += 1;
                continue;
            }
            if r_l1 == HASH_ZERO {
                let start_off = group_start_b * bs;
                let end_off = ((group_start_b + b_count as u64) * bs).min(size_bytes);
                push_zero_run(target, &mut pending_zero, start_off, end_off - start_off)?;
                stats.blocks_discarded += b_count as u64;
                gi += 1;
                continue;
            }

            // Batch contiguous differing non-zero remote groups up to MAX_HASH_RANGE blocks per RTT.
            let mut run_g_end = gi + 1;
            while run_g_end < g_count {
                let next_b_rel_end = ((run_g_end + 1) * gb_u).min(scanner.local_l0.len());
                if next_b_rel_end - b_rel_start > MAX_HASH_RANGE as usize {
                    break;
                }
                if scanner.local_l1[run_g_end] == remote_l1[run_g_end] || remote_l1[run_g_end] == HASH_ZERO {
                    break;
                }
                run_g_end += 1;
            }
            let run_b_rel_end = (run_g_end * gb_u).min(scanner.local_l0.len());
            let run_b_count = run_b_rel_end - b_rel_start;
            let remote_l0 = transport.hash_range(0, group_start_b, run_b_count as u32)?;
            last_wire_activity = Instant::now();
            if remote_l0.len() != run_b_count {
                return Err(Error::Transport(format!(
                    "truncated L0 HashRangeReply from server: expected {run_b_count} entries, got {}",
                    remote_l0.len()
                )));
            }

            for (bi, &r_h) in remote_l0.iter().enumerate() {
                if is_cancelled(cancel) {
                    return Err(Error::Cancelled);
                }
                let b = group_start_b + bi as u64;
                let l_h = scanner.local_l0[b_rel_start + bi];
                if l_h == r_h {
                    stats.blocks_unchanged += 1;
                } else if r_h == HASH_ZERO {
                    let len = block_len(size_bytes, block_size, b) as u64;
                    push_zero_run(target, &mut pending_zero, b * bs, len)?;
                    stats.blocks_discarded += 1;
                } else {
                    let coalesced = matches!(
                        diff_ranges.last(),
                        Some(&(start, cnt)) if start + u64::from(cnt) == b && cnt < u32::MAX
                    );
                    if !coalesced && diff_ranges.len() >= MAX_RESTORE_RANGES {
                        flush_zero_run(target, &mut pending_zero)?;
                        if fetch_delta_ranges(
                            transport,
                            target,
                            size_bytes,
                            block_size,
                            &mut diff_ranges,
                            &mut expected_blocks,
                            &mut stats,
                            cancel,
                        )? {
                            last_wire_activity = Instant::now();
                        }
                    }
                    expected_blocks.insert(b, r_h);
                    match diff_ranges.last_mut() {
                        Some((start, cnt)) if *start + u64::from(*cnt) == b && *cnt < u32::MAX => *cnt += 1,
                        _ => diff_ranges.push((b, 1)),
                    }
                }
            }
            gi = run_g_end;
        }

        if is_cancelled(cancel) {
            return Err(Error::Cancelled);
        }
        flush_zero_run(target, &mut pending_zero)?;
        if fetch_delta_ranges(
            transport,
            target,
            size_bytes,
            block_size,
            &mut diff_ranges,
            &mut expected_blocks,
            &mut stats,
            cancel,
        )? {
            last_wire_activity = Instant::now();
        }
        // A single `L1HashCache` prefetch covers 16 windows (4–8 GiB); all-matching or remote-zero
        // spans emit no wire RPCs and would otherwise trip `DEFAULT_IDLE_TIMEOUT` on slow targets.
        maybe_send_keepalive(transport, &mut last_wire_activity, keepalive_interval, cancel)?;
        win_start_g = win_end_g;
    }

    if is_cancelled(cancel) {
        return Err(Error::Cancelled);
    }
    target.finish(size_bytes)?;
    Ok(stats)
}

pub fn verify_target<X: RestoreTransport + ?Sized, T: RestoreTarget + ?Sized>(
    transport: &mut X,
    target: &mut T,
    logical_size: u64,
    block_size: u32,
    cancel: &AtomicBool,
) -> Result<BlockVerifyStats> {
    verify_target_with_keepalive(transport, target, logical_size, block_size, cancel, DISCARD_KEEPALIVE_INTERVAL)
}

fn verify_target_with_keepalive<X: RestoreTransport + ?Sized, T: RestoreTarget + ?Sized>(
    transport: &mut X,
    target: &mut T,
    logical_size: u64,
    block_size: u32,
    cancel: &AtomicBool,
    keepalive_interval: Duration,
) -> Result<BlockVerifyStats> {
    validate_block_geometry(logical_size, block_size)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    if logical_size == 0 {
        return Ok(BlockVerifyStats::default());
    }

    let bs = u64::from(block_size);
    let gb = u64::from(GROUP_BLOCKS);
    let gb_u = GROUP_BLOCKS as usize;
    let n_blocks = block_count(logical_size, block_size);
    let n_groups = group_count(n_blocks, GROUP_BLOCKS);

    let mut scanner = WindowScanner::new(logical_size, block_size, n_blocks);
    let mut remote_l1_cache = L1HashCache::new(n_groups);
    let mut stats = BlockVerifyStats::default();
    let mut last_wire_activity = Instant::now();

    let mut win_start_g = 0u64;
    while win_start_g < n_groups {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let win_end_g = (win_start_g + DELTA_WINDOW_GROUPS).min(n_groups);
        let win_start_b = win_start_g * gb;
        let g_count = (win_end_g - win_start_g) as usize;
        scanner.scan_window(target, win_start_g, win_end_g, Some(cancel))?;

        let remote_l1 = remote_l1_cache.get_range(win_start_g, g_count, |start, count| {
            let hashes = transport.hash_range(1, start, count)?;
            last_wire_activity = Instant::now();
            Ok(hashes)
        })?;

        for (gi, (&local_h, &remote_h)) in
            scanner.local_l1[..g_count].iter().zip(remote_l1[..g_count].iter()).enumerate()
        {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let b_rel_start = gi * gb_u;
            let b_rel_end = (b_rel_start + gb_u).min(scanner.local_l0.len());
            let b_count = b_rel_end - b_rel_start;
            let group_start_b = win_start_b + b_rel_start as u64;

            if local_h != remote_h {
                if remote_h == HASH_ZERO {
                    let bad_bi =
                        scanner.local_l0[b_rel_start..b_rel_end].iter().position(|&h| h != HASH_ZERO).unwrap_or(0);
                    let block = group_start_b + bad_bi as u64;
                    return Err(Error::VerifyMismatch { block, offset: block * bs });
                }
                let remote_l0 = transport.hash_range(0, group_start_b, b_count as u32)?;
                if remote_l0.len() != b_count {
                    return Err(Error::Transport(format!(
                        "truncated L0 HashRangeReply from server: expected {b_count} entries, got {}",
                        remote_l0.len()
                    )));
                }
                for (bi, &r_h) in remote_l0.iter().enumerate() {
                    if scanner.local_l0[b_rel_start + bi] != r_h {
                        let block = group_start_b + bi as u64;
                        return Err(Error::VerifyMismatch { block, offset: block * bs });
                    }
                }
                return Err(Error::Corrupt(format!("remote L1/L0 hash mismatch at group {}", win_start_g + gi as u64)));
            }

            let group_end_bytes = ((group_start_b + b_count as u64) * bs).min(logical_size);
            stats.l1_groups_checked += 1;
            stats.blocks_checked += b_count as u64;
            stats.bytes_checked += group_end_bytes - group_start_b * bs;
        }
        maybe_send_keepalive(transport, &mut last_wire_activity, keepalive_interval, Some(cancel))?;
        win_start_g = win_end_g;
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::MIN_BLOCK_SIZE;
    use crate::store::BlockStore;

    struct MemTarget(Vec<u8>);

    impl RestoreTarget for MemTarget {
        fn prepare(&mut self, size_bytes: u64, delta: bool) -> Result<()> {
            if !delta {
                self.0.resize(size_bytes as usize, 0);
            }
            Ok(())
        }

        fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            let start = offset as usize;
            let avail = self.0.len().saturating_sub(start).min(buf.len());
            buf[..avail].copy_from_slice(&self.0[start..start + avail]);
            buf[avail..].fill(0);
            Ok(())
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
            let start = offset as usize;
            if start + data.len() > self.0.len() {
                self.0.resize(start + data.len(), 0);
            }
            self.0[start..start + data.len()].copy_from_slice(data);
            Ok(())
        }

        fn zero_range(&mut self, offset: u64, len: u64) -> Result<()> {
            let start = offset as usize;
            let end = start + len as usize;
            if end > self.0.len() {
                self.0.resize(end, 0);
            }
            self.0[start..end].fill(0);
            Ok(())
        }

        fn finish(&mut self, size_bytes: u64) -> Result<()> {
            self.0.resize(size_bytes as usize, 0);
            Ok(())
        }
    }

    struct StoreTransport<'a> {
        store: &'a mut BlockStore,
        l1_calls: usize,
        l0_calls: usize,
        range_streams: usize,
    }

    impl RestoreTransport for StoreTransport<'_> {
        fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>> {
            if level == 1 {
                self.l1_calls += 1;
            } else {
                self.l0_calls += 1;
            }
            self.store.read_hash_range(level, start_index, count)
        }

        fn stream_full(&mut self, on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>) -> Result<()> {
            let sz = self.store.logical_size();
            let bs = self.store.block_size();
            on_event(RestoreEvent::Ready { size_bytes: sz, block_size: bs })?;
            let n = self.store.block_count();
            let l0 = self.store.read_hash_range(0, 0, n as u32)?;
            for (i, &h) in l0.iter().enumerate() {
                let b = i as u64;
                if h == HASH_ZERO {
                    on_event(RestoreEvent::Op(ReadOp::Discard {
                        offset: b * u64::from(bs),
                        len: block_len(sz, bs, b) as u64,
                    }))?;
                } else {
                    let data = self.store.read_extent_slice(b, &[h])?.to_vec();
                    on_event(RestoreEvent::Op(ReadOp::Extent { offset: b * u64::from(bs), hashes: vec![h], data }))?;
                }
            }
            Ok(())
        }

        fn stream_ranges(
            &mut self,
            ranges: &[(u64, u32)],
            on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>,
        ) -> Result<()> {
            let sz = self.store.logical_size();
            let bs = self.store.block_size();
            on_event(RestoreEvent::Ready { size_bytes: sz, block_size: bs })?;
            if !ranges.is_empty() {
                self.range_streams += 1;
            }
            let max_blocks = (MAX_EXTENT_BYTES / bs as usize).max(1);
            for &(start, count) in ranges {
                let l0 = self.store.read_hash_range(0, start, count)?;
                let mut i = 0usize;
                while i < l0.len() {
                    if l0[i] == HASH_ZERO {
                        let b = start + i as u64;
                        on_event(RestoreEvent::Op(ReadOp::Discard {
                            offset: b * u64::from(bs),
                            len: block_len(sz, bs, b) as u64,
                        }))?;
                        i += 1;
                    } else {
                        let s = i;
                        let lim = (s + max_blocks).min(l0.len());
                        while i < lim && l0[i] != HASH_ZERO {
                            i += 1;
                        }
                        let b = start + s as u64;
                        let data = self.store.read_extent_slice(b, &l0[s..i])?.to_vec();
                        on_event(RestoreEvent::Op(ReadOp::Extent {
                            offset: b * u64::from(bs),
                            hashes: l0[s..i].to_vec(),
                            data,
                        }))?;
                    }
                }
            }
            Ok(())
        }
    }

    #[test]
    fn rejects_corrupted_extent_before_mutating_target() {
        let orig = vec![0x11u8; 8192];
        let mut target = MemTarget(orig.clone());
        let mut data = vec![0x22u8; 4096];
        data.extend_from_slice(&vec![0x33u8; 4096]);
        // Block 0 hash is valid, block 1 hash is corrupted -> entire extent must fail without writing block 0.
        let hashes = [canonical_hash(&data[..4096]), [0xFF; 16]];
        let err = apply_extent(&mut target, 8192, 4096, 0, &data, &hashes, None)
            .expect_err("corrupted block must be rejected");
        assert!(matches!(err, Error::HashMismatch { block: 1 }), "{err:?}");
        assert_eq!(target.0, orig, "target was mutated despite XXH3-128 hash mismatch");
    }

    #[test]
    fn restore_full_rejects_omitted_middle_or_trailing_blocks() {
        struct ScriptedFull {
            size: u64,
            bs: u32,
            ops: Vec<ReadOp>,
        }
        impl RestoreTransport for ScriptedFull {
            fn hash_range(&mut self, _: u8, _: u64, _: u32) -> Result<Vec<[u8; 16]>> {
                unreachable!()
            }
            fn stream_full(&mut self, on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>) -> Result<()> {
                on_event(RestoreEvent::Ready { size_bytes: self.size, block_size: self.bs })?;
                for op in std::mem::take(&mut self.ops) {
                    on_event(RestoreEvent::Op(op))?;
                }
                Ok(())
            }
            fn stream_ranges(&mut self, _: &[(u64, u32)], _: &mut dyn FnMut(RestoreEvent) -> Result<()>) -> Result<()> {
                unreachable!()
            }
        }
        struct TrackFinish(MemTarget, bool);
        impl RestoreTarget for TrackFinish {
            fn prepare(&mut self, sz: u64, d: bool) -> Result<()> {
                self.0.prepare(sz, d)
            }
            fn read_padded(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
                self.0.read_padded(off, buf)
            }
            fn write_at(&mut self, off: u64, data: &[u8]) -> Result<()> {
                self.0.write_at(off, data)
            }
            fn zero_range(&mut self, off: u64, len: u64) -> Result<()> {
                self.0.zero_range(off, len)
            }
            fn finish(&mut self, sz: u64) -> Result<()> {
                self.1 = true;
                self.0.finish(sz)
            }
        }

        let bs = MIN_BLOCK_SIZE;
        let b0 = vec![0x11u8; bs as usize];
        let b2 = vec![0x33u8; bs as usize];

        // Omit middle block (jump from offset 0 to 2*bs).
        let mut t_gap = ScriptedFull {
            size: u64::from(bs) * 3,
            bs,
            ops: vec![
                ReadOp::Extent { offset: 0, hashes: vec![canonical_hash(&b0)], data: b0.clone() },
                ReadOp::Extent { offset: u64::from(bs) * 2, hashes: vec![canonical_hash(&b2)], data: b2 },
            ],
        };
        let mut dst = TrackFinish(MemTarget(Vec::new()), false);
        let err = restore_full(&mut t_gap, &mut dst, None).expect_err("omitted middle block must fail");
        assert!(matches!(err, Error::Transport(ref m) if m.contains("non-contiguous")));
        assert!(!dst.1, "finish() must not be called on incomplete stream");

        // Omit trailing block (stream ends after block 0 of a 2-block image).
        let mut t_short = ScriptedFull {
            size: u64::from(bs) * 2,
            bs,
            ops: vec![ReadOp::Extent { offset: 0, hashes: vec![canonical_hash(&b0)], data: b0 }],
        };
        let mut dst2 = TrackFinish(MemTarget(Vec::new()), false);
        let err2 = restore_full(&mut t_short, &mut dst2, None).expect_err("omitted trailing block must fail");
        assert!(matches!(err2, Error::Transport(ref m) if m.contains("incomplete full restore")));
        assert!(!dst2.1, "finish() must not be called on truncated stream");
    }

    #[test]
    fn delta_restore_batches_l1_across_windows_and_l0_within_window() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 4 full groups + partial tail block (64 full blocks + 500 bytes).
        let size = bs_u * 64 + 500;
        let mut snap = vec![0u8; size];
        snap[0..bs_u].fill(0x11);
        snap[bs_u..2 * bs_u].fill(0x22);
        snap[16 * bs_u..17 * bs_u].fill(0x33);
        snap[17 * bs_u..18 * bs_u].fill(0x44);
        // Group 2 (blocks 32..48): all zero on server (zeroed locally without L0 query).
        // Group 3 (blocks 48..64): identical locally (skipped without L0 query).
        snap[48 * bs_u..49 * bs_u].fill(0x55);
        snap[64 * bs_u..].fill(0x66);

        let mut store = BlockStore::open_path(dir.path(), false, Some((size as u64, bs))).unwrap();
        for b in 0..65u64 {
            let s = (b as usize) * bs_u;
            let e = (s + bs_u).min(size);
            let h = canonical_hash(&snap[s..e]);
            if h != HASH_ZERO {
                store.write_extent(b * u64::from(bs), &snap[s..e], &[h]).unwrap();
            }
        }
        store.checkpoint().unwrap();

        // Local target diverges in groups 0+1 (batched into 1 L0 call), has stale bytes in
        // remote-zero group 2, matches group 3, and diverges in partial tail block 64 (group 4).
        let mut local = snap.clone();
        local[bs_u..2 * bs_u].fill(0xAA);
        local[2 * bs_u..3 * bs_u].fill(0xBB);
        local[17 * bs_u..18 * bs_u].fill(0xCC);
        local[32 * bs_u..48 * bs_u].fill(0xDD);
        local[64 * bs_u..].fill(0xEE);

        let mut target = MemTarget(local);
        let mut transport = StoreTransport { store: &mut store, l1_calls: 0, l0_calls: 0, range_streams: 0 };
        let st = restore_delta(&mut transport, &mut target, None).unwrap();

        assert_eq!(target.0, snap);
        assert_eq!(transport.l1_calls, 1);
        assert_eq!(transport.l0_calls, 2, "groups 0+1 batch into 1 L0 query; group 4 is 1 L0 query");
        assert_eq!(transport.range_streams, 1);
        assert_eq!(st.blocks_written, 3);
        assert_eq!(st.blocks_discarded, 17);
        assert_eq!(st.blocks_unchanged, 65 - 3 - 17);

        // Full restore roundtrip on an empty target matches snapshot byte for byte.
        let mut full_target = MemTarget(Vec::new());
        let full_st = restore_full(&mut transport, &mut full_target, None).unwrap();
        assert_eq!(full_target.0, snap);
        assert_eq!(full_st.blocks_written, 6);
        assert_eq!(full_st.blocks_discarded, 59);

        // Multi-window delta (> 256 groups) still issues only 1 L1 RTT (MAX_HASH_RANGE = 4096 groups).
        struct ZeroVirtual {
            size: u64,
            bs: u32,
            l1_calls: usize,
        }
        impl RestoreTarget for ZeroVirtual {
            fn prepare(&mut self, _: u64, _: bool) -> Result<()> {
                Ok(())
            }
            fn read_padded(&mut self, _: u64, buf: &mut [u8]) -> Result<()> {
                buf.fill(0);
                Ok(())
            }
            fn write_at(&mut self, _: u64, _: &[u8]) -> Result<()> {
                unreachable!()
            }
            fn zero_range(&mut self, _: u64, _: u64) -> Result<()> {
                unreachable!()
            }
            fn finish(&mut self, _: u64) -> Result<()> {
                Ok(())
            }
        }
        impl RestoreTransport for ZeroVirtual {
            fn hash_range(&mut self, level: u8, _: u64, count: u32) -> Result<Vec<[u8; 16]>> {
                assert_eq!(level, 1);
                self.l1_calls += 1;
                Ok(vec![HASH_ZERO; count as usize])
            }
            fn stream_full(&mut self, _: &mut dyn FnMut(RestoreEvent) -> Result<()>) -> Result<()> {
                unreachable!()
            }
            fn stream_ranges(
                &mut self,
                ranges: &[(u64, u32)],
                on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>,
            ) -> Result<()> {
                assert!(ranges.is_empty());
                on_event(RestoreEvent::Ready { size_bytes: self.size, block_size: self.bs })?;
                on_event(RestoreEvent::Op(ReadOp::Done))
            }
        }
        let multi_size = (DELTA_WINDOW_GROUPS + 10) * u64::from(GROUP_BLOCKS) * u64::from(bs);
        let mut vt = ZeroVirtual { size: multi_size, bs, l1_calls: 0 };
        let mut vx = ZeroVirtual { size: multi_size, bs, l1_calls: 0 };
        let vst = restore_delta(&mut vx, &mut vt, None).unwrap();
        assert_eq!(vx.l1_calls, 1, "266 groups across 2 windows must batch into 1 L1 RTT");
        assert_eq!(vst.blocks_unchanged, (DELTA_WINDOW_GROUPS + 10) * u64::from(GROUP_BLOCKS));
    }

    #[test]
    fn verify_target_matches_detects_single_byte_corruption_and_cancels() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 3 full groups (group 1 all-zero hole) + unaligned tail block 48 (333 bytes).
        let size = bs_u * 48 + 333;
        let mut snap = vec![0u8; size];
        snap[0..bs_u].fill(0x11);
        snap[5 * bs_u..6 * bs_u].fill(0x22);
        // Group 1 (blocks 16..32): all-zero hole.
        snap[35 * bs_u..36 * bs_u].fill(0x33);
        snap[48 * bs_u..].fill(0x44);

        let mut store = BlockStore::open_path(dir.path(), false, Some((size as u64, bs))).unwrap();
        for b in 0..49u64 {
            let s = (b as usize) * bs_u;
            let e = (s + bs_u).min(size);
            let h = canonical_hash(&snap[s..e]);
            if h != HASH_ZERO {
                store.write_extent(b * u64::from(bs), &snap[s..e], &[h]).unwrap();
            }
        }
        store.checkpoint().unwrap();

        let cancel = AtomicBool::new(false);
        let mut ok_target = MemTarget(snap.clone());
        let mut transport = StoreTransport { store: &mut store, l1_calls: 0, l0_calls: 0, range_streams: 0 };
        let stats = verify_target(&mut transport, &mut ok_target, size as u64, bs, &cancel).unwrap();
        assert_eq!(stats, BlockVerifyStats { blocks_checked: 49, bytes_checked: size as u64, l1_groups_checked: 4 });
        assert_eq!(transport.l1_calls, 1);
        assert_eq!(transport.l0_calls, 0, "matching image must verify with zero L0 RPCs");

        // Single-byte flip in a non-zero group triggers L0 drill-down to exact block & byte offset.
        let mut bad_nz = MemTarget(snap.clone());
        bad_nz.0[35 * bs_u + 123] ^= 0x01;
        transport.l0_calls = 0;
        let err = verify_target(&mut transport, &mut bad_nz, size as u64, bs, &cancel).unwrap_err();
        assert!(
            matches!(err, Error::VerifyMismatch { block: 35, offset } if offset == 35 * u64::from(bs)),
            "got {err:?}"
        );
        assert_eq!(transport.l0_calls, 1);

        // Single-byte flip in an all-zero hole group pinpoints block without an L0 RPC.
        let mut bad_hole = MemTarget(snap.clone());
        bad_hole.0[19 * bs_u + 7] = 0x80;
        transport.l0_calls = 0;
        let err = verify_target(&mut transport, &mut bad_hole, size as u64, bs, &cancel).unwrap_err();
        assert!(
            matches!(err, Error::VerifyMismatch { block: 19, offset } if offset == 19 * u64::from(bs)),
            "got {err:?}"
        );
        assert_eq!(transport.l0_calls, 0);

        // Single-byte flip in unaligned tail block 48 reports block 48 and its byte offset.
        let mut bad_tail = MemTarget(snap);
        bad_tail.0[48 * bs_u + 332] ^= 0xFF;
        let err = verify_target(&mut transport, &mut bad_tail, size as u64, bs, &cancel).unwrap_err();
        assert!(
            matches!(err, Error::VerifyMismatch { block: 48, offset } if offset == 48 * u64::from(bs)),
            "got {err:?}"
        );

        // Pre-set cancellation returns Error::Cancelled before reading or issuing RPCs.
        cancel.store(true, Ordering::Relaxed);
        transport.l1_calls = 0;
        let err = verify_target(&mut transport, &mut ok_target, size as u64, bs, &cancel).unwrap_err();
        assert!(matches!(err, Error::Cancelled), "got {err:?}");
        assert_eq!(transport.l1_calls, 0);
    }

    #[test]
    fn rejects_zero_length_extent_and_discard() {
        let bs = MIN_BLOCK_SIZE;
        let size = u64::from(bs);
        let mut target = MemTarget(vec![0u8; bs as usize]);
        let blk = vec![0xAA; bs as usize];

        for (data, hashes) in [(&[][..], &[][..]), (&[][..], &[[1; 16]][..]), (&blk[..], &[][..])] {
            let err = apply_extent(&mut target, size, bs, 0, data, hashes, None).unwrap_err();
            assert!(matches!(err, Error::InvalidGeometry(ref m) if m.contains("zero-length")), "{err:?}");
        }
        let err = apply_discard(&mut target, size, bs, 0, 0, None).unwrap_err();
        assert!(matches!(err, Error::InvalidGeometry(ref m) if m.contains("zero-length")), "{err:?}");

        struct ZeroOpTransport {
            size: u64,
            bs: u32,
            op: Option<ReadOp>,
        }
        impl RestoreTransport for ZeroOpTransport {
            fn hash_range(&mut self, level: u8, _: u64, count: u32) -> Result<Vec<[u8; 16]>> {
                assert!(level <= 1);
                Ok(vec![[0xAB; 16]; count as usize])
            }
            fn stream_full(&mut self, on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>) -> Result<()> {
                on_event(RestoreEvent::Ready { size_bytes: self.size, block_size: self.bs })?;
                if let Some(op) = self.op.take() {
                    on_event(RestoreEvent::Op(op))?;
                }
                Ok(())
            }
            fn stream_ranges(
                &mut self,
                ranges: &[(u64, u32)],
                on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>,
            ) -> Result<()> {
                on_event(RestoreEvent::Ready { size_bytes: self.size, block_size: self.bs })?;
                if ranges.is_empty() {
                    return on_event(RestoreEvent::Op(ReadOp::Done));
                }
                if let Some(op) = self.op.take() {
                    on_event(RestoreEvent::Op(op))?;
                }
                Ok(())
            }
        }

        for op in [ReadOp::Extent { offset: 0, hashes: vec![], data: vec![] }, ReadOp::Discard { offset: 0, len: 0 }] {
            let mut full_x = ZeroOpTransport { size, bs, op: Some(op.clone()) };
            let mut dst = MemTarget(Vec::new());
            let err = restore_full(&mut full_x, &mut dst, None).unwrap_err();
            assert!(matches!(err, Error::InvalidGeometry(ref m) if m.contains("zero-length")), "{err:?}");

            let mut delta_x = ZeroOpTransport { size, bs, op: Some(op) };
            let mut dst2 = MemTarget(vec![0u8; bs as usize]);
            let err = restore_delta(&mut delta_x, &mut dst2, None).unwrap_err();
            assert!(matches!(err, Error::InvalidGeometry(ref m) if m.contains("zero-length")), "{err:?}");
        }
    }

    #[test]
    fn rejects_oversized_extent_and_discard() {
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        let size = MAX_BLOCK_SIZE_BYTES;

        struct NoopTarget;
        impl RestoreTarget for NoopTarget {
            fn prepare(&mut self, _: u64, _: bool) -> Result<()> {
                Ok(())
            }
            fn read_padded(&mut self, _: u64, buf: &mut [u8]) -> Result<()> {
                buf.fill(0);
                Ok(())
            }
            fn write_at(&mut self, _: u64, _: &[u8]) -> Result<()> {
                Ok(())
            }
            fn zero_range(&mut self, _: u64, _: u64) -> Result<()> {
                Ok(())
            }
            fn finish(&mut self, _: u64) -> Result<()> {
                Ok(())
            }
        }

        let mut target = NoopTarget;
        let max_blocks = MAX_EXTENT_BYTES / bs_u;
        let ok_data = vec![0x55u8; MAX_EXTENT_BYTES];
        let ok_hash = canonical_hash(&ok_data[..bs_u]);
        assert_eq!(
            apply_extent(&mut target, size, bs, 0, &ok_data, &vec![ok_hash; max_blocks], None).unwrap(),
            max_blocks as u64
        );

        let over_data = vec![0x55u8; MAX_EXTENT_BYTES + bs_u];
        let err = apply_extent(&mut target, size, bs, 0, &over_data, &vec![ok_hash; max_blocks + 1], None).unwrap_err();
        assert!(matches!(err, Error::InvalidGeometry(ref m) if m.contains("exceeds")), "{err:?}");

        assert_eq!(
            apply_discard(&mut target, size, bs, 0, MAX_BLOCK_SIZE_BYTES, None).unwrap(),
            MAX_BLOCK_SIZE_BYTES / u64::from(bs)
        );
        let err = apply_discard(&mut target, size, bs, 0, MAX_BLOCK_SIZE_BYTES + u64::from(bs), None).unwrap_err();
        assert!(matches!(err, Error::InvalidGeometry(ref m) if m.contains("exceeds")), "{err:?}");

        // Delta mode must reject oversized discards in O(1) without mutating `expected_blocks`.
        let mut expected = BTreeMap::from([(0u64, HASH_ZERO)]);
        let err = apply_discard(&mut target, size, bs, 0, MAX_BLOCK_SIZE_BYTES, Some(&mut expected)).unwrap_err();
        assert!(matches!(err, Error::Transport(ref m) if m.contains("exceeding")), "{err:?}");
        assert_eq!(expected.len(), 1);
    }

    #[test]
    fn restore_full_defers_large_discards_chunks_keepalives_and_honors_cancel() {
        use std::cell::RefCell;
        use std::rc::Rc;

        #[derive(Debug, PartialEq, Eq)]
        enum Trace {
            Write(u64, usize),
            Zero(u64, u64),
            StreamDone,
            Keepalive(u8, u64, u32),
            Finish(u64),
        }

        struct TracingTransport {
            size: u64,
            bs: u32,
            ops: Vec<ReadOp>,
            log: Rc<RefCell<Vec<Trace>>>,
        }

        impl RestoreTransport for TracingTransport {
            fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>> {
                self.log.borrow_mut().push(Trace::Keepalive(level, start_index, count));
                Ok(vec![HASH_ZERO; count as usize])
            }
            fn stream_full(&mut self, on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>) -> Result<()> {
                on_event(RestoreEvent::Ready { size_bytes: self.size, block_size: self.bs })?;
                for op in std::mem::take(&mut self.ops) {
                    on_event(RestoreEvent::Op(op))?;
                }
                self.log.borrow_mut().push(Trace::StreamDone);
                Ok(())
            }
            fn stream_ranges(&mut self, _: &[(u64, u32)], _: &mut dyn FnMut(RestoreEvent) -> Result<()>) -> Result<()> {
                unreachable!()
            }
        }

        struct TracingTarget {
            mem: MemTarget,
            log: Rc<RefCell<Vec<Trace>>>,
            cancel_on_zero: Option<(u64, Rc<AtomicBool>)>,
            fail_on_zero: Option<u64>,
        }

        impl RestoreTarget for TracingTarget {
            fn prepare(&mut self, sz: u64, d: bool) -> Result<()> {
                self.mem.prepare(sz, d)
            }
            fn read_padded(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
                self.mem.read_padded(off, buf)
            }
            fn write_at(&mut self, off: u64, data: &[u8]) -> Result<()> {
                self.log.borrow_mut().push(Trace::Write(off, data.len()));
                self.mem.write_at(off, data)
            }
            fn zero_range(&mut self, off: u64, len: u64) -> Result<()> {
                self.log.borrow_mut().push(Trace::Zero(off, len));
                if self.fail_on_zero == Some(off) {
                    return Err(Error::Io(std::io::Error::other("injected zero failure")));
                }
                self.mem.zero_range(off, len)?;
                if let Some((trigger_off, flag)) = &self.cancel_on_zero
                    && *trigger_off == off
                {
                    flag.store(true, Ordering::Release);
                }
                Ok(())
            }
            fn finish(&mut self, sz: u64) -> Result<()> {
                self.log.borrow_mut().push(Trace::Finish(sz));
                self.mem.finish(sz)
            }
        }

        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        let threshold: u64 = 128 * 1024;
        let b_head = vec![0x11u8; bs_u];
        let b_mid = vec![0x22u8; bs_u];
        let small_off = u64::from(bs);
        let small_len = 2 * u64::from(bs);
        let hole1_off = small_off + small_len; // 12 KiB
        let hole1_len = 2 * threshold; // 256 KiB -> 2 chunks
        let mid_off = hole1_off + hole1_len; // 268 KiB
        let hole2_off = mid_off + u64::from(bs); // 272 KiB
        let hole2_len = threshold + 500; // 128 KiB + 500-byte unaligned tail -> 2 chunks
        let total_size = hole2_off + hole2_len;

        let make_ops = || {
            vec![
                ReadOp::Extent { offset: 0, hashes: vec![canonical_hash(&b_head)], data: b_head.clone() },
                ReadOp::Discard { offset: small_off, len: small_len },
                ReadOp::Discard { offset: hole1_off, len: hole1_len },
                ReadOp::Extent { offset: mid_off, hashes: vec![canonical_hash(&b_mid)], data: b_mid.clone() },
                ReadOp::Discard { offset: hole2_off, len: hole2_len },
            ]
        };

        let mut expected = vec![0u8; total_size as usize];
        expected[..bs_u].copy_from_slice(&b_head);
        expected[mid_off as usize..mid_off as usize + bs_u].copy_from_slice(&b_mid);

        // (a, b, c) 0ms keepalive interval: trailing extent drains before deferred holes, chunks are
        // bounded by threshold, keepalive(1, 0, 1) fires between chunks, and finish runs last.
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut tx = TracingTransport { size: total_size, bs, ops: make_ops(), log: Rc::clone(&log) };
        let mut tgt = TracingTarget {
            mem: MemTarget(vec![0xEE; total_size as usize]),
            log: Rc::clone(&log),
            cancel_on_zero: None,
            fail_on_zero: None,
        };
        let stats =
            restore_full_with_thresholds(&mut tx, &mut tgt, None, threshold, Duration::ZERO, MAX_DEFERRED_DISCARDS)
                .unwrap();
        assert_eq!(tgt.mem.0, expected);
        assert_eq!(stats.blocks_written, 2);
        assert_eq!(stats.blocks_discarded, 2 + (hole1_len / u64::from(bs)) + hole2_len.div_ceil(u64::from(bs)));
        assert_eq!(
            *log.borrow(),
            vec![
                Trace::Write(0, bs_u),
                Trace::Zero(small_off, small_len),
                Trace::Write(mid_off, bs_u),
                Trace::StreamDone,
                Trace::Zero(hole1_off, threshold),
                Trace::Keepalive(1, 0, 1),
                Trace::Zero(hole1_off + threshold, threshold),
                Trace::Keepalive(1, 0, 1),
                Trace::Zero(hole2_off, threshold),
                Trace::Keepalive(1, 0, 1),
                Trace::Zero(hole2_off + threshold, 500),
                Trace::Keepalive(1, 0, 1),
                Trace::Finish(total_size),
            ]
        );

        // (c) Large keepalive interval: zero keepalive RPCs when elapsed < interval.
        let log_quiet = Rc::new(RefCell::new(Vec::new()));
        let mut tx_quiet = TracingTransport { size: total_size, bs, ops: make_ops(), log: Rc::clone(&log_quiet) };
        let mut tgt_quiet = TracingTarget {
            mem: MemTarget(vec![0xEE; total_size as usize]),
            log: Rc::clone(&log_quiet),
            cancel_on_zero: None,
            fail_on_zero: None,
        };
        restore_full_with_thresholds(
            &mut tx_quiet,
            &mut tgt_quiet,
            None,
            threshold,
            Duration::from_secs(3600),
            MAX_DEFERRED_DISCARDS,
        )
        .unwrap();
        assert_eq!(tgt_quiet.mem.0, expected);
        assert!(!log_quiet.borrow().iter().any(|e| matches!(e, Trace::Keepalive(..))));
        assert_eq!(log_quiet.borrow().last(), Some(&Trace::Finish(total_size)));

        // (d) Cancellation between deferred chunks aborts promptly without keepalive or finish.
        let cancel = Rc::new(AtomicBool::new(false));
        let log_cancel = Rc::new(RefCell::new(Vec::new()));
        let mut tx_cancel = TracingTransport { size: total_size, bs, ops: make_ops(), log: Rc::clone(&log_cancel) };
        let mut tgt_cancel = TracingTarget {
            mem: MemTarget(vec![0xEE; total_size as usize]),
            log: Rc::clone(&log_cancel),
            cancel_on_zero: Some((hole1_off, Rc::clone(&cancel))),
            fail_on_zero: None,
        };
        let err = restore_full_with_thresholds(
            &mut tx_cancel,
            &mut tgt_cancel,
            Some(&cancel),
            threshold,
            Duration::ZERO,
            MAX_DEFERRED_DISCARDS,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Cancelled), "{err:?}");
        assert_eq!(
            *log_cancel.borrow(),
            vec![
                Trace::Write(0, bs_u),
                Trace::Zero(small_off, small_len),
                Trace::Write(mid_off, bs_u),
                Trace::StreamDone,
                Trace::Zero(hole1_off, threshold),
            ]
        );

        // Deferred zero_range error aborts before finish.
        let log_err = Rc::new(RefCell::new(Vec::new()));
        let mut tx_err = TracingTransport { size: total_size, bs, ops: make_ops(), log: Rc::clone(&log_err) };
        let mut tgt_err = TracingTarget {
            mem: MemTarget(vec![0xEE; total_size as usize]),
            log: Rc::clone(&log_err),
            cancel_on_zero: None,
            fail_on_zero: Some(hole1_off + threshold),
        };
        let err = restore_full_with_thresholds(
            &mut tx_err,
            &mut tgt_err,
            None,
            threshold,
            Duration::from_secs(3600),
            MAX_DEFERRED_DISCARDS,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Io(_)), "{err:?}");
        assert!(!log_err.borrow().iter().any(|e| matches!(e, Trace::Finish(_))));

        // (e) Bounded deferred cap (max = 2): coalesces contiguous runs at cap, evicts the
        // smallest finalized hole inline in <= threshold chunks while keeping larger holes deferred,
        // drains remaining deferred holes in ascending offset order, and honors cancel during eviction.
        let z_blk = vec![0u8; bs_u];
        let b1 = vec![0x33u8; bs_u];
        let b2 = vec![0x44u8; bs_u];
        let d1_off = 0u64;
        let d1_len = threshold; // 128 KiB (smallest -> evicted first)
        let e1_off = d1_off + d1_len;
        let d2_off = e1_off + u64::from(bs);
        let d2_len = 2 * threshold; // 256 KiB (evicted second in 2 chunks)
        let e2_off = d2_off + d2_len;
        let d3_off = e2_off + u64::from(bs);
        let d3_len_a = 3 * threshold; // 384 KiB + contiguous 128 KiB -> 512 KiB (kept deferred!)
        let d3_len_b = threshold;
        let e3_off = d3_off + d3_len_a + d3_len_b;
        let d4_off = e3_off + u64::from(bs);
        let d4_len = threshold; // 128 KiB (remains in pending_deferred until post-stream)
        let cap_total = d4_off + d4_len;

        let make_cap_ops = || {
            vec![
                ReadOp::Discard { offset: d1_off, len: d1_len },
                ReadOp::Extent { offset: e1_off, hashes: vec![HASH_ZERO], data: z_blk.clone() },
                ReadOp::Discard { offset: d2_off, len: d2_len },
                ReadOp::Extent { offset: e2_off, hashes: vec![canonical_hash(&b1)], data: b1.clone() },
                ReadOp::Discard { offset: d3_off, len: d3_len_a },
                ReadOp::Discard { offset: d3_off + d3_len_a, len: d3_len_b },
                ReadOp::Extent { offset: e3_off, hashes: vec![canonical_hash(&b2)], data: b2.clone() },
                ReadOp::Discard { offset: d4_off, len: d4_len },
            ]
        };
        let mut cap_expected = vec![0u8; cap_total as usize];
        cap_expected[e2_off as usize..e2_off as usize + bs_u].copy_from_slice(&b1);
        cap_expected[e3_off as usize..e3_off as usize + bs_u].copy_from_slice(&b2);

        let log_cap = Rc::new(RefCell::new(Vec::new()));
        let mut tx_cap = TracingTransport { size: cap_total, bs, ops: make_cap_ops(), log: Rc::clone(&log_cap) };
        let mut tgt_cap = TracingTarget {
            mem: MemTarget(vec![0xCC; cap_total as usize]),
            log: Rc::clone(&log_cap),
            cancel_on_zero: None,
            fail_on_zero: None,
        };
        let cap_stats =
            restore_full_with_thresholds(&mut tx_cap, &mut tgt_cap, None, threshold, Duration::from_secs(3600), 2)
                .unwrap();
        assert_eq!(tgt_cap.mem.0, cap_expected);
        assert_eq!(cap_stats.blocks_written, 3);
        assert_eq!(cap_stats.blocks_discarded, (d1_len + d2_len + d3_len_a + d3_len_b + d4_len) / u64::from(bs));
        assert_eq!(
            *log_cap.borrow(),
            vec![
                Trace::Zero(e1_off, u64::from(bs)),
                Trace::Write(e2_off, bs_u),
                Trace::Zero(d1_off, threshold),
                Trace::Write(e3_off, bs_u),
                Trace::Zero(d2_off, threshold),
                Trace::Zero(d2_off + threshold, threshold),
                Trace::StreamDone,
                Trace::Zero(d3_off, threshold),
                Trace::Zero(d3_off + threshold, threshold),
                Trace::Zero(d3_off + 2 * threshold, threshold),
                Trace::Zero(d3_off + 3 * threshold, threshold),
                Trace::Zero(d4_off, threshold),
                Trace::Finish(cap_total),
            ]
        );

        let cancel_evict = Rc::new(AtomicBool::new(false));
        let log_ce = Rc::new(RefCell::new(Vec::new()));
        let mut tx_ce = TracingTransport { size: cap_total, bs, ops: make_cap_ops(), log: Rc::clone(&log_ce) };
        let mut tgt_ce = TracingTarget {
            mem: MemTarget(vec![0xCC; cap_total as usize]),
            log: Rc::clone(&log_ce),
            cancel_on_zero: Some((d2_off, Rc::clone(&cancel_evict))),
            fail_on_zero: None,
        };
        let err = restore_full_with_thresholds(
            &mut tx_ce,
            &mut tgt_ce,
            Some(&cancel_evict),
            threshold,
            Duration::from_secs(3600),
            2,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Cancelled), "{err:?}");
        assert!(!log_ce.borrow().iter().any(|e| matches!(e, Trace::StreamDone | Trace::Finish(_))));
    }

    #[test]
    fn restore_delta_and_full_honor_cancel_without_finish() {
        struct CancelTarget<'a> {
            mem: MemTarget,
            cancel: &'a AtomicBool,
            cancel_on_read: bool,
            cancel_on_write_off: Option<u64>,
            reads: usize,
            writes: usize,
            finished: bool,
        }

        impl<'a> CancelTarget<'a> {
            fn new(data: Vec<u8>, cancel: &'a AtomicBool, on_read: bool, on_write: Option<u64>) -> Self {
                Self {
                    mem: MemTarget(data),
                    cancel,
                    cancel_on_read: on_read,
                    cancel_on_write_off: on_write,
                    reads: 0,
                    writes: 0,
                    finished: false,
                }
            }
        }

        impl RestoreTarget for CancelTarget<'_> {
            fn prepare(&mut self, sz: u64, d: bool) -> Result<()> {
                self.mem.prepare(sz, d)
            }
            fn read_padded(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
                self.reads += 1;
                self.mem.read_padded(off, buf)?;
                if self.cancel_on_read {
                    self.cancel.store(true, Ordering::Release);
                }
                Ok(())
            }
            fn write_at(&mut self, off: u64, data: &[u8]) -> Result<()> {
                self.writes += 1;
                self.mem.write_at(off, data)?;
                if self.cancel_on_write_off == Some(off) {
                    self.cancel.store(true, Ordering::Release);
                }
                Ok(())
            }
            fn zero_range(&mut self, off: u64, len: u64) -> Result<()> {
                self.mem.zero_range(off, len)
            }
            fn finish(&mut self, sz: u64) -> Result<()> {
                self.finished = true;
                self.mem.finish(sz)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 128 blocks (512 KiB) forces two 256 KiB scan chunks inside WindowScanner::scan_window.
        let size = bs_u * 128;
        let mut snap = vec![0u8; size];
        snap[0..bs_u].fill(0x11);
        snap[2 * bs_u..3 * bs_u].fill(0x22);

        let mut store = BlockStore::open_path(dir.path(), false, Some((size as u64, bs))).unwrap();
        for b in [0u64, 2] {
            let s = (b as usize) * bs_u;
            let h = canonical_hash(&snap[s..s + bs_u]);
            store.write_extent(b * u64::from(bs), &snap[s..s + bs_u], &[h]).unwrap();
        }
        store.checkpoint().unwrap();

        let preset = AtomicBool::new(true);
        let mut tx = StoreTransport { store: &mut store, l1_calls: 0, l0_calls: 0, range_streams: 0 };
        let mut tgt = CancelTarget::new(vec![0u8; size], &preset, false, None);
        assert!(matches!(restore_delta(&mut tx, &mut tgt, Some(&preset)), Err(Error::Cancelled)));
        assert_eq!((tgt.reads, tgt.writes, tx.l1_calls, tx.range_streams), (0, 0, 0, 0));
        assert!(!tgt.finished);

        let mut tgt_full = CancelTarget::new(Vec::new(), &preset, false, None);
        assert!(matches!(restore_full(&mut tx, &mut tgt_full, Some(&preset)), Err(Error::Cancelled)));
        assert_eq!(tgt_full.writes, 0);
        assert!(!tgt_full.finished);

        let cancel_scan = AtomicBool::new(false);
        let mut tgt_scan = CancelTarget::new(vec![0u8; size], &cancel_scan, true, None);
        assert!(matches!(restore_delta(&mut tx, &mut tgt_scan, Some(&cancel_scan)), Err(Error::Cancelled)));
        assert_eq!((tgt_scan.reads, tx.l1_calls, tx.l0_calls, tx.range_streams), (1, 0, 0, 0));
        assert!(!tgt_scan.finished);

        let cancel_range = AtomicBool::new(false);
        let mut tgt_range = CancelTarget::new(vec![0u8; size], &cancel_range, false, Some(0));
        assert!(matches!(restore_delta(&mut tx, &mut tgt_range, Some(&cancel_range)), Err(Error::Cancelled)));
        assert_eq!(tgt_range.writes, 1);
        assert!(!tgt_range.finished);

        let cancel_finish = AtomicBool::new(false);
        let mut one_diff = snap.clone();
        one_diff[0..bs_u].fill(0xAA);
        let mut tgt_fin = CancelTarget::new(one_diff, &cancel_finish, false, Some(0));
        assert!(matches!(restore_delta(&mut tx, &mut tgt_fin, Some(&cancel_finish)), Err(Error::Cancelled)));
        assert_eq!(tgt_fin.writes, 1);
        assert!(!tgt_fin.finished);

        let cancel_full = AtomicBool::new(false);
        let mut tgt_fmid = CancelTarget::new(Vec::new(), &cancel_full, false, Some(0));
        assert!(matches!(restore_full(&mut tx, &mut tgt_fmid, Some(&cancel_full)), Err(Error::Cancelled)));
        assert_eq!(tgt_fmid.writes, 1);
        assert!(!tgt_fmid.finished);
    }

    #[test]
    fn delta_and_verify_emit_keepalive_across_cached_l1_windows() {
        struct RecordingZeroTransport {
            size: u64,
            bs: u32,
            hash_calls: Vec<(u8, u64, u32)>,
            range_calls: Vec<Vec<(u64, u32)>>,
        }

        impl RestoreTransport for RecordingZeroTransport {
            fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>> {
                self.hash_calls.push((level, start_index, count));
                Ok(vec![HASH_ZERO; count as usize])
            }

            fn stream_full(&mut self, _on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>) -> Result<()> {
                unreachable!("stream_full not used")
            }

            fn stream_ranges(
                &mut self,
                ranges: &[(u64, u32)],
                on_event: &mut dyn FnMut(RestoreEvent) -> Result<()>,
            ) -> Result<()> {
                self.range_calls.push(ranges.to_vec());
                on_event(RestoreEvent::Ready { size_bytes: self.size, block_size: self.bs })?;
                on_event(RestoreEvent::Op(ReadOp::Done))
            }
        }

        struct PatternTarget {
            byte: u8,
            zeroed_bytes: u64,
            finished: bool,
        }

        impl RestoreTarget for PatternTarget {
            fn prepare(&mut self, _size_bytes: u64, _delta: bool) -> Result<()> {
                Ok(())
            }
            fn read_padded(&mut self, _offset: u64, buf: &mut [u8]) -> Result<()> {
                buf.fill(self.byte);
                Ok(())
            }
            fn write_at(&mut self, _offset: u64, _data: &[u8]) -> Result<()> {
                unreachable!("all-zero remote must not write extents")
            }
            fn zero_range(&mut self, _offset: u64, len: u64) -> Result<()> {
                self.zeroed_bytes += len;
                Ok(())
            }
            fn finish(&mut self, _size_bytes: u64) -> Result<()> {
                self.finished = true;
                Ok(())
            }
        }

        // 257 groups spans 2 windows (256 + 1) served by a single 4,096-group `L1HashCache` prefetch.
        let n_groups = DELTA_WINDOW_GROUPS + 1;
        let bs = MIN_BLOCK_SIZE;
        let n_blocks = n_groups * u64::from(GROUP_BLOCKS);
        let size = n_blocks * u64::from(bs);

        let mut tx = RecordingZeroTransport { size, bs, hash_calls: Vec::new(), range_calls: Vec::new() };
        let mut tgt_match = PatternTarget { byte: 0x00, zeroed_bytes: 0, finished: false };
        let st_match = restore_delta_with_keepalive(&mut tx, &mut tgt_match, None, Duration::ZERO).unwrap();
        assert_eq!(st_match.blocks_unchanged, n_blocks);
        assert_eq!(st_match.blocks_discarded, 0);
        assert!(tgt_match.finished);
        assert_eq!(tx.range_calls, vec![vec![]]);
        assert_eq!(tx.hash_calls, vec![(1, 0, n_groups as u32), (1, 0, 1), (1, 0, 1)]);

        let mut tx_zero = RecordingZeroTransport { size, bs, hash_calls: Vec::new(), range_calls: Vec::new() };
        let mut tgt_dirty = PatternTarget { byte: 0xAA, zeroed_bytes: 0, finished: false };
        let st_zero = restore_delta_with_keepalive(&mut tx_zero, &mut tgt_dirty, None, Duration::ZERO).unwrap();
        assert_eq!(st_zero.blocks_discarded, n_blocks);
        assert_eq!(tgt_dirty.zeroed_bytes, size);
        assert!(tgt_dirty.finished);
        assert_eq!(tx_zero.range_calls, vec![vec![]]);
        assert_eq!(tx_zero.hash_calls, vec![(1, 0, n_groups as u32), (1, 0, 1), (1, 0, 1)]);

        let mut tx_quiet = RecordingZeroTransport { size, bs, hash_calls: Vec::new(), range_calls: Vec::new() };
        let mut tgt_quiet = PatternTarget { byte: 0x00, zeroed_bytes: 0, finished: false };
        restore_delta_with_keepalive(&mut tx_quiet, &mut tgt_quiet, None, Duration::from_secs(3600)).unwrap();
        assert_eq!(tx_quiet.hash_calls, vec![(1, 0, n_groups as u32)]);

        let cancel = AtomicBool::new(false);
        let mut tx_ver = RecordingZeroTransport { size, bs, hash_calls: Vec::new(), range_calls: Vec::new() };
        let mut tgt_ver = PatternTarget { byte: 0x00, zeroed_bytes: 0, finished: false };
        let vst = verify_target_with_keepalive(&mut tx_ver, &mut tgt_ver, size, bs, &cancel, Duration::ZERO).unwrap();
        assert_eq!(vst.l1_groups_checked, n_groups);
        assert_eq!(vst.blocks_checked, n_blocks);
        assert_eq!(vst.bytes_checked, size);
        assert_eq!(tx_ver.hash_calls, vec![(1, 0, n_groups as u32), (1, 0, 1), (1, 0, 1)]);

        let mut tx_ver_quiet = RecordingZeroTransport { size, bs, hash_calls: Vec::new(), range_calls: Vec::new() };
        let mut tgt_ver_quiet = PatternTarget { byte: 0x00, zeroed_bytes: 0, finished: false };
        verify_target_with_keepalive(
            &mut tx_ver_quiet,
            &mut tgt_ver_quiet,
            size,
            bs,
            &cancel,
            Duration::from_secs(3600),
        )
        .unwrap();
        assert_eq!(tx_ver_quiet.hash_calls, vec![(1, 0, n_groups as u32)]);
    }
}
