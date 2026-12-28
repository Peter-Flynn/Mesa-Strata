//! Client-side single-pass two-step checksum resync engine.
//!
//! Scans the source once in LBA order using a bounded forward window (default 8 MiB):
//! 1. Reads each window once and hashes all local blocks (L0) and 16-block groups (L1).
//! 2. Prefetches remote L1 group hashes in `MAX_HASH_RANGE` (4,096-group) chunks; matching
//!    groups are skipped without querying L0 or transferring data.
//! 3. Fetches remote L0 block hashes only for differing non-zero groups, batching adjacent
//!    changed non-zero blocks into `Extent` (`<= 512 KiB`) and adjacent freed/zero blocks into
//!    `Discard`, emitting `Checkpoint` every `checkpoint_bytes` (default 256 MiB).

use std::time::{Duration, Instant};

use crate::hash::{
    DEFAULT_BLOCK_SIZE, GROUP_BLOCKS, HASH_ZERO, L1HashCache, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, MAX_HASH_RANGE,
    block_count, canonical_hash, group_count, group_hash, valid_block_size, validate_block_geometry,
};
use crate::{Error, Result};

pub const DEFAULT_WINDOW_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_CHECKPOINT_BYTES: u64 = 256 * 1024 * 1024;
// Emit a 1-entry L1 `HashRange` keepalive well before `strata-netd`'s `DEFAULT_IDLE_TIMEOUT`
// (15 min) when scanning large zero regions produces no wire round-trips.
const RESYNC_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5 * 60);
// Weight discarded bytes at 1/16 against `checkpoint_bytes` (256 MiB -> 4 GiB of pure discards,
// matching `BlockStore::MAX_DIRTY_L0 = 65_536` @ 64 KiB) so large TRIM/sparse runs avoid a
// synchronous ZFS checkpoint every 256 MiB while bounding server dirty-L0 memory.
const DISCARD_CHECKPOINT_DIVISOR: u64 = 16;

#[derive(Debug, Clone, Copy)]
pub struct ResyncConfig {
    pub logical_size: u64,
    pub block_size: u32,
    pub window_bytes: usize,
    pub checkpoint_bytes: u64,
    pub server_has_data: bool,
}

impl ResyncConfig {
    pub fn new(logical_size: u64) -> Self {
        Self {
            logical_size,
            block_size: DEFAULT_BLOCK_SIZE,
            window_bytes: DEFAULT_WINDOW_BYTES,
            checkpoint_bytes: DEFAULT_CHECKPOINT_BYTES,
            server_has_data: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResyncStats {
    pub total_blocks: u64,
    pub groups_compared: u64,
    pub groups_matched: u64,
    pub l0_queries: u64,
    pub blocks_sent: u64,
    pub blocks_discarded: u64,
    pub blocks_unchanged: u64,
    pub bytes_sent: u64,
    pub checkpoints: u64,
}

pub trait ResyncSource {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()>;

    fn is_zero_range(&mut self, _offset: u64, _len: u64) -> Result<bool> {
        Ok(false)
    }
}

pub trait BlockWriteSink {
    fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> Result<()>;
    fn discard(&mut self, offset: u64, len: u64) -> Result<()>;
    fn checkpoint(&mut self, seq: u64) -> Result<()>;
}

pub trait ResyncSink: BlockWriteSink {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>>;
}

/// Coalesces adjacent changed blocks into `Extent` (`<= MAX_EXTENT_BYTES`) and zero/freed runs
/// into `Discard` (`<= MAX_DISCARD_BYTES`), routing `HASH_ZERO` blocks to `Discard` and issuing
/// monotonic `checkpoint(seq)` calls every `checkpoint_bytes` (with discards weighted 1/16) or
/// when `keepalive_interval` elapses with uncheckpointed writes.
///
/// Supports both reusable-buffer sparse uploads (`push_block_into` / `push_block`, allocating
/// the 512 KiB extent buffer lazily on first use) and zero-copy borrowed-window slicing via
/// `window()` (`WindowBatcher`) without extra copies or per-window heap allocations.
pub struct BlockWriteBatcher<'a, S: BlockWriteSink + ?Sized> {
    sink: &'a mut S,
    bs: u64,
    checkpoint_bytes: u64,
    bytes_since_cp: u64,
    cp_seq: u64,
    last_wire_roundtrip: Instant,
    keepalive_interval: Duration,
    stats: ResyncStats,
    discard_pending: Option<(u64, u64)>,
    extent_buf: Vec<u8>,
    extent_start: u64,
    extent_len: usize,
    extent_hashes: Vec<[u8; 16]>,
}

impl<'a, S: BlockWriteSink + ?Sized> BlockWriteBatcher<'a, S> {
    pub fn new(sink: &'a mut S, block_size: u32, total_blocks: u64, checkpoint_bytes: u64) -> Result<Self> {
        if !valid_block_size(block_size) {
            return Err(Error::InvalidGeometry(format!("invalid block_size {block_size}")));
        }
        Ok(Self {
            sink,
            bs: u64::from(block_size),
            checkpoint_bytes,
            bytes_since_cp: 0,
            cp_seq: 0,
            last_wire_roundtrip: Instant::now(),
            keepalive_interval: RESYNC_KEEPALIVE_INTERVAL,
            stats: ResyncStats { total_blocks, ..Default::default() },
            discard_pending: None,
            extent_buf: Vec::new(),
            extent_start: 0,
            extent_len: 0,
            extent_hashes: Vec::new(),
        })
    }

    pub fn with_keepalive_interval(mut self, interval: Duration) -> Self {
        self.keepalive_interval = interval;
        self
    }

    pub fn note_wire_roundtrip(&mut self) {
        self.last_wire_roundtrip = Instant::now();
    }

    pub fn sink_mut(&mut self) -> &mut S {
        self.sink
    }

    pub fn stats(&self) -> &ResyncStats {
        &self.stats
    }

    pub fn stats_mut(&mut self) -> &mut ResyncStats {
        &mut self.stats
    }

    fn keepalive_elapsed(&self) -> bool {
        self.checkpoint_bytes > 0 && self.last_wire_roundtrip.elapsed() >= self.keepalive_interval
    }

    fn maybe_checkpoint(&mut self) -> Result<()> {
        if self.checkpoint_bytes == 0 {
            return Ok(());
        }
        let bytes_due = self.bytes_since_cp >= self.checkpoint_bytes;
        let keepalive_due = self.bytes_since_cp > 0 && self.keepalive_elapsed();
        if bytes_due || keepalive_due {
            self.cp_seq += 1;
            self.sink.checkpoint(self.cp_seq)?;
            self.stats.checkpoints += 1;
            self.bytes_since_cp = 0;
            self.last_wire_roundtrip = Instant::now();
        }
        Ok(())
    }

    pub fn maybe_keepalive(&mut self) -> Result<bool> {
        if !self.keepalive_elapsed() {
            return Ok(false);
        }
        let prev = self.stats.checkpoints;
        self.flush()?;
        if self.stats.checkpoints == prev && self.bytes_since_cp > 0 {
            self.maybe_checkpoint()?;
        }
        Ok(self.stats.checkpoints > prev)
    }

    fn record_extent_written(&mut self, blocks: u64, bytes: u64) -> Result<()> {
        self.stats.blocks_sent += blocks;
        self.stats.bytes_sent += bytes;
        self.bytes_since_cp = self.bytes_since_cp.saturating_add(bytes);
        self.maybe_checkpoint()
    }

    fn ensure_extent_buf(&mut self) {
        if self.extent_buf.is_empty() {
            self.extent_buf.resize(MAX_EXTENT_BYTES, 0);
            let max_blocks = (MAX_EXTENT_BYTES / self.bs as usize).max(1);
            self.extent_hashes.reserve(max_blocks);
        }
    }

    pub fn flush_extent(&mut self) -> Result<()> {
        if self.extent_len == 0 {
            return Ok(());
        }
        let offset = self.extent_start;
        let len = self.extent_len;
        self.extent_len = 0;
        let res = self.sink.write_extent(offset, &self.extent_buf[..len], &self.extent_hashes);
        let n_blocks = self.extent_hashes.len() as u64;
        self.extent_hashes.clear();
        res?;
        self.record_extent_written(n_blocks, len as u64)
    }

    pub fn flush_discard(&mut self) -> Result<()> {
        if let Some((offset, len)) = self.discard_pending.take() {
            self.sink.discard(offset, len)?;
            self.stats.blocks_discarded += len.div_ceil(self.bs);
            self.bytes_since_cp = self.bytes_since_cp.saturating_add((len / DISCARD_CHECKPOINT_DIVISOR).max(1));
            self.maybe_checkpoint()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.flush_extent()?;
        self.flush_discard()
    }

    pub fn push_discard(&mut self, mut offset: u64, mut len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        self.flush_extent()?;
        while len > 0 {
            match &mut self.discard_pending {
                Some((start, cur_len))
                    if start.checked_add(*cur_len) == Some(offset) && *cur_len < MAX_DISCARD_BYTES =>
                {
                    let take = len.min(MAX_DISCARD_BYTES - *cur_len);
                    *cur_len += take;
                    offset = offset
                        .checked_add(take)
                        .ok_or_else(|| Error::InvalidGeometry("discard offset overflow".into()))?;
                    len -= take;
                }
                _ => {
                    self.flush_discard()?;
                    let take = len.min(MAX_DISCARD_BYTES);
                    self.discard_pending = Some((offset, take));
                    offset = offset
                        .checked_add(take)
                        .ok_or_else(|| Error::InvalidGeometry("discard offset overflow".into()))?;
                    len -= take;
                }
            }
        }
        if self.discard_pending.is_some() && self.keepalive_elapsed() {
            self.flush_discard()?;
        }
        Ok(())
    }

    /// Fills a single block directly inside the reusable 512 KiB extent buffer, hashes it with
    /// XXH3-128, and routes `HASH_ZERO` blocks to `Discard` without disturbing preceding buffered
    /// non-zero blocks.
    pub fn push_block_into(
        &mut self,
        offset: u64,
        len: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<()>,
    ) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        if len > self.bs as usize || len > MAX_EXTENT_BYTES {
            return Err(Error::InvalidGeometry(format!(
                "block length {len} exceeds block_size {} or MAX_EXTENT_BYTES",
                self.bs
            )));
        }
        self.ensure_extent_buf();
        let can_extend = self.extent_len > 0
            && self.extent_len.is_multiple_of(self.bs as usize)
            && self.extent_start.checked_add(self.extent_len as u64) == Some(offset)
            && self.extent_len + len <= MAX_EXTENT_BYTES;
        if !can_extend && self.extent_len > 0 {
            self.flush_extent()?;
        }
        let slot = &mut self.extent_buf[self.extent_len..self.extent_len + len];
        fill(slot)?;
        let hash = canonical_hash(slot);
        if hash == HASH_ZERO {
            self.push_discard(offset, len as u64)
        } else {
            self.flush_discard()?;
            if self.extent_len == 0 {
                self.extent_start = offset;
            }
            self.extent_len += len;
            self.extent_hashes.push(hash);
            if self.keepalive_elapsed() {
                self.flush_extent()?;
            }
            Ok(())
        }
    }

    pub fn push_block(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let hash = canonical_hash(data);
        self.push_block_with_hash(offset, data, hash)
    }

    pub fn push_block_with_hash(&mut self, offset: u64, data: &[u8], hash: [u8; 16]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > self.bs as usize || data.len() > MAX_EXTENT_BYTES {
            return Err(Error::InvalidGeometry(format!(
                "block length {} exceeds block_size {} or MAX_EXTENT_BYTES",
                data.len(),
                self.bs
            )));
        }
        if hash == HASH_ZERO {
            return self.push_discard(offset, data.len() as u64);
        }
        self.flush_discard()?;
        self.ensure_extent_buf();
        let can_extend = self.extent_len > 0
            && self.extent_len.is_multiple_of(self.bs as usize)
            && self.extent_start.checked_add(self.extent_len as u64) == Some(offset)
            && self.extent_len + data.len() <= MAX_EXTENT_BYTES;
        if !can_extend && self.extent_len > 0 {
            self.flush_extent()?;
        }
        if self.extent_len == 0 {
            self.extent_start = offset;
        }
        self.extent_buf[self.extent_len..self.extent_len + data.len()].copy_from_slice(data);
        self.extent_len += data.len();
        self.extent_hashes.push(hash);
        if self.keepalive_elapsed() {
            self.flush_extent()?;
        }
        Ok(())
    }

    /// Opens a zero-copy window view borrowing `window` so contiguous changed blocks emit slices
    /// straight out of `window` while sharing discard coalescing, checkpoints, and stats.
    pub fn window<'w>(&'w mut self, window: &'w [u8]) -> Result<WindowBatcher<'w, 'a, S>> {
        self.flush_extent()?;
        Ok(WindowBatcher { batcher: self, window, extent_start: 0, win_start: 0, win_end: 0 })
    }

    pub fn finish(mut self) -> Result<ResyncStats> {
        self.flush()?;
        self.stats.blocks_unchanged =
            self.stats.total_blocks.saturating_sub(self.stats.blocks_sent + self.stats.blocks_discarded);
        Ok(self.stats)
    }
}

pub struct WindowBatcher<'w, 'a, S: BlockWriteSink + ?Sized> {
    batcher: &'w mut BlockWriteBatcher<'a, S>,
    window: &'w [u8],
    extent_start: u64,
    win_start: usize,
    win_end: usize,
}

impl<S: BlockWriteSink + ?Sized> Drop for WindowBatcher<'_, '_, S> {
    fn drop(&mut self) {
        // Clear any un-flushed window hashes on early error so `batcher` keeps its
        // `extent_len == 0 <=> extent_hashes.is_empty()` invariant.
        self.batcher.extent_hashes.clear();
    }
}

impl<S: BlockWriteSink + ?Sized> WindowBatcher<'_, '_, S> {
    pub fn sink_mut(&mut self) -> &mut S {
        self.batcher.sink_mut()
    }

    pub fn stats_mut(&mut self) -> &mut ResyncStats {
        self.batcher.stats_mut()
    }

    pub fn note_wire_roundtrip(&mut self) {
        self.batcher.note_wire_roundtrip();
    }

    pub fn flush_extent(&mut self) -> Result<()> {
        if self.batcher.extent_hashes.is_empty() {
            return Ok(());
        }
        let slice = &self.window[self.win_start..self.win_end];
        let offset = self.extent_start;
        let res = self.batcher.sink.write_extent(offset, slice, &self.batcher.extent_hashes);
        let n_blocks = self.batcher.extent_hashes.len() as u64;
        self.batcher.extent_hashes.clear();
        res?;
        self.batcher.record_extent_written(n_blocks, slice.len() as u64)
    }

    pub fn flush(&mut self) -> Result<()> {
        self.flush_extent()?;
        self.batcher.flush_discard()
    }

    pub fn push_discard(&mut self, offset: u64, len: u64) -> Result<()> {
        self.flush_extent()?;
        self.batcher.push_discard(offset, len)
    }

    pub fn push_block(&mut self, offset: u64, win_pos: usize, len: usize, hash: [u8; 16]) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let Some(end_pos) = win_pos.checked_add(len) else {
            return Err(Error::InvalidGeometry("window slice overflow".into()));
        };
        if end_pos > self.window.len() || len > self.batcher.bs as usize || len > MAX_EXTENT_BYTES {
            return Err(Error::InvalidGeometry(format!(
                "window slice {win_pos}..{end_pos} out of bounds for window len {}",
                self.window.len()
            )));
        }
        if hash == HASH_ZERO {
            return self.push_discard(offset, len as u64);
        }
        let cur_len = self.win_end - self.win_start;
        let can_extend = !self.batcher.extent_hashes.is_empty()
            && cur_len.is_multiple_of(self.batcher.bs as usize)
            && self.win_end == win_pos
            && self.extent_start.checked_add(cur_len as u64) == Some(offset)
            && cur_len + len <= MAX_EXTENT_BYTES;
        if can_extend {
            self.win_end = end_pos;
            self.batcher.extent_hashes.push(hash);
        } else {
            self.flush_extent()?;
            self.batcher.flush_discard()?;
            self.extent_start = offset;
            self.win_start = win_pos;
            self.win_end = end_pos;
            self.batcher.extent_hashes.push(hash);
        }
        Ok(())
    }

    /// Flushes any pending window-borrowed extent before releasing `window` while keeping any
    /// pending `Discard` open so contiguous zero regions coalesce across window boundaries.
    pub fn finish(mut self) -> Result<()> {
        self.flush_extent()
    }
}

pub fn resync(src: &mut impl ResyncSource, sink: &mut impl ResyncSink, cfg: &ResyncConfig) -> Result<ResyncStats> {
    resync_with_keepalive(src, sink, cfg, RESYNC_KEEPALIVE_INTERVAL)
}

fn resync_with_keepalive(
    src: &mut impl ResyncSource,
    sink: &mut impl ResyncSink,
    cfg: &ResyncConfig,
    keepalive_interval: Duration,
) -> Result<ResyncStats> {
    validate_block_geometry(cfg.logical_size, cfg.block_size)?;
    if cfg.logical_size == 0 {
        return Ok(ResyncStats::default());
    }

    let bs = cfg.block_size as u64;
    let bs_usize = cfg.block_size as usize;
    let gb = u64::from(GROUP_BLOCKS);
    let gb_usize = GROUP_BLOCKS as usize;
    let group_bytes = bs_usize.saturating_mul(gb_usize);
    let win_groups = (cfg.window_bytes / group_bytes).clamp(1, MAX_HASH_RANGE as usize) as u64;
    let win_bytes_max =
        usize::try_from(win_groups.saturating_mul(group_bytes as u64).min(cfg.logical_size)).unwrap_or(usize::MAX);

    let n_blocks = block_count(cfg.logical_size, cfg.block_size);
    let n_groups = group_count(n_blocks, GROUP_BLOCKS);

    let mut window = vec![0u8; win_bytes_max];
    let mut local_l0: Vec<[u8; 16]> = Vec::new();
    let mut local_l1: Vec<[u8; 16]> = Vec::new();
    let mut remote_l1_cache = L1HashCache::new(n_groups);
    let mut batcher = BlockWriteBatcher::new(sink, cfg.block_size, n_blocks, cfg.checkpoint_bytes)?;
    let mut last_wire_activity = Instant::now();

    let mut win_start_g = 0u64;
    while win_start_g < n_groups {
        let win_end_g = (win_start_g + win_groups).min(n_groups);
        let win_start_b = win_start_g * gb;
        let win_end_b = (win_end_g * gb).min(n_blocks);
        let win_start_off = win_start_b * bs;
        let win_end_off = (win_end_b * bs).min(cfg.logical_size);
        let win_len = (win_end_off - win_start_off) as usize;
        let win_b_count = (win_end_b - win_start_b) as usize;
        let g_count = (win_end_g - win_start_g) as usize;

        if src.is_zero_range(win_start_off, win_len as u64)? {
            local_l0.clear();
            local_l0.resize(win_b_count, HASH_ZERO);
            local_l1.clear();
            local_l1.resize(g_count, HASH_ZERO);
        } else {
            src.read_at(win_start_off, &mut window[..win_len])?;

            local_l0.clear();
            local_l0.reserve(win_b_count);
            for b in win_start_b..win_end_b {
                let rel_start = ((b - win_start_b) as usize) * bs_usize;
                let rel_end = (rel_start + bs_usize).min(win_len);
                local_l0.push(canonical_hash(&window[rel_start..rel_end]));
            }

            local_l1.clear();
            local_l1.reserve(g_count);
            for gi in 0..g_count {
                let b_start = gi * gb_usize;
                let b_end = (b_start + gb_usize).min(local_l0.len());
                local_l1.push(group_hash(&local_l0[b_start..b_end]));
            }
        }

        let mut window_wire_activity = false;
        let remote_l1: Option<&[[u8; 16]]> = if cfg.server_has_data {
            Some(remote_l1_cache.get_range(win_start_g, g_count, |start, count| {
                let hashes = batcher.sink_mut().hash_range(1, start, count)?;
                batcher.note_wire_roundtrip();
                last_wire_activity = Instant::now();
                window_wire_activity = true;
                Ok(hashes)
            })?)
        } else {
            None
        };

        let prev_checkpoints = batcher.stats().checkpoints;
        let mut win = batcher.window(&window[..win_len])?;
        let mut gi = 0usize;
        while gi < g_count {
            let l_l1 = local_l1[gi];
            let r_l1 = remote_l1.map_or(HASH_ZERO, |v| v[gi]);
            let b_rel_start = gi * gb_usize;
            let b_rel_end = (b_rel_start + gb_usize).min(local_l0.len());

            if l_l1 == r_l1 {
                win.stats_mut().groups_compared += 1;
                win.flush()?;
                win.stats_mut().groups_matched += 1;
                gi += 1;
                continue;
            }

            // When remote L1 is HASH_ZERO, every remote block in this group is HASH_ZERO; when
            // local L1 is HASH_ZERO, every local block is zero so the group can be discarded
            // without an L0 round trip. Otherwise batch contiguous differing groups up to
            // MAX_HASH_RANGE blocks into a single L0 HashRange query.
            let (run_b_start, run_b_end, remote_l0): (usize, usize, Option<Vec<[u8; 16]>>) =
                if r_l1 != HASH_ZERO && l_l1 != HASH_ZERO {
                    let run_g_start = gi;
                    let mut run_g_end = gi + 1;
                    while run_g_end < g_count {
                        let next_b_end = ((run_g_end + 1) * gb_usize).min(local_l0.len());
                        if next_b_end - b_rel_start > MAX_HASH_RANGE as usize {
                            break;
                        }
                        let nl = local_l1[run_g_end];
                        let nr = remote_l1.map_or(HASH_ZERO, |v| v[run_g_end]);
                        if nl == nr || nr == HASH_ZERO || nl == HASH_ZERO {
                            break;
                        }
                        run_g_end += 1;
                    }
                    let run_b_end = (run_g_end * gb_usize).min(local_l0.len());
                    let run_b_count = run_b_end - b_rel_start;
                    win.stats_mut().groups_compared += (run_g_end - run_g_start) as u64;
                    win.stats_mut().l0_queries += 1;
                    let v = win.sink_mut().hash_range(0, win_start_b + b_rel_start as u64, run_b_count as u32)?;
                    win.note_wire_roundtrip();
                    last_wire_activity = Instant::now();
                    window_wire_activity = true;
                    if v.len() != run_b_count {
                        return Err(Error::Transport(format!(
                            "truncated L0 HashRangeReply: expected {run_b_count} entries, got {}",
                            v.len()
                        )));
                    }
                    gi = run_g_end;
                    (b_rel_start, run_b_end, Some(v))
                } else {
                    win.stats_mut().groups_compared += 1;
                    gi += 1;
                    (b_rel_start, b_rel_end, None)
                };

            for (bi, rel_idx) in (run_b_start..run_b_end).enumerate() {
                let block_idx = win_start_b + rel_idx as u64;
                let block_off = block_idx * bs;
                let win_pos = rel_idx * bs_usize;
                let blk_len = (win_pos + bs_usize).min(win_len) - win_pos;
                let l_h = local_l0[rel_idx];
                let r_h = match &remote_l0 {
                    Some(v) => v[bi],
                    None if r_l1 == HASH_ZERO => HASH_ZERO,
                    // Local group is all zero while remote group is non-zero; discard the group.
                    None => [1; 16],
                };

                if l_h == r_h {
                    win.flush()?;
                } else if l_h == HASH_ZERO {
                    win.push_discard(block_off, blk_len as u64)?;
                } else {
                    win.push_block(block_off, win_pos, blk_len, l_h)?;
                }
            }
        }
        win.finish()?;
        if batcher.stats().checkpoints != prev_checkpoints {
            last_wire_activity = Instant::now();
            window_wire_activity = true;
        }
        // Only round-trips (`hash_range`/`checkpoint`) flush `MsgWriter` immediately on TCP;
        // `Extent`/`Discard` can buffer below `BATCH_TARGET` (1 MiB), so emit a 1-entry L1 probe
        // (valid whenever `n_groups >= 1`) if no wire round-trip occurred within `keepalive_interval`.
        if !window_wire_activity && last_wire_activity.elapsed() >= keepalive_interval {
            let _ = batcher.sink_mut().hash_range(1, 0, 1)?;
            batcher.note_wire_roundtrip();
            last_wire_activity = Instant::now();
        }
        win_start_g = win_end_g;
    }

    batcher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{MAX_BLOCK_SIZE_BYTES, MIN_BLOCK_SIZE};
    use crate::store::BlockStore;

    struct SliceSource<'a> {
        data: &'a [u8],
        reads: usize,
    }

    impl ResyncSource for SliceSource<'_> {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
            self.reads += 1;
            let off = offset as usize;
            buf.copy_from_slice(&self.data[off..off + buf.len()]);
            Ok(())
        }
    }

    struct StoreSink<'a> {
        store: &'a mut BlockStore,
        l1_calls: usize,
        l0_calls: usize,
        extents: usize,
        discards: usize,
        checkpoints: Vec<u64>,
    }

    impl BlockWriteSink for StoreSink<'_> {
        fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> Result<()> {
            self.extents += 1;
            self.store.write_extent(offset, data, hashes)
        }

        fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
            self.discards += 1;
            self.store.discard(offset, len)
        }

        fn checkpoint(&mut self, seq: u64) -> Result<()> {
            self.checkpoints.push(seq);
            self.store.checkpoint()
        }
    }

    impl ResyncSink for StoreSink<'_> {
        fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>> {
            if level == 1 {
                self.l1_calls += 1;
            } else {
                self.l0_calls += 1;
            }
            self.store.read_hash_range(level, start_index, count)
        }
    }

    #[test]
    fn resync_skips_unchanged_groups_and_syncs_changes_and_zeros() {
        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 3 groups + partial tail block (48 full blocks + 700 bytes).
        let size = bs_u * 48 + 700;
        let mut image = vec![0u8; size];
        for b in 0..48 {
            if b % 4 == 0 {
                image[b * bs_u..(b + 1) * bs_u].fill((b as u8) + 1);
            }
        }
        image[48 * bs_u..].fill(0xEE);

        let mut store = BlockStore::open_path(dir.path(), false, Some((size as u64, bs))).unwrap();
        let cfg = ResyncConfig {
            logical_size: size as u64,
            block_size: bs,
            window_bytes: bs_u * 32,
            checkpoint_bytes: (bs_u * 6) as u64,
            server_has_data: true,
        };

        // Initial resync populates all non-zero blocks and triggers checkpoints.
        let mut src = SliceSource { data: &image, reads: 0 };
        let mut sink =
            StoreSink { store: &mut store, l1_calls: 0, l0_calls: 0, extents: 0, discards: 0, checkpoints: vec![] };
        let st1 = resync(&mut src, &mut sink, &cfg).unwrap();
        sink.store.checkpoint().unwrap();
        assert_eq!(st1.blocks_sent, 13); // 12 full blocks + tail block
        assert_eq!(st1.l0_queries, 0, "empty remote groups need zero L0 queries");
        assert!(!sink.checkpoints.is_empty());

        // Mutate only group 1: modify blocks 17 & 18, zero out block 16 (which was non-zero).
        // Groups 0, 2, and 3 remain untouched.
        image[16 * bs_u..17 * bs_u].fill(0);
        image[17 * bs_u..18 * bs_u].fill(0x7A);
        image[18 * bs_u..19 * bs_u].fill(0x7B);

        let mut src2 = SliceSource { data: &image, reads: 0 };
        let mut sink2 =
            StoreSink { store: &mut store, l1_calls: 0, l0_calls: 0, extents: 0, discards: 0, checkpoints: vec![] };
        let st2 = resync(&mut src2, &mut sink2, &cfg).unwrap();
        sink2.store.checkpoint().unwrap();

        assert_eq!(st2.groups_matched, 3);
        assert_eq!(sink2.l1_calls, 1, "4 groups across 2 windows must batch into 1 L1 RTT");
        assert_eq!(sink2.l0_calls, 1, "only the 1 differing group queries L0");
        assert_eq!(st2.blocks_sent, 2);
        assert_eq!(st2.blocks_discarded, 1);
        assert_eq!(sink2.extents, 1, "adjacent changed blocks batch into one Extent");
        assert_eq!(sink2.discards, 1);

        // Oversized logical_size must be rejected before allocating buffers.
        let bad_cfg = ResyncConfig::new(MAX_BLOCK_SIZE_BYTES + 1);
        assert!(matches!(resync(&mut src2, &mut sink2, &bad_cfg), Err(Error::InvalidGeometry(_))));

        // Verify store matches mutated image block for block.
        let mut out = Vec::new();
        for b in 0..49u64 {
            let start = (b as usize) * bs_u;
            let end = (start + bs_u).min(size);
            let h = store.read_block(b, &mut out).unwrap();
            assert_eq!(h, canonical_hash(&image[start..end]));
            if h == HASH_ZERO {
                assert!(out.is_empty());
            } else {
                assert_eq!(out, &image[start..end]);
            }
        }
    }

    #[test]
    fn rejects_truncated_hash_range_reply() {
        struct ShortHashSink {
            truncate_level: u8,
        }

        impl BlockWriteSink for ShortHashSink {
            fn write_extent(&mut self, _offset: u64, _data: &[u8], _hashes: &[[u8; 16]]) -> Result<()> {
                Ok(())
            }
            fn discard(&mut self, _offset: u64, _len: u64) -> Result<()> {
                Ok(())
            }
            fn checkpoint(&mut self, _seq: u64) -> Result<()> {
                Ok(())
            }
        }

        impl ResyncSink for ShortHashSink {
            fn hash_range(&mut self, level: u8, _start_index: u64, count: u32) -> Result<Vec<[u8; 16]>> {
                let n = if level == self.truncate_level { (count as usize).saturating_sub(1) } else { count as usize };
                Ok(vec![[0xAA; 16]; n])
            }
        }

        let bs = MIN_BLOCK_SIZE;
        let image = vec![0x55u8; bs as usize * 32];
        let cfg = ResyncConfig {
            logical_size: image.len() as u64,
            block_size: bs,
            window_bytes: image.len(),
            checkpoint_bytes: 0,
            server_has_data: true,
        };

        for level in [1u8, 0u8] {
            let mut src = SliceSource { data: &image, reads: 0 };
            let mut sink = ShortHashSink { truncate_level: level };
            let err = resync(&mut src, &mut sink, &cfg).expect_err("truncated HashRangeReply must fail");
            assert!(matches!(err, Error::Transport(_)), "level {level}: expected Transport error, got {err:?}");
        }
    }

    #[test]
    fn zero_range_skips_reads_and_batches_l0_queries() {
        use crate::hash::is_all_zero;

        struct SparseSliceSource<'a> {
            data: &'a [u8],
            reads: usize,
        }

        impl ResyncSource for SparseSliceSource<'_> {
            fn is_zero_range(&mut self, offset: u64, len: u64) -> Result<bool> {
                let s = offset as usize;
                Ok(is_all_zero(&self.data[s..s + len as usize]))
            }

            fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
                self.reads += 1;
                let off = offset as usize;
                buf.copy_from_slice(&self.data[off..off + buf.len()]);
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 4 groups (64 blocks); window = 4 groups for L0 batching, then 2 groups for zero-window test.
        let size = bs_u * 64;
        let mut image = vec![0u8; size];
        for g in 0..4 {
            image[g * 16 * bs_u..(g * 16 + 1) * bs_u].fill((g as u8) + 1);
        }

        let mut store = BlockStore::open_path(dir.path(), false, Some((size as u64, bs))).unwrap();
        let cfg_all = ResyncConfig {
            logical_size: size as u64,
            block_size: bs,
            window_bytes: size,
            checkpoint_bytes: 0,
            server_has_data: true,
        };
        let mut src = SparseSliceSource { data: &image, reads: 0 };
        let mut sink =
            StoreSink { store: &mut store, l1_calls: 0, l0_calls: 0, extents: 0, discards: 0, checkpoints: vec![] };
        resync(&mut src, &mut sink, &cfg_all).unwrap();
        sink.store.checkpoint().unwrap();

        // Mutate 3 contiguous groups (0, 1, 2) -> all 3 must batch into ONE L0 hash_range query.
        for g in 0..3 {
            image[(g * 16 + 2) * bs_u..(g * 16 + 3) * bs_u].fill(0xA0 + g as u8);
        }
        let mut src2 = SparseSliceSource { data: &image, reads: 0 };
        let mut sink2 =
            StoreSink { store: &mut store, l1_calls: 0, l0_calls: 0, extents: 0, discards: 0, checkpoints: vec![] };
        let st2 = resync(&mut src2, &mut sink2, &cfg_all).unwrap();
        sink2.store.checkpoint().unwrap();
        assert_eq!(st2.groups_matched, 1);
        assert_eq!(sink2.l0_calls, 1, "3 contiguous differing groups must batch into 1 L0 call");
        assert_eq!(st2.blocks_sent, 3);

        // Zero groups 2 and 3 (second 2-group window): is_zero_range must skip read_at AND emit Discard.
        image[32 * bs_u..].fill(0);
        let cfg_half = ResyncConfig { window_bytes: bs_u * 32, ..cfg_all };
        let mut src3 = SparseSliceSource { data: &image, reads: 0 };
        let mut sink3 =
            StoreSink { store: &mut store, l1_calls: 0, l0_calls: 0, extents: 0, discards: 0, checkpoints: vec![] };
        let st3 = resync(&mut src3, &mut sink3, &cfg_half).unwrap();
        sink3.store.checkpoint().unwrap();
        assert_eq!(src3.reads, 1, "all-zero second window must skip read_at");
        assert_eq!(sink3.l1_calls, 1, "4 groups across 2 windows must batch into 1 L1 RTT");
        assert_eq!(st3.blocks_discarded, 32, "remote non-zero groups must still be discarded");
        assert_eq!(store.read_hash_range(1, 2, 2).unwrap(), vec![HASH_ZERO, HASH_ZERO]);
    }

    #[test]
    fn block_write_batcher_coalesces_extents_discards_and_checkpoints() {
        #[derive(Default)]
        struct RecSink {
            extents: Vec<(u64, Vec<u8>, Vec<[u8; 16]>)>,
            discards: Vec<(u64, u64)>,
            checkpoints: Vec<u64>,
        }

        impl BlockWriteSink for RecSink {
            fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> Result<()> {
                self.extents.push((offset, data.to_vec(), hashes.to_vec()));
                Ok(())
            }
            fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
                self.discards.push((offset, len));
                Ok(())
            }
            fn checkpoint(&mut self, seq: u64) -> Result<()> {
                self.checkpoints.push(seq);
                Ok(())
            }
        }

        let bs = DEFAULT_BLOCK_SIZE;
        let bs_u = bs as usize;
        let bs_u64 = u64::from(bs);
        let mut sink = RecSink::default();
        // Checkpoint every 512 KiB (= MAX_EXTENT_BYTES = 8 blocks of 64 KiB).
        let mut batcher = BlockWriteBatcher::new(&mut sink, bs, 2000, MAX_EXTENT_BYTES as u64).unwrap();

        // Push 10 contiguous non-zero blocks via push_block_into -> splits at MAX_EXTENT_BYTES (8 + 2),
        // then block 10 filled with all zeros must flush the 2-block extent intact and route to Discard.
        for b in 0..10u64 {
            batcher
                .push_block_into(b * bs_u64, bs_u, |slot| {
                    slot.fill((b as u8) + 1);
                    Ok(())
                })
                .unwrap();
        }
        batcher
            .push_block_into(10 * bs_u64, bs_u, |slot| {
                slot.fill(0);
                Ok(())
            })
            .unwrap();
        // Adjacent discard > MAX_DISCARD_BYTES splits cleanly at 64 MiB boundary.
        batcher.push_discard(11 * bs_u64, MAX_DISCARD_BYTES + bs_u64).unwrap();
        let st = batcher.finish().unwrap();

        assert_eq!(sink.extents.len(), 2);
        assert_eq!(sink.extents[0].0, 0);
        assert_eq!(sink.extents[0].1.len(), MAX_EXTENT_BYTES);
        assert_eq!(sink.extents[0].2.len(), 8);
        assert_eq!(sink.extents[1].0, 8 * bs_u64);
        assert_eq!(sink.extents[1].1.len(), 2 * bs_u);
        assert!(sink.extents[1].1[..bs_u].iter().all(|&x| x == 9));
        assert!(sink.extents[1].1[bs_u..].iter().all(|&x| x == 10));
        assert_eq!(
            sink.discards,
            vec![(10 * bs_u64, MAX_DISCARD_BYTES), (10 * bs_u64 + MAX_DISCARD_BYTES, 2 * bs_u64)]
        );
        assert_eq!(sink.checkpoints, vec![1, 2]);
        assert_eq!(st.blocks_sent, 10);
        assert_eq!(st.blocks_discarded, (MAX_DISCARD_BYTES / bs_u64) + 2);
        assert_eq!(st.blocks_unchanged, 2000 - st.blocks_sent - st.blocks_discarded);

        // Verify 1/16 discard weighting: at checkpoint_bytes = MAX_DISCARD_BYTES / 16 (4 MiB),
        // 32 MiB of pure discards must emit 0 checkpoints, while 64 MiB emits exactly 1.
        let discard_cp_bytes = MAX_DISCARD_BYTES / DISCARD_CHECKPOINT_DIVISOR;
        let mut wsink = RecSink::default();
        let mut wb = BlockWriteBatcher::new(&mut wsink, bs, 4096, discard_cp_bytes).unwrap();
        wb.push_discard(0, MAX_DISCARD_BYTES / 2).unwrap();
        wb.flush_discard().unwrap();
        assert!(wb.sink_mut().checkpoints.is_empty(), "32 MiB discard (weight 2 MiB) must not hit 4 MiB checkpoint");
        wb.push_discard(MAX_DISCARD_BYTES / 2, MAX_DISCARD_BYTES / 2).unwrap();
        wb.flush_discard().unwrap();
        assert_eq!(wb.sink_mut().checkpoints, vec![1], "64 MiB discard (weight 4 MiB) must hit exactly 1 checkpoint");
        // Sub-divisor tail discard still makes nonzero progress (.max(1)).
        wb.push_discard(MAX_DISCARD_BYTES, 8).unwrap();
        wb.flush_discard().unwrap();
        assert_eq!(wb.bytes_since_cp, 1);
        wb.finish().unwrap();
        assert_eq!(wsink.checkpoints, vec![1]);

        // Verify elapsed-time keepalive checkpoints: sub-threshold writes trigger a checkpoint
        // once `keepalive_interval` elapses, `note_wire_roundtrip` suppresses it, and
        // `checkpoint_bytes == 0` disables it.
        let mut ksink = RecSink::default();
        let mut kb = BlockWriteBatcher::new(&mut ksink, bs, 100, DEFAULT_CHECKPOINT_BYTES)
            .unwrap()
            .with_keepalive_interval(Duration::from_secs(1));
        kb.last_wire_roundtrip -= Duration::from_secs(2);
        // Idle `maybe_keepalive` with no written/pending data emits no empty checkpoint.
        assert!(!kb.maybe_keepalive().unwrap());
        assert!(kb.sink_mut().checkpoints.is_empty());

        // `note_wire_roundtrip` resets the clock and suppresses keepalive checkpointing.
        kb.note_wire_roundtrip();
        kb.push_discard(0, bs_u64).unwrap();
        assert!(!kb.maybe_keepalive().unwrap());
        assert!(kb.sink_mut().checkpoints.is_empty());

        // After interval elapses, `push_discard` flushes and checkpoints even below `checkpoint_bytes`.
        kb.last_wire_roundtrip -= Duration::from_secs(2);
        kb.push_discard(bs_u64, bs_u64).unwrap();
        assert_eq!(kb.sink_mut().checkpoints, vec![1]);

        // After interval elapses, `push_block_into` flushes and checkpoints sub-threshold extents too.
        kb.last_wire_roundtrip -= Duration::from_secs(2);
        kb.push_block_into(2 * bs_u64, bs_u, |slot| {
            slot.fill(0x42);
            Ok(())
        })
        .unwrap();
        assert_eq!(kb.sink_mut().checkpoints, vec![1, 2]);

        // `maybe_keepalive` flushes buffered data when elapsed before the next push arrives.
        kb.push_block_into(3 * bs_u64, bs_u, |slot| {
            slot.fill(0x43);
            Ok(())
        })
        .unwrap();
        assert_eq!(kb.sink_mut().checkpoints, vec![1, 2]);
        kb.last_wire_roundtrip -= Duration::from_secs(2);
        assert!(kb.maybe_keepalive().unwrap());
        assert_eq!(kb.sink_mut().checkpoints, vec![1, 2, 3]);
        kb.finish().unwrap();
        assert_eq!(ksink.checkpoints, vec![1, 2, 3]);

        // `checkpoint_bytes == 0` disables elapsed-time checkpoints.
        let mut zsink = RecSink::default();
        let mut zb = BlockWriteBatcher::new(&mut zsink, bs, 10, 0).unwrap().with_keepalive_interval(Duration::ZERO);
        zb.push_discard(0, bs_u64).unwrap();
        zb.push_block_into(bs_u64, bs_u, |slot| {
            slot.fill(0x77);
            Ok(())
        })
        .unwrap();
        assert!(!zb.maybe_keepalive().unwrap());
        zb.finish().unwrap();
        assert!(zsink.checkpoints.is_empty());
    }

    #[test]
    fn initial_backup_zero_scan_emits_keepalive_hash_range() {
        struct KeepaliveSink<'a> {
            store: &'a mut BlockStore,
            hash_calls: Vec<(u8, u64, u32)>,
        }

        impl BlockWriteSink for KeepaliveSink<'_> {
            fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> Result<()> {
                self.store.write_extent(offset, data, hashes)
            }
            fn discard(&mut self, offset: u64, len: u64) -> Result<()> {
                self.store.discard(offset, len)
            }
            fn checkpoint(&mut self, _seq: u64) -> Result<()> {
                self.store.checkpoint()
            }
        }

        impl ResyncSink for KeepaliveSink<'_> {
            fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>> {
                self.hash_calls.push((level, start_index, count));
                self.store.read_hash_range(level, start_index, count)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let bs = MIN_BLOCK_SIZE;
        let bs_u = bs as usize;
        // 3 groups across 3 single-group windows on a fresh (`server_gen == 0`) store.
        let group_bytes = bs_u * GROUP_BLOCKS as usize;
        let size = group_bytes * 3;
        let zeros = vec![0u8; size];

        let mut store = BlockStore::open_path(dir.path(), false, Some((size as u64, bs))).unwrap();
        let cfg = ResyncConfig {
            logical_size: size as u64,
            block_size: bs,
            window_bytes: group_bytes,
            checkpoint_bytes: group_bytes as u64,
            server_has_data: false,
        };

        // Non-sparse zero data (`SliceSource::is_zero_range` returns false) with 0ms keepalive
        // emits `(1, 0, 1)` once per window without sending extents or L0 queries.
        let mut src = SliceSource { data: &zeros, reads: 0 };
        let mut sink = KeepaliveSink { store: &mut store, hash_calls: Vec::new() };
        let st = resync_with_keepalive(&mut src, &mut sink, &cfg, Duration::ZERO).unwrap();
        assert_eq!(src.reads, 3);
        assert_eq!(st.groups_matched, 3);
        assert_eq!(st.blocks_sent, 0);
        assert_eq!(st.blocks_discarded, 0);
        assert_eq!(st.l0_queries, 0);
        assert_eq!(sink.hash_calls, vec![(1, 0, 1); 3]);

        // Large interval emits zero keepalives.
        let mut src_quiet = SliceSource { data: &zeros, reads: 0 };
        let mut sink_quiet = KeepaliveSink { store: &mut store, hash_calls: Vec::new() };
        resync_with_keepalive(&mut src_quiet, &mut sink_quiet, &cfg, Duration::from_secs(3600)).unwrap();
        assert!(sink_quiet.hash_calls.is_empty());

        // Windows that already hit a checkpoint suppress redundant keepalives even at 0ms.
        let non_zero = vec![0x5Au8; size];
        let mut src_nz = SliceSource { data: &non_zero, reads: 0 };
        let mut sink_nz = KeepaliveSink { store: &mut store, hash_calls: Vec::new() };
        let st_nz = resync_with_keepalive(&mut src_nz, &mut sink_nz, &cfg, Duration::ZERO).unwrap();
        assert_eq!(st_nz.checkpoints, 3);
        assert_eq!(st_nz.blocks_sent, 48);
        assert!(sink_nz.hash_calls.is_empty());
    }
}
