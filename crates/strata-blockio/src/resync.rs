//! Client-side single-pass two-step checksum resync engine.
//!
//! Scans the source once in LBA order using a bounded forward window (default 8 MiB):
//! 1. Reads each window once and hashes all local blocks (L0) and 16-block groups (L1).
//! 2. Prefetches remote L1 group hashes in `MAX_HASH_RANGE` (4,096-group) chunks; matching
//!    groups are skipped without querying L0 or transferring data.
//! 3. Fetches remote L0 block hashes only for differing non-zero groups, batching adjacent
//!    changed non-zero blocks into `Extent` (`<= 512 KiB`) and adjacent freed/zero blocks into
//!    `Discard`, emitting `Checkpoint` every `checkpoint_bytes` (default 256 MiB).

use crate::hash::{
    DEFAULT_BLOCK_SIZE, GROUP_BLOCKS, HASH_ZERO, MAX_BLOCK_SIZE_BYTES, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES,
    MAX_HASH_RANGE, block_count, canonical_hash, group_count, group_hash, valid_block_size,
};
use crate::{Error, Result};

pub const DEFAULT_WINDOW_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_CHECKPOINT_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct ResyncConfig {
    pub logical_size: u64,
    pub block_size: u32,
    pub group_blocks: u32,
    pub window_bytes: usize,
    pub checkpoint_bytes: u64,
    pub server_has_data: bool,
}

impl ResyncConfig {
    pub fn new(logical_size: u64) -> Self {
        Self {
            logical_size,
            block_size: DEFAULT_BLOCK_SIZE,
            group_blocks: GROUP_BLOCKS,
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

pub trait ResyncSink {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>>;
    fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> Result<()>;
    fn discard(&mut self, offset: u64, len: u64) -> Result<()>;
    fn checkpoint(&mut self, seq: u64) -> Result<()>;
}

enum Pending {
    None,
    Extent { start_offset: u64, win_start: usize, win_end: usize, hashes: Vec<[u8; 16]> },
    Discard { start_offset: u64, len: u64 },
}

pub fn resync(src: &mut impl ResyncSource, sink: &mut impl ResyncSink, cfg: &ResyncConfig) -> Result<ResyncStats> {
    if !valid_block_size(cfg.block_size) {
        return Err(Error::InvalidGeometry(format!("invalid block_size {}", cfg.block_size)));
    }
    if cfg.group_blocks == 0 {
        return Err(Error::InvalidGeometry("group_blocks must be non-zero".into()));
    }
    if cfg.logical_size > MAX_BLOCK_SIZE_BYTES {
        return Err(Error::InvalidGeometry(format!(
            "logical_size {} exceeds maximum {MAX_BLOCK_SIZE_BYTES}",
            cfg.logical_size
        )));
    }
    let mut stats = ResyncStats::default();
    if cfg.logical_size == 0 {
        return Ok(stats);
    }

    let bs = cfg.block_size as u64;
    let bs_usize = cfg.block_size as usize;
    let gb = cfg.group_blocks as u64;
    let gb_usize = cfg.group_blocks as usize;
    let group_bytes = bs_usize.saturating_mul(gb_usize);
    let win_groups = (cfg.window_bytes / group_bytes).clamp(1, MAX_HASH_RANGE as usize) as u64;
    let win_bytes_max =
        usize::try_from(win_groups.saturating_mul(group_bytes as u64).min(cfg.logical_size)).unwrap_or(usize::MAX);

    let n_blocks = block_count(cfg.logical_size, cfg.block_size);
    let n_groups = group_count(n_blocks, cfg.group_blocks);
    stats.total_blocks = n_blocks;

    let mut window = vec![0u8; win_bytes_max];
    let mut local_l0: Vec<[u8; 16]> = Vec::new();
    let mut local_l1: Vec<[u8; 16]> = Vec::new();
    let mut remote_l1_buf: Vec<[u8; 16]> = Vec::new();
    let mut remote_l1_start = 0u64;
    let mut bytes_since_cp = 0u64;
    let mut cp_seq = 0u64;

    let flush_pending = |pending: &mut Pending,
                         window: &[u8],
                         sink: &mut dyn ResyncSink,
                         bytes_since_cp: &mut u64,
                         cp_seq: &mut u64,
                         stats: &mut ResyncStats|
     -> Result<()> {
        match std::mem::replace(pending, Pending::None) {
            Pending::None => {}
            Pending::Extent { start_offset, win_start, win_end, hashes } => {
                let slice = &window[win_start..win_end];
                sink.write_extent(start_offset, slice, &hashes)?;
                stats.blocks_sent += hashes.len() as u64;
                stats.bytes_sent += slice.len() as u64;
                *bytes_since_cp += slice.len() as u64;
            }
            Pending::Discard { start_offset, len } => {
                sink.discard(start_offset, len)?;
                stats.blocks_discarded += len.div_ceil(bs);
                *bytes_since_cp += len;
            }
        }
        if cfg.checkpoint_bytes > 0 && *bytes_since_cp >= cfg.checkpoint_bytes {
            *cp_seq += 1;
            sink.checkpoint(*cp_seq)?;
            stats.checkpoints += 1;
            *bytes_since_cp = 0;
        }
        Ok(())
    };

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

        // Prefetch remote L1 hashes in MAX_HASH_RANGE (4,096-group = 64 KiB = 4 GiB) chunks
        // instead of one RTT per 8 MiB scan window.
        let remote_l1: Option<&[[u8; 16]]> = if cfg.server_has_data {
            let cached_end = remote_l1_start + remote_l1_buf.len() as u64;
            if win_end_g > cached_end {
                let keep_from = (win_start_g.saturating_sub(remote_l1_start)) as usize;
                if keep_from < remote_l1_buf.len() {
                    remote_l1_buf.drain(..keep_from);
                } else {
                    remote_l1_buf.clear();
                }
                remote_l1_start = win_start_g;
                let fetch_start = remote_l1_start + remote_l1_buf.len() as u64;
                let fetch_count = (n_groups - fetch_start).min(u64::from(MAX_HASH_RANGE)) as u32;
                let fetched = sink.hash_range(1, fetch_start, fetch_count)?;
                if fetched.len() != fetch_count as usize {
                    return Err(Error::Transport(format!(
                        "truncated L1 HashRangeReply: expected {fetch_count} entries, got {}",
                        fetched.len()
                    )));
                }
                if remote_l1_buf.is_empty() {
                    remote_l1_buf = fetched;
                } else {
                    remote_l1_buf.extend_from_slice(&fetched);
                }
            }
            let l1_off = (win_start_g - remote_l1_start) as usize;
            Some(&remote_l1_buf[l1_off..l1_off + g_count])
        } else {
            None
        };

        let mut pending = Pending::None;
        let mut gi = 0usize;
        while gi < g_count {
            let l_l1 = local_l1[gi];
            let r_l1 = remote_l1.map_or(HASH_ZERO, |v| v[gi]);
            let b_rel_start = gi * gb_usize;
            let b_rel_end = (b_rel_start + gb_usize).min(local_l0.len());

            if l_l1 == r_l1 {
                stats.groups_compared += 1;
                flush_pending(&mut pending, &window, sink, &mut bytes_since_cp, &mut cp_seq, &mut stats)?;
                stats.groups_matched += 1;
                stats.blocks_unchanged += (b_rel_end - b_rel_start) as u64;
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
                    stats.groups_compared += (run_g_end - run_g_start) as u64;
                    stats.l0_queries += 1;
                    let v = sink.hash_range(0, win_start_b + b_rel_start as u64, run_b_count as u32)?;
                    if v.len() != run_b_count {
                        return Err(Error::Transport(format!(
                            "truncated L0 HashRangeReply: expected {run_b_count} entries, got {}",
                            v.len()
                        )));
                    }
                    gi = run_g_end;
                    (b_rel_start, run_b_end, Some(v))
                } else {
                    stats.groups_compared += 1;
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
                    flush_pending(&mut pending, &window, sink, &mut bytes_since_cp, &mut cp_seq, &mut stats)?;
                    stats.blocks_unchanged += 1;
                } else if l_h == HASH_ZERO {
                    match &mut pending {
                        Pending::Discard { start_offset, len }
                            if *start_offset + *len == block_off && *len + blk_len as u64 <= MAX_DISCARD_BYTES =>
                        {
                            *len += blk_len as u64;
                        }
                        _ => {
                            flush_pending(&mut pending, &window, sink, &mut bytes_since_cp, &mut cp_seq, &mut stats)?;
                            pending = Pending::Discard { start_offset: block_off, len: blk_len as u64 };
                        }
                    }
                } else {
                    let can_extend = matches!(
                        &pending,
                        Pending::Extent { win_start, win_end, .. }
                            if *win_end == win_pos && (*win_end - *win_start + blk_len) <= MAX_EXTENT_BYTES
                    );
                    if can_extend {
                        if let Pending::Extent { win_end, hashes, .. } = &mut pending {
                            *win_end += blk_len;
                            hashes.push(l_h);
                        }
                    } else {
                        flush_pending(&mut pending, &window, sink, &mut bytes_since_cp, &mut cp_seq, &mut stats)?;
                        pending = Pending::Extent {
                            start_offset: block_off,
                            win_start: win_pos,
                            win_end: win_pos + blk_len,
                            hashes: vec![l_h],
                        };
                    }
                }
            }
        }
        flush_pending(&mut pending, &window, sink, &mut bytes_since_cp, &mut cp_seq, &mut stats)?;
        win_start_g = win_end_g;
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::MIN_BLOCK_SIZE;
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

    impl ResyncSink for StoreSink<'_> {
        fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>> {
            if level == 1 {
                self.l1_calls += 1;
            } else {
                self.l0_calls += 1;
            }
            self.store.read_hash_range(level, start_index, count)
        }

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
            group_blocks: GROUP_BLOCKS,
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

        impl ResyncSink for ShortHashSink {
            fn hash_range(&mut self, level: u8, _start_index: u64, count: u32) -> Result<Vec<[u8; 16]>> {
                let n = if level == self.truncate_level { (count as usize).saturating_sub(1) } else { count as usize };
                Ok(vec![[0xAA; 16]; n])
            }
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

        let bs = MIN_BLOCK_SIZE;
        let image = vec![0x55u8; bs as usize * 32];
        let cfg = ResyncConfig {
            logical_size: image.len() as u64,
            block_size: bs,
            group_blocks: GROUP_BLOCKS,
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
            group_blocks: GROUP_BLOCKS,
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
}
