//! Sequential read-run coalescing over a `BlockMask` and `ExclusionSet`.
//!
//! Merges adjacent needed blocks up to `max_run_bytes` (default 1 MiB) and bridges clean or
//! `FullSkip` gaps up to `max_gap_bytes` (default 256 KiB) to minimize IOPS on NVMe/SATA
//! volumes without issuing trailing reads past `logical_size`.

use std::iter::FusedIterator;

use strata_blockio::hash::block_count;

use crate::bitmap::{BlockMask, SetBitsIter};
use crate::exclusions::ExclusionSet;

pub const DEFAULT_MAX_RUN_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_MAX_GAP_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadRun {
    pub start_block: u64,
    pub block_count: u32,
}

impl ReadRun {
    pub fn end_block(&self) -> u64 {
        self.start_block + u64::from(self.block_count)
    }

    pub fn byte_offset(&self, block_size: u32) -> u64 {
        self.start_block * u64::from(block_size)
    }

    pub fn byte_len(&self, block_size: u32, logical_size: u64) -> u64 {
        let start = self.byte_offset(block_size);
        let end = start.saturating_add(u64::from(self.block_count) * u64::from(block_size)).min(logical_size);
        end.saturating_sub(start)
    }
}

pub struct CoalesceRuns<'a> {
    bits: SetBitsIter<'a>,
    exclusions: &'a ExclusionSet,
    bs: u64,
    logical_size: u64,
    n_blocks: u64,
    max_run_blocks: u64,
    max_gap_blocks: u64,
    current: Option<(u64, u64)>,
    done: bool,
}

impl<'a> CoalesceRuns<'a> {
    pub fn new(
        mask: &'a BlockMask,
        exclusions: &'a ExclusionSet,
        block_size: u32,
        logical_size: u64,
        max_run_bytes: u64,
        max_gap_bytes: u64,
    ) -> Self {
        if logical_size == 0 || block_size == 0 {
            return Self {
                bits: mask.iter_set(),
                exclusions,
                bs: 0,
                logical_size: 0,
                n_blocks: 0,
                max_run_blocks: 1,
                max_gap_blocks: 0,
                current: None,
                done: true,
            };
        }
        let bs = u64::from(block_size);
        let n_blocks = block_count(logical_size, block_size).min(mask.len());
        let max_run_blocks = (max_run_bytes / bs).max(1).min(u64::from(u32::MAX));
        let max_gap_blocks = max_gap_bytes / bs;
        Self {
            bits: mask.iter_set(),
            exclusions,
            bs,
            logical_size,
            n_blocks,
            max_run_blocks,
            max_gap_blocks,
            current: None,
            done: n_blocks == 0,
        }
    }
}

impl Iterator for CoalesceRuns<'_> {
    type Item = ReadRun;

    fn next(&mut self) -> Option<ReadRun> {
        if self.done {
            return None;
        }
        for blk in self.bits.by_ref() {
            if blk >= self.n_blocks {
                break;
            }
            let blk_start = blk * self.bs;
            let blk_len = self.logical_size.saturating_sub(blk_start).min(self.bs);
            if self.exclusions.is_full_skip(blk_start, blk_len) {
                continue;
            }
            match self.current {
                None => self.current = Some((blk, blk + 1)),
                Some((start, end)) => {
                    let gap = blk - end;
                    let merged = (blk + 1) - start;
                    if gap <= self.max_gap_blocks && merged <= self.max_run_blocks {
                        self.current = Some((start, blk + 1));
                    } else {
                        self.current = Some((blk, blk + 1));
                        return Some(ReadRun { start_block: start, block_count: (end - start) as u32 });
                    }
                }
            }
        }
        self.done = true;
        self.current.take().map(|(start, end)| ReadRun { start_block: start, block_count: (end - start) as u32 })
    }
}

impl FusedIterator for CoalesceRuns<'_> {}

pub fn range_is_zero(
    mask: &BlockMask,
    exclusions: &ExclusionSet,
    block_size: u32,
    logical_size: u64,
    offset: u64,
    len: u64,
) -> bool {
    if len == 0 || logical_size == 0 || block_size == 0 || offset >= logical_size {
        return true;
    }
    let req_end = offset.saturating_add(len).min(logical_size);
    let bs = u64::from(block_size);
    let first_blk = offset / bs;
    let end_blk = req_end.div_ceil(bs);
    for blk in mask.iter_set_in_range(first_blk, end_blk) {
        let blk_start = blk * bs;
        let blk_end = blk_start.saturating_add(bs).min(logical_size);
        let ov_start = blk_start.max(offset);
        let ov_end = blk_end.min(req_end);
        if !exclusions.is_full_skip(ov_start, ov_end - ov_start) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coalesce_runs(
        mask: &BlockMask,
        exclusions: &ExclusionSet,
        block_size: u32,
        logical_size: u64,
        max_run_bytes: u64,
        max_gap_bytes: u64,
    ) -> Vec<ReadRun> {
        CoalesceRuns::new(mask, exclusions, block_size, logical_size, max_run_bytes, max_gap_bytes).collect()
    }

    #[test]
    fn splits_max_run_bridges_small_gaps_and_skips_full_exclusions() {
        let bs = 65_536u32;
        let logical_size = 40 * u64::from(bs) + 4_096; // 41 blocks (block 40 is a 4 KiB tail)

        // 20 contiguous blocks split at 1 MiB (16 blocks) + 4 blocks.
        let mut mask = BlockMask::empty(41);
        mask.set_range(0, 20);
        let runs = coalesce_runs(
            &mask,
            &ExclusionSet::empty(),
            bs,
            logical_size,
            DEFAULT_MAX_RUN_BYTES,
            DEFAULT_MAX_GAP_BYTES,
        );
        assert_eq!(
            runs,
            vec![ReadRun { start_block: 0, block_count: 16 }, ReadRun { start_block: 16, block_count: 4 }]
        );

        // 4-block gap (256 KiB) bridges; 5-block gap (320 KiB) splits.
        let mut sparse = BlockMask::empty(41);
        sparse.set(0);
        sparse.set(5); // gap = 4 blocks (256 KiB) -> bridge
        sparse.set(11); // gap = 5 blocks (320 KiB) -> split
        sparse.set(40); // tail block
        let runs = coalesce_runs(
            &sparse,
            &ExclusionSet::empty(),
            bs,
            logical_size,
            DEFAULT_MAX_RUN_BYTES,
            DEFAULT_MAX_GAP_BYTES,
        );
        assert_eq!(
            runs,
            vec![
                ReadRun { start_block: 0, block_count: 6 },
                ReadRun { start_block: 11, block_count: 1 },
                ReadRun { start_block: 40, block_count: 1 },
            ]
        );
        assert_eq!(runs[2].byte_len(bs, logical_size), 4_096);

        // `range_is_zero` stays exact on bridged gaps inside a coalesced run.
        let empty_excl = ExclusionSet::empty();
        assert!(!range_is_zero(&sparse, &empty_excl, bs, logical_size, 0, u64::from(bs)));
        assert!(range_is_zero(&sparse, &empty_excl, bs, logical_size, u64::from(bs), 4 * u64::from(bs)));
        assert!(!range_is_zero(&sparse, &empty_excl, bs, logical_size, u64::from(bs), 5 * u64::from(bs)));

        // FullSkip exclusions spanning >256 KiB split runs; Partial exclusions stay included.
        let all = BlockMask::all_allocated(logical_size, bs);
        let excl = ExclusionSet::from_ranges(
            [
                (2 * u64::from(bs))..(7 * u64::from(bs)), // 5 full blocks (320 KiB) -> split
                (9 * u64::from(bs))..(9 * u64::from(bs) + 4_096), // partial on block 9 -> keep
                (12 * u64::from(bs))..(41 * u64::from(bs)), // tail all excluded -> omitted
            ],
            logical_size,
        );
        let runs = coalesce_runs(&all, &excl, bs, logical_size, DEFAULT_MAX_RUN_BYTES, DEFAULT_MAX_GAP_BYTES);
        assert_eq!(runs, vec![ReadRun { start_block: 0, block_count: 2 }, ReadRun { start_block: 7, block_count: 5 }]);

        // FullSkip and partially excluded subranges report exact zero status.
        assert!(range_is_zero(&all, &excl, bs, logical_size, 2 * u64::from(bs), 5 * u64::from(bs)));
        assert!(range_is_zero(&all, &excl, bs, logical_size, 9 * u64::from(bs), 4_096));
        assert!(!range_is_zero(&all, &excl, bs, logical_size, 9 * u64::from(bs), u64::from(bs)));
        assert!(range_is_zero(&all, &excl, bs, logical_size, 12 * u64::from(bs), logical_size - 12 * u64::from(bs)));
    }

    #[test]
    fn streaming_coalesce_runs_handles_sparse_multi_tib_mask_and_tail_clamping() {
        let bs = 65_536u32;
        let bs_u64 = u64::from(bs);
        // 4 TiB + 4 KiB = 67,108,865 blocks (~8 MiB BlockMask) with sparse islands + 4 KiB tail.
        let logical_size = 4 * (1u64 << 40) + 4_096;
        let n_blocks = block_count(logical_size, bs);
        let mid = 1u64 << 25; // 2 TiB boundary
        let tail = n_blocks - 1;

        let mut mask = BlockMask::empty(n_blocks);
        mask.set(0);
        mask.set(4); // gap = 3 blocks -> bridges into 0..5
        mask.set(mid);
        mask.set(mid + 1); // full-skip excluded below
        mask.set(mid + 2); // full-skip excluded below
        mask.set(mid + 3); // gap = 2 excluded blocks -> bridges into mid..mid+4
        mask.set(mid + 20); // gap = 16 blocks -> splits
        mask.set(tail);

        let excl = ExclusionSet::from_ranges(
            [((mid + 1) * bs_u64)..((mid + 3) * bs_u64), (mid + 20) * bs_u64..((mid + 20) * bs_u64 + 8_192)],
            logical_size,
        );

        let mut it = CoalesceRuns::new(&mask, &excl, bs, logical_size, DEFAULT_MAX_RUN_BYTES, DEFAULT_MAX_GAP_BYTES);
        assert_eq!(it.next(), Some(ReadRun { start_block: 0, block_count: 5 }));
        assert_eq!(it.next(), Some(ReadRun { start_block: mid, block_count: 4 }));
        assert_eq!(it.next(), Some(ReadRun { start_block: mid + 20, block_count: 1 }));
        let tail_run = it.next().expect("tail run");
        assert_eq!(tail_run, ReadRun { start_block: tail, block_count: 1 });
        assert_eq!(tail_run.byte_len(bs, logical_size), 4_096);
        assert_eq!(it.next(), None);
        assert_eq!(it.next(), None);

        // Bridged gaps and excluded interiors report zero without needing materialized runs.
        assert!(range_is_zero(&mask, &excl, bs, logical_size, bs_u64, 3 * bs_u64));
        assert!(range_is_zero(&mask, &excl, bs, logical_size, (mid + 1) * bs_u64, 2 * bs_u64));
        assert!(!range_is_zero(&mask, &excl, bs, logical_size, (mid + 20) * bs_u64, bs_u64));
        assert!(range_is_zero(&mask, &excl, bs, logical_size, (mid + 21) * bs_u64, (tail - (mid + 21)) * bs_u64));
        assert!(!range_is_zero(&mask, &excl, bs, logical_size, tail * bs_u64, 4_096));
    }
}
