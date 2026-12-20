//! Sequential read-run coalescing over a `BlockMask` and `ExclusionSet`.
//!
//! Merges adjacent needed blocks up to `max_run_bytes` (default 1 MiB) and bridges clean or
//! `FullSkip` gaps up to `max_gap_bytes` (default 256 KiB) to minimize IOPS on NVMe/SATA
//! volumes without issuing trailing reads past `logical_size`.

use strata_blockio::hash::block_count;

use crate::bitmap::BlockMask;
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

pub fn coalesce_runs(
    mask: &BlockMask,
    exclusions: &ExclusionSet,
    block_size: u32,
    logical_size: u64,
    max_run_bytes: u64,
    max_gap_bytes: u64,
) -> Vec<ReadRun> {
    if logical_size == 0 || block_size == 0 {
        return Vec::new();
    }
    let bs = u64::from(block_size);
    let n_blocks = block_count(logical_size, block_size).min(mask.len());
    let max_run_blocks = (max_run_bytes / bs).max(1).min(u64::from(u32::MAX));
    let max_gap_blocks = max_gap_bytes / bs;

    let mut runs = Vec::new();
    let mut current: Option<(u64, u64)> = None;

    for blk in mask.iter_set() {
        if blk >= n_blocks {
            break;
        }
        let blk_start = blk * bs;
        let blk_len = logical_size.saturating_sub(blk_start).min(bs);
        if exclusions.is_full_skip(blk_start, blk_len) {
            continue;
        }
        match current {
            None => current = Some((blk, blk + 1)),
            Some((start, end)) => {
                let gap = blk - end;
                let merged = (blk + 1) - start;
                if gap <= max_gap_blocks && merged <= max_run_blocks {
                    current = Some((start, blk + 1));
                } else {
                    runs.push(ReadRun { start_block: start, block_count: (end - start) as u32 });
                    current = Some((blk, blk + 1));
                }
            }
        }
    }

    if let Some((start, end)) = current {
        runs.push(ReadRun { start_block: start, block_count: (end - start) as u32 });
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }
}
