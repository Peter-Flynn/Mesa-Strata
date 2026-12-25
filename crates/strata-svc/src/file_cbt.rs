// SPDX-License-Identifier: CC0-1.0

//! Portable file-extent CBT intersection mapping NTFS/ReFS `FSCTL_GET_RETRIEVAL_POINTERS`
//! VCN/LCN runs against 64 KiB volume dirty bitmaps from `strata-drv` / `VolumeCbtHub`.

use strata_blockio::hash::block_count;

use crate::bitmap::BlockMask;
use crate::cbt_ioctl::STRATA_CBT_BLOCK_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetrievalExtent {
    pub vcn_start: u64,
    pub cluster_count: u64,
    pub lcn: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetrievalExtents {
    Mapped(Vec<RetrievalExtent>),
    Resident,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileDirtyPlan {
    pub candidate_dirty_blocks: Vec<u64>,
    pub sparse_blocks: Vec<u64>,
}

pub fn build_allocated_file_mask(
    file_size: u64,
    block_size: u32,
    cluster_size: u64,
    extents: &[RetrievalExtent],
) -> BlockMask {
    if file_size == 0 || block_size == 0 || cluster_size == 0 {
        return BlockMask::empty(0);
    }
    let n_blocks = block_count(file_size, block_size);
    let mut allocated = BlockMask::empty(n_blocks);
    let file_bs = u128::from(block_size);
    let file_size_128 = u128::from(file_size);
    let cs = u128::from(cluster_size);

    for ext in extents {
        if ext.cluster_count == 0 || ext.lcn.is_none() {
            continue;
        }
        let file_start = u128::from(ext.vcn_start).saturating_mul(cs);
        if file_start >= file_size_128 {
            continue;
        }
        let file_end = file_start.saturating_add(u128::from(ext.cluster_count).saturating_mul(cs)).min(file_size_128);
        if file_end <= file_start {
            continue;
        }
        let first_fb = (file_start / file_bs) as u64;
        let last_fb = ((file_end - 1) / file_bs) as u64;
        allocated.set_range(first_fb, last_fb.saturating_add(1));
    }
    allocated
}

pub fn intersect_extents_with_dirty_bitmap(
    file_size: u64,
    prev_file_size: u64,
    block_size: u32,
    cluster_size: u64,
    extents: &[RetrievalExtent],
    vol_dirty_bitmap: &BlockMask,
) -> FileDirtyPlan {
    if file_size == 0 || block_size == 0 || cluster_size == 0 {
        return FileDirtyPlan::default();
    }

    let n_file_blocks = block_count(file_size, block_size);
    let file_bs_u64 = u64::from(block_size);
    let file_bs = u128::from(block_size);
    let vol_bs = u128::from(STRATA_CBT_BLOCK_SIZE);
    let file_size_128 = u128::from(file_size);
    let cs = u128::from(cluster_size);
    let bitmap_len_vb = vol_dirty_bitmap.len();

    let mut has_allocated = BlockMask::empty(n_file_blocks);
    let mut has_sparse = BlockMask::empty(n_file_blocks);
    let mut candidate_dirty = BlockMask::empty(n_file_blocks);

    let sorted_extents: std::borrow::Cow<'_, [RetrievalExtent]> =
        if extents.windows(2).all(|w| w[0].vcn_start <= w[1].vcn_start) {
            std::borrow::Cow::Borrowed(extents)
        } else {
            let mut copy = extents.to_vec();
            copy.sort_by_key(|e| e.vcn_start);
            std::borrow::Cow::Owned(copy)
        };

    let mut alloc_cursor = 0u128;

    for ext in sorted_extents.iter() {
        if ext.cluster_count == 0 {
            continue;
        }
        let Some(lcn) = ext.lcn else {
            continue;
        };

        let file_start = u128::from(ext.vcn_start).saturating_mul(cs);
        if file_start >= file_size_128 {
            continue;
        }
        let ext_bytes = u128::from(ext.cluster_count).saturating_mul(cs);
        let file_end = file_start.saturating_add(ext_bytes).min(file_size_128);
        if file_end <= file_start {
            continue;
        }
        if file_start > alloc_cursor {
            let gap_first_fb = (alloc_cursor / file_bs) as u64;
            let gap_last_fb = ((file_start - 1) / file_bs) as u64;
            has_sparse.set_range(gap_first_fb, gap_last_fb.saturating_add(1));
        }
        alloc_cursor = alloc_cursor.max(file_end);
        let clamped_len = file_end - file_start;

        let first_fb = (file_start / file_bs) as u64;
        let last_fb = ((file_end - 1) / file_bs) as u64;
        has_allocated.set_range(first_fb, last_fb.saturating_add(1));

        let vol_start = u128::from(lcn).saturating_mul(cs);
        let vol_end = vol_start.saturating_add(clamped_len);
        let first_vb_128 = vol_start / vol_bs;
        let last_vb_128 = (vol_end - 1) / vol_bs;

        let first_vb = u64::try_from(first_vb_128).unwrap_or(u64::MAX);
        let last_vb = u64::try_from(last_vb_128).unwrap_or(u64::MAX);

        if first_vb < bitmap_len_vb {
            let range_end_vb = last_vb.saturating_add(1).min(bitmap_len_vb);
            for vb in vol_dirty_bitmap.iter_set_in_range(first_vb, range_end_vb) {
                let vb_start = u128::from(vb) * vol_bs;
                let vb_end = vb_start + vol_bs;
                let ov_vol_start = vb_start.max(vol_start);
                let ov_vol_end = vb_end.min(vol_end);
                if ov_vol_end <= ov_vol_start {
                    continue;
                }
                let ov_file_start = file_start + (ov_vol_start - vol_start);
                let ov_file_end = file_start + (ov_vol_end - vol_start);
                let fb_start = (ov_file_start / file_bs) as u64;
                let fb_end = ((ov_file_end - 1) / file_bs) as u64;
                candidate_dirty.set_range(fb_start, fb_end.saturating_add(1));
            }
        }

        // Fail closed if an extent maps past the volume bitmap end so writes there are never skipped.
        if last_vb_128 >= u128::from(bitmap_len_vb) {
            let oob_vol_start = u128::from(bitmap_len_vb).saturating_mul(vol_bs).max(vol_start);
            if oob_vol_start < vol_end {
                let ov_file_start = file_start + (oob_vol_start - vol_start);
                let fb_start = (ov_file_start / file_bs) as u64;
                candidate_dirty.set_range(fb_start, last_fb.saturating_add(1));
            }
        }
    }

    if alloc_cursor < file_size_128 {
        let gap_first_fb = (alloc_cursor / file_bs) as u64;
        let gap_last_fb = ((file_size_128 - 1) / file_bs) as u64;
        has_sparse.set_range(gap_first_fb, gap_last_fb.saturating_add(1));
    }

    // `FSCTL_SET_ZERO_DATA` can deallocate part of a block (e.g. on ReFS or `block_size > 64 KiB`)
    // without dirtying the remaining allocated clusters' volume block; hash-check partially-sparse
    // blocks via `candidate_dirty` so newly punched partial holes are never silently missed.
    let mut partially_sparse = has_allocated.clone();
    partially_sparse.intersect_with(&has_sparse);
    candidate_dirty.union_with(&partially_sparse);

    if file_size > prev_file_size {
        if prev_file_size > 0 && !prev_file_size.is_multiple_of(file_bs_u64) {
            let tail_blk = prev_file_size / file_bs_u64;
            if has_allocated.get(tail_blk) {
                candidate_dirty.set(tail_blk);
            }
        }
        let first_new_blk = prev_file_size.div_ceil(file_bs_u64);
        for blk in has_allocated.iter_set_in_range(first_new_blk, n_file_blocks) {
            candidate_dirty.set(blk);
        }
    }

    let candidate_dirty_blocks: Vec<u64> = candidate_dirty.iter_set().collect();
    let mut sparse_mask = BlockMask::all_set(n_file_blocks);
    sparse_mask.difference_with(&has_allocated);
    let sparse_blocks: Vec<u64> = sparse_mask.iter_set().collect();

    FileDirtyPlan { candidate_dirty_blocks, sparse_blocks }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BS_64K: u32 = 65_536;
    const BS_128K: u32 = 131_072;
    const CLUS_4K: u64 = 4_096;

    #[test]
    fn four_kib_clusters_and_misaligned_lcns_straddling_64k_boundaries() {
        // 256 KiB file (4 file blocks of 64 KiB = 64 clusters of 4 KiB).
        // Extent 0: VCN 0..32 (file blocks 0..2) at LCN 15..47 (bytes 60 KiB..188 KiB -> vol blocks 0, 1, 2).
        //   vol block 0 covers file [0..4K)        -> file block 0 only
        //   vol block 1 covers file [4K..68K)      -> straddles file blocks 0 AND 1
        //   vol block 2 covers file [68K..128K)    -> file block 1 only
        // Extent 1: VCN 32..64 (file blocks 2..4) at LCN 160..192 (aligned vol blocks 10, 11).
        let file_size = 4 * u64::from(BS_64K);
        let extents = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: 32, lcn: Some(15) },
            RetrievalExtent { vcn_start: 32, cluster_count: 32, lcn: Some(160) },
        ];

        // Dirty vol block 0 -> only file block 0.
        let mut vol = BlockMask::empty(32);
        vol.set(0);
        let p0 = intersect_extents_with_dirty_bitmap(file_size, file_size, BS_64K, CLUS_4K, &extents, &vol);
        assert_eq!(p0.candidate_dirty_blocks, vec![0]);
        assert!(p0.sparse_blocks.is_empty());

        // Dirty vol block 1 -> straddles file blocks 0 and 1.
        let mut vol = BlockMask::empty(32);
        vol.set(1);
        let p1 = intersect_extents_with_dirty_bitmap(file_size, file_size, BS_64K, CLUS_4K, &extents, &vol);
        assert_eq!(p1.candidate_dirty_blocks, vec![0, 1]);
        assert!(p1.sparse_blocks.is_empty());

        // Dirty vol block 2 + vol block 11 -> file blocks 1 and 3.
        let mut vol = BlockMask::empty(32);
        vol.set(2);
        vol.set(11);
        let p2 = intersect_extents_with_dirty_bitmap(file_size, file_size, BS_64K, CLUS_4K, &extents, &vol);
        assert_eq!(p2.candidate_dirty_blocks, vec![1, 3]);
        assert!(p2.sparse_blocks.is_empty());

        // 128 KiB file block size with dirty vol block 11 -> file block 1.
        let p128 = intersect_extents_with_dirty_bitmap(file_size, file_size, BS_128K, CLUS_4K, &extents, &vol);
        assert_eq!(p128.candidate_dirty_blocks, vec![0, 1]);
        assert!(p128.sparse_blocks.is_empty());
    }

    #[test]
    fn sparse_holes_partial_sparse_blocks_and_trailing_sparse_tail() {
        // 5 * 64 KiB file (80 clusters of 4 KiB):
        //   block 0 (VCN 0..16):  fully allocated at LCN 32..48 (vol block 2)
        //   block 1 (VCN 16..32): fully sparse (Lcn == -1)
        //   block 2 (VCN 32..48): partially sparse (VCN 32..40 sparse, VCN 40..48 at LCN 80..88 -> vol block 5)
        //   block 3 (VCN 48..64): fully sparse (Lcn == -1)
        //   block 4 (VCN 64..80): omitted trailing sparse tail (EOF before file_size)
        let file_size = 5 * u64::from(BS_64K);
        let extents = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: 16, lcn: Some(32) },
            RetrievalExtent { vcn_start: 16, cluster_count: 24, lcn: None },
            RetrievalExtent { vcn_start: 40, cluster_count: 8, lcn: Some(80) },
            RetrievalExtent { vcn_start: 48, cluster_count: 16, lcn: None },
        ];

        // Clean volume -> partially-sparse block 2 is NOT in sparse_blocks and enters
        // candidate_dirty_blocks so newly punched partial holes cannot be missed; fully-sparse
        // blocks 1, 3, 4 are collected into sparse_blocks.
        let clean = BlockMask::empty(16);
        let p_clean = intersect_extents_with_dirty_bitmap(file_size, file_size, BS_64K, CLUS_4K, &extents, &clean);
        assert_eq!(p_clean.candidate_dirty_blocks, vec![2]);
        assert_eq!(p_clean.sparse_blocks, vec![1, 3, 4]);

        // Dirty vol block 2 + 5 -> block 0 and partially-sparse block 2 are both candidate_dirty.
        let mut dirty = BlockMask::empty(16);
        dirty.set(2);
        dirty.set(5);
        let p_dirty = intersect_extents_with_dirty_bitmap(file_size, file_size, BS_64K, CLUS_4K, &extents, &dirty);
        assert_eq!(p_dirty.candidate_dirty_blocks, vec![0, 2]);
        assert_eq!(p_dirty.sparse_blocks, vec![1, 3, 4]);
    }

    #[test]
    fn file_growth_across_partial_tail_and_zero_byte_file() {
        // Growth from 1 * 64 KiB + 4 KiB (block 1 partial tail) to 4 * 64 KiB + 1000 B (5 blocks):
        //   blocks 0, 1, 2 allocated; block 3 fully sparse; block 4 partially allocated (4 KiB).
        let prev_size = u64::from(BS_64K) + 4_096;
        let new_size = 4 * u64::from(BS_64K) + 1_000;
        let extents = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: 48, lcn: Some(16) },
            RetrievalExtent { vcn_start: 48, cluster_count: 16, lcn: None },
            RetrievalExtent { vcn_start: 64, cluster_count: 1, lcn: Some(128) },
        ];
        let clean = BlockMask::empty(16);
        let plan = intersect_extents_with_dirty_bitmap(new_size, prev_size, BS_64K, CLUS_4K, &extents, &clean);
        // Block 0 unchanged; block 1 = old partial tail; block 2 & 4 = newly grown allocated;
        // block 3 = fully sparse.
        assert_eq!(plan.candidate_dirty_blocks, vec![1, 2, 4]);
        assert_eq!(plan.sparse_blocks, vec![3]);

        // Exact block-aligned prev_size does NOT force-mark block 0 when clean.
        let aligned_prev = u64::from(BS_64K);
        let plan_aligned =
            intersect_extents_with_dirty_bitmap(new_size, aligned_prev, BS_64K, CLUS_4K, &extents, &clean);
        assert_eq!(plan_aligned.candidate_dirty_blocks, vec![1, 2, 4]);
        assert_eq!(plan_aligned.sparse_blocks, vec![3]);

        // 0-byte file yields empty plan.
        let empty = intersect_extents_with_dirty_bitmap(0, prev_size, BS_64K, CLUS_4K, &[], &clean);
        assert_eq!(empty, FileDirtyPlan::default());
    }
}
