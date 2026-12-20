//! Compact block-level bitset mapping NTFS `FSCTL_GET_VOLUME_BITMAP` clusters (and the
//! partition-end NTFS backup boot sector past volume EOF) to Strata block indices.

use strata_blockio::hash::block_count;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMask {
    words: Vec<u64>,
    block_count: u64,
}

impl BlockMask {
    pub fn empty(block_count: u64) -> Self {
        let n_words = usize::try_from(block_count.div_ceil(64)).expect("block_count fits usize");
        Self { words: vec![0; n_words], block_count }
    }

    pub fn all_set(block_count: u64) -> Self {
        let mut mask = Self::empty(block_count);
        mask.words.fill(u64::MAX);
        mask.clear_tail_bits();
        mask
    }

    pub fn all_allocated(logical_size: u64, block_size: u32) -> Self {
        if logical_size == 0 || block_size == 0 {
            return Self::empty(0);
        }
        Self::all_set(block_count(logical_size, block_size))
    }

    pub fn from_ntfs_volume_bitmap(
        bitmap_bytes: &[u8],
        start_lcn: u64,
        cluster_bytes: u64,
        total_clusters: u64,
        logical_size: u64,
        block_size: u32,
    ) -> Self {
        if logical_size == 0 || block_size == 0 {
            return Self::empty(0);
        }
        let mut mask = Self::empty(block_count(logical_size, block_size));
        mask.mark_ntfs_clusters(bitmap_bytes, start_lcn, cluster_bytes, total_clusters, logical_size, block_size);
        mask.mark_ntfs_backup_boot_sector(total_clusters, cluster_bytes, logical_size, block_size);
        mask
    }

    pub fn mark_ntfs_clusters(
        &mut self,
        bitmap_bytes: &[u8],
        start_lcn: u64,
        cluster_bytes: u64,
        total_clusters: u64,
        logical_size: u64,
        block_size: u32,
    ) {
        if logical_size == 0 || block_size == 0 || cluster_bytes == 0 {
            return;
        }
        let bs = u64::from(block_size);
        let max_bits = (bitmap_bytes.len() as u64).saturating_mul(8);
        let limit = total_clusters.saturating_sub(start_lcn).min(max_bits);

        for (byte_idx, &byte) in bitmap_bytes.iter().enumerate() {
            if byte == 0 {
                continue;
            }
            let base_bit = (byte_idx as u64) * 8;
            if base_bit >= limit {
                break;
            }
            let mut rem = byte;
            while rem != 0 {
                let tz = u64::from(rem.trailing_zeros());
                rem &= rem - 1;
                let bit = base_bit + tz;
                if bit >= limit {
                    break;
                }
                let lcn = start_lcn.saturating_add(bit);
                let byte_start = lcn.saturating_mul(cluster_bytes);
                if byte_start >= logical_size {
                    continue;
                }
                let byte_end = byte_start.saturating_add(cluster_bytes).min(logical_size);
                let first_blk = byte_start / bs;
                let last_blk = (byte_end - 1) / bs;
                self.set_range(first_blk, last_blk.saturating_add(1));
            }
        }
    }

    /// Unconditionally marks the partition-end NTFS backup boot sector spanning
    /// `[total_clusters * cluster_bytes .. logical_size)` and the final sector block, which
    /// sit past NTFS volume EOF and are never represented in `FSCTL_GET_VOLUME_BITMAP`.
    pub fn mark_ntfs_backup_boot_sector(
        &mut self,
        total_clusters: u64,
        cluster_bytes: u64,
        logical_size: u64,
        block_size: u32,
    ) {
        if logical_size == 0 || block_size == 0 {
            return;
        }
        let bs = u64::from(block_size);
        let last_blk = (logical_size - 1) / bs;
        let tail_start = total_clusters.saturating_mul(cluster_bytes);
        if tail_start < logical_size {
            let first_tail_blk = tail_start / bs;
            self.set_range(first_tail_blk, last_blk.saturating_add(1));
        }
        self.set(last_blk);
    }

    pub fn len(&self) -> u64 {
        self.block_count
    }

    pub fn is_empty(&self) -> bool {
        self.block_count == 0
    }

    pub fn get(&self, block_idx: u64) -> bool {
        if block_idx >= self.block_count {
            return false;
        }
        let word = (block_idx / 64) as usize;
        let bit = (block_idx % 64) as u32;
        (self.words[word] & (1u64 << bit)) != 0
    }

    pub fn set(&mut self, block_idx: u64) {
        if block_idx >= self.block_count {
            return;
        }
        let word = (block_idx / 64) as usize;
        let bit = (block_idx % 64) as u32;
        self.words[word] |= 1u64 << bit;
    }

    pub fn clear(&mut self, block_idx: u64) {
        if block_idx >= self.block_count {
            return;
        }
        let word = (block_idx / 64) as usize;
        let bit = (block_idx % 64) as u32;
        self.words[word] &= !(1u64 << bit);
    }

    pub fn set_range(&mut self, start_block: u64, end_block_exclusive: u64) {
        let start = start_block.min(self.block_count);
        let end = end_block_exclusive.min(self.block_count);
        if start >= end {
            return;
        }
        let first_word = (start / 64) as usize;
        let last_word = ((end - 1) / 64) as usize;
        let start_bit = (start % 64) as u32;
        let end_bit = ((end - 1) % 64) as u32;

        if first_word == last_word {
            let low_mask = u64::MAX << start_bit;
            let high_mask = u64::MAX >> (63 - end_bit);
            self.words[first_word] |= low_mask & high_mask;
            return;
        }

        self.words[first_word] |= u64::MAX << start_bit;
        for w in &mut self.words[first_word + 1..last_word] {
            *w = u64::MAX;
        }
        self.words[last_word] |= u64::MAX >> (63 - end_bit);
    }

    pub fn count_set(&self) -> u64 {
        self.words.iter().map(|w| u64::from(w.count_ones())).sum()
    }

    pub fn union_with(&mut self, other: &BlockMask) {
        for (dst, src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst |= *src;
        }
        self.clear_tail_bits();
    }

    pub fn iter_set(&self) -> SetBitsIter<'_> {
        SetBitsIter { words: &self.words, word_idx: 0, cur: self.words.first().copied().unwrap_or(0) }
    }

    fn clear_tail_bits(&mut self) {
        let rem = (self.block_count % 64) as u32;
        if rem != 0
            && let Some(last) = self.words.last_mut()
        {
            *last &= (1u64 << rem) - 1;
        }
    }
}

pub struct SetBitsIter<'a> {
    words: &'a [u64],
    word_idx: usize,
    cur: u64,
}

impl Iterator for SetBitsIter<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        while self.cur == 0 {
            self.word_idx += 1;
            if self.word_idx >= self.words.len() {
                return None;
            }
            self.cur = self.words[self.word_idx];
        }
        let tz = u64::from(self.cur.trailing_zeros());
        self.cur &= self.cur - 1;
        Some((self.word_idx as u64) * 64 + tz)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntfs_cluster_mapping_and_backup_boot_sector() {
        // 4 KiB clusters mapped onto 64 KiB Strata blocks (16 clusters per block).
        // Partition is 128 clusters (512 KiB) + 512 B backup boot sector past NTFS volume EOF.
        let cluster_bytes = 4_096u64;
        let total_clusters = 128u64;
        let logical_size = total_clusters * cluster_bytes + 512;
        let bs = 65_536u32;

        // Mark cluster 0 (block 0), cluster 17 (block 1), and cluster 64 (block 4).
        let mut raw = vec![0u8; 16];
        raw[0] |= 1 << 0;
        raw[2] |= 1 << 1;
        raw[8] |= 1 << 0;

        let mask = BlockMask::from_ntfs_volume_bitmap(&raw, 0, cluster_bytes, total_clusters, logical_size, bs);
        // 512 KiB + 512 B => 9 blocks (blocks 0..=7 full, block 8 holds backup boot sector).
        assert_eq!(mask.len(), 9);
        assert_eq!(mask.iter_set().collect::<Vec<_>>(), vec![0, 1, 4, 8]);

        // Unaligned 12 KiB cluster straddling the 64 KiB boundary (cluster 5: 60 KiB..72 KiB)
        // must mark both block 0 and block 1; backup boot sector marks tail block 2.
        let straddle = BlockMask::from_ntfs_volume_bitmap(&[1u8 << 5], 0, 12_288, 12, 12 * 12_288 + 4_096, bs);
        assert_eq!(straddle.iter_set().collect::<Vec<_>>(), vec![0, 1, 2]);

        // Large 256 KiB cluster (4 Strata blocks per cluster) with non-zero start_lcn.
        // Padded bits above total_clusters (bits 3..8 -> LCNs 4..9) must be ignored.
        let large = BlockMask::from_ntfs_volume_bitmap(&[0b1111_0001], 1, 262_144, 4, 4 * 262_144, bs);
        // LCN 1 -> blocks 4..=7, plus unconditional final sector block 15.
        assert_eq!(large.iter_set().collect::<Vec<_>>(), vec![4, 5, 6, 7, 15]);
    }

    #[test]
    fn all_allocated_masks_unused_tail_bits() {
        let mask = BlockMask::all_allocated(70_000, 65_536);
        assert_eq!(mask.len(), 2);
        assert_eq!(mask.count_set(), 2);
        assert_eq!(mask.iter_set().collect::<Vec<_>>(), vec![0, 1]);
        assert!(!mask.get(2));
        assert!(BlockMask::all_allocated(0, 65_536).is_empty());
    }
}
