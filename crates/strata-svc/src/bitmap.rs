//! Compact block-level bitset mapping NTFS `FSCTL_GET_VOLUME_BITMAP` clusters (and the
//! partition-end NTFS backup boot sector past volume EOF) to Strata block indices.

use strata_blockio::hash::block_count;

use crate::cbt_ioctl::STRATA_CBT_BLOCK_SIZE;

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

    pub fn from_cbt_64k_bytes(bytes: &[u8], logical_size: u64, block_size: u32) -> Self {
        if logical_size == 0 || block_size == 0 {
            return Self::empty(0);
        }
        let n_blocks = block_count(logical_size, block_size);
        let mut mask = Self::empty(n_blocks);
        if bytes.is_empty() {
            return mask;
        }

        if block_size == STRATA_CBT_BLOCK_SIZE {
            for (word_idx, dst) in mask.words.iter_mut().enumerate() {
                let start = word_idx * 8;
                if start >= bytes.len() {
                    break;
                }
                let end = (start + 8).min(bytes.len());
                let mut raw = [0u8; 8];
                raw[..end - start].copy_from_slice(&bytes[start..end]);
                *dst = u64::from_le_bytes(raw);
            }
            mask.clear_tail_bits();
            return mask;
        }

        // Clamp strictly to CBT 64 KiB blocks covering `logical_size` before scaling so trailing
        // padding bits in the final 64-bit driver word cannot taint the final scaled block.
        let cbt_bs = u64::from(STRATA_CBT_BLOCK_SIZE);
        let cbt_blocks = block_count(logical_size, STRATA_CBT_BLOCK_SIZE);
        let max_bits = (bytes.len() as u64).saturating_mul(8);
        let limit_cbt = cbt_blocks.min(max_bits);
        let scale_down = block_size > STRATA_CBT_BLOCK_SIZE && block_size.is_multiple_of(STRATA_CBT_BLOCK_SIZE);
        let ratio = u64::from(block_size / STRATA_CBT_BLOCK_SIZE);
        let bs = u64::from(block_size);

        for (byte_idx, &byte) in bytes.iter().enumerate() {
            if byte == 0 {
                continue;
            }
            let base_bit = (byte_idx as u64) * 8;
            if base_bit >= limit_cbt {
                break;
            }
            let mut rem = byte;
            while rem != 0 {
                let tz = u64::from(rem.trailing_zeros());
                rem &= rem - 1;
                let cbt_idx = base_bit + tz;
                if cbt_idx >= limit_cbt {
                    break;
                }
                if scale_down {
                    mask.set(cbt_idx / ratio);
                } else {
                    let byte_start = cbt_idx * cbt_bs;
                    let byte_end = byte_start.saturating_add(cbt_bs).min(logical_size);
                    let first_blk = byte_start / bs;
                    let last_blk = (byte_end - 1) / bs;
                    mask.set_range(first_blk, last_blk.saturating_add(1));
                }
            }
        }
        mask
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
        if limit == 0 {
            return;
        }

        // Standard 4K/8K clusters with 64K/128K blocks map an exact whole number of bitmap bytes
        // onto each full Strata block, letting us test each block with a single slice check and
        // leaving only any trailing partial block for the per-bit fallback loop below.
        let mut fast_bytes = 0usize;
        if bs >= cluster_bytes && bs.is_multiple_of(cluster_bytes) {
            let clusters_per_block = bs / cluster_bytes;
            if clusters_per_block.is_multiple_of(8) && start_lcn.is_multiple_of(clusters_per_block) {
                let bytes_per_block = (clusters_per_block / 8) as usize;
                let start_blk = start_lcn / clusters_per_block;
                let full_blocks =
                    (limit / clusters_per_block).min((logical_size / bs).saturating_sub(start_blk)) as usize;
                fast_bytes = full_blocks * bytes_per_block;
                for (i, chunk) in bitmap_bytes[..fast_bytes].chunks_exact(bytes_per_block).enumerate() {
                    if chunk.iter().any(|&b| b != 0) {
                        self.set(start_blk + i as u64);
                    }
                }
            }
        }

        let bs_shift = block_size.is_power_of_two().then(|| block_size.trailing_zeros());
        for (rel_idx, &byte) in bitmap_bytes[fast_bytes..].iter().enumerate() {
            if byte == 0 {
                continue;
            }
            let base_bit = ((fast_bytes + rel_idx) as u64) * 8;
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
                    return;
                }
                let byte_end = byte_start.saturating_add(cluster_bytes).min(logical_size);
                let (first_blk, last_blk) = match bs_shift {
                    Some(sh) => (byte_start >> sh, (byte_end - 1) >> sh),
                    None => (byte_start / bs, (byte_end - 1) / bs),
                };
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
        self.words[first_word + 1..last_word].fill(u64::MAX);
        self.words[last_word] |= u64::MAX >> (63 - end_bit);
    }

    pub fn clear_range(&mut self, start_block: u64, end_block_exclusive: u64) {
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
            self.words[first_word] &= !(low_mask & high_mask);
            return;
        }

        self.words[first_word] &= !(u64::MAX << start_bit);
        self.words[first_word + 1..last_word].fill(0);
        self.words[last_word] &= !(u64::MAX >> (63 - end_bit));
    }

    pub fn count_set(&self) -> u64 {
        self.words.iter().map(|w| u64::from(w.count_ones())).sum()
    }

    pub fn has_any_set(&self) -> bool {
        self.words.iter().any(|&w| w != 0)
    }

    pub fn union_with(&mut self, other: &BlockMask) {
        for (dst, &src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst |= src;
        }
        self.clear_tail_bits();
    }

    pub fn scale_from_64k(&self, logical_size: u64, block_size: u32) -> BlockMask {
        if logical_size == 0 || block_size == 0 {
            return BlockMask::empty(0);
        }
        let n_blocks = block_count(logical_size, block_size);
        if block_size == STRATA_CBT_BLOCK_SIZE && self.block_count == n_blocks {
            return self.clone();
        }
        let mut out = BlockMask::empty(n_blocks);
        let cbt_bs = u64::from(STRATA_CBT_BLOCK_SIZE);
        let limit_cbt = block_count(logical_size, STRATA_CBT_BLOCK_SIZE).min(self.block_count);
        let scale_down = block_size > STRATA_CBT_BLOCK_SIZE && block_size.is_multiple_of(STRATA_CBT_BLOCK_SIZE);
        let ratio = u64::from(block_size / STRATA_CBT_BLOCK_SIZE);
        let bs = u64::from(block_size);

        for cbt_idx in self.iter_set_in_range(0, limit_cbt) {
            if scale_down {
                out.set(cbt_idx / ratio);
            } else {
                let byte_start = cbt_idx * cbt_bs;
                let byte_end = byte_start.saturating_add(cbt_bs).min(logical_size);
                out.set_range(byte_start / bs, (byte_end - 1) / bs + 1);
            }
        }
        out
    }

    pub fn intersect_with(&mut self, other: &BlockMask) {
        let common = self.words.len().min(other.words.len());
        for i in 0..common {
            self.words[i] &= other.words[i];
        }
        self.words[common..].fill(0);
        self.clear_tail_bits();
    }

    pub fn difference_with(&mut self, other: &BlockMask) {
        for (dst, src) in self.words.iter_mut().zip(other.words.iter()) {
            *dst &= !*src;
        }
        self.clear_tail_bits();
    }

    pub fn iter_set(&self) -> SetBitsIter<'_> {
        SetBitsIter { words: &self.words, word_idx: 0, cur: self.words.first().copied().unwrap_or(0) }
    }

    pub fn iter_set_in_range(&self, start_block: u64, end_block_exclusive: u64) -> RangeSetBitsIter<'_> {
        let start = start_block.min(self.block_count);
        let end = end_block_exclusive.min(self.block_count);
        if start >= end {
            return RangeSetBitsIter { words: &[], word_idx: 0, last_word: 0, end_mask: 0, cur: 0 };
        }
        let first_word = (start / 64) as usize;
        let last_word = ((end - 1) / 64) as usize;
        let start_bit = (start % 64) as u32;
        let end_bit = ((end - 1) % 64) as u32;
        let end_mask = u64::MAX >> (63 - end_bit);
        let mut cur = self.words[first_word] & (u64::MAX << start_bit);
        if first_word == last_word {
            cur &= end_mask;
        }
        RangeSetBitsIter { words: &self.words, word_idx: first_word, last_word, end_mask, cur }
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

pub struct RangeSetBitsIter<'a> {
    words: &'a [u64],
    word_idx: usize,
    last_word: usize,
    end_mask: u64,
    cur: u64,
}

impl Iterator for RangeSetBitsIter<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        while self.cur == 0 {
            if self.word_idx >= self.last_word || self.words.is_empty() {
                return None;
            }
            self.word_idx += 1;
            let mut w = self.words[self.word_idx];
            if self.word_idx == self.last_word {
                w &= self.end_mask;
            }
            self.cur = w;
        }
        let tz = u64::from(self.cur.trailing_zeros());
        self.cur &= self.cur - 1;
        Some((self.word_idx as u64) * 64 + tz)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark_ntfs_reference(
        bitmap_bytes: &[u8],
        start_lcn: u64,
        cluster_bytes: u64,
        total_clusters: u64,
        logical_size: u64,
        block_size: u32,
    ) -> BlockMask {
        let mut mask = BlockMask::empty(block_count(logical_size, block_size));
        let bs = u64::from(block_size);
        let limit = total_clusters.saturating_sub(start_lcn).min((bitmap_bytes.len() as u64) * 8);
        for bit in 0..limit {
            if (bitmap_bytes[(bit / 8) as usize] & (1 << (bit % 8))) == 0 {
                continue;
            }
            let byte_start = (start_lcn + bit) * cluster_bytes;
            if byte_start >= logical_size {
                continue;
            }
            let byte_end = (byte_start + cluster_bytes).min(logical_size);
            mask.set_range(byte_start / bs, (byte_end - 1) / bs + 1);
        }
        mask
    }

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
    fn ntfs_fast_path_matches_general_and_clear_range_handles_word_boundaries() {
        // 4K and 8K clusters with 64K and 128K blocks, aligned non-zero start_lcn, trailing
        // partial block, and padding bits past both total_clusters and logical_size.
        let cases = [
            (4_096u64, 65_536u32, 0u64, 37u64, 37 * 4_096 + 512, &[0x00, 0x80, 0x00, 0x00, 0xFF][..]),
            (4_096, 65_536, 16, 40, 2 * 65_536 + 8_192, &[0x01, 0x00, 0xF0, 0xFF]),
            (8_192, 65_536, 8, 29, 29 * 8_192, &[0x00, 0x04, 0xE0]),
            (4_096, 131_072, 32, 70, 70 * 4_096 + 1_024, &[0x00, 0x00, 0x00, 0x02, 0x80, 0xFF]),
        ];
        for (cluster_bytes, bs, start_lcn, total_clusters, logical_size, raw) in cases {
            let mut fast = BlockMask::empty(block_count(logical_size, bs));
            fast.mark_ntfs_clusters(raw, start_lcn, cluster_bytes, total_clusters, logical_size, bs);
            let expected = mark_ntfs_reference(raw, start_lcn, cluster_bytes, total_clusters, logical_size, bs);
            assert_eq!(fast, expected, "mismatch for cluster={cluster_bytes} bs={bs} start_lcn={start_lcn}");
        }

        // Single-word, adjacent-word, multi-word, empty, and clamped clear_range cases.
        let mut m = BlockMask::all_set(200);
        m.clear_range(5, 10); // single word
        m.clear_range(60, 70); // crosses word 0 -> 1
        m.clear_range(63, 193); // spans words 0, 1, 2, 3
        m.clear_range(198, 500); // clamped past block_count
        m.clear_range(50, 50); // empty no-op
        let mut expected: Vec<u64> = (0..5).collect();
        expected.extend(10..60);
        expected.extend(193..198);
        assert_eq!(m.iter_set().collect::<Vec<_>>(), expected);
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

    #[test]
    fn cbt_64k_mapping_pairing_padding_and_set_ops() {
        // 64 KiB 1:1 with non-word-aligned block count (66 blocks = 65 * 64K + 1K) and padding bits set.
        let size_66 = 65 * 65_536 + 1_024;
        let mut raw = vec![0u8; 16];
        raw[0] = 0b0000_0101; // blocks 0, 2
        raw[8] = 0b1111_1111; // bits 64..71: only 64 and 65 are within logical_size
        raw[9] = 0xFF; // padding beyond logical_size must be ignored
        let m64 = BlockMask::from_cbt_64k_bytes(&raw, size_66, 65_536);
        assert_eq!(m64.len(), 66);
        assert_eq!(m64.iter_set().collect::<Vec<_>>(), vec![0, 2, 64, 65]);

        // 128 KiB 2-to-1 OR pairing with odd trailing 64 KiB block (3 * 64K = 192K -> 2 blocks of 128K).
        // CBT bit 3 is padding past logical_size and must NOT falsely mark 128K block 1 dirty.
        let size_3x64 = 3 * 65_536;
        let pad_only = BlockMask::from_cbt_64k_bytes(&[0b1111_1000], size_3x64, 131_072);
        assert_eq!(pad_only.len(), 2);
        assert_eq!(pad_only.count_set(), 0);

        // CBT bit 1 (upper half of 128K block 0) and bit 2 (odd trailing 64K tail -> 128K block 1).
        let paired = BlockMask::from_cbt_64k_bytes(&[0b1000_0110], size_3x64, 131_072);
        assert_eq!(paired.iter_set().collect::<Vec<_>>(), vec![0, 1]);

        // Set ops across differing mask lengths.
        let mut a = BlockMask::empty(130);
        a.set(1);
        a.set(5);
        a.set(70);
        let mut b = BlockMask::empty(64);
        b.set(5);
        b.set(10);

        let mut inter = a.clone();
        inter.intersect_with(&b);
        assert_eq!(inter.iter_set().collect::<Vec<_>>(), vec![5]);

        let mut diff = a.clone();
        diff.difference_with(&b);
        assert_eq!(diff.iter_set().collect::<Vec<_>>(), vec![1, 70]);

        let mut uni = a.clone();
        uni.union_with(&b);
        assert!(uni.has_any_set());
        assert_eq!(uni.iter_set().collect::<Vec<_>>(), vec![1, 5, 10, 70]);
        assert!(!BlockMask::empty(130).has_any_set());

        // Range iteration across word boundaries and empty ranges.
        assert_eq!(uni.iter_set_in_range(2, 70).collect::<Vec<_>>(), vec![5, 10]);
        assert_eq!(uni.iter_set_in_range(5, 71).collect::<Vec<_>>(), vec![5, 10, 70]);
        assert_eq!(uni.iter_set_in_range(64, 130).collect::<Vec<_>>(), vec![70]);
        assert!(uni.iter_set_in_range(71, 130).next().is_none());
        assert!(uni.iter_set_in_range(10, 10).next().is_none());

        // Scale 64 KiB mask to 128 KiB with odd tail block.
        let mut raw_64k = BlockMask::empty(3);
        raw_64k.set(1);
        raw_64k.set(2);
        assert_eq!(raw_64k.scale_from_64k(size_3x64, 131_072).iter_set().collect::<Vec<_>>(), vec![0, 1]);
    }
}
