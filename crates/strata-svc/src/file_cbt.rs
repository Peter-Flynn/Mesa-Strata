// SPDX-License-Identifier: CC0-1.0

//! Portable file-extent CBT intersection mapping NTFS/ReFS `FSCTL_GET_RETRIEVAL_POINTERS`
//! VCN/LCN runs against 64 KiB volume dirty bitmaps from `strata-drv` / `VolumeCbtHub`, plus
//! compact binary persistence (`extents-<source>.bin`) for prior-extent diffing.
//!
//! On-disk layout of `extents-<source>.bin` (all integers little-endian):
//! - `[0..8]`:   magic `"STRATAEX"`
//! - `[8..12]`:  version (`1`)
//! - `[12..16]`: `head_snapshot` UTF-8 byte length (`1..=SNAP_MAX`)
//! - `[16..32]`: `continuity_id` (`[u8; 16]`, non-zero)
//! - `[32..40]`: `cluster_size` (`u64`, `> 0`)
//! - `[40..48]`: `file_size` (`u64`)
//! - `[48..56]`: `valid_data_length` (`u64`)
//! - `[56..64]`: `extent_count` (`u64`, `<= MAX_EXTENT_MAP_ENTRIES`)
//! - `[64..64 + snap_len]`: `head_snapshot` UTF-8 bytes
//! - next `extent_count * 24` bytes: `(vcn_start: u64, cluster_count: u64, lcn_raw: u64)` where
//!   `lcn_raw == u64::MAX` encodes a sparse (`None`) run
//! - trailing 16 bytes: `canonical_hash` (XXH3-128) over all preceding bytes

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use strata_blockio::hash::{block_count, canonical_hash};
use strata_proto::names::check_name;

use crate::bitmap::BlockMask;
use crate::cbt_ioctl::STRATA_CBT_BLOCK_SIZE;
#[cfg(not(windows))]
use crate::config::atomic_write_bytes;
use crate::ipc::SNAP_MAX;

const EXTENT_MAP_MAGIC: [u8; 8] = *b"STRATAEX";
const EXTENT_MAP_VERSION: u32 = 1;
const EXTENT_MAP_HEADER_LEN: usize = 64;
const EXTENT_MAP_ENTRY_LEN: usize = 24;
const EXTENT_MAP_CHECKSUM_LEN: usize = 16;
const LCN_SPARSE_SENTINEL: u64 = u64::MAX;
// Caps memory at ~96 MiB on load while covering heavily fragmented multi-TiB VHDX files.
pub const MAX_EXTENT_MAP_ENTRIES: usize = 4_000_000;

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
    pub candidate_dirty: BlockMask,
    pub newly_sparse: BlockMask,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedExtentMap {
    pub head_snapshot: String,
    pub continuity_id: [u8; 16],
    pub cluster_size: u64,
    pub file_size: u64,
    pub valid_data_length: u64,
    pub extents: Vec<RetrievalExtent>,
}

fn extent_map_file_name(source: &str) -> anyhow::Result<String> {
    check_name("source", source).map_err(anyhow::Error::msg)?;
    Ok(format!("extents-{source}.bin"))
}

pub fn extent_map_path(state_dir: &Path, source: &str) -> anyhow::Result<PathBuf> {
    Ok(state_dir.join(extent_map_file_name(source)?))
}

pub fn delete_extent_map(state_dir: &Path, source: &str) {
    let Ok(leaf) = extent_map_file_name(source) else {
        return;
    };
    let path = state_dir.join(&leaf);
    #[cfg(windows)]
    {
        let dir = match crate::win::dpapi::open_protected_dir_optional(state_dir) {
            Ok(Some(dir)) => dir,
            Ok(None) => return,
            Err(e) => {
                log::warn!("failed to verify protected directory for stale extent map {}: {e:#}", path.display());
                return;
            }
        };
        if let Err(e) = crate::win::delete_regular_file_in_dir(&dir, &leaf)
            && e.kind() != ErrorKind::NotFound
        {
            log::warn!("failed to remove stale extent map {}: {e}", path.display());
        }
    }
    #[cfg(not(windows))]
    {
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != ErrorKind::NotFound
        {
            log::warn!("failed to remove stale extent map {}: {e}", path.display());
        }
    }
}

impl PersistedExtentMap {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        let snap_bytes = self.head_snapshot.as_bytes();
        ensure!(
            !snap_bytes.is_empty() && snap_bytes.len() <= SNAP_MAX && !snap_bytes.contains(&0),
            "invalid extent map head_snapshot length {}",
            snap_bytes.len()
        );
        ensure!(self.continuity_id != [0u8; 16], "extent map continuity_id must be non-zero");
        ensure!(self.cluster_size > 0, "extent map cluster_size must be > 0");
        ensure!(
            self.extents.len() <= MAX_EXTENT_MAP_ENTRIES,
            "extent count {} exceeds maximum {MAX_EXTENT_MAP_ENTRIES}",
            self.extents.len()
        );

        let total_len = EXTENT_MAP_HEADER_LEN
            .checked_add(snap_bytes.len())
            .and_then(|n| n.checked_add(self.extents.len().checked_mul(EXTENT_MAP_ENTRY_LEN)?))
            .and_then(|n| n.checked_add(EXTENT_MAP_CHECKSUM_LEN))
            .context("extent map byte length overflow")?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&EXTENT_MAP_MAGIC);
        out.extend_from_slice(&EXTENT_MAP_VERSION.to_le_bytes());
        out.extend_from_slice(&(snap_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.continuity_id);
        out.extend_from_slice(&self.cluster_size.to_le_bytes());
        out.extend_from_slice(&self.file_size.to_le_bytes());
        out.extend_from_slice(&self.valid_data_length.to_le_bytes());
        out.extend_from_slice(&(self.extents.len() as u64).to_le_bytes());
        out.extend_from_slice(snap_bytes);

        for ext in &self.extents {
            let lcn_raw = match ext.lcn {
                Some(v) => {
                    ensure!(v != LCN_SPARSE_SENTINEL, "extent LCN collides with sparse sentinel");
                    v
                }
                None => LCN_SPARSE_SENTINEL,
            };
            out.extend_from_slice(&ext.vcn_start.to_le_bytes());
            out.extend_from_slice(&ext.cluster_count.to_le_bytes());
            out.extend_from_slice(&lcn_raw.to_le_bytes());
        }

        let checksum = canonical_hash(&out);
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> anyhow::Result<Self> {
        let min_len = EXTENT_MAP_HEADER_LEN + 1 + EXTENT_MAP_CHECKSUM_LEN;
        ensure!(raw.len() >= min_len, "extent map truncated ({} bytes)", raw.len());
        ensure!(&raw[0..8] == EXTENT_MAP_MAGIC.as_slice(), "invalid extent map magic");

        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        ensure!(version == EXTENT_MAP_VERSION, "unsupported extent map version {version}");

        let body_len = raw.len() - EXTENT_MAP_CHECKSUM_LEN;
        let stored_sum: [u8; 16] = raw[body_len..].try_into().unwrap();
        let calc_sum = canonical_hash(&raw[..body_len]);
        ensure!(calc_sum == stored_sum, "extent map checksum mismatch");

        let snap_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        ensure!(snap_len > 0 && snap_len <= SNAP_MAX, "invalid extent map head_snapshot length {snap_len}");

        let continuity_id: [u8; 16] = raw[16..32].try_into().unwrap();
        ensure!(continuity_id != [0u8; 16], "extent map continuity_id is all zeros");
        let cluster_size = u64::from_le_bytes(raw[32..40].try_into().unwrap());
        ensure!(cluster_size > 0, "extent map cluster_size is zero");
        let file_size = u64::from_le_bytes(raw[40..48].try_into().unwrap());
        let valid_data_length = u64::from_le_bytes(raw[48..56].try_into().unwrap());
        let count_u64 = u64::from_le_bytes(raw[56..64].try_into().unwrap());
        let count = usize::try_from(count_u64).ok().filter(|&n| n <= MAX_EXTENT_MAP_ENTRIES).ok_or_else(|| {
            anyhow::anyhow!("extent map entry count {count_u64} exceeds maximum {MAX_EXTENT_MAP_ENTRIES}")
        })?;

        let entries_start = EXTENT_MAP_HEADER_LEN + snap_len;
        let expected_body = entries_start
            .checked_add(count.checked_mul(EXTENT_MAP_ENTRY_LEN).context("extent map body overflow")?)
            .context("extent map body overflow")?;
        ensure!(body_len == expected_body, "extent map length mismatch: got {body_len}, expected {expected_body}");

        let snap_slice = &raw[EXTENT_MAP_HEADER_LEN..entries_start];
        ensure!(!snap_slice.contains(&0), "extent map head_snapshot contains NUL");
        let head_snapshot =
            std::str::from_utf8(snap_slice).context("extent map head_snapshot is not UTF-8")?.to_string();

        let mut extents = Vec::with_capacity(count);
        let (chunks, rem) = raw[entries_start..body_len].as_chunks::<EXTENT_MAP_ENTRY_LEN>();
        debug_assert!(rem.is_empty());
        for chunk in chunks {
            let vcn_start = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let cluster_count = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            let lcn_raw = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
            let lcn = if lcn_raw == LCN_SPARSE_SENTINEL { None } else { Some(lcn_raw) };
            extents.push(RetrievalExtent { vcn_start, cluster_count, lcn });
        }

        Ok(Self { head_snapshot, continuity_id, cluster_size, file_size, valid_data_length, extents })
    }

    pub fn save_atomic(&self, state_dir: &Path, source: &str) -> anyhow::Result<()> {
        let leaf = extent_map_file_name(source)?;
        let bytes = self.encode()?;
        #[cfg(windows)]
        {
            let dir = crate::win::dpapi::ensure_protected_dir_pinned(state_dir)?;
            crate::win::atomic_write_file_in_dir(&dir, &leaf, &bytes)
                .with_context(|| format!("writing {}", state_dir.join(&leaf).display()))
        }
        #[cfg(not(windows))]
        {
            std::fs::create_dir_all(state_dir).with_context(|| format!("creating {}", state_dir.display()))?;
            atomic_write_bytes(&state_dir.join(leaf), &bytes)
        }
    }

    pub fn load(state_dir: &Path, source: &str) -> anyhow::Result<Option<Self>> {
        let path = extent_map_path(state_dir, source)?;
        let max_bytes =
            EXTENT_MAP_HEADER_LEN + SNAP_MAX + MAX_EXTENT_MAP_ENTRIES * EXTENT_MAP_ENTRY_LEN + EXTENT_MAP_CHECKSUM_LEN;
        #[cfg(windows)]
        let Some(raw) = crate::win::dpapi::read_protected_file_optional(&path, max_bytes)? else {
            return Ok(None);
        };
        #[cfg(not(windows))]
        let raw = match crate::config::read_bounded_bytes(&path, max_bytes) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Self::decode(&raw).with_context(|| format!("decoding {}", path.display())).map(Some)
    }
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

#[derive(Clone, Copy)]
struct AllocRun {
    vcn_start: u64,
    vcn_end: u64,
    lcn_start: u64,
}

fn sorted_alloc_runs(extents: &[RetrievalExtent]) -> Vec<AllocRun> {
    let mut runs: Vec<AllocRun> = extents
        .iter()
        .filter_map(|e| {
            let lcn_start = e.lcn?;
            if e.cluster_count == 0 {
                return None;
            }
            let vcn_end = e.vcn_start.saturating_add(e.cluster_count);
            (vcn_end > e.vcn_start).then_some(AllocRun { vcn_start: e.vcn_start, vcn_end, lcn_start })
        })
        .collect();
    if !runs.windows(2).all(|w| w[0].vcn_start <= w[1].vcn_start) {
        runs.sort_by_key(|r| r.vcn_start);
    }
    runs
}

#[allow(clippy::too_many_arguments)]
pub fn intersect_extents_with_dirty_bitmap(
    file_size: u64,
    prev_file_size: u64,
    block_size: u32,
    cluster_size: u64,
    extents: &[RetrievalExtent],
    prev_extents: &[RetrievalExtent],
    valid_data_length: u64,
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
    let eff_vdl = valid_data_length.min(file_size);
    let eff_vdl_128 = u128::from(eff_vdl);
    let cs = u128::from(cluster_size);
    let bitmap_len_vb = vol_dirty_bitmap.len();

    let mut has_allocated = BlockMask::empty(n_file_blocks);
    let mut has_sparse = BlockMask::empty(n_file_blocks);
    let mut candidate_dirty = BlockMask::empty(n_file_blocks);

    let cur_runs = sorted_alloc_runs(extents);
    let prev_runs = sorted_alloc_runs(prev_extents);

    let mut alloc_cursor = 0u128;
    let mut prev_idx = 0usize;

    let mark_vcn_range =
        |candidate_dirty: &mut BlockMask, d_start: u64, d_end: u64, file_start: u128, file_end: u128| {
            let byte_start = u128::from(d_start).saturating_mul(cs).max(file_start);
            let byte_end = u128::from(d_end).saturating_mul(cs).min(file_end);
            if byte_end > byte_start {
                let fb_start = (byte_start / file_bs) as u64;
                let fb_end = ((byte_end - 1) / file_bs) as u64;
                candidate_dirty.set_range(fb_start, fb_end.saturating_add(1));
            }
        };

    for run in &cur_runs {
        let file_start = u128::from(run.vcn_start).saturating_mul(cs);
        // Clamp valid allocated data to `eff_vdl`: bytes at `eff_vdl..file_size` always read as
        // zero even when NTFS/ReFS retains clean LCNs after truncate + re-extend without TRIM.
        if file_start >= eff_vdl_128 {
            break;
        }
        let ext_bytes = u128::from(run.vcn_end - run.vcn_start).saturating_mul(cs);
        let file_end = file_start.saturating_add(ext_bytes).min(eff_vdl_128);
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

        // 1. Intersect against volume dirty CBT bitmap.
        let vol_start = u128::from(run.lcn_start).saturating_mul(cs);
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

        // 2. Diff VCN->LCN mapping against `prev_extents`: any cluster whose LCN changed or became
        // newly allocated (ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE`, defrag, truncate-reallocate)
        // must be hash-verified even when the target LCNs are clean in the volume CBT bitmap.
        let active_clusters = u64::try_from(clamped_len.div_ceil(cs)).unwrap_or(u64::MAX);
        let c_start = run.vcn_start;
        let c_end = c_start.saturating_add(active_clusters).min(run.vcn_end);
        while prev_idx < prev_runs.len() && prev_runs[prev_idx].vcn_end <= c_start {
            prev_idx += 1;
        }
        let mut pos = c_start;
        let mut pj = prev_idx;
        while pos < c_end {
            while pj < prev_runs.len() && prev_runs[pj].vcn_end <= pos {
                pj += 1;
            }
            if pj == prev_runs.len() || prev_runs[pj].vcn_start >= c_end {
                mark_vcn_range(&mut candidate_dirty, pos, c_end, file_start, file_end);
                break;
            }
            let p = prev_runs[pj];
            if p.vcn_start > pos {
                let gap_end = p.vcn_start.min(c_end);
                mark_vcn_range(&mut candidate_dirty, pos, gap_end, file_start, file_end);
                pos = gap_end;
                continue;
            }
            let ov_end = c_end.min(p.vcn_end);
            let cur_lcn = u128::from(run.lcn_start) + u128::from(pos - run.vcn_start);
            let prev_lcn = u128::from(p.lcn_start) + u128::from(pos - p.vcn_start);
            if cur_lcn != prev_lcn {
                mark_vcn_range(&mut candidate_dirty, pos, ov_end, file_start, file_end);
            }
            pos = ov_end;
            if p.vcn_end <= pos {
                pj += 1;
            }
        }
    }

    if alloc_cursor < file_size_128 {
        let gap_first_fb = (alloc_cursor / file_bs) as u64;
        let gap_last_fb = ((file_size_128 - 1) / file_bs) as u64;
        has_sparse.set_range(gap_first_fb, gap_last_fb.saturating_add(1));
    }

    // `FSCTL_SET_ZERO_DATA` or a mid-block `valid_data_length` boundary can make part of a block
    // logically zero without dirtying the remaining allocated clusters; hash-check partially-sparse
    // blocks via `candidate_dirty` so newly punched holes and VDL boundaries are never missed.
    // Reuse `has_sparse` in place and drop it before allocating `newly_sparse` so at most 3 masks
    // are live simultaneously (<= 24 MiB on a 4 TiB file at 64 KiB blocks).
    has_sparse.intersect_with(&has_allocated);
    candidate_dirty.union_with(&has_sparse);
    drop(has_sparse);

    if eff_vdl > prev_file_size {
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

    // Only blocks that transitioned from allocated (within `prev_file_size`) to fully sparse/post-VDL
    // can hold non-zero data on the server; already-sparse holes and newly extended sparse tails
    // require zero L1/L0 RPCs.
    let mut newly_sparse = BlockMask::empty(n_file_blocks);
    let prev_limit = u128::from(prev_file_size.min(file_size));
    if prev_limit > 0 {
        for run in &prev_runs {
            let file_start = u128::from(run.vcn_start).saturating_mul(cs);
            if file_start >= prev_limit {
                break;
            }
            let ext_bytes = u128::from(run.vcn_end - run.vcn_start).saturating_mul(cs);
            let file_end = file_start.saturating_add(ext_bytes).min(prev_limit);
            if file_end <= file_start {
                continue;
            }
            let first_fb = (file_start / file_bs) as u64;
            let last_fb = ((file_end - 1) / file_bs) as u64;
            newly_sparse.set_range(first_fb, last_fb.saturating_add(1));
        }
        newly_sparse.difference_with(&has_allocated);
    }

    FileDirtyPlan { candidate_dirty, newly_sparse }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BS_64K: u32 = 65_536;
    const BS_128K: u32 = 131_072;
    const CLUS_4K: u64 = 4_096;

    fn bits(mask: &BlockMask) -> Vec<u64> {
        mask.iter_set().collect()
    }

    #[test]
    fn four_kib_clusters_and_misaligned_lcns_straddling_64k_boundaries() {
        let file_size = 4 * u64::from(BS_64K);
        let extents = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: 32, lcn: Some(15) },
            RetrievalExtent { vcn_start: 32, cluster_count: 32, lcn: Some(160) },
        ];

        // Dirty vol block 0 -> only file block 0.
        let mut vol = BlockMask::empty(32);
        vol.set(0);
        let p0 = intersect_extents_with_dirty_bitmap(
            file_size, file_size, BS_64K, CLUS_4K, &extents, &extents, file_size, &vol,
        );
        assert_eq!(bits(&p0.candidate_dirty), vec![0]);
        assert!(!p0.newly_sparse.has_any_set());

        // Dirty vol block 1 -> straddles file blocks 0 and 1.
        let mut vol = BlockMask::empty(32);
        vol.set(1);
        let p1 = intersect_extents_with_dirty_bitmap(
            file_size, file_size, BS_64K, CLUS_4K, &extents, &extents, file_size, &vol,
        );
        assert_eq!(bits(&p1.candidate_dirty), vec![0, 1]);
        assert!(!p1.newly_sparse.has_any_set());

        // Dirty vol block 2 + vol block 11 -> file blocks 1 and 3.
        let mut vol = BlockMask::empty(32);
        vol.set(2);
        vol.set(11);
        let p2 = intersect_extents_with_dirty_bitmap(
            file_size, file_size, BS_64K, CLUS_4K, &extents, &extents, file_size, &vol,
        );
        assert_eq!(bits(&p2.candidate_dirty), vec![1, 3]);
        assert!(!p2.newly_sparse.has_any_set());

        // 128 KiB file block size with dirty vol block 2 + 11 -> file blocks 0 and 1.
        let p128 = intersect_extents_with_dirty_bitmap(
            file_size, file_size, BS_128K, CLUS_4K, &extents, &extents, file_size, &vol,
        );
        assert_eq!(bits(&p128.candidate_dirty), vec![0, 1]);
        assert!(!p128.newly_sparse.has_any_set());
    }

    #[test]
    fn sparse_holes_partial_sparse_blocks_and_newly_punched_holes() {
        let file_size = 5 * u64::from(BS_64K);
        let prev_all_alloc = vec![RetrievalExtent { vcn_start: 0, cluster_count: 80, lcn: Some(32) }];
        let extents = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: 16, lcn: Some(32) },
            RetrievalExtent { vcn_start: 16, cluster_count: 24, lcn: None },
            RetrievalExtent { vcn_start: 40, cluster_count: 8, lcn: Some(80) },
            RetrievalExtent { vcn_start: 48, cluster_count: 16, lcn: None },
        ];

        // Unchanged sparse holes incur zero `newly_sparse` work; partially sparse block 2 is hash-checked.
        let clean = BlockMask::empty(16);
        let p_clean = intersect_extents_with_dirty_bitmap(
            file_size, file_size, BS_64K, CLUS_4K, &extents, &extents, file_size, &clean,
        );
        assert_eq!(bits(&p_clean.candidate_dirty), vec![2]);
        assert!(!p_clean.newly_sparse.has_any_set());

        // Punching previously allocated blocks [1, 3, 4] marks only those blocks as `newly_sparse`.
        let p_punched = intersect_extents_with_dirty_bitmap(
            file_size,
            file_size,
            BS_64K,
            CLUS_4K,
            &extents,
            &prev_all_alloc,
            file_size,
            &clean,
        );
        assert_eq!(bits(&p_punched.candidate_dirty), vec![2]);
        assert_eq!(bits(&p_punched.newly_sparse), vec![1, 3, 4]);

        let mut dirty = BlockMask::empty(16);
        dirty.set(2);
        dirty.set(5);
        let p_dirty = intersect_extents_with_dirty_bitmap(
            file_size, file_size, BS_64K, CLUS_4K, &extents, &extents, file_size, &dirty,
        );
        assert_eq!(bits(&p_dirty.candidate_dirty), vec![0, 2]);
        assert!(!p_dirty.newly_sparse.has_any_set());
    }

    #[test]
    fn file_growth_across_partial_tail_and_zero_byte_file() {
        let prev_size = u64::from(BS_64K) + 4_096;
        let new_size = 4 * u64::from(BS_64K) + 1_000;
        let prev_extents = vec![RetrievalExtent { vcn_start: 0, cluster_count: 17, lcn: Some(16) }];
        let extents = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: 48, lcn: Some(16) },
            RetrievalExtent { vcn_start: 48, cluster_count: 16, lcn: None },
            RetrievalExtent { vcn_start: 64, cluster_count: 1, lcn: Some(128) },
        ];
        let clean = BlockMask::empty(16);
        let plan = intersect_extents_with_dirty_bitmap(
            new_size,
            prev_size,
            BS_64K,
            CLUS_4K,
            &extents,
            &prev_extents,
            new_size,
            &clean,
        );
        assert_eq!(bits(&plan.candidate_dirty), vec![1, 2, 4]);
        assert!(!plan.newly_sparse.has_any_set());

        // Exact block-aligned prev_size does NOT force-mark block 0 when clean and LCN unchanged.
        let aligned_prev = u64::from(BS_64K);
        let aligned_prev_extents = vec![RetrievalExtent { vcn_start: 0, cluster_count: 16, lcn: Some(16) }];
        let plan_aligned = intersect_extents_with_dirty_bitmap(
            new_size,
            aligned_prev,
            BS_64K,
            CLUS_4K,
            &extents,
            &aligned_prev_extents,
            new_size,
            &clean,
        );
        assert_eq!(bits(&plan_aligned.candidate_dirty), vec![1, 2, 4]);
        assert!(!plan_aligned.newly_sparse.has_any_set());

        let empty = intersect_extents_with_dirty_bitmap(0, prev_size, BS_64K, CLUS_4K, &[], &prev_extents, 0, &clean);
        assert_eq!(empty, FileDirtyPlan::default());
    }

    #[test]
    fn refs_block_clone_lcn_swap_with_clean_cbt_triggers_candidate_dirty() {
        // 5 * 64 KiB file (80 clusters of 4 KiB). Volume CBT bitmap is completely clean (all 0s),
        // simulating ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` remapping VCNs to clean source LCNs.
        let file_size = 5 * u64::from(BS_64K);
        let prev_extents = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: 64, lcn: Some(100) },
            RetrievalExtent { vcn_start: 64, cluster_count: 16, lcn: None },
        ];
        // - VCN 0..15:  unchanged (LCN 100..115), split descriptor must not false-positive
        // - VCN 15..17: swapped to clean LCN 500..502 -> straddles blocks 0 and 1
        // - VCN 17..32: unchanged (LCN 117..132)
        // - VCN 32..48: unchanged (LCN 132..148)
        // - VCN 48..64: swapped to clean LCN 700..716 -> block 3
        // - VCN 64..80: previously sparse, now cloned to clean LCN 900..916 -> block 4
        let curr_extents = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: 15, lcn: Some(100) },
            RetrievalExtent { vcn_start: 15, cluster_count: 2, lcn: Some(500) },
            RetrievalExtent { vcn_start: 17, cluster_count: 15, lcn: Some(117) },
            RetrievalExtent { vcn_start: 32, cluster_count: 16, lcn: Some(132) },
            RetrievalExtent { vcn_start: 48, cluster_count: 16, lcn: Some(700) },
            RetrievalExtent { vcn_start: 64, cluster_count: 16, lcn: Some(900) },
        ];
        let clean = BlockMask::empty(128);
        let plan = intersect_extents_with_dirty_bitmap(
            file_size,
            file_size,
            BS_64K,
            CLUS_4K,
            &curr_extents,
            &prev_extents,
            file_size,
            &clean,
        );
        assert_eq!(bits(&plan.candidate_dirty), vec![0, 1, 3, 4]);
        assert!(!plan.newly_sparse.has_any_set());
    }

    #[test]
    fn valid_data_length_below_file_size_routes_post_vdl_to_newly_sparse_and_boundary_to_candidate() {
        // 5 * 64 KiB file with identical clean LCNs and an all-zero CBT bitmap, after NTFS/ReFS
        // truncate + re-extend reusing clean clusters without TRIM (`VDL = 1 * 64 KiB + 4 KiB`).
        let file_size = 5 * u64::from(BS_64K);
        let vdl = u64::from(BS_64K) + CLUS_4K;
        let extents = vec![RetrievalExtent { vcn_start: 0, cluster_count: 80, lcn: Some(200) }];
        let clean = BlockMask::empty(64);

        let plan =
            intersect_extents_with_dirty_bitmap(file_size, file_size, BS_64K, CLUS_4K, &extents, &extents, vdl, &clean);
        // Block 0: completely below VDL and clean -> skipped.
        // Block 1: straddles VDL (4 KiB valid + 60 KiB post-VDL zero) -> candidate_dirty.
        // Blocks 2, 3, 4: previously valid, now post-VDL -> newly_sparse (server non-zero blocks get Discard).
        assert_eq!(bits(&plan.candidate_dirty), vec![1]);
        assert_eq!(bits(&plan.newly_sparse), vec![2, 3, 4]);

        // Subsequent idle run at the same VDL skips already-post-VDL blocks 2, 3, 4.
        let plan_repeat =
            intersect_extents_with_dirty_bitmap(file_size, vdl, BS_64K, CLUS_4K, &extents, &extents, vdl, &clean);
        assert_eq!(bits(&plan_repeat.candidate_dirty), vec![1]);
        assert!(!plan_repeat.newly_sparse.has_any_set());

        // VDL == 0 routes every previously-valid block of a non-empty file to newly_sparse.
        let plan_zero_vdl =
            intersect_extents_with_dirty_bitmap(file_size, file_size, BS_64K, CLUS_4K, &extents, &extents, 0, &clean);
        assert!(!plan_zero_vdl.candidate_dirty.has_any_set());
        assert_eq!(bits(&plan_zero_vdl.newly_sparse), vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn persisted_extent_map_compact_binary_roundtrip_and_corruption_rejection() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let state_dir = std::env::temp_dir().join(format!("strata-extmap-test-{}", hex::encode(rnd)));

        assert_eq!(PersistedExtentMap::load(&state_dir, "vmimg").unwrap(), None);

        let map = PersistedExtentMap {
            head_snapshot: "strata-20261225T100000Z-g4".into(),
            continuity_id: [0xAB; 16],
            cluster_size: CLUS_4K,
            file_size: 4 * u64::from(BS_64K),
            valid_data_length: 2 * u64::from(BS_64K) + 4_096,
            extents: vec![
                RetrievalExtent { vcn_start: 0, cluster_count: 16, lcn: Some(400) },
                RetrievalExtent { vcn_start: 16, cluster_count: 16, lcn: None },
                RetrievalExtent { vcn_start: 32, cluster_count: 32, lcn: Some(900) },
            ],
        };

        map.save_atomic(&state_dir, "vmimg").unwrap();
        let loaded = PersistedExtentMap::load(&state_dir, "vmimg").unwrap().unwrap();
        assert_eq!(loaded, map);

        // Tampering with a single byte must fail checksum validation.
        let path = extent_map_path(&state_dir, "vmimg").unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            bytes.len(),
            EXTENT_MAP_HEADER_LEN + map.head_snapshot.len() + 3 * EXTENT_MAP_ENTRY_LEN + EXTENT_MAP_CHECKSUM_LEN
        );
        bytes[40] ^= 0x01;
        assert!(PersistedExtentMap::decode(&bytes).is_err());

        // Truncated buffer and bad magic must fail cleanly.
        assert!(PersistedExtentMap::decode(&bytes[..32]).is_err());
        bytes[0] = b'X';
        assert!(PersistedExtentMap::decode(&bytes).is_err());

        // Invalid source names (path traversal) are rejected.
        assert!(extent_map_path(&state_dir, "../escape").is_err());

        delete_extent_map(&state_dir, "vmimg");
        assert_eq!(PersistedExtentMap::load(&state_dir, "vmimg").unwrap(), None);
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
