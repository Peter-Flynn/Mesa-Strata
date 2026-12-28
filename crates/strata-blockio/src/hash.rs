//! Canonical XXH3-128 block/group hashing and 64-byte on-disk manifest header layout.
//!
//! Header layout (64 bytes, little-endian):
//! - `0..8`:   magic (`STRATAH0` for L0 `hashes`, `STRATAL1` for L1 `hashes.l1`)
//! - `8..10`:  version (`1`)
//! - `10..12`: flags (`0`)
//! - `12..16`: block_size (power of 2 in `4096..=131072`, default `65536`)
//! - `16..20`: group_blocks (`16`)
//! - `20..24`: reserved (`0`)
//! - `24..32`: logical_size (bytes)
//! - `32..64`: reserved (`0`)
//!
//! `HASH_ZERO` (`[0u8; 16]`) is reserved exclusively for holes and all-zero blocks/groups; a
//! non-zero input whose XXH3-128 collides with `[0u8; 16]` maps to `[1, 0, ..., 0]`.

use crate::{Error, Result};

pub const MIN_BLOCK_SIZE: u32 = 4_096;
pub const DEFAULT_BLOCK_SIZE: u32 = 65_536;
pub const MAX_BLOCK_SIZE: u32 = 131_072;
pub const GROUP_BLOCKS: u32 = 16;
// Kept <= 512 KiB so an Extent frame (payload + per-block hashes + framing) fits inside MAX_MSG (1 MiB).
pub const MAX_EXTENT_BYTES: usize = 512 * 1024;
// Caps per-message client upload Discard span so a single frame cannot stall hole-punching or inflate dirty_l0.
pub const MAX_DISCARD_BYTES: u64 = 64 * 1024 * 1024;
// 64 PiB stays well below i64::MAX so off_t lengths and manifest sizes never overflow.
pub const MAX_BLOCK_SIZE_BYTES: u64 = 1u64 << 56;
// Matches wire HashRange cap (strata_proto::local::MAX_CLIENT_HASH_RANGE: 4096 blocks = 256 groups).
pub const MAX_HASH_RANGE: u32 = 4_096;
// Matches wire BeginBlockRanges cap (strata_proto::local::BLOCK_RANGES_MAX).
pub const MAX_RESTORE_RANGES: usize = 128;
// 4 GiB at 64 KiB (16x above restore_delta's 4,096-block window); caps total blocks per Ranges request.
pub const MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS: u64 = 65_536;
pub const HEADER_LEN: usize = 64;
pub const HASH_LEN: usize = 16;
pub const MAGIC_L0: [u8; 8] = *b"STRATAH0";
pub const MAGIC_L1: [u8; 8] = *b"STRATAL1";
pub const MANIFEST_VERSION: u16 = 1;
pub const HASH_ZERO: [u8; 16] = [0u8; 16];
const HASH_ZERO_COLLISION: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub fn valid_block_size(block_size: u32) -> bool {
    block_size.is_power_of_two() && (MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size)
}

pub fn validate_block_geometry(size_bytes: u64, block_size: u32) -> Result<()> {
    if !valid_block_size(block_size) {
        return Err(Error::InvalidGeometry(format!("invalid block_size {block_size}")));
    }
    if size_bytes > MAX_BLOCK_SIZE_BYTES {
        return Err(Error::InvalidGeometry(format!("size_bytes {size_bytes} exceeds maximum {MAX_BLOCK_SIZE_BYTES}")));
    }
    Ok(())
}

pub fn is_all_zero(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<16>();
    chunks.iter().all(|c| u128::from_ne_bytes(*c) == 0) && rem.iter().all(|&b| b == 0)
}

fn non_zero_xxh3(data: &[u8]) -> [u8; 16] {
    let h = xxhash_rust::xxh3::xxh3_128(data).to_le_bytes();
    if h == HASH_ZERO { HASH_ZERO_COLLISION } else { h }
}

pub fn canonical_hash(data: &[u8]) -> [u8; 16] {
    if is_all_zero(data) {
        return HASH_ZERO;
    }
    non_zero_xxh3(data)
}

pub fn group_hash(block_hashes: &[[u8; 16]]) -> [u8; 16] {
    if block_hashes.iter().all(|h| *h == HASH_ZERO) {
        return HASH_ZERO;
    }
    non_zero_xxh3(block_hashes.as_flattened())
}

pub fn block_count(logical_size: u64, block_size: u32) -> u64 {
    logical_size.div_ceil(block_size as u64)
}

pub fn group_count(n_blocks: u64, group_blocks: u32) -> u64 {
    n_blocks.div_ceil(group_blocks as u64)
}

pub fn block_len(logical_size: u64, block_size: u32, idx: u64) -> usize {
    let bs = block_size as u64;
    let start = idx.saturating_mul(bs);
    if start >= logical_size {
        return 0;
    }
    (logical_size - start).min(bs) as usize
}

pub(crate) fn validate_block_range(
    offset: u64,
    len: u64,
    logical_size: u64,
    block_size: u32,
    what: &str,
) -> Result<(u64, u64)> {
    if !valid_block_size(block_size) {
        return Err(Error::InvalidGeometry(format!("invalid block_size {block_size}")));
    }
    if len == 0 {
        return Err(Error::InvalidGeometry(format!("zero-length {what}")));
    }
    let bs = u64::from(block_size);
    if !offset.is_multiple_of(bs) {
        return Err(Error::InvalidGeometry(format!("unaligned {what} offset {offset} (block_size {bs})")));
    }
    let end = offset.checked_add(len).ok_or_else(|| Error::InvalidGeometry(format!("{what} offset overflow")))?;
    if end > logical_size {
        return Err(Error::InvalidGeometry(format!("{what} end {end} exceeds logical_size {logical_size}")));
    }
    if !len.is_multiple_of(bs) && end != logical_size {
        return Err(Error::InvalidGeometry(format!(
            "unaligned {what} length {len} does not reach logical_size {logical_size}"
        )));
    }
    Ok((offset / bs, len.div_ceil(bs)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestHeader {
    pub magic: [u8; 8],
    pub version: u16,
    pub flags: u16,
    pub block_size: u32,
    pub group_blocks: u32,
    pub logical_size: u64,
}

impl ManifestHeader {
    pub fn new_l0(block_size: u32, group_blocks: u32, logical_size: u64) -> Self {
        Self { magic: MAGIC_L0, version: MANIFEST_VERSION, flags: 0, block_size, group_blocks, logical_size }
    }

    pub fn new_l1(block_size: u32, group_blocks: u32, logical_size: u64) -> Self {
        Self { magic: MAGIC_L1, version: MANIFEST_VERSION, flags: 0, block_size, group_blocks, logical_size }
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..8].copy_from_slice(&self.magic);
        out[8..10].copy_from_slice(&self.version.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.block_size.to_le_bytes());
        out[16..20].copy_from_slice(&self.group_blocks.to_le_bytes());
        out[24..32].copy_from_slice(&self.logical_size.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8; HEADER_LEN]) -> Result<Self> {
        if !is_all_zero(&buf[20..24]) || !is_all_zero(&buf[32..64]) {
            return Err(Error::InvalidHeader("non-zero reserved header bytes"));
        }
        Ok(Self {
            magic: buf[0..8].try_into().unwrap(),
            version: u16::from_le_bytes(buf[8..10].try_into().unwrap()),
            flags: u16::from_le_bytes(buf[10..12].try_into().unwrap()),
            block_size: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            group_blocks: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            logical_size: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
        })
    }

    pub fn validate(&self, expected_magic: [u8; 8]) -> Result<()> {
        if self.magic != expected_magic {
            return Err(Error::InvalidHeader("unexpected manifest magic"));
        }
        if self.version != MANIFEST_VERSION {
            return Err(Error::InvalidHeader("unsupported manifest version"));
        }
        if self.flags != 0 {
            return Err(Error::InvalidHeader("unsupported manifest flags"));
        }
        if !valid_block_size(self.block_size) {
            return Err(Error::InvalidHeader("invalid block_size"));
        }
        if self.group_blocks != GROUP_BLOCKS {
            return Err(Error::InvalidHeader("unsupported group_blocks"));
        }
        if self.logical_size > MAX_BLOCK_SIZE_BYTES {
            return Err(Error::InvalidHeader("logical_size exceeds maximum"));
        }
        Ok(())
    }

    pub fn expected_file_len(&self) -> Result<u64> {
        let n_blocks = block_count(self.logical_size, self.block_size);
        let entries = if self.magic == MAGIC_L0 {
            n_blocks
        } else if self.magic == MAGIC_L1 {
            group_count(n_blocks, self.group_blocks)
        } else {
            return Err(Error::InvalidHeader("unexpected manifest magic"));
        };
        entries
            .checked_mul(HASH_LEN as u64)
            .and_then(|n| n.checked_add(HEADER_LEN as u64))
            .ok_or(Error::InvalidHeader("manifest size overflow"))
    }
}

pub(crate) struct L1HashCache {
    total_groups: u64,
    start: u64,
    buf: Vec<[u8; 16]>,
}

impl L1HashCache {
    pub(crate) fn new(total_groups: u64) -> Self {
        Self { total_groups, start: 0, buf: Vec::new() }
    }

    /// Returns remote L1 hashes for `start_group..start_group + count`, prefetching in
    /// `MAX_HASH_RANGE` (4,096-group = 64 KiB = 4 GiB) chunks to avoid per-window RTTs.
    pub(crate) fn get_range(
        &mut self,
        start_group: u64,
        count: usize,
        mut fetch: impl FnMut(u64, u32) -> Result<Vec<[u8; 16]>>,
    ) -> Result<&[[u8; 16]]> {
        if count == 0 {
            return Ok(&[]);
        }
        let end_group = start_group
            .checked_add(count as u64)
            .ok_or_else(|| Error::InvalidGeometry("L1 group range overflow".into()))?;
        if end_group > self.total_groups {
            return Err(Error::InvalidGeometry(format!(
                "L1 group range {start_group}..{end_group} exceeds total groups {}",
                self.total_groups
            )));
        }
        let cached_end = self.start + self.buf.len() as u64;
        if start_group < self.start || end_group > cached_end {
            if start_group < self.start {
                self.buf.clear();
            } else {
                let keep_from = start_group - self.start;
                if keep_from < self.buf.len() as u64 {
                    self.buf.drain(..keep_from as usize);
                } else {
                    self.buf.clear();
                }
            }
            self.start = start_group;
            while self.start + (self.buf.len() as u64) < end_group {
                let fetch_start = self.start + self.buf.len() as u64;
                let fetch_count = (self.total_groups - fetch_start).min(u64::from(MAX_HASH_RANGE)) as u32;
                let fetched = fetch(fetch_start, fetch_count)?;
                if fetched.len() != fetch_count as usize {
                    return Err(Error::Transport(format!(
                        "truncated L1 HashRangeReply: expected {fetch_count} entries, got {}",
                        fetched.len()
                    )));
                }
                if self.buf.is_empty() {
                    self.buf = fetched;
                } else {
                    self.buf.extend_from_slice(&fetched);
                }
            }
        }
        let off = (start_group - self.start) as usize;
        Ok(&self.buf[off..off + count])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_and_rejection() {
        let hdr = ManifestHeader::new_l0(DEFAULT_BLOCK_SIZE, GROUP_BLOCKS, 70_000);
        let raw = hdr.encode();
        let dec = ManifestHeader::decode(&raw).unwrap();
        assert_eq!(dec, hdr);
        dec.validate(MAGIC_L0).unwrap();
        assert!(dec.validate(MAGIC_L1).is_err());
        assert_eq!(dec.expected_file_len().unwrap(), HEADER_LEN as u64 + 2 * HASH_LEN as u64);

        let mut bad = raw;
        bad[20] = 1;
        assert!(ManifestHeader::decode(&bad).is_err());

        let mut bad_bs = hdr;
        bad_bs.block_size = 12_345;
        assert!(bad_bs.validate(MAGIC_L0).is_err());
    }

    #[test]
    fn zero_hash_tail_len_and_group_hash() {
        assert_eq!(canonical_hash(&[0u8; DEFAULT_BLOCK_SIZE as usize]), HASH_ZERO);
        assert_eq!(canonical_hash(&[]), HASH_ZERO);

        let tail_len = block_len(70_000, DEFAULT_BLOCK_SIZE, 1);
        assert_eq!(tail_len, 4_464);
        assert_eq!(block_len(70_000, DEFAULT_BLOCK_SIZE, 0), DEFAULT_BLOCK_SIZE as usize);
        assert_eq!(block_len(70_000, DEFAULT_BLOCK_SIZE, 2), 0);

        let mut tail = vec![0u8; tail_len];
        tail[tail_len - 1] = 0x5A;
        let h_tail = canonical_hash(&tail);
        assert_ne!(h_tail, HASH_ZERO);

        // Appending zero padding changes the hashed byte length, distinguishing a partial tail from a full block.
        let mut padded = tail.clone();
        padded.resize(DEFAULT_BLOCK_SIZE as usize, 0);
        assert_ne!(canonical_hash(&padded), h_tail);

        assert_eq!(group_hash(&[HASH_ZERO; 16]), HASH_ZERO);
        assert_ne!(group_hash(&[HASH_ZERO, h_tail]), HASH_ZERO);
    }

    #[test]
    fn l1_hash_cache_prefetches_across_boundary_and_rejects_truncation() {
        let total = u64::from(MAX_HASH_RANGE) + 10;
        let mut cache = L1HashCache::new(total);
        let calls = std::cell::RefCell::new(Vec::new());
        let make = |idx: u64| {
            let mut h = [0u8; 16];
            h[..8].copy_from_slice(&idx.to_le_bytes());
            h
        };
        let mut fetch = |start: u64, count: u32| -> Result<Vec<[u8; 16]>> {
            calls.borrow_mut().push((start, count));
            Ok((start..start + u64::from(count)).map(make).collect())
        };

        // First window prefetches full MAX_HASH_RANGE; second stays served from cache.
        let r1 = cache.get_range(0, 8, &mut fetch).unwrap().to_vec();
        let r2 = cache.get_range(8, 8, &mut fetch).unwrap().to_vec();
        assert_eq!(*calls.borrow(), vec![(0, MAX_HASH_RANGE)]);
        assert_eq!(r1[0], make(0));
        assert_eq!(r2[7], make(15));

        // Window straddling the 4096 boundary retains tail entries and fetches only the remaining 10.
        let straddle = u64::from(MAX_HASH_RANGE) - 4;
        let r3 = cache.get_range(straddle, 14, &mut fetch).unwrap().to_vec();
        assert_eq!(*calls.borrow(), vec![(0, MAX_HASH_RANGE), (u64::from(MAX_HASH_RANGE), 10)]);
        assert_eq!(r3.len(), 14);
        assert_eq!(r3[0], make(straddle));
        assert_eq!(r3[13], make(total - 1));

        let mut bad_cache = L1HashCache::new(4);
        let err = bad_cache.get_range(0, 4, |_, _| Ok(vec![[1; 16]; 3])).unwrap_err();
        assert!(matches!(err, Error::Transport(ref m) if m.contains("truncated L1 HashRangeReply")));
    }

    #[test]
    fn validate_block_geometry_enforces_block_size_and_max_size() {
        validate_block_geometry(0, MIN_BLOCK_SIZE).unwrap();
        validate_block_geometry(MAX_BLOCK_SIZE_BYTES, MAX_BLOCK_SIZE).unwrap();

        for bad_bs in [0, MIN_BLOCK_SIZE - 1, 12_345, MAX_BLOCK_SIZE * 2] {
            let err = validate_block_geometry(DEFAULT_BLOCK_SIZE as u64, bad_bs).unwrap_err();
            assert!(matches!(err, Error::InvalidGeometry(ref m) if m.contains("block_size")), "{err:?}");
        }
        let err = validate_block_geometry(MAX_BLOCK_SIZE_BYTES + 1, DEFAULT_BLOCK_SIZE).unwrap_err();
        assert!(
            matches!(err, Error::InvalidGeometry(ref m) if m.contains("size_bytes") && m.contains("exceeds")),
            "{err:?}"
        );
    }
}
