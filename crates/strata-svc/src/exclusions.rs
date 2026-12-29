//! Sub-64 KiB cluster-level exclusion masking, symmetric-difference CBT block marking,
//! `FilesNotToSnapshot` rule parsing, and compact binary persistence (`exclusions.vol.<source>.bin`
//! / `exclusions.disk.<source>.<part>.bin`).
//!
//! Excluded file extents are normalized into sorted, merged, disjoint byte ranges clipped to
//! `0..logical_size`. Blocks completely covered by a single merged range are skipped on disk
//! (`is_full_skip` / `clear_full_skip_blocks`), while blocks sharing a 64 KiB slot with live
//! user clusters zero only overlapping sub-slices in-place (`mask_range`).
//!
//! On-disk layout of `exclusions.{vol.<source>,disk.<source>.<part>}.bin` (little-endian):
//! - `[0..8]`:   magic `"STRATAXM"`
//! - `[8..12]`:  version (`1`)
//! - `[12..16]`: `head_snapshot` UTF-8 byte length (`1..=SNAP_MAX`)
//! - `[16..32]`: `continuity_id` (`[u8; 16]`, non-zero)
//! - `[32..40]`: `logical_size` (`u64`)
//! - `[40..44]`: `range_count` (`u32`, `<= MAX_PERSISTED_EXCLUSION_RANGES`)
//! - `[44..48]`: `reserved` (`0`)
//! - `[48..48 + snap_len]`: `head_snapshot` UTF-8 bytes
//! - next `range_count * 16` bytes: sorted, strictly disjoint `(start: u64, end: u64)` ranges
//!   with `start < end <= logical_size` and `prev_end < next_start`
//! - trailing 16 bytes: `canonical_hash` (XXH3-128) over all preceding bytes

use std::io::ErrorKind;
use std::ops::Range;
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use strata_blockio::hash::canonical_hash;
use strata_proto::names::{check_name, valid_name};

use crate::bitmap::BlockMask;
#[cfg(not(windows))]
use crate::config::atomic_write_bytes;
use crate::ipc::SNAP_MAX;

/// Volume-relative paths excluded by default in addition to `$BadClus:$Bad` (queried via the
/// volume handle) and `HKLM\SYSTEM\CurrentControlSet\Control\BackupRestore\FilesNotToSnapshot`.
pub const BUILTIN_VOLUME_EXCLUSIONS: &[&str] = &[
    r"pagefile.sys",
    r"swapfile.sys",
    r"hiberfil.sys",
    r"DumpStack.log.tmp",
    r"Memory.dmp",
    r"Windows\Memory.dmp",
    r"System Volume Information\*{3808876b-c176-4e48-b7ae-04046e6cc752}",
];

// Bound built-in and optional exclusion extent collection so heavily fragmented files or
// user-writable directories cannot stall an open VSS snapshot or spike RAM (~16 MiB at 1M ranges).
pub const MAX_BUILTIN_EXCLUSION_RANGES: usize = 1_000_000;
pub const MAX_EXCLUSION_RANGES: usize = 1_000_000;
// Covers `MAX_BUILTIN_EXCLUSION_RANGES + MAX_EXCLUSION_RANGES` plus 2M headroom for `$BadClus:$Bad`
// (~64 MiB max on load at 16 bytes/range).
pub const MAX_PERSISTED_EXCLUSION_RANGES: usize = MAX_BUILTIN_EXCLUSION_RANGES + MAX_EXCLUSION_RANGES + 2_000_000;

const EXCLUSION_MAP_MAGIC: [u8; 8] = *b"STRATAXM";
const EXCLUSION_MAP_VERSION: u32 = 1;
const EXCLUSION_MAP_HEADER_LEN: usize = 48;
const EXCLUSION_MAP_ENTRY_LEN: usize = 16;
const EXCLUSION_MAP_CHECKSUM_LEN: usize = 16;
const MAX_STATE_DIR_SCAN_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExclusionSet {
    ranges: Vec<Range<u64>>,
}

impl ExclusionSet {
    pub fn empty() -> Self {
        Self { ranges: Vec::new() }
    }

    pub fn from_ranges(ranges: impl IntoIterator<Item = Range<u64>>, logical_size: u64) -> Self {
        let mut clipped: Vec<Range<u64>> = ranges
            .into_iter()
            .filter_map(|r| {
                let start = r.start.min(logical_size);
                let end = r.end.min(logical_size);
                (start < end).then_some(start..end)
            })
            .collect();
        clipped.sort_unstable_by_key(|r| (r.start, r.end));

        let mut merged: Vec<Range<u64>> = Vec::with_capacity(clipped.len());
        for r in clipped {
            if let Some(last) = merged.last_mut()
                && r.start <= last.end
            {
                last.end = last.end.max(r.end);
                continue;
            }
            merged.push(r);
        }
        Self { ranges: merged }
    }

    pub fn ranges(&self) -> &[Range<u64>] {
        &self.ranges
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn is_full_skip(&self, block_start: u64, block_len: u64) -> bool {
        if self.ranges.is_empty() || block_len == 0 {
            return false;
        }
        let Some(block_end) = block_start.checked_add(block_len) else {
            return false;
        };
        let idx = self.ranges.partition_point(|r| r.end <= block_start);
        self.ranges.get(idx).is_some_and(|r| r.start <= block_start && r.end >= block_end)
    }

    pub fn mask_range(&self, byte_offset: u64, buf: &mut [u8]) {
        if self.ranges.is_empty() || buf.is_empty() {
            return;
        }
        let end = byte_offset.saturating_add(buf.len() as u64);
        let mut idx = self.ranges.partition_point(|r| r.end <= byte_offset);
        while let Some(r) = self.ranges.get(idx) {
            if r.start >= end {
                break;
            }
            let ov_start = r.start.max(byte_offset);
            let ov_end = r.end.min(end);
            buf[(ov_start - byte_offset) as usize..(ov_end - byte_offset) as usize].fill(0);
            idx += 1;
        }
    }

    pub fn clear_full_skip_blocks(&self, mask: &mut BlockMask, block_size: u32, logical_size: u64) {
        if self.ranges.is_empty() || block_size == 0 || logical_size == 0 {
            return;
        }
        let bs = u64::from(block_size);
        let last_blk = (logical_size - 1) / bs;
        for r in &self.ranges {
            let first_full = r.start.div_ceil(bs);
            let end_full = r.end / bs;
            if first_full < end_full {
                mask.clear_range(first_full, end_full);
            }
            if r.end == logical_size && r.start <= last_blk * bs {
                mask.clear(last_blk);
            }
        }
    }

    pub fn mark_symmetric_diff_blocks(&self, other: &Self, block_size: u32, dirty_blocks: &mut BlockMask) {
        if block_size == 0 || dirty_blocks.is_empty() {
            return;
        }
        let bs = u64::from(block_size);
        let mut mark_bytes = |start: u64, end: u64| {
            if start < end {
                dirty_blocks.set_range(start / bs, end.div_ceil(bs));
            }
        };

        let mut ai = self.ranges.iter();
        let mut bi = other.ranges.iter();
        let mut cur_a = ai.next().cloned();
        let mut cur_b = bi.next().cloned();

        while let (Some(ra), Some(rb)) = (cur_a.as_mut(), cur_b.as_mut()) {
            if ra.end <= rb.start {
                mark_bytes(ra.start, ra.end);
                cur_a = ai.next().cloned();
            } else if rb.end <= ra.start {
                mark_bytes(rb.start, rb.end);
                cur_b = bi.next().cloned();
            } else {
                if ra.start < rb.start {
                    mark_bytes(ra.start, rb.start);
                } else if rb.start < ra.start {
                    mark_bytes(rb.start, ra.start);
                }
                let ov_end = ra.end.min(rb.end);
                if ra.end == ov_end {
                    cur_a = ai.next().cloned();
                } else {
                    ra.start = ov_end;
                }
                if rb.end == ov_end {
                    cur_b = bi.next().cloned();
                } else {
                    rb.start = ov_end;
                }
            }
        }

        if let Some(ra) = cur_a {
            mark_bytes(ra.start, ra.end);
        }
        for ra in ai {
            mark_bytes(ra.start, ra.end);
        }
        if let Some(rb) = cur_b {
            mark_bytes(rb.start, rb.end);
        }
        for rb in bi {
            mark_bytes(rb.start, rb.end);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionMapKey<'a> {
    Volume { source: &'a str },
    DiskPartition { source: &'a str, part: &'a str },
}

// `.` is disallowed by `strata_proto::names::check_name` (`[a-z0-9][a-z0-9_-]*`) for both source
// and partition names, making `exclusions.vol.<src>.bin` and `exclusions.disk.<src>.<part>.bin`
// strictly injective and collision-free across Volume and Disk namespaces.
fn exclusion_map_file_name(key: ExclusionMapKey<'_>) -> anyhow::Result<String> {
    match key {
        ExclusionMapKey::Volume { source } => {
            check_name("source", source).map_err(anyhow::Error::msg)?;
            Ok(format!("exclusions.vol.{source}.bin"))
        }
        ExclusionMapKey::DiskPartition { source, part } => {
            check_name("source", source).map_err(anyhow::Error::msg)?;
            check_name("partition", part).map_err(anyhow::Error::msg)?;
            Ok(format!("exclusions.disk.{source}.{part}.bin"))
        }
    }
}

pub fn exclusion_map_path(state_dir: &Path, key: ExclusionMapKey<'_>) -> anyhow::Result<PathBuf> {
    Ok(state_dir.join(exclusion_map_file_name(key)?))
}

fn parse_disk_exclusion_map_part<'a>(file_name: &'a str, source: &str) -> Option<&'a str> {
    let rest = file_name.strip_prefix("exclusions.disk.")?.strip_suffix(".bin")?;
    let (src, part) = rest.split_once('.')?;
    (src == source && valid_name(part)).then_some(part)
}

#[cfg(windows)]
fn delete_exclusion_leaf_in_dir(dir: &crate::win::VerifiedDir, state_dir: &Path, leaf: &str) {
    if let Err(e) = crate::win::delete_regular_file_in_dir(dir, leaf)
        && e.kind() != ErrorKind::NotFound
    {
        log::warn!("failed to remove stale exclusion map {}: {e}", state_dir.join(leaf).display());
    }
}

#[cfg(not(windows))]
fn delete_exclusion_leaf_in_dir(state_dir: &Path, leaf: &str) {
    let path = state_dir.join(leaf);
    if let Err(e) = std::fs::remove_file(&path)
        && e.kind() != ErrorKind::NotFound
    {
        log::warn!("failed to remove stale exclusion map {}: {e}", path.display());
    }
}

pub fn delete_exclusion_map(state_dir: &Path, key: ExclusionMapKey<'_>) {
    let Ok(leaf) = exclusion_map_file_name(key) else {
        return;
    };
    #[cfg(windows)]
    {
        let dir = match crate::win::dpapi::open_protected_dir_optional(state_dir) {
            Ok(Some(dir)) => dir,
            Ok(None) => return,
            Err(e) => {
                log::warn!(
                    "failed to verify protected directory for stale exclusion map {}: {e:#}",
                    state_dir.join(&leaf).display()
                );
                return;
            }
        };
        delete_exclusion_leaf_in_dir(&dir, state_dir, &leaf);
    }
    #[cfg(not(windows))]
    {
        delete_exclusion_leaf_in_dir(state_dir, &leaf);
    }
}

fn delete_matching_disk_exclusion_maps(
    state_dir: &Path,
    source: &str,
    also_delete_vol: bool,
    keep_part: impl Fn(&str) -> bool,
) {
    if check_name("source", source).is_err() {
        return;
    }
    #[cfg(windows)]
    {
        use std::ops::ControlFlow;
        use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT};

        let dir = match crate::win::dpapi::open_protected_dir_optional(state_dir) {
            Ok(Some(dir)) => dir,
            Ok(None) => return,
            Err(e) => {
                log::warn!(
                    "failed to verify protected directory {} for exclusion map cleanup of {source:?}: {e:#}",
                    state_dir.display()
                );
                return;
            }
        };
        if also_delete_vol {
            delete_exclusion_leaf_in_dir(&dir, state_dir, &format!("exclusions.vol.{source}.bin"));
        }
        let mut to_delete = Vec::new();
        let mut scanned = 0usize;
        if let Err(err) = crate::recovery::for_each_dir_entry_on_handle(
            &dir,
            |e| e,
            |name, attrs| {
                if scanned >= MAX_STATE_DIR_SCAN_ENTRIES {
                    return Ok(ControlFlow::Break(()));
                }
                scanned += 1;
                if (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0
                    && let Some(part) = parse_disk_exclusion_map_part(name, source)
                    && !keep_part(part)
                {
                    to_delete.push(name.to_string());
                }
                Ok(ControlFlow::Continue(()))
            },
        ) {
            log::warn!(
                "failed to enumerate {} for exclusion map cleanup of {source:?}: {}",
                state_dir.display(),
                crate::win::win32_io_error(err)
            );
        }
        for leaf in to_delete {
            delete_exclusion_leaf_in_dir(&dir, state_dir, &leaf);
        }
    }
    #[cfg(not(windows))]
    {
        if also_delete_vol {
            delete_exclusion_leaf_in_dir(state_dir, &format!("exclusions.vol.{source}.bin"));
        }
        let entries = match std::fs::read_dir(state_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return,
            Err(e) => {
                log::warn!("failed to read {} for exclusion map cleanup of {source:?}: {e}", state_dir.display());
                return;
            }
        };
        let mut to_delete = Vec::new();
        for entry in entries.take(MAX_STATE_DIR_SCAN_ENTRIES).flatten() {
            if !entry.file_type().ok().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && let Some(part) = parse_disk_exclusion_map_part(name, source)
                && !keep_part(part)
            {
                to_delete.push(name.to_string());
            }
        }
        for leaf in to_delete {
            delete_exclusion_leaf_in_dir(state_dir, &leaf);
        }
    }
}

pub fn delete_source_exclusion_maps(state_dir: &Path, source: &str) {
    delete_matching_disk_exclusion_maps(state_dir, source, true, |_| false);
}

pub fn prune_disk_exclusion_maps(state_dir: &Path, source: &str, keep_part: impl Fn(&str) -> bool) {
    delete_matching_disk_exclusion_maps(state_dir, source, false, keep_part);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedExclusionMap {
    pub head_snapshot: String,
    pub continuity_id: [u8; 16],
    pub logical_size: u64,
    pub exclusions: ExclusionSet,
}

impl PersistedExclusionMap {
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        let snap_bytes = self.head_snapshot.as_bytes();
        ensure!(
            !snap_bytes.is_empty() && snap_bytes.len() <= SNAP_MAX && !snap_bytes.contains(&0),
            "invalid exclusion map head_snapshot length {}",
            snap_bytes.len()
        );
        ensure!(self.continuity_id != [0u8; 16], "exclusion map continuity_id must be non-zero");

        let ranges = self.exclusions.ranges();
        ensure!(
            ranges.len() <= MAX_PERSISTED_EXCLUSION_RANGES,
            "exclusion range count {} exceeds maximum {MAX_PERSISTED_EXCLUSION_RANGES}",
            ranges.len()
        );
        let range_count = u32::try_from(ranges.len()).context("exclusion range count overflows u32")?;

        let mut prev_end: Option<u64> = None;
        for r in ranges {
            ensure!(r.start < r.end, "exclusion range {:?} must be non-empty", r);
            ensure!(r.end <= self.logical_size, "exclusion range {:?} exceeds logical_size {}", r, self.logical_size);
            if let Some(pe) = prev_end {
                ensure!(pe < r.start, "exclusion ranges must be strictly sorted and disjoint");
            }
            prev_end = Some(r.end);
        }

        let total_len = EXCLUSION_MAP_HEADER_LEN
            .checked_add(snap_bytes.len())
            .and_then(|n| n.checked_add(ranges.len().checked_mul(EXCLUSION_MAP_ENTRY_LEN)?))
            .and_then(|n| n.checked_add(EXCLUSION_MAP_CHECKSUM_LEN))
            .context("exclusion map byte length overflow")?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&EXCLUSION_MAP_MAGIC);
        out.extend_from_slice(&EXCLUSION_MAP_VERSION.to_le_bytes());
        out.extend_from_slice(&(snap_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.continuity_id);
        out.extend_from_slice(&self.logical_size.to_le_bytes());
        out.extend_from_slice(&range_count.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(snap_bytes);

        for r in ranges {
            out.extend_from_slice(&r.start.to_le_bytes());
            out.extend_from_slice(&r.end.to_le_bytes());
        }

        let checksum = canonical_hash(&out);
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> anyhow::Result<Self> {
        let min_len = EXCLUSION_MAP_HEADER_LEN + 1 + EXCLUSION_MAP_CHECKSUM_LEN;
        ensure!(raw.len() >= min_len, "exclusion map truncated ({} bytes)", raw.len());
        ensure!(&raw[0..8] == EXCLUSION_MAP_MAGIC.as_slice(), "invalid exclusion map magic");

        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        ensure!(version == EXCLUSION_MAP_VERSION, "unsupported exclusion map version {version}");

        let body_len = raw.len() - EXCLUSION_MAP_CHECKSUM_LEN;
        let stored_sum: [u8; 16] = raw[body_len..].try_into().unwrap();
        let calc_sum = canonical_hash(&raw[..body_len]);
        ensure!(calc_sum == stored_sum, "exclusion map checksum mismatch");

        let snap_len = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        ensure!(snap_len > 0 && snap_len <= SNAP_MAX, "invalid exclusion map head_snapshot length {snap_len}");

        let continuity_id: [u8; 16] = raw[16..32].try_into().unwrap();
        ensure!(continuity_id != [0u8; 16], "exclusion map continuity_id is all zeros");
        let logical_size = u64::from_le_bytes(raw[32..40].try_into().unwrap());
        let count = u32::from_le_bytes(raw[40..44].try_into().unwrap()) as usize;
        ensure!(
            count <= MAX_PERSISTED_EXCLUSION_RANGES,
            "exclusion map range count {count} exceeds maximum {MAX_PERSISTED_EXCLUSION_RANGES}"
        );
        let reserved = u32::from_le_bytes(raw[44..48].try_into().unwrap());
        ensure!(reserved == 0, "exclusion map reserved header field is non-zero ({reserved})");

        let entries_start = EXCLUSION_MAP_HEADER_LEN + snap_len;
        let expected_body = entries_start
            .checked_add(count.checked_mul(EXCLUSION_MAP_ENTRY_LEN).context("exclusion map body overflow")?)
            .context("exclusion map body overflow")?;
        ensure!(body_len == expected_body, "exclusion map length mismatch: got {body_len}, expected {expected_body}");

        let snap_slice = &raw[EXCLUSION_MAP_HEADER_LEN..entries_start];
        ensure!(!snap_slice.contains(&0), "exclusion map head_snapshot contains NUL");
        let head_snapshot =
            std::str::from_utf8(snap_slice).context("exclusion map head_snapshot is not UTF-8")?.to_string();

        let mut ranges = Vec::with_capacity(count);
        let (chunks, rem) = raw[entries_start..body_len].as_chunks::<EXCLUSION_MAP_ENTRY_LEN>();
        debug_assert!(rem.is_empty());
        let mut prev_end: Option<u64> = None;
        for chunk in chunks {
            let start = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let end = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            ensure!(start < end, "exclusion map range {start}..{end} is empty or inverted");
            ensure!(end <= logical_size, "exclusion map range {start}..{end} exceeds logical_size {logical_size}");
            if let Some(pe) = prev_end {
                ensure!(pe < start, "exclusion map ranges are unsorted, overlapping, or unmerged ({pe} >= {start})");
            }
            prev_end = Some(end);
            ranges.push(start..end);
        }

        Ok(Self { head_snapshot, continuity_id, logical_size, exclusions: ExclusionSet { ranges } })
    }

    pub fn save_atomic(&self, state_dir: &Path, key: ExclusionMapKey<'_>) -> anyhow::Result<()> {
        let leaf = exclusion_map_file_name(key)?;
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

    pub fn load(state_dir: &Path, key: ExclusionMapKey<'_>) -> anyhow::Result<Option<Self>> {
        let path = exclusion_map_path(state_dir, key)?;
        let max_bytes = EXCLUSION_MAP_HEADER_LEN
            + SNAP_MAX
            + MAX_PERSISTED_EXCLUSION_RANGES * EXCLUSION_MAP_ENTRY_LEN
            + EXCLUSION_MAP_CHECKSUM_LEN;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotExclusionRule {
    pub relative_pattern: String,
    pub recursive: bool,
}

/// Case-insensitive `*` and `?` wildcard match using O(n*m) worst-case iterative matching.
pub fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let t: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

fn expand_env_vars<F>(input: &str, expand_env: &F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('%') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('%') else {
            out.push('%');
            out.push_str(after_open);
            return Some(out);
        };
        let var = &after_open[..close];
        if var.is_empty() {
            out.push('%');
        } else {
            let val = expand_env(var)?;
            out.push_str(&val);
        }
        rest = &after_open[close + 1..];
    }
    out.push_str(rest);
    Some(out)
}

fn sanitize_relative_pattern(raw: &str) -> Option<String> {
    let mut segs = Vec::new();
    for seg in raw.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') {
            return None;
        }
        segs.push(seg);
    }
    if segs.is_empty() { None } else { Some(segs.join("\\")) }
}

fn strip_ci_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len()).is_some_and(|h| h.eq_ignore_ascii_case(prefix)).then(|| &s[prefix.len()..])
}

fn resolve_target_relative(path: &str, target_drive: Option<char>) -> Option<String> {
    let norm = path.replace('/', "\\");
    if let Some(rest) = strip_ci_prefix(&norm, "$AllVolumes$") {
        if rest.is_empty() || rest.starts_with('\\') {
            return sanitize_relative_pattern(rest);
        }
        return None;
    }

    // Reject UNC paths (`\\server\share`) and device namespace paths (`\\?\...`).
    if norm.starts_with(r"\\") {
        return None;
    }

    let b = norm.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let drive = (b[0] as char).to_ascii_uppercase();
        let target = target_drive?.to_ascii_uppercase();
        if drive != target {
            return None;
        }
        let rest = &norm[2..];
        if !rest.is_empty() && !rest.starts_with('\\') {
            return None;
        }
        return sanitize_relative_pattern(rest);
    }

    if let Some(rest) = norm.strip_prefix('\\') {
        return sanitize_relative_pattern(rest);
    }

    None
}

/// Parses one `REG_MULTI_SZ` entry from `FilesNotToSnapshot` into volume-relative rules
/// applicable to `target_drive`, expanding `%EnvVar%`, `$AllVolumes$`, `$UserProfile$`,
/// and the optional trailing ` /s` recursive flag.
pub fn parse_files_not_to_snapshot_entry<F>(
    entry: &str,
    target_drive: Option<char>,
    user_profiles: &[String],
    expand_env: F,
) -> Vec<SnapshotExclusionRule>
where
    F: Fn(&str) -> Option<String>,
{
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // Strip trailing ` /s` before normalizing `/` to `\` so the flag is not turned into `\s`.
    let (body, recursive) =
        match trimmed.len().checked_sub(2).and_then(|c| Some((trimmed.get(..c)?, trimmed.get(c..)?))) {
            Some((before, tail)) if tail.eq_ignore_ascii_case("/s") && before.ends_with(char::is_whitespace) => {
                (before.trim_end(), true)
            }
            _ => (trimmed, false),
        };

    let Some(expanded) = expand_env_vars(body, &expand_env) else {
        return Vec::new();
    };
    let norm = expanded.replace('/', "\\");

    if let Some(rest) = strip_ci_prefix(&norm, "$UserProfile$") {
        if !rest.is_empty() && !rest.starts_with('\\') {
            return Vec::new();
        }
        let mut out = Vec::new();
        for profile in user_profiles {
            let joined = format!("{}{}", profile.trim_end_matches(['\\', '/']), rest);
            if let Some(rel) = resolve_target_relative(&joined, target_drive) {
                out.push(SnapshotExclusionRule { relative_pattern: rel, recursive });
            }
        }
        return out;
    }

    match resolve_target_relative(&norm, target_drive) {
        Some(rel) => vec![SnapshotExclusionRule { relative_pattern: rel, recursive }],
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusion_set_merges_masks_and_clears_full_skip_blocks() {
        let bs = 65_536u32;
        let bs_u64 = u64::from(bs);
        let logical_size = 4 * bs_u64 + 8_192;

        // Adjacent 4 KiB clusters covering all of block 0 merge into a full-skip range.
        // Block 1 has two sub-slices (4..8 KiB and 12..16 KiB) leaving user bytes intact.
        // Final tail block 4 (8 KiB) is completely covered past logical_size and clips cleanly.
        let mut ranges: Vec<Range<u64>> = (0..16).map(|i| (i * 4_096)..((i + 1) * 4_096)).collect();
        ranges.push(bs_u64 + 4_096..bs_u64 + 8_192);
        ranges.push(bs_u64 + 12_288..bs_u64 + 16_384);
        ranges.push(4 * bs_u64..4 * bs_u64 + bs_u64);

        let set = ExclusionSet::from_ranges(ranges, logical_size);
        assert_eq!(set.ranges().len(), 4);
        assert!(set.is_full_skip(0, bs_u64));
        assert!(!set.is_full_skip(bs_u64, bs_u64));
        assert!(!set.is_full_skip(2 * bs_u64, bs_u64));
        assert!(set.is_full_skip(4 * bs_u64, 8_192));

        let mut mask = BlockMask::all_allocated(logical_size, bs);
        set.clear_full_skip_blocks(&mut mask, bs, logical_size);
        assert_eq!(mask.iter_set().collect::<Vec<_>>(), vec![1, 2, 3]);

        // Partial tail exclusion must NOT clear the tail block.
        let partial_tail = ExclusionSet::from_ranges(std::iter::once(4 * bs_u64 + 4_096..logical_size), logical_size);
        let mut mask_pt = BlockMask::all_allocated(logical_size, bs);
        partial_tail.clear_full_skip_blocks(&mut mask_pt, bs, logical_size);
        assert!(mask_pt.get(4));

        // Partial mask zeroes only excluded bytes while leaving neighboring clusters untouched.
        let mut buf = vec![0xABu8; bs as usize];
        set.mask_range(bs_u64, &mut buf);
        assert!(buf[..4_096].iter().all(|&b| b == 0xAB));
        assert!(buf[4_096..8_192].iter().all(|&b| b == 0));
        assert!(buf[8_192..12_288].iter().all(|&b| b == 0xAB));
        assert!(buf[12_288..16_384].iter().all(|&b| b == 0));
        assert!(buf[16_384..].iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn parses_files_not_to_snapshot_and_matches_wildcards() {
        let env = |k: &str| match k.to_ascii_uppercase().as_str() {
            "SYSTEMROOT" => Some(r"C:\Windows".to_string()),
            _ => None,
        };
        let profiles = vec![r"C:\Users\Alice".to_string(), r"D:\Users\Bob".to_string()];

        // %SystemRoot% + /s recursive flag on C: (and filtered out on D:).
        let r_c = parse_files_not_to_snapshot_entry(r"%SystemRoot%\Minidump\*.dmp /s", Some('C'), &profiles, env);
        assert_eq!(
            r_c,
            vec![SnapshotExclusionRule { relative_pattern: r"Windows\Minidump\*.dmp".into(), recursive: true }]
        );
        assert!(wildcard_match_ci("*.dmp", "crash1.DMP"));
        assert!(!wildcard_match_ci("*.dmp", "keep.txt"));
        assert!(parse_files_not_to_snapshot_entry(r"%SystemRoot%\Minidump\* /s", Some('D'), &profiles, env).is_empty());

        let non_rec = parse_files_not_to_snapshot_entry(r"C:\Temp\file?.tmp", Some('c'), &profiles, env);
        assert_eq!(
            non_rec,
            vec![SnapshotExclusionRule { relative_pattern: r"Temp\file?.tmp".into(), recursive: false }]
        );
        assert!(wildcard_match_ci("file?.tmp", "FILE1.TMP"));
        assert!(!wildcard_match_ci("file?.tmp", "FILE12.TMP"));

        // $AllVolumes$ applies regardless of target drive letter (including GUID-only volumes).
        let all_vol = parse_files_not_to_snapshot_entry(
            r"$AllVolumes$\System Volume Information\*{3808876b-c176-4e48-b7ae-04046e6cc752}",
            None,
            &profiles,
            env,
        );
        assert_eq!(
            all_vol,
            vec![SnapshotExclusionRule {
                relative_pattern: r"System Volume Information\*{3808876b-c176-4e48-b7ae-04046e6cc752}".into(),
                recursive: false,
            }]
        );
        assert!(wildcard_match_ci(
            "*{3808876b-c176-4e48-b7ae-04046e6cc752}",
            "{abc}{3808876B-C176-4E48-B7AE-04046E6CC752}"
        ));

        // $UserProfile$ expands only profiles residing on the target volume; empty list disables it.
        let up_c =
            parse_files_not_to_snapshot_entry(r"$UserProfile$\AppData\Local\Temp\* /s", Some('C'), &profiles, env);
        assert_eq!(
            up_c,
            vec![SnapshotExclusionRule {
                relative_pattern: r"Users\Alice\AppData\Local\Temp\*".into(),
                recursive: true,
            }]
        );
        assert!(
            parse_files_not_to_snapshot_entry(r"$UserProfile$\AppData\Local\Temp\* /s", Some('C'), &[], env).is_empty()
        );

        // Unknown env var, UNC path, and parent-dir traversal are safely ignored.
        assert!(parse_files_not_to_snapshot_entry(r"%MISSING%\foo\*", Some('C'), &profiles, env).is_empty());
        assert!(parse_files_not_to_snapshot_entry(r"\\server\share\foo\*", Some('C'), &profiles, env).is_empty());
        assert!(parse_files_not_to_snapshot_entry(r"C:\Temp\..\Windows\*", Some('C'), &profiles, env).is_empty());

        // Non-ASCII paths straddling prefix or trailing `/s` byte offsets must not panic.
        assert_eq!(
            parse_files_not_to_snapshot_entry(r"C:\Users\Joé", Some('C'), &profiles, env),
            vec![SnapshotExclusionRule { relative_pattern: r"Users\Joé".into(), recursive: false }]
        );
        assert_eq!(
            parse_files_not_to_snapshot_entry(r"C:\Users\太郎", Some('C'), &profiles, env),
            vec![SnapshotExclusionRule { relative_pattern: r"Users\太郎".into(), recursive: false }]
        );
        assert_eq!(
            parse_files_not_to_snapshot_entry(r"C:\Users\太郎\*.tmp /s", Some('C'), &profiles, env),
            vec![SnapshotExclusionRule { relative_pattern: r"Users\太郎\*.tmp".into(), recursive: true }]
        );
        assert_eq!(
            parse_files_not_to_snapshot_entry(r"C:\Temp\🚀", Some('C'), &profiles, env),
            vec![SnapshotExclusionRule { relative_pattern: r"Temp\🚀".into(), recursive: false }]
        );

        assert!(BUILTIN_VOLUME_EXCLUSIONS.contains(&r"Memory.dmp"));
        assert!(BUILTIN_VOLUME_EXCLUSIONS.contains(&r"Windows\Memory.dmp"));
    }

    #[test]
    fn exclusion_set_symmetric_diff_marks_exact_overlapping_blocks() {
        let bs = 65_536u32;
        let bs_u = u64::from(bs);
        let logical_size = 12 * bs_u + 8_192;
        let n_blocks = 13u64;

        let diff_blocks = |a: &ExclusionSet, b: &ExclusionSet| -> Vec<u64> {
            let mut dirty = BlockMask::empty(n_blocks);
            a.mark_symmetric_diff_blocks(b, bs, &mut dirty);
            dirty.iter_set().collect()
        };

        // Identical non-empty sets (static pagefile/hiberfil) mark zero blocks.
        let base = ExclusionSet::from_ranges(
            [0..bs_u, (2 * bs_u + 4_096)..(3 * bs_u + 4_096), (5 * bs_u)..(7 * bs_u), (12 * bs_u)..logical_size],
            logical_size,
        );
        assert!(diff_blocks(&base, &base).is_empty());
        assert!(diff_blocks(&ExclusionSet::empty(), &ExclusionSet::empty()).is_empty());

        // Removed range, added range, partial shrink/grow, split range, and 4 KiB boundary straddle:
        // - block 0 (0..64K): unchanged -> clean
        // - 2*64K+4K..3*64K+4K -> shrunk to 2*64K+4K..2*64K+60K (uncovers 2*64K+60K..3*64K+4K -> blocks 2, 3)
        // - 5*64K..7*64K -> split to 5*64K..5*64K+4K and 6*64K+60K..7*64K (uncovers middle -> blocks 5, 6)
        // - new range 9*64K-4K..9*64K+4K straddles boundary -> blocks 8, 9
        // - tail block 12 removed -> block 12
        let next = ExclusionSet::from_ranges(
            [
                0..bs_u,
                (2 * bs_u + 4_096)..(2 * bs_u + 61_440),
                (5 * bs_u)..(5 * bs_u + 4_096),
                (6 * bs_u + 61_440)..(7 * bs_u),
                (9 * bs_u - 4_096)..(9 * bs_u + 4_096),
            ],
            logical_size,
        );
        assert_eq!(diff_blocks(&base, &next), vec![2, 3, 5, 6, 8, 9, 12]);
        // Symmetry: `a ^ b == b ^ a`.
        assert_eq!(diff_blocks(&next, &base), vec![2, 3, 5, 6, 8, 9, 12]);

        // Adjacent ranges (`0..4K` vs `4K..8K`) are disjoint in byte space so both lie in `a ^ b`.
        let adj_a = ExclusionSet::from_ranges(std::iter::once(0..4_096), logical_size);
        let adj_b = ExclusionSet::from_ranges(std::iter::once(4_096..8_192), logical_size);
        assert_eq!(diff_blocks(&adj_a, &adj_b), vec![0]);

        // Exact block boundary (`0..64K` vs `64K..128K`) marks blocks 0 and 1, not 2.
        let blk0 = ExclusionSet::from_ranges(std::iter::once(0..bs_u), logical_size);
        let blk1 = ExclusionSet::from_ranges(std::iter::once(bs_u..2 * bs_u), logical_size);
        assert_eq!(diff_blocks(&blk0, &blk1), vec![0, 1]);
    }

    #[test]
    fn persisted_exclusion_map_roundtrip_validation_and_cleanup() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let state_dir = std::env::temp_dir().join(format!("strata-exclmap-test-{}", hex::encode(rnd)));

        // Injectivity: Volume "win-p1" never collides with Disk "win" partition "p1".
        let vol_key = ExclusionMapKey::Volume { source: "win-p1" };
        let disk_key_p1 = ExclusionMapKey::DiskPartition { source: "win", part: "p1" };
        let disk_key_p2 = ExclusionMapKey::DiskPartition { source: "win", part: "p2" };
        let disk_key_sib = ExclusionMapKey::DiskPartition { source: "win-p1", part: "p2" };
        let p_vol = exclusion_map_path(&state_dir, vol_key).unwrap();
        let p_d1 = exclusion_map_path(&state_dir, disk_key_p1).unwrap();
        let p_d2 = exclusion_map_path(&state_dir, disk_key_p2).unwrap();
        let p_ds = exclusion_map_path(&state_dir, disk_key_sib).unwrap();
        assert_eq!(p_vol.file_name().unwrap(), "exclusions.vol.win-p1.bin");
        assert_eq!(p_d1.file_name().unwrap(), "exclusions.disk.win.p1.bin");
        assert_eq!(p_ds.file_name().unwrap(), "exclusions.disk.win-p1.p2.bin");
        assert_ne!(p_vol, p_d1);
        assert_ne!(p_d1, p_d2);
        assert_ne!(p_d2, p_ds);

        // Dots and traversal characters are rejected in source and partition names.
        assert!(exclusion_map_path(&state_dir, ExclusionMapKey::Volume { source: "../escape" }).is_err());
        assert!(exclusion_map_path(&state_dir, ExclusionMapKey::Volume { source: "a.b" }).is_err());
        assert!(
            exclusion_map_path(&state_dir, ExclusionMapKey::DiskPartition { source: "win", part: "p1.bad" }).is_err()
        );

        assert_eq!(PersistedExclusionMap::load(&state_dir, vol_key).unwrap(), None);

        let logical_size = 8 * 65_536u64;
        let map = PersistedExclusionMap {
            head_snapshot: "strata-20261229T000000Z-g5".into(),
            continuity_id: [0xCD; 16],
            logical_size,
            exclusions: ExclusionSet::from_ranges([4_096..65_536, 131_072..196_608], logical_size),
        };
        map.save_atomic(&state_dir, vol_key).unwrap();
        map.save_atomic(&state_dir, disk_key_p1).unwrap();
        map.save_atomic(&state_dir, disk_key_p2).unwrap();
        map.save_atomic(&state_dir, disk_key_sib).unwrap();
        assert_eq!(PersistedExclusionMap::load(&state_dir, vol_key).unwrap().as_ref(), Some(&map));
        assert_eq!(PersistedExclusionMap::load(&state_dir, disk_key_p1).unwrap().as_ref(), Some(&map));

        // Checksum corruption, truncation, and bad magic fail closed.
        let mut raw = std::fs::read(&p_vol).unwrap();
        assert_eq!(
            raw.len(),
            EXCLUSION_MAP_HEADER_LEN
                + map.head_snapshot.len()
                + 2 * EXCLUSION_MAP_ENTRY_LEN
                + EXCLUSION_MAP_CHECKSUM_LEN
        );
        raw[32] ^= 0x01;
        assert!(PersistedExclusionMap::decode(&raw).is_err());
        assert!(PersistedExclusionMap::decode(&raw[..32]).is_err());
        raw[0] = b'X';
        assert!(PersistedExclusionMap::decode(&raw).is_err());

        // Structural validation with freshly signed checksums (exercises decoder invariants directly).
        let build_signed = |snap: &[u8], cid: [u8; 16], lsize: u64, count: u32, reserved: u32, pairs: &[(u64, u64)]| {
            let mut buf = Vec::new();
            buf.extend_from_slice(&EXCLUSION_MAP_MAGIC);
            buf.extend_from_slice(&EXCLUSION_MAP_VERSION.to_le_bytes());
            buf.extend_from_slice(&(snap.len() as u32).to_le_bytes());
            buf.extend_from_slice(&cid);
            buf.extend_from_slice(&lsize.to_le_bytes());
            buf.extend_from_slice(&count.to_le_bytes());
            buf.extend_from_slice(&reserved.to_le_bytes());
            buf.extend_from_slice(snap);
            for &(s, e) in pairs {
                buf.extend_from_slice(&s.to_le_bytes());
                buf.extend_from_slice(&e.to_le_bytes());
            }
            let sum = canonical_hash(&buf);
            buf.extend_from_slice(&sum);
            buf
        };
        let snap = b"strata-test-g1";
        let cid = [0x42; 16];
        // Oversized range_count cap, non-zero reserved, zero continuity_id, empty/inverted/overlapping/adjacent/OOB ranges.
        assert!(
            PersistedExclusionMap::decode(&build_signed(
                snap,
                cid,
                logical_size,
                (MAX_PERSISTED_EXCLUSION_RANGES + 1) as u32,
                0,
                &[],
            ))
            .is_err()
        );
        assert!(PersistedExclusionMap::decode(&build_signed(snap, cid, logical_size, 0, 1, &[])).is_err());
        assert!(PersistedExclusionMap::decode(&build_signed(snap, [0; 16], logical_size, 0, 0, &[])).is_err());
        assert!(
            PersistedExclusionMap::decode(&build_signed(snap, cid, logical_size, 1, 0, &[(8_192, 8_192)])).is_err()
        );
        assert!(
            PersistedExclusionMap::decode(&build_signed(snap, cid, logical_size, 1, 0, &[(8_192, 4_096)])).is_err()
        );
        assert!(
            PersistedExclusionMap::decode(
                &build_signed(snap, cid, logical_size, 2, 0, &[(0, 8_192), (4_096, 12_288)],)
            )
            .is_err()
        );
        assert!(
            PersistedExclusionMap::decode(&build_signed(snap, cid, logical_size, 2, 0, &[(0, 4_096), (4_096, 8_192)],))
                .is_err()
        );
        assert!(
            PersistedExclusionMap::decode(&build_signed(snap, cid, logical_size, 1, 0, &[(0, logical_size + 1)],))
                .is_err()
        );

        // Pruning disk "win" keeping only "p1" removes "win.p2" while preserving "win.p1", "win-p1" vol, and "win-p1.p2".
        prune_disk_exclusion_maps(&state_dir, "win", |p| p == "p1");
        assert!(PersistedExclusionMap::load(&state_dir, disk_key_p1).unwrap().is_some());
        assert!(PersistedExclusionMap::load(&state_dir, disk_key_p2).unwrap().is_none());
        assert!(PersistedExclusionMap::load(&state_dir, vol_key).unwrap().is_some());
        assert!(PersistedExclusionMap::load(&state_dir, disk_key_sib).unwrap().is_some());

        // Deleting all sidecars for "win" leaves "win-p1" volume & disk sidecars intact.
        delete_source_exclusion_maps(&state_dir, "win");
        assert!(PersistedExclusionMap::load(&state_dir, disk_key_p1).unwrap().is_none());
        assert!(PersistedExclusionMap::load(&state_dir, vol_key).unwrap().is_some());
        assert!(PersistedExclusionMap::load(&state_dir, disk_key_sib).unwrap().is_some());

        // Deleting all sidecars for "win-p1" removes both its volume and disk sidecars.
        delete_source_exclusion_maps(&state_dir, "win-p1");
        assert!(PersistedExclusionMap::load(&state_dir, vol_key).unwrap().is_none());
        assert!(PersistedExclusionMap::load(&state_dir, disk_key_sib).unwrap().is_none());

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
