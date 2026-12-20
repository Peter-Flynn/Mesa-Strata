//! Sub-64 KiB cluster-level exclusion masking and `FilesNotToSnapshot` rule parsing.
//!
//! Excluded file extents are normalized into sorted, merged, disjoint byte ranges clipped to
//! `0..logical_size`. Blocks completely covered by a single merged range are skipped on disk
//! (`is_full_skip` / `clear_full_skip_blocks`), while blocks sharing a 64 KiB slot with live
//! user clusters zero only overlapping sub-slices in-place (`mask_range`).

use std::ops::Range;

use crate::bitmap::BlockMask;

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
}
