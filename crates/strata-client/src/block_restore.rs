//! Client-side block restore pipeline (`Full`, `--delta`, and `--replace` + `Rebase`).
//!
//! Every incoming block is verified against its canonical XXH3-128 hash before any byte is
//! written to the target. `--delta` (and `--replace` on an existing target) probes geometry
//! via an empty `Ranges` call, compares L1/L0 manifest hashes in one forward pass, punches
//! holes/zeroes locally for `HASH_ZERO` blocks without requesting them over the network, and
//! requests only differing non-zero block ranges via `RestoreMode::Ranges`.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use rustix::fs::{FallocateFlags, FileType, Mode, OFlags};
use strata_blockio::hash::{
    GROUP_BLOCKS, HASH_ZERO, MAX_EXTENT_BYTES, block_count, block_len, canonical_hash, group_count, group_hash,
    valid_block_size,
};
use strata_blockio::pipe::ReadOp;
use strata_blockio::resync::DEFAULT_WINDOW_BYTES;
use strata_proto::crypto::Role;
use strata_proto::zipc::BLOCK_RANGES_MAX;

use crate::block_backup::remove_stat_cache;
use crate::config::{SourceConfig, SourceTarget};
use crate::ipc::{BlockRestoreMode, CReq, CResp};
use crate::net::NetClient;
use crate::open_helper::block_device_size;
use crate::restore::list_snapshots;

// Linux `<linux/fs.h>` `BLKZEROOUT` = `_IO(0x12, 127)` = `0x127f`, takes `[u64; 2]` (`[offset, len]`).
const BLKZEROOUT_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 127);
const MAX_RESTORE_BUSY_RETRIES: u32 = 20;

pub struct BlockRestoreOpts {
    pub source: String,
    pub snapshot: Option<String>,
    pub target: Option<PathBuf>,
    pub delta: bool,
    pub replace: bool,
    pub yes: bool,
    pub full: bool,
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockRestoreStats {
    pub size_bytes: u64,
    pub block_size: u32,
    pub blocks_written: u64,
    pub blocks_discarded: u64,
    pub blocks_unchanged: u64,
    pub extents_received: u64,
}

fn confirm(prompt: &str, expected: &str) -> anyhow::Result<()> {
    eprint!("{prompt} Type {expected:?} to confirm: ");
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    if line.trim() != expected {
        bail!("not confirmed");
    }
    Ok(())
}

fn pread_padded(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match rustix::io::pread(file, &mut *buf, offset) {
            Ok(0) => {
                buf.fill(0);
                return Ok(());
            }
            Ok(n) => {
                offset += n as u64;
                buf = &mut buf[n..];
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn pwrite_all(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match rustix::io::pwrite(file, buf, offset) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "pwrite returned 0")),
            Ok(n) => {
                offset += n as u64;
                buf = &buf[n..];
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn ioctl_blkzeroout(fd: BorrowedFd<'_>, offset: u64, len: u64) -> rustix::io::Result<()> {
    let range: [u64; 2] = [offset, len];
    // SAFETY: Linux `BLKZEROOUT` (`0x127f`) reads a `[u64; 2]` (`[offset, len]`) pair from the
    // pointer argument on a writable block device fd without writing back to userspace memory.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Setter::<BLKZEROOUT_OPCODE, [u64; 2]>::new(range)) }
}

fn punch_or_zero(file: &File, is_device: bool, offset: u64, len: u64) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    if is_device {
        if offset.is_multiple_of(512) && len.is_multiple_of(512) {
            match ioctl_blkzeroout(file.as_fd(), offset, len) {
                Ok(()) => return Ok(()),
                Err(
                    rustix::io::Errno::OPNOTSUPP
                    | rustix::io::Errno::NOSYS
                    | rustix::io::Errno::INVAL
                    | rustix::io::Errno::NOTTY,
                ) => {}
                Err(e) => return Err(e.into()),
            }
        }
    } else {
        match rustix::fs::fallocate(file, FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE, offset, len) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::OPNOTSUPP | rustix::io::Errno::NOSYS | rustix::io::Errno::INVAL) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let buf_len = usize::try_from(len.min(MAX_EXTENT_BYTES as u64)).unwrap_or(MAX_EXTENT_BYTES);
    let zeros = vec![0u8; buf_len];
    let mut pos = offset;
    let mut rem = len;
    while rem > 0 {
        let n = usize::try_from(rem.min(zeros.len() as u64)).unwrap_or(zeros.len());
        pwrite_all(file, pos, &zeros[..n])?;
        pos += n as u64;
        rem -= n as u64;
    }
    Ok(())
}

struct TargetWriter<'a> {
    file: &'a File,
    is_device: bool,
    size_bytes: u64,
    block_size: u32,
}

impl TargetWriter<'_> {
    fn write_extent(
        &self,
        offset: u64,
        data: &[u8],
        hashes: &[[u8; 16]],
        mut expected_blocks: Option<&mut BTreeMap<u64, [u8; 16]>>,
    ) -> anyhow::Result<u64> {
        let bs = self.block_size as u64;
        let bs_u = self.block_size as usize;
        ensure!(offset.is_multiple_of(bs), "unaligned extent offset {offset} (block_size {bs})");
        let end = offset.checked_add(data.len() as u64).context("extent offset overflow")?;
        ensure!(end <= self.size_bytes, "extent end {end} exceeds image size {}", self.size_bytes);
        if data.is_empty() {
            ensure!(hashes.is_empty(), "empty extent with non-empty hashes");
            return Ok(0);
        }
        ensure!(
            (data.len() as u64).is_multiple_of(bs) || end == self.size_bytes,
            "unaligned extent length {} does not reach image size {}",
            data.len(),
            self.size_bytes
        );
        let n_blocks = (data.len() as u64).div_ceil(bs) as usize;
        ensure!(hashes.len() == n_blocks, "extent hash count {} != block count {n_blocks}", hashes.len());

        let first_block = offset / bs;
        // Verify every block's canonical XXH3-128 before writing any bytes to target.
        for (i, &claimed) in hashes.iter().enumerate() {
            let b = first_block + i as u64;
            let start = i * bs_u;
            let stop = (start + bs_u).min(data.len());
            let actual = canonical_hash(&data[start..stop]);
            if actual != claimed {
                bail!("hash mismatch at block {b} (offset {}): server data failed verification", b * bs);
            }
            if let Some(exp) = expected_blocks.as_deref_mut() {
                let Some(want) = exp.remove(&b) else {
                    bail!("server sent unrequested block {b} during delta restore");
                };
                if actual != want {
                    bail!("hash mismatch at block {b}: received hash differs from snapshot manifest");
                }
            }
        }

        let mut i = 0usize;
        while i < n_blocks {
            if hashes[i] == HASH_ZERO {
                let run_start = i;
                while i < n_blocks && hashes[i] == HASH_ZERO {
                    i += 1;
                }
                let byte_start = run_start * bs_u;
                let byte_end = (i * bs_u).min(data.len());
                punch_or_zero(self.file, self.is_device, offset + byte_start as u64, (byte_end - byte_start) as u64)?;
            } else {
                let run_start = i;
                while i < n_blocks && hashes[i] != HASH_ZERO {
                    i += 1;
                }
                let byte_start = run_start * bs_u;
                let byte_end = (i * bs_u).min(data.len());
                pwrite_all(self.file, offset + byte_start as u64, &data[byte_start..byte_end])?;
            }
        }
        Ok(n_blocks as u64)
    }

    fn apply_discard(
        &self,
        offset: u64,
        len: u64,
        expected_blocks: Option<&mut BTreeMap<u64, [u8; 16]>>,
    ) -> anyhow::Result<u64> {
        let bs = self.block_size as u64;
        ensure!(offset.is_multiple_of(bs), "unaligned discard offset {offset}");
        let end = offset.checked_add(len).context("discard offset overflow")?;
        ensure!(end <= self.size_bytes, "discard end {end} exceeds image size {}", self.size_bytes);
        if len == 0 {
            return Ok(0);
        }
        ensure!(
            len.is_multiple_of(bs) || end == self.size_bytes,
            "unaligned discard length {len} does not reach image size {}",
            self.size_bytes
        );
        let first_block = offset / bs;
        let n_blocks = len.div_ceil(bs);
        if let Some(exp) = expected_blocks {
            for i in 0..n_blocks {
                let b = first_block + i;
                match exp.remove(&b) {
                    Some(h) if h == HASH_ZERO => {}
                    Some(_) => bail!("server discarded non-zero block {b} during delta restore"),
                    None => bail!("server sent unrequested discard for block {b}"),
                }
            }
        }
        punch_or_zero(self.file, self.is_device, offset, len)?;
        Ok(n_blocks)
    }
}

fn start_restore_stream(
    net: &NetClient,
    source: &str,
    snapshot: &str,
    mode: BlockRestoreMode,
) -> anyhow::Result<(u64, u32, OwnedFd)> {
    let req = CReq::StartBlockRestore { source: source.to_string(), snapshot: snapshot.to_string(), mode };
    for attempt in 0..=MAX_RESTORE_BUSY_RETRIES {
        match net.call_with_fd(&req, None)? {
            (CResp::BlockRestoreReady { size_bytes, block_size }, Some(fd)) => {
                ensure!(valid_block_size(block_size), "server sent invalid block_size {block_size}");
                return Ok((size_bytes, block_size, fd));
            }
            (CResp::BlockRestoreReady { .. }, None) => {
                bail!("network half returned BlockRestoreReady without pipe fd")
            }
            (CResp::Busy { retry_after_ms }, _) if attempt < MAX_RESTORE_BUSY_RETRIES => {
                let base_ms = (250u64 << attempt.min(5)).min(5_000).min(u64::from(retry_after_ms.max(50)));
                let jitter = strata_proto::crypto::random32()[0] as f64 / 255.0 * 0.25;
                let wait = Duration::from_secs_f64(base_ms as f64 / 1000.0 * (1.0 + jitter));
                log::info!("server busy during restore; retrying in {:.0?} (attempt {})", wait, attempt + 1);
                std::thread::sleep(wait);
            }
            (CResp::Busy { .. }, _) => bail!("server stayed busy during restore"),
            (CResp::Error { code, message }, _) => bail!("server: {code:?}: {message}"),
            (other, _) => bail!("unexpected reply to StartBlockRestore: {other:?}"),
        }
    }
    unreachable!()
}

fn finish_restore_stream(net: &NetClient, pipe: File, saw_done: bool) -> anyhow::Result<()> {
    drop(pipe);
    match net.recv()? {
        CResp::Restored if saw_done => Ok(()),
        CResp::Restored => bail!("restore stream ended before Done marker"),
        CResp::Error { code, message } => bail!("server restore failed: {code:?}: {message}"),
        other => bail!("unexpected reply finishing block restore: {other:?}"),
    }
}

fn open_device_rw(path: &Path, required_size: u64) -> anyhow::Result<File> {
    let fd = rustix::fs::open(path, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
        .map_err(io::Error::from)
        .with_context(|| format!("opening block device {}", path.display()))?;
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    ensure!(FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice, "{} is not a block device", path.display());
    let dev_size = block_device_size(fd.as_fd())?;
    ensure!(
        dev_size >= required_size,
        "target block device {} ({dev_size} bytes) is smaller than snapshot ({required_size} bytes)",
        path.display()
    );
    Ok(File::from(fd))
}

fn temp_sibling_path(target: &Path) -> anyhow::Result<PathBuf> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("strata");
    let rnd = strata_proto::crypto::random32();
    let tag = format!("{:02x}{:02x}{:02x}{:02x}", rnd[0], rnd[1], rnd[2], rnd[3]);
    Ok(parent.join(format!(".{name}.strata-restore-{tag}.tmp")))
}

struct TempCleanup(Option<PathBuf>);
impl Drop for TempCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn restore_full(
    net: &NetClient,
    source: &str,
    snapshot: &str,
    target_path: &Path,
    is_device: bool,
    atomic_sibling: bool,
) -> anyhow::Result<BlockRestoreStats> {
    let (size_bytes, block_size, pipe_r) = start_restore_stream(net, source, snapshot, BlockRestoreMode::Full)?;
    let mut pipe = File::from(pipe_r);

    let (file, mut cleanup, final_rename) = if is_device {
        (open_device_rw(target_path, size_bytes)?, TempCleanup(None), None)
    } else if atomic_sibling {
        let tmp = temp_sibling_path(target_path)?;
        let mode = std::fs::metadata(target_path)
            .ok()
            .map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777)
            .unwrap_or(0o600);
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        rustix::fs::ftruncate(&f, size_bytes).map_err(io::Error::from)?;
        (f, TempCleanup(Some(tmp.clone())), Some(tmp))
    } else {
        if let Some(parent) = target_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(target_path)
            .with_context(|| format!("creating {}", target_path.display()))?;
        rustix::fs::ftruncate(&f, size_bytes).map_err(io::Error::from)?;
        (f, TempCleanup(None), None)
    };

    let writer = TargetWriter { file: &file, is_device, size_bytes, block_size };
    let mut stats = BlockRestoreStats { size_bytes, block_size, ..Default::default() };
    let mut saw_done = false;
    loop {
        match ReadOp::read_from(&mut pipe)? {
            Some(ReadOp::Extent { offset, hashes, data }) => {
                let n = writer.write_extent(offset, &data, &hashes, None)?;
                stats.blocks_written += n;
                stats.extents_received += 1;
            }
            Some(ReadOp::Discard { offset, len }) => {
                let n = writer.apply_discard(offset, len, None)?;
                stats.blocks_discarded += n;
            }
            Some(ReadOp::Done) => {
                saw_done = true;
                break;
            }
            None => break,
        }
    }
    finish_restore_stream(net, pipe, saw_done)?;

    if !is_device {
        rustix::fs::ftruncate(&file, size_bytes).map_err(io::Error::from)?;
    }
    file.sync_data()?;
    drop(file);
    if let Some(tmp) = final_rename {
        std::fs::rename(&tmp, target_path)
            .with_context(|| format!("renaming {} to {}", tmp.display(), target_path.display()))?;
        cleanup.0 = None;
    }
    Ok(stats)
}

fn fetch_delta_ranges(
    net: &NetClient,
    source: &str,
    snapshot: &str,
    writer: &TargetWriter<'_>,
    diff_ranges: &mut Vec<(u64, u32)>,
    expected_blocks: &mut BTreeMap<u64, [u8; 16]>,
    stats: &mut BlockRestoreStats,
) -> anyhow::Result<()> {
    if diff_ranges.is_empty() {
        ensure!(expected_blocks.is_empty(), "expected_blocks non-empty with no diff ranges");
        return Ok(());
    }
    for chunk in diff_ranges.chunks(BLOCK_RANGES_MAX) {
        let (got_sz, got_bs, pipe_r) =
            start_restore_stream(net, source, snapshot, BlockRestoreMode::Ranges { ranges: chunk.to_vec() })?;
        ensure!(
            got_sz == writer.size_bytes && got_bs == writer.block_size,
            "snapshot geometry changed mid-restore ({got_sz}/{got_bs} vs {}/{})",
            writer.size_bytes,
            writer.block_size
        );
        let mut pipe = File::from(pipe_r);
        let mut saw_done = false;
        loop {
            match ReadOp::read_from(&mut pipe)? {
                Some(ReadOp::Extent { offset, hashes, data }) => {
                    let n = writer.write_extent(offset, &data, &hashes, Some(expected_blocks))?;
                    stats.blocks_written += n;
                    stats.extents_received += 1;
                }
                Some(ReadOp::Discard { offset, len }) => {
                    let n = writer.apply_discard(offset, len, Some(expected_blocks))?;
                    stats.blocks_discarded += n;
                }
                Some(ReadOp::Done) => {
                    saw_done = true;
                    break;
                }
                None => break,
            }
        }
        finish_restore_stream(net, pipe, saw_done)?;
    }
    ensure!(
        expected_blocks.is_empty(),
        "server omitted {} requested block(s) during delta restore",
        expected_blocks.len()
    );
    diff_ranges.clear();
    Ok(())
}

fn restore_delta(
    net: &NetClient,
    source: &str,
    snapshot: &str,
    target_path: &Path,
    is_device: bool,
) -> anyhow::Result<BlockRestoreStats> {
    // Empty `Ranges` probes exact `(size_bytes, block_size)` and warms the server's cached RO clone.
    let (size_bytes, block_size, probe_fd) =
        start_restore_stream(net, source, snapshot, BlockRestoreMode::Ranges { ranges: Vec::new() })?;
    let mut probe_pipe = File::from(probe_fd);
    let mut saw_done = false;
    while let Some(op) = ReadOp::read_from(&mut probe_pipe)? {
        if matches!(op, ReadOp::Done) {
            saw_done = true;
            break;
        }
    }
    finish_restore_stream(net, probe_pipe, saw_done)?;

    let file = if is_device {
        open_device_rw(target_path, size_bytes)?
    } else {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(target_path)
            .with_context(|| format!("opening {}", target_path.display()))?
    };

    let local_size =
        if is_device { size_bytes } else { rustix::fs::fstat(&file).map_err(io::Error::from)?.st_size.max(0) as u64 };
    if !is_device && local_size < size_bytes {
        rustix::fs::ftruncate(&file, size_bytes).map_err(io::Error::from)?;
    }

    let writer = TargetWriter { file: &file, is_device, size_bytes, block_size };
    let mut stats = BlockRestoreStats { size_bytes, block_size, ..Default::default() };
    let bs = block_size as u64;
    let bs_u = block_size as usize;
    let gb = GROUP_BLOCKS as u64;
    let group_bytes = bs_u * GROUP_BLOCKS as usize;
    let n_blocks = block_count(size_bytes, block_size);
    let n_groups = group_count(n_blocks, GROUP_BLOCKS);

    let mut diff_ranges: Vec<(u64, u32)> = Vec::new();
    let mut expected_blocks: BTreeMap<u64, [u8; 16]> = BTreeMap::new();

    if size_bytes > 0 {
        let win_groups = (DEFAULT_WINDOW_BYTES / group_bytes).max(1) as u64;
        let win_bytes_max =
            usize::try_from(win_groups.saturating_mul(group_bytes as u64).min(size_bytes)).unwrap_or(usize::MAX);
        let mut window = vec![0u8; win_bytes_max];
        let mut local_l0: Vec<[u8; 16]> = Vec::new();
        let mut local_l1: Vec<[u8; 16]> = Vec::new();

        let mut win_start_g = 0u64;
        while win_start_g < n_groups {
            let win_end_g = (win_start_g + win_groups).min(n_groups);
            let win_start_b = win_start_g * gb;
            let win_end_b = (win_end_g * gb).min(n_blocks);
            let win_start_off = win_start_b * bs;
            let win_end_off = (win_end_b * bs).min(size_bytes);
            let win_len = (win_end_off - win_start_off) as usize;

            pread_padded(&file, win_start_off, &mut window[..win_len])?;

            local_l0.clear();
            local_l0.reserve((win_end_b - win_start_b) as usize);
            for b in win_start_b..win_end_b {
                let rel_start = ((b - win_start_b) as usize) * bs_u;
                let rel_end = (rel_start + bs_u).min(win_len);
                local_l0.push(canonical_hash(&window[rel_start..rel_end]));
            }

            local_l1.clear();
            let g_count = (win_end_g - win_start_g) as usize;
            local_l1.reserve(g_count);
            for gi in 0..g_count {
                let b_start = gi * GROUP_BLOCKS as usize;
                let b_end = (b_start + GROUP_BLOCKS as usize).min(local_l0.len());
                local_l1.push(group_hash(&local_l0[b_start..b_end]));
            }

            let remote_l1 = net.hash_range(Some(source), Some(snapshot), 1, win_start_g, g_count as u32)?;
            ensure!(
                remote_l1.len() == g_count,
                "truncated L1 HashRangeReply from server: expected {g_count} entries, got {}",
                remote_l1.len()
            );
            for (gi, &l_l1) in local_l1.iter().enumerate() {
                let b_rel_start = gi * GROUP_BLOCKS as usize;
                let b_rel_end = (b_rel_start + GROUP_BLOCKS as usize).min(local_l0.len());
                let b_count = b_rel_end - b_rel_start;
                let group_start_b = win_start_b + b_rel_start as u64;
                let r_l1 = remote_l1[gi];

                if l_l1 == r_l1 {
                    stats.blocks_unchanged += b_count as u64;
                    continue;
                }
                if r_l1 == HASH_ZERO {
                    // Entire remote group is zero: punch/zero locally without network transfer.
                    let start_off = group_start_b * bs;
                    let end_off = ((group_start_b + b_count as u64) * bs).min(size_bytes);
                    punch_or_zero(&file, is_device, start_off, end_off - start_off)?;
                    stats.blocks_discarded += b_count as u64;
                    continue;
                }

                let remote_l0 = net.hash_range(Some(source), Some(snapshot), 0, group_start_b, b_count as u32)?;
                ensure!(
                    remote_l0.len() == b_count,
                    "truncated L0 HashRangeReply from server: expected {b_count} entries, got {}",
                    remote_l0.len()
                );
                for bi in 0..b_count {
                    let b = group_start_b + bi as u64;
                    let l_h = local_l0[b_rel_start + bi];
                    let r_h = remote_l0[bi];
                    if l_h == r_h {
                        stats.blocks_unchanged += 1;
                    } else if r_h == HASH_ZERO {
                        let len = block_len(size_bytes, block_size, b) as u64;
                        punch_or_zero(&file, is_device, b * bs, len)?;
                        stats.blocks_discarded += 1;
                    } else {
                        let coalesced = matches!(
                            diff_ranges.last(),
                            Some(&(start, cnt)) if start + cnt as u64 == b && cnt < u32::MAX
                        );
                        if !coalesced && diff_ranges.len() >= BLOCK_RANGES_MAX {
                            fetch_delta_ranges(
                                net,
                                source,
                                snapshot,
                                &writer,
                                &mut diff_ranges,
                                &mut expected_blocks,
                                &mut stats,
                            )?;
                        }
                        expected_blocks.insert(b, r_h);
                        match diff_ranges.last_mut() {
                            Some((start, cnt)) if *start + *cnt as u64 == b && *cnt < u32::MAX => *cnt += 1,
                            _ => diff_ranges.push((b, 1)),
                        }
                    }
                }
            }
            fetch_delta_ranges(net, source, snapshot, &writer, &mut diff_ranges, &mut expected_blocks, &mut stats)?;
            win_start_g = win_end_g;
        }
    }

    if !is_device {
        rustix::fs::ftruncate(&file, size_bytes).map_err(io::Error::from)?;
    }
    file.sync_data()?;
    Ok(stats)
}

pub fn restore_block(
    net: &NetClient,
    src: Option<&SourceConfig>,
    o: &BlockRestoreOpts,
) -> anyhow::Result<(PathBuf, BlockRestoreStats)> {
    if o.replace && net.role() == Some(Role::RestoreOnly) {
        bail!(
            "--replace requires a ReadWrite key to rebase server history; \
             restore to a separate --to target instead or authenticate with a ReadWrite key"
        );
    }

    let snaps = list_snapshots(net, &o.source)?;
    let want = o.snapshot.as_deref().unwrap_or("latest");
    let snap = if want == "latest" {
        snaps.last().context("the server has no snapshots of this source")?
    } else {
        snaps.iter().find(|s| s.name == want).with_context(|| format!("no snapshot {want} of {}", o.source))?
    };

    let (target_path, is_device) = if o.replace {
        if o.target.is_some() {
            bail!("cannot combine --replace with --to/--target on a block source");
        }
        let src = src.with_context(|| format!("--replace requires source {:?} in client.json", o.source))?;
        match src.target()? {
            SourceTarget::File(p) => {
                if !o.yes {
                    confirm(
                        &format!("Replace {} with {}@{}?", p.display(), o.source, snap.name),
                        &p.to_string_lossy(),
                    )?;
                }
                (p.to_path_buf(), false)
            }
            SourceTarget::Device(p) => {
                if !o.yes {
                    confirm(
                        &format!("Overwrite raw block device {} with {}@{}?", p.display(), o.source, snap.name),
                        &p.to_string_lossy(),
                    )?;
                }
                (p.to_path_buf(), true)
            }
            SourceTarget::Dataset(_) => bail!("source {:?} is configured as a dataset, not a block source", o.source),
        }
    } else {
        let p = o.target.clone().context("block restore requires --to <path> (or --replace)")?;
        let is_blk =
            rustix::fs::stat(&p).ok().is_some_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice);
        (p, is_blk)
    };

    let use_delta = !o.full && (o.delta || o.replace) && target_path.exists();
    let stats = if use_delta {
        restore_delta(net, &o.source, &snap.name, &target_path, is_device)?
    } else {
        restore_full(net, &o.source, &snap.name, &target_path, is_device, o.replace && !is_device)?
    };

    eprintln!(
        "restored {}@{} into {} ({} bytes; {} written, {} discarded, {} unchanged)",
        o.source,
        snap.name,
        target_path.display(),
        stats.size_bytes,
        stats.blocks_written,
        stats.blocks_discarded,
        stats.blocks_unchanged
    );

    if o.replace {
        if let Some(state_dir) = &o.state_dir {
            remove_stat_cache(state_dir, &o.source);
        }
        match net.call(&CReq::Rebase { source: o.source.clone(), snapshot: snap.name.clone() })? {
            CResp::Ok => {}
            CResp::Error { code, message } => bail!(
                "{} was replaced, but the server did not record the rebase ({code:?}: {message})",
                target_path.display()
            ),
            other => bail!("unexpected reply to Rebase: {other:?}"),
        }
    }

    Ok((target_path, stats))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_corrupted_extent_before_writing_target() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("target.img");
        let orig = vec![0x11u8; 8192];
        std::fs::write(&path, &orig).unwrap();
        let file = OpenOptions::new().read(true).write(true).open(&path).unwrap();

        // First block valid, second block corrupted -> entire extent must fail without writing block 0.
        let mut data = vec![0x22u8; 4096];
        data.extend_from_slice(&vec![0x33u8; 4096]);
        let hashes = [canonical_hash(&data[..4096]), [0xFF; 16]];
        let writer = TargetWriter { file: &file, is_device: false, size_bytes: 8192, block_size: 4096 };
        let err = writer.write_extent(0, &data, &hashes, None).expect_err("corrupted block must be rejected");
        assert!(err.to_string().contains("hash mismatch"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), orig, "target was mutated despite hash mismatch");
    }

    #[test]
    fn delta_restore_retries_busy_and_rejects_truncated_hash_range() {
        use strata_proto::local::LocalSock;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delta.img");
        let orig = vec![0x42u8; 4096 * 32];
        std::fs::write(&path, &orig).unwrap();

        let (client_sock, peer_sock) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
            // 1. Reply Busy once to the probe StartBlockRestore, then succeed.
            let _ = peer_sock.recv().unwrap().unwrap();
            peer_sock.send(&CResp::Busy { retry_after_ms: 50 }.encode().unwrap(), &[]).unwrap();

            let _ = peer_sock.recv().unwrap().unwrap();
            let (r, w) = strata_zfs::pipe().unwrap();
            peer_sock
                .send(
                    &CResp::BlockRestoreReady { size_bytes: 4096 * 32, block_size: 4096 }.encode().unwrap(),
                    &[r.as_fd()],
                )
                .unwrap();
            drop(r);
            let mut wf = File::from(w);
            ReadOp::Done.write_to(&mut wf).unwrap();
            drop(wf);
            peer_sock.send(&CResp::Restored.encode().unwrap(), &[]).unwrap();

            // 2. Reply only 1 L1 hash when 2 groups were requested.
            let _ = peer_sock.recv().unwrap().unwrap();
            peer_sock.send(&CResp::HashChunk { hashes: vec![[0xAA; 16]] }.encode().unwrap(), &[]).unwrap();
            peer_sock.send(&CResp::ListEnd.encode().unwrap(), &[]).unwrap();
        });

        let net = NetClient::new(client_sock);
        let err = restore_delta(&net, "vm1", "s1", &path, false).expect_err("truncated L1 reply must fail");
        assert!(err.to_string().contains("truncated L1 HashRangeReply"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), orig, "target mutated despite truncated HashRangeReply");
        peer.join().unwrap();
    }
}
