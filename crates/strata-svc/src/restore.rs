//! Portable block restore pipeline (`Full`, windowed `< 1 MiB` RAM `--delta`, and `--replace` + `Rebase`)
//! plus Windows raw volume restore target (`FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME`).
//!
//! Every incoming block's canonical XXH3-128 hash is verified against the server/manifest hash before
//! any byte is written to the target. `Role::RestoreOnly` sessions attempting `replace == true` are
//! rejected before touching the target.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use strata_blockio::hash::{GROUP_BLOCKS, HASH_ZERO, block_count, block_len, canonical_hash, group_count, group_hash};
use strata_blockio::pipe::ReadOp;
use strata_proto::crypto::Role;

use crate::backup::NetSession;
use crate::ipc::{BLOCK_RANGES_MAX, BlockRestoreMode};

// Windowed delta scan limits: <= 256 KiB read buffer + 64 groups * 16 L0 hashes (~16 KiB) keeps
// total delta scan memory well under 1 MiB regardless of volume size or 64K/128K block size.
const DELTA_READ_BUF_BYTES: usize = 256 * 1024;
const DELTA_WINDOW_GROUPS: u64 = 64;
const FILE_ZERO_BUF_BYTES: usize = 64 * 1024;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockRestoreStats {
    pub size_bytes: u64,
    pub block_size: u32,
    pub blocks_written: u64,
    pub blocks_discarded: u64,
    pub blocks_unchanged: u64,
    pub extents_received: u64,
}

pub trait RestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> anyhow::Result<()>;
    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> anyhow::Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> anyhow::Result<()>;
    fn zero_range(&mut self, offset: u64, len: u64) -> anyhow::Result<()>;
    fn finish(&mut self, size_bytes: u64) -> anyhow::Result<()>;
}

pub struct FileRestoreTarget {
    path: PathBuf,
    file: Option<File>,
    zero_buf: Vec<u8>,
}

impl FileRestoreTarget {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), file: None, zero_buf: vec![0u8; FILE_ZERO_BUF_BYTES] }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn file_mut(&mut self) -> anyhow::Result<&mut File> {
        self.file.as_mut().context("FileRestoreTarget::prepare not called")
    }
}

impl RestoreTarget for FileRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> anyhow::Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(!delta)
            .open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        if !delta {
            f.set_len(size_bytes).with_context(|| format!("sizing {}", self.path.display()))?;
        }
        self.file = Some(f);
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, mut buf: &mut [u8]) -> anyhow::Result<()> {
        let f = self.file_mut()?;
        f.seek(SeekFrom::Start(offset))?;
        while !buf.is_empty() {
            match f.read(buf) {
                Ok(0) => {
                    buf.fill(0);
                    return Ok(());
                }
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> anyhow::Result<()> {
        let f = self.file_mut()?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        Ok(())
    }

    fn zero_range(&mut self, offset: u64, mut len: u64) -> anyhow::Result<()> {
        let f = self.file.as_mut().context("FileRestoreTarget::prepare not called")?;
        f.seek(SeekFrom::Start(offset))?;
        while len > 0 {
            let n = usize::try_from(len.min(self.zero_buf.len() as u64)).unwrap_or(self.zero_buf.len());
            f.write_all(&self.zero_buf[..n])?;
            len -= n as u64;
        }
        Ok(())
    }

    fn finish(&mut self, size_bytes: u64) -> anyhow::Result<()> {
        let f = self.file_mut()?;
        f.set_len(size_bytes)?;
        f.sync_data()?;
        Ok(())
    }
}

fn apply_extent<T: RestoreTarget>(
    target: &mut T,
    size_bytes: u64,
    block_size: u32,
    offset: u64,
    data: &[u8],
    hashes: &[[u8; 16]],
    mut expected_blocks: Option<&mut BTreeMap<u64, [u8; 16]>>,
) -> anyhow::Result<u64> {
    let bs = u64::from(block_size);
    let bs_u = block_size as usize;
    ensure!(offset.is_multiple_of(bs), "unaligned extent offset {offset} (block_size {bs})");
    let end = offset.checked_add(data.len() as u64).context("extent offset overflow")?;
    ensure!(end <= size_bytes, "extent end {end} exceeds image size {size_bytes}");
    if data.is_empty() {
        ensure!(hashes.is_empty(), "empty extent with non-empty hashes");
        return Ok(0);
    }
    ensure!(
        (data.len() as u64).is_multiple_of(bs) || end == size_bytes,
        "unaligned extent length {} does not reach image size {size_bytes}",
        data.len()
    );
    let n_blocks = (data.len() as u64).div_ceil(bs) as usize;
    ensure!(hashes.len() == n_blocks, "extent hash count {} != block count {n_blocks}", hashes.len());

    let first_block = offset / bs;
    // Verify every block's canonical XXH3-128 before writing any byte to the target.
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
            target.zero_range(offset + byte_start as u64, (byte_end - byte_start) as u64)?;
        } else {
            let run_start = i;
            while i < n_blocks && hashes[i] != HASH_ZERO {
                i += 1;
            }
            let byte_start = run_start * bs_u;
            let byte_end = (i * bs_u).min(data.len());
            target.write_at(offset + byte_start as u64, &data[byte_start..byte_end])?;
        }
    }
    Ok(n_blocks as u64)
}

fn apply_discard<T: RestoreTarget>(
    target: &mut T,
    size_bytes: u64,
    block_size: u32,
    offset: u64,
    len: u64,
    expected_blocks: Option<&mut BTreeMap<u64, [u8; 16]>>,
) -> anyhow::Result<u64> {
    let bs = u64::from(block_size);
    ensure!(offset.is_multiple_of(bs), "unaligned discard offset {offset}");
    let end = offset.checked_add(len).context("discard offset overflow")?;
    ensure!(end <= size_bytes, "discard end {end} exceeds image size {size_bytes}");
    if len == 0 {
        return Ok(0);
    }
    ensure!(
        len.is_multiple_of(bs) || end == size_bytes,
        "unaligned discard length {len} does not reach image size {size_bytes}"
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
    target.zero_range(offset, len)?;
    Ok(n_blocks)
}

fn restore_full<C, D, T>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    target: &mut T,
) -> anyhow::Result<BlockRestoreStats>
where
    C: Read + Write,
    D: Read + Write,
    T: RestoreTarget,
{
    let (size_bytes, block_size) = session.begin_block_restore(source, snapshot, BlockRestoreMode::Full)?;
    target.prepare(size_bytes, false)?;

    let mut stats = BlockRestoreStats { size_bytes, block_size, ..Default::default() };
    let mut saw_done = false;
    loop {
        match ReadOp::read_from(session.data_mut())? {
            Some(ReadOp::Extent { offset, hashes, data }) => {
                let n = apply_extent(target, size_bytes, block_size, offset, &data, &hashes, None)?;
                stats.blocks_written += n;
                stats.extents_received += 1;
            }
            Some(ReadOp::Discard { offset, len }) => {
                let n = apply_discard(target, size_bytes, block_size, offset, len, None)?;
                stats.blocks_discarded += n;
            }
            Some(ReadOp::Done) => {
                saw_done = true;
                break;
            }
            None => break,
        }
    }
    session.finish_block_restore(saw_done)?;
    target.finish(size_bytes)?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn fetch_delta_ranges<C, D, T>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    target: &mut T,
    size_bytes: u64,
    block_size: u32,
    diff_ranges: &mut Vec<(u64, u32)>,
    expected_blocks: &mut BTreeMap<u64, [u8; 16]>,
    stats: &mut BlockRestoreStats,
) -> anyhow::Result<()>
where
    C: Read + Write,
    D: Read + Write,
    T: RestoreTarget,
{
    if diff_ranges.is_empty() {
        ensure!(expected_blocks.is_empty(), "expected_blocks non-empty with no diff ranges");
        return Ok(());
    }
    for chunk in diff_ranges.chunks(BLOCK_RANGES_MAX) {
        let (got_sz, got_bs) =
            session.begin_block_restore(source, snapshot, BlockRestoreMode::Ranges { ranges: chunk.to_vec() })?;
        ensure!(
            got_sz == size_bytes && got_bs == block_size,
            "snapshot geometry changed mid-restore ({got_sz}/{got_bs} vs {size_bytes}/{block_size})"
        );
        let mut saw_done = false;
        loop {
            match ReadOp::read_from(session.data_mut())? {
                Some(ReadOp::Extent { offset, hashes, data }) => {
                    let n =
                        apply_extent(target, size_bytes, block_size, offset, &data, &hashes, Some(expected_blocks))?;
                    stats.blocks_written += n;
                    stats.extents_received += 1;
                }
                Some(ReadOp::Discard { offset, len }) => {
                    let n = apply_discard(target, size_bytes, block_size, offset, len, Some(expected_blocks))?;
                    stats.blocks_discarded += n;
                }
                Some(ReadOp::Done) => {
                    saw_done = true;
                    break;
                }
                None => break,
            }
        }
        session.finish_block_restore(saw_done)?;
    }
    ensure!(
        expected_blocks.is_empty(),
        "server omitted {} requested block(s) during delta restore",
        expected_blocks.len()
    );
    diff_ranges.clear();
    Ok(())
}

fn restore_delta<C, D, T>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    target: &mut T,
) -> anyhow::Result<BlockRestoreStats>
where
    C: Read + Write,
    D: Read + Write,
    T: RestoreTarget,
{
    // Empty `Ranges` probes exact `(size_bytes, block_size)` and warms the server's RO clone.
    let (size_bytes, block_size) =
        session.begin_block_restore(source, snapshot, BlockRestoreMode::Ranges { ranges: Vec::new() })?;
    let mut saw_done = false;
    while let Some(op) = ReadOp::read_from(session.data_mut())? {
        if matches!(op, ReadOp::Done) {
            saw_done = true;
            break;
        }
    }
    session.finish_block_restore(saw_done)?;

    target.prepare(size_bytes, true)?;

    let mut stats = BlockRestoreStats { size_bytes, block_size, ..Default::default() };
    if size_bytes == 0 {
        target.finish(0)?;
        return Ok(stats);
    }

    let bs = u64::from(block_size);
    let bs_u = block_size as usize;
    let gb = u64::from(GROUP_BLOCKS);
    let n_blocks = block_count(size_bytes, block_size);
    let n_groups = group_count(n_blocks, GROUP_BLOCKS);

    let blocks_per_read = (DELTA_READ_BUF_BYTES / bs_u).max(1);
    let mut read_buf = vec![0u8; blocks_per_read * bs_u];
    let mut local_l0: Vec<[u8; 16]> = Vec::with_capacity((DELTA_WINDOW_GROUPS * gb) as usize);
    let mut local_l1: Vec<[u8; 16]> = Vec::with_capacity(DELTA_WINDOW_GROUPS as usize);
    let mut diff_ranges: Vec<(u64, u32)> = Vec::new();
    let mut expected_blocks: BTreeMap<u64, [u8; 16]> = BTreeMap::new();

    let mut win_start_g = 0u64;
    while win_start_g < n_groups {
        let win_end_g = (win_start_g + DELTA_WINDOW_GROUPS).min(n_groups);
        let win_start_b = win_start_g * gb;
        let win_end_b = (win_end_g * gb).min(n_blocks);

        // Stream local target in <= 256 KiB chunks so delta scan RAM stays strictly < 1 MiB.
        local_l0.clear();
        let mut cur_b = win_start_b;
        while cur_b < win_end_b {
            let chunk_b = (win_end_b - cur_b).min(blocks_per_read as u64);
            let chunk_off = cur_b * bs;
            let chunk_end = ((cur_b + chunk_b) * bs).min(size_bytes);
            let chunk_len = (chunk_end - chunk_off) as usize;
            target.read_padded(chunk_off, &mut read_buf[..chunk_len])?;
            for bi in 0..(chunk_b as usize) {
                let s = bi * bs_u;
                let e = (s + bs_u).min(chunk_len);
                local_l0.push(canonical_hash(&read_buf[s..e]));
            }
            cur_b += chunk_b;
        }

        local_l1.clear();
        let g_count = (win_end_g - win_start_g) as usize;
        for gi in 0..g_count {
            let b_start = gi * GROUP_BLOCKS as usize;
            let b_end = (b_start + GROUP_BLOCKS as usize).min(local_l0.len());
            local_l1.push(group_hash(&local_l0[b_start..b_end]));
        }

        let remote_l1 = session.hash_range(Some(source), Some(snapshot), 1, win_start_g, g_count as u32)?;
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
                let start_off = group_start_b * bs;
                let end_off = ((group_start_b + b_count as u64) * bs).min(size_bytes);
                target.zero_range(start_off, end_off - start_off)?;
                stats.blocks_discarded += b_count as u64;
                continue;
            }

            let remote_l0 = session.hash_range(Some(source), Some(snapshot), 0, group_start_b, b_count as u32)?;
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
                    target.zero_range(b * bs, len)?;
                    stats.blocks_discarded += 1;
                } else {
                    let coalesced = matches!(
                        diff_ranges.last(),
                        Some(&(start, cnt)) if start + u64::from(cnt) == b && cnt < u32::MAX
                    );
                    if !coalesced && diff_ranges.len() >= BLOCK_RANGES_MAX {
                        fetch_delta_ranges(
                            session,
                            source,
                            snapshot,
                            target,
                            size_bytes,
                            block_size,
                            &mut diff_ranges,
                            &mut expected_blocks,
                            &mut stats,
                        )?;
                    }
                    expected_blocks.insert(b, r_h);
                    match diff_ranges.last_mut() {
                        Some((start, cnt)) if *start + u64::from(*cnt) == b && *cnt < u32::MAX => *cnt += 1,
                        _ => diff_ranges.push((b, 1)),
                    }
                }
            }
        }

        fetch_delta_ranges(
            session,
            source,
            snapshot,
            target,
            size_bytes,
            block_size,
            &mut diff_ranges,
            &mut expected_blocks,
            &mut stats,
        )?;
        win_start_g = win_end_g;
    }

    target.finish(size_bytes)?;
    Ok(stats)
}

pub fn run_block_restore<C, D, T>(
    session: &mut NetSession<C, D>,
    source: &str,
    snapshot: &str,
    target: &mut T,
    delta: bool,
    replace: bool,
) -> anyhow::Result<BlockRestoreStats>
where
    C: Read + Write,
    D: Read + Write,
    T: RestoreTarget,
{
    if replace && session.role() == Role::RestoreOnly {
        bail!(
            "--replace requires a ReadWrite key to rebase server history; \
             restore without --replace or authenticate with a ReadWrite key"
        );
    }

    let stats = if delta {
        restore_delta(session, source, snapshot, target)?
    } else {
        restore_full(session, source, snapshot, target)?
    };

    if replace {
        session.rebase(source, snapshot)?;
    }

    Ok(stats)
}

#[cfg(windows)]
pub use win_volume::VolumeRestoreTarget;

#[cfg(windows)]
mod win_volume {
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::time::Duration;

    use anyhow::{Context, bail, ensure};
    use strata_blockio::hash::MAX_EXTENT_BYTES;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_BEGIN, FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FlushFileBuffers, OPEN_EXISTING, ReadFile, SetFilePointerEx, WriteFile,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DISK_GEOMETRY, FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME,
        GET_LENGTH_INFORMATION, IOCTL_DISK_GET_DRIVE_GEOMETRY, IOCTL_DISK_GET_LENGTH_INFO,
    };

    use super::RestoreTarget;
    use crate::config::volume_device_path;
    use crate::win::{OwnedHandle, PageAlignedBuf, last_os_error, last_win32_error, to_wide};

    const LOCK_RETRIES: usize = 5;
    const LOCK_RETRY_WAIT: Duration = Duration::from_millis(200);

    fn ioctl_no_data(handle: HANDLE, code: u32) -> Result<(), u32> {
        let mut returned = 0u32;
        // SAFETY: `handle` is a valid volume handle and `code` takes no input/output buffers.
        if unsafe { DeviceIoControl(handle, code, null(), 0, null_mut(), 0, &mut returned, null_mut()) } != 0 {
            Ok(())
        } else {
            Err(last_win32_error())
        }
    }

    fn seek_to(handle: HANDLE, offset: u64) -> anyhow::Result<()> {
        let pos = i64::try_from(offset).context("volume seek offset overflows i64")?;
        let mut new_pos = 0i64;
        // SAFETY: `handle` is valid and `new_pos` is a writable stack local.
        if unsafe { SetFilePointerEx(handle, pos, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(last_os_error()).with_context(|| format!("SetFilePointerEx({offset})"));
        }
        Ok(())
    }

    /// Raw Windows volume restore target (`\\?\Volume{...}` or `\\.\E:`).
    ///
    /// Checks `IOCTL_DISK_GET_LENGTH_INFO >= size_bytes` before issuing `FSCTL_ALLOW_EXTENDED_DASD_IO`,
    /// `FSCTL_LOCK_VOLUME`, and `FSCTL_DISMOUNT_VOLUME`, writes sector/64K-aligned extents and zeroes
    /// discards via `PageAlignedBuf`, and releases the volume lock cleanly on `Drop`.
    pub struct VolumeRestoreTarget {
        device_path: String,
        handle: OwnedHandle,
        volume_size: u64,
        bytes_per_sector: usize,
        locked: bool,
        io_buf: PageAlignedBuf,
        zero_buf: PageAlignedBuf,
    }

    impl VolumeRestoreTarget {
        pub fn open(volume: &str) -> anyhow::Result<Self> {
            let device_path = volume_device_path(volume)?;
            let wide = to_wide(&device_path);
            // SAFETY: `wide` is NUL-terminated UTF-16; `FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH`
            // performs unbuffered sector-aligned writes directly to the dismounted volume.
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
                    null_mut(),
                )
            };
            // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned handle.
            let handle = unsafe { OwnedHandle::from_raw(raw) }
                .ok_or_else(|| anyhow::Error::new(last_os_error()).context(format!("CreateFileW({device_path})")))?;

            let mut len_info = GET_LENGTH_INFORMATION::default();
            let mut returned = 0u32;
            // SAFETY: `handle` is valid and `len_info` is writable.
            if unsafe {
                DeviceIoControl(
                    handle.as_raw(),
                    IOCTL_DISK_GET_LENGTH_INFO,
                    null(),
                    0,
                    (&raw mut len_info).cast(),
                    size_of::<GET_LENGTH_INFORMATION>() as u32,
                    &mut returned,
                    null_mut(),
                )
            } == 0
            {
                return Err(last_os_error()).with_context(|| format!("IOCTL_DISK_GET_LENGTH_INFO({device_path})"));
            }
            ensure!(len_info.Length >= 0, "negative volume length {}", len_info.Length);
            let volume_size = len_info.Length as u64;

            let mut geom = DISK_GEOMETRY::default();
            // SAFETY: `handle` is valid and `geom` is writable.
            let bytes_per_sector = if unsafe {
                DeviceIoControl(
                    handle.as_raw(),
                    IOCTL_DISK_GET_DRIVE_GEOMETRY,
                    null(),
                    0,
                    (&raw mut geom).cast(),
                    size_of::<DISK_GEOMETRY>() as u32,
                    &mut returned,
                    null_mut(),
                )
            } != 0
                && geom.BytesPerSector >= 512
                && geom.BytesPerSector.is_power_of_two()
            {
                geom.BytesPerSector as usize
            } else {
                4096
            };

            let io_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore I/O buffer")?;
            let zero_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore zero buffer")?;

            Ok(Self { device_path, handle, volume_size, bytes_per_sector, locked: false, io_buf, zero_buf })
        }

        pub fn volume_size(&self) -> u64 {
            self.volume_size
        }

        fn read_aligned_into_io_buf(&mut self, offset: u64, aligned_len: usize) -> anyhow::Result<usize> {
            seek_to(self.handle.as_raw(), offset)?;
            let mut got = 0u32;
            // SAFETY: `offset` and `aligned_len` are sector-aligned, and `self.io_buf` is 64 KiB-aligned.
            if unsafe {
                ReadFile(self.handle.as_raw(), self.io_buf.as_mut_ptr(), aligned_len as u32, &mut got, null_mut())
            } == 0
            {
                return Err(last_os_error())
                    .with_context(|| format!("ReadFile({}, offset={offset}, len={aligned_len})", self.device_path));
            }
            Ok(got as usize)
        }

        fn write_aligned_slice(&mut self, offset: u64, ptr: *const u8, aligned_len: usize) -> anyhow::Result<()> {
            seek_to(self.handle.as_raw(), offset)?;
            let mut written = 0u32;
            // SAFETY: Caller supplies a 64 KiB-aligned buffer readable for sector-aligned `aligned_len` bytes.
            if unsafe { WriteFile(self.handle.as_raw(), ptr, aligned_len as u32, &mut written, null_mut()) } == 0 {
                return Err(last_os_error())
                    .with_context(|| format!("WriteFile({}, offset={offset}, len={aligned_len})", self.device_path));
            }
            ensure!(
                written as usize == aligned_len,
                "short volume write on {} at offset {offset}: wrote {written} of {aligned_len} bytes",
                self.device_path
            );
            Ok(())
        }
    }

    impl RestoreTarget for VolumeRestoreTarget {
        fn prepare(&mut self, size_bytes: u64, _delta: bool) -> anyhow::Result<()> {
            ensure!(
                self.volume_size >= size_bytes,
                "target volume {} ({} bytes) is smaller than snapshot ({size_bytes} bytes)",
                self.device_path,
                self.volume_size
            );
            if self.locked {
                return Ok(());
            }

            ioctl_no_data(self.handle.as_raw(), FSCTL_ALLOW_EXTENDED_DASD_IO).map_err(|err| {
                anyhow::anyhow!("FSCTL_ALLOW_EXTENDED_DASD_IO({}) failed (win32 error {err})", self.device_path)
            })?;

            let mut lock_err = 0u32;
            for attempt in 0..=LOCK_RETRIES {
                match ioctl_no_data(self.handle.as_raw(), FSCTL_LOCK_VOLUME) {
                    Ok(()) => {
                        self.locked = true;
                        break;
                    }
                    Err(e @ (ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION))
                        if attempt < LOCK_RETRIES =>
                    {
                        lock_err = e;
                        std::thread::sleep(LOCK_RETRY_WAIT);
                    }
                    Err(e) => {
                        bail!("FSCTL_LOCK_VOLUME({}) failed (win32 error {e}): volume may be in use", self.device_path);
                    }
                }
            }
            if !self.locked {
                bail!(
                    "FSCTL_LOCK_VOLUME({}) failed after retries (win32 error {lock_err}): volume is in use",
                    self.device_path
                );
            }

            ioctl_no_data(self.handle.as_raw(), FSCTL_DISMOUNT_VOLUME).map_err(|err| {
                anyhow::anyhow!("FSCTL_DISMOUNT_VOLUME({}) failed (win32 error {err})", self.device_path)
            })?;
            Ok(())
        }

        fn read_padded(&mut self, mut offset: u64, mut buf: &mut [u8]) -> anyhow::Result<()> {
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume read offset {offset}");
            let max_chunk = (self.io_buf.len() / sector) * sector;
            while !buf.is_empty() {
                if offset >= self.volume_size {
                    buf.fill(0);
                    return Ok(());
                }
                let want = buf.len().min(max_chunk);
                let avail = usize::try_from(self.volume_size - offset).unwrap_or(want).min(want);
                let aligned_len = avail.next_multiple_of(sector);
                let got = self.read_aligned_into_io_buf(offset, aligned_len)?;
                let copy_n = got.min(avail);
                buf[..copy_n].copy_from_slice(&self.io_buf.as_slice()[..copy_n]);
                if copy_n < want {
                    buf[copy_n..want].fill(0);
                }
                offset += want as u64;
                buf = &mut buf[want..];
            }
            Ok(())
        }

        fn write_at(&mut self, mut offset: u64, mut data: &[u8]) -> anyhow::Result<()> {
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume write offset {offset}");
            let max_chunk = (self.io_buf.len() / sector) * sector;
            while !data.is_empty() {
                let chunk_len = data.len().min(max_chunk);
                let aligned_len = chunk_len.next_multiple_of(sector);
                ensure!(
                    offset.saturating_add(aligned_len as u64) <= self.volume_size,
                    "aligned write {offset}..{} exceeds target volume size {}",
                    offset.saturating_add(aligned_len as u64),
                    self.volume_size
                );
                if aligned_len > chunk_len {
                    self.io_buf.as_mut_slice()[..aligned_len].fill(0);
                }
                self.io_buf.as_mut_slice()[..chunk_len].copy_from_slice(&data[..chunk_len]);
                let ptr = self.io_buf.as_ptr();
                self.write_aligned_slice(offset, ptr, aligned_len)?;
                offset += chunk_len as u64;
                data = &data[chunk_len..];
            }
            Ok(())
        }

        fn zero_range(&mut self, mut offset: u64, mut len: u64) -> anyhow::Result<()> {
            let sector = self.bytes_per_sector;
            ensure!(offset.is_multiple_of(sector as u64), "unaligned volume discard offset {offset}");
            let max_chunk = (self.zero_buf.len() / sector) * sector;
            while len > 0 {
                let chunk_len = usize::try_from(len.min(max_chunk as u64)).unwrap_or(max_chunk);
                let aligned_len = chunk_len.next_multiple_of(sector);
                ensure!(
                    offset.saturating_add(aligned_len as u64) <= self.volume_size,
                    "aligned zero {offset}..{} exceeds target volume size {}",
                    offset.saturating_add(aligned_len as u64),
                    self.volume_size
                );
                let ptr = self.zero_buf.as_ptr();
                self.write_aligned_slice(offset, ptr, aligned_len)?;
                offset += chunk_len as u64;
                len -= chunk_len as u64;
            }
            Ok(())
        }

        fn finish(&mut self, _size_bytes: u64) -> anyhow::Result<()> {
            // SAFETY: `self.handle` is a valid writable volume handle.
            if unsafe { FlushFileBuffers(self.handle.as_raw()) } == 0 {
                return Err(last_os_error()).with_context(|| format!("FlushFileBuffers({})", self.device_path));
            }
            Ok(())
        }
    }

    impl Drop for VolumeRestoreTarget {
        fn drop(&mut self) {
            if self.locked {
                // SAFETY: Best-effort flush and unlock before closing the volume handle.
                unsafe {
                    FlushFileBuffers(self.handle.as_raw());
                }
                let _ = ioctl_no_data(self.handle.as_raw(), FSCTL_UNLOCK_VOLUME);
                self.locked = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemTarget(Vec<u8>);

    impl RestoreTarget for MemTarget {
        fn prepare(&mut self, size_bytes: u64, delta: bool) -> anyhow::Result<()> {
            if !delta {
                self.0.resize(size_bytes as usize, 0);
            }
            Ok(())
        }
        fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> anyhow::Result<()> {
            let start = offset as usize;
            let avail = self.0.len().saturating_sub(start).min(buf.len());
            buf[..avail].copy_from_slice(&self.0[start..start + avail]);
            buf[avail..].fill(0);
            Ok(())
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> anyhow::Result<()> {
            let start = offset as usize;
            if start + data.len() > self.0.len() {
                self.0.resize(start + data.len(), 0);
            }
            self.0[start..start + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn zero_range(&mut self, offset: u64, len: u64) -> anyhow::Result<()> {
            let start = offset as usize;
            let end = start + len as usize;
            if end > self.0.len() {
                self.0.resize(end, 0);
            }
            self.0[start..end].fill(0);
            Ok(())
        }
        fn finish(&mut self, size_bytes: u64) -> anyhow::Result<()> {
            self.0.resize(size_bytes as usize, 0);
            Ok(())
        }
    }

    #[test]
    fn rejects_corrupted_extent_before_mutating_target() {
        let orig = vec![0x11u8; 8192];
        let mut target = MemTarget(orig.clone());
        let mut data = vec![0x22u8; 4096];
        data.extend_from_slice(&vec![0x33u8; 4096]);
        // Block 0 hash is valid, block 1 hash is corrupted -> entire extent must fail without writing block 0.
        let hashes = [canonical_hash(&data[..4096]), [0xFF; 16]];
        let err = apply_extent(&mut target, 8192, 4096, 0, &data, &hashes, None)
            .expect_err("corrupted block must be rejected");
        assert!(err.to_string().contains("hash mismatch"), "{err}");
        assert_eq!(target.0, orig, "target was mutated despite XXH3-128 hash mismatch");
    }
}
