//! Client-side Unix block restore target (`fallocate`/`BLKZEROOUT`/atomic sibling for `--replace`),
//! `NetClient` transport adapter, and CLI orchestration over `strata_blockio::restore`.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use rustix::fs::{AtFlags, FallocateFlags, FileType, Mode, OFlags};
use rustix::process::{Gid, Uid};
use strata_blockio::hash::{MAX_BLOCK_SIZE_BYTES, valid_block_size};
use strata_blockio::pipe::ReadOp;
pub use strata_blockio::restore::BlockRestoreStats;
use strata_blockio::restore::{RestoreEvent, RestoreTarget, RestoreTransport, restore_delta, restore_full};
use strata_proto::BusyBackoff;
use strata_proto::crypto::Role;

use crate::block_backup::remove_stat_cache;
use crate::config::{SourceConfig, SourceTarget};
use crate::ipc::{CReq, CResp, RestoreMode};
use crate::net::{NetClient, retry_busy};
use crate::open_helper::{
    ResolvedPath, WalkOpts, block_device_size, clear_nonblock, find_mounts_for_device, flush_bdev_cache,
    probe_path_nofollow, pwrite_all, random_hex, read_mountinfo, resolve_path_nofollow,
};
use crate::restore::{confirm, list_snapshots, select_snapshot};

// Linux `<linux/fs.h>` `BLKZEROOUT` = `_IO(0x12, 127)` = `0x127f`, takes `[u64; 2]` (`[offset, len]`).
const BLKZEROOUT_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 127);
// Linux `NAME_MAX` (255 bytes); clamp temp filename prefix so rename staging never hits ENAMETOOLONG.
const LINUX_NAME_MAX: usize = 255;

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
    static ZEROS: [u8; 65_536] = [0u8; 65_536];
    let mut pos = offset;
    let mut rem = len;
    while rem > 0 {
        let n = usize::try_from(rem.min(ZEROS.len() as u64)).unwrap_or(ZEROS.len());
        pwrite_all(file, pos, &ZEROS[..n])?;
        pos += n as u64;
        rem -= n as u64;
    }
    Ok(())
}

fn mounted_at(resolved: &Path, rdev: u64) -> Option<PathBuf> {
    let mounts = read_mountinfo();
    find_mounts_for_device(&mounts, rustix::fs::major(rdev), rustix::fs::minor(rdev), resolved)
        .first()
        .map(|m| m.mount_point.clone())
}

fn open_device_rw_at(
    parent_fd: BorrowedFd<'_>,
    leaf: &OsStr,
    display_path: &Path,
    resolved_path: &Path,
    required_size: u64,
) -> anyhow::Result<File> {
    let fd = match rustix::fs::openat(
        parent_fd,
        leaf,
        OFlags::RDWR | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::BUSY) => {
            if let Some(mp) = rustix::fs::statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW)
                .ok()
                .and_then(|st| mounted_at(resolved_path, st.st_rdev))
            {
                bail!(
                    "refusing to overwrite mounted block device {} (mounted at {}); unmount it first",
                    display_path.display(),
                    mp.display()
                );
            }
            bail!("refusing to overwrite busy block device {} (mounted or held exclusively)", display_path.display());
        }
        Err(e) => {
            return Err(io::Error::from(e)).with_context(|| format!("opening block device {}", display_path.display()));
        }
    };
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice,
        "{} is not a block device",
        display_path.display()
    );
    clear_nonblock(fd.as_fd())?;
    if let Some(mp) = mounted_at(resolved_path, st.st_rdev) {
        bail!(
            "refusing to overwrite mounted block device {} (mounted at {}); unmount it first",
            display_path.display(),
            mp.display()
        );
    }
    let dev_size = block_device_size(fd.as_fd())?;
    ensure!(
        dev_size >= required_size,
        "target block device {} ({dev_size} bytes) is smaller than snapshot ({required_size} bytes)",
        display_path.display()
    );
    flush_bdev_cache(fd.as_fd(), display_path);
    Ok(File::from(fd))
}

#[cfg(test)]
fn open_device_rw(path: &Path, required_size: u64) -> anyhow::Result<File> {
    let resolved = resolve_path_nofollow(
        path,
        WalkOpts { allow_relative: true, create_parents: false, follow_trusted_leaf_symlink: true },
    )?;
    open_device_rw_at(resolved.parent_fd.as_fd(), &resolved.leaf, path, &resolved.resolved, required_size)
}

fn open_regular_rw_at(
    parent_fd: BorrowedFd<'_>,
    leaf: &OsStr,
    display_path: &Path,
    reset_to_size: Option<u64>,
) -> io::Result<File> {
    let fd = rustix::fs::openat(
        parent_fd,
        leaf,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(0o600),
    )
    .map_err(io::Error::from)?;
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", display_path.display()),
        ));
    }
    clear_nonblock(fd.as_fd())?;
    if let Some(size_bytes) = reset_to_size {
        // Truncate to 0 after verifying RegularFile so sparse/unwritten regions start zeroed.
        rustix::fs::ftruncate(&fd, 0).map_err(io::Error::from)?;
        rustix::fs::ftruncate(&fd, size_bytes).map_err(io::Error::from)?;
    }
    Ok(File::from(fd))
}

fn temp_sibling_name(leaf: &OsStr) -> OsString {
    let suffix = format!(".strata-restore-{}.tmp", random_hex(4));
    let raw_name = leaf.to_str().unwrap_or("strata");
    let max_name = LINUX_NAME_MAX.saturating_sub(1 + suffix.len());
    let mut cut = raw_name.len().min(max_name);
    while cut > 0 && !raw_name.is_char_boundary(cut) {
        cut -= 1;
    }
    let name = if cut == 0 { "strata" } else { &raw_name[..cut] };
    OsString::from(format!(".{name}{suffix}"))
}

struct UnixRestoreTarget {
    target_path: PathBuf,
    is_device: bool,
    atomic_sibling: bool,
    pinned: Option<ResolvedPath>,
    file: Option<File>,
    pending_tmp: Option<OsString>,
    target_meta: Option<(u32, u32, u32)>,
}

impl Drop for UnixRestoreTarget {
    fn drop(&mut self) {
        drop(self.file.take());
        if let (Some(tmp), Some(pinned)) = (self.pending_tmp.take(), self.pinned.as_ref()) {
            let _ = rustix::fs::unlinkat(&pinned.parent_fd, &tmp, AtFlags::empty());
        }
    }
}

impl UnixRestoreTarget {
    #[cfg(test)]
    fn new(target_path: PathBuf, is_device: bool, atomic_sibling: bool) -> Self {
        Self::with_pinned(target_path, is_device, atomic_sibling, None)
    }

    fn with_pinned(target_path: PathBuf, is_device: bool, atomic_sibling: bool, pinned: Option<ResolvedPath>) -> Self {
        Self { target_path, is_device, atomic_sibling, pinned, file: None, pending_tmp: None, target_meta: None }
    }

    fn file(&self) -> strata_blockio::Result<&File> {
        self.file.as_ref().ok_or_else(|| strata_blockio::Error::Io(io::Error::other("UnixRestoreTarget not prepared")))
    }
}

impl RestoreTarget for UnixRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        self.target_meta = None;
        if self.pinned.is_none() {
            let resolved = resolve_path_nofollow(
                &self.target_path,
                WalkOpts {
                    allow_relative: true,
                    create_parents: !self.is_device,
                    follow_trusted_leaf_symlink: self.is_device,
                },
            )
            .map_err(|e| strata_blockio::Error::Io(io::Error::other(format!("{e:#}"))))?;
            self.pinned = Some(resolved);
        }
        let pinned = self.pinned.as_ref().unwrap();
        let file = if self.is_device {
            open_device_rw_at(pinned.parent_fd.as_fd(), &pinned.leaf, &self.target_path, &pinned.resolved, size_bytes)
                .map_err(|e| strata_blockio::Error::Io(io::Error::other(format!("{e:#}"))))?
        } else if delta {
            open_regular_rw_at(pinned.parent_fd.as_fd(), &pinned.leaf, &self.target_path, None)?
        } else if self.atomic_sibling {
            let tmp_name = temp_sibling_name(&pinned.leaf);
            let existing = rustix::fs::statat(&pinned.parent_fd, &pinned.leaf, AtFlags::SYMLINK_NOFOLLOW)
                .ok()
                .filter(|st| FileType::from_raw_mode(st.st_mode) == FileType::RegularFile);
            let fd = rustix::fs::openat(
                &pinned.parent_fd,
                &tmp_name,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::from_raw_mode(0o600),
            )
            .map_err(io::Error::from)?;
            self.pending_tmp = Some(tmp_name);
            let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(strata_blockio::Error::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not a regular file", self.target_path.display()),
                )));
            }
            clear_nonblock(fd.as_fd())?;
            let f = File::from(fd);
            rustix::fs::ftruncate(&f, size_bytes).map_err(io::Error::from)?;
            self.target_meta = existing.map(|st| (st.st_uid, st.st_gid, st.st_mode & 0o777));
            f
        } else {
            open_regular_rw_at(pinned.parent_fd.as_fd(), &pinned.leaf, &self.target_path, Some(size_bytes))?
        };
        self.file = Some(file);
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        pread_padded(self.file()?, offset, buf)?;
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        pwrite_all(self.file()?, offset, data)?;
        Ok(())
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        punch_or_zero(self.file()?, self.is_device, offset, len)?;
        Ok(())
    }

    fn finish(&mut self, size_bytes: u64) -> strata_blockio::Result<()> {
        let file = self
            .file
            .take()
            .ok_or_else(|| strata_blockio::Error::Io(io::Error::other("UnixRestoreTarget not prepared")))?;
        if !self.is_device {
            rustix::fs::ftruncate(&file, size_bytes).map_err(io::Error::from)?;
        }
        if let Some((uid, gid, mode)) = self.target_meta.take() {
            // Defer ownership and mode restoration until finish() so the staged sibling remains
            // 0600 owned by the restoring process throughout streaming.
            if rustix::process::geteuid().is_root() {
                rustix::fs::fchown(&file, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
                    .map_err(io::Error::from)?;
            }
            // Apply fchmod explicitly so umask does not strip bits from the replaced file's mode.
            rustix::fs::fchmod(&file, Mode::from_raw_mode(mode)).map_err(io::Error::from)?;
        }
        file.sync_data()?;
        drop(file);
        if let Some(tmp) = self.pending_tmp.as_ref() {
            let pinned = self
                .pinned
                .as_ref()
                .ok_or_else(|| strata_blockio::Error::Io(io::Error::other("UnixRestoreTarget missing pinned dir")))?;
            rustix::fs::renameat(&pinned.parent_fd, tmp, &pinned.parent_fd, &pinned.leaf).map_err(io::Error::from)?;
            self.pending_tmp = None;
            rustix::fs::fsync(&pinned.parent_fd).map_err(io::Error::from)?;
        }
        Ok(())
    }
}

fn start_restore_stream(
    net: &NetClient,
    source: &str,
    snapshot: &str,
    mode: RestoreMode,
) -> anyhow::Result<(u64, u32, OwnedFd)> {
    let req = CReq::StartBlockRestore { source: source.to_string(), snapshot: snapshot.to_string(), mode };
    retry_busy(BusyBackoff::restore(1.0), "restore", || match net.call_with_fd(&req, None)? {
        (CResp::BlockRestoreReady { size_bytes, block_size }, Some(fd)) => {
            ensure!(
                valid_block_size(block_size) && size_bytes <= MAX_BLOCK_SIZE_BYTES,
                "server sent invalid block restore geometry (size_bytes={size_bytes}, block_size={block_size})"
            );
            Ok(Ok((size_bytes, block_size, fd)))
        }
        (CResp::BlockRestoreReady { .. }, None) => {
            bail!("network half returned BlockRestoreReady without pipe fd")
        }
        (CResp::Busy { retry_after_ms }, _) => Ok(Err(retry_after_ms)),
        (CResp::Error { code, message }, _) => bail!("server: {code:?}: {message}"),
        (other, _) => bail!("unexpected reply to StartBlockRestore: {other:?}"),
    })
}

fn transport_err(e: anyhow::Error) -> strata_blockio::Error {
    strata_blockio::Error::Transport(format!("{e:#}"))
}

struct NetRestoreTransport<'a> {
    net: &'a NetClient,
    source: &'a str,
    snapshot: &'a str,
}

impl NetRestoreTransport<'_> {
    fn run_stream(
        &mut self,
        mode: RestoreMode,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        let (size_bytes, block_size, pipe_r) =
            start_restore_stream(self.net, self.source, self.snapshot, mode).map_err(transport_err)?;
        let mut pipe = File::from(pipe_r);
        let mut saw_done = false;
        let mut event_err: Option<strata_blockio::Error> = None;
        let mut pipe_err: Option<strata_blockio::Error> = None;

        if let Err(e) = on_event(RestoreEvent::Ready { size_bytes, block_size }) {
            event_err = Some(e);
        } else {
            loop {
                match ReadOp::read_from(&mut pipe) {
                    Ok(Some(ReadOp::Done)) => {
                        saw_done = true;
                        break;
                    }
                    Ok(Some(op)) => {
                        if let Err(e) = on_event(RestoreEvent::Op(op)) {
                            event_err = Some(e);
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        pipe_err = Some(e);
                        break;
                    }
                }
            }
        }

        // Always close the read end of the pipe before draining the trailing `CResp` so `net-child`
        // hits EPIPE and replies cleanly instead of leaving `LocalSock` desynchronized.
        drop(pipe);
        let trailing = self.net.recv();

        if let Some(e) = event_err {
            return Err(e);
        }
        match trailing {
            Ok(CResp::Restored) if saw_done && pipe_err.is_none() => Ok(()),
            Ok(CResp::Error { code, message }) => {
                Err(strata_blockio::Error::Transport(format!("server restore failed: {code:?}: {message}")))
            }
            Ok(CResp::Restored) => Err(pipe_err
                .unwrap_or_else(|| strata_blockio::Error::Transport("restore stream ended before Done marker".into()))),
            Ok(other) => {
                Err(strata_blockio::Error::Transport(format!("unexpected reply finishing block restore: {other:?}")))
            }
            Err(e) => Err(pipe_err.unwrap_or_else(|| transport_err(e))),
        }
    }
}

impl RestoreTransport for NetRestoreTransport<'_> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        self.net.hash_range(Some(self.source), Some(self.snapshot), level, start_index, count).map_err(transport_err)
    }

    fn stream_full(
        &mut self,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(RestoreMode::Full, on_event)
    }

    fn stream_ranges(
        &mut self,
        ranges: &[(u64, u32)],
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(RestoreMode::Ranges { ranges: ranges.to_vec() }, on_event)
    }
}

fn detect_to_target(path: &Path) -> anyhow::Result<(bool, Option<ResolvedPath>, bool)> {
    let Some(res) = probe_path_nofollow(
        path,
        WalkOpts { allow_relative: true, create_parents: false, follow_trusted_leaf_symlink: true },
    )?
    else {
        return Ok((false, None, false));
    };
    match rustix::fs::statat(&res.parent_fd, &res.leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice => Ok((true, Some(res), true)),
        Ok(_) => {
            if res.followed_leaf_symlink {
                bail!("refusing symlink target {} (not a block device)", path.display());
            }
            Ok((false, Some(res), true))
        }
        Err(rustix::io::Errno::NOENT) => {
            if res.followed_leaf_symlink {
                bail!("refusing symlink target {} (target does not exist)", path.display());
            }
            Ok((false, Some(res), false))
        }
        Err(e) => Err(io::Error::from(e)).with_context(|| format!("stat {}", path.display())),
    }
}

fn probe_target(path: &Path, is_device: bool) -> anyhow::Result<(Option<ResolvedPath>, bool)> {
    let Some(res) = probe_path_nofollow(
        path,
        WalkOpts { allow_relative: false, create_parents: false, follow_trusted_leaf_symlink: is_device },
    )?
    else {
        return Ok((None, false));
    };
    match rustix::fs::statat(&res.parent_fd, &res.leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok((Some(res), true)),
        Err(rustix::io::Errno::NOENT) => Ok((Some(res), false)),
        Err(e) => Err(io::Error::from(e)).with_context(|| format!("stat {}", path.display())),
    }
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
    let snap = select_snapshot(&snaps, &o.source, o.snapshot.as_deref())?;

    let (target_path, is_device, pre_pinned, target_exists) = if o.replace {
        if o.target.is_some() {
            bail!("cannot combine --replace with --to/--target on a block source");
        }
        let src = src.with_context(|| format!("--replace requires source {:?} in client.json", o.source))?;
        let (p, is_dev) = match src.target()? {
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
        };
        let (pinned, exists) = probe_target(&p, is_dev)?;
        (p, is_dev, pinned, exists)
    } else {
        let p = o.target.clone().context("block restore requires --to <path> (or --replace)")?;
        let (is_blk, pinned, exists) = detect_to_target(&p)?;
        (p, is_blk, pinned, exists)
    };

    // Invalidate stat cache strictly before mutating the target so a crash mid-restore can never
    // leave a stale stat cache on disk.
    if o.replace
        && let Some(state_dir) = &o.state_dir
    {
        remove_stat_cache(state_dir, &o.source);
    }

    let use_delta = !o.full && (o.delta || o.replace) && target_exists;
    let mut transport = NetRestoreTransport { net, source: &o.source, snapshot: &snap.name };
    let mut target = UnixRestoreTarget::with_pinned(
        target_path.clone(),
        is_device,
        !use_delta && o.replace && !is_device,
        pre_pinned,
    );
    let stats = if use_delta {
        restore_delta(&mut transport, &mut target)?
    } else {
        restore_full(&mut transport, &mut target)?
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
    use strata_proto::local::LocalSock;
    use strata_proto::msg::ErrorCode;

    #[test]
    fn delta_restore_retries_busy_and_rejects_truncated_hash_range() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delta.img");
        let orig = vec![0x42u8; 4096 * 16];
        std::fs::write(&path, &orig).unwrap();

        let (client_sock, peer_sock) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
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

            // Reply only 1 L1 hash when 2 groups were requested.
            let _ = peer_sock.recv().unwrap().unwrap();
            peer_sock.send(&CResp::HashChunk { hashes: vec![[0xAA; 16]] }.encode().unwrap(), &[]).unwrap();
            peer_sock.send(&CResp::ListEnd.encode().unwrap(), &[]).unwrap();
        });

        let net = NetClient::new(client_sock);
        let mut transport = NetRestoreTransport { net: &net, source: "vm1", snapshot: "s1" };
        let mut target = UnixRestoreTarget::new(path.clone(), false, false);
        let err = restore_delta(&mut transport, &mut target).expect_err("truncated L1 reply must fail");
        assert!(err.to_string().contains("truncated L1 HashRangeReply"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), orig, "target mutated despite truncated HashRangeReply");
        peer.join().unwrap();
    }

    #[test]
    fn run_stream_drains_trailing_cresp_on_event_error_and_surfaces_cresp_on_truncation() {
        use std::io::Write;

        // 1. Truncated pipe record: trailing CResp::Error from server must surface over UnexpectedEof.
        let (client_sock, peer_sock) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let _ = peer_sock.recv().unwrap().unwrap();
            let (r, w) = strata_zfs::pipe().unwrap();
            peer_sock
                .send(&CResp::BlockRestoreReady { size_bytes: 4096, block_size: 4096 }.encode().unwrap(), &[r.as_fd()])
                .unwrap();
            drop(r);
            let mut wf = File::from(w);
            let _ = wf.write_all(&[1u8, 0, 0]); // truncated ReadOp header
            drop(wf);
            peer_sock
                .send(&CResp::error(ErrorCode::Internal, "backend disk read failed").encode().unwrap(), &[])
                .unwrap();
        });
        let net = NetClient::new(client_sock);
        let mut transport = NetRestoreTransport { net: &net, source: "vm1", snapshot: "s1" };
        let err = transport.run_stream(RestoreMode::Full, &mut |_| Ok(())).unwrap_err();
        assert!(err.to_string().contains("backend disk read failed"), "{err}");
        peer.join().unwrap();

        // 2. on_event HashMismatch: pipe is dropped, trailing CResp is drained, HashMismatch is preserved.
        let (client_sock, peer_sock) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let _ = peer_sock.recv().unwrap().unwrap();
            let (r, w) = strata_zfs::pipe().unwrap();
            peer_sock
                .send(&CResp::BlockRestoreReady { size_bytes: 4096, block_size: 4096 }.encode().unwrap(), &[r.as_fd()])
                .unwrap();
            drop(r);
            let mut wf = File::from(w);
            (ReadOp::Discard { offset: 0, len: 4096 }).write_to(&mut wf).unwrap();
            drop(wf);
            peer_sock.send(&CResp::error(ErrorCode::Internal, "restore pipe closed").encode().unwrap(), &[]).unwrap();
            // Verify LocalSock stays synchronized for a subsequent request.
            let _ = peer_sock.recv().unwrap().unwrap();
            peer_sock.send(&CResp::Ok.encode().unwrap(), &[]).unwrap();
        });
        let net = NetClient::new(client_sock);
        let mut transport = NetRestoreTransport { net: &net, source: "vm1", snapshot: "s1" };
        let err = transport
            .run_stream(RestoreMode::Full, &mut |ev| match ev {
                RestoreEvent::Op(_) => Err(strata_blockio::Error::HashMismatch { block: 0 }),
                RestoreEvent::Ready { .. } => Ok(()),
            })
            .unwrap_err();
        assert!(matches!(err, strata_blockio::Error::HashMismatch { block: 0 }), "{err}");
        assert_eq!(net.call(&CReq::Abort).unwrap(), CResp::Ok);
        peer.join().unwrap();

        // 3. temp_sibling_name clamps long filenames to LINUX_NAME_MAX.
        let long = OsString::from("a".repeat(250));
        let sib = temp_sibling_name(&long);
        assert!(sib.len() <= LINUX_NAME_MAX);
    }

    #[test]
    fn prepare_rejects_symlinks_and_fifos_and_atomic_sibling_ignores_symlink_mode() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.img");
        std::fs::write(&real, b"hello").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();

        let link = dir.path().join("link.img");
        symlink(&real, &link).unwrap();

        let fifo = dir.path().join("pipe.fifo");
        rustix::fs::mknodat(rustix::fs::CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();

        // Full and delta non-sibling restores must reject symlinks and FIFOs without blocking.
        for (target_path, delta) in [(&link, false), (&link, true), (&fifo, false), (&fifo, true)] {
            let mut t = UnixRestoreTarget::new(target_path.clone(), false, false);
            assert!(t.prepare(4096, delta).is_err(), "target={} delta={delta} must fail", target_path.display());
        }
        assert!(open_device_rw(&fifo, 4096).is_err(), "open_device_rw must reject FIFO without blocking");

        // atomic_sibling uses SYMLINK_NOFOLLOW: replacing a symlink must not inherit 0644 from target.
        let mut t = UnixRestoreTarget::new(link.clone(), false, true);
        t.prepare(4096, false).unwrap();
        let tmp = dir.path().join(t.pending_tmp.as_ref().unwrap());
        let mode = std::fs::symlink_metadata(&tmp).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        t.finish(4096).unwrap();
        let replaced_meta = std::fs::symlink_metadata(&link).unwrap();
        assert!(replaced_meta.file_type().is_file());
        assert_eq!(replaced_meta.permissions().mode() & 0o777, 0o600);

        // Newly created --to targets get mode 0600; existing --delta targets keep their mode.
        let fresh = dir.path().join("fresh-to.img");
        let mut t = UnixRestoreTarget::new(fresh.clone(), false, false);
        t.prepare(4096, false).unwrap();
        assert_eq!(std::fs::symlink_metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o600);
        t.finish(4096).unwrap();
        assert_eq!(std::fs::symlink_metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o600);

        let mut t = UnixRestoreTarget::new(real.clone(), false, false);
        t.prepare(4096, true).unwrap();
        t.finish(4096).unwrap();
        assert_eq!(std::fs::symlink_metadata(&real).unwrap().permissions().mode() & 0o777, 0o644);

        // atomic_sibling keeps the staged sibling at 0600 during prepare() and applies 0644 only in finish().
        let mut t = UnixRestoreTarget::new(real.clone(), false, true);
        t.prepare(4096, false).unwrap();
        let tmp = dir.path().join(t.pending_tmp.as_ref().unwrap());
        assert_eq!(std::fs::symlink_metadata(&tmp).unwrap().permissions().mode() & 0o777, 0o600);
        t.finish(4096).unwrap();
        assert_eq!(std::fs::symlink_metadata(&real).unwrap().permissions().mode() & 0o777, 0o644);
    }

    #[test]
    fn intermediate_symlinks_untrusted_device_symlinks_and_parent_swap_toctou() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let secret = outside.join("secret.img");
        std::fs::write(&secret, b"secret").unwrap();

        let linkdir = dir.path().join("linkdir");
        symlink(&outside, &linkdir).unwrap();

        // 1. Intermediate untrusted symlinks must be rejected across full, delta, and atomic_sibling.
        for (delta, atomic_sibling) in [(false, false), (true, false), (false, true)] {
            let mut t = UnixRestoreTarget::new(linkdir.join("secret.img"), false, atomic_sibling);
            let err = t.prepare(4096, delta).unwrap_err();
            assert!(
                err.to_string().contains("refusing symlink"),
                "delta={delta} atomic_sibling={atomic_sibling} got {err}"
            );
        }
        // Missing child under an untrusted symlink must fail without creating directories in `outside`.
        let mut t = UnixRestoreTarget::new(linkdir.join("newsub/out.img"), false, false);
        assert!(t.prepare(4096, false).is_err());
        assert!(!outside.join("newsub").exists());
        assert_eq!(std::fs::read(&secret).unwrap(), b"secret");

        // `..` and NUL paths must be rejected.
        let mut dotdot = UnixRestoreTarget::new(dir.path().join("a/../b.img"), false, false);
        assert!(dotdot.prepare(4096, false).is_err());
        let mut nul = UnixRestoreTarget::new(PathBuf::from(OsStr::from_bytes(b"/tmp/bad\0name")), false, false);
        assert!(nul.prepare(4096, false).is_err());

        // Safe mkdirat creates missing `--to` parents cleanly when no untrusted symlink is present.
        let nested = dir.path().join("new1/new2/out.img");
        let mut t = UnixRestoreTarget::new(nested.clone(), false, false);
        t.prepare(4096, false).unwrap();
        t.write_at(0, b"data").unwrap();
        t.finish(4).unwrap();
        assert_eq!(std::fs::read(&nested).unwrap(), b"data");

        // 2. Untrusted user symlink to a block device (or /dev/null fallback) must be rejected before open.
        let trusted_dev_link = ["/dev/disk/by-id", "/dev/disk/by-uuid"].iter().find_map(|d| {
            std::fs::read_dir(d).ok()?.flatten().find_map(|e| {
                let p = e.path();
                let is_link = std::fs::symlink_metadata(&p).ok()?.file_type().is_symlink();
                let is_blk = rustix::fs::stat(&p)
                    .ok()
                    .is_some_and(|st| FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice);
                (is_link && is_blk).then_some(p)
            })
        });
        let dev_target = trusted_dev_link
            .as_deref()
            .and_then(|p| std::fs::canonicalize(p).ok())
            .unwrap_or_else(|| PathBuf::from("/dev/null"));
        let evil_dev_link = dir.path().join("out.img");
        symlink(&dev_target, &evil_dev_link).unwrap();

        let err =
            detect_to_target(&evil_dev_link).err().expect("untrusted symlink-to-device must fail detect_to_target");
        assert!(format!("{err:#}").contains("refusing symlink"), "{err:#}");
        let err = open_device_rw(&evil_dev_link, 4096).unwrap_err();
        assert!(format!("{err:#}").contains("refusing symlink"), "{err:#}");

        if let Some(trusted_link) = trusted_dev_link
            && rustix::fs::stat("/").is_ok_and(|st| st.st_uid == 0 && (st.st_mode & 0o022) == 0)
        {
            let (is_blk, pinned, exists) = detect_to_target(&trusted_link).unwrap();
            assert!(is_blk && exists && pinned.is_some_and(|p| p.followed_leaf_symlink));
        }

        // 3. Mid-stream parent-swap TOCTOU: finish() renames and Drop unlinks strictly through pinned parent_fd.
        let victim = dir.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("disk.img"), b"victim").unwrap();

        let work = dir.path().join("work");
        let work_moved = dir.path().join("work-moved");
        std::fs::create_dir(&work).unwrap();
        std::fs::write(work.join("disk.img"), b"old").unwrap();
        let mut t = UnixRestoreTarget::new(work.join("disk.img"), false, true);
        t.prepare(3, false).unwrap();
        t.write_at(0, b"new").unwrap();
        std::fs::rename(&work, &work_moved).unwrap();
        symlink(&victim, &work).unwrap();
        t.finish(3).unwrap();
        assert_eq!(std::fs::read(work_moved.join("disk.img")).unwrap(), b"new");
        assert_eq!(std::fs::read(victim.join("disk.img")).unwrap(), b"victim");

        let work2 = dir.path().join("work2");
        let work2_moved = dir.path().join("work2-moved");
        std::fs::create_dir(&work2).unwrap();
        let mut t = UnixRestoreTarget::new(work2.join("disk.img"), false, true);
        t.prepare(4096, false).unwrap();
        let tmp_name = t.pending_tmp.clone().unwrap();
        assert!(work2.join(&tmp_name).exists());
        std::fs::write(victim.join(&tmp_name), b"decoy").unwrap();
        std::fs::rename(&work2, &work2_moved).unwrap();
        symlink(&victim, &work2).unwrap();
        drop(t);
        assert!(!work2_moved.join(&tmp_name).exists(), "Drop must unlink staged sibling via pinned parent_fd");
        assert_eq!(std::fs::read(victim.join(&tmp_name)).unwrap(), b"decoy");
    }
}
