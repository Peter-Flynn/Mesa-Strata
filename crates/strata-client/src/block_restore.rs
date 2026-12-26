//! Client-side Unix block restore target (`fallocate`/`BLKZEROOUT`/atomic sibling for `--replace`),
//! `NetClient` transport adapter, and CLI orchestration over `strata_blockio::restore`.

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use rustix::fs::{AtFlags, FallocateFlags, FileType, Mode, OFlags};
use rustix::process::{Gid, Uid};
use strata_blockio::hash::valid_block_size;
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
    block_device_size, clear_nonblock, find_mounts_for_device, flush_bdev_cache, pwrite_all, random_hex, read_mountinfo,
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

fn mounted_at(path: &Path, rdev: u64) -> Option<PathBuf> {
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mounts = read_mountinfo();
    find_mounts_for_device(&mounts, rustix::fs::major(rdev), rustix::fs::minor(rdev), &canon)
        .first()
        .map(|m| m.mount_point.clone())
}

fn open_device_rw(path: &Path, required_size: u64) -> anyhow::Result<File> {
    let fd =
        match rustix::fs::open(path, OFlags::RDWR | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NONBLOCK, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::BUSY) => {
                if let Some(mp) = rustix::fs::stat(path).ok().and_then(|st| mounted_at(path, st.st_rdev)) {
                    bail!(
                        "refusing to overwrite mounted block device {} (mounted at {}); unmount it first",
                        path.display(),
                        mp.display()
                    );
                }
                bail!("refusing to overwrite busy block device {} (mounted or held exclusively)", path.display());
            }
            Err(e) => {
                return Err(io::Error::from(e)).with_context(|| format!("opening block device {}", path.display()));
            }
        };
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    ensure!(FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice, "{} is not a block device", path.display());
    clear_nonblock(fd.as_fd())?;
    if let Some(mp) = mounted_at(path, st.st_rdev) {
        bail!(
            "refusing to overwrite mounted block device {} (mounted at {}); unmount it first",
            path.display(),
            mp.display()
        );
    }
    let dev_size = block_device_size(fd.as_fd())?;
    ensure!(
        dev_size >= required_size,
        "target block device {} ({dev_size} bytes) is smaller than snapshot ({required_size} bytes)",
        path.display()
    );
    flush_bdev_cache(fd.as_fd(), path);
    Ok(File::from(fd))
}

fn open_regular_rw(path: &Path, reset_to_size: Option<u64>) -> io::Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(0o600),
    )
    .map_err(io::Error::from)?;
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a regular file", path.display())));
    }
    clear_nonblock(fd.as_fd())?;
    if let Some(size_bytes) = reset_to_size {
        // Truncate to 0 after verifying RegularFile so sparse/unwritten regions start zeroed.
        rustix::fs::ftruncate(&fd, 0).map_err(io::Error::from)?;
        rustix::fs::ftruncate(&fd, size_bytes).map_err(io::Error::from)?;
    }
    Ok(File::from(fd))
}

fn temp_sibling_path(target: &Path) -> PathBuf {
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let suffix = format!(".strata-restore-{}.tmp", random_hex(4));
    let raw_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("strata");
    let max_name = LINUX_NAME_MAX.saturating_sub(1 + suffix.len());
    let mut cut = raw_name.len().min(max_name);
    while cut > 0 && !raw_name.is_char_boundary(cut) {
        cut -= 1;
    }
    let name = if cut == 0 { "strata" } else { &raw_name[..cut] };
    parent.join(format!(".{name}{suffix}"))
}

struct TempCleanup(Option<PathBuf>);
impl Drop for TempCleanup {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

struct UnixRestoreTarget {
    target_path: PathBuf,
    is_device: bool,
    atomic_sibling: bool,
    file: Option<File>,
    cleanup: TempCleanup,
    final_rename: Option<PathBuf>,
    target_meta: Option<(u32, u32, u32)>,
}

impl UnixRestoreTarget {
    fn new(target_path: PathBuf, is_device: bool, atomic_sibling: bool) -> Self {
        Self {
            target_path,
            is_device,
            atomic_sibling,
            file: None,
            cleanup: TempCleanup(None),
            final_rename: None,
            target_meta: None,
        }
    }

    fn file(&self) -> strata_blockio::Result<&File> {
        self.file.as_ref().ok_or_else(|| strata_blockio::Error::Io(io::Error::other("UnixRestoreTarget not prepared")))
    }
}

impl RestoreTarget for UnixRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        self.target_meta = None;
        if !self.is_device
            && let Some(parent) = self.target_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = if self.is_device {
            open_device_rw(&self.target_path, size_bytes)
                .map_err(|e| strata_blockio::Error::Io(io::Error::other(format!("{e:#}"))))?
        } else if delta {
            open_regular_rw(&self.target_path, None)?
        } else if self.atomic_sibling {
            let tmp = temp_sibling_path(&self.target_path);
            let existing = rustix::fs::statat(rustix::fs::CWD, &self.target_path, AtFlags::SYMLINK_NOFOLLOW)
                .ok()
                .filter(|st| FileType::from_raw_mode(st.st_mode) == FileType::RegularFile);
            let fd = rustix::fs::open(
                &tmp,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::from_raw_mode(0o600),
            )
            .map_err(io::Error::from)?;
            self.cleanup = TempCleanup(Some(tmp.clone()));
            self.final_rename = Some(tmp);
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
            open_regular_rw(&self.target_path, Some(size_bytes))?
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
        if let Some(tmp) = self.final_rename.take() {
            std::fs::rename(&tmp, &self.target_path)?;
            self.cleanup.0 = None;
            let parent =
                self.target_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
            let dir = rustix::fs::open(parent, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
                .map_err(io::Error::from)?;
            rustix::fs::fsync(&dir).map_err(io::Error::from)?;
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
            ensure!(valid_block_size(block_size), "server sent invalid block_size {block_size}");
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

    // Invalidate stat cache strictly before mutating the target so a crash mid-restore can never
    // leave a stale stat cache on disk.
    if o.replace
        && let Some(state_dir) = &o.state_dir
    {
        remove_stat_cache(state_dir, &o.source);
    }

    let use_delta = !o.full && (o.delta || o.replace) && target_path.exists();
    let mut transport = NetRestoreTransport { net, source: &o.source, snapshot: &snap.name };
    let mut target = UnixRestoreTarget::new(target_path.clone(), is_device, !use_delta && o.replace && !is_device);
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

        // 3. temp_sibling_path clamps long filenames to LINUX_NAME_MAX.
        let long = PathBuf::from(format!("/tmp/{}", "a".repeat(250)));
        let sib = temp_sibling_path(&long);
        assert!(sib.file_name().unwrap().len() <= LINUX_NAME_MAX);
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
        let tmp = t.final_rename.clone().unwrap();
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
        let tmp = t.final_rename.clone().unwrap();
        assert_eq!(std::fs::symlink_metadata(&tmp).unwrap().permissions().mode() & 0o777, 0o600);
        t.finish(4096).unwrap();
        assert_eq!(std::fs::symlink_metadata(&real).unwrap().permissions().mode() & 0o777, 0o644);
    }
}
