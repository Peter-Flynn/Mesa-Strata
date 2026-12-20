//! Client-side Unix block restore target (`fallocate`/`BLKZEROOUT`/atomic sibling for `--replace`),
//! `NetClient` transport adapter, and CLI orchestration over `strata_blockio::restore`.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use rustix::fs::{FallocateFlags, FileType, Mode, OFlags};
use strata_blockio::hash::{MAX_EXTENT_BYTES, valid_block_size};
use strata_blockio::pipe::ReadOp;
pub use strata_blockio::restore::BlockRestoreStats;
use strata_blockio::restore::{RestoreEvent, RestoreTarget, RestoreTransport, restore_delta, restore_full};
use strata_proto::BusyBackoff;
use strata_proto::crypto::Role;

use crate::block_backup::remove_stat_cache;
use crate::config::{SourceConfig, SourceTarget};
use crate::ipc::{BlockRestoreMode, CReq, CResp};
use crate::net::NetClient;
use crate::open_helper::block_device_size;
use crate::restore::list_snapshots;

// Linux `<linux/fs.h>` `BLKZEROOUT` = `_IO(0x12, 127)` = `0x127f`, takes `[u64; 2]` (`[offset, len]`).
const BLKZEROOUT_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 127);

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

fn temp_sibling_path(target: &Path) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("strata");
    let rnd = strata_proto::crypto::random32();
    let tag = format!("{:02x}{:02x}{:02x}{:02x}", rnd[0], rnd[1], rnd[2], rnd[3]);
    parent.join(format!(".{name}.strata-restore-{tag}.tmp"))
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
}

impl UnixRestoreTarget {
    fn new(target_path: PathBuf, is_device: bool, atomic_sibling: bool) -> Self {
        Self { target_path, is_device, atomic_sibling, file: None, cleanup: TempCleanup(None), final_rename: None }
    }

    fn file(&self) -> strata_blockio::Result<&File> {
        self.file.as_ref().ok_or_else(|| strata_blockio::Error::Io(io::Error::other("UnixRestoreTarget not prepared")))
    }
}

impl RestoreTarget for UnixRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
        let file = if self.is_device {
            open_device_rw(&self.target_path, size_bytes)
                .map_err(|e| strata_blockio::Error::Io(io::Error::other(format!("{e:#}"))))?
        } else if delta {
            let f = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&self.target_path)?;
            let local_size = rustix::fs::fstat(&f).map_err(io::Error::from)?.st_size.max(0) as u64;
            if local_size < size_bytes {
                rustix::fs::ftruncate(&f, size_bytes).map_err(io::Error::from)?;
            }
            f
        } else if self.atomic_sibling {
            let tmp = temp_sibling_path(&self.target_path);
            let mode = std::fs::metadata(&self.target_path)
                .ok()
                .map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777)
                .unwrap_or(0o600);
            let f = OpenOptions::new().read(true).write(true).create_new(true).mode(mode).open(&tmp)?;
            self.cleanup = TempCleanup(Some(tmp.clone()));
            self.final_rename = Some(tmp);
            rustix::fs::ftruncate(&f, size_bytes).map_err(io::Error::from)?;
            f
        } else {
            if let Some(parent) = self.target_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&self.target_path)?;
            rustix::fs::ftruncate(&f, size_bytes).map_err(io::Error::from)?;
            f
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
        file.sync_data()?;
        drop(file);
        if let Some(tmp) = self.final_rename.take() {
            std::fs::rename(&tmp, &self.target_path)?;
            self.cleanup.0 = None;
        }
        Ok(())
    }
}

fn start_restore_stream(
    net: &NetClient,
    source: &str,
    snapshot: &str,
    mode: BlockRestoreMode,
) -> anyhow::Result<(u64, u32, OwnedFd)> {
    let req = CReq::StartBlockRestore { source: source.to_string(), snapshot: snapshot.to_string(), mode };
    let mut backoff = BusyBackoff::restore(1.0);
    loop {
        match net.call_with_fd(&req, None)? {
            (CResp::BlockRestoreReady { size_bytes, block_size }, Some(fd)) => {
                ensure!(valid_block_size(block_size), "server sent invalid block_size {block_size}");
                return Ok((size_bytes, block_size, fd));
            }
            (CResp::BlockRestoreReady { .. }, None) => {
                bail!("network half returned BlockRestoreReady without pipe fd")
            }
            (CResp::Busy { retry_after_ms }, _) => {
                let Some(wait) = backoff.next_delay(retry_after_ms) else {
                    bail!("server stayed busy during restore");
                };
                log::info!("server busy during restore; retrying in {:.0?} (attempt {})", wait, backoff.attempt());
                std::thread::sleep(wait);
            }
            (CResp::Error { code, message }, _) => bail!("server: {code:?}: {message}"),
            (other, _) => bail!("unexpected reply to StartBlockRestore: {other:?}"),
        }
    }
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
        mode: BlockRestoreMode,
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        let (size_bytes, block_size, pipe_r) =
            start_restore_stream(self.net, self.source, self.snapshot, mode).map_err(transport_err)?;
        let mut pipe = File::from(pipe_r);
        on_event(RestoreEvent::Ready { size_bytes, block_size })?;
        let mut saw_done = false;
        while let Some(op) = ReadOp::read_from(&mut pipe)? {
            if matches!(op, ReadOp::Done) {
                saw_done = true;
                break;
            }
            on_event(RestoreEvent::Op(op))?;
        }
        finish_restore_stream(self.net, pipe, saw_done).map_err(transport_err)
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
        self.run_stream(BlockRestoreMode::Full, on_event)
    }

    fn stream_ranges(
        &mut self,
        ranges: &[(u64, u32)],
        on_event: &mut dyn FnMut(RestoreEvent) -> strata_blockio::Result<()>,
    ) -> strata_blockio::Result<()> {
        self.run_stream(BlockRestoreMode::Ranges { ranges: ranges.to_vec() }, on_event)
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
        let mut transport = NetRestoreTransport { net: &net, source: "vm1", snapshot: "s1" };
        let mut target = UnixRestoreTarget::new(path.clone(), false, false);
        let err = restore_delta(&mut transport, &mut target).expect_err("truncated L1 reply must fail");
        assert!(err.to_string().contains("truncated L1 HashRangeReply"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), orig, "target mutated despite truncated HashRangeReply");
        peer.join().unwrap();
    }
}
