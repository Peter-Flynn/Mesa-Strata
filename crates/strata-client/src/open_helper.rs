//! Socket-activated root opener helper (`strata-open`) and `OpenClient` abstraction.
//!
//! `strata-open` verifies `SO_PEERCRED` (`client_uid` or root), reads root-owned `client.json`
//! as its strict allowlist (clients send only `source_name`, never paths), rejects USB/SD/
//! MemoryStick physical disks via `sysfs`, captures configured `file` or `device` sources
//! read-only (managing temporary ZFS/LVM/btrfs snapshots or bounded 5s `FIFREEZE` -> `memfd`
//! copies), passes 1 RO fd over `SCM_RIGHTS`, and holds the connection open until the client
//! closes it so `CaptureGuard::drop` unconditionally unmounts and destroys temporary snapshots.

use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use rustix::fs::{AtFlags, FileType, MemfdFlags, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use strata_blockio::store::AlignedBuf;
use strata_proto::fs::clean_tool_command;
pub use strata_proto::fs::{ZFS_SUPER_MAGIC, lookup_user};
use strata_proto::local::{
    ConnSemaphore, Dec, Enc, LOCAL_MSG, LocalBuf, LocalListener, LocalSock, Malformed, NAME_MAX, TEXT_MAX,
    accept_resilient, sanitize_text,
};
use strata_proto::names::valid_name;

use crate::config::{ClientConfig, SourceConfig, SourceTarget, valid_dataset_name};
use crate::sysfs;

// Linux `<linux/fs.h>` ioctl numbers and `<linux/magic.h>` superblock magics.
const BLKFLSBUF_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 97);
const BLKGETSIZE64_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::read::<u64>(0x12, 114);
const FIFREEZE_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::read_write::<i32>(b'X', 119);
const FITHAW_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::read_write::<i32>(b'X', 120);

pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
pub const MSDOS_SUPER_MAGIC: u64 = 0x4d44;
pub const EXFAT_SUPER_MAGIC: u64 = 0x2011_bab0;
pub const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;
pub const NFS_SUPER_MAGIC: u64 = 0x6969;
pub const SMB2_SUPER_MAGIC: u64 = 0xfe53_4d42;
pub const CIFS_SUPER_MAGIC: u64 = 0xff53_4d42;

const MAX_FIFREEZE_SIZE: u64 = 512 * 1024 * 1024;
const LARGE_LIVE_WARN_SIZE: u64 = 4 * 1024 * 1024 * 1024;
const FIFREEZE_WATCHDOG: Duration = Duration::from_secs(5);
const FIFREEZE_FORBIDDEN_PREFIXES: &[&str] = &["/var", "/run", "/etc", "/usr"];
const OPEN_MOUNT_ROOT: &str = "/run/strata-open";
const OPEN_IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OPEN_CONNS: usize = 32;
// Linux `SYMLOOP_MAX` / `MAXSYMLINKS` (40).
const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStatMeta {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

const EMPTY_STAT: FileStatMeta =
    FileStatMeta { dev: 0, ino: 0, size: 0, mtime_sec: 0, mtime_nsec: 0, ctime_sec: 0, ctime_nsec: 0 };

impl FileStatMeta {
    pub fn from_stat(st: &rustix::fs::Stat) -> Self {
        Self {
            dev: st.st_dev,
            ino: st.st_ino,
            size: st.st_size.max(0) as u64,
            mtime_sec: st.st_mtime,
            mtime_nsec: st.st_mtime_nsec as i64,
            ctime_sec: st.st_ctime,
            ctime_nsec: st.st_ctime_nsec as i64,
        }
    }

    pub fn from_fd(fd: BorrowedFd<'_>) -> io::Result<Self> {
        let st = rustix::fs::fstat(fd).map_err(io::Error::from)?;
        Ok(Self::from_stat(&st))
    }
}

fn encode_stat_meta<'a>(enc: &'a mut Enc, m: &FileStatMeta) -> &'a mut Enc {
    enc.u64(m.dev).u64(m.ino).u64(m.size).i64(m.mtime_sec).i64(m.mtime_nsec).i64(m.ctime_sec).i64(m.ctime_nsec)
}

fn decode_stat_meta(d: &mut Dec<'_>) -> Result<FileStatMeta, Malformed> {
    Ok(FileStatMeta {
        dev: d.u64()?,
        ino: d.u64()?,
        size: d.u64()?,
        mtime_sec: d.i64()?,
        mtime_nsec: d.i64()?,
        ctime_sec: d.i64()?,
        ctime_nsec: d.i64()?,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenReq {
    OpenSource { source_name: String },
    StatSource { source_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenResp {
    Opened { size_bytes: u64, snapshot_consistent: bool, force_resync: bool, stat_meta: Option<FileStatMeta> },
    Stat { force_resync: bool, stat_meta: FileStatMeta },
    Error { message: String },
}

impl OpenReq {
    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            OpenReq::OpenSource { source_name } => Enc::new(1).str(source_name, NAME_MAX).finish(),
            OpenReq::StatSource { source_name } => Enc::new(2).str(source_name, NAME_MAX).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<Self, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => OpenReq::OpenSource { source_name: d.str(NAME_MAX)? },
            2 => OpenReq::StatSource { source_name: d.str(NAME_MAX)? },
            _ => return Err(Malformed("unknown open request tag")),
        };
        d.finish()?;
        Ok(r)
    }
}

impl OpenResp {
    pub fn error(message: impl Into<String>) -> Self {
        Self::Error { message: sanitize_text(message) }
    }

    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            OpenResp::Opened { size_bytes, snapshot_consistent, force_resync, stat_meta } => {
                let m = stat_meta.unwrap_or(EMPTY_STAT);
                let mut e = Enc::new(1);
                e.u64(*size_bytes).bool(*snapshot_consistent).bool(*force_resync).bool(stat_meta.is_some());
                encode_stat_meta(&mut e, &m).finish()
            }
            OpenResp::Error { message } => Enc::new(2).str(message, TEXT_MAX).finish(),
            OpenResp::Stat { force_resync, stat_meta: m } => {
                let mut e = Enc::new(3);
                e.bool(*force_resync);
                encode_stat_meta(&mut e, m).finish()
            }
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<Self, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => {
                let size_bytes = d.u64()?;
                let snapshot_consistent = d.bool()?;
                let force_resync = d.bool()?;
                let has_meta = d.bool()?;
                let m = decode_stat_meta(&mut d)?;
                if !has_meta && m != EMPTY_STAT {
                    return Err(Malformed("absent stat_meta with content"));
                }
                OpenResp::Opened { size_bytes, snapshot_consistent, force_resync, stat_meta: has_meta.then_some(m) }
            }
            2 => OpenResp::Error { message: d.str(TEXT_MAX)? },
            3 => OpenResp::Stat { force_resync: d.bool()?, stat_meta: decode_stat_meta(&mut d)? },
            _ => return Err(Malformed("unknown open response tag")),
        };
        d.finish()?;
        Ok(r)
    }
}

pub(crate) fn pwrite_all(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match rustix::io::pwrite(file, buf, offset) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "pwrite returned 0")),
            Ok(n) => {
                offset += n as u64;
                buf = &buf[n..];
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub(crate) fn clear_nonblock(fd: BorrowedFd<'_>) -> io::Result<()> {
    let fl = rustix::fs::fcntl_getfl(fd).map_err(io::Error::from)?;
    if fl.contains(OFlags::NONBLOCK) {
        rustix::fs::fcntl_setfl(fd, fl - OFlags::NONBLOCK).map_err(io::Error::from)?;
    }
    Ok(())
}

fn pwrite_sparse_blocks(out: &File, base_offset: u64, data: &[u8]) -> io::Result<()> {
    let chunk_size = strata_blockio::hash::DEFAULT_BLOCK_SIZE as usize;
    let mut off = 0usize;
    while off < data.len() {
        while off < data.len() {
            let end = (off + chunk_size).min(data.len());
            if !strata_blockio::hash::is_all_zero(&data[off..end]) {
                break;
            }
            off = end;
        }
        let run_start = off;
        while off < data.len() {
            let end = (off + chunk_size).min(data.len());
            if strata_blockio::hash::is_all_zero(&data[off..end]) {
                break;
            }
            off = end;
        }
        if off > run_start {
            pwrite_all(out, base_offset + run_start as u64, &data[run_start..off])?;
        }
    }
    Ok(())
}

pub fn block_device_size(fd: BorrowedFd<'_>) -> io::Result<u64> {
    // SAFETY: `BLKGETSIZE64` writes a single `u64` byte size into the out pointer; `Getter`
    // passes a properly aligned `&mut MaybeUninit<u64>` and only reads it on kernel success.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Getter::<BLKGETSIZE64_OPCODE, u64>::new()) }
        .map_err(io::Error::from)
}

pub(crate) fn flush_bdev_cache(fd: BorrowedFd<'_>, path: &Path) {
    // SAFETY: Linux `BLKFLSBUF` (`0x1261`) takes no argument and invalidates the block device's
    // buffer cache so subsequent raw reads do not see stale bdev pages.
    if let Err(e) = unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::NoArg::<BLKFLSBUF_OPCODE>::new()) } {
        log::warn!("BLKFLSBUF on {} failed: {e}", path.display());
    }
}

fn ioctl_fifreeze(fd: BorrowedFd<'_>) -> rustix::io::Result<()> {
    // SAFETY: `FIFREEZE` takes an ignored/zero integer argument on a mounted filesystem directory fd.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Setter::<FIFREEZE_OPCODE, i32>::new(0)) }
}

fn ioctl_fithaw(fd: BorrowedFd<'_>) -> rustix::io::Result<()> {
    // SAFETY: `FITHAW` takes an ignored/zero integer argument on a frozen filesystem directory fd.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Setter::<FITHAW_OPCODE, i32>::new(0)) }
}

fn is_unreliable_mtime_fs(f_type: u64) -> bool {
    matches!(
        f_type,
        MSDOS_SUPER_MAGIC
            | EXFAT_SUPER_MAGIC
            | FUSE_SUPER_MAGIC
            | NFS_SUPER_MAGIC
            | SMB2_SUPER_MAGIC
            | CIFS_SUPER_MAGIC
    )
}

pub(crate) fn random_hex(bytes: usize) -> String {
    let rnd = strata_proto::crypto::random32();
    let n = bytes.min(rnd.len());
    let mut s = String::with_capacity(n * 2);
    for b in &rnd[..n] {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn run_tool(program: &str, args: &[&str]) -> Result<String, String> {
    let out = clean_tool_command(program)
        .args(args)
        .output()
        .map_err(|e| format!("running {program} {}: {e}", args.join(" ")))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(format!("{program} {}: {err}", args.join(" ")))
}

fn is_busy_err(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    low.contains("busy") || low.contains("in use") || low.contains("open count")
}

fn run_tool_retry_busy(program: &str, args: &[&str]) -> Result<(), String> {
    let mut last_err = String::new();
    for delay_ms in [0u64, 50, 150, 300, 600] {
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        match run_tool(program, args) {
            Ok(_) => return Ok(()),
            Err(e) if is_busy_err(&e) => last_err = e,
            Err(e) => return Err(e),
        }
    }
    Err(last_err)
}

fn unmount_with_retry(dir: &Path) {
    let s = dir.to_string_lossy();
    for delay_ms in [0u64, 50, 150, 300] {
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        match run_tool("umount", &[s.as_ref()]) {
            Ok(_) => return,
            Err(e) if e.contains("not mounted") => return,
            Err(e) => {
                if delay_ms == 300 {
                    log::warn!("umount {} failed ({e}); falling back to lazy umount", dir.display());
                    let _ = run_tool("umount", &["-l", s.as_ref()]);
                }
            }
        }
    }
}

struct MountGuard {
    path: PathBuf,
    mounted: bool,
}

impl MountGuard {
    fn create(prefix: &str) -> anyhow::Result<Self> {
        let euid = rustix::process::geteuid();
        let root = if euid.is_root() {
            PathBuf::from(OPEN_MOUNT_ROOT)
        } else {
            std::env::temp_dir().join(format!("strata-open-{}", euid.as_raw()))
        };
        match rustix::fs::mkdir(&root, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => {
                return Err(io::Error::from(e))
                    .with_context(|| format!("creating private mount root {}", root.display()));
            }
        }
        let dir_fd = rustix::fs::open(
            &root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .with_context(|| format!("opening private mount root {}", root.display()))?;
        let st = rustix::fs::fstat(&dir_fd).map_err(io::Error::from)?;
        if st.st_uid != euid.as_raw() {
            bail!("private mount root {} is owned by uid {}, expected {}", root.display(), st.st_uid, euid.as_raw());
        }
        rustix::fs::fchmod(&dir_fd, Mode::from_raw_mode(0o700))
            .map_err(io::Error::from)
            .with_context(|| format!("chmod 0700 {}", root.display()))?;
        let checked = rustix::fs::fstat(&dir_fd).map_err(io::Error::from)?;
        if (checked.st_mode & 0o7777) != 0o700 {
            bail!("private mount root {} mode {:04o} != 0700", root.display(), checked.st_mode & 0o7777);
        }
        for _ in 0..8 {
            let name = format!("{prefix}{}", random_hex(8));
            match rustix::fs::mkdirat(&dir_fd, &name, Mode::from_raw_mode(0o700)) {
                Ok(()) => return Ok(Self { path: root.join(name), mounted: false }),
                Err(Errno::EXIST) => continue,
                Err(e) => {
                    return Err(io::Error::from(e))
                        .with_context(|| format!("creating private mount dir {name} under {}", root.display()));
                }
            }
        }
        bail!("failed to create unique mount dir under {}", root.display())
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn mark_mounted(&mut self) {
        self.mounted = true;
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        if self.mounted {
            unmount_with_retry(&self.path);
        }
        // Strictly non-recursive remove_dir so a failed unmount can never recurse into mounted data.
        let _ = std::fs::remove_dir(&self.path);
    }
}

fn check_trusted_dir_stat_uid(fd: BorrowedFd<'_>, path: &Path, expected_uid: u32) -> anyhow::Result<()> {
    let st = rustix::fs::fstat(fd).map_err(io::Error::from)?;
    if st.st_uid != expected_uid || (st.st_mode & 0o022) != 0 {
        bail!("refusing untrusted directory {} (uid={}, mode={:04o})", path.display(), st.st_uid, st.st_mode & 0o7777);
    }
    Ok(())
}

fn check_trusted_dir_stat(fd: BorrowedFd<'_>, path: &Path) -> anyhow::Result<()> {
    check_trusted_dir_stat_uid(fd, path, 0)
}

fn open_trusted_root_dir(path: &Path) -> anyhow::Result<OwnedFd> {
    if !path.is_absolute() {
        bail!("refusing non-absolute directory {}", path.display());
    }
    let mut segs: Vec<&OsStr> = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(s) => segs.push(s),
            Component::ParentDir | Component::Prefix(_) => {
                bail!("refusing non-normalized path component in {}", path.display());
            }
        }
    }
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut cur_path = PathBuf::from("/");
    let mut cur_fd = rustix::fs::open(&cur_path, dir_flags, Mode::empty())
        .map_err(io::Error::from)
        .context("opening directory /")?;
    check_trusted_dir_stat(cur_fd.as_fd(), &cur_path)?;
    for seg in segs {
        cur_path.push(seg);
        cur_fd = rustix::fs::openat(&cur_fd, seg, dir_flags, Mode::empty())
            .map_err(io::Error::from)
            .with_context(|| format!("opening directory {}", cur_path.display()))?;
        check_trusted_dir_stat(cur_fd.as_fd(), &cur_path)?;
    }
    Ok(cur_fd)
}

fn open_trusted_btrfs_parent(subvol_mp: &Path) -> anyhow::Result<OwnedFd> {
    let dir_fd = open_trusted_root_dir(subvol_mp)?;
    let fs = rustix::fs::fstatfs(&dir_fd).map_err(io::Error::from)?;
    if fs.f_type as u64 != BTRFS_SUPER_MAGIC {
        bail!("{} is not a btrfs filesystem", subvol_mp.display());
    }
    Ok(dir_fd)
}

fn verify_btrfs_snap_dir(parent_fd: BorrowedFd<'_>, name: &str) -> anyhow::Result<()> {
    if !is_hex_suffix(name, ".strata-file-snap-") {
        bail!("refusing btrfs snapshot name {name:?}");
    }
    let st = rustix::fs::statat(parent_fd, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(io::Error::from)
        .with_context(|| format!("statat {name:?}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        bail!("btrfs snapshot entry {name:?} is not a directory");
    }
    if st.st_uid != 0 {
        bail!("btrfs snapshot entry {name:?} is owned by uid {}, expected 0", st.st_uid);
    }
    Ok(())
}

fn delete_btrfs_snap_checked(parent: &Path, name: &str) -> anyhow::Result<()> {
    let parent_fd = open_trusted_btrfs_parent(parent)?;
    verify_btrfs_snap_dir(parent_fd.as_fd(), name)?;
    let snap_path = parent.join(name);
    let s = snap_path.to_string_lossy();
    run_tool_retry_busy("btrfs", &["subvolume", "delete", s.as_ref()]).map_err(|e| anyhow::anyhow!(e))
}

enum CaptureGuard {
    None,
    LvmSnap { snap_lv: String, mount_dir: Option<MountGuard> },
    ZfsSnap { snap: String, mount_dir: Option<MountGuard> },
    BtrfsSnap { parent: PathBuf, name: String },
}

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        match self {
            CaptureGuard::None => {}
            CaptureGuard::LvmSnap { snap_lv, mount_dir } => {
                // Drop MountGuard (unmount + remove_dir) strictly before lvremove.
                drop(mount_dir.take());
                if let Err(e) = run_tool_retry_busy("lvremove", &["-f", snap_lv]) {
                    log::warn!("cleaning up LVM snapshot {snap_lv}: {e}");
                }
            }
            CaptureGuard::ZfsSnap { snap, mount_dir } => {
                drop(mount_dir.take());
                if let Err(e) = run_tool_retry_busy("zfs", &["destroy", snap]) {
                    log::warn!("cleaning up ZFS snapshot {snap}: {e}");
                }
            }
            CaptureGuard::BtrfsSnap { parent, name } => {
                if let Err(e) = delete_btrfs_snap_checked(parent, name) {
                    log::warn!("cleaning up btrfs snapshot {}: {e:#}", parent.join(name).display());
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MountEntry {
    pub(crate) major: u32,
    pub(crate) minor: u32,
    pub(crate) root: String,
    pub(crate) mount_point: PathBuf,
    pub(crate) fs_type: String,
    pub(crate) mount_source: String,
}

fn unescape_mountinfo(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && (b'0'..=b'3').contains(&b[i + 1])
            && (b'0'..=b'7').contains(&b[i + 2])
            && (b'0'..=b'7').contains(&b[i + 3])
        {
            let v = ((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 10 {
            continue;
        }
        let Some((maj_s, min_s)) = fields[2].split_once(':') else {
            continue;
        };
        let (Ok(major), Ok(minor)) = (maj_s.parse::<u32>(), min_s.parse::<u32>()) else {
            continue;
        };
        let Some(sep) = fields.iter().skip(6).position(|&f| f == "-").map(|p| p + 6) else {
            continue;
        };
        if sep + 2 >= fields.len() {
            continue;
        }
        entries.push(MountEntry {
            major,
            minor,
            root: unescape_mountinfo(fields[3]),
            mount_point: PathBuf::from(unescape_mountinfo(fields[4])),
            fs_type: unescape_mountinfo(fields[sep + 1]),
            mount_source: unescape_mountinfo(fields[sep + 2]),
        });
    }
    entries
}

pub(crate) fn read_mountinfo() -> Vec<MountEntry> {
    std::fs::read_to_string("/proc/self/mountinfo").map(|t| parse_mountinfo(&t)).unwrap_or_default()
}

pub(crate) fn find_mounts_for_device<'a>(
    entries: &'a [MountEntry],
    major: u32,
    minor: u32,
    canon_dev: &Path,
) -> Vec<&'a MountEntry> {
    entries
        .iter()
        .filter(|e| {
            (e.major == major && e.minor == minor)
                || (e.mount_source.starts_with('/')
                    && std::fs::canonicalize(&e.mount_source).ok().as_deref() == Some(canon_dev))
        })
        .collect()
}

fn is_forbidden_freeze_mount(mount_point: &Path) -> bool {
    mount_point == Path::new("/") || FIFREEZE_FORBIDDEN_PREFIXES.iter().any(|p| mount_point.starts_with(p))
}

fn find_mount_for_file<'a>(
    entries: &'a [MountEntry],
    major: u32,
    minor: u32,
    canon_file: &Path,
) -> Option<&'a MountEntry> {
    entries
        .iter()
        .filter(|e| e.major == major && e.minor == minor && canon_file.starts_with(&e.mount_point))
        .max_by_key(|e| e.mount_point.as_os_str().len())
}

fn rel_path_in_mount(entry: &MountEntry, canon_file: &Path) -> Option<PathBuf> {
    let rel = canon_file.strip_prefix(&entry.mount_point).ok()?;
    let root_sub = entry.root.trim_start_matches('/');
    if root_sub.is_empty() { Some(rel.to_path_buf()) } else { Some(Path::new(root_sub).join(rel)) }
}

fn parse_dm_lvm_name(dm_name: &str) -> Option<(String, String)> {
    // Device-mapper encodes LVM `<vg>-<lv>` by doubling literal hyphens (`-` -> `--`).
    let bytes = dm_name.as_bytes();
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                cur.push('-');
                i += 2;
            } else {
                parts.push(std::mem::take(&mut cur));
                i += 1;
            }
        } else {
            cur.push(bytes[i] as char);
            i += 1;
        }
    }
    parts.push(cur);
    if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        Some((parts.remove(0), parts.remove(0)))
    } else {
        None
    }
}

fn valid_lvm_token(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
}

fn is_lvm_device(major: u32, minor: u32) -> bool {
    let p = format!("/sys/dev/block/{major}:{minor}/dm/uuid");
    std::fs::read_to_string(p).is_ok_and(|u| u.starts_with("LVM-"))
}

fn resolve_lvm_vg_lv(dev_path: &Path, major: u32, minor: u32) -> anyhow::Result<(String, String)> {
    if let Ok(dm_name) = std::fs::read_to_string(format!("/sys/dev/block/{major}:{minor}/dm/name"))
        && let Some((vg, lv)) = parse_dm_lvm_name(dm_name.trim())
        && valid_lvm_token(&vg)
        && valid_lvm_token(&lv)
    {
        return Ok((vg, lv));
    }
    let dev_str = dev_path.to_string_lossy();
    let out = run_tool("lvs", &["--noheadings", "--separator", "/", "-o", "vg_name,lv_name", dev_str.as_ref()])
        .map_err(|e| anyhow::anyhow!("resolving LVM VG/LV for {}: {e}", dev_path.display()))?;
    let (vg, lv) = out
        .trim()
        .split_once('/')
        .with_context(|| format!("unexpected lvs output {:?} for {}", out.trim(), dev_path.display()))?;
    let (vg, lv) = (vg.trim(), lv.trim());
    if !valid_lvm_token(vg) || !valid_lvm_token(lv) {
        bail!("invalid LVM VG/LV name {vg:?}/{lv:?}");
    }
    Ok((vg.to_string(), lv.to_string()))
}

struct ThawState {
    mount_fd: OwnedFd,
    thawed: AtomicBool,
    aborted: AtomicBool,
    done: Mutex<bool>,
    cv: Condvar,
}

impl ThawState {
    fn thaw(&self) {
        if !self.thawed.swap(true, Ordering::AcqRel) {
            loop {
                match ioctl_fithaw(self.mount_fd.as_fd()) {
                    Ok(()) => break,
                    Err(Errno::INTR) => continue,
                    Err(e) => {
                        log::error!("FITHAW failed: {e}");
                        break;
                    }
                }
            }
        }
    }
}

enum FreezeError {
    Unsupported,
    Failed(io::Error),
}

struct ThawGuard {
    state: Arc<ThawState>,
    watchdog: Option<std::thread::JoinHandle<()>>,
}

impl ThawGuard {
    fn freeze(mount_fd: OwnedFd, timeout: Duration) -> Result<Self, FreezeError> {
        ioctl_fifreeze(mount_fd.as_fd()).map_err(|e| match e {
            Errno::OPNOTSUPP | Errno::INVAL | Errno::NOSYS => FreezeError::Unsupported,
            other => FreezeError::Failed(io::Error::from(other)),
        })?;
        // Construct `guard` immediately after `FIFREEZE` so any subsequent failure (including
        // watchdog spawn failure) unconditionally invokes `FITHAW` in `Drop`.
        let state = Arc::new(ThawState {
            mount_fd,
            thawed: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            done: Mutex::new(false),
            cv: Condvar::new(),
        });
        let mut guard = Self { state: state.clone(), watchdog: None };
        let wstate = state;
        let watchdog = std::thread::Builder::new()
            .name("strata-fithaw".into())
            .spawn(move || {
                let deadline = Instant::now() + timeout;
                let timed_out = {
                    let mut done = wstate.done.lock().unwrap_or_else(|e| e.into_inner());
                    while !*done {
                        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                            break;
                        };
                        let (g, res) = wstate.cv.wait_timeout(done, rem).unwrap_or_else(|e| e.into_inner());
                        done = g;
                        if res.timed_out() {
                            break;
                        }
                    }
                    !*done
                };
                if timed_out {
                    wstate.aborted.store(true, Ordering::Release);
                    // Thaw strictly before logging so stderr/journal writes cannot block on a frozen fs.
                    wstate.thaw();
                    log::warn!("FIFREEZE copy exceeded {timeout:?} watchdog; thawed immediately");
                }
            })
            .map_err(FreezeError::Failed)?;
        guard.watchdog = Some(watchdog);
        Ok(guard)
    }

    fn aborted(&self) -> bool {
        self.state.aborted.load(Ordering::Acquire)
    }
}

impl Drop for ThawGuard {
    fn drop(&mut self) {
        self.state.thaw();
        {
            let mut done = self.state.done.lock().unwrap_or_else(|e| e.into_inner());
            *done = true;
            self.state.cv.notify_all();
        }
        if let Some(h) = self.watchdog.take() {
            let _ = h.join();
        }
    }
}

fn create_anon_buffer() -> io::Result<File> {
    match rustix::fs::memfd_create("strata-dev-snap", MemfdFlags::CLOEXEC) {
        Ok(fd) => Ok(File::from(fd)),
        Err(_) => tempfile::tempfile(),
    }
}

fn copy_frozen_device(
    parent_fd: BorrowedFd<'_>,
    leaf: &OsStr,
    dev_path: &Path,
    rdev: u64,
    mount_point: &Path,
    size_bytes: u64,
) -> Result<Option<OwnedFd>, anyhow::Error> {
    let mount_fd = rustix::fs::open(
        mount_point,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
    .with_context(|| format!("opening mountpoint {}", mount_point.display()))?;
    let mount_st = rustix::fs::fstat(&mount_fd).map_err(io::Error::from)?;
    if mount_st.st_dev != rdev {
        bail!(
            "mountpoint {} is on device {}:{}, expected {}:{}",
            mount_point.display(),
            rustix::fs::major(mount_st.st_dev),
            rustix::fs::minor(mount_st.st_dev),
            rustix::fs::major(rdev),
            rustix::fs::minor(rdev),
        );
    }

    // Open dev (O_DIRECT to bypass stale bdev page cache), verify it still points to `rdev`,
    // size the anonymous buffer (verifying it is not backed by `rdev`), and allocate the read
    // buffer before FIFREEZE so nothing blocks on a frozen filesystem.
    let base_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let (dev, mut direct_io) = match rustix::fs::openat(parent_fd, leaf, base_flags | OFlags::DIRECT, Mode::empty()) {
        Ok(fd) => (File::from(fd), true),
        Err(Errno::INVAL) => {
            let fd = rustix::fs::openat(parent_fd, leaf, base_flags, Mode::empty())
                .map_err(io::Error::from)
                .with_context(|| format!("opening {}", dev_path.display()))?;
            (File::from(fd), false)
        }
        Err(e) => return Err(io::Error::from(e)).with_context(|| format!("opening {}", dev_path.display())),
    };
    let dev_st = rustix::fs::fstat(&dev).map_err(io::Error::from)?;
    if FileType::from_raw_mode(dev_st.st_mode) != FileType::BlockDevice || dev_st.st_rdev != rdev {
        bail!("device {} changed while opening for frozen copy", dev_path.display());
    }
    clear_nonblock(dev.as_fd())?;
    let out = create_anon_buffer().context("allocating anonymous snapshot buffer")?;
    let out_st = rustix::fs::fstat(&out).map_err(io::Error::from)?;
    if out_st.st_dev == rdev {
        bail!("anonymous snapshot buffer resides on target device being frozen");
    }
    out.set_len(size_bytes).context("sizing anonymous snapshot buffer")?;
    let mut buf = AlignedBuf::new_zeroed(1024 * 1024);

    let guard = match ThawGuard::freeze(mount_fd, FIFREEZE_WATCHDOG) {
        Ok(g) => g,
        Err(FreezeError::Unsupported) => return Ok(None),
        Err(FreezeError::Failed(e)) => bail!("FIFREEZE on {}: {e}", mount_point.display()),
    };

    let copy_res = (|| -> anyhow::Result<File> {
        if !direct_io {
            flush_bdev_cache(dev.as_fd(), dev_path);
        }
        let mut copied = 0u64;
        while copied < size_bytes {
            if guard.aborted() {
                bail!("FIFREEZE copy exceeded {FIFREEZE_WATCHDOG:?} watchdog; thawed and aborted");
            }
            let want = usize::try_from((size_bytes - copied).min(buf.len() as u64)).unwrap_or(buf.len());
            match rustix::io::pread(&dev, &mut buf[..want], copied) {
                Ok(0) => bail!("unexpected EOF reading {} at offset {copied}/{size_bytes}", dev_path.display()),
                Ok(n) => {
                    pwrite_sparse_blocks(&out, copied, &buf[..n])?;
                    copied += n as u64;
                }
                Err(Errno::INTR) => continue,
                Err(Errno::INVAL) if direct_io => {
                    let fl = rustix::fs::fcntl_getfl(&dev).map_err(io::Error::from)?;
                    rustix::fs::fcntl_setfl(&dev, fl - OFlags::DIRECT).map_err(io::Error::from)?;
                    flush_bdev_cache(dev.as_fd(), dev_path);
                    direct_io = false;
                }
                Err(e) => return Err(io::Error::from(e).into()),
            }
        }
        if guard.aborted() {
            bail!("FIFREEZE copy exceeded {FIFREEZE_WATCHDOG:?} watchdog; thawed and aborted");
        }
        Ok(out)
    })();

    // Unconditionally thaw before returning or propagating any copy error.
    drop(guard);
    Ok(Some(OwnedFd::from(copy_res?)))
}

fn is_hex_suffix(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[derive(Debug, PartialEq, Eq)]
enum StaleSnap {
    Zfs(String),
    Lvm(String),
    UnmountOnly,
}

fn stale_open_target(entry: &MountEntry) -> Option<StaleSnap> {
    let parent = entry.mount_point.parent()?;
    let name = entry.mount_point.file_name()?.to_str()?;
    if parent != Path::new(OPEN_MOUNT_ROOT) || !name.starts_with("strata-") {
        return None;
    }
    if entry.fs_type == "zfs" {
        if let Some((ds, snap)) = entry.mount_source.split_once('@')
            && valid_dataset_name(ds)
            && is_hex_suffix(snap, "strata-file-")
        {
            return Some(StaleSnap::Zfs(entry.mount_source.clone()));
        }
        return Some(StaleSnap::UnmountOnly);
    }
    let lvm_pair = if is_lvm_device(entry.major, entry.minor) {
        resolve_lvm_vg_lv(Path::new(&entry.mount_source), entry.major, entry.minor).ok()
    } else {
        entry
            .mount_source
            .strip_prefix("/dev/mapper/")
            .and_then(parse_dm_lvm_name)
            .filter(|(vg, lv)| valid_lvm_token(vg) && valid_lvm_token(lv))
    };
    if let Some((vg, lv)) = lvm_pair
        && is_hex_suffix(&lv, "strata-file-")
    {
        return Some(StaleSnap::Lvm(format!("{vg}/{lv}")));
    }
    Some(StaleSnap::UnmountOnly)
}

fn parse_stale_lvm_lvs(out: &str) -> Vec<String> {
    let mut res = Vec::new();
    for line in out.lines() {
        let mut parts = line.trim().splitn(3, '/');
        let (Some(vg), Some(lv), Some(origin)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let (vg, lv, origin) = (vg.trim(), lv.trim(), origin.trim());
        // Require a non-empty LVM origin so only snapshot LVs are ever candidates for removal.
        if !origin.is_empty()
            && valid_lvm_token(vg)
            && valid_lvm_token(lv)
            && (is_hex_suffix(lv, "strata-snap-") || is_hex_suffix(lv, "strata-file-"))
        {
            res.push(format!("{vg}/{lv}"));
        }
    }
    res
}

fn parse_stale_zfs_snaps(out: &str) -> Vec<String> {
    let mut res = Vec::new();
    for line in out.lines() {
        let full = line.trim();
        if let Some((ds, snap)) = full.split_once('@')
            && valid_dataset_name(ds)
            && is_hex_suffix(snap, "strata-file-")
        {
            res.push(full.to_string());
        }
    }
    res
}

fn sweep_stale_btrfs_under(mount_point: &Path) {
    let Ok(parent_fd) = open_trusted_btrfs_parent(mount_point) else {
        return;
    };
    let Ok(dir) = rustix::fs::Dir::read_from(&parent_fd) else {
        return;
    };
    for entry in dir {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if !is_hex_suffix(name, ".strata-file-snap-") {
            continue;
        }
        if verify_btrfs_snap_dir(parent_fd.as_fd(), name).is_err() {
            continue;
        }
        let snap_path = mount_point.join(name);
        log::warn!("sweeping stale btrfs snapshot {}", snap_path.display());
        let s = snap_path.to_string_lossy();
        if let Err(e) = run_tool_retry_busy("btrfs", &["subvolume", "delete", s.as_ref()]) {
            log::warn!("sweeping stale btrfs snapshot {}: {e}", snap_path.display());
        }
    }
}

fn sweep_stale_mounts() {
    let mut swept_zfs = HashSet::new();
    let mut swept_lvm = HashSet::new();
    let mounts = read_mountinfo();
    for entry in mounts.iter().rev() {
        let Some(kind) = stale_open_target(entry) else {
            continue;
        };
        log::warn!("sweeping stale strata-open mount {}", entry.mount_point.display());
        unmount_with_retry(&entry.mount_point);
        let _ = std::fs::remove_dir(&entry.mount_point);
        match kind {
            StaleSnap::Zfs(snap) => {
                swept_zfs.insert(snap.clone());
                if let Err(e) = run_tool_retry_busy("zfs", &["destroy", &snap]) {
                    log::warn!("sweeping stale ZFS snapshot {snap}: {e}");
                }
            }
            StaleSnap::Lvm(snap_lv) => {
                swept_lvm.insert(snap_lv.clone());
                if let Err(e) = run_tool_retry_busy("lvremove", &["-f", &snap_lv]) {
                    log::warn!("sweeping stale LVM snapshot {snap_lv}: {e}");
                }
            }
            StaleSnap::UnmountOnly => {}
        }
    }
    if let Ok(entries) = std::fs::read_dir(OPEN_MOUNT_ROOT) {
        for entry in entries.flatten() {
            if entry.file_name().to_str().is_some_and(|n| n.starts_with("strata-")) {
                let _ = std::fs::remove_dir(entry.path());
            }
        }
    }
    if let Ok(out) = run_tool("lvs", &["--noheadings", "--separator", "/", "-o", "vg_name,lv_name,origin"]) {
        for snap_lv in parse_stale_lvm_lvs(&out) {
            if !swept_lvm.insert(snap_lv.clone()) {
                continue;
            }
            log::warn!("sweeping unmounted stale LVM snapshot {snap_lv}");
            if let Err(e) = run_tool_retry_busy("lvremove", &["-f", &snap_lv]) {
                log::warn!("sweeping stale LVM snapshot {snap_lv}: {e}");
            }
        }
    }
    if let Ok(out) = run_tool("zfs", &["list", "-H", "-t", "snapshot", "-o", "name"]) {
        for snap in parse_stale_zfs_snaps(&out) {
            if !swept_zfs.insert(snap.clone()) {
                continue;
            }
            log::warn!("sweeping unmounted stale ZFS snapshot {snap}");
            if let Err(e) = run_tool_retry_busy("zfs", &["destroy", &snap]) {
                log::warn!("sweeping stale ZFS snapshot {snap}: {e}");
            }
        }
    }
    let mut swept_btrfs_mps = HashSet::new();
    for entry in &mounts {
        if entry.fs_type != "btrfs" || !swept_btrfs_mps.insert(entry.mount_point.clone()) {
            continue;
        }
        sweep_stale_btrfs_under(&entry.mount_point);
    }
}

fn is_thin_lvm_lv(origin: &str) -> bool {
    run_tool("lvs", &["--noheadings", "-o", "lv_attr", origin]).is_ok_and(|out| out.trim().starts_with('V'))
}

fn create_lvm_snapshot(origin: &str, snap_name: &str) -> Result<(), String> {
    if is_thin_lvm_lv(origin) {
        return run_tool("lvcreate", &["-s", "-kn", "-n", snap_name, origin]).map(|_| ());
    }
    match run_tool("lvcreate", &["-s", "-L", "1G", "-n", snap_name, origin]) {
        Ok(_) => Ok(()),
        Err(thick_err) => {
            run_tool("lvcreate", &["-s", "-kn", "-n", snap_name, origin]).map(|_| ()).map_err(|_| thick_err)
        }
    }
}

struct Captured {
    fd: OwnedFd,
    size_bytes: u64,
    snapshot_consistent: bool,
    force_resync: bool,
    stat_meta: Option<FileStatMeta>,
    guard: CaptureGuard,
}

fn open_checked_block_device(path: &Path, flush: bool) -> anyhow::Result<(OwnedFd, u64, u64, ResolvedPath)> {
    let resolved = resolve_path_nofollow(
        path,
        WalkOpts { allow_relative: false, create_parents: false, follow_trusted_leaf_symlink: true },
    )?;
    let fd = rustix::fs::openat(
        &resolved.parent_fd,
        &resolved.leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(io::Error::from)
    .with_context(|| format!("opening {}", path.display()))?;
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice {
        bail!("{} is not a block device", path.display());
    }
    clear_nonblock(fd.as_fd())?;
    sysfs::check_not_removable_bus(st.st_rdev)?;
    if flush {
        flush_bdev_cache(fd.as_fd(), path);
    }
    let size_bytes = block_device_size(fd.as_fd())?;
    Ok((fd, st.st_rdev, size_bytes, resolved))
}

fn capture_device_lvm(canon_dev: &Path, maj: u32, min: u32) -> anyhow::Result<Captured> {
    let (vg, lv) = resolve_lvm_vg_lv(canon_dev, maj, min)?;
    let snap_name = format!("strata-snap-{}", random_hex(8));
    let origin = format!("{vg}/{lv}");
    let snap_lv = format!("{vg}/{snap_name}");
    create_lvm_snapshot(&origin, &snap_name).map_err(|e| anyhow::anyhow!("creating LVM snapshot of {origin}: {e}"))?;
    let guard = CaptureGuard::LvmSnap { snap_lv: snap_lv.clone(), mount_dir: None };
    let snap_dev = format!("/dev/{snap_lv}");
    let (fd, _rdev, size_bytes, _resolved) = open_checked_block_device(Path::new(&snap_dev), true)?;
    Ok(Captured { fd, size_bytes, snapshot_consistent: true, force_resync: true, stat_meta: None, guard })
}

fn capture_device(dev_path: &Path) -> anyhow::Result<Captured> {
    let (fd, rdev, size_bytes, resolved) = open_checked_block_device(dev_path, false)?;
    let maj = rustix::fs::major(rdev);
    let min = rustix::fs::minor(rdev);
    let mounts = read_mountinfo();
    let dev_mounts = find_mounts_for_device(&mounts, maj, min, &resolved.resolved);

    let Some(&mount) = dev_mounts.first() else {
        flush_bdev_cache(fd.as_fd(), dev_path);
        return Ok(Captured {
            fd,
            size_bytes,
            snapshot_consistent: true,
            force_resync: true,
            stat_meta: None,
            guard: CaptureGuard::None,
        });
    };

    if is_lvm_device(maj, min) {
        match capture_device_lvm(&resolved.resolved, maj, min) {
            Ok(c) => return Ok(c),
            Err(e) => {
                log::warn!(
                    "LVM snapshot capture of {} failed ({e:#}); falling back to freeze/live capture",
                    dev_path.display()
                );
            }
        }
    }

    let any_forbidden = dev_mounts.iter().any(|m| is_forbidden_freeze_mount(&m.mount_point));
    let freeze_allowed =
        matches!(mount.fs_type.as_str(), "ext4" | "xfs") && size_bytes <= MAX_FIFREEZE_SIZE && !any_forbidden;
    if freeze_allowed {
        if let Some(buf_fd) = copy_frozen_device(
            resolved.parent_fd.as_fd(),
            &resolved.leaf,
            &resolved.resolved,
            rdev,
            &mount.mount_point,
            size_bytes,
        )? {
            return Ok(Captured {
                fd: buf_fd,
                size_bytes,
                snapshot_consistent: true,
                force_resync: true,
                stat_meta: None,
                guard: CaptureGuard::None,
            });
        }
        return capture_live_device(fd, rdev, size_bytes, dev_path, mount);
    }

    capture_live_device(fd, rdev, size_bytes, dev_path, mount)
}

fn capture_live_device(
    fd: OwnedFd,
    rdev: u64,
    size_bytes: u64,
    dev_path: &Path,
    mount: &MountEntry,
) -> anyhow::Result<Captured> {
    if let Ok(mount_fd) = rustix::fs::open(
        &mount.mount_point,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        match rustix::fs::fstat(&mount_fd) {
            Ok(st) if st.st_dev == rdev => {
                if let Err(e) = rustix::fs::syncfs(&mount_fd) {
                    log::warn!("syncfs({}) failed: {e}", mount.mount_point.display());
                }
            }
            Ok(st) => {
                log::warn!(
                    "skipping syncfs on {}: mountpoint device {}:{} != {}:{}",
                    mount.mount_point.display(),
                    rustix::fs::major(st.st_dev),
                    rustix::fs::minor(st.st_dev),
                    rustix::fs::major(rdev),
                    rustix::fs::minor(rdev),
                );
            }
            Err(e) => log::warn!("fstat({}) failed before syncfs: {e}", mount.mount_point.display()),
        }
    }
    flush_bdev_cache(fd.as_fd(), dev_path);
    if size_bytes > LARGE_LIVE_WARN_SIZE {
        log::warn!(
            "capturing large mounted {} device {} ({} bytes, mounted at {}) live without a snapshot: \
             backup is crash-consistent only; use ZFS or LVM for snapshot-consistent backups",
            mount.fs_type,
            dev_path.display(),
            size_bytes,
            mount.mount_point.display()
        );
    } else {
        log::warn!(
            "capturing mounted {} device {} (mounted at {}) live after syncfs: backup is crash-consistent only",
            mount.fs_type,
            dev_path.display(),
            mount.mount_point.display()
        );
    }
    Ok(Captured {
        fd,
        size_bytes,
        snapshot_consistent: false,
        force_resync: true,
        stat_meta: None,
        guard: CaptureGuard::None,
    })
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct WalkOpts {
    pub allow_relative: bool,
    pub create_parents: bool,
    pub follow_trusted_leaf_symlink: bool,
}

pub(crate) struct ResolvedPath {
    pub parent_fd: OwnedFd,
    pub leaf: OsString,
    pub resolved: PathBuf,
    pub followed_leaf_symlink: bool,
}

enum WalkComp {
    Root,
    Parent,
    Normal(OsString),
}

fn check_trusted_ancestor_chain(
    root_fd: BorrowedFd<'_>,
    stack: &[(OsString, OwnedFd)],
    expected_uid: u32,
) -> anyhow::Result<()> {
    let mut cur_path = PathBuf::from("/");
    check_trusted_dir_stat_uid(root_fd, &cur_path, expected_uid)?;
    for (seg, fd) in stack {
        cur_path.push(seg);
        check_trusted_dir_stat_uid(fd.as_fd(), &cur_path, expected_uid)?;
    }
    Ok(())
}

fn normalize_input_segs(path: &Path, allow_relative: bool) -> anyhow::Result<Vec<OsString>> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() {
        bail!("path must not be empty");
    }
    if raw.contains(&0) {
        bail!("path {} contains NUL byte", path.display());
    }
    if raw == b"." || raw.ends_with(b"/") || raw.ends_with(b"/.") {
        bail!("path {} must name a file, not a directory", path.display());
    }
    if !path.is_absolute() && !allow_relative {
        bail!("path {} must be absolute", path.display());
    }
    let mut input_segs = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(s) => input_segs.push(s.to_os_string()),
            Component::ParentDir | Component::Prefix(_) => {
                bail!("refusing non-normalized path component in {}", path.display());
            }
        }
    }
    if input_segs.is_empty() {
        bail!("path {} has no file name", path.display());
    }
    let mut segs = Vec::new();
    if !path.is_absolute() {
        let cwd = std::env::current_dir().context("determining current working directory")?;
        if cwd.as_os_str().as_bytes().contains(&0) || !cwd.is_absolute() {
            bail!("invalid current working directory {}", cwd.display());
        }
        for c in cwd.components() {
            match c {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(s) => segs.push(s.to_os_string()),
                Component::ParentDir | Component::Prefix(_) => {
                    bail!("refusing non-normalized current working directory {}", cwd.display());
                }
            }
        }
    }
    segs.extend(input_segs);
    Ok(segs)
}

#[allow(clippy::too_many_arguments)]
fn expand_trusted_symlink(
    root_fd: BorrowedFd<'_>,
    stack: &[(OsString, OwnedFd)],
    seg: &OsStr,
    link_st: &rustix::fs::Stat,
    orig_path: &Path,
    trusted_uid: u32,
    is_leaf: bool,
    hops: &mut usize,
    pending: &mut VecDeque<WalkComp>,
) -> anyhow::Result<()> {
    let kind = if is_leaf { "leaf" } else { "component" };
    if link_st.st_uid != trusted_uid {
        bail!(
            "refusing symlink {kind} {:?} owned by uid {} while resolving {}",
            seg,
            link_st.st_uid,
            orig_path.display()
        );
    }
    // Every ancestor from `/` through `cur_fd` must be root-owned and non-group/world-writable;
    // checking only `cur_fd` would allow a root-owned dir/symlink inside a user- or world-writable parent.
    check_trusted_ancestor_chain(root_fd, stack, trusted_uid)
        .with_context(|| format!("refusing symlink {kind} {:?} while resolving {}", seg, orig_path.display()))?;
    *hops += 1;
    if *hops > MAX_SYMLINK_HOPS {
        bail!("too many levels of symbolic links resolving {}", orig_path.display());
    }
    let cur_fd = stack.last().map_or(root_fd, |(_, fd)| fd.as_fd());
    let target = rustix::fs::readlinkat(cur_fd, seg, Vec::new())
        .map_err(io::Error::from)
        .with_context(|| format!("reading symlink {:?} in {}", seg, orig_path.display()))?;
    let target_bytes = target.as_bytes();
    if target_bytes.is_empty() {
        bail!("empty symlink target for {:?} in {}", seg, orig_path.display());
    }
    if is_leaf && (target_bytes == b"." || target_bytes.ends_with(b"/") || target_bytes.ends_with(b"/.")) {
        bail!("symlink leaf {:?} in {} points to a directory", seg, orig_path.display());
    }
    let target_path = Path::new(OsStr::from_bytes(target_bytes));
    let mut expanded = Vec::new();
    for tc in target_path.components() {
        match tc {
            Component::RootDir => expanded.push(WalkComp::Root),
            Component::CurDir => {}
            Component::ParentDir => expanded.push(WalkComp::Parent),
            Component::Normal(s) => expanded.push(WalkComp::Normal(s.to_os_string())),
            Component::Prefix(_) => bail!("invalid symlink target in {}", orig_path.display()),
        }
    }
    if is_leaf && !matches!(expanded.last(), Some(WalkComp::Normal(_))) {
        bail!("symlink leaf {:?} in {} has no file name", seg, orig_path.display());
    }
    for tc in expanded.into_iter().rev() {
        pending.push_front(tc);
    }
    Ok(())
}

// Walks `segs` from `root_fd` component-by-component with `O_NOFOLLOW`, permitting symlink
// expansion ONLY when `link_st.st_uid == trusted_uid` AND every ancestor from `root_fd`
// through `cur_fd` passes `check_trusted_dir_stat_uid`. Non-symlink user directories are
// traversed normally without requiring root ownership.
fn walk_from_root(
    root_fd: OwnedFd,
    segs: Vec<OsString>,
    orig_path: &Path,
    opts: WalkOpts,
    allow_missing_parent: bool,
    trusted_uid: u32,
) -> anyhow::Result<Option<ResolvedPath>> {
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut stack: Vec<(OsString, OwnedFd)> = Vec::new();
    let mut pending: VecDeque<WalkComp> = segs.into_iter().map(WalkComp::Normal).collect();
    let mut hops = 0usize;
    let mut followed_leaf_symlink = false;

    while let Some(comp) = pending.pop_front() {
        match comp {
            WalkComp::Root => stack.clear(),
            WalkComp::Parent => {
                stack.pop();
            }
            WalkComp::Normal(seg) => {
                let cur_fd = stack.last().map_or(root_fd.as_fd(), |(_, fd)| fd.as_fd());
                if pending.is_empty() {
                    if opts.follow_trusted_leaf_symlink {
                        match rustix::fs::statat(cur_fd, &seg, AtFlags::SYMLINK_NOFOLLOW) {
                            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
                                expand_trusted_symlink(
                                    root_fd.as_fd(),
                                    &stack,
                                    &seg,
                                    &st,
                                    orig_path,
                                    trusted_uid,
                                    true,
                                    &mut hops,
                                    &mut pending,
                                )?;
                                followed_leaf_symlink = true;
                                continue;
                            }
                            Ok(_) | Err(Errno::NOENT) => {}
                            Err(e) => {
                                return Err(io::Error::from(e)).with_context(|| {
                                    format!("stat {:?} while resolving {}", seg, orig_path.display())
                                });
                            }
                        }
                    }
                    let mut resolved = PathBuf::from("/");
                    for (s, _) in &stack {
                        resolved.push(s);
                    }
                    resolved.push(&seg);
                    let parent_fd = match stack.pop() {
                        Some((_, fd)) => fd,
                        None => root_fd,
                    };
                    return Ok(Some(ResolvedPath { parent_fd, leaf: seg, resolved, followed_leaf_symlink }));
                }

                let open_res = match rustix::fs::openat(cur_fd, &seg, dir_flags, Mode::empty()) {
                    Err(Errno::NOENT) if opts.create_parents => {
                        match rustix::fs::mkdirat(cur_fd, &seg, Mode::from_raw_mode(0o755)) {
                            Ok(()) | Err(Errno::EXIST) => {}
                            Err(e) => {
                                return Err(io::Error::from(e)).with_context(|| {
                                    format!("creating directory {:?} while resolving {}", seg, orig_path.display())
                                });
                            }
                        }
                        rustix::fs::openat(cur_fd, &seg, dir_flags, Mode::empty())
                    }
                    other => other,
                };
                match open_res {
                    Ok(next_fd) => stack.push((seg, next_fd)),
                    Err(Errno::NOENT) if allow_missing_parent => return Ok(None),
                    Err(Errno::LOOP | Errno::NOTDIR) => {
                        let link_st = rustix::fs::statat(cur_fd, &seg, AtFlags::SYMLINK_NOFOLLOW)
                            .map_err(io::Error::from)
                            .with_context(|| format!("stat {:?} while resolving {}", seg, orig_path.display()))?;
                        if FileType::from_raw_mode(link_st.st_mode) != FileType::Symlink {
                            bail!("{:?} in {} is not a directory", seg, orig_path.display());
                        }
                        expand_trusted_symlink(
                            root_fd.as_fd(),
                            &stack,
                            &seg,
                            &link_st,
                            orig_path,
                            trusted_uid,
                            false,
                            &mut hops,
                            &mut pending,
                        )?;
                    }
                    Err(e) => {
                        return Err(io::Error::from(e))
                            .with_context(|| format!("traversing {:?} while resolving {}", seg, orig_path.display()));
                    }
                }
            }
        }
    }
    bail!("path {} has no file name", orig_path.display())
}

fn open_root_dir() -> anyhow::Result<OwnedFd> {
    rustix::fs::open("/", OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
        .map_err(io::Error::from)
        .context("opening /")
}

pub(crate) fn probe_path_nofollow(path: &Path, opts: WalkOpts) -> anyhow::Result<Option<ResolvedPath>> {
    let segs = normalize_input_segs(path, opts.allow_relative)?;
    let root_fd = open_root_dir()?;
    walk_from_root(root_fd, segs, path, opts, true, 0)
}

pub(crate) fn resolve_path_nofollow(path: &Path, opts: WalkOpts) -> anyhow::Result<ResolvedPath> {
    let segs = normalize_input_segs(path, opts.allow_relative)?;
    let root_fd = open_root_dir()?;
    walk_from_root(root_fd, segs, path, opts, false, 0)?
        .with_context(|| format!("parent directory missing for {}", path.display()))
}

fn open_regular_leaf_ro(
    resolved: ResolvedPath,
    orig_path: &Path,
) -> anyhow::Result<(OwnedFd, rustix::fs::Stat, PathBuf)> {
    let fd = rustix::fs::openat(
        &resolved.parent_fd,
        &resolved.leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(io::Error::from)
    .with_context(|| format!("opening {}", orig_path.display()))?;
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        bail!("{} is not a regular file", orig_path.display());
    }
    clear_nonblock(fd.as_fd())?;
    Ok((fd, st, resolved.resolved))
}

fn open_live_file_nofollow(path: &Path) -> anyhow::Result<(OwnedFd, rustix::fs::Stat, PathBuf)> {
    let resolved = resolve_path_nofollow(path, WalkOpts::default())?;
    open_regular_leaf_ro(resolved, path)
}

fn open_regular_under_root(root_dir: &Path, rel: &Path) -> anyhow::Result<(OwnedFd, rustix::fs::Stat)> {
    let mut parts = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(seg) => parts.push(seg),
            _ => bail!("invalid relative path component in {}", rel.display()),
        }
    }
    let Some((leaf, parents)) = parts.split_last() else {
        bail!("empty relative path under {}", root_dir.display());
    };
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir_fd = rustix::fs::open(root_dir, dir_flags, Mode::empty())
        .map_err(io::Error::from)
        .with_context(|| format!("opening snapshot root {}", root_dir.display()))?;
    for seg in parents {
        dir_fd = rustix::fs::openat(&dir_fd, *seg, dir_flags, Mode::empty())
            .map_err(io::Error::from)
            .with_context(|| format!("traversing {} under {}", rel.display(), root_dir.display()))?;
    }
    let fd = rustix::fs::openat(
        &dir_fd,
        *leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(io::Error::from)
    .with_context(|| format!("opening {} under {}", rel.display(), root_dir.display()))?;
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        bail!("{} under {} is not a regular file", rel.display(), root_dir.display());
    }
    clear_nonblock(fd.as_fd())?;
    Ok((fd, st))
}

struct LiveFile {
    canon: PathBuf,
    fd: OwnedFd,
    meta: FileStatMeta,
    f_type: u64,
    unreliable_mtime: bool,
}

fn open_live_file(path: &Path) -> anyhow::Result<LiveFile> {
    let (fd, st, resolved) = open_live_file_nofollow(path)?;
    sysfs::check_not_removable_bus_for_file(st.st_dev, Some(&resolved))?;
    let meta = FileStatMeta::from_stat(&st);
    let f_type = rustix::fs::fstatfs(&fd).map_err(io::Error::from)?.f_type as u64;
    let unreliable_mtime = is_unreliable_mtime_fs(f_type) || meta.mtime_nsec == 0;
    Ok(LiveFile { canon: resolved, fd, meta, f_type, unreliable_mtime })
}

fn stat_file_path(file_path: &Path) -> anyhow::Result<(bool, FileStatMeta)> {
    let f = open_live_file(file_path)?;
    Ok((f.unreliable_mtime, f.meta))
}

fn snapshot_stat_meta(pre_meta: FileStatMeta, snap_st: &rustix::fs::Stat) -> Option<FileStatMeta> {
    if snap_st.st_ino != pre_meta.ino {
        return None;
    }
    let mut meta = FileStatMeta::from_stat(snap_st);
    // Preserve the live mount's st_dev since the temporary RO snapshot mount gets a fresh st_dev.
    meta.dev = pre_meta.dev;
    Some(meta)
}

fn finish_file_snapshot(
    root_dir: &Path,
    rel: &Path,
    pre_meta: FileStatMeta,
    unreliable_mtime: bool,
    guard: CaptureGuard,
) -> anyhow::Result<Captured> {
    let (fd, snap_st) = open_regular_under_root(root_dir, rel)?;
    let size_bytes = snap_st.st_size.max(0) as u64;
    let stat_meta = snapshot_stat_meta(pre_meta, &snap_st);
    Ok(Captured {
        fd,
        size_bytes,
        snapshot_consistent: true,
        force_resync: unreliable_mtime || stat_meta.is_none_or(|m| m.mtime_nsec == 0),
        stat_meta,
        guard,
    })
}

fn capture_file(file_path: &Path) -> anyhow::Result<Captured> {
    let live = open_live_file(file_path)?;
    let maj = rustix::fs::major(live.meta.dev);
    let min = rustix::fs::minor(live.meta.dev);
    let mounts = read_mountinfo();
    let mount = find_mount_for_file(&mounts, maj, min, &live.canon);

    if live.f_type == ZFS_SUPER_MAGIC
        && let Some(m) = mount
        && m.fs_type == "zfs"
        && let Some(rel) = rel_path_in_mount(m, &live.canon)
    {
        match capture_file_zfs(&m.mount_source, &rel, live.meta, live.unreliable_mtime) {
            Ok(c) => return Ok(c),
            Err(e) => {
                log::warn!("ZFS snapshot capture of {} failed ({e:#}); falling back to live read", live.canon.display())
            }
        }
    }

    if live.f_type == BTRFS_SUPER_MAGIC
        && let Some(m) = mount
        && let Ok(rel) = live.canon.strip_prefix(&m.mount_point)
    {
        match capture_file_btrfs(&m.mount_point, rel, live.meta, live.unreliable_mtime) {
            Ok(c) => return Ok(c),
            Err(e) => {
                log::warn!(
                    "btrfs snapshot capture of {} failed ({e:#}); falling back to live read",
                    live.canon.display()
                )
            }
        }
    }

    if is_lvm_device(maj, min)
        && let Some(m) = mount
        && let Some(rel) = rel_path_in_mount(m, &live.canon)
    {
        let dev_path = Path::new(&m.mount_source);
        match capture_file_lvm(dev_path, maj, min, &m.fs_type, &rel, live.meta, live.unreliable_mtime) {
            Ok(c) => return Ok(c),
            Err(e) => {
                log::warn!("LVM snapshot capture of {} failed ({e:#}); falling back to live read", live.canon.display())
            }
        }
    }

    Ok(Captured {
        fd: live.fd,
        size_bytes: live.meta.size,
        snapshot_consistent: false,
        force_resync: live.unreliable_mtime,
        stat_meta: Some(live.meta),
        guard: CaptureGuard::None,
    })
}

fn capture_file_zfs(
    dataset: &str,
    rel: &Path,
    pre_meta: FileStatMeta,
    unreliable_mtime: bool,
) -> anyhow::Result<Captured> {
    if !valid_dataset_name(dataset) {
        bail!("invalid ZFS dataset {dataset:?}");
    }
    let snap = format!("{dataset}@strata-file-{}", random_hex(8));
    run_tool("zfs", &["snapshot", &snap]).map_err(|e| anyhow::anyhow!(e))?;
    let mut guard = CaptureGuard::ZfsSnap { snap: snap.clone(), mount_dir: None };
    let mut mount_guard = MountGuard::create("strata-file-")?;
    let root = mount_guard.path().to_path_buf();
    let mp = root.to_string_lossy().into_owned();
    run_tool("mount", &["-t", "zfs", "-o", "ro,nosuid,nodev,noexec", &snap, &mp]).map_err(|e| anyhow::anyhow!(e))?;
    mount_guard.mark_mounted();
    if let CaptureGuard::ZfsSnap { mount_dir, .. } = &mut guard {
        *mount_dir = Some(mount_guard);
    }
    finish_file_snapshot(&root, rel, pre_meta, unreliable_mtime, guard)
}

fn capture_file_btrfs(
    subvol_mp: &Path,
    rel: &Path,
    pre_meta: FileStatMeta,
    unreliable_mtime: bool,
) -> anyhow::Result<Captured> {
    // Only place temporary btrfs snapshots inside a root-owned, non-group/world-writable btrfs
    // mountpoint so unprivileged users cannot swap `.strata-file-snap-*` with a symlink before cleanup.
    let _parent_fd = open_trusted_btrfs_parent(subvol_mp)?;
    let snap_name = format!(".strata-file-snap-{}", random_hex(8));
    let snap_path = subvol_mp.join(&snap_name);
    let src_s = subvol_mp.to_string_lossy();
    let dst_s = snap_path.to_string_lossy();
    run_tool("btrfs", &["subvolume", "snapshot", "-r", src_s.as_ref(), dst_s.as_ref()])
        .map_err(|e| anyhow::anyhow!(e))?;
    let guard = CaptureGuard::BtrfsSnap { parent: subvol_mp.to_path_buf(), name: snap_name };
    finish_file_snapshot(&snap_path, rel, pre_meta, unreliable_mtime, guard)
}

fn capture_file_lvm(
    dev_path: &Path,
    maj: u32,
    min: u32,
    fs_type: &str,
    rel: &Path,
    pre_meta: FileStatMeta,
    unreliable_mtime: bool,
) -> anyhow::Result<Captured> {
    let (vg, lv) = resolve_lvm_vg_lv(dev_path, maj, min)?;
    let snap_name = format!("strata-file-{}", random_hex(8));
    let origin = format!("{vg}/{lv}");
    let snap_lv = format!("{vg}/{snap_name}");
    create_lvm_snapshot(&origin, &snap_name).map_err(|e| anyhow::anyhow!(e))?;
    let mut guard = CaptureGuard::LvmSnap { snap_lv: snap_lv.clone(), mount_dir: None };
    let mut mount_guard = MountGuard::create("strata-lvm-")?;
    let root = mount_guard.path().to_path_buf();
    let snap_dev = format!("/dev/{snap_lv}");
    let mp = root.to_string_lossy().into_owned();
    // XFS refuses to mount a duplicate UUID alongside the live volume without `nouuid`.
    let opts = if fs_type == "xfs" { "ro,nosuid,nodev,noexec,nouuid" } else { "ro,nosuid,nodev,noexec" };
    run_tool("mount", &["-o", opts, &snap_dev, &mp]).map_err(|e| anyhow::anyhow!(e))?;
    mount_guard.mark_mounted();
    if let CaptureGuard::LvmSnap { mount_dir, .. } = &mut guard {
        *mount_dir = Some(mount_guard);
    }
    finish_file_snapshot(&root, rel, pre_meta, unreliable_mtime, guard)
}

fn send_resp(sock: &LocalSock, resp: &OpenResp, fds: &[BorrowedFd<'_>]) -> anyhow::Result<()> {
    let buf = resp.encode()?;
    sock.send(&buf, fds)?;
    Ok(())
}

pub struct OpenServer {
    config_path: PathBuf,
    client_uid: u32,
    sem: Arc<ConnSemaphore>,
}

impl OpenServer {
    pub fn new(config_path: PathBuf, client_uid: u32) -> Self {
        Self { config_path, client_uid, sem: ConnSemaphore::new(MAX_OPEN_CONNS) }
    }

    pub fn serve_listener(self: Arc<Self>, listener: LocalListener) -> anyhow::Result<()> {
        if rustix::process::geteuid().is_root() {
            sweep_stale_mounts();
        }
        loop {
            let Some(sock) =
                accept_resilient(|| listener.accept(), || false, |e| log::warn!("strata-open accept failed: {e}"))?
            else {
                return Ok(());
            };
            let Some(permit) = self.sem.try_acquire() else {
                log::warn!("strata-open connection cap ({}) reached; dropping connection", self.sem.max());
                drop(sock);
                continue;
            };
            let srv = self.clone();
            if let Err(e) = std::thread::Builder::new().spawn(move || {
                let _permit = permit;
                if let Err(e) = srv.serve_conn(&sock) {
                    log::warn!("strata-open connection error: {e:#}");
                }
            }) {
                log::error!("spawning strata-open handler thread failed: {e}");
            }
        }
    }

    pub fn serve_conn(&self, sock: &LocalSock) -> anyhow::Result<()> {
        let peer_uid = sock.peer_uid().context("SO_PEERCRED failed")?;
        if peer_uid != self.client_uid && peer_uid != 0 {
            log::warn!("strata-open rejected unauthorized uid {peer_uid}");
            return Ok(());
        }
        let _ = sock.set_recv_timeout(Some(OPEN_IO_TIMEOUT));
        let _ = sock.set_send_timeout(Some(OPEN_IO_TIMEOUT));
        let Some(rcv) = sock.recv()? else {
            return Ok(());
        };
        if !rcv.fds.is_empty() {
            let _ = send_resp(sock, &OpenResp::error("unexpected descriptor"), &[]);
            return Ok(());
        }
        let req = match OpenReq::decode(&rcv.msg) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_resp(sock, &OpenResp::error(e.to_string()), &[]);
                return Ok(());
            }
        };
        match req {
            OpenReq::OpenSource { source_name } => match self.open_allowed(&source_name) {
                Ok(captured) => {
                    // Bind `_guard` before `fd` so `fd` always closes before `CaptureGuard::drop`
                    // unmounts/destroys temporary snapshots, even if `sock.send` returns EPIPE.
                    let _guard = captured.guard;
                    let fd = captured.fd;
                    let resp = OpenResp::Opened {
                        size_bytes: captured.size_bytes,
                        snapshot_consistent: captured.snapshot_consistent,
                        force_resync: captured.force_resync,
                        stat_meta: captured.stat_meta,
                    };
                    send_resp(sock, &resp, &[fd.as_fd()])?;
                    drop(fd);
                    if !matches!(_guard, CaptureGuard::None) {
                        let _ = sock.set_recv_timeout(None);
                        loop {
                            match sock.recv() {
                                Ok(None) => break,
                                Ok(Some(_)) => continue,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(_) => break,
                            }
                        }
                    }
                    drop(_guard);
                }
                Err(e) => {
                    let _ = send_resp(sock, &OpenResp::error(format!("{e:#}")), &[]);
                }
            },
            OpenReq::StatSource { source_name } => match self.stat_allowed(&source_name) {
                Ok((force_resync, stat_meta)) => {
                    send_resp(sock, &OpenResp::Stat { force_resync, stat_meta }, &[])?;
                }
                Err(e) => {
                    let _ = send_resp(sock, &OpenResp::error(format!("{e:#}")), &[]);
                }
            },
        }
        Ok(())
    }

    fn load_source(&self, source_name: &str) -> anyhow::Result<SourceConfig> {
        if !valid_name(source_name) {
            bail!("invalid source name {source_name:?}");
        }
        let cfg = ClientConfig::load(&self.config_path)?;
        cfg.sources.get(source_name).cloned().with_context(|| format!("unknown source {source_name:?}"))
    }

    fn open_allowed(&self, source_name: &str) -> anyhow::Result<Captured> {
        let src = self.load_source(source_name)?;
        match src.target()? {
            SourceTarget::File(p) => capture_file(p),
            SourceTarget::Device(p) => capture_device(p),
            SourceTarget::Dataset(_) => bail!("source {source_name:?} is a dataset source, not a file or device"),
        }
    }

    fn stat_allowed(&self, source_name: &str) -> anyhow::Result<(bool, FileStatMeta)> {
        let src = self.load_source(source_name)?;
        match src.target()? {
            SourceTarget::File(p) => stat_file_path(p),
            SourceTarget::Device(_) => bail!("source {source_name:?} is a device source, not a file"),
            SourceTarget::Dataset(_) => bail!("source {source_name:?} is a dataset source, not a file"),
        }
    }
}

pub struct OpenedSource {
    pub file: File,
    pub size_bytes: u64,
    pub snapshot_consistent: bool,
    pub force_resync: bool,
    pub stat_meta: Option<FileStatMeta>,
    // Declared after `file` so the RO descriptor closes before the socket disconnects and
    // triggers `strata-open` to unmount/destroy any temporary snapshot.
    _lease: Option<LocalSock>,
}

#[derive(Clone, Debug)]
pub enum OpenClient {
    Socket(PathBuf),
    Direct,
}

impl OpenClient {
    fn rpc(path: &Path, req: &OpenReq) -> anyhow::Result<(LocalSock, OpenResp, Option<OwnedFd>)> {
        let sock =
            LocalSock::connect(path).with_context(|| format!("connecting to strata-open at {}", path.display()))?;
        let buf = req.encode()?;
        sock.send(&buf, &[])?;
        let mut rcv = sock.recv()?.context("strata-open closed the connection")?;
        if rcv.fds.len() > 1 {
            bail!("strata-open sent more than one descriptor");
        }
        Ok((sock, OpenResp::decode(&rcv.msg)?, rcv.fds.pop()))
    }

    pub fn stat_file(&self, source_name: &str, src: &SourceConfig) -> anyhow::Result<(bool, FileStatMeta)> {
        match self {
            OpenClient::Socket(path) => {
                let (_sock, resp, fd) = Self::rpc(path, &OpenReq::StatSource { source_name: source_name.to_string() })?;
                if fd.is_some() {
                    bail!("strata-open sent unexpected descriptor for StatSource");
                }
                match resp {
                    OpenResp::Stat { force_resync, stat_meta } => Ok((force_resync, stat_meta)),
                    OpenResp::Error { message } => bail!("strata-open refused stat {source_name}: {message}"),
                    other => bail!("unexpected strata-open reply to StatSource: {other:?}"),
                }
            }
            OpenClient::Direct => match src.target()? {
                SourceTarget::File(path) => stat_file_path(path),
                SourceTarget::Device(_) => bail!("source {source_name:?} is a device source, not a file"),
                SourceTarget::Dataset(_) => bail!("source {source_name:?} is a dataset source, not a file"),
            },
        }
    }

    pub fn open(&self, source_name: &str, src: &SourceConfig) -> anyhow::Result<OpenedSource> {
        match self {
            OpenClient::Socket(path) => {
                let (sock, resp, fd) = Self::rpc(path, &OpenReq::OpenSource { source_name: source_name.to_string() })?;
                match (resp, fd) {
                    (OpenResp::Opened { size_bytes, snapshot_consistent, force_resync, stat_meta }, Some(fd)) => {
                        Ok(OpenedSource {
                            file: File::from(fd),
                            size_bytes,
                            snapshot_consistent,
                            force_resync,
                            stat_meta,
                            _lease: Some(sock),
                        })
                    }
                    (OpenResp::Opened { .. }, None) => bail!("strata-open returned Opened without a descriptor"),
                    (OpenResp::Error { message }, _) => bail!("strata-open refused {source_name}: {message}"),
                    (other, _) => bail!("unexpected strata-open reply to OpenSource: {other:?}"),
                }
            }
            OpenClient::Direct => match src.target()? {
                SourceTarget::File(path) => {
                    let f = open_live_file(path)?;
                    Ok(OpenedSource {
                        file: File::from(f.fd),
                        size_bytes: f.meta.size,
                        snapshot_consistent: false,
                        force_resync: f.unreliable_mtime,
                        stat_meta: Some(f.meta),
                        _lease: None,
                    })
                }
                SourceTarget::Device(path) => {
                    let (fd, _rdev, size_bytes, _resolved) = open_checked_block_device(path, true)?;
                    Ok(OpenedSource {
                        file: File::from(fd),
                        size_bytes,
                        snapshot_consistent: false,
                        force_resync: true,
                        stat_meta: None,
                        _lease: None,
                    })
                }
                SourceTarget::Dataset(_) => bail!("source {source_name:?} is a dataset source, not a file or device"),
            },
        }
    }
}

pub fn is_connected_socket(fd: BorrowedFd<'_>) -> bool {
    rustix::net::getpeername(fd).is_ok()
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use strata_proto::crypto::Ed25519Seed;

    #[test]
    fn open_ipc_canonical_roundtrip() {
        for req in
            [OpenReq::OpenSource { source_name: "vm1".into() }, OpenReq::StatSource { source_name: "vm1".into() }]
        {
            assert_eq!(OpenReq::decode(&req.encode().unwrap()).unwrap(), req);
        }

        let meta = FileStatMeta {
            dev: 1,
            ino: 2,
            size: 65_536,
            mtime_sec: 1_700_000_000,
            mtime_nsec: 123_456_789,
            ctime_sec: 1_700_000_001,
            ctime_nsec: 987_654_321,
        };
        let resps = vec![
            OpenResp::Opened {
                size_bytes: 65_536,
                snapshot_consistent: true,
                force_resync: false,
                stat_meta: Some(meta),
            },
            OpenResp::Opened { size_bytes: 1 << 20, snapshot_consistent: false, force_resync: true, stat_meta: None },
            OpenResp::Stat { force_resync: false, stat_meta: meta },
            OpenResp::error("bad\0msg"),
        ];
        for r in resps {
            assert_eq!(OpenResp::decode(&r.encode().unwrap()).unwrap(), r);
        }

        // Absent stat_meta with non-zero fields must be rejected for canonical encoding.
        let mut raw =
            *OpenResp::Opened { size_bytes: 0, snapshot_consistent: false, force_resync: false, stat_meta: None }
                .encode()
                .unwrap();
        raw[20] = 1;
        assert!(OpenResp::decode(&raw).is_err());
    }

    #[test]
    fn mountinfo_unescape_freeze_guard_and_dm_lvm_parsing() {
        let sample = "\
36 1 0:44 / /tank/my\\040vms rw,noatime - zfs rpool/vms rw,xattr
42 1 253:2 /sub /mnt/data rw - ext4 /dev/mapper/vg--main-lv--vm rw
43 1 253:2 / /var/lib/bind rw - ext4 /dev/mapper/vg--main-lv--vm rw
44 1 0:55 / /run/strata-open/strata-file-abc ro - zfs rpool/vms@strata-file-0123abcd ro
45 1 253:9 / /run/strata-open/strata-lvm-xyz ro - ext4 /dev/mapper/vg0-strata--file--deadbeef ro
46 1 0:56 / /run/strata-open/strata-file-other ro - zfs rpool/vms@manual-snap ro
";
        let entries = parse_mountinfo(sample);
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[0].mount_point, PathBuf::from("/tank/my vms"));
        assert_eq!(entries[0].fs_type, "zfs");
        assert_eq!(entries[0].mount_source, "rpool/vms");
        let m = find_mount_for_file(&entries, 0, 44, Path::new("/tank/my vms/win11.img")).unwrap();
        assert_eq!(rel_path_in_mount(m, Path::new("/tank/my vms/win11.img")), Some(PathBuf::from("win11.img")));

        let m2 = find_mount_for_file(&entries, 253, 2, Path::new("/mnt/data/a/b.img")).unwrap();
        assert_eq!(rel_path_in_mount(m2, Path::new("/mnt/data/a/b.img")), Some(PathBuf::from("sub/a/b.img")));

        // Multi-mount check catches forbidden bind-mount under /var/lib even when first mount is /mnt/data.
        let dev_mounts = find_mounts_for_device(&entries, 253, 2, Path::new("/dev/dm-2"));
        assert_eq!(dev_mounts.len(), 2);
        assert!(dev_mounts.iter().any(|e| is_forbidden_freeze_mount(&e.mount_point)));
        assert!(is_forbidden_freeze_mount(Path::new("/")));
        assert!(is_forbidden_freeze_mount(Path::new("/var")));
        assert!(is_forbidden_freeze_mount(Path::new("/var/log")));
        assert!(is_forbidden_freeze_mount(Path::new("/run/user")));
        assert!(is_forbidden_freeze_mount(Path::new("/etc/strata")));
        assert!(is_forbidden_freeze_mount(Path::new("/usr/local")));
        assert!(!is_forbidden_freeze_mount(Path::new("/mnt/ext4-test")));
        assert!(!is_forbidden_freeze_mount(Path::new("/var2")));

        // Octal escapes above 0377 must stay literal rather than overflowing u8.
        assert_eq!(unescape_mountinfo(r"/a\040b\400c\777d"), r"/a b\400c\777d");

        assert_eq!(parse_dm_lvm_name("vg--main-lv--vm"), Some(("vg-main".into(), "lv-vm".into())));
        assert_eq!(parse_dm_lvm_name("vg0-data"), Some(("vg0".into(), "data".into())));
        assert_eq!(parse_dm_lvm_name("invalid-too-many-parts"), None);

        assert_eq!(stale_open_target(&entries[0]), None);
        assert_eq!(stale_open_target(&entries[3]), Some(StaleSnap::Zfs("rpool/vms@strata-file-0123abcd".into())));
        assert_eq!(stale_open_target(&entries[4]), Some(StaleSnap::Lvm("vg0/strata-file-deadbeef".into())));
        assert_eq!(stale_open_target(&entries[5]), Some(StaleSnap::UnmountOnly));

        let lvs_out = "\
  vg0/root/
  vg0/strata-snap-0123abcd/root
  vg0/strata-file-deadbeef/data
  vg0/strata-snap-9999/
  vg0/strata-snap-nothex/root
";
        assert_eq!(parse_stale_lvm_lvs(lvs_out), vec!["vg0/strata-snap-0123abcd", "vg0/strata-file-deadbeef"]);

        let zfs_out = "\
rpool/vms@strata-file-0123abcd
rpool/vms@strata_home_20260101T000000Z
rpool/vms@strata-file-zz
-bad/ds@strata-file-0123
";
        assert_eq!(parse_stale_zfs_snaps(zfs_out), vec!["rpool/vms@strata-file-0123abcd"]);
    }

    #[test]
    fn open_live_file_blocks_leaf_and_untrusted_intermediate_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let real_file = sub.join("disk.img");
        std::fs::write(&real_file, b"ok").unwrap();
        std::fs::write(outside.join("secret.img"), b"no").unwrap();

        let leaf_link = sub.join("leaf-link.img");
        symlink(&real_file, &leaf_link).unwrap();
        let dir_link = dir.path().join("linkdir");
        symlink(&outside, &dir_link).unwrap();

        let live = open_live_file(&real_file).unwrap();
        assert_eq!(live.meta.size, 2);
        drop(live);

        assert!(open_live_file(&leaf_link).is_err(), "leaf symlink must be rejected");
        assert!(
            open_live_file(&dir_link.join("secret.img")).is_err(),
            "intermediate symlink in non-root/writable directory must be rejected"
        );
        assert!(open_live_file(&sub.join("../outside/secret.img")).is_err(), ".. must be rejected");
        assert!(open_live_file(Path::new("relative/disk.img")).is_err(), "relative path must be rejected");
        assert!(open_live_file(Path::new(OsStr::from_bytes(b"/tmp/bad\0name"))).is_err(), "NUL byte must be rejected");
        assert!(normalize_input_segs(Path::new("."), true).is_err());
        assert!(normalize_input_segs(Path::new("a/"), true).is_err());
        assert!(normalize_input_segs(Path::new("a/."), true).is_err());
        assert!(normalize_input_segs(Path::new("../x.img"), true).is_err());
        let rel_segs = normalize_input_segs(Path::new("./sub/out.img"), true).unwrap();
        assert_eq!(rel_segs.last().map(OsString::as_os_str), Some(OsStr::new("out.img")));
        if std::fs::symlink_metadata("/bin").is_ok_and(|m| m.file_type().is_symlink())
            && rustix::fs::stat("/").is_ok_and(|st| st.st_uid == 0 && (st.st_mode & 0o022) == 0)
            && Path::new("/bin/true").is_file()
        {
            let (_fd, _st, resolved) = open_live_file_nofollow(Path::new("/bin/true")).unwrap();
            assert_eq!(resolved, PathBuf::from("/usr/bin/true"));
        }

        let guard = MountGuard::create("strata-test-").unwrap();
        let p = guard.path().to_path_buf();
        assert!(p.is_dir());
        drop(guard);
        assert!(!p.exists(), "MountGuard::drop must remove empty mount dir");
    }

    #[test]
    fn open_live_file_nofollow_enforces_full_ancestor_trust_chain() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let sim_root = dir.path().join("root");
        let target_dir = sim_root.join("target");
        let trusted_parent = sim_root.join("trusted_anc/tight_parent");
        let world_anc = sim_root.join("world_anc");
        let world_parent = world_anc.join("tight_parent");
        let group_anc = sim_root.join("group_anc");
        let group_parent = group_anc.join("tight_parent");
        for d in [&target_dir, &trusted_parent, &world_parent, &group_parent] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(target_dir.join("disk.img"), b"ok").unwrap();
        std::fs::write(world_parent.join("plain.img"), b"plain").unwrap();
        symlink("/target", trusted_parent.join("link")).unwrap();
        symlink("/target/disk.img", trusted_parent.join("leaf_link")).unwrap();
        symlink("/target", world_parent.join("link")).unwrap();
        symlink("/target", group_parent.join("link")).unwrap();

        for d in [&sim_root, &target_dir, &sim_root.join("trusted_anc"), &trusted_parent, &world_parent, &group_parent]
        {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::set_permissions(&world_anc, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::set_permissions(&group_anc, std::fs::Permissions::from_mode(0o775)).unwrap();

        let my_uid = rustix::process::geteuid().as_raw();
        let open_under_sim = |p: &str| -> anyhow::Result<PathBuf> {
            let root_fd = rustix::fs::open(
                &sim_root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)?;
            let path = Path::new(p);
            let segs = normalize_input_segs(path, false)?;
            let resolved = walk_from_root(root_fd, segs, path, WalkOpts::default(), false, my_uid)?.unwrap();
            let (_fd, _st, out) = open_regular_leaf_ro(resolved, path)?;
            Ok(out)
        };

        assert_eq!(
            open_under_sim("/trusted_anc/tight_parent/link/disk.img").unwrap(),
            PathBuf::from("/target/disk.img")
        );
        // Even though `tight_parent` is 0755 and owned by `trusted_uid`, a writable ancestor blocks symlink expansion.
        let err = open_under_sim("/world_anc/tight_parent/link/disk.img").unwrap_err();
        assert!(format!("{err:#}").contains("refusing untrusted directory /world_anc"), "{err:#}");
        let err = open_under_sim("/group_anc/tight_parent/link/disk.img").unwrap_err();
        assert!(format!("{err:#}").contains("refusing untrusted directory /group_anc"), "{err:#}");
        // Normal non-symlink files inside writable user directories remain allowed.
        assert_eq!(
            open_under_sim("/world_anc/tight_parent/plain.img").unwrap(),
            PathBuf::from("/world_anc/tight_parent/plain.img")
        );
        // Leaf symlinks are always rejected for regular files even inside a fully trusted chain.
        assert!(open_under_sim("/trusted_anc/tight_parent/leaf_link").is_err());
        // Real root-anchored walker also rejects the symlink under /tmp (1777) / user dirs.
        assert!(open_live_file_nofollow(&world_parent.join("link/disk.img")).is_err());
    }

    #[test]
    fn open_regular_under_root_blocks_intermediate_symlinks_and_traversal() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("snap");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("a/b/file.img"), b"ok").unwrap();
        std::fs::write(outside.join("secret.img"), b"no").unwrap();
        symlink(&outside, root.join("linkdir")).unwrap();
        symlink(outside.join("secret.img"), root.join("a/leaf-link")).unwrap();

        let (fd, st) = open_regular_under_root(&root, Path::new("a/b/file.img")).unwrap();
        assert_eq!(st.st_size, 2);
        drop(fd);

        assert!(open_regular_under_root(&root, Path::new("linkdir/secret.img")).is_err());
        assert!(open_regular_under_root(&root, Path::new("a/leaf-link")).is_err());
        assert!(open_regular_under_root(&root, Path::new("../outside/secret.img")).is_err());
        assert!(open_regular_under_root(&root, Path::new("/etc/passwd")).is_err());
        assert!(open_regular_under_root(&root, Path::new("")).is_err());
        assert!(open_regular_under_root(&root, Path::new("a/b")).is_err());
    }

    #[test]
    fn open_server_enforces_allowlist_and_peercred() {
        let dir = tempfile::tempdir().unwrap();
        let data_file = dir.path().join("disk.img");
        std::fs::write(&data_file, b"hello strata-open").unwrap();

        let spk = Ed25519Seed::generate().public_key().encode();
        let cfg_path = dir.path().join("client.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&serde_json::json!({
                "server": "127.0.0.1:7420",
                "serverPublicKey": spk,
                "name": "nas",
                "sources": {
                    "vm1": { "file": data_file },
                    "home": { "dataset": "rpool/home" }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let my_uid = rustix::process::geteuid().as_raw();
        let sock_path = dir.path().join("open.sock");
        let listener = LocalListener::bind(&sock_path).unwrap();
        let srv = Arc::new(OpenServer::new(cfg_path.clone(), my_uid));
        std::thread::spawn(move || {
            let _ = srv.serve_listener(listener);
        });

        let client = OpenClient::Socket(sock_path);
        let cfg = ClientConfig::load(&cfg_path).unwrap();
        let (_, stat_meta) = client.stat_file("vm1", cfg.source("vm1").unwrap()).unwrap();
        assert_eq!(stat_meta.size, 17);
        let mut opened = client.open("vm1", cfg.source("vm1").unwrap()).unwrap();
        assert_eq!(opened.size_bytes, 17);
        assert_eq!(opened.stat_meta, Some(stat_meta));
        let mut buf = Vec::new();
        opened.file.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello strata-open");
        drop(opened);

        assert!(client.open("home", cfg.source("home").unwrap()).is_err());
        assert!(client.open("nope", cfg.source("vm1").unwrap()).is_err());
        assert!(client.stat_file("home", cfg.source("home").unwrap()).is_err());

        if my_uid != 0 {
            let sock2 = dir.path().join("open2.sock");
            let l2 = LocalListener::bind(&sock2).unwrap();
            let other_uid = if my_uid == u32::MAX - 1 { my_uid - 1 } else { my_uid + 1 };
            let srv2 = Arc::new(OpenServer::new(cfg_path, other_uid));
            std::thread::spawn(move || {
                let _ = srv2.serve_listener(l2);
            });
            let c2 = OpenClient::Socket(sock2);
            assert!(c2.open("vm1", cfg.source("vm1").unwrap()).is_err());
        }
    }

    #[test]
    fn fifo_leaf_rejected_without_blocking_and_nonblock_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe.fifo");
        rustix::fs::mknodat(rustix::fs::CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();

        assert!(open_live_file(&fifo).is_err());
        assert!(open_regular_under_root(dir.path(), Path::new("pipe.fifo")).is_err());
        assert!(open_checked_block_device(&fifo, false).is_err());

        let reg = dir.path().join("ok.img");
        std::fs::write(&reg, b"data").unwrap();
        let live = open_live_file(&reg).unwrap();
        assert!(!rustix::fs::fcntl_getfl(&live.fd).unwrap().contains(OFlags::NONBLOCK));
        let (sub_fd, _) = open_regular_under_root(dir.path(), Path::new("ok.img")).unwrap();
        assert!(!rustix::fs::fcntl_getfl(&sub_fd).unwrap().contains(OFlags::NONBLOCK));
    }

    #[test]
    fn btrfs_trust_checks_and_sparse_subchunk_copy() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let real_snap = dir.path().join(".strata-file-snap-0123abcd");
        std::fs::create_dir(&real_snap).unwrap();
        let link_snap = dir.path().join(".strata-file-snap-deadbeef");
        symlink(&real_snap, &link_snap).unwrap();
        let file_snap = dir.path().join(".strata-file-snap-cafebabe");
        std::fs::write(&file_snap, b"x").unwrap();

        let dir_fd = rustix::fs::open(
            dir.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        if rustix::process::geteuid().is_root() {
            assert!(verify_btrfs_snap_dir(dir_fd.as_fd(), ".strata-file-snap-0123abcd").is_ok());
        } else {
            assert!(
                verify_btrfs_snap_dir(dir_fd.as_fd(), ".strata-file-snap-0123abcd").is_err(),
                "non-root snapshot dir must fail"
            );
        }
        assert!(verify_btrfs_snap_dir(dir_fd.as_fd(), ".strata-file-snap-deadbeef").is_err(), "symlink must fail");
        assert!(verify_btrfs_snap_dir(dir_fd.as_fd(), ".strata-file-snap-cafebabe").is_err(), "regular file must fail");
        assert!(verify_btrfs_snap_dir(dir_fd.as_fd(), ".strata-file-snap-nothex").is_err());
        assert!(capture_file_btrfs(dir.path(), Path::new("a"), EMPTY_STAT, false).is_err());
        assert!(open_trusted_root_dir(Path::new("etc")).is_err(), "relative path must fail");
        assert!(open_trusted_root_dir(Path::new("/etc/../etc")).is_err(), ".. must fail");
        if !rustix::process::geteuid().is_root() {
            assert!(open_trusted_root_dir(dir.path()).is_err());
        }
        let link_root = dir.path().join("root-link");
        symlink("/", &link_root).unwrap();
        assert!(open_trusted_root_dir(&link_root).is_err());
        assert!(open_trusted_root_dir(&link_root.join("etc")).is_err(), "intermediate symlink must fail");
        if std::fs::symlink_metadata("/var/run").is_ok_and(|m| m.file_type().is_symlink()) {
            assert!(open_trusted_root_dir(Path::new("/var/run/sub")).is_err());
        }
        if rustix::fs::stat("/").is_ok_and(|st| st.st_uid == 0 && (st.st_mode & 0o022) == 0) {
            assert!(open_trusted_root_dir(Path::new("/")).is_ok());
        }

        // Sparse 64 KiB sub-chunk copy writes non-zero blocks and leaves zero blocks as holes.
        let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE as usize;
        let mut src_buf = vec![0u8; bs * 4];
        src_buf[10] = 0x5A;
        src_buf[bs * 2 + 20] = 0xA5;
        let out = create_anon_buffer().unwrap();
        out.set_len(src_buf.len() as u64).unwrap();
        pwrite_sparse_blocks(&out, 0, &src_buf).unwrap();
        let mut got = vec![0u8; src_buf.len()];
        let mut off = 0u64;
        while (off as usize) < got.len() {
            let n = rustix::io::pread(&out, &mut got[off as usize..], off).unwrap();
            assert!(n > 0);
            off += n as u64;
        }
        assert_eq!(got, src_buf);
        assert_eq!(rustix::fs::seek(&out, rustix::fs::SeekFrom::Data(bs as u64)).unwrap(), (bs * 2) as u64);
        assert_eq!(rustix::fs::seek(&out, rustix::fs::SeekFrom::Data((bs * 3) as u64)), Err(Errno::NXIO));
    }

    #[test]
    fn open_checked_block_device_blocks_untrusted_symlinks_and_non_absolute_paths() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let untrusted = dir.path().join("untrusted");
        std::fs::create_dir(&untrusted).unwrap();
        std::fs::set_permissions(&untrusted, std::fs::Permissions::from_mode(0o777)).unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"x").unwrap();

        let leaf_link = untrusted.join("dev-link");
        symlink(&target, &leaf_link).unwrap();
        let err = open_checked_block_device(&leaf_link, false).err().expect("leaf symlink must fail");
        assert!(format!("{err:#}").contains("refusing symlink leaf"), "{err:#}");

        let dir_link = untrusted.join("dir-link");
        symlink(dir.path(), &dir_link).unwrap();
        let err = open_checked_block_device(&dir_link.join("target"), false).err().expect("dir symlink must fail");
        assert!(format!("{err:#}").contains("refusing symlink component"), "{err:#}");

        let err = open_checked_block_device(Path::new("dev/sda"), false).err().expect("relative path must fail");
        assert!(format!("{err:#}").contains("must be absolute"), "{err:#}");

        let err = open_checked_block_device(&untrusted.join("../target"), false).err().expect(".. path must fail");
        assert!(format!("{err:#}").contains("refusing non-normalized"), "{err:#}");
    }
}
