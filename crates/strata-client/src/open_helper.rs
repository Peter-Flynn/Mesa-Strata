//! Socket-activated root opener helper (`strata-open`) and `OpenClient` abstraction.
//!
//! `strata-open` verifies `SO_PEERCRED` (`client_uid` or root), reads root-owned `client.json`
//! as its strict allowlist (clients send only `source_name`, never paths), rejects USB/SD/
//! MemoryStick physical disks via `sysfs`, captures configured `file` or `device` sources
//! read-only (managing temporary ZFS/LVM/btrfs snapshots or bounded 5s `FIFREEZE` -> `memfd`
//! copies), passes 1 RO fd over `SCM_RIGHTS`, and holds the connection open until the client
//! closes it so `CaptureGuard::drop` unconditionally unmounts and destroys temporary snapshots.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use rustix::fs::{AtFlags, FileType, MemfdFlags, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use strata_blockio::store::AlignedBuf;
use strata_disk::linux::{
    MountEntry, ResolvedPath, WalkOpts, btrfs_sibling_devs_at, check_trusted_dir_stat, clear_nonblock,
    collect_block_descendants_at, fd_mount_id, ioctl_blkflsbuf, ioctl_blkgetsize64, read_mountinfo,
    resolve_path_nofollow, trusted_block_mount_source_paths,
};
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
            strata_blockio::write_all_at(out, base_offset + run_start as u64, &data[run_start..off])?;
        }
    }
    Ok(())
}

fn flush_bdev_cache(fd: BorrowedFd<'_>, path: &Path) {
    if let Err(e) = ioctl_blkflsbuf(fd) {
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

fn stat_block_rdev(path: &str) -> Option<(u32, u32)> {
    let st = rustix::fs::stat(path).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice {
        return None;
    }
    Some((rustix::fs::major(st.st_rdev), rustix::fs::minor(st.st_rdev)))
}

#[derive(Debug, Default)]
struct DeviceMounts<'a> {
    direct: Vec<&'a MountEntry>,
    indirect: Vec<&'a MountEntry>,
}

fn find_mounts_for_device_at<'a>(
    entries: &'a [MountEntry],
    major: u32,
    minor: u32,
    canon_dev: &Path,
    sysfs_root: &Path,
    mut resolve_src: impl FnMut(&str) -> (Option<PathBuf>, Option<(u32, u32)>),
) -> DeviceMounts<'a> {
    let (desc_devs, desc_names) = collect_block_descendants_at(sysfs_root, major, minor);
    let desc_dev_paths: HashSet<PathBuf> = desc_names.iter().map(|n| PathBuf::from("/dev").join(n)).collect();
    let mut out = DeviceMounts::default();

    for e in entries {
        let mut is_direct = major != 0 && e.major == major && e.minor == minor;
        let mut is_indirect = !is_direct && e.major != 0 && desc_devs.contains(&(e.major, e.minor));
        if !is_direct && !is_indirect {
            for src in trusted_block_mount_source_paths(e) {
                let src_path = Path::new(src);
                if src_path == canon_dev {
                    is_direct = true;
                    break;
                }
                if desc_dev_paths.contains(src_path) {
                    is_indirect = true;
                }
                let (canon, rdev) = resolve_src(src);
                if canon.as_deref() == Some(canon_dev) {
                    is_direct = true;
                    break;
                }
                if canon.as_deref().is_some_and(|c| desc_dev_paths.contains(c)) {
                    is_indirect = true;
                }
                if let Some((bmaj, bmin)) = rdev {
                    if major != 0 && (bmaj, bmin) == (major, minor) {
                        is_direct = true;
                        break;
                    }
                    if desc_devs.contains(&(bmaj, bmin)) {
                        is_indirect = true;
                    }
                    if e.fs_type == "btrfs"
                        && let Ok(sibs) = btrfs_sibling_devs_at(sysfs_root, bmaj, bmin)
                    {
                        if major != 0 && sibs.contains(&(major, minor)) {
                            is_direct = true;
                            break;
                        }
                        if sibs.iter().any(|s| desc_devs.contains(s)) {
                            is_indirect = true;
                        }
                    }
                }
            }
        }
        if is_direct {
            out.direct.push(e);
        } else if is_indirect {
            out.indirect.push(e);
        }
    }
    out
}

fn find_mounts_for_device<'a>(entries: &'a [MountEntry], major: u32, minor: u32, canon_dev: &Path) -> DeviceMounts<'a> {
    find_mounts_for_device_at(entries, major, minor, canon_dev, Path::new("/sys"), |src| {
        (std::fs::canonicalize(src).ok(), stat_block_rdev(src))
    })
}

fn is_forbidden_freeze_mount(mount_point: &Path) -> bool {
    mount_point == Path::new("/") || FIFREEZE_FORBIDDEN_PREFIXES.iter().any(|p| mount_point.starts_with(p))
}

// Match `mnt_id` from `/proc/self/fdinfo` first: on real Linux btrfs every subvolume gets an
// anonymous `st_dev` minor distinct from the superblock minor recorded in `/proc/self/mountinfo`.
fn find_mount_for_file<'a>(
    entries: &'a [MountEntry],
    mount_id: Option<u64>,
    major: u32,
    minor: u32,
    canon_file: &Path,
) -> Option<&'a MountEntry> {
    if let Some(id) = mount_id {
        return entries.iter().find(|e| e.mount_id == id && canon_file.starts_with(&e.mount_point));
    }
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
    let mounts = match read_mountinfo() {
        Ok(m) => m,
        Err(e) => {
            log::warn!("reading /proc/self/mountinfo during stale mount sweep: {e}");
            Vec::new()
        }
    };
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
    let size_bytes = ioctl_blkgetsize64(fd.as_fd())?;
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
    let mounts = read_mountinfo().context("reading /proc/self/mountinfo")?;
    let dev_mounts = find_mounts_for_device(&mounts, maj, min, &resolved.resolved);

    if dev_mounts.direct.is_empty() && dev_mounts.indirect.is_empty() {
        flush_bdev_cache(fd.as_fd(), dev_path);
        return Ok(Captured {
            fd,
            size_bytes,
            snapshot_consistent: true,
            force_resync: true,
            stat_meta: None,
            guard: CaptureGuard::None,
        });
    }

    if is_lvm_device(maj, min) {
        let has_indirect = !dev_mounts.indirect.is_empty();
        if has_indirect {
            // `dm_suspend` during `lvcreate -s` does not quiesce filesystems mounted on upper
            // holders (e.g. LUKS-on-LVM), so sync indirect superblocks first and mark crash-consistent.
            sync_mount_superblocks(&dev_mounts.indirect);
        }
        match capture_device_lvm(&resolved.resolved, maj, min) {
            Ok(mut c) => {
                if has_indirect {
                    c.snapshot_consistent = false;
                    log::warn!(
                        "captured LVM device {} via snapshot with mounted holder(s) ({}) after syncfs: \
                         backup is crash-consistent only (LVM suspend does not quiesce upper holder filesystems)",
                        dev_path.display(),
                        format_mount_points(&dev_mounts.indirect),
                    );
                }
                return Ok(c);
            }
            Err(e) => {
                log::warn!(
                    "LVM snapshot capture of {} failed ({e:#}); falling back to freeze/live capture",
                    dev_path.display()
                );
            }
        }
    }

    if dev_mounts.direct.is_empty() {
        return capture_live_device(fd, size_bytes, dev_path, &dev_mounts.indirect);
    }

    let primary = dev_mounts.direct[0];
    let any_forbidden = dev_mounts.direct.iter().any(|m| is_forbidden_freeze_mount(&m.mount_point));
    let freeze_allowed = dev_mounts.indirect.is_empty()
        && matches!(primary.fs_type.as_str(), "ext4" | "xfs")
        && size_bytes <= MAX_FIFREEZE_SIZE
        && !any_forbidden;
    if freeze_allowed
        && let Some(buf_fd) = copy_frozen_device(
            resolved.parent_fd.as_fd(),
            &resolved.leaf,
            &resolved.resolved,
            rdev,
            &primary.mount_point,
            size_bytes,
        )?
    {
        return Ok(Captured {
            fd: buf_fd,
            size_bytes,
            snapshot_consistent: true,
            force_resync: true,
            stat_meta: None,
            guard: CaptureGuard::None,
        });
    }

    let mut all_mounts = Vec::with_capacity(dev_mounts.direct.len() + dev_mounts.indirect.len());
    all_mounts.extend_from_slice(&dev_mounts.direct);
    all_mounts.extend_from_slice(&dev_mounts.indirect);
    capture_live_device(fd, size_bytes, dev_path, &all_mounts)
}

// Verifies an opened mountpoint directory fd still matches `mount` before calling `syncfs()`:
// block-backed superblocks (`mount.major != 0`, including child partitions and `dm`/`md` holders)
// match `st_dev == makedev(mount.major, mount.minor)`, while anonymous-superblock mounts (`btrfs`,
// `bcachefs`: `mount.major == 0`) match `fd_mount_id == mount.mount_id` and `major == 0`.
// Rejecting `FUSE_SUPER_MAGIC` on non-`fuseblk` entries defends against rapid `mnt_id` reuse.
fn verify_syncfs_target(mount: &MountEntry, mount_st_dev: u64, actual_mnt_id: Option<u64>, f_type: u64) -> bool {
    if actual_mnt_id != Some(mount.mount_id) {
        return false;
    }
    let dev_ok = if mount.major != 0 {
        mount_st_dev == rustix::fs::makedev(mount.major, mount.minor)
    } else {
        rustix::fs::major(mount_st_dev) == 0
    };
    let fs_ok = mount.fs_type == "fuseblk" || f_type != FUSE_SUPER_MAGIC;
    dev_ok && fs_ok
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SuperblockKey<'a> {
    Dev(u32, u32),
    Anon(&'a str, &'a str),
}

fn superblock_key(mount: &MountEntry) -> SuperblockKey<'_> {
    if mount.major != 0 {
        SuperblockKey::Dev(mount.major, mount.minor)
    } else {
        SuperblockKey::Anon(&mount.fs_type, &mount.mount_source)
    }
}

fn sync_mount_superblocks_with(mounts: &[&MountEntry], mut try_sync: impl FnMut(&MountEntry) -> bool) -> usize {
    let mut synced = HashSet::new();
    let mut count = 0usize;
    for &mount in mounts {
        let key = superblock_key(mount);
        if synced.contains(&key) {
            continue;
        }
        // Only record `key` after `try_sync` succeeds so overmounted earlier mountpoints fall
        // through to subsequent mountpoints of the same superblock.
        if try_sync(mount) {
            synced.insert(key);
            count += 1;
        }
    }
    count
}

fn try_sync_mount(mount: &MountEntry) -> bool {
    let mount_fd = match rustix::fs::open(
        &mount.mount_point,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(e) => {
            log::warn!("opening {} before syncfs failed: {}", mount.mount_point.display(), io::Error::from(e));
            return false;
        }
    };
    let actual_mnt_id = fd_mount_id(mount_fd.as_fd());
    match (rustix::fs::fstat(&mount_fd), rustix::fs::fstatfs(&mount_fd)) {
        (Ok(st), Ok(fs)) if verify_syncfs_target(mount, st.st_dev, actual_mnt_id, fs.f_type as u64) => {
            match rustix::fs::syncfs(&mount_fd) {
                Ok(()) => true,
                Err(e) => {
                    log::warn!("syncfs({}) failed: {e}", mount.mount_point.display());
                    false
                }
            }
        }
        (Ok(st), Ok(_)) => {
            log::warn!(
                "skipping syncfs on {}: mountpoint mismatch (mnt_id={actual_mnt_id:?} expected {}, dev {}:{} vs {}:{})",
                mount.mount_point.display(),
                mount.mount_id,
                rustix::fs::major(st.st_dev),
                rustix::fs::minor(st.st_dev),
                mount.major,
                mount.minor,
            );
            false
        }
        (Err(e), _) | (_, Err(e)) => {
            log::warn!("fstat/fstatfs({}) failed before syncfs: {e}", mount.mount_point.display());
            false
        }
    }
}

fn sync_mount_superblocks(mounts: &[&MountEntry]) -> usize {
    sync_mount_superblocks_with(mounts, try_sync_mount)
}

fn format_mount_points(mounts: &[&MountEntry]) -> String {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in mounts {
        if seen.insert(m.mount_point.as_path()) {
            out.push(m.mount_point.display().to_string());
        }
    }
    out.join(", ")
}

fn format_fs_types(mounts: &[&MountEntry]) -> String {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in mounts {
        if seen.insert(m.fs_type.as_str()) {
            out.push(m.fs_type.as_str());
        }
    }
    out.join("+")
}

fn capture_live_device(
    fd: OwnedFd,
    size_bytes: u64,
    dev_path: &Path,
    mounts: &[&MountEntry],
) -> anyhow::Result<Captured> {
    sync_mount_superblocks(mounts);
    flush_bdev_cache(fd.as_fd(), dev_path);
    let fs_summary = format_fs_types(mounts);
    let mp_summary = format_mount_points(mounts);
    if size_bytes > LARGE_LIVE_WARN_SIZE {
        log::warn!(
            "capturing large mounted {fs_summary} device {} ({size_bytes} bytes, mounted at {mp_summary}) live without a snapshot: \
             backup is crash-consistent only; use ZFS or LVM for snapshot-consistent backups",
            dev_path.display(),
        );
    } else {
        log::warn!(
            "capturing mounted {fs_summary} device {} (mounted at {mp_summary}) live after syncfs: backup is crash-consistent only",
            dev_path.display(),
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
    mount_id: Option<u64>,
    meta: FileStatMeta,
    f_type: u64,
    unreliable_mtime: bool,
}

fn open_live_file(path: &Path) -> anyhow::Result<LiveFile> {
    let (fd, st, resolved) = open_live_file_nofollow(path)?;
    let mount_id = fd_mount_id(fd.as_fd());
    sysfs::check_not_removable_bus_for_file(st.st_dev, mount_id, Some(&resolved))?;
    let meta = FileStatMeta::from_stat(&st);
    let f_type = rustix::fs::fstatfs(&fd).map_err(io::Error::from)?.f_type as u64;
    let unreliable_mtime = is_unreliable_mtime_fs(f_type) || meta.mtime_nsec == 0;
    Ok(LiveFile { canon: resolved, fd, mount_id, meta, f_type, unreliable_mtime })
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
    let mounts = read_mountinfo().context("reading /proc/self/mountinfo")?;
    let mount = find_mount_for_file(&mounts, live.mount_id, maj, min, &live.canon);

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
        && m.fs_type == "btrfs"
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
    let parent_fd = open_trusted_btrfs_parent(subvol_mp)?;
    let parent_st = rustix::fs::fstat(&parent_fd).map_err(io::Error::from)?;
    // Btrfs subvolume snapshots do not recurse into nested subvolumes; fail fast when the target
    // file resides in a different subvolume (`st_dev` differs from the mounted subvolume root).
    if parent_st.st_dev != pre_meta.dev {
        bail!(
            "target file resides in a nested unmounted btrfs subvolume (dev {}:{} != mount {} dev {}:{})",
            rustix::fs::major(pre_meta.dev),
            rustix::fs::minor(pre_meta.dev),
            subvol_mp.display(),
            rustix::fs::major(parent_st.st_dev),
            rustix::fs::minor(parent_st.st_dev),
        );
    }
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
        let entries = strata_disk::linux::parse_mountinfo(sample);
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[0].mount_point, PathBuf::from("/tank/my vms"));
        assert_eq!(entries[0].fs_type, "zfs");
        assert_eq!(entries[0].mount_source, "rpool/vms");
        let m = find_mount_for_file(&entries, None, 0, 44, Path::new("/tank/my vms/win11.img")).unwrap();
        assert_eq!(rel_path_in_mount(m, Path::new("/tank/my vms/win11.img")), Some(PathBuf::from("win11.img")));

        let m2 = find_mount_for_file(&entries, None, 253, 2, Path::new("/mnt/data/a/b.img")).unwrap();
        assert_eq!(rel_path_in_mount(m2, Path::new("/mnt/data/a/b.img")), Some(PathBuf::from("sub/a/b.img")));

        // Real Linux btrfs: file `st_dev` (`0:M_root`, e.g. 0:99) never equals mountinfo's
        // superblock `0:M_sb` (0:45), so `mount_id` must resolve the mount directly.
        let btrfs_sample = "\
70 1 0:45 /@data /mnt/btrfs rw,relatime - btrfs /dev/nvme0n1p1 rw,subvol=/@data
71 1 0:46 / /mnt/bch rw,relatime - bcachefs /dev/nvme1n1p1:/dev/sdd1 rw
72 1 259:3 / /mnt/ext4 rw,relatime - ext4 /dev/nvme0n1p3 rw
73 1 8:33 / /mnt/fuseblk rw,relatime - fuseblk /dev/sdc1 rw
";
        let bm = strata_disk::linux::parse_mountinfo(btrfs_sample);
        assert!(find_mount_for_file(&bm, None, 0, 99, Path::new("/mnt/btrfs/vm.img")).is_none());
        let mb = find_mount_for_file(&bm, Some(70), 0, 99, Path::new("/mnt/btrfs/vm.img")).unwrap();
        assert_eq!(mb.mount_point, PathBuf::from("/mnt/btrfs"));
        assert!(find_mount_for_file(&bm, Some(999), 0, 45, Path::new("/mnt/btrfs/vm.img")).is_none());

        // `verify_syncfs_target` matches block mounts (including child partitions and `dm` holders)
        // against `makedev(mount.major, mount.minor)`, matches `btrfs`/`bcachefs` against
        // `major == 0`, and rejects mismatched `mnt_id`, device, or FUSE magic.
        let rdev_ext4 = rustix::fs::makedev(259, 3);
        let rdev_other = rustix::fs::makedev(259, 1);
        let rdev_fuseblk = rustix::fs::makedev(8, 33);
        let anon_subvol = rustix::fs::makedev(0, 99);
        assert!(verify_syncfs_target(&bm[0], anon_subvol, Some(70), BTRFS_SUPER_MAGIC));
        assert!(!verify_syncfs_target(&bm[0], anon_subvol, Some(71), BTRFS_SUPER_MAGIC));
        assert!(!verify_syncfs_target(&bm[0], anon_subvol, Some(70), FUSE_SUPER_MAGIC));
        assert!(!verify_syncfs_target(&bm[0], rdev_other, Some(70), BTRFS_SUPER_MAGIC));
        assert!(verify_syncfs_target(&bm[1], anon_subvol, Some(71), 0xca45_1a4e));
        assert!(!verify_syncfs_target(&bm[1], anon_subvol, None, 0xca45_1a4e));
        assert!(verify_syncfs_target(&bm[2], rdev_ext4, Some(72), 0xef53));
        assert!(!verify_syncfs_target(&bm[2], rdev_other, Some(72), 0xef53));
        assert!(!verify_syncfs_target(&bm[2], rdev_ext4, Some(72), FUSE_SUPER_MAGIC));
        assert!(verify_syncfs_target(&bm[3], rdev_fuseblk, Some(73), FUSE_SUPER_MAGIC));

        let holder_entries = strata_disk::linux::parse_mountinfo(
            "74 1 8:1 / /mnt/part1 rw - ext4 /dev/sda1 rw\n\
             75 1 253:0 / /mnt/crypt rw - ext4 /dev/mapper/crypt rw\n",
        );
        assert!(verify_syncfs_target(&holder_entries[0], rustix::fs::makedev(8, 1), Some(74), 0xef53));
        assert!(!verify_syncfs_target(&holder_entries[0], rustix::fs::makedev(8, 0), Some(74), 0xef53));
        assert!(verify_syncfs_target(&holder_entries[1], rustix::fs::makedev(253, 0), Some(75), 0xef53));
        assert!(!verify_syncfs_target(&holder_entries[1], rustix::fs::makedev(259, 2), Some(75), 0xef53));
        assert!(!verify_syncfs_target(&holder_entries[1], rustix::fs::makedev(253, 0), Some(99), 0xef53));
        assert!(!verify_syncfs_target(&holder_entries[1], rustix::fs::makedev(253, 0), Some(75), FUSE_SUPER_MAGIC));

        // Multi-mount check catches forbidden bind-mount under /var/lib even when first mount is /mnt/data.
        let dev_mounts = find_mounts_for_device(&entries, 253, 2, Path::new("/dev/dm-2"));
        assert_eq!(dev_mounts.direct.len(), 2);
        assert!(dev_mounts.indirect.is_empty());
        assert!(dev_mounts.direct.iter().any(|e| is_forbidden_freeze_mount(&e.mount_point)));
        assert!(is_forbidden_freeze_mount(Path::new("/")));
        assert!(is_forbidden_freeze_mount(Path::new("/var")));
        assert!(is_forbidden_freeze_mount(Path::new("/var/log")));
        assert!(is_forbidden_freeze_mount(Path::new("/run/user")));
        assert!(is_forbidden_freeze_mount(Path::new("/etc/strata")));
        assert!(is_forbidden_freeze_mount(Path::new("/usr/local")));
        assert!(!is_forbidden_freeze_mount(Path::new("/mnt/ext4-test")));
        assert!(!is_forbidden_freeze_mount(Path::new("/var2")));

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
    fn find_mounts_for_device_handles_multidevice_bcachefs_btrfs_and_rejects_untrusted() {
        use std::os::unix::fs::symlink;

        // `/dev/null` exists on every Linux host, so `canonicalize` would match both `/dev/null`
        // and `/dev/../dev/null` if `trusted_block_mount_source_paths` did not filter them first.
        let sample = "\
60 1 0:40 / /tmp/spoof-fuse rw - fuse /dev/null rw
61 1 0:41 / /tmp/spoof-sshfs rw - fuse.sshfs /dev/null rw
62 1 0:42 / /tmp/spoof-dotdot rw - ext4 /dev/../dev/null rw
63 1 0:43 / /tmp/spoof-hang rw - ext4 /dev/../tmp/hang rw
64 1 0:44 / /tmp/spoof-shm rw - ext4 /dev/shm/x rw
65 1 0:45 / /tmp/spoof-bch rw - bcachefs /dev/null:/dev/shm/x rw
66 1 259:1 / /mnt/ext4 rw - ext4 /dev/null rw
67 1 0:46 / /mnt/btrfs rw - btrfs /dev/null rw
68 1 8:33 / /mnt/fuseblk rw - fuseblk /dev/null rw
69 1 0:47 / /mnt/bch rw - bcachefs /dev/zero:/dev/null rw
";
        let entries = strata_disk::linux::parse_mountinfo(sample);
        let found = find_mounts_for_device(&entries, 259, 99, Path::new("/dev/null"));
        let found_direct: Vec<&Path> = found.direct.into_iter().map(|e| e.mount_point.as_path()).collect();
        assert_eq!(
            found_direct,
            vec![Path::new("/mnt/ext4"), Path::new("/mnt/btrfs"), Path::new("/mnt/fuseblk"), Path::new("/mnt/bch")]
        );
        assert!(found.indirect.is_empty());

        // Secondary multi-device btrfs member discovered via `/sys/fs/btrfs/<fsid>/devices/*`.
        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path();
        let p1 = sys.join("devices/nvme0n1p1");
        let sdb1 = sys.join("devices/sdb1");
        std::fs::create_dir_all(&p1).unwrap();
        std::fs::create_dir_all(&sdb1).unwrap();
        std::fs::write(p1.join("dev"), "259:1\n").unwrap();
        std::fs::write(sdb1.join("dev"), "8:17\n").unwrap();
        let btrfs_devs = sys.join("fs/btrfs/11111111-2222-3333-4444-555555555555/devices");
        std::fs::create_dir_all(&btrfs_devs).unwrap();
        symlink(&p1, btrfs_devs.join("nvme0n1p1")).unwrap();
        symlink(&sdb1, btrfs_devs.join("sdb1")).unwrap();

        let multi = strata_disk::linux::parse_mountinfo(
            "80 1 0:50 / /mnt/btrfs-raid rw - btrfs /dev/nvme0n1p1 rw\n\
             81 1 0:51 / /mnt/bch-raid rw - bcachefs /dev/nvme0n1p2:/dev/sdb1 rw\n",
        );
        let found_secondary = find_mounts_for_device_at(&multi, 8, 17, Path::new("/dev/sdb1"), sys, |src| match src {
            "/dev/nvme0n1p1" => (Some(PathBuf::from(src)), Some((259, 1))),
            "/dev/nvme0n1p2" => (Some(PathBuf::from(src)), Some((259, 2))),
            "/dev/sdb1" => (Some(PathBuf::from(src)), Some((8, 17))),
            _ => (None, None),
        });
        let direct_mps: Vec<&Path> = found_secondary.direct.into_iter().map(|e| e.mount_point.as_path()).collect();
        assert_eq!(direct_mps, vec![Path::new("/mnt/btrfs-raid"), Path::new("/mnt/bch-raid")]);
        assert!(found_secondary.indirect.is_empty());
    }

    #[test]
    fn find_mounts_classifies_direct_vs_indirect_holders_and_dedups_syncfs_with_fallback() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path();
        let dev_block = sys.join("dev/block");
        std::fs::create_dir_all(&dev_block).unwrap();

        let disk = sys.join("devices/pci0000:00/nvme0/nvme0n1");
        let p1 = disk.join("nvme0n1p1");
        let p2 = disk.join("nvme0n1p2");
        let dm0 = sys.join("devices/virtual/block/dm-0");
        let dm1 = sys.join("devices/virtual/block/dm-1");
        let sda1 = sys.join("devices/sda1");
        for d in [&disk, &p1, &p2, &dm0, &dm1, &sda1] {
            std::fs::create_dir_all(d.join("holders")).unwrap();
        }
        std::fs::write(disk.join("dev"), "259:0\n").unwrap();
        std::fs::write(p1.join("partition"), "1\n").unwrap();
        std::fs::write(p1.join("dev"), "259:1\n").unwrap();
        std::fs::write(p2.join("partition"), "2\n").unwrap();
        std::fs::write(p2.join("dev"), "259:2\n").unwrap();
        std::fs::write(dm0.join("dev"), "253:0\n").unwrap();
        std::fs::write(dm1.join("dev"), "253:1\n").unwrap();
        std::fs::write(sda1.join("dev"), "8:1\n").unwrap();

        symlink(&dm0, p2.join("holders/dm-0")).unwrap();
        symlink(&dm1, dm0.join("holders/dm-1")).unwrap();
        symlink(&disk, dev_block.join("259:0")).unwrap();
        symlink(&p1, dev_block.join("259:1")).unwrap();
        symlink(&p2, dev_block.join("259:2")).unwrap();
        symlink(&dm0, dev_block.join("253:0")).unwrap();
        symlink(&dm1, dev_block.join("253:1")).unwrap();

        let btrfs_devs = sys.join("fs/btrfs/22222222-3333-4444-5555-666666666666/devices");
        std::fs::create_dir_all(&btrfs_devs).unwrap();
        symlink(&sda1, btrfs_devs.join("sda1")).unwrap();
        symlink(&dm1, btrfs_devs.join("dm-1")).unwrap();

        let sample = "\
90 1 259:1 / /mnt/p1 rw - ext4 /dev/nvme0n1p1 rw
91 1 253:1 / /mnt/crypt rw - ext4 /dev/mapper/crypt rw
92 1 0:60 / /mnt/btrfs-holder rw - btrfs /dev/sda1 rw
93 1 0:61 / /mnt/bch-holder rw - bcachefs /dev/sdb1:/dev/mapper/crypt rw
94 1 0:62 / /tmp/spoof-fuse rw - fuse /dev/dm-1 rw
95 1 0:63 / /tmp/spoof-sshfs rw - fuse.sshfs /dev/nvme0n1p1 rw
96 1 0:64 / /tmp/spoof-dotdot rw - ext4 /dev/../dev/dm-1 rw
97 1 0:65 / /tmp/spoof-bch rw - bcachefs /dev/dm-1:/dev/shm/x rw
";
        let entries = strata_disk::linux::parse_mountinfo(sample);
        let resolver = |src: &str| match src {
            "/dev/nvme0n1p1" => (Some(PathBuf::from("/dev/nvme0n1p1")), Some((259, 1))),
            "/dev/mapper/crypt" => (Some(PathBuf::from("/dev/dm-1")), Some((253, 1))),
            "/dev/sda1" => (Some(PathBuf::from("/dev/sda1")), Some((8, 1))),
            "/dev/sdb1" => (Some(PathBuf::from("/dev/sdb1")), Some((8, 17))),
            other => panic!("must not resolve untrusted or unexpected mount source: {other}"),
        };
        fn mps<'a>(v: &[&'a MountEntry]) -> Vec<&'a Path> {
            v.iter().map(|e| e.mount_point.as_path()).collect()
        }

        // Whole disk `nvme0n1`: child partition + recursive holder + holder btrfs/bcachefs are all indirect.
        let disk_m = find_mounts_for_device_at(&entries, 259, 0, Path::new("/dev/nvme0n1"), sys, resolver);
        assert!(disk_m.direct.is_empty());
        assert_eq!(
            mps(&disk_m.indirect),
            vec![
                Path::new("/mnt/p1"),
                Path::new("/mnt/crypt"),
                Path::new("/mnt/btrfs-holder"),
                Path::new("/mnt/bch-holder"),
            ]
        );

        // Partition `nvme0n1p2` and LV `dm-0` (LUKS-on-LVM): see `dm-1` mounts as indirect, never sibling `p1`.
        for (maj, min, dev) in [(259, 2, "/dev/nvme0n1p2"), (253, 0, "/dev/dm-0")] {
            let m = find_mounts_for_device_at(&entries, maj, min, Path::new(dev), sys, resolver);
            assert!(m.direct.is_empty(), "{dev} must have no direct mounts");
            assert_eq!(
                mps(&m.indirect),
                vec![Path::new("/mnt/crypt"), Path::new("/mnt/btrfs-holder"), Path::new("/mnt/bch-holder")],
            );
        }

        // Leaf holder `dm-1`: mounts are direct, indirect is empty (root excluded from descendants).
        let leaf_m = find_mounts_for_device_at(&entries, 253, 1, Path::new("/dev/dm-1"), sys, resolver);
        assert_eq!(
            mps(&leaf_m.direct),
            vec![Path::new("/mnt/crypt"), Path::new("/mnt/btrfs-holder"), Path::new("/mnt/bch-holder")],
        );
        assert!(leaf_m.indirect.is_empty());

        // Superblock dedup + overmount fallback across block and anonymous (`major == 0`) mounts.
        let sync_entries = strata_disk::linux::parse_mountinfo(
            "100 1 8:1 / /mnt/a-overmounted rw - ext4 /dev/sda1 rw\n\
             101 1 8:1 / /mnt/b-ok rw - ext4 /dev/sda1 rw\n\
             102 1 8:1 / /mnt/c-dup rw - ext4 /dev/sda1 rw\n\
             103 1 253:1 / /mnt/crypt rw - ext4 /dev/mapper/crypt rw\n\
             104 1 0:70 /@root /mnt/b1-overmounted rw - btrfs /dev/sda1 rw\n\
             105 1 0:71 /@home /mnt/b2-ok rw - btrfs /dev/sda1 rw\n\
             106 1 0:72 /@var /mnt/b3-dup rw - btrfs /dev/sda1 rw\n\
             107 1 0:73 / /mnt/bch rw - bcachefs /dev/sdb1:/dev/dm-1 rw\n",
        );
        let refs: Vec<&MountEntry> = sync_entries.iter().collect();
        let mut attempted = Vec::new();
        let synced = sync_mount_superblocks_with(&refs, |m| {
            attempted.push(m.mount_point.clone());
            !m.mount_point.to_string_lossy().contains("overmounted")
        });
        assert_eq!(synced, 4);
        assert_eq!(
            attempted,
            vec![
                PathBuf::from("/mnt/a-overmounted"),
                PathBuf::from("/mnt/b-ok"),
                PathBuf::from("/mnt/crypt"),
                PathBuf::from("/mnt/b1-overmounted"),
                PathBuf::from("/mnt/b2-ok"),
                PathBuf::from("/mnt/bch"),
            ]
        );
    }

    #[test]
    fn open_live_file_blocks_leaf_and_untrusted_intermediate_symlinks() {
        use std::os::unix::ffi::OsStrExt;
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
