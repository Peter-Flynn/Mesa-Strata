// SPDX-License-Identifier: CC0-1.0

//! Linux `/sys/block` disk enumeration and raw block-device restore backend (`O_RDWR | O_EXCL`,
//! `BLKZEROOUT` with zero-write fallback, `fsync`, and `BLKRRPART` partition reload).

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use strata_blockio::restore::RestoreTarget;

use crate::cbt_ioctl::{STRATA_STORE_PAGE_SIZE, plan_slot_header_invalidations, store_slot_header_offsets};
use crate::gpt::{GptCbtStorePartition, read_partition_layout, scan_gpt_cbt_store_partitions};
use crate::layout::{DiskLayout, MAX_PHYSICAL_SECTOR_SIZE, PartitionRecord, valid_logical_sector_size};
use crate::plan::{
    PartitionSliceTarget, RawDiskBackend, RawDiskSliceIo, ZERO_CHUNK, gpt_wipe_ranges, write_layout_tables,
};

// Verified against Linux `<linux/fs.h>`:
// `BLKRRPART = _IO(0x12, 95)` (`0x125f`), `BLKFLSBUF = _IO(0x12, 97)` (`0x1261`),
// `BLKSSZGET = _IO(0x12, 104)` (`0x1268`), `BLKGETSIZE64 = _IOR(0x12, 114, size_t)`,
// `BLKZEROOUT = _IO(0x12, 127)` (`0x127f`).
const BLKRRPART_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 95);
const BLKFLSBUF_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 97);
const BLKSSZGET_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 104);
const BLKGETSIZE64_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::read::<usize>(0x12, 114);
const BLKZEROOUT_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 127);

const BLKZEROOUT_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
// Linux `SYMLOOP_MAX` / `MAXSYMLINKS` (40).
const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskInfo {
    pub name: String,
    pub device_path: PathBuf,
    pub model: String,
    pub serial: String,
    pub size_bytes: u64,
    pub logical_sector_size: u32,
    pub physical_sector_size: u32,
    pub removable: bool,
    pub is_boot_medium: bool,
}

fn should_skip_block_name(name: &str) -> bool {
    name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("dm-")
        || name.starts_with("sr")
        || name.starts_with("zram")
}

fn read_trimmed(path: &Path) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    let t = s.trim();
    if t.is_empty() { None } else { Some(t.to_string()) }
}

fn parse_maj_min(text: &str) -> Option<(u32, u32)> {
    let (maj, min) = text.trim().split_once(':')?;
    Some((maj.parse().ok()?, min.parse().ok()?))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_id: u64,
    pub major: u32,
    pub minor: u32,
    pub root: String,
    pub mount_point: PathBuf,
    pub mount_options: String,
    pub fs_type: String,
    pub mount_source: String,
    pub super_options: String,
}

pub fn unescape_mountinfo(s: &str) -> String {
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

pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.len() < 9 {
            continue;
        }
        let Ok(mount_id) = fields[0].parse::<u64>() else {
            continue;
        };
        let Some((major, minor)) = parse_maj_min(fields[2]) else {
            continue;
        };
        // Optional fields begin at index 6; scanning from index 6 avoids misinterpreting a
        // literal `-` in root/mountpoint/options fields as the separator.
        let Some(sep) = fields.iter().skip(6).position(|&f| f == "-").map(|p| p + 6) else {
            continue;
        };
        if sep + 2 >= fields.len() {
            continue;
        }
        entries.push(MountEntry {
            mount_id,
            major,
            minor,
            root: unescape_mountinfo(fields[3]),
            mount_point: PathBuf::from(unescape_mountinfo(fields[4])),
            mount_options: unescape_mountinfo(fields[5]),
            fs_type: unescape_mountinfo(fields[sep + 1]),
            mount_source: unescape_mountinfo(fields[sep + 2]),
            super_options: fields.get(sep + 3).map(|s| unescape_mountinfo(s)).unwrap_or_default(),
        });
    }
    entries
}

pub fn read_mountinfo() -> io::Result<Vec<MountEntry>> {
    let text = std::fs::read_to_string("/proc/self/mountinfo")?;
    Ok(parse_mountinfo(&text))
}

fn parse_fdinfo_mount_id(text: &str) -> Option<u64> {
    text.lines().find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
}

pub fn fd_mount_id(fd: BorrowedFd<'_>) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).ok()?;
    parse_fdinfo_mount_id(&text)
}

fn is_trusted_dev_path(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let p = Path::new(s);
    p.starts_with("/dev")
        && p != Path::new("/dev")
        && !p.starts_with("/dev/shm")
        && !p.components().any(|c| matches!(c, Component::ParentDir))
}

// Unprivileged nodev FUSE mounts (`fuse` / `fuse.<subtype>`) accept attacker-controlled `fsname=`
// strings that appear verbatim in `/proc/self/mountinfo`. Reject them and any non-`/dev`,
// `/dev/shm`, or `..`-traversing source before touching the path. Multi-device `bcachefs` joins
// its block member paths with `:` and is fail-closed if any component is untrusted.
pub fn trusted_block_mount_source_paths(entry: &MountEntry) -> Vec<&str> {
    if entry.fs_type == "fuse" || entry.fs_type.starts_with("fuse.") {
        return Vec::new();
    }
    if entry.fs_type == "bcachefs" {
        let parts: Vec<&str> = entry.mount_source.split(':').collect();
        if parts.is_empty() || !parts.iter().all(|s| is_trusted_dev_path(s)) {
            return Vec::new();
        }
        return parts;
    }
    if is_trusted_dev_path(&entry.mount_source) { vec![entry.mount_source.as_str()] } else { Vec::new() }
}

// Resolves all member `(major, minor)` devices of the btrfs filesystem containing `(seed_maj, seed_min)`
// via `<sysfs_root>/fs/btrfs/<fsid>/devices/*`, since `/proc/self/mountinfo` lists only one member.
pub fn btrfs_sibling_devs_at(sysfs_root: &Path, seed_maj: u32, seed_min: u32) -> io::Result<Vec<(u32, u32)>> {
    let btrfs_dir = sysfs_root.join("fs/btrfs");
    let entries = match std::fs::read_dir(&btrfs_dir) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let seed_canon = std::fs::canonicalize(sysfs_root.join(format!("dev/block/{seed_maj}:{seed_min}"))).ok();
    for entry in entries.flatten() {
        let devices_dir = entry.path().join("devices");
        if !devices_dir.is_dir() {
            continue;
        }
        let Ok(dir_entries) = std::fs::read_dir(&devices_dir) else {
            continue;
        };
        let mut devs: Vec<PathBuf> = dir_entries.flatten().map(|e| e.path()).collect();
        devs.sort();
        let mut pairs = Vec::with_capacity(devs.len());
        let mut matched = false;
        for d in &devs {
            let pair = read_trimmed(&d.join("dev")).and_then(|t| parse_maj_min(&t));
            if let Some(p) = pair {
                pairs.push(p);
            }
            if pair == Some((seed_maj, seed_min))
                || seed_canon.as_deref().is_some_and(|sc| std::fs::canonicalize(d).ok().as_deref() == Some(sc))
            {
                matched = true;
            }
        }
        if matched {
            return Ok(pairs);
        }
    }
    Ok(Vec::new())
}

#[derive(Default)]
struct MountedSet {
    devs: BTreeSet<(u32, u32)>,
    sources: BTreeSet<String>,
}

fn stat_block_rdev(path: &str) -> Option<(u32, u32)> {
    let st = rustix::fs::stat(path).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::BlockDevice {
        return None;
    }
    Some((rustix::fs::major(st.st_rdev), rustix::fs::minor(st.st_rdev)))
}

fn mounted_set_from_entries_with(
    entries: &[MountEntry],
    sysfs_root: Option<&Path>,
    mut resolve_source: impl FnMut(&str) -> (Option<String>, Option<(u32, u32)>),
) -> MountedSet {
    let mut out = MountedSet::default();
    for entry in entries {
        out.devs.insert((entry.major, entry.minor));
        for src in trusted_block_mount_source_paths(entry) {
            out.sources.insert(src.to_string());
            let (canon, rdev) = resolve_source(src);
            if let Some(c) = canon {
                out.sources.insert(c);
            }
            if let Some((bmaj, bmin)) = rdev {
                out.devs.insert((bmaj, bmin));
                if entry.fs_type == "btrfs"
                    && let Some(sys) = sysfs_root
                    && let Ok(siblings) = btrfs_sibling_devs_at(sys, bmaj, bmin)
                {
                    out.devs.extend(siblings);
                }
            }
        }
    }
    out
}

fn mounted_set_from_entries(entries: &[MountEntry], stat_sources: bool) -> MountedSet {
    if stat_sources {
        mounted_set_from_entries_with(entries, Some(Path::new("/sys")), |src| {
            let canon = std::fs::canonicalize(src).ok().map(|p| p.to_string_lossy().into_owned());
            (canon, stat_block_rdev(src))
        })
    } else {
        mounted_set_from_entries_with(entries, None, |_| (None, None))
    }
}

fn collect_block_tree(
    dir: &Path,
    include_self: bool,
    devs: &mut BTreeSet<(u32, u32)>,
    names: &mut BTreeSet<String>,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    let Ok(canon) = std::fs::canonicalize(dir) else {
        return;
    };
    if !canon.is_dir() || !visited.insert(canon.clone()) {
        return;
    }
    if include_self {
        // Use the canonical kobject name so `/sys/dev/block/<maj>:<min>` resolves to `<name>` rather than `<maj>:<min>`.
        if let Some(name) = canon.file_name().and_then(|n| n.to_str()) {
            names.insert(name.to_string());
        }
        if let Some(raw) = read_trimmed(&canon.join("dev"))
            && let Some(pair) = parse_maj_min(&raw)
        {
            devs.insert(pair);
        }
    }

    if let Ok(entries) = std::fs::read_dir(&canon) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.join("partition").exists() {
                collect_block_tree(&p, true, devs, names, visited, depth + 1);
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(canon.join("holders")) {
        for entry in entries.flatten() {
            collect_block_tree(&entry.path(), true, devs, names, visited, depth + 1);
        }
    }
}

pub fn collect_block_descendants_at(
    sysfs_root: &Path,
    major: u32,
    minor: u32,
) -> (BTreeSet<(u32, u32)>, BTreeSet<String>) {
    let mut devs = BTreeSet::new();
    let mut names = BTreeSet::new();
    if major == 0 {
        return (devs, names);
    }
    let root = sysfs_root.join("dev/block").join(format!("{major}:{minor}"));
    let mut visited = HashSet::new();
    collect_block_tree(&root, false, &mut devs, &mut names, &mut visited, 0);
    devs.remove(&(major, minor));
    if let Ok(canon) = std::fs::canonicalize(&root)
        && let Some(root_name) = canon.file_name().and_then(|n| n.to_str())
    {
        names.remove(root_name);
    }
    (devs, names)
}

fn is_sys_block_mounted(disk_dir: &Path, mounted: &MountedSet) -> bool {
    let mut devs = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut visited = HashSet::new();
    collect_block_tree(disk_dir, true, &mut devs, &mut names, &mut visited, 0);
    if devs.iter().any(|d| mounted.devs.contains(d)) {
        return true;
    }
    names.iter().any(|n| mounted.sources.contains(&format!("/dev/{n}")))
}

fn enumerate_physical_disks_with_entries(
    sys_block: &Path,
    entries: &[MountEntry],
    stat_sources: bool,
) -> anyhow::Result<Vec<DiskInfo>> {
    let mounted = mounted_set_from_entries(entries, stat_sources);
    let mut disks = Vec::new();
    let dir_entries = std::fs::read_dir(sys_block).with_context(|| format!("reading {}", sys_block.display()))?;

    for entry in dir_entries {
        let entry = entry.with_context(|| format!("listing {}", sys_block.display()))?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if should_skip_block_name(&name) {
            continue;
        }
        let dir = entry.path();
        // Linux `/sys/block/<name>/size` is always reported in 512-byte sectors.
        let sectors: u64 = match read_trimmed(&dir.join("size")).and_then(|s| s.parse().ok()) {
            Some(v) if v > 0 => v,
            _ => continue,
        };
        let Some(size_bytes) = sectors.checked_mul(512) else {
            continue;
        };
        let logical_sector_size = read_trimmed(&dir.join("queue/logical_block_size"))
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| valid_logical_sector_size(v))
            .unwrap_or(512);
        let physical_sector_size = read_trimmed(&dir.join("queue/physical_block_size"))
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&v| v.is_power_of_two() && v >= logical_sector_size && v <= MAX_PHYSICAL_SECTOR_SIZE)
            .unwrap_or(logical_sector_size);
        let model = read_trimmed(&dir.join("device/model")).unwrap_or_default();
        let serial = read_trimmed(&dir.join("device/serial"))
            .or_else(|| read_trimmed(&dir.join("device/wwid")))
            .unwrap_or_default();
        let removable = read_trimmed(&dir.join("removable")).as_deref() == Some("1");
        let is_boot_medium = is_sys_block_mounted(&dir, &mounted);

        disks.push(DiskInfo {
            device_path: PathBuf::from("/dev").join(&name),
            name,
            model,
            serial,
            size_bytes,
            logical_sector_size,
            physical_sector_size,
            removable,
            is_boot_medium,
        });
    }

    disks.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(disks)
}

#[cfg(test)]
fn enumerate_physical_disks_at(sys_block: &Path, mountinfo: &str, stat_sources: bool) -> anyhow::Result<Vec<DiskInfo>> {
    let entries = parse_mountinfo(mountinfo);
    enumerate_physical_disks_with_entries(sys_block, &entries, stat_sources)
}

pub fn enumerate_physical_disks() -> anyhow::Result<Vec<DiskInfo>> {
    let entries = read_mountinfo().context("reading /proc/self/mountinfo")?;
    enumerate_physical_disks_with_entries(Path::new("/sys/block"), &entries, true)
}

pub fn ioctl_blkgetsize64(fd: BorrowedFd<'_>) -> io::Result<u64> {
    // SAFETY: Linux `BLKGETSIZE64` (`_IOR(0x12, 114, size_t)`) writes one `u64` byte size into the out pointer.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Getter::<BLKGETSIZE64_OPCODE, u64>::new()) }
        .map_err(io::Error::from)
}

pub fn ioctl_blksszget(fd: BorrowedFd<'_>) -> io::Result<u32> {
    // SAFETY: Linux `BLKSSZGET` (`_IO(0x12, 104)`) writes one `c_int` sector size into the out pointer.
    let raw = unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Getter::<BLKSSZGET_OPCODE, i32>::new()) }
        .map_err(io::Error::from)?;
    u32::try_from(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("negative sector size {raw}")))
}

fn ioctl_blkzeroout_raw(fd: BorrowedFd<'_>, offset: u64, len: u64) -> rustix::io::Result<()> {
    let range: [u64; 2] = [offset, len];
    // SAFETY: Linux `BLKZEROOUT` (`_IO(0x12, 127)`) reads a `[u64; 2]` (`[offset, len]`) pair from userspace.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Setter::<BLKZEROOUT_OPCODE, [u64; 2]>::new(range)) }
}

pub fn ioctl_blkrrpart(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: Linux `BLKRRPART` (`_IO(0x12, 95)`) takes no argument and asks the kernel to rescan partitions.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::NoArg::<BLKRRPART_OPCODE>::new()) }.map_err(io::Error::from)
}

pub fn ioctl_blkflsbuf(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: Linux `BLKFLSBUF` (`_IO(0x12, 97)`) takes no argument and flushes the block device buffer cache.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::NoArg::<BLKFLSBUF_OPCODE>::new()) }.map_err(io::Error::from)
}

fn pread_exact(file: &File, mut offset: u64, mut buf: &mut [u8], cancel: &AtomicBool) -> strata_blockio::Result<()> {
    while !buf.is_empty() {
        if cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        match rustix::io::pread(file, &mut *buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF reading block device").into());
            }
            Ok(n) => {
                offset += n as u64;
                buf = &mut buf[n..];
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(io::Error::from(e).into()),
        }
    }
    Ok(())
}

fn pwrite_all_opt(
    file: &File,
    mut offset: u64,
    mut buf: &[u8],
    cancel: Option<&AtomicBool>,
) -> strata_blockio::Result<()> {
    while !buf.is_empty() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(strata_blockio::Error::Cancelled);
        }
        match rustix::io::pwrite(file, buf, offset) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "pwrite returned 0").into()),
            Ok(n) => {
                offset += n as u64;
                buf = &buf[n..];
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(io::Error::from(e).into()),
        }
    }
    Ok(())
}

fn pwrite_all(file: &File, offset: u64, buf: &[u8], cancel: &AtomicBool) -> strata_blockio::Result<()> {
    pwrite_all_opt(file, offset, buf, Some(cancel))
}

fn write_zeros_opt(
    file: &File,
    mut offset: u64,
    mut len: u64,
    cancel: Option<&AtomicBool>,
) -> strata_blockio::Result<()> {
    while len > 0 {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(strata_blockio::Error::Cancelled);
        }
        let n = usize::try_from(len.min(ZERO_CHUNK.len() as u64)).unwrap_or(ZERO_CHUNK.len());
        pwrite_all_opt(file, offset, &ZERO_CHUNK[..n], cancel)?;
        offset += n as u64;
        len -= n as u64;
    }
    Ok(())
}

pub fn blkzeroout_or_write_zeros(
    file: &File,
    sector_size: u32,
    zeroout_supported: &mut bool,
    mut offset: u64,
    mut len: u64,
    cancel: Option<&AtomicBool>,
) -> strata_blockio::Result<()> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(strata_blockio::Error::Cancelled);
    }
    if len == 0 {
        return Ok(());
    }
    // Only `BLKZEROOUT` guarantees deterministic zero reads; `BLKDISCARD` can leave stale data.
    let sector = u64::from(sector_size);
    if *zeroout_supported && sector > 0 && offset.is_multiple_of(sector) && len.is_multiple_of(sector) {
        let chunk_cap = (BLKZEROOUT_CHUNK_BYTES / sector).max(1) * sector;
        while len > 0 {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(strata_blockio::Error::Cancelled);
            }
            let step = len.min(chunk_cap);
            match ioctl_blkzeroout_raw(file.as_fd(), offset, step) {
                Ok(()) => {
                    offset += step;
                    len -= step;
                }
                Err(Errno::INTR) => continue,
                Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL | Errno::NOTTY) => {
                    *zeroout_supported = false;
                    break;
                }
                Err(e) => return Err(io::Error::from(e).into()),
            }
        }
        if len == 0 {
            return Ok(());
        }
    }
    write_zeros_opt(file, offset, len, cancel)
}

fn zero_cbt_store_slot_headers(
    file: &File,
    base_offset: u64,
    slot_rel_offsets: &[u64],
    cancel: &AtomicBool,
) -> anyhow::Result<bool> {
    if slot_rel_offsets.is_empty() {
        return Ok(false);
    }
    let zeros = [0u8; STRATA_STORE_PAGE_SIZE];
    for &slot_rel in slot_rel_offsets {
        let off = base_offset.checked_add(slot_rel).context("StrataCbtStore slot header offset overflow")?;
        pwrite_all(file, off, &zeros, cancel)
            .with_context(|| format!("zeroing StrataCbtStore slot header at offset {off}"))?;
        // Flush after each slot so device write reordering cannot clear the newer slot before the older one.
        file.sync_all().context("fsync StrataCbtStore")?;
    }
    let _ = ioctl_blkflsbuf(file.as_fd());
    Ok(true)
}

fn is_benign_probe_io_error(err: &anyhow::Error) -> bool {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
        .and_then(Errno::from_io_error)
        .is_some_and(|e| matches!(e, Errno::NOENT | Errno::NXIO | Errno::NOMEDIUM))
}

fn read_trimmed_u64(path: &Path) -> Option<u64> {
    read_trimmed(path)?.parse::<u64>().ok()
}

fn find_partition_device_node(sys_block_root: &Path, disk_name: &str, part: &GptCbtStorePartition) -> Option<PathBuf> {
    let expected_start = part.start_offset / 512;
    let expected_size = part.length_bytes / 512;
    let entries = std::fs::read_dir(sys_block_root.join(disk_name)).ok()?;
    for entry in entries.flatten() {
        let pdir = entry.path();
        let Some(pnum) = read_trimmed_u64(&pdir.join("partition")) else {
            continue;
        };
        if pnum != u64::from(part.partition_number) {
            continue;
        }
        if read_trimmed_u64(&pdir.join("start")) != Some(expected_start)
            || read_trimmed_u64(&pdir.join("size")) != Some(expected_size)
        {
            continue;
        }
        let dev_path = Path::new("/dev").join(entry.file_name());
        if let Ok(st) = rustix::fs::stat(&dev_path)
            && FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice
        {
            return Some(dev_path);
        }
    }
    None
}

// Scans all attached GPT physical disks (including dual-boot disks, excluding `skip_disk_dev`
// whose volatile partitions `DiskRestoreEngine` zeroes in both Full and Delta modes) via the
// UEFI-tolerant GPT scanner, failing closed on unexpected read/GPT errors, reading both 4 KiB
// slot headers read-only first, and zeroing + flushing strictly `VALID_SHUTDOWN` slot headers
// in lower-`SlotSeq`-first order while preserving `CONSUMED` slots.
fn invalidate_offline_cbt_stores_on_disks(
    disks: &[DiskInfo],
    sys_block_root: &Path,
    skip_disk_dev: Option<&Path>,
    open_target: Option<(&Path, &File)>,
    cancel: &AtomicBool,
) -> anyhow::Result<usize> {
    let mut invalidated = 0usize;
    let page = STRATA_STORE_PAGE_SIZE as u64;

    for disk in disks {
        if cancel.load(Ordering::Acquire) {
            bail!("disk restore cancelled while invalidating StrataCbtStore partitions");
        }
        let Ok(canon) = std::fs::canonicalize(&disk.device_path) else {
            continue;
        };
        if skip_disk_dev.is_some_and(|skip| skip == canon) {
            continue;
        }
        if !valid_logical_sector_size(disk.logical_sector_size) || disk.size_bytes == 0 {
            continue;
        }
        let rd_fd = match rustix::fs::open(&canon, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NXIO | Errno::NOMEDIUM) => continue,
            Err(e) => {
                return Err(io::Error::from(e)).with_context(|| {
                    format!("opening {} read-only to probe StrataCbtStore partitions", canon.display())
                });
            }
        };
        let rd_file = File::from(rd_fd);
        let stores = match scan_gpt_cbt_store_partitions(disk.logical_sector_size, disk.size_bytes, |off, buf| {
            pread_exact(&rd_file, off, buf, cancel)
        }) {
            Ok(s) => s,
            Err(_) if cancel.load(Ordering::Acquire) => {
                bail!("disk restore cancelled while probing {} for StrataCbtStore partitions", canon.display());
            }
            Err(e) if is_benign_probe_io_error(&e) => {
                log::debug!("skipping {} during StrataCbtStore probe ({e:#})", canon.display());
                continue;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("probing {} for StrataCbtStore partitions", canon.display()));
            }
        };
        if stores.is_empty() {
            continue;
        }

        let mut needing = Vec::new();
        let mut slot_a = [0u8; STRATA_STORE_PAGE_SIZE];
        let mut slot_b = [0u8; STRATA_STORE_PAGE_SIZE];
        for part in stores {
            if cancel.load(Ordering::Acquire) {
                bail!("disk restore cancelled while probing StrataCbtStore on {}", canon.display());
            }
            let Some((slot_a_rel, slot_b_rel)) = store_slot_header_offsets(part.length_bytes) else {
                continue;
            };
            if part.start_offset.checked_add(part.length_bytes).is_none_or(|end| end > disk.size_bytes) {
                continue;
            }
            let Some(slot_a_off) = part.start_offset.checked_add(slot_a_rel) else {
                continue;
            };
            let Some(slot_b_off) = part.start_offset.checked_add(slot_b_rel) else {
                continue;
            };
            if slot_a_off.checked_add(page).is_none_or(|end| end > disk.size_bytes)
                || slot_b_off.checked_add(page).is_none_or(|end| end > disk.size_bytes)
            {
                continue;
            }
            pread_exact(&rd_file, slot_a_off, &mut slot_a, cancel)
                .with_context(|| format!("reading StrataCbtStore slot A header on {}@{slot_a_off}", canon.display()))?;
            pread_exact(&rd_file, slot_b_off, &mut slot_b, cancel)
                .with_context(|| format!("reading StrataCbtStore slot B header on {}@{slot_b_off}", canon.display()))?;
            let planned_rels = plan_slot_header_invalidations(&slot_a, &slot_b, slot_a_rel, slot_b_rel);
            if !planned_rels.is_empty() {
                needing.push((part, planned_rels));
            }
        }
        drop(rd_file);

        for (part, planned_rels) in needing {
            if cancel.load(Ordering::Acquire) {
                bail!("disk restore cancelled while invalidating StrataCbtStore on {}", canon.display());
            }
            // Check whole-disk `open_target` BEFORE looking up a partition node: when a volume
            // restore holds `O_EXCL` on the parent disk itself, opening a child partition node
            // with `O_EXCL` fails with `EBUSY`. Otherwise prefer the dedicated partition node
            // with `O_EXCL` so sibling-partition restores do not collide on the parent disk.
            let zeroed = if let Some((target_path, target_file)) = open_target
                && target_path == canon
            {
                zero_cbt_store_slot_headers(target_file, part.start_offset, &planned_rels, cancel)?
            } else if let Some(part_dev) = find_partition_device_node(sys_block_root, &disk.name, &part) {
                let part_canon = std::fs::canonicalize(&part_dev).unwrap_or(part_dev);
                if let Some((target_path, target_file)) = open_target
                    && target_path == part_canon
                {
                    zero_cbt_store_slot_headers(target_file, 0, &planned_rels, cancel)?
                } else {
                    let fd =
                        rustix::fs::open(&part_canon, OFlags::RDWR | OFlags::EXCL | OFlags::CLOEXEC, Mode::empty())
                            .map_err(io::Error::from)
                            .with_context(|| {
                                format!(
                                    "opening StrataCbtStore partition {} exclusively (O_RDWR | O_EXCL)",
                                    part_canon.display()
                                )
                            })?;
                    let file = File::from(fd);
                    zero_cbt_store_slot_headers(&file, 0, &planned_rels, cancel)?
                }
            } else {
                let fd = rustix::fs::open(&canon, OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
                    .map_err(io::Error::from)
                    .with_context(|| {
                        format!(
                            "opening {} (O_RDWR) to invalidate StrataCbtStore partition {}",
                            canon.display(),
                            part.partition_number
                        )
                    })?;
                let file = File::from(fd);
                zero_cbt_store_slot_headers(&file, part.start_offset, &planned_rels, cancel)?
            };
            if zeroed {
                invalidated += 1;
                log::info!(
                    "invalidated StrataCbtStore partition {} on {} (offset={}, len={})",
                    part.partition_number,
                    canon.display(),
                    part.start_offset,
                    part.length_bytes
                );
            }
        }
    }

    Ok(invalidated)
}

pub fn invalidate_offline_cbt_stores(
    skip_disk_dev: Option<&Path>,
    open_target: Option<(&Path, &File)>,
    cancel: &AtomicBool,
) -> anyhow::Result<usize> {
    let disks = enumerate_physical_disks()?;
    invalidate_offline_cbt_stores_on_disks(&disks, Path::new("/sys/block"), skip_disk_dev, open_target, cancel)
}

pub fn clear_nonblock(fd: BorrowedFd<'_>) -> io::Result<()> {
    let fl = rustix::fs::fcntl_getfl(fd).map_err(io::Error::from)?;
    if fl.contains(OFlags::NONBLOCK) {
        rustix::fs::fcntl_setfl(fd, fl - OFlags::NONBLOCK).map_err(io::Error::from)?;
    }
    Ok(())
}

pub fn check_trusted_dir_stat_uid(fd: BorrowedFd<'_>, path: &Path, expected_uid: u32) -> anyhow::Result<()> {
    let st = rustix::fs::fstat(fd).map_err(io::Error::from)?;
    if st.st_uid != expected_uid || (st.st_mode & 0o022) != 0 {
        bail!("refusing untrusted directory {} (uid={}, mode={:04o})", path.display(), st.st_uid, st.st_mode & 0o7777);
    }
    Ok(())
}

pub fn check_trusted_dir_stat(fd: BorrowedFd<'_>, path: &Path) -> anyhow::Result<()> {
    check_trusted_dir_stat_uid(fd, path, 0)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct WalkOpts {
    pub allow_relative: bool,
    pub create_parents: bool,
    pub follow_trusted_leaf_symlink: bool,
}

pub struct ResolvedPath {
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

pub fn probe_path_nofollow(path: &Path, opts: WalkOpts) -> anyhow::Result<Option<ResolvedPath>> {
    let segs = normalize_input_segs(path, opts.allow_relative)?;
    let root_fd = open_root_dir()?;
    walk_from_root(root_fd, segs, path, opts, true, 0)
}

pub fn resolve_path_nofollow(path: &Path, opts: WalkOpts) -> anyhow::Result<ResolvedPath> {
    let segs = normalize_input_segs(path, opts.allow_relative)?;
    let root_fd = open_root_dir()?;
    walk_from_root(root_fd, segs, path, opts, false, 0)?
        .with_context(|| format!("parent directory missing for {}", path.display()))
}

pub(crate) fn open_regular_target_file(path: &Path, create: bool) -> io::Result<File> {
    let pinned = resolve_path_nofollow(
        path,
        WalkOpts { allow_relative: true, create_parents: create, follow_trusted_leaf_symlink: false },
    )
    .map_err(|e| {
        let kind = e
            .chain()
            .find_map(|c| c.downcast_ref::<io::Error>())
            .map_or(io::ErrorKind::PermissionDenied, io::Error::kind);
        io::Error::new(kind, format!("{e:#}"))
    })?;
    let mut flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    if create {
        flags |= OFlags::CREATE;
    }
    let fd = rustix::fs::openat(&pinned.parent_fd, &pinned.leaf, flags, Mode::from_raw_mode(0o600))
        .map_err(io::Error::from)?;
    let st = rustix::fs::fstat(&fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target {} is not a regular file", path.display()),
        ));
    }
    clear_nonblock(fd.as_fd())?;
    Ok(File::from(fd))
}

pub fn probe_is_block_device(path: &Path) -> anyhow::Result<bool> {
    let Some(res) = probe_path_nofollow(
        path,
        WalkOpts { allow_relative: true, create_parents: false, follow_trusted_leaf_symlink: true },
    )?
    else {
        if path.starts_with("/dev") && !path.starts_with("/dev/shm") {
            bail!("block device target {} does not exist", path.display());
        }
        return Ok(false);
    };
    match rustix::fs::statat(&res.parent_fd, &res.leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice => Ok(true),
        Ok(_) => {
            if res.followed_leaf_symlink {
                bail!("refusing symlink target {} (not a block device)", path.display());
            }
            Ok(false)
        }
        Err(Errno::NOENT) => {
            if res.followed_leaf_symlink {
                bail!("refusing symlink target {} (target does not exist)", path.display());
            }
            if res.resolved.starts_with("/dev") && !res.resolved.starts_with("/dev/shm") {
                bail!("block device target {} does not exist", path.display());
            }
            Ok(false)
        }
        Err(e) => Err(io::Error::from(e)).with_context(|| format!("stat {}", path.display())),
    }
}

fn check_block_device_not_mounted(resolved: &Path, rdev: u64) -> anyhow::Result<()> {
    let entries = read_mountinfo().context("reading /proc/self/mountinfo")?;
    let mounted = mounted_set_from_entries(&entries, true);
    let maj = rustix::fs::major(rdev);
    let min = rustix::fs::minor(rdev);
    if mounted.devs.contains(&(maj, min)) || mounted.sources.contains(resolved.to_string_lossy().as_ref()) {
        bail!("refusing {}: disk or one of its partitions/holders is currently mounted", resolved.display());
    }
    let sys_dev = PathBuf::from(format!("/sys/dev/block/{maj}:{min}"));
    if sys_dev.exists() && is_sys_block_mounted(&sys_dev, &mounted) {
        bail!("refusing {}: disk or one of its partitions/holders is currently mounted", resolved.display());
    }
    if let Some(name) = resolved.file_name().and_then(|n| n.to_str()) {
        let sys_blk = Path::new("/sys/block").join(name);
        if sys_blk.exists() && is_sys_block_mounted(&sys_blk, &mounted) {
            bail!("refusing {}: disk or one of its partitions/holders is currently mounted", resolved.display());
        }
    }
    Ok(())
}

pub struct OpenedBlockDevice {
    pub file: File,
    pub size_bytes: u64,
    pub logical_sector_size: u32,
}

pub fn open_block_device_excl_at(
    parent_fd: BorrowedFd<'_>,
    leaf: &OsStr,
    display_path: &Path,
    resolved_path: &Path,
    require_sector_size: bool,
) -> anyhow::Result<OpenedBlockDevice> {
    let fd = match rustix::fs::openat(
        parent_fd,
        leaf,
        OFlags::RDWR | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::BUSY) => {
            if let Ok(st) = rustix::fs::statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW)
                && FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice
            {
                check_block_device_not_mounted(resolved_path, st.st_rdev)?;
            }
            return Err(io::Error::from(Errno::BUSY))
                .with_context(|| format!("opening {} exclusively (O_RDWR | O_EXCL)", display_path.display()));
        }
        Err(e) => {
            return Err(io::Error::from(e))
                .with_context(|| format!("opening {} exclusively (O_RDWR | O_EXCL)", display_path.display()));
        }
    };

    let st = rustix::fs::fstat(&fd)
        .map_err(io::Error::from)
        .with_context(|| format!("fstat({})", display_path.display()))?;
    ensure!(
        FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice,
        "{} is not a block device",
        display_path.display()
    );
    clear_nonblock(fd.as_fd()).with_context(|| format!("clearing O_NONBLOCK on {}", display_path.display()))?;
    check_block_device_not_mounted(resolved_path, st.st_rdev)?;

    let size_bytes =
        ioctl_blkgetsize64(fd.as_fd()).with_context(|| format!("BLKGETSIZE64({})", display_path.display()))?;
    let logical_sector_size = if require_sector_size {
        let ssz = ioctl_blksszget(fd.as_fd()).with_context(|| format!("BLKSSZGET({})", display_path.display()))?;
        ensure!(valid_logical_sector_size(ssz), "{}: unsupported logical sector size {ssz}", display_path.display());
        ssz
    } else {
        ioctl_blksszget(fd.as_fd()).ok().filter(|&s| valid_logical_sector_size(s)).unwrap_or(512)
    };

    Ok(OpenedBlockDevice { file: File::from(fd), size_bytes, logical_sector_size })
}

pub struct LinuxRawDiskBackend {
    device_path: PathBuf,
    file: File,
    disk_size_bytes: u64,
    logical_sector_size: u32,
    zeroout_supported: bool,
    cancel: Arc<AtomicBool>,
}

impl LinuxRawDiskBackend {
    fn open_raw(device_path: &Path, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let resolved = resolve_path_nofollow(
            device_path,
            WalkOpts { allow_relative: true, create_parents: false, follow_trusted_leaf_symlink: true },
        )
        .with_context(|| format!("resolving block device {}", device_path.display()))?;

        let opened = open_block_device_excl_at(
            resolved.parent_fd.as_fd(),
            &resolved.leaf,
            &resolved.resolved,
            &resolved.resolved,
            true,
        )?;

        Ok(Self {
            device_path: resolved.resolved,
            file: opened.file,
            disk_size_bytes: opened.size_bytes,
            logical_sector_size: opened.logical_sector_size,
            zeroout_supported: true,
            cancel,
        })
    }

    pub fn open(device_path: &Path, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let backend = Self::open_raw(device_path, cancel)?;
        // `DiskRestoreEngine` zeroes volatile `StrataCbtStore` partitions on the target disk in
        // both Full and Delta modes; invalidate stores on all other attached disks here.
        let _ = invalidate_offline_cbt_stores(Some(&backend.device_path), None, &backend.cancel)?;
        Ok(backend)
    }

    fn check_cancel(&self) -> anyhow::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            bail!("disk restore cancelled");
        }
        Ok(())
    }

    fn write_zeros(&self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        write_zeros_opt(&self.file, offset, len, Some(&self.cancel))
    }

    fn discard_or_zero(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        blkzeroout_or_write_zeros(
            &self.file,
            self.logical_sector_size,
            &mut self.zeroout_supported,
            offset,
            len,
            Some(&self.cancel),
        )
    }
}

impl RawDiskSliceIo for LinuxRawDiskBackend {
    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    fn read_disk_slice(&mut self, disk_offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        pread_exact(&self.file, disk_offset, buf, &self.cancel)
    }

    fn write_disk_slice(&mut self, disk_offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        pwrite_all(&self.file, disk_offset, data, &self.cancel)
    }

    fn zero_disk_slice(&mut self, disk_offset: u64, len: u64, _delta: bool) -> strata_blockio::Result<()> {
        self.discard_or_zero(disk_offset, len)
    }
}

impl RawDiskBackend for LinuxRawDiskBackend {
    type PartitionTarget<'a> = PartitionSliceTarget<'a, Self>;

    fn disk_size_bytes(&self) -> u64 {
        self.disk_size_bytes
    }

    fn logical_sector_size(&self) -> u32 {
        self.logical_sector_size
    }

    fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
        read_partition_layout(self.logical_sector_size, self.disk_size_bytes, |off, buf| {
            pread_exact(&self.file, off, buf, &self.cancel)
        })
    }

    fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
        self.check_cancel()?;
        for (off, len) in gpt_wipe_ranges(self.logical_sector_size, self.disk_size_bytes) {
            self.write_zeros(off, len).context("zeroing partition table region")?;
        }
        self.flush()?;
        if let Err(e) = ioctl_blkrrpart(self.file.as_fd()) {
            log::debug!("BLKRRPART({}) after wipe returned {e}", self.device_path.display());
        }
        Ok(())
    }

    fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
        let size = self.disk_size_bytes;
        PartitionSliceTarget::open(self, size, part)
    }

    fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
        self.check_cancel()?;
        write_layout_tables(layout, self.disk_size_bytes, |off, data| pwrite_all(&self.file, off, data, &self.cancel))?;
        self.flush()?;
        match ioctl_blkrrpart(self.file.as_fd()) {
            Ok(()) => {}
            Err(e) if matches!(Errno::from_io_error(&e), Some(Errno::INVAL | Errno::NOTTY)) => {
                log::warn!("BLKRRPART({}) unsupported on target device", self.device_path.display());
            }
            Err(e) => {
                return Err(e).with_context(|| format!("BLKRRPART({})", self.device_path.display()));
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        self.file.sync_all().with_context(|| format!("fsync({})", self.device_path.display()))?;
        let _ = ioctl_blkflsbuf(self.file.as_fd());
        Ok(())
    }
}

/// Exclusive raw Linux block-device target for single-volume or single-partition restores.
pub struct LinuxRawVolumeTarget {
    inner: LinuxRawDiskBackend,
}

impl LinuxRawVolumeTarget {
    pub fn open(device_path: &Path, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let inner = LinuxRawDiskBackend::open_raw(device_path, cancel)?;
        let _ = invalidate_offline_cbt_stores(None, Some((&inner.device_path, &inner.file)), &inner.cancel)?;
        Ok(Self { inner })
    }
}

impl RestoreTarget for LinuxRawVolumeTarget {
    fn prepare(&mut self, size_bytes: u64, _delta: bool) -> strata_blockio::Result<()> {
        if self.inner.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        if self.inner.disk_size_bytes < size_bytes {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "target block device {} ({} bytes) is smaller than snapshot ({size_bytes} bytes)",
                self.inner.device_path.display(),
                self.inner.disk_size_bytes
            )));
        }
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        if self.inner.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        if offset >= self.inner.disk_size_bytes {
            buf.fill(0);
            return Ok(());
        }
        let avail = usize::try_from(self.inner.disk_size_bytes - offset).unwrap_or(buf.len()).min(buf.len());
        pread_exact(&self.inner.file, offset, &mut buf[..avail], &self.inner.cancel)?;
        buf[avail..].fill(0);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        if self.inner.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("block write overflow".into()))?;
        if end > self.inner.disk_size_bytes {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "block write {offset}..{end} exceeds device size {}",
                self.inner.disk_size_bytes
            )));
        }
        pwrite_all(&self.inner.file, offset, data, &self.inner.cancel)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        if self.inner.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("block discard overflow".into()))?;
        if end > self.inner.disk_size_bytes {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "block discard {offset}..{end} exceeds device size {}",
                self.inner.disk_size_bytes
            )));
        }
        self.inner.discard_or_zero(offset, len)
    }

    fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
        if self.inner.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        self.inner.flush().map_err(|e| strata_blockio::Error::Io(io::Error::other(format!("{e:#}"))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_sys_block_skips_virtual_and_marks_mounted_boot_disk() {
        let tmp = tempfile::tempdir().unwrap();
        let sb = tmp.path();

        for skip in ["loop0", "ram0", "dm-0", "sr0", "zram0"] {
            std::fs::create_dir_all(sb.join(skip)).unwrap();
            std::fs::write(sb.join(skip).join("size"), "2048\n").unwrap();
        }

        let nvme0 = sb.join("nvme0n1");
        std::fs::create_dir_all(nvme0.join("queue")).unwrap();
        std::fs::create_dir_all(nvme0.join("device")).unwrap();
        std::fs::create_dir_all(nvme0.join("nvme0n1p1")).unwrap();
        std::fs::write(nvme0.join("size"), "2097152\n").unwrap();
        std::fs::write(nvme0.join("dev"), "259:0\n").unwrap();
        std::fs::write(nvme0.join("queue/logical_block_size"), "512\n").unwrap();
        std::fs::write(nvme0.join("queue/physical_block_size"), "4096\n").unwrap();
        std::fs::write(nvme0.join("device/model"), "Samsung SSD 990 PRO  \n").unwrap();
        std::fs::write(nvme0.join("device/serial"), "S12345\n").unwrap();
        std::fs::write(nvme0.join("removable"), "0\n").unwrap();
        std::fs::write(nvme0.join("nvme0n1p1/partition"), "1\n").unwrap();
        std::fs::write(nvme0.join("nvme0n1p1/dev"), "259:1\n").unwrap();

        let sdb = sb.join("sdb");
        std::fs::create_dir_all(sdb.join("queue")).unwrap();
        std::fs::create_dir_all(sdb.join("device")).unwrap();
        std::fs::write(sdb.join("size"), "4194304\n").unwrap();
        std::fs::write(sdb.join("dev"), "8:16\n").unwrap();
        std::fs::write(sdb.join("queue/logical_block_size"), "4096\n").unwrap();
        std::fs::write(sdb.join("queue/physical_block_size"), "4096\n").unwrap();
        std::fs::write(sdb.join("device/model"), "Target Disk\n").unwrap();
        std::fs::write(sdb.join("removable"), "0\n").unwrap();

        let mountinfo = "22 1 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw\n";
        let disks = enumerate_physical_disks_at(sb, mountinfo, false).unwrap();
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].name, "nvme0n1");
        assert_eq!(disks[0].size_bytes, 2_097_152 * 512);
        assert_eq!(disks[0].model, "Samsung SSD 990 PRO");
        assert_eq!(disks[0].serial, "S12345");
        assert!(disks[0].is_boot_medium);

        assert_eq!(disks[1].name, "sdb");
        assert_eq!(disks[1].logical_sector_size, 4096);
        assert!(!disks[1].is_boot_medium);
    }

    #[test]
    fn parse_mountinfo_unescapes_octal_and_scans_separator_from_field_6() {
        let sample = "\
36 1 0:44 /sub\\040dir /tank/my\\040vms\\011tab\\012nl\\134bs rw,noatime - zfs rpool/my\\040vms rw,xattr
42 1 259:1 / /mnt/a\\040-\\040b rw,relatime shared:1 master:2 - ext4 /dev/nvme0n1p1 rw
43 1 8:17 / - rw,relatime shared:3 - xfs /dev/sdb1 rw
";
        let entries = parse_mountinfo(sample);
        assert_eq!(entries.len(), 3);

        assert_eq!(entries[0].mount_id, 36);
        assert_eq!(entries[0].major, 0);
        assert_eq!(entries[0].minor, 44);
        assert_eq!(entries[0].root, "/sub dir");
        assert_eq!(entries[0].mount_point, PathBuf::from("/tank/my vms\ttab\nnl\\bs"));
        assert_eq!(entries[0].mount_options, "rw,noatime");
        assert_eq!(entries[0].fs_type, "zfs");
        assert_eq!(entries[0].mount_source, "rpool/my vms");
        assert_eq!(entries[0].super_options, "rw,xattr");

        assert_eq!(entries[1].mount_id, 42);
        assert_eq!(entries[1].mount_point, PathBuf::from("/mnt/a - b"));
        assert_eq!(entries[1].fs_type, "ext4");
        assert_eq!(entries[1].mount_source, "/dev/nvme0n1p1");

        // Literal `-` in field 4 must not confuse the optional-field separator at index >= 6.
        assert_eq!(entries[2].mount_id, 43);
        assert_eq!(entries[2].mount_point, PathBuf::from("-"));
        assert_eq!(entries[2].fs_type, "xfs");
        assert_eq!(entries[2].mount_source, "/dev/sdb1");

        // Octal escapes above 0377 stay literal rather than overflowing u8.
        assert_eq!(unescape_mountinfo(r"/a\040b\400c\777d"), r"/a b\400c\777d");

        assert_eq!(parse_fdinfo_mount_id("pos:\t0\nflags:\t00\nmnt_id:\t77\nino:\t123\n"), Some(77));
        assert_eq!(parse_fdinfo_mount_id("pos:\t0\nflags:\t00\n"), None);
        let tf = tempfile::tempfile().unwrap();
        assert!(fd_mount_id(tf.as_fd()).is_some());
    }

    #[test]
    fn trusted_block_mount_source_paths_handles_bcachefs_btrfs_siblings_and_rejects_untrusted() {
        use std::os::unix::fs::symlink;

        let sample = "\
50 1 0:40 / /tmp/spoof1 rw - fuse /dev/sdb1 rw
51 1 0:41 / /tmp/spoof2 rw - fuse.sshfs /dev/sdb2 rw
52 1 0:42 / /tmp/spoof3 rw - ext4 /dev/../tmp/hang rw
53 1 0:43 / /tmp/spoof4 rw - ext4 /dev/shm/x rw
54 1 0:44 / /tmp/spoof5 rw - ext4 /dev rw
55 1 0:45 / /tmp/spoof6 rw - bcachefs /dev/nvme0n1p1:/dev/shm/x rw
56 1 0:46 / /tmp/spoof7 rw - bcachefs /dev/nvme0n1p1:/dev/../tmp/hang rw
57 1 0:47 / /tmp/spoof8 rw - bcachefs /dev/nvme0n1p1: rw
58 1 259:1 / /mnt/ext4 rw - ext4 /dev/disk/by-path/pci-0000:00:1f.2-ata-1 rw
59 1 0:48 / /mnt/btrfs rw - btrfs /dev/nvme0n1p2 rw
60 1 8:33 / /mnt/ntfs rw - fuseblk /dev/sdc1 rw
61 1 0:49 / /mnt/bch rw - bcachefs /dev/nvme1n1p1:/dev/sdd1 rw
";
        let entries = parse_mountinfo(sample);
        assert_eq!(entries.len(), 12);
        for e in &entries[..8] {
            assert!(trusted_block_mount_source_paths(e).is_empty(), "must reject {e:?}");
        }
        // Non-bcachefs paths containing `:` (such as PCI by-path symlinks) must not be split.
        assert_eq!(trusted_block_mount_source_paths(&entries[8]), vec!["/dev/disk/by-path/pci-0000:00:1f.2-ata-1"]);
        assert_eq!(trusted_block_mount_source_paths(&entries[9]), vec!["/dev/nvme0n1p2"]);
        assert_eq!(trusted_block_mount_source_paths(&entries[10]), vec!["/dev/sdc1"]);
        assert_eq!(trusted_block_mount_source_paths(&entries[11]), vec!["/dev/nvme1n1p1", "/dev/sdd1"]);

        // Wire multi-device btrfs sysfs sibling discovery and multi-device bcachefs into MountedSet.
        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path();
        let p2 = sys.join("devices/nvme0n1p2");
        let sde1 = sys.join("devices/sde1");
        std::fs::create_dir_all(&p2).unwrap();
        std::fs::create_dir_all(&sde1).unwrap();
        std::fs::write(p2.join("dev"), "259:2\n").unwrap();
        std::fs::write(sde1.join("dev"), "8:65\n").unwrap();
        let btrfs_devs = sys.join("fs/btrfs/11111111-2222-3333-4444-555555555555/devices");
        std::fs::create_dir_all(&btrfs_devs).unwrap();
        symlink(&p2, btrfs_devs.join("nvme0n1p2")).unwrap();
        symlink(&sde1, btrfs_devs.join("sde1")).unwrap();
        assert_eq!(btrfs_sibling_devs_at(sys, 259, 2).unwrap(), vec![(259, 2), (8, 65)]);
        assert_eq!(btrfs_sibling_devs_at(sys, 8, 65).unwrap(), vec![(259, 2), (8, 65)]);
        assert!(btrfs_sibling_devs_at(sys, 8, 99).unwrap().is_empty());

        let mounted = mounted_set_from_entries_with(&entries, Some(sys), |src| match src {
            "/dev/nvme0n1p2" => (Some(src.to_string()), Some((259, 2))),
            "/dev/nvme1n1p1" => (Some(src.to_string()), Some((259, 10))),
            "/dev/sdd1" => (Some(src.to_string()), Some((8, 49))),
            _ => (None, None),
        });
        assert!(!mounted.sources.contains("/dev/sdb1"));
        assert!(!mounted.sources.contains("/dev/sdb2"));
        assert!(!mounted.sources.contains("/dev/../tmp/hang"));
        assert!(!mounted.sources.contains("/dev/shm/x"));
        assert!(mounted.sources.contains("/dev/nvme0n1p2"));
        assert!(mounted.sources.contains("/dev/sdc1"));
        assert!(mounted.sources.contains("/dev/nvme1n1p1"));
        assert!(mounted.sources.contains("/dev/sdd1"));
        assert!(mounted.devs.contains(&(259, 2)));
        assert!(mounted.devs.contains(&(8, 65)), "secondary btrfs member must be marked mounted");
        assert!(mounted.devs.contains(&(259, 10)));
        assert!(mounted.devs.contains(&(8, 49)), "secondary bcachefs member must be marked mounted");

        // Unified exclusive open helper rejects regular files and FIFOs cleanly.
        let reg = tmp.path().join("disk.img");
        std::fs::write(&reg, b"x").unwrap();
        let res = resolve_path_nofollow(&reg, WalkOpts::default()).unwrap();
        assert!(open_block_device_excl_at(res.parent_fd.as_fd(), &res.leaf, &reg, &res.resolved, false).is_err());
        assert!(open_block_device_excl_at(res.parent_fd.as_fd(), &res.leaf, &reg, &res.resolved, true).is_err());
    }

    #[test]
    fn blkzeroout_or_write_zeros_falls_back_on_regular_file_and_honors_cancel() {
        use std::io::{Read, Seek, SeekFrom, Write};

        let mut f = tempfile::tempfile().unwrap();
        f.write_all(&[0xABu8; 4096]).unwrap();

        let mut supported = true;
        blkzeroout_or_write_zeros(&f, 512, &mut supported, 512, 1024, None).unwrap();
        assert!(!supported, "ENOTTY on regular file must disable BLKZEROOUT sticky flag");

        let mut buf = [0u8; 4096];
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut buf).unwrap();
        assert!(buf[..512].iter().all(|&b| b == 0xAB));
        assert!(buf[512..1536].iter().all(|&b| b == 0));
        assert!(buf[1536..].iter().all(|&b| b == 0xAB));

        let cancelled = AtomicBool::new(true);
        let err = blkzeroout_or_write_zeros(&f, 512, &mut supported, 0, 512, Some(&cancelled)).unwrap_err();
        assert!(matches!(err, strata_blockio::Error::Cancelled));
    }

    #[test]
    fn zero_cbt_store_slot_headers_zeroes_planned_4k_headers_and_preserves_body() {
        use std::io::{Read, Seek, SeekFrom, Write};

        let cancel = AtomicBool::new(false);
        let mut f = tempfile::tempfile().unwrap();
        let base = 4096usize;
        // Partition length with unaligned half (20480 + 512 = 20992): half = 10496 -> slot_b_rel = 8192.
        let part_len = 20_992u64;
        let total = base + part_len as usize;
        f.write_all(&vec![0xCDu8; total]).unwrap();

        assert!(!zero_cbt_store_slot_headers(&f, base as u64, &[], &cancel).unwrap());
        let (slot_a_rel, slot_b_rel) = store_slot_header_offsets(part_len).unwrap();
        assert_eq!((slot_a_rel, slot_b_rel), (0, 8192));

        // Zeroing ONLY Slot B preserves Slot A and all surrounding payload bytes.
        assert!(zero_cbt_store_slot_headers(&f, base as u64, &[slot_b_rel], &cancel).unwrap());
        let mut buf = vec![0u8; total];
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut buf).unwrap();
        assert!(buf[..base + 8192].iter().all(|&b| b == 0xCD));
        assert!(buf[base + 8192..base + 8192 + STRATA_STORE_PAGE_SIZE].iter().all(|&b| b == 0));
        assert!(buf[base + 8192 + STRATA_STORE_PAGE_SIZE..].iter().all(|&b| b == 0xCD));

        // Zeroing both slots preserves pre-partition guard and inter-slot/tail payload bytes.
        assert!(zero_cbt_store_slot_headers(&f, base as u64, &[slot_b_rel, slot_a_rel], &cancel).unwrap());
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut buf).unwrap();
        assert!(buf[..base].iter().all(|&b| b == 0xCD));
        assert!(buf[base..base + STRATA_STORE_PAGE_SIZE].iter().all(|&b| b == 0));
        assert!(buf[base + STRATA_STORE_PAGE_SIZE..base + 8192].iter().all(|&b| b == 0xCD));
        assert!(buf[base + 8192..base + 8192 + STRATA_STORE_PAGE_SIZE].iter().all(|&b| b == 0));
        assert!(buf[base + 8192 + STRATA_STORE_PAGE_SIZE..].iter().all(|&b| b == 0xCD));
    }

    #[test]
    fn invalidate_offline_cbt_stores_precheck_preserves_consumed_and_fails_closed_on_corrupt_gpt() {
        use std::os::unix::fs::PermissionsExt;

        use crate::cbt_ioctl::{STRATA_STORE_STATE_VALID_SHUTDOWN, build_consumed_slot_header};
        use crate::gpt::build_gpt_tables;
        use crate::layout::{
            DISK_LAYOUT_VERSION, ONE_MIB, PartitionRole, PartitionStyle, STRATA_CBT_STORE_TYPE_GUID, new_guid_v4,
        };

        let tmp = tempfile::tempdir().unwrap();
        let img_path = tmp.path().join("disk0.img");
        let empty_sys = tmp.path().join("sys_block");
        std::fs::create_dir_all(&empty_sys).unwrap();

        let disk_size = 20 * ONE_MIB;
        let part_start = 2 * ONE_MIB;
        let part_len = 16 * ONE_MIB;
        let slot_b_off = part_start + 8 * ONE_MIB;
        let store_guid = new_guid_v4().unwrap();

        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: disk_size,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some(new_guid_v4().unwrap()),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_cbtstore".into(),
                partition_number: 1,
                role: PartitionRole::StrataCbtStore,
                start_offset: part_start,
                length_bytes: part_len,
                filesystem: None,
                gpt_type_guid: Some(STRATA_CBT_STORE_TYPE_GUID),
                gpt_part_guid: Some(store_guid),
                gpt_attributes: 0,
                gpt_name: "StrataCbtStore".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            }],
        };
        let tables = build_gpt_tables(&layout, disk_size).unwrap();
        let file =
            std::fs::OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&img_path).unwrap();
        file.set_len(disk_size).unwrap();
        let cancel = AtomicBool::new(false);
        pwrite_all(&file, 0, &tables.primary_region(), &cancel).unwrap();
        pwrite_all(&file, tables.backup_entries_offset, &tables.backup_region(), &cancel).unwrap();
        let sentinel = [0x5Au8; STRATA_STORE_PAGE_SIZE];
        pwrite_all(&file, part_start + STRATA_STORE_PAGE_SIZE as u64, &sentinel, &cancel).unwrap();
        drop(file);

        let disks = vec![DiskInfo {
            name: "vda".into(),
            device_path: img_path.clone(),
            model: String::new(),
            serial: String::new(),
            size_bytes: disk_size,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            removable: false,
            is_boot_medium: false,
        }];
        let canon = std::fs::canonicalize(&img_path).unwrap();

        let make_valid_shutdown = |seq: u64| {
            let mut hdr = build_consumed_slot_header(store_guid, seq);
            hdr[16..20].copy_from_slice(&STRATA_STORE_STATE_VALID_SHUTDOWN.to_le_bytes());
            hdr
        };

        // 1. Read-only disk with all-zero store slots skips cleanly without O_RDWR.
        std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(invalidate_offline_cbt_stores_on_disks(&disks, &empty_sys, None, None, &cancel).unwrap(), 0);

        // 2. Read-only disk with CONSUMED Slot A (seq 5) skips cleanly without O_RDWR.
        std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let consumed_5 = build_consumed_slot_header(store_guid, 5);
        let rw = std::fs::OpenOptions::new().read(true).write(true).open(&img_path).unwrap();
        pwrite_all(&rw, part_start, &consumed_5, &cancel).unwrap();
        drop(rw);
        std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(invalidate_offline_cbt_stores_on_disks(&disks, &empty_sys, None, None, &cancel).unwrap(), 0);

        // 3. Slot A = CONSUMED (seq 5), Slot B = VALID_SHUTDOWN (seq 4): fails closed on read-only
        // disk (non-root) and when writable zeroes ONLY Slot B while leaving CONSUMED Slot A intact.
        std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let valid_4 = make_valid_shutdown(4);
        let rw = std::fs::OpenOptions::new().read(true).write(true).open(&img_path).unwrap();
        pwrite_all(&rw, slot_b_off, &valid_4, &cancel).unwrap();
        drop(rw);

        if !rustix::process::geteuid().is_root() {
            std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o444)).unwrap();
            assert!(invalidate_offline_cbt_stores_on_disks(&disks, &empty_sys, None, None, &cancel).is_err());
        }

        std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(invalidate_offline_cbt_stores_on_disks(&disks, &empty_sys, None, None, &cancel).unwrap(), 1);
        assert_eq!(invalidate_offline_cbt_stores_on_disks(&disks, &empty_sys, None, None, &cancel).unwrap(), 0);

        let rd = File::open(&img_path).unwrap();
        let mut check = [0u8; STRATA_STORE_PAGE_SIZE];
        pread_exact(&rd, part_start, &mut check, &cancel).unwrap();
        assert_eq!(check, consumed_5, "CONSUMED Slot A must remain untouched");
        pread_exact(&rd, slot_b_off, &mut check, &cancel).unwrap();
        assert!(check.iter().all(|&b| b == 0), "VALID_SHUTDOWN Slot B must be zeroed");
        pread_exact(&rd, part_start + STRATA_STORE_PAGE_SIZE as u64, &mut check, &cancel).unwrap();
        assert_eq!(check, sentinel, "payload after Slot A header must stay intact");
        drop(rd);

        // 4. Dual VALID_SHUTDOWN (Slot A seq 10, Slot B seq 9) zeroes both slots cleanly.
        let rw = std::fs::OpenOptions::new().read(true).write(true).open(&img_path).unwrap();
        pwrite_all(&rw, part_start, &make_valid_shutdown(10), &cancel).unwrap();
        pwrite_all(&rw, slot_b_off, &make_valid_shutdown(9), &cancel).unwrap();
        drop(rw);
        assert_eq!(invalidate_offline_cbt_stores_on_disks(&disks, &empty_sys, None, None, &cancel).unwrap(), 1);
        let rd = File::open(&img_path).unwrap();
        pread_exact(&rd, part_start, &mut check, &cancel).unwrap();
        assert!(check.iter().all(|&b| b == 0), "VALID_SHUTDOWN Slot A must be zeroed");
        pread_exact(&rd, slot_b_off, &mut check, &cancel).unwrap();
        assert!(check.iter().all(|&b| b == 0), "VALID_SHUTDOWN Slot B must be zeroed");
        drop(rd);

        // 5. Whole-disk `open_target` reuses the already-open target fd at `part.start_offset`
        // (verified by chmod 0o444 after opening `target_file`, so any re-open O_RDWR would fail).
        let target_file = std::fs::OpenOptions::new().read(true).write(true).open(&img_path).unwrap();
        pwrite_all(&target_file, part_start, &valid_4, &cancel).unwrap();
        std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert_eq!(
            invalidate_offline_cbt_stores_on_disks(&disks, &empty_sys, None, Some((&canon, &target_file)), &cancel)
                .unwrap(),
            1
        );
        pread_exact(&target_file, part_start, &mut check, &cancel).unwrap();
        assert!(check.iter().all(|&b| b == 0), "whole-disk open_target must zero Slot A");
        drop(target_file);
        std::fs::set_permissions(&img_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        // 6. Corrupt 0xEE protective-MBR disk with invalid primary and backup GPT headers fails closed.
        let corrupt_path = tmp.path().join("corrupt_gpt.img");
        let corrupt_size = 2 * ONE_MIB;
        let corrupt_file =
            std::fs::OpenOptions::new().create(true).truncate(true).read(true).write(true).open(&corrupt_path).unwrap();
        corrupt_file.set_len(corrupt_size).unwrap();
        let mut pmbr = [0u8; 512];
        pmbr[446 + 4] = 0xee;
        pmbr[510] = 0x55;
        pmbr[511] = 0xaa;
        pwrite_all(&corrupt_file, 0, &pmbr, &cancel).unwrap();
        drop(corrupt_file);
        let corrupt_disks = vec![DiskInfo {
            name: "vdb".into(),
            device_path: corrupt_path,
            model: String::new(),
            serial: String::new(),
            size_bytes: corrupt_size,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            removable: false,
            is_boot_medium: false,
        }];
        assert!(
            invalidate_offline_cbt_stores_on_disks(&corrupt_disks, &empty_sys, None, None, &cancel).is_err(),
            "corrupt 0xEE GPT disk with invalid primary & backup headers must fail closed"
        );
    }

    #[test]
    fn walk_from_root_enforces_full_ancestor_trust_chain_and_normalization() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        assert!(normalize_input_segs(Path::new("."), true).is_err());
        assert!(normalize_input_segs(Path::new("a/"), true).is_err());
        assert!(normalize_input_segs(Path::new("a/."), true).is_err());
        assert!(normalize_input_segs(Path::new("../x.img"), true).is_err());
        assert!(normalize_input_segs(Path::new(OsStr::from_bytes(b"/tmp/bad\0name")), true).is_err());
        let rel_segs = normalize_input_segs(Path::new("./sub/out.img"), true).unwrap();
        assert_eq!(rel_segs.last().map(OsString::as_os_str), Some(OsStr::new("out.img")));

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
        let resolve_under_sim = |p: &str, follow_leaf: bool| -> anyhow::Result<ResolvedPath> {
            let root_fd = rustix::fs::open(
                &sim_root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)?;
            let path = Path::new(p);
            let segs = normalize_input_segs(path, false)?;
            let opts =
                WalkOpts { allow_relative: false, create_parents: false, follow_trusted_leaf_symlink: follow_leaf };
            Ok(walk_from_root(root_fd, segs, path, opts, false, my_uid)?.unwrap())
        };

        assert_eq!(
            resolve_under_sim("/trusted_anc/tight_parent/link/disk.img", false).unwrap().resolved,
            PathBuf::from("/target/disk.img")
        );
        let leaf_res = resolve_under_sim("/trusted_anc/tight_parent/leaf_link", true).unwrap();
        assert_eq!(leaf_res.resolved, PathBuf::from("/target/disk.img"));
        assert!(leaf_res.followed_leaf_symlink);

        // A group- or world-writable ancestor blocks symlink expansion even when the immediate parent is 0755.
        let err = resolve_under_sim("/world_anc/tight_parent/link/disk.img", false).err().unwrap();
        assert!(format!("{err:#}").contains("refusing untrusted directory /world_anc"), "{err:#}");
        let err = resolve_under_sim("/group_anc/tight_parent/link/disk.img", false).err().unwrap();
        assert!(format!("{err:#}").contains("refusing untrusted directory /group_anc"), "{err:#}");

        // Plain non-symlink paths inside writable user directories remain allowed.
        assert_eq!(
            resolve_under_sim("/world_anc/tight_parent/plain.img", false).unwrap().resolved,
            PathBuf::from("/world_anc/tight_parent/plain.img")
        );
    }

    #[test]
    fn open_regular_target_file_rejects_untrusted_intermediate_and_leaf_symlinks_and_fifos() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let secret = outside.join("secret.img");
        std::fs::write(&secret, b"precious").unwrap();

        let linkdir = dir.path().join("linkdir");
        symlink(&outside, &linkdir).unwrap();

        // Untrusted intermediate directory symlink must fail without touching or creating anything in `outside`.
        for create in [false, true] {
            let err = open_regular_target_file(&linkdir.join("secret.img"), create).unwrap_err();
            assert!(err.to_string().contains("refusing symlink"), "create={create}: {err}");
            assert_eq!(std::fs::read(&secret).unwrap(), b"precious");
        }
        let err = open_regular_target_file(&linkdir.join("newsub/created.img"), true).unwrap_err();
        assert!(err.to_string().contains("refusing symlink"), "{err}");
        assert!(!outside.join("newsub").exists());

        // Leaf symlinks and FIFOs must fail without blocking.
        let leaf_link = dir.path().join("leaf.img");
        symlink(&secret, &leaf_link).unwrap();
        assert!(open_regular_target_file(&leaf_link, false).is_err());
        assert!(open_regular_target_file(&leaf_link, true).is_err());
        assert_eq!(std::fs::read(&secret).unwrap(), b"precious");

        let fifo = dir.path().join("pipe.fifo");
        rustix::fs::mknodat(rustix::fs::CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        assert!(open_regular_target_file(&fifo, false).is_err());
        assert!(open_regular_target_file(&fifo, true).is_err());

        // Safe nested creation under /tmp works as non-root with 0600 mode and clears O_NONBLOCK.
        let nested = dir.path().join("nested/sub/out.img");
        let f = open_regular_target_file(&nested, true).unwrap();
        assert!(!rustix::fs::fcntl_getfl(&f).unwrap().contains(OFlags::NONBLOCK));
        drop(f);
        assert_eq!(std::fs::symlink_metadata(&nested).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn probe_is_block_device_and_open_raw_fail_closed_on_untrusted_symlinks_and_fifos() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let reg = dir.path().join("file.img");
        std::fs::write(&reg, b"data").unwrap();

        // Untrusted leaf symlink to /dev/null or a regular file must fail closed in both probe and open_raw.
        let link_dev_null = dir.path().join("evil-dev-null");
        symlink("/dev/null", &link_dev_null).unwrap();
        let err = probe_is_block_device(&link_dev_null).unwrap_err();
        assert!(format!("{err:#}").contains("refusing symlink"), "{err:#}");
        let err = LinuxRawDiskBackend::open_raw(&link_dev_null, Arc::clone(&cancel)).err().unwrap();
        assert!(format!("{err:#}").contains("refusing symlink"), "{err:#}");

        let link_reg = dir.path().join("evil-reg");
        symlink(&reg, &link_reg).unwrap();
        let err = probe_is_block_device(&link_reg).unwrap_err();
        assert!(format!("{err:#}").contains("refusing symlink"), "{err:#}");
        let err = LinuxRawDiskBackend::open_raw(&link_reg, Arc::clone(&cancel)).err().unwrap();
        assert!(format!("{err:#}").contains("refusing symlink"), "{err:#}");

        // Untrusted intermediate directory symlink pointing to /dev must fail closed.
        let link_dev_dir = dir.path().join("evil-dev");
        symlink("/dev", &link_dev_dir).unwrap();
        let err = probe_is_block_device(&link_dev_dir.join("null")).unwrap_err();
        assert!(format!("{err:#}").contains("refusing symlink"), "{err:#}");
        let err = LinuxRawDiskBackend::open_raw(&link_dev_dir.join("null"), Arc::clone(&cancel)).err().unwrap();
        assert!(format!("{err:#}").contains("refusing symlink"), "{err:#}");

        // FIFOs and regular files are rejected by open_raw without blocking.
        let fifo = dir.path().join("pipe.fifo");
        rustix::fs::mknodat(rustix::fs::CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        assert!(LinuxRawDiskBackend::open_raw(&fifo, Arc::clone(&cancel)).is_err());
        assert!(LinuxRawDiskBackend::open_raw(&reg, Arc::clone(&cancel)).is_err());

        // Non-existent paths and regular files outside /dev return Ok(false); non-existent /dev targets fail closed.
        assert!(!probe_is_block_device(&reg).unwrap());
        assert!(!probe_is_block_device(&dir.path().join("new.img")).unwrap());
        assert!(!probe_is_block_device(&dir.path().join("missing-parent/new.img")).unwrap());
        assert!(probe_is_block_device(Path::new("/dev/strata-definitely-nonexistent-bdev")).is_err());

        // Trusted root-owned block-device symlinks under /dev/disk/by-* resolve cleanly to Ok(true) when present.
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
        if let Some(trusted_link) = trusted_dev_link
            && rustix::fs::stat("/").is_ok_and(|st| st.st_uid == 0 && (st.st_mode & 0o022) == 0)
        {
            assert!(probe_is_block_device(&trusted_link).unwrap());
        }
    }

    #[test]
    fn collect_block_descendants_walks_partitions_recursive_holders_and_excludes_self() {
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
        for d in [&disk, &p1, &p2, &dm0, &dm1] {
            std::fs::create_dir_all(d.join("holders")).unwrap();
        }
        std::fs::write(disk.join("dev"), "259:0\n").unwrap();
        std::fs::write(p1.join("partition"), "1\n").unwrap();
        std::fs::write(p1.join("dev"), "259:1\n").unwrap();
        std::fs::write(p2.join("partition"), "2\n").unwrap();
        std::fs::write(p2.join("dev"), "259:2\n").unwrap();
        std::fs::write(dm0.join("dev"), "253:0\n").unwrap();
        std::fs::write(dm1.join("dev"), "253:1\n").unwrap();

        symlink(&dm0, p2.join("holders/dm-0")).unwrap();
        symlink(&dm1, dm0.join("holders/dm-1")).unwrap();
        // Cycle back-link verifies visited-set termination and strict self-exclusion.
        symlink(&dm0, dm1.join("holders/dm-0")).unwrap();

        symlink(&disk, dev_block.join("259:0")).unwrap();
        symlink(&p1, dev_block.join("259:1")).unwrap();
        symlink(&p2, dev_block.join("259:2")).unwrap();
        symlink(&dm0, dev_block.join("253:0")).unwrap();
        symlink(&dm1, dev_block.join("253:1")).unwrap();

        let (devs, names) = collect_block_descendants_at(sys, 259, 0);
        assert_eq!(devs, BTreeSet::from([(259, 1), (259, 2), (253, 0), (253, 1)]));
        assert_eq!(names, BTreeSet::from(["nvme0n1p1".into(), "nvme0n1p2".into(), "dm-0".into(), "dm-1".into()]));

        let (devs, names) = collect_block_descendants_at(sys, 259, 2);
        assert_eq!(devs, BTreeSet::from([(253, 0), (253, 1)]));
        assert_eq!(names, BTreeSet::from(["dm-0".into(), "dm-1".into()]));

        let (devs, names) = collect_block_descendants_at(sys, 253, 0);
        assert_eq!(devs, BTreeSet::from([(253, 1)]));
        assert_eq!(names, BTreeSet::from(["dm-1".into()]));

        assert_eq!(collect_block_descendants_at(sys, 0, 42), (BTreeSet::new(), BTreeSet::new()));
        assert_eq!(collect_block_descendants_at(sys, 99, 99), (BTreeSet::new(), BTreeSet::new()));

        // `is_sys_block_mounted` via `/sys/dev/block/<maj>:<min>` resolves canonical name `nvme0n1`.
        let mut mounted = MountedSet::default();
        mounted.sources.insert("/dev/nvme0n1".into());
        assert!(is_sys_block_mounted(&dev_block.join("259:0"), &mounted));
    }
}
