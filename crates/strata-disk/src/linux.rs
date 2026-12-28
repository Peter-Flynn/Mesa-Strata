// SPDX-License-Identifier: CC0-1.0

//! Linux `/sys/block` disk enumeration and raw block-device restore backend (`O_RDWR | O_EXCL`,
//! `BLKZEROOUT` with zero-write fallback, `fsync`, and `BLKRRPART` partition reload).

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, bail, ensure};
use rustix::fs::{FileType, Mode, OFlags};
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
    pub major: u32,
    pub minor: u32,
    pub root: String,
    pub mount_point: PathBuf,
    pub fs_type: String,
    pub mount_source: String,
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

pub fn read_mountinfo() -> io::Result<Vec<MountEntry>> {
    let text = std::fs::read_to_string("/proc/self/mountinfo")?;
    Ok(parse_mountinfo(&text))
}

#[derive(Default)]
struct MountedSet {
    devs: BTreeSet<(u32, u32)>,
    sources: BTreeSet<String>,
}

fn mounted_set_from_entries(entries: &[MountEntry], stat_sources: bool) -> MountedSet {
    let mut out = MountedSet::default();
    for entry in entries {
        out.devs.insert((entry.major, entry.minor));
        if entry.mount_source.starts_with("/dev/") {
            out.sources.insert(entry.mount_source.clone());
            if stat_sources {
                if let Ok(canon) = std::fs::canonicalize(&entry.mount_source) {
                    out.sources.insert(canon.to_string_lossy().into_owned());
                }
                if let Ok(st) = rustix::fs::stat(&entry.mount_source)
                    && FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice
                {
                    out.devs.insert((rustix::fs::major(st.st_rdev), rustix::fs::minor(st.st_rdev)));
                }
            }
        }
    }
    out
}

fn collect_disk_devs_and_names(
    dir: &Path,
    devs: &mut BTreeSet<(u32, u32)>,
    names: &mut BTreeSet<String>,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
) {
    if depth > 8 {
        return;
    }
    let key = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(key) {
        return;
    }
    if let Some(name) = dir.file_name().and_then(|n| n.to_str()) {
        names.insert(name.to_string());
    }
    if let Some(raw) = read_trimmed(&dir.join("dev"))
        && let Some(pair) = parse_maj_min(&raw)
    {
        devs.insert(pair);
    }

    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.join("partition").exists() {
                collect_disk_devs_and_names(&p, devs, names, visited, depth + 1);
            }
        }
    }
    let holders = dir.join("holders");
    if let Ok(entries) = std::fs::read_dir(holders) {
        for entry in entries.flatten() {
            collect_disk_devs_and_names(&entry.path(), devs, names, visited, depth + 1);
        }
    }
}

fn is_sys_block_mounted(disk_dir: &Path, mounted: &MountedSet) -> bool {
    let mut devs = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut visited = HashSet::new();
    collect_disk_devs_and_names(disk_dir, &mut devs, &mut names, &mut visited, 0);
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

fn invalidate_offline_cbt_stores(
    skip_disk_dev: Option<&Path>,
    open_target: Option<(&Path, &File)>,
    cancel: &AtomicBool,
) -> anyhow::Result<usize> {
    let disks = enumerate_physical_disks()?;
    invalidate_offline_cbt_stores_on_disks(&disks, Path::new("/sys/block"), skip_disk_dev, open_target, cancel)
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
        let canon = std::fs::canonicalize(device_path)
            .with_context(|| format!("resolving block device {}", device_path.display()))?;
        let st =
            rustix::fs::stat(&canon).map_err(io::Error::from).with_context(|| format!("stat({})", canon.display()))?;
        ensure!(
            FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice,
            "{} is not a block device",
            canon.display()
        );

        let entries = read_mountinfo().context("reading /proc/self/mountinfo")?;
        let mounted = mounted_set_from_entries(&entries, true);
        let maj = rustix::fs::major(st.st_rdev);
        let min = rustix::fs::minor(st.st_rdev);
        let sys_dev = PathBuf::from(format!("/sys/dev/block/{maj}:{min}"));
        if sys_dev.exists() && is_sys_block_mounted(&sys_dev, &mounted) {
            bail!("refusing {}: disk or one of its partitions/holders is currently mounted", canon.display());
        }
        if let Some(name) = canon.file_name().and_then(|n| n.to_str()) {
            let sys_blk = Path::new("/sys/block").join(name);
            if sys_blk.exists() && is_sys_block_mounted(&sys_blk, &mounted) {
                bail!("refusing {}: disk or one of its partitions is currently mounted", canon.display());
            }
        }

        let fd = rustix::fs::open(&canon, OFlags::RDWR | OFlags::EXCL | OFlags::CLOEXEC, Mode::empty())
            .map_err(io::Error::from)
            .with_context(|| format!("opening {} exclusively (O_RDWR | O_EXCL)", canon.display()))?;
        let disk_size_bytes =
            ioctl_blkgetsize64(fd.as_fd()).with_context(|| format!("BLKGETSIZE64({})", canon.display()))?;
        let logical_sector_size =
            ioctl_blksszget(fd.as_fd()).with_context(|| format!("BLKSSZGET({})", canon.display()))?;
        ensure!(
            valid_logical_sector_size(logical_sector_size),
            "{}: unsupported logical sector size {logical_sector_size}",
            canon.display()
        );

        Ok(Self {
            device_path: canon,
            file: File::from(fd),
            disk_size_bytes,
            logical_sector_size,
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

        assert_eq!(entries[0].major, 0);
        assert_eq!(entries[0].minor, 44);
        assert_eq!(entries[0].root, "/sub dir");
        assert_eq!(entries[0].mount_point, PathBuf::from("/tank/my vms\ttab\nnl\\bs"));
        assert_eq!(entries[0].fs_type, "zfs");
        assert_eq!(entries[0].mount_source, "rpool/my vms");

        assert_eq!(entries[1].mount_point, PathBuf::from("/mnt/a - b"));
        assert_eq!(entries[1].fs_type, "ext4");
        assert_eq!(entries[1].mount_source, "/dev/nvme0n1p1");

        // Literal `-` in field 4 must not confuse the optional-field separator at index >= 6.
        assert_eq!(entries[2].mount_point, PathBuf::from("-"));
        assert_eq!(entries[2].fs_type, "xfs");
        assert_eq!(entries[2].mount_source, "/dev/sdb1");

        // Octal escapes above 0377 stay literal rather than overflowing u8.
        assert_eq!(unescape_mountinfo(r"/a\040b\400c\777d"), r"/a b\400c\777d");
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
}
