// SPDX-License-Identifier: CC0-1.0

//! Linux `/sys/block` disk enumeration and raw block-device restore backend (`O_RDWR | O_EXCL`,
//! `BLKDISCARD` with `BLKZEROOUT`/zero-write fallback, `fsync`, and `BLKRRPART` partition reload).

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

use crate::gpt::{build_gpt_tables, build_mbr_sector, parse_gpt_from_sectors, parse_mbr_sector};
use crate::layout::{
    DiskLayout, MAX_PHYSICAL_SECTOR_SIZE, PartitionRecord, PartitionStyle, gpt_backup_reserved_sectors,
    gpt_first_usable_lba, valid_logical_sector_size,
};
use crate::plan::RawDiskBackend;

// Verified against Linux `<linux/fs.h>`:
// `BLKRRPART = _IO(0x12, 95)` (`0x125f`), `BLKFLSBUF = _IO(0x12, 97)` (`0x1261`),
// `BLKSSZGET = _IO(0x12, 104)` (`0x1268`), `BLKGETSIZE64 = _IOR(0x12, 114, size_t)`,
// `BLKDISCARD = _IO(0x12, 119)` (`0x1277`), `BLKZEROOUT = _IO(0x12, 127)` (`0x127f`).
const BLKRRPART_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 95);
const BLKFLSBUF_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 97);
const BLKSSZGET_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 104);
const BLKGETSIZE64_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::read::<u64>(0x12, 114);
const BLKDISCARD_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 119);
const BLKZEROOUT_OPCODE: rustix::ioctl::Opcode = rustix::ioctl::opcode::none(0x12, 127);

static ZERO_CHUNK: [u8; 65_536] = [0u8; 65_536];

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

#[derive(Default)]
struct MountedSet {
    devs: BTreeSet<(u32, u32)>,
    sources: BTreeSet<String>,
}

fn parse_mountinfo(mountinfo: &str, stat_sources: bool) -> MountedSet {
    let mut out = MountedSet::default();
    for line in mountinfo.lines() {
        let mut fields = line.split_whitespace();
        let _mount_id = fields.next();
        let _parent_id = fields.next();
        if let Some(maj_min) = fields.next()
            && let Some(pair) = parse_maj_min(maj_min)
        {
            out.devs.insert(pair);
        }
        if let Some((_, after)) = line.split_once(" - ") {
            let mut post = after.split_whitespace();
            let _fstype = post.next();
            if let Some(source) = post.next()
                && source.starts_with("/dev/")
            {
                out.sources.insert(source.to_string());
                if stat_sources {
                    if let Ok(canon) = std::fs::canonicalize(source) {
                        out.sources.insert(canon.to_string_lossy().into_owned());
                    }
                    if let Ok(st) = rustix::fs::stat(source)
                        && FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice
                    {
                        out.devs.insert((rustix::fs::major(st.st_rdev), rustix::fs::minor(st.st_rdev)));
                    }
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

fn enumerate_physical_disks_at(sys_block: &Path, mountinfo: &str, stat_sources: bool) -> anyhow::Result<Vec<DiskInfo>> {
    let mounted = parse_mountinfo(mountinfo, stat_sources);
    let mut disks = Vec::new();
    let entries = std::fs::read_dir(sys_block).with_context(|| format!("reading {}", sys_block.display()))?;

    for entry in entries {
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

pub fn enumerate_physical_disks() -> anyhow::Result<Vec<DiskInfo>> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").context("reading /proc/self/mountinfo")?;
    enumerate_physical_disks_at(Path::new("/sys/block"), &mountinfo, true)
}

fn ioctl_blkgetsize64(fd: BorrowedFd<'_>) -> io::Result<u64> {
    // SAFETY: Linux `BLKGETSIZE64` writes one `u64` byte size into the out pointer.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Getter::<BLKGETSIZE64_OPCODE, u64>::new()) }
        .map_err(io::Error::from)
}

fn ioctl_blksszget(fd: BorrowedFd<'_>) -> io::Result<u32> {
    // SAFETY: Linux `BLKSSZGET` (`_IO(0x12, 104)`) writes one `c_int` sector size into the out pointer.
    let raw = unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Getter::<BLKSSZGET_OPCODE, i32>::new()) }
        .map_err(io::Error::from)?;
    u32::try_from(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("negative sector size {raw}")))
}

fn ioctl_blkdiscard(fd: BorrowedFd<'_>, offset: u64, len: u64) -> rustix::io::Result<()> {
    let range: [u64; 2] = [offset, len];
    // SAFETY: Linux `BLKDISCARD` (`0x1277`) reads a `[u64; 2]` (`[offset, len]`) pair from userspace.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Setter::<BLKDISCARD_OPCODE, [u64; 2]>::new(range)) }
}

fn ioctl_blkzeroout(fd: BorrowedFd<'_>, offset: u64, len: u64) -> rustix::io::Result<()> {
    let range: [u64; 2] = [offset, len];
    // SAFETY: Linux `BLKZEROOUT` (`0x127f`) reads a `[u64; 2]` (`[offset, len]`) pair from userspace.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::Setter::<BLKZEROOUT_OPCODE, [u64; 2]>::new(range)) }
}

fn ioctl_blkrrpart(fd: BorrowedFd<'_>) -> rustix::io::Result<()> {
    // SAFETY: Linux `BLKRRPART` (`0x125f`) takes no argument and asks the kernel to rescan partitions.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::NoArg::<BLKRRPART_OPCODE>::new()) }
}

fn ioctl_blkflsbuf(fd: BorrowedFd<'_>) -> rustix::io::Result<()> {
    // SAFETY: Linux `BLKFLSBUF` (`0x1261`) takes no argument and flushes the block device buffer cache.
    unsafe { rustix::ioctl::ioctl(fd, rustix::ioctl::NoArg::<BLKFLSBUF_OPCODE>::new()) }
}

fn pread_exact(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        match rustix::io::pread(file, &mut *buf, offset) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF reading block device")),
            Ok(n) => {
                offset += n as u64;
                buf = &mut buf[n..];
            }
            Err(Errno::INTR) => continue,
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
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub struct LinuxRawDiskBackend {
    device_path: PathBuf,
    file: File,
    disk_size_bytes: u64,
    logical_sector_size: u32,
    discard_supported: bool,
    zeroout_supported: bool,
    cancel: Arc<AtomicBool>,
}

impl LinuxRawDiskBackend {
    pub fn open(device_path: &Path, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let canon = std::fs::canonicalize(device_path)
            .with_context(|| format!("resolving block device {}", device_path.display()))?;
        let st =
            rustix::fs::stat(&canon).map_err(io::Error::from).with_context(|| format!("stat({})", canon.display()))?;
        ensure!(
            FileType::from_raw_mode(st.st_mode) == FileType::BlockDevice,
            "{} is not a block device",
            canon.display()
        );

        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").context("reading /proc/self/mountinfo")?;
        let mounted = parse_mountinfo(&mountinfo, true);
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
            discard_supported: true,
            zeroout_supported: true,
            cancel,
        })
    }

    fn check_cancel(&self) -> anyhow::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            bail!("disk restore cancelled");
        }
        Ok(())
    }

    fn write_zeros(&self, mut offset: u64, mut len: u64) -> strata_blockio::Result<()> {
        while len > 0 {
            if self.cancel.load(Ordering::Acquire) {
                return Err(strata_blockio::Error::Cancelled);
            }
            let n = usize::try_from(len.min(ZERO_CHUNK.len() as u64)).unwrap_or(ZERO_CHUNK.len());
            pwrite_all(&self.file, offset, &ZERO_CHUNK[..n])?;
            offset += n as u64;
            len -= n as u64;
        }
        Ok(())
    }

    fn discard_or_zero(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let sector = u64::from(self.logical_sector_size);
        if self.discard_supported && offset.is_multiple_of(sector) && len.is_multiple_of(sector) {
            match ioctl_blkdiscard(self.file.as_fd(), offset, len) {
                Ok(()) => return Ok(()),
                Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL | Errno::NOTTY) => {
                    self.discard_supported = false;
                }
                Err(e) => return Err(io::Error::from(e).into()),
            }
        }
        if self.zeroout_supported && offset.is_multiple_of(512) && len.is_multiple_of(512) {
            match ioctl_blkzeroout(self.file.as_fd(), offset, len) {
                Ok(()) => return Ok(()),
                Err(Errno::OPNOTSUPP | Errno::NOSYS | Errno::INVAL | Errno::NOTTY) => {
                    self.zeroout_supported = false;
                }
                Err(e) => return Err(io::Error::from(e).into()),
            }
        }
        self.write_zeros(offset, len)
    }
}

pub struct LinuxPartitionSliceTarget<'a> {
    backend: &'a mut LinuxRawDiskBackend,
    part_offset: u64,
    part_len: u64,
}

impl LinuxPartitionSliceTarget<'_> {
    fn check_cancel(&self) -> strata_blockio::Result<()> {
        if self.backend.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled);
        }
        Ok(())
    }
}

impl RestoreTarget for LinuxPartitionSliceTarget<'_> {
    fn prepare(&mut self, size_bytes: u64, _delta: bool) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if size_bytes != self.part_len {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "partition stream size {size_bytes} != layout partition length {}",
                self.part_len
            )));
        }
        Ok(())
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        if offset >= self.part_len {
            buf.fill(0);
            return Ok(());
        }
        let avail = usize::try_from(self.part_len - offset).unwrap_or(buf.len()).min(buf.len());
        let disk_off = self
            .part_offset
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition read offset overflow".into()))?;
        pread_exact(&self.backend.file, disk_off, &mut buf[..avail])?;
        buf[avail..].fill(0);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition write overflow".into()))?;
        if end > self.part_len {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "partition write {offset}..{end} exceeds partition length {}",
                self.part_len
            )));
        }
        let disk_off = self
            .part_offset
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition write disk offset overflow".into()))?;
        pwrite_all(&self.backend.file, disk_off, data)?;
        Ok(())
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.check_cancel()?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition zero overflow".into()))?;
        if end > self.part_len {
            return Err(strata_blockio::Error::InvalidGeometry(format!(
                "partition zero {offset}..{end} exceeds partition length {}",
                self.part_len
            )));
        }
        let disk_off = self
            .part_offset
            .checked_add(offset)
            .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition zero disk offset overflow".into()))?;
        self.backend.discard_or_zero(disk_off, len)
    }

    fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
        self.check_cancel()
    }
}

impl RawDiskBackend for LinuxRawDiskBackend {
    type PartitionTarget<'a> = LinuxPartitionSliceTarget<'a>;

    fn disk_size_bytes(&self) -> u64 {
        self.disk_size_bytes
    }

    fn logical_sector_size(&self) -> u32 {
        self.logical_sector_size
    }

    fn existing_layout(&mut self) -> anyhow::Result<DiskLayout> {
        let sector = u64::from(self.logical_sector_size);
        let pri_bytes = (gpt_first_usable_lba(self.logical_sector_size) * sector) as usize;
        let bkp_bytes = (gpt_backup_reserved_sectors(self.logical_sector_size) * sector) as usize;
        let mut pri = vec![0u8; pri_bytes.min(self.disk_size_bytes as usize)];
        pread_exact(&self.file, 0, &mut pri).context("reading primary partition table sectors")?;

        let has_protective =
            pri.len() >= 512 && pri[510] == 0x55 && pri[511] == 0xaa && (0..4).any(|s| pri[446 + s * 16 + 4] == 0xee);
        if has_protective && self.disk_size_bytes >= bkp_bytes as u64 {
            let mut bkp = vec![0u8; bkp_bytes];
            let bkp_off = self.disk_size_bytes - bkp_bytes as u64;
            pread_exact(&self.file, bkp_off, &mut bkp).context("reading backup GPT sectors")?;
            parse_gpt_from_sectors(self.logical_sector_size, self.disk_size_bytes, &pri, &bkp)
        } else {
            parse_mbr_sector(self.logical_sector_size, self.disk_size_bytes, &pri)
        }
    }

    fn wipe_partition_tables(&mut self) -> anyhow::Result<()> {
        self.check_cancel()?;
        let sector = u64::from(self.logical_sector_size);
        let pri_bytes = (gpt_first_usable_lba(self.logical_sector_size) * sector).min(self.disk_size_bytes);
        self.write_zeros(0, pri_bytes).context("zeroing primary GPT/MBR region")?;

        let bkp_bytes = (gpt_backup_reserved_sectors(self.logical_sector_size) * sector).min(self.disk_size_bytes);
        let bkp_off = self.disk_size_bytes - bkp_bytes;
        self.write_zeros(bkp_off, bkp_bytes).context("zeroing backup GPT region")?;

        self.flush()?;
        if let Err(e) = ioctl_blkrrpart(self.file.as_fd()) {
            log::debug!("BLKRRPART({}) after wipe returned {e}", self.device_path.display());
        }
        Ok(())
    }

    fn partition_target(&mut self, part: &PartitionRecord) -> anyhow::Result<Self::PartitionTarget<'_>> {
        let end = part.end_offset()?;
        ensure!(
            end <= self.disk_size_bytes,
            "partition {:?} ({}..{end}) exceeds target disk {} ({} bytes)",
            part.part_name,
            part.start_offset,
            self.device_path.display(),
            self.disk_size_bytes
        );
        Ok(LinuxPartitionSliceTarget { backend: self, part_offset: part.start_offset, part_len: part.length_bytes })
    }

    fn write_partition_tables(&mut self, layout: &DiskLayout) -> anyhow::Result<()> {
        self.check_cancel()?;
        match layout.style {
            PartitionStyle::Gpt => {
                let tables = build_gpt_tables(layout, self.disk_size_bytes)?;
                pwrite_all(&self.file, 0, &tables.primary_region()).context("writing primary GPT region")?;
                pwrite_all(&self.file, tables.backup_entries_offset, &tables.backup_region())
                    .context("writing backup GPT region")?;
            }
            PartitionStyle::Mbr => {
                let mbr = build_mbr_sector(layout)?;
                pwrite_all(&self.file, 0, &mbr).context("writing MBR sector")?;
            }
        }
        self.flush()?;
        match ioctl_blkrrpart(self.file.as_fd()) {
            Ok(()) => {}
            Err(Errno::INVAL | Errno::NOTTY) => {
                log::warn!("BLKRRPART({}) unsupported on target device", self.device_path.display());
            }
            Err(e) => {
                return Err(io::Error::from(e)).with_context(|| format!("BLKRRPART({})", self.device_path.display()));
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
        Ok(Self { inner: LinuxRawDiskBackend::open(device_path, cancel)? })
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
        pread_exact(&self.inner.file, offset, &mut buf[..avail])?;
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
        pwrite_all(&self.inner.file, offset, data)?;
        Ok(())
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
}
