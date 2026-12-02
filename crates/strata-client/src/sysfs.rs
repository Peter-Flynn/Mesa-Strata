//! `/sys/dev/block` bus-type inspection rejecting USB, SD/SDIO, and MemoryStick physical disks.
//!
//! Resolves `/sys/dev/block/<major>:<minor>`, walks partitions to their parent whole disk, and
//! recursively traverses `slaves/*` (LVM, dm-crypt, mdraid, multipath) with cycle protection
//! down to physical leaf disks. `removable == 1` alone is never a refusal criterion because
//! internal hot-plug SATA ports also report removable.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, bail};

pub fn check_not_removable_bus(dev: u64) -> anyhow::Result<()> {
    check_not_removable_bus_at(Path::new("/sys"), rustix::fs::major(dev), rustix::fs::minor(dev))
}

pub fn check_not_removable_bus_for_file(dev: u64) -> anyhow::Result<()> {
    check_not_removable_bus_at_opt(Path::new("/sys"), rustix::fs::major(dev), rustix::fs::minor(dev), false)
}

pub fn check_not_removable_bus_at(sysfs_root: &Path, major: u32, minor: u32) -> anyhow::Result<()> {
    check_not_removable_bus_at_opt(sysfs_root, major, minor, true)
}

pub fn check_not_removable_bus_at_opt(
    sysfs_root: &Path,
    major: u32,
    minor: u32,
    require_block: bool,
) -> anyhow::Result<()> {
    let entry = sysfs_root.join("dev").join("block").join(format!("{major}:{minor}"));
    let canon = match std::fs::canonicalize(&entry) {
        Ok(p) => p,
        Err(e) if e.kind() == ErrorKind::NotFound && !require_block => return Ok(()),
        Err(e) => bail!("cannot resolve block device {major}:{minor} in {}: {e}", entry.display()),
    };
    let mut visited = HashSet::new();
    visit_block_dir(&canon, &mut visited)
}

fn visit_block_dir(dir: &Path, visited: &mut HashSet<PathBuf>) -> anyhow::Result<()> {
    let canon = std::fs::canonicalize(dir).with_context(|| format!("canonicalizing {}", dir.display()))?;
    if !visited.insert(canon.clone()) {
        return Ok(());
    }

    if canon.join("partition").exists() {
        let parent = canon.parent().with_context(|| format!("partition {} has no parent disk", canon.display()))?;
        return visit_block_dir(parent, visited);
    }

    let slaves_dir = canon.join("slaves");
    if slaves_dir.is_dir() {
        let mut slaves: Vec<PathBuf> = std::fs::read_dir(&slaves_dir)
            .with_context(|| format!("reading {}", slaves_dir.display()))?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("listing {}", slaves_dir.display()))?
            .into_iter()
            .map(|e| e.path())
            .collect();
        slaves.sort();
        if !slaves.is_empty() {
            for slave in slaves {
                visit_block_dir(&slave, visited)?;
            }
            return Ok(());
        }
    }

    check_leaf_disk(&canon)
}

fn has_usb_segment(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(seg) => is_usb_segment(seg),
        _ => false,
    })
}

fn is_usb_segment(seg: &OsStr) -> bool {
    let Some(s) = seg.to_str() else {
        return false;
    };
    s.strip_prefix("usb").is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn subsystem_name(device_dir: &Path) -> Option<String> {
    let link = device_dir.join("subsystem");
    let target = std::fs::canonicalize(&link).or_else(|_| std::fs::read_link(&link)).ok()?;
    target.file_name()?.to_str().map(str::to_string)
}

fn check_leaf_disk(disk_dir: &Path) -> anyhow::Result<()> {
    let disk_name = disk_dir.file_name().and_then(OsStr::to_str).unwrap_or("unknown");
    let dev_dir = disk_dir.join("device");
    let dev_canon = std::fs::canonicalize(&dev_dir).ok();
    let subsys = subsystem_name(&dev_dir);

    if has_usb_segment(disk_dir)
        || dev_canon.as_deref().is_some_and(has_usb_segment)
        || subsys.as_deref() == Some("usb")
    {
        bail!("refusing device {disk_name}: backed by removable USB bus");
    }

    if subsys.as_deref() == Some("mmc") {
        let card_type = std::fs::read_to_string(dev_dir.join("type")).map(|s| s.trim().to_string()).unwrap_or_default();
        if card_type != "MMC" {
            let kind = if card_type.is_empty() { "unknown" } else { card_type.as_str() };
            bail!("refusing device {disk_name}: backed by removable MMC/SD card (type={kind:?})");
        }
    }

    if subsys.as_deref() == Some("memstick") {
        bail!("refusing device {disk_name}: backed by removable MemoryStick bus");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn mk_bus(root: &Path, name: &str) -> PathBuf {
        let p = root.join("bus").join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn mk_dev_link(root: &Path, maj: u32, min: u32, target: &Path) {
        let dir = root.join("dev/block");
        std::fs::create_dir_all(&dir).unwrap();
        symlink(target, dir.join(format!("{maj}:{min}"))).unwrap();
    }

    #[test]
    fn permits_nvme_sata_removable_flag_and_emmc_and_refuses_usb_sd_memstick_and_lvm_over_usb() {
        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path();
        let bus_nvme = mk_bus(sys, "nvme");
        let bus_scsi = mk_bus(sys, "scsi");
        let bus_mmc = mk_bus(sys, "mmc");
        let bus_memstick = mk_bus(sys, "memstick");

        // NVMe partition (259:1 -> nvme0n1p1 -> parent nvme0n1).
        let nvme_disk = sys.join("devices/pci0000:00/0000:00:01.0/nvme/nvme0/nvme0n1");
        let nvme_part = nvme_disk.join("nvme0n1p1");
        std::fs::create_dir_all(nvme_disk.join("device")).unwrap();
        std::fs::create_dir_all(&nvme_part).unwrap();
        std::fs::write(nvme_part.join("partition"), "1\n").unwrap();
        symlink(&bus_nvme, nvme_disk.join("device/subsystem")).unwrap();
        mk_dev_link(sys, 259, 1, &nvme_part);
        check_not_removable_bus_at(sys, 259, 1).unwrap();

        // Internal hot-plug SATA disk with removable == 1 must be permitted.
        let sata_disk = sys.join("devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda");
        std::fs::create_dir_all(sata_disk.join("device")).unwrap();
        std::fs::write(sata_disk.join("removable"), "1\n").unwrap();
        symlink(&bus_scsi, sata_disk.join("device/subsystem")).unwrap();
        mk_dev_link(sys, 8, 0, &sata_disk);
        check_not_removable_bus_at(sys, 8, 0).unwrap();

        // Soldered eMMC (subsystem=mmc, type=MMC) must be permitted.
        let emmc_disk = sys.join("devices/pci0000:00/mmc_host/mmc0/mmc0:0001/block/mmcblk0");
        std::fs::create_dir_all(emmc_disk.join("device")).unwrap();
        symlink(&bus_mmc, emmc_disk.join("device/subsystem")).unwrap();
        std::fs::write(emmc_disk.join("device/type"), "MMC\n").unwrap();
        mk_dev_link(sys, 179, 0, &emmc_disk);
        check_not_removable_bus_at(sys, 179, 0).unwrap();

        // SD card (subsystem=mmc, type=SD) must be refused.
        let sd_disk = sys.join("devices/pci0000:00/mmc_host/mmc1/mmc1:aaaa/block/mmcblk1");
        std::fs::create_dir_all(sd_disk.join("device")).unwrap();
        symlink(&bus_mmc, sd_disk.join("device/subsystem")).unwrap();
        std::fs::write(sd_disk.join("device/type"), "SD\n").unwrap();
        mk_dev_link(sys, 179, 8, &sd_disk);
        assert!(check_not_removable_bus_at(sys, 179, 8).is_err());

        // MemoryStick must be refused.
        let ms_disk = sys.join("devices/pci0000:00/memstick0/block/msblk0");
        std::fs::create_dir_all(ms_disk.join("device")).unwrap();
        symlink(&bus_memstick, ms_disk.join("device/subsystem")).unwrap();
        mk_dev_link(sys, 240, 0, &ms_disk);
        assert!(check_not_removable_bus_at(sys, 240, 0).is_err());

        // USB mass storage disk (scsi subsystem under usb2 ancestor) must be refused.
        let usb_disk = sys.join("devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host2/target2:0:0/2:0:0:0/block/sdb");
        let usb_part = usb_disk.join("sdb1");
        std::fs::create_dir_all(usb_disk.join("device")).unwrap();
        std::fs::create_dir_all(&usb_part).unwrap();
        std::fs::write(usb_part.join("partition"), "1\n").unwrap();
        symlink(&bus_scsi, usb_disk.join("device/subsystem")).unwrap();
        mk_dev_link(sys, 8, 17, &usb_part);
        assert!(check_not_removable_bus_at(sys, 8, 17).is_err());

        // LVM LV (dm-0) over a mix of SATA and USB partition must recursively refuse the USB leaf.
        let dm0 = sys.join("devices/virtual/block/dm-0");
        std::fs::create_dir_all(dm0.join("slaves")).unwrap();
        symlink(&sata_disk, dm0.join("slaves/sda")).unwrap();
        symlink(&usb_part, dm0.join("slaves/sdb1")).unwrap();
        mk_dev_link(sys, 253, 0, &dm0);
        assert!(check_not_removable_bus_at(sys, 253, 0).is_err());

        // Cycle in slaves terminates cleanly instead of recursing forever.
        let dm1 = sys.join("devices/virtual/block/dm-1");
        std::fs::create_dir_all(dm1.join("slaves")).unwrap();
        symlink(&dm1, dm1.join("slaves/dm-1")).unwrap();
        symlink(&sata_disk, dm1.join("slaves/sda")).unwrap();
        mk_dev_link(sys, 253, 1, &dm1);
        check_not_removable_bus_at(sys, 253, 1).unwrap();

        // Missing sysfs entry (tmpfs/nfs/fuse): permitted for files, refused for raw devices.
        check_not_removable_bus_at_opt(sys, 0, 42, false).unwrap();
        assert!(check_not_removable_bus_at_opt(sys, 0, 42, true).is_err());
    }
}
