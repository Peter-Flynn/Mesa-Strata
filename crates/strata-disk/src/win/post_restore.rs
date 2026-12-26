// SPDX-License-Identifier: CC0-1.0

//! Non-mutating Windows post-restore OS boot repair: verifies OS + ESP/boot partitions, clears
//! `DISK_ATTRIBUTE_OFFLINE` on offline OS target disks, locates the restored volumes strictly by
//! `(target_disk_number, starting_offset)`, clears `MountedDevices` inside the restored offline
//! `SYSTEM` registry hive via `RegLoadKeyW`, and runs native `bcdboot.exe` using temporary unused
//! drive letters so any untouched original disk is never modified.

use std::mem::size_of;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_DIR_NOT_EMPTY, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
    ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Security::{TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
    DeleteVolumeMountPointW, FILE_SHARE_READ, FILE_SHARE_WRITE, GetLogicalDrives, SetVolumeMountPointW,
};
use windows_sys::Win32::System::Ioctl::{DISK_ATTRIBUTE_OFFLINE, IOCTL_DISK_SET_DISK_ATTRIBUTES, SET_DISK_ATTRIBUTES};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, RegDeleteValueW, RegEnumValueW, RegLoadKeyW, RegOpenKeyExW,
    RegUnLoadKeyW,
};

use crate::layout::{DiskLayout, PartitionRole, PartitionStyle};
use crate::win::disk_target::{query_disk_attributes, update_disk_properties};
use crate::win::probe::{VolumeOnDisk, enumerate_volumes_on_disk, query_volume_mount_points};
use crate::win::raw_io::{
    OwnedRegKey, device_io_control, enable_privilege, last_os_error, last_win32_error, open_device, open_process_token,
    system32_exe, to_wide, win32_io_error,
};

const VOLUME_POLL_TIMEOUT: Duration = Duration::from_secs(15);
const VOLUME_POLL_INTERVAL: Duration = Duration::from_millis(250);

struct LoadedHiveGuard {
    subkey_name: String,
    subkey_wide: Vec<u16>,
    loaded: bool,
}

impl LoadedHiveGuard {
    fn load(subkey_name: String, hive_file_path: &str) -> anyhow::Result<Self> {
        let subkey_wide = to_wide(&subkey_name);
        let hive_wide = to_wide(hive_file_path);
        // SAFETY: `HKEY_LOCAL_MACHINE` is a predefined root handle and both paths are NUL-terminated UTF-16.
        let st = unsafe { RegLoadKeyW(HKEY_LOCAL_MACHINE, subkey_wide.as_ptr(), hive_wide.as_ptr()) };
        if st != ERROR_SUCCESS {
            return Err(win32_io_error(st))
                .with_context(|| format!("RegLoadKeyW(HKLM\\{subkey_name}, {hive_file_path})"));
        }
        Ok(Self { subkey_name, subkey_wide, loaded: true })
    }

    fn unload(mut self) -> anyhow::Result<()> {
        if self.loaded {
            self.loaded = false;
            // SAFETY: Caller has closed all subkey handles under `HKLM\{subkey_name}` before unloading.
            let st = unsafe { RegUnLoadKeyW(HKEY_LOCAL_MACHINE, self.subkey_wide.as_ptr()) };
            if st != ERROR_SUCCESS {
                return Err(win32_io_error(st)).with_context(|| format!("RegUnLoadKeyW(HKLM\\{})", self.subkey_name));
            }
        }
        Ok(())
    }
}

impl Drop for LoadedHiveGuard {
    fn drop(&mut self) {
        if self.loaded {
            self.loaded = false;
            // SAFETY: All subkeys opened after this guard were dropped first by Rust reverse drop order.
            let st = unsafe { RegUnLoadKeyW(HKEY_LOCAL_MACHINE, self.subkey_wide.as_ptr()) };
            if st != ERROR_SUCCESS {
                log::warn!("RegUnLoadKeyW(HKLM\\{}) failed during cleanup: win32 error {st}", self.subkey_name);
            }
        }
    }
}

struct TempDriveMount {
    letter: char,
    mount_wide: Vec<u16>,
}

impl Drop for TempDriveMount {
    fn drop(&mut self) {
        // SAFETY: `self.mount_wide` is a valid NUL-terminated `"X:\\"` drive mount point we created.
        if unsafe { DeleteVolumeMountPointW(self.mount_wide.as_ptr()) } == 0 {
            log::warn!("DeleteVolumeMountPointW({}:\\) failed: {}", self.letter, last_os_error());
        }
    }
}

fn extract_drive_letter(mount_points: &[String]) -> Option<char> {
    for mp in mount_points {
        let b = mp.as_bytes();
        if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            return Some((b[0] as char).to_ascii_uppercase());
        }
    }
    None
}

enum DriveSlot {
    Existing(char),
    Temporary(TempDriveMount),
}

impl DriveSlot {
    fn letter(&self) -> char {
        match self {
            DriveSlot::Existing(c) => *c,
            DriveSlot::Temporary(t) => t.letter,
        }
    }

    fn acquire(vol: &VolumeOnDisk, reserved_mask: &mut u32) -> anyhow::Result<Self> {
        if let Some(c) = extract_drive_letter(&vol.mount_points)
            .or_else(|| extract_drive_letter(&query_volume_mount_points(&vol.volume_guid)))
        {
            *reserved_mask |= 1u32 << (c as u8 - b'A');
            return Ok(DriveSlot::Existing(c));
        }

        // SAFETY: `GetLogicalDrives` takes no arguments and returns a 26-bit drive-letter bitmask.
        let used = unsafe { GetLogicalDrives() } | *reserved_mask;
        let vol_wide = to_wide(&vol.volume_guid);

        for letter in ('D'..='Z').rev() {
            let bit = 1u32 << (letter as u8 - b'A');
            if (used & bit) != 0 {
                continue;
            }
            let mount_str = format!("{letter}:\\");
            let mount_wide = to_wide(&mount_str);
            // SAFETY: Both `mount_wide` and `vol_wide` are NUL-terminated UTF-16 paths with trailing backslashes.
            if unsafe { SetVolumeMountPointW(mount_wide.as_ptr(), vol_wide.as_ptr()) } != 0 {
                *reserved_mask |= bit;
                return Ok(DriveSlot::Temporary(TempDriveMount { letter, mount_wide }));
            }
            let err = last_win32_error();
            if err == ERROR_DIR_NOT_EMPTY || err == ERROR_ALREADY_EXISTS {
                continue;
            }
            // MountMgr can assign a drive letter asynchronously right before `SetVolumeMountPointW`;
            // Win32 returns `ERROR_INVALID_PARAMETER` when a volume already has a drive letter.
            if err == ERROR_INVALID_PARAMETER
                && let Some(c) = extract_drive_letter(&query_volume_mount_points(&vol.volume_guid))
            {
                *reserved_mask |= 1u32 << (c as u8 - b'A');
                return Ok(DriveSlot::Existing(c));
            }
            return Err(win32_io_error(err))
                .with_context(|| format!("SetVolumeMountPointW({mount_str}, {})", vol.volume_guid));
        }

        bail!("no free temporary drive letter available in D:..=Z: for {}", vol.volume_guid);
    }
}

fn poll_restored_volumes(
    target_disk_number: u32,
    os_offset: u64,
    boot_offset: u64,
    cancel: &AtomicBool,
) -> anyhow::Result<(VolumeOnDisk, VolumeOnDisk)> {
    let deadline = Instant::now() + VOLUME_POLL_TIMEOUT;
    loop {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while waiting for restored volumes");
        }
        let vols = enumerate_volumes_on_disk(target_disk_number)?;
        let os_vol = vols.iter().find(|v| v.starting_offset == os_offset).cloned();
        let boot_vol = vols.iter().find(|v| v.starting_offset == boot_offset).cloned();
        // Wait until both volumes report a mounted filesystem so `RegLoadKeyW` and `bcdboot.exe`
        // never race against NTFS/FAT32 remount completion.
        if let (Some(o), Some(b)) = (os_vol, boot_vol)
            && o.filesystem.is_some()
            && b.filesystem.is_some()
        {
            return Ok((o, b));
        }
        if Instant::now() >= deadline {
            let seen: Vec<String> =
                vols.iter().map(|v| format!("{}@{} fs={:?}", v.volume_guid, v.starting_offset, v.filesystem)).collect();
            bail!(
                "timed out waiting for restored volumes on PhysicalDrive{target_disk_number} \
                 (expected OS@{os_offset} and boot@{boot_offset}; saw: [{}])",
                seen.join(", ")
            );
        }
        strata_blockio::sleep_cancellable(VOLUME_POLL_INTERVAL, cancel)?;
    }
}

fn clear_offline_mounted_devices(os_letter: char) -> anyhow::Result<usize> {
    let token = open_process_token(None, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    enable_privilege(&token, "SeBackupPrivilege")?;
    enable_privilege(&token, "SeRestorePrivilege")?;

    let subkey = format!("StrataRestoreSys_{}", std::process::id());
    let hive_path = format!("{os_letter}:\\Windows\\System32\\config\\SYSTEM");
    let hive = LoadedHiveGuard::load(subkey.clone(), &hive_path)?;

    let deleted = {
        let mounted_path = to_wide(&format!("{subkey}\\MountedDevices"));
        let mut raw_key: HKEY = null_mut();
        // SAFETY: `HKEY_LOCAL_MACHINE` is predefined, `mounted_path` is NUL-terminated UTF-16, and `raw_key` is writable.
        let st = unsafe {
            RegOpenKeyExW(HKEY_LOCAL_MACHINE, mounted_path.as_ptr(), 0, KEY_READ | KEY_SET_VALUE, &mut raw_key)
        };
        if st == ERROR_FILE_NOT_FOUND {
            0usize
        } else if st != ERROR_SUCCESS {
            return Err(win32_io_error(st)).with_context(|| format!("RegOpenKeyExW(HKLM\\{subkey}\\MountedDevices)"));
        } else {
            // SAFETY: `RegOpenKeyExW` succeeded and returned an owned registry key handle.
            let key = unsafe { OwnedRegKey::from_raw(raw_key) }
                .context("RegOpenKeyExW returned null MountedDevices handle")?;

            // Collect all value names first so deleting entries never shifts enumeration indices.
            let mut names: Vec<Vec<u16>> = Vec::new();
            let mut idx = 0u32;
            let mut cap = 256usize;
            loop {
                let mut name_buf = vec![0u16; cap];
                let mut name_len = name_buf.len() as u32;
                // SAFETY: `key` is valid; `name_buf` is writable for `name_len` UTF-16 units; data pointers are null.
                let rc = unsafe {
                    RegEnumValueW(
                        key.as_raw(),
                        idx,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        null(),
                        null_mut(),
                        null_mut(),
                        null_mut(),
                    )
                };
                if rc == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if rc == ERROR_MORE_DATA && cap < 16_384 {
                    cap *= 2;
                    continue;
                }
                if rc != ERROR_SUCCESS {
                    return Err(win32_io_error(rc)).with_context(|| format!("RegEnumValueW(MountedDevices[{idx}])"));
                }
                name_buf.truncate(name_len as usize);
                name_buf.push(0);
                names.push(name_buf);
                idx += 1;
            }

            for name_w in &names {
                // SAFETY: `key` is opened with `KEY_SET_VALUE` and `name_w` is NUL-terminated UTF-16.
                let rc = unsafe { RegDeleteValueW(key.as_raw(), name_w.as_ptr()) };
                if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                    return Err(win32_io_error(rc)).context("RegDeleteValueW(MountedDevices)");
                }
            }
            names.len()
        }
    };

    // Every subkey handle opened under `HKLM\{subkey}` was dropped at the end of the block above.
    hive.unload()?;
    Ok(deleted)
}

fn clear_offline_if_set(target_disk_number: u32) -> anyhow::Result<()> {
    let device_path = format!(r"\\.\PhysicalDrive{target_disk_number}");
    let handle = open_device(&device_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0)?;
    let attrs = match query_disk_attributes(&handle) {
        Ok(Some(a)) => a,
        Ok(None) => return Ok(()),
        Err(err) => {
            log::warn!("IOCTL_DISK_GET_DISK_ATTRIBUTES({device_path}) failed (win32 error {err}) before post-restore");
            return Ok(());
        }
    };
    if (attrs & DISK_ATTRIBUTE_OFFLINE) == 0 {
        return Ok(());
    }

    let req = SET_DISK_ATTRIBUTES {
        Version: size_of::<SET_DISK_ATTRIBUTES>() as u32,
        Persist: true,
        Reserved1: [0; 3],
        Attributes: 0,
        AttributesMask: DISK_ATTRIBUTE_OFFLINE,
        Reserved2: [0; 4],
    };
    // SAFETY: `handle` is an open writable disk handle and `req` is a fully initialized
    // `SET_DISK_ATTRIBUTES` clearing `DISK_ATTRIBUTE_OFFLINE` with `Persist = true`.
    unsafe {
        device_io_control(
            &handle,
            None,
            IOCTL_DISK_SET_DISK_ATTRIBUTES,
            (&raw const req).cast(),
            size_of::<SET_DISK_ATTRIBUTES>() as u32,
            null_mut(),
            0,
        )
    }
    .map_err(|(err, _)| {
        anyhow::Error::new(win32_io_error(err))
            .context(format!("IOCTL_DISK_SET_DISK_ATTRIBUTES(clear offline, {device_path})"))
    })?;

    log::info!("cleared DISK_ATTRIBUTE_OFFLINE on {device_path} before post-restore boot repair");
    update_disk_properties(&handle, &device_path)
}

pub fn run_post_restore(target_disk_number: u32, layout: &DiskLayout, cancel: &AtomicBool) -> anyhow::Result<()> {
    let Some(os_part) = layout.partitions.iter().find(|p| p.role == PartitionRole::WindowsOs) else {
        log::info!("layout has no WindowsOs partition; skipping MountedDevices clear and bcdboot");
        return Ok(());
    };

    let boot_part = match layout.style {
        PartitionStyle::Gpt => layout
            .partitions
            .iter()
            .find(|p| p.role == PartitionRole::Esp)
            .ok_or_else(|| anyhow::anyhow!("GPT Windows OS layout missing ESP partition for bcdboot"))?,
        PartitionStyle::Mbr => layout.partitions.iter().find(|p| p.mbr_bootable).unwrap_or(os_part),
    };

    if cancel.load(Ordering::Acquire) {
        bail!("post-restore cancelled before clearing offline attribute");
    }
    // Online offline OS disks strictly after confirming OS + boot partitions (leaving non-OS
    // offline data disks untouched) and before polling volumes in both Full and Delta restores.
    clear_offline_if_set(target_disk_number)?;

    let (os_vol, boot_vol) =
        poll_restored_volumes(target_disk_number, os_part.start_offset, boot_part.start_offset, cancel)?;

    let mut reserved_mask = 0u32;
    let os_slot = DriveSlot::acquire(&os_vol, &mut reserved_mask)?;
    let os_letter = os_slot.letter();

    let cleared = clear_offline_mounted_devices(os_letter)?;
    log::info!(
        "cleared {cleared} MountedDevices entries in restored offline SYSTEM hive on PhysicalDrive{target_disk_number}"
    );

    if cancel.load(Ordering::Acquire) {
        bail!("post-restore cancelled before bcdboot");
    }

    let same_volume = os_vol.volume_guid.eq_ignore_ascii_case(&boot_vol.volume_guid);
    let boot_slot = if same_volume { None } else { Some(DriveSlot::acquire(&boot_vol, &mut reserved_mask)?) };
    let boot_letter = boot_slot.as_ref().map_or(os_letter, DriveSlot::letter);

    let firmware = match layout.style {
        PartitionStyle::Gpt => "UEFI",
        PartitionStyle::Mbr => "BIOS",
    };
    let bcdboot = system32_exe("bcdboot.exe");
    let output = Command::new(&bcdboot)
        .args([
            format!("{os_letter}:\\Windows"),
            "/s".to_string(),
            format!("{boot_letter}:"),
            "/f".to_string(),
            firmware.to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("spawning {}", bcdboot.display()))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    ensure!(
        output.status.success(),
        "{} exited with {} (stdout: {stdout:?}, stderr: {stderr:?})",
        bcdboot.display(),
        output.status
    );
    log::info!("bcdboot ({firmware}) succeeded for {os_letter}:\\Windows -> {boot_letter}: (stdout: {stdout:?})");

    drop(boot_slot);
    drop(os_slot);
    Ok(())
}
