// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe raw Windows volume restore target (`WinVolumeRestoreTarget`) using only `kernel32.dll`
//! and `advapi32.dll` APIs (zero COM/WMI/GUI/driver dependencies).

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use strata_blockio::hash::MAX_EXTENT_BYTES;
use strata_blockio::restore::RestoreTarget;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_LOCK_VIOLATION, ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION,
    GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeNameForVolumeMountPointW,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME,
};

use crate::plan::normalize_win_volume_device;
use crate::win::probe::{pe_boot_ramdisk_drive_letter, query_sector_sizes, system_os_volume_guid};
use crate::win::raw_io::{
    OwnedHandle, PageAlignedBuf, flush_file_buffers, from_wide, ioctl_no_data, open_device, query_disk_length,
    read_aligned, sleep_cancellable, system_windows_directory, to_wide, win32_io_error, write_aligned,
};

const LOCK_RETRIES: usize = 5;
const LOCK_RETRY_WAIT: Duration = Duration::from_millis(200);

fn volume_err(e: anyhow::Error) -> strata_blockio::Error {
    if e.chain()
        .any(|cause| matches!(cause.downcast_ref::<strata_blockio::Error>(), Some(strata_blockio::Error::Cancelled)))
    {
        return strata_blockio::Error::Cancelled;
    }
    strata_blockio::Error::Io(io::Error::other(format!("{e:#}")))
}

fn drive_letter_of_device(dev: &str) -> Option<char> {
    let rest = dev.strip_prefix(r"\\.\")?;
    let b = rest.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

fn path_drive_letter(path: &str) -> Option<char> {
    let trimmed = path.trim();
    let rest = trimmed.strip_prefix(r"\\?\").or_else(|| trimmed.strip_prefix(r"\\.\")).unwrap_or(trimmed);
    let b = rest.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

fn resolve_drive_volume_guid(letter: char) -> Option<String> {
    let root_w = to_wide(&format!("{letter}:\\"));
    let mut out = [0u16; 128];
    // SAFETY: `root_w` is NUL-terminated UTF-16 and `out` is writable for `out.len()` code units.
    if unsafe { GetVolumeNameForVolumeMountPointW(root_w.as_ptr(), out.as_mut_ptr(), out.len() as u32) } == 0 {
        return None;
    }
    let resolved = from_wide(&out);
    if resolved.starts_with(r"\\?\Volume{") && resolved.ends_with(r"}\") {
        Some(resolved.to_ascii_lowercase())
    } else {
        None
    }
}

fn resolve_volume_guid_for_device(device_path: &str) -> Option<String> {
    if device_path.starts_with(r"\\?\Volume{") {
        return Some(format!("{device_path}\\").to_ascii_lowercase());
    }
    resolve_drive_volume_guid(drive_letter_of_device(device_path)?)
}

fn check_not_boot_volume(device_path: &str) -> anyhow::Result<()> {
    let target_guid = resolve_volume_guid_for_device(device_path);
    let target_letter = drive_letter_of_device(device_path);

    if let (Some(tgt), Some(os_guid)) = (&target_guid, system_os_volume_guid()) {
        ensure!(
            !tgt.eq_ignore_ascii_case(&os_guid),
            "refusing {device_path}: target is the live Windows system volume"
        );
    }

    let mut protected_letters = Vec::new();
    if let Ok(win_dir) = system_windows_directory()
        && let Some(l) = path_drive_letter(&win_dir)
    {
        protected_letters.push((l, "live Windows system volume"));
    }
    if let Some(sys) = std::env::var_os("SystemDrive")
        && let Some(l) = path_drive_letter(&sys.to_string_lossy())
    {
        protected_letters.push((l, "SystemDrive"));
    }
    if let Some(l) = pe_boot_ramdisk_drive_letter() {
        protected_letters.push((l, "WinRE boot medium (PEBootRamdiskSourceDrive)"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(l) = path_drive_letter(&exe.to_string_lossy())
    {
        protected_letters.push((l, "running recovery executable volume"));
    }

    for (letter, reason) in protected_letters {
        if target_letter == Some(letter) {
            bail!("refusing {device_path}: target is the {reason}");
        }
        if let (Some(tgt), Some(prot_guid)) = (&target_guid, resolve_drive_volume_guid(letter))
            && tgt.eq_ignore_ascii_case(&prot_guid)
        {
            bail!("refusing {device_path}: target is the {reason}");
        }
    }
    Ok(())
}

pub struct WinVolumeRestoreTarget {
    device_path: String,
    handle: OwnedHandle,
    volume_size: u64,
    bytes_per_sector: usize,
    locked: bool,
    io_buf: PageAlignedBuf,
    zero_buf: PageAlignedBuf,
    cancel: Arc<AtomicBool>,
}

impl WinVolumeRestoreTarget {
    pub fn open(volume: &str, cancel: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let device_path = normalize_win_volume_device(volume)
            .ok_or_else(|| anyhow::anyhow!("invalid Windows volume target {volume:?}"))?;
        check_not_boot_volume(&device_path)?;

        let handle = open_device(
            &device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_FLAG_NO_BUFFERING,
        )?;
        let volume_size = query_disk_length(&handle, None, &device_path)?;
        let (logical_sector, _) = query_sector_sizes(&handle);
        let io_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore I/O buffer")?;
        let zero_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating volume restore zero buffer")?;

        Ok(Self {
            device_path,
            handle,
            volume_size,
            bytes_per_sector: logical_sector as usize,
            locked: false,
            io_buf,
            zero_buf,
            cancel,
        })
    }

    fn check_cancel(&self) -> anyhow::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled.into());
        }
        Ok(())
    }

    fn prepare_inner(&mut self, size_bytes: u64) -> anyhow::Result<()> {
        self.check_cancel()?;
        ensure!(
            self.volume_size >= size_bytes,
            "target volume {} ({} bytes) is smaller than snapshot ({size_bytes} bytes)",
            self.device_path,
            self.volume_size
        );
        if self.locked {
            return Ok(());
        }

        match ioctl_no_data(&self.handle, FSCTL_ALLOW_EXTENDED_DASD_IO, None) {
            Ok(()) => {}
            Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => {}
            Err(err) => {
                return Err(win32_io_error(err))
                    .with_context(|| format!("FSCTL_ALLOW_EXTENDED_DASD_IO({})", self.device_path));
            }
        }

        let mut lock_err = 0u32;
        for attempt in 0..=LOCK_RETRIES {
            self.check_cancel()?;
            match ioctl_no_data(&self.handle, FSCTL_LOCK_VOLUME, None) {
                Ok(()) => {
                    self.locked = true;
                    break;
                }
                Err(e @ (ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION))
                    if attempt < LOCK_RETRIES =>
                {
                    lock_err = e;
                    sleep_cancellable(LOCK_RETRY_WAIT, Some(&self.cancel))?;
                }
                Err(e) => {
                    return Err(win32_io_error(e))
                        .with_context(|| format!("FSCTL_LOCK_VOLUME({}): volume may be in use", self.device_path));
                }
            }
        }
        if !self.locked {
            return Err(win32_io_error(lock_err))
                .with_context(|| format!("FSCTL_LOCK_VOLUME({}) failed after retries", self.device_path));
        }

        ioctl_no_data(&self.handle, FSCTL_DISMOUNT_VOLUME, None).map_err(|err| {
            anyhow::Error::new(win32_io_error(err)).context(format!("FSCTL_DISMOUNT_VOLUME({})", self.device_path))
        })?;
        Ok(())
    }

    fn read_padded_inner(&mut self, mut offset: u64, mut buf: &mut [u8]) -> anyhow::Result<()> {
        self.check_cancel()?;
        let sector = self.bytes_per_sector;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned volume read offset {offset}");
        let max_chunk = (self.io_buf.len() / sector) * sector;
        while !buf.is_empty() {
            self.check_cancel()?;
            if offset >= self.volume_size {
                buf.fill(0);
                return Ok(());
            }
            let want = buf.len().min(max_chunk);
            let avail = usize::try_from(self.volume_size - offset).unwrap_or(want).min(want);
            let aligned_len = avail.next_multiple_of(sector);
            let got = read_aligned(&self.handle, &self.device_path, offset, &mut self.io_buf, aligned_len)?;
            ensure!(
                got >= avail,
                "short volume read on {} at offset {offset}: got {got} of {avail} bytes",
                self.device_path
            );
            buf[..avail].copy_from_slice(&self.io_buf.as_slice()[..avail]);
            if avail < want {
                buf[avail..want].fill(0);
            }
            offset += want as u64;
            buf = &mut buf[want..];
        }
        Ok(())
    }

    fn write_at_inner(&mut self, mut offset: u64, mut data: &[u8]) -> anyhow::Result<()> {
        self.check_cancel()?;
        let sector = self.bytes_per_sector;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned volume write offset {offset}");
        let max_chunk = (self.io_buf.len() / sector) * sector;
        while !data.is_empty() {
            self.check_cancel()?;
            let chunk_len = data.len().min(max_chunk);
            let aligned_len = chunk_len.next_multiple_of(sector);
            ensure!(
                offset.saturating_add(aligned_len as u64) <= self.volume_size,
                "aligned write {offset}..+{} exceeds target volume size {}",
                aligned_len,
                self.volume_size
            );
            let slice = self.io_buf.as_mut_slice();
            slice[..chunk_len].copy_from_slice(&data[..chunk_len]);
            if aligned_len > chunk_len {
                slice[chunk_len..aligned_len].fill(0);
            }
            write_aligned(&self.handle, &self.device_path, offset, &self.io_buf, aligned_len)?;
            offset += chunk_len as u64;
            data = &data[chunk_len..];
        }
        Ok(())
    }

    fn zero_range_inner(&mut self, mut offset: u64, mut len: u64) -> anyhow::Result<()> {
        self.check_cancel()?;
        let sector = self.bytes_per_sector;
        ensure!(offset.is_multiple_of(sector as u64), "unaligned volume discard offset {offset}");
        let max_chunk = (self.zero_buf.len() / sector) * sector;
        while len > 0 {
            self.check_cancel()?;
            let chunk_len = usize::try_from(len.min(max_chunk as u64)).unwrap_or(max_chunk);
            let aligned_len = chunk_len.next_multiple_of(sector);
            ensure!(
                offset.saturating_add(aligned_len as u64) <= self.volume_size,
                "aligned zero {offset}..+{} exceeds target volume size {}",
                aligned_len,
                self.volume_size
            );
            write_aligned(&self.handle, &self.device_path, offset, &self.zero_buf, aligned_len)?;
            offset += chunk_len as u64;
            len -= chunk_len as u64;
        }
        Ok(())
    }

    fn finish_inner(&mut self) -> anyhow::Result<()> {
        self.check_cancel()?;
        flush_file_buffers(&self.handle, &self.device_path)
    }
}

impl RestoreTarget for WinVolumeRestoreTarget {
    fn prepare(&mut self, size_bytes: u64, _delta: bool) -> strata_blockio::Result<()> {
        self.prepare_inner(size_bytes).map_err(volume_err)
    }

    fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.read_padded_inner(offset, buf).map_err(volume_err)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
        self.write_at_inner(offset, data).map_err(volume_err)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.zero_range_inner(offset, len).map_err(volume_err)
    }

    fn finish(&mut self, _size_bytes: u64) -> strata_blockio::Result<()> {
        self.finish_inner().map_err(volume_err)
    }
}

impl Drop for WinVolumeRestoreTarget {
    fn drop(&mut self) {
        if self.locked {
            let _ = flush_file_buffers(&self.handle, &self.device_path);
            let _ = ioctl_no_data(&self.handle, FSCTL_UNLOCK_VOLUME, None);
        }
    }
}
