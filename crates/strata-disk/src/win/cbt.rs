// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe `\\.\MesaStrataCbt` IOCTL client (`KernelCbtClient`), restore-suppression guard
//! (`RestoreSuppressionGuard`), and live/offline Model 1B `StrataCbtStore` invalidation using
//! strictly `kernel32.dll` APIs.

use std::collections::BTreeMap;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, ensure};
use windows_sys::Win32::Foundation::{
    ERROR_DEV_NOT_EXIST, ERROR_DEVICE_REMOVED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND,
    ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FILE_SHARE_WRITE, QueryDosDeviceW,
};

use crate::cbt_ioctl::{
    IOCTL_STRATA_ACK_EPOCH, IOCTL_STRATA_ARM_SNAPSHOT, IOCTL_STRATA_CHECKIN, IOCTL_STRATA_FREEZE_EPOCH,
    IOCTL_STRATA_GET_DRIVER_INFO, IOCTL_STRATA_QUERY_VOLUME, IOCTL_STRATA_READ_BITMAP, IOCTL_STRATA_STORE_CONTROL,
    STRATA_ACK_RESET_BASELINE, STRATA_ACK_SUPPRESS_START, STRATA_CBT_ABI_VERSION, STRATA_CBT_USER_PATH,
    STRATA_DRV_FLAG_PASSTHROUGH, STRATA_DRV_FLAG_STORE_BOUND, STRATA_DRV_FLAG_STORE_CONFIGURED,
    STRATA_STORE_ACTION_INVALIDATE, STRATA_STORE_PAGE_SIZE, STRATA_VOL_FLAG_TRACKING, StrataAckIn, StrataArmIn,
    StrataArmOut, StrataDriverInfoOut, StrataFreezeIn, StrataFreezeOut, StrataReadBitmapIn, StrataStoreControlIn,
    StrataVolumeInfoOut, StrataVolumeNameIn, encode_nt_device_name, store_slot_header_offsets,
};
use crate::win::probe::{find_cbt_store_partitions, query_sector_sizes};
use crate::win::raw_io::{
    FILE_SHARE_ALL, OwnedHandle, PageAlignedBuf, device_io_control, flush_file_buffers, last_win32_error, open_device,
    open_existing_raw, query_disk_length, to_wide, win32_io_error, write_aligned,
};

// 1 MiB chunk matches `strata_drv.sys`'s `METHOD_OUT_DIRECT` MDL read window.
const READ_BITMAP_CHUNK_BYTES: usize = 1024 * 1024;
const DOS_DEVICE_INIT_CHARS: usize = 512;
const DOS_DEVICE_MAX_CHARS: usize = 8192;

fn is_missing_device_error(code: u32) -> bool {
    matches!(code, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
}

fn is_untracked_volume_error(code: u32) -> bool {
    matches!(code, ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND | ERROR_DEVICE_REMOVED | ERROR_DEV_NOT_EXIST)
}

pub struct KernelCbtClient {
    handle: OwnedHandle,
}

impl KernelCbtClient {
    pub fn open_optional(read_only: bool) -> anyhow::Result<Option<Self>> {
        let access = if read_only { GENERIC_READ } else { GENERIC_READ | GENERIC_WRITE };
        match open_existing_raw(STRATA_CBT_USER_PATH, access, FILE_SHARE_READ | FILE_SHARE_WRITE, 0) {
            Ok(handle) => Ok(Some(Self { handle })),
            Err(err) if is_missing_device_error(err) => Ok(None),
            Err(err) => {
                Err(anyhow::Error::new(win32_io_error(err)).context(format!("CreateFileW({STRATA_CBT_USER_PATH})")))
            }
        }
    }

    fn ioctl_out_raw<In, Out: Default>(
        &self,
        code: u32,
        input: Option<&In>,
        abi_version: impl FnOnce(&Out) -> u32,
        op_name: &str,
    ) -> Result<Out, (Option<u32>, anyhow::Error)> {
        let mut out = Out::default();
        let (in_ptr, in_len) = match input {
            Some(v) => ((v as *const In).cast(), size_of::<In>() as u32),
            None => (null(), 0),
        };
        // SAFETY: `in_ptr` is either null with `in_len == 0` or points to an initialized `#[repr(C)]` `In`;
        // `out` is a writable `#[repr(C)]` `Out` matching the driver IOCTL contract for `code`.
        let returned = unsafe {
            device_io_control(&self.handle, None, code, in_ptr, in_len, (&raw mut out).cast(), size_of::<Out>() as u32)
        }
        .map_err(|(err, _)| (Some(err), anyhow::Error::new(win32_io_error(err)).context(op_name.to_string())))?;
        if returned as usize != size_of::<Out>() {
            return Err((None, anyhow::anyhow!("{op_name} returned {returned} bytes, expected {}", size_of::<Out>())));
        }
        let got_abi = abi_version(&out);
        if got_abi != STRATA_CBT_ABI_VERSION {
            return Err((
                None,
                anyhow::anyhow!("{op_name} ABI mismatch: driver reported {got_abi}, expected {STRATA_CBT_ABI_VERSION}"),
            ));
        }
        Ok(out)
    }

    fn ioctl_out<In, Out: Default>(
        &self,
        code: u32,
        input: Option<&In>,
        abi_version: impl FnOnce(&Out) -> u32,
        op_name: &str,
    ) -> anyhow::Result<Out> {
        self.ioctl_out_raw(code, input, abi_version, op_name).map_err(|(_, err)| err)
    }

    pub fn driver_info(&self) -> anyhow::Result<StrataDriverInfoOut> {
        self.ioctl_out::<(), StrataDriverInfoOut>(
            IOCTL_STRATA_GET_DRIVER_INFO,
            None,
            |o| o.abi_version,
            "IOCTL_STRATA_GET_DRIVER_INFO",
        )
    }

    pub fn checkin(&self) -> anyhow::Result<StrataDriverInfoOut> {
        self.ioctl_out::<(), StrataDriverInfoOut>(IOCTL_STRATA_CHECKIN, None, |o| o.abi_version, "IOCTL_STRATA_CHECKIN")
    }

    pub fn store_control(&self, action: u32, store_partition_guid: [u8; 16]) -> anyhow::Result<StrataDriverInfoOut> {
        let input =
            StrataStoreControlIn { abi_version: STRATA_CBT_ABI_VERSION, action, reserved0: 0, store_partition_guid };
        self.ioctl_out(
            IOCTL_STRATA_STORE_CONTROL,
            Some(&input),
            |o: &StrataDriverInfoOut| o.abi_version,
            "IOCTL_STRATA_STORE_CONTROL",
        )
    }

    pub fn resolve_nt_device_name(volume_guid: &str) -> anyhow::Result<String> {
        let dos_name = volume_guid
            .strip_prefix(r"\\?\")
            .or_else(|| volume_guid.strip_prefix(r"\\.\"))
            .unwrap_or(volume_guid)
            .trim_end_matches('\\');
        ensure!(!dos_name.is_empty() && !dos_name.contains('\0'), "invalid volume GUID path {volume_guid:?}");
        let wide_name = to_wide(dos_name);

        let mut cap = DOS_DEVICE_INIT_CHARS;
        loop {
            let mut buf = vec![0u16; cap];
            // SAFETY: `wide_name` is NUL-terminated UTF-16 and `buf` is writable for `buf.len()` `u16` units.
            let n = unsafe { QueryDosDeviceW(wide_name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if n > 0 {
                let raw = &buf[..n as usize];
                let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                let first = String::from_utf16(&raw[..end])
                    .with_context(|| format!("QueryDosDeviceW({dos_name}) returned invalid UTF-16"))?;
                ensure!(first.starts_with('\\'), "QueryDosDeviceW({dos_name}) returned unexpected NT target {first:?}");
                let _ = encode_nt_device_name(&first)?;
                return Ok(first);
            }
            let err = last_win32_error();
            if err == ERROR_INSUFFICIENT_BUFFER && cap < DOS_DEVICE_MAX_CHARS {
                cap = (cap * 2).min(DOS_DEVICE_MAX_CHARS);
                continue;
            }
            return Err(anyhow::Error::new(win32_io_error(err)).context(format!("QueryDosDeviceW({dos_name})")));
        }
    }

    pub fn query_volume_optional(&self, nt_name: &str) -> anyhow::Result<Option<StrataVolumeInfoOut>> {
        let (pdo_name, name_chars) = encode_nt_device_name(nt_name)?;
        let input = StrataVolumeNameIn { abi_version: STRATA_CBT_ABI_VERSION, name_chars, pdo_name };
        let op = format!("IOCTL_STRATA_QUERY_VOLUME({nt_name})");
        match self.ioctl_out_raw(IOCTL_STRATA_QUERY_VOLUME, Some(&input), |o: &StrataVolumeInfoOut| o.abi_version, &op)
        {
            Ok(info) => Ok(Some(info)),
            Err((Some(err), _)) if is_untracked_volume_error(err) => Ok(None),
            Err((_, err)) => Err(err),
        }
    }

    pub fn arm_snapshot(&self, nt_name: &str, expected_instance_id: u64) -> anyhow::Result<StrataArmOut> {
        let (pdo_name, name_chars) = encode_nt_device_name(nt_name)?;
        let input = StrataArmIn { abi_version: STRATA_CBT_ABI_VERSION, name_chars, expected_instance_id, pdo_name };
        let op = format!("IOCTL_STRATA_ARM_SNAPSHOT({nt_name})");
        self.ioctl_out(IOCTL_STRATA_ARM_SNAPSHOT, Some(&input), |o: &StrataArmOut| o.abi_version, &op)
    }

    pub fn freeze_epoch(
        &self,
        nt_name: &str,
        expected_instance_id: u64,
        arm_token: u64,
    ) -> anyhow::Result<StrataFreezeOut> {
        let (pdo_name, name_chars) = encode_nt_device_name(nt_name)?;
        let input = StrataFreezeIn {
            abi_version: STRATA_CBT_ABI_VERSION,
            name_chars,
            expected_instance_id,
            arm_token,
            pdo_name,
        };
        let op = format!("IOCTL_STRATA_FREEZE_EPOCH({nt_name})");
        self.ioctl_out(IOCTL_STRATA_FREEZE_EPOCH, Some(&input), |o: &StrataFreezeOut| o.abi_version, &op)
    }

    pub fn read_bitmap(
        &self,
        nt_name: &str,
        expected_instance_id: u64,
        epoch_id: u64,
        bitmap_bytes: u64,
    ) -> anyhow::Result<Vec<u8>> {
        let total = usize::try_from(bitmap_bytes).context("CBT bitmap size exceeds host address space")?;
        let (pdo_name, name_chars) = encode_nt_device_name(nt_name)?;
        let mut out = vec![0u8; total];
        let mut offset = 0usize;

        while offset < total {
            let want = (total - offset).min(READ_BITMAP_CHUNK_BYTES);
            let input = StrataReadBitmapIn {
                abi_version: STRATA_CBT_ABI_VERSION,
                name_chars,
                expected_instance_id,
                epoch_id,
                byte_offset: offset as u64,
                pdo_name,
            };
            // SAFETY: `input` is an initialized `StrataReadBitmapIn` and `&mut out[offset..offset + want]`
            // is a valid writable `METHOD_OUT_DIRECT` slice of `want` bytes.
            let returned = unsafe {
                device_io_control(
                    &self.handle,
                    None,
                    IOCTL_STRATA_READ_BITMAP,
                    (&raw const input).cast(),
                    size_of::<StrataReadBitmapIn>() as u32,
                    out[offset..offset + want].as_mut_ptr().cast(),
                    want as u32,
                )
            }
            .map_err(|(err, _)| {
                anyhow::Error::new(win32_io_error(err))
                    .context(format!("IOCTL_STRATA_READ_BITMAP({nt_name}, offset={offset})"))
            })?;
            ensure!(
                returned as usize == want,
                "IOCTL_STRATA_READ_BITMAP({nt_name}, offset={offset}) returned {returned} bytes, expected {want}"
            );
            offset += want;
        }
        Ok(out)
    }

    pub fn ack_epoch(
        &self,
        nt_name: &str,
        expected_instance_id: u64,
        epoch_id: u64,
        action: u32,
    ) -> anyhow::Result<()> {
        let (pdo_name, name_chars) = encode_nt_device_name(nt_name)?;
        let input = StrataAckIn {
            abi_version: STRATA_CBT_ABI_VERSION,
            name_chars,
            expected_instance_id,
            epoch_id,
            action,
            reserved0: 0,
            pdo_name,
        };
        // SAFETY: `input` is an initialized `StrataAckIn`; `IOCTL_STRATA_ACK_EPOCH` produces no output buffer.
        unsafe {
            device_io_control(
                &self.handle,
                None,
                IOCTL_STRATA_ACK_EPOCH,
                (&raw const input).cast(),
                size_of::<StrataAckIn>() as u32,
                null_mut(),
                0,
            )
        }
        .map_err(|(err, _)| {
            anyhow::Error::new(win32_io_error(err))
                .context(format!("IOCTL_STRATA_ACK_EPOCH({nt_name}, action={action})"))
        })?;
        Ok(())
    }
}

// Invalidates Model 1B CBT store state before raw disk or volume restore writes:
// 1. If `strata-drv` is running with a configured store, issues `STRATA_STORE_ACTION_INVALIDATE`
//    to close `BootLoadAttempted`, drop unconsumed `PendingEntries`, and invalidate its bound store
//    (or persist `StoreInvalidatedByPassthrough=1` when detached/passthrough).
// 2. Scans all GPT disks (except `skip_disk`, whose co-resident `StrataCbtStore` partition is
//    zeroed in full by `DiskRestoreEngine::restore` in both Full and Delta modes) and zeroes+flushes
//    both 4 KiB slot headers on every `STRATA_CBT_STORE_TYPE_GUID` partition not already written
//    `CONSUMED` by the live driver — covering WinRE, cross-disk stores, and live hosts without
//    `strata-drv`.
pub(crate) fn invalidate_cbt_stores_for_restore(skip_disk: Option<u32>, cancel: &AtomicBool) -> anyhow::Result<()> {
    if cancel.load(Ordering::Acquire) {
        return Err(strata_blockio::Error::Cancelled.into());
    }

    let mut live_invalidated_guid: Option<[u8; 16]> = None;
    // `IOCTL_STRATA_STORE_CONTROL` requires `FILE_READ_ACCESS | FILE_WRITE_ACCESS`.
    if let Some(client) = KernelCbtClient::open_optional(false)? {
        let info = client.driver_info()?;
        if (info.driver_flags & STRATA_DRV_FLAG_STORE_CONFIGURED) != 0 {
            let after = client
                .store_control(STRATA_STORE_ACTION_INVALIDATE, [0u8; 16])
                .context("invalidating Model 1B CBT store")?;
            if (after.driver_flags & STRATA_DRV_FLAG_PASSTHROUGH) == 0
                && (after.driver_flags & STRATA_DRV_FLAG_STORE_BOUND) != 0
                && after.store_partition_guid != [0u8; 16]
            {
                live_invalidated_guid = Some(after.store_partition_guid);
            }
        }
    }

    let stores = find_cbt_store_partitions(skip_disk, cancel)?;
    let mut by_disk: BTreeMap<u32, Vec<_>> = BTreeMap::new();
    for part in stores {
        if live_invalidated_guid == Some(part.partition_guid) {
            continue;
        }
        by_disk.entry(part.disk_number).or_default().push(part);
    }
    if by_disk.is_empty() {
        return Ok(());
    }

    let zero_page = PageAlignedBuf::new(STRATA_STORE_PAGE_SIZE)
        .context("allocating 4 KiB zero buffer for Model 1B CBT store invalidation")?;
    let page = STRATA_STORE_PAGE_SIZE as u64;

    for (disk_number, parts) in by_disk {
        if cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Cancelled.into());
        }
        let device_path = format!(r"\\.\PhysicalDrive{disk_number}");
        let handle = open_device(
            &device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_ALL,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
        )
        .with_context(|| format!("opening {device_path} to invalidate Model 1B CBT store"))?;
        let disk_size = query_disk_length(&handle, None, &device_path)?;
        let (logical_sector, _) = query_sector_sizes(&handle);
        let sector = u64::from(logical_sector);
        ensure!(
            page.is_multiple_of(sector),
            "{device_path} logical sector size {logical_sector} exceeds {STRATA_STORE_PAGE_SIZE}-byte CBT store header"
        );

        let mut wrote_any = false;
        for part in parts {
            if cancel.load(Ordering::Acquire) {
                return Err(strata_blockio::Error::Cancelled.into());
            }
            let Some((slot_a_rel, slot_b_rel)) = store_slot_header_offsets(part.length_bytes) else {
                continue;
            };
            let slot_a = part
                .start_offset
                .checked_add(slot_a_rel)
                .ok_or_else(|| anyhow::anyhow!("CBT store slot A offset overflow on {device_path}"))?;
            let slot_b = part
                .start_offset
                .checked_add(slot_b_rel)
                .ok_or_else(|| anyhow::anyhow!("CBT store slot B offset overflow on {device_path}"))?;
            ensure!(
                slot_a.is_multiple_of(sector) && slot_b.is_multiple_of(sector),
                "CBT store slot offsets ({slot_a}, {slot_b}) on {device_path} are not aligned to sector size {logical_sector}"
            );
            ensure!(
                slot_a.checked_add(page).is_some_and(|e| e <= disk_size)
                    && slot_b.checked_add(page).is_some_and(|e| e <= disk_size),
                "CBT store slot headers on {device_path} exceed disk size {disk_size}"
            );

            write_aligned(&handle, &device_path, slot_a, &zero_page, STRATA_STORE_PAGE_SIZE)
                .with_context(|| format!("zeroing Model 1B CBT store Slot A on {device_path}@{slot_a}"))?;
            write_aligned(&handle, &device_path, slot_b, &zero_page, STRATA_STORE_PAGE_SIZE)
                .with_context(|| format!("zeroing Model 1B CBT store Slot B on {device_path}@{slot_b}"))?;
            wrote_any = true;
            log::info!(
                "invalidated offline Model 1B CBT store partition on {device_path} (offset={}, length={})",
                part.start_offset,
                part.length_bytes
            );
        }
        if wrote_any {
            flush_file_buffers(&handle, &device_path)
                .with_context(|| format!("flushing {device_path} after Model 1B CBT store invalidation"))?;
        }
    }
    Ok(())
}

// Holds a dedicated `\\.\MesaStrataCbt` handle while restore writes are suppressed so dropping
// without `finish_reset_baseline` triggers driver `EvtFileCleanup` (`STRATA_VOL_FLAG_RESYNC_REQUIRED`).
pub(crate) struct RestoreSuppressionGuard {
    client: KernelCbtClient,
    nt_name: String,
    instance_id: u64,
    finished: bool,
}

impl RestoreSuppressionGuard {
    pub(crate) fn acquire(volume_guid: &str) -> anyhow::Result<Option<Self>> {
        let Some(client) = KernelCbtClient::open_optional(false)? else {
            return Ok(None);
        };
        let info = client.driver_info()?;
        if (info.driver_flags & STRATA_DRV_FLAG_PASSTHROUGH) != 0 {
            return Ok(None);
        }

        let nt_name = KernelCbtClient::resolve_nt_device_name(volume_guid)?;
        let Some(vol) = client.query_volume_optional(&nt_name)? else {
            return Ok(None);
        };
        if (vol.volume_flags & STRATA_VOL_FLAG_TRACKING) == 0 {
            return Ok(None);
        }

        client.ack_epoch(&nt_name, vol.instance_id, 0, STRATA_ACK_SUPPRESS_START)?;
        Ok(Some(Self { client, nt_name, instance_id: vol.instance_id, finished: false }))
    }

    pub(crate) fn finish_reset_baseline(mut self) -> anyhow::Result<()> {
        self.client.ack_epoch(&self.nt_name, self.instance_id, 0, STRATA_ACK_RESET_BASELINE)?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for RestoreSuppressionGuard {
    fn drop(&mut self) {
        if !self.finished {
            log::warn!(
                "restore suppression guard dropped without baseline reset for {}; closing driver handle to fail closed",
                self.nt_name
            );
        }
    }
}
