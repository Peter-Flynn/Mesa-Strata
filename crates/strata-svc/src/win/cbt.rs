// SPDX-License-Identifier: CC0-1.0

//! Windows `strata_drv.sys` (`\\.\MesaStrataCbt`) IOCTL client, restore-suppression guard,
//! and `KernelCbtTracker` implementing `ChangeTracker`.
//!
//! Imports remain strictly within `kernel32.dll` (`CreateFileW`, `DeviceIoControl`,
//! `QueryDosDeviceW`) to keep Session-0 AppContainer static imports clean.

use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;
use std::ptr::{null, null_mut};

use anyhow::{Context, ensure};
use strata_disk::layout::PartitionRole;
use strata_disk::win::probe::probe_disk_layout;
use strata_proto::local::sanitize_bounded;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DEV_NOT_EXIST, ERROR_DEVICE_REMOVED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE, QueryDosDeviceW};

use crate::backup::resolve_disk_selector;
use crate::bitmap::BlockMask;
use crate::cbt_ioctl::{
    IOCTL_STRATA_ACK_EPOCH, IOCTL_STRATA_ARM_SNAPSHOT, IOCTL_STRATA_CHECKIN, IOCTL_STRATA_FREEZE_EPOCH,
    IOCTL_STRATA_GET_DRIVER_INFO, IOCTL_STRATA_QUERY_VOLUME, IOCTL_STRATA_READ_BITMAP, STRATA_ACK_ABORT_MERGE,
    STRATA_ACK_COMMIT, STRATA_ACK_RESET_BASELINE, STRATA_ACK_SUPPRESS_START, STRATA_CBT_ABI_VERSION,
    STRATA_CBT_BLOCK_SIZE, STRATA_CBT_USER_PATH, STRATA_DRV_FLAG_DISABLED_REG, STRATA_DRV_FLAG_PASSTHROUGH,
    STRATA_DRV_FLAG_STRIKE_TRIPPED, STRATA_VOL_FLAG_FROZEN, STRATA_VOL_FLAG_NO_FLUSH_BARRIER, STRATA_VOL_FLAG_OVERFLOW,
    STRATA_VOL_FLAG_RESYNC_REQUIRED, STRATA_VOL_FLAG_SUPPRESSED, STRATA_VOL_FLAG_TRACKING, StrataAckIn, StrataArmIn,
    StrataArmOut, StrataDriverInfoOut, StrataFreezeIn, StrataFreezeOut, StrataReadBitmapIn, StrataVolumeInfoOut,
    StrataVolumeNameIn, cbt_expected_layout, encode_nt_device_name, format_boot_id, format_driver_flags,
    format_volume_flags,
};
use crate::config::{SourceTarget, SvcConfig, normalize_volume};
use crate::ipc::{DriverSummary, DriverVolumeInfo, NAME_MAX, STATE_MAX, SUMMARY_MAX, VOLUME_MAX};
use crate::tracker::{ArmedEpoch, ChangeMap, ChangeTracker, PersistedCbtState};
use crate::win::{
    OwnedHandle, device_io_control, flatten_err, last_win32_error, open_existing_raw, refusals, to_wide, win32_io_error,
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

    fn ioctl_out<In, Out: Default>(
        &self,
        code: u32,
        input: Option<&In>,
        abi_version: impl FnOnce(&Out) -> u32,
        op_name: &str,
    ) -> anyhow::Result<Out> {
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
        .map_err(|(err, _)| anyhow::Error::new(win32_io_error(err)).context(op_name.to_string()))?;
        ensure!(
            returned as usize == size_of::<Out>(),
            "{op_name} returned {returned} bytes, expected {}",
            size_of::<Out>()
        );
        let got_abi = abi_version(&out);
        ensure!(
            got_abi == STRATA_CBT_ABI_VERSION,
            "{op_name} ABI mismatch: driver reported {got_abi}, expected {STRATA_CBT_ABI_VERSION}"
        );
        Ok(out)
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
        match self.ioctl_out(IOCTL_STRATA_QUERY_VOLUME, Some(&input), |o: &StrataVolumeInfoOut| o.abi_version, &op) {
            Ok(info) => Ok(Some(info)),
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::raw_os_error)
                    .is_some_and(|code| is_untracked_volume_error(code as u32)) =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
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

    pub fn begin_restore_suppression(volume_guid: &str) -> anyhow::Result<Option<RestoreSuppressionGuard>> {
        let Some(client) = Self::open_optional(false)? else {
            return Ok(None);
        };
        let info = client.driver_info()?;
        if (info.driver_flags & STRATA_DRV_FLAG_PASSTHROUGH) != 0 {
            return Ok(None);
        }
        let nt_name = Self::resolve_nt_device_name(volume_guid)?;
        let Some(vol) = client.query_volume_optional(&nt_name)? else {
            return Ok(None);
        };
        if (vol.volume_flags & STRATA_VOL_FLAG_TRACKING) == 0 {
            return Ok(None);
        }
        client.ack_epoch(&nt_name, vol.instance_id, 0, STRATA_ACK_SUPPRESS_START)?;
        Ok(Some(RestoreSuppressionGuard { client, nt_name, instance_id: vol.instance_id, finished: false }))
    }
}

/// Holds a dedicated `\\.\MesaStrataCbt` handle while restore writes are suppressed so dropping
/// without `finish_reset_baseline` triggers driver `EvtFileCleanup` (`RESYNC_REQUIRED`).
pub struct RestoreSuppressionGuard {
    client: KernelCbtClient,
    nt_name: String,
    instance_id: u64,
    finished: bool,
}

impl RestoreSuppressionGuard {
    pub fn finish_reset_baseline(mut self) -> anyhow::Result<()> {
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

struct ActiveVolumeCbt {
    nt_name: String,
    instance_id: u64,
    arm_token: u64,
    frozen_epoch_id: Option<u64>,
    can_establish_baseline: bool,
}

struct ActiveDiskPartitionCbt {
    volume_guid: String,
    nt_name: String,
    instance_id: u64,
    arm_token: u64,
    armed_epoch_id: u64,
    frozen: Option<StrataFreezeOut>,
    can_establish_baseline: bool,
}

struct CommittedCursor {
    boot_id: [u8; 16],
    volume_instance_id: u64,
    next_epoch_id: u64,
}

pub struct KernelCbtTracker {
    client: Option<KernelCbtClient>,
    driver_info: Option<StrataDriverInfoOut>,
    expected_prev: Option<PersistedCbtState>,
    expected_partitions: BTreeMap<String, PersistedCbtState>,
    block_size: u32,
    active: Option<ActiveVolumeCbt>,
    disk_active: BTreeMap<String, ActiveDiskPartitionCbt>,
    committed_cursor: Option<CommittedCursor>,
    aborted_next_epoch_id: Option<u64>,
    aborted_partition_epochs: BTreeMap<String, u64>,
}

impl KernelCbtTracker {
    fn open_client() -> (Option<KernelCbtClient>, Option<StrataDriverInfoOut>) {
        match KernelCbtClient::open_optional(false) {
            Ok(Some(c)) => match c.driver_info() {
                Ok(info) if (info.driver_flags & STRATA_DRV_FLAG_PASSTHROUGH) != 0 => {
                    log::warn!(
                        "strata-drv is in passthrough mode (flags={}, strikes={}); falling back to Model 1A full resync",
                        format_driver_flags(info.driver_flags),
                        info.boot_strike_count
                    );
                    (None, None)
                }
                Ok(info) => (Some(c), Some(info)),
                Err(e) => {
                    log::warn!("strata-drv driver_info failed ({e:#}); falling back to Model 1A full resync");
                    (None, None)
                }
            },
            Ok(None) => {
                log::debug!("strata-drv not installed; using Model 1A full resync");
                (None, None)
            }
            Err(e) => {
                log::warn!("failed to open strata-drv ({e:#}); falling back to Model 1A full resync");
                (None, None)
            }
        }
    }

    pub fn open(expected_prev: Option<PersistedCbtState>) -> Self {
        let (client, driver_info) = Self::open_client();
        Self {
            client,
            driver_info,
            expected_prev,
            expected_partitions: BTreeMap::new(),
            block_size: STRATA_CBT_BLOCK_SIZE,
            active: None,
            disk_active: BTreeMap::new(),
            committed_cursor: None,
            aborted_next_epoch_id: None,
            aborted_partition_epochs: BTreeMap::new(),
        }
    }

    pub fn open_disk(expected_partitions: BTreeMap<String, PersistedCbtState>) -> Self {
        let (client, driver_info) = Self::open_client();
        Self {
            client,
            driver_info,
            expected_prev: None,
            expected_partitions,
            block_size: STRATA_CBT_BLOCK_SIZE,
            active: None,
            disk_active: BTreeMap::new(),
            committed_cursor: None,
            aborted_next_epoch_id: None,
            aborted_partition_epochs: BTreeMap::new(),
        }
    }

    pub fn boot_id(&self) -> Option<[u8; 16]> {
        self.driver_info.as_ref().map(|i| i.boot_id)
    }

    pub fn expected_partition_cbt(&self, part_name: &str) -> Option<&PersistedCbtState> {
        self.expected_partitions.get(part_name)
    }

    pub fn aborted_partition_epochs(&self) -> &BTreeMap<String, u64> {
        &self.aborted_partition_epochs
    }

    fn resolve_suitable_volume(&self, volume_guid: &str, label: &str) -> Option<(String, u64)> {
        let client = self.client.as_ref()?;
        let nt_name = match KernelCbtClient::resolve_nt_device_name(volume_guid) {
            Ok(name) => name,
            Err(e) => {
                log::warn!("{label}: failed to resolve NT device name for {volume_guid} ({e:#}); using resync");
                return None;
            }
        };
        let vol = match client.query_volume_optional(&nt_name) {
            Ok(Some(v)) => v,
            Ok(None) => {
                log::info!("{label} ({nt_name}) is not tracked by strata-drv; using resync");
                return None;
            }
            Err(e) => {
                log::warn!("{label}: strata-drv query_volume({nt_name}) failed ({e:#}); using resync");
                return None;
            }
        };
        if (vol.volume_flags & STRATA_VOL_FLAG_TRACKING) == 0
            || (vol.volume_flags & STRATA_VOL_FLAG_SUPPRESSED) != 0
            || vol.block_size != STRATA_CBT_BLOCK_SIZE
        {
            log::warn!(
                "{label} ({nt_name}) unsuitable for CBT tracking (flags={}, block_size={}); using resync",
                format_volume_flags(vol.volume_flags),
                vol.block_size
            );
            return None;
        }
        Some((nt_name, vol.instance_id))
    }

    fn arm_and_validate(
        client: &KernelCbtClient,
        nt_name: &str,
        instance_id: u64,
        label: &str,
    ) -> Option<StrataArmOut> {
        let arm = match client.arm_snapshot(nt_name, instance_id) {
            Ok(a) => a,
            Err(e) => {
                log::warn!("{label}: strata-drv arm_snapshot({nt_name}) failed ({e:#}); using resync");
                return None;
            }
        };
        if (arm.volume_flags & STRATA_VOL_FLAG_TRACKING) == 0
            || (arm.volume_flags & STRATA_VOL_FLAG_SUPPRESSED) != 0
            || arm.arm_token == 0
            || arm.active_epoch_id == 0
        {
            log::warn!(
                "{label}: strata-drv arm_snapshot({nt_name}) reported flags={} arm_token={} epoch={}; aborting arm",
                format_volume_flags(arm.volume_flags),
                arm.arm_token,
                arm.active_epoch_id
            );
            let _ = client.ack_epoch(nt_name, instance_id, 0, STRATA_ACK_ABORT_MERGE);
            return None;
        }
        Some(arm)
    }

    fn validate_freeze(
        freeze: &StrataFreezeOut,
        expected_epoch_id: u64,
        expected_logical_size: Option<u64>,
    ) -> Option<String> {
        let layout_size = expected_logical_size.unwrap_or(freeze.volume_size_bytes);
        let expected_layout = cbt_expected_layout(layout_size);
        if (freeze.epoch_flags & STRATA_VOL_FLAG_TRACKING) == 0
            || (freeze.epoch_flags & STRATA_VOL_FLAG_FROZEN) == 0
            || (freeze.epoch_flags & STRATA_VOL_FLAG_SUPPRESSED) != 0
        {
            Some(format!("invalid frozen flags ({})", format_volume_flags(freeze.epoch_flags)))
        } else if (freeze.epoch_flags & STRATA_VOL_FLAG_NO_FLUSH_BARRIER) != 0 {
            Some("volsnap flush barrier was not observed between ARM and FREEZE (check UpperFilters ordering)".into())
        } else if let Some(logical_size) = expected_logical_size
            && freeze.volume_size_bytes != logical_size
        {
            Some(format!("driver volume size {} != VSS logical_size {logical_size}", freeze.volume_size_bytes))
        } else if freeze.epoch_id == 0 || freeze.epoch_id != expected_epoch_id {
            Some(format!("frozen epoch_id {} != armed epoch_id {expected_epoch_id}", freeze.epoch_id))
        } else if expected_layout != Some((freeze.block_count, freeze.bitmap_bytes)) {
            Some(format!(
                "driver bitmap geometry ({} blocks, {} bytes) mismatches expected {expected_layout:?}",
                freeze.block_count, freeze.bitmap_bytes
            ))
        } else {
            None
        }
    }

    fn freeze_and_validate(
        client: &KernelCbtClient,
        nt_name: &str,
        instance_id: u64,
        arm_token: u64,
        expected_epoch_id: u64,
        expected_logical_size: Option<u64>,
        label: &str,
    ) -> Option<StrataFreezeOut> {
        let freeze = match client.freeze_epoch(nt_name, instance_id, arm_token) {
            Ok(f) => f,
            Err(e) => {
                log::warn!("{label}: strata-drv freeze_epoch({nt_name}) failed ({e:#}); falling back to resync");
                let _ = client.ack_epoch(nt_name, instance_id, 0, STRATA_ACK_ABORT_MERGE);
                return None;
            }
        };
        if let Some(reason) = Self::validate_freeze(&freeze, expected_epoch_id, expected_logical_size) {
            log::warn!("{label} ({nt_name}): CBT baseline invalid ({reason}); falling back to resync");
            let _ = client.ack_epoch(nt_name, instance_id, freeze.epoch_id, STRATA_ACK_ABORT_MERGE);
            return None;
        }
        Some(freeze)
    }

    fn resync_reason(
        freeze: &StrataFreezeOut,
        boot_id: [u8; 16],
        instance_id: u64,
        expected_prev: Option<&PersistedCbtState>,
    ) -> Option<String> {
        if (freeze.epoch_flags & STRATA_VOL_FLAG_OVERFLOW) != 0 {
            Some("driver reported OVERFLOW".into())
        } else if (freeze.epoch_flags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0 {
            Some("driver reported RESYNC_REQUIRED (cold boot or resize)".into())
        } else {
            match expected_prev {
                None => Some("no persisted CBT baseline cursor".into()),
                Some(prev) => prev.mismatch_reason(boot_id, instance_id, freeze.epoch_id),
            }
        }
    }

    fn aborted_epoch_advance(
        abort_ok: bool,
        can_establish_baseline: bool,
        frozen_id: Option<u64>,
        driver_info: Option<&StrataDriverInfoOut>,
        instance_id: u64,
        expected_prev: Option<&PersistedCbtState>,
    ) -> Option<u64> {
        // Advance `next_epoch_id` only when `FREEZE_EPOCH` passed all baseline-validity checks
        // and `ABORT_MERGE` cleanly merged the frozen epoch back into live tracking.
        if abort_ok
            && can_establish_baseline
            && let (Some(fid), Some(info), Some(prev)) = (frozen_id, driver_info, expected_prev)
            && fid > 0
            && prev.mismatch_reason(info.boot_id, instance_id, fid).is_none()
        {
            Some(fid.saturating_add(1))
        } else {
            None
        }
    }

    pub fn arm_disk_partitions(&mut self, partitions: &[(&str, &str)]) {
        let _ = self.abort_disk_best_effort();
        self.aborted_partition_epochs.clear();

        if self.client.is_none() || self.driver_info.is_none() {
            return;
        }

        for &(part_name, vol_guid) in partitions {
            let label = format!("partition {part_name}");
            let Some((nt_name, instance_id)) = self.resolve_suitable_volume(vol_guid, &label) else {
                continue;
            };
            let client = self.client.as_ref().expect("checked Some");
            let Some(arm) = Self::arm_and_validate(client, &nt_name, instance_id, &label) else {
                continue;
            };

            self.disk_active.insert(
                part_name.to_string(),
                ActiveDiskPartitionCbt {
                    volume_guid: vol_guid.to_ascii_lowercase(),
                    nt_name,
                    instance_id,
                    arm_token: arm.arm_token,
                    armed_epoch_id: arm.active_epoch_id,
                    frozen: None,
                    can_establish_baseline: false,
                },
            );
        }
    }

    pub fn freeze_disk_partitions(&mut self, snapshotted_guids: &BTreeSet<String>) {
        let Some(client) = &self.client else {
            self.disk_active.clear();
            return;
        };
        let snap_lower: BTreeSet<String> = snapshotted_guids.iter().map(|s| s.to_ascii_lowercase()).collect();
        let armed = std::mem::take(&mut self.disk_active);
        let mut frozen_map = BTreeMap::new();

        for (part_name, mut act) in armed {
            if !snap_lower.contains(&act.volume_guid) {
                let _ = client.ack_epoch(&act.nt_name, act.instance_id, 0, STRATA_ACK_ABORT_MERGE);
                continue;
            }
            let label = format!("partition {part_name}");
            let Some(freeze) = Self::freeze_and_validate(
                client,
                &act.nt_name,
                act.instance_id,
                act.arm_token,
                act.armed_epoch_id,
                None,
                &label,
            ) else {
                continue;
            };

            act.frozen = Some(freeze);
            act.can_establish_baseline = true;
            frozen_map.insert(part_name, act);
        }

        self.disk_active = frozen_map;
    }

    pub fn dirty_bitmap_for(
        &mut self,
        part_name: &str,
        logical_size: u64,
        block_size: u32,
        allocated: BlockMask,
    ) -> anyhow::Result<ChangeMap> {
        let (Some(client), Some(info)) = (&self.client, &self.driver_info) else {
            return Ok(Self::resync_map(allocated));
        };
        let Some(act) = self.disk_active.get(part_name) else {
            return Ok(Self::resync_map(allocated));
        };
        let Some(freeze) = act.frozen else {
            return Ok(Self::resync_map(allocated));
        };

        if let Some(reason) = Self::validate_freeze(&freeze, freeze.epoch_id, Some(logical_size)) {
            log::warn!("partition {part_name} ({}): {reason}; abort-merging and resyncing", act.nt_name);
            if let Some(removed) = self.disk_active.remove(part_name) {
                let _ = client.ack_epoch(
                    &removed.nt_name,
                    removed.instance_id,
                    removed.frozen.map_or(0, |f| f.epoch_id),
                    STRATA_ACK_ABORT_MERGE,
                );
            }
            return Ok(Self::resync_map(allocated));
        }

        if let Some(reason) =
            Self::resync_reason(&freeze, info.boot_id, act.instance_id, self.expected_partitions.get(part_name))
        {
            log::info!(
                "partition {part_name} ({}): {reason}; running Model 1A resync and establishing baseline",
                act.nt_name
            );
            return Ok(Self::resync_map(allocated));
        }

        let raw_bitmap = match client.read_bitmap(&act.nt_name, act.instance_id, freeze.epoch_id, freeze.bitmap_bytes) {
            Ok(b) => b,
            Err(e) => {
                log::warn!(
                    "partition {part_name}: strata-drv read_bitmap({}) failed ({e:#}); falling back to resync",
                    act.nt_name
                );
                if let Some(removed) = self.disk_active.remove(part_name) {
                    let _ = client.ack_epoch(
                        &removed.nt_name,
                        removed.instance_id,
                        removed.frozen.map_or(0, |f| f.epoch_id),
                        STRATA_ACK_ABORT_MERGE,
                    );
                }
                return Ok(Self::resync_map(allocated));
            }
        };

        let dirty_blocks = BlockMask::from_cbt_64k_bytes(&raw_bitmap, logical_size, block_size);
        Ok(ChangeMap { dirty_blocks, allocated_blocks: Some(allocated), full_resync: false })
    }

    pub fn ack_commit_disk(&mut self, new_gen: u64, head_snapshot: &str) -> BTreeMap<String, PersistedCbtState> {
        let active = std::mem::take(&mut self.disk_active);
        self.aborted_partition_epochs.clear();
        let mut out = BTreeMap::new();
        let (Some(client), Some(info)) = (&self.client, &self.driver_info) else {
            return out;
        };

        for (part_name, act) in active {
            let Some(freeze) = act.frozen else {
                let _ = client.ack_epoch(&act.nt_name, act.instance_id, 0, STRATA_ACK_ABORT_MERGE);
                continue;
            };
            if !act.can_establish_baseline || new_gen == 0 || head_snapshot.is_empty() {
                let _ = client.ack_epoch(&act.nt_name, act.instance_id, freeze.epoch_id, STRATA_ACK_ABORT_MERGE);
                continue;
            }
            match client.ack_epoch(&act.nt_name, act.instance_id, freeze.epoch_id, STRATA_ACK_COMMIT) {
                Ok(()) => {
                    out.insert(
                        part_name,
                        PersistedCbtState {
                            boot_id: info.boot_id,
                            volume_instance_id: act.instance_id,
                            server_gen: new_gen,
                            head_snapshot: Some(head_snapshot.to_string()),
                            next_epoch_id: freeze.epoch_id.saturating_add(1),
                        },
                    );
                }
                Err(e) => {
                    log::warn!(
                        "partition {part_name}: strata-drv ACK_COMMIT failed for {} after server commit ({e:#}); next backup will resync",
                        act.nt_name
                    );
                    let _ = client.ack_epoch(&act.nt_name, act.instance_id, freeze.epoch_id, STRATA_ACK_ABORT_MERGE);
                }
            }
        }
        out
    }

    pub fn abort_disk_best_effort(&mut self) -> BTreeMap<String, u64> {
        let active = std::mem::take(&mut self.disk_active);
        if let Some(client) = &self.client {
            for (part_name, act) in active {
                let frozen_id = act.frozen.map(|f| f.epoch_id);
                let res =
                    client.ack_epoch(&act.nt_name, act.instance_id, frozen_id.unwrap_or(0), STRATA_ACK_ABORT_MERGE);
                if let Some(next_id) = Self::aborted_epoch_advance(
                    res.is_ok(),
                    act.can_establish_baseline,
                    frozen_id,
                    self.driver_info.as_ref(),
                    act.instance_id,
                    self.expected_partitions.get(&part_name),
                ) {
                    self.aborted_partition_epochs.insert(part_name, next_id);
                }
            }
        }
        self.aborted_partition_epochs.clone()
    }

    fn abort_active_best_effort(&mut self) {
        if let (Some(client), Some(act)) = (&self.client, self.active.take()) {
            let res = client.ack_epoch(
                &act.nt_name,
                act.instance_id,
                act.frozen_epoch_id.unwrap_or(0),
                STRATA_ACK_ABORT_MERGE,
            );
            if let Some(next_id) = Self::aborted_epoch_advance(
                res.is_ok(),
                act.can_establish_baseline,
                act.frozen_epoch_id,
                self.driver_info.as_ref(),
                act.instance_id,
                self.expected_prev.as_ref(),
            ) {
                self.aborted_next_epoch_id = Some(next_id);
            }
        }
    }

    fn resync_map(allocated: BlockMask) -> ChangeMap {
        ChangeMap { dirty_blocks: allocated, allocated_blocks: None, full_resync: true }
    }
}

impl ChangeTracker for KernelCbtTracker {
    fn prepare_volume(&mut self, volume: &str, block_size: u32) -> anyhow::Result<()> {
        self.abort_active_best_effort();
        self.committed_cursor = None;
        self.aborted_next_epoch_id = None;
        self.block_size = block_size;

        let label = format!("volume {volume}");
        let Some((nt_name, instance_id)) = self.resolve_suitable_volume(volume, &label) else {
            return Ok(());
        };

        self.active = Some(ActiveVolumeCbt {
            nt_name,
            instance_id,
            arm_token: 0,
            frozen_epoch_id: None,
            can_establish_baseline: false,
        });
        Ok(())
    }

    fn arm_snapshot(&mut self, volume: &str) -> anyhow::Result<ArmedEpoch> {
        let (Some(client), Some(act)) = (&self.client, self.active.as_mut()) else {
            return Ok(ArmedEpoch { epoch_id: 0 });
        };
        let label = format!("volume {volume}");
        let Some(arm) = Self::arm_and_validate(client, &act.nt_name, act.instance_id, &label) else {
            self.active = None;
            return Ok(ArmedEpoch { epoch_id: 0 });
        };
        act.arm_token = arm.arm_token;
        Ok(ArmedEpoch { epoch_id: arm.active_epoch_id })
    }

    fn dirty_bitmap(
        &mut self,
        volume: &str,
        epoch: ArmedEpoch,
        logical_size: u64,
        allocated: BlockMask,
    ) -> anyhow::Result<ChangeMap> {
        if epoch.epoch_id == 0 || self.client.is_none() || self.driver_info.is_none() || self.active.is_none() {
            return Ok(Self::resync_map(allocated));
        }

        let (nt_name, instance_id, arm_token) = {
            let act = self.active.as_ref().expect("checked Some");
            (act.nt_name.clone(), act.instance_id, act.arm_token)
        };
        let boot_id = self.driver_info.as_ref().expect("checked Some").boot_id;
        let label = format!("volume {volume}");

        let Some(freeze) = Self::freeze_and_validate(
            self.client.as_ref().expect("checked Some"),
            &nt_name,
            instance_id,
            arm_token,
            epoch.epoch_id,
            Some(logical_size),
            &label,
        ) else {
            self.active = None;
            return Ok(Self::resync_map(allocated));
        };

        // Driver tracked cleanly across the VSS flush barrier for `logical_size`; `ACK_COMMIT`
        // after server commit establishes a clean baseline even when this run performs a resync.
        if let Some(act) = self.active.as_mut() {
            act.frozen_epoch_id = Some(freeze.epoch_id);
            act.can_establish_baseline = true;
        }

        if let Some(reason) = Self::resync_reason(&freeze, boot_id, instance_id, self.expected_prev.as_ref()) {
            log::info!("strata-drv CBT for {nt_name}: {reason}; running Model 1A resync and establishing baseline");
            return Ok(Self::resync_map(allocated));
        }

        let raw_bitmap = match self.client.as_ref().expect("checked Some").read_bitmap(
            &nt_name,
            instance_id,
            freeze.epoch_id,
            freeze.bitmap_bytes,
        ) {
            Ok(b) => b,
            Err(e) => {
                log::warn!("strata-drv read_bitmap({nt_name}) failed ({e:#}); falling back to full resync");
                self.abort_active_best_effort();
                return Ok(Self::resync_map(allocated));
            }
        };

        let dirty_blocks = BlockMask::from_cbt_64k_bytes(&raw_bitmap, logical_size, self.block_size);
        Ok(ChangeMap { dirty_blocks, allocated_blocks: Some(allocated), full_resync: false })
    }

    fn ack_commit(&mut self, _volume: &str, epoch: ArmedEpoch) -> anyhow::Result<()> {
        let Some(act) = self.active.take() else {
            return Ok(());
        };
        let (Some(client), Some(info)) = (&self.client, &self.driver_info) else {
            return Ok(());
        };
        let frozen_id = match act.frozen_epoch_id {
            Some(id) if act.can_establish_baseline && id == epoch.epoch_id => id,
            other => {
                if act.can_establish_baseline
                    && let Some(id) = other
                {
                    log::warn!(
                        "strata-drv ack_commit epoch mismatch for {} (expected {id}, got {}); abort-merging",
                        act.nt_name,
                        epoch.epoch_id
                    );
                }
                let _ = client.ack_epoch(&act.nt_name, act.instance_id, other.unwrap_or(0), STRATA_ACK_ABORT_MERGE);
                return Ok(());
            }
        };

        match client.ack_epoch(&act.nt_name, act.instance_id, frozen_id, STRATA_ACK_COMMIT) {
            Ok(()) => {
                self.aborted_next_epoch_id = None;
                self.committed_cursor = Some(CommittedCursor {
                    boot_id: info.boot_id,
                    volume_instance_id: act.instance_id,
                    next_epoch_id: frozen_id.saturating_add(1),
                });
            }
            Err(e) => {
                // Server already committed this backup; omit the cursor so the next run self-heals via resync.
                log::warn!(
                    "strata-drv ACK_COMMIT failed for {} after server commit ({e:#}); next backup will resync",
                    act.nt_name
                );
                let _ = client.ack_epoch(&act.nt_name, act.instance_id, frozen_id, STRATA_ACK_ABORT_MERGE);
            }
        }
        Ok(())
    }

    fn abort_snapshot(&mut self, _volume: &str, _epoch: ArmedEpoch) {
        self.abort_active_best_effort();
    }

    fn expected_cbt_state(&self) -> Option<&PersistedCbtState> {
        self.expected_prev.as_ref()
    }

    fn cbt_cursor(&self, committed_server_gen: u64, committed_snapshot: &str) -> Option<PersistedCbtState> {
        if committed_server_gen == 0 || committed_snapshot.is_empty() {
            return None;
        }
        self.committed_cursor.as_ref().map(|c| PersistedCbtState {
            boot_id: c.boot_id,
            volume_instance_id: c.volume_instance_id,
            server_gen: committed_server_gen,
            head_snapshot: Some(committed_snapshot.to_string()),
            next_epoch_id: c.next_epoch_id,
        })
    }

    fn aborted_next_epoch_id(&self) -> Option<u64> {
        self.aborted_next_epoch_id
    }
}

impl Drop for KernelCbtTracker {
    fn drop(&mut self) {
        self.abort_active_best_effort();
        let _ = self.abort_disk_best_effort();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverVolumeRow {
    pub info: DriverVolumeInfo,
    pub nt_device: Option<String>,
    pub queried: bool,
    pub flags_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverStatusReport {
    pub summary: DriverSummary,
    pub volumes: Vec<DriverVolumeRow>,
    pub raw_info: Option<StrataDriverInfoOut>,
    pub access_denied: bool,
}

fn passthrough_note(driver_flags: u32) -> Option<String> {
    if (driver_flags & STRATA_DRV_FLAG_PASSTHROUGH) == 0 {
        return None;
    }
    let mut notes = Vec::new();
    if (driver_flags & STRATA_DRV_FLAG_DISABLED_REG) != 0 {
        notes.push("DisableTracking=1 in registry (clear to 0 and reboot to re-enable)");
    }
    if (driver_flags & STRATA_DRV_FLAG_STRIKE_TRIPPED) != 0 {
        notes.push("3-strike boot guard tripped (start MesaStrata to reset BootStrikeCount, then reboot)");
    }
    let note = if notes.is_empty() {
        "passthrough active; backups will use Model 1A full resync".to_string()
    } else {
        notes.join("; ")
    };
    Some(sanitize_bounded(&note, SUMMARY_MAX))
}

fn classify_volume_state(driver_flags: u32, volume_flags: u32) -> &'static str {
    if (driver_flags & STRATA_DRV_FLAG_PASSTHROUGH) != 0 {
        "passthrough"
    } else if (volume_flags & STRATA_VOL_FLAG_OVERFLOW) != 0 {
        "overflow"
    } else if (volume_flags & STRATA_VOL_FLAG_NO_FLUSH_BARRIER) != 0 {
        "no-flush-barrier"
    } else if (volume_flags & STRATA_VOL_FLAG_SUPPRESSED) != 0 {
        "suppressed"
    } else if (volume_flags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0 {
        "resync-required"
    } else if (volume_flags & STRATA_VOL_FLAG_TRACKING) != 0 {
        "tracking"
    } else {
        "idle"
    }
}

fn make_error_row(
    source: &str,
    partition: Option<&str>,
    volume_display: &str,
    nt_device: Option<String>,
    state: &str,
    flags_text: String,
) -> DriverVolumeRow {
    DriverVolumeRow {
        info: DriverVolumeInfo {
            source: sanitize_bounded(source, NAME_MAX),
            partition: partition.map(|p| sanitize_bounded(p, NAME_MAX)),
            volume: sanitize_bounded(volume_display, VOLUME_MAX),
            state: sanitize_bounded(state, STATE_MAX),
            instance_id: 0,
            block_count: 0,
            epoch_id: 0,
            flush_seq: 0,
            size_bytes: 0,
        },
        nt_device,
        queried: false,
        flags_text,
    }
}

fn query_driver_volume_row(
    client: &KernelCbtClient,
    driver_flags: u32,
    source: &str,
    partition: Option<&str>,
    target_display: &str,
    vol_ref: &str,
) -> DriverVolumeRow {
    let guid_res = refusals::resolve_volume_guid(vol_ref)
        .or_else(|e| normalize_volume(vol_ref).ok().filter(|v| v.starts_with(r"\\?\Volume{")).ok_or(e));
    let nt_name = match guid_res.and_then(|guid| KernelCbtClient::resolve_nt_device_name(&guid)) {
        Ok(n) => n,
        Err(e) => {
            return make_error_row(
                source,
                partition,
                target_display,
                None,
                "error",
                format!("resolve-error: {}", flatten_err(&e)),
            );
        }
    };
    match client.query_volume_optional(&nt_name) {
        Ok(Some(v)) => {
            let vstate = classify_volume_state(driver_flags, v.volume_flags);
            DriverVolumeRow {
                info: DriverVolumeInfo {
                    source: sanitize_bounded(source, NAME_MAX),
                    partition: partition.map(|p| sanitize_bounded(p, NAME_MAX)),
                    volume: sanitize_bounded(target_display, VOLUME_MAX),
                    state: sanitize_bounded(vstate, STATE_MAX),
                    instance_id: v.instance_id,
                    block_count: v.block_count,
                    epoch_id: v.current_epoch_id,
                    flush_seq: v.volsnap_flush_seq,
                    size_bytes: v.volume_size_bytes,
                },
                nt_device: Some(nt_name),
                queried: true,
                flags_text: format_volume_flags(v.volume_flags),
            }
        }
        Ok(None) => make_error_row(source, partition, target_display, Some(nt_name), "not-tracked", "-".into()),
        Err(e) => make_error_row(
            source,
            partition,
            target_display,
            Some(nt_name),
            "error",
            format!("query-error: {}", flatten_err(&e)),
        ),
    }
}

pub fn query_driver_status_report(cfg: Option<&SvcConfig>) -> DriverStatusReport {
    let client = match KernelCbtClient::open_optional(true) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return DriverStatusReport {
                summary: DriverSummary {
                    available: false,
                    version: 0,
                    boot_id: None,
                    strike_count: 0,
                    disable_tracking: false,
                    error: None,
                },
                volumes: Vec::new(),
                raw_info: None,
                access_denied: false,
            };
        }
        Err(e) => {
            let access_denied = e
                .chain()
                .find_map(|c| c.downcast_ref::<std::io::Error>())
                .is_some_and(|ioe| ioe.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32));
            return DriverStatusReport {
                summary: DriverSummary {
                    available: false,
                    version: 0,
                    boot_id: None,
                    strike_count: 0,
                    disable_tracking: false,
                    error: Some(sanitize_bounded(&flatten_err(&e), SUMMARY_MAX)),
                },
                volumes: Vec::new(),
                raw_info: None,
                access_denied,
            };
        }
    };

    let info = match client.driver_info() {
        Ok(i) => i,
        Err(e) => {
            return DriverStatusReport {
                summary: DriverSummary {
                    available: false,
                    version: 0,
                    boot_id: None,
                    strike_count: 0,
                    disable_tracking: false,
                    error: Some(sanitize_bounded(&flatten_err(&e), SUMMARY_MAX)),
                },
                volumes: Vec::new(),
                raw_info: None,
                access_denied: false,
            };
        }
    };

    let summary = DriverSummary {
        available: true,
        version: info.abi_version,
        boot_id: Some(format_boot_id(&info.boot_id)),
        strike_count: info.boot_strike_count,
        disable_tracking: (info.driver_flags & STRATA_DRV_FLAG_DISABLED_REG) != 0,
        error: passthrough_note(info.driver_flags),
    };

    let mut volumes = Vec::new();
    if let Some(cfg) = cfg {
        for (name, src) in &cfg.sources {
            match src.target() {
                Ok(SourceTarget::Volume(vol)) => {
                    let target_display = normalize_volume(vol).unwrap_or_else(|_| vol.to_string());
                    volumes.push(query_driver_volume_row(&client, info.driver_flags, name, None, &target_display, vol));
                }
                Ok(SourceTarget::Disk(sel)) => {
                    let disk_display = src.status_target();
                    let probed =
                        resolve_disk_selector(sel).and_then(|(disk_num, is_sys)| probe_disk_layout(disk_num, is_sys));
                    let probed = match probed {
                        Ok(p) => p,
                        Err(e) => {
                            volumes.push(make_error_row(
                                name,
                                None,
                                &disk_display,
                                None,
                                "error",
                                format!("probe-error: {}", flatten_err(&e)),
                            ));
                            continue;
                        }
                    };
                    let mut emitted = false;
                    for part in &probed.layout.partitions {
                        let is_cbt_fs = part
                            .filesystem
                            .as_deref()
                            .is_some_and(|f| f.eq_ignore_ascii_case("NTFS") || f.eq_ignore_ascii_case("ReFS"))
                            || part.role == PartitionRole::WindowsOs;
                        let Some(vol_guid) = part.backup_volume_guid.as_deref().filter(|_| is_cbt_fs) else {
                            continue;
                        };
                        emitted = true;
                        let mount_display = probed
                            .volumes
                            .iter()
                            .find(|v| v.volume_guid.eq_ignore_ascii_case(vol_guid))
                            .and_then(|v| v.mount_points.first())
                            .cloned()
                            .unwrap_or_else(|| part.part_name.clone());
                        volumes.push(query_driver_volume_row(
                            &client,
                            info.driver_flags,
                            name,
                            Some(&part.part_name),
                            &mount_display,
                            vol_guid,
                        ));
                    }
                    if !emitted {
                        volumes.push(make_error_row(
                            name,
                            None,
                            &disk_display,
                            None,
                            "resync-only",
                            "no NTFS/ReFS partitions".into(),
                        ));
                    }
                }
                Err(e) => {
                    volumes.push(make_error_row(
                        name,
                        None,
                        "-",
                        None,
                        "error",
                        format!("config-error: {}", flatten_err(&e)),
                    ));
                }
            }
        }
    }

    DriverStatusReport { summary, volumes, raw_info: Some(info), access_denied: false }
}

pub fn query_driver_status(cfg: Option<&SvcConfig>) -> (DriverSummary, Vec<DriverVolumeInfo>) {
    let report = query_driver_status_report(cfg);
    (report.summary, report.volumes.into_iter().map(|r| r.info).collect())
}
