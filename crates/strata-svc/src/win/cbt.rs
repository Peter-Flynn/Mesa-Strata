// SPDX-License-Identifier: CC0-1.0

//! Windows `strata_drv.sys` (`\\.\MesaStrataCbt`) IOCTL client, restore-suppression guard,
//! and `VolumeCbtHub` driver capture adapters.
//!
//! Imports remain strictly within `kernel32.dll` (`CreateFileW`, `DeviceIoControl`,
//! `QueryDosDeviceW`) to keep Session-0 AppContainer static imports clean.

use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;
use std::path::Path;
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
use crate::cbt_hub::{
    ArmInfo, CaptureLease, CbtVolumeDriver, FreezeInfo, MultiCaptureTarget, SubscriberId, VolumeCbtHub,
    canonical_volume_key,
};
use crate::cbt_ioctl::{
    IOCTL_STRATA_ACK_EPOCH, IOCTL_STRATA_ARM_SNAPSHOT, IOCTL_STRATA_CHECKIN, IOCTL_STRATA_FREEZE_EPOCH,
    IOCTL_STRATA_GET_DRIVER_INFO, IOCTL_STRATA_QUERY_VOLUME, IOCTL_STRATA_READ_BITMAP, STRATA_ACK_ABORT_MERGE,
    STRATA_ACK_COMMIT, STRATA_ACK_RESET_BASELINE, STRATA_ACK_SUPPRESS_START, STRATA_CBT_ABI_VERSION,
    STRATA_CBT_BLOCK_SIZE, STRATA_CBT_USER_PATH, STRATA_DRV_FLAG_DISABLED_REG, STRATA_DRV_FLAG_PASSTHROUGH,
    STRATA_DRV_FLAG_STRIKE_TRIPPED, STRATA_VOL_FLAG_NO_FLUSH_BARRIER, STRATA_VOL_FLAG_OVERFLOW,
    STRATA_VOL_FLAG_RESYNC_REQUIRED, STRATA_VOL_FLAG_SUPPRESSED, STRATA_VOL_FLAG_TRACKING, StrataAckIn, StrataArmIn,
    StrataArmOut, StrataDriverInfoOut, StrataFreezeIn, StrataFreezeOut, StrataReadBitmapIn, StrataVolumeInfoOut,
    StrataVolumeNameIn, encode_nt_device_name, format_boot_id, format_driver_flags, format_volume_flags,
};
use crate::config::{SourceTarget, SvcConfig, normalize_volume};
use crate::ipc::{DriverSummary, DriverVolumeInfo, NAME_MAX, STATE_MAX, SUMMARY_MAX, VOLUME_MAX};
use crate::tracker::PersistedCbtState;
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

struct KernelCbtDriver {
    client: KernelCbtClient,
    driver_info: StrataDriverInfoOut,
    // Canonical lowercase PDO NT name -> (original NT name, driver instance_id).
    volumes: BTreeMap<String, (String, u64)>,
}

impl KernelCbtDriver {
    fn open() -> Option<Self> {
        match KernelCbtClient::open_optional(false) {
            Ok(Some(client)) => match client.driver_info() {
                Ok(info) if (info.driver_flags & STRATA_DRV_FLAG_PASSTHROUGH) != 0 => {
                    log::warn!(
                        "strata-drv is in passthrough mode (flags={}, strikes={}); falling back to Model 1A full resync",
                        format_driver_flags(info.driver_flags),
                        info.boot_strike_count
                    );
                    None
                }
                Ok(driver_info) => Some(Self { client, driver_info, volumes: BTreeMap::new() }),
                Err(e) => {
                    log::warn!("strata-drv driver_info failed ({e:#}); falling back to Model 1A full resync");
                    None
                }
            },
            Ok(None) => {
                log::debug!("strata-drv not installed; using Model 1A full resync");
                None
            }
            Err(e) => {
                log::warn!("failed to open strata-drv ({e:#}); falling back to Model 1A full resync");
                None
            }
        }
    }

    fn register_volume(&mut self, volume_guid: &str, label: &str) -> Option<String> {
        let nt_name = match KernelCbtClient::resolve_nt_device_name(volume_guid) {
            Ok(name) => name,
            Err(e) => {
                log::warn!("{label}: failed to resolve NT device name for {volume_guid} ({e:#}); using resync");
                return None;
            }
        };
        let vol = match self.client.query_volume_optional(&nt_name) {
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
        let canon = canonical_volume_key(&nt_name);
        self.volumes.insert(canon.clone(), (nt_name, vol.instance_id));
        Some(canon)
    }
}

impl CbtVolumeDriver for KernelCbtDriver {
    fn boot_id(&self) -> [u8; 16] {
        self.driver_info.boot_id
    }

    fn arm_snapshot(&self, volume_key: &str) -> Option<ArmInfo> {
        let (nt_name, instance_id) = self.volumes.get(volume_key)?;
        match self.client.arm_snapshot(nt_name, *instance_id) {
            Ok(arm) => Some(ArmInfo {
                instance_id: *instance_id,
                arm_token: arm.arm_token,
                active_epoch_id: arm.active_epoch_id,
                volume_flags: arm.volume_flags,
            }),
            Err(e) => {
                log::warn!("strata-drv arm_snapshot({nt_name}) failed ({e:#}); using resync");
                None
            }
        }
    }

    fn freeze_epoch(&self, volume_key: &str, instance_id: u64, arm_token: u64) -> Option<FreezeInfo> {
        let (nt_name, _) = self.volumes.get(volume_key)?;
        match self.client.freeze_epoch(nt_name, instance_id, arm_token) {
            Ok(f) => Some(FreezeInfo {
                epoch_id: f.epoch_id,
                epoch_flags: f.epoch_flags,
                volume_size_bytes: f.volume_size_bytes,
                block_count: f.block_count,
                bitmap_bytes: f.bitmap_bytes,
            }),
            Err(e) => {
                log::warn!("strata-drv freeze_epoch({nt_name}) failed ({e:#}); using resync");
                None
            }
        }
    }

    fn read_bitmap(&self, volume_key: &str, instance_id: u64, epoch_id: u64, bitmap_bytes: u64) -> Option<Vec<u8>> {
        let (nt_name, _) = self.volumes.get(volume_key)?;
        match self.client.read_bitmap(nt_name, instance_id, epoch_id, bitmap_bytes) {
            Ok(raw) => Some(raw),
            Err(e) => {
                log::warn!("strata-drv read_bitmap({nt_name}) failed ({e:#}); using resync");
                None
            }
        }
    }

    fn ack_commit(&self, volume_key: &str, instance_id: u64, epoch_id: u64) -> bool {
        let Some((nt_name, _)) = self.volumes.get(volume_key) else {
            return false;
        };
        if let Err(e) = self.client.ack_epoch(nt_name, instance_id, epoch_id, STRATA_ACK_COMMIT) {
            log::warn!("strata-drv ACK_COMMIT({nt_name}, epoch={epoch_id}) failed ({e:#})");
            return false;
        }
        true
    }

    fn abort_merge(&self, volume_key: &str, instance_id: u64, epoch_id: u64) -> bool {
        let Some((nt_name, _)) = self.volumes.get(volume_key) else {
            return false;
        };
        self.client.ack_epoch(nt_name, instance_id, epoch_id, STRATA_ACK_ABORT_MERGE).is_ok()
    }
}

pub fn capture_volume_with_hub<Snap, F>(
    hub: &VolumeCbtHub,
    volume_guid: &str,
    subscriber: SubscriberId,
    persisted: Option<&PersistedCbtState>,
    label: &str,
    take_snapshot: F,
) -> anyhow::Result<(Snap, Option<CaptureLease>)>
where
    F: FnOnce() -> anyhow::Result<Snap>,
{
    let mut driver = KernelCbtDriver::open();
    let tracked_key = driver.as_mut().and_then(|d| d.register_volume(volume_guid, label));
    match tracked_key {
        Some(canon_key) => {
            hub.capture_single_volume(driver.as_ref(), &canon_key, subscriber, persisted, label, take_snapshot)
        }
        None => {
            let fallback_key = canonical_volume_key(volume_guid);
            hub.capture_single_volume(
                None::<&KernelCbtDriver>,
                &fallback_key,
                subscriber,
                persisted,
                label,
                take_snapshot,
            )
        }
    }
}

pub type DiskCaptureResult<Snap> = (Snap, BTreeMap<String, CaptureLease>, Option<[u8; 16]>);

pub fn capture_disk_with_hub<Snap, F>(
    hub: &VolumeCbtHub,
    source_name: &str,
    cbt_targets: &[(&str, &str)],
    persisted_partitions: &BTreeMap<String, PersistedCbtState>,
    take_snapshot: F,
) -> anyhow::Result<DiskCaptureResult<Snap>>
where
    F: FnOnce() -> anyhow::Result<(Snap, BTreeSet<String>)>,
{
    let mut driver = KernelCbtDriver::open();
    let boot_id = driver.as_ref().map(|d| d.driver_info.boot_id);
    let targets: Vec<MultiCaptureTarget<'_>> = cbt_targets
        .iter()
        .map(|&(part_name, vol_guid)| {
            let label = format!("partition {part_name}");
            let volume_key = driver
                .as_mut()
                .and_then(|d| d.register_volume(vol_guid, &label))
                .or_else(|| Some(canonical_volume_key(vol_guid)));
            MultiCaptureTarget {
                part_name,
                volume_key,
                subscriber: SubscriberId::partition(source_name, part_name),
                persisted: persisted_partitions.get(part_name),
            }
        })
        .collect();
    let (snap, leases) = hub.capture_multi_volume(driver.as_ref(), &targets, take_snapshot)?;
    Ok((snap, leases, boot_id))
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
                Ok(SourceTarget::File(path)) => {
                    let target_display = src.status_target();
                    match crate::win::file::resolve_file_hosting_volume(Path::new(path)) {
                        Ok(resolved) => {
                            volumes.push(query_driver_volume_row(
                                &client,
                                info.driver_flags,
                                name,
                                None,
                                &target_display,
                                &resolved.hosting_vol_guid,
                            ));
                        }
                        Err(e) => {
                            volumes.push(make_error_row(
                                name,
                                None,
                                &target_display,
                                None,
                                "error",
                                format!("resolve-error: {}", flatten_err(&e)),
                            ));
                        }
                    }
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
