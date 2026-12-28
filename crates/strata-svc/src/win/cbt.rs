// SPDX-License-Identifier: CC0-1.0

//! Windows `strata_drv.sys` (`\\.\MesaStrataCbt`) IOCTL client, Model 1B store management,
//! restore-suppression guard, and `VolumeCbtHub` driver capture adapters.
//!
//! Direct Win32 calls remain within non-GUI system DLLs so `strata-svc.exe` and `strata-cli.exe`
//! carry zero `user32.dll`, `gdi32.dll`, or `shell32.dll` static imports.

use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_disk::layout::{PartitionRole, PartitionStyle, STRATA_CBT_STORE_TYPE_GUID, format_guid};
use strata_disk::win::probe::{enumerate_physical_disks, probe_disk_layout};
use strata_disk::win::raw_io::{PageAlignedBuf, flush_file_buffers, write_aligned};
use strata_proto::local::sanitize_bounded;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DEV_NOT_EXIST, ERROR_DEVICE_REMOVED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FILE_SHARE_WRITE, QueryDosDeviceW,
};

use crate::backup::resolve_disk_selector;
use crate::cbt_hub::{
    ArmInfo, CaptureLease, CbtVolumeDriver, FreezeInfo, MultiCaptureTarget, SubscriberId, VolumeCbtHub,
    canonical_volume_key,
};
use crate::cbt_ioctl::{
    IOCTL_STRATA_ACK_EPOCH, IOCTL_STRATA_ARM_SNAPSHOT, IOCTL_STRATA_CHECKIN, IOCTL_STRATA_FREEZE_EPOCH,
    IOCTL_STRATA_GET_DRIVER_INFO, IOCTL_STRATA_QUERY_VOLUME, IOCTL_STRATA_READ_BITMAP, IOCTL_STRATA_STORE_CONTROL,
    STRATA_ACK_ABORT_MERGE, STRATA_ACK_COMMIT, STRATA_ACK_RESET_BASELINE, STRATA_ACK_SUPPRESS_START,
    STRATA_CBT_ABI_VERSION, STRATA_CBT_BLOCK_SIZE, STRATA_CBT_USER_PATH, STRATA_DRV_FLAG_DISABLED_REG,
    STRATA_DRV_FLAG_PASSTHROUGH, STRATA_DRV_FLAG_STORE_BOUND, STRATA_DRV_FLAG_STORE_CONFIGURED,
    STRATA_DRV_FLAG_STORE_LOADED_BOOT, STRATA_DRV_FLAG_STRIKE_TRIPPED, STRATA_STORE_ACTION_CLEAR,
    STRATA_STORE_ACTION_CONFIGURE, STRATA_STORE_ACTION_INVALIDATE, STRATA_STORE_MAX_BYTES, STRATA_STORE_MIN_BYTES,
    STRATA_STORE_PAGE_SIZE, STRATA_VOL_FLAG_NO_FLUSH_BARRIER, STRATA_VOL_FLAG_OVERFLOW,
    STRATA_VOL_FLAG_RESYNC_REQUIRED, STRATA_VOL_FLAG_SUPPRESSED, STRATA_VOL_FLAG_TRACKING, StrataAckIn, StrataArmIn,
    StrataArmOut, StrataDriverInfoOut, StrataFreezeIn, StrataFreezeOut, StrataReadBitmapIn, StrataStoreControlIn,
    StrataVolumeInfoOut, StrataVolumeNameIn, build_consumed_slot_header, encode_nt_device_name, format_boot_id,
    format_driver_flags, format_volume_flags, store_slot_bytes,
};
use crate::config::{SourceConfig, SourceTarget, SvcConfig, normalize_volume};
use crate::ipc::{DriverSummary, DriverVolumeInfo, NAME_MAX, STATE_MAX, SUMMARY_MAX, VOLUME_MAX};
use crate::tracker::PersistedCbtState;
use crate::win::{
    FILE_SHARE_ALL, OwnedHandle, device_io_control, flatten_err, is_win32_error, last_win32_error, open_device,
    open_existing_raw, refusals, to_wide, win32_error_code, win32_io_error,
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
        match self.ioctl_out(IOCTL_STRATA_QUERY_VOLUME, Some(&input), |o: &StrataVolumeInfoOut| o.abi_version, &op) {
            Ok(info) => Ok(Some(info)),
            Err(err) if win32_error_code(&err).is_some_and(is_untracked_volume_error) => Ok(None),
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

    fn register_volume(&mut self, nt_name: String, hub_key: &str, label: &str) -> bool {
        let vol = match self.client.query_volume_optional(&nt_name) {
            Ok(Some(v)) => v,
            Ok(None) => {
                log::info!("{label} ({nt_name}) is not tracked by strata-drv; using resync");
                return false;
            }
            Err(e) => {
                log::warn!("{label}: strata-drv query_volume({nt_name}) failed ({e:#}); using resync");
                return false;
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
            return false;
        }
        self.volumes.insert(hub_key.to_string(), (nt_name, vol.instance_id));
        true
    }
}

/// Resolves `(nt_device_name, canonical_hub_key)` once via `QueryDosDeviceW` so tracked and
/// untracked/fallback `VolumeCbtHub` captures share the same per-volume serialization key.
fn resolve_hub_volume_key(volume_guid: &str) -> (Option<String>, String) {
    match KernelCbtClient::resolve_nt_device_name(volume_guid) {
        Ok(nt_name) => {
            let hub_key = canonical_volume_key(&nt_name);
            (Some(nt_name), hub_key)
        }
        Err(e) => {
            log::warn!("failed to resolve NT device name for {volume_guid} ({e:#}); falling back to volume GUID key");
            (None, canonical_volume_key(volume_guid))
        }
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
                continuity_id: f.continuity_id,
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
    let (nt_name, hub_key) = resolve_hub_volume_key(volume_guid);
    let mut driver = KernelCbtDriver::open();
    let tracked = match (driver.as_mut(), nt_name) {
        (Some(d), Some(nt)) => d.register_volume(nt, &hub_key, label),
        _ => false,
    };
    let active_driver = tracked.then_some(()).and(driver.as_ref());
    hub.capture_single_volume(active_driver, &hub_key, subscriber, persisted, label, take_snapshot)
}

pub type DiskCaptureResult<Snap> = (Snap, BTreeMap<String, CaptureLease>);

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
    let targets: Vec<MultiCaptureTarget<'_>> = cbt_targets
        .iter()
        .map(|&(part_name, vol_guid)| {
            let label = format!("partition {part_name}");
            let (nt_name, hub_key) = resolve_hub_volume_key(vol_guid);
            if let (Some(d), Some(nt)) = (driver.as_mut(), nt_name) {
                d.register_volume(nt, &hub_key, &label);
            }
            MultiCaptureTarget {
                part_name,
                volume_key: Some(hub_key),
                subscriber: SubscriberId::partition(source_name, part_name),
                persisted: persisted_partitions.get(part_name),
            }
        })
        .collect();
    hub.capture_multi_volume(driver.as_ref(), &targets, take_snapshot)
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

impl DriverStatusReport {
    fn unavailable(error: Option<String>, access_denied: bool) -> Self {
        Self {
            summary: DriverSummary { error, ..Default::default() },
            volumes: Vec::new(),
            raw_info: None,
            access_denied,
        }
    }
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

const TOPOLOGY_ERROR_RETRY_TTL: Duration = Duration::from_secs(60);

#[derive(Clone)]
enum ResolvedSourceTarget {
    Volume {
        source: String,
        partition: Option<String>,
        target_display: String,
        nt_device: String,
    },
    StaticRow {
        source: String,
        partition: Option<String>,
        target_display: String,
        nt_device: Option<String>,
        state: &'static str,
        flags_text: String,
    },
}

struct CachedTopology {
    fetched_at: Instant,
    sources: BTreeMap<String, SourceConfig>,
    targets: Vec<ResolvedSourceTarget>,
    has_errors: bool,
}

struct TopologyCacheInner {
    generation: u64,
    entry: Option<CachedTopology>,
}

fn targets_have_errors(targets: &[ResolvedSourceTarget]) -> bool {
    targets.iter().any(|t| matches!(t, ResolvedSourceTarget::StaticRow { state: "error", .. }))
}

/// Caches resolved source-to-NT-device mappings across idle tray polls so secondary HDDs can
/// spin down (issuing only in-memory `strata-drv` IOCTLs). Clean topologies stay cached until
/// invalidated by config reload, backup start/completion, or a previously resolved volume
/// disappearing from `strata-drv`; entries containing resolve errors retry after 60s.
pub struct DriverTopologyCache {
    inner: Mutex<TopologyCacheInner>,
}

impl Default for DriverTopologyCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DriverTopologyCache {
    pub fn new() -> Self {
        Self { inner: Mutex::new(TopologyCacheInner { generation: 0, entry: None }) }
    }

    pub fn invalidate(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.wrapping_add(1);
        st.entry = None;
    }

    fn resolve_with(
        &self,
        sources: &BTreeMap<String, SourceConfig>,
        now: Instant,
        resolver: impl FnOnce() -> Vec<ResolvedSourceTarget>,
    ) -> (Vec<ResolvedSourceTarget>, u64, bool) {
        let gen_before = {
            let st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = st.entry.as_ref()
                && entry.sources == *sources
                && (!entry.has_errors || now.saturating_duration_since(entry.fetched_at) < TOPOLOGY_ERROR_RETRY_TTL)
            {
                return (entry.targets.clone(), st.generation, true);
            }
            st.generation
        };
        let targets = resolver();
        let has_errors = targets_have_errors(&targets);
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if st.generation == gen_before {
            st.entry = Some(CachedTopology {
                fetched_at: now,
                sources: sources.clone(),
                targets: targets.clone(),
                has_errors,
            });
        }
        (targets, st.generation, false)
    }

    fn resolve(&self, cfg: &SvcConfig) -> (Vec<ResolvedSourceTarget>, u64, bool) {
        self.resolve_with(&cfg.sources, Instant::now(), || resolve_source_targets(cfg))
    }

    fn mark_retry_ttl(&self, expected_gen: u64) {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if st.generation == expected_gen
            && let Some(entry) = st.entry.as_mut()
        {
            entry.has_errors = true;
        }
    }
}

pub fn driver_summary_from_info(info: &StrataDriverInfoOut) -> DriverSummary {
    DriverSummary {
        available: true,
        version: info.abi_version,
        boot_id: Some(format_boot_id(&info.boot_id)),
        strike_count: info.boot_strike_count,
        disable_tracking: (info.driver_flags & STRATA_DRV_FLAG_DISABLED_REG) != 0,
        model1b_configured: (info.driver_flags & STRATA_DRV_FLAG_STORE_CONFIGURED) != 0,
        model1b_bound: (info.driver_flags & STRATA_DRV_FLAG_STORE_BOUND) != 0,
        model1b_loaded_on_boot: (info.driver_flags & STRATA_DRV_FLAG_STORE_LOADED_BOOT) != 0,
        model1b_slot_seq: info.store_slot_seq,
        model1b_persisted_volumes: info.store_persisted_volumes,
        error: passthrough_note(info.driver_flags),
    }
}

fn resolve_volume_target(
    source: &str,
    partition: Option<&str>,
    target_display: &str,
    vol_ref: &str,
) -> ResolvedSourceTarget {
    let guid_res = refusals::resolve_volume_guid(vol_ref)
        .or_else(|e| normalize_volume(vol_ref).ok().filter(|v| v.starts_with(r"\\?\Volume{")).ok_or(e));
    match guid_res.and_then(|guid| KernelCbtClient::resolve_nt_device_name(&guid)) {
        Ok(nt_device) => ResolvedSourceTarget::Volume {
            source: source.to_string(),
            partition: partition.map(str::to_string),
            target_display: target_display.to_string(),
            nt_device,
        },
        Err(e) => ResolvedSourceTarget::StaticRow {
            source: source.to_string(),
            partition: partition.map(str::to_string),
            target_display: target_display.to_string(),
            nt_device: None,
            state: "error",
            flags_text: format!("resolve-error: {}", flatten_err(&e)),
        },
    }
}

fn resolve_source_targets(cfg: &SvcConfig) -> Vec<ResolvedSourceTarget> {
    let mut targets = Vec::new();
    for (name, src) in &cfg.sources {
        match src.target() {
            Ok(SourceTarget::Volume(vol)) => {
                let target_display = normalize_volume(vol).unwrap_or_else(|_| vol.to_string());
                targets.push(resolve_volume_target(name, None, &target_display, vol));
            }
            Ok(SourceTarget::File(path)) => {
                let target_display = src.status_target();
                match crate::win::file::resolve_file_location(Path::new(path)) {
                    Ok(resolved) => {
                        targets.push(resolve_volume_target(name, None, &target_display, &resolved.hosting_vol_guid));
                    }
                    Err(e) => {
                        targets.push(ResolvedSourceTarget::StaticRow {
                            source: name.clone(),
                            partition: None,
                            target_display,
                            nt_device: None,
                            state: "error",
                            flags_text: format!("resolve-error: {}", flatten_err(&e)),
                        });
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
                        targets.push(ResolvedSourceTarget::StaticRow {
                            source: name.clone(),
                            partition: None,
                            target_display: disk_display,
                            nt_device: None,
                            state: "error",
                            flags_text: format!("probe-error: {}", flatten_err(&e)),
                        });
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
                    targets.push(resolve_volume_target(name, Some(&part.part_name), &mount_display, vol_guid));
                }
                if !emitted {
                    targets.push(ResolvedSourceTarget::StaticRow {
                        source: name.clone(),
                        partition: None,
                        target_display: disk_display,
                        nt_device: None,
                        state: "resync-only",
                        flags_text: "no NTFS/ReFS partitions".into(),
                    });
                }
            }
            Err(e) => {
                targets.push(ResolvedSourceTarget::StaticRow {
                    source: name.clone(),
                    partition: None,
                    target_display: "-".into(),
                    nt_device: None,
                    state: "error",
                    flags_text: format!("config-error: {}", flatten_err(&e)),
                });
            }
        }
    }
    targets
}

fn query_driver_volume_by_nt(
    client: &KernelCbtClient,
    driver_flags: u32,
    source: &str,
    partition: Option<&str>,
    target_display: &str,
    nt_name: &str,
) -> (DriverVolumeRow, bool) {
    match client.query_volume_optional(nt_name) {
        Ok(Some(v)) => {
            let vstate = classify_volume_state(driver_flags, v.volume_flags);
            (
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
                    nt_device: Some(nt_name.to_string()),
                    queried: true,
                    flags_text: format_volume_flags(v.volume_flags),
                },
                false,
            )
        }
        Ok(None) => (
            make_error_row(source, partition, target_display, Some(nt_name.to_string()), "not-tracked", "-".into()),
            true,
        ),
        Err(e) => (
            make_error_row(
                source,
                partition,
                target_display,
                Some(nt_name.to_string()),
                "error",
                format!("query-error: {}", flatten_err(&e)),
            ),
            false,
        ),
    }
}

fn query_driver_status_inner(
    cfg: Option<&SvcConfig>,
    topology_cache: Option<&DriverTopologyCache>,
) -> DriverStatusReport {
    let client = match KernelCbtClient::open_optional(true) {
        Ok(Some(c)) => c,
        Ok(None) => return DriverStatusReport::unavailable(None, false),
        Err(e) => {
            let access_denied = is_win32_error(&e, ERROR_ACCESS_DENIED);
            return DriverStatusReport::unavailable(
                Some(sanitize_bounded(&flatten_err(&e), SUMMARY_MAX)),
                access_denied,
            );
        }
    };

    let info = match client.driver_info() {
        Ok(i) => i,
        Err(e) => {
            return DriverStatusReport::unavailable(Some(sanitize_bounded(&flatten_err(&e), SUMMARY_MAX)), false);
        }
    };

    let summary = driver_summary_from_info(&info);
    let mut volumes = Vec::new();
    if let Some(cfg) = cfg {
        let query_targets = |targets: &[ResolvedSourceTarget]| -> (Vec<DriverVolumeRow>, bool) {
            let mut rows = Vec::with_capacity(targets.len());
            let mut any_missing = false;
            for target in targets {
                match target {
                    ResolvedSourceTarget::Volume { source, partition, target_display, nt_device } => {
                        let (row, missing) = query_driver_volume_by_nt(
                            &client,
                            info.driver_flags,
                            source,
                            partition.as_deref(),
                            target_display,
                            nt_device,
                        );
                        any_missing |= missing;
                        rows.push(row);
                    }
                    ResolvedSourceTarget::StaticRow {
                        source,
                        partition,
                        target_display,
                        nt_device,
                        state,
                        flags_text,
                    } => {
                        rows.push(make_error_row(
                            source,
                            partition.as_deref(),
                            target_display,
                            nt_device.clone(),
                            state,
                            flags_text.clone(),
                        ));
                    }
                }
            }
            (rows, any_missing)
        };

        let (targets, cache_gen, from_cache) = match topology_cache {
            Some(cache) => cache.resolve(cfg),
            None => (resolve_source_targets(cfg), 0, false),
        };
        let (rows, any_missing) = query_targets(&targets);
        if any_missing && let Some(cache) = topology_cache {
            if from_cache {
                // Previously resolved volume disappeared from `strata-drv` (e.g. hot-unplug or
                // remount under a new `\Device\HarddiskVolumeN`): invalidate and re-resolve once.
                cache.invalidate();
                let (fresh_targets, fresh_gen, _) = cache.resolve(cfg);
                let (fresh_rows, fresh_missing) = query_targets(&fresh_targets);
                if fresh_missing {
                    cache.mark_retry_ttl(fresh_gen);
                }
                volumes = fresh_rows;
            } else {
                cache.mark_retry_ttl(cache_gen);
                volumes = rows;
            }
        } else {
            volumes = rows;
        }
    }

    DriverStatusReport { summary, volumes, raw_info: Some(info), access_denied: false }
}

pub fn query_driver_status_report(cfg: Option<&SvcConfig>) -> DriverStatusReport {
    query_driver_status_inner(cfg, None)
}

pub fn query_driver_status_cached(
    cfg: Option<&SvcConfig>,
    topology_cache: &DriverTopologyCache,
) -> (DriverSummary, Vec<DriverVolumeInfo>) {
    let report = query_driver_status_inner(cfg, Some(topology_cache));
    (report.summary, report.volumes.into_iter().map(|r| r.info).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbtStoreBindResult {
    pub disk_number: u32,
    pub partition_number: u32,
    pub start_offset: u64,
    pub length_bytes: u64,
    pub slot_bytes: u64,
    pub info: StrataDriverInfoOut,
}

fn open_driver_optional_admin(read_only: bool) -> anyhow::Result<Option<KernelCbtClient>> {
    KernelCbtClient::open_optional(read_only).map_err(|e| {
        if is_win32_error(&e, ERROR_ACCESS_DENIED) {
            anyhow::anyhow!("opening strata-drv control device (requires Administrator privileges): {e:#}")
        } else {
            e
        }
    })
}

fn open_driver_for_store_ops(read_only: bool) -> anyhow::Result<KernelCbtClient> {
    open_driver_optional_admin(read_only)?
        .ok_or_else(|| anyhow::anyhow!("strata-drv is not installed (\\\\.\\MesaStrataCbt unavailable)"))
}

pub fn query_cbt_store_info() -> anyhow::Result<Option<StrataDriverInfoOut>> {
    let Some(client) = open_driver_optional_admin(true)? else {
        return Ok(None);
    };
    Ok(Some(client.driver_info()?))
}

pub fn bind_cbt_store(partition_guid: [u8; 16]) -> anyhow::Result<CbtStoreBindResult> {
    ensure!(partition_guid != [0u8; 16], "partition GUID must not be all zeros");
    let client = open_driver_for_store_ops(false)?;

    struct FoundStorePart {
        disk_number: u32,
        partition_number: u32,
        logical_sector: u32,
        start_offset: u64,
        length_bytes: u64,
        type_guid: [u8; 16],
        has_mounted_fs: bool,
    }

    let mut found: Option<FoundStorePart> = None;
    for disk in enumerate_physical_disks().context("enumerating physical disks")? {
        // Pass `allow_dynamic_system = false`: a Model 1B CBT store partition must reside on a
        // standard basic GPT disk, never on a dynamic (LDM) disk.
        let Ok(probed) = probe_disk_layout(disk.disk_number, false) else {
            continue;
        };
        if probed.layout.style != PartitionStyle::Gpt {
            continue;
        }
        for part in &probed.layout.partitions {
            if part.gpt_part_guid == Some(partition_guid) {
                if found.is_some() {
                    bail!(
                        "multiple GPT partitions share partition GUID {}; refusing ambiguous bind",
                        format_guid(&partition_guid)
                    );
                }
                let part_end = part.start_offset.saturating_add(part.length_bytes);
                let has_mounted_fs = probed.volumes.iter().any(|v| {
                    let vol_end = v.starting_offset.saturating_add(v.extent_length);
                    let overlaps = v.starting_offset < part_end && vol_end > part.start_offset;
                    overlaps && (v.filesystem.is_some() || !v.mount_points.is_empty())
                });
                found = Some(FoundStorePart {
                    disk_number: disk.disk_number,
                    partition_number: part.partition_number,
                    logical_sector: probed.info.logical_sector_size,
                    start_offset: part.start_offset,
                    length_bytes: part.length_bytes,
                    type_guid: part.gpt_type_guid.unwrap_or([0u8; 16]),
                    has_mounted_fs,
                });
            }
        }
    }

    let Some(FoundStorePart {
        disk_number,
        partition_number,
        logical_sector,
        start_offset,
        length_bytes,
        type_guid,
        has_mounted_fs,
    }) = found
    else {
        bail!("no GPT partition found with Partition GUID {}", format_guid(&partition_guid));
    };

    ensure!(
        type_guid == STRATA_CBT_STORE_TYPE_GUID,
        "GPT partition {} on PhysicalDrive{disk_number} has type GUID {}, expected Strata CBT Store type GUID {}",
        format_guid(&partition_guid),
        format_guid(&type_guid),
        format_guid(&STRATA_CBT_STORE_TYPE_GUID)
    );
    let slot_bytes = store_slot_bytes(length_bytes).ok_or_else(|| {
        anyhow::anyhow!(
            "GPT partition {} size {} bytes is outside supported Model 1B range ({}..={} bytes / 16..=64 MiB)",
            format_guid(&partition_guid),
            length_bytes,
            STRATA_STORE_MIN_BYTES,
            STRATA_STORE_MAX_BYTES
        )
    })?;
    ensure!(
        !has_mounted_fs,
        "refusing to initialize GPT partition {} on PhysicalDrive{disk_number}: partition has a mounted filesystem or assigned mount point",
        format_guid(&partition_guid)
    );
    refusals::check_disk_bus_non_removable(disk_number).with_context(|| {
        format!("Model 1B CBT store partition {} requires a non-removable disk", format_guid(&partition_guid))
    })?;

    let sector = u64::from(logical_sector);
    ensure!(
        start_offset.is_multiple_of(sector)
            && slot_bytes.is_multiple_of(sector)
            && (STRATA_STORE_PAGE_SIZE as u64).is_multiple_of(sector),
        "partition geometry (offset={start_offset}, slot={slot_bytes}) is not aligned to logical sector size {logical_sector}"
    );
    let slot_b_offset = start_offset
        .checked_add(slot_bytes)
        .ok_or_else(|| anyhow::anyhow!("slot B disk offset overflow on PhysicalDrive{disk_number}"))?;

    let drive_path = format!(r"\\.\PhysicalDrive{disk_number}");
    let disk_handle = open_device(
        &drive_path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_ALL,
        FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
    )
    .with_context(|| format!("opening {drive_path} to initialize Model 1B CBT store headers"))?;

    let hdr_bytes = build_consumed_slot_header(partition_guid, 0);
    let mut page_buf = PageAlignedBuf::new(STRATA_STORE_PAGE_SIZE).context("allocating 4 KiB slot header buffer")?;
    page_buf.as_mut_slice().copy_from_slice(&hdr_bytes);

    write_aligned(&disk_handle, &drive_path, start_offset, &page_buf, STRATA_STORE_PAGE_SIZE)
        .with_context(|| format!("writing initialized CONSUMED Slot A header to {drive_path}@{start_offset}"))?;
    write_aligned(&disk_handle, &drive_path, slot_b_offset, &page_buf, STRATA_STORE_PAGE_SIZE)
        .with_context(|| format!("writing initialized CONSUMED Slot B header to {drive_path}@{slot_b_offset}"))?;
    flush_file_buffers(&disk_handle, &drive_path)
        .with_context(|| format!("flushing {drive_path} after slot initialization"))?;
    drop(disk_handle);

    let info = client.store_control(STRATA_STORE_ACTION_CONFIGURE, partition_guid)?;
    Ok(CbtStoreBindResult { disk_number, partition_number, start_offset, length_bytes, slot_bytes, info })
}

pub fn clear_cbt_store() -> anyhow::Result<StrataDriverInfoOut> {
    let client = open_driver_for_store_ops(false)?;
    client.store_control(STRATA_STORE_ACTION_CLEAR, [0u8; 16])
}

pub fn invalidate_cbt_store() -> anyhow::Result<StrataDriverInfoOut> {
    let client = open_driver_for_store_ops(false)?;
    client.store_control(STRATA_STORE_ACTION_INVALIDATE, [0u8; 16])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sources(vol: &str) -> BTreeMap<String, SourceConfig> {
        BTreeMap::from([(
            "data".into(),
            SourceConfig {
                volume: Some(vol.into()),
                disk: None,
                file: None,
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: Vec::new(),
                block_size: None,
            },
        )])
    }

    fn clean_target() -> Vec<ResolvedSourceTarget> {
        vec![ResolvedSourceTarget::Volume {
            source: "data".into(),
            partition: None,
            target_display: r"D:\".into(),
            nt_device: r"\Device\HarddiskVolume2".into(),
        }]
    }

    fn error_target() -> Vec<ResolvedSourceTarget> {
        vec![ResolvedSourceTarget::StaticRow {
            source: "data".into(),
            partition: None,
            target_display: r"D:\".into(),
            nt_device: None,
            state: "error",
            flags_text: "resolve-error: offline".into(),
        }]
    }

    #[test]
    fn topology_cache_keeps_clean_entries_indefinitely_and_retries_errors_after_ttl() {
        let cache = DriverTopologyCache::new();
        let sources = sample_sources(r"D:\");
        let t0 = Instant::now();
        let mut calls = 0usize;

        let (_, g1, from_cache) = cache.resolve_with(&sources, t0, || {
            calls += 1;
            clean_target()
        });
        assert!(!from_cache);
        assert_eq!(calls, 1);

        // Clean topology stays cached well past the 60s error TTL so idle HDDs can spin down.
        let (_, g2, from_cache) = cache.resolve_with(&sources, t0 + Duration::from_secs(3600), || {
            calls += 1;
            clean_target()
        });
        assert!(from_cache);
        assert_eq!(g1, g2);
        assert_eq!(calls, 1);

        // Marking retry TTL (e.g. untracked volume) expires after 60s.
        cache.mark_retry_ttl(g2);
        let (_, _, from_cache) = cache.resolve_with(&sources, t0 + Duration::from_secs(59), || {
            calls += 1;
            clean_target()
        });
        assert!(from_cache);
        let (_, _, from_cache) = cache.resolve_with(&sources, t0 + TOPOLOGY_ERROR_RETRY_TTL, || {
            calls += 1;
            error_target()
        });
        assert!(!from_cache);
        assert_eq!(calls, 2);

        // Error StaticRow stays cached within 60s, then retries after 60s.
        let t_err = t0 + TOPOLOGY_ERROR_RETRY_TTL;
        let (_, _, from_cache) = cache.resolve_with(&sources, t_err + Duration::from_secs(30), || {
            calls += 1;
            clean_target()
        });
        assert!(from_cache);
        assert_eq!(calls, 2);

        let (_, _, from_cache) = cache.resolve_with(&sources, t_err + TOPOLOGY_ERROR_RETRY_TTL, || {
            calls += 1;
            clean_target()
        });
        assert!(!from_cache);
        assert_eq!(calls, 3);

        // Explicit invalidation (reload / backup / disappeared volume) forces immediate re-resolve.
        cache.invalidate();
        let (_, _, from_cache) = cache.resolve_with(&sources, t_err + TOPOLOGY_ERROR_RETRY_TTL, || {
            calls += 1;
            clean_target()
        });
        assert!(!from_cache);
        assert_eq!(calls, 4);
    }
}
