// SPDX-License-Identifier: CC0-1.0

//! Windows `strata_drv.sys` (`\\.\MesaStrataCbt`) IOCTL client, restore-suppression guard,
//! and `KernelCbtTracker` implementing `ChangeTracker`.
//!
//! Imports remain strictly within `kernel32.dll` (`CreateFileW`, `DeviceIoControl`,
//! `QueryDosDeviceW`) to keep Session-0 AppContainer static imports clean.

use std::mem::size_of;
use std::ptr::{null, null_mut};

use anyhow::{Context, ensure};
use windows_sys::Win32::Foundation::{
    ERROR_DEV_NOT_EXIST, ERROR_DEVICE_REMOVED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND,
    ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE, QueryDosDeviceW};

use crate::bitmap::BlockMask;
use crate::cbt_ioctl::{
    IOCTL_STRATA_ACK_EPOCH, IOCTL_STRATA_ARM_SNAPSHOT, IOCTL_STRATA_CHECKIN, IOCTL_STRATA_FREEZE_EPOCH,
    IOCTL_STRATA_GET_DRIVER_INFO, IOCTL_STRATA_QUERY_VOLUME, IOCTL_STRATA_READ_BITMAP, STRATA_ACK_ABORT_MERGE,
    STRATA_ACK_COMMIT, STRATA_ACK_RESET_BASELINE, STRATA_ACK_SUPPRESS_START, STRATA_CBT_ABI_VERSION,
    STRATA_CBT_BLOCK_SIZE, STRATA_CBT_USER_PATH, STRATA_DRV_FLAG_PASSTHROUGH, STRATA_VOL_FLAG_FROZEN,
    STRATA_VOL_FLAG_NO_FLUSH_BARRIER, STRATA_VOL_FLAG_OVERFLOW, STRATA_VOL_FLAG_RESYNC_REQUIRED,
    STRATA_VOL_FLAG_SUPPRESSED, STRATA_VOL_FLAG_TRACKING, StrataAckIn, StrataArmIn, StrataArmOut, StrataDriverInfoOut,
    StrataFreezeIn, StrataFreezeOut, StrataReadBitmapIn, StrataVolumeInfoOut, StrataVolumeNameIn, cbt_expected_layout,
    encode_nt_device_name, format_boot_id, format_driver_flags, format_volume_flags,
};
use crate::tracker::{ArmedEpoch, ChangeMap, ChangeTracker, PersistedCbtState, TrackMode};
use crate::win::{
    OwnedHandle, device_io_control, from_wide, last_win32_error, open_existing_raw, to_wide, win32_io_error,
};

// 1 MiB chunk size for `METHOD_OUT_DIRECT` bitmap reads from `strata_drv.sys`.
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
    pub fn open() -> anyhow::Result<Self> {
        let handle = open_existing_raw(
            STRATA_CBT_USER_PATH,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            0,
        )
        .map_err(|err| {
            anyhow::Error::new(win32_io_error(err)).context(format!("CreateFileW({STRATA_CBT_USER_PATH})"))
        })?;
        Ok(Self { handle })
    }

    pub fn open_readonly() -> anyhow::Result<Self> {
        let handle = open_existing_raw(STRATA_CBT_USER_PATH, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0)
            .map_err(|err| {
                anyhow::Error::new(win32_io_error(err)).context(format!("CreateFileW({STRATA_CBT_USER_PATH}, read)"))
            })?;
        Ok(Self { handle })
    }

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

    pub fn driver_info(&self) -> anyhow::Result<StrataDriverInfoOut> {
        let mut out = StrataDriverInfoOut::default();
        // SAFETY: `out` is a writable `#[repr(C)]` `StrataDriverInfoOut` matching `IOCTL_STRATA_GET_DRIVER_INFO`.
        let returned = unsafe {
            device_io_control(
                &self.handle,
                None,
                IOCTL_STRATA_GET_DRIVER_INFO,
                null(),
                0,
                (&raw mut out).cast(),
                size_of::<StrataDriverInfoOut>() as u32,
            )
        }
        .map_err(|(err, _)| anyhow::Error::new(win32_io_error(err)).context("IOCTL_STRATA_GET_DRIVER_INFO"))?;
        ensure!(
            returned as usize == size_of::<StrataDriverInfoOut>(),
            "IOCTL_STRATA_GET_DRIVER_INFO returned {returned} bytes, expected {}",
            size_of::<StrataDriverInfoOut>()
        );
        ensure!(
            out.abi_version == STRATA_CBT_ABI_VERSION,
            "strata-drv ABI mismatch: driver reported {}, expected {STRATA_CBT_ABI_VERSION}",
            out.abi_version
        );
        Ok(out)
    }

    pub fn checkin(&self) -> anyhow::Result<StrataDriverInfoOut> {
        let mut out = StrataDriverInfoOut::default();
        // SAFETY: `out` is a writable `#[repr(C)]` `StrataDriverInfoOut` matching `IOCTL_STRATA_CHECKIN`.
        let returned = unsafe {
            device_io_control(
                &self.handle,
                None,
                IOCTL_STRATA_CHECKIN,
                null(),
                0,
                (&raw mut out).cast(),
                size_of::<StrataDriverInfoOut>() as u32,
            )
        }
        .map_err(|(err, _)| anyhow::Error::new(win32_io_error(err)).context("IOCTL_STRATA_CHECKIN"))?;
        ensure!(
            returned as usize == size_of::<StrataDriverInfoOut>(),
            "IOCTL_STRATA_CHECKIN returned {returned} bytes, expected {}",
            size_of::<StrataDriverInfoOut>()
        );
        ensure!(
            out.abi_version == STRATA_CBT_ABI_VERSION,
            "strata-drv ABI mismatch on check-in: driver reported {}, expected {STRATA_CBT_ABI_VERSION}",
            out.abi_version
        );
        Ok(out)
    }

    pub fn resolve_nt_device_name(volume_guid: &str) -> anyhow::Result<String> {
        let dos_name = volume_guid.strip_prefix(r"\\?\").unwrap_or(volume_guid).trim_end_matches('\\');
        ensure!(!dos_name.is_empty() && !dos_name.contains('\0'), "invalid volume GUID path {volume_guid:?}");
        let wide_name = to_wide(dos_name);

        let mut cap = DOS_DEVICE_INIT_CHARS;
        loop {
            let mut buf = vec![0u16; cap];
            // SAFETY: `wide_name` is NUL-terminated UTF-16 and `buf` is writable for `buf.len()` `u16` units.
            let n = unsafe { QueryDosDeviceW(wide_name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if n > 0 {
                let first = from_wide(&buf[..n as usize]);
                ensure!(first.starts_with('\\'), "QueryDosDeviceW({dos_name}) returned unexpected NT target {first:?}");
                // Validate up front that the resolved NT PDO name fits the driver IOCTL ABI.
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

    pub fn query_volume(&self, nt_name: &str) -> anyhow::Result<StrataVolumeInfoOut> {
        self.query_volume_raw(nt_name).map_err(|e| match e {
            QueryVolumeErr::Win32(code) => {
                anyhow::Error::new(win32_io_error(code)).context(format!("IOCTL_STRATA_QUERY_VOLUME({nt_name})"))
            }
            QueryVolumeErr::Other(err) => err,
        })
    }

    pub fn query_volume_optional(&self, nt_name: &str) -> anyhow::Result<Option<StrataVolumeInfoOut>> {
        match self.query_volume_raw(nt_name) {
            Ok(info) => Ok(Some(info)),
            Err(QueryVolumeErr::Win32(code)) if is_untracked_volume_error(code) => Ok(None),
            Err(QueryVolumeErr::Win32(code)) => {
                Err(anyhow::Error::new(win32_io_error(code)).context(format!("IOCTL_STRATA_QUERY_VOLUME({nt_name})")))
            }
            Err(QueryVolumeErr::Other(err)) => Err(err),
        }
    }

    fn query_volume_raw(&self, nt_name: &str) -> Result<StrataVolumeInfoOut, QueryVolumeErr> {
        let (pdo_name, name_chars) = encode_nt_device_name(nt_name).map_err(QueryVolumeErr::Other)?;
        let input = StrataVolumeNameIn { abi_version: STRATA_CBT_ABI_VERSION, name_chars, pdo_name };
        let mut out = StrataVolumeInfoOut::default();
        // SAFETY: `input` and `out` are initialized `#[repr(C)]` structs matching `IOCTL_STRATA_QUERY_VOLUME`.
        let returned = unsafe {
            device_io_control(
                &self.handle,
                None,
                IOCTL_STRATA_QUERY_VOLUME,
                (&raw const input).cast(),
                size_of::<StrataVolumeNameIn>() as u32,
                (&raw mut out).cast(),
                size_of::<StrataVolumeInfoOut>() as u32,
            )
        }
        .map_err(|(err, _)| QueryVolumeErr::Win32(err))?;
        if returned as usize != size_of::<StrataVolumeInfoOut>() {
            return Err(QueryVolumeErr::Other(anyhow::anyhow!(
                "IOCTL_STRATA_QUERY_VOLUME({nt_name}) returned {returned} bytes, expected {}",
                size_of::<StrataVolumeInfoOut>()
            )));
        }
        if out.abi_version != STRATA_CBT_ABI_VERSION {
            return Err(QueryVolumeErr::Other(anyhow::anyhow!(
                "IOCTL_STRATA_QUERY_VOLUME({nt_name}) ABI mismatch: {}, expected {STRATA_CBT_ABI_VERSION}",
                out.abi_version
            )));
        }
        Ok(out)
    }

    pub fn arm_snapshot(&self, nt_name: &str, expected_instance_id: u64) -> anyhow::Result<StrataArmOut> {
        let (pdo_name, name_chars) = encode_nt_device_name(nt_name)?;
        let input = StrataArmIn { abi_version: STRATA_CBT_ABI_VERSION, name_chars, expected_instance_id, pdo_name };
        let mut out = StrataArmOut::default();
        // SAFETY: `input` and `out` are initialized `#[repr(C)]` structs matching `IOCTL_STRATA_ARM_SNAPSHOT`.
        let returned = unsafe {
            device_io_control(
                &self.handle,
                None,
                IOCTL_STRATA_ARM_SNAPSHOT,
                (&raw const input).cast(),
                size_of::<StrataArmIn>() as u32,
                (&raw mut out).cast(),
                size_of::<StrataArmOut>() as u32,
            )
        }
        .map_err(|(err, _)| {
            anyhow::Error::new(win32_io_error(err)).context(format!("IOCTL_STRATA_ARM_SNAPSHOT({nt_name})"))
        })?;
        ensure!(
            returned as usize == size_of::<StrataArmOut>(),
            "IOCTL_STRATA_ARM_SNAPSHOT({nt_name}) returned {returned} bytes, expected {}",
            size_of::<StrataArmOut>()
        );
        ensure!(
            out.abi_version == STRATA_CBT_ABI_VERSION,
            "IOCTL_STRATA_ARM_SNAPSHOT({nt_name}) ABI mismatch: {}",
            out.abi_version
        );
        Ok(out)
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
        let mut out = StrataFreezeOut::default();
        // SAFETY: `input` and `out` are initialized `#[repr(C)]` structs matching `IOCTL_STRATA_FREEZE_EPOCH`.
        let returned = unsafe {
            device_io_control(
                &self.handle,
                None,
                IOCTL_STRATA_FREEZE_EPOCH,
                (&raw const input).cast(),
                size_of::<StrataFreezeIn>() as u32,
                (&raw mut out).cast(),
                size_of::<StrataFreezeOut>() as u32,
            )
        }
        .map_err(|(err, _)| {
            anyhow::Error::new(win32_io_error(err)).context(format!("IOCTL_STRATA_FREEZE_EPOCH({nt_name})"))
        })?;
        ensure!(
            returned as usize == size_of::<StrataFreezeOut>(),
            "IOCTL_STRATA_FREEZE_EPOCH({nt_name}) returned {returned} bytes, expected {}",
            size_of::<StrataFreezeOut>()
        );
        ensure!(
            out.abi_version == STRATA_CBT_ABI_VERSION,
            "IOCTL_STRATA_FREEZE_EPOCH({nt_name}) ABI mismatch: {}",
            out.abi_version
        );
        Ok(out)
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

    /// Opens a dedicated driver handle and enters restore write-tracking suppression for
    /// `volume_guid`. Returns `Ok(None)` cleanly if `strata-drv` is absent, in passthrough mode,
    /// or not tracking this volume.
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

enum QueryVolumeErr {
    Win32(u32),
    Other(anyhow::Error),
}

/// RAII guard holding a dedicated `\\.\MesaStrataCbt` handle while restore writes are suppressed.
///
/// If dropped without calling `finish_reset_baseline`, closing the handle triggers the driver's
/// `EvtFileCleanup` handler, which unsuppresses the volume and marks `STRATA_VOL_FLAG_RESYNC_REQUIRED`.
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

struct CommittedCursor {
    boot_id: [u8; 16],
    volume_instance_id: u64,
    next_epoch_id: u64,
}

/// Kernel CBT `ChangeTracker` backed by `strata_drv.sys`.
///
/// Fails closed to Model 1A full resync on any driver absence, passthrough state, flag anomaly,
/// geometry mismatch, boot/instance/epoch discontinuity, or IOCTL error while still establishing
/// a clean baseline epoch via `ARM -> FREEZE -> ACK_COMMIT` whenever the volume is actively
/// tracked across the `volsnap` flush barrier.
pub struct KernelCbtTracker {
    client: Option<KernelCbtClient>,
    driver_info: Option<StrataDriverInfoOut>,
    expected_prev: Option<PersistedCbtState>,
    block_size: u32,
    active: Option<ActiveVolumeCbt>,
    committed_cursor: Option<CommittedCursor>,
}

impl KernelCbtTracker {
    pub fn open(expected_prev: Option<PersistedCbtState>) -> Self {
        let (client, driver_info) = match KernelCbtClient::open_optional(false) {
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
        };

        Self {
            client,
            driver_info,
            expected_prev,
            block_size: STRATA_CBT_BLOCK_SIZE,
            active: None,
            committed_cursor: None,
        }
    }

    fn abort_active_best_effort(&mut self) {
        if let (Some(client), Some(act)) = (&self.client, self.active.take()) {
            let _ = client.ack_epoch(
                &act.nt_name,
                act.instance_id,
                act.frozen_epoch_id.unwrap_or(0),
                STRATA_ACK_ABORT_MERGE,
            );
        }
    }

    fn resync_map(allocated: BlockMask) -> ChangeMap {
        ChangeMap { dirty_blocks: allocated, allocated_blocks: None, trim_blocks: None, full_resync: true }
    }
}

impl ChangeTracker for KernelCbtTracker {
    fn prepare_volume(&mut self, volume: &str, logical_size: u64, block_size: u32) -> anyhow::Result<TrackMode> {
        self.abort_active_best_effort();
        self.committed_cursor = None;
        self.block_size = block_size;

        let (Some(client), Some(info)) = (&self.client, &self.driver_info) else {
            return Ok(TrackMode::FullAllocated);
        };
        let nt_name = match KernelCbtClient::resolve_nt_device_name(volume) {
            Ok(name) => name,
            Err(e) => {
                log::warn!("failed to resolve NT device name for {volume} ({e:#}); falling back to full resync");
                return Ok(TrackMode::FullAllocated);
            }
        };
        let vol = match client.query_volume_optional(&nt_name) {
            Ok(Some(v)) => v,
            Ok(None) => {
                log::info!("volume {volume} ({nt_name}) is not tracked by strata-drv; using full resync");
                return Ok(TrackMode::FullAllocated);
            }
            Err(e) => {
                log::warn!("strata-drv query_volume({nt_name}) failed ({e:#}); falling back to full resync");
                return Ok(TrackMode::FullAllocated);
            }
        };

        if (vol.volume_flags & STRATA_VOL_FLAG_TRACKING) == 0
            || (vol.volume_flags & STRATA_VOL_FLAG_SUPPRESSED) != 0
            || vol.block_size != STRATA_CBT_BLOCK_SIZE
        {
            log::warn!(
                "volume {nt_name} unsuitable for CBT tracking (flags={}, block_size={}); falling back to full resync",
                format_volume_flags(vol.volume_flags),
                vol.block_size
            );
            return Ok(TrackMode::FullAllocated);
        }

        self.active = Some(ActiveVolumeCbt {
            nt_name,
            instance_id: vol.instance_id,
            arm_token: 0,
            frozen_epoch_id: None,
            can_establish_baseline: false,
        });

        let flags_clean = (vol.volume_flags & (STRATA_VOL_FLAG_OVERFLOW | STRATA_VOL_FLAG_RESYNC_REQUIRED)) == 0;
        let prev_matches = self.expected_prev.as_ref().is_some_and(|p| {
            p.boot_id == info.boot_id
                && p.volume_instance_id == vol.instance_id
                && p.next_epoch_id == vol.current_epoch_id
                && p.server_gen > 0
        });
        if flags_clean && vol.volume_size_bytes == logical_size && prev_matches {
            Ok(TrackMode::Incremental)
        } else {
            Ok(TrackMode::FullAllocated)
        }
    }

    fn arm_snapshot(&mut self, _volume: &str) -> anyhow::Result<ArmedEpoch> {
        let (Some(client), Some(act)) = (&self.client, self.active.as_mut()) else {
            return Ok(ArmedEpoch { epoch_id: 0 });
        };
        let arm = match client.arm_snapshot(&act.nt_name, act.instance_id) {
            Ok(a) => a,
            Err(e) => {
                log::warn!("strata-drv arm_snapshot({}) failed ({e:#}); falling back to full resync", act.nt_name);
                self.active = None;
                return Ok(ArmedEpoch { epoch_id: 0 });
            }
        };
        if (arm.volume_flags & STRATA_VOL_FLAG_TRACKING) == 0 || (arm.volume_flags & STRATA_VOL_FLAG_SUPPRESSED) != 0 {
            log::warn!(
                "strata-drv arm_snapshot({}) reported flags={}; aborting arm and falling back to full resync",
                act.nt_name,
                format_volume_flags(arm.volume_flags)
            );
            self.abort_active_best_effort();
            return Ok(ArmedEpoch { epoch_id: 0 });
        }
        act.arm_token = arm.arm_token;
        Ok(ArmedEpoch { epoch_id: arm.active_epoch_id })
    }

    fn dirty_bitmap(
        &mut self,
        _volume: &str,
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

        let freeze = match self.client.as_ref().expect("checked Some").freeze_epoch(&nt_name, instance_id, arm_token) {
            Ok(f) => f,
            Err(e) => {
                log::warn!("strata-drv freeze_epoch({nt_name}) failed ({e:#}); falling back to full resync");
                self.abort_active_best_effort();
                return Ok(Self::resync_map(allocated));
            }
        };
        if let Some(act) = self.active.as_mut() {
            act.frozen_epoch_id = Some(freeze.epoch_id);
        }

        // Baseline-breaking anomalies: abort-merge so dirty bits are never discarded and refuse
        // to establish a CBT baseline cursor on this backup.
        let expected_layout = cbt_expected_layout(logical_size);
        let baseline_invalid_reason: Option<String> = if (freeze.epoch_flags & STRATA_VOL_FLAG_TRACKING) == 0
            || (freeze.epoch_flags & STRATA_VOL_FLAG_FROZEN) == 0
            || (freeze.epoch_flags & STRATA_VOL_FLAG_SUPPRESSED) != 0
        {
            Some(format!("invalid frozen flags ({})", format_volume_flags(freeze.epoch_flags)))
        } else if (freeze.epoch_flags & STRATA_VOL_FLAG_NO_FLUSH_BARRIER) != 0 {
            Some("volsnap flush barrier was not observed between ARM and FREEZE (check UpperFilters ordering)".into())
        } else if freeze.volume_size_bytes != logical_size {
            Some(format!("driver volume size {} != VSS logical_size {logical_size}", freeze.volume_size_bytes))
        } else if freeze.epoch_id == 0 || freeze.epoch_id != epoch.epoch_id {
            Some(format!("frozen epoch_id {} != armed epoch_id {}", freeze.epoch_id, epoch.epoch_id))
        } else if expected_layout != Some((freeze.block_count, freeze.bitmap_bytes)) {
            Some(format!(
                "driver bitmap geometry ({} blocks, {} bytes) mismatches expected {expected_layout:?}",
                freeze.block_count, freeze.bitmap_bytes
            ))
        } else {
            None
        };

        if let Some(reason) = baseline_invalid_reason {
            log::warn!("strata-drv CBT baseline invalid for {nt_name}: {reason}; falling back to full resync");
            self.abort_active_best_effort();
            return Ok(Self::resync_map(allocated));
        }

        // Driver tracked cleanly across the VSS flush barrier for `logical_size`; ACK_COMMIT after
        // server Commit will establish a clean baseline even if this run requires Model 1A resync.
        if let Some(act) = self.active.as_mut() {
            act.can_establish_baseline = true;
        }

        let resync_reason: Option<String> = if (freeze.epoch_flags & STRATA_VOL_FLAG_OVERFLOW) != 0 {
            Some("driver reported OVERFLOW".into())
        } else if (freeze.epoch_flags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0 {
            Some("driver reported RESYNC_REQUIRED (cold boot or resize)".into())
        } else {
            match &self.expected_prev {
                None => Some("no persisted CBT baseline cursor".into()),
                Some(prev) if prev.boot_id != boot_id => {
                    Some(format!("BootId changed ({} -> {})", format_boot_id(&prev.boot_id), format_boot_id(&boot_id)))
                }
                Some(prev) if prev.volume_instance_id != instance_id => {
                    Some(format!("VolumeInstanceId changed ({} -> {instance_id})", prev.volume_instance_id))
                }
                Some(prev) if prev.next_epoch_id != freeze.epoch_id => Some(format!(
                    "CBT epoch discontinuity (expected {}, driver at {})",
                    prev.next_epoch_id, freeze.epoch_id
                )),
                Some(prev) if prev.server_gen == 0 => Some("persisted CBT server_gen is 0".into()),
                Some(_) => None,
            }
        };

        if let Some(reason) = resync_reason {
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
        Ok(ChangeMap { dirty_blocks, allocated_blocks: Some(allocated), trim_blocks: None, full_resync: false })
    }

    fn ack_commit(&mut self, _volume: &str, epoch: ArmedEpoch) -> anyhow::Result<()> {
        let Some(act) = self.active.take() else {
            return Ok(());
        };
        let (Some(client), Some(info)) = (&self.client, &self.driver_info) else {
            return Ok(());
        };
        if !act.can_establish_baseline {
            let _ = client.ack_epoch(
                &act.nt_name,
                act.instance_id,
                act.frozen_epoch_id.unwrap_or(0),
                STRATA_ACK_ABORT_MERGE,
            );
            return Ok(());
        }
        let Some(frozen_id) = act.frozen_epoch_id else {
            let _ = client.ack_epoch(&act.nt_name, act.instance_id, 0, STRATA_ACK_ABORT_MERGE);
            return Ok(());
        };
        if frozen_id != epoch.epoch_id {
            log::warn!(
                "strata-drv ack_commit epoch mismatch for {} (expected {frozen_id}, got {}); abort-merging",
                act.nt_name,
                epoch.epoch_id
            );
            let _ = client.ack_epoch(&act.nt_name, act.instance_id, frozen_id, STRATA_ACK_ABORT_MERGE);
            return Ok(());
        }

        match client.ack_epoch(&act.nt_name, act.instance_id, frozen_id, STRATA_ACK_COMMIT) {
            Ok(()) => {
                self.committed_cursor = Some(CommittedCursor {
                    boot_id: info.boot_id,
                    volume_instance_id: act.instance_id,
                    next_epoch_id: frozen_id.saturating_add(1),
                });
            }
            Err(e) => {
                // Server already committed this backup; log and fail closed (no cursor persisted)
                // so the next backup self-heals via Model 1A resync.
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

    fn expected_server_gen(&self) -> Option<u64> {
        self.expected_prev.as_ref().map(|p| p.server_gen)
    }

    fn cbt_cursor(&self, committed_server_gen: u64) -> Option<PersistedCbtState> {
        if committed_server_gen == 0 {
            return None;
        }
        self.committed_cursor.as_ref().map(|c| PersistedCbtState {
            boot_id: c.boot_id,
            volume_instance_id: c.volume_instance_id,
            server_gen: committed_server_gen,
            next_epoch_id: c.next_epoch_id,
        })
    }
}

impl Drop for KernelCbtTracker {
    fn drop(&mut self) {
        self.abort_active_best_effort();
    }
}
