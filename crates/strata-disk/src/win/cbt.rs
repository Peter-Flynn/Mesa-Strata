// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe `\\.\MesaStrataCbt` restore-suppression guard using strictly `kernel32.dll` APIs.
//!
//! Layout sizes, field offsets, and `CTL_CODE` values mirror
//! `drivers/strata-drv/include/strata_cbt_ioctl.h` and are asserted at compile time.

use std::mem::{offset_of, size_of};
use std::ptr::{null, null_mut};

use anyhow::{Context, ensure};
use windows_sys::Win32::Foundation::{
    ERROR_DEV_NOT_EXIST, ERROR_DEVICE_REMOVED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND,
    ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE, QueryDosDeviceW};

use crate::win::raw_io::{
    OwnedHandle, device_io_control, last_win32_error, open_existing_raw, to_wide, win32_io_error,
};

const STRATA_CBT_ABI_VERSION: u32 = 1;
const STRATA_CBT_MAX_NAME_CHARS: usize = 260;
const STRATA_CBT_USER_PATH: &str = r"\\.\MesaStrataCbt";

// Vendor-assigned device type in the Microsoft custom range (0x8000..0xFFFF).
const FILE_DEVICE_STRATA_CBT: u32 = 0x837A;
const METHOD_BUFFERED: u32 = 0;
const FILE_READ_ACCESS: u32 = 0x0001;
const FILE_WRITE_ACCESS: u32 = 0x0002;

const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

const IOCTL_STRATA_GET_DRIVER_INFO: u32 = ctl_code(FILE_DEVICE_STRATA_CBT, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS);
const IOCTL_STRATA_QUERY_VOLUME: u32 = ctl_code(FILE_DEVICE_STRATA_CBT, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS);
const IOCTL_STRATA_ACK_EPOCH: u32 =
    ctl_code(FILE_DEVICE_STRATA_CBT, 0x806, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);

const STRATA_ACK_SUPPRESS_START: u32 = 3;
const STRATA_ACK_RESET_BASELINE: u32 = 4;

const STRATA_DRV_FLAG_PASSTHROUGH: u32 = 1 << 0;
const STRATA_VOL_FLAG_TRACKING: u32 = 1 << 0;

const DOS_DEVICE_INIT_CHARS: usize = 512;
const DOS_DEVICE_MAX_CHARS: usize = 8192;

#[repr(C)]
#[derive(Default)]
struct StrataDriverInfoOut {
    abi_version: u32,
    driver_flags: u32,
    boot_strike_count: u32,
    attached_volume_count: u32,
    boot_id: [u8; 16],
    store_partition_guid: [u8; 16],
    store_slot_seq: u64,
    store_persisted_volumes: u32,
    store_last_status: u32,
}

#[repr(C)]
struct StrataVolumeNameIn {
    abi_version: u32,
    name_chars: u32,
    pdo_name: [u16; STRATA_CBT_MAX_NAME_CHARS],
}

#[repr(C)]
#[derive(Default)]
struct StrataVolumeInfoOut {
    abi_version: u32,
    volume_flags: u32,
    block_size: u32,
    reserved0: u32,
    instance_id: u64,
    volume_size_bytes: u64,
    block_count: u64,
    current_epoch_id: u64,
    volsnap_flush_seq: u64,
    continuity_id: [u8; 16],
    gpt_partition_guid: [u8; 16],
}

#[repr(C)]
struct StrataAckIn {
    abi_version: u32,
    name_chars: u32,
    expected_instance_id: u64,
    epoch_id: u64,
    action: u32,
    reserved0: u32,
    pdo_name: [u16; STRATA_CBT_MAX_NAME_CHARS],
}

const _: () = {
    assert!(IOCTL_STRATA_GET_DRIVER_INFO == 0x837A_6000);
    assert!(IOCTL_STRATA_QUERY_VOLUME == 0x837A_6008);
    assert!(IOCTL_STRATA_ACK_EPOCH == 0x837A_E018);

    assert!(size_of::<StrataDriverInfoOut>() == 64);
    assert!(offset_of!(StrataDriverInfoOut, driver_flags) == 4);

    assert!(size_of::<StrataVolumeNameIn>() == 528);
    assert!(offset_of!(StrataVolumeNameIn, name_chars) == 4);
    assert!(offset_of!(StrataVolumeNameIn, pdo_name) == 8);

    assert!(size_of::<StrataVolumeInfoOut>() == 88);
    assert!(offset_of!(StrataVolumeInfoOut, volume_flags) == 4);
    assert!(offset_of!(StrataVolumeInfoOut, instance_id) == 16);

    assert!(size_of::<StrataAckIn>() == 552);
    assert!(offset_of!(StrataAckIn, expected_instance_id) == 8);
    assert!(offset_of!(StrataAckIn, epoch_id) == 16);
    assert!(offset_of!(StrataAckIn, action) == 24);
    assert!(offset_of!(StrataAckIn, pdo_name) == 32);
};

fn is_missing_device_error(code: u32) -> bool {
    matches!(code, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
}

fn is_untracked_volume_error(code: u32) -> bool {
    matches!(code, ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND | ERROR_DEVICE_REMOVED | ERROR_DEV_NOT_EXIST)
}

fn encode_nt_device_name(name: &str) -> anyhow::Result<([u16; STRATA_CBT_MAX_NAME_CHARS], u32)> {
    ensure!(!name.is_empty(), "NT device name must not be empty");
    ensure!(!name.contains('\0'), "NT device name must not contain NUL");
    let units: Vec<u16> = name.encode_utf16().collect();
    ensure!(
        units.len() < STRATA_CBT_MAX_NAME_CHARS,
        "NT device name length {} exceeds limit {}",
        units.len(),
        STRATA_CBT_MAX_NAME_CHARS - 1
    );
    let mut out = [0u16; STRATA_CBT_MAX_NAME_CHARS];
    out[..units.len()].copy_from_slice(&units);
    Ok((out, units.len() as u32))
}

fn resolve_nt_device_name(volume_guid: &str) -> anyhow::Result<String> {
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

fn ioctl_out<In, Out: Default>(
    handle: &OwnedHandle,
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
    // SAFETY: `in_ptr` is null with `in_len == 0` or points to an initialized `#[repr(C)]` `In`;
    // `out` is a writable `#[repr(C)]` `Out` matching the driver IOCTL contract for `code`.
    let returned = unsafe {
        device_io_control(handle, None, code, in_ptr, in_len, (&raw mut out).cast(), size_of::<Out>() as u32)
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

fn ack_epoch(handle: &OwnedHandle, nt_name: &str, expected_instance_id: u64, action: u32) -> anyhow::Result<()> {
    let (pdo_name, name_chars) = encode_nt_device_name(nt_name)?;
    let input = StrataAckIn {
        abi_version: STRATA_CBT_ABI_VERSION,
        name_chars,
        expected_instance_id,
        epoch_id: 0,
        action,
        reserved0: 0,
        pdo_name,
    };
    // SAFETY: `input` is an initialized `StrataAckIn`; `IOCTL_STRATA_ACK_EPOCH` produces no output buffer.
    unsafe {
        device_io_control(
            handle,
            None,
            IOCTL_STRATA_ACK_EPOCH,
            (&raw const input).cast(),
            size_of::<StrataAckIn>() as u32,
            null_mut(),
            0,
        )
    }
    .map_err(|(err, _)| {
        anyhow::Error::new(win32_io_error(err)).context(format!("IOCTL_STRATA_ACK_EPOCH({nt_name}, action={action})"))
    })?;
    Ok(())
}

/// Holds a dedicated `\\.\MesaStrataCbt` handle while restore writes are suppressed so dropping
/// without `finish_reset_baseline` triggers driver `EvtFileCleanup` (`STRATA_VOL_FLAG_RESYNC_REQUIRED`).
pub struct RestoreSuppressionGuard {
    handle: OwnedHandle,
    nt_name: String,
    instance_id: u64,
    finished: bool,
}

impl RestoreSuppressionGuard {
    pub fn acquire(volume_guid: &str) -> anyhow::Result<Option<Self>> {
        let handle = match open_existing_raw(
            STRATA_CBT_USER_PATH,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            0,
        ) {
            Ok(h) => h,
            Err(err) if is_missing_device_error(err) => return Ok(None),
            Err(err) => {
                return Err(
                    anyhow::Error::new(win32_io_error(err)).context(format!("CreateFileW({STRATA_CBT_USER_PATH})"))
                );
            }
        };

        let info = ioctl_out::<(), StrataDriverInfoOut>(
            &handle,
            IOCTL_STRATA_GET_DRIVER_INFO,
            None,
            |o| o.abi_version,
            "IOCTL_STRATA_GET_DRIVER_INFO",
        )
        .map_err(|(_, e)| e)?;
        if (info.driver_flags & STRATA_DRV_FLAG_PASSTHROUGH) != 0 {
            return Ok(None);
        }

        let nt_name = resolve_nt_device_name(volume_guid)?;
        let (pdo_name, name_chars) = encode_nt_device_name(&nt_name)?;
        let query_in = StrataVolumeNameIn { abi_version: STRATA_CBT_ABI_VERSION, name_chars, pdo_name };
        let op = format!("IOCTL_STRATA_QUERY_VOLUME({nt_name})");
        let vol = match ioctl_out::<StrataVolumeNameIn, StrataVolumeInfoOut>(
            &handle,
            IOCTL_STRATA_QUERY_VOLUME,
            Some(&query_in),
            |o| o.abi_version,
            &op,
        ) {
            Ok(v) => v,
            Err((Some(err), _)) if is_untracked_volume_error(err) => return Ok(None),
            Err((_, e)) => return Err(e),
        };
        if (vol.volume_flags & STRATA_VOL_FLAG_TRACKING) == 0 {
            return Ok(None);
        }

        ack_epoch(&handle, &nt_name, vol.instance_id, STRATA_ACK_SUPPRESS_START)?;
        Ok(Some(Self { handle, nt_name, instance_id: vol.instance_id, finished: false }))
    }

    pub fn finish_reset_baseline(mut self) -> anyhow::Result<()> {
        ack_epoch(&self.handle, &self.nt_name, self.instance_id, STRATA_ACK_RESET_BASELINE)?;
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
