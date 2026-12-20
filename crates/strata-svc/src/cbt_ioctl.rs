// SPDX-License-Identifier: CC0-1.0

//! Portable `#[repr(C)]` mirror of `drivers/strata-drv/include/strata_cbt_ioctl.h`.
//!
//! Layout sizes, field offsets, and `CTL_CODE` hex values are asserted at compile time
//! against the C KMDF driver ABI.

use core::mem::{offset_of, size_of};

use anyhow::{bail, ensure};

pub const STRATA_CBT_ABI_VERSION: u32 = 1;
pub const STRATA_CBT_BLOCK_SHIFT: u32 = 16;
pub const STRATA_CBT_BLOCK_SIZE: u32 = 1 << STRATA_CBT_BLOCK_SHIFT;
// 64 PiB ceiling matching `strata_blockio::hash::MAX_BLOCK_SIZE_BYTES` and `strata_cbt_ioctl.h`.
pub const STRATA_CBT_MAX_VOLUME_BYTES: u64 = 64 * 1024 * 1024 * 1024 * 1024 * 1024;
pub const STRATA_CBT_MAX_NAME_CHARS: usize = 260;

pub const STRATA_CBT_USER_PATH: &str = r"\\.\MesaStrataCbt";

// Vendor-assigned device type in the Microsoft custom range (0x8000..0xFFFF).
pub const FILE_DEVICE_STRATA_CBT: u32 = 0x837A;

pub const METHOD_BUFFERED: u32 = 0;
pub const METHOD_OUT_DIRECT: u32 = 2;
pub const FILE_ANY_ACCESS: u32 = 0;
pub const FILE_READ_ACCESS: u32 = 0x0001;
pub const FILE_WRITE_ACCESS: u32 = 0x0002;

pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

pub const IOCTL_STRATA_GET_DRIVER_INFO: u32 =
    ctl_code(FILE_DEVICE_STRATA_CBT, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_STRATA_CHECKIN: u32 =
    ctl_code(FILE_DEVICE_STRATA_CBT, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
pub const IOCTL_STRATA_QUERY_VOLUME: u32 = ctl_code(FILE_DEVICE_STRATA_CBT, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_STRATA_ARM_SNAPSHOT: u32 =
    ctl_code(FILE_DEVICE_STRATA_CBT, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
pub const IOCTL_STRATA_FREEZE_EPOCH: u32 =
    ctl_code(FILE_DEVICE_STRATA_CBT, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);
pub const IOCTL_STRATA_READ_BITMAP: u32 = ctl_code(FILE_DEVICE_STRATA_CBT, 0x805, METHOD_OUT_DIRECT, FILE_READ_ACCESS);
pub const IOCTL_STRATA_ACK_EPOCH: u32 =
    ctl_code(FILE_DEVICE_STRATA_CBT, 0x806, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);

pub const STRATA_ACK_COMMIT: u32 = 1;
pub const STRATA_ACK_ABORT_MERGE: u32 = 2;
pub const STRATA_ACK_SUPPRESS_START: u32 = 3;
pub const STRATA_ACK_RESET_BASELINE: u32 = 4;

pub const STRATA_DRV_FLAG_PASSTHROUGH: u32 = 1 << 0;
pub const STRATA_DRV_FLAG_DISABLED_REG: u32 = 1 << 1;
pub const STRATA_DRV_FLAG_STRIKE_TRIPPED: u32 = 1 << 2;

pub const STRATA_VOL_FLAG_TRACKING: u32 = 1 << 0;
pub const STRATA_VOL_FLAG_OVERFLOW: u32 = 1 << 1;
pub const STRATA_VOL_FLAG_RESYNC_REQUIRED: u32 = 1 << 2;
pub const STRATA_VOL_FLAG_SUPPRESSED: u32 = 1 << 3;
pub const STRATA_VOL_FLAG_ARMED: u32 = 1 << 4;
pub const STRATA_VOL_FLAG_FROZEN: u32 = 1 << 5;
pub const STRATA_VOL_FLAG_NO_FLUSH_BARRIER: u32 = 1 << 6;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrataDriverInfoOut {
    pub abi_version: u32,
    pub driver_flags: u32,
    pub boot_strike_count: u32,
    pub attached_volume_count: u32,
    pub boot_id: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrataVolumeNameIn {
    pub abi_version: u32,
    pub name_chars: u32,
    pub pdo_name: [u16; STRATA_CBT_MAX_NAME_CHARS],
}

impl Default for StrataVolumeNameIn {
    fn default() -> Self {
        Self { abi_version: 0, name_chars: 0, pdo_name: [0; STRATA_CBT_MAX_NAME_CHARS] }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrataVolumeInfoOut {
    pub abi_version: u32,
    pub volume_flags: u32,
    pub block_size: u32,
    pub reserved0: u32,
    pub instance_id: u64,
    pub volume_size_bytes: u64,
    pub block_count: u64,
    pub current_epoch_id: u64,
    pub volsnap_flush_seq: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrataArmIn {
    pub abi_version: u32,
    pub name_chars: u32,
    pub expected_instance_id: u64,
    pub pdo_name: [u16; STRATA_CBT_MAX_NAME_CHARS],
}

impl Default for StrataArmIn {
    fn default() -> Self {
        Self { abi_version: 0, name_chars: 0, expected_instance_id: 0, pdo_name: [0; STRATA_CBT_MAX_NAME_CHARS] }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrataArmOut {
    pub abi_version: u32,
    pub volume_flags: u32,
    pub arm_token: u64,
    pub active_epoch_id: u64,
    pub volume_size_bytes: u64,
    pub block_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrataFreezeIn {
    pub abi_version: u32,
    pub name_chars: u32,
    pub expected_instance_id: u64,
    pub arm_token: u64,
    pub pdo_name: [u16; STRATA_CBT_MAX_NAME_CHARS],
}

impl Default for StrataFreezeIn {
    fn default() -> Self {
        Self {
            abi_version: 0,
            name_chars: 0,
            expected_instance_id: 0,
            arm_token: 0,
            pdo_name: [0; STRATA_CBT_MAX_NAME_CHARS],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrataFreezeOut {
    pub abi_version: u32,
    pub epoch_flags: u32,
    pub epoch_id: u64,
    pub volume_size_bytes: u64,
    pub block_count: u64,
    pub bitmap_bytes: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrataReadBitmapIn {
    pub abi_version: u32,
    pub name_chars: u32,
    pub expected_instance_id: u64,
    pub epoch_id: u64,
    pub byte_offset: u64,
    pub pdo_name: [u16; STRATA_CBT_MAX_NAME_CHARS],
}

impl Default for StrataReadBitmapIn {
    fn default() -> Self {
        Self {
            abi_version: 0,
            name_chars: 0,
            expected_instance_id: 0,
            epoch_id: 0,
            byte_offset: 0,
            pdo_name: [0; STRATA_CBT_MAX_NAME_CHARS],
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrataAckIn {
    pub abi_version: u32,
    pub name_chars: u32,
    pub expected_instance_id: u64,
    pub epoch_id: u64,
    pub action: u32,
    pub reserved0: u32,
    pub pdo_name: [u16; STRATA_CBT_MAX_NAME_CHARS],
}

impl Default for StrataAckIn {
    fn default() -> Self {
        Self {
            abi_version: 0,
            name_chars: 0,
            expected_instance_id: 0,
            epoch_id: 0,
            action: 0,
            reserved0: 0,
            pdo_name: [0; STRATA_CBT_MAX_NAME_CHARS],
        }
    }
}

const _: () = {
    assert!(size_of::<StrataDriverInfoOut>() == 32);
    assert!(offset_of!(StrataDriverInfoOut, abi_version) == 0);
    assert!(offset_of!(StrataDriverInfoOut, driver_flags) == 4);
    assert!(offset_of!(StrataDriverInfoOut, boot_strike_count) == 8);
    assert!(offset_of!(StrataDriverInfoOut, attached_volume_count) == 12);
    assert!(offset_of!(StrataDriverInfoOut, boot_id) == 16);

    assert!(size_of::<StrataVolumeNameIn>() == 528);
    assert!(offset_of!(StrataVolumeNameIn, name_chars) == 4);
    assert!(offset_of!(StrataVolumeNameIn, pdo_name) == 8);

    assert!(size_of::<StrataVolumeInfoOut>() == 56);
    assert!(offset_of!(StrataVolumeInfoOut, block_size) == 8);
    assert!(offset_of!(StrataVolumeInfoOut, reserved0) == 12);
    assert!(offset_of!(StrataVolumeInfoOut, instance_id) == 16);
    assert!(offset_of!(StrataVolumeInfoOut, volume_size_bytes) == 24);
    assert!(offset_of!(StrataVolumeInfoOut, block_count) == 32);
    assert!(offset_of!(StrataVolumeInfoOut, current_epoch_id) == 40);
    assert!(offset_of!(StrataVolumeInfoOut, volsnap_flush_seq) == 48);

    assert!(size_of::<StrataArmIn>() == 536);
    assert!(offset_of!(StrataArmIn, expected_instance_id) == 8);
    assert!(offset_of!(StrataArmIn, pdo_name) == 16);

    assert!(size_of::<StrataArmOut>() == 40);
    assert!(offset_of!(StrataArmOut, arm_token) == 8);
    assert!(offset_of!(StrataArmOut, active_epoch_id) == 16);
    assert!(offset_of!(StrataArmOut, volume_size_bytes) == 24);
    assert!(offset_of!(StrataArmOut, block_count) == 32);

    assert!(size_of::<StrataFreezeIn>() == 544);
    assert!(offset_of!(StrataFreezeIn, arm_token) == 16);
    assert!(offset_of!(StrataFreezeIn, pdo_name) == 24);

    assert!(size_of::<StrataFreezeOut>() == 40);
    assert!(offset_of!(StrataFreezeOut, epoch_id) == 8);
    assert!(offset_of!(StrataFreezeOut, volume_size_bytes) == 16);
    assert!(offset_of!(StrataFreezeOut, block_count) == 24);
    assert!(offset_of!(StrataFreezeOut, bitmap_bytes) == 32);

    assert!(size_of::<StrataReadBitmapIn>() == 552);
    assert!(offset_of!(StrataReadBitmapIn, epoch_id) == 16);
    assert!(offset_of!(StrataReadBitmapIn, byte_offset) == 24);
    assert!(offset_of!(StrataReadBitmapIn, pdo_name) == 32);

    assert!(size_of::<StrataAckIn>() == 552);
    assert!(offset_of!(StrataAckIn, epoch_id) == 16);
    assert!(offset_of!(StrataAckIn, action) == 24);
    assert!(offset_of!(StrataAckIn, reserved0) == 28);
    assert!(offset_of!(StrataAckIn, pdo_name) == 32);
};

/// Encodes an NT device path (e.g. `\Device\HarddiskVolume3`) as a NUL-terminated UTF-16 buffer
/// matching `StrataFindVolumeByName` in `control.c`.
pub fn encode_nt_device_name(name: &str) -> anyhow::Result<([u16; STRATA_CBT_MAX_NAME_CHARS], u32)> {
    ensure!(!name.is_empty(), "NT device name must not be empty");
    let mut buf = [0u16; STRATA_CBT_MAX_NAME_CHARS];
    let mut len = 0usize;
    for unit in name.encode_utf16() {
        ensure!(unit != 0, "NT device name must not contain embedded NUL");
        // Reserve the final slot for the mandatory trailing NUL terminator.
        ensure!(
            len < STRATA_CBT_MAX_NAME_CHARS - 1,
            "NT device name exceeds {} UTF-16 code units",
            STRATA_CBT_MAX_NAME_CHARS - 1
        );
        buf[len] = unit;
        len += 1;
    }
    Ok((buf, len as u32))
}

/// Computes the driver's expected `(block_count, bitmap_bytes)` for `volume_size_bytes`,
/// matching `StrataCbtComputeLayout` in `cbt_core.c`.
pub fn cbt_expected_layout(volume_size_bytes: u64) -> Option<(u64, u64)> {
    if volume_size_bytes == 0 || volume_size_bytes > STRATA_CBT_MAX_VOLUME_BYTES {
        return None;
    }
    let block_count = (volume_size_bytes + (u64::from(STRATA_CBT_BLOCK_SIZE) - 1)) >> STRATA_CBT_BLOCK_SHIFT;
    let word_count = (block_count + 63) >> 6;
    let bitmap_bytes = word_count << 3;
    Some((block_count, bitmap_bytes))
}

pub fn format_boot_id(boot_id: &[u8; 16]) -> String {
    hex::encode(boot_id)
}

pub fn decode_boot_id(s: &str) -> anyhow::Result<[u8; 16]> {
    let trimmed = s.trim();
    if trimmed.len() != 32 {
        bail!("boot_id must be 32 hex characters, got {}", trimmed.len());
    }
    let mut out = [0u8; 16];
    hex::decode_to_slice(trimmed, &mut out).map_err(|e| anyhow::anyhow!("invalid boot_id hex: {e}"))?;
    Ok(out)
}

pub fn format_driver_flags(flags: u32) -> String {
    let mut parts = Vec::new();
    if (flags & STRATA_DRV_FLAG_PASSTHROUGH) != 0 {
        parts.push("PASSTHROUGH");
    }
    if (flags & STRATA_DRV_FLAG_DISABLED_REG) != 0 {
        parts.push("DISABLED_REG");
    }
    if (flags & STRATA_DRV_FLAG_STRIKE_TRIPPED) != 0 {
        parts.push("STRIKE_TRIPPED");
    }
    if parts.is_empty() { "none".to_string() } else { parts.join("|") }
}

pub fn format_volume_flags(flags: u32) -> String {
    let mut parts = Vec::new();
    if (flags & STRATA_VOL_FLAG_TRACKING) != 0 {
        parts.push("TRACKING");
    }
    if (flags & STRATA_VOL_FLAG_OVERFLOW) != 0 {
        parts.push("OVERFLOW");
    }
    if (flags & STRATA_VOL_FLAG_RESYNC_REQUIRED) != 0 {
        parts.push("RESYNC_REQUIRED");
    }
    if (flags & STRATA_VOL_FLAG_SUPPRESSED) != 0 {
        parts.push("SUPPRESSED");
    }
    if (flags & STRATA_VOL_FLAG_ARMED) != 0 {
        parts.push("ARMED");
    }
    if (flags & STRATA_VOL_FLAG_FROZEN) != 0 {
        parts.push("FROZEN");
    }
    if (flags & STRATA_VOL_FLAG_NO_FLUSH_BARRIER) != 0 {
        parts.push("NO_FLUSH_BARRIER");
    }
    if parts.is_empty() { "none".to_string() } else { parts.join("|") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_codes_match_driver_header_hex() {
        assert_eq!(IOCTL_STRATA_GET_DRIVER_INFO, 0x837A_6000);
        assert_eq!(IOCTL_STRATA_CHECKIN, 0x837A_E004);
        assert_eq!(IOCTL_STRATA_QUERY_VOLUME, 0x837A_6008);
        assert_eq!(IOCTL_STRATA_ARM_SNAPSHOT, 0x837A_E00C);
        assert_eq!(IOCTL_STRATA_FREEZE_EPOCH, 0x837A_E010);
        assert_eq!(IOCTL_STRATA_READ_BITMAP, 0x837A_6016);
        assert_eq!(IOCTL_STRATA_ACK_EPOCH, 0x837A_E018);
    }

    #[test]
    fn nt_device_name_encoding_and_boot_id_edges() {
        let (buf, len) = encode_nt_device_name(r"\Device\HarddiskVolume3").unwrap();
        assert_eq!(len, 23);
        assert_eq!(buf[23], 0);
        assert_eq!(String::from_utf16(&buf[..len as usize]).unwrap(), r"\Device\HarddiskVolume3");

        // Exact max boundary (259 UTF-16 code units + trailing NUL).
        let exact = "a".repeat(STRATA_CBT_MAX_NAME_CHARS - 1);
        let (buf_max, len_max) = encode_nt_device_name(&exact).unwrap();
        assert_eq!(len_max as usize, STRATA_CBT_MAX_NAME_CHARS - 1);
        assert_eq!(buf_max[STRATA_CBT_MAX_NAME_CHARS - 1], 0);

        // Surrogate pair uses 2 UTF-16 code units, crossing the 259-unit cap cleanly.
        let overflow_surrogate = format!("{}🚀", "a".repeat(STRATA_CBT_MAX_NAME_CHARS - 2));
        assert!(encode_nt_device_name(&overflow_surrogate).is_err());
        assert!(encode_nt_device_name("").is_err());
        assert!(encode_nt_device_name("\\Device\\Harddisk\0Volume3").is_err());
        assert!(encode_nt_device_name(&"a".repeat(STRATA_CBT_MAX_NAME_CHARS)).is_err());

        let id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe];
        let enc = format_boot_id(&id);
        assert_eq!(enc, "0123456789abcdef1032547698badcfe");
        assert_eq!(decode_boot_id(&enc).unwrap(), id);
        assert!(decode_boot_id("0123").is_err());
        assert!(decode_boot_id(&"z".repeat(32)).is_err());

        assert_eq!(cbt_expected_layout(0), None);
        assert_eq!(cbt_expected_layout(1 << 40), Some((1 << 24, 2 << 20)));
        assert_eq!(cbt_expected_layout(STRATA_CBT_MAX_VOLUME_BYTES + 1), None);
    }
}
