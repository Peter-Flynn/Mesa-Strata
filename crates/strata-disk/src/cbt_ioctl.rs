// SPDX-License-Identifier: CC0-1.0

//! Portable `#[repr(C)]` mirror of `drivers/strata-drv/include/strata_cbt_ioctl.h`.
//!
//! Layout sizes, field offsets, and `CTL_CODE` hex values are asserted at compile time
//! against the C KMDF driver ABI.

use core::fmt::Write as _;
use core::mem::{offset_of, size_of};

use anyhow::ensure;

pub use crate::layout::STRATA_CBT_STORE_TYPE_GUID;

pub const STRATA_CBT_ABI_VERSION: u32 = 1;
pub const STRATA_CBT_BLOCK_SHIFT: u32 = 16;
pub const STRATA_CBT_BLOCK_SIZE: u32 = 1 << STRATA_CBT_BLOCK_SHIFT;
// 64 PiB ceiling matching `strata_blockio::hash::MAX_BLOCK_SIZE_BYTES` and `strata_cbt_ioctl.h`.
pub const STRATA_CBT_MAX_VOLUME_BYTES: u64 = 64 * 1024 * 1024 * 1024 * 1024 * 1024;
pub const STRATA_CBT_MAX_NAME_CHARS: usize = 260;

pub const STRATA_CBT_USER_PATH: &str = r"\\.\MesaStrataCbt";

pub const STRATA_STORE_PAGE_SIZE: usize = 4096;
pub const STRATA_STORE_MIN_BYTES: u64 = 16 * 1024 * 1024;
pub const STRATA_STORE_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const STRATA_STORE_VERSION: u32 = 1;
pub const STRATA_STORE_STATE_VALID_SHUTDOWN: u32 = 1;
pub const STRATA_STORE_STATE_CONSUMED: u32 = 2;

// Vendor-assigned device type in the Microsoft custom range (0x8000..0xFFFF).
pub const FILE_DEVICE_STRATA_CBT: u32 = 0x837A;

pub const METHOD_BUFFERED: u32 = 0;
pub const METHOD_OUT_DIRECT: u32 = 2;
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
pub const IOCTL_STRATA_STORE_CONTROL: u32 =
    ctl_code(FILE_DEVICE_STRATA_CBT, 0x807, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS);

pub const STRATA_ACK_COMMIT: u32 = 1;
pub const STRATA_ACK_ABORT_MERGE: u32 = 2;
pub const STRATA_ACK_SUPPRESS_START: u32 = 3;
pub const STRATA_ACK_RESET_BASELINE: u32 = 4;

pub const STRATA_STORE_ACTION_CONFIGURE: u32 = 1;
pub const STRATA_STORE_ACTION_CLEAR: u32 = 2;
pub const STRATA_STORE_ACTION_INVALIDATE: u32 = 3;

pub const STRATA_DRV_FLAG_PASSTHROUGH: u32 = 1 << 0;
pub const STRATA_DRV_FLAG_DISABLED_REG: u32 = 1 << 1;
pub const STRATA_DRV_FLAG_STRIKE_TRIPPED: u32 = 1 << 2;
pub const STRATA_DRV_FLAG_STORE_CONFIGURED: u32 = 1 << 3;
pub const STRATA_DRV_FLAG_STORE_BOUND: u32 = 1 << 4;
pub const STRATA_DRV_FLAG_STORE_LOADED_BOOT: u32 = 1 << 5;

pub const STRATA_VOL_FLAG_TRACKING: u32 = 1 << 0;
pub const STRATA_VOL_FLAG_OVERFLOW: u32 = 1 << 1;
pub const STRATA_VOL_FLAG_RESYNC_REQUIRED: u32 = 1 << 2;
pub const STRATA_VOL_FLAG_SUPPRESSED: u32 = 1 << 3;
pub const STRATA_VOL_FLAG_ARMED: u32 = 1 << 4;
pub const STRATA_VOL_FLAG_FROZEN: u32 = 1 << 5;
pub const STRATA_VOL_FLAG_NO_FLUSH_BARRIER: u32 = 1 << 6;
pub const STRATA_VOL_FLAG_PERSISTED_BOOT: u32 = 1 << 7;
pub const STRATA_VOL_FLAG_HAS_GPT_GUID: u32 = 1 << 8;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrataDriverInfoOut {
    pub abi_version: u32,
    pub driver_flags: u32,
    pub boot_strike_count: u32,
    pub attached_volume_count: u32,
    pub boot_id: [u8; 16],
    pub store_partition_guid: [u8; 16],
    pub store_slot_seq: u64,
    pub store_persisted_volumes: u32,
    pub store_last_status: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrataVolumeNameIn {
    pub abi_version: u32,
    pub name_chars: u32,
    pub pdo_name: [u16; STRATA_CBT_MAX_NAME_CHARS],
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
    pub continuity_id: [u8; 16],
    pub gpt_partition_guid: [u8; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrataArmIn {
    pub abi_version: u32,
    pub name_chars: u32,
    pub expected_instance_id: u64,
    pub pdo_name: [u16; STRATA_CBT_MAX_NAME_CHARS],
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

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrataFreezeOut {
    pub abi_version: u32,
    pub epoch_flags: u32,
    pub epoch_id: u64,
    pub volume_size_bytes: u64,
    pub block_count: u64,
    pub bitmap_bytes: u64,
    pub continuity_id: [u8; 16],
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

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrataStoreControlIn {
    pub abi_version: u32,
    pub action: u32,
    pub reserved0: u32,
    pub store_partition_guid: [u8; 16],
}

const _: () = {
    assert!(size_of::<StrataDriverInfoOut>() == 64);
    assert!(offset_of!(StrataDriverInfoOut, abi_version) == 0);
    assert!(offset_of!(StrataDriverInfoOut, driver_flags) == 4);
    assert!(offset_of!(StrataDriverInfoOut, boot_strike_count) == 8);
    assert!(offset_of!(StrataDriverInfoOut, attached_volume_count) == 12);
    assert!(offset_of!(StrataDriverInfoOut, boot_id) == 16);
    assert!(offset_of!(StrataDriverInfoOut, store_partition_guid) == 32);
    assert!(offset_of!(StrataDriverInfoOut, store_slot_seq) == 48);
    assert!(offset_of!(StrataDriverInfoOut, store_persisted_volumes) == 56);
    assert!(offset_of!(StrataDriverInfoOut, store_last_status) == 60);

    assert!(size_of::<StrataVolumeNameIn>() == 528);
    assert!(offset_of!(StrataVolumeNameIn, name_chars) == 4);
    assert!(offset_of!(StrataVolumeNameIn, pdo_name) == 8);

    assert!(size_of::<StrataVolumeInfoOut>() == 88);
    assert!(offset_of!(StrataVolumeInfoOut, block_size) == 8);
    assert!(offset_of!(StrataVolumeInfoOut, reserved0) == 12);
    assert!(offset_of!(StrataVolumeInfoOut, instance_id) == 16);
    assert!(offset_of!(StrataVolumeInfoOut, volume_size_bytes) == 24);
    assert!(offset_of!(StrataVolumeInfoOut, block_count) == 32);
    assert!(offset_of!(StrataVolumeInfoOut, current_epoch_id) == 40);
    assert!(offset_of!(StrataVolumeInfoOut, volsnap_flush_seq) == 48);
    assert!(offset_of!(StrataVolumeInfoOut, continuity_id) == 56);
    assert!(offset_of!(StrataVolumeInfoOut, gpt_partition_guid) == 72);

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

    assert!(size_of::<StrataFreezeOut>() == 56);
    assert!(offset_of!(StrataFreezeOut, epoch_id) == 8);
    assert!(offset_of!(StrataFreezeOut, volume_size_bytes) == 16);
    assert!(offset_of!(StrataFreezeOut, block_count) == 24);
    assert!(offset_of!(StrataFreezeOut, bitmap_bytes) == 32);
    assert!(offset_of!(StrataFreezeOut, continuity_id) == 40);

    assert!(size_of::<StrataReadBitmapIn>() == 552);
    assert!(offset_of!(StrataReadBitmapIn, epoch_id) == 16);
    assert!(offset_of!(StrataReadBitmapIn, byte_offset) == 24);
    assert!(offset_of!(StrataReadBitmapIn, pdo_name) == 32);

    assert!(size_of::<StrataAckIn>() == 552);
    assert!(offset_of!(StrataAckIn, epoch_id) == 16);
    assert!(offset_of!(StrataAckIn, action) == 24);
    assert!(offset_of!(StrataAckIn, reserved0) == 28);
    assert!(offset_of!(StrataAckIn, pdo_name) == 32);

    assert!(size_of::<StrataStoreControlIn>() == 28);
    assert!(offset_of!(StrataStoreControlIn, action) == 4);
    assert!(offset_of!(StrataStoreControlIn, reserved0) == 8);
    assert!(offset_of!(StrataStoreControlIn, store_partition_guid) == 12);
};

// Matches `StrataStoreComputeGeometry` in `drivers/strata-drv/src/cbt_store.c`.
pub fn store_slot_bytes(partition_bytes: u64) -> Option<u64> {
    if !(STRATA_STORE_MIN_BYTES..=STRATA_STORE_MAX_BYTES).contains(&partition_bytes) {
        return None;
    }
    Some((partition_bytes / 2) & !(STRATA_STORE_PAGE_SIZE as u64 - 1))
}

// Relative offsets `(0, slot_bytes)` for both 4 KiB slot headers matching `StrataStoreComputeGeometry`
// (`(partition_bytes >> 1) & !4095`), returning `None` when `partition_bytes < 8192`.
pub fn store_slot_header_offsets(partition_bytes: u64) -> Option<(u64, u64)> {
    let page = STRATA_STORE_PAGE_SIZE as u64;
    let slot_bytes = (partition_bytes >> 1) & !(page - 1);
    if slot_bytes < page || slot_bytes.checked_add(page).is_none_or(|end| end > partition_bytes) {
        return None;
    }
    Some((0, slot_bytes))
}

// Conservative superset of `StrataStoreSelectSlot` in `drivers/strata-drv/src/cbt_store.c`:
// only headers with `Magic[0..8] == "STRATACB"` and `SlotState[16..20] == VALID_SHUTDOWN (1)`
// can be loaded on boot; returns `SlotSeq[24..32]` so dual-valid stores invalidate lower seq first.
pub fn slot_header_valid_shutdown_seq(hdr: &[u8; STRATA_STORE_PAGE_SIZE]) -> Option<u64> {
    if &hdr[0..8] == b"STRATACB"
        && u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) == STRATA_STORE_STATE_VALID_SHUTDOWN
    {
        Some(u64::from_le_bytes(hdr[24..32].try_into().expect("8-byte SlotSeq slice")))
    } else {
        None
    }
}

// Plans offline slot-header zeroing offsets in safe order:
// - Never touches `CONSUMED`, `EMPTY`, or non-Strata headers (zeroing a newer `CONSUMED` slot
//   before an older `VALID_SHUTDOWN` slot would resurrect the older slot if interrupted).
// - When both slots are `VALID_SHUTDOWN`, zeroes the lower-`SlotSeq` slot first so an
//   interruption or cancellation can never expose a superseded older slot.
pub fn plan_slot_header_invalidations(
    slot_a_hdr: &[u8; STRATA_STORE_PAGE_SIZE],
    slot_b_hdr: &[u8; STRATA_STORE_PAGE_SIZE],
    slot_a_off: u64,
    slot_b_off: u64,
) -> Vec<u64> {
    match (slot_header_valid_shutdown_seq(slot_a_hdr), slot_header_valid_shutdown_seq(slot_b_hdr)) {
        (None, None) => Vec::new(),
        (Some(_), None) => vec![slot_a_off],
        (None, Some(_)) => vec![slot_b_off],
        (Some(seq_a), Some(seq_b)) if seq_b < seq_a => vec![slot_b_off, slot_a_off],
        (Some(_), Some(_)) => vec![slot_a_off, slot_b_off],
    }
}

// Matches `StrataStoreBuildConsumedHeader` in `drivers/strata-drv/src/cbt_store.c`.
pub fn build_consumed_slot_header(store_partition_guid: [u8; 16], slot_seq: u64) -> [u8; STRATA_STORE_PAGE_SIZE] {
    let mut page = [0u8; STRATA_STORE_PAGE_SIZE];
    page[0..8].copy_from_slice(b"STRATACB");
    page[8..12].copy_from_slice(&STRATA_STORE_VERSION.to_le_bytes());
    page[12..16].copy_from_slice(&(STRATA_STORE_PAGE_SIZE as u32).to_le_bytes());
    page[16..20].copy_from_slice(&STRATA_STORE_STATE_CONSUMED.to_le_bytes());
    // VolumeCount [20..24] = 0
    page[24..32].copy_from_slice(&slot_seq.to_le_bytes());
    page[32..48].copy_from_slice(&store_partition_guid);
    // DirectoryBytes [48..56] = 0, PayloadBytes [56..64] = 0
    let empty_sha = strata_proto::crypto::sha256(&[]);
    page[64..96].copy_from_slice(&empty_sha);
    // HeaderSha256 [96..128] is zero while hashing the full 4096-byte header.
    let hdr_sha = strata_proto::crypto::sha256(&page);
    page[96..128].copy_from_slice(&hdr_sha);
    page
}

// WDK `STORAGE_BUS_TYPE` (`ntddstor.h`) values mirrored for Model 1B CBT store fixed-local
// bus allowlisting (must stay identical to `StrataStoreIsAllowedBusDescriptor` in `driver.h`).
pub const STORAGE_BUS_TYPE_UNKNOWN: u32 = 0x00;
pub const STORAGE_BUS_TYPE_SCSI: u32 = 0x01;
pub const STORAGE_BUS_TYPE_ATAPI: u32 = 0x02;
pub const STORAGE_BUS_TYPE_ATA: u32 = 0x03;
pub const STORAGE_BUS_TYPE_1394: u32 = 0x04;
pub const STORAGE_BUS_TYPE_SSA: u32 = 0x05;
pub const STORAGE_BUS_TYPE_FIBRE: u32 = 0x06;
pub const STORAGE_BUS_TYPE_USB: u32 = 0x07;
pub const STORAGE_BUS_TYPE_RAID: u32 = 0x08;
pub const STORAGE_BUS_TYPE_ISCSI: u32 = 0x09;
pub const STORAGE_BUS_TYPE_SAS: u32 = 0x0A;
pub const STORAGE_BUS_TYPE_SATA: u32 = 0x0B;
pub const STORAGE_BUS_TYPE_SD: u32 = 0x0C;
pub const STORAGE_BUS_TYPE_MMC: u32 = 0x0D;
pub const STORAGE_BUS_TYPE_VIRTUAL: u32 = 0x0E;
pub const STORAGE_BUS_TYPE_FILE_BACKED_VIRTUAL: u32 = 0x0F;
pub const STORAGE_BUS_TYPE_SPACES: u32 = 0x10;
pub const STORAGE_BUS_TYPE_NVME: u32 = 0x11;
pub const STORAGE_BUS_TYPE_SCM: u32 = 0x12;
pub const STORAGE_BUS_TYPE_UFS: u32 = 0x13;
pub const STORAGE_BUS_TYPE_NVMEOF: u32 = 0x14;

pub fn check_cbt_store_bus_type(bus_type: u32, removable_media: bool) -> anyhow::Result<()> {
    if removable_media {
        anyhow::bail!("Model 1B CBT store requires non-removable media (bus type {bus_type}, RemovableMedia=1)");
    }
    match bus_type {
        STORAGE_BUS_TYPE_NVME
        | STORAGE_BUS_TYPE_SATA
        | STORAGE_BUS_TYPE_SCSI
        | STORAGE_BUS_TYPE_SAS
        | STORAGE_BUS_TYPE_ATA
        | STORAGE_BUS_TYPE_RAID
        | STORAGE_BUS_TYPE_FIBRE
        | STORAGE_BUS_TYPE_SPACES
        | STORAGE_BUS_TYPE_SCM
        | STORAGE_BUS_TYPE_UFS
        | STORAGE_BUS_TYPE_MMC => Ok(()),
        STORAGE_BUS_TYPE_FILE_BACKED_VIRTUAL => anyhow::bail!(
            "bus type BusTypeFileBackedVirtual ({bus_type}) is not boot-safe for Model 1B CBT store (guest-attached VHD/VHDX)"
        ),
        STORAGE_BUS_TYPE_VIRTUAL => {
            anyhow::bail!("bus type BusTypeVirtual ({bus_type}) is not boot-safe for Model 1B CBT store")
        }
        STORAGE_BUS_TYPE_ISCSI => {
            anyhow::bail!("bus type BusTypeiScsi ({bus_type}) is not boot-safe for Model 1B CBT store")
        }
        STORAGE_BUS_TYPE_NVMEOF => {
            anyhow::bail!("bus type BusTypeNvmeof ({bus_type}) is not boot-safe for Model 1B CBT store")
        }
        STORAGE_BUS_TYPE_USB => {
            anyhow::bail!("bus type BusTypeUsb ({bus_type}) is removable and unsupported for Model 1B CBT store")
        }
        STORAGE_BUS_TYPE_SD => {
            anyhow::bail!("bus type BusTypeSd ({bus_type}) is removable and unsupported for Model 1B CBT store")
        }
        _ => anyhow::bail!("bus type {bus_type} is not in the fixed-local boot-safe Model 1B CBT store allowlist"),
    }
}

// Matches `StrataFindVolumeByName` in `drivers/strata-drv/src/control.c`.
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

// Matches `StrataCbtComputeLayout` in `drivers/strata-drv/src/cbt_core.c`.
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
    let mut out = String::with_capacity(boot_id.len() * 2);
    for b in boot_id {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn driver_state_str(flags: u32) -> &'static str {
    if (flags & STRATA_DRV_FLAG_PASSTHROUGH) != 0 { "passthrough" } else { "tracking" }
}

fn format_flags(flags: u32, table: &[(u32, &str)]) -> String {
    let parts: Vec<&str> = table.iter().filter(|&&(bit, _)| (flags & bit) != 0).map(|&(_, name)| name).collect();
    if parts.is_empty() { "none".to_string() } else { parts.join("|") }
}

pub fn format_driver_flags(flags: u32) -> String {
    format_flags(
        flags,
        &[
            (STRATA_DRV_FLAG_PASSTHROUGH, "PASSTHROUGH"),
            (STRATA_DRV_FLAG_DISABLED_REG, "DISABLED_REG"),
            (STRATA_DRV_FLAG_STRIKE_TRIPPED, "STRIKE_TRIPPED"),
            (STRATA_DRV_FLAG_STORE_CONFIGURED, "STORE_CONFIGURED"),
            (STRATA_DRV_FLAG_STORE_BOUND, "STORE_BOUND"),
            (STRATA_DRV_FLAG_STORE_LOADED_BOOT, "STORE_LOADED_BOOT"),
        ],
    )
}

pub fn format_volume_flags(flags: u32) -> String {
    format_flags(
        flags,
        &[
            (STRATA_VOL_FLAG_TRACKING, "TRACKING"),
            (STRATA_VOL_FLAG_OVERFLOW, "OVERFLOW"),
            (STRATA_VOL_FLAG_RESYNC_REQUIRED, "RESYNC_REQUIRED"),
            (STRATA_VOL_FLAG_SUPPRESSED, "SUPPRESSED"),
            (STRATA_VOL_FLAG_ARMED, "ARMED"),
            (STRATA_VOL_FLAG_FROZEN, "FROZEN"),
            (STRATA_VOL_FLAG_NO_FLUSH_BARRIER, "NO_FLUSH_BARRIER"),
            (STRATA_VOL_FLAG_PERSISTED_BOOT, "PERSISTED_BOOT"),
            (STRATA_VOL_FLAG_HAS_GPT_GUID, "HAS_GPT_GUID"),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_codes_and_store_guid_match_driver_header() {
        assert_eq!(IOCTL_STRATA_GET_DRIVER_INFO, 0x837A_6000);
        assert_eq!(IOCTL_STRATA_CHECKIN, 0x837A_E004);
        assert_eq!(IOCTL_STRATA_QUERY_VOLUME, 0x837A_6008);
        assert_eq!(IOCTL_STRATA_ARM_SNAPSHOT, 0x837A_E00C);
        assert_eq!(IOCTL_STRATA_FREEZE_EPOCH, 0x837A_E010);
        assert_eq!(IOCTL_STRATA_READ_BITMAP, 0x837A_6016);
        assert_eq!(IOCTL_STRATA_ACK_EPOCH, 0x837A_E018);
        assert_eq!(IOCTL_STRATA_STORE_CONTROL, 0x837A_E01C);
        assert_eq!(
            STRATA_CBT_STORE_TYPE_GUID,
            [0xc4, 0x52, 0x7e, 0x9b, 0x8a, 0x3f, 0x61, 0x4d, 0xa8, 0x2e, 0x1c, 0x4f, 0x7b, 0x90, 0xe3, 0x52,]
        );
    }

    #[test]
    fn consumed_slot_header_and_geometry_match_c_codec() {
        assert_eq!(store_slot_bytes(STRATA_STORE_MIN_BYTES - 1), None);
        assert_eq!(store_slot_bytes(STRATA_STORE_MAX_BYTES + 1), None);
        assert_eq!(store_slot_bytes(32 * 1024 * 1024), Some(16 * 1024 * 1024));
        assert_eq!(store_slot_bytes(16 * 1024 * 1024 + 512), Some(8 * 1024 * 1024));

        for tiny in [0u64, 4095, 4096, 8191] {
            assert_eq!(store_slot_header_offsets(tiny), None);
        }
        assert_eq!(store_slot_header_offsets(8192), Some((0, 4096)));
        assert_eq!(store_slot_header_offsets(12_288), Some((0, 4096)));
        for sz in [
            STRATA_STORE_MIN_BYTES,
            STRATA_STORE_MIN_BYTES + 512,
            STRATA_STORE_MIN_BYTES + 4096,
            32 * 1024 * 1024,
            STRATA_STORE_MAX_BYTES,
        ] {
            assert_eq!(store_slot_header_offsets(sz), store_slot_bytes(sz).map(|s| (0, s)));
        }
        let max_off = store_slot_header_offsets(u64::MAX).unwrap();
        assert_eq!(max_off, (0, (u64::MAX >> 1) & !(STRATA_STORE_PAGE_SIZE as u64 - 1)));
        assert!(max_off.1.checked_add(STRATA_STORE_PAGE_SIZE as u64).is_some());

        let guid = [0x11u8; 16];
        let hdr = build_consumed_slot_header(guid, 0);
        assert_eq!(&hdr[0..8], b"STRATACB");
        assert_eq!(u32::from_le_bytes(hdr[8..12].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(hdr[12..16].try_into().unwrap()), 4096);
        assert_eq!(u32::from_le_bytes(hdr[16..20].try_into().unwrap()), STRATA_STORE_STATE_CONSUMED);
        assert_eq!(u32::from_le_bytes(hdr[20..24].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(hdr[24..32].try_into().unwrap()), 0);
        assert_eq!(&hdr[32..48], &guid);
        assert_eq!(u64::from_le_bytes(hdr[48..56].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(hdr[56..64].try_into().unwrap()), 0);
        // SHA-256("") = e3b0c442...
        assert_eq!(hdr[64], 0xe3);
        assert_eq!(hdr[65], 0xb0);
        assert_eq!(hdr[95], 0x55);
        // Verify HeaderSha256 recomputes identically when zeroed.
        let mut check = hdr;
        check[96..128].fill(0);
        assert_eq!(&hdr[96..128], &strata_proto::crypto::sha256(&check));

        let zero = [0u8; STRATA_STORE_PAGE_SIZE];
        assert_eq!(slot_header_valid_shutdown_seq(&zero), None);
        assert_eq!(slot_header_valid_shutdown_seq(&hdr), None);

        let make_valid_shutdown = |seq: u64| {
            let mut page = build_consumed_slot_header(guid, seq);
            page[16..20].copy_from_slice(&STRATA_STORE_STATE_VALID_SHUTDOWN.to_le_bytes());
            page
        };

        let valid_4 = make_valid_shutdown(4);
        assert_eq!(slot_header_valid_shutdown_seq(&valid_4), Some(4));

        let mut wrong_magic = valid_4;
        wrong_magic[0] = b'X';
        assert_eq!(slot_header_valid_shutdown_seq(&wrong_magic), None);

        let mut empty_state = valid_4;
        empty_state[16..20].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(slot_header_valid_shutdown_seq(&empty_state), None);

        let consumed_5 = build_consumed_slot_header(guid, 5);
        let valid_9 = make_valid_shutdown(9);
        let valid_10 = make_valid_shutdown(10);
        let (off_a, off_b) = (0x1000u64, 0x80_1000u64);

        // Slot A = CONSUMED (seq 5), Slot B = VALID_SHUTDOWN (seq 4) -> ONLY Slot B zeroed.
        assert_eq!(plan_slot_header_invalidations(&consumed_5, &valid_4, off_a, off_b), vec![off_b]);
        assert_eq!(plan_slot_header_invalidations(&valid_4, &consumed_5, off_a, off_b), vec![off_a]);
        assert!(plan_slot_header_invalidations(&consumed_5, &zero, off_a, off_b).is_empty());

        // Dual VALID_SHUTDOWN -> lower SlotSeq strictly first regardless of slot position.
        assert_eq!(plan_slot_header_invalidations(&valid_10, &valid_9, off_a, off_b), vec![off_b, off_a]);
        assert_eq!(plan_slot_header_invalidations(&valid_9, &valid_10, off_a, off_b), vec![off_a, off_b]);
        assert_eq!(plan_slot_header_invalidations(&valid_10, &valid_10, off_a, off_b), vec![off_a, off_b]);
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
        assert_eq!(format_boot_id(&id), "0123456789abcdef1032547698badcfe");

        assert_eq!(cbt_expected_layout(0), None);
        assert_eq!(cbt_expected_layout(1 << 40), Some((1 << 24, 2 << 20)));
        assert_eq!(cbt_expected_layout(STRATA_CBT_MAX_VOLUME_BYTES + 1), None);

        assert_eq!(driver_state_str(0), "tracking");
        assert_eq!(driver_state_str(STRATA_DRV_FLAG_PASSTHROUGH), "passthrough");
        assert_eq!(format_driver_flags(0), "none");
        assert_eq!(
            format_driver_flags(STRATA_DRV_FLAG_PASSTHROUGH | STRATA_DRV_FLAG_STRIKE_TRIPPED),
            "PASSTHROUGH|STRIKE_TRIPPED"
        );
        assert_eq!(
            format_driver_flags(
                STRATA_DRV_FLAG_STORE_CONFIGURED | STRATA_DRV_FLAG_STORE_BOUND | STRATA_DRV_FLAG_STORE_LOADED_BOOT
            ),
            "STORE_CONFIGURED|STORE_BOUND|STORE_LOADED_BOOT"
        );
        assert_eq!(
            format_volume_flags(STRATA_VOL_FLAG_TRACKING | STRATA_VOL_FLAG_FROZEN | STRATA_VOL_FLAG_PERSISTED_BOOT),
            "TRACKING|FROZEN|PERSISTED_BOOT"
        );
    }

    #[test]
    fn cbt_store_bus_type_enforces_fixed_local_allowlist() {
        let allowed = [
            STORAGE_BUS_TYPE_NVME,
            STORAGE_BUS_TYPE_SATA,
            STORAGE_BUS_TYPE_SCSI,
            STORAGE_BUS_TYPE_SAS,
            STORAGE_BUS_TYPE_ATA,
            STORAGE_BUS_TYPE_RAID,
            STORAGE_BUS_TYPE_FIBRE,
            STORAGE_BUS_TYPE_SPACES,
            STORAGE_BUS_TYPE_SCM,
            STORAGE_BUS_TYPE_UFS,
            STORAGE_BUS_TYPE_MMC,
        ];
        for bus in allowed {
            check_cbt_store_bus_type(bus, false).unwrap_or_else(|e| panic!("bus {bus} should be allowed: {e}"));
            assert!(check_cbt_store_bus_type(bus, true).is_err(), "removable_media=true must be rejected on bus {bus}");
        }

        let rejected = [
            STORAGE_BUS_TYPE_UNKNOWN,
            STORAGE_BUS_TYPE_ATAPI,
            STORAGE_BUS_TYPE_1394,
            STORAGE_BUS_TYPE_SSA,
            STORAGE_BUS_TYPE_USB,
            STORAGE_BUS_TYPE_ISCSI,
            STORAGE_BUS_TYPE_SD,
            STORAGE_BUS_TYPE_VIRTUAL,
            STORAGE_BUS_TYPE_FILE_BACKED_VIRTUAL,
            STORAGE_BUS_TYPE_NVMEOF,
            0x7f,
        ];
        for bus in rejected {
            assert!(check_cbt_store_bus_type(bus, false).is_err(), "bus {bus} must be rejected");
            assert!(check_cbt_store_bus_type(bus, true).is_err(), "bus {bus} (removable) must be rejected");
        }
    }
}
