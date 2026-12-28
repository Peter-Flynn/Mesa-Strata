// SPDX-License-Identifier: CC0-1.0

//! Portable GPT/MBR disk layout, serialization/parsing, multi-partition disk restore planner,
//! and WinRE-safe Windows + Linux raw-disk backends shared by `strata-svc` and `strata-restore`.

pub mod cbt_ioctl;
pub mod gpt;
pub mod layout;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod plan;
pub mod recovery;
pub mod vhdx;
#[cfg(windows)]
pub mod win;

pub use gpt::{
    GptTables, build_gpt_tables, build_mbr_sector, crc32_ieee, parse_gpt_from_sectors, parse_mbr_sector,
    read_partition_layout,
};
pub use layout::{
    DISK_LAYOUT_VERSION, DiskLayout, GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_LDM_DATA, GPT_TYPE_LDM_METADATA,
    GPT_TYPE_MSR, GPT_TYPE_WINRE, PartitionRecord, PartitionRole, PartitionStyle, STRATA_CBT_STORE_TYPE_GUID,
    format_guid, new_guid_v4, parse_guid,
};
pub use plan::{
    DiskRestoreEngine, DiskRestoreMode, DiskRestoreOptions, DiskRestoreStats, DiskRestoreTransport, FileDiskBackend,
    FileRestoreTarget, PartitionSliceTarget, RawDiskBackend, WinRestoreTarget, classify_win_restore_target,
    file_read_padded_at, has_win_device_prefix, normalize_win_file_path, normalize_win_verbatim_file_path,
    normalize_win_volume_device, normalize_win_volume_root, open_regular_target_file, parse_drive_digits,
    parse_physical_drive_number, parse_physical_drive_path, reject_unsafe_win_file_prefix, sparse_zero_file,
    win_volume_device_path, win_volume_drive_letter,
};
pub use recovery::{RECOVERY_JSON_NAME, RecoveryConfig};
pub use vhdx::{
    DiskVhdxBackend, VHDX_DEFAULT_BLOCK_SIZE, VhdxFile, VolumeVhdxTarget, crc32c, synthetic_volume_vhdx_geometry,
    vhdx_bat_index, vhdx_chunk_ratio, vhdx_total_bat_entries,
};
