// SPDX-License-Identifier: CC0-1.0

//! WinRE-safe Windows raw-disk probing, partition-table manipulation, block restore target,
//! and non-mutating post-restore OS boot repair (`MountedDevices` clear + `bcdboot`).
//!
//! Imports stay strictly within `kernel32.dll`, `advapi32.dll`, and `ntdll.dll` so binaries linked
//! against `strata-disk` run cleanly in unmodified Windows 11 Setup USB / WinRE with zero
//! COM/WMI/GUI DLL dependencies.

pub mod cbt;
pub mod disk_target;
pub mod post_restore;
pub mod probe;
pub mod raw_io;
pub mod volume_target;

pub use cbt::{KernelCbtClient, RestoreSuppressionGuard, invalidate_cbt_store_if_configured};
pub use disk_target::WinRawDiskBackend;
pub use post_restore::{PostRestoreMode, run_post_restore};
pub use probe::{
    DiskExtent, DiskInfo, ProbedDisk, VolumeOnDisk, detect_boot_disk_numbers, enumerate_physical_disks,
    enumerate_volumes_on_disk, probe_disk_layout, query_volume_mount_points,
};
pub use raw_io::{ConsoleCtrlGuard, FindHandle, final_path_by_handle, query_storage_property};
pub use volume_target::WinVolumeRestoreTarget;
