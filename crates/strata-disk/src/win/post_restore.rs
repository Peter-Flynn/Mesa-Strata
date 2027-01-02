// SPDX-License-Identifier: CC0-1.0

//! Non-mutating Windows post-restore OS boot repair: verifies OS + ESP/boot partitions, clears
//! `DISK_ATTRIBUTE_OFFLINE` on offline OS target disks, locates the restored volumes strictly by
//! `(target_disk_number, starting_offset)`, clears `MountedDevices` inside the restored offline
//! `SYSTEM` registry hive via `NtLoadKeyEx(REG_HIVE_NO_RM)` + `NtUnloadKey2(REG_FORCE_UNLOAD)`,
//! scans offline `BCD`/`BCD-Template` hives via process-private `NtLoadKeyEx` app hives, and runs
//! native `bcdboot.exe` using temporary unused drive letters so any untouched original disk is
//! never modified.

use std::collections::BTreeSet;
use std::mem::size_of;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_DIR_NOT_EMPTY, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
    ERROR_NO_MORE_FILES, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, DeleteVolumeMountPointW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_NONE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
    GetFileInformationByHandle, GetLogicalDrives, READ_CONTROL, ReadFile, SetVolumeMountPointW, VOLUME_NAME_GUID,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Ioctl::{DISK_ATTRIBUTE_OFFLINE, IOCTL_DISK_SET_DISK_ATTRIBUTES, SET_DISK_ATTRIBUTES};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_LINK, REG_OPTION_BACKUP_RESTORE,
    REG_OPTION_OPEN_LINK, RegDeleteValueW, RegEnumValueW, RegFlushKey, RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::layout::{DiskLayout, GPT_TYPE_ESP, PartitionRole, PartitionStyle};
pub use crate::plan::PostRestoreMode;
use crate::plan::{
    HIVE_BASE_BLOCK_HEADER_BYTES, HiveBaseBlockCheck, HiveCompanionKind, IO_REPARSE_TAG_WOF,
    WIN_DACL_UNTRUSTED_WRITE_MASK, WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND, build_bcdboot_args,
    classify_hive_companion_names, final_path_within_volume_guid, parse_hive_base_block,
    single_volume_mbr_root_allows_os_acl, validate_hive_base_block, validate_post_restore_boot_fs,
    validate_post_restore_os_fs, win_volume_drive_letter,
};
use crate::win::disk_target::{query_disk_attributes, update_disk_properties};
use crate::win::probe::{VolumeOnDisk, enumerate_volumes_on_disk, query_volume_mount_points, verify_volume_is_gpt_esp};
use crate::win::raw_io::{
    DaclPolicy, FILE_SHARE_ALL, FindHandle, OwnedHandle, OwnedRegKey, RegQueryError, clear_readonly_on_handle,
    device_io_control, enable_privilege, final_path_by_handle, from_wide, is_compact_os_wof_reparse, last_os_error,
    last_win32_error, mark_handle_for_deletion, nt_load_hklm_hive_no_rm, nt_load_private_app_hive,
    nt_unload_hklm_hive_force, open_device, open_existing_raw, open_process_token, system32_exe, to_wide,
    verify_handle_admin_owner, verify_handle_no_untrusted_dacl_mask, volume_has_persistent_acls, win32_io_error,
};

const VOLUME_POLL_TIMEOUT: Duration = Duration::from_secs(15);
const VOLUME_POLL_INTERVAL: Duration = Duration::from_millis(250);
const HIVE_UNLOAD_TIMEOUT_MS: u32 = 15_000;
// Hard bounds against crafted deep or huge directory trees under `\Windows\Boot`, `\Boot`, or `\EFI`,
// and crafted offline `BCD` / `BCD-Template` registry hives.
const MAX_BOOT_WALK_DEPTH: usize = 16;
const MAX_BOOT_WALK_ENTRIES: usize = 8_192;
const MAX_HIVE_COMPANION_ENTRIES: usize = 256;
const MAX_HIVE_WALK_DEPTH: usize = 16;
const MAX_HIVE_WALK_KEYS: usize = 8_192;
const MAX_HIVE_SUBKEY_CHARS: usize = 16_384;
const MAX_MOUNTED_DEVICES_VALUES: usize = 8_192;
const MAX_MOUNTED_DEVICES_NAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_MOUNTED_DEVICES_NAME_CHARS: usize = 16_384;

pub fn detect_post_restore_mode() -> PostRestoreMode {
    // WinPE / WinRE exposes `HKLM\SYSTEM\CurrentControlSet\Control\MiniNT`; full Windows does not.
    if OwnedRegKey::open_hklm_read(r"SYSTEM\CurrentControlSet\Control\MiniNT").is_some() {
        PostRestoreMode::BareMetalWinRe
    } else {
        PostRestoreMode::LiveSecondary
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AclCheck {
    None,
    StrictAdmin,
    OsRootAllowAddSubdir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VolumeAclPolicy {
    root: AclCheck,
    entry: AclCheck,
}

impl VolumeAclPolicy {
    const NONE: Self = Self { root: AclCheck::None, entry: AclCheck::None };
}

enum EntryCheck {
    Missing,
    Present { is_dir: bool },
}

fn enable_post_restore_privileges() -> anyhow::Result<()> {
    let token = open_process_token(None, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    enable_privilege(&token, "SeBackupPrivilege")?;
    enable_privilege(&token, "SeRestorePrivilege")?;
    Ok(())
}

fn verify_handle_acl(handle: &OwnedHandle, acl_check: AclCheck, label: &str) -> anyhow::Result<()> {
    let (forbidden_mask, allow_untrusted_inherit_only) = match acl_check {
        AclCheck::None => return Ok(()),
        AclCheck::StrictAdmin => (WIN_DACL_UNTRUSTED_WRITE_MASK, false),
        AclCheck::OsRootAllowAddSubdir => (WIN_DACL_UNTRUSTED_WRITE_MASK_ALLOW_APPEND, true),
    };
    verify_handle_admin_owner(handle, true, label).with_context(|| format!("verifying owner of {label:?}"))?;
    verify_handle_no_untrusted_dacl_mask(
        handle,
        DaclPolicy {
            allow_trusted_installer: true,
            allow_creator_owner_inherit_only: true,
            allow_untrusted_inherit_only,
            forbidden_mask,
        },
        label,
    )
    .with_context(|| format!("verifying DACL of {label:?}"))?;
    Ok(())
}

fn verify_volume_persistent_acls(volume_guid: &str, role_label: &str, root_acl: AclCheck) -> anyhow::Result<()> {
    let root = if volume_guid.ends_with('\\') { volume_guid.to_string() } else { format!(r"{volume_guid}\") };
    let handle = open_existing_raw(
        &root,
        FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_ALL,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )
    .map_err(win32_io_error)
    .with_context(|| format!("CreateFileW({root})"))?;
    let has_acls =
        volume_has_persistent_acls(&handle).with_context(|| format!("GetVolumeInformationByHandleW({root})"))?;
    ensure!(
        has_acls,
        "refusing post-restore boot repair on live host for {role_label} {volume_guid}: \
         volume does not support persistent NTFS/ReFS ACLs (rerun with --no-bcd or restore from WinRE)"
    );
    verify_handle_acl(&handle, root_acl, &root)
}

fn verify_open_entry_handle(
    handle: &OwnedHandle,
    verbatim_path: &str,
    expected_vol_guid: &str,
    expected_dir: Option<bool>,
    allow_wof: bool,
    acl_check: AclCheck,
) -> anyhow::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is open with `FILE_READ_ATTRIBUTES` and `info` is writable.
    if unsafe { GetFileInformationByHandle(handle.as_raw(), &mut info) } == 0 {
        return Err(last_os_error()).with_context(|| format!("GetFileInformationByHandle({verbatim_path})"));
    }
    let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        if !allow_wof || is_dir {
            bail!("refusing reparse point {verbatim_path:?} during post-restore boot repair");
        }
        let is_compact_os = is_compact_os_wof_reparse(handle, verbatim_path)
            .with_context(|| format!("inspecting reparse point on {verbatim_path:?}"))?;
        ensure!(
            is_compact_os,
            "refusing non-CompactOS reparse point at {verbatim_path:?} during post-restore boot repair"
        );
    }

    if let Some(want_dir) = expected_dir {
        ensure!(
            is_dir == want_dir,
            "expected {} at {verbatim_path:?}, found {}",
            if want_dir { "directory" } else { "regular file" },
            if is_dir { "directory" } else { "regular file" }
        );
    }

    let final_path = final_path_by_handle(handle, FILE_NAME_NORMALIZED | VOLUME_NAME_GUID, verbatim_path)?;
    ensure!(
        final_path_within_volume_guid(&final_path, expected_vol_guid),
        "path {verbatim_path:?} resolved to {final_path:?}, outside target volume {expected_vol_guid:?}"
    );
    verify_handle_acl(handle, acl_check, verbatim_path)?;
    Ok(info)
}

fn verify_non_reparse_entry(
    verbatim_path: &str,
    expected_vol_guid: &str,
    expected_dir: Option<bool>,
    allow_wof: bool,
    acl_check: AclCheck,
) -> anyhow::Result<EntryCheck> {
    let desired_access = match acl_check {
        AclCheck::None => FILE_READ_ATTRIBUTES,
        AclCheck::StrictAdmin | AclCheck::OsRootAllowAddSubdir => FILE_READ_ATTRIBUTES | READ_CONTROL,
    };
    // `FILE_FLAG_OPEN_REPARSE_POINT` prevents following junctions/symlinks; callers must omit a
    // trailing backslash on non-root paths or Win32 traverses the reparse point anyway.
    let handle = match open_existing_raw(
        verbatim_path,
        desired_access,
        FILE_SHARE_ALL,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    ) {
        Ok(h) => h,
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => return Ok(EntryCheck::Missing),
        Err(err) => return Err(win32_io_error(err)).with_context(|| format!("CreateFileW({verbatim_path})")),
    };

    let info = verify_open_entry_handle(&handle, verbatim_path, expected_vol_guid, expected_dir, allow_wof, acl_check)?;
    Ok(EntryCheck::Present { is_dir: (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 })
}

fn verify_and_unlink_regular_file_opt(
    verbatim_path: &str,
    expected_vol_guid: &str,
    acl_check: AclCheck,
    allow_missing: bool,
) -> anyhow::Result<bool> {
    let mut desired_access = FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE;
    if acl_check != AclCheck::None {
        desired_access |= READ_CONTROL;
    }
    // Open exclusively (`FILE_SHARE_NONE`) without following reparse points so no concurrent handle
    // can swap the companion or defer deletion past `bcdboot.exe`.
    let handle = match open_existing_raw(
        verbatim_path,
        desired_access,
        FILE_SHARE_NONE,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    ) {
        Ok(h) => h,
        Err(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) if allow_missing => return Ok(false),
        Err(err) => return Err(win32_io_error(err)).with_context(|| format!("CreateFileW(unlink {verbatim_path})")),
    };
    let info = verify_open_entry_handle(&handle, verbatim_path, expected_vol_guid, Some(false), false, acl_check)?;

    clear_readonly_on_handle(&handle, info.dwFileAttributes)
        .with_context(|| format!("clearing read-only attribute on {verbatim_path:?}"))?;
    mark_handle_for_deletion(&handle).with_context(|| format!("marking {verbatim_path:?} for deletion"))?;
    Ok(true)
}

fn verify_and_unlink_regular_file(
    verbatim_path: &str,
    expected_vol_guid: &str,
    acl_check: AclCheck,
) -> anyhow::Result<()> {
    let _ = verify_and_unlink_regular_file_opt(verbatim_path, expected_vol_guid, acl_check, false)?;
    Ok(())
}

fn collect_hive_companions(
    dir_verbatim: &str,
    stem: &str,
    cancel: &AtomicBool,
) -> anyhow::Result<Vec<(String, HiveCompanionKind)>> {
    let pattern = format!(r"{dir_verbatim}\{stem}*");
    let mut data = WIN32_FIND_DATAW::default();
    let mut matches: Vec<(String, HiveCompanionKind)> = Vec::new();
    // Finish directory enumeration before unlinking any entry so deletions cannot disturb
    // FAT32/NTFS enumeration order.
    match FindHandle::open_standard(&pattern, &mut data) {
        Ok(find_h) => {
            let mut seen: usize = 0;
            loop {
                if cancel.load(Ordering::Acquire) {
                    bail!("post-restore cancelled while sweeping {stem} companions in {dir_verbatim:?}");
                }
                let name = from_wide(&data.cFileName);
                let short_name = from_wide(&data.cAlternateFileName);
                if (name != "." && name != "..") || !short_name.is_empty() {
                    ensure!(
                        !name.is_empty() && !name.contains(['\\', '/', '\0']),
                        "invalid companion entry name {name:?} under {dir_verbatim:?}"
                    );
                    ensure!(
                        !short_name.contains(['\\', '/', '\0']),
                        "invalid companion short name {short_name:?} for {name:?} under {dir_verbatim:?}"
                    );
                    seen += 1;
                    ensure!(
                        seen <= MAX_HIVE_COMPANION_ENTRIES,
                        "offline hive companion scan for {stem} under {dir_verbatim:?} exceeded {MAX_HIVE_COMPANION_ENTRIES} entries"
                    );
                    let kind = classify_hive_companion_names(stem, &name, &short_name);
                    if !matches!(kind, HiveCompanionKind::Primary | HiveCompanionKind::Unrelated) {
                        matches.push((name, kind));
                    }
                }
                match find_h.next(&mut data) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(err) => {
                        return Err(win32_io_error(err))
                            .with_context(|| format!("FindNextFileW({dir_verbatim}\\{stem}*)"));
                    }
                }
            }
        }
        Err(ERROR_FILE_NOT_FOUND | ERROR_NO_MORE_FILES) => {}
        Err(err) => return Err(win32_io_error(err)).with_context(|| format!("FindFirstFileExW({pattern})")),
    }
    Ok(matches)
}

// Verifies every `<stem>.*` and `<stem>{*` companion next to an offline hive (matching both Win32
// long names and 8.3 DOS short names via `FindExInfoStandard`) and unlinks TxR/CLFS companions
// (`.TM.blf`, `.regtrans-ms`, `<stem>{*`) so `bcdboot.exe`'s `NtLoadKey` / `CmpStartRMLog` cannot
// open untrusted CLFS base logs or replay KTM containers.
fn sweep_and_clean_hive_companions(
    dir_verbatim: &str,
    stem: &str,
    expected_vol_guid: &str,
    entry_acl: AclCheck,
    cancel: &AtomicBool,
) -> anyhow::Result<bool> {
    let matches = collect_hive_companions(dir_verbatim, stem, cancel)?;
    let mut has_standard_log = false;
    for (name, kind) in matches {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while verifying {stem} companion {name:?}");
        }
        let path = format!(r"{dir_verbatim}\{name}");
        match kind {
            HiveCompanionKind::StandardLog => {
                let EntryCheck::Present { .. } =
                    verify_non_reparse_entry(&path, expected_vol_guid, Some(false), false, entry_acl)?
                else {
                    bail!("hive companion {path:?} disappeared during post-restore verification");
                };
                has_standard_log = true;
            }
            HiveCompanionKind::OtherDotted => {
                let EntryCheck::Present { .. } =
                    verify_non_reparse_entry(&path, expected_vol_guid, None, false, entry_acl)?
                else {
                    bail!("hive companion {path:?} disappeared during post-restore verification");
                };
            }
            HiveCompanionKind::TxrClfs => {
                verify_and_unlink_regular_file(&path, expected_vol_guid, entry_acl)?;
                log::info!("removed offline TxR/CLFS companion {path:?} before boot repair");
            }
            HiveCompanionKind::Primary | HiveCompanionKind::Unrelated => {}
        }
    }

    // Defense-in-depth direct check of the exact standard hive log names (`NtLoadKey` /
    // `NtLoadKeyEx` open these directly regardless of directory wildcard enumeration).
    for ext in ["LOG", "LOG1", "LOG2"] {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while verifying {stem}.{ext} in {dir_verbatim:?}");
        }
        let path = format!(r"{dir_verbatim}\{stem}.{ext}");
        if matches!(
            verify_non_reparse_entry(&path, expected_vol_guid, Some(false), false, entry_acl)?,
            EntryCheck::Present { .. }
        ) {
            has_standard_log = true;
        }
    }
    Ok(has_standard_log)
}

// Unlinks all `<stem>.{LOG,LOG1,LOG2}` companions (including any 8.3 short-name matches) strictly
// after the primary hive has been flushed and verified clean so neither `bcdboot.exe` nor the next
// boot can replay residual or crafted future-sequence `HvLE` logs.
fn unlink_standard_hive_logs(
    dir_verbatim: &str,
    stem: &str,
    expected_vol_guid: &str,
    entry_acl: AclCheck,
    cancel: &AtomicBool,
) -> anyhow::Result<usize> {
    let matches = collect_hive_companions(dir_verbatim, stem, cancel)?;
    let mut unlinked = 0usize;
    let mut seen_lower = BTreeSet::new();
    for (name, kind) in matches {
        if kind != HiveCompanionKind::StandardLog {
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while unlinking {stem} log companion {name:?}");
        }
        seen_lower.insert(name.to_ascii_lowercase());
        let path = format!(r"{dir_verbatim}\{name}");
        verify_and_unlink_regular_file(&path, expected_vol_guid, entry_acl)?;
        unlinked += 1;
    }

    for ext in ["LOG", "LOG1", "LOG2"] {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while unlinking {stem}.{ext} in {dir_verbatim:?}");
        }
        let name = format!("{stem}.{ext}");
        if !seen_lower.insert(name.to_ascii_lowercase()) {
            continue;
        }
        let path = format!(r"{dir_verbatim}\{name}");
        if verify_and_unlink_regular_file_opt(&path, expected_vol_guid, entry_acl, true)? {
            unlinked += 1;
        }
    }
    Ok(unlinked)
}

fn verify_hive_base_block(
    verbatim_path: &str,
    expected_vol_guid: &str,
    acl_check: AclCheck,
    label: &str,
    reject_pending_txr: bool,
    require_clean_checksum: bool,
    has_standard_log: bool,
) -> anyhow::Result<HiveBaseBlockCheck> {
    let mut desired_access = FILE_READ_DATA | FILE_READ_ATTRIBUTES;
    if acl_check != AclCheck::None {
        desired_access |= READ_CONTROL;
    }
    let handle = open_existing_raw(
        verbatim_path,
        desired_access,
        FILE_SHARE_ALL,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    )
    .map_err(win32_io_error)
    .with_context(|| format!("CreateFileW({verbatim_path})"))?;
    let _ = verify_open_entry_handle(&handle, verbatim_path, expected_vol_guid, Some(false), false, acl_check)?;

    let mut hdr = [0u8; HIVE_BASE_BLOCK_HEADER_BYTES];
    let mut total = 0usize;
    while total < hdr.len() {
        let mut nread = 0u32;
        // SAFETY: `handle` is open with `FILE_READ_DATA` and `hdr[total..]` is writable for its length.
        if unsafe {
            ReadFile(
                handle.as_raw(),
                hdr[total..].as_mut_ptr().cast(),
                (hdr.len() - total) as u32,
                &mut nread,
                null_mut(),
            )
        } == 0
        {
            return Err(last_os_error()).with_context(|| format!("ReadFile({verbatim_path})"));
        }
        if nread == 0 {
            break;
        }
        total += nread as usize;
    }
    ensure!(
        total == hdr.len(),
        "offline registry hive {label} ({verbatim_path:?}) is truncated ({total} < {} bytes)",
        hdr.len()
    );

    let summary = parse_hive_base_block(&hdr).expect("512-byte header buffer");
    let check = validate_hive_base_block(
        &summary,
        label,
        verbatim_path,
        reject_pending_txr,
        require_clean_checksum,
        has_standard_log,
    )?;
    if check.dirty_checksum {
        log::warn!(
            "offline registry hive {label} ({verbatim_path:?}) base block checksum is dirty before log recovery"
        );
    }
    if check.warn_pending_txr {
        log::warn!(
            "offline registry hive {label} ({verbatim_path:?}) retains pending-TxR flag (0x{:08X}); TxR/CLFS companions were purged, continuing without untrusted CLFS logs",
            summary.flags
        );
    }
    Ok(check)
}

fn verify_volume_root(drive_letter: char, expected_vol_guid: &str, acl_check: AclCheck) -> anyhow::Result<()> {
    let root = format!(r"\\?\{drive_letter}:\");
    match verify_non_reparse_entry(&root, expected_vol_guid, Some(true), false, acl_check)? {
        EntryCheck::Present { .. } => Ok(()),
        EntryCheck::Missing => bail!("restored volume root {root:?} is not accessible"),
    }
}

fn verify_offline_hive_path(
    os_letter: char,
    os_vol_guid: &str,
    acl: VolumeAclPolicy,
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    verify_volume_root(os_letter, os_vol_guid, acl.root)?;

    let mut cur = format!(r"\\?\{os_letter}:");
    for dir_comp in ["Windows", "System32", "config"] {
        cur.push('\\');
        cur.push_str(dir_comp);
        if matches!(verify_non_reparse_entry(&cur, os_vol_guid, Some(true), false, acl.entry)?, EntryCheck::Missing) {
            bail!("required offline registry directory {cur:?} is missing");
        }
    }

    let hive_verbatim = format!(r"{cur}\SYSTEM");
    if matches!(
        verify_non_reparse_entry(&hive_verbatim, os_vol_guid, Some(false), false, acl.entry)?,
        EntryCheck::Missing
    ) {
        bail!("required offline registry hive {hive_verbatim:?} is missing");
    }

    let has_standard_log = sweep_and_clean_hive_companions(&cur, "SYSTEM", os_vol_guid, acl.entry, cancel)?;
    // Live VSS-captured `SYSTEM` legitimately retains `Flags & 0x1` (mounted under the system RM),
    // and prior Setup/DISM/bcdboot offline mounts leave stale `SYSTEM{*}` files that were purged above.
    let _ = verify_hive_base_block(&hive_verbatim, os_vol_guid, acl.entry, "SYSTEM", false, false, has_standard_log)?;
    Ok(())
}

struct BcdbootSourceInfo {
    has_bcd_template: bool,
    has_pcat_bootnxt: bool,
}

fn verify_bcdboot_source_files(
    os_letter: char,
    os_vol_guid: &str,
    entry_acl: AclCheck,
    cancel: &AtomicBool,
) -> anyhow::Result<BcdbootSourceInfo> {
    // `Windows`, `Windows\System32`, and `Windows\System32\config` were verified non-reparse by
    // `verify_offline_hive_path`; do not walk `config` because `systemprofile` has standard junctions.
    let config_dir = format!(r"\\?\{os_letter}:\Windows\System32\config");
    let tpl_path = format!(r"{config_dir}\BCD-Template");
    let has_bcd_template = matches!(
        verify_non_reparse_entry(&tpl_path, os_vol_guid, Some(false), false, entry_acl)?,
        EntryCheck::Present { .. }
    );
    let has_tpl_log = sweep_and_clean_hive_companions(&config_dir, "BCD-Template", os_vol_guid, entry_acl, cancel)?;
    ensure!(
        !has_tpl_log,
        "refusing offline BCD-Template hive with unexpected standard .LOG/.LOG1/.LOG2 companion in {config_dir:?}"
    );
    if has_bcd_template {
        // `BCD-Template` is a static offline template file never mounted live, so its checksum and
        // sequence numbers must already be clean and it must carry no `.LOG*` companions.
        let _ = verify_hive_base_block(&tpl_path, os_vol_guid, entry_acl, "BCD-Template", true, true, has_tpl_log)?;
    }
    for rel in [
        r"Windows\System32\winload.efi",
        r"Windows\System32\winload.exe",
        r"Windows\System32\winresume.efi",
        r"Windows\System32\winresume.exe",
    ] {
        let path = format!(r"\\?\{os_letter}:\{rel}");
        let _ = verify_non_reparse_entry(&path, os_vol_guid, Some(false), true, entry_acl)?;
    }
    let pcat_bootnxt = format!(r"\\?\{os_letter}:\Windows\Boot\PCAT\bootnxt");
    let has_pcat_bootnxt = matches!(
        verify_non_reparse_entry(&pcat_bootnxt, os_vol_guid, Some(false), true, entry_acl)?,
        EntryCheck::Present { .. }
    );
    Ok(BcdbootSourceInfo { has_bcd_template, has_pcat_bootnxt })
}

struct BootRootFiles {
    has_bootmgr: bool,
    has_bootnxt: bool,
}

fn verify_boot_root_files(
    boot_letter: char,
    boot_vol_guid: &str,
    entry_acl: AclCheck,
) -> anyhow::Result<BootRootFiles> {
    let mut out = BootRootFiles { has_bootmgr: false, has_bootnxt: false };
    for name in ["bootmgr", "BOOTNXT", "bootmgr.efi", "bootsect.bak"] {
        let path = format!(r"\\?\{boot_letter}:\{name}");
        let present = matches!(
            verify_non_reparse_entry(&path, boot_vol_guid, Some(false), false, entry_acl)?,
            EntryCheck::Present { .. }
        );
        if name == "bootmgr" {
            out.has_bootmgr = present;
        } else if name == "BOOTNXT" {
            out.has_bootnxt = present;
        }
    }
    Ok(out)
}

// Returns `true` if `root_components` resolved to an existing directory whose subtree passed
// verification, or `false` when `allow_missing_root` permitted a missing/non-directory leaf.
fn verify_boot_tree(
    drive_letter: char,
    expected_vol_guid: &str,
    root_components: &[&str],
    allow_missing_root: bool,
    allow_wof_files: bool,
    acl: VolumeAclPolicy,
    cancel: &AtomicBool,
) -> anyhow::Result<bool> {
    verify_volume_root(drive_letter, expected_vol_guid, acl.root)?;

    let mut cur = format!(r"\\?\{drive_letter}:");
    for (idx, comp) in root_components.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while verifying {cur:?}");
        }
        cur.push('\\');
        cur.push_str(comp);
        let is_last = idx + 1 == root_components.len();
        let expected_dir = if !is_last || !allow_missing_root { Some(true) } else { None };
        match verify_non_reparse_entry(&cur, expected_vol_guid, expected_dir, false, acl.entry)? {
            EntryCheck::Missing if allow_missing_root => return Ok(false),
            EntryCheck::Missing => bail!("required post-restore path {cur:?} is missing"),
            EntryCheck::Present { is_dir } if is_last && !is_dir => return Ok(false),
            EntryCheck::Present { .. } => {}
        }
    }

    let mut stack: Vec<(String, usize)> = vec![(cur, 0)];
    let mut visited: usize = 0;

    while let Some((dir_path, depth)) = stack.pop() {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while verifying {dir_path:?}");
        }
        let pattern = format!(r"{dir_path}\*");
        let mut data = WIN32_FIND_DATAW::default();
        let find_h = match FindHandle::open(&pattern, &mut data) {
            Ok(h) => h,
            Err(ERROR_FILE_NOT_FOUND | ERROR_NO_MORE_FILES) => continue,
            Err(err) => return Err(win32_io_error(err)).with_context(|| format!("FindFirstFileExW({pattern})")),
        };

        loop {
            if cancel.load(Ordering::Acquire) {
                bail!("post-restore cancelled while verifying {dir_path:?}");
            }
            let name = from_wide(&data.cFileName);
            if name != "." && name != ".." {
                ensure!(
                    !name.is_empty() && !name.contains(['\\', '/', '\0']),
                    "invalid directory entry name {name:?} under {dir_path:?}"
                );
                visited += 1;
                ensure!(
                    visited <= MAX_BOOT_WALK_ENTRIES,
                    "post-restore walk under {dir_path:?} exceeded {MAX_BOOT_WALK_ENTRIES} entries"
                );
                let child_path = format!(r"{dir_path}\{name}");
                if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    && (!allow_wof_files
                        || (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
                        || data.dwReserved0 != IO_REPARSE_TAG_WOF)
                {
                    bail!("refusing reparse point {child_path:?} during post-restore boot repair");
                }
                let EntryCheck::Present { is_dir } =
                    verify_non_reparse_entry(&child_path, expected_vol_guid, None, allow_wof_files, acl.entry)?
                else {
                    bail!("directory entry {child_path:?} disappeared during post-restore verification");
                };
                if is_dir {
                    ensure!(
                        depth < MAX_BOOT_WALK_DEPTH,
                        "post-restore directory nesting at {child_path:?} exceeded depth {MAX_BOOT_WALK_DEPTH}"
                    );
                    stack.push((child_path, depth + 1));
                }
            }

            match find_h.next(&mut data) {
                Ok(true) => {}
                Ok(false) => break,
                Err(err) => return Err(win32_io_error(err)).with_context(|| format!("FindNextFileW({dir_path})")),
            }
        }
    }

    Ok(true)
}

struct PrivateAppHive {
    root: Option<OwnedRegKey>,
    unload_event: OwnedHandle,
    hive_path: String,
    read_only: bool,
}

impl PrivateAppHive {
    fn load(hive_file_path: &str, read_only: bool) -> anyhow::Result<Self> {
        // `PrivateAppHive` is used for `BCD` / `BCD-Template` scanning and log-replay flush only;
        // real `BCD` hives restrict `KEY_SET_VALUE` to `SYSTEM`, while `KEY_READ` without
        // `REG_APP_HIVE_OPEN_READ_ONLY` still replays `.LOG*` companions and permits `RegFlushKey`.
        let (root, unload_event) = nt_load_private_app_hive(hive_file_path, KEY_READ, read_only)?;
        Ok(Self { root: Some(root), unload_event, hive_path: hive_file_path.to_string(), read_only })
    }

    fn root(&self) -> &OwnedRegKey {
        self.root.as_ref().expect("PrivateAppHive root handle closed before unload")
    }

    fn wait_unloaded(&self) -> anyhow::Result<()> {
        // App hives may unload asynchronously via `CmpLateUnloadHiveWorker` after the last key
        // handle closes; waiting on `CMHIVE.UnloadEventArray` ensures the kernel closes backing
        // hive file handles before `bcdboot.exe` or `DriveSlot::drop` runs.
        // SAFETY: `self.unload_event` is a valid open manual-reset Win32 event handle.
        let rc = unsafe { WaitForSingleObject(self.unload_event.as_raw(), HIVE_UNLOAD_TIMEOUT_MS) };
        if rc == WAIT_OBJECT_0 {
            return Ok(());
        }
        if rc == WAIT_TIMEOUT {
            bail!(
                "timed out after {HIVE_UNLOAD_TIMEOUT_MS} ms waiting for private app hive {:?} to finish unloading",
                self.hive_path
            );
        }
        Err(last_os_error()).with_context(|| format!("WaitForSingleObject(unload {:?})", self.hive_path))
    }

    fn unload(mut self, flush: bool) -> anyhow::Result<()> {
        if let Some(root) = self.root.take() {
            let flush_res = if flush && !self.read_only {
                // SAFETY: `root` is an open root handle on a writable app hive.
                let rc = unsafe { RegFlushKey(root.as_raw()) };
                if rc == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(win32_io_error(rc)).with_context(|| format!("RegFlushKey({:?})", self.hive_path))
                }
            } else {
                Ok(())
            };
            // Always close `root` strictly before waiting on `unload_event`, even on flush error,
            // so the kernel always tears down the app hive and closes its backing file handle.
            drop(root);
            let wait_res = self.wait_unloaded();
            flush_res?;
            wait_res?;
        }
        Ok(())
    }
}

impl Drop for PrivateAppHive {
    fn drop(&mut self) {
        if let Some(root) = self.root.take() {
            drop(root);
            if let Err(err) = self.wait_unloaded() {
                log::warn!("private app hive {:?} unload cleanup failed: {err:#}", self.hive_path);
            }
        }
    }
}

struct OfflineHklmHive {
    subkey_name: String,
    root: Option<OwnedRegKey>,
    hive_path: String,
    loaded: bool,
}

impl OfflineHklmHive {
    fn load(hive_file_path: &str) -> anyhow::Result<Self> {
        let subkey_name = nt_load_hklm_hive_no_rm(hive_file_path)?;
        let mut guard = Self { subkey_name, root: None, hive_path: hive_file_path.to_string(), loaded: true };
        let subkey_w = to_wide(&guard.subkey_name);
        let mut raw: HKEY = null_mut();
        // SAFETY: `HKEY_LOCAL_MACHINE` is a predefined root handle, `subkey_w` is NUL-terminated
        // UTF-16, and `raw` is writable.
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                subkey_w.as_ptr(),
                REG_OPTION_OPEN_LINK | REG_OPTION_BACKUP_RESTORE,
                KEY_READ | KEY_SET_VALUE,
                &mut raw,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(win32_io_error(rc))
                .with_context(|| format!("RegOpenKeyExW(HKLM\\{} for {:?})", guard.subkey_name, guard.hive_path));
        }
        // SAFETY: `RegOpenKeyExW` succeeded and returned a newly owned registry key handle.
        let root = unsafe { OwnedRegKey::from_raw(raw) }
            .with_context(|| format!("RegOpenKeyExW(HKLM\\{}) returned null handle", guard.subkey_name))?;
        guard.root = Some(root);
        Ok(guard)
    }

    fn root(&self) -> &OwnedRegKey {
        self.root.as_ref().expect("OfflineHklmHive root handle closed before unload")
    }

    fn unload(mut self, flush: bool) -> anyhow::Result<()> {
        let flush_res = if let Some(root) = self.root.take() {
            let res = if flush {
                // SAFETY: `root` is an open root handle on a loaded writable HKLM hive.
                let rc = unsafe { RegFlushKey(root.as_raw()) };
                if rc == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(win32_io_error(rc)).with_context(|| format!("RegFlushKey({:?})", self.hive_path))
                }
            } else {
                Ok(())
            };
            drop(root);
            res
        } else {
            Ok(())
        };
        if self.loaded {
            self.loaded = false;
            let unload_res = nt_unload_hklm_hive_force(&self.subkey_name);
            flush_res?;
            unload_res?;
        } else {
            flush_res?;
        }
        Ok(())
    }
}

impl Drop for OfflineHklmHive {
    fn drop(&mut self) {
        let _ = self.root.take();
        if self.loaded {
            self.loaded = false;
            if let Err(err) = nt_unload_hklm_hive_force(&self.subkey_name) {
                log::warn!(
                    "offline HKLM hive {:?} (HKLM\\{}) unload cleanup failed: {err:#}",
                    self.hive_path,
                    self.subkey_name
                );
            }
        }
    }
}

struct TempDriveMount {
    letter: char,
    mount_wide: Vec<u16>,
}

impl Drop for TempDriveMount {
    fn drop(&mut self) {
        // SAFETY: `self.mount_wide` is a valid NUL-terminated `"X:\\"` drive mount point we created.
        if unsafe { DeleteVolumeMountPointW(self.mount_wide.as_ptr()) } == 0 {
            log::warn!("DeleteVolumeMountPointW({}:\\) failed: {}", self.letter, last_os_error());
        }
    }
}

fn extract_drive_letter(mount_points: &[String]) -> Option<char> {
    mount_points.iter().find_map(|mp| win_volume_drive_letter(mp))
}

enum DriveSlot {
    Existing(char),
    Temporary(TempDriveMount),
}

impl DriveSlot {
    fn letter(&self) -> char {
        match self {
            DriveSlot::Existing(c) => *c,
            DriveSlot::Temporary(t) => t.letter,
        }
    }

    fn acquire(vol: &VolumeOnDisk, reserved_mask: &mut u32) -> anyhow::Result<Self> {
        if let Some(c) = extract_drive_letter(&vol.mount_points)
            .or_else(|| extract_drive_letter(&query_volume_mount_points(&vol.volume_guid)))
        {
            *reserved_mask |= 1u32 << (c as u8 - b'A');
            return Ok(DriveSlot::Existing(c));
        }

        // SAFETY: `GetLogicalDrives` takes no arguments and returns a 26-bit drive-letter bitmask.
        let used = unsafe { GetLogicalDrives() } | *reserved_mask;
        let vol_wide = to_wide(&vol.volume_guid);

        for letter in ('D'..='Z').rev() {
            let bit = 1u32 << (letter as u8 - b'A');
            if (used & bit) != 0 {
                continue;
            }
            let mount_str = format!("{letter}:\\");
            let mount_wide = to_wide(&mount_str);
            // SAFETY: Both `mount_wide` and `vol_wide` are NUL-terminated UTF-16 paths with trailing backslashes.
            if unsafe { SetVolumeMountPointW(mount_wide.as_ptr(), vol_wide.as_ptr()) } != 0 {
                *reserved_mask |= bit;
                return Ok(DriveSlot::Temporary(TempDriveMount { letter, mount_wide }));
            }
            let err = last_win32_error();
            if err == ERROR_DIR_NOT_EMPTY || err == ERROR_ALREADY_EXISTS {
                continue;
            }
            // MountMgr can assign a drive letter asynchronously right before `SetVolumeMountPointW`;
            // Win32 returns `ERROR_INVALID_PARAMETER` when a volume already has a drive letter.
            if err == ERROR_INVALID_PARAMETER
                && let Some(c) = extract_drive_letter(&query_volume_mount_points(&vol.volume_guid))
            {
                *reserved_mask |= 1u32 << (c as u8 - b'A');
                return Ok(DriveSlot::Existing(c));
            }
            return Err(win32_io_error(err))
                .with_context(|| format!("SetVolumeMountPointW({mount_str}, {})", vol.volume_guid));
        }

        bail!("no free temporary drive letter available in D:..=Z: for {}", vol.volume_guid);
    }
}

fn poll_restored_volumes(
    target_disk_number: u32,
    os_offset: u64,
    boot_offset: u64,
    cancel: &AtomicBool,
) -> anyhow::Result<(VolumeOnDisk, VolumeOnDisk)> {
    let deadline = Instant::now() + VOLUME_POLL_TIMEOUT;
    loop {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while waiting for restored volumes");
        }
        let vols = enumerate_volumes_on_disk(target_disk_number)?;
        let os_vol = vols.iter().find(|v| v.starting_offset == os_offset).cloned();
        let boot_vol = vols.iter().find(|v| v.starting_offset == boot_offset).cloned();
        // Wait until both volumes report a mounted filesystem so `NtLoadKeyEx` and `bcdboot.exe`
        // never race against NTFS/FAT32 remount completion.
        if let (Some(o), Some(b)) = (os_vol, boot_vol)
            && o.filesystem.is_some()
            && b.filesystem.is_some()
        {
            return Ok((o, b));
        }
        if Instant::now() >= deadline {
            let seen: Vec<String> =
                vols.iter().map(|v| format!("{}@{} fs={:?}", v.volume_guid, v.starting_offset, v.filesystem)).collect();
            bail!(
                "timed out waiting for restored volumes on PhysicalDrive{target_disk_number} \
                 (expected OS@{os_offset} and boot@{boot_offset}; saw: [{}])",
                seen.join(", ")
            );
        }
        strata_blockio::sleep_cancellable(VOLUME_POLL_INTERVAL, cancel)?;
    }
}

fn reject_symbolic_link_value(key: &OwnedRegKey, key_label: &str) -> anyhow::Result<()> {
    match key.query_value_type("SymbolicLinkValue") {
        Ok(None) => Ok(()),
        Ok(Some(REG_LINK)) => bail!("refusing REG_LINK registry symbolic link at {key_label}"),
        Ok(Some(val_type)) => bail!("refusing unexpected SymbolicLinkValue (type {val_type}) at {key_label}"),
        Err(rc) => Err(win32_io_error(rc)).with_context(|| format!("RegQueryValueExW({key_label}\\SymbolicLinkValue)")),
    }
}

fn open_reg_component_no_link(
    parent: &OwnedRegKey,
    component: &str,
    sam: u32,
    backup_restore: bool,
    key_label: &str,
) -> anyhow::Result<Option<OwnedRegKey>> {
    ensure!(
        !component.is_empty() && !component.contains(['\\', '\0']),
        "invalid single-component registry key name {component:?} at {key_label}"
    );
    let comp_w = to_wide(component);
    let mut raw: HKEY = null_mut();
    let mut opts = REG_OPTION_OPEN_LINK;
    if backup_restore {
        opts |= REG_OPTION_BACKUP_RESTORE;
    }
    // `REG_OPTION_OPEN_LINK` suppresses symlink traversal only on the final path component;
    // rejecting `\` in `component` guarantees strictly single-component opens without following links.
    // SAFETY: `parent` is an open `OwnedRegKey`, `comp_w` is NUL-terminated UTF-16, and `raw` is writable.
    let st = unsafe { RegOpenKeyExW(parent.as_raw(), comp_w.as_ptr(), opts, sam, &mut raw) };
    if st == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if st != ERROR_SUCCESS {
        return Err(win32_io_error(st)).with_context(|| format!("RegOpenKeyExW({key_label})"));
    }
    // SAFETY: `RegOpenKeyExW` succeeded and returned a newly owned registry key handle.
    let key = unsafe { OwnedRegKey::from_raw(raw) }
        .with_context(|| format!("RegOpenKeyExW({key_label}) returned null handle"))?;
    reject_symbolic_link_value(&key, key_label)?;
    Ok(Some(key))
}

fn query_reg_dword_opt(key: &OwnedRegKey, value_name: &str, key_label: &str) -> anyhow::Result<Option<u32>> {
    match key.query_dword(value_name) {
        Ok(val) => Ok(val),
        Err(RegQueryError::Oversized { val_type, .. }) => {
            bail!("unexpected oversized {value_name} value in {key_label} (type {val_type})")
        }
        Err(RegQueryError::UnexpectedType { val_type, len }) => {
            bail!("unexpected {value_name} value type {val_type} (len {len}) in {key_label}; expected REG_DWORD")
        }
        Err(RegQueryError::Win32(rc)) => {
            Err(win32_io_error(rc)).with_context(|| format!("RegQueryValueExW({key_label}\\{value_name})"))
        }
    }
}

struct HiveWalk<'a> {
    hive_path: &'a str,
    cancel: &'a AtomicBool,
    name_buf: Vec<u16>,
    visited: usize,
    stack: Vec<(OwnedRegKey, String, usize)>,
}

impl HiveWalk<'_> {
    fn scan_children(&mut self, key: &OwnedRegKey, label: &str, depth: usize) -> anyhow::Result<()> {
        let mut idx = 0u32;
        loop {
            if self.cancel.load(Ordering::Acquire) {
                bail!("post-restore cancelled while scanning offline hive {:?}", self.hive_path);
            }
            let Some(name_len) = key
                .enum_subkey_into(idx, &mut self.name_buf, MAX_HIVE_SUBKEY_CHARS)
                .map_err(win32_io_error)
                .with_context(|| format!("RegEnumKeyExW({label}[{idx}])"))?
            else {
                break;
            };
            let child_name = String::from_utf16(&self.name_buf[..name_len])
                .with_context(|| format!("invalid UTF-16 subkey name under {label}[{idx}]"))?;
            let child_label = format!("{label}\\{child_name}");
            self.visited += 1;
            ensure!(
                self.visited <= MAX_HIVE_WALK_KEYS,
                "offline hive {:?} exceeded {MAX_HIVE_WALK_KEYS} keys at {child_label}",
                self.hive_path
            );
            ensure!(
                depth < MAX_HIVE_WALK_DEPTH,
                "offline hive {:?} exceeded depth {MAX_HIVE_WALK_DEPTH} at {child_label}",
                self.hive_path
            );
            let child_key = open_reg_component_no_link(key, &child_name, KEY_READ, false, &child_label)?
                .with_context(|| format!("offline hive subkey {child_label} disappeared during scan"))?;
            self.stack.push((child_key, child_label, depth + 1));
            idx += 1;
        }
        Ok(())
    }
}

fn verify_offline_hive_no_links(
    hive_label: &str,
    hive_path: &str,
    read_only: bool,
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    if cancel.load(Ordering::Acquire) {
        bail!("post-restore cancelled before scanning offline hive {hive_path:?}");
    }
    let hive = PrivateAppHive::load(hive_path, read_only)?;

    let scan_res = (|| -> anyhow::Result<()> {
        reject_symbolic_link_value(hive.root(), hive_label)?;

        let mut walk = HiveWalk { hive_path, cancel, name_buf: Vec::new(), visited: 1, stack: Vec::new() };
        walk.scan_children(hive.root(), hive_label, 0)?;
        while let Some((key, label, depth)) = walk.stack.pop() {
            if cancel.load(Ordering::Acquire) {
                bail!("post-restore cancelled while scanning offline hive {hive_path:?}");
            }
            walk.scan_children(&key, &label, depth)?;
        }
        Ok(())
    })();

    // Every child `OwnedRegKey` was dropped when the closure returned, strictly before closing the
    // app-hive root handle and waiting on the kernel unload event.
    let unload_res = hive.unload(!read_only && scan_res.is_ok());
    if let Err(err) = scan_res {
        if let Err(uerr) = unload_res {
            log::warn!("private app hive {hive_label} ({hive_path:?}) unload failed after scan error: {uerr:#}");
        }
        return Err(err);
    }
    unload_res
}

fn verify_control_set_bcdboot_keys(root_key: &OwnedRegKey, root_label: &str, cs_name: &str) -> anyhow::Result<()> {
    let cs_label = format!("{root_label}\\{cs_name}");
    let Some(cs_key) = open_reg_component_no_link(root_key, cs_name, KEY_READ, true, &cs_label)? else {
        return Ok(());
    };
    let ctrl_label = format!("{cs_label}\\Control");
    let Some(ctrl_key) = open_reg_component_no_link(&cs_key, "Control", KEY_READ, true, &ctrl_label)? else {
        return Ok(());
    };

    if let Some(nls_key) = open_reg_component_no_link(&ctrl_key, "Nls", KEY_READ, true, &format!("{ctrl_label}\\Nls"))?
    {
        let _ =
            open_reg_component_no_link(&nls_key, "Language", KEY_READ, true, &format!("{ctrl_label}\\Nls\\Language"))?;
    }
    for leaf in ["ProductOptions", "Session Manager", "Windows", "MiniNT"] {
        let _ = open_reg_component_no_link(&ctrl_key, leaf, KEY_READ, true, &format!("{ctrl_label}\\{leaf}"))?;
    }
    Ok(())
}

fn verify_system_bcdboot_keys(root_key: &OwnedRegKey, root_label: &str, cancel: &AtomicBool) -> anyhow::Result<()> {
    let mut control_sets: BTreeSet<u32> = [1, 2, 3, 4].into_iter().collect();
    let select_label = format!("{root_label}\\Select");
    if let Some(select_key) = open_reg_component_no_link(root_key, "Select", KEY_READ, true, &select_label)? {
        for val_name in ["Default", "Current"] {
            if let Some(n) = query_reg_dword_opt(&select_key, val_name, &select_label)? {
                control_sets.insert(n);
            }
        }
    }
    for cs_num in control_sets {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while verifying offline SYSTEM control sets");
        }
        verify_control_set_bcdboot_keys(root_key, root_label, &format!("ControlSet{cs_num:03}"))?;
    }
    verify_control_set_bcdboot_keys(root_key, root_label, "CurrentControlSet")
}

fn mark_offline_cbt_store_invalidated(
    root_key: &OwnedRegKey,
    root_label: &str,
    cancel: &AtomicBool,
) -> anyhow::Result<usize> {
    let mut name_buf = Vec::new();
    let mut control_sets = Vec::new();
    let mut idx = 0u32;
    loop {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while enumerating offline SYSTEM control sets");
        }
        let Some(name_len) = root_key
            .enum_subkey_into(idx, &mut name_buf, MAX_HIVE_SUBKEY_CHARS)
            .map_err(win32_io_error)
            .with_context(|| format!("RegEnumKeyExW({root_label}[{idx}])"))?
        else {
            break;
        };
        ensure!((idx as usize) < MAX_HIVE_WALK_KEYS, "offline SYSTEM hive exceeded {MAX_HIVE_WALK_KEYS} root subkeys");
        let child_name = String::from_utf16(&name_buf[..name_len])
            .with_context(|| format!("invalid UTF-16 subkey name under {root_label}[{idx}]"))?;
        let lower = child_name.to_ascii_lowercase();
        if lower.starts_with("controlset") || lower == "currentcontrolset" {
            control_sets.push(child_name);
        }
        idx += 1;
    }

    let value_name = to_wide("StoreInvalidatedByPassthrough");
    let one_bytes = 1u32.to_le_bytes();
    let mut marked = 0usize;

    for cs_name in control_sets {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while updating offline strata_drv parameters");
        }
        let cs_label = format!("{root_label}\\{cs_name}");
        let Some(cs_key) = open_reg_component_no_link(root_key, &cs_name, KEY_READ, true, &cs_label)? else {
            continue;
        };
        let services_label = format!("{cs_label}\\Services");
        let Some(services_key) = open_reg_component_no_link(&cs_key, "Services", KEY_READ, true, &services_label)?
        else {
            continue;
        };
        let drv_label = format!("{services_label}\\strata_drv");
        let Some(drv_key) = open_reg_component_no_link(&services_key, "strata_drv", KEY_READ, true, &drv_label)? else {
            continue;
        };
        let params_label = format!("{drv_label}\\Parameters");
        let Some(params_key) =
            open_reg_component_no_link(&drv_key, "Parameters", KEY_READ | KEY_SET_VALUE, true, &params_label)?
        else {
            continue;
        };
        let has_store_guid = params_key
            .query_value_type("StorePartitionGuid")
            .map_err(win32_io_error)
            .with_context(|| format!("RegQueryValueExW({params_label}\\StorePartitionGuid)"))?
            .is_some();
        if !has_store_guid {
            continue;
        }
        // SAFETY: `params_key` was opened with `KEY_SET_VALUE` and verified non-`REG_LINK`;
        // `value_name` is NUL-terminated UTF-16 and `one_bytes` is a 4-byte `REG_DWORD`.
        let rc = unsafe {
            RegSetValueExW(
                params_key.as_raw(),
                value_name.as_ptr(),
                0,
                REG_DWORD,
                one_bytes.as_ptr(),
                one_bytes.len() as u32,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(win32_io_error(rc))
                .with_context(|| format!("RegSetValueExW({params_label}\\StoreInvalidatedByPassthrough)"));
        }
        marked += 1;
    }

    Ok(marked)
}

fn verify_dest_bcd_hive(
    boot_letter: char,
    boot_vol_guid: &str,
    style: PartitionStyle,
    entry_acl: AclCheck,
    cancel: &AtomicBool,
) -> anyhow::Result<()> {
    let dir_comps: &[&str] = match style {
        PartitionStyle::Gpt => &["EFI", "Microsoft", "Boot"],
        PartitionStyle::Mbr => &["Boot"],
    };
    let mut cur = format!(r"\\?\{boot_letter}:");
    for comp in dir_comps {
        if cancel.load(Ordering::Acquire) {
            bail!("post-restore cancelled while verifying destination BCD path");
        }
        cur.push('\\');
        cur.push_str(comp);
        if matches!(verify_non_reparse_entry(&cur, boot_vol_guid, Some(true), false, entry_acl)?, EntryCheck::Missing) {
            return Ok(());
        }
    }

    let bcd_verbatim = format!(r"{cur}\BCD");
    let bcd_present = matches!(
        verify_non_reparse_entry(&bcd_verbatim, boot_vol_guid, Some(false), false, entry_acl)?,
        EntryCheck::Present { .. }
    );
    let has_standard_log = sweep_and_clean_hive_companions(&cur, "BCD", boot_vol_guid, entry_acl, cancel)?;
    if bcd_present {
        // `bcd.dll` opens `BCD` via `NtLoadKey` (which cannot pass `REG_HIVE_NO_RM`), so live or
        // offline-edited `BCD` hives can retain `Flags & 0x1`; all TxR/CLFS companions were purged
        // above so `CmpStartRMLog` starts with a fresh log and never parses untrusted CLFS files.
        let check =
            verify_hive_base_block(&bcd_verbatim, boot_vol_guid, entry_acl, "BCD", false, false, has_standard_log)?;
        let hive_path = match style {
            PartitionStyle::Gpt => format!("{boot_letter}:\\EFI\\Microsoft\\Boot\\BCD"),
            PartitionStyle::Mbr => format!("{boot_letter}:\\Boot\\BCD"),
        };
        if check.needs_log_recovery || has_standard_log {
            // Dirty primary header or any standard `.LOG*` companion (including Win10/11 `HvLE`
            // logs with `Seq = N + 1` beside a clean primary header): load RW once under
            // `REG_HIVE_NO_RM` to replay logs, scan the replayed state for `REG_LINK`, flush
            // cleanly, re-verify `_HBASE_BLOCK`, and unlink all `.LOG*` companions before
            // `bcdboot.exe` opens `BCD`.
            verify_offline_hive_no_links("BCD", &hive_path, false, cancel)?;
            let _ = verify_hive_base_block(&bcd_verbatim, boot_vol_guid, entry_acl, "BCD", false, true, false)?;
            let unlinked = unlink_standard_hive_logs(&cur, "BCD", boot_vol_guid, entry_acl, cancel)?;
            if unlinked > 0 {
                log::info!("removed {unlinked} flushed BCD log companion(s) in {cur:?} before bcdboot");
            }
        } else {
            verify_offline_hive_no_links("BCD", &hive_path, true, cancel)?;
        }
    } else if has_standard_log {
        let unlinked = unlink_standard_hive_logs(&cur, "BCD", boot_vol_guid, entry_acl, cancel)?;
        if unlinked > 0 {
            log::info!("removed {unlinked} stray BCD log companion(s) in {cur:?} before bcdboot");
        }
    }
    Ok(())
}

fn clear_offline_mounted_devices(
    os_letter: char,
    os_vol_guid: &str,
    os_acl: VolumeAclPolicy,
    cancel: &AtomicBool,
) -> anyhow::Result<(usize, usize)> {
    if cancel.load(Ordering::Acquire) {
        bail!("post-restore cancelled before loading offline SYSTEM hive");
    }

    // `SeBackupPrivilege` and `SeRestorePrivilege` are enabled by `run_post_restore` before
    // `DriveSlot::acquire` so `FILE_FLAG_BACKUP_SEMANTICS` can traverse restricted system ACLs.
    verify_offline_hive_path(os_letter, os_vol_guid, os_acl, cancel)?;

    let hive_path = format!("{os_letter}:\\Windows\\System32\\config\\SYSTEM");
    let hive = OfflineHklmHive::load(&hive_path)?;

    let work_res = (|| -> anyhow::Result<(usize, usize)> {
        let root_label = "SYSTEM";
        reject_symbolic_link_value(hive.root(), root_label)?;

        // Check `bcdboot.exe`-consulted `SYSTEM` subkeys before mutating `SYSTEM`.
        verify_system_bcdboot_keys(hive.root(), root_label, cancel)?;

        // Mark configured `strata_drv` Model 1B stores invalidated even when `MountedDevices` is
        // absent so a detached store disk re-attached on boot still fails closed to Model 1A.
        let invalidated_sets = mark_offline_cbt_store_invalidated(hive.root(), root_label, cancel)?;

        let mounted_label = "SYSTEM\\MountedDevices";
        let Some(key) =
            open_reg_component_no_link(hive.root(), "MountedDevices", KEY_READ | KEY_SET_VALUE, true, mounted_label)?
        else {
            return Ok((0, invalidated_sets));
        };

        // Collect all value names first so deleting entries never shifts enumeration indices.
        let mut names: Vec<Vec<u16>> = Vec::new();
        let mut name_buf: Vec<u16> = vec![0u16; 256];
        let mut total_name_bytes: usize = 0;
        let mut idx = 0u32;
        loop {
            if cancel.load(Ordering::Acquire) {
                bail!("post-restore cancelled while enumerating MountedDevices");
            }
            let mut name_len = name_buf.len() as u32;
            // SAFETY: `key` is valid; `name_buf` is writable for `name_len` UTF-16 units; data pointers are null.
            let rc = unsafe {
                RegEnumValueW(
                    key.as_raw(),
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_MORE_DATA && name_buf.len() < MAX_MOUNTED_DEVICES_NAME_CHARS {
                let next_len = name_buf.len().saturating_mul(2).min(MAX_MOUNTED_DEVICES_NAME_CHARS);
                name_buf.resize(next_len, 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                return Err(win32_io_error(rc)).with_context(|| format!("RegEnumValueW(MountedDevices[{idx}])"));
            }
            ensure!(
                names.len() < MAX_MOUNTED_DEVICES_VALUES,
                "offline SYSTEM\\MountedDevices exceeds {MAX_MOUNTED_DEVICES_VALUES} values"
            );
            let used = (name_len as usize).min(name_buf.len());
            let entry_units = used + 1;
            let entry_bytes = entry_units.saturating_mul(size_of::<u16>());
            total_name_bytes = total_name_bytes.saturating_add(entry_bytes);
            ensure!(
                total_name_bytes <= MAX_MOUNTED_DEVICES_NAME_BYTES,
                "offline SYSTEM\\MountedDevices value names exceed {MAX_MOUNTED_DEVICES_NAME_BYTES} bytes"
            );
            let mut entry = Vec::with_capacity(entry_units);
            entry.extend_from_slice(&name_buf[..used]);
            entry.push(0);
            names.push(entry);
            idx += 1;
        }

        for name_w in &names {
            // SAFETY: `key` is opened with `KEY_SET_VALUE` and `name_w` is NUL-terminated UTF-16.
            let rc = unsafe { RegDeleteValueW(key.as_raw(), name_w.as_ptr()) };
            if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                return Err(win32_io_error(rc)).context("RegDeleteValueW(MountedDevices)");
            }
        }
        Ok((names.len(), invalidated_sets))
    })();

    // Every subkey handle opened under the HKLM root was dropped when the closure returned.
    let unload_res = hive.unload(work_res.is_ok());
    match work_res {
        Ok((deleted, invalidated_sets)) => {
            unload_res?;
            let config_dir = format!(r"\\?\{os_letter}:\Windows\System32\config");
            let hive_verbatim = format!(r"{config_dir}\SYSTEM");
            let _ = verify_hive_base_block(&hive_verbatim, os_vol_guid, os_acl.entry, "SYSTEM", false, true, false)?;
            let unlinked_logs = unlink_standard_hive_logs(&config_dir, "SYSTEM", os_vol_guid, os_acl.entry, cancel)?;
            if unlinked_logs > 0 {
                log::info!("removed {unlinked_logs} flushed SYSTEM log companion(s) in {config_dir:?}");
            }
            Ok((deleted, invalidated_sets))
        }
        Err(err) => {
            if let Err(uerr) = unload_res {
                log::warn!("offline HKLM hive SYSTEM ({hive_path:?}) unload failed after error: {uerr:#}");
            }
            Err(err)
        }
    }
}

fn clear_offline_if_set(target_disk_number: u32) -> anyhow::Result<()> {
    let device_path = format!(r"\\.\PhysicalDrive{target_disk_number}");
    let handle = open_device(&device_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0)?;
    let attrs = match query_disk_attributes(&handle) {
        Ok(Some(a)) => a,
        Ok(None) => return Ok(()),
        Err(err) => {
            log::warn!("IOCTL_DISK_GET_DISK_ATTRIBUTES({device_path}) failed (win32 error {err}) before post-restore");
            return Ok(());
        }
    };
    if (attrs & DISK_ATTRIBUTE_OFFLINE) == 0 {
        return Ok(());
    }

    let req = SET_DISK_ATTRIBUTES {
        Version: size_of::<SET_DISK_ATTRIBUTES>() as u32,
        Persist: true,
        Reserved1: [0; 3],
        Attributes: 0,
        AttributesMask: DISK_ATTRIBUTE_OFFLINE,
        Reserved2: [0; 4],
    };
    // SAFETY: `handle` is an open writable disk handle and `req` is a fully initialized
    // `SET_DISK_ATTRIBUTES` clearing `DISK_ATTRIBUTE_OFFLINE` with `Persist = true`.
    unsafe {
        device_io_control(
            &handle,
            None,
            IOCTL_DISK_SET_DISK_ATTRIBUTES,
            (&raw const req).cast(),
            size_of::<SET_DISK_ATTRIBUTES>() as u32,
            null_mut(),
            0,
        )
    }
    .map_err(|(err, _)| {
        anyhow::Error::new(win32_io_error(err))
            .context(format!("IOCTL_DISK_SET_DISK_ATTRIBUTES(clear offline, {device_path})"))
    })?;

    log::info!("cleared DISK_ATTRIBUTE_OFFLINE on {device_path} before post-restore boot repair");
    update_disk_properties(&handle, &device_path)
}

pub fn run_post_restore(
    target_disk_number: u32,
    layout: &DiskLayout,
    cancel: &AtomicBool,
    mode: PostRestoreMode,
) -> anyhow::Result<()> {
    let Some(os_part) = layout.partitions.iter().find(|p| p.role == PartitionRole::WindowsOs) else {
        log::info!("layout has no WindowsOs partition; skipping MountedDevices clear and bcdboot");
        return Ok(());
    };

    let boot_part = match layout.style {
        PartitionStyle::Gpt => {
            let esp = layout
                .partitions
                .iter()
                .find(|p| p.role == PartitionRole::Esp)
                .ok_or_else(|| anyhow::anyhow!("GPT Windows OS layout missing ESP partition for bcdboot"))?;
            ensure!(
                esp.gpt_type_guid == Some(GPT_TYPE_ESP),
                "GPT ESP partition {:?} does not carry GPT_TYPE_ESP",
                esp.part_name
            );
            esp
        }
        PartitionStyle::Mbr => layout.partitions.iter().find(|p| p.mbr_bootable).unwrap_or(os_part),
    };

    if cancel.load(Ordering::Acquire) {
        bail!("post-restore cancelled before clearing offline attribute");
    }
    // Online offline OS disks strictly after confirming OS + boot partitions (leaving non-OS
    // offline data disks untouched) and before polling volumes in both Full and Delta restores.
    clear_offline_if_set(target_disk_number)?;

    let (os_vol, boot_vol) =
        poll_restored_volumes(target_disk_number, os_part.start_offset, boot_part.start_offset, cancel)?;

    validate_post_restore_os_fs(mode, &os_vol.volume_guid, os_vol.filesystem.as_deref())?;
    let boot_is_fat =
        validate_post_restore_boot_fs(layout.style, mode, &boot_vol.volume_guid, boot_vol.filesystem.as_deref())?;

    let live = mode == PostRestoreMode::LiveSecondary;
    let same_volume = os_vol.volume_guid.eq_ignore_ascii_case(&boot_vol.volume_guid);

    if cancel.load(Ordering::Acquire) {
        bail!("post-restore cancelled before enabling backup/restore privileges");
    }
    // Enable `SeBackupPrivilege` + `SeRestorePrivilege` before pre-mount ACL verification and
    // `DriveSlot::acquire` so `FILE_FLAG_BACKUP_SEMANTICS` can inspect restricted system roots.
    enable_post_restore_privileges()?;

    if live {
        verify_volume_persistent_acls(&os_vol.volume_guid, "OS volume", AclCheck::OsRootAllowAddSubdir)?;
        if layout.style == PartitionStyle::Gpt {
            ensure!(
                !boot_vol.multi_extent,
                "refusing post-restore boot repair on live host: GPT ESP volume {} spans multiple extents",
                boot_vol.volume_guid
            );
            // Verify on-disk `GPT_TYPE_ESP` before assigning a drive letter so a spoofed BasicData
            // FAT32 partition can never be mounted world-writable while `boot_entry_acl` is `None`.
            verify_volume_is_gpt_esp(&boot_vol.volume_device)?;
        } else if !same_volume {
            verify_volume_persistent_acls(&boot_vol.volume_guid, "MBR boot volume", AclCheck::StrictAdmin)?;
        }
    }

    let os_acl = if live {
        VolumeAclPolicy { root: AclCheck::OsRootAllowAddSubdir, entry: AclCheck::StrictAdmin }
    } else {
        VolumeAclPolicy::NONE
    };
    let boot_entry_acl =
        if live && layout.style == PartitionStyle::Mbr { AclCheck::StrictAdmin } else { AclCheck::None };

    let mut reserved_mask = 0u32;
    let os_slot = DriveSlot::acquire(&os_vol, &mut reserved_mask)?;
    let os_letter = os_slot.letter();

    let (cleared, invalidated_sets) = clear_offline_mounted_devices(os_letter, &os_vol.volume_guid, os_acl, cancel)?;
    log::info!(
        "cleared {cleared} MountedDevices entries in restored offline SYSTEM hive on PhysicalDrive{target_disk_number}"
    );
    if invalidated_sets > 0 {
        log::info!(
            "marked StoreInvalidatedByPassthrough=1 in {invalidated_sets} control set(s) of restored offline SYSTEM hive on PhysicalDrive{target_disk_number}"
        );
    }

    if cancel.load(Ordering::Acquire) {
        bail!("post-restore cancelled before bcdboot");
    }

    let boot_slot = if same_volume { None } else { Some(DriveSlot::acquire(&boot_vol, &mut reserved_mask)?) };
    let boot_letter = boot_slot.as_ref().map_or(os_letter, DriveSlot::letter);

    let _ = verify_boot_tree(os_letter, &os_vol.volume_guid, &["Windows", "Boot"], false, true, os_acl, cancel)?;
    let src_info = verify_bcdboot_source_files(os_letter, &os_vol.volume_guid, os_acl.entry, cancel)?;
    if src_info.has_bcd_template {
        let tpl_path = format!("{os_letter}:\\Windows\\System32\\config\\BCD-Template");
        verify_offline_hive_no_links("BCD-Template", &tpl_path, true, cancel)?;
    }
    if !boot_is_fat {
        let probe_root_acl = if !live {
            AclCheck::None
        } else if same_volume {
            AclCheck::OsRootAllowAddSubdir
        } else {
            AclCheck::StrictAdmin
        };
        let boot_dir_present = verify_boot_tree(
            boot_letter,
            &boot_vol.volume_guid,
            &["Boot"],
            true,
            false,
            VolumeAclPolicy { root: probe_root_acl, entry: boot_entry_acl },
            cancel,
        )?;
        let root_files = verify_boot_root_files(boot_letter, &boot_vol.volume_guid, boot_entry_acl)?;
        // On a single-volume MBR restore, tolerate stock `C:\` `Authenticated Users:(AD)` +
        // inherit-only Modify only when `\Boot`, `\bootmgr`, and (if `\Windows\Boot\PCAT\bootnxt`
        // exists) `\BOOTNXT` already exist with strict admin ACLs so `bcdboot.exe` cannot create a
        // new root directory or boot binary inheriting untrusted write access.
        let boot_root_acl = if !live {
            AclCheck::None
        } else if single_volume_mbr_root_allows_os_acl(
            same_volume,
            boot_dir_present,
            root_files.has_bootmgr,
            src_info.has_pcat_bootnxt,
            root_files.has_bootnxt,
        ) {
            AclCheck::OsRootAllowAddSubdir
        } else {
            AclCheck::StrictAdmin
        };
        verify_volume_root(boot_letter, &boot_vol.volume_guid, boot_root_acl)?;
        let _ = verify_boot_tree(
            boot_letter,
            &boot_vol.volume_guid,
            &["EFI"],
            true,
            false,
            VolumeAclPolicy { root: boot_root_acl, entry: boot_entry_acl },
            cancel,
        )?;
    } else {
        verify_volume_root(boot_letter, &boot_vol.volume_guid, AclCheck::None)?;
    }
    verify_dest_bcd_hive(boot_letter, &boot_vol.volume_guid, layout.style, boot_entry_acl, cancel)?;

    let bcdboot_args = build_bcdboot_args(os_letter, boot_letter, layout.style, mode);
    let bcdboot = system32_exe("bcdboot.exe");
    let output = Command::new(&bcdboot)
        .args(&bcdboot_args)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("spawning {}", bcdboot.display()))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    ensure!(
        output.status.success(),
        "{} exited with {} (stdout: {stdout:?}, stderr: {stderr:?})",
        bcdboot.display(),
        output.status
    );
    log::info!(
        "bcdboot ({:?}, {mode:?}) succeeded for {os_letter}:\\Windows -> {boot_letter}: (stdout: {stdout:?})",
        layout.style
    );

    drop(boot_slot);
    drop(os_slot);
    Ok(())
}
