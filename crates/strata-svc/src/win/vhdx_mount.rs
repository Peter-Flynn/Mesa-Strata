// SPDX-License-Identifier: CC0-1.0

//! Windows native read-only VHDX attachment (`virtdisk.dll`), bounded volume discovery,
//! optional empty-directory mount-point binding, and fail-closed RAII teardown.
//!
//! `AttachVirtualDisk` deliberately omits `ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME` so
//! `vhdmp.sys` automatically detaches the virtual disk if this process exits or crashes.

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_blockio::sleep_cancellable;
use strata_disk::plan::{normalize_win_volume_root, parse_physical_drive_number};
use strata_disk::win::probe::{VolumeOnDisk, enumerate_volumes_on_disk};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    DeleteVolumeMountPointW, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, READ_CONTROL,
    SYNCHRONIZE, SetVolumeMountPointW, VOLUME_NAME_DOS,
};
use windows_sys::Win32::Storage::Vhd::{
    ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER, ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY, ATTACH_VIRTUAL_DISK_PARAMETERS,
    ATTACH_VIRTUAL_DISK_VERSION_1, AttachVirtualDisk, DETACH_VIRTUAL_DISK_FLAG_NONE, DetachVirtualDisk,
    GetVirtualDiskPhysicalPath, OPEN_VIRTUAL_DISK_FLAG_NONE, OPEN_VIRTUAL_DISK_PARAMETERS,
    OPEN_VIRTUAL_DISK_PARAMETERS_0_1, OPEN_VIRTUAL_DISK_VERSION_2, OpenVirtualDisk, VIRTUAL_DISK_ACCESS_NONE,
    VIRTUAL_STORAGE_TYPE, VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
};
use windows_sys::core::GUID;

use crate::recovery::format_verified_dos_path;
use crate::win::{
    FILE_SHARE_ALL, OwnedHandle, VerifiedDir, delete_regular_file_in_dir, final_path_by_handle, from_wide,
    last_os_error, open_child_dir_no_follow, open_child_dir_pinned_in_dir, open_regular_file_in_dir,
    open_verified_parent_and_leaf, open_verified_parent_and_leaf_strict_admin, read_reparse_mount_target, to_wide,
    to_wide_os, verify_handle_admin_only_write_dacl, verify_handle_admin_owner, volume_has_persistent_acls,
    win32_io_error,
};

const VOLUME_POLL_TIMEOUT: Duration = Duration::from_secs(5);
const VOLUME_POLL_INTERVAL: Duration = Duration::from_millis(150);
const DELETE_RETRY_ATTEMPTS: usize = 10;
const DELETE_RETRY_WAIT: Duration = Duration::from_millis(100);
const MOUNT_OUT_CUSTODY_HINT: &str = "requires an admin-only NTFS/ReFS directory with admin-owned ancestors and no untrusted write DACL (omit --out to use admin-only %ProgramData%\\Strata\\browse-tmp, or pass --no-mount for user-profile/FAT32/exFAT paths)";
const MOUNT_DIR_CUSTODY_HINT: &str = "requires an empty admin-only NTFS/ReFS directory with admin-owned ancestors and no untrusted write DACL (omit --mount-dir to assign a drive letter, or pass --no-mount for user-profile/FAT32/exFAT paths)";

// `SetVolumeMountPointW` and `DeleteVolumeMountPointW` require a trailing backslash.
fn mount_dir_wide_with_trailing_sep(dir: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    for ch in &mut wide {
        if *ch == u16::from(b'/') {
            *ch = u16::from(b'\\');
        }
    }
    while wide.last() == Some(&u16::from(b'\\')) {
        wide.pop();
    }
    wide.push(u16::from(b'\\'));
    wide.push(0);
    wide
}

// Strip non-root trailing separators before `open_verified_parent_and_leaf_strict_admin`, which
// rejects trailing separators so callers never traverse a trailing-slash leaf reparse point.
fn strip_non_root_trailing_seps(dir: &Path) -> anyhow::Result<PathBuf> {
    let raw = dir.to_str().ok_or_else(|| anyhow::anyhow!("--mount-dir {} is not valid UTF-8", dir.display()))?;
    ensure!(!raw.is_empty() && !raw.contains('\0'), "--mount-dir path must be non-empty and contain no NUL");
    let trimmed = raw.trim_end_matches(['\\', '/']);
    let had_trailing = trimmed.len() < raw.len();
    let tb = trimmed.as_bytes();
    let is_bare_drive = tb.len() == 2 && tb[0].is_ascii_alphabetic() && tb[1] == b':';
    let is_bare_verbatim_drive = tb.len() == 6 && &tb[..4] == br"\\?\" && tb[4].is_ascii_alphabetic() && tb[5] == b':';
    let is_bare_volume_guid = tb.len() == 48
        && trimmed.get(..11).is_some_and(|s| s.eq_ignore_ascii_case(r"\\?\Volume{"))
        && trimmed.ends_with('}');
    if had_trailing && (is_bare_drive || is_bare_verbatim_drive || is_bare_volume_guid) {
        bail!("--mount-dir {} must be an empty subdirectory, not a volume root", dir.display());
    }
    if trimmed.is_empty() || is_bare_drive || is_bare_verbatim_drive || is_bare_volume_guid || trimmed == r"\\?\" {
        return Ok(PathBuf::from(raw));
    }
    Ok(PathBuf::from(trimmed))
}

fn volume_relative_tail(canonical_dir: &Path) -> Option<&str> {
    let s = canonical_dir.to_str()?;
    let rest = s.strip_prefix(r"\\?\")?;
    let b = rest.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        return Some(rest[3..].trim_end_matches('\\'));
    }
    if rest.len() >= 45 && rest.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("Volume{")) {
        let sep = rest.find('\\')?;
        return Some(rest[sep + 1..].trim_end_matches('\\'));
    }
    None
}

fn dos_parent_relative_tail(dos_leaf: &Path) -> Option<&str> {
    let s = dos_leaf.to_str()?;
    let no_prefix = s.strip_prefix(r"\\?\").unwrap_or(s);
    let b = no_prefix.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    let after_drive = no_prefix[3..].trim_end_matches('\\');
    match after_drive.rsplit_once('\\') {
        Some((parent_tail, _)) => Some(parent_tail),
        None => Some(""),
    }
}

fn verify_dos_path_under_pinned_parent(parent: &VerifiedDir, dos_path: &Path, label: &str) -> anyhow::Result<()> {
    // When `VOLUME_NAME_DOS` resolves through a mounted-folder prefix (volume without a drive
    // letter), verify every ancestor along `dos_path` is admin-owned and resolves to `parent`.
    let direct_drive = volume_relative_tail(parent.canonical_path())
        .zip(dos_parent_relative_tail(dos_path))
        .is_some_and(|(vol_tail, dos_tail)| vol_tail.eq_ignore_ascii_case(dos_tail));
    if !direct_drive {
        let (dos_parent, _) = open_verified_parent_and_leaf_strict_admin(dos_path)
            .with_context(|| format!("verifying canonical DOS path {}", dos_path.display()))?;
        let p1 = parent.canonical_path().to_str().unwrap_or("");
        let p2 = dos_parent.canonical_path().to_str().unwrap_or("");
        ensure!(
            !p1.is_empty() && p1.eq_ignore_ascii_case(p2),
            "refusing {label}: canonical DOS path {} does not resolve to pinned parent {}",
            dos_path.display(),
            parent.canonical_path().display()
        );
    }
    Ok(())
}

fn verify_acl_backed_strict_admin_handle(
    handle: &OwnedHandle,
    allow_trusted_installer: bool,
    label: &str,
) -> anyhow::Result<()> {
    ensure!(
        volume_has_persistent_acls(handle).with_context(|| format!("querying volume ACL support for {label}"))?,
        "refusing {label}: hosting volume does not support persistent NTFS/ReFS ACLs"
    );
    verify_handle_admin_owner(handle, allow_trusted_installer, label)?;
    verify_handle_admin_only_write_dacl(handle, allow_trusted_installer, label)?;
    Ok(())
}

fn verify_non_reparse_empty_leaf(
    parent: &VerifiedDir,
    leaf: &str,
    expected_dos: Option<&Path>,
    label: &str,
) -> anyhow::Result<PathBuf> {
    let leaf_dir = open_child_dir_pinned_in_dir(parent, leaf, false)
        .with_context(|| format!("--mount-dir {label} must be an existing non-reparse directory"))?;
    verify_acl_backed_strict_admin_handle(
        parent.handle(),
        true,
        &format!("--mount-dir parent {}", parent.canonical_path().display()),
    )
    .with_context(|| format!("mounting at --mount-dir {label} {MOUNT_DIR_CUSTODY_HINT}"))?;
    verify_acl_backed_strict_admin_handle(leaf_dir.handle(), false, &format!("--mount-dir {label}"))
        .with_context(|| format!("mounting at --mount-dir {label} {MOUNT_DIR_CUSTODY_HINT}"))?;

    let dos_raw = final_path_by_handle(leaf_dir.handle(), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, label)?;
    let dos_path = format_verified_dos_path(&dos_raw, label, false, true)?;
    verify_dos_path_under_pinned_parent(parent, &dos_path, &format!("--mount-dir {label}"))?;

    if let Some(exp) = expected_dos {
        let exp_s = exp.to_str().unwrap_or("");
        let got_s = dos_path.to_str().unwrap_or("");
        ensure!(
            !exp_s.is_empty() && exp_s.eq_ignore_ascii_case(got_s),
            "refusing --mount-dir {label}: canonical DOS path changed from {} to {}",
            exp.display(),
            dos_path.display()
        );
    }

    // Enumerate via `leaf_dir`'s canonical volume path while `leaf_dir` (non-`FILE_SHARE_DELETE`)
    // pins the leaf directory against concurrent rename or swap.
    {
        let mut entries = std::fs::read_dir(leaf_dir.canonical_path())
            .with_context(|| format!("reading --mount-dir {}", dos_path.display()))?;
        if entries.next().transpose().with_context(|| format!("reading --mount-dir {}", dos_path.display()))?.is_some()
        {
            bail!("--mount-dir {} must be an empty directory", dos_path.display());
        }
    }

    // Release `leaf_dir` before returning so `SetVolumeMountPointW` does not hit a sharing conflict
    // on the leaf while `parent` keeps all ancestors pinned.
    drop(leaf_dir);
    Ok(dos_path)
}

/// Verified empty mount-point target holding a pinned non-`FILE_SHARE_DELETE` handle on the parent
/// directory (pinning all ancestors on NTFS without blocking `SetVolumeMountPointW` /
/// `DeleteVolumeMountPointW` on the leaf).
pub struct VerifiedMountDir {
    parent: VerifiedDir,
    leaf: String,
    dos_path: PathBuf,
    dos_wide: Vec<u16>,
}

struct BoundMountPoint {
    pinned: VerifiedMountDir,
    volume_guid: String,
}

pub fn delete_file_in_dir_with_retry(parent: &VerifiedDir, leaf: &str) -> std::io::Result<()> {
    for attempt in 0..DELETE_RETRY_ATTEMPTS {
        match delete_regular_file_in_dir(parent, leaf) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e)
                if attempt + 1 < DELETE_RETRY_ATTEMPTS
                    && (e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
                        || e.kind() == std::io::ErrorKind::PermissionDenied) =>
            {
                std::thread::sleep(DELETE_RETRY_WAIT);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn remove_file_with_retry(path: &Path) -> std::io::Result<()> {
    let (parent, leaf) = match open_verified_parent_and_leaf(path, false) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    delete_file_in_dir_with_retry(&parent, &leaf)
}

pub fn validate_vhdx_mount_target_parent(path: &Path) -> anyhow::Result<VerifiedDir> {
    let (parent, leaf) = open_verified_parent_and_leaf_strict_admin(path)
        .with_context(|| format!("mounting VHDX at {} {MOUNT_OUT_CUSTODY_HINT}", path.display()))?;
    let label = format!("--out parent directory {}", parent.canonical_path().display());
    verify_acl_backed_strict_admin_handle(parent.handle(), true, &label)
        .with_context(|| format!("mounting VHDX at {} {MOUNT_OUT_CUSTODY_HINT}", path.display()))?;
    match open_regular_file_in_dir(
        &parent,
        &leaf,
        FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
        FILE_SHARE_ALL,
        false,
        0,
    ) {
        Ok(leaf_h) => {
            verify_acl_backed_strict_admin_handle(&leaf_h, false, &format!("existing VHDX file {}", path.display()))
                .with_context(|| format!("mounting VHDX at {} {MOUNT_OUT_CUSTODY_HINT}", path.display()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("verifying existing VHDX target {}", path.display())),
    }
    Ok(parent)
}

pub fn validate_mount_dir(dir: &Path) -> anyhow::Result<VerifiedMountDir> {
    let cleaned = strip_non_root_trailing_seps(dir)?;
    let (parent, raw_leaf) = open_verified_parent_and_leaf_strict_admin(&cleaned)
        .with_context(|| format!("mounting at --mount-dir {} {MOUNT_DIR_CUSTODY_HINT}", dir.display()))?;
    let label = dir.display().to_string();
    let dos_path = verify_non_reparse_empty_leaf(&parent, &raw_leaf, None, &label)?;
    let leaf = dos_path.file_name().and_then(|n| n.to_str()).unwrap_or(&raw_leaf).to_string();
    let dos_wide = mount_dir_wide_with_trailing_sep(&dos_path);
    Ok(VerifiedMountDir { parent, leaf, dos_path, dos_wide })
}

fn select_mount_volume(volumes: &[VolumeOnDisk]) -> Option<&VolumeOnDisk> {
    volumes
        .iter()
        .filter(|v| {
            v.filesystem.as_deref().is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS") || fs.eq_ignore_ascii_case("ReFS"))
        })
        .max_by_key(|v| v.extent_length)
        .or_else(|| volumes.iter().filter(|v| v.filesystem.is_some()).max_by_key(|v| v.extent_length))
        .or_else(|| volumes.first())
}

fn query_physical_path(handle: &OwnedHandle) -> anyhow::Result<String> {
    let mut buf = vec![0u16; 260];
    loop {
        let mut cb = (buf.len() * 2) as u32;
        // SAFETY: `handle` is an open attached virtual disk handle and `buf` is writable for `cb` bytes.
        let rc = unsafe { GetVirtualDiskPhysicalPath(handle.as_raw(), &mut cb, buf.as_mut_ptr()) };
        if rc == ERROR_SUCCESS {
            return Ok(from_wide(&buf));
        }
        if rc == ERROR_INSUFFICIENT_BUFFER && (cb as usize) > buf.len() * 2 && cb <= 65_536 {
            buf.resize((cb as usize).div_ceil(2), 0);
            continue;
        }
        return Err(win32_io_error(rc)).context("GetVirtualDiskPhysicalPath");
    }
}

fn poll_attached_volumes(
    disk_number: u32,
    expect_drive_letters: bool,
    expected_volumes: usize,
    cancel: &AtomicBool,
) -> anyhow::Result<Vec<VolumeOnDisk>> {
    let deadline = Instant::now() + VOLUME_POLL_TIMEOUT;
    let target_count = expected_volumes.max(1);
    let mut latest = Vec::new();
    loop {
        if cancel.load(Ordering::Acquire) {
            bail!("cancelled while waiting for virtual disk volumes on PhysicalDrive{disk_number}");
        }
        if let Ok(vols) = enumerate_volumes_on_disk(disk_number) {
            latest = vols;
            // Require all expected volumes to have recognized filesystems so fast FAT32 ESP/WinRE
            // partitions cannot satisfy polling before the NTFS OS partition finishes mounting.
            let fs_ready = latest.iter().filter(|v| v.filesystem.is_some()).count() >= target_count;
            let settled = if expect_drive_letters {
                fs_ready && latest.iter().any(|v| !v.mount_points.is_empty())
            } else {
                fs_ready
            };
            if settled {
                return Ok(latest);
            }
        }
        if Instant::now() >= deadline {
            return Ok(latest);
        }
        sleep_cancellable(VOLUME_POLL_INTERVAL, cancel)?;
    }
}

pub struct AttachedVhdx {
    handle: Option<OwnedHandle>,
    attached: bool,
    vhdx_parent: VerifiedDir,
    vhdx_leaf: String,
    vhdx_path: PathBuf,
    physical_path: String,
    volumes: Vec<VolumeOnDisk>,
    bound_mount: Option<BoundMountPoint>,
    keep_file: bool,
}

impl AttachedVhdx {
    pub fn attach(
        vhdx_path: PathBuf,
        mount_dir: Option<VerifiedMountDir>,
        keep_file: bool,
        expected_volumes: usize,
        cancel: &AtomicBool,
    ) -> anyhow::Result<Self> {
        if cancel.load(Ordering::Acquire) {
            bail!("cancelled before attaching VHDX {}", vhdx_path.display());
        }
        let abs_vhdx =
            std::path::absolute(&vhdx_path).with_context(|| format!("resolving VHDX path {}", vhdx_path.display()))?;
        let (vhdx_parent, vhdx_leaf) = open_verified_parent_and_leaf_strict_admin(&abs_vhdx)
            .with_context(|| format!("mounting VHDX {} {MOUNT_OUT_CUSTODY_HINT}", abs_vhdx.display()))?;
        let vhdx_label = abs_vhdx.display().to_string();
        let leaf_handle = open_regular_file_in_dir(
            &vhdx_parent,
            &vhdx_leaf,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            FILE_SHARE_READ,
            false,
            0,
        )
        .with_context(|| format!("verifying regular VHDX file {}", abs_vhdx.display()))?;
        verify_acl_backed_strict_admin_handle(
            vhdx_parent.handle(),
            true,
            &format!("VHDX parent directory {}", vhdx_parent.canonical_path().display()),
        )
        .with_context(|| format!("mounting VHDX {} {MOUNT_OUT_CUSTODY_HINT}", abs_vhdx.display()))?;
        verify_acl_backed_strict_admin_handle(&leaf_handle, false, &format!("VHDX file {vhdx_label}"))
            .with_context(|| format!("mounting VHDX {} {MOUNT_OUT_CUSTODY_HINT}", abs_vhdx.display()))?;
        let dos_raw = final_path_by_handle(&leaf_handle, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, &vhdx_label)?;
        let verified_vhdx_dos = format_verified_dos_path(&dos_raw, &vhdx_label, false, false)?;
        verify_dos_path_under_pinned_parent(&vhdx_parent, &verified_vhdx_dos, &vhdx_label)?;

        let storage_type = VIRTUAL_STORAGE_TYPE {
            DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
            VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
        };
        let mut open_params =
            OPEN_VIRTUAL_DISK_PARAMETERS { Version: OPEN_VIRTUAL_DISK_VERSION_2, ..Default::default() };
        open_params.Anonymous.Version2 =
            OPEN_VIRTUAL_DISK_PARAMETERS_0_1 { GetInfoOnly: 0, ReadOnly: 1, ResiliencyGuid: GUID::from_u128(0) };

        let vhdx_wide = to_wide_os(verified_vhdx_dos.as_os_str());
        let mut raw_handle: HANDLE = null_mut();
        // SAFETY: `storage_type`, `vhdx_wide`, and `open_params` are initialized and valid for the call;
        // `VIRTUAL_DISK_ACCESS_NONE` is required by Win32 when using `OPEN_VIRTUAL_DISK_VERSION_2`.
        let rc = unsafe {
            OpenVirtualDisk(
                &storage_type,
                vhdx_wide.as_ptr(),
                VIRTUAL_DISK_ACCESS_NONE,
                OPEN_VIRTUAL_DISK_FLAG_NONE,
                &open_params,
                &mut raw_handle,
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(win32_io_error(rc))
                .with_context(|| format!("OpenVirtualDisk({})", verified_vhdx_dos.display()));
        }
        // SAFETY: `OpenVirtualDisk` succeeded and returned a newly owned virtual disk handle.
        let handle = unsafe { OwnedHandle::from_raw(raw_handle) }
            .context("OpenVirtualDisk succeeded but returned a null handle")?;

        let mut attach_flags = ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY;
        if mount_dir.is_some() {
            attach_flags |= ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER;
        }
        // Never set `ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME`: handle-scoped lifetime ensures
        // `vhdmp.sys` automatically detaches the virtual disk on unexpected process termination.
        let attach_params =
            ATTACH_VIRTUAL_DISK_PARAMETERS { Version: ATTACH_VIRTUAL_DISK_VERSION_1, ..Default::default() };
        // SAFETY: `handle` is an open VHDX handle and `attach_params` is initialized for Version 1.
        let rc = unsafe { AttachVirtualDisk(handle.as_raw(), null_mut(), attach_flags, 0, &attach_params, null()) };
        if rc != ERROR_SUCCESS {
            return Err(win32_io_error(rc))
                .with_context(|| format!("AttachVirtualDisk({})", verified_vhdx_dos.display()));
        }
        // `leaf_handle` (`FILE_READ_DATA`, `FILE_SHARE_READ` only) blocked writers/deleters across
        // both `OpenVirtualDisk` and `AttachVirtualDisk`; now that `vhdmp.sys` holds its own open
        // handle to the backing file, drop `leaf_handle` before teardown can ever run.
        drop(leaf_handle);

        // Keep `keep_file = true` during setup so an error before `attach()` returns only detaches
        // without double-deleting a temp file owned by the caller's pre-attach cleanup guard.
        let mut guard = Self {
            handle: Some(handle),
            attached: true,
            vhdx_parent,
            vhdx_leaf,
            vhdx_path: verified_vhdx_dos,
            physical_path: String::new(),
            volumes: Vec::new(),
            bound_mount: None,
            keep_file: true,
        };

        let physical_path = query_physical_path(guard.handle.as_ref().expect("handle open"))?;
        let disk_number = parse_physical_drive_number(&physical_path)
            .ok_or_else(|| anyhow::anyhow!("GetVirtualDiskPhysicalPath returned unexpected path {physical_path:?}"))?;
        guard.physical_path = physical_path;

        let volumes = poll_attached_volumes(disk_number, mount_dir.is_none(), expected_volumes, cancel)?;
        guard.volumes = volumes;

        if let Some(pinned) = mount_dir {
            let selected = select_mount_volume(&guard.volumes).ok_or_else(|| {
                anyhow::anyhow!(
                    "no volume appeared on {} (PhysicalDrive{disk_number}) to bind at {}",
                    guard.physical_path,
                    pinned.dos_path.display()
                )
            })?;
            let vol_guid = normalize_win_volume_root(&selected.volume_guid).with_context(|| {
                format!("unexpected volume GUID {:?} on {}", selected.volume_guid, guard.physical_path)
            })?;
            let vol_wide = to_wide(&vol_guid);
            let label = pinned.dos_path.display().to_string();
            verify_non_reparse_empty_leaf(&pinned.parent, &pinned.leaf, Some(&pinned.dos_path), &label)?;
            // SAFETY: Both `dos_wide` and `vol_wide` are NUL-terminated UTF-16 paths with trailing backslashes.
            if unsafe { SetVolumeMountPointW(pinned.dos_wide.as_ptr(), vol_wide.as_ptr()) } == 0 {
                return Err(last_os_error())
                    .with_context(|| format!("SetVolumeMountPointW({}, {vol_guid})", pinned.dos_path.display()));
            }
            guard.bound_mount = Some(BoundMountPoint { pinned, volume_guid: vol_guid });
        }

        guard.keep_file = keep_file;
        Ok(guard)
    }

    pub fn vhdx_path(&self) -> &Path {
        &self.vhdx_path
    }

    pub fn physical_path(&self) -> &str {
        &self.physical_path
    }

    pub fn volumes(&self) -> &[VolumeOnDisk] {
        &self.volumes
    }

    pub fn mount_dir(&self) -> Option<&Path> {
        self.bound_mount.as_ref().map(|m| m.pinned.dos_path.as_path())
    }

    pub fn mounted_volume_guid(&self) -> Option<&str> {
        self.bound_mount.as_ref().map(|m| m.volume_guid.as_str())
    }

    fn teardown(&mut self) -> anyhow::Result<()> {
        let mut first_err: Option<anyhow::Error> = None;

        if let Some(bound) = self.bound_mount.take() {
            let dir_disp = bound.pinned.dos_path.display().to_string();
            let unmount_res: anyhow::Result<()> = (|| {
                let leaf_h = open_child_dir_no_follow(&bound.pinned.parent, &bound.pinned.leaf).with_context(|| {
                    format!("refusing DeleteVolumeMountPointW({dir_disp}): failed to reopen pinned mount point")
                })?;
                verify_acl_backed_strict_admin_handle(
                    bound.pinned.parent.handle(),
                    true,
                    &format!("--mount-dir parent {}", bound.pinned.parent.canonical_path().display()),
                )
                .with_context(|| format!("refusing DeleteVolumeMountPointW({dir_disp})"))?;
                verify_acl_backed_strict_admin_handle(&leaf_h, false, &format!("--mount-dir {dir_disp}"))
                    .with_context(|| format!("refusing DeleteVolumeMountPointW({dir_disp})"))?;
                let cur_dos_raw = final_path_by_handle(&leaf_h, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, &dir_disp)
                    .with_context(|| {
                        format!("refusing DeleteVolumeMountPointW({dir_disp}): failed to resolve canonical DOS path")
                    })?;
                let cur_dos = format_verified_dos_path(&cur_dos_raw, &dir_disp, false, true)?;
                verify_dos_path_under_pinned_parent(&bound.pinned.parent, &cur_dos, &format!("--mount-dir {dir_disp}"))
                    .with_context(|| format!("refusing DeleteVolumeMountPointW({dir_disp})"))?;
                let exp_s = bound.pinned.dos_path.to_str().unwrap_or("");
                let got_s = cur_dos.to_str().unwrap_or("");
                ensure!(
                    !exp_s.is_empty() && exp_s.eq_ignore_ascii_case(got_s),
                    "refusing DeleteVolumeMountPointW({dir_disp}): canonical DOS path changed to {}",
                    cur_dos.display()
                );
                let target = read_reparse_mount_target(&leaf_h).with_context(|| {
                    format!(
                        "refusing DeleteVolumeMountPointW({dir_disp}): failed to inspect mount point reparse target"
                    )
                })?;
                // Drop `leaf_h` before `DeleteVolumeMountPointW` removes the reparse point.
                drop(leaf_h);
                match target {
                    Some(actual) if actual.eq_ignore_ascii_case(&bound.volume_guid) => {
                        // SAFETY: `dos_wide` is a NUL-terminated UTF-16 canonical DOS path with
                        // trailing backslash whose pinned leaf was just verified to target `volume_guid`.
                        if unsafe { DeleteVolumeMountPointW(bound.pinned.dos_wide.as_ptr()) } == 0 {
                            return Err(last_os_error())
                                .with_context(|| format!("DeleteVolumeMountPointW({dir_disp})"));
                        }
                        Ok(())
                    }
                    Some(other) => bail!(
                        "refusing DeleteVolumeMountPointW({dir_disp}): mount point target {other:?} does not match expected {}",
                        bound.volume_guid
                    ),
                    None => bail!(
                        "refusing DeleteVolumeMountPointW({dir_disp}): directory is no longer a volume mount point for {}",
                        bound.volume_guid
                    ),
                }
            })();
            if let Err(err) = unmount_res {
                log::warn!("{err:#}");
                first_err.get_or_insert(err);
            }
            // Drop `bound` (releasing the parent `VerifiedDir` pin) before detaching the VHDX.
            drop(bound);
        }

        if self.attached {
            self.attached = false;
            if let Some(handle) = self.handle.as_ref() {
                // SAFETY: `handle` is an open attached virtual disk handle.
                let rc = unsafe { DetachVirtualDisk(handle.as_raw(), DETACH_VIRTUAL_DISK_FLAG_NONE, 0) };
                if rc != ERROR_SUCCESS {
                    let err = anyhow::Error::new(win32_io_error(rc))
                        .context(format!("DetachVirtualDisk({})", self.vhdx_path.display()));
                    log::warn!("{err:#}");
                    first_err.get_or_insert(err);
                }
            }
        }

        // Close the virtual disk handle BEFORE attempting to delete a temporary `.vhdx` file.
        drop(self.handle.take());

        if !self.keep_file {
            // Mark kept so a subsequent `Drop` after explicit `detach()` will not retry deletion.
            self.keep_file = true;
            if let Err(e) = delete_file_in_dir_with_retry(&self.vhdx_parent, &self.vhdx_leaf) {
                let err =
                    anyhow::Error::new(e).context(format!("removing temporary VHDX {}", self.vhdx_path.display()));
                log::warn!("{err:#}");
                first_err.get_or_insert(err);
            }
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn detach(mut self) -> anyhow::Result<()> {
        self.teardown()
    }
}

impl Drop for AttachedVhdx {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_dir_trailing_sep_and_tail_helpers_enforce_invariants() {
        assert_eq!(strip_non_root_trailing_seps(Path::new(r"C:\Temp\mnt\")).unwrap(), PathBuf::from(r"C:\Temp\mnt"));
        assert_eq!(
            strip_non_root_trailing_seps(Path::new(r"C:\Temp\dir{1}\")).unwrap(),
            PathBuf::from(r"C:\Temp\dir{1}")
        );
        assert!(strip_non_root_trailing_seps(Path::new(r"C:\")).is_err());
        assert!(strip_non_root_trailing_seps(Path::new(r"\\?\C:\")).is_err());
        assert!(strip_non_root_trailing_seps(Path::new(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\")).is_err());

        assert_eq!(
            volume_relative_tail(Path::new(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\Temp")),
            Some("Temp")
        );
        assert_eq!(dos_parent_relative_tail(Path::new(r"C:\Temp\mnt")), Some("Temp"));
        assert_eq!(dos_parent_relative_tail(Path::new(r"C:\mnt")), Some(""));
    }
}
