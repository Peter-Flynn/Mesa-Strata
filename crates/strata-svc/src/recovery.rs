// SPDX-License-Identifier: CC0-1.0

//! Portable recovery bundle export (`strata export-recovery`) producing a WinRE-ready directory
//! with `strata-restore.exe`, non-secret `recovery.json` (matching `strata-restore`'s exact
//! `RecoveryConfig` schema), and optional Windows third-party driver export via `pnputil.exe`.

#[cfg(any(windows, test))]
use std::fs;
#[cfg(any(windows, test))]
use std::io::ErrorKind;
#[cfg(all(not(windows), test))]
use std::path::Component;
#[cfg(any(windows, test))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(any(windows, test))]
use anyhow::bail;
use anyhow::{Context, ensure};
pub use strata_disk::recovery::{RECOVERY_JSON_NAME, RecoveryConfig};

#[cfg(any(windows, test))]
use crate::config::SvcConfig;

pub const RESTORE_EXE_NAME: &str = "strata-restore.exe";
pub const RECOVERY_DRIVERS_DIR: &str = "drivers";
pub const PNPUTIL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryExportResult {
    pub dest_dir: PathBuf,
    pub restore_exe: PathBuf,
    pub recovery_json: PathBuf,
    pub drivers_dir: Option<PathBuf>,
    pub drivers_note: Option<String>,
}

#[cfg(any(windows, test))]
fn strip_win_verbatim(s: &str) -> &str {
    s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix(r"//?/")).unwrap_or(s)
}

#[cfg(any(windows, test))]
fn has_windows_drive_prefix(s: &str) -> bool {
    let s = strip_win_verbatim(s);
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

#[cfg(any(windows, test))]
fn is_unc_or_device_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let b = raw.as_bytes();
    (b.len() >= 2 && matches!(b[0], b'\\' | b'/') && matches!(b[1], b'\\' | b'/'))
        || strata_disk::plan::has_win_device_prefix(&raw)
}

#[cfg(all(not(windows), test))]
fn strip_trailing_seps(path: &Path) -> PathBuf {
    let mut out: PathBuf = path.components().collect();
    if out.as_os_str().is_empty() {
        return path.to_path_buf();
    }
    if let Some(s) = out.to_str()
        && has_windows_drive_prefix(s)
    {
        let trimmed = s.trim_end_matches(['/', '\\']);
        if trimmed.len() == 2 {
            out = PathBuf::from(format!("{trimmed}\\"));
        } else {
            out = PathBuf::from(trimmed);
        }
    }
    out
}

#[cfg(any(windows, test))]
fn resolve_existing_ancestors(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    // Preserve Windows drive paths verbatim when tested on non-Windows hosts.
    if !cfg!(windows) && has_windows_drive_prefix(&raw) {
        return path.to_path_buf();
    }

    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut cur = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur) {
            let mut out = canon;
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        let Some(name) = cur.file_name() else {
            return abs;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return abs;
        };
        cur = parent;
    }
}

#[cfg(any(windows, test))]
fn normalized_components(path: &Path) -> (bool, Vec<String>) {
    let raw = path.to_string_lossy();
    let stripped = strip_win_verbatim(&raw);
    let win_style = cfg!(windows) || has_windows_drive_prefix(stripped);
    let mut out: Vec<String> = Vec::new();
    let mut has_root = false;

    if !win_style && stripped.starts_with('/') {
        has_root = true;
    }

    for seg in stripped.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            // Never pop past the Windows drive root (`c:`).
            let min_len = usize::from(win_style && out.first().is_some_and(|s| has_windows_drive_prefix(s)));
            if out.len() > min_len {
                out.pop();
            }
            continue;
        }
        if win_style {
            // Win32 strips trailing dots and spaces from path segments (`Strata.` -> `Strata`).
            let trimmed = seg.trim_end_matches(['.', ' ']);
            if trimmed.is_empty() {
                continue;
            }
            out.push(trimmed.to_lowercase());
        } else {
            out.push(seg.to_string());
        }
    }

    if has_root {
        out.insert(0, "/".to_string());
    }
    (win_style, out)
}

#[cfg(any(windows, test))]
fn path_is_same_or_under(candidate: &Path, forbidden: &Path) -> bool {
    let cand_res = resolve_existing_ancestors(candidate);
    let forb_res = resolve_existing_ancestors(forbidden);
    let (cand_win, cand_parts) = normalized_components(&cand_res);
    let (forb_win, forb_parts) = normalized_components(&forb_res);
    if cand_win != forb_win || forb_parts.is_empty() || cand_parts.len() < forb_parts.len() {
        return false;
    }
    cand_parts[..forb_parts.len()] == forb_parts[..]
}

#[cfg(all(not(windows), test))]
fn check_not_symlink(path: &Path, label: &str) -> anyhow::Result<Option<fs::Metadata>> {
    // Strip trailing separators before `symlink_metadata` so `lstat` inspects the link itself
    // rather than following a trailing `/` or `\` into its target directory.
    let probe = strip_trailing_seps(path);
    match fs::symlink_metadata(&probe) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink(),
                "refusing recovery export {label} {}: symbolic links and junctions are not permitted",
                probe.display()
            );
            Ok(Some(meta))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("inspecting {label} {}", probe.display())),
    }
}

#[cfg(all(not(windows), test))]
fn check_dest_and_ancestors_not_symlink(dest_dir: &Path) -> anyhow::Result<()> {
    let cleaned = strip_trailing_seps(dest_dir);
    if has_windows_drive_prefix(&cleaned.to_string_lossy()) {
        return Ok(());
    }
    let abs = std::path::absolute(&cleaned).unwrap_or(cleaned);
    let mut cur = PathBuf::new();
    for comp in abs.components() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        if let Some(meta) = check_not_symlink(&cur, "destination")? {
            ensure!(
                meta.is_dir(),
                "export destination {} (or ancestor {}) exists and is not a directory",
                dest_dir.display(),
                cur.display()
            );
        }
    }
    Ok(())
}

#[cfg(any(windows, test))]
const DEFAULT_WINDOWS_SYSTEM32_DIR: &str = r"C:\Windows\System32";
// Win32 `MAX_PATH` UTF-16 code units (including NUL); `pnputil.exe` and `SetVolumeMountPointW`
// require standard DOS paths without `\\?\` below this bound.
#[cfg(any(windows, test))]
const WIN32_MAX_PATH: usize = 260;
#[cfg(windows)]
const MAX_DRIVER_COPY_DEPTH: usize = 16;
#[cfg(windows)]
const MAX_DRIVER_COPY_FILES: usize = 65_536;
#[cfg(windows)]
const MAX_SWEEP_ENTRIES: usize = 256;
#[cfg(windows)]
const PNPUTIL_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

#[cfg(any(windows, test))]
fn portable_parent(path: &Path) -> Option<PathBuf> {
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        return Some(p.to_path_buf());
    }
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if let Some(idx) = trimmed.rfind(['/', '\\']) {
        let parent = &trimmed[..idx];
        return if parent.is_empty() { None } else { Some(PathBuf::from(parent)) };
    }
    if !trimmed.is_empty() && path.file_name().is_some() && (cfg!(windows) || !has_windows_drive_prefix(&raw)) {
        return Some(PathBuf::from("."));
    }
    None
}

#[cfg(any(windows, test))]
fn forbidden_export_dirs(cfg: &SvcConfig, config_path: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut dirs = Vec::new();
    if let Some(p) = portable_parent(config_path) {
        dirs.push(("config directory", p));
    }
    if let Some(p) = portable_parent(&cfg.key_file) {
        dirs.push(("key directory", p));
    }
    if !cfg.state_dir.as_os_str().is_empty() {
        dirs.push(("state directory", cfg.state_dir.clone()));
    }
    #[cfg(windows)]
    {
        dirs.push(("Strata ProgramData directory", crate::config::default_data_dir()));
        if let Some(pd) = std::env::var_os("ProgramData").filter(|s| !s.is_empty()) {
            dirs.push(("Strata ProgramData directory", PathBuf::from(pd).join("Strata")));
        }
    }
    dirs.push(("default Strata ProgramData directory", PathBuf::from(crate::config::DEFAULT_DATA_DIR)));
    #[cfg(windows)]
    {
        let win_dir = strata_disk::win::raw_io::system_windows_directory().ok().or_else(|| {
            std::env::var_os("SystemRoot").filter(|s| !s.is_empty()).map(|v| v.to_string_lossy().into_owned())
        });
        if let Some(win_dir) = win_dir {
            dirs.push(("Windows System32 directory", PathBuf::from(win_dir).join("System32")));
        }
    }
    dirs.push(("default Windows System32 directory", PathBuf::from(DEFAULT_WINDOWS_SYSTEM32_DIR)));
    dirs
}

#[cfg(any(windows, test))]
fn check_not_forbidden_export_dest(
    candidate: &Path,
    cfg: &SvcConfig,
    config_path: &Path,
    restore_exe_src: &Path,
) -> anyhow::Result<()> {
    for (label, forbidden) in forbidden_export_dirs(cfg, config_path) {
        ensure!(
            !path_is_same_or_under(candidate, &forbidden),
            "refusing to export recovery bundle into {label} ({}); choose an external drive or separate directory",
            forbidden.display()
        );
    }
    if let Some(restore_src_dir) = portable_parent(restore_exe_src) {
        ensure!(
            !path_is_same_or_under(candidate, &restore_src_dir),
            "refusing to export recovery bundle into {} (contains source {RESTORE_EXE_NAME}); choose an external drive or separate directory",
            restore_src_dir.display()
        );
    }
    Ok(())
}

#[cfg(any(windows, test))]
pub(crate) fn format_verified_dos_path(
    dos_raw: &str,
    label: &str,
    allow_drive_root: bool,
    reserve_trailing_sep: bool,
) -> anyhow::Result<PathBuf> {
    if dos_raw.get(..8).is_some_and(|s| s.eq_ignore_ascii_case(r"\\?\UNC\")) {
        bail!("refusing {label}: resolved path {dos_raw:?} is on a UNC network share");
    }
    let stripped = dos_raw.strip_prefix(r"\\?\").ok_or_else(|| {
        anyhow::anyhow!("refusing {label}: resolved path {dos_raw:?} has no local DOS drive-letter path")
    })?;
    let b = stripped.as_bytes();
    ensure!(
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\',
        "refusing {label}: resolved path {dos_raw:?} has no local DOS drive-letter path"
    );
    let rest = stripped[3..].trim_end_matches('\\');
    if rest.is_empty() && !allow_drive_root {
        bail!("refusing {label}: resolved path {dos_raw:?} is a bare drive root");
    }
    let normalized = if rest.is_empty() { &stripped[..3] } else { &stripped[..3 + rest.len()] };
    // Reserve 1 UTF-16 unit for NUL (2 when callers such as `SetVolumeMountPointW` append `\`).
    let extra = if reserve_trailing_sep && !normalized.ends_with('\\') { 2 } else { 1 };
    if normalized.encode_utf16().count() + extra <= WIN32_MAX_PATH {
        Ok(PathBuf::from(normalized))
    } else {
        Ok(PathBuf::from(format!(r"\\?\{normalized}")))
    }
}

#[cfg(windows)]
fn verified_dir_dos_path(dir: &crate::win::VerifiedDir, label: &str) -> anyhow::Result<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_NAME_NORMALIZED, VOLUME_NAME_DOS};
    let dos_raw = crate::win::final_path_by_handle(dir.handle(), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, label)?;
    format_verified_dos_path(&dos_raw, label, true, false)
}

#[cfg(windows)]
fn check_leaf_absent_or_regular_in_dir(dir: &crate::win::VerifiedDir, leaf: &str, label: &str) -> anyhow::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
    match crate::win::open_regular_file_in_dir(dir, leaf, FILE_READ_ATTRIBUTES, crate::win::FILE_SHARE_ALL, false, 0) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting {label} {leaf:?} in {}", dir.canonical_path().display())),
    }
}

#[cfg(windows)]
type DestPin = crate::win::VerifiedDir;
#[cfg(all(not(windows), test))]
type DestPin = ();

#[cfg(any(windows, test))]
fn write_recovery_files_into(
    dest_clean: &Path,
    dest_pin: &DestPin,
    restore_exe_src: &Path,
    recovery_bytes: &[u8],
) -> anyhow::Result<RecoveryExportResult> {
    let restore_dst = dest_clean.join(RESTORE_EXE_NAME);
    let recovery_dst = dest_clean.join(RECOVERY_JSON_NAME);

    #[cfg(windows)]
    {
        check_leaf_absent_or_regular_in_dir(dest_pin, RESTORE_EXE_NAME, "target binary")?;
        check_leaf_absent_or_regular_in_dir(dest_pin, RECOVERY_JSON_NAME, "recovery.json")?;
        let mut src_file = fs::File::open(restore_exe_src)
            .with_context(|| format!("opening {RESTORE_EXE_NAME} at {}", restore_exe_src.display()))?;
        crate::win::atomic_copy_file_in_dir(dest_pin, RESTORE_EXE_NAME, &mut src_file)
            .with_context(|| format!("copying {} -> {}", restore_exe_src.display(), restore_dst.display()))?;
        crate::win::atomic_write_file_in_dir(dest_pin, RECOVERY_JSON_NAME, recovery_bytes)
            .with_context(|| format!("writing {}", recovery_dst.display()))?;
    }
    #[cfg(not(windows))]
    {
        let () = *dest_pin;
        if let Some(meta) = check_not_symlink(&restore_dst, "target binary")? {
            ensure!(meta.is_file(), "target path {} exists and is not a regular file", restore_dst.display());
        }
        if let Some(meta) = check_not_symlink(&recovery_dst, "recovery.json")? {
            ensure!(meta.is_file(), "target path {} exists and is not a regular file", recovery_dst.display());
        }
        strata_proto::fs::atomic_write_file(&restore_dst, &fs::read(restore_exe_src)?, 0o755)
            .with_context(|| format!("copying {} -> {}", restore_exe_src.display(), restore_dst.display()))?;
        strata_proto::fs::atomic_write_file(&recovery_dst, recovery_bytes, 0o644)
            .with_context(|| format!("writing {}", recovery_dst.display()))?;
    }

    Ok(RecoveryExportResult {
        dest_dir: dest_clean.to_path_buf(),
        restore_exe: restore_dst,
        recovery_json: recovery_dst,
        drivers_dir: None,
        drivers_note: None,
    })
}

#[cfg(any(windows, test))]
fn export_recovery_files_pinned(
    cfg: &SvcConfig,
    config_path: &Path,
    restore_exe_src: &Path,
    dest_dir: &Path,
) -> anyhow::Result<(RecoveryExportResult, DestPin)> {
    let raw_dest = dest_dir.as_os_str().as_encoded_bytes();
    ensure!(
        !raw_dest.is_empty() && !raw_dest.contains(&0),
        "export destination path must be non-empty and contain no NUL"
    );
    ensure!(
        !is_unc_or_device_path(dest_dir),
        "refusing recovery export destination {}: UNC, device (\\\\.\\), and verbatim (\\\\?\\) paths are not permitted",
        dest_dir.display()
    );

    cfg.validate()?;
    let bundle_cfg = RecoveryConfig {
        server: cfg.server.clone(),
        server_pubkey: cfg.server_pubkey.clone(),
        client: cfg.name.clone(),
    };
    let recovery_bytes = bundle_cfg.to_json_pretty()?;

    #[cfg(windows)]
    let pre_dest = std::path::absolute(dest_dir)
        .with_context(|| format!("resolving export destination {}", dest_dir.display()))?;
    #[cfg(not(windows))]
    let pre_dest = {
        check_dest_and_ancestors_not_symlink(dest_dir)?;
        dest_dir.to_path_buf()
    };
    check_not_forbidden_export_dest(&pre_dest, cfg, config_path, restore_exe_src)?;

    let src_meta = fs::metadata(restore_exe_src)
        .with_context(|| format!("locating {RESTORE_EXE_NAME} at {}", restore_exe_src.display()))?;
    ensure!(src_meta.is_file(), "expected {RESTORE_EXE_NAME} at {} to be a regular file", restore_exe_src.display());

    #[cfg(windows)]
    let (dest_clean, dest_pin) = {
        // Pin `dest_dir` via handle-relative `NtCreateFile` without `FILE_SHARE_DELETE` (refusing
        // untrusted ancestor reparse points and any leaf reparse point) across all file staging.
        let dest_pin = crate::win::open_verified_dir(&pre_dest, true, false)
            .with_context(|| format!("verifying/creating export directory {}", pre_dest.display()))?;
        let dest_clean = verified_dir_dos_path(&dest_pin, "export destination")?;
        // Re-check forbidden targets against the handle-resolved canonical DOS path so an
        // admin-owned junction pointing into a protected directory is rejected.
        check_not_forbidden_export_dest(&dest_clean, cfg, config_path, restore_exe_src)?;
        (dest_clean, dest_pin)
    };
    #[cfg(not(windows))]
    let (dest_clean, dest_pin) = {
        let dest_clean = strip_trailing_seps(dest_dir);
        fs::create_dir_all(&dest_clean)
            .with_context(|| format!("creating export directory {}", dest_clean.display()))?;
        (dest_clean, ())
    };

    let res = write_recovery_files_into(&dest_clean, &dest_pin, restore_exe_src, &recovery_bytes)?;
    Ok((res, dest_pin))
}

#[cfg(test)]
fn export_recovery_files(
    cfg: &SvcConfig,
    config_path: &Path,
    restore_exe_src: &Path,
    dest_dir: &Path,
) -> anyhow::Result<RecoveryExportResult> {
    let (res, _dest_pin) = export_recovery_files_pinned(cfg, config_path, restore_exe_src, dest_dir)?;
    Ok(res)
}

pub fn resolve_sibling_restore_exe() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("locating current executable")?;
    let dir = exe.parent().context("current executable has no parent directory")?;
    let candidate = dir.join(RESTORE_EXE_NAME);
    ensure!(
        candidate.is_file(),
        "sibling {RESTORE_EXE_NAME} not found next to {} (expected {})",
        exe.display(),
        candidate.display()
    );
    Ok(candidate)
}

fn valid_temp_tail(tail: &str) -> bool {
    !tail.is_empty() && !tail.bytes().any(|b| matches!(b, b'\\' | b'/' | b':' | 0))
}

pub fn parse_export_staging_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("export-")?;
    let (pid_str, tail) = rest.split_once('-')?;
    if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) || !valid_temp_tail(tail) {
        return None;
    }
    let pid: u32 = pid_str.parse().ok()?;
    (pid != 0).then_some(pid)
}

pub fn format_browse_auto_vhdx_name(keep: bool, pid: u32, source: &str, rand_hex: &str) -> String {
    let kind = if keep { "keep" } else { "tmp" };
    format!("strata-browse-{kind}-{pid}-{source}-{rand_hex}.vhdx")
}

pub fn parse_browse_tmp_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("strata-browse-tmp-")?;
    let body = rest.strip_suffix(".vhdx")?;
    let (pid_str, tail) = body.split_once('-')?;
    if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) || !valid_temp_tail(tail) {
        return None;
    }
    let pid: u32 = pid_str.parse().ok()?;
    (pid != 0).then_some(pid)
}

#[cfg(windows)]
fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Acquire))
}

#[cfg(windows)]
fn is_process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    if pid == 0 || pid == std::process::id() {
        return true;
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` and `bInheritHandle = 0`
    // has no memory-safety preconditions and returns null or an owned process handle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    // `OpenProcess` returns `ERROR_INVALID_PARAMETER` when no process with `pid` exists;
    // `ERROR_ACCESS_DENIED` (and any other error) fails conservatively as alive.
    // SAFETY: `OpenProcess` returns null on failure or a newly owned kernel process handle.
    let Some(proc_h) = (unsafe { crate::win::OwnedHandle::from_raw(raw) }) else {
        return crate::win::last_win32_error() != ERROR_INVALID_PARAMETER;
    };
    let mut exit_code = 0u32;
    // SAFETY: `proc_h` is open with `PROCESS_QUERY_LIMITED_INFORMATION` and `exit_code` is writable.
    if unsafe { GetExitCodeProcess(proc_h.as_raw(), &mut exit_code) } == 0 {
        return true;
    }
    exit_code == STILL_ACTIVE as u32
}

// Byte offsets matching `windows_sys::Win32::Storage::FileSystem::FILE_FULL_DIR_INFO`, verified
// against `offset_of!` at compile time on Windows targets.
#[cfg(any(windows, test))]
const FULL_DIR_NEXT_OFF: usize = 0;
#[cfg(any(windows, test))]
const FULL_DIR_ATTRS_OFF: usize = 56;
#[cfg(any(windows, test))]
const FULL_DIR_NAME_LEN_OFF: usize = 60;
#[cfg(any(windows, test))]
const FULL_DIR_NAME_OFF: usize = 68;

#[cfg(any(windows, test))]
fn parse_full_dir_info_batch<E>(
    bytes: &[u8],
    f: &mut impl FnMut(&str, u32) -> Result<std::ops::ControlFlow<()>, E>,
    map_malformed: impl FnOnce() -> E,
) -> Result<std::ops::ControlFlow<()>, E> {
    use std::ops::ControlFlow;

    if bytes.len() < FULL_DIR_NAME_OFF {
        return Err(map_malformed());
    }
    let mut offset = 0usize;
    let mut units = Vec::new();
    loop {
        let Some(name_start) = offset.checked_add(FULL_DIR_NAME_OFF).filter(|&s| s <= bytes.len()) else {
            return Err(map_malformed());
        };
        let next_off =
            u32::from_le_bytes(bytes[offset + FULL_DIR_NEXT_OFF..offset + FULL_DIR_NEXT_OFF + 4].try_into().unwrap())
                as usize;
        let attrs =
            u32::from_le_bytes(bytes[offset + FULL_DIR_ATTRS_OFF..offset + FULL_DIR_ATTRS_OFF + 4].try_into().unwrap());
        let name_len = u32::from_le_bytes(
            bytes[offset + FULL_DIR_NAME_LEN_OFF..offset + FULL_DIR_NAME_LEN_OFF + 4].try_into().unwrap(),
        ) as usize;

        if name_len == 0 || !name_len.is_multiple_of(2) {
            return Err(map_malformed());
        }
        let Some(name_end) = name_start.checked_add(name_len).filter(|&end| end <= bytes.len()) else {
            return Err(map_malformed());
        };

        let (pairs, rem) = bytes[name_start..name_end].as_chunks::<2>();
        debug_assert!(rem.is_empty());
        units.clear();
        units.extend(pairs.iter().map(|&p| u16::from_le_bytes(p)));
        let name = String::from_utf16_lossy(&units);
        if name != "." && name != ".." && matches!(f(&name, attrs)?, ControlFlow::Break(())) {
            return Ok(ControlFlow::Break(()));
        }

        if next_off == 0 {
            return Ok(ControlFlow::Continue(()));
        }
        let Some(next) = offset
            .checked_add(next_off)
            .filter(|&n| n >= name_end && n.checked_add(FULL_DIR_NAME_OFF).is_some_and(|e| e <= bytes.len()))
        else {
            return Err(map_malformed());
        };
        offset = next;
    }
}

/// Enumerates entries directly on `dir.handle()` via `GetFileInformationByHandleEx`
/// (`FileFullDirectoryRestartInfo` / `FileFullDirectoryInfo`) without a second path-based open,
/// avoiding `ERROR_SHARING_VIOLATION` when `dir` holds `DELETE` access without `FILE_SHARE_DELETE`.
#[cfg(windows)]
pub(crate) fn for_each_dir_entry_on_handle<E>(
    dir: &crate::win::VerifiedDir,
    mut map_win32_err: impl FnMut(u32) -> E,
    mut f: impl FnMut(&str, u32) -> Result<std::ops::ControlFlow<()>, E>,
) -> Result<(), E> {
    use std::mem::{align_of, offset_of, size_of};
    use std::ops::ControlFlow;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_INVALID_DATA, ERROR_NO_MORE_FILES};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FULL_DIR_INFO, FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandleEx,
    };

    const _: () = {
        assert!(align_of::<FILE_FULL_DIR_INFO>() <= align_of::<u64>());
        assert!(offset_of!(FILE_FULL_DIR_INFO, NextEntryOffset) == FULL_DIR_NEXT_OFF);
        assert!(offset_of!(FILE_FULL_DIR_INFO, FileAttributes) == FULL_DIR_ATTRS_OFF);
        assert!(offset_of!(FILE_FULL_DIR_INFO, FileNameLength) == FULL_DIR_NAME_LEN_OFF);
        assert!(offset_of!(FILE_FULL_DIR_INFO, FileName) == FULL_DIR_NAME_OFF);
        assert!(FULL_DIR_NAME_OFF.is_multiple_of(align_of::<u16>()));
    };

    // 16 KiB 8-byte-aligned batch buffer holds dozens of max-length (255-UTF-16) `FILE_FULL_DIR_INFO` entries.
    const DIR_ENUM_BUF_BYTES: usize = 16 * 1024;
    let mut buf = vec![0u64; DIR_ENUM_BUF_BYTES / size_of::<u64>()];
    let buf_bytes = buf.len() * size_of::<u64>();
    let mut first = true;

    loop {
        buf.fill(0);
        let info_class = if first { FileFullDirectoryRestartInfo } else { FileFullDirectoryInfo };
        first = false;
        // SAFETY: `dir.handle()` is a valid open directory handle granted `FILE_LIST_DIRECTORY`;
        // `buf` is 8-byte aligned (`>= align_of::<FILE_FULL_DIR_INFO>()`) and writable for `buf_bytes`.
        let ok = unsafe {
            GetFileInformationByHandleEx(dir.handle().as_raw(), info_class, buf.as_mut_ptr().cast(), buf_bytes as u32)
        };
        if ok == 0 {
            let err = crate::win::last_win32_error();
            if err == ERROR_NO_MORE_FILES || err == ERROR_FILE_NOT_FOUND {
                return Ok(());
            }
            return Err(map_win32_err(err));
        }
        // SAFETY: `buf` is a live, initialized `Vec<u64>` spanning `buf_bytes` contiguous bytes.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf_bytes) };
        if matches!(
            parse_full_dir_info_batch(bytes, &mut f, || map_win32_err(ERROR_INVALID_DATA))?,
            ControlFlow::Break(())
        ) {
            return Ok(());
        }
    }
}

#[cfg(windows)]
fn delete_dir_contents_handle_relative(
    dir: &crate::win::VerifiedDir,
    depth: usize,
    remaining_items: &mut usize,
    cancel: Option<&AtomicBool>,
) {
    use std::ops::ControlFlow;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_WRITE_ATTRIBUTES,
    };

    if depth > MAX_DRIVER_COPY_DEPTH + 1 || *remaining_items == 0 || is_cancelled(cancel) {
        return;
    }

    if let Err(err) = for_each_dir_entry_on_handle(
        dir,
        |e| e,
        |name, attrs| {
            if *remaining_items == 0 || is_cancelled(cancel) {
                return Ok(ControlFlow::Break(()));
            }
            *remaining_items -= 1;
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                log::warn!(
                    "skipping unexpected reparse point {name:?} in staging directory {}",
                    dir.canonical_path().display()
                );
            } else if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                if let Ok(sub) = crate::win::open_child_dir_pinned_in_dir_with_access(
                    dir,
                    name,
                    false,
                    DELETE | FILE_WRITE_ATTRIBUTES,
                ) {
                    delete_dir_contents_handle_relative(&sub, depth + 1, remaining_items, cancel);
                    let _ = crate::win::clear_readonly_on_handle(sub.handle(), attrs);
                    let _ = crate::win::mark_handle_for_deletion(sub.handle());
                }
            } else if let Ok(file_h) = crate::win::open_regular_file_in_dir(
                dir,
                name,
                DELETE | FILE_WRITE_ATTRIBUTES,
                crate::win::FILE_SHARE_ALL,
                false,
                0,
            ) {
                // DriverStore copies can retain `FILE_ATTRIBUTE_READONLY`, which blocks deletion.
                let _ = crate::win::clear_readonly_on_handle(&file_h, attrs);
                let _ = crate::win::mark_handle_for_deletion(&file_h);
            }
            Ok(ControlFlow::Continue(()))
        },
    ) {
        log::debug!(
            "enumerating {} for handle-relative cleanup failed: {}",
            dir.canonical_path().display(),
            crate::win::win32_io_error(err)
        );
    }
}

#[cfg(windows)]
fn sweep_stale_export_tmp_in_dir(root_dir: &crate::win::VerifiedDir, export_root: &Path, cancel: Option<&AtomicBool>) {
    use std::ops::ControlFlow;
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_WRITE_ATTRIBUTES,
    };

    let mut inspected = 0usize;
    let mut remaining_items = MAX_DRIVER_COPY_FILES;
    let mut removed = 0usize;
    if let Err(err) = for_each_dir_entry_on_handle(
        root_dir,
        |e| e,
        |name, attrs| {
            if is_cancelled(cancel) || inspected >= MAX_SWEEP_ENTRIES || remaining_items == 0 {
                return Ok(ControlFlow::Break(()));
            }
            inspected += 1;
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
                && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && let Some(pid) = parse_export_staging_pid(name)
                && !is_process_alive(pid)
            {
                // Requesting `DELETE` fails with `ERROR_SHARING_VIOLATION` whenever a live
                // `StagingDirGuard` holds its non-`FILE_SHARE_DELETE` `VerifiedDir` pin.
                match crate::win::open_child_dir_pinned_in_dir_with_access(
                    root_dir,
                    name,
                    false,
                    DELETE | FILE_WRITE_ATTRIBUTES,
                ) {
                    Ok(stage_dir) => {
                        if crate::win::verify_handle_admin_owner(
                            stage_dir.handle(),
                            false,
                            &format!("stale export staging dir {name}"),
                        )
                        .is_ok()
                        {
                            delete_dir_contents_handle_relative(&stage_dir, 0, &mut remaining_items, cancel);
                            let _ = crate::win::clear_readonly_on_handle(stage_dir.handle(), attrs);
                            if crate::win::mark_handle_for_deletion(stage_dir.handle()).is_ok() {
                                removed += 1;
                            }
                        }
                    }
                    Err(e)
                        if e.kind() == ErrorKind::NotFound
                            || e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => {}
                    Err(e) => {
                        log::debug!("skipping stale export staging dir {name:?}: {e}");
                    }
                }
            }
            Ok(ControlFlow::Continue(()))
        },
    ) {
        log::debug!(
            "enumerating {} for stale export sweep failed: {}",
            export_root.display(),
            crate::win::win32_io_error(err)
        );
    }
    if removed > 0 {
        log::info!("swept {removed} stale driver staging dir(s) from {}", export_root.display());
    }
}

#[cfg(windows)]
pub fn sweep_stale_export_tmp(cancel: Option<&AtomicBool>) {
    if is_cancelled(cancel) {
        return;
    }
    let export_root = crate::config::default_data_dir().join("export-tmp");
    let root_dir = match crate::win::dpapi::open_protected_dir_optional(&export_root) {
        Ok(Some(d)) => d,
        Ok(None) => return,
        Err(e) => {
            log::warn!("skipping stale export-tmp sweep for {}: {e:#}", export_root.display());
            return;
        }
    };
    sweep_stale_export_tmp_in_dir(&root_dir, &export_root, cancel);
}

#[cfg(windows)]
pub fn sweep_stale_browse_tmp(cancel: Option<&AtomicBool>) {
    use std::ops::ControlFlow;
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT};

    if is_cancelled(cancel) {
        return;
    }
    let browse_root = crate::config::default_data_dir().join("browse-tmp");
    let browse_dir = match crate::win::dpapi::open_protected_dir_optional(&browse_root) {
        Ok(Some(d)) => d,
        Ok(None) => return,
        Err(e) => {
            log::warn!("skipping stale browse-tmp sweep for {}: {e:#}", browse_root.display());
            return;
        }
    };

    let mut inspected = 0usize;
    let mut removed = 0usize;
    if let Err(err) = for_each_dir_entry_on_handle(
        &browse_dir,
        |e| e,
        |name, attrs| {
            if is_cancelled(cancel) || inspected >= MAX_SWEEP_ENTRIES {
                return Ok(ControlFlow::Break(()));
            }
            inspected += 1;
            if (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0
                && let Some(pid) = parse_browse_tmp_pid(name)
                && !is_process_alive(pid)
            {
                // Active/attached VHDXs omit `FILE_SHARE_DELETE`, failing safely with `SharingViolation`.
                match crate::win::delete_regular_file_in_dir(&browse_dir, name) {
                    Ok(()) => removed += 1,
                    Err(e)
                        if e.kind() == ErrorKind::NotFound
                            || e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => {}
                    Err(e) => {
                        log::debug!("skipping stale temp VHDX {name:?}: {e}");
                    }
                }
            }
            Ok(ControlFlow::Continue(()))
        },
    ) {
        log::debug!(
            "enumerating {} for stale browse sweep failed: {}",
            browse_root.display(),
            crate::win::win32_io_error(err)
        );
    }
    if removed > 0 {
        log::info!("swept {removed} stale temporary VHDX file(s) from {}", browse_root.display());
    }
}

#[cfg(windows)]
pub fn sweep_stale_temp_artifacts(cancel: Option<&AtomicBool>) {
    sweep_stale_export_tmp(cancel);
    sweep_stale_browse_tmp(cancel);
}

#[cfg(windows)]
struct StagingDirGuard {
    path: PathBuf,
    root_pin: crate::win::VerifiedDir,
    name: String,
    pin: Option<crate::win::VerifiedDir>,
}

#[cfg(windows)]
impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_WRITE_ATTRIBUTES};

        if let Some(pin) = self.pin.take() {
            let mut budget = usize::MAX;
            delete_dir_contents_handle_relative(&pin, 0, &mut budget, None);
            // Release the non-`FILE_SHARE_DELETE` staging pin before reopening with `DELETE`
            // handle-relative under `self.root_pin`.
            drop(pin);
            if let Ok(del_dir) = crate::win::open_child_dir_pinned_in_dir_with_access(
                &self.root_pin,
                &self.name,
                false,
                DELETE | FILE_WRITE_ATTRIBUTES,
            ) {
                if let Ok(info) = crate::win::file::query_file_info(del_dir.handle()) {
                    let _ = crate::win::clear_readonly_on_handle(del_dir.handle(), info.file_attributes);
                }
                let _ = crate::win::mark_handle_for_deletion(del_dir.handle());
            }
        }
    }
}

#[cfg(windows)]
fn create_protected_staging_dir(cancel: Option<&AtomicBool>) -> anyhow::Result<StagingDirGuard> {
    use std::sync::atomic::AtomicU64;
    static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);

    ensure!(!is_cancelled(cancel), "recovery driver export cancelled");
    let staging_root = crate::config::default_data_dir().join("export-tmp");
    let root_pin = crate::win::dpapi::ensure_protected_dir_pinned(&staging_root)
        .with_context(|| format!("preparing protected driver staging root {}", staging_root.display()))?;
    sweep_stale_export_tmp_in_dir(&root_pin, &staging_root, cancel);
    ensure!(!is_cancelled(cancel), "recovery driver export cancelled");
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut rnd = [0u8; 4];
        let tag = if getrandom::fill(&mut rnd).is_ok() { u32::from_le_bytes(rnd) } else { 0 };
        let name = format!("export-{pid}-{seq}-{tag:08x}");
        match crate::win::open_child_dir_pinned_in_dir(&root_pin, &name, false) {
            Ok(_) => continue,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("checking driver staging directory {}", staging_root.join(&name).display())
                });
            }
        }
        let stage_pin = crate::win::open_child_dir_pinned_in_dir(&root_pin, &name, true)
            .with_context(|| format!("creating driver staging directory {}", staging_root.join(&name).display()))?;
        let stage_dos = verified_dir_dos_path(&stage_pin, "drivers staging directory")?;
        return Ok(StagingDirGuard { path: stage_dos, root_pin, name, pin: Some(stage_pin) });
    }
    bail!("exhausted retries creating unique driver staging directory under {}", staging_root.display());
}

#[cfg(windows)]
fn assign_kill_on_close_job(child: &std::process::Child) -> Option<crate::win::OwnedHandle> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    };

    // SAFETY: Anonymous Job Object with default security attributes.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    // SAFETY: `CreateJobObjectW` returns null on failure or a newly owned job handle.
    let job = unsafe { crate::win::OwnedHandle::from_raw(raw) }?;

    let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `job` is a valid job handle and `ext` matches `JobObjectExtendedLimitInformation`.
    if unsafe {
        SetInformationJobObject(
            job.as_raw(),
            JobObjectExtendedLimitInformation,
            (&raw const ext).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        log::debug!("SetInformationJobObject(pnputil) failed: {}", crate::win::last_os_error());
        return None;
    }

    // SAFETY: `job` is valid and `child.as_raw_handle()` is a live process handle owned by `child`.
    if unsafe { AssignProcessToJobObject(job.as_raw(), child.as_raw_handle() as HANDLE) } == 0 {
        // Tolerate `ERROR_ACCESS_DENIED` (restricted nested jobs) or fast child exit; `ChildReapGuard` still kills/waits.
        log::debug!("AssignProcessToJobObject(pnputil) failed: {}", crate::win::last_os_error());
        return None;
    }
    Some(job)
}

#[cfg(windows)]
struct ChildReapGuard {
    child: Option<std::process::Child>,
    job: Option<crate::win::OwnedHandle>,
}

#[cfg(windows)]
impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        // Close the `KILL_ON_JOB_CLOSE` job before reaping `child` so `pnputil.exe` and any
        // descendants terminate together, releasing staging handles before `StagingDirGuard` runs.
        drop(self.job.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(windows)]
fn spawn_bounded_pipe_drain<R: std::io::Read + Send + 'static>(
    pipe: Option<R>,
) -> Option<std::thread::JoinHandle<Vec<u8>>> {
    let mut pipe = pipe?;
    Some(std::thread::spawn(move || {
        const MAX_CAPTURE: usize = 8192;
        let mut captured = Vec::new();
        let mut scratch = [0u8; 4096];
        while let Ok(n) = pipe.read(&mut scratch) {
            if n == 0 {
                break;
            }
            let rem = MAX_CAPTURE.saturating_sub(captured.len());
            if rem > 0 {
                captured.extend_from_slice(&scratch[..n.min(rem)]);
            }
        }
        captured
    }))
}

#[cfg(windows)]
fn copy_dir_tree_handle_relative(
    src_dir: &crate::win::VerifiedDir,
    dst_dir: &crate::win::VerifiedDir,
    depth: usize,
    copied_files: &mut usize,
    cancel: Option<&AtomicBool>,
) -> anyhow::Result<()> {
    use std::ops::ControlFlow;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_GENERIC_READ,
    };

    ensure!(!is_cancelled(cancel), "recovery driver export cancelled");
    ensure!(
        depth <= MAX_DRIVER_COPY_DEPTH,
        "driver export exceeded maximum directory nesting depth ({MAX_DRIVER_COPY_DEPTH})"
    );

    let src_display = src_dir.canonical_path().display();
    for_each_dir_entry_on_handle(
        src_dir,
        |err| {
            anyhow::Error::new(crate::win::win32_io_error(err))
                .context(format!("enumerating staged drivers in {src_display}"))
        },
        |name, attrs| {
            ensure!(!is_cancelled(cancel), "recovery driver export cancelled");
            ensure!(
                (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                "refusing reparse point {name:?} in driver staging directory {src_display}"
            );
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                let next_src = crate::win::open_child_dir_pinned_in_dir(src_dir, name, false)
                    .with_context(|| format!("opening staged driver subdirectory {name:?}"))?;
                let next_dst = crate::win::open_child_dir_pinned_in_dir(dst_dir, name, true)
                    .with_context(|| format!("opening/creating driver export subdirectory {name:?}"))?;
                copy_dir_tree_handle_relative(&next_src, &next_dst, depth + 1, copied_files, cancel)?;
            } else {
                *copied_files += 1;
                ensure!(
                    *copied_files <= MAX_DRIVER_COPY_FILES,
                    "driver export exceeded maximum file count ({MAX_DRIVER_COPY_FILES})"
                );
                let src_handle = crate::win::open_regular_file_in_dir(
                    src_dir,
                    name,
                    FILE_GENERIC_READ,
                    crate::win::FILE_SHARE_ALL,
                    false,
                    crate::win::FILE_SEQUENTIAL_ONLY,
                )
                .with_context(|| format!("opening staged driver file {name:?}"))?;
                let mut src_file = fs::File::from(src_handle);
                check_leaf_absent_or_regular_in_dir(dst_dir, name, "driver file")?;
                crate::win::atomic_copy_file_in_dir(dst_dir, name, &mut src_file)
                    .with_context(|| format!("copying driver file {name:?}"))?;
            }
            Ok(ControlFlow::Continue(()))
        },
    )
}

#[cfg(windows)]
fn export_windows_drivers_into(
    dest_pin: &crate::win::VerifiedDir,
    dest_display: &Path,
    cancel: Option<&AtomicBool>,
) -> anyhow::Result<(PathBuf, Option<String>)> {
    use std::process::{Command, Stdio};
    use std::time::Instant;
    use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;

    ensure!(!is_cancelled(cancel), "recovery driver export cancelled");
    let drivers_pin =
        crate::win::open_child_dir_pinned_in_dir(dest_pin, RECOVERY_DRIVERS_DIR, true).with_context(|| {
            format!("verifying/creating drivers export directory {}", dest_display.join(RECOVERY_DRIVERS_DIR).display())
        })?;
    let verified_drivers_dos = verified_dir_dos_path(&drivers_pin, "drivers export directory")?;

    // Stage elevated `pnputil.exe /export-driver *` strictly inside an admin-only directory
    // protected with `PROTECTED_DIR_SDDL`, then copy into `drivers_pin` purely handle-relative so
    // pre-planted child junctions under `<dest>\drivers` are rejected and never followed.
    let staging = create_protected_staging_dir(cancel)?;
    let pnputil = strata_disk::win::raw_io::system32_exe("pnputil.exe");
    let mut child = Command::new(&pnputil)
        .arg("/export-driver")
        .arg("*")
        .arg(&staging.path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", pnputil.display()))?;
    // Drain stdout/stderr concurrently so `pnputil.exe` never deadlocks on a full pipe buffer
    // while we poll `try_wait()`, and declare `child_guard` after `staging` so `pnputil.exe` is
    // killed and reaped before `StagingDirGuard::drop` removes the staging tree.
    let stdout_drain = spawn_bounded_pipe_drain(child.stdout.take());
    let stderr_drain = spawn_bounded_pipe_drain(child.stderr.take());
    let job = assign_kill_on_close_job(&child);
    let mut child_guard = ChildReapGuard { child: Some(child), job };
    let deadline = Instant::now() + PNPUTIL_TIMEOUT;

    let status = loop {
        if is_cancelled(cancel) {
            drop(child_guard);
            bail!("recovery driver export cancelled");
        }
        match child_guard
            .child
            .as_mut()
            .expect("pnputil child active")
            .try_wait()
            .with_context(|| format!("waiting for {}", pnputil.display()))?
        {
            Some(st) => {
                child_guard.child = None;
                break st;
            }
            None => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    drop(child_guard);
                    bail!("{} /export-driver * timed out after {}s", pnputil.display(), PNPUTIL_TIMEOUT.as_secs());
                }
                std::thread::sleep(PNPUTIL_POLL_INTERVAL.min(rem));
            }
        }
    };
    // Close the job handle before joining pipe drains so no stray descendant keeps pipes open.
    drop(child_guard);
    ensure!(!is_cancelled(cancel), "recovery driver export cancelled");

    let code = status.code();
    // `pnputil /export-driver *` returns `ERROR_NO_MORE_ITEMS` (259) when no third-party OEM
    // driver packages are installed in the Windows Driver Store (common on clean Hyper-V VMs).
    if code == Some(ERROR_NO_MORE_ITEMS as i32) {
        return Ok((verified_drivers_dos, Some("no third-party OEM drivers present in Driver Store".to_string())));
    }
    if !status.success() {
        let stdout_bytes = stdout_drain.and_then(|h| h.join().ok()).unwrap_or_default();
        let stderr_bytes = stderr_drain.and_then(|h| h.join().ok()).unwrap_or_default();
        let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        bail!(
            "{} /export-driver * {} failed with {} (stdout: {stdout:?}, stderr: {stderr:?})",
            pnputil.display(),
            staging.path.display(),
            status
        );
    }

    let mut copied_files = 0usize;
    copy_dir_tree_handle_relative(
        staging.pin.as_ref().expect("staging directory pinned"),
        &drivers_pin,
        0,
        &mut copied_files,
        cancel,
    )?;
    drop(drivers_pin);
    drop(staging);
    Ok((verified_drivers_dos, None))
}

#[cfg(windows)]
pub fn export_recovery_bundle(
    config_path: &Path,
    dest_dir: &Path,
    include_drivers: bool,
    cancel: Option<&AtomicBool>,
) -> anyhow::Result<RecoveryExportResult> {
    ensure!(!is_cancelled(cancel), "recovery export cancelled");
    let cfg = SvcConfig::load_protected(config_path)?;
    let restore_src = resolve_sibling_restore_exe()?;
    let (mut res, dest_pin) = export_recovery_files_pinned(&cfg, config_path, &restore_src, dest_dir)?;
    if include_drivers {
        let (drivers_dir, note) = export_windows_drivers_into(&dest_pin, &res.dest_dir, cancel)?;
        res.drivers_dir = Some(drivers_dir);
        res.drivers_note = note;
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::crypto::Ed25519Seed;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!("strata-recovery-{tag}-{}", hex::encode(rnd)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_svc_config(base: &Path) -> (SvcConfig, PathBuf) {
        let cfg_dir = base.join("cfg");
        let key_dir = base.join("keys");
        let state_dir = base.join("state");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&key_dir).unwrap();
        let spk = Ed25519Seed::generate().public_key().encode();
        let cfg = SvcConfig {
            server: "backup.lan:7420".into(),
            server_pubkey: spk,
            name: "win11-workstation".into(),
            key_file: key_dir.join("client.key.dpapi"),
            state_dir,
            compression: strata_proto::session::Compression::Fast,
            sources: Default::default(),
        };
        (cfg, cfg_dir.join("config.json"))
    }

    #[test]
    fn recovery_json_schema_has_no_secrets_and_matches_restore_contract() {
        let base = temp_dir("schema");
        let (cfg, cfg_path) = sample_svc_config(&base);
        fs::write(&cfg.key_file, b"SUPER-SECRET-DO-NOT-EXPORT").unwrap();

        let fake_restore = base.join("bin").join(RESTORE_EXE_NAME);
        fs::create_dir_all(fake_restore.parent().unwrap()).unwrap();
        fs::write(&fake_restore, b"MZ-fake-restore-binary").unwrap();

        let dest = base.join("cfg_export");
        let res = export_recovery_files(&cfg, &cfg_path, &fake_restore, &dest).unwrap();

        assert_eq!(fs::read(&res.restore_exe).unwrap(), b"MZ-fake-restore-binary");
        let raw_json = fs::read_to_string(&res.recovery_json).unwrap();
        assert!(!raw_json.contains("SUPER-SECRET"));
        assert!(!raw_json.contains("keyFile"));
        assert!(!raw_json.contains("client.key.dpapi"));

        let val: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        let obj = val.as_object().unwrap();
        assert_eq!(obj.len(), 3);
        assert_eq!(obj["server"], "backup.lan:7420");
        assert_eq!(obj["serverPubkey"], cfg.server_pubkey);
        assert_eq!(obj["client"], "win11-workstation");

        let parsed = RecoveryConfig::from_json_bytes(raw_json.as_bytes()).unwrap();
        assert_eq!(parsed.client, cfg.name);

        assert!(!dest.join("client.key.dpapi").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recovery_export_refuses_protected_directories_and_non_directory_targets() {
        let base = temp_dir("refusal");
        let (cfg, cfg_path) = sample_svc_config(&base);
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_restore = bin_dir.join(RESTORE_EXE_NAME);
        fs::write(&fake_restore, b"MZ-original").unwrap();

        let cfg_dir = cfg_path.parent().unwrap();
        let key_dir = cfg.key_file.parent().unwrap();

        for bad in [
            cfg_dir.to_path_buf(),
            cfg_dir.join("recovery"),
            cfg_dir.join("sub").join("..").join("nested"),
            key_dir.to_path_buf(),
            key_dir.join("out"),
            cfg.state_dir.clone(),
            cfg.state_dir.join("bundle"),
            bin_dir.clone(),
            bin_dir.join("sub"),
            PathBuf::from(r"C:\ProgramData\Strata"),
            PathBuf::from(r"c:\programdata\strata\recovery"),
            PathBuf::from("C:/ProgramData/Strata/sub"),
            PathBuf::from(r"C:\ProgramData\Strata."),
            PathBuf::from(r"C:\ProgramData\Strata \nested"),
            PathBuf::from(r"C:\Windows\System32"),
            PathBuf::from(r"c:\windows\system32\drivers"),
            PathBuf::from(r"\??\C:\Recovery"),
            PathBuf::from(r"\\server\share\recovery"),
            PathBuf::from(r"\\.\C:\Recovery"),
            PathBuf::from(r"\\?\C:\Recovery"),
            PathBuf::from("//server/share/recovery"),
        ] {
            assert!(
                export_recovery_files(&cfg, &cfg_path, &fake_restore, &bad).is_err(),
                "expected refusal for {}",
                bad.display()
            );
        }
        // Refusing self-target must leave source binary intact.
        assert_eq!(fs::read(&fake_restore).unwrap(), b"MZ-original");

        let file_target = base.join("not-a-dir");
        fs::write(&file_target, b"occupied").unwrap();
        assert!(export_recovery_files(&cfg, &cfg_path, &fake_restore, &file_target).is_err());

        #[cfg(unix)]
        {
            let benign_target = base.join("benign");
            fs::create_dir_all(&benign_target).unwrap();
            let link_to_benign = base.join("link-to-benign");
            std::os::unix::fs::symlink(&benign_target, &link_to_benign).unwrap();
            let link_with_slash = PathBuf::from(format!("{}/", link_to_benign.display()));
            assert!(export_recovery_files(&cfg, &cfg_path, &fake_restore, &link_with_slash).is_err());
            assert!(export_recovery_files(&cfg, &cfg_path, &fake_restore, &link_to_benign.join("nested")).is_err());

            let link_to_cfg = base.join("link-to-cfg");
            std::os::unix::fs::symlink(cfg_dir, &link_to_cfg).unwrap();
            assert!(export_recovery_files(&cfg, &cfg_path, &fake_restore, &link_to_cfg).is_err());
            assert!(export_recovery_files(&cfg, &cfg_path, &fake_restore, &link_to_cfg.join("nested")).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recovery_export_refuses_cwd_for_bare_relative_paths() {
        let base = temp_dir("bare-rel");
        let (cfg, cfg_path) = sample_svc_config(&base);
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_restore = bin_dir.join(RESTORE_EXE_NAME);
        fs::write(&fake_restore, b"MZ-original").unwrap();

        assert_eq!(portable_parent(Path::new("config.json")), Some(PathBuf::from(".")));
        #[cfg(not(windows))]
        assert_eq!(portable_parent(Path::new("C:config.json")), None);

        let cwd_sub = std::env::current_dir().unwrap().join("recovery-out");
        let targets = [PathBuf::from("."), PathBuf::from("recovery-out"), cwd_sub];

        for dest in &targets {
            let err = export_recovery_files(&cfg, Path::new("config.json"), &fake_restore, dest)
                .expect_err("bare relative config.json must refuse CWD target");
            assert!(err.to_string().contains("config directory"), "unexpected error for {}: {err:#}", dest.display());

            let mut cfg_bare_key = cfg.clone();
            cfg_bare_key.key_file = PathBuf::from("client.key.dpapi");
            let err = export_recovery_files(&cfg_bare_key, &cfg_path, &fake_restore, dest)
                .expect_err("bare relative keyFile must refuse CWD target");
            assert!(err.to_string().contains("key directory"), "unexpected error for {}: {err:#}", dest.display());

            let err = export_recovery_files(&cfg, &cfg_path, Path::new(RESTORE_EXE_NAME), dest)
                .expect_err("bare relative restore_exe_src must refuse CWD target");
            assert!(err.to_string().contains(RESTORE_EXE_NAME), "unexpected error for {}: {err:#}", dest.display());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn format_verified_dos_path_strips_verbatim_below_max_path_and_rejects_non_local() {
        assert_eq!(
            format_verified_dos_path(r"\\?\E:\StrataRecovery", "dest", true, false).unwrap(),
            PathBuf::from(r"E:\StrataRecovery")
        );
        assert_eq!(
            format_verified_dos_path(r"\\?\E:\StrataRecovery\", "dest", true, false).unwrap(),
            PathBuf::from(r"E:\StrataRecovery")
        );
        assert_eq!(format_verified_dos_path(r"\\?\E:\", "dest", true, false).unwrap(), PathBuf::from(r"E:\"));
        assert_eq!(format_verified_dos_path(r"\\?\E:\\", "dest", true, false).unwrap(), PathBuf::from(r"E:\"));

        // Mount-dir mode rejects bare drive roots and reserves space for an appended `\` + NUL.
        assert_eq!(
            format_verified_dos_path(r"\\?\C:\Temp\mnt\", "mnt", false, true).unwrap(),
            PathBuf::from(r"C:\Temp\mnt")
        );
        assert!(format_verified_dos_path(r"\\?\C:\", "mnt", false, true).is_err());
        assert!(format_verified_dos_path(r"\\?\C:\\", "mnt", false, true).is_err());

        let len_258 = format!(r"E:\{}", "a".repeat(255));
        let len_259 = format!(r"E:\{}", "a".repeat(256));
        let len_260 = format!(r"E:\{}", "a".repeat(257));
        assert_eq!(
            format_verified_dos_path(&format!(r"\\?\{len_258}"), "mnt", false, true).unwrap(),
            PathBuf::from(&len_258)
        );
        assert_eq!(
            format_verified_dos_path(&format!(r"\\?\{len_259}"), "mnt", false, true).unwrap(),
            PathBuf::from(format!(r"\\?\{len_259}"))
        );
        assert_eq!(
            format_verified_dos_path(&format!(r"\\?\{len_259}"), "dest", true, false).unwrap(),
            PathBuf::from(&len_259)
        );
        assert_eq!(
            format_verified_dos_path(&format!(r"\\?\{len_260}"), "dest", true, false).unwrap(),
            PathBuf::from(format!(r"\\?\{len_260}"))
        );

        for bad in [
            r"\\?\UNC\server\share\out",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\out",
            r"E:\no-verbatim-prefix",
            r"\\?\E:",
        ] {
            assert!(format_verified_dos_path(bad, "dest", true, false).is_err(), "expected refusal for {bad}");
            assert!(format_verified_dos_path(bad, "mnt", false, true).is_err(), "expected refusal for {bad}");
        }
    }

    #[test]
    fn temp_artifact_pid_parsers_match_and_protect_keep_outputs() {
        assert_eq!(parse_export_staging_pid("export-4242-0-deadbeef"), Some(4242));
        assert_eq!(parse_export_staging_pid("export-1-99-00000000"), Some(1));
        for bad in [
            "export-0-0-deadbeef",
            "export-4242",
            "export-4242-",
            "export-+4242-0-deadbeef",
            "export-abc-0-deadbeef",
            "export-4294967296-0-deadbeef",
            "export-42-0-a:b",
            "export-42-0-a\\b",
            "other-42-0-deadbeef",
        ] {
            assert_eq!(parse_export_staging_pid(bad), None, "expected None for {bad}");
        }

        let tmp_name = format_browse_auto_vhdx_name(false, 8080, "winvol", "0123456789abcdef");
        let keep_name = format_browse_auto_vhdx_name(true, 8080, "winvol", "0123456789abcdef");
        assert_eq!(tmp_name, "strata-browse-tmp-8080-winvol-0123456789abcdef.vhdx");
        assert_eq!(keep_name, "strata-browse-keep-8080-winvol-0123456789abcdef.vhdx");
        assert_eq!(parse_browse_tmp_pid(&tmp_name), Some(8080));
        // `--keep` outputs must never match the stale-temp sweeper.
        assert_eq!(parse_browse_tmp_pid(&keep_name), None);

        for bad in [
            "strata-browse-winvol-0123456789abcdef.vhdx",
            "strata-browse-tmp-0-winvol-0123456789abcdef.vhdx",
            "strata-browse-tmp-8080-.vhdx",
            "strata-browse-tmp-8080.vhdx",
            "strata-browse-tmp-+8080-winvol-abcd.vhdx",
            "strata-browse-tmp-8080-winvol-abcd.vhd",
            "strata-browse-tmp-8080-winvol-abcd.vhdx.bak",
            "strata-browse-tmp-4294967296-winvol-abcd.vhdx",
            "strata-browse-tmp-8080-winvol:ads.vhdx",
        ] {
            assert_eq!(parse_browse_tmp_pid(bad), None, "expected None for {bad}");
        }
    }

    #[test]
    fn full_dir_info_batch_parser_validates_bounds_and_skips_dots() {
        use std::ops::ControlFlow;

        fn push_entry(buf: &mut Vec<u8>, name: &str, attrs: u32, has_next: bool) {
            let start = buf.len();
            let utf16: Vec<u16> = name.encode_utf16().collect();
            let name_bytes = (utf16.len() * 2) as u32;
            let raw_len = FULL_DIR_NAME_OFF + name_bytes as usize;
            let padded_len = if has_next { raw_len.next_multiple_of(8) } else { raw_len };
            buf.resize(start + padded_len, 0);
            if has_next {
                buf[start + FULL_DIR_NEXT_OFF..start + FULL_DIR_NEXT_OFF + 4]
                    .copy_from_slice(&(padded_len as u32).to_le_bytes());
            }
            buf[start + FULL_DIR_ATTRS_OFF..start + FULL_DIR_ATTRS_OFF + 4].copy_from_slice(&attrs.to_le_bytes());
            buf[start + FULL_DIR_NAME_LEN_OFF..start + FULL_DIR_NAME_LEN_OFF + 4]
                .copy_from_slice(&name_bytes.to_le_bytes());
            for (i, u) in utf16.into_iter().enumerate() {
                let pos = start + FULL_DIR_NAME_OFF + i * 2;
                buf[pos..pos + 2].copy_from_slice(&u.to_le_bytes());
            }
        }

        let mut buf = Vec::new();
        push_entry(&mut buf, ".", 0x10, true);
        push_entry(&mut buf, "..", 0x10, true);
        push_entry(&mut buf, "oem0.inf", 0x21, true);
        // 1-char tail entry ends at offset + 70 (< size_of::<FILE_FULL_DIR_INFO>() == 72).
        push_entry(&mut buf, "a", 0x10, false);

        let mut seen = Vec::new();
        let flow = parse_full_dir_info_batch(
            &buf,
            &mut |name, attrs| -> Result<ControlFlow<()>, &'static str> {
                seen.push((name.to_string(), attrs));
                Ok(ControlFlow::Continue(()))
            },
            || "malformed",
        )
        .unwrap();
        assert_eq!(flow, ControlFlow::Continue(()));
        assert_eq!(seen, vec![("oem0.inf".to_string(), 0x21), ("a".to_string(), 0x10)]);

        // Early break stops before the final entry.
        let mut early = Vec::new();
        let flow = parse_full_dir_info_batch(
            &buf,
            &mut |name, _| -> Result<ControlFlow<()>, &'static str> {
                early.push(name.to_string());
                Ok(ControlFlow::Break(()))
            },
            || "malformed",
        )
        .unwrap();
        assert_eq!(flow, ControlFlow::Break(()));
        assert_eq!(early, vec!["oem0.inf".to_string()]);

        // Malformed buffers must fail closed instead of looping or panicking.
        let mut bad_zero_name = vec![0u8; 72];
        bad_zero_name[FULL_DIR_NAME_LEN_OFF..FULL_DIR_NAME_LEN_OFF + 4].copy_from_slice(&0u32.to_le_bytes());

        let mut bad_odd_name = vec![0u8; 72];
        bad_odd_name[FULL_DIR_NAME_LEN_OFF..FULL_DIR_NAME_LEN_OFF + 4].copy_from_slice(&3u32.to_le_bytes());

        let mut bad_oob_name = vec![0u8; 72];
        bad_oob_name[FULL_DIR_NAME_LEN_OFF..FULL_DIR_NAME_LEN_OFF + 4].copy_from_slice(&8u32.to_le_bytes());

        let mut bad_overlap_next = Vec::new();
        push_entry(&mut bad_overlap_next, "driver.sys", 0x20, true);
        push_entry(&mut bad_overlap_next, "tail", 0x20, false);
        bad_overlap_next[FULL_DIR_NEXT_OFF..FULL_DIR_NEXT_OFF + 4].copy_from_slice(&72u32.to_le_bytes());

        let mut bad_trunc_next = Vec::new();
        push_entry(&mut bad_trunc_next, "x", 0x20, true);
        bad_trunc_next.extend_from_slice(&[0u8; 16]);

        for bad in
            [&[][..], &[0u8; 67][..], &bad_zero_name, &bad_odd_name, &bad_oob_name, &bad_overlap_next, &bad_trunc_next]
        {
            let err = parse_full_dir_info_batch(
                bad,
                &mut |_, _| -> Result<ControlFlow<()>, &'static str> { Ok(ControlFlow::Continue(())) },
                || "malformed",
            );
            assert_eq!(err, Err("malformed"));
        }
    }
}
