// SPDX-License-Identifier: CC0-1.0

//! Portable recovery bundle export (`strata export-recovery`) producing a WinRE-ready directory
//! with `strata-restore.exe`, non-secret `recovery.json` (matching `strata-restore`'s exact
//! `RecoveryConfig` schema), and optional Windows third-party driver export via `pnputil.exe`.

use std::fs;
use std::io::ErrorKind;
#[cfg(not(windows))]
use std::path::Component;
use std::path::{Path, PathBuf};

#[cfg(any(windows, test))]
use anyhow::bail;
use anyhow::{Context, ensure};
pub use strata_disk::recovery::{RECOVERY_JSON_NAME, RecoveryConfig};

use crate::config::SvcConfig;

pub const RESTORE_EXE_NAME: &str = "strata-restore.exe";
pub const RECOVERY_DRIVERS_DIR: &str = "drivers";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryExportResult {
    pub dest_dir: PathBuf,
    pub restore_exe: PathBuf,
    pub recovery_json: PathBuf,
    pub drivers_dir: Option<PathBuf>,
    pub drivers_note: Option<String>,
}

fn strip_win_verbatim(s: &str) -> &str {
    s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix(r"//?/")).unwrap_or(s)
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let s = strip_win_verbatim(s);
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn is_unc_or_device_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let b = raw.as_bytes();
    (b.len() >= 2 && matches!(b[0], b'\\' | b'/') && matches!(b[1], b'\\' | b'/'))
        || strata_disk::plan::has_win_device_prefix(&raw)
}

fn strip_trailing_seps(path: &Path) -> PathBuf {
    let mut out: PathBuf = path.components().collect();
    if out.as_os_str().is_empty() {
        return path.to_path_buf();
    }
    if !cfg!(windows)
        && let Some(s) = out.to_str()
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

#[cfg(not(windows))]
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

const DEFAULT_STRATA_DATA_DIR: &str = r"C:\ProgramData\Strata";
const DEFAULT_WINDOWS_SYSTEM32_DIR: &str = r"C:\Windows\System32";
// Win32 `MAX_PATH` UTF-16 code units (including NUL); `pnputil.exe` rejects `\\?\` verbatim
// prefixes on standard-length paths below this bound.
#[cfg(any(windows, test))]
const WIN32_MAX_PATH: usize = 260;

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
    if let Some(pd) = std::env::var_os("ProgramData").filter(|s| !s.is_empty()) {
        dirs.push(("Strata ProgramData directory", PathBuf::from(pd).join("Strata")));
    }
    dirs.push(("default Strata ProgramData directory", PathBuf::from(DEFAULT_STRATA_DATA_DIR)));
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
fn format_verified_dos_path(dos_raw: &str, label: &str) -> anyhow::Result<PathBuf> {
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
    let normalized = if rest.is_empty() { &stripped[..3] } else { &stripped[..3 + rest.len()] };
    if normalized.encode_utf16().count() < WIN32_MAX_PATH {
        Ok(PathBuf::from(normalized))
    } else {
        Ok(PathBuf::from(format!(r"\\?\{normalized}")))
    }
}

#[cfg(windows)]
fn verified_dir_dos_path(dir: &crate::win::VerifiedDir, label: &str) -> anyhow::Result<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_NAME_NORMALIZED, VOLUME_NAME_DOS};
    let dos_raw = crate::win::final_path_by_handle(dir.handle(), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS, label)?;
    format_verified_dos_path(&dos_raw, label)
}

fn write_recovery_files_into(
    dest_clean: &Path,
    restore_exe_src: &Path,
    recovery_bytes: &[u8],
) -> anyhow::Result<RecoveryExportResult> {
    let restore_dst = dest_clean.join(RESTORE_EXE_NAME);
    if let Some(meta) = check_not_symlink(&restore_dst, "target binary")? {
        ensure!(meta.is_file(), "target path {} exists and is not a regular file", restore_dst.display());
    }
    let recovery_dst = dest_clean.join(RECOVERY_JSON_NAME);
    if let Some(meta) = check_not_symlink(&recovery_dst, "recovery.json")? {
        ensure!(meta.is_file(), "target path {} exists and is not a regular file", recovery_dst.display());
    }

    strata_proto::fs::atomic_copy_file(restore_exe_src, &restore_dst)
        .with_context(|| format!("copying {} -> {}", restore_exe_src.display(), restore_dst.display()))?;
    strata_proto::fs::atomic_write_file(&recovery_dst, recovery_bytes, 0o644)
        .with_context(|| format!("writing {}", recovery_dst.display()))?;

    Ok(RecoveryExportResult {
        dest_dir: dest_clean.to_path_buf(),
        restore_exe: restore_dst,
        recovery_json: recovery_dst,
        drivers_dir: None,
        drivers_note: None,
    })
}

#[cfg(windows)]
fn export_recovery_files_pinned(
    cfg: &SvcConfig,
    config_path: &Path,
    restore_exe_src: &Path,
    dest_dir: &Path,
) -> anyhow::Result<(RecoveryExportResult, crate::win::VerifiedDir)> {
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

    let abs_dest = std::path::absolute(dest_dir)
        .with_context(|| format!("resolving export destination {}", dest_dir.display()))?;
    check_not_forbidden_export_dest(&abs_dest, cfg, config_path, restore_exe_src)?;

    let src_meta = fs::metadata(restore_exe_src)
        .with_context(|| format!("locating {RESTORE_EXE_NAME} at {}", restore_exe_src.display()))?;
    ensure!(src_meta.is_file(), "expected {RESTORE_EXE_NAME} at {} to be a regular file", restore_exe_src.display());

    // Pin `dest_dir` via handle-relative `NtCreateFile` without `FILE_SHARE_DELETE` (refusing
    // untrusted ancestor reparse points and any leaf reparse point) across all file staging.
    let dest_pin = crate::win::open_verified_dir(&abs_dest, true, false)
        .with_context(|| format!("verifying/creating export directory {}", abs_dest.display()))?;
    let dest_clean = verified_dir_dos_path(&dest_pin, "export destination")?;
    // Re-check forbidden targets against the handle-resolved canonical DOS path so an
    // admin-owned junction pointing into a protected directory is rejected.
    check_not_forbidden_export_dest(&dest_clean, cfg, config_path, restore_exe_src)?;

    let res = write_recovery_files_into(&dest_clean, restore_exe_src, &recovery_bytes)?;
    Ok((res, dest_pin))
}

/// Validates destination safety, copies `restore_exe_src` to `<dest_dir>/strata-restore.exe`, and
/// writes non-secret `<dest_dir>/recovery.json`. Never reads or touches `cfg.key_file`.
pub fn export_recovery_files(
    cfg: &SvcConfig,
    config_path: &Path,
    restore_exe_src: &Path,
    dest_dir: &Path,
) -> anyhow::Result<RecoveryExportResult> {
    #[cfg(windows)]
    {
        let (res, _dest_pin) = export_recovery_files_pinned(cfg, config_path, restore_exe_src, dest_dir)?;
        Ok(res)
    }

    #[cfg(not(windows))]
    {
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

        check_dest_and_ancestors_not_symlink(dest_dir)?;
        check_not_forbidden_export_dest(dest_dir, cfg, config_path, restore_exe_src)?;

        let src_meta = fs::metadata(restore_exe_src)
            .with_context(|| format!("locating {RESTORE_EXE_NAME} at {}", restore_exe_src.display()))?;
        ensure!(
            src_meta.is_file(),
            "expected {RESTORE_EXE_NAME} at {} to be a regular file",
            restore_exe_src.display()
        );

        let dest_clean = strip_trailing_seps(dest_dir);
        fs::create_dir_all(&dest_clean)
            .with_context(|| format!("creating export directory {}", dest_clean.display()))?;

        write_recovery_files_into(&dest_clean, restore_exe_src, &recovery_bytes)
    }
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

#[cfg(windows)]
pub fn export_windows_drivers(dest_dir: &Path) -> anyhow::Result<(PathBuf, Option<String>)> {
    use std::process::{Command, Stdio};
    use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;

    let raw_dest = dest_dir.as_os_str().as_encoded_bytes();
    ensure!(
        !raw_dest.is_empty() && !raw_dest.contains(&0),
        "drivers export destination path must be non-empty and contain no NUL"
    );
    let abs_dest = std::path::absolute(dest_dir)
        .with_context(|| format!("resolving drivers export parent {}", dest_dir.display()))?;
    let drivers_target = abs_dest.join(RECOVERY_DRIVERS_DIR);
    // Pin `drivers_dir` (and verify all ancestors) across the entire `pnputil.exe` invocation.
    let drivers_pin = crate::win::open_verified_dir(&drivers_target, true, false)
        .with_context(|| format!("verifying/creating drivers export directory {}", drivers_target.display()))?;
    let verified_drivers_dos = verified_dir_dos_path(&drivers_pin, "drivers export directory")?;

    let pnputil = strata_disk::win::raw_io::system32_exe("pnputil.exe");
    let output = Command::new(&pnputil)
        .arg("/export-driver")
        .arg("*")
        .arg(&verified_drivers_dos)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("spawning {}", pnputil.display()))?;
    // Hold `drivers_pin` open until `pnputil.exe` has exited.
    drop(drivers_pin);

    let code = output.status.code();
    if output.status.success() {
        return Ok((verified_drivers_dos, None));
    }
    // `pnputil /export-driver *` returns `ERROR_NO_MORE_ITEMS` (259) when no third-party OEM
    // driver packages are installed in the Windows Driver Store (common on clean Hyper-V VMs).
    if code == Some(ERROR_NO_MORE_ITEMS as i32) {
        return Ok((verified_drivers_dos, Some("no third-party OEM drivers present in Driver Store".to_string())));
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    bail!(
        "{} /export-driver * {} failed with {} (stdout: {stdout:?}, stderr: {stderr:?})",
        pnputil.display(),
        verified_drivers_dos.display(),
        output.status
    );
}

#[cfg(windows)]
pub fn export_recovery_bundle(
    config_path: &Path,
    dest_dir: &Path,
    include_drivers: bool,
) -> anyhow::Result<RecoveryExportResult> {
    let cfg = SvcConfig::load_protected(config_path)?;
    let restore_src = resolve_sibling_restore_exe()?;
    let (mut res, _dest_pin) = export_recovery_files_pinned(&cfg, config_path, &restore_src, dest_dir)?;
    if include_drivers {
        let (drivers_dir, note) = export_windows_drivers(&res.dest_dir)?;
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

        let parsed = RecoveryConfig::parse_json(&raw_json).unwrap();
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
            format_verified_dos_path(r"\\?\E:\StrataRecovery", "dest").unwrap(),
            PathBuf::from(r"E:\StrataRecovery")
        );
        assert_eq!(
            format_verified_dos_path(r"\\?\E:\StrataRecovery\", "dest").unwrap(),
            PathBuf::from(r"E:\StrataRecovery")
        );
        assert_eq!(format_verified_dos_path(r"\\?\E:\", "dest").unwrap(), PathBuf::from(r"E:\"));
        assert_eq!(format_verified_dos_path(r"\\?\E:\\", "dest").unwrap(), PathBuf::from(r"E:\"));

        let long_rel = "a".repeat(WIN32_MAX_PATH);
        let long_verbatim = format!(r"\\?\E:\{long_rel}");
        assert_eq!(format_verified_dos_path(&long_verbatim, "dest").unwrap(), PathBuf::from(&long_verbatim));

        for bad in [
            r"\\?\UNC\server\share\out",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\out",
            r"E:\no-verbatim-prefix",
            r"\\?\E:",
        ] {
            assert!(format_verified_dos_path(bad, "dest").is_err(), "expected refusal for {bad}");
        }
    }
}
