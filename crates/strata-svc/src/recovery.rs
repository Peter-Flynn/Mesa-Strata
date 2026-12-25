// SPDX-License-Identifier: CC0-1.0

//! Portable recovery bundle export (`strata export-recovery`) producing a WinRE-ready directory
//! with `strata-restore.exe`, non-secret `recovery.json` (matching `strata-restore`'s exact
//! `RecoveryConfig` schema), and optional Windows third-party driver export via `pnputil.exe`.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use anyhow::bail;
use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use strata_proto::crypto::Ed25519PublicKey;
use strata_proto::names::check_name;

use crate::config::SvcConfig;

pub const RESTORE_EXE_NAME: &str = "strata-restore.exe";
pub const RECOVERY_JSON_NAME: &str = "recovery.json";
pub const RECOVERY_DRIVERS_DIR: &str = "drivers";

/// Non-secret recovery metadata matching `strata-restore`'s `RecoveryConfig` (`deny_unknown_fields`,
/// `camelCase`). Never includes any private key material or restore tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecoveryBundleConfig {
    pub server: String,
    pub server_pubkey: String,
    pub client: String,
}

impl RecoveryBundleConfig {
    pub fn from_svc_config(cfg: &SvcConfig) -> anyhow::Result<Self> {
        cfg.validate()?;
        let out =
            Self { server: cfg.server.clone(), server_pubkey: cfg.server_pubkey.clone(), client: cfg.name.clone() };
        out.validate()?;
        Ok(out)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            !self.server.trim().is_empty()
                && !self.server.contains('\0')
                && !self.server.chars().any(char::is_whitespace),
            "invalid server address {:?}",
            self.server
        );
        Ed25519PublicKey::parse(&self.server_pubkey).map_err(|e| anyhow::anyhow!("bad serverPubkey: {e}"))?;
        check_name("client", &self.client).map_err(anyhow::Error::msg)?;
        Ok(())
    }

    pub fn to_json_bytes(&self) -> anyhow::Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self).context("serializing recovery.json")?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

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
            out.push(seg.to_ascii_lowercase());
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
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink(),
                "refusing recovery export {label} {}: symbolic links and junctions are not permitted",
                path.display()
            );
            Ok(Some(meta))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("inspecting {label} {}", path.display())),
    }
}

const DEFAULT_STRATA_DATA_DIR: &str = r"C:\ProgramData\Strata";

fn portable_parent(path: &Path) -> Option<PathBuf> {
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        return Some(p.to_path_buf());
    }
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches(['/', '\\']);
    let idx = trimmed.rfind(['/', '\\'])?;
    let parent = &trimmed[..idx];
    if parent.is_empty() { None } else { Some(PathBuf::from(parent)) }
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
    dirs.push(("default Strata ProgramData directory", PathBuf::from(DEFAULT_STRATA_DATA_DIR)));
    dirs
}

/// Validates destination safety, copies `restore_exe_src` to `<dest_dir>/strata-restore.exe`, and
/// writes non-secret `<dest_dir>/recovery.json`. Never reads or touches `cfg.key_file`.
pub fn export_recovery_files(
    cfg: &SvcConfig,
    config_path: &Path,
    restore_exe_src: &Path,
    dest_dir: &Path,
) -> anyhow::Result<RecoveryExportResult> {
    let raw_dest = dest_dir.as_os_str().as_encoded_bytes();
    ensure!(
        !raw_dest.is_empty() && !raw_dest.contains(&0),
        "export destination path must be non-empty and contain no NUL"
    );

    let bundle_cfg = RecoveryBundleConfig::from_svc_config(cfg)?;
    let recovery_bytes = bundle_cfg.to_json_bytes()?;

    if let Some(meta) = check_not_symlink(dest_dir, "destination")? {
        ensure!(meta.is_dir(), "export destination {} already exists and is not a directory", dest_dir.display());
    }

    for (label, forbidden) in forbidden_export_dirs(cfg, config_path) {
        ensure!(
            !path_is_same_or_under(dest_dir, &forbidden),
            "refusing to export recovery bundle into {label} ({}); choose an external drive or separate directory",
            forbidden.display()
        );
    }

    let src_meta = fs::metadata(restore_exe_src)
        .with_context(|| format!("locating {RESTORE_EXE_NAME} at {}", restore_exe_src.display()))?;
    ensure!(src_meta.is_file(), "expected {RESTORE_EXE_NAME} at {} to be a regular file", restore_exe_src.display());

    fs::create_dir_all(dest_dir).with_context(|| format!("creating export directory {}", dest_dir.display()))?;

    let restore_dst = dest_dir.join(RESTORE_EXE_NAME);
    if let Some(meta) = check_not_symlink(&restore_dst, "target binary")? {
        ensure!(meta.is_file(), "target path {} exists and is not a regular file", restore_dst.display());
    }
    let recovery_dst = dest_dir.join(RECOVERY_JSON_NAME);
    if let Some(meta) = check_not_symlink(&recovery_dst, "recovery.json")? {
        ensure!(meta.is_file(), "target path {} exists and is not a regular file", recovery_dst.display());
    }

    fs::copy(restore_exe_src, &restore_dst)
        .with_context(|| format!("copying {} -> {}", restore_exe_src.display(), restore_dst.display()))?;
    strata_proto::fs::atomic_write_file(&recovery_dst, &recovery_bytes, 0o644)
        .with_context(|| format!("writing {}", recovery_dst.display()))?;

    Ok(RecoveryExportResult {
        dest_dir: dest_dir.to_path_buf(),
        restore_exe: restore_dst,
        recovery_json: recovery_dst,
        drivers_dir: None,
        drivers_note: None,
    })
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
fn pnputil_exe_path() -> PathBuf {
    let win_dir = strata_disk::win::raw_io::system_windows_directory()
        .ok()
        .or_else(|| std::env::var("SystemRoot").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| r"C:\Windows".to_string());
    PathBuf::from(win_dir).join("System32").join("pnputil.exe")
}

#[cfg(windows)]
pub fn export_windows_drivers(dest_dir: &Path) -> anyhow::Result<(PathBuf, Option<String>)> {
    use std::process::{Command, Stdio};
    use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;

    let drivers_dir = dest_dir.join(RECOVERY_DRIVERS_DIR);
    if let Some(meta) = check_not_symlink(&drivers_dir, "drivers directory")? {
        ensure!(meta.is_dir(), "target path {} exists and is not a directory", drivers_dir.display());
    }
    fs::create_dir_all(&drivers_dir)
        .with_context(|| format!("creating drivers export directory {}", drivers_dir.display()))?;

    let abs_drivers = std::path::absolute(&drivers_dir).unwrap_or_else(|_| drivers_dir.clone());
    let pnputil = pnputil_exe_path();
    let output = Command::new(&pnputil)
        .arg("/export-driver")
        .arg("*")
        .arg(&abs_drivers)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("spawning {}", pnputil.display()))?;

    let code = output.status.code();
    if output.status.success() {
        return Ok((drivers_dir, None));
    }
    // `pnputil /export-driver *` returns `ERROR_NO_MORE_ITEMS` (259) when no third-party OEM
    // driver packages are installed in the Windows Driver Store (common on clean Hyper-V VMs).
    if code == Some(ERROR_NO_MORE_ITEMS as i32) {
        return Ok((drivers_dir, Some("no third-party OEM drivers present in Driver Store".to_string())));
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    bail!(
        "{} /export-driver * {} failed with {} (stdout: {stdout:?}, stderr: {stderr:?})",
        pnputil.display(),
        abs_drivers.display(),
        output.status
    );
}

#[cfg(windows)]
pub fn export_recovery_bundle(
    config_path: &Path,
    dest_dir: &Path,
    include_drivers: bool,
) -> anyhow::Result<RecoveryExportResult> {
    let cfg = SvcConfig::load(config_path)?;
    let restore_src = resolve_sibling_restore_exe()?;
    let mut res = export_recovery_files(&cfg, config_path, &restore_src, dest_dir)?;
    if include_drivers {
        let (drivers_dir, note) = export_windows_drivers(dest_dir)?;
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
        // Deliberately leave `cfg.key_file` absent (or containing sentinel bytes) to prove export
        // never reads or copies any secret key material.
        fs::write(&cfg.key_file, b"SUPER-SECRET-DO-NOT-EXPORT").unwrap();

        let fake_restore = base.join("bin").join(RESTORE_EXE_NAME);
        fs::create_dir_all(fake_restore.parent().unwrap()).unwrap();
        fs::write(&fake_restore, b"MZ-fake-restore-binary").unwrap();

        // Sibling directory sharing prefix `cfg_export` must be permitted.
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

        let parsed: RecoveryBundleConfig = serde_json::from_str(&raw_json).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.client, cfg.name);

        // No key file was copied into the destination directory.
        assert!(!dest.join("client.key.dpapi").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn recovery_export_refuses_protected_directories_and_non_directory_targets() {
        let base = temp_dir("refusal");
        let (cfg, cfg_path) = sample_svc_config(&base);
        let fake_restore = base.join(RESTORE_EXE_NAME);
        fs::write(&fake_restore, b"MZ").unwrap();

        let cfg_dir = cfg_path.parent().unwrap();
        let key_dir = cfg.key_file.parent().unwrap();

        // Refuse config dir, nested subdir, key dir, state dir, and default C:\ProgramData\Strata.
        for bad in [
            cfg_dir.to_path_buf(),
            cfg_dir.join("recovery"),
            cfg_dir.join("sub").join("..").join("nested"),
            key_dir.to_path_buf(),
            key_dir.join("out"),
            cfg.state_dir.clone(),
            cfg.state_dir.join("bundle"),
            PathBuf::from(r"C:\ProgramData\Strata"),
            PathBuf::from(r"c:\programdata\strata\recovery"),
            PathBuf::from("C:/ProgramData/Strata/sub"),
        ] {
            assert!(
                export_recovery_files(&cfg, &cfg_path, &fake_restore, &bad).is_err(),
                "expected refusal for {}",
                bad.display()
            );
        }

        // Refuse existing regular file target.
        let file_target = base.join("not-a-dir");
        fs::write(&file_target, b"occupied").unwrap();
        assert!(export_recovery_files(&cfg, &cfg_path, &fake_restore, &file_target).is_err());

        // Refuse symlink targeting the config directory.
        #[cfg(unix)]
        {
            let link_target = base.join("link-to-cfg");
            std::os::unix::fs::symlink(cfg_dir, &link_target).unwrap();
            assert!(export_recovery_files(&cfg, &cfg_path, &fake_restore, &link_target).is_err());
            assert!(export_recovery_files(&cfg, &cfg_path, &fake_restore, &link_target.join("nested")).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }
}
