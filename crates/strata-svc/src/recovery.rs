// SPDX-License-Identifier: CC0-1.0

//! Portable recovery bundle export (`strata export-recovery`) producing a WinRE-ready directory
//! with `strata-restore.exe`, non-secret `recovery.json` (matching `strata-restore`'s exact
//! `RecoveryConfig` schema), and optional Windows third-party driver export via `pnputil.exe`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::{Component, Path, PathBuf};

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

fn is_unc_or_device_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let b = raw.as_bytes();
    b.len() >= 2 && matches!(b[0], b'\\' | b'/') && matches!(b[1], b'\\' | b'/')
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

fn check_dest_and_ancestors_not_symlink(dest_dir: &Path) -> anyhow::Result<()> {
    let cleaned = strip_trailing_seps(dest_dir);
    if !cfg!(windows) && has_windows_drive_prefix(&cleaned.to_string_lossy()) {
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
    dirs
}

#[cfg(not(windows))]
fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    fs::rename(src, dst)
}

#[cfg(windows)]
fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW};

    let src_w = crate::win::to_wide_os(src.as_os_str());
    let dst_w = crate::win::to_wide_os(dst.as_os_str());
    // SAFETY: `src_w` and `dst_w` are NUL-terminated UTF-16 paths live for the call.
    if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) } == 0 {
        return Err(crate::win::last_os_error());
    }
    Ok(())
}

fn atomic_copy_file(src: &Path, dst: &Path) -> anyhow::Result<()> {
    let parent = dst.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| anyhow::anyhow!("getrandom failed: {e}"))?;
    let fname = dst.file_name().and_then(|n| n.to_str()).unwrap_or("strata");
    let tmp = parent.join(format!(".{fname}.{}.tmp", hex::encode(rnd)));

    let copy_res: anyhow::Result<()> = (|| {
        let mut src_file = File::open(src).with_context(|| format!("opening {}", src.display()))?;
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("creating temp file {}", tmp.display()))?;
        io::copy(&mut src_file, &mut tmp_file)
            .with_context(|| format!("copying {} -> {}", src.display(), tmp.display()))?;
        #[cfg(unix)]
        if let Ok(meta) = src_file.metadata() {
            let _ = tmp_file.set_permissions(meta.permissions());
        }
        tmp_file.sync_all().with_context(|| format!("syncing {}", tmp.display()))?;
        Ok(())
    })();

    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = replace_file(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("replacing {} with {}", dst.display(), tmp.display()));
    }
    Ok(())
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
    ensure!(
        !is_unc_or_device_path(dest_dir),
        "refusing recovery export destination {}: UNC, device (\\\\.\\), and verbatim (\\\\?\\) paths are not permitted",
        dest_dir.display()
    );

    let bundle_cfg = RecoveryBundleConfig::from_svc_config(cfg)?;
    let recovery_bytes = bundle_cfg.to_json_bytes()?;

    check_dest_and_ancestors_not_symlink(dest_dir)?;

    for (label, forbidden) in forbidden_export_dirs(cfg, config_path) {
        ensure!(
            !path_is_same_or_under(dest_dir, &forbidden),
            "refusing to export recovery bundle into {label} ({}); choose an external drive or separate directory",
            forbidden.display()
        );
    }
    if let Some(restore_src_dir) = portable_parent(restore_exe_src) {
        ensure!(
            !path_is_same_or_under(dest_dir, &restore_src_dir),
            "refusing to export recovery bundle into {} (contains source {RESTORE_EXE_NAME}); choose an external drive or separate directory",
            restore_src_dir.display()
        );
    }

    let src_meta = fs::metadata(restore_exe_src)
        .with_context(|| format!("locating {RESTORE_EXE_NAME} at {}", restore_exe_src.display()))?;
    ensure!(src_meta.is_file(), "expected {RESTORE_EXE_NAME} at {} to be a regular file", restore_exe_src.display());

    let dest_clean = strip_trailing_seps(dest_dir);
    fs::create_dir_all(&dest_clean).with_context(|| format!("creating export directory {}", dest_clean.display()))?;

    let restore_dst = dest_clean.join(RESTORE_EXE_NAME);
    if let Some(meta) = check_not_symlink(&restore_dst, "target binary")? {
        ensure!(meta.is_file(), "target path {} exists and is not a regular file", restore_dst.display());
    }
    let recovery_dst = dest_clean.join(RECOVERY_JSON_NAME);
    if let Some(meta) = check_not_symlink(&recovery_dst, "recovery.json")? {
        ensure!(meta.is_file(), "target path {} exists and is not a regular file", recovery_dst.display());
    }

    atomic_copy_file(restore_exe_src, &restore_dst)?;
    strata_proto::fs::atomic_write_file(&recovery_dst, &recovery_bytes, 0o644)
        .with_context(|| format!("writing {}", recovery_dst.display()))?;

    Ok(RecoveryExportResult {
        dest_dir: dest_clean,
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
fn normalize_pnputil_path(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    // `pnputil.exe` rejects `\\?\` verbatim prefixes on standard-length paths; strip when < MAX_PATH.
    if let Some(s) = abs.to_str()
        && let Some(stripped) = s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix(r"//?/"))
        && stripped.encode_utf16().count() < 260
    {
        return PathBuf::from(stripped);
    }
    abs
}

#[cfg(windows)]
pub fn export_windows_drivers(dest_dir: &Path) -> anyhow::Result<(PathBuf, Option<String>)> {
    use std::process::{Command, Stdio};
    use windows_sys::Win32::Foundation::ERROR_NO_MORE_ITEMS;

    let drivers_dir = strip_trailing_seps(dest_dir).join(RECOVERY_DRIVERS_DIR);
    if let Some(meta) = check_not_symlink(&drivers_dir, "drivers directory")? {
        ensure!(meta.is_dir(), "target path {} exists and is not a directory", drivers_dir.display());
    }
    fs::create_dir_all(&drivers_dir)
        .with_context(|| format!("creating drivers export directory {}", drivers_dir.display()))?;

    let abs_drivers = normalize_pnputil_path(&drivers_dir);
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

        let parsed: RecoveryBundleConfig = serde_json::from_str(&raw_json).unwrap();
        parsed.validate().unwrap();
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
}
