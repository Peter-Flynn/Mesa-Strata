use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use strata_blockio::hash::{DEFAULT_BLOCK_SIZE, MAX_BLOCK_SIZE};
use strata_proto::crypto::Ed25519PublicKey;
use strata_proto::names::check_name;
use strata_proto::session::Compression;

use crate::schedule::{self, default_max_jitter_secs};

pub const DEFAULT_CONFIG_PATH: &str = r"C:\ProgramData\Strata\config.json";
pub const DEFAULT_KEY_FILE: &str = r"C:\ProgramData\Strata\client.key.dpapi";
pub const DEFAULT_STATE_DIR: &str = r"C:\ProgramData\Strata\state";
pub const MAX_SERVER_LEN: usize = 255;

fn default_key_file() -> PathBuf {
    PathBuf::from(DEFAULT_KEY_FILE)
}

fn default_state_dir() -> PathBuf {
    PathBuf::from(DEFAULT_STATE_DIR)
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VolumeSource {
    pub volume: String,
    pub interval: String,
    #[serde(default, alias = "stale_after")]
    pub stale_after: Option<String>,
    #[serde(default, alias = "exclude_globs")]
    pub exclude_globs: Vec<String>,
    #[serde(default, alias = "block_size")]
    pub block_size: Option<u32>,
}

impl VolumeSource {
    pub fn resolved_block_size(&self) -> u32 {
        self.block_size.unwrap_or(DEFAULT_BLOCK_SIZE)
    }

    pub fn normalized_volume(&self) -> anyhow::Result<String> {
        normalize_volume(&self.volume)
    }

    pub fn interval_secs(&self) -> anyhow::Result<u64> {
        Ok(schedule::parse_interval_secs(&self.interval)?)
    }

    pub fn stale_after_secs(&self) -> anyhow::Result<Option<u64>> {
        match &self.stale_after {
            None => Ok(None),
            Some(s) => {
                let secs = schedule::parse_duration_secs(s)?;
                if secs == 0 {
                    bail!("staleAfter must be > 0");
                }
                Ok(Some(secs))
            }
        }
    }

    pub fn effective_interval_secs(&self) -> anyhow::Result<u64> {
        let interval = self.interval_secs()?;
        let jitter = default_max_jitter_secs(interval);
        let stale = self.stale_after_secs()?;
        Ok(schedule::effective_interval_secs(interval, jitter, stale))
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SvcConfig {
    pub server: String,
    #[serde(alias = "serverPublicKey", alias = "server_pubkey")]
    pub server_pubkey: String,
    pub name: String,
    #[serde(default = "default_key_file", alias = "key_file")]
    pub key_file: PathBuf,
    #[serde(default = "default_state_dir", alias = "state_dir")]
    pub state_dir: PathBuf,
    #[serde(default)]
    pub compression: Compression,
    #[serde(default)]
    pub sources: BTreeMap<String, VolumeSource>,
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(i, &c)| match i {
        8 | 13 | 18 | 23 => c == b'-',
        _ => c.is_ascii_hexdigit(),
    })
}

/// Normalizes a Windows volume specifier into canonical mount-root form:
/// - `C:`, `C:\`, `c:/` -> `C:\`
/// - `\\?\Volume{uuid}` or `\\?\Volume{uuid}\` -> `\\?\Volume{lowercase-uuid}\`
pub fn normalize_volume(raw: &str) -> anyhow::Result<String> {
    if raw.is_empty() || raw.contains('\0') {
        bail!("volume path must be non-empty and contain no NUL");
    }
    let bytes = raw.as_bytes();
    if (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/'))
    {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        return Ok(format!("{drive}:\\"));
    }

    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let rest = rest.strip_suffix('\\').unwrap_or(rest);
        if rest.len() == "Volume{".len() + 36 + 1 && rest[..7].eq_ignore_ascii_case("Volume{") && rest.ends_with('}') {
            let uuid = &rest[7..rest.len() - 1];
            if is_uuid(uuid) {
                return Ok(format!(r"\\?\Volume{{{}}}\", uuid.to_ascii_lowercase()));
            }
        }
    }

    bail!("invalid Windows volume {raw:?}: expected drive root (e.g. C:\\) or \\\\?\\Volume{{uuid}}\\")
}

/// Converts a normalized volume root into the Win32 device path passed to `CreateFileW`
/// (`C:\` -> `\\.\C:`, `\\?\Volume{uuid}\` -> `\\?\Volume{uuid}`).
pub fn volume_device_path(volume: &str) -> anyhow::Result<String> {
    let norm = normalize_volume(volume)?;
    if let Some(drive) = volume_drive_letter(&norm) {
        Ok(format!(r"\\.\{drive}:"))
    } else {
        Ok(norm.trim_end_matches('\\').to_string())
    }
}

pub fn volume_drive_letter(normalized_volume: &str) -> Option<char> {
    let b = normalized_volume.as_bytes();
    if b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        Some((b[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Returns `Some(normalized_volume)` when `raw` names a raw Windows volume target
/// (`\\?\Volume{uuid}`, `\\.\X:`, or `X:` / `X:\`), or `None` for ordinary file paths.
pub fn parse_volume_target(raw: &str) -> Option<String> {
    if let Some(rest) = raw.strip_prefix(r"\\.\") {
        let trimmed = rest.strip_suffix(['\\', '/']).unwrap_or(rest);
        let b = trimmed.as_bytes();
        if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return normalize_volume(trimmed).ok();
        }
        return None;
    }
    normalize_volume(raw).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreTargetSpec {
    Volume(String),
    File(PathBuf),
}

/// Classifies `strata restore --to` into a supported raw Windows volume target or an ordinary file,
/// explicitly rejecting unrecognized Win32/NT device namespace paths (`\\.\...`, `\\?\...`, `\??\...`)
/// so targets such as `\\.\PhysicalDrive0` can never fall through to `FileRestoreTarget`.
pub fn parse_restore_target(raw: &str) -> anyhow::Result<RestoreTargetSpec> {
    if raw.is_empty() || raw.contains('\0') {
        bail!("restore target must be non-empty and contain no NUL");
    }
    if let Some(vol) = parse_volume_target(raw) {
        return Ok(RestoreTargetSpec::Volume(vol));
    }
    let norm = raw.replace('/', "\\");
    if norm.starts_with(r"\\.\") || norm.starts_with(r"\\?\") || norm.starts_with(r"\??\") {
        bail!(
            "unrecognized Windows device path {raw:?}: raw restore targets must be a drive root (E:\\), \\\\.\\X:, or \\\\?\\Volume{{uuid}}\\"
        );
    }
    Ok(RestoreTargetSpec::File(PathBuf::from(raw)))
}

fn validate_path(label: &str, p: &Path) -> anyhow::Result<()> {
    let raw = p.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) {
        bail!("{label} must be non-empty and contain no NUL");
    }
    Ok(())
}

pub(crate) fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        crate::win::dpapi::atomic_write_file(path, bytes)
    }
    #[cfg(not(windows))]
    {
        use std::io::Write;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|e| anyhow::anyhow!("getrandom failed: {e}"))?;
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("strata");
        let tmp = parent.join(format!(".{fname}.{}.tmp", hex::encode(rnd)));
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .with_context(|| format!("creating {}", tmp.display()))?;
            if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
                drop(f);
                let _ = std::fs::remove_file(&tmp);
                return Err(e).with_context(|| format!("writing {}", tmp.display()));
            }
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()));
        }
        Ok(())
    }
}

impl SvcConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        check_name("client", &self.name).map_err(anyhow::Error::msg)?;
        if self.server.trim().is_empty()
            || self.server.len() > MAX_SERVER_LEN
            || self.server.contains('\0')
            || self.server.chars().any(char::is_whitespace)
        {
            bail!("invalid server address {:?}", self.server);
        }
        Ed25519PublicKey::parse(&self.server_pubkey).map_err(|e| anyhow::anyhow!("bad serverPubkey: {e}"))?;
        validate_path("keyFile", &self.key_file)?;
        validate_path("stateDir", &self.state_dir)?;

        let mut seen_volumes = BTreeSet::new();
        for (name, src) in &self.sources {
            check_name("source", name).map_err(anyhow::Error::msg)?;
            let norm = normalize_volume(&src.volume).with_context(|| format!("source {name}"))?;
            if !seen_volumes.insert(norm.clone()) {
                bail!("duplicate volume {norm:?} in source {name}");
            }
            src.interval_secs().with_context(|| format!("source {name}: invalid interval"))?;
            src.stale_after_secs().with_context(|| format!("source {name}: invalid staleAfter"))?;
            if let Some(bs) = src.block_size
                && bs != DEFAULT_BLOCK_SIZE
                && bs != MAX_BLOCK_SIZE
            {
                bail!("source {name}: blockSize must be {DEFAULT_BLOCK_SIZE} or {MAX_BLOCK_SIZE}, got {bs}");
            }
            for glob in &src.exclude_globs {
                if glob.trim().is_empty() || glob.contains('\0') {
                    bail!("source {name}: invalid excludeGlob {glob:?}");
                }
            }
        }
        Ok(())
    }

    pub fn server_pubkey(&self) -> anyhow::Result<Ed25519PublicKey> {
        Ed25519PublicKey::parse(&self.server_pubkey).map_err(anyhow::Error::msg)
    }

    pub fn source(&self, name: &str) -> anyhow::Result<&VolumeSource> {
        self.sources.get(name).with_context(|| format!("no source {name:?} in service config"))
    }

    pub fn save_atomic(&self, path: &Path) -> anyhow::Result<()> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self).context("serializing service config")?;
        bytes.push(b'\n');
        atomic_write_bytes(path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::crypto::Ed25519Seed;

    #[test]
    fn volume_normalization_and_validation() {
        assert_eq!(normalize_volume("c:").unwrap(), r"C:\");
        assert_eq!(normalize_volume(r"C:\").unwrap(), r"C:\");
        assert_eq!(normalize_volume("d:/").unwrap(), r"D:\");
        assert_eq!(volume_device_path("c:").unwrap(), r"\\.\C:");
        assert_eq!(volume_drive_letter(r"C:\"), Some('C'));

        let guid = r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}";
        let norm = normalize_volume(guid).unwrap();
        assert_eq!(norm, r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}\");
        assert_eq!(volume_device_path(&norm).unwrap(), r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}");
        assert_eq!(volume_drive_letter(&norm), None);

        assert!(normalize_volume(r"C:\Windows").is_err());
        assert!(normalize_volume(r"\\server\share").is_err());
        assert!(normalize_volume(r"\\?\Volume{not-a-guid}\").is_err());
        assert!(normalize_volume("").is_err());

        assert_eq!(parse_volume_target(r"E:\").as_deref(), Some(r"E:\"));
        assert_eq!(parse_volume_target(r"\\.\e:").as_deref(), Some(r"E:\"));
        assert_eq!(parse_volume_target(guid).as_deref(), Some(norm.as_str()));
        assert_eq!(parse_volume_target(r"C:\restore\disk.img"), None);
        assert_eq!(parse_volume_target(r"\\.\PhysicalDrive0"), None);

        assert_eq!(parse_restore_target(r"E:\").unwrap(), RestoreTargetSpec::Volume(r"E:\".into()));
        assert_eq!(parse_restore_target(r"\\.\e:").unwrap(), RestoreTargetSpec::Volume(r"E:\".into()));
        assert_eq!(parse_restore_target(guid).unwrap(), RestoreTargetSpec::Volume(norm));
        assert_eq!(
            parse_restore_target(r"C:\restore\disk.img").unwrap(),
            RestoreTargetSpec::File(PathBuf::from(r"C:\restore\disk.img"))
        );
        assert!(parse_restore_target(r"\\.\PhysicalDrive0").is_err());
        assert!(parse_restore_target(r"//./PhysicalDrive0").is_err());
        assert!(parse_restore_target(r"\\?\GLOBALROOT\Device\Harddisk0\DR0").is_err());
        assert!(parse_restore_target(r"\\?\Volume{not-a-guid}\").is_err());
        assert!(parse_restore_target(r"\??\PhysicalDrive0").is_err());
    }

    #[test]
    fn config_defaults_and_rejections() {
        let spk = Ed25519Seed::generate().public_key().encode();
        let cfg: SvcConfig = serde_json::from_value(serde_json::json!({
            "server": "backup.lan:7420",
            "serverPubkey": spk,
            "name": "win11-box",
            "sources": {
                "sys": { "volume": "c:", "interval": "15m" },
                "data": {
                    "volume": r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
                    "interval": "daily",
                    "staleAfter": "36h",
                    "blockSize": 131072,
                    "excludeGlobs": [r"Temp\*"]
                }
            }
        }))
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.key_file, PathBuf::from(DEFAULT_KEY_FILE));
        assert_eq!(cfg.state_dir, PathBuf::from(DEFAULT_STATE_DIR));
        assert_eq!(cfg.compression, Compression::Fast);
        assert_eq!(cfg.sources["sys"].resolved_block_size(), 65_536);
        assert_eq!(cfg.sources["data"].resolved_block_size(), 131_072);

        // Duplicate normalized volume rejected.
        let mut dup = cfg.clone();
        dup.sources.insert(
            "sys2".into(),
            VolumeSource {
                volume: r"C:\".into(),
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        assert!(dup.validate().is_err());

        // Short interval (<60s), bad block size, empty server, bad pubkey, bad source name rejected.
        let mut bad = cfg.clone();
        bad.sources.get_mut("sys").unwrap().interval = "30s".into();
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.sources.get_mut("sys").unwrap().block_size = Some(4096);
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.server = "".into();
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.server_pubkey = "ed25519:deadbeef".into();
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.sources.insert(
            "_bad".into(),
            VolumeSource {
                volume: r"E:\".into(),
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        assert!(bad.validate().is_err());
    }
}
