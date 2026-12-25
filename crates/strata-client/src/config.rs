use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken};
use strata_proto::local::ADDR_MAX;
use strata_proto::names::check_name;
use strata_proto::session::Compression;

pub fn valid_dataset_name(ds: &str) -> bool {
    !ds.is_empty()
        && !ds.starts_with('-')
        && !ds.contains(['@', '#', '\0'])
        && !ds.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[derive(Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum DurationSpec {
    Secs(u64),
    Text(String),
}

impl DurationSpec {
    pub fn secs(&self) -> Option<u64> {
        match self {
            DurationSpec::Secs(n) => Some(*n),
            DurationSpec::Text(s) => strata_proto::names::parse_duration_secs(s).ok(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTarget<'a> {
    Dataset(&'a str),
    File(&'a Path),
    Device(&'a Path),
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceConfig {
    pub dataset: Option<String>,
    pub file: Option<PathBuf>,
    pub device: Option<PathBuf>,
    pub interval: Option<String>,
    #[serde(default)]
    pub randomized_delay_sec: Option<DurationSpec>,
    #[serde(default)]
    pub stale_after: Option<DurationSpec>,
    #[serde(default = "yes")]
    pub create_snapshots: bool,
    pub snapshot_pattern: Option<String>,
    #[serde(default)]
    pub raw: bool,
}

impl SourceConfig {
    pub fn target(&self) -> anyhow::Result<SourceTarget<'_>> {
        match (self.dataset.as_deref(), self.file.as_deref(), self.device.as_deref()) {
            (Some(ds), None, None) => Ok(SourceTarget::Dataset(ds)),
            (None, Some(f), None) => Ok(SourceTarget::File(f)),
            (None, None, Some(d)) => Ok(SourceTarget::Device(d)),
            _ => bail!("source must set exactly one of dataset, file, or device"),
        }
    }

    pub fn is_block(&self) -> bool {
        self.file.is_some() || self.device.is_some()
    }
}

fn yes() -> bool {
    true
}

fn default_net_socket() -> PathBuf {
    PathBuf::from("/run/strata/client-net.sock")
}

pub const DEFAULT_OPEN_SOCKET: &str = "/run/strata/open.sock";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/strata-client";

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ClientConfig {
    pub server: String,
    pub server_public_key: String,
    pub name: String,
    pub key_file: Option<PathBuf>,
    #[serde(default)]
    pub compression: Compression,
    #[serde(default = "default_net_socket")]
    pub net_socket: PathBuf,
    #[serde(default)]
    pub open_helper_socket: Option<PathBuf>,
    #[serde(default)]
    pub state_dir: Option<PathBuf>,
    #[serde(default)]
    pub sources: BTreeMap<String, SourceConfig>,
}

fn validate_abs_path(name: &str, kind: &str, p: &Path) -> anyhow::Result<()> {
    let raw = p.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) || !p.is_absolute() {
        bail!("source {name}: {kind} path {:?} must be a non-empty absolute path", p);
    }
    Ok(())
}

impl ClientConfig {
    pub fn load(path: &Path) -> anyhow::Result<ClientConfig> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let c: ClientConfig = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        check_name("client", &self.name).map_err(anyhow::Error::msg)?;
        if self.server.is_empty() || self.server.len() > ADDR_MAX || self.server.contains('\0') {
            bail!("invalid server address {:?}", self.server);
        }
        Ed25519PublicKey::parse(&self.server_public_key).map_err(|e| anyhow::anyhow!("bad serverPublicKey: {e}"))?;
        for (name, s) in &self.sources {
            check_name("source", name).map_err(anyhow::Error::msg)?;
            let count =
                usize::from(s.dataset.is_some()) + usize::from(s.file.is_some()) + usize::from(s.device.is_some());
            if count != 1 {
                bail!("source {name}: must set exactly one of dataset, file, or device");
            }
            if let Some(ds) = &s.dataset {
                if !valid_dataset_name(ds) {
                    bail!("source {name}: invalid dataset {ds:?}");
                }
                if s.create_snapshots {
                    if s.snapshot_pattern.is_some() {
                        bail!("source {name}: snapshotPattern cannot be set when createSnapshots = true");
                    }
                } else if s.snapshot_pattern.as_deref().is_none_or(str::is_empty) {
                    bail!("source {name}: createSnapshots = false needs a non-empty snapshotPattern");
                }
            } else {
                if let Some(f) = &s.file {
                    validate_abs_path(name, "file", f)?;
                }
                if let Some(d) = &s.device {
                    validate_abs_path(name, "device", d)?;
                }
                if s.raw {
                    bail!("source {name}: raw = true is only valid for dataset sources");
                }
                if !s.create_snapshots {
                    bail!("source {name}: createSnapshots = false is only valid for dataset sources");
                }
                if s.snapshot_pattern.is_some() {
                    bail!("source {name}: snapshotPattern is only valid for dataset sources");
                }
            }
            if let Some(d) = &s.randomized_delay_sec
                && d.secs().is_none()
            {
                bail!("source {name}: invalid randomizedDelaySec {d:?}");
            }
            if let Some(sa) = &s.stale_after
                && sa.secs().is_none_or(|v| v == 0)
            {
                bail!("source {name}: invalid staleAfter {sa:?}");
            }
        }
        Ok(())
    }

    pub fn resolved_state_dir(&self) -> PathBuf {
        self.state_dir.clone().unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR))
    }

    pub fn open_client(&self) -> crate::open_helper::OpenClient {
        if let Some(p) = &self.open_helper_socket {
            return crate::open_helper::OpenClient::Socket(p.clone());
        }
        let default_sock = PathBuf::from(DEFAULT_OPEN_SOCKET);
        if default_sock.exists() {
            crate::open_helper::OpenClient::Socket(default_sock)
        } else {
            crate::open_helper::OpenClient::Direct
        }
    }

    pub fn server_pubkey(&self) -> anyhow::Result<Ed25519PublicKey> {
        Ed25519PublicKey::parse(&self.server_public_key).map_err(anyhow::Error::msg)
    }

    pub fn source(&self, name: &str) -> anyhow::Result<&SourceConfig> {
        self.sources.get(name).with_context(|| format!("no source {name:?} in the client config"))
    }

    pub fn read_seed(
        &self,
        creds_dir: Option<&Path>,
        key_file_override: Option<&Path>,
        restore_token: Option<&str>,
    ) -> anyhow::Result<Ed25519Seed> {
        if let Some(tok) = restore_token {
            let parsed = RestoreToken::parse_cli_arg(tok).map_err(anyhow::Error::msg)?;
            return Ok(parsed.derive_seed());
        }
        let path = if let Some(p) = key_file_override {
            p.to_path_buf()
        } else if let Some(d) = creds_dir
            && d.join("key").exists()
        {
            d.join("key")
        } else if let Some(p) = &self.key_file {
            p.clone()
        } else {
            bail!("no client key provided (set keyFile, --key-file, or --restore-token)");
        };
        Ed25519Seed::read_file(&path).with_context(|| format!("reading {}", path.display()))
    }
}

pub fn glob(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.as_bytes(), name.as_bytes());
    let (mut pi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ni));
            pi += 1;
        } else if pi < p.len() && p[pi] == n[ni] {
            pi += 1;
            ni += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(glob("autosnap_*_hourly", "autosnap_2026-11-17_13:00:00_hourly"));
        assert!(!glob("autosnap_*_hourly", "autosnap_2026-11-17_daily"));
        assert!(glob("*", "x"));
        assert!(glob("a*b*c", "aXbYc"));
        assert!(!glob("a*b*c", "aXbY"));
    }

    #[test]
    fn config_rules() {
        let spk = Ed25519Seed::generate().public_key().encode();
        let c: ClientConfig = serde_json::from_value(serde_json::json!({
            "server": "b:7420",
            "serverPublicKey": spk,
            "name": "nas2",
            "keyFile": "/run/secrets/nas2.key",
            "sources": {"home": {"dataset": "rpool/home"}}
        }))
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.compression, Compression::Fast);
        assert!(c.sources["home"].create_snapshots);

        assert!(
            serde_json::from_value::<ClientConfig>(serde_json::json!({
                "server": "b:7420",
                "serverPubkey": spk,
                "name": "nas2",
                "sources": {}
            }))
            .is_err(),
            "removed serverPubkey alias must be rejected"
        );

        assert!(
            serde_json::from_value::<ClientConfig>(serde_json::json!({
                "server": "",
                "serverPublicKey": spk,
                "name": "nas2",
                "sources": {}
            }))
            .unwrap()
            .validate()
            .is_err()
        );
        assert!(
            serde_json::from_value::<ClientConfig>(serde_json::json!({
                "server": "b:7420\0x",
                "serverPublicKey": spk,
                "name": "nas2",
                "sources": {}
            }))
            .unwrap()
            .validate()
            .is_err()
        );

        assert!(
            serde_json::from_value::<ClientConfig>(serde_json::json!({
                "server": "b:7420",
                "serverPublicKey": spk,
                "name": "nas2",
                "insecure": true
            }))
            .is_err(),
            "insecure mode must be rejected"
        );

        let check_src = |src: serde_json::Value| {
            serde_json::from_value::<ClientConfig>(serde_json::json!({
                "server": "b:7420",
                "serverPublicKey": spk,
                "name": "nas2",
                "sources": {"home": src}
            }))
            .unwrap()
            .validate()
        };
        assert!(check_src(serde_json::json!({"dataset": "-rpool/home"})).is_err());
        assert!(check_src(serde_json::json!({"dataset": "rpool/home bad"})).is_err());
        assert!(check_src(serde_json::json!({"dataset": "rpool/home\n"})).is_err());
        assert!(check_src(serde_json::json!({"dataset": "rpool/home@s1"})).is_err());
        assert!(check_src(serde_json::json!({"dataset": "rpool/home#bm"})).is_err());
        assert!(check_src(serde_json::json!({"dataset": "rpool/home", "snapshotPattern": "a*"})).is_err());
        assert!(
            check_src(serde_json::json!({"dataset": "rpool/home", "createSnapshots": false, "snapshotPattern": ""}))
                .is_err()
        );
        assert!(
            check_src(serde_json::json!({
                "dataset": "rpool/home",
                "createSnapshots": false,
                "snapshotPattern": "autosnap_*",
                "randomizedDelaySec": "5min",
                "staleAfter": "12h"
            }))
            .is_ok()
        );
        assert!(check_src(serde_json::json!({"file": "/vms/win11.img"})).is_ok());
        assert!(check_src(serde_json::json!({"device": "/dev/disk/by-partlabel/ESP"})).is_ok());
        assert!(check_src(serde_json::json!({})).is_err());
        assert!(check_src(serde_json::json!({"dataset": "rpool/home", "file": "/vms/a.img"})).is_err());
        assert!(check_src(serde_json::json!({"file": "/vms/a.img", "device": "/dev/sda1"})).is_err());
        assert!(check_src(serde_json::json!({"file": "relative/a.img"})).is_err());
        assert!(check_src(serde_json::json!({"file": "/vms/a.img", "raw": true})).is_err());
        assert!(check_src(serde_json::json!({"file": "/vms/a.img", "createSnapshots": false})).is_err());
        assert!(check_src(serde_json::json!({"device": "/dev/sda1", "snapshotPattern": "a*"})).is_err());
        assert!(check_src(serde_json::json!({"device": "/dev/sda1", "raw": true})).is_err());
    }
}
