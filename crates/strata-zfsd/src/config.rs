use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::Deserialize;
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed};
use strata_proto::names::check_name;
use zeroize::Zeroizing;

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    pub keep: u32,
    pub dailies: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Retention { keep: 30, dailies: 14 }
    }
}

#[derive(Deserialize, Debug, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BlockSourceOpts {
    pub recordsize: Option<u32>,
    #[serde(default)]
    pub dedup: bool,
}

impl BlockSourceOpts {
    pub fn resolved_recordsize(&self) -> u32 {
        self.recordsize.unwrap_or(65_536)
    }

    pub fn zfs_recordsize(&self) -> &'static str {
        match self.resolved_recordsize() {
            131_072 => "128K",
            _ => "64K",
        }
    }
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ClientConfig {
    #[serde(default)]
    pub public_keys: Vec<String>,
    #[serde(default)]
    pub recovery_public_keys: Vec<String>,
    pub quota: Option<String>,
    pub keep: Option<u32>,
    pub dailies: Option<u32>,
    #[serde(default)]
    pub allow_raw: Vec<String>,
    #[serde(default)]
    pub block_sources: BTreeMap<String, BlockSourceOpts>,
}

#[derive(Debug, Clone)]
pub struct ClientKeys {
    pub read_write: Vec<Ed25519PublicKey>,
    pub recovery: Vec<Ed25519PublicKey>,
}

fn default_max_sessions() -> usize {
    4
}

fn default_server_dir() -> PathBuf {
    PathBuf::from("/var/lib/strata/server")
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ServerConfig {
    pub pool: String,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    #[serde(default)]
    pub defaults: Retention,
    pub quota: Option<String>,
    #[serde(default)]
    pub clients: BTreeMap<String, ClientConfig>,
    #[serde(default = "default_server_dir")]
    pub server_dir: PathBuf,
    pub server_key_file: Option<PathBuf>,
    pub socket: Option<PathBuf>,
    pub admin_socket: Option<PathBuf>,
    pub mountd_socket: Option<PathBuf>,
}

impl ServerConfig {
    pub fn load(path: &Path) -> anyhow::Result<ServerConfig> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: ServerConfig = serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if !strata_zfs::valid_pool_name(&self.pool) {
            bail!("invalid pool {:?}", self.pool);
        }
        if self.max_sessions == 0 {
            bail!("maxSessions must be at least 1");
        }
        for (name, c) in &self.clients {
            check_name("client", name).map_err(anyhow::Error::msg)?;
            if c.public_keys.is_empty() && c.recovery_public_keys.is_empty() {
                bail!("client {name} needs at least one publicKeys or recoveryPublicKeys entry");
            }
            for k in &c.public_keys {
                Ed25519PublicKey::parse(k).map_err(|e| anyhow::anyhow!("client {name}: bad publicKeys entry: {e}"))?;
            }
            for k in &c.recovery_public_keys {
                Ed25519PublicKey::parse(k)
                    .map_err(|e| anyhow::anyhow!("client {name}: bad recoveryPublicKeys entry: {e}"))?;
            }
            for s in &c.allow_raw {
                check_name("source", s).map_err(anyhow::Error::msg)?;
            }
            for (s, opts) in &c.block_sources {
                check_name("source", s).map_err(anyhow::Error::msg)?;
                if let Some(rs) = opts.recordsize
                    && rs != 65_536
                    && rs != 131_072
                {
                    bail!("client {name}: blockSources.{s}.recordsize must be 65536 or 131072, got {rs}");
                }
            }
        }
        Ok(())
    }

    pub fn allows_raw(&self, client: &str, source: &str) -> bool {
        self.clients.get(client).is_some_and(|c| c.allow_raw.iter().any(|s| s == source))
    }

    pub fn block_source_opts(&self, client: &str, source: &str) -> BlockSourceOpts {
        self.clients.get(client).and_then(|c| c.block_sources.get(source)).cloned().unwrap_or_default()
    }

    pub fn root(&self) -> String {
        format!("{}/strata", self.pool)
    }

    pub fn clones_root(&self) -> String {
        format!("{}/strata/_clones", self.pool)
    }

    pub fn client_ds(&self, client: &str) -> String {
        format!("{}/strata/{client}/ds", self.pool)
    }

    pub fn client_blk(&self, client: &str) -> String {
        format!("{}/strata/{client}/blk", self.pool)
    }

    pub fn retention(&self, client: &str) -> Retention {
        let c = self.clients.get(client);
        Retention {
            keep: c.and_then(|c| c.keep).unwrap_or(self.defaults.keep).max(1),
            dailies: c.and_then(|c| c.dailies).unwrap_or(self.defaults.dailies),
        }
    }

    pub fn server_key_path(&self) -> PathBuf {
        self.server_key_file.clone().unwrap_or_else(|| self.server_dir.join("server.key"))
    }

    pub fn server_pub_path(&self) -> PathBuf {
        self.server_dir.join("server.pub")
    }

    pub fn resolved_admin_socket(&self) -> PathBuf {
        self.admin_socket
            .clone()
            .or_else(|| self.socket.as_ref().map(|s| s.with_file_name("admin.sock")))
            .unwrap_or_else(|| PathBuf::from("/run/strata/admin.sock"))
    }

    pub fn resolved_mountd_socket(&self) -> PathBuf {
        self.mountd_socket.clone().unwrap_or_else(|| PathBuf::from("/run/strata/mountd.sock"))
    }

    pub fn read_server_key(&self) -> anyhow::Result<Ed25519Seed> {
        let p = self.server_key_path();
        let text = Zeroizing::new(
            std::fs::read_to_string(&p).with_context(|| format!("reading {} (has strata-init run?)", p.display()))?,
        );
        Ed25519Seed::parse(&text).map_err(anyhow::Error::msg)
    }

    pub fn client_keys(&self) -> anyhow::Result<BTreeMap<String, ClientKeys>> {
        let mut out = BTreeMap::new();
        for (name, c) in &self.clients {
            let read_write = c
                .public_keys
                .iter()
                .map(|k| Ed25519PublicKey::parse(k).map_err(anyhow::Error::msg))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let recovery = c
                .recovery_public_keys
                .iter()
                .map(|k| Ed25519PublicKey::parse(k).map_err(anyhow::Error::msg))
                .collect::<anyhow::Result<Vec<_>>>()?;
            out.insert(name.clone(), ClientKeys { read_write, recovery });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rules() {
        let pk = Ed25519Seed::generate().public_key().encode();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "clients": {"nas": {"publicKeys": [pk]}}
        }))
        .unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.retention("nas"), Retention { keep: 30, dailies: 14 });
        assert_eq!(cfg.resolved_mountd_socket(), Path::new("/run/strata/mountd.sock"));

        let no_keys: ServerConfig = serde_json::from_str(r#"{"pool":"tank","clients":{"nas":{}}}"#).unwrap();
        assert!(no_keys.validate().is_err());

        let bad_name: ServerConfig =
            serde_json::from_value(serde_json::json!({"pool": "tank", "clients": {"_server": {"publicKeys": [pk]}}}))
                .unwrap();
        assert!(bad_name.validate().is_err());

        assert!(
            serde_json::from_str::<ServerConfig>(
                r#"{"pool":"tank","clients":{"nas":{"insecure":true,"allowFrom":["10.0.0.1"]}}}"#
            )
            .is_err(),
            "insecure/allowFrom fields must be rejected"
        );

        let with_blk: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "clients": {"nas": {
                "publicKeys": [pk],
                "blockSources": {
                    "win-c": {"recordsize": 131072, "dedup": true}
                }
            }}
        }))
        .unwrap();
        with_blk.validate().unwrap();
        assert_eq!(
            with_blk.block_source_opts("nas", "win-c"),
            BlockSourceOpts { recordsize: Some(131072), dedup: true }
        );
        assert_eq!(with_blk.block_source_opts("nas", "win-c").zfs_recordsize(), "128K");
        assert_eq!(with_blk.block_source_opts("nas", "other").resolved_recordsize(), 65536);
        assert_eq!(with_blk.block_source_opts("nas", "other").zfs_recordsize(), "64K");

        let bad_rs: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "clients": {"nas": {
                "publicKeys": [pk],
                "blockSources": {"win-c": {"recordsize": 4096}}
            }}
        }))
        .unwrap();
        assert!(bad_rs.validate().is_err());

        for bad_pool in ["", "1", "mirror", "raidz", "draid", "tank\"q", "tank\nnl"] {
            let bad_cfg: ServerConfig = serde_json::from_value(serde_json::json!({
                "pool": bad_pool,
                "clients": {}
            }))
            .unwrap();
            assert!(bad_cfg.validate().is_err(), "should reject pool {bad_pool:?}");
        }
    }
}
