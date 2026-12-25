// SPDX-License-Identifier: CC0-1.0

//! Canonical non-secret `recovery.json` schema shared by `strata-svc` (`export-recovery`)
//! and `strata-restore` (WinRE / live ISO bare-metal restore).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, ensure};
use serde::{Deserialize, Serialize};
use strata_proto::crypto::Ed25519PublicKey;
use strata_proto::names::check_name;

pub const RECOVERY_JSON_NAME: &str = "recovery.json";
pub const MAX_RECOVERY_CONFIG_BYTES: usize = 64 * 1024;

/// Non-secret recovery metadata (`deny_unknown_fields`, `camelCase`: `server`, `serverPubkey`,
/// `client`). Never includes any private key material or restore tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecoveryConfig {
    pub server: String,
    pub server_pubkey: String,
    pub client: String,
}

impl RecoveryConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            !self.server.trim().is_empty()
                && !self.server.contains('\0')
                && !self.server.chars().any(char::is_whitespace),
            "invalid recovery.json \"server\" address {:?}",
            self.server
        );
        Ed25519PublicKey::parse(&self.server_pubkey)
            .map_err(|e| anyhow::anyhow!("invalid recovery.json \"serverPubkey\": {e}"))?;
        check_name("client", &self.client).map_err(|e| anyhow::anyhow!("invalid recovery.json \"client\": {e}"))?;
        Ok(())
    }

    pub fn parse_json(raw: &str) -> anyhow::Result<Self> {
        Self::from_json_bytes(raw.as_bytes())
    }

    pub fn from_json_bytes(raw: &[u8]) -> anyhow::Result<Self> {
        ensure!(
            raw.len() <= MAX_RECOVERY_CONFIG_BYTES,
            "recovery.json ({} bytes) exceeds {MAX_RECOVERY_CONFIG_BYTES} bytes",
            raw.len()
        );
        let cfg: Self = serde_json::from_slice(raw).context("parsing recovery.json")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_json_pretty(&self) -> anyhow::Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = serde_json::to_vec_pretty(self).context("serializing recovery.json")?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let file = File::open(path).with_context(|| format!("opening recovery config {}", path.display()))?;
        let mut buf = Vec::new();
        file.take((MAX_RECOVERY_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .with_context(|| format!("reading recovery config {}", path.display()))?;
        ensure!(
            buf.len() <= MAX_RECOVERY_CONFIG_BYTES,
            "recovery config {} exceeds {MAX_RECOVERY_CONFIG_BYTES} bytes",
            path.display()
        );
        Self::from_json_bytes(&buf).with_context(|| format!("validating recovery config {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::crypto::Ed25519Seed;

    #[test]
    fn recovery_config_roundtrip_and_strict_validation() {
        let pk = Ed25519Seed::generate().public_key().encode();
        let cfg =
            RecoveryConfig { server: "backup.lan:7420".into(), server_pubkey: pk.clone(), client: "win11".into() };
        let bytes = cfg.to_json_pretty().unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("\"serverPubkey\""));
        assert!(text.ends_with('\n'));
        assert_eq!(RecoveryConfig::from_json_bytes(&bytes).unwrap(), cfg);

        // Unknown / secret fields must be rejected.
        let with_secret =
            format!(r#"{{"server":"backup.lan:7420","serverPubkey":"{pk}","client":"win11","restoreToken":"abc"}}"#);
        assert!(RecoveryConfig::parse_json(&with_secret).is_err());

        // Whitespace, NUL, and empty server addresses must be rejected.
        for bad_server in ["", "   ", "backup.lan:7420 extra", "backup.lan:7420\n", "backup.lan\0:7420"] {
            let bad = RecoveryConfig { server: bad_server.into(), server_pubkey: pk.clone(), client: "win11".into() };
            assert!(bad.validate().is_err(), "expected validation failure for {bad_server:?}");
        }

        // Bad pubkey and bad client name must fail.
        assert!(
            RecoveryConfig::parse_json(r#"{"server":"backup.lan:7420","serverPubkey":"bad","client":"win11"}"#)
                .is_err()
        );
        assert!(
            RecoveryConfig::parse_json(&format!(
                r#"{{"server":"backup.lan:7420","serverPubkey":"{pk}","client":"_bad"}}"#
            ))
            .is_err()
        );
    }
}
