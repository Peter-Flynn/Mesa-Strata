//! Persisted CBT cursor state (`PersistedCbtState`) and per-backup block change plan (`ChangeMap`).

use serde::{Deserialize, Serialize};

use crate::bitmap::BlockMask;
use crate::cbt_ioctl::format_boot_id;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedCbtState {
    pub boot_id: [u8; 16],
    pub volume_instance_id: u64,
    pub server_gen: u64,
    #[serde(default)]
    pub head_snapshot: Option<String>,
    #[serde(default)]
    pub next_epoch_id: u64,
}

impl PersistedCbtState {
    pub fn mismatch_reason(&self, boot_id: [u8; 16], instance_id: u64, epoch_id: u64) -> Option<String> {
        if self.boot_id != boot_id {
            Some(format!("BootId changed ({} -> {})", format_boot_id(&self.boot_id), format_boot_id(&boot_id)))
        } else if self.volume_instance_id != instance_id {
            Some(format!("VolumeInstanceId changed ({} -> {instance_id})", self.volume_instance_id))
        } else if self.next_epoch_id != epoch_id {
            Some(format!("CBT epoch discontinuity (expected {}, driver at {epoch_id})", self.next_epoch_id))
        } else if self.server_gen == 0 {
            Some("persisted CBT server_gen is 0".into())
        } else if self.head_snapshot.as_deref().is_none_or(str::is_empty) {
            Some("persisted CBT head_snapshot is missing".into())
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeMap {
    pub dirty_blocks: BlockMask,
    pub allocated_blocks: Option<BlockMask>,
    pub full_resync: bool,
}

impl ChangeMap {
    pub fn into_allocated(self) -> BlockMask {
        self.allocated_blocks.unwrap_or(self.dirty_blocks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_cbt_mismatch_checks() {
        let base = PersistedCbtState {
            boot_id: [0xAA; 16],
            volume_instance_id: 3,
            server_gen: 2,
            head_snapshot: Some("strata-20261220T000000Z-g2".into()),
            next_epoch_id: 5,
        };
        assert_eq!(base.mismatch_reason([0xAA; 16], 3, 5), None);
        assert!(base.mismatch_reason([0xBB; 16], 3, 5).is_some());
        assert!(base.mismatch_reason([0xAA; 16], 4, 5).is_some());
        assert!(base.mismatch_reason([0xAA; 16], 3, 6).is_some());
        let empty_head = PersistedCbtState { head_snapshot: Some(String::new()), ..base.clone() };
        assert!(empty_head.mismatch_reason([0xAA; 16], 3, 5).is_some());
        let zero_gen = PersistedCbtState { server_gen: 0, ..base };
        assert!(zero_gen.mismatch_reason([0xAA; 16], 3, 5).is_some());
    }
}
