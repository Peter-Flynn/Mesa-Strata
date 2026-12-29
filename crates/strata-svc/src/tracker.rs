//! Persisted CBT cursor state (`PersistedCbtState`) and per-backup block change plan (`ChangeMap`).

use serde::{Deserialize, Serialize};

use crate::bitmap::BlockMask;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedCbtState {
    pub continuity_id: [u8; 16],
    pub server_gen: u64,
    #[serde(default)]
    pub head_snapshot: Option<String>,
    #[serde(default)]
    pub next_epoch_id: u64,
    pub has_exclusions: bool,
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
