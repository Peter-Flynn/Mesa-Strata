//! Change-tracking abstraction decoupling the M3 VSS allocated-cluster baseline engine from
//! the M4 `strata-drv` kernel CBT driver (`IOCTL_STRATA_*`).

use serde::{Deserialize, Serialize};

use crate::bitmap::BlockMask;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackMode {
    FullAllocated,
    Incremental,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmedEpoch {
    pub epoch_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeMap {
    pub dirty_blocks: BlockMask,
    pub allocated_blocks: Option<BlockMask>,
    pub trim_blocks: Option<BlockMask>,
    pub full_resync: bool,
}

impl ChangeMap {
    pub fn into_allocated(self) -> BlockMask {
        self.allocated_blocks.unwrap_or(self.dirty_blocks)
    }
}

pub trait ChangeTracker {
    fn prepare_volume(&mut self, volume: &str, block_size: u32) -> anyhow::Result<TrackMode>;
    fn arm_snapshot(&mut self, volume: &str) -> anyhow::Result<ArmedEpoch>;
    fn dirty_bitmap(
        &mut self,
        volume: &str,
        epoch: ArmedEpoch,
        logical_size: u64,
        allocated: BlockMask,
    ) -> anyhow::Result<ChangeMap>;
    fn ack_commit(&mut self, volume: &str, epoch: ArmedEpoch) -> anyhow::Result<()>;
    fn abort_snapshot(&mut self, _volume: &str, _epoch: ArmedEpoch) {}
    fn expected_cbt_state(&self) -> Option<&PersistedCbtState> {
        None
    }
    fn cbt_cursor(&self, _committed_server_gen: u64, _committed_snapshot: &str) -> Option<PersistedCbtState> {
        None
    }
    fn aborted_next_epoch_id(&self) -> Option<u64> {
        None
    }
}

/// Baseline tracker: always performs full allocated-cluster VSS + XXH3-128 checksum resync.
#[derive(Debug, Default)]
pub struct FullAllocatedTracker;

impl ChangeTracker for FullAllocatedTracker {
    fn prepare_volume(&mut self, _volume: &str, _block_size: u32) -> anyhow::Result<TrackMode> {
        Ok(TrackMode::FullAllocated)
    }

    fn arm_snapshot(&mut self, _volume: &str) -> anyhow::Result<ArmedEpoch> {
        Ok(ArmedEpoch { epoch_id: 0 })
    }

    fn dirty_bitmap(
        &mut self,
        _volume: &str,
        _epoch: ArmedEpoch,
        _logical_size: u64,
        allocated: BlockMask,
    ) -> anyhow::Result<ChangeMap> {
        Ok(ChangeMap { dirty_blocks: allocated, allocated_blocks: None, trim_blocks: None, full_resync: true })
    }

    fn ack_commit(&mut self, _volume: &str, _epoch: ArmedEpoch) -> anyhow::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_allocated_tracker_flow() {
        let mut tracker = FullAllocatedTracker;
        let bs = 65_536u32;
        let logical_size = 64 * 4_096 + 512;

        assert_eq!(tracker.prepare_volume(r"C:\", bs).unwrap(), TrackMode::FullAllocated);
        let epoch = tracker.arm_snapshot(r"C:\").unwrap();
        let allocated = BlockMask::from_ntfs_volume_bitmap(&[0x01], 0, 4_096, 64, logical_size, bs);
        let map = tracker.dirty_bitmap(r"C:\", epoch, logical_size, allocated).unwrap();
        assert!(map.full_resync);
        assert!(map.allocated_blocks.is_none());
        assert!(map.trim_blocks.is_none());
        assert_eq!(map.dirty_blocks.iter_set().collect::<Vec<_>>(), vec![0, 4]);
        tracker.ack_commit(r"C:\", epoch).unwrap();
        assert_eq!(tracker.expected_cbt_state(), None);
        assert_eq!(tracker.cbt_cursor(1, "strata-20261220T000000Z-g1"), None);
        assert_eq!(tracker.aborted_next_epoch_id(), None);
    }
}
