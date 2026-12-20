//! Change-tracking abstraction decoupling the M3 VSS allocated-cluster baseline engine from
//! the M4 `strata-drv` kernel CBT driver (`IOCTL_STRATA_*`).

use crate::bitmap::BlockMask;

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
    pub trim_blocks: Option<BlockMask>,
    pub full_resync: bool,
}

pub trait ChangeTracker {
    fn prepare_volume(&mut self, volume: &str, logical_size: u64, block_size: u32) -> anyhow::Result<TrackMode>;
    fn arm_snapshot(&mut self, volume: &str) -> anyhow::Result<ArmedEpoch>;
    fn dirty_bitmap(&mut self, volume: &str, epoch: ArmedEpoch, allocated: BlockMask) -> anyhow::Result<ChangeMap>;
    fn ack_commit(&mut self, volume: &str, epoch: ArmedEpoch) -> anyhow::Result<()>;
}

/// M3 baseline tracker: always performs full allocated-cluster VSS + XXH3-128 checksum resync.
#[derive(Debug, Default)]
pub struct FullAllocatedTracker;

impl FullAllocatedTracker {
    pub fn change_map_from_ntfs_bitmap(
        bitmap_bytes: &[u8],
        start_lcn: u64,
        cluster_bytes: u64,
        total_clusters: u64,
        logical_size: u64,
        block_size: u32,
    ) -> ChangeMap {
        let dirty_blocks = BlockMask::from_ntfs_volume_bitmap(
            bitmap_bytes,
            start_lcn,
            cluster_bytes,
            total_clusters,
            logical_size,
            block_size,
        );
        ChangeMap { dirty_blocks, trim_blocks: None, full_resync: true }
    }
}

impl ChangeTracker for FullAllocatedTracker {
    fn prepare_volume(&mut self, _volume: &str, _logical_size: u64, _block_size: u32) -> anyhow::Result<TrackMode> {
        Ok(TrackMode::FullAllocated)
    }

    fn arm_snapshot(&mut self, _volume: &str) -> anyhow::Result<ArmedEpoch> {
        Ok(ArmedEpoch { epoch_id: 0 })
    }

    fn dirty_bitmap(&mut self, _volume: &str, _epoch: ArmedEpoch, allocated: BlockMask) -> anyhow::Result<ChangeMap> {
        Ok(ChangeMap { dirty_blocks: allocated, trim_blocks: None, full_resync: true })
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

        assert_eq!(tracker.prepare_volume(r"C:\", logical_size, bs).unwrap(), TrackMode::FullAllocated);
        let epoch = tracker.arm_snapshot(r"C:\").unwrap();
        let allocated = BlockMask::from_ntfs_volume_bitmap(&[0x01], 0, 4_096, 64, logical_size, bs);
        let map = tracker.dirty_bitmap(r"C:\", epoch, allocated).unwrap();
        assert!(map.full_resync);
        assert!(map.trim_blocks.is_none());
        assert_eq!(map.dirty_blocks.iter_set().collect::<Vec<_>>(), vec![0, 4]);
        tracker.ack_commit(r"C:\", epoch).unwrap();
    }
}
