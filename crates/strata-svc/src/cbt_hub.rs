// SPDX-License-Identifier: CC0-1.0

//! Userspace per-volume CBT multiplexer (`VolumeCbtHub`).
//!
//! Allows multiple Strata sources (Volume, Disk partitions, and File sources) to share one
//! `strata-drv` tracked volume without kernel-driver changes and without ping-pong resyncs:
//! - Serializes ONLY the short `ARM -> VSS -> FREEZE -> READ_BITMAP -> ACK_COMMIT` critical
//!   section per canonical volume key (acquiring multi-volume locks in strictly sorted canonical
//!   key order to prevent AB-BA deadlocks), keeping network uploads concurrent.
//! - Fans out each frozen epoch's dirty bitmap into sibling subscribers' in-RAM `pending_dirty`
//!   bitmaps (lazily allocated, consuming 0 bytes on single-source volumes) and propagates
//!   `RESYNC_REQUIRED` / `OVERFLOW` / epoch discontinuities to ALL siblings **before** calling
//!   `ACK_COMMIT`.
//! - Never persists any sibling's `next_epoch_id` to `schedule.json` until that sibling commits
//!   to the server, so any service crash or restart fails closed to Model 1A full resync.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};

use crate::bitmap::BlockMask;
use crate::cbt_ioctl::{
    STRATA_CBT_BLOCK_SIZE, STRATA_VOL_FLAG_FROZEN, STRATA_VOL_FLAG_NO_FLUSH_BARRIER, STRATA_VOL_FLAG_OVERFLOW,
    STRATA_VOL_FLAG_RESYNC_REQUIRED, STRATA_VOL_FLAG_SUPPRESSED, STRATA_VOL_FLAG_TRACKING, cbt_expected_layout,
    format_volume_flags,
};
use crate::tracker::PersistedCbtState;

pub fn canonical_volume_key(volume_id: &str) -> String {
    volume_id.trim_end_matches('\\').to_ascii_lowercase()
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubscriberId(String);

impl SubscriberId {
    pub fn source(name: &str) -> Self {
        Self(format!("src:{name}"))
    }

    pub fn partition(source: &str, part: &str) -> Self {
        Self(format!("disk:{source}/{part}"))
    }

    pub fn belongs_to_source(&self, source: &str) -> bool {
        if let Some(rest) = self.0.strip_prefix("src:") {
            rest == source
        } else if let Some(rest) = self.0.strip_prefix("disk:") {
            rest.split_once('/').is_some_and(|(src, _)| src == source)
        } else {
            false
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmInfo {
    pub instance_id: u64,
    pub arm_token: u64,
    pub active_epoch_id: u64,
    pub volume_flags: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreezeInfo {
    pub epoch_id: u64,
    pub epoch_flags: u32,
    pub volume_size_bytes: u64,
    pub block_count: u64,
    pub bitmap_bytes: u64,
    pub continuity_id: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrozenEpochMeta {
    pub boot_id: [u8; 16],
    pub continuity_id: [u8; 16],
    pub instance_id: u64,
    pub epoch_id: u64,
    pub epoch_flags: u32,
    pub volume_size_bytes: u64,
    pub block_count: u64,
}

pub trait CbtVolumeDriver {
    fn boot_id(&self) -> [u8; 16];
    fn arm_snapshot(&self, volume_key: &str) -> Option<ArmInfo>;
    fn freeze_epoch(&self, volume_key: &str, instance_id: u64, arm_token: u64) -> Option<FreezeInfo>;
    fn read_bitmap(&self, volume_key: &str, instance_id: u64, epoch_id: u64, bitmap_bytes: u64) -> Option<Vec<u8>>;
    fn ack_commit(&self, volume_key: &str, instance_id: u64, epoch_id: u64) -> bool;
    fn abort_merge(&self, volume_key: &str, instance_id: u64, epoch_id: u64) -> bool;
}

pub fn validate_freeze_info(freeze: &FreezeInfo, expected_epoch_id: u64) -> Option<String> {
    let expected_layout = cbt_expected_layout(freeze.volume_size_bytes);
    if (freeze.epoch_flags & STRATA_VOL_FLAG_TRACKING) == 0
        || (freeze.epoch_flags & STRATA_VOL_FLAG_FROZEN) == 0
        || (freeze.epoch_flags & STRATA_VOL_FLAG_SUPPRESSED) != 0
    {
        Some(format!("invalid frozen flags ({})", format_volume_flags(freeze.epoch_flags)))
    } else if (freeze.epoch_flags & STRATA_VOL_FLAG_NO_FLUSH_BARRIER) != 0 {
        Some("volsnap flush barrier was not observed between ARM and FREEZE (check UpperFilters ordering)".into())
    } else if freeze.continuity_id == [0u8; 16] {
        Some("driver returned all-zero ContinuityId".into())
    } else if freeze.epoch_id == 0 || freeze.epoch_id != expected_epoch_id {
        Some(format!("frozen epoch_id {} != armed epoch_id {expected_epoch_id}", freeze.epoch_id))
    } else if expected_layout != Some((freeze.block_count, freeze.bitmap_bytes)) {
        Some(format!(
            "driver bitmap geometry ({} blocks, {} bytes) mismatches expected {expected_layout:?}",
            freeze.block_count, freeze.bitmap_bytes
        ))
    } else {
        None
    }
}

struct CaptureMutex {
    locked: Mutex<bool>,
    cv: Condvar,
}

impl CaptureMutex {
    fn new() -> Self {
        Self { locked: Mutex::new(false), cv: Condvar::new() }
    }

    fn lock(&self) {
        let mut g = self.locked.lock().unwrap_or_else(|e| e.into_inner());
        while *g {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        *g = true;
    }

    fn unlock(&self) {
        let mut g = self.locked.lock().unwrap_or_else(|e| e.into_inner());
        *g = false;
        self.cv.notify_one();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DriverVolumeCursor {
    boot_id: [u8; 16],
    continuity_id: [u8; 16],
    instance_id: u64,
    next_epoch_id: u64,
    block_count: u64,
}

#[derive(Debug, Clone)]
struct SubscriberState {
    boot_id: [u8; 16],
    continuity_id: [u8; 16],
    instance_id: u64,
    committed_epoch_id: u64,
    synced_epoch_id: u64,
    pending_dirty: Option<BlockMask>,
    force_resync: bool,
    generation: u64,
}

#[derive(Debug, Default)]
struct VolumeMuxState {
    last_driver: Option<DriverVolumeCursor>,
    subscribers: BTreeMap<SubscriberId, SubscriberState>,
    next_generation: u64,
}

impl VolumeMuxState {
    fn alloc_generation(&mut self) -> u64 {
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        self.next_generation
    }

    fn volume_discontinuity(&self, meta: &FrozenEpochMeta) -> bool {
        if (meta.epoch_flags & (STRATA_VOL_FLAG_RESYNC_REQUIRED | STRATA_VOL_FLAG_OVERFLOW)) != 0
            || meta.continuity_id == [0u8; 16]
        {
            return true;
        }
        if let Some(prev) = self.last_driver
            && (prev.boot_id != meta.boot_id
                || prev.continuity_id != meta.continuity_id
                || prev.instance_id != meta.instance_id
                || prev.next_epoch_id != meta.epoch_id
                || prev.block_count != meta.block_count)
        {
            return true;
        }
        false
    }

    fn subscriber_is_continuous(
        &self,
        subscriber: &SubscriberId,
        meta: &FrozenEpochMeta,
        persisted: Option<&PersistedCbtState>,
    ) -> bool {
        let Some(p) = persisted else {
            return false;
        };
        if p.continuity_id == [0u8; 16]
            || p.continuity_id != meta.continuity_id
            || p.server_gen == 0
            || p.head_snapshot.as_deref().is_none_or(str::is_empty)
        {
            return false;
        }
        match self.subscribers.get(subscriber) {
            Some(st) => {
                !st.force_resync
                    && st.boot_id == meta.boot_id
                    && st.continuity_id == meta.continuity_id
                    && st.instance_id == meta.instance_id
                    && st.committed_epoch_id == p.next_epoch_id
                    && st.synced_epoch_id == meta.epoch_id
                    && st.pending_dirty.as_ref().is_none_or(|m| m.len() == meta.block_count)
            }
            // Fresh daemon process (including after a Model 1B cold reboot where BootId and
            // InstanceId changed while ContinuityId and CurrentEpochId were restored from disk).
            None => p.next_epoch_id == meta.epoch_id,
        }
    }

    fn any_sibling_continuous(&self, subscriber: &SubscriberId, meta: &FrozenEpochMeta) -> bool {
        self.subscribers.iter().any(|(id, st)| {
            id != subscriber
                && !st.force_resync
                && st.boot_id == meta.boot_id
                && st.continuity_id == meta.continuity_id
                && st.instance_id == meta.instance_id
                && st.synced_epoch_id == meta.epoch_id
                && st.pending_dirty.as_ref().is_none_or(|m| m.len() == meta.block_count)
        })
    }

    fn mark_all_force_resync(&mut self) {
        self.last_driver = None;
        for st in self.subscribers.values_mut() {
            st.force_resync = true;
            st.pending_dirty = None;
            st.committed_epoch_id = 0;
        }
    }
}

struct VolumeSlot {
    #[cfg(test)]
    key: String,
    capture_lock: CaptureMutex,
    state: Mutex<VolumeMuxState>,
}

pub struct VolumeCaptureGuard {
    slots: Vec<Arc<VolumeSlot>>,
}

impl VolumeCaptureGuard {
    #[cfg(test)]
    pub fn locked_keys(&self) -> Vec<&str> {
        self.slots.iter().map(|s| s.key.as_str()).collect()
    }
}

impl Drop for VolumeCaptureGuard {
    fn drop(&mut self) {
        for slot in self.slots.iter().rev() {
            slot.capture_lock.unlock();
        }
    }
}

pub struct CaptureLease {
    slot: Arc<VolumeSlot>,
    subscriber: SubscriberId,
    generation: u64,
    boot_id: [u8; 16],
    continuity_id: [u8; 16],
    instance_id: u64,
    next_epoch_id: u64,
    volume_size_bytes: u64,
    in_flight_dirty: Option<BlockMask>,
    full_resync: bool,
    can_establish_baseline: bool,
    armed: bool,
}

impl CaptureLease {
    pub fn dirty_bitmap_64k(&self) -> Option<&BlockMask> {
        if self.full_resync { None } else { self.in_flight_dirty.as_ref() }
    }

    pub fn dirty_mask_scaled(&self, logical_size: u64, block_size: u32) -> Option<BlockMask> {
        if self.full_resync || self.volume_size_bytes != logical_size {
            return None;
        }
        self.in_flight_dirty.as_ref().map(|m| m.scale_from_64k(logical_size, block_size))
    }

    pub fn full_resync(&self) -> bool {
        self.full_resync
    }

    pub fn volume_size_bytes(&self) -> u64 {
        self.volume_size_bytes
    }

    fn mark_ack_commit_failed(&mut self, abort_merge_ok: bool) {
        self.armed = false;
        self.can_establish_baseline = false;
        self.full_resync = true;
        self.in_flight_dirty = None;
        let mut st = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        if !abort_merge_ok {
            st.mark_all_force_resync();
        } else if let Some(sub) = st.subscribers.get_mut(&self.subscriber)
            && sub.generation == self.generation
        {
            sub.force_resync = true;
            sub.pending_dirty = None;
            sub.committed_epoch_id = 0;
        }
    }

    pub fn commit(mut self, server_gen: u64, head_snapshot: &str) -> Option<PersistedCbtState> {
        self.armed = false;
        self.in_flight_dirty = None;
        if !self.can_establish_baseline || server_gen == 0 || head_snapshot.is_empty() {
            return None;
        }
        {
            let mut st = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
            let sub = st.subscribers.get_mut(&self.subscriber)?;
            if sub.generation != self.generation
                || sub.boot_id != self.boot_id
                || sub.continuity_id != self.continuity_id
                || sub.instance_id != self.instance_id
                || sub.force_resync
            {
                return None;
            }
            // Preserve any `pending_dirty` / `synced_epoch_id` fanned out by siblings while
            // this subscriber was uploading; only advance the committed watermark.
            sub.committed_epoch_id = self.next_epoch_id;
        }
        Some(PersistedCbtState {
            boot_id: self.boot_id,
            continuity_id: self.continuity_id,
            server_gen,
            head_snapshot: Some(head_snapshot.to_string()),
            next_epoch_id: self.next_epoch_id,
        })
    }
}

impl Drop for CaptureLease {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let mut st = self.slot.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sub) = st.subscribers.get_mut(&self.subscriber) else {
            return;
        };
        if sub.generation != self.generation
            || sub.boot_id != self.boot_id
            || sub.continuity_id != self.continuity_id
            || sub.instance_id != self.instance_id
            || sub.force_resync
        {
            return;
        }
        if self.full_resync {
            sub.force_resync = true;
            sub.pending_dirty = None;
        } else if let Some(dirty) = self.in_flight_dirty.take()
            && dirty.has_any_set()
        {
            match &mut sub.pending_dirty {
                Some(existing) if existing.len() == dirty.len() => existing.union_with(&dirty),
                Some(_) => {
                    sub.force_resync = true;
                    sub.pending_dirty = None;
                }
                None => sub.pending_dirty = Some(dirty),
            }
        }
    }
}

pub struct MultiCaptureTarget<'a> {
    pub part_name: &'a str,
    pub volume_key: Option<String>,
    pub subscriber: SubscriberId,
    pub persisted: Option<&'a PersistedCbtState>,
}

#[derive(Default)]
pub struct VolumeCbtHub {
    volumes: Mutex<BTreeMap<String, Arc<VolumeSlot>>>,
}

impl std::fmt::Debug for VolumeCbtHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeCbtHub").finish_non_exhaustive()
    }
}

impl VolumeCbtHub {
    pub fn new() -> Self {
        Self::default()
    }

    fn slot_for(&self, canonical_key: &str) -> Arc<VolumeSlot> {
        let mut map = self.volumes.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(map.entry(canonical_key.to_string()).or_insert_with(|| {
            Arc::new(VolumeSlot {
                #[cfg(test)]
                key: canonical_key.to_string(),
                capture_lock: CaptureMutex::new(),
                state: Mutex::new(VolumeMuxState::default()),
            })
        }))
    }

    pub fn lock_volume(&self, volume_key: &str) -> VolumeCaptureGuard {
        let canon = canonical_volume_key(volume_key);
        let slot = self.slot_for(&canon);
        slot.capture_lock.lock();
        VolumeCaptureGuard { slots: vec![slot] }
    }

    /// Acquires per-volume capture locks in ascending canonical key order to prevent AB-BA deadlocks.
    pub fn lock_volumes<'a>(&self, volume_keys: impl IntoIterator<Item = &'a str>) -> VolumeCaptureGuard {
        let sorted: BTreeSet<String> = volume_keys.into_iter().map(canonical_volume_key).collect();
        let slots: Vec<Arc<VolumeSlot>> = sorted.into_iter().map(|k| self.slot_for(&k)).collect();
        let mut guard = VolumeCaptureGuard { slots: Vec::with_capacity(slots.len()) };
        for slot in slots {
            slot.capture_lock.lock();
            guard.slots.push(slot);
        }
        guard
    }

    pub fn needs_bitmap(
        &self,
        volume_key: &str,
        subscriber: &SubscriberId,
        meta: &FrozenEpochMeta,
        persisted: Option<&PersistedCbtState>,
    ) -> bool {
        let canon = canonical_volume_key(volume_key);
        let slot = self.slot_for(&canon);
        let st = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.volume_discontinuity(meta) {
            return false;
        }
        st.subscriber_is_continuous(subscriber, meta, persisted) || st.any_sibling_continuous(subscriber, meta)
    }

    // Must run strictly before `ACK_COMMIT` so sibling dirty bits and `RESYNC_REQUIRED`/`OVERFLOW`
    // propagation survive clearing the driver's frozen epoch.
    pub fn prepare_epoch_capture(
        &self,
        volume_key: &str,
        subscriber: SubscriberId,
        meta: FrozenEpochMeta,
        frozen_bitmap: Option<BlockMask>,
        persisted: Option<&PersistedCbtState>,
    ) -> CaptureLease {
        let canon = canonical_volume_key(volume_key);
        let slot = self.slot_for(&canon);
        let next_epoch_id = meta.epoch_id.saturating_add(1);

        let mut st = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        let vol_disc = st.volume_discontinuity(&meta);

        // Update ALL sibling subscribers strictly before `ACK_COMMIT` clears driver flags/epoch.
        for (other_id, other) in &mut st.subscribers {
            if *other_id == subscriber {
                continue;
            }
            if vol_disc {
                other.force_resync = true;
                other.pending_dirty = None;
                other.committed_epoch_id = 0;
                continue;
            }
            let sibling_ok = !other.force_resync
                && other.boot_id == meta.boot_id
                && other.continuity_id == meta.continuity_id
                && other.instance_id == meta.instance_id
                && other.synced_epoch_id == meta.epoch_id
                && other.pending_dirty.as_ref().is_none_or(|m| m.len() == meta.block_count);
            if sibling_ok && let Some(frozen) = frozen_bitmap.as_ref() {
                if frozen.has_any_set() {
                    match &mut other.pending_dirty {
                        Some(existing) => existing.union_with(frozen),
                        None => other.pending_dirty = Some(frozen.clone()),
                    }
                }
                other.synced_epoch_id = next_epoch_id;
            } else {
                other.force_resync = true;
                other.pending_dirty = None;
                other.committed_epoch_id = 0;
            }
        }

        let sub_continuous =
            !vol_disc && frozen_bitmap.is_some() && st.subscriber_is_continuous(&subscriber, &meta, persisted);

        let (generation, in_flight_dirty, full_resync) = if sub_continuous {
            let committed_epoch_id = persisted.expect("checked Some").next_epoch_id;
            let prev_pending = st.subscribers.get_mut(&subscriber).and_then(|s| s.pending_dirty.take());
            let mut combined = frozen_bitmap.expect("checked Some");
            if let Some(prev) = prev_pending {
                combined.union_with(&prev);
            }
            let gen_id = match st.subscribers.get_mut(&subscriber) {
                Some(s) => {
                    s.boot_id = meta.boot_id;
                    s.continuity_id = meta.continuity_id;
                    s.instance_id = meta.instance_id;
                    s.committed_epoch_id = committed_epoch_id;
                    s.synced_epoch_id = next_epoch_id;
                    s.force_resync = false;
                    s.generation
                }
                None => {
                    let g = st.alloc_generation();
                    st.subscribers.insert(
                        subscriber.clone(),
                        SubscriberState {
                            boot_id: meta.boot_id,
                            continuity_id: meta.continuity_id,
                            instance_id: meta.instance_id,
                            committed_epoch_id,
                            synced_epoch_id: next_epoch_id,
                            pending_dirty: None,
                            force_resync: false,
                            generation: g,
                        },
                    );
                    g
                }
            };
            (gen_id, Some(combined), false)
        } else {
            let gen_id = st.alloc_generation();
            st.subscribers.insert(
                subscriber.clone(),
                SubscriberState {
                    boot_id: meta.boot_id,
                    continuity_id: meta.continuity_id,
                    instance_id: meta.instance_id,
                    committed_epoch_id: 0,
                    synced_epoch_id: next_epoch_id,
                    pending_dirty: None,
                    force_resync: false,
                    generation: gen_id,
                },
            );
            (gen_id, None, true)
        };

        st.last_driver = Some(DriverVolumeCursor {
            boot_id: meta.boot_id,
            continuity_id: meta.continuity_id,
            instance_id: meta.instance_id,
            next_epoch_id,
            block_count: meta.block_count,
        });
        drop(st);

        CaptureLease {
            slot,
            subscriber,
            generation,
            boot_id: meta.boot_id,
            continuity_id: meta.continuity_id,
            instance_id: meta.instance_id,
            next_epoch_id,
            volume_size_bytes: meta.volume_size_bytes,
            in_flight_dirty,
            full_resync,
            can_establish_baseline: true,
            armed: true,
        }
    }

    pub fn mark_volume_force_resync(&self, volume_key: &str) {
        let canon = canonical_volume_key(volume_key);
        let slot = self.slot_for(&canon);
        slot.state.lock().unwrap_or_else(|e| e.into_inner()).mark_all_force_resync();
    }

    pub fn invalidate_source(&self, source_name: &str) {
        let slots: Vec<Arc<VolumeSlot>> = {
            let map = self.volumes.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        for slot in slots {
            let mut st = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            st.subscribers.retain(|id, _| !id.belongs_to_source(source_name));
        }
    }

    pub fn clear_all(&self) {
        let slots: Vec<Arc<VolumeSlot>> = {
            let map = self.volumes.lock().unwrap_or_else(|e| e.into_inner());
            map.values().cloned().collect()
        };
        for slot in slots {
            let mut st = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            st.last_driver = None;
            st.subscribers.clear();
        }
    }

    fn finish_frozen_volume<D: CbtVolumeDriver>(
        &self,
        driver: &D,
        volume_key: &str,
        arm: ArmInfo,
        subscriber: SubscriberId,
        persisted: Option<&PersistedCbtState>,
        label: &str,
    ) -> Option<CaptureLease> {
        let instance_id = arm.instance_id;
        let Some(freeze) = driver.freeze_epoch(volume_key, instance_id, arm.arm_token) else {
            log::warn!("{label}: strata-drv freeze_epoch({volume_key}) failed; falling back to resync");
            let _ = driver.abort_merge(volume_key, instance_id, 0);
            self.mark_volume_force_resync(volume_key);
            return None;
        };
        if let Some(reason) = validate_freeze_info(&freeze, arm.active_epoch_id) {
            log::warn!("{label} ({volume_key}): CBT baseline invalid ({reason}); falling back to resync");
            let _ = driver.abort_merge(volume_key, instance_id, freeze.epoch_id);
            self.mark_volume_force_resync(volume_key);
            return None;
        }

        let meta = FrozenEpochMeta {
            boot_id: driver.boot_id(),
            continuity_id: freeze.continuity_id,
            instance_id,
            epoch_id: freeze.epoch_id,
            epoch_flags: freeze.epoch_flags,
            volume_size_bytes: freeze.volume_size_bytes,
            block_count: freeze.block_count,
        };

        let frozen_mask = if self.needs_bitmap(volume_key, &subscriber, &meta, persisted) {
            match driver.read_bitmap(volume_key, instance_id, freeze.epoch_id, freeze.bitmap_bytes) {
                Some(raw) => Some(BlockMask::from_cbt_64k_bytes(&raw, freeze.volume_size_bytes, STRATA_CBT_BLOCK_SIZE)),
                None => {
                    log::warn!("{label}: strata-drv read_bitmap({volume_key}) failed; falling back to resync");
                    let _ = driver.abort_merge(volume_key, instance_id, freeze.epoch_id);
                    self.mark_volume_force_resync(volume_key);
                    return None;
                }
            }
        } else {
            None
        };

        // Propagate sibling dirty bits / `force_resync` strictly BEFORE `ACK_COMMIT`.
        let mut lease = self.prepare_epoch_capture(volume_key, subscriber, meta, frozen_mask, persisted);
        if !driver.ack_commit(volume_key, instance_id, freeze.epoch_id) {
            log::warn!(
                "{label}: strata-drv ACK_COMMIT({volume_key}, epoch={}) failed; falling back to resync",
                freeze.epoch_id
            );
            let abort_ok = driver.abort_merge(volume_key, instance_id, freeze.epoch_id);
            lease.mark_ack_commit_failed(abort_ok);
            return None;
        }
        Some(lease)
    }

    fn try_arm_volume<D: CbtVolumeDriver>(&self, driver: &D, canon: &str, label: &str) -> Option<ArmInfo> {
        let arm = driver.arm_snapshot(canon)?;
        if (arm.volume_flags & STRATA_VOL_FLAG_TRACKING) == 0
            || (arm.volume_flags & STRATA_VOL_FLAG_SUPPRESSED) != 0
            || arm.arm_token == 0
            || arm.active_epoch_id == 0
        {
            log::warn!(
                "{label}: strata-drv arm_snapshot({canon}) reported flags={} arm_token={} epoch={}; aborting arm",
                format_volume_flags(arm.volume_flags),
                arm.arm_token,
                arm.active_epoch_id
            );
            let _ = driver.abort_merge(canon, arm.instance_id, 0);
            self.mark_volume_force_resync(canon);
            return None;
        }
        Some(arm)
    }

    pub fn capture_single_volume<D, Snap, F>(
        &self,
        driver: Option<&D>,
        volume_key: &str,
        subscriber: SubscriberId,
        persisted: Option<&PersistedCbtState>,
        label: &str,
        take_snapshot: F,
    ) -> anyhow::Result<(Snap, Option<CaptureLease>)>
    where
        D: CbtVolumeDriver,
        F: FnOnce() -> anyhow::Result<Snap>,
    {
        let canon = canonical_volume_key(volume_key);
        let _guard = self.lock_volume(&canon);

        let armed = driver.and_then(|d| self.try_arm_volume(d, &canon, label).map(|arm| (d, arm)));

        let snap = match take_snapshot() {
            Ok(s) => s,
            Err(e) => {
                if let Some((d, arm)) = armed {
                    let _ = d.abort_merge(&canon, arm.instance_id, 0);
                }
                return Err(e);
            }
        };

        let lease = match armed {
            Some((d, arm)) => self.finish_frozen_volume(d, &canon, arm, subscriber, persisted, label),
            None => None,
        };
        Ok((snap, lease))
    }

    pub fn capture_multi_volume<D, Snap, F>(
        &self,
        driver: Option<&D>,
        targets: &[MultiCaptureTarget<'_>],
        take_snapshot: F,
    ) -> anyhow::Result<(Snap, BTreeMap<String, CaptureLease>)>
    where
        D: CbtVolumeDriver,
        F: FnOnce() -> anyhow::Result<(Snap, BTreeSet<String>)>,
    {
        let keys: Vec<&str> = targets.iter().filter_map(|t| t.volume_key.as_deref()).collect();
        let _guard = self.lock_volumes(keys);

        let mut armed_keys: BTreeSet<String> = BTreeSet::new();
        let mut armed: Vec<(&MultiCaptureTarget<'_>, String, ArmInfo)> = Vec::new();
        if let Some(d) = driver {
            for t in targets {
                let Some(raw_key) = t.volume_key.as_deref() else {
                    continue;
                };
                let canon = canonical_volume_key(raw_key);
                if !armed_keys.insert(canon.clone()) {
                    continue;
                }
                let label = format!("partition {}", t.part_name);
                if let Some(arm) = self.try_arm_volume(d, &canon, &label) {
                    armed.push((t, canon, arm));
                }
            }
        }

        let (snap, snapshotted_parts) = match take_snapshot() {
            Ok(res) => res,
            Err(e) => {
                if let Some(d) = driver {
                    for (_, canon, arm) in &armed {
                        let _ = d.abort_merge(canon, arm.instance_id, 0);
                    }
                }
                return Err(e);
            }
        };

        let mut leases = BTreeMap::new();
        if let Some(d) = driver {
            for (t, canon, arm) in armed {
                if !snapshotted_parts.contains(t.part_name) {
                    let _ = d.abort_merge(&canon, arm.instance_id, 0);
                    continue;
                }
                let label = format!("partition {}", t.part_name);
                if let Some(lease) =
                    self.finish_frozen_volume(d, &canon, arm, t.subscriber.clone(), t.persisted, &label)
                {
                    leases.insert(t.part_name.to_string(), lease);
                }
            }
        }
        Ok((snap, leases))
    }

    #[cfg(test)]
    pub(crate) fn subscriber_snapshot(
        &self,
        volume_key: &str,
        subscriber: &SubscriberId,
    ) -> Option<(u64, u64, bool, bool)> {
        let canon = canonical_volume_key(volume_key);
        let slot = self.slot_for(&canon);
        let st = slot.state.lock().unwrap();
        st.subscribers
            .get(subscriber)
            .map(|s| (s.committed_epoch_id, s.synced_epoch_id, s.pending_dirty.is_some(), s.force_resync))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeVolState {
        instance_id: u64,
        continuity_id: [u8; 16],
        volume_size_bytes: u64,
        block_count: u64,
        bitmap_bytes: u64,
        current_epoch_id: u64,
        next_arm_token: u64,
        active_dirty: BlockMask,
        frozen: Option<(u64, BlockMask)>,
        persistent_flags: u32,
    }

    type AckHook = Box<dyn FnMut(&str, u64) + Send>;

    struct FakeCbtDriver {
        boot_id: [u8; 16],
        vols: Mutex<BTreeMap<String, FakeVolState>>,
        on_ack_commit: Mutex<Option<AckHook>>,
    }

    impl FakeCbtDriver {
        fn new(boot_id: [u8; 16], volume_key: &str, volume_size_bytes: u64, initial_flags: u32) -> Self {
            let (block_count, bitmap_bytes) = cbt_expected_layout(volume_size_bytes).unwrap();
            let mut vols = BTreeMap::new();
            vols.insert(
                canonical_volume_key(volume_key),
                FakeVolState {
                    instance_id: 7,
                    continuity_id: [0x33; 16],
                    volume_size_bytes,
                    block_count,
                    bitmap_bytes,
                    current_epoch_id: 1,
                    next_arm_token: 1,
                    active_dirty: BlockMask::empty(block_count),
                    frozen: None,
                    persistent_flags: initial_flags,
                },
            );
            Self { boot_id, vols: Mutex::new(vols), on_ack_commit: Mutex::new(None) }
        }

        fn mark_dirty(&self, volume_key: &str, block_idx: u64) {
            let mut vols = self.vols.lock().unwrap();
            vols.get_mut(&canonical_volume_key(volume_key)).unwrap().active_dirty.set(block_idx);
        }

        fn set_persistent_flags(&self, volume_key: &str, flags: u32) {
            let mut vols = self.vols.lock().unwrap();
            vols.get_mut(&canonical_volume_key(volume_key)).unwrap().persistent_flags |= flags;
        }

        fn set_ack_hook(&self, hook: impl FnMut(&str, u64) + Send + 'static) {
            *self.on_ack_commit.lock().unwrap() = Some(Box::new(hook));
        }

        fn mask_to_raw_bytes(mask: &BlockMask, bitmap_bytes: u64) -> Vec<u8> {
            let mut out = vec![0u8; bitmap_bytes as usize];
            for b in mask.iter_set() {
                out[(b / 8) as usize] |= 1u8 << (b % 8);
            }
            out
        }
    }

    impl CbtVolumeDriver for FakeCbtDriver {
        fn boot_id(&self) -> [u8; 16] {
            self.boot_id
        }

        fn arm_snapshot(&self, volume_key: &str) -> Option<ArmInfo> {
            let mut vols = self.vols.lock().unwrap();
            let v = vols.get_mut(&canonical_volume_key(volume_key))?;
            let token = v.next_arm_token;
            v.next_arm_token += 1;
            Some(ArmInfo {
                instance_id: v.instance_id,
                arm_token: token,
                active_epoch_id: v.current_epoch_id,
                volume_flags: STRATA_VOL_FLAG_TRACKING | v.persistent_flags,
            })
        }

        fn freeze_epoch(&self, volume_key: &str, instance_id: u64, _arm_token: u64) -> Option<FreezeInfo> {
            let mut vols = self.vols.lock().unwrap();
            let v = vols.get_mut(&canonical_volume_key(volume_key))?;
            assert_eq!(v.instance_id, instance_id);
            let frozen_id = v.current_epoch_id;
            v.current_epoch_id += 1;
            let frozen_mask = std::mem::replace(&mut v.active_dirty, BlockMask::empty(v.block_count));
            let flags = STRATA_VOL_FLAG_TRACKING | STRATA_VOL_FLAG_FROZEN | v.persistent_flags;
            v.frozen = Some((frozen_id, frozen_mask));
            Some(FreezeInfo {
                epoch_id: frozen_id,
                epoch_flags: flags,
                volume_size_bytes: v.volume_size_bytes,
                block_count: v.block_count,
                bitmap_bytes: v.bitmap_bytes,
                continuity_id: v.continuity_id,
            })
        }

        fn read_bitmap(&self, volume_key: &str, instance_id: u64, epoch_id: u64, bitmap_bytes: u64) -> Option<Vec<u8>> {
            let vols = self.vols.lock().unwrap();
            let v = vols.get(&canonical_volume_key(volume_key))?;
            assert_eq!(v.instance_id, instance_id);
            let (fid, mask) = v.frozen.as_ref()?;
            assert_eq!(*fid, epoch_id);
            Some(Self::mask_to_raw_bytes(mask, bitmap_bytes))
        }

        fn ack_commit(&self, volume_key: &str, instance_id: u64, epoch_id: u64) -> bool {
            if let Some(hook) = self.on_ack_commit.lock().unwrap().as_mut() {
                hook(volume_key, epoch_id);
            }
            let mut vols = self.vols.lock().unwrap();
            let Some(v) = vols.get_mut(&canonical_volume_key(volume_key)) else {
                return false;
            };
            assert_eq!(v.instance_id, instance_id);
            let Some((fid, _)) = v.frozen.take() else {
                return false;
            };
            assert_eq!(fid, epoch_id);
            v.persistent_flags = 0;
            true
        }

        fn abort_merge(&self, volume_key: &str, _instance_id: u64, _epoch_id: u64) -> bool {
            let mut vols = self.vols.lock().unwrap();
            let Some(v) = vols.get_mut(&canonical_volume_key(volume_key)) else {
                return false;
            };
            if let Some((_, frozen)) = v.frozen.take() {
                v.active_dirty.union_with(&frozen);
            }
            true
        }
    }

    #[test]
    fn colocated_volume_and_file_alternate_zero_resync_and_zero_missed_bits() {
        let vol = r"\Device\HarddiskVolume3";
        let vol_size = 32 * 65_536u64;
        let drv = FakeCbtDriver::new([0xAA; 16], vol, vol_size, STRATA_VOL_FLAG_RESYNC_REQUIRED);
        let hub = VolumeCbtHub::new();
        let sub_vol = SubscriberId::source("vol_d");
        let sub_file = SubscriberId::source("vm_file");

        // 1. vol_d initial baseline resync (epoch 1 -> next 2); single-source pending_dirty stays None (0 B).
        let ((), lease) =
            hub.capture_single_volume(Some(&drv), vol, sub_vol.clone(), None, "vol_d", || Ok(())).unwrap();
        let lease = lease.unwrap();
        assert!(lease.full_resync());
        let mut vol_persisted = lease.commit(1, "snap-vol-g1");
        assert_eq!(vol_persisted.as_ref().unwrap().next_epoch_id, 2);
        assert_eq!(hub.subscriber_snapshot(vol, &sub_vol), Some((2, 2, false, false)));

        // Write blocks 1 and 5 before vm_file's initial baseline resync (epoch 2 -> next 3).
        drv.mark_dirty(vol, 1);
        drv.mark_dirty(vol, 5);
        let ((), lease) =
            hub.capture_single_volume(Some(&drv), vol, sub_file.clone(), None, "vm_file", || Ok(())).unwrap();
        let lease = lease.unwrap();
        assert!(lease.full_resync());
        let mut file_persisted = lease.commit(1, "snap-file-g1");
        assert_eq!(file_persisted.as_ref().unwrap().next_epoch_id, 3);
        // vol_d persisted cursor is untouched (still 2), while RAM synced_epoch_id advanced to 3 with pending {1, 5}.
        assert_eq!(vol_persisted.as_ref().unwrap().next_epoch_id, 2);
        assert_eq!(hub.subscriber_snapshot(vol, &sub_vol), Some((2, 3, true, false)));

        // Write block 9, then run vol_d backup #2 (epoch 3): must run CBT and receive {1, 5, 9}!
        drv.mark_dirty(vol, 9);
        let ((), vol_lease2) = hub
            .capture_single_volume(Some(&drv), vol, sub_vol.clone(), vol_persisted.as_ref(), "vol_d", || Ok(()))
            .unwrap();
        let vol_lease2 = vol_lease2.unwrap();
        assert!(!vol_lease2.full_resync());
        assert_eq!(vol_lease2.dirty_bitmap_64k().unwrap().iter_set().collect::<Vec<_>>(), vec![1, 5, 9]);

        // While vol_d #2 is still uploading concurrently, write block 12 and run vm_file #2 (epoch 4)!
        drv.mark_dirty(vol, 12);
        let ((), file_lease2) = hub
            .capture_single_volume(Some(&drv), vol, sub_file.clone(), file_persisted.as_ref(), "vm_file", || Ok(()))
            .unwrap();
        let file_lease2 = file_lease2.unwrap();
        assert!(!file_lease2.full_resync());
        assert_eq!(file_lease2.dirty_bitmap_64k().unwrap().iter_set().collect::<Vec<_>>(), vec![9, 12]);
        file_persisted = file_lease2.commit(2, "snap-file-g2");
        assert_eq!(file_persisted.as_ref().unwrap().next_epoch_id, 5);

        // Now vol_d #2 finishes uploading and commits: persists next_epoch_id=4 while keeping RAM pending {12}!
        vol_persisted = vol_lease2.commit(2, "snap-vol-g2");
        assert_eq!(vol_persisted.as_ref().unwrap().next_epoch_id, 4);
        assert_eq!(hub.subscriber_snapshot(vol, &sub_vol), Some((4, 5, true, false)));

        // Transient in-process upload failure on vol_d #3 retains {12, 15} in RAM so retry avoids resync.
        drv.mark_dirty(vol, 15);
        let ((), vol_lease3_fail) = hub
            .capture_single_volume(Some(&drv), vol, sub_vol.clone(), vol_persisted.as_ref(), "vol_d", || Ok(()))
            .unwrap();
        let vol_lease3_fail = vol_lease3_fail.unwrap();
        assert!(!vol_lease3_fail.full_resync());
        assert_eq!(vol_lease3_fail.dirty_bitmap_64k().unwrap().iter_set().collect::<Vec<_>>(), vec![12, 15]);
        drop(vol_lease3_fail);

        // Retry vol_d #3 after another write (block 18): still CBT and sees {12, 15, 18}!
        drv.mark_dirty(vol, 18);
        let ((), vol_lease3_retry) = hub
            .capture_single_volume(Some(&drv), vol, sub_vol.clone(), vol_persisted.as_ref(), "vol_d", || Ok(()))
            .unwrap();
        let vol_lease3_retry = vol_lease3_retry.unwrap();
        assert!(!vol_lease3_retry.full_resync());
        assert_eq!(vol_lease3_retry.dirty_bitmap_64k().unwrap().iter_set().collect::<Vec<_>>(), vec![12, 15, 18]);
        vol_persisted = vol_lease3_retry.commit(3, "snap-vol-g3");
        assert_eq!(vol_persisted.as_ref().unwrap().next_epoch_id, 7);
    }

    #[test]
    fn resync_required_and_overflow_propagate_to_sibling_before_ack_commit() {
        for flag in [STRATA_VOL_FLAG_RESYNC_REQUIRED, STRATA_VOL_FLAG_OVERFLOW] {
            let vol = r"\Device\HarddiskVolume4";
            let drv = FakeCbtDriver::new([0xBB; 16], vol, 16 * 65_536, 0);
            let hub = Arc::new(VolumeCbtHub::new());
            let sub_a = SubscriberId::source("vol_a");
            let sub_b = SubscriberId::source("file_b");

            // Establish synced baselines for both A and B.
            let (_, la) = hub.capture_single_volume(Some(&drv), vol, sub_a.clone(), None, "a", || Ok(())).unwrap();
            let pa = la.unwrap().commit(1, "snap-a-g1");
            let (_, lb) = hub.capture_single_volume(Some(&drv), vol, sub_b.clone(), None, "b", || Ok(())).unwrap();
            let pb = lb.unwrap().commit(1, "snap-b-g1");

            // Trigger driver flag and assert inside `ack_commit` that sibling B is ALREADY force_resync=true!
            drv.set_persistent_flags(vol, flag);
            let hub_ref = Arc::clone(&hub);
            let sub_b_ref = sub_b.clone();
            let ack_checked = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let ack_checked_ref = Arc::clone(&ack_checked);
            drv.set_ack_hook(move |vkey, _epoch| {
                let (_, _, has_pending, force_resync) = hub_ref.subscriber_snapshot(vkey, &sub_b_ref).unwrap();
                assert!(force_resync, "sibling must be marked force_resync BEFORE ACK_COMMIT");
                assert!(!has_pending, "sibling pending_dirty must be cleared BEFORE ACK_COMMIT");
                ack_checked_ref.store(true, std::sync::atomic::Ordering::Release);
            });

            let (_, la2) =
                hub.capture_single_volume(Some(&drv), vol, sub_a.clone(), pa.as_ref(), "a", || Ok(())).unwrap();
            let la2 = la2.unwrap();
            assert!(la2.full_resync());
            assert!(ack_checked.load(std::sync::atomic::Ordering::Acquire));
            let _ = la2.commit(2, "snap-a-g2");

            // Driver cleared the flag on A's ACK_COMMIT, yet sibling B MUST still fail closed to resync!
            drv.set_ack_hook(|_, _| {});
            let (_, lb2) =
                hub.capture_single_volume(Some(&drv), vol, sub_b.clone(), pb.as_ref(), "b", || Ok(())).unwrap();
            assert!(lb2.unwrap().full_resync());
        }
    }

    #[test]
    fn simulated_service_crash_fails_closed_for_unpersisted_sibling() {
        let vol = r"\Device\HarddiskVolume5";
        let drv = FakeCbtDriver::new([0xCC; 16], vol, 16 * 65_536, 0);
        let hub1 = VolumeCbtHub::new();
        let sub_vol = SubscriberId::source("vol_e");
        let sub_file = SubscriberId::source("file_e");

        let (_, lv1) = hub1.capture_single_volume(Some(&drv), vol, sub_vol.clone(), None, "vol", || Ok(())).unwrap();
        let pv1 = lv1.unwrap().commit(1, "vol-g1");
        let (_, lf1) = hub1.capture_single_volume(Some(&drv), vol, sub_file.clone(), None, "file", || Ok(())).unwrap();
        let pf1 = lf1.unwrap().commit(1, "file-g1");

        // vol_e runs epoch 3, advancing file_e ONLY in RAM (pf1.next_epoch_id stays 3 while driver moves to 4).
        drv.mark_dirty(vol, 3);
        let (_, lv2) =
            hub1.capture_single_volume(Some(&drv), vol, sub_vol.clone(), pv1.as_ref(), "vol", || Ok(())).unwrap();
        let pv2 = lv2.unwrap().commit(2, "vol-g2");
        assert_eq!(pv2.as_ref().unwrap().next_epoch_id, 4);
        assert_eq!(pf1.as_ref().unwrap().next_epoch_id, 3);

        // Simulate service crash/restart on the same boot: old hub RAM vanishes, only schedule.json survives.
        drop(hub1);
        let hub2 = VolumeCbtHub::new();

        // file_e sees driver epoch 4 != persisted next_epoch_id 3 -> fails closed to Model 1A full resync!
        let (_, lf2) =
            hub2.capture_single_volume(Some(&drv), vol, sub_file.clone(), pf1.as_ref(), "file", || Ok(())).unwrap();
        assert!(lf2.unwrap().full_resync());
    }

    #[test]
    fn multi_volume_locks_acquire_in_strictly_sorted_canonical_order() {
        let hub = Arc::new(VolumeCbtHub::new());
        let g = hub.lock_volumes([
            r"\Device\HarddiskVolume9\",
            r"\device\harddiskvolume2",
            r"\Device\HarddiskVolume5",
            r"\DEVICE\HARDDISKVOLUME2\",
        ]);
        assert_eq!(
            g.locked_keys(),
            vec![r"\device\harddiskvolume2", r"\device\harddiskvolume5", r"\device\harddiskvolume9"]
        );
        drop(g);

        // Concurrent opposite-order multi-volume acquisitions must never AB-BA deadlock.
        let hub1 = Arc::clone(&hub);
        let hub2 = Arc::clone(&hub);
        let t1 = std::thread::spawn(move || {
            for _ in 0..64 {
                let g = hub1.lock_volumes([r"\Device\HarddiskVolume3", r"\Device\HarddiskVolume1"]);
                assert_eq!(g.locked_keys(), vec![r"\device\harddiskvolume1", r"\device\harddiskvolume3"]);
            }
        });
        let t2 = std::thread::spawn(move || {
            for _ in 0..64 {
                let g = hub2.lock_volumes([r"\Device\HarddiskVolume1", r"\Device\HarddiskVolume3"]);
                assert_eq!(g.locked_keys(), vec![r"\device\harddiskvolume1", r"\device\harddiskvolume3"]);
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();
    }

    #[test]
    fn model1b_cold_reboot_preserves_cbt_and_rotated_continuity_fails_closed() {
        let vol = r"\Device\HarddiskVolume7";
        let vol_size = 16 * 65_536u64;
        let drv1 = FakeCbtDriver::new([0x11; 16], vol, vol_size, STRATA_VOL_FLAG_RESYNC_REQUIRED);
        let hub1 = VolumeCbtHub::new();
        let sub = SubscriberId::source("sys_c");

        // Boot 1: establish baseline at epoch 1 -> persisted next_epoch_id=2 with continuity_id=[0x33; 16].
        let ((), l1) = hub1.capture_single_volume(Some(&drv1), vol, sub.clone(), None, "sys_c", || Ok(())).unwrap();
        let persisted = l1.unwrap().commit(1, "snap-g1").unwrap();
        assert_eq!(persisted.boot_id, [0x11; 16]);
        assert_eq!(persisted.continuity_id, [0x33; 16]);
        assert_eq!(persisted.next_epoch_id, 2);

        // Simulate Model 1B clean cold reboot: brand new BootId, brand new VolumeInstanceId,
        // brand new daemon VolumeCbtHub, while ContinuityId & CurrentEpochId=2 & dirty bits {4, 11}
        // were persisted across shutdown and RESYNC_REQUIRED was cleared on boot load!
        let drv2 = FakeCbtDriver::new([0x22; 16], vol, vol_size, 0);
        {
            let mut vols = drv2.vols.lock().unwrap();
            let v = vols.get_mut(&canonical_volume_key(vol)).unwrap();
            v.instance_id = 42;
            v.continuity_id = [0x33; 16];
            v.current_epoch_id = 2;
            v.active_dirty.set(4);
            v.active_dirty.set(11);
        }
        let hub2 = VolumeCbtHub::new();
        let ((), l2) =
            hub2.capture_single_volume(Some(&drv2), vol, sub.clone(), Some(&persisted), "sys_c", || Ok(())).unwrap();
        let l2 = l2.unwrap();
        assert!(!l2.full_resync(), "Model 1B cold reboot with matching ContinuityId + epoch must stay in CBT");
        assert_eq!(l2.dirty_bitmap_64k().unwrap().iter_set().collect::<Vec<_>>(), vec![4, 11]);
        let persisted2 = l2.commit(2, "snap-g2").unwrap();
        assert_eq!(persisted2.boot_id, [0x22; 16]);
        assert_eq!(persisted2.continuity_id, [0x33; 16]);
        assert_eq!(persisted2.next_epoch_id, 3);

        // Simulate Model 1A hard power-off / rotated ContinuityId: even if flags were somehow 0 and
        // epoch matched, rotated ContinuityId MUST fail closed to full resync!
        let drv3 = FakeCbtDriver::new([0x33; 16], vol, vol_size, 0);
        {
            let mut vols = drv3.vols.lock().unwrap();
            let v = vols.get_mut(&canonical_volume_key(vol)).unwrap();
            v.instance_id = 99;
            v.continuity_id = [0x44; 16];
            v.current_epoch_id = 3;
        }
        let hub3 = VolumeCbtHub::new();
        let ((), l3) =
            hub3.capture_single_volume(Some(&drv3), vol, sub.clone(), Some(&persisted2), "sys_c", || Ok(())).unwrap();
        assert!(l3.unwrap().full_resync(), "rotated ContinuityId must fail closed to resync");

        // All-zero ContinuityId must be rejected by validate_freeze_info.
        let mut bad_freeze = FreezeInfo {
            epoch_id: 1,
            epoch_flags: STRATA_VOL_FLAG_TRACKING | STRATA_VOL_FLAG_FROZEN,
            volume_size_bytes: vol_size,
            block_count: 16,
            bitmap_bytes: 8,
            continuity_id: [0u8; 16],
        };
        assert!(validate_freeze_info(&bad_freeze, 1).is_some());
        bad_freeze.continuity_id = [0x55; 16];
        assert!(validate_freeze_info(&bad_freeze, 1).is_none());
    }

    #[test]
    fn commit_fails_closed_after_invalidation_and_invalid_arm_marks_force_resync() {
        let vol = r"\Device\HarddiskVolume8";
        let drv = FakeCbtDriver::new([0xDD; 16], vol, 16 * 65_536, 0);
        let hub = VolumeCbtHub::new();
        let sub = SubscriberId::source("vol_f");

        // In-flight lease whose volume is invalidated or marked force_resync before commit returns None.
        let (_, l1) = hub.capture_single_volume(Some(&drv), vol, sub.clone(), None, "vol_f", || Ok(())).unwrap();
        hub.mark_volume_force_resync(vol);
        assert!(l1.unwrap().commit(1, "snap-g1").is_none());

        let (_, l2) = hub.capture_single_volume(Some(&drv), vol, sub.clone(), None, "vol_f", || Ok(())).unwrap();
        hub.invalidate_source("vol_f");
        assert!(l2.unwrap().commit(2, "snap-g2").is_none());

        // Establish valid baseline, then return SUPPRESSED during arm_snapshot: try_arm_volume
        // must abort the arm and force-resync existing subscribers on the volume.
        let (_, l3) = hub.capture_single_volume(Some(&drv), vol, sub.clone(), None, "vol_f", || Ok(())).unwrap();
        let p3 = l3.unwrap().commit(3, "snap-g3").unwrap();
        assert_eq!(hub.subscriber_snapshot(vol, &sub), Some((4, 4, false, false)));

        drv.set_persistent_flags(vol, STRATA_VOL_FLAG_SUPPRESSED);
        let (_, l4) = hub.capture_single_volume(Some(&drv), vol, sub.clone(), Some(&p3), "vol_f", || Ok(())).unwrap();
        assert!(l4.is_none());
        assert_eq!(hub.subscriber_snapshot(vol, &sub), Some((0, 4, false, true)));
    }
}
