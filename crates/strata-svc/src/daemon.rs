//! Portable service daemon state machine, `CliReq` dispatcher, bounded in-memory duplex
//! pipe (for standalone CLI recovery), and Windows `LocalSystem` service runtime (`run_daemon`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
#[cfg(any(windows, test))]
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use strata_blockio::hash::canonical_hash;
use strata_proto::local::{sanitize_bounded, sanitize_text};
use strata_proto::msg::{SnapshotInfo, SourceInfo};
use strata_proto::names::check_name;

use crate::backup::BlockBackupOutcome;
use crate::cbt_hub::VolumeCbtHub;
#[cfg(not(windows))]
use crate::config::atomic_write_bytes;
#[cfg(any(not(windows), test))]
use crate::config::read_bounded_bytes;
use crate::config::{MAX_CONFIG_BYTES, SourceConfig, SourceTarget, SvcConfig};
use crate::ipc::{
    ActivityEvent, ActivityLevel, BackupDoneInfo, BackupProgress, CliReq, CliResp, DriverSummary, DriverVolumeInfo,
    MODE_MAX, NAME_MAX, SNAP_MAX, SUMMARY_MAX, ServiceSummary, SourceRunState, SourceStatus, VOLUME_MAX,
};
use crate::schedule::{compute_next_run, default_max_jitter_secs, deterministic_jitter_secs};
use crate::tracker::PersistedCbtState;

pub const SCHEDULE_STATE_FILE: &str = "schedule.json";
pub const MAX_RECENT_EVENTS: usize = 32;

const MIN_ERROR_BACKOFF_SECS: u64 = 60;
const MAX_ERROR_BACKOFF_EXP: u32 = 10;
// Match `strata_proto::BusyBackoff`'s 60s ceiling so an untrusted server cannot stall retries.
const MAX_BUSY_RETRY_MS: u32 = 60_000;

pub fn summarize_driver_volumes(summary: &DriverSummary, volumes: &[DriverVolumeInfo]) -> (bool, u32, u32) {
    if !summary.available {
        return (false, 0, 0);
    }
    let mut tracking = 0u32;
    let mut degraded = 0u32;
    for vol in volumes {
        if vol.state == "tracking" {
            tracking = tracking.saturating_add(1);
        } else if vol.state != "resync-only" {
            degraded = degraded.saturating_add(1);
        }
    }
    (true, tracking, degraded)
}

fn sanitize_progress(progress: &BackupProgress) -> BackupProgress {
    BackupProgress {
        phase: progress.phase,
        bytes_done: progress.bytes_done,
        bytes_total: progress.bytes_total,
        blocks_sent: progress.blocks_sent,
        blocks_discarded: progress.blocks_discarded,
        active_partition: progress.active_partition.as_deref().map(|p| sanitize_bounded(p, NAME_MAX)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedFileIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
    pub file_size: u64,
}

impl PersistedFileIdentity {
    pub fn matches_identity(&self, id: crate::file_cbt::FileIdentity) -> bool {
        self.volume_serial == id.volume_serial && self.file_index == id.file_index
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

// Separates server/target identity (`target_hash`) from per-source capture options (`opts_hash`)
// so offline option edits clear incremental CBT while preserving schedule history, whereas target,
// server, or missing-stamp changes fail closed and reset full persisted state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceConfigStamp {
    pub target_hash: [u8; 16],
    pub opts_hash: [u8; 16],
}

impl SourceConfigStamp {
    pub fn compute(cfg: &SvcConfig, src: &SourceConfig) -> anyhow::Result<Self> {
        let spk = cfg.server_pubkey()?;
        let target_key = src.normalized_target_key()?;

        let mut target_buf = Vec::new();
        target_buf.extend_from_slice(b"strata-src-target-v1\0");
        push_len_prefixed(&mut target_buf, cfg.server.as_bytes());
        push_len_prefixed(&mut target_buf, &spk.0);
        push_len_prefixed(&mut target_buf, cfg.name.as_bytes());
        push_len_prefixed(&mut target_buf, target_key.as_bytes());

        let mut opts_buf = Vec::new();
        opts_buf.extend_from_slice(b"strata-src-opts-v1\0");
        opts_buf.extend_from_slice(&src.resolved_block_size().to_le_bytes());
        opts_buf.extend_from_slice(&(src.exclude_globs.len() as u64).to_le_bytes());
        for glob in &src.exclude_globs {
            push_len_prefixed(&mut opts_buf, glob.as_bytes());
        }

        Ok(Self { target_hash: canonical_hash(&target_buf), opts_hash: canonical_hash(&opts_buf) })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    Unchanged,
    ClearOpts,
    ResetTarget,
}

#[derive(Debug, Clone, Default)]
pub struct SuccessRecord {
    pub snapshot: String,
    pub mode: Option<String>,
    pub cbt: Option<PersistedCbtState>,
    pub partition_cbt: BTreeMap<String, PersistedCbtState>,
    pub last_file_identity: Option<PersistedFileIdentity>,
    pub config_stamp: Option<SourceConfigStamp>,
    pub now_unix: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedSourceState {
    #[serde(default)]
    pub last_run_unix: Option<i64>,
    #[serde(default)]
    pub last_snapshot: Option<String>,
    #[serde(default)]
    pub last_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cbt: Option<PersistedCbtState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partition_cbt: BTreeMap<String, PersistedCbtState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_file_identity: Option<PersistedFileIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_stamp: Option<SourceConfigStamp>,
}

impl PersistedSourceState {
    pub fn is_empty(&self) -> bool {
        self.last_run_unix.is_none()
            && self.last_snapshot.is_none()
            && self.last_mode.is_none()
            && self.cbt.is_none()
            && self.partition_cbt.is_empty()
            && self.last_file_identity.is_none()
            && self.config_stamp.is_none()
    }

    pub fn record_success(&mut self, rec: SuccessRecord) {
        self.last_run_unix = Some(rec.now_unix);
        self.last_snapshot = Some(rec.snapshot);
        self.last_mode = rec.mode;
        self.cbt = rec.cbt;
        self.partition_cbt = rec.partition_cbt;
        self.last_file_identity = rec.last_file_identity;
        self.config_stamp = rec.config_stamp;
    }

    fn clear_incremental_state(&mut self, new_stamp: SourceConfigStamp) {
        self.cbt = None;
        self.partition_cbt.clear();
        self.last_file_identity = None;
        if self.last_run_unix.is_none() && self.last_snapshot.is_none() && self.last_mode.is_none() {
            self.config_stamp = None;
        } else {
            self.config_stamp = Some(new_stamp);
        }
    }

    pub fn reconcile_with_config(&mut self, cfg: &SvcConfig, src: &SourceConfig) -> anyhow::Result<ReconcileOutcome> {
        let expected = SourceConfigStamp::compute(cfg, src)?;
        if self.is_empty() {
            return Ok(ReconcileOutcome::Unchanged);
        }
        match self.config_stamp {
            Some(stamp) if stamp == expected => Ok(ReconcileOutcome::Unchanged),
            Some(stamp) if stamp.target_hash == expected.target_hash => {
                self.clear_incremental_state(expected);
                Ok(ReconcileOutcome::ClearOpts)
            }
            // Absent `config_stamp` or changed `target_hash` fails closed to a full reset.
            None | Some(_) => {
                *self = Self::default();
                Ok(ReconcileOutcome::ResetTarget)
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedScheduleState {
    #[serde(default)]
    pub sources: BTreeMap<String, PersistedSourceState>,
}

impl PersistedScheduleState {
    #[cfg(any(not(windows), test))]
    fn load(state_dir: &Path) -> anyhow::Result<Self> {
        let path = state_dir.join(SCHEDULE_STATE_FILE);
        match read_bounded_bytes(&path, MAX_CONFIG_BYTES) {
            Ok(bytes) => {
                let text = String::from_utf8(bytes).with_context(|| format!("decoding UTF-8 in {}", path.display()))?;
                serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn load_protected(state_dir: &Path) -> anyhow::Result<Self> {
        #[cfg(windows)]
        {
            let path = state_dir.join(SCHEDULE_STATE_FILE);
            match crate::win::dpapi::read_protected_file_optional(&path, MAX_CONFIG_BYTES)? {
                Some(bytes) => {
                    let text =
                        String::from_utf8(bytes).with_context(|| format!("decoding UTF-8 in {}", path.display()))?;
                    serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
                }
                None => Ok(Self::default()),
            }
        }
        #[cfg(not(windows))]
        {
            Self::load(state_dir)
        }
    }

    pub fn save_atomic(&self, state_dir: &Path) -> anyhow::Result<()> {
        let mut bytes = serde_json::to_vec_pretty(self).context("serializing schedule state")?;
        bytes.push(b'\n');
        #[cfg(windows)]
        {
            let dir = crate::win::dpapi::ensure_protected_dir_pinned(state_dir)?;
            crate::win::atomic_write_file_in_dir(&dir, SCHEDULE_STATE_FILE, &bytes)
                .with_context(|| format!("writing {}", state_dir.join(SCHEDULE_STATE_FILE).display()))
        }
        #[cfg(not(windows))]
        {
            std::fs::create_dir_all(state_dir).with_context(|| format!("creating {}", state_dir.display()))?;
            atomic_write_bytes(&state_dir.join(SCHEDULE_STATE_FILE), &bytes)
        }
    }

    pub fn record_success(&mut self, source: &str, rec: SuccessRecord) {
        self.sources.entry(source.to_string()).or_default().record_success(rec);
    }
}

/// Loads persisted `schedule.json` during Standby -> Active activation. Returns
/// `(persisted, should_persist, load_error)`: when `schedule.json` exists but is unreadable,
/// `should_persist` is `false` so callers preserve the on-disk file instead of clobbering it.
pub fn prepare_reload_persisted(
    was_standby: bool,
    state_dir: &Path,
) -> (Option<PersistedScheduleState>, bool, Option<anyhow::Error>) {
    if !was_standby {
        return (None, true, None);
    }
    match PersistedScheduleState::load_protected(state_dir) {
        Ok(st) => (Some(st), true, None),
        Err(e) => (None, false, Some(e)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRuntimeStatus {
    pub name: String,
    pub config: SourceConfig,
    pub running: bool,
    pub progress: Option<BackupProgress>,
    pub persisted: PersistedSourceState,
    pub last_error: Option<String>,
    pub busy_attempts: u32,
    identity: u64,
    retry_at_unix: Option<i64>,
    // Set when a brand-new source arrives via `reload_config` so its first automatic backup waits
    // for its normal interval + jitter instead of racing with an immediate `strata backup <source>`.
    added_at_unix: Option<i64>,
}

impl SourceRuntimeStatus {
    fn new(
        name: String,
        config: SourceConfig,
        persisted: PersistedSourceState,
        identity: u64,
        added_at_unix: Option<i64>,
    ) -> Self {
        Self {
            name,
            config,
            running: false,
            progress: None,
            persisted,
            last_error: None,
            busy_attempts: 0,
            identity,
            retry_at_unix: None,
            added_at_unix,
        }
    }

    fn interval_and_jitter(&self) -> (u64, u64) {
        let interval = self.config.interval_secs().unwrap_or(3_600);
        let jitter = default_max_jitter_secs(interval);
        (interval, jitter)
    }

    pub fn effective_next_due(&self, now_unix: i64) -> i64 {
        let (interval, jitter) = self.interval_and_jitter();
        if let Some(retry_at) = self.retry_at_unix {
            let max_wait = interval.saturating_add(jitter).min(i64::MAX as u64);
            // Fire immediately on large backward clock jumps so the retry executes and
            // re-anchors `retry_at_unix` (or clears it on success) instead of chasing a moving horizon.
            if retry_at > now_unix && retry_at.abs_diff(now_unix) > max_wait {
                return now_unix;
            }
            return retry_at;
        }
        let basis = self.persisted.last_run_unix.or(self.added_at_unix);
        compute_next_run(&self.name, interval, jitter, basis, now_unix).run_at_unix
    }

    pub fn to_ipc_status(&self, now_unix: i64) -> SourceStatus {
        let state = if self.running {
            SourceRunState::Running
        } else if self.last_error.is_some() {
            SourceRunState::Error
        } else {
            SourceRunState::Idle
        };
        let next_run_unix = if self.running { None } else { Some(self.effective_next_due(now_unix)) };
        SourceStatus {
            name: self.name.clone(),
            volume: sanitize_bounded(&self.config.status_target(), VOLUME_MAX),
            state,
            last_run_unix: self.persisted.last_run_unix,
            next_run_unix,
            last_snapshot: self.persisted.last_snapshot.as_deref().map(|s| sanitize_bounded(s, SNAP_MAX)),
            last_error: self.last_error.as_deref().map(sanitize_text),
            mode: self.persisted.last_mode.as_deref().map(|s| sanitize_bounded(s, MODE_MAX)),
            progress: if self.running { self.progress.as_ref().map(sanitize_progress) } else { None },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeginRunError {
    NotConfigured,
    NotFound,
    AlreadyRunning,
}

#[derive(Debug)]
pub struct ServiceState {
    cfg: Option<SvcConfig>,
    sources: BTreeMap<String, SourceRuntimeStatus>,
    running_sources: BTreeSet<String>,
    next_identity: u64,
    recent_events: VecDeque<ActivityEvent>,
    cbt_hub: Arc<VolumeCbtHub>,
}

impl ServiceState {
    pub fn standby() -> Self {
        Self {
            cfg: None,
            sources: BTreeMap::new(),
            running_sources: BTreeSet::new(),
            next_identity: 1,
            recent_events: VecDeque::new(),
            cbt_hub: Arc::new(VolumeCbtHub::new()),
        }
    }

    #[cfg(test)]
    fn new(cfg: SvcConfig, now_unix: i64) -> anyhow::Result<Self> {
        Self::with_persisted(cfg, &PersistedScheduleState::default(), now_unix)
    }

    #[cfg(test)]
    fn with_persisted(cfg: SvcConfig, persisted: &PersistedScheduleState, now_unix: i64) -> anyhow::Result<Self> {
        Ok(Self::with_persisted_reconciled(cfg, persisted, now_unix)?.0)
    }

    pub fn with_persisted_reconciled(
        cfg: SvcConfig,
        persisted: &PersistedScheduleState,
        _now_unix: i64,
    ) -> anyhow::Result<(Self, Vec<String>)> {
        cfg.validate()?;
        let mut next_identity = 1u64;
        let mut sources = BTreeMap::new();
        let mut invalidated = Vec::new();
        for (name, src) in &cfg.sources {
            let mut prev = persisted.sources.get(name).cloned().unwrap_or_default();
            if prev.reconcile_with_config(&cfg, src)? != ReconcileOutcome::Unchanged {
                invalidated.push(name.clone());
            }
            let id = next_identity;
            next_identity = next_identity.wrapping_add(1);
            let st = SourceRuntimeStatus::new(name.clone(), src.clone(), prev, id, None);
            sources.insert(name.clone(), st);
        }
        for name in persisted.sources.keys() {
            if !cfg.sources.contains_key(name) {
                invalidated.push(name.clone());
            }
        }
        Ok((
            Self {
                cfg: Some(cfg),
                sources,
                running_sources: BTreeSet::new(),
                next_identity,
                recent_events: VecDeque::new(),
                cbt_hub: Arc::new(VolumeCbtHub::new()),
            },
            invalidated,
        ))
    }

    pub fn cbt_hub(&self) -> Arc<VolumeCbtHub> {
        Arc::clone(&self.cbt_hub)
    }

    pub fn run_identity_matches(&self, source: &str, run_identity: u64) -> bool {
        matches!(self.sources.get(source), Some(st) if st.identity == run_identity)
    }

    fn alloc_identity(&mut self) -> u64 {
        let id = self.next_identity;
        self.next_identity = self.next_identity.wrapping_add(1);
        id
    }

    pub fn is_configured(&self) -> bool {
        self.cfg.is_some()
    }

    pub fn persisted_state(&self) -> PersistedScheduleState {
        let mut sources = BTreeMap::new();
        for (name, st) in &self.sources {
            if !st.persisted.is_empty() {
                sources.insert(name.clone(), st.persisted.clone());
            }
        }
        PersistedScheduleState { sources }
    }

    pub fn config(&self) -> Option<&SvcConfig> {
        self.cfg.as_ref()
    }

    pub fn source(&self, name: &str) -> Option<&SourceRuntimeStatus> {
        self.sources.get(name)
    }

    pub fn statuses(&self, now_unix: i64) -> Vec<SourceStatus> {
        self.sources.values().map(|s| s.to_ipc_status(now_unix)).collect()
    }

    pub fn service_summary(
        &self,
        config_path: &Path,
        driver_available: bool,
        driver_tracking_volumes: u32,
        driver_degraded_volumes: u32,
    ) -> ServiceSummary {
        ServiceSummary {
            configured: self.cfg.is_some(),
            config_path: sanitize_bounded(&config_path.to_string_lossy(), SUMMARY_MAX),
            server: self.cfg.as_ref().map(|c| sanitize_bounded(&c.server, SUMMARY_MAX)),
            client_name: self.cfg.as_ref().map(|c| sanitize_bounded(&c.name, NAME_MAX)),
            driver_available,
            driver_tracking_volumes,
            driver_degraded_volumes,
        }
    }

    pub fn record_event(
        &mut self,
        timestamp_unix: i64,
        source: Option<&str>,
        level: ActivityLevel,
        mode: Option<&str>,
        summary: impl AsRef<str>,
        bytes_sent: u64,
    ) {
        let ev = ActivityEvent {
            timestamp_unix,
            source: source.map(|s| sanitize_bounded(s, NAME_MAX)),
            level,
            mode: mode.map(|m| sanitize_bounded(m, MODE_MAX)),
            summary: sanitize_bounded(summary.as_ref(), SUMMARY_MAX),
            bytes_sent,
        };
        if self.recent_events.len() >= MAX_RECENT_EVENTS {
            self.recent_events.pop_front();
        }
        self.recent_events.push_back(ev);
    }

    pub fn recent_events(&self) -> Vec<ActivityEvent> {
        self.recent_events.iter().rev().cloned().collect()
    }

    pub fn set_progress(&mut self, source: &str, run_identity: u64, progress: BackupProgress) {
        if let Some(st) = self.sources.get_mut(source)
            && st.running
            && st.identity == run_identity
        {
            st.progress = Some(sanitize_progress(&progress));
        }
    }

    pub fn due_sources(&self, now_unix: i64) -> Vec<String> {
        let mut due = Vec::new();
        for (name, st) in &self.sources {
            if st.running || self.running_sources.contains(name) {
                continue;
            }
            if now_unix >= st.effective_next_due(now_unix) {
                due.push(name.clone());
            }
        }
        due
    }

    pub fn next_wakeup_secs(&self, now_unix: i64) -> Option<u64> {
        self.sources
            .values()
            .filter(|s| !s.running)
            .map(|s| s.effective_next_due(now_unix).saturating_sub(now_unix).max(0) as u64)
            .min()
    }

    pub fn try_begin_run(&mut self, source: &str) -> Result<(SvcConfig, u64), BeginRunError> {
        let Some(cfg) = self.cfg.as_ref() else {
            return Err(BeginRunError::NotConfigured);
        };
        let Some(st) = self.sources.get_mut(source) else {
            return Err(BeginRunError::NotFound);
        };
        if st.running || !self.running_sources.insert(source.to_string()) {
            return Err(BeginRunError::AlreadyRunning);
        }
        st.running = true;
        st.progress = None;
        Ok((cfg.clone(), st.identity))
    }

    fn finish_run_prefix(&mut self, source: &str, run_identity: u64) -> bool {
        let matched = self.run_identity_matches(source, run_identity);
        if !matched {
            // Purge any subscriber re-inserted by a racing in-flight capture BEFORE releasing
            // `running_sources` so a removed or reconfigured source never leaks a zombie entry.
            self.cbt_hub.invalidate_source(source);
        }
        self.running_sources.remove(source);
        matched
    }

    pub fn record_success(&mut self, source: &str, run_identity: u64, mut rec: SuccessRecord) -> bool {
        let matched = self.finish_run_prefix(source, run_identity);
        let cfg = self.cfg.as_ref();
        if let Some(st) = self.sources.get_mut(source) {
            st.running = false;
            st.progress = None;
            if matched {
                rec.config_stamp = cfg.and_then(|c| SourceConfigStamp::compute(c, &st.config).ok());
                st.persisted.record_success(rec);
                st.last_error = None;
                st.busy_attempts = 0;
                st.retry_at_unix = None;
                st.added_at_unix = None;
            }
        }
        matched
    }

    pub fn record_busy(&mut self, source: &str, run_identity: u64, retry_after_ms: u32, now_unix: i64) -> bool {
        let matched = self.finish_run_prefix(source, run_identity);
        if let Some(st) = self.sources.get_mut(source) {
            st.running = false;
            st.progress = None;
            if matched {
                st.busy_attempts = st.busy_attempts.saturating_add(1);
                let (interval, _) = st.interval_and_jitter();
                let base_secs = u64::from(retry_after_ms.min(MAX_BUSY_RETRY_MS)).div_ceil(1000).max(1);
                let jitter_cap = (base_secs / 2).max(1);
                let jitter = deterministic_jitter_secs(source, u64::from(st.busy_attempts), jitter_cap);
                let delay = base_secs.saturating_add(jitter).min(interval).min(i64::MAX as u64) as i64;
                st.retry_at_unix = Some(now_unix.saturating_add(delay));
                st.last_error = Some(format!("server busy; retry in {delay}s"));
            }
        }
        matched
    }

    pub fn record_error(&mut self, source: &str, run_identity: u64, err: String, now_unix: i64) -> bool {
        let matched = self.finish_run_prefix(source, run_identity);
        if let Some(st) = self.sources.get_mut(source) {
            st.running = false;
            st.progress = None;
            if matched {
                st.busy_attempts = st.busy_attempts.saturating_add(1);
                let (interval, _) = st.interval_and_jitter();
                let shift = st.busy_attempts.saturating_sub(1).min(MAX_ERROR_BACKOFF_EXP);
                let base = MIN_ERROR_BACKOFF_SECS.saturating_mul(1u64 << shift).min(interval);
                let jitter_cap = (base / 4).max(1);
                let jitter = deterministic_jitter_secs(source, u64::from(st.busy_attempts), jitter_cap);
                let delay = base.saturating_add(jitter).min(interval).min(i64::MAX as u64) as i64;
                st.retry_at_unix = Some(now_unix.saturating_add(delay));
                st.last_error = Some(sanitize_text(err));
            }
        }
        matched
    }

    pub fn finish_cancelled(&mut self, source: &str, run_identity: u64, _now_unix: i64) -> bool {
        let matched = self.finish_run_prefix(source, run_identity);
        if let Some(st) = self.sources.get_mut(source) {
            st.running = false;
            st.progress = None;
        }
        matched
    }

    pub fn reload_config(&mut self, new_cfg: SvcConfig, now_unix: i64) -> anyhow::Result<ReloadInvalidation> {
        self.reload_config_with_persisted(new_cfg, None, now_unix)
    }

    pub fn reload_config_with_persisted(
        &mut self,
        new_cfg: SvcConfig,
        persisted: Option<&PersistedScheduleState>,
        now_unix: i64,
    ) -> anyhow::Result<ReloadInvalidation> {
        new_cfg.validate()?;
        let server_changed = self.cfg.as_ref().is_some_and(|old| {
            old.server != new_cfg.server
                || old.name != new_cfg.name
                || old.server_pubkey().ok() != new_cfg.server_pubkey().ok()
        });
        let mut invalidated_sources = Vec::new();
        let mut next_sources = BTreeMap::new();
        for (name, src) in &new_cfg.sources {
            let st = match self.sources.remove(name) {
                Some(mut prev) => {
                    let target_changed = prev.config.normalized_target_key().ok() != src.normalized_target_key().ok();
                    let opts_changed = prev.config.exclude_globs != src.exclude_globs
                        || prev.config.resolved_block_size() != src.resolved_block_size();
                    if server_changed || target_changed {
                        prev.persisted = PersistedSourceState::default();
                        prev.added_at_unix = Some(now_unix);
                    } else if opts_changed {
                        prev.persisted.clear_incremental_state(SourceConfigStamp::compute(&new_cfg, src)?);
                    }
                    if server_changed || target_changed || opts_changed {
                        prev.last_error = None;
                        prev.busy_attempts = 0;
                        prev.retry_at_unix = None;
                        prev.progress = None;
                        prev.identity = self.alloc_identity();
                        if target_changed || opts_changed {
                            invalidated_sources.push(name.clone());
                        }
                    }
                    prev.config = src.clone();
                    prev.running = self.running_sources.contains(name);
                    prev
                }
                None => {
                    let id = self.alloc_identity();
                    let mut prev_persisted = persisted.and_then(|p| p.sources.get(name)).cloned().unwrap_or_default();
                    if prev_persisted.reconcile_with_config(&new_cfg, src)? != ReconcileOutcome::Unchanged {
                        invalidated_sources.push(name.clone());
                    }
                    let added_at = if prev_persisted.last_run_unix.is_some() { None } else { Some(now_unix) };
                    let mut fresh = SourceRuntimeStatus::new(name.clone(), src.clone(), prev_persisted, id, added_at);
                    fresh.running = self.running_sources.contains(name);
                    fresh
                }
            };
            next_sources.insert(name.clone(), st);
        }
        invalidated_sources.extend(self.sources.keys().cloned());
        if let Some(p) = persisted {
            for name in p.sources.keys() {
                if !new_cfg.sources.contains_key(name) && !self.sources.contains_key(name) {
                    invalidated_sources.push(name.clone());
                }
            }
        }
        if server_changed {
            self.cbt_hub.clear_all();
        } else {
            for src in &invalidated_sources {
                self.cbt_hub.invalidate_source(src);
            }
        }
        self.cfg = Some(new_cfg);
        self.sources = next_sources;
        Ok(ReloadInvalidation { server_changed, invalidated_sources })
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReloadInvalidation {
    pub server_changed: bool,
    pub invalidated_sources: Vec<String>,
}

pub trait StatusOps {
    fn status(&self) -> (ServiceSummary, Vec<SourceStatus>);
    fn driver_status(&self) -> (DriverSummary, Vec<DriverVolumeInfo>);
    fn recent_events(&self) -> Vec<ActivityEvent>;
}

pub trait DaemonOps: StatusOps {
    fn run_backup(&self, source: &str) -> anyhow::Result<BlockBackupOutcome>;
    fn list_sources(&self) -> anyhow::Result<Vec<SourceInfo>>;
    fn list_snapshots(&self, source: &str) -> anyhow::Result<Vec<SnapshotInfo>>;
    fn reload_config(&self) -> anyhow::Result<()>;
}

/// Dispatches read-only observability requests for `\\.\pipe\strata-svc-status`, structurally
/// rejecting any mutating or remote-server command.
pub fn dispatch_status_request(req: CliReq, ops: &dyn StatusOps) -> Vec<CliResp> {
    match req {
        CliReq::Status => {
            let (summary, sources) = ops.status();
            let mut out = Vec::with_capacity(sources.len() + 2);
            out.push(CliResp::ServiceState(summary));
            out.extend(sources.into_iter().map(CliResp::SourceStatus));
            out.push(CliResp::ListEnd);
            out
        }
        CliReq::DriverStatus => {
            let (summary, volumes) = ops.driver_status();
            let mut out = Vec::with_capacity(volumes.len() + 2);
            out.push(CliResp::DriverInfo(summary));
            out.extend(volumes.into_iter().map(CliResp::DriverVolume));
            out.push(CliResp::ListEnd);
            out
        }
        CliReq::RecentEvents => {
            let mut out: Vec<CliResp> = ops.recent_events().into_iter().map(CliResp::ActivityEvent).collect();
            out.push(CliResp::ListEnd);
            out
        }
        CliReq::RunBackup { .. } | CliReq::ListSources | CliReq::ListSnapshots { .. } | CliReq::ReloadConfig => {
            vec![CliResp::err("operation not permitted on read-only status pipe")]
        }
    }
}

pub fn dispatch_cli_request(req: CliReq, ops: &dyn DaemonOps) -> Vec<CliResp> {
    match req {
        CliReq::Status | CliReq::DriverStatus | CliReq::RecentEvents => dispatch_status_request(req, ops),
        CliReq::RunBackup { source } => {
            if let Err(msg) = check_name("source", &source) {
                return vec![CliResp::err(msg)];
            }
            match ops.run_backup(&source) {
                Ok(out) => vec![CliResp::BackupDone(BackupDoneInfo {
                    source,
                    mode: out.mode_str().to_string(),
                    snapshot: out.snapshot,
                    blocks_sent: out.stats.blocks_sent,
                    blocks_discarded: out.stats.blocks_discarded,
                    bytes_sent: out.stats.bytes_sent,
                })],
                Err(e) => vec![CliResp::err(format!("{e:#}"))],
            }
        }
        CliReq::ListSources => match ops.list_sources() {
            Ok(list) => {
                let mut out: Vec<CliResp> = list.into_iter().map(CliResp::Source).collect();
                out.push(CliResp::ListEnd);
                out
            }
            Err(e) => vec![CliResp::err(format!("{e:#}"))],
        },
        CliReq::ListSnapshots { source } => {
            if let Err(msg) = check_name("source", &source) {
                return vec![CliResp::err(msg)];
            }
            match ops.list_snapshots(&source) {
                Ok(list) => {
                    let mut out: Vec<CliResp> = list.into_iter().map(CliResp::Snapshot).collect();
                    out.push(CliResp::ListEnd);
                    out
                }
                Err(e) => vec![CliResp::err(format!("{e:#}"))],
            }
        }
        CliReq::ReloadConfig => match ops.reload_config() {
            Ok(()) => vec![CliResp::Ok],
            Err(e) => vec![CliResp::err(format!("{e:#}"))],
        },
    }
}

struct RingInner {
    buf: VecDeque<u8>,
    cap: usize,
    closed: bool,
}

struct ByteRing {
    state: Mutex<RingInner>,
    not_empty: Condvar,
    not_full: Condvar,
}

impl ByteRing {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(RingInner { buf: VecDeque::with_capacity(cap.min(64 * 1024)), cap, closed: false }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
        })
    }

    fn close(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }
}

/// Bounded in-process bidirectional byte pipe used by standalone `strata-cli` recovery when
/// invoked outside `LocalSystem` (where `LocalService` AppContainer token creation is unavailable).
pub struct MemoryPipeEnd {
    rx: Arc<ByteRing>,
    tx: Arc<ByteRing>,
    cancel: Option<Arc<AtomicBool>>,
}

impl MemoryPipeEnd {
    pub fn pair(capacity: usize) -> (Self, Self) {
        let a_to_b = ByteRing::new(capacity.max(4096));
        let b_to_a = ByteRing::new(capacity.max(4096));
        (
            Self { rx: Arc::clone(&b_to_a), tx: Arc::clone(&a_to_b), cancel: None },
            Self { rx: a_to_b, tx: b_to_a, cancel: None },
        )
    }

    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    fn cancelled(&self) -> bool {
        self.cancel.as_deref().is_some_and(|c| c.load(Ordering::Acquire))
    }
}

impl Read for MemoryPipeEnd {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.cancelled() {
            // Never return `ErrorKind::Interrupted`: `read_exact` / `read_local_frame` retry it forever.
            return Err(io::Error::other("pipe read cancelled"));
        }
        let mut st = self.rx.state.lock().unwrap_or_else(|e| e.into_inner());
        while st.buf.is_empty() && !st.closed {
            if self.cancelled() {
                return Err(io::Error::other("pipe read cancelled"));
            }
            let (guard, _) = self
                .rx
                .not_empty
                .wait_timeout(st, std::time::Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
        if st.buf.is_empty() {
            return Ok(0);
        }
        let (a, b) = st.buf.as_slices();
        let n1 = a.len().min(out.len());
        out[..n1].copy_from_slice(&a[..n1]);
        let mut total = n1;
        if total < out.len() && !b.is_empty() {
            let n2 = b.len().min(out.len() - total);
            out[total..total + n2].copy_from_slice(&b[..n2]);
            total += n2;
        }
        st.buf.drain(..total);
        self.rx.not_full.notify_all();
        Ok(total)
    }
}

impl Write for MemoryPipeEnd {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.cancelled() {
            return Err(io::Error::other("pipe write cancelled"));
        }
        let mut st = self.tx.state.lock().unwrap_or_else(|e| e.into_inner());
        while st.buf.len() >= st.cap && !st.closed {
            if self.cancelled() {
                return Err(io::Error::other("pipe write cancelled"));
            }
            let (guard, _) = self
                .tx
                .not_full
                .wait_timeout(st, std::time::Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
        }
        if st.closed {
            return Err(io::Error::new(ErrorKind::BrokenPipe, "memory pipe closed"));
        }
        let avail = st.cap.saturating_sub(st.buf.len());
        let n = avail.min(data.len());
        st.buf.extend(&data[..n]);
        self.tx.not_empty.notify_all();
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for MemoryPipeEnd {
    fn drop(&mut self) {
        self.tx.close();
        self.rx.close();
    }
}

#[cfg(any(windows, test))]
struct DriverCacheState {
    fetched_at: Option<Instant>,
    summary: DriverSummary,
    volumes: Vec<DriverVolumeInfo>,
    invalidated: bool,
    invalidation_gen: u64,
    refresh_requested: bool,
    refreshing: bool,
}

/// Stale-while-revalidate cache paired with a single background refresh worker so status-pipe
/// reads return immediately inside their 2s deadline instead of blocking on HDD spin-up.
#[cfg(any(windows, test))]
struct DriverStatusCache {
    state: Mutex<DriverCacheState>,
    cv: Condvar,
}

#[cfg(any(windows, test))]
impl DriverStatusCache {
    fn new(initial_summary: DriverSummary, initial_volumes: Vec<DriverVolumeInfo>, trigger_initial: bool) -> Self {
        Self {
            state: Mutex::new(DriverCacheState {
                fetched_at: None,
                summary: initial_summary,
                volumes: initial_volumes,
                invalidated: trigger_initial,
                invalidation_gen: 0,
                refresh_requested: trigger_initial,
                refreshing: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn snapshot_or_trigger(&self, ttl: Duration) -> (DriverSummary, Vec<DriverVolumeInfo>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = !st.invalidated && st.fetched_at.is_some_and(|t| t.elapsed() < ttl);
        if !fresh && !st.refreshing && !st.refresh_requested {
            st.refresh_requested = true;
            self.cv.notify_one();
        }
        (st.summary.clone(), st.volumes.clone())
    }

    fn invalidate_and_trigger(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.invalidation_gen = st.invalidation_gen.wrapping_add(1);
        st.invalidated = true;
        st.refresh_requested = true;
        self.cv.notify_one();
    }

    fn wake_all(&self) {
        let _guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }

    fn run_refresh_loop(
        &self,
        cancel: &AtomicBool,
        poll_interval: Duration,
        mut fetch: impl FnMut() -> (DriverSummary, Vec<DriverVolumeInfo>),
    ) {
        loop {
            let req_gen = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                while !st.refresh_requested && !cancel.load(Ordering::Acquire) {
                    let (next, _) = self.cv.wait_timeout(st, poll_interval).unwrap_or_else(|e| e.into_inner());
                    st = next;
                }
                if cancel.load(Ordering::Acquire) {
                    return;
                }
                st.refresh_requested = false;
                st.refreshing = true;
                st.invalidation_gen
            };
            let (summary, volumes) = fetch();
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.summary = summary;
            st.volumes = volumes;
            st.fetched_at = Some(Instant::now());
            st.refreshing = false;
            if st.invalidation_gen == req_gen {
                st.invalidated = false;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupSidecarTarget {
    Volume { prev_had_cbt: bool, prev_had_exclusions: bool },
    Disk { prev_had_cbt: bool, prev_had_exclusions: bool },
    File,
}

impl BackupSidecarTarget {
    pub fn from_prev(
        target: SourceTarget<'_>,
        prev_cbt: Option<&PersistedCbtState>,
        prev_partition_cbt: &BTreeMap<String, PersistedCbtState>,
    ) -> Self {
        match target {
            SourceTarget::Volume(_) => Self::Volume {
                prev_had_cbt: prev_cbt.is_some(),
                prev_had_exclusions: prev_cbt.is_some_and(|c| c.has_exclusions),
            },
            SourceTarget::Disk(_) => Self::Disk {
                prev_had_cbt: !prev_partition_cbt.is_empty(),
                prev_had_exclusions: prev_partition_cbt.values().any(|c| c.has_exclusions),
            },
            SourceTarget::File(_) => Self::File,
        }
    }
}

pub fn delete_source_sidecars(state_dir: &Path, source: &str) {
    crate::file_cbt::delete_extent_map(state_dir, source);
    crate::exclusions::delete_source_exclusion_maps(state_dir, source);
}

// Persist extent/exclusion sidecars strictly BEFORE `schedule.json` so a crash between the two
// leaves a snapshot-head mismatch and fails closed to full resync on the next run.
pub fn persist_backup_sidecars(
    state_dir: &Path,
    source: &str,
    target: BackupSidecarTarget,
    out: &BlockBackupOutcome,
    mut warn: impl FnMut(&str),
) {
    match target {
        BackupSidecarTarget::Volume { prev_had_cbt, prev_had_exclusions } => {
            let key = crate::exclusions::ExclusionMapKey::Volume { source };
            if let Some(map) = out.volume_exclusions.as_ref() {
                if let Err(e) = map.save_atomic(state_dir, key) {
                    warn(&format!("failed to persist exclusion map for '{source}': {e:#}"));
                    crate::exclusions::delete_exclusion_map(state_dir, key);
                }
            } else if prev_had_exclusions || (!prev_had_cbt && out.cbt_state.is_some()) {
                crate::exclusions::delete_exclusion_map(state_dir, key);
            }
        }
        BackupSidecarTarget::Disk { prev_had_cbt, prev_had_exclusions } => {
            for (part, map) in &out.partition_exclusions {
                let key = crate::exclusions::ExclusionMapKey::DiskPartition { source, part };
                if let Err(e) = map.save_atomic(state_dir, key) {
                    warn(&format!("failed to persist exclusion map for '{source}' partition '{part}': {e:#}"));
                    crate::exclusions::delete_exclusion_map(state_dir, key);
                }
            }
            if !out.partition_exclusions.is_empty()
                || prev_had_exclusions
                || (!prev_had_cbt && !out.partition_cbt.is_empty())
            {
                crate::exclusions::prune_disk_exclusion_maps(state_dir, source, |part| {
                    out.partition_exclusions.contains_key(part)
                });
            }
        }
        BackupSidecarTarget::File => {
            if let Some(ext) = out.file_extents.as_ref() {
                if let Err(e) = ext.save_atomic(state_dir, source) {
                    warn(&format!("failed to persist extent map for '{source}': {e:#}"));
                    crate::file_cbt::delete_extent_map(state_dir, source);
                }
            } else {
                crate::file_cbt::delete_extent_map(state_dir, source);
            }
        }
    }
}

#[cfg(windows)]
pub use win_daemon::run_daemon;

#[cfg(windows)]
mod win_daemon {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use anyhow::{Context, bail};
    use strata_proto::crypto::Ed25519Seed;
    use strata_proto::local::sanitize_bounded;
    use strata_proto::msg::{SnapshotInfo, SourceInfo};
    use strata_proto::names::unix_now;

    use super::{
        BackupSidecarTarget, BeginRunError, DaemonOps, DriverStatusCache, PersistedScheduleState, ServiceState,
        StatusOps, SuccessRecord, delete_source_sidecars, dispatch_cli_request, dispatch_status_request,
        persist_backup_sidecars, prepare_reload_persisted, summarize_driver_volumes,
    };
    use crate::backup::{BlockBackupOutcome, ClientAuth, DynPipe, NetSession, ServerBusyError};
    use crate::cbt_hub::VolumeCbtHub;
    use crate::cbt_ioctl::{driver_state_str, format_boot_id, format_driver_flags};
    use crate::config::{SourceTarget, SvcConfig};
    use crate::ipc::{
        ADMIN_PIPE_NAME, ActivityEvent, ActivityLevel, BackupProgress, CliReq, CliResp, DriverSummary,
        DriverVolumeInfo, STATUS_PIPE_NAME, SUMMARY_MAX, ServiceSummary, SourceStatus, recv_msg, send_msg,
    };
    use crate::win::cbt::{DriverTopologyCache, KernelCbtClient, driver_summary_from_info, query_driver_status_cached};
    use crate::win::eventlog::EventLogger;
    use crate::win::{ComGuard, OwnedHandle, appcontainer, dpapi, enable_privileges, flatten_err, pipe};

    const SCHEDULER_POLL_MAX: Duration = Duration::from_millis(500);
    const STATUS_PIPE_IO_TIMEOUT: Duration = Duration::from_secs(2);
    const DRIVER_STATUS_CACHE_TTL: Duration = Duration::from_secs(10);

    struct ActiveCliGuard<'a>(&'a AtomicUsize);

    impl Drop for ActiveCliGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    struct RuntimeInner {
        state: ServiceState,
        seed: Option<Ed25519Seed>,
        // Set when `schedule.json` was unreadable at startup or Standby activation so reloads do
        // not overwrite the on-disk file until a backup commits fresh state.
        schedule_unreadable: bool,
    }

    fn delete_source_sidecars_in_dirs(primary: &Path, secondary: Option<&Path>, source: &str) {
        delete_source_sidecars(primary, source);
        if let Some(dir) = secondary
            && dir != primary
        {
            delete_source_sidecars(dir, source);
        }
    }

    struct RunningGuard<'a> {
        inner: &'a Mutex<RuntimeInner>,
        persist_lock: &'a Mutex<()>,
        topology_cache: &'a DriverTopologyCache,
        driver_cache: &'a DriverStatusCache,
        state_dir: PathBuf,
        source: String,
        run_identity: u64,
        armed: bool,
    }

    impl<'a> RunningGuard<'a> {
        fn new(
            inner: &'a Mutex<RuntimeInner>,
            persist_lock: &'a Mutex<()>,
            topology_cache: &'a DriverTopologyCache,
            driver_cache: &'a DriverStatusCache,
            state_dir: PathBuf,
            source: String,
            run_identity: u64,
        ) -> Self {
            Self { inner, persist_lock, topology_cache, driver_cache, state_dir, source, run_identity, armed: true }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for RunningGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _persist = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
                let stale_cur_dir = {
                    let rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    (!rt.state.run_identity_matches(&self.source, self.run_identity))
                        .then(|| rt.state.config().map(|c| c.state_dir.clone()))
                };
                if let Some(cur_dir) = stale_cur_dir {
                    delete_source_sidecars_in_dirs(&self.state_dir, cur_dir.as_deref(), &self.source);
                }
                let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                rt.state.finish_cancelled(&self.source, self.run_identity, unix_now());
                drop(rt);
                self.topology_cache.invalidate_source(&self.source);
                self.driver_cache.invalidate_and_trigger();
            }
        }
    }

    struct DaemonRuntime<'a> {
        config_path: PathBuf,
        inner: Mutex<RuntimeInner>,
        // Serializes `reload_config` (lock order: `reload_lock` -> `persist_lock` -> `inner`).
        reload_lock: Mutex<()>,
        // Serializes `extents-*.bin`, `exclusions.*.bin`, and `schedule.json` atomic saves
        // (lock order: `persist_lock` -> `inner`) so concurrent completions/reloads cannot
        // overwrite a newer state snapshot with an older one.
        persist_lock: Mutex<()>,
        topology_cache: DriverTopologyCache,
        driver_cache: DriverStatusCache,
        cbt_hub: Arc<VolumeCbtHub>,
        wake_lock: Mutex<()>,
        wake_cv: Condvar,
        cancel: Arc<AtomicBool>,
        logger: &'a EventLogger,
    }

    impl DaemonRuntime<'_> {
        fn invalidate_driver_cache(&self) {
            self.topology_cache.invalidate();
            self.driver_cache.invalidate_and_trigger();
        }

        fn invalidate_source_driver_cache(&self, source: &str) {
            self.topology_cache.invalidate_source(source);
            self.driver_cache.invalidate_and_trigger();
        }

        fn cached_driver_status(&self) -> (DriverSummary, Vec<DriverVolumeInfo>) {
            self.driver_cache.snapshot_or_trigger(DRIVER_STATUS_CACHE_TTL)
        }

        fn run_backup_inner(&self, source: &str, scheduled: bool) -> anyhow::Result<Option<BlockBackupOutcome>> {
            let (cfg_snap, seed_snap, run_identity, prev_cbt, prev_partition_cbt, prev_file_identity) = {
                let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !rt.state.is_configured() {
                    bail!("MesaStrata service is in Standby mode (run 'strata init' first)");
                }
                // Validate key availability BEFORE `try_begin_run` so a missing seed cannot leave
                // `source` marked running with no `RunningGuard` to clear it.
                let seed = rt.seed.clone().context("MesaStrata service key not loaded (Standby mode)")?;
                match rt.state.try_begin_run(source) {
                    Ok((cfg, id)) => {
                        let persisted = rt.state.source(source).map(|s| &s.persisted);
                        let cbt = persisted.and_then(|p| p.cbt.clone());
                        let part_cbt = persisted.map(|p| p.partition_cbt.clone()).unwrap_or_default();
                        let file_id = persisted.and_then(|p| p.last_file_identity);
                        (cfg, seed, id, cbt, part_cbt, file_id)
                    }
                    Err(BeginRunError::NotConfigured) => {
                        bail!("MesaStrata service is in Standby mode (run 'strata init' first)");
                    }
                    Err(BeginRunError::NotFound) => bail!("no source {source:?} in service config"),
                    Err(BeginRunError::AlreadyRunning) => {
                        if scheduled {
                            return Ok(None);
                        }
                        bail!("backup for source {source:?} is already running");
                    }
                }
            };

            let mut guard = RunningGuard::new(
                &self.inner,
                &self.persist_lock,
                &self.topology_cache,
                &self.driver_cache,
                cfg_snap.state_dir.clone(),
                source.to_string(),
                run_identity,
            );
            // Refresh in-memory `strata-drv` status without dropping cached topology so starting
            // one source's backup never re-probes sleeping sibling HDDs.
            self.driver_cache.invalidate_and_trigger();
            let _com = ComGuard::init()?;

            self.logger.info(&format!("starting backup for source '{source}'"));
            let progress_cb = |progress: BackupProgress| {
                let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                rt.state.set_progress(source, run_identity, progress);
            };
            let target = cfg_snap.source(source)?.target()?;
            let sidecar_target = BackupSidecarTarget::from_prev(target, prev_cbt.as_ref(), &prev_partition_cbt);
            let res = match target {
                SourceTarget::Volume(_) => crate::backup::backup_volume_source(
                    &cfg_snap,
                    source,
                    &self.cbt_hub,
                    prev_cbt,
                    &seed_snap,
                    &self.cancel,
                    Some(&progress_cb),
                ),
                SourceTarget::Disk(_) => crate::backup::backup_disk_source(
                    &cfg_snap,
                    source,
                    &self.cbt_hub,
                    prev_partition_cbt,
                    &seed_snap,
                    &self.cancel,
                    Some(&progress_cb),
                ),
                SourceTarget::File(_) => crate::backup::backup_file_source(
                    &cfg_snap,
                    source,
                    &self.cbt_hub,
                    prev_cbt,
                    prev_file_identity,
                    &seed_snap,
                    &self.cancel,
                    Some(&progress_cb),
                ),
            };
            let now = unix_now();

            match res {
                Ok(out) => {
                    let mode = out.mode_str().to_string();
                    let summary = format!(
                        "committed {} ({} sent, {} discarded)",
                        out.snapshot, out.stats.blocks_sent, out.stats.blocks_discarded
                    );
                    {
                        let _persist = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
                        let (matched, state_dir, cur_dir) = {
                            let rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                            let matched = rt.state.run_identity_matches(source, run_identity);
                            let cur_dir = rt.state.config().map(|c| c.state_dir.clone());
                            let state_dir = cur_dir.clone().unwrap_or_else(|| cfg_snap.state_dir.clone());
                            (matched, state_dir, cur_dir)
                        };
                        if matched {
                            persist_backup_sidecars(&state_dir, source, sidecar_target, &out, |w| self.logger.warn(w));
                        } else {
                            delete_source_sidecars_in_dirs(&cfg_snap.state_dir, cur_dir.as_deref(), source);
                        }
                        let save = {
                            let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                            let applied = rt.state.record_success(
                                source,
                                run_identity,
                                SuccessRecord {
                                    snapshot: out.snapshot.clone(),
                                    mode: Some(mode.clone()),
                                    cbt: out.cbt_state.clone(),
                                    partition_cbt: out.partition_cbt.clone(),
                                    last_file_identity: out.file_identity,
                                    config_stamp: None,
                                    now_unix: now,
                                },
                            );
                            rt.state.record_event(
                                now,
                                Some(source),
                                ActivityLevel::Info,
                                Some(&mode),
                                summary,
                                out.stats.bytes_sent,
                            );
                            applied
                                .then(|| rt.state.config().map(|c| (c.state_dir.clone(), rt.state.persisted_state())))
                                .flatten()
                        };
                        if let Some((state_dir, persisted)) = save {
                            match persisted.save_atomic(&state_dir) {
                                Ok(()) => {
                                    self.inner.lock().unwrap_or_else(|e| e.into_inner()).schedule_unreadable = false;
                                }
                                Err(e) => {
                                    self.logger.warn(&format!("failed to persist schedule state: {e:#}"));
                                }
                            }
                        }
                    }
                    guard.disarm();
                    self.invalidate_source_driver_cache(source);
                    self.logger.info(&format!(
                        "backup completed for source '{source}': mode={mode} snapshot={} blocks_sent={} blocks_discarded={} bytes_sent={}",
                        out.snapshot, out.stats.blocks_sent, out.stats.blocks_discarded, out.stats.bytes_sent
                    ));
                    Ok(Some(out))
                }
                Err(e) => {
                    let cancelled = self.cancel.load(Ordering::Acquire);
                    {
                        let _persist = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
                        let stale_cur_dir = {
                            let rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                            (!rt.state.run_identity_matches(source, run_identity))
                                .then(|| rt.state.config().map(|c| c.state_dir.clone()))
                        };
                        if let Some(cur_dir) = stale_cur_dir {
                            delete_source_sidecars_in_dirs(&cfg_snap.state_dir, cur_dir.as_deref(), source);
                        }
                        let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if cancelled {
                            rt.state.finish_cancelled(source, run_identity, now);
                            rt.state.record_event(now, Some(source), ActivityLevel::Warn, None, "backup cancelled", 0);
                        } else if let Some(busy) = e.downcast_ref::<ServerBusyError>() {
                            rt.state.record_busy(source, run_identity, busy.retry_after_ms, now);
                            rt.state.record_event(
                                now,
                                Some(source),
                                ActivityLevel::Warn,
                                None,
                                format!("server busy (retry after {}ms)", busy.retry_after_ms),
                                0,
                            );
                        } else {
                            rt.state.record_error(source, run_identity, format!("{e:#}"), now);
                            rt.state.record_event(
                                now,
                                Some(source),
                                ActivityLevel::Error,
                                None,
                                format!("backup failed: {e:#}"),
                                0,
                            );
                        }
                    }
                    guard.disarm();
                    self.invalidate_source_driver_cache(source);
                    if cancelled {
                        self.logger.warn(&format!("backup cancelled for source '{source}'"));
                    } else if let Some(busy) = e.downcast_ref::<ServerBusyError>() {
                        self.logger.warn(&format!(
                            "server busy for source '{source}' (retry_after_ms={}); rescheduled with jitter",
                            busy.retry_after_ms
                        ));
                    } else {
                        self.logger.error(&format!("backup failed for source '{source}': {e:#}"));
                    }
                    Err(e)
                }
            }
        }

        fn with_net_session<T>(
            &self,
            f: impl FnOnce(&mut NetSession<DynPipe<'_>, DynPipe<'_>>) -> anyhow::Result<T>,
        ) -> anyhow::Result<T> {
            let (server, server_pubkey, name, compression, seed) = {
                let rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let cfg =
                    rt.state.config().context("MesaStrata service is in Standby mode (run 'strata init' first)")?;
                let seed = rt.seed.clone().context("MesaStrata service key not loaded (Standby mode)")?;
                (cfg.server.clone(), cfg.server_pubkey()?, cfg.name.clone(), cfg.compression, seed)
            };
            let auth = ClientAuth::Seed(seed);
            appcontainer::with_net_session(
                &server,
                server_pubkey,
                &name,
                compression,
                &auth,
                false,
                Arc::clone(&self.cancel),
                f,
            )
        }
    }

    impl StatusOps for DaemonRuntime<'_> {
        fn status(&self) -> (ServiceSummary, Vec<SourceStatus>) {
            let (drv_summary, drv_vols) = self.cached_driver_status();
            let (drv_avail, drv_tracking, drv_degraded) = summarize_driver_volumes(&drv_summary, &drv_vols);
            let now = unix_now();
            let rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let summary = rt.state.service_summary(&self.config_path, drv_avail, drv_tracking, drv_degraded);
            let sources = rt.state.statuses(now);
            (summary, sources)
        }

        fn driver_status(&self) -> (DriverSummary, Vec<DriverVolumeInfo>) {
            self.cached_driver_status()
        }

        fn recent_events(&self) -> Vec<ActivityEvent> {
            self.inner.lock().unwrap_or_else(|e| e.into_inner()).state.recent_events()
        }
    }

    impl DaemonOps for DaemonRuntime<'_> {
        fn run_backup(&self, source: &str) -> anyhow::Result<BlockBackupOutcome> {
            self.run_backup_inner(source, false)?.context("backup skipped unexpectedly")
        }

        fn list_sources(&self) -> anyhow::Result<Vec<SourceInfo>> {
            self.with_net_session(|s| s.list_sources())
        }

        fn list_snapshots(&self, source: &str) -> anyhow::Result<Vec<SnapshotInfo>> {
            self.with_net_session(|s| s.list_snapshots(source))
        }

        fn reload_config(&self) -> anyhow::Result<()> {
            let _reload = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());
            let abs_config = ensure_config_dir(&self.config_path)?;
            let new_cfg = SvcConfig::load_protected(&abs_config)?;
            let new_seed = load_protected_state_and_key(&new_cfg)?;
            let was_standby = !self.inner.lock().unwrap_or_else(|e| e.into_inner()).state.is_configured();
            let (persisted, should_persist, load_err) = prepare_reload_persisted(was_standby, &new_cfg.state_dir);
            if let Some(e) = load_err {
                self.logger
                    .warn(&format!("preserving unreadable schedule state in {}: {e:#}", new_cfg.state_dir.display()));
            }
            let now = unix_now();
            let src_count = new_cfg.sources.len();
            let new_state_dir = new_cfg.state_dir.clone();
            let new_source_names: Vec<String> = new_cfg.sources.keys().cloned().collect();
            {
                let _persist = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
                let (old_state_dir, old_source_names, inv, save_state) = {
                    let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let old_dir = rt.state.config().map(|c| c.state_dir.clone());
                    let old_names: Vec<String> =
                        rt.state.config().map(|c| c.sources.keys().cloned().collect()).unwrap_or_default();
                    let inv = rt.state.reload_config_with_persisted(new_cfg, persisted.as_ref(), now)?;
                    rt.seed = Some(new_seed);
                    if was_standby {
                        rt.schedule_unreadable = !should_persist;
                    }
                    let msg = if was_standby {
                        format!("activated from Standby mode ({src_count} sources)")
                    } else {
                        format!("reloaded configuration ({src_count} sources)")
                    };
                    rt.state.record_event(now, None, ActivityLevel::Info, None, msg, 0);
                    let save_state = (should_persist && !rt.schedule_unreadable).then(|| rt.state.persisted_state());
                    (old_dir, old_names, inv, save_state)
                };
                if inv.server_changed {
                    let all_sources: BTreeSet<&str> = old_source_names
                        .iter()
                        .chain(new_source_names.iter())
                        .chain(inv.invalidated_sources.iter())
                        .map(String::as_str)
                        .collect();
                    for src in all_sources {
                        delete_source_sidecars_in_dirs(&new_state_dir, old_state_dir.as_deref(), src);
                    }
                } else {
                    for src in &inv.invalidated_sources {
                        delete_source_sidecars_in_dirs(&new_state_dir, old_state_dir.as_deref(), src);
                    }
                }
                if let Some(st) = save_state
                    && let Err(e) = st.save_atomic(&new_state_dir)
                {
                    self.logger.warn(&format!("failed to persist schedule state after reload: {e:#}"));
                }
            }
            self.invalidate_driver_cache();
            self.wake_cv.notify_all();
            self.logger.info(&format!("reloaded configuration from {}", self.config_path.display()));
            Ok(())
        }
    }

    fn serve_cli_client(mut client: pipe::PipeEnd, runtime: &DaemonRuntime<'_>) {
        loop {
            match recv_msg::<_, CliReq>(&mut client) {
                Ok(Some(req)) => {
                    for resp in dispatch_cli_request(req, runtime) {
                        if let Err(e) = send_msg(&mut client, &resp) {
                            log::debug!("admin pipe write ended: {e:#}");
                            break;
                        }
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    if !runtime.cancel.load(Ordering::Acquire) {
                        log::debug!("admin pipe read ended: {e:#}");
                    }
                    break;
                }
            }
        }
        client.disconnect_server();
    }

    fn serve_status_client(mut client: pipe::PipeEnd, runtime: &DaemonRuntime<'_>) {
        let deadline = Instant::now() + STATUS_PIPE_IO_TIMEOUT;
        match client.read_frame_until(deadline, &runtime.cancel) {
            Ok(Some(buf)) => {
                let resps = match CliReq::decode(&buf) {
                    Ok(req) => dispatch_status_request(req, runtime),
                    Err(e) => vec![CliResp::err(format!("malformed status request: {e}"))],
                };
                for resp in resps {
                    let wire = match resp.encode() {
                        Ok(w) => w,
                        Err(e) => {
                            runtime.logger.warn(&format!("status pipe response encode failed: {e}"));
                            break;
                        }
                    };
                    if let Err(e) = client.write_frame_until(&wire, deadline, &runtime.cancel) {
                        log::debug!("status pipe write ended: {e:#}");
                        break;
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                if !runtime.cancel.load(Ordering::Acquire) {
                    log::debug!("status pipe read ended: {e:#}");
                }
            }
        }
        // Drop (`CloseHandle`) without `DisconnectNamedPipe` so the kernel retains buffered
        // response frames until the client drains them, without blocking on `FlushFileBuffers`.
        drop(client);
    }

    #[allow(clippy::too_many_arguments)]
    fn run_pipe_acceptor<'scope, 'env, 'log>(
        scope: &'scope std::thread::Scope<'scope, 'env>,
        rt: &'env DaemonRuntime<'log>,
        active: &'env AtomicUsize,
        initial_server: OwnedHandle,
        label: &'static str,
        max_concurrent: usize,
        create_next: impl Fn() -> anyhow::Result<OwnedHandle>,
        on_reject: impl Fn(pipe::PipeEnd, &'env DaemonRuntime<'log>),
        on_accept: fn(pipe::PipeEnd, &DaemonRuntime<'_>),
    ) {
        let mut server = Some(initial_server);
        while !rt.cancel.load(Ordering::Acquire) {
            match pipe::accept_pipe_client(&mut server, &rt.cancel) {
                Ok(None) => break,
                Ok(Some(client_pipe)) => {
                    // Allocate a replacement listening instance BEFORE handing off or dropping
                    // `client_pipe` so the kernel named-pipe object refcount never reaches 0.
                    while server.is_none() && !rt.cancel.load(Ordering::Acquire) {
                        match create_next() {
                            Ok(h) => server = Some(h),
                            Err(e) => {
                                rt.logger.error(&format!("{label} pipe instance creation failed: {e:#}"));
                                let _ = strata_blockio::sleep_cancellable(Duration::from_millis(200), &rt.cancel);
                            }
                        }
                    }
                    if rt.cancel.load(Ordering::Acquire) {
                        drop(client_pipe);
                        break;
                    }
                    let prev = active.fetch_add(1, Ordering::AcqRel);
                    if prev >= max_concurrent {
                        active.fetch_sub(1, Ordering::AcqRel);
                        on_reject(client_pipe, rt);
                        continue;
                    }
                    scope.spawn(move || {
                        let _guard = ActiveCliGuard(active);
                        on_accept(client_pipe, rt);
                    });
                }
                Err(e) => {
                    if rt.cancel.load(Ordering::Acquire) {
                        break;
                    }
                    rt.logger.warn(&format!("{label} pipe accept error: {e:#}"));
                    // Create a replacement pipe instance BEFORE dropping the failed handle so
                    // the kernel pipe object refcount never reaches 0.
                    match create_next() {
                        Ok(replacement) => {
                            server = Some(replacement);
                        }
                        Err(ce) => {
                            rt.logger.error(&format!("{label} pipe replacement creation failed: {ce:#}"));
                            if let Some(h) = server.as_ref() {
                                pipe::disconnect_raw_server(h);
                            }
                        }
                    }
                    let _ = strata_blockio::sleep_cancellable(Duration::from_millis(200), &rt.cancel);
                }
            }
        }
    }

    fn checkin_cbt_driver(logger: &EventLogger) -> (ActivityLevel, String, DriverSummary) {
        match KernelCbtClient::open_optional(false) {
            Ok(Some(client)) => match client.checkin() {
                Ok(info) => {
                    let msg = format!(
                        "strata-drv check-in succeeded: state={} flags={} boot_id={} boot_strike_count={} attached_volumes={} store_slot_seq={} store_persisted_volumes={}",
                        driver_state_str(info.driver_flags),
                        format_driver_flags(info.driver_flags),
                        format_boot_id(&info.boot_id),
                        info.boot_strike_count,
                        info.attached_volume_count,
                        info.store_slot_seq,
                        info.store_persisted_volumes,
                    );
                    logger.info(&msg);
                    let lvl = if driver_state_str(info.driver_flags) == "passthrough" {
                        ActivityLevel::Warn
                    } else {
                        ActivityLevel::Info
                    };
                    (lvl, msg, driver_summary_from_info(&info))
                }
                Err(e) => {
                    let msg = format!("strata-drv check-in failed: {e:#}");
                    logger.warn(&msg);
                    let summary = DriverSummary {
                        error: Some(sanitize_bounded(&flatten_err(&e), SUMMARY_MAX)),
                        ..Default::default()
                    };
                    (ActivityLevel::Warn, msg, summary)
                }
            },
            Ok(None) => {
                let msg = "strata-drv not installed; backups will use Model 1A full resync".to_string();
                logger.info(&msg);
                (ActivityLevel::Info, msg, DriverSummary::default())
            }
            Err(e) => {
                let msg = format!("failed to open strata-drv control device: {e:#}");
                logger.warn(&msg);
                let summary = DriverSummary {
                    error: Some(sanitize_bounded(&flatten_err(&e), SUMMARY_MAX)),
                    ..Default::default()
                };
                (ActivityLevel::Warn, msg, summary)
            }
        }
    }

    fn ensure_config_dir(config_path: &Path) -> anyhow::Result<PathBuf> {
        let abs_config = std::path::absolute(config_path)
            .with_context(|| format!("resolving absolute path for {}", config_path.display()))?;
        let config_dir = abs_config
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("config path must include a parent directory")?;
        dpapi::ensure_protected_dir(config_dir)?;
        Ok(abs_config)
    }

    fn load_protected_state_and_key(cfg: &SvcConfig) -> anyhow::Result<Ed25519Seed> {
        dpapi::ensure_protected_dir(&cfg.state_dir)?;
        let key_parent = cfg
            .key_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("key file path must include a parent directory")?;
        dpapi::ensure_protected_dir(key_parent)?;
        dpapi::load_key_file(&cfg.key_file)
    }

    pub fn run_daemon(
        config_path: &Path,
        cancel: Arc<AtomicBool>,
        logger: &EventLogger,
        mark_running: impl FnOnce(),
    ) -> anyhow::Result<()> {
        enable_privileges().context("enabling SeBackupPrivilege and SeManageVolumePrivilege")?;
        let _com = ComGuard::init().context("initializing COM MTA for strata-svc")?;

        // Claim and ACL-lock `config_dir` unconditionally BEFORE the Standby check so an
        // unprivileged user cannot pre-create `C:\ProgramData\Strata` while the service awaits `strata init`.
        let abs_config = ensure_config_dir(config_path)?;

        let now = unix_now();
        let (mut state, seed, schedule_unreadable) = match SvcConfig::load_protected_optional(&abs_config)? {
            Some(cfg) => {
                let seed = load_protected_state_and_key(&cfg)?;
                let (persisted, unreadable) = match PersistedScheduleState::load_protected(&cfg.state_dir) {
                    Ok(st) => (st, false),
                    Err(e) => {
                        logger.warn(&format!(
                            "preserving unreadable schedule state in {}: {e:#}",
                            cfg.state_dir.display()
                        ));
                        (PersistedScheduleState::default(), true)
                    }
                };
                let state_dir = cfg.state_dir.clone();
                let src_count = cfg.sources.len();
                let (mut st, invalidated) = ServiceState::with_persisted_reconciled(cfg, &persisted, now)?;
                if !unreadable && !invalidated.is_empty() {
                    for src in &invalidated {
                        delete_source_sidecars(&state_dir, src);
                    }
                    if let Err(e) = st.persisted_state().save_atomic(&state_dir) {
                        logger.warn(&format!("failed to persist reconciled schedule state on startup: {e:#}"));
                    }
                }
                st.record_event(
                    now,
                    None,
                    ActivityLevel::Info,
                    None,
                    format!("service started ({src_count} sources)"),
                    0,
                );
                (st, Some(seed), unreadable)
            }
            None => {
                let mut st = ServiceState::standby();
                st.record_event(
                    now,
                    None,
                    ActivityLevel::Info,
                    None,
                    "service started in Standby mode (awaiting strata init)",
                    0,
                );
                (st, None, false)
            }
        };

        let initial_admin_pipe = pipe::create_admin_pipe_server(ADMIN_PIPE_NAME)
            .with_context(|| format!("creating admin pipe {ADMIN_PIPE_NAME}"))?;
        let initial_status_pipe = pipe::create_status_pipe_server(STATUS_PIPE_NAME)
            .with_context(|| format!("creating status pipe {STATUS_PIPE_NAME}"))?;

        // Reset the driver's 3-strike boot counter before reporting SERVICE_RUNNING (even in
        // Standby mode) so `strata driver status` observes `BootStrikeCount == 0` immediately.
        let (drv_lvl, drv_msg, initial_drv_summary) = checkin_cbt_driver(logger);
        state.record_event(unix_now(), None, drv_lvl, None, drv_msg, 0);

        let configured = state.is_configured();
        let cbt_hub = state.cbt_hub();
        let runtime = DaemonRuntime {
            config_path: abs_config,
            inner: Mutex::new(RuntimeInner { state, seed, schedule_unreadable }),
            reload_lock: Mutex::new(()),
            persist_lock: Mutex::new(()),
            topology_cache: DriverTopologyCache::new(),
            driver_cache: DriverStatusCache::new(initial_drv_summary, Vec::new(), configured),
            cbt_hub,
            wake_lock: Mutex::new(()),
            wake_cv: Condvar::new(),
            cancel: Arc::clone(&cancel),
            logger,
        };

        // Transition SCM to `SERVICE_RUNNING` only after initialization and both pipes succeed.
        mark_running();
        if configured {
            logger.info(&format!("MesaStrata service started (config={})", runtime.config_path.display()));
        } else {
            logger.info(&format!(
                "MesaStrata service started in Standby mode (awaiting {})",
                runtime.config_path.display()
            ));
        }

        let active_cli = AtomicUsize::new(0);
        let active_status = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let sweep_cancel = &runtime.cancel;
            scope.spawn(move || {
                crate::recovery::sweep_stale_temp_artifacts(Some(sweep_cancel));
            });

            let refresh_rt = &runtime;
            scope.spawn(move || {
                refresh_rt.driver_cache.run_refresh_loop(&refresh_rt.cancel, SCHEDULER_POLL_MAX, || {
                    let cfg_snap = refresh_rt.inner.lock().unwrap_or_else(|e| e.into_inner()).state.config().cloned();
                    query_driver_status_cached(cfg_snap.as_ref(), &refresh_rt.topology_cache)
                });
            });

            let rt = &runtime;
            let active = &active_cli;
            scope.spawn(move || {
                run_pipe_acceptor(
                    scope,
                    rt,
                    active,
                    initial_admin_pipe,
                    "admin",
                    pipe::MAX_CONCURRENT_CLI,
                    || pipe::create_admin_pipe_instance(ADMIN_PIPE_NAME),
                    |client_pipe, rt| {
                        let mut rejected = client_pipe.with_cancel(Arc::clone(&rt.cancel));
                        let _ = send_msg(&mut rejected, &CliResp::err("too many concurrent CLI connections"));
                        // Drop (`CloseHandle`) without `DisconnectNamedPipe` so the buffered error stays readable.
                        drop(rejected);
                    },
                    |client_pipe, rt| serve_cli_client(client_pipe.with_cancel(Arc::clone(&rt.cancel)), rt),
                );
            });

            let status_rt = &runtime;
            let status_active = &active_status;
            scope.spawn(move || {
                run_pipe_acceptor(
                    scope,
                    status_rt,
                    status_active,
                    initial_status_pipe,
                    "status",
                    pipe::MAX_CONCURRENT_STATUS,
                    || pipe::create_status_pipe_next(STATUS_PIPE_NAME),
                    |mut client_pipe, rt| {
                        if let Ok(wire) = CliResp::err("too many concurrent status connections").encode() {
                            let _ = client_pipe.write_frame_until(
                                &wire,
                                Instant::now() + STATUS_PIPE_IO_TIMEOUT,
                                &rt.cancel,
                            );
                        }
                        // Drop (`CloseHandle`) without `DisconnectNamedPipe` so the buffered error stays readable.
                        drop(client_pipe);
                    },
                    serve_status_client,
                );
            });

            while !runtime.cancel.load(Ordering::Acquire) {
                let due = runtime.inner.lock().unwrap_or_else(|e| e.into_inner()).state.due_sources(unix_now());
                for source in due {
                    if runtime.cancel.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = runtime.run_backup_inner(&source, true);
                }
                if runtime.cancel.load(Ordering::Acquire) {
                    break;
                }
                let sleep_dur = runtime
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .state
                    .next_wakeup_secs(unix_now())
                    .map(Duration::from_secs)
                    .map_or(SCHEDULER_POLL_MAX, |d| d.min(SCHEDULER_POLL_MAX));
                if !sleep_dur.is_zero() {
                    let g = runtime.wake_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = runtime.wake_cv.wait_timeout(g, sleep_dur);
                }
            }
            runtime.driver_cache.wake_all();
        });

        logger.info("MesaStrata service stopped cleanly");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::BackupPhase;
    use anyhow::bail;
    use strata_blockio::resync::ResyncStats;
    use strata_proto::crypto::Ed25519Seed;
    use strata_proto::msg::SourceKind;

    fn sample_config() -> SvcConfig {
        let spk = Ed25519Seed::generate().public_key().encode();
        serde_json::from_value(serde_json::json!({
            "server": "backup.lan:7420",
            "serverPubkey": spk,
            "name": "win11",
            "sources": {
                "sys": { "volume": "C:\\", "interval": "15m" },
                "data": { "volume": "D:\\", "interval": "1h" }
            }
        }))
        .unwrap()
    }

    #[test]
    fn service_state_scheduling_busy_retry_and_reload_preservation() {
        let cfg = sample_config();
        let mut st = ServiceState::new(cfg.clone(), 10_000).unwrap();

        // Both sources are immediately due at startup when no persisted schedule state exists.
        assert_eq!(st.due_sources(10_000), vec!["data", "sys"]);

        // Beginning a run locks out concurrent triggers on the same source.
        let (_, sys_id) = st.try_begin_run("sys").unwrap();
        assert_eq!(st.try_begin_run("sys").unwrap_err(), BeginRunError::AlreadyRunning);
        assert_eq!(st.try_begin_run("missing").unwrap_err(), BeginRunError::NotFound);
        assert_eq!(st.due_sources(10_000), vec!["data"]);

        // Busy response schedules a jittered retry and exposes Error state until resolved.
        let (_, data_id) = st.try_begin_run("data").unwrap();
        st.record_busy("data", data_id, 10_000, 10_005);
        let data_st = st.source("data").unwrap();
        assert!(!data_st.running);
        assert!((10_015..=10_020).contains(&data_st.effective_next_due(10_005)));
        assert!(data_st.last_error.as_deref().is_some_and(|e| e.contains("server busy")));
        assert!(st.due_sources(10_010).is_empty());
        assert_eq!(st.due_sources(10_025), vec!["data"]);

        // Reload while "sys" is running preserves active running state, drops "data", and schedules
        // brand-new "extra" (30m interval) after its normal interval + jitter rather than at t+0.
        let mut reloaded = cfg;
        reloaded.sources.remove("data");
        reloaded.sources.insert(
            "extra".into(),
            SourceConfig {
                volume: Some(r"E:\".into()),
                disk: None,
                file: None,
                interval: "30m".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        let inv = st.reload_config(reloaded, 10_030).unwrap();
        assert!(!inv.server_changed);
        assert_eq!(inv.invalidated_sources, vec!["data".to_string()]);
        assert!(st.source("sys").unwrap().running);
        assert_eq!(st.try_begin_run("sys").unwrap_err(), BeginRunError::AlreadyRunning);
        assert!(st.source("data").is_none());
        let extra_st = st.source("extra").unwrap();
        assert_eq!(extra_st.persisted.last_run_unix, None);
        assert!((11_830..=12_010).contains(&extra_st.effective_next_due(10_030)));
        assert!(st.due_sources(10_030).is_empty());

        // Recording success after reload updates snapshot and resumes normal cadence + sleep catch-up.
        st.record_success(
            "sys",
            sys_id,
            SuccessRecord {
                snapshot: "strata-20261220T010000Z-g1".into(),
                mode: Some("resync".into()),
                now_unix: 10_050,
                ..Default::default()
            },
        );
        let sys_st = st.source("sys").unwrap();
        assert!(!sys_st.running);
        assert_eq!(sys_st.persisted.last_snapshot.as_deref(), Some("strata-20261220T010000Z-g1"));
        assert_eq!(sys_st.persisted.last_mode.as_deref(), Some("resync"));
        assert!((10_950..=11_040).contains(&sys_st.effective_next_due(10_050)));
        // 10h hibernate wakes at 46_050 and schedules a single immediate catch-up.
        assert_eq!(st.due_sources(46_050), vec!["extra", "sys"]);
    }

    #[test]
    fn concurrent_reload_volume_or_target_change_discards_stale_inflight_updates() {
        let cfg = sample_config();
        let mut st = ServiceState::new(cfg.clone(), 10_000).unwrap();
        let stale_cbt = PersistedCbtState {
            continuity_id: [0x66; 16],
            server_gen: 3,
            head_snapshot: Some("strata-20261220T010000Z-g3".into()),
            next_epoch_id: 4,
            has_exclusions: false,
        };

        // Start a run on "sys" (C:\), then concurrently reconfigure "sys" to F:\ via reload_config.
        let (_, old_id) = st.try_begin_run("sys").unwrap();
        let mut vol_reloaded = cfg.clone();
        vol_reloaded.sources.get_mut("sys").unwrap().volume = Some(r"F:\".into());
        let inv = st.reload_config(vol_reloaded.clone(), 10_020).unwrap();
        assert!(!inv.server_changed);
        assert_eq!(inv.invalidated_sources, vec!["sys".to_string()]);
        assert!(st.source("sys").unwrap().running);

        // Stale completion from C:\ must clear `running` without injecting CBT or history onto F:\.
        st.record_success(
            "sys",
            old_id,
            SuccessRecord {
                snapshot: "strata-20261220T010000Z-g3".into(),
                mode: Some("cbt".into()),
                cbt: Some(stale_cbt.clone()),
                now_unix: 10_030,
                ..Default::default()
            },
        );
        let sys_after = st.source("sys").unwrap();
        assert!(!sys_after.running);
        assert!(sys_after.persisted.is_empty());
        assert_eq!(sys_after.last_error, None);

        // A fresh run on F:\ receives a new identity and persists its own state normally.
        let file_id =
            PersistedFileIdentity { volume_serial: 0xABCD_1234, file_index: 0x5678_9ABC, file_size: 1_048_576 };
        let (_, new_id) = st.try_begin_run("sys").unwrap();
        assert_ne!(new_id, old_id);
        st.record_success(
            "sys",
            new_id,
            SuccessRecord {
                snapshot: "strata-20261220T020000Z-g1".into(),
                mode: Some("resync".into()),
                cbt: Some(stale_cbt.clone()),
                last_file_identity: Some(file_id),
                now_unix: 10_040,
                ..Default::default()
            },
        );
        assert_eq!(st.source("sys").unwrap().persisted.cbt.as_ref(), Some(&stale_cbt));

        // Changing exclude_globs or block_size clears CBT/file identity/backoff/identity while
        // preserving last_run_unix, last_snapshot, and last_mode on the same server & target.
        let mut excl_reloaded = vol_reloaded.clone();
        excl_reloaded.sources.get_mut("sys").unwrap().exclude_globs = vec![r"Temp\*".into()];
        let excl_inv = st.reload_config(excl_reloaded.clone(), 10_045).unwrap();
        assert_eq!(excl_inv.invalidated_sources, vec!["sys".to_string()]);
        let sys_excl = st.source("sys").unwrap();
        assert_eq!(sys_excl.persisted.cbt, None);
        assert_eq!(sys_excl.persisted.last_file_identity, None);
        assert_eq!(sys_excl.persisted.last_run_unix, Some(10_040));
        assert_eq!(sys_excl.persisted.last_snapshot.as_deref(), Some("strata-20261220T020000Z-g1"));
        assert_eq!(sys_excl.persisted.last_mode.as_deref(), Some("resync"));

        let (_, bs_run_id) = st.try_begin_run("sys").unwrap();
        st.record_success(
            "sys",
            bs_run_id,
            SuccessRecord {
                snapshot: "strata-20261220T020500Z-g2".into(),
                mode: Some("resync".into()),
                cbt: Some(stale_cbt.clone()),
                last_file_identity: Some(file_id),
                now_unix: 10_046,
                ..Default::default()
            },
        );
        let (_, err_run_id) = st.try_begin_run("sys").unwrap();
        st.record_error("sys", err_run_id, "transient failure".into(), 10_046);
        assert!(st.source("sys").unwrap().last_error.is_some());
        assert!(st.source("sys").unwrap().retry_at_unix.is_some());
        let mut bs_reloaded = excl_reloaded;
        bs_reloaded.sources.get_mut("sys").unwrap().block_size = Some(131_072);
        let bs_inv = st.reload_config(bs_reloaded.clone(), 10_047).unwrap();
        assert_eq!(bs_inv.invalidated_sources, vec!["sys".to_string()]);
        let sys_bs = st.source("sys").unwrap();
        assert_eq!(sys_bs.persisted.cbt, None);
        assert_eq!(sys_bs.persisted.last_file_identity, None);
        assert_eq!(sys_bs.persisted.last_run_unix, Some(10_046));
        assert_eq!(sys_bs.persisted.last_snapshot.as_deref(), Some("strata-20261220T020500Z-g2"));
        assert_eq!(sys_bs.persisted.last_mode.as_deref(), Some("resync"));
        assert_eq!(sys_bs.last_error, None);
        assert_eq!(sys_bs.busy_attempts, 0);
        assert_eq!(sys_bs.retry_at_unix, None);

        // Changing server or client name resets persisted history & added_at_unix, clears backoff, and ignores stale updates.
        let (_, busy_data_id) = st.try_begin_run("data").unwrap();
        st.record_busy("data", busy_data_id, 5_000, 10_048);
        assert_eq!(st.source("data").unwrap().busy_attempts, 1);
        assert!(st.source("data").unwrap().retry_at_unix.is_some());
        let (_, run_before_server_change) = st.try_begin_run("sys").unwrap();
        let mut srv_reloaded = bs_reloaded;
        srv_reloaded.server = "backup2.lan:7420".into();
        let srv_inv = st.reload_config(srv_reloaded.clone(), 10_050).unwrap();
        assert!(srv_inv.server_changed);
        assert_eq!(st.source("data").unwrap().busy_attempts, 0);
        assert_eq!(st.source("data").unwrap().retry_at_unix, None);
        assert!(st.source("data").unwrap().persisted.is_empty());
        assert_eq!(st.source("data").unwrap().added_at_unix, Some(10_050));
        assert!(st.source("sys").unwrap().persisted.is_empty());
        assert_eq!(st.source("sys").unwrap().added_at_unix, Some(10_050));
        assert!(st.due_sources(10_050).is_empty());
        assert!(st.source("sys").unwrap().running);
        st.record_error("sys", run_before_server_change, "old server error".into(), 10_060);
        assert!(!st.source("sys").unwrap().running);
        assert_eq!(st.source("sys").unwrap().last_error, None);

        // Changing serverPubkey at the same host/client name also bumps identity, resets persisted state, and discards stale updates.
        let (_, run_before_pk) = st.try_begin_run("sys").unwrap();
        st.record_success(
            "sys",
            run_before_pk,
            SuccessRecord {
                snapshot: "strata-20261220T030000Z-g1".into(),
                mode: Some("resync".into()),
                cbt: Some(stale_cbt.clone()),
                now_unix: 10_070,
                ..Default::default()
            },
        );
        assert_eq!(st.source("sys").unwrap().persisted.cbt.as_ref(), Some(&stale_cbt));
        let (_, inflight_before_pk) = st.try_begin_run("sys").unwrap();
        let mut pk_reloaded = srv_reloaded;
        pk_reloaded.server_pubkey = Ed25519Seed::generate().public_key().encode();
        assert_ne!(pk_reloaded.server_pubkey, st.config().unwrap().server_pubkey);
        let pk_inv = st.reload_config(pk_reloaded, 10_080).unwrap();
        assert!(pk_inv.server_changed);
        assert_ne!(st.source("sys").unwrap().identity, inflight_before_pk);
        assert!(st.source("sys").unwrap().persisted.is_empty());
        assert_eq!(st.source("sys").unwrap().added_at_unix, Some(10_080));
        assert!(st.source("sys").unwrap().running);
        st.record_success(
            "sys",
            inflight_before_pk,
            SuccessRecord {
                snapshot: "strata-20261220T030500Z-g2".into(),
                mode: Some("cbt".into()),
                cbt: Some(stale_cbt),
                now_unix: 10_090,
                ..Default::default()
            },
        );
        assert!(!st.source("sys").unwrap().running);
        assert!(st.source("sys").unwrap().persisted.is_empty());
    }

    #[test]
    fn schedule_state_persists_across_restart_and_prevents_immediate_rerun() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let state_dir = std::env::temp_dir().join(format!("strata-sched-test-{}", hex::encode(rnd)));

        // Missing schedule.json loads cleanly as empty state.
        assert_eq!(PersistedScheduleState::load(&state_dir).unwrap(), PersistedScheduleState::default());

        let mut cfg = sample_config();
        cfg.sources.insert(
            "sysdisk".into(),
            SourceConfig {
                volume: None,
                disk: Some("system".into()),
                file: None,
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        cfg.sources.insert(
            "vmimg".into(),
            SourceConfig {
                volume: None,
                disk: None,
                file: Some(r"D:\VMs\dev.vhdx".into()),
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        let mut st = ServiceState::new(cfg.clone(), 20_000).unwrap();
        assert_eq!(st.source("sysdisk").unwrap().to_ipc_status(20_000).volume, "disk:system");
        assert_eq!(st.source("vmimg").unwrap().to_ipc_status(20_000).volume, r"file:D:\VMs\dev.vhdx");

        let (_, sys_id) = st.try_begin_run("sys").unwrap();
        let cbt = PersistedCbtState {
            continuity_id: [0x43; 16],
            server_gen: 4,
            head_snapshot: Some("strata-20261220T050000Z-g4".into()),
            next_epoch_id: 5,
            has_exclusions: true,
        };
        st.record_success(
            "sys",
            sys_id,
            SuccessRecord {
                snapshot: "strata-20261220T050000Z-g4".into(),
                mode: Some("cbt".into()),
                cbt: Some(cbt.clone()),
                now_unix: 20_100,
                ..Default::default()
            },
        );

        let (_, disk_id) = st.try_begin_run("sysdisk").unwrap();
        let part_cbt = BTreeMap::from([("p3_os".to_string(), cbt.clone())]);
        st.record_success(
            "sysdisk",
            disk_id,
            SuccessRecord {
                snapshot: "strata-20261220T050000Z-g4".into(),
                mode: Some("cbt".into()),
                partition_cbt: part_cbt.clone(),
                now_unix: 20_100,
                ..Default::default()
            },
        );

        let (_, vm_id) = st.try_begin_run("vmimg").unwrap();
        let file_id =
            PersistedFileIdentity { volume_serial: 0xDEAD_BEEF, file_index: 0x1234_5678, file_size: 4_194_304 };
        st.record_success(
            "vmimg",
            vm_id,
            SuccessRecord {
                snapshot: "strata-20261220T050000Z-g1".into(),
                mode: Some("cbt".into()),
                cbt: Some(cbt.clone()),
                last_file_identity: Some(file_id),
                now_unix: 20_100,
                ..Default::default()
            },
        );
        st.persisted_state().save_atomic(&state_dir).unwrap();

        // Service restart 2 minutes later preserves volume CBT, disk partition CBT, and file identity.
        let loaded = PersistedScheduleState::load(&state_dir).unwrap();
        let mut restarted = ServiceState::with_persisted(cfg.clone(), &loaded, 20_220).unwrap();
        let sys = restarted.source("sys").unwrap();
        assert_eq!(sys.persisted.last_run_unix, Some(20_100));
        assert_eq!(sys.persisted.last_snapshot.as_deref(), Some("strata-20261220T050000Z-g4"));
        assert_eq!(sys.persisted.last_mode.as_deref(), Some("cbt"));
        assert_eq!(sys.persisted.cbt.as_ref(), Some(&cbt));
        assert!((21_000..=21_090).contains(&sys.effective_next_due(20_220)));
        let disk = restarted.source("sysdisk").unwrap();
        assert_eq!(disk.persisted.partition_cbt, part_cbt);
        let vm = restarted.source("vmimg").unwrap();
        assert_eq!(vm.persisted.last_file_identity, Some(file_id));
        assert_eq!(restarted.due_sources(20_220), vec!["data"]);
        assert_eq!(restarted.due_sources(21_100), vec!["data", "sys"]);

        // `hasExclusions` is required in PersistedCbtState (no legacy fallback default).
        let raw_sched = std::fs::read_to_string(state_dir.join(SCHEDULE_STATE_FILE)).unwrap();
        assert!(raw_sched.contains("\"hasExclusions\": true"));
        let stripped = raw_sched.replace(",\n        \"hasExclusions\": true", "");
        assert_ne!(stripped, raw_sched);
        assert!(serde_json::from_str::<PersistedScheduleState>(&stripped).is_err());

        // Reloading config with a different volume/disk/file target resets full persisted state
        // and sets added_at_unix = Some(now_unix) so retargeted sources wait for interval + jitter.
        let mut changed = cfg;
        changed.sources.get_mut("sys").unwrap().volume = Some(r"F:\".into());
        changed.sources.get_mut("sysdisk").unwrap().disk = Some("drive:1".into());
        changed.sources.get_mut("vmimg").unwrap().file = Some(r"D:\VMs\other.vhdx".into());
        let inv = restarted.reload_config(changed, 20_250).unwrap();
        assert_eq!(inv.invalidated_sources, vec!["sys".to_string(), "sysdisk".to_string(), "vmimg".to_string()]);
        for name in ["sys", "sysdisk", "vmimg"] {
            let s = restarted.source(name).unwrap();
            assert!(s.persisted.is_empty(), "{name} persisted state must reset on target change");
            assert_eq!(s.added_at_unix, Some(20_250));
        }
        assert!((21_150..=21_240).contains(&restarted.source("sys").unwrap().effective_next_due(20_250)));
        assert_eq!(restarted.due_sources(20_250), vec!["data"]);

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn standby_activation_progress_and_recent_events_ring_cap() {
        let mut st = ServiceState::standby();
        assert!(!st.is_configured());
        assert!(st.config().is_none());
        assert!(st.due_sources(10_000).is_empty());
        assert_eq!(st.next_wakeup_secs(10_000), None);
        assert_eq!(st.try_begin_run("sys").unwrap_err(), BeginRunError::NotConfigured);

        let standby_summary = st.service_summary(Path::new(r"C:\ProgramData\Strata\config.json"), true, 0, 0);
        assert!(!standby_summary.configured);
        assert_eq!(standby_summary.server, None);
        assert_eq!(standby_summary.client_name, None);
        assert!(standby_summary.driver_available);

        // Transition Standby -> Active via reload_config_with_persisted.
        let cfg = sample_config();
        let mut persisted = PersistedScheduleState::default();
        persisted.record_success(
            "sys",
            SuccessRecord {
                snapshot: "strata-20261220T010000Z-g1".into(),
                mode: Some("cbt".into()),
                config_stamp: Some(SourceConfigStamp::compute(&cfg, &cfg.sources["sys"]).unwrap()),
                now_unix: 9_000,
                ..Default::default()
            },
        );
        st.reload_config_with_persisted(cfg, Some(&persisted), 10_000).unwrap();
        assert!(st.is_configured());
        let active_summary = st.service_summary(Path::new(r"C:\ProgramData\Strata\config.json"), true, 1, 0);
        assert!(active_summary.configured);
        assert_eq!(active_summary.server.as_deref(), Some("backup.lan:7420"));
        assert_eq!(active_summary.client_name.as_deref(), Some("win11"));
        // "sys" had persisted last_run_unix=9_000 with 15m interval, so it is due at 10_000; "data" waits for interval.
        assert_eq!(st.due_sources(10_000), vec!["sys"]);

        // Live BackupProgress appears while running and clears on completion.
        let (_, run_id) = st.try_begin_run("sys").unwrap();
        let prog = BackupProgress {
            phase: BackupPhase::Uploading,
            bytes_done: 131_072,
            bytes_total: 262_144,
            blocks_sent: 2,
            blocks_discarded: 1,
            active_partition: Some("p3_os".into()),
        };
        st.set_progress("sys", run_id, prog.clone());
        assert_eq!(st.source("sys").unwrap().to_ipc_status(10_005).progress, Some(prog));
        st.record_success(
            "sys",
            run_id,
            SuccessRecord {
                snapshot: "strata-20261220T010500Z-g2".into(),
                mode: Some("cbt".into()),
                now_unix: 10_010,
                ..Default::default()
            },
        );
        assert_eq!(st.source("sys").unwrap().to_ipc_status(10_015).progress, None);

        // Activity event ring is strictly capped at MAX_RECENT_EVENTS (32), returning newest-first.
        for i in 0..(MAX_RECENT_EVENTS + 8) {
            st.record_event(
                10_000 + i as i64,
                Some("sys"),
                ActivityLevel::Info,
                Some("cbt"),
                format!("event-{i}"),
                i as u64,
            );
        }
        let events = st.recent_events();
        assert_eq!(events.len(), MAX_RECENT_EVENTS);
        assert_eq!(events[0].summary, format!("event-{}", MAX_RECENT_EVENTS + 7));
        assert_eq!(events[MAX_RECENT_EVENTS - 1].summary, "event-8");
    }

    #[test]
    fn cli_and_status_pipe_request_dispatch() {
        struct FakeOps {
            state: Mutex<ServiceState>,
            reloads: Mutex<u32>,
        }
        impl StatusOps for FakeOps {
            fn status(&self) -> (ServiceSummary, Vec<SourceStatus>) {
                let st = self.state.lock().unwrap();
                (st.service_summary(Path::new(r"C:\ProgramData\Strata\config.json"), true, 2, 0), st.statuses(10_000))
            }
            fn driver_status(&self) -> (DriverSummary, Vec<DriverVolumeInfo>) {
                (
                    DriverSummary {
                        available: true,
                        version: 1,
                        boot_id: Some("01".repeat(16)),
                        strike_count: 0,
                        disable_tracking: false,
                        model1b_configured: true,
                        model1b_bound: true,
                        model1b_loaded_on_boot: false,
                        model1b_slot_seq: 1,
                        model1b_persisted_volumes: 1,
                        error: None,
                    },
                    vec![DriverVolumeInfo {
                        source: "sys".into(),
                        partition: None,
                        volume: r"C:\".into(),
                        state: "tracking".into(),
                        instance_id: 1,
                        block_count: 16,
                        epoch_id: 3,
                        flush_seq: 4,
                        size_bytes: 1_048_576,
                    }],
                )
            }
            fn recent_events(&self) -> Vec<ActivityEvent> {
                self.state.lock().unwrap().recent_events()
            }
        }
        impl DaemonOps for FakeOps {
            fn run_backup(&self, source: &str) -> anyhow::Result<BlockBackupOutcome> {
                if source != "sys" {
                    bail!("unknown source {source}");
                }
                Ok(BlockBackupOutcome {
                    snapshot: "strata-20261220T010000Z-g2".into(),
                    server_gen: 2,
                    in_progress: false,
                    stats: ResyncStats {
                        blocks_sent: 10,
                        blocks_discarded: 2,
                        bytes_sent: 655_360,
                        ..Default::default()
                    },
                    used_cbt: true,
                    cbt_state: None,
                    partition_cbt: BTreeMap::new(),
                    volume_exclusions: None,
                    partition_exclusions: BTreeMap::new(),
                    file_identity: None,
                    file_extents: None,
                })
            }
            fn list_sources(&self) -> anyhow::Result<Vec<SourceInfo>> {
                Ok(vec![SourceInfo { name: "sys".into(), kind: SourceKind::Block, snapshots: 2, newest: None }])
            }
            fn list_snapshots(&self, _source: &str) -> anyhow::Result<Vec<SnapshotInfo>> {
                Ok(vec![SnapshotInfo {
                    name: "strata-20261220T010000Z-g2".into(),
                    guid: 7,
                    generation: 2,
                    unix_time: 10_000,
                    used_bytes: 655_360,
                }])
            }
            fn reload_config(&self) -> anyhow::Result<()> {
                *self.reloads.lock().unwrap() += 1;
                Ok(())
            }
        }

        let mut st = ServiceState::new(sample_config(), 10_000).unwrap();
        st.record_event(10_000, None, ActivityLevel::Info, None, "started", 0);
        let ops = FakeOps { state: Mutex::new(st), reloads: Mutex::new(0) };

        let status = dispatch_cli_request(CliReq::Status, &ops);
        assert_eq!(status.len(), 4);
        assert!(matches!(status[0], CliResp::ServiceState(ref s) if s.configured && s.driver_tracking_volumes == 2));
        assert!(matches!(status[1], CliResp::SourceStatus(_)));
        assert!(matches!(status[2], CliResp::SourceStatus(_)));
        assert_eq!(status[3], CliResp::ListEnd);

        assert_eq!(dispatch_status_request(CliReq::Status, &ops), status);
        let drv = dispatch_status_request(CliReq::DriverStatus, &ops);
        assert_eq!(drv.len(), 3);
        assert!(matches!(drv[0], CliResp::DriverInfo(ref d) if d.available && d.version == 1));
        assert!(matches!(drv[1], CliResp::DriverVolume(ref v) if v.source == "sys" && v.state == "tracking"));
        assert_eq!(drv[2], CliResp::ListEnd);
        let evs = dispatch_status_request(CliReq::RecentEvents, &ops);
        assert_eq!(evs.len(), 2);
        assert!(matches!(evs[0], CliResp::ActivityEvent(ref e) if e.summary == "started"));
        assert_eq!(evs[1], CliResp::ListEnd);

        for forbidden in [
            CliReq::RunBackup { source: "sys".into() },
            CliReq::ReloadConfig,
            CliReq::ListSources,
            CliReq::ListSnapshots { source: "sys".into() },
        ] {
            assert!(
                matches!(dispatch_status_request(forbidden.clone(), &ops).as_slice(), [CliResp::Err { .. }]),
                "status pipe must reject {forbidden:?}"
            );
        }
        assert_eq!(*ops.reloads.lock().unwrap(), 0);

        let done = dispatch_cli_request(CliReq::RunBackup { source: "sys".into() }, &ops);
        assert_eq!(
            done,
            vec![CliResp::BackupDone(BackupDoneInfo {
                source: "sys".into(),
                snapshot: "strata-20261220T010000Z-g2".into(),
                mode: "cbt".into(),
                blocks_sent: 10,
                blocks_discarded: 2,
                bytes_sent: 655_360,
            })]
        );

        let bad_name = dispatch_cli_request(CliReq::RunBackup { source: "_bad".into() }, &ops);
        assert!(matches!(bad_name.as_slice(), [CliResp::Err { .. }]));

        let srcs = dispatch_cli_request(CliReq::ListSources, &ops);
        assert_eq!(srcs.len(), 2);
        assert!(matches!(srcs[0], CliResp::Source(ref s) if s.name == "sys" && s.snapshots == 2));
        assert_eq!(srcs[1], CliResp::ListEnd);

        let snaps = dispatch_cli_request(CliReq::ListSnapshots { source: "sys".into() }, &ops);
        assert_eq!(snaps.len(), 2);
        assert!(matches!(snaps[0], CliResp::Snapshot(ref s) if s.generation == 2));
        assert_eq!(snaps[1], CliResp::ListEnd);

        assert_eq!(dispatch_cli_request(CliReq::ReloadConfig, &ops), vec![CliResp::Ok]);
        assert_eq!(*ops.reloads.lock().unwrap(), 1);
    }

    #[test]
    fn standby_reload_preserves_unreadable_schedule_json() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let state_dir = std::env::temp_dir().join(format!("strata-standby-sched-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();
        let sched_path = state_dir.join(SCHEDULE_STATE_FILE);
        let corrupt_sentinel = "{corrupt-schedule-json";
        std::fs::write(&sched_path, corrupt_sentinel).unwrap();

        let mut st = ServiceState::standby();
        let mut cfg = sample_config();
        cfg.state_dir = state_dir.clone();

        let was_standby = !st.is_configured();
        let (persisted, should_persist, load_err) = prepare_reload_persisted(was_standby, &cfg.state_dir);
        assert!(was_standby);
        assert!(persisted.is_none());
        assert!(!should_persist);
        assert!(load_err.is_some());

        st.reload_config_with_persisted(cfg, persisted.as_ref(), 10_000).unwrap();
        assert!(st.is_configured());
        if should_persist {
            st.persisted_state().save_atomic(&state_dir).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&sched_path).unwrap(), corrupt_sentinel);

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn cancelled_memory_pipe_returns_err_immediately() {
        use crate::ipc::{recv_msg, send_msg};

        let cancel = Arc::new(AtomicBool::new(true));
        let (a, _b) = MemoryPipeEnd::pair(4096);
        let mut a = a.with_cancel(cancel);

        assert!(recv_msg::<_, CliReq>(&mut a).is_err());
        assert!(send_msg(&mut a, &CliReq::Status).is_err());
    }

    #[test]
    fn record_error_sanitizes_long_nul_error_for_status_ipc() {
        let mut st = ServiceState::new(sample_config(), 10_000).unwrap();
        let (_, sys_id) = st.try_begin_run("sys").unwrap();
        let long_err = format!("prefix\0{}", "é".repeat(400));
        st.record_error("sys", sys_id, long_err, 10_010);

        let sys = st.source("sys").unwrap();
        let stored = sys.last_error.as_deref().unwrap();
        assert!(stored.len() <= strata_proto::local::TEXT_MAX);
        assert!(!stored.contains('\0'));

        let mut direct = sys.clone();
        direct.last_error = Some(format!("raw\0{}", "x".repeat(strata_proto::local::TEXT_MAX + 128)));
        direct.persisted.last_snapshot = Some(format!("snap\0{}", "é".repeat(SNAP_MAX)));
        direct.persisted.last_mode = Some(format!("mode\0{}", "é".repeat(MODE_MAX)));
        for status in [sys.to_ipc_status(10_015), direct.to_ipc_status(10_015)] {
            assert!(status.last_snapshot.as_deref().is_none_or(|s| s.len() <= SNAP_MAX && !s.contains('\0')));
            assert!(status.mode.as_deref().is_none_or(|s| s.len() <= MODE_MAX && !s.contains('\0')));
            let resp = CliResp::SourceStatus(status);
            let wire = resp.encode().expect("SourceStatus must encode cleanly");
            assert_eq!(CliResp::decode(&wire).unwrap(), resp);
        }
    }

    #[test]
    fn stale_inflight_completion_purges_zombie_cbt_hub_subscriber() {
        use crate::cbt_hub::{FrozenEpochMeta, SubscriberId};

        let vol = r"\Device\HarddiskVolume2";
        let meta = FrozenEpochMeta {
            boot_id: [0x11; 16],
            continuity_id: [0x22; 16],
            instance_id: 1,
            epoch_id: 1,
            epoch_flags: 0,
            volume_size_bytes: 16 * 65_536,
            block_count: 16,
        };

        for mode in 0..4 {
            let cfg = sample_config();
            let mut st = ServiceState::new(cfg.clone(), 10_000).unwrap();
            let hub = st.cbt_hub();
            let sub = SubscriberId::source("sys");

            let (_, stale_id) = st.try_begin_run("sys").unwrap();
            // Simulate racing `strata remove sys` / target change while backup is in-flight.
            let mut reloaded = cfg;
            if mode % 2 == 0 {
                reloaded.sources.remove("sys");
            } else {
                reloaded.sources.get_mut("sys").unwrap().volume = Some(r"F:\".into());
            }
            st.reload_config(reloaded, 10_010).unwrap();

            // Simulate the racing backup completing capture AFTER `reload_config` ran invalidate_source.
            let lease = hub.prepare_epoch_capture(vol, sub.clone(), meta, None, None);
            let _ = lease.commit(1, "snap-g1");
            assert!(hub.subscriber_snapshot(vol, &sub).is_some());

            let applied = match mode {
                0 => st.record_success(
                    "sys",
                    stale_id,
                    SuccessRecord {
                        snapshot: "snap-g1".into(),
                        mode: Some("resync".into()),
                        now_unix: 10_020,
                        ..Default::default()
                    },
                ),
                1 => st.record_busy("sys", stale_id, 5_000, 10_020),
                2 => st.record_error("sys", stale_id, "boom".into(), 10_020),
                _ => st.finish_cancelled("sys", stale_id, 10_020),
            };
            assert!(!applied);
            assert_eq!(hub.subscriber_snapshot(vol, &sub), None, "mode={mode} leaked zombie SubscriberId");
        }
    }

    #[test]
    fn backward_clock_jump_fires_and_record_busy_clamps_u32_max() {
        let mut cfg = sample_config();
        cfg.sources.insert(
            "fast".into(),
            SourceConfig {
                volume: Some(r"E:\".into()),
                disk: None,
                file: None,
                interval: "60".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        let mut st = ServiceState::new(cfg, 1_000_000).unwrap();

        // Anchor "sys" (15m) with `last_run_unix = 1_000_000` and "data" (1h) with `retry_at_unix`.
        let (_, sys_id) = st.try_begin_run("sys").unwrap();
        st.record_success(
            "sys",
            sys_id,
            SuccessRecord { snapshot: "strata-20261220T010000Z-g1".into(), now_unix: 1_000_000, ..Default::default() },
        );
        let (_, data_id) = st.try_begin_run("data").unwrap();
        st.record_busy("data", data_id, u32::MAX, 1_000_000);
        let data_due = st.source("data").unwrap().effective_next_due(1_000_000);
        assert!(
            (1_000_060..=1_000_090).contains(&data_due),
            "record_busy must clamp u32::MAX to 60s + jitter, got delay {}",
            data_due - 1_000_000
        );

        // At 60s interval, `record_busy(u32::MAX)` must cap delay at `interval` (60s <= max_wait=66s)
        // so it does not spin-trigger immediately at `now_unix`.
        let (_, fast_id) = st.try_begin_run("fast").unwrap();
        st.record_busy("fast", fast_id, u32::MAX, 1_000_000);
        assert_eq!(st.source("fast").unwrap().effective_next_due(1_000_000), 1_000_060);
        assert!(st.due_sources(1_000_000).is_empty());
        assert_eq!(st.due_sources(1_000_060), vec!["fast"]);

        // Minor NTP step-back within `max_wait` holds fixed deadlines; 30s back exceeds `fast`'s
        // 66s `max_wait` (60s retry + 30s = 90s) while `sys` and `data` remain un-due.
        assert!(st.due_sources(999_995).is_empty());
        assert_eq!(st.due_sources(999_970), vec!["fast"]);

        // Large backward clock jump (to 50_000) fires all sources (both `last_run_unix` and `retry_at_unix`).
        assert_eq!(st.due_sources(50_000), vec!["data", "fast", "sys"]);
        assert_eq!(st.source("sys").unwrap().effective_next_due(50_000), 50_000);
        assert_eq!(st.source("data").unwrap().effective_next_due(50_000), 50_000);

        // Executing after the jump re-anchors `last_run_unix` and `retry_at_unix` to the new clock.
        let (_, sys_id2) = st.try_begin_run("sys").unwrap();
        st.record_success(
            "sys",
            sys_id2,
            SuccessRecord { snapshot: "strata-20261220T010500Z-g2".into(), now_unix: 50_005, ..Default::default() },
        );
        let (_, data_id2) = st.try_begin_run("data").unwrap();
        st.record_error("data", data_id2, "transient".into(), 50_005);
        assert_eq!(st.due_sources(50_010), vec!["fast"]);
    }

    #[test]
    fn offline_config_changes_reconcile_across_restart_and_standby() {
        let mut cfg = sample_config();
        cfg.sources.insert(
            "sysdisk".into(),
            SourceConfig {
                volume: None,
                disk: Some("system".into()),
                file: None,
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        cfg.sources.insert(
            "vmimg".into(),
            SourceConfig {
                volume: None,
                disk: None,
                file: Some(r"D:\VMs\dev.vhdx".into()),
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );

        let cbt = PersistedCbtState {
            continuity_id: [0x55; 16],
            server_gen: 7,
            head_snapshot: Some("strata-20261220T050000Z-g7".into()),
            next_epoch_id: 8,
            has_exclusions: false,
        };
        let part_cbt = BTreeMap::from([("p3_os".to_string(), cbt.clone())]);
        let file_id =
            PersistedFileIdentity { volume_serial: 0x1122_3344, file_index: 0x5566_7788, file_size: 8_388_608 };

        let mut st = ServiceState::new(cfg.clone(), 30_000).unwrap();
        let (_, sys_id) = st.try_begin_run("sys").unwrap();
        st.record_success(
            "sys",
            sys_id,
            SuccessRecord {
                snapshot: "strata-20261220T050000Z-g7".into(),
                mode: Some("cbt".into()),
                cbt: Some(cbt.clone()),
                now_unix: 30_100,
                ..Default::default()
            },
        );
        let (_, disk_id) = st.try_begin_run("sysdisk").unwrap();
        st.record_success(
            "sysdisk",
            disk_id,
            SuccessRecord {
                snapshot: "strata-20261220T050000Z-g7".into(),
                mode: Some("cbt".into()),
                partition_cbt: part_cbt.clone(),
                now_unix: 30_100,
                ..Default::default()
            },
        );
        let (_, vm_id) = st.try_begin_run("vmimg").unwrap();
        st.record_success(
            "vmimg",
            vm_id,
            SuccessRecord {
                snapshot: "strata-20261220T050000Z-g7".into(),
                mode: Some("cbt".into()),
                cbt: Some(cbt.clone()),
                last_file_identity: Some(file_id),
                now_unix: 30_100,
                ..Default::default()
            },
        );
        let persisted = st.persisted_state();
        assert_eq!(
            persisted.sources["sys"].config_stamp,
            Some(SourceConfigStamp::compute(&cfg, &cfg.sources["sys"]).unwrap())
        );

        // Canonical-equivalent config formatting and interval changes keep stamps identical.
        let mut equiv_cfg = cfg.clone();
        let hex_part = equiv_cfg.server_pubkey.strip_prefix("ed25519:").unwrap().to_ascii_uppercase();
        equiv_cfg.server_pubkey = format!("  ed25519:{hex_part}  ");
        equiv_cfg.sources.get_mut("sys").unwrap().volume = Some("c:".into());
        equiv_cfg.sources.get_mut("sys").unwrap().interval = "30m".into();
        equiv_cfg.sources.get_mut("sys").unwrap().block_size = Some(65_536);
        equiv_cfg.sources.get_mut("vmimg").unwrap().file = Some(r"\\?\d:/vms/DEV.VHDX".into());
        let (restarted_equiv, inv_equiv) =
            ServiceState::with_persisted_reconciled(equiv_cfg, &persisted, 30_200).unwrap();
        assert!(inv_equiv.is_empty());
        assert_eq!(restarted_equiv.source("sys").unwrap().persisted.cbt.as_ref(), Some(&cbt));
        assert_eq!(restarted_equiv.source("vmimg").unwrap().persisted.last_file_identity, Some(file_id));

        // Length-prefixing separates glob boundaries (`["a", "bc"]` != `["ab", "c"]`).
        let mut g1 = cfg.sources["sys"].clone();
        g1.exclude_globs = vec!["a".into(), "bc".into()];
        let mut g2 = cfg.sources["sys"].clone();
        g2.exclude_globs = vec!["ab".into(), "c".into()];
        assert_ne!(
            SourceConfigStamp::compute(&cfg, &g1).unwrap().opts_hash,
            SourceConfigStamp::compute(&cfg, &g2).unwrap().opts_hash
        );

        // Offline exclude_globs / block_size edits clear CBT & file identity while preserving schedule
        // history across both service restart and Standby activation.
        let mut opts_cfg = cfg.clone();
        opts_cfg.sources.get_mut("sys").unwrap().exclude_globs = vec![r"Temp\*".into()];
        opts_cfg.sources.get_mut("sysdisk").unwrap().exclude_globs = vec![r"Cache\*".into()];
        opts_cfg.sources.get_mut("vmimg").unwrap().block_size = Some(131_072);

        let (restarted_opts, inv_opts) =
            ServiceState::with_persisted_reconciled(opts_cfg.clone(), &persisted, 30_200).unwrap();
        assert_eq!(inv_opts, vec!["sys".to_string(), "sysdisk".to_string(), "vmimg".to_string()]);
        let mut standby_opts = ServiceState::standby();
        let sb_inv_opts =
            standby_opts.reload_config_with_persisted(opts_cfg.clone(), Some(&persisted), 30_200).unwrap();
        assert_eq!(
            sb_inv_opts.invalidated_sources,
            vec!["sys".to_string(), "sysdisk".to_string(), "vmimg".to_string()]
        );

        for svc in [&restarted_opts, &standby_opts] {
            for name in ["sys", "sysdisk", "vmimg"] {
                let p = &svc.source(name).unwrap().persisted;
                assert_eq!(p.cbt, None);
                assert!(p.partition_cbt.is_empty());
                assert_eq!(p.last_file_identity, None);
                assert_eq!(p.last_run_unix, Some(30_100));
                assert_eq!(p.last_snapshot.as_deref(), Some("strata-20261220T050000Z-g7"));
                assert_eq!(p.last_mode.as_deref(), Some("cbt"));
                assert_eq!(
                    p.config_stamp,
                    Some(SourceConfigStamp::compute(&opts_cfg, &opts_cfg.sources[name]).unwrap())
                );
            }
        }

        // Offline target change resets full persisted state across both restart and Standby activation.
        let mut retarget_cfg = cfg.clone();
        retarget_cfg.sources.get_mut("sys").unwrap().volume = Some(r"F:\".into());
        retarget_cfg.sources.get_mut("vmimg").unwrap().file = Some(r"D:\VMs\other.vhdx".into());
        let (restarted_target, inv_target) =
            ServiceState::with_persisted_reconciled(retarget_cfg.clone(), &persisted, 30_200).unwrap();
        assert_eq!(inv_target, vec!["sys".to_string(), "vmimg".to_string()]);
        assert!(restarted_target.source("sys").unwrap().persisted.is_empty());
        assert!(restarted_target.source("vmimg").unwrap().persisted.is_empty());
        assert_eq!(restarted_target.source("sysdisk").unwrap().persisted.partition_cbt, part_cbt);

        let mut standby_target = ServiceState::standby();
        let sb_inv_target =
            standby_target.reload_config_with_persisted(retarget_cfg, Some(&persisted), 30_200).unwrap();
        assert_eq!(sb_inv_target.invalidated_sources, vec!["sys".to_string(), "vmimg".to_string()]);
        assert!(standby_target.source("sys").unwrap().persisted.is_empty());
        assert_eq!(standby_target.source("sys").unwrap().added_at_unix, Some(30_200));
        assert!(standby_target.source("vmimg").unwrap().persisted.is_empty());
        assert_eq!(standby_target.source("sysdisk").unwrap().persisted.partition_cbt, part_cbt);

        // Offline server / pubkey / client-name change resets every source's persisted state.
        let mut srv_cfg = cfg.clone();
        srv_cfg.server = "backup2.lan:7420".into();
        let (restarted_srv, inv_srv) =
            ServiceState::with_persisted_reconciled(srv_cfg.clone(), &persisted, 30_200).unwrap();
        assert_eq!(inv_srv, vec!["sys".to_string(), "sysdisk".to_string(), "vmimg".to_string()]);
        let mut standby_srv = ServiceState::standby();
        let sb_inv_srv = standby_srv.reload_config_with_persisted(srv_cfg, Some(&persisted), 30_200).unwrap();
        assert_eq!(sb_inv_srv.invalidated_sources, vec!["sys".to_string(), "sysdisk".to_string(), "vmimg".to_string()]);
        for svc in [&restarted_srv, &standby_srv] {
            for name in ["sys", "sysdisk", "vmimg"] {
                assert!(svc.source(name).unwrap().persisted.is_empty());
            }
        }

        // Missing `config_stamp` on non-empty persisted state fails closed to ResetTarget,
        // while empty persisted state stays Unchanged.
        assert_eq!(
            PersistedSourceState::default().reconcile_with_config(&cfg, &cfg.sources["sys"]).unwrap(),
            ReconcileOutcome::Unchanged
        );
        let mut unstamped = persisted;
        unstamped.sources.get_mut("sys").unwrap().config_stamp = None;
        let mut direct_unstamped = unstamped.sources["sys"].clone();
        assert_eq!(
            direct_unstamped.reconcile_with_config(&cfg, &cfg.sources["sys"]).unwrap(),
            ReconcileOutcome::ResetTarget
        );
        assert!(direct_unstamped.is_empty());

        let (restarted_unstamped, inv_unstamped) =
            ServiceState::with_persisted_reconciled(cfg.clone(), &unstamped, 30_200).unwrap();
        assert_eq!(inv_unstamped, vec!["sys".to_string()]);
        assert!(restarted_unstamped.source("sys").unwrap().persisted.is_empty());
        assert_eq!(restarted_unstamped.source("vmimg").unwrap().persisted.last_file_identity, Some(file_id));

        let mut standby_unstamped = ServiceState::standby();
        let sb_inv_unstamped = standby_unstamped.reload_config_with_persisted(cfg, Some(&unstamped), 30_200).unwrap();
        assert_eq!(sb_inv_unstamped.invalidated_sources, vec!["sys".to_string()]);
        assert!(standby_unstamped.source("sys").unwrap().persisted.is_empty());
        assert_eq!(standby_unstamped.source("vmimg").unwrap().persisted.last_file_identity, Some(file_id));
    }

    #[test]
    fn driver_status_cache_stale_while_revalidate_and_single_inflight() {
        use std::sync::atomic::AtomicUsize;

        let initial = DriverSummary { available: true, version: 1, ..Default::default() };
        let cache = Arc::new(DriverStatusCache::new(initial.clone(), Vec::new(), true));
        let cancel = Arc::new(AtomicBool::new(false));
        let fetch_count = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));

        let w_cache = Arc::clone(&cache);
        let w_cancel = Arc::clone(&cancel);
        let w_count = Arc::clone(&fetch_count);
        let w_gate = Arc::clone(&gate);
        let worker = std::thread::spawn(move || {
            w_cache.run_refresh_loop(&w_cancel, Duration::from_millis(20), || {
                let n = w_count.fetch_add(1, Ordering::AcqRel) + 1;
                if n == 1 {
                    let (lock, cv) = &*w_gate;
                    let mut st = lock.lock().unwrap();
                    st.0 = true;
                    cv.notify_all();
                    while !st.1 {
                        st = cv.wait(st).unwrap();
                    }
                }
                (DriverSummary { available: true, version: n as u32, ..Default::default() }, Vec::new())
            });
        });

        // Wait until refresh #1 is in flight, then verify repeated reads return immediately with the
        // initial snapshot and do not trigger extra refreshes.
        {
            let (lock, cv) = &*gate;
            let mut st = lock.lock().unwrap();
            while !st.0 {
                st = cv.wait(st).unwrap();
            }
        }
        let t0 = Instant::now();
        for _ in 0..8 {
            let (sum, vols) = cache.snapshot_or_trigger(Duration::from_secs(10));
            assert_eq!(sum, initial);
            assert!(vols.is_empty());
        }
        assert!(t0.elapsed() < Duration::from_millis(200), "status reads must not block on in-flight refresh");
        assert_eq!(fetch_count.load(Ordering::Acquire), 1);

        // Invalidate while refresh #1 is still in flight; releasing refresh #1 must immediately run #2.
        cache.invalidate_and_trigger();
        {
            let (lock, cv) = &*gate;
            let mut st = lock.lock().unwrap();
            st.1 = true;
            cv.notify_all();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while cache.snapshot_or_trigger(Duration::from_secs(10)).0.version < 2 {
            assert!(Instant::now() < deadline, "follow-up refresh after invalidation did not complete");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(fetch_count.load(Ordering::Acquire), 2);

        // Fresh snapshot within TTL triggers no further fetches; expired TTL returns stale immediately
        // and schedules one background refresh.
        assert_eq!(cache.snapshot_or_trigger(Duration::from_secs(10)).0.version, 2);
        assert_eq!(fetch_count.load(Ordering::Acquire), 2);
        let stale = cache.snapshot_or_trigger(Duration::ZERO);
        assert!(stale.0.version >= 2);
        let deadline = Instant::now() + Duration::from_secs(2);
        while fetch_count.load(Ordering::Acquire) < 3 {
            assert!(Instant::now() < deadline, "TTL refresh did not run");
            std::thread::sleep(Duration::from_millis(5));
        }

        cancel.store(true, Ordering::Release);
        cache.wake_all();
        worker.join().unwrap();
    }

    #[test]
    fn persist_backup_sidecars_saves_prunes_and_preserves_siblings() {
        use crate::exclusions::{ExclusionMapKey, ExclusionSet, PersistedExclusionMap, exclusion_map_path};

        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let state_dir = std::env::temp_dir().join(format!("strata-sidecar-test-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&state_dir).unwrap();

        let mk_map = |snap: &str, start: u64, end: u64| PersistedExclusionMap {
            head_snapshot: snap.into(),
            continuity_id: [0x33; 16],
            logical_size: 1_048_576,
            exclusions: ExclusionSet::from_ranges(std::iter::once(start..end), 1_048_576),
        };
        let empty_out = || BlockBackupOutcome {
            snapshot: "strata-20261220T010000Z-g1".into(),
            server_gen: 1,
            in_progress: false,
            stats: ResyncStats::default(),
            used_cbt: true,
            cbt_state: None,
            partition_cbt: BTreeMap::new(),
            volume_exclusions: None,
            partition_exclusions: BTreeMap::new(),
            file_identity: None,
            file_extents: None,
        };

        // Volume source `win-p1` and Disk source `win` partition `p1` use disjoint filenames.
        let mut vol_out = empty_out();
        vol_out.volume_exclusions = Some(mk_map("snap-v1", 0, 65_536));
        let mut warnings = Vec::new();
        persist_backup_sidecars(
            &state_dir,
            "win-p1",
            BackupSidecarTarget::Volume { prev_had_cbt: false, prev_had_exclusions: false },
            &vol_out,
            |w| warnings.push(w.to_string()),
        );
        assert!(warnings.is_empty());

        let mut disk_out = empty_out();
        disk_out.partition_exclusions.insert("p1".into(), mk_map("snap-d1", 65_536, 131_072));
        disk_out.partition_exclusions.insert("p2".into(), mk_map("snap-d1", 131_072, 196_608));
        persist_backup_sidecars(
            &state_dir,
            "win",
            BackupSidecarTarget::Disk { prev_had_cbt: false, prev_had_exclusions: false },
            &disk_out,
            |w| warnings.push(w.to_string()),
        );
        assert!(warnings.is_empty());

        let vol_key = ExclusionMapKey::Volume { source: "win-p1" };
        let disk_p1 = ExclusionMapKey::DiskPartition { source: "win", part: "p1" };
        let disk_p2 = ExclusionMapKey::DiskPartition { source: "win", part: "p2" };
        assert_ne!(exclusion_map_path(&state_dir, vol_key).unwrap(), exclusion_map_path(&state_dir, disk_p1).unwrap());
        assert_eq!(PersistedExclusionMap::load(&state_dir, vol_key).unwrap().unwrap().head_snapshot, "snap-v1");
        assert_eq!(PersistedExclusionMap::load(&state_dir, disk_p1).unwrap().unwrap().head_snapshot, "snap-d1");
        assert_eq!(PersistedExclusionMap::load(&state_dir, disk_p2).unwrap().unwrap().head_snapshot, "snap-d1");

        // Next disk backup drops p2 exclusions -> p2 sidecar is pruned while p1 and sibling `win-p1` remain.
        let mut disk_out2 = empty_out();
        disk_out2.partition_exclusions.insert("p1".into(), mk_map("snap-d2", 65_536, 131_072));
        persist_backup_sidecars(
            &state_dir,
            "win",
            BackupSidecarTarget::Disk { prev_had_cbt: true, prev_had_exclusions: true },
            &disk_out2,
            |w| warnings.push(w.to_string()),
        );
        assert_eq!(PersistedExclusionMap::load(&state_dir, disk_p1).unwrap().unwrap().head_snapshot, "snap-d2");
        assert!(PersistedExclusionMap::load(&state_dir, disk_p2).unwrap().is_none());
        assert_eq!(PersistedExclusionMap::load(&state_dir, vol_key).unwrap().unwrap().head_snapshot, "snap-v1");

        // Volume transitioning `has_exclusions: true -> false` removes its stale sidecar.
        persist_backup_sidecars(
            &state_dir,
            "win-p1",
            BackupSidecarTarget::Volume { prev_had_cbt: true, prev_had_exclusions: true },
            &empty_out(),
            |w| warnings.push(w.to_string()),
        );
        assert!(PersistedExclusionMap::load(&state_dir, vol_key).unwrap().is_none());

        // `delete_source_sidecars("win")` removes remaining disk sidecars without touching unrelated sources.
        vol_out.volume_exclusions = Some(mk_map("snap-v2", 0, 65_536));
        persist_backup_sidecars(
            &state_dir,
            "win-p1",
            BackupSidecarTarget::Volume { prev_had_cbt: true, prev_had_exclusions: false },
            &vol_out,
            |w| warnings.push(w.to_string()),
        );
        delete_source_sidecars(&state_dir, "win");
        assert!(PersistedExclusionMap::load(&state_dir, disk_p1).unwrap().is_none());
        assert_eq!(PersistedExclusionMap::load(&state_dir, vol_key).unwrap().unwrap().head_snapshot, "snap-v2");

        // Non-NTFS / zero-exclusion steady state does not create directories or touch sidecars.
        let missing_dir = state_dir.join("never-created");
        persist_backup_sidecars(
            &missing_dir,
            "fatvol",
            BackupSidecarTarget::Volume { prev_had_cbt: false, prev_had_exclusions: false },
            &empty_out(),
            |w| warnings.push(w.to_string()),
        );
        assert!(!missing_dir.exists());
        assert!(warnings.is_empty());

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
