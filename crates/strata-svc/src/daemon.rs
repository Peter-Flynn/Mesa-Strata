//! Portable service daemon state machine, `CliReq` dispatcher, bounded in-memory duplex
//! pipe (for standalone CLI recovery), and Windows `LocalSystem` service runtime (`run_daemon`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use strata_proto::local::{sanitize_bounded, sanitize_text};
use strata_proto::msg::SnapshotInfo;
use strata_proto::names::check_name;

use crate::backup::{BlockBackupOutcome, SourceSummary};
use crate::config::{SourceConfig, SvcConfig, atomic_write_bytes};
use crate::ipc::{CliReq, CliResp, MODE_MAX, SNAP_MAX, SourceRunState, SourceStatus, VOLUME_MAX};
use crate::schedule::{compute_next_run, default_max_jitter_secs, deterministic_jitter_secs};
use crate::tracker::PersistedCbtState;

pub const SCHEDULE_STATE_FILE: &str = "schedule.json";

const MIN_ERROR_BACKOFF_SECS: u64 = 60;
const MAX_ERROR_BACKOFF_EXP: u32 = 10;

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
    pub last_boot_id: Option<[u8; 16]>,
}

impl PersistedSourceState {
    pub fn is_empty(&self) -> bool {
        self.last_run_unix.is_none()
            && self.last_snapshot.is_none()
            && self.last_mode.is_none()
            && self.cbt.is_none()
            && self.partition_cbt.is_empty()
            && self.last_boot_id.is_none()
    }

    pub fn record_success(
        &mut self,
        snapshot: String,
        mode: Option<String>,
        cbt: Option<PersistedCbtState>,
        partition_cbt: BTreeMap<String, PersistedCbtState>,
        last_boot_id: Option<[u8; 16]>,
        now_unix: i64,
    ) {
        self.last_run_unix = Some(now_unix);
        self.last_snapshot = Some(snapshot);
        self.last_mode = mode;
        self.cbt = cbt;
        self.partition_cbt = partition_cbt;
        self.last_boot_id = last_boot_id;
    }

    pub fn advance_aborted_cbt_epoch(&mut self, next_epoch_id: u64) -> bool {
        if let Some(cbt) = self.cbt.as_mut()
            && next_epoch_id > cbt.next_epoch_id
        {
            cbt.next_epoch_id = next_epoch_id;
            return true;
        }
        false
    }

    pub fn advance_aborted_partition_cbt_epochs(&mut self, next_epochs: &BTreeMap<String, u64>) -> bool {
        let mut changed = false;
        for (part, &next_id) in next_epochs {
            if let Some(cbt) = self.partition_cbt.get_mut(part)
                && next_id > cbt.next_epoch_id
            {
                cbt.next_epoch_id = next_id;
                changed = true;
            }
        }
        changed
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedScheduleState {
    #[serde(default)]
    pub sources: BTreeMap<String, PersistedSourceState>,
}

impl PersistedScheduleState {
    pub fn load(state_dir: &Path) -> anyhow::Result<Self> {
        let path = state_dir.join(SCHEDULE_STATE_FILE);
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn save_atomic(&self, state_dir: &Path) -> anyhow::Result<()> {
        #[cfg(windows)]
        crate::win::dpapi::ensure_protected_dir(state_dir)?;
        #[cfg(not(windows))]
        std::fs::create_dir_all(state_dir).with_context(|| format!("creating {}", state_dir.display()))?;

        let mut bytes = serde_json::to_vec_pretty(self).context("serializing schedule state")?;
        bytes.push(b'\n');
        atomic_write_bytes(&state_dir.join(SCHEDULE_STATE_FILE), &bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_success(
        &mut self,
        source: &str,
        snapshot: String,
        mode: Option<String>,
        cbt: Option<PersistedCbtState>,
        partition_cbt: BTreeMap<String, PersistedCbtState>,
        last_boot_id: Option<[u8; 16]>,
        now_unix: i64,
    ) {
        self.sources.entry(source.to_string()).or_default().record_success(
            snapshot,
            mode,
            cbt,
            partition_cbt,
            last_boot_id,
            now_unix,
        );
    }

    pub fn advance_aborted_cbt_epoch(&mut self, source: &str, next_epoch_id: u64) -> bool {
        self.sources.get_mut(source).is_some_and(|s| s.advance_aborted_cbt_epoch(next_epoch_id))
    }

    pub fn advance_aborted_partition_cbt_epochs(&mut self, source: &str, next_epochs: &BTreeMap<String, u64>) -> bool {
        self.sources.get_mut(source).is_some_and(|s| s.advance_aborted_partition_cbt_epochs(next_epochs))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRuntimeStatus {
    pub name: String,
    pub config: SourceConfig,
    pub running: bool,
    pub persisted: PersistedSourceState,
    pub next_due_unix: i64,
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
        now_unix: i64,
    ) -> Self {
        let mut st = Self {
            name,
            config,
            running: false,
            persisted,
            next_due_unix: now_unix,
            last_error: None,
            busy_attempts: 0,
            identity,
            retry_at_unix: None,
            added_at_unix,
        };
        st.next_due_unix = st.effective_next_due(now_unix);
        st
    }

    fn interval_and_jitter(&self) -> (u64, u64) {
        let interval = self.config.interval_secs().unwrap_or(3_600);
        let jitter = default_max_jitter_secs(interval);
        (interval, jitter)
    }

    fn effective_next_due(&self, now_unix: i64) -> i64 {
        let (interval, jitter) = self.interval_and_jitter();
        if let Some(retry_at) = self.retry_at_unix {
            let max_wait = interval.saturating_add(jitter).min(i64::MAX as u64) as i64;
            // Guard against large backward clock jumps stalling a pending retry.
            if retry_at.saturating_sub(now_unix) > max_wait {
                return now_unix.saturating_add(MIN_ERROR_BACKOFF_SECS as i64);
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
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeginRunError {
    NotFound,
    AlreadyRunning,
}

#[derive(Debug)]
pub struct ServiceState {
    cfg: SvcConfig,
    sources: BTreeMap<String, SourceRuntimeStatus>,
    running_sources: BTreeSet<String>,
    next_identity: u64,
}

impl ServiceState {
    pub fn new(cfg: SvcConfig, now_unix: i64) -> anyhow::Result<Self> {
        Self::with_persisted(cfg, &PersistedScheduleState::default(), now_unix)
    }

    pub fn with_persisted(cfg: SvcConfig, persisted: &PersistedScheduleState, now_unix: i64) -> anyhow::Result<Self> {
        cfg.validate()?;
        let mut next_identity = 1u64;
        let mut sources = BTreeMap::new();
        for (name, src) in &cfg.sources {
            let prev = persisted.sources.get(name).cloned().unwrap_or_default();
            let id = next_identity;
            next_identity = next_identity.wrapping_add(1);
            let st = SourceRuntimeStatus::new(name.clone(), src.clone(), prev, id, None, now_unix);
            sources.insert(name.clone(), st);
        }
        Ok(Self { cfg, sources, running_sources: BTreeSet::new(), next_identity })
    }

    fn alloc_identity(&mut self) -> u64 {
        let id = self.next_identity;
        self.next_identity = self.next_identity.wrapping_add(1);
        id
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

    pub fn config(&self) -> &SvcConfig {
        &self.cfg
    }

    pub fn source(&self, name: &str) -> Option<&SourceRuntimeStatus> {
        self.sources.get(name)
    }

    pub fn statuses(&self, now_unix: i64) -> Vec<SourceStatus> {
        self.sources.values().map(|s| s.to_ipc_status(now_unix)).collect()
    }

    pub fn due_sources(&mut self, now_unix: i64) -> Vec<String> {
        let mut due = Vec::new();
        for (name, st) in &mut self.sources {
            if st.running || self.running_sources.contains(name) {
                continue;
            }
            let next_due = st.effective_next_due(now_unix);
            st.next_due_unix = next_due;
            if now_unix >= next_due {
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
        let Some(st) = self.sources.get_mut(source) else {
            return Err(BeginRunError::NotFound);
        };
        if st.running || !self.running_sources.insert(source.to_string()) {
            return Err(BeginRunError::AlreadyRunning);
        }
        st.running = true;
        Ok((self.cfg.clone(), st.identity))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_success(
        &mut self,
        source: &str,
        run_identity: u64,
        snapshot: String,
        mode: Option<String>,
        cbt: Option<PersistedCbtState>,
        partition_cbt: BTreeMap<String, PersistedCbtState>,
        last_boot_id: Option<[u8; 16]>,
        now_unix: i64,
    ) {
        self.running_sources.remove(source);
        if let Some(st) = self.sources.get_mut(source) {
            st.running = false;
            if st.identity == run_identity {
                st.persisted.record_success(snapshot, mode, cbt, partition_cbt, last_boot_id, now_unix);
                st.last_error = None;
                st.busy_attempts = 0;
                st.retry_at_unix = None;
                st.added_at_unix = None;
                st.next_due_unix = st.effective_next_due(now_unix);
            }
        }
    }

    pub fn record_busy(&mut self, source: &str, run_identity: u64, retry_after_ms: u32, now_unix: i64) {
        self.running_sources.remove(source);
        if let Some(st) = self.sources.get_mut(source) {
            st.running = false;
            if st.identity == run_identity {
                st.busy_attempts = st.busy_attempts.saturating_add(1);
                let base_secs = u64::from(retry_after_ms).div_ceil(1000).max(1);
                let jitter_cap = (base_secs / 2).max(1);
                let jitter = deterministic_jitter_secs(source, u64::from(st.busy_attempts), jitter_cap);
                let delay = base_secs.saturating_add(jitter).min(i64::MAX as u64) as i64;
                let retry_at = now_unix.saturating_add(delay);
                st.retry_at_unix = Some(retry_at);
                st.next_due_unix = retry_at;
                st.last_error = Some(format!("server busy; retry in {delay}s"));
            }
        }
    }

    pub fn record_error(&mut self, source: &str, run_identity: u64, err: String, now_unix: i64) {
        self.running_sources.remove(source);
        if let Some(st) = self.sources.get_mut(source) {
            st.running = false;
            if st.identity == run_identity {
                st.busy_attempts = st.busy_attempts.saturating_add(1);
                let (interval, _) = st.interval_and_jitter();
                let shift = st.busy_attempts.saturating_sub(1).min(MAX_ERROR_BACKOFF_EXP);
                let base = MIN_ERROR_BACKOFF_SECS.saturating_mul(1u64 << shift).min(interval);
                let jitter_cap = (base / 4).max(1);
                let jitter = deterministic_jitter_secs(source, u64::from(st.busy_attempts), jitter_cap);
                let delay = base.saturating_add(jitter).min(interval).min(i64::MAX as u64) as i64;
                let retry_at = now_unix.saturating_add(delay);
                st.retry_at_unix = Some(retry_at);
                st.next_due_unix = retry_at;
                st.last_error = Some(sanitize_text(err));
            }
        }
    }

    pub fn finish_cancelled(&mut self, source: &str, run_identity: u64, now_unix: i64) {
        self.running_sources.remove(source);
        if let Some(st) = self.sources.get_mut(source) {
            st.running = false;
            if st.identity == run_identity {
                st.next_due_unix = st.effective_next_due(now_unix);
            }
        }
    }

    pub fn advance_aborted_cbt_epoch(&mut self, source: &str, run_identity: u64, next_epoch_id: u64) -> bool {
        self.sources
            .get_mut(source)
            .filter(|st| st.identity == run_identity)
            .is_some_and(|st| st.persisted.advance_aborted_cbt_epoch(next_epoch_id))
    }

    pub fn advance_aborted_partition_cbt_epochs(
        &mut self,
        source: &str,
        run_identity: u64,
        next_epochs: &BTreeMap<String, u64>,
    ) -> bool {
        self.sources
            .get_mut(source)
            .filter(|st| st.identity == run_identity)
            .is_some_and(|st| st.persisted.advance_aborted_partition_cbt_epochs(next_epochs))
    }

    /// Replaces the configuration while preserving runtime history and in-flight running status
    /// for sources that remain configured. Newly added sources are scheduled after their normal
    /// interval + jitter rather than immediately at `now_unix`.
    pub fn reload_config(&mut self, new_cfg: SvcConfig, now_unix: i64) -> anyhow::Result<()> {
        new_cfg.validate()?;
        let server_changed = self.cfg.server != new_cfg.server
            || self.cfg.name != new_cfg.name
            || self.cfg.server_pubkey().ok() != new_cfg.server_pubkey().ok();
        let mut next_sources = BTreeMap::new();
        for (name, src) in &new_cfg.sources {
            let st = match self.sources.remove(name) {
                Some(mut prev) => {
                    let target_changed = prev.config.normalized_target_key().ok() != src.normalized_target_key().ok();
                    if server_changed || target_changed {
                        prev.persisted.cbt = None;
                        prev.persisted.partition_cbt.clear();
                        prev.persisted.last_boot_id = None;
                        prev.identity = self.alloc_identity();
                    }
                    prev.config = src.clone();
                    prev.running = self.running_sources.contains(name);
                    prev.next_due_unix = prev.effective_next_due(now_unix);
                    prev
                }
                None => {
                    let id = self.alloc_identity();
                    let mut fresh = SourceRuntimeStatus::new(
                        name.clone(),
                        src.clone(),
                        PersistedSourceState::default(),
                        id,
                        Some(now_unix),
                        now_unix,
                    );
                    fresh.running = self.running_sources.contains(name);
                    fresh
                }
            };
            next_sources.insert(name.clone(), st);
        }
        self.cfg = new_cfg;
        self.sources = next_sources;
        Ok(())
    }
}

pub trait DaemonOps {
    fn status(&self) -> Vec<SourceStatus>;
    fn run_backup(&self, source: &str) -> anyhow::Result<BlockBackupOutcome>;
    fn list_sources(&self) -> anyhow::Result<Vec<SourceSummary>>;
    fn list_snapshots(&self, source: &str) -> anyhow::Result<Vec<SnapshotInfo>>;
    fn reload_config(&self) -> anyhow::Result<()>;
}

pub fn dispatch_cli_request(req: CliReq, ops: &dyn DaemonOps) -> Vec<CliResp> {
    match req {
        CliReq::Status => {
            let mut out: Vec<CliResp> = ops.status().into_iter().map(CliResp::SourceStatus).collect();
            out.push(CliResp::ListEnd);
            out
        }
        CliReq::RunBackup { source } => {
            if let Err(msg) = check_name("source", &source) {
                return vec![CliResp::err(msg)];
            }
            match ops.run_backup(&source) {
                Ok(out) => vec![CliResp::BackupDone {
                    source,
                    mode: out.mode_str().to_string(),
                    snapshot: out.snapshot,
                    blocks_sent: out.stats.blocks_sent,
                    blocks_discarded: out.stats.blocks_discarded,
                    bytes_sent: out.stats.bytes_sent,
                }],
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

#[cfg(windows)]
pub use win_daemon::run_daemon;

#[cfg(windows)]
mod win_daemon {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use anyhow::{Context, bail};
    use strata_proto::crypto::Ed25519Seed;
    use strata_proto::msg::SnapshotInfo;
    use strata_proto::names::unix_now;

    use super::{BeginRunError, DaemonOps, PersistedScheduleState, ServiceState, dispatch_cli_request};
    use crate::backup::{BlockBackupOutcome, ClientAuth, DynPipe, NetSession, ServerBusyError, SourceSummary};
    use crate::cbt_ioctl::{driver_state_str, format_boot_id, format_driver_flags};
    use crate::config::{SourceTarget, SvcConfig};
    use crate::ipc::{ADMIN_PIPE_NAME, CliReq, CliResp, SourceStatus, recv_msg, send_msg};
    use crate::tracker::ChangeTracker;
    use crate::win::cbt::{KernelCbtClient, KernelCbtTracker};
    use crate::win::eventlog::EventLogger;
    use crate::win::{ComGuard, appcontainer, dpapi, enable_privileges, pipe};

    const SCHEDULER_POLL_MAX: Duration = Duration::from_millis(500);

    struct ActiveCliGuard<'a>(&'a AtomicUsize);

    impl Drop for ActiveCliGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    struct RuntimeInner {
        state: ServiceState,
        seed: Ed25519Seed,
    }

    struct RunningGuard<'a> {
        inner: &'a Mutex<RuntimeInner>,
        source: String,
        run_identity: u64,
        armed: bool,
    }

    impl<'a> RunningGuard<'a> {
        fn new(inner: &'a Mutex<RuntimeInner>, source: String, run_identity: u64) -> Self {
            Self { inner, source, run_identity, armed: true }
        }

        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for RunningGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                rt.state.finish_cancelled(&self.source, self.run_identity, unix_now());
            }
        }
    }

    struct DaemonRuntime<'a> {
        config_path: PathBuf,
        inner: Mutex<RuntimeInner>,
        // Serializes `schedule.json` atomic saves (lock order: `persist_lock` -> `inner`) so
        // concurrent completions/reloads cannot overwrite a newer state snapshot with an older one.
        persist_lock: Mutex<()>,
        wake_lock: Mutex<()>,
        wake_cv: Condvar,
        cancel: Arc<AtomicBool>,
        logger: &'a EventLogger,
    }

    impl DaemonRuntime<'_> {
        fn persist_state(&self, what: &str) {
            let _persist = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
            let (state_dir, persisted) = {
                let rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                (rt.state.config().state_dir.clone(), rt.state.persisted_state())
            };
            if let Err(e) = persisted.save_atomic(&state_dir) {
                self.logger.warn(&format!("failed to persist {what}: {e:#}"));
            }
        }

        fn run_backup_inner(&self, source: &str, scheduled: bool) -> anyhow::Result<Option<BlockBackupOutcome>> {
            let (cfg_snap, seed_snap, run_identity, prev_cbt, prev_partition_cbt) = {
                let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                match rt.state.try_begin_run(source) {
                    Ok((cfg, id)) => {
                        let persisted = rt.state.source(source).map(|s| &s.persisted);
                        let cbt = persisted.and_then(|p| p.cbt.clone());
                        let part_cbt = persisted.map(|p| p.partition_cbt.clone()).unwrap_or_default();
                        (cfg, rt.seed.clone(), id, cbt, part_cbt)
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

            let mut guard = RunningGuard::new(&self.inner, source.to_string(), run_identity);
            let _com = ComGuard::init()?;

            self.logger.info(&format!("starting backup for source '{source}'"));
            let (res, aborted_next, aborted_part_epochs) = match cfg_snap.source(source)?.target()? {
                SourceTarget::Volume(_) => {
                    let mut tracker = KernelCbtTracker::open(prev_cbt);
                    let r =
                        crate::backup::backup_volume_source(&cfg_snap, source, &mut tracker, &seed_snap, &self.cancel);
                    (r, tracker.aborted_next_epoch_id(), BTreeMap::new())
                }
                SourceTarget::Disk(_) => {
                    let mut tracker = KernelCbtTracker::open_disk(prev_partition_cbt);
                    let r =
                        crate::backup::backup_disk_source(&cfg_snap, source, &mut tracker, &seed_snap, &self.cancel);
                    (r, None, tracker.aborted_partition_epochs().clone())
                }
            };
            let now = unix_now();

            match res {
                Ok(out) => {
                    let mode = out.mode_str().to_string();
                    {
                        let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        rt.state.record_success(
                            source,
                            run_identity,
                            out.snapshot.clone(),
                            Some(mode.clone()),
                            out.cbt_state.clone(),
                            out.partition_cbt.clone(),
                            out.last_boot_id,
                            now,
                        );
                    }
                    guard.disarm();
                    self.persist_state("schedule state");
                    self.logger.info(&format!(
                        "backup completed for source '{source}': mode={mode} snapshot={} blocks_sent={} blocks_discarded={} bytes_sent={}",
                        out.snapshot, out.stats.blocks_sent, out.stats.blocks_discarded, out.stats.bytes_sent
                    ));
                    Ok(Some(out))
                }
                Err(e) => {
                    let cancelled = self.cancel.load(Ordering::Acquire);
                    let advanced = {
                        let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        let mut advanced = aborted_next
                            .is_some_and(|next_id| rt.state.advance_aborted_cbt_epoch(source, run_identity, next_id));
                        if !aborted_part_epochs.is_empty() {
                            advanced |= rt.state.advance_aborted_partition_cbt_epochs(
                                source,
                                run_identity,
                                &aborted_part_epochs,
                            );
                        }
                        if cancelled {
                            rt.state.finish_cancelled(source, run_identity, now);
                        } else if let Some(busy) = e.downcast_ref::<ServerBusyError>() {
                            rt.state.record_busy(source, run_identity, busy.retry_after_ms, now);
                        } else {
                            rt.state.record_error(source, run_identity, format!("{e:#}"), now);
                        }
                        advanced
                    };
                    guard.disarm();
                    if advanced {
                        self.persist_state("aborted CBT epoch advance");
                    }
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
                let cfg = rt.state.config();
                (cfg.server.clone(), cfg.server_pubkey()?, cfg.name.clone(), cfg.compression, rt.seed.clone())
            };
            let auth = ClientAuth::Seed(seed);
            appcontainer::with_net_session(
                &server,
                server_pubkey,
                &name,
                compression,
                &auth,
                Arc::clone(&self.cancel),
                f,
            )
        }
    }

    impl DaemonOps for DaemonRuntime<'_> {
        fn status(&self) -> Vec<SourceStatus> {
            self.inner.lock().unwrap_or_else(|e| e.into_inner()).state.statuses(unix_now())
        }

        fn run_backup(&self, source: &str) -> anyhow::Result<BlockBackupOutcome> {
            self.run_backup_inner(source, false)?.context("backup skipped unexpectedly")
        }

        fn list_sources(&self) -> anyhow::Result<Vec<SourceSummary>> {
            self.with_net_session(|s| s.list_sources())
        }

        fn list_snapshots(&self, source: &str) -> anyhow::Result<Vec<SnapshotInfo>> {
            self.with_net_session(|s| s.list_snapshots(source))
        }

        fn reload_config(&self) -> anyhow::Result<()> {
            let new_cfg = SvcConfig::load(&self.config_path)?;
            let new_seed = dpapi::load_key_file(&new_cfg.key_file)?;
            {
                let mut rt = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                rt.state.reload_config(new_cfg, unix_now())?;
                rt.seed = new_seed;
            }
            self.persist_state("schedule state after reload");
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

    fn checkin_cbt_driver(logger: &EventLogger) {
        match KernelCbtClient::open_optional(false) {
            Ok(Some(client)) => match client.checkin() {
                Ok(info) => {
                    logger.info(&format!(
                        "strata-drv check-in succeeded: state={} flags={} boot_id={} boot_strike_count={} attached_volumes={}",
                        driver_state_str(info.driver_flags),
                        format_driver_flags(info.driver_flags),
                        format_boot_id(&info.boot_id),
                        info.boot_strike_count,
                        info.attached_volume_count,
                    ));
                }
                Err(e) => logger.warn(&format!("strata-drv check-in failed: {e:#}")),
            },
            Ok(None) => logger.info("strata-drv not installed; backups will use Model 1A full resync"),
            Err(e) => logger.warn(&format!("failed to open strata-drv control device: {e:#}")),
        }
    }

    pub fn run_daemon(
        config_path: &Path,
        cancel: Arc<AtomicBool>,
        logger: &EventLogger,
        mark_running: impl FnOnce(),
    ) -> anyhow::Result<()> {
        enable_privileges().context("enabling SeBackupPrivilege and SeManageVolumePrivilege")?;
        let _com = ComGuard::init().context("initializing COM MTA for strata-svc")?;

        let cfg = SvcConfig::load(config_path)?;
        let seed = dpapi::load_key_file(&cfg.key_file)?;
        let persisted = match PersistedScheduleState::load(&cfg.state_dir) {
            Ok(st) => st,
            Err(e) => {
                logger.warn(&format!("ignoring unreadable schedule state in {}: {e:#}", cfg.state_dir.display()));
                PersistedScheduleState::default()
            }
        };
        let state = ServiceState::with_persisted(cfg, &persisted, unix_now())?;
        let initial_pipe = pipe::create_admin_pipe_server(ADMIN_PIPE_NAME)
            .with_context(|| format!("creating admin pipe {ADMIN_PIPE_NAME}"))?;

        // Reset the driver's 3-strike boot counter before reporting SERVICE_RUNNING so
        // `strata driver status` observes `BootStrikeCount == 0` immediately after service start.
        checkin_cbt_driver(logger);

        let runtime = DaemonRuntime {
            config_path: config_path.to_path_buf(),
            inner: Mutex::new(RuntimeInner { state, seed }),
            persist_lock: Mutex::new(()),
            wake_lock: Mutex::new(()),
            wake_cv: Condvar::new(),
            cancel: Arc::clone(&cancel),
            logger,
        };

        // Transition SCM to `SERVICE_RUNNING` only after initialization and admin-pipe setup succeed.
        mark_running();
        logger.info(&format!("MesaStrata service started (config={})", config_path.display()));

        let active_cli = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let rt = &runtime;
            let active = &active_cli;
            scope.spawn(move || {
                let mut next_server = Some(initial_pipe);
                while !rt.cancel.load(Ordering::Acquire) {
                    let server = match next_server.take() {
                        Some(h) => h,
                        None => match pipe::create_admin_pipe_instance(ADMIN_PIPE_NAME) {
                            Ok(h) => h,
                            Err(e) => {
                                rt.logger.error(&format!("admin pipe instance creation failed: {e:#}"));
                                std::thread::sleep(Duration::from_millis(500));
                                continue;
                            }
                        },
                    };
                    match pipe::accept_admin_client(server, &rt.cancel) {
                        Ok(None) => break,
                        Ok(Some(client_pipe)) => {
                            next_server = pipe::create_admin_pipe_instance(ADMIN_PIPE_NAME).ok();
                            let prev = active.fetch_add(1, Ordering::AcqRel);
                            if prev >= pipe::MAX_CONCURRENT_CLI {
                                active.fetch_sub(1, Ordering::AcqRel);
                                let mut rejected = client_pipe.with_cancel(Arc::clone(&rt.cancel));
                                let _ = send_msg(&mut rejected, &CliResp::err("too many concurrent CLI connections"));
                                // Drop (`CloseHandle`) without `DisconnectNamedPipe` so the kernel keeps the
                                // buffered `CliResp::Err` readable by the CLI instead of failing with `ERROR_BROKEN_PIPE`.
                                drop(rejected);
                                continue;
                            }
                            let cancel_ref = Arc::clone(&rt.cancel);
                            scope.spawn(move || {
                                let _guard = ActiveCliGuard(active);
                                serve_cli_client(client_pipe.with_cancel(cancel_ref), rt);
                            });
                        }
                        Err(e) => {
                            if rt.cancel.load(Ordering::Acquire) {
                                break;
                            }
                            rt.logger.warn(&format!("admin pipe accept error: {e:#}"));
                            std::thread::sleep(Duration::from_millis(200));
                        }
                    }
                }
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
        });

        logger.info("MesaStrata service stopped cleanly");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!((10_015..=10_020).contains(&data_st.next_due_unix));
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
                interval: "30m".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        st.reload_config(reloaded, 10_030).unwrap();
        assert!(st.source("sys").unwrap().running);
        assert_eq!(st.try_begin_run("sys").unwrap_err(), BeginRunError::AlreadyRunning);
        assert!(st.source("data").is_none());
        let extra_st = st.source("extra").unwrap();
        assert_eq!(extra_st.persisted.last_run_unix, None);
        assert!((11_830..=12_010).contains(&extra_st.next_due_unix));
        assert!(st.due_sources(10_030).is_empty());

        // Recording success after reload updates snapshot and resumes normal cadence + sleep catch-up.
        st.record_success(
            "sys",
            sys_id,
            "strata-20261220T010000Z-g1".into(),
            Some("resync".into()),
            None,
            BTreeMap::new(),
            None,
            10_050,
        );
        let sys_st = st.source("sys").unwrap();
        assert!(!sys_st.running);
        assert_eq!(sys_st.persisted.last_snapshot.as_deref(), Some("strata-20261220T010000Z-g1"));
        assert_eq!(sys_st.persisted.last_mode.as_deref(), Some("resync"));
        assert!((10_950..=11_040).contains(&sys_st.next_due_unix));
        // 10h hibernate wakes at 46_050 and schedules a single immediate catch-up.
        assert_eq!(st.due_sources(46_050), vec!["extra", "sys"]);
    }

    #[test]
    fn concurrent_reload_volume_or_target_change_discards_stale_inflight_updates() {
        let cfg = sample_config();
        let mut st = ServiceState::new(cfg.clone(), 10_000).unwrap();
        let stale_cbt = PersistedCbtState {
            boot_id: [0x55; 16],
            volume_instance_id: 9,
            server_gen: 3,
            head_snapshot: Some("strata-20261220T010000Z-g3".into()),
            next_epoch_id: 4,
        };

        // Start a run on "sys" (C:\), then concurrently reconfigure "sys" to F:\ via reload_config.
        let (_, old_id) = st.try_begin_run("sys").unwrap();
        let mut vol_reloaded = cfg.clone();
        vol_reloaded.sources.get_mut("sys").unwrap().volume = Some(r"F:\".into());
        st.reload_config(vol_reloaded.clone(), 10_020).unwrap();
        assert!(st.source("sys").unwrap().running);

        // Stale completion from C:\ must clear `running` without injecting CBT or history onto F:\.
        assert!(!st.advance_aborted_cbt_epoch("sys", old_id, 5));
        st.record_success(
            "sys",
            old_id,
            "strata-20261220T010000Z-g3".into(),
            Some("cbt".into()),
            Some(stale_cbt.clone()),
            BTreeMap::new(),
            None,
            10_030,
        );
        let sys_after = st.source("sys").unwrap();
        assert!(!sys_after.running);
        assert!(sys_after.persisted.is_empty());
        assert_eq!(sys_after.last_error, None);

        // A fresh run on F:\ receives a new identity and persists its own state normally.
        let (_, new_id) = st.try_begin_run("sys").unwrap();
        assert_ne!(new_id, old_id);
        st.record_success(
            "sys",
            new_id,
            "strata-20261220T020000Z-g1".into(),
            Some("resync".into()),
            Some(stale_cbt.clone()),
            BTreeMap::new(),
            None,
            10_040,
        );
        assert_eq!(st.source("sys").unwrap().persisted.cbt.as_ref(), Some(&stale_cbt));

        // Changing server or client name during an in-flight run also clears CBT and ignores stale error/busy updates.
        let (_, run_before_server_change) = st.try_begin_run("sys").unwrap();
        let mut srv_reloaded = vol_reloaded;
        srv_reloaded.server = "backup2.lan:7420".into();
        st.reload_config(srv_reloaded.clone(), 10_050).unwrap();
        assert_eq!(st.source("sys").unwrap().persisted.cbt, None);
        assert!(st.source("sys").unwrap().running);
        st.record_error("sys", run_before_server_change, "old server error".into(), 10_060);
        assert!(!st.source("sys").unwrap().running);
        assert_eq!(st.source("sys").unwrap().last_error, None);

        // Changing serverPubkey at the same host/client name also bumps identity, clears CBT, and discards stale updates.
        let (_, run_before_pk) = st.try_begin_run("sys").unwrap();
        st.record_success(
            "sys",
            run_before_pk,
            "strata-20261220T030000Z-g1".into(),
            Some("resync".into()),
            Some(stale_cbt.clone()),
            BTreeMap::new(),
            None,
            10_070,
        );
        assert_eq!(st.source("sys").unwrap().persisted.cbt.as_ref(), Some(&stale_cbt));
        let (_, inflight_before_pk) = st.try_begin_run("sys").unwrap();
        let mut pk_reloaded = srv_reloaded;
        pk_reloaded.server_pubkey = Ed25519Seed::generate().public_key().encode();
        assert_ne!(pk_reloaded.server_pubkey, st.cfg.server_pubkey);
        st.reload_config(pk_reloaded, 10_080).unwrap();
        assert_ne!(st.source("sys").unwrap().identity, inflight_before_pk);
        assert_eq!(st.source("sys").unwrap().persisted.cbt, None);
        assert!(st.source("sys").unwrap().running);
        st.record_success(
            "sys",
            inflight_before_pk,
            "strata-20261220T030500Z-g2".into(),
            Some("cbt".into()),
            Some(stale_cbt),
            BTreeMap::new(),
            None,
            10_090,
        );
        assert!(!st.source("sys").unwrap().running);
        assert_eq!(st.source("sys").unwrap().persisted.cbt, None);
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
                interval: "1h".into(),
                stale_after: None,
                exclude_globs: vec![],
                block_size: None,
            },
        );
        let mut st = ServiceState::new(cfg.clone(), 20_000).unwrap();
        assert_eq!(st.source("sysdisk").unwrap().to_ipc_status(20_000).volume, "disk:system");

        let (_, sys_id) = st.try_begin_run("sys").unwrap();
        let cbt = PersistedCbtState {
            boot_id: [0x42; 16],
            volume_instance_id: 7,
            server_gen: 4,
            head_snapshot: Some("strata-20261220T050000Z-g4".into()),
            next_epoch_id: 5,
        };
        st.record_success(
            "sys",
            sys_id,
            "strata-20261220T050000Z-g4".into(),
            Some("cbt".into()),
            Some(cbt.clone()),
            BTreeMap::new(),
            None,
            20_100,
        );

        let (_, disk_id) = st.try_begin_run("sysdisk").unwrap();
        let part_cbt = BTreeMap::from([("p3_os".to_string(), cbt.clone())]);
        st.record_success(
            "sysdisk",
            disk_id,
            "strata-20261220T050000Z-g4".into(),
            Some("cbt".into()),
            None,
            part_cbt.clone(),
            Some([0x42; 16]),
            20_100,
        );
        st.persisted_state().save_atomic(&state_dir).unwrap();

        // Service restart 2 minutes later preserves volume CBT, disk partition CBT, and last_boot_id.
        let loaded = PersistedScheduleState::load(&state_dir).unwrap();
        let mut restarted = ServiceState::with_persisted(cfg.clone(), &loaded, 20_220).unwrap();
        let sys = restarted.source("sys").unwrap();
        assert_eq!(sys.persisted.last_run_unix, Some(20_100));
        assert_eq!(sys.persisted.last_snapshot.as_deref(), Some("strata-20261220T050000Z-g4"));
        assert_eq!(sys.persisted.last_mode.as_deref(), Some("cbt"));
        assert_eq!(sys.persisted.cbt.as_ref(), Some(&cbt));
        assert!((21_000..=21_090).contains(&sys.next_due_unix));
        let disk = restarted.source("sysdisk").unwrap();
        assert_eq!(disk.persisted.partition_cbt, part_cbt);
        assert_eq!(disk.persisted.last_boot_id, Some([0x42; 16]));
        assert_eq!(restarted.due_sources(20_220), vec!["data"]);
        assert_eq!(restarted.due_sources(21_100), vec!["data", "sys"]);

        // ABORT_MERGE advances single-volume and per-partition next_epoch_id while preserving head_snapshot.
        let (_, restarted_sys_id) = restarted.try_begin_run("sys").unwrap();
        let (_, restarted_data_id) = restarted.try_begin_run("data").unwrap();
        let (_, restarted_disk_id) = restarted.try_begin_run("sysdisk").unwrap();
        assert!(!restarted.advance_aborted_cbt_epoch("sys", restarted_sys_id, 5));
        assert!(!restarted.advance_aborted_cbt_epoch("data", restarted_data_id, 2));
        assert!(restarted.advance_aborted_cbt_epoch("sys", restarted_sys_id, 6));
        assert!(restarted.advance_aborted_partition_cbt_epochs(
            "sysdisk",
            restarted_disk_id,
            &BTreeMap::from([("p3_os".to_string(), 6), ("p4_missing".to_string(), 2)])
        ));
        restarted.finish_cancelled("sys", restarted_sys_id, 20_230);
        restarted.finish_cancelled("data", restarted_data_id, 20_230);
        restarted.finish_cancelled("sysdisk", restarted_disk_id, 20_230);
        restarted.persisted_state().save_atomic(&state_dir).unwrap();
        let reloaded_abort = PersistedScheduleState::load(&state_dir).unwrap();
        let sys_after_abort = reloaded_abort.sources["sys"].cbt.as_ref().unwrap();
        assert_eq!(sys_after_abort.next_epoch_id, 6);
        assert_eq!(sys_after_abort.head_snapshot, cbt.head_snapshot);
        assert_eq!(reloaded_abort.sources["sysdisk"].partition_cbt["p3_os"].next_epoch_id, 6);

        // Reloading config with a different volume/disk target clears cbt, partition_cbt, and last_boot_id.
        let mut changed_vol = cfg;
        changed_vol.sources.get_mut("sys").unwrap().volume = Some(r"F:\".into());
        changed_vol.sources.get_mut("sysdisk").unwrap().disk = Some("drive:1".into());
        restarted.reload_config(changed_vol, 20_250).unwrap();
        assert_eq!(restarted.source("sys").unwrap().persisted.cbt, None);
        assert!(restarted.source("sysdisk").unwrap().persisted.partition_cbt.is_empty());
        assert_eq!(restarted.source("sysdisk").unwrap().persisted.last_boot_id, None);

        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn cli_request_dispatch_covers_all_variants() {
        struct FakeOps {
            state: Mutex<ServiceState>,
            reloads: Mutex<u32>,
        }
        impl DaemonOps for FakeOps {
            fn status(&self) -> Vec<SourceStatus> {
                self.state.lock().unwrap().statuses(10_000)
            }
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
                    last_boot_id: None,
                })
            }
            fn list_sources(&self) -> anyhow::Result<Vec<SourceSummary>> {
                Ok(vec![SourceSummary { name: "sys".into(), kind: SourceKind::Block, snapshots: 2, newest: None }])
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

        let ops =
            FakeOps { state: Mutex::new(ServiceState::new(sample_config(), 10_000).unwrap()), reloads: Mutex::new(0) };

        let status = dispatch_cli_request(CliReq::Status, &ops);
        assert_eq!(status.len(), 3);
        assert!(matches!(status[0], CliResp::SourceStatus(_)));
        assert_eq!(status[2], CliResp::ListEnd);

        let done = dispatch_cli_request(CliReq::RunBackup { source: "sys".into() }, &ops);
        assert_eq!(
            done,
            vec![CliResp::BackupDone {
                source: "sys".into(),
                snapshot: "strata-20261220T010000Z-g2".into(),
                mode: "cbt".into(),
                blocks_sent: 10,
                blocks_discarded: 2,
                bytes_sent: 655_360,
            }]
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
}
