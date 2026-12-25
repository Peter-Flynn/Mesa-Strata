//! Parent-side authenticated `NetSession` client, portable volume/disk/file backup pipelines
//! (`run_block_backup`, `run_planned_block_backup`, `run_planned_disk_backup`,
//! `run_planned_file_backup`), and Windows VSS + `VolumeCbtHub` + AppContainer orchestrators
//! (`backup_volume_source`, `backup_disk_source`, `backup_file_source`).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_blockio::hash::{
    GROUP_BLOCKS, HASH_ZERO, MAX_BLOCK_SIZE_BYTES, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, block_count, block_len,
    canonical_hash, valid_block_size,
};
use strata_blockio::pipe::WriteOp;
use strata_blockio::resync::{
    BlockWriteBatcher, BlockWriteSink, DEFAULT_WINDOW_BYTES, ResyncConfig, ResyncSink, ResyncSource, ResyncStats,
    resync,
};
use strata_disk::DiskLayout;
use strata_proto::BusyBackoff;
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken, Role, TlsEkm, client_auth_message};
use strata_proto::local::MAX_CLIENT_HASH_RANGE;
use strata_proto::msg::{BlockGeometry, MAX_LAYOUT_BYTES, SnapshotInfo, SourceInfo};
use strata_proto::names::parse_server_snapshot_name;
use strata_proto::session::Compression;
use thiserror::Error;

use crate::bitmap::BlockMask;
use crate::daemon::PersistedFileIdentity;
use crate::exclusions::ExclusionSet;
use crate::file_cbt::{FileDirtyPlan, PersistedExtentMap};
use crate::ipc::{BackupPhase, BackupProgress, BlockRestoreMode, LAYOUT_IPC_CHUNK, WReq, WResp, recv_msg, send_msg};
use crate::tracker::{ChangeMap, PersistedCbtState};

pub type ProgressCallback<'a> = &'a dyn Fn(BackupProgress);

const PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(250);

#[cfg(windows)]
fn emit_phase(
    cb: Option<ProgressCallback<'_>>,
    phase: BackupPhase,
    bytes_done: u64,
    bytes_total: u64,
    active_partition: Option<&str>,
) {
    if let Some(cb) = cb {
        cb(BackupProgress {
            phase,
            bytes_done,
            bytes_total,
            blocks_sent: 0,
            blocks_discarded: 0,
            active_partition: active_partition.map(str::to_string),
        });
    }
}

fn dirty_work_bytes(dirty: &BlockMask, logical_size: u64, block_size: u32) -> u64 {
    if logical_size == 0 || block_size == 0 {
        return 0;
    }
    let n_blocks = block_count(logical_size, block_size);
    let bs = u64::from(block_size);
    let mut count = dirty.count_set();
    if n_blocks == 0 || count == 0 {
        return 0;
    }
    let tail = block_len(logical_size, block_size, n_blocks - 1) as u64;
    if tail < bs && dirty.get(n_blocks - 1) {
        count = count.saturating_sub(1);
        count.saturating_mul(bs).saturating_add(tail).min(logical_size)
    } else {
        count.saturating_mul(bs).min(logical_size)
    }
}

fn can_use_cbt(
    local_ready: bool,
    in_progress: bool,
    server_gen: u64,
    head_snapshot: Option<&str>,
    expected_cbt: Option<&PersistedCbtState>,
) -> bool {
    let Some(expected) = expected_cbt else {
        return false;
    };
    let Some(expected_head) = expected.head_snapshot.as_deref().filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(server_head) = head_snapshot.filter(|s| !s.is_empty()) else {
        return false;
    };
    local_ready && !in_progress && server_gen > 0 && expected.server_gen == server_gen && server_head == expected_head
}

struct ProgressTracker<'a> {
    cb: Option<ProgressCallback<'a>>,
    last_emit: Option<Instant>,
    last_phase: Option<BackupPhase>,
    last_partition: Option<String>,
    phase: BackupPhase,
    bytes_done: u64,
    bytes_total: u64,
    blocks_sent: u64,
    blocks_discarded: u64,
    active_partition: Option<String>,
}

impl<'a> ProgressTracker<'a> {
    fn new(cb: Option<ProgressCallback<'a>>, bytes_total: u64) -> Self {
        Self {
            cb,
            last_emit: None,
            last_phase: None,
            last_partition: None,
            phase: BackupPhase::Preparing,
            bytes_done: 0,
            bytes_total,
            blocks_sent: 0,
            blocks_discarded: 0,
            active_partition: None,
        }
    }

    fn emit_now(&mut self) {
        let Some(cb) = self.cb else {
            return;
        };
        let done = self.bytes_done.min(self.bytes_total);
        self.last_emit = Some(Instant::now());
        self.last_phase = Some(self.phase);
        self.last_partition = self.active_partition.clone();
        cb(BackupProgress {
            phase: self.phase,
            bytes_done: done,
            bytes_total: self.bytes_total,
            blocks_sent: self.blocks_sent,
            blocks_discarded: self.blocks_discarded,
            active_partition: self.active_partition.clone(),
        });
    }

    fn transition(&mut self, phase: BackupPhase, active_partition: Option<&str>) {
        self.phase = phase;
        if self.active_partition.as_deref() != active_partition {
            self.active_partition = active_partition.map(str::to_string);
        }
        self.emit_now();
    }

    fn emit_throttled(&mut self) {
        if self.cb.is_none() {
            return;
        }
        let phase_or_part_changed =
            self.last_phase != Some(self.phase) || self.last_partition.as_deref() != self.active_partition.as_deref();
        if phase_or_part_changed || self.last_emit.is_none_or(|t| t.elapsed() >= PROGRESS_MIN_INTERVAL) {
            self.emit_now();
        }
    }
}

pub trait ReadWrite: Read + Write {}
impl<T: Read + Write + ?Sized> ReadWrite for T {}

pub struct DynPipe<'a>(pub &'a mut dyn ReadWrite);

impl Read for DynPipe<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for DynPipe<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

const BUSY_SLEEP_SLICE: Duration = Duration::from_millis(100);

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("server stayed busy (retry_after_ms={retry_after_ms})")]
pub struct ServerBusyError {
    pub retry_after_ms: u32,
}

pub(crate) fn sleep_cancellable(wait: Duration, cancel: Option<&AtomicBool>) -> anyhow::Result<()> {
    let deadline = Instant::now() + wait;
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("operation cancelled while waiting to retry");
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        std::thread::sleep((deadline - now).min(BUSY_SLEEP_SLICE));
    }
}

pub enum ClientAuth {
    Seed(Ed25519Seed),
    RestoreToken(RestoreToken),
}

impl ClientAuth {
    fn sign_challenge(&self, server_pk: &Ed25519PublicKey, tls_ekm: &TlsEkm, nonce: &[u8; 32]) -> ([u8; 32], [u8; 64]) {
        let msg = client_auth_message(server_pk, tls_ekm, nonce);
        match self {
            ClientAuth::Seed(seed) => (seed.public_key().0, seed.sign(msg.as_slice())),
            ClientAuth::RestoreToken(token) => {
                // `derive_seed` returns a `ZeroizeOnDrop` seed cleared immediately when dropped.
                let seed = token.derive_seed();
                (seed.public_key().0, seed.sign(msg.as_slice()))
            }
        }
    }
}

pub type SourceSummary = SourceInfo;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BlockBackupOutcome {
    pub snapshot: String,
    pub server_gen: u64,
    pub in_progress: bool,
    pub stats: ResyncStats,
    pub used_cbt: bool,
    pub cbt_state: Option<PersistedCbtState>,
    pub partition_cbt: BTreeMap<String, PersistedCbtState>,
    pub last_boot_id: Option<[u8; 16]>,
    pub file_identity: Option<PersistedFileIdentity>,
    pub file_extents: Option<PersistedExtentMap>,
}

impl BlockBackupOutcome {
    pub fn mode_str(&self) -> &'static str {
        if self.used_cbt { "cbt" } else { "resync" }
    }
}

pub struct NetSession<C: Read + Write, D: Read + Write> {
    ctl: C,
    data: D,
    role: Role,
    in_block_write: bool,
    busy_retry_scale: f64,
    cancel: Option<Arc<AtomicBool>>,
}

impl<C: Read + Write, D: Read + Write> NetSession<C, D> {
    pub fn connect(
        mut ctl: C,
        data: D,
        server: &str,
        server_pubkey: Ed25519PublicKey,
        client: &str,
        compression: Compression,
        auth: &ClientAuth,
    ) -> anyhow::Result<Self> {
        send_msg(
            &mut ctl,
            &WReq::Init {
                server: server.to_string(),
                server_pubkey: server_pubkey.0,
                client: client.to_string(),
                compression,
            },
        )?;

        let role = match Self::recv_from(&mut ctl)? {
            WResp::SignAuth { tls_ekm, nonce } => {
                let (pubkey, sig) = auth.sign_challenge(&server_pubkey, &tls_ekm, &nonce);
                send_msg(&mut ctl, &WReq::AuthSignature { pubkey, sig })?;
                match Self::recv_from(&mut ctl)? {
                    WResp::AuthOk { role } => role,
                    WResp::Error { code, message } => bail!("auth failed ({code:?}): {message}"),
                    other => bail!("unexpected reply after AuthSignature: {other:?}"),
                }
            }
            WResp::Error { code, message } => bail!("connect/auth failed ({code:?}): {message}"),
            other => bail!("unexpected reply to Init: {other:?}"),
        };

        Ok(Self { ctl, data, role, in_block_write: false, busy_retry_scale: 1.0, cancel: None })
    }

    pub fn set_busy_retry_scale(&mut self, scale: f64) {
        self.busy_retry_scale = scale;
    }

    pub fn set_cancel(&mut self, cancel: Arc<AtomicBool>) {
        self.cancel = Some(cancel);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.as_deref().is_some_and(|c| c.load(Ordering::Acquire))
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn data_mut(&mut self) -> &mut D {
        &mut self.data
    }

    fn recv_from(ctl: &mut C) -> anyhow::Result<WResp> {
        recv_msg(ctl)?.context("network child closed control pipe")
    }

    fn call(&mut self, req: &WReq) -> anyhow::Result<WResp> {
        send_msg(&mut self.ctl, req)?;
        Self::recv_from(&mut self.ctl)
    }

    pub fn list_sources(&mut self) -> anyhow::Result<Vec<SourceSummary>> {
        let mut out = Vec::new();
        let mut resp = self.call(&WReq::ListSources)?;
        loop {
            match resp {
                WResp::ListEnd => return Ok(out),
                WResp::Source(s) => out.push(s),
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to ListSources: {other:?}"),
            }
            resp = Self::recv_from(&mut self.ctl)?;
        }
    }

    pub fn list_snapshots(&mut self, source: &str) -> anyhow::Result<Vec<SnapshotInfo>> {
        let mut out = Vec::new();
        let mut resp = self.call(&WReq::ListSnapshots { source: source.to_string() })?;
        loop {
            match resp {
                WResp::ListEnd => return Ok(out),
                WResp::Snapshot(s) => out.push(s),
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to ListSnapshots: {other:?}"),
            }
            resp = Self::recv_from(&mut self.ctl)?;
        }
    }

    fn begin_backup_req(&mut self, req: &WReq, label: &str) -> anyhow::Result<(u64, Option<String>, bool)> {
        let mut backoff = BusyBackoff::backup(self.busy_retry_scale);
        loop {
            match self.call(req)? {
                WResp::BlockReady { server_gen, head_snapshot, in_progress } => {
                    return Ok((server_gen, head_snapshot, in_progress));
                }
                WResp::Busy { retry_after_ms } => {
                    let Some(wait) = backoff.next_delay(retry_after_ms) else {
                        return Err(ServerBusyError { retry_after_ms }.into());
                    };
                    log::info!("server busy; retrying backup in {:.0?} (attempt {})", wait, backoff.attempt());
                    sleep_cancellable(wait, self.cancel.as_deref())?;
                }
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to {label}: {other:?}"),
            }
        }
    }

    pub fn begin_block_backup(
        &mut self,
        source: &str,
        geometry: BlockGeometry,
        base_gen: Option<u64>,
    ) -> anyhow::Result<(u64, Option<String>, bool)> {
        let req = WReq::BeginBlockBackup { source: source.to_string(), geometry, base_gen };
        self.begin_backup_req(&req, "BeginBlockBackup")
    }

    pub fn begin_disk_backup(
        &mut self,
        source: &str,
        base_gen: Option<u64>,
    ) -> anyhow::Result<(u64, Option<String>, bool)> {
        let req = WReq::BeginDiskBackup { source: source.to_string(), base_gen };
        self.begin_backup_req(&req, "BeginDiskBackup")
    }

    pub fn put_disk_layout(&mut self, layout_json: &[u8]) -> anyhow::Result<()> {
        ensure!(
            layout_json.len() <= MAX_LAYOUT_BYTES,
            "disk layout ({} bytes) exceeds MAX_LAYOUT_BYTES ({MAX_LAYOUT_BYTES})",
            layout_json.len()
        );
        if layout_json.is_empty() {
            match self.call(&WReq::PutDiskLayoutChunk { data: Vec::new(), final_chunk: true })? {
                WResp::Ok => return Ok(()),
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to PutDiskLayoutChunk: {other:?}"),
            }
        }
        let chunks: Vec<&[u8]> = layout_json.chunks(LAYOUT_IPC_CHUNK).collect();
        let last = chunks.len() - 1;
        for (i, chunk) in chunks.into_iter().enumerate() {
            match self.call(&WReq::PutDiskLayoutChunk { data: chunk.to_vec(), final_chunk: i == last })? {
                WResp::Ok => {}
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to PutDiskLayoutChunk: {other:?}"),
            }
        }
        Ok(())
    }

    pub fn select_partition(&mut self, part: &str, geometry: BlockGeometry) -> anyhow::Result<bool> {
        self.finish_block_write()?;
        match self.call(&WReq::SelectPartition { part: part.to_string(), geometry })? {
            WResp::PartitionReady { in_progress } => Ok(in_progress),
            WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
            other => bail!("unexpected reply to SelectPartition: {other:?}"),
        }
    }

    pub fn get_disk_layout(&mut self, source: &str, snapshot: &str) -> anyhow::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut resp =
            self.call(&WReq::GetDiskLayout { source: source.to_string(), snapshot: snapshot.to_string() })?;
        loop {
            match resp {
                WResp::ListEnd => return Ok(out),
                WResp::DiskLayoutChunk { data } => {
                    ensure!(
                        out.len().saturating_add(data.len()) <= MAX_LAYOUT_BYTES,
                        "disk layout from server exceeds MAX_LAYOUT_BYTES ({MAX_LAYOUT_BYTES})"
                    );
                    out.extend_from_slice(&data);
                }
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to GetDiskLayout: {other:?}"),
            }
            resp = Self::recv_from(&mut self.ctl)?;
        }
    }

    pub fn discard_resume(&mut self) -> anyhow::Result<(u64, Option<String>, bool)> {
        match self.call(&WReq::DiscardResume)? {
            WResp::BlockReady { server_gen, head_snapshot, in_progress } => {
                Ok((server_gen, head_snapshot, in_progress))
            }
            WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
            other => bail!("unexpected reply to DiscardResume: {other:?}"),
        }
    }

    pub fn start_block_write(&mut self) -> anyhow::Result<()> {
        match self.call(&WReq::StartBlockWrite)? {
            WResp::Ok => {
                self.in_block_write = true;
                Ok(())
            }
            WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
            other => bail!("unexpected reply to StartBlockWrite: {other:?}"),
        }
    }

    fn finish_block_write_best_effort(&mut self) {
        if self.in_block_write {
            self.in_block_write = false;
            let _ = WriteOp::Finish.write_to(&mut self.data);
            let _ = self.data.flush();
        }
    }

    fn recover_pipe_err(&mut self, err: strata_blockio::Error) -> strata_blockio::Error {
        let broken = matches!(
            &err,
            strata_blockio::Error::Io(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                )
        );
        if broken
            && let Ok(WResp::Error { code, message }) =
                self.call(&WReq::HashRange { source: None, snapshot: None, level: 0, start_index: 0, count: 0 })
        {
            return strata_blockio::Error::Transport(format!("server: {code:?}: {message}"));
        }
        err
    }

    pub fn finish_block_write(&mut self) -> anyhow::Result<()> {
        if self.in_block_write {
            self.in_block_write = false;
            WriteOp::Finish
                .write_to(&mut self.data)
                .and_then(|()| self.data.flush().map_err(strata_blockio::Error::Io))
                .map_err(|e| self.recover_pipe_err(e))?;
        }
        Ok(())
    }

    fn fetch_hash_range(
        &mut self,
        start_index: u64,
        count: u32,
        label: &str,
        mut build_req: impl FnMut(u64, u32) -> WReq,
    ) -> anyhow::Result<Vec<[u8; 16]>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(count as usize);
        let mut cur = start_index;
        let mut rem = count;
        while rem > 0 {
            let chunk = rem.min(MAX_CLIENT_HASH_RANGE);
            let req = build_req(cur, chunk);
            let mut got = 0u32;
            let mut resp = self.call(&req)?;
            loop {
                match resp {
                    WResp::ListEnd => break,
                    WResp::HashChunk { hashes } => {
                        got += hashes.len() as u32;
                        out.extend(hashes);
                    }
                    WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                    other => bail!("unexpected reply to {label}: {other:?}"),
                }
                resp = Self::recv_from(&mut self.ctl)?;
            }
            cur = cur.saturating_add(u64::from(got));
            rem = rem.saturating_sub(got);
            if got < chunk {
                break;
            }
        }
        Ok(out)
    }

    pub fn hash_range(
        &mut self,
        source: Option<&str>,
        snapshot: Option<&str>,
        level: u8,
        start_index: u64,
        count: u32,
    ) -> anyhow::Result<Vec<[u8; 16]>> {
        self.fetch_hash_range(start_index, count, "HashRange", |cur, chunk| WReq::HashRange {
            source: source.map(str::to_string),
            snapshot: snapshot.map(str::to_string),
            level,
            start_index: cur,
            count: chunk,
        })
    }

    pub fn hash_partition_range(
        &mut self,
        source: &str,
        snapshot: &str,
        part: &str,
        level: u8,
        start_index: u64,
        count: u32,
    ) -> anyhow::Result<Vec<[u8; 16]>> {
        self.fetch_hash_range(start_index, count, "HashPartitionRange", |cur, chunk| WReq::HashPartitionRange {
            source: source.to_string(),
            snapshot: snapshot.to_string(),
            part: part.to_string(),
            level,
            start_index: cur,
            count: chunk,
        })
    }

    pub fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> strata_blockio::Result<()> {
        if data.len() > MAX_EXTENT_BYTES {
            return Err(strata_blockio::Error::Pipe(format!(
                "extent byte length {} exceeds MAX_EXTENT_BYTES ({MAX_EXTENT_BYTES})",
                data.len()
            )));
        }
        WriteOp::write_extent_to(offset, hashes, data, &mut self.data).map_err(|e| self.recover_pipe_err(e))
    }

    pub fn write_discard(&mut self, mut offset: u64, mut len: u64) -> strata_blockio::Result<()> {
        while len > 0 {
            let chunk = len.min(MAX_DISCARD_BYTES);
            (WriteOp::Discard { offset, len: chunk }).write_to(&mut self.data).map_err(|e| self.recover_pipe_err(e))?;
            offset = offset
                .checked_add(chunk)
                .ok_or_else(|| strata_blockio::Error::InvalidGeometry("discard offset overflow".into()))?;
            len -= chunk;
        }
        Ok(())
    }

    pub fn checkpoint(&mut self, seq: u64) -> anyhow::Result<()> {
        (WriteOp::Checkpoint { seq })
            .write_to(&mut self.data)
            .and_then(|()| self.data.flush().map_err(strata_blockio::Error::Io))
            .map_err(|e| self.recover_pipe_err(e))?;
        match self.call(&WReq::BlockCheckpoint { seq })? {
            WResp::CheckpointAck { seq: ack } if ack == seq => Ok(()),
            WResp::CheckpointAck { seq: ack } => {
                bail!("checkpoint ack mismatch: expected {seq}, got {ack}")
            }
            WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
            other => bail!("unexpected reply to BlockCheckpoint: {other:?}"),
        }
    }

    pub fn commit_block(&mut self, generation: u64, interval_secs: Option<u64>) -> anyhow::Result<String> {
        self.finish_block_write()?;
        match self.call(&WReq::BlockCommit { generation, interval_secs })? {
            WResp::Committed { snapshot } => Ok(snapshot),
            WResp::Error { code, message } => bail!("commit failed ({code:?}): {message}"),
            other => bail!("unexpected reply to BlockCommit: {other:?}"),
        }
    }

    fn begin_restore_req(&mut self, req: &WReq, label: &str) -> anyhow::Result<(u64, u32)> {
        let mut backoff = BusyBackoff::restore(self.busy_retry_scale);
        loop {
            match self.call(req)? {
                WResp::BlockRestoreReady { size_bytes, block_size } => {
                    ensure!(valid_block_size(block_size), "server sent invalid block_size {block_size}");
                    return Ok((size_bytes, block_size));
                }
                WResp::Busy { retry_after_ms } => {
                    let Some(wait) = backoff.next_delay(retry_after_ms) else {
                        return Err(ServerBusyError { retry_after_ms }.into());
                    };
                    log::info!("server busy during restore; retrying in {:.0?} (attempt {})", wait, backoff.attempt());
                    sleep_cancellable(wait, self.cancel.as_deref())?;
                }
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to {label}: {other:?}"),
            }
        }
    }

    pub fn begin_block_restore(
        &mut self,
        source: &str,
        snapshot: &str,
        mode: BlockRestoreMode,
    ) -> anyhow::Result<(u64, u32)> {
        let req = WReq::BeginBlockRestore { source: source.to_string(), snapshot: snapshot.to_string(), mode };
        self.begin_restore_req(&req, "BeginBlockRestore")
    }

    pub fn begin_partition_restore(
        &mut self,
        source: &str,
        snapshot: &str,
        part: &str,
        mode: BlockRestoreMode,
    ) -> anyhow::Result<(u64, u32)> {
        let req = WReq::BeginPartitionRestore {
            source: source.to_string(),
            snapshot: snapshot.to_string(),
            part: part.to_string(),
            mode,
        };
        self.begin_restore_req(&req, "BeginPartitionRestore")
    }

    pub fn finish_block_restore(&mut self, saw_done: bool) -> anyhow::Result<()> {
        match Self::recv_from(&mut self.ctl)? {
            WResp::Restored if saw_done => Ok(()),
            WResp::Restored => bail!("restore data stream ended before Done marker"),
            WResp::Error { code, message } => bail!("server restore failed ({code:?}): {message}"),
            other => bail!("unexpected reply finishing block restore: {other:?}"),
        }
    }

    pub fn rebase(&mut self, source: &str, snapshot: &str) -> anyhow::Result<()> {
        match self.call(&WReq::Rebase { source: source.to_string(), snapshot: snapshot.to_string() })? {
            WResp::Ok => Ok(()),
            WResp::Error { code, message } => bail!("rebase failed ({code:?}): {message}"),
            other => bail!("unexpected reply to Rebase: {other:?}"),
        }
    }

    pub fn abort(&mut self) -> anyhow::Result<()> {
        self.finish_block_write_best_effort();
        match self.call(&WReq::Abort)? {
            WResp::Ok => Ok(()),
            WResp::Error { code, message } => bail!("abort failed ({code:?}): {message}"),
            other => bail!("unexpected reply to Abort: {other:?}"),
        }
    }
}

struct SessionResyncSink<'a, C: Read + Write, D: Read + Write> {
    session: &'a mut NetSession<C, D>,
}

impl<C: Read + Write, D: Read + Write> BlockWriteSink for SessionResyncSink<'_, C, D> {
    fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> strata_blockio::Result<()> {
        self.session.write_extent(offset, data, hashes)
    }

    fn discard(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.session.write_discard(offset, len)
    }

    fn checkpoint(&mut self, seq: u64) -> strata_blockio::Result<()> {
        self.session.checkpoint(seq).map_err(|e| strata_blockio::Error::Transport(format!("{e:#}")))
    }
}

impl<C: Read + Write, D: Read + Write> ResyncSink for SessionResyncSink<'_, C, D> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        let hashes = self
            .session
            .hash_range(None, None, level, start_index, count)
            .map_err(|e| strata_blockio::Error::Transport(format!("{e:#}")))?;
        if hashes.len() != count as usize {
            return Err(strata_blockio::Error::Transport(format!(
                "truncated L{level} HashRangeReply: expected {count} entries, got {}",
                hashes.len()
            )));
        }
        Ok(hashes)
    }
}

struct ProgressResyncSource<'a, 'b, 'p, S> {
    inner: &'a mut S,
    tracker: &'b RefCell<ProgressTracker<'p>>,
    base_bytes: u64,
}

impl<S: ResyncSource> ResyncSource for ProgressResyncSource<'_, '_, '_, S> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.inner.read_at(offset, buf)?;
        let mut t = self.tracker.borrow_mut();
        t.bytes_done = self.base_bytes.saturating_add(offset.saturating_add(buf.len() as u64));
        t.emit_throttled();
        Ok(())
    }

    fn is_zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<bool> {
        let is_zero = self.inner.is_zero_range(offset, len)?;
        if is_zero {
            let mut t = self.tracker.borrow_mut();
            t.bytes_done = self.base_bytes.saturating_add(offset.saturating_add(len));
            t.emit_throttled();
        }
        Ok(is_zero)
    }
}

struct ProgressResyncSink<'a, 'b, 'p, C: Read + Write, D: Read + Write> {
    inner: SessionResyncSink<'a, C, D>,
    tracker: &'b RefCell<ProgressTracker<'p>>,
    bs: u64,
}

impl<C: Read + Write, D: Read + Write> BlockWriteSink for ProgressResyncSink<'_, '_, '_, C, D> {
    fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> strata_blockio::Result<()> {
        self.inner.write_extent(offset, data, hashes)?;
        let mut t = self.tracker.borrow_mut();
        t.phase = BackupPhase::Uploading;
        t.blocks_sent = t.blocks_sent.saturating_add(hashes.len() as u64);
        t.emit_throttled();
        Ok(())
    }

    fn discard(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.inner.discard(offset, len)?;
        let mut t = self.tracker.borrow_mut();
        t.phase = BackupPhase::Uploading;
        t.blocks_discarded = t.blocks_discarded.saturating_add(len.div_ceil(self.bs));
        t.emit_throttled();
        Ok(())
    }

    fn checkpoint(&mut self, seq: u64) -> strata_blockio::Result<()> {
        self.inner.checkpoint(seq)
    }
}

impl<C: Read + Write, D: Read + Write> ResyncSink for ProgressResyncSink<'_, '_, '_, C, D> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        self.inner.hash_range(level, start_index, count)
    }
}

struct BorrowedSource<'a, S>(&'a mut S);

impl<S: ResyncSource> ResyncSource for BorrowedSource<'_, S> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.0.read_at(offset, buf)
    }

    fn is_zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<bool> {
        self.0.is_zero_range(offset, len)
    }
}

pub fn run_block_backup<C, D, S>(
    session: &mut NetSession<C, D>,
    source_name: &str,
    geometry: BlockGeometry,
    interval_secs: Option<u64>,
    source: &mut S,
    checkpoint_bytes: u64,
) -> anyhow::Result<BlockBackupOutcome>
where
    C: Read + Write,
    D: Read + Write,
    S: ResyncSource,
{
    run_planned_block_backup(
        session,
        source_name,
        geometry,
        interval_secs,
        ChangeMap { dirty_blocks: BlockMask::empty(0), allocated_blocks: None, full_resync: true },
        ExclusionSet::empty(),
        None,
        checkpoint_bytes,
        None,
        |_mask, _excl| Ok(BorrowedSource(source)),
    )
}

#[allow(clippy::too_many_arguments)]
fn upload_incremental_blocks_tracked<C, D, S>(
    session: &mut NetSession<C, D>,
    source: &mut S,
    logical_size: u64,
    block_size: u32,
    dirty_blocks: &BlockMask,
    allocated: &BlockMask,
    exclusions: &ExclusionSet,
    checkpoint_bytes: u64,
    tracker: &mut ProgressTracker<'_>,
    base_bytes: u64,
    base_sent: u64,
    base_discarded: u64,
) -> anyhow::Result<ResyncStats>
where
    C: Read + Write,
    D: Read + Write,
    S: ResyncSource,
{
    ensure!(valid_block_size(block_size), "invalid block_size {block_size}");
    ensure!(logical_size <= MAX_BLOCK_SIZE_BYTES, "logical_size {logical_size} exceeds maximum {MAX_BLOCK_SIZE_BYTES}");
    if logical_size == 0 {
        return Ok(ResyncStats::default());
    }

    let n_blocks = block_count(logical_size, block_size);
    let bs = u64::from(block_size);
    let mut sink = SessionResyncSink { session };
    let mut batcher = BlockWriteBatcher::new(&mut sink, block_size, n_blocks, checkpoint_bytes)?;
    const PROGRESS_BLOCK_STRIDE: u64 = 64;
    let mut done_in_part = 0u64;
    let mut blocks_since_check = 0u64;

    for blk in dirty_blocks.iter_set() {
        if blk >= n_blocks {
            break;
        }
        if batcher.sink_mut().session.is_cancelled() {
            bail!("volume backup cancelled");
        }
        let blk_off = blk * bs;
        let blk_len = block_len(logical_size, block_size, blk);

        if !allocated.get(blk) || exclusions.is_full_skip(blk_off, blk_len as u64) {
            batcher.push_discard(blk_off, blk_len as u64)?;
        } else {
            batcher.push_block_into(blk_off, blk_len, |slot| {
                source.read_at(blk_off, slot)?;
                exclusions.mask_range(blk_off, slot);
                Ok(())
            })?;
        }

        done_in_part = done_in_part.saturating_add(blk_len as u64);
        blocks_since_check += 1;
        if blocks_since_check >= PROGRESS_BLOCK_STRIDE {
            blocks_since_check = 0;
            let st = batcher.stats();
            tracker.bytes_done = base_bytes.saturating_add(done_in_part);
            tracker.blocks_sent = base_sent.saturating_add(st.blocks_sent);
            tracker.blocks_discarded = base_discarded.saturating_add(st.blocks_discarded);
            tracker.emit_throttled();
        }
    }

    let stats = batcher.finish()?;
    tracker.bytes_done = base_bytes.saturating_add(done_in_part);
    tracker.blocks_sent = base_sent.saturating_add(stats.blocks_sent);
    tracker.blocks_discarded = base_discarded.saturating_add(stats.blocks_discarded);
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
pub fn upload_incremental_blocks<C, D, S>(
    session: &mut NetSession<C, D>,
    source: &mut S,
    logical_size: u64,
    block_size: u32,
    dirty_blocks: &BlockMask,
    allocated: &BlockMask,
    exclusions: &ExclusionSet,
    checkpoint_bytes: u64,
    progress: Option<ProgressCallback<'_>>,
) -> anyhow::Result<ResyncStats>
where
    C: Read + Write,
    D: Read + Write,
    S: ResyncSource,
{
    let total = dirty_work_bytes(dirty_blocks, logical_size, block_size);
    let mut tracker = ProgressTracker::new(progress, total);
    tracker.transition(BackupPhase::Uploading, None);
    upload_incremental_blocks_tracked(
        session,
        source,
        logical_size,
        block_size,
        dirty_blocks,
        allocated,
        exclusions,
        checkpoint_bytes,
        &mut tracker,
        0,
        0,
        0,
    )
}

/// Runs `BeginBlockBackup` BEFORE opening the block reader (`open_source`) so server-side
/// `in_progress`, generation, or head-snapshot mismatches fall back to full `allocated` resync
/// without ever opening a sparse CBT reader.
#[allow(clippy::too_many_arguments)]
pub fn run_planned_block_backup<C, D, S, OpenSrc>(
    session: &mut NetSession<C, D>,
    source_name: &str,
    geometry: BlockGeometry,
    interval_secs: Option<u64>,
    change_map: ChangeMap,
    exclusions: ExclusionSet,
    expected_cbt: Option<&PersistedCbtState>,
    checkpoint_bytes: u64,
    progress: Option<ProgressCallback<'_>>,
    open_source: OpenSrc,
) -> anyhow::Result<BlockBackupOutcome>
where
    C: Read + Write,
    D: Read + Write,
    S: ResyncSource,
    OpenSrc: FnOnce(BlockMask, ExclusionSet) -> anyhow::Result<S>,
{
    let expected_gen = expected_cbt.map(|c| c.server_gen);
    let expected_head = expected_cbt.and_then(|c| c.head_snapshot.as_deref()).filter(|s| !s.is_empty());
    let (server_gen, head_snapshot, in_progress) = session.begin_block_backup(source_name, geometry, expected_gen)?;

    let use_cbt = can_use_cbt(
        !change_map.full_resync && change_map.allocated_blocks.is_some(),
        in_progress,
        server_gen,
        head_snapshot.as_deref(),
        expected_cbt,
    );

    if !change_map.full_resync && !use_cbt {
        log::info!(
            "source {source_name}: server requires full resync (in_progress={in_progress}, server_gen={server_gen}, expected_gen={expected_gen:?}, head_snapshot={head_snapshot:?}, expected_head={expected_head:?})"
        );
    }

    let open_and_start = |session: &mut NetSession<C, D>, mask: BlockMask, excl: ExclusionSet| -> anyhow::Result<S> {
        match open_source(mask, excl).and_then(|src| {
            session.start_block_write()?;
            Ok(src)
        }) {
            Ok(src) => Ok(src),
            Err(e) => {
                // Release the server's `BeginBackup` lock and `strata:in_progress` marker when
                // local reader open or write startup fails before any data or checkpoint is sent.
                let _ = session.abort();
                Err(e)
            }
        }
    };

    let mut tracker = ProgressTracker::new(progress, geometry.size_bytes);
    let stats = if use_cbt {
        let dirty = change_map.dirty_blocks;
        let allocated = change_map.allocated_blocks.expect("checked Some");
        tracker.bytes_total = dirty_work_bytes(&dirty, geometry.size_bytes, geometry.block_size);

        // Pre-filter `read_mask = dirty & allocated & !FullSkip` and pass empty exclusions to the
        // reader; `upload_incremental_blocks` handles partial masking once before hashing.
        let mut read_mask = dirty.clone();
        read_mask.intersect_with(&allocated);
        exclusions.clear_full_skip_blocks(&mut read_mask, geometry.block_size, geometry.size_bytes);

        let mut source = open_and_start(session, read_mask, ExclusionSet::empty())?;
        tracker.transition(BackupPhase::Uploading, None);
        let res = upload_incremental_blocks_tracked(
            session,
            &mut source,
            geometry.size_bytes,
            geometry.block_size,
            &dirty,
            &allocated,
            &exclusions,
            checkpoint_bytes,
            &mut tracker,
            0,
            0,
            0,
        );
        // Drop `source` before commit so any shadow-copy handle closes before VSS completion.
        drop(source);
        match res {
            Ok(st) => st,
            Err(e) => {
                // Unblock `net_child`'s scoped data-reader thread cleanly on early error.
                session.finish_block_write_best_effort();
                return Err(e);
            }
        }
    } else {
        let allocated = change_map.into_allocated();
        let mut source = open_and_start(session, allocated, exclusions)?;

        let server_has_data = server_gen > 0 || in_progress;
        let cfg = ResyncConfig {
            logical_size: geometry.size_bytes,
            block_size: geometry.block_size,
            group_blocks: GROUP_BLOCKS,
            window_bytes: DEFAULT_WINDOW_BYTES,
            checkpoint_bytes,
            server_has_data,
        };
        let initial_phase = if server_has_data { BackupPhase::Scanning } else { BackupPhase::Uploading };
        tracker.transition(initial_phase, None);
        let tracker_cell = RefCell::new(tracker);
        let res = {
            let mut p_src = ProgressResyncSource { inner: &mut source, tracker: &tracker_cell, base_bytes: 0 };
            let mut p_sink = ProgressResyncSink {
                inner: SessionResyncSink { session },
                tracker: &tracker_cell,
                bs: u64::from(geometry.block_size),
            };
            resync(&mut p_src, &mut p_sink, &cfg)
        };
        tracker = tracker_cell.into_inner();
        drop(source);
        match res {
            Ok(st) => st,
            Err(e) => {
                session.finish_block_write_best_effort();
                return Err(e.into());
            }
        }
    };

    tracker.bytes_done = tracker.bytes_total;
    tracker.blocks_sent = stats.blocks_sent;
    tracker.blocks_discarded = stats.blocks_discarded;
    tracker.transition(BackupPhase::Committing, None);

    let new_gen = server_gen + 1;
    let snapshot = session.commit_block(new_gen, interval_secs)?;
    let committed_gen = parse_server_snapshot_name(&snapshot).unwrap_or(new_gen);
    Ok(BlockBackupOutcome {
        snapshot,
        server_gen: committed_gen,
        in_progress,
        stats,
        used_cbt: use_cbt,
        cbt_state: None,
        partition_cbt: BTreeMap::new(),
        last_boot_id: None,
        file_identity: None,
        file_extents: None,
    })
}

pub struct PlannedPartitionBackup {
    pub part_name: String,
    pub geometry: BlockGeometry,
    pub change_map: ChangeMap,
    pub exclusions: ExclusionSet,
    pub expected_cbt: Option<PersistedCbtState>,
}

fn accumulate_resync_stats(total: &mut ResyncStats, part: &ResyncStats) {
    total.total_blocks = total.total_blocks.saturating_add(part.total_blocks);
    total.groups_compared = total.groups_compared.saturating_add(part.groups_compared);
    total.groups_matched = total.groups_matched.saturating_add(part.groups_matched);
    total.l0_queries = total.l0_queries.saturating_add(part.l0_queries);
    total.blocks_sent = total.blocks_sent.saturating_add(part.blocks_sent);
    total.blocks_discarded = total.blocks_discarded.saturating_add(part.blocks_discarded);
    total.blocks_unchanged = total.blocks_unchanged.saturating_add(part.blocks_unchanged);
    total.bytes_sent = total.bytes_sent.saturating_add(part.bytes_sent);
    total.checkpoints = total.checkpoints.saturating_add(part.checkpoints);
}

/// Runs `BeginDiskBackup` + `PutDiskLayout` and streams each partition in `layout` order via
/// `SelectPartition`, opening and dropping each partition reader around its own transfer so all
/// shadow-copy and volume-lock handles close before `Commit`.
#[allow(clippy::too_many_arguments)]
pub fn run_planned_disk_backup<C, D, S, OpenPart>(
    session: &mut NetSession<C, D>,
    source_name: &str,
    layout: &DiskLayout,
    interval_secs: Option<u64>,
    partitions: Vec<PlannedPartitionBackup>,
    checkpoint_bytes: u64,
    progress: Option<ProgressCallback<'_>>,
    mut open_part: OpenPart,
) -> anyhow::Result<BlockBackupOutcome>
where
    C: Read + Write,
    D: Read + Write,
    S: ResyncSource,
    OpenPart: FnMut(&str, BlockMask, ExclusionSet) -> anyhow::Result<S>,
{
    let layout_bytes = layout.to_json_bytes()?;
    let data_parts: Vec<&strata_disk::PartitionRecord> =
        layout.partitions.iter().filter(|rec| rec.role.has_backup_data()).collect();
    ensure!(!data_parts.is_empty(), "disk layout must contain at least one data partition");
    ensure!(
        partitions.len() == data_parts.len(),
        "planned partition count {} != layout data partition count {}",
        partitions.len(),
        data_parts.len()
    );
    for (plan, rec) in partitions.iter().zip(&data_parts) {
        ensure!(
            plan.part_name == rec.part_name,
            "partition plan mismatch: {:?} != {:?}",
            plan.part_name,
            rec.part_name
        );
        ensure!(
            plan.geometry.size_bytes == rec.length_bytes,
            "partition {:?} geometry size {} != layout length {}",
            plan.part_name,
            plan.geometry.size_bytes,
            rec.length_bytes
        );
        ensure!(
            valid_block_size(plan.geometry.block_size),
            "partition {:?} has invalid block_size {}",
            plan.part_name,
            plan.geometry.block_size
        );
    }

    let mut common_gen: Option<u64> = None;
    let mut gen_conflict = false;
    for plan in &partitions {
        if let Some(cbt) = &plan.expected_cbt {
            match common_gen {
                None => common_gen = Some(cbt.server_gen),
                Some(g) if g == cbt.server_gen => {}
                Some(_) => gen_conflict = true,
            }
        }
    }
    let base_gen = if gen_conflict { None } else { common_gen };

    let (server_gen, head_snapshot, disk_in_progress) = session.begin_disk_backup(source_name, base_gen)?;
    if let Err(e) = session.put_disk_layout(&layout_bytes) {
        let _ = session.abort();
        return Err(e);
    }

    let planned_work: Vec<u64> = partitions
        .iter()
        .map(|p| {
            if can_use_cbt(
                !p.change_map.full_resync && p.change_map.allocated_blocks.is_some(),
                disk_in_progress,
                server_gen,
                head_snapshot.as_deref(),
                p.expected_cbt.as_ref(),
            ) {
                dirty_work_bytes(&p.change_map.dirty_blocks, p.geometry.size_bytes, p.geometry.block_size)
            } else {
                p.geometry.size_bytes
            }
        })
        .collect();
    let initial_total: u64 = planned_work.iter().copied().fold(0u64, u64::saturating_add);
    let mut tracker = ProgressTracker::new(progress, initial_total);

    let mut total_stats = ResyncStats::default();
    let mut any_cbt = false;
    let mut any_data_started = false;
    let mut completed_bytes = 0u64;

    for (plan, est_work) in partitions.into_iter().zip(planned_work) {
        if session.is_cancelled() {
            if !any_data_started {
                let _ = session.abort();
            } else {
                session.finish_block_write_best_effort();
            }
            bail!("disk backup cancelled");
        }

        let part_in_progress = match session.select_partition(&plan.part_name, plan.geometry) {
            Ok(ip) => ip,
            Err(e) => {
                if !any_data_started {
                    let _ = session.abort();
                }
                return Err(e);
            }
        };

        let expected_gen = plan.expected_cbt.as_ref().map(|c| c.server_gen);
        let expected_head =
            plan.expected_cbt.as_ref().and_then(|c| c.head_snapshot.as_deref()).filter(|s| !s.is_empty());
        let use_cbt = can_use_cbt(
            !plan.change_map.full_resync && plan.change_map.allocated_blocks.is_some(),
            disk_in_progress || part_in_progress,
            server_gen,
            head_snapshot.as_deref(),
            plan.expected_cbt.as_ref(),
        );

        if !plan.change_map.full_resync && !use_cbt {
            log::info!(
                "source {source_name}/{}: server requires full resync (disk_in_progress={disk_in_progress}, part_in_progress={part_in_progress}, server_gen={server_gen}, expected_gen={expected_gen:?}, head_snapshot={head_snapshot:?}, expected_head={expected_head:?})",
                plan.part_name
            );
        }

        let actual_work = if use_cbt {
            dirty_work_bytes(&plan.change_map.dirty_blocks, plan.geometry.size_bytes, plan.geometry.block_size)
        } else {
            plan.geometry.size_bytes
        };
        if actual_work != est_work {
            tracker.bytes_total = tracker.bytes_total.saturating_sub(est_work).saturating_add(actual_work);
        }

        let base_sent = total_stats.blocks_sent;
        let base_discarded = total_stats.blocks_discarded;
        let part_stats = if use_cbt {
            let dirty = plan.change_map.dirty_blocks;
            let allocated = plan.change_map.allocated_blocks.expect("checked Some");

            let mut read_mask = dirty.clone();
            read_mask.intersect_with(&allocated);
            plan.exclusions.clear_full_skip_blocks(&mut read_mask, plan.geometry.block_size, plan.geometry.size_bytes);

            let mut source = match open_part(&plan.part_name, read_mask, ExclusionSet::empty()).and_then(|src| {
                session.start_block_write()?;
                Ok(src)
            }) {
                Ok(src) => src,
                Err(e) => {
                    if !any_data_started {
                        let _ = session.abort();
                    }
                    return Err(e);
                }
            };
            any_data_started = true;

            tracker.transition(BackupPhase::Uploading, Some(&plan.part_name));
            let res = upload_incremental_blocks_tracked(
                session,
                &mut source,
                plan.geometry.size_bytes,
                plan.geometry.block_size,
                &dirty,
                &allocated,
                &plan.exclusions,
                checkpoint_bytes,
                &mut tracker,
                completed_bytes,
                base_sent,
                base_discarded,
            );
            drop(source);
            match res {
                Ok(st) => {
                    any_cbt = true;
                    st
                }
                Err(e) => {
                    session.finish_block_write_best_effort();
                    return Err(e);
                }
            }
        } else {
            let allocated = plan.change_map.into_allocated();
            let mut source = match open_part(&plan.part_name, allocated, plan.exclusions).and_then(|src| {
                session.start_block_write()?;
                Ok(src)
            }) {
                Ok(src) => src,
                Err(e) => {
                    if !any_data_started {
                        let _ = session.abort();
                    }
                    return Err(e);
                }
            };
            any_data_started = true;

            let server_has_data = server_gen > 0 || disk_in_progress || part_in_progress;
            let cfg = ResyncConfig {
                logical_size: plan.geometry.size_bytes,
                block_size: plan.geometry.block_size,
                group_blocks: GROUP_BLOCKS,
                window_bytes: DEFAULT_WINDOW_BYTES,
                checkpoint_bytes,
                server_has_data,
            };
            let initial_phase = if server_has_data { BackupPhase::Scanning } else { BackupPhase::Uploading };
            tracker.transition(initial_phase, Some(&plan.part_name));
            let tracker_cell = RefCell::new(tracker);
            let res = {
                let mut p_src =
                    ProgressResyncSource { inner: &mut source, tracker: &tracker_cell, base_bytes: completed_bytes };
                let mut p_sink = ProgressResyncSink {
                    inner: SessionResyncSink { session },
                    tracker: &tracker_cell,
                    bs: u64::from(plan.geometry.block_size),
                };
                resync(&mut p_src, &mut p_sink, &cfg)
            };
            tracker = tracker_cell.into_inner();
            drop(source);
            match res {
                Ok(st) => st,
                Err(e) => {
                    session.finish_block_write_best_effort();
                    return Err(e.into());
                }
            }
        };

        accumulate_resync_stats(&mut total_stats, &part_stats);
        completed_bytes = completed_bytes.saturating_add(actual_work);
        tracker.bytes_done = completed_bytes;
        tracker.blocks_sent = total_stats.blocks_sent;
        tracker.blocks_discarded = total_stats.blocks_discarded;
    }

    tracker.bytes_done = tracker.bytes_total;
    tracker.transition(BackupPhase::Committing, None);

    let new_gen = server_gen + 1;
    let snapshot = session.commit_block(new_gen, interval_secs)?;
    let committed_gen = parse_server_snapshot_name(&snapshot).unwrap_or(new_gen);
    Ok(BlockBackupOutcome {
        snapshot,
        server_gen: committed_gen,
        in_progress: disk_in_progress,
        stats: total_stats,
        used_cbt: any_cbt,
        cbt_state: None,
        partition_cbt: BTreeMap::new(),
        last_boot_id: None,
        file_identity: None,
        file_extents: None,
    })
}

fn normalize_sorted_indices(raw: &[u64], limit: u64) -> Vec<u64> {
    let mut out: Vec<u64> = raw.iter().copied().filter(|&b| b < limit).collect();
    if !out.windows(2).all(|w| w[0] < w[1]) {
        out.sort_unstable();
        out.dedup();
    }
    out
}

fn for_each_index_span(
    sorted: &[u64],
    max_gap: u64,
    max_span: u32,
    mut f: impl FnMut(u64, u32, &[u64]) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let max_span_u64 = u64::from(max_span.max(1));
    let mut i = 0usize;
    while i < sorted.len() {
        let start = sorted[i];
        let mut j = i + 1;
        while j < sorted.len()
            && sorted[j].saturating_sub(sorted[j - 1]) <= max_gap
            && sorted[j].saturating_sub(start) < max_span_u64
        {
            j += 1;
        }
        let count = (sorted[j - 1] - start + 1) as u32;
        f(start, count, &sorted[i..j])?;
        i = j;
    }
    Ok(())
}

fn candidate_work_bytes(candidates: &[u64], logical_size: u64, block_size: u32) -> u64 {
    candidates.iter().fold(0u64, |acc, &blk| acc.saturating_add(block_len(logical_size, block_size, blk) as u64))
}

#[allow(clippy::too_many_arguments)]
fn upload_file_cbt_delta_tracked<C, D, S>(
    session: &mut NetSession<C, D>,
    source: &mut S,
    logical_size: u64,
    block_size: u32,
    plan: &FileDirtyPlan,
    checkpoint_bytes: u64,
    tracker: &mut ProgressTracker<'_>,
) -> anyhow::Result<ResyncStats>
where
    C: Read + Write,
    D: Read + Write,
    S: ResyncSource,
{
    const SPARSE_L1_MAX_GAP: u64 = 64;
    const L0_MAX_GAP: u64 = 256;
    const PROGRESS_BLOCK_STRIDE: u64 = 64;

    ensure!(valid_block_size(block_size), "invalid block_size {block_size}");
    ensure!(logical_size <= MAX_BLOCK_SIZE_BYTES, "logical_size {logical_size} exceeds maximum {MAX_BLOCK_SIZE_BYTES}");
    if logical_size == 0 {
        return Ok(ResyncStats::default());
    }

    let n_blocks = block_count(logical_size, block_size);
    let bs = u64::from(block_size);
    let gb = u64::from(GROUP_BLOCKS);

    let candidates = normalize_sorted_indices(&plan.candidate_dirty_blocks, n_blocks);
    let sparse: Vec<u64> = normalize_sorted_indices(&plan.sparse_blocks, n_blocks)
        .into_iter()
        .filter(|b| candidates.binary_search(b).is_err())
        .collect();

    tracker.bytes_total = candidate_work_bytes(&candidates, logical_size, block_size);
    tracker.transition(BackupPhase::Scanning, None);

    let mut sink = SessionResyncSink { session };
    let mut batcher = BlockWriteBatcher::new(&mut sink, block_size, n_blocks, checkpoint_bytes)?;

    // Phase 1: check fully-sparse blocks against server L1 then L0 hashes with ZERO local disk
    // reads so newly punched sparse holes become `Discard` while already-sparse holes are free.
    if !sparse.is_empty() {
        let mut sparse_groups = Vec::new();
        for &blk in &sparse {
            let g = blk / gb;
            if sparse_groups.last().copied() != Some(g) {
                sparse_groups.push(g);
            }
        }
        let mut non_zero_groups = Vec::new();
        for_each_index_span(&sparse_groups, SPARSE_L1_MAX_GAP, MAX_CLIENT_HASH_RANGE, |start, count, group_slice| {
            if batcher.sink_mut().session.is_cancelled() {
                bail!("file backup cancelled");
            }
            let l1_hashes = batcher.sink_mut().hash_range(1, start, count)?;
            for &g in group_slice {
                batcher.stats_mut().groups_compared += 1;
                if l1_hashes[(g - start) as usize] == HASH_ZERO {
                    batcher.stats_mut().groups_matched += 1;
                } else {
                    non_zero_groups.push(g);
                }
            }
            Ok(())
        })?;

        if !non_zero_groups.is_empty() {
            let l0_sparse: Vec<u64> =
                sparse.iter().copied().filter(|&b| non_zero_groups.binary_search(&(b / gb)).is_ok()).collect();
            let mut sparse_checked = 0u64;
            for_each_index_span(&l0_sparse, L0_MAX_GAP, MAX_CLIENT_HASH_RANGE, |start, count, blk_slice| {
                if batcher.sink_mut().session.is_cancelled() {
                    bail!("file backup cancelled");
                }
                let l0_hashes = batcher.sink_mut().hash_range(0, start, count)?;
                batcher.stats_mut().l0_queries += 1;
                for &blk in blk_slice {
                    if batcher.sink_mut().session.is_cancelled() {
                        bail!("file backup cancelled");
                    }
                    if l0_hashes[(blk - start) as usize] != HASH_ZERO {
                        tracker.phase = BackupPhase::Uploading;
                        let off = blk * bs;
                        let len = block_len(logical_size, block_size, blk) as u64;
                        batcher.push_discard(off, len)?;
                    }
                    sparse_checked += 1;
                    if sparse_checked >= PROGRESS_BLOCK_STRIDE {
                        sparse_checked = 0;
                        let st = batcher.stats();
                        tracker.blocks_sent = st.blocks_sent;
                        tracker.blocks_discarded = st.blocks_discarded;
                        tracker.emit_throttled();
                    }
                }
                Ok(())
            })?;
        }
    }

    // Phase 2: compare candidate dirty blocks against server L0 hashes; skip matching blocks to
    // deduplicate defragged/moved/ReFS-cloned runs without uploading them.
    if !candidates.is_empty() {
        let mut blk_buf = vec![0u8; block_size as usize];
        let mut done_bytes = 0u64;
        let mut blocks_since_check = 0u64;
        for_each_index_span(&candidates, L0_MAX_GAP, MAX_CLIENT_HASH_RANGE, |start, count, blk_slice| {
            if batcher.sink_mut().session.is_cancelled() {
                bail!("file backup cancelled");
            }
            let l0_hashes = batcher.sink_mut().hash_range(0, start, count)?;
            batcher.stats_mut().l0_queries += 1;
            for &blk in blk_slice {
                if batcher.sink_mut().session.is_cancelled() {
                    bail!("file backup cancelled");
                }
                let off = blk * bs;
                let len = block_len(logical_size, block_size, blk);
                source.read_at(off, &mut blk_buf[..len])?;
                let local_hash = canonical_hash(&blk_buf[..len]);
                let remote_hash = l0_hashes[(blk - start) as usize];
                if local_hash != remote_hash {
                    tracker.phase = BackupPhase::Uploading;
                    if local_hash == HASH_ZERO {
                        batcher.push_discard(off, len as u64)?;
                    } else {
                        batcher.push_block_with_hash(off, &blk_buf[..len], local_hash)?;
                    }
                }
                done_bytes = done_bytes.saturating_add(len as u64);
                blocks_since_check += 1;
                if blocks_since_check >= PROGRESS_BLOCK_STRIDE {
                    blocks_since_check = 0;
                    let st = batcher.stats();
                    tracker.bytes_done = done_bytes;
                    tracker.blocks_sent = st.blocks_sent;
                    tracker.blocks_discarded = st.blocks_discarded;
                    tracker.emit_throttled();
                }
            }
            Ok(())
        })?;
        tracker.bytes_done = done_bytes;
    }

    let stats = batcher.finish()?;
    tracker.blocks_sent = stats.blocks_sent;
    tracker.blocks_discarded = stats.blocks_discarded;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
pub fn run_planned_file_backup<C, D, S, OpenSrc>(
    session: &mut NetSession<C, D>,
    source_name: &str,
    geometry: BlockGeometry,
    interval_secs: Option<u64>,
    cbt_plan: Option<FileDirtyPlan>,
    expected_cbt: Option<&PersistedCbtState>,
    checkpoint_bytes: u64,
    progress: Option<ProgressCallback<'_>>,
    open_source: OpenSrc,
) -> anyhow::Result<BlockBackupOutcome>
where
    C: Read + Write,
    D: Read + Write,
    S: ResyncSource,
    OpenSrc: FnOnce() -> anyhow::Result<S>,
{
    let expected_gen = expected_cbt.map(|c| c.server_gen);
    let expected_head = expected_cbt.and_then(|c| c.head_snapshot.as_deref()).filter(|s| !s.is_empty());
    let (server_gen, head_snapshot, in_progress) = session.begin_block_backup(source_name, geometry, expected_gen)?;

    let use_cbt = can_use_cbt(cbt_plan.is_some(), in_progress, server_gen, head_snapshot.as_deref(), expected_cbt);
    if cbt_plan.is_some() && !use_cbt {
        log::info!(
            "file source {source_name}: server requires full resync (in_progress={in_progress}, server_gen={server_gen}, expected_gen={expected_gen:?}, head_snapshot={head_snapshot:?}, expected_head={expected_head:?})"
        );
    }

    let mut source = match open_source().and_then(|src| {
        session.start_block_write()?;
        Ok(src)
    }) {
        Ok(src) => src,
        Err(e) => {
            let _ = session.abort();
            return Err(e);
        }
    };

    let mut tracker = ProgressTracker::new(progress, geometry.size_bytes);
    let stats = if use_cbt {
        let plan = cbt_plan.expect("checked Some");
        let res = upload_file_cbt_delta_tracked(
            session,
            &mut source,
            geometry.size_bytes,
            geometry.block_size,
            &plan,
            checkpoint_bytes,
            &mut tracker,
        );
        // Drop `source` before commit so the shadow-copy handle closes before VSS completion.
        drop(source);
        match res {
            Ok(st) => st,
            Err(e) => {
                session.finish_block_write_best_effort();
                return Err(e);
            }
        }
    } else {
        let server_has_data = server_gen > 0 || in_progress;
        let cfg = ResyncConfig {
            logical_size: geometry.size_bytes,
            block_size: geometry.block_size,
            group_blocks: GROUP_BLOCKS,
            window_bytes: DEFAULT_WINDOW_BYTES,
            checkpoint_bytes,
            server_has_data,
        };
        let initial_phase = if server_has_data { BackupPhase::Scanning } else { BackupPhase::Uploading };
        tracker.transition(initial_phase, None);
        let tracker_cell = RefCell::new(tracker);
        let res = {
            let mut p_src = ProgressResyncSource { inner: &mut source, tracker: &tracker_cell, base_bytes: 0 };
            let mut p_sink = ProgressResyncSink {
                inner: SessionResyncSink { session },
                tracker: &tracker_cell,
                bs: u64::from(geometry.block_size),
            };
            resync(&mut p_src, &mut p_sink, &cfg)
        };
        tracker = tracker_cell.into_inner();
        drop(source);
        match res {
            Ok(st) => st,
            Err(e) => {
                session.finish_block_write_best_effort();
                return Err(e.into());
            }
        }
    };

    tracker.bytes_done = tracker.bytes_total;
    tracker.blocks_sent = stats.blocks_sent;
    tracker.blocks_discarded = stats.blocks_discarded;
    tracker.transition(BackupPhase::Committing, None);

    let new_gen = server_gen + 1;
    let snapshot = session.commit_block(new_gen, interval_secs)?;
    let committed_gen = parse_server_snapshot_name(&snapshot).unwrap_or(new_gen);
    Ok(BlockBackupOutcome {
        snapshot,
        server_gen: committed_gen,
        in_progress,
        stats,
        used_cbt: use_cbt,
        cbt_state: None,
        partition_cbt: BTreeMap::new(),
        last_boot_id: None,
        file_identity: None,
        file_extents: None,
    })
}

#[cfg(windows)]
struct OwnedCancellableSource<S> {
    inner: S,
    cancel: Arc<AtomicBool>,
}

#[cfg(windows)]
impl<S: ResyncSource> ResyncSource for OwnedCancellableSource<S> {
    fn is_zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<bool> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Io(std::io::Error::other("backup cancelled")));
        }
        self.inner.is_zero_range(offset, len)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Io(std::io::Error::other("backup cancelled")));
        }
        self.inner.read_at(offset, buf)
    }
}

#[cfg(windows)]
pub struct PreparedVolumeBackup {
    source_name: String,
    geometry: BlockGeometry,
    interval_secs: Option<u64>,
    layout: crate::win::iocp_reader::OpenedVolumeLayout,
    change_map: ChangeMap,
    exclusions: ExclusionSet,
    expected_cbt: Option<PersistedCbtState>,
    cancel: Arc<AtomicBool>,
}

#[cfg(windows)]
impl PreparedVolumeBackup {
    pub fn execute<C, D>(
        self,
        session: &mut NetSession<C, D>,
        checkpoint_bytes: u64,
        progress: Option<ProgressCallback<'_>>,
    ) -> anyhow::Result<BlockBackupOutcome>
    where
        C: Read + Write,
        D: Read + Write,
    {
        let layout = self.layout;
        let cancel = self.cancel;
        run_planned_block_backup(
            session,
            &self.source_name,
            self.geometry,
            self.interval_secs,
            self.change_map,
            self.exclusions,
            self.expected_cbt.as_ref(),
            checkpoint_bytes,
            progress,
            move |read_mask, reader_exclusions| {
                let reader =
                    crate::win::iocp_reader::IocpVolumeReader::open_from_layout(layout, read_mask, reader_exclusions)?;
                Ok(OwnedCancellableSource { inner: reader, cancel })
            },
        )
    }
}

#[cfg(windows)]
pub fn backup_volume_source(
    cfg: &crate::config::SvcConfig,
    source_name: &str,
    cbt_hub: &crate::cbt_hub::VolumeCbtHub,
    prev_cbt: Option<PersistedCbtState>,
    seed: &Ed25519Seed,
    cancel: &Arc<AtomicBool>,
    progress: Option<ProgressCallback<'_>>,
) -> anyhow::Result<BlockBackupOutcome> {
    use strata_blockio::resync::DEFAULT_CHECKPOINT_BYTES;

    let server_pubkey = cfg.server_pubkey()?;
    let auth = ClientAuth::Seed(seed.clone());
    backup_volume_source_with(cfg, source_name, cbt_hub, prev_cbt, cancel, progress, |prepared| {
        crate::win::appcontainer::with_net_session(
            &cfg.server,
            server_pubkey,
            &cfg.name,
            cfg.compression,
            &auth,
            Arc::clone(cancel),
            |session| prepared.execute(session, DEFAULT_CHECKPOINT_BYTES, progress),
        )
    })
}

#[cfg(windows)]
pub fn backup_volume_source_with<F>(
    cfg: &crate::config::SvcConfig,
    source_name: &str,
    cbt_hub: &crate::cbt_hub::VolumeCbtHub,
    prev_cbt: Option<PersistedCbtState>,
    cancel: &Arc<AtomicBool>,
    progress: Option<ProgressCallback<'_>>,
    run_transfer: F,
) -> anyhow::Result<BlockBackupOutcome>
where
    F: FnOnce(PreparedVolumeBackup) -> anyhow::Result<BlockBackupOutcome>,
{
    use crate::cbt_hub::SubscriberId;
    use crate::config::{SourceTarget, normalize_volume, volume_drive_letter};
    use crate::win::{cbt, enable_privileges, exclusions_win, iocp_reader, refusals, vss};

    let check_cancel = || -> anyhow::Result<()> {
        if cancel.load(Ordering::Acquire) {
            bail!("volume backup cancelled");
        }
        Ok(())
    };

    check_cancel()?;
    emit_phase(progress, BackupPhase::Preparing, 0, 0, None);
    let src = cfg.source(source_name)?;
    let raw_vol = match src.target()? {
        SourceTarget::Volume(v) => v,
        SourceTarget::Disk(_) => bail!("source {source_name:?} is a disk source; use backup_disk_source"),
        SourceTarget::File(_) => bail!("source {source_name:?} is a file source; use backup_file_source"),
    };
    let block_size = src.resolved_block_size();
    let interval_secs = Some(src.effective_interval_secs()?);
    let norm_vol = normalize_volume(raw_vol)?;
    let drive_letter = volume_drive_letter(&norm_vol);

    enable_privileges()?;
    check_cancel()?;
    let check = refusals::check_volume(raw_vol).with_context(|| format!("refusal check failed for {source_name}"))?;

    check_cancel()?;
    emit_phase(progress, BackupPhase::Snapshotting, 0, 0, None);
    let (snapshot, lease) = cbt::capture_volume_with_hub(
        cbt_hub,
        &check.volume_guid,
        SubscriberId::source(source_name),
        prev_cbt.as_ref(),
        &format!("volume {source_name}"),
        || vss::VssSnapshot::create(&check.volume_guid, cancel),
    )?;

    check_cancel()?;
    emit_phase(progress, BackupPhase::Scanning, 0, 0, None);
    let mut layout = iocp_reader::query_volume_layout(snapshot.device_object(), block_size)?;
    let geom = layout.geometry();
    emit_phase(progress, BackupPhase::Scanning, 0, geom.logical_size, None);
    check_cancel()?;
    let exclusions = if geom.is_ntfs {
        exclusions_win::collect_volume_exclusions(
            snapshot.device_object(),
            &check.volume_guid,
            drive_letter,
            geom.bytes_per_cluster,
            geom.logical_size,
            &src.exclude_globs,
            cancel,
        )?
    } else {
        if !src.exclude_globs.is_empty() {
            log::warn!("source {source_name}: skipping cluster-level exclusions on non-NTFS volume");
        }
        ExclusionSet::empty()
    };

    check_cancel()?;
    let allocated = layout.take_allocated_mask().context("volume layout missing allocated mask")?;
    let change_map = match lease.as_ref().and_then(|l| l.dirty_mask_scaled(geom.logical_size, block_size)) {
        Some(dirty_blocks) => ChangeMap { dirty_blocks, allocated_blocks: Some(allocated), full_resync: false },
        None => {
            if let Some(l) = lease.as_ref()
                && !l.full_resync()
                && l.volume_size_bytes() != geom.logical_size
            {
                log::warn!(
                    "source {source_name}: volume size changed ({} -> {}); falling back to full resync",
                    l.volume_size_bytes(),
                    geom.logical_size
                );
            }
            ChangeMap { dirty_blocks: allocated, allocated_blocks: None, full_resync: true }
        }
    };
    let expected_cbt = if change_map.full_resync { None } else { prev_cbt };

    let prepared = PreparedVolumeBackup {
        source_name: source_name.to_string(),
        geometry: BlockGeometry { size_bytes: geom.logical_size, block_size },
        interval_secs,
        layout,
        change_map,
        exclusions,
        expected_cbt,
        cancel: Arc::clone(cancel),
    };
    // `PreparedVolumeBackup::execute` drops `IocpVolumeReader` (closing the shadow-copy handle)
    // before returning so `snapshot.complete()` below can cleanly delete the shadow copy.
    let mut outcome = run_transfer(prepared)?;

    outcome.cbt_state = lease.and_then(|l| l.commit(outcome.server_gen, &outcome.snapshot));

    // Non-cancellable completion so VSS writers receive `BackupComplete` after commit; any
    // non-fatal teardown warning is logged rather than failing an already-committed backup.
    if let Err(e) = snapshot.complete() {
        log::warn!("post-commit VSS completion warning for {source_name}: {e:#}");
    }
    Ok(outcome)
}

#[cfg(windows)]
pub struct PreparedFileBackup {
    source_name: String,
    geometry: BlockGeometry,
    interval_secs: Option<u64>,
    reader: crate::win::file::ShadowFileReader,
    cbt_plan: Option<FileDirtyPlan>,
    expected_cbt: Option<PersistedCbtState>,
}

#[cfg(windows)]
impl PreparedFileBackup {
    pub fn execute<C, D>(
        self,
        session: &mut NetSession<C, D>,
        checkpoint_bytes: u64,
        progress: Option<ProgressCallback<'_>>,
    ) -> anyhow::Result<BlockBackupOutcome>
    where
        C: Read + Write,
        D: Read + Write,
    {
        let reader = self.reader;
        run_planned_file_backup(
            session,
            &self.source_name,
            self.geometry,
            self.interval_secs,
            self.cbt_plan,
            self.expected_cbt.as_ref(),
            checkpoint_bytes,
            progress,
            move || Ok(reader),
        )
    }
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn backup_file_source(
    cfg: &crate::config::SvcConfig,
    source_name: &str,
    cbt_hub: &crate::cbt_hub::VolumeCbtHub,
    prev_cbt: Option<PersistedCbtState>,
    prev_file_identity: Option<PersistedFileIdentity>,
    seed: &Ed25519Seed,
    cancel: &Arc<AtomicBool>,
    progress: Option<ProgressCallback<'_>>,
) -> anyhow::Result<BlockBackupOutcome> {
    use strata_blockio::resync::DEFAULT_CHECKPOINT_BYTES;

    let server_pubkey = cfg.server_pubkey()?;
    let auth = ClientAuth::Seed(seed.clone());
    backup_file_source_with(cfg, source_name, cbt_hub, prev_cbt, prev_file_identity, cancel, progress, |prepared| {
        crate::win::appcontainer::with_net_session(
            &cfg.server,
            server_pubkey,
            &cfg.name,
            cfg.compression,
            &auth,
            Arc::clone(cancel),
            |session| prepared.execute(session, DEFAULT_CHECKPOINT_BYTES, progress),
        )
    })
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
pub fn backup_file_source_with<F>(
    cfg: &crate::config::SvcConfig,
    source_name: &str,
    cbt_hub: &crate::cbt_hub::VolumeCbtHub,
    prev_cbt: Option<PersistedCbtState>,
    prev_file_identity: Option<PersistedFileIdentity>,
    cancel: &Arc<AtomicBool>,
    progress: Option<ProgressCallback<'_>>,
    run_transfer: F,
) -> anyhow::Result<BlockBackupOutcome>
where
    F: FnOnce(PreparedFileBackup) -> anyhow::Result<BlockBackupOutcome>,
{
    use std::path::Path;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_COMPRESSED;

    use crate::cbt_hub::SubscriberId;
    use crate::config::SourceTarget;
    use crate::file_cbt::{RetrievalExtents, build_allocated_file_mask, intersect_extents_with_dirty_bitmap};
    use crate::win::{cbt, enable_privileges, exclusions_win, file, vss};

    let check_cancel = || -> anyhow::Result<()> {
        if cancel.load(Ordering::Acquire) {
            bail!("file backup cancelled");
        }
        Ok(())
    };

    check_cancel()?;
    emit_phase(progress, BackupPhase::Preparing, 0, 0, None);
    let src = cfg.source(source_name)?;
    let raw_path = match src.target()? {
        SourceTarget::File(p) => p,
        SourceTarget::Volume(_) => bail!("source {source_name:?} is a volume source; use backup_volume_source"),
        SourceTarget::Disk(_) => bail!("source {source_name:?} is a disk source; use backup_disk_source"),
    };
    let block_size = src.resolved_block_size();
    let interval_secs = Some(src.effective_interval_secs()?);

    enable_privileges()?;
    check_cancel()?;
    let resolved = file::resolve_file_hosting_volume(Path::new(raw_path))
        .with_context(|| format!("resolving file source {source_name:?} ({raw_path})"))?;

    check_cancel()?;
    emit_phase(progress, BackupPhase::Snapshotting, 0, 0, None);
    let (snapshot, lease) = cbt::capture_volume_with_hub(
        cbt_hub,
        &resolved.hosting_vol_guid,
        SubscriberId::source(source_name),
        prev_cbt.as_ref(),
        &format!("file {source_name}"),
        || vss::VssSnapshot::create(&resolved.hosting_vol_guid, cancel),
    )?;

    check_cancel()?;
    emit_phase(progress, BackupPhase::Scanning, 0, 0, None);
    let (file_handle, info) = file::open_shadow_file(snapshot.device_object(), &resolved.vol_rel_path)
        .with_context(|| format!("opening shadow copy of file source {source_name:?}"))?;
    emit_phase(progress, BackupPhase::Scanning, 0, info.file_size, None);
    check_cancel()?;

    let cluster_size = file::query_cluster_size(snapshot.device_object())
        .or_else(|_| file::query_cluster_size(&resolved.hosting_vol_guid))
        .ok();
    let is_compressed = (info.file_attributes & FILE_ATTRIBUTE_COMPRESSED) != 0;

    let valid_data_length = match file::query_valid_data_length(&file_handle, info.file_size) {
        Ok(vdl) => Some(vdl),
        Err(e) => {
            log::warn!(
                "file source {source_name}: FSCTL_QUERY_FILE_REGIONS failed ({e:#}); falling back to full checksum resync"
            );
            None
        }
    };

    let mut captured_extents = None;
    let (allocated_mask, cbt_plan) = if is_compressed {
        // NTFS-compressed files report `Lcn == -1` compression-unit padding that is NOT a sparse
        // zero hole, so skip `allocated_mask` and fail closed to full checksum resync.
        log::info!("file source {source_name}: FILE_ATTRIBUTE_COMPRESSED set; falling back to full checksum resync");
        (None, None)
    } else if let Some(cs) = cluster_size {
        match exclusions_win::query_retrieval_extents_cancellable(&file_handle, info.file_size, cancel)? {
            RetrievalExtents::Mapped(extents) => {
                let alloc = build_allocated_file_mask(info.file_size, block_size, cs, &extents);
                let plan = match (
                    valid_data_length,
                    lease.as_ref().and_then(|l| l.dirty_bitmap_64k()),
                    prev_file_identity.filter(|p| p.matches_identity(info.identity)),
                    prev_cbt.as_ref(),
                ) {
                    (Some(vdl), Some(vol_dirty), Some(prev_id), Some(pcbt)) => {
                        let loaded_prev = match PersistedExtentMap::load(&cfg.state_dir, source_name) {
                            Ok(m) => m,
                            Err(e) => {
                                log::warn!(
                                    "file source {source_name}: prior extent map unreadable ({e:#}); falling back to full checksum resync"
                                );
                                None
                            }
                        };
                        match loaded_prev {
                            Some(prev_map)
                                if pcbt.head_snapshot.as_deref() == Some(prev_map.head_snapshot.as_str())
                                    && pcbt.continuity_id == prev_map.continuity_id
                                    && prev_map.cluster_size == cs
                                    && prev_map.file_size == prev_id.file_size =>
                            {
                                Some(intersect_extents_with_dirty_bitmap(
                                    info.file_size,
                                    prev_id.file_size.min(prev_map.valid_data_length),
                                    block_size,
                                    cs,
                                    &extents,
                                    &prev_map.extents,
                                    vdl,
                                    vol_dirty,
                                ))
                            }
                            _ => {
                                log::info!(
                                    "file source {source_name}: prior extent map missing or mismatched with committed snapshot; falling back to full checksum resync"
                                );
                                None
                            }
                        }
                    }
                    (_, _, None, Some(_)) => {
                        log::info!(
                            "file source {source_name}: file identity changed or absent; falling back to full checksum resync"
                        );
                        None
                    }
                    _ => None,
                };
                if let Some(vdl) = valid_data_length {
                    captured_extents = Some((cs, vdl, extents));
                }
                (Some(alloc), plan)
            }
            RetrievalExtents::Resident => {
                log::info!("file source {source_name}: MFT-resident file; falling back to full checksum resync");
                (None, None)
            }
            RetrievalExtents::Unsupported => {
                log::info!(
                    "file source {source_name}: FSCTL_GET_RETRIEVAL_POINTERS unsupported; falling back to full checksum resync"
                );
                (None, None)
            }
        }
    } else {
        log::warn!("file source {source_name}: cluster size unavailable; falling back to full checksum resync");
        (None, None)
    };
    let expected_cbt = if cbt_plan.is_some() { prev_cbt } else { None };

    let prepared = PreparedFileBackup {
        source_name: source_name.to_string(),
        geometry: BlockGeometry { size_bytes: info.file_size, block_size },
        interval_secs,
        reader: file::ShadowFileReader::new(
            file_handle,
            info.file_size,
            block_size,
            allocated_mask,
            Arc::clone(cancel),
        ),
        cbt_plan,
        expected_cbt,
    };
    // `PreparedFileBackup::execute` drops `ShadowFileReader` before commit so the shadow-copy
    // file handle closes before `snapshot.complete()`.
    let mut outcome = run_transfer(prepared)?;

    outcome.cbt_state = lease.and_then(|l| l.commit(outcome.server_gen, &outcome.snapshot));
    outcome.file_identity = Some(PersistedFileIdentity {
        volume_serial: info.identity.volume_serial,
        file_index: info.identity.file_index,
        file_size: info.file_size,
    });
    if let (Some(cbt_st), Some((cs, vdl, extents))) = (&outcome.cbt_state, captured_extents)
        && let Some(snap) = cbt_st.head_snapshot.as_ref()
    {
        outcome.file_extents = Some(PersistedExtentMap {
            head_snapshot: snap.clone(),
            continuity_id: cbt_st.continuity_id,
            cluster_size: cs,
            file_size: info.file_size,
            valid_data_length: vdl,
            extents,
        });
    }

    if let Err(e) = snapshot.complete() {
        log::warn!("post-commit VSS completion warning for {source_name}: {e:#}");
    }
    Ok(outcome)
}

#[cfg(windows)]
mod win_disk_backup {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use anyhow::{Context, bail, ensure};
    use strata_blockio::hash::{MAX_EXTENT_BYTES, block_count};
    use strata_blockio::resync::{DEFAULT_CHECKPOINT_BYTES, ResyncSource};
    use strata_disk::layout::{DiskLayout, PartitionRole};
    use strata_disk::win::probe::{
        enumerate_physical_disks, probe_disk_layout, query_volume_extents, system_os_volume_guid,
    };
    use strata_disk::win::raw_io::read_aligned;
    use strata_proto::crypto::Ed25519Seed;
    use strata_proto::msg::BlockGeometry;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_LOCK_VIOLATION, ERROR_NOT_SUPPORTED,
        ERROR_SHARING_VIOLATION, GENERIC_READ,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE};
    use windows_sys::Win32::System::Ioctl::{FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME};

    use super::{
        BlockBackupOutcome, ClientAuth, NetSession, OwnedCancellableSource, PlannedPartitionBackup, ProgressCallback,
        emit_phase, run_planned_disk_backup, sleep_cancellable,
    };
    use crate::bitmap::BlockMask;
    use crate::cbt_hub::VolumeCbtHub;
    use crate::config::{
        DiskSelector, SourceTarget, SvcConfig, normalize_volume, parse_disk_selector, volume_drive_letter,
    };
    use crate::exclusions::ExclusionSet;
    use crate::ipc::BackupPhase;
    use crate::tracker::{ChangeMap, PersistedCbtState};
    use crate::win::cbt::capture_disk_with_hub;
    use crate::win::{
        FILE_SHARE_ALL, OwnedHandle, PageAlignedBuf, enable_privileges, exclusions_win, iocp_reader, ioctl_no_data,
        open_device, query_disk_length, query_sector_size, refusals, vss,
    };

    const VOL_LOCK_RETRIES: usize = 5;
    const VOL_LOCK_RETRY_WAIT: Duration = Duration::from_millis(200);

    fn system_os_disk_numbers() -> anyhow::Result<BTreeSet<u32>> {
        let os_guid = system_os_volume_guid().context("resolving Windows OS system volume GUID")?;
        let dev = os_guid.trim_end_matches('\\');
        let extents = query_volume_extents(dev).with_context(|| format!("querying disk extents for {dev}"))?;
        let mut disks = BTreeSet::new();
        for ext in extents {
            disks.insert(ext.disk_number);
        }
        ensure!(!disks.is_empty(), "Windows OS volume {os_guid} reported zero physical disk extents");
        Ok(disks)
    }

    /// Resolves a disk selector to `(physical_disk_number, is_system_disk)`.
    pub fn resolve_disk_selector(selector: &str) -> anyhow::Result<(u32, bool)> {
        let parsed = parse_disk_selector(selector)?;
        let sys_disks = system_os_disk_numbers();
        let is_sys = |disk_num: u32| sys_disks.as_ref().is_ok_and(|s| s.contains(&disk_num));

        match parsed {
            DiskSelector::System => {
                let disks = sys_disks?;
                if disks.len() > 1 {
                    bail!(
                        "Windows OS volume spans multiple physical disks ({disks:?}); \
                         for mirrored Dynamic System Disks, select a specific mirror member via \
                         'guid:<uuid>', 'serial:<id>', or 'drive:<N>' (or configure a Volume source for spanned/striped OS layouts)"
                    );
                }
                let disk_num = *disks.iter().next().expect("checked non-empty");
                Ok((disk_num, true))
            }
            DiskSelector::Drive(n) => Ok((n, is_sys(n))),
            DiskSelector::Guid(target) => {
                let disks = enumerate_physical_disks()?;
                let matches: Vec<u32> =
                    disks.into_iter().filter(|d| d.disk_guid == Some(target)).map(|d| d.disk_number).collect();
                match matches.as_slice() {
                    [disk_num] => Ok((*disk_num, is_sys(*disk_num))),
                    [] => bail!("no physical disk matched selector {selector:?}"),
                    many => bail!("disk selector {selector:?} matched multiple disks: {many:?}"),
                }
            }
            DiskSelector::Mbr(sig) => {
                let disks = enumerate_physical_disks()?;
                let matches: Vec<u32> =
                    disks.into_iter().filter(|d| d.mbr_signature == Some(sig)).map(|d| d.disk_number).collect();
                match matches.as_slice() {
                    [disk_num] => Ok((*disk_num, is_sys(*disk_num))),
                    [] => bail!("no physical disk matched selector {selector:?}"),
                    many => bail!("disk selector {selector:?} matched multiple disks: {many:?}"),
                }
            }
            DiskSelector::Serial(serial) => {
                let disks = enumerate_physical_disks()?;
                let matches: Vec<u32> =
                    disks.into_iter().filter(|d| d.serial.trim() == serial).map(|d| d.disk_number).collect();
                match matches.as_slice() {
                    [disk_num] => Ok((*disk_num, is_sys(*disk_num))),
                    [] => bail!("no physical disk matched selector {selector:?}"),
                    many => bail!("disk selector {selector:?} matched multiple disks: {many:?}"),
                }
            }
        }
    }

    struct DeviceSlice {
        device_path: String,
        handle: OwnedHandle,
        base_offset: u64,
        length_bytes: u64,
        sector: usize,
        io_buf: PageAlignedBuf,
        cancel: Arc<AtomicBool>,
    }

    impl DeviceSlice {
        fn read_at(&mut self, mut offset: u64, mut dst: &mut [u8]) -> strata_blockio::Result<()> {
            let end = offset
                .checked_add(dst.len() as u64)
                .ok_or_else(|| strata_blockio::Error::InvalidGeometry("partition read offset overflow".into()))?;
            if end > self.length_bytes {
                return Err(strata_blockio::Error::InvalidGeometry(format!(
                    "partition read {offset}..{end} exceeds length {} on {}",
                    self.length_bytes, self.device_path
                )));
            }
            if !offset.is_multiple_of(self.sector as u64) {
                return Err(strata_blockio::Error::InvalidGeometry(format!(
                    "unaligned read offset {offset} for {}-byte sector on {}",
                    self.sector, self.device_path
                )));
            }

            let max_chunk = (self.io_buf.len() / self.sector) * self.sector;
            while !dst.is_empty() {
                if self.cancel.load(Ordering::Acquire) {
                    return Err(strata_blockio::Error::Io(std::io::Error::other("disk backup cancelled")));
                }
                let want = dst.len().min(max_chunk);
                let aligned = want.next_multiple_of(self.sector);
                let phys_off = self
                    .base_offset
                    .checked_add(offset)
                    .ok_or_else(|| strata_blockio::Error::InvalidGeometry("disk offset overflow".into()))?;
                let got = read_aligned(&self.handle, &self.device_path, phys_off, &mut self.io_buf, aligned)
                    .map_err(|e| strata_blockio::Error::Io(std::io::Error::other(format!("{e:#}"))))?;
                if got < want {
                    return Err(strata_blockio::Error::Io(std::io::Error::other(format!(
                        "short raw read on {} at offset {phys_off}: got {got} of {want} bytes",
                        self.device_path
                    ))));
                }
                dst[..want].copy_from_slice(&self.io_buf.as_slice()[..want]);
                offset += want as u64;
                dst = &mut dst[want..];
            }
            Ok(())
        }
    }

    enum LockedVolumeOpenError {
        Fallback(anyhow::Error),
        Fatal(anyhow::Error),
    }

    struct LockedVolumeSliceReader {
        slice: DeviceSlice,
        locked: bool,
    }

    impl LockedVolumeSliceReader {
        fn open(volume_guid: &str, expected_len: u64, cancel: Arc<AtomicBool>) -> Result<Self, LockedVolumeOpenError> {
            let device_path = volume_guid.trim_end_matches('\\').to_string();
            let handle =
                open_device(&device_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_FLAG_NO_BUFFERING)
                    .map_err(LockedVolumeOpenError::Fallback)?;
            match ioctl_no_data(&handle, FSCTL_ALLOW_EXTENDED_DASD_IO, None) {
                Ok(()) | Err(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => {}
                Err(err) => {
                    log::debug!("FSCTL_ALLOW_EXTENDED_DASD_IO({device_path}) returned win32 error {err}; continuing");
                }
            }

            let mut locked = false;
            let mut last_err = 0u32;
            for attempt in 0..=VOL_LOCK_RETRIES {
                if cancel.load(Ordering::Acquire) {
                    return Err(LockedVolumeOpenError::Fatal(anyhow::anyhow!("disk backup cancelled")));
                }
                match ioctl_no_data(&handle, FSCTL_LOCK_VOLUME, None) {
                    Ok(()) => {
                        locked = true;
                        break;
                    }
                    Err(e @ (ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION))
                        if attempt < VOL_LOCK_RETRIES =>
                    {
                        last_err = e;
                        sleep_cancellable(VOL_LOCK_RETRY_WAIT, Some(&cancel)).map_err(LockedVolumeOpenError::Fatal)?;
                    }
                    Err(e) => {
                        return Err(LockedVolumeOpenError::Fallback(anyhow::anyhow!(
                            "FSCTL_LOCK_VOLUME({device_path}) failed (win32 error {e})"
                        )));
                    }
                }
            }
            if !locked {
                return Err(LockedVolumeOpenError::Fallback(anyhow::anyhow!(
                    "FSCTL_LOCK_VOLUME({device_path}) failed after retries (win32 error {last_err})"
                )));
            }

            // Wrap in `Self` before length verification so `Drop` always unlocks on any error.
            let io_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES)
                .context("allocating volume reader I/O buffer")
                .map_err(LockedVolumeOpenError::Fatal)?;
            let sector = query_sector_size(&handle, None) as usize;
            let reader = Self {
                slice: DeviceSlice {
                    device_path,
                    handle,
                    base_offset: 0,
                    length_bytes: expected_len,
                    sector,
                    io_buf,
                    cancel,
                },
                locked: true,
            };
            let actual_len = query_disk_length(&reader.slice.handle, None, &reader.slice.device_path)
                .map_err(LockedVolumeOpenError::Fatal)?;
            if actual_len != expected_len {
                return Err(LockedVolumeOpenError::Fatal(anyhow::anyhow!(
                    "volume {} length {actual_len} != layout partition length {expected_len}",
                    reader.slice.device_path
                )));
            }
            Ok(reader)
        }
    }

    impl Drop for LockedVolumeSliceReader {
        fn drop(&mut self) {
            if self.locked {
                let _ = ioctl_no_data(&self.slice.handle, FSCTL_UNLOCK_VOLUME, None);
                self.locked = false;
            }
        }
    }

    impl ResyncSource for LockedVolumeSliceReader {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            self.slice.read_at(offset, buf)
        }
    }

    struct RawDiskSliceReader(DeviceSlice);

    impl RawDiskSliceReader {
        fn open(
            disk_number: u32,
            start_offset: u64,
            length_bytes: u64,
            cancel: Arc<AtomicBool>,
        ) -> anyhow::Result<Self> {
            let device_path = format!(r"\\.\PhysicalDrive{disk_number}");
            let handle = open_device(&device_path, GENERIC_READ, FILE_SHARE_ALL, FILE_FLAG_NO_BUFFERING)?;
            let disk_len = query_disk_length(&handle, None, &device_path)?;
            let sector = query_sector_size(&handle, None) as usize;
            ensure!(
                start_offset.is_multiple_of(sector as u64),
                "partition start_offset {start_offset} not aligned to {sector}-byte sector on {device_path}"
            );
            let end = start_offset.checked_add(length_bytes).context("partition slice end overflow")?;
            ensure!(end <= disk_len, "partition slice {start_offset}..{end} exceeds {device_path} size {disk_len}");
            let io_buf = PageAlignedBuf::new(MAX_EXTENT_BYTES).context("allocating raw disk reader I/O buffer")?;
            Ok(Self(DeviceSlice {
                device_path,
                handle,
                base_offset: start_offset,
                length_bytes,
                sector,
                io_buf,
                cancel,
            }))
        }
    }

    impl ResyncSource for RawDiskSliceReader {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            self.0.read_at(offset, buf)
        }
    }

    enum DiskPartReader {
        Vss(OwnedCancellableSource<iocp_reader::IocpVolumeReader>),
        LockedVolume(LockedVolumeSliceReader),
        RawDisk(RawDiskSliceReader),
    }

    impl ResyncSource for DiskPartReader {
        fn is_zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<bool> {
            match self {
                DiskPartReader::Vss(r) => r.is_zero_range(offset, len),
                DiskPartReader::LockedVolume(_) | DiskPartReader::RawDisk(_) => Ok(false),
            }
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            match self {
                DiskPartReader::Vss(r) => r.read_at(offset, buf),
                DiskPartReader::LockedVolume(r) => r.read_at(offset, buf),
                DiskPartReader::RawDisk(r) => r.read_at(offset, buf),
            }
        }
    }

    enum PreparedPartSource {
        Vss(iocp_reader::OpenedVolumeLayout),
        VolumeLockOrRaw { volume_guid: String, disk_number: u32, start_offset: u64, length_bytes: u64 },
        RawDiskSlice { disk_number: u32, start_offset: u64, length_bytes: u64 },
    }

    pub struct PreparedDiskBackup {
        source_name: String,
        layout: DiskLayout,
        interval_secs: Option<u64>,
        plans: Vec<PlannedPartitionBackup>,
        sources: BTreeMap<String, PreparedPartSource>,
        cancel: Arc<AtomicBool>,
    }

    impl PreparedDiskBackup {
        pub fn execute<C, D>(
            mut self,
            session: &mut NetSession<C, D>,
            checkpoint_bytes: u64,
            progress: Option<ProgressCallback<'_>>,
        ) -> anyhow::Result<BlockBackupOutcome>
        where
            C: Read + Write,
            D: Read + Write,
        {
            let cancel = self.cancel;
            run_planned_disk_backup(
                session,
                &self.source_name,
                &self.layout,
                self.interval_secs,
                self.plans,
                checkpoint_bytes,
                progress,
                move |part_name, read_mask, reader_exclusions| {
                    let src = self
                        .sources
                        .remove(part_name)
                        .with_context(|| format!("missing prepared reader for partition {part_name:?}"))?;
                    match src {
                        PreparedPartSource::Vss(layout) => {
                            let reader =
                                iocp_reader::IocpVolumeReader::open_from_layout(layout, read_mask, reader_exclusions)?;
                            Ok(DiskPartReader::Vss(OwnedCancellableSource {
                                inner: reader,
                                cancel: Arc::clone(&cancel),
                            }))
                        }
                        PreparedPartSource::VolumeLockOrRaw {
                            volume_guid,
                            disk_number,
                            start_offset,
                            length_bytes,
                        } => match LockedVolumeSliceReader::open(&volume_guid, length_bytes, Arc::clone(&cancel)) {
                            Ok(r) => Ok(DiskPartReader::LockedVolume(r)),
                            Err(LockedVolumeOpenError::Fatal(e)) => Err(e),
                            Err(LockedVolumeOpenError::Fallback(e)) => {
                                if cancel.load(Ordering::Acquire) {
                                    return Err(e);
                                }
                                log::warn!(
                                    "partition {part_name}: locked volume open/lock failed ({e:#}); falling back to raw physical disk read"
                                );
                                Ok(DiskPartReader::RawDisk(RawDiskSliceReader::open(
                                    disk_number,
                                    start_offset,
                                    length_bytes,
                                    Arc::clone(&cancel),
                                )?))
                            }
                        },
                        PreparedPartSource::RawDiskSlice { disk_number, start_offset, length_bytes } => {
                            Ok(DiskPartReader::RawDisk(RawDiskSliceReader::open(
                                disk_number,
                                start_offset,
                                length_bytes,
                                Arc::clone(&cancel),
                            )?))
                        }
                    }
                },
            )
        }
    }

    fn is_vss_cbt_filesystem(fs: Option<&str>) -> bool {
        fs.is_some_and(|f| f.eq_ignore_ascii_case("NTFS") || f.eq_ignore_ascii_case("ReFS"))
    }

    pub fn backup_disk_source(
        cfg: &SvcConfig,
        source_name: &str,
        cbt_hub: &VolumeCbtHub,
        prev_partition_cbt: BTreeMap<String, PersistedCbtState>,
        seed: &Ed25519Seed,
        cancel: &Arc<AtomicBool>,
        progress: Option<ProgressCallback<'_>>,
    ) -> anyhow::Result<BlockBackupOutcome> {
        let server_pubkey = cfg.server_pubkey()?;
        let auth = ClientAuth::Seed(seed.clone());
        backup_disk_source_with(cfg, source_name, cbt_hub, prev_partition_cbt, cancel, progress, |prepared| {
            crate::win::appcontainer::with_net_session(
                &cfg.server,
                server_pubkey,
                &cfg.name,
                cfg.compression,
                &auth,
                Arc::clone(cancel),
                |session| prepared.execute(session, DEFAULT_CHECKPOINT_BYTES, progress),
            )
        })
    }

    pub fn backup_disk_source_with<F>(
        cfg: &SvcConfig,
        source_name: &str,
        cbt_hub: &VolumeCbtHub,
        prev_partition_cbt: BTreeMap<String, PersistedCbtState>,
        cancel: &Arc<AtomicBool>,
        progress: Option<ProgressCallback<'_>>,
        run_transfer: F,
    ) -> anyhow::Result<BlockBackupOutcome>
    where
        F: FnOnce(PreparedDiskBackup) -> anyhow::Result<BlockBackupOutcome>,
    {
        let check_cancel = || -> anyhow::Result<()> {
            if cancel.load(Ordering::Acquire) {
                bail!("disk backup cancelled");
            }
            Ok(())
        };

        check_cancel()?;
        emit_phase(progress, BackupPhase::Preparing, 0, 0, None);
        let src = cfg.source(source_name)?;
        let selector = match src.target()? {
            SourceTarget::Disk(d) => d,
            SourceTarget::Volume(_) => bail!("source {source_name:?} is a volume source; use backup_volume_source"),
            SourceTarget::File(_) => bail!("source {source_name:?} is a file source; use backup_file_source"),
        };
        let block_size = src.resolved_block_size();
        let interval_secs = Some(src.effective_interval_secs()?);

        enable_privileges()?;
        check_cancel()?;

        let (disk_num, is_system_disk) = resolve_disk_selector(selector)
            .with_context(|| format!("resolving disk selector {selector:?} for {source_name}"))?;
        let probed = probe_disk_layout(disk_num, is_system_disk)
            .with_context(|| format!("probing PhysicalDrive{disk_num} layout for {source_name}"))?;
        refusals::check_disk(disk_num, is_system_disk, &probed)
            .with_context(|| format!("refusal check failed for disk source {source_name}"))?;

        check_cancel()?;
        let total_part_bytes: u64 = probed
            .layout
            .partitions
            .iter()
            .filter(|p| p.role.has_backup_data())
            .map(|p| p.length_bytes)
            .fold(0u64, u64::saturating_add);
        let mut cbt_targets: Vec<(&str, &str)> = Vec::new();
        let mut vss_guids: Vec<&str> = Vec::new();
        let mut optional_vss_guids: BTreeSet<String> = BTreeSet::new();
        for part in probed.layout.partitions.iter().filter(|p| p.role.has_backup_data()) {
            if let Some(vol_guid) = part.backup_volume_guid.as_deref()
                && (is_vss_cbt_filesystem(part.filesystem.as_deref()) || part.role == PartitionRole::WindowsOs)
            {
                cbt_targets.push((part.part_name.as_str(), vol_guid));
                vss_guids.push(vol_guid);
                if part.role == PartitionRole::WinRe {
                    optional_vss_guids.insert(vol_guid.to_string());
                }
            }
        }

        // Acquire per-volume capture locks in sorted canonical key order for ONLY the short
        // `ARM -> VssSnapshot::create_set -> FREEZE -> READ_BITMAP -> ACK_COMMIT` critical section.
        let (vss_snap, part_leases, cbt_boot_id) = if vss_guids.is_empty() {
            (None, BTreeMap::new(), None)
        } else {
            emit_phase(progress, BackupPhase::Snapshotting, 0, total_part_bytes, None);
            let (snap, leases, boot_id) =
                capture_disk_with_hub(cbt_hub, source_name, &cbt_targets, &prev_partition_cbt, || {
                    let snap = vss::VssSnapshot::create_set(&vss_guids, &optional_vss_guids, cancel)?;
                    let snapshotted_parts: BTreeSet<String> = cbt_targets
                        .iter()
                        .filter(|(_, vol_guid)| snap.device_object_for(vol_guid).is_some())
                        .map(|(part_name, _)| (*part_name).to_string())
                        .collect();
                    Ok((snap, snapshotted_parts))
                })?;
            (Some(snap), leases, boot_id)
        };

        check_cancel()?;
        let mut plans = Vec::with_capacity(probed.layout.partitions.len());
        let mut sources = BTreeMap::new();

        for part in probed.layout.partitions.iter().filter(|p| p.role.has_backup_data()) {
            check_cancel()?;
            emit_phase(progress, BackupPhase::Scanning, 0, total_part_bytes, Some(&part.part_name));
            let geometry = BlockGeometry { size_bytes: part.length_bytes, block_size };
            let n_blocks = block_count(part.length_bytes, block_size);

            if let Some(vol_guid) = part.backup_volume_guid.as_deref()
                && let Some(snap_dev) = vss_snap.as_ref().and_then(|s| s.device_object_for(vol_guid))
            {
                let mut vol_layout = iocp_reader::query_volume_layout(snap_dev, block_size)
                    .with_context(|| format!("querying VSS volume layout for partition {}", part.part_name))?;
                let geom = vol_layout.geometry();
                ensure!(
                    geom.logical_size == part.length_bytes,
                    "partition {} VSS volume size {} != layout partition length {}",
                    part.part_name,
                    geom.logical_size,
                    part.length_bytes
                );
                let drive_letter =
                    probed.volumes.iter().find(|v| v.volume_guid.eq_ignore_ascii_case(vol_guid)).and_then(|v| {
                        v.mount_points
                            .iter()
                            .find_map(|mp| normalize_volume(mp).ok().and_then(|n| volume_drive_letter(&n)))
                    });
                let exclusions = if geom.is_ntfs {
                    exclusions_win::collect_volume_exclusions(
                        snap_dev,
                        vol_guid,
                        drive_letter,
                        geom.bytes_per_cluster,
                        geom.logical_size,
                        &src.exclude_globs,
                        cancel,
                    )?
                } else {
                    ExclusionSet::empty()
                };
                let allocated = vol_layout.take_allocated_mask().context("volume layout missing allocated mask")?;
                let lease = part_leases.get(&part.part_name);
                let change_map = match lease.and_then(|l| l.dirty_mask_scaled(geom.logical_size, block_size)) {
                    Some(dirty_blocks) => {
                        ChangeMap { dirty_blocks, allocated_blocks: Some(allocated), full_resync: false }
                    }
                    None => {
                        if let Some(l) = lease
                            && !l.full_resync()
                            && l.volume_size_bytes() != geom.logical_size
                        {
                            log::warn!(
                                "partition {}: volume size changed ({} -> {}); falling back to full resync",
                                part.part_name,
                                l.volume_size_bytes(),
                                geom.logical_size
                            );
                        }
                        ChangeMap { dirty_blocks: allocated, allocated_blocks: None, full_resync: true }
                    }
                };
                let expected_cbt =
                    if change_map.full_resync { None } else { prev_partition_cbt.get(&part.part_name).cloned() };

                plans.push(PlannedPartitionBackup {
                    part_name: part.part_name.clone(),
                    geometry,
                    change_map,
                    exclusions,
                    expected_cbt,
                });
                sources.insert(part.part_name.clone(), PreparedPartSource::Vss(vol_layout));
            } else {
                ensure!(
                    !(probed.layout.was_dynamic_system_disk && part.role == PartitionRole::WindowsOs),
                    "dynamic system disk OS partition {} cannot fall back to raw physical disk read",
                    part.part_name
                );
                let part_src = match part.backup_volume_guid.as_deref() {
                    Some(vol_guid) if !matches!(part.role, PartitionRole::Msr | PartitionRole::RawOther) => {
                        PreparedPartSource::VolumeLockOrRaw {
                            volume_guid: vol_guid.to_string(),
                            disk_number: disk_num,
                            start_offset: part.start_offset,
                            length_bytes: part.length_bytes,
                        }
                    }
                    _ => PreparedPartSource::RawDiskSlice {
                        disk_number: disk_num,
                        start_offset: part.start_offset,
                        length_bytes: part.length_bytes,
                    },
                };
                plans.push(PlannedPartitionBackup {
                    part_name: part.part_name.clone(),
                    geometry,
                    change_map: ChangeMap {
                        dirty_blocks: BlockMask::all_set(n_blocks),
                        allocated_blocks: None,
                        full_resync: true,
                    },
                    exclusions: ExclusionSet::empty(),
                    expected_cbt: None,
                });
                sources.insert(part.part_name.clone(), part_src);
            }
        }

        let prepared = PreparedDiskBackup {
            source_name: source_name.to_string(),
            layout: probed.layout,
            interval_secs,
            plans,
            sources,
            cancel: Arc::clone(cancel),
        };
        let mut outcome = run_transfer(prepared)?;

        let mut committed_cbt = BTreeMap::new();
        for (part_name, lease) in part_leases {
            if let Some(cbt) = lease.commit(outcome.server_gen, &outcome.snapshot) {
                committed_cbt.insert(part_name, cbt);
            }
        }
        outcome.partition_cbt = committed_cbt;
        outcome.last_boot_id = cbt_boot_id;

        if let Some(snapshot) = vss_snap
            && let Err(e) = snapshot.complete()
        {
            log::warn!("post-commit VSS completion warning for {source_name}: {e:#}");
        }
        Ok(outcome)
    }
}

#[cfg(windows)]
pub use win_disk_backup::{PreparedDiskBackup, backup_disk_source, backup_disk_source_with, resolve_disk_selector};

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind, Read, Write};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use strata_blockio::hash::{HASH_ZERO, block_count, block_len};
    use strata_blockio::pipe::{ReadOp, WriteOp};
    use strata_blockio::resync::ResyncSource;
    use strata_blockio::store::BlockStore;
    use strata_proto::crypto::{Ed25519Seed, Role, TlsEkm};
    use strata_proto::msg::{BlockGeometry, ErrorCode};
    use strata_proto::session::Compression;

    use super::{ClientAuth, NetSession, run_planned_block_backup};
    use crate::bitmap::BlockMask;
    use crate::daemon::MemoryPipeEnd;
    use crate::exclusions::ExclusionSet;
    use crate::ipc::{BackupPhase, BackupProgress, HASH_CHUNK_MAX, WReq, WResp, recv_msg, send_msg};
    use crate::restore::{FileRestoreTarget, run_block_restore};
    use crate::tracker::{ChangeMap, PersistedCbtState};

    fn cbt_cursor_for(server_gen: u64, head_snapshot: Option<&str>) -> PersistedCbtState {
        PersistedCbtState {
            boot_id: [0x11; 16],
            continuity_id: [0x22; 16],
            server_gen,
            head_snapshot: head_snapshot.map(str::to_string),
            next_epoch_id: 2,
        }
    }

    struct FailWritePipe(ErrorKind);

    impl Read for FailWritePipe {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for FailWritePipe {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "data pipe failed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn data_pipe_write_error_recovers_structured_server_error() {
        for kind in [ErrorKind::BrokenPipe, ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted] {
            let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(4096);
            let child = std::thread::spawn(move || {
                assert!(matches!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::Init { .. })));
                send_msg(&mut c_ctl, &WResp::SignAuth { tls_ekm: TlsEkm([0x11; 32]), nonce: [0x22; 32] }).unwrap();
                assert!(matches!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::AuthSignature { .. })));
                send_msg(&mut c_ctl, &WResp::AuthOk { role: Role::ReadWrite }).unwrap();
                assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::StartBlockWrite));
                send_msg(&mut c_ctl, &WResp::Ok).unwrap();
                assert_eq!(
                    recv_msg::<_, WReq>(&mut c_ctl).unwrap(),
                    Some(WReq::HashRange { source: None, snapshot: None, level: 0, start_index: 0, count: 0 })
                );
                send_msg(&mut c_ctl, &WResp::error(ErrorCode::Validation, "block 3 hash mismatch")).unwrap();
            });

            let seed = Ed25519Seed::generate();
            let spk = Ed25519Seed::generate().public_key();
            let mut sess = NetSession::connect(
                p_ctl,
                FailWritePipe(kind),
                "127.0.0.1:7420",
                spk,
                "win11",
                Compression::Fast,
                &ClientAuth::Seed(seed),
            )
            .unwrap();
            sess.start_block_write().unwrap();

            let err = sess.write_extent(0, &[0u8; 4096], &[[0u8; 16]]).unwrap_err();
            assert!(
                matches!(&err, strata_blockio::Error::Transport(m) if m.contains("Validation") && m.contains("block 3 hash mismatch")),
                "kind={kind:?}: unexpected err {err:?}"
            );
            drop(sess);
            child.join().unwrap();
        }
    }

    #[test]
    fn net_child_count_zero_hash_range_probe_recovers_async_server_error() {
        use std::net::TcpListener;
        use strata_proto::crypto::{client_auth_message, random32};
        use strata_proto::hs::server_handshake;
        use strata_proto::msg::{Msg, PROTOCOL_VERSION};

        let srv_seed = Ed25519Seed::generate();
        let srv_pk = srv_seed.public_key();
        let cli_seed = Ed25519Seed::generate();
        let cli_pk = cli_seed.public_key();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let nonce = random32();
            let sign_seed = srv_seed.clone();
            let mut authed = server_handshake(
                tcp,
                srv_pk,
                move |payload| Ok(sign_seed.sign(payload)),
                || Ok(nonce),
                move |_ver, _client, ekm, pk, sig| {
                    let msg = client_auth_message(&srv_pk, &ekm, &nonce);
                    assert_eq!(pk, cli_pk.0);
                    cli_pk.verify(msg.as_slice(), &sig).unwrap();
                    Ok(Ok((PROTOCOL_VERSION, Role::ReadWrite)))
                },
                Compression::Off,
                1,
                None,
            )
            .unwrap()
            .unwrap();

            assert!(matches!(authed.session.reader.recv().unwrap(), Msg::BeginBackup { .. }));
            authed
                .session
                .writer
                .send_now(&Msg::Ready { server_gen: 0, head: None, in_progress: false, resume: None })
                .unwrap();

            assert!(matches!(authed.session.reader.recv().unwrap(), Msg::HashRange { count: 0, .. }));
            authed
                .session
                .writer
                .send_now(&Msg::Error { code: ErrorCode::Validation, message: "async server hash mismatch".into() })
                .unwrap();
            let _ = authed.session.close();
        });

        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (unused_data, mut c_data) = MemoryPipeEnd::pair(64 * 1024);
        let net_child = std::thread::spawn(move || crate::net_child::run_net_child(&mut c_ctl, &mut c_data));

        let mut sess = NetSession::connect(
            p_ctl,
            FailWritePipe(ErrorKind::BrokenPipe),
            &addr,
            srv_pk,
            "win11",
            Compression::Off,
            &ClientAuth::Seed(cli_seed),
        )
        .unwrap();
        let geom = BlockGeometry { size_bytes: 65_536, block_size: 65_536 };
        assert_eq!(sess.begin_block_backup("data", geom, None).unwrap(), (0, None, false));
        sess.start_block_write().unwrap();

        let err = sess.write_extent(0, &[0xAB; 65_536], &[[0x11; 16]]).unwrap_err();
        assert!(
            matches!(&err, strata_blockio::Error::Transport(m) if m.contains("Validation") && m.contains("async server hash mismatch")),
            "expected structured server error from count==0 probe, got {err:?}"
        );

        drop(sess);
        drop(unused_data);
        net_child.join().unwrap().unwrap();
        server.join().unwrap();
    }

    struct CountingMaskedSource<'a> {
        image: &'a [u8],
        block_size: u32,
        read_mask: BlockMask,
        exclusions: ExclusionSet,
        blocks_read: Arc<std::sync::Mutex<Vec<u64>>>,
    }

    impl ResyncSource for CountingMaskedSource<'_> {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            let bs = u64::from(self.block_size);
            let logical_size = self.image.len() as u64;
            let first = offset / bs;
            let last = (offset + buf.len() as u64 - 1) / bs;
            let mut log = self.blocks_read.lock().unwrap();
            for b in first..=last {
                log.push(b);
            }
            drop(log);

            buf.fill(0);
            for b in first..=last {
                if !self.read_mask.get(b) {
                    continue;
                }
                let blk_start = b * bs;
                let blk_end = blk_start.saturating_add(bs).min(logical_size);
                let ov_start = blk_start.max(offset);
                let ov_end = blk_end.min(offset + buf.len() as u64);
                let dst_off = (ov_start - offset) as usize;
                let len = (ov_end - ov_start) as usize;
                let dst = &mut buf[dst_off..dst_off + len];
                dst.copy_from_slice(&self.image[ov_start as usize..ov_end as usize]);
                self.exclusions.mask_range(ov_start, dst);
            }
            Ok(())
        }
    }

    fn run_fake_block_server(
        mut ctl: MemoryPipeEnd,
        mut data: MemoryPipeEnd,
        store_dir: PathBuf,
        force_in_progress: Arc<AtomicBool>,
        force_head_override: Arc<std::sync::Mutex<Option<String>>>,
        abort_count: Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let mut store: Option<BlockStore> = None;
        let mut server_gen = 0u64;
        let mut head_snapshot: Option<String> = None;

        while let Some(req) = recv_msg::<_, WReq>(&mut ctl).unwrap() {
            match req {
                WReq::Init { .. } => {
                    send_msg(&mut ctl, &WResp::SignAuth { tls_ekm: TlsEkm([0x11; 32]), nonce: [0x22; 32] }).unwrap();
                }
                WReq::AuthSignature { .. } => {
                    send_msg(&mut ctl, &WResp::AuthOk { role: Role::ReadWrite }).unwrap();
                }
                WReq::BeginBlockBackup { geometry, .. } => {
                    let s = match store.take() {
                        Some(mut existing) => {
                            if existing.logical_size() != geometry.size_bytes {
                                existing.resize(geometry.size_bytes).unwrap();
                            }
                            existing
                        }
                        None => {
                            BlockStore::open_path(&store_dir, false, Some((geometry.size_bytes, geometry.block_size)))
                                .unwrap()
                        }
                    };
                    store = Some(s);
                    let in_progress = force_in_progress.swap(false, Ordering::AcqRel);
                    let reported_head = force_head_override.lock().unwrap().take().or_else(|| head_snapshot.clone());
                    send_msg(&mut ctl, &WResp::BlockReady { server_gen, head_snapshot: reported_head, in_progress })
                        .unwrap();
                }
                WReq::StartBlockWrite => {
                    send_msg(&mut ctl, &WResp::Ok).unwrap();
                }
                WReq::Abort => {
                    abort_count.fetch_add(1, Ordering::AcqRel);
                    send_msg(&mut ctl, &WResp::Ok).unwrap();
                }
                WReq::HashRange { level, start_index, count, .. } => {
                    let hashes = store.as_mut().unwrap().read_hash_range(level, start_index, count).unwrap();
                    for chunk in hashes.chunks(HASH_CHUNK_MAX) {
                        send_msg(&mut ctl, &WResp::HashChunk { hashes: chunk.to_vec() }).unwrap();
                    }
                    send_msg(&mut ctl, &WResp::ListEnd).unwrap();
                }
                WReq::BlockCheckpoint { seq } => {
                    let s = store.as_mut().unwrap();
                    loop {
                        match WriteOp::read_from(&mut data).unwrap().expect("WriteOp before Checkpoint") {
                            WriteOp::Extent { offset, hashes, data } => s.write_extent(offset, &data, &hashes).unwrap(),
                            WriteOp::Discard { offset, len } => s.discard(offset, len).unwrap(),
                            WriteOp::Checkpoint { seq: got } => {
                                assert_eq!(got, seq);
                                s.checkpoint().unwrap();
                                break;
                            }
                            WriteOp::Finish => panic!("unexpected Finish before Checkpoint"),
                        }
                    }
                    send_msg(&mut ctl, &WResp::CheckpointAck { seq }).unwrap();
                }
                WReq::BlockCommit { generation, .. } => {
                    let s = store.as_mut().unwrap();
                    loop {
                        match WriteOp::read_from(&mut data).unwrap().expect("WriteOp before Finish") {
                            WriteOp::Extent { offset, hashes, data } => s.write_extent(offset, &data, &hashes).unwrap(),
                            WriteOp::Discard { offset, len } => s.discard(offset, len).unwrap(),
                            WriteOp::Checkpoint { .. } => s.checkpoint().unwrap(),
                            WriteOp::Finish => {
                                s.checkpoint().unwrap();
                                break;
                            }
                        }
                    }
                    server_gen = generation;
                    let snap = format!("strata-test-g{generation}");
                    head_snapshot = Some(snap.clone());
                    send_msg(&mut ctl, &WResp::Committed { snapshot: snap }).unwrap();
                }
                WReq::BeginBlockRestore { .. } => {
                    let s = store.as_mut().unwrap();
                    let size_bytes = s.logical_size();
                    let bs = s.block_size();
                    send_msg(&mut ctl, &WResp::BlockRestoreReady { size_bytes, block_size: bs }).unwrap();
                    let mut buf = Vec::new();
                    for b in 0..block_count(size_bytes, bs) {
                        let off = b * u64::from(bs);
                        let h = s.read_block(b, &mut buf).unwrap();
                        if h == HASH_ZERO {
                            ReadOp::Discard { offset: off, len: block_len(size_bytes, bs, b) as u64 }
                                .write_to(&mut data)
                                .unwrap();
                        } else {
                            ReadOp::Extent { offset: off, hashes: vec![h], data: buf.clone() }
                                .write_to(&mut data)
                                .unwrap();
                        }
                    }
                    ReadOp::Done.write_to(&mut data).unwrap();
                    data.flush().unwrap();
                    send_msg(&mut ctl, &WResp::Restored).unwrap();
                }
                other => panic!("unexpected WReq in test server: {other:?}"),
            }
        }
    }

    fn expected_masked_image(
        image: &[u8],
        allocated: &BlockMask,
        exclusions: &ExclusionSet,
        block_size: u32,
    ) -> Vec<u8> {
        let mut out = vec![0u8; image.len()];
        let logical_size = image.len() as u64;
        let bs = u64::from(block_size);
        for b in 0..block_count(logical_size, block_size) {
            if !allocated.get(b) {
                continue;
            }
            let start = (b * bs) as usize;
            let end = start + block_len(logical_size, block_size, b);
            out[start..end].copy_from_slice(&image[start..end]);
            exclusions.mask_range(b * bs, &mut out[start..end]);
        }
        out
    }

    #[test]
    fn live_cbt_baseline_incremental_trim_exclusions_fallback_and_restore() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let tmp = std::env::temp_dir().join(format!("strata-cbt-e2e-{}", hex::encode(rnd)));
        let store_dir = tmp.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();

        let bs = 65_536u32;
        let bs_u = bs as usize;
        // 20 full 64 KiB blocks + 1234-byte unaligned tail (21 blocks total).
        let logical_size = 20 * u64::from(bs) + 1_234;
        let n_blocks = block_count(logical_size, bs);
        let geom = BlockGeometry { size_bytes: logical_size, block_size: bs };

        let mut image = vec![0u8; logical_size as usize];
        for b in 0..n_blocks as usize {
            let s = b * bs_u;
            let e = (s + bs_u).min(image.len());
            if matches!(b, 0 | 1 | 4 | 5 | 6 | 7 | 8 | 12 | 20) {
                image[s..e].fill((b as u8) + 0x20);
            }
        }
        let mut allocated = BlockMask::empty(n_blocks);
        for b in [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 20] {
            allocated.set(b);
        }
        // Block 6 is FullSkip excluded; block 7 has a Partial excluded slice (4K..12K);
        // block 8 has a Partial excluded slice (0..4K) used to test masking down to all-zeros (Discard).
        let exclusions = ExclusionSet::from_ranges(
            [
                (6 * u64::from(bs))..(7 * u64::from(bs)),
                (7 * u64::from(bs) + 4_096)..(7 * u64::from(bs) + 12_288),
                (8 * u64::from(bs))..(8 * u64::from(bs) + 4_096),
            ],
            logical_size,
        );

        let force_in_progress = Arc::new(AtomicBool::new(false));
        let force_head_override = Arc::new(std::sync::Mutex::new(None::<String>));
        let abort_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (p_ctl, c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (p_data, c_data) = MemoryPipeEnd::pair(4 * 1024 * 1024);
        let server_flag = Arc::clone(&force_in_progress);
        let server_head = Arc::clone(&force_head_override);
        let server_aborts = Arc::clone(&abort_count);
        let server_dir = store_dir.clone();
        let server = std::thread::spawn(move || {
            run_fake_block_server(c_ctl, c_data, server_dir, server_flag, server_head, server_aborts)
        });

        let seed = Ed25519Seed::generate();
        let spk = Ed25519Seed::generate().public_key();
        let mut sess = NetSession::connect(
            p_ctl,
            p_data,
            "127.0.0.1:7420",
            spk,
            "win11",
            Compression::Off,
            &ClientAuth::Seed(seed),
        )
        .unwrap();

        // 0. Reader open failure after `BeginBlockBackup` must send `Abort` to clear server lock.
        let err = run_planned_block_backup::<_, _, CountingMaskedSource<'_>, _>(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: allocated.clone(), allocated_blocks: None, full_resync: true },
            exclusions.clone(),
            None,
            128 * 1024,
            None,
            |_mask, _excl| anyhow::bail!("simulated reader open failure"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated reader open failure"));
        assert_eq!(abort_count.load(Ordering::Acquire), 1);

        // 1. Baseline resync (gen 1).
        let reads1 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let events1 = std::sync::Mutex::new(Vec::new());
        let cb1 = |p: crate::ipc::BackupProgress| events1.lock().unwrap().push(p);
        let out1 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: allocated.clone(), allocated_blocks: None, full_resync: true },
            exclusions.clone(),
            None,
            128 * 1024,
            Some(&cb1),
            |mask, excl| {
                Ok(CountingMaskedSource {
                    image: &image,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: Arc::clone(&reads1),
                })
            },
        )
        .unwrap();
        assert!(!out1.used_cbt);
        assert_eq!(out1.server_gen, 1);
        let ev1 = events1.into_inner().unwrap();
        assert!(ev1.iter().any(|p| p.phase == crate::ipc::BackupPhase::Uploading));
        let last1 = ev1.last().unwrap();
        assert_eq!(last1.phase, crate::ipc::BackupPhase::Committing);
        assert_eq!(last1.bytes_done, geom.size_bytes);
        assert_eq!(last1.bytes_total, geom.size_bytes);
        assert_eq!(last1.blocks_sent, out1.stats.blocks_sent);

        // 2. Incremental CBT (gen 2):
        //    - blocks 2, 3: newly written non-zero (coalesced Extent)
        //    - block 4: allocated, overwritten with zeros (Discard after read)
        //    - block 5: freed/TRIMmed (!allocated -> Discard with ZERO reads)
        //    - block 6: dirty FullSkip excluded (Discard with ZERO reads)
        //    - block 7: mutated with Partial exclusion slice (4K..12K zeroed, rest preserved)
        //    - block 8: non-zero ONLY inside Partial exclusion slice 0..4K -> masked to all-zeros (Discard)
        image[2 * bs_u..3 * bs_u].fill(0xAA);
        image[3 * bs_u..4 * bs_u].fill(0xBB);
        image[4 * bs_u..5 * bs_u].fill(0x00);
        allocated.clear(5);
        image[7 * bs_u..8 * bs_u].fill(0xCC);
        image[8 * bs_u..9 * bs_u].fill(0x00);
        image[8 * bs_u..8 * bs_u + 4_096].fill(0x99);
        let mut dirty2 = BlockMask::empty(n_blocks);
        for b in [2, 3, 4, 5, 6, 7, 8] {
            dirty2.set(b);
        }

        let reads2 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_mask2 = Arc::new(std::sync::Mutex::new(None::<BlockMask>));
        let seen_mask2_ref = Arc::clone(&seen_mask2);
        let expected1 = cbt_cursor_for(out1.server_gen, Some(&out1.snapshot));
        let events2 = std::sync::Mutex::new(Vec::new());
        let cb2 = |p: crate::ipc::BackupProgress| events2.lock().unwrap().push(p);
        let out2 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: dirty2.clone(), allocated_blocks: Some(allocated.clone()), full_resync: false },
            exclusions.clone(),
            Some(&expected1),
            128 * 1024,
            Some(&cb2),
            |mask, excl| {
                assert!(excl.is_empty(), "CBT reader must receive empty exclusions (masked once in uploader)");
                *seen_mask2_ref.lock().unwrap() = Some(mask.clone());
                Ok(CountingMaskedSource {
                    image: &image,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: Arc::clone(&reads2),
                })
            },
        )
        .unwrap();
        assert!(out2.used_cbt);
        assert_eq!(out2.server_gen, 2);
        assert_eq!(out2.stats.blocks_sent, 3);
        assert_eq!(out2.stats.blocks_discarded, 4);
        assert!(out2.stats.checkpoints >= 1);
        let ev2 = events2.into_inner().unwrap();
        // Hot-loop updates on 7 blocks (< 64-block stride, < 250 ms) are throttled down to the
        // immediate Uploading + Committing phase transitions.
        assert_eq!(ev2.first().unwrap().phase, crate::ipc::BackupPhase::Uploading);
        assert_eq!(ev2.last().unwrap().phase, crate::ipc::BackupPhase::Committing);
        assert_eq!(ev2.last().unwrap().bytes_total, 7 * u64::from(bs));
        assert_eq!(ev2.last().unwrap().blocks_sent, 3);
        assert_eq!(ev2.last().unwrap().blocks_discarded, 4);
        assert_eq!(
            *reads2.lock().unwrap(),
            vec![2, 3, 4, 7, 8],
            "unallocated/FullSkip/clean blocks must incur zero reads"
        );
        assert_eq!(seen_mask2.lock().unwrap().as_ref().unwrap().iter_set().collect::<Vec<_>>(), vec![2, 3, 4, 7, 8]);

        // Restore after gen 2 and verify byte-for-byte equality (including partial exclusion masks).
        let restore2_path = tmp.join("restore-g2.img");
        let no_cancel = Arc::new(AtomicBool::new(false));
        let mut target2 = FileRestoreTarget::new(&restore2_path, Arc::clone(&no_cancel));
        run_block_restore(&mut sess, "data", &out2.snapshot, &mut target2, false, false, false, &no_cancel).unwrap();
        assert_eq!(std::fs::read(&restore2_path).unwrap(), expected_masked_image(&image, &allocated, &exclusions, bs));

        // 2b. Zero-dirty-blocks CBT backup (gen 3): commits cleanly with zero reads/extents/discards.
        let reads2b = Arc::new(std::sync::Mutex::new(Vec::new()));
        let expected2 = cbt_cursor_for(out2.server_gen, Some(&out2.snapshot));
        let out2b = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap {
                dirty_blocks: BlockMask::empty(n_blocks),
                allocated_blocks: Some(allocated.clone()),
                full_resync: false,
            },
            exclusions.clone(),
            Some(&expected2),
            128 * 1024,
            None,
            |mask, excl| {
                assert!(excl.is_empty());
                assert_eq!(mask.iter_set().count(), 0);
                Ok(CountingMaskedSource {
                    image: &image,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: Arc::clone(&reads2b),
                })
            },
        )
        .unwrap();
        assert!(out2b.used_cbt);
        assert_eq!(out2b.server_gen, 3);
        assert_eq!(out2b.stats.blocks_sent, 0);
        assert_eq!(out2b.stats.blocks_discarded, 0);
        assert_eq!(out2b.stats.blocks_unchanged, n_blocks);
        assert!(reads2b.lock().unwrap().is_empty());

        // 3. Server-forced resync fallback via `in_progress = true` (gen 4):
        //    mutate block 12 WITHOUT marking it in dirty_blocks; resync must still receive full
        //    `allocated` mask and capture block 12.
        image[12 * bs_u..13 * bs_u].fill(0xDD);
        force_in_progress.store(true, Ordering::Release);
        let seen_mask3 = Arc::new(std::sync::Mutex::new(None::<BlockMask>));
        let seen_mask3_ref = Arc::clone(&seen_mask3);
        let expected2b = cbt_cursor_for(out2b.server_gen, Some(&out2b.snapshot));
        let out3 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap {
                dirty_blocks: BlockMask::empty(n_blocks),
                allocated_blocks: Some(allocated.clone()),
                full_resync: false,
            },
            exclusions.clone(),
            Some(&expected2b),
            256 * 1024,
            None,
            |mask, excl| {
                *seen_mask3_ref.lock().unwrap() = Some(mask.clone());
                Ok(CountingMaskedSource {
                    image: &image,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: Arc::new(std::sync::Mutex::new(Vec::new())),
                })
            },
        )
        .unwrap();
        assert!(!out3.used_cbt);
        assert!(out3.in_progress);
        assert_eq!(out3.server_gen, 4);
        assert_eq!(seen_mask3.lock().unwrap().as_ref(), Some(&allocated));

        // 4. Server-forced resync fallback via `server_gen` mismatch (gen 5):
        //    mutate unaligned tail block 20 without marking dirty_blocks; stale expected gen forces resync.
        image[20 * bs_u..].fill(0xEE);
        let stale_gen_cursor = cbt_cursor_for(999, Some("strata-test-g999"));
        let out4 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap {
                dirty_blocks: BlockMask::empty(n_blocks),
                allocated_blocks: Some(allocated.clone()),
                full_resync: false,
            },
            exclusions.clone(),
            Some(&stale_gen_cursor),
            256 * 1024,
            None,
            |mask, excl| {
                assert_eq!(mask, allocated);
                Ok(CountingMaskedSource {
                    image: &image,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: Arc::new(std::sync::Mutex::new(Vec::new())),
                })
            },
        )
        .unwrap();
        assert!(!out4.used_cbt);
        assert_eq!(out4.server_gen, 5);

        // 5. Server rebase / recreate regression: matching `server_gen` (5) with mismatched
        //    `head_snapshot` ("strata-test-g2" != "strata-test-g5") must fail closed to resync
        //    and pass full `allocated` to `open_source`.
        image[bs_u..2 * bs_u].fill(0x77);
        *force_head_override.lock().unwrap() = Some("strata-test-g2".into());
        let expected4 = cbt_cursor_for(out4.server_gen, Some(&out4.snapshot));
        let out5 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap {
                dirty_blocks: BlockMask::empty(n_blocks),
                allocated_blocks: Some(allocated.clone()),
                full_resync: false,
            },
            exclusions.clone(),
            Some(&expected4),
            256 * 1024,
            None,
            |mask, excl| {
                assert_eq!(mask, allocated);
                assert!(!excl.is_empty());
                Ok(CountingMaskedSource {
                    image: &image,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: Arc::new(std::sync::Mutex::new(Vec::new())),
                })
            },
        )
        .unwrap();
        assert!(!out5.used_cbt);
        assert_eq!(out5.server_gen, 6);

        let restore5_path = tmp.join("restore-g6.img");
        let mut target5 = FileRestoreTarget::new(&restore5_path, Arc::clone(&no_cancel));
        run_block_restore(&mut sess, "data", &out5.snapshot, &mut target5, false, true, false, &no_cancel).unwrap();
        assert_eq!(std::fs::read(&restore5_path).unwrap(), expected_masked_image(&image, &allocated, &exclusions, bs));

        // 6. Cancellation inside `upload_incremental_blocks` bails cleanly without reading source.
        let cancel = Arc::new(AtomicBool::new(true));
        sess.set_cancel(cancel);
        let cancel_reads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let expected5 = cbt_cursor_for(out5.server_gen, Some(&out5.snapshot));
        let cancel_err = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: dirty2, allocated_blocks: Some(allocated), full_resync: false },
            exclusions,
            Some(&expected5),
            256 * 1024,
            None,
            |mask, excl| {
                Ok(CountingMaskedSource {
                    image: &image,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: Arc::clone(&cancel_reads),
                })
            },
        )
        .unwrap_err();
        assert!(cancel_err.to_string().contains("cancelled"), "{cancel_err:#}");
        assert!(cancel_reads.lock().unwrap().is_empty());

        drop(sess);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn disk_backup_cbt_resync_fallback_and_restore() {
        use std::collections::BTreeMap;
        use std::fs::OpenOptions;

        use strata_disk::layout::{
            DISK_LAYOUT_VERSION, DiskLayout, GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_MSR, PartitionRecord,
            PartitionRole, PartitionStyle,
        };
        use strata_disk::plan::{DiskRestoreMode, DiskRestoreOptions, FileDiskBackend};

        use super::{PlannedPartitionBackup, run_planned_disk_backup};
        use crate::ipc::{BlockRestoreMode, LAYOUT_IPC_CHUNK};
        use crate::restore::{run_disk_restore, run_partition_restore};

        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let tmp = std::env::temp_dir().join(format!("strata-disk-svc-{}", hex::encode(rnd)));
        let store_root = tmp.join("stores");
        std::fs::create_dir_all(&store_root).unwrap();

        let bs = 65_536u32;
        let bs_u = bs as usize;
        let esp_len = 2 * u64::from(bs);
        let msr_len = u64::from(bs);
        let os_len = 6 * u64::from(bs);
        let disk_size = 16 * 1024 * 1024u64;

        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: disk_size,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some([0x11; 16]),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![
                PartitionRecord {
                    part_name: "p1_esp".into(),
                    partition_number: 1,
                    role: PartitionRole::Esp,
                    start_offset: 1024 * 1024,
                    length_bytes: esp_len,
                    filesystem: Some("FAT32".into()),
                    gpt_type_guid: Some(GPT_TYPE_ESP),
                    gpt_part_guid: Some([0x21; 16]),
                    gpt_attributes: 0,
                    gpt_name: "EFI".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p2_msr".into(),
                    partition_number: 2,
                    role: PartitionRole::Msr,
                    start_offset: 2 * 1024 * 1024,
                    length_bytes: msr_len,
                    filesystem: None,
                    gpt_type_guid: Some(GPT_TYPE_MSR),
                    gpt_part_guid: Some([0x22; 16]),
                    gpt_attributes: 0,
                    gpt_name: "MSR".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p3_os".into(),
                    partition_number: 3,
                    role: PartitionRole::WindowsOs,
                    start_offset: 3 * 1024 * 1024,
                    length_bytes: os_len,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                    gpt_part_guid: Some([0x23; 16]),
                    gpt_attributes: 0,
                    gpt_name: "Windows".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
            ],
        };

        let force_part_in_progress = Arc::new(std::sync::Mutex::new(None::<String>));
        let force_part_ref = Arc::clone(&force_part_in_progress);
        let server_dir = store_root.clone();
        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (p_data, mut c_data) = MemoryPipeEnd::pair(4 * 1024 * 1024);

        let server = std::thread::spawn(move || {
            let mut stores: BTreeMap<String, BlockStore> = BTreeMap::new();
            let mut active_part: Option<String> = None;
            let mut in_write = false;
            let mut layout_buf = Vec::new();
            let mut committed_layout = Vec::new();
            let mut server_gen = 0u64;
            let mut head_snapshot: Option<String> = None;

            let drain_active = |in_write: &mut bool,
                                active_part: &Option<String>,
                                stores: &mut BTreeMap<String, BlockStore>,
                                data: &mut MemoryPipeEnd| {
                if !*in_write {
                    return;
                }
                *in_write = false;
                let s = stores.get_mut(active_part.as_ref().unwrap()).unwrap();
                loop {
                    match WriteOp::read_from(data).unwrap().expect("WriteOp before Finish") {
                        WriteOp::Extent { offset, hashes, data } => s.write_extent(offset, &data, &hashes).unwrap(),
                        WriteOp::Discard { offset, len } => s.discard(offset, len).unwrap(),
                        WriteOp::Checkpoint { .. } => s.checkpoint().unwrap(),
                        WriteOp::Finish => {
                            s.checkpoint().unwrap();
                            break;
                        }
                    }
                }
            };

            while let Some(req) = recv_msg::<_, WReq>(&mut c_ctl).unwrap() {
                match req {
                    WReq::Init { .. } => {
                        send_msg(&mut c_ctl, &WResp::SignAuth { tls_ekm: TlsEkm([0x11; 32]), nonce: [0x22; 32] })
                            .unwrap();
                    }
                    WReq::AuthSignature { .. } => {
                        send_msg(&mut c_ctl, &WResp::AuthOk { role: Role::ReadWrite }).unwrap();
                    }
                    WReq::BeginDiskBackup { .. } => {
                        layout_buf.clear();
                        active_part = None;
                        send_msg(
                            &mut c_ctl,
                            &WResp::BlockReady { server_gen, head_snapshot: head_snapshot.clone(), in_progress: false },
                        )
                        .unwrap();
                    }
                    WReq::PutDiskLayoutChunk { data, final_chunk } => {
                        layout_buf.extend_from_slice(&data);
                        if final_chunk {
                            committed_layout = std::mem::take(&mut layout_buf);
                        }
                        send_msg(&mut c_ctl, &WResp::Ok).unwrap();
                    }
                    WReq::SelectPartition { part, geometry } => {
                        drain_active(&mut in_write, &active_part, &mut stores, &mut c_data);
                        let dir = server_dir.join(&part);
                        std::fs::create_dir_all(&dir).unwrap();
                        stores.entry(part.clone()).or_insert_with(|| {
                            BlockStore::open_path(&dir, false, Some((geometry.size_bytes, geometry.block_size)))
                                .unwrap()
                        });
                        let ip = {
                            let mut guard = force_part_ref.lock().unwrap();
                            if guard.as_deref() == Some(part.as_str()) {
                                guard.take();
                                true
                            } else {
                                false
                            }
                        };
                        active_part = Some(part);
                        send_msg(&mut c_ctl, &WResp::PartitionReady { in_progress: ip }).unwrap();
                    }
                    WReq::StartBlockWrite => {
                        in_write = true;
                        send_msg(&mut c_ctl, &WResp::Ok).unwrap();
                    }
                    WReq::HashRange { level, start_index, count, .. } => {
                        let s = stores.get_mut(active_part.as_ref().unwrap()).unwrap();
                        let hashes = s.read_hash_range(level, start_index, count).unwrap();
                        for chunk in hashes.chunks(HASH_CHUNK_MAX) {
                            send_msg(&mut c_ctl, &WResp::HashChunk { hashes: chunk.to_vec() }).unwrap();
                        }
                        send_msg(&mut c_ctl, &WResp::ListEnd).unwrap();
                    }
                    WReq::BlockCheckpoint { seq } => {
                        let s = stores.get_mut(active_part.as_ref().unwrap()).unwrap();
                        loop {
                            match WriteOp::read_from(&mut c_data).unwrap().expect("WriteOp before Checkpoint") {
                                WriteOp::Extent { offset, hashes, data } => {
                                    s.write_extent(offset, &data, &hashes).unwrap()
                                }
                                WriteOp::Discard { offset, len } => s.discard(offset, len).unwrap(),
                                WriteOp::Checkpoint { seq: got } => {
                                    assert_eq!(got, seq);
                                    s.checkpoint().unwrap();
                                    break;
                                }
                                WriteOp::Finish => panic!("unexpected Finish before Checkpoint"),
                            }
                        }
                        send_msg(&mut c_ctl, &WResp::CheckpointAck { seq }).unwrap();
                    }
                    WReq::BlockCommit { generation, .. } => {
                        drain_active(&mut in_write, &active_part, &mut stores, &mut c_data);
                        server_gen = generation;
                        let snap = format!("strata-disk-g{generation}");
                        head_snapshot = Some(snap.clone());
                        send_msg(&mut c_ctl, &WResp::Committed { snapshot: snap }).unwrap();
                    }
                    WReq::GetDiskLayout { .. } => {
                        for chunk in committed_layout.chunks(LAYOUT_IPC_CHUNK) {
                            send_msg(&mut c_ctl, &WResp::DiskLayoutChunk { data: chunk.to_vec() }).unwrap();
                        }
                        send_msg(&mut c_ctl, &WResp::ListEnd).unwrap();
                    }
                    WReq::HashPartitionRange { part, level, start_index, count, .. } => {
                        let s = stores.get_mut(&part).unwrap();
                        let hashes = s.read_hash_range(level, start_index, count).unwrap();
                        for chunk in hashes.chunks(HASH_CHUNK_MAX) {
                            send_msg(&mut c_ctl, &WResp::HashChunk { hashes: chunk.to_vec() }).unwrap();
                        }
                        send_msg(&mut c_ctl, &WResp::ListEnd).unwrap();
                    }
                    WReq::BeginPartitionRestore { part, mode, .. } => {
                        let s = stores.get_mut(&part).unwrap();
                        let size_bytes = s.logical_size();
                        let bs = s.block_size();
                        send_msg(&mut c_ctl, &WResp::BlockRestoreReady { size_bytes, block_size: bs }).unwrap();
                        let mut buf = Vec::new();
                        let blocks: Vec<u64> = match mode {
                            BlockRestoreMode::Full => (0..block_count(size_bytes, bs)).collect(),
                            BlockRestoreMode::Ranges { ranges } => {
                                ranges.into_iter().flat_map(|(st, cnt)| st..st + u64::from(cnt)).collect()
                            }
                            BlockRestoreMode::Delta { .. } => panic!("unexpected Delta mode in test"),
                        };
                        for b in blocks {
                            let off = b * u64::from(bs);
                            let h = s.read_block(b, &mut buf).unwrap();
                            if h == HASH_ZERO {
                                ReadOp::Discard { offset: off, len: block_len(size_bytes, bs, b) as u64 }
                                    .write_to(&mut c_data)
                                    .unwrap();
                            } else {
                                ReadOp::Extent { offset: off, hashes: vec![h], data: buf.clone() }
                                    .write_to(&mut c_data)
                                    .unwrap();
                            }
                        }
                        ReadOp::Done.write_to(&mut c_data).unwrap();
                        c_data.flush().unwrap();
                        send_msg(&mut c_ctl, &WResp::Restored).unwrap();
                    }
                    WReq::Rebase { .. } => {
                        send_msg(&mut c_ctl, &WResp::Ok).unwrap();
                    }
                    other => panic!("unexpected WReq in disk test server: {other:?}"),
                }
            }
        });

        let seed = Ed25519Seed::generate();
        let spk = Ed25519Seed::generate().public_key();
        let mut sess = NetSession::connect(
            p_ctl,
            p_data,
            "127.0.0.1:7420",
            spk,
            "win11",
            Compression::Off,
            &ClientAuth::Seed(seed),
        )
        .unwrap();

        let mut esp_img = vec![0xE1u8; esp_len as usize];
        let msr_img = vec![0xA5u8; msr_len as usize];
        let mut os_img = vec![0u8; os_len as usize];
        os_img[0..bs_u].fill(0x10);
        os_img[bs_u..2 * bs_u].fill(0x20);
        os_img[2 * bs_u..3 * bs_u].fill(0x30);
        let mut os_alloc = BlockMask::all_set(block_count(os_len, bs));
        let os_excl = ExclusionSet::from_ranges(std::iter::once((2 * u64::from(bs))..(3 * u64::from(bs))), os_len);

        let make_plans = |os_change: ChangeMap, os_expected: Option<PersistedCbtState>| {
            vec![
                PlannedPartitionBackup {
                    part_name: "p1_esp".into(),
                    geometry: BlockGeometry { size_bytes: esp_len, block_size: bs },
                    change_map: ChangeMap {
                        dirty_blocks: BlockMask::all_set(block_count(esp_len, bs)),
                        allocated_blocks: None,
                        full_resync: true,
                    },
                    exclusions: ExclusionSet::empty(),
                    expected_cbt: None,
                },
                PlannedPartitionBackup {
                    part_name: "p2_msr".into(),
                    geometry: BlockGeometry { size_bytes: msr_len, block_size: bs },
                    change_map: ChangeMap {
                        dirty_blocks: BlockMask::all_set(block_count(msr_len, bs)),
                        allocated_blocks: None,
                        full_resync: true,
                    },
                    exclusions: ExclusionSet::empty(),
                    expected_cbt: None,
                },
                PlannedPartitionBackup {
                    part_name: "p3_os".into(),
                    geometry: BlockGeometry { size_bytes: os_len, block_size: bs },
                    change_map: os_change,
                    exclusions: os_excl.clone(),
                    expected_cbt: os_expected,
                },
            ]
        };

        // Gen 1 baseline resync across all 3 partitions.
        let disk_prog1 = std::sync::Mutex::new(Vec::<BackupProgress>::new());
        let disk_cb1 = |p: BackupProgress| disk_prog1.lock().unwrap().push(p);
        let out1 = run_planned_disk_backup(
            &mut sess,
            "sysdisk",
            &layout,
            Some(900),
            make_plans(ChangeMap { dirty_blocks: os_alloc.clone(), allocated_blocks: None, full_resync: true }, None),
            128 * 1024,
            Some(&disk_cb1),
            |part, mask, excl| {
                let slice: &[u8] = match part {
                    "p1_esp" => &esp_img,
                    "p2_msr" => &msr_img,
                    "p3_os" => &os_img,
                    _ => unreachable!(),
                };
                Ok(CountingMaskedSource {
                    image: slice,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: Arc::new(std::sync::Mutex::new(Vec::new())),
                })
            },
        )
        .unwrap();
        assert!(!out1.used_cbt);
        assert_eq!(out1.server_gen, 1);
        {
            let events = disk_prog1.lock().unwrap();
            let seen_parts: Vec<&str> = events.iter().filter_map(|p| p.active_partition.as_deref()).collect();
            for expected_part in ["p1_esp", "p2_msr", "p3_os"] {
                assert!(seen_parts.contains(&expected_part), "missing progress for {expected_part}: {events:?}");
            }
            let last = events.last().expect("disk backup must emit progress");
            assert_eq!(last.phase, BackupPhase::Committing);
            assert_eq!(last.bytes_done, esp_len + msr_len + os_len);
            assert_eq!(last.bytes_total, esp_len + msr_len + os_len);
            assert_eq!(last.active_partition, None);
        }

        // Gen 2: p3_os uses CBT incremental (block 4 dirty, block 1 TRIMmed, block 2 excluded);
        // p1_esp mutates block 0 and syncs via resync.
        esp_img[0..bs_u].fill(0xE2);
        os_img[4 * bs_u..5 * bs_u].fill(0x44);
        os_alloc.clear(1);
        let mut dirty_os = BlockMask::empty(block_count(os_len, bs));
        dirty_os.set(1);
        dirty_os.set(2);
        dirty_os.set(4);
        let os_reads2 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let expected1 = cbt_cursor_for(out1.server_gen, Some(&out1.snapshot));
        let out2 = run_planned_disk_backup(
            &mut sess,
            "sysdisk",
            &layout,
            Some(900),
            make_plans(
                ChangeMap { dirty_blocks: dirty_os, allocated_blocks: Some(os_alloc.clone()), full_resync: false },
                Some(expected1),
            ),
            128 * 1024,
            None,
            |part, mask, excl| {
                let (slice, counter): (&[u8], _) = match part {
                    "p1_esp" => (&esp_img, Arc::new(std::sync::Mutex::new(Vec::new()))),
                    "p2_msr" => (&msr_img, Arc::new(std::sync::Mutex::new(Vec::new()))),
                    "p3_os" => {
                        assert!(excl.is_empty());
                        (&os_img, Arc::clone(&os_reads2))
                    }
                    _ => unreachable!(),
                };
                Ok(CountingMaskedSource {
                    image: slice,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: counter,
                })
            },
        )
        .unwrap();
        assert!(out2.used_cbt);
        assert_eq!(out2.server_gen, 2);
        assert_eq!(*os_reads2.lock().unwrap(), vec![4]);

        // Gen 3: `PartitionReady { in_progress: true }` on p3_os forces fail-closed resync even
        // when disk-level `in_progress` is false, capturing un-dirty block 5.
        os_img[5 * bs_u..6 * bs_u].fill(0x55);
        *force_part_in_progress.lock().unwrap() = Some("p3_os".into());
        let expected2 = cbt_cursor_for(out2.server_gen, Some(&out2.snapshot));
        let out3 = run_planned_disk_backup(
            &mut sess,
            "sysdisk",
            &layout,
            Some(900),
            make_plans(
                ChangeMap {
                    dirty_blocks: BlockMask::empty(block_count(os_len, bs)),
                    allocated_blocks: Some(os_alloc.clone()),
                    full_resync: false,
                },
                Some(expected2),
            ),
            128 * 1024,
            None,
            |part, mask, excl| {
                let slice: &[u8] = match part {
                    "p1_esp" => &esp_img,
                    "p2_msr" => &msr_img,
                    "p3_os" => {
                        assert_eq!(mask, os_alloc);
                        &os_img
                    }
                    _ => unreachable!(),
                };
                Ok(CountingMaskedSource {
                    image: slice,
                    block_size: bs,
                    read_mask: mask,
                    exclusions: excl,
                    blocks_read: Arc::new(std::sync::Mutex::new(Vec::new())),
                })
            },
        )
        .unwrap();
        assert!(!out3.used_cbt);
        assert_eq!(out3.server_gen, 3);

        // Full disk restore + verify onto FileDiskBackend, then delta restore + verify, then single-partition extract.
        let disk_img_path = tmp.join("restored-disk.img");
        let disk_file =
            OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&disk_img_path).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut backend = FileDiskBackend::new(disk_file, disk_size, 512, Arc::clone(&cancel)).unwrap();
        let full_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Full,
            verify: true,
            keep_guids: false,
            run_post_restore: false,
        };
        let full_st =
            run_disk_restore(&mut sess, "sysdisk", &out3.snapshot, &mut backend, &full_opts, true, &cancel).unwrap();
        assert_eq!(full_st.partitions_restored, 3);
        assert!(full_st.total_verify.is_some());
        assert_ne!(full_st.applied_layout.disk_guid, layout.disk_guid);

        let disk_bytes = std::fs::read(&disk_img_path).unwrap();
        assert_eq!(&disk_bytes[1024 * 1024..1024 * 1024 + esp_len as usize], esp_img.as_slice());
        assert_eq!(&disk_bytes[2 * 1024 * 1024..2 * 1024 * 1024 + msr_len as usize], msr_img.as_slice());
        assert_eq!(
            &disk_bytes[3 * 1024 * 1024..3 * 1024 * 1024 + os_len as usize],
            expected_masked_image(&os_img, &os_alloc, &os_excl, bs).as_slice()
        );

        let delta_opts = DiskRestoreOptions {
            mode: DiskRestoreMode::Delta,
            verify: true,
            keep_guids: true,
            run_post_restore: false,
        };
        let delta_st =
            run_disk_restore(&mut sess, "sysdisk", &out3.snapshot, &mut backend, &delta_opts, false, &cancel).unwrap();
        assert_eq!(delta_st.total_restore.blocks_written, 0);
        assert!(delta_st.total_verify.is_some());

        let part_out_path = tmp.join("p3_os.img");
        let mut part_target = FileRestoreTarget::new(&part_out_path, Arc::clone(&cancel));
        run_partition_restore(&mut sess, "sysdisk", &out3.snapshot, "p3_os", &mut part_target, false, true, &cancel)
            .unwrap();
        assert_eq!(std::fs::read(&part_out_path).unwrap(), expected_masked_image(&os_img, &os_alloc, &os_excl, bs));

        drop(sess);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
