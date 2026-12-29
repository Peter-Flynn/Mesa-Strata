//! Parent-side authenticated `NetSession` client, portable volume/disk/file backup pipelines
//! (`run_block_backup`, `run_planned_block_backup`, `run_planned_disk_backup`,
//! `run_planned_file_backup`), and Windows VSS + `VolumeCbtHub` + AppContainer orchestrators
//! (`backup_volume_source`, `backup_disk_source`, `backup_file_source`).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{Read, Write};
#[cfg(any(windows, test))]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_blockio::hash::{
    GROUP_BLOCKS, HASH_ZERO, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, block_count, block_len, canonical_hash,
    valid_block_size, validate_block_geometry,
};
use strata_blockio::pipe::WriteOp;
use strata_blockio::resync::{
    BlockWriteBatcher, BlockWriteSink, DEFAULT_WINDOW_BYTES, ResyncConfig, ResyncSink, ResyncSource, ResyncStats,
    resync,
};
use strata_disk::DiskLayout;
use strata_proto::BusyBackoff;
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken, Role, TlsEkm, client_auth_message};
use strata_proto::local::{BLOCK_RANGES_MAX, MAX_CLIENT_HASH_RANGE};
use strata_proto::msg::{BlockGeometry, MAX_LAYOUT_BYTES, SnapshotInfo, SourceInfo};
use strata_proto::names::parse_server_snapshot_name;
use strata_proto::session::Compression;
use thiserror::Error;

use crate::bitmap::BlockMask;
use crate::daemon::PersistedFileIdentity;
#[cfg(any(windows, test))]
use crate::exclusions::ExclusionMapKey;
use crate::exclusions::{ExclusionSet, PersistedExclusionMap};
use crate::file_cbt::{FileDirtyPlan, PersistedExtentMap};
use crate::ipc::{
    BackupPhase, BackupProgress, LAYOUT_IPC_CHUNK, MAX_LIST_SNAPSHOTS, MAX_LIST_SOURCES, RestoreMode, WReq, WResp,
    recv_msg, send_msg,
};
use crate::tracker::{ChangeMap, PersistedCbtState};

const _: () = assert!(strata_blockio::hash::MAX_HASH_RANGE == MAX_CLIENT_HASH_RANGE);
const _: () = assert!(strata_blockio::hash::MAX_RESTORE_RANGES == BLOCK_RANGES_MAX);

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

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("server stayed busy (retry_after_ms={retry_after_ms})")]
pub struct ServerBusyError {
    pub retry_after_ms: u32,
}

fn sleep_opt_cancel(wait: Duration, cancel: Option<&AtomicBool>) -> anyhow::Result<()> {
    match cancel {
        Some(flag) => Ok(strata_blockio::sleep_cancellable(wait, flag)?),
        None => {
            std::thread::sleep(wait);
            Ok(())
        }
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

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BlockBackupOutcome {
    pub snapshot: String,
    pub server_gen: u64,
    pub in_progress: bool,
    pub stats: ResyncStats,
    pub used_cbt: bool,
    pub cbt_state: Option<PersistedCbtState>,
    pub partition_cbt: BTreeMap<String, PersistedCbtState>,
    pub volume_exclusions: Option<PersistedExclusionMap>,
    pub partition_exclusions: BTreeMap<String, PersistedExclusionMap>,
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

    pub fn list_sources(&mut self) -> anyhow::Result<Vec<SourceInfo>> {
        let mut out = Vec::new();
        let mut resp = self.call(&WReq::ListSources)?;
        loop {
            match resp {
                WResp::ListEnd => return Ok(out),
                WResp::Source(s) => {
                    ensure!(
                        out.len() < MAX_LIST_SOURCES,
                        "network child exceeded MAX_LIST_SOURCES ({MAX_LIST_SOURCES}) in ListSources reply"
                    );
                    out.push(s);
                }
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
                WResp::Snapshot(s) => {
                    ensure!(
                        out.len() < MAX_LIST_SNAPSHOTS,
                        "network child exceeded MAX_LIST_SNAPSHOTS ({MAX_LIST_SNAPSHOTS}) in ListSnapshots reply"
                    );
                    out.push(s);
                }
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to ListSnapshots: {other:?}"),
            }
            resp = Self::recv_from(&mut self.ctl)?;
        }
    }

    fn begin_backup_req(&mut self, req: &WReq, label: &str) -> anyhow::Result<(u64, Option<String>, bool)> {
        let cancel = self.cancel.clone();
        BusyBackoff::backup(self.busy_retry_scale).retry(
            || match self.call(req)? {
                WResp::BlockReady { server_gen, head_snapshot, in_progress } => {
                    if server_gen.checked_add(1).is_none() {
                        if !in_progress {
                            let _ = self.abort();
                        }
                        bail!("server generation overflow");
                    }
                    Ok(Ok((server_gen, head_snapshot, in_progress)))
                }
                WResp::Busy { retry_after_ms } => Ok(Err(retry_after_ms)),
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to {label}: {other:?}"),
            },
            |wait, attempt| {
                log::info!("server busy; retrying backup in {wait:.0?} (attempt {attempt})");
                sleep_opt_cancel(wait, cancel.as_deref())
            },
            |retry_after_ms| ServerBusyError { retry_after_ms }.into(),
        )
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
                    ensure!(!data.is_empty(), "network child returned empty DiskLayoutChunk in GetDiskLayout");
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
        if broken {
            self.in_block_write = false;
            if let Ok(WResp::Error { code, message }) =
                self.call(&WReq::HashRange { source: None, snapshot: None, level: 0, start_index: 0, count: 0 })
            {
                return strata_blockio::Error::Transport(format!("server: {code:?}: {message}"));
            }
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
        let res = (|| -> anyhow::Result<Vec<[u8; 16]>> {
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
                            ensure!(!hashes.is_empty(), "network child returned empty HashChunk in {label}");
                            let n = u32::try_from(hashes.len()).context("HashChunk length overflow")?;
                            let next_got = got.checked_add(n).context("HashRange chunk count overflow")?;
                            ensure!(
                                next_got <= chunk,
                                "network child returned {next_got} hashes for {label} chunk of {chunk}"
                            );
                            ensure!(
                                out.len().saturating_add(hashes.len()) <= count as usize,
                                "network child exceeded requested {count} hashes in {label}"
                            );
                            got = next_got;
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
        })();
        if res.is_err() {
            self.in_block_write = false;
        }
        res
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
        let res = (|| -> anyhow::Result<()> {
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
        })();
        if res.is_err() {
            self.in_block_write = false;
        }
        res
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
        let cancel = self.cancel.clone();
        BusyBackoff::restore(self.busy_retry_scale).retry(
            || match self.call(req)? {
                WResp::BlockRestoreReady { size_bytes, block_size } => {
                    validate_block_geometry(size_bytes, block_size).map_err(|e| anyhow::anyhow!("server sent {e}"))?;
                    Ok(Ok((size_bytes, block_size)))
                }
                WResp::Busy { retry_after_ms } => Ok(Err(retry_after_ms)),
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to {label}: {other:?}"),
            },
            |wait, attempt| {
                log::info!("server busy during restore; retrying in {wait:.0?} (attempt {attempt})");
                sleep_opt_cancel(wait, cancel.as_deref())
            },
            |retry_after_ms| ServerBusyError { retry_after_ms }.into(),
        )
    }

    pub fn begin_block_restore(
        &mut self,
        source: &str,
        snapshot: &str,
        mode: RestoreMode,
    ) -> anyhow::Result<(u64, u32)> {
        let req = WReq::BeginBlockRestore { source: source.to_string(), snapshot: snapshot.to_string(), mode };
        self.begin_restore_req(&req, "BeginBlockRestore")
    }

    pub fn begin_partition_restore(
        &mut self,
        source: &str,
        snapshot: &str,
        part: &str,
        mode: RestoreMode,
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
        let req = WReq::Rebase { source: source.to_string(), snapshot: snapshot.to_string() };
        let cancel = self.cancel.clone();
        BusyBackoff::restore(self.busy_retry_scale).retry(
            || match self.call(&req)? {
                WResp::Ok => Ok(Ok(())),
                WResp::Busy { retry_after_ms } => Ok(Err(retry_after_ms)),
                WResp::Error { code, message } => bail!("rebase failed ({code:?}): {message}"),
                other => bail!("unexpected reply to Rebase: {other:?}"),
            },
            |wait, attempt| {
                log::info!("server busy during rebase; retrying in {wait:.0?} (attempt {attempt})");
                sleep_opt_cancel(wait, cancel.as_deref())
            },
            |retry_after_ms| ServerBusyError { retry_after_ms }.into(),
        )
    }

    pub fn abort(&mut self) -> anyhow::Result<()> {
        // Send `WReq::Abort` on `ctl` without writing `WriteOp::Finish` to `data` so aborting
        // never deadlocks on a full or stalled `data` pipe; dropping `NetSession` closes `data`.
        self.in_block_write = false;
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

fn fetch_exact_hash_range<S: ResyncSink>(
    batcher: &mut BlockWriteBatcher<'_, S>,
    level: u8,
    start: u64,
    count: u32,
) -> anyhow::Result<Vec<[u8; 16]>> {
    let hashes = batcher.sink_mut().hash_range(level, start, count)?;
    batcher.note_wire_roundtrip();
    ensure!(
        hashes.len() == count as usize,
        "truncated L{level} HashRangeReply: expected {count} entries, got {}",
        hashes.len()
    );
    Ok(hashes)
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
    const PROGRESS_BLOCK_STRIDE: u64 = 64;
    // Coalesce L1 queries across dirty discard groups within one `MAX_CLIENT_HASH_RANGE`
    // (4,096-group = 4 GiB) window without over-fetching past the last dirty group in a span.
    const DISCARD_L1_MAX_GAP: u64 = MAX_CLIENT_HASH_RANGE as u64;

    validate_block_geometry(logical_size, block_size)?;
    if logical_size == 0 {
        return Ok(ResyncStats::default());
    }

    let n_blocks = block_count(logical_size, block_size);
    let bs = u64::from(block_size);
    let gb = u64::from(GROUP_BLOCKS);
    let mut sink = SessionResyncSink { session };
    let mut batcher = BlockWriteBatcher::new(&mut sink, block_size, n_blocks, checkpoint_bytes)?;
    let mut done_in_part = 0u64;
    let mut blocks_since_check = 0u64;

    let is_discard_candidate = |blk: u64| -> bool {
        let blk_off = blk * bs;
        let blk_len = block_len(logical_size, block_size, blk) as u64;
        !allocated.get(blk) || exclusions.is_full_skip(blk_off, blk_len)
    };

    // Phase 1: check server L1 group hashes for dirty unallocated or FullSkip-excluded blocks so
    // already-zero free space (e.g. weekly Windows ReTrim) emits zero Discards and checkpoints.
    let discard_groups =
        dirty_blocks.iter_set_in_range(0, n_blocks).filter(|&blk| is_discard_candidate(blk)).map(|blk| blk / gb);
    for_each_iter_span(discard_groups, DISCARD_L1_MAX_GAP, MAX_CLIENT_HASH_RANGE, |start, count, group_slice| {
        if batcher.sink_mut().session.is_cancelled() {
            bail!("volume backup cancelled");
        }
        let l1_hashes = fetch_exact_hash_range(&mut batcher, 1, start, count)?;

        for &g in group_slice {
            if batcher.sink_mut().session.is_cancelled() {
                bail!("volume backup cancelled");
            }
            batcher.stats_mut().groups_compared += 1;
            let server_is_zero = l1_hashes[(g - start) as usize] == HASH_ZERO;
            if server_is_zero {
                batcher.stats_mut().groups_matched += 1;
            }
            let g_start = g.saturating_mul(gb);
            let g_end = g_start.saturating_add(gb).min(n_blocks);
            for blk in dirty_blocks.iter_set_in_range(g_start, g_end) {
                if !is_discard_candidate(blk) {
                    continue;
                }
                if batcher.sink_mut().session.is_cancelled() {
                    bail!("volume backup cancelled");
                }
                let blk_off = blk * bs;
                let blk_len = block_len(logical_size, block_size, blk) as u64;
                if !server_is_zero {
                    batcher.push_discard(blk_off, blk_len)?;
                }
                done_in_part = done_in_part.saturating_add(blk_len);
                blocks_since_check += 1;
                if blocks_since_check >= PROGRESS_BLOCK_STRIDE {
                    blocks_since_check = 0;
                    batcher.maybe_keepalive()?;
                    let st = batcher.stats();
                    tracker.bytes_done = base_bytes.saturating_add(done_in_part);
                    tracker.blocks_sent = base_sent.saturating_add(st.blocks_sent);
                    tracker.blocks_discarded = base_discarded.saturating_add(st.blocks_discarded);
                    tracker.emit_throttled();
                }
            }
        }
        batcher.maybe_keepalive()?;
        Ok(())
    })?;
    batcher.flush_discard()?;

    // Phase 2: stream allocated non-FullSkip dirty blocks through the reader/IOCP pipeline with
    // zero interleaved HashRange round-trips.
    for blk in dirty_blocks.iter_set_in_range(0, n_blocks) {
        if is_discard_candidate(blk) {
            continue;
        }
        if batcher.sink_mut().session.is_cancelled() {
            bail!("volume backup cancelled");
        }
        let blk_off = blk * bs;
        let blk_len = block_len(logical_size, block_size, blk);

        batcher.push_block_into(blk_off, blk_len, |slot| {
            source.read_at(blk_off, slot)?;
            exclusions.mask_range(blk_off, slot);
            Ok(())
        })?;

        done_in_part = done_in_part.saturating_add(blk_len as u64);
        blocks_since_check += 1;
        if blocks_since_check >= PROGRESS_BLOCK_STRIDE {
            blocks_since_check = 0;
            batcher.maybe_keepalive()?;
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

fn run_resync_tracked<C, D, S>(
    session: &mut NetSession<C, D>,
    source: &mut S,
    cfg: &ResyncConfig,
    tracker: &mut ProgressTracker<'_>,
    base_bytes: u64,
    active_partition: Option<&str>,
) -> strata_blockio::Result<ResyncStats>
where
    C: Read + Write,
    D: Read + Write,
    S: ResyncSource,
{
    let initial_phase = if cfg.server_has_data { BackupPhase::Scanning } else { BackupPhase::Uploading };
    tracker.transition(initial_phase, active_partition);
    let tracker_cell = RefCell::new(std::mem::replace(tracker, ProgressTracker::new(None, 0)));
    let res = {
        let mut p_src = ProgressResyncSource { inner: source, tracker: &tracker_cell, base_bytes };
        let mut p_sink = ProgressResyncSink {
            inner: SessionResyncSink { session },
            tracker: &tracker_cell,
            bs: u64::from(cfg.block_size),
        };
        resync(&mut p_src, &mut p_sink, cfg)
    };
    *tracker = tracker_cell.into_inner();
    res
}

struct BlockUnitParams<'a> {
    geometry: BlockGeometry,
    change_map: ChangeMap,
    exclusions: ExclusionSet,
    use_cbt: bool,
    server_has_data: bool,
    checkpoint_bytes: u64,
    active_partition: Option<&'a str>,
    base_bytes: u64,
    base_sent: u64,
    base_discarded: u64,
    abort_on_open_err: bool,
}

fn run_block_unit<C, D, S, OpenSrc>(
    session: &mut NetSession<C, D>,
    params: BlockUnitParams<'_>,
    tracker: &mut ProgressTracker<'_>,
    open_source: OpenSrc,
) -> anyhow::Result<ResyncStats>
where
    C: Read + Write,
    D: Read + Write,
    S: ResyncSource,
    OpenSrc: FnOnce(BlockMask, ExclusionSet) -> anyhow::Result<S>,
{
    let open_and_start = |session: &mut NetSession<C, D>, mask: BlockMask, excl: ExclusionSet| -> anyhow::Result<S> {
        match open_source(mask, excl).and_then(|src| {
            session.start_block_write()?;
            Ok(src)
        }) {
            Ok(src) => Ok(src),
            Err(e) => {
                // Release the server's `BeginBackup` lock and `strata:in_progress` marker when
                // local reader open or write startup fails on a fresh session; callers pass
                // `false` after prior data or when resuming (`in_progress`) so durable `@ckpt-*`
                // checkpoints survive.
                if params.abort_on_open_err {
                    let _ = session.abort();
                }
                Err(e)
            }
        }
    };

    if params.use_cbt {
        let dirty = params.change_map.dirty_blocks;
        let allocated = params.change_map.allocated_blocks.expect("checked Some");

        // Pre-filter `read_mask = dirty & allocated & !FullSkip`, while still passing
        // `params.exclusions` to the reader so `IocpVolumeReader::split_media_error_read` can
        // skip partial `$BadClus:$Bad` subranges on media error (`mask_range` below is idempotent).
        let mut read_mask = dirty.clone();
        read_mask.intersect_with(&allocated);
        params.exclusions.clear_full_skip_blocks(
            &mut read_mask,
            params.geometry.block_size,
            params.geometry.size_bytes,
        );

        let mut source = open_and_start(session, read_mask, params.exclusions.clone())?;
        tracker.transition(BackupPhase::Uploading, params.active_partition);
        let res = upload_incremental_blocks_tracked(
            session,
            &mut source,
            params.geometry.size_bytes,
            params.geometry.block_size,
            &dirty,
            &allocated,
            &params.exclusions,
            params.checkpoint_bytes,
            tracker,
            params.base_bytes,
            params.base_sent,
            params.base_discarded,
        );
        // Drop `source` before commit so any shadow-copy or volume-lock handle closes first.
        drop(source);
        match res {
            Ok(st) => Ok(st),
            Err(e) => {
                session.finish_block_write_best_effort();
                Err(e)
            }
        }
    } else {
        let allocated = params.change_map.into_allocated();
        let mut source = open_and_start(session, allocated, params.exclusions)?;
        let cfg = ResyncConfig {
            logical_size: params.geometry.size_bytes,
            block_size: params.geometry.block_size,
            window_bytes: DEFAULT_WINDOW_BYTES,
            checkpoint_bytes: params.checkpoint_bytes,
            server_has_data: params.server_has_data,
        };
        let res = run_resync_tracked(session, &mut source, &cfg, tracker, params.base_bytes, params.active_partition);
        drop(source);
        match res {
            Ok(st) => Ok(st),
            Err(e) => {
                session.finish_block_write_best_effort();
                Err(e.into())
            }
        }
    }
}

fn commit_block_outcome<C: Read + Write, D: Read + Write>(
    session: &mut NetSession<C, D>,
    tracker: &mut ProgressTracker<'_>,
    server_gen: u64,
    interval_secs: Option<u64>,
    in_progress: bool,
    stats: ResyncStats,
    used_cbt: bool,
) -> anyhow::Result<BlockBackupOutcome> {
    tracker.bytes_done = tracker.bytes_total;
    tracker.blocks_sent = stats.blocks_sent;
    tracker.blocks_discarded = stats.blocks_discarded;
    tracker.transition(BackupPhase::Committing, None);

    let new_gen = server_gen.checked_add(1).context("server generation overflow")?;
    let snapshot = session.commit_block(new_gen, interval_secs)?;
    let committed_gen = parse_server_snapshot_name(&snapshot).unwrap_or(new_gen);
    Ok(BlockBackupOutcome {
        snapshot,
        server_gen: committed_gen,
        in_progress,
        stats,
        used_cbt,
        cbt_state: None,
        partition_cbt: BTreeMap::new(),
        volume_exclusions: None,
        partition_exclusions: BTreeMap::new(),
        file_identity: None,
        file_extents: None,
    })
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

    let bytes_total = if use_cbt {
        dirty_work_bytes(&change_map.dirty_blocks, geometry.size_bytes, geometry.block_size)
    } else {
        geometry.size_bytes
    };
    let mut tracker = ProgressTracker::new(progress, bytes_total);
    let stats = run_block_unit(
        session,
        BlockUnitParams {
            geometry,
            change_map,
            exclusions,
            use_cbt,
            server_has_data: server_gen > 0 || in_progress,
            checkpoint_bytes,
            active_partition: None,
            base_bytes: 0,
            base_sent: 0,
            base_discarded: 0,
            abort_on_open_err: !in_progress,
        },
        &mut tracker,
        open_source,
    )?;

    commit_block_outcome(session, &mut tracker, server_gen, interval_secs, in_progress, stats, use_cbt)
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
        if !disk_in_progress {
            let _ = session.abort();
        }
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
            if !any_data_started && !disk_in_progress {
                let _ = session.abort();
            } else {
                session.finish_block_write_best_effort();
            }
            bail!("disk backup cancelled");
        }

        let part_in_progress = match session.select_partition(&plan.part_name, plan.geometry) {
            Ok(ip) => ip,
            Err(e) => {
                if !any_data_started && !disk_in_progress {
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

        let part_name = plan.part_name;
        let part_stats = run_block_unit(
            session,
            BlockUnitParams {
                geometry: plan.geometry,
                change_map: plan.change_map,
                exclusions: plan.exclusions,
                use_cbt,
                server_has_data: server_gen > 0 || disk_in_progress || part_in_progress,
                checkpoint_bytes,
                active_partition: Some(&part_name),
                base_bytes: completed_bytes,
                base_sent: total_stats.blocks_sent,
                base_discarded: total_stats.blocks_discarded,
                abort_on_open_err: !any_data_started && !disk_in_progress && !part_in_progress,
            },
            &mut tracker,
            |mask, excl| open_part(&part_name, mask, excl),
        )?;
        any_data_started = true;
        any_cbt |= use_cbt;

        accumulate_resync_stats(&mut total_stats, &part_stats);
        completed_bytes = completed_bytes.saturating_add(actual_work);
        tracker.bytes_done = completed_bytes;
        tracker.blocks_sent = total_stats.blocks_sent;
        tracker.blocks_discarded = total_stats.blocks_discarded;
    }

    commit_block_outcome(session, &mut tracker, server_gen, interval_secs, disk_in_progress, total_stats, any_cbt)
}

fn for_each_iter_span(
    iter: impl Iterator<Item = u64>,
    max_gap: u64,
    max_span: u32,
    mut f: impl FnMut(u64, u32, &[u64]) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let max_span_u64 = u64::from(max_span.max(1));
    let mut batch: Vec<u64> = Vec::new();
    for idx in iter {
        if let (Some(&start), Some(&prev)) = (batch.first(), batch.last()) {
            if idx == prev {
                continue;
            }
            debug_assert!(idx > prev);
            if idx.saturating_sub(prev) > max_gap || idx.saturating_sub(start) >= max_span_u64 {
                let count = (prev - start + 1) as u32;
                f(start, count, &batch)?;
                batch.clear();
            }
        }
        batch.push(idx);
    }
    if let (Some(&start), Some(&last)) = (batch.first(), batch.last()) {
        let count = (last - start + 1) as u32;
        f(start, count, &batch)?;
    }
    Ok(())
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

    validate_block_geometry(logical_size, block_size)?;
    if logical_size == 0 {
        return Ok(ResyncStats::default());
    }

    let n_blocks = block_count(logical_size, block_size);
    let bs = u64::from(block_size);
    let gb = u64::from(GROUP_BLOCKS);

    tracker.bytes_total = dirty_work_bytes(&plan.candidate_dirty, logical_size, block_size);
    tracker.transition(BackupPhase::Scanning, None);

    let mut sink = SessionResyncSink { session };
    let mut batcher = BlockWriteBatcher::new(&mut sink, block_size, n_blocks, checkpoint_bytes)?;

    // Phase 1: stream newly-sparse blocks against server L1 then L0 hashes with ZERO local disk
    // reads so newly punched sparse holes become `Discard` while already-sparse holes incur 0 RPCs.
    if plan.newly_sparse.has_any_set() {
        let mut non_zero_groups = Vec::new();
        let mut sparse_checked = 0u64;
        let sparse_groups =
            plan.newly_sparse.iter_set_in_range(0, n_blocks).filter(|&b| !plan.candidate_dirty.get(b)).map(|b| b / gb);
        for_each_iter_span(sparse_groups, SPARSE_L1_MAX_GAP, MAX_CLIENT_HASH_RANGE, |start, count, group_slice| {
            if batcher.sink_mut().session.is_cancelled() {
                bail!("file backup cancelled");
            }
            let l1_hashes = fetch_exact_hash_range(&mut batcher, 1, start, count)?;
            non_zero_groups.clear();
            for &g in group_slice {
                batcher.stats_mut().groups_compared += 1;
                if l1_hashes[(g - start) as usize] == HASH_ZERO {
                    batcher.stats_mut().groups_matched += 1;
                } else {
                    non_zero_groups.push(g);
                }
            }
            if !non_zero_groups.is_empty() {
                let l0_iter = non_zero_groups.iter().flat_map(|&g| {
                    let g_start = g.saturating_mul(gb);
                    let g_end = g_start.saturating_add(gb).min(n_blocks);
                    plan.newly_sparse.iter_set_in_range(g_start, g_end).filter(|&b| !plan.candidate_dirty.get(b))
                });
                for_each_iter_span(l0_iter, L0_MAX_GAP, MAX_CLIENT_HASH_RANGE, |l0_start, l0_count, blk_slice| {
                    if batcher.sink_mut().session.is_cancelled() {
                        bail!("file backup cancelled");
                    }
                    let l0_hashes = fetch_exact_hash_range(&mut batcher, 0, l0_start, l0_count)?;
                    batcher.stats_mut().l0_queries += 1;
                    for &blk in blk_slice {
                        if batcher.sink_mut().session.is_cancelled() {
                            bail!("file backup cancelled");
                        }
                        if l0_hashes[(blk - l0_start) as usize] != HASH_ZERO {
                            tracker.phase = BackupPhase::Uploading;
                            let off = blk * bs;
                            let len = block_len(logical_size, block_size, blk) as u64;
                            batcher.push_discard(off, len)?;
                        }
                        sparse_checked += 1;
                        if sparse_checked >= PROGRESS_BLOCK_STRIDE {
                            sparse_checked = 0;
                            batcher.maybe_keepalive()?;
                            let st = batcher.stats();
                            tracker.blocks_sent = st.blocks_sent;
                            tracker.blocks_discarded = st.blocks_discarded;
                            tracker.emit_throttled();
                        }
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })?;
    }

    // Phase 2: coalesce contiguous candidate dirty blocks up to `MAX_EXTENT_BYTES` (512 KiB) per
    // read, then compare against server L0 hashes to skip moved/defragged/ReFS-cloned runs.
    if plan.candidate_dirty.has_any_set() {
        let mut read_buf = vec![0u8; MAX_EXTENT_BYTES];
        let mut done_bytes = 0u64;
        let mut blocks_since_check = 0u64;
        for_each_iter_span(
            plan.candidate_dirty.iter_set_in_range(0, n_blocks),
            L0_MAX_GAP,
            MAX_CLIENT_HASH_RANGE,
            |start, count, blk_slice| {
                if batcher.sink_mut().session.is_cancelled() {
                    bail!("file backup cancelled");
                }
                let l0_hashes = fetch_exact_hash_range(&mut batcher, 0, start, count)?;
                batcher.stats_mut().l0_queries += 1;

                let mut idx = 0usize;
                while idx < blk_slice.len() {
                    if batcher.sink_mut().session.is_cancelled() {
                        bail!("file backup cancelled");
                    }
                    let run_start = blk_slice[idx];
                    let mut run_end = idx + 1;
                    let mut run_bytes = block_len(logical_size, block_size, run_start);
                    while run_end < blk_slice.len() {
                        let next_blk = blk_slice[run_end];
                        if next_blk != blk_slice[run_end - 1] + 1 {
                            break;
                        }
                        let next_len = block_len(logical_size, block_size, next_blk);
                        if run_bytes + next_len > read_buf.len() {
                            break;
                        }
                        run_bytes += next_len;
                        run_end += 1;
                    }

                    source.read_at(run_start * bs, &mut read_buf[..run_bytes])?;

                    let mut buf_off = 0usize;
                    for &blk in &blk_slice[idx..run_end] {
                        if batcher.sink_mut().session.is_cancelled() {
                            bail!("file backup cancelled");
                        }
                        let off = blk * bs;
                        let len = block_len(logical_size, block_size, blk);
                        let slice = &read_buf[buf_off..buf_off + len];
                        buf_off += len;

                        let local_hash = canonical_hash(slice);
                        let remote_hash = l0_hashes[(blk - start) as usize];
                        if local_hash != remote_hash {
                            tracker.phase = BackupPhase::Uploading;
                            if local_hash == HASH_ZERO {
                                batcher.push_discard(off, len as u64)?;
                            } else {
                                batcher.push_block_with_hash(off, slice, local_hash)?;
                            }
                        }
                        done_bytes = done_bytes.saturating_add(len as u64);
                        blocks_since_check += 1;
                        if blocks_since_check >= PROGRESS_BLOCK_STRIDE {
                            blocks_since_check = 0;
                            batcher.maybe_keepalive()?;
                            let st = batcher.stats();
                            tracker.bytes_done = done_bytes;
                            tracker.blocks_sent = st.blocks_sent;
                            tracker.blocks_discarded = st.blocks_discarded;
                            tracker.emit_throttled();
                        }
                    }
                    idx = run_end;
                }
                Ok(())
            },
        )?;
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
            if !in_progress {
                let _ = session.abort();
            }
            return Err(e);
        }
    };

    let mut tracker = ProgressTracker::new(progress, geometry.size_bytes);
    let res = if use_cbt {
        let plan = cbt_plan.expect("checked Some");
        upload_file_cbt_delta_tracked(
            session,
            &mut source,
            geometry.size_bytes,
            geometry.block_size,
            &plan,
            checkpoint_bytes,
            &mut tracker,
        )
    } else {
        let cfg = ResyncConfig {
            logical_size: geometry.size_bytes,
            block_size: geometry.block_size,
            window_bytes: DEFAULT_WINDOW_BYTES,
            checkpoint_bytes,
            server_has_data: server_gen > 0 || in_progress,
        };
        run_resync_tracked(session, &mut source, &cfg, &mut tracker, 0, None).map_err(Into::into)
    };
    // Drop `source` before commit so the shadow-copy handle closes before VSS completion.
    drop(source);
    let stats = match res {
        Ok(st) => st,
        Err(e) => {
            session.finish_block_write_best_effort();
            return Err(e);
        }
    };

    commit_block_outcome(session, &mut tracker, server_gen, interval_secs, in_progress, stats, use_cbt)
}

#[cfg(any(windows, test))]
fn build_volume_change_map(
    label: &str,
    lease: Option<&crate::cbt_hub::CaptureLease>,
    allocated: BlockMask,
    logical_size: u64,
    block_size: u32,
) -> ChangeMap {
    match lease.and_then(|l| l.dirty_mask_scaled(logical_size, block_size)) {
        Some(dirty_blocks) => ChangeMap { dirty_blocks, allocated_blocks: Some(allocated), full_resync: false },
        None => {
            if let Some(l) = lease
                && !l.full_resync()
                && l.volume_size_bytes() != logical_size
            {
                log::warn!(
                    "{label}: volume size changed ({} -> {}); falling back to full resync",
                    l.volume_size_bytes(),
                    logical_size
                );
            }
            ChangeMap { dirty_blocks: allocated, allocated_blocks: None, full_resync: true }
        }
    }
}

#[cfg(any(windows, test))]
fn fail_closed_change_map(change_map: &mut ChangeMap) {
    if let Some(allocated) = change_map.allocated_blocks.take() {
        change_map.dirty_blocks = allocated;
    }
    change_map.full_resync = true;
}

#[cfg(any(windows, test))]
#[allow(clippy::too_many_arguments)]
fn apply_exclusion_cbt_diff(
    label: &str,
    state_dir: &Path,
    key: ExclusionMapKey<'_>,
    prev_cbt: Option<&PersistedCbtState>,
    curr_exclusions: &ExclusionSet,
    logical_size: u64,
    block_size: u32,
    change_map: &mut ChangeMap,
) {
    if change_map.full_resync {
        return;
    }
    let Some(pcbt) = prev_cbt else {
        log::warn!("{label}: missing prior CBT cursor for exclusion diff; falling back to full resync");
        fail_closed_change_map(change_map);
        return;
    };
    if !pcbt.has_exclusions {
        if !curr_exclusions.is_empty() {
            ExclusionSet::empty().mark_symmetric_diff_blocks(curr_exclusions, block_size, &mut change_map.dirty_blocks);
        }
        return;
    }
    let prev_map = match PersistedExclusionMap::load(state_dir, key) {
        Ok(Some(m)) => m,
        Ok(None) => {
            log::warn!("{label}: prior exclusion map missing; falling back to full resync");
            fail_closed_change_map(change_map);
            return;
        }
        Err(e) => {
            log::warn!("{label}: prior exclusion map unreadable ({e:#}); falling back to full resync");
            fail_closed_change_map(change_map);
            return;
        }
    };
    if pcbt.head_snapshot.as_deref() != Some(prev_map.head_snapshot.as_str())
        || pcbt.continuity_id != prev_map.continuity_id
        || prev_map.logical_size != logical_size
    {
        log::warn!(
            "{label}: prior exclusion map mismatched with committed snapshot or volume size; falling back to full resync"
        );
        fail_closed_change_map(change_map);
        return;
    }
    prev_map.exclusions.mark_symmetric_diff_blocks(curr_exclusions, block_size, &mut change_map.dirty_blocks);
}

#[cfg(any(windows, test))]
fn commit_volume_cbt_lease(
    label: &str,
    lease: crate::cbt_hub::CaptureLease,
    expected_size: u64,
    server_gen: u64,
    snapshot: &str,
    has_exclusions: bool,
) -> Option<PersistedCbtState> {
    if lease.volume_size_bytes() != expected_size {
        log::warn!(
            "{label}: driver CBT volume size ({}) != backup logical size ({expected_size}); omitting CBT cursor so next run performs full resync",
            lease.volume_size_bytes()
        );
        return None;
    }
    lease.commit(server_gen, snapshot).map(|mut cbt| {
        cbt.has_exclusions = has_exclusions;
        cbt
    })
}

#[cfg(windows)]
mod win_backup {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{Read, Write};
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use anyhow::{Context, bail, ensure};
    use strata_blockio::hash::{MAX_EXTENT_BYTES, block_count};
    use strata_blockio::resync::{DEFAULT_CHECKPOINT_BYTES, ResyncSource};
    use strata_disk::layout::{DiskLayout, PartitionRole};
    use strata_disk::win::probe::{
        enumerate_physical_disks, probe_disk_layout, query_volume_extents, query_volume_filesystem,
        system_os_volume_guid,
    };
    use strata_disk::win::raw_io::{lock_volume_with_retry, read_aligned};
    use strata_proto::crypto::Ed25519Seed;
    use strata_proto::msg::BlockGeometry;
    use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, GENERIC_READ};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_COMPRESSED, FILE_FLAG_NO_BUFFERING, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows_sys::Win32::System::Ioctl::{FSCTL_ALLOW_EXTENDED_DASD_IO, FSCTL_UNLOCK_VOLUME};

    use super::{
        BlockBackupOutcome, ClientAuth, DynPipe, NetSession, PlannedPartitionBackup, ProgressCallback,
        apply_exclusion_cbt_diff, build_volume_change_map, commit_volume_cbt_lease, emit_phase,
        run_planned_block_backup, run_planned_disk_backup, run_planned_file_backup,
    };
    use crate::bitmap::BlockMask;
    use crate::cbt_hub::{SubscriberId, VolumeCbtHub};
    use crate::config::{
        DiskSelector, SourceTarget, SvcConfig, normalize_volume, parse_disk_selector, volume_drive_letter,
    };
    use crate::daemon::PersistedFileIdentity;
    use crate::exclusions::{ExclusionMapKey, ExclusionSet, PersistedExclusionMap};
    use crate::file_cbt::{
        FileDirtyPlan, PersistedExtentMap, RetrievalExtents, build_allocated_file_mask,
        intersect_extents_with_dirty_bitmap,
    };
    use crate::ipc::BackupPhase;
    use crate::tracker::{ChangeMap, PersistedCbtState};
    use crate::win::cbt::{capture_disk_with_hub, capture_volume_with_hub};
    use crate::win::{
        FILE_SHARE_ALL, OwnedHandle, PageAlignedBuf, enable_privileges, exclusions_win, file, iocp_reader,
        ioctl_no_data, open_device, query_disk_length, query_sector_size, refusals, vss,
    };

    fn with_configured_net_session<R>(
        cfg: &SvcConfig,
        seed: &Ed25519Seed,
        cancel: &Arc<AtomicBool>,
        f: impl FnOnce(&mut NetSession<DynPipe<'_>, DynPipe<'_>>) -> anyhow::Result<R>,
    ) -> anyhow::Result<R> {
        let server_pubkey = cfg.server_pubkey()?;
        let auth = ClientAuth::Seed(seed.clone());
        crate::win::appcontainer::with_net_session(
            &cfg.server,
            server_pubkey,
            &cfg.name,
            cfg.compression,
            &auth,
            true,
            Arc::clone(cancel),
            f,
        )
    }

    fn is_vss_cbt_filesystem(fs: Option<&str>) -> bool {
        fs.is_some_and(|f| f.eq_ignore_ascii_case("NTFS") || f.eq_ignore_ascii_case("ReFS"))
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
                    return Err(strata_blockio::Error::Cancelled);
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

    impl LockedVolumeOpenError {
        fn into_error(self) -> anyhow::Error {
            match self {
                LockedVolumeOpenError::Fallback(e) | LockedVolumeOpenError::Fatal(e) => e,
            }
        }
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

            lock_volume_with_retry(&handle, &device_path, &cancel).map_err(|e| {
                let cancelled = e.chain().any(|c| {
                    matches!(c.downcast_ref::<strata_blockio::Error>(), Some(strata_blockio::Error::Cancelled))
                });
                if cancelled { LockedVolumeOpenError::Fatal(e) } else { LockedVolumeOpenError::Fallback(e) }
            })?;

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
                    "volume {} length {actual_len} != expected length {expected_len}",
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

    enum VolumeBackupReader {
        Vss(iocp_reader::IocpVolumeReader),
        LockedVolume(LockedVolumeSliceReader),
    }

    impl ResyncSource for VolumeBackupReader {
        fn is_zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<bool> {
            match self {
                VolumeBackupReader::Vss(r) => r.is_zero_range(offset, len),
                VolumeBackupReader::LockedVolume(_) => Ok(false),
            }
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            match self {
                VolumeBackupReader::Vss(r) => r.read_at(offset, buf),
                VolumeBackupReader::LockedVolume(r) => r.read_at(offset, buf),
            }
        }
    }

    enum PreparedVolumeSource {
        Vss(iocp_reader::OpenedVolumeLayout),
        LockedVolume { volume_guid: String, logical_size: u64 },
    }

    pub struct PreparedVolumeBackup {
        source_name: String,
        geometry: BlockGeometry,
        interval_secs: Option<u64>,
        source: PreparedVolumeSource,
        change_map: ChangeMap,
        exclusions: ExclusionSet,
        expected_cbt: Option<PersistedCbtState>,
        cancel: Arc<AtomicBool>,
    }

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
            let source = self.source;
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
                move |read_mask, reader_exclusions| match source {
                    PreparedVolumeSource::Vss(layout) => {
                        let reader = iocp_reader::IocpVolumeReader::open_from_layout(
                            layout,
                            read_mask,
                            reader_exclusions,
                            cancel,
                        )?;
                        Ok(VolumeBackupReader::Vss(reader))
                    }
                    PreparedVolumeSource::LockedVolume { volume_guid, logical_size } => {
                        let reader = LockedVolumeSliceReader::open(&volume_guid, logical_size, cancel)
                            .map_err(LockedVolumeOpenError::into_error)?;
                        Ok(VolumeBackupReader::LockedVolume(reader))
                    }
                },
            )
        }
    }

    pub fn backup_volume_source(
        cfg: &SvcConfig,
        source_name: &str,
        cbt_hub: &VolumeCbtHub,
        prev_cbt: Option<PersistedCbtState>,
        seed: &Ed25519Seed,
        cancel: &Arc<AtomicBool>,
        progress: Option<ProgressCallback<'_>>,
    ) -> anyhow::Result<BlockBackupOutcome> {
        backup_volume_source_with(cfg, source_name, cbt_hub, prev_cbt, cancel, progress, |prepared| {
            with_configured_net_session(cfg, seed, cancel, |session| {
                prepared.execute(session, DEFAULT_CHECKPOINT_BYTES, progress)
            })
        })
    }

    pub fn backup_volume_source_with<F>(
        cfg: &SvcConfig,
        source_name: &str,
        cbt_hub: &VolumeCbtHub,
        prev_cbt: Option<PersistedCbtState>,
        cancel: &Arc<AtomicBool>,
        progress: Option<ProgressCallback<'_>>,
        run_transfer: F,
    ) -> anyhow::Result<BlockBackupOutcome>
    where
        F: FnOnce(PreparedVolumeBackup) -> anyhow::Result<BlockBackupOutcome>,
    {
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
        let check =
            refusals::check_volume(raw_vol).with_context(|| format!("refusal check failed for {source_name}"))?;

        check_cancel()?;
        let fs_name = query_volume_filesystem(&check.volume_guid);
        let try_vss = fs_name.as_deref().is_none_or(|fs| is_vss_cbt_filesystem(Some(fs)));
        let (snapshot, lease) = if try_vss {
            emit_phase(progress, BackupPhase::Snapshotting, 0, 0, None);
            match capture_volume_with_hub(
                cbt_hub,
                &check.volume_guid,
                SubscriberId::source(source_name),
                prev_cbt.as_ref(),
                &format!("volume {source_name}"),
                || vss::VssSnapshot::create(&check.volume_guid, cancel),
            ) {
                Ok((snap, l)) => (Some(snap), l),
                Err(err) if vss::is_vss_volume_not_supported(&err) => {
                    log::warn!(
                        "source {source_name}: VSS does not support {} ({err:#}); falling back to locked-volume full resync",
                        check.volume_guid
                    );
                    (None, None)
                }
                Err(err) => return Err(err),
            }
        } else {
            log::info!(
                "source {source_name}: non-VSS filesystem ({}); using locked-volume full resync",
                fs_name.as_deref().unwrap_or("unknown")
            );
            (None, None)
        };

        check_cancel()?;
        emit_phase(progress, BackupPhase::Scanning, 0, 0, None);
        let (logical_size, source, change_map, exclusions) = if let Some(snap) = snapshot.as_ref() {
            let mut layout = iocp_reader::query_volume_layout(snap.device_object(), block_size)?;
            let geom = layout.geometry();
            emit_phase(progress, BackupPhase::Scanning, 0, geom.logical_size, None);
            check_cancel()?;
            let exclusions = if geom.is_ntfs {
                exclusions_win::collect_volume_exclusions(
                    snap.device_object(),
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
            let mut change_map = build_volume_change_map(
                &format!("source {source_name}"),
                lease.as_ref(),
                allocated,
                geom.logical_size,
                block_size,
            );
            apply_exclusion_cbt_diff(
                &format!("source {source_name}"),
                &cfg.state_dir,
                ExclusionMapKey::Volume { source: source_name },
                prev_cbt.as_ref(),
                &exclusions,
                geom.logical_size,
                block_size,
                &mut change_map,
            );
            (geom.logical_size, PreparedVolumeSource::Vss(layout), change_map, exclusions)
        } else {
            let dev_path = check.volume_guid.trim_end_matches('\\');
            let probe_handle = open_device(dev_path, 0, FILE_SHARE_ALL, 0)
                .with_context(|| format!("opening {dev_path} to query length"))?;
            let logical_size = query_disk_length(&probe_handle, None, dev_path)?;
            drop(probe_handle);
            emit_phase(progress, BackupPhase::Scanning, 0, logical_size, None);
            if !src.exclude_globs.is_empty() {
                log::warn!("source {source_name}: skipping cluster-level exclusions on non-VSS volume");
            }
            let n_blocks = block_count(logical_size, block_size);
            let change_map =
                ChangeMap { dirty_blocks: BlockMask::all_set(n_blocks), allocated_blocks: None, full_resync: true };
            (
                logical_size,
                PreparedVolumeSource::LockedVolume { volume_guid: check.volume_guid.clone(), logical_size },
                change_map,
                ExclusionSet::empty(),
            )
        };
        let expected_cbt = if change_map.full_resync { None } else { prev_cbt };
        let has_exclusions = !exclusions.is_empty();
        let persisted_exclusions = (lease.is_some() && has_exclusions).then(|| exclusions.clone());

        let prepared = PreparedVolumeBackup {
            source_name: source_name.to_string(),
            geometry: BlockGeometry { size_bytes: logical_size, block_size },
            interval_secs,
            source,
            change_map,
            exclusions,
            expected_cbt,
            cancel: Arc::clone(cancel),
        };
        // `PreparedVolumeBackup::execute` drops the reader (closing the shadow-copy or volume-lock
        // handle) before returning so `snapshot.complete()` below can cleanly delete the shadow copy.
        let mut outcome = {
            let _low_prio = crate::win::LowPriorityGuard::enter();
            run_transfer(prepared)?
        };

        outcome.cbt_state = lease.and_then(|l| {
            commit_volume_cbt_lease(
                &format!("source {source_name}"),
                l,
                logical_size,
                outcome.server_gen,
                &outcome.snapshot,
                has_exclusions,
            )
        });
        if let (Some(cbt_st), Some(exclusions)) = (&outcome.cbt_state, persisted_exclusions)
            && let Some(snap) = cbt_st.head_snapshot.as_ref()
        {
            outcome.volume_exclusions = Some(PersistedExclusionMap {
                head_snapshot: snap.clone(),
                continuity_id: cbt_st.continuity_id,
                logical_size,
                exclusions,
            });
        }

        // Non-cancellable completion so VSS writers receive `BackupComplete` after commit; any
        // non-fatal teardown warning is logged rather than failing an already-committed backup.
        if let Some(snapshot) = snapshot
            && let Err(e) = snapshot.complete()
        {
            log::warn!("post-commit VSS completion warning for {source_name}: {e:#}");
        }
        Ok(outcome)
    }

    pub struct PreparedFileBackup {
        source_name: String,
        geometry: BlockGeometry,
        interval_secs: Option<u64>,
        reader: file::ShadowFileReader,
        cbt_plan: Option<FileDirtyPlan>,
        expected_cbt: Option<PersistedCbtState>,
    }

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

    #[allow(clippy::too_many_arguments)]
    pub fn backup_file_source(
        cfg: &SvcConfig,
        source_name: &str,
        cbt_hub: &VolumeCbtHub,
        prev_cbt: Option<PersistedCbtState>,
        prev_file_identity: Option<PersistedFileIdentity>,
        seed: &Ed25519Seed,
        cancel: &Arc<AtomicBool>,
        progress: Option<ProgressCallback<'_>>,
    ) -> anyhow::Result<BlockBackupOutcome> {
        backup_file_source_with(cfg, source_name, cbt_hub, prev_cbt, prev_file_identity, cancel, progress, |prepared| {
            with_configured_net_session(cfg, seed, cancel, |session| {
                prepared.execute(session, DEFAULT_CHECKPOINT_BYTES, progress)
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn backup_file_source_with<F>(
        cfg: &SvcConfig,
        source_name: &str,
        cbt_hub: &VolumeCbtHub,
        prev_cbt: Option<PersistedCbtState>,
        prev_file_identity: Option<PersistedFileIdentity>,
        cancel: &Arc<AtomicBool>,
        progress: Option<ProgressCallback<'_>>,
        run_transfer: F,
    ) -> anyhow::Result<BlockBackupOutcome>
    where
        F: FnOnce(PreparedFileBackup) -> anyhow::Result<BlockBackupOutcome>,
    {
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
        let (snapshot, lease) = capture_volume_with_hub(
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
            log::info!(
                "file source {source_name}: FILE_ATTRIBUTE_COMPRESSED set; falling back to full checksum resync"
            );
            (None, None)
        } else if let Some(cs) = cluster_size {
            match exclusions_win::query_retrieval_extents_cancellable(&file_handle, info.file_size, cancel)? {
                RetrievalExtents::Mapped(extents) => {
                    let alloc_limit = info.file_size.min(valid_data_length.unwrap_or(info.file_size));
                    let alloc = build_allocated_file_mask(alloc_limit, block_size, cs, &extents);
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
        let mut outcome = {
            let _low_prio = crate::win::LowPriorityGuard::enter();
            run_transfer(prepared)?
        };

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

    fn match_single_disk(selector: &str, matches: &[u32], is_sys: impl Fn(u32) -> bool) -> anyhow::Result<(u32, bool)> {
        match matches {
            [disk_num] => Ok((*disk_num, is_sys(*disk_num))),
            [] => bail!("no physical disk matched selector {selector:?}"),
            many => bail!("disk selector {selector:?} matched multiple disks: {many:?}"),
        }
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
                let matches: Vec<u32> = enumerate_physical_disks()?
                    .into_iter()
                    .filter(|d| d.disk_guid == Some(target))
                    .map(|d| d.disk_number)
                    .collect();
                match_single_disk(selector, &matches, is_sys)
            }
            DiskSelector::Mbr(sig) => {
                let matches: Vec<u32> = enumerate_physical_disks()?
                    .into_iter()
                    .filter(|d| d.mbr_signature == Some(sig))
                    .map(|d| d.disk_number)
                    .collect();
                match_single_disk(selector, &matches, is_sys)
            }
            DiskSelector::Serial(serial) => {
                let matches: Vec<u32> = enumerate_physical_disks()?
                    .into_iter()
                    .filter(|d| d.serial.trim() == serial)
                    .map(|d| d.disk_number)
                    .collect();
                match_single_disk(selector, &matches, is_sys)
            }
        }
    }

    enum DiskPartReader {
        Vss(iocp_reader::IocpVolumeReader),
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
                            let reader = iocp_reader::IocpVolumeReader::open_from_layout(
                                layout,
                                read_mask,
                                reader_exclusions,
                                Arc::clone(&cancel),
                            )?;
                            Ok(DiskPartReader::Vss(reader))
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

    pub fn backup_disk_source(
        cfg: &SvcConfig,
        source_name: &str,
        cbt_hub: &VolumeCbtHub,
        prev_partition_cbt: BTreeMap<String, PersistedCbtState>,
        seed: &Ed25519Seed,
        cancel: &Arc<AtomicBool>,
        progress: Option<ProgressCallback<'_>>,
    ) -> anyhow::Result<BlockBackupOutcome> {
        backup_disk_source_with(cfg, source_name, cbt_hub, prev_partition_cbt, cancel, progress, |prepared| {
            with_configured_net_session(cfg, seed, cancel, |session| {
                prepared.execute(session, DEFAULT_CHECKPOINT_BYTES, progress)
            })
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
        let (vss_snap, part_leases) = if vss_guids.is_empty() {
            (None, BTreeMap::new())
        } else {
            emit_phase(progress, BackupPhase::Snapshotting, 0, total_part_bytes, None);
            let (snap, leases) =
                capture_disk_with_hub(cbt_hub, source_name, &cbt_targets, &prev_partition_cbt, || {
                    let snap = vss::VssSnapshot::create_set(&vss_guids, &optional_vss_guids, cancel)?;
                    let snapshotted_parts: BTreeSet<String> = cbt_targets
                        .iter()
                        .filter(|(_, vol_guid)| snap.device_object_for(vol_guid).is_some())
                        .map(|(part_name, _)| (*part_name).to_string())
                        .collect();
                    Ok((snap, snapshotted_parts))
                })?;
            (Some(snap), leases)
        };

        check_cancel()?;
        let mut plans = Vec::with_capacity(probed.layout.partitions.len());
        let mut sources = BTreeMap::new();
        let mut part_lengths = BTreeMap::new();
        let mut part_exclusions = BTreeMap::new();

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
                part_lengths.insert(part.part_name.clone(), part.length_bytes);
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
                let mut change_map = build_volume_change_map(
                    &format!("partition {}", part.part_name),
                    part_leases.get(&part.part_name),
                    allocated,
                    geom.logical_size,
                    block_size,
                );
                apply_exclusion_cbt_diff(
                    &format!("disk {source_name} partition {}", part.part_name),
                    &cfg.state_dir,
                    ExclusionMapKey::DiskPartition { source: source_name, part: &part.part_name },
                    prev_partition_cbt.get(&part.part_name),
                    &exclusions,
                    geom.logical_size,
                    block_size,
                    &mut change_map,
                );
                if part_leases.contains_key(&part.part_name) && !exclusions.is_empty() {
                    part_exclusions.insert(part.part_name.clone(), exclusions.clone());
                }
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
        let mut outcome = {
            let _low_prio = crate::win::LowPriorityGuard::enter();
            run_transfer(prepared)?
        };

        let mut committed_cbt = BTreeMap::new();
        let mut committed_exclusions = BTreeMap::new();
        for (part_name, lease) in part_leases {
            let Some(&expected_size) = part_lengths.get(&part_name) else {
                log::warn!(
                    "disk {source_name} partition {part_name}: missing expected partition length; omitting CBT cursor"
                );
                continue;
            };
            let excl = part_exclusions.remove(&part_name);
            let has_exclusions = excl.is_some();
            if let Some(cbt) = commit_volume_cbt_lease(
                &format!("disk {source_name} partition {part_name}"),
                lease,
                expected_size,
                outcome.server_gen,
                &outcome.snapshot,
                has_exclusions,
            ) {
                if let (Some(exclusions), Some(snap)) = (excl, cbt.head_snapshot.as_ref()) {
                    committed_exclusions.insert(
                        part_name.clone(),
                        PersistedExclusionMap {
                            head_snapshot: snap.clone(),
                            continuity_id: cbt.continuity_id,
                            logical_size: expected_size,
                            exclusions,
                        },
                    );
                }
                committed_cbt.insert(part_name, cbt);
            }
        }
        outcome.partition_cbt = committed_cbt;
        outcome.partition_exclusions = committed_exclusions;

        if let Some(snapshot) = vss_snap
            && let Err(e) = snapshot.complete()
        {
            log::warn!("post-commit VSS completion warning for {source_name}: {e:#}");
        }
        Ok(outcome)
    }
}

#[cfg(windows)]
pub use win_backup::{
    PreparedDiskBackup, PreparedFileBackup, PreparedVolumeBackup, backup_disk_source, backup_disk_source_with,
    backup_file_source, backup_file_source_with, backup_volume_source, backup_volume_source_with,
    resolve_disk_selector,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{self, ErrorKind, Read, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use strata_blockio::hash::{HASH_ZERO, block_count, block_len};
    use strata_blockio::pipe::{ReadOp, WriteOp};
    use strata_blockio::resync::ResyncSource;
    use strata_blockio::store::BlockStore;
    use strata_proto::crypto::{Ed25519Seed, Role, TlsEkm};
    use strata_proto::msg::{BlockGeometry, ErrorCode, SourceInfo};
    use strata_proto::session::Compression;

    use super::{
        ClientAuth, NetSession, PlannedPartitionBackup, run_planned_block_backup, run_planned_disk_backup,
        run_planned_file_backup,
    };
    use crate::bitmap::BlockMask;
    use crate::daemon::MemoryPipeEnd;
    use crate::exclusions::ExclusionSet;
    use crate::file_cbt::FileDirtyPlan;
    use crate::ipc::{
        BackupPhase, BackupProgress, HASH_CHUNK_MAX, LAYOUT_IPC_CHUNK, MAX_LIST_SOURCES, RestoreMode, WReq, WResp,
        recv_msg, send_msg,
    };
    use crate::restore::{FileRestoreTarget, run_block_restore};
    use crate::tracker::{ChangeMap, PersistedCbtState};

    fn cbt_cursor_for(server_gen: u64, head_snapshot: Option<&str>) -> PersistedCbtState {
        PersistedCbtState {
            continuity_id: [0x22; 16],
            server_gen,
            head_snapshot: head_snapshot.map(str::to_string),
            next_epoch_id: 2,
            has_exclusions: false,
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

    fn connect_test_session<C: Read + Write, D: Read + Write>(ctl: C, data: D) -> NetSession<C, D> {
        let seed = Ed25519Seed::generate();
        let spk = Ed25519Seed::generate().public_key();
        NetSession::connect(ctl, data, "127.0.0.1:7420", spk, "win11", Compression::Off, &ClientAuth::Seed(seed))
            .unwrap()
    }

    fn test_auth_handshake(ctl: &mut MemoryPipeEnd) {
        assert!(matches!(recv_msg::<_, WReq>(ctl).unwrap(), Some(WReq::Init { .. })));
        send_msg(ctl, &WResp::SignAuth { tls_ekm: TlsEkm([0x11; 32]), nonce: [0x22; 32] }).unwrap();
        assert!(matches!(recv_msg::<_, WReq>(ctl).unwrap(), Some(WReq::AuthSignature { .. })));
        send_msg(ctl, &WResp::AuthOk { role: Role::ReadWrite }).unwrap();
    }

    #[test]
    fn data_pipe_write_error_recovers_structured_server_error() {
        for kind in [ErrorKind::BrokenPipe, ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted] {
            let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(4096);
            let child = std::thread::spawn(move || {
                test_auth_handshake(&mut c_ctl);
                assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::StartBlockWrite));
                send_msg(&mut c_ctl, &WResp::Ok).unwrap();
                assert_eq!(
                    recv_msg::<_, WReq>(&mut c_ctl).unwrap(),
                    Some(WReq::HashRange { source: None, snapshot: None, level: 0, start_index: 0, count: 0 })
                );
                send_msg(&mut c_ctl, &WResp::error(ErrorCode::Validation, "block 3 hash mismatch")).unwrap();
            });

            let mut sess = connect_test_session(p_ctl, FailWritePipe(kind));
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
    fn abort_does_not_write_to_data_pipe_and_response_caps_reject_excess() {
        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let child = std::thread::spawn(move || {
            test_auth_handshake(&mut c_ctl);
            // 1. Oversized HashChunk (> requested count) must be rejected by NetSession.
            assert!(matches!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::HashRange { count: 2, .. })));
            send_msg(&mut c_ctl, &WResp::HashChunk { hashes: vec![[1u8; 16]; 3] }).unwrap();
            // 2. Empty HashChunk must fail closed (prevents infinite empty-chunk IPC DoS).
            assert!(matches!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::HashRange { count: 2, .. })));
            send_msg(&mut c_ctl, &WResp::HashChunk { hashes: Vec::new() }).unwrap();
            // 3. Empty DiskLayoutChunk must fail closed (prevents infinite empty-chunk IPC DoS).
            assert!(matches!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::GetDiskLayout { .. })));
            send_msg(&mut c_ctl, &WResp::DiskLayoutChunk { data: Vec::new() }).unwrap();
            // 4. Abort during StartBlockWrite must arrive on ctl even when data pipe always errors.
            assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::StartBlockWrite));
            send_msg(&mut c_ctl, &WResp::Ok).unwrap();
            assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::Abort));
            send_msg(&mut c_ctl, &WResp::Ok).unwrap();
            // 5. ListSources exceeding MAX_LIST_SOURCES must fail closed.
            assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::ListSources));
            let sample =
                SourceInfo { name: "s".into(), kind: strata_proto::msg::SourceKind::Block, snapshots: 0, newest: None };
            for _ in 0..=MAX_LIST_SOURCES {
                if send_msg(&mut c_ctl, &WResp::Source(sample.clone())).is_err() {
                    break;
                }
            }
        });

        let mut sess = connect_test_session(p_ctl, FailWritePipe(ErrorKind::WouldBlock));
        let hash_err = sess.hash_range(None, None, 0, 0, 2).unwrap_err();
        assert!(hash_err.to_string().contains("returned 3 hashes"), "{hash_err:#}");

        let empty_hash_err = sess.hash_range(None, None, 0, 0, 2).unwrap_err();
        assert!(empty_hash_err.to_string().contains("empty HashChunk"), "{empty_hash_err:#}");

        let empty_layout_err = sess.get_disk_layout("disk", "snap1").unwrap_err();
        assert!(empty_layout_err.to_string().contains("empty DiskLayoutChunk"), "{empty_layout_err:#}");

        sess.start_block_write().unwrap();
        sess.abort().unwrap();

        let list_err = sess.list_sources().unwrap_err();
        assert!(list_err.to_string().contains("MAX_LIST_SOURCES"), "{list_err:#}");
        drop(sess);
        child.join().unwrap();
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
        assert!(!sess.in_block_write, "broken data pipe error must clear in_block_write");

        drop(sess);
        drop(unused_data);
        net_child.join().unwrap().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn net_child_rejects_commit_on_premature_data_pipe_eof() {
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
            // Session must close without ever receiving `Msg::Commit`.
            assert!(authed.session.reader.recv().is_err());
        });

        let (mut p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (p_data, mut c_data) = MemoryPipeEnd::pair(64 * 1024);
        let net_child = std::thread::spawn(move || crate::net_child::run_net_child(&mut c_ctl, &mut c_data));

        send_msg(
            &mut p_ctl,
            &WReq::Init {
                server: addr,
                server_pubkey: srv_pk.0,
                client: "win11".into(),
                compression: Compression::Off,
            },
        )
        .unwrap();
        let WResp::SignAuth { tls_ekm, nonce } = recv_msg::<_, WResp>(&mut p_ctl).unwrap().unwrap() else {
            panic!("expected SignAuth");
        };
        let msg = client_auth_message(&srv_pk, &tls_ekm, &nonce);
        let sig = cli_seed.sign(msg.as_slice());
        send_msg(&mut p_ctl, &WReq::AuthSignature { pubkey: cli_pk.0, sig }).unwrap();
        assert!(matches!(recv_msg::<_, WResp>(&mut p_ctl).unwrap(), Some(WResp::AuthOk { .. })));

        let geom = BlockGeometry { size_bytes: 65_536, block_size: 65_536 };
        send_msg(&mut p_ctl, &WReq::BeginBlockBackup { source: "data".into(), geometry: geom, base_gen: None })
            .unwrap();
        assert!(matches!(recv_msg::<_, WResp>(&mut p_ctl).unwrap(), Some(WResp::BlockReady { .. })));
        send_msg(&mut p_ctl, &WReq::StartBlockWrite).unwrap();
        assert_eq!(recv_msg::<_, WResp>(&mut p_ctl).unwrap(), Some(WResp::Ok));

        // Close data pipe without `WriteOp::Finish`, then attempt commit.
        drop(p_data);
        send_msg(&mut p_ctl, &WReq::BlockCommit { generation: 1, interval_secs: None }).unwrap();
        let resp = recv_msg::<_, WResp>(&mut p_ctl).unwrap().unwrap();
        assert!(
            matches!(&resp, WResp::Error { code: ErrorCode::Internal, message } if message.contains("before Finish")),
            "expected premature EOF error, got {resp:?}"
        );

        drop(p_ctl);
        net_child.join().unwrap().unwrap();
        server.join().unwrap();
    }

    struct CountingMaskedSource<'a> {
        image: &'a [u8],
        block_size: u32,
        read_mask: BlockMask,
        exclusions: ExclusionSet,
        blocks_read: Arc<Mutex<Vec<u64>>>,
        read_calls: Arc<AtomicUsize>,
    }

    impl<'a> CountingMaskedSource<'a> {
        fn new(
            image: &'a [u8],
            block_size: u32,
            read_mask: BlockMask,
            exclusions: ExclusionSet,
            blocks_read: Arc<Mutex<Vec<u64>>>,
        ) -> Self {
            Self { image, block_size, read_mask, exclusions, blocks_read, read_calls: Arc::new(AtomicUsize::new(0)) }
        }
    }

    impl ResyncSource for CountingMaskedSource<'_> {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            self.read_calls.fetch_add(1, Ordering::AcqRel);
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

    #[derive(Default)]
    struct FakeWorkerControls {
        force_in_progress: AtomicBool,
        force_head_override: Mutex<Option<String>>,
        force_part_in_progress: Mutex<Option<String>>,
        abort_count: AtomicUsize,
    }

    fn drain_write_ops(s: &mut BlockStore, data: &mut MemoryPipeEnd, stop_seq: Option<u64>) {
        loop {
            match WriteOp::read_from(data).unwrap().expect("WriteOp before marker") {
                WriteOp::Extent { offset, hashes, data } => s.write_extent(offset, &data, &hashes).unwrap(),
                WriteOp::Discard { offset, len } => s.discard(offset, len).unwrap(),
                WriteOp::Checkpoint { seq } => {
                    s.checkpoint().unwrap();
                    if let Some(expected) = stop_seq {
                        assert_eq!(seq, expected);
                        break;
                    }
                }
                WriteOp::Finish => {
                    assert!(stop_seq.is_none(), "unexpected Finish before Checkpoint");
                    s.checkpoint().unwrap();
                    break;
                }
            }
        }
    }

    fn send_hashes(ctl: &mut MemoryPipeEnd, s: &mut BlockStore, level: u8, start_index: u64, count: u32) {
        let hashes = s.read_hash_range(level, start_index, count).unwrap();
        for chunk in hashes.chunks(HASH_CHUNK_MAX) {
            send_msg(ctl, &WResp::HashChunk { hashes: chunk.to_vec() }).unwrap();
        }
        send_msg(ctl, &WResp::ListEnd).unwrap();
    }

    fn stream_restore(ctl: &mut MemoryPipeEnd, data: &mut MemoryPipeEnd, s: &mut BlockStore, mode: RestoreMode) {
        let size_bytes = s.logical_size();
        let bs = s.block_size();
        send_msg(ctl, &WResp::BlockRestoreReady { size_bytes, block_size: bs }).unwrap();
        let mut buf = Vec::new();
        let blocks: Vec<u64> = match mode {
            RestoreMode::Full => (0..block_count(size_bytes, bs)).collect(),
            RestoreMode::Ranges { ranges } => {
                ranges.into_iter().flat_map(|(st, cnt)| st..st + u64::from(cnt)).collect()
            }
            RestoreMode::Delta { .. } => panic!("unexpected Delta mode in test"),
        };
        for b in blocks {
            let off = b * u64::from(bs);
            let h = s.read_block(b, &mut buf).unwrap();
            if h == HASH_ZERO {
                ReadOp::Discard { offset: off, len: block_len(size_bytes, bs, b) as u64 }.write_to(data).unwrap();
            } else {
                ReadOp::Extent { offset: off, hashes: vec![h], data: buf.clone() }.write_to(data).unwrap();
            }
        }
        ReadOp::Done.write_to(data).unwrap();
        data.flush().unwrap();
        send_msg(ctl, &WResp::Restored).unwrap();
    }

    fn run_fake_worker_server(
        mut ctl: MemoryPipeEnd,
        mut data: MemoryPipeEnd,
        store_root: PathBuf,
        controls: Arc<FakeWorkerControls>,
    ) {
        let mut stores: BTreeMap<String, BlockStore> = BTreeMap::new();
        let mut active_key = String::new();
        let mut in_write = false;
        let mut layout_buf = Vec::new();
        let mut committed_layout = Vec::new();
        let mut server_gen = 0u64;
        let mut head_snapshot: Option<String> = None;

        while let Some(req) = recv_msg::<_, WReq>(&mut ctl).unwrap() {
            match req {
                WReq::Init { .. } => {
                    send_msg(&mut ctl, &WResp::SignAuth { tls_ekm: TlsEkm([0x11; 32]), nonce: [0x22; 32] }).unwrap();
                }
                WReq::AuthSignature { .. } => send_msg(&mut ctl, &WResp::AuthOk { role: Role::ReadWrite }).unwrap(),
                WReq::BeginBlockBackup { geometry, .. } => {
                    active_key.clear();
                    let dir = store_root.join("block");
                    std::fs::create_dir_all(&dir).unwrap();
                    let s = stores.entry(String::new()).or_insert_with(|| {
                        BlockStore::open_path(&dir, false, Some((geometry.size_bytes, geometry.block_size))).unwrap()
                    });
                    if s.logical_size() != geometry.size_bytes {
                        s.resize(geometry.size_bytes).unwrap();
                    }
                    let in_progress = controls.force_in_progress.swap(false, Ordering::AcqRel);
                    let reported_head =
                        controls.force_head_override.lock().unwrap().take().or_else(|| head_snapshot.clone());
                    send_msg(&mut ctl, &WResp::BlockReady { server_gen, head_snapshot: reported_head, in_progress })
                        .unwrap();
                }
                WReq::BeginDiskBackup { .. } => {
                    layout_buf.clear();
                    active_key.clear();
                    let in_progress = controls.force_in_progress.swap(false, Ordering::AcqRel);
                    send_msg(
                        &mut ctl,
                        &WResp::BlockReady { server_gen, head_snapshot: head_snapshot.clone(), in_progress },
                    )
                    .unwrap();
                }
                WReq::PutDiskLayoutChunk { data: chunk, final_chunk } => {
                    layout_buf.extend_from_slice(&chunk);
                    if final_chunk {
                        committed_layout = std::mem::take(&mut layout_buf);
                    }
                    send_msg(&mut ctl, &WResp::Ok).unwrap();
                }
                WReq::SelectPartition { part, geometry } => {
                    if std::mem::take(&mut in_write) {
                        drain_write_ops(stores.get_mut(&active_key).unwrap(), &mut data, None);
                    }
                    let dir = store_root.join(&part);
                    std::fs::create_dir_all(&dir).unwrap();
                    stores.entry(part.clone()).or_insert_with(|| {
                        BlockStore::open_path(&dir, false, Some((geometry.size_bytes, geometry.block_size))).unwrap()
                    });
                    let ip = {
                        let mut guard = controls.force_part_in_progress.lock().unwrap();
                        if guard.as_deref() == Some(part.as_str()) {
                            guard.take();
                            true
                        } else {
                            false
                        }
                    };
                    active_key = part;
                    send_msg(&mut ctl, &WResp::PartitionReady { in_progress: ip }).unwrap();
                }
                WReq::StartBlockWrite => {
                    in_write = true;
                    send_msg(&mut ctl, &WResp::Ok).unwrap();
                }
                WReq::Abort => {
                    in_write = false;
                    controls.abort_count.fetch_add(1, Ordering::AcqRel);
                    send_msg(&mut ctl, &WResp::Ok).unwrap();
                }
                WReq::HashRange { level, start_index, count, .. } => {
                    send_hashes(&mut ctl, stores.get_mut(&active_key).unwrap(), level, start_index, count);
                }
                WReq::HashPartitionRange { part, level, start_index, count, .. } => {
                    send_hashes(&mut ctl, stores.get_mut(&part).unwrap(), level, start_index, count);
                }
                WReq::BlockCheckpoint { seq } => {
                    drain_write_ops(stores.get_mut(&active_key).unwrap(), &mut data, Some(seq));
                    send_msg(&mut ctl, &WResp::CheckpointAck { seq }).unwrap();
                }
                WReq::BlockCommit { generation, .. } => {
                    if std::mem::take(&mut in_write) {
                        drain_write_ops(stores.get_mut(&active_key).unwrap(), &mut data, None);
                    }
                    server_gen = generation;
                    let snap = format!("strata-test-g{generation}");
                    head_snapshot = Some(snap.clone());
                    send_msg(&mut ctl, &WResp::Committed { snapshot: snap }).unwrap();
                }
                WReq::GetDiskLayout { .. } => {
                    for chunk in committed_layout.chunks(LAYOUT_IPC_CHUNK) {
                        send_msg(&mut ctl, &WResp::DiskLayoutChunk { data: chunk.to_vec() }).unwrap();
                    }
                    send_msg(&mut ctl, &WResp::ListEnd).unwrap();
                }
                WReq::BeginBlockRestore { mode, .. } => {
                    stream_restore(&mut ctl, &mut data, stores.get_mut("").unwrap(), mode);
                }
                WReq::BeginPartitionRestore { part, mode, .. } => {
                    stream_restore(&mut ctl, &mut data, stores.get_mut(&part).unwrap(), mode);
                }
                WReq::Rebase { .. } => send_msg(&mut ctl, &WResp::Ok).unwrap(),
                other => panic!("unexpected WReq in fake worker server: {other:?}"),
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
    fn live_cbt_baseline_incremental_exclusions_fallback_and_cancel() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let tmp = std::env::temp_dir().join(format!("strata-cbt-unit-{}", hex::encode(rnd)));
        let store_dir = tmp.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();

        let bs = 65_536u32;
        let bs_u = bs as usize;
        let logical_size = 20 * u64::from(bs) + 1_234;
        let n_blocks = block_count(logical_size, bs);
        let geom = BlockGeometry { size_bytes: logical_size, block_size: bs };

        let mut image = vec![0u8; logical_size as usize];
        for b in [0, 1, 4, 5, 6, 7, 8, 12, 20] {
            let s = b * bs_u;
            let e = (s + bs_u).min(image.len());
            image[s..e].fill((b as u8) + 0x20);
        }
        let mut allocated = BlockMask::empty(n_blocks);
        for b in [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 20] {
            allocated.set(b);
        }
        // Block 6: FullSkip; block 7: Partial (4K..12K); block 8: Partial (0..4K) masking to zeros.
        let exclusions = ExclusionSet::from_ranges(
            [
                (6 * u64::from(bs))..(7 * u64::from(bs)),
                (7 * u64::from(bs) + 4_096)..(7 * u64::from(bs) + 12_288),
                (8 * u64::from(bs))..(8 * u64::from(bs) + 4_096),
            ],
            logical_size,
        );

        let controls = Arc::new(FakeWorkerControls::default());
        let (p_ctl, c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (p_data, c_data) = MemoryPipeEnd::pair(4 * 1024 * 1024);
        let server_ctrl = Arc::clone(&controls);
        let server_dir = store_dir.clone();
        let server = std::thread::spawn(move || run_fake_worker_server(c_ctl, c_data, server_dir, server_ctrl));
        let mut sess = connect_test_session(p_ctl, p_data);

        // 0. Reader open failure after `BeginBlockBackup` must send `Abort`.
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
        assert_eq!(controls.abort_count.load(Ordering::Acquire), 1);

        // 1. Baseline resync (gen 1).
        let events1 = Mutex::new(Vec::new());
        let cb1 = |p: BackupProgress| events1.lock().unwrap().push(p);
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
            |mask, excl| Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::new(Mutex::new(Vec::new())))),
        )
        .unwrap();
        assert!(!out1.used_cbt);
        assert_eq!(out1.server_gen, 1);
        let ev1 = events1.into_inner().unwrap();
        assert_eq!(ev1.last().unwrap().phase, BackupPhase::Committing);
        assert_eq!(ev1.last().unwrap().bytes_done, geom.size_bytes);

        // 2. Incremental CBT (gen 2): TRIM, FullSkip, Partial exclusion, zeroed block, and throttling.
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

        let reads2 = Arc::new(Mutex::new(Vec::new()));
        let expected1 = cbt_cursor_for(out1.server_gen, Some(&out1.snapshot));
        let events2 = Mutex::new(Vec::new());
        let cb2 = |p: BackupProgress| events2.lock().unwrap().push(p);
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
                assert_eq!(excl, exclusions);
                assert_eq!(mask.iter_set().collect::<Vec<_>>(), vec![2, 3, 4, 7, 8]);
                Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::clone(&reads2)))
            },
        )
        .unwrap();
        assert!(out2.used_cbt);
        assert_eq!((out2.stats.blocks_sent, out2.stats.blocks_discarded), (3, 4));
        assert_eq!(*reads2.lock().unwrap(), vec![2, 3, 4, 7, 8]);
        let ev2 = events2.into_inner().unwrap();
        assert_eq!(ev2.first().unwrap().phase, BackupPhase::Uploading);
        assert_eq!(ev2.last().unwrap().phase, BackupPhase::Committing);
        assert_eq!(ev2.last().unwrap().bytes_total, 7 * u64::from(bs));

        // 3. Server-forced resync fallbacks: `in_progress`, stale `server_gen`, and `head_snapshot` mismatch.
        image[12 * bs_u..13 * bs_u].fill(0xDD);
        controls.force_in_progress.store(true, Ordering::Release);
        let expected2 = cbt_cursor_for(out2.server_gen, Some(&out2.snapshot));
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
            Some(&expected2),
            256 * 1024,
            None,
            |mask, excl| {
                assert_eq!(mask, allocated);
                Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::new(Mutex::new(Vec::new()))))
            },
        )
        .unwrap();
        assert!(!out3.used_cbt && out3.in_progress);

        image[20 * bs_u..].fill(0xEE);
        let stale_gen = cbt_cursor_for(999, Some("strata-test-g999"));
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
            Some(&stale_gen),
            256 * 1024,
            None,
            |mask, excl| Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::new(Mutex::new(Vec::new())))),
        )
        .unwrap();
        assert!(!out4.used_cbt);

        image[bs_u..2 * bs_u].fill(0x77);
        *controls.force_head_override.lock().unwrap() = Some("strata-test-g2".into());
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
                Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::new(Mutex::new(Vec::new()))))
            },
        )
        .unwrap();
        assert!(!out5.used_cbt);

        let restore_path = tmp.join("restore.img");
        let no_cancel = Arc::new(AtomicBool::new(false));
        let mut target = FileRestoreTarget::new(&restore_path, Arc::clone(&no_cancel));
        run_block_restore(&mut sess, "data", &out5.snapshot, &mut target, false, true, false, &no_cancel).unwrap();
        assert_eq!(std::fs::read(&restore_path).unwrap(), expected_masked_image(&image, &allocated, &exclusions, bs));

        // 4. Cancellation inside CBT uploader bails cleanly without reading source.
        sess.set_cancel(Arc::new(AtomicBool::new(true)));
        let cancel_reads = Arc::new(Mutex::new(Vec::new()));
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
            |mask, excl| Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::clone(&cancel_reads))),
        )
        .unwrap_err();
        assert!(cancel_err.to_string().contains("cancelled"), "{cancel_err:#}");
        assert!(cancel_reads.lock().unwrap().is_empty());

        drop(sess);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn disk_backup_progress_per_partition_fallback_and_file_cbt_read_coalescing() {
        use strata_disk::layout::{
            DISK_LAYOUT_VERSION, DiskLayout, GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, PartitionRecord, PartitionRole,
            PartitionStyle,
        };

        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let tmp = std::env::temp_dir().join(format!("strata-disk-unit-{}", hex::encode(rnd)));
        let store_root = tmp.join("stores");
        std::fs::create_dir_all(&store_root).unwrap();

        let bs = 65_536u32;
        let bs_u = bs as usize;
        let esp_len = 2 * u64::from(bs);
        let os_len = 10 * u64::from(bs);
        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: 16 * 1024 * 1024,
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
                    part_name: "p2_os".into(),
                    partition_number: 2,
                    role: PartitionRole::WindowsOs,
                    start_offset: 2 * 1024 * 1024,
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

        let controls = Arc::new(FakeWorkerControls::default());
        let (p_ctl, c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (p_data, c_data) = MemoryPipeEnd::pair(4 * 1024 * 1024);
        let server_ctrl = Arc::clone(&controls);
        let server_dir = store_root.clone();
        let server = std::thread::spawn(move || run_fake_worker_server(c_ctl, c_data, server_dir, server_ctrl));
        let mut sess = connect_test_session(p_ctl, p_data);

        let esp_img = vec![0xE1u8; esp_len as usize];
        let mut os_img = vec![0x10u8; os_len as usize];
        let os_alloc = BlockMask::all_set(block_count(os_len, bs));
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
                    part_name: "p2_os".into(),
                    geometry: BlockGeometry { size_bytes: os_len, block_size: bs },
                    change_map: os_change,
                    exclusions: ExclusionSet::empty(),
                    expected_cbt: os_expected,
                },
            ]
        };

        // Gen 1 baseline + progress active_partition tracking.
        let prog = Mutex::new(Vec::<BackupProgress>::new());
        let cb = |p: BackupProgress| prog.lock().unwrap().push(p);
        let out1 = run_planned_disk_backup(
            &mut sess,
            "sysdisk",
            &layout,
            Some(900),
            make_plans(ChangeMap { dirty_blocks: os_alloc.clone(), allocated_blocks: None, full_resync: true }, None),
            128 * 1024,
            Some(&cb),
            |part, mask, excl| {
                let slice: &[u8] = if part == "p1_esp" { &esp_img } else { &os_img };
                Ok(CountingMaskedSource::new(slice, bs, mask, excl, Arc::new(Mutex::new(Vec::new()))))
            },
        )
        .unwrap();
        let evs = prog.into_inner().unwrap();
        assert!(evs.iter().any(|p| p.active_partition.as_deref() == Some("p1_esp")));
        assert!(evs.iter().any(|p| p.active_partition.as_deref() == Some("p2_os")));
        assert_eq!(evs.last().unwrap().phase, BackupPhase::Committing);

        // Gen 2: `PartitionReady { in_progress: true }` on p2_os forces resync despite disk `in_progress == false`.
        os_img[5 * bs_u..6 * bs_u].fill(0x55);
        *controls.force_part_in_progress.lock().unwrap() = Some("p2_os".into());
        let expected1 = cbt_cursor_for(out1.server_gen, Some(&out1.snapshot));
        let out2 = run_planned_disk_backup(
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
                Some(expected1),
            ),
            128 * 1024,
            None,
            |part, mask, excl| {
                if part == "p2_os" {
                    assert_eq!(mask, os_alloc);
                }
                let slice: &[u8] = if part == "p1_esp" { &esp_img } else { &os_img };
                Ok(CountingMaskedSource::new(slice, bs, mask, excl, Arc::new(Mutex::new(Vec::new()))))
            },
        )
        .unwrap();
        assert!(!out2.used_cbt);

        // C5a-9: `run_planned_file_backup` Phase 2 coalesces 8 contiguous 64 KiB candidate blocks
        // (512 KiB == MAX_EXTENT_BYTES) into ONE `read_at` call.
        let file_geom = BlockGeometry { size_bytes: os_len, block_size: bs };
        let file_base =
            run_planned_file_backup(&mut sess, "vmfile", file_geom, Some(900), None, None, 256 * 1024, None, || {
                Ok(CountingMaskedSource::new(
                    &os_img,
                    bs,
                    BlockMask::all_set(10),
                    ExclusionSet::empty(),
                    Arc::new(Mutex::new(Vec::new())),
                ))
            })
            .unwrap();
        for blk in 1..9 {
            os_img[blk * bs_u..(blk + 1) * bs_u].fill(0x80 + blk as u8);
        }
        let read_calls = Arc::new(AtomicUsize::new(0));
        let read_calls_ref = Arc::clone(&read_calls);
        let file_cursor = cbt_cursor_for(file_base.server_gen, Some(&file_base.snapshot));
        let mut candidate_dirty = BlockMask::empty(10);
        candidate_dirty.set_range(1, 9);
        let file_cbt = run_planned_file_backup(
            &mut sess,
            "vmfile",
            file_geom,
            Some(900),
            Some(FileDirtyPlan { candidate_dirty, newly_sparse: BlockMask::empty(10) }),
            Some(&file_cursor),
            256 * 1024,
            None,
            || {
                Ok(CountingMaskedSource {
                    image: &os_img,
                    block_size: bs,
                    read_mask: BlockMask::all_set(10),
                    exclusions: ExclusionSet::empty(),
                    blocks_read: Arc::new(Mutex::new(Vec::new())),
                    read_calls: read_calls_ref,
                })
            },
        )
        .unwrap();
        assert!(file_cbt.used_cbt);
        assert_eq!(file_cbt.stats.blocks_sent, 8);
        assert_eq!(read_calls.load(Ordering::Acquire), 1, "8 contiguous 64 KiB candidates must coalesce into 1 read");

        drop(sess);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn server_gen_overflow_fails_before_streaming() {
        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(4096);
        let child = std::thread::spawn(move || {
            test_auth_handshake(&mut c_ctl);
            assert!(matches!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::BeginBlockBackup { .. })));
            send_msg(&mut c_ctl, &WResp::BlockReady { server_gen: u64::MAX, head_snapshot: None, in_progress: false })
                .unwrap();
            assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::Abort));
            send_msg(&mut c_ctl, &WResp::Ok).unwrap();
        });

        let mut sess = connect_test_session(p_ctl, FailWritePipe(ErrorKind::BrokenPipe));
        let geom = BlockGeometry { size_bytes: 65_536, block_size: 65_536 };
        let err = run_planned_block_backup::<_, _, CountingMaskedSource<'_>, _>(
            &mut sess,
            "data",
            geom,
            None,
            ChangeMap { dirty_blocks: BlockMask::empty(1), allocated_blocks: None, full_resync: true },
            ExclusionSet::empty(),
            None,
            256 * 1024,
            None,
            |_mask, _excl| panic!("open_source must not be called on server_gen overflow"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("server generation overflow"), "{err:#}");
        drop(sess);
        child.join().unwrap();
    }

    #[test]
    fn pre_stream_failures_abort_only_when_not_in_progress() {
        use strata_disk::layout::{
            DISK_LAYOUT_VERSION, DiskLayout, GPT_TYPE_ESP, PartitionRecord, PartitionRole, PartitionStyle,
        };

        let bs = 65_536u32;
        let geom = BlockGeometry { size_bytes: u64::from(bs), block_size: bs };
        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: 4 * 1024 * 1024,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some([0x11; 16]),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_esp".into(),
                partition_number: 1,
                role: PartitionRole::Esp,
                start_offset: 1024 * 1024,
                length_bytes: u64::from(bs),
                filesystem: Some("FAT32".into()),
                gpt_type_guid: Some(GPT_TYPE_ESP),
                gpt_part_guid: Some([0x21; 16]),
                gpt_attributes: 0,
                gpt_name: "EFI".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            }],
        };
        let empty_change =
            || ChangeMap { dirty_blocks: BlockMask::empty(1), allocated_blocks: None, full_resync: true };
        let part_plans = || {
            vec![PlannedPartitionBackup {
                part_name: "p1_esp".into(),
                geometry: geom,
                change_map: empty_change(),
                exclusions: ExclusionSet::empty(),
                expected_cbt: None,
            }]
        };
        fn recv_disk_layout(ctl: &mut MemoryPipeEnd, in_progress: bool) {
            assert!(matches!(recv_msg::<_, WReq>(ctl).unwrap(), Some(WReq::BeginDiskBackup { .. })));
            send_msg(ctl, &WResp::BlockReady { server_gen: 1, head_snapshot: None, in_progress }).unwrap();
            assert!(matches!(
                recv_msg::<_, WReq>(ctl).unwrap(),
                Some(WReq::PutDiskLayoutChunk { final_chunk: true, .. })
            ));
        }
        fn run_case(
            label: &str,
            expect_abort: bool,
            server: impl FnOnce(&mut MemoryPipeEnd) + Send + 'static,
            client: impl FnOnce(&mut NetSession<MemoryPipeEnd, FailWritePipe>) -> anyhow::Error,
            expect_err: &str,
        ) {
            let label_srv = label.to_string();
            let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
            let child = std::thread::spawn(move || {
                test_auth_handshake(&mut c_ctl);
                server(&mut c_ctl);
                let next = recv_msg::<_, WReq>(&mut c_ctl).unwrap();
                if expect_abort {
                    assert_eq!(next, Some(WReq::Abort), "{label_srv}: expected WReq::Abort");
                    send_msg(&mut c_ctl, &WResp::Ok).unwrap();
                    assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), None, "{label_srv}: trailing req");
                } else {
                    assert_eq!(next, None, "{label_srv}: unexpected WReq::Abort on in_progress backup");
                }
            });
            let mut sess = connect_test_session(p_ctl, FailWritePipe(ErrorKind::BrokenPipe));
            let err = client(&mut sess);
            assert!(err.to_string().contains(expect_err), "{label}: expected {expect_err:?} in {err:#}");
            drop(sess);
            child.join().unwrap();
        }

        for in_progress in [false, true] {
            run_case(
                &format!("gen_overflow(ip={in_progress})"),
                !in_progress,
                move |ctl| {
                    assert!(matches!(recv_msg::<_, WReq>(ctl).unwrap(), Some(WReq::BeginBlockBackup { .. })));
                    send_msg(ctl, &WResp::BlockReady { server_gen: u64::MAX, head_snapshot: None, in_progress })
                        .unwrap();
                },
                |sess| sess.begin_block_backup("data", geom, None).unwrap_err(),
                "server generation overflow",
            );
            run_case(
                &format!("block_open(ip={in_progress})"),
                !in_progress,
                move |ctl| {
                    assert!(matches!(recv_msg::<_, WReq>(ctl).unwrap(), Some(WReq::BeginBlockBackup { .. })));
                    send_msg(ctl, &WResp::BlockReady { server_gen: 1, head_snapshot: None, in_progress }).unwrap();
                },
                |sess| {
                    run_planned_block_backup::<_, _, CountingMaskedSource<'_>, _>(
                        sess,
                        "data",
                        geom,
                        None,
                        empty_change(),
                        ExclusionSet::empty(),
                        None,
                        256 * 1024,
                        None,
                        |_, _| anyhow::bail!("open fail"),
                    )
                    .unwrap_err()
                },
                "open fail",
            );
            run_case(
                &format!("file_open(ip={in_progress})"),
                !in_progress,
                move |ctl| {
                    assert!(matches!(recv_msg::<_, WReq>(ctl).unwrap(), Some(WReq::BeginBlockBackup { .. })));
                    send_msg(ctl, &WResp::BlockReady { server_gen: 1, head_snapshot: None, in_progress }).unwrap();
                },
                |sess| {
                    run_planned_file_backup::<_, _, CountingMaskedSource<'_>, _>(
                        sess,
                        "vmfile",
                        geom,
                        None,
                        None,
                        None,
                        256 * 1024,
                        None,
                        || anyhow::bail!("file open fail"),
                    )
                    .unwrap_err()
                },
                "file open fail",
            );
            run_case(
                &format!("disk_layout(ip={in_progress})"),
                !in_progress,
                move |ctl| {
                    recv_disk_layout(ctl, in_progress);
                    send_msg(ctl, &WResp::error(ErrorCode::Internal, "layout fail")).unwrap();
                },
                |sess| {
                    run_planned_disk_backup::<_, _, CountingMaskedSource<'_>, _>(
                        sess,
                        "sysdisk",
                        &layout,
                        None,
                        part_plans(),
                        256 * 1024,
                        None,
                        |_, _, _| panic!("open_part must not run after layout failure"),
                    )
                    .unwrap_err()
                },
                "layout fail",
            );
            run_case(
                &format!("disk_cancel(ip={in_progress})"),
                !in_progress,
                move |ctl| {
                    recv_disk_layout(ctl, in_progress);
                    send_msg(ctl, &WResp::Ok).unwrap();
                },
                |sess| {
                    sess.set_cancel(Arc::new(AtomicBool::new(true)));
                    run_planned_disk_backup::<_, _, CountingMaskedSource<'_>, _>(
                        sess,
                        "sysdisk",
                        &layout,
                        None,
                        part_plans(),
                        256 * 1024,
                        None,
                        |_, _, _| panic!("open_part must not run when cancelled"),
                    )
                    .unwrap_err()
                },
                "cancelled",
            );
            run_case(
                &format!("disk_select(ip={in_progress})"),
                !in_progress,
                move |ctl| {
                    recv_disk_layout(ctl, in_progress);
                    send_msg(ctl, &WResp::Ok).unwrap();
                    assert!(matches!(recv_msg::<_, WReq>(ctl).unwrap(), Some(WReq::SelectPartition { .. })));
                    send_msg(ctl, &WResp::error(ErrorCode::Internal, "select fail")).unwrap();
                },
                |sess| {
                    run_planned_disk_backup::<_, _, CountingMaskedSource<'_>, _>(
                        sess,
                        "sysdisk",
                        &layout,
                        None,
                        part_plans(),
                        256 * 1024,
                        None,
                        |_, _, _| panic!("open_part must not run after select_partition failure"),
                    )
                    .unwrap_err()
                },
                "select fail",
            );
        }

        for (disk_ip, part_ip) in [(false, false), (true, false), (false, true)] {
            run_case(
                &format!("disk_part_open(disk_ip={disk_ip},part_ip={part_ip})"),
                !disk_ip && !part_ip,
                move |ctl| {
                    recv_disk_layout(ctl, disk_ip);
                    send_msg(ctl, &WResp::Ok).unwrap();
                    assert!(matches!(recv_msg::<_, WReq>(ctl).unwrap(), Some(WReq::SelectPartition { .. })));
                    send_msg(ctl, &WResp::PartitionReady { in_progress: part_ip }).unwrap();
                },
                |sess| {
                    run_planned_disk_backup::<_, _, CountingMaskedSource<'_>, _>(
                        sess,
                        "sysdisk",
                        &layout,
                        None,
                        part_plans(),
                        256 * 1024,
                        None,
                        |_, _, _| anyhow::bail!("part open fail"),
                    )
                    .unwrap_err()
                },
                "part open fail",
            );
        }
    }

    #[test]
    fn rebase_retries_busy_and_honors_cancel_and_exhaustion() {
        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(4096);
        let child = std::thread::spawn(move || {
            test_auth_handshake(&mut c_ctl);
            for attempt in 0..3 {
                assert_eq!(
                    recv_msg::<_, WReq>(&mut c_ctl).unwrap(),
                    Some(WReq::Rebase { source: "sysdisk".into(), snapshot: "s1".into() })
                );
                let resp = if attempt < 2 { WResp::Busy { retry_after_ms: 50 } } else { WResp::Ok };
                send_msg(&mut c_ctl, &resp).unwrap();
            }
            assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), None);
        });
        let mut sess = connect_test_session(p_ctl, FailWritePipe(ErrorKind::BrokenPipe));
        sess.set_busy_retry_scale(0.0);
        sess.rebase("sysdisk", "s1").unwrap();
        drop(sess);
        child.join().unwrap();

        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(4096);
        let child = std::thread::spawn(move || {
            test_auth_handshake(&mut c_ctl);
            assert!(matches!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), Some(WReq::Rebase { .. })));
            send_msg(&mut c_ctl, &WResp::Busy { retry_after_ms: 5_000 }).unwrap();
            assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), None);
        });
        let mut sess = connect_test_session(p_ctl, FailWritePipe(ErrorKind::BrokenPipe));
        sess.set_cancel(Arc::new(AtomicBool::new(true)));
        let err = sess.rebase("sysdisk", "s1").unwrap_err();
        assert!(
            matches!(err.downcast_ref::<strata_blockio::Error>(), Some(strata_blockio::Error::Cancelled)),
            "{err:#}"
        );
        drop(sess);
        child.join().unwrap();

        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(4096);
        let child = std::thread::spawn(move || {
            test_auth_handshake(&mut c_ctl);
            while let Some(req) = recv_msg::<_, WReq>(&mut c_ctl).unwrap() {
                assert!(matches!(req, WReq::Rebase { .. }));
                send_msg(&mut c_ctl, &WResp::Busy { retry_after_ms: 75 }).unwrap();
            }
        });
        let mut sess = connect_test_session(p_ctl, FailWritePipe(ErrorKind::BrokenPipe));
        sess.set_busy_retry_scale(0.0);
        let err = sess.rebase("sysdisk", "s1").unwrap_err();
        assert_eq!(err.downcast_ref::<super::ServerBusyError>(), Some(&super::ServerBusyError { retry_after_ms: 75 }));
        drop(sess);
        child.join().unwrap();
    }

    #[test]
    fn volume_size_mismatch_skips_cbt_commit_and_forces_resync() {
        use crate::cbt_hub::{FrozenEpochMeta, SubscriberId, VolumeCbtHub};
        use crate::cbt_ioctl::{STRATA_VOL_FLAG_FROZEN, STRATA_VOL_FLAG_TRACKING};

        let hub = VolumeCbtHub::new();
        let vol = r"\Device\HarddiskVolume9";
        let sub = SubscriberId::source("data");
        let bs = 65_536u32;
        let meta = |epoch_id: u64, blocks: u64| FrozenEpochMeta {
            boot_id: [0x11; 16],
            continuity_id: [0x22; 16],
            instance_id: 1,
            epoch_id,
            epoch_flags: STRATA_VOL_FLAG_TRACKING | STRATA_VOL_FLAG_FROZEN,
            volume_size_bytes: blocks * u64::from(bs),
            block_count: blocks,
        };

        let lease1 = hub.prepare_epoch_capture(vol, sub.clone(), meta(1, 4), None, None);
        assert!(
            super::build_volume_change_map("data", Some(&lease1), BlockMask::all_set(8), 8 * u64::from(bs), bs)
                .full_resync
        );
        assert!(
            super::commit_volume_cbt_lease("data", lease1, 8 * u64::from(bs), 1, "strata-test-g1", false).is_none()
        );

        let lease2 = hub.prepare_epoch_capture(vol, sub.clone(), meta(2, 8), None, None);
        assert!(lease2.full_resync());
        let cbt2 =
            super::commit_volume_cbt_lease("data", lease2, 8 * u64::from(bs), 2, "strata-test-g2", true).unwrap();
        assert_eq!((cbt2.server_gen, cbt2.next_epoch_id, cbt2.has_exclusions), (2, 3, true));

        let mut dirty = BlockMask::empty(8);
        dirty.set(1);
        let lease3 = hub.prepare_epoch_capture(vol, sub.clone(), meta(3, 8), Some(dirty), Some(&cbt2));
        assert!(!lease3.full_resync());
        assert!(
            !super::build_volume_change_map("data", Some(&lease3), BlockMask::all_set(8), 8 * u64::from(bs), bs)
                .full_resync
        );
        assert!(
            super::build_volume_change_map("data", Some(&lease3), BlockMask::all_set(12), 12 * u64::from(bs), bs)
                .full_resync
        );
        assert!(
            super::commit_volume_cbt_lease("data", lease3, 12 * u64::from(bs), 3, "strata-test-g3", false).is_none()
        );

        let lease4 = hub.prepare_epoch_capture(vol, sub, meta(4, 12), Some(BlockMask::empty(12)), None);
        assert!(lease4.full_resync());
    }

    #[test]
    fn cbt_incremental_skips_discards_when_server_l1_is_zero() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let tmp = std::env::temp_dir().join(format!("strata-cbt-l1skip-{}", hex::encode(rnd)));
        let store_dir = tmp.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();

        let bs = 65_536u32;
        let bs_u = bs as usize;
        let n_blocks = 48u64; // 3 L1 groups: g0 = 0..16, g1 = 16..32, g2 = 32..48
        let logical_size = n_blocks * u64::from(bs);
        let geom = BlockGeometry { size_bytes: logical_size, block_size: bs };

        // Baseline: only group 0 has non-zero data (blocks 0 and 2); groups 1 and 2 are HASH_ZERO.
        let mut image = vec![0u8; logical_size as usize];
        image[0..bs_u].fill(0x11);
        image[2 * bs_u..3 * bs_u].fill(0x22);
        let mut allocated = BlockMask::empty(n_blocks);
        allocated.set(0);
        allocated.set(2);
        allocated.set_range(32, 48);
        let base_excl =
            ExclusionSet::from_ranges(std::iter::once((32 * u64::from(bs))..(48 * u64::from(bs))), logical_size);

        let controls = Arc::new(FakeWorkerControls::default());
        let (p_ctl, c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (p_data, c_data) = MemoryPipeEnd::pair(4 * 1024 * 1024);
        let server_ctrl = Arc::clone(&controls);
        let server_dir = store_dir.clone();
        let server = std::thread::spawn(move || run_fake_worker_server(c_ctl, c_data, server_dir, server_ctrl));
        let mut sess = connect_test_session(p_ctl, p_data);

        let out1 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: allocated.clone(), allocated_blocks: None, full_resync: true },
            base_excl.clone(),
            None,
            u64::from(bs),
            None,
            |mask, excl| Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::new(Mutex::new(Vec::new())))),
        )
        .unwrap();
        assert!(!out1.used_cbt);

        // Gen 2 (pure ReTrim over already-zero groups 1 and 2): 0 discards, 0 checkpoints, 0 reads.
        let mut dirty2 = BlockMask::empty(n_blocks);
        dirty2.set_range(16, 48);
        let reads2 = Arc::new(Mutex::new(Vec::new()));
        let expected1 = cbt_cursor_for(out1.server_gen, Some(&out1.snapshot));
        let out2 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: dirty2, allocated_blocks: Some(allocated.clone()), full_resync: false },
            base_excl,
            Some(&expected1),
            u64::from(bs),
            None,
            |mask, excl| Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::clone(&reads2))),
        )
        .unwrap();
        assert!(out2.used_cbt);
        assert_eq!((out2.stats.blocks_sent, out2.stats.blocks_discarded, out2.stats.checkpoints), (0, 0, 0));
        assert_eq!((out2.stats.groups_compared, out2.stats.groups_matched), (2, 2));
        assert!(reads2.lock().unwrap().is_empty());

        // Gen 3: group 0 (non-zero L1) frees block 2 and excludes block 0 -> 2 Discards;
        // group 1 (HASH_ZERO L1) trims 15 unallocated blocks + writes allocated block 17 -> 0 Discards, 1 Extent.
        allocated.clear(2);
        allocated.set(17);
        image[17 * bs_u..18 * bs_u].fill(0x77);
        let excl3 =
            ExclusionSet::from_ranges([0..u64::from(bs), (32 * u64::from(bs))..(48 * u64::from(bs))], logical_size);
        let mut dirty3 = BlockMask::empty(n_blocks);
        dirty3.set(0);
        dirty3.set(2);
        dirty3.set_range(16, 32);
        let reads3 = Arc::new(Mutex::new(Vec::new()));
        let expected2 = cbt_cursor_for(out2.server_gen, Some(&out2.snapshot));
        let out3 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: dirty3, allocated_blocks: Some(allocated.clone()), full_resync: false },
            excl3.clone(),
            Some(&expected2),
            256 * 1024,
            None,
            |mask, excl| Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::clone(&reads3))),
        )
        .unwrap();
        assert!(out3.used_cbt);
        assert_eq!((out3.stats.blocks_sent, out3.stats.blocks_discarded), (1, 2));
        assert_eq!((out3.stats.groups_compared, out3.stats.groups_matched), (2, 1));
        assert_eq!(*reads3.lock().unwrap(), vec![17]);

        let restore_path = tmp.join("restore.img");
        let no_cancel = Arc::new(AtomicBool::new(false));
        let mut target = FileRestoreTarget::new(&restore_path, Arc::clone(&no_cancel));
        run_block_restore(&mut sess, "data", &out3.snapshot, &mut target, false, true, false, &no_cancel).unwrap();
        assert_eq!(std::fs::read(&restore_path).unwrap(), expected_masked_image(&image, &allocated, &excl3, bs));

        drop(sess);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn truncated_hash_range_returns_err_without_panic() {
        use strata_blockio::resync::{BlockWriteBatcher, BlockWriteSink, ResyncSink};

        struct UnreachableSource;
        impl ResyncSource for UnreachableSource {
            fn read_at(&mut self, _offset: u64, _buf: &mut [u8]) -> strata_blockio::Result<()> {
                panic!("source read must not run after truncated HashRangeReply");
            }
        }

        struct ShortSink;
        impl BlockWriteSink for ShortSink {
            fn write_extent(&mut self, _offset: u64, _data: &[u8], _hashes: &[[u8; 16]]) -> strata_blockio::Result<()> {
                unreachable!()
            }
            fn discard(&mut self, _offset: u64, _len: u64) -> strata_blockio::Result<()> {
                unreachable!()
            }
            fn checkpoint(&mut self, _seq: u64) -> strata_blockio::Result<()> {
                unreachable!()
            }
        }
        impl ResyncSink for ShortSink {
            fn hash_range(&mut self, _level: u8, _start: u64, _count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
                Ok(vec![[0x66; 16]])
            }
        }

        let bs = 65_536u32;
        let n_blocks = 32u64;
        let logical_size = n_blocks * u64::from(bs);

        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(4096);
        let child = std::thread::spawn(move || {
            test_auth_handshake(&mut c_ctl);
            let expect_and_reply = |ctl: &mut MemoryPipeEnd, exp_level: u8, exp_count: u32, fill: u8| {
                assert!(matches!(
                    recv_msg::<_, WReq>(ctl).unwrap(),
                    Some(WReq::HashRange { level, count, .. }) if level == exp_level && count == exp_count
                ));
                send_msg(ctl, &WResp::HashChunk { hashes: vec![[fill; 16]] }).unwrap();
                send_msg(ctl, &WResp::ListEnd).unwrap();
            };

            expect_and_reply(&mut c_ctl, 1, 2, 0x11);
            expect_and_reply(&mut c_ctl, 1, 2, 0x22);
            expect_and_reply(&mut c_ctl, 1, 1, 0x33);
            expect_and_reply(&mut c_ctl, 0, 2, 0x44);
            expect_and_reply(&mut c_ctl, 0, 2, 0x55);
            assert_eq!(recv_msg::<_, WReq>(&mut c_ctl).unwrap(), None);
        });

        let mut sess = connect_test_session(p_ctl, FailWritePipe(ErrorKind::BrokenPipe));
        let mut src = UnreachableSource;
        let mut tracker = super::ProgressTracker::new(None, logical_size);

        let mut two_groups = BlockMask::empty(n_blocks);
        two_groups.set(0);
        two_groups.set(16);
        let err = super::upload_incremental_blocks_tracked(
            &mut sess,
            &mut src,
            logical_size,
            bs,
            &two_groups,
            &BlockMask::empty(n_blocks),
            &ExclusionSet::empty(),
            256 * 1024,
            &mut tracker,
            0,
            0,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("truncated L1 HashRangeReply: expected 2 entries, got 1"), "{err:#}");

        let err = super::upload_file_cbt_delta_tracked(
            &mut sess,
            &mut src,
            logical_size,
            bs,
            &FileDirtyPlan { candidate_dirty: BlockMask::empty(n_blocks), newly_sparse: two_groups },
            256 * 1024,
            &mut tracker,
        )
        .unwrap_err();
        assert!(err.to_string().contains("truncated L1 HashRangeReply: expected 2 entries, got 1"), "{err:#}");

        let mut two_blocks = BlockMask::empty(n_blocks);
        two_blocks.set(0);
        two_blocks.set(1);
        let err = super::upload_file_cbt_delta_tracked(
            &mut sess,
            &mut src,
            logical_size,
            bs,
            &FileDirtyPlan { candidate_dirty: BlockMask::empty(n_blocks), newly_sparse: two_blocks.clone() },
            256 * 1024,
            &mut tracker,
        )
        .unwrap_err();
        assert!(err.to_string().contains("truncated L0 HashRangeReply: expected 2 entries, got 1"), "{err:#}");

        let err = super::upload_file_cbt_delta_tracked(
            &mut sess,
            &mut src,
            logical_size,
            bs,
            &FileDirtyPlan { candidate_dirty: two_blocks, newly_sparse: BlockMask::empty(n_blocks) },
            256 * 1024,
            &mut tracker,
        )
        .unwrap_err();
        assert!(err.to_string().contains("truncated L0 HashRangeReply: expected 2 entries, got 1"), "{err:#}");

        let mut short_sink = ShortSink;
        let mut batcher = BlockWriteBatcher::new(&mut short_sink, bs, n_blocks, 256 * 1024).unwrap();
        let err = super::fetch_exact_hash_range(&mut batcher, 0, 0, 2).unwrap_err();
        assert!(err.to_string().contains("truncated L0 HashRangeReply: expected 2 entries, got 1"), "{err:#}");

        drop(sess);
        child.join().unwrap();
    }

    #[test]
    fn cbt_exclusion_symmetric_diff_recovers_unexcluded_data_and_fails_closed() {
        use crate::exclusions::{ExclusionMapKey, PersistedExclusionMap, exclusion_map_path};

        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let tmp = std::env::temp_dir().join(format!("strata-cbt-excl-diff-{}", hex::encode(rnd)));
        let store_dir = tmp.join("store");
        let state_dir = tmp.join("state");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let bs = 65_536u32;
        let bs_u = bs as usize;
        let bs_u64 = u64::from(bs);
        let n_blocks = 16u64;
        let logical_size = n_blocks * bs_u64;
        let geom = BlockGeometry { size_bytes: logical_size, block_size: bs };

        let mut image = vec![0u8; logical_size as usize];
        for blk in 0..n_blocks as usize {
            image[blk * bs_u..(blk + 1) * bs_u].fill((0x10 + blk) as u8);
        }
        let allocated = BlockMask::all_set(n_blocks);

        // Gen 1 excludes block 1 (FullSkip), 4 KiB..16 KiB inside block 3 (partial), and block 5 (static).
        let excl1 = ExclusionSet::from_ranges(
            [bs_u64..(2 * bs_u64), (3 * bs_u64 + 4_096)..(3 * bs_u64 + 16_384), (5 * bs_u64)..(6 * bs_u64)],
            logical_size,
        );

        let controls = Arc::new(FakeWorkerControls::default());
        let (p_ctl, c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (p_data, c_data) = MemoryPipeEnd::pair(4 * 1024 * 1024);
        let server_ctrl = Arc::clone(&controls);
        let server_dir = store_dir.clone();
        let server = std::thread::spawn(move || run_fake_worker_server(c_ctl, c_data, server_dir, server_ctrl));
        let mut sess = connect_test_session(p_ctl, p_data);

        let out1 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: allocated.clone(), allocated_blocks: None, full_resync: true },
            excl1.clone(),
            None,
            bs_u64,
            None,
            |mask, excl| Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::new(Mutex::new(Vec::new())))),
        )
        .unwrap();
        assert!(!out1.used_cbt);

        let mut prev_cbt = cbt_cursor_for(out1.server_gen, Some(&out1.snapshot));
        prev_cbt.has_exclusions = true;
        let key = ExclusionMapKey::Volume { source: "data" };
        let map1 = PersistedExclusionMap {
            head_snapshot: out1.snapshot.clone(),
            continuity_id: prev_cbt.continuity_id,
            logical_size,
            exclusions: excl1,
        };
        map1.save_atomic(&state_dir, key).unwrap();

        // Gen 2: zero driver dirty bits, while block 1 leaves exclusions (same-volume rename out of %TEMP%),
        // block 3's partial exclusion clears (hardlink added), block 7 enters FullSkip exclusions without
        // data-cluster writes, and block 5 stays excluded unchanged.
        let excl2 = ExclusionSet::from_ranges([(5 * bs_u64)..(6 * bs_u64), (7 * bs_u64)..(8 * bs_u64)], logical_size);
        let mut cm2 = ChangeMap {
            dirty_blocks: BlockMask::empty(n_blocks),
            allocated_blocks: Some(allocated.clone()),
            full_resync: false,
        };
        super::apply_exclusion_cbt_diff(
            "source data",
            &state_dir,
            key,
            Some(&prev_cbt),
            &excl2,
            logical_size,
            bs,
            &mut cm2,
        );
        assert!(!cm2.full_resync);
        assert_eq!(cm2.dirty_blocks.iter_set().collect::<Vec<_>>(), vec![1, 3, 7]);

        let reads2 = Arc::new(Mutex::new(Vec::new()));
        let out2 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            cm2,
            excl2.clone(),
            Some(&prev_cbt),
            256 * 1024,
            None,
            |mask, excl| Ok(CountingMaskedSource::new(&image, bs, mask, excl, Arc::clone(&reads2))),
        )
        .unwrap();
        assert!(out2.used_cbt);
        assert_eq!(*reads2.lock().unwrap(), vec![1, 3]);
        assert_eq!((out2.stats.blocks_sent, out2.stats.blocks_discarded), (2, 1));

        let restore_path = tmp.join("restore.img");
        let no_cancel = Arc::new(AtomicBool::new(false));
        let mut target = FileRestoreTarget::new(&restore_path, Arc::clone(&no_cancel));
        run_block_restore(&mut sess, "data", &out2.snapshot, &mut target, false, true, false, &no_cancel).unwrap();
        let restored = std::fs::read(&restore_path).unwrap();
        assert_eq!(restored, expected_masked_image(&image, &allocated, &excl2, bs));
        assert!(restored[bs_u..2 * bs_u].iter().all(|&b| b == 0x11));
        assert!(restored[(3 * bs_u + 4_096)..(3 * bs_u + 16_384)].iter().all(|&b| b == 0x13));
        assert!(restored[5 * bs_u..6 * bs_u].iter().all(|&b| b == 0));
        assert!(restored[7 * bs_u..8 * bs_u].iter().all(|&b| b == 0));

        // Fail-closed checks: head_snapshot, continuity_id, logical_size, corrupt checksum, and missing sidecar.
        let fresh_cm = || ChangeMap {
            dirty_blocks: BlockMask::empty(n_blocks),
            allocated_blocks: Some(allocated.clone()),
            full_resync: false,
        };

        let mut wrong_snap = prev_cbt.clone();
        wrong_snap.head_snapshot = Some("strata-20261220T010000Z-g999".into());
        let mut cm = fresh_cm();
        super::apply_exclusion_cbt_diff(
            "source data",
            &state_dir,
            key,
            Some(&wrong_snap),
            &excl2,
            logical_size,
            bs,
            &mut cm,
        );
        assert!(cm.full_resync && cm.allocated_blocks.is_none() && cm.dirty_blocks == allocated);

        let mut wrong_cont = prev_cbt.clone();
        wrong_cont.continuity_id = [0x99; 16];
        let mut cm = fresh_cm();
        super::apply_exclusion_cbt_diff(
            "source data",
            &state_dir,
            key,
            Some(&wrong_cont),
            &excl2,
            logical_size,
            bs,
            &mut cm,
        );
        assert!(cm.full_resync);

        let mut cm = fresh_cm();
        super::apply_exclusion_cbt_diff(
            "source data",
            &state_dir,
            key,
            Some(&prev_cbt),
            &excl2,
            logical_size + bs_u64,
            bs,
            &mut cm,
        );
        assert!(cm.full_resync);

        let sidecar_path = exclusion_map_path(&state_dir, key).unwrap();
        let mut tampered = std::fs::read(&sidecar_path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        std::fs::write(&sidecar_path, tampered).unwrap();
        let mut cm = fresh_cm();
        super::apply_exclusion_cbt_diff(
            "source data",
            &state_dir,
            key,
            Some(&prev_cbt),
            &excl2,
            logical_size,
            bs,
            &mut cm,
        );
        assert!(cm.full_resync);

        std::fs::remove_file(&sidecar_path).unwrap();
        let mut cm = fresh_cm();
        super::apply_exclusion_cbt_diff(
            "source data",
            &state_dir,
            key,
            Some(&prev_cbt),
            &excl2,
            logical_size,
            bs,
            &mut cm,
        );
        assert!(cm.full_resync);

        // `has_exclusions: false` incurs zero sidecar I/O (even against a nonexistent state dir)
        // while still marking any newly added exclusions dirty.
        let mut no_excl_cbt = prev_cbt;
        no_excl_cbt.has_exclusions = false;
        let missing_dir = tmp.join("does-not-exist");
        let mut cm = fresh_cm();
        super::apply_exclusion_cbt_diff(
            "source data",
            &missing_dir,
            key,
            Some(&no_excl_cbt),
            &excl2,
            logical_size,
            bs,
            &mut cm,
        );
        assert!(!cm.full_resync);
        assert_eq!(cm.dirty_blocks.iter_set().collect::<Vec<_>>(), vec![5, 7]);

        drop(sess);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
