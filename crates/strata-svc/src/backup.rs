//! Parent-side authenticated `NetSession` client, portable block backup pipeline (`run_block_backup`),
//! and Windows VSS + QD=32 IOCP + AppContainer volume backup orchestrator (`backup_volume_source`).

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_blockio::hash::{
    GROUP_BLOCKS, MAX_BLOCK_SIZE_BYTES, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, block_count, block_len, valid_block_size,
};
use strata_blockio::pipe::WriteOp;
use strata_blockio::resync::{
    BlockWriteBatcher, BlockWriteSink, DEFAULT_WINDOW_BYTES, ResyncConfig, ResyncSink, ResyncSource, ResyncStats,
    resync,
};
use strata_proto::BusyBackoff;
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken, Role, TlsEkm, client_auth_message};
use strata_proto::local::MAX_CLIENT_HASH_RANGE;
use strata_proto::msg::{BlockGeometry, SnapshotInfo, SourceInfo};
use strata_proto::names::parse_server_snapshot_name;
use strata_proto::session::Compression;
use thiserror::Error;

use crate::bitmap::BlockMask;
use crate::exclusions::ExclusionSet;
use crate::ipc::{BlockRestoreMode, WReq, WResp, recv_msg, send_msg};
use crate::tracker::{ChangeMap, PersistedCbtState};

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

    pub fn begin_block_backup(
        &mut self,
        source: &str,
        geometry: BlockGeometry,
        base_gen: Option<u64>,
    ) -> anyhow::Result<(u64, Option<String>, bool)> {
        let req = WReq::BeginBlockBackup { source: source.to_string(), geometry, base_gen };
        let mut backoff = BusyBackoff::backup(self.busy_retry_scale);
        loop {
            match self.call(&req)? {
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
                other => bail!("unexpected reply to BeginBlockBackup: {other:?}"),
            }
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

    pub fn hash_range(
        &mut self,
        source: Option<&str>,
        snapshot: Option<&str>,
        level: u8,
        start_index: u64,
        count: u32,
    ) -> anyhow::Result<Vec<[u8; 16]>> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(count as usize);
        let mut cur = start_index;
        let mut rem = count;
        while rem > 0 {
            let chunk = rem.min(MAX_CLIENT_HASH_RANGE);
            let req = WReq::HashRange {
                source: source.map(str::to_string),
                snapshot: snapshot.map(str::to_string),
                level,
                start_index: cur,
                count: chunk,
            };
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
                    other => bail!("unexpected reply to HashRange: {other:?}"),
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

    pub fn begin_block_restore(
        &mut self,
        source: &str,
        snapshot: &str,
        mode: BlockRestoreMode,
    ) -> anyhow::Result<(u64, u32)> {
        let req = WReq::BeginBlockRestore { source: source.to_string(), snapshot: snapshot.to_string(), mode };
        let mut backoff = BusyBackoff::restore(self.busy_retry_scale);
        loop {
            match self.call(&req)? {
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
                other => bail!("unexpected reply to BeginBlockRestore: {other:?}"),
            }
        }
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
        |_mask, _excl| Ok(BorrowedSource(source)),
    )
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
            continue;
        }

        batcher.push_block_into(blk_off, blk_len, |slot| {
            source.read_at(blk_off, slot)?;
            exclusions.mask_range(blk_off, slot);
            Ok(())
        })?;
    }

    Ok(batcher.finish()?)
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

    let use_cbt = !change_map.full_resync
        && !in_progress
        && server_gen > 0
        && expected_gen == Some(server_gen)
        && expected_head.is_some()
        && head_snapshot.as_deref() == expected_head
        && change_map.allocated_blocks.is_some();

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

    let stats = if use_cbt {
        let dirty = change_map.dirty_blocks;
        let allocated = change_map.allocated_blocks.expect("checked Some");

        // Pre-filter `read_mask = dirty & allocated & !FullSkip` and pass empty exclusions to the
        // reader; `upload_incremental_blocks` handles partial masking once before hashing.
        let mut read_mask = dirty.clone();
        read_mask.intersect_with(&allocated);
        exclusions.clear_full_skip_blocks(&mut read_mask, geometry.block_size, geometry.size_bytes);

        let mut source = open_and_start(session, read_mask, ExclusionSet::empty())?;
        let res = upload_incremental_blocks(
            session,
            &mut source,
            geometry.size_bytes,
            geometry.block_size,
            &dirty,
            &allocated,
            &exclusions,
            checkpoint_bytes,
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

        let cfg = ResyncConfig {
            logical_size: geometry.size_bytes,
            block_size: geometry.block_size,
            group_blocks: GROUP_BLOCKS,
            window_bytes: DEFAULT_WINDOW_BYTES,
            checkpoint_bytes,
            server_has_data: server_gen > 0 || in_progress,
        };
        let res = {
            let mut sink = SessionResyncSink { session };
            resync(&mut source, &mut sink, &cfg)
        };
        drop(source);
        match res {
            Ok(st) => st,
            Err(e) => {
                session.finish_block_write_best_effort();
                return Err(e.into());
            }
        }
    };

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
            return Err(strata_blockio::Error::Io(std::io::Error::other("volume backup cancelled")));
        }
        self.inner.is_zero_range(offset, len)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(strata_blockio::Error::Io(std::io::Error::other("volume backup cancelled")));
        }
        self.inner.read_at(offset, buf)
    }
}

#[cfg(windows)]
struct EpochGuard<'a> {
    tracker: &'a mut dyn crate::tracker::ChangeTracker,
    volume: String,
    epoch: crate::tracker::ArmedEpoch,
    armed: bool,
}

#[cfg(windows)]
impl Drop for EpochGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.tracker.abort_snapshot(&self.volume, self.epoch);
        }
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
    tracker: &mut dyn crate::tracker::ChangeTracker,
    seed: &Ed25519Seed,
    cancel: &Arc<AtomicBool>,
) -> anyhow::Result<BlockBackupOutcome> {
    use strata_blockio::resync::DEFAULT_CHECKPOINT_BYTES;

    let server_pubkey = cfg.server_pubkey()?;
    let auth = ClientAuth::Seed(seed.clone());
    backup_volume_source_with(cfg, source_name, tracker, cancel, |prepared| {
        crate::win::appcontainer::with_net_session(
            &cfg.server,
            server_pubkey,
            &cfg.name,
            cfg.compression,
            &auth,
            Arc::clone(cancel),
            |session| prepared.execute(session, DEFAULT_CHECKPOINT_BYTES),
        )
    })
}

#[cfg(windows)]
pub fn backup_volume_source_with<F>(
    cfg: &crate::config::SvcConfig,
    source_name: &str,
    tracker: &mut dyn crate::tracker::ChangeTracker,
    cancel: &Arc<AtomicBool>,
    run_transfer: F,
) -> anyhow::Result<BlockBackupOutcome>
where
    F: FnOnce(PreparedVolumeBackup) -> anyhow::Result<BlockBackupOutcome>,
{
    use crate::config::volume_drive_letter;
    use crate::win::{enable_privileges, exclusions_win, iocp_reader, refusals, vss};

    let check_cancel = || -> anyhow::Result<()> {
        if cancel.load(Ordering::Acquire) {
            bail!("volume backup cancelled");
        }
        Ok(())
    };

    check_cancel()?;
    let src = cfg.source(source_name)?;
    let block_size = src.resolved_block_size();
    let interval_secs = Some(src.effective_interval_secs()?);
    let norm_vol = src.normalized_volume()?;
    let drive_letter = volume_drive_letter(&norm_vol);

    enable_privileges()?;
    check_cancel()?;
    let check =
        refusals::check_volume(&src.volume).with_context(|| format!("refusal check failed for {source_name}"))?;

    check_cancel()?;
    tracker.prepare_volume(&check.volume_guid, block_size)?;
    let epoch = tracker.arm_snapshot(&check.volume_guid)?;
    let mut epoch_guard = EpochGuard { tracker, volume: check.volume_guid.clone(), epoch, armed: true };

    let snapshot = vss::VssSnapshot::create(&check.volume_guid, cancel)?;
    check_cancel()?;
    let mut layout = iocp_reader::query_volume_layout(snapshot.device_object(), block_size)?;
    let geom = layout.geometry();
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
    let change_map = epoch_guard.tracker.dirty_bitmap(&check.volume_guid, epoch, geom.logical_size, allocated)?;
    let expected_cbt = epoch_guard.tracker.expected_cbt_state().cloned();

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

    // Acknowledge commit immediately after server `Committed` succeeded so post-commit shadow
    // teardown or a concurrent service stop cannot skip epoch acknowledgement.
    epoch_guard.tracker.ack_commit(&check.volume_guid, epoch)?;
    epoch_guard.armed = false;
    outcome.cbt_state = epoch_guard.tracker.cbt_cursor(outcome.server_gen, &outcome.snapshot);

    // Non-cancellable completion so VSS writers receive `BackupComplete` after commit; any
    // non-fatal teardown warning is logged rather than failing an already-committed backup.
    if let Err(e) = snapshot.complete() {
        log::warn!("post-commit VSS completion warning for {source_name}: {e:#}");
    }
    Ok(outcome)
}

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
    use crate::ipc::{HASH_CHUNK_MAX, WReq, WResp, recv_msg, send_msg};
    use crate::restore::{FileRestoreTarget, run_block_restore};
    use crate::tracker::{ChangeMap, PersistedCbtState};

    fn cbt_cursor_for(server_gen: u64, head_snapshot: Option<&str>) -> PersistedCbtState {
        PersistedCbtState {
            boot_id: [0x11; 16],
            volume_instance_id: 1,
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
            |_mask, _excl| anyhow::bail!("simulated reader open failure"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated reader open failure"));
        assert_eq!(abort_count.load(Ordering::Acquire), 1);

        // 1. Baseline resync (gen 1).
        let reads1 = Arc::new(std::sync::Mutex::new(Vec::new()));
        let out1 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: allocated.clone(), allocated_blocks: None, full_resync: true },
            exclusions.clone(),
            None,
            128 * 1024,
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
        let out2 = run_planned_block_backup(
            &mut sess,
            "data",
            geom,
            Some(900),
            ChangeMap { dirty_blocks: dirty2.clone(), allocated_blocks: Some(allocated.clone()), full_resync: false },
            exclusions.clone(),
            Some(&expected1),
            128 * 1024,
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
        assert_eq!(
            *reads2.lock().unwrap(),
            vec![2, 3, 4, 7, 8],
            "unallocated/FullSkip/clean blocks must incur zero reads"
        );
        assert_eq!(seen_mask2.lock().unwrap().as_ref().unwrap().iter_set().collect::<Vec<_>>(), vec![2, 3, 4, 7, 8]);

        // Restore after gen 2 and verify byte-for-byte equality (including partial exclusion masks).
        let restore2_path = tmp.join("restore-g2.img");
        let mut target2 = FileRestoreTarget::new(&restore2_path);
        run_block_restore(&mut sess, "data", &out2.snapshot, &mut target2, false, false).unwrap();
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
        let mut target5 = FileRestoreTarget::new(&restore5_path);
        run_block_restore(&mut sess, "data", &out5.snapshot, &mut target5, false, false).unwrap();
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
}
