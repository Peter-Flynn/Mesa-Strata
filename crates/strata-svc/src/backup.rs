//! Parent-side authenticated `NetSession` client, portable block backup pipeline (`run_block_backup`),
//! and Windows VSS + QD=32 IOCP + AppContainer volume backup orchestrator (`backup_volume_source`).

use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_blockio::hash::{GROUP_BLOCKS, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, valid_block_size};
use strata_blockio::pipe::WriteOp;
use strata_blockio::resync::{DEFAULT_WINDOW_BYTES, ResyncConfig, ResyncSink, ResyncSource, ResyncStats, resync};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken, Role, TlsEkm, client_auth_message};
use strata_proto::msg::{BlockGeometry, SnapshotInfo, SourceKind};
use strata_proto::session::Compression;
use thiserror::Error;

use crate::ipc::{BlockRestoreMode, WReq, WResp, recv_wresp, send_wreq};

const MAX_BACKUP_BUSY_RETRIES: u32 = 40;
const MAX_RESTORE_BUSY_RETRIES: u32 = 20;
const MAX_HASH_RANGE_REQ: u32 = 4096;
const BUSY_SLEEP_SLICE: Duration = Duration::from_millis(100);

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("server stayed busy (retry_after_ms={retry_after_ms})")]
pub struct ServerBusyError {
    pub retry_after_ms: u32,
}

fn sleep_cancellable(wait: Duration, cancel: Option<&AtomicBool>) -> anyhow::Result<()> {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSummary {
    pub name: String,
    pub kind: SourceKind,
    pub snapshots: u32,
    pub newest: Option<SnapshotInfo>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BlockBackupOutcome {
    pub snapshot: String,
    pub server_gen: u64,
    pub in_progress: bool,
    pub stats: ResyncStats,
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
        send_wreq(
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
                send_wreq(&mut ctl, &WReq::AuthSignature { pubkey, sig })?;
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

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn data_mut(&mut self) -> &mut D {
        &mut self.data
    }

    fn recv_from(ctl: &mut C) -> anyhow::Result<WResp> {
        recv_wresp(ctl)?.context("network child closed control pipe")
    }

    fn call(&mut self, req: &WReq) -> anyhow::Result<WResp> {
        send_wreq(&mut self.ctl, req)?;
        Self::recv_from(&mut self.ctl)
    }

    pub fn list_sources(&mut self) -> anyhow::Result<Vec<SourceSummary>> {
        let mut out = Vec::new();
        let mut resp = self.call(&WReq::ListSources)?;
        loop {
            match resp {
                WResp::ListEnd => return Ok(out),
                WResp::Source { name, kind, snapshots, newest } => {
                    out.push(SourceSummary { name, kind, snapshots, newest });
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
    ) -> anyhow::Result<(u64, bool)> {
        let req = WReq::BeginBlockBackup { source: source.to_string(), geometry, base_gen };
        for attempt in 0..=MAX_BACKUP_BUSY_RETRIES {
            match self.call(&req)? {
                WResp::BlockReady { server_gen, in_progress } => return Ok((server_gen, in_progress)),
                WResp::Busy { retry_after_ms } if attempt < MAX_BACKUP_BUSY_RETRIES => {
                    let jitter = strata_proto::crypto::random32()[0] as f64 / 255.0 * 0.5;
                    let wait = Duration::from_secs_f64(
                        retry_after_ms as f64 / 1000.0 * (1.0 + jitter) * self.busy_retry_scale,
                    );
                    log::info!("server busy; retrying backup in {:.0?} (attempt {})", wait, attempt + 1);
                    sleep_cancellable(wait, self.cancel.as_deref())?;
                }
                WResp::Busy { retry_after_ms } => return Err(ServerBusyError { retry_after_ms }.into()),
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to BeginBlockBackup: {other:?}"),
            }
        }
        unreachable!()
    }

    pub fn discard_resume(&mut self) -> anyhow::Result<(u64, bool)> {
        match self.call(&WReq::DiscardResume)? {
            WResp::BlockReady { server_gen, in_progress } => Ok((server_gen, in_progress)),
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

    pub fn finish_block_write(&mut self) -> anyhow::Result<()> {
        if self.in_block_write {
            self.in_block_write = false;
            WriteOp::Finish.write_to(&mut self.data)?;
            self.data.flush()?;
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
            let chunk = rem.min(MAX_HASH_RANGE_REQ);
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
        (WriteOp::Extent { offset, hashes: hashes.to_vec(), data: data.to_vec() }).write_to(&mut self.data)
    }

    pub fn write_discard(&mut self, mut offset: u64, mut len: u64) -> strata_blockio::Result<()> {
        while len > 0 {
            let chunk = len.min(MAX_DISCARD_BYTES);
            (WriteOp::Discard { offset, len: chunk }).write_to(&mut self.data)?;
            offset = offset
                .checked_add(chunk)
                .ok_or_else(|| strata_blockio::Error::InvalidGeometry("discard offset overflow".into()))?;
            len -= chunk;
        }
        Ok(())
    }

    pub fn checkpoint(&mut self, seq: u64) -> anyhow::Result<()> {
        (WriteOp::Checkpoint { seq }).write_to(&mut self.data)?;
        self.data.flush()?;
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
        for attempt in 0..=MAX_RESTORE_BUSY_RETRIES {
            match self.call(&req)? {
                WResp::BlockRestoreReady { size_bytes, block_size } => {
                    ensure!(valid_block_size(block_size), "server sent invalid block_size {block_size}");
                    return Ok((size_bytes, block_size));
                }
                WResp::Busy { retry_after_ms } if attempt < MAX_RESTORE_BUSY_RETRIES => {
                    let base_ms = (250u64 << attempt.min(5)).min(5_000).min(u64::from(retry_after_ms.max(50)));
                    let jitter = strata_proto::crypto::random32()[0] as f64 / 255.0 * 0.25;
                    let wait =
                        Duration::from_secs_f64(base_ms as f64 / 1000.0 * (1.0 + jitter) * self.busy_retry_scale);
                    log::info!("server busy during restore; retrying in {:.0?} (attempt {})", wait, attempt + 1);
                    sleep_cancellable(wait, self.cancel.as_deref())?;
                }
                WResp::Busy { retry_after_ms } => return Err(ServerBusyError { retry_after_ms }.into()),
                WResp::Error { code, message } => bail!("server: {code:?}: {message}"),
                other => bail!("unexpected reply to BeginBlockRestore: {other:?}"),
            }
        }
        unreachable!()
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
        let _ = self.finish_block_write();
        match self.call(&WReq::Abort)? {
            WResp::Ok => Ok(()),
            WResp::Error { code, message } => bail!("abort failed ({code:?}): {message}"),
            other => bail!("unexpected reply to Abort: {other:?}"),
        }
    }
}

struct SessionResyncSink<'a, C: Read + Write, D: Read + Write> {
    session: &'a mut NetSession<C, D>,
    cp_seq: u64,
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

    fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> strata_blockio::Result<()> {
        self.session.write_extent(offset, data, hashes)
    }

    fn discard(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.session.write_discard(offset, len)
    }

    fn checkpoint(&mut self, _seq: u64) -> strata_blockio::Result<()> {
        self.cp_seq += 1;
        let seq = self.cp_seq;
        self.session.checkpoint(seq).map_err(|e| strata_blockio::Error::Transport(format!("{e:#}")))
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
    let (server_gen, in_progress) = session.begin_block_backup(source_name, geometry, None)?;
    session.start_block_write()?;

    let cfg = ResyncConfig {
        logical_size: geometry.size_bytes,
        block_size: geometry.block_size,
        group_blocks: GROUP_BLOCKS,
        window_bytes: DEFAULT_WINDOW_BYTES,
        checkpoint_bytes,
        server_has_data: server_gen > 0 || in_progress,
    };

    let resync_res = {
        let mut sink = SessionResyncSink { session, cp_seq: 0 };
        resync(source, &mut sink, &cfg)
    };
    let stats = match resync_res {
        Ok(st) => st,
        Err(e) => {
            // Unblock `net_child`'s scoped data-reader thread cleanly on early error.
            let _ = session.finish_block_write();
            return Err(e.into());
        }
    };

    let snapshot = session.commit_block(server_gen + 1, interval_secs)?;
    Ok(BlockBackupOutcome { snapshot, server_gen, in_progress, stats })
}

#[cfg(windows)]
fn query_live_volume_size(volume_device: &str) -> anyhow::Result<u64> {
    use std::mem::size_of;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{GET_LENGTH_INFORMATION, IOCTL_DISK_GET_LENGTH_INFO};

    use crate::win::{OwnedHandle, last_os_error, to_wide};

    let trimmed = volume_device.trim_end_matches('\\');
    let wide = to_wide(trimmed);
    // SAFETY: `wide` is NUL-terminated UTF-16.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or a newly owned volume handle.
    let handle = unsafe { OwnedHandle::from_raw(raw) }
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context(format!("CreateFileW({trimmed})")))?;

    let mut len_info = GET_LENGTH_INFORMATION::default();
    let mut returned = 0u32;
    // SAFETY: `handle` is valid and `len_info` is a writable `GET_LENGTH_INFORMATION`.
    if unsafe {
        DeviceIoControl(
            handle.as_raw(),
            IOCTL_DISK_GET_LENGTH_INFO,
            null(),
            0,
            (&raw mut len_info).cast(),
            size_of::<GET_LENGTH_INFORMATION>() as u32,
            &mut returned,
            null_mut(),
        )
    } == 0
    {
        return Err(last_os_error()).with_context(|| format!("IOCTL_DISK_GET_LENGTH_INFO({trimmed})"));
    }
    if len_info.Length < 0 {
        bail!("IOCTL_DISK_GET_LENGTH_INFO({trimmed}) returned negative length {}", len_info.Length);
    }
    Ok(len_info.Length as u64)
}

#[cfg(windows)]
struct CancellableSource<'a, S> {
    inner: &'a mut S,
    cancel: &'a std::sync::atomic::AtomicBool,
}

#[cfg(windows)]
impl<S: ResyncSource> ResyncSource for CancellableSource<'_, S> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        if self.cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Err(strata_blockio::Error::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "volume backup cancelled",
            )));
        }
        self.inner.read_at(offset, buf)
    }
}

#[cfg(windows)]
pub struct DynResyncSource<'a>(&'a mut dyn ResyncSource);

#[cfg(windows)]
impl ResyncSource for DynResyncSource<'_> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        self.0.read_at(offset, buf)
    }
}

#[cfg(windows)]
pub fn backup_volume_source(
    cfg: &crate::config::SvcConfig,
    source_name: &str,
    tracker: &mut dyn crate::tracker::ChangeTracker,
    seed: &Ed25519Seed,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> anyhow::Result<BlockBackupOutcome> {
    use strata_blockio::resync::DEFAULT_CHECKPOINT_BYTES;

    let server_pubkey = cfg.server_pubkey()?;
    backup_volume_source_with(cfg, source_name, tracker, cancel, |geom, interval_secs, src| {
        let mut child = crate::win::appcontainer::spawn_net_child()?.with_cancel(Arc::clone(cancel));
        let auth = ClientAuth::Seed(seed.clone());
        let (ctl, data) = child.pipes_mut();
        let mut session =
            NetSession::connect(ctl, data, &cfg.server, server_pubkey, &cfg.name, cfg.compression, &auth)?;
        session.set_cancel(Arc::clone(cancel));
        run_block_backup(&mut session, source_name, geom, interval_secs, src, DEFAULT_CHECKPOINT_BYTES)
    })
}

#[cfg(windows)]
pub fn backup_volume_source_with<F>(
    cfg: &crate::config::SvcConfig,
    source_name: &str,
    tracker: &mut dyn crate::tracker::ChangeTracker,
    cancel: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    run_transfer: F,
) -> anyhow::Result<BlockBackupOutcome>
where
    F: FnOnce(BlockGeometry, Option<u64>, &mut DynResyncSource<'_>) -> anyhow::Result<BlockBackupOutcome>,
{
    use crate::config::volume_drive_letter;
    use crate::win::{enable_privileges, exclusions_win, iocp_reader, refusals, vss};

    let src = cfg.source(source_name)?;
    let block_size = src.resolved_block_size();
    let interval_secs = Some(src.effective_interval_secs()?);
    let norm_vol = src.normalized_volume()?;
    let drive_letter = volume_drive_letter(&norm_vol);

    enable_privileges()?;
    let check =
        refusals::check_volume(&src.volume).with_context(|| format!("refusal check failed for {source_name}"))?;
    let pre_size = query_live_volume_size(&check.volume_device)?;

    let _mode = tracker.prepare_volume(&check.volume_guid, pre_size, block_size)?;
    let epoch = tracker.arm_snapshot(&check.volume_guid)?;

    let snapshot = vss::VssSnapshot::create(&check.volume_guid, cancel)?;
    let (geom, allocated) = iocp_reader::query_volume_layout(snapshot.device_object(), block_size)?;
    let exclusions = exclusions_win::collect_volume_exclusions(
        snapshot.device_object(),
        &check.volume_guid,
        drive_letter,
        geom.bytes_per_cluster,
        geom.logical_size,
        &src.exclude_globs,
    )?;

    let change_map = tracker.dirty_bitmap(&check.volume_guid, epoch, allocated)?;
    ensure!(change_map.full_resync, "incremental ChangeTracker mode requires M4 dirty-block upload support");

    let mut reader =
        iocp_reader::IocpVolumeReader::open(snapshot.device_object(), block_size, change_map.dirty_blocks, exclusions)?;

    let outcome = {
        let mut src_reader = CancellableSource { inner: &mut reader, cancel: cancel.as_ref() };
        let mut dyn_src = DynResyncSource(&mut src_reader);
        run_transfer(BlockGeometry { size_bytes: geom.logical_size, block_size }, interval_secs, &mut dyn_src)?
    };

    // Acknowledge commit immediately after server `Committed` succeeded so post-commit shadow
    // teardown or a concurrent service stop cannot skip epoch acknowledgement.
    tracker.ack_commit(&check.volume_guid, epoch)?;

    // Close the shadow-copy volume handle before `VssSnapshot::complete` deletes the shadow copy.
    drop(reader);

    // Non-cancellable completion so VSS writers receive `BackupComplete` after commit; any
    // non-fatal teardown warning is logged rather than failing an already-committed backup.
    if let Err(e) = snapshot.complete(true) {
        log::warn!("post-commit VSS completion warning for {source_name}: {e:#}");
    }
    Ok(outcome)
}
