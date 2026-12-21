//! zfsd's connection handler. Bounded IPC worker pool over `zfsd.sock`, plus an isolated
//! admin listener (`admin.sock`) for ephemeral restore token management.
//!
//! Each `zfsd.sock` connection moves through:
//! ```text
//! Start -> GetServerKey -> SignTlsServerVerify (prefix-locked, once)
//!       -> Challenge (5s TTL, single-use) -> VerifyClient -> Authenticated(client, Role)
//! ```
//!
//! `Role::RestoreOnly` permits only `ListSources`, `ListSnapshots`, `CheckBlockHead`, `HashRange`
//! (snapshot), `GetDiskLayout`, `HashPartitionRange`, `BeginRestore`, `BeginBlockRanges`,
//! `BeginPartitionRestore`, `BeginPartitionRanges`, `RestoreStatus`, and `Abort`; all mutating
//! operations require `Role::ReadWrite`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::OFlags;
use rustix::pipe::PipeFlags;
use strata_blockio::hash::{HASH_ZERO, MAX_BLOCK_SIZE_BYTES, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, valid_block_size};
use strata_blockio::pipe::{ReadOp, WriteOp};
use strata_blockio::store::BlockStore;
use strata_proto::crypto::{
    Ed25519PublicKey, Ed25519Seed, Role, TlsEkm, client_auth_message, is_valid_tls13_server_verify,
};
use strata_proto::fault;
use strata_proto::local::{ConnSemaphore, LocalListener, LocalSock};
use strata_proto::msg::{
    BlockGeometry, ErrorCode, MAX_LAYOUT_BYTES, RejectReason, ResumePoint, SUPPORTED_VERSIONS, SourceKind,
};
use strata_proto::names::{server_snapshot_name, unix_now as now, valid_name};
use strata_proto::zipc::{HASH_CHUNK_MAX, LAYOUT_IPC_CHUNK, ZReq, ZResp};
use strata_zfs::{Job, RecvOpts, SendFlags, ZValidate, ZValidateOpts, ZValidateStatus, Zfs, ZfsError};

use crate::auth::{AuthStore, MAX_RESTORE_TOKEN_TTL_SECS};
use crate::config::{ClientKeys, ServerConfig};
use crate::mountd::MountClient;
use crate::ops::{
    BlockOpenError, IN_PROGRESS_PROP, ListSourcesError, LocatedSource, RoClone, SourceSet, SourceTree, blk_source_kind,
    check_block_head_of, check_part_ds_len, destroy_ckpt_snapshots, finalize_block_rebase, finalize_head,
    finalize_rebase, full, is_ancestor, kind_matches, kind_of, list_client_sources, locate_source, open_block_write,
    open_disk_part_write, open_disk_write, parse_and_validate_layout, parse_ckpt_snapshot_name, prune, read_layout_at,
    rollback_block_member, rollback_disk_member, set_block_rebase, set_layout_readonly, set_rebase, sibling,
    snapshot_info, sweep_clones, take_ckpt_snapshot, write_layout_atomic,
};

const BUSY_RETRY_MS: u32 = 30_000;
// Allows busy HDD pools to finish syncing the final TXG and persist receive_resume_token before SIGKILL.
const GRACEFUL_WAIT: Duration = Duration::from_secs(20);
pub const MAX_IPC_CONNS: usize = 64;
const MAX_CACHED_CLONES: usize = 2;
const IPC_SEND_TIMEOUT: Duration = Duration::from_secs(30);
// Exceeds the 5s client-auth challenge TTL so slow TLS handshakes complete while bounding hung pre-auth peers.
const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
// Matches netd's 15-minute idle timeout plus 60s headroom so zfsd never drops an active session first.
const POST_AUTH_IDLE_TIMEOUT: Duration = Duration::from_secs(16 * 60);
const BLOCK_PIPE_STALL_TIMEOUT: Duration = Duration::from_secs(30);
const RO_CLONE_IDLE_TTL: Duration = Duration::from_secs(60);
const MAX_INTERVAL_SECS: u64 = 366 * 86_400;

pub struct Server {
    pub cfg: ServerConfig,
    pub zfs: Arc<dyn Zfs>,
    pub mount: MountClient,
    server_seed: Ed25519Seed,
    server_pubkey: Ed25519PublicKey,
    client_keys: BTreeMap<String, ClientKeys>,
    slots: Mutex<HashSet<(String, String)>>,
    auth: Mutex<AuthStore>,
    next_conn_id: AtomicU64,
    ipc_sem: Arc<ConnSemaphore>,
}

struct Slot {
    srv: Arc<Server>,
    key: (String, String),
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.srv.slots.lock().unwrap().remove(&self.key);
    }
}

impl Server {
    pub fn new(
        cfg: ServerConfig,
        zfs: Arc<dyn Zfs>,
        server_seed: Ed25519Seed,
        client_keys: BTreeMap<String, ClientKeys>,
    ) -> Arc<Server> {
        Self::new_with_ipc_cap(cfg, zfs, server_seed, client_keys, MAX_IPC_CONNS)
    }

    pub fn new_with_ipc_cap(
        cfg: ServerConfig,
        zfs: Arc<dyn Zfs>,
        server_seed: Ed25519Seed,
        client_keys: BTreeMap<String, ClientKeys>,
        max_ipc_conns: usize,
    ) -> Arc<Server> {
        let mount = MountClient::for_config(&cfg, &*zfs);
        if let Err(e) = sweep_clones(&*zfs, &mount, &cfg.clones_root()) {
            log::warn!("startup clone sweep failed: {e}");
        }
        let server_pubkey = server_seed.public_key();
        Arc::new(Server {
            cfg,
            zfs,
            mount,
            server_seed,
            server_pubkey,
            client_keys,
            slots: Mutex::new(HashSet::new()),
            auth: Mutex::new(AuthStore::new(Instant::now())),
            next_conn_id: AtomicU64::new(1),
            ipc_sem: ConnSemaphore::new(max_ipc_conns),
        })
    }

    pub fn server_pubkey(&self) -> Ed25519PublicKey {
        self.server_pubkey
    }

    fn acquire(self: &Arc<Server>, client: &str, source: &str) -> Option<Slot> {
        let key = (client.to_string(), source.to_string());
        let mut s = self.slots.lock().unwrap();
        if s.contains(&key) || s.len() >= self.cfg.max_sessions {
            return None;
        }
        s.insert(key.clone());
        Some(Slot { srv: self.clone(), key })
    }
}

pub fn serve(srv: Arc<Server>, listener: LocalListener) -> anyhow::Result<()> {
    serve_with_admin(srv, listener, None)
}

pub fn serve_with_admin(
    srv: Arc<Server>,
    listener: LocalListener,
    admin_listener: Option<LocalListener>,
) -> anyhow::Result<()> {
    if let Some(admin) = admin_listener {
        let srv_admin = srv.clone();
        std::thread::spawn(move || {
            if let Err(e) = serve_admin(srv_admin, admin) {
                log::error!("admin listener stopped: {e}");
            }
        });
    }
    loop {
        let sock = crate::accept_resilient(&listener, "strata-zfsd")?;
        let Some(permit) = srv.ipc_sem.try_acquire() else {
            log::warn!("zfsd IPC connection cap ({}) reached; dropping connection", srv.ipc_sem.max());
            drop(sock);
            continue;
        };
        let srv = srv.clone();
        if let Err(e) = std::thread::Builder::new().spawn(move || {
            let _permit = permit;
            let mut c = Conn::new(srv, sock);
            if let Err(e) = c.run() {
                log::warn!("connection ended: {e}");
            }
            c.cleanup();
        }) {
            log::error!("spawning zfsd IPC thread failed: {e}");
        }
    }
}

fn serve_admin(srv: Arc<Server>, listener: LocalListener) -> anyhow::Result<()> {
    const ADMIN_IO_TIMEOUT: Duration = Duration::from_secs(30);
    let my_uid = rustix::process::geteuid().as_raw();
    loop {
        let sock = crate::accept_resilient(&listener, "strata-zfsd admin")?;
        if let Err(e) = sock.set_recv_timeout(Some(ADMIN_IO_TIMEOUT)) {
            log::warn!("admin socket setting recv timeout failed: {e}");
            continue;
        }
        if let Err(e) = sock.set_send_timeout(Some(ADMIN_IO_TIMEOUT)) {
            log::warn!("admin socket setting send timeout failed: {e}");
            continue;
        }
        let peer_uid = match sock.peer_uid() {
            Ok(uid) => uid,
            Err(e) => {
                log::warn!("admin socket SO_PEERCRED failed: {e}");
                continue;
            }
        };
        if peer_uid != 0 && peer_uid != my_uid {
            log::warn!("admin socket rejected unauthorized uid {peer_uid}");
            continue;
        }
        if let Err(e) = handle_admin_conn(&srv, &sock) {
            log::warn!("admin connection error: {e}");
        }
    }
}

fn handle_admin_conn(srv: &Server, sock: &LocalSock) -> anyhow::Result<()> {
    while let Some(rcv) = sock.recv()? {
        if !rcv.fds.is_empty() {
            let msg = ZResp::error(ErrorCode::BadRequest, "unexpected descriptor").encode()?;
            let _ = sock.send(&msg, &[]);
            return Ok(());
        }
        let req = ZReq::decode(&rcv.msg)?;
        let resp = match req {
            ZReq::RegisterRestoreToken { client, pubkey, ttl_secs } => {
                if !valid_name(&client) || !srv.cfg.clients.contains_key(&client) {
                    ZResp::error(ErrorCode::NotFound, format!("unknown client {client:?}"))
                } else if ttl_secs == 0 || ttl_secs > MAX_RESTORE_TOKEN_TTL_SECS {
                    ZResp::error(
                        ErrorCode::BadRequest,
                        format!("ttl must be between 1 and {MAX_RESTORE_TOKEN_TTL_SECS} seconds"),
                    )
                } else {
                    let mut auth = srv.auth.lock().unwrap();
                    match auth.register_restore_token(
                        &client,
                        Ed25519PublicKey(pubkey),
                        Duration::from_secs(ttl_secs),
                        Instant::now(),
                    ) {
                        Ok(()) => {
                            log::info!("registered ephemeral restore token for {client} (ttl {ttl_secs}s)");
                            ZResp::Ok
                        }
                        Err(msg) => ZResp::error(ErrorCode::Conflict, msg),
                    }
                }
            }
            ZReq::RevokeRestoreTokens { client } => {
                if !valid_name(&client) || !srv.cfg.clients.contains_key(&client) {
                    ZResp::error(ErrorCode::NotFound, format!("unknown client {client:?}"))
                } else {
                    srv.auth.lock().unwrap().revoke_restore_tokens(&client);
                    log::info!("revoked ephemeral restore tokens for {client}");
                    ZResp::Ok
                }
            }
            _ => ZResp::error(ErrorCode::Forbidden, "operation not permitted on admin socket"),
        };
        let msg = resp.encode()?;
        sock.send(&msg, &[])?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct BlockError {
    code: ErrorCode,
    message: String,
}

impl BlockError {
    fn from_blockio(e: &strata_blockio::Error) -> Self {
        let code = match e {
            strata_blockio::Error::HashMismatch { .. }
            | strata_blockio::Error::InvalidGeometry(_)
            | strata_blockio::Error::Pipe(_) => ErrorCode::Validation,
            strata_blockio::Error::Io(io_err) if io_err.kind() == io::ErrorKind::TimedOut => ErrorCode::Validation,
            _ => ErrorCode::Internal,
        };
        Self { code, message: e.to_string() }
    }
}

fn duration_to_timespec(d: Duration) -> Timespec {
    Timespec { tv_sec: d.as_secs() as _, tv_nsec: d.subsec_nanos() as _ }
}

struct HashRangeCtrl {
    level: u8,
    start_index: u64,
    count: u32,
    reply: SyncSender<Result<Vec<[u8; 16]>, BlockError>>,
}

struct WaitGenGuard(Arc<AtomicU64>);

impl Drop for WaitGenGuard {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

struct BlockWriterHandle {
    aborted: Arc<AtomicBool>,
    wait_gen: Arc<AtomicU64>,
    next_wait_gen: u64,
    ctrl_tx: Option<Sender<HashRangeCtrl>>,
    wake_w: Option<OwnedFd>,
    cp_rx: Receiver<(u64, Result<(), BlockError>)>,
    thread: Option<JoinHandle<Result<(), BlockError>>>,
}

impl BlockWriterHandle {
    fn spawn(dir_fd: OwnedFd, store: BlockStore) -> anyhow::Result<(Self, OwnedFd)> {
        let (pipe_r, pipe_w) = strata_zfs::pipe()?;
        // Set O_NONBLOCK on pipe_r only (distinct open file description from pipe_w) so
        // CancelPipeReader can poll pipe_r alongside wake_r and break out of partial-frame stalls.
        let fl = rustix::fs::fcntl_getfl(&pipe_r)?;
        rustix::fs::fcntl_setfl(&pipe_r, fl | OFlags::NONBLOCK)?;
        let (wake_r, wake_w) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
        let (ctrl_tx, ctrl_rx) = mpsc::channel();
        let (cp_tx, cp_rx) = mpsc::sync_channel(1);
        let aborted = Arc::new(AtomicBool::new(false));
        let wait_gen = Arc::new(AtomicU64::new(0));
        let reader =
            CancelPipeReader { pipe_r, wake_r, aborted: aborted.clone(), ctrl_woken: false, frame_deadline: None };
        let wait_gen_t = wait_gen.clone();
        let thread = std::thread::Builder::new()
            .spawn(move || block_writer_thread(dir_fd, store, reader, wait_gen_t, ctrl_rx, cp_tx))?;
        Ok((
            Self {
                aborted,
                wait_gen,
                next_wait_gen: 0,
                ctrl_tx: Some(ctrl_tx),
                wake_w: Some(wake_w),
                cp_rx,
                thread: Some(thread),
            },
            pipe_w,
        ))
    }

    fn wake(&self) {
        if let Some(w) = &self.wake_w {
            let _ = rustix::io::write(w, &[1u8]);
        }
    }

    fn arm_wait(&mut self) -> WaitGenGuard {
        self.next_wait_gen = self.next_wait_gen.wrapping_add(1).max(1);
        self.wait_gen.store(self.next_wait_gen, Ordering::Release);
        self.wake();
        WaitGenGuard(self.wait_gen.clone())
    }

    fn hash_range(&self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>, Option<BlockError>> {
        let Some(tx) = &self.ctrl_tx else {
            return Err(None);
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if tx.send(HashRangeCtrl { level, start_index, count, reply: reply_tx }).is_err() {
            return Err(None);
        }
        self.wake();
        match reply_rx.recv() {
            Ok(Ok(hashes)) => Ok(hashes),
            Ok(Err(e)) => Err(Some(e)),
            Err(_) => Err(None),
        }
    }

    fn wait_checkpoint(&mut self, seq: u64) -> Result<(), Option<BlockError>> {
        let _guard = self.arm_wait();
        match self.cp_rx.recv() {
            Ok((got_seq, Ok(()))) if got_seq == seq => Ok(()),
            Ok((got_seq, Ok(()))) => Err(Some(BlockError {
                code: ErrorCode::Validation,
                message: format!("checkpoint sequence mismatch: expected {seq}, got {got_seq}"),
            })),
            Ok((_, Err(e))) => Err(Some(e)),
            Err(_) => Err(None),
        }
    }

    fn join_commit(mut self) -> Result<(), BlockError> {
        let _guard = self.arm_wait();
        // Keep ctrl_tx/wake_w alive until the thread finishes draining pipe_r + WriteOp::Finish.
        let res = match self.thread.take() {
            Some(t) => t.join().unwrap_or_else(|_| {
                Err(BlockError { code: ErrorCode::Internal, message: "block writer thread panicked".into() })
            }),
            None => Ok(()),
        };
        self.ctrl_tx.take();
        self.wake_w.take();
        res
    }

    fn abort_and_join(mut self) -> Result<(), BlockError> {
        self.aborted.store(true, Ordering::Release);
        self.ctrl_tx.take();
        // Dropping wake_w triggers POLLHUP on wake_r immediately even if pipe_w stays open.
        self.wake_w.take();
        match self.thread.take() {
            Some(t) => t.join().unwrap_or_else(|_| {
                Err(BlockError { code: ErrorCode::Internal, message: "block writer thread panicked".into() })
            }),
            None => Ok(()),
        }
    }
}

impl Drop for BlockWriterHandle {
    fn drop(&mut self) {
        self.aborted.store(true, Ordering::Release);
        self.ctrl_tx.take();
        self.wake_w.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct CancelPipeReader {
    pipe_r: OwnedFd,
    wake_r: OwnedFd,
    aborted: Arc<AtomicBool>,
    ctrl_woken: bool,
    frame_deadline: Option<Instant>,
}

impl CancelPipeReader {
    fn drain_wake(&mut self) {
        let mut scratch = [0u8; 64];
        loop {
            match rustix::io::read(&self.wake_r, &mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
}

impl io::Read for CancelPipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.aborted.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "block writer aborted"));
            }
            match rustix::io::read(&self.pipe_r, &mut *buf) {
                Ok(n) => return Ok(n),
                Err(rustix::io::Errno::INTR) => continue,
                Err(rustix::io::Errno::AGAIN) => {
                    let deadline =
                        *self.frame_deadline.get_or_insert_with(|| Instant::now() + BLOCK_PIPE_STALL_TIMEOUT);
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "block write pipe stalled mid-frame"));
                    }
                    let ts = duration_to_timespec(rem);
                    let mut fds = [PollFd::new(&self.pipe_r, PollFlags::IN), PollFd::new(&self.wake_r, PollFlags::IN)];
                    match rustix::event::poll(&mut fds, Some(&ts)) {
                        Ok(0) => {
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "block write pipe stalled mid-frame"));
                        }
                        Ok(_) => {}
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(e) => return Err(e.into()),
                    }
                    let pipe_revents = fds[0].revents();
                    let wake_revents = fds[1].revents();
                    if self.aborted.load(Ordering::Acquire) || wake_revents.intersects(PollFlags::HUP | PollFlags::ERR)
                    {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "block writer aborted"));
                    }
                    if wake_revents.contains(PollFlags::IN) {
                        self.ctrl_woken = true;
                        self.drain_wake();
                        if self.aborted.load(Ordering::Acquire) {
                            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "block writer aborted"));
                        }
                    }
                    if pipe_revents.intersects(PollFlags::ERR) {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

fn drain_ctrl_requests(store: &BlockStore, ctrl_rx: &Receiver<HashRangeCtrl>) -> Result<(), BlockError> {
    loop {
        match ctrl_rx.try_recv() {
            Ok(req) => {
                let res = store
                    .read_hash_range(req.level, req.start_index, req.count)
                    .map_err(|e| BlockError::from_blockio(&e));
                let _ = req.reply.send(res);
            }
            Err(TryRecvError::Empty) => return Ok(()),
            Err(TryRecvError::Disconnected) => {
                return Err(BlockError { code: ErrorCode::Validation, message: "block writer aborted".into() });
            }
        }
    }
}

fn block_writer_thread(
    _dir_fd: OwnedFd,
    mut store: BlockStore,
    mut reader: CancelPipeReader,
    wait_gen: Arc<AtomicU64>,
    ctrl_rx: Receiver<HashRangeCtrl>,
    cp_tx: SyncSender<(u64, Result<(), BlockError>)>,
) -> Result<(), BlockError> {
    let res = block_writer_loop(&mut store, &mut reader, &wait_gen, &ctrl_rx, &cp_tx);
    if res.is_err() {
        let _ = store.set_writable(false);
    }
    res
}

fn block_writer_loop(
    store: &mut BlockStore,
    reader: &mut CancelPipeReader,
    wait_gen: &AtomicU64,
    ctrl_rx: &Receiver<HashRangeCtrl>,
    cp_tx: &SyncSender<(u64, Result<(), BlockError>)>,
) -> Result<(), BlockError> {
    const ZERO_TS: Timespec = Timespec { tv_sec: 0, tv_nsec: 0 };
    let mut stall: Option<(u64, Instant)> = None;
    loop {
        if reader.aborted.load(Ordering::Acquire) {
            return Err(BlockError { code: ErrorCode::Validation, message: "block writer aborted".into() });
        }
        // If CancelPipeReader drained a wakeup while finishing a frame, check whether pipe_r has
        // more queued writes before answering ctrl_rx so HashRange sees all prior writes.
        let timeout = if reader.ctrl_woken {
            Some(ZERO_TS)
        } else {
            let wg = wait_gen.load(Ordering::Acquire);
            if wg == 0 {
                stall = None;
                None
            } else {
                let start = match stall {
                    Some((g, t)) if g == wg => t,
                    _ => {
                        let t = Instant::now();
                        stall = Some((wg, t));
                        t
                    }
                };
                let Some(rem) = BLOCK_PIPE_STALL_TIMEOUT.checked_sub(start.elapsed()) else {
                    return Err(BlockError { code: ErrorCode::Validation, message: "block write pipe stalled".into() });
                };
                if rem.is_zero() {
                    return Err(BlockError { code: ErrorCode::Validation, message: "block write pipe stalled".into() });
                }
                Some(duration_to_timespec(rem))
            }
        };

        let mut fds = [PollFd::new(&reader.pipe_r, PollFlags::IN), PollFd::new(&reader.wake_r, PollFlags::IN)];
        let ready = loop {
            match rustix::event::poll(&mut fds, timeout.as_ref()) {
                Ok(n) => break n,
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(BlockError { code: ErrorCode::Internal, message: format!("poll failed: {e}") }),
            }
        };
        let pipe_revents = fds[0].revents();
        let wake_revents = fds[1].revents();
        if ready == 0 {
            if reader.ctrl_woken {
                reader.ctrl_woken = false;
                drain_ctrl_requests(store, ctrl_rx)?;
            }
            continue;
        }
        // Drain data pipe before control requests so HashRange reflects all already-queued writes.
        if pipe_revents.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
            stall = None;
            reader.frame_deadline = None;
            match WriteOp::read_from(reader) {
                Ok(Some(WriteOp::Extent { offset, hashes, data })) => {
                    store.write_extent(offset, &data, &hashes).map_err(|e| BlockError::from_blockio(&e))?;
                }
                Ok(Some(WriteOp::Discard { offset, len })) => {
                    store.discard(offset, len).map_err(|e| BlockError::from_blockio(&e))?;
                }
                Ok(Some(WriteOp::Checkpoint { seq })) => match store.checkpoint() {
                    Ok(()) => match cp_tx.try_send((seq, Ok(()))) {
                        Ok(()) => {}
                        Err(mpsc::TrySendError::Full(_)) => {
                            return Err(BlockError {
                                code: ErrorCode::Validation,
                                message: "unexpected pipelined checkpoint".into(),
                            });
                        }
                        Err(mpsc::TrySendError::Disconnected(_)) => {
                            return Err(BlockError {
                                code: ErrorCode::Validation,
                                message: "block writer aborted".into(),
                            });
                        }
                    },
                    Err(e) => {
                        let be = BlockError::from_blockio(&e);
                        let _ = cp_tx.try_send((seq, Err(be.clone())));
                        return Err(be);
                    }
                },
                Ok(Some(WriteOp::Finish)) => {
                    store.checkpoint().map_err(|e| BlockError::from_blockio(&e))?;
                    store.set_writable(false).map_err(|e| BlockError::from_blockio(&e))?;
                    return Ok(());
                }
                Ok(None) => {
                    return Err(BlockError {
                        code: ErrorCode::Validation,
                        message: "block write stream closed before Finish".into(),
                    });
                }
                Err(e) => {
                    if reader.aborted.load(Ordering::Acquire) {
                        return Err(BlockError { code: ErrorCode::Validation, message: "block writer aborted".into() });
                    }
                    return Err(BlockError::from_blockio(&e));
                }
            }
            continue;
        }
        if wake_revents.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
            reader.ctrl_woken = false;
            reader.drain_wake();
            if reader.aborted.load(Ordering::Acquire) || wake_revents.intersects(PollFlags::HUP | PollFlags::ERR) {
                return Err(BlockError { code: ErrorCode::Validation, message: "block writer aborted".into() });
            }
            drain_ctrl_requests(store, ctrl_rx)?;
        }
    }
}

struct CancelPipeWriter {
    pipe_w: OwnedFd,
    cancel_r: OwnedFd,
    cancelled: Arc<AtomicBool>,
}

impl io::Write for CancelPipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            if self.cancelled.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "block restore aborted"));
            }
            match rustix::io::write(&self.pipe_w, buf) {
                Ok(n) => return Ok(n),
                Err(rustix::io::Errno::INTR) => continue,
                Err(rustix::io::Errno::AGAIN) => {
                    let mut fds =
                        [PollFd::new(&self.pipe_w, PollFlags::OUT), PollFd::new(&self.cancel_r, PollFlags::IN)];
                    match rustix::event::poll(&mut fds, None) {
                        Ok(_) => {}
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(e) => return Err(e.into()),
                    }
                    if fds[1].revents().intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
                        || self.cancelled.load(Ordering::Relaxed)
                    {
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, "block restore aborted"));
                    }
                    if fds[0].revents().intersects(PollFlags::ERR | PollFlags::HUP) {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct BlockReaderHandle {
    cancelled: Arc<AtomicBool>,
    cancel_w: Option<OwnedFd>,
    res_rx: Receiver<Result<(), BlockError>>,
    thread: Option<JoinHandle<()>>,
}

impl BlockReaderHandle {
    fn spawn(store: BlockStore, plan: BlockReadPlan) -> anyhow::Result<(Self, OwnedFd)> {
        let (pipe_r, pipe_w) = strata_zfs::pipe()?;
        // Set O_NONBLOCK on the write end only (distinct open file description from pipe_r) so
        // CancelPipeWriter can poll pipe_w alongside cancel_r when the pipe buffer fills.
        let fl = rustix::fs::fcntl_getfl(&pipe_w)?;
        rustix::fs::fcntl_setfl(&pipe_w, fl | OFlags::NONBLOCK)?;
        let (cancel_r, cancel_w) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
        let (res_tx, res_rx) = mpsc::sync_channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_flag = cancelled.clone();
        let thread = std::thread::Builder::new().spawn(move || {
            let writer = CancelPipeWriter { pipe_w, cancel_r, cancelled: cancel_flag.clone() };
            let res = block_reader_thread(store, plan, writer, &cancel_flag);
            let _ = res_tx.send(res);
        })?;
        Ok((Self { cancelled, cancel_w: Some(cancel_w), res_rx, thread: Some(thread) }, pipe_r))
    }

    fn join_finish(mut self) -> Result<(), BlockError> {
        let res = match self.res_rx.recv_timeout(BLOCK_PIPE_STALL_TIMEOUT) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.cancelled.store(true, Ordering::Relaxed);
                // Dropping cancel_w triggers POLLHUP on cancel_r so the reader unblocks and drops
                // its BlockStore fds before close_ro_clones unmounts.
                self.cancel_w.take();
                Err(BlockError { code: ErrorCode::Validation, message: "block restore pipe stalled".into() })
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(BlockError { code: ErrorCode::Internal, message: "block reader thread panicked".into() })
            }
        };
        self.cancel_w.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        res
    }

    fn abort_and_join(mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        // Dropping cancel_w triggers POLLHUP on cancel_r immediately even if pipe_r stays open.
        self.cancel_w.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for BlockReaderHandle {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.cancel_w.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct ExtentBatcher {
    pipe: CancelPipeWriter,
    pending_ext_off: Option<u64>,
    pending_ext_data: Vec<u8>,
    pending_ext_hashes: Vec<[u8; 16]>,
    pending_disc: Option<(u64, u64)>,
}

impl ExtentBatcher {
    fn new(pipe: CancelPipeWriter) -> Self {
        Self {
            pipe,
            pending_ext_off: None,
            pending_ext_data: Vec::with_capacity(MAX_EXTENT_BYTES),
            pending_ext_hashes: Vec::new(),
            pending_disc: None,
        }
    }

    fn flush_extent(&mut self) -> Result<(), BlockError> {
        if let Some(offset) = self.pending_ext_off.take() {
            let res = ReadOp::write_extent_to(offset, &self.pending_ext_hashes, &self.pending_ext_data, &mut self.pipe);
            self.pending_ext_hashes.clear();
            self.pending_ext_data.clear();
            res.map_err(|e| BlockError::from_blockio(&e))?;
        }
        Ok(())
    }

    fn flush_discard(&mut self) -> Result<(), BlockError> {
        if let Some((offset, len)) = self.pending_disc.take() {
            ReadOp::Discard { offset, len }.write_to(&mut self.pipe).map_err(|e| BlockError::from_blockio(&e))?;
        }
        Ok(())
    }

    fn flush_all(&mut self) -> Result<(), BlockError> {
        self.flush_extent()?;
        self.flush_discard()
    }

    fn push_extent(&mut self, offset: u64, hashes: &[[u8; 16]], data: &[u8]) -> Result<(), BlockError> {
        if data.is_empty() {
            return Ok(());
        }
        self.flush_discard()?;
        let can_extend = self.pending_ext_off.is_some_and(|start| {
            start + self.pending_ext_data.len() as u64 == offset
                && self.pending_ext_data.len() + data.len() <= MAX_EXTENT_BYTES
        });
        if can_extend {
            self.pending_ext_data.extend_from_slice(data);
            self.pending_ext_hashes.extend_from_slice(hashes);
            if self.pending_ext_data.len() == MAX_EXTENT_BYTES {
                self.flush_extent()?;
            }
            return Ok(());
        }
        self.flush_extent()?;
        // Full-sized extents bypass `pending_ext_data` and stream directly from `BlockStore::io_buf`.
        if data.len() == MAX_EXTENT_BYTES {
            ReadOp::write_extent_to(offset, hashes, data, &mut self.pipe).map_err(|e| BlockError::from_blockio(&e))?;
            return Ok(());
        }
        self.pending_ext_off = Some(offset);
        self.pending_ext_data.extend_from_slice(data);
        self.pending_ext_hashes.extend_from_slice(hashes);
        Ok(())
    }

    fn push_discard(&mut self, mut offset: u64, mut len: u64) -> Result<(), BlockError> {
        if len == 0 {
            return Ok(());
        }
        self.flush_extent()?;
        while len > 0 {
            match &mut self.pending_disc {
                Some((start, cur_len)) if *start + *cur_len == offset && *cur_len < MAX_DISCARD_BYTES => {
                    let take = len.min(MAX_DISCARD_BYTES - *cur_len);
                    *cur_len += take;
                    offset += take;
                    len -= take;
                }
                _ => {
                    self.flush_discard()?;
                    let take = len.min(MAX_DISCARD_BYTES);
                    self.pending_disc = Some((offset, take));
                    offset += take;
                    len -= take;
                }
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(), BlockError> {
        self.flush_all()?;
        ReadOp::Done.write_to(&mut self.pipe).map_err(|e| BlockError::from_blockio(&e))?;
        Ok(())
    }
}

enum BlockReadPlan {
    Full,
    Delta(BlockStore),
    Ranges(Vec<(u64, u32)>),
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), BlockError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(BlockError { code: ErrorCode::Internal, message: "block restore aborted".into() });
    }
    Ok(())
}

fn emit_l0_run(
    store: &mut BlockStore,
    batcher: &mut ExtentBatcher,
    cancelled: &AtomicBool,
    start_block: u64,
    l0: &[[u8; 16]],
    max_run_blocks: usize,
) -> Result<(), BlockError> {
    let logical_size = store.logical_size();
    let bs_u64 = u64::from(store.block_size());
    let mut i = 0usize;
    while i < l0.len() {
        check_cancelled(cancelled)?;
        if l0[i] == HASH_ZERO {
            let z_start = i;
            while i < l0.len() && l0[i] == HASH_ZERO {
                i += 1;
            }
            let start_off = (start_block + z_start as u64) * bs_u64;
            let end_off = ((start_block + i as u64) * bs_u64).min(logical_size);
            batcher.push_discard(start_off, end_off - start_off)?;
        } else {
            let run_start = i;
            let limit = (run_start + max_run_blocks).min(l0.len());
            while i < limit && l0[i] != HASH_ZERO {
                i += 1;
            }
            let blk = start_block + run_start as u64;
            let hashes = &l0[run_start..i];
            let data = store.read_extent_slice(blk, hashes).map_err(|e| BlockError::from_blockio(&e))?;
            batcher.push_extent(blk * bs_u64, hashes, data)?;
        }
    }
    Ok(())
}

fn block_reader_thread(
    mut store: BlockStore,
    plan: BlockReadPlan,
    pipe: CancelPipeWriter,
    cancelled: &AtomicBool,
) -> Result<(), BlockError> {
    const RANGES_L0_CHUNK: u64 = 4096;

    let mut batcher = ExtentBatcher::new(pipe);
    let logical_size = store.logical_size();
    let bs = store.block_size();
    let bs_u64 = bs as u64;
    let gb = store.group_blocks() as u64;
    let n_blocks = store.block_count();
    let n_groups = store.group_count();
    let max_run_blocks = (MAX_EXTENT_BYTES / bs as usize).max(1);

    match plan {
        BlockReadPlan::Full => {
            let mut g = 0u64;
            while g < n_groups {
                check_cancelled(cancelled)?;
                let chunk = (n_groups - g).min(256) as u32;
                let l1 = store.read_hash_range(1, g, chunk).map_err(|e| BlockError::from_blockio(&e))?;
                let mut gi = 0usize;
                while gi < l1.len() {
                    if l1[gi] == HASH_ZERO {
                        let start_b = (g + gi as u64) * gb;
                        let end_b = (start_b + gb).min(n_blocks);
                        let start_off = start_b * bs_u64;
                        let end_off = (end_b * bs_u64).min(logical_size);
                        batcher.push_discard(start_off, end_off - start_off)?;
                        gi += 1;
                        continue;
                    }
                    let run_g_start = gi;
                    while gi < l1.len() && l1[gi] != HASH_ZERO {
                        gi += 1;
                    }
                    let run_start_b = (g + run_g_start as u64) * gb;
                    let run_end_b = ((g + gi as u64) * gb).min(n_blocks);
                    let l0 = store
                        .read_hash_range(0, run_start_b, (run_end_b - run_start_b) as u32)
                        .map_err(|e| BlockError::from_blockio(&e))?;
                    emit_l0_run(&mut store, &mut batcher, cancelled, run_start_b, &l0, max_run_blocks)?;
                }
                g += chunk as u64;
            }
        }
        BlockReadPlan::Delta(from_store) => {
            let same_bs = from_store.block_size() == bs && from_store.group_blocks() == store.group_blocks();
            let from_size = from_store.logical_size();
            let from_blocks = from_store.block_count();
            let from_boundary = (from_size != logical_size && from_blocks > 0).then(|| from_blocks - 1);
            let to_boundary = (from_size != logical_size && n_blocks > 0).then(|| n_blocks - 1);

            let mut g = 0u64;
            while g < n_groups {
                check_cancelled(cancelled)?;
                let chunk = (n_groups - g).min(256) as u32;
                let s_l1 = store.read_hash_range(1, g, chunk).map_err(|e| BlockError::from_blockio(&e))?;
                let f_l1 = if same_bs {
                    from_store.read_hash_range(1, g, chunk).map_err(|e| BlockError::from_blockio(&e))?
                } else {
                    Vec::new()
                };
                for (gi, &sh) in s_l1.iter().enumerate() {
                    let grp = g + gi as u64;
                    let fh = f_l1.get(gi).copied().unwrap_or(HASH_ZERO);
                    let is_boundary_grp =
                        from_boundary.is_some_and(|b| b / gb == grp) || to_boundary.is_some_and(|b| b / gb == grp);
                    if same_bs && sh == fh && !is_boundary_grp {
                        continue;
                    }
                    let start_b = grp * gb;
                    let end_b = (start_b + gb).min(n_blocks);
                    let cnt = (end_b - start_b) as u32;
                    let s_l0 = store.read_hash_range(0, start_b, cnt).map_err(|e| BlockError::from_blockio(&e))?;
                    let f_l0 = if same_bs {
                        from_store.read_hash_range(0, start_b, cnt).map_err(|e| BlockError::from_blockio(&e))?
                    } else {
                        Vec::new()
                    };
                    let needs_send = |idx: usize| -> bool {
                        let b = start_b + idx as u64;
                        let fb = f_l0.get(idx).copied().unwrap_or(HASH_ZERO);
                        let force_send = !same_bs || from_boundary == Some(b) || to_boundary == Some(b);
                        force_send || s_l0[idx] != fb
                    };

                    let mut bi = 0usize;
                    while bi < s_l0.len() {
                        check_cancelled(cancelled)?;
                        if !needs_send(bi) {
                            bi += 1;
                            continue;
                        }
                        if s_l0[bi] == HASH_ZERO {
                            let z_start = bi;
                            while bi < s_l0.len() && needs_send(bi) && s_l0[bi] == HASH_ZERO {
                                bi += 1;
                            }
                            let start_off = (start_b + z_start as u64) * bs_u64;
                            let end_off = ((start_b + bi as u64) * bs_u64).min(logical_size);
                            batcher.push_discard(start_off, end_off - start_off)?;
                        } else {
                            let run_start = bi;
                            let limit = (run_start + max_run_blocks).min(s_l0.len());
                            while bi < limit && needs_send(bi) && s_l0[bi] != HASH_ZERO {
                                bi += 1;
                            }
                            let blk = start_b + run_start as u64;
                            let hashes = &s_l0[run_start..bi];
                            let data =
                                store.read_extent_slice(blk, hashes).map_err(|e| BlockError::from_blockio(&e))?;
                            batcher.push_extent(blk * bs_u64, hashes, data)?;
                        }
                    }
                }
                g += chunk as u64;
            }
        }
        BlockReadPlan::Ranges(ranges) => {
            for (start_block, count) in ranges {
                batcher.flush_all()?;
                let mut cur = start_block;
                let mut rem = u64::from(count);
                while rem > 0 {
                    check_cancelled(cancelled)?;
                    let take = rem.min(RANGES_L0_CHUNK);
                    let l0 = store.read_hash_range(0, cur, take as u32).map_err(|e| BlockError::from_blockio(&e))?;
                    emit_l0_run(&mut store, &mut batcher, cancelled, cur, &l0, max_run_blocks)?;
                    cur += take;
                    rem -= take;
                }
            }
        }
    }
    batcher.finish()
}

struct ActiveRecv {
    zval: ZValidate,
    job: Job,
    target_ds: String,
    target_snap: String,
    had_resume: bool,
}

struct DatasetBackup {
    _slot: Slot,
    source: String,
    raw: bool,
    generation: u64,
    base_guid: u64,
    rebase_pending: bool,
    head_ds: Option<String>,
    resume: Option<(String, ResumePoint)>,
    recv: Option<ActiveRecv>,
}

enum BlockWriteState {
    Idle { dir_fd: OwnedFd, store: BlockStore },
    Running(BlockWriterHandle),
}

struct BlockBackup {
    _slot: Slot,
    source: String,
    target_ds: String,
    generation: u64,
    geom: BlockGeometry,
    rebase_pending: bool,
    state: BlockWriteState,
}

struct ActivePartition {
    part: String,
    part_ds: String,
    state: BlockWriteState,
}

struct DiskBackup {
    _slot: Slot,
    source: String,
    target_ds: String,
    generation: u64,
    resumed_in_progress: bool,
    rebase_pending: bool,
    parent_dir_fd: OwnedFd,
    pending_layout: Vec<u8>,
    layout_parts: Option<BTreeSet<String>>,
    finalized_parts: BTreeSet<String>,
    active_part: Option<ActivePartition>,
}

enum Backup {
    Dataset(DatasetBackup),
    Block(BlockBackup),
    Disk(DiskBackup),
}

enum RestoreJob {
    Zfs(Job),
    Block { handle: BlockReaderHandle, clones: Vec<RoClone> },
}

struct Restore {
    _slot: Slot,
    job: RestoreJob,
}

struct CachedRoClone {
    clone: RoClone,
    store: Option<BlockStore>,
    last_used: u64,
    last_used_at: Instant,
}

struct CommitProps {
    gen_s: String,
    time_s: String,
    source: String,
    interval_s: Option<String>,
}

impl CommitProps {
    fn new(generation: u64, time: i64, source: &str, interval: Option<u64>) -> Self {
        let interval_s = interval.and_then(|i| {
            if i == 0 || i > MAX_INTERVAL_SECS {
                log::warn!("{source}: ignoring out-of-range backup interval {i}s");
                None
            } else {
                Some(i.to_string())
            }
        });
        Self { gen_s: generation.to_string(), time_s: time.to_string(), source: source.to_string(), interval_s }
    }

    fn as_pairs(&self) -> Vec<(&str, &str)> {
        let mut props = vec![
            ("strata:gen", self.gen_s.as_str()),
            ("strata:time", self.time_s.as_str()),
            ("strata:source", self.source.as_str()),
        ];
        if let Some(i) = &self.interval_s {
            props.push(("strata:interval", i.as_str()));
        }
        props
    }
}

struct Conn {
    srv: Arc<Server>,
    sock: LocalSock,
    conn_id: u64,
    tls_signed: bool,
    challenged: bool,
    auth_attempted: bool,
    authed: Option<(String, Role)>,
    backup: Option<Backup>,
    restore: Option<Restore>,
    ro_clones: BTreeMap<String, CachedRoClone>,
    ro_use_seq: u64,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.cleanup();
    }
}

type Reply = Vec<(ZResp, Option<OwnedFd>)>;

fn one(r: ZResp) -> Result<Reply, String> {
    Ok(vec![(r, None)])
}

fn err(code: ErrorCode, msg: impl Into<String>) -> Result<Reply, String> {
    one(ZResp::error(code, msg))
}

impl Conn {
    fn new(srv: Arc<Server>, sock: LocalSock) -> Conn {
        let conn_id = srv.next_conn_id.fetch_add(1, Ordering::Relaxed);
        Conn {
            srv,
            sock,
            conn_id,
            tls_signed: false,
            challenged: false,
            auth_attempted: false,
            authed: None,
            backup: None,
            restore: None,
            ro_clones: BTreeMap::new(),
            ro_use_seq: 0,
        }
    }

    fn has_active_pipe_transfer(&self) -> bool {
        self.restore.is_some()
            || matches!(
                self.backup,
                Some(Backup::Dataset(DatasetBackup { recv: Some(_), .. }))
                    | Some(Backup::Block(BlockBackup { state: BlockWriteState::Running(_), .. }))
                    | Some(Backup::Disk(DiskBackup {
                        active_part: Some(ActivePartition { state: BlockWriteState::Running(_), .. }),
                        ..
                    }))
            )
    }

    fn run(&mut self) -> anyhow::Result<()> {
        self.sock.set_send_timeout(Some(IPC_SEND_TIMEOUT))?;
        let pre_auth_deadline = Instant::now() + PRE_AUTH_TIMEOUT;
        let mut last_activity = Instant::now();
        loop {
            if self.authed.is_none() {
                let rem = pre_auth_deadline.saturating_duration_since(Instant::now());
                // Avoid passing sub-microsecond durations that round to {0, 0} (infinite SO_RCVTIMEO).
                if rem < Duration::from_micros(1) {
                    anyhow::bail!("pre-auth deadline exceeded");
                }
                self.sock.set_recv_timeout(Some(rem))?;
            } else if self.has_active_pipe_transfer() {
                // Unidirectional pipe transfers send no zfsd.sock RPCs while streaming; netd
                // enforces TCP idle timeouts and zfsd.sock still observes immediate EOF if netd exits.
                self.sock.set_recv_timeout(None)?;
            } else {
                let now = Instant::now();
                let idle_rem = POST_AUTH_IDLE_TIMEOUT.saturating_sub(now.saturating_duration_since(last_activity));
                if idle_rem < Duration::from_micros(1) {
                    anyhow::bail!("post-auth idle timeout exceeded");
                }
                let timeout = if !self.ro_clones.is_empty() {
                    let earliest_clone_ttl_rem = self
                        .ro_clones
                        .values()
                        .map(|c| RO_CLONE_IDLE_TTL.saturating_sub(now.saturating_duration_since(c.last_used_at)))
                        .min()
                        .unwrap_or(Duration::ZERO);
                    idle_rem.min(earliest_clone_ttl_rem.max(Duration::from_millis(1)))
                } else {
                    idle_rem
                };
                self.sock.set_recv_timeout(Some(timeout))?;
            }
            let rcv = match self.sock.recv() {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if self.authed.is_some()
                        && matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
                {
                    let now = Instant::now();
                    if self.restore.is_none() {
                        self.expire_ro_clones(now);
                    }
                    if self.has_active_pipe_transfer() || last_activity.elapsed() < POST_AUTH_IDLE_TIMEOUT {
                        continue;
                    }
                    return Err(e.into());
                }
                Err(e) => return Err(e.into()),
            };
            let req = ZReq::decode(&rcv.msg)?;
            let replies = match self.handle(req, rcv.fds) {
                Ok(r) => r,
                Err(fatal) => {
                    let _ = self.send(ZResp::error(ErrorCode::BadRequest, fatal.clone()), None);
                    anyhow::bail!("protocol violation: {fatal}");
                }
            };
            for (resp, fd) in replies {
                self.send(resp, fd)?;
            }
            last_activity = Instant::now();
        }
        Ok(())
    }

    fn send(&self, resp: ZResp, fd: Option<OwnedFd>) -> anyhow::Result<()> {
        let msg = resp.encode()?;
        match &fd {
            Some(f) => self.sock.send(&msg, &[f.as_fd()])?,
            None => self.sock.send(&msg, &[])?,
        }
        Ok(())
    }

    fn abort_fresh_partial(&self, target_ds: &str) {
        match self.srv.zfs.receive_abort(target_ds) {
            Ok(()) | Err(ZfsError::NotFound(_)) => {}
            Err(ZfsError::Failed(m)) if m.contains("resumable") => {}
            Err(e) => log::warn!("{target_ds}: receive -A after validation failure: {e}"),
        }
    }

    fn close_ro_clones(&self, clones: Vec<RoClone>) {
        for clone in clones {
            clone.close(&*self.srv.zfs, &self.srv.mount);
        }
    }

    fn clear_ro_clones(&mut self) {
        let clones = std::mem::take(&mut self.ro_clones);
        for (_, cached) in clones {
            // Drop BlockStore fds before RoClone::close drops dir_fd and unmounts/destroys.
            drop(cached.store);
            cached.clone.close(&*self.srv.zfs, &self.srv.mount);
        }
    }

    fn expire_ro_clones(&mut self, now: Instant) {
        let expired: Vec<String> = self
            .ro_clones
            .iter()
            .filter(|(_, c)| now.saturating_duration_since(c.last_used_at) >= RO_CLONE_IDLE_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            if let Some(evicted) = self.ro_clones.remove(&key) {
                drop(evicted.store);
                evicted.clone.close(&*self.srv.zfs, &self.srv.mount);
            }
        }
    }

    fn ensure_ro_clone(&mut self, origin_snap: &str) -> Result<&mut CachedRoClone, String> {
        let now = Instant::now();
        self.ro_use_seq += 1;
        let seq = self.ro_use_seq;
        if let Some(c) = self.ro_clones.get_mut(origin_snap) {
            c.last_used = seq;
            c.last_used_at = now;
            return Ok(self.ro_clones.get_mut(origin_snap).unwrap());
        }
        while self.ro_clones.len() >= MAX_CACHED_CLONES {
            let oldest = self.ro_clones.iter().min_by_key(|(_, c)| c.last_used).map(|(k, _)| k.clone()).unwrap();
            if let Some(evicted) = self.ro_clones.remove(&oldest) {
                drop(evicted.store);
                evicted.clone.close(&*self.srv.zfs, &self.srv.mount);
            }
        }
        let clone = RoClone::create(&*self.srv.zfs, &self.srv.mount, &self.srv.cfg.clones_root(), origin_snap)
            .map_err(|e| e.to_string())?;
        self.ro_clones
            .insert(origin_snap.to_string(), CachedRoClone { clone, store: None, last_used: seq, last_used_at: now });
        Ok(self.ro_clones.get_mut(origin_snap).unwrap())
    }

    fn cleanup_failed_block_backup(&self, target_ds: &str) {
        if let Err(e) = rollback_block_member(&*self.srv.zfs, &self.srv.mount, target_ds, true) {
            log::warn!("{target_ds}: block backup cleanup failed: {e}");
        }
    }

    fn cleanup_failed_disk_backup(&self, target_ds: &str) {
        if let Err(e) = rollback_disk_member(&*self.srv.zfs, &self.srv.mount, target_ds, true) {
            log::warn!("{target_ds}: disk backup cleanup failed: {e}");
        }
    }

    /// Aborts any active backup. `explicit` is true for `ZReq::Abort` (destroys `@ckpt-*` and
    /// rolls back committed block/disk members or destroys 0-committed-snapshot ones) and false on
    /// unclean disconnect (preserves `strata:in_progress` and `@ckpt-*` for crash-resume).
    fn abort_backup(&mut self, explicit: bool) -> Option<(ErrorCode, String)> {
        let b = self.backup.take()?;
        match b {
            Backup::Dataset(mut db) => {
                let mut r = db.recv.take()?;
                match r.zval.wait_graceful(GRACEFUL_WAIT) {
                    Ok(ZValidateStatus::Truncated) => {
                        // Keep zfs receive -s resume state by letting zfs receive flush and exit cleanly.
                        let _ = r.job.wait_graceful(GRACEFUL_WAIT);
                        log::info!("{}: backup into {} interrupted; resume state preserved", db.source, r.target_snap);
                        None
                    }
                    Ok(ZValidateStatus::Invalid(msg)) => {
                        r.job.kill();
                        let _ = r.job.wait();
                        if !r.had_resume {
                            self.abort_fresh_partial(&r.target_ds);
                        }
                        log::warn!("{}: backup stream into {} rejected: {msg}", db.source, r.target_snap);
                        Some((ErrorCode::Validation, msg))
                    }
                    Ok(ZValidateStatus::Ok) => {
                        r.job.kill();
                        let _ = r.job.wait();
                        if !r.had_resume {
                            self.abort_fresh_partial(&r.target_ds);
                        }
                        log::info!("{}: backup into {} aborted", db.source, r.target_snap);
                        None
                    }
                    Err(e) => {
                        r.job.kill();
                        let _ = r.job.wait();
                        log::warn!("{}: reaping validator for {}: {e}", db.source, r.target_snap);
                        Some((ErrorCode::Validation, format!("validator failed: {e}")))
                    }
                }
            }
            Backup::Block(bb) => {
                let writer_err = match bb.state {
                    BlockWriteState::Idle { dir_fd, store } => {
                        let _ = store.set_writable(false);
                        drop(store);
                        drop(dir_fd);
                        None
                    }
                    BlockWriteState::Running(writer) => writer.abort_and_join().err(),
                };
                if explicit {
                    self.cleanup_failed_block_backup(&bb.target_ds);
                    if let Some(we) = writer_err {
                        // Report real writer validation/IO errors (e.g. HashMismatch), not our own abort notice.
                        if we.message != "block writer aborted"
                            && we.message != "block write stream closed before Finish"
                        {
                            return Some((we.code, we.message));
                        }
                    }
                    log::info!("{}: block backup into {} aborted", bb.source, bb.target_ds);
                } else {
                    log::info!(
                        "{}: block backup into {} disconnected; strata:in_progress preserved",
                        bb.source,
                        bb.target_ds
                    );
                }
                None
            }
            Backup::Disk(mut db) => {
                let writer_err = match db.active_part.take() {
                    Some(ActivePartition { state: BlockWriteState::Idle { dir_fd, store }, .. }) => {
                        let _ = store.set_writable(false);
                        drop(store);
                        drop(dir_fd);
                        None
                    }
                    Some(ActivePartition { state: BlockWriteState::Running(writer), .. }) => {
                        writer.abort_and_join().err()
                    }
                    None => None,
                };
                // Drop parent_dir_fd strictly before rollback/unmount so the parent is never EBUSY.
                drop(db.parent_dir_fd);
                if explicit {
                    self.cleanup_failed_disk_backup(&db.target_ds);
                    if let Some(we) = writer_err
                        && we.message != "block writer aborted"
                        && we.message != "block write stream closed before Finish"
                    {
                        return Some((we.code, we.message));
                    }
                    log::info!("{}: disk backup into {} aborted", db.source, db.target_ds);
                } else {
                    log::info!(
                        "{}: disk backup into {} disconnected; strata:in_progress preserved",
                        db.source,
                        db.target_ds
                    );
                }
                None
            }
        }
    }

    fn abort_restore(&mut self) {
        if let Some(r) = self.restore.take() {
            match r.job {
                RestoreJob::Zfs(mut j) => {
                    j.kill();
                    let _ = j.wait();
                }
                RestoreJob::Block { handle, clones } => {
                    // Join the reader thread so it drops all BlockStore fds before unmounting clones.
                    handle.abort_and_join();
                    self.close_ro_clones(clones);
                }
            }
        }
    }

    fn cleanup(&mut self) {
        self.srv.auth.lock().unwrap().drop_challenge(self.conn_id);
        let _ = self.abort_backup(false);
        self.abort_restore();
        // Only tear down RO clones after backup/restore threads have exited and dropped all fds.
        self.clear_ro_clones();
    }

    fn authed(&self) -> Result<(&str, Role), String> {
        self.authed.as_ref().map(|(c, r)| (c.as_str(), *r)).ok_or_else(|| "not authenticated".to_string())
    }

    fn require_read_write(&self) -> Result<Result<String, Reply>, String> {
        let (client, role) = self.authed()?;
        if role != Role::ReadWrite {
            return Ok(Err(vec![(
                ZResp::error(ErrorCode::Forbidden, "restore-only credentials cannot modify backups"),
                None,
            )]));
        }
        Ok(Ok(client.to_string()))
    }

    fn handle(&mut self, req: ZReq, fds: Vec<OwnedFd>) -> Result<Reply, String> {
        if !fds.is_empty() {
            return Err("unexpected descriptor".into());
        }
        if self.restore.is_none() {
            self.expire_ro_clones(Instant::now());
        }
        match req {
            ZReq::RegisterRestoreToken { .. } | ZReq::RevokeRestoreTokens { .. } => {
                Err("admin requests are not allowed on zfsd.sock".into())
            }
            ZReq::GetServerKey => one(ZResp::ServerKey { pubkey: self.srv.server_pubkey.0 }),
            ZReq::SignTlsServerVerify { payload } => self.sign_tls_server_verify(&payload),
            ZReq::Challenge => self.challenge(),
            ZReq::VerifyClient { version, client, tls_ekm, pubkey, sig } => {
                self.verify_client(version, client, tls_ekm, pubkey, sig)
            }
            ZReq::ListSources => self.list_sources(),
            ZReq::ListSnapshots { source } => self.list_snapshots(&source),
            ZReq::CheckBlockHead { source } => self.check_block_head(&source),
            ZReq::BeginBackup { source, kind, raw, geometry, base_gen } => {
                self.begin_backup(source, kind, raw, geometry, base_gen)
            }
            ZReq::PutDiskLayoutChunk { data, final_chunk } => self.put_disk_layout_chunk(data, final_chunk),
            ZReq::SelectPartition { part, geometry } => self.select_partition(part, geometry),
            ZReq::DiscardResume => self.discard_resume(),
            ZReq::StartReceive => self.start_receive(),
            ZReq::StartBlockWrite => self.start_block_write(),
            ZReq::BlockCheckpoint { seq } => self.block_checkpoint(seq),
            ZReq::HashRange { source, snapshot, level, start_index, count } => {
                self.hash_range(source, snapshot, level, start_index, count)
            }
            ZReq::GetDiskLayout { source, snapshot } => self.get_disk_layout(&source, &snapshot),
            ZReq::HashPartitionRange { source, snapshot, part, level, start_index, count } => {
                self.hash_partition_range(&source, &snapshot, &part, level, start_index, count)
            }
            ZReq::Commit { generation, interval_secs } => self.commit(generation, interval_secs),
            ZReq::Abort => {
                let _ = self.authed()?;
                self.abort_restore();
                let res = self.abort_backup(true);
                self.clear_ro_clones();
                match res {
                    Some((code, msg)) => err(code, msg),
                    None => one(ZResp::Ok),
                }
            }
            ZReq::BeginRestore { source, snapshot, from } => self.begin_restore(&source, &snapshot, from.as_deref()),
            ZReq::BeginBlockRanges { source, snapshot, ranges } => self.begin_block_ranges(&source, &snapshot, ranges),
            ZReq::BeginPartitionRestore { source, snapshot, part, from } => {
                self.begin_partition_restore(&source, &snapshot, &part, from.as_deref())
            }
            ZReq::BeginPartitionRanges { source, snapshot, part, ranges } => {
                self.begin_partition_ranges(&source, &snapshot, &part, ranges)
            }
            ZReq::Rebase { source, snapshot } => self.rebase(&source, &snapshot),
            ZReq::RestoreStatus => {
                let _ = self.authed()?;
                let r = self.restore.take().ok_or("no restore running")?;
                match r.job {
                    RestoreJob::Zfs(j) => match j.wait_graceful(GRACEFUL_WAIT) {
                        Ok(()) => one(ZResp::Ok),
                        Err(e) => err(ErrorCode::Internal, format!("send failed: {e}")),
                    },
                    RestoreJob::Block { handle, clones } => {
                        let res = handle.join_finish();
                        self.close_ro_clones(clones);
                        match res {
                            Ok(()) => one(ZResp::Ok),
                            Err(be) => err(be.code, be.message),
                        }
                    }
                }
            }
        }
    }

    fn sign_tls_server_verify(&mut self, payload: &[u8]) -> Result<Reply, String> {
        if self.authed.is_some() || self.tls_signed {
            return Err("SignTlsServerVerify allowed only once before authentication".into());
        }
        if !is_valid_tls13_server_verify(payload) {
            log::warn!("rejected non-TLS-1.3 SignTlsServerVerify payload (len {})", payload.len());
            return Err("invalid TLS 1.3 server CertificateVerify payload".into());
        }
        if !self.srv.auth.lock().unwrap().take_op_budget(Instant::now()) {
            return one(ZResp::Reject { reason: RejectReason::Overloaded });
        }
        self.tls_signed = true;
        let sig = self.srv.server_seed.sign(payload);
        one(ZResp::Signed { sig })
    }

    fn challenge(&mut self) -> Result<Reply, String> {
        if self.authed.is_some() || self.challenged {
            return Err("Challenge allowed only once before authentication".into());
        }
        self.challenged = true;
        match self.srv.auth.lock().unwrap().issue_challenge(self.conn_id, Instant::now()) {
            Ok(nonce) => one(ZResp::Challenge { nonce }),
            Err(reason) => one(ZResp::Reject { reason }),
        }
    }

    fn verify_client(
        &mut self,
        version: u16,
        client: String,
        tls_ekm: TlsEkm,
        pubkey: [u8; 32],
        sig: [u8; 64],
    ) -> Result<Reply, String> {
        if self.authed.is_some() || !self.challenged || self.auth_attempted {
            return Err("VerifyClient must follow Challenge once before authentication".into());
        }
        self.auth_attempted = true;
        let now = Instant::now();
        let (nonce, budget_ok, role) = {
            let mut auth = self.srv.auth.lock().unwrap();
            let nonce = auth.take_challenge(self.conn_id, now);
            let budget_ok = auth.take_op_budget(now);
            let pk = Ed25519PublicKey(pubkey);
            let role = if valid_name(&client) {
                self.srv.client_keys.get(&client).and_then(|ck| {
                    if ck.read_write.contains(&pk) {
                        Some(Role::ReadWrite)
                    } else if ck.recovery.contains(&pk) || auth.has_restore_token(&client, pk, now) {
                        Some(Role::RestoreOnly)
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            (nonce, budget_ok, role)
        };
        if !SUPPORTED_VERSIONS.contains(&version) {
            return one(ZResp::Reject { reason: RejectReason::UnsupportedVersion });
        }
        if !budget_ok {
            return one(ZResp::Reject { reason: RejectReason::Overloaded });
        }
        let Some(nonce) = nonce else {
            log::warn!("client {client:?}: challenge expired or missing");
            return one(ZResp::Reject { reason: RejectReason::AuthFailed });
        };
        let Some(role) = role else {
            log::warn!("client {client:?} failed authentication: unrecognized client or key");
            return one(ZResp::Reject { reason: RejectReason::AuthFailed });
        };
        let pk = Ed25519PublicKey(pubkey);
        let msg = client_auth_message(&self.srv.server_pubkey, &tls_ekm, &nonce);
        if pk.verify(msg.as_slice(), &sig).is_err() {
            log::warn!("client {client} failed authentication: invalid signature");
            return one(ZResp::Reject { reason: RejectReason::AuthFailed });
        }
        let chosen = version.min(*SUPPORTED_VERSIONS.iter().max().unwrap());
        log::info!("client {client} authenticated ({role:?})");
        self.authed = Some((client, role));
        one(ZResp::Authenticated { version: chosen, role })
    }

    fn locate(&self, source: &str) -> Result<Result<LocatedSource, Reply>, String> {
        let (client, _) = self.authed()?;
        if !valid_name(source) {
            return Err(format!("invalid source name {source:?}"));
        }
        let client_ds = self.srv.cfg.client_ds(client);
        let client_blk = self.srv.cfg.client_blk(client);
        match locate_source(&*self.srv.zfs, &client_ds, &client_blk, source) {
            Ok(LocatedSource::Collision { .. }) => Ok(Err(vec![(
                ZResp::error(ErrorCode::Conflict, format!("source {source} exists under both ds/ and blk/")),
                None,
            )])),
            Ok(loc) => Ok(Ok(loc)),
            Err(e) => Ok(Err(vec![(ZResp::error(ErrorCode::Internal, e.to_string()), None)])),
        }
    }

    fn acquire_and_locate(&self, source: &str) -> Result<Result<(Slot, LocatedSource), Reply>, String> {
        let (client, _) = self.authed()?;
        if !valid_name(source) {
            return Err(format!("invalid source name {source:?}"));
        }
        let Some(slot) = self.srv.acquire(client, source) else {
            return Ok(Err(vec![(ZResp::Busy { retry_after_ms: BUSY_RETRY_MS }, None)]));
        };
        match self.locate(source)? {
            Ok(loc) => Ok(Ok((slot, loc))),
            Err(reply) => Ok(Err(reply)),
        }
    }

    fn list_sources(&mut self) -> Result<Reply, String> {
        let client = self.authed()?.0.to_string();
        if self.restore.is_none() {
            self.clear_ro_clones();
        }
        let zfs = &*self.srv.zfs;
        let ds_parent = self.srv.cfg.client_ds(&client);
        let blk_parent = self.srv.cfg.client_blk(&client);

        let sources = match list_client_sources(zfs, &ds_parent, &blk_parent) {
            Ok(s) => s,
            Err(ListSourcesError::Collision(dup)) => {
                return err(ErrorCode::Conflict, format!("source {dup} exists under both ds/ and blk/"));
            }
            Err(ListSourcesError::Zfs(e)) => return err(ErrorCode::Internal, e.to_string()),
        };

        let mut out: Reply = Vec::with_capacity(sources.len() + 1);
        for (name, tree) in sources {
            match tree {
                SourceTree::Dataset => {
                    let Ok(set) = SourceSet::load(zfs, &ds_parent, &name) else { continue };
                    let Ok(Some(t)) = set.kind(zfs) else { continue };
                    out.push((
                        ZResp::Source {
                            kind: kind_of(t),
                            snapshots: set.snaps.len() as u32,
                            newest: set.head().map(|(_, s)| snapshot_info(s)),
                            name,
                        },
                        None,
                    ));
                }
                SourceTree::Block => {
                    let Ok(set) = SourceSet::load(zfs, &blk_parent, &name) else { continue };
                    let Ok(kind) = blk_source_kind(zfs, &set) else { continue };
                    out.push((
                        ZResp::Source {
                            kind,
                            snapshots: set.snaps.len() as u32,
                            newest: set.head().map(|(_, s)| snapshot_info(s)),
                            name,
                        },
                        None,
                    ));
                }
            }
        }
        out.push((ZResp::ListEnd, None));
        Ok(out)
    }

    fn list_snapshots(&mut self, source: &str) -> Result<Reply, String> {
        let _ = self.authed()?;
        if self.restore.is_none() {
            self.clear_ro_clones();
        }
        let loc = match self.locate(source)? {
            Ok(l) => l,
            Err(r) => return Ok(r),
        };
        let set = match loc {
            LocatedSource::Dataset(s) | LocatedSource::Block(s) | LocatedSource::Disk(s) => s,
            LocatedSource::None => return err(ErrorCode::NotFound, format!("no source {source}")),
            LocatedSource::Collision { .. } => unreachable!(),
        };
        let mut out: Reply = set.snaps.iter().map(|(_, s)| (ZResp::Snapshot(snapshot_info(s)), None)).collect();
        out.push((ZResp::ListEnd, None));
        Ok(out)
    }

    fn check_block_head(&self, source: &str) -> Result<Reply, String> {
        let client = self.authed()?.0.to_string();
        let loc = match self.locate(source)? {
            Ok(l) => l,
            Err(r) => return Ok(r),
        };
        match loc {
            LocatedSource::None => one(ZResp::BlockHead { server_gen: 0, head: None, in_progress: false }),
            LocatedSource::Dataset(_) => err(
                ErrorCode::Conflict,
                format!("source {source} already exists as a dataset source; names must be disjoint"),
            ),
            LocatedSource::Block(set) | LocatedSource::Disk(set) => {
                let client_blk = self.srv.cfg.client_blk(&client);
                match check_block_head_of(&*self.srv.zfs, &client_blk, &set) {
                    Ok(info) => one(ZResp::BlockHead {
                        server_gen: info.server_gen,
                        head: info.head,
                        in_progress: info.in_progress,
                    }),
                    Err(e) => err(ErrorCode::Internal, e.to_string()),
                }
            }
            LocatedSource::Collision { .. } => unreachable!(),
        }
    }

    fn ready_dataset(&mut self) -> Result<Reply, String> {
        let client = self.authed()?.0.to_string();
        let client_ds = self.srv.cfg.client_ds(&client);
        let Some(Backup::Dataset(b)) = self.backup.as_mut() else {
            return Err("no dataset backup session".into());
        };
        let zfs = &*self.srv.zfs;
        let loaded = (|| -> anyhow::Result<_> {
            let rebase_pending = finalize_rebase(zfs, &client_ds, &b.source)?;
            let set = SourceSet::load(zfs, &client_ds, &b.source)?;
            let resume = set.resume(zfs)?;
            Ok((rebase_pending, set, resume))
        })();
        let (rebase_pending, set, resume) = match loaded {
            Ok(x) => x,
            Err(e) => {
                self.backup = None;
                return err(ErrorCode::Internal, e.to_string());
            }
        };
        if let Err(e) = finalize_head(zfs, &set) {
            log::warn!("{client_ds}/{}: repairing holds: {e}", b.source);
        }
        let head = set.head();
        // While a rebase is pending, report `head: None` so the client performs one full send
        // into the new independent sibling `<source>.g<N>`.
        let shown = if rebase_pending { None } else { head };
        b.generation = set.generation();
        b.base_guid = shown.map_or(0, |(_, s)| s.guid);
        b.rebase_pending = rebase_pending;
        b.head_ds = head.map(|(ds, _)| ds.clone());
        b.resume = resume;
        one(ZResp::Ready {
            server_gen: set.generation(),
            head: shown.map(|(_, s)| (s.name.clone(), s.guid)),
            resume: b.resume.as_ref().map(|(_, r)| *r),
            in_progress: false,
        })
    }

    fn begin_backup(
        &mut self,
        source: String,
        kind: SourceKind,
        raw: bool,
        geometry: Option<BlockGeometry>,
        _base_gen: Option<u64>,
    ) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        // Release any connection-cached RO clones so snapshots can prune freely on commit.
        self.clear_ro_clones();

        let (slot, loc) = match self.acquire_and_locate(&source)? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        if kind == SourceKind::Block {
            if raw {
                return err(ErrorCode::BadRequest, "raw streams are not valid for block sources");
            }
            let Some(geom) = geometry else {
                return err(ErrorCode::BadRequest, "block backup requires geometry");
            };
            if !valid_block_size(geom.block_size) {
                return err(ErrorCode::BadRequest, format!("invalid block_size {}", geom.block_size));
            }
            if geom.size_bytes > MAX_BLOCK_SIZE_BYTES {
                return err(
                    ErrorCode::BadRequest,
                    format!("size_bytes {} exceeds maximum {MAX_BLOCK_SIZE_BYTES}", geom.size_bytes),
                );
            }
            if matches!(loc, LocatedSource::Dataset(_)) {
                return err(
                    ErrorCode::Conflict,
                    format!("source {source} already exists as a dataset source; names must be disjoint"),
                );
            }
            if matches!(loc, LocatedSource::Disk(_)) {
                return err(
                    ErrorCode::Conflict,
                    format!("source {source} already exists as a disk source; cannot back up as Block"),
                );
            }
            fault::point("zfsd.begin");
            return self.open_block_backup_session(&client, source, geom, slot);
        }

        if kind == SourceKind::Disk {
            if raw {
                return err(ErrorCode::BadRequest, "raw streams are not valid for disk sources");
            }
            if geometry.is_some() {
                return err(ErrorCode::BadRequest, "disk backup must not specify top-level geometry");
            }
            if matches!(loc, LocatedSource::Dataset(_)) {
                return err(
                    ErrorCode::Conflict,
                    format!("source {source} already exists as a dataset source; names must be disjoint"),
                );
            }
            if matches!(loc, LocatedSource::Block(_)) {
                return err(
                    ErrorCode::Conflict,
                    format!("source {source} already exists as a block source; cannot back up as Disk"),
                );
            }
            fault::point("zfsd.begin");
            return self.open_disk_backup_session(&client, source, slot);
        }

        if matches!(loc, LocatedSource::Block(_) | LocatedSource::Disk(_)) {
            return err(
                ErrorCode::Conflict,
                format!("source {source} already exists under blk/; names must be disjoint"),
            );
        }
        if raw && !self.srv.cfg.allows_raw(&client, &source) {
            return err(ErrorCode::BadRequest, format!("raw streams are not allowed for source {source}"));
        }
        let zfs = &*self.srv.zfs;
        let client_ds = self.srv.cfg.client_ds(&client);
        match zfs.exists(&client_ds) {
            Ok(true) => {}
            Ok(false) => {
                return err(
                    ErrorCode::NotFound,
                    format!("no dataset tree for client {client}; strata-init creates it"),
                );
            }
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        }
        if let LocatedSource::Dataset(set) = loc
            && let Ok(Some(t)) = set.kind(zfs)
            && !kind_matches(kind, t)
        {
            return err(ErrorCode::Conflict, format!("source {source} is stored as a {t:?}, not a {kind:?}"));
        }
        fault::point("zfsd.begin");
        self.backup = Some(Backup::Dataset(DatasetBackup {
            _slot: slot,
            source,
            raw,
            generation: 0,
            base_guid: 0,
            rebase_pending: false,
            head_ds: None,
            resume: None,
            recv: None,
        }));
        self.ready_dataset()
    }

    fn open_block_backup_session(
        &mut self,
        client: &str,
        source: String,
        geom: BlockGeometry,
        slot: Slot,
    ) -> Result<Reply, String> {
        let opened = match open_block_write(&*self.srv.zfs, &self.srv.mount, &self.srv.cfg, client, &source, geom) {
            Ok(o) => o,
            Err(BlockOpenError::BadRequest(m)) => return err(ErrorCode::BadRequest, m),
            Err(BlockOpenError::Conflict(m)) => return err(ErrorCode::Conflict, m),
            Err(BlockOpenError::NotFound(m)) => return err(ErrorCode::NotFound, m),
            Err(BlockOpenError::Internal(e)) => return err(ErrorCode::Internal, e.to_string()),
        };
        let reply = ZResp::Ready {
            server_gen: opened.generation,
            head: opened.head,
            resume: None,
            in_progress: opened.in_progress,
        };
        self.backup = Some(Backup::Block(BlockBackup {
            _slot: slot,
            source,
            target_ds: opened.target_ds,
            generation: opened.generation,
            geom,
            rebase_pending: opened.rebase_pending,
            state: BlockWriteState::Idle { dir_fd: opened.dir_fd, store: opened.store },
        }));
        one(reply)
    }

    fn open_disk_backup_session(&mut self, client: &str, source: String, slot: Slot) -> Result<Reply, String> {
        let opened = match open_disk_write(&*self.srv.zfs, &self.srv.mount, &self.srv.cfg, client, &source) {
            Ok(o) => o,
            Err(BlockOpenError::BadRequest(m)) => return err(ErrorCode::BadRequest, m),
            Err(BlockOpenError::Conflict(m)) => return err(ErrorCode::Conflict, m),
            Err(BlockOpenError::NotFound(m)) => return err(ErrorCode::NotFound, m),
            Err(BlockOpenError::Internal(e)) => return err(ErrorCode::Internal, e.to_string()),
        };
        let reply = ZResp::Ready {
            server_gen: opened.generation,
            head: opened.head,
            resume: None,
            in_progress: opened.in_progress,
        };
        self.backup = Some(Backup::Disk(DiskBackup {
            _slot: slot,
            source,
            target_ds: opened.target_ds,
            generation: opened.generation,
            resumed_in_progress: opened.resumed_in_progress,
            rebase_pending: opened.rebase_pending,
            parent_dir_fd: opened.dir_fd,
            pending_layout: Vec::new(),
            layout_parts: None,
            finalized_parts: BTreeSet::new(),
            active_part: None,
        }));
        one(reply)
    }

    fn finish_active_partition(ap: ActivePartition) -> Result<(String, String), BlockError> {
        let res = match ap.state {
            BlockWriteState::Idle { dir_fd, mut store } => {
                let r = store
                    .checkpoint()
                    .and_then(|()| store.set_writable(false))
                    .map_err(|e| BlockError::from_blockio(&e));
                drop(store);
                drop(dir_fd);
                r
            }
            BlockWriteState::Running(writer) => writer.join_commit(),
        };
        res.map(|()| (ap.part, ap.part_ds))
    }

    fn put_disk_layout_chunk(&mut self, data: Vec<u8>, final_chunk: bool) -> Result<Reply, String> {
        if let Err(r) = self.require_read_write()? {
            return Ok(r);
        }
        let Some(Backup::Disk(db)) = self.backup.as_mut() else {
            return Err("no disk backup session".into());
        };
        if db.layout_parts.is_some() || db.active_part.is_some() {
            db.pending_layout.clear();
            return err(ErrorCode::BadRequest, "disk layout already uploaded for this session");
        }
        if db.pending_layout.len().saturating_add(data.len()) > MAX_LAYOUT_BYTES {
            db.pending_layout.clear();
            return err(ErrorCode::BadRequest, format!("disk layout exceeds {MAX_LAYOUT_BYTES} bytes"));
        }
        db.pending_layout.extend_from_slice(&data);
        if !final_chunk {
            return one(ZResp::Ok);
        }
        let raw = std::mem::take(&mut db.pending_layout);
        let parts = match parse_and_validate_layout(&raw) {
            Ok(p) => p,
            Err(m) => return err(ErrorCode::BadRequest, m),
        };
        for p in &parts {
            if let Err(m) = check_part_ds_len(&format!("{}/{p}", db.target_ds)) {
                return err(ErrorCode::BadRequest, m);
            }
        }
        if let Err(e) = write_layout_atomic(db.parent_dir_fd.as_fd(), &raw) {
            return err(ErrorCode::Internal, format!("writing layout.json: {e}"));
        }
        db.layout_parts = Some(parts);
        one(ZResp::Ok)
    }

    fn select_partition(&mut self, part: String, geometry: BlockGeometry) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        // Finish any previously selected partition first (netd already wrote WriteOp::Finish and
        // closed the prior pipe before forwarding SelectPartition).
        let prev = match self.backup.as_mut() {
            Some(Backup::Disk(db)) => db.active_part.take(),
            _ => return Err("no disk backup session".into()),
        };
        if let Some(prev_ap) = prev {
            let (prev_part, prev_ds) = match Self::finish_active_partition(prev_ap) {
                Ok(v) => v,
                Err(be) => return self.abort_failed_block_writer(Some(be)),
            };
            if let Err(e) = take_ckpt_snapshot(&*self.srv.zfs, &prev_ds) {
                return self.abort_failed_block_writer(Some(BlockError {
                    code: ErrorCode::Internal,
                    message: format!("taking checkpoint snapshot on {prev_ds}: {e}"),
                }));
            }
            let Some(Backup::Disk(db)) = self.backup.as_mut() else { unreachable!() };
            db.finalized_parts.insert(prev_part);
        }

        if !valid_name(&part) {
            return err(ErrorCode::BadRequest, format!("invalid partition name {part:?}"));
        }
        if !valid_block_size(geometry.block_size) {
            return err(ErrorCode::BadRequest, format!("invalid block_size {}", geometry.block_size));
        }
        if geometry.size_bytes > MAX_BLOCK_SIZE_BYTES {
            return err(
                ErrorCode::BadRequest,
                format!("size_bytes {} exceeds maximum {MAX_BLOCK_SIZE_BYTES}", geometry.size_bytes),
            );
        }
        let (source, target_ds, resumed_in_progress) = {
            let Some(Backup::Disk(db)) = self.backup.as_ref() else { unreachable!() };
            let Some(layout_parts) = db.layout_parts.as_ref() else {
                return err(ErrorCode::BadRequest, "PutDiskLayout must precede SelectPartition");
            };
            if !layout_parts.contains(&part) {
                return err(ErrorCode::BadRequest, format!("partition {part:?} is not in uploaded disk layout"));
            }
            if db.finalized_parts.contains(&part) {
                return err(ErrorCode::BadRequest, format!("partition {part:?} was already finalized in this session"));
            }
            (db.source.clone(), db.target_ds.clone(), db.resumed_in_progress)
        };

        let (dir_fd, store, in_progress) = match open_disk_part_write(
            &*self.srv.zfs,
            &self.srv.mount,
            &self.srv.cfg,
            &client,
            &source,
            &target_ds,
            &part,
            geometry,
            resumed_in_progress,
        ) {
            Ok(v) => v,
            Err(BlockOpenError::BadRequest(m)) => return err(ErrorCode::BadRequest, m),
            Err(BlockOpenError::Conflict(m)) => return err(ErrorCode::Conflict, m),
            Err(BlockOpenError::NotFound(m)) => return err(ErrorCode::NotFound, m),
            Err(BlockOpenError::Internal(e)) => {
                return self
                    .abort_failed_block_writer(Some(BlockError { code: ErrorCode::Internal, message: e.to_string() }));
            }
        };
        let part_ds = format!("{target_ds}/{part}");
        let Some(Backup::Disk(db)) = self.backup.as_mut() else { unreachable!() };
        db.active_part = Some(ActivePartition { part, part_ds, state: BlockWriteState::Idle { dir_fd, store } });
        one(ZResp::PartitionReady { in_progress })
    }

    fn abort_failed_block_writer(&mut self, opt_err: Option<BlockError>) -> Result<Reply, String> {
        let join_err = match self.backup.take() {
            Some(Backup::Block(bb)) => {
                let err = match bb.state {
                    BlockWriteState::Running(w) => w.abort_and_join().err(),
                    BlockWriteState::Idle { dir_fd, store } => {
                        drop(store);
                        drop(dir_fd);
                        None
                    }
                };
                self.cleanup_failed_block_backup(&bb.target_ds);
                err
            }
            Some(Backup::Disk(mut db)) => {
                let err = match db.active_part.take() {
                    Some(ActivePartition { state: BlockWriteState::Running(w), .. }) => w.abort_and_join().err(),
                    Some(ActivePartition { state: BlockWriteState::Idle { dir_fd, store }, .. }) => {
                        drop(store);
                        drop(dir_fd);
                        None
                    }
                    None => None,
                };
                drop(db.parent_dir_fd);
                self.cleanup_failed_disk_backup(&db.target_ds);
                err
            }
            _ => unreachable!(),
        };
        let be = opt_err
            .or(join_err)
            .unwrap_or(BlockError { code: ErrorCode::Internal, message: "block writer stopped unexpectedly".into() });
        err(be.code, be.message)
    }

    fn finalize_commit(
        &self,
        client: &str,
        client_parent: &str,
        source: &str,
        target_snap: &str,
        snap_name: String,
        mount: Option<&MountClient>,
    ) -> Result<Reply, String> {
        let zfs = &*self.srv.zfs;
        let set = match SourceSet::load(zfs, client_parent, source) {
            Ok(s) => s,
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        };
        if let Err(e) = finalize_head(zfs, &set) {
            log::warn!("{client_parent}/{source}: holds: {e}");
        }
        if mount.is_none() {
            fault::point("zfsd.commit.held");
        }
        match prune(zfs, mount, &set, self.srv.cfg.retention(client), now()) {
            Ok(gone) if !gone.is_empty() => {
                log::info!("{client_parent}/{source}: retention destroyed {}", gone.join(" "))
            }
            Ok(_) => {}
            Err(e) => log::warn!("{client_parent}/{source}: retention: {e}"),
        }
        if mount.is_none() {
            fault::point("zfsd.commit.pruned");
        }
        log::info!("{target_snap}: committed");
        one(ZResp::Committed { snapshot: snap_name })
    }

    fn discard_resume(&mut self) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        match self.backup.as_ref() {
            None => Err("no backup session".into()),
            Some(Backup::Dataset(b)) => {
                if b.recv.is_some() {
                    return Err("receive already started".into());
                }
                if let Some((ds, _)) = &b.resume
                    && let Err(e) = self.srv.zfs.receive_abort(ds)
                {
                    self.backup = None;
                    return err(ErrorCode::Internal, e.to_string());
                }
                self.ready_dataset()
            }
            Some(Backup::Block(bb)) => {
                if !matches!(bb.state, BlockWriteState::Idle { .. }) {
                    return Err("block write already started".into());
                }
                let Some(Backup::Block(bb)) = self.backup.take() else { unreachable!() };
                let BlockWriteState::Idle { dir_fd, store } = bb.state else { unreachable!() };
                // Drop store + dir_fd before rolling back or destroying the dataset.
                drop(store);
                drop(dir_fd);
                if let Err(e) = rollback_block_member(&*self.srv.zfs, &self.srv.mount, &bb.target_ds, true) {
                    return err(ErrorCode::Internal, e.to_string());
                }
                self.open_block_backup_session(&client, bb.source, bb.geom, bb._slot)
            }
            Some(Backup::Disk(db)) => {
                if db.layout_parts.is_some() || !db.pending_layout.is_empty() || db.active_part.is_some() {
                    return Err("disk backup already started".into());
                }
                let Some(Backup::Disk(db)) = self.backup.take() else { unreachable!() };
                drop(db.parent_dir_fd);
                if let Err(e) = rollback_disk_member(&*self.srv.zfs, &self.srv.mount, &db.target_ds, true) {
                    return err(ErrorCode::Internal, e.to_string());
                }
                self.open_disk_backup_session(&client, db.source, db._slot)
            }
        }
    }

    fn start_receive(&mut self) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let client_ds = self.srv.cfg.client_ds(&client);
        let Some(Backup::Dataset(b)) = self.backup.as_ref() else {
            return Err("no dataset backup session".into());
        };
        if b.recv.is_some() {
            return Err("receive already started".into());
        }
        // Take self.backup before transitioning so any non-fatal error drops the session and
        // stays in sync with netd, which clears its backup state on any non-ReceiveReady reply.
        let Some(Backup::Dataset(mut b)) = self.backup.take() else { unreachable!() };
        let generation = b.generation + 1;
        let snap = server_snapshot_name(now(), generation);
        let opts =
            RecvOpts { resumable: true, no_mount: true, props: vec![("readonly".into(), "on".into())], origin: None };
        let had_resume = b.resume.is_some();
        let (target_ds, expected_fromguid, expected_toguid, allow_raw) = match (&b.resume, b.rebase_pending, &b.head_ds)
        {
            (Some((ds, r)), _, _) => {
                if r.raw && (!b.raw || !self.srv.cfg.allows_raw(&client, &b.source)) {
                    return err(ErrorCode::BadRequest, format!("raw streams are not allowed for source {}", b.source));
                }
                (ds.clone(), r.fromguid, Some(r.toguid), r.raw && b.raw)
            }
            (None, true, _) => (sibling(&client_ds, &b.source, generation), 0, None, b.raw),
            (None, false, Some(head)) => (head.clone(), b.base_guid, None, b.raw),
            (None, false, None) => (format!("{client_ds}/{}", b.source), 0, None, b.raw),
        };
        let target = full(&target_ds, &snap);
        let rx = match self.srv.zfs.receive(&target, &opts) {
            Ok(r) => r,
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        };
        let (pipe1_r, pipe1_w) = match strata_zfs::pipe() {
            Ok(p) => p,
            Err(e) => {
                drop(rx);
                return err(ErrorCode::Internal, e.to_string());
            }
        };
        let zopts =
            ZValidateOpts { fromguid: expected_fromguid, toguid: expected_toguid, allow_raw, drop_to_nobody: false };
        let zval = match ZValidate::spawn(&zopts, pipe1_r, rx.stdin) {
            Ok(z) => z,
            Err(e) => {
                drop(rx.job);
                return err(ErrorCode::Internal, format!("spawning strata-zvalidate: {e}"));
            }
        };
        fault::point("zfsd.receive.started");
        b.recv = Some(ActiveRecv { zval, job: rx.job, target_ds, target_snap: target, had_resume });
        self.backup = Some(Backup::Dataset(b));
        // zfsd keeps no copy of pipe1_w: once netd closes it, strata-zvalidate sees EOF.
        Ok(vec![(ZResp::ReceiveReady, Some(pipe1_w))])
    }

    fn start_block_write(&mut self) -> Result<Reply, String> {
        if let Err(r) = self.require_read_write()? {
            return Ok(r);
        }
        match self.backup.as_ref() {
            Some(Backup::Block(bb)) => {
                if !matches!(bb.state, BlockWriteState::Idle { .. }) {
                    return Err("block write already started".into());
                }
                let Some(Backup::Block(bb)) = self.backup.take() else { unreachable!() };
                let BlockWriteState::Idle { dir_fd, store } = bb.state else { unreachable!() };
                let (handle, pipe_w) = match BlockWriterHandle::spawn(dir_fd, store) {
                    Ok(v) => v,
                    Err(e) => {
                        self.cleanup_failed_block_backup(&bb.target_ds);
                        return err(ErrorCode::Internal, format!("starting block writer: {e}"));
                    }
                };
                self.backup = Some(Backup::Block(BlockBackup { state: BlockWriteState::Running(handle), ..bb }));
                Ok(vec![(ZResp::BlockWriteReady, Some(pipe_w))])
            }
            Some(Backup::Disk(db)) => {
                match db.active_part.as_ref() {
                    None => return Err("no partition selected".into()),
                    Some(ap) if !matches!(ap.state, BlockWriteState::Idle { .. }) => {
                        return Err("block write already started".into());
                    }
                    Some(_) => {}
                }
                let Some(Backup::Disk(mut db)) = self.backup.take() else { unreachable!() };
                let Some(ap) = db.active_part.take() else { unreachable!() };
                let BlockWriteState::Idle { dir_fd, store } = ap.state else { unreachable!() };
                let (handle, pipe_w) = match BlockWriterHandle::spawn(dir_fd, store) {
                    Ok(v) => v,
                    Err(e) => {
                        drop(db.parent_dir_fd);
                        self.cleanup_failed_disk_backup(&db.target_ds);
                        return err(ErrorCode::Internal, format!("starting block writer: {e}"));
                    }
                };
                db.active_part = Some(ActivePartition {
                    part: ap.part,
                    part_ds: ap.part_ds,
                    state: BlockWriteState::Running(handle),
                });
                self.backup = Some(Backup::Disk(db));
                Ok(vec![(ZResp::BlockWriteReady, Some(pipe_w))])
            }
            _ => Err("no block or disk backup session".into()),
        }
    }

    fn block_checkpoint(&mut self, seq: u64) -> Result<Reply, String> {
        if let Err(r) = self.require_read_write()? {
            return Ok(r);
        }
        let (wait_res, target_ds) = match self.backup.as_mut() {
            Some(Backup::Block(bb)) => match &mut bb.state {
                BlockWriteState::Running(w) => (w.wait_checkpoint(seq), bb.target_ds.clone()),
                BlockWriteState::Idle { .. } => return Err("block write not started".into()),
            },
            Some(Backup::Disk(db)) => match db.active_part.as_mut() {
                Some(ActivePartition { part_ds, state: BlockWriteState::Running(w), .. }) => {
                    (w.wait_checkpoint(seq), part_ds.clone())
                }
                Some(ActivePartition { state: BlockWriteState::Idle { .. }, .. }) => {
                    return Err("block write not started".into());
                }
                None => return Err("no partition selected".into()),
            },
            _ => return Err("no block or disk backup session".into()),
        };
        if let Err(opt_err) = wait_res {
            return self.abort_failed_block_writer(opt_err);
        }
        // Snapshot the fdatasynced data/hashes/hashes.l1 atomically (creating @ckpt-<next> before
        // destroying older @ckpt-*) so any crash before the next checkpoint reverts cleanly.
        if let Err(e) = take_ckpt_snapshot(&*self.srv.zfs, &target_ds) {
            return self.abort_failed_block_writer(Some(BlockError {
                code: ErrorCode::Internal,
                message: format!("taking checkpoint snapshot on {target_ds}: {e}"),
            }));
        }
        one(ZResp::CheckpointAck { seq })
    }

    fn read_snapshot_hash_range(
        &mut self,
        origin: &str,
        level: u8,
        start_index: u64,
        count: u32,
    ) -> Result<Reply, String> {
        let cached = match self.ensure_ro_clone(origin) {
            Ok(c) => c,
            Err(e) => return err(ErrorCode::Internal, e),
        };
        let store = match cached.store.as_ref() {
            Some(s) => s,
            None => {
                let opened = match BlockStore::open_at(cached.clone.dir_fd.as_fd(), true, None) {
                    Ok(s) => s,
                    Err(e) => {
                        let be = BlockError::from_blockio(&e);
                        return err(be.code, be.message);
                    }
                };
                cached.store.insert(opened)
            }
        };
        match store.read_hash_range(level, start_index, count) {
            Ok(hashes) => one(ZResp::HashChunk { hashes }),
            Err(e) => {
                let be = BlockError::from_blockio(&e);
                err(be.code, be.message)
            }
        }
    }

    fn hash_range(
        &mut self,
        source: Option<String>,
        snapshot: Option<String>,
        level: u8,
        start_index: u64,
        count: u32,
    ) -> Result<Reply, String> {
        let _ = self.authed()?;
        if level > 1 {
            return err(ErrorCode::BadRequest, format!("invalid hash level {level}"));
        }
        if count as usize > HASH_CHUNK_MAX {
            return err(ErrorCode::BadRequest, format!("hash count {count} exceeds {HASH_CHUNK_MAX}"));
        }
        if let Some(snap_name) = snapshot {
            if self.backup.is_some() || self.restore.is_some() {
                return Err("a session is already open".into());
            }
            let Some(src) = source else {
                return err(ErrorCode::BadRequest, "snapshot HashRange requires source");
            };
            let loc = match self.locate(&src)? {
                Ok(l) => l,
                Err(r) => return Ok(r),
            };
            let LocatedSource::Block(set) = loc else {
                return match loc {
                    LocatedSource::Disk(_) => {
                        err(ErrorCode::BadRequest, format!("source {src} is a disk source; use HashPartitionRange"))
                    }
                    _ => err(ErrorCode::NotFound, format!("no block source {src}")),
                };
            };
            let Some((member_ds, snap)) = set.find(&snap_name) else {
                return err(ErrorCode::NotFound, format!("no snapshot {snap_name} of {src}"));
            };
            let origin = full(member_ds, &snap.name);
            return self.read_snapshot_hash_range(&origin, level, start_index, count);
        }

        let query_res = match self.backup.as_ref() {
            Some(Backup::Block(bb)) => {
                if let Some(ref src) = source
                    && src != &bb.source
                {
                    return err(
                        ErrorCode::BadRequest,
                        format!("HashRange source {src} != active backup {}", bb.source),
                    );
                }
                match &bb.state {
                    BlockWriteState::Idle { store, .. } => {
                        store.read_hash_range(level, start_index, count).map_err(|e| Some(BlockError::from_blockio(&e)))
                    }
                    BlockWriteState::Running(w) => w.hash_range(level, start_index, count),
                }
            }
            Some(Backup::Disk(db)) => {
                if let Some(ref src) = source
                    && src != &db.source
                {
                    return err(
                        ErrorCode::BadRequest,
                        format!("HashRange source {src} != active backup {}", db.source),
                    );
                }
                let Some(ap) = db.active_part.as_ref() else {
                    return err(ErrorCode::BadRequest, "HashRange during disk backup requires an active partition");
                };
                match &ap.state {
                    BlockWriteState::Idle { store, .. } => {
                        store.read_hash_range(level, start_index, count).map_err(|e| Some(BlockError::from_blockio(&e)))
                    }
                    BlockWriteState::Running(w) => w.hash_range(level, start_index, count),
                }
            }
            _ => return err(ErrorCode::BadRequest, "HashRange without snapshot requires an active block backup"),
        };
        match query_res {
            Ok(hashes) => one(ZResp::HashChunk { hashes }),
            Err(opt_err) => self.abort_failed_block_writer(opt_err),
        }
    }

    fn commit(&mut self, generation: u64, interval: Option<u64>) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let b = self.backup.take().ok_or("no backup session")?;
        self.clear_ro_clones();
        match b {
            Backup::Dataset(db) => self.commit_dataset(&client, db, generation, interval),
            Backup::Block(bb) => self.commit_block(&client, bb, generation, interval),
            Backup::Disk(dk) => self.commit_disk(&client, dk, generation, interval),
        }
    }

    fn commit_dataset(
        &mut self,
        client: &str,
        mut b: DatasetBackup,
        generation: u64,
        interval: Option<u64>,
    ) -> Result<Reply, String> {
        let mut r = b.recv.take().ok_or("nothing was received")?;
        match r.zval.wait_graceful(GRACEFUL_WAIT) {
            Ok(ZValidateStatus::Ok) => {}
            Ok(ZValidateStatus::Invalid(msg)) => {
                r.job.kill();
                let _ = r.job.wait();
                if !r.had_resume {
                    self.abort_fresh_partial(&r.target_ds);
                }
                log::warn!("{}: stream rejected: {msg}", r.target_snap);
                return err(ErrorCode::Validation, msg);
            }
            Ok(ZValidateStatus::Truncated) => {
                let _ = r.job.wait_graceful(GRACEFUL_WAIT);
                log::warn!("{}: stream ended before DRR_END", r.target_snap);
                return err(ErrorCode::Validation, "send stream rejected: stream ended before its END record");
            }
            Err(e) => {
                r.job.kill();
                let _ = r.job.wait();
                return err(ErrorCode::Internal, format!("validator failed: {e}"));
            }
        }
        let target = r.target_snap;
        if let Err(e) = r.job.wait() {
            log::warn!("{target}: receive failed: {e}");
            return err(ErrorCode::Validation, format!("zfs receive failed: {e}"));
        }
        fault::point("zfsd.commit.received");
        if generation != b.generation + 1 {
            log::warn!("{target}: client committed generation {generation}, server assigned {}", b.generation + 1);
        }
        let client_ds = self.srv.cfg.client_ds(client);
        let zfs = &*self.srv.zfs;
        let cprops = CommitProps::new(b.generation + 1, now(), &b.source, interval);
        if let Err(e) = zfs.set_props(&target, &cprops.as_pairs()) {
            log::warn!("{target}: setting properties: {e}");
        }
        fault::point("zfsd.commit.props");
        if let Err(e) = finalize_rebase(zfs, &client_ds, &b.source) {
            log::warn!("{client_ds}/{}: completing the rebase: {e}", b.source);
        }
        let snap = target.split_once('@').map(|x| x.1.to_string()).unwrap_or_default();
        self.finalize_commit(client, &client_ds, &b.source, &target, snap, None)
    }

    fn commit_block(
        &mut self,
        client: &str,
        bb: BlockBackup,
        generation: u64,
        interval: Option<u64>,
    ) -> Result<Reply, String> {
        let flush_res = match bb.state {
            BlockWriteState::Idle { dir_fd, mut store } => {
                let r = store
                    .checkpoint()
                    .and_then(|()| store.set_writable(false))
                    .map_err(|e| BlockError::from_blockio(&e));
                drop(store);
                drop(dir_fd);
                r
            }
            BlockWriteState::Running(writer) => writer.join_commit(),
        };
        if let Err(be) = flush_res {
            self.cleanup_failed_block_backup(&bb.target_ds);
            return err(be.code, be.message);
        }

        let zfs = &*self.srv.zfs;
        let client_blk = self.srv.cfg.client_blk(client);
        let next_gen = bb.generation + 1;
        if generation != next_gen {
            log::warn!("{}: client committed generation {generation}, server assigned {next_gen}", bb.target_ds);
        }
        // Ensure a tip `@ckpt-*` snapshot exists before clearing `strata:in_progress` so a crash
        // before `zfs.snapshot` always triggers rollback on the next `open_block_write`.
        if let Err(e) = take_ckpt_snapshot(zfs, &bb.target_ds) {
            return err(ErrorCode::Internal, format!("taking pre-commit checkpoint snapshot on {}: {e}", bb.target_ds));
        }
        if let Err(e) = zfs.inherit(&bb.target_ds, IN_PROGRESS_PROP) {
            return err(ErrorCode::Internal, format!("clearing {IN_PROGRESS_PROP} on {}: {e}", bb.target_ds));
        }

        let ts = now();
        let snap_name = server_snapshot_name(ts, next_gen);
        let target_snap = full(&bb.target_ds, &snap_name);
        let cprops = CommitProps::new(next_gen, ts, &bb.source, interval);
        if let Err(e) = zfs.snapshot(std::slice::from_ref(&target_snap), &cprops.as_pairs()) {
            let _ = zfs.set_props(&bb.target_ds, &[(IN_PROGRESS_PROP, cprops.gen_s.as_str())]);
            return err(ErrorCode::Internal, format!("creating snapshot {target_snap}: {e}"));
        }
        // Destroy ephemeral @ckpt-* snapshots only after the committed snapshot is durable.
        if let Err(e) = destroy_ckpt_snapshots(zfs, &bb.target_ds, false) {
            log::warn!("{}: destroying checkpoint snapshots after commit: {e}", bb.target_ds);
        }
        if bb.rebase_pending
            && let Err(e) = finalize_block_rebase(zfs, &client_blk, &bb.source)
        {
            log::warn!("{client_blk}/{}: clearing block rebase marker: {e}", bb.source);
        }
        self.finalize_commit(client, &client_blk, &bb.source, &target_snap, snap_name, Some(&self.srv.mount))
    }

    fn commit_disk(
        &mut self,
        client: &str,
        mut db: DiskBackup,
        generation: u64,
        interval: Option<u64>,
    ) -> Result<Reply, String> {
        let last_part_ds = if let Some(ap) = db.active_part.take() {
            match Self::finish_active_partition(ap) {
                Ok((part, part_ds)) => {
                    db.finalized_parts.insert(part);
                    Some(part_ds)
                }
                Err(be) => {
                    drop(db.parent_dir_fd);
                    self.cleanup_failed_disk_backup(&db.target_ds);
                    return err(be.code, be.message);
                }
            }
        } else {
            None
        };
        let Some(layout_parts) = db.layout_parts else {
            drop(db.parent_dir_fd);
            self.cleanup_failed_disk_backup(&db.target_ds);
            return err(ErrorCode::BadRequest, "Commit without PutDiskLayout");
        };
        let missing: Vec<&str> =
            layout_parts.iter().filter(|p| !db.finalized_parts.contains(p.as_str())).map(String::as_str).collect();
        if !missing.is_empty() {
            drop(db.parent_dir_fd);
            self.cleanup_failed_disk_backup(&db.target_ds);
            return err(
                ErrorCode::BadRequest,
                format!("Commit missing partition(s) from layout: {}", missing.join(", ")),
            );
        }
        if let Err(e) = set_layout_readonly(db.parent_dir_fd.as_fd()) {
            drop(db.parent_dir_fd);
            self.cleanup_failed_disk_backup(&db.target_ds);
            return err(ErrorCode::Internal, format!("chmod layout.json 0400: {e}"));
        }
        drop(db.parent_dir_fd);

        let zfs = &*self.srv.zfs;
        let client_blk = self.srv.cfg.client_blk(client);
        let next_gen = db.generation + 1;
        if generation != next_gen {
            log::warn!("{}: client committed generation {generation}, server assigned {next_gen}", db.target_ds);
        }
        // Ensure tip `@ckpt-*` snapshots exist on the final partition and parent before clearing
        // `strata:in_progress` so a crash before atomic `zfs.snapshot` rolls back cleanly.
        if let Some(ref part_ds) = last_part_ds
            && let Err(e) = take_ckpt_snapshot(zfs, part_ds)
        {
            return err(ErrorCode::Internal, format!("taking pre-commit checkpoint snapshot on {part_ds}: {e}"));
        }
        if let Err(e) = take_ckpt_snapshot(zfs, &db.target_ds) {
            return err(ErrorCode::Internal, format!("taking pre-commit checkpoint snapshot on {}: {e}", db.target_ds));
        }
        if let Err(e) = zfs.inherit(&db.target_ds, IN_PROGRESS_PROP) {
            return err(ErrorCode::Internal, format!("clearing {IN_PROGRESS_PROP} on {}: {e}", db.target_ds));
        }

        let ts = now();
        let snap_name = server_snapshot_name(ts, next_gen);
        let target_snap = full(&db.target_ds, &snap_name);
        let mut snap_targets = Vec::with_capacity(1 + layout_parts.len());
        snap_targets.push(target_snap.clone());
        for part in &layout_parts {
            snap_targets.push(full(&format!("{}/{part}", db.target_ds), &snap_name));
        }
        let cprops = CommitProps::new(next_gen, ts, &db.source, interval);
        // Snapshot parent + every partition in layout.json in one atomic lzc_snapshot TXG.
        if let Err(e) = zfs.snapshot(&snap_targets, &cprops.as_pairs()) {
            let _ = zfs.set_props(&db.target_ds, &[(IN_PROGRESS_PROP, cprops.gen_s.as_str())]);
            return err(ErrorCode::Internal, format!("creating atomic disk snapshot {target_snap}: {e}"));
        }
        if let Err(e) = destroy_ckpt_snapshots(zfs, &db.target_ds, false) {
            log::warn!("{}: destroying parent checkpoint snapshots after commit: {e}", db.target_ds);
        }
        if let Ok(children) = zfs.children(&db.target_ds) {
            for child in children {
                if child.rsplit('/').next().is_some_and(|leaf| layout_parts.contains(leaf)) {
                    if let Err(e) = destroy_ckpt_snapshots(zfs, &child, false) {
                        log::warn!("{child}: destroying checkpoint snapshots after commit: {e}");
                    }
                } else {
                    // An omitted partition carrying @ckpt-* holds uncommitted resumed writes (or an
                    // unused rebase copy); roll it back to its committed head and 0400, or destroy it.
                    match zfs.snapshots(&child, &[]) {
                        Ok(snaps) if snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_some()) => {
                            if let Err(e) = rollback_block_member(zfs, &self.srv.mount, &child, true) {
                                log::warn!("{child}: rolling back omitted partition after commit: {e}");
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            log::warn!("{child}: listing snapshots on omitted partition after commit: {e}");
                        }
                    }
                }
            }
        }
        if db.rebase_pending
            && let Err(e) = finalize_block_rebase(zfs, &client_blk, &db.source)
        {
            log::warn!("{client_blk}/{}: clearing disk rebase marker: {e}", db.source);
        }
        self.finalize_commit(client, &client_blk, &db.source, &target_snap, snap_name, Some(&self.srv.mount))
    }

    fn rebase(&mut self, source: &str, snapshot: &str) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        self.clear_ro_clones();
        let (_slot, loc) = match self.acquire_and_locate(source)? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        match loc {
            LocatedSource::None => err(ErrorCode::NotFound, format!("no source {source}")),
            LocatedSource::Dataset(set) => {
                if set.find(snapshot).is_none() {
                    return err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}"));
                }
                match set_rebase(&*self.srv.zfs, &set, snapshot) {
                    Ok(()) => {
                        log::info!("{client}/{source}: next backup rebases onto {snapshot}");
                        one(ZResp::Ok)
                    }
                    Err(e) => err(ErrorCode::Internal, e.to_string()),
                }
            }
            LocatedSource::Block(set) | LocatedSource::Disk(set) => {
                if set.find(snapshot).is_none() {
                    return err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}"));
                }
                match set_block_rebase(&*self.srv.zfs, &self.srv.mount, &set, snapshot) {
                    Ok(()) => {
                        log::info!("{client}/{source}: next block/disk backup rebases onto {snapshot}");
                        one(ZResp::Ok)
                    }
                    Err(e) => err(ErrorCode::Internal, e.to_string()),
                }
            }
            LocatedSource::Collision { .. } => unreachable!(),
        }
    }

    fn expect_disk_source(source: &str, loc: LocatedSource) -> Result<SourceSet, Reply> {
        match loc {
            LocatedSource::Disk(s) => Ok(s),
            LocatedSource::None => Err(vec![(ZResp::error(ErrorCode::NotFound, format!("no source {source}")), None)]),
            LocatedSource::Block(_) | LocatedSource::Dataset(_) => {
                Err(vec![(ZResp::error(ErrorCode::BadRequest, format!("{source} is not a disk source")), None)])
            }
            LocatedSource::Collision { .. } => unreachable!(),
        }
    }

    fn resolve_disk_part_snap(
        &self,
        set: &SourceSet,
        source: &str,
        snapshot: &str,
        part: &str,
    ) -> Result<String, Reply> {
        let Some((member_ds, snap)) = set.find(snapshot) else {
            return Err(vec![(ZResp::error(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}")), None)]);
        };
        let part_ds = format!("{member_ds}/{part}");
        match self.srv.zfs.exists(&part_ds) {
            Ok(true) => {}
            Ok(false) => {
                return Err(vec![(
                    ZResp::error(ErrorCode::NotFound, format!("no partition {part} in {source}@{snapshot}")),
                    None,
                )]);
            }
            Err(e) => return Err(vec![(ZResp::error(ErrorCode::Internal, e.to_string()), None)]),
        }
        let snaps = match self.srv.zfs.snapshots(&part_ds, &[]) {
            Ok(s) => s,
            Err(e) => return Err(vec![(ZResp::error(ErrorCode::Internal, e.to_string()), None)]),
        };
        if !snaps.iter().any(|s| s.name == snap.name) {
            return Err(vec![(
                ZResp::error(ErrorCode::NotFound, format!("partition {part} not present in {source}@{snapshot}")),
                None,
            )]);
        }
        Ok(full(&part_ds, &snap.name))
    }

    fn prepare_partition_restore(
        &self,
        source: &str,
        snapshot: &str,
        part: &str,
    ) -> Result<Result<(Slot, SourceSet, String), Reply>, String> {
        let _ = self.authed()?;
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        if !valid_name(part) {
            return Ok(Err(vec![(
                ZResp::error(ErrorCode::BadRequest, format!("invalid partition name {part:?}")),
                None,
            )]));
        }
        let (slot, loc) = match self.acquire_and_locate(source)? {
            Ok(v) => v,
            Err(r) => return Ok(Err(r)),
        };
        let set = match Self::expect_disk_source(source, loc) {
            Ok(s) => s,
            Err(r) => return Ok(Err(r)),
        };
        let origin_to = match self.resolve_disk_part_snap(&set, source, snapshot, part) {
            Ok(o) => o,
            Err(r) => return Ok(Err(r)),
        };
        Ok(Ok((slot, set, origin_to)))
    }

    fn get_disk_layout(&mut self, source: &str, snapshot: &str) -> Result<Reply, String> {
        let _ = self.authed()?;
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        let loc = match self.locate(source)? {
            Ok(l) => l,
            Err(r) => return Ok(r),
        };
        let set = match Self::expect_disk_source(source, loc) {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        let Some((member_ds, snap)) = set.find(snapshot) else {
            return err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}"));
        };
        let origin = full(member_ds, &snap.name);
        let cached = match self.ensure_ro_clone(&origin) {
            Ok(c) => c,
            Err(e) => return err(ErrorCode::Internal, e),
        };
        let bytes = match read_layout_at(cached.clone.dir_fd.as_fd()) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return err(ErrorCode::NotFound, format!("layout.json missing in {source}@{snapshot}"));
            }
            Err(e) => return err(ErrorCode::Internal, format!("reading layout.json from {source}@{snapshot}: {e}")),
        };
        let mut out: Reply = Vec::with_capacity(bytes.len().div_ceil(LAYOUT_IPC_CHUNK) + 1);
        for chunk in bytes.chunks(LAYOUT_IPC_CHUNK) {
            out.push((ZResp::DiskLayoutChunk { data: chunk.to_vec() }, None));
        }
        out.push((ZResp::ListEnd, None));
        Ok(out)
    }

    fn hash_partition_range(
        &mut self,
        source: &str,
        snapshot: &str,
        part: &str,
        level: u8,
        start_index: u64,
        count: u32,
    ) -> Result<Reply, String> {
        let _ = self.authed()?;
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        if !valid_name(part) {
            return err(ErrorCode::BadRequest, format!("invalid partition name {part:?}"));
        }
        if level > 1 {
            return err(ErrorCode::BadRequest, format!("invalid hash level {level}"));
        }
        if count as usize > HASH_CHUNK_MAX {
            return err(ErrorCode::BadRequest, format!("hash count {count} exceeds {HASH_CHUNK_MAX}"));
        }
        let loc = match self.locate(source)? {
            Ok(l) => l,
            Err(r) => return Ok(r),
        };
        let set = match Self::expect_disk_source(source, loc) {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        let origin = match self.resolve_disk_part_snap(&set, source, snapshot, part) {
            Ok(o) => o,
            Err(r) => return Ok(r),
        };
        self.read_snapshot_hash_range(&origin, level, start_index, count)
    }

    fn start_block_restore(&mut self, slot: Slot, origin_to: &str, origin_from: Option<&str>) -> Result<Reply, String> {
        let to_clone = match RoClone::create(&*self.srv.zfs, &self.srv.mount, &self.srv.cfg.clones_root(), origin_to) {
            Ok(c) => c,
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        };
        let to_store = match BlockStore::open_at(to_clone.dir_fd.as_fd(), true, None) {
            Ok(s) => s,
            Err(e) => {
                to_clone.close(&*self.srv.zfs, &self.srv.mount);
                return err(ErrorCode::Internal, e.to_string());
            }
        };
        let mut clones = vec![to_clone];
        let plan = match origin_from {
            None => BlockReadPlan::Full,
            Some(of) => {
                let from_clone = match RoClone::create(&*self.srv.zfs, &self.srv.mount, &self.srv.cfg.clones_root(), of)
                {
                    Ok(c) => c,
                    Err(e) => {
                        drop(to_store);
                        self.close_ro_clones(clones);
                        return err(ErrorCode::Internal, e.to_string());
                    }
                };
                let from_store = match BlockStore::open_at(from_clone.dir_fd.as_fd(), true, None) {
                    Ok(s) => s,
                    Err(e) => {
                        drop(to_store);
                        from_clone.close(&*self.srv.zfs, &self.srv.mount);
                        self.close_ro_clones(clones);
                        return err(ErrorCode::Internal, e.to_string());
                    }
                };
                clones.push(from_clone);
                BlockReadPlan::Delta(from_store)
            }
        };
        let size_bytes = to_store.logical_size();
        let block_size = to_store.block_size();
        let (handle, pipe_r) = match BlockReaderHandle::spawn(to_store, plan) {
            Ok(v) => v,
            Err(e) => {
                self.close_ro_clones(clones);
                return err(ErrorCode::Internal, e.to_string());
            }
        };
        self.restore = Some(Restore { _slot: slot, job: RestoreJob::Block { handle, clones } });
        Ok(vec![(ZResp::BlockRestoreReady { size_bytes, block_size }, Some(pipe_r))])
    }

    fn start_block_ranges(&mut self, slot: Slot, origin_to: &str, ranges: Vec<(u64, u32)>) -> Result<Reply, String> {
        let to_store = match self
            .ensure_ro_clone(origin_to)
            .and_then(|c| BlockStore::open_at(c.clone.dir_fd.as_fd(), true, None).map_err(|e| e.to_string()))
        {
            Ok(s) => s,
            Err(e) => return err(ErrorCode::Internal, e),
        };
        let n_blocks = to_store.block_count();
        for &(start, count) in &ranges {
            let Some(end) = start.checked_add(count as u64) else {
                return err(ErrorCode::BadRequest, "block range overflow");
            };
            if end > n_blocks {
                return err(ErrorCode::BadRequest, format!("block range {start}..{end} exceeds {n_blocks} blocks"));
            }
        }
        let size_bytes = to_store.logical_size();
        let block_size = to_store.block_size();
        let (handle, pipe_r) = match BlockReaderHandle::spawn(to_store, BlockReadPlan::Ranges(ranges)) {
            Ok(v) => v,
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        };
        self.restore = Some(Restore { _slot: slot, job: RestoreJob::Block { handle, clones: Vec::new() } });
        Ok(vec![(ZResp::BlockRestoreReady { size_bytes, block_size }, Some(pipe_r))])
    }

    fn begin_restore(&mut self, source: &str, snapshot: &str, from: Option<&str>) -> Result<Reply, String> {
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        let (slot, loc) = match self.acquire_and_locate(source)? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        match loc {
            LocatedSource::None => err(ErrorCode::NotFound, format!("no source {source}")),
            LocatedSource::Dataset(set) => {
                let zfs = &*self.srv.zfs;
                let Some((to_ds, to)) = set.find(snapshot) else {
                    return err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}"));
                };
                let from_snap = match from {
                    None => None,
                    Some(f) => match set.find(f) {
                        Some((fds, fs)) if is_ancestor(to_ds, to.createtxg, fds, fs.createtxg) => Some((fds, fs)),
                        Some(_) => return err(ErrorCode::Conflict, format!("{f} is not an ancestor of {snapshot}")),
                        None => return err(ErrorCode::NotFound, format!("no snapshot {f} of {source}")),
                    },
                };
                let raw = zfs.get_prop(to_ds, "encryption").ok().flatten().is_some_and(|e| e != "off");
                let (r, w) = match strata_zfs::pipe() {
                    Ok(p) => p,
                    Err(e) => return err(ErrorCode::Internal, e.to_string()),
                };
                let from_full = from_snap.map(|(d, s)| full(d, &s.name));
                let job =
                    match zfs.send(&full(to_ds, snapshot), from_full.as_deref(), SendFlags::standard(raw), None, w) {
                        Ok(j) => j,
                        Err(e) => return err(ErrorCode::Internal, e.to_string()),
                    };
                self.restore = Some(Restore { _slot: slot, job: RestoreJob::Zfs(job) });
                Ok(vec![(ZResp::RestoreReady { raw }, Some(r))])
            }
            LocatedSource::Block(set) => {
                let Some((to_ds, to_snap)) = set.find(snapshot) else {
                    return err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}"));
                };
                let origin_to = full(to_ds, &to_snap.name);
                let origin_from = match from {
                    None => None,
                    Some(f) => match set.find(f) {
                        Some((fds, fs)) => Some(full(fds, &fs.name)),
                        None => return err(ErrorCode::NotFound, format!("no snapshot {f} of {source}")),
                    },
                };
                self.start_block_restore(slot, &origin_to, origin_from.as_deref())
            }
            LocatedSource::Disk(_) => {
                err(ErrorCode::BadRequest, format!("source {source} is a disk source; use BeginPartitionRestore"))
            }
            LocatedSource::Collision { .. } => unreachable!(),
        }
    }

    fn begin_block_ranges(&mut self, source: &str, snapshot: &str, ranges: Vec<(u64, u32)>) -> Result<Reply, String> {
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        let (slot, loc) = match self.acquire_and_locate(source)? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        let LocatedSource::Block(set) = loc else {
            return match loc {
                LocatedSource::Dataset(_) => err(ErrorCode::BadRequest, format!("{source} is not a block source")),
                LocatedSource::Disk(_) => {
                    err(ErrorCode::BadRequest, format!("source {source} is a disk source; use BeginPartitionRestore"))
                }
                LocatedSource::None => err(ErrorCode::NotFound, format!("no source {source}")),
                _ => unreachable!(),
            };
        };
        let Some((to_ds, to_snap)) = set.find(snapshot) else {
            return err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}"));
        };
        let origin_to = full(to_ds, &to_snap.name);
        self.start_block_ranges(slot, &origin_to, ranges)
    }

    fn begin_partition_restore(
        &mut self,
        source: &str,
        snapshot: &str,
        part: &str,
        from: Option<&str>,
    ) -> Result<Reply, String> {
        let (slot, set, origin_to) = match self.prepare_partition_restore(source, snapshot, part)? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        let origin_from = match from {
            None => None,
            Some(f) => match self.resolve_disk_part_snap(&set, source, f, part) {
                Ok(o) => Some(o),
                Err(r) => return Ok(r),
            },
        };
        self.start_block_restore(slot, &origin_to, origin_from.as_deref())
    }

    fn begin_partition_ranges(
        &mut self,
        source: &str,
        snapshot: &str,
        part: &str,
        ranges: Vec<(u64, u32)>,
    ) -> Result<Reply, String> {
        let (slot, _set, origin_to) = match self.prepare_partition_restore(source, snapshot, part)? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        self.start_block_ranges(slot, &origin_to, ranges)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::crypto::TLS13_SERVER_VERIFY_PREFIX;
    use strata_zfs::Fake;

    fn test_server(cap: usize) -> (tempfile::TempDir, Arc<Server>, Ed25519Seed, Ed25519Seed) {
        let dir = tempfile::tempdir().unwrap();
        let z = Arc::new(Fake::open(dir.path().join("zfs")).unwrap());
        z.create_pool("tank").unwrap();
        let rw_seed = Ed25519Seed::generate();
        let ro_seed = Ed25519Seed::generate();
        let srv_seed = Ed25519Seed::generate();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": dir.path().join("server"),
            "clients": {
                "nas": {
                    "publicKeys": [rw_seed.public_key().encode()],
                    "recoveryPublicKeys": [ro_seed.public_key().encode()]
                }
            }
        }))
        .unwrap();
        let ckeys = cfg.client_keys().unwrap();
        let srv = Server::new_with_ipc_cap(cfg, z, srv_seed, ckeys, cap);
        (dir, srv, rw_seed, ro_seed)
    }

    fn rpc(sock: &LocalSock, req: &ZReq) -> ZResp {
        sock.send(&req.encode().unwrap(), &[]).unwrap();
        ZResp::decode(&sock.recv().unwrap().unwrap().msg).unwrap()
    }

    #[test]
    fn prefix_lock_and_restore_only_role_enforcement() {
        let (_dir, srv, _rw_seed, ro_seed) = test_server(8);
        let (a, b) = LocalSock::pair().unwrap();
        let s2 = srv.clone();
        let t = std::thread::spawn(move || {
            let mut c = Conn::new(s2, b);
            let _ = c.run();
            c.cleanup();
        });
        // Non-TLS-1.3 payload must be rejected by SignTlsServerVerify.
        let r = rpc(&a, &ZReq::SignTlsServerVerify { payload: b"not a tls verify payload".to_vec() });
        assert!(matches!(r, ZResp::Error { code: ErrorCode::BadRequest, .. }), "{r:?}");
        drop(a);
        t.join().unwrap();

        // Valid TLS 1.3 prefix succeeds once, then RestoreOnly key can list but not back up.
        let (a, b) = LocalSock::pair().unwrap();
        let s2 = srv.clone();
        let t = std::thread::spawn(move || {
            let mut c = Conn::new(s2, b);
            let _ = c.run();
            c.cleanup();
        });
        let ZResp::ServerKey { pubkey: spk } = rpc(&a, &ZReq::GetServerKey) else { panic!("ServerKey") };
        let mut valid_verify = TLS13_SERVER_VERIFY_PREFIX.to_vec();
        valid_verify.extend_from_slice(&[0x42; 32]);
        assert!(matches!(rpc(&a, &ZReq::SignTlsServerVerify { payload: valid_verify }), ZResp::Signed { .. }));

        let ZResp::Challenge { nonce } = rpc(&a, &ZReq::Challenge) else { panic!("Challenge") };
        let ekm = TlsEkm([0x55; 32]);
        let msg = client_auth_message(&Ed25519PublicKey(spk), &ekm, &nonce);
        let sig = ro_seed.sign(msg.as_slice());
        let resp = rpc(
            &a,
            &ZReq::VerifyClient { version: 1, client: "nas".into(), tls_ekm: ekm, pubkey: ro_seed.public_key().0, sig },
        );
        assert_eq!(resp, ZResp::Authenticated { version: 1, role: Role::RestoreOnly });
        assert_eq!(rpc(&a, &ZReq::ListSources), ZResp::ListEnd);
        let denied = rpc(
            &a,
            &ZReq::BeginBackup {
                source: "home".into(),
                kind: SourceKind::Dataset,
                raw: false,
                geometry: None,
                base_gen: None,
            },
        );
        assert!(matches!(denied, ZResp::Error { code: ErrorCode::Forbidden, .. }), "{denied:?}");
        let denied_blk = rpc(
            &a,
            &ZReq::BeginBackup {
                source: "vm1".into(),
                kind: SourceKind::Block,
                raw: false,
                geometry: Some(BlockGeometry { size_bytes: 65_536, block_size: 65_536 }),
                base_gen: None,
            },
        );
        assert!(matches!(denied_blk, ZResp::Error { code: ErrorCode::Forbidden, .. }), "{denied_blk:?}");
        let denied_disk = rpc(
            &a,
            &ZReq::BeginBackup {
                source: "sysdisk".into(),
                kind: SourceKind::Disk,
                raw: false,
                geometry: None,
                base_gen: None,
            },
        );
        assert!(matches!(denied_disk, ZResp::Error { code: ErrorCode::Forbidden, .. }), "{denied_disk:?}");
        let denied_rb = rpc(&a, &ZReq::Rebase { source: "home".into(), snapshot: "s1".into() });
        assert!(matches!(denied_rb, ZResp::Error { code: ErrorCode::Forbidden, .. }), "{denied_rb:?}");
        drop(a);
        t.join().unwrap();
    }

    #[test]
    fn ipc_semaphore_caps_concurrent_connections() {
        let (dir, srv, _, _) = test_server(2);
        let path = dir.path().join("zfsd.sock");
        let listener = LocalListener::bind(&path).unwrap();
        let s2 = srv.clone();
        std::thread::spawn(move || {
            let _ = serve(s2, listener);
        });
        let c1 = LocalSock::connect(&path).unwrap();
        let c2 = LocalSock::connect(&path).unwrap();
        assert!(matches!(rpc(&c1, &ZReq::GetServerKey), ZResp::ServerKey { .. }));
        assert!(matches!(rpc(&c2, &ZReq::GetServerKey), ZResp::ServerKey { .. }));

        // 3rd concurrent connection exceeds cap=2 and is dropped immediately.
        let c3 = LocalSock::connect(&path).unwrap();
        let _ = c3.send(&ZReq::GetServerKey.encode().unwrap(), &[]);
        let got = c3.recv();
        assert!(matches!(got, Ok(None) | Err(_)), "3rd connection must be dropped");

        // Dropping c1 frees a slot for a new connection.
        drop(c1);
        std::thread::sleep(Duration::from_millis(50));
        let c4 = LocalSock::connect(&path).unwrap();
        assert!(matches!(rpc(&c4, &ZReq::GetServerKey), ZResp::ServerKey { .. }));
    }

    #[test]
    fn block_writer_abort_unblocks_partial_frame() {
        let dir = tempfile::tempdir().unwrap();
        let dir_fd = rustix::fs::open(
            dir.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let store = BlockStore::open_at(dir_fd.as_fd(), false, Some((4096, 4096))).unwrap();
        let (handle, pipe_w) = BlockWriterHandle::spawn(dir_fd, store).unwrap();
        // Write a partial 2-byte frame header and keep pipe_w open, simulating a stalled worker.
        rustix::io::write(&pipe_w, &[0x10, 0x00]).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let t0 = Instant::now();
        let err = handle.abort_and_join().expect_err("aborted writer must return Err");
        assert_eq!(err.message, "block writer aborted");
        assert!(t0.elapsed() < Duration::from_secs(2), "abort_and_join stalled: {:?}", t0.elapsed());
        drop(pipe_w);
    }

    #[test]
    fn disk_session_roundtrip_restore_only_and_cross_kind_refusal() {
        use strata_blockio::pipe::{ReadOp, WriteOp};

        let (_dir, srv, rw_seed, ro_seed) = test_server(8);
        srv.zfs.create("tank/strata", &[]).unwrap();
        srv.zfs.create("tank/strata/_clones", &[]).unwrap();
        srv.zfs.create("tank/strata/nas", &[]).unwrap();
        srv.zfs.create("tank/strata/nas/ds", &[]).unwrap();
        srv.zfs.create("tank/strata/nas/blk", &[]).unwrap();

        let connect_and_auth = |seed: &Ed25519Seed, expected_role: Role| {
            let (a, b) = LocalSock::pair().unwrap();
            let s2 = srv.clone();
            let t = std::thread::spawn(move || {
                let mut c = Conn::new(s2, b);
                let _ = c.run();
                c.cleanup();
            });
            let ZResp::ServerKey { pubkey: spk } = rpc(&a, &ZReq::GetServerKey) else { panic!("ServerKey") };
            let ZResp::Challenge { nonce } = rpc(&a, &ZReq::Challenge) else { panic!("Challenge") };
            let ekm = TlsEkm([0x33; 32]);
            let msg = client_auth_message(&Ed25519PublicKey(spk), &ekm, &nonce);
            let sig = seed.sign(msg.as_slice());
            let resp = rpc(
                &a,
                &ZReq::VerifyClient {
                    version: 1,
                    client: "nas".into(),
                    tls_ekm: ekm,
                    pubkey: seed.public_key().0,
                    sig,
                },
            );
            assert_eq!(resp, ZResp::Authenticated { version: 1, role: expected_role });
            (a, t)
        };

        let (rw, rw_t) = connect_and_auth(&rw_seed, Role::ReadWrite);
        assert!(matches!(
            rpc(
                &rw,
                &ZReq::BeginBackup {
                    source: "sysdisk".into(),
                    kind: SourceKind::Disk,
                    raw: false,
                    geometry: None,
                    base_gen: None,
                },
            ),
            ZResp::Ready { server_gen: 0, head: None, in_progress: false, .. }
        ));

        // Upload layout.json across two chunks.
        let layout = br#"{"diskSizeBytes":16384,"partitions":[{"partName":"p1_esp"},{"partName":"p2_os"}]}"#;
        let split = layout.len() / 2;
        assert_eq!(
            rpc(&rw, &ZReq::PutDiskLayoutChunk { data: layout[..split].to_vec(), final_chunk: false }),
            ZResp::Ok
        );
        assert_eq!(
            rpc(&rw, &ZReq::PutDiskLayoutChunk { data: layout[split..].to_vec(), final_chunk: true }),
            ZResp::Ok
        );

        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        // Unknown partition rejected without closing the session.
        assert!(matches!(
            rpc(&rw, &ZReq::SelectPartition { part: "ghost".into(), geometry: geom }),
            ZResp::Error { code: ErrorCode::BadRequest, .. }
        ));

        let b1 = vec![0x11u8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);
        let b2 = vec![0x22u8; 4096];
        let h2 = strata_blockio::hash::canonical_hash(&b2);

        for (part, data, hash) in [("p1_esp", &b1, h1), ("p2_os", &b2, h2)] {
            assert_eq!(
                rpc(&rw, &ZReq::SelectPartition { part: part.into(), geometry: geom }),
                ZResp::PartitionReady { in_progress: false }
            );
            rw.send(&ZReq::StartBlockWrite.encode().unwrap(), &[]).unwrap();
            let rcv = rw.recv().unwrap().unwrap();
            assert_eq!(ZResp::decode(&rcv.msg).unwrap(), ZResp::BlockWriteReady);
            let mut pipe_w = std::fs::File::from(rcv.fds.into_iter().next().unwrap());
            WriteOp::Extent { offset: 0, hashes: vec![hash], data: data.clone() }.write_to(&mut pipe_w).unwrap();
            WriteOp::Finish.write_to(&mut pipe_w).unwrap();
            drop(pipe_w);
        }

        let ZResp::Committed { snapshot: snap } = rpc(&rw, &ZReq::Commit { generation: 1, interval_secs: None }) else {
            panic!("expected Committed");
        };

        // ListSources reports SourceKind::Disk and CheckBlockHead reports the new head.
        rw.send(&ZReq::ListSources.encode().unwrap(), &[]).unwrap();
        let first = ZResp::decode(&rw.recv().unwrap().unwrap().msg).unwrap();
        assert!(
            matches!(first, ZResp::Source { ref name, kind: SourceKind::Disk, snapshots: 1, .. } if name == "sysdisk")
        );
        assert_eq!(ZResp::decode(&rw.recv().unwrap().unwrap().msg).unwrap(), ZResp::ListEnd);
        assert_eq!(
            rpc(&rw, &ZReq::CheckBlockHead { source: "sysdisk".into() }),
            ZResp::BlockHead { server_gen: 1, head: Some(snap.clone()), in_progress: false }
        );

        // Cross-targeting Disk as Block or via generic BeginRestore is refused cleanly.
        assert!(matches!(
            rpc(
                &rw,
                &ZReq::BeginBackup {
                    source: "sysdisk".into(),
                    kind: SourceKind::Block,
                    raw: false,
                    geometry: Some(geom),
                    base_gen: None,
                },
            ),
            ZResp::Error { code: ErrorCode::Conflict, .. }
        ));
        assert!(matches!(
            rpc(&rw, &ZReq::BeginRestore { source: "sysdisk".into(), snapshot: snap.clone(), from: None }),
            ZResp::Error { code: ErrorCode::BadRequest, .. }
        ));
        drop(rw);
        rw_t.join().unwrap();

        // Role::RestoreOnly can fetch layout.json, query partition hashes, and run full + ranges restores.
        let (ro, ro_t) = connect_and_auth(&ro_seed, Role::RestoreOnly);
        ro.send(&ZReq::GetDiskLayout { source: "sysdisk".into(), snapshot: snap.clone() }.encode().unwrap(), &[])
            .unwrap();
        let mut got_layout = Vec::new();
        loop {
            match ZResp::decode(&ro.recv().unwrap().unwrap().msg).unwrap() {
                ZResp::DiskLayoutChunk { data } => got_layout.extend_from_slice(&data),
                ZResp::ListEnd => break,
                other => panic!("unexpected layout reply: {other:?}"),
            }
        }
        assert_eq!(got_layout, layout);

        let ZResp::HashChunk { hashes } = rpc(
            &ro,
            &ZReq::HashPartitionRange {
                source: "sysdisk".into(),
                snapshot: snap.clone(),
                part: "p1_esp".into(),
                level: 0,
                start_index: 0,
                count: 1,
            },
        ) else {
            panic!("expected HashChunk");
        };
        assert_eq!(hashes, vec![h1]);

        ro.send(
            &ZReq::BeginPartitionRestore {
                source: "sysdisk".into(),
                snapshot: snap.clone(),
                part: "p2_os".into(),
                from: None,
            }
            .encode()
            .unwrap(),
            &[],
        )
        .unwrap();
        let rcv = ro.recv().unwrap().unwrap();
        assert_eq!(ZResp::decode(&rcv.msg).unwrap(), ZResp::BlockRestoreReady { size_bytes: 8192, block_size: 4096 });
        let mut pipe_r = std::fs::File::from(rcv.fds.into_iter().next().unwrap());
        assert_eq!(
            ReadOp::read_from(&mut pipe_r).unwrap(),
            Some(ReadOp::Extent { offset: 0, hashes: vec![h2], data: b2 })
        );
        assert_eq!(ReadOp::read_from(&mut pipe_r).unwrap(), Some(ReadOp::Discard { offset: 4096, len: 4096 }));
        assert_eq!(ReadOp::read_from(&mut pipe_r).unwrap(), Some(ReadOp::Done));
        drop(pipe_r);
        assert_eq!(rpc(&ro, &ZReq::RestoreStatus), ZResp::Ok);

        ro.send(
            &ZReq::BeginPartitionRanges {
                source: "sysdisk".into(),
                snapshot: snap,
                part: "p1_esp".into(),
                ranges: vec![(0, 1)],
            }
            .encode()
            .unwrap(),
            &[],
        )
        .unwrap();
        let rcv = ro.recv().unwrap().unwrap();
        assert_eq!(ZResp::decode(&rcv.msg).unwrap(), ZResp::BlockRestoreReady { size_bytes: 8192, block_size: 4096 });
        let mut pipe_r = std::fs::File::from(rcv.fds.into_iter().next().unwrap());
        assert_eq!(
            ReadOp::read_from(&mut pipe_r).unwrap(),
            Some(ReadOp::Extent { offset: 0, hashes: vec![h1], data: b1 })
        );
        assert_eq!(ReadOp::read_from(&mut pipe_r).unwrap(), Some(ReadOp::Done));
        drop(pipe_r);
        assert_eq!(rpc(&ro, &ZReq::RestoreStatus), ZResp::Ok);

        drop(ro);
        ro_t.join().unwrap();
    }

    #[test]
    fn disk_commit_rolls_back_resumed_omitted_partitions() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, srv, rw_seed, _) = test_server(8);
        srv.zfs.create("tank/strata", &[]).unwrap();
        srv.zfs.create("tank/strata/_clones", &[]).unwrap();
        srv.zfs.create("tank/strata/nas", &[]).unwrap();
        srv.zfs.create("tank/strata/nas/ds", &[]).unwrap();
        srv.zfs.create("tank/strata/nas/blk", &[]).unwrap();

        let connect_rw = || {
            let (a, b) = LocalSock::pair().unwrap();
            let s2 = srv.clone();
            let t = std::thread::spawn(move || {
                let mut c = Conn::new(s2, b);
                let _ = c.run();
                c.cleanup();
            });
            let ZResp::ServerKey { pubkey: spk } = rpc(&a, &ZReq::GetServerKey) else { panic!("ServerKey") };
            let ZResp::Challenge { nonce } = rpc(&a, &ZReq::Challenge) else { panic!("Challenge") };
            let ekm = TlsEkm([0x44; 32]);
            let msg = client_auth_message(&Ed25519PublicKey(spk), &ekm, &nonce);
            let sig = rw_seed.sign(msg.as_slice());
            let resp = rpc(
                &a,
                &ZReq::VerifyClient {
                    version: 1,
                    client: "nas".into(),
                    tls_ekm: ekm,
                    pubkey: rw_seed.public_key().0,
                    sig,
                },
            );
            assert_eq!(resp, ZResp::Authenticated { version: 1, role: Role::ReadWrite });
            (a, t)
        };

        let geom = BlockGeometry { size_bytes: 4096, block_size: 4096 };
        let b1 = vec![0x11u8; 4096];
        let b2 = vec![0x22u8; 4096];
        let b2_dirty = vec![0xAAu8; 4096];
        let b3_new = vec![0xBBu8; 4096];
        let b1_gen2 = vec![0x33u8; 4096];

        let write_part = |sock: &LocalSock, part: &str, data: &[u8], finish: bool, ckpt: bool| {
            assert!(matches!(
                rpc(sock, &ZReq::SelectPartition { part: part.into(), geometry: geom }),
                ZResp::PartitionReady { .. }
            ));
            sock.send(&ZReq::StartBlockWrite.encode().unwrap(), &[]).unwrap();
            let rcv = sock.recv().unwrap().unwrap();
            assert_eq!(ZResp::decode(&rcv.msg).unwrap(), ZResp::BlockWriteReady);
            let mut pipe_w = std::fs::File::from(rcv.fds.into_iter().next().unwrap());
            let hash = strata_blockio::hash::canonical_hash(data);
            WriteOp::Extent { offset: 0, hashes: vec![hash], data: data.to_vec() }.write_to(&mut pipe_w).unwrap();
            if ckpt {
                WriteOp::Checkpoint { seq: 1 }.write_to(&mut pipe_w).unwrap();
                assert_eq!(rpc(sock, &ZReq::BlockCheckpoint { seq: 1 }), ZResp::CheckpointAck { seq: 1 });
            }
            if finish {
                WriteOp::Finish.write_to(&mut pipe_w).unwrap();
            }
            drop(pipe_w);
        };

        // Gen 1: commit p1_esp (0x11) and p2_os (0x22).
        let (rw, rw_t) = connect_rw();
        assert!(matches!(
            rpc(
                &rw,
                &ZReq::BeginBackup {
                    source: "sysdisk".into(),
                    kind: SourceKind::Disk,
                    raw: false,
                    geometry: None,
                    base_gen: None,
                },
            ),
            ZResp::Ready { server_gen: 0, in_progress: false, .. }
        ));
        let layout1 = br#"{"diskSizeBytes":8192,"partitions":[{"partName":"p1_esp"},{"partName":"p2_os"}]}"#;
        assert_eq!(rpc(&rw, &ZReq::PutDiskLayoutChunk { data: layout1.to_vec(), final_chunk: true }), ZResp::Ok);
        write_part(&rw, "p1_esp", &b1, true, false);
        write_part(&rw, "p2_os", &b2, true, false);
        let ZResp::Committed { snapshot: snap1 } = rpc(&rw, &ZReq::Commit { generation: 1, interval_secs: None })
        else {
            panic!("expected Gen 1 Committed");
        };
        drop(rw);
        rw_t.join().unwrap();

        // Gen 2 attempt 1: checkpoint brand-new p3_new (0 committed snaps) and existing p2_os
        // (1 committed snap, leaving p2_os mode 0600 with uncommitted 0xAA), then disconnect.
        let (rw, rw_t) = connect_rw();
        assert!(matches!(
            rpc(
                &rw,
                &ZReq::BeginBackup {
                    source: "sysdisk".into(),
                    kind: SourceKind::Disk,
                    raw: false,
                    geometry: None,
                    base_gen: None,
                },
            ),
            ZResp::Ready { server_gen: 1, in_progress: false, .. }
        ));
        let layout2a = br#"{"diskSizeBytes":12288,"partitions":[{"partName":"p1_esp"},{"partName":"p2_os"},{"partName":"p3_new"}]}"#;
        assert_eq!(rpc(&rw, &ZReq::PutDiskLayoutChunk { data: layout2a.to_vec(), final_chunk: true }), ZResp::Ok);
        write_part(&rw, "p3_new", &b3_new, true, false);
        // Selecting p2_os takes @ckpt-1 on p3_new; checkpointing p2_os takes @ckpt-1 while writable.
        write_part(&rw, "p2_os", &b2_dirty, false, true);
        drop(rw);
        rw_t.join().unwrap();

        // Gen 2 resume: upload new layout omitting both p2_os and p3_new, write p1_esp, and commit.
        let (rw, rw_t) = connect_rw();
        assert!(matches!(
            rpc(
                &rw,
                &ZReq::BeginBackup {
                    source: "sysdisk".into(),
                    kind: SourceKind::Disk,
                    raw: false,
                    geometry: None,
                    base_gen: None,
                },
            ),
            ZResp::Ready { server_gen: 1, in_progress: true, .. }
        ));
        let layout2b = br#"{"diskSizeBytes":4096,"partitions":[{"partName":"p1_esp"}]}"#;
        assert_eq!(rpc(&rw, &ZReq::PutDiskLayoutChunk { data: layout2b.to_vec(), final_chunk: true }), ZResp::Ok);
        write_part(&rw, "p1_esp", &b1_gen2, true, false);
        let ZResp::Committed { snapshot: snap2 } = rpc(&rw, &ZReq::Commit { generation: 2, interval_secs: None })
        else {
            panic!("expected Gen 2 Committed");
        };
        drop(rw);
        rw_t.join().unwrap();

        let p1_ds = "tank/strata/nas/blk/sysdisk/p1_esp";
        let p2_ds = "tank/strata/nas/blk/sysdisk/p2_os";
        let p3_ds = "tank/strata/nas/blk/sysdisk/p3_new";

        // 0-committed-snapshot omitted partition is destroyed.
        assert!(!srv.zfs.exists(p3_ds).unwrap(), "0-snapshot omitted partition {p3_ds} must be destroyed");

        // Committed omitted partition has zero @ckpt-* snapshots, rolled-back Gen 1 data, and mode 0400.
        let p2_snaps: Vec<String> = srv.zfs.snapshots(p2_ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(p2_snaps, vec![snap1.clone()]);
        let p2_dir = srv.zfs.dataset_dir(p2_ds).unwrap();
        assert_eq!(std::fs::read(p2_dir.join("data")).unwrap(), b2);
        for name in ["data", "hashes", "hashes.l1"] {
            let mode = std::fs::metadata(p2_dir.join(name)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o400, "{p2_ds}/{name} expected mode 0400, got {mode:#o}");
        }

        // Included partition carries both committed snapshots, zero @ckpt-*, and Gen 2 data.
        let p1_snaps: Vec<String> = srv.zfs.snapshots(p1_ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(p1_snaps, vec![snap1, snap2]);
        let p1_dir = srv.zfs.dataset_dir(p1_ds).unwrap();
        assert_eq!(std::fs::read(p1_dir.join("data")).unwrap(), b1_gen2);
    }
}
