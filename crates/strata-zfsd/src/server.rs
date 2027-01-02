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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::OFlags;
use rustix::pipe::PipeFlags;
use strata_blockio::hash::{
    HASH_ZERO, MAX_BLOCK_SIZE_BYTES, MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS, MAX_EXTENT_BYTES, validate_block_geometry,
};
use strata_blockio::pipe::{ReadOp, WriteOp};
use strata_blockio::store::BlockStore;
use strata_proto::crypto::{
    Ed25519PublicKey, Ed25519Seed, Role, TlsEkm, client_auth_message, is_valid_tls13_server_verify,
};
use strata_proto::fault;
use strata_proto::local::{ConnPermit, ConnSemaphore, LocalListener, LocalSock, Received};
use strata_proto::msg::{
    BlockGeometry, ErrorCode, MAX_LAYOUT_BYTES, PROTOCOL_VERSION, RejectReason, ResumePoint, SourceInfo, SourceKind,
};
use strata_proto::names::{server_snapshot_name, unix_now as now, valid_name};
use strata_proto::zipc::{BLOCK_RANGES_MAX, CloneOwner, HASH_CHUNK_MAX, LAYOUT_IPC_CHUNK, ZReq, ZResp};
use strata_zfs::{DsType, Job, RecvOpts, SendFlags, ZValidate, ZValidateOpts, ZValidateStatus, Zfs, ZfsError};

use crate::auth::{AuthStore, MAX_RESTORE_TOKEN_TTL_SECS};
use crate::config::{ClientKeys, ServerConfig};
use crate::mountd::MountClient;
use crate::ops::{
    BlockOpenError, BlockWriteOpen, DiskWriteOpen, IN_PROGRESS_PROP, ListSourcesError, LocatedSource, PROP_GEN,
    PROP_INTERVAL, PROP_SOURCE, PROP_TIME, RoClone, RoCloneGuard, SourceSet, SourceTree, check_block_head_of,
    check_part_ds_len, finalize_block_rebase_of, finalize_head, finalize_rebase_of, finish_rebased_block_resize, full,
    is_ancestor, kind_matches, list_client_sources, load_member_children, locate_source, open_disk_part_write,
    parse_and_validate_layout, parse_ckpt_snapshot_name, prune, read_layout_at, rollback_block_member,
    rollback_disk_member, set_block_rebase, set_layout_readonly, set_rebase, sibling, snapshot_info, sweep_clones,
    take_ckpt_snapshot, take_precommit_ckpts, try_open_block_write, try_open_disk_write, write_layout_atomic,
};

const BUSY_RETRY_MS: u32 = 30_000;
// Allows busy HDD pools to finish syncing the final TXG and persist receive_resume_token before SIGKILL.
const GRACEFUL_WAIT: Duration = Duration::from_secs(20);
pub const MAX_PREAUTH_IPC_CONNS: usize = 64;
pub const MAX_AUTH_IPC_CONNS: usize = 128;
pub const MAX_CONNS_PER_CLIENT: usize = 8;
pub const MAX_REBASE_COPY_WORKERS: usize = 4;
pub const MAX_REBASE_WORKERS_PER_CLIENT: usize = 1;
const REBASE_SYNC_WAIT: Duration = Duration::from_secs(2);
const MAX_CACHED_CLONES: usize = 2;
const IPC_SEND_TIMEOUT: Duration = Duration::from_secs(30);
// Matches hs::PRE_AUTH_TIMEOUT (5s) plus 2s IPC slack so parallel test suites never flake.
const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(strata_proto::hs::PRE_AUTH_TIMEOUT.as_secs() + 2);
// Matches netd's idle timeout plus 60s headroom so zfsd never drops an active session first.
const POST_AUTH_IDLE_TIMEOUT: Duration =
    Duration::from_secs(strata_proto::session::DEFAULT_IDLE_TIMEOUT.as_secs() + 60);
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
    // Held via Arc (not Arc<Server>) by Slot so background rebase workers never keep Server alive
    // or deadlock joining themselves in Server::drop.
    slots: Arc<Mutex<HashSet<(String, String)>>>,
    auth: Mutex<AuthStore>,
    // Lock order: always acquire `auth` before `ephemeral_sessions`, and never hold either across
    // socket shutdown or process kill.
    ephemeral_sessions: Arc<Mutex<HashMap<u64, Arc<EphemeralSessionHandle>>>>,
    next_conn_id: AtomicU64,
    preauth_sem: Arc<ConnSemaphore>,
    auth_sem: Arc<ConnSemaphore>,
    max_conns_per_client: usize,
    client_conns: Arc<Mutex<BTreeMap<String, usize>>>,
    rebase_sem: Arc<ConnSemaphore>,
    // Held via Arc (not Arc<Server>) by ClientCounterGuard so background rebase workers never keep
    // Server alive or deadlock joining themselves in Server::drop.
    client_rebase_workers: Arc<Mutex<BTreeMap<String, usize>>>,
    rebase_sync_wait: Duration,
    rebase_workers: Mutex<Vec<JoinHandle<()>>>,
    shutdown: Arc<AtomicBool>,
}

enum ActiveRestoreAbort {
    Zfs(Arc<Mutex<Option<Job>>>),
    Block(BlockCancel),
}

impl ActiveRestoreAbort {
    fn trigger(self) {
        match self {
            Self::Zfs(job) => {
                // Holding the job mutex during Child::kill prevents reaping and PID reuse while
                // keeping admin-socket revocation non-blocking; Conn::cleanup reaps the child.
                if let Some(Job::Child { child: Some(c), .. }) = job.lock().unwrap_or_else(|e| e.into_inner()).as_mut()
                {
                    let _ = c.kill();
                }
            }
            Self::Block(cancel) => cancel.trigger(),
        }
    }
}

struct EphemeralAbortSlot {
    revoked: bool,
    restore: Option<ActiveRestoreAbort>,
}

struct EphemeralSessionHandle {
    client: String,
    epoch: u64,
    revoked: Arc<AtomicBool>,
    sock_fd: OwnedFd,
    abort_slot: Mutex<EphemeralAbortSlot>,
}

impl EphemeralSessionHandle {
    fn abort(&self) {
        self.revoked.store(true, Ordering::Release);
        let restore = {
            let mut guard = self.abort_slot.lock().unwrap_or_else(|e| e.into_inner());
            guard.revoked = true;
            guard.restore.take()
        };
        if let Some(active) = restore {
            active.trigger();
        }
        let _ = rustix::net::shutdown(&self.sock_fd, rustix::net::Shutdown::Both);
    }
}

struct EphemeralSessionGuard {
    sessions: Arc<Mutex<HashMap<u64, Arc<EphemeralSessionHandle>>>>,
    conn_id: u64,
    handle: Arc<EphemeralSessionHandle>,
}

impl Drop for EphemeralSessionGuard {
    fn drop(&mut self) {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.conn_id);
    }
}

fn wait_zfs_restore(
    job: Arc<Mutex<Option<Job>>>,
    revoked: Option<&AtomicBool>,
    timeout: Duration,
) -> strata_zfs::Result<()> {
    let direct = {
        let mut g = job.lock().unwrap_or_else(|e| e.into_inner());
        if revoked.is_none() || matches!(g.as_ref(), Some(Job::Thread(_)) | None) { g.take() } else { None }
    };
    if let Some(j) = direct {
        return j.wait_graceful(timeout);
    }
    let deadline = Instant::now() + timeout;
    loop {
        if revoked.is_some_and(|r| r.load(Ordering::Acquire)) {
            if let Some(mut j) = job.lock().unwrap_or_else(|e| e.into_inner()).take() {
                j.kill();
            }
            return Err(ZfsError::Failed("restore token revoked".into()));
        }
        let finished = {
            let mut g = job.lock().unwrap_or_else(|e| e.into_inner());
            match g.as_mut() {
                Some(Job::Child { child, what, stderr }) => match child.as_mut() {
                    Some(c) => match c.try_wait() {
                        Ok(Some(status)) => {
                            child.take();
                            Some(Ok((status, std::mem::take(what), stderr.take())))
                        }
                        Ok(None) if Instant::now() >= deadline => {
                            let _ = c.kill();
                            let status = c.wait();
                            child.take();
                            Some(
                                status
                                    .map(|s| (s, std::mem::take(what), stderr.take()))
                                    .map_err(|e| (e, stderr.take())),
                            )
                        }
                        Ok(None) => None,
                        Err(e) => {
                            let _ = c.kill();
                            let _ = c.wait();
                            child.take();
                            Some(Err((e, stderr.take())))
                        }
                    },
                    None => return Ok(()),
                },
                Some(Job::Thread(_)) | None => return Ok(()),
            }
        };
        match finished {
            Some(Ok((status, what, stderr))) => {
                let err = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
                return if status.success() {
                    Ok(())
                } else {
                    Err(ZfsError::Failed(format!("{what}: {status}: {}", err.trim())))
                };
            }
            Some(Err((e, stderr))) => {
                if let Some(h) = stderr {
                    let _ = h.join();
                }
                return Err(e.into());
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

struct Slot {
    slots: Arc<Mutex<HashSet<(String, String)>>>,
    key: (String, String),
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.slots.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.key);
    }
}

struct ClientCounterGuard {
    map: Arc<Mutex<BTreeMap<String, usize>>>,
    client: String,
}

impl Drop for ClientCounterGuard {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.client) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.client);
            }
        }
    }
}

fn try_acquire_client_counter(
    map: &Arc<Mutex<BTreeMap<String, usize>>>,
    client: &str,
    limit: usize,
) -> Option<ClientCounterGuard> {
    let mut counts = map.lock().unwrap_or_else(|e| e.into_inner());
    let cur = counts.get(client).copied().unwrap_or(0);
    if cur >= limit {
        return None;
    }
    counts.insert(client.to_string(), cur + 1);
    Some(ClientCounterGuard { map: map.clone(), client: client.to_string() })
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let workers = std::mem::take(self.rebase_workers.get_mut().unwrap_or_else(|e| e.into_inner()));
        for h in workers {
            let _ = h.join();
        }
    }
}

impl Server {
    pub fn new(
        cfg: ServerConfig,
        zfs: Arc<dyn Zfs>,
        server_seed: Ed25519Seed,
        client_keys: BTreeMap<String, ClientKeys>,
    ) -> Arc<Server> {
        Self::new_with_limits(
            cfg,
            zfs,
            server_seed,
            client_keys,
            MAX_PREAUTH_IPC_CONNS,
            MAX_AUTH_IPC_CONNS,
            MAX_CONNS_PER_CLIENT,
            REBASE_SYNC_WAIT,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_limits(
        cfg: ServerConfig,
        zfs: Arc<dyn Zfs>,
        server_seed: Ed25519Seed,
        client_keys: BTreeMap<String, ClientKeys>,
        max_preauth_conns: usize,
        max_auth_conns: usize,
        max_conns_per_client: usize,
        rebase_sync_wait: Duration,
    ) -> Arc<Server> {
        let mount = MountClient::for_config(&cfg, &*zfs);
        if let Err(e) = sweep_clones(&*zfs, &mount, &cfg.clones_root(), CloneOwner::Zfsd) {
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
            slots: Arc::new(Mutex::new(HashSet::new())),
            auth: Mutex::new(AuthStore::new(Instant::now())),
            ephemeral_sessions: Arc::new(Mutex::new(HashMap::new())),
            next_conn_id: AtomicU64::new(1),
            preauth_sem: ConnSemaphore::new(max_preauth_conns),
            auth_sem: ConnSemaphore::new(max_auth_conns),
            max_conns_per_client: max_conns_per_client.max(1),
            client_conns: Arc::new(Mutex::new(BTreeMap::new())),
            rebase_sem: ConnSemaphore::new(MAX_REBASE_COPY_WORKERS),
            client_rebase_workers: Arc::new(Mutex::new(BTreeMap::new())),
            rebase_sync_wait,
            rebase_workers: Mutex::new(Vec::new()),
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    fn revoke_restore_tokens(&self, client: &str) -> usize {
        let to_abort: Vec<Arc<EphemeralSessionHandle>> = {
            let mut auth = self.auth.lock().unwrap_or_else(|e| e.into_inner());
            let new_epoch = auth.revoke_restore_tokens(client);
            let mut sessions = self.ephemeral_sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut matched = Vec::new();
            sessions.retain(|_, handle| {
                if handle.client == client && handle.epoch < new_epoch {
                    handle.revoked.store(true, Ordering::Release);
                    matched.push(Arc::clone(handle));
                    false
                } else {
                    true
                }
            });
            matched
        };
        let terminated = to_abort.len();
        for handle in to_abort {
            handle.abort();
        }
        terminated
    }

    fn acquire(&self, client: &str, source: &str) -> Option<Slot> {
        let key = (client.to_string(), source.to_string());
        let mut s = self.slots.lock().unwrap();
        if s.contains(&key) || s.len() >= self.cfg.max_sessions {
            return None;
        }
        let per_client_cap =
            if self.client_keys.len() > 1 { (self.cfg.max_sessions / 2).max(1) } else { self.cfg.max_sessions };
        if s.iter().filter(|(c, _)| c == client).count() >= per_client_cap {
            return None;
        }
        s.insert(key.clone());
        Some(Slot { slots: self.slots.clone(), key })
    }

    fn register_rebase_worker(&self, handle: JoinHandle<()>) {
        let mut finished = Vec::new();
        {
            let mut workers = self.rebase_workers.lock().unwrap();
            let mut i = 0;
            while i < workers.len() {
                if workers[i].is_finished() {
                    finished.push(workers.swap_remove(i));
                } else {
                    i += 1;
                }
            }
            workers.push(handle);
        }
        for h in finished {
            let _ = h.join();
        }
    }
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
        let Some(preauth_permit) = srv.preauth_sem.try_acquire() else {
            log::warn!("zfsd pre-auth IPC connection cap ({}) reached; dropping connection", srv.preauth_sem.max());
            drop(sock);
            continue;
        };
        let srv = srv.clone();
        if let Err(e) = std::thread::Builder::new().spawn(move || {
            let mut c = Conn::new_with_permit(srv, sock, Some(preauth_permit));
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
                    let terminated = srv.revoke_restore_tokens(&client);
                    log::info!(
                        "revoked ephemeral restore tokens for {client} (terminated {terminated} active ephemeral session(s))"
                    );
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
    cp_ack_tx: Option<SyncSender<()>>,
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
        let (cp_ack_tx, cp_ack_rx) = mpsc::sync_channel(1);
        let aborted = Arc::new(AtomicBool::new(false));
        let wait_gen = Arc::new(AtomicU64::new(0));
        let reader =
            CancelPipeReader { pipe_r, wake_r, aborted: aborted.clone(), ctrl_woken: false, frame_deadline: None };
        let wait_gen_t = wait_gen.clone();
        let thread = std::thread::Builder::new()
            .spawn(move || block_writer_thread(dir_fd, store, reader, wait_gen_t, ctrl_rx, cp_tx, cp_ack_rx))?;
        Ok((
            Self {
                aborted,
                wait_gen,
                next_wait_gen: 0,
                ctrl_tx: Some(ctrl_tx),
                wake_w: Some(wake_w),
                cp_rx,
                cp_ack_tx: Some(cp_ack_tx),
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

    fn resume_checkpoint(&self) {
        if let Some(tx) = &self.cp_ack_tx {
            let _ = tx.try_send(());
        }
        self.wake();
    }

    fn join_commit(mut self) -> Result<(), BlockError> {
        // Dropping cp_ack_tx before waiting fails any unacknowledged WriteOp::Checkpoint
        // immediately instead of stalling for BLOCK_PIPE_STALL_TIMEOUT.
        self.cp_ack_tx.take();
        self.wake();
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
        self.cp_ack_tx.take();
        self.ctrl_tx.take();
        self.wake();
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
        self.cp_ack_tx.take();
        self.ctrl_tx.take();
        self.wake();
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

fn poll_stall_timeout(
    wait_gen: &AtomicU64,
    stall: &mut Option<(u64, Instant)>,
) -> Result<Option<Timespec>, BlockError> {
    let wg = wait_gen.load(Ordering::Acquire);
    if wg == 0 {
        *stall = None;
        return Ok(None);
    }
    let start = match *stall {
        Some((g, t)) if g == wg => t,
        _ => {
            let t = Instant::now();
            *stall = Some((wg, t));
            t
        }
    };
    let Some(rem) = BLOCK_PIPE_STALL_TIMEOUT.checked_sub(start.elapsed()) else {
        return Err(BlockError { code: ErrorCode::Validation, message: "block write pipe stalled".into() });
    };
    if rem.is_zero() {
        return Err(BlockError { code: ErrorCode::Validation, message: "block write pipe stalled".into() });
    }
    Ok(Some(duration_to_timespec(rem)))
}

fn block_writer_thread(
    _dir_fd: OwnedFd,
    mut store: BlockStore,
    mut reader: CancelPipeReader,
    wait_gen: Arc<AtomicU64>,
    ctrl_rx: Receiver<HashRangeCtrl>,
    cp_tx: SyncSender<(u64, Result<(), BlockError>)>,
    cp_ack_rx: Receiver<()>,
) -> Result<(), BlockError> {
    let res = block_writer_loop(&mut store, &mut reader, &wait_gen, &ctrl_rx, &cp_tx, &cp_ack_rx);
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
    cp_ack_rx: &Receiver<()>,
) -> Result<(), BlockError> {
    const ZERO_TS: Timespec = Timespec { tv_sec: 0, tv_nsec: 0 };
    let mut stall: Option<(u64, Instant)> = None;
    let mut paused_for_checkpoint = false;
    loop {
        if reader.aborted.load(Ordering::Acquire) {
            return Err(BlockError { code: ErrorCode::Validation, message: "block writer aborted".into() });
        }
        if paused_for_checkpoint {
            match cp_ack_rx.try_recv() {
                Ok(()) => {
                    paused_for_checkpoint = false;
                    stall = None;
                    continue;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    if reader.aborted.load(Ordering::Acquire) {
                        return Err(BlockError { code: ErrorCode::Validation, message: "block writer aborted".into() });
                    }
                    return Err(BlockError {
                        code: ErrorCode::Validation,
                        message: "unacknowledged checkpoint".into(),
                    });
                }
            }
            reader.ctrl_woken = false;
            drain_ctrl_requests(store, ctrl_rx)?;
            let timeout = poll_stall_timeout(wait_gen, &mut stall)?;
            let mut fds = [PollFd::new(&reader.wake_r, PollFlags::IN)];
            let ready = loop {
                match rustix::event::poll(&mut fds, timeout.as_ref()) {
                    Ok(n) => break n,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => {
                        return Err(BlockError { code: ErrorCode::Internal, message: format!("poll failed: {e}") });
                    }
                }
            };
            if ready > 0 {
                let wake_revents = fds[0].revents();
                if wake_revents.intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
                    reader.drain_wake();
                    if reader.aborted.load(Ordering::Acquire)
                        || wake_revents.intersects(PollFlags::HUP | PollFlags::ERR)
                    {
                        return Err(BlockError { code: ErrorCode::Validation, message: "block writer aborted".into() });
                    }
                    // Preserve ctrl_woken across a concurrent wake_r drain so any HashRange
                    // queued alongside resume_checkpoint still gets answered if we unpause next.
                    reader.ctrl_woken = true;
                }
            }
            continue;
        }
        // If CancelPipeReader drained a wakeup while finishing a frame, check whether pipe_r has
        // more queued writes before answering ctrl_rx so HashRange sees all prior writes.
        let timeout = if reader.ctrl_woken { Some(ZERO_TS) } else { poll_stall_timeout(wait_gen, &mut stall)? };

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
                        Ok(()) => {
                            // Pause reading pipe_r until Conn::block_checkpoint finishes
                            // take_ckpt_snapshot so pipelined writes cannot mutate data on disk
                            // before the snapshot captures matching hashes.
                            paused_for_checkpoint = true;
                        }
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
            if self.cancelled.load(Ordering::Acquire) {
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
                        || self.cancelled.load(Ordering::Acquire)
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

#[derive(Clone)]
struct BlockCancel {
    cancelled: Arc<AtomicBool>,
    cancel_w: Arc<Mutex<Option<OwnedFd>>>,
}

impl BlockCancel {
    fn new(cancelled: Arc<AtomicBool>, cancel_w: OwnedFd) -> Self {
        Self { cancelled, cancel_w: Arc::new(Mutex::new(Some(cancel_w))) }
    }

    fn trigger(&self) {
        self.cancelled.store(true, Ordering::Release);
        let mut guard = self.cancel_w.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(w) = guard.as_ref() {
            let _ = rustix::io::write(w, &[1u8]);
        }
        // Dropping the sole write-end fd guarantees POLLHUP on cancel_r even if pipe_r stays open.
        guard.take();
    }

    fn close_w(&self) {
        self.cancel_w.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

struct BlockReaderHandle {
    cancel: BlockCancel,
    res_rx: Receiver<Result<(), BlockError>>,
    thread: Option<JoinHandle<BlockStore>>,
}

impl BlockReaderHandle {
    fn spawn(mut store: BlockStore, plan: BlockReadPlan) -> anyhow::Result<(Self, OwnedFd)> {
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
            let res = block_reader_thread(&mut store, plan, writer, &cancel_flag);
            let _ = res_tx.send(res);
            store
        })?;
        Ok((Self { cancel: BlockCancel::new(cancelled, cancel_w), res_rx, thread: Some(thread) }, pipe_r))
    }

    fn cancel_handle(&self) -> BlockCancel {
        self.cancel.clone()
    }

    fn join_finish(mut self) -> (Result<(), BlockError>, Option<BlockStore>) {
        let res = match self.res_rx.recv_timeout(BLOCK_PIPE_STALL_TIMEOUT) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Trigger cancellation so the reader unblocks and drops its BlockStore fds before
                // close_ro_clones unmounts.
                self.cancel.trigger();
                Err(BlockError { code: ErrorCode::Validation, message: "block restore pipe stalled".into() })
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(BlockError { code: ErrorCode::Internal, message: "block reader thread panicked".into() })
            }
        };
        self.cancel.close_w();
        let store = self.thread.take().and_then(|t| t.join().ok());
        (res, store)
    }

    fn abort_and_join(mut self) {
        self.cancel.trigger();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for BlockReaderHandle {
    fn drop(&mut self) {
        self.cancel.trigger();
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
                Some((start, cur_len)) if *start + *cur_len == offset && *cur_len < MAX_BLOCK_SIZE_BYTES => {
                    let take = len.min(MAX_BLOCK_SIZE_BYTES - *cur_len);
                    *cur_len += take;
                    offset += take;
                    len -= take;
                }
                _ => {
                    self.flush_discard()?;
                    let take = len.min(MAX_BLOCK_SIZE_BYTES);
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
    if cancelled.load(Ordering::Acquire) {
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
    store: &mut BlockStore,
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
                let next_g = store.next_l1_data_group(g).map_err(|e| BlockError::from_blockio(&e))?.unwrap_or(n_groups);
                if next_g > g {
                    let start_off = g * gb * bs_u64;
                    let end_off = (next_g * gb * bs_u64).min(logical_size);
                    batcher.push_discard(start_off, end_off - start_off)?;
                    g = next_g;
                    continue;
                }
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
                    emit_l0_run(store, &mut batcher, cancelled, run_start_b, &l0, max_run_blocks)?;
                }
                g += chunk as u64;
            }
        }
        BlockReadPlan::Delta(from_store) => {
            let same_bs = from_store.block_size() == bs && from_store.group_blocks() == store.group_blocks();
            let from_size = from_store.logical_size();
            let from_blocks = from_store.block_count();
            let from_groups = from_store.group_count();
            let from_boundary = (from_size != logical_size && from_blocks > 0).then(|| from_blocks - 1);
            let to_boundary = (from_size != logical_size && n_blocks > 0).then(|| n_blocks - 1);
            let from_boundary_g = from_boundary.map(|b| b / gb);
            let to_boundary_g = to_boundary.map(|b| b / gb);

            let mut g = 0u64;
            while g < n_groups {
                check_cancelled(cancelled)?;
                if same_bs && g < from_groups {
                    // Skip sparse hole spans where both stores are holes (`HASH_ZERO`), clamped to
                    // `from_groups` (grown trailing blocks must emit `Discard`) and resize boundaries.
                    let to_next = store.next_l1_data_group(g).map_err(|e| BlockError::from_blockio(&e))?;
                    let from_next = from_store.next_l1_data_group(g).map_err(|e| BlockError::from_blockio(&e))?;
                    let mut next_g = match (to_next, from_next) {
                        (Some(a), Some(b)) => a.min(b),
                        (Some(a), None) | (None, Some(a)) => a,
                        (None, None) => n_groups,
                    };
                    next_g = next_g.min(from_groups).min(n_groups);
                    if let Some(bg) = from_boundary_g
                        && bg >= g
                    {
                        next_g = next_g.min(bg);
                    }
                    if let Some(bg) = to_boundary_g
                        && bg >= g
                    {
                        next_g = next_g.min(bg);
                    }
                    if next_g >= n_groups {
                        break;
                    }
                    if next_g > g {
                        g = next_g;
                        continue;
                    }
                } else {
                    // Past `from_groups` or with mismatched block geometry, every `HASH_ZERO` group
                    // in `store` must emit `Discard`; jump sparse L1 holes in O(1).
                    let mut next_g =
                        store.next_l1_data_group(g).map_err(|e| BlockError::from_blockio(&e))?.unwrap_or(n_groups);
                    if let Some(bg) = from_boundary_g
                        && bg >= g
                    {
                        next_g = next_g.min(bg);
                    }
                    if let Some(bg) = to_boundary_g
                        && bg >= g
                    {
                        next_g = next_g.min(bg);
                    }
                    if next_g > g {
                        let start_off = g * gb * bs_u64;
                        let end_off = (next_g * gb * bs_u64).min(logical_size);
                        batcher.push_discard(start_off, end_off - start_off)?;
                        g = next_g;
                        continue;
                    }
                }
                let chunk = (n_groups - g).min(256) as u32;
                let s_l1 = store.read_hash_range(1, g, chunk).map_err(|e| BlockError::from_blockio(&e))?;
                let f_l1 = if same_bs {
                    from_store.read_hash_range(1, g, chunk).map_err(|e| BlockError::from_blockio(&e))?
                } else {
                    Vec::new()
                };
                let is_boundary_grp = |grp: u64| {
                    from_boundary.is_some_and(|b| b / gb == grp) || to_boundary.is_some_and(|b| b / gb == grp)
                };
                // Missing `from_store` entries (`None`) represent bytes past `from_size` (or mismatched
                // block_size) and must never collapse to `HASH_ZERO`, or grown trailing zero blocks
                // would omit `Discard` and leave stale client data behind.
                let skip_group =
                    |gi: usize| same_bs && !is_boundary_grp(g + gi as u64) && f_l1.get(gi) == Some(&s_l1[gi]);
                let direct_discard_group = |gi: usize| f_l1.get(gi).is_none() && s_l1[gi] == HASH_ZERO;

                let mut gi = 0usize;
                while gi < s_l1.len() {
                    if skip_group(gi) {
                        gi += 1;
                        continue;
                    }
                    if direct_discard_group(gi) {
                        let start_b = (g + gi as u64) * gb;
                        let end_b = (start_b + gb).min(n_blocks);
                        let start_off = start_b * bs_u64;
                        let end_off = (end_b * bs_u64).min(logical_size);
                        batcher.push_discard(start_off, end_off - start_off)?;
                        gi += 1;
                        continue;
                    }
                    let run_g_start = gi;
                    while gi < s_l1.len() && !skip_group(gi) && !direct_discard_group(gi) {
                        gi += 1;
                    }
                    let run_start_b = (g + run_g_start as u64) * gb;
                    let run_end_b = ((g + gi as u64) * gb).min(n_blocks);
                    let cnt = (run_end_b - run_start_b) as u32;
                    let s_l0 = store.read_hash_range(0, run_start_b, cnt).map_err(|e| BlockError::from_blockio(&e))?;
                    let f_l0 = if same_bs {
                        from_store.read_hash_range(0, run_start_b, cnt).map_err(|e| BlockError::from_blockio(&e))?
                    } else {
                        Vec::new()
                    };
                    let needs_send = |idx: usize| -> bool {
                        let b = run_start_b + idx as u64;
                        let force_send = !same_bs || from_boundary == Some(b) || to_boundary == Some(b);
                        force_send || f_l0.get(idx) != Some(&s_l0[idx])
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
                            let start_off = (run_start_b + z_start as u64) * bs_u64;
                            let end_off = ((run_start_b + bi as u64) * bs_u64).min(logical_size);
                            batcher.push_discard(start_off, end_off - start_off)?;
                        } else {
                            let run_start = bi;
                            let limit = (run_start + max_run_blocks).min(s_l0.len());
                            while bi < limit && needs_send(bi) && s_l0[bi] != HASH_ZERO {
                                bi += 1;
                            }
                            let blk = run_start_b + run_start as u64;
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
                let end_block = start_block + u64::from(count);
                while cur < end_block {
                    check_cancelled(cancelled)?;
                    let cur_g = cur / gb;
                    let next_g =
                        store.next_l1_data_group(cur_g).map_err(|e| BlockError::from_blockio(&e))?.unwrap_or(n_groups);
                    if next_g > cur_g {
                        let skip_end_b = (next_g * gb).min(end_block);
                        let start_off = cur * bs_u64;
                        let end_off = (skip_end_b * bs_u64).min(logical_size);
                        batcher.push_discard(start_off, end_off - start_off)?;
                        cur = skip_end_b;
                        continue;
                    }
                    let take = (end_block - cur).min(RANGES_L0_CHUNK);
                    let l0 = store.read_hash_range(0, cur, take as u32).map_err(|e| BlockError::from_blockio(&e))?;
                    emit_l0_run(store, &mut batcher, cancelled, cur, &l0, max_run_blocks)?;
                    cur += take;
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

enum ReapOutcome {
    Received { target_snap: String },
    Aborted,
    Truncated,
    Rejected(ErrorCode, String),
}

struct DatasetBackup {
    _slot: Slot,
    source: String,
    kind: SourceKind,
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

impl BlockWriteState {
    fn is_idle(&self) -> bool {
        matches!(self, Self::Idle { .. })
    }

    fn spawn(self) -> anyhow::Result<(Self, OwnedFd)> {
        let Self::Idle { dir_fd, store } = self else {
            anyhow::bail!("block write already started");
        };
        let (handle, pipe_w) = BlockWriterHandle::spawn(dir_fd, store)?;
        Ok((Self::Running(handle), pipe_w))
    }

    fn finish(self) -> Result<(), BlockError> {
        match self {
            Self::Idle { dir_fd, mut store } => {
                let r = store
                    .checkpoint()
                    .and_then(|()| store.set_writable(false))
                    .map_err(|e| BlockError::from_blockio(&e));
                drop(store);
                drop(dir_fd);
                r
            }
            Self::Running(writer) => writer.join_commit(),
        }
    }

    fn abort(self, set_readonly: bool) -> Option<BlockError> {
        match self {
            Self::Idle { dir_fd, store } => {
                if set_readonly {
                    let _ = store.set_writable(false);
                }
                drop(store);
                drop(dir_fd);
                None
            }
            Self::Running(writer) => writer.abort_and_join().err(),
        }
    }

    fn wait_checkpoint(&mut self, seq: u64) -> HandleResult<Result<(), Option<BlockError>>> {
        match self {
            Self::Running(w) => Ok(w.wait_checkpoint(seq)),
            Self::Idle { .. } => Err(fatal("block write not started")),
        }
    }

    fn resume_checkpoint(&self) {
        if let Self::Running(w) = self {
            w.resume_checkpoint();
        }
    }

    fn hash_range(&self, level: u8, start_index: u64, count: u32) -> Result<Vec<[u8; 16]>, Option<BlockError>> {
        match self {
            Self::Idle { store, .. } => {
                store.read_hash_range(level, start_index, count).map_err(|e| Some(BlockError::from_blockio(&e)))
            }
            Self::Running(w) => w.hash_range(level, start_index, count),
        }
    }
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
    finalized_parts: BTreeMap<String, String>,
    active_part: Option<ActivePartition>,
}

enum Backup {
    Dataset(DatasetBackup),
    Block(BlockBackup),
    Disk(DiskBackup),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RoCloneKey {
    Block { source: String, snapshot: String },
    DiskPart { source: String, snapshot: String, part: String },
}

enum RestoreJob {
    Zfs(Arc<Mutex<Option<Job>>>),
    Block { handle: BlockReaderHandle, clones: Vec<RoClone>, cached_key: Option<RoCloneKey> },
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
            (PROP_GEN, self.gen_s.as_str()),
            (PROP_TIME, self.time_s.as_str()),
            (PROP_SOURCE, self.source.as_str()),
        ];
        if let Some(i) = &self.interval_s {
            props.push((PROP_INTERVAL, i.as_str()));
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
    ephemeral: Option<EphemeralSessionGuard>,
    preauth_permit: Option<ConnPermit>,
    auth_permit: Option<ConnPermit>,
    client_conn: Option<ClientCounterGuard>,
    backup: Option<Backup>,
    restore: Option<Restore>,
    ro_clones: BTreeMap<RoCloneKey, CachedRoClone>,
    ro_use_seq: u64,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.cleanup();
    }
}

type Reply = Vec<(ZResp, Option<OwnedFd>)>;

enum HandleErr {
    Reply(Reply),
    Revoked,
    Fatal(String),
}

type HandleResult<T = Reply> = Result<T, HandleErr>;

impl From<BlockOpenError> for HandleErr {
    fn from(e: BlockOpenError) -> Self {
        let (code, msg) = match e {
            BlockOpenError::BadRequest(m) => (ErrorCode::BadRequest, m),
            BlockOpenError::Conflict(m) => (ErrorCode::Conflict, m),
            BlockOpenError::NotFound(m) => (ErrorCode::NotFound, m),
            BlockOpenError::Internal(e) => (ErrorCode::Internal, e.to_string()),
        };
        reply_err(code, msg)
    }
}

fn one(r: ZResp) -> HandleResult {
    Ok(vec![(r, None)])
}

fn reply_err(code: ErrorCode, msg: impl Into<String>) -> HandleErr {
    HandleErr::Reply(vec![(ZResp::error(code, msg), None)])
}

fn err(code: ErrorCode, msg: impl Into<String>) -> HandleResult {
    Err(reply_err(code, msg))
}

fn fatal(msg: impl Into<String>) -> HandleErr {
    HandleErr::Fatal(msg.into())
}

enum RebaseWaitState<T> {
    Running,
    Detached,
    Completed { slot: Slot, result: Result<T, BlockOpenError> },
    Panicked,
}

struct RebasePanicGuard<'a, T> {
    shared: &'a (Mutex<RebaseWaitState<T>>, Condvar),
    disarmed: bool,
}

impl<T> Drop for RebasePanicGuard<'_, T> {
    fn drop(&mut self) {
        if !self.disarmed {
            let mut g = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(*g, RebaseWaitState::Running) {
                *g = RebaseWaitState::Panicked;
                self.shared.1.notify_one();
            }
        }
    }
}

impl Conn {
    #[cfg(test)]
    fn new(srv: Arc<Server>, sock: LocalSock) -> Conn {
        Self::new_with_permit(srv, sock, None)
    }

    fn new_with_permit(srv: Arc<Server>, sock: LocalSock, preauth_permit: Option<ConnPermit>) -> Conn {
        let conn_id = srv.next_conn_id.fetch_add(1, Ordering::Relaxed);
        Conn {
            srv,
            sock,
            conn_id,
            tls_signed: false,
            challenged: false,
            auth_attempted: false,
            authed: None,
            ephemeral: None,
            preauth_permit,
            auth_permit: None,
            client_conn: None,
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
            if self.is_ephemeral_revoked() {
                self.abort_restore();
                self.clear_ro_clones();
                anyhow::bail!("restore token revoked");
            }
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
            self.dispatch_received(rcv)?;
            last_activity = Instant::now();
        }
        Ok(())
    }

    fn dispatch_received(&mut self, rcv: Received) -> anyhow::Result<()> {
        let req = ZReq::decode(&rcv.msg)?;
        let was_authed = self.authed.is_some();
        let replies = match self.handle(req, rcv.fds) {
            Ok(r) | Err(HandleErr::Reply(r)) => r,
            Err(HandleErr::Revoked) => {
                let _ = self.send(ZResp::error(ErrorCode::Forbidden, "restore token revoked"), None);
                anyhow::bail!("restore token revoked");
            }
            Err(HandleErr::Fatal(msg)) => {
                let _ = self.send(ZResp::error(ErrorCode::BadRequest, msg.clone()), None);
                anyhow::bail!("protocol violation: {msg}");
            }
        };
        if self.is_ephemeral_revoked() {
            drop(replies);
            self.abort_restore();
            self.clear_ro_clones();
            let resp = if was_authed {
                ZResp::error(ErrorCode::Forbidden, "restore token revoked")
            } else {
                ZResp::Reject { reason: RejectReason::AuthFailed }
            };
            let _ = self.send(resp, None);
            anyhow::bail!("restore token revoked");
        }
        for (resp, fd) in replies {
            self.send(resp, fd)?;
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
        let expired: Vec<RoCloneKey> = self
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

    fn ensure_ro_clone(
        &mut self,
        key: &RoCloneKey,
        resolve_origin: impl FnOnce(&Self) -> HandleResult<String>,
    ) -> HandleResult<&mut CachedRoClone> {
        let now = Instant::now();
        self.ro_use_seq += 1;
        let seq = self.ro_use_seq;
        if self.ro_clones.contains_key(key) {
            let c = self.ro_clones.get_mut(key).unwrap();
            c.last_used = seq;
            c.last_used_at = now;
            return Ok(c);
        }
        let origin_snap = resolve_origin(self)?;
        while self.ro_clones.len() >= MAX_CACHED_CLONES {
            let oldest = self.ro_clones.iter().min_by_key(|(_, c)| c.last_used).map(|(k, _)| k.clone()).unwrap();
            if let Some(evicted) = self.ro_clones.remove(&oldest) {
                drop(evicted.store);
                evicted.clone.close(&*self.srv.zfs, &self.srv.mount);
            }
        }
        let clone = RoClone::create(
            &*self.srv.zfs,
            &self.srv.mount,
            &self.srv.cfg.clones_root(),
            CloneOwner::Zfsd,
            &origin_snap,
        )
        .map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?;
        self.ro_clones.insert(key.clone(), CachedRoClone { clone, store: None, last_used: seq, last_used_at: now });
        Ok(self.ro_clones.get_mut(key).unwrap())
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

    fn reap_dataset_recv(&self, source: &str, mut r: ActiveRecv, abort_if_valid: bool) -> ReapOutcome {
        match r.zval.wait_graceful(GRACEFUL_WAIT) {
            Ok(ZValidateStatus::Ok) if abort_if_valid => {
                r.job.kill();
                let _ = r.job.wait();
                if !r.had_resume {
                    self.abort_fresh_partial(&r.target_ds);
                }
                log::info!("{source}: backup into {} aborted", r.target_snap);
                ReapOutcome::Aborted
            }
            Ok(ZValidateStatus::Ok) => match r.job.wait() {
                Ok(()) => ReapOutcome::Received { target_snap: r.target_snap },
                Err(e) => {
                    log::warn!("{}: receive failed: {e}", r.target_snap);
                    ReapOutcome::Rejected(ErrorCode::Validation, format!("zfs receive failed: {e}"))
                }
            },
            Ok(ZValidateStatus::Invalid(msg)) => {
                let recv_err = if msg.strip_prefix("strata-zvalidate: ").unwrap_or(&msg).starts_with("stdout:") {
                    // `strata-zvalidate` exited on a stdout write error (typically EPIPE because
                    // `zfs receive` exited mid-stream); reap `zfs receive` gracefully to preserve
                    // its stderr instead of masking it as a broken pipe.
                    r.job.wait_graceful(GRACEFUL_WAIT).err()
                } else {
                    r.job.kill();
                    let _ = r.job.wait();
                    None
                };
                if !r.had_resume {
                    self.abort_fresh_partial(&r.target_ds);
                }
                if let Some(e) = recv_err {
                    log::warn!("{}: receive failed: {e}", r.target_snap);
                    return ReapOutcome::Rejected(ErrorCode::Validation, format!("zfs receive failed: {e}"));
                }
                log::warn!("{source}: backup stream into {} rejected: {msg}", r.target_snap);
                ReapOutcome::Rejected(ErrorCode::Validation, msg)
            }
            Ok(ZValidateStatus::Truncated) => {
                // Keep zfs receive -s resume state by letting zfs receive flush and exit cleanly.
                let _ = r.job.wait_graceful(GRACEFUL_WAIT);
                if abort_if_valid {
                    log::info!("{source}: backup into {} interrupted; resume state preserved", r.target_snap);
                } else {
                    log::warn!("{}: stream ended before DRR_END", r.target_snap);
                }
                ReapOutcome::Truncated
            }
            Err(e) => {
                r.job.kill();
                let _ = r.job.wait();
                log::warn!("{source}: reaping validator for {}: {e}", r.target_snap);
                let code = if abort_if_valid { ErrorCode::Validation } else { ErrorCode::Internal };
                ReapOutcome::Rejected(code, format!("validator failed: {e}"))
            }
        }
    }

    /// Aborts any active backup. `explicit` is true for `ZReq::Abort` (destroys `@ckpt-*` and
    /// rolls back committed block/disk members or destroys 0-committed-snapshot ones) and false on
    /// unclean disconnect (preserves `strata:in_progress` and `@ckpt-*` for crash-resume).
    fn abort_backup(&mut self, explicit: bool) -> Option<(ErrorCode, String)> {
        let b = self.backup.take()?;
        match b {
            Backup::Dataset(mut db) => {
                let r = db.recv.take()?;
                match self.reap_dataset_recv(&db.source, r, true) {
                    ReapOutcome::Rejected(code, msg) => Some((code, msg)),
                    ReapOutcome::Truncated | ReapOutcome::Aborted | ReapOutcome::Received { .. } => None,
                }
            }
            Backup::Block(bb) => {
                let writer_err = bb.state.abort(true);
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
                let writer_err = db.active_part.take().and_then(|ap| ap.state.abort(true));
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

    fn clear_active_restore_abort(&self) {
        if let Some(eph) = &self.ephemeral {
            eph.handle.abort_slot.lock().unwrap_or_else(|e| e.into_inner()).restore = None;
        }
    }

    fn is_ephemeral_revoked(&self) -> bool {
        let Some(eph) = &self.ephemeral else {
            return false;
        };
        if eph.handle.revoked.load(Ordering::Acquire) {
            return true;
        }
        let current = self.srv.auth.lock().unwrap_or_else(|e| e.into_inner()).revoke_epoch(&eph.handle.client);
        if current != eph.handle.epoch {
            eph.handle.revoked.store(true, Ordering::Release);
            return true;
        }
        false
    }

    fn check_ephemeral_revoked(&mut self) -> HandleResult<()> {
        if self.is_ephemeral_revoked() {
            self.abort_restore();
            self.clear_ro_clones();
            return Err(HandleErr::Revoked);
        }
        Ok(())
    }

    fn install_restore(&mut self, slot: Slot, job: RestoreJob, pipe_r: OwnedFd) -> HandleResult<OwnedFd> {
        if let Some(eph) = &self.ephemeral {
            let abort = match &job {
                RestoreJob::Zfs(j) => ActiveRestoreAbort::Zfs(Arc::clone(j)),
                RestoreJob::Block { handle, .. } => ActiveRestoreAbort::Block(handle.cancel_handle()),
            };
            let epoch_revoked =
                self.srv.auth.lock().unwrap_or_else(|e| e.into_inner()).revoke_epoch(&eph.handle.client)
                    != eph.handle.epoch;
            let revoked_now = {
                let mut guard = eph.handle.abort_slot.lock().unwrap_or_else(|e| e.into_inner());
                if guard.revoked || epoch_revoked {
                    guard.revoked = true;
                    eph.handle.revoked.store(true, Ordering::Release);
                    true
                } else {
                    guard.restore = Some(abort);
                    false
                }
            };
            if revoked_now {
                // Close pipe_r before abort_restore waits on any restore thread/child.
                drop(pipe_r);
                self.restore = Some(Restore { _slot: slot, job });
                self.abort_restore();
                self.clear_ro_clones();
                return Err(HandleErr::Revoked);
            }
        }
        self.restore = Some(Restore { _slot: slot, job });
        Ok(pipe_r)
    }

    fn abort_restore(&mut self) {
        self.clear_active_restore_abort();
        if let Some(r) = self.restore.take() {
            match r.job {
                RestoreJob::Zfs(job) => {
                    if let Some(mut j) = job.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        j.kill();
                        let _ = j.wait();
                    }
                }
                RestoreJob::Block { handle, clones, .. } => {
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
        self.ephemeral = None;
    }

    fn authed(&self) -> HandleResult<(&str, Role)> {
        self.authed.as_ref().map(|(c, r)| (c.as_str(), *r)).ok_or_else(|| fatal("not authenticated"))
    }

    fn require_read_write(&self) -> HandleResult<String> {
        let (client, role) = self.authed()?;
        if role != Role::ReadWrite {
            return Err(reply_err(ErrorCode::Forbidden, "restore-only credentials cannot modify backups"));
        }
        Ok(client.to_string())
    }

    fn active_block_write_mut(&mut self) -> HandleResult<(&str, &str, &mut BlockWriteState)> {
        match self.backup.as_mut() {
            Some(Backup::Block(bb)) => Ok((bb.source.as_str(), bb.target_ds.as_str(), &mut bb.state)),
            Some(Backup::Disk(db)) => match db.active_part.as_mut() {
                Some(ap) => Ok((db.source.as_str(), ap.part_ds.as_str(), &mut ap.state)),
                None => Err(fatal("no partition selected")),
            },
            _ => Err(fatal("no block or disk backup session")),
        }
    }

    fn handle(&mut self, req: ZReq, fds: Vec<OwnedFd>) -> HandleResult {
        if !fds.is_empty() {
            return Err(fatal("unexpected descriptor"));
        }
        self.check_ephemeral_revoked()?;
        if self.restore.is_none() {
            self.expire_ro_clones(Instant::now());
        }
        match req {
            ZReq::RegisterRestoreToken { .. } | ZReq::RevokeRestoreTokens { .. } => {
                Err(fatal("admin requests are not allowed on zfsd.sock"))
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
                let r = self.restore.take().ok_or_else(|| fatal("no restore running"))?;
                match r.job {
                    RestoreJob::Zfs(job) => {
                        let revoked = self.ephemeral.as_ref().map(|e| e.handle.revoked.clone());
                        let res = wait_zfs_restore(job, revoked.as_deref(), GRACEFUL_WAIT);
                        self.clear_active_restore_abort();
                        if self.is_ephemeral_revoked() {
                            self.clear_ro_clones();
                            return Err(HandleErr::Revoked);
                        }
                        match res {
                            Ok(()) => one(ZResp::Ok),
                            Err(e) => err(ErrorCode::Internal, format!("send failed: {e}")),
                        }
                    }
                    RestoreJob::Block { handle, clones, cached_key } => {
                        let (res, mut store) = handle.join_finish();
                        self.clear_active_restore_abort();
                        if self.is_ephemeral_revoked() {
                            drop(store);
                            self.close_ro_clones(clones);
                            self.clear_ro_clones();
                            return Err(HandleErr::Revoked);
                        }
                        if res.is_ok()
                            && let Some(key) = cached_key
                            && let Some(cached) = self.ro_clones.get_mut(&key)
                        {
                            cached.last_used_at = Instant::now();
                            cached.store = store.take();
                        }
                        // Drop any uncached BlockStore fds strictly before close_ro_clones unmounts.
                        drop(store);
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

    fn sign_tls_server_verify(&mut self, payload: &[u8]) -> HandleResult {
        if self.authed.is_some() || self.tls_signed {
            return Err(fatal("SignTlsServerVerify allowed only once before authentication"));
        }
        if !is_valid_tls13_server_verify(payload) {
            log::warn!("rejected non-TLS-1.3 SignTlsServerVerify payload (len {})", payload.len());
            return Err(fatal("invalid TLS 1.3 server CertificateVerify payload"));
        }
        // Latch before checking budget so an overloaded rejection cannot be retried on the same connection.
        self.tls_signed = true;
        if !self.srv.auth.lock().unwrap().take_op_budget(Instant::now()) {
            return one(ZResp::Reject { reason: RejectReason::Overloaded });
        }
        let sig = self.srv.server_seed.sign(payload);
        one(ZResp::Signed { sig })
    }

    fn challenge(&mut self) -> HandleResult {
        if self.authed.is_some() || self.challenged {
            return Err(fatal("Challenge allowed only once before authentication"));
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
    ) -> HandleResult {
        if self.authed.is_some() || !self.challenged || self.auth_attempted {
            return Err(fatal("VerifyClient must follow Challenge once before authentication"));
        }
        self.auth_attempted = true;
        let now = Instant::now();
        let (nonce, budget_ok, auth_kind) = {
            let mut auth = self.srv.auth.lock().unwrap();
            let nonce = auth.take_challenge(self.conn_id, now);
            let budget_ok = auth.take_op_budget(now);
            let pk = Ed25519PublicKey(pubkey);
            let auth_kind = if valid_name(&client) {
                self.srv.client_keys.get(&client).and_then(|ck| {
                    if ck.read_write.contains(&pk) {
                        Some((Role::ReadWrite, None))
                    } else if ck.recovery.contains(&pk) {
                        Some((Role::RestoreOnly, None))
                    } else if auth.has_restore_token(&client, pk, now) {
                        Some((Role::RestoreOnly, Some(auth.revoke_epoch(&client))))
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            (nonce, budget_ok, auth_kind)
        };
        if version != PROTOCOL_VERSION {
            return one(ZResp::Reject { reason: RejectReason::UnsupportedVersion });
        }
        if !budget_ok {
            return one(ZResp::Reject { reason: RejectReason::Overloaded });
        }
        let Some(nonce) = nonce else {
            log::warn!("client {client:?}: challenge expired or missing");
            return one(ZResp::Reject { reason: RejectReason::AuthFailed });
        };
        let Some((role, ephemeral_epoch)) = auth_kind else {
            log::warn!("client {client:?} failed authentication: unrecognized client or key");
            return one(ZResp::Reject { reason: RejectReason::AuthFailed });
        };
        let pk = Ed25519PublicKey(pubkey);
        let msg = client_auth_message(&self.srv.server_pubkey, &tls_ekm, &nonce);
        if pk.verify(msg.as_slice(), &sig).is_err() {
            log::warn!("client {client} failed authentication: invalid signature");
            return one(ZResp::Reject { reason: RejectReason::AuthFailed });
        }
        let Some(auth_permit) = self.srv.auth_sem.try_acquire() else {
            log::warn!(
                "client {client} rejected: authenticated IPC connection cap ({}) reached",
                self.srv.auth_sem.max()
            );
            return one(ZResp::Reject { reason: RejectReason::Overloaded });
        };
        let Some(client_conn) =
            try_acquire_client_counter(&self.srv.client_conns, &client, self.srv.max_conns_per_client)
        else {
            log::warn!(
                "client {client} rejected: per-client connection cap ({}) reached",
                self.srv.max_conns_per_client
            );
            return one(ZResp::Reject { reason: RejectReason::Overloaded });
        };
        let ephemeral = if let Some(epoch) = ephemeral_epoch {
            let sock_fd = match self.sock.as_fd().try_clone_to_owned() {
                Ok(fd) => fd,
                Err(e) => {
                    log::warn!("client {client} rejected: duplicating IPC socket fd failed: {e}");
                    return one(ZResp::Reject { reason: RejectReason::Internal });
                }
            };
            let handle = Arc::new(EphemeralSessionHandle {
                client: client.clone(),
                epoch,
                revoked: Arc::new(AtomicBool::new(false)),
                sock_fd,
                abort_slot: Mutex::new(EphemeralAbortSlot { revoked: false, restore: None }),
            });
            // Re-check revoke_epoch and register under the same auth lock so a concurrent
            // RevokeRestoreTokens cannot slip between token validation and session registration.
            let registered = {
                let auth = self.srv.auth.lock().unwrap();
                if auth.revoke_epoch(&client) == epoch {
                    self.srv.ephemeral_sessions.lock().unwrap().insert(self.conn_id, Arc::clone(&handle));
                    true
                } else {
                    false
                }
            };
            if !registered {
                log::warn!("client {client} failed authentication: restore token revoked during handshake");
                return one(ZResp::Reject { reason: RejectReason::AuthFailed });
            }
            Some(EphemeralSessionGuard { sessions: self.srv.ephemeral_sessions.clone(), conn_id: self.conn_id, handle })
        } else {
            None
        };
        // Release the pre-auth permit before replying so netd can admit a new handshake immediately.
        self.preauth_permit = None;
        self.auth_permit = Some(auth_permit);
        self.client_conn = Some(client_conn);
        self.ephemeral = ephemeral;
        log::info!("client {client} authenticated ({role:?})");
        self.authed = Some((client, role));
        one(ZResp::Authenticated { version: PROTOCOL_VERSION, role })
    }

    fn locate(&self, source: &str) -> HandleResult<LocatedSource> {
        let (client, _) = self.authed()?;
        if !valid_name(source) {
            return Err(fatal(format!("invalid source name {source:?}")));
        }
        let client_ds = self.srv.cfg.client_ds(client);
        let client_blk = self.srv.cfg.client_blk(client);
        match locate_source(&*self.srv.zfs, &client_ds, &client_blk, source) {
            Ok(LocatedSource::Collision { .. }) => {
                Err(reply_err(ErrorCode::Conflict, format!("source {source} exists under both ds/ and blk/")))
            }
            Ok(loc) => Ok(loc),
            Err(e) => Err(reply_err(ErrorCode::Internal, e.to_string())),
        }
    }

    fn acquire_slot(&self, source: &str) -> HandleResult<Slot> {
        let (client, _) = self.authed()?;
        if !valid_name(source) {
            return Err(fatal(format!("invalid source name {source:?}")));
        }
        let Some(slot) = self.srv.acquire(client, source) else {
            return Err(HandleErr::Reply(vec![(ZResp::Busy { retry_after_ms: BUSY_RETRY_MS }, None)]));
        };
        Ok(slot)
    }

    fn acquire_and_locate(&self, source: &str) -> HandleResult<(Slot, LocatedSource)> {
        let slot = self.acquire_slot(source)?;
        let loc = self.locate(source)?;
        Ok((slot, loc))
    }

    fn list_sources(&mut self) -> HandleResult {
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
        for src in sources {
            let parent = match src.tree {
                SourceTree::Dataset => &ds_parent,
                SourceTree::Block => &blk_parent,
            };
            let set = match SourceSet::load_from_members(zfs, parent, &src.name, src.members) {
                Ok(s) => s,
                Err(e) => return err(ErrorCode::Internal, e.to_string()),
            };
            if set.members.is_empty() {
                continue;
            }
            out.push((
                ZResp::Source(SourceInfo {
                    kind: src.kind,
                    snapshots: set.snaps.len() as u32,
                    newest: set.head().map(|(_, s)| snapshot_info(s)),
                    name: src.name,
                }),
                None,
            ));
        }
        out.push((ZResp::ListEnd, None));
        Ok(out)
    }

    fn list_snapshots(&mut self, source: &str) -> HandleResult {
        let _ = self.authed()?;
        if self.restore.is_none() {
            self.clear_ro_clones();
        }
        let set = match self.locate(source)? {
            LocatedSource::Dataset(s, _) | LocatedSource::Block(s) | LocatedSource::Disk(s) => s,
            LocatedSource::None => return err(ErrorCode::NotFound, format!("no source {source}")),
            LocatedSource::Collision { .. } => unreachable!(),
        };
        let mut out: Reply = set.snaps.iter().map(|(_, s)| (ZResp::Snapshot(snapshot_info(s)), None)).collect();
        out.push((ZResp::ListEnd, None));
        Ok(out)
    }

    fn check_block_head(&self, source: &str) -> HandleResult {
        let client = self.authed()?.0.to_string();
        match self.locate(source)? {
            LocatedSource::None => one(ZResp::BlockHead { server_gen: 0, head: None, in_progress: false }),
            LocatedSource::Dataset(_, _) => err(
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

    fn ready_dataset(&mut self, preloaded: Option<SourceSet>) -> HandleResult {
        let client = self.authed()?.0.to_string();
        let client_ds = self.srv.cfg.client_ds(&client);
        let Some(Backup::Dataset(b)) = self.backup.as_mut() else {
            return Err(fatal("no dataset backup session"));
        };
        let zfs = &*self.srv.zfs;
        let loaded = (|| -> anyhow::Result<_> {
            let set = match preloaded {
                Some(s) => s,
                None => SourceSet::load(zfs, &client_ds, &b.source)?,
            };
            let server_gen = set.generation();
            if server_gen.checked_add(1).is_none() {
                anyhow::bail!("{client_ds}/{}: generation overflow", b.source);
            }
            let rebase_pending = finalize_rebase_of(zfs, &set)?;
            let resume = set.resume(zfs)?;
            Ok((rebase_pending, set, server_gen, resume))
        })();
        let (rebase_pending, set, server_gen, resume) = match loaded {
            Ok(x) => x,
            Err(e) => {
                self.backup = None;
                return err(ErrorCode::Internal, e.to_string());
            }
        };
        if let Err(e) = finalize_head(zfs, &set, false, None) {
            log::warn!("{client_ds}/{}: repairing holds: {e}", b.source);
        }
        let head = set.head();
        // While a rebase is pending, report `head: None` so the client performs one full send
        // into the new independent sibling `<source>.g<N>`.
        let shown = if rebase_pending { None } else { head };
        b.generation = server_gen;
        b.base_guid = shown.map_or(0, |(_, s)| s.guid);
        b.rebase_pending = rebase_pending;
        b.head_ds = head.map(|(ds, _)| ds.clone());
        b.resume = resume;
        one(ZResp::Ready {
            server_gen,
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
    ) -> HandleResult {
        let client = self.require_read_write()?;
        if self.backup.is_some() || self.restore.is_some() {
            return Err(fatal("a session is already open"));
        }
        // Release any connection-cached RO clones so snapshots can prune freely on commit.
        self.clear_ro_clones();

        let (slot, loc) = self.acquire_and_locate(&source)?;
        if kind == SourceKind::Block {
            if raw {
                return err(ErrorCode::BadRequest, "raw streams are not valid for block sources");
            }
            let Some(geom) = geometry else {
                return err(ErrorCode::BadRequest, "block backup requires geometry");
            };
            if let Err(e) = validate_block_geometry(geom.size_bytes, geom.block_size) {
                return err(ErrorCode::BadRequest, e.to_string());
            }
            let preloaded = match loc {
                LocatedSource::Block(set) => Some(set),
                LocatedSource::None => None,
                LocatedSource::Dataset(_, _) => {
                    return err(
                        ErrorCode::Conflict,
                        format!("source {source} already exists as a dataset source; names must be disjoint"),
                    );
                }
                LocatedSource::Disk(_) => {
                    return err(
                        ErrorCode::Conflict,
                        format!("source {source} already exists as a disk source; cannot back up as Block"),
                    );
                }
                LocatedSource::Collision { .. } => unreachable!(),
            };
            fault::point("zfsd.begin");
            return self.open_block_backup_session(&client, source, geom, slot, preloaded);
        }

        if kind == SourceKind::Disk {
            if raw {
                return err(ErrorCode::BadRequest, "raw streams are not valid for disk sources");
            }
            if geometry.is_some() {
                return err(ErrorCode::BadRequest, "disk backup must not specify top-level geometry");
            }
            let preloaded = match loc {
                LocatedSource::Disk(set) => Some(set),
                LocatedSource::None => None,
                LocatedSource::Dataset(_, _) => {
                    return err(
                        ErrorCode::Conflict,
                        format!("source {source} already exists as a dataset source; names must be disjoint"),
                    );
                }
                LocatedSource::Block(_) => {
                    return err(
                        ErrorCode::Conflict,
                        format!("source {source} already exists as a block source; cannot back up as Disk"),
                    );
                }
                LocatedSource::Collision { .. } => unreachable!(),
            };
            fault::point("zfsd.begin");
            return self.open_disk_backup_session(&client, source, slot, preloaded);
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
        let preloaded = match loc {
            LocatedSource::Dataset(set, t) => {
                if !kind_matches(kind, t) {
                    return err(ErrorCode::Conflict, format!("source {source} is stored as a {t:?}, not a {kind:?}"));
                }
                Some(set)
            }
            LocatedSource::None => {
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
                Some(SourceSet { client_ds, source: source.clone(), members: Vec::new(), snaps: Vec::new() })
            }
            LocatedSource::Block(_) | LocatedSource::Disk(_) | LocatedSource::Collision { .. } => unreachable!(),
        };
        fault::point("zfsd.begin");
        self.backup = Some(Backup::Dataset(DatasetBackup {
            _slot: slot,
            source,
            kind,
            raw,
            generation: 0,
            base_guid: 0,
            rebase_pending: false,
            head_ds: None,
            resume: None,
            recv: None,
        }));
        self.ready_dataset(preloaded)
    }

    fn run_rebase_materialize<T: Send + 'static>(
        &self,
        client: &str,
        source: &str,
        slot: Slot,
        work: impl FnOnce(&dyn Zfs, &MountClient, &ServerConfig, &AtomicBool) -> Result<T, BlockOpenError> + Send + 'static,
    ) -> HandleResult<(Slot, T)> {
        if self.srv.shutdown.load(Ordering::Acquire) {
            return Err(reply_err(ErrorCode::Internal, "server shutting down"));
        }
        let Some(client_rebase_guard) =
            try_acquire_client_counter(&self.srv.client_rebase_workers, client, MAX_REBASE_WORKERS_PER_CLIENT)
        else {
            return Err(HandleErr::Reply(vec![(ZResp::Busy { retry_after_ms: BUSY_RETRY_MS }, None)]));
        };
        let Some(worker_permit) = self.srv.rebase_sem.try_acquire() else {
            return Err(HandleErr::Reply(vec![(ZResp::Busy { retry_after_ms: BUSY_RETRY_MS }, None)]));
        };
        let shared = Arc::new((Mutex::new(RebaseWaitState::<T>::Running), Condvar::new()));
        let shared_w = shared.clone();
        let zfs = self.srv.zfs.clone();
        let mount = self.srv.mount.clone();
        let cfg = self.srv.cfg.clone();
        let shutdown = self.srv.shutdown.clone();
        let client_s = client.to_string();
        let source_s = source.to_string();

        let handle = std::thread::Builder::new()
            .spawn(move || {
                let mut client_rebase_guard = Some(client_rebase_guard);
                let mut worker_permit = Some(worker_permit);
                let mut panic_guard = RebasePanicGuard { shared: &shared_w, disarmed: false };
                let res = work(&*zfs, &mount, &cfg, &shutdown);
                // Release permits once materialization work finishes so callers woken on
                // Completed (or retrying after Detached slot release) never observe a stale permit.
                drop(client_rebase_guard.take());
                drop(worker_permit.take());
                let mut g = shared_w.0.lock().unwrap_or_else(|e| e.into_inner());
                panic_guard.disarmed = true;
                match *g {
                    RebaseWaitState::Running => {
                        *g = RebaseWaitState::Completed { slot, result: res };
                        shared_w.1.notify_one();
                    }
                    RebaseWaitState::Detached => {
                        drop(g);
                        if let Err(ref e) = res {
                            log::warn!("{client_s}/{source_s}: background rebase materialization failed: {e}");
                        }
                        // Drop opened store/dir_fd strictly before `slot` so the next BeginBackup
                        // can unmount and roll back to `@ckpt-0` without EBUSY.
                        drop(res);
                        drop(slot);
                    }
                    RebaseWaitState::Completed { .. } | RebaseWaitState::Panicked => unreachable!(),
                }
            })
            .map_err(|e| reply_err(ErrorCode::Internal, format!("spawning rebase worker: {e}")))?;
        self.srv.register_rebase_worker(handle);

        let deadline = Instant::now() + self.srv.rebase_sync_wait;
        let mut g = shared.0.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match std::mem::replace(&mut *g, RebaseWaitState::Running) {
                RebaseWaitState::Completed { slot, result } => {
                    drop(g);
                    return result.map(|opened| (slot, opened)).map_err(HandleErr::from);
                }
                RebaseWaitState::Panicked => {
                    return Err(reply_err(ErrorCode::Internal, "rebase worker panicked"));
                }
                RebaseWaitState::Running => {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        *g = RebaseWaitState::Detached;
                        drop(g);
                        return Err(HandleErr::Reply(vec![(ZResp::Busy { retry_after_ms: BUSY_RETRY_MS }, None)]));
                    }
                    let (next_g, _) = shared.1.wait_timeout(g, rem).unwrap_or_else(|e| e.into_inner());
                    g = next_g;
                }
                RebaseWaitState::Detached => unreachable!(),
            }
        }
    }

    fn open_block_backup_session(
        &mut self,
        client: &str,
        source: String,
        geom: BlockGeometry,
        slot: Slot,
        preloaded: Option<SourceSet>,
    ) -> HandleResult {
        let (slot, opened) = match try_open_block_write(
            &*self.srv.zfs,
            &self.srv.mount,
            &self.srv.cfg,
            client,
            &source,
            geom,
            preloaded,
            Some(&self.srv.shutdown),
        )? {
            BlockWriteOpen::Opened(opened) => (slot, opened),
            BlockWriteOpen::NeedsRebase(pending) => {
                let (slot, mut opened) =
                    self.run_rebase_materialize(client, &source, slot, move |zfs, mount, cfg, cancel| {
                        pending.materialize(zfs, mount, cfg, Some(cancel))
                    })?;
                finish_rebased_block_resize(&mut opened, geom.size_bytes)?;
                (slot, opened)
            }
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

    fn open_disk_backup_session(
        &mut self,
        client: &str,
        source: String,
        slot: Slot,
        preloaded: Option<SourceSet>,
    ) -> HandleResult {
        let (slot, opened) =
            match try_open_disk_write(&*self.srv.zfs, &self.srv.mount, &self.srv.cfg, client, &source, preloaded)? {
                DiskWriteOpen::Opened(opened) => (slot, opened),
                DiskWriteOpen::NeedsRebase(pending) => {
                    self.run_rebase_materialize(client, &source, slot, move |zfs, mount, cfg, cancel| {
                        pending.materialize(zfs, mount, cfg, Some(cancel))
                    })?
                }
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
            finalized_parts: BTreeMap::new(),
            active_part: None,
        }));
        one(reply)
    }

    fn finish_active_partition(ap: ActivePartition) -> Result<(String, String), BlockError> {
        ap.state.finish().map(|()| (ap.part, ap.part_ds))
    }

    fn put_disk_layout_chunk(&mut self, data: Vec<u8>, final_chunk: bool) -> HandleResult {
        self.require_read_write()?;
        let Some(Backup::Disk(db)) = self.backup.as_mut() else {
            return Err(fatal("no disk backup session"));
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

    fn select_partition(&mut self, part: String, geometry: BlockGeometry) -> HandleResult {
        let client = self.require_read_write()?;
        // Finish any previously selected partition first (netd already wrote WriteOp::Finish and
        // closed the prior pipe before forwarding SelectPartition).
        let prev = match self.backup.as_mut() {
            Some(Backup::Disk(db)) => db.active_part.take(),
            _ => return Err(fatal("no disk backup session")),
        };
        if let Some(prev_ap) = prev {
            let (prev_part, prev_ds) = match Self::finish_active_partition(prev_ap) {
                Ok(v) => v,
                Err(be) => return self.abort_failed_block_writer(Some(be)),
            };
            let prev_ckpt = match take_ckpt_snapshot(&*self.srv.zfs, &prev_ds) {
                Ok(s) => s,
                Err(e) => {
                    return self.abort_failed_block_writer(Some(BlockError {
                        code: ErrorCode::Internal,
                        message: format!("taking checkpoint snapshot on {prev_ds}: {e}"),
                    }));
                }
            };
            let Some(Backup::Disk(db)) = self.backup.as_mut() else { unreachable!() };
            db.finalized_parts.insert(prev_part, prev_ckpt);
        }

        if !valid_name(&part) {
            return err(ErrorCode::BadRequest, format!("invalid partition name {part:?}"));
        }
        if let Err(e) = validate_block_geometry(geometry.size_bytes, geometry.block_size) {
            return err(ErrorCode::BadRequest, e.to_string());
        }
        let (source, target_ds, resumed_in_progress, rebase_pending) = {
            let Some(Backup::Disk(db)) = self.backup.as_ref() else { unreachable!() };
            let Some(layout_parts) = db.layout_parts.as_ref() else {
                return err(ErrorCode::BadRequest, "PutDiskLayout must precede SelectPartition");
            };
            if !layout_parts.contains(&part) {
                return err(ErrorCode::BadRequest, format!("partition {part:?} is not in uploaded disk layout"));
            }
            if db.finalized_parts.contains_key(&part) {
                return err(ErrorCode::BadRequest, format!("partition {part:?} was already finalized in this session"));
            }
            (db.source.clone(), db.target_ds.clone(), db.resumed_in_progress, db.rebase_pending)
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
            rebase_pending,
            Some(&self.srv.shutdown),
        ) {
            Ok(v) => v,
            Err(BlockOpenError::Internal(e)) => {
                return self
                    .abort_failed_block_writer(Some(BlockError { code: ErrorCode::Internal, message: e.to_string() }));
            }
            Err(e) => return Err(e.into()),
        };
        let part_ds = format!("{target_ds}/{part}");
        let Some(Backup::Disk(db)) = self.backup.as_mut() else { unreachable!() };
        db.active_part = Some(ActivePartition { part, part_ds, state: BlockWriteState::Idle { dir_fd, store } });
        one(ZResp::PartitionReady { in_progress })
    }

    fn abort_failed_block_writer(&mut self, opt_err: Option<BlockError>) -> HandleResult {
        let join_err = match self.backup.take() {
            Some(Backup::Block(bb)) => {
                let err = bb.state.abort(false);
                self.cleanup_failed_block_backup(&bb.target_ds);
                err
            }
            Some(Backup::Disk(mut db)) => {
                let err = db.active_part.take().and_then(|ap| ap.state.abort(false));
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
        set: &SourceSet,
        target_snap: &str,
        snap_name: String,
        mount: Option<&MountClient>,
        is_disk: bool,
    ) -> HandleResult {
        let zfs = &*self.srv.zfs;
        let mut member_children = if is_disk {
            match load_member_children(zfs, set) {
                Ok(mc) => Some(mc),
                Err(e) => {
                    log::warn!("{}/{}: loading disk partition snapshots: {e}", set.client_ds, set.source);
                    None
                }
            }
        } else {
            None
        };
        if let Err(e) = finalize_head(zfs, set, is_disk, member_children.as_ref()) {
            log::warn!("{}/{}: holds: {e}", set.client_ds, set.source);
        }
        if mount.is_none() {
            fault::point("zfsd.commit.held");
        }
        match prune(zfs, mount, set, is_disk, member_children.take(), self.srv.cfg.retention(client), now()) {
            Ok(gone) if !gone.is_empty() => {
                log::info!("{}/{}: retention destroyed {}", set.client_ds, set.source, gone.join(" "))
            }
            Ok(_) => {}
            Err(e) => log::warn!("{}/{}: retention: {e}", set.client_ds, set.source),
        }
        if mount.is_none() {
            fault::point("zfsd.commit.pruned");
        }
        log::info!("{target_snap}: committed");
        one(ZResp::Committed { snapshot: snap_name })
    }

    fn discard_resume(&mut self) -> HandleResult {
        let client = self.require_read_write()?;
        match self.backup.as_ref() {
            None => Err(fatal("no backup session")),
            Some(Backup::Dataset(b)) => {
                if b.recv.is_some() {
                    return Err(fatal("receive already started"));
                }
                if let Some((ds, _)) = &b.resume
                    && let Err(e) = self.srv.zfs.receive_abort(ds)
                {
                    self.backup = None;
                    return err(ErrorCode::Internal, e.to_string());
                }
                self.ready_dataset(None)
            }
            Some(Backup::Block(bb)) => {
                if !bb.state.is_idle() {
                    return Err(fatal("block write already started"));
                }
                let Some(Backup::Block(bb)) = self.backup.take() else { unreachable!() };
                // Drop store + dir_fd before rolling back or destroying the dataset.
                bb.state.abort(false);
                if let Err(e) = rollback_block_member(&*self.srv.zfs, &self.srv.mount, &bb.target_ds, true) {
                    return err(ErrorCode::Internal, e.to_string());
                }
                self.open_block_backup_session(&client, bb.source, bb.geom, bb._slot, None)
            }
            Some(Backup::Disk(db)) => {
                if db.layout_parts.is_some() || !db.pending_layout.is_empty() || db.active_part.is_some() {
                    return Err(fatal("disk backup already started"));
                }
                let Some(Backup::Disk(db)) = self.backup.take() else { unreachable!() };
                drop(db.parent_dir_fd);
                if let Err(e) = rollback_disk_member(&*self.srv.zfs, &self.srv.mount, &db.target_ds, true) {
                    return err(ErrorCode::Internal, e.to_string());
                }
                self.open_disk_backup_session(&client, db.source, db._slot, None)
            }
        }
    }

    fn start_receive(&mut self) -> HandleResult {
        let client = self.require_read_write()?;
        let client_ds = self.srv.cfg.client_ds(&client);
        let Some(Backup::Dataset(b)) = self.backup.as_ref() else {
            return Err(fatal("no dataset backup session"));
        };
        if b.recv.is_some() {
            return Err(fatal("receive already started"));
        }
        // Take self.backup before transitioning so any non-fatal error drops the session and
        // stays in sync with netd, which clears its backup state on any non-ReceiveReady reply.
        let Some(Backup::Dataset(mut b)) = self.backup.take() else { unreachable!() };
        let Some(generation) = b.generation.checked_add(1) else {
            return err(ErrorCode::Internal, format!("{client_ds}/{}: generation overflow", b.source));
        };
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
        let expected_objset_type = match b.kind {
            SourceKind::Dataset => Some(DsType::Filesystem),
            SourceKind::Zvol => Some(DsType::Volume),
            SourceKind::Block | SourceKind::Disk => unreachable!("DatasetBackup only holds Dataset or Zvol"),
        };
        let zopts = ZValidateOpts {
            fromguid: expected_fromguid,
            toguid: expected_toguid,
            allow_raw,
            require_raw: false,
            expected_objset_type,
            drop_to_nobody: false,
        };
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

    fn start_block_write(&mut self) -> HandleResult {
        self.require_read_write()?;
        if !self.active_block_write_mut()?.2.is_idle() {
            return Err(fatal("block write already started"));
        }
        match self.backup.take() {
            Some(Backup::Block(bb)) => {
                let (state, pipe_w) = match bb.state.spawn() {
                    Ok(v) => v,
                    Err(e) => {
                        self.cleanup_failed_block_backup(&bb.target_ds);
                        return err(ErrorCode::Internal, format!("starting block writer: {e}"));
                    }
                };
                self.backup = Some(Backup::Block(BlockBackup { state, ..bb }));
                Ok(vec![(ZResp::BlockWriteReady, Some(pipe_w))])
            }
            Some(Backup::Disk(mut db)) => {
                let Some(ap) = db.active_part.take() else { unreachable!() };
                let (state, pipe_w) = match ap.state.spawn() {
                    Ok(v) => v,
                    Err(e) => {
                        drop(db.parent_dir_fd);
                        self.cleanup_failed_disk_backup(&db.target_ds);
                        return err(ErrorCode::Internal, format!("starting block writer: {e}"));
                    }
                };
                db.active_part = Some(ActivePartition { state, ..ap });
                self.backup = Some(Backup::Disk(db));
                Ok(vec![(ZResp::BlockWriteReady, Some(pipe_w))])
            }
            _ => unreachable!(),
        }
    }

    fn block_checkpoint(&mut self, seq: u64) -> HandleResult {
        self.require_read_write()?;
        let (_, target_ds, state) = self.active_block_write_mut()?;
        let target_ds = target_ds.to_string();
        if let Err(opt_err) = state.wait_checkpoint(seq)? {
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
        self.active_block_write_mut()?.2.resume_checkpoint();
        one(ZResp::CheckpointAck { seq })
    }

    fn read_snapshot_hash_range(
        &mut self,
        key: &RoCloneKey,
        resolve_origin: impl FnOnce(&Self) -> HandleResult<String>,
        level: u8,
        start_index: u64,
        count: u32,
    ) -> HandleResult {
        let cached = self.ensure_ro_clone(key, resolve_origin)?;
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
    ) -> HandleResult {
        let _ = self.authed()?;
        if level > 1 {
            return err(ErrorCode::BadRequest, format!("invalid hash level {level}"));
        }
        if count as usize > HASH_CHUNK_MAX {
            return err(ErrorCode::BadRequest, format!("hash count {count} exceeds {HASH_CHUNK_MAX}"));
        }
        if let Some(snap_name) = snapshot {
            if self.backup.is_some() || self.restore.is_some() {
                return Err(fatal("a session is already open"));
            }
            let Some(src) = source else {
                return err(ErrorCode::BadRequest, "snapshot HashRange requires source");
            };
            if !valid_name(&src) {
                return Err(fatal(format!("invalid source name {src:?}")));
            }
            let key = RoCloneKey::Block { source: src.clone(), snapshot: snap_name.clone() };
            return self.read_snapshot_hash_range(
                &key,
                |this| {
                    let loc = this.locate(&src)?;
                    let LocatedSource::Block(set) = loc else {
                        return match loc {
                            LocatedSource::Disk(_) => Err(reply_err(
                                ErrorCode::BadRequest,
                                format!("source {src} is a disk source; use HashPartitionRange"),
                            )),
                            _ => Err(reply_err(ErrorCode::NotFound, format!("no block source {src}"))),
                        };
                    };
                    let Some((member_ds, snap)) = set.find(&snap_name) else {
                        return Err(reply_err(ErrorCode::NotFound, format!("no snapshot {snap_name} of {src}")));
                    };
                    Ok(full(member_ds, &snap.name))
                },
                level,
                start_index,
                count,
            );
        }

        let (active_source, _, state) = match self.active_block_write_mut() {
            Ok(v) => v,
            Err(_) => {
                let msg = if matches!(self.backup, Some(Backup::Disk(_))) {
                    "HashRange during disk backup requires an active partition"
                } else {
                    "HashRange without snapshot requires an active block backup"
                };
                return err(ErrorCode::BadRequest, msg);
            }
        };
        if let Some(ref src) = source
            && src != active_source
        {
            return err(ErrorCode::BadRequest, format!("HashRange source {src} != active backup {active_source}"));
        }
        match state.hash_range(level, start_index, count) {
            Ok(hashes) => one(ZResp::HashChunk { hashes }),
            Err(opt_err) => self.abort_failed_block_writer(opt_err),
        }
    }

    fn commit(&mut self, generation: u64, interval: Option<u64>) -> HandleResult {
        let client = self.require_read_write()?;
        let b = self.backup.take().ok_or_else(|| fatal("no backup session"))?;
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
    ) -> HandleResult {
        let r = b.recv.take().ok_or_else(|| fatal("nothing was received"))?;
        let target = match self.reap_dataset_recv(&b.source, r, false) {
            ReapOutcome::Received { target_snap } => target_snap,
            ReapOutcome::Truncated => {
                return err(ErrorCode::Validation, "send stream rejected: stream ended before its END record");
            }
            ReapOutcome::Rejected(code, msg) => return err(code, msg),
            ReapOutcome::Aborted => unreachable!(),
        };
        fault::point("zfsd.commit.received");
        let client_ds = self.srv.cfg.client_ds(client);
        let Some(next_gen) = b.generation.checked_add(1) else {
            return err(ErrorCode::Internal, format!("{client_ds}/{}: generation overflow", b.source));
        };
        if generation != next_gen {
            log::warn!("{target}: client committed generation {generation}, server assigned {next_gen}");
        }
        let zfs = &*self.srv.zfs;
        let cprops = CommitProps::new(next_gen, now(), &b.source, interval);
        if let Err(e) = zfs.set_props(&target, &cprops.as_pairs()) {
            log::warn!("{target}: setting properties: {e}");
        }
        fault::point("zfsd.commit.props");
        let set =
            SourceSet::load(zfs, &client_ds, &b.source).map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?;
        if let Err(e) = finalize_rebase_of(zfs, &set) {
            log::warn!("{client_ds}/{}: completing the rebase: {e}", b.source);
        }
        let snap = target.split_once('@').map(|x| x.1.to_string()).unwrap_or_default();
        self.finalize_commit(client, &set, &target, snap, None, false)
    }

    fn commit_block(&mut self, client: &str, bb: BlockBackup, generation: u64, interval: Option<u64>) -> HandleResult {
        if let Err(be) = bb.state.finish() {
            self.cleanup_failed_block_backup(&bb.target_ds);
            return err(be.code, be.message);
        }

        let zfs = &*self.srv.zfs;
        let client_blk = self.srv.cfg.client_blk(client);
        let Some(next_gen) = bb.generation.checked_add(1) else {
            self.cleanup_failed_block_backup(&bb.target_ds);
            return err(ErrorCode::Internal, format!("{client_blk}/{}: generation overflow", bb.source));
        };
        if generation != next_gen {
            log::warn!("{}: client committed generation {generation}, server assigned {next_gen}", bb.target_ds);
        }
        // Ensure a tip `@ckpt-*` snapshot exists before clearing `strata:in_progress` so a crash
        // before `zfs.snapshot` always triggers rollback on the next `try_open_block_write`.
        let ckpts = match take_precommit_ckpts(zfs, &[bb.target_ds.as_str()]) {
            Ok(s) => s,
            Err(e) => {
                return err(
                    ErrorCode::Internal,
                    format!("taking pre-commit checkpoint snapshot on {}: {e}", bb.target_ds),
                );
            }
        };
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
        // Destroy all pre-commit and prior @ckpt-* snapshots in one lzc_destroy_snaps call only
        // after the committed snapshot is durable.
        match zfs.destroy_snapshots(&ckpts) {
            Ok(failed) => {
                for (snap, err) in failed {
                    log::warn!("{}: destroying checkpoint snapshot {snap} after commit: {err}", bb.target_ds);
                }
            }
            Err(e) => log::warn!("{}: destroying checkpoint snapshots after commit: {e}", bb.target_ds),
        }
        let set =
            SourceSet::load(zfs, &client_blk, &bb.source).map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?;
        if bb.rebase_pending
            && let Err(e) = finalize_block_rebase_of(zfs, &set)
        {
            log::warn!("{client_blk}/{}: clearing block rebase marker: {e}", bb.source);
        }
        self.finalize_commit(client, &set, &target_snap, snap_name, Some(&self.srv.mount), false)
    }

    fn commit_disk(
        &mut self,
        client: &str,
        mut db: DiskBackup,
        generation: u64,
        interval: Option<u64>,
    ) -> HandleResult {
        let last_part = if let Some(ap) = db.active_part.take() {
            match Self::finish_active_partition(ap) {
                Ok(v) => Some(v),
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
        let last_part_name = last_part.as_ref().map(|(p, _)| p.as_str());
        let missing: Vec<&str> = layout_parts
            .iter()
            .filter(|p| last_part_name != Some(p.as_str()) && !db.finalized_parts.contains_key(p.as_str()))
            .map(String::as_str)
            .collect();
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
        let Some(next_gen) = db.generation.checked_add(1) else {
            self.cleanup_failed_disk_backup(&db.target_ds);
            return err(ErrorCode::Internal, format!("{client_blk}/{}: generation overflow", db.source));
        };
        if generation != next_gen {
            log::warn!("{}: client committed generation {generation}, server assigned {next_gen}", db.target_ds);
        }
        let mut ckpts: Vec<String> = Vec::with_capacity(db.finalized_parts.len() + 4);
        ckpts.extend(db.finalized_parts.into_values());
        // Ensure tip `@ckpt-*` snapshots exist on the final partition and parent in one atomic
        // `zfs.snapshot` TXG before clearing `strata:in_progress`, deferring destruction of any
        // prior `@ckpt-*` snapshots to the post-commit `destroy_snapshots` batch.
        let mut precommit_ds = Vec::with_capacity(2);
        if let Some((_, ref part_ds)) = last_part {
            precommit_ds.push(part_ds.as_str());
        }
        precommit_ds.push(db.target_ds.as_str());
        match take_precommit_ckpts(zfs, &precommit_ds) {
            Ok(snaps) => ckpts.extend(snaps),
            Err(e) => {
                return err(
                    ErrorCode::Internal,
                    format!("taking pre-commit checkpoint snapshots on {}: {e}", precommit_ds.join(", ")),
                );
            }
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
        // Destroy all recorded parent + partition @ckpt-* snapshots in one lzc_destroy_snaps call.
        match zfs.destroy_snapshots(&ckpts) {
            Ok(failed) => {
                for (snap, err) in failed {
                    log::warn!("{}: destroying checkpoint snapshot {snap} after commit: {err}", db.target_ds);
                }
            }
            Err(e) => log::warn!("{}: destroying checkpoint snapshots after commit: {e}", db.target_ds),
        }
        match zfs.children(&db.target_ds) {
            Ok(children) if children.len() > layout_parts.len() => {
                for child in children {
                    if child.rsplit('/').next().is_some_and(|leaf| layout_parts.contains(leaf)) {
                        continue;
                    }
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
            Ok(_) => {}
            Err(e) => log::warn!("{}: listing children after commit: {e}", db.target_ds),
        }
        let set =
            SourceSet::load(zfs, &client_blk, &db.source).map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?;
        if db.rebase_pending
            && let Err(e) = finalize_block_rebase_of(zfs, &set)
        {
            log::warn!("{client_blk}/{}: clearing disk rebase marker: {e}", db.source);
        }
        self.finalize_commit(client, &set, &target_snap, snap_name, Some(&self.srv.mount), true)
    }

    fn rebase(&mut self, source: &str, snapshot: &str) -> HandleResult {
        let client = self.require_read_write()?;
        if self.backup.is_some() || self.restore.is_some() {
            return Err(fatal("a session is already open"));
        }
        self.clear_ro_clones();
        let (_slot, loc) = self.acquire_and_locate(source)?;
        match loc {
            LocatedSource::None => err(ErrorCode::NotFound, format!("no source {source}")),
            LocatedSource::Dataset(set, _) => {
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
            loc @ (LocatedSource::Block(_) | LocatedSource::Disk(_)) => {
                let (set, is_disk) = match loc {
                    LocatedSource::Block(s) => (s, false),
                    LocatedSource::Disk(s) => (s, true),
                    _ => unreachable!(),
                };
                if set.find(snapshot).is_none() {
                    return err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}"));
                }
                match set_block_rebase(&*self.srv.zfs, &self.srv.mount, &set, snapshot, is_disk) {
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

    fn expect_disk_source(source: &str, loc: LocatedSource) -> HandleResult<SourceSet> {
        match loc {
            LocatedSource::Disk(s) => Ok(s),
            LocatedSource::None => Err(reply_err(ErrorCode::NotFound, format!("no source {source}"))),
            LocatedSource::Block(_) | LocatedSource::Dataset(_, _) => {
                Err(reply_err(ErrorCode::BadRequest, format!("{source} is not a disk source")))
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
    ) -> HandleResult<String> {
        let Some((member_ds, snap)) = set.find(snapshot) else {
            return Err(reply_err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}")));
        };
        let part_ds = format!("{member_ds}/{part}");
        let snaps = match self.srv.zfs.snapshots(&part_ds, &[]) {
            Ok(s) => s,
            Err(ZfsError::NotFound(_)) => {
                return Err(reply_err(ErrorCode::NotFound, format!("no partition {part} in {source}@{snapshot}")));
            }
            Err(e) => return Err(reply_err(ErrorCode::Internal, e.to_string())),
        };
        if !snaps.iter().any(|s| s.name == snap.name) {
            return Err(reply_err(ErrorCode::NotFound, format!("partition {part} not present in {source}@{snapshot}")));
        }
        Ok(full(&part_ds, &snap.name))
    }

    fn get_disk_layout(&self, source: &str, snapshot: &str) -> HandleResult {
        let _ = self.authed()?;
        if self.backup.is_some() || self.restore.is_some() {
            return Err(fatal("a session is already open"));
        }
        let loc = self.locate(source)?;
        let set = Self::expect_disk_source(source, loc)?;
        let Some((member_ds, snap)) = set.find(snapshot) else {
            return err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}"));
        };
        let origin = full(member_ds, &snap.name);
        let bytes = {
            let ro = RoCloneGuard::create(
                &*self.srv.zfs,
                &self.srv.mount,
                &self.srv.cfg.clones_root(),
                CloneOwner::Zfsd,
                &origin,
            )
            .map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?;
            match read_layout_at(ro.dir_fd()) {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return err(ErrorCode::NotFound, format!("layout.json missing in {source}@{snapshot}"));
                }
                Err(e) => {
                    return err(ErrorCode::Internal, format!("reading layout.json from {source}@{snapshot}: {e}"));
                }
            }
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
    ) -> HandleResult {
        let _ = self.authed()?;
        if self.backup.is_some() || self.restore.is_some() {
            return Err(fatal("a session is already open"));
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
        if !valid_name(source) {
            return Err(fatal(format!("invalid source name {source:?}")));
        }
        let key =
            RoCloneKey::DiskPart { source: source.to_string(), snapshot: snapshot.to_string(), part: part.to_string() };
        self.read_snapshot_hash_range(
            &key,
            |this| {
                let loc = this.locate(source)?;
                let set = Self::expect_disk_source(source, loc)?;
                this.resolve_disk_part_snap(&set, source, snapshot, part)
            },
            level,
            start_index,
            count,
        )
    }

    fn start_block_restore(&mut self, slot: Slot, origin_to: &str, origin_from: Option<&str>) -> HandleResult {
        // Release any connection-cached HashRange/Ranges RO clones before opening full/delta clones.
        self.clear_ro_clones();
        let (size_bytes, block_size, handle, pipe_r, clones) = {
            let zfs = &*self.srv.zfs;
            let mount = &self.srv.mount;
            let clones_root = self.srv.cfg.clones_root();
            // Declare guards before their BlockStores so stores drop strictly before unmount on error.
            let to_guard = RoCloneGuard::create(zfs, mount, &clones_root, CloneOwner::Zfsd, origin_to)
                .map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?;
            let to_store = BlockStore::open_at(to_guard.dir_fd(), true, None)
                .map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?;
            let from_guard = match origin_from {
                None => None,
                Some(of) => Some(
                    RoCloneGuard::create(zfs, mount, &clones_root, CloneOwner::Zfsd, of)
                        .map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?,
                ),
            };
            let plan = match &from_guard {
                None => BlockReadPlan::Full,
                Some(fg) => BlockReadPlan::Delta(
                    BlockStore::open_at(fg.dir_fd(), true, None)
                        .map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?,
                ),
            };
            let size_bytes = to_store.logical_size();
            let block_size = to_store.block_size();
            let (handle, pipe_r) =
                BlockReaderHandle::spawn(to_store, plan).map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?;
            let mut clones = vec![to_guard.into_inner()];
            if let Some(fg) = from_guard {
                clones.push(fg.into_inner());
            }
            (size_bytes, block_size, handle, pipe_r, clones)
        };
        let pipe_r = self.install_restore(slot, RestoreJob::Block { handle, clones, cached_key: None }, pipe_r)?;
        Ok(vec![(ZResp::BlockRestoreReady { size_bytes, block_size }, Some(pipe_r))])
    }

    fn start_block_ranges(
        &mut self,
        slot: Slot,
        key: RoCloneKey,
        resolve_origin: impl FnOnce(&Self) -> HandleResult<String>,
        ranges: Vec<(u64, u32)>,
    ) -> HandleResult {
        if ranges.len() > BLOCK_RANGES_MAX {
            return err(
                ErrorCode::BadRequest,
                format!("block ranges count {} exceeds {BLOCK_RANGES_MAX}", ranges.len()),
            );
        }
        let mut total_blocks = 0u64;
        for &(_, count) in &ranges {
            let Some(next) = total_blocks.checked_add(u64::from(count)) else {
                return err(ErrorCode::BadRequest, "block ranges total blocks overflow");
            };
            if next > MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS {
                return err(
                    ErrorCode::BadRequest,
                    format!("block ranges total blocks {next} exceeds {MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS}"),
                );
            }
            total_blocks = next;
        }
        let to_store = {
            let cached = self.ensure_ro_clone(&key, resolve_origin)?;
            match cached.store.take() {
                Some(s) => s,
                None => BlockStore::open_at(cached.clone.dir_fd.as_fd(), true, None)
                    .map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?,
            }
        };
        let n_blocks = to_store.block_count();
        for &(start, count) in &ranges {
            let Some(end) = start.checked_add(count as u64) else {
                if let Some(cached) = self.ro_clones.get_mut(&key) {
                    cached.store = Some(to_store);
                }
                return err(ErrorCode::BadRequest, "block range overflow");
            };
            if end > n_blocks {
                if let Some(cached) = self.ro_clones.get_mut(&key) {
                    cached.store = Some(to_store);
                }
                return err(ErrorCode::BadRequest, format!("block range {start}..{end} exceeds {n_blocks} blocks"));
            }
        }
        let size_bytes = to_store.logical_size();
        let block_size = to_store.block_size();
        let (handle, pipe_r) = BlockReaderHandle::spawn(to_store, BlockReadPlan::Ranges(ranges))
            .map_err(|e| reply_err(ErrorCode::Internal, e.to_string()))?;
        let pipe_r = self.install_restore(
            slot,
            RestoreJob::Block { handle, clones: Vec::new(), cached_key: Some(key) },
            pipe_r,
        )?;
        Ok(vec![(ZResp::BlockRestoreReady { size_bytes, block_size }, Some(pipe_r))])
    }

    fn begin_restore(&mut self, source: &str, snapshot: &str, from: Option<&str>) -> HandleResult {
        if self.backup.is_some() || self.restore.is_some() {
            return Err(fatal("a session is already open"));
        }
        let (slot, loc) = self.acquire_and_locate(source)?;
        match loc {
            LocatedSource::None => err(ErrorCode::NotFound, format!("no source {source}")),
            LocatedSource::Dataset(set, _) => {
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
                // Release any connection-cached RO clones before spawning `zfs.send`, where
                // `has_active_pipe_transfer` disables `SO_RCVTIMEO` for the stream duration.
                self.clear_ro_clones();
                let zfs = &*self.srv.zfs;
                // Non-raw backups under an encrypted `<pool>/strata` inherit `encryption` from
                // the server root; only raw-received datasets are their own `encryptionroot`.
                let props = match zfs.get_props(to_ds, &["encryption", "encryptionroot"]) {
                    Ok(props) => props,
                    Err(e) => return err(ErrorCode::Internal, e.to_string()),
                };
                let raw = props[0].as_deref().is_some_and(|e| e != "off") && props[1].as_deref() == Some(to_ds);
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
                let r = self.install_restore(slot, RestoreJob::Zfs(Arc::new(Mutex::new(Some(job)))), r)?;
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

    fn begin_block_ranges(&mut self, source: &str, snapshot: &str, ranges: Vec<(u64, u32)>) -> HandleResult {
        if self.backup.is_some() || self.restore.is_some() {
            return Err(fatal("a session is already open"));
        }
        let slot = self.acquire_slot(source)?;
        let key = RoCloneKey::Block { source: source.to_string(), snapshot: snapshot.to_string() };
        self.start_block_ranges(
            slot,
            key,
            |this| {
                let loc = this.locate(source)?;
                let LocatedSource::Block(set) = loc else {
                    return match loc {
                        LocatedSource::Dataset(_, _) => {
                            Err(reply_err(ErrorCode::BadRequest, format!("{source} is not a block source")))
                        }
                        LocatedSource::Disk(_) => Err(reply_err(
                            ErrorCode::BadRequest,
                            format!("source {source} is a disk source; use BeginPartitionRestore"),
                        )),
                        LocatedSource::None => Err(reply_err(ErrorCode::NotFound, format!("no source {source}"))),
                        _ => unreachable!(),
                    };
                };
                let Some((to_ds, to_snap)) = set.find(snapshot) else {
                    return Err(reply_err(ErrorCode::NotFound, format!("no snapshot {snapshot} of {source}")));
                };
                Ok(full(to_ds, &to_snap.name))
            },
            ranges,
        )
    }

    fn begin_partition_restore(
        &mut self,
        source: &str,
        snapshot: &str,
        part: &str,
        from: Option<&str>,
    ) -> HandleResult {
        let _ = self.authed()?;
        if self.backup.is_some() || self.restore.is_some() {
            return Err(fatal("a session is already open"));
        }
        if !valid_name(part) {
            return err(ErrorCode::BadRequest, format!("invalid partition name {part:?}"));
        }
        let (slot, loc) = self.acquire_and_locate(source)?;
        let set = Self::expect_disk_source(source, loc)?;
        let origin_to = self.resolve_disk_part_snap(&set, source, snapshot, part)?;
        let origin_from = match from {
            None => None,
            Some(f) => Some(self.resolve_disk_part_snap(&set, source, f, part)?),
        };
        self.start_block_restore(slot, &origin_to, origin_from.as_deref())
    }

    fn begin_partition_ranges(
        &mut self,
        source: &str,
        snapshot: &str,
        part: &str,
        ranges: Vec<(u64, u32)>,
    ) -> HandleResult {
        let _ = self.authed()?;
        if self.backup.is_some() || self.restore.is_some() {
            return Err(fatal("a session is already open"));
        }
        if !valid_name(part) {
            return err(ErrorCode::BadRequest, format!("invalid partition name {part:?}"));
        }
        let slot = self.acquire_slot(source)?;
        let key =
            RoCloneKey::DiskPart { source: source.to_string(), snapshot: snapshot.to_string(), part: part.to_string() };
        self.start_block_ranges(
            slot,
            key,
            |this| {
                let loc = this.locate(source)?;
                let set = Self::expect_disk_source(source, loc)?;
                this.resolve_disk_part_snap(&set, source, snapshot, part)
            },
            ranges,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::crypto::TLS13_SERVER_VERIFY_PREFIX;
    use strata_zfs::{Fake, WrappedZfs, ZfsWrap};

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
        let srv = Server::new_with_limits(cfg, z, srv_seed, ckeys, cap, cap, MAX_CONNS_PER_CLIENT, REBASE_SYNC_WAIT);
        (dir, srv, rw_seed, ro_seed)
    }

    fn rpc(sock: &LocalSock, req: &ZReq) -> ZResp {
        sock.send(&req.encode().unwrap(), &[]).unwrap();
        ZResp::decode(&sock.recv().unwrap().unwrap().msg).unwrap()
    }

    fn init_nas_tree(zfs: &dyn Zfs) {
        for ds in ["tank/strata", "tank/strata/_clones", "tank/strata/nas", "tank/strata/nas/ds", "tank/strata/nas/blk"]
        {
            zfs.create(ds, &[]).unwrap();
        }
    }

    fn spawn_conn(srv: &Arc<Server>) -> (LocalSock, JoinHandle<()>) {
        let (a, b) = LocalSock::pair().unwrap();
        let s2 = srv.clone();
        let t = std::thread::spawn(move || {
            let mut c = Conn::new(s2, b);
            let _ = c.run();
            c.cleanup();
        });
        (a, t)
    }

    fn auth_on_sock(sock: &LocalSock, client: &str, seed: &Ed25519Seed) -> ZResp {
        let ZResp::ServerKey { pubkey: spk } = rpc(sock, &ZReq::GetServerKey) else { panic!("ServerKey") };
        let ZResp::Challenge { nonce } = rpc(sock, &ZReq::Challenge) else { panic!("Challenge") };
        let ekm = TlsEkm([0x33; 32]);
        let msg = client_auth_message(&Ed25519PublicKey(spk), &ekm, &nonce);
        let sig = seed.sign(msg.as_slice());
        rpc(
            sock,
            &ZReq::VerifyClient { version: 1, client: client.into(), tls_ekm: ekm, pubkey: seed.public_key().0, sig },
        )
    }

    fn connect_authed(srv: &Arc<Server>, seed: &Ed25519Seed, expected_role: Role) -> (LocalSock, JoinHandle<()>) {
        let (a, t) = spawn_conn(srv);
        assert_eq!(auth_on_sock(&a, "nas", seed), ZResp::Authenticated { version: 1, role: expected_role });
        (a, t)
    }

    #[test]
    fn prefix_lock_and_restore_only_role_enforcement() {
        let (_dir, srv, _rw_seed, ro_seed) = test_server(8);
        let (a, t) = spawn_conn(&srv);
        // Non-TLS-1.3 payload must be rejected by SignTlsServerVerify.
        let r = rpc(&a, &ZReq::SignTlsServerVerify { payload: b"not a tls verify payload".to_vec() });
        assert!(matches!(r, ZResp::Error { code: ErrorCode::BadRequest, .. }), "{r:?}");
        drop(a);
        t.join().unwrap();

        // Valid TLS 1.3 prefix succeeds once, then RestoreOnly key can list but not back up.
        let (a, t) = spawn_conn(&srv);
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
        let dir = tempfile::tempdir().unwrap();
        let z = Arc::new(Fake::open(dir.path().join("zfs")).unwrap());
        z.create_pool("tank").unwrap();
        let rw_seed = Ed25519Seed::generate();
        let srv_seed = Ed25519Seed::generate();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": dir.path().join("server"),
            "clients": { "nas": { "publicKeys": [rw_seed.public_key().encode()] } }
        }))
        .unwrap();
        let ckeys = cfg.client_keys().unwrap();
        // Separate caps: 2 pre-auth slots, 3 authenticated slots.
        let srv = Server::new_with_limits(cfg, z, srv_seed, ckeys, 2, 3, MAX_CONNS_PER_CLIENT, REBASE_SYNC_WAIT);
        let path = dir.path().join("zfsd.sock");
        let listener = LocalListener::bind(&path).unwrap();
        let s2 = srv.clone();
        std::thread::spawn(move || {
            let _ = serve_with_admin(s2, listener, None);
        });

        let c1 = LocalSock::connect(&path).unwrap();
        let c2 = LocalSock::connect(&path).unwrap();
        assert!(matches!(rpc(&c1, &ZReq::GetServerKey), ZResp::ServerKey { .. }));
        assert!(matches!(rpc(&c2, &ZReq::GetServerKey), ZResp::ServerKey { .. }));

        // 3rd concurrent pre-auth connection exceeds preauth cap=2 and is dropped immediately.
        let c3 = LocalSock::connect(&path).unwrap();
        let _ = c3.send(&ZReq::GetServerKey.encode().unwrap(), &[]);
        assert!(matches!(c3.recv(), Ok(None) | Err(_)), "3rd pre-auth connection must be dropped");

        // Authenticating c1 releases its pre-auth permit so a new handshake is admitted while c1 stays open.
        assert_eq!(auth_on_sock(&c1, "nas", &rw_seed), ZResp::Authenticated { version: 1, role: Role::ReadWrite });
        let c4 = LocalSock::connect(&path).unwrap();
        assert_eq!(auth_on_sock(&c4, "nas", &rw_seed), ZResp::Authenticated { version: 1, role: Role::ReadWrite });
        let c5 = LocalSock::connect(&path).unwrap();
        assert_eq!(auth_on_sock(&c5, "nas", &rw_seed), ZResp::Authenticated { version: 1, role: Role::ReadWrite });

        // All 3 auth permits are held while c2 still holds 1 pre-auth permit; a 4th auth attempt
        // still completes pre-auth and is cleanly rejected with RejectReason::Overloaded.
        let c6 = LocalSock::connect(&path).unwrap();
        assert_eq!(auth_on_sock(&c6, "nas", &rw_seed), ZResp::Reject { reason: RejectReason::Overloaded });
        drop((c1, c2, c4, c5, c6));
    }

    #[test]
    fn per_client_connection_cap_isolates_clients_and_releases_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let z = Arc::new(Fake::open(dir.path().join("zfs")).unwrap());
        z.create_pool("tank").unwrap();
        let nas_seed = Ed25519Seed::generate();
        let other_seed = Ed25519Seed::generate();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": dir.path().join("server"),
            "clients": {
                "nas": { "publicKeys": [nas_seed.public_key().encode()] },
                "other": { "publicKeys": [other_seed.public_key().encode()] }
            }
        }))
        .unwrap();
        let ckeys = cfg.client_keys().unwrap();
        let srv = Server::new(cfg, z, Ed25519Seed::generate(), ckeys);

        let mut nas_conns = Vec::with_capacity(MAX_CONNS_PER_CLIENT);
        for _ in 0..MAX_CONNS_PER_CLIENT {
            let (sock, handle) = spawn_conn(&srv);
            assert_eq!(
                auth_on_sock(&sock, "nas", &nas_seed),
                ZResp::Authenticated { version: 1, role: Role::ReadWrite }
            );
            nas_conns.push((sock, handle));
        }

        // 9th concurrent connection for `nas` is rejected with Overloaded.
        let (nas_9, nas_9_t) = spawn_conn(&srv);
        assert_eq!(auth_on_sock(&nas_9, "nas", &nas_seed), ZResp::Reject { reason: RejectReason::Overloaded });
        drop(nas_9);
        nas_9_t.join().unwrap();

        // A second client is completely unaffected while `nas` is saturated.
        let (other_sock, other_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&other_sock, "other", &other_seed),
            ZResp::Authenticated { version: 1, role: Role::ReadWrite }
        );
        assert_eq!(rpc(&other_sock, &ZReq::ListSources), ZResp::ListEnd);

        // Dropping one of `nas`'s 8 connections releases its per-client permit immediately.
        let (dropped_sock, dropped_t) = nas_conns.pop().unwrap();
        drop(dropped_sock);
        dropped_t.join().unwrap();

        let (nas_reopen, nas_reopen_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&nas_reopen, "nas", &nas_seed),
            ZResp::Authenticated { version: 1, role: Role::ReadWrite }
        );
        nas_conns.push((nas_reopen, nas_reopen_t));

        drop(other_sock);
        other_t.join().unwrap();
        for (sock, handle) in nas_conns {
            drop(sock);
            handle.join().unwrap();
        }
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
    fn delta_restore_grown_trailing_zeros_emits_discards() {
        let dir = tempfile::tempdir().unwrap();
        let bs = 4096u32;
        let bs_usize = bs as usize;

        let from_dir = dir.path().join("from");
        let to_dir = dir.path().join("to");
        std::fs::create_dir_all(&from_dir).unwrap();
        std::fs::create_dir_all(&to_dir).unwrap();

        let b0 = vec![0x11u8; bs_usize];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let b1 = vec![0x22u8; bs_usize];
        let h1 = strata_blockio::hash::canonical_hash(&b1);
        let b_hi = vec![0x33u8; bs_usize];
        let h_hi = strata_blockio::hash::canonical_hash(&b_hi);

        // `from_store`: 2 blocks in group 0 (block 0 = 0x11, block 1 = 0x22).
        let mut from_w = BlockStore::open_path(&from_dir, false, Some((2 * u64::from(bs), bs))).unwrap();
        let gb = from_w.group_blocks() as usize;
        from_w.write_extent(0, &b0, &[h0]).unwrap();
        from_w.write_extent(u64::from(bs), &b1, &[h1]).unwrap();
        from_w.checkpoint().unwrap();
        drop(from_w);

        // `to_store`: grows across 3 L1 groups (group 0: [b0, b1, zeros..], group 1: all zero,
        // group 2: [b_hi, b_hi, zero, zero]) so both L0-level and L1-direct trailing zeros are tested.
        let to_blocks = gb * 2 + 4;
        let to_size = (to_blocks * bs_usize) as u64;
        let mut to_w = BlockStore::open_path(&to_dir, false, Some((to_size, bs))).unwrap();
        to_w.write_extent(0, &b0, &[h0]).unwrap();
        to_w.write_extent(u64::from(bs), &b1, &[h1]).unwrap();
        let g2_off = (gb * 2 * bs_usize) as u64;
        to_w.write_extent(g2_off, &[b_hi.as_slice(), b_hi.as_slice()].concat(), &[h_hi, h_hi]).unwrap();
        to_w.checkpoint().unwrap();
        drop(to_w);

        let from_ro = BlockStore::open_path(&from_dir, true, None).unwrap();
        let to_ro = BlockStore::open_path(&to_dir, true, None).unwrap();
        let (handle, pipe_r) = BlockReaderHandle::spawn(to_ro, BlockReadPlan::Delta(from_ro)).unwrap();
        let mut reader = std::fs::File::from(pipe_r);

        // Seed target with `from` data in blocks 0..2 and non-zero 0xFF garbage in all grown blocks;
        // every trailing zero block must be explicitly zeroed by a `ReadOp::Discard`.
        let mut buf = vec![0xFFu8; to_size as usize];
        buf[..bs_usize].copy_from_slice(&b0);
        buf[bs_usize..2 * bs_usize].copy_from_slice(&b1);

        let mut saw_block0_extent = false;
        let mut discard_bytes = 0u64;
        loop {
            match ReadOp::read_from(&mut reader).unwrap().unwrap() {
                ReadOp::Extent { offset, data, .. } => {
                    if offset == 0 {
                        saw_block0_extent = true;
                    }
                    let off = offset as usize;
                    buf[off..off + data.len()].copy_from_slice(&data);
                }
                ReadOp::Discard { offset, len } => {
                    discard_bytes += len;
                    let off = offset as usize;
                    buf[off..off + len as usize].fill(0);
                }
                ReadOp::Done => break,
            }
        }
        drop(reader);
        let (res, returned_store) = handle.join_finish();
        res.unwrap();
        assert!(returned_store.is_some());
        assert!(!saw_block0_extent, "unchanged block 0 inside from_store should be skipped");

        let mut expected = vec![0u8; to_size as usize];
        expected[..bs_usize].copy_from_slice(&b0);
        expected[bs_usize..2 * bs_usize].copy_from_slice(&b1);
        expected[g2_off as usize..g2_off as usize + bs_usize].copy_from_slice(&b_hi);
        expected[g2_off as usize + bs_usize..g2_off as usize + 2 * bs_usize].copy_from_slice(&b_hi);
        assert_eq!(buf, expected, "delta restore must zero all grown trailing zero blocks");
        let expected_zero_blocks = (gb - 2) + gb + 2;
        assert_eq!(discard_bytes, (expected_zero_blocks * bs_usize) as u64);
    }

    #[test]
    fn disk_session_roundtrip_restore_only_and_cross_kind_refusal() {
        let (_dir, srv, rw_seed, ro_seed) = test_server(8);
        init_nas_tree(&*srv.zfs);

        let (rw, rw_t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);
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
        assert!(matches!(
            first,
            ZResp::Source(SourceInfo { ref name, kind: SourceKind::Disk, snapshots: 1, .. }) if name == "sysdisk"
        ));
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
        let (ro, ro_t) = connect_authed(&srv, &ro_seed, Role::RestoreOnly);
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
        assert!(
            srv.zfs.children("tank/strata/_clones").unwrap().is_empty(),
            "GetDiskLayout must tear down its scoped RO clone immediately"
        );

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
        assert_eq!(srv.zfs.children("tank/strata/_clones").unwrap().len(), 1);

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
        assert!(
            srv.zfs.children("tank/strata/_clones").unwrap().is_empty(),
            "BeginPartitionRestore must clear cached RO clones from prior hash queries"
        );

        // Two consecutive BeginPartitionRanges calls (plus an out-of-bounds rejection in between)
        // verify cached RoClone BlockStore take/return reuse without leaking fds on unmount.
        for range in [(0, 1), (1, 1)] {
            ro.send(
                &ZReq::BeginPartitionRanges {
                    source: "sysdisk".into(),
                    snapshot: snap.clone(),
                    part: "p1_esp".into(),
                    ranges: vec![range],
                }
                .encode()
                .unwrap(),
                &[],
            )
            .unwrap();
            let rcv = ro.recv().unwrap().unwrap();
            assert_eq!(
                ZResp::decode(&rcv.msg).unwrap(),
                ZResp::BlockRestoreReady { size_bytes: 8192, block_size: 4096 }
            );
            let mut pipe_r = std::fs::File::from(rcv.fds.into_iter().next().unwrap());
            let expected = if range.0 == 0 {
                ReadOp::Extent { offset: 0, hashes: vec![h1], data: b1.clone() }
            } else {
                ReadOp::Discard { offset: 4096, len: 4096 }
            };
            assert_eq!(ReadOp::read_from(&mut pipe_r).unwrap(), Some(expected));
            assert_eq!(ReadOp::read_from(&mut pipe_r).unwrap(), Some(ReadOp::Done));
            drop(pipe_r);
            assert_eq!(rpc(&ro, &ZReq::RestoreStatus), ZResp::Ok);

            if range.0 == 0 {
                assert!(matches!(
                    rpc(
                        &ro,
                        &ZReq::BeginPartitionRanges {
                            source: "sysdisk".into(),
                            snapshot: snap.clone(),
                            part: "p1_esp".into(),
                            ranges: vec![(0, 99)],
                        },
                    ),
                    ZResp::Error { code: ErrorCode::BadRequest, .. }
                ));
            }
        }

        drop(ro);
        ro_t.join().unwrap();
        assert!(srv.zfs.children("tank/strata/_clones").unwrap().is_empty());
    }

    #[test]
    fn disk_commit_rolls_back_resumed_omitted_partitions() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, srv, rw_seed, _) = test_server(8);
        init_nas_tree(&*srv.zfs);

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
        let (rw, rw_t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);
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
        let (rw, rw_t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);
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
        let (rw, rw_t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);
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

    #[test]
    fn ro_clone_cache_hits_eviction_ttl_and_dataset_restore_clear() {
        use std::io::Read;
        use std::sync::atomic::AtomicUsize;

        struct CountingZfs {
            inner: Fake,
            meta_calls: AtomicUsize,
            clones_at_send: AtomicUsize,
        }

        macro_rules! count_zfs {
            ($( fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty; )*) => {
                $( fn $name(&self $(, $arg: $ty)*) -> $ret {
                    self.meta_calls.fetch_add(1, Ordering::Relaxed);
                    self.inner.$name($($arg),*)
                } )*
            };
        }

        impl ZfsWrap for CountingZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }
            count_zfs! {
                fn exists(&self, ds: &str) -> strata_zfs::Result<bool>;
                fn dataset_type(&self, ds: &str) -> strata_zfs::Result<strata_zfs::DsType>;
                fn children(&self, ds: &str) -> strata_zfs::Result<Vec<String>>;
                fn children_props(&self, ds: &str, props: &[&str]) -> strata_zfs::Result<Vec<(String, Vec<Option<String>>)>>;
                fn snapshots(&self, ds: &str, user_props: &[&str]) -> strata_zfs::Result<Vec<strata_zfs::Snap>>;
                fn get_prop(&self, ds: &str, prop: &str) -> strata_zfs::Result<Option<String>>;
                fn get_props(&self, ds: &str, props: &[&str]) -> strata_zfs::Result<Vec<Option<String>>>;
                fn clone_snapshot(&self, origin_snap: &str, target_ds: &str, props: &[(&str, &str)]) -> strata_zfs::Result<()>;
            }
            fn send(
                &self,
                snap: &str,
                from: Option<&str>,
                flags: SendFlags,
                resume: Option<(u64, u64)>,
                out: OwnedFd,
            ) -> strata_zfs::Result<Job> {
                let n = self.inner.children("tank/strata/_clones").map_or(usize::MAX, |c| c.len());
                self.clones_at_send.store(n, Ordering::Relaxed);
                self.inner.send(snap, from, flags, resume, out)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::open(dir.path().join("zfs")).unwrap();
        fake.create_pool("tank").unwrap();
        let z = Arc::new(WrappedZfs(CountingZfs {
            inner: fake,
            meta_calls: AtomicUsize::new(0),
            clones_at_send: AtomicUsize::new(usize::MAX),
        }));
        init_nas_tree(&*z);

        let seed_store = |ds: &str, b0: u8, b1: u8| {
            let (d0, d1) = (vec![b0; 4096], vec![b1; 4096]);
            let (h0, h1) = (strata_blockio::hash::canonical_hash(&d0), strata_blockio::hash::canonical_hash(&d1));
            let mut st = BlockStore::open_path(&z.dataset_dir(ds).unwrap(), false, Some((8192, 4096))).unwrap();
            st.write_extent(0, &d0, &[h0]).unwrap();
            st.write_extent(4096, &d1, &[h1]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            (h0, h1)
        };

        let snap = server_snapshot_name(1_700_000_000, 1);
        z.create("tank/strata/nas/blk/blk1", &[]).unwrap();
        let (hb0, hb1) = seed_store("tank/strata/nas/blk/blk1", 0x11, 0x22);
        z.snapshot(&[format!("tank/strata/nas/blk/blk1@{snap}")], &[(PROP_GEN, "1"), (PROP_SOURCE, "blk1")]).unwrap();

        z.create("tank/strata/nas/blk/sysdisk", &[(crate::ops::KIND_PROP, crate::ops::KIND_DISK)]).unwrap();
        z.create("tank/strata/nas/blk/sysdisk/p1", &[]).unwrap();
        z.create("tank/strata/nas/blk/sysdisk/p2", &[]).unwrap();
        let (hp10, hp11) = seed_store("tank/strata/nas/blk/sysdisk/p1", 0x33, 0x44);
        let (hp20, _) = seed_store("tank/strata/nas/blk/sysdisk/p2", 0x55, 0x66);
        z.snapshot(
            &[
                format!("tank/strata/nas/blk/sysdisk@{snap}"),
                format!("tank/strata/nas/blk/sysdisk/p1@{snap}"),
                format!("tank/strata/nas/blk/sysdisk/p2@{snap}"),
            ],
            &[(PROP_GEN, "1"), (PROP_SOURCE, "sysdisk")],
        )
        .unwrap();

        z.create("tank/strata/nas/ds/home", &[]).unwrap();
        z.snapshot(&[format!("tank/strata/nas/ds/home@{snap}")], &[(PROP_GEN, "1"), (PROP_SOURCE, "home")]).unwrap();

        let rw_seed = Ed25519Seed::generate();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": dir.path().join("server"),
            "clients": { "nas": { "publicKeys": [rw_seed.public_key().encode()] } }
        }))
        .unwrap();
        let ckeys = cfg.client_keys().unwrap();
        let srv = Server::new(cfg, z.clone(), Ed25519Seed::generate(), ckeys);
        let (_peer, sock) = LocalSock::pair().unwrap();
        let mut conn = Conn::new(srv.clone(), sock);
        conn.authed = Some(("nas".into(), Role::ReadWrite));

        let call = |conn: &mut Conn, req: ZReq| -> (ZResp, Option<OwnedFd>) {
            let mut replies = match conn.handle(req, Vec::new()) {
                Ok(r) | Err(HandleErr::Reply(r)) => r,
                Err(HandleErr::Revoked) => panic!("unexpected revoke"),
                Err(HandleErr::Fatal(m)) => panic!("unexpected fatal: {m}"),
            };
            assert_eq!(replies.len(), 1);
            replies.pop().unwrap()
        };
        let blk_hash = |conn: &mut Conn, start_index: u64| {
            call(
                conn,
                ZReq::HashRange {
                    source: Some("blk1".into()),
                    snapshot: Some(snap.clone()),
                    level: 0,
                    start_index,
                    count: 1,
                },
            )
            .0
        };
        let part_hash = |conn: &mut Conn, part: &str, start_index: u64| {
            call(
                conn,
                ZReq::HashPartitionRange {
                    source: "sysdisk".into(),
                    snapshot: snap.clone(),
                    part: part.into(),
                    level: 0,
                    start_index,
                    count: 1,
                },
            )
            .0
        };
        let drain_ranges = |conn: &mut Conn, fd: OwnedFd| {
            let mut r = std::fs::File::from(fd);
            while !matches!(ReadOp::read_from(&mut r).unwrap(), Some(ReadOp::Done) | None) {}
            drop(r);
            assert_eq!(call(conn, ZReq::RestoreStatus).0, ZResp::Ok);
        };

        // Block miss -> populates cache; subsequent HashRange + BeginBlockRanges hit with 0 ZFS ops.
        z.meta_calls.store(0, Ordering::Relaxed);
        assert_eq!(blk_hash(&mut conn, 0), ZResp::HashChunk { hashes: vec![hb0] });
        assert!(z.meta_calls.load(Ordering::Relaxed) > 0);
        assert_eq!(conn.ro_clones.len(), 1);

        z.meta_calls.store(0, Ordering::Relaxed);
        assert_eq!(blk_hash(&mut conn, 1), ZResp::HashChunk { hashes: vec![hb1] });
        assert_eq!(z.meta_calls.load(Ordering::Relaxed), 0);

        let busy = srv.acquire("nas", "blk1").unwrap();
        let req = ZReq::BeginBlockRanges { source: "blk1".into(), snapshot: snap.clone(), ranges: vec![(0, 1)] };
        assert!(matches!(call(&mut conn, req.clone()).0, ZResp::Busy { .. }));
        drop(busy);
        let (resp, fd) = call(&mut conn, req);
        assert_eq!(resp, ZResp::BlockRestoreReady { size_bytes: 8192, block_size: 4096 });
        drain_ranges(&mut conn, fd.unwrap());
        assert_eq!(z.meta_calls.load(Ordering::Relaxed), 0);

        // DiskPart miss -> populates 2nd slot; HashPartitionRange + BeginPartitionRanges hit with 0 ZFS ops.
        z.meta_calls.store(0, Ordering::Relaxed);
        assert_eq!(part_hash(&mut conn, "p1", 0), ZResp::HashChunk { hashes: vec![hp10] });
        assert!(z.meta_calls.load(Ordering::Relaxed) > 0);
        assert_eq!(conn.ro_clones.len(), MAX_CACHED_CLONES);

        z.meta_calls.store(0, Ordering::Relaxed);
        assert_eq!(part_hash(&mut conn, "p1", 1), ZResp::HashChunk { hashes: vec![hp11] });
        let (resp, fd) = call(
            &mut conn,
            ZReq::BeginPartitionRanges {
                source: "sysdisk".into(),
                snapshot: snap.clone(),
                part: "p1".into(),
                ranges: vec![(0, 1)],
            },
        );
        assert_eq!(resp, ZResp::BlockRestoreReady { size_bytes: 8192, block_size: 4096 });
        drain_ranges(&mut conn, fd.unwrap());
        assert_eq!(z.meta_calls.load(Ordering::Relaxed), 0);

        // 3rd target evicts oldest (blk1); TTL expiry & Rebase clear cached clones and force re-resolution.
        assert_eq!(part_hash(&mut conn, "p2", 0), ZResp::HashChunk { hashes: vec![hp20] });
        assert_eq!(conn.ro_clones.len(), MAX_CACHED_CLONES);
        assert!(!conn.ro_clones.contains_key(&RoCloneKey::Block { source: "blk1".into(), snapshot: snap.clone() }));

        conn.expire_ro_clones(Instant::now() + RO_CLONE_IDLE_TTL);
        assert!(conn.ro_clones.is_empty() && z.inner.children("tank/strata/_clones").unwrap().is_empty());

        z.meta_calls.store(0, Ordering::Relaxed);
        assert_eq!(blk_hash(&mut conn, 0), ZResp::HashChunk { hashes: vec![hb0] });
        assert!(z.meta_calls.load(Ordering::Relaxed) > 0);

        assert_eq!(call(&mut conn, ZReq::Rebase { source: "blk1".into(), snapshot: snap.clone() }).0, ZResp::Ok);
        assert!(conn.ro_clones.is_empty() && z.inner.children("tank/strata/_clones").unwrap().is_empty());

        // Dataset BeginRestore must clear cached RO clones before spawning zfs.send.
        assert_eq!(blk_hash(&mut conn, 0), ZResp::HashChunk { hashes: vec![hb0] });
        assert_eq!(z.inner.children("tank/strata/_clones").unwrap().len(), 1);
        let (resp, fd) = call(&mut conn, ZReq::BeginRestore { source: "home".into(), snapshot: snap, from: None });
        assert_eq!(resp, ZResp::RestoreReady { raw: false });
        assert_eq!(z.clones_at_send.load(Ordering::Relaxed), 0);
        assert!(conn.ro_clones.is_empty());
        let mut sink = Vec::new();
        std::fs::File::from(fd.unwrap()).read_to_end(&mut sink).unwrap();
        assert_eq!(call(&mut conn, ZReq::RestoreStatus).0, ZResp::Ok);
    }

    #[test]
    fn reap_dataset_recv_preserves_midstream_receive_error_behind_zvalidate() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use strata_zstream::writer::{Begin, StreamWriter};

        struct FailingRecvZfs {
            inner: Fake,
            recv_finished: Arc<AtomicBool>,
            abort_saw_finished: Arc<AtomicBool>,
            abort_calls: AtomicUsize,
        }

        impl ZfsWrap for FailingRecvZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }

            fn receive(&self, _target: &str, _opts: &RecvOpts) -> strata_zfs::Result<strata_zfs::Receiving> {
                let (r, w) = strata_zfs::pipe()?;
                self.recv_finished.store(false, Ordering::SeqCst);
                let finished = Arc::clone(&self.recv_finished);
                let handle = std::thread::spawn(move || {
                    let mut f = std::fs::File::from(r);
                    let mut buf = [0u8; 512];
                    let n = f.read(&mut buf).unwrap_or(0);
                    drop(f);
                    std::thread::sleep(Duration::from_millis(20));
                    finished.store(true, Ordering::SeqCst);
                    if n > 0 {
                        Err(ZfsError::Failed("cannot receive: out of space".into()))
                    } else {
                        Err(ZfsError::Failed("should not mask validator error".into()))
                    }
                });
                Ok(strata_zfs::Receiving { stdin: w, job: Job::Thread(Some(handle)) })
            }

            fn receive_abort(&self, ds: &str) -> strata_zfs::Result<()> {
                self.abort_saw_finished.store(self.recv_finished.load(Ordering::SeqCst), Ordering::SeqCst);
                self.abort_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.receive_abort(ds)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::open(dir.path().join("zfs")).unwrap();
        fake.create_pool("tank").unwrap();
        let z = Arc::new(WrappedZfs(FailingRecvZfs {
            inner: fake,
            recv_finished: Arc::new(AtomicBool::new(false)),
            abort_saw_finished: Arc::new(AtomicBool::new(false)),
            abort_calls: AtomicUsize::new(0),
        }));
        init_nas_tree(&*z);

        let rw_seed = Ed25519Seed::generate();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": dir.path().join("server"),
            "clients": { "nas": { "publicKeys": [rw_seed.public_key().encode()] } }
        }))
        .unwrap();
        let ckeys = cfg.client_keys().unwrap();
        let srv = Server::new(cfg, z.clone(), Ed25519Seed::generate(), ckeys);
        let (_peer, sock) = LocalSock::pair().unwrap();
        let mut conn = Conn::new(srv, sock);
        conn.authed = Some(("nas".into(), Role::ReadWrite));

        let call = |conn: &mut Conn, req: ZReq| -> (ZResp, Option<OwnedFd>) {
            let mut replies = match conn.handle(req, Vec::new()) {
                Ok(r) | Err(HandleErr::Reply(r)) => r,
                Err(HandleErr::Revoked) => panic!("unexpected revoke"),
                Err(HandleErr::Fatal(m)) => panic!("unexpected fatal: {m}"),
            };
            assert_eq!(replies.len(), 1);
            replies.pop().unwrap()
        };

        // Valid 2 MiB stream forces strata-zvalidate's 256 KiB stdout BufWriter to flush into
        // pipe2 so the failing receiver's drop triggers `strata-zvalidate: stdout: Broken pipe`.
        let mut sw = StreamWriter::begin(Vec::new(), &Begin::new(77, 0, "rpool/home@s1")).unwrap();
        sw.object(1, 131_072, &[1; 8]).unwrap();
        let blk = vec![0xABu8; 131_072];
        for i in 0..16u64 {
            sw.write(1, i * 131_072, &blk).unwrap();
        }
        let valid_stream = sw.end().unwrap();

        let begin = ZReq::BeginBackup {
            source: "home".into(),
            kind: SourceKind::Dataset,
            raw: false,
            geometry: None,
            base_gen: None,
        };
        assert!(matches!(call(&mut conn, begin.clone()).0, ZResp::Ready { .. }));
        let (resp, fd) = call(&mut conn, ZReq::StartReceive);
        assert_eq!(resp, ZResp::ReceiveReady);
        let mut pipe1_w = std::fs::File::from(fd.unwrap());
        let _ = pipe1_w.write_all(&valid_stream);
        drop(pipe1_w);

        let (abort_resp, _) = call(&mut conn, ZReq::Abort);
        assert!(
            matches!(
                &abort_resp,
                ZResp::Error { code: ErrorCode::Validation, message }
                    if message.contains("zfs receive failed:") && message.contains("cannot receive: out of space")
            ),
            "expected preserved receive error, got {abort_resp:?}"
        );
        assert_eq!(z.abort_calls.load(Ordering::SeqCst), 1);
        assert!(
            z.abort_saw_finished.load(Ordering::SeqCst),
            "r.job.wait_graceful must finish before abort_fresh_partial"
        );

        // Genuine stream-validation rejection still returns the validator error, not receive's.
        assert!(matches!(call(&mut conn, begin).0, ZResp::Ready { .. }));
        let (resp, fd) = call(&mut conn, ZReq::StartReceive);
        assert_eq!(resp, ZResp::ReceiveReady);
        let mut pipe1_w = std::fs::File::from(fd.unwrap());
        let _ = pipe1_w.write_all(b"not a zfs stream");
        drop(pipe1_w);

        let (abort_resp, _) = call(&mut conn, ZReq::Abort);
        assert!(
            matches!(
                &abort_resp,
                ZResp::Error { code: ErrorCode::Validation, message }
                    if !message.contains("zfs receive failed:") && message.contains("BEGIN")
            ),
            "expected validator rejection, got {abort_resp:?}"
        );
        assert_eq!(z.abort_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn begin_backup_refuses_u64_max_generation_overflow() {
        let (_dir, srv, rw_seed, _) = test_server(8);
        init_nas_tree(&*srv.zfs);

        let max_snap = "strata-20260101T000000Z-g18446744073709551615";
        let ds_max = "tank/strata/nas/ds/dsmax";
        let blk_max = "tank/strata/nas/blk/blkmax";
        let disk_max = "tank/strata/nas/blk/diskmax";

        srv.zfs.create(ds_max, &[]).unwrap();
        srv.zfs.snapshot(&[full(ds_max, max_snap)], &[]).unwrap();
        srv.zfs.set_props("tank/strata/nas/ds", &[("strata:rebase:dsmax", "1")]).unwrap();

        srv.zfs.create(blk_max, &[]).unwrap();
        srv.zfs.snapshot(&[full(blk_max, max_snap)], &[]).unwrap();
        let blk_marker = format!("1 {}", full(blk_max, max_snap));
        srv.zfs.set_props("tank/strata/nas/blk", &[("strata:rebase:blkmax", blk_marker.as_str())]).unwrap();

        srv.zfs.create(disk_max, &[(crate::ops::KIND_PROP, crate::ops::KIND_DISK)]).unwrap();
        srv.zfs.snapshot(&[full(disk_max, max_snap)], &[]).unwrap();

        let (rw, rw_t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        for (source, kind, geometry) in [
            ("dsmax", SourceKind::Dataset, None),
            ("blkmax", SourceKind::Block, Some(geom)),
            ("diskmax", SourceKind::Disk, None),
        ] {
            let resp =
                rpc(&rw, &ZReq::BeginBackup { source: source.into(), kind, raw: false, geometry, base_gen: None });
            assert!(
                matches!(
                    &resp,
                    ZResp::Error { code: ErrorCode::Internal, message } if message.contains("generation overflow")
                ),
                "{source} ({kind:?}): expected generation overflow error, got {resp:?}"
            );
        }

        // Refusal must happen strictly before mutating rebase markers, holds, or strata:in_progress.
        assert_eq!(srv.zfs.get_prop("tank/strata/nas/ds", "strata:rebase:dsmax").unwrap().as_deref(), Some("1"));
        assert_eq!(
            srv.zfs.get_prop("tank/strata/nas/blk", "strata:rebase:blkmax").unwrap().as_deref(),
            Some(blk_marker.as_str())
        );
        for ds in [ds_max, blk_max, disk_max] {
            assert!(srv.zfs.holds(&full(ds, max_snap)).unwrap().is_empty(), "{ds} hold mutated");
            assert!(srv.zfs.get_prop(ds, IN_PROGRESS_PROP).unwrap().is_none(), "{ds} in_progress mutated");
        }

        // Session and slot were cleanly released after refusal.
        assert!(matches!(
            rpc(
                &rw,
                &ZReq::BeginBackup {
                    source: "okds".into(),
                    kind: SourceKind::Dataset,
                    raw: false,
                    geometry: None,
                    base_gen: None,
                },
            ),
            ZResp::Ready { server_gen: 0, .. }
        ));
        drop(rw);
        rw_t.join().unwrap();
    }

    #[test]
    fn begin_restore_raw_detection_with_server_encryption_matrix() {
        use std::io::Read;
        use strata_zstream::record::FEATURE_RAW;
        use strata_zstream::{Expect, Validator};

        let src_dir = tempfile::tempdir().unwrap();
        let client_zfs = Fake::open(src_dir.path().join("client")).unwrap();
        client_zfs.create_pool("rpool").unwrap();
        client_zfs.create("rpool/data", &[("encryption", "aes-256-gcm")]).unwrap();
        client_zfs.write_object("rpool/data", 1, b"dataset-payload").unwrap();
        client_zfs.snapshot(&["rpool/data@s1".into()], &[]).unwrap();

        let snap = "strata-20260101T000000Z-g1";
        for server_encrypted in [false, true] {
            let (_dir, srv, _rw_seed, ro_seed) = test_server(8);
            let root_props: &[(&str, &str)] = if server_encrypted { &[("encryption", "aes-256-gcm")] } else { &[] };
            srv.zfs.create("tank/strata", root_props).unwrap();
            for ds in ["tank/strata/_clones", "tank/strata/nas", "tank/strata/nas/ds", "tank/strata/nas/blk"] {
                srv.zfs.create(ds, &[]).unwrap();
            }

            for (source, expect_raw) in [("plain", false), ("enc", true)] {
                let target = format!("tank/strata/nas/ds/{source}@{snap}");
                let rx = srv
                    .zfs
                    .receive(&target, &RecvOpts { resumable: true, no_mount: true, ..Default::default() })
                    .unwrap();
                let tx =
                    client_zfs.send("rpool/data@s1", None, SendFlags::standard(expect_raw), None, rx.stdin).unwrap();
                tx.wait().unwrap();
                rx.job.wait().unwrap();

                let (ro, ro_t) = connect_authed(&srv, &ro_seed, Role::RestoreOnly);
                ro.send(
                    &ZReq::BeginRestore { source: source.into(), snapshot: snap.into(), from: None }.encode().unwrap(),
                    &[],
                )
                .unwrap();
                let rcv = ro.recv().unwrap().unwrap();
                assert_eq!(
                    ZResp::decode(&rcv.msg).unwrap(),
                    ZResp::RestoreReady { raw: expect_raw },
                    "server_encrypted={server_encrypted} source={source}"
                );
                let mut stream = Vec::new();
                std::fs::File::from(rcv.fds.into_iter().next().unwrap()).read_to_end(&mut stream).unwrap();
                assert_eq!(rpc(&ro, &ZReq::RestoreStatus), ZResp::Ok);
                drop(ro);
                ro_t.join().unwrap();

                let mut v = Validator::new(Expect {
                    fromguid: 0,
                    toguid: None,
                    allow_raw: expect_raw,
                    require_raw: expect_raw,
                    expected_objset_type: Some(strata_zstream::record::DMU_OST_ZFS),
                });
                let mut validated = Vec::new();
                v.push(&stream, &mut validated).unwrap();
                let summary = v.finish().unwrap();
                assert_eq!(
                    summary.features & FEATURE_RAW != 0,
                    expect_raw,
                    "server_encrypted={server_encrypted} source={source}"
                );
            }
        }
    }

    #[test]
    fn block_checkpoint_pauses_pipelined_writes_and_fails_unacked_commit() {
        let (_dir, srv, rw_seed, _) = test_server(8);
        init_nas_tree(&*srv.zfs);

        let geom = BlockGeometry { size_bytes: 4096, block_size: 4096 };
        let b1 = vec![0x11u8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);
        let b2 = vec![0x22u8; 4096];
        let h2 = strata_blockio::hash::canonical_hash(&b2);

        let start_block = |sock: &LocalSock, source: &str| -> std::fs::File {
            assert!(matches!(
                rpc(
                    sock,
                    &ZReq::BeginBackup {
                        source: source.into(),
                        kind: SourceKind::Block,
                        raw: false,
                        geometry: Some(geom),
                        base_gen: None,
                    },
                ),
                ZResp::Ready { server_gen: 0, .. }
            ));
            sock.send(&ZReq::StartBlockWrite.encode().unwrap(), &[]).unwrap();
            let rcv = sock.recv().unwrap().unwrap();
            assert_eq!(ZResp::decode(&rcv.msg).unwrap(), ZResp::BlockWriteReady);
            std::fs::File::from(rcv.fds.into_iter().next().unwrap())
        };

        let (rw, rw_t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);

        // 1. Pipeline Extent(b1) -> Checkpoint(1) -> Extent(b2) before BlockCheckpoint(1).
        let mut pipe_w = start_block(&rw, "vm1");
        let ds = "tank/strata/nas/blk/vm1";
        let ds_dir = srv.zfs.dataset_dir(ds).unwrap();
        WriteOp::Extent { offset: 0, hashes: vec![h1], data: b1.clone() }.write_to(&mut pipe_w).unwrap();
        WriteOp::Checkpoint { seq: 1 }.write_to(&mut pipe_w).unwrap();
        WriteOp::Extent { offset: 0, hashes: vec![h2], data: b2.clone() }.write_to(&mut pipe_w).unwrap();

        // HashRange works while paused and sees only pre-checkpoint hashes; b2 stays unread on pipe_r.
        let hr = ZReq::HashRange { source: Some("vm1".into()), snapshot: None, level: 0, start_index: 0, count: 1 };
        assert_eq!(rpc(&rw, &hr), ZResp::HashChunk { hashes: vec![h1] });
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(std::fs::read(ds_dir.join("data")).unwrap(), b1);

        assert_eq!(rpc(&rw, &ZReq::BlockCheckpoint { seq: 1 }), ZResp::CheckpointAck { seq: 1 });

        // Verify @ckpt-1 captured pre-Extent b1 matching its persisted hash.
        let verify_clone = "tank/strata/_clones/verify_ckpt";
        srv.zfs.clone_snapshot(&format!("{ds}@ckpt-1"), verify_clone, &[]).unwrap();
        {
            let mut ckpt_store =
                BlockStore::open_path(&srv.zfs.dataset_dir(verify_clone).unwrap(), true, None).unwrap();
            assert_eq!(ckpt_store.read_hash_range(0, 0, 1).unwrap(), vec![h1]);
            assert_eq!(ckpt_store.read_extent_slice(0, &[h1]).unwrap(), b1.as_slice());
        }
        srv.zfs.destroy(verify_clone).unwrap();

        // After resume_checkpoint(), the pipelined post-checkpoint Extent(b2) applies cleanly.
        assert_eq!(rpc(&rw, &hr), ZResp::HashChunk { hashes: vec![h2] });
        WriteOp::Finish.write_to(&mut pipe_w).unwrap();
        drop(pipe_w);
        assert!(matches!(rpc(&rw, &ZReq::Commit { generation: 1, interval_secs: None }), ZResp::Committed { .. }));
        assert_eq!(std::fs::read(ds_dir.join("data")).unwrap(), b2);

        // 2. Unacknowledged Checkpoint followed by Finish + Commit fails immediately with Validation.
        let mut pipe_w = start_block(&rw, "vm2");
        WriteOp::Extent { offset: 0, hashes: vec![h1], data: b1.clone() }.write_to(&mut pipe_w).unwrap();
        WriteOp::Checkpoint { seq: 1 }.write_to(&mut pipe_w).unwrap();
        WriteOp::Finish.write_to(&mut pipe_w).unwrap();
        assert_eq!(
            rpc(
                &rw,
                &ZReq::HashRange { source: Some("vm2".into()), snapshot: None, level: 0, start_index: 0, count: 1 }
            ),
            ZResp::HashChunk { hashes: vec![h1] }
        );
        drop(pipe_w);

        let t0 = Instant::now();
        let resp = rpc(&rw, &ZReq::Commit { generation: 1, interval_secs: None });
        assert!(
            matches!(
                &resp,
                ZResp::Error { code: ErrorCode::Validation, message } if message.contains("unacknowledged checkpoint")
            ),
            "expected Validation unacknowledged checkpoint error, got {resp:?}"
        );
        assert!(t0.elapsed() < Duration::from_secs(2), "unacked checkpoint commit stalled: {:?}", t0.elapsed());

        // 3. Explicit Abort while paused at an unacknowledged checkpoint completes immediately with Ok.
        let mut pipe_w = start_block(&rw, "vm3");
        WriteOp::Extent { offset: 0, hashes: vec![h1], data: b1 }.write_to(&mut pipe_w).unwrap();
        WriteOp::Checkpoint { seq: 1 }.write_to(&mut pipe_w).unwrap();
        assert_eq!(
            rpc(
                &rw,
                &ZReq::HashRange { source: Some("vm3".into()), snapshot: None, level: 0, start_index: 0, count: 1 }
            ),
            ZResp::HashChunk { hashes: vec![h1] }
        );
        let t0 = Instant::now();
        assert_eq!(rpc(&rw, &ZReq::Abort), ZResp::Ok);
        assert!(t0.elapsed() < Duration::from_secs(2), "abort while paused stalled: {:?}", t0.elapsed());
        drop(pipe_w);

        drop(rw);
        rw_t.join().unwrap();
    }

    #[test]
    fn rebase_materialization_fast_ready_async_busy_resume_and_failure_cleanup() {
        #[derive(Default)]
        struct RebaseGate {
            armed: bool,
            entered: bool,
            release: bool,
            fail: bool,
        }

        struct GatedRebaseZfs {
            inner: Fake,
            gate: Arc<(Mutex<RebaseGate>, Condvar)>,
        }

        impl ZfsWrap for GatedRebaseZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }

            fn clone_snapshot(
                &self,
                origin_snap: &str,
                target_ds: &str,
                props: &[(&str, &str)],
            ) -> strata_zfs::Result<()> {
                let mut g = self.gate.0.lock().unwrap();
                if g.armed {
                    g.entered = true;
                    self.gate.1.notify_all();
                    while !g.release {
                        g = self.gate.1.wait(g).unwrap();
                    }
                    let fail = g.fail;
                    *g = RebaseGate::default();
                    drop(g);
                    if fail {
                        return Err(ZfsError::Failed("injected rebase clone failure".into()));
                    }
                } else {
                    drop(g);
                }
                self.inner.clone_snapshot(origin_snap, target_ds, props)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::open(dir.path().join("zfs")).unwrap();
        fake.create_pool("tank").unwrap();
        let gate = Arc::new((Mutex::new(RebaseGate::default()), Condvar::new()));
        let z = Arc::new(WrappedZfs(GatedRebaseZfs { inner: fake, gate: gate.clone() }));
        init_nas_tree(&*z);

        let geom = BlockGeometry { size_bytes: 4096, block_size: 4096 };
        let b1 = vec![0x11u8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);
        let b2 = vec![0x22u8; 4096];
        let h2 = strata_blockio::hash::canonical_hash(&b2);
        let s1 = server_snapshot_name(1_700_000_000, 1);
        let s2 = server_snapshot_name(1_700_000_010, 2);

        let seed_blk = |name: &str| {
            let ds = format!("tank/strata/nas/blk/{name}");
            z.create(&ds, &[]).unwrap();
            let dir_p = z.dataset_dir(&ds).unwrap();
            let mut st = BlockStore::open_path(&dir_p, false, Some((4096, 4096))).unwrap();
            st.write_extent(0, &b1, &[h1]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop(st);
            z.snapshot(&[full(&ds, &s1)], &[(PROP_GEN, "1"), (PROP_SOURCE, name)]).unwrap();
            let mut st = BlockStore::open_path(&dir_p, false, None).unwrap();
            st.write_extent(0, &b2, &[h2]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop(st);
            z.snapshot(&[full(&ds, &s2)], &[(PROP_GEN, "2"), (PROP_SOURCE, name)]).unwrap();
        };

        let layout = br#"{"diskSizeBytes":4096,"partitions":[{"partName":"p1"}]}"#;
        let seed_disk = |name: &str| {
            let ds = format!("tank/strata/nas/blk/{name}");
            let pds = format!("{ds}/p1");
            z.create(&ds, &[(crate::ops::KIND_PROP, crate::ops::KIND_DISK)]).unwrap();
            z.create(&pds, &[]).unwrap();
            std::fs::write(z.dataset_dir(&ds).unwrap().join("layout.json"), layout).unwrap();
            let pdir = z.dataset_dir(&pds).unwrap();
            let mut st = BlockStore::open_path(&pdir, false, Some((4096, 4096))).unwrap();
            st.write_extent(0, &b1, &[h1]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop(st);
            z.snapshot(&[full(&ds, &s1), full(&pds, &s1)], &[(PROP_GEN, "1"), (PROP_SOURCE, name)]).unwrap();
            let mut st = BlockStore::open_path(&pdir, false, None).unwrap();
            st.write_extent(0, &b2, &[h2]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop(st);
            z.snapshot(&[full(&ds, &s2), full(&pds, &s2)], &[(PROP_GEN, "2"), (PROP_SOURCE, name)]).unwrap();
        };

        for name in ["blk_fast", "blk_slow", "blk_fail", "blk_drop"] {
            seed_blk(name);
        }
        seed_disk("disk_slow");

        let rw_seed = Ed25519Seed::generate();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": dir.path().join("server"),
            "clients": { "nas": { "publicKeys": [rw_seed.public_key().encode()] } }
        }))
        .unwrap();
        let ckeys = cfg.client_keys().unwrap();

        let arm_gate = |fail: bool| {
            let mut g = gate.0.lock().unwrap();
            *g = RebaseGate { armed: true, entered: false, release: false, fail };
        };
        let release_gate = || {
            let mut g = gate.0.lock().unwrap();
            while !g.entered {
                g = gate.1.wait(g).unwrap();
            }
            g.release = true;
            gate.1.notify_all();
        };
        let wait_slot_free = |srv: &Arc<Server>, source: &str| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while srv.slots.lock().unwrap().contains(&("nas".into(), source.into())) {
                assert!(Instant::now() < deadline, "slot for {source} did not release");
                std::thread::sleep(Duration::from_millis(2));
            }
        };

        // 1. Fast completion (< grace window): BeginBackup returns Ready immediately without Busy.
        {
            let srv = Server::new(cfg.clone(), z.clone(), Ed25519Seed::generate(), ckeys.clone());
            let (rw, rw_t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);
            assert_eq!(rpc(&rw, &ZReq::Rebase { source: "blk_fast".into(), snapshot: s1.clone() }), ZResp::Ok);
            let resp = rpc(
                &rw,
                &ZReq::BeginBackup {
                    source: "blk_fast".into(),
                    kind: SourceKind::Block,
                    raw: false,
                    geometry: Some(geom),
                    base_gen: None,
                },
            );
            assert!(
                matches!(resp, ZResp::Ready { server_gen: 2, head: Some((ref h, _)), in_progress: false, .. } if h == &s1),
                "expected immediate Ready on fast rebase, got {resp:?}"
            );
            assert_eq!(
                rpc(
                    &rw,
                    &ZReq::HashRange {
                        source: Some("blk_fast".into()),
                        snapshot: None,
                        level: 0,
                        start_index: 0,
                        count: 1
                    }
                ),
                ZResp::HashChunk { hashes: vec![h1] }
            );
            assert!(matches!(rpc(&rw, &ZReq::Commit { generation: 3, interval_secs: None }), ZResp::Committed { .. }));
            assert!(z.exists("tank/strata/nas/blk/blk_fast.g3").unwrap());
            drop(rw);
            rw_t.join().unwrap();
        }

        // 2. Slow completion (> grace window) for block & disk, plus detached failure cleanup.
        let srv = Server::new_with_limits(
            cfg.clone(),
            z.clone(),
            Ed25519Seed::generate(),
            ckeys.clone(),
            MAX_PREAUTH_IPC_CONNS,
            MAX_AUTH_IPC_CONNS,
            MAX_CONNS_PER_CLIENT,
            Duration::from_millis(15),
        );
        let (rw, rw_t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);

        // 2a. Block async Busy -> background @ckpt-0 -> BeginBackup #2 resumes and commits cleanly.
        assert_eq!(rpc(&rw, &ZReq::Rebase { source: "blk_slow".into(), snapshot: s1.clone() }), ZResp::Ok);
        arm_gate(false);
        let begin_blk_slow = ZReq::BeginBackup {
            source: "blk_slow".into(),
            kind: SourceKind::Block,
            raw: false,
            geometry: Some(geom),
            base_gen: None,
        };
        assert_eq!(rpc(&rw, &begin_blk_slow), ZResp::Busy { retry_after_ms: BUSY_RETRY_MS });
        // Retry while worker is still running also returns Busy without duplicating the copy.
        assert_eq!(rpc(&rw, &begin_blk_slow), ZResp::Busy { retry_after_ms: BUSY_RETRY_MS });
        release_gate();
        wait_slot_free(&srv, "blk_slow");

        let sib = "tank/strata/nas/blk/blk_slow.g3";
        assert_eq!(z.get_prop(sib, IN_PROGRESS_PROP).unwrap().as_deref(), Some("3"));
        assert_eq!(z.snapshots(sib, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec!["ckpt-0"]);

        let resp2 = rpc(&rw, &begin_blk_slow);
        assert!(
            matches!(resp2, ZResp::Ready { server_gen: 2, head: Some((ref h, _)), in_progress: false, .. } if h == &s1),
            "expected Ready on retry after background rebase, got {resp2:?}"
        );
        assert_eq!(
            rpc(
                &rw,
                &ZReq::HashRange {
                    source: Some("blk_slow".into()),
                    snapshot: None,
                    level: 0,
                    start_index: 0,
                    count: 1
                }
            ),
            ZResp::HashChunk { hashes: vec![h1] }
        );
        assert!(matches!(rpc(&rw, &ZReq::Commit { generation: 3, interval_secs: None }), ZResp::Committed { .. }));
        assert!(z.get_prop("tank/strata/nas/blk", "strata:rebase:blk_slow").unwrap().is_none());
        assert_eq!(std::fs::read(z.dataset_dir(sib).unwrap().join("data")).unwrap(), b1);

        // 2b. Disk async Busy -> background @ckpt-0 -> BeginBackup #2 resumes and commits cleanly.
        assert_eq!(rpc(&rw, &ZReq::Rebase { source: "disk_slow".into(), snapshot: s1.clone() }), ZResp::Ok);
        arm_gate(false);
        let begin_disk_slow = ZReq::BeginBackup {
            source: "disk_slow".into(),
            kind: SourceKind::Disk,
            raw: false,
            geometry: None,
            base_gen: None,
        };
        assert_eq!(rpc(&rw, &begin_disk_slow), ZResp::Busy { retry_after_ms: BUSY_RETRY_MS });
        release_gate();
        wait_slot_free(&srv, "disk_slow");

        let dsib = "tank/strata/nas/blk/disk_slow.g3";
        assert_eq!(z.get_prop(dsib, IN_PROGRESS_PROP).unwrap().as_deref(), Some("3"));
        assert_eq!(
            z.snapshots(&format!("{dsib}/p1"), &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["ckpt-0"]
        );
        let dresp2 = rpc(&rw, &begin_disk_slow);
        assert!(
            matches!(dresp2, ZResp::Ready { server_gen: 2, head: Some((ref h, _)), in_progress: false, .. } if h == &s1),
            "expected Ready on disk rebase retry, got {dresp2:?}"
        );
        assert_eq!(rpc(&rw, &ZReq::PutDiskLayoutChunk { data: layout.to_vec(), final_chunk: true }), ZResp::Ok);
        assert_eq!(
            rpc(&rw, &ZReq::SelectPartition { part: "p1".into(), geometry: geom }),
            ZResp::PartitionReady { in_progress: false }
        );
        assert!(matches!(rpc(&rw, &ZReq::Commit { generation: 3, interval_secs: None }), ZResp::Committed { .. }));
        assert!(z.get_prop("tank/strata/nas/blk", "strata:rebase:disk_slow").unwrap().is_none());

        // 2c. Detached background failure destroys uncommitted sibling and releases Slot for clean retry.
        assert_eq!(rpc(&rw, &ZReq::Rebase { source: "blk_fail".into(), snapshot: s1.clone() }), ZResp::Ok);
        arm_gate(true);
        let begin_blk_fail = ZReq::BeginBackup {
            source: "blk_fail".into(),
            kind: SourceKind::Block,
            raw: false,
            geometry: Some(geom),
            base_gen: None,
        };
        assert_eq!(rpc(&rw, &begin_blk_fail), ZResp::Busy { retry_after_ms: BUSY_RETRY_MS });
        release_gate();
        wait_slot_free(&srv, "blk_fail");
        assert!(!z.exists("tank/strata/nas/blk/blk_fail.g3").unwrap(), "failed rebase sibling must be destroyed");

        // Retry after cleanup succeeds cleanly (loop handles the tiny 15ms grace window deterministically).
        let retry = match rpc(&rw, &begin_blk_fail) {
            ZResp::Busy { .. } => {
                wait_slot_free(&srv, "blk_fail");
                rpc(&rw, &begin_blk_fail)
            }
            other => other,
        };
        assert!(matches!(retry, ZResp::Ready { server_gen: 2, in_progress: false, .. }), "{retry:?}");
        assert_eq!(rpc(&rw, &ZReq::Abort), ZResp::Ok);

        // 3. Server::Drop cancels an active background rebase worker cleanly and tears down the
        //    uncommitted sibling before returning.
        assert_eq!(rpc(&rw, &ZReq::Rebase { source: "blk_drop".into(), snapshot: s1 }), ZResp::Ok);
        arm_gate(false);
        assert_eq!(
            rpc(
                &rw,
                &ZReq::BeginBackup {
                    source: "blk_drop".into(),
                    kind: SourceKind::Block,
                    raw: false,
                    geometry: Some(geom),
                    base_gen: None,
                },
            ),
            ZResp::Busy { retry_after_ms: BUSY_RETRY_MS }
        );
        drop(rw);
        rw_t.join().unwrap();

        {
            let mut g = gate.0.lock().unwrap();
            while !g.entered {
                g = gate.1.wait(g).unwrap();
            }
        }
        let gate_rel = gate.clone();
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            let mut g = gate_rel.0.lock().unwrap();
            g.release = true;
            gate_rel.1.notify_all();
        });
        let t_drop = Instant::now();
        drop(srv);
        assert!(t_drop.elapsed() < Duration::from_secs(2), "Server::drop stalled: {:?}", t_drop.elapsed());
        assert!(
            !z.exists("tank/strata/nas/blk/blk_drop.g3").unwrap(),
            "Server::drop must cancel copy_to and destroy the uncommitted rebase sibling"
        );
        unblocker.join().unwrap();
    }

    #[test]
    fn per_client_rebase_cap_allows_other_clients_and_server_drop_aborts_disk_rebase() {
        #[derive(Default)]
        struct TargetGate {
            match_sub: Option<String>,
            entered: bool,
            release: bool,
        }

        struct TargetedGateZfs {
            inner: Fake,
            gate: Arc<(Mutex<TargetGate>, Condvar)>,
        }

        impl ZfsWrap for TargetedGateZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }

            fn clone_snapshot(
                &self,
                origin_snap: &str,
                target_ds: &str,
                props: &[(&str, &str)],
            ) -> strata_zfs::Result<()> {
                let mut g = self.gate.0.lock().unwrap();
                if g.match_sub.as_deref().is_some_and(|sub| origin_snap.contains(sub)) {
                    g.entered = true;
                    self.gate.1.notify_all();
                    while !g.release {
                        g = self.gate.1.wait(g).unwrap();
                    }
                    *g = TargetGate::default();
                }
                drop(g);
                self.inner.clone_snapshot(origin_snap, target_ds, props)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::open(dir.path().join("zfs")).unwrap();
        fake.create_pool("tank").unwrap();
        let gate = Arc::new((Mutex::new(TargetGate::default()), Condvar::new()));
        let z = Arc::new(WrappedZfs(TargetedGateZfs { inner: fake, gate: gate.clone() }));

        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/_clones", &[]).unwrap();
        for client in ["nas", "other"] {
            for ds in [
                format!("tank/strata/{client}"),
                format!("tank/strata/{client}/ds"),
                format!("tank/strata/{client}/blk"),
            ] {
                z.create(&ds, &[]).unwrap();
            }
        }

        let geom = BlockGeometry { size_bytes: 4096, block_size: 4096 };
        let b1 = vec![0x11u8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);
        let b2 = vec![0x22u8; 4096];
        let h2 = strata_blockio::hash::canonical_hash(&b2);
        let s1 = server_snapshot_name(1_700_000_000, 1);
        let s2 = server_snapshot_name(1_700_000_010, 2);

        let seed_blk = |client: &str, name: &str| {
            let ds = format!("tank/strata/{client}/blk/{name}");
            z.create(&ds, &[]).unwrap();
            let dir_p = z.dataset_dir(&ds).unwrap();
            let mut st = BlockStore::open_path(&dir_p, false, Some((4096, 4096))).unwrap();
            st.write_extent(0, &b1, &[h1]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop(st);
            z.snapshot(&[full(&ds, &s1)], &[(PROP_GEN, "1"), (PROP_SOURCE, name)]).unwrap();
            let mut st = BlockStore::open_path(&dir_p, false, None).unwrap();
            st.write_extent(0, &b2, &[h2]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop(st);
            z.snapshot(&[full(&ds, &s2)], &[(PROP_GEN, "2"), (PROP_SOURCE, name)]).unwrap();
        };

        seed_blk("nas", "a1");
        seed_blk("nas", "a2");
        seed_blk("other", "b1");

        // 2-partition disk source for testing Server::Drop abort mid-disk rebase.
        let disk_ds = "tank/strata/nas/blk/disk_drop";
        let layout = br#"{"diskSizeBytes":8192,"partitions":[{"partName":"p1"},{"partName":"p2"}]}"#;
        z.create(disk_ds, &[(crate::ops::KIND_PROP, crate::ops::KIND_DISK)]).unwrap();
        std::fs::write(z.dataset_dir(disk_ds).unwrap().join("layout.json"), layout).unwrap();
        for p in ["p1", "p2"] {
            let pds = format!("{disk_ds}/{p}");
            z.create(&pds, &[]).unwrap();
            let mut st = BlockStore::open_path(&z.dataset_dir(&pds).unwrap(), false, Some((4096, 4096))).unwrap();
            st.write_extent(0, &b1, &[h1]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
        }
        z.snapshot(
            &[full(disk_ds, &s1), full(&format!("{disk_ds}/p1"), &s1), full(&format!("{disk_ds}/p2"), &s1)],
            &[(PROP_GEN, "1"), (PROP_SOURCE, "disk_drop")],
        )
        .unwrap();
        for p in ["p1", "p2"] {
            let pds = format!("{disk_ds}/{p}");
            let mut st = BlockStore::open_path(&z.dataset_dir(&pds).unwrap(), false, None).unwrap();
            st.write_extent(0, &b2, &[h2]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
        }
        z.snapshot(
            &[full(disk_ds, &s2), full(&format!("{disk_ds}/p1"), &s2), full(&format!("{disk_ds}/p2"), &s2)],
            &[(PROP_GEN, "2"), (PROP_SOURCE, "disk_drop")],
        )
        .unwrap();

        let nas_seed = Ed25519Seed::generate();
        let other_seed = Ed25519Seed::generate();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": dir.path().join("server"),
            "clients": {
                "nas": { "publicKeys": [nas_seed.public_key().encode()] },
                "other": { "publicKeys": [other_seed.public_key().encode()] }
            }
        }))
        .unwrap();
        let ckeys = cfg.client_keys().unwrap();

        let srv = Server::new_with_limits(
            cfg,
            z.clone(),
            Ed25519Seed::generate(),
            ckeys,
            MAX_PREAUTH_IPC_CONNS,
            MAX_AUTH_IPC_CONNS,
            MAX_CONNS_PER_CLIENT,
            Duration::from_millis(20),
        );

        let (nas, nas_t) = spawn_conn(&srv);
        assert_eq!(auth_on_sock(&nas, "nas", &nas_seed), ZResp::Authenticated { version: 1, role: Role::ReadWrite });
        let (other, other_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&other, "other", &other_seed),
            ZResp::Authenticated { version: 1, role: Role::ReadWrite }
        );

        assert_eq!(rpc(&nas, &ZReq::Rebase { source: "a1".into(), snapshot: s1.clone() }), ZResp::Ok);
        assert_eq!(rpc(&nas, &ZReq::Rebase { source: "a2".into(), snapshot: s1.clone() }), ZResp::Ok);
        assert_eq!(rpc(&other, &ZReq::Rebase { source: "b1".into(), snapshot: s1.clone() }), ZResp::Ok);

        // Hold nas/a1 inside its rebase worker.
        {
            let mut g = gate.0.lock().unwrap();
            *g = TargetGate { match_sub: Some("/a1@".into()), entered: false, release: false };
        }
        assert_eq!(
            rpc(
                &nas,
                &ZReq::BeginBackup {
                    source: "a1".into(),
                    kind: SourceKind::Block,
                    raw: false,
                    geometry: Some(geom),
                    base_gen: None,
                },
            ),
            ZResp::Busy { retry_after_ms: BUSY_RETRY_MS }
        );
        {
            let mut g = gate.0.lock().unwrap();
            while !g.entered {
                g = gate.1.wait(g).unwrap();
            }
        }

        // Same client attempting a second source rebase must immediately hit per-client cap (Busy).
        assert_eq!(
            rpc(
                &nas,
                &ZReq::BeginBackup {
                    source: "a2".into(),
                    kind: SourceKind::Block,
                    raw: false,
                    geometry: Some(geom),
                    base_gen: None,
                },
            ),
            ZResp::Busy { retry_after_ms: BUSY_RETRY_MS }
        );
        assert!(!z.exists("tank/strata/nas/blk/a2.g3").unwrap(), "second worker must not start for capped client");

        // A second client can run its rebase concurrently without being starved by nas.
        let other_resp = match rpc(
            &other,
            &ZReq::BeginBackup {
                source: "b1".into(),
                kind: SourceKind::Block,
                raw: false,
                geometry: Some(geom),
                base_gen: None,
            },
        ) {
            ZResp::Busy { .. } => {
                let deadline = Instant::now() + Duration::from_secs(5);
                while srv.slots.lock().unwrap().contains(&("other".into(), "b1".into())) {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(2));
                }
                rpc(
                    &other,
                    &ZReq::BeginBackup {
                        source: "b1".into(),
                        kind: SourceKind::Block,
                        raw: false,
                        geometry: Some(geom),
                        base_gen: None,
                    },
                )
            }
            resp => resp,
        };
        assert!(matches!(other_resp, ZResp::Ready { server_gen: 2, .. }), "other client blocked: {other_resp:?}");
        assert_eq!(rpc(&other, &ZReq::Abort), ZResp::Ok);

        // Release nas/a1; once finished, nas/a2 can rebase cleanly.
        {
            let mut g = gate.0.lock().unwrap();
            g.release = true;
            gate.1.notify_all();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while srv.slots.lock().unwrap().contains(&("nas".into(), "a1".into())) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        }
        let a2_resp = match rpc(
            &nas,
            &ZReq::BeginBackup {
                source: "a2".into(),
                kind: SourceKind::Block,
                raw: false,
                geometry: Some(geom),
                base_gen: None,
            },
        ) {
            ZResp::Busy { .. } => {
                let deadline = Instant::now() + Duration::from_secs(5);
                while srv.slots.lock().unwrap().contains(&("nas".into(), "a2".into())) {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(2));
                }
                rpc(
                    &nas,
                    &ZReq::BeginBackup {
                        source: "a2".into(),
                        kind: SourceKind::Block,
                        raw: false,
                        geometry: Some(geom),
                        base_gen: None,
                    },
                )
            }
            resp => resp,
        };
        assert!(matches!(a2_resp, ZResp::Ready { server_gen: 2, .. }), "a2 retry failed: {a2_resp:?}");
        assert_eq!(rpc(&nas, &ZReq::Abort), ZResp::Ok);

        // Disk rebase paused after p1 copies (at p2 clone_snapshot): Server::drop must abort p2
        // copy_to promptly and destroy the partial disk sibling without taking @ckpt-0.
        assert_eq!(rpc(&nas, &ZReq::Rebase { source: "disk_drop".into(), snapshot: s1 }), ZResp::Ok);
        {
            let mut g = gate.0.lock().unwrap();
            *g = TargetGate { match_sub: Some("/disk_drop/p2@".into()), entered: false, release: false };
        }
        assert_eq!(
            rpc(
                &nas,
                &ZReq::BeginBackup {
                    source: "disk_drop".into(),
                    kind: SourceKind::Disk,
                    raw: false,
                    geometry: None,
                    base_gen: None,
                },
            ),
            ZResp::Busy { retry_after_ms: BUSY_RETRY_MS }
        );
        drop((nas, other));
        nas_t.join().unwrap();
        other_t.join().unwrap();

        {
            let mut g = gate.0.lock().unwrap();
            while !g.entered {
                g = gate.1.wait(g).unwrap();
            }
        }
        let gate_rel = gate.clone();
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            let mut g = gate_rel.0.lock().unwrap();
            g.release = true;
            gate_rel.1.notify_all();
        });
        let t_drop = Instant::now();
        drop(srv);
        assert!(t_drop.elapsed() < Duration::from_secs(2), "Server::drop stalled: {:?}", t_drop.elapsed());
        assert!(
            !z.exists("tank/strata/nas/blk/disk_drop.g3").unwrap(),
            "Server::drop must abort disk rebase and destroy the partial sibling"
        );
        unblocker.join().unwrap();
    }

    #[test]
    fn sparse_delta_block_reader_skips_holes_and_preserves_growth_discards() {
        let from_dir = tempfile::tempdir().unwrap();
        let to_dir = tempfile::tempdir().unwrap();
        let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE;
        let bs_u = bs as usize;
        let bs_u64 = u64::from(bs);
        let base_size: u64 = 1u64 << 40; // 1 TiB sparse store
        let grown_size = base_size + bs_u64;
        let last_base_blk = base_size / bs_u64 - 1;

        let b0 = vec![0x11u8; bs_u];
        let b_mid = vec![0x33u8; bs_u];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let h_mid = strata_blockio::hash::canonical_hash(&b_mid);
        let mid_blk = (base_size / bs_u64) / 2;

        let mut from_st = BlockStore::open_path(from_dir.path(), false, Some((base_size, bs))).unwrap();
        from_st.write_extent(0, &b0, &[h0]).unwrap();
        from_st.checkpoint().unwrap();

        let mut to_st = BlockStore::open_path(to_dir.path(), false, Some((grown_size, bs))).unwrap();
        to_st.write_extent(0, &b0, &[h0]).unwrap();
        to_st.write_extent(mid_blk * bs_u64, &b_mid, &[h_mid]).unwrap();
        to_st.checkpoint().unwrap();

        let t0 = Instant::now();
        let (handle, pipe_r) = BlockReaderHandle::spawn(to_st, BlockReadPlan::Delta(from_st)).unwrap();
        let mut r = std::fs::File::from(pipe_r);
        let mut ops = Vec::new();
        while let Some(op) = ReadOp::read_from(&mut r).unwrap() {
            if matches!(op, ReadOp::Done) {
                break;
            }
            ops.push(op);
        }
        let (res, _) = handle.join_finish();
        assert!(res.is_ok(), "{res:?}");
        assert!(t0.elapsed() < Duration::from_secs(1), "1 TiB sparse delta took {:?}", t0.elapsed());

        // Expect: Extent for changed mid_blk, plus Discard covering the resize boundary and grown
        // trailing zero block (never skipping past `from_groups` or `from_boundary`).
        assert_eq!(ops.len(), 2, "unexpected ops: {ops:?}");
        assert!(
            matches!(&ops[0], ReadOp::Extent { offset, hashes, data } if *offset == mid_blk * bs_u64 && hashes == &[h_mid] && data == &b_mid),
            "{:?}",
            ops[0]
        );
        assert!(
            matches!(&ops[1], ReadOp::Discard { offset, len } if *offset == last_base_blk * bs_u64 && *len == 2 * bs_u64),
            "{:?}",
            ops[1]
        );
    }

    #[test]
    fn begin_block_ranges_rejects_excessive_total_blocks_and_skips_sparse_holes() {
        let (_dir, srv, rw_seed, _ro_seed) = test_server(8);
        let (sock, t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);

        let over = (MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS + 1) as u32;
        let r1 = rpc(
            &sock,
            &ZReq::BeginBlockRanges { source: "blk1".into(), snapshot: "s1".into(), ranges: vec![(0, over)] },
        );
        assert!(
            matches!(r1, ZResp::Error { code: ErrorCode::BadRequest, ref message } if message.contains("total blocks")),
            "{r1:?}"
        );

        let r2 = rpc(
            &sock,
            &ZReq::BeginBlockRanges {
                source: "blk1".into(),
                snapshot: "s1".into(),
                ranges: vec![(0, 40_000), (40_000, 30_000)],
            },
        );
        assert!(
            matches!(r2, ZResp::Error { code: ErrorCode::BadRequest, ref message } if message.contains("total blocks")),
            "{r2:?}"
        );
        drop(sock);
        t.join().unwrap();

        // BlockReadPlan::Ranges skips sparse L1 holes and coalesces them into a single Discard.
        let store_dir = tempfile::tempdir().unwrap();
        let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE;
        let bs_u64 = u64::from(bs);
        let size: u64 = 1u64 << 40;
        let b0 = vec![0x42u8; bs as usize];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let mut st = BlockStore::open_path(store_dir.path(), false, Some((size, bs))).unwrap();
        st.write_extent(0, &b0, &[h0]).unwrap();
        st.checkpoint().unwrap();

        let total_blks = MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS as u32;
        let t0 = Instant::now();
        let (handle, pipe_r) = BlockReaderHandle::spawn(st, BlockReadPlan::Ranges(vec![(0, total_blks)])).unwrap();
        let mut r = std::fs::File::from(pipe_r);
        let mut ops = Vec::new();
        while let Some(op) = ReadOp::read_from(&mut r).unwrap() {
            if matches!(op, ReadOp::Done) {
                break;
            }
            ops.push(op);
        }
        let (res, _) = handle.join_finish();
        assert!(res.is_ok(), "{res:?}");
        assert!(t0.elapsed() < Duration::from_secs(1), "sparse Ranges took {:?}", t0.elapsed());
        assert_eq!(ops.len(), 2, "unexpected ops: {ops:?}");
        assert!(matches!(&ops[0], ReadOp::Extent { offset: 0, hashes, data } if hashes == &[h0] && data == &b0));
        assert_eq!(ops[1], ReadOp::Discard { offset: bs_u64, len: (u64::from(total_blks) - 1) * bs_u64 });
    }

    #[test]
    fn sparse_full_and_grown_delta_emit_single_coalesced_discards() {
        let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE;
        let bs_u = bs as usize;
        let bs_u64 = u64::from(bs);
        let one_tib: u64 = 1u64 << 40;
        let b0 = vec![0x7Au8; bs_u];
        let h0 = strata_blockio::hash::canonical_hash(&b0);

        let drain_ops = |to_st: BlockStore, plan: BlockReadPlan, label: &str| -> Vec<ReadOp> {
            let t0 = Instant::now();
            let (handle, pipe_r) = BlockReaderHandle::spawn(to_st, plan).unwrap();
            let mut r = std::fs::File::from(pipe_r);
            let mut ops = Vec::new();
            while let Some(op) = ReadOp::read_from(&mut r).unwrap() {
                if matches!(op, ReadOp::Done) {
                    break;
                }
                ops.push(op);
            }
            let (res, _) = handle.join_finish();
            assert!(res.is_ok(), "{label}: {res:?}");
            assert!(t0.elapsed() < Duration::from_secs(1), "{label} took {:?}", t0.elapsed());
            ops
        };

        let to_dir = tempfile::tempdir().unwrap();
        {
            let mut st = BlockStore::open_path(to_dir.path(), false, Some((one_tib, bs))).unwrap();
            st.write_extent(0, &b0, &[h0]).unwrap();
            st.checkpoint().unwrap();
        }

        // Full restore of 1 TiB sparse store emits 1 Extent + 1 coalesced Discard.
        let to_full = BlockStore::open_path(to_dir.path(), true, None).unwrap();
        let full_ops = drain_ops(to_full, BlockReadPlan::Full, "1 TiB sparse Full");
        assert_eq!(full_ops.len(), 2, "unexpected Full ops: {full_ops:?}");
        assert!(matches!(&full_ops[0], ReadOp::Extent { offset: 0, hashes, data } if hashes == &[h0] && data == &b0));
        assert_eq!(full_ops[1], ReadOp::Discard { offset: bs_u64, len: one_tib - bs_u64 });

        // Delta restore on 64 KiB -> 1 TiB sparsely grown store jumps past `from_groups` in O(1).
        let from_dir = tempfile::tempdir().unwrap();
        {
            let mut st = BlockStore::open_path(from_dir.path(), false, Some((bs_u64, bs))).unwrap();
            st.write_extent(0, &b0, &[h0]).unwrap();
            st.checkpoint().unwrap();
        }
        let from_st = BlockStore::open_path(from_dir.path(), true, None).unwrap();
        let to_delta = BlockStore::open_path(to_dir.path(), true, None).unwrap();
        let delta_ops = drain_ops(to_delta, BlockReadPlan::Delta(from_st), "64 KiB -> 1 TiB sparse Delta");
        assert_eq!(delta_ops.len(), 2, "unexpected grown Delta ops: {delta_ops:?}");
        assert!(matches!(&delta_ops[0], ReadOp::Extent { offset: 0, hashes, data } if hashes == &[h0] && data == &b0));
        assert_eq!(delta_ops[1], ReadOp::Discard { offset: bs_u64, len: one_tib - bs_u64 });

        // Delta restore with mismatched block_size (!same_bs) also skips sparse holes in O(1).
        let alt_dir = tempfile::tempdir().unwrap();
        {
            let small_bs = strata_blockio::hash::MIN_BLOCK_SIZE;
            let mut st = BlockStore::open_path(alt_dir.path(), false, Some((bs_u64, small_bs))).unwrap();
            st.checkpoint().unwrap();
        }
        let alt_from = BlockStore::open_path(alt_dir.path(), true, None).unwrap();
        let to_alt = BlockStore::open_path(to_dir.path(), true, None).unwrap();
        let alt_ops = drain_ops(to_alt, BlockReadPlan::Delta(alt_from), "!same_bs 1 TiB sparse Delta");
        assert_eq!(alt_ops.len(), 2, "unexpected !same_bs Delta ops: {alt_ops:?}");
        assert!(matches!(&alt_ops[0], ReadOp::Extent { offset: 0, hashes, data } if hashes == &[h0] && data == &b0));
        assert_eq!(alt_ops[1], ReadOp::Discard { offset: bs_u64, len: one_tib - bs_u64 });
    }

    #[test]
    fn acquire_caps_per_client_slots_only_when_multi_client() {
        let make_srv = |max_sessions: usize, multi_client: bool| -> (tempfile::TempDir, Arc<Server>) {
            let dir = tempfile::tempdir().unwrap();
            let z = Arc::new(Fake::open(dir.path().join("zfs")).unwrap());
            z.create_pool("tank").unwrap();
            let nas_pk = Ed25519Seed::generate().public_key().encode();
            let mut clients = serde_json::json!({ "nas": { "publicKeys": [nas_pk] } });
            if multi_client {
                let other_pk = Ed25519Seed::generate().public_key().encode();
                clients["other"] = serde_json::json!({ "publicKeys": [other_pk] });
            }
            let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
                "pool": "tank",
                "maxSessions": max_sessions,
                "serverDir": dir.path().join("server"),
                "clients": clients,
            }))
            .unwrap();
            let ckeys = cfg.client_keys().unwrap();
            (dir, Server::new(cfg, z, Ed25519Seed::generate(), ckeys))
        };

        // Single-client server allows the client to hold all `max_sessions` slots concurrently.
        let (_d1, single) = make_srv(4, false);
        let mut s_slots: Vec<Slot> = (0..4).map(|i| single.acquire("nas", &format!("s{i}")).unwrap()).collect();
        assert!(single.acquire("nas", "s4").is_none());
        s_slots.pop();
        assert!(single.acquire("nas", "s4").is_some());
        drop(s_slots);

        // Multi-client server caps one client at `(max_sessions / 2).max(1)`, keeping slots free for others.
        let (_d2, multi) = make_srv(4, true);
        let n0 = multi.acquire("nas", "s0").unwrap();
        let n1 = multi.acquire("nas", "s1").unwrap();
        assert!(multi.acquire("nas", "s2").is_none(), "client must be capped at max_sessions / 2");
        let o0 = multi.acquire("other", "b0").unwrap();
        let o1 = multi.acquire("other", "b1").unwrap();
        assert!(multi.acquire("other", "b2").is_none());
        drop((n0, o0));
        let _n2 = multi.acquire("nas", "s2").unwrap();
        drop((n1, o1));

        // Multi-client server with max_sessions == 1 still permits 1 slot (`(1 / 2).max(1) == 1`).
        let (_d3, multi_one) = make_srv(1, true);
        let only = multi_one.acquire("nas", "s0").unwrap();
        assert!(multi_one.acquire("other", "b0").is_none());
        drop(only);
        assert!(multi_one.acquire("other", "b0").is_some());
    }

    fn admin_rpc(srv: &Arc<Server>, req: &ZReq) -> ZResp {
        let (cli, srv_sock) = LocalSock::pair().unwrap();
        let s = srv.clone();
        let t = std::thread::spawn(move || handle_admin_conn(&s, &srv_sock).unwrap());
        let resp = rpc(&cli, req);
        drop(cli);
        t.join().unwrap();
        resp
    }

    #[test]
    fn ephemeral_restore_token_revocation_terminates_live_sessions_and_isolates_others() {
        let dir = tempfile::tempdir().unwrap();
        let z = Arc::new(Fake::open(dir.path().join("zfs")).unwrap());
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/_clones", &[]).unwrap();
        for client in ["client_a", "client_b"] {
            for ds in [
                format!("tank/strata/{client}"),
                format!("tank/strata/{client}/ds"),
                format!("tank/strata/{client}/blk"),
            ] {
                z.create(&ds, &[]).unwrap();
            }
        }
        let a_rw = Ed25519Seed::generate();
        let a_rec = Ed25519Seed::generate();
        let b_rw = Ed25519Seed::generate();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": dir.path().join("server"),
            "clients": {
                "client_a": {
                    "publicKeys": [a_rw.public_key().encode()],
                    "recoveryPublicKeys": [a_rec.public_key().encode()]
                },
                "client_b": {
                    "publicKeys": [b_rw.public_key().encode()]
                }
            }
        }))
        .unwrap();
        let ckeys = cfg.client_keys().unwrap();
        let srv = Server::new(cfg, z, Ed25519Seed::generate(), ckeys);

        let tok_a1 = Ed25519Seed::generate();
        let tok_b = Ed25519Seed::generate();
        assert_eq!(
            admin_rpc(
                &srv,
                &ZReq::RegisterRestoreToken { client: "client_a".into(), pubkey: tok_a1.public_key().0, ttl_secs: 600 },
            ),
            ZResp::Ok
        );
        assert_eq!(
            admin_rpc(
                &srv,
                &ZReq::RegisterRestoreToken { client: "client_b".into(), pubkey: tok_b.public_key().0, ttl_secs: 600 },
            ),
            ZResp::Ok
        );

        let (eph_a1, eph_a1_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&eph_a1, "client_a", &tok_a1),
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly }
        );
        let (static_a, static_a_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&static_a, "client_a", &a_rec),
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly }
        );
        let (eph_b, eph_b_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&eph_b, "client_b", &tok_b),
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly }
        );

        assert_eq!(rpc(&eph_a1, &ZReq::ListSources), ZResp::ListEnd);
        assert_eq!(rpc(&static_a, &ZReq::ListSources), ZResp::ListEnd);
        assert_eq!(rpc(&eph_b, &ZReq::ListSources), ZResp::ListEnd);
        assert_eq!(srv.ephemeral_sessions.lock().unwrap().len(), 2, "static recovery session must not be tracked");

        // Revoking client_a immediately wakes and terminates the idle ephemeral session.
        let t0 = Instant::now();
        assert_eq!(admin_rpc(&srv, &ZReq::RevokeRestoreTokens { client: "client_a".into() }), ZResp::Ok);
        eph_a1_t.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2), "idle ephemeral session took {:?}", t0.elapsed());
        assert!(matches!(eph_a1.recv(), Ok(None) | Err(_)));
        drop(eph_a1);

        // Static recoveryPublicKeys session for client_a and ephemeral session for client_b keep working.
        assert_eq!(rpc(&static_a, &ZReq::ListSources), ZResp::ListEnd);
        assert_eq!(rpc(&eph_b, &ZReq::ListSources), ZResp::ListEnd);

        // Re-authenticating with the revoked token fails.
        let (retry, retry_t) = spawn_conn(&srv);
        assert_eq!(auth_on_sock(&retry, "client_a", &tok_a1), ZResp::Reject { reason: RejectReason::AuthFailed });
        drop(retry);
        retry_t.join().unwrap();

        // Register a fresh token at the new epoch; drive Conn::dispatch_received synchronously to
        // exercise Conn::handle's Forbidden reply without racing Conn::run's top-of-loop check.
        let tok_a2 = Ed25519Seed::generate();
        assert_eq!(
            admin_rpc(
                &srv,
                &ZReq::RegisterRestoreToken { client: "client_a".into(), pubkey: tok_a2.public_key().0, ttl_secs: 600 },
            ),
            ZResp::Ok
        );
        let (eph_a2, eph_a2_srv) = LocalSock::pair().unwrap();
        let mut eph_a2_conn = Conn::new(srv.clone(), eph_a2_srv);
        let sync_rpc = |conn: &mut Conn, req: &ZReq| -> anyhow::Result<ZResp> {
            eph_a2.send(&req.encode().unwrap(), &[]).unwrap();
            let rcv = conn.sock.recv().unwrap().unwrap();
            let res = conn.dispatch_received(rcv);
            let resp = ZResp::decode(&eph_a2.recv().unwrap().unwrap().msg).unwrap();
            res.map(|()| resp)
        };
        let ZResp::ServerKey { pubkey: spk } = sync_rpc(&mut eph_a2_conn, &ZReq::GetServerKey).unwrap() else {
            panic!("ServerKey");
        };
        let ZResp::Challenge { nonce } = sync_rpc(&mut eph_a2_conn, &ZReq::Challenge).unwrap() else {
            panic!("Challenge");
        };
        let ekm = TlsEkm([0x33; 32]);
        let msg = client_auth_message(&Ed25519PublicKey(spk), &ekm, &nonce);
        let sig = tok_a2.sign(msg.as_slice());
        assert_eq!(
            sync_rpc(
                &mut eph_a2_conn,
                &ZReq::VerifyClient {
                    version: 1,
                    client: "client_a".into(),
                    tls_ekm: ekm,
                    pubkey: tok_a2.public_key().0,
                    sig,
                },
            )
            .unwrap(),
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly }
        );
        assert_eq!(sync_rpc(&mut eph_a2_conn, &ZReq::ListSources).unwrap(), ZResp::ListEnd);
        srv.auth.lock().unwrap().revoke_restore_tokens("client_a");
        eph_a2.send(&ZReq::ListSources.encode().unwrap(), &[]).unwrap();
        let rcv = eph_a2_conn.sock.recv().unwrap().unwrap();
        let err = eph_a2_conn.dispatch_received(rcv).unwrap_err();
        assert!(err.to_string().contains("revoked"), "expected revoked error, got {err}");
        let resp = ZResp::decode(&eph_a2.recv().unwrap().unwrap().msg).unwrap();
        assert!(
            matches!(resp, ZResp::Error { code: ErrorCode::Forbidden, ref message } if message.contains("revoked")),
            "expected Forbidden revoked error, got {resp:?}"
        );
        eph_a2_conn.cleanup();
        drop((eph_a2_conn, eph_a2));

        // Live ephemeral sessions survive natural token TTL expiry (long WinRE restores), yet explicit
        // revocation after expiry still advances the epoch and terminates the session immediately.
        let tok_a3 = Ed25519Seed::generate();
        assert_eq!(
            admin_rpc(
                &srv,
                &ZReq::RegisterRestoreToken { client: "client_a".into(), pubkey: tok_a3.public_key().0, ttl_secs: 60 },
            ),
            ZResp::Ok
        );
        let (eph_a3, eph_a3_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&eph_a3, "client_a", &tok_a3),
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly }
        );
        // Prune the now-expired token from AuthStore without sleeping.
        assert!(!srv.auth.lock().unwrap().has_restore_token(
            "client_a",
            tok_a3.public_key(),
            Instant::now() + Duration::from_secs(120),
        ));
        assert_eq!(rpc(&eph_a3, &ZReq::ListSources), ZResp::ListEnd);
        let t1 = Instant::now();
        assert_eq!(admin_rpc(&srv, &ZReq::RevokeRestoreTokens { client: "client_a".into() }), ZResp::Ok);
        eph_a3_t.join().unwrap();
        assert!(t1.elapsed() < Duration::from_secs(2), "post-expiry revoke stalled: {:?}", t1.elapsed());
        drop(eph_a3);

        // Static client_a recovery and client_b ephemeral remain healthy; closing releases all map entries.
        assert_eq!(rpc(&static_a, &ZReq::ListSources), ZResp::ListEnd);
        assert_eq!(rpc(&eph_b, &ZReq::ListSources), ZResp::ListEnd);
        drop((static_a, eph_b));
        static_a_t.join().unwrap();
        eph_b_t.join().unwrap();
        assert!(srv.ephemeral_sessions.lock().unwrap().is_empty(), "ephemeral_sessions leaked entries");
    }

    #[test]
    fn ephemeral_restore_token_revocation_aborts_inflight_block_and_zfs_restores() {
        use std::io::Read;
        use std::process::{Command, Stdio};
        use std::sync::atomic::AtomicU32;

        struct ChildSendZfs {
            inner: Fake,
            child_pid: Arc<AtomicU32>,
        }

        impl ZfsWrap for ChildSendZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }

            fn send(
                &self,
                _snap: &str,
                _from: Option<&str>,
                _flags: SendFlags,
                _resume: Option<(u64, u64)>,
                out: OwnedFd,
            ) -> strata_zfs::Result<Job> {
                let mut child = Command::new("sleep")
                    .arg("60")
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(out))
                    .stderr(Stdio::piped())
                    .spawn()?;
                self.child_pid.store(child.id(), Ordering::Release);
                let mut err = child.stderr.take().unwrap();
                let stderr = std::thread::spawn(move || {
                    let mut s = String::new();
                    let _ = err.read_to_string(&mut s);
                    s
                });
                Ok(Job::Child { child: Some(child), what: "sleep".into(), stderr: Some(stderr) })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::open(dir.path().join("zfs")).unwrap();
        fake.create_pool("tank").unwrap();
        let child_pid = Arc::new(AtomicU32::new(0));
        let z = Arc::new(WrappedZfs(ChildSendZfs { inner: fake, child_pid: child_pid.clone() }));

        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/_clones", &[]).unwrap();
        for client in ["client_a", "client_b"] {
            for ds in [
                format!("tank/strata/{client}"),
                format!("tank/strata/{client}/ds"),
                format!("tank/strata/{client}/blk"),
            ] {
                z.create(&ds, &[]).unwrap();
            }
        }

        let s1 = server_snapshot_name(1_700_000_000, 1);
        let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE;
        let bs_u = bs as usize;

        // Seed 24 x 64 KiB = 1.5 MiB on client_a/vol1 so BlockReaderHandle fills the 1 MiB pipe
        // and blocks mid-stream until cancelled.
        let seed_blk = |client: &str, name: &str, blocks: usize, byte: u8| {
            let ds = format!("tank/strata/{client}/blk/{name}");
            z.create(&ds, &[]).unwrap();
            let dir_p = z.dataset_dir(&ds).unwrap();
            let total = (blocks * bs_u) as u64;
            let mut st = BlockStore::open_path(&dir_p, false, Some((total, bs))).unwrap();
            let blk = vec![byte; bs_u];
            let h = strata_blockio::hash::canonical_hash(&blk);
            for i in 0..blocks {
                st.write_extent((i * bs_u) as u64, &blk, &[h]).unwrap();
            }
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop(st);
            z.snapshot(&[full(&ds, &s1)], &[(PROP_GEN, "1"), (PROP_SOURCE, name)]).unwrap();
        };
        seed_blk("client_a", "vol1", 24, 0xA1);
        seed_blk("client_a", "vol2", 1, 0xA2);
        seed_blk("client_b", "volb", 1, 0xB1);

        // Seed a dataset source for client_a to exercise killable Job::Child ZFS restore.
        z.create("tank/strata/client_a/ds/home", &[]).unwrap();
        z.snapshot(&[full("tank/strata/client_a/ds/home", &s1)], &[(PROP_GEN, "1"), (PROP_SOURCE, "home")]).unwrap();

        let a_rw = Ed25519Seed::generate();
        let a_rec = Ed25519Seed::generate();
        let b_rw = Ed25519Seed::generate();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "maxSessions": 8,
            "serverDir": dir.path().join("server"),
            "clients": {
                "client_a": {
                    "publicKeys": [a_rw.public_key().encode()],
                    "recoveryPublicKeys": [a_rec.public_key().encode()]
                },
                "client_b": {
                    "publicKeys": [b_rw.public_key().encode()]
                }
            }
        }))
        .unwrap();
        let ckeys = cfg.client_keys().unwrap();
        let srv = Server::new(cfg, z, Ed25519Seed::generate(), ckeys);

        let tok_a = Ed25519Seed::generate();
        let tok_b = Ed25519Seed::generate();
        assert_eq!(
            admin_rpc(
                &srv,
                &ZReq::RegisterRestoreToken { client: "client_a".into(), pubkey: tok_a.public_key().0, ttl_secs: 600 },
            ),
            ZResp::Ok
        );
        assert_eq!(
            admin_rpc(
                &srv,
                &ZReq::RegisterRestoreToken { client: "client_b".into(), pubkey: tok_b.public_key().0, ttl_secs: 600 },
            ),
            ZResp::Ok
        );

        // Start 4 concurrent restores: client_a ephemeral block + ZFS, client_a static recovery block,
        // and client_b ephemeral block.
        let (eph_a_blk, eph_a_blk_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&eph_a_blk, "client_a", &tok_a),
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly }
        );
        eph_a_blk
            .send(
                &ZReq::BeginRestore { source: "vol1".into(), snapshot: s1.clone(), from: None }.encode().unwrap(),
                &[],
            )
            .unwrap();
        let rcv_a_blk = eph_a_blk.recv().unwrap().unwrap();
        assert!(matches!(ZResp::decode(&rcv_a_blk.msg).unwrap(), ZResp::BlockRestoreReady { .. }));
        let mut pipe_a_blk = std::fs::File::from(rcv_a_blk.fds.into_iter().next().unwrap());

        let (eph_a_zfs, eph_a_zfs_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&eph_a_zfs, "client_a", &tok_a),
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly }
        );
        eph_a_zfs
            .send(
                &ZReq::BeginRestore { source: "home".into(), snapshot: s1.clone(), from: None }.encode().unwrap(),
                &[],
            )
            .unwrap();
        let rcv_a_zfs = eph_a_zfs.recv().unwrap().unwrap();
        assert_eq!(ZResp::decode(&rcv_a_zfs.msg).unwrap(), ZResp::RestoreReady { raw: false });
        let mut pipe_a_zfs = std::fs::File::from(rcv_a_zfs.fds.into_iter().next().unwrap());
        let pid = child_pid.load(Ordering::Acquire);
        assert_ne!(pid, 0);
        assert!(std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok(), "restore child should be running");

        let (static_a_blk, static_a_blk_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&static_a_blk, "client_a", &a_rec),
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly }
        );
        static_a_blk
            .send(
                &ZReq::BeginRestore { source: "vol2".into(), snapshot: s1.clone(), from: None }.encode().unwrap(),
                &[],
            )
            .unwrap();
        let rcv_static_a = static_a_blk.recv().unwrap().unwrap();
        assert!(matches!(ZResp::decode(&rcv_static_a.msg).unwrap(), ZResp::BlockRestoreReady { .. }));
        let mut pipe_static_a = std::fs::File::from(rcv_static_a.fds.into_iter().next().unwrap());

        let (eph_b_blk, eph_b_blk_t) = spawn_conn(&srv);
        assert_eq!(
            auth_on_sock(&eph_b_blk, "client_b", &tok_b),
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly }
        );
        eph_b_blk
            .send(
                &ZReq::BeginRestore { source: "volb".into(), snapshot: s1.clone(), from: None }.encode().unwrap(),
                &[],
            )
            .unwrap();
        let rcv_b_blk = eph_b_blk.recv().unwrap().unwrap();
        assert!(matches!(ZResp::decode(&rcv_b_blk.msg).unwrap(), ZResp::BlockRestoreReady { .. }));
        let mut pipe_b_blk = std::fs::File::from(rcv_b_blk.fds.into_iter().next().unwrap());

        // Revoke client_a: both in-flight ephemeral restores must abort and exit immediately even
        // while the peer keeps sockets and pipes open.
        let t0 = Instant::now();
        assert_eq!(admin_rpc(&srv, &ZReq::RevokeRestoreTokens { client: "client_a".into() }), ZResp::Ok);
        eph_a_blk_t.join().unwrap();
        eph_a_zfs_t.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2), "in-flight revoke stalled: {:?}", t0.elapsed());

        // Block restore stream was cut short before ReadOp::Done.
        let mut saw_done = false;
        while let Ok(Some(op)) = ReadOp::read_from(&mut pipe_a_blk) {
            if matches!(op, ReadOp::Done) {
                saw_done = true;
                break;
            }
        }
        assert!(!saw_done, "revoked block restore must not emit ReadOp::Done");

        // ZFS restore child was SIGKILLed and reaped, closing pipe_w immediately.
        let mut buf = [0u8; 16];
        assert_eq!(pipe_a_zfs.read(&mut buf).unwrap(), 0);
        assert!(std::fs::read_to_string(format!("/proc/{pid}/stat")).is_err(), "child pid {pid} was not reaped");
        drop((eph_a_blk, pipe_a_blk, eph_a_zfs, pipe_a_zfs));

        // Freed slots for client_a/vol1 and client_a/home; unaffected sessions still hold theirs.
        {
            let slots = srv.slots.lock().unwrap();
            assert!(!slots.contains(&("client_a".into(), "vol1".into())));
            assert!(!slots.contains(&("client_a".into(), "home".into())));
        }

        // Static recoveryPublicKeys restore for client_a and ephemeral restore for client_b complete cleanly.
        for (sock, pipe) in [(&static_a_blk, &mut pipe_static_a), (&eph_b_blk, &mut pipe_b_blk)] {
            let mut got_extent = false;
            loop {
                match ReadOp::read_from(pipe).unwrap().unwrap() {
                    ReadOp::Extent { .. } => got_extent = true,
                    ReadOp::Discard { .. } => {}
                    ReadOp::Done => break,
                }
            }
            assert!(got_extent);
            assert_eq!(rpc(sock, &ZReq::RestoreStatus), ZResp::Ok);
        }

        drop((static_a_blk, pipe_static_a, eph_b_blk, pipe_b_blk));
        static_a_blk_t.join().unwrap();
        eph_b_blk_t.join().unwrap();
        assert!(srv.zfs.children("tank/strata/_clones").unwrap().is_empty());
        assert!(srv.ephemeral_sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn start_receive_pins_objset_type_to_declared_source_kind() {
        use std::io::Write;
        use strata_zstream::record::{DMU_OST_ZFS, DMU_OST_ZVOL};
        use strata_zstream::writer::{Begin, StreamWriter};

        let make_stream = |ost: u32, toguid: u64| {
            let mut b = Begin::new(toguid, 0, "rpool/src@s1");
            b.objset_type = ost;
            StreamWriter::begin(Vec::new(), &b).unwrap().end().unwrap()
        };

        let (_dir, srv, rw_seed, _) = test_server(8);
        init_nas_tree(&*srv.zfs);

        let (rw, rw_t) = connect_authed(&srv, &rw_seed, Role::ReadWrite);
        let run_case = |source: &str, kind: SourceKind, stream: &[u8]| {
            assert!(matches!(
                rpc(
                    &rw,
                    &ZReq::BeginBackup { source: source.into(), kind, raw: false, geometry: None, base_gen: None },
                ),
                ZResp::Ready { server_gen: 0, .. }
            ));
            rw.send(&ZReq::StartReceive.encode().unwrap(), &[]).unwrap();
            let rcv = rw.recv().unwrap().unwrap();
            assert_eq!(ZResp::decode(&rcv.msg).unwrap(), ZResp::ReceiveReady);
            let mut pipe = std::fs::File::from(rcv.fds.into_iter().next().unwrap());
            let _ = pipe.write_all(stream);
            drop(pipe);
            rpc(&rw, &ZReq::Commit { generation: 1, interval_secs: None })
        };

        // Declared Dataset rejects DMU_OST_ZVOL and leaves no dataset behind; accepts DMU_OST_ZFS.
        let bad_fs = run_case("fs1", SourceKind::Dataset, &make_stream(DMU_OST_ZVOL, 101));
        assert!(matches!(bad_fs, ZResp::Error { code: ErrorCode::Validation, .. }), "{bad_fs:?}");
        assert!(!srv.zfs.exists("tank/strata/nas/ds/fs1").unwrap());
        assert!(matches!(
            run_case("fs1", SourceKind::Dataset, &make_stream(DMU_OST_ZFS, 102)),
            ZResp::Committed { .. }
        ));

        // Declared Zvol rejects DMU_OST_ZFS and leaves no dataset behind; accepts DMU_OST_ZVOL.
        let bad_zv = run_case("zv1", SourceKind::Zvol, &make_stream(DMU_OST_ZFS, 201));
        assert!(matches!(bad_zv, ZResp::Error { code: ErrorCode::Validation, .. }), "{bad_zv:?}");
        assert!(!srv.zfs.exists("tank/strata/nas/ds/zv1").unwrap());
        assert!(matches!(run_case("zv1", SourceKind::Zvol, &make_stream(DMU_OST_ZVOL, 202)), ZResp::Committed { .. }));

        drop(rw);
        rw_t.join().unwrap();
    }
}
