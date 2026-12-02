//! zfsd's connection handler. Bounded IPC worker pool over `zfsd.sock`, plus an isolated
//! admin listener (`admin.sock`) for ephemeral restore token management.
//!
//! Each `zfsd.sock` connection moves through:
//! ```text
//! Start -> GetServerKey -> SignTlsServerVerify (prefix-locked, once)
//!       -> Challenge (5s TTL, single-use) -> VerifyClient -> Authenticated(client, Role)
//! ```
//!
//! `Role::RestoreOnly` permits only `ListSources`, `ListSnapshots`, `BeginRestore`,
//! `RestoreStatus`, and `Abort`; all mutating operations require `Role::ReadWrite`.

use std::collections::{BTreeMap, HashSet};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use strata_proto::crypto::{
    Ed25519PublicKey, Ed25519Seed, Role, TlsEkm, client_auth_message, is_valid_tls13_server_verify,
};
use strata_proto::fault;
use strata_proto::local::{LocalListener, LocalSock};
use strata_proto::msg::{ErrorCode, RejectReason, ResumePoint, SUPPORTED_VERSIONS, SourceKind};
use strata_proto::names::{server_snapshot_name, unix_now as now, valid_name};
use strata_proto::zipc::{ZReq, ZResp};
use strata_zfs::{Job, RecvOpts, SendFlags, ZValidate, ZValidateOpts, ZValidateStatus, Zfs, ZfsError};

use crate::auth::{AuthStore, MAX_RESTORE_TOKEN_TTL_SECS};
use crate::config::{ClientKeys, ServerConfig};
use crate::ops::{
    SourceSet, finalize_head, finalize_rebase, full, is_ancestor, kind_matches, kind_of, member_source, prune,
    set_rebase, sibling, snapshot_info,
};

const BUSY_RETRY_MS: u32 = 30_000;
// Allows busy HDD pools to finish syncing the final TXG and persist receive_resume_token before SIGKILL.
const GRACEFUL_WAIT: Duration = Duration::from_secs(20);
pub const MAX_IPC_CONNS: usize = 64;

struct IpcSemaphore {
    active: Mutex<usize>,
    max: usize,
}

struct IpcPermit {
    sem: Arc<IpcSemaphore>,
}

impl IpcSemaphore {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self { active: Mutex::new(0), max: max.max(1) })
    }

    fn try_acquire(self: &Arc<Self>) -> Option<IpcPermit> {
        let mut active = self.active.lock().unwrap();
        if *active >= self.max {
            return None;
        }
        *active += 1;
        Some(IpcPermit { sem: self.clone() })
    }
}

impl Drop for IpcPermit {
    fn drop(&mut self) {
        let mut active = self.sem.active.lock().unwrap();
        *active -= 1;
    }
}

pub struct Server {
    pub cfg: ServerConfig,
    pub zfs: Arc<dyn Zfs>,
    server_seed: Ed25519Seed,
    server_pubkey: Ed25519PublicKey,
    client_keys: BTreeMap<String, ClientKeys>,
    slots: Mutex<HashSet<(String, String)>>,
    auth: Mutex<AuthStore>,
    next_conn_id: AtomicU64,
    ipc_sem: Arc<IpcSemaphore>,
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
        let server_pubkey = server_seed.public_key();
        Arc::new(Server {
            cfg,
            zfs,
            server_seed,
            server_pubkey,
            client_keys,
            slots: Mutex::new(HashSet::new()),
            auth: Mutex::new(AuthStore::new(Instant::now())),
            next_conn_id: AtomicU64::new(1),
            ipc_sem: IpcSemaphore::new(max_ipc_conns),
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
        let sock = listener.accept()?;
        let Some(permit) = srv.ipc_sem.try_acquire() else {
            log::warn!("zfsd IPC connection cap ({}) reached; dropping connection", srv.ipc_sem.max);
            drop(sock);
            continue;
        };
        let srv = srv.clone();
        std::thread::spawn(move || {
            let _permit = permit;
            let mut c = Conn::new(srv, sock);
            if let Err(e) = c.run() {
                log::warn!("connection ended: {e}");
            }
            c.cleanup();
        });
    }
}

fn serve_admin(srv: Arc<Server>, listener: LocalListener) -> anyhow::Result<()> {
    let my_uid = rustix::process::geteuid().as_raw();
    loop {
        let sock = listener.accept()?;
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

struct ActiveRecv {
    zval: ZValidate,
    job: Job,
    target_ds: String,
    target_snap: String,
    had_resume: bool,
}

struct Backup {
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

struct Restore {
    _slot: Slot,
    job: Job,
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
        }
    }

    fn run(&mut self) -> anyhow::Result<()> {
        while let Some(rcv) = self.sock.recv()? {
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

    fn abort_backup(&mut self) -> Option<String> {
        let mut b = self.backup.take()?;
        let mut r = b.recv.take()?;
        match r.zval.wait_graceful(GRACEFUL_WAIT) {
            Ok(ZValidateStatus::Truncated) => {
                // Keep zfs receive -s resume state by letting zfs receive flush and exit cleanly.
                let _ = r.job.wait_graceful(GRACEFUL_WAIT);
                log::info!("{}: backup into {} interrupted; resume state preserved", b.source, r.target_snap);
                None
            }
            Ok(ZValidateStatus::Invalid(msg)) => {
                r.job.kill();
                let _ = r.job.wait();
                if !r.had_resume {
                    self.abort_fresh_partial(&r.target_ds);
                }
                log::warn!("{}: backup stream into {} rejected: {msg}", b.source, r.target_snap);
                Some(msg)
            }
            Ok(ZValidateStatus::Ok) => {
                r.job.kill();
                let _ = r.job.wait();
                if !r.had_resume {
                    self.abort_fresh_partial(&r.target_ds);
                }
                log::info!("{}: backup into {} aborted", b.source, r.target_snap);
                None
            }
            Err(e) => {
                r.job.kill();
                let _ = r.job.wait();
                log::warn!("{}: reaping validator for {}: {e}", b.source, r.target_snap);
                Some(format!("validator failed: {e}"))
            }
        }
    }

    fn abort_restore(&mut self) {
        if let Some(mut r) = self.restore.take() {
            r.job.kill();
            let _ = r.job.wait();
        }
    }

    fn cleanup(&mut self) {
        self.srv.auth.lock().unwrap().drop_challenge(self.conn_id);
        let _ = self.abort_backup();
        self.abort_restore();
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
            ZReq::BeginBackup { source, kind, raw, .. } => self.begin_backup(source, kind, raw),
            ZReq::DiscardResume => self.discard_resume(),
            ZReq::StartReceive => self.start_receive(),
            ZReq::Commit { generation, interval_secs } => self.commit(generation, interval_secs),
            ZReq::Abort => {
                let _ = self.authed()?;
                self.abort_restore();
                match self.abort_backup() {
                    Some(msg) => err(ErrorCode::Validation, msg),
                    None => one(ZResp::Ok),
                }
            }
            ZReq::BeginRestore { source, snapshot, from } => self.begin_restore(&source, &snapshot, from.as_deref()),
            ZReq::Rebase { source, snapshot } => self.rebase(&source, &snapshot),
            ZReq::RestoreStatus => {
                let _ = self.authed()?;
                let r = self.restore.take().ok_or("no restore running")?;
                match r.job.wait() {
                    Ok(()) => one(ZResp::Ok),
                    Err(e) => err(ErrorCode::Internal, format!("send failed: {e}")),
                }
            }
            ZReq::StartBlockWrite | ZReq::BlockCheckpoint { .. } | ZReq::HashRange { .. } => {
                let _ = self.authed()?;
                err(ErrorCode::BadRequest, "block operations not yet enabled")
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

    fn source_set(&self, source: &str) -> Result<Result<SourceSet, Reply>, String> {
        let (client, _) = self.authed()?;
        if !valid_name(source) {
            return Err(format!("invalid source name {source:?}"));
        }
        Ok(SourceSet::load(&*self.srv.zfs, &self.srv.cfg.client_ds(client), source)
            .map_err(|e| vec![(ZResp::error(ErrorCode::Internal, e.to_string()), None)]))
    }

    fn list_sources(&self) -> Result<Reply, String> {
        let (client, _) = self.authed()?;
        let zfs = &*self.srv.zfs;
        let parent = self.srv.cfg.client_ds(client);
        let children = match zfs.exists(&parent) {
            Ok(true) => zfs.children(&parent).map_err(|e| e.to_string()),
            Ok(false) => Ok(Vec::new()),
            Err(e) => Err(e.to_string()),
        };
        let children = match children {
            Ok(c) => c,
            Err(e) => return err(ErrorCode::Internal, e),
        };
        let names: std::collections::BTreeSet<String> = children
            .iter()
            .filter_map(|c| member_source(c.rsplit('/').next().unwrap_or_default()).map(str::to_string))
            .collect();
        let mut out = Vec::new();
        for name in names {
            let Ok(set) = SourceSet::load(zfs, &parent, &name) else { continue };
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
        out.push((ZResp::ListEnd, None));
        Ok(out)
    }

    fn list_snapshots(&self, source: &str) -> Result<Reply, String> {
        let set = match self.source_set(source)? {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        if set.members.is_empty() {
            return err(ErrorCode::NotFound, format!("no source {source}"));
        }
        let mut out: Reply = set.snaps.iter().map(|(_, s)| (ZResp::Snapshot(snapshot_info(s)), None)).collect();
        out.push((ZResp::ListEnd, None));
        Ok(out)
    }

    fn ready(&mut self) -> Result<Reply, String> {
        let client = self.authed()?.0.to_string();
        let client_ds = self.srv.cfg.client_ds(&client);
        let b = self.backup.as_mut().unwrap();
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

    fn begin_backup(&mut self, source: String, kind: SourceKind, raw: bool) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        if kind == SourceKind::Block {
            return err(ErrorCode::BadRequest, "block backups not yet enabled");
        }
        let set = match self.source_set(&source)? {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        if raw && !self.srv.cfg.allows_raw(&client, &source) {
            return err(ErrorCode::BadRequest, format!("raw streams are not allowed for source {source}"));
        }
        let zfs = &*self.srv.zfs;
        match zfs.exists(&set.client_ds) {
            Ok(true) => {}
            Ok(false) => {
                return err(
                    ErrorCode::NotFound,
                    format!("no dataset tree for client {client}; strata-init creates it"),
                );
            }
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        }
        if let Ok(Some(t)) = set.kind(zfs)
            && !kind_matches(kind, t)
        {
            return err(ErrorCode::Conflict, format!("source {source} is stored as a {t:?}, not a {kind:?}"));
        }
        let Some(slot) = self.srv.acquire(&client, &source) else {
            return one(ZResp::Busy { retry_after_ms: BUSY_RETRY_MS });
        };
        fault::point("zfsd.begin");
        self.backup = Some(Backup {
            _slot: slot,
            source,
            raw,
            generation: 0,
            base_guid: 0,
            rebase_pending: false,
            head_ds: None,
            resume: None,
            recv: None,
        });
        self.ready()
    }

    fn discard_resume(&mut self) -> Result<Reply, String> {
        if let Err(r) = self.require_read_write()? {
            return Ok(r);
        }
        let b = self.backup.as_ref().ok_or("no backup session")?;
        if b.recv.is_some() {
            return Err("receive already started".into());
        }
        if let Some((ds, _)) = &b.resume
            && let Err(e) = self.srv.zfs.receive_abort(ds)
        {
            return err(ErrorCode::Internal, e.to_string());
        }
        self.ready()
    }

    fn start_receive(&mut self) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let client_ds = self.srv.cfg.client_ds(&client);
        let b = self.backup.as_mut().ok_or("no backup session")?;
        if b.recv.is_some() {
            return Err("receive already started".into());
        }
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
                let mut job = rx.job;
                drop(rx.stdin);
                job.kill();
                let _ = job.wait();
                return err(ErrorCode::Internal, e.to_string());
            }
        };
        let zopts =
            ZValidateOpts { fromguid: expected_fromguid, toguid: expected_toguid, allow_raw, drop_to_nobody: false };
        let zval = match ZValidate::spawn(&zopts, pipe1_r, rx.stdin) {
            Ok(z) => z,
            Err(e) => {
                let mut job = rx.job;
                job.kill();
                let _ = job.wait();
                return err(ErrorCode::Internal, format!("spawning strata-zvalidate: {e}"));
            }
        };
        fault::point("zfsd.receive.started");
        b.recv = Some(ActiveRecv { zval, job: rx.job, target_ds, target_snap: target, had_resume });
        // zfsd keeps no copy of pipe1_w: once netd closes it, strata-zvalidate sees EOF.
        Ok(vec![(ZResp::ReceiveReady, Some(pipe1_w))])
    }

    fn commit(&mut self, generation: u64, interval: Option<u64>) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let mut b = self.backup.take().ok_or("no backup session")?;
        let mut r = b.recv.take().ok_or("nothing was received")?;
        match r.zval.wait() {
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
        let client_ds = self.srv.cfg.client_ds(&client);
        let zfs = &*self.srv.zfs;
        let gen_s = (b.generation + 1).to_string();
        let time_s = now().to_string();
        let interval_s = interval.map(|i| i.to_string());
        let mut props = vec![
            ("strata:gen", gen_s.as_str()),
            ("strata:time", time_s.as_str()),
            ("strata:source", b.source.as_str()),
        ];
        if let Some(i) = &interval_s {
            props.push(("strata:interval", i));
        }
        if let Err(e) = zfs.set_props(&target, &props) {
            log::warn!("{target}: setting properties: {e}");
        }
        fault::point("zfsd.commit.props");
        if let Err(e) = finalize_rebase(zfs, &client_ds, &b.source) {
            log::warn!("{client_ds}/{}: completing the rebase: {e}", b.source);
        }
        let set = match SourceSet::load(zfs, &client_ds, &b.source) {
            Ok(s) => s,
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        };
        if let Err(e) = finalize_head(zfs, &set) {
            log::warn!("{client_ds}/{}: holds: {e}", b.source);
        }
        fault::point("zfsd.commit.held");
        match prune(zfs, &set, self.srv.cfg.retention(&client), now()) {
            Ok(gone) if !gone.is_empty() => {
                log::info!("{client_ds}/{}: retention destroyed {}", b.source, gone.join(" "))
            }
            Ok(_) => {}
            Err(e) => log::warn!("{client_ds}/{}: retention: {e}", b.source),
        }
        fault::point("zfsd.commit.pruned");
        log::info!("{target}: committed");
        let snap = target.split_once('@').map(|x| x.1.to_string()).unwrap_or_default();
        one(ZResp::Committed { snapshot: snap })
    }

    fn rebase(&mut self, source: &str, snapshot: &str) -> Result<Reply, String> {
        let client = match self.require_read_write()? {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let set = match self.source_set(source)? {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        let Some(_slot) = self.srv.acquire(&client, source) else {
            return one(ZResp::Busy { retry_after_ms: BUSY_RETRY_MS });
        };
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

    fn begin_restore(&mut self, source: &str, snapshot: &str, from: Option<&str>) -> Result<Reply, String> {
        let set = match self.source_set(source)? {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        let zfs = &*self.srv.zfs;
        if set.members.is_empty() {
            return err(ErrorCode::NotFound, format!("no source {source}"));
        }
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
        let client = self.authed()?.0.to_string();
        let Some(slot) = self.srv.acquire(&client, source) else {
            return one(ZResp::Busy { retry_after_ms: BUSY_RETRY_MS });
        };
        let raw = zfs.get_prop(to_ds, "encryption").ok().flatten().is_some_and(|e| e != "off");
        let (r, w) = match strata_zfs::pipe() {
            Ok(p) => p,
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        };
        let from_full = from_snap.map(|(d, s)| full(d, &s.name));
        let job = match zfs.send(&full(to_ds, snapshot), from_full.as_deref(), SendFlags::standard(raw), None, w) {
            Ok(j) => j,
            Err(e) => return err(ErrorCode::Internal, e.to_string()),
        };
        self.restore = Some(Restore { _slot: slot, job });
        Ok(vec![(ZResp::RestoreReady { raw }, Some(r))])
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
}
