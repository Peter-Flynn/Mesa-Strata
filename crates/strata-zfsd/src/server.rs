//! zfsd's connection handler. One thread per netd connection; each connection moves through
//!
//! ```text
//! Start --Connect(tcp fd)--> Connected --Hello--> Authenticated            (auth none)
//!                                         \--> Hello(psk) --CpaceA--> Cpace --Confirm--> Authenticated
//! ```
//!
//! and only an authenticated connection may list, back up or restore, always within its
//! own client's `<pool>/strata/<client>/ds` tree. A connection holds at most one backup or
//! restore session at a time; dropping the connection aborts it.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use strata_proto::cpace::{self, Keys};
use strata_proto::fault;
use strata_proto::hs::{AD_CLIENT, AD_SERVER, PSK_LABEL, RejectReason, channel_id, random16, session_id};
use strata_proto::kdf::{DerivedKey, ServerId};
use strata_proto::local::{LocalListener, LocalSock};
use strata_proto::msg::{AuthMode, ErrorCode, ResumePoint, SUPPORTED_VERSIONS, SourceKind};
use strata_proto::names::{server_snapshot_name, unix_now as now, valid_name};
use strata_proto::zipc::{ZReq, ZResp};
use strata_zfs::{Job, RecvOpts, SendFlags, ZValidate, ZValidateOpts, ZValidateStatus, Zfs, ZfsError};

use crate::auth::{Backoff, Key, peer_of};
use crate::config::ServerConfig;
use crate::ops::{
    SourceSet, finalize_head, finalize_rebase, full, is_ancestor, kind_matches, kind_of, member_source, prune,
    set_rebase, sibling, snapshot_info,
};

const BUSY_RETRY_MS: u32 = 30_000;
const GRACEFUL_WAIT: Duration = Duration::from_secs(5);

pub struct Server {
    pub cfg: ServerConfig,
    pub zfs: Arc<dyn Zfs>,
    pub keys: BTreeMap<String, DerivedKey>,
    pub server_id: ServerId,
    slots: Mutex<HashSet<(String, String)>>,
    backoff: Mutex<Backoff>,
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
        keys: BTreeMap<String, DerivedKey>,
        server_id: ServerId,
    ) -> Arc<Server> {
        Arc::new(Server {
            cfg,
            zfs,
            keys,
            server_id,
            slots: Mutex::new(HashSet::new()),
            backoff: Mutex::new(Backoff::default()),
        })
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
    loop {
        let sock = listener.accept()?;
        let srv = srv.clone();
        std::thread::spawn(move || {
            let mut c = Conn::new(srv, sock);
            if let Err(e) = c.run() {
                log::warn!("connection ended: {e}");
            }
            c.cleanup();
        });
    }
}

struct PendingHello {
    client: String,
    nonce_c: [u8; 16],
    nonce_s: [u8; 16],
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
    /// GUID the next stream must be based on: the head's, or the rebase base's.
    base_guid: u64,
    /// Dataset holding the base snapshot, when a pending rebase receives a clone of it.
    rebase_base: Option<String>,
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
    peer: Option<IpAddr>,
    hello: Option<PendingHello>,
    cpace: Option<(Keys, [u8; 32])>,
    client: Option<String>,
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
        Conn { srv, sock, peer: None, hello: None, cpace: None, client: None, backup: None, restore: None }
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

    fn cleanup(&mut self) {
        let _ = self.abort_backup();
        if let Some(r) = self.restore.take() {
            let _ = r.job.wait();
        }
    }

    fn authed(&self) -> Result<&str, String> {
        self.client.as_deref().ok_or_else(|| "not authenticated".to_string())
    }

    fn reject(&self, reason: RejectReason, retry_after_ms: u32) -> Result<Reply, String> {
        one(ZResp::Reject { reason, retry_after_ms })
    }

    fn handle(&mut self, req: ZReq, mut fds: Vec<OwnedFd>) -> Result<Reply, String> {
        let expects_fd = matches!(req, ZReq::Connect);
        if !expects_fd && !fds.is_empty() {
            return Err("unexpected descriptor".into());
        }
        if self.peer.is_none() && !expects_fd {
            return Err("Connect must come first".into());
        }
        match req {
            ZReq::Connect => {
                if self.peer.is_some() || fds.len() != 1 {
                    return Err("Connect needs exactly one socket, once".into());
                }
                let fd = fds.pop().unwrap();
                self.peer = Some(peer_of(&fd, self.srv.cfg.listen_port)?);
                one(ZResp::Ok)
            }
            ZReq::Hello { version, client, auth, nonce } => self.hello(version, client, auth, nonce),
            ZReq::CpaceA { ya } => self.cpace_a(ya),
            ZReq::Confirm { ta } => self.confirm(ta),
            ZReq::ListSources => self.list_sources(),
            ZReq::ListSnapshots { source } => self.list_snapshots(&source),
            ZReq::BeginBackup { source, kind, raw } => self.begin_backup(source, kind, raw),
            ZReq::DiscardResume => self.discard_resume(),
            ZReq::StartReceive => self.start_receive(),
            ZReq::Commit { generation, interval_secs } => self.commit(generation, interval_secs),
            ZReq::Abort => match self.abort_backup() {
                Some(msg) => err(ErrorCode::Validation, msg),
                None => one(ZResp::Ok),
            },
            ZReq::BeginRestore { source, snapshot, from } => self.begin_restore(&source, &snapshot, from.as_deref()),
            ZReq::Rebase { source, snapshot } => self.rebase(&source, &snapshot),
            ZReq::RestoreStatus => {
                let r = self.restore.take().ok_or("no restore running")?;
                match r.job.wait() {
                    Ok(()) => one(ZResp::Ok),
                    Err(e) => err(ErrorCode::Internal, format!("send failed: {e}")),
                }
            }
        }
    }

    fn hello(&mut self, version: u16, client: String, auth: AuthMode, nonce_c: [u8; 16]) -> Result<Reply, String> {
        if self.client.is_some() || self.hello.is_some() {
            return Err("Hello sent twice".into());
        }
        if !SUPPORTED_VERSIONS.contains(&version) {
            return self.reject(RejectReason::UnsupportedVersion, 0);
        }
        let peer = self.peer.unwrap();
        let Some(ccfg) = self.srv.cfg.clients.get(&client).filter(|_| valid_name(&client)) else {
            log::warn!("{peer}: unknown client {client:?}");
            return self.reject(RejectReason::UnknownClient, 0);
        };
        {
            let b = self.srv.backoff.lock().unwrap();
            let now = Instant::now();
            let wait = [Key::Client(client.clone()), Key::Addr(peer)].iter().filter_map(|k| b.wait(k, now)).max();
            if let Some(w) = wait {
                return self.reject(RejectReason::BackingOff, w.as_millis().min(u32::MAX as u128) as u32);
            }
        }
        let insecure = ccfg.insecure;
        if insecure != (auth == AuthMode::None) {
            log::warn!("{peer}: client {client} asked for {auth:?}, configured insecure={insecure}");
            return self.reject(RejectReason::AuthModeMismatch, 0);
        }
        let nonce_s = random16();
        let version = version.min(*SUPPORTED_VERSIONS.iter().max().unwrap());
        if insecure {
            if !crate::config::allowed(&ccfg.allow_from, peer) {
                log::warn!("{peer}: insecure client {client} not allowed from this address");
                return self.reject(RejectReason::AddressNotAllowed, 0);
            }
            log::info!("{peer}: client {client} connected without authentication (insecure)");
            self.client = Some(client);
            return one(ZResp::HelloOk { version, server_id: self.srv.server_id, nonce: nonce_s, insecure: true });
        }
        if !self.srv.keys.contains_key(&client) {
            return self.reject(RejectReason::Internal, 0);
        }
        self.hello = Some(PendingHello { client, nonce_c, nonce_s });
        one(ZResp::HelloOk { version, server_id: self.srv.server_id, nonce: nonce_s, insecure: false })
    }

    fn cpace_a(&mut self, ya: [u8; 32]) -> Result<Reply, String> {
        if self.cpace.is_some() {
            return Err("CpaceA sent twice".into());
        }
        let h = self.hello.as_ref().ok_or("CpaceA before Hello")?;
        let peer = self.peer.unwrap();
        {
            // Counted as a failure until Confirm succeeds, so a guesser that hangs up
            // after seeing Tb still pays the backoff.
            let mut b = self.srv.backoff.lock().unwrap();
            let now = Instant::now();
            b.fail(Key::Client(h.client.clone()), now);
            b.fail(Key::Addr(peer), now);
        }
        let prs = self.srv.keys[&h.client];
        let ci = channel_id(&h.client, &self.srv.server_id);
        let sid = session_id(&h.nonce_c, &h.nonce_s);
        match cpace::respond(&prs, &ci, &sid, &ya, AD_CLIENT, AD_SERVER) {
            Ok((yb, keys)) => {
                let tb = keys.tag(&yb, AD_SERVER);
                self.cpace = Some((keys, ya));
                one(ZResp::CpaceB { yb, tb })
            }
            Err(_) => self.reject(RejectReason::AuthFailed, 0),
        }
    }

    fn confirm(&mut self, ta: [u8; 64]) -> Result<Reply, String> {
        let (keys, ya) = self.cpace.take().ok_or("Confirm before CpaceA")?;
        let h = self.hello.take().ok_or("Confirm before Hello")?;
        let peer = self.peer.unwrap();
        if keys.verify(&ya, AD_CLIENT, &ta).is_err() {
            log::warn!("{peer}: client {} failed authentication", h.client);
            return self.reject(RejectReason::AuthFailed, 0);
        }
        {
            let mut b = self.srv.backoff.lock().unwrap();
            b.succeed(&Key::Client(h.client.clone()));
            b.succeed(&Key::Addr(peer));
        }
        log::info!("{peer}: client {} authenticated", h.client);
        let psk = keys.derive(PSK_LABEL);
        self.client = Some(h.client);
        one(ZResp::Authenticated { psk })
    }

    /// The outer error is a protocol violation (unauthenticated, bad name); the inner one
    /// is a ZFS failure the client gets as an `Internal` error.
    fn source_set(&self, source: &str) -> Result<Result<SourceSet, Reply>, String> {
        let client = self.authed()?;
        if !valid_name(source) {
            return Err(format!("invalid source name {source:?}"));
        }
        Ok(SourceSet::load(&*self.srv.zfs, &self.srv.cfg.client_ds(client), source)
            .map_err(|e| vec![(ZResp::error(ErrorCode::Internal, e.to_string()), None)]))
    }

    fn list_sources(&self) -> Result<Reply, String> {
        let client = self.authed()?.to_string();
        let zfs = &*self.srv.zfs;
        let parent = self.srv.cfg.client_ds(&client);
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
        let client = self.client.clone().unwrap();
        let client_ds = self.srv.cfg.client_ds(&client);
        let b = self.backup.as_mut().unwrap();
        let zfs = &*self.srv.zfs;
        let loaded = (|| -> anyhow::Result<_> {
            let pending = finalize_rebase(zfs, &client_ds, &b.source)?;
            let set = SourceSet::load(zfs, &client_ds, &b.source)?;
            let resume = set.resume(zfs)?;
            Ok((pending, set, resume))
        })();
        let (pending, set, resume) = match loaded {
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
        let shown = pending.as_ref().or(head);
        b.generation = set.generation();
        b.base_guid = shown.map_or(0, |(_, s)| s.guid);
        b.rebase_base = pending.as_ref().map(|(ds, s)| full(ds, &s.name));
        b.head_ds = head.map(|(ds, _)| ds.clone());
        b.resume = resume;
        one(ZResp::Ready {
            server_gen: set.generation(),
            head: shown.map(|(_, s)| (s.name.clone(), s.guid)),
            resume: b.resume.as_ref().map(|(_, r)| *r),
        })
    }

    fn begin_backup(&mut self, source: String, kind: SourceKind, raw: bool) -> Result<Reply, String> {
        let set = match self.source_set(&source)? {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        let client = self.client.clone().unwrap();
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
            rebase_base: None,
            head_ds: None,
            resume: None,
            recv: None,
        });
        self.ready()
    }

    fn discard_resume(&mut self) -> Result<Reply, String> {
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
        let client = self.client.clone().unwrap();
        let client_ds = self.srv.cfg.client_ds(&client);
        let b = self.backup.as_mut().ok_or("no backup session")?;
        if b.recv.is_some() {
            return Err("receive already started".into());
        }
        let generation = b.generation + 1;
        let snap = server_snapshot_name(now(), generation);
        let mut opts =
            RecvOpts { resumable: true, no_mount: true, props: vec![("readonly".into(), "on".into())], origin: None };
        let had_resume = b.resume.is_some();
        let (target_ds, expected_fromguid, expected_toguid, allow_raw) = match (&b.resume, &b.rebase_base, &b.head_ds) {
            (Some((ds, r)), _, _) => {
                if r.raw && (!b.raw || !self.srv.cfg.allows_raw(&client, &b.source)) {
                    return err(ErrorCode::BadRequest, format!("raw streams are not allowed for source {}", b.source));
                }
                (ds.clone(), r.fromguid, Some(r.toguid), r.raw && b.raw)
            }
            (None, Some(base), _) => {
                opts.origin = Some(base.clone());
                (sibling(&client_ds, &b.source, generation), b.base_guid, None, b.raw)
            }
            (None, None, Some(head)) => (head.clone(), b.base_guid, None, b.raw),
            (None, None, None) => (format!("{client_ds}/{}", b.source), 0, None, b.raw),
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
        let client = self.client.clone().unwrap();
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
        let set = match self.source_set(source)? {
            Ok(s) => s,
            Err(r) => return Ok(r),
        };
        if self.backup.is_some() || self.restore.is_some() {
            return Err("a session is already open".into());
        }
        let client = self.client.clone().unwrap();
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
                Some((fds, fs)) => match is_ancestor(zfs, to_ds, to.createtxg, fs.guid) {
                    Ok(true) => Some((fds, fs)),
                    Ok(false) => return err(ErrorCode::Conflict, format!("{f} is not an ancestor of {snapshot}")),
                    Err(e) => return err(ErrorCode::Internal, e.to_string()),
                },
                None => return err(ErrorCode::NotFound, format!("no snapshot {f} of {source}")),
            },
        };
        let client = self.client.clone().unwrap();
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
        Ok(vec![(ZResp::RestoreReady { fromguid: from_snap.map_or(0, |(_, s)| s.guid), toguid: to.guid }, Some(r))])
    }
}
