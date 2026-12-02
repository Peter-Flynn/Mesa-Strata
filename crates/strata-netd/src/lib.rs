//! strata-netd: front-door rate-limiting TCP acceptor and isolated per-connection `--worker`.
//!
//! The parent acceptor enforces bounded LRU per-IP (`/32` v4, `/64` v6) token buckets and
//! global pre-auth caps, opens one Unix connection to `zfsd.sock` per accepted TCP connection,
//! and spawns `strata-netd --worker` inheriting only the accepted TCP fd and that single
//! pre-connected `zfsd` IPC fd. Workers hold no ZFS rights, no long-term keys, and cannot
//! open new `zfsd.sock` connections.

pub mod limit;
pub mod sandbox;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use strata_proto::crypto::Ed25519PublicKey;
use strata_proto::fault;
use strata_proto::hs::server_handshake;
use strata_proto::local::LocalSock;
use strata_proto::msg::{ErrorCode, HeadRef, Msg, RestoreMode, SourceInfo, ZFS_CHUNK};
use strata_proto::names::valid_name;
use strata_proto::session::{Compression, Session};
use strata_proto::zipc::{ZReq, ZResp};

use crate::limit::{PreAuthPermit, RateLimiter};

const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const COMPRESS_THREADS: usize = 2;
/// Forwarded-byte count at which the `netd.receive.midstream` fault point fires.
const MIDSTREAM: u64 = 1 << 20;

pub fn init_logging() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).format_timestamp(None).init();
}

struct Zfsd {
    sock: Mutex<LocalSock>,
}

impl Zfsd {
    fn call_fd(&self, req: &ZReq, fd: Option<&OwnedFd>) -> anyhow::Result<(ZResp, Option<OwnedFd>)> {
        let sock = self.sock.lock().unwrap();
        let msg = req.encode()?;
        match fd {
            Some(f) => sock.send(&msg, &[f.as_fd()])?,
            None => sock.send(&msg, &[])?,
        }
        let r = sock.recv()?.context("zfsd closed the connection")?;
        let resp = ZResp::decode(&r.msg)?;
        let mut fds = r.fds;
        if fds.len() > 1 {
            bail!("zfsd sent more than one descriptor");
        }
        Ok((resp, fds.pop()))
    }

    fn call(&self, req: &ZReq) -> anyhow::Result<ZResp> {
        let (resp, fd) = self.call_fd(req, None)?;
        if fd.is_some() {
            bail!("unexpected descriptor from zfsd");
        }
        Ok(resp)
    }

    fn list(&self, req: &ZReq) -> anyhow::Result<Result<Vec<ZResp>, Msg>> {
        let sock = self.sock.lock().unwrap();
        let msg = req.encode()?;
        sock.send(&msg, &[])?;
        let mut out = Vec::new();
        loop {
            let r = sock.recv()?.context("zfsd closed the connection")?;
            let resp = ZResp::decode(&r.msg)?;
            match resp {
                ZResp::ListEnd => return Ok(Ok(out)),
                ZResp::Error { code, message } => return Ok(Err(Msg::Error { code, message })),
                ZResp::Source { .. } | ZResp::Snapshot(_) => out.push(resp),
                other => bail!("unexpected zfsd reply in a list: {other:?}"),
            }
        }
    }
}

struct Receiving {
    pipe: File,
    forwarded: u64,
}

struct Backup {
    rx: Option<Receiving>,
}

fn ready(s: &mut Session, r: ZResp) -> anyhow::Result<Option<Backup>> {
    match r {
        ZResp::Ready { server_gen, head, resume, in_progress } => {
            s.writer.send_now(&Msg::Ready {
                server_gen,
                head: head.map(|(name, guid)| HeadRef { name, guid }),
                resume,
                in_progress,
            })?;
            Ok(Some(Backup { rx: None }))
        }
        other => {
            s.writer.send_now(&zresp_to_msg(other))?;
            Ok(None)
        }
    }
}

fn zresp_to_msg(r: ZResp) -> Msg {
    match r {
        ZResp::Error { code, message } => Msg::Error { code, message },
        ZResp::Busy { retry_after_ms } => Msg::Busy { retry_after_ms },
        other => Msg::Error { code: ErrorCode::Internal, message: format!("unexpected zfsd reply {other:?}") },
    }
}

fn session(mut s: Session, z: &Zfsd, client: &str) -> anyhow::Result<()> {
    let mut backup: Option<Backup> = None;
    loop {
        let msg = match s.reader.recv() {
            Ok(m) => m,
            Err(strata_proto::Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        match msg {
            Msg::ListSources => {
                let reply = match z.list(&ZReq::ListSources)? {
                    Ok(items) => Msg::Sources(
                        items
                            .into_iter()
                            .filter_map(|r| match r {
                                ZResp::Source { name, kind, snapshots, newest } => {
                                    Some(SourceInfo { name, kind, snapshots, newest })
                                }
                                _ => None,
                            })
                            .collect(),
                    ),
                    Err(m) => m,
                };
                s.writer.send_now(&reply)?;
            }
            Msg::ListSnapshots { source } => {
                let reply = match z.list(&ZReq::ListSnapshots { source })? {
                    Ok(items) => Msg::Snapshots(
                        items
                            .into_iter()
                            .filter_map(|r| match r {
                                ZResp::Snapshot(i) => Some(i),
                                _ => None,
                            })
                            .collect(),
                    ),
                    Err(m) => m,
                };
                s.writer.send_now(&reply)?;
            }
            Msg::BeginBackup { source, kind, raw, geometry, base_gen } => {
                if backup.is_some() {
                    bail!("BeginBackup during a backup");
                }
                if !valid_name(&source) {
                    s.writer
                        .send_now(&Msg::Error { code: ErrorCode::BadRequest, message: "invalid source name".into() })?;
                    continue;
                }
                log::info!("{client}: backup of {source} requested");
                let r = z.call(&ZReq::BeginBackup { source, kind, raw, geometry, base_gen })?;
                backup = ready(&mut s, r)?;
            }
            Msg::DiscardResume => {
                if backup.as_ref().is_none_or(|b| b.rx.is_some()) {
                    bail!("DiscardResume outside a backup that hasn't started streaming");
                }
                let r = z.call(&ZReq::DiscardResume)?;
                backup = ready(&mut s, r)?;
            }
            Msg::ZfsChunk(data) => {
                let Some(b) = backup.as_mut() else { bail!("ZfsChunk outside a backup") };
                if b.rx.is_none() {
                    let (resp, fd) = z.call_fd(&ZReq::StartReceive, None)?;
                    match (resp, fd) {
                        (ZResp::ReceiveReady, Some(fd)) => {
                            fault::point("netd.receive.started");
                            b.rx = Some(Receiving { pipe: File::from(fd), forwarded: 0 });
                        }
                        (other, _) => {
                            s.writer.send_now(&zresp_to_msg(other))?;
                            backup = None;
                            continue;
                        }
                    }
                }
                let rx = b.rx.as_mut().unwrap();
                let res = rx.pipe.write_all(&data);
                let before = rx.forwarded;
                rx.forwarded += data.len() as u64;
                if before < MIDSTREAM && rx.forwarded >= MIDSTREAM {
                    fault::point("netd.receive.midstream");
                }
                if let Err(e) = res {
                    // Close pipe1.w before Abort so zfsd can reap strata-zvalidate and recover
                    // any validation diagnostic.
                    drop(backup.take());
                    let reply = match z.call(&ZReq::Abort)? {
                        ZResp::Error { code, message } => Msg::Error { code, message },
                        _ => Msg::Error { code: ErrorCode::Internal, message: format!("receive pipe closed: {e}") },
                    };
                    log::warn!("{client}: backup stream refused: {reply:?}");
                    s.writer.send_now(&reply)?;
                    return Ok(());
                }
            }
            Msg::Commit { generation, meta } => {
                let Some(mut b) = backup.take() else { bail!("Commit outside a backup") };
                let Some(rx) = b.rx.take() else { bail!("Commit before any stream data") };
                // Close pipe1.w before Commit so strata-zvalidate sees EOF after DRR_END.
                drop(rx.pipe);
                fault::point("netd.commit.sent");
                match z.call(&ZReq::Commit { generation, interval_secs: meta.interval_secs })? {
                    ZResp::Committed { snapshot } => {
                        log::info!("{client}: committed {snapshot}");
                        s.writer.send_now(&Msg::Committed { snapshot })?;
                    }
                    other => s.writer.send_now(&zresp_to_msg(other))?,
                }
            }
            Msg::Abort => {
                drop(backup.take());
                let _ = z.call(&ZReq::Abort)?;
                return Ok(());
            }
            Msg::Rebase { source, snapshot } => {
                if backup.is_some() {
                    bail!("Rebase during a backup");
                }
                log::info!("{client}: rebase of {source} onto {snapshot} requested");
                let reply = match z.call(&ZReq::Rebase { source, snapshot })? {
                    ZResp::Ok => Msg::Rebased,
                    other => zresp_to_msg(other),
                };
                s.writer.send_now(&reply)?;
            }
            Msg::BeginRestore { source, snapshot, mode } => {
                if backup.is_some() {
                    bail!("BeginRestore during a backup");
                }
                let from = match mode {
                    RestoreMode::Full => None,
                    RestoreMode::Delta { from } => Some(from),
                };
                log::info!("{client}: restore of {source}@{snapshot} requested");
                match z.call_fd(&ZReq::BeginRestore { source, snapshot, from }, None)? {
                    (ZResp::RestoreReady { raw }, Some(fd)) => {
                        if raw {
                            s.writer.set_compression(Compression::Off);
                        }
                        let mut pipe = File::from(fd);
                        let mut buf = vec![0u8; ZFS_CHUNK];
                        loop {
                            let n = pipe.read(&mut buf)?;
                            if n == 0 {
                                break;
                            }
                            s.writer.send(&Msg::ZfsChunk(buf[..n].to_vec()))?;
                        }
                        s.writer.flush()?;
                        if raw {
                            s.writer.set_compression(Compression::Fast);
                        }
                        let reply = match z.call(&ZReq::RestoreStatus)? {
                            ZResp::Ok => Msg::RestoreDone,
                            other => zresp_to_msg(other),
                        };
                        s.writer.send_now(&reply)?;
                    }
                    (other, _) => s.writer.send_now(&zresp_to_msg(other))?,
                }
            }
            other => bail!("unexpected message {other:?}"),
        }
    }
}

/// Serves one already-accepted TCP connection over its single pre-connected `zfsd` IPC socket.
/// When `notify_stdout` is true (isolated `--worker`), writes 1 byte to stdout once
/// authentication completes so the parent acceptor releases the pre-auth slot.
pub fn serve_connected(tcp: TcpStream, zfsd_sock: LocalSock, notify_stdout: bool) -> anyhow::Result<()> {
    let peer = tcp.peer_addr().ok();
    let z = Arc::new(Zfsd { sock: Mutex::new(zfsd_sock) });
    let server_pk = match z.call(&ZReq::GetServerKey)? {
        ZResp::ServerKey { pubkey } => Ed25519PublicKey(pubkey),
        other => bail!("unexpected zfsd reply to GetServerKey: {other:?}"),
    };
    let z_sign = z.clone();
    let authed = server_handshake(
        tcp,
        server_pk,
        move |payload| match z_sign.call(&ZReq::SignTlsServerVerify { payload: payload.to_vec() }) {
            Ok(ZResp::Signed { sig }) => Ok(sig),
            Ok(ZResp::Reject { reason }) => Err(format!("zfsd rejected sign: {reason:?}")),
            Ok(other) => Err(format!("unexpected zfsd reply to SignTlsServerVerify: {other:?}")),
            Err(e) => Err(e.to_string()),
        },
        || match z.call(&ZReq::Challenge) {
            Ok(ZResp::Challenge { nonce }) => Ok(nonce),
            Ok(ZResp::Reject { reason }) => Err(strata_proto::Error::Rejected(reason)),
            Ok(other) => Err(strata_proto::Error::Protocol(format!("unexpected zfsd reply to Challenge: {other:?}"))),
            Err(e) => Err(strata_proto::Error::Protocol(e.to_string())),
        },
        |version, client, tls_ekm, pubkey, sig| match z.call(&ZReq::VerifyClient {
            version,
            client,
            tls_ekm,
            pubkey,
            sig,
        }) {
            Ok(ZResp::Authenticated { version, role }) => Ok(Ok((version, role))),
            Ok(ZResp::Reject { reason }) => Ok(Err(reason)),
            Ok(other) => {
                Err(strata_proto::Error::Protocol(format!("unexpected zfsd reply to VerifyClient: {other:?}")))
            }
            Err(e) => Err(strata_proto::Error::Protocol(e.to_string())),
        },
        Compression::Fast,
        COMPRESS_THREADS,
        Some(IDLE_TIMEOUT),
    )?;
    let Some(authed) = authed else {
        log::info!("{peer:?}: handshake rejected");
        return Ok(());
    };
    if notify_stdout {
        let mut out = std::io::stdout();
        let _ = out.write_all(b"A");
        let _ = out.flush();
    }
    session(authed.session, &z, &authed.client)
}

pub fn run_worker(tcp_fd: std::os::fd::RawFd, zfsd_fd: std::os::fd::RawFd) -> anyhow::Result<()> {
    let (tcp, zfsd_sock) = sandbox::take_worker_fds_and_sandbox(tcp_fd, zfsd_fd).context("worker sandbox setup")?;
    serve_connected(tcp, zfsd_sock, true)
}

pub fn spawn_worker(
    worker_exe: &Path,
    worker_args: &[&str],
    tcp: &TcpStream,
    zfsd_sock: &LocalSock,
    extra_env: &[(String, String)],
) -> anyhow::Result<Child> {
    let (tcp_raw, zfsd_raw) = sandbox::raw_fds(tcp, zfsd_sock);
    if tcp_raw < 3 || zfsd_raw < 3 || tcp_raw == zfsd_raw {
        bail!("invalid worker descriptors (tcp={tcp_raw}, zfsd={zfsd_raw})");
    }
    let tcp_arg = tcp_raw.to_string();
    let zfsd_arg = zfsd_raw.to_string();
    let mut cmd = Command::new(worker_exe);
    cmd.args(worker_args)
        .args(["--tcp-fd", &tcp_arg, "--zfsd-fd", &zfsd_arg])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if let Ok(rl) = std::env::var("RUST_LOG") {
        cmd.env("RUST_LOG", rl);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    // SAFETY: `clear_cloexec` runs only async-signal-safe `fcntl(F_SETFD, 0)` on the two open
    // descriptors owned by this function until `cmd.spawn()` returns, leaving all other fds
    // (including Rust's exec-error pipe) untouched.
    unsafe {
        cmd.pre_exec(move || sandbox::clear_cloexec(&[tcp_raw, zfsd_raw]));
    }
    cmd.spawn().with_context(|| format!("spawning worker {}", worker_exe.display()))
}

pub fn accept_loop(
    listener: TcpListener,
    zfsd_socket: &Path,
    worker_exe: &Path,
    worker_args: &[&str],
    limiter: Arc<Mutex<RateLimiter>>,
    stop: Option<Arc<AtomicBool>>,
) -> anyhow::Result<()> {
    for conn in listener.incoming() {
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }
        let tcp = match conn {
            Ok(t) => t,
            Err(e) => {
                log::warn!("accept failed: {e}");
                continue;
            }
        };
        let Ok(peer) = tcp.peer_addr() else {
            continue;
        };
        let Some(permit) = PreAuthPermit::acquire(&limiter, peer.ip(), Instant::now()) else {
            log::warn!("{peer}: dropped by pre-auth rate limit");
            continue;
        };
        let zfsd_sock = match LocalSock::connect(zfsd_socket) {
            Ok(s) => s,
            Err(e) => {
                log::warn!("{peer}: connecting to zfsd at {}: {e}", zfsd_socket.display());
                continue;
            }
        };
        let mut child = match spawn_worker(worker_exe, worker_args, &tcp, &zfsd_sock, &[]) {
            Ok(c) => c,
            Err(e) => {
                log::error!("{peer}: spawning worker failed: {e}");
                continue;
            }
        };
        // Parent drops its copies of TCP and zfsd IPC sockets immediately so only the worker holds them.
        drop(tcp);
        drop(zfsd_sock);
        let mut auth_pipe = child.stdout.take();
        std::thread::spawn(move || {
            if let Some(mut r) = auth_pipe.take() {
                let mut b = [0u8; 1];
                let _ = r.read(&mut b);
            }
            // Auth either succeeded (1 byte written) or worker exited/failed; release pre-auth slot.
            drop(permit);
            let _ = child.wait();
        });
    }
    Ok(())
}
