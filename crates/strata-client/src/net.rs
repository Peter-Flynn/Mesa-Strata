//! The client's unprivileged network half: holds zero ZFS rights and zero private keys.
//! During `Authenticate`, it delegates Ed25519 challenge signing back to the privileged ZFS
//! half over `LocalSock`.

use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, bail};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, Role, client_auth_message};
use strata_proto::fault;
use strata_proto::hs::client_handshake;
use strata_proto::local::LocalSock;
use strata_proto::msg::{CommitMeta, ErrorCode, Msg, RestoreMode, ZFS_CHUNK};
use strata_proto::session::{Compression, Session};

use crate::ipc::{CReq, CResp};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

pub struct Settings {
    pub server: String,
    pub server_pubkey: Ed25519PublicKey,
    pub client: String,
    pub compression: Compression,
}

fn connect_and_auth(st: &Settings, local: &LocalSock) -> anyhow::Result<(Session, Role)> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = st.server.to_socket_addrs().with_context(|| format!("resolving {}", st.server))?.collect();
    let mut last = None;
    let mut tcp = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let Some(tcp) = tcp else {
        return Err(last
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow::anyhow!("{} resolved to no address", st.server)));
    };
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get());
    let (sess, role) = client_handshake(
        tcp,
        st.server_pubkey,
        &st.client,
        st.compression,
        threads,
        Some(IDLE_TIMEOUT),
        |tls_ekm, nonce| {
            let msg = CResp::SignChallenge { tls_ekm: tls_ekm.clone(), nonce: *nonce }
                .encode()
                .map_err(|e| strata_proto::Error::Protocol(e.to_string()))?;
            local.send(&msg, &[])?;
            let r = local
                .recv()?
                .ok_or_else(|| strata_proto::Error::Protocol("ZFS half closed during auth signing".into()))?;
            if !r.fds.is_empty() {
                return Err(strata_proto::Error::Protocol("unexpected descriptor during auth signing".into()));
            }
            match CReq::decode(&r.msg).map_err(|e| strata_proto::Error::Protocol(e.to_string()))? {
                CReq::AuthSignature { pubkey, sig } => Ok((pubkey, sig)),
                other => Err(strata_proto::Error::Protocol(format!("expected AuthSignature, got {other:?}"))),
            }
        },
    )?;
    Ok((sess, role))
}

fn reply(local: &LocalSock, r: CResp) -> anyhow::Result<()> {
    let msg = r.encode()?;
    local.send(&msg, &[])?;
    Ok(())
}

fn msg_to_resp(m: Msg) -> CResp {
    match m {
        Msg::Busy { retry_after_ms } => CResp::Busy { retry_after_ms },
        Msg::Error { code, message } => CResp::error(code, message),
        other => CResp::error(ErrorCode::Internal, format!("unexpected reply from server: {other:?}")),
    }
}

fn remote(r: strata_proto::Result<Msg>) -> anyhow::Result<Msg> {
    match r {
        Ok(m) => Ok(m),
        Err(strata_proto::Error::Remote { code, message }) => Ok(Msg::Error { code, message }),
        Err(e) => Err(e.into()),
    }
}

/// Serves requests from one local connection until it closes. Without `settings`, the
/// first message must be `Init`, followed by `Authenticate`.
pub fn serve(local: LocalSock, settings: Option<Settings>) -> anyhow::Result<()> {
    let mut settings = settings;
    let mut sess: Option<Session> = None;
    let mut server_gen = 0u64;
    while let Some(rcv) = local.recv()? {
        let req = CReq::decode(&rcv.msg)?;
        let mut fds = rcv.fds;
        if !matches!(req, CReq::Stream | CReq::Restore { .. }) && !fds.is_empty() {
            bail!("unexpected descriptor");
        }
        match req {
            CReq::Init { server, server_pubkey, client, compression } => {
                if settings.is_some() {
                    bail!("Init sent twice");
                }
                settings =
                    Some(Settings { server, server_pubkey: Ed25519PublicKey(server_pubkey), client, compression });
                reply(&local, CResp::Ok)?;
                continue;
            }
            CReq::Authenticate => {
                if sess.is_some() {
                    bail!("Authenticate sent twice");
                }
                let st = settings.as_ref().context("Init must come first")?;
                match connect_and_auth(st, &local) {
                    Ok((s, role)) => {
                        sess = Some(s);
                        reply(&local, CResp::Authenticated { role })?;
                    }
                    Err(e) => {
                        reply(
                            &local,
                            CResp::error(ErrorCode::Internal, format!("connecting to {}: {e:#}", st.server)),
                        )?;
                    }
                }
                continue;
            }
            CReq::AuthSignature { .. } => bail!("unexpected AuthSignature outside Authenticate"),
            other => {
                let st = settings.as_ref().context("Init must come first")?;
                let s = sess.as_mut().context("Authenticate must succeed first")?;
                match other {
                    CReq::Init { .. } | CReq::Authenticate | CReq::AuthSignature { .. } => unreachable!(),
                    CReq::ListSources => match remote(s.call(&Msg::ListSources))? {
                        Msg::Sources(v) => {
                            for i in v {
                                reply(
                                    &local,
                                    CResp::Source {
                                        name: i.name,
                                        kind: i.kind,
                                        snapshots: i.snapshots,
                                        newest: i.newest,
                                    },
                                )?;
                            }
                            reply(&local, CResp::ListEnd)?;
                        }
                        other => reply(&local, msg_to_resp(other))?,
                    },
                    CReq::ListSnapshots { source } => match remote(s.call(&Msg::ListSnapshots { source }))? {
                        Msg::Snapshots(v) => {
                            for i in v {
                                reply(&local, CResp::Snapshot(i))?;
                            }
                            reply(&local, CResp::ListEnd)?;
                        }
                        other => reply(&local, msg_to_resp(other))?,
                    },
                    CReq::Backup { source, kind, raw } => {
                        // Unconditionally disable wire compression for raw encrypted ZFS streams.
                        s.writer.set_compression(if raw { Compression::Off } else { st.compression });
                        let r =
                            remote(s.call(&Msg::BeginBackup { source, kind, raw, geometry: None, base_gen: None }))?;
                        if let Msg::Ready { server_gen: g, .. } = &r {
                            server_gen = *g;
                        }
                        reply(&local, ready(r))?;
                    }
                    CReq::DiscardResume => {
                        let r = remote(s.call(&Msg::DiscardResume))?;
                        if let Msg::Ready { server_gen: g, .. } = &r {
                            server_gen = *g;
                        }
                        reply(&local, ready(r))?;
                    }
                    CReq::Stream => {
                        let fd = fds.pop().context("Stream needs a descriptor")?;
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
                        fault::point("client.net.streamed");
                        let done = local.recv()?.context("ZFS half went away mid-backup")?;
                        match CReq::decode(&done.msg)? {
                            CReq::StreamDone { ok: true, interval_secs } => {
                                let commit =
                                    Msg::Commit { generation: server_gen + 1, meta: CommitMeta { interval_secs } };
                                let r = remote(s.call(&commit))?;
                                s.writer.set_compression(st.compression);
                                match r {
                                    Msg::Committed { snapshot } => reply(&local, CResp::Committed { snapshot })?,
                                    other => reply(&local, msg_to_resp(other))?,
                                }
                            }
                            CReq::StreamDone { ok: false, .. } => {
                                s.writer.send_now(&Msg::Abort)?;
                                sess = None;
                                reply(&local, CResp::error(ErrorCode::Internal, "zfs send failed; backup aborted"))?;
                            }
                            other => bail!("expected StreamDone, got {other:?}"),
                        }
                    }
                    CReq::StreamDone { .. } => bail!("StreamDone without Stream"),
                    CReq::Rebase { source, snapshot } => match remote(s.call(&Msg::Rebase { source, snapshot }))? {
                        Msg::Rebased => reply(&local, CResp::Ok)?,
                        other => reply(&local, msg_to_resp(other))?,
                    },
                    CReq::Abort => {
                        let _ = s.writer.send_now(&Msg::Abort);
                        sess = None;
                        reply(&local, CResp::Ok)?;
                    }
                    CReq::Restore { source, snapshot, from } => {
                        let fd = fds.pop().context("Restore needs a descriptor")?;
                        let r = restore(s, fd, source, snapshot, from)?;
                        if !matches!(r, CResp::Restored) {
                            sess = None;
                        }
                        reply(&local, r)?;
                    }
                }
            }
        }
    }
    if let Some(s) = sess {
        let _ = s.close();
    }
    Ok(())
}

fn ready(r: Msg) -> CResp {
    match r {
        Msg::Ready { server_gen, head, resume, .. } => {
            CResp::Ready { server_gen, head: head.map(|h| (h.name, h.guid)), resume }
        }
        other => msg_to_resp(other),
    }
}

fn restore(
    s: &mut Session,
    fd: OwnedFd,
    source: String,
    snapshot: String,
    from: Option<String>,
) -> anyhow::Result<CResp> {
    let mode = match from {
        Some(f) => RestoreMode::Delta { from: f },
        None => RestoreMode::Full,
    };
    s.writer.send_now(&Msg::BeginRestore { source, snapshot, mode })?;
    let mut pipe = File::from(fd);
    loop {
        match remote(s.reader.recv())? {
            Msg::ZfsChunk(d) => {
                if let Err(e) = pipe.write_all(&d) {
                    return Ok(CResp::error(ErrorCode::Internal, format!("validator pipe closed: {e}")));
                }
            }
            Msg::RestoreDone => {
                // Close pipe1.w before replying so strata-zvalidate sees EOF.
                drop(pipe);
                return Ok(CResp::Restored);
            }
            other => return Ok(msg_to_resp(other)),
        }
    }
}

pub struct NetClient {
    sock: LocalSock,
    role: OnceLock<Role>,
}

impl NetClient {
    pub fn new(sock: LocalSock) -> NetClient {
        NetClient { sock, role: OnceLock::new() }
    }

    pub fn role(&self) -> Option<Role> {
        self.role.get().copied()
    }

    pub fn send(&self, req: &CReq, fd: Option<&OwnedFd>) -> anyhow::Result<()> {
        let msg = req.encode()?;
        match fd {
            Some(f) => self.sock.send(&msg, &[f.as_fd()])?,
            None => self.sock.send(&msg, &[])?,
        }
        Ok(())
    }

    pub fn recv(&self) -> anyhow::Result<CResp> {
        let r = self.sock.recv()?.context("network half closed the connection")?;
        if !r.fds.is_empty() {
            bail!("unexpected descriptor from the network half");
        }
        Ok(CResp::decode(&r.msg)?)
    }

    pub fn call(&self, req: &CReq) -> anyhow::Result<CResp> {
        self.send(req, None)?;
        self.recv()
    }

    /// Runs the Option C authentication RPC: the network half connects via TLS 1.3 RPK and
    /// forwards `(tls_ekm, nonce_zfsd)` here, so the Ed25519 signing seed stays exclusively
    /// in the privileged/ZFS process.
    pub fn authenticate(&self, server_pk: Ed25519PublicKey, seed: &Ed25519Seed) -> anyhow::Result<Role> {
        match self.call(&CReq::Authenticate)? {
            CResp::SignChallenge { tls_ekm, nonce } => {
                let msg = client_auth_message(&server_pk, &tls_ekm, &nonce);
                let sig = seed.sign(msg.as_slice());
                let pubkey = seed.public_key().0;
                match self.call(&CReq::AuthSignature { pubkey, sig })? {
                    CResp::Authenticated { role } => {
                        let _ = self.role.set(role);
                        Ok(role)
                    }
                    CResp::Error { code, message } => bail!("{code:?}: {message}"),
                    other => bail!("unexpected reply after AuthSignature: {other:?}"),
                }
            }
            CResp::Error { code, message } => bail!("{code:?}: {message}"),
            other => bail!("unexpected reply to Authenticate: {other:?}"),
        }
    }

    pub fn list(&self, req: &CReq) -> anyhow::Result<Vec<CResp>> {
        let mut out = Vec::new();
        let mut r = self.call(req)?;
        loop {
            match r {
                CResp::ListEnd => return Ok(out),
                CResp::Error { code, message } => bail!("{code:?}: {message}"),
                other => out.push(other),
            }
            r = self.recv()?;
        }
    }
}
