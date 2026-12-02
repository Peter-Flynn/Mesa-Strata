//! The client's unprivileged network half: holds zero ZFS rights, zero storage fds, and
//! zero private keys. During `Authenticate`, it delegates Ed25519 challenge signing back
//! to the privileged half over `LocalSock`.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, bail};
use rustix::event::{PollFd, PollFlags};
use strata_blockio::pipe::{ReadOp, WriteOp};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, Role, client_auth_message};
use strata_proto::fault;
use strata_proto::hs::client_handshake;
use strata_proto::local::LocalSock;
use strata_proto::msg::{CommitMeta, ErrorCode, Msg, RestoreMode, SourceKind, ZFS_CHUNK};
use strata_proto::session::{Compression, Session};
use strata_proto::zipc::HASH_CHUNK_MAX;

use crate::ipc::{BlockRestoreMode, CReq, CResp};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
// Matches strata-netd's MAX_CLIENT_HASH_RANGE so every client request fits in one server RPC.
const MAX_HASH_RANGE_REQ: u32 = 4096;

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
                .ok_or_else(|| strata_proto::Error::Protocol("privileged half closed during auth signing".into()))?;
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

fn handle_hash_range(
    local: &LocalSock,
    s: &mut Session,
    source: Option<String>,
    snapshot: Option<String>,
    level: u8,
    start_index: u64,
    count: u32,
) -> anyhow::Result<()> {
    match remote(s.call(&Msg::HashRange { source, snapshot, level, start_index, count }))? {
        Msg::HashRangeReply { hashes } => {
            for chunk in hashes.chunks(HASH_CHUNK_MAX) {
                reply(local, CResp::HashChunk { hashes: chunk.to_vec() })?;
            }
            reply(local, CResp::ListEnd)?;
        }
        other => reply(local, msg_to_resp(other))?,
    }
    Ok(())
}

fn recover_write_err(s: &mut Session, err: strata_proto::Error) -> CResp {
    let broken = matches!(
        &err,
        strata_proto::Error::Io(ioe)
            if matches!(ioe.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof)
    );
    if broken && let Ok(m @ Msg::Error { .. }) = remote(s.reader.recv()) {
        return msg_to_resp(m);
    }
    CResp::error(ErrorCode::Internal, format!("sending block data: {err}"))
}

fn process_write_op(
    op: WriteOp,
    s: &mut Session,
    pipe: &mut Option<File>,
    pending_cp: &mut Option<(u64, CResp)>,
    fatal_err: &mut Option<CResp>,
) {
    match op {
        WriteOp::Extent { offset, hashes, data } => {
            if let Err(e) = s.writer.send(&Msg::Extent { offset, data, hashes }) {
                *fatal_err = Some(recover_write_err(s, e));
                *pipe = None;
            }
        }
        WriteOp::Discard { offset, len } => {
            if let Err(e) = s.writer.send(&Msg::Discard { offset, len }) {
                *fatal_err = Some(recover_write_err(s, e));
                *pipe = None;
            }
        }
        WriteOp::Checkpoint { seq } => match remote(s.call(&Msg::Checkpoint { seq })) {
            Ok(Msg::CheckpointAck { seq: ack }) => *pending_cp = Some((seq, CResp::CheckpointAck { seq: ack })),
            Ok(other) => {
                *fatal_err = Some(msg_to_resp(other));
                *pipe = None;
            }
            Err(e) => {
                *fatal_err = Some(CResp::error(ErrorCode::Internal, format!("checkpoint failed: {e:#}")));
                *pipe = None;
            }
        },
        WriteOp::Finish => {
            if let Err(e) = s.writer.flush() {
                *fatal_err = Some(recover_write_err(s, e));
            }
            *pipe = None;
        }
    }
}

fn drain_one_pipe_op(
    s: &mut Session,
    pipe: &mut Option<File>,
    pending_cp: &mut Option<(u64, CResp)>,
    fatal_err: &mut Option<CResp>,
) {
    let read_res = {
        let Some(p) = pipe.as_mut() else {
            return;
        };
        WriteOp::read_from(p)
    };
    match read_res {
        Ok(Some(op)) => process_write_op(op, s, pipe, pending_cp, fatal_err),
        Ok(None) => {
            if let Err(e) = s.writer.flush() {
                *fatal_err = Some(recover_write_err(s, e));
            }
            *pipe = None;
        }
        Err(e) => {
            *fatal_err = Some(CResp::error(ErrorCode::Internal, format!("block write pipe: {e}")));
            *pipe = None;
        }
    }
}

/// Multiplexes the 1 MiB `WriteOp` data pipe against control `CReq`s (`HashRange`,
/// `BlockCheckpoint`, `BlockCommit`, `Abort`). Always drains ready pipe ops first so
/// `HashRange` and `BlockCheckpoint` see all already-queued writes without pipe deadlocks.
/// Returns `Ok(true)` if the TLS session remains healthy after `BlockCommit`, or `Ok(false)`
/// if the session was aborted, errored, or the privileged half disconnected.
fn serve_block_write(local: &LocalSock, s: &mut Session, pipe_file: File) -> anyhow::Result<bool> {
    let mut pipe = Some(pipe_file);
    let mut pending_cp: Option<(u64, CResp)> = None;
    let mut fatal_err: Option<CResp> = None;

    loop {
        if pipe.is_some() && pending_cp.is_none() && fatal_err.is_none() {
            let mut fds = [PollFd::new(pipe.as_ref().unwrap(), PollFlags::IN), PollFd::new(local, PollFlags::IN)];
            loop {
                match rustix::event::poll(&mut fds, None) {
                    Ok(_) => break,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(std::io::Error::from(e).into()),
                }
            }
            if fds[0].revents().intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR) {
                drain_one_pipe_op(s, &mut pipe, &mut pending_cp, &mut fatal_err);
                continue;
            }
        }

        let Some(rcv) = local.recv()? else {
            // Privileged half vanished (crash): exit without Msg::Abort so server keeps strata:in_progress.
            return Ok(false);
        };
        if !rcv.fds.is_empty() {
            bail!("unexpected descriptor during block backup");
        }
        match CReq::decode(&rcv.msg)? {
            CReq::HashRange { source, snapshot, level, start_index, count } => {
                if let Some(err) = fatal_err.take() {
                    reply(local, err)?;
                    return Ok(false);
                }
                handle_hash_range(local, s, source, snapshot, level, start_index, count)?;
            }
            CReq::BlockCheckpoint { seq } => {
                while pending_cp.is_none() && fatal_err.is_none() && pipe.is_some() {
                    drain_one_pipe_op(s, &mut pipe, &mut pending_cp, &mut fatal_err);
                }
                if let Some(err) = fatal_err.take() {
                    reply(local, err)?;
                    return Ok(false);
                }
                match pending_cp.take() {
                    Some((got_seq, resp)) if got_seq == seq => {
                        let ok = matches!(resp, CResp::CheckpointAck { .. });
                        reply(local, resp)?;
                        if !ok {
                            return Ok(false);
                        }
                    }
                    Some((got_seq, _)) => {
                        reply(
                            local,
                            CResp::error(
                                ErrorCode::Validation,
                                format!("checkpoint sequence mismatch: expected {seq}, got {got_seq}"),
                            ),
                        )?;
                        return Ok(false);
                    }
                    None => {
                        reply(local, CResp::error(ErrorCode::Internal, "block write pipe closed before checkpoint"))?;
                        return Ok(false);
                    }
                }
            }
            CReq::BlockCommit { generation, interval_secs } => {
                while pipe.is_some() && fatal_err.is_none() {
                    drain_one_pipe_op(s, &mut pipe, &mut pending_cp, &mut fatal_err);
                }
                if let Some(err) = fatal_err.take() {
                    reply(local, err)?;
                    return Ok(false);
                }
                match remote(s.call(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }))? {
                    Msg::Committed { snapshot } => {
                        reply(local, CResp::Committed { snapshot })?;
                        return Ok(true);
                    }
                    other => {
                        reply(local, msg_to_resp(other))?;
                        return Ok(false);
                    }
                }
            }
            CReq::Abort => {
                drop(pipe.take());
                let _ = s.writer.send_now(&Msg::Abort);
                reply(local, CResp::Ok)?;
                return Ok(false);
            }
            other => bail!("unexpected request during block backup: {other:?}"),
        }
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
        if !matches!(req, CReq::Stream | CReq::Restore { .. } | CReq::StartBlockWrite) && !fds.is_empty() {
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
                    CReq::BeginBlockBackup { source, geometry, base_gen } => {
                        s.writer.set_compression(st.compression);
                        let r = remote(s.call(&Msg::BeginBackup {
                            source,
                            kind: SourceKind::Block,
                            raw: false,
                            geometry: Some(geometry),
                            base_gen,
                        }))?;
                        match r {
                            Msg::Ready { server_gen: g, in_progress, .. } => {
                                server_gen = g;
                                reply(&local, CResp::BlockReady { server_gen: g, in_progress })?;
                            }
                            other => reply(&local, msg_to_resp(other))?,
                        }
                    }
                    CReq::HashRange { source, snapshot, level, start_index, count } => {
                        handle_hash_range(&local, s, source, snapshot, level, start_index, count)?;
                    }
                    CReq::StartBlockWrite => {
                        let fd = fds.pop().context("StartBlockWrite needs a descriptor")?;
                        reply(&local, CResp::Ok)?;
                        let alive = serve_block_write(&local, s, File::from(fd))?;
                        if !alive {
                            sess = None;
                        }
                    }
                    CReq::BlockCheckpoint { .. } => bail!("BlockCheckpoint without StartBlockWrite"),
                    CReq::BlockCommit { generation, interval_secs } => {
                        match remote(s.call(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }))? {
                            Msg::Committed { snapshot } => reply(&local, CResp::Committed { snapshot })?,
                            other => {
                                sess = None;
                                reply(&local, msg_to_resp(other))?;
                            }
                        }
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
                    CReq::StartBlockRestore { source, snapshot, mode } => {
                        let ok = block_restore(&local, s, source, snapshot, mode)?;
                        if !ok {
                            sess = None;
                        }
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

fn block_restore(
    local: &LocalSock,
    s: &mut Session,
    source: String,
    snapshot: String,
    mode: BlockRestoreMode,
) -> anyhow::Result<bool> {
    let wire_mode = match mode {
        BlockRestoreMode::Full => RestoreMode::Full,
        BlockRestoreMode::Delta { from } => RestoreMode::Delta { from },
        BlockRestoreMode::Ranges { ranges } => RestoreMode::Ranges { ranges },
    };
    s.writer.send_now(&Msg::BeginRestore { source, snapshot, mode: wire_mode })?;
    match remote(s.reader.recv())? {
        Msg::BlockRestoreReady { size_bytes, block_size } => {
            let (pipe_r, pipe_w) = strata_zfs::pipe()?;
            let ready_buf = CResp::BlockRestoreReady { size_bytes, block_size }.encode()?;
            local.send(&ready_buf, &[pipe_r.as_fd()])?;
            drop(pipe_r);
            let mut pipe = File::from(pipe_w);
            loop {
                match remote(s.reader.recv())? {
                    Msg::Extent { offset, data, hashes } => {
                        if let Err(e) = (ReadOp::Extent { offset, hashes, data }).write_to(&mut pipe) {
                            drop(pipe);
                            reply(local, CResp::error(ErrorCode::Internal, format!("restore pipe closed: {e}")))?;
                            return Ok(false);
                        }
                    }
                    Msg::Discard { offset, len } => {
                        if let Err(e) = (ReadOp::Discard { offset, len }).write_to(&mut pipe) {
                            drop(pipe);
                            reply(local, CResp::error(ErrorCode::Internal, format!("restore pipe closed: {e}")))?;
                            return Ok(false);
                        }
                    }
                    Msg::RestoreDone => {
                        let _ = ReadOp::Done.write_to(&mut pipe);
                        drop(pipe);
                        reply(local, CResp::Restored)?;
                        return Ok(true);
                    }
                    other => {
                        drop(pipe);
                        reply(local, msg_to_resp(other))?;
                        return Ok(false);
                    }
                }
            }
        }
        other => {
            reply(local, msg_to_resp(other))?;
            Ok(true)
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

    pub fn recv_with_fd(&self) -> anyhow::Result<(CResp, Option<OwnedFd>)> {
        let mut r = self.sock.recv()?.context("network half closed the connection")?;
        if r.fds.len() > 1 {
            bail!("network half sent more than one descriptor");
        }
        Ok((CResp::decode(&r.msg)?, r.fds.pop()))
    }

    pub fn recv(&self) -> anyhow::Result<CResp> {
        let (resp, fd) = self.recv_with_fd()?;
        if fd.is_some() {
            bail!("unexpected descriptor from the network half");
        }
        Ok(resp)
    }

    pub fn call(&self, req: &CReq) -> anyhow::Result<CResp> {
        self.send(req, None)?;
        self.recv()
    }

    pub fn call_with_fd(&self, req: &CReq, fd: Option<&OwnedFd>) -> anyhow::Result<(CResp, Option<OwnedFd>)> {
        self.send(req, fd)?;
        self.recv_with_fd()
    }

    /// Runs the Option C authentication RPC: the network half connects via TLS 1.3 RPK and
    /// forwards `(tls_ekm, nonce_zfsd)` here, so the Ed25519 signing seed stays exclusively
    /// in the privileged process.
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

    pub fn hash_range(
        &self,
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
            let req = CReq::HashRange {
                source: source.map(str::to_string),
                snapshot: snapshot.map(str::to_string),
                level,
                start_index: cur,
                count: chunk,
            };
            let mut got = 0u32;
            for item in self.list(&req)? {
                match item {
                    CResp::HashChunk { hashes } => {
                        got += hashes.len() as u32;
                        out.extend(hashes);
                    }
                    other => bail!("unexpected reply in HashRange: {other:?}"),
                }
            }
            cur = cur.saturating_add(got as u64);
            rem = rem.saturating_sub(got);
            if got < chunk {
                break;
            }
        }
        Ok(out)
    }
}
