//! The client's unprivileged network half: holds zero ZFS rights, zero storage fds, and
//! zero private keys. During `Authenticate`, it delegates Ed25519 challenge signing back
//! to the privileged half over `LocalSock`.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, bail};
use rustix::event::{PollFd, PollFlags};
use strata_blockio::pipe::{ReadOp, WriteOp};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, Role, client_auth_message};
use strata_proto::fault;
use strata_proto::hs::{client_handshake, connect_tcp};
use strata_proto::local::{HASH_CHUNK_MAX, LocalSock, MAX_CLIENT_HASH_RANGE};
use strata_proto::msg::{CommitMeta, ErrorCode, Msg, RestoreMode, SourceKind, ZFS_CHUNK};
use strata_proto::session::{Compression, RestoreChunk, RestoreStreamOutcome, Session};

use crate::ipc::{BlockRestoreMode, CReq, CResp};

const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const ABORT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Settings {
    pub server: String,
    pub server_pubkey: Ed25519PublicKey,
    pub client: String,
    pub compression: Compression,
}

fn connect_and_auth(st: &Settings, local: &LocalSock) -> anyhow::Result<(Session, Role)> {
    let tcp = connect_tcp(&st.server).with_context(|| format!("connecting to {}", st.server))?;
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

fn handle_hash_range(
    local: &LocalSock,
    s: &mut Session,
    source: Option<String>,
    snapshot: Option<String>,
    level: u8,
    start_index: u64,
    count: u32,
) -> anyhow::Result<bool> {
    match s.call_raw(&Msg::HashRange { source, snapshot, level, start_index, count }) {
        Ok(Msg::HashRangeReply { hashes }) => {
            for chunk in hashes.chunks(HASH_CHUNK_MAX) {
                reply(local, CResp::HashChunk { hashes: chunk.to_vec() })?;
            }
            reply(local, CResp::ListEnd)?;
            Ok(true)
        }
        Ok(other) => {
            reply(local, msg_to_resp(other))?;
            Ok(true)
        }
        Err(e) => {
            reply(local, recover_write_err(s, e))?;
            Ok(false)
        }
    }
}

fn recover_write_err(s: &mut Session, err: strata_proto::Error) -> CResp {
    let (code, msg) = s.recover_write_err(err);
    CResp::error(code, msg)
}

fn abort_resp(res: strata_proto::Result<()>) -> CResp {
    match res {
        Ok(()) => CResp::Ok,
        Err(strata_proto::Error::Remote { code, message }) => CResp::error(code, message),
        Err(e) => CResp::error(ErrorCode::Internal, format!("abort failed: {e}")),
    }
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
        WriteOp::Checkpoint { seq } => match s.call_raw(&Msg::Checkpoint { seq }) {
            Ok(Msg::CheckpointAck { seq: ack }) => *pending_cp = Some((seq, CResp::CheckpointAck { seq: ack })),
            Ok(other) => {
                *fatal_err = Some(msg_to_resp(other));
                *pipe = None;
            }
            Err(e) => {
                *fatal_err = Some(recover_write_err(s, e));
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

// Always drain ready pipe ops before reading `local` so queued writes never block `HashRange`
// or `BlockCheckpoint` on a full 1 MiB pipe. Returns `true` only while the TLS session stays usable.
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
                if !handle_hash_range(local, s, source, snapshot, level, start_index, count)? {
                    return Ok(false);
                }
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
                match s.call_raw(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }) {
                    Ok(Msg::Committed { snapshot }) => {
                        reply(local, CResp::Committed { snapshot })?;
                        return Ok(true);
                    }
                    Ok(other) => {
                        reply(local, msg_to_resp(other))?;
                        return Ok(false);
                    }
                    Err(e) => {
                        reply(local, recover_write_err(s, e))?;
                        return Ok(false);
                    }
                }
            }
            CReq::Abort => {
                drop(pipe.take());
                let resp = abort_resp(s.abort_and_wait(ABORT_WAIT_TIMEOUT));
                reply(local, resp)?;
                return Ok(false);
            }
            other => bail!("unexpected request during block backup: {other:?}"),
        }
    }
}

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
                    CReq::ListSources => match s.call_raw(&Msg::ListSources)? {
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
                    CReq::ListSnapshots { source } => match s.call_raw(&Msg::ListSnapshots { source })? {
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
                        let r = s.call_raw(&Msg::BeginBackup { source, kind, raw, geometry: None, base_gen: None })?;
                        if let Msg::Ready { server_gen: g, .. } = &r {
                            server_gen = *g;
                        }
                        reply(&local, ready(r))?;
                    }
                    CReq::CheckBlockHead { source } => match s.call_raw(&Msg::CheckBlockHead { source })? {
                        Msg::BlockHead { server_gen: g, head, in_progress } => {
                            reply(&local, CResp::BlockReady { server_gen: g, head_snapshot: head, in_progress })?;
                        }
                        other => reply(&local, msg_to_resp(other))?,
                    },
                    CReq::BeginBlockBackup { source, geometry, base_gen } => {
                        s.writer.set_compression(st.compression);
                        let r = s.call_raw(&Msg::BeginBackup {
                            source,
                            kind: SourceKind::Block,
                            raw: false,
                            geometry: Some(geometry),
                            base_gen,
                        })?;
                        match r {
                            Msg::Ready { server_gen: g, head, in_progress, .. } => {
                                server_gen = g;
                                reply(
                                    &local,
                                    CResp::BlockReady {
                                        server_gen: g,
                                        head_snapshot: head.map(|h| h.name),
                                        in_progress,
                                    },
                                )?;
                            }
                            other => reply(&local, msg_to_resp(other))?,
                        }
                    }
                    CReq::HashRange { source, snapshot, level, start_index, count } => {
                        if !handle_hash_range(&local, s, source, snapshot, level, start_index, count)? {
                            sess = None;
                        }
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
                        match s.call_raw(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }) {
                            Ok(Msg::Committed { snapshot }) => reply(&local, CResp::Committed { snapshot })?,
                            Ok(other) => {
                                sess = None;
                                reply(&local, msg_to_resp(other))?;
                            }
                            Err(e) => {
                                let err_resp = recover_write_err(s, e);
                                sess = None;
                                reply(&local, err_resp)?;
                            }
                        }
                    }
                    CReq::DiscardResume => {
                        let r = s.call_raw(&Msg::DiscardResume)?;
                        if let Msg::Ready { server_gen: g, .. } = &r {
                            server_gen = *g;
                        }
                        reply(&local, ready(r))?;
                    }
                    CReq::Stream => {
                        let fd = fds.pop().context("Stream needs a descriptor")?;
                        let mut pipe = File::from(fd);
                        let mut chunk = Msg::ZfsChunk(vec![0u8; ZFS_CHUNK]);
                        let mut send_err = None;
                        loop {
                            let filled = {
                                let Msg::ZfsChunk(ref mut buf) = chunk else { unreachable!() };
                                let mut filled = 0;
                                while filled < ZFS_CHUNK {
                                    match pipe.read(&mut buf[filled..]) {
                                        Ok(0) => break,
                                        Ok(n) => filled += n,
                                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                        Err(e) => return Err(e.into()),
                                    }
                                }
                                if filled == 0 {
                                    break;
                                }
                                if filled < ZFS_CHUNK {
                                    buf.truncate(filled);
                                }
                                filled
                            };
                            if let Err(e) = s.writer.send(&chunk) {
                                send_err = Some(e);
                                break;
                            }
                            if filled < ZFS_CHUNK {
                                break;
                            }
                        }
                        if send_err.is_none()
                            && let Err(e) = s.writer.flush()
                        {
                            send_err = Some(e);
                        }
                        // Close pipe immediately so `zfs send` sees EPIPE and exits before we wait on StreamDone.
                        drop(pipe);
                        if let Some(e) = send_err {
                            let err_resp = recover_write_err(s, e);
                            let done = local.recv()?.context("ZFS half went away mid-backup")?;
                            match CReq::decode(&done.msg)? {
                                CReq::StreamDone { .. } => {}
                                other => bail!("expected StreamDone, got {other:?}"),
                            }
                            sess = None;
                            reply(&local, err_resp)?;
                            continue;
                        }
                        fault::point("client.net.streamed");
                        let done = local.recv()?.context("ZFS half went away mid-backup")?;
                        match CReq::decode(&done.msg)? {
                            CReq::StreamDone { ok: true, interval_secs } => {
                                let commit =
                                    Msg::Commit { generation: server_gen + 1, meta: CommitMeta { interval_secs } };
                                let r = s.call_raw(&commit);
                                s.writer.set_compression(st.compression);
                                match r {
                                    Ok(Msg::Committed { snapshot }) => reply(&local, CResp::Committed { snapshot })?,
                                    Ok(other) => reply(&local, msg_to_resp(other))?,
                                    Err(e) => {
                                        let err_resp = recover_write_err(s, e);
                                        sess = None;
                                        reply(&local, err_resp)?;
                                    }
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
                    CReq::Rebase { source, snapshot } => match s.call_raw(&Msg::Rebase { source, snapshot })? {
                        Msg::Rebased => reply(&local, CResp::Ok)?,
                        other => reply(&local, msg_to_resp(other))?,
                    },
                    CReq::Abort => {
                        let resp = abort_resp(s.abort_and_wait(ABORT_WAIT_TIMEOUT));
                        sess = None;
                        reply(&local, resp)?;
                    }
                    CReq::Restore { source, snapshot, from } => {
                        let fd = fds.pop().context("Restore needs a descriptor")?;
                        let (r, alive) = restore(s, fd, source, snapshot, from)?;
                        if !alive {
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
) -> anyhow::Result<(CResp, bool)> {
    let mode = match from {
        Some(f) => RestoreMode::Delta { from: f },
        None => RestoreMode::Full,
    };
    s.writer.send_now(&Msg::BeginRestore { source, snapshot, mode })?;
    let mut pipe = File::from(fd);
    loop {
        match s.reader.recv()? {
            Msg::ZfsChunk(d) => {
                if let Err(e) = pipe.write_all(&d) {
                    return Ok((CResp::error(ErrorCode::Internal, format!("validator pipe closed: {e}")), false));
                }
            }
            Msg::RestoreDone => {
                // Close pipe1.w before replying so strata-zvalidate sees EOF.
                drop(pipe);
                return Ok((CResp::Restored, true));
            }
            m @ (Msg::Error { .. } | Msg::Busy { .. }) => {
                drop(pipe);
                return Ok((msg_to_resp(m), true));
            }
            other => {
                drop(pipe);
                return Ok((msg_to_resp(other), false));
            }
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
    match s.call_raw(&Msg::BeginRestore { source, snapshot, mode: mode.into() })? {
        Msg::BlockRestoreReady { size_bytes, block_size } => {
            let (pipe_r, pipe_w) = strata_zfs::pipe()?;
            let ready_buf = CResp::BlockRestoreReady { size_bytes, block_size }.encode()?;
            local.send(&ready_buf, &[pipe_r.as_fd()])?;
            drop(pipe_r);
            let mut pipe = File::from(pipe_w);
            let outcome = s.forward_restore_stream(|chunk| match chunk {
                RestoreChunk::Extent { offset, data, hashes } => {
                    (ReadOp::Extent { offset, hashes, data }).write_to(&mut pipe)
                }
                RestoreChunk::Discard { offset, len } => (ReadOp::Discard { offset, len }).write_to(&mut pipe),
            })?;
            match outcome {
                RestoreStreamOutcome::Done => {
                    let _ = ReadOp::Done.write_to(&mut pipe);
                    drop(pipe);
                    reply(local, CResp::Restored)?;
                    Ok(true)
                }
                RestoreStreamOutcome::SinkError(e) => {
                    drop(pipe);
                    reply(local, CResp::error(ErrorCode::Internal, format!("restore pipe closed: {e}")))?;
                    Ok(false)
                }
                RestoreStreamOutcome::Unexpected(other) => {
                    drop(pipe);
                    reply(local, msg_to_resp(other))?;
                    Ok(false)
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
            let chunk = rem.min(MAX_CLIENT_HASH_RANGE);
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
