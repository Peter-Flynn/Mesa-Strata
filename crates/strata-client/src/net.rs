//! The client's unprivileged network half: holds zero ZFS rights, zero storage fds, and
//! zero private keys. During `Authenticate`, it delegates Ed25519 challenge signing back
//! to the privileged half over `LocalSock`.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::OnceLock;

use anyhow::{Context, bail};
use rustix::event::{PollFd, PollFlags};
use strata_blockio::pipe::{ReadOp, WriteOp};
use strata_proto::BusyBackoff;
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, Role, client_auth_message};
use strata_proto::fault;
use strata_proto::hs::{client_handshake, connect_tcp};
use strata_proto::local::{HASH_CHUNK_MAX, LocalSock, MAX_CLIENT_HASH_RANGE, MAX_LIST_SNAPSHOTS, MAX_LIST_SOURCES};
use strata_proto::msg::{CommitMeta, ErrorCode, Msg, RestoreMode, SourceKind, ZFS_CHUNK};
use strata_proto::session::{
    ABORT_WAIT_TIMEOUT, Compression, DEFAULT_IDLE_TIMEOUT, RestoreChunk, RestoreStreamOutcome, Session,
};

use crate::ipc::{CReq, CResp};

pub(crate) fn retry_busy<T>(
    mut backoff: BusyBackoff,
    what: &str,
    attempt: impl FnMut() -> anyhow::Result<Result<T, u32>>,
) -> anyhow::Result<T> {
    backoff.retry(
        attempt,
        |wait, attempt_num| {
            log::info!("server busy during {what}; retrying in {wait:.0?} (attempt {attempt_num})");
            std::thread::sleep(wait);
            Ok(())
        },
        |_| anyhow::anyhow!("server stayed busy during {what}"),
    )
}

pub struct Settings {
    pub server: String,
    pub server_pubkey: Ed25519PublicKey,
    pub client: String,
    pub compression: Compression,
}

fn connect_and_auth(st: &Settings, local: &LocalSock) -> strata_proto::Result<(Session, Role)> {
    let tcp = connect_tcp(&st.server)?;
    // Query parallelism before seccomp denies open/openat so cgroup/sysfs probes never fail post-sandbox.
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get());
    strata_proto::sandbox::install_net_worker_seccomp()?;

    client_handshake(
        tcp,
        st.server_pubkey,
        &st.client,
        st.compression,
        threads,
        Some(DEFAULT_IDLE_TIMEOUT),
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
    )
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

fn err_to_resp(e: &strata_proto::Error) -> CResp {
    match e {
        strata_proto::Error::Remote { code, message } => CResp::error(*code, message.clone()),
        other => CResp::error(other.error_code(), other.to_string()),
    }
}

fn call_rpc(
    local: &LocalSock,
    sess: &mut Option<Session>,
    msg: &Msg,
    on_ok: impl FnOnce(Msg) -> anyhow::Result<Result<bool, Msg>>,
) -> anyhow::Result<()> {
    let s = sess.as_mut().context("Authenticate must succeed first")?;
    match s.call_or_recover(msg) {
        Ok(r) => match on_ok(r)? {
            Ok(true) => {}
            Ok(false) => *sess = None,
            Err(unexpected) => {
                *sess = None;
                reply(local, msg_to_resp(unexpected))?;
            }
        },
        Err(e) => {
            if !matches!(e, strata_proto::Error::Remote { .. }) {
                *sess = None;
            }
            reply(local, err_to_resp(&e))?;
        }
    }
    Ok(())
}

fn reply_list<T>(
    local: &LocalSock,
    items: Vec<T>,
    max: usize,
    what: &str,
    map: impl Fn(T) -> CResp,
) -> anyhow::Result<bool> {
    if items.len() > max {
        reply(
            local,
            CResp::error(ErrorCode::Validation, format!("server returned too many {what} ({} > {max})", items.len())),
        )?;
        return Ok(false);
    }
    for i in items {
        reply(local, map(i))?;
    }
    reply(local, CResp::ListEnd)?;
    Ok(true)
}

fn reply_ready(local: &LocalSock, server_gen: &mut u64, r: Msg) -> anyhow::Result<Result<bool, Msg>> {
    match r {
        Msg::Ready { server_gen: u64::MAX, .. } => {
            reply(local, CResp::error(ErrorCode::Validation, "server generation overflow"))?;
            Ok(Ok(false))
        }
        r @ (Msg::Ready { .. } | Msg::Busy { .. }) => {
            if let Msg::Ready { server_gen: g, .. } = &r {
                *server_gen = *g;
            }
            reply(local, ready(r))?;
            Ok(Ok(true))
        }
        other => Ok(Err(other)),
    }
}

fn reply_block_ready(local: &LocalSock, server_gen: &mut u64, r: Msg) -> anyhow::Result<Result<bool, Msg>> {
    match r {
        Msg::Ready { server_gen: u64::MAX, .. } => {
            reply(local, CResp::error(ErrorCode::Validation, "server generation overflow"))?;
            Ok(Ok(false))
        }
        Msg::Ready { server_gen: g, head, in_progress, .. } => {
            *server_gen = g;
            reply(local, CResp::BlockReady { server_gen: g, head_snapshot: head.map(|h| h.name), in_progress })?;
            Ok(Ok(true))
        }
        m @ Msg::Busy { .. } => {
            reply(local, msg_to_resp(m))?;
            Ok(Ok(true))
        }
        other => Ok(Err(other)),
    }
}

fn reply_rebase(local: &LocalSock, r: Msg) -> anyhow::Result<Result<bool, Msg>> {
    match r {
        Msg::Rebased => {
            reply(local, CResp::Ok)?;
            Ok(Ok(true))
        }
        m @ Msg::Busy { .. } => {
            reply(local, msg_to_resp(m))?;
            Ok(Ok(true))
        }
        other => Ok(Err(other)),
    }
}

fn send_hash_range_reply(local: &LocalSock, count: u32, r: Msg) -> anyhow::Result<bool> {
    match r {
        Msg::HashRangeReply { hashes } => {
            if hashes.len() > count as usize {
                reply(
                    local,
                    CResp::error(
                        ErrorCode::Validation,
                        format!("server returned {} hashes for requested count {count}", hashes.len()),
                    ),
                )?;
                return Ok(false);
            }
            for chunk in hashes.chunks(HASH_CHUNK_MAX) {
                reply(local, CResp::HashChunk { hashes: chunk.to_vec() })?;
            }
            reply(local, CResp::ListEnd)?;
            Ok(true)
        }
        other => {
            reply(local, msg_to_resp(other))?;
            Ok(false)
        }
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
    if count > MAX_CLIENT_HASH_RANGE {
        reply(
            local,
            CResp::error(
                ErrorCode::BadRequest,
                format!("HashRange count {count} exceeds maximum {MAX_CLIENT_HASH_RANGE}"),
            ),
        )?;
        return Ok(false);
    }
    match s.call_or_recover(&Msg::HashRange { source, snapshot, level, start_index, count }) {
        Ok(r) => send_hash_range_reply(local, count, r),
        Err(e) => {
            reply(local, err_to_resp(&e))?;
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
        Err(e) => err_to_resp(&e),
    }
}

fn recv_stream_done(local: &LocalSock) -> anyhow::Result<(bool, Option<u64>)> {
    let done = local.recv()?.context("ZFS half went away mid-backup")?;
    if !done.fds.is_empty() {
        bail!("unexpected descriptor with StreamDone");
    }
    match CReq::decode(&done.msg)? {
        CReq::StreamDone { ok, interval_secs } => Ok((ok, interval_secs)),
        other => bail!("expected StreamDone, got {other:?}"),
    }
}

fn process_write_op(
    op: WriteOp,
    s: &mut Session,
    pipe: &mut Option<File>,
    pending_cp: &mut Option<(u64, u64)>,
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
        WriteOp::Checkpoint { seq } => match s.call_or_recover(&Msg::Checkpoint { seq }) {
            Ok(Msg::CheckpointAck { seq: ack }) => *pending_cp = Some((seq, ack)),
            Ok(other) => {
                *fatal_err = Some(msg_to_resp(other));
                *pipe = None;
            }
            Err(e) => {
                *fatal_err = Some(err_to_resp(&e));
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
    pending_cp: &mut Option<(u64, u64)>,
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
            *fatal_err = Some(CResp::error(ErrorCode::Internal, "block write pipe closed before Finish"));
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
    let mut pending_cp: Option<(u64, u64)> = None;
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
                    Some((got_seq, ack)) if got_seq == seq => {
                        reply(local, CResp::CheckpointAck { seq: ack })?;
                        if ack != seq {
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
                match s.call_or_recover(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }) {
                    Ok(Msg::Committed { snapshot }) => {
                        reply(local, CResp::Committed { snapshot })?;
                        return Ok(true);
                    }
                    Ok(other) => {
                        reply(local, msg_to_resp(other))?;
                        return Ok(false);
                    }
                    Err(e) => {
                        reply(local, err_to_resp(&e))?;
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
    let mut authenticated = false;
    let mut sess: Option<Session> = None;
    let mut server_gen = 0u64;
    while let Some(rcv) = local.recv()? {
        let req = CReq::decode(&rcv.msg)?;
        let mut fds = rcv.fds;
        let want_fds = usize::from(matches!(req, CReq::Stream | CReq::Restore { .. } | CReq::StartBlockWrite));
        if fds.len() != want_fds {
            bail!("expected {want_fds} descriptor(s) for {req:?}, got {}", fds.len());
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
                if authenticated {
                    bail!("Authenticate sent twice");
                }
                authenticated = true;
                let st = settings.as_ref().context("Init must come first")?;
                match connect_and_auth(st, &local) {
                    Ok((s, role)) => {
                        sess = Some(s);
                        reply(&local, CResp::Authenticated { role })?;
                    }
                    Err(e) => {
                        let resp = match &e {
                            strata_proto::Error::Remote { .. } => err_to_resp(&e),
                            _ => CResp::error(e.error_code(), format!("connecting to {}: {e}", st.server)),
                        };
                        reply(&local, resp)?;
                    }
                }
                continue;
            }
            CReq::AuthSignature { .. } => bail!("unexpected AuthSignature outside Authenticate"),
            other => {
                let st = settings.as_ref().context("Init must come first")?;
                if sess.is_none() {
                    bail!("Authenticate must succeed first");
                }
                match other {
                    CReq::Init { .. } | CReq::Authenticate | CReq::AuthSignature { .. } => unreachable!(),
                    CReq::ListSources => call_rpc(&local, &mut sess, &Msg::ListSources, |r| match r {
                        Msg::Sources(v) => Ok(Ok(reply_list(&local, v, MAX_LIST_SOURCES, "sources", CResp::Source)?)),
                        other => Ok(Err(other)),
                    })?,
                    CReq::ListSnapshots { source } => {
                        call_rpc(&local, &mut sess, &Msg::ListSnapshots { source }, |r| match r {
                            Msg::Snapshots(v) => {
                                Ok(Ok(reply_list(&local, v, MAX_LIST_SNAPSHOTS, "snapshots", CResp::Snapshot)?))
                            }
                            other => Ok(Err(other)),
                        })?
                    }
                    CReq::Backup { source, kind, raw } => {
                        // Unconditionally disable wire compression for raw encrypted ZFS streams.
                        sess.as_mut().unwrap().writer.set_compression(if raw {
                            Compression::Off
                        } else {
                            st.compression
                        });
                        call_rpc(
                            &local,
                            &mut sess,
                            &Msg::BeginBackup { source, kind, raw, geometry: None, base_gen: None },
                            |r| reply_ready(&local, &mut server_gen, r),
                        )?;
                    }
                    CReq::CheckBlockHead { source } => {
                        call_rpc(&local, &mut sess, &Msg::CheckBlockHead { source }, |r| match r {
                            Msg::BlockHead { server_gen: g, head, in_progress } => {
                                reply(&local, CResp::BlockReady { server_gen: g, head_snapshot: head, in_progress })?;
                                Ok(Ok(true))
                            }
                            other => Ok(Err(other)),
                        })?
                    }
                    CReq::BeginBlockBackup { source, geometry, base_gen } => {
                        sess.as_mut().unwrap().writer.set_compression(st.compression);
                        call_rpc(
                            &local,
                            &mut sess,
                            &Msg::BeginBackup {
                                source,
                                kind: SourceKind::Block,
                                raw: false,
                                geometry: Some(geometry),
                                base_gen,
                            },
                            |r| reply_block_ready(&local, &mut server_gen, r),
                        )?;
                    }
                    CReq::HashRange { source, snapshot, level, start_index, count } => {
                        if count > MAX_CLIENT_HASH_RANGE {
                            reply(
                                &local,
                                CResp::error(
                                    ErrorCode::BadRequest,
                                    format!("HashRange count {count} exceeds maximum {MAX_CLIENT_HASH_RANGE}"),
                                ),
                            )?;
                        } else {
                            call_rpc(
                                &local,
                                &mut sess,
                                &Msg::HashRange { source, snapshot, level, start_index, count },
                                |r| Ok(Ok(send_hash_range_reply(&local, count, r)?)),
                            )?;
                        }
                    }
                    CReq::StartBlockWrite => {
                        let fd = fds.pop().unwrap();
                        reply(&local, CResp::Ok)?;
                        let alive = serve_block_write(&local, sess.as_mut().unwrap(), File::from(fd))?;
                        if !alive {
                            sess = None;
                        }
                    }
                    CReq::BlockCheckpoint { .. } => bail!("BlockCheckpoint without StartBlockWrite"),
                    CReq::BlockCommit { .. } => bail!("BlockCommit without StartBlockWrite"),
                    CReq::DiscardResume => {
                        call_rpc(&local, &mut sess, &Msg::DiscardResume, |r| reply_ready(&local, &mut server_gen, r))?
                    }
                    CReq::Stream => {
                        let fd = fds.pop().unwrap();
                        let mut pipe = File::from(fd);
                        let mut chunk = Msg::ZfsChunk(vec![0u8; ZFS_CHUNK]);
                        let mut pipe_err: Option<std::io::Error> = None;
                        let mut send_err: Option<strata_proto::Error> = None;
                        {
                            let s = sess.as_mut().unwrap();
                            loop {
                                let filled = {
                                    let Msg::ZfsChunk(ref mut buf) = chunk else { unreachable!() };
                                    let mut filled = 0;
                                    while filled < ZFS_CHUNK {
                                        match pipe.read(&mut buf[filled..]) {
                                            Ok(0) => break,
                                            Ok(n) => filled += n,
                                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                            Err(e) => {
                                                pipe_err = Some(e);
                                                break;
                                            }
                                        }
                                    }
                                    if pipe_err.is_some() || filled == 0 {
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
                            if pipe_err.is_none()
                                && send_err.is_none()
                                && let Err(e) = s.writer.flush()
                            {
                                send_err = Some(e);
                            }
                        }
                        // Close pipe immediately so `zfs send` sees EPIPE and exits before we wait on StreamDone.
                        drop(pipe);
                        if let Some(e) = pipe_err {
                            let _ = recv_stream_done(&local)?;
                            let _ = sess.as_mut().unwrap().abort_and_wait(ABORT_WAIT_TIMEOUT);
                            sess = None;
                            reply(&local, CResp::error(ErrorCode::Internal, format!("reading zfs send pipe: {e}")))?;
                            continue;
                        }
                        if let Some(e) = send_err {
                            let err_resp = recover_write_err(sess.as_mut().unwrap(), e);
                            let _ = recv_stream_done(&local)?;
                            sess = None;
                            reply(&local, err_resp)?;
                            continue;
                        }
                        fault::point("client.net.streamed");
                        match recv_stream_done(&local)? {
                            (true, interval_secs) => {
                                let Some(next_gen) = server_gen.checked_add(1) else {
                                    sess = None;
                                    reply(&local, CResp::error(ErrorCode::Validation, "server generation overflow"))?;
                                    continue;
                                };
                                let commit = Msg::Commit { generation: next_gen, meta: CommitMeta { interval_secs } };
                                call_rpc(&local, &mut sess, &commit, |r| match r {
                                    Msg::Committed { snapshot } => {
                                        reply(&local, CResp::Committed { snapshot })?;
                                        Ok(Ok(true))
                                    }
                                    other => Ok(Err(other)),
                                })?;
                                if let Some(s) = sess.as_mut() {
                                    s.writer.set_compression(st.compression);
                                }
                            }
                            (false, _) => {
                                let resp = match sess.as_mut().unwrap().abort_and_wait(ABORT_WAIT_TIMEOUT) {
                                    Ok(()) => CResp::error(ErrorCode::Internal, "zfs send failed; backup aborted"),
                                    Err(e) => err_to_resp(&e),
                                };
                                sess = None;
                                reply(&local, resp)?;
                            }
                        }
                    }
                    CReq::StreamDone { .. } => bail!("StreamDone without Stream"),
                    CReq::Rebase { source, snapshot } => {
                        call_rpc(&local, &mut sess, &Msg::Rebase { source, snapshot }, |r| reply_rebase(&local, r))?
                    }
                    CReq::Abort => {
                        let resp = abort_resp(sess.as_mut().unwrap().abort_and_wait(ABORT_WAIT_TIMEOUT));
                        sess = None;
                        reply(&local, resp)?;
                    }
                    CReq::Restore { source, snapshot, from } => {
                        let fd = fds.pop().unwrap();
                        let (r, alive) = restore(sess.as_mut().unwrap(), fd, source, snapshot, from);
                        if !alive {
                            sess = None;
                        }
                        reply(&local, r)?;
                    }
                    CReq::StartBlockRestore { source, snapshot, mode } => {
                        let ok = block_restore(&local, sess.as_mut().unwrap(), source, snapshot, mode)?;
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

fn restore(s: &mut Session, fd: OwnedFd, source: String, snapshot: String, from: Option<String>) -> (CResp, bool) {
    let mode = match from {
        Some(f) => RestoreMode::Delta { from: f },
        None => RestoreMode::Full,
    };
    let mut pipe = File::from(fd);
    if let Err(e) = s.writer.send_now(&Msg::BeginRestore { source, snapshot, mode }) {
        drop(pipe);
        return (recover_write_err(s, e), false);
    }
    let mut saw_chunk = false;
    loop {
        match s.reader.recv() {
            Ok(Msg::ZfsChunk(d)) => {
                if d.is_empty() {
                    drop(pipe);
                    return (CResp::error(ErrorCode::Validation, "zero-length ZfsChunk in restore stream"), false);
                }
                saw_chunk = true;
                if let Err(e) = pipe.write_all(&d) {
                    drop(pipe);
                    return (CResp::error(ErrorCode::Internal, format!("validator pipe closed: {e}")), false);
                }
            }
            Ok(Msg::RestoreDone) => {
                // Close pipe1.w before replying so strata-zvalidate sees EOF.
                drop(pipe);
                return (CResp::Restored, true);
            }
            Ok(m @ Msg::Busy { .. }) => {
                drop(pipe);
                if saw_chunk {
                    return (CResp::error(ErrorCode::Validation, "unexpected Busy mid-restore"), false);
                }
                return (msg_to_resp(m), true);
            }
            Ok(Msg::Error { code: ErrorCode::Conflict, .. }) if saw_chunk => {
                drop(pipe);
                return (CResp::error(ErrorCode::Validation, "unexpected Conflict mid-restore"), false);
            }
            Ok(m @ Msg::Error { .. }) => {
                drop(pipe);
                return (msg_to_resp(m), !saw_chunk);
            }
            Ok(other) => {
                drop(pipe);
                return (msg_to_resp(other), false);
            }
            Err(e) => {
                drop(pipe);
                return (err_to_resp(&e), false);
            }
        }
    }
}

fn block_restore(
    local: &LocalSock,
    s: &mut Session,
    source: String,
    snapshot: String,
    mode: RestoreMode,
) -> anyhow::Result<bool> {
    match s.call_or_recover(&Msg::BeginRestore { source, snapshot, mode }) {
        Ok(Msg::BlockRestoreReady { size_bytes, block_size }) => {
            if let Err(e) = strata_blockio::hash::validate_block_geometry(size_bytes, block_size) {
                reply(
                    local,
                    CResp::error(ErrorCode::Validation, format!("server sent invalid block restore geometry: {e}")),
                )?;
                return Ok(false);
            }
            let (pipe_r, pipe_w) = strata_zfs::pipe()?;
            let ready_buf = CResp::BlockRestoreReady { size_bytes, block_size }.encode()?;
            local.send(&ready_buf, &[pipe_r.as_fd()])?;
            drop(pipe_r);
            let mut pipe = File::from(pipe_w);
            match s.forward_restore_stream(|chunk| match chunk {
                RestoreChunk::Extent { offset, data, hashes } => {
                    (ReadOp::Extent { offset, hashes, data }).write_to(&mut pipe)
                }
                RestoreChunk::Discard { offset, len } => (ReadOp::Discard { offset, len }).write_to(&mut pipe),
            }) {
                Ok(RestoreStreamOutcome::Done) => {
                    let write_res = ReadOp::Done.write_to(&mut pipe);
                    drop(pipe);
                    if let Err(e) = write_res {
                        reply(local, CResp::error(ErrorCode::Internal, format!("restore pipe closed: {e}")))?;
                        return Ok(false);
                    }
                    reply(local, CResp::Restored)?;
                    Ok(true)
                }
                Ok(RestoreStreamOutcome::SinkError(e)) => {
                    drop(pipe);
                    reply(local, CResp::error(ErrorCode::Internal, format!("restore pipe closed: {e}")))?;
                    Ok(false)
                }
                Ok(RestoreStreamOutcome::Unexpected(other)) => {
                    drop(pipe);
                    reply(local, msg_to_resp(other))?;
                    Ok(false)
                }
                Err(e) => {
                    drop(pipe);
                    reply(local, err_to_resp(&e))?;
                    Ok(false)
                }
            }
        }
        Ok(m @ Msg::Busy { .. }) => {
            reply(local, msg_to_resp(m))?;
            Ok(true)
        }
        Ok(other) => {
            reply(local, msg_to_resp(other))?;
            Ok(false)
        }
        Err(e) => {
            let alive = matches!(e, strata_proto::Error::Remote { .. });
            reply(local, err_to_resp(&e))?;
            Ok(alive)
        }
    }
}

pub struct NetClient {
    sock: LocalSock,
    role: OnceLock<Role>,
    retry_scale: f64,
}

impl NetClient {
    pub fn new(sock: LocalSock) -> NetClient {
        NetClient { sock, role: OnceLock::new(), retry_scale: 1.0 }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_retry_scale(mut self, retry_scale: f64) -> Self {
        self.retry_scale = retry_scale;
        self
    }

    pub(crate) fn retry_scale(&self) -> f64 {
        self.retry_scale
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

    fn list_bounded(&self, req: &CReq, max_items: usize) -> anyhow::Result<Vec<CResp>> {
        let mut out = Vec::new();
        let mut r = self.call(req)?;
        loop {
            match r {
                CResp::ListEnd => return Ok(out),
                CResp::Error { code, message } => bail!("{code:?}: {message}"),
                other => {
                    if out.len() >= max_items {
                        bail!("list reply exceeded maximum of {max_items} items");
                    }
                    out.push(other);
                }
            }
            r = self.recv()?;
        }
    }

    pub fn list(&self, req: &CReq) -> anyhow::Result<Vec<CResp>> {
        let max_items = match req {
            CReq::ListSources => MAX_LIST_SOURCES,
            CReq::ListSnapshots { .. } => MAX_LIST_SNAPSHOTS,
            _ => bail!("unexpected non-list request {req:?}"),
        };
        self.list_bounded(req, max_items)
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
        let mut out = Vec::with_capacity((count as usize).min(MAX_CLIENT_HASH_RANGE as usize));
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
            let mut r = self.call(&req)?;
            loop {
                match r {
                    CResp::ListEnd => break,
                    CResp::Error { code, message } => bail!("{code:?}: {message}"),
                    CResp::HashChunk { hashes } => {
                        if hashes.is_empty() {
                            bail!("empty HashChunk in HashRange");
                        }
                        let n =
                            u32::try_from(hashes.len()).map_err(|_| anyhow::anyhow!("HashChunk length overflow"))?;
                        let next_got = got
                            .checked_add(n)
                            .filter(|&g| g <= chunk)
                            .ok_or_else(|| anyhow::anyhow!("HashRange chunk exceeded requested count {chunk}"))?;
                        if out.len().checked_add(hashes.len()).is_none_or(|t| t > count as usize) {
                            bail!("HashRange total exceeded requested count {count}");
                        }
                        got = next_got;
                        out.extend(hashes);
                    }
                    other => bail!("unexpected reply in HashRange: {other:?}"),
                }
                r = self.recv()?;
            }
            cur = cur.checked_add(u64::from(got)).ok_or_else(|| anyhow::anyhow!("HashRange index overflow"))?;
            rem -= got;
            if got < chunk {
                break;
            }
        }
        Ok(out)
    }

    pub fn rebase(&self, source: &str, snapshot: &str) -> anyhow::Result<()> {
        let req = CReq::Rebase { source: source.to_string(), snapshot: snapshot.to_string() };
        retry_busy(BusyBackoff::restore(self.retry_scale), "rebase", || match self.call(&req)? {
            CResp::Ok => Ok(Ok(())),
            CResp::Busy { retry_after_ms } => Ok(Err(retry_after_ms)),
            CResp::Error { code, message } => bail!("{code:?}: {message}"),
            other => bail!("unexpected reply to Rebase: {other:?}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::msg::SourceInfo;

    #[test]
    fn hash_range_and_list_enforce_response_bounds() {
        // 1. Over-long HashRange chunk from untrusted net-child is rejected.
        let (client_sock, peer_sock) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let _ = peer_sock.recv().unwrap().unwrap();
            peer_sock.send(&CResp::HashChunk { hashes: vec![[1; 16]; 5] }.encode().unwrap(), &[]).unwrap();
        });
        let net = NetClient::new(client_sock);
        let err = net.hash_range(None, None, 0, 0, 4).unwrap_err();
        assert!(err.to_string().contains("exceeded requested count"), "{err}");
        peer.join().unwrap();

        // 2. Empty HashChunk is rejected (prevents infinite empty-chunk DoS).
        let (client_sock, peer_sock) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let _ = peer_sock.recv().unwrap().unwrap();
            peer_sock.send(&CResp::HashChunk { hashes: Vec::new() }.encode().unwrap(), &[]).unwrap();
        });
        let net = NetClient::new(client_sock);
        let err = net.hash_range(None, None, 0, 0, 4).unwrap_err();
        assert!(err.to_string().contains("empty HashChunk"), "{err}");
        peer.join().unwrap();

        // 3. send_hash_range_reply rejects server replies longer than requested count.
        let (local, peer) = LocalSock::pair().unwrap();
        let ok = send_hash_range_reply(&local, 2, Msg::HashRangeReply { hashes: vec![[7; 16]; 3] }).unwrap();
        assert!(!ok);
        let resp = CResp::decode(&peer.recv().unwrap().unwrap().msg).unwrap();
        assert!(matches!(resp, CResp::Error { code: ErrorCode::Validation, .. }), "{resp:?}");

        // 4. list_bounded rejects replies exceeding max_items.
        let (client_sock, peer_sock) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let _ = peer_sock.recv().unwrap().unwrap();
            let src = SourceInfo { name: "a".into(), kind: SourceKind::Dataset, snapshots: 0, newest: None };
            for _ in 0..3 {
                let _ = peer_sock.send(&CResp::Source(src.clone()).encode().unwrap(), &[]);
            }
        });
        let net = NetClient::new(client_sock);
        let err = net.list_bounded(&CReq::ListSources, 2).unwrap_err();
        assert!(err.to_string().contains("exceeded maximum of 2"), "{err}");
        peer.join().unwrap();

        // 5. NetClient::list fails closed on non-list requests (including HashRange).
        let (client_sock, _peer_sock) = LocalSock::pair().unwrap();
        let err = NetClient::new(client_sock)
            .list(&CReq::HashRange { source: None, snapshot: None, level: 0, start_index: 0, count: 4 })
            .unwrap_err();
        assert!(err.to_string().contains("unexpected non-list request"), "{err}");
    }

    fn loopback_session_pair() -> (Session, Session) {
        use std::net::{TcpListener, TcpStream};
        use strata_proto::hs::server_handshake;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_seed = Ed25519Seed::generate();
        let srv_pk = srv_seed.public_key();
        let cli_seed = Ed25519Seed::generate();
        let srv_handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            server_handshake(
                stream,
                srv_pk,
                move |msg| Ok(srv_seed.sign(msg)),
                || Ok([0x42; 32]),
                |ver, _client, _ekm, _pk, _sig| Ok(Ok((ver, Role::ReadWrite))),
                Compression::Off,
                1,
                None,
            )
            .unwrap()
            .unwrap()
            .session
        });
        let stream = TcpStream::connect(addr).unwrap();
        let (client_sess, _) = client_handshake(stream, srv_pk, "nas", Compression::Off, 1, None, |ekm, nonce| {
            let msg = client_auth_message(&srv_pk, ekm, nonce);
            Ok((cli_seed.public_key().0, cli_seed.sign(msg.as_slice())))
        })
        .unwrap();
        (client_sess, srv_handle.join().unwrap())
    }

    #[test]
    fn block_write_pipe_premature_eof_fails_closed_but_allows_clean_abort() {
        // 1. Premature pipe EOF before WriteOp::Finish rejects BlockCommit and never sends Msg::Commit.
        let (mut cli_sess, mut srv_sess) = loopback_session_pair();
        let (local_net, local_ctl) = LocalSock::pair().unwrap();
        let (pipe_r, pipe_w) = strata_zfs::pipe().unwrap();
        let worker = std::thread::spawn(move || {
            let alive = serve_block_write(&local_net, &mut cli_sess, File::from(pipe_r)).unwrap();
            drop(cli_sess);
            alive
        });
        drop(pipe_w);
        let net = NetClient::new(local_ctl);
        let resp = net.call(&CReq::BlockCommit { generation: 1, interval_secs: None }).unwrap();
        assert_eq!(resp, CResp::error(ErrorCode::Internal, "block write pipe closed before Finish"));
        assert!(!worker.join().unwrap());
        assert!(srv_sess.reader.recv().is_err(), "server must not receive Msg::Commit after premature pipe EOF");

        // 2. Explicit CReq::Abort still succeeds cleanly even after premature pipe EOF.
        let (mut cli_sess, mut srv_sess) = loopback_session_pair();
        let (local_net, local_ctl) = LocalSock::pair().unwrap();
        let (pipe_r, pipe_w) = strata_zfs::pipe().unwrap();
        let srv_thread = std::thread::spawn(move || {
            assert_eq!(srv_sess.reader.recv().unwrap(), Msg::Abort);
            let _ = srv_sess.close();
        });
        let worker = std::thread::spawn(move || serve_block_write(&local_net, &mut cli_sess, File::from(pipe_r)));
        drop(pipe_w);
        let net = NetClient::new(local_ctl);
        assert_eq!(net.call(&CReq::Abort).unwrap(), CResp::Ok);
        assert!(!worker.join().unwrap().unwrap());
        srv_thread.join().unwrap();

        // 3. Normal WriteOp::Finish before pipe close allows BlockCommit to succeed.
        let (mut cli_sess, mut srv_sess) = loopback_session_pair();
        let (local_net, local_ctl) = LocalSock::pair().unwrap();
        let (pipe_r, pipe_w) = strata_zfs::pipe().unwrap();
        let srv_thread = std::thread::spawn(move || {
            assert!(matches!(srv_sess.reader.recv().unwrap(), Msg::Commit { generation: 1, .. }));
            srv_sess.writer.send_now(&Msg::Committed { snapshot: "strata-20260101T000000Z-g1".into() }).unwrap();
            let _ = srv_sess.close();
        });
        let worker = std::thread::spawn(move || serve_block_write(&local_net, &mut cli_sess, File::from(pipe_r)));
        let mut wf = File::from(pipe_w);
        WriteOp::Finish.write_to(&mut wf).unwrap();
        drop(wf);
        let net = NetClient::new(local_ctl);
        assert_eq!(
            net.call(&CReq::BlockCommit { generation: 1, interval_secs: None }).unwrap(),
            CResp::Committed { snapshot: "strata-20260101T000000Z-g1".into() }
        );
        assert!(worker.join().unwrap().unwrap());
        srv_thread.join().unwrap();
    }

    #[test]
    fn block_restore_rejects_invalid_geometry() {
        let cases = [
            (4096u64, 0u32),
            (4096u64, 3000u32),
            (strata_blockio::hash::MAX_BLOCK_SIZE_BYTES + 1, strata_blockio::hash::DEFAULT_BLOCK_SIZE),
        ];
        for (size_bytes, block_size) in cases {
            let (mut cli_sess, mut srv_sess) = loopback_session_pair();
            let (local_net, local_ctl) = LocalSock::pair().unwrap();
            let srv_thread = std::thread::spawn(move || {
                assert!(matches!(srv_sess.reader.recv().unwrap(), Msg::BeginRestore { .. }));
                srv_sess.writer.send_now(&Msg::BlockRestoreReady { size_bytes, block_size }).unwrap();
                let _ = srv_sess.close();
            });
            let worker = std::thread::spawn(move || {
                block_restore(&local_net, &mut cli_sess, "vm1".into(), "s1".into(), RestoreMode::Full).unwrap()
            });
            let net = NetClient::new(local_ctl);
            let (resp, fd) = net.recv_with_fd().unwrap();
            assert!(fd.is_none(), "invalid geometry must not pass a pipe fd");
            assert!(
                matches!(resp, CResp::Error { code: ErrorCode::Validation, .. }),
                "case ({size_bytes}, {block_size}) got {resp:?}"
            );
            assert!(!worker.join().unwrap(), "invalid geometry must clear session");
            srv_thread.join().unwrap();
        }
    }

    #[test]
    fn restore_rejects_empty_zfs_chunk() {
        for midstream in [false, true] {
            let (mut cli_sess, mut srv_sess) = loopback_session_pair();
            let (pipe_r, pipe_w) = strata_zfs::pipe().unwrap();
            let srv_thread = std::thread::spawn(move || {
                assert!(matches!(srv_sess.reader.recv().unwrap(), Msg::BeginRestore { .. }));
                if midstream {
                    srv_sess.writer.send_now(&Msg::ZfsChunk(b"abcd".to_vec())).unwrap();
                }
                srv_sess.writer.send_now(&Msg::ZfsChunk(Vec::new())).unwrap();
                let _ = srv_sess.close();
            });
            let (resp, alive) = restore(&mut cli_sess, pipe_w, "home".into(), "s1".into(), None);
            assert_eq!(resp, CResp::error(ErrorCode::Validation, "zero-length ZfsChunk in restore stream"));
            assert!(!alive, "midstream={midstream}: empty ZfsChunk must close session");
            let mut got = Vec::new();
            File::from(pipe_r).read_to_end(&mut got).unwrap();
            assert_eq!(got, if midstream { b"abcd".as_slice() } else { b"".as_slice() });
            drop(cli_sess);
            srv_thread.join().unwrap();
        }
    }

    #[test]
    fn restore_allows_pre_chunk_busy_and_rejects_midstream_busy() {
        let (mut cli_sess, mut srv_sess) = loopback_session_pair();
        let (pipe_r, pipe_w) = strata_zfs::pipe().unwrap();
        let srv_thread = std::thread::spawn(move || {
            assert!(matches!(srv_sess.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            srv_sess.writer.send_now(&Msg::Busy { retry_after_ms: 250 }).unwrap();
            assert!(matches!(srv_sess.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            srv_sess.writer.send_now(&Msg::ZfsChunk(b"abcd".to_vec())).unwrap();
            srv_sess.writer.send_now(&Msg::Busy { retry_after_ms: 250 }).unwrap();
            let _ = srv_sess.close();
        });

        let (resp, keep) = restore(&mut cli_sess, pipe_w, "home".into(), "s1".into(), None);
        assert_eq!(resp, CResp::Busy { retry_after_ms: 250 });
        assert!(keep, "pre-chunk Busy must preserve session");
        let mut got = Vec::new();
        File::from(pipe_r).read_to_end(&mut got).unwrap();
        assert!(got.is_empty());

        let (pipe_r, pipe_w) = strata_zfs::pipe().unwrap();
        let (resp, keep) = restore(&mut cli_sess, pipe_w, "home".into(), "s1".into(), None);
        assert_eq!(resp, CResp::error(ErrorCode::Validation, "unexpected Busy mid-restore"));
        assert!(!keep, "mid-stream Busy must clear session");
        let mut got = Vec::new();
        File::from(pipe_r).read_to_end(&mut got).unwrap();
        assert_eq!(got, b"abcd");

        drop(cli_sess);
        srv_thread.join().unwrap();
    }

    #[test]
    fn restore_guards_midstream_errors() {
        let (mut cli_sess, mut srv_sess) = loopback_session_pair();
        let (pipe_r, pipe_w) = strata_zfs::pipe().unwrap();
        let srv_thread = std::thread::spawn(move || {
            assert!(matches!(srv_sess.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            srv_sess
                .writer
                .send_now(&Msg::Error { code: ErrorCode::Conflict, message: "not an ancestor".into() })
                .unwrap();
            assert!(matches!(srv_sess.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            srv_sess.writer.send_now(&Msg::ZfsChunk(b"abcd".to_vec())).unwrap();
            srv_sess
                .writer
                .send_now(&Msg::Error { code: ErrorCode::Conflict, message: "not an ancestor".into() })
                .unwrap();
            let _ = srv_sess.close();
        });

        let (resp, keep) = restore(&mut cli_sess, pipe_w, "home".into(), "s1".into(), Some("s0".into()));
        assert_eq!(resp, CResp::error(ErrorCode::Conflict, "not an ancestor"));
        assert!(keep, "pre-chunk Conflict must preserve session");
        let mut got = Vec::new();
        File::from(pipe_r).read_to_end(&mut got).unwrap();
        assert!(got.is_empty());

        let (pipe_r, pipe_w) = strata_zfs::pipe().unwrap();
        let (resp, keep) = restore(&mut cli_sess, pipe_w, "home".into(), "s1".into(), Some("s0".into()));
        assert_eq!(resp, CResp::error(ErrorCode::Validation, "unexpected Conflict mid-restore"));
        assert!(!keep, "mid-stream Conflict must clear session");
        let mut got = Vec::new();
        File::from(pipe_r).read_to_end(&mut got).unwrap();
        assert_eq!(got, b"abcd");

        drop(cli_sess);
        srv_thread.join().unwrap();

        let (mut cli_sess, mut srv_sess) = loopback_session_pair();
        let (pipe_r, pipe_w) = strata_zfs::pipe().unwrap();
        let srv_thread = std::thread::spawn(move || {
            assert!(matches!(srv_sess.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            srv_sess.writer.send_now(&Msg::ZfsChunk(b"efgh".to_vec())).unwrap();
            srv_sess.writer.send_now(&Msg::Error { code: ErrorCode::Internal, message: "send failed".into() }).unwrap();
            let _ = srv_sess.close();
        });

        let (resp, keep) = restore(&mut cli_sess, pipe_w, "home".into(), "s1".into(), None);
        assert_eq!(resp, CResp::error(ErrorCode::Internal, "send failed"));
        assert!(!keep, "mid-stream Internal must clear session");
        let mut got = Vec::new();
        File::from(pipe_r).read_to_end(&mut got).unwrap();
        assert_eq!(got, b"efgh");

        drop(cli_sess);
        srv_thread.join().unwrap();
    }

    #[test]
    fn ready_rejects_max_server_gen_and_clears_session() {
        use strata_proto::msg::BlockGeometry;

        for is_block in [false, true] {
            let (cli_sess, mut srv_sess) = loopback_session_pair();
            let (local_net, local_ctl) = LocalSock::pair().unwrap();
            let srv_thread = std::thread::spawn(move || {
                assert!(matches!(srv_sess.reader.recv().unwrap(), Msg::BeginBackup { .. }));
                srv_sess
                    .writer
                    .send_now(&Msg::Ready { server_gen: u64::MAX, head: None, in_progress: false, resume: None })
                    .unwrap();
                let _ = srv_sess.close();
            });
            let mut sess = Some(cli_sess);
            let mut server_gen = 7u64;
            let req = if is_block {
                Msg::BeginBackup {
                    source: "vm1".into(),
                    kind: SourceKind::Block,
                    raw: false,
                    geometry: Some(BlockGeometry { size_bytes: 65536, block_size: 65536 }),
                    base_gen: None,
                }
            } else {
                Msg::BeginBackup {
                    source: "home".into(),
                    kind: SourceKind::Dataset,
                    raw: false,
                    geometry: None,
                    base_gen: None,
                }
            };
            call_rpc(&local_net, &mut sess, &req, |r| {
                if is_block {
                    reply_block_ready(&local_net, &mut server_gen, r)
                } else {
                    reply_ready(&local_net, &mut server_gen, r)
                }
            })
            .unwrap();
            assert!(sess.is_none(), "is_block={is_block}: server_gen == u64::MAX must clear session");
            assert_eq!(server_gen, 7, "server_gen must remain unchanged on overflow rejection");
            let resp = NetClient::new(local_ctl).recv().unwrap();
            assert_eq!(resp, CResp::error(ErrorCode::Validation, "server generation overflow"));
            srv_thread.join().unwrap();
        }
    }

    #[test]
    fn rebase_retries_busy_on_same_session() {
        let (cli_sess, mut srv_sess) = loopback_session_pair();
        let (local_net, local_ctl) = LocalSock::pair().unwrap();

        let srv_thread = std::thread::spawn(move || {
            for attempt in 0..3 {
                assert_eq!(
                    srv_sess.reader.recv().unwrap(),
                    Msg::Rebase { source: "home".into(), snapshot: "s1".into() }
                );
                let reply = if attempt < 2 { Msg::Busy { retry_after_ms: 50 } } else { Msg::Rebased };
                srv_sess.writer.send_now(&reply).unwrap();
            }
            let _ = srv_sess.close();
        });

        let worker = std::thread::spawn(move || {
            let mut sess = Some(cli_sess);
            while let Some(rcv) = local_net.recv().unwrap() {
                let CReq::Rebase { source, snapshot } = CReq::decode(&rcv.msg).unwrap() else {
                    panic!("unexpected request");
                };
                call_rpc(&local_net, &mut sess, &Msg::Rebase { source, snapshot }, |r| reply_rebase(&local_net, r))
                    .unwrap();
                assert!(sess.is_some(), "Msg::Busy and Msg::Rebased must preserve session");
            }
        });

        let net = NetClient::new(local_ctl).with_retry_scale(0.0);
        net.rebase("home", "s1").unwrap();
        drop(net);
        worker.join().unwrap();
        srv_thread.join().unwrap();
    }
}
