//! Sandboxed network half (`strata-svc --net-child`) running over two pre-opened byte streams
//! (`ctl` for framed `WReq`/`WResp`, `data` for `strata_blockio::pipe::{WriteOp, ReadOp}`).
//!
//! Holds zero long-term Ed25519 private keys, zero restore tokens, and zero storage handles:
//! Option C client authentication delegates challenge signing back to the privileged parent via
//! `WResp::SignAuth` / `WReq::AuthSignature`.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

#[cfg(windows)]
use anyhow::Context;
use strata_blockio::pipe::{ReadOp, WriteOp};
use strata_proto::crypto::{Ed25519PublicKey, Role};
use strata_proto::hs::{client_handshake, connect_tcp};
use strata_proto::local::MAX_CLIENT_HASH_RANGE;
use strata_proto::msg::{BlockGeometry, CommitMeta, ErrorCode, MAX_LAYOUT_BYTES, Msg, SourceKind};
use strata_proto::session::{
    ABORT_WAIT_TIMEOUT, Compression, DEFAULT_IDLE_TIMEOUT, RestoreChunk, RestoreStreamOutcome, Session,
};

use crate::ipc::{
    HASH_CHUNK_MAX, LAYOUT_IPC_CHUNK, MAX_LIST_SNAPSHOTS, MAX_LIST_SOURCES, WReq, WResp, recv_msg, send_msg,
    write_local_frame,
};

fn unexpected_reply_wresp(m: Msg) -> WResp {
    match m {
        Msg::Error { code, message } => WResp::error(code, message),
        other => WResp::error(ErrorCode::Internal, format!("unexpected reply from server: {other:?}")),
    }
}

fn proto_err_wresp(err: strata_proto::Error) -> WResp {
    match err {
        strata_proto::Error::Remote { code, message } => WResp::error(code, message),
        other => WResp::error(other.error_code(), format!("{other}")),
    }
}

fn write_err_wresp(s: &mut Session, err: strata_proto::Error) -> WResp {
    let (code, message) = s.recover_write_err(err);
    WResp::error(code, message)
}

fn abort_wresp(res: strata_proto::Result<()>) -> WResp {
    match res {
        Ok(()) => WResp::Ok,
        Err(strata_proto::Error::Remote { code, message }) => WResp::error(code, message),
        Err(e) => WResp::error(e.error_code(), format!("abort failed: {e}")),
    }
}

enum CallOutcome {
    Reply(Msg),
    RemoteErr,
    Closed,
}

fn call_server<C: Read + Write>(ctl: &mut C, s: &mut Session, msg: &Msg) -> anyhow::Result<CallOutcome> {
    match s.call_or_recover(msg) {
        Ok(reply) => Ok(CallOutcome::Reply(reply)),
        Err(e) => {
            let remote = matches!(e, strata_proto::Error::Remote { .. });
            send_msg(ctl, &proto_err_wresp(e))?;
            Ok(if remote { CallOutcome::RemoteErr } else { CallOutcome::Closed })
        }
    }
}

fn call_rpc<C: Read + Write>(
    ctl: &mut C,
    sess: &mut Option<Session>,
    msg: &Msg,
    on_reply: impl FnOnce(&mut C, Msg) -> anyhow::Result<Result<bool, Msg>>,
) -> anyhow::Result<()> {
    let s = sess.as_mut().expect("caller checked sess.is_some()");
    match call_server(ctl, s, msg)? {
        CallOutcome::Reply(reply) => match on_reply(ctl, reply)? {
            Ok(true) => {}
            Ok(false) => *sess = None,
            Err(unexpected) => {
                *sess = None;
                send_msg(ctl, &unexpected_reply_wresp(unexpected))?;
            }
        },
        CallOutcome::RemoteErr => {}
        CallOutcome::Closed => *sess = None,
    }
    Ok(())
}

fn send_block_ready<C: Read + Write>(ctl: &mut C, reply: Msg) -> anyhow::Result<Result<bool, Msg>> {
    match reply {
        Msg::Ready { server_gen, head, in_progress, .. } => {
            let resp = WResp::BlockReady { server_gen, head_snapshot: head.map(|h| h.name), in_progress };
            match resp.encode() {
                Ok(buf) => {
                    write_local_frame(ctl, &buf)?;
                    Ok(Ok(true))
                }
                Err(e) => {
                    send_msg(ctl, &WResp::error(ErrorCode::Internal, format!("invalid Ready from server: {e}")))?;
                    Ok(Ok(false))
                }
            }
        }
        Msg::Busy { retry_after_ms } => {
            send_msg(ctl, &WResp::Busy { retry_after_ms })?;
            Ok(Ok(true))
        }
        other => Ok(Err(other)),
    }
}

fn connect_and_auth<C: Read + Write>(
    ctl: &mut C,
    server: &str,
    server_pubkey: Ed25519PublicKey,
    client: &str,
    compression: Compression,
) -> Result<(Session, Role), (ErrorCode, String)> {
    let tcp = connect_tcp(server).map_err(|e| (ErrorCode::Internal, format!("connecting to {server}: {e:#}")))?;
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get());

    client_handshake(tcp, server_pubkey, client, compression, threads, Some(DEFAULT_IDLE_TIMEOUT), |tls_ekm, nonce| {
        send_msg(ctl, &WResp::SignAuth { tls_ekm: tls_ekm.clone(), nonce: *nonce })
            .map_err(|e| strata_proto::Error::Protocol(format!("sending SignAuth: {e:#}")))?;
        let Some(req) = recv_msg::<_, WReq>(ctl)
            .map_err(|e| strata_proto::Error::Protocol(format!("reading AuthSignature: {e:#}")))?
        else {
            return Err(strata_proto::Error::Protocol("parent closed ctl pipe during auth signing".into()));
        };
        match req {
            WReq::AuthSignature { pubkey, sig } => Ok((pubkey, sig)),
            other => Err(strata_proto::Error::Protocol(format!("expected AuthSignature, got {other:?}"))),
        }
    })
    .map_err(|e| (e.error_code(), format!("handshake with {server}: {e:#}")))
}

enum HashRangeOutcome {
    Ok,
    RemoteErr,
    Closed,
}

fn forward_hash_range<C: Read + Write>(
    ctl: &mut C,
    s: &mut Session,
    start_index: u64,
    count: u32,
    mut build_msg: impl FnMut(u64, u32) -> Msg,
) -> anyhow::Result<HashRangeOutcome> {
    let mut cur = start_index;
    let mut rem = count;
    // Always forward `count == 0` probes so async server write errors surface via `recover_pipe_err`.
    let mut first = true;
    while first || rem > 0 {
        first = false;
        let chunk = rem.min(MAX_CLIENT_HASH_RANGE);
        let msg = build_msg(cur, chunk);
        let reply = match call_server(ctl, s, &msg)? {
            CallOutcome::Reply(reply) => reply,
            CallOutcome::RemoteErr => return Ok(HashRangeOutcome::RemoteErr),
            CallOutcome::Closed => return Ok(HashRangeOutcome::Closed),
        };
        match reply {
            Msg::HashRangeReply { hashes } => {
                if hashes.len() > chunk as usize {
                    send_msg(
                        ctl,
                        &WResp::error(
                            ErrorCode::Internal,
                            format!("server returned {} hashes for request of {chunk}", hashes.len()),
                        ),
                    )?;
                    return Ok(HashRangeOutcome::Closed);
                }
                let got = hashes.len() as u32;
                for piece in hashes.chunks(HASH_CHUNK_MAX) {
                    send_msg(ctl, &WResp::HashChunk { hashes: piece.to_vec() })?;
                }
                cur = cur.saturating_add(u64::from(got));
                rem = rem.saturating_sub(got);
                if got < chunk {
                    break;
                }
            }
            other => {
                send_msg(ctl, &unexpected_reply_wresp(other))?;
                return Ok(HashRangeOutcome::Closed);
            }
        }
    }
    send_msg(ctl, &WResp::ListEnd)?;
    Ok(HashRangeOutcome::Ok)
}

fn handle_hash_range<C: Read + Write>(
    ctl: &mut C,
    s: &mut Session,
    source: Option<String>,
    snapshot: Option<String>,
    level: u8,
    start_index: u64,
    count: u32,
) -> anyhow::Result<HashRangeOutcome> {
    forward_hash_range(ctl, s, start_index, count, |cur, chunk| Msg::HashRange {
        source: source.clone(),
        snapshot: snapshot.clone(),
        level,
        start_index: cur,
        count: chunk,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_hash_partition_range<C: Read + Write>(
    ctl: &mut C,
    s: &mut Session,
    source: String,
    snapshot: String,
    part: String,
    level: u8,
    start_index: u64,
    count: u32,
) -> anyhow::Result<HashRangeOutcome> {
    forward_hash_range(ctl, s, start_index, count, |cur, chunk| Msg::HashPartitionRange {
        source: source.clone(),
        snapshot: snapshot.clone(),
        part: part.clone(),
        level,
        start_index: cur,
        count: chunk,
    })
}

fn handle_select_partition<C: Read + Write>(
    ctl: &mut C,
    sess: &mut Option<Session>,
    part: String,
    geometry: BlockGeometry,
) -> anyhow::Result<()> {
    call_rpc(ctl, sess, &Msg::SelectPartition { part, geometry }, |ctl, reply| match reply {
        Msg::PartitionReady { in_progress } => {
            send_msg(ctl, &WResp::PartitionReady { in_progress })?;
            Ok(Ok(true))
        }
        other => Ok(Err(other)),
    })
}

enum DataChannel<'a, D> {
    Borrowed(&'a mut D),
    Owned(Option<D>),
}

impl<D: Read + Write> DataChannel<'_, D> {
    fn as_mut(&mut self) -> Option<&mut D> {
        match self {
            DataChannel::Borrowed(d) => Some(d),
            DataChannel::Owned(opt) => opt.as_mut(),
        }
    }

    fn close_owned(&mut self) -> bool {
        match self {
            DataChannel::Owned(opt) => {
                opt.take();
                true
            }
            DataChannel::Borrowed(_) => false,
        }
    }
}

struct BlockWriteShared<'a> {
    sess: &'a mut Session,
    pending_cps: VecDeque<(u64, u64)>,
    fatal_err: Option<WResp>,
    // Sticky once set: prevents further server writes after a fatal error or abort.
    failed: bool,
    data_done: bool,
}

impl BlockWriteShared<'_> {
    fn set_fatal(&mut self, err: WResp) {
        self.failed = true;
        if self.fatal_err.is_none() {
            self.fatal_err = Some(err);
        }
    }

    fn take_fatal(&mut self) -> WResp {
        self.failed = true;
        self.fatal_err.take().unwrap_or_else(|| WResp::error(ErrorCode::Internal, "block write session failed"))
    }
}

enum BlockWriteExit {
    Committed,
    SelectPartition { part: String, geometry: BlockGeometry },
    Closed,
}

/// Bridges `WriteOp`s arriving on `data` concurrently with `WReq`s on `ctl` (`HashRange`,
/// `BlockCheckpoint`, `SelectPartition`, `BlockCommit`, `Abort`) using a scoped data-reader
/// thread so a full 1 MiB data pipe can never deadlock against control RPCs on either Windows
/// or Unix.
fn serve_block_write<C, D>(
    ctl: &mut C,
    data: &mut DataChannel<'_, D>,
    cancel_data: Option<&Arc<AtomicBool>>,
    s: &mut Session,
) -> anyhow::Result<BlockWriteExit>
where
    C: Read + Write,
    D: Read + Write + Send,
{
    let shared = Mutex::new(BlockWriteShared {
        sess: s,
        pending_cps: VecDeque::new(),
        fatal_err: None,
        failed: false,
        data_done: false,
    });
    let cv = Condvar::new();
    let signal_cancel = || {
        if let Some(flag) = cancel_data {
            flag.store(true, Ordering::Release);
        }
    };

    std::thread::scope(|scope| {
        scope.spawn(|| {
            loop {
                if cancel_data.is_some_and(|c| c.load(Ordering::Acquire)) {
                    data.close_owned();
                    let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                    st.data_done = true;
                    cv.notify_all();
                    break;
                }
                let Some(d) = data.as_mut() else {
                    let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                    st.data_done = true;
                    cv.notify_all();
                    break;
                };
                match WriteOp::read_from(d) {
                    Ok(Some(WriteOp::Finish)) => {
                        let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                        if !st.failed
                            && let Err(e) = st.sess.writer.flush()
                        {
                            let err = write_err_wresp(st.sess, e);
                            st.set_fatal(err);
                        }
                        st.data_done = true;
                        cv.notify_all();
                        break;
                    }
                    Ok(None) => {
                        let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                        if !st.failed {
                            st.set_fatal(WResp::error(ErrorCode::Internal, "block write pipe closed before Finish"));
                        }
                        st.data_done = true;
                        cv.notify_all();
                        break;
                    }
                    Err(e) => {
                        let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                        if !st.failed {
                            st.set_fatal(WResp::error(ErrorCode::Internal, format!("block write pipe: {e}")));
                        }
                        st.data_done = true;
                        cv.notify_all();
                        break;
                    }
                    Ok(Some(op)) => {
                        let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                        if st.failed {
                            drop(st);
                            if data.close_owned() {
                                let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                                st.data_done = true;
                                cv.notify_all();
                                break;
                            }
                            continue;
                        }
                        let mut fatal_now = false;
                        match op {
                            WriteOp::Extent { offset, hashes, data: bytes } => {
                                if let Err(e) = st.sess.writer.send(&Msg::Extent { offset, data: bytes, hashes }) {
                                    let err = write_err_wresp(st.sess, e);
                                    st.set_fatal(err);
                                    fatal_now = true;
                                }
                            }
                            WriteOp::Discard { offset, len } => {
                                if let Err(e) = st.sess.writer.send(&Msg::Discard { offset, len }) {
                                    let err = write_err_wresp(st.sess, e);
                                    st.set_fatal(err);
                                    fatal_now = true;
                                }
                            }
                            WriteOp::Checkpoint { seq } => match st.sess.call_or_recover(&Msg::Checkpoint { seq }) {
                                Ok(Msg::CheckpointAck { seq: ack }) => {
                                    st.pending_cps.push_back((seq, ack));
                                    cv.notify_all();
                                }
                                Ok(other) => {
                                    st.set_fatal(unexpected_reply_wresp(other));
                                    fatal_now = true;
                                }
                                Err(e) => {
                                    st.set_fatal(proto_err_wresp(e));
                                    fatal_now = true;
                                }
                            },
                            WriteOp::Finish => unreachable!(),
                        }
                        if fatal_now {
                            cv.notify_all();
                            drop(st);
                            // Close owned data pipe immediately so the parent fails fast with
                            // `BrokenPipe` and queries `ctl` instead of reading up to 256 MiB
                            // more disk blocks into a dead session.
                            if data.close_owned() {
                                let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                                st.data_done = true;
                                cv.notify_all();
                                break;
                            }
                        }
                    }
                }
            }
        });

        let res = (|| -> anyhow::Result<BlockWriteExit> {
            loop {
                let req = match recv_msg::<_, WReq>(ctl) {
                    Ok(Some(req)) => req,
                    Ok(None) => {
                        // Parent vanished (crash): exit without `Msg::Abort` so server preserves `strata:in_progress`.
                        shared.lock().unwrap_or_else(|e| e.into_inner()).failed = true;
                        return Ok(BlockWriteExit::Closed);
                    }
                    Err(e) => {
                        shared.lock().unwrap_or_else(|e| e.into_inner()).failed = true;
                        return Err(e);
                    }
                };
                match req {
                    WReq::HashRange { source, snapshot, level, start_index, count } => {
                        let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                        if st.failed {
                            let err = st.take_fatal();
                            drop(st);
                            send_msg(ctl, &err)?;
                            return Ok(BlockWriteExit::Closed);
                        }
                        match handle_hash_range(ctl, st.sess, source, snapshot, level, start_index, count) {
                            Ok(HashRangeOutcome::Ok) => {}
                            // Mid-stream HashRange errors abort the server block writer and clear parent `in_block_write`.
                            Ok(HashRangeOutcome::RemoteErr | HashRangeOutcome::Closed) => {
                                st.failed = true;
                                return Ok(BlockWriteExit::Closed);
                            }
                            Err(e) => {
                                st.failed = true;
                                return Err(e);
                            }
                        }
                    }
                    WReq::BlockCheckpoint { seq } => {
                        let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                        while st.pending_cps.is_empty() && !st.failed && !st.data_done {
                            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                        if st.failed {
                            let err = st.take_fatal();
                            drop(st);
                            send_msg(ctl, &err)?;
                            return Ok(BlockWriteExit::Closed);
                        }
                        match st.pending_cps.pop_front() {
                            Some((got_seq, ack)) if got_seq == seq => {
                                if ack != seq {
                                    st.failed = true;
                                    drop(st);
                                    send_msg(ctl, &WResp::CheckpointAck { seq: ack })?;
                                    return Ok(BlockWriteExit::Closed);
                                }
                                drop(st);
                                send_msg(ctl, &WResp::CheckpointAck { seq: ack })?;
                            }
                            Some((got_seq, _)) => {
                                st.failed = true;
                                drop(st);
                                send_msg(
                                    ctl,
                                    &WResp::error(
                                        ErrorCode::Validation,
                                        format!("checkpoint sequence mismatch: expected {seq}, got {got_seq}"),
                                    ),
                                )?;
                                return Ok(BlockWriteExit::Closed);
                            }
                            None => {
                                st.failed = true;
                                drop(st);
                                send_msg(
                                    ctl,
                                    &WResp::error(ErrorCode::Internal, "block write pipe closed before checkpoint"),
                                )?;
                                return Ok(BlockWriteExit::Closed);
                            }
                        }
                    }
                    WReq::SelectPartition { part, geometry } => {
                        let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                        while !st.data_done && !st.failed {
                            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                        if st.failed {
                            let err = st.take_fatal();
                            drop(st);
                            send_msg(ctl, &err)?;
                            return Ok(BlockWriteExit::Closed);
                        }
                        // Return out of `std::thread::scope` so the finished data-reader thread joins
                        // before the outer loop forwards `Msg::SelectPartition` to the server.
                        return Ok(BlockWriteExit::SelectPartition { part, geometry });
                    }
                    WReq::BlockCommit { generation, interval_secs } => {
                        let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                        while !st.data_done && !st.failed {
                            st = cv.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                        if st.failed {
                            let err = st.take_fatal();
                            drop(st);
                            send_msg(ctl, &err)?;
                            return Ok(BlockWriteExit::Closed);
                        }
                        match st.sess.call_or_recover(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }) {
                            Ok(Msg::Committed { snapshot }) => {
                                drop(st);
                                send_msg(ctl, &WResp::Committed { snapshot })?;
                                return Ok(BlockWriteExit::Committed);
                            }
                            Ok(other) => {
                                st.failed = true;
                                drop(st);
                                send_msg(ctl, &unexpected_reply_wresp(other))?;
                                return Ok(BlockWriteExit::Closed);
                            }
                            Err(e) => {
                                let err = proto_err_wresp(e);
                                st.failed = true;
                                drop(st);
                                let _ = send_msg(ctl, &err);
                                return Ok(BlockWriteExit::Closed);
                            }
                        }
                    }
                    WReq::Abort => {
                        let resp = {
                            let mut st = shared.lock().unwrap_or_else(|e| e.into_inner());
                            st.failed = true;
                            abort_wresp(st.sess.abort_and_wait(ABORT_WAIT_TIMEOUT))
                        };
                        send_msg(ctl, &resp)?;
                        return Ok(BlockWriteExit::Closed);
                    }
                    other => {
                        shared.lock().unwrap_or_else(|e| e.into_inner()).failed = true;
                        send_msg(
                            ctl,
                            &WResp::error(
                                ErrorCode::Internal,
                                format!("unexpected WReq during block backup: {other:?}"),
                            ),
                        )?;
                        return Ok(BlockWriteExit::Closed);
                    }
                }
            }
        })();

        // On any abnormal exit, cancel any blocked data-pipe read so `std::thread::scope` joins
        // without waiting on a stalled or vanished parent.
        if !matches!(res, Ok(BlockWriteExit::Committed | BlockWriteExit::SelectPartition { .. })) {
            signal_cancel();
        }
        res
    })
}

fn handle_restore_stream<C: Read + Write, D: Read + Write>(
    ctl: &mut C,
    data: &mut D,
    s: &mut Session,
    begin_msg: &Msg,
) -> anyhow::Result<bool> {
    let reply = match call_server(ctl, s, begin_msg)? {
        CallOutcome::Reply(reply) => reply,
        CallOutcome::RemoteErr => return Ok(true),
        CallOutcome::Closed => return Ok(false),
    };
    match reply {
        Msg::BlockRestoreReady { size_bytes, block_size } => {
            if !strata_blockio::hash::valid_block_size(block_size)
                || size_bytes > strata_blockio::hash::MAX_BLOCK_SIZE_BYTES
            {
                send_msg(
                    ctl,
                    &WResp::error(
                        ErrorCode::Validation,
                        format!(
                            "server sent invalid block restore geometry (size_bytes={size_bytes}, block_size={block_size})"
                        ),
                    ),
                )?;
                return Ok(false);
            }
            send_msg(ctl, &WResp::BlockRestoreReady { size_bytes, block_size })?;
            match s.forward_restore_stream(|chunk| match chunk {
                RestoreChunk::Extent { offset, data: bytes, hashes } => {
                    (ReadOp::Extent { offset, hashes, data: bytes }).write_to(data)
                }
                RestoreChunk::Discard { offset, len } => (ReadOp::Discard { offset, len }).write_to(data),
            }) {
                Ok(RestoreStreamOutcome::Done) => {
                    ReadOp::Done.write_to(data)?;
                    data.flush()?;
                    send_msg(ctl, &WResp::Restored)?;
                    Ok(true)
                }
                Ok(RestoreStreamOutcome::SinkError(e)) => {
                    // Terminate parent's `ReadOp` stream in case `e` was a pipe validation error
                    // rather than a broken pipe (ignoring write errors if the pipe is already closed).
                    let _ = ReadOp::Done.write_to(data);
                    let _ = data.flush();
                    let _ = send_msg(ctl, &WResp::error(ErrorCode::Internal, format!("restore data pipe error: {e}")));
                    Ok(false)
                }
                Ok(RestoreStreamOutcome::Unexpected(other)) => {
                    // Terminate parent's `ReadOp` stream before sending `WResp::Error` on `ctl`
                    // because the long-lived `data` pipe stays open across requests.
                    let _ = ReadOp::Done.write_to(data);
                    let _ = data.flush();
                    send_msg(ctl, &unexpected_reply_wresp(other))?;
                    Ok(false)
                }
                Err(e) => {
                    let _ = ReadOp::Done.write_to(data);
                    let _ = data.flush();
                    send_msg(ctl, &proto_err_wresp(e))?;
                    Ok(false)
                }
            }
        }
        Msg::Busy { retry_after_ms } => {
            send_msg(ctl, &WResp::Busy { retry_after_ms })?;
            Ok(true)
        }
        other => {
            send_msg(ctl, &unexpected_reply_wresp(other))?;
            Ok(false)
        }
    }
}

pub fn run_net_child<C, D>(ctl: &mut C, data: &mut D) -> anyhow::Result<()>
where
    C: Read + Write,
    D: Read + Write + Send,
{
    let mut data_chan = DataChannel::Borrowed(data);
    run_net_child_inner(ctl, &mut data_chan, None)
}

pub fn run_net_child_owned<C, D>(mut ctl: C, data: D, cancel_data: Option<Arc<AtomicBool>>) -> anyhow::Result<()>
where
    C: Read + Write,
    D: Read + Write + Send,
{
    let mut data_chan = DataChannel::Owned(Some(data));
    run_net_child_inner(&mut ctl, &mut data_chan, cancel_data.as_ref())
}

fn run_net_child_inner<C, D>(
    ctl: &mut C,
    data: &mut DataChannel<'_, D>,
    cancel_data: Option<&Arc<AtomicBool>>,
) -> anyhow::Result<()>
where
    C: Read + Write,
    D: Read + Write + Send,
{
    let Some(first) = recv_msg::<_, WReq>(ctl)? else {
        return Ok(());
    };
    let WReq::Init { server, server_pubkey, client, compression } = first else {
        send_msg(ctl, &WResp::error(ErrorCode::BadRequest, "first WReq must be Init"))?;
        return Ok(());
    };

    let mut sess = match connect_and_auth(ctl, &server, Ed25519PublicKey(server_pubkey), &client, compression) {
        Ok((s, role)) => {
            send_msg(ctl, &WResp::AuthOk { role })?;
            Some(s)
        }
        Err((code, msg)) => {
            let _ = send_msg(ctl, &WResp::error(code, msg));
            return Ok(());
        }
    };
    let mut layout_buf: Option<Vec<u8>> = None;

    while let Some(req) = recv_msg::<_, WReq>(ctl)? {
        match req {
            WReq::Init { .. } | WReq::AuthSignature { .. } => {
                send_msg(ctl, &WResp::error(ErrorCode::BadRequest, "unexpected handshake request after auth"))?;
                break;
            }
            other => {
                if sess.is_none() {
                    send_msg(ctl, &WResp::error(ErrorCode::Internal, "network session already closed"))?;
                    break;
                }
                match other {
                    WReq::Init { .. } | WReq::AuthSignature { .. } => unreachable!(),
                    WReq::ListSources => call_rpc(ctl, &mut sess, &Msg::ListSources, |ctl, reply| match reply {
                        Msg::Sources(v) => {
                            if v.len() > MAX_LIST_SOURCES {
                                send_msg(
                                    ctl,
                                    &WResp::error(
                                        ErrorCode::Internal,
                                        format!("server returned {} sources (max {MAX_LIST_SOURCES})", v.len()),
                                    ),
                                )?;
                                Ok(Ok(false))
                            } else {
                                for i in v {
                                    send_msg(ctl, &WResp::Source(i))?;
                                }
                                send_msg(ctl, &WResp::ListEnd)?;
                                Ok(Ok(true))
                            }
                        }
                        other => Ok(Err(other)),
                    })?,
                    WReq::ListSnapshots { source } => {
                        call_rpc(ctl, &mut sess, &Msg::ListSnapshots { source }, |ctl, reply| match reply {
                            Msg::Snapshots(v) => {
                                if v.len() > MAX_LIST_SNAPSHOTS {
                                    send_msg(
                                        ctl,
                                        &WResp::error(
                                            ErrorCode::Internal,
                                            format!("server returned {} snapshots (max {MAX_LIST_SNAPSHOTS})", v.len()),
                                        ),
                                    )?;
                                    Ok(Ok(false))
                                } else {
                                    for i in v {
                                        send_msg(ctl, &WResp::Snapshot(i))?;
                                    }
                                    send_msg(ctl, &WResp::ListEnd)?;
                                    Ok(Ok(true))
                                }
                            }
                            other => Ok(Err(other)),
                        })?
                    }
                    WReq::BeginBlockBackup { source, geometry, base_gen } => {
                        layout_buf = None;
                        sess.as_mut().unwrap().writer.set_compression(compression);
                        let msg = Msg::BeginBackup {
                            source,
                            kind: SourceKind::Block,
                            raw: false,
                            geometry: Some(geometry),
                            base_gen,
                        };
                        call_rpc(ctl, &mut sess, &msg, send_block_ready)?;
                    }
                    WReq::BeginDiskBackup { source, base_gen } => {
                        layout_buf = None;
                        sess.as_mut().unwrap().writer.set_compression(compression);
                        let msg =
                            Msg::BeginBackup { source, kind: SourceKind::Disk, raw: false, geometry: None, base_gen };
                        call_rpc(ctl, &mut sess, &msg, send_block_ready)?;
                    }
                    WReq::PutDiskLayoutChunk { data: chunk, final_chunk } => {
                        let buf = layout_buf.get_or_insert_with(Vec::new);
                        if buf.len().saturating_add(chunk.len()) > MAX_LAYOUT_BYTES {
                            layout_buf = None;
                            send_msg(
                                ctl,
                                &WResp::error(
                                    ErrorCode::BadRequest,
                                    format!("disk layout exceeds {MAX_LAYOUT_BYTES} bytes"),
                                ),
                            )?;
                        } else {
                            buf.extend_from_slice(&chunk);
                            if !final_chunk {
                                send_msg(ctl, &WResp::Ok)?;
                            } else {
                                let layout = layout_buf.take().unwrap_or_default();
                                call_rpc(ctl, &mut sess, &Msg::PutDiskLayout { layout }, |ctl, reply| match reply {
                                    Msg::DiskLayoutAck => {
                                        send_msg(ctl, &WResp::Ok)?;
                                        Ok(Ok(true))
                                    }
                                    other => Ok(Err(other)),
                                })?;
                            }
                        }
                    }
                    WReq::SelectPartition { part, geometry } => {
                        layout_buf = None;
                        handle_select_partition(ctl, &mut sess, part, geometry)?;
                    }
                    WReq::HashRange { source, snapshot, level, start_index, count } => {
                        if matches!(
                            handle_hash_range(
                                ctl,
                                sess.as_mut().unwrap(),
                                source,
                                snapshot,
                                level,
                                start_index,
                                count
                            )?,
                            HashRangeOutcome::Closed
                        ) {
                            sess = None;
                        }
                    }
                    WReq::HashPartitionRange { source, snapshot, part, level, start_index, count } => {
                        if matches!(
                            handle_hash_partition_range(
                                ctl,
                                sess.as_mut().unwrap(),
                                source,
                                snapshot,
                                part,
                                level,
                                start_index,
                                count,
                            )?,
                            HashRangeOutcome::Closed
                        ) {
                            sess = None;
                        }
                    }
                    WReq::GetDiskLayout { source, snapshot } => {
                        call_rpc(ctl, &mut sess, &Msg::GetDiskLayout { source, snapshot }, |ctl, reply| match reply {
                            Msg::DiskLayout { layout } => {
                                if layout.len() > MAX_LAYOUT_BYTES {
                                    send_msg(
                                        ctl,
                                        &WResp::error(
                                            ErrorCode::Internal,
                                            format!("server disk layout exceeds {MAX_LAYOUT_BYTES} bytes"),
                                        ),
                                    )?;
                                    Ok(Ok(false))
                                } else {
                                    for piece in layout.chunks(LAYOUT_IPC_CHUNK) {
                                        send_msg(ctl, &WResp::DiskLayoutChunk { data: piece.to_vec() })?;
                                    }
                                    send_msg(ctl, &WResp::ListEnd)?;
                                    Ok(Ok(true))
                                }
                            }
                            other => Ok(Err(other)),
                        })?
                    }
                    WReq::StartBlockWrite => {
                        send_msg(ctl, &WResp::Ok)?;
                        match serve_block_write(ctl, data, cancel_data, sess.as_mut().unwrap())? {
                            BlockWriteExit::Committed => {}
                            BlockWriteExit::SelectPartition { part, geometry } => {
                                handle_select_partition(ctl, &mut sess, part, geometry)?;
                            }
                            BlockWriteExit::Closed => sess = None,
                        }
                    }
                    WReq::BlockCheckpoint { .. } => {
                        send_msg(ctl, &WResp::error(ErrorCode::BadRequest, "BlockCheckpoint without StartBlockWrite"))?;
                    }
                    WReq::BlockCommit { generation, interval_secs } => {
                        layout_buf = None;
                        call_rpc(
                            ctl,
                            &mut sess,
                            &Msg::Commit { generation, meta: CommitMeta { interval_secs } },
                            |ctl, reply| match reply {
                                Msg::Committed { snapshot } => {
                                    send_msg(ctl, &WResp::Committed { snapshot })?;
                                    Ok(Ok(true))
                                }
                                other => Ok(Err(other)),
                            },
                        )?;
                    }
                    WReq::BeginBlockRestore { source, snapshot, mode } => {
                        let Some(d) = data.as_mut() else {
                            send_msg(ctl, &WResp::error(ErrorCode::Internal, "restore data pipe already closed"))?;
                            sess = None;
                            continue;
                        };
                        if !handle_restore_stream(
                            ctl,
                            d,
                            sess.as_mut().unwrap(),
                            &Msg::BeginRestore { source, snapshot, mode },
                        )? {
                            sess = None;
                        }
                    }
                    WReq::BeginPartitionRestore { source, snapshot, part, mode } => {
                        let Some(d) = data.as_mut() else {
                            send_msg(ctl, &WResp::error(ErrorCode::Internal, "restore data pipe already closed"))?;
                            sess = None;
                            continue;
                        };
                        if !handle_restore_stream(
                            ctl,
                            d,
                            sess.as_mut().unwrap(),
                            &Msg::BeginPartitionRestore { source, snapshot, part, mode },
                        )? {
                            sess = None;
                        }
                    }
                    WReq::Rebase { source, snapshot } => {
                        call_rpc(ctl, &mut sess, &Msg::Rebase { source, snapshot }, |ctl, reply| match reply {
                            Msg::Rebased => {
                                send_msg(ctl, &WResp::Ok)?;
                                Ok(Ok(true))
                            }
                            Msg::Busy { retry_after_ms } => {
                                send_msg(ctl, &WResp::Busy { retry_after_ms })?;
                                Ok(Ok(true))
                            }
                            other => Ok(Err(other)),
                        })?
                    }
                    WReq::Abort => {
                        layout_buf = None;
                        let resp = abort_wresp(sess.as_mut().unwrap().abort_and_wait(ABORT_WAIT_TIMEOUT));
                        sess = None;
                        send_msg(ctl, &resp)?;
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

/// # Safety
///
/// Must be called at most once during single-threaded `--net-child` startup before spawning any
/// threads. `ctl_raw` and `data_raw` must be distinct, valid Win32 named-pipe handles inherited
/// exclusively by this process with no live `OwnedHandle`, `PipeEnd`, or other handle owner/borrow
/// aliasing either value.
#[cfg(windows)]
pub unsafe fn run_net_child_handles(ctl_raw: usize, data_raw: usize) -> anyhow::Result<()> {
    anyhow::ensure!(ctl_raw != data_raw, "--ctl-handle and --data-handle must be distinct handles");
    // SAFETY: Caller guarantees startup-only exclusive ownership of the inherited named-pipe
    // handle `ctl_raw`, and `adopt_inherited_handle` verifies it is open and `FILE_TYPE_PIPE`.
    let ctl = unsafe { crate::win::pipe::PipeEnd::adopt_inherited_handle(ctl_raw) }.context("adopting --ctl-handle")?;
    let data_cancel = Arc::new(AtomicBool::new(false));
    // SAFETY: Caller guarantees startup-only exclusive ownership of the inherited named-pipe
    // handle `data_raw`, verified distinct from `ctl_raw` above.
    let data = unsafe { crate::win::pipe::PipeEnd::adopt_inherited_handle(data_raw) }
        .context("adopting --data-handle")?
        .with_cancel(Arc::clone(&data_cancel));
    run_net_child_owned(ctl, data, Some(data_cancel))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use strata_blockio::hash::{DEFAULT_BLOCK_SIZE, MAX_BLOCK_SIZE_BYTES};
    use strata_proto::crypto::{Ed25519Seed, Role, client_auth_message, random32};
    use strata_proto::hs::server_handshake;
    use strata_proto::msg::{BlockGeometry, ErrorCode, Msg, PROTOCOL_VERSION, SourceKind};
    use strata_proto::session::Compression;

    use super::run_net_child;
    use crate::backup::{ClientAuth, NetSession};
    use crate::daemon::MemoryPipeEnd;
    use crate::ipc::RestoreMode;
    use crate::restore::{FileRestoreTarget, run_block_restore};

    fn spawn_test_server(
        serve: impl FnOnce(&mut strata_proto::session::Session) + Send + 'static,
    ) -> (String, strata_proto::crypto::Ed25519PublicKey, Ed25519Seed, std::thread::JoinHandle<()>) {
        let srv_seed = Ed25519Seed::generate();
        let srv_pk = srv_seed.public_key();
        let cli_seed = Ed25519Seed::generate();
        let cli_pk = cli_seed.public_key();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let handle = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let nonce = random32();
            let sign_seed = srv_seed.clone();
            let mut authed = server_handshake(
                tcp,
                srv_pk,
                move |payload| Ok(sign_seed.sign(payload)),
                || Ok(nonce),
                move |_ver, _client, ekm, pk, sig| {
                    let msg = client_auth_message(&srv_pk, &ekm, &nonce);
                    assert_eq!(pk, cli_pk.0);
                    cli_pk.verify(msg.as_slice(), &sig).unwrap();
                    Ok(Ok((PROTOCOL_VERSION, Role::ReadWrite)))
                },
                Compression::Off,
                1,
                None,
            )
            .unwrap()
            .unwrap();
            serve(&mut authed.session);
            let _ = authed.session.close();
        });

        (addr, srv_pk, cli_seed, handle)
    }

    fn spawn_restore_test_server(
        respond: impl FnOnce(&mut strata_proto::session::Session) + Send + 'static,
    ) -> (String, strata_proto::crypto::Ed25519PublicKey, Ed25519Seed, std::thread::JoinHandle<()>) {
        spawn_test_server(move |sess| {
            assert!(matches!(sess.reader.recv().unwrap(), Msg::BeginRestore { .. }));
            respond(sess);
        })
    }

    fn with_test_net_child(
        serve: impl FnOnce(&mut strata_proto::session::Session) + Send + 'static,
        client: impl FnOnce(&mut NetSession<MemoryPipeEnd, MemoryPipeEnd>),
    ) {
        let (addr, srv_pk, cli_seed, server) = spawn_test_server(serve);
        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (p_data, mut c_data) = MemoryPipeEnd::pair(64 * 1024);
        let child = std::thread::spawn(move || run_net_child(&mut c_ctl, &mut c_data));

        let mut sess =
            NetSession::connect(p_ctl, p_data, &addr, srv_pk, "win11", Compression::Off, &ClientAuth::Seed(cli_seed))
                .unwrap();
        client(&mut sess);
        drop(sess);
        child.join().unwrap().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn handle_restore_stream_rejects_invalid_geometry_without_hanging() {
        let cases = [(4096u64, 0u32), (4096u64, 3000u32), (MAX_BLOCK_SIZE_BYTES + 1, DEFAULT_BLOCK_SIZE)];
        for (size_bytes, block_size) in cases {
            let (addr, srv_pk, cli_seed, server) = spawn_restore_test_server(move |sess| {
                sess.writer.send_now(&Msg::BlockRestoreReady { size_bytes, block_size }).unwrap();
            });
            let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
            let (p_data, mut c_data) = MemoryPipeEnd::pair(64 * 1024);
            let child = std::thread::spawn(move || run_net_child(&mut c_ctl, &mut c_data));

            let mut sess = NetSession::connect(
                p_ctl,
                p_data,
                &addr,
                srv_pk,
                "win11",
                Compression::Off,
                &ClientAuth::Seed(cli_seed),
            )
            .unwrap();
            let err = sess.begin_block_restore("data", "snap1", RestoreMode::Full).unwrap_err();
            assert!(
                err.to_string().contains("Validation") && err.to_string().contains("invalid block restore geometry"),
                "case ({size_bytes}, {block_size}) got {err:#}"
            );
            drop(sess);
            child.join().unwrap().unwrap();
            server.join().unwrap();
        }
    }

    #[test]
    fn handle_restore_stream_terminates_data_pipe_on_mid_stream_error() {
        let cases: [(&str, Msg, &str); 3] = [
            ("zero_extent", Msg::Extent { offset: 0, data: Vec::new(), hashes: Vec::new() }, "zero-length"),
            ("zero_discard", Msg::Discard { offset: 0, len: 0 }, "zero-length"),
            (
                "server_error",
                Msg::Error { code: ErrorCode::Internal, message: "disk read failed".into() },
                "disk read failed",
            ),
        ];
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let path = std::env::temp_dir().join(format!("strata-net-child-restore-{}.img", hex::encode(rnd)));

        for (label, bad_msg, expect_substr) in cases {
            let (addr, srv_pk, cli_seed, server) = spawn_restore_test_server(move |sess| {
                sess.writer.send_now(&Msg::BlockRestoreReady { size_bytes: 65_536, block_size: 65_536 }).unwrap();
                sess.writer.send_now(&bad_msg).unwrap();
            });
            let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
            let (p_data, mut c_data) = MemoryPipeEnd::pair(64 * 1024);
            let child = std::thread::spawn(move || run_net_child(&mut c_ctl, &mut c_data));

            let mut sess = NetSession::connect(
                p_ctl,
                p_data,
                &addr,
                srv_pk,
                "win11",
                Compression::Off,
                &ClientAuth::Seed(cli_seed),
            )
            .unwrap();
            let cancel = Arc::new(AtomicBool::new(false));
            let mut target = FileRestoreTarget::new(&path, Arc::clone(&cancel));
            let err =
                run_block_restore(&mut sess, "data", "snap1", &mut target, false, false, false, &cancel).unwrap_err();
            assert!(err.to_string().contains(expect_substr), "{label}: expected {expect_substr:?} in {err:#}");

            drop(target);
            drop(sess);
            child.join().unwrap().unwrap();
            server.join().unwrap();
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn remote_error_on_disk_setup_preserves_session_for_abort() {
        let geom = BlockGeometry { size_bytes: 65_536, block_size: DEFAULT_BLOCK_SIZE };
        for fail_at_select in [false, true] {
            with_test_net_child(
                move |srv| {
                    assert!(matches!(srv.reader.recv().unwrap(), Msg::BeginBackup { kind: SourceKind::Disk, .. }));
                    srv.writer
                        .send_now(&Msg::Ready { server_gen: 1, head: None, in_progress: false, resume: None })
                        .unwrap();
                    assert!(matches!(srv.reader.recv().unwrap(), Msg::PutDiskLayout { .. }));
                    if !fail_at_select {
                        srv.writer
                            .send_now(&Msg::Error { code: ErrorCode::BadRequest, message: "bad layout".into() })
                            .unwrap();
                    } else {
                        srv.writer.send_now(&Msg::DiskLayoutAck).unwrap();
                        assert!(matches!(srv.reader.recv().unwrap(), Msg::SelectPartition { .. }));
                        srv.writer
                            .send_now(&Msg::Error { code: ErrorCode::BadRequest, message: "unknown part".into() })
                            .unwrap();
                    }
                    assert_eq!(srv.reader.recv().unwrap(), Msg::Abort);
                },
                |sess| {
                    assert_eq!(sess.begin_disk_backup("sysdisk", None).unwrap(), (1, None, false));
                    if !fail_at_select {
                        let err = sess.put_disk_layout(b"{}").unwrap_err();
                        assert!(
                            err.to_string().contains("BadRequest") && err.to_string().contains("bad layout"),
                            "{err:#}"
                        );
                    } else {
                        sess.put_disk_layout(b"{}").unwrap();
                        let err = sess.select_partition("p1", geom).unwrap_err();
                        assert!(
                            err.to_string().contains("BadRequest") && err.to_string().contains("unknown part"),
                            "{err:#}"
                        );
                    }
                    sess.abort().unwrap();
                },
            );
        }
    }

    #[test]
    fn unexpected_reply_drops_session_while_retryable_busy_keeps_it() {
        let geom = BlockGeometry { size_bytes: 65_536, block_size: DEFAULT_BLOCK_SIZE };
        let drop_cases: [(&str, Msg); 5] = [
            ("list_sources_unexpected", Msg::Rebased),
            ("list_sources_busy", Msg::Busy { retry_after_ms: 50 }),
            ("begin_disk_unexpected", Msg::Rebased),
            ("select_partition_unexpected", Msg::Rebased),
            ("begin_restore_unexpected", Msg::Rebased),
        ];
        for (label, bad_reply) in drop_cases {
            with_test_net_child(
                move |srv| {
                    let _ = srv.reader.recv().unwrap();
                    srv.writer.send_now(&bad_reply).unwrap();
                    assert!(srv.reader.recv().is_err(), "{label}: server must see EOF after session drop");
                },
                |sess| {
                    let err = match label {
                        "list_sources_unexpected" | "list_sources_busy" => sess.list_sources().unwrap_err(),
                        "begin_disk_unexpected" => sess.begin_disk_backup("sysdisk", None).unwrap_err(),
                        "select_partition_unexpected" => sess.select_partition("p1", geom).unwrap_err(),
                        "begin_restore_unexpected" => {
                            sess.begin_block_restore("data", "snap1", RestoreMode::Full).unwrap_err()
                        }
                        _ => unreachable!(),
                    };
                    assert!(
                        err.to_string().contains("unexpected reply from server"),
                        "{label}: expected unexpected-reply error, got {err:#}"
                    );
                    let followup = sess.abort().unwrap_err();
                    assert!(
                        followup.to_string().contains("network session already closed"),
                        "{label}: expected closed session on follow-up, got {followup:#}"
                    );
                },
            );
        }

        with_test_net_child(
            |srv| {
                for attempt in 0..2 {
                    assert_eq!(
                        srv.reader.recv().unwrap(),
                        Msg::Rebase { source: "sysdisk".into(), snapshot: "s1".into() }
                    );
                    let reply = if attempt == 0 { Msg::Busy { retry_after_ms: 50 } } else { Msg::Rebased };
                    srv.writer.send_now(&reply).unwrap();
                }
            },
            |sess| {
                sess.set_busy_retry_scale(0.0);
                sess.rebase("sysdisk", "s1").unwrap();
            },
        );
    }
}
