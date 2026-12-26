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

fn msg_to_wresp(m: Msg) -> WResp {
    match m {
        Msg::Busy { retry_after_ms } => WResp::Busy { retry_after_ms },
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

fn call_server<C: Read + Write>(ctl: &mut C, s: &mut Session, msg: &Msg) -> anyhow::Result<Option<Msg>> {
    match s.call_or_recover(msg) {
        Ok(reply) => Ok(Some(reply)),
        Err(e) => {
            send_msg(ctl, &proto_err_wresp(e))?;
            Ok(None)
        }
    }
}

fn send_block_ready<C: Read + Write>(ctl: &mut C, reply: Msg) -> anyhow::Result<bool> {
    match reply {
        Msg::Ready { server_gen, head, in_progress, .. } => {
            let resp = WResp::BlockReady { server_gen, head_snapshot: head.map(|h| h.name), in_progress };
            match resp.encode() {
                Ok(buf) => {
                    write_local_frame(ctl, &buf)?;
                    Ok(true)
                }
                Err(e) => {
                    send_msg(ctl, &WResp::error(ErrorCode::Internal, format!("invalid Ready from server: {e}")))?;
                    Ok(false)
                }
            }
        }
        other => {
            send_msg(ctl, &msg_to_wresp(other))?;
            Ok(true)
        }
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

fn forward_hash_range<C: Read + Write>(
    ctl: &mut C,
    s: &mut Session,
    start_index: u64,
    count: u32,
    mut build_msg: impl FnMut(u64, u32) -> Msg,
) -> anyhow::Result<bool> {
    let mut cur = start_index;
    let mut rem = count;
    // Always forward `count == 0` probes so async server write errors surface via `recover_pipe_err`.
    let mut first = true;
    while first || rem > 0 {
        first = false;
        let chunk = rem.min(MAX_CLIENT_HASH_RANGE);
        let msg = build_msg(cur, chunk);
        let Some(reply) = call_server(ctl, s, &msg)? else {
            return Ok(false);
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
                    return Ok(false);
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
                send_msg(ctl, &msg_to_wresp(other))?;
                return Ok(false);
            }
        }
    }
    send_msg(ctl, &WResp::ListEnd)?;
    Ok(true)
}

fn handle_hash_range<C: Read + Write>(
    ctl: &mut C,
    s: &mut Session,
    source: Option<String>,
    snapshot: Option<String>,
    level: u8,
    start_index: u64,
    count: u32,
) -> anyhow::Result<bool> {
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
) -> anyhow::Result<bool> {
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
    s: &mut Session,
    part: String,
    geometry: BlockGeometry,
) -> anyhow::Result<bool> {
    match call_server(ctl, s, &Msg::SelectPartition { part, geometry })? {
        Some(Msg::PartitionReady { in_progress }) => {
            send_msg(ctl, &WResp::PartitionReady { in_progress })?;
            Ok(true)
        }
        Some(other) => {
            send_msg(ctl, &msg_to_wresp(other))?;
            Ok(true)
        }
        None => Ok(false),
    }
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
                                    st.set_fatal(msg_to_wresp(other));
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
                            Ok(true) => {}
                            Ok(false) => {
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
                                send_msg(ctl, &msg_to_wresp(other))?;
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
    let Some(reply) = call_server(ctl, s, begin_msg)? else {
        return Ok(false);
    };
    match reply {
        Msg::BlockRestoreReady { size_bytes, block_size } => {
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
                    let _ = send_msg(ctl, &WResp::error(ErrorCode::Internal, format!("restore data pipe closed: {e}")));
                    Ok(false)
                }
                Ok(RestoreStreamOutcome::Unexpected(other)) => {
                    // Terminate parent's `ReadOp` stream before sending `WResp::Error` on `ctl`
                    // because the long-lived `data` pipe stays open across requests.
                    let _ = ReadOp::Done.write_to(data);
                    let _ = data.flush();
                    send_msg(ctl, &msg_to_wresp(other))?;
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
        other => {
            send_msg(ctl, &msg_to_wresp(other))?;
            Ok(true)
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
                let Some(s) = sess.as_mut() else {
                    send_msg(ctl, &WResp::error(ErrorCode::Internal, "network session already closed"))?;
                    break;
                };
                match other {
                    WReq::Init { .. } | WReq::AuthSignature { .. } => unreachable!(),
                    WReq::ListSources => match call_server(ctl, s, &Msg::ListSources)? {
                        Some(Msg::Sources(v)) => {
                            if v.len() > MAX_LIST_SOURCES {
                                send_msg(
                                    ctl,
                                    &WResp::error(
                                        ErrorCode::Internal,
                                        format!("server returned {} sources (max {MAX_LIST_SOURCES})", v.len()),
                                    ),
                                )?;
                                sess = None;
                            } else {
                                for i in v {
                                    send_msg(ctl, &WResp::Source(i))?;
                                }
                                send_msg(ctl, &WResp::ListEnd)?;
                            }
                        }
                        Some(other) => send_msg(ctl, &msg_to_wresp(other))?,
                        None => sess = None,
                    },
                    WReq::ListSnapshots { source } => match call_server(ctl, s, &Msg::ListSnapshots { source })? {
                        Some(Msg::Snapshots(v)) => {
                            if v.len() > MAX_LIST_SNAPSHOTS {
                                send_msg(
                                    ctl,
                                    &WResp::error(
                                        ErrorCode::Internal,
                                        format!("server returned {} snapshots (max {MAX_LIST_SNAPSHOTS})", v.len()),
                                    ),
                                )?;
                                sess = None;
                            } else {
                                for i in v {
                                    send_msg(ctl, &WResp::Snapshot(i))?;
                                }
                                send_msg(ctl, &WResp::ListEnd)?;
                            }
                        }
                        Some(other) => send_msg(ctl, &msg_to_wresp(other))?,
                        None => sess = None,
                    },
                    WReq::BeginBlockBackup { source, geometry, base_gen } => {
                        layout_buf = None;
                        s.writer.set_compression(compression);
                        let msg = Msg::BeginBackup {
                            source,
                            kind: SourceKind::Block,
                            raw: false,
                            geometry: Some(geometry),
                            base_gen,
                        };
                        match call_server(ctl, s, &msg)? {
                            Some(reply) => {
                                if !send_block_ready(ctl, reply)? {
                                    sess = None;
                                }
                            }
                            None => sess = None,
                        }
                    }
                    WReq::BeginDiskBackup { source, base_gen } => {
                        layout_buf = None;
                        s.writer.set_compression(compression);
                        let msg =
                            Msg::BeginBackup { source, kind: SourceKind::Disk, raw: false, geometry: None, base_gen };
                        match call_server(ctl, s, &msg)? {
                            Some(reply) => {
                                if !send_block_ready(ctl, reply)? {
                                    sess = None;
                                }
                            }
                            None => sess = None,
                        }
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
                                match call_server(ctl, s, &Msg::PutDiskLayout { layout })? {
                                    Some(Msg::DiskLayoutAck) => send_msg(ctl, &WResp::Ok)?,
                                    Some(other) => send_msg(ctl, &msg_to_wresp(other))?,
                                    None => sess = None,
                                }
                            }
                        }
                    }
                    WReq::SelectPartition { part, geometry } => {
                        layout_buf = None;
                        if !handle_select_partition(ctl, s, part, geometry)? {
                            sess = None;
                        }
                    }
                    WReq::HashRange { source, snapshot, level, start_index, count } => {
                        if !handle_hash_range(ctl, s, source, snapshot, level, start_index, count)? {
                            sess = None;
                        }
                    }
                    WReq::HashPartitionRange { source, snapshot, part, level, start_index, count } => {
                        if !handle_hash_partition_range(ctl, s, source, snapshot, part, level, start_index, count)? {
                            sess = None;
                        }
                    }
                    WReq::GetDiskLayout { source, snapshot } => {
                        match call_server(ctl, s, &Msg::GetDiskLayout { source, snapshot })? {
                            Some(Msg::DiskLayout { layout }) => {
                                if layout.len() > MAX_LAYOUT_BYTES {
                                    send_msg(
                                        ctl,
                                        &WResp::error(
                                            ErrorCode::Internal,
                                            format!("server disk layout exceeds {MAX_LAYOUT_BYTES} bytes"),
                                        ),
                                    )?;
                                    sess = None;
                                } else {
                                    for piece in layout.chunks(LAYOUT_IPC_CHUNK) {
                                        send_msg(ctl, &WResp::DiskLayoutChunk { data: piece.to_vec() })?;
                                    }
                                    send_msg(ctl, &WResp::ListEnd)?;
                                }
                            }
                            Some(other) => send_msg(ctl, &msg_to_wresp(other))?,
                            None => sess = None,
                        }
                    }
                    WReq::StartBlockWrite => {
                        send_msg(ctl, &WResp::Ok)?;
                        match serve_block_write(ctl, data, cancel_data, s)? {
                            BlockWriteExit::Committed => {}
                            BlockWriteExit::SelectPartition { part, geometry } => {
                                if !handle_select_partition(ctl, s, part, geometry)? {
                                    sess = None;
                                }
                            }
                            BlockWriteExit::Closed => sess = None,
                        }
                    }
                    WReq::BlockCheckpoint { .. } => {
                        send_msg(ctl, &WResp::error(ErrorCode::BadRequest, "BlockCheckpoint without StartBlockWrite"))?;
                    }
                    WReq::BlockCommit { generation, interval_secs } => {
                        layout_buf = None;
                        match call_server(ctl, s, &Msg::Commit { generation, meta: CommitMeta { interval_secs } })? {
                            Some(Msg::Committed { snapshot }) => send_msg(ctl, &WResp::Committed { snapshot })?,
                            Some(other) => {
                                sess = None;
                                send_msg(ctl, &msg_to_wresp(other))?;
                            }
                            None => sess = None,
                        }
                    }
                    WReq::BeginBlockRestore { source, snapshot, mode } => {
                        let Some(d) = data.as_mut() else {
                            send_msg(ctl, &WResp::error(ErrorCode::Internal, "restore data pipe already closed"))?;
                            sess = None;
                            continue;
                        };
                        if !handle_restore_stream(ctl, d, s, &Msg::BeginRestore { source, snapshot, mode })? {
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
                            s,
                            &Msg::BeginPartitionRestore { source, snapshot, part, mode },
                        )? {
                            sess = None;
                        }
                    }
                    WReq::Rebase { source, snapshot } => {
                        match call_server(ctl, s, &Msg::Rebase { source, snapshot })? {
                            Some(Msg::Rebased) => send_msg(ctl, &WResp::Ok)?,
                            Some(other) => send_msg(ctl, &msg_to_wresp(other))?,
                            None => sess = None,
                        }
                    }
                    WReq::Abort => {
                        layout_buf = None;
                        let resp = abort_wresp(s.abort_and_wait(ABORT_WAIT_TIMEOUT));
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

#[cfg(windows)]
pub fn run_net_child_handles(ctl_raw: usize, data_raw: usize) -> anyhow::Result<()> {
    anyhow::ensure!(ctl_raw != data_raw, "--ctl-handle and --data-handle must be distinct handles");
    // SAFETY: `strata-svc` spawns `--net-child` with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` passing
    // two distinct, valid, inherited named-pipe handles owned exclusively by this child process,
    // and `adopt_inherited_handle` verifies `GetFileType(h) == FILE_TYPE_PIPE` before taking ownership.
    let ctl = unsafe { crate::win::pipe::PipeEnd::adopt_inherited_handle(ctl_raw) }.context("adopting --ctl-handle")?;
    let data_cancel = Arc::new(AtomicBool::new(false));
    // SAFETY: Same inherited-handle contract as `ctl_raw`, verified distinct above.
    let data = unsafe { crate::win::pipe::PipeEnd::adopt_inherited_handle(data_raw) }
        .context("adopting --data-handle")?
        .with_cancel(Arc::clone(&data_cancel));
    run_net_child_owned(ctl, data, Some(data_cancel))
}
