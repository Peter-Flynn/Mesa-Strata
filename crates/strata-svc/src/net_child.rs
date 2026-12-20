//! Sandboxed network half (`strata-svc --net-child`) running over two pre-opened byte streams
//! (`ctl` for framed `WReq`/`WResp`, `data` for `strata_blockio::pipe::{WriteOp, ReadOp}`).
//!
//! Holds zero long-term Ed25519 private keys, zero restore tokens, and zero storage handles:
//! Option C client authentication delegates challenge signing back to the privileged parent via
//! `WResp::SignAuth` / `WReq::AuthSignature`.

use std::io::{Read, Write};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

#[cfg(windows)]
use anyhow::Context;
use strata_blockio::pipe::{ReadOp, WriteOp};
use strata_proto::crypto::{Ed25519PublicKey, Role};
use strata_proto::hs::{client_handshake, connect_tcp};
use strata_proto::local::MAX_CLIENT_HASH_RANGE;
use strata_proto::msg::{CommitMeta, ErrorCode, Msg, SourceKind};
use strata_proto::session::{Compression, RestoreChunk, RestoreStreamOutcome, Session};

use crate::ipc::{BlockRestoreMode, HASH_CHUNK_MAX, WReq, WResp, recv_wreq, send_wresp};

const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

fn msg_to_wresp(m: Msg) -> WResp {
    match m {
        Msg::Busy { retry_after_ms } => WResp::Busy { retry_after_ms },
        Msg::Error { code, message } => WResp::error(code, message),
        other => WResp::error(ErrorCode::Internal, format!("unexpected reply from server: {other:?}")),
    }
}

fn write_err_wresp(s: &mut Session, err: strata_proto::Error) -> WResp {
    let (code, message) = s.recover_write_err(err);
    WResp::error(code, message)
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

    client_handshake(tcp, server_pubkey, client, compression, threads, Some(IDLE_TIMEOUT), |tls_ekm, nonce| {
        send_wresp(ctl, &WResp::SignAuth { tls_ekm: tls_ekm.clone(), nonce: *nonce })
            .map_err(|e| strata_proto::Error::Protocol(format!("sending SignAuth: {e:#}")))?;
        let Some(req) =
            recv_wreq(ctl).map_err(|e| strata_proto::Error::Protocol(format!("reading AuthSignature: {e:#}")))?
        else {
            return Err(strata_proto::Error::Protocol("parent closed ctl pipe during auth signing".into()));
        };
        match req {
            WReq::AuthSignature { pubkey, sig } => Ok((pubkey, sig)),
            other => Err(strata_proto::Error::Protocol(format!("expected AuthSignature, got {other:?}"))),
        }
    })
    .map_err(|e| {
        let code = match &e {
            strata_proto::Error::Rejected(_) => ErrorCode::Forbidden,
            strata_proto::Error::Remote { code, .. } => *code,
            _ => ErrorCode::Internal,
        };
        (code, format!("handshake with {server}: {e:#}"))
    })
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
    let mut cur = start_index;
    let mut rem = count;
    while rem > 0 {
        let chunk = rem.min(MAX_CLIENT_HASH_RANGE);
        match s.call_raw(&Msg::HashRange {
            source: source.clone(),
            snapshot: snapshot.clone(),
            level,
            start_index: cur,
            count: chunk,
        }) {
            Ok(Msg::HashRangeReply { hashes }) => {
                let got = hashes.len() as u32;
                for piece in hashes.chunks(HASH_CHUNK_MAX) {
                    send_wresp(ctl, &WResp::HashChunk { hashes: piece.to_vec() })?;
                }
                cur = cur.saturating_add(u64::from(got));
                rem = rem.saturating_sub(got);
                if got < chunk {
                    break;
                }
            }
            Ok(other) => {
                send_wresp(ctl, &msg_to_wresp(other))?;
                return Ok(false);
            }
            Err(e) => {
                send_wresp(ctl, &write_err_wresp(s, e))?;
                return Ok(false);
            }
        }
    }
    send_wresp(ctl, &WResp::ListEnd)?;
    Ok(true)
}

struct BlockWriteShared<'a> {
    sess: &'a mut Session,
    pending_cp: Option<(u64, WResp)>,
    fatal_err: Option<WResp>,
    // Sticky once set: survives `fatal_err.take()` so the data-reader thread continues draining
    // remaining `WriteOp`s without touching `sess` until the parent sends `WriteOp::Finish`.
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

/// Bridges `WriteOp`s arriving on `data` concurrently with `WReq`s on `ctl` (`HashRange`,
/// `BlockCheckpoint`, `BlockCommit`, `Abort`) using a scoped data-reader thread so a full
/// 1 MiB data pipe can never deadlock against control RPCs on either Windows or Unix.
///
/// Returns `Ok(true)` if the TLS session remains healthy after `BlockCommit`, or `Ok(false)`
/// if the session was aborted, errored, or the parent disconnected.
fn serve_block_write<C, D>(ctl: &mut C, data: &mut D, s: &mut Session) -> anyhow::Result<bool>
where
    C: Read + Write,
    D: Read + Write + Send,
{
    let shared =
        Mutex::new(BlockWriteShared { sess: s, pending_cp: None, fatal_err: None, failed: false, data_done: false });
    let cv = Condvar::new();

    std::thread::scope(|scope| {
        scope.spawn(|| {
            loop {
                match WriteOp::read_from(data) {
                    Ok(Some(WriteOp::Finish)) | Ok(None) => {
                        let mut st = shared.lock().expect("block write state lock");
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
                    Err(e) => {
                        let mut st = shared.lock().expect("block write state lock");
                        st.set_fatal(WResp::error(ErrorCode::Internal, format!("block write pipe: {e}")));
                        st.data_done = true;
                        cv.notify_all();
                        break;
                    }
                    Ok(Some(op)) => {
                        let mut st = shared.lock().expect("block write state lock");
                        if st.failed {
                            // Drain remaining frames until `Finish` or EOF so parent never stalls on a full pipe.
                            continue;
                        }
                        match op {
                            WriteOp::Extent { offset, hashes, data: bytes } => {
                                if let Err(e) = st.sess.writer.send(&Msg::Extent { offset, data: bytes, hashes }) {
                                    let err = write_err_wresp(st.sess, e);
                                    st.set_fatal(err);
                                    cv.notify_all();
                                }
                            }
                            WriteOp::Discard { offset, len } => {
                                if let Err(e) = st.sess.writer.send(&Msg::Discard { offset, len }) {
                                    let err = write_err_wresp(st.sess, e);
                                    st.set_fatal(err);
                                    cv.notify_all();
                                }
                            }
                            WriteOp::Checkpoint { seq } => match st.sess.call_raw(&Msg::Checkpoint { seq }) {
                                Ok(Msg::CheckpointAck { seq: ack }) => {
                                    st.pending_cp = Some((seq, WResp::CheckpointAck { seq: ack }));
                                    cv.notify_all();
                                }
                                Ok(other) => {
                                    st.set_fatal(msg_to_wresp(other));
                                    cv.notify_all();
                                }
                                Err(e) => {
                                    let err = write_err_wresp(st.sess, e);
                                    st.set_fatal(err);
                                    cv.notify_all();
                                }
                            },
                            WriteOp::Finish => unreachable!(),
                        }
                    }
                }
            }
        });

        loop {
            let req = match recv_wreq(ctl) {
                Ok(Some(req)) => req,
                Ok(None) => {
                    // Parent vanished (crash): exit without `Msg::Abort` so server preserves `strata:in_progress`.
                    shared.lock().expect("block write state lock").failed = true;
                    return Ok(false);
                }
                Err(e) => {
                    shared.lock().expect("block write state lock").failed = true;
                    return Err(e);
                }
            };
            match req {
                WReq::HashRange { source, snapshot, level, start_index, count } => {
                    let mut st = shared.lock().expect("block write state lock");
                    if st.failed {
                        let err = st.take_fatal();
                        drop(st);
                        send_wresp(ctl, &err)?;
                        return Ok(false);
                    }
                    match handle_hash_range(ctl, st.sess, source, snapshot, level, start_index, count) {
                        Ok(true) => {}
                        Ok(false) => {
                            st.failed = true;
                            return Ok(false);
                        }
                        Err(e) => {
                            st.failed = true;
                            return Err(e);
                        }
                    }
                }
                WReq::BlockCheckpoint { seq } => {
                    let mut st = shared.lock().expect("block write state lock");
                    while st.pending_cp.is_none() && !st.failed && !st.data_done {
                        st = cv.wait(st).expect("block write condvar");
                    }
                    if st.failed {
                        let err = st.take_fatal();
                        drop(st);
                        send_wresp(ctl, &err)?;
                        return Ok(false);
                    }
                    let cp = st.pending_cp.take();
                    match cp {
                        Some((got_seq, resp)) if got_seq == seq => {
                            let ok = matches!(resp, WResp::CheckpointAck { .. });
                            if !ok {
                                st.failed = true;
                            }
                            drop(st);
                            send_wresp(ctl, &resp)?;
                            if !ok {
                                return Ok(false);
                            }
                        }
                        Some((got_seq, _)) => {
                            st.failed = true;
                            drop(st);
                            send_wresp(
                                ctl,
                                &WResp::error(
                                    ErrorCode::Validation,
                                    format!("checkpoint sequence mismatch: expected {seq}, got {got_seq}"),
                                ),
                            )?;
                            return Ok(false);
                        }
                        None => {
                            st.failed = true;
                            drop(st);
                            send_wresp(
                                ctl,
                                &WResp::error(ErrorCode::Internal, "block write pipe closed before checkpoint"),
                            )?;
                            return Ok(false);
                        }
                    }
                }
                WReq::BlockCommit { generation, interval_secs } => {
                    let mut st = shared.lock().expect("block write state lock");
                    while !st.data_done && !st.failed {
                        st = cv.wait(st).expect("block write condvar");
                    }
                    if st.failed {
                        let err = st.take_fatal();
                        drop(st);
                        send_wresp(ctl, &err)?;
                        return Ok(false);
                    }
                    match st.sess.call_raw(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }) {
                        Ok(Msg::Committed { snapshot }) => {
                            drop(st);
                            send_wresp(ctl, &WResp::Committed { snapshot })?;
                            return Ok(true);
                        }
                        Ok(other) => {
                            st.failed = true;
                            drop(st);
                            send_wresp(ctl, &msg_to_wresp(other))?;
                            return Ok(false);
                        }
                        Err(e) => {
                            let err = write_err_wresp(st.sess, e);
                            st.failed = true;
                            drop(st);
                            let _ = send_wresp(ctl, &err);
                            return Ok(false);
                        }
                    }
                }
                WReq::Abort => {
                    {
                        let mut st = shared.lock().expect("block write state lock");
                        st.failed = true;
                        let _ = st.sess.writer.send_now(&Msg::Abort);
                    }
                    send_wresp(ctl, &WResp::Ok)?;
                    return Ok(false);
                }
                other => {
                    shared.lock().expect("block write state lock").failed = true;
                    send_wresp(
                        ctl,
                        &WResp::error(ErrorCode::Internal, format!("unexpected WReq during block backup: {other:?}")),
                    )?;
                    return Ok(false);
                }
            }
        }
    })
}

fn handle_block_restore<C: Read + Write, D: Read + Write>(
    ctl: &mut C,
    data: &mut D,
    s: &mut Session,
    source: String,
    snapshot: String,
    mode: BlockRestoreMode,
) -> anyhow::Result<bool> {
    s.writer.send_now(&Msg::BeginRestore { source, snapshot, mode: mode.into() })?;
    match s.reader.recv()? {
        Msg::BlockRestoreReady { size_bytes, block_size } => {
            send_wresp(ctl, &WResp::BlockRestoreReady { size_bytes, block_size })?;
            match s.forward_restore_stream(|chunk| match chunk {
                RestoreChunk::Extent { offset, data: bytes, hashes } => {
                    (ReadOp::Extent { offset, hashes, data: bytes }).write_to(data)
                }
                RestoreChunk::Discard { offset, len } => (ReadOp::Discard { offset, len }).write_to(data),
            })? {
                RestoreStreamOutcome::Done => {
                    ReadOp::Done.write_to(data)?;
                    data.flush()?;
                    send_wresp(ctl, &WResp::Restored)?;
                    Ok(true)
                }
                RestoreStreamOutcome::SinkError(e) => {
                    let _ =
                        send_wresp(ctl, &WResp::error(ErrorCode::Internal, format!("restore data pipe closed: {e}")));
                    Ok(false)
                }
                RestoreStreamOutcome::Unexpected(other) => {
                    // Terminate parent's `ReadOp` stream before sending `WResp::Error` on `ctl`
                    // because the long-lived `data` pipe stays open across requests.
                    let _ = ReadOp::Done.write_to(data);
                    let _ = data.flush();
                    send_wresp(ctl, &msg_to_wresp(other))?;
                    Ok(false)
                }
            }
        }
        other => {
            send_wresp(ctl, &msg_to_wresp(other))?;
            Ok(true)
        }
    }
}

pub fn run_net_child<C, D>(ctl: &mut C, data: &mut D) -> anyhow::Result<()>
where
    C: Read + Write,
    D: Read + Write + Send,
{
    let Some(first) = recv_wreq(ctl)? else {
        return Ok(());
    };
    let WReq::Init { server, server_pubkey, client, compression } = first else {
        send_wresp(ctl, &WResp::error(ErrorCode::BadRequest, "first WReq must be Init"))?;
        return Ok(());
    };

    let mut sess = match connect_and_auth(ctl, &server, Ed25519PublicKey(server_pubkey), &client, compression) {
        Ok((s, role)) => {
            send_wresp(ctl, &WResp::AuthOk { role })?;
            Some(s)
        }
        Err((code, msg)) => {
            let _ = send_wresp(ctl, &WResp::error(code, msg));
            return Ok(());
        }
    };

    while let Some(req) = recv_wreq(ctl)? {
        match req {
            WReq::Init { .. } | WReq::AuthSignature { .. } => {
                send_wresp(ctl, &WResp::error(ErrorCode::BadRequest, "unexpected handshake request after auth"))?;
                break;
            }
            other => {
                let Some(s) = sess.as_mut() else {
                    send_wresp(ctl, &WResp::error(ErrorCode::Internal, "network session already closed"))?;
                    break;
                };
                match other {
                    WReq::Init { .. } | WReq::AuthSignature { .. } => unreachable!(),
                    WReq::ListSources => match s.call_raw(&Msg::ListSources)? {
                        Msg::Sources(v) => {
                            for i in v {
                                send_wresp(
                                    ctl,
                                    &WResp::Source {
                                        name: i.name,
                                        kind: i.kind,
                                        snapshots: i.snapshots,
                                        newest: i.newest,
                                    },
                                )?;
                            }
                            send_wresp(ctl, &WResp::ListEnd)?;
                        }
                        other => send_wresp(ctl, &msg_to_wresp(other))?,
                    },
                    WReq::ListSnapshots { source } => match s.call_raw(&Msg::ListSnapshots { source })? {
                        Msg::Snapshots(v) => {
                            for i in v {
                                send_wresp(ctl, &WResp::Snapshot(i))?;
                            }
                            send_wresp(ctl, &WResp::ListEnd)?;
                        }
                        other => send_wresp(ctl, &msg_to_wresp(other))?,
                    },
                    WReq::BeginBlockBackup { source, geometry, base_gen } => {
                        s.writer.set_compression(compression);
                        match s.call_raw(&Msg::BeginBackup {
                            source,
                            kind: SourceKind::Block,
                            raw: false,
                            geometry: Some(geometry),
                            base_gen,
                        })? {
                            Msg::Ready { server_gen, head, in_progress, .. } => {
                                send_wresp(
                                    ctl,
                                    &WResp::BlockReady { server_gen, head_snapshot: head.map(|h| h.name), in_progress },
                                )?;
                            }
                            other => send_wresp(ctl, &msg_to_wresp(other))?,
                        }
                    }
                    WReq::DiscardResume => match s.call_raw(&Msg::DiscardResume)? {
                        Msg::Ready { server_gen, head, in_progress, .. } => {
                            send_wresp(
                                ctl,
                                &WResp::BlockReady { server_gen, head_snapshot: head.map(|h| h.name), in_progress },
                            )?;
                        }
                        other => send_wresp(ctl, &msg_to_wresp(other))?,
                    },
                    WReq::HashRange { source, snapshot, level, start_index, count } => {
                        if !handle_hash_range(ctl, s, source, snapshot, level, start_index, count)? {
                            sess = None;
                        }
                    }
                    WReq::StartBlockWrite => {
                        send_wresp(ctl, &WResp::Ok)?;
                        let alive = serve_block_write(ctl, data, s)?;
                        if !alive {
                            sess = None;
                        }
                    }
                    WReq::BlockCheckpoint { .. } => {
                        send_wresp(
                            ctl,
                            &WResp::error(ErrorCode::BadRequest, "BlockCheckpoint without StartBlockWrite"),
                        )?;
                    }
                    WReq::BlockCommit { generation, interval_secs } => {
                        match s.call_raw(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }) {
                            Ok(Msg::Committed { snapshot }) => send_wresp(ctl, &WResp::Committed { snapshot })?,
                            Ok(other) => {
                                sess = None;
                                send_wresp(ctl, &msg_to_wresp(other))?;
                            }
                            Err(e) => {
                                let err = write_err_wresp(s, e);
                                sess = None;
                                send_wresp(ctl, &err)?;
                            }
                        }
                    }
                    WReq::BeginBlockRestore { source, snapshot, mode } => {
                        let alive = handle_block_restore(ctl, data, s, source, snapshot, mode)?;
                        if !alive {
                            sess = None;
                        }
                    }
                    WReq::Rebase { source, snapshot } => match s.call_raw(&Msg::Rebase { source, snapshot })? {
                        Msg::Rebased => send_wresp(ctl, &WResp::Ok)?,
                        other => send_wresp(ctl, &msg_to_wresp(other))?,
                    },
                    WReq::Abort => {
                        let _ = s.writer.send_now(&Msg::Abort);
                        sess = None;
                        send_wresp(ctl, &WResp::Ok)?;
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
    let mut ctl = crate::win::pipe::PipeEnd::adopt_inherited_handle(ctl_raw).context("adopting --ctl-handle")?;
    let mut data = crate::win::pipe::PipeEnd::adopt_inherited_handle(data_raw).context("adopting --data-handle")?;
    run_net_child(&mut ctl, &mut data)
}
