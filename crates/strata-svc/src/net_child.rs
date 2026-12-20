//! Sandboxed network half (`strata-svc --net-child`) running over two pre-opened byte streams
//! (`ctl` for framed `WReq`/`WResp`, `data` for `strata_blockio::pipe::{WriteOp, ReadOp}`).
//!
//! Holds zero long-term Ed25519 private keys, zero restore tokens, and zero storage handles:
//! Option C client authentication delegates challenge signing back to the privileged parent via
//! `WResp::SignAuth` / `WReq::AuthSignature`.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use strata_blockio::pipe::{ReadOp, WriteOp};
use strata_proto::crypto::{Ed25519PublicKey, Role};
use strata_proto::hs::client_handshake;
use strata_proto::msg::{CommitMeta, ErrorCode, Msg, RestoreMode, SourceKind};
use strata_proto::session::{Compression, Session};

use crate::ipc::{BlockRestoreMode, HASH_CHUNK_MAX, WReq, WResp, recv_wreq, send_wresp};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
// Matches strata-netd's MAX_CLIENT_HASH_RANGE so every server RPC stays within bounds.
const MAX_HASH_RANGE_REQ: u32 = 4096;

fn msg_to_wresp(m: Msg) -> WResp {
    match m {
        Msg::Busy { retry_after_ms } => WResp::Busy { retry_after_ms },
        Msg::Error { code, message } => WResp::error(code, message),
        other => WResp::error(ErrorCode::Internal, format!("unexpected reply from server: {other:?}")),
    }
}

fn remote(r: strata_proto::Result<Msg>) -> anyhow::Result<Msg> {
    match r {
        Ok(m) => Ok(m),
        Err(strata_proto::Error::Remote { code, message }) => Ok(Msg::Error { code, message }),
        Err(e) => Err(e.into()),
    }
}

fn connect_tcp(server: &str) -> anyhow::Result<TcpStream> {
    let addrs: Vec<_> = server.to_socket_addrs().with_context(|| format!("resolving {server}"))?.collect();
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = Some(e),
        }
    }
    Err(last.map(anyhow::Error::from).unwrap_or_else(|| anyhow::anyhow!("{server} resolved to no address")))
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
) -> anyhow::Result<()> {
    let mut cur = start_index;
    let mut rem = count;
    while rem > 0 {
        let chunk = rem.min(MAX_HASH_RANGE_REQ);
        match remote(s.call(&Msg::HashRange {
            source: source.clone(),
            snapshot: snapshot.clone(),
            level,
            start_index: cur,
            count: chunk,
        }))? {
            Msg::HashRangeReply { hashes } => {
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
            other => {
                send_wresp(ctl, &msg_to_wresp(other))?;
                return Ok(());
            }
        }
    }
    send_wresp(ctl, &WResp::ListEnd)?;
    Ok(())
}

fn recover_write_err(s: &mut Session, err: strata_proto::Error) -> WResp {
    let broken = matches!(
        &err,
        strata_proto::Error::Io(ioe)
            if matches!(ioe.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::UnexpectedEof)
    );
    if broken && let Ok(m @ Msg::Error { .. }) = remote(s.reader.recv()) {
        return msg_to_wresp(m);
    }
    WResp::error(ErrorCode::Internal, format!("sending block data: {err}"))
}

struct BlockWriteShared<'a> {
    sess: &'a mut Session,
    pending_cp: Option<(u64, WResp)>,
    fatal_err: Option<WResp>,
    data_done: bool,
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
    let shared = Mutex::new(BlockWriteShared { sess: s, pending_cp: None, fatal_err: None, data_done: false });
    let cv = Condvar::new();

    std::thread::scope(|scope| {
        scope.spawn(|| {
            loop {
                match WriteOp::read_from(data) {
                    Ok(Some(WriteOp::Finish)) | Ok(None) => {
                        let mut st = shared.lock().expect("block write state lock");
                        if st.fatal_err.is_none()
                            && let Err(e) = st.sess.writer.flush()
                        {
                            st.fatal_err = Some(recover_write_err(st.sess, e));
                        }
                        st.data_done = true;
                        cv.notify_all();
                        break;
                    }
                    Err(e) => {
                        let mut st = shared.lock().expect("block write state lock");
                        if st.fatal_err.is_none() {
                            st.fatal_err = Some(WResp::error(ErrorCode::Internal, format!("block write pipe: {e}")));
                        }
                        st.data_done = true;
                        cv.notify_all();
                        break;
                    }
                    Ok(Some(op)) => {
                        let mut st = shared.lock().expect("block write state lock");
                        if st.fatal_err.is_some() {
                            // Drain remaining frames until `Finish` or EOF so parent never stalls on a full pipe.
                            continue;
                        }
                        match op {
                            WriteOp::Extent { offset, hashes, data: bytes } => {
                                if let Err(e) = st.sess.writer.send(&Msg::Extent { offset, data: bytes, hashes }) {
                                    st.fatal_err = Some(recover_write_err(st.sess, e));
                                    cv.notify_all();
                                }
                            }
                            WriteOp::Discard { offset, len } => {
                                if let Err(e) = st.sess.writer.send(&Msg::Discard { offset, len }) {
                                    st.fatal_err = Some(recover_write_err(st.sess, e));
                                    cv.notify_all();
                                }
                            }
                            WriteOp::Checkpoint { seq } => match remote(st.sess.call(&Msg::Checkpoint { seq })) {
                                Ok(Msg::CheckpointAck { seq: ack }) => {
                                    st.pending_cp = Some((seq, WResp::CheckpointAck { seq: ack }));
                                    cv.notify_all();
                                }
                                Ok(other) => {
                                    st.fatal_err = Some(msg_to_wresp(other));
                                    cv.notify_all();
                                }
                                Err(e) => {
                                    st.fatal_err =
                                        Some(WResp::error(ErrorCode::Internal, format!("checkpoint failed: {e:#}")));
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
            let Some(req) = recv_wreq(ctl)? else {
                // Parent vanished (crash): exit without `Msg::Abort` so server preserves `strata:in_progress`.
                return Ok(false);
            };
            match req {
                WReq::HashRange { source, snapshot, level, start_index, count } => {
                    let mut st = shared.lock().expect("block write state lock");
                    if let Some(err) = st.fatal_err.take() {
                        drop(st);
                        send_wresp(ctl, &err)?;
                        return Ok(false);
                    }
                    handle_hash_range(ctl, st.sess, source, snapshot, level, start_index, count)?;
                }
                WReq::BlockCheckpoint { seq } => {
                    let mut st = shared.lock().expect("block write state lock");
                    while st.pending_cp.is_none() && st.fatal_err.is_none() && !st.data_done {
                        st = cv.wait(st).expect("block write condvar");
                    }
                    if let Some(err) = st.fatal_err.take() {
                        drop(st);
                        send_wresp(ctl, &err)?;
                        return Ok(false);
                    }
                    let cp = st.pending_cp.take();
                    drop(st);
                    match cp {
                        Some((got_seq, resp)) if got_seq == seq => {
                            let ok = matches!(resp, WResp::CheckpointAck { .. });
                            send_wresp(ctl, &resp)?;
                            if !ok {
                                return Ok(false);
                            }
                        }
                        Some((got_seq, _)) => {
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
                    while !st.data_done && st.fatal_err.is_none() {
                        st = cv.wait(st).expect("block write condvar");
                    }
                    if let Some(err) = st.fatal_err.take() {
                        drop(st);
                        send_wresp(ctl, &err)?;
                        return Ok(false);
                    }
                    let res = remote(st.sess.call(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }))?;
                    drop(st);
                    match res {
                        Msg::Committed { snapshot } => {
                            send_wresp(ctl, &WResp::Committed { snapshot })?;
                            return Ok(true);
                        }
                        other => {
                            send_wresp(ctl, &msg_to_wresp(other))?;
                            return Ok(false);
                        }
                    }
                }
                WReq::Abort => {
                    {
                        let mut st = shared.lock().expect("block write state lock");
                        st.fatal_err.get_or_insert(WResp::Ok);
                        let _ = st.sess.writer.send_now(&Msg::Abort);
                    }
                    send_wresp(ctl, &WResp::Ok)?;
                    return Ok(false);
                }
                other => bail!("unexpected WReq during block backup: {other:?}"),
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
    let wire_mode = match mode {
        BlockRestoreMode::Full => RestoreMode::Full,
        BlockRestoreMode::Delta { from } => RestoreMode::Delta { from },
        BlockRestoreMode::Ranges { ranges } => RestoreMode::Ranges { ranges },
    };
    s.writer.send_now(&Msg::BeginRestore { source, snapshot, mode: wire_mode })?;
    match remote(s.reader.recv())? {
        Msg::BlockRestoreReady { size_bytes, block_size } => {
            send_wresp(ctl, &WResp::BlockRestoreReady { size_bytes, block_size })?;
            loop {
                match remote(s.reader.recv())? {
                    Msg::Extent { offset, data: bytes, hashes } => {
                        if let Err(e) = (ReadOp::Extent { offset, hashes, data: bytes }).write_to(data) {
                            let _ = send_wresp(
                                ctl,
                                &WResp::error(ErrorCode::Internal, format!("restore data pipe closed: {e}")),
                            );
                            return Ok(false);
                        }
                    }
                    Msg::Discard { offset, len } => {
                        if let Err(e) = (ReadOp::Discard { offset, len }).write_to(data) {
                            let _ = send_wresp(
                                ctl,
                                &WResp::error(ErrorCode::Internal, format!("restore data pipe closed: {e}")),
                            );
                            return Ok(false);
                        }
                    }
                    Msg::RestoreDone => {
                        ReadOp::Done.write_to(data)?;
                        data.flush()?;
                        send_wresp(ctl, &WResp::Restored)?;
                        return Ok(true);
                    }
                    other => {
                        // Terminate parent's `ReadOp` stream before sending `WResp::Error` on `ctl`
                        // because the long-lived `data` pipe stays open across requests.
                        let _ = ReadOp::Done.write_to(data);
                        let _ = data.flush();
                        send_wresp(ctl, &msg_to_wresp(other))?;
                        return Ok(false);
                    }
                }
            }
        }
        other => {
            send_wresp(ctl, &msg_to_wresp(other))?;
            Ok(true)
        }
    }
}

/// Runs the sandboxed network worker loop over `(ctl, data)` until `ctl` closes.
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
                    WReq::ListSources => match remote(s.call(&Msg::ListSources))? {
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
                    WReq::ListSnapshots { source } => match remote(s.call(&Msg::ListSnapshots { source }))? {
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
                        match remote(s.call(&Msg::BeginBackup {
                            source,
                            kind: SourceKind::Block,
                            raw: false,
                            geometry: Some(geometry),
                            base_gen,
                        }))? {
                            Msg::Ready { server_gen, in_progress, .. } => {
                                send_wresp(ctl, &WResp::BlockReady { server_gen, in_progress })?;
                            }
                            other => send_wresp(ctl, &msg_to_wresp(other))?,
                        }
                    }
                    WReq::DiscardResume => match remote(s.call(&Msg::DiscardResume))? {
                        Msg::Ready { server_gen, in_progress, .. } => {
                            send_wresp(ctl, &WResp::BlockReady { server_gen, in_progress })?;
                        }
                        other => send_wresp(ctl, &msg_to_wresp(other))?,
                    },
                    WReq::HashRange { source, snapshot, level, start_index, count } => {
                        handle_hash_range(ctl, s, source, snapshot, level, start_index, count)?;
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
                        match remote(s.call(&Msg::Commit { generation, meta: CommitMeta { interval_secs } }))? {
                            Msg::Committed { snapshot } => send_wresp(ctl, &WResp::Committed { snapshot })?,
                            other => {
                                sess = None;
                                send_wresp(ctl, &msg_to_wresp(other))?;
                            }
                        }
                    }
                    WReq::BeginBlockRestore { source, snapshot, mode } => {
                        let alive = handle_block_restore(ctl, data, s, source, snapshot, mode)?;
                        if !alive {
                            sess = None;
                        }
                    }
                    WReq::Rebase { source, snapshot } => match remote(s.call(&Msg::Rebase { source, snapshot }))? {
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
