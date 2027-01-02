//! strata-netd: front-door rate-limiting TCP acceptor and isolated per-connection `--worker`.
//!
//! The parent acceptor enforces bounded LRU per-IP (`/32` v4, `/64` v6) token buckets and
//! global pre-auth caps, opens one Unix connection to `zfsd.sock` per accepted TCP connection,
//! and spawns `strata-netd --worker` inheriting only the accepted TCP fd and that single
//! pre-connected `zfsd` IPC fd. Workers hold no ZFS rights, no long-term keys, and cannot
//! open new `zfsd.sock` connections.

pub mod limit;
mod sandbox;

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
use rustix::event::{PollFd, PollFlags, Timespec};
use strata_blockio::hash::{
    MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES, MAX_HASH_RANGE, MAX_RESTORE_RANGES,
    validate_block_geometry,
};
use strata_blockio::pipe::{MAX_EXTENT_HASHES, ReadOp, WriteOp};
use strata_proto::crypto::Ed25519PublicKey;
use strata_proto::fault;
use strata_proto::hs::server_handshake;
use strata_proto::local::{ConnSemaphore, LocalSock, MAX_CLIENT_HASH_RANGE};
use strata_proto::msg::{ErrorCode, HeadRef, MAX_LAYOUT_BYTES, Msg, RestoreMode, SourceKind, ZFS_CHUNK};
use strata_proto::names::valid_name;
use strata_proto::session::{Compression, DEFAULT_IDLE_TIMEOUT, Session};
use strata_proto::zipc::{BLOCK_RANGES_MAX, LAYOUT_IPC_CHUNK, SNAP_MAX, ZReq, ZResp};

use crate::limit::{PreAuthPermit, RateLimiter};

const _: () = assert!(MAX_HASH_RANGE == MAX_CLIENT_HASH_RANGE);
const _: () = assert!(MAX_RESTORE_RANGES == BLOCK_RANGES_MAX);

// Matches strata-zfsd's MAX_PREAUTH_IPC_CONNS (64) + MAX_AUTH_IPC_CONNS (128).
const MAX_TOTAL_WORKERS: usize = crate::limit::MAX_GLOBAL_PREAUTH + 128;
const MAX_CONSECUTIVE_BAD_REQUESTS: u32 = 16;

const COMPRESS_THREADS: usize = 2;
/// Forwarded-byte count at which the `netd.receive.midstream` fault point fires.
const MIDSTREAM: u64 = 1 << 20;
const HASH_RANGE_IPC_CHUNK: u32 = strata_proto::zipc::HASH_CHUNK_MAX as u32;
const MAX_CLIENT_BLOCK_RANGES: usize = 4096;

pub fn init_logging() {
    let mut b = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    if matches!(std::env::var("RUST_LOG"), Ok(v) if v.trim().is_empty()) {
        b.parse_filters("info");
    }
    b.format_timestamp(None).init();
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionFlow {
    Continue,
    Close(&'static str),
}

struct ZfsdActivity {
    last_rpc: Instant,
    consecutive_bad_requests: u32,
}

struct Zfsd {
    sock: Mutex<LocalSock>,
    activity: Mutex<ZfsdActivity>,
    idle_timeout: Duration,
}

impl Zfsd {
    fn new(sock: LocalSock, idle_timeout: Duration) -> Self {
        Self {
            sock: Mutex::new(sock),
            activity: Mutex::new(ZfsdActivity { last_rpc: Instant::now(), consecutive_bad_requests: 0 }),
            idle_timeout,
        }
    }

    fn is_closed(&self) -> bool {
        const ZERO_TS: Timespec = Timespec { tv_sec: 0, tv_nsec: 0 };
        let sock = self.sock.lock().unwrap();
        let mut fds = [PollFd::new(&*sock, PollFlags::IN)];
        loop {
            match rustix::event::poll(&mut fds, Some(&ZERO_TS)) {
                Ok(_) => return fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL),
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return true,
            }
        }
    }

    fn note_stream_activity(&self) {
        self.activity.lock().unwrap().last_rpc = Instant::now();
    }

    fn note_rpc(&self) {
        let mut act = self.activity.lock().unwrap();
        act.last_rpc = Instant::now();
        act.consecutive_bad_requests = 0;
    }

    fn record_local_bad_request(&self) -> SessionFlow {
        let closed = self.is_closed();
        let mut act = self.activity.lock().unwrap();
        act.consecutive_bad_requests = act.consecutive_bad_requests.saturating_add(1);
        if closed {
            SessionFlow::Close("zfsd connection closed")
        } else if act.last_rpc.elapsed() >= self.idle_timeout {
            SessionFlow::Close("zfsd RPC idle timeout exceeded")
        } else if act.consecutive_bad_requests >= MAX_CONSECUTIVE_BAD_REQUESTS {
            SessionFlow::Close("consecutive bad request limit exceeded")
        } else {
            SessionFlow::Continue
        }
    }

    fn call_fd(&self, req: &ZReq, fd: Option<&OwnedFd>) -> anyhow::Result<(ZResp, Option<OwnedFd>)> {
        self.note_stream_activity();
        let res = {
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
            (resp, fds.pop())
        };
        // Refresh after completion so a long-running zfsd RPC never trips the idle check on
        // a single subsequent local bad request.
        self.note_rpc();
        Ok(res)
    }

    fn call(&self, req: &ZReq) -> anyhow::Result<ZResp> {
        let (resp, fd) = self.call_fd(req, None)?;
        if fd.is_some() {
            bail!("unexpected descriptor from zfsd");
        }
        Ok(resp)
    }

    fn list(&self, req: &ZReq) -> anyhow::Result<Result<Vec<ZResp>, Msg>> {
        self.note_stream_activity();
        let res = {
            let sock = self.sock.lock().unwrap();
            let msg = req.encode()?;
            sock.send(&msg, &[])?;
            let mut out = Vec::new();
            loop {
                let r = sock.recv()?.context("zfsd closed the connection")?;
                let resp = ZResp::decode(&r.msg)?;
                match resp {
                    ZResp::ListEnd => break Ok(out),
                    ZResp::Error { code, message } => break Err(Msg::Error { code, message }),
                    ZResp::Source(_) | ZResp::Snapshot(_) => out.push(resp),
                    other => bail!("unexpected zfsd reply in a list: {other:?}"),
                }
            }
        };
        self.note_rpc();
        Ok(res)
    }

    fn get_disk_layout(&self, source: String, snapshot: String) -> anyhow::Result<Result<Vec<u8>, Msg>> {
        self.note_stream_activity();
        let res = {
            let sock = self.sock.lock().unwrap();
            let msg = ZReq::GetDiskLayout { source, snapshot }.encode()?;
            sock.send(&msg, &[])?;
            let mut out = Vec::new();
            loop {
                let r = sock.recv()?.context("zfsd closed the connection")?;
                let resp = ZResp::decode(&r.msg)?;
                match resp {
                    ZResp::ListEnd => break Ok(out),
                    ZResp::Error { code, message } => break Err(Msg::Error { code, message }),
                    ZResp::DiskLayoutChunk { data } => {
                        if out.len().saturating_add(data.len()) > MAX_LAYOUT_BYTES {
                            bail!("zfsd disk layout exceeded {MAX_LAYOUT_BYTES} bytes");
                        }
                        out.extend_from_slice(&data);
                    }
                    other => bail!("unexpected zfsd reply to GetDiskLayout: {other:?}"),
                }
            }
        };
        self.note_rpc();
        Ok(res)
    }
}

fn valid_snap_arg(s: &str) -> bool {
    !s.is_empty() && s.len() <= SNAP_MAX && !s.contains('\0')
}

struct Receiving {
    pipe: File,
    forwarded: u64,
}

enum Backup {
    Dataset { rx: Option<Receiving> },
    Block { pipe: Option<File> },
    Disk { pipe: Option<File>, partition_selected: bool },
}

fn send_reply_check_closed(s: &mut Session, z: &Zfsd, msg: &Msg) -> anyhow::Result<SessionFlow> {
    s.writer.send_now(msg)?;
    if matches!(msg, Msg::Error { .. }) && z.is_closed() {
        return Ok(SessionFlow::Close("zfsd closed connection after error"));
    }
    Ok(SessionFlow::Continue)
}

fn ready(s: &mut Session, z: &Zfsd, r: ZResp, kind: SourceKind) -> anyhow::Result<(Option<Backup>, SessionFlow)> {
    match r {
        ZResp::Ready { server_gen, head, resume, in_progress } => {
            s.writer.send_now(&Msg::Ready {
                server_gen,
                head: head.map(|(name, guid)| HeadRef { name, guid }),
                resume,
                in_progress,
            })?;
            Ok((
                Some(match kind {
                    SourceKind::Block => Backup::Block { pipe: None },
                    SourceKind::Disk => Backup::Disk { pipe: None, partition_selected: false },
                    SourceKind::Dataset | SourceKind::Zvol => Backup::Dataset { rx: None },
                }),
                SessionFlow::Continue,
            ))
        }
        other => Ok((None, send_reply_check_closed(s, z, &zresp_to_msg(other))?)),
    }
}

fn zresp_to_msg(r: ZResp) -> Msg {
    match r {
        ZResp::Error { code, message } => Msg::Error { code, message },
        ZResp::Busy { retry_after_ms } => Msg::Busy { retry_after_ms },
        other => Msg::Error { code: ErrorCode::Internal, message: format!("unexpected zfsd reply {other:?}") },
    }
}

fn ensure_block_pipe<'a>(z: &Zfsd, pipe: &'a mut Option<File>) -> anyhow::Result<Result<&'a mut File, Msg>> {
    if pipe.is_none() {
        let (resp, fd) = z.call_fd(&ZReq::StartBlockWrite, None)?;
        match (resp, fd) {
            (ZResp::BlockWriteReady, Some(fd)) => *pipe = Some(File::from(fd)),
            (other, _) => return Ok(Err(zresp_to_msg(other))),
        }
    }
    Ok(Ok(pipe.as_mut().unwrap()))
}

fn abort_after_pipe_err(
    s: &mut Session,
    z: &Zfsd,
    client: &str,
    what: &str,
    e: impl std::fmt::Display,
) -> anyhow::Result<()> {
    let reply = match z.call(&ZReq::Abort)? {
        ZResp::Error { code, message } => Msg::Error { code, message },
        _ => Msg::Error { code: ErrorCode::Internal, message: format!("{what}: {e}") },
    };
    log::warn!("{client}: {what} refused: {reply:?}");
    s.writer.send_now(&reply)?;
    Ok(())
}

fn send_bad_request(s: &mut Session, message: impl Into<String>) -> anyhow::Result<()> {
    s.writer.send_now(&Msg::Error { code: ErrorCode::BadRequest, message: message.into() })?;
    Ok(())
}

fn local_bad_request(s: &mut Session, z: &Zfsd, message: impl Into<String>) -> anyhow::Result<SessionFlow> {
    send_bad_request(s, message)?;
    Ok(z.record_local_bad_request())
}

enum PipeOpOutcome {
    Sent,
    Rejected,
    Aborted,
}

fn send_block_write_op(
    s: &mut Session,
    z: &Zfsd,
    backup: &mut Option<Backup>,
    client: &str,
    op: WriteOp,
) -> anyhow::Result<PipeOpOutcome> {
    let Some(Backup::Block { pipe } | Backup::Disk { pipe, .. }) = backup.as_mut() else { unreachable!() };
    let p = match ensure_block_pipe(z, pipe)? {
        Ok(p) => p,
        Err(m) => {
            *backup = None;
            if matches!(send_reply_check_closed(s, z, &m)?, SessionFlow::Close(_)) {
                return Ok(PipeOpOutcome::Aborted);
            }
            return Ok(PipeOpOutcome::Rejected);
        }
    };
    if let Err(e) = op.write_to(p) {
        drop(backup.take());
        abort_after_pipe_err(s, z, client, "block write pipe closed", e)?;
        return Ok(PipeOpOutcome::Aborted);
    }
    z.note_stream_activity();
    Ok(PipeOpOutcome::Sent)
}

fn finish_block_restore(
    s: &mut Session,
    z: &Zfsd,
    size_bytes: u64,
    block_size: u32,
    fd: OwnedFd,
) -> anyhow::Result<SessionFlow> {
    s.writer.send_now(&Msg::BlockRestoreReady { size_bytes, block_size })?;
    let pipe_err = forward_block_restore_pipe(s, fd)?;
    s.writer.flush()?;
    let reply = match (z.call(&ZReq::RestoreStatus)?, pipe_err) {
        (ZResp::Ok, None) => Msg::RestoreDone,
        (ZResp::Ok, Some(e)) => Msg::Error { code: ErrorCode::Internal, message: e },
        (other, _) => zresp_to_msg(other),
    };
    send_reply_check_closed(s, z, &reply)
}

fn forward_block_restore_pipe(s: &mut Session, fd: OwnedFd) -> anyhow::Result<Option<String>> {
    let mut pipe = File::from(fd);
    loop {
        match ReadOp::read_from(&mut pipe) {
            Ok(Some(ReadOp::Extent { offset, hashes, data })) => {
                s.writer.send(&Msg::Extent { offset, data, hashes })?;
            }
            Ok(Some(ReadOp::Discard { offset, len })) => {
                s.writer.send(&Msg::Discard { offset, len })?;
            }
            Ok(Some(ReadOp::Done)) => return Ok(None),
            Ok(None) => {
                let msg = "block restore pipe closed before Done".to_string();
                log::warn!("{msg}");
                return Ok(Some(msg));
            }
            Err(e) => {
                let msg = format!("block restore pipe read error: {e}");
                log::warn!("{msg}");
                return Ok(Some(msg));
            }
        }
    }
}

fn session(mut s: Session, z: &Zfsd, client: &str) -> anyhow::Result<()> {
    let mut backup: Option<Backup> = None;
    let mut last_msg_at = Instant::now();
    let poll_slice = z.idle_timeout.min(Duration::from_secs(1));
    macro_rules! check_flow {
        ($flow:expr) => {
            if let SessionFlow::Close(reason) = $flow {
                log::warn!("{client}: closing session ({reason})");
                return Ok(());
            }
        };
    }
    macro_rules! local_bad_req {
        ($msg:expr) => {{
            check_flow!(local_bad_request(&mut s, z, $msg)?);
            continue;
        }};
    }
    loop {
        let msg = loop {
            let rem = z.idle_timeout.saturating_sub(last_msg_at.elapsed());
            if rem.is_zero() {
                log::info!("{client}: closing session (idle timeout exceeded)");
                return Ok(());
            }
            match s.reader.recv_timeout(rem.min(poll_slice)) {
                Ok(m) => {
                    last_msg_at = Instant::now();
                    break m;
                }
                Err(strata_proto::Error::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                    if z.is_closed() {
                        log::info!("{client}: closing idle session (zfsd connection closed)");
                        return Ok(());
                    }
                    if last_msg_at.elapsed() >= z.idle_timeout {
                        log::info!("{client}: closing idle session (idle timeout exceeded)");
                        return Ok(());
                    }
                }
                Err(strata_proto::Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        };
        match msg {
            Msg::ListSources => {
                let reply = match z.list(&ZReq::ListSources)? {
                    Ok(items) => Msg::Sources(
                        items
                            .into_iter()
                            .filter_map(|r| match r {
                                ZResp::Source(s) => Some(s),
                                _ => None,
                            })
                            .collect(),
                    ),
                    Err(m) => m,
                };
                check_flow!(send_reply_check_closed(&mut s, z, &reply)?);
            }
            Msg::ListSnapshots { source } => {
                if !valid_name(&source) {
                    local_bad_req!("invalid source name");
                }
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
                check_flow!(send_reply_check_closed(&mut s, z, &reply)?);
            }
            Msg::CheckBlockHead { source } => {
                if !valid_name(&source) {
                    local_bad_req!("invalid source name");
                }
                let reply = match z.call(&ZReq::CheckBlockHead { source })? {
                    ZResp::BlockHead { server_gen, head, in_progress } => {
                        Msg::BlockHead { server_gen, head, in_progress }
                    }
                    other => zresp_to_msg(other),
                };
                check_flow!(send_reply_check_closed(&mut s, z, &reply)?);
            }
            Msg::BeginBackup { source, kind, raw, geometry, base_gen } => {
                if backup.is_some() {
                    bail!("BeginBackup during a backup");
                }
                if !valid_name(&source) {
                    local_bad_req!("invalid source name");
                }
                if kind == SourceKind::Block
                    && let Some(geom) = geometry
                    && let Err(e) = validate_block_geometry(geom.size_bytes, geom.block_size)
                {
                    local_bad_req!(e.to_string());
                }
                if kind == SourceKind::Disk {
                    if raw {
                        local_bad_req!("raw streams are not valid for disk sources");
                    }
                    if geometry.is_some() {
                        local_bad_req!("disk backup must not specify top-level geometry");
                    }
                }
                log::info!("{client}: backup of {source} ({kind:?}) requested");
                let r = z.call(&ZReq::BeginBackup { source, kind, raw, geometry, base_gen })?;
                let (b, flow) = ready(&mut s, z, r, kind)?;
                backup = b;
                check_flow!(flow);
            }
            Msg::PutDiskLayout { layout } => {
                if !matches!(backup, Some(Backup::Disk { .. })) {
                    bail!("PutDiskLayout outside a disk backup");
                }
                if layout.len() > MAX_LAYOUT_BYTES {
                    local_bad_req!(format!("disk layout exceeds {MAX_LAYOUT_BYTES} bytes"));
                }
                let mut err_msg: Option<Msg> = None;
                if layout.is_empty() {
                    match z.call(&ZReq::PutDiskLayoutChunk { data: Vec::new(), final_chunk: true })? {
                        ZResp::Ok => {}
                        other => err_msg = Some(zresp_to_msg(other)),
                    }
                } else {
                    let mut chunks = layout.chunks(LAYOUT_IPC_CHUNK).peekable();
                    while let Some(chunk) = chunks.next() {
                        let final_chunk = chunks.peek().is_none();
                        match z.call(&ZReq::PutDiskLayoutChunk { data: chunk.to_vec(), final_chunk })? {
                            ZResp::Ok => {}
                            other => {
                                err_msg = Some(zresp_to_msg(other));
                                break;
                            }
                        }
                    }
                }
                match err_msg {
                    Some(m) => check_flow!(send_reply_check_closed(&mut s, z, &m)?),
                    None => s.writer.send_now(&Msg::DiskLayoutAck)?,
                }
            }
            Msg::SelectPartition { part, geometry } => {
                if !matches!(backup, Some(Backup::Disk { .. })) {
                    bail!("SelectPartition outside a disk backup");
                }
                if !valid_name(&part) {
                    local_bad_req!("invalid partition name");
                }
                if let Err(e) = validate_block_geometry(geometry.size_bytes, geometry.block_size) {
                    local_bad_req!(e.to_string());
                }
                let Some(Backup::Disk { pipe, partition_selected }) = backup.as_mut() else { unreachable!() };
                if let Some(mut p) = pipe.take() {
                    let _ = WriteOp::Finish.write_to(&mut p);
                    drop(p);
                }
                // `zfsd::select_partition` always takes `db.active_part` first before validating
                // the new partition, so reset before the RPC and set only on `PartitionReady`.
                *partition_selected = false;
                match z.call(&ZReq::SelectPartition { part, geometry })? {
                    ZResp::PartitionReady { in_progress } => {
                        *partition_selected = true;
                        s.writer.send_now(&Msg::PartitionReady { in_progress })?;
                    }
                    other => {
                        if matches!(other, ZResp::Error { code: ErrorCode::Validation | ErrorCode::Internal, .. }) {
                            drop(backup.take());
                        }
                        check_flow!(send_reply_check_closed(&mut s, z, &zresp_to_msg(other))?);
                    }
                }
            }
            Msg::DiscardResume => {
                let kind = match &backup {
                    Some(Backup::Dataset { rx: None }) => SourceKind::Dataset,
                    Some(Backup::Block { pipe: None }) => SourceKind::Block,
                    Some(Backup::Disk { pipe: None, partition_selected: false }) => SourceKind::Disk,
                    _ => bail!("DiscardResume outside a backup that hasn't started streaming"),
                };
                let r = z.call(&ZReq::DiscardResume)?;
                let (b, flow) = ready(&mut s, z, r, kind)?;
                backup = b;
                check_flow!(flow);
            }
            Msg::ZfsChunk(data) => {
                if !matches!(backup, Some(Backup::Dataset { .. })) {
                    bail!("ZfsChunk outside a dataset backup");
                }
                if data.is_empty() {
                    // Close pipe1.w (if open) before Abort so zfsd can reap strata-zvalidate.
                    drop(backup.take());
                    let _ = z.call(&ZReq::Abort)?;
                    send_bad_request(&mut s, "empty ZfsChunk")?;
                    return Ok(());
                }
                let Some(Backup::Dataset { rx }) = backup.as_mut() else { unreachable!() };
                let ready_rx = if let Some(r) = rx.as_mut() {
                    Some(r)
                } else {
                    let (resp, fd) = z.call_fd(&ZReq::StartReceive, None)?;
                    match (resp, fd) {
                        (ZResp::ReceiveReady, Some(fd)) => {
                            fault::point("netd.receive.started");
                            Some(rx.insert(Receiving { pipe: File::from(fd), forwarded: 0 }))
                        }
                        (other, _) => {
                            backup = None;
                            check_flow!(send_reply_check_closed(&mut s, z, &zresp_to_msg(other))?);
                            None
                        }
                    }
                };
                if let Some(rx) = ready_rx {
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
                        abort_after_pipe_err(&mut s, z, client, "receive pipe closed", e)?;
                        return Ok(());
                    }
                    z.note_stream_activity();
                }
            }
            Msg::Extent { offset, data, hashes } => {
                match &backup {
                    Some(Backup::Block { .. } | Backup::Disk { partition_selected: true, .. }) => {}
                    Some(Backup::Disk { partition_selected: false, .. }) => {
                        local_bad_req!("Extent during disk backup requires an active partition");
                    }
                    _ => bail!("Extent outside a block or disk backup"),
                }
                if data.is_empty() || hashes.is_empty() {
                    drop(backup.take());
                    let _ = z.call(&ZReq::Abort)?;
                    send_bad_request(&mut s, "empty Extent")?;
                    return Ok(());
                }
                if data.len() > MAX_EXTENT_BYTES || hashes.len() > MAX_EXTENT_HASHES {
                    drop(backup.take());
                    let _ = z.call(&ZReq::Abort)?;
                    send_bad_request(
                        &mut s,
                        format!(
                            "extent exceeds bounds (data {} > {MAX_EXTENT_BYTES} or hashes {} > {MAX_EXTENT_HASHES})",
                            data.len(),
                            hashes.len()
                        ),
                    )?;
                    return Ok(());
                }
                if matches!(
                    send_block_write_op(&mut s, z, &mut backup, client, WriteOp::Extent { offset, hashes, data })?,
                    PipeOpOutcome::Aborted
                ) {
                    return Ok(());
                }
            }
            Msg::Discard { offset, len } => {
                match &backup {
                    Some(Backup::Block { .. } | Backup::Disk { partition_selected: true, .. }) => {}
                    Some(Backup::Disk { partition_selected: false, .. }) => {
                        local_bad_req!("Discard during disk backup requires an active partition");
                    }
                    _ => bail!("Discard outside a block or disk backup"),
                }
                if len == 0 {
                    drop(backup.take());
                    let _ = z.call(&ZReq::Abort)?;
                    send_bad_request(&mut s, "empty Discard")?;
                    return Ok(());
                }
                if len > MAX_DISCARD_BYTES {
                    drop(backup.take());
                    let _ = z.call(&ZReq::Abort)?;
                    send_bad_request(&mut s, format!("discard length {len} exceeds {MAX_DISCARD_BYTES}"))?;
                    return Ok(());
                }
                if matches!(
                    send_block_write_op(&mut s, z, &mut backup, client, WriteOp::Discard { offset, len })?,
                    PipeOpOutcome::Aborted
                ) {
                    return Ok(());
                }
            }
            Msg::Checkpoint { seq } => {
                match &backup {
                    Some(Backup::Block { .. } | Backup::Disk { partition_selected: true, .. }) => {}
                    Some(Backup::Disk { partition_selected: false, .. }) => {
                        local_bad_req!("Checkpoint during disk backup requires an active partition");
                    }
                    _ => bail!("Checkpoint outside a block or disk backup"),
                }
                match send_block_write_op(&mut s, z, &mut backup, client, WriteOp::Checkpoint { seq })? {
                    PipeOpOutcome::Sent => match z.call(&ZReq::BlockCheckpoint { seq })? {
                        ZResp::CheckpointAck { seq } => s.writer.send_now(&Msg::CheckpointAck { seq })?,
                        other => {
                            drop(backup.take());
                            check_flow!(send_reply_check_closed(&mut s, z, &zresp_to_msg(other))?);
                        }
                    },
                    PipeOpOutcome::Rejected => {}
                    PipeOpOutcome::Aborted => return Ok(()),
                }
            }
            Msg::HashRange { source, snapshot, level, start_index, count } => {
                if source.as_deref().is_some_and(|src| !valid_name(src))
                    || snapshot.as_deref().is_some_and(|sn| !valid_snap_arg(sn))
                {
                    local_bad_req!("invalid source or snapshot name");
                }
                if snapshot.is_some() && backup.is_some() {
                    local_bad_req!("snapshot HashRange not allowed during an active backup");
                }
                if snapshot.is_some() && source.is_none() {
                    local_bad_req!("snapshot HashRange requires source");
                }
                if snapshot.is_none() {
                    match &backup {
                        Some(Backup::Block { .. } | Backup::Disk { partition_selected: true, .. }) => {}
                        Some(Backup::Disk { partition_selected: false, .. }) => {
                            local_bad_req!("HashRange during disk backup requires an active partition");
                        }
                        _ => local_bad_req!("HashRange without snapshot requires an active block backup"),
                    }
                }
                let drop_on_fatal = snapshot.is_none().then_some(&mut backup);
                check_flow!(forward_hash_range(&mut s, z, level, start_index, count, drop_on_fatal, |cur, chunk| {
                    ZReq::HashRange {
                        source: source.clone(),
                        snapshot: snapshot.clone(),
                        level,
                        start_index: cur,
                        count: chunk,
                    }
                })?);
            }
            Msg::GetDiskLayout { source, snapshot } => {
                if backup.is_some() {
                    bail!("GetDiskLayout during a backup");
                }
                if !valid_name(&source) || !valid_snap_arg(&snapshot) {
                    local_bad_req!("invalid source or snapshot name");
                }
                let reply = match z.get_disk_layout(source, snapshot)? {
                    Ok(layout) => Msg::DiskLayout { layout },
                    Err(m) => m,
                };
                check_flow!(send_reply_check_closed(&mut s, z, &reply)?);
            }
            Msg::HashPartitionRange { source, snapshot, part, level, start_index, count } => {
                if backup.is_some() {
                    bail!("HashPartitionRange during a backup");
                }
                if !valid_name(&source) || !valid_name(&part) || !valid_snap_arg(&snapshot) {
                    local_bad_req!("invalid source, snapshot, or partition name");
                }
                check_flow!(forward_hash_range(&mut s, z, level, start_index, count, None, |cur, chunk| {
                    ZReq::HashPartitionRange {
                        source: source.clone(),
                        snapshot: snapshot.clone(),
                        part: part.clone(),
                        level,
                        start_index: cur,
                        count: chunk,
                    }
                })?);
            }
            Msg::Commit { generation, meta } => {
                let Some(b) = backup.take() else { bail!("Commit outside a backup") };
                match b {
                    Backup::Dataset { rx } => {
                        let Some(rx) = rx else { bail!("Commit before any stream data") };
                        // Close pipe1.w before Commit so strata-zvalidate sees EOF after DRR_END.
                        drop(rx.pipe);
                        fault::point("netd.commit.sent");
                    }
                    Backup::Block { pipe } | Backup::Disk { pipe, .. } => {
                        if let Some(mut p) = pipe {
                            let _ = WriteOp::Finish.write_to(&mut p);
                            drop(p);
                        }
                    }
                }
                match z.call(&ZReq::Commit { generation, interval_secs: meta.interval_secs })? {
                    ZResp::Committed { snapshot } => {
                        log::info!("{client}: committed {snapshot}");
                        s.writer.send_now(&Msg::Committed { snapshot })?;
                    }
                    other => check_flow!(send_reply_check_closed(&mut s, z, &zresp_to_msg(other))?),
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
                if !valid_name(&source) || !valid_snap_arg(&snapshot) {
                    local_bad_req!("invalid source or snapshot name");
                }
                log::info!("{client}: rebase of {source} onto {snapshot} requested");
                let reply = match z.call(&ZReq::Rebase { source, snapshot })? {
                    ZResp::Ok => Msg::Rebased,
                    other => zresp_to_msg(other),
                };
                check_flow!(send_reply_check_closed(&mut s, z, &reply)?);
            }
            Msg::BeginRestore { source, snapshot, mode } => {
                if backup.is_some() {
                    bail!("BeginRestore during a backup");
                }
                if !valid_name(&source) || !valid_snap_arg(&snapshot) {
                    local_bad_req!("invalid source or snapshot name");
                }
                log::info!("{client}: restore of {source}@{snapshot} requested");
                match mode {
                    RestoreMode::Full | RestoreMode::Delta { .. } => {
                        let from = match mode {
                            RestoreMode::Full => None,
                            RestoreMode::Delta { from } => {
                                if !valid_snap_arg(&from) {
                                    local_bad_req!("invalid delta base snapshot name");
                                }
                                Some(from)
                            }
                            RestoreMode::Ranges { .. } => unreachable!(),
                        };
                        match z.call_fd(&ZReq::BeginRestore { source, snapshot, from }, None)? {
                            (ZResp::RestoreReady { raw }, Some(fd)) => {
                                if raw {
                                    s.writer.set_compression(Compression::Off);
                                }
                                let mut pipe = File::from(fd);
                                let mut chunk = Msg::ZfsChunk(vec![0u8; ZFS_CHUNK]);
                                loop {
                                    let (filled, eof) = {
                                        let Msg::ZfsChunk(ref mut buf) = chunk else { unreachable!() };
                                        let mut filled = 0;
                                        let mut eof = false;
                                        while filled < ZFS_CHUNK {
                                            match pipe.read(&mut buf[filled..]) {
                                                Ok(0) => {
                                                    eof = true;
                                                    break;
                                                }
                                                Ok(n) => filled += n,
                                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                                Err(e) => return Err(e.into()),
                                            }
                                        }
                                        if eof && filled > 0 {
                                            buf.truncate(filled);
                                        }
                                        (filled, eof)
                                    };
                                    if filled > 0 {
                                        s.writer.send(&chunk)?;
                                    }
                                    if eof {
                                        break;
                                    }
                                }
                                drop(pipe);
                                s.writer.flush()?;
                                if raw {
                                    s.writer.set_compression(Compression::Fast);
                                }
                                let reply = match z.call(&ZReq::RestoreStatus)? {
                                    ZResp::Ok => Msg::RestoreDone,
                                    other => zresp_to_msg(other),
                                };
                                check_flow!(send_reply_check_closed(&mut s, z, &reply)?);
                            }
                            (ZResp::BlockRestoreReady { size_bytes, block_size }, Some(fd)) => {
                                check_flow!(finish_block_restore(&mut s, z, size_bytes, block_size, fd)?);
                            }
                            (other, _) => check_flow!(send_reply_check_closed(&mut s, z, &zresp_to_msg(other))?),
                        }
                    }
                    RestoreMode::Ranges { ranges } => {
                        check_flow!(forward_ranges_restore(&mut s, z, &ranges, |chunk| ZReq::BeginBlockRanges {
                            source: source.clone(),
                            snapshot: snapshot.clone(),
                            ranges: chunk.to_vec(),
                        })?);
                    }
                }
            }
            Msg::BeginPartitionRestore { source, snapshot, part, mode } => {
                if backup.is_some() {
                    bail!("BeginPartitionRestore during a backup");
                }
                if !valid_name(&source) || !valid_name(&part) || !valid_snap_arg(&snapshot) {
                    local_bad_req!("invalid source, snapshot, or partition name");
                }
                log::info!("{client}: partition restore of {source}/{part}@{snapshot} requested");
                match mode {
                    RestoreMode::Full | RestoreMode::Delta { .. } => {
                        let from = match mode {
                            RestoreMode::Full => None,
                            RestoreMode::Delta { from } => {
                                if !valid_snap_arg(&from) {
                                    local_bad_req!("invalid delta base snapshot name");
                                }
                                Some(from)
                            }
                            RestoreMode::Ranges { .. } => unreachable!(),
                        };
                        match z.call_fd(&ZReq::BeginPartitionRestore { source, snapshot, part, from }, None)? {
                            (ZResp::BlockRestoreReady { size_bytes, block_size }, Some(fd)) => {
                                check_flow!(finish_block_restore(&mut s, z, size_bytes, block_size, fd)?);
                            }
                            (other, _) => check_flow!(send_reply_check_closed(&mut s, z, &zresp_to_msg(other))?),
                        }
                    }
                    RestoreMode::Ranges { ranges } => {
                        check_flow!(forward_ranges_restore(&mut s, z, &ranges, |chunk| {
                            ZReq::BeginPartitionRanges {
                                source: source.clone(),
                                snapshot: snapshot.clone(),
                                part: part.clone(),
                                ranges: chunk.to_vec(),
                            }
                        })?);
                    }
                }
            }
            other => bail!("unexpected message {other:?}"),
        }
        // Refresh after RPC/streaming handlers return so long operations never falsely trip the
        // idle check on the next recv_timeout iteration.
        last_msg_at = Instant::now();
    }
}

fn forward_hash_range(
    s: &mut Session,
    z: &Zfsd,
    level: u8,
    start_index: u64,
    count: u32,
    mut drop_backup_on_fatal: Option<&mut Option<Backup>>,
    make_req: impl Fn(u64, u32) -> ZReq,
) -> anyhow::Result<SessionFlow> {
    if level > 1 {
        return local_bad_request(s, z, format!("invalid hash level {level}"));
    }
    if count > MAX_CLIENT_HASH_RANGE {
        return local_bad_request(s, z, format!("hash range count {count} exceeds {MAX_CLIENT_HASH_RANGE}"));
    }
    let mut all = Vec::with_capacity(count as usize);
    let mut cur = start_index;
    let mut rem = count;
    let mut err_msg: Option<Msg> = None;
    let mut first = true;
    while first || rem > 0 {
        first = false;
        let chunk = rem.min(HASH_RANGE_IPC_CHUNK);
        match z.call(&make_req(cur, chunk))? {
            ZResp::HashChunk { hashes } => {
                let got = hashes.len() as u32;
                all.extend(hashes);
                cur = cur.saturating_add(got as u64);
                rem = rem.saturating_sub(got);
                if got < chunk {
                    break;
                }
            }
            other => {
                if let Some(backup) = drop_backup_on_fatal.as_deref_mut()
                    && matches!(other, ZResp::Error { code: ErrorCode::Validation | ErrorCode::Internal, .. })
                {
                    drop(backup.take());
                }
                err_msg = Some(zresp_to_msg(other));
                break;
            }
        }
    }
    match err_msg {
        Some(m) => send_reply_check_closed(s, z, &m),
        None => {
            s.writer.send_now(&Msg::HashRangeReply { hashes: all })?;
            Ok(SessionFlow::Continue)
        }
    }
}

fn forward_ranges_restore(
    s: &mut Session,
    z: &Zfsd,
    ranges: &[(u64, u32)],
    make_req: impl Fn(&[(u64, u32)]) -> ZReq,
) -> anyhow::Result<SessionFlow> {
    if ranges.len() > MAX_CLIENT_BLOCK_RANGES {
        return local_bad_request(
            s,
            z,
            format!("block ranges count {} exceeds {MAX_CLIENT_BLOCK_RANGES}", ranges.len()),
        );
    }
    let mut total_blocks = 0u64;
    for &(_, count) in ranges {
        let Some(next) = total_blocks.checked_add(u64::from(count)) else {
            return local_bad_request(s, z, "block ranges total blocks overflow");
        };
        if next > MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS {
            return local_bad_request(
                s,
                z,
                format!("block ranges total blocks {next} exceeds {MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS}"),
            );
        }
        total_blocks = next;
    }
    let chunks: Vec<&[(u64, u32)]> =
        if ranges.is_empty() { vec![&[][..]] } else { ranges.chunks(BLOCK_RANGES_MAX).collect() };
    let mut sent_ready = false;
    for chunk in chunks {
        match z.call_fd(&make_req(chunk), None)? {
            (ZResp::BlockRestoreReady { size_bytes, block_size }, Some(fd)) => {
                if !sent_ready {
                    s.writer.send_now(&Msg::BlockRestoreReady { size_bytes, block_size })?;
                    sent_ready = true;
                }
                let pipe_err = forward_block_restore_pipe(s, fd)?;
                match (z.call(&ZReq::RestoreStatus)?, pipe_err) {
                    (ZResp::Ok, None) => {}
                    (ZResp::Ok, Some(e)) => {
                        s.writer.flush()?;
                        return send_reply_check_closed(s, z, &Msg::Error { code: ErrorCode::Internal, message: e });
                    }
                    (other, _) => {
                        s.writer.flush()?;
                        return send_reply_check_closed(s, z, &zresp_to_msg(other));
                    }
                }
            }
            (other, _) => {
                s.writer.flush()?;
                // Msg::Busy is strictly a pre-stream refusal; mid-stream Busy on chunk 2+ must
                // surface as an error rather than breaking the restore stream framing.
                let reply = if sent_ready && matches!(other, ZResp::Busy { .. }) {
                    Msg::Error { code: ErrorCode::Internal, message: "server busy mid-restore".into() }
                } else {
                    zresp_to_msg(other)
                };
                return send_reply_check_closed(s, z, &reply);
            }
        }
    }
    s.writer.flush()?;
    s.writer.send_now(&Msg::RestoreDone)?;
    Ok(SessionFlow::Continue)
}

fn serve_connected(tcp: TcpStream, zfsd_sock: LocalSock, notify_stdout: bool) -> anyhow::Result<()> {
    serve_connected_with_idle_timeout(tcp, zfsd_sock, notify_stdout, DEFAULT_IDLE_TIMEOUT)
}

fn serve_connected_with_idle_timeout(
    tcp: TcpStream,
    zfsd_sock: LocalSock,
    notify_stdout: bool,
    idle_timeout: Duration,
) -> anyhow::Result<()> {
    let peer = tcp.peer_addr().ok();
    let z = Arc::new(Zfsd::new(zfsd_sock, idle_timeout));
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
        Some(DEFAULT_IDLE_TIMEOUT),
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

/// Adopts the inherited worker TCP and `zfsd` IPC descriptors, installs the seccomp-BPF sandbox,
/// and serves the connection until EOF or error.
///
/// # Safety
///
/// Must be called at most once during single-threaded process startup before spawning any
/// threads, with no live `OwnedFd`, `File`, socket, or active descriptor borrow owning or
/// borrowing any fd `>= 3` other than the raw inherited descriptors being adopted.
pub unsafe fn run_worker(tcp_fd: std::os::fd::RawFd, zfsd_fd: std::os::fd::RawFd) -> anyhow::Result<()> {
    // SAFETY: Caller upholds single-threaded startup with no live Rust owner/borrow for fds >= 3.
    let (tcp, zfsd_sock) =
        unsafe { sandbox::take_worker_fds_and_sandbox(tcp_fd, zfsd_fd) }.context("worker sandbox setup")?;
    serve_connected(tcp, zfsd_sock, true)
}

fn spawn_worker_inner(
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
        .current_dir("/")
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

fn spawn_worker(
    worker_exe: &Path,
    worker_args: &[&str],
    tcp: &TcpStream,
    zfsd_sock: &LocalSock,
) -> anyhow::Result<Child> {
    spawn_worker_inner(worker_exe, worker_args, tcp, zfsd_sock, &[])
}

#[cfg(feature = "test-support")]
pub fn spawn_worker_for_test(
    worker_exe: &Path,
    worker_args: &[&str],
    tcp: &TcpStream,
    zfsd_sock: &LocalSock,
    extra_env: &[(String, String)],
) -> anyhow::Result<Child> {
    spawn_worker_inner(worker_exe, worker_args, tcp, zfsd_sock, extra_env)
}

pub fn accept_loop(
    listener: TcpListener,
    zfsd_socket: &Path,
    worker_exe: &Path,
    worker_args: &[&str],
    limiter: Arc<Mutex<RateLimiter>>,
    stop: Option<Arc<AtomicBool>>,
) -> anyhow::Result<()> {
    accept_loop_inner(
        listener,
        zfsd_socket,
        worker_exe,
        worker_args,
        limiter,
        ConnSemaphore::new(MAX_TOTAL_WORKERS),
        stop,
    )
}

#[cfg(feature = "test-support")]
pub fn accept_loop_with_worker_sem(
    listener: TcpListener,
    zfsd_socket: &Path,
    worker_exe: &Path,
    worker_args: &[&str],
    limiter: Arc<Mutex<RateLimiter>>,
    worker_sem: Arc<ConnSemaphore>,
    stop: Option<Arc<AtomicBool>>,
) -> anyhow::Result<()> {
    accept_loop_inner(listener, zfsd_socket, worker_exe, worker_args, limiter, worker_sem, stop)
}

fn accept_loop_inner(
    listener: TcpListener,
    zfsd_socket: &Path,
    worker_exe: &Path,
    worker_args: &[&str],
    limiter: Arc<Mutex<RateLimiter>>,
    worker_sem: Arc<ConnSemaphore>,
    stop: Option<Arc<AtomicBool>>,
) -> anyhow::Result<()> {
    loop {
        let Some((tcp, peer)) = strata_proto::local::accept_resilient(
            || listener.accept(),
            || stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)),
            |e| log::warn!("strata-netd accept failed: {e}"),
        )?
        else {
            return Ok(());
        };
        if stop.as_ref().is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(());
        }
        let Some(worker_permit) = worker_sem.try_acquire() else {
            log::warn!("{peer}: dropped by global worker cap");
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
        let mut child = match spawn_worker(worker_exe, worker_args, &tcp, &zfsd_sock) {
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
        let child = Arc::new(Mutex::new(Some(child)));
        let child_reap = child.clone();
        let spawned = std::thread::Builder::new().spawn(move || {
            if let Some(mut r) = auth_pipe.take() {
                let mut b = [0u8; 1];
                while let Err(e) = r.read(&mut b) {
                    if e.kind() != std::io::ErrorKind::Interrupted {
                        break;
                    }
                }
            }
            // Auth either succeeded (1 byte written) or worker exited/failed; release pre-auth slot.
            drop(permit);
            // Hold `worker_permit` until `c.wait()` reaps the process so an untrusted worker
            // cannot release its live-process slot early by writing `b"A"` and staying alive.
            if let Some(mut c) = child_reap.lock().unwrap().take() {
                let _ = c.wait();
            }
            drop(worker_permit);
        });
        if let Err(e) = spawned {
            log::error!("{peer}: spawning worker reaper thread failed: {e}");
            if let Some(mut c) = child.lock().unwrap().take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::crypto::{Ed25519Seed, Role, client_auth_message, is_valid_tls13_server_verify, random32};
    use strata_proto::hs::client_handshake;
    use strata_proto::msg::{BlockGeometry, PROTOCOL_VERSION, RejectReason};

    fn with_authed_netd_timeout<S: Send + 'static>(
        idle_timeout: Duration,
        mut state: S,
        mut on_req: impl FnMut(&mut S, ZReq) -> (ZResp, Option<OwnedFd>) + Send + 'static,
        client_fn: impl FnOnce(&mut Session),
    ) -> S {
        let srv_seed = Ed25519Seed::generate();
        let srv_pk = srv_seed.public_key();
        let cli_seed = Ed25519Seed::generate();
        let cli_pk = cli_seed.public_key();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (zfsd_end, worker_zfsd_end) = LocalSock::pair().unwrap();

        let zfsd_t = std::thread::spawn(move || {
            let mut nonce = [0u8; 32];
            while let Some(rcv) = zfsd_end.recv().unwrap() {
                let (resp, fd): (ZResp, Option<OwnedFd>) = match ZReq::decode(&rcv.msg).unwrap() {
                    ZReq::GetServerKey => (ZResp::ServerKey { pubkey: srv_pk.0 }, None),
                    ZReq::SignTlsServerVerify { payload } => {
                        assert!(is_valid_tls13_server_verify(&payload));
                        (ZResp::Signed { sig: srv_seed.sign(&payload) }, None)
                    }
                    ZReq::Challenge => {
                        nonce = random32();
                        (ZResp::Challenge { nonce }, None)
                    }
                    ZReq::VerifyClient { version, client, tls_ekm, pubkey, sig } => {
                        let msg = client_auth_message(&srv_pk, &tls_ekm, &nonce);
                        if version == PROTOCOL_VERSION
                            && client == "nas"
                            && pubkey == cli_pk.0
                            && cli_pk.verify(msg.as_slice(), &sig).is_ok()
                        {
                            (ZResp::Authenticated { version: PROTOCOL_VERSION, role: Role::ReadWrite }, None)
                        } else {
                            (ZResp::Reject { reason: RejectReason::AuthFailed }, None)
                        }
                    }
                    req => on_req(&mut state, req),
                };
                let buf = resp.encode().unwrap();
                match &fd {
                    Some(f) => zfsd_end.send(&buf, &[f.as_fd()]).unwrap(),
                    None => zfsd_end.send(&buf, &[]).unwrap(),
                }
            }
            state
        });

        let c_tcp = TcpStream::connect(addr).unwrap();
        let (s_tcp, _) = listener.accept().unwrap();
        let srv_t =
            std::thread::spawn(move || serve_connected_with_idle_timeout(s_tcp, worker_zfsd_end, false, idle_timeout));

        let (mut sess, role) = client_handshake(c_tcp, srv_pk, "nas", Compression::Off, 1, None, |ekm, nonce| {
            let msg = client_auth_message(&srv_pk, ekm, nonce);
            Ok((cli_pk.0, cli_seed.sign(msg.as_slice())))
        })
        .unwrap();
        assert_eq!(role, Role::ReadWrite);
        client_fn(&mut sess);
        drop(sess);
        srv_t.join().unwrap().unwrap();
        zfsd_t.join().unwrap()
    }

    fn with_authed_netd<S: Send + 'static>(
        state: S,
        on_req: impl FnMut(&mut S, ZReq) -> (ZResp, Option<OwnedFd>) + Send + 'static,
        client_fn: impl FnOnce(&mut Session),
    ) -> S {
        with_authed_netd_timeout(DEFAULT_IDLE_TIMEOUT, state, on_req, client_fn)
    }

    #[test]
    fn rejects_empty_zfs_chunk_initial_and_midstream() {
        for midstream in [false, true] {
            let (start_receives, aborts, _, received) = with_authed_netd(
                (0usize, 0usize, Option::<File>::None, Vec::<u8>::new()),
                |(starts, aborts, pipe_r, received), req| match req {
                    ZReq::BeginBackup { .. } => {
                        (ZResp::Ready { server_gen: 0, head: None, resume: None, in_progress: false }, None)
                    }
                    ZReq::StartReceive => {
                        *starts += 1;
                        let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
                        *pipe_r = Some(File::from(r));
                        (ZResp::ReceiveReady, Some(w))
                    }
                    ZReq::Abort => {
                        *aborts += 1;
                        // Reading to EOF here verifies netd closed pipe1.w strictly before Abort.
                        if let Some(mut r) = pipe_r.take() {
                            r.read_to_end(received).unwrap();
                        }
                        (ZResp::Ok, None)
                    }
                    other => panic!("unexpected ZReq: {other:?}"),
                },
                |sess| {
                    let ready = sess
                        .call(&Msg::BeginBackup {
                            source: "home".into(),
                            kind: SourceKind::Dataset,
                            raw: false,
                            geometry: None,
                            base_gen: None,
                        })
                        .unwrap();
                    assert!(matches!(ready, Msg::Ready { .. }), "{ready:?}");
                    if midstream {
                        sess.writer.send_now(&Msg::ZfsChunk(b"abcd".to_vec())).unwrap();
                    }
                    let reply = sess.call(&Msg::ZfsChunk(Vec::new()));
                    assert!(
                        matches!(
                            reply,
                            Err(strata_proto::Error::Remote { code: ErrorCode::BadRequest, ref message })
                                if message.contains("empty ZfsChunk")
                        ),
                        "midstream={midstream}: unexpected reply {reply:?}"
                    );
                },
            );
            assert_eq!(aborts, 1);
            if midstream {
                assert_eq!(start_receives, 1);
                assert_eq!(received, b"abcd");
            } else {
                assert_eq!(start_receives, 0);
            }
        }
    }

    #[test]
    fn rejects_empty_block_extent_and_discard_initial_and_midstream() {
        let cases = [
            ("empty_data", Msg::Extent { offset: 0, data: Vec::new(), hashes: vec![[1u8; 16]] }, "empty Extent"),
            ("empty_hashes", Msg::Extent { offset: 0, data: vec![0xAA; 4096], hashes: Vec::new() }, "empty Extent"),
            ("zero_discard", Msg::Discard { offset: 0, len: 0 }, "empty Discard"),
        ];
        for (label, bad_msg, expected_err) in cases {
            for midstream in [false, true] {
                let (start_writes, aborts, _, ops) = with_authed_netd(
                    (0usize, 0usize, Option::<File>::None, Vec::<WriteOp>::new()),
                    |(starts, aborts, pipe_r, ops), req| match req {
                        ZReq::BeginBackup { .. } => {
                            (ZResp::Ready { server_gen: 0, head: None, resume: None, in_progress: false }, None)
                        }
                        ZReq::StartBlockWrite => {
                            *starts += 1;
                            let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
                            *pipe_r = Some(File::from(r));
                            (ZResp::BlockWriteReady, Some(w))
                        }
                        ZReq::Abort => {
                            *aborts += 1;
                            // Reading to EOF here verifies netd closed the block write pipe strictly before Abort.
                            if let Some(mut r) = pipe_r.take() {
                                while let Some(op) = WriteOp::read_from(&mut r).unwrap() {
                                    ops.push(op);
                                }
                            }
                            (ZResp::Ok, None)
                        }
                        other => panic!("unexpected ZReq: {other:?}"),
                    },
                    |sess| {
                        let ready = sess
                            .call(&Msg::BeginBackup {
                                source: "vm1".into(),
                                kind: SourceKind::Block,
                                raw: false,
                                geometry: Some(BlockGeometry { size_bytes: 8192, block_size: 4096 }),
                                base_gen: None,
                            })
                            .unwrap();
                        assert!(matches!(ready, Msg::Ready { .. }), "{ready:?}");
                        if midstream {
                            sess.writer
                                .send_now(&Msg::Extent { offset: 0, data: vec![0x55; 4096], hashes: vec![[7u8; 16]] })
                                .unwrap();
                        }
                        let reply = sess.call(&bad_msg);
                        assert!(
                            matches!(
                                reply,
                                Err(strata_proto::Error::Remote { code: ErrorCode::BadRequest, ref message })
                                    if message.contains(expected_err)
                            ),
                            "{label} (midstream={midstream}): unexpected reply {reply:?}"
                        );
                    },
                );
                assert_eq!(aborts, 1, "{label} (midstream={midstream})");
                if midstream {
                    assert_eq!(start_writes, 1, "{label}");
                    assert_eq!(ops.len(), 1, "{label}");
                } else {
                    assert_eq!(start_writes, 0, "{label}");
                    assert!(ops.is_empty(), "{label}");
                }
            }
        }
    }

    #[test]
    fn ranges_restore_busy_before_vs_after_ready() {
        let calls = with_authed_netd(
            0usize,
            |calls, req| match req {
                ZReq::BeginBlockRanges { .. } => {
                    *calls += 1;
                    match *calls {
                        1 | 3 => (ZResp::Busy { retry_after_ms: 5000 }, None),
                        2 => {
                            let (r, w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
                            let mut wf = File::from(w);
                            ReadOp::Discard { offset: 0, len: 4096 }.write_to(&mut wf).unwrap();
                            ReadOp::Done.write_to(&mut wf).unwrap();
                            drop(wf);
                            (ZResp::BlockRestoreReady { size_bytes: 528_384, block_size: 4096 }, Some(r))
                        }
                        n => panic!("unexpected BeginBlockRanges call #{n}"),
                    }
                }
                ZReq::RestoreStatus => (ZResp::Ok, None),
                other => panic!("unexpected ZReq: {other:?}"),
            },
            |sess| {
                // Chunk 1 Busy (!sent_ready) remains a pre-stream Msg::Busy refusal.
                let reply = sess
                    .call_raw(&Msg::BeginRestore {
                        source: "vm1".into(),
                        snapshot: "s1".into(),
                        mode: RestoreMode::Ranges { ranges: vec![(0, 1)] },
                    })
                    .unwrap();
                assert_eq!(reply, Msg::Busy { retry_after_ms: 5000 });

                // Chunk 2 Busy (sent_ready == true) must map to Msg::Error(Internal), never Msg::Busy.
                let ranges: Vec<(u64, u32)> = (0..=(BLOCK_RANGES_MAX as u64)).map(|i| (i, 1)).collect();
                sess.writer
                    .send_now(&Msg::BeginRestore {
                        source: "vm1".into(),
                        snapshot: "s1".into(),
                        mode: RestoreMode::Ranges { ranges },
                    })
                    .unwrap();
                assert_eq!(
                    sess.reader.recv().unwrap(),
                    Msg::BlockRestoreReady { size_bytes: 528_384, block_size: 4096 }
                );
                assert_eq!(sess.reader.recv().unwrap(), Msg::Discard { offset: 0, len: 4096 });
                assert_eq!(
                    sess.reader.recv().unwrap(),
                    Msg::Error { code: ErrorCode::Internal, message: "server busy mid-restore".into() }
                );
            },
        );
        assert_eq!(calls, 3);
    }

    #[test]
    fn ranges_restore_rejects_excessive_total_blocks() {
        let calls = with_authed_netd(
            0usize,
            |calls, req| {
                *calls += 1;
                panic!("zfsd must not be called for oversized ranges request: {req:?}");
            },
            |sess| {
                let over = (MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS + 1) as u32;
                let reply = sess
                    .call_raw(&Msg::BeginRestore {
                        source: "vm1".into(),
                        snapshot: "s1".into(),
                        mode: RestoreMode::Ranges { ranges: vec![(0, over)] },
                    })
                    .unwrap();
                assert!(
                    matches!(reply, Msg::Error { code: ErrorCode::BadRequest, ref message } if message.contains("total blocks")),
                    "{reply:?}"
                );

                // Multiple ranges summing past the cap (and across u32::MAX) must also be rejected.
                let reply = sess
                    .call_raw(&Msg::BeginRestore {
                        source: "vm1".into(),
                        snapshot: "s1".into(),
                        mode: RestoreMode::Ranges { ranges: vec![(0, u32::MAX), (u64::from(u32::MAX), u32::MAX)] },
                    })
                    .unwrap();
                assert!(
                    matches!(reply, Msg::Error { code: ErrorCode::BadRequest, ref message } if message.contains("total blocks")),
                    "{reply:?}"
                );
            },
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn zfsd_is_closed_tracks_peer_close_and_shutdown() {
        let (peer, worker) = LocalSock::pair().unwrap();
        let z = Zfsd::new(worker, DEFAULT_IDLE_TIMEOUT);
        assert!(!z.is_closed());
        drop(peer);
        assert!(z.is_closed());

        // Also catches shutdown(SHUT_RDWR) as issued by strata-zfsd restore-token revocation.
        let (peer2, worker2) = LocalSock::pair().unwrap();
        let z2 = Zfsd::new(worker2, DEFAULT_IDLE_TIMEOUT);
        assert!(!z2.is_closed());
        rustix::net::shutdown(&peer2, rustix::net::Shutdown::Both).unwrap();
        assert!(z2.is_closed());
        drop(peer2);
    }

    #[test]
    fn local_bad_request_terminates_immediately_when_zfsd_closed() {
        let bad_msgs = [
            Msg::ListSnapshots { source: String::new() },
            Msg::HashRange {
                source: Some("vm1".into()),
                snapshot: Some("s1".into()),
                level: 9,
                start_index: 0,
                count: 1,
            },
            Msg::BeginRestore {
                source: "vm1".into(),
                snapshot: "s1".into(),
                mode: RestoreMode::Ranges { ranges: vec![(0, (MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS + 1) as u32)] },
            },
        ];

        for bad_msg in bad_msgs {
            let srv_seed = Ed25519Seed::generate();
            let srv_pk = srv_seed.public_key();
            let cli_seed = Ed25519Seed::generate();
            let cli_pk = cli_seed.public_key();

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (zfsd_end, worker_zfsd_end) = LocalSock::pair().unwrap();
            let (closed_tx, closed_rx) = std::sync::mpsc::channel();

            let zfsd_t = std::thread::spawn(move || {
                let mut nonce = [0u8; 32];
                while let Some(rcv) = zfsd_end.recv().unwrap() {
                    let req = ZReq::decode(&rcv.msg).unwrap();
                    let close_after = matches!(req, ZReq::VerifyClient { .. });
                    let resp = match req {
                        ZReq::GetServerKey => ZResp::ServerKey { pubkey: srv_pk.0 },
                        ZReq::SignTlsServerVerify { payload } => ZResp::Signed { sig: srv_seed.sign(&payload) },
                        ZReq::Challenge => {
                            nonce = random32();
                            ZResp::Challenge { nonce }
                        }
                        ZReq::VerifyClient { version, client, tls_ekm, pubkey, sig } => {
                            let msg = client_auth_message(&srv_pk, &tls_ekm, &nonce);
                            assert_eq!(version, PROTOCOL_VERSION);
                            assert_eq!(client, "nas");
                            assert_eq!(pubkey, cli_pk.0);
                            cli_pk.verify(msg.as_slice(), &sig).unwrap();
                            ZResp::Authenticated { version: PROTOCOL_VERSION, role: Role::ReadWrite }
                        }
                        other => panic!("unexpected ZReq: {other:?}"),
                    };
                    zfsd_end.send(&resp.encode().unwrap(), &[]).unwrap();
                    if close_after {
                        drop(zfsd_end);
                        closed_tx.send(()).unwrap();
                        return;
                    }
                }
            });

            let c_tcp = TcpStream::connect(addr).unwrap();
            let (s_tcp, _) = listener.accept().unwrap();
            let srv_t = std::thread::spawn(move || serve_connected(s_tcp, worker_zfsd_end, false));

            let (mut sess, role) = client_handshake(c_tcp, srv_pk, "nas", Compression::Off, 1, None, |ekm, nonce| {
                let msg = client_auth_message(&srv_pk, ekm, nonce);
                Ok((cli_pk.0, cli_seed.sign(msg.as_slice())))
            })
            .unwrap();
            assert_eq!(role, Role::ReadWrite);
            closed_rx.recv().unwrap();

            let reply = sess.call_raw(&bad_msg).unwrap();
            assert!(matches!(reply, Msg::Error { code: ErrorCode::BadRequest, .. }), "{reply:?}");
            let eof = sess.reader.recv();
            assert!(
                matches!(eof, Err(strata_proto::Error::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                "expected EOF after orphaned bad_request, got {eof:?}"
            );
            drop(sess);
            srv_t.join().unwrap().unwrap();
            zfsd_t.join().unwrap();
        }
    }

    #[test]
    fn local_bad_request_spam_cap_and_rpc_reset() {
        let rpcs = with_authed_netd(
            0usize,
            |rpcs, req| match req {
                ZReq::ListSources => {
                    *rpcs += 1;
                    (ZResp::ListEnd, None)
                }
                other => panic!("unexpected ZReq: {other:?}"),
            },
            |sess| {
                for _ in 0..(MAX_CONSECUTIVE_BAD_REQUESTS - 1) {
                    let r = sess.call_raw(&Msg::ListSnapshots { source: String::new() }).unwrap();
                    assert!(matches!(r, Msg::Error { code: ErrorCode::BadRequest, .. }), "{r:?}");
                }
                // A real zfsd RPC resets the consecutive bad-request counter.
                assert_eq!(sess.call(&Msg::ListSources).unwrap(), Msg::Sources(Vec::new()));

                // Mix direct session, forward_hash_range, and forward_ranges_restore bad requests.
                for i in 0..MAX_CONSECUTIVE_BAD_REQUESTS {
                    let msg = match i % 3 {
                        0 => Msg::ListSnapshots { source: String::new() },
                        1 => Msg::HashRange {
                            source: Some("vm1".into()),
                            snapshot: Some("s1".into()),
                            level: 9,
                            start_index: 0,
                            count: 1,
                        },
                        _ => Msg::BeginRestore {
                            source: "vm1".into(),
                            snapshot: "s1".into(),
                            mode: RestoreMode::Ranges {
                                ranges: vec![(0, (MAX_CLIENT_BLOCK_RANGES_TOTAL_BLOCKS + 1) as u32)],
                            },
                        },
                    };
                    let r = sess.call_raw(&msg).unwrap();
                    assert!(matches!(r, Msg::Error { code: ErrorCode::BadRequest, .. }), "iter {i}: {r:?}");
                }
                let eof = sess.reader.recv();
                assert!(
                    matches!(eof, Err(strata_proto::Error::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                    "expected EOF after {MAX_CONSECUTIVE_BAD_REQUESTS} consecutive bad requests, got {eof:?}"
                );
            },
        );
        assert_eq!(rpcs, 1);
    }

    #[test]
    fn local_bad_request_refreshes_after_slow_rpc_and_enforces_idle_timeout() {
        let idle = Duration::from_millis(120);
        let rpcs = with_authed_netd_timeout(
            idle,
            0usize,
            |rpcs, req| match req {
                ZReq::ListSources => {
                    *rpcs += 1;
                    if *rpcs == 1 {
                        // Exceeds `idle` inside a single zfsd RPC to verify post-completion refresh.
                        std::thread::sleep(Duration::from_millis(160));
                    }
                    (ZResp::ListEnd, None)
                }
                other => panic!("unexpected ZReq: {other:?}"),
            },
            |sess| {
                assert_eq!(sess.call(&Msg::ListSources).unwrap(), Msg::Sources(Vec::new()));
                // Immediately after the slow RPC finishes, a single bad_request must NOT trip idle.
                let r = sess.call_raw(&Msg::ListSnapshots { source: String::new() }).unwrap();
                assert!(matches!(r, Msg::Error { code: ErrorCode::BadRequest, .. }), "{r:?}");
                assert_eq!(sess.call(&Msg::ListSources).unwrap(), Msg::Sources(Vec::new()));

                // Periodic local bad requests keep `last_msg_at` fresh (< idle) and stay below
                // MAX_CONSECUTIVE_BAD_REQUESTS, yet must still close once `last_rpc` exceeds `idle`.
                let mut closed_at = None;
                for i in 1..MAX_CONSECUTIVE_BAD_REQUESTS {
                    std::thread::sleep(Duration::from_millis(45));
                    let r = sess.call_raw(&Msg::ListSnapshots { source: String::new() }).unwrap();
                    assert!(matches!(r, Msg::Error { code: ErrorCode::BadRequest, .. }), "iter {i}: {r:?}");
                    if matches!(
                        sess.reader.recv_timeout(Duration::from_millis(20)),
                        Err(strata_proto::Error::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
                    ) {
                        closed_at = Some(i);
                        break;
                    }
                }
                let closed_at = closed_at.expect("expected EOF once zfsd RPC idle timeout elapsed");
                assert!(
                    closed_at < MAX_CONSECUTIVE_BAD_REQUESTS,
                    "closed only at spam cap ({closed_at}) instead of RPC idle timeout"
                );
            },
        );
        assert_eq!(rpcs, 2);

        // Completely silent client must also be closed once `idle` elapses without sending any Msg.
        let idle_silent = Duration::from_millis(80);
        with_authed_netd_timeout(
            idle_silent,
            (),
            |_, req| panic!("unexpected ZReq on silent session: {req:?}"),
            |sess| {
                let t0 = Instant::now();
                let eof = sess.reader.recv_timeout(Duration::from_secs(2));
                assert!(
                    matches!(eof, Err(strata_proto::Error::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                    "expected EOF on idle session, got {eof:?}"
                );
                assert!(t0.elapsed() >= Duration::from_millis(50) && t0.elapsed() < Duration::from_secs(2));
            },
        );
    }

    #[test]
    fn local_rejects_snapshot_hash_range_during_backup_and_pre_partition_disk_ops() {
        let block_rpcs = with_authed_netd(
            0usize,
            |rpcs, req| match req {
                ZReq::BeginBackup { .. } => {
                    *rpcs += 1;
                    (ZResp::Ready { server_gen: 0, head: None, resume: None, in_progress: false }, None)
                }
                ZReq::Abort => {
                    *rpcs += 1;
                    (ZResp::Ok, None)
                }
                other => panic!("unexpected ZReq forwarded to zfsd: {other:?}"),
            },
            |sess| {
                let ready = sess
                    .call(&Msg::BeginBackup {
                        source: "vm1".into(),
                        kind: SourceKind::Block,
                        raw: false,
                        geometry: Some(BlockGeometry { size_bytes: 65536, block_size: 4096 }),
                        base_gen: None,
                    })
                    .unwrap();
                assert!(matches!(ready, Msg::Ready { .. }), "{ready:?}");

                // Snapshot HashRange during an active backup must be rejected locally without
                // reaching zfsd (which would treat it as HandleErr::Fatal and orphan the worker).
                let r = sess
                    .call_raw(&Msg::HashRange {
                        source: Some("vm1".into()),
                        snapshot: Some("s1".into()),
                        level: 0,
                        start_index: 0,
                        count: 1,
                    })
                    .unwrap();
                assert!(
                    matches!(r, Msg::Error { code: ErrorCode::BadRequest, ref message } if message.contains("active backup")),
                    "{r:?}"
                );
                sess.abort_and_wait(Duration::from_secs(2)).unwrap();
            },
        );
        assert_eq!(block_rpcs, 2);

        let geom = BlockGeometry { size_bytes: 65536, block_size: 4096 };
        let (part_selects, hash_calls) = with_authed_netd(
            (0usize, 0usize),
            |(selects, hashes), req| match req {
                ZReq::BeginBackup { .. } => {
                    (ZResp::Ready { server_gen: 0, head: None, resume: None, in_progress: false }, None)
                }
                ZReq::SelectPartition { ref part, .. } => {
                    *selects += 1;
                    if part == "p1" {
                        (ZResp::PartitionReady { in_progress: false }, None)
                    } else {
                        (ZResp::error(ErrorCode::BadRequest, "unknown partition"), None)
                    }
                }
                ZReq::HashRange { .. } => {
                    *hashes += 1;
                    (ZResp::HashChunk { hashes: vec![[0u8; 16]] }, None)
                }
                ZReq::Abort => (ZResp::Ok, None),
                other => panic!("unexpected ZReq forwarded to zfsd: {other:?}"),
            },
            |sess| {
                let ready = sess
                    .call(&Msg::BeginBackup {
                        source: "disk0".into(),
                        kind: SourceKind::Disk,
                        raw: false,
                        geometry: None,
                        base_gen: None,
                    })
                    .unwrap();
                assert!(matches!(ready, Msg::Ready { .. }), "{ready:?}");

                let pre_part_ops = [
                    Msg::Extent { offset: 0, data: vec![0xAA; 4096], hashes: vec![[1u8; 16]] },
                    Msg::Discard { offset: 0, len: 4096 },
                    Msg::Checkpoint { seq: 1 },
                    Msg::HashRange { source: Some("disk0".into()), snapshot: None, level: 0, start_index: 0, count: 1 },
                ];
                for op in &pre_part_ops {
                    let r = sess.call_raw(op).unwrap();
                    assert!(
                        matches!(r, Msg::Error { code: ErrorCode::BadRequest, ref message } if message.contains("active partition")),
                        "op {op:?}: unexpected reply {r:?}"
                    );
                }

                // Once SelectPartition succeeds, backup HashRange reaches zfsd cleanly.
                let pr = sess.call(&Msg::SelectPartition { part: "p1".into(), geometry: geom }).unwrap();
                assert!(matches!(pr, Msg::PartitionReady { in_progress: false }), "{pr:?}");
                let hr = sess
                    .call(&Msg::HashRange {
                        source: Some("disk0".into()),
                        snapshot: None,
                        level: 0,
                        start_index: 0,
                        count: 1,
                    })
                    .unwrap();
                assert!(matches!(hr, Msg::HashRangeReply { ref hashes } if hashes.len() == 1), "{hr:?}");

                // A subsequent failed SelectPartition clears `partition_selected`, so Extent is
                // rejected locally again without calling StartBlockWrite.
                let bad_sel = sess.call_raw(&Msg::SelectPartition { part: "missing".into(), geometry: geom }).unwrap();
                assert!(matches!(bad_sel, Msg::Error { code: ErrorCode::BadRequest, .. }), "{bad_sel:?}");
                let post_fail =
                    sess.call_raw(&Msg::Extent { offset: 0, data: vec![0xBB; 4096], hashes: vec![[2u8; 16]] }).unwrap();
                assert!(
                    matches!(post_fail, Msg::Error { code: ErrorCode::BadRequest, ref message } if message.contains("active partition")),
                    "{post_fail:?}"
                );
                sess.abort_and_wait(Duration::from_secs(2)).unwrap();
            },
        );
        assert_eq!((part_selects, hash_calls), (2, 1));
    }

    #[test]
    fn zfsd_error_and_idle_hangup_terminate_session_without_extra_client_frame() {
        let cases = [
            ("list_sources_err", Msg::ListSources),
            (
                "hash_range_err",
                Msg::HashRange {
                    source: Some("vm1".into()),
                    snapshot: Some("s1".into()),
                    level: 0,
                    start_index: 0,
                    count: 1,
                },
            ),
            (
                "ranges_restore_err",
                Msg::BeginRestore {
                    source: "vm1".into(),
                    snapshot: "s1".into(),
                    mode: RestoreMode::Ranges { ranges: vec![(0, 1)] },
                },
            ),
        ];

        for (label, req_msg) in cases {
            let srv_seed = Ed25519Seed::generate();
            let srv_pk = srv_seed.public_key();
            let cli_seed = Ed25519Seed::generate();
            let cli_pk = cli_seed.public_key();

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let (zfsd_end, worker_zfsd_end) = LocalSock::pair().unwrap();

            let zfsd_t = std::thread::spawn(move || {
                let mut nonce = [0u8; 32];
                while let Some(rcv) = zfsd_end.recv().unwrap() {
                    let req = ZReq::decode(&rcv.msg).unwrap();
                    let (resp, hangup) = match req {
                        ZReq::GetServerKey => (ZResp::ServerKey { pubkey: srv_pk.0 }, false),
                        ZReq::SignTlsServerVerify { payload } => {
                            (ZResp::Signed { sig: srv_seed.sign(&payload) }, false)
                        }
                        ZReq::Challenge => {
                            nonce = random32();
                            (ZResp::Challenge { nonce }, false)
                        }
                        ZReq::VerifyClient { version, client, tls_ekm, pubkey, sig } => {
                            let msg = client_auth_message(&srv_pk, &tls_ekm, &nonce);
                            assert_eq!(version, PROTOCOL_VERSION);
                            assert_eq!(client, "nas");
                            assert_eq!(pubkey, cli_pk.0);
                            cli_pk.verify(msg.as_slice(), &sig).unwrap();
                            (ZResp::Authenticated { version: PROTOCOL_VERSION, role: Role::ReadWrite }, false)
                        }
                        _ => (ZResp::error(ErrorCode::Forbidden, "restore token revoked"), true),
                    };
                    zfsd_end.send(&resp.encode().unwrap(), &[]).unwrap();
                    if hangup {
                        drop(zfsd_end);
                        return;
                    }
                }
            });

            let c_tcp = TcpStream::connect(addr).unwrap();
            let (s_tcp, _) = listener.accept().unwrap();
            let srv_t = std::thread::spawn(move || serve_connected(s_tcp, worker_zfsd_end, false));

            let (mut sess, role) = client_handshake(c_tcp, srv_pk, "nas", Compression::Off, 1, None, |ekm, nonce| {
                let msg = client_auth_message(&srv_pk, ekm, nonce);
                Ok((cli_pk.0, cli_seed.sign(msg.as_slice())))
            })
            .unwrap();
            assert_eq!(role, Role::ReadWrite);

            let reply = sess.call_raw(&req_msg).unwrap();
            assert!(
                matches!(reply, Msg::Error { code: ErrorCode::Forbidden, ref message } if message.contains("revoked")),
                "{label}: unexpected reply {reply:?}"
            );
            // Without sending another client frame, netd must close immediately on zfsd hangup.
            let eof = sess.reader.recv_timeout(Duration::from_secs(2));
            assert!(
                matches!(eof, Err(strata_proto::Error::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof),
                "{label}: expected EOF right after ZResp::Error + zfsd hangup, got {eof:?}"
            );
            drop(sess);
            srv_t.join().unwrap().unwrap();
            zfsd_t.join().unwrap();
        }
    }
}
