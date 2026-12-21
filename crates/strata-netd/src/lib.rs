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
use strata_blockio::hash::{MAX_BLOCK_SIZE_BYTES, MAX_DISCARD_BYTES, MAX_EXTENT_BYTES};
use strata_blockio::pipe::{MAX_EXTENT_HASHES, ReadOp, WriteOp};
use strata_proto::crypto::Ed25519PublicKey;
use strata_proto::fault;
use strata_proto::hs::server_handshake;
use strata_proto::local::{LocalSock, MAX_CLIENT_HASH_RANGE};
use strata_proto::msg::{ErrorCode, HeadRef, MAX_LAYOUT_BYTES, Msg, RestoreMode, SourceInfo, SourceKind, ZFS_CHUNK};
use strata_proto::names::valid_name;
use strata_proto::session::{Compression, Session};
use strata_proto::zipc::{BLOCK_RANGES_MAX, LAYOUT_IPC_CHUNK, SNAP_MAX, ZReq, ZResp};

use crate::limit::{PreAuthPermit, RateLimiter};

const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const COMPRESS_THREADS: usize = 2;
/// Forwarded-byte count at which the `netd.receive.midstream` fault point fires.
const MIDSTREAM: u64 = 1 << 20;
// 96 * 16 = 1536 bytes fits well within LOCAL_MSG (2048 B) and HASH_CHUNK_MAX (120).
const HASH_RANGE_IPC_CHUNK: u32 = 96;
const MAX_CLIENT_BLOCK_RANGES: usize = 4096;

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

    fn get_disk_layout(&self, source: String, snapshot: String) -> anyhow::Result<Result<Vec<u8>, Msg>> {
        let sock = self.sock.lock().unwrap();
        let msg = ZReq::GetDiskLayout { source, snapshot }.encode()?;
        sock.send(&msg, &[])?;
        let mut out = Vec::new();
        loop {
            let r = sock.recv()?.context("zfsd closed the connection")?;
            let resp = ZResp::decode(&r.msg)?;
            match resp {
                ZResp::ListEnd => return Ok(Ok(out)),
                ZResp::Error { code, message } => return Ok(Err(Msg::Error { code, message })),
                ZResp::DiskLayoutChunk { data } => {
                    if out.len().saturating_add(data.len()) > MAX_LAYOUT_BYTES {
                        bail!("zfsd disk layout exceeded {MAX_LAYOUT_BYTES} bytes");
                    }
                    out.extend_from_slice(&data);
                }
                other => bail!("unexpected zfsd reply to GetDiskLayout: {other:?}"),
            }
        }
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
    Disk { pipe: Option<File> },
}

fn ready(s: &mut Session, r: ZResp, kind: SourceKind) -> anyhow::Result<Option<Backup>> {
    match r {
        ZResp::Ready { server_gen, head, resume, in_progress } => {
            s.writer.send_now(&Msg::Ready {
                server_gen,
                head: head.map(|(name, guid)| HeadRef { name, guid }),
                resume,
                in_progress,
            })?;
            Ok(Some(match kind {
                SourceKind::Block => Backup::Block { pipe: None },
                SourceKind::Disk => Backup::Disk { pipe: None },
                SourceKind::Dataset | SourceKind::Zvol => Backup::Dataset { rx: None },
            }))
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
            Msg::CheckBlockHead { source } => {
                if !valid_name(&source) {
                    s.writer
                        .send_now(&Msg::Error { code: ErrorCode::BadRequest, message: "invalid source name".into() })?;
                    continue;
                }
                let reply = match z.call(&ZReq::CheckBlockHead { source })? {
                    ZResp::BlockHead { server_gen, head, in_progress } => {
                        Msg::BlockHead { server_gen, head, in_progress }
                    }
                    other => zresp_to_msg(other),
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
                if kind == SourceKind::Block
                    && let Some(geom) = geometry
                    && geom.size_bytes > MAX_BLOCK_SIZE_BYTES
                {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: format!("size_bytes {} exceeds maximum {MAX_BLOCK_SIZE_BYTES}", geom.size_bytes),
                    })?;
                    continue;
                }
                if kind == SourceKind::Disk {
                    if raw {
                        s.writer.send_now(&Msg::Error {
                            code: ErrorCode::BadRequest,
                            message: "raw streams are not valid for disk sources".into(),
                        })?;
                        continue;
                    }
                    if geometry.is_some() {
                        s.writer.send_now(&Msg::Error {
                            code: ErrorCode::BadRequest,
                            message: "disk backup must not specify top-level geometry".into(),
                        })?;
                        continue;
                    }
                }
                log::info!("{client}: backup of {source} ({kind:?}) requested");
                let r = z.call(&ZReq::BeginBackup { source, kind, raw, geometry, base_gen })?;
                backup = ready(&mut s, r, kind)?;
            }
            Msg::PutDiskLayout { layout } => {
                if !matches!(backup, Some(Backup::Disk { .. })) {
                    bail!("PutDiskLayout outside a disk backup");
                }
                if layout.len() > MAX_LAYOUT_BYTES {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: format!("disk layout exceeds {MAX_LAYOUT_BYTES} bytes"),
                    })?;
                    continue;
                }
                let mut err_msg: Option<Msg> = None;
                if layout.is_empty() {
                    match z.call(&ZReq::PutDiskLayoutChunk { data: Vec::new(), final_chunk: true })? {
                        ZResp::Ok => {}
                        other => err_msg = Some(zresp_to_msg(other)),
                    }
                } else {
                    let chunks: Vec<&[u8]> = layout.chunks(LAYOUT_IPC_CHUNK).collect();
                    let last = chunks.len() - 1;
                    for (i, chunk) in chunks.into_iter().enumerate() {
                        match z.call(&ZReq::PutDiskLayoutChunk { data: chunk.to_vec(), final_chunk: i == last })? {
                            ZResp::Ok => {}
                            other => {
                                err_msg = Some(zresp_to_msg(other));
                                break;
                            }
                        }
                    }
                }
                match err_msg {
                    Some(m) => s.writer.send_now(&m)?,
                    None => s.writer.send_now(&Msg::DiskLayoutAck)?,
                }
            }
            Msg::SelectPartition { part, geometry } => {
                if !matches!(backup, Some(Backup::Disk { .. })) {
                    bail!("SelectPartition outside a disk backup");
                }
                if !valid_name(&part) {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: "invalid partition name".into(),
                    })?;
                    continue;
                }
                if geometry.size_bytes > MAX_BLOCK_SIZE_BYTES {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: format!("size_bytes {} exceeds maximum {MAX_BLOCK_SIZE_BYTES}", geometry.size_bytes),
                    })?;
                    continue;
                }
                let Some(Backup::Disk { pipe }) = backup.as_mut() else { unreachable!() };
                if let Some(mut p) = pipe.take() {
                    let _ = WriteOp::Finish.write_to(&mut p);
                    drop(p);
                }
                match z.call(&ZReq::SelectPartition { part, geometry })? {
                    ZResp::PartitionReady { in_progress } => {
                        s.writer.send_now(&Msg::PartitionReady { in_progress })?;
                    }
                    other => {
                        if matches!(other, ZResp::Error { code: ErrorCode::Validation | ErrorCode::Internal, .. }) {
                            drop(backup.take());
                        }
                        s.writer.send_now(&zresp_to_msg(other))?;
                    }
                }
            }
            Msg::DiscardResume => {
                let kind = match &backup {
                    Some(Backup::Dataset { rx: None }) => SourceKind::Dataset,
                    Some(Backup::Block { pipe: None }) => SourceKind::Block,
                    Some(Backup::Disk { pipe: None }) => SourceKind::Disk,
                    _ => bail!("DiscardResume outside a backup that hasn't started streaming"),
                };
                let r = z.call(&ZReq::DiscardResume)?;
                backup = ready(&mut s, r, kind)?;
            }
            Msg::ZfsChunk(data) => {
                let Some(Backup::Dataset { rx }) = backup.as_mut() else {
                    bail!("ZfsChunk outside a dataset backup");
                };
                if rx.is_none() {
                    let (resp, fd) = z.call_fd(&ZReq::StartReceive, None)?;
                    match (resp, fd) {
                        (ZResp::ReceiveReady, Some(fd)) => {
                            fault::point("netd.receive.started");
                            *rx = Some(Receiving { pipe: File::from(fd), forwarded: 0 });
                        }
                        (other, _) => {
                            s.writer.send_now(&zresp_to_msg(other))?;
                            backup = None;
                            continue;
                        }
                    }
                }
                let rx = rx.as_mut().unwrap();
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
            }
            Msg::Extent { offset, data, hashes } => {
                if !matches!(backup, Some(Backup::Block { .. } | Backup::Disk { .. })) {
                    bail!("Extent outside a block or disk backup");
                }
                if data.len() > MAX_EXTENT_BYTES || hashes.len() > MAX_EXTENT_HASHES {
                    drop(backup.take());
                    let _ = z.call(&ZReq::Abort)?;
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: format!(
                            "extent exceeds bounds (data {} > {MAX_EXTENT_BYTES} or hashes {} > {MAX_EXTENT_HASHES})",
                            data.len(),
                            hashes.len()
                        ),
                    })?;
                    return Ok(());
                }
                let Some(Backup::Block { pipe } | Backup::Disk { pipe }) = backup.as_mut() else { unreachable!() };
                let p = match ensure_block_pipe(z, pipe)? {
                    Ok(p) => p,
                    Err(m) => {
                        backup = None;
                        s.writer.send_now(&m)?;
                        continue;
                    }
                };
                if let Err(e) = (WriteOp::Extent { offset, hashes, data }).write_to(p) {
                    drop(backup.take());
                    abort_after_pipe_err(&mut s, z, client, "block write pipe closed", e)?;
                    return Ok(());
                }
            }
            Msg::Discard { offset, len } => {
                if !matches!(backup, Some(Backup::Block { .. } | Backup::Disk { .. })) {
                    bail!("Discard outside a block or disk backup");
                }
                if len > MAX_DISCARD_BYTES {
                    drop(backup.take());
                    let _ = z.call(&ZReq::Abort)?;
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: format!("discard length {len} exceeds {MAX_DISCARD_BYTES}"),
                    })?;
                    return Ok(());
                }
                let Some(Backup::Block { pipe } | Backup::Disk { pipe }) = backup.as_mut() else { unreachable!() };
                let p = match ensure_block_pipe(z, pipe)? {
                    Ok(p) => p,
                    Err(m) => {
                        backup = None;
                        s.writer.send_now(&m)?;
                        continue;
                    }
                };
                if let Err(e) = (WriteOp::Discard { offset, len }).write_to(p) {
                    drop(backup.take());
                    abort_after_pipe_err(&mut s, z, client, "block write pipe closed", e)?;
                    return Ok(());
                }
            }
            Msg::Checkpoint { seq } => {
                let Some(Backup::Block { pipe } | Backup::Disk { pipe }) = backup.as_mut() else {
                    bail!("Checkpoint outside a block or disk backup");
                };
                let p = match ensure_block_pipe(z, pipe)? {
                    Ok(p) => p,
                    Err(m) => {
                        backup = None;
                        s.writer.send_now(&m)?;
                        continue;
                    }
                };
                if let Err(e) = (WriteOp::Checkpoint { seq }).write_to(p) {
                    drop(backup.take());
                    abort_after_pipe_err(&mut s, z, client, "block write pipe closed", e)?;
                    return Ok(());
                }
                match z.call(&ZReq::BlockCheckpoint { seq })? {
                    ZResp::CheckpointAck { seq } => s.writer.send_now(&Msg::CheckpointAck { seq })?,
                    other => {
                        drop(backup.take());
                        s.writer.send_now(&zresp_to_msg(other))?;
                    }
                }
            }
            Msg::HashRange { source, snapshot, level, start_index, count } => {
                if level > 1 {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: format!("invalid hash level {level}"),
                    })?;
                    continue;
                }
                if count > MAX_CLIENT_HASH_RANGE {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: format!("hash range count {count} exceeds {MAX_CLIENT_HASH_RANGE}"),
                    })?;
                    continue;
                }
                if snapshot.is_none() && !matches!(backup, Some(Backup::Block { .. } | Backup::Disk { .. })) {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: "HashRange without snapshot requires an active block backup".into(),
                    })?;
                    continue;
                }
                let mut all = Vec::with_capacity(count as usize);
                let mut cur = start_index;
                let mut rem = count;
                let mut err_msg: Option<Msg> = None;
                let mut first = true;
                while first || rem > 0 {
                    first = false;
                    let chunk = rem.min(HASH_RANGE_IPC_CHUNK);
                    match z.call(&ZReq::HashRange {
                        source: source.clone(),
                        snapshot: snapshot.clone(),
                        level,
                        start_index: cur,
                        count: chunk,
                    })? {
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
                            if snapshot.is_none()
                                && matches!(
                                    other,
                                    ZResp::Error { code: ErrorCode::Validation | ErrorCode::Internal, .. }
                                )
                            {
                                drop(backup.take());
                            }
                            err_msg = Some(zresp_to_msg(other));
                            break;
                        }
                    }
                }
                match err_msg {
                    Some(m) => s.writer.send_now(&m)?,
                    None => s.writer.send_now(&Msg::HashRangeReply { hashes: all })?,
                }
            }
            Msg::GetDiskLayout { source, snapshot } => {
                if backup.is_some() {
                    bail!("GetDiskLayout during a backup");
                }
                if !valid_name(&source) || !valid_snap_arg(&snapshot) {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: "invalid source or snapshot name".into(),
                    })?;
                    continue;
                }
                let reply = match z.get_disk_layout(source, snapshot)? {
                    Ok(layout) => Msg::DiskLayout { layout },
                    Err(m) => m,
                };
                s.writer.send_now(&reply)?;
            }
            Msg::HashPartitionRange { source, snapshot, part, level, start_index, count } => {
                if backup.is_some() {
                    bail!("HashPartitionRange during a backup");
                }
                if !valid_name(&source) || !valid_name(&part) || !valid_snap_arg(&snapshot) {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: "invalid source, snapshot, or partition name".into(),
                    })?;
                    continue;
                }
                if level > 1 {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: format!("invalid hash level {level}"),
                    })?;
                    continue;
                }
                if count > MAX_CLIENT_HASH_RANGE {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: format!("hash range count {count} exceeds {MAX_CLIENT_HASH_RANGE}"),
                    })?;
                    continue;
                }
                let mut all = Vec::with_capacity(count as usize);
                let mut cur = start_index;
                let mut rem = count;
                let mut err_msg: Option<Msg> = None;
                let mut first = true;
                while first || rem > 0 {
                    first = false;
                    let chunk = rem.min(HASH_RANGE_IPC_CHUNK);
                    match z.call(&ZReq::HashPartitionRange {
                        source: source.clone(),
                        snapshot: snapshot.clone(),
                        part: part.clone(),
                        level,
                        start_index: cur,
                        count: chunk,
                    })? {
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
                            err_msg = Some(zresp_to_msg(other));
                            break;
                        }
                    }
                }
                match err_msg {
                    Some(m) => s.writer.send_now(&m)?,
                    None => s.writer.send_now(&Msg::HashRangeReply { hashes: all })?,
                }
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
                    Backup::Block { pipe } | Backup::Disk { pipe } => {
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
                log::info!("{client}: restore of {source}@{snapshot} requested");
                match mode {
                    RestoreMode::Full | RestoreMode::Delta { .. } => {
                        let from = match mode {
                            RestoreMode::Full => None,
                            RestoreMode::Delta { from } => Some(from),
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
                                    let n = {
                                        let Msg::ZfsChunk(ref mut buf) = chunk else { unreachable!() };
                                        buf.resize(ZFS_CHUNK, 0);
                                        loop {
                                            match pipe.read(buf) {
                                                Ok(n) => break n,
                                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                                Err(e) => return Err(e.into()),
                                            }
                                        }
                                    };
                                    if n == 0 {
                                        break;
                                    }
                                    if let Msg::ZfsChunk(ref mut buf) = chunk {
                                        buf.truncate(n);
                                    }
                                    s.writer.send(&chunk)?;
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
                            (ZResp::BlockRestoreReady { size_bytes, block_size }, Some(fd)) => {
                                s.writer.send_now(&Msg::BlockRestoreReady { size_bytes, block_size })?;
                                let pipe_err = forward_block_restore_pipe(&mut s, fd)?;
                                s.writer.flush()?;
                                let reply = match (z.call(&ZReq::RestoreStatus)?, pipe_err) {
                                    (ZResp::Ok, None) => Msg::RestoreDone,
                                    (ZResp::Ok, Some(e)) => Msg::Error { code: ErrorCode::Internal, message: e },
                                    (other, _) => zresp_to_msg(other),
                                };
                                s.writer.send_now(&reply)?;
                            }
                            (other, _) => s.writer.send_now(&zresp_to_msg(other))?,
                        }
                    }
                    RestoreMode::Ranges { ranges } => {
                        forward_ranges_restore(&mut s, z, &ranges, |chunk| ZReq::BeginBlockRanges {
                            source: source.clone(),
                            snapshot: snapshot.clone(),
                            ranges: chunk.to_vec(),
                        })?;
                    }
                }
            }
            Msg::BeginPartitionRestore { source, snapshot, part, mode } => {
                if backup.is_some() {
                    bail!("BeginPartitionRestore during a backup");
                }
                if !valid_name(&source) || !valid_name(&part) || !valid_snap_arg(&snapshot) {
                    s.writer.send_now(&Msg::Error {
                        code: ErrorCode::BadRequest,
                        message: "invalid source, snapshot, or partition name".into(),
                    })?;
                    continue;
                }
                log::info!("{client}: partition restore of {source}/{part}@{snapshot} requested");
                match mode {
                    RestoreMode::Full | RestoreMode::Delta { .. } => {
                        let from = match mode {
                            RestoreMode::Full => None,
                            RestoreMode::Delta { from } => {
                                if !valid_snap_arg(&from) {
                                    s.writer.send_now(&Msg::Error {
                                        code: ErrorCode::BadRequest,
                                        message: "invalid delta base snapshot name".into(),
                                    })?;
                                    continue;
                                }
                                Some(from)
                            }
                            RestoreMode::Ranges { .. } => unreachable!(),
                        };
                        match z.call_fd(&ZReq::BeginPartitionRestore { source, snapshot, part, from }, None)? {
                            (ZResp::BlockRestoreReady { size_bytes, block_size }, Some(fd)) => {
                                s.writer.send_now(&Msg::BlockRestoreReady { size_bytes, block_size })?;
                                let pipe_err = forward_block_restore_pipe(&mut s, fd)?;
                                s.writer.flush()?;
                                let reply = match (z.call(&ZReq::RestoreStatus)?, pipe_err) {
                                    (ZResp::Ok, None) => Msg::RestoreDone,
                                    (ZResp::Ok, Some(e)) => Msg::Error { code: ErrorCode::Internal, message: e },
                                    (other, _) => zresp_to_msg(other),
                                };
                                s.writer.send_now(&reply)?;
                            }
                            (other, _) => s.writer.send_now(&zresp_to_msg(other))?,
                        }
                    }
                    RestoreMode::Ranges { ranges } => {
                        forward_ranges_restore(&mut s, z, &ranges, |chunk| ZReq::BeginPartitionRanges {
                            source: source.clone(),
                            snapshot: snapshot.clone(),
                            part: part.clone(),
                            ranges: chunk.to_vec(),
                        })?;
                    }
                }
            }
            other => bail!("unexpected message {other:?}"),
        }
    }
}

fn forward_ranges_restore(
    s: &mut Session,
    z: &Zfsd,
    ranges: &[(u64, u32)],
    make_req: impl Fn(&[(u64, u32)]) -> ZReq,
) -> anyhow::Result<()> {
    if ranges.len() > MAX_CLIENT_BLOCK_RANGES {
        s.writer.send_now(&Msg::Error {
            code: ErrorCode::BadRequest,
            message: format!("block ranges count {} exceeds {MAX_CLIENT_BLOCK_RANGES}", ranges.len()),
        })?;
        return Ok(());
    }
    let chunks: Vec<&[(u64, u32)]> =
        if ranges.is_empty() { vec![&[][..]] } else { ranges.chunks(BLOCK_RANGES_MAX).collect() };
    let mut sent_ready = false;
    let mut failed = false;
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
                        s.writer.send_now(&Msg::Error { code: ErrorCode::Internal, message: e })?;
                        failed = true;
                        break;
                    }
                    (other, _) => {
                        s.writer.flush()?;
                        s.writer.send_now(&zresp_to_msg(other))?;
                        failed = true;
                        break;
                    }
                }
            }
            (other, _) => {
                s.writer.flush()?;
                s.writer.send_now(&zresp_to_msg(other))?;
                failed = true;
                break;
            }
        }
    }
    if !failed {
        s.writer.flush()?;
        s.writer.send_now(&Msg::RestoreDone)?;
    }
    Ok(())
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
            if let Some(mut c) = child_reap.lock().unwrap().take() {
                let _ = c.wait();
            }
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
