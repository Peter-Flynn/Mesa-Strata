//! Canonical fixed-size local IPC codecs (`strata_proto::local`) for Windows privilege-split
//! control pipes:
//! - `WReq` / `WResp`: `LocalSystem` `strata-svc` <-> AppContainer `strata-svc --net-child`
//!   (no long-term private keys or restore tokens ever cross into `--net-child`).
//! - `CliReq` / `CliResp`: `strata-cli` <-> `strata-svc` over `\\.\pipe\strata-svc`.

use std::io::{self, ErrorKind, Read, Write};

use strata_proto::crypto::{Role, TlsEkm};
use strata_proto::local::{Dec, Enc, LOCAL_MSG, LocalBuf, Malformed};
use strata_proto::msg::{BlockGeometry, ErrorCode, SnapshotInfo, SourceKind};
use strata_proto::names::MAX_NAME;
use strata_proto::session::Compression;
use zeroize::Zeroizing;

pub const ADMIN_PIPE_NAME: &str = r"\\.\pipe\strata-svc";

pub const ADDR_MAX: usize = 255;
pub const NAME_MAX: usize = MAX_NAME;
pub const VOLUME_MAX: usize = 128;
pub const SNAP_MAX: usize = 255;
pub const TEXT_MAX: usize = 512;
// 120 * 16 = 1920 bytes, leaving room for tag and length inside LOCAL_MSG (2048 B).
pub const HASH_CHUNK_MAX: usize = 120;
// 128 * 12 = 1536 bytes plus source (64 B) and snapshot (255 B) fits inside LOCAL_MSG (2048 B).
pub const BLOCK_RANGES_MAX: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockRestoreMode {
    Full,
    Delta { from: String },
    Ranges { ranges: Vec<(u64, u32)> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WReq {
    Init { server: String, server_pubkey: [u8; 32], client: String, compression: Compression },
    AuthSignature { pubkey: [u8; 32], sig: [u8; 64] },
    ListSources,
    ListSnapshots { source: String },
    BeginBlockBackup { source: String, geometry: BlockGeometry, base_gen: Option<u64> },
    DiscardResume,
    HashRange { source: Option<String>, snapshot: Option<String>, level: u8, start_index: u64, count: u32 },
    StartBlockWrite,
    BlockCheckpoint { seq: u64 },
    BlockCommit { generation: u64, interval_secs: Option<u64> },
    BeginBlockRestore { source: String, snapshot: String, mode: BlockRestoreMode },
    Rebase { source: String, snapshot: String },
    Abort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WResp {
    Ok,
    SignAuth { tls_ekm: TlsEkm, nonce: [u8; 32] },
    AuthOk { role: Role },
    Source { name: String, kind: SourceKind, snapshots: u32, newest: Option<SnapshotInfo> },
    Snapshot(SnapshotInfo),
    ListEnd,
    BlockReady { server_gen: u64, in_progress: bool },
    Busy { retry_after_ms: u32 },
    HashChunk { hashes: Vec<[u8; 16]> },
    CheckpointAck { seq: u64 },
    Committed { snapshot: String },
    BlockRestoreReady { size_bytes: u64, block_size: u32 },
    Restored,
    Error { code: ErrorCode, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceRunState {
    Idle,
    Running,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceStatus {
    pub name: String,
    pub volume: String,
    pub state: SourceRunState,
    pub last_run_unix: Option<i64>,
    pub next_run_unix: Option<i64>,
    pub last_snapshot: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliReq {
    Status,
    RunBackup { source: String },
    ListSources,
    ListSnapshots { source: String },
    ReloadConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliResp {
    Ok,
    Err { message: String },
    SourceStatus(SourceStatus),
    BackupDone { source: String, snapshot: String, blocks_sent: u64, blocks_discarded: u64, bytes_sent: u64 },
    Source { name: String, kind: SourceKind, snapshots: u32, newest: Option<SnapshotInfo> },
    Snapshot(SnapshotInfo),
    ListEnd,
}

fn comp_to(c: Compression) -> u8 {
    match c {
        Compression::Off => 0,
        Compression::Fast => 1,
        Compression::Wan => 2,
    }
}

fn comp_from(v: u8) -> Result<Compression, Malformed> {
    match v {
        0 => Ok(Compression::Off),
        1 => Ok(Compression::Fast),
        2 => Ok(Compression::Wan),
        _ => Err(Malformed("bad compression profile")),
    }
}

fn role_to(r: Role) -> u8 {
    match r {
        Role::ReadWrite => 0,
        Role::RestoreOnly => 1,
    }
}

fn role_from(v: u8) -> Result<Role, Malformed> {
    match v {
        0 => Ok(Role::ReadWrite),
        1 => Ok(Role::RestoreOnly),
        _ => Err(Malformed("bad role")),
    }
}

fn kind_to(k: SourceKind) -> u8 {
    match k {
        SourceKind::Dataset => 0,
        SourceKind::Zvol => 1,
        SourceKind::Block => 2,
    }
}

fn kind_from(v: u8) -> Result<SourceKind, Malformed> {
    match v {
        0 => Ok(SourceKind::Dataset),
        1 => Ok(SourceKind::Zvol),
        2 => Ok(SourceKind::Block),
        _ => Err(Malformed("bad source kind")),
    }
}

fn code_to(c: ErrorCode) -> u8 {
    match c {
        ErrorCode::BadRequest => 0,
        ErrorCode::Forbidden => 1,
        ErrorCode::NotFound => 2,
        ErrorCode::Conflict => 3,
        ErrorCode::Validation => 4,
        ErrorCode::Internal => 5,
    }
}

fn code_from(v: u8) -> Result<ErrorCode, Malformed> {
    match v {
        0 => Ok(ErrorCode::BadRequest),
        1 => Ok(ErrorCode::Forbidden),
        2 => Ok(ErrorCode::NotFound),
        3 => Ok(ErrorCode::Conflict),
        4 => Ok(ErrorCode::Validation),
        5 => Ok(ErrorCode::Internal),
        _ => Err(Malformed("bad error code")),
    }
}

fn state_to(s: SourceRunState) -> u8 {
    match s {
        SourceRunState::Idle => 0,
        SourceRunState::Running => 1,
        SourceRunState::Error => 2,
    }
}

fn state_from(v: u8) -> Result<SourceRunState, Malformed> {
    match v {
        0 => Ok(SourceRunState::Idle),
        1 => Ok(SourceRunState::Running),
        2 => Ok(SourceRunState::Error),
        _ => Err(Malformed("bad source run state")),
    }
}

fn put_opt_u64(e: &mut Enc, v: Option<u64>) {
    e.bool(v.is_some()).u64(v.unwrap_or(0));
}

fn get_opt_u64(d: &mut Dec) -> Result<Option<u64>, Malformed> {
    let has = d.bool()?;
    let v = d.u64()?;
    if !has && v != 0 {
        return Err(Malformed("absent u64 with content"));
    }
    Ok(has.then_some(v))
}

fn put_opt_i64(e: &mut Enc, v: Option<i64>) {
    e.bool(v.is_some()).i64(v.unwrap_or(0));
}

fn get_opt_i64(d: &mut Dec) -> Result<Option<i64>, Malformed> {
    let has = d.bool()?;
    let v = d.i64()?;
    if !has && v != 0 {
        return Err(Malformed("absent i64 with content"));
    }
    Ok(has.then_some(v))
}

fn empty_snapshot() -> SnapshotInfo {
    SnapshotInfo { name: String::new(), guid: 0, generation: 0, unix_time: 0, used_bytes: 0 }
}

fn put_snapshot(e: &mut Enc, s: &SnapshotInfo) {
    e.str(&s.name, SNAP_MAX).u64(s.guid).u64(s.generation).i64(s.unix_time).u64(s.used_bytes);
}

fn get_snapshot(d: &mut Dec) -> Result<SnapshotInfo, Malformed> {
    Ok(SnapshotInfo {
        name: d.str(SNAP_MAX)?,
        guid: d.u64()?,
        generation: d.u64()?,
        unix_time: d.i64()?,
        used_bytes: d.u64()?,
    })
}

fn get_opt_snapshot(d: &mut Dec, present: bool) -> Result<Option<SnapshotInfo>, Malformed> {
    let s = get_snapshot(d)?;
    if !present && s != empty_snapshot() {
        return Err(Malformed("absent snapshot with content"));
    }
    Ok(present.then_some(s))
}

fn sanitize_text(message: impl Into<String>) -> String {
    let mut m: String = message.into().replace('\0', " ");
    if m.len() > TEXT_MAX {
        let mut cut = TEXT_MAX;
        while !m.is_char_boundary(cut) {
            cut -= 1;
        }
        m.truncate(cut);
    }
    m
}

impl WReq {
    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            WReq::Init { server, server_pubkey, client, compression } => Enc::new(1)
                .str(server, ADDR_MAX)
                .bytes(server_pubkey)
                .str(client, NAME_MAX)
                .u8(comp_to(*compression))
                .finish(),
            WReq::AuthSignature { pubkey, sig } => Enc::new(2).bytes(pubkey).bytes(sig).finish(),
            WReq::ListSources => Enc::new(3).finish(),
            WReq::ListSnapshots { source } => Enc::new(4).str(source, NAME_MAX).finish(),
            WReq::BeginBlockBackup { source, geometry, base_gen } => {
                let mut e = Enc::new(5);
                e.str(source, NAME_MAX).u64(geometry.size_bytes).u32(geometry.block_size);
                put_opt_u64(&mut e, *base_gen);
                e.finish()
            }
            WReq::DiscardResume => Enc::new(6).finish(),
            WReq::HashRange { source, snapshot, level, start_index, count } => Enc::new(7)
                .opt_str(source.as_deref(), NAME_MAX)
                .opt_str(snapshot.as_deref(), SNAP_MAX)
                .u8(*level)
                .u64(*start_index)
                .u32(*count)
                .finish(),
            WReq::StartBlockWrite => Enc::new(8).finish(),
            WReq::BlockCheckpoint { seq } => Enc::new(9).u64(*seq).finish(),
            WReq::BlockCommit { generation, interval_secs } => {
                let mut e = Enc::new(10);
                e.u64(*generation);
                put_opt_u64(&mut e, *interval_secs);
                e.finish()
            }
            WReq::BeginBlockRestore { source, snapshot, mode } => {
                let mut e = Enc::new(11);
                e.str(source, NAME_MAX).str(snapshot, SNAP_MAX);
                match mode {
                    BlockRestoreMode::Full => e.u8(0),
                    BlockRestoreMode::Delta { from } => e.u8(1).str(from, SNAP_MAX),
                    BlockRestoreMode::Ranges { ranges } => {
                        if ranges.len() > BLOCK_RANGES_MAX {
                            return Err(Malformed("block ranges exceed BLOCK_RANGES_MAX"));
                        }
                        let mut raw = Vec::with_capacity(ranges.len() * 12);
                        for &(start, count) in ranges {
                            raw.extend_from_slice(&start.to_le_bytes());
                            raw.extend_from_slice(&count.to_le_bytes());
                        }
                        e.u8(2).var_bytes(&raw, BLOCK_RANGES_MAX * 12)
                    }
                };
                e.finish()
            }
            WReq::Rebase { source, snapshot } => Enc::new(12).str(source, NAME_MAX).str(snapshot, SNAP_MAX).finish(),
            WReq::Abort => Enc::new(13).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<WReq, Malformed> {
        let mut d = Dec::new(buf);
        let req = match d.u16()? {
            1 => WReq::Init {
                server: d.str(ADDR_MAX)?,
                server_pubkey: d.array()?,
                client: d.str(NAME_MAX)?,
                compression: comp_from(d.u8()?)?,
            },
            2 => WReq::AuthSignature { pubkey: d.array()?, sig: d.array()? },
            3 => WReq::ListSources,
            4 => WReq::ListSnapshots { source: d.str(NAME_MAX)? },
            5 => WReq::BeginBlockBackup {
                source: d.str(NAME_MAX)?,
                geometry: BlockGeometry { size_bytes: d.u64()?, block_size: d.u32()? },
                base_gen: get_opt_u64(&mut d)?,
            },
            6 => WReq::DiscardResume,
            7 => WReq::HashRange {
                source: d.opt_str(NAME_MAX)?,
                snapshot: d.opt_str(SNAP_MAX)?,
                level: d.u8()?,
                start_index: d.u64()?,
                count: d.u32()?,
            },
            8 => WReq::StartBlockWrite,
            9 => WReq::BlockCheckpoint { seq: d.u64()? },
            10 => WReq::BlockCommit { generation: d.u64()?, interval_secs: get_opt_u64(&mut d)? },
            11 => {
                let source = d.str(NAME_MAX)?;
                let snapshot = d.str(SNAP_MAX)?;
                let mode = match d.u8()? {
                    0 => BlockRestoreMode::Full,
                    1 => BlockRestoreMode::Delta { from: d.str(SNAP_MAX)? },
                    2 => {
                        let raw = d.var_bytes(BLOCK_RANGES_MAX * 12)?;
                        if !raw.len().is_multiple_of(12) {
                            return Err(Malformed("block ranges byte length not a multiple of 12"));
                        }
                        let ranges = raw
                            .as_chunks::<12>()
                            .0
                            .iter()
                            .map(|c| {
                                let start = u64::from_le_bytes(c[0..8].try_into().unwrap());
                                let count = u32::from_le_bytes(c[8..12].try_into().unwrap());
                                (start, count)
                            })
                            .collect();
                        BlockRestoreMode::Ranges { ranges }
                    }
                    _ => return Err(Malformed("bad block restore mode")),
                };
                WReq::BeginBlockRestore { source, snapshot, mode }
            }
            12 => WReq::Rebase { source: d.str(NAME_MAX)?, snapshot: d.str(SNAP_MAX)? },
            13 => WReq::Abort,
            _ => return Err(Malformed("unknown WReq tag")),
        };
        d.finish()?;
        Ok(req)
    }
}

impl WResp {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> WResp {
        WResp::Error { code, message: sanitize_text(message) }
    }

    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            WResp::Ok => Enc::new(1).finish(),
            WResp::SignAuth { tls_ekm, nonce } => Enc::new(2).bytes(&tls_ekm.0).bytes(nonce).finish(),
            WResp::AuthOk { role } => Enc::new(3).u8(role_to(*role)).finish(),
            WResp::Source { name, kind, snapshots, newest } => {
                let mut e = Enc::new(4);
                e.str(name, NAME_MAX).u8(kind_to(*kind)).u32(*snapshots).bool(newest.is_some());
                put_snapshot(&mut e, newest.as_ref().unwrap_or(&empty_snapshot()));
                e.finish()
            }
            WResp::Snapshot(s) => {
                let mut e = Enc::new(5);
                put_snapshot(&mut e, s);
                e.finish()
            }
            WResp::ListEnd => Enc::new(6).finish(),
            WResp::BlockReady { server_gen, in_progress } => Enc::new(7).u64(*server_gen).bool(*in_progress).finish(),
            WResp::Busy { retry_after_ms } => Enc::new(8).u32(*retry_after_ms).finish(),
            WResp::HashChunk { hashes } => {
                if hashes.len() > HASH_CHUNK_MAX {
                    return Err(Malformed("hash chunk exceeds HASH_CHUNK_MAX"));
                }
                Enc::new(9).var_bytes(hashes.as_flattened(), HASH_CHUNK_MAX * 16).finish()
            }
            WResp::CheckpointAck { seq } => Enc::new(10).u64(*seq).finish(),
            WResp::Committed { snapshot } => Enc::new(11).str(snapshot, SNAP_MAX).finish(),
            WResp::BlockRestoreReady { size_bytes, block_size } => {
                Enc::new(12).u64(*size_bytes).u32(*block_size).finish()
            }
            WResp::Restored => Enc::new(13).finish(),
            WResp::Error { code, message } => Enc::new(14).u8(code_to(*code)).str(message, TEXT_MAX).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<WResp, Malformed> {
        let mut d = Dec::new(buf);
        let resp = match d.u16()? {
            1 => WResp::Ok,
            2 => WResp::SignAuth { tls_ekm: TlsEkm(d.array()?), nonce: d.array()? },
            3 => WResp::AuthOk { role: role_from(d.u8()?)? },
            4 => {
                let name = d.str(NAME_MAX)?;
                let kind = kind_from(d.u8()?)?;
                let snapshots = d.u32()?;
                let has = d.bool()?;
                WResp::Source { name, kind, snapshots, newest: get_opt_snapshot(&mut d, has)? }
            }
            5 => WResp::Snapshot(get_snapshot(&mut d)?),
            6 => WResp::ListEnd,
            7 => WResp::BlockReady { server_gen: d.u64()?, in_progress: d.bool()? },
            8 => WResp::Busy { retry_after_ms: d.u32()? },
            9 => {
                let raw = d.var_bytes(HASH_CHUNK_MAX * 16)?;
                if !raw.len().is_multiple_of(16) {
                    return Err(Malformed("hash chunk byte length not a multiple of 16"));
                }
                WResp::HashChunk { hashes: raw.as_chunks::<16>().0.to_vec() }
            }
            10 => WResp::CheckpointAck { seq: d.u64()? },
            11 => WResp::Committed { snapshot: d.str(SNAP_MAX)? },
            12 => WResp::BlockRestoreReady { size_bytes: d.u64()?, block_size: d.u32()? },
            13 => WResp::Restored,
            14 => WResp::Error { code: code_from(d.u8()?)?, message: d.str(TEXT_MAX)? },
            _ => return Err(Malformed("unknown WResp tag")),
        };
        d.finish()?;
        Ok(resp)
    }
}

impl CliReq {
    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            CliReq::Status => Enc::new(1).finish(),
            CliReq::RunBackup { source } => Enc::new(2).str(source, NAME_MAX).finish(),
            CliReq::ListSources => Enc::new(3).finish(),
            CliReq::ListSnapshots { source } => Enc::new(4).str(source, NAME_MAX).finish(),
            CliReq::ReloadConfig => Enc::new(5).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<CliReq, Malformed> {
        let mut d = Dec::new(buf);
        let req = match d.u16()? {
            1 => CliReq::Status,
            2 => CliReq::RunBackup { source: d.str(NAME_MAX)? },
            3 => CliReq::ListSources,
            4 => CliReq::ListSnapshots { source: d.str(NAME_MAX)? },
            5 => CliReq::ReloadConfig,
            _ => return Err(Malformed("unknown CliReq tag")),
        };
        d.finish()?;
        Ok(req)
    }
}

impl CliResp {
    pub fn err(message: impl Into<String>) -> CliResp {
        CliResp::Err { message: sanitize_text(message) }
    }

    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            CliResp::Ok => Enc::new(1).finish(),
            CliResp::Err { message } => Enc::new(2).str(message, TEXT_MAX).finish(),
            CliResp::SourceStatus(st) => {
                let mut e = Enc::new(3);
                e.str(&st.name, NAME_MAX).str(&st.volume, VOLUME_MAX).u8(state_to(st.state));
                put_opt_i64(&mut e, st.last_run_unix);
                put_opt_i64(&mut e, st.next_run_unix);
                e.opt_str(st.last_snapshot.as_deref(), SNAP_MAX).opt_str(st.last_error.as_deref(), TEXT_MAX);
                e.finish()
            }
            CliResp::BackupDone { source, snapshot, blocks_sent, blocks_discarded, bytes_sent } => Enc::new(4)
                .str(source, NAME_MAX)
                .str(snapshot, SNAP_MAX)
                .u64(*blocks_sent)
                .u64(*blocks_discarded)
                .u64(*bytes_sent)
                .finish(),
            CliResp::Source { name, kind, snapshots, newest } => {
                let mut e = Enc::new(5);
                e.str(name, NAME_MAX).u8(kind_to(*kind)).u32(*snapshots).bool(newest.is_some());
                put_snapshot(&mut e, newest.as_ref().unwrap_or(&empty_snapshot()));
                e.finish()
            }
            CliResp::Snapshot(s) => {
                let mut e = Enc::new(6);
                put_snapshot(&mut e, s);
                e.finish()
            }
            CliResp::ListEnd => Enc::new(7).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<CliResp, Malformed> {
        let mut d = Dec::new(buf);
        let resp = match d.u16()? {
            1 => CliResp::Ok,
            2 => CliResp::Err { message: d.str(TEXT_MAX)? },
            3 => CliResp::SourceStatus(SourceStatus {
                name: d.str(NAME_MAX)?,
                volume: d.str(VOLUME_MAX)?,
                state: state_from(d.u8()?)?,
                last_run_unix: get_opt_i64(&mut d)?,
                next_run_unix: get_opt_i64(&mut d)?,
                last_snapshot: d.opt_str(SNAP_MAX)?,
                last_error: d.opt_str(TEXT_MAX)?,
            }),
            4 => CliResp::BackupDone {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                blocks_sent: d.u64()?,
                blocks_discarded: d.u64()?,
                bytes_sent: d.u64()?,
            },
            5 => {
                let name = d.str(NAME_MAX)?;
                let kind = kind_from(d.u8()?)?;
                let snapshots = d.u32()?;
                let has = d.bool()?;
                CliResp::Source { name, kind, snapshots, newest: get_opt_snapshot(&mut d, has)? }
            }
            6 => CliResp::Snapshot(get_snapshot(&mut d)?),
            7 => CliResp::ListEnd,
            _ => return Err(Malformed("unknown CliResp tag")),
        };
        d.finish()?;
        Ok(resp)
    }
}

pub fn write_local_frame<W: Write + ?Sized>(w: &mut W, buf: &LocalBuf) -> io::Result<()> {
    let mut frame = Zeroizing::new([0u8; 4 + LOCAL_MSG]);
    frame[0..4].copy_from_slice(&(LOCAL_MSG as u32).to_le_bytes());
    frame[4..].copy_from_slice(&buf[..]);
    w.write_all(&*frame)?;
    w.flush()
}

pub fn read_local_frame<R: Read + ?Sized>(r: &mut R) -> io::Result<Option<LocalBuf>> {
    let mut hdr = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match r.read(&mut hdr[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "truncated local frame length"));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > LOCAL_MSG {
        return Err(io::Error::new(ErrorKind::InvalidData, format!("invalid local frame length {len}")));
    }
    let mut buf = LocalBuf::zeroed();
    r.read_exact(&mut buf[..len])?;
    Ok(Some(buf))
}

pub fn send_wreq<W: Write + ?Sized>(w: &mut W, req: &WReq) -> anyhow::Result<()> {
    let buf = req.encode()?;
    write_local_frame(w, &buf)?;
    Ok(())
}

pub fn recv_wreq<R: Read + ?Sized>(r: &mut R) -> anyhow::Result<Option<WReq>> {
    match read_local_frame(r)? {
        Some(buf) => Ok(Some(WReq::decode(&buf)?)),
        None => Ok(None),
    }
}

pub fn send_wresp<W: Write + ?Sized>(w: &mut W, resp: &WResp) -> anyhow::Result<()> {
    let buf = resp.encode()?;
    write_local_frame(w, &buf)?;
    Ok(())
}

pub fn recv_wresp<R: Read + ?Sized>(r: &mut R) -> anyhow::Result<Option<WResp>> {
    match read_local_frame(r)? {
        Some(buf) => Ok(Some(WResp::decode(&buf)?)),
        None => Ok(None),
    }
}

pub fn send_cli_req<W: Write + ?Sized>(w: &mut W, req: &CliReq) -> anyhow::Result<()> {
    let buf = req.encode()?;
    write_local_frame(w, &buf)?;
    Ok(())
}

pub fn recv_cli_req<R: Read + ?Sized>(r: &mut R) -> anyhow::Result<Option<CliReq>> {
    match read_local_frame(r)? {
        Some(buf) => Ok(Some(CliReq::decode(&buf)?)),
        None => Ok(None),
    }
}

pub fn send_cli_resp<W: Write + ?Sized>(w: &mut W, resp: &CliResp) -> anyhow::Result<()> {
    let buf = resp.encode()?;
    write_local_frame(w, &buf)?;
    Ok(())
}

pub fn recv_cli_resp<R: Read + ?Sized>(r: &mut R) -> anyhow::Result<Option<CliResp>> {
    match read_local_frame(r)? {
        Some(buf) => Ok(Some(CliResp::decode(&buf)?)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn worker_and_cli_ipc_roundtrip_and_strictness() {
        let snap = SnapshotInfo {
            name: "strata-20261220T010000Z-g4".into(),
            guid: 42,
            generation: 4,
            unix_time: 1_797_728_400,
            used_bytes: 1_048_576,
        };

        let w_reqs = vec![
            WReq::Init {
                server: "backup.lan:7420".into(),
                server_pubkey: [0x11; 32],
                client: "win11".into(),
                compression: Compression::Wan,
            },
            WReq::AuthSignature { pubkey: [0x22; 32], sig: [0x33; 64] },
            WReq::ListSources,
            WReq::ListSnapshots { source: "sys".into() },
            WReq::BeginBlockBackup {
                source: "sys".into(),
                geometry: BlockGeometry { size_bytes: 1 << 32, block_size: 65_536 },
                base_gen: Some(7),
            },
            WReq::DiscardResume,
            WReq::HashRange {
                source: Some("sys".into()),
                snapshot: Some(snap.name.clone()),
                level: 1,
                start_index: 16,
                count: 64,
            },
            WReq::StartBlockWrite,
            WReq::BlockCheckpoint { seq: 3 },
            WReq::BlockCommit { generation: 8, interval_secs: Some(900) },
            WReq::BeginBlockRestore { source: "sys".into(), snapshot: snap.name.clone(), mode: BlockRestoreMode::Full },
            WReq::BeginBlockRestore {
                source: "sys".into(),
                snapshot: snap.name.clone(),
                mode: BlockRestoreMode::Delta { from: "strata-20261219T000000Z-g3".into() },
            },
            WReq::BeginBlockRestore {
                source: "sys".into(),
                snapshot: snap.name.clone(),
                mode: BlockRestoreMode::Ranges { ranges: (0..BLOCK_RANGES_MAX as u64).map(|i| (i * 16, 4)).collect() },
            },
            WReq::Rebase { source: "sys".into(), snapshot: snap.name.clone() },
            WReq::Abort,
        ];
        for r in &w_reqs {
            let enc = r.encode().unwrap();
            assert_eq!(&WReq::decode(&enc).unwrap(), r);
        }

        let w_resps = vec![
            WResp::Ok,
            WResp::SignAuth { tls_ekm: TlsEkm([0x44; 32]), nonce: [0x55; 32] },
            WResp::AuthOk { role: Role::ReadWrite },
            WResp::Source { name: "sys".into(), kind: SourceKind::Block, snapshots: 12, newest: Some(snap.clone()) },
            WResp::Source { name: "empty".into(), kind: SourceKind::Block, snapshots: 0, newest: None },
            WResp::Snapshot(snap.clone()),
            WResp::ListEnd,
            WResp::BlockReady { server_gen: 7, in_progress: true },
            WResp::Busy { retry_after_ms: 2500 },
            WResp::HashChunk { hashes: vec![[0xaa; 16]; HASH_CHUNK_MAX] },
            WResp::CheckpointAck { seq: 3 },
            WResp::Committed { snapshot: snap.name.clone() },
            WResp::BlockRestoreReady { size_bytes: 1 << 32, block_size: 65_536 },
            WResp::Restored,
            WResp::error(ErrorCode::Forbidden, "denied"),
        ];
        for r in &w_resps {
            let enc = r.encode().unwrap();
            assert_eq!(&WResp::decode(&enc).unwrap(), r);
        }

        let cli_reqs = vec![
            CliReq::Status,
            CliReq::RunBackup { source: "sys".into() },
            CliReq::ListSources,
            CliReq::ListSnapshots { source: "sys".into() },
            CliReq::ReloadConfig,
        ];
        for r in &cli_reqs {
            let enc = r.encode().unwrap();
            assert_eq!(&CliReq::decode(&enc).unwrap(), r);
        }

        let cli_resps = vec![
            CliResp::Ok,
            CliResp::err("reload failed"),
            CliResp::SourceStatus(SourceStatus {
                name: "sys".into(),
                volume: r"C:\".into(),
                state: SourceRunState::Idle,
                last_run_unix: Some(1_797_728_400),
                next_run_unix: Some(1_797_729_300),
                last_snapshot: Some(snap.name.clone()),
                last_error: None,
            }),
            CliResp::BackupDone {
                source: "sys".into(),
                snapshot: snap.name.clone(),
                blocks_sent: 120,
                blocks_discarded: 15,
                bytes_sent: 120 * 65_536,
            },
            CliResp::Source { name: "sys".into(), kind: SourceKind::Block, snapshots: 12, newest: Some(snap.clone()) },
            CliResp::Snapshot(snap),
            CliResp::ListEnd,
        ];
        for r in &cli_resps {
            let enc = r.encode().unwrap();
            assert_eq!(&CliResp::decode(&enc).unwrap(), r);
        }

        // Non-zero trailing padding must be rejected on decode.
        let mut bad = *CliReq::Status.encode().unwrap();
        bad[LOCAL_MSG - 1] = 1;
        assert!(CliReq::decode(&bad).is_err());

        // Over-limit hash chunk and block ranges must fail cleanly on encode.
        assert!(WResp::HashChunk { hashes: vec![[0; 16]; HASH_CHUNK_MAX + 1] }.encode().is_err());
        assert!(
            WReq::BeginBlockRestore {
                source: "sys".into(),
                snapshot: "s".into(),
                mode: BlockRestoreMode::Ranges { ranges: vec![(0, 1); BLOCK_RANGES_MAX + 1] },
            }
            .encode()
            .is_err()
        );
    }

    #[test]
    fn local_frame_io_roundtrip_and_bounds() {
        let mut wire = Vec::new();
        let r1 = WReq::ListSources;
        let r2 = WReq::Abort;
        send_wreq(&mut wire, &r1).unwrap();
        send_wreq(&mut wire, &r2).unwrap();

        let mut cur = Cursor::new(&wire);
        assert_eq!(recv_wreq(&mut cur).unwrap(), Some(r1));
        assert_eq!(recv_wreq(&mut cur).unwrap(), Some(r2));
        assert_eq!(recv_wreq(&mut cur).unwrap(), None);

        // Reject zero-length, oversized, and truncated frames.
        assert_eq!(
            read_local_frame(&mut Cursor::new(0u32.to_le_bytes())).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            read_local_frame(&mut Cursor::new(((LOCAL_MSG + 1) as u32).to_le_bytes())).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(read_local_frame(&mut Cursor::new([1u8, 2])).err().unwrap().kind(), ErrorKind::UnexpectedEof);
    }
}
