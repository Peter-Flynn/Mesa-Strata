//! netd <-> zfsd, admin <-> zfsd, and zfsd <-> mountd messages encoded as fixed-size local IPC
//! frames (see `local`).
//!
//! File descriptors travel with responses: `ReceiveReady` carries the write end of the
//! `strata-zvalidate` stdin pipe, `RestoreReady` carries the read end of the restore send pipe,
//! `BlockWriteReady` carries the write end of the block writer pipe, `BlockRestoreReady` carries
//! the read end of the block reader pipe, and `MountResp::Ok` (for `MountOpen`) carries `dir_fd`.

use crate::crypto::{Role, TLS13_VERIFY_MAX_LEN, TlsEkm};
use crate::local::{Dec, Enc, LOCAL_MSG, LocalBuf, Malformed};
use crate::msg::{BlockGeometry, ErrorCode, RejectReason, ResumePoint, SnapshotInfo, SourceKind};

pub const NAME_MAX: usize = crate::names::MAX_NAME;
/// ZFS limits a full dataset name, snapshot part included, to 255 bytes.
pub const SNAP_MAX: usize = 255;
pub const DS_MAX: usize = SNAP_MAX;
pub const TEXT_MAX: usize = 512;
// 120 * 16 = 1920 bytes, leaving room for tag and count inside LOCAL_MSG (2048 B).
pub const HASH_CHUNK_MAX: usize = 120;
// 128 * 12 = 1536 bytes plus source (64 B) and snapshot (255 B) fits inside LOCAL_MSG (2048 B).
pub const BLOCK_RANGES_MAX: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZReq {
    GetServerKey,
    SignTlsServerVerify { payload: Vec<u8> },
    Challenge,
    VerifyClient { version: u16, client: String, tls_ekm: TlsEkm, pubkey: [u8; 32], sig: [u8; 64] },
    ListSources,
    ListSnapshots { source: String },
    BeginBackup { source: String, kind: SourceKind, raw: bool, geometry: Option<BlockGeometry>, base_gen: Option<u64> },
    DiscardResume,
    StartReceive,
    Commit { generation: u64, interval_secs: Option<u64> },
    Abort,
    BeginRestore { source: String, snapshot: String, from: Option<String> },
    RestoreStatus,
    Rebase { source: String, snapshot: String },
    RegisterRestoreToken { client: String, pubkey: [u8; 32], ttl_secs: u64 },
    RevokeRestoreTokens { client: String },
    StartBlockWrite,
    BlockCheckpoint { seq: u64 },
    HashRange { source: Option<String>, snapshot: Option<String>, level: u8, start_index: u64, count: u32 },
    BeginBlockRanges { source: String, snapshot: String, ranges: Vec<(u64, u32)> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZResp {
    Ok,
    ServerKey { pubkey: [u8; 32] },
    Signed { sig: [u8; 64] },
    Challenge { nonce: [u8; 32] },
    Authenticated { version: u16, role: Role },
    Reject { reason: RejectReason },
    Source { name: String, kind: SourceKind, snapshots: u32, newest: Option<SnapshotInfo> },
    Snapshot(SnapshotInfo),
    ListEnd,
    Ready { server_gen: u64, head: Option<(String, u64)>, resume: Option<ResumePoint>, in_progress: bool },
    Busy { retry_after_ms: u32 },
    ReceiveReady,
    Committed { snapshot: String },
    RestoreReady { raw: bool },
    Error { code: ErrorCode, message: String },
    BlockWriteReady,
    CheckpointAck { seq: u64 },
    HashChunk { hashes: Vec<[u8; 16]> },
    BlockRestoreReady { size_bytes: u64, block_size: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountReq {
    MountOpen { dataset: String, readonly: bool },
    Unmount { dataset: String },
    SweepClones,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountResp {
    Ok,
    Err(String),
}

pub fn role_to(r: Role) -> u8 {
    match r {
        Role::ReadWrite => 0,
        Role::RestoreOnly => 1,
    }
}

pub fn role_from(v: u8) -> Result<Role, Malformed> {
    match v {
        0 => Ok(Role::ReadWrite),
        1 => Ok(Role::RestoreOnly),
        _ => Err(Malformed("bad role")),
    }
}

pub fn kind_to(k: SourceKind) -> u8 {
    match k {
        SourceKind::Dataset => 0,
        SourceKind::Zvol => 1,
        SourceKind::Block => 2,
    }
}

pub fn kind_from(v: u8) -> Result<SourceKind, Malformed> {
    match v {
        0 => Ok(SourceKind::Dataset),
        1 => Ok(SourceKind::Zvol),
        2 => Ok(SourceKind::Block),
        _ => Err(Malformed("bad source kind")),
    }
}

pub fn code_to(c: ErrorCode) -> u8 {
    match c {
        ErrorCode::BadRequest => 0,
        ErrorCode::Forbidden => 1,
        ErrorCode::NotFound => 2,
        ErrorCode::Conflict => 3,
        ErrorCode::Validation => 4,
        ErrorCode::Internal => 5,
    }
}

pub fn code_from(v: u8) -> Result<ErrorCode, Malformed> {
    Ok(match v {
        0 => ErrorCode::BadRequest,
        1 => ErrorCode::Forbidden,
        2 => ErrorCode::NotFound,
        3 => ErrorCode::Conflict,
        4 => ErrorCode::Validation,
        5 => ErrorCode::Internal,
        _ => return Err(Malformed("bad error code")),
    })
}

const REASONS: [RejectReason; 4] =
    [RejectReason::UnsupportedVersion, RejectReason::AuthFailed, RejectReason::Overloaded, RejectReason::Internal];

fn reason_to(r: RejectReason) -> u8 {
    REASONS.iter().position(|&x| x == r).unwrap() as u8
}

fn reason_from(v: u8) -> Result<RejectReason, Malformed> {
    REASONS.get(v as usize).copied().ok_or(Malformed("bad reject reason"))
}

fn sanitize_text(message: impl Into<String>) -> String {
    let mut message: String = message.into();
    if message.len() > TEXT_MAX {
        let mut cut = TEXT_MAX;
        while !message.is_char_boundary(cut) {
            cut -= 1;
        }
        message.truncate(cut);
    }
    message.replace('\0', " ")
}

pub fn put_snapshot(e: &mut Enc, s: &SnapshotInfo) {
    e.str(&s.name, SNAP_MAX).u64(s.guid).u64(s.generation).i64(s.unix_time).u64(s.used_bytes);
}

pub fn get_snapshot(d: &mut Dec) -> Result<SnapshotInfo, Malformed> {
    Ok(SnapshotInfo {
        name: d.str(SNAP_MAX)?,
        guid: d.u64()?,
        generation: d.u64()?,
        unix_time: d.i64()?,
        used_bytes: d.u64()?,
    })
}

const EMPTY_RESUME: ResumePoint = ResumePoint { fromguid: 0, toguid: 0, object: 0, offset: 0, raw: false };
const EMPTY_GEOM: BlockGeometry = BlockGeometry { size_bytes: 0, block_size: 0 };

pub fn empty_snapshot() -> SnapshotInfo {
    SnapshotInfo { name: String::new(), guid: 0, generation: 0, unix_time: 0, used_bytes: 0 }
}

pub fn get_opt_snapshot(d: &mut Dec, present: bool) -> Result<Option<SnapshotInfo>, Malformed> {
    let s = get_snapshot(d)?;
    if !present && s != empty_snapshot() {
        return Err(Malformed("absent snapshot with content"));
    }
    Ok(present.then_some(s))
}

pub fn put_resume(e: &mut Enc, r: Option<&ResumePoint>) {
    let r = r.map(|r| (true, *r)).unwrap_or((false, EMPTY_RESUME));
    e.bool(r.0).u64(r.1.fromguid).u64(r.1.toguid).u64(r.1.object).u64(r.1.offset).bool(r.1.raw);
}

pub fn get_resume(d: &mut Dec) -> Result<Option<ResumePoint>, Malformed> {
    let present = d.bool()?;
    let r = ResumePoint { fromguid: d.u64()?, toguid: d.u64()?, object: d.u64()?, offset: d.u64()?, raw: d.bool()? };
    if !present && r != EMPTY_RESUME {
        return Err(Malformed("absent resume point with content"));
    }
    Ok(present.then_some(r))
}

fn put_opt_u64(e: &mut Enc, v: Option<u64>) {
    e.bool(v.is_some()).u64(v.unwrap_or(0));
}

fn get_opt_u64(d: &mut Dec) -> Result<Option<u64>, Malformed> {
    let p = d.bool()?;
    let v = d.u64()?;
    if !p && v != 0 {
        return Err(Malformed("absent number with content"));
    }
    Ok(p.then_some(v))
}

fn put_opt_geometry(e: &mut Enc, g: Option<BlockGeometry>) {
    let (present, g) = g.map(|g| (true, g)).unwrap_or((false, EMPTY_GEOM));
    e.bool(present).u64(g.size_bytes).u32(g.block_size);
}

fn get_opt_geometry(d: &mut Dec) -> Result<Option<BlockGeometry>, Malformed> {
    let present = d.bool()?;
    let g = BlockGeometry { size_bytes: d.u64()?, block_size: d.u32()? };
    if !present && g != EMPTY_GEOM {
        return Err(Malformed("absent geometry with content"));
    }
    Ok(present.then_some(g))
}

impl ZReq {
    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            ZReq::GetServerKey => Enc::new(1).finish(),
            ZReq::SignTlsServerVerify { payload } => Enc::new(2).var_bytes(payload, TLS13_VERIFY_MAX_LEN).finish(),
            ZReq::Challenge => Enc::new(3).finish(),
            ZReq::VerifyClient { version, client, tls_ekm, pubkey, sig } => {
                Enc::new(4).u16(*version).str(client, NAME_MAX).bytes(&tls_ekm.0).bytes(pubkey).bytes(sig).finish()
            }
            ZReq::ListSources => Enc::new(5).finish(),
            ZReq::ListSnapshots { source } => Enc::new(6).str(source, NAME_MAX).finish(),
            ZReq::BeginBackup { source, kind, raw, geometry, base_gen } => {
                let mut e = Enc::new(7);
                e.str(source, NAME_MAX).u8(kind_to(*kind)).bool(*raw);
                put_opt_geometry(&mut e, *geometry);
                put_opt_u64(&mut e, *base_gen);
                e.finish()
            }
            ZReq::DiscardResume => Enc::new(8).finish(),
            ZReq::StartReceive => Enc::new(9).finish(),
            ZReq::Commit { generation, interval_secs } => {
                let mut e = Enc::new(10);
                e.u64(*generation);
                put_opt_u64(&mut e, *interval_secs);
                e.finish()
            }
            ZReq::Abort => Enc::new(11).finish(),
            ZReq::BeginRestore { source, snapshot, from } => {
                Enc::new(12).str(source, NAME_MAX).str(snapshot, SNAP_MAX).opt_str(from.as_deref(), SNAP_MAX).finish()
            }
            ZReq::RestoreStatus => Enc::new(13).finish(),
            ZReq::Rebase { source, snapshot } => Enc::new(14).str(source, NAME_MAX).str(snapshot, SNAP_MAX).finish(),
            ZReq::RegisterRestoreToken { client, pubkey, ttl_secs } => {
                Enc::new(15).str(client, NAME_MAX).bytes(pubkey).u64(*ttl_secs).finish()
            }
            ZReq::RevokeRestoreTokens { client } => Enc::new(16).str(client, NAME_MAX).finish(),
            ZReq::StartBlockWrite => Enc::new(17).finish(),
            ZReq::BlockCheckpoint { seq } => Enc::new(18).u64(*seq).finish(),
            ZReq::HashRange { source, snapshot, level, start_index, count } => Enc::new(19)
                .opt_str(source.as_deref(), NAME_MAX)
                .opt_str(snapshot.as_deref(), SNAP_MAX)
                .u8(*level)
                .u64(*start_index)
                .u32(*count)
                .finish(),
            ZReq::BeginBlockRanges { source, snapshot, ranges } => {
                if ranges.len() > BLOCK_RANGES_MAX {
                    return Err(Malformed("block ranges exceed BLOCK_RANGES_MAX"));
                }
                let mut raw = Vec::with_capacity(ranges.len() * 12);
                for &(start, count) in ranges {
                    raw.extend_from_slice(&start.to_le_bytes());
                    raw.extend_from_slice(&count.to_le_bytes());
                }
                Enc::new(20)
                    .str(source, NAME_MAX)
                    .str(snapshot, SNAP_MAX)
                    .var_bytes(&raw, BLOCK_RANGES_MAX * 12)
                    .finish()
            }
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<ZReq, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => ZReq::GetServerKey,
            2 => ZReq::SignTlsServerVerify { payload: d.var_bytes(TLS13_VERIFY_MAX_LEN)? },
            3 => ZReq::Challenge,
            4 => ZReq::VerifyClient {
                version: d.u16()?,
                client: d.str(NAME_MAX)?,
                tls_ekm: TlsEkm(d.array()?),
                pubkey: d.array()?,
                sig: d.array()?,
            },
            5 => ZReq::ListSources,
            6 => ZReq::ListSnapshots { source: d.str(NAME_MAX)? },
            7 => ZReq::BeginBackup {
                source: d.str(NAME_MAX)?,
                kind: kind_from(d.u8()?)?,
                raw: d.bool()?,
                geometry: get_opt_geometry(&mut d)?,
                base_gen: get_opt_u64(&mut d)?,
            },
            8 => ZReq::DiscardResume,
            9 => ZReq::StartReceive,
            10 => ZReq::Commit { generation: d.u64()?, interval_secs: get_opt_u64(&mut d)? },
            11 => ZReq::Abort,
            12 => {
                ZReq::BeginRestore { source: d.str(NAME_MAX)?, snapshot: d.str(SNAP_MAX)?, from: d.opt_str(SNAP_MAX)? }
            }
            13 => ZReq::RestoreStatus,
            14 => ZReq::Rebase { source: d.str(NAME_MAX)?, snapshot: d.str(SNAP_MAX)? },
            15 => ZReq::RegisterRestoreToken { client: d.str(NAME_MAX)?, pubkey: d.array()?, ttl_secs: d.u64()? },
            16 => ZReq::RevokeRestoreTokens { client: d.str(NAME_MAX)? },
            17 => ZReq::StartBlockWrite,
            18 => ZReq::BlockCheckpoint { seq: d.u64()? },
            19 => ZReq::HashRange {
                source: d.opt_str(NAME_MAX)?,
                snapshot: d.opt_str(SNAP_MAX)?,
                level: d.u8()?,
                start_index: d.u64()?,
                count: d.u32()?,
            },
            20 => {
                let source = d.str(NAME_MAX)?;
                let snapshot = d.str(SNAP_MAX)?;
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
                ZReq::BeginBlockRanges { source, snapshot, ranges }
            }
            _ => return Err(Malformed("unknown request tag")),
        };
        d.finish()?;
        Ok(r)
    }
}

impl ZResp {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> ZResp {
        ZResp::Error { code, message: sanitize_text(message) }
    }

    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            ZResp::Ok => Enc::new(1).finish(),
            ZResp::ServerKey { pubkey } => Enc::new(2).bytes(pubkey).finish(),
            ZResp::Signed { sig } => Enc::new(3).bytes(sig).finish(),
            ZResp::Challenge { nonce } => Enc::new(4).bytes(nonce).finish(),
            ZResp::Authenticated { version, role } => Enc::new(5).u16(*version).u8(role_to(*role)).finish(),
            ZResp::Reject { reason } => Enc::new(6).u8(reason_to(*reason)).finish(),
            ZResp::Source { name, kind, snapshots, newest } => {
                let mut e = Enc::new(7);
                e.str(name, NAME_MAX).u8(kind_to(*kind)).u32(*snapshots).bool(newest.is_some());
                put_snapshot(&mut e, newest.as_ref().unwrap_or(&empty_snapshot()));
                e.finish()
            }
            ZResp::Snapshot(s) => {
                let mut e = Enc::new(8);
                put_snapshot(&mut e, s);
                e.finish()
            }
            ZResp::ListEnd => Enc::new(9).finish(),
            ZResp::Ready { server_gen, head, resume, in_progress } => {
                let mut e = Enc::new(10);
                e.u64(*server_gen)
                    .opt_str(head.as_ref().map(|h| h.0.as_str()), SNAP_MAX)
                    .u64(head.as_ref().map_or(0, |h| h.1));
                put_resume(&mut e, resume.as_ref());
                e.bool(*in_progress);
                e.finish()
            }
            ZResp::Busy { retry_after_ms } => Enc::new(11).u32(*retry_after_ms).finish(),
            ZResp::ReceiveReady => Enc::new(12).finish(),
            ZResp::Committed { snapshot } => Enc::new(13).str(snapshot, SNAP_MAX).finish(),
            ZResp::RestoreReady { raw } => Enc::new(14).bool(*raw).finish(),
            ZResp::Error { code, message } => Enc::new(15).u8(code_to(*code)).str(message, TEXT_MAX).finish(),
            ZResp::BlockWriteReady => Enc::new(16).finish(),
            ZResp::CheckpointAck { seq } => Enc::new(17).u64(*seq).finish(),
            ZResp::HashChunk { hashes } => {
                if hashes.len() > HASH_CHUNK_MAX {
                    return Err(Malformed("hash chunk exceeds HASH_CHUNK_MAX"));
                }
                Enc::new(18).var_bytes(hashes.as_flattened(), HASH_CHUNK_MAX * 16).finish()
            }
            ZResp::BlockRestoreReady { size_bytes, block_size } => {
                Enc::new(19).u64(*size_bytes).u32(*block_size).finish()
            }
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<ZResp, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => ZResp::Ok,
            2 => ZResp::ServerKey { pubkey: d.array()? },
            3 => ZResp::Signed { sig: d.array()? },
            4 => ZResp::Challenge { nonce: d.array()? },
            5 => ZResp::Authenticated { version: d.u16()?, role: role_from(d.u8()?)? },
            6 => ZResp::Reject { reason: reason_from(d.u8()?)? },
            7 => {
                let name = d.str(NAME_MAX)?;
                let kind = kind_from(d.u8()?)?;
                let snapshots = d.u32()?;
                let has = d.bool()?;
                ZResp::Source { name, kind, snapshots, newest: get_opt_snapshot(&mut d, has)? }
            }
            8 => ZResp::Snapshot(get_snapshot(&mut d)?),
            9 => ZResp::ListEnd,
            10 => {
                let server_gen = d.u64()?;
                let name = d.opt_str(SNAP_MAX)?;
                let guid = d.u64()?;
                if name.is_none() && guid != 0 {
                    return Err(Malformed("absent head with a guid"));
                }
                let resume = get_resume(&mut d)?;
                let in_progress = d.bool()?;
                ZResp::Ready { server_gen, head: name.map(|n| (n, guid)), resume, in_progress }
            }
            11 => ZResp::Busy { retry_after_ms: d.u32()? },
            12 => ZResp::ReceiveReady,
            13 => ZResp::Committed { snapshot: d.str(SNAP_MAX)? },
            14 => ZResp::RestoreReady { raw: d.bool()? },
            15 => ZResp::Error { code: code_from(d.u8()?)?, message: d.str(TEXT_MAX)? },
            16 => ZResp::BlockWriteReady,
            17 => ZResp::CheckpointAck { seq: d.u64()? },
            18 => {
                let raw = d.var_bytes(HASH_CHUNK_MAX * 16)?;
                if !raw.len().is_multiple_of(16) {
                    return Err(Malformed("hash chunk byte length not a multiple of 16"));
                }
                ZResp::HashChunk { hashes: raw.as_chunks::<16>().0.to_vec() }
            }
            19 => ZResp::BlockRestoreReady { size_bytes: d.u64()?, block_size: d.u32()? },
            _ => return Err(Malformed("unknown response tag")),
        };
        d.finish()?;
        Ok(r)
    }
}

impl MountReq {
    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            MountReq::MountOpen { dataset, readonly } => Enc::new(1).str(dataset, DS_MAX).bool(*readonly).finish(),
            MountReq::Unmount { dataset } => Enc::new(2).str(dataset, DS_MAX).finish(),
            MountReq::SweepClones => Enc::new(3).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<MountReq, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => MountReq::MountOpen { dataset: d.str(DS_MAX)?, readonly: d.bool()? },
            2 => MountReq::Unmount { dataset: d.str(DS_MAX)? },
            3 => MountReq::SweepClones,
            _ => return Err(Malformed("unknown mount request tag")),
        };
        d.finish()?;
        Ok(r)
    }
}

impl MountResp {
    pub fn err(message: impl Into<String>) -> MountResp {
        MountResp::Err(sanitize_text(message))
    }

    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            MountResp::Ok => Enc::new(1).finish(),
            MountResp::Err(msg) => Enc::new(2).str(msg, TEXT_MAX).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<MountResp, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => MountResp::Ok,
            2 => MountResp::Err(d.str(TEXT_MAX)?),
            _ => return Err(Malformed("unknown mount response tag")),
        };
        d.finish()?;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all() {
        let snap = SnapshotInfo { name: "strata-x-g1".into(), guid: 5, generation: 1, unix_time: 9, used_bytes: 10 };
        let reqs = vec![
            ZReq::GetServerKey,
            ZReq::SignTlsServerVerify { payload: vec![0x20; 130] },
            ZReq::Challenge,
            ZReq::VerifyClient {
                version: 1,
                client: "nas".into(),
                tls_ekm: TlsEkm([3; 32]),
                pubkey: [4; 32],
                sig: [5; 64],
            },
            ZReq::ListSnapshots { source: "home".into() },
            ZReq::BeginBackup {
                source: "home".into(),
                kind: SourceKind::Zvol,
                raw: true,
                geometry: None,
                base_gen: None,
            },
            ZReq::BeginBackup {
                source: "vm1".into(),
                kind: SourceKind::Block,
                raw: false,
                geometry: Some(BlockGeometry { size_bytes: 1 << 30, block_size: 65_536 }),
                base_gen: Some(5),
            },
            ZReq::Commit { generation: 4, interval_secs: Some(3600) },
            ZReq::Commit { generation: 4, interval_secs: None },
            ZReq::BeginRestore { source: "home".into(), snapshot: "s".into(), from: Some("t".into()) },
            ZReq::RestoreStatus,
            ZReq::Rebase { source: "home".into(), snapshot: "strata-x-g2".into() },
            ZReq::RegisterRestoreToken { client: "nas".into(), pubkey: [9; 32], ttl_secs: 1800 },
            ZReq::RevokeRestoreTokens { client: "nas".into() },
            ZReq::StartBlockWrite,
            ZReq::BlockCheckpoint { seq: 11 },
            ZReq::HashRange {
                source: Some("vm1".into()),
                snapshot: Some("strata-x-g1".into()),
                level: 1,
                start_index: 64,
                count: 16,
            },
            ZReq::HashRange { source: None, snapshot: None, level: 0, start_index: 0, count: 16 },
            ZReq::BeginBlockRanges {
                source: "vm1".into(),
                snapshot: "strata-x-g1".into(),
                ranges: (0..BLOCK_RANGES_MAX as u64).map(|i| (i * 16, 4)).collect(),
            },
        ];
        for r in reqs {
            assert_eq!(ZReq::decode(&r.encode().unwrap()).unwrap(), r);
        }
        let resps = vec![
            ZResp::ServerKey { pubkey: [1; 32] },
            ZResp::Signed { sig: [2; 64] },
            ZResp::Challenge { nonce: [3; 32] },
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly },
            ZResp::Reject { reason: RejectReason::AuthFailed },
            ZResp::Source { name: "home".into(), kind: SourceKind::Dataset, snapshots: 3, newest: Some(snap.clone()) },
            ZResp::Source { name: "vm1".into(), kind: SourceKind::Block, snapshots: 0, newest: None },
            ZResp::Snapshot(snap),
            ZResp::Ready {
                server_gen: 3,
                head: Some(("strata-x-g3".into(), 77)),
                resume: Some(ResumePoint { fromguid: 1, toguid: 2, object: 3, offset: 4, raw: true }),
                in_progress: true,
            },
            ZResp::Ready { server_gen: 0, head: None, resume: None, in_progress: false },
            ZResp::ReceiveReady,
            ZResp::Committed { snapshot: "strata-x-g4".into() },
            ZResp::RestoreReady { raw: true },
            ZResp::error(ErrorCode::Forbidden, "restore\0only"),
            ZResp::BlockWriteReady,
            ZResp::CheckpointAck { seq: 11 },
            ZResp::HashChunk { hashes: vec![[0xAA; 16]; HASH_CHUNK_MAX] },
            ZResp::BlockRestoreReady { size_bytes: 1 << 24, block_size: 65_536 },
        ];
        for r in resps {
            assert_eq!(ZResp::decode(&r.encode().unwrap()).unwrap(), r);
        }

        let mreqs = vec![
            MountReq::MountOpen { dataset: "tank/strata/nas/blk/vm1".into(), readonly: false },
            MountReq::MountOpen { dataset: "tank/strata/_clones/1".into(), readonly: true },
            MountReq::Unmount { dataset: "tank/strata/_clones/1".into() },
            MountReq::SweepClones,
        ];
        for r in mreqs {
            assert_eq!(MountReq::decode(&r.encode().unwrap()).unwrap(), r);
        }
        for r in [MountResp::Ok, MountResp::err("mount\0failed")] {
            assert_eq!(MountResp::decode(&r.encode().unwrap()).unwrap(), r);
        }
    }
}
