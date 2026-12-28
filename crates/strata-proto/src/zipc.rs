//! netd <-> zfsd, admin <-> zfsd, and zfsd <-> mountd messages encoded as fixed-size local IPC
//! frames (see `local`).
//!
//! File descriptors travel with responses: `ReceiveReady` carries the write end of the
//! `strata-zvalidate` stdin pipe, `RestoreReady` carries the read end of the restore send pipe,
//! `BlockWriteReady` carries the write end of the block writer pipe, `BlockRestoreReady` carries
//! the read end of the block reader pipe, and `MountResp::Ok` (for `MountOpen`) carries `dir_fd`.

use crate::crypto::{Role, TLS13_VERIFY_MAX_LEN, TlsEkm};
pub use crate::local::{BLOCK_RANGES_MAX, HASH_CHUNK_MAX, LAYOUT_IPC_CHUNK, NAME_MAX, SNAP_MAX, TEXT_MAX};
use crate::local::{Dec, Enc, LOCAL_MSG, LocalBuf, Malformed, sanitize_text};
pub use crate::msg::MAX_LAYOUT_BYTES;
use crate::msg::{BlockGeometry, ErrorCode, RejectReason, ResumePoint, SnapshotInfo, SourceInfo, SourceKind};

pub const DS_MAX: usize = SNAP_MAX;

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
    CheckBlockHead { source: String },
    PutDiskLayoutChunk { data: Vec<u8>, final_chunk: bool },
    SelectPartition { part: String, geometry: BlockGeometry },
    GetDiskLayout { source: String, snapshot: String },
    HashPartitionRange { source: String, snapshot: String, part: String, level: u8, start_index: u64, count: u32 },
    BeginPartitionRestore { source: String, snapshot: String, part: String, from: Option<String> },
    BeginPartitionRanges { source: String, snapshot: String, part: String, ranges: Vec<(u64, u32)> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZResp {
    Ok,
    ServerKey { pubkey: [u8; 32] },
    Signed { sig: [u8; 64] },
    Challenge { nonce: [u8; 32] },
    Authenticated { version: u16, role: Role },
    Reject { reason: RejectReason },
    Source(SourceInfo),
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
    BlockHead { server_gen: u64, head: Option<String>, in_progress: bool },
    PartitionReady { in_progress: bool },
    DiskLayoutChunk { data: Vec<u8> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloneOwner {
    Zfsd,
    Scrub,
}

impl CloneOwner {
    pub const fn prefix(self) -> &'static str {
        match self {
            CloneOwner::Zfsd => "z-",
            CloneOwner::Scrub => "s-",
        }
    }

    pub fn from_clone_id(clone_id: &str) -> Option<Self> {
        if !crate::names::valid_name(clone_id) {
            return None;
        }
        if clone_id.strip_prefix("z-").is_some_and(|rest| !rest.is_empty()) {
            Some(CloneOwner::Zfsd)
        } else if clone_id.strip_prefix("s-").is_some_and(|rest| !rest.is_empty()) {
            Some(CloneOwner::Scrub)
        } else {
            None
        }
    }

    pub fn matches_clone_id(self, clone_id: &str) -> bool {
        Self::from_clone_id(clone_id) == Some(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountReq {
    MountOpen { dataset: String, readonly: bool },
    Unmount { dataset: String },
    SweepClones { owner: CloneOwner },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountResp {
    Ok,
    Err(String),
}

const CLONE_OWNERS: [CloneOwner; 2] = [CloneOwner::Zfsd, CloneOwner::Scrub];

fn clone_owner_to(owner: CloneOwner) -> u8 {
    CLONE_OWNERS.iter().position(|&x| x == owner).unwrap() as u8
}

fn clone_owner_from(v: u8) -> Result<CloneOwner, Malformed> {
    CLONE_OWNERS.get(v as usize).copied().ok_or(Malformed("bad clone owner"))
}

const REASONS: [RejectReason; 4] =
    [RejectReason::UnsupportedVersion, RejectReason::AuthFailed, RejectReason::Overloaded, RejectReason::Internal];

fn reason_to(r: RejectReason) -> u8 {
    REASONS.iter().position(|&x| x == r).unwrap() as u8
}

fn reason_from(v: u8) -> Result<RejectReason, Malformed> {
    REASONS.get(v as usize).copied().ok_or(Malformed("bad reject reason"))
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
            ZReq::BeginBackup { source, kind, raw, geometry, base_gen } => Enc::new(7)
                .str(source, NAME_MAX)
                .kind(*kind)
                .bool(*raw)
                .opt_geometry(*geometry)
                .opt_u64(*base_gen)
                .finish(),
            ZReq::DiscardResume => Enc::new(8).finish(),
            ZReq::StartReceive => Enc::new(9).finish(),
            ZReq::Commit { generation, interval_secs } => {
                Enc::new(10).u64(*generation).opt_u64(*interval_secs).finish()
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
                Enc::new(20).str(source, NAME_MAX).str(snapshot, SNAP_MAX).block_ranges(ranges).finish()
            }
            ZReq::CheckBlockHead { source } => Enc::new(21).str(source, NAME_MAX).finish(),
            ZReq::PutDiskLayoutChunk { data, final_chunk } => {
                Enc::new(22).var_bytes(data, LAYOUT_IPC_CHUNK).bool(*final_chunk).finish()
            }
            ZReq::SelectPartition { part, geometry } => {
                Enc::new(23).str(part, NAME_MAX).u64(geometry.size_bytes).u32(geometry.block_size).finish()
            }
            ZReq::GetDiskLayout { source, snapshot } => {
                Enc::new(24).str(source, NAME_MAX).str(snapshot, SNAP_MAX).finish()
            }
            ZReq::HashPartitionRange { source, snapshot, part, level, start_index, count } => Enc::new(25)
                .str(source, NAME_MAX)
                .str(snapshot, SNAP_MAX)
                .str(part, NAME_MAX)
                .u8(*level)
                .u64(*start_index)
                .u32(*count)
                .finish(),
            ZReq::BeginPartitionRestore { source, snapshot, part, from } => Enc::new(26)
                .str(source, NAME_MAX)
                .str(snapshot, SNAP_MAX)
                .str(part, NAME_MAX)
                .opt_str(from.as_deref(), SNAP_MAX)
                .finish(),
            ZReq::BeginPartitionRanges { source, snapshot, part, ranges } => Enc::new(27)
                .str(source, NAME_MAX)
                .str(snapshot, SNAP_MAX)
                .str(part, NAME_MAX)
                .block_ranges(ranges)
                .finish(),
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
                kind: d.kind()?,
                raw: d.bool()?,
                geometry: d.opt_geometry()?,
                base_gen: d.opt_u64()?,
            },
            8 => ZReq::DiscardResume,
            9 => ZReq::StartReceive,
            10 => ZReq::Commit { generation: d.u64()?, interval_secs: d.opt_u64()? },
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
            20 => ZReq::BeginBlockRanges {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                ranges: d.block_ranges()?,
            },
            21 => ZReq::CheckBlockHead { source: d.str(NAME_MAX)? },
            22 => ZReq::PutDiskLayoutChunk { data: d.var_bytes(LAYOUT_IPC_CHUNK)?, final_chunk: d.bool()? },
            23 => ZReq::SelectPartition {
                part: d.str(NAME_MAX)?,
                geometry: BlockGeometry { size_bytes: d.u64()?, block_size: d.u32()? },
            },
            24 => ZReq::GetDiskLayout { source: d.str(NAME_MAX)?, snapshot: d.str(SNAP_MAX)? },
            25 => ZReq::HashPartitionRange {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                part: d.str(NAME_MAX)?,
                level: d.u8()?,
                start_index: d.u64()?,
                count: d.u32()?,
            },
            26 => ZReq::BeginPartitionRestore {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                part: d.str(NAME_MAX)?,
                from: d.opt_str(SNAP_MAX)?,
            },
            27 => ZReq::BeginPartitionRanges {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                part: d.str(NAME_MAX)?,
                ranges: d.block_ranges()?,
            },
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
            ZResp::Authenticated { version, role } => Enc::new(5).u16(*version).role(*role).finish(),
            ZResp::Reject { reason } => Enc::new(6).u8(reason_to(*reason)).finish(),
            ZResp::Source(s) => Enc::new(7).source_info(s).finish(),
            ZResp::Snapshot(s) => Enc::new(8).snapshot(s).finish(),
            ZResp::ListEnd => Enc::new(9).finish(),
            ZResp::Ready { server_gen, head, resume, in_progress } => Enc::new(10)
                .u64(*server_gen)
                .opt_str(head.as_ref().map(|h| h.0.as_str()), SNAP_MAX)
                .u64(head.as_ref().map_or(0, |h| h.1))
                .opt_resume(resume.as_ref())
                .bool(*in_progress)
                .finish(),
            ZResp::Busy { retry_after_ms } => Enc::new(11).u32(*retry_after_ms).finish(),
            ZResp::ReceiveReady => Enc::new(12).finish(),
            ZResp::Committed { snapshot } => Enc::new(13).str(snapshot, SNAP_MAX).finish(),
            ZResp::RestoreReady { raw } => Enc::new(14).bool(*raw).finish(),
            ZResp::Error { code, message } => Enc::new(15).code(*code).str(message, TEXT_MAX).finish(),
            ZResp::BlockWriteReady => Enc::new(16).finish(),
            ZResp::CheckpointAck { seq } => Enc::new(17).u64(*seq).finish(),
            ZResp::HashChunk { hashes } => Enc::new(18).hash_chunk(hashes).finish(),
            ZResp::BlockRestoreReady { size_bytes, block_size } => {
                Enc::new(19).u64(*size_bytes).u32(*block_size).finish()
            }
            ZResp::BlockHead { server_gen, head, in_progress } => {
                Enc::new(20).u64(*server_gen).opt_str(head.as_deref(), SNAP_MAX).bool(*in_progress).finish()
            }
            ZResp::PartitionReady { in_progress } => Enc::new(21).bool(*in_progress).finish(),
            ZResp::DiskLayoutChunk { data } => Enc::new(22).var_bytes(data, LAYOUT_IPC_CHUNK).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<ZResp, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => ZResp::Ok,
            2 => ZResp::ServerKey { pubkey: d.array()? },
            3 => ZResp::Signed { sig: d.array()? },
            4 => ZResp::Challenge { nonce: d.array()? },
            5 => ZResp::Authenticated { version: d.u16()?, role: d.role()? },
            6 => ZResp::Reject { reason: reason_from(d.u8()?)? },
            7 => ZResp::Source(d.source_info()?),
            8 => ZResp::Snapshot(d.snapshot()?),
            9 => ZResp::ListEnd,
            10 => {
                let server_gen = d.u64()?;
                let name = d.opt_str(SNAP_MAX)?;
                let guid = d.u64()?;
                if name.is_none() && guid != 0 {
                    return Err(Malformed("absent head with a guid"));
                }
                let resume = d.opt_resume()?;
                let in_progress = d.bool()?;
                ZResp::Ready { server_gen, head: name.map(|n| (n, guid)), resume, in_progress }
            }
            11 => ZResp::Busy { retry_after_ms: d.u32()? },
            12 => ZResp::ReceiveReady,
            13 => ZResp::Committed { snapshot: d.str(SNAP_MAX)? },
            14 => ZResp::RestoreReady { raw: d.bool()? },
            15 => ZResp::Error { code: d.code()?, message: d.str(TEXT_MAX)? },
            16 => ZResp::BlockWriteReady,
            17 => ZResp::CheckpointAck { seq: d.u64()? },
            18 => ZResp::HashChunk { hashes: d.hash_chunk()? },
            19 => ZResp::BlockRestoreReady { size_bytes: d.u64()?, block_size: d.u32()? },
            20 => ZResp::BlockHead { server_gen: d.u64()?, head: d.opt_str(SNAP_MAX)?, in_progress: d.bool()? },
            21 => ZResp::PartitionReady { in_progress: d.bool()? },
            22 => ZResp::DiskLayoutChunk { data: d.var_bytes(LAYOUT_IPC_CHUNK)? },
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
            MountReq::SweepClones { owner } => Enc::new(3).u8(clone_owner_to(*owner)).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<MountReq, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => MountReq::MountOpen { dataset: d.str(DS_MAX)?, readonly: d.bool()? },
            2 => MountReq::Unmount { dataset: d.str(DS_MAX)? },
            3 => MountReq::SweepClones { owner: clone_owner_from(d.u8()?)? },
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
            ZReq::BeginBackup {
                source: "sysdisk".into(),
                kind: SourceKind::Disk,
                raw: false,
                geometry: None,
                base_gen: Some(2),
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
            ZReq::CheckBlockHead { source: "vm1".into() },
            ZReq::PutDiskLayoutChunk { data: vec![b'{'; LAYOUT_IPC_CHUNK], final_chunk: false },
            ZReq::PutDiskLayoutChunk { data: b"{}".to_vec(), final_chunk: true },
            ZReq::SelectPartition {
                part: "p1_esp".into(),
                geometry: BlockGeometry { size_bytes: 100 << 20, block_size: 65_536 },
            },
            ZReq::GetDiskLayout { source: "sysdisk".into(), snapshot: "strata-x-g1".into() },
            ZReq::HashPartitionRange {
                source: "sysdisk".into(),
                snapshot: "strata-x-g1".into(),
                part: "p1_esp".into(),
                level: 1,
                start_index: 0,
                count: 16,
            },
            ZReq::BeginPartitionRestore {
                source: "sysdisk".into(),
                snapshot: "strata-x-g2".into(),
                part: "p3_os".into(),
                from: Some("strata-x-g1".into()),
            },
            ZReq::BeginPartitionRestore {
                source: "sysdisk".into(),
                snapshot: "strata-x-g2".into(),
                part: "p3_os".into(),
                from: None,
            },
            ZReq::BeginPartitionRanges {
                source: "sysdisk".into(),
                snapshot: "strata-x-g2".into(),
                part: "p3_os".into(),
                ranges: (0..BLOCK_RANGES_MAX as u64).map(|i| (i * 16, 4)).collect(),
            },
        ];
        for r in reqs {
            let enc = r.encode().unwrap();
            let dec = ZReq::decode(&enc).unwrap();
            assert_eq!(dec, r);
            assert_eq!(*dec.encode().unwrap(), *enc);
        }
        assert!(ZReq::PutDiskLayoutChunk { data: vec![0; LAYOUT_IPC_CHUNK + 1], final_chunk: true }.encode().is_err());

        let resps = vec![
            ZResp::ServerKey { pubkey: [1; 32] },
            ZResp::Signed { sig: [2; 64] },
            ZResp::Challenge { nonce: [3; 32] },
            ZResp::Authenticated { version: 1, role: Role::RestoreOnly },
            ZResp::Reject { reason: RejectReason::AuthFailed },
            ZResp::Source(SourceInfo {
                name: "home".into(),
                kind: SourceKind::Dataset,
                snapshots: 3,
                newest: Some(snap.clone()),
            }),
            ZResp::Source(SourceInfo { name: "vm1".into(), kind: SourceKind::Block, snapshots: 0, newest: None }),
            ZResp::Source(SourceInfo {
                name: "sysdisk".into(),
                kind: SourceKind::Disk,
                snapshots: 2,
                newest: Some(snap.clone()),
            }),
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
            ZResp::BlockHead { server_gen: 7, head: Some("strata-x-g7".into()), in_progress: false },
            ZResp::BlockHead { server_gen: 0, head: None, in_progress: true },
            ZResp::PartitionReady { in_progress: true },
            ZResp::PartitionReady { in_progress: false },
            ZResp::DiskLayoutChunk { data: vec![b'x'; LAYOUT_IPC_CHUNK] },
        ];
        for r in resps {
            let enc = r.encode().unwrap();
            let dec = ZResp::decode(&enc).unwrap();
            assert_eq!(dec, r);
            assert_eq!(*dec.encode().unwrap(), *enc);
        }
        assert!(ZResp::DiskLayoutChunk { data: vec![0; LAYOUT_IPC_CHUNK + 1] }.encode().is_err());

        // Nonzero padding in PutDiskLayoutChunk or DiskLayoutChunk must be rejected canonically.
        let mut bad_req = *ZReq::PutDiskLayoutChunk { data: b"ab".to_vec(), final_chunk: true }.encode().unwrap();
        bad_req[10] = 1;
        assert!(ZReq::decode(&bad_req).is_err());
        let mut bad_resp = *ZResp::DiskLayoutChunk { data: b"ab".to_vec() }.encode().unwrap();
        bad_resp[10] = 1;
        assert!(ZResp::decode(&bad_resp).is_err());

        assert_eq!(CloneOwner::from_clone_id("z-0123abcd"), Some(CloneOwner::Zfsd));
        assert_eq!(CloneOwner::from_clone_id("s-0123abcd"), Some(CloneOwner::Scrub));
        for bad in ["c-0123abcd", "z-", "s-", "_z-1", "z-a.g1", ""] {
            assert_eq!(CloneOwner::from_clone_id(bad), None, "must reject {bad:?}");
        }

        let mreqs = vec![
            MountReq::MountOpen { dataset: "tank/strata/nas/blk/vm1".into(), readonly: false },
            MountReq::MountOpen { dataset: "tank/strata/nas/blk/sysdisk/p1".into(), readonly: false },
            MountReq::MountOpen { dataset: "tank/strata/_clones/z-0123456789abcdef".into(), readonly: true },
            MountReq::Unmount { dataset: "tank/strata/_clones/s-0123456789abcdef".into() },
            MountReq::SweepClones { owner: CloneOwner::Zfsd },
            MountReq::SweepClones { owner: CloneOwner::Scrub },
        ];
        for r in mreqs {
            let enc = r.encode().unwrap();
            let dec = MountReq::decode(&enc).unwrap();
            assert_eq!(dec, r);
            assert_eq!(*dec.encode().unwrap(), *enc);
        }
        let mut bad_sweep = *MountReq::SweepClones { owner: CloneOwner::Zfsd }.encode().unwrap();
        bad_sweep[2] = 2;
        assert!(MountReq::decode(&bad_sweep).is_err());
        bad_sweep[2] = 0;
        bad_sweep[3] = 1;
        assert!(MountReq::decode(&bad_sweep).is_err());
        for r in [MountResp::Ok, MountResp::err("mount\0failed")] {
            assert_eq!(MountResp::decode(&r.encode().unwrap()).unwrap(), r);
        }
    }
}
