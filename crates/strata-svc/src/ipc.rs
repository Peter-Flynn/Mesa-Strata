//! Canonical fixed-size local IPC codecs (`strata_proto::local`) for Windows privilege-split
//! control pipes:
//! - `WReq` / `WResp`: `LocalSystem` `strata-svc` <-> AppContainer `strata-svc --net-child`
//!   (no long-term private keys or restore tokens ever cross into `--net-child`).
//! - `CliReq` / `CliResp`: `strata-cli` / `strata-ui` <-> `strata-svc` over `\\.\pipe\strata-svc`
//!   (admin) and `\\.\pipe\strata-svc-status` (read-only status).

use std::io::{self, ErrorKind, Read, Write};

use anyhow::bail;
use serde::{Deserialize, Serialize};
use strata_proto::crypto::{Role, TlsEkm};
pub use strata_proto::local::{
    ADDR_MAX, BLOCK_RANGES_MAX, BlockRestoreMode, HASH_CHUNK_MAX, LAYOUT_IPC_CHUNK, NAME_MAX, SNAP_MAX, TEXT_MAX,
};
use strata_proto::local::{Dec, Enc, LOCAL_MSG, LocalBuf, Malformed, sanitize_text};
use strata_proto::msg::{BlockGeometry, ErrorCode, SnapshotInfo, SourceInfo};
use strata_proto::session::Compression;
use zeroize::Zeroizing;

pub const ADMIN_PIPE_NAME: &str = r"\\.\pipe\strata-svc";
pub const STATUS_PIPE_NAME: &str = r"\\.\pipe\strata-svc-status";
pub const VOLUME_MAX: usize = 512;
pub const MODE_MAX: usize = 16;
pub const SUMMARY_MAX: usize = 256;
pub const STATE_MAX: usize = 32;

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
    BeginDiskBackup { source: String, base_gen: Option<u64> },
    PutDiskLayoutChunk { data: Vec<u8>, final_chunk: bool },
    SelectPartition { part: String, geometry: BlockGeometry },
    GetDiskLayout { source: String, snapshot: String },
    HashPartitionRange { source: String, snapshot: String, part: String, level: u8, start_index: u64, count: u32 },
    BeginPartitionRestore { source: String, snapshot: String, part: String, mode: BlockRestoreMode },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WResp {
    Ok,
    SignAuth { tls_ekm: TlsEkm, nonce: [u8; 32] },
    AuthOk { role: Role },
    Source(SourceInfo),
    Snapshot(SnapshotInfo),
    ListEnd,
    BlockReady { server_gen: u64, head_snapshot: Option<String>, in_progress: bool },
    Busy { retry_after_ms: u32 },
    HashChunk { hashes: Vec<[u8; 16]> },
    CheckpointAck { seq: u64 },
    Committed { snapshot: String },
    BlockRestoreReady { size_bytes: u64, block_size: u32 },
    Restored,
    Error { code: ErrorCode, message: String },
    DiskLayoutChunk { data: Vec<u8> },
    PartitionReady { in_progress: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceRunState {
    Idle,
    Running,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BackupPhase {
    Preparing = 0,
    Snapshotting = 1,
    Scanning = 2,
    Uploading = 3,
    Committing = 4,
}

impl BackupPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            BackupPhase::Preparing => "preparing",
            BackupPhase::Snapshotting => "snapshotting",
            BackupPhase::Scanning => "scanning",
            BackupPhase::Uploading => "uploading",
            BackupPhase::Committing => "committing",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupProgress {
    pub phase: BackupPhase,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub blocks_sent: u64,
    pub blocks_discarded: u64,
    pub active_partition: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStatus {
    pub name: String,
    pub volume: String,
    pub state: SourceRunState,
    pub last_run_unix: Option<i64>,
    pub next_run_unix: Option<i64>,
    pub last_snapshot: Option<String>,
    pub last_error: Option<String>,
    pub mode: Option<String>,
    pub progress: Option<BackupProgress>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSummary {
    pub configured: bool,
    pub config_path: String,
    pub server: Option<String>,
    pub client_name: Option<String>,
    pub driver_available: bool,
    pub driver_tracking_volumes: u32,
    pub driver_degraded_volumes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverSummary {
    pub available: bool,
    pub version: u32,
    pub boot_id: Option<String>,
    pub strike_count: u32,
    pub disable_tracking: bool,
    pub model1b_configured: bool,
    pub model1b_bound: bool,
    pub model1b_loaded_on_boot: bool,
    pub model1b_slot_seq: u64,
    pub model1b_persisted_volumes: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverVolumeInfo {
    pub source: String,
    pub partition: Option<String>,
    pub volume: String,
    pub state: String,
    pub instance_id: u64,
    pub block_count: u64,
    pub epoch_id: u64,
    pub flush_seq: u64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ActivityLevel {
    Info = 0,
    Warn = 1,
    Error = 2,
}

impl ActivityLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            ActivityLevel::Info => "info",
            ActivityLevel::Warn => "warn",
            ActivityLevel::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub timestamp_unix: i64,
    pub source: Option<String>,
    pub level: ActivityLevel,
    pub mode: Option<String>,
    pub summary: String,
    pub bytes_sent: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatusSnapshot {
    pub service: ServiceSummary,
    pub sources: Vec<SourceStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverStatusSnapshot {
    pub driver: DriverSummary,
    pub volumes: Vec<DriverVolumeInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDoneInfo {
    pub source: String,
    pub snapshot: String,
    pub mode: String,
    pub blocks_sent: u64,
    pub blocks_discarded: u64,
    pub bytes_sent: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliReq {
    Status,
    RunBackup { source: String },
    ListSources,
    ListSnapshots { source: String },
    ReloadConfig,
    DriverStatus,
    RecentEvents,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliResp {
    Ok,
    Err {
        message: String,
    },
    SourceStatus(SourceStatus),
    BackupDone {
        source: String,
        snapshot: String,
        mode: String,
        blocks_sent: u64,
        blocks_discarded: u64,
        bytes_sent: u64,
    },
    Source(SourceInfo),
    Snapshot(SnapshotInfo),
    ListEnd,
    ServiceState(ServiceSummary),
    DriverInfo(DriverSummary),
    DriverVolume(DriverVolumeInfo),
    ActivityEvent(ActivityEvent),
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

fn phase_from(v: u8) -> Result<BackupPhase, Malformed> {
    match v {
        0 => Ok(BackupPhase::Preparing),
        1 => Ok(BackupPhase::Snapshotting),
        2 => Ok(BackupPhase::Scanning),
        3 => Ok(BackupPhase::Uploading),
        4 => Ok(BackupPhase::Committing),
        _ => Err(Malformed("bad backup phase")),
    }
}

fn level_from(v: u8) -> Result<ActivityLevel, Malformed> {
    match v {
        0 => Ok(ActivityLevel::Info),
        1 => Ok(ActivityLevel::Warn),
        2 => Ok(ActivityLevel::Error),
        _ => Err(Malformed("bad activity level")),
    }
}

fn encode_opt_progress<'a>(enc: &'a mut Enc, progress: Option<&BackupProgress>) -> &'a mut Enc {
    match progress {
        Some(p) => enc
            .bool(true)
            .u8(p.phase as u8)
            .u64(p.bytes_done)
            .u64(p.bytes_total)
            .u64(p.blocks_sent)
            .u64(p.blocks_discarded)
            .opt_str(p.active_partition.as_deref(), NAME_MAX),
        None => enc.bool(false).u8(0).u64(0).u64(0).u64(0).u64(0).opt_str(None, NAME_MAX),
    }
}

fn decode_opt_progress(d: &mut Dec<'_>) -> Result<Option<BackupProgress>, Malformed> {
    let present = d.bool()?;
    let phase_raw = d.u8()?;
    let phase = phase_from(phase_raw)?;
    let bytes_done = d.u64()?;
    let bytes_total = d.u64()?;
    let blocks_sent = d.u64()?;
    let blocks_discarded = d.u64()?;
    let active_partition = d.opt_str(NAME_MAX)?;
    if !present {
        if phase_raw != 0
            || bytes_done != 0
            || bytes_total != 0
            || blocks_sent != 0
            || blocks_discarded != 0
            || active_partition.is_some()
        {
            return Err(Malformed("absent progress with content"));
        }
        return Ok(None);
    }
    Ok(Some(BackupProgress { phase, bytes_done, bytes_total, blocks_sent, blocks_discarded, active_partition }))
}

fn encode_source(tag: u16, s: &SourceInfo) -> Result<LocalBuf, Malformed> {
    Enc::new(tag).str(&s.name, NAME_MAX).kind(s.kind).u32(s.snapshots).opt_snapshot(s.newest.as_ref()).finish()
}

fn decode_source(d: &mut Dec<'_>) -> Result<SourceInfo, Malformed> {
    Ok(SourceInfo { name: d.str(NAME_MAX)?, kind: d.kind()?, snapshots: d.u32()?, newest: d.opt_snapshot()? })
}

impl WReq {
    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            WReq::Init { server, server_pubkey, client, compression } => {
                Enc::new(1).str(server, ADDR_MAX).bytes(server_pubkey).str(client, NAME_MAX).comp(*compression).finish()
            }
            WReq::AuthSignature { pubkey, sig } => Enc::new(2).bytes(pubkey).bytes(sig).finish(),
            WReq::ListSources => Enc::new(3).finish(),
            WReq::ListSnapshots { source } => Enc::new(4).str(source, NAME_MAX).finish(),
            WReq::BeginBlockBackup { source, geometry, base_gen } => Enc::new(5)
                .str(source, NAME_MAX)
                .u64(geometry.size_bytes)
                .u32(geometry.block_size)
                .opt_u64(*base_gen)
                .finish(),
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
                Enc::new(10).u64(*generation).opt_u64(*interval_secs).finish()
            }
            WReq::BeginBlockRestore { source, snapshot, mode } => {
                Enc::new(11).str(source, NAME_MAX).str(snapshot, SNAP_MAX).block_restore_mode(mode).finish()
            }
            WReq::Rebase { source, snapshot } => Enc::new(12).str(source, NAME_MAX).str(snapshot, SNAP_MAX).finish(),
            WReq::Abort => Enc::new(13).finish(),
            WReq::BeginDiskBackup { source, base_gen } => {
                Enc::new(14).str(source, NAME_MAX).opt_u64(*base_gen).finish()
            }
            WReq::PutDiskLayoutChunk { data, final_chunk } => {
                Enc::new(15).var_bytes(data, LAYOUT_IPC_CHUNK).bool(*final_chunk).finish()
            }
            WReq::SelectPartition { part, geometry } => {
                Enc::new(16).str(part, NAME_MAX).u64(geometry.size_bytes).u32(geometry.block_size).finish()
            }
            WReq::GetDiskLayout { source, snapshot } => {
                Enc::new(17).str(source, NAME_MAX).str(snapshot, SNAP_MAX).finish()
            }
            WReq::HashPartitionRange { source, snapshot, part, level, start_index, count } => Enc::new(18)
                .str(source, NAME_MAX)
                .str(snapshot, SNAP_MAX)
                .str(part, NAME_MAX)
                .u8(*level)
                .u64(*start_index)
                .u32(*count)
                .finish(),
            WReq::BeginPartitionRestore { source, snapshot, part, mode } => Enc::new(19)
                .str(source, NAME_MAX)
                .str(snapshot, SNAP_MAX)
                .str(part, NAME_MAX)
                .block_restore_mode(mode)
                .finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<WReq, Malformed> {
        let mut d = Dec::new(buf);
        let req = match d.u16()? {
            1 => WReq::Init {
                server: d.str(ADDR_MAX)?,
                server_pubkey: d.array()?,
                client: d.str(NAME_MAX)?,
                compression: d.comp()?,
            },
            2 => WReq::AuthSignature { pubkey: d.array()?, sig: d.array()? },
            3 => WReq::ListSources,
            4 => WReq::ListSnapshots { source: d.str(NAME_MAX)? },
            5 => WReq::BeginBlockBackup {
                source: d.str(NAME_MAX)?,
                geometry: BlockGeometry { size_bytes: d.u64()?, block_size: d.u32()? },
                base_gen: d.opt_u64()?,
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
            10 => WReq::BlockCommit { generation: d.u64()?, interval_secs: d.opt_u64()? },
            11 => WReq::BeginBlockRestore {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                mode: d.block_restore_mode()?,
            },
            12 => WReq::Rebase { source: d.str(NAME_MAX)?, snapshot: d.str(SNAP_MAX)? },
            13 => WReq::Abort,
            14 => WReq::BeginDiskBackup { source: d.str(NAME_MAX)?, base_gen: d.opt_u64()? },
            15 => WReq::PutDiskLayoutChunk { data: d.var_bytes(LAYOUT_IPC_CHUNK)?, final_chunk: d.bool()? },
            16 => WReq::SelectPartition {
                part: d.str(NAME_MAX)?,
                geometry: BlockGeometry { size_bytes: d.u64()?, block_size: d.u32()? },
            },
            17 => WReq::GetDiskLayout { source: d.str(NAME_MAX)?, snapshot: d.str(SNAP_MAX)? },
            18 => WReq::HashPartitionRange {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                part: d.str(NAME_MAX)?,
                level: d.u8()?,
                start_index: d.u64()?,
                count: d.u32()?,
            },
            19 => WReq::BeginPartitionRestore {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                part: d.str(NAME_MAX)?,
                mode: d.block_restore_mode()?,
            },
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
            WResp::AuthOk { role } => Enc::new(3).role(*role).finish(),
            WResp::Source(s) => encode_source(4, s),
            WResp::Snapshot(s) => Enc::new(5).snapshot(s).finish(),
            WResp::ListEnd => Enc::new(6).finish(),
            WResp::BlockReady { server_gen, head_snapshot, in_progress } => {
                Enc::new(7).u64(*server_gen).opt_str(head_snapshot.as_deref(), SNAP_MAX).bool(*in_progress).finish()
            }
            WResp::Busy { retry_after_ms } => Enc::new(8).u32(*retry_after_ms).finish(),
            WResp::HashChunk { hashes } => Enc::new(9).hash_chunk(hashes).finish(),
            WResp::CheckpointAck { seq } => Enc::new(10).u64(*seq).finish(),
            WResp::Committed { snapshot } => Enc::new(11).str(snapshot, SNAP_MAX).finish(),
            WResp::BlockRestoreReady { size_bytes, block_size } => {
                Enc::new(12).u64(*size_bytes).u32(*block_size).finish()
            }
            WResp::Restored => Enc::new(13).finish(),
            WResp::Error { code, message } => Enc::new(14).code(*code).str(message, TEXT_MAX).finish(),
            WResp::DiskLayoutChunk { data } => Enc::new(15).var_bytes(data, LAYOUT_IPC_CHUNK).finish(),
            WResp::PartitionReady { in_progress } => Enc::new(16).bool(*in_progress).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<WResp, Malformed> {
        let mut d = Dec::new(buf);
        let resp = match d.u16()? {
            1 => WResp::Ok,
            2 => WResp::SignAuth { tls_ekm: TlsEkm(d.array()?), nonce: d.array()? },
            3 => WResp::AuthOk { role: d.role()? },
            4 => WResp::Source(decode_source(&mut d)?),
            5 => WResp::Snapshot(d.snapshot()?),
            6 => WResp::ListEnd,
            7 => {
                WResp::BlockReady { server_gen: d.u64()?, head_snapshot: d.opt_str(SNAP_MAX)?, in_progress: d.bool()? }
            }
            8 => WResp::Busy { retry_after_ms: d.u32()? },
            9 => WResp::HashChunk { hashes: d.hash_chunk()? },
            10 => WResp::CheckpointAck { seq: d.u64()? },
            11 => WResp::Committed { snapshot: d.str(SNAP_MAX)? },
            12 => WResp::BlockRestoreReady { size_bytes: d.u64()?, block_size: d.u32()? },
            13 => WResp::Restored,
            14 => WResp::Error { code: d.code()?, message: d.str(TEXT_MAX)? },
            15 => WResp::DiskLayoutChunk { data: d.var_bytes(LAYOUT_IPC_CHUNK)? },
            16 => WResp::PartitionReady { in_progress: d.bool()? },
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
            CliReq::DriverStatus => Enc::new(6).finish(),
            CliReq::RecentEvents => Enc::new(7).finish(),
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
            6 => CliReq::DriverStatus,
            7 => CliReq::RecentEvents,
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
                let mut enc = Enc::new(3);
                enc.str(&st.name, NAME_MAX)
                    .str(&st.volume, VOLUME_MAX)
                    .u8(state_to(st.state))
                    .opt_i64(st.last_run_unix)
                    .opt_i64(st.next_run_unix)
                    .opt_str(st.last_snapshot.as_deref(), SNAP_MAX)
                    .opt_str(st.last_error.as_deref(), TEXT_MAX)
                    .opt_str(st.mode.as_deref(), MODE_MAX);
                encode_opt_progress(&mut enc, st.progress.as_ref()).finish()
            }
            CliResp::BackupDone { source, snapshot, mode, blocks_sent, blocks_discarded, bytes_sent } => Enc::new(4)
                .str(source, NAME_MAX)
                .str(snapshot, SNAP_MAX)
                .str(mode, MODE_MAX)
                .u64(*blocks_sent)
                .u64(*blocks_discarded)
                .u64(*bytes_sent)
                .finish(),
            CliResp::Source(s) => encode_source(5, s),
            CliResp::Snapshot(s) => Enc::new(6).snapshot(s).finish(),
            CliResp::ListEnd => Enc::new(7).finish(),
            CliResp::ServiceState(s) => Enc::new(8)
                .bool(s.configured)
                .str(&s.config_path, SUMMARY_MAX)
                .opt_str(s.server.as_deref(), SUMMARY_MAX)
                .opt_str(s.client_name.as_deref(), NAME_MAX)
                .bool(s.driver_available)
                .u32(s.driver_tracking_volumes)
                .u32(s.driver_degraded_volumes)
                .finish(),
            CliResp::DriverInfo(d) => Enc::new(9)
                .bool(d.available)
                .u32(d.version)
                .opt_str(d.boot_id.as_deref(), NAME_MAX)
                .u32(d.strike_count)
                .bool(d.disable_tracking)
                .bool(d.model1b_configured)
                .bool(d.model1b_bound)
                .bool(d.model1b_loaded_on_boot)
                .u64(d.model1b_slot_seq)
                .u32(d.model1b_persisted_volumes)
                .opt_str(d.error.as_deref(), SUMMARY_MAX)
                .finish(),
            CliResp::DriverVolume(v) => Enc::new(10)
                .str(&v.source, NAME_MAX)
                .opt_str(v.partition.as_deref(), NAME_MAX)
                .str(&v.volume, VOLUME_MAX)
                .str(&v.state, STATE_MAX)
                .u64(v.instance_id)
                .u64(v.block_count)
                .u64(v.epoch_id)
                .u64(v.flush_seq)
                .u64(v.size_bytes)
                .finish(),
            CliResp::ActivityEvent(ev) => Enc::new(11)
                .i64(ev.timestamp_unix)
                .opt_str(ev.source.as_deref(), NAME_MAX)
                .u8(ev.level as u8)
                .opt_str(ev.mode.as_deref(), MODE_MAX)
                .str(&ev.summary, SUMMARY_MAX)
                .u64(ev.bytes_sent)
                .finish(),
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
                last_run_unix: d.opt_i64()?,
                next_run_unix: d.opt_i64()?,
                last_snapshot: d.opt_str(SNAP_MAX)?,
                last_error: d.opt_str(TEXT_MAX)?,
                mode: d.opt_str(MODE_MAX)?,
                progress: decode_opt_progress(&mut d)?,
            }),
            4 => CliResp::BackupDone {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                mode: d.str(MODE_MAX)?,
                blocks_sent: d.u64()?,
                blocks_discarded: d.u64()?,
                bytes_sent: d.u64()?,
            },
            5 => CliResp::Source(decode_source(&mut d)?),
            6 => CliResp::Snapshot(d.snapshot()?),
            7 => CliResp::ListEnd,
            8 => CliResp::ServiceState(ServiceSummary {
                configured: d.bool()?,
                config_path: d.str(SUMMARY_MAX)?,
                server: d.opt_str(SUMMARY_MAX)?,
                client_name: d.opt_str(NAME_MAX)?,
                driver_available: d.bool()?,
                driver_tracking_volumes: d.u32()?,
                driver_degraded_volumes: d.u32()?,
            }),
            9 => CliResp::DriverInfo(DriverSummary {
                available: d.bool()?,
                version: d.u32()?,
                boot_id: d.opt_str(NAME_MAX)?,
                strike_count: d.u32()?,
                disable_tracking: d.bool()?,
                model1b_configured: d.bool()?,
                model1b_bound: d.bool()?,
                model1b_loaded_on_boot: d.bool()?,
                model1b_slot_seq: d.u64()?,
                model1b_persisted_volumes: d.u32()?,
                error: d.opt_str(SUMMARY_MAX)?,
            }),
            10 => CliResp::DriverVolume(DriverVolumeInfo {
                source: d.str(NAME_MAX)?,
                partition: d.opt_str(NAME_MAX)?,
                volume: d.str(VOLUME_MAX)?,
                state: d.str(STATE_MAX)?,
                instance_id: d.u64()?,
                block_count: d.u64()?,
                epoch_id: d.u64()?,
                flush_seq: d.u64()?,
                size_bytes: d.u64()?,
            }),
            11 => CliResp::ActivityEvent(ActivityEvent {
                timestamp_unix: d.i64()?,
                source: d.opt_str(NAME_MAX)?,
                level: level_from(d.u8()?)?,
                mode: d.opt_str(MODE_MAX)?,
                summary: d.str(SUMMARY_MAX)?,
                bytes_sent: d.u64()?,
            }),
            _ => return Err(Malformed("unknown CliResp tag")),
        };
        d.finish()?;
        Ok(resp)
    }
}

pub trait LocalMsg: Sized {
    fn encode(&self) -> Result<LocalBuf, Malformed>;
    fn decode(buf: &[u8; LOCAL_MSG]) -> Result<Self, Malformed>;
}

macro_rules! impl_local_msg {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl LocalMsg for $ty {
                fn encode(&self) -> Result<LocalBuf, Malformed> {
                    <$ty>::encode(self)
                }
                fn decode(buf: &[u8; LOCAL_MSG]) -> Result<Self, Malformed> {
                    <$ty>::decode(buf)
                }
            }
        )+
    };
}

impl_local_msg!(WReq, WResp, CliReq, CliResp);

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
    if len != LOCAL_MSG {
        return Err(io::Error::new(ErrorKind::InvalidData, format!("invalid local frame length {len}")));
    }
    let mut buf = LocalBuf::zeroed();
    r.read_exact(&mut buf[..])?;
    Ok(Some(buf))
}

pub fn send_msg<W: Write + ?Sized, M: LocalMsg>(w: &mut W, msg: &M) -> anyhow::Result<()> {
    let buf = msg.encode()?;
    write_local_frame(w, &buf)?;
    Ok(())
}

pub fn recv_msg<R: Read + ?Sized, M: LocalMsg>(r: &mut R) -> anyhow::Result<Option<M>> {
    match read_local_frame(r)? {
        Some(buf) => Ok(Some(M::decode(&buf)?)),
        None => Ok(None),
    }
}

pub fn send_cli_req<T: Read + Write + ?Sized>(pipe: &mut T, req: &CliReq) -> anyhow::Result<()> {
    match send_msg(pipe, req) {
        Ok(()) => Ok(()),
        Err(err) => {
            // On overload, strata-svc writes `CliResp::Err` and closes its handle without reading
            // the request, so our write fails with `BrokenPipe` while the error stays buffered.
            let broken_pipe = err
                .chain()
                .find_map(|c| c.downcast_ref::<io::Error>())
                .is_some_and(|ioe| ioe.kind() == ErrorKind::BrokenPipe);
            if broken_pipe && let Ok(Some(CliResp::Err { message })) = recv_msg::<_, CliResp>(pipe) {
                bail!("strata-svc: {message}");
            }
            Err(err)
        }
    }
}

pub fn cli_call_list<T: Read + Write + ?Sized>(pipe: &mut T, req: &CliReq) -> anyhow::Result<Vec<CliResp>> {
    send_cli_req(pipe, req)?;
    let mut out = Vec::new();
    loop {
        let Some(resp) = recv_msg::<_, CliResp>(pipe)? else {
            bail!("strata-svc closed pipe unexpectedly");
        };
        match resp {
            CliResp::ListEnd => return Ok(out),
            CliResp::Err { message } => bail!("strata-svc: {message}"),
            other => out.push(other),
        }
    }
}

pub fn cli_call_one<T: Read + Write + ?Sized>(pipe: &mut T, req: &CliReq) -> anyhow::Result<CliResp> {
    send_cli_req(pipe, req)?;
    let Some(resp) = recv_msg::<_, CliResp>(pipe)? else {
        bail!("strata-svc closed pipe unexpectedly");
    };
    match resp {
        CliResp::Err { message } => bail!("strata-svc: {message}"),
        other => Ok(other),
    }
}

pub fn parse_status_responses(resps: Vec<CliResp>) -> anyhow::Result<ServiceStatusSnapshot> {
    let mut service = None;
    let mut sources = Vec::new();
    for resp in resps {
        match resp {
            CliResp::ServiceState(s) => service = Some(s),
            CliResp::SourceStatus(s) => sources.push(s),
            other => bail!("unexpected Status response frame: {other:?}"),
        }
    }
    let service = service.ok_or_else(|| anyhow::anyhow!("strata-svc Status response missing ServiceState"))?;
    Ok(ServiceStatusSnapshot { service, sources })
}

pub fn parse_driver_status_responses(resps: Vec<CliResp>) -> anyhow::Result<DriverStatusSnapshot> {
    let mut driver = None;
    let mut volumes = Vec::new();
    for resp in resps {
        match resp {
            CliResp::DriverInfo(d) => driver = Some(d),
            CliResp::DriverVolume(v) => volumes.push(v),
            other => bail!("unexpected DriverStatus response frame: {other:?}"),
        }
    }
    let driver = driver.ok_or_else(|| anyhow::anyhow!("strata-svc DriverStatus response missing DriverInfo"))?;
    Ok(DriverStatusSnapshot { driver, volumes })
}

pub fn parse_recent_events_responses(resps: Vec<CliResp>) -> anyhow::Result<Vec<ActivityEvent>> {
    let mut events = Vec::with_capacity(resps.len());
    for resp in resps {
        match resp {
            CliResp::ActivityEvent(ev) => events.push(ev),
            other => bail!("unexpected RecentEvents response frame: {other:?}"),
        }
    }
    Ok(events)
}

pub fn parse_sources_responses(resps: Vec<CliResp>) -> anyhow::Result<Vec<SourceInfo>> {
    let mut out = Vec::with_capacity(resps.len());
    for resp in resps {
        match resp {
            CliResp::Source(s) => out.push(s),
            other => bail!("unexpected ListSources response frame: {other:?}"),
        }
    }
    Ok(out)
}

pub fn parse_snapshots_responses(resps: Vec<CliResp>) -> anyhow::Result<Vec<SnapshotInfo>> {
    let mut out = Vec::with_capacity(resps.len());
    for resp in resps {
        match resp {
            CliResp::Snapshot(s) => out.push(s),
            other => bail!("unexpected ListSnapshots response frame: {other:?}"),
        }
    }
    Ok(out)
}

pub fn parse_backup_done_response(resp: CliResp) -> anyhow::Result<BackupDoneInfo> {
    match resp {
        CliResp::BackupDone { source, snapshot, mode, blocks_sent, blocks_discarded, bytes_sent } => {
            Ok(BackupDoneInfo { source, snapshot, mode, blocks_sent, blocks_discarded, bytes_sent })
        }
        other => bail!("unexpected RunBackup response from strata-svc: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use strata_proto::msg::SourceKind;

    #[test]
    fn worker_and_cli_ipc_roundtrip_and_strictness() {
        let snap = SnapshotInfo {
            name: "strata-20261220T010000Z-g4".into(),
            guid: 42,
            generation: 4,
            unix_time: 1_797_728_400,
            used_bytes: 1_048_576,
        };
        let src_sys =
            SourceInfo { name: "sys".into(), kind: SourceKind::Block, snapshots: 12, newest: Some(snap.clone()) };
        let src_empty = SourceInfo { name: "empty".into(), kind: SourceKind::Block, snapshots: 0, newest: None };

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
            WReq::BeginDiskBackup { source: "sysdisk".into(), base_gen: Some(3) },
            WReq::BeginDiskBackup { source: "sysdisk".into(), base_gen: None },
            WReq::PutDiskLayoutChunk { data: vec![b'{'; LAYOUT_IPC_CHUNK], final_chunk: false },
            WReq::PutDiskLayoutChunk { data: b"{}".to_vec(), final_chunk: true },
            WReq::SelectPartition {
                part: "p3_os".into(),
                geometry: BlockGeometry { size_bytes: 1 << 34, block_size: 65_536 },
            },
            WReq::GetDiskLayout { source: "sysdisk".into(), snapshot: snap.name.clone() },
            WReq::HashPartitionRange {
                source: "sysdisk".into(),
                snapshot: snap.name.clone(),
                part: "p3_os".into(),
                level: 1,
                start_index: 32,
                count: 128,
            },
            WReq::BeginPartitionRestore {
                source: "sysdisk".into(),
                snapshot: snap.name.clone(),
                part: "p3_os".into(),
                mode: BlockRestoreMode::Full,
            },
            WReq::BeginPartitionRestore {
                source: "sysdisk".into(),
                snapshot: snap.name.clone(),
                part: "p3_os".into(),
                mode: BlockRestoreMode::Delta { from: "strata-20261219T000000Z-g3".into() },
            },
            WReq::BeginPartitionRestore {
                source: "sysdisk".into(),
                snapshot: snap.name.clone(),
                part: "p3_os".into(),
                mode: BlockRestoreMode::Ranges { ranges: (0..BLOCK_RANGES_MAX as u64).map(|i| (i * 16, 4)).collect() },
            },
        ];
        for r in &w_reqs {
            let enc = r.encode().unwrap();
            let dec = WReq::decode(&enc).unwrap();
            assert_eq!(&dec, r);
            assert_eq!(*dec.encode().unwrap(), *enc);
        }

        let w_resps = vec![
            WResp::Ok,
            WResp::SignAuth { tls_ekm: TlsEkm([0x44; 32]), nonce: [0x55; 32] },
            WResp::AuthOk { role: Role::ReadWrite },
            WResp::Source(src_sys.clone()),
            WResp::Source(src_empty),
            WResp::Source(SourceInfo {
                name: "sysdisk".into(),
                kind: SourceKind::Disk,
                snapshots: 2,
                newest: Some(snap.clone()),
            }),
            WResp::Snapshot(snap.clone()),
            WResp::ListEnd,
            WResp::BlockReady { server_gen: 7, head_snapshot: Some(snap.name.clone()), in_progress: true },
            WResp::BlockReady { server_gen: 0, head_snapshot: None, in_progress: false },
            WResp::Busy { retry_after_ms: 2500 },
            WResp::HashChunk { hashes: vec![[0xaa; 16]; HASH_CHUNK_MAX] },
            WResp::CheckpointAck { seq: 3 },
            WResp::Committed { snapshot: snap.name.clone() },
            WResp::BlockRestoreReady { size_bytes: 1 << 32, block_size: 65_536 },
            WResp::Restored,
            WResp::error(ErrorCode::Forbidden, "denied"),
            WResp::DiskLayoutChunk { data: vec![b'x'; LAYOUT_IPC_CHUNK] },
            WResp::PartitionReady { in_progress: true },
            WResp::PartitionReady { in_progress: false },
        ];
        for r in &w_resps {
            let enc = r.encode().unwrap();
            let dec = WResp::decode(&enc).unwrap();
            assert_eq!(&dec, r);
            assert_eq!(*dec.encode().unwrap(), *enc);
        }

        let cli_reqs = vec![
            CliReq::Status,
            CliReq::RunBackup { source: "sys".into() },
            CliReq::ListSources,
            CliReq::ListSnapshots { source: "sys".into() },
            CliReq::ReloadConfig,
            CliReq::DriverStatus,
            CliReq::RecentEvents,
        ];
        for r in &cli_reqs {
            let enc = r.encode().unwrap();
            let dec = CliReq::decode(&enc).unwrap();
            assert_eq!(&dec, r);
            assert_eq!(*dec.encode().unwrap(), *enc);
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
                mode: Some("cbt".into()),
                progress: None,
            }),
            CliResp::BackupDone {
                source: "sys".into(),
                snapshot: snap.name.clone(),
                mode: "cbt".into(),
                blocks_sent: 120,
                blocks_discarded: 15,
                bytes_sent: 120 * 65_536,
            },
            CliResp::Source(src_sys),
            CliResp::Snapshot(snap),
            CliResp::ListEnd,
            CliResp::ServiceState(ServiceSummary {
                configured: false,
                config_path: r"C:\ProgramData\Strata\config.json".into(),
                server: None,
                client_name: None,
                driver_available: false,
                driver_tracking_volumes: 0,
                driver_degraded_volumes: 0,
            }),
            CliResp::DriverInfo(DriverSummary {
                available: false,
                version: 0,
                boot_id: None,
                strike_count: 0,
                disable_tracking: false,
                model1b_configured: false,
                model1b_bound: false,
                model1b_loaded_on_boot: false,
                model1b_slot_seq: 0,
                model1b_persisted_volumes: 0,
                error: None,
            }),
            CliResp::DriverVolume(DriverVolumeInfo {
                source: "sys".into(),
                partition: None,
                volume: r"C:\".into(),
                state: "tracking".into(),
                instance_id: 1,
                block_count: 16_384,
                epoch_id: 2,
                flush_seq: 5,
                size_bytes: 1 << 30,
            }),
            CliResp::ActivityEvent(ActivityEvent {
                timestamp_unix: 1_797_728_400,
                source: None,
                level: ActivityLevel::Info,
                mode: None,
                summary: "service started (standby)".into(),
                bytes_sent: 0,
            }),
        ];
        for r in &cli_resps {
            let enc = r.encode().unwrap();
            let dec = CliResp::decode(&enc).unwrap();
            assert_eq!(&dec, r);
            assert_eq!(*dec.encode().unwrap(), *enc);
        }

        // Non-zero trailing padding must be rejected on decode.
        let mut bad = *CliReq::Status.encode().unwrap();
        bad[LOCAL_MSG - 1] = 1;
        assert!(CliReq::decode(&bad).is_err());

        let mut bad_layout_req =
            *WReq::PutDiskLayoutChunk { data: b"ab".to_vec(), final_chunk: true }.encode().unwrap();
        bad_layout_req[10] = 1;
        assert!(WReq::decode(&bad_layout_req).is_err());

        let mut bad_layout_resp = *WResp::DiskLayoutChunk { data: b"ab".to_vec() }.encode().unwrap();
        bad_layout_resp[10] = 1;
        assert!(WResp::decode(&bad_layout_resp).is_err());

        // Over-limit hash chunk, layout chunk, and block ranges must fail cleanly on encode.
        assert!(WResp::HashChunk { hashes: vec![[0; 16]; HASH_CHUNK_MAX + 1] }.encode().is_err());
        assert!(WReq::PutDiskLayoutChunk { data: vec![0; LAYOUT_IPC_CHUNK + 1], final_chunk: true }.encode().is_err());
        assert!(WResp::DiskLayoutChunk { data: vec![0; LAYOUT_IPC_CHUNK + 1] }.encode().is_err());
        assert!(
            WReq::BeginBlockRestore {
                source: "sys".into(),
                snapshot: "s".into(),
                mode: BlockRestoreMode::Ranges { ranges: vec![(0, 1); BLOCK_RANGES_MAX + 1] },
            }
            .encode()
            .is_err()
        );
        assert!(
            WReq::BeginPartitionRestore {
                source: "sysdisk".into(),
                snapshot: "s".into(),
                part: "p1".into(),
                mode: BlockRestoreMode::Ranges { ranges: vec![(0, 1); BLOCK_RANGES_MAX + 1] },
            }
            .encode()
            .is_err()
        );
    }

    #[test]
    fn observability_cli_variants_fit_local_msg_at_worst_case_bounds() {
        let max_name = "a".repeat(NAME_MAX);
        let max_vol = "v".repeat(VOLUME_MAX);
        let max_snap = "s".repeat(SNAP_MAX);
        let max_text = "e".repeat(TEXT_MAX);
        let max_mode = "m".repeat(MODE_MAX);
        let max_summary = "x".repeat(SUMMARY_MAX);
        let max_state = "t".repeat(STATE_MAX);

        let worst_reqs = [
            CliReq::Status,
            CliReq::RunBackup { source: max_name.clone() },
            CliReq::ListSources,
            CliReq::ListSnapshots { source: max_name.clone() },
            CliReq::ReloadConfig,
            CliReq::DriverStatus,
            CliReq::RecentEvents,
        ];
        for req in &worst_reqs {
            let enc = req.encode().expect("worst-case CliReq must fit inside LOCAL_MSG");
            assert_eq!(enc[LOCAL_MSG - 1], 0);
            let dec = CliReq::decode(&enc).unwrap();
            assert_eq!(&dec, req);
            assert_eq!(*dec.encode().unwrap(), *enc);
        }

        let worst_source_status = SourceStatus {
            name: max_name.clone(),
            volume: max_vol.clone(),
            state: SourceRunState::Running,
            last_run_unix: Some(i64::MAX),
            next_run_unix: Some(i64::MAX),
            last_snapshot: Some(max_snap.clone()),
            last_error: Some(max_text.clone()),
            mode: Some(max_mode.clone()),
            progress: Some(BackupProgress {
                phase: BackupPhase::Uploading,
                bytes_done: u64::MAX - 1,
                bytes_total: u64::MAX,
                blocks_sent: 1_000_000,
                blocks_discarded: 500_000,
                active_partition: Some(max_name.clone()),
            }),
        };
        let worst_service = ServiceSummary {
            configured: true,
            config_path: max_summary.clone(),
            server: Some(max_summary.clone()),
            client_name: Some(max_name.clone()),
            driver_available: true,
            driver_tracking_volumes: u32::MAX,
            driver_degraded_volumes: u32::MAX,
        };
        let worst_driver = DriverSummary {
            available: true,
            version: 1,
            boot_id: Some(max_name.clone()),
            strike_count: 3,
            disable_tracking: true,
            model1b_configured: true,
            model1b_bound: true,
            model1b_loaded_on_boot: true,
            model1b_slot_seq: u64::MAX,
            model1b_persisted_volumes: u32::MAX,
            error: Some(max_summary.clone()),
        };
        let worst_volume = DriverVolumeInfo {
            source: max_name.clone(),
            partition: Some(max_name.clone()),
            volume: max_vol.clone(),
            state: max_state.clone(),
            instance_id: u64::MAX,
            block_count: u64::MAX,
            epoch_id: u64::MAX,
            flush_seq: u64::MAX,
            size_bytes: u64::MAX,
        };
        let worst_event = ActivityEvent {
            timestamp_unix: i64::MAX,
            source: Some(max_name.clone()),
            level: ActivityLevel::Error,
            mode: Some(max_mode.clone()),
            summary: max_summary.clone(),
            bytes_sent: u64::MAX,
        };

        let worst_snap = SnapshotInfo {
            name: max_snap.clone(),
            guid: u64::MAX,
            generation: u64::MAX,
            unix_time: i64::MAX,
            used_bytes: u64::MAX,
        };
        let worst_resps = [
            CliResp::Ok,
            CliResp::Err { message: max_text.clone() },
            CliResp::SourceStatus(worst_source_status.clone()),
            CliResp::BackupDone {
                source: max_name.clone(),
                snapshot: max_snap.clone(),
                mode: max_mode.clone(),
                blocks_sent: u64::MAX,
                blocks_discarded: u64::MAX,
                bytes_sent: u64::MAX,
            },
            CliResp::Source(SourceInfo {
                name: max_name.clone(),
                kind: SourceKind::Block,
                snapshots: u32::MAX,
                newest: Some(worst_snap.clone()),
            }),
            CliResp::Snapshot(worst_snap),
            CliResp::ListEnd,
            CliResp::ServiceState(worst_service.clone()),
            CliResp::DriverInfo(worst_driver.clone()),
            CliResp::DriverVolume(worst_volume.clone()),
            CliResp::ActivityEvent(worst_event.clone()),
        ];
        for resp in &worst_resps {
            let enc = resp.encode().expect("worst-case CliResp must fit inside LOCAL_MSG");
            // Strictly inside LOCAL_MSG (final padding byte remains unused zero).
            assert_eq!(enc[LOCAL_MSG - 1], 0);
            let dec = CliResp::decode(&enc).unwrap();
            assert_eq!(&dec, resp);
            assert_eq!(*dec.encode().unwrap(), *enc);
        }

        // Absent progress with non-zero inner payload must fail canonical decode.
        let mut absent_progress_wire = *CliResp::SourceStatus(SourceStatus {
            name: "s".into(),
            volume: "v".into(),
            state: SourceRunState::Idle,
            last_run_unix: None,
            next_run_unix: None,
            last_snapshot: None,
            last_error: None,
            mode: None,
            progress: None,
        })
        .encode()
        .unwrap();
        let progress_off = 2
            + (2 + NAME_MAX)
            + (2 + VOLUME_MAX)
            + 1
            + 9
            + 9
            + (1 + 2 + SNAP_MAX)
            + (1 + 2 + TEXT_MAX)
            + (1 + 2 + MODE_MAX);
        // `progress_off` is `present=0`; `progress_off + 1` is `phase` (setting it to 1 is non-canonical).
        absent_progress_wire[progress_off + 1] = 1;
        assert!(CliResp::decode(&absent_progress_wire).is_err());

        // Over-limit string bounds must be rejected on encode.
        assert!(
            CliResp::ServiceState(ServiceSummary { config_path: "x".repeat(SUMMARY_MAX + 1), ..worst_service.clone() })
                .encode()
                .is_err()
        );
        assert!(
            CliResp::DriverVolume(DriverVolumeInfo { volume: "v".repeat(VOLUME_MAX + 1), ..worst_volume.clone() })
                .encode()
                .is_err()
        );
        assert!(
            CliResp::DriverVolume(DriverVolumeInfo { state: "t".repeat(STATE_MAX + 1), ..worst_volume })
                .encode()
                .is_err()
        );
        assert!(
            CliResp::ActivityEvent(ActivityEvent { summary: "x".repeat(SUMMARY_MAX + 1), ..worst_event })
                .encode()
                .is_err()
        );

        // JSON view serialization round-trip.
        let snap = ServiceStatusSnapshot { service: worst_service, sources: vec![worst_source_status] };
        let json = serde_json::to_string(&snap).unwrap();
        assert_eq!(serde_json::from_str::<ServiceStatusSnapshot>(&json).unwrap(), snap);
    }

    #[test]
    fn local_frame_io_roundtrip_and_bounds() {
        let mut wire = Vec::new();
        let r1 = WReq::ListSources;
        let r2 = WReq::Abort;
        send_msg(&mut wire, &r1).unwrap();
        send_msg(&mut wire, &r2).unwrap();

        let mut cur = Cursor::new(&wire);
        assert_eq!(recv_msg::<_, WReq>(&mut cur).unwrap(), Some(r1));
        assert_eq!(recv_msg::<_, WReq>(&mut cur).unwrap(), Some(r2));
        assert_eq!(recv_msg::<_, WReq>(&mut cur).unwrap(), None);

        // Reject zero-length, non-canonical short, oversized, and truncated frames.
        for bad_len in [0u32, 1, (LOCAL_MSG - 1) as u32, (LOCAL_MSG + 1) as u32] {
            assert_eq!(
                read_local_frame(&mut Cursor::new(bad_len.to_le_bytes())).err().unwrap().kind(),
                ErrorKind::InvalidData
            );
        }
        assert_eq!(read_local_frame(&mut Cursor::new([1u8, 2])).err().unwrap().kind(), ErrorKind::UnexpectedEof);
    }
}
