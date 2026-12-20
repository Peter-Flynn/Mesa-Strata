//! Canonical fixed-size local IPC codecs (`strata_proto::local`) for Windows privilege-split
//! control pipes:
//! - `WReq` / `WResp`: `LocalSystem` `strata-svc` <-> AppContainer `strata-svc --net-child`
//!   (no long-term private keys or restore tokens ever cross into `--net-child`).
//! - `CliReq` / `CliResp`: `strata-cli` <-> `strata-svc` over `\\.\pipe\strata-svc`.

use std::io::{self, ErrorKind, Read, Write};

use strata_proto::crypto::{Role, TlsEkm};
pub use strata_proto::local::{
    ADDR_MAX, BLOCK_RANGES_MAX, BlockRestoreMode, HASH_CHUNK_MAX, NAME_MAX, SNAP_MAX, TEXT_MAX,
};
use strata_proto::local::{Dec, Enc, LOCAL_MSG, LocalBuf, Malformed, sanitize_text};
use strata_proto::msg::{BlockGeometry, ErrorCode, SnapshotInfo, SourceKind};
use strata_proto::session::Compression;
use zeroize::Zeroizing;

pub const ADMIN_PIPE_NAME: &str = r"\\.\pipe\strata-svc";
pub const VOLUME_MAX: usize = 128;
pub const MODE_MAX: usize = 16;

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
    BlockReady { server_gen: u64, head_snapshot: Option<String>, in_progress: bool },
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
    pub mode: Option<String>,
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
    Source {
        name: String,
        kind: SourceKind,
        snapshots: u32,
        newest: Option<SnapshotInfo>,
    },
    Snapshot(SnapshotInfo),
    ListEnd,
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
            WResp::Source { name, kind, snapshots, newest } => {
                Enc::new(4).str(name, NAME_MAX).kind(*kind).u32(*snapshots).opt_snapshot(newest.as_ref()).finish()
            }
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
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<WResp, Malformed> {
        let mut d = Dec::new(buf);
        let resp = match d.u16()? {
            1 => WResp::Ok,
            2 => WResp::SignAuth { tls_ekm: TlsEkm(d.array()?), nonce: d.array()? },
            3 => WResp::AuthOk { role: d.role()? },
            4 => WResp::Source {
                name: d.str(NAME_MAX)?,
                kind: d.kind()?,
                snapshots: d.u32()?,
                newest: d.opt_snapshot()?,
            },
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
            CliResp::SourceStatus(st) => Enc::new(3)
                .str(&st.name, NAME_MAX)
                .str(&st.volume, VOLUME_MAX)
                .u8(state_to(st.state))
                .opt_i64(st.last_run_unix)
                .opt_i64(st.next_run_unix)
                .opt_str(st.last_snapshot.as_deref(), SNAP_MAX)
                .opt_str(st.last_error.as_deref(), TEXT_MAX)
                .opt_str(st.mode.as_deref(), MODE_MAX)
                .finish(),
            CliResp::BackupDone { source, snapshot, mode, blocks_sent, blocks_discarded, bytes_sent } => Enc::new(4)
                .str(source, NAME_MAX)
                .str(snapshot, SNAP_MAX)
                .str(mode, MODE_MAX)
                .u64(*blocks_sent)
                .u64(*blocks_discarded)
                .u64(*bytes_sent)
                .finish(),
            CliResp::Source { name, kind, snapshots, newest } => {
                Enc::new(5).str(name, NAME_MAX).kind(*kind).u32(*snapshots).opt_snapshot(newest.as_ref()).finish()
            }
            CliResp::Snapshot(s) => Enc::new(6).snapshot(s).finish(),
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
                last_run_unix: d.opt_i64()?,
                next_run_unix: d.opt_i64()?,
                last_snapshot: d.opt_str(SNAP_MAX)?,
                last_error: d.opt_str(TEXT_MAX)?,
                mode: d.opt_str(MODE_MAX)?,
            }),
            4 => CliResp::BackupDone {
                source: d.str(NAME_MAX)?,
                snapshot: d.str(SNAP_MAX)?,
                mode: d.str(MODE_MAX)?,
                blocks_sent: d.u64()?,
                blocks_discarded: d.u64()?,
                bytes_sent: d.u64()?,
            },
            5 => CliResp::Source {
                name: d.str(NAME_MAX)?,
                kind: d.kind()?,
                snapshots: d.u32()?,
                newest: d.opt_snapshot()?,
            },
            6 => CliResp::Snapshot(d.snapshot()?),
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
            WResp::BlockReady { server_gen: 7, head_snapshot: Some(snap.name.clone()), in_progress: true },
            WResp::BlockReady { server_gen: 0, head_snapshot: None, in_progress: false },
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
                mode: Some("cbt".into()),
            }),
            CliResp::BackupDone {
                source: "sys".into(),
                snapshot: snap.name.clone(),
                mode: "cbt".into(),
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
