use std::borrow::Cow;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::crypto::Role;

pub const PROTOCOL_VERSION: u16 = 1;

mod sig64 {
    use super::*;
    use serde::de::{Error, Visitor};

    pub fn serialize<S: Serializer>(sig: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(sig)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = [u8; 64];
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("64-byte signature")
            }
            fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }
        }
        d.deserialize_bytes(V)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    UnsupportedVersion,
    AuthFailed,
    Overloaded,
    Internal,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Dataset,
    Zvol,
    Block,
    Disk,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::Dataset => "dataset",
            SourceKind::Zvol => "zvol",
            SourceKind::Block => "block",
            SourceKind::Disk => "disk",
        }
    }
}

impl std::fmt::Display for SourceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockGeometry {
    pub size_bytes: u64,
    pub block_size: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub name: String,
    pub guid: u64,
    pub generation: u64,
    pub unix_time: i64,
    pub used_bytes: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SourceInfo {
    pub name: String,
    pub kind: SourceKind,
    pub snapshots: u32,
    pub newest: Option<SnapshotInfo>,
}

/// Decoded by zfsd from the dataset's `receive_resume_token` and passed as plain numbers so
/// neither client half parses a server-supplied token string.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumePoint {
    pub fromguid: u64,
    pub toguid: u64,
    pub object: u64,
    pub offset: u64,
    pub raw: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct HeadRef {
    pub name: String,
    pub guid: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitMeta {
    pub interval_secs: Option<u64>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum RestoreMode {
    Full,
    Delta { from: String },
    Ranges { ranges: Vec<(u64, u32)> },
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    BadRequest,
    Forbidden,
    NotFound,
    Conflict,
    Validation,
    Internal,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum Msg {
    AuthChallenge {
        version: u16,
        nonce: [u8; 32],
    },
    AuthResponse {
        version: u16,
        client: String,
        pubkey: [u8; 32],
        #[serde(with = "sig64")]
        sig: [u8; 64],
    },
    AuthOk {
        version: u16,
        role: Role,
    },
    AuthReject {
        reason: RejectReason,
    },
    ListSources,
    Sources(Vec<SourceInfo>),
    ListSnapshots {
        source: String,
    },
    Snapshots(Vec<SnapshotInfo>),
    BeginBackup {
        source: String,
        kind: SourceKind,
        raw: bool,
        geometry: Option<BlockGeometry>,
        base_gen: Option<u64>,
    },
    Ready {
        server_gen: u64,
        head: Option<HeadRef>,
        resume: Option<ResumePoint>,
        in_progress: bool,
    },
    Busy {
        retry_after_ms: u32,
    },
    DiscardResume,
    ZfsChunk(#[serde(with = "serde_bytes")] Vec<u8>),
    Extent {
        offset: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
        hashes: Vec<[u8; 16]>,
    },
    Discard {
        offset: u64,
        len: u64,
    },
    HashRange {
        source: Option<String>,
        snapshot: Option<String>,
        level: u8,
        start_index: u64,
        count: u32,
    },
    HashRangeReply {
        hashes: Vec<[u8; 16]>,
    },
    Checkpoint {
        seq: u64,
    },
    CheckpointAck {
        seq: u64,
    },
    Commit {
        generation: u64,
        meta: CommitMeta,
    },
    Committed {
        snapshot: String,
    },
    BeginRestore {
        source: String,
        snapshot: String,
        mode: RestoreMode,
    },
    BlockRestoreReady {
        size_bytes: u64,
        block_size: u32,
    },
    RestoreDone,
    Abort,
    Error {
        code: ErrorCode,
        message: String,
    },
    Rebase {
        source: String,
        snapshot: String,
    },
    Rebased,
    CheckBlockHead {
        source: String,
    },
    BlockHead {
        server_gen: u64,
        head: Option<String>,
        in_progress: bool,
    },
    PutDiskLayout {
        #[serde(with = "serde_bytes")]
        layout: Vec<u8>,
    },
    DiskLayoutAck,
    SelectPartition {
        part: String,
        geometry: BlockGeometry,
    },
    PartitionReady {
        in_progress: bool,
    },
    GetDiskLayout {
        source: String,
        snapshot: String,
    },
    DiskLayout {
        #[serde(with = "serde_bytes")]
        layout: Vec<u8>,
    },
    HashPartitionRange {
        source: String,
        snapshot: String,
        part: String,
        level: u8,
        start_index: u64,
        count: u32,
    },
    BeginPartitionRestore {
        source: String,
        snapshot: String,
        part: String,
        mode: RestoreMode,
    },
}

pub const MAX_MSG: usize = 1 << 20;
pub const ZFS_CHUNK: usize = 256 * 1024;
pub const MAX_LAYOUT_BYTES: usize = 256 * 1024;

pub fn encode(msg: &Msg, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    let out_taken = std::mem::take(out);
    let mut buf = postcard::to_extend(msg, out_taken).expect("postcard to Vec");
    let len = (buf.len() - start - 4) as u32;
    buf[start..start + 4].copy_from_slice(&len.to_le_bytes());
    *out = buf;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("{0}")]
    Postcard(#[from] postcard::Error),
    #[error("{0}")]
    Invalid(&'static str),
}

fn validate_decoded(msg: &mut Msg) -> Result<(), DecodeError> {
    match msg {
        Msg::Sources(sources) => {
            for s in sources {
                if !crate::names::valid_name(&s.name) {
                    return Err(DecodeError::Invalid("invalid source name in Sources"));
                }
                if let Some(newest) = &s.newest
                    && !crate::names::valid_server_snapshot_name(&newest.name)
                {
                    return Err(DecodeError::Invalid("invalid newest snapshot name in Sources"));
                }
            }
        }
        Msg::Snapshots(snaps) => {
            for s in snaps {
                if !crate::names::valid_server_snapshot_name(&s.name) {
                    return Err(DecodeError::Invalid("invalid snapshot name in Snapshots"));
                }
            }
        }
        Msg::Ready { head: Some(head), .. } => {
            if !crate::names::valid_server_snapshot_name(&head.name) {
                return Err(DecodeError::Invalid("invalid head snapshot name in Ready"));
            }
        }
        Msg::BlockHead { head: Some(head), .. } => {
            if !crate::names::valid_server_snapshot_name(head) {
                return Err(DecodeError::Invalid("invalid head snapshot name in BlockHead"));
            }
        }
        Msg::Committed { snapshot } => {
            if !crate::names::valid_server_snapshot_name(snapshot) {
                return Err(DecodeError::Invalid("invalid snapshot name in Committed"));
            }
        }
        Msg::Error { message, .. } => {
            if let Cow::Owned(clean) = sanitize_terminal_str(message) {
                *message = clean;
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn decode(bytes: &[u8]) -> Result<Msg, DecodeError> {
    let (mut msg, rest) = postcard::take_from_bytes(bytes)?;
    if !rest.is_empty() {
        return Err(DecodeError::Postcard(postcard::Error::DeserializeBadEncoding));
    }
    validate_decoded(&mut msg)?;
    Ok(msg)
}

pub fn select_snapshot<'a>(snaps: &'a [SnapshotInfo], source: &str, want: &str) -> Result<&'a SnapshotInfo, String> {
    if want == "latest" {
        snaps.last().ok_or_else(|| format!("the server has no snapshots of {source:?}"))
    } else {
        snaps.iter().find(|s| s.name == want).ok_or_else(|| format!("no snapshot {want} of {source}"))
    }
}

fn is_unsafe_terminal_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

pub fn sanitize_terminal_str(s: &str) -> Cow<'_, str> {
    if !s.chars().any(is_unsafe_terminal_char) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        out.push(if is_unsafe_terminal_char(c) { '?' } else { c });
    }
    Cow::Owned(out)
}

pub fn format_sources_table(rows: &[SourceInfo]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "{:<16} {:<8} {:>5}  NEWEST", "SOURCE", "KIND", "SNAPS");
    for s in rows {
        let newest = s
            .newest
            .as_ref()
            .map(|n| format!("{} ({})", sanitize_terminal_str(&n.name), crate::names::utc_readable(n.unix_time)))
            .unwrap_or_else(|| "-".into());
        let _ = writeln!(
            out,
            "{:<16} {:<8} {:>5}  {newest}",
            sanitize_terminal_str(&s.name),
            format!("{:?}", s.kind),
            s.snapshots
        );
    }
    out
}

pub fn format_snapshots_table(rows: &[SnapshotInfo]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "{:<34} {:>6} {:<22} {:>14}", "SNAPSHOT", "GEN", "TIME", "USED");
    for s in rows {
        let _ = writeln!(
            out,
            "{:<34} {:>6} {:<22} {:>14}",
            sanitize_terminal_str(&s.name),
            s.generation,
            crate::names::utc_readable(s.unix_time),
            s.used_bytes
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let msgs = vec![
            Msg::AuthChallenge { version: PROTOCOL_VERSION, nonce: [7; 32] },
            Msg::AuthResponse { version: PROTOCOL_VERSION, client: "nas".into(), pubkey: [1; 32], sig: [2; 64] },
            Msg::AuthOk { version: PROTOCOL_VERSION, role: Role::RestoreOnly },
            Msg::BeginBackup {
                source: "home".into(),
                kind: SourceKind::Dataset,
                raw: false,
                geometry: None,
                base_gen: None,
            },
            Msg::BeginBackup {
                source: "vm1".into(),
                kind: SourceKind::Block,
                raw: false,
                geometry: Some(BlockGeometry { size_bytes: 1 << 30, block_size: 65_536 }),
                base_gen: Some(4),
            },
            Msg::ZfsChunk(vec![1, 2, 3]),
            Msg::Extent { offset: 65_536, data: vec![0xAB; 64], hashes: vec![[9; 16]] },
            Msg::Discard { offset: 131_072, len: 65_536 },
            Msg::HashRange {
                source: Some("vm1".into()),
                snapshot: Some("strata-20260101T000000Z-g1".into()),
                level: 1,
                start_index: 0,
                count: 16,
            },
            Msg::HashRangeReply { hashes: vec![[0; 16], [5; 16]] },
            Msg::Checkpoint { seq: 3 },
            Msg::CheckpointAck { seq: 3 },
            Msg::BeginRestore {
                source: "vm1".into(),
                snapshot: "strata-20260101T000000Z-g1".into(),
                mode: RestoreMode::Ranges { ranges: vec![(0, 4), (16, 2)] },
            },
            Msg::BlockRestoreReady { size_bytes: 1 << 20, block_size: 65_536 },
            Msg::Ready {
                server_gen: 7,
                head: Some(HeadRef { name: "strata-20260101T000000Z-g7".into(), guid: 99 }),
                resume: Some(ResumePoint { fromguid: 1, toguid: 2, object: 3, offset: 4, raw: false }),
                in_progress: true,
            },
            Msg::CheckBlockHead { source: "vm1".into() },
            Msg::BlockHead { server_gen: 7, head: Some("strata-20260101T000000Z-g7".into()), in_progress: false },
            Msg::BlockHead { server_gen: 0, head: None, in_progress: false },
            Msg::Sources(vec![
                SourceInfo {
                    name: "sys_disk-1".into(),
                    kind: SourceKind::Disk,
                    snapshots: 2,
                    newest: Some(SnapshotInfo {
                        name: "strata-20260101T000000Z-g2".into(),
                        guid: 42,
                        generation: 2,
                        unix_time: 1_767_225_600,
                        used_bytes: 4096,
                    }),
                },
                SourceInfo { name: "empty".into(), kind: SourceKind::Block, snapshots: 0, newest: None },
            ]),
            Msg::Snapshots(vec![SnapshotInfo {
                name: "strata-20260101T000000Z-g1".into(),
                guid: 41,
                generation: 1,
                unix_time: 1_767_225_500,
                used_bytes: 2048,
            }]),
            Msg::Committed { snapshot: "strata-20260101T000000Z-g3".into() },
            Msg::Error { code: ErrorCode::Conflict, message: "source exists under both ds/ and blk/".into() },
            Msg::BeginBackup {
                source: "sysdisk".into(),
                kind: SourceKind::Disk,
                raw: false,
                geometry: None,
                base_gen: Some(1),
            },
            Msg::PutDiskLayout { layout: br#"{"partitions":[{"partName":"p1"}]}"#.to_vec() },
            Msg::DiskLayoutAck,
            Msg::SelectPartition {
                part: "p1".into(),
                geometry: BlockGeometry { size_bytes: 1 << 20, block_size: 65_536 },
            },
            Msg::PartitionReady { in_progress: true },
            Msg::GetDiskLayout { source: "sysdisk".into(), snapshot: "strata-20260101T000000Z-g1".into() },
            Msg::DiskLayout { layout: br#"{"partitions":[{"partName":"p1"}]}"#.to_vec() },
            Msg::HashPartitionRange {
                source: "sysdisk".into(),
                snapshot: "strata-20260101T000000Z-g1".into(),
                part: "p1".into(),
                level: 1,
                start_index: 0,
                count: 16,
            },
            Msg::BeginPartitionRestore {
                source: "sysdisk".into(),
                snapshot: "strata-20260101T000000Z-g1".into(),
                part: "p1".into(),
                mode: RestoreMode::Ranges { ranges: vec![(0, 4)] },
            },
        ];
        let mut buf = Vec::new();
        for m in &msgs {
            encode(m, &mut buf);
        }
        let mut rest = &buf[..];
        for m in &msgs {
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            assert_eq!(&decode(&rest[4..4 + len]).unwrap(), m);
            rest = &rest[4 + len..];
        }
        assert!(rest.is_empty());
    }

    #[test]
    fn select_snapshot_latest_named_and_missing() {
        let snaps = vec![
            SnapshotInfo { name: "s1".into(), guid: 1, generation: 1, unix_time: 10, used_bytes: 0 },
            SnapshotInfo { name: "s2".into(), guid: 2, generation: 2, unix_time: 20, used_bytes: 0 },
        ];
        assert_eq!(select_snapshot(&snaps, "vm1", "latest").unwrap().name, "s2");
        assert_eq!(select_snapshot(&snaps, "vm1", "s1").unwrap().name, "s1");
        assert!(select_snapshot(&snaps, "vm1", "missing").is_err());
        assert!(select_snapshot(&[], "vm1", "latest").is_err());
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut buf = Vec::new();
        encode(&Msg::ListSources, &mut buf);
        let len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
        let mut with_trailing = buf[4..4 + len].to_vec();
        assert_eq!(decode(&with_trailing).unwrap(), Msg::ListSources);
        with_trailing.push(0);
        assert_eq!(decode(&with_trailing).unwrap_err(), DecodeError::Postcard(postcard::Error::DeserializeBadEncoding));
    }

    #[test]
    fn decode_rejects_malformed_server_names_and_sanitizes_error_message() {
        let roundtrip_raw = |msg: &Msg| -> Result<Msg, DecodeError> {
            let mut buf = Vec::new();
            encode(msg, &mut buf);
            let len = u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize;
            decode(&buf[4..4 + len])
        };

        let valid_snap = SnapshotInfo {
            name: "strata-20260101T000000Z-g1".into(),
            guid: 1,
            generation: 1,
            unix_time: 0,
            used_bytes: 0,
        };

        for bad_src in ["", "_server", "BadCase", "a/b", "src\x1b[31m", "src\u{202E}", &"a".repeat(65)] {
            let msg = Msg::Sources(vec![SourceInfo {
                name: bad_src.into(),
                kind: SourceKind::Block,
                snapshots: 0,
                newest: None,
            }]);
            assert!(matches!(roundtrip_raw(&msg), Err(DecodeError::Invalid(_))), "accepted bad source {bad_src:?}");
        }

        let leading_zero_bomb = format!("strata-20260101T000000Z-g{}1", "0".repeat(300));
        for bad_snap in [
            "",
            "ckpt-1",
            "autosnap_2026",
            "@strata-20260101T000000Z-g1",
            "strata-20260101T000000Z-g01",
            leading_zero_bomb.as_str(),
            "strata-20260101T000000Z-g1\x1b[2J",
            "strata-20260101T000000Z-g1\u{202E}",
        ] {
            let bad_info = SnapshotInfo { name: bad_snap.into(), ..valid_snap.clone() };
            for msg in [
                Msg::Sources(vec![SourceInfo {
                    name: "vm1".into(),
                    kind: SourceKind::Block,
                    snapshots: 1,
                    newest: Some(bad_info.clone()),
                }]),
                Msg::Snapshots(vec![bad_info]),
                Msg::Ready {
                    server_gen: 1,
                    head: Some(HeadRef { name: bad_snap.into(), guid: 1 }),
                    resume: None,
                    in_progress: false,
                },
                Msg::BlockHead { server_gen: 1, head: Some(bad_snap.into()), in_progress: false },
                Msg::Committed { snapshot: bad_snap.into() },
            ] {
                assert!(matches!(roundtrip_raw(&msg), Err(DecodeError::Invalid(_))), "accepted bad snap {bad_snap:?}");
            }
        }

        let decoded = roundtrip_raw(&Msg::Error {
            code: ErrorCode::Internal,
            message: "boom \x1b[31mred\x1b[0m\x1b]0;pwn\x07\r\n\u{009B}2J\u{202E}ok".into(),
        })
        .unwrap();
        assert_eq!(
            decoded,
            Msg::Error { code: ErrorCode::Internal, message: "boom ?[31mred?[0m?]0;pwn????2J?ok".into() }
        );
    }

    #[test]
    fn sanitize_terminal_str_and_tables_strip_escapes_and_bidi() {
        assert!(matches!(sanitize_terminal_str("sys_disk-1"), Cow::Borrowed("sys_disk-1")));
        assert!(matches!(sanitize_terminal_str("Daten Ümlaut 日本語"), Cow::Borrowed("Daten Ümlaut 日本語")));

        assert_eq!(sanitize_terminal_str("\x1b[31mred\x1b[0m"), "?[31mred?[0m");
        assert_eq!(sanitize_terminal_str("\x1b]0;title\x07ok"), "?]0;title?ok");
        assert_eq!(sanitize_terminal_str("a\rb\nc\0d\x7f"), "a?b?c?d?");
        assert_eq!(sanitize_terminal_str("\u{009B}2J\u{009D}0;x\u{009C}"), "?2J?0;x?");
        assert_eq!(
            sanitize_terminal_str(
                "x\u{061C}\u{200E}\u{200F}\u{202A}\u{202E}gpj.exe\u{202C}\u{2066}\u{2069}\u{2028}\u{2029}y"
            ),
            "x?????gpj.exe?????y"
        );

        let snap = SnapshotInfo {
            name: "snap\x1b[2J\r\u{202E}\u{009B}31m".into(),
            guid: 1,
            generation: 1,
            unix_time: 0,
            used_bytes: 123,
        };
        let src = SourceInfo {
            name: "src\x1b]0;pwn\x07".into(),
            kind: SourceKind::Disk,
            snapshots: 1,
            newest: Some(snap.clone()),
        };

        for table in [format_sources_table(&[src]), format_snapshots_table(&[snap])] {
            assert!(!table.contains('\x1b'));
            assert!(!table.contains('\r'));
            assert!(!table.contains('\x07'));
            assert!(!table.contains('\u{009B}'));
            assert!(!table.contains('\u{202E}'));
            assert!(table.contains("?[2J??"));
        }
    }
}
