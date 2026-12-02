use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::crypto::Role;

pub const PROTOCOL_VERSION: u16 = 1;
/// Versions this build accepts from a peer. From version 2 on it lists the previous version
/// too, so servers and clients upgrade independently.
pub const SUPPORTED_VERSIONS: &[u16] = &[PROTOCOL_VERSION];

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
    },
    Ready {
        server_gen: u64,
        head: Option<HeadRef>,
        resume: Option<ResumePoint>,
    },
    Busy {
        retry_after_ms: u32,
    },
    DiscardResume,
    ZfsChunk(#[serde(with = "serde_bytes")] Vec<u8>),
    Checkpoint,
    CheckpointAck,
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
}

pub const MAX_MSG: usize = 1 << 20;
pub const ZFS_CHUNK: usize = 256 * 1024;

pub fn encode(msg: &Msg, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    let out_taken = std::mem::take(out);
    let mut buf = postcard::to_extend(msg, out_taken).expect("postcard to Vec");
    let len = (buf.len() - start - 4) as u32;
    buf[start..start + 4].copy_from_slice(&len.to_le_bytes());
    *out = buf;
}

pub fn decode(bytes: &[u8]) -> Result<Msg, postcard::Error> {
    postcard::from_bytes(bytes)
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
            Msg::BeginBackup { source: "home".into(), kind: SourceKind::Dataset, raw: false },
            Msg::ZfsChunk(vec![1, 2, 3]),
            Msg::Ready {
                server_gen: 7,
                head: Some(HeadRef { name: "strata-x-g7".into(), guid: 99 }),
                resume: Some(ResumePoint { fromguid: 1, toguid: 2, object: 3, offset: 4, raw: false }),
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
}
