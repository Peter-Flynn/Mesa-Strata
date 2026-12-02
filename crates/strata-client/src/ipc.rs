//! Fixed-size local IPC between the client's privileged ZFS half and unprivileged network half.
//!
//! The network half never receives the client's Ed25519 private key or restore token. During
//! `Authenticate`, the network half returns `SignChallenge { tls_ekm, nonce }`, and the
//! privileged ZFS half signs over its own pinned `server_pk` and replies with `AuthSignature`.

use strata_proto::crypto::{Role, TlsEkm};
use strata_proto::local::{Dec, Enc, LOCAL_MSG, LocalBuf, Malformed};
use strata_proto::msg::{ErrorCode, ResumePoint, SnapshotInfo, SourceKind};
use strata_proto::session::Compression;
use strata_proto::zipc::{
    NAME_MAX, SNAP_MAX, TEXT_MAX, code_from, code_to, empty_snapshot, get_opt_snapshot, get_resume, get_snapshot,
    kind_from, kind_to, put_resume, put_snapshot, role_from, role_to,
};

pub const ADDR_MAX: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CReq {
    Init { server: String, server_pubkey: [u8; 32], client: String, compression: Compression },
    Authenticate,
    AuthSignature { pubkey: [u8; 32], sig: [u8; 64] },
    ListSources,
    ListSnapshots { source: String },
    Backup { source: String, kind: SourceKind, raw: bool },
    DiscardResume,
    Stream,
    StreamDone { ok: bool, interval_secs: Option<u64> },
    Restore { source: String, snapshot: String, from: Option<String> },
    Abort,
    Rebase { source: String, snapshot: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CResp {
    Ok,
    SignChallenge { tls_ekm: TlsEkm, nonce: [u8; 32] },
    Authenticated { role: Role },
    Ready { server_gen: u64, head: Option<(String, u64)>, resume: Option<ResumePoint> },
    Busy { retry_after_ms: u32 },
    Source { name: String, kind: SourceKind, snapshots: u32, newest: Option<SnapshotInfo> },
    Snapshot(SnapshotInfo),
    ListEnd,
    Committed { snapshot: String },
    Restored,
    Error { code: ErrorCode, message: String },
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

impl CReq {
    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            CReq::Init { server, server_pubkey, client, compression } => Enc::new(1)
                .str(server, ADDR_MAX)
                .bytes(server_pubkey)
                .str(client, NAME_MAX)
                .u8(comp_to(*compression))
                .finish(),
            CReq::Authenticate => Enc::new(2).finish(),
            CReq::AuthSignature { pubkey, sig } => Enc::new(3).bytes(pubkey).bytes(sig).finish(),
            CReq::ListSources => Enc::new(4).finish(),
            CReq::ListSnapshots { source } => Enc::new(5).str(source, NAME_MAX).finish(),
            CReq::Backup { source, kind, raw } => {
                Enc::new(6).str(source, NAME_MAX).u8(kind_to(*kind)).bool(*raw).finish()
            }
            CReq::DiscardResume => Enc::new(7).finish(),
            CReq::Stream => Enc::new(8).finish(),
            CReq::StreamDone { ok, interval_secs } => {
                Enc::new(9).bool(*ok).bool(interval_secs.is_some()).u64(interval_secs.unwrap_or(0)).finish()
            }
            CReq::Restore { source, snapshot, from } => {
                Enc::new(10).str(source, NAME_MAX).str(snapshot, SNAP_MAX).opt_str(from.as_deref(), SNAP_MAX).finish()
            }
            CReq::Abort => Enc::new(11).finish(),
            CReq::Rebase { source, snapshot } => Enc::new(12).str(source, NAME_MAX).str(snapshot, SNAP_MAX).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<CReq, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => CReq::Init {
                server: d.str(ADDR_MAX)?,
                server_pubkey: d.array()?,
                client: d.str(NAME_MAX)?,
                compression: comp_from(d.u8()?)?,
            },
            2 => CReq::Authenticate,
            3 => CReq::AuthSignature { pubkey: d.array()?, sig: d.array()? },
            4 => CReq::ListSources,
            5 => CReq::ListSnapshots { source: d.str(NAME_MAX)? },
            6 => CReq::Backup { source: d.str(NAME_MAX)?, kind: kind_from(d.u8()?)?, raw: d.bool()? },
            7 => CReq::DiscardResume,
            8 => CReq::Stream,
            9 => {
                let ok = d.bool()?;
                let has = d.bool()?;
                let v = d.u64()?;
                if !has && v != 0 {
                    return Err(Malformed("absent interval with content"));
                }
                CReq::StreamDone { ok, interval_secs: has.then_some(v) }
            }
            10 => CReq::Restore { source: d.str(NAME_MAX)?, snapshot: d.str(SNAP_MAX)?, from: d.opt_str(SNAP_MAX)? },
            11 => CReq::Abort,
            12 => CReq::Rebase { source: d.str(NAME_MAX)?, snapshot: d.str(SNAP_MAX)? },
            _ => return Err(Malformed("unknown request tag")),
        };
        d.finish()?;
        Ok(r)
    }
}

impl CResp {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> CResp {
        let mut m: String = message.into().replace('\0', " ");
        if m.len() > TEXT_MAX {
            let mut cut = TEXT_MAX;
            while !m.is_char_boundary(cut) {
                cut -= 1;
            }
            m.truncate(cut);
        }
        CResp::Error { code, message: m }
    }

    pub fn encode(&self) -> Result<LocalBuf, Malformed> {
        match self {
            CResp::Ok => Enc::new(1).finish(),
            CResp::SignChallenge { tls_ekm, nonce } => Enc::new(2).bytes(&tls_ekm.0).bytes(nonce).finish(),
            CResp::Ready { server_gen, head, resume } => {
                let mut e = Enc::new(3);
                e.u64(*server_gen)
                    .opt_str(head.as_ref().map(|h| h.0.as_str()), SNAP_MAX)
                    .u64(head.as_ref().map_or(0, |h| h.1));
                put_resume(&mut e, resume.as_ref());
                e.finish()
            }
            CResp::Busy { retry_after_ms } => Enc::new(4).u32(*retry_after_ms).finish(),
            CResp::Source { name, kind, snapshots, newest } => {
                let mut e = Enc::new(5);
                e.str(name, NAME_MAX).u8(kind_to(*kind)).u32(*snapshots).bool(newest.is_some());
                put_snapshot(&mut e, newest.as_ref().unwrap_or(&empty_snapshot()));
                e.finish()
            }
            CResp::Snapshot(s) => {
                let mut e = Enc::new(6);
                put_snapshot(&mut e, s);
                e.finish()
            }
            CResp::ListEnd => Enc::new(7).finish(),
            CResp::Committed { snapshot } => Enc::new(8).str(snapshot, SNAP_MAX).finish(),
            CResp::Restored => Enc::new(9).finish(),
            CResp::Error { code, message } => Enc::new(10).u8(code_to(*code)).str(message, TEXT_MAX).finish(),
            CResp::Authenticated { role } => Enc::new(11).u8(role_to(*role)).finish(),
        }
    }

    pub fn decode(buf: &[u8; LOCAL_MSG]) -> Result<CResp, Malformed> {
        let mut d = Dec::new(buf);
        let r = match d.u16()? {
            1 => CResp::Ok,
            2 => CResp::SignChallenge { tls_ekm: TlsEkm(d.array()?), nonce: d.array()? },
            3 => {
                let server_gen = d.u64()?;
                let name = d.opt_str(SNAP_MAX)?;
                let guid = d.u64()?;
                if name.is_none() && guid != 0 {
                    return Err(Malformed("absent head with a guid"));
                }
                CResp::Ready { server_gen, head: name.map(|n| (n, guid)), resume: get_resume(&mut d)? }
            }
            4 => CResp::Busy { retry_after_ms: d.u32()? },
            5 => {
                let name = d.str(NAME_MAX)?;
                let kind = kind_from(d.u8()?)?;
                let snapshots = d.u32()?;
                let has = d.bool()?;
                CResp::Source { name, kind, snapshots, newest: get_opt_snapshot(&mut d, has)? }
            }
            6 => CResp::Snapshot(get_snapshot(&mut d)?),
            7 => CResp::ListEnd,
            8 => CResp::Committed { snapshot: d.str(SNAP_MAX)? },
            9 => CResp::Restored,
            10 => CResp::Error { code: code_from(d.u8()?)?, message: d.str(TEXT_MAX)? },
            11 => CResp::Authenticated { role: role_from(d.u8()?)? },
            _ => return Err(Malformed("unknown response tag")),
        };
        d.finish()?;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let reqs = vec![
            CReq::Init {
                server: "b:7420".into(),
                server_pubkey: [9; 32],
                client: "nas".into(),
                compression: Compression::Wan,
            },
            CReq::Authenticate,
            CReq::AuthSignature { pubkey: [1; 32], sig: [2; 64] },
            CReq::Backup { source: "home".into(), kind: SourceKind::Zvol, raw: false },
            CReq::StreamDone { ok: true, interval_secs: Some(60) },
            CReq::Restore { source: "h".into(), snapshot: "s".into(), from: None },
        ];
        for r in reqs {
            assert_eq!(CReq::decode(&r.encode().unwrap()).unwrap(), r);
        }
        let resps = vec![
            CResp::SignChallenge { tls_ekm: TlsEkm([3; 32]), nonce: [4; 32] },
            CResp::Authenticated { role: Role::RestoreOnly },
            CResp::Ready { server_gen: 1, head: Some(("x".into(), 2)), resume: None },
            CResp::Busy { retry_after_ms: 5 },
            CResp::Committed { snapshot: "s".into() },
            CResp::error(ErrorCode::Forbidden, "nope"),
        ];
        for r in resps {
            assert_eq!(CResp::decode(&r.encode().unwrap()).unwrap(), r);
        }
    }
}
