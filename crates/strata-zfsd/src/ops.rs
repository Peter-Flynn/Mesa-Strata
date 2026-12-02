//! A source on the server is a set of independent datasets under `<pool>/strata/<client>/ds`:
//! the original `<source>` and a sibling `<source>.g<N>` for each dataset rebase, N being the
//! first generation received into it. Generations count up across the whole set; the head is
//! the snapshot with the highest generation, wherever it lives.
//!
//! Dataset rebase, after a client restored snapshot S and replaced its data with it:
//! 1. `set_rebase` aborts any partial `receive_resume_token` on current members and records
//!    the set's generation at that moment in `strata:rebase:<source>` on `<client>/ds` (a
//!    rebase onto the current head only clears any pending marker).
//! 2. While the marker is active (`set.generation() <= recorded`), `Ready` reports `head: None`
//!    so the client sends one full stream into a new independent sibling `<source>.g<N>` — no
//!    clone, no `zfs promote`, and no `zfs rollback`.
//! 3. Once the first snapshot on `<source>.g<N>` commits (`set.generation() > recorded`),
//!    `finalize_rebase` clears `strata:rebase:<source>`. Subsequent backups increment normally
//!    on `<source>.g<N>`, and retention prunes and destroys older members once empty.

use strata_proto::fault;
use strata_proto::msg::{ResumePoint, SnapshotInfo, SourceKind};
use strata_proto::names::{parse_server_snapshot_name, valid_name};
use strata_zfs::{DsType, Snap, Zfs, ZfsError};
use strata_zstream::token::ResumeToken;

use crate::config::Retention;
use crate::retention::{Candidate, plan};

pub const BASE_HOLD: &str = "strata-base";
pub const USER_PROPS: [&str; 4] = ["strata:gen", "strata:time", "strata:source", "strata:interval"];

pub fn kind_matches(kind: SourceKind, t: DsType) -> bool {
    matches!((kind, t), (SourceKind::Dataset, DsType::Filesystem) | (SourceKind::Zvol, DsType::Volume))
}

pub fn kind_of(t: DsType) -> SourceKind {
    match t {
        DsType::Filesystem => SourceKind::Dataset,
        DsType::Volume => SourceKind::Zvol,
    }
}

/// The source a member dataset's last name component belongs to: `<source>` or
/// `<source>.g<N>`.
pub fn member_source(leaf: &str) -> Option<&str> {
    let source = match leaf.split_once('.') {
        Some((s, g)) => {
            let n = g.strip_prefix('g')?;
            if n.is_empty() || !n.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            s
        }
        None => leaf,
    };
    valid_name(source).then_some(source)
}

pub fn sibling(client_ds: &str, source: &str, generation: u64) -> String {
    format!("{client_ds}/{source}.g{generation}")
}

pub fn snapshot_info(s: &Snap) -> SnapshotInfo {
    SnapshotInfo {
        name: s.name.clone(),
        guid: s.guid,
        generation: parse_server_snapshot_name(&s.name).unwrap_or(0),
        unix_time: s.creation,
        used_bytes: s.used,
    }
}

pub struct SourceSet {
    pub client_ds: String,
    pub source: String,
    pub members: Vec<String>,
    /// (member dataset, snapshot), Strata-named snapshots only, oldest generation first.
    pub snaps: Vec<(String, Snap)>,
}

impl SourceSet {
    pub fn load(zfs: &dyn Zfs, client_ds: &str, source: &str) -> Result<SourceSet, ZfsError> {
        let mut members = Vec::new();
        if zfs.exists(client_ds)? {
            for child in zfs.children(client_ds)? {
                let leaf = child.rsplit('/').next().unwrap_or_default();
                if member_source(leaf) == Some(source) {
                    members.push(child);
                }
            }
        }
        let mut snaps = Vec::new();
        for m in &members {
            for s in zfs.snapshots(m, &USER_PROPS)? {
                if parse_server_snapshot_name(&s.name).is_some() {
                    snaps.push((m.clone(), s));
                }
            }
        }
        snaps.sort_by_key(|(_, s)| (parse_server_snapshot_name(&s.name), s.createtxg));
        Ok(SourceSet { client_ds: client_ds.to_string(), source: source.to_string(), members, snaps })
    }

    pub fn head(&self) -> Option<&(String, Snap)> {
        self.snaps.last()
    }

    pub fn generation(&self) -> u64 {
        self.head().and_then(|(_, s)| parse_server_snapshot_name(&s.name)).unwrap_or(0)
    }

    pub fn find(&self, name: &str) -> Option<&(String, Snap)> {
        self.snaps.iter().find(|(_, s)| s.name == name)
    }

    pub fn kind(&self, zfs: &dyn Zfs) -> Result<Option<DsType>, ZfsError> {
        match self.members.first() {
            Some(m) => Ok(Some(zfs.dataset_type(m)?)),
            None => Ok(None),
        }
    }

    /// The member holding a partially received stream, with its resume point.
    pub fn resume(&self, zfs: &dyn Zfs) -> anyhow::Result<Option<(String, ResumePoint)>> {
        for m in &self.members {
            if let Some(t) = zfs.get_prop(m, "receive_resume_token")? {
                let t = ResumeToken::decode(&t).map_err(|e| anyhow::anyhow!("{m}: unreadable resume token: {e}"))?;
                let r = ResumePoint {
                    fromguid: t.fromguid,
                    toguid: t.toguid,
                    object: t.object,
                    offset: t.offset,
                    raw: t.rawok,
                };
                return Ok(Some((m.clone(), r)));
            }
        }
        Ok(None)
    }
}

pub fn full(ds: &str, snap: &str) -> String {
    format!("{ds}@{snap}")
}

fn marker_prop(source: &str) -> String {
    format!("strata:rebase:{source}")
}

/// The generation recorded when `Rebase` arrived, if a rebase is still pending.
pub fn read_marker(zfs: &dyn Zfs, client_ds: &str, source: &str) -> Result<Option<u64>, ZfsError> {
    let Some(v) = zfs.get_prop(client_ds, &marker_prop(source))? else { return Ok(None) };
    Ok(v.parse().ok())
}

/// Records a pending independent-sibling rebase onto `name`, aborting any pre-existing
/// partial receive token so a stale resume cannot bypass the rebase. A rebase onto the
/// current head clears any pending marker.
pub fn set_rebase(zfs: &dyn Zfs, set: &SourceSet, name: &str) -> anyhow::Result<()> {
    let (_, s) = set.find(name).ok_or_else(|| anyhow::anyhow!("no snapshot {name} of {}", set.source))?;
    for m in &set.members {
        if zfs.get_prop(m, "receive_resume_token")?.is_some() {
            zfs.receive_abort(m)?;
        }
    }
    let prop = marker_prop(&set.source);
    if set.head().is_some_and(|(_, h)| h.guid == s.guid) {
        zfs.inherit(&set.client_ds, &prop)?;
        return Ok(());
    }
    let gen_s = set.generation().to_string();
    zfs.set_props(&set.client_ds, &[(prop.as_str(), gen_s.as_str())])?;
    Ok(())
}

/// Clears `strata:rebase:<source>` once the first snapshot on `<source>.g<N>` has committed.
/// Returns `true` while the rebase is still waiting for its full receive to commit.
pub fn finalize_rebase(zfs: &dyn Zfs, client_ds: &str, source: &str) -> anyhow::Result<bool> {
    let Some(recorded) = read_marker(zfs, client_ds, source)? else { return Ok(false) };
    let set = SourceSet::load(zfs, client_ds, source)?;
    if set.generation() <= recorded {
        return Ok(true);
    }
    zfs.inherit(client_ds, &marker_prop(source))?;
    fault::point("zfsd.rebase.cleared");
    Ok(false)
}

/// Puts the `strata-base` hold on the newest snapshot and takes it off every other one.
/// The new hold goes on first, so a crash in between leaves two holds, never none.
pub fn finalize_head(zfs: &dyn Zfs, set: &SourceSet) -> anyhow::Result<()> {
    let Some((head_ds, head)) = set.head() else { return Ok(()) };
    let head_full = full(head_ds, &head.name);
    zfs.hold(&head_full, BASE_HOLD)?;
    fault::point("zfsd.finalize.held");
    for (ds, s) in &set.snaps[..set.snaps.len() - 1] {
        if s.userrefs > 0 {
            zfs.release(&full(ds, &s.name), BASE_HOLD)?;
        }
    }
    Ok(())
}

/// Applies retention across the set, then destroys members left with no snapshots at all
/// (an abandoned sibling whose snapshots were all pruned). Snapshots with external clones or
/// holds are skipped. Returns what was destroyed.
pub fn prune(zfs: &dyn Zfs, set: &SourceSet, policy: Retention, now: i64) -> anyhow::Result<Vec<String>> {
    let cands: Vec<Candidate> = set
        .snaps
        .iter()
        .map(|(_, s)| Candidate { name: s.name.clone(), creation: s.creation, createtxg: s.createtxg })
        .collect();
    let doomed: Vec<String> = plan(&cands, policy, now)
        .into_iter()
        .filter_map(|n| set.find(&n))
        .filter(|(_, s)| !s.has_clones)
        .map(|(ds, s)| full(ds, &s.name))
        .collect();
    let failed = zfs.destroy_snapshots(&doomed)?;
    for (name, err) in &failed {
        log::info!("retention kept {name}: {err}");
    }
    let mut gone: Vec<String> = doomed.into_iter().filter(|d| !failed.iter().any(|(f, _)| f == d)).collect();
    let head_ds = set.head().map(|(d, _)| d.as_str());
    for m in &set.members {
        if Some(m.as_str()) == head_ds
            || !zfs.snapshots(m, &[])?.is_empty()
            || zfs.get_prop(m, "receive_resume_token")?.is_some()
        {
            continue;
        }
        match zfs.destroy(m) {
            Ok(()) => gone.push(m.clone()),
            Err(e) => log::info!("kept empty member {m}: {e}"),
        }
    }
    Ok(gone)
}

/// Server siblings are independent datasets (never clones), so `from` is an incremental
/// ancestor of `to` iff both live in the same member dataset and `from` precedes `to`.
pub fn is_ancestor(to_ds: &str, to_txg: u64, from_ds: &str, from_txg: u64) -> bool {
    from_ds == to_ds && from_txg < to_txg
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_zfs::Fake;

    #[test]
    fn member_names() {
        assert_eq!(member_source("home"), Some("home"));
        assert_eq!(member_source("home.g12"), Some("home"));
        assert_eq!(member_source("home.g"), None);
        assert_eq!(member_source("home.x1"), None);
        assert_eq!(member_source("_server"), None);
    }

    #[test]
    fn finalize_moves_the_hold() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
        z.create_pool("p").unwrap();
        z.create("p/ds", &[]).unwrap();
        z.create("p/ds/d", &[]).unwrap();
        z.snapshot(&["p/ds/d@strata-20260101T000000Z-g1".into()], &[]).unwrap();
        finalize_head(&z, &SourceSet::load(&z, "p/ds", "d").unwrap()).unwrap();
        z.snapshot(&["p/ds/d@strata-20260101T000001Z-g2".into(), "p/ds/d@other".into()], &[]).unwrap();
        let set = SourceSet::load(&z, "p/ds", "d").unwrap();
        assert_eq!(set.snaps.len(), 2);
        finalize_head(&z, &set).unwrap();
        assert!(z.holds("p/ds/d@strata-20260101T000000Z-g1").unwrap().is_empty());
        assert_eq!(z.holds("p/ds/d@strata-20260101T000001Z-g2").unwrap(), vec![BASE_HOLD]);
        let destroyed = prune(&z, &set, Retention { keep: 1, dailies: 0 }, strata_proto::names::unix_now()).unwrap();
        assert_eq!(destroyed, vec!["p/ds/d@strata-20260101T000000Z-g1"]);
        assert_eq!(z.snapshots("p/ds/d", &[]).unwrap().len(), 2, "foreign snapshot untouched");
    }

    #[test]
    fn ancestry_is_same_sibling_only() {
        assert!(is_ancestor("p/ds/home.g5", 10, "p/ds/home.g5", 8));
        assert!(!is_ancestor("p/ds/home.g5", 10, "p/ds/home.g5", 10));
        assert!(!is_ancestor("p/ds/home.g5", 10, "p/ds/home", 5));
    }
}
