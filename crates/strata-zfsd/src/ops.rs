//! A source on the server is a set of independent datasets under either
//! `<pool>/strata/<client>/ds` (ZFS datasets/zvols) or `<pool>/strata/<client>/blk` (raw sparse
//! block stores): the original `<source>` and a sibling `<source>.g<N>` for each rebase, N being
//! the first generation committed into it. Source names are strictly disjoint across `ds/` and
//! `blk/`. Generations count up across the whole set; the head is the snapshot with the highest
//! generation, wherever it lives.
//!
//! Dataset rebase (`ds/`): records the current generation in `strata:rebase:<source>` on
//! `<client>/ds`. While active (`set.generation() <= recorded`), `Ready` reports `head: None` so
//! the client sends one full stream into `<source>.g<N>`; commit clears the marker.
//!
//! Block rebase (`blk/`): records `<recorded_gen> <member>@<snap>` in `strata:rebase:<source>` on
//! `<client>/blk`. While active (`set.generation() <= recorded_gen`), the next backup creates
//! `<source>.g<N>`, mounts a short-lived RO clone of `<member>@<snap>` under
//! `<pool>/strata/_clones/<id>`, copies `data`/`hashes`/`hashes.l1` via `BlockStore::copy_to`
//! (no BRT, no permanent clones, no `zfs promote`), tears down the RO clone immediately, and
//! clears `strata:rebase:<source>` once the first snapshot on `<source>.g<N>` commits.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{AtFlags, Mode, OFlags};
use strata_blockio::store::BlockStore;
use strata_proto::fault;
use strata_proto::msg::{BlockGeometry, MAX_LAYOUT_BYTES, ResumePoint, SnapshotInfo, SourceKind};
use strata_proto::names::{parse_server_snapshot_name, parse_server_snapshot_time, valid_name};
use strata_proto::zipc::{CloneOwner, SNAP_MAX};
use strata_zfs::{DsType, Snap, Zfs, ZfsError};
use strata_zstream::token::ResumeToken;

use crate::config::{Retention, ServerConfig};
use crate::mountd::MountClient;
use crate::retention::{Candidate, plan};

pub const BASE_HOLD: &str = "strata-base";
pub const IN_PROGRESS_PROP: &str = "strata:in_progress";
pub const KIND_PROP: &str = "strata:kind";
pub const KIND_DISK: &str = "disk";
pub const LAYOUT_FILE: &str = "layout.json";
pub const MAX_DISK_PARTITIONS: usize = 128;
pub const CKPT_SNAP_PREFIX: &str = "ckpt-";
pub const PROP_GEN: &str = "strata:gen";
pub const PROP_TIME: &str = "strata:time";
pub const PROP_SOURCE: &str = "strata:source";
pub const PROP_INTERVAL: &str = "strata:interval";
pub const USER_PROPS: [&str; 4] = [PROP_GEN, PROP_TIME, PROP_SOURCE, PROP_INTERVAL];
// Longest server snapshot name (`strata-YYYYMMDDTHHMMSSZ-g<u64::MAX>` = 45 bytes), used to bound
// `<pool>/strata/<client>/blk/<member>/<part>@<snap>` within ZFS's 255-byte SNAP_MAX limit.
pub const MAX_SERVER_SNAP: &str = "strata-99991231T235959Z-g18446744073709551615";

pub fn ckpt_snapshot_name(seq: u64) -> String {
    format!("{CKPT_SNAP_PREFIX}{seq}")
}

pub fn parse_ckpt_snapshot_name(name: &str) -> Option<u64> {
    let rest = name.strip_prefix(CKPT_SNAP_PREFIX)?;
    if rest.is_empty() || !rest.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

fn destroy_ckpt_list(zfs: &dyn Zfs, doomed: &[String]) -> anyhow::Result<()> {
    if doomed.is_empty() {
        return Ok(());
    }
    let failed = zfs.destroy_snapshots(doomed)?;
    if let Some((snap, err)) = failed.into_iter().next() {
        return Err(anyhow::anyhow!("destroying checkpoint snapshot {snap}: {err}"));
    }
    Ok(())
}

fn collect_ckpt_state(zfs: &dyn Zfs, ds: &str) -> anyhow::Result<(Vec<String>, String)> {
    let snaps = zfs.snapshots(ds, &[])?;
    let mut old = Vec::new();
    let mut max_seq = 0u64;
    for s in snaps {
        if let Some(seq) = parse_ckpt_snapshot_name(&s.name) {
            max_seq = max_seq.max(seq);
            old.push(full(ds, &s.name));
        }
    }
    let next_seq = max_seq.checked_add(1).ok_or_else(|| anyhow::anyhow!("{ds}: checkpoint sequence overflow"))?;
    Ok((old, full(ds, &ckpt_snapshot_name(next_seq))))
}

/// Takes a monotonic `@ckpt-<next_seq>` snapshot on `ds` first, then destroys older `@ckpt-*`
/// snapshots so a crash in between always keeps at least one durable checkpoint snapshot.
pub fn take_ckpt_snapshot(zfs: &dyn Zfs, ds: &str) -> anyhow::Result<String> {
    let (old, new_snap) = collect_ckpt_state(zfs, ds)?;
    zfs.snapshot(std::slice::from_ref(&new_snap), &[])?;
    if !old.is_empty() {
        for (snap, err) in zfs.destroy_snapshots(&old)? {
            log::warn!("{ds}: could not destroy old checkpoint snapshot {snap}: {err}");
        }
    }
    Ok(new_snap)
}

/// Takes monotonic pre-commit `@ckpt-<next_seq>` snapshots across `datasets` in one atomic
/// `zfs.snapshot` TXG without prematurely destroying older `@ckpt-*` snapshots; returns every
/// existing and newly created `@ckpt-*` snapshot so the caller destroys them together after commit.
pub fn take_precommit_ckpts(zfs: &dyn Zfs, datasets: &[&str]) -> anyhow::Result<Vec<String>> {
    let mut seen = Vec::with_capacity(datasets.len());
    let mut all_ckpts = Vec::new();
    let mut new_snaps = Vec::with_capacity(datasets.len());
    for &ds in datasets {
        if seen.contains(&ds) {
            continue;
        }
        seen.push(ds);
        let (old, new_snap) = collect_ckpt_state(zfs, ds)?;
        all_ckpts.extend(old);
        new_snaps.push(new_snap);
    }
    if !new_snaps.is_empty() {
        zfs.snapshot(&new_snaps, &[])?;
        all_ckpts.extend(new_snaps);
    }
    Ok(all_ckpts)
}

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
/// `<source>.g<N>` (with positive decimal `N`).
pub fn member_source(leaf: &str) -> Option<&str> {
    let source = match leaf.split_once('.') {
        Some((s, g)) => {
            let n = g.strip_prefix('g')?;
            if n.is_empty()
                || n.starts_with('0')
                || !n.bytes().all(|c| c.is_ascii_digit())
                || !n.parse::<u64>().ok().is_some_and(|v| v > 0)
            {
                return None;
            }
            s
        }
        None => leaf,
    };
    valid_name(source).then_some(source)
}

pub fn sibling(client_parent: &str, source: &str, generation: u64) -> String {
    format!("{client_parent}/{source}.g{generation}")
}

// OpenZFS `dmu_recv_end_sync` sets a received snapshot's `creation` property from client-supplied
// `DRR_BEGIN.drr_creation_time`. Prefer server-written `strata:time`, falling back to the
// server-minted snapshot name (crash-safe if `set_props` never ran) and finally `s.creation`.
pub fn server_snap_time(s: &Snap) -> i64 {
    s.props
        .get(PROP_TIME)
        .and_then(|v| v.parse::<i64>().ok())
        .or_else(|| parse_server_snapshot_time(&s.name))
        .unwrap_or(s.creation)
}

pub fn snapshot_info(s: &Snap) -> SnapshotInfo {
    SnapshotInfo {
        name: s.name.clone(),
        guid: s.guid,
        generation: parse_server_snapshot_name(&s.name).unwrap_or(0),
        unix_time: server_snap_time(s),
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
    pub fn load_from_members(
        zfs: &dyn Zfs,
        client_ds: &str,
        source: &str,
        members: Vec<String>,
    ) -> Result<SourceSet, ZfsError> {
        let mut surviving = Vec::with_capacity(members.len());
        let mut snaps = Vec::new();
        for m in members {
            let member_snaps = match zfs.snapshots(&m, &USER_PROPS) {
                Ok(s) => s,
                Err(ZfsError::NotFound(_)) => continue,
                Err(e) => return Err(e),
            };
            for s in member_snaps {
                if parse_server_snapshot_name(&s.name).is_some() {
                    snaps.push((m.clone(), s));
                }
            }
            surviving.push(m);
        }
        snaps.sort_by_key(|(_, s)| (parse_server_snapshot_name(&s.name), s.createtxg));
        Ok(SourceSet { client_ds: client_ds.to_string(), source: source.to_string(), members: surviving, snaps })
    }

    pub fn load(zfs: &dyn Zfs, client_ds: &str, source: &str) -> Result<SourceSet, ZfsError> {
        let children = match zfs.children(client_ds) {
            Ok(c) => c,
            Err(ZfsError::NotFound(_)) => Vec::new(),
            Err(e) => return Err(e),
        };
        let members: Vec<String> = children
            .into_iter()
            .filter(|c| member_source(c.rsplit('/').next().unwrap_or_default()) == Some(source))
            .collect();
        Self::load_from_members(zfs, client_ds, source, members)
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

fn parse_ds_type(ds: &str, val: Option<&str>) -> Result<DsType, ZfsError> {
    match val {
        Some("filesystem") => Ok(DsType::Filesystem),
        Some("volume") => Ok(DsType::Volume),
        Some(other) => Err(ZfsError::Failed(format!("{ds} is a {other}, not a filesystem or volume"))),
        None => Err(ZfsError::Failed(format!("{ds}: missing type property"))),
    }
}

pub fn check_part_ds_len(ds: &str) -> Result<(), String> {
    let full_len = full(ds, MAX_SERVER_SNAP).len();
    if full_len > SNAP_MAX {
        return Err(format!("dataset snapshot path for {ds:?} exceeds ZFS {SNAP_MAX}-byte limit ({full_len} bytes)"));
    }
    Ok(())
}

pub fn parse_and_validate_layout(raw: &[u8]) -> Result<BTreeSet<String>, String> {
    if raw.len() > MAX_LAYOUT_BYTES {
        return Err(format!("disk layout exceeds {MAX_LAYOUT_BYTES} bytes"));
    }
    let text = std::str::from_utf8(raw).map_err(|e| format!("disk layout is not valid UTF-8: {e}"))?;
    let val: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("disk layout is not valid JSON: {e}"))?;
    let obj = val.as_object().ok_or("disk layout JSON must be an object")?;
    let parts =
        obj.get("partitions").and_then(|v| v.as_array()).ok_or("disk layout JSON must contain a partitions array")?;
    if parts.is_empty() {
        return Err("disk layout partitions array must not be empty".into());
    }
    if parts.len() > MAX_DISK_PARTITIONS {
        return Err(format!("disk layout has {} partitions, exceeding maximum {MAX_DISK_PARTITIONS}", parts.len()));
    }
    let mut all_names = BTreeSet::new();
    let mut data_names = BTreeSet::new();
    for (idx, entry) in parts.iter().enumerate() {
        let Some(entry_obj) = entry.as_object() else {
            return Err(format!("disk layout partitions[{idx}] must be an object"));
        };
        let Some(part_name) = entry_obj.get("partName").and_then(|v| v.as_str()) else {
            return Err(format!("disk layout partitions[{idx}] missing string partName"));
        };
        if !valid_name(part_name) {
            return Err(format!("disk layout invalid partName {part_name:?}"));
        }
        if !all_names.insert(part_name.to_string()) {
            return Err(format!("disk layout duplicate partName {part_name:?}"));
        }
        let is_cbt_store = entry_obj.get("role").and_then(|v| v.as_str()) == Some("strataCbtStore");
        if !is_cbt_store {
            data_names.insert(part_name.to_string());
        }
    }
    if data_names.is_empty() {
        return Err("disk layout must contain at least one data partition".into());
    }
    Ok(data_names)
}

pub fn write_layout_atomic(dir_fd: BorrowedFd<'_>, data: &[u8]) -> anyhow::Result<()> {
    let r = strata_proto::crypto::random32();
    let id = u64::from_le_bytes(r[..8].try_into().unwrap());
    let tmp = format!(".layout.{id:016x}.tmp");
    let mode = Mode::from_raw_mode(0o600);
    let fd = rustix::fs::openat(
        dir_fd,
        &tmp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        mode,
    )
    .map_err(std::io::Error::from)?;
    let write_res: std::io::Result<()> = (|| {
        let mut f = File::from(fd);
        f.write_all(data)?;
        rustix::fs::fchmod(&f, Mode::from_raw_mode(0o400)).map_err(std::io::Error::from)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = rustix::fs::unlinkat(dir_fd, &tmp, AtFlags::empty());
        return Err(e.into());
    }
    if let Err(e) = rustix::fs::renameat(dir_fd, &tmp, dir_fd, LAYOUT_FILE).map_err(std::io::Error::from) {
        let _ = rustix::fs::unlinkat(dir_fd, &tmp, AtFlags::empty());
        return Err(e.into());
    }
    rustix::fs::fsync(dir_fd).map_err(std::io::Error::from)?;
    Ok(())
}

pub fn set_layout_readonly(dir_fd: BorrowedFd<'_>) -> anyhow::Result<()> {
    match rustix::fs::openat(dir_fd, LAYOUT_FILE, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => {
            rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o400)).map_err(std::io::Error::from)?;
            Ok(())
        }
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(std::io::Error::from(e).into()),
    }
}

pub fn read_layout_at(dir_fd: BorrowedFd<'_>) -> std::io::Result<Vec<u8>> {
    let fd =
        rustix::fs::openat(dir_fd, LAYOUT_FILE, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty())
            .map_err(std::io::Error::from)?;
    let st = rustix::fs::fstat(&fd).map_err(std::io::Error::from)?;
    if st.st_size < 0 || (st.st_size as u64) > MAX_LAYOUT_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("layout.json size {} exceeds {MAX_LAYOUT_BYTES} bytes", st.st_size),
        ));
    }
    let mut buf = Vec::with_capacity(st.st_size as usize);
    File::from(fd).take((MAX_LAYOUT_BYTES + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > MAX_LAYOUT_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("layout.json exceeds {MAX_LAYOUT_BYTES} bytes"),
        ));
    }
    Ok(buf)
}

pub enum LocatedSource {
    None,
    Dataset(SourceSet, DsType),
    Block(SourceSet),
    Disk(SourceSet),
    Collision { ds: SourceSet, blk: SourceSet },
}

pub fn locate_source(
    zfs: &dyn Zfs,
    client_ds: &str,
    client_blk: &str,
    source: &str,
) -> Result<LocatedSource, ZfsError> {
    let ds_children = match zfs.children_props(client_ds, &["type"]) {
        Ok(c) => c,
        Err(ZfsError::NotFound(_)) => Vec::new(),
        Err(e) => return Err(e),
    };
    let mut ds_members = Vec::new();
    let mut ds_types: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (ds, vals) in ds_children {
        if member_source(ds.rsplit('/').next().unwrap_or_default()) == Some(source) {
            ds_types.insert(ds.clone(), vals.into_iter().next().flatten());
            ds_members.push(ds);
        }
    }

    let blk_children = match zfs.children_props(client_blk, &[KIND_PROP]) {
        Ok(c) => c,
        Err(ZfsError::NotFound(_)) => Vec::new(),
        Err(e) => return Err(e),
    };
    let mut blk_members = Vec::new();
    let mut blk_disk: BTreeSet<String> = BTreeSet::new();
    for (ds, vals) in blk_children {
        if member_source(ds.rsplit('/').next().unwrap_or_default()) == Some(source) {
            if vals.first().and_then(|v| v.as_deref()) == Some(KIND_DISK) {
                blk_disk.insert(ds.clone());
            }
            blk_members.push(ds);
        }
    }

    let ds_set = if ds_members.is_empty() {
        None
    } else {
        let set = SourceSet::load_from_members(zfs, client_ds, source, ds_members)?;
        (!set.members.is_empty()).then_some(set)
    };
    let blk_set = if blk_members.is_empty() {
        None
    } else {
        let set = SourceSet::load_from_members(zfs, client_blk, source, blk_members)?;
        (!set.members.is_empty()).then_some(set)
    };

    Ok(match (ds_set, blk_set) {
        (Some(ds), Some(blk)) => LocatedSource::Collision { ds, blk },
        (Some(ds), None) => {
            let first = &ds.members[0];
            let ds_type = parse_ds_type(first, ds_types.get(first).and_then(|v| v.as_deref()))?;
            LocatedSource::Dataset(ds, ds_type)
        }
        (None, Some(blk)) => {
            let is_disk = blk.members.iter().any(|m| blk_disk.contains(m));
            if is_disk { LocatedSource::Disk(blk) } else { LocatedSource::Block(blk) }
        }
        (None, None) => LocatedSource::None,
    })
}

pub enum ListSourcesError {
    Collision(String),
    Zfs(ZfsError),
}

impl From<ZfsError> for ListSourcesError {
    fn from(e: ZfsError) -> Self {
        Self::Zfs(e)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceTree {
    Dataset,
    Block,
}

pub struct ClientSource {
    pub name: String,
    pub tree: SourceTree,
    pub kind: SourceKind,
    pub members: Vec<String>,
    pub used_bytes: u64,
}

pub fn list_client_sources(
    zfs: &dyn Zfs,
    ds_parent: &str,
    blk_parent: &str,
) -> Result<Vec<ClientSource>, ListSourcesError> {
    let ds_children = match zfs.children_props(ds_parent, &["type", "used"]) {
        Ok(c) => c,
        Err(ZfsError::NotFound(_)) => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let mut ds_map: BTreeMap<String, (DsType, Vec<String>, u64)> = BTreeMap::new();
    for (ds, vals) in ds_children {
        let Some(src) = member_source(ds.rsplit('/').next().unwrap_or_default()) else {
            continue;
        };
        let used = vals.get(1).and_then(|v| v.as_deref()).and_then(|u| u.parse::<u64>().ok()).unwrap_or(0);
        if let Some(entry) = ds_map.get_mut(src) {
            entry.1.push(ds);
            entry.2 = entry.2.saturating_add(used);
        } else {
            let ds_type = parse_ds_type(&ds, vals.first().and_then(|v| v.as_deref()))?;
            ds_map.insert(src.to_string(), (ds_type, vec![ds], used));
        }
    }

    let blk_children = match zfs.children_props(blk_parent, &[KIND_PROP, "used"]) {
        Ok(c) => c,
        Err(ZfsError::NotFound(_)) => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let mut blk_map: BTreeMap<String, (bool, Vec<String>, u64)> = BTreeMap::new();
    for (ds, vals) in blk_children {
        let Some(src) = member_source(ds.rsplit('/').next().unwrap_or_default()) else {
            continue;
        };
        let is_disk = vals.first().and_then(|v| v.as_deref()) == Some(KIND_DISK);
        let used = vals.get(1).and_then(|v| v.as_deref()).and_then(|u| u.parse::<u64>().ok()).unwrap_or(0);
        let entry = blk_map.entry(src.to_string()).or_insert_with(|| (false, Vec::new(), 0));
        entry.0 |= is_disk;
        entry.1.push(ds);
        entry.2 = entry.2.saturating_add(used);
    }

    if let Some(dup) = ds_map.keys().find(|k| blk_map.contains_key(*k)) {
        return Err(ListSourcesError::Collision(dup.clone()));
    }
    let mut out = Vec::with_capacity(ds_map.len() + blk_map.len());
    out.extend(ds_map.into_iter().map(|(name, (ds_type, members, used_bytes))| ClientSource {
        name,
        tree: SourceTree::Dataset,
        kind: kind_of(ds_type),
        members,
        used_bytes,
    }));
    out.extend(blk_map.into_iter().map(|(name, (is_disk, members, used_bytes))| ClientSource {
        name,
        tree: SourceTree::Block,
        kind: if is_disk { SourceKind::Disk } else { SourceKind::Block },
        members,
        used_bytes,
    }));
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn full(ds: &str, snap: &str) -> String {
    format!("{ds}@{snap}")
}

pub(crate) fn rebase_prop(source: &str) -> String {
    format!("strata:rebase:{source}")
}

/// The generation recorded when `Rebase` arrived on `ds/`, if a rebase is still pending.
pub fn read_marker(zfs: &dyn Zfs, client_ds: &str, source: &str) -> Result<Option<u64>, ZfsError> {
    let v = match zfs.get_prop(client_ds, &rebase_prop(source)) {
        Ok(Some(v)) => v,
        Ok(None) | Err(ZfsError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(v.parse().ok())
}

/// Parses `strata:rebase:<source>` on `<client>/blk`, stored as `<recorded_gen> <member>@<snap>`.
pub fn read_block_rebase(zfs: &dyn Zfs, client_blk: &str, source: &str) -> Result<Option<(u64, String)>, ZfsError> {
    let v = match zfs.get_prop(client_blk, &rebase_prop(source)) {
        Ok(Some(v)) => v,
        Ok(None) | Err(ZfsError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some((gen_s, target)) = v.split_once(' ') else { return Ok(None) };
    let Ok(recorded) = gen_s.parse::<u64>() else { return Ok(None) };
    Ok(Some((recorded, target.to_string())))
}

/// Records a pending independent-sibling rebase onto `name` for a `ds/` source, aborting any
/// pre-existing partial receive token so a stale resume cannot bypass the rebase. A rebase onto
/// the current head clears any pending marker.
pub fn set_rebase(zfs: &dyn Zfs, set: &SourceSet, name: &str) -> anyhow::Result<()> {
    let (_, s) = set.find(name).ok_or_else(|| anyhow::anyhow!("no snapshot {name} of {}", set.source))?;
    for m in &set.members {
        if zfs.get_prop(m, "receive_resume_token")?.is_some() {
            zfs.receive_abort(m)?;
        }
    }
    let prop = rebase_prop(&set.source);
    if set.head().is_some_and(|(_, h)| h.guid == s.guid) {
        zfs.inherit(&set.client_ds, &prop)?;
        return Ok(());
    }
    let gen_s = set.generation().to_string();
    zfs.set_props(&set.client_ds, &[(prop.as_str(), gen_s.as_str())])?;
    Ok(())
}

/// Clears `strata:rebase:<source>` on `ds/` once the first snapshot on `<source>.g<N>` commits.
/// Returns `true` while the rebase is still waiting for its full receive to commit.
pub fn finalize_rebase_of(zfs: &dyn Zfs, set: &SourceSet) -> anyhow::Result<bool> {
    let Some(recorded) = read_marker(zfs, &set.client_ds, &set.source)? else { return Ok(false) };
    if set.generation() <= recorded {
        return Ok(true);
    }
    zfs.inherit(&set.client_ds, &rebase_prop(&set.source))?;
    fault::point("zfsd.rebase.cleared");
    Ok(false)
}

/// Records a pending independent-sibling block rebase onto `name` (`<recorded_gen> <member>@<snap>`)
/// on `<client>/blk`, rolling back any uncommitted `strata:in_progress` member first. A rebase
/// onto the current head clears any pending marker.
pub fn set_block_rebase(
    zfs: &dyn Zfs,
    mount: &MountClient,
    set: &SourceSet,
    name: &str,
    is_disk: bool,
) -> anyhow::Result<()> {
    let (member_ds, s) = set.find(name).ok_or_else(|| anyhow::anyhow!("no snapshot {name} of {}", set.source))?;
    let target_full = full(member_ds, &s.name);
    let target_guid = s.guid;
    let is_head = set.head().is_some_and(|(_, h)| h.guid == target_guid);

    for m in &set.members {
        if zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some() {
            if is_disk {
                rollback_disk_member(zfs, mount, m, true)?;
            } else {
                rollback_block_member(zfs, mount, m, true)?;
            }
        }
    }

    let prop = rebase_prop(&set.source);
    if is_head {
        zfs.inherit(&set.client_ds, &prop)?;
        return Ok(());
    }
    let marker_val = format!("{} {target_full}", set.generation());
    zfs.set_props(&set.client_ds, &[(prop.as_str(), marker_val.as_str())])?;
    Ok(())
}

pub enum BlockRebaseState {
    None,
    Stale,
    Pending { origin_snap: String, head: Option<(String, u64)> },
}

/// Read-only inspection of `strata:rebase:<source>` on `<client>/blk` against an already-loaded
/// `SourceSet` (zero ZFS property mutations). Shared by `check_block_head_of` and `try_open_block_write`
/// so both report identical effective head state.
pub fn inspect_block_rebase(zfs: &dyn Zfs, client_blk: &str, set: &SourceSet) -> Result<BlockRebaseState, ZfsError> {
    let Some((recorded, origin_snap)) = read_block_rebase(zfs, client_blk, &set.source)? else {
        return Ok(BlockRebaseState::None);
    };
    if set.generation() > recorded {
        return Ok(BlockRebaseState::Stale);
    }
    let head = set.snaps.iter().find(|(m, s)| full(m, &s.name) == origin_snap).map(|(_, s)| (s.name.clone(), s.guid));
    Ok(BlockRebaseState::Pending { origin_snap, head })
}

pub struct BlockHeadInfo {
    pub server_gen: u64,
    pub head: Option<String>,
    pub in_progress: bool,
}

/// Strictly read-only head check for a block source (zero ZFS TXGs or mounts). Reports the
/// pending rebase target's bare snapshot name when a pending rebase exists (`None` if the target
/// snapshot vanished) so callers never mistake a pending rebase for an unchanged head.
pub fn check_block_head_of(zfs: &dyn Zfs, client_blk: &str, set: &SourceSet) -> Result<BlockHeadInfo, ZfsError> {
    let mut in_progress = false;
    for m in &set.members {
        match zfs.get_prop(m, IN_PROGRESS_PROP) {
            Ok(Some(_)) => {
                in_progress = true;
                break;
            }
            Ok(None) | Err(ZfsError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
    }
    let head = match inspect_block_rebase(zfs, client_blk, set)? {
        BlockRebaseState::Pending { head, .. } => head.map(|(name, _)| name),
        BlockRebaseState::None | BlockRebaseState::Stale => set.head().map(|(_, s)| s.name.clone()),
    };
    Ok(BlockHeadInfo { server_gen: set.generation(), head, in_progress })
}

/// Clears `strata:rebase:<source>` on `blk/` once a generation newer than the recorded rebase
/// generation has committed. Returns `Some(origin_snap)` while the rebase is still pending.
pub fn finalize_block_rebase_of(zfs: &dyn Zfs, set: &SourceSet) -> anyhow::Result<Option<String>> {
    match inspect_block_rebase(zfs, &set.client_ds, set)? {
        BlockRebaseState::None => Ok(None),
        BlockRebaseState::Pending { origin_snap, .. } => Ok(Some(origin_snap)),
        BlockRebaseState::Stale => {
            zfs.inherit(&set.client_ds, &rebase_prop(&set.source))?;
            Ok(None)
        }
    }
}

pub fn sweep_clones(zfs: &dyn Zfs, mount: &MountClient, clones_root: &str, owner: CloneOwner) -> anyhow::Result<usize> {
    let children: Vec<String> = match zfs.children(clones_root) {
        Ok(c) => {
            c.into_iter().filter(|c| c.rsplit('/').next().is_some_and(|leaf| owner.matches_clone_id(leaf))).collect()
        }
        Err(ZfsError::NotFound(_)) => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    if children.is_empty() {
        return Ok(0);
    }
    if let Err(e) = mount.sweep_clones(zfs, clones_root, owner) {
        log::warn!("mountd sweep_clones ({}) failed: {e}", owner.prefix());
    }
    let mut destroyed = 0usize;
    for child in children {
        // Skip clones still mounted (e.g. EBUSY from a concurrent owner process) so we never
        // attempt to destroy an active mount.
        match zfs.get_prop(&child, "mounted") {
            Ok(Some(m)) if m == "yes" => {
                log::warn!("skipping busy mounted RO clone {child}");
                continue;
            }
            Ok(_) => {}
            Err(ZfsError::NotFound(_)) => continue,
            Err(e) => {
                log::warn!("could not inspect mount state of RO clone {child}: {e}");
                continue;
            }
        }
        match zfs.destroy(&child) {
            Ok(()) => {
                destroyed += 1;
                log::info!("swept leftover RO clone {child}");
            }
            Err(ZfsError::NotFound(_)) => {}
            Err(e) => log::warn!("could not destroy leftover RO clone {child}: {e}"),
        }
    }
    Ok(destroyed)
}

pub struct RoClone {
    pub clone_ds: String,
    pub dir_fd: OwnedFd,
}

impl RoClone {
    pub fn create(
        zfs: &dyn Zfs,
        mount: &MountClient,
        clones_root: &str,
        owner: CloneOwner,
        origin_snap: &str,
    ) -> anyhow::Result<Self> {
        let r = strata_proto::crypto::random32();
        let id = u64::from_le_bytes(r[..8].try_into().unwrap());
        let clone_ds = format!("{clones_root}/{}{id:016x}", owner.prefix());
        // Clone inherits mountpoint=legacy and readonly=on from _clones; root strata-mountd
        // mounts strictly this single dataset via mount(2) at /run/strata-mountd/<id>.
        zfs.clone_snapshot(origin_snap, &clone_ds, &[])?;
        match mount.mount_open(zfs, &clone_ds, true) {
            Ok(dir_fd) => Ok(Self { clone_ds, dir_fd }),
            Err(e) => {
                let _ = mount.unmount(zfs, &clone_ds);
                let _ = zfs.destroy(&clone_ds);
                Err(e)
            }
        }
    }

    pub fn close(self, zfs: &dyn Zfs, mount: &MountClient) {
        let clone_ds = self.clone_ds;
        // Drop dir_fd before unmounting so the mountpoint is never EBUSY.
        drop(self.dir_fd);
        if let Err(e) = mount.unmount(zfs, &clone_ds) {
            log::warn!("unmounting RO clone {clone_ds}: {e}");
        }
        if let Err(e) = zfs.destroy(&clone_ds) {
            log::warn!("destroying RO clone {clone_ds}: {e}");
        }
    }
}

/// Panic-safe RAII guard ensuring an RO `_clones` mount is always unmounted and destroyed.
/// Callers must declare any `BlockStore` opened from `dir_fd()` after the guard so file handles
/// drop strictly before unmount.
pub struct RoCloneGuard<'a> {
    zfs: &'a dyn Zfs,
    mount: &'a MountClient,
    clone: Option<RoClone>,
}

impl<'a> RoCloneGuard<'a> {
    pub fn create(
        zfs: &'a dyn Zfs,
        mount: &'a MountClient,
        clones_root: &str,
        owner: CloneOwner,
        origin_snap: &str,
    ) -> anyhow::Result<Self> {
        let clone = RoClone::create(zfs, mount, clones_root, owner, origin_snap)?;
        Ok(Self { zfs, mount, clone: Some(clone) })
    }

    pub fn dir_fd(&self) -> BorrowedFd<'_> {
        self.clone.as_ref().expect("active RoCloneGuard").dir_fd.as_fd()
    }

    pub fn into_inner(mut self) -> RoClone {
        self.clone.take().expect("active RoCloneGuard")
    }
}

impl Drop for RoCloneGuard<'_> {
    fn drop(&mut self) {
        if let Some(clone) = self.clone.take() {
            clone.close(self.zfs, self.mount);
        }
    }
}

pub fn set_files_readonly(dir_fd: BorrowedFd<'_>) -> anyhow::Result<()> {
    let mode = Mode::from_raw_mode(0o400);
    for name in ["data", "hashes", "hashes.l1"] {
        match rustix::fs::openat(dir_fd, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC, Mode::empty()) {
            Ok(fd) => rustix::fs::fchmod(&fd, mode).map_err(std::io::Error::from)?,
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(std::io::Error::from(e).into()),
        }
    }
    Ok(())
}

/// Destroys all `@ckpt-*` snapshots on `ds` using a single snapshot listing and reports whether
/// any non-checkpoint snapshots remain (`Ok(None)` when `ds` does not exist).
fn strip_ckpts_and_check_committed(zfs: &dyn Zfs, ds: &str) -> anyhow::Result<Option<bool>> {
    let snaps = match zfs.snapshots(ds, &[]) {
        Ok(s) => s,
        Err(ZfsError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let ckpts: Vec<String> =
        snaps.iter().filter(|s| parse_ckpt_snapshot_name(&s.name).is_some()).map(|s| full(ds, &s.name)).collect();
    let has_committed = snaps.len() > ckpts.len();
    destroy_ckpt_list(zfs, &ckpts)?;
    Ok(Some(has_committed))
}

/// Cleans up an aborted or discarded block write session. Ephemeral `@ckpt-*` snapshots are
/// destroyed first so committed members roll back to their committed head, clear
/// `strata:in_progress`, and return to mode `0400`; 0-snapshot members are unmounted and
/// destroyed when `destroy_if_empty` is true.
pub fn rollback_block_member(
    zfs: &dyn Zfs,
    mount: &MountClient,
    ds: &str,
    destroy_if_empty: bool,
) -> anyhow::Result<()> {
    let Some(has_committed) = strip_ckpts_and_check_committed(zfs, ds)? else {
        return Ok(());
    };
    if has_committed {
        // Unmount before lzc_rollback so the kernel drops cached pages cleanly on Linux OpenZFS.
        mount.unmount(zfs, ds)?;
        zfs.rollback(ds)?;
        zfs.inherit(ds, IN_PROGRESS_PROP)?;
        let dir_fd = mount.mount_open(zfs, ds, false)?;
        set_files_readonly(dir_fd.as_fd())?;
        drop(dir_fd);
    } else if destroy_if_empty {
        mount.unmount(zfs, ds)?;
        zfs.destroy(ds)?;
    } else if let Ok(dir_fd) = mount.mount_open(zfs, ds, false) {
        let _ = set_files_readonly(dir_fd.as_fd());
    }
    Ok(())
}

/// Cleans up an aborted or discarded multi-partition disk write session. Destroys `@ckpt-*`
/// across children and parent, unmounts all children strictly before the parent, rolls back
/// committed children + parent to their heads (destroying 0-committed-snapshot children or a
/// 0-committed-snapshot disk member), clears `strata:in_progress`, and restores mode `0400`.
pub fn rollback_disk_member(
    zfs: &dyn Zfs,
    mount: &MountClient,
    ds: &str,
    destroy_if_empty: bool,
) -> anyhow::Result<()> {
    let children = match zfs.children(ds) {
        Ok(c) => c,
        Err(ZfsError::NotFound(_)) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let mut committed_children = Vec::new();
    for c in &children {
        let Some(has_committed) = strip_ckpts_and_check_committed(zfs, c)? else {
            continue;
        };
        mount.unmount(zfs, c)?;
        if has_committed {
            zfs.rollback(c)?;
            committed_children.push(c.clone());
        } else {
            zfs.destroy(c)?;
        }
    }
    let Some(parent_has_snaps) = strip_ckpts_and_check_committed(zfs, ds)? else {
        return Ok(());
    };
    if parent_has_snaps {
        mount.unmount(zfs, ds)?;
        zfs.rollback(ds)?;
        zfs.inherit(ds, IN_PROGRESS_PROP)?;
        let parent_fd = mount.mount_open(zfs, ds, false)?;
        set_layout_readonly(parent_fd.as_fd())?;
        for c in &committed_children {
            let c_fd = mount.mount_open(zfs, c, false)?;
            set_files_readonly(c_fd.as_fd())?;
            drop(c_fd);
        }
        drop(parent_fd);
    } else if destroy_if_empty {
        for c in &committed_children {
            let _ = zfs.destroy_recursive(c);
        }
        mount.unmount(zfs, ds)?;
        zfs.destroy(ds)?;
    } else {
        let _ = zfs.inherit(ds, IN_PROGRESS_PROP);
        if let Ok(parent_fd) = mount.mount_open(zfs, ds, false) {
            let _ = set_layout_readonly(parent_fd.as_fd());
            for c in &committed_children {
                if let Ok(c_fd) = mount.mount_open(zfs, c, false) {
                    let _ = set_files_readonly(c_fd.as_fd());
                }
            }
        }
    }
    Ok(())
}

fn ensure_blk_dataset(
    zfs: &dyn Zfs,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    ds: &str,
    is_disk: bool,
) -> Result<(), ZfsError> {
    let opts = cfg.block_source_opts(client, source);
    let dedup = if opts.dedup { "on" } else { "off" };
    // Non-delegated properties (mountpoint=legacy/atime/exec/setuid/devices/volmode/sync/
    // primarycache/logbias) inherit from <pool>/strata and <client>/blk; strata-mountd mounts
    // strictly this single dataset via mount(2) on MountOpen.
    let mut props = Vec::with_capacity(6);
    props.extend_from_slice(&[
        ("recordsize", opts.zfs_recordsize()),
        ("direct", "disabled"),
        ("compression", "zstd-3"),
        ("checksum", "blake3"),
        ("dedup", dedup),
    ]);
    if is_disk {
        props.push((KIND_PROP, KIND_DISK));
    }
    match zfs.create(ds, &props) {
        Ok(()) | Err(ZfsError::Exists(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

pub enum BlockOpenError {
    BadRequest(String),
    Conflict(String),
    NotFound(String),
    Internal(anyhow::Error),
}

impl fmt::Display for BlockOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(m) | Self::Conflict(m) | Self::NotFound(m) => f.write_str(m),
            Self::Internal(e) => write!(f, "{e}"),
        }
    }
}

impl From<anyhow::Error> for BlockOpenError {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(e)
    }
}

impl From<ZfsError> for BlockOpenError {
    fn from(e: ZfsError) -> Self {
        Self::Internal(e.into())
    }
}

impl From<strata_blockio::Error> for BlockOpenError {
    fn from(e: strata_blockio::Error) -> Self {
        Self::Internal(e.into())
    }
}

pub struct OpenedBlockWrite {
    pub target_ds: String,
    pub generation: u64,
    pub head: Option<(String, u64)>,
    pub in_progress: bool,
    pub rebase_pending: bool,
    pub dir_fd: OwnedFd,
    pub store: BlockStore,
}

/// Destroys a leftover uncommitted block dataset (carrying at most ephemeral `@ckpt-*`
/// snapshots) from a crash before `strata:in_progress` was set or between `inherit` and `snapshot`.
fn destroy_uncommitted_block_ds(zfs: &dyn Zfs, mount: &MountClient, ds: &str) -> Result<(), BlockOpenError> {
    let snaps = match zfs.snapshots(ds, &[]) {
        Ok(s) => s,
        Err(ZfsError::NotFound(_)) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
        return Err(BlockOpenError::Internal(anyhow::anyhow!(
            "uncommitted block dataset {ds} already exists with snapshots"
        )));
    }
    let ckpts: Vec<String> = snaps.iter().map(|s| full(ds, &s.name)).collect();
    destroy_ckpt_list(zfs, &ckpts)?;
    mount.unmount(zfs, ds)?;
    zfs.destroy(ds)?;
    Ok(())
}

fn ckpt_names_from(ds: &str, snaps: &[Snap], keep_newest: bool) -> Vec<String> {
    let keep_name = keep_newest
        .then(|| snaps.last().filter(|s| parse_ckpt_snapshot_name(&s.name).is_some()).map(|s| s.name.as_str()))
        .flatten();
    snaps
        .iter()
        .filter(|s| parse_ckpt_snapshot_name(&s.name).is_some() && keep_name != Some(s.name.as_str()))
        .map(|s| full(ds, &s.name))
        .collect()
}

struct BlkWriteCtx {
    client_blk: String,
    set: SourceSet,
    pending_rebase: Option<(String, Option<(String, u64)>)>,
    server_gen: u64,
    next_gen: u64,
    next_gen_s: String,
    head_ref: Option<(String, u64)>,
    in_progress_ds: Option<String>,
}

fn prepare_blk_write_ctx(
    zfs: &dyn Zfs,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    is_disk: bool,
    preloaded: Option<SourceSet>,
) -> Result<BlkWriteCtx, BlockOpenError> {
    let client_blk = cfg.client_blk(client);
    let set = match preloaded {
        Some(s) if !s.members.is_empty() => s,
        _ => {
            let children = match zfs.children(&client_blk) {
                Ok(c) => c,
                Err(ZfsError::NotFound(_)) => {
                    return Err(BlockOpenError::NotFound(format!(
                        "no block dataset tree for client {client}; strata-init creates it"
                    )));
                }
                Err(e) => return Err(e.into()),
            };
            let members: Vec<String> = children
                .into_iter()
                .filter(|c| member_source(c.rsplit('/').next().unwrap_or_default()) == Some(source))
                .collect();
            SourceSet::load_from_members(zfs, &client_blk, source, members)?
        }
    };
    let server_gen = set.generation();
    let next_gen = server_gen
        .checked_add(1)
        .ok_or_else(|| BlockOpenError::Internal(anyhow::anyhow!("{client_blk}/{source}: generation overflow")))?;
    let next_gen_s = next_gen.to_string();
    let pending_rebase = match inspect_block_rebase(zfs, &client_blk, &set)? {
        BlockRebaseState::None => None,
        BlockRebaseState::Stale => {
            zfs.inherit(&client_blk, &rebase_prop(source))?;
            None
        }
        BlockRebaseState::Pending { origin_snap, head } => Some((origin_snap, head)),
    };
    if let Err(e) = finalize_head(zfs, &set, is_disk, None) {
        log::warn!("{client_blk}/{source}: repairing holds: {e}");
    }
    let head_ref = set.head().map(|(_, s)| (s.name.clone(), s.guid));

    let mut in_progress_ds = None;
    for m in &set.members {
        if zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some() {
            in_progress_ds = Some(m.clone());
            break;
        }
    }
    Ok(BlkWriteCtx { client_blk, set, pending_rebase, server_gen, next_gen, next_gen_s, head_ref, in_progress_ds })
}

enum OpenStoreError {
    Corrupt(strata_blockio::Error),
    Conflict(String),
    Other(strata_blockio::Error),
}

fn open_writable_store(
    dir_fd: BorrowedFd<'_>,
    geom: BlockGeometry,
    label: &str,
    rebuild_l1: bool,
    cancel: Option<&AtomicBool>,
) -> Result<BlockStore, OpenStoreError> {
    let mut store = match BlockStore::open_at(dir_fd, false, Some((geom.size_bytes, geom.block_size))) {
        Ok(s) => s,
        Err(e @ (strata_blockio::Error::Corrupt(_) | strata_blockio::Error::InvalidHeader(_))) => {
            return Err(OpenStoreError::Corrupt(e));
        }
        Err(e) => {
            let _ = set_files_readonly(dir_fd);
            return Err(OpenStoreError::Other(e));
        }
    };
    if store.block_size() != geom.block_size {
        let actual = store.block_size();
        let _ = store.set_writable(false);
        return Err(OpenStoreError::Conflict(format!("{label} uses block_size {actual}, got {}", geom.block_size)));
    }
    if rebuild_l1 {
        match store.rebuild_l1_from_l0(cancel) {
            Ok(()) => {}
            Err(e @ (strata_blockio::Error::Corrupt(_) | strata_blockio::Error::InvalidHeader(_))) => {
                return Err(OpenStoreError::Corrupt(e));
            }
            Err(e) => {
                let _ = store.set_writable(false);
                return Err(OpenStoreError::Other(e));
            }
        }
    }
    if store.logical_size() != geom.size_bytes
        && let Err(e) = store.resize(geom.size_bytes)
    {
        let _ = store.set_writable(false);
        return Err(OpenStoreError::Other(e));
    }
    Ok(store)
}

pub struct PendingBlockRebase {
    client: String,
    source: String,
    origin_snap: String,
    target_ds: String,
    server_gen: u64,
    next_gen_s: String,
    rebase_head: (String, u64),
    geom: BlockGeometry,
}

impl PendingBlockRebase {
    pub fn materialize(
        &self,
        zfs: &dyn Zfs,
        mount: &MountClient,
        cfg: &ServerConfig,
        cancel: Option<&AtomicBool>,
    ) -> Result<OpenedBlockWrite, BlockOpenError> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(BlockOpenError::Internal(anyhow::anyhow!("rebase materialization cancelled")));
        }
        let label = format!("source {}", self.source);
        // Clean up any leftover sibling from a crash during copy_to or between inherit and snapshot.
        destroy_uncommitted_block_ds(zfs, mount, &self.target_ds)?;
        ensure_blk_dataset(zfs, cfg, &self.client, &self.source, &self.target_ds, false)?;
        let setup_res = (|| -> Result<(OwnedFd, BlockStore), BlockOpenError> {
            let (dst_dir_fd, dst_store) = {
                let ro = RoCloneGuard::create(zfs, mount, &cfg.clones_root(), CloneOwner::Zfsd, &self.origin_snap)?;
                let mut src_store = BlockStore::open_at(ro.dir_fd(), true, None)?;
                if src_store.block_size() != self.geom.block_size {
                    return Err(BlockOpenError::Conflict(format!(
                        "{label} uses block_size {}, got {}",
                        src_store.block_size(),
                        self.geom.block_size
                    )));
                }
                let dst_dir_fd = mount.mount_open(zfs, &self.target_ds, false)?;
                let mut dst_store = BlockStore::open_at(
                    dst_dir_fd.as_fd(),
                    false,
                    Some((src_store.logical_size(), src_store.block_size())),
                )?;
                src_store.copy_to(&mut dst_store, cancel)?;
                (dst_dir_fd, dst_store)
            };
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(BlockOpenError::Internal(anyhow::anyhow!("rebase materialization cancelled")));
            }
            // Snapshot `@ckpt-0` right after `copy_to` and before setting `strata:in_progress`
            // so a crash before the first checkpoint rolls back to the copied base instead of
            // destroying and re-copying the sibling.
            zfs.snapshot(&[full(&self.target_ds, &ckpt_snapshot_name(0))], &[])?;
            zfs.set_props(&self.target_ds, &[(IN_PROGRESS_PROP, self.next_gen_s.as_str())])?;
            Ok((dst_dir_fd, dst_store))
        })();
        let (dst_dir_fd, dst_store) = match setup_res {
            Ok(v) => v,
            Err(e) => {
                let _ = rollback_block_member(zfs, mount, &self.target_ds, true);
                return Err(e);
            }
        };
        Ok(OpenedBlockWrite {
            target_ds: self.target_ds.clone(),
            generation: self.server_gen,
            head: Some(self.rebase_head.clone()),
            in_progress: false,
            rebase_pending: true,
            dir_fd: dst_dir_fd,
            store: dst_store,
        })
    }
}

pub enum BlockWriteOpen {
    Opened(OpenedBlockWrite),
    NeedsRebase(PendingBlockRebase),
}

pub fn finish_rebased_block_resize(opened: &mut OpenedBlockWrite, target_size: u64) -> Result<(), BlockOpenError> {
    if opened.store.logical_size() != target_size
        && let Err(e) = opened.store.resize(target_size)
    {
        let _ = opened.store.set_writable(false);
        return Err(e.into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn try_open_block_write(
    zfs: &dyn Zfs,
    mount: &MountClient,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    geom: BlockGeometry,
    preloaded: Option<SourceSet>,
    cancel: Option<&AtomicBool>,
) -> Result<BlockWriteOpen, BlockOpenError> {
    let ctx = prepare_blk_write_ctx(zfs, cfg, client, source, false, preloaded)?;
    let label = format!("source {source}");

    if let Some(ip_ds) = ctx.in_progress_ds {
        let snaps = zfs.snapshots(&ip_ds, &[])?;
        if snaps.is_empty() {
            // Crashed before the first checkpoint on an initial backup: destroy and re-initialize
            // so uncheckpointed writes can never skew against zeroed hashes.
            rollback_block_member(zfs, mount, &ip_ds, true)?;
        } else {
            // `@ckpt-0` is the clean rebase baseline; only `seq > 0` signals a mid-backup resume.
            let has_ckpt = snaps.last().and_then(|s| parse_ckpt_snapshot_name(&s.name)).is_some_and(|seq| seq > 0);
            // Roll back while unmounted BEFORE mount_open so uncheckpointed writes to data/hashes
            // are reverted atomically back to the newest @ckpt-* or committed head.
            mount.unmount(zfs, &ip_ds)?;
            zfs.rollback(&ip_ds)?;
            let old_ckpts = ckpt_names_from(&ip_ds, &snaps, true);
            if let Err(e) = destroy_ckpt_list(zfs, &old_ckpts) {
                log::warn!("{ip_ds}: destroying older ckpt snapshots during resume: {e}");
            }
            let dir_fd = mount.mount_open(zfs, &ip_ds, false)?;
            // Unconditionally rebuild L1 from L0 after a crash as defense-in-depth.
            match open_writable_store(dir_fd.as_fd(), geom, &label, true, cancel) {
                Ok(store) => {
                    let rebase_pending = ctx.pending_rebase.is_some();
                    let head = match ctx.pending_rebase {
                        Some((_, rebase_head)) => rebase_head,
                        None => ctx.head_ref,
                    };
                    return Ok(BlockWriteOpen::Opened(OpenedBlockWrite {
                        target_ds: ip_ds,
                        generation: ctx.server_gen,
                        head,
                        in_progress: has_ckpt,
                        rebase_pending,
                        dir_fd,
                        store,
                    }));
                }
                Err(OpenStoreError::Conflict(m)) => return Err(BlockOpenError::Conflict(m)),
                Err(OpenStoreError::Other(e)) => return Err(e.into()),
                Err(OpenStoreError::Corrupt(e)) => {
                    // Snapshot manifest was corrupt; drop dir_fd before rolling back past any
                    // @ckpt-* to committed head (or destroying a 0-committed-snapshot member).
                    log::warn!("{ip_ds}: corrupt in-progress block store ({e}); recovering via rollback");
                    drop(dir_fd);
                    rollback_block_member(zfs, mount, &ip_ds, true)?;
                }
            }
        }
    }

    if let Some((origin_snap, rebase_head)) = ctx.pending_rebase {
        let Some(rebase_head) = rebase_head else {
            return Err(BlockOpenError::NotFound(format!("rebase target {origin_snap} no longer exists")));
        };
        let target_ds = sibling(&ctx.client_blk, source, ctx.next_gen);
        return Ok(BlockWriteOpen::NeedsRebase(PendingBlockRebase {
            client: client.to_string(),
            source: source.to_string(),
            origin_snap,
            target_ds,
            server_gen: ctx.server_gen,
            next_gen_s: ctx.next_gen_s,
            rebase_head,
            geom,
        }));
    }

    let (target_ds, is_existing_head) = match ctx.set.head() {
        Some((head_ds, _)) => (head_ds.clone(), true),
        None => (format!("{}/{source}", ctx.client_blk), false),
    };
    if !is_existing_head {
        // Clean up any leftover Gen-1 dataset from a crash before strata:in_progress or between inherit and snapshot.
        destroy_uncommitted_block_ds(zfs, mount, &target_ds)?;
        ensure_blk_dataset(zfs, cfg, client, source, &target_ds, false)?;
    } else {
        let snaps = zfs.snapshots(&target_ds, &[])?;
        if snaps.last().is_some_and(|s| parse_ckpt_snapshot_name(&s.name).is_some()) {
            // Previous session cleared strata:in_progress after a checkpoint but crashed before
            // taking the committed snapshot; roll back to the committed head.
            rollback_block_member(zfs, mount, &target_ds, false)?;
        } else {
            // Committed snapshot landed, then crashed before destroying older @ckpt-* snapshots.
            let stale = ckpt_names_from(&target_ds, &snaps, false);
            destroy_ckpt_list(zfs, &stale)?;
        }
    }
    let setup_res = (|| -> Result<(OwnedFd, BlockStore), BlockOpenError> {
        let dir_fd = mount.mount_open(zfs, &target_ds, false)?;
        // Mark strata:in_progress before modifying any backing file so a crash always triggers
        // rollback + rebuild_l1_from_l0().
        zfs.set_props(&target_ds, &[(IN_PROGRESS_PROP, ctx.next_gen_s.as_str())])?;
        let store = match open_writable_store(dir_fd.as_fd(), geom, &label, false, cancel) {
            Ok(s) => s,
            Err(OpenStoreError::Conflict(m)) => return Err(BlockOpenError::Conflict(m)),
            Err(OpenStoreError::Corrupt(e) | OpenStoreError::Other(e)) => return Err(e.into()),
        };
        Ok((dir_fd, store))
    })();
    let (dir_fd, store) = match setup_res {
        Ok(v) => v,
        Err(e) => {
            let _ = rollback_block_member(zfs, mount, &target_ds, !is_existing_head);
            return Err(e);
        }
    };
    Ok(BlockWriteOpen::Opened(OpenedBlockWrite {
        target_ds,
        generation: ctx.server_gen,
        head: ctx.head_ref,
        in_progress: false,
        rebase_pending: false,
        dir_fd,
        store,
    }))
}

#[cfg(test)]
pub(crate) fn open_block_write(
    zfs: &dyn Zfs,
    mount: &MountClient,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    geom: BlockGeometry,
    preloaded: Option<SourceSet>,
) -> Result<OpenedBlockWrite, BlockOpenError> {
    match try_open_block_write(zfs, mount, cfg, client, source, geom, preloaded, None)? {
        BlockWriteOpen::Opened(opened) => Ok(opened),
        BlockWriteOpen::NeedsRebase(pending) => {
            let mut opened = pending.materialize(zfs, mount, cfg, None)?;
            finish_rebased_block_resize(&mut opened, geom.size_bytes)?;
            Ok(opened)
        }
    }
}

pub struct OpenedDiskWrite {
    pub target_ds: String,
    pub generation: u64,
    pub head: Option<(String, u64)>,
    pub in_progress: bool,
    pub resumed_in_progress: bool,
    pub rebase_pending: bool,
    pub dir_fd: OwnedFd,
}

fn destroy_uncommitted_disk_ds(zfs: &dyn Zfs, mount: &MountClient, ds: &str) -> Result<(), BlockOpenError> {
    let snaps = match zfs.snapshots(ds, &[]) {
        Ok(s) => s,
        Err(ZfsError::NotFound(_)) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
        return Err(BlockOpenError::Internal(anyhow::anyhow!(
            "uncommitted disk dataset {ds} already exists with snapshots"
        )));
    }
    for c in zfs.children(ds)? {
        let csnaps = zfs.snapshots(&c, &[])?;
        if csnaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
            return Err(BlockOpenError::Internal(anyhow::anyhow!(
                "uncommitted disk partition {c} already exists with snapshots"
            )));
        }
        let c_ckpts: Vec<String> = csnaps.iter().map(|s| full(&c, &s.name)).collect();
        destroy_ckpt_list(zfs, &c_ckpts)?;
        mount.unmount(zfs, &c)?;
        zfs.destroy(&c)?;
    }
    let ckpts: Vec<String> = snaps.iter().map(|s| full(ds, &s.name)).collect();
    destroy_ckpt_list(zfs, &ckpts)?;
    mount.unmount(zfs, ds)?;
    zfs.destroy(ds)?;
    Ok(())
}

pub struct PendingDiskRebase {
    client: String,
    source: String,
    origin_snap: String,
    origin_parent_ds: String,
    snap_name: String,
    target_ds: String,
    server_gen: u64,
    next_gen_s: String,
    rebase_head: (String, u64),
}

impl PendingDiskRebase {
    pub fn materialize(
        &self,
        zfs: &dyn Zfs,
        mount: &MountClient,
        cfg: &ServerConfig,
        cancel: Option<&AtomicBool>,
    ) -> Result<OpenedDiskWrite, BlockOpenError> {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(BlockOpenError::Internal(anyhow::anyhow!("rebase materialization cancelled")));
        }
        destroy_uncommitted_disk_ds(zfs, mount, &self.target_ds)?;
        ensure_blk_dataset(zfs, cfg, &self.client, &self.source, &self.target_ds, true)?;
        let setup_res = (|| -> Result<OwnedFd, BlockOpenError> {
            let dst_parent_fd = mount.mount_open(zfs, &self.target_ds, false)?;
            let layout_bytes = {
                let ro_parent =
                    RoCloneGuard::create(zfs, mount, &cfg.clones_root(), CloneOwner::Zfsd, &self.origin_snap)?;
                read_layout_at(ro_parent.dir_fd()).map_err(anyhow::Error::from)?
            };
            write_layout_atomic(dst_parent_fd.as_fd(), &layout_bytes)?;

            let mut baseline_snaps = vec![full(&self.target_ds, &ckpt_snapshot_name(0))];
            for child_ds in zfs.children(&self.origin_parent_ds)? {
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return Err(BlockOpenError::Internal(anyhow::anyhow!("rebase materialization cancelled")));
                }
                if !zfs.snapshots(&child_ds, &[])?.iter().any(|s| s.name == self.snap_name) {
                    continue;
                }
                let Some(part_name) = child_ds.rsplit('/').next().filter(|p| valid_name(p)) else {
                    continue;
                };
                let dst_part_ds = format!("{}/{part_name}", self.target_ds);
                check_part_ds_len(&dst_part_ds).map_err(BlockOpenError::BadRequest)?;
                ensure_blk_dataset(zfs, cfg, &self.client, &self.source, &dst_part_ds, false)?;
                let origin_part_snap = full(&child_ds, &self.snap_name);
                {
                    let ro = RoCloneGuard::create(zfs, mount, &cfg.clones_root(), CloneOwner::Zfsd, &origin_part_snap)?;
                    let mut src_store = BlockStore::open_at(ro.dir_fd(), true, None)?;
                    let dst_part_fd = mount.mount_open(zfs, &dst_part_ds, false)?;
                    let mut dst_store = BlockStore::open_at(
                        dst_part_fd.as_fd(),
                        false,
                        Some((src_store.logical_size(), src_store.block_size())),
                    )?;
                    src_store.copy_to(&mut dst_store, cancel)?;
                    dst_store.set_writable(false)?;
                }
                baseline_snaps.push(full(&dst_part_ds, &ckpt_snapshot_name(0)));
            }
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(BlockOpenError::Internal(anyhow::anyhow!("rebase materialization cancelled")));
            }
            // Atomically snapshot `<disk>.g<N>@ckpt-0` + every copied child `@ckpt-0` strictly
            // before setting `strata:in_progress` so crash-resume rolls unstarted copied
            // partitions back to `@ckpt-0` instead of destroying them.
            zfs.snapshot(&baseline_snaps, &[])?;
            // Set strata:in_progress only after layout + all partition copies + `@ckpt-0` baseline
            // complete so a crash mid-copy cleanly tears down and re-copies the sibling.
            zfs.set_props(&self.target_ds, &[(IN_PROGRESS_PROP, self.next_gen_s.as_str())])?;
            Ok(dst_parent_fd)
        })();
        let dst_parent_fd = match setup_res {
            Ok(fd) => fd,
            Err(e) => {
                let _ = rollback_disk_member(zfs, mount, &self.target_ds, true);
                return Err(e);
            }
        };
        Ok(OpenedDiskWrite {
            target_ds: self.target_ds.clone(),
            generation: self.server_gen,
            head: Some(self.rebase_head.clone()),
            in_progress: false,
            resumed_in_progress: false,
            rebase_pending: true,
            dir_fd: dst_parent_fd,
        })
    }
}

pub enum DiskWriteOpen {
    Opened(OpenedDiskWrite),
    NeedsRebase(PendingDiskRebase),
}

pub fn try_open_disk_write(
    zfs: &dyn Zfs,
    mount: &MountClient,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    preloaded: Option<SourceSet>,
) -> Result<DiskWriteOpen, BlockOpenError> {
    let ctx = prepare_blk_write_ctx(zfs, cfg, client, source, true, preloaded)?;

    if let Some(ip_ds) = ctx.in_progress_ds {
        let mut any_child_has_ckpt = false;
        let mut any_child_retained = false;
        // Unmount and roll back (or destroy) every child before unmounting the parent.
        for c in zfs.children(&ip_ds)? {
            let snaps = zfs.snapshots(&c, &[])?;
            if snaps.is_empty() {
                mount.unmount(zfs, &c)?;
                zfs.destroy(&c)?;
            } else {
                let tip_ckpt = snaps.last().and_then(|s| parse_ckpt_snapshot_name(&s.name));
                mount.unmount(zfs, &c)?;
                zfs.rollback(&c)?;
                any_child_retained = true;
                let keep_newest = tip_ckpt.is_some();
                if let Some(seq) = tip_ckpt
                    && seq > 0
                {
                    // `@ckpt-0` is the clean rebase baseline; only `seq > 0` signals mid-partition resume.
                    any_child_has_ckpt = true;
                }
                let old_ckpts = ckpt_names_from(&c, &snaps, keep_newest);
                if let Err(e) = destroy_ckpt_list(zfs, &old_ckpts) {
                    log::warn!("{c}: destroying old ckpt snapshots during resume: {e}");
                }
            }
        }
        let parent_snaps = zfs.snapshots(&ip_ds, &[])?;
        let parent_has_committed = parent_snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none());
        let parent_has_ckpt = parent_snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_some());
        if !parent_has_committed && !parent_has_ckpt && !any_child_retained {
            // Crashed before any partition reached a checkpoint on a fresh disk.
            mount.unmount(zfs, &ip_ds)?;
            zfs.destroy(&ip_ds)?;
        } else {
            if parent_has_committed {
                let stale = ckpt_names_from(&ip_ds, &parent_snaps, false);
                destroy_ckpt_list(zfs, &stale)?;
                mount.unmount(zfs, &ip_ds)?;
                zfs.rollback(&ip_ds)?;
            } else if parent_has_ckpt {
                mount.unmount(zfs, &ip_ds)?;
                zfs.rollback(&ip_ds)?;
                let old = ckpt_names_from(&ip_ds, &parent_snaps, true);
                if let Err(e) = destroy_ckpt_list(zfs, &old) {
                    log::warn!("{ip_ds}: destroying older parent ckpt snapshots during resume: {e}");
                }
            }
            let dir_fd = mount.mount_open(zfs, &ip_ds, false)?;
            let rebase_pending = ctx.pending_rebase.is_some();
            let head = match ctx.pending_rebase {
                Some((_, rebase_head)) => rebase_head,
                None => ctx.head_ref,
            };
            return Ok(DiskWriteOpen::Opened(OpenedDiskWrite {
                target_ds: ip_ds,
                generation: ctx.server_gen,
                head,
                in_progress: any_child_has_ckpt,
                resumed_in_progress: true,
                rebase_pending,
                dir_fd,
            }));
        }
    }

    if let Some((origin_snap, rebase_head)) = ctx.pending_rebase {
        let Some(rebase_head) = rebase_head else {
            return Err(BlockOpenError::NotFound(format!("rebase target {origin_snap} no longer exists")));
        };
        let Some((origin_parent_ds, snap_name)) = origin_snap.split_once('@') else {
            return Err(BlockOpenError::Internal(anyhow::anyhow!("malformed rebase target {origin_snap:?}")));
        };
        let target_ds = sibling(&ctx.client_blk, source, ctx.next_gen);
        check_part_ds_len(&target_ds).map_err(BlockOpenError::BadRequest)?;
        return Ok(DiskWriteOpen::NeedsRebase(PendingDiskRebase {
            client: client.to_string(),
            source: source.to_string(),
            origin_parent_ds: origin_parent_ds.to_string(),
            snap_name: snap_name.to_string(),
            origin_snap,
            target_ds,
            server_gen: ctx.server_gen,
            next_gen_s: ctx.next_gen_s,
            rebase_head,
        }));
    }

    let (target_ds, is_existing_head) = match ctx.set.head() {
        Some((head_ds, _)) => (head_ds.clone(), true),
        None => (format!("{}/{source}", ctx.client_blk), false),
    };
    check_part_ds_len(&target_ds).map_err(BlockOpenError::BadRequest)?;
    if !is_existing_head {
        destroy_uncommitted_disk_ds(zfs, mount, &target_ds)?;
        ensure_blk_dataset(zfs, cfg, client, source, &target_ds, true)?;
    } else {
        let parent_snaps = zfs.snapshots(&target_ds, &[])?;
        let mut tip_ckpt = parent_snaps.last().is_some_and(|s| parse_ckpt_snapshot_name(&s.name).is_some());
        let mut stale_ckpts = ckpt_names_from(&target_ds, &parent_snaps, false);
        for c in zfs.children(&target_ds)? {
            let csnaps = zfs.snapshots(&c, &[])?;
            if csnaps.last().is_some_and(|s| parse_ckpt_snapshot_name(&s.name).is_some()) {
                tip_ckpt = true;
            }
            stale_ckpts.extend(ckpt_names_from(&c, &csnaps, false));
        }
        if tip_ckpt {
            rollback_disk_member(zfs, mount, &target_ds, false)?;
        } else {
            destroy_ckpt_list(zfs, &stale_ckpts)?;
        }
    }
    let setup_res = (|| -> Result<OwnedFd, BlockOpenError> {
        let dir_fd = mount.mount_open(zfs, &target_ds, false)?;
        zfs.set_props(&target_ds, &[(IN_PROGRESS_PROP, ctx.next_gen_s.as_str())])?;
        Ok(dir_fd)
    })();
    let dir_fd = match setup_res {
        Ok(fd) => fd,
        Err(e) => {
            let _ = rollback_disk_member(zfs, mount, &target_ds, !is_existing_head);
            return Err(e);
        }
    };
    Ok(DiskWriteOpen::Opened(OpenedDiskWrite {
        target_ds,
        generation: ctx.server_gen,
        head: ctx.head_ref,
        in_progress: false,
        resumed_in_progress: false,
        rebase_pending: false,
        dir_fd,
    }))
}

#[cfg(test)]
pub(crate) fn open_disk_write(
    zfs: &dyn Zfs,
    mount: &MountClient,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    preloaded: Option<SourceSet>,
) -> Result<OpenedDiskWrite, BlockOpenError> {
    match try_open_disk_write(zfs, mount, cfg, client, source, preloaded)? {
        DiskWriteOpen::Opened(opened) => Ok(opened),
        DiskWriteOpen::NeedsRebase(pending) => pending.materialize(zfs, mount, cfg, None),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn open_disk_part_write(
    zfs: &dyn Zfs,
    mount: &MountClient,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    parent_ds: &str,
    part: &str,
    geom: BlockGeometry,
    resumed_in_progress: bool,
    rebase_pending: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(OwnedFd, BlockStore, bool), BlockOpenError> {
    let part_ds = format!("{parent_ds}/{part}");
    check_part_ds_len(&part_ds).map_err(BlockOpenError::BadRequest)?;

    let (existed, tip_ckpt_seq, has_committed) = match zfs.snapshots(&part_ds, &[]) {
        Ok(snaps) => (
            true,
            snaps.last().and_then(|s| parse_ckpt_snapshot_name(&s.name)),
            snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()),
        ),
        Err(ZfsError::NotFound(_)) => (false, None, false),
        Err(e) => return Err(e.into()),
    };
    // `@ckpt-0` is the clean rebase baseline; only `seq > 0` signals a mid-partition resume.
    let has_ckpt = tip_ckpt_seq.is_some_and(|seq| seq > 0);
    if !existed {
        ensure_blk_dataset(zfs, cfg, client, source, &part_ds, false)?;
    }

    let label = format!("partition {source}/{part}");
    let dir_fd = mount.mount_open(zfs, &part_ds, false)?;
    match open_writable_store(dir_fd.as_fd(), geom, &label, has_ckpt || resumed_in_progress, cancel) {
        Ok(store) => Ok((dir_fd, store, has_ckpt)),
        Err(OpenStoreError::Conflict(m)) => Err(BlockOpenError::Conflict(m)),
        Err(OpenStoreError::Other(e)) => Err(e.into()),
        Err(OpenStoreError::Corrupt(e)) => {
            if rebase_pending && !has_committed {
                // Fail closed so select_partition aborts and destroys the corrupt rebase sibling
                // for a clean full re-copy instead of silently replacing it with an empty store.
                drop(dir_fd);
                return Err(BlockOpenError::Internal(anyhow::anyhow!(
                    "{part_ds}: corrupt rebased partition block store ({e})"
                )));
            }
            log::warn!("{part_ds}: corrupt partition block store ({e}); recovering via rollback");
            drop(dir_fd);
            rollback_block_member(zfs, mount, &part_ds, true)?;
            ensure_blk_dataset(zfs, cfg, client, source, &part_ds, false)?;
            let dir_fd = mount.mount_open(zfs, &part_ds, false)?;
            let store = match open_writable_store(dir_fd.as_fd(), geom, &label, false, cancel) {
                Ok(s) => s,
                Err(OpenStoreError::Conflict(m)) => return Err(BlockOpenError::Conflict(m)),
                Err(OpenStoreError::Corrupt(e)) => {
                    let _ = set_files_readonly(dir_fd.as_fd());
                    return Err(e.into());
                }
                Err(OpenStoreError::Other(e)) => return Err(e.into()),
            };
            Ok((dir_fd, store, false))
        }
    }
}

pub type MemberChildren = BTreeMap<String, Vec<(String, Vec<Snap>)>>;

pub fn load_member_children(zfs: &dyn Zfs, set: &SourceSet) -> Result<MemberChildren, ZfsError> {
    let mut out = BTreeMap::new();
    for m in &set.members {
        let mut children_snaps = Vec::new();
        for child in zfs.children(m)? {
            let snaps = zfs.snapshots(&child, &[])?;
            children_snaps.push((child, snaps));
        }
        out.insert(m.clone(), children_snaps);
    }
    Ok(out)
}

pub(crate) fn has_base_hold_if_exists(zfs: &dyn Zfs, snap: &str) -> Result<bool, ZfsError> {
    match zfs.holds(snap) {
        Ok(h) => Ok(h.iter().any(|t| t == BASE_HOLD)),
        Err(ZfsError::NotFound(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Puts the `strata-base` hold on the newest snapshot and takes it off every other one.
/// For Disk sources, mirrors the hold across all snapshotted child partitions of head and
/// releases previous holds across all children of all members. Skips already-held targets
/// via read-only `zfs.holds` checks (zero TXGs on healthy `BeginBackup`) and batches
/// missing holds / stale releases into at most one `hold_many` and one `release_many` call.
/// The new holds go on first, so a crash in between leaves two holds, never none.
pub fn finalize_head(
    zfs: &dyn Zfs,
    set: &SourceSet,
    is_disk: bool,
    preloaded_children: Option<&MemberChildren>,
) -> anyhow::Result<()> {
    let Some((head_ds, head)) = set.head() else { return Ok(()) };
    let owned_children;
    let member_children = if let Some(mc) = preloaded_children {
        Some(mc)
    } else if is_disk {
        owned_children = load_member_children(zfs, set)?;
        Some(&owned_children)
    } else {
        None
    };

    let mut to_hold = Vec::new();
    let head_full = full(head_ds, &head.name);
    if head.userrefs == 0 || !zfs.holds(&head_full)?.iter().any(|h| h == BASE_HOLD) {
        to_hold.push(head_full);
    }
    if let Some(children) = member_children.and_then(|mc| mc.get(head_ds)) {
        for (child, snaps) in children {
            if let Some(cs) = snaps.iter().find(|s| s.name == head.name) {
                let child_full = full(child, &head.name);
                if cs.userrefs == 0 || !zfs.holds(&child_full)?.iter().any(|h| h == BASE_HOLD) {
                    to_hold.push(child_full);
                }
            }
        }
    }
    if !to_hold.is_empty() {
        zfs.hold_many(&to_hold, BASE_HOLD)?;
    }
    fault::point("zfsd.finalize.held");

    let mut to_release = Vec::new();
    for (ds, s) in &set.snaps[..set.snaps.len() - 1] {
        if s.userrefs > 0 {
            let snap = full(ds, &s.name);
            if has_base_hold_if_exists(zfs, &snap)? {
                to_release.push(snap);
            }
        }
    }
    if let Some(member_children) = member_children {
        for (m, children) in member_children {
            for (child, snaps) in children {
                for s in snaps {
                    let is_current_head = m == head_ds && s.name == head.name;
                    if !is_current_head && s.userrefs > 0 {
                        let snap = full(child, &s.name);
                        if has_base_hold_if_exists(zfs, &snap)? {
                            to_release.push(snap);
                        }
                    }
                }
            }
        }
    }
    if !to_release.is_empty() {
        zfs.release_many(&to_release, BASE_HOLD)?;
    }
    Ok(())
}

/// Applies retention across the set, then destroys members left with no snapshots at all
/// (an abandoned sibling whose snapshots were all pruned). For Disk sources, checks `has_clones`
/// across parent and all snapshotted children, batches multi-generation destroys through
/// errlist-guided `try_destroy_snapshots_atomic` retries with per-generation fallback, prunes
/// 0-snapshot removed-partition children, and unmounts and destroys children strictly before
/// their parent sibling. Returns what was destroyed.
pub fn prune(
    zfs: &dyn Zfs,
    mount: Option<&MountClient>,
    set: &SourceSet,
    is_disk: bool,
    preloaded_children: Option<MemberChildren>,
    policy: Retention,
    now: i64,
) -> anyhow::Result<Vec<String>> {
    let cands: Vec<Candidate> = set
        .snaps
        .iter()
        .map(|(_, s)| Candidate { name: s.name.clone(), creation: server_snap_time(s), createtxg: s.createtxg })
        .collect();
    let planned = plan(&cands, policy, now);
    let mut snap_index: HashMap<&str, (&str, &Snap)> = HashMap::with_capacity(set.snaps.len());
    for (ds, s) in &set.snaps {
        snap_index.entry(s.name.as_str()).or_insert((ds.as_str(), s));
    }
    let mut gone: Vec<String> = Vec::new();
    let mut member_children: MemberChildren = if is_disk {
        match preloaded_children {
            Some(mc) => mc,
            None => load_member_children(zfs, set)?,
        }
    } else {
        BTreeMap::new()
    };
    let mut member_busy: BTreeMap<&str, bool> = BTreeMap::new();

    if is_disk {
        let mut planned_gens: Vec<(&str, String, Vec<String>)> = Vec::new();
        if !planned.is_empty() {
            let planned_set: HashSet<&str> = planned.iter().map(String::as_str).collect();
            let mut child_snaps: HashMap<(&str, &str), Vec<(&str, bool)>> = HashMap::with_capacity(planned.len());
            for (member_ds, children) in &member_children {
                for (child, csnaps) in children {
                    for cs in csnaps {
                        if planned_set.contains(cs.name.as_str()) {
                            child_snaps
                                .entry((member_ds.as_str(), cs.name.as_str()))
                                .or_default()
                                .push((child.as_str(), cs.has_clones));
                        }
                    }
                }
            }
            for snap_name in planned {
                let Some(&(member_ds, parent_snap)) = snap_index.get(snap_name.as_str()) else { continue };
                if parent_snap.has_clones {
                    continue;
                }
                let mut targets = vec![full(member_ds, &snap_name)];
                let mut any_cloned = false;
                if let Some(matches) = child_snaps.get(&(member_ds, snap_name.as_str())) {
                    for &(child, has_clones) in matches {
                        if has_clones {
                            any_cloned = true;
                            break;
                        }
                        targets.push(full(child, &snap_name));
                    }
                }
                if any_cloned {
                    log::info!("retention kept {}: partition snapshot has clones", full(member_ds, &snap_name));
                    continue;
                }
                planned_gens.push((member_ds, snap_name, targets));
            }
        }

        // OpenZFS `lzc_destroy_snaps` checks every target before syncing and destroys none when
        // any entry fails; strip only generations implicated by `errlist` and retry the rest
        // together in one atomic TXG, falling back per-generation only on empty-errlist errors.
        let mut destroyed_by_member: HashMap<&str, HashSet<String>> = HashMap::new();
        let mut remaining = planned_gens;
        let mut fallback = false;
        while !remaining.is_empty() {
            let res = if remaining.len() == 1 {
                zfs.try_destroy_snapshots_atomic(&remaining[0].2)
            } else {
                let all_targets: Vec<String> = remaining.iter().flat_map(|(_, _, t)| t.iter().cloned()).collect();
                zfs.try_destroy_snapshots_atomic(&all_targets)
            };
            match res {
                Ok(errs) if errs.is_empty() => {
                    for (member_ds, snap_name, targets) in remaining.drain(..) {
                        destroyed_by_member.entry(member_ds).or_default().insert(snap_name);
                        gone.extend(targets);
                    }
                }
                Ok(errs) => {
                    let failed_snaps: HashMap<&str, &ZfsError> = errs.iter().map(|(s, e)| (s.as_str(), e)).collect();
                    let before = remaining.len();
                    let mut next = Vec::with_capacity(remaining.len());
                    for (member_ds, snap_name, targets) in remaining {
                        if let Some(err) = targets.iter().find_map(|t| failed_snaps.get(t.as_str()).copied()) {
                            log::info!("retention kept {}: {err}", full(member_ds, &snap_name));
                        } else {
                            next.push((member_ds, snap_name, targets));
                        }
                    }
                    remaining = next;
                    if remaining.len() == before {
                        if remaining.len() > 1 {
                            fallback = true;
                        } else if let Some((member_ds, snap_name, _)) = remaining.first() {
                            log::info!("retention kept {}: {}", full(member_ds, snap_name), errs[0].1);
                        }
                        break;
                    }
                }
                Err(e) => {
                    if remaining.len() > 1 {
                        fallback = true;
                    } else if let Some((member_ds, snap_name, _)) = remaining.first() {
                        log::info!("retention kept {}: {e}", full(member_ds, snap_name));
                    }
                    break;
                }
            }
        }
        if fallback {
            for (member_ds, snap_name, targets) in remaining {
                match zfs.try_destroy_snapshots_atomic(&targets) {
                    Ok(errs) if errs.is_empty() => {
                        destroyed_by_member.entry(member_ds).or_default().insert(snap_name);
                        gone.extend(targets);
                    }
                    Ok(errs) => {
                        log::info!("retention kept {}: {}", full(member_ds, &snap_name), errs[0].1);
                    }
                    Err(e) => log::info!("retention kept {}: {e}", full(member_ds, &snap_name)),
                }
            }
        }
        for (member_ds, names) in destroyed_by_member {
            if let Some(children) = member_children.get_mut(member_ds) {
                for (_, csnaps) in children.iter_mut() {
                    csnaps.retain(|s| !names.contains(&s.name));
                }
            }
        }

        // Prune 0-committed-snapshot removed-partition children across all non-in-progress members.
        for m in &set.members {
            let flags = zfs.get_props(m, &["receive_resume_token", IN_PROGRESS_PROP])?;
            let in_progress = flags[1].is_some();
            member_busy.insert(m.as_str(), flags[0].is_some() || in_progress);
            if in_progress {
                continue;
            }
            let Some(children) = member_children.get_mut(m) else { continue };
            let mut surviving = Vec::with_capacity(children.len());
            for (child, csnaps) in std::mem::take(children) {
                if csnaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
                    surviving.push((child, csnaps));
                    continue;
                }
                let ckpts: Vec<String> = csnaps.iter().map(|s| full(&child, &s.name)).collect();
                if let Err(e) = destroy_ckpt_list(zfs, &ckpts) {
                    log::info!("kept empty partition {child}: destroying leftover ckpt snapshots failed: {e}");
                    surviving.push((child, csnaps));
                    continue;
                }
                if let Some(mc) = mount
                    && let Err(e) = mc.unmount(zfs, &child)
                {
                    log::info!("kept empty partition {child}: unmount failed: {e}");
                    surviving.push((child, Vec::new()));
                    continue;
                }
                match zfs.destroy(&child) {
                    Ok(()) => gone.push(child),
                    Err(e) => {
                        log::info!("kept empty partition {child}: {e}");
                        surviving.push((child, Vec::new()));
                    }
                }
            }
            *children = surviving;
        }
    } else {
        let doomed: Vec<String> = planned
            .into_iter()
            .filter_map(|n| snap_index.get(n.as_str()).copied())
            .filter(|(_, s)| !s.has_clones)
            .map(|(ds, s)| full(ds, &s.name))
            .collect();
        let failed = zfs.destroy_snapshots(&doomed)?;
        for (name, err) in &failed {
            log::info!("retention kept {name}: {err}");
        }
        let failed_set: HashSet<&str> = failed.iter().map(|(f, _)| f.as_str()).collect();
        gone.extend(doomed.into_iter().filter(|d| !failed_set.contains(d.as_str())));
    }

    let head_ds = set.head().map(|(d, _)| d.as_str());
    for m in &set.members {
        if Some(m.as_str()) == head_ds {
            continue;
        }
        let busy = match member_busy.get(m.as_str()) {
            Some(&b) => b,
            None => zfs.get_props(m, &["receive_resume_token", IN_PROGRESS_PROP])?.iter().any(Option::is_some),
        };
        if busy {
            continue;
        }
        let snaps = zfs.snapshots(m, &[])?;
        if snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
            continue;
        }
        if is_disk && member_children.get(m).is_some_and(|c| !c.is_empty()) {
            // Remaining children could not be removed above; never unmount or destroy the parent.
            continue;
        }
        let ckpts: Vec<String> = snaps.iter().map(|s| full(m, &s.name)).collect();
        if let Err(e) = destroy_ckpt_list(zfs, &ckpts) {
            log::info!("kept empty block member {m}: destroying leftover ckpt snapshots failed: {e}");
            continue;
        }
        if let Some(mc) = mount
            && let Err(e) = mc.unmount(zfs, m)
        {
            log::info!("kept empty block member {m}: unmount failed: {e}");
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
        assert_eq!(member_source("home.g0"), None);
        assert_eq!(member_source("home.g01"), None);
        assert_eq!(member_source("home.g"), None);
        assert_eq!(member_source("home.x1"), None);
        assert_eq!(member_source("_server"), None);
    }

    struct TestBlkEnv {
        _tmp: tempfile::TempDir,
        z: Fake,
        cfg: ServerConfig,
        mount: MountClient,
    }

    impl TestBlkEnv {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let z = Fake::open(tmp.path()).unwrap();
            z.create_pool("tank").unwrap();
            z.create("tank/strata", &[]).unwrap();
            z.create("tank/strata/_clones", &[]).unwrap();
            z.create("tank/strata/nas", &[]).unwrap();
            z.create("tank/strata/nas/ds", &[]).unwrap();
            z.create("tank/strata/nas/blk", &[]).unwrap();
            let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
                "pool": "tank",
                "clients": {"nas": {"publicKeys": [strata_proto::crypto::Ed25519Seed::generate().public_key().encode()]}}
            }))
            .unwrap();
            Self { _tmp: tmp, z, cfg, mount: MountClient::Direct }
        }

        fn write_part_block0(&self, source: &str, ds: &str, part: &str, geom: BlockGeometry, data: &[u8]) {
            let h = strata_blockio::hash::canonical_hash(data);
            let (fd, mut st, ip) = open_disk_part_write(
                &self.z,
                &self.mount,
                &self.cfg,
                "nas",
                source,
                ds,
                part,
                geom,
                false,
                false,
                None,
            )
            .ok()
            .unwrap();
            assert!(!ip);
            st.write_extent(0, data, &[h]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop((st, fd));
        }

        fn commit_disk_gen(&self, source: &str, ds: &str, parts: &[&str], snap: &str) -> SourceSet {
            self.z.inherit(ds, IN_PROGRESS_PROP).unwrap();
            let mut targets = Vec::with_capacity(1 + parts.len());
            targets.push(full(ds, snap));
            for p in parts {
                targets.push(full(&format!("{ds}/{p}"), snap));
            }
            self.z.snapshot(&targets, &[]).unwrap();
            let set = SourceSet::load(&self.z, "tank/strata/nas/blk", source).unwrap();
            finalize_head(&self.z, &set, true, None).unwrap();
            set
        }
    }

    #[test]
    fn locate_source_enforces_ds_blk_disjointness() {
        let env = TestBlkEnv::new();
        env.z.create("tank/strata/nas/ds/home", &[]).unwrap();
        env.z.create("tank/strata/nas/blk/vm1", &[]).unwrap();

        assert!(matches!(
            locate_source(&env.z, "tank/strata/nas/ds", "tank/strata/nas/blk", "home").unwrap(),
            LocatedSource::Dataset(_, DsType::Filesystem)
        ));
        assert!(matches!(
            locate_source(&env.z, "tank/strata/nas/ds", "tank/strata/nas/blk", "vm1").unwrap(),
            LocatedSource::Block(_)
        ));
        assert!(matches!(
            locate_source(&env.z, "tank/strata/nas/ds", "tank/strata/nas/blk", "missing").unwrap(),
            LocatedSource::None
        ));

        // Same source name in both ds/ and blk/ must report Collision.
        env.z.create("tank/strata/nas/blk/home", &[]).unwrap();
        assert!(matches!(
            locate_source(&env.z, "tank/strata/nas/ds", "tank/strata/nas/blk", "home").unwrap(),
            LocatedSource::Collision { .. }
        ));
    }

    #[test]
    fn finalize_moves_the_hold() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
        z.create_pool("p").unwrap();
        z.create("p/ds", &[]).unwrap();
        z.create("p/ds/d", &[]).unwrap();
        z.snapshot(&["p/ds/d@strata-20260101T000000Z-g1".into()], &[]).unwrap();
        finalize_head(&z, &SourceSet::load(&z, "p/ds", "d").unwrap(), false, None).unwrap();
        z.snapshot(&["p/ds/d@strata-20260101T000001Z-g2".into(), "p/ds/d@other".into()], &[]).unwrap();
        let set = SourceSet::load(&z, "p/ds", "d").unwrap();
        assert_eq!(set.snaps.len(), 2);
        finalize_head(&z, &set, false, None).unwrap();
        assert!(z.holds("p/ds/d@strata-20260101T000000Z-g1").unwrap().is_empty());
        assert_eq!(z.holds("p/ds/d@strata-20260101T000001Z-g2").unwrap(), vec![BASE_HOLD]);
        let destroyed =
            prune(&z, None, &set, false, None, Retention { keep: 1, dailies: 0 }, strata_proto::names::unix_now())
                .unwrap();
        assert_eq!(destroyed, vec!["p/ds/d@strata-20260101T000000Z-g1"]);
        assert_eq!(z.snapshots("p/ds/d", &[]).unwrap().len(), 2, "foreign snapshot untouched");
    }

    #[test]
    fn ancestry_is_same_sibling_only() {
        assert!(is_ancestor("p/ds/home.g5", 10, "p/ds/home.g5", 8));
        assert!(!is_ancestor("p/ds/home.g5", 10, "p/ds/home.g5", 10));
        assert!(!is_ancestor("p/ds/home.g5", 10, "p/ds/home", 5));
    }

    #[test]
    fn open_block_write_recovers_corrupt_in_progress() {
        let env = TestBlkEnv::new();
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };

        // 0-snapshot crash mid-init_new leaving 0-byte `hashes` with strata:in_progress set.
        env.z.create("tank/strata/nas/blk/vm1", &[]).unwrap();
        env.z.set_props("tank/strata/nas/blk/vm1", &[(IN_PROGRESS_PROP, "1")]).unwrap();
        let ds_dir = env.z.dataset_dir("tank/strata/nas/blk/vm1").unwrap();
        std::fs::write(ds_dir.join("hashes"), b"").unwrap();
        let mut opened = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        assert!(!opened.in_progress);
        let b0 = vec![0x42u8; 4096];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        opened.store.write_extent(0, &b0, &[h0]).unwrap();
        opened.store.checkpoint().unwrap();
        drop(opened);
        env.z.inherit("tank/strata/nas/blk/vm1", IN_PROGRESS_PROP).unwrap();
        env.z.snapshot(&["tank/strata/nas/blk/vm1@strata-20260101T000000Z-g1".into()], &[]).unwrap();

        // Crash on gen 2 leaving truncated `hashes` on a committed member rolls back to g1 cleanly.
        env.z.set_props("tank/strata/nas/blk/vm1", &[(IN_PROGRESS_PROP, "2")]).unwrap();
        let ds_dir = env.z.dataset_dir("tank/strata/nas/blk/vm1").unwrap();
        std::fs::write(ds_dir.join("hashes"), b"bad").unwrap();
        let mut reopened = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        assert!(!reopened.in_progress);
        assert_eq!(reopened.generation, 1);
        let mut out = Vec::new();
        assert_eq!(reopened.store.read_block(0, &mut out).unwrap(), h0);
        assert_eq!(out, b0);
    }

    #[test]
    fn ckpt_rollback_reverts_uncheckpointed_writes_on_resume() {
        let env = TestBlkEnv::new();
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b0 = vec![0xAAu8; 4096];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let b1 = vec![0xBBu8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);

        // 1. Checkpoint block 0 into @ckpt-1, write uncheckpointed block 1 (data written while
        //    hashes remain zero), then crash without committing.
        let mut opened = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        opened.store.write_extent(0, &b0, &[h0]).unwrap();
        opened.store.checkpoint().unwrap();
        take_ckpt_snapshot(&env.z, &opened.target_ds).unwrap();
        opened.store.write_extent(4096, &b1, &[h1]).unwrap();
        drop(opened);

        // @ckpt-* is invisible to SourceSet::load (never treated as user snapshot or head).
        let set = SourceSet::load(&env.z, "tank/strata/nas/blk", "vm1").unwrap();
        assert!(set.snaps.is_empty());

        // Resume rolls back to @ckpt-1: block 0 preserved, uncheckpointed block 1 reverted to zero.
        let mut resumed = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        assert!(resumed.in_progress);
        let mut out = Vec::new();
        assert_eq!(resumed.store.read_block(0, &mut out).unwrap(), h0);
        assert_eq!(out, b0);
        assert_eq!(resumed.store.read_block(1, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        assert!(out.iter().all(|&b| b == 0));

        // Second checkpoint takes @ckpt-2 and destroys @ckpt-1; explicit rollback destroys @ckpt-2
        // and the empty 0-committed-snapshot dataset.
        resumed.store.write_extent(4096, &b1, &[h1]).unwrap();
        resumed.store.checkpoint().unwrap();
        take_ckpt_snapshot(&env.z, &resumed.target_ds).unwrap();
        let names: Vec<String> =
            env.z.snapshots(&resumed.target_ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["ckpt-2"]);
        let ds = resumed.target_ds.clone();
        drop(resumed);
        rollback_block_member(&env.z, &env.mount, &ds, true).unwrap();
        assert!(!env.z.exists(&ds).unwrap());

        // 2. Crash before first checkpoint on a 0-snapshot source re-initializes cleanly.
        let mut fresh = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm2", geom, None).ok().unwrap();
        fresh.store.write_extent(0, &b0, &[h0]).unwrap();
        drop(fresh);
        let mut reinit = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm2", geom, None).ok().unwrap();
        assert!(!reinit.in_progress);
        assert_eq!(reinit.store.read_block(0, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn block_rebase_ckpt0_preserves_base_on_crash_resume() {
        let env = TestBlkEnv::new();
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b_g1 = vec![0x11u8; 4096];
        let h_g1 = strata_blockio::hash::canonical_hash(&b_g1);
        let b_g2 = vec![0x22u8; 4096];
        let h_g2 = strata_blockio::hash::canonical_hash(&b_g2);
        let b_dirty = vec![0xDDu8; 4096];
        let h_dirty = strata_blockio::hash::canonical_hash(&b_dirty);
        let b_ckpt = vec![0xCCu8; 4096];
        let h_ckpt = strata_blockio::hash::canonical_hash(&b_ckpt);

        let mut g1 = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        let ds1 = g1.target_ds.clone();
        g1.store.write_extent(0, &b_g1, &[h_g1]).unwrap();
        g1.store.checkpoint().unwrap();
        g1.store.set_writable(false).unwrap();
        drop(g1);
        env.z.inherit(&ds1, IN_PROGRESS_PROP).unwrap();
        let s1 = "strata-20260101T000000Z-g1";
        env.z.snapshot(&[full(&ds1, s1)], &[]).unwrap();

        let mut g2 = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        g2.store.write_extent(0, &b_g2, &[h_g2]).unwrap();
        g2.store.checkpoint().unwrap();
        g2.store.set_writable(false).unwrap();
        drop(g2);
        env.z.inherit(&ds1, IN_PROGRESS_PROP).unwrap();
        let s2 = "strata-20260101T000001Z-g2";
        env.z.snapshot(&[full(&ds1, s2)], &[]).unwrap();
        let set2 = SourceSet::load(&env.z, "tank/strata/nas/blk", "vm1").unwrap();
        finalize_head(&env.z, &set2, false, None).unwrap();

        // Rebase onto g1 creates vm1.g3 with @ckpt-0 before setting strata:in_progress.
        set_block_rebase(&env.z, &env.mount, &set2, s1, false).unwrap();
        let mut rb = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        let ds3 = rb.target_ds.clone();
        assert_eq!(ds3, "tank/strata/nas/blk/vm1.g3");
        assert!(rb.rebase_pending && !rb.in_progress);
        assert_eq!(
            env.z.snapshots(&ds3, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["ckpt-0"]
        );

        // Crash after uncheckpointed write before @ckpt-1 rolls back to @ckpt-0 with in_progress=false.
        rb.store.write_extent(0, &b_dirty, &[h_dirty]).unwrap();
        drop(rb);

        let mut out = Vec::new();
        let mut resumed0 = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        assert_eq!(resumed0.target_ds, ds3);
        assert!(resumed0.rebase_pending);
        assert!(!resumed0.in_progress, "@ckpt-0 baseline must not report in_progress=true");
        assert_eq!(resumed0.store.read_block(0, &mut out).unwrap(), h_g1);
        assert_eq!(out, b_g1);

        // After @ckpt-1, crash-resume reports in_progress=true and preserves @ckpt-1 data.
        resumed0.store.write_extent(4096, &b_ckpt, &[h_ckpt]).unwrap();
        resumed0.store.checkpoint().unwrap();
        take_ckpt_snapshot(&env.z, &ds3).unwrap();
        resumed0.store.write_extent(0, &b_dirty, &[h_dirty]).unwrap();
        drop(resumed0);

        let mut resumed1 = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        assert_eq!(resumed1.target_ds, ds3);
        assert!(resumed1.rebase_pending && resumed1.in_progress);
        assert_eq!(resumed1.store.read_block(0, &mut out).unwrap(), h_g1);
        assert_eq!(resumed1.store.read_block(1, &mut out).unwrap(), h_ckpt);
        drop(resumed1);

        rollback_block_member(&env.z, &env.mount, &ds3, true).unwrap();
        assert!(!env.z.exists(&ds3).unwrap());
    }

    #[test]
    fn open_block_write_cleans_gen1_uncommitted_and_stale_ckpt() {
        let env = TestBlkEnv::new();
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b0 = vec![0xAAu8; 4096];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let b1 = vec![0xBBu8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);
        let mut out = Vec::new();

        // 1. Gen-1 crash between inherit(strata:in_progress) and snapshot leaves dataset + @ckpt-1.
        let mut g1 = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        let ds = g1.target_ds.clone();
        g1.store.write_extent(0, &b0, &[h0]).unwrap();
        g1.store.checkpoint().unwrap();
        take_ckpt_snapshot(&env.z, &ds).unwrap();
        drop(g1);
        env.z.inherit(&ds, IN_PROGRESS_PROP).unwrap();

        let mut clean = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        assert!(!clean.in_progress);
        assert!(env.z.snapshots(&ds, &[]).unwrap().is_empty());
        assert_eq!(clean.store.read_block(0, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        assert!(out.iter().all(|&b| b == 0));

        // Commit gen 1 with block 0.
        clean.store.write_extent(0, &b0, &[h0]).unwrap();
        clean.store.checkpoint().unwrap();
        drop(clean);
        env.z.inherit(&ds, IN_PROGRESS_PROP).unwrap();
        env.z.snapshot(&[full(&ds, "strata-20260101T000000Z-g1")], &[]).unwrap();

        // 2. Existing-head crash after @ckpt-1 + inherit before g2 snapshot rolls back to g1.
        let mut g2 = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        g2.store.write_extent(4096, &b1, &[h1]).unwrap();
        g2.store.checkpoint().unwrap();
        take_ckpt_snapshot(&env.z, &ds).unwrap();
        drop(g2);
        env.z.inherit(&ds, IN_PROGRESS_PROP).unwrap();

        let mut g2_retry = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        assert!(!g2_retry.in_progress);
        assert_eq!(g2_retry.store.read_block(0, &mut out).unwrap(), h0);
        assert_eq!(g2_retry.store.read_block(1, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        let names: Vec<String> = env.z.snapshots(&ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["strata-20260101T000000Z-g1"]);

        // 3. Existing-head crash after g2 snapshot before destroying older @ckpt-1 prunes @ckpt-1.
        g2_retry.store.write_extent(4096, &b1, &[h1]).unwrap();
        g2_retry.store.checkpoint().unwrap();
        take_ckpt_snapshot(&env.z, &ds).unwrap();
        drop(g2_retry);
        env.z.inherit(&ds, IN_PROGRESS_PROP).unwrap();
        env.z.snapshot(&[full(&ds, "strata-20260101T000001Z-g2")], &[]).unwrap();

        let mut g3 = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vm1", geom, None).ok().unwrap();
        assert_eq!(g3.generation, 2);
        assert_eq!(g3.store.read_block(1, &mut out).unwrap(), h1);
        let names: Vec<String> = env.z.snapshots(&ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["strata-20260101T000000Z-g1", "strata-20260101T000001Z-g2"]);
    }

    #[test]
    fn check_block_head_reports_head_rebase_and_in_progress_read_only() {
        let env = TestBlkEnv::new();
        env.z.create("tank/strata/nas/blk/vm1", &[]).unwrap();
        let s1 = "strata-20260101T000000Z-g1";
        let s2 = "strata-20260101T000001Z-g2";
        env.z.snapshot(&[full("tank/strata/nas/blk/vm1", s1)], &[]).unwrap();
        env.z.snapshot(&[full("tank/strata/nas/blk/vm1", s2)], &[]).unwrap();

        let set = SourceSet::load(&env.z, "tank/strata/nas/blk", "vm1").unwrap();
        let info = check_block_head_of(&env.z, "tank/strata/nas/blk", &set).unwrap();
        assert_eq!((info.server_gen, info.head.as_deref(), info.in_progress), (2, Some(s2), false));

        // Active pending rebase onto s1 reports s1 without mutating properties.
        let marker = format!("2 {}", full("tank/strata/nas/blk/vm1", s1));
        env.z.set_props("tank/strata/nas/blk", &[("strata:rebase:vm1", marker.as_str())]).unwrap();
        let info = check_block_head_of(&env.z, "tank/strata/nas/blk", &set).unwrap();
        assert_eq!((info.server_gen, info.head.as_deref(), info.in_progress), (2, Some(s1), false));
        assert_eq!(
            env.z.get_prop("tank/strata/nas/blk", "strata:rebase:vm1").unwrap().as_deref(),
            Some(marker.as_str())
        );

        // Pending rebase whose target snapshot vanished fails closed with head=None.
        let missing = "2 tank/strata/nas/blk/vm1@strata-20260101T000000Z-g99";
        env.z.set_props("tank/strata/nas/blk", &[("strata:rebase:vm1", missing)]).unwrap();
        let info = check_block_head_of(&env.z, "tank/strata/nas/blk", &set).unwrap();
        assert_eq!((info.server_gen, info.head, info.in_progress), (2, None, false));

        // Stale rebase marker (recorded_gen < current gen) reports active head and stays untouched.
        let stale = format!("1 {}", full("tank/strata/nas/blk/vm1", s1));
        env.z.set_props("tank/strata/nas/blk", &[("strata:rebase:vm1", stale.as_str())]).unwrap();
        let info = check_block_head_of(&env.z, "tank/strata/nas/blk", &set).unwrap();
        assert_eq!((info.server_gen, info.head.as_deref(), info.in_progress), (2, Some(s2), false));
        assert_eq!(
            env.z.get_prop("tank/strata/nas/blk", "strata:rebase:vm1").unwrap().as_deref(),
            Some(stale.as_str())
        );

        // strata:in_progress on any member sets in_progress=true.
        env.z.set_props("tank/strata/nas/blk/vm1", &[(IN_PROGRESS_PROP, "3")]).unwrap();
        let info = check_block_head_of(&env.z, "tank/strata/nas/blk", &set).unwrap();
        assert!(info.in_progress);
    }

    #[test]
    fn disk_commit_holds_prune_clone_protection_and_unmount_ebusy() {
        let env = TestBlkEnv::new();
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };

        // Layout validation, MAX_DISK_PARTITIONS, and SNAP_MAX enforcement.
        assert!(parse_and_validate_layout(br#"{"partitions":[]}"#).is_err());
        assert!(parse_and_validate_layout(br#"{"partitions":[{"partName":"p1"},{"partName":"p1"}]}"#).is_err());
        assert!(parse_and_validate_layout(br#"{"partitions":[{"partName":"_bad"}]}"#).is_err());
        assert!(parse_and_validate_layout(&[0xFF, 0xFE]).is_err());
        let too_many_parts: Vec<serde_json::Value> =
            (0..=MAX_DISK_PARTITIONS).map(|i| serde_json::json!({"partName": format!("p{i}")})).collect();
        let too_many_json = serde_json::to_vec(&serde_json::json!({"partitions": too_many_parts})).unwrap();
        assert!(parse_and_validate_layout(&too_many_json).is_err());
        assert!(check_part_ds_len(&format!("tank/{}", "a".repeat(240))).is_err());

        assert!(
            parse_and_validate_layout(br#"{"partitions":[{"partName":"p1_cbtstore","role":"strataCbtStore"}]}"#)
                .is_err()
        );
        let with_store = parse_and_validate_layout(
            br#"{"partitions":[{"partName":"p1_esp","role":"esp"},{"partName":"p2_cbtstore","role":"strataCbtStore"}]}"#,
        )
        .unwrap();
        assert_eq!(with_store.len(), 1);
        assert!(with_store.contains("p1_esp"));
        assert!(!with_store.contains("p2_cbtstore"));
        assert!(
            parse_and_validate_layout(
                br#"{"partitions":[{"partName":"p1","role":"esp"},{"partName":"p1","role":"strataCbtStore"}]}"#
            )
            .is_err()
        );

        // Gen 1: p1_esp + p2_os committed atomically.
        let layout1 = br#"{"partitions":[{"partName":"p1_esp"},{"partName":"p2_os"}]}"#;
        assert_eq!(parse_and_validate_layout(layout1).unwrap().len(), 2);
        let d1 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        write_layout_atomic(d1.dir_fd.as_fd(), layout1).unwrap();
        assert!(matches!(
            locate_source(&env.z, "tank/strata/nas/ds", "tank/strata/nas/blk", "sysdisk").unwrap(),
            LocatedSource::Disk(_)
        ));
        env.write_part_block0("sysdisk", &d1.target_ds, "p1_esp", geom, &vec![0x11u8; 4096]);
        env.write_part_block0("sysdisk", &d1.target_ds, "p2_os", geom, &vec![0x22u8; 4096]);

        // Fake::unmount must return EBUSY while any descendant partition is still mounted.
        let p1_ds = format!("{}/p1_esp", d1.target_ds);
        let p2_ds = format!("{}/p2_os", d1.target_ds);
        assert!(matches!(env.z.unmount(&d1.target_ds), Err(ZfsError::Busy(_))));
        env.z.unmount(&p1_ds).unwrap();
        assert!(matches!(env.z.unmount(&d1.target_ds), Err(ZfsError::Busy(_))));
        env.z.unmount(&p2_ds).unwrap();
        env.z.unmount(&d1.target_ds).unwrap();

        set_layout_readonly(d1.dir_fd.as_fd()).unwrap();
        let parent_ds = d1.target_ds.clone();
        drop(d1);
        let s1 = "strata-20260101T000000Z-g1";
        env.commit_disk_gen("sysdisk", &parent_ds, &["p1_esp", "p2_os"], s1);
        assert_eq!(env.z.holds(&full(&parent_ds, s1)).unwrap(), vec![BASE_HOLD]);
        assert_eq!(env.z.holds(&full(&p1_ds, s1)).unwrap(), vec![BASE_HOLD]);
        assert_eq!(env.z.holds(&full(&p2_ds, s1)).unwrap(), vec![BASE_HOLD]);

        // Gen 2: remove p2_os from layout; only parent + p1_esp are snapshotted at g2.
        let layout2 = br#"{"partitions":[{"partName":"p1_esp"}]}"#;
        let d2 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        write_layout_atomic(d2.dir_fd.as_fd(), layout2).unwrap();
        env.write_part_block0("sysdisk", &d2.target_ds, "p1_esp", geom, &vec![0x33u8; 4096]);
        set_layout_readonly(d2.dir_fd.as_fd()).unwrap();
        drop(d2);
        let s2 = "strata-20260101T000001Z-g2";
        let set2 = env.commit_disk_gen("sysdisk", &parent_ds, &["p1_esp"], s2);

        // BASE_HOLD moved to g2 on parent + p1_esp and released on g1 across parent + p1_esp + removed p2_os.
        assert_eq!(env.z.holds(&full(&parent_ds, s2)).unwrap(), vec![BASE_HOLD]);
        assert_eq!(env.z.holds(&full(&p1_ds, s2)).unwrap(), vec![BASE_HOLD]);
        assert!(env.z.holds(&full(&parent_ds, s1)).unwrap().is_empty());
        assert!(env.z.holds(&full(&p1_ds, s1)).unwrap().is_empty());
        assert!(env.z.holds(&full(&p2_ds, s1)).unwrap().is_empty());

        // Active RO clone on p2_os@g1 blocks atomic destruction and pruning of ALL g1 snapshots.
        let ro =
            RoClone::create(&env.z, &env.mount, &env.cfg.clones_root(), CloneOwner::Zfsd, &full(&p2_ds, s1)).unwrap();
        let errs =
            env.z.try_destroy_snapshots_atomic(&[full(&parent_ds, s1), full(&p1_ds, s1), full(&p2_ds, s1)]).unwrap();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].0, full(&p2_ds, s1));
        assert!(matches!(errs[0].1, ZfsError::Exists(_)));
        assert!(env.z.snapshots(&parent_ds, &[]).unwrap().iter().any(|s| s.name == s1));
        assert!(env.z.snapshots(&p1_ds, &[]).unwrap().iter().any(|s| s.name == s1));
        assert!(env.z.snapshots(&p2_ds, &[]).unwrap().iter().any(|s| s.name == s1));
        let gone_blocked = prune(
            &env.z,
            Some(&env.mount),
            &set2,
            true,
            None,
            Retention { keep: 1, dailies: 0 },
            strata_proto::names::unix_now(),
        )
        .unwrap();
        assert!(gone_blocked.is_empty(), "cloned child must keep entire g1 generation alive: {gone_blocked:?}");

        // Closing the clone lets prune destroy g1 atomically AND unmount + destroy removed 0-snap p2_os.
        ro.close(&env.z, &env.mount);
        let gone = prune(
            &env.z,
            Some(&env.mount),
            &set2,
            true,
            None,
            Retention { keep: 1, dailies: 0 },
            strata_proto::names::unix_now(),
        )
        .unwrap();
        assert!(gone.contains(&full(&parent_ds, s1)));
        assert!(gone.contains(&full(&p1_ds, s1)));
        assert!(gone.contains(&full(&p2_ds, s1)));
        assert!(gone.contains(&p2_ds), "0-snapshot removed partition must be destroyed: {gone:?}");
        assert!(!env.z.exists(&p2_ds).unwrap());
        assert!(env.z.exists(&p1_ds).unwrap());
    }

    #[test]
    fn disk_crash_resume_rebase_sibling_and_admin_forget() {
        let env = TestBlkEnv::new();
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b_g1_p1 = vec![0x10u8; 4096];
        let h_g1_p1 = strata_blockio::hash::canonical_hash(&b_g1_p1);
        let b_g1_p2 = vec![0x20u8; 4096];
        let h_g1_p2 = strata_blockio::hash::canonical_hash(&b_g1_p2);
        let b_ckpt = vec![0xAAu8; 4096];
        let h_ckpt = strata_blockio::hash::canonical_hash(&b_ckpt);
        let b_dirty = vec![0xBBu8; 4096];
        let h_dirty = strata_blockio::hash::canonical_hash(&b_dirty);
        let layout = br#"{"partitions":[{"partName":"p1_esp"},{"partName":"p2_os"}]}"#;

        // Commit gen 1 on sysdisk with p1_esp + p2_os.
        let d1 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        let ds1 = d1.target_ds.clone();
        write_layout_atomic(d1.dir_fd.as_fd(), layout).unwrap();
        env.write_part_block0("sysdisk", &ds1, "p1_esp", geom, &b_g1_p1);
        env.write_part_block0("sysdisk", &ds1, "p2_os", geom, &b_g1_p2);
        set_layout_readonly(d1.dir_fd.as_fd()).unwrap();
        drop(d1);
        let s1 = "strata-20260101T000000Z-g1";
        env.commit_disk_gen("sysdisk", &ds1, &["p1_esp", "p2_os"], s1);

        // Simulate mid-gen-2 crash across 3 children:
        // - p1_esp: checkpointed @ckpt-1 with b_ckpt at block 0, then uncheckpointed b_dirty at block 1.
        // - p2_os: modified without checkpoint (must roll back to committed @g1).
        // - p3_tmp: newly created 0-snapshot child (must be destroyed on resume).
        let d2 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        let (p1_fd, mut p1, _) = open_disk_part_write(
            &env.z, &env.mount, &env.cfg, "nas", "sysdisk", &ds1, "p1_esp", geom, false, false, None,
        )
        .ok()
        .unwrap();
        p1.write_extent(0, &b_ckpt, &[h_ckpt]).unwrap();
        p1.checkpoint().unwrap();
        take_ckpt_snapshot(&env.z, &format!("{ds1}/p1_esp")).unwrap();
        p1.write_extent(4096, &b_dirty, &[h_dirty]).unwrap();
        drop((p1, p1_fd));

        let (p2_fd, mut p2, _) = open_disk_part_write(
            &env.z, &env.mount, &env.cfg, "nas", "sysdisk", &ds1, "p2_os", geom, false, false, None,
        )
        .ok()
        .unwrap();
        p2.write_extent(0, &b_dirty, &[h_dirty]).unwrap();
        drop((p2, p2_fd));

        let (p3_fd, mut p3, _) = open_disk_part_write(
            &env.z, &env.mount, &env.cfg, "nas", "sysdisk", &ds1, "p3_tmp", geom, false, false, None,
        )
        .ok()
        .unwrap();
        p3.write_extent(0, &b_dirty, &[h_dirty]).unwrap();
        drop((p3, p3_fd));
        drop(d2);

        // Resume recovers all 3 children cleanly without EBUSY.
        let resumed = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        assert!(resumed.in_progress);
        assert!(resumed.resumed_in_progress);
        assert!(!env.z.exists(&format!("{ds1}/p3_tmp")).unwrap(), "0-snap orphan child must be destroyed");
        let mut out = Vec::new();
        let (p1_fd, mut p1, p1_ip) = open_disk_part_write(
            &env.z,
            &env.mount,
            &env.cfg,
            "nas",
            "sysdisk",
            &ds1,
            "p1_esp",
            geom,
            resumed.resumed_in_progress,
            resumed.rebase_pending,
            None,
        )
        .ok()
        .unwrap();
        assert!(p1_ip);
        assert_eq!(p1.read_block(0, &mut out).unwrap(), h_ckpt);
        assert_eq!(p1.read_block(1, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        drop((p1, p1_fd));

        let (p2_fd, mut p2, p2_ip) = open_disk_part_write(
            &env.z,
            &env.mount,
            &env.cfg,
            "nas",
            "sysdisk",
            &ds1,
            "p2_os",
            geom,
            resumed.resumed_in_progress,
            resumed.rebase_pending,
            None,
        )
        .ok()
        .unwrap();
        assert!(!p2_ip);
        assert_eq!(p2.read_block(0, &mut out).unwrap(), h_g1_p2);
        drop((p2, p2_fd));
        drop(resumed);

        // Explicit discard/abort rolls back all children (destroying @ckpt-1) + parent cleanly.
        rollback_disk_member(&env.z, &env.mount, &ds1, true).unwrap();
        assert!(env.z.get_prop(&ds1, IN_PROGRESS_PROP).unwrap().is_none());
        assert_eq!(env.z.snapshots(&format!("{ds1}/p1_esp"), &[]).unwrap().len(), 1);

        // Commit gen 2 with mutated p1_esp so rebase onto @g1 creates independent sibling sysdisk.g3.
        let d2b = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        env.write_part_block0("sysdisk", &ds1, "p1_esp", geom, &b_dirty);
        drop(d2b);
        let s2 = "strata-20260101T000001Z-g2";
        let set2 = env.commit_disk_gen("sysdisk", &ds1, &["p1_esp", "p2_os"], s2);

        set_block_rebase(&env.z, &env.mount, &set2, s1, true).unwrap();
        let rb = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        assert!(rb.rebase_pending);
        assert!(!rb.in_progress);
        assert_eq!(rb.target_ds, "tank/strata/nas/blk/sysdisk.g3");
        assert_eq!(env.z.get_prop(&rb.target_ds, KIND_PROP).unwrap().as_deref(), Some(KIND_DISK));
        assert_eq!(read_layout_at(rb.dir_fd.as_fd()).unwrap(), layout);
        let (p1_fd, mut p1, p1_ip) = open_disk_part_write(
            &env.z,
            &env.mount,
            &env.cfg,
            "nas",
            "sysdisk",
            &rb.target_ds,
            "p1_esp",
            geom,
            false,
            rb.rebase_pending,
            None,
        )
        .ok()
        .unwrap();
        assert!(!p1_ip, "@ckpt-0 baseline must not report in_progress=true");
        assert_eq!(p1.read_block(0, &mut out).unwrap(), h_g1_p1, "rebased sibling must copy g1 bytes");
        p1.checkpoint().unwrap();
        p1.set_writable(false).unwrap();
        drop((p1, p1_fd));
        let (p2_fd, mut p2, p2_ip) = open_disk_part_write(
            &env.z,
            &env.mount,
            &env.cfg,
            "nas",
            "sysdisk",
            &rb.target_ds,
            "p2_os",
            geom,
            false,
            rb.rebase_pending,
            None,
        )
        .ok()
        .unwrap();
        assert!(!p2_ip);
        assert_eq!(p2.read_block(0, &mut out).unwrap(), h_g1_p2);
        p2.checkpoint().unwrap();
        p2.set_writable(false).unwrap();
        drop((p2, p2_fd));
        set_layout_readonly(rb.dir_fd.as_fd()).unwrap();
        let ds3 = rb.target_ds.clone();
        drop(rb);
        let s3 = "strata-20260101T000002Z-g3";
        env.z.inherit(&ds3, IN_PROGRESS_PROP).unwrap();
        env.z
            .snapshot(&[full(&ds3, s3), full(&format!("{ds3}/p1_esp"), s3), full(&format!("{ds3}/p2_os"), s3)], &[])
            .unwrap();
        let ckpt0 = ckpt_snapshot_name(0);
        assert!(
            env.z
                .destroy_snapshots(&[
                    full(&ds3, &ckpt0),
                    full(&format!("{ds3}/p1_esp"), &ckpt0),
                    full(&format!("{ds3}/p2_os"), &ckpt0),
                ])
                .unwrap()
                .is_empty()
        );
        let set3 = SourceSet::load(&env.z, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_block_rebase_of(&env.z, &set3).unwrap();
        let mc = load_member_children(&env.z, &set3).unwrap();
        finalize_head(&env.z, &set3, true, Some(&mc)).unwrap();
        let gone = prune(
            &env.z,
            Some(&env.mount),
            &set3,
            true,
            Some(mc),
            Retention { keep: 1, dailies: 0 },
            strata_proto::names::unix_now(),
        )
        .unwrap();
        assert!(gone.contains(&ds1), "abandoned older disk sibling must be destroyed after children: {gone:?}");
        assert!(!env.z.exists(&ds1).unwrap());
        assert!(env.z.exists(&ds3).unwrap());

        // admin::forget must unmount children before parent, release BASE_HOLD everywhere, and destroy all.
        env.z.mount(&ds3).unwrap();
        env.z.mount(&format!("{ds3}/p1_esp")).unwrap();
        env.z.mount(&format!("{ds3}/p2_os")).unwrap();
        crate::admin::forget(&env.cfg, &env.z, "nas/sysdisk", true).unwrap();
        assert!(!env.z.exists(&ds3).unwrap());
    }

    #[test]
    fn disk_rebase_mid_session_crash_preserves_ckpt0_baseline_partition() {
        let env = TestBlkEnv::new();
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b_g1_p1 = vec![0x11u8; 4096];
        let b_g1_p2 = vec![0x22u8; 4096];
        let h_g1_p2 = strata_blockio::hash::canonical_hash(&b_g1_p2);
        let b_g2 = vec![0x33u8; 4096];
        let b_ckpt = vec![0xAAu8; 4096];
        let h_ckpt = strata_blockio::hash::canonical_hash(&b_ckpt);
        let b_dirty = vec![0xBBu8; 4096];
        let h_dirty = strata_blockio::hash::canonical_hash(&b_dirty);
        let layout = br#"{"partitions":[{"partName":"p1_esp"},{"partName":"p2_os"}]}"#;

        // Commit gen 1 and gen 2 on sysdisk.
        let d1 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        let ds1 = d1.target_ds.clone();
        write_layout_atomic(d1.dir_fd.as_fd(), layout).unwrap();
        env.write_part_block0("sysdisk", &ds1, "p1_esp", geom, &b_g1_p1);
        env.write_part_block0("sysdisk", &ds1, "p2_os", geom, &b_g1_p2);
        drop(d1);
        let s1 = "strata-20260101T000000Z-g1";
        env.commit_disk_gen("sysdisk", &ds1, &["p1_esp", "p2_os"], s1);

        let d2 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        env.write_part_block0("sysdisk", &ds1, "p1_esp", geom, &b_g2);
        drop(d2);
        let s2 = "strata-20260101T000001Z-g2";
        let set2 = env.commit_disk_gen("sysdisk", &ds1, &["p1_esp", "p2_os"], s2);

        // Rebase onto g1: creates sysdisk.g3 with @ckpt-0 on parent, p1_esp, and p2_os.
        set_block_rebase(&env.z, &env.mount, &set2, s1, true).unwrap();
        let rb = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        let ds3 = rb.target_ds.clone();
        assert_eq!(ds3, "tank/strata/nas/blk/sysdisk.g3");
        assert!(!rb.in_progress);
        assert_eq!(
            env.z.snapshots(&ds3, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["ckpt-0"]
        );

        // Partition 1 reaches @ckpt-1 (then uncheckpointed dirty block 1); partition 2 stays at @ckpt-0
        // (with an uncheckpointed write that must roll back to the copied g1 base bytes, not destroy p2_os).
        let (p1_fd, mut p1, p1_ip) = open_disk_part_write(
            &env.z,
            &env.mount,
            &env.cfg,
            "nas",
            "sysdisk",
            &ds3,
            "p1_esp",
            geom,
            rb.resumed_in_progress,
            rb.rebase_pending,
            None,
        )
        .ok()
        .unwrap();
        assert!(!p1_ip);
        p1.write_extent(0, &b_ckpt, &[h_ckpt]).unwrap();
        p1.checkpoint().unwrap();
        take_ckpt_snapshot(&env.z, &format!("{ds3}/p1_esp")).unwrap();
        p1.write_extent(4096, &b_dirty, &[h_dirty]).unwrap();
        drop((p1, p1_fd));

        let (p2_fd, mut p2, p2_ip) = open_disk_part_write(
            &env.z,
            &env.mount,
            &env.cfg,
            "nas",
            "sysdisk",
            &ds3,
            "p2_os",
            geom,
            rb.resumed_in_progress,
            rb.rebase_pending,
            None,
        )
        .ok()
        .unwrap();
        assert!(!p2_ip);
        p2.write_extent(0, &b_dirty, &[h_dirty]).unwrap();
        drop((p2, p2_fd));
        drop(rb);

        // Reconnect after mid-rebase crash: p1 resumes from @ckpt-1 (in_progress=true), while
        // p2 preserves its copied g1 base bytes from @ckpt-0 (in_progress=false).
        let resumed = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "sysdisk", None).ok().unwrap();
        assert_eq!(resumed.target_ds, ds3);
        assert!(resumed.rebase_pending);
        assert!(resumed.in_progress);
        assert!(resumed.resumed_in_progress);

        let mut out = Vec::new();
        let (p1_fd, mut p1, p1_ip) = open_disk_part_write(
            &env.z,
            &env.mount,
            &env.cfg,
            "nas",
            "sysdisk",
            &ds3,
            "p1_esp",
            geom,
            resumed.resumed_in_progress,
            resumed.rebase_pending,
            None,
        )
        .ok()
        .unwrap();
        assert!(p1_ip);
        assert_eq!(p1.read_block(0, &mut out).unwrap(), h_ckpt);
        assert_eq!(p1.read_block(1, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        drop((p1, p1_fd));

        let (p2_fd, mut p2, p2_ip) = open_disk_part_write(
            &env.z,
            &env.mount,
            &env.cfg,
            "nas",
            "sysdisk",
            &ds3,
            "p2_os",
            geom,
            resumed.resumed_in_progress,
            resumed.rebase_pending,
            None,
        )
        .ok()
        .unwrap();
        assert!(!p2_ip, "partition with only @ckpt-0 must report in_progress=false");
        assert_eq!(p2.read_block(0, &mut out).unwrap(), h_g1_p2, "copied g1 base bytes must survive mid-rebase crash");
        assert_eq!(out, b_g1_p2);
        drop((p2, p2_fd));

        // Corrupting a rebased uncommitted partition must fail closed with Internal instead of
        // silently recreating an empty all-zero dataset.
        let p2_dir = env.z.dataset_dir(&format!("{ds3}/p2_os")).unwrap();
        std::fs::write(p2_dir.join("hashes"), b"corrupt").unwrap();
        assert!(matches!(
            open_disk_part_write(
                &env.z,
                &env.mount,
                &env.cfg,
                "nas",
                "sysdisk",
                &ds3,
                "p2_os",
                geom,
                resumed.resumed_in_progress,
                resumed.rebase_pending,
                None,
            ),
            Err(BlockOpenError::Internal(_))
        ));
        drop(resumed);

        // Explicit abort strips @ckpt-0 and @ckpt-1 and destroys the uncommitted rebase sibling.
        rollback_disk_member(&env.z, &env.mount, &ds3, true).unwrap();
        assert!(!env.z.exists(&ds3).unwrap());
    }

    #[test]
    fn crash_between_inherit_and_snapshot_rolls_back_1part_disk_and_ckptless_block() {
        let env = TestBlkEnv::new();
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b0 = vec![0x41u8; 4096];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let b1 = vec![0x42u8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);
        let mut out = Vec::new();

        // 1. Checkpoint-less Block source: commit g1, write g2 without mid-stream checkpoints,
        //    take pre-inherit tip @ckpt-*, clear IN_PROGRESS_PROP, then crash before snapshot.
        let mut b_g1 = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vol1", geom, None).ok().unwrap();
        let blk_ds = b_g1.target_ds.clone();
        b_g1.store.write_extent(0, &b0, &[h0]).unwrap();
        b_g1.store.checkpoint().unwrap();
        b_g1.store.set_writable(false).unwrap();
        drop(b_g1);
        let c1 = take_ckpt_snapshot(&env.z, &blk_ds).unwrap();
        env.z.inherit(&blk_ds, IN_PROGRESS_PROP).unwrap();
        env.z.snapshot(&[full(&blk_ds, "strata-20260101T000000Z-g1")], &[]).unwrap();
        assert!(env.z.destroy_snapshots(&[c1]).unwrap().is_empty());

        let mut b_g2 = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vol1", geom, None).ok().unwrap();
        b_g2.store.write_extent(4096, &b1, &[h1]).unwrap();
        b_g2.store.checkpoint().unwrap();
        b_g2.store.set_writable(false).unwrap();
        drop(b_g2);
        take_ckpt_snapshot(&env.z, &blk_ds).unwrap();
        env.z.inherit(&blk_ds, IN_PROGRESS_PROP).unwrap();

        let mut b_reopen = open_block_write(&env.z, &env.mount, &env.cfg, "nas", "vol1", geom, None).ok().unwrap();
        assert!(!b_reopen.in_progress);
        assert_eq!(b_reopen.generation, 1);
        assert_eq!(b_reopen.store.read_block(0, &mut out).unwrap(), h0);
        assert_eq!(b_reopen.store.read_block(1, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        assert_eq!(
            env.z.snapshots(&blk_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["strata-20260101T000000Z-g1"]
        );
        drop(b_reopen);

        // 2. 1-partition Disk source: commit g1, mutate the lone partition in g2 without any
        //    mid-stream checkpoint, take pre-inherit @ckpt-* on partition + parent, clear
        //    IN_PROGRESS_PROP, then crash before atomic snapshot.
        let layout = br#"{"partitions":[{"partName":"p1_os"}]}"#;
        let d1 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "disk1", None).ok().unwrap();
        let disk_ds = d1.target_ds.clone();
        let part_ds = format!("{disk_ds}/p1_os");
        write_layout_atomic(d1.dir_fd.as_fd(), layout).unwrap();
        env.write_part_block0("disk1", &disk_ds, "p1_os", geom, &b0);
        drop(d1);
        let pc = take_ckpt_snapshot(&env.z, &part_ds).unwrap();
        let dc = take_ckpt_snapshot(&env.z, &disk_ds).unwrap();
        env.z.inherit(&disk_ds, IN_PROGRESS_PROP).unwrap();
        let s1 = "strata-20260101T000000Z-g1";
        env.z.snapshot(&[full(&disk_ds, s1), full(&part_ds, s1)], &[]).unwrap();
        assert!(env.z.destroy_snapshots(&[pc, dc]).unwrap().is_empty());

        let d2 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "disk1", None).ok().unwrap();
        write_layout_atomic(d2.dir_fd.as_fd(), layout).unwrap();
        env.write_part_block0("disk1", &disk_ds, "p1_os", geom, &b1);
        drop(d2);
        take_ckpt_snapshot(&env.z, &part_ds).unwrap();
        take_ckpt_snapshot(&env.z, &disk_ds).unwrap();
        env.z.inherit(&disk_ds, IN_PROGRESS_PROP).unwrap();

        let d_reopen = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "disk1", None).ok().unwrap();
        assert!(!d_reopen.in_progress);
        assert_eq!(d_reopen.generation, 1);
        assert_eq!(
            env.z.snapshots(&disk_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec![s1]
        );
        assert_eq!(
            env.z.snapshots(&part_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec![s1]
        );
        let (pfd, mut pst, p_ip) = open_disk_part_write(
            &env.z, &env.mount, &env.cfg, "nas", "disk1", &disk_ds, "p1_os", geom, false, false, None,
        )
        .ok()
        .unwrap();
        assert!(!p_ip);
        assert_eq!(pst.read_block(0, &mut out).unwrap(), h0, "uncommitted g2 write must roll back to g1");
        assert_eq!(out, b0);
        drop((pst, pfd, d_reopen));
    }

    #[test]
    fn finalize_head_batches_holds_releases_and_skips_healthy_head() {
        use std::sync::Mutex;
        use std::sync::atomic::AtomicBool;
        use strata_zfs::{WrappedZfs, ZfsWrap};

        struct SpyHoldZfs {
            inner: Fake,
            events: Mutex<Vec<String>>,
            hold_batches: Mutex<Vec<(Vec<String>, String)>>,
            release_batches: Mutex<Vec<(Vec<String>, String)>>,
            single_calls: Mutex<Vec<String>>,
            fail_release_once: AtomicBool,
        }

        impl ZfsWrap for SpyHoldZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }

            fn hold(&self, snap: &str, tag: &str) -> strata_zfs::Result<()> {
                self.single_calls.lock().unwrap().push(format!("hold:{snap}:{tag}"));
                self.inner.hold(snap, tag)
            }

            fn hold_many(&self, snaps: &[String], tag: &str) -> strata_zfs::Result<()> {
                self.events.lock().unwrap().push("hold_many".into());
                self.hold_batches.lock().unwrap().push((snaps.to_vec(), tag.to_string()));
                self.inner.hold_many(snaps, tag)
            }

            fn release(&self, snap: &str, tag: &str) -> strata_zfs::Result<()> {
                self.single_calls.lock().unwrap().push(format!("release:{snap}:{tag}"));
                self.inner.release(snap, tag)
            }

            fn release_many(&self, snaps: &[String], tag: &str) -> strata_zfs::Result<()> {
                self.events.lock().unwrap().push("release_many".into());
                self.release_batches.lock().unwrap().push((snaps.to_vec(), tag.to_string()));
                for snap in snaps {
                    if !self.inner.holds(snap)?.iter().any(|h| h == tag) {
                        return Err(ZfsError::Failed(format!("{snap}: simulated ESRCH for missing tag {tag}")));
                    }
                }
                if self.fail_release_once.swap(false, Ordering::AcqRel) {
                    return Err(ZfsError::Failed("simulated crash before release_many".into()));
                }
                self.inner.release_many(snaps, tag)
            }
        }

        let env = TestBlkEnv::new();
        let disk = "tank/strata/nas/blk/sysdisk";
        let p1 = "tank/strata/nas/blk/sysdisk/p1";
        let p2 = "tank/strata/nas/blk/sysdisk/p2";
        env.z.create(disk, &[(KIND_PROP, KIND_DISK)]).unwrap();
        env.z.create(p1, &[]).unwrap();
        env.z.create(p2, &[]).unwrap();

        let s1 = "strata-20260101T000000Z-g1";
        let s2 = "strata-20260101T000001Z-g2";
        let s3 = "strata-20260101T000002Z-g3";
        for s in [s1, s2, s3] {
            env.z.snapshot(&[full(disk, s), full(p1, s), full(p2, s)], &[]).unwrap();
        }
        // Older snapshot carries only a foreign hold; previous head carries BASE_HOLD.
        for ds in [disk, p1, p2] {
            env.z.hold(&full(ds, s1), "other").unwrap();
            env.z.hold(&full(ds, s2), BASE_HOLD).unwrap();
        }

        let z = WrappedZfs(SpyHoldZfs {
            inner: env.z.clone(),
            events: Mutex::new(Vec::new()),
            hold_batches: Mutex::new(Vec::new()),
            release_batches: Mutex::new(Vec::new()),
            single_calls: Mutex::new(Vec::new()),
            fail_release_once: AtomicBool::new(true),
        });
        let set = SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap();

        // First call simulates failure after hold_many: both new and old holds remain intact.
        assert!(finalize_head(&z, &set, true, None).is_err());
        assert_eq!(*z.events.lock().unwrap(), vec!["hold_many", "release_many"]);
        assert_eq!(
            *z.hold_batches.lock().unwrap(),
            vec![(vec![full(disk, s3), full(p1, s3), full(p2, s3)], BASE_HOLD.into())]
        );
        assert_eq!(
            *z.release_batches.lock().unwrap(),
            vec![(vec![full(disk, s2), full(p1, s2), full(p2, s2)], BASE_HOLD.into())]
        );
        for ds in [disk, p1, p2] {
            assert_eq!(env.z.holds(&full(ds, s2)).unwrap(), vec![BASE_HOLD]);
            assert_eq!(env.z.holds(&full(ds, s3)).unwrap(), vec![BASE_HOLD]);
        }

        // Recovery retry: s3 is already held so 0 hold_many calls and 1 batched release_many call.
        z.events.lock().unwrap().clear();
        z.hold_batches.lock().unwrap().clear();
        z.release_batches.lock().unwrap().clear();
        let set2 = SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&z, &set2, true, None).unwrap();
        assert_eq!(*z.events.lock().unwrap(), vec!["release_many"]);
        assert!(z.hold_batches.lock().unwrap().is_empty());
        assert_eq!(
            *z.release_batches.lock().unwrap(),
            vec![(vec![full(disk, s2), full(p1, s2), full(p2, s2)], BASE_HOLD.into())]
        );
        for ds in [disk, p1, p2] {
            assert_eq!(env.z.holds(&full(ds, s1)).unwrap(), vec!["other"]);
            assert!(env.z.holds(&full(ds, s2)).unwrap().is_empty());
            assert_eq!(env.z.holds(&full(ds, s3)).unwrap(), vec![BASE_HOLD]);
        }

        // Healthy BeginBackup re-check: zero hold/release calls (0 TXGs) for Disk and non-Disk.
        z.events.lock().unwrap().clear();
        z.hold_batches.lock().unwrap().clear();
        z.release_batches.lock().unwrap().clear();
        let set3 = SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&z, &set3, true, None).unwrap();
        finalize_head(&z, &set3, false, None).unwrap();
        assert!(z.events.lock().unwrap().is_empty());
        assert!(z.single_calls.lock().unwrap().is_empty());

        // Missing snapshot is tolerated without error.
        assert!(!has_base_hold_if_exists(&z, &full(disk, "strata-20260101T000099Z-g99")).unwrap());
    }

    #[test]
    fn load_from_members_and_locate_tolerate_vanished_members() {
        use strata_zfs::{WrappedZfs, ZfsWrap};

        struct VanishingZfs {
            inner: Fake,
            missing: BTreeSet<String>,
            failing: Option<String>,
        }

        impl ZfsWrap for VanishingZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }

            fn snapshots(&self, ds: &str, user_props: &[&str]) -> strata_zfs::Result<Vec<Snap>> {
                if self.failing.as_deref() == Some(ds) {
                    return Err(ZfsError::Failed(format!("injected io error on {ds}")));
                }
                if self.missing.contains(ds) {
                    return Err(ZfsError::NotFound(ds.into()));
                }
                self.inner.snapshots(ds, user_props)
            }
        }

        let env = TestBlkEnv::new();
        let ds_parent = "tank/strata/nas/ds";
        let blk_parent = "tank/strata/nas/blk";
        let ds_old = "tank/strata/nas/ds/home";
        let ds_cur = "tank/strata/nas/ds/home.g2";
        let blk_vm = "tank/strata/nas/blk/vm1";
        env.z.create(ds_old, &[]).unwrap();
        env.z.create(ds_cur, &[]).unwrap();
        env.z.create(blk_vm, &[]).unwrap();
        let s2 = "strata-20260101T000002Z-g2";
        env.z.snapshot(&[full(ds_cur, s2)], &[]).unwrap();

        // Vanished sibling is dropped while surviving sibling and its snapshots remain.
        let mut z = WrappedZfs(VanishingZfs {
            inner: env.z.clone(),
            missing: BTreeSet::from([ds_old.into(), blk_vm.into()]),
            failing: None,
        });
        let set = SourceSet::load_from_members(&z, ds_parent, "home", vec![ds_old.into(), ds_cur.into()]).unwrap();
        assert_eq!(set.members, vec![ds_cur]);
        assert_eq!(set.snaps.len(), 1);
        assert_eq!(set.snaps[0].1.name, s2);

        // Fully vanished source resolves to LocatedSource::None and is skipped by admin::collect.
        assert!(matches!(locate_source(&z, ds_parent, blk_parent, "vm1").unwrap(), LocatedSource::None));
        let collected = crate::admin::collect(&env.cfg, &z).unwrap();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].source, "home");

        // Non-NotFound errors are never swallowed.
        z.failing = Some(ds_old.into());
        assert!(matches!(
            SourceSet::load_from_members(&z, ds_parent, "home", vec![ds_old.into(), ds_cur.into()]),
            Err(ZfsError::Failed(_))
        ));
        z.failing = None;

        // Single-sided vanished collision downgrades cleanly to the surviving tree; both-sided vanishes to None.
        let blk_home = "tank/strata/nas/blk/home";
        env.z.create(blk_home, &[]).unwrap();
        z.missing = BTreeSet::from([ds_old.into(), ds_cur.into()]);
        assert!(
            matches!(locate_source(&z, ds_parent, blk_parent, "home").unwrap(), LocatedSource::Block(ref s) if s.members == vec![blk_home])
        );
        z.missing = BTreeSet::from([ds_old.into(), blk_home.into()]);
        assert!(matches!(
            locate_source(&z, ds_parent, blk_parent, "home").unwrap(),
            LocatedSource::Dataset(ref s, DsType::Filesystem) if s.members == vec![ds_cur]
        ));
        z.missing = BTreeSet::from([ds_old.into(), ds_cur.into(), blk_home.into()]);
        assert!(matches!(locate_source(&z, ds_parent, blk_parent, "home").unwrap(), LocatedSource::None));
    }

    #[test]
    fn check_block_head_tolerates_vanished_sibling_and_propagates_errors() {
        use strata_zfs::{WrappedZfs, ZfsWrap};

        struct PropFaultZfs {
            inner: Fake,
            fail_ds: String,
        }

        impl ZfsWrap for PropFaultZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }

            fn get_prop(&self, ds: &str, prop: &str) -> strata_zfs::Result<Option<String>> {
                if ds == self.fail_ds && prop == IN_PROGRESS_PROP {
                    return Err(ZfsError::Failed(format!("injected get_prop error on {ds}")));
                }
                self.inner.get_prop(ds, prop)
            }
        }

        let env = TestBlkEnv::new();
        let blk_parent = "tank/strata/nas/blk";
        let old = "tank/strata/nas/blk/vm1";
        let cur = "tank/strata/nas/blk/vm1.g2";
        let s2 = "strata-20260101T000002Z-g2";
        env.z.create(old, &[]).unwrap();
        env.z.create(cur, &[]).unwrap();
        env.z.snapshot(&[full(cur, s2)], &[]).unwrap();

        let set = SourceSet::load(&env.z, blk_parent, "vm1").unwrap();
        assert_eq!(set.members, vec![old, cur]);

        env.z.destroy(old).unwrap();
        let info = check_block_head_of(&env.z, blk_parent, &set).unwrap();
        assert_eq!((info.server_gen, info.head.as_deref(), info.in_progress), (2, Some(s2), false));

        env.z.set_props(cur, &[(IN_PROGRESS_PROP, "3")]).unwrap();
        let info = check_block_head_of(&env.z, blk_parent, &set).unwrap();
        assert_eq!((info.server_gen, info.head.as_deref(), info.in_progress), (2, Some(s2), true));

        let faulty = WrappedZfs(PropFaultZfs { inner: env.z.clone(), fail_ds: cur.into() });
        assert!(matches!(check_block_head_of(&faulty, blk_parent, &set), Err(ZfsError::Failed(_))));
    }

    #[test]
    fn sweep_clones_is_owner_scoped_and_skips_busy_mounts() {
        let env = TestBlkEnv::new();
        let vm = "tank/strata/nas/blk/vm1";
        let s1 = "strata-20260101T000000Z-g1";
        env.z.create(vm, &[]).unwrap();
        env.z.snapshot(&[full(vm, s1)], &[]).unwrap();
        let origin = full(vm, s1);
        let root = env.cfg.clones_root();

        let z_ro = RoClone::create(&env.z, &env.mount, &root, CloneOwner::Zfsd, &origin).unwrap();
        let s_ro = RoClone::create(&env.z, &env.mount, &root, CloneOwner::Scrub, &origin).unwrap();
        assert!(z_ro.clone_ds.starts_with(&format!("{root}/z-")));
        assert!(s_ro.clone_ds.starts_with(&format!("{root}/s-")));
        let z_ds = z_ro.clone_ds.clone();
        let s_ds = s_ro.clone_ds.clone();
        // Simulate process crash (drop dir_fds without close() so clones remain mounted under _clones).
        drop(z_ro.dir_fd);
        drop(s_ro.dir_fd);

        let s_busy = format!("{root}/s-000000000000busy");
        env.z.clone_snapshot(&origin, &s_busy, &[]).unwrap();
        env.z.mount(&s_busy).unwrap();
        env.z.set_props(&s_busy, &[("fake:busy", "on")]).unwrap();

        assert_eq!(sweep_clones(&env.z, &env.mount, &root, CloneOwner::Zfsd).unwrap(), 1);
        assert!(!env.z.exists(&z_ds).unwrap());
        assert!(env.z.exists(&s_ds).unwrap());
        assert!(env.z.exists(&s_busy).unwrap());

        let z_keep = format!("{root}/z-000000000000keep");
        env.z.clone_snapshot(&origin, &z_keep, &[]).unwrap();
        env.z.mount(&z_keep).unwrap();

        assert_eq!(sweep_clones(&env.z, &env.mount, &root, CloneOwner::Scrub).unwrap(), 1);
        assert!(!env.z.exists(&s_ds).unwrap());
        assert!(env.z.exists(&s_busy).unwrap());
        assert_eq!(env.z.get_prop(&s_busy, "mounted").unwrap().as_deref(), Some("yes"));
        assert!(env.z.exists(&z_keep).unwrap());
        assert_eq!(env.z.get_prop(&z_keep, "mounted").unwrap().as_deref(), Some("yes"));
    }

    #[test]
    fn forged_drr_creation_time_cannot_defeat_retention_staleness_or_snapshot_info() {
        use strata_proto::names::server_snapshot_name;
        use strata_zfs::RecvOpts;
        use strata_zstream::writer::{Begin, StreamWriter};

        const DAY: i64 = 86_400;
        let base_day: i64 = 1_767_225_600; // 2026-01-01 00:00:00 UTC

        let env = TestBlkEnv::new();
        let ds_parent = "tank/strata/nas/ds";
        let ds = "tank/strata/nas/ds/home";

        let mut next_guid = 100u64;
        let mut last_guid = 0u64;
        let mut recv_with_forged_time =
            |generation: u64, server_ts: i64, forged_drr_time: u64, write_prop_time: bool| -> String {
                let toguid = next_guid;
                next_guid += 1;
                let mut b = Begin::new(toguid, last_guid, "rpool/home@c");
                b.creation = forged_drr_time;
                let mut sw = StreamWriter::begin(Vec::new(), &b).unwrap();
                sw.object(1, 512, &8u64.to_le_bytes()).unwrap();
                sw.write(1, 0, &[generation as u8; 512]).unwrap();
                let stream = sw.end().unwrap();

                let snap = server_snapshot_name(server_ts, generation);
                let target = full(ds, &snap);
                let rx = env
                    .z
                    .receive(
                        &target,
                        &RecvOpts {
                            resumable: true,
                            no_mount: true,
                            props: vec![("readonly".into(), "on".into())],
                            origin: None,
                        },
                    )
                    .unwrap();
                let mut stdin = File::from(rx.stdin);
                stdin.write_all(&stream).unwrap();
                drop(stdin);
                rx.job.wait().unwrap();
                last_guid = toguid;

                let gen_s = generation.to_string();
                let ts_s = server_ts.to_string();
                let mut props: Vec<(&str, &str)> =
                    vec![(PROP_GEN, &gen_s), (PROP_SOURCE, "home"), (PROP_INTERVAL, "3600")];
                if write_prop_time {
                    props.push((PROP_TIME, &ts_s));
                }
                env.z.set_props(&target, &props).unwrap();
                snap
            };

        // 4 real daily anchors across days 0..=3; g2 omits `strata:time` to exercise the
        // crash-safe server-minted snapshot name fallback.
        let s1 = recv_with_forged_time(1, base_day + 3600, (base_day + 3600) as u64, true);
        let s2 = recv_with_forged_time(2, base_day + DAY + 3600, (base_day + 400 * DAY) as u64, false);
        let s3 = recv_with_forged_time(3, base_day + 2 * DAY + 3600, (base_day + 2 * DAY + 3600) as u64, true);
        let s4 = recv_with_forged_time(4, base_day + 3 * DAY + 3600, (base_day + 3 * DAY + 3600) as u64, true);

        // Attack A: forward-date DRR_BEGIN.drr_creation_time by +365 days and flood `keep` backups.
        let future = (base_day + 365 * DAY) as u64;
        let day3_commit = base_day + 3 * DAY + 7200;
        let _s5 = recv_with_forged_time(5, day3_commit, future, true);
        let _s6 = recv_with_forged_time(6, day3_commit + 10, future, true);
        let s7 = recv_with_forged_time(7, day3_commit + 20, future, true);

        // Verify Fake reproduces OpenZFS `dmu_recv_end_sync` (ZFS `creation` == forged value)
        // while `server_snap_time`, `snapshot_info`, `admin::collect`, and `prune` ignore it.
        let set = SourceSet::load(&env.z, ds_parent, "home").unwrap();
        let (_, head) = set.head().unwrap();
        assert_eq!(head.creation, future as i64, "Fake::receive must record DRR_BEGIN.drr_creation_time");
        assert_eq!(snapshot_info(head).unix_time, day3_commit + 20);
        let (_, snap2) = set.find(&s2).unwrap();
        assert_eq!(snap2.creation, base_day + 400 * DAY);
        assert!(!snap2.props.contains_key(PROP_TIME));
        assert_eq!(server_snap_time(snap2), base_day + DAY + 3600);
        assert_eq!(snapshot_info(snap2).unix_time, base_day + DAY + 3600);

        let statuses = crate::admin::collect(&env.cfg, &env.z).unwrap();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].newest, Some((s7.clone(), day3_commit + 20)));
        assert!(
            statuses[0].stale(day3_commit + 20 + 7201),
            "forward-dated drr_creation_time must not suppress check-stale"
        );

        let policy = Retention { keep: 2, dailies: 4 };
        prune(&env.z, None, &set, false, None, policy, day3_commit + 60).unwrap();
        let after_future = SourceSet::load(&env.z, ds_parent, "home").unwrap();
        for anchor in [&s1, &s2, &s3] {
            assert!(after_future.find(anchor).is_some(), "forward-dated flood dropped daily anchor {anchor}");
        }
        assert!(after_future.find(&s4).is_none(), "superseded day-3 snap should be pruned");

        // Attack B: backdate DRR_BEGIN.drr_creation_time to days 0..=2 with higher createtxg and
        // flood `keep` backups to attempt stealing every historical daily-anchor slot.
        let b8 = recv_with_forged_time(8, day3_commit + 100, (base_day + 7200) as u64, true);
        let b9 = recv_with_forged_time(9, day3_commit + 110, (base_day + DAY + 7200) as u64, true);
        let b10 = recv_with_forged_time(10, day3_commit + 120, (base_day + 2 * DAY + 7200) as u64, true);
        let _f11 = recv_with_forged_time(11, day3_commit + 130, (base_day + 3 * DAY + 7300) as u64, true);
        let _f12 = recv_with_forged_time(12, day3_commit + 140, (base_day + 3 * DAY + 7400) as u64, true);

        let set_b = SourceSet::load(&env.z, ds_parent, "home").unwrap();
        prune(&env.z, None, &set_b, false, None, policy, day3_commit + 200).unwrap();
        let after_backdate = SourceSet::load(&env.z, ds_parent, "home").unwrap();
        for anchor in [&s1, &s2, &s3] {
            assert!(after_backdate.find(anchor).is_some(), "backdated attack evicted clean daily anchor {anchor}");
        }
        for attacker in [&b8, &b9, &b10] {
            assert!(after_backdate.find(attacker).is_none(), "backdated attacker snap {attacker} stole a daily slot");
        }
    }

    #[test]
    fn disk_prune_batches_multi_generation_destroy_and_falls_back_on_pin() {
        use std::sync::Mutex;
        use strata_zfs::{WrappedZfs, ZfsWrap};

        struct SpyAtomicDestroy {
            inner: Fake,
            batches: Mutex<Vec<Vec<String>>>,
            fail_batch_err: AtomicBool,
        }

        impl ZfsWrap for SpyAtomicDestroy {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }

            fn try_destroy_snapshots_atomic(&self, snaps: &[String]) -> strata_zfs::Result<Vec<(String, ZfsError)>> {
                self.batches.lock().unwrap().push(snaps.to_vec());
                if self.fail_batch_err.load(Ordering::Relaxed) && snaps.len() > 3 {
                    return Err(ZfsError::Failed("simulated empty-errlist batch failure".into()));
                }
                self.inner.try_destroy_snapshots_atomic(snaps)
            }
        }

        let env = TestBlkEnv::new();
        let disk = "tank/strata/nas/blk/sysdisk";
        let p1 = "tank/strata/nas/blk/sysdisk/p1";
        let p2 = "tank/strata/nas/blk/sysdisk/p2";
        env.z.create(disk, &[(KIND_PROP, KIND_DISK)]).unwrap();
        env.z.create(p1, &[]).unwrap();
        env.z.create(p2, &[]).unwrap();

        let snaps = [
            "strata-20260101T000000Z-g1",
            "strata-20260101T000001Z-g2",
            "strata-20260101T000002Z-g3",
            "strata-20260101T000003Z-g4",
        ];
        for s in snaps {
            env.z.snapshot(&[full(disk, s), full(p1, s), full(p2, s)], &[]).unwrap();
        }
        let spy = WrappedZfs(SpyAtomicDestroy {
            inner: env.z.clone(),
            batches: Mutex::new(Vec::new()),
            fail_batch_err: AtomicBool::new(false),
        });
        let set = SourceSet::load(&spy, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&spy, &set, true, None).unwrap();

        // 1. Multi-generation happy path: g1..g3 (9 snapshots) destroy in one atomic batch.
        let gone = prune(
            &spy,
            Some(&env.mount),
            &set,
            true,
            None,
            Retention { keep: 1, dailies: 0 },
            strata_proto::names::unix_now(),
        )
        .unwrap();
        assert_eq!(gone.len(), 9);
        let calls = std::mem::take(&mut *spy.batches.lock().unwrap());
        assert_eq!(calls.len(), 1, "expected 1 batched try_destroy_snapshots_atomic call, got {calls:?}");
        assert_eq!(calls[0].len(), 9);
        for ds in [disk, p1, p2] {
            let rem: Vec<String> = env.z.snapshots(ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
            assert_eq!(rem, vec![snaps[3]]);
        }

        // 2. Foreign hold pinning one partition snapshot in g6: errlist identifies p2@g6, so
        //    g6 is dropped and remaining g4, g5, g7 (9 snaps) destroy together in 1 TXG sync.
        let more = [
            "strata-20260101T000004Z-g5",
            "strata-20260101T000005Z-g6",
            "strata-20260101T000006Z-g7",
            "strata-20260101T000007Z-g8",
        ];
        for s in more {
            env.z.snapshot(&[full(disk, s), full(p1, s), full(p2, s)], &[]).unwrap();
        }
        env.z.hold(&full(p2, more[1]), "foreign").unwrap();
        let set2 = SourceSet::load(&spy, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&spy, &set2, true, None).unwrap();

        let gone2 = prune(
            &spy,
            Some(&env.mount),
            &set2,
            true,
            None,
            Retention { keep: 1, dailies: 0 },
            strata_proto::names::unix_now(),
        )
        .unwrap();
        assert_eq!(gone2.len(), 9, "g4, g5, and g7 (9 snaps) should be pruned: {gone2:?}");
        let calls2 = std::mem::take(&mut *spy.batches.lock().unwrap());
        assert_eq!(calls2.len(), 2, "1 check-failed batch (12) + 1 errlist-filtered batch (9): {calls2:?}");
        assert_eq!(calls2[0].len(), 12);
        assert_eq!(calls2[1].len(), 9);
        assert!(calls2[1].iter().all(|s| !s.ends_with(more[1])), "pinned g6 must be stripped from retry: {calls2:?}");
        for ds in [disk, p1, p2] {
            let rem: Vec<String> = env.z.snapshots(ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
            assert_eq!(rem, vec![more[1], more[3]], "{ds} must retain pinned g6 and head g8");
        }

        // 3. Top-level Err (empty errlist) falls back per-generation while keeping pinned g6 intact.
        let tail = ["strata-20260101T000008Z-g9", "strata-20260101T000009Z-g10"];
        for s in tail {
            env.z.snapshot(&[full(disk, s), full(p1, s), full(p2, s)], &[]).unwrap();
        }
        let set3 = SourceSet::load(&spy, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&spy, &set3, true, None).unwrap();
        spy.fail_batch_err.store(true, Ordering::Relaxed);

        let gone3 = prune(
            &spy,
            Some(&env.mount),
            &set3,
            true,
            None,
            Retention { keep: 1, dailies: 0 },
            strata_proto::names::unix_now(),
        )
        .unwrap();
        assert_eq!(gone3.len(), 6, "g8 and g9 (6 snaps) should be pruned on fallback: {gone3:?}");
        let calls3 = std::mem::take(&mut *spy.batches.lock().unwrap());
        assert_eq!(calls3.len(), 4, "1 Err batch (9) + 3 per-generation fallbacks (3 each): {calls3:?}");
        assert_eq!(calls3[0].len(), 9);
        assert!(calls3[1..].iter().all(|b| b.len() == 3));
        for ds in [disk, p1, p2] {
            let rem: Vec<String> = env.z.snapshots(ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
            assert_eq!(rem, vec![more[1], tail[1]], "{ds} must retain pinned g6 and head g10");
        }
    }

    #[test]
    fn take_precommit_ckpts_batches_single_txg_defers_old_destroy_and_recovers_cleanly() {
        use std::sync::Mutex;
        use strata_zfs::{WrappedZfs, ZfsWrap};

        struct SpyCkptZfs {
            inner: Fake,
            snap_calls: Mutex<Vec<Vec<String>>>,
            destroy_calls: Mutex<Vec<Vec<String>>>,
        }

        impl ZfsWrap for SpyCkptZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }

            fn snapshot(&self, snaps: &[String], props: &[(&str, &str)]) -> strata_zfs::Result<()> {
                self.snap_calls.lock().unwrap().push(snaps.to_vec());
                self.inner.snapshot(snaps, props)
            }

            fn destroy_snapshots(&self, snaps: &[String]) -> strata_zfs::Result<Vec<(String, ZfsError)>> {
                self.destroy_calls.lock().unwrap().push(snaps.to_vec());
                self.inner.destroy_snapshots(snaps)
            }
        }

        let env = TestBlkEnv::new();
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b0 = vec![0x11u8; 4096];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let b1 = vec![0x22u8; 4096];
        let b2 = vec![0x33u8; 4096];
        let h2 = strata_blockio::hash::canonical_hash(&b2);
        let layout = br#"{"partitions":[{"partName":"p1_os"}]}"#;

        let d1 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "disk1", None).ok().unwrap();
        let disk_ds = d1.target_ds.clone();
        let part_ds = format!("{disk_ds}/p1_os");
        write_layout_atomic(d1.dir_fd.as_fd(), layout).unwrap();
        env.write_part_block0("disk1", &disk_ds, "p1_os", geom, &b0);
        drop(d1);
        let s1 = "strata-20260101T000000Z-g1";
        env.commit_disk_gen("disk1", &disk_ds, &["p1_os"], s1);

        // Start g2: checkpoint b1 into `@ckpt-2` on partition + `@ckpt-0` on parent, then write b2.
        let d2 = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "disk1", None).ok().unwrap();
        env.write_part_block0("disk1", &disk_ds, "p1_os", geom, &b1);
        env.z.snapshot(&[full(&disk_ds, "ckpt-0"), full(&part_ds, "ckpt-2")], &[]).unwrap();
        let (pfd, mut pst, p_ip) = open_disk_part_write(
            &env.z, &env.mount, &env.cfg, "nas", "disk1", &disk_ds, "p1_os", geom, false, false, None,
        )
        .ok()
        .unwrap();
        assert!(p_ip);
        pst.write_extent(0, &b2, &[h2]).unwrap();
        pst.checkpoint().unwrap();
        pst.set_writable(false).unwrap();
        drop((pst, pfd, d2));

        let spy = WrappedZfs(SpyCkptZfs {
            inner: env.z.clone(),
            snap_calls: Mutex::new(Vec::new()),
            destroy_calls: Mutex::new(Vec::new()),
        });
        let returned = take_precommit_ckpts(&spy, &[&part_ds, &disk_ds, &part_ds]).unwrap();
        assert_eq!(
            *spy.snap_calls.lock().unwrap(),
            vec![vec![full(&part_ds, "ckpt-3"), full(&disk_ds, "ckpt-1")]],
            "must take both pre-commit checkpoints in one snapshot TXG and deduplicate inputs"
        );
        assert!(spy.destroy_calls.lock().unwrap().is_empty(), "must not destroy older @ckpt-* before commit");
        assert_eq!(
            returned,
            vec![
                full(&part_ds, "ckpt-2"),
                full(&disk_ds, "ckpt-0"),
                full(&part_ds, "ckpt-3"),
                full(&disk_ds, "ckpt-1"),
            ]
        );

        // Crash before inherit(IN_PROGRESS_PROP): resume picks newest @ckpt-3 (b2) and prunes @ckpt-2 + parent ckpts.
        let resumed = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "disk1", None).ok().unwrap();
        assert!(resumed.in_progress);
        assert_eq!(
            env.z.snapshots(&disk_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec![s1]
        );
        assert_eq!(
            env.z.snapshots(&part_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec![s1, "ckpt-3"]
        );
        let mut out = Vec::new();
        let (pfd, mut pst, p_ip) = open_disk_part_write(
            &env.z,
            &env.mount,
            &env.cfg,
            "nas",
            "disk1",
            &disk_ds,
            "p1_os",
            geom,
            resumed.resumed_in_progress,
            false,
            None,
        )
        .ok()
        .unwrap();
        assert!(p_ip);
        assert_eq!(pst.read_block(0, &mut out).unwrap(), h2);
        drop((pst, pfd, resumed));

        // Crash after pre-commit ckpts + inherit(IN_PROGRESS_PROP) before committed snapshot:
        // reopen detects tip @ckpt-* and strips both old (@ckpt-3) and new (@ckpt-4 / @ckpt-1), rolling back to g1.
        let ckpts2 = take_precommit_ckpts(&env.z, &[&part_ds, &disk_ds]).unwrap();
        assert_eq!(ckpts2.len(), 3);
        env.z.inherit(&disk_ds, IN_PROGRESS_PROP).unwrap();

        let reopened = open_disk_write(&env.z, &env.mount, &env.cfg, "nas", "disk1", None).ok().unwrap();
        assert!(!reopened.in_progress);
        assert_eq!(
            env.z.snapshots(&disk_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec![s1]
        );
        assert_eq!(
            env.z.snapshots(&part_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec![s1]
        );
        let (pfd, mut pst, p_ip) = open_disk_part_write(
            &env.z, &env.mount, &env.cfg, "nas", "disk1", &disk_ds, "p1_os", geom, false, false, None,
        )
        .ok()
        .unwrap();
        assert!(!p_ip);
        assert_eq!(pst.read_block(0, &mut out).unwrap(), h0);
        drop((pst, pfd, reopened));
    }
}
