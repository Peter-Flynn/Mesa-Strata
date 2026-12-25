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

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{AtFlags, Mode, OFlags};
use strata_blockio::store::BlockStore;
use strata_proto::fault;
use strata_proto::msg::{BlockGeometry, MAX_LAYOUT_BYTES, ResumePoint, SnapshotInfo, SourceKind};
use strata_proto::names::{parse_server_snapshot_name, valid_name};
use strata_proto::zipc::SNAP_MAX;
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
pub const USER_PROPS: [&str; 4] = ["strata:gen", "strata:time", "strata:source", "strata:interval"];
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

/// Takes a monotonic `@ckpt-<next_seq>` snapshot on `ds` first, then destroys older `@ckpt-*`
/// snapshots so a crash in between always keeps at least one durable checkpoint snapshot.
pub fn take_ckpt_snapshot(zfs: &dyn Zfs, ds: &str) -> anyhow::Result<String> {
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
    let new_snap = full(ds, &ckpt_snapshot_name(next_seq));
    zfs.snapshot(std::slice::from_ref(&new_snap), &[])?;
    if !old.is_empty() {
        for (snap, err) in zfs.destroy_snapshots(&old)? {
            log::warn!("{ds}: could not destroy old checkpoint snapshot {snap}: {err}");
        }
    }
    Ok(new_snap)
}

/// Destroys ephemeral `@ckpt-*` snapshots on `ds`. When `keep_newest` is true and the newest
/// snapshot on `ds` is `@ckpt-*`, keeps that newest checkpoint snapshot and destroys any older
/// `@ckpt-*` snapshots.
pub fn destroy_ckpt_snapshots(zfs: &dyn Zfs, ds: &str, keep_newest: bool) -> anyhow::Result<()> {
    let snaps = zfs.snapshots(ds, &[])?;
    let keep_name = keep_newest
        .then(|| snaps.last().filter(|s| parse_ckpt_snapshot_name(&s.name).is_some()).map(|s| s.name.as_str()))
        .flatten();
    let doomed: Vec<String> = snaps
        .iter()
        .filter(|s| parse_ckpt_snapshot_name(&s.name).is_some() && keep_name != Some(s.name.as_str()))
        .map(|s| full(ds, &s.name))
        .collect();
    if doomed.is_empty() {
        return Ok(());
    }
    let failed = zfs.destroy_snapshots(&doomed)?;
    if let Some((snap, err)) = failed.into_iter().next() {
        return Err(anyhow::anyhow!("destroying checkpoint snapshot {snap}: {err}"));
    }
    Ok(())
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

pub fn is_disk_source(zfs: &dyn Zfs, set: &SourceSet) -> Result<bool, ZfsError> {
    for m in &set.members {
        if zfs.get_prop(m, KIND_PROP)?.as_deref() == Some(KIND_DISK) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn blk_source_kind(zfs: &dyn Zfs, set: &SourceSet) -> Result<SourceKind, ZfsError> {
    Ok(if is_disk_source(zfs, set)? { SourceKind::Disk } else { SourceKind::Block })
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
    Dataset(SourceSet),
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
    let ds = SourceSet::load(zfs, client_ds, source)?;
    let blk = SourceSet::load(zfs, client_blk, source)?;
    Ok(match (!ds.members.is_empty(), !blk.members.is_empty()) {
        (true, true) => LocatedSource::Collision { ds, blk },
        (true, false) => LocatedSource::Dataset(ds),
        (false, true) => {
            if is_disk_source(zfs, &blk)? {
                LocatedSource::Disk(blk)
            } else {
                LocatedSource::Block(blk)
            }
        }
        (false, false) => LocatedSource::None,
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

fn tree_source_names(zfs: &dyn Zfs, parent: &str) -> Result<BTreeSet<String>, ZfsError> {
    if !zfs.exists(parent)? {
        return Ok(BTreeSet::new());
    }
    Ok(zfs
        .children(parent)?
        .iter()
        .filter_map(|c| member_source(c.rsplit('/').next().unwrap_or_default()).map(str::to_string))
        .collect())
}

pub fn list_client_sources(
    zfs: &dyn Zfs,
    ds_parent: &str,
    blk_parent: &str,
) -> Result<Vec<(String, SourceTree)>, ListSourcesError> {
    let ds_names = tree_source_names(zfs, ds_parent)?;
    let blk_names = tree_source_names(zfs, blk_parent)?;
    if let Some(dup) = ds_names.intersection(&blk_names).next() {
        return Err(ListSourcesError::Collision(dup.clone()));
    }
    let mut out: Vec<(String, SourceTree)> = Vec::with_capacity(ds_names.len() + blk_names.len());
    out.extend(ds_names.into_iter().map(|s| (s, SourceTree::Dataset)));
    out.extend(blk_names.into_iter().map(|s| (s, SourceTree::Block)));
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

pub fn full(ds: &str, snap: &str) -> String {
    format!("{ds}@{snap}")
}

fn marker_prop(source: &str) -> String {
    format!("strata:rebase:{source}")
}

/// The generation recorded when `Rebase` arrived on `ds/`, if a rebase is still pending.
pub fn read_marker(zfs: &dyn Zfs, client_ds: &str, source: &str) -> Result<Option<u64>, ZfsError> {
    let Some(v) = zfs.get_prop(client_ds, &marker_prop(source))? else { return Ok(None) };
    Ok(v.parse().ok())
}

/// Parses `strata:rebase:<source>` on `<client>/blk`, stored as `<recorded_gen> <member>@<snap>`.
pub fn read_block_rebase(zfs: &dyn Zfs, client_blk: &str, source: &str) -> Result<Option<(u64, String)>, ZfsError> {
    if !zfs.exists(client_blk)? {
        return Ok(None);
    }
    let Some(v) = zfs.get_prop(client_blk, &marker_prop(source))? else { return Ok(None) };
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
    let prop = marker_prop(&set.source);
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

/// Records a pending independent-sibling block rebase onto `name` (`<recorded_gen> <member>@<snap>`)
/// on `<client>/blk`, rolling back any uncommitted `strata:in_progress` member first. A rebase
/// onto the current head clears any pending marker.
pub fn set_block_rebase(zfs: &dyn Zfs, mount: &MountClient, set: &SourceSet, name: &str) -> anyhow::Result<()> {
    let (member_ds, s) = set.find(name).ok_or_else(|| anyhow::anyhow!("no snapshot {name} of {}", set.source))?;
    let target_full = full(member_ds, &s.name);
    let target_guid = s.guid;
    let is_head = set.head().is_some_and(|(_, h)| h.guid == target_guid);
    let is_disk = is_disk_source(zfs, set)?;

    for m in &set.members {
        if zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some() {
            if is_disk {
                rollback_disk_member(zfs, mount, m, true)?;
            } else {
                rollback_block_member(zfs, mount, m, true)?;
            }
        }
    }

    let prop = marker_prop(&set.source);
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
/// `SourceSet` (zero ZFS property mutations). Shared by `check_block_head_of` and `open_block_write`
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
        if zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some() {
            in_progress = true;
            break;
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
pub fn finalize_block_rebase(zfs: &dyn Zfs, client_blk: &str, source: &str) -> anyhow::Result<Option<String>> {
    let set = SourceSet::load(zfs, client_blk, source)?;
    match inspect_block_rebase(zfs, client_blk, &set)? {
        BlockRebaseState::None => Ok(None),
        BlockRebaseState::Pending { origin_snap, .. } => Ok(Some(origin_snap)),
        BlockRebaseState::Stale => {
            zfs.inherit(client_blk, &marker_prop(source))?;
            Ok(None)
        }
    }
}

pub fn sweep_clones(zfs: &dyn Zfs, mount: &MountClient, clones_root: &str) -> anyhow::Result<usize> {
    if !zfs.exists(clones_root)? {
        return Ok(0);
    }
    let children = zfs.children(clones_root)?;
    if let Err(e) = mount.sweep_clones(zfs, clones_root) {
        if children.is_empty() {
            log::debug!("startup clone sweep skipped ({clones_root} is empty): {e}");
            return Ok(0);
        }
        log::warn!("startup mountd sweep_clones failed: {e}");
    }
    let mut destroyed = 0usize;
    for child in children {
        match zfs.destroy(&child) {
            Ok(()) => {
                destroyed += 1;
                log::info!("swept leftover RO clone {child}");
            }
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
    pub fn create(zfs: &dyn Zfs, mount: &MountClient, clones_root: &str, origin_snap: &str) -> anyhow::Result<Self> {
        let r = strata_proto::crypto::random32();
        let id = u64::from_le_bytes(r[..8].try_into().unwrap());
        let clone_ds = format!("{clones_root}/c-{id:016x}");
        // Clone inherits mountpoint=none and readonly=on from _clones; root strata-mountd
        // applies canmount=noauto,readonly=on,mountpoint=/run/strata-mountd/<id> on MountOpen.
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
        origin_snap: &str,
    ) -> anyhow::Result<Self> {
        let clone = RoClone::create(zfs, mount, clones_root, origin_snap)?;
        Ok(Self { zfs, mount, clone: Some(clone) })
    }

    pub fn dir_fd(&self) -> BorrowedFd<'_> {
        self.clone.as_ref().expect("active RoCloneGuard").dir_fd.as_fd()
    }

    pub fn clone_ds(&self) -> &str {
        &self.clone.as_ref().expect("active RoCloneGuard").clone_ds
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
    if !zfs.exists(ds)? {
        return Ok(());
    }
    destroy_ckpt_snapshots(zfs, ds, false)?;
    if !zfs.snapshots(ds, &[])?.is_empty() {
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
    if !zfs.exists(ds)? {
        return Ok(());
    }
    let children = zfs.children(ds)?;
    let mut committed_children = Vec::new();
    for c in &children {
        destroy_ckpt_snapshots(zfs, c, false)?;
        mount.unmount(zfs, c)?;
        if !zfs.snapshots(c, &[])?.is_empty() {
            zfs.rollback(c)?;
            committed_children.push(c.clone());
        } else {
            zfs.destroy(c)?;
        }
    }
    destroy_ckpt_snapshots(zfs, ds, false)?;
    let parent_has_snaps = !zfs.snapshots(ds, &[])?.is_empty();
    if parent_has_snaps {
        mount.unmount(zfs, ds)?;
        zfs.rollback(ds)?;
        zfs.inherit(ds, IN_PROGRESS_PROP)?;
        // Mount parent first so partition mounts always sit inside the mounted parent ZFS dataset.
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

fn ensure_block_dataset(
    zfs: &dyn Zfs,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    ds: &str,
) -> Result<(), ZfsError> {
    if zfs.exists(ds)? {
        return Ok(());
    }
    let opts = cfg.block_source_opts(client, source);
    let dedup = if opts.dedup { "on" } else { "off" };
    // Non-delegated properties (atime/exec/setuid/devices/volmode/sync/primarycache/logbias)
    // are inherited from <pool>/strata and <client>/blk; canmount defaults to on for new children.
    let props = [
        ("recordsize", opts.zfs_recordsize()),
        ("direct", "disabled"),
        ("compression", "zstd-3"),
        ("checksum", "blake3"),
        ("dedup", dedup),
    ];
    zfs.create(ds, &props)
}

fn ensure_disk_dataset(
    zfs: &dyn Zfs,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    ds: &str,
) -> Result<(), ZfsError> {
    if zfs.exists(ds)? {
        return Ok(());
    }
    let opts = cfg.block_source_opts(client, source);
    let dedup = if opts.dedup { "on" } else { "off" };
    let props = [
        ("recordsize", opts.zfs_recordsize()),
        ("direct", "disabled"),
        ("compression", "zstd-3"),
        ("checksum", "blake3"),
        ("dedup", dedup),
        (KIND_PROP, KIND_DISK),
    ];
    zfs.create(ds, &props)
}

pub enum BlockOpenError {
    BadRequest(String),
    Conflict(String),
    NotFound(String),
    Internal(anyhow::Error),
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
    if zfs.snapshots(ds, &[])?.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
        return Err(BlockOpenError::Internal(anyhow::anyhow!(
            "uncommitted block dataset {ds} already exists with snapshots"
        )));
    }
    destroy_ckpt_snapshots(zfs, ds, false)?;
    mount.unmount(zfs, ds)?;
    zfs.destroy(ds)?;
    Ok(())
}

pub fn open_block_write(
    zfs: &dyn Zfs,
    mount: &MountClient,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
    geom: BlockGeometry,
) -> Result<OpenedBlockWrite, BlockOpenError> {
    let client_blk = cfg.client_blk(client);
    if !zfs.exists(&client_blk)? {
        return Err(BlockOpenError::NotFound(format!(
            "no block dataset tree for client {client}; strata-init creates it"
        )));
    }
    let set = SourceSet::load(zfs, &client_blk, source)?;
    let pending_rebase = match inspect_block_rebase(zfs, &client_blk, &set)? {
        BlockRebaseState::None => None,
        BlockRebaseState::Stale => {
            zfs.inherit(&client_blk, &marker_prop(source))?;
            None
        }
        BlockRebaseState::Pending { origin_snap, head } => Some((origin_snap, head)),
    };
    if let Err(e) = finalize_head(zfs, &set) {
        log::warn!("{client_blk}/{source}: repairing holds: {e}");
    }
    let server_gen = set.generation();
    let next_gen = server_gen + 1;
    let next_gen_s = next_gen.to_string();
    let head_ref = set.head().map(|(_, s)| (s.name.clone(), s.guid));

    let mut in_progress_ds = None;
    for m in &set.members {
        if zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some() {
            in_progress_ds = Some(m.clone());
            break;
        }
    }

    if let Some(ip_ds) = in_progress_ds {
        let snaps = zfs.snapshots(&ip_ds, &[])?;
        if snaps.is_empty() {
            // Crashed before the first checkpoint on an initial backup or fresh rebase sibling:
            // destroy and re-initialize (or re-copy on rebase) so uncheckpointed writes can never
            // skew against zeroed hashes.
            rollback_block_member(zfs, mount, &ip_ds, true)?;
        } else {
            let has_ckpt = snaps.last().is_some_and(|s| parse_ckpt_snapshot_name(&s.name).is_some());
            // Roll back while unmounted BEFORE mount_open so uncheckpointed writes to data/hashes
            // are reverted atomically back to the newest @ckpt-* or committed head.
            mount.unmount(zfs, &ip_ds)?;
            zfs.rollback(&ip_ds)?;
            if let Err(e) = destroy_ckpt_snapshots(zfs, &ip_ds, true) {
                log::warn!("{ip_ds}: destroying older ckpt snapshots during resume: {e}");
            }
            let dir_fd = mount.mount_open(zfs, &ip_ds, false)?;
            let opened_ip = match BlockStore::open_at(dir_fd.as_fd(), false, Some((geom.size_bytes, geom.block_size))) {
                Ok(mut store) => {
                    if store.block_size() != geom.block_size {
                        let actual = store.block_size();
                        let _ = store.set_writable(false);
                        drop(store);
                        drop(dir_fd);
                        return Err(BlockOpenError::Conflict(format!(
                            "source {source} uses block_size {actual}, got {}",
                            geom.block_size
                        )));
                    }
                    // Unconditionally rebuild L1 from L0 after a crash as defense-in-depth.
                    match store.rebuild_l1_from_l0() {
                        Ok(()) => Ok(store),
                        Err(e @ (strata_blockio::Error::Corrupt(_) | strata_blockio::Error::InvalidHeader(_))) => {
                            drop(store);
                            Err(e)
                        }
                        Err(e) => {
                            let _ = store.set_writable(false);
                            drop(store);
                            drop(dir_fd);
                            return Err(e.into());
                        }
                    }
                }
                Err(e @ (strata_blockio::Error::Corrupt(_) | strata_blockio::Error::InvalidHeader(_))) => Err(e),
                Err(e) => {
                    let _ = set_files_readonly(dir_fd.as_fd());
                    drop(dir_fd);
                    return Err(e.into());
                }
            };
            match opened_ip {
                Ok(mut store) => {
                    if store.logical_size() != geom.size_bytes
                        && let Err(e) = store.resize(geom.size_bytes)
                    {
                        let _ = store.set_writable(false);
                        drop(store);
                        drop(dir_fd);
                        return Err(e.into());
                    }
                    let rebase_pending = pending_rebase.is_some();
                    let head = match pending_rebase {
                        Some((_, rebase_head)) => rebase_head,
                        None => head_ref,
                    };
                    return Ok(OpenedBlockWrite {
                        target_ds: ip_ds,
                        generation: server_gen,
                        head,
                        in_progress: has_ckpt,
                        rebase_pending,
                        dir_fd,
                        store,
                    });
                }
                Err(e) => {
                    // Snapshot manifest was corrupt; drop dir_fd before rolling back past any
                    // @ckpt-* to committed head (or destroying a 0-committed-snapshot member).
                    log::warn!("{ip_ds}: corrupt in-progress block store ({e}); recovering via rollback");
                    drop(dir_fd);
                    rollback_block_member(zfs, mount, &ip_ds, true)?;
                }
            }
        }
    }

    if let Some((origin_snap, rebase_head)) = pending_rebase {
        let Some(rebase_head) = rebase_head else {
            return Err(BlockOpenError::NotFound(format!("rebase target {origin_snap} no longer exists")));
        };
        let target_ds = sibling(&client_blk, source, next_gen);
        if zfs.exists(&target_ds)? {
            // Leftover sibling from a crash during copy_to or between inherit and snapshot.
            destroy_uncommitted_block_ds(zfs, mount, &target_ds)?;
        }
        ensure_block_dataset(zfs, cfg, client, source, &target_ds)?;
        let setup_res = (|| -> Result<(OwnedFd, BlockStore), BlockOpenError> {
            let ro = RoClone::create(zfs, mount, &cfg.clones_root(), &origin_snap)?;
            let copy_res = (|| -> Result<(OwnedFd, BlockStore), BlockOpenError> {
                let mut src_store = BlockStore::open_at(ro.dir_fd.as_fd(), true, None)?;
                if src_store.block_size() != geom.block_size {
                    return Err(BlockOpenError::Conflict(format!(
                        "source {source} uses block_size {}, got {}",
                        src_store.block_size(),
                        geom.block_size
                    )));
                }
                let dst_dir_fd = mount.mount_open(zfs, &target_ds, false)?;
                let mut dst_store = BlockStore::open_at(
                    dst_dir_fd.as_fd(),
                    false,
                    Some((src_store.logical_size(), src_store.block_size())),
                )?;
                src_store.copy_to(&mut dst_store)?;
                Ok((dst_dir_fd, dst_store))
            })();
            ro.close(zfs, mount);
            let (dst_dir_fd, mut dst_store) = copy_res?;
            // Set strata:in_progress only after copy_to completes so a crash mid-copy cleanly re-copies.
            zfs.set_props(&target_ds, &[(IN_PROGRESS_PROP, next_gen_s.as_str())])?;
            if dst_store.logical_size() != geom.size_bytes {
                dst_store.resize(geom.size_bytes)?;
            }
            Ok((dst_dir_fd, dst_store))
        })();
        let (dst_dir_fd, dst_store) = match setup_res {
            Ok(v) => v,
            Err(e) => {
                let _ = rollback_block_member(zfs, mount, &target_ds, true);
                return Err(e);
            }
        };
        return Ok(OpenedBlockWrite {
            target_ds,
            generation: server_gen,
            head: Some(rebase_head),
            in_progress: false,
            rebase_pending: true,
            dir_fd: dst_dir_fd,
            store: dst_store,
        });
    }

    let (target_ds, is_existing_head) = match set.head() {
        Some((head_ds, _)) => (head_ds.clone(), true),
        None => (format!("{client_blk}/{source}"), false),
    };
    if !is_existing_head {
        if zfs.exists(&target_ds)? {
            // Leftover Gen-1 dataset from a crash before strata:in_progress or between inherit and snapshot.
            destroy_uncommitted_block_ds(zfs, mount, &target_ds)?;
        }
        ensure_block_dataset(zfs, cfg, client, source, &target_ds)?;
    } else {
        let snaps = zfs.snapshots(&target_ds, &[])?;
        if snaps.last().is_some_and(|s| parse_ckpt_snapshot_name(&s.name).is_some()) {
            // Previous session cleared strata:in_progress after a checkpoint but crashed before
            // taking the committed snapshot; roll back to the committed head.
            rollback_block_member(zfs, mount, &target_ds, false)?;
        } else if snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_some()) {
            // Committed snapshot landed, then crashed before destroying older @ckpt-* snapshots.
            destroy_ckpt_snapshots(zfs, &target_ds, false)?;
        }
    }
    let setup_res = (|| -> Result<(OwnedFd, BlockStore), BlockOpenError> {
        let dir_fd = mount.mount_open(zfs, &target_ds, false)?;
        // Mark strata:in_progress before modifying any backing file so a crash always triggers
        // rollback + rebuild_l1_from_l0().
        zfs.set_props(&target_ds, &[(IN_PROGRESS_PROP, next_gen_s.as_str())])?;
        let mut store = BlockStore::open_at(dir_fd.as_fd(), false, Some((geom.size_bytes, geom.block_size)))?;
        if store.block_size() != geom.block_size {
            return Err(BlockOpenError::Conflict(format!(
                "source {source} uses block_size {}, got {}",
                store.block_size(),
                geom.block_size
            )));
        }
        if store.logical_size() != geom.size_bytes {
            store.resize(geom.size_bytes)?;
        }
        Ok((dir_fd, store))
    })();
    let (dir_fd, store) = match setup_res {
        Ok(v) => v,
        Err(e) => {
            let _ = rollback_block_member(zfs, mount, &target_ds, !is_existing_head);
            return Err(e);
        }
    };
    Ok(OpenedBlockWrite {
        target_ds,
        generation: server_gen,
        head: head_ref,
        in_progress: false,
        rebase_pending: false,
        dir_fd,
        store,
    })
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
    if zfs.snapshots(ds, &[])?.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
        return Err(BlockOpenError::Internal(anyhow::anyhow!(
            "uncommitted disk dataset {ds} already exists with snapshots"
        )));
    }
    for c in zfs.children(ds)? {
        if zfs.snapshots(&c, &[])?.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
            return Err(BlockOpenError::Internal(anyhow::anyhow!(
                "uncommitted disk partition {c} already exists with snapshots"
            )));
        }
        destroy_ckpt_snapshots(zfs, &c, false)?;
        mount.unmount(zfs, &c)?;
        zfs.destroy(&c)?;
    }
    destroy_ckpt_snapshots(zfs, ds, false)?;
    mount.unmount(zfs, ds)?;
    zfs.destroy(ds)?;
    Ok(())
}

pub fn open_disk_write(
    zfs: &dyn Zfs,
    mount: &MountClient,
    cfg: &ServerConfig,
    client: &str,
    source: &str,
) -> Result<OpenedDiskWrite, BlockOpenError> {
    let client_blk = cfg.client_blk(client);
    if !zfs.exists(&client_blk)? {
        return Err(BlockOpenError::NotFound(format!(
            "no block dataset tree for client {client}; strata-init creates it"
        )));
    }
    let set = SourceSet::load(zfs, &client_blk, source)?;
    let pending_rebase = match inspect_block_rebase(zfs, &client_blk, &set)? {
        BlockRebaseState::None => None,
        BlockRebaseState::Stale => {
            zfs.inherit(&client_blk, &marker_prop(source))?;
            None
        }
        BlockRebaseState::Pending { origin_snap, head } => Some((origin_snap, head)),
    };
    if let Err(e) = finalize_head(zfs, &set) {
        log::warn!("{client_blk}/{source}: repairing holds: {e}");
    }
    let server_gen = set.generation();
    let next_gen = server_gen + 1;
    let next_gen_s = next_gen.to_string();
    let head_ref = set.head().map(|(_, s)| (s.name.clone(), s.guid));

    let mut in_progress_ds = None;
    for m in &set.members {
        if zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some() {
            in_progress_ds = Some(m.clone());
            break;
        }
    }

    if let Some(ip_ds) = in_progress_ds {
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
                if let Some(seq) = tip_ckpt {
                    // `@ckpt-0` is the clean rebase baseline; only `seq > 0` signals mid-partition resume.
                    if seq > 0 {
                        any_child_has_ckpt = true;
                    }
                    if let Err(e) = destroy_ckpt_snapshots(zfs, &c, true) {
                        log::warn!("{c}: destroying older ckpt snapshots during resume: {e}");
                    }
                } else if let Err(e) = destroy_ckpt_snapshots(zfs, &c, false) {
                    log::warn!("{c}: destroying stale ckpt snapshots during resume: {e}");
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
                destroy_ckpt_snapshots(zfs, &ip_ds, false)?;
                mount.unmount(zfs, &ip_ds)?;
                zfs.rollback(&ip_ds)?;
            } else if parent_has_ckpt {
                mount.unmount(zfs, &ip_ds)?;
                zfs.rollback(&ip_ds)?;
                if let Err(e) = destroy_ckpt_snapshots(zfs, &ip_ds, true) {
                    log::warn!("{ip_ds}: destroying older parent ckpt snapshots during resume: {e}");
                }
            }
            let dir_fd = mount.mount_open(zfs, &ip_ds, false)?;
            let rebase_pending = pending_rebase.is_some();
            let head = match pending_rebase {
                Some((_, rebase_head)) => rebase_head,
                None => head_ref,
            };
            return Ok(OpenedDiskWrite {
                target_ds: ip_ds,
                generation: server_gen,
                head,
                in_progress: any_child_has_ckpt,
                resumed_in_progress: true,
                rebase_pending,
                dir_fd,
            });
        }
    }

    if let Some((origin_snap, rebase_head)) = pending_rebase {
        let Some(rebase_head) = rebase_head else {
            return Err(BlockOpenError::NotFound(format!("rebase target {origin_snap} no longer exists")));
        };
        let Some((origin_parent_ds, snap_name)) = origin_snap.split_once('@') else {
            return Err(BlockOpenError::Internal(anyhow::anyhow!("malformed rebase target {origin_snap:?}")));
        };
        let target_ds = sibling(&client_blk, source, next_gen);
        check_part_ds_len(&target_ds).map_err(BlockOpenError::BadRequest)?;
        if zfs.exists(&target_ds)? {
            destroy_uncommitted_disk_ds(zfs, mount, &target_ds)?;
        }
        ensure_disk_dataset(zfs, cfg, client, source, &target_ds)?;
        let setup_res = (|| -> Result<OwnedFd, BlockOpenError> {
            // Mount parent first so copied partition mounts stay under the mounted ZFS parent.
            let dst_parent_fd = mount.mount_open(zfs, &target_ds, false)?;
            let layout_bytes = {
                let ro_parent = RoClone::create(zfs, mount, &cfg.clones_root(), &origin_snap)?;
                let res = read_layout_at(ro_parent.dir_fd.as_fd());
                ro_parent.close(zfs, mount);
                res.map_err(anyhow::Error::from)?
            };
            write_layout_atomic(dst_parent_fd.as_fd(), &layout_bytes)?;

            let mut baseline_snaps = vec![full(&target_ds, &ckpt_snapshot_name(0))];
            for child_ds in zfs.children(origin_parent_ds)? {
                if !zfs.snapshots(&child_ds, &[])?.iter().any(|s| s.name == snap_name) {
                    continue;
                }
                let Some(part_name) = child_ds.rsplit('/').next().filter(|p| valid_name(p)) else {
                    continue;
                };
                let dst_part_ds = format!("{target_ds}/{part_name}");
                check_part_ds_len(&dst_part_ds).map_err(BlockOpenError::BadRequest)?;
                ensure_block_dataset(zfs, cfg, client, source, &dst_part_ds)?;
                let origin_part_snap = full(&child_ds, snap_name);
                let ro = RoClone::create(zfs, mount, &cfg.clones_root(), &origin_part_snap)?;
                let copy_res = (|| -> Result<(), BlockOpenError> {
                    let mut src_store = BlockStore::open_at(ro.dir_fd.as_fd(), true, None)?;
                    let dst_part_fd = mount.mount_open(zfs, &dst_part_ds, false)?;
                    let mut dst_store = BlockStore::open_at(
                        dst_part_fd.as_fd(),
                        false,
                        Some((src_store.logical_size(), src_store.block_size())),
                    )?;
                    src_store.copy_to(&mut dst_store)?;
                    dst_store.set_writable(false)?;
                    Ok(())
                })();
                ro.close(zfs, mount);
                copy_res?;
                baseline_snaps.push(full(&dst_part_ds, &ckpt_snapshot_name(0)));
            }
            // Atomically snapshot `<disk>.g<N>@ckpt-0` + every copied child `@ckpt-0` strictly
            // before setting `strata:in_progress` so crash-resume rolls unstarted copied
            // partitions back to `@ckpt-0` instead of destroying them.
            zfs.snapshot(&baseline_snaps, &[])?;
            // Set strata:in_progress only after layout + all partition copies + `@ckpt-0` baseline
            // complete so a crash mid-copy cleanly tears down and re-copies the sibling.
            zfs.set_props(&target_ds, &[(IN_PROGRESS_PROP, next_gen_s.as_str())])?;
            Ok(dst_parent_fd)
        })();
        let dst_parent_fd = match setup_res {
            Ok(fd) => fd,
            Err(e) => {
                let _ = rollback_disk_member(zfs, mount, &target_ds, true);
                return Err(e);
            }
        };
        return Ok(OpenedDiskWrite {
            target_ds,
            generation: server_gen,
            head: Some(rebase_head),
            in_progress: false,
            resumed_in_progress: false,
            rebase_pending: true,
            dir_fd: dst_parent_fd,
        });
    }

    let (target_ds, is_existing_head) = match set.head() {
        Some((head_ds, _)) => (head_ds.clone(), true),
        None => (format!("{client_blk}/{source}"), false),
    };
    check_part_ds_len(&target_ds).map_err(BlockOpenError::BadRequest)?;
    if !is_existing_head {
        if zfs.exists(&target_ds)? {
            destroy_uncommitted_disk_ds(zfs, mount, &target_ds)?;
        }
        ensure_disk_dataset(zfs, cfg, client, source, &target_ds)?;
    } else {
        let parent_snaps = zfs.snapshots(&target_ds, &[])?;
        let mut tip_ckpt = parent_snaps.last().is_some_and(|s| parse_ckpt_snapshot_name(&s.name).is_some());
        let mut any_ckpt = parent_snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_some());
        let children = zfs.children(&target_ds)?;
        for c in &children {
            let csnaps = zfs.snapshots(c, &[])?;
            if csnaps.last().is_some_and(|s| parse_ckpt_snapshot_name(&s.name).is_some()) {
                tip_ckpt = true;
            }
            if csnaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_some()) {
                any_ckpt = true;
            }
        }
        if tip_ckpt {
            rollback_disk_member(zfs, mount, &target_ds, false)?;
        } else if any_ckpt {
            destroy_ckpt_snapshots(zfs, &target_ds, false)?;
            for c in &children {
                destroy_ckpt_snapshots(zfs, c, false)?;
            }
        }
    }
    let setup_res = (|| -> Result<OwnedFd, BlockOpenError> {
        let dir_fd = mount.mount_open(zfs, &target_ds, false)?;
        zfs.set_props(&target_ds, &[(IN_PROGRESS_PROP, next_gen_s.as_str())])?;
        Ok(dir_fd)
    })();
    let dir_fd = match setup_res {
        Ok(fd) => fd,
        Err(e) => {
            let _ = rollback_disk_member(zfs, mount, &target_ds, !is_existing_head);
            return Err(e);
        }
    };
    Ok(OpenedDiskWrite {
        target_ds,
        generation: server_gen,
        head: head_ref,
        in_progress: false,
        resumed_in_progress: false,
        rebase_pending: false,
        dir_fd,
    })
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
) -> Result<(OwnedFd, BlockStore, bool), BlockOpenError> {
    let part_ds = format!("{parent_ds}/{part}");
    check_part_ds_len(&part_ds).map_err(BlockOpenError::BadRequest)?;

    let existed = zfs.exists(&part_ds)?;
    let tip_ckpt_seq = if existed {
        zfs.snapshots(&part_ds, &[])?.last().and_then(|s| parse_ckpt_snapshot_name(&s.name))
    } else {
        None
    };
    // `@ckpt-0` is the clean rebase baseline; only `seq > 0` signals a mid-partition resume.
    let has_ckpt = tip_ckpt_seq.is_some_and(|seq| seq > 0);
    ensure_block_dataset(zfs, cfg, client, source, &part_ds)?;

    let dir_fd = mount.mount_open(zfs, &part_ds, false)?;
    let opened = match BlockStore::open_at(dir_fd.as_fd(), false, Some((geom.size_bytes, geom.block_size))) {
        Ok(mut store) => {
            if store.block_size() != geom.block_size {
                let actual = store.block_size();
                let _ = store.set_writable(false);
                drop(store);
                drop(dir_fd);
                return Err(BlockOpenError::Conflict(format!(
                    "partition {source}/{part} uses block_size {actual}, got {}",
                    geom.block_size
                )));
            }
            if has_ckpt || resumed_in_progress {
                match store.rebuild_l1_from_l0() {
                    Ok(()) => Ok(store),
                    Err(e @ (strata_blockio::Error::Corrupt(_) | strata_blockio::Error::InvalidHeader(_))) => {
                        drop(store);
                        Err(e)
                    }
                    Err(e) => {
                        let _ = store.set_writable(false);
                        drop(store);
                        drop(dir_fd);
                        return Err(e.into());
                    }
                }
            } else {
                Ok(store)
            }
        }
        Err(e @ (strata_blockio::Error::Corrupt(_) | strata_blockio::Error::InvalidHeader(_))) => Err(e),
        Err(e) => {
            let _ = set_files_readonly(dir_fd.as_fd());
            drop(dir_fd);
            return Err(e.into());
        }
    };

    let (dir_fd, mut store, in_progress) = match opened {
        Ok(store) => (dir_fd, store, has_ckpt),
        Err(e) => {
            log::warn!("{part_ds}: corrupt partition block store ({e}); recovering via rollback");
            drop(dir_fd);
            rollback_block_member(zfs, mount, &part_ds, true)?;
            ensure_block_dataset(zfs, cfg, client, source, &part_ds)?;
            let dir_fd = mount.mount_open(zfs, &part_ds, false)?;
            let store = match BlockStore::open_at(dir_fd.as_fd(), false, Some((geom.size_bytes, geom.block_size))) {
                Ok(s) => s,
                Err(e) => {
                    let _ = set_files_readonly(dir_fd.as_fd());
                    drop(dir_fd);
                    return Err(e.into());
                }
            };
            if store.block_size() != geom.block_size {
                let actual = store.block_size();
                let _ = store.set_writable(false);
                drop(store);
                drop(dir_fd);
                return Err(BlockOpenError::Conflict(format!(
                    "partition {source}/{part} uses block_size {actual}, got {}",
                    geom.block_size
                )));
            }
            (dir_fd, store, false)
        }
    };

    if store.logical_size() != geom.size_bytes
        && let Err(e) = store.resize(geom.size_bytes)
    {
        let _ = store.set_writable(false);
        drop(store);
        drop(dir_fd);
        return Err(e.into());
    }
    Ok((dir_fd, store, in_progress))
}

/// Puts the `strata-base` hold on the newest snapshot and takes it off every other one.
/// For Disk sources, mirrors the hold across all snapshotted child partitions of head and
/// releases previous holds across all children of all members. The new holds go on first, so
/// a crash in between leaves two holds, never none.
pub fn finalize_head(zfs: &dyn Zfs, set: &SourceSet) -> anyhow::Result<()> {
    let Some((head_ds, head)) = set.head() else { return Ok(()) };
    let is_disk = is_disk_source(zfs, set)?;
    let head_full = full(head_ds, &head.name);
    zfs.hold(&head_full, BASE_HOLD)?;
    if is_disk {
        for child in zfs.children(head_ds)? {
            if zfs.snapshots(&child, &[])?.iter().any(|s| s.name == head.name) {
                zfs.hold(&full(&child, &head.name), BASE_HOLD)?;
            }
        }
    }
    fault::point("zfsd.finalize.held");
    for (ds, s) in &set.snaps[..set.snaps.len() - 1] {
        if s.userrefs > 0 {
            zfs.release(&full(ds, &s.name), BASE_HOLD)?;
        }
    }
    if is_disk {
        for m in &set.members {
            for child in zfs.children(m)? {
                for s in zfs.snapshots(&child, &[])? {
                    let is_current_head = m == head_ds && s.name == head.name;
                    if !is_current_head && s.userrefs > 0 {
                        zfs.release(&full(&child, &s.name), BASE_HOLD)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Applies retention across the set, then destroys members left with no snapshots at all
/// (an abandoned sibling whose snapshots were all pruned). For Disk sources, checks `has_clones`
/// across parent and all snapshotted children, destroys each generation via one atomic
/// `destroy_snapshots_atomic` call, prunes 0-snapshot removed-partition children, and unmounts
/// and destroys children strictly before their parent sibling. Returns what was destroyed.
pub fn prune(
    zfs: &dyn Zfs,
    mount: Option<&MountClient>,
    set: &SourceSet,
    policy: Retention,
    now: i64,
) -> anyhow::Result<Vec<String>> {
    let cands: Vec<Candidate> = set
        .snaps
        .iter()
        .map(|(_, s)| Candidate { name: s.name.clone(), creation: s.creation, createtxg: s.createtxg })
        .collect();
    let planned = plan(&cands, policy, now);
    let is_disk = is_disk_source(zfs, set)?;
    let mut gone: Vec<String> = Vec::new();

    if is_disk {
        for snap_name in planned {
            let Some((member_ds, parent_snap)) = set.find(&snap_name) else { continue };
            if parent_snap.has_clones {
                continue;
            }
            let mut targets = vec![full(member_ds, &snap_name)];
            let mut any_cloned = false;
            for child in zfs.children(member_ds)? {
                if let Some(cs) = zfs.snapshots(&child, &[])?.into_iter().find(|s| s.name == snap_name) {
                    if cs.has_clones {
                        any_cloned = true;
                        break;
                    }
                    targets.push(full(&child, &snap_name));
                }
            }
            if any_cloned {
                log::info!("retention kept {}: partition snapshot has clones", full(member_ds, &snap_name));
                continue;
            }
            match zfs.destroy_snapshots_atomic(&targets) {
                Ok(()) => gone.extend(targets),
                Err(e) => log::info!("retention kept {}: {e}", full(member_ds, &snap_name)),
            }
        }

        // Prune 0-committed-snapshot removed-partition children across all non-in-progress members.
        for m in &set.members {
            if zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some() {
                continue;
            }
            for child in zfs.children(m)? {
                let csnaps = zfs.snapshots(&child, &[])?;
                if csnaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
                    continue;
                }
                if !csnaps.is_empty()
                    && let Err(e) = destroy_ckpt_snapshots(zfs, &child, false)
                {
                    log::info!("kept empty partition {child}: destroying leftover ckpt snapshots failed: {e}");
                    continue;
                }
                if let Some(mc) = mount
                    && let Err(e) = mc.unmount(zfs, &child)
                {
                    log::info!("kept empty partition {child}: unmount failed: {e}");
                    continue;
                }
                match zfs.destroy(&child) {
                    Ok(()) => gone.push(child),
                    Err(e) => log::info!("kept empty partition {child}: {e}"),
                }
            }
        }
    } else {
        let doomed: Vec<String> = planned
            .into_iter()
            .filter_map(|n| set.find(&n))
            .filter(|(_, s)| !s.has_clones)
            .map(|(ds, s)| full(ds, &s.name))
            .collect();
        let failed = zfs.destroy_snapshots(&doomed)?;
        for (name, err) in &failed {
            log::info!("retention kept {name}: {err}");
        }
        gone.extend(doomed.into_iter().filter(|d| !failed.iter().any(|(f, _)| f == d)));
    }

    let head_ds = set.head().map(|(d, _)| d.as_str());
    for m in &set.members {
        if Some(m.as_str()) == head_ds
            || zfs.get_prop(m, "receive_resume_token")?.is_some()
            || zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some()
        {
            continue;
        }
        let snaps = zfs.snapshots(m, &[])?;
        if snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
            continue;
        }
        if is_disk && !zfs.children(m)?.is_empty() {
            // Remaining children could not be removed above; never unmount or destroy the parent.
            continue;
        }
        if !snaps.is_empty()
            && let Err(e) = destroy_ckpt_snapshots(zfs, m, false)
        {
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

    #[test]
    fn locate_source_enforces_ds_blk_disjointness() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/nas", &[]).unwrap();
        z.create("tank/strata/nas/ds", &[]).unwrap();
        z.create("tank/strata/nas/blk", &[]).unwrap();
        z.create("tank/strata/nas/ds/home", &[]).unwrap();
        z.create("tank/strata/nas/blk/vm1", &[]).unwrap();

        assert!(matches!(
            locate_source(&z, "tank/strata/nas/ds", "tank/strata/nas/blk", "home").unwrap(),
            LocatedSource::Dataset(_)
        ));
        assert!(matches!(
            locate_source(&z, "tank/strata/nas/ds", "tank/strata/nas/blk", "vm1").unwrap(),
            LocatedSource::Block(_)
        ));
        assert!(matches!(
            locate_source(&z, "tank/strata/nas/ds", "tank/strata/nas/blk", "missing").unwrap(),
            LocatedSource::None
        ));

        // Same source name in both ds/ and blk/ must report Collision.
        z.create("tank/strata/nas/blk/home", &[]).unwrap();
        assert!(matches!(
            locate_source(&z, "tank/strata/nas/ds", "tank/strata/nas/blk", "home").unwrap(),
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
        finalize_head(&z, &SourceSet::load(&z, "p/ds", "d").unwrap()).unwrap();
        z.snapshot(&["p/ds/d@strata-20260101T000001Z-g2".into(), "p/ds/d@other".into()], &[]).unwrap();
        let set = SourceSet::load(&z, "p/ds", "d").unwrap();
        assert_eq!(set.snaps.len(), 2);
        finalize_head(&z, &set).unwrap();
        assert!(z.holds("p/ds/d@strata-20260101T000000Z-g1").unwrap().is_empty());
        assert_eq!(z.holds("p/ds/d@strata-20260101T000001Z-g2").unwrap(), vec![BASE_HOLD]);
        let destroyed =
            prune(&z, None, &set, Retention { keep: 1, dailies: 0 }, strata_proto::names::unix_now()).unwrap();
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
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/nas", &[]).unwrap();
        z.create("tank/strata/nas/blk", &[]).unwrap();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "clients": {"nas": {"publicKeys": [strata_proto::crypto::Ed25519Seed::generate().public_key().encode()]}}
        }))
        .unwrap();
        let mount = MountClient::Direct;
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };

        // 0-snapshot crash mid-init_new leaving 0-byte `hashes` with strata:in_progress set.
        z.create("tank/strata/nas/blk/vm1", &[]).unwrap();
        z.set_props("tank/strata/nas/blk/vm1", &[(IN_PROGRESS_PROP, "1")]).unwrap();
        let ds_dir = z.dataset_dir("tank/strata/nas/blk/vm1").unwrap();
        std::fs::write(ds_dir.join("hashes"), b"").unwrap();
        let mut opened = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom).ok().unwrap();
        assert!(!opened.in_progress);
        let b0 = vec![0x42u8; 4096];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        opened.store.write_extent(0, &b0, &[h0]).unwrap();
        opened.store.checkpoint().unwrap();
        drop(opened);
        z.inherit("tank/strata/nas/blk/vm1", IN_PROGRESS_PROP).unwrap();
        z.snapshot(&["tank/strata/nas/blk/vm1@strata-20260101T000000Z-g1".into()], &[]).unwrap();

        // Crash on gen 2 leaving truncated `hashes` on a committed member rolls back to g1 cleanly.
        z.set_props("tank/strata/nas/blk/vm1", &[(IN_PROGRESS_PROP, "2")]).unwrap();
        let ds_dir = z.dataset_dir("tank/strata/nas/blk/vm1").unwrap();
        std::fs::write(ds_dir.join("hashes"), b"bad").unwrap();
        let mut reopened = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom).ok().unwrap();
        assert!(!reopened.in_progress);
        assert_eq!(reopened.generation, 1);
        let mut out = Vec::new();
        assert_eq!(reopened.store.read_block(0, &mut out).unwrap(), h0);
        assert_eq!(out, b0);
    }

    #[test]
    fn ckpt_rollback_reverts_uncheckpointed_writes_on_resume() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/nas", &[]).unwrap();
        z.create("tank/strata/nas/blk", &[]).unwrap();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "clients": {"nas": {"publicKeys": [strata_proto::crypto::Ed25519Seed::generate().public_key().encode()]}}
        }))
        .unwrap();
        let mount = MountClient::Direct;
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b0 = vec![0xAAu8; 4096];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let b1 = vec![0xBBu8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);

        // 1. Checkpoint block 0 into @ckpt-1, write uncheckpointed block 1 (data written while
        //    hashes remain zero), then crash without committing.
        let mut opened = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom).ok().unwrap();
        opened.store.write_extent(0, &b0, &[h0]).unwrap();
        opened.store.checkpoint().unwrap();
        take_ckpt_snapshot(&z, &opened.target_ds).unwrap();
        opened.store.write_extent(4096, &b1, &[h1]).unwrap();
        drop(opened);

        // @ckpt-* is invisible to SourceSet::load (never treated as user snapshot or head).
        let set = SourceSet::load(&z, "tank/strata/nas/blk", "vm1").unwrap();
        assert!(set.snaps.is_empty());

        // Resume rolls back to @ckpt-1: block 0 preserved, uncheckpointed block 1 reverted to zero.
        let mut resumed = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom).ok().unwrap();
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
        take_ckpt_snapshot(&z, &resumed.target_ds).unwrap();
        let names: Vec<String> = z.snapshots(&resumed.target_ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["ckpt-2"]);
        let ds = resumed.target_ds.clone();
        drop(resumed);
        rollback_block_member(&z, &mount, &ds, true).unwrap();
        assert!(!z.exists(&ds).unwrap());

        // 2. Crash before first checkpoint on a 0-snapshot source re-initializes cleanly.
        let mut fresh = open_block_write(&z, &mount, &cfg, "nas", "vm2", geom).ok().unwrap();
        fresh.store.write_extent(0, &b0, &[h0]).unwrap();
        drop(fresh);
        let mut reinit = open_block_write(&z, &mount, &cfg, "nas", "vm2", geom).ok().unwrap();
        assert!(!reinit.in_progress);
        assert_eq!(reinit.store.read_block(0, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn open_block_write_cleans_gen1_uncommitted_and_stale_ckpt() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/nas", &[]).unwrap();
        z.create("tank/strata/nas/blk", &[]).unwrap();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "clients": {"nas": {"publicKeys": [strata_proto::crypto::Ed25519Seed::generate().public_key().encode()]}}
        }))
        .unwrap();
        let mount = MountClient::Direct;
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b0 = vec![0xAAu8; 4096];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let b1 = vec![0xBBu8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);
        let mut out = Vec::new();

        // 1. Gen-1 crash between inherit(strata:in_progress) and snapshot leaves dataset + @ckpt-1.
        let mut g1 = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom).ok().unwrap();
        let ds = g1.target_ds.clone();
        g1.store.write_extent(0, &b0, &[h0]).unwrap();
        g1.store.checkpoint().unwrap();
        take_ckpt_snapshot(&z, &ds).unwrap();
        drop(g1);
        z.inherit(&ds, IN_PROGRESS_PROP).unwrap();

        let mut clean = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom).ok().unwrap();
        assert!(!clean.in_progress);
        assert!(z.snapshots(&ds, &[]).unwrap().is_empty());
        assert_eq!(clean.store.read_block(0, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        assert!(out.iter().all(|&b| b == 0));

        // Commit gen 1 with block 0.
        clean.store.write_extent(0, &b0, &[h0]).unwrap();
        clean.store.checkpoint().unwrap();
        drop(clean);
        z.inherit(&ds, IN_PROGRESS_PROP).unwrap();
        z.snapshot(&[full(&ds, "strata-20260101T000000Z-g1")], &[]).unwrap();

        // 2. Existing-head crash after @ckpt-1 + inherit before g2 snapshot rolls back to g1.
        let mut g2 = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom).ok().unwrap();
        g2.store.write_extent(4096, &b1, &[h1]).unwrap();
        g2.store.checkpoint().unwrap();
        take_ckpt_snapshot(&z, &ds).unwrap();
        drop(g2);
        z.inherit(&ds, IN_PROGRESS_PROP).unwrap();

        let mut g2_retry = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom).ok().unwrap();
        assert!(!g2_retry.in_progress);
        assert_eq!(g2_retry.store.read_block(0, &mut out).unwrap(), h0);
        assert_eq!(g2_retry.store.read_block(1, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        let names: Vec<String> = z.snapshots(&ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["strata-20260101T000000Z-g1"]);

        // 3. Existing-head crash after g2 snapshot before destroying older @ckpt-1 prunes @ckpt-1.
        g2_retry.store.write_extent(4096, &b1, &[h1]).unwrap();
        g2_retry.store.checkpoint().unwrap();
        take_ckpt_snapshot(&z, &ds).unwrap();
        drop(g2_retry);
        z.inherit(&ds, IN_PROGRESS_PROP).unwrap();
        z.snapshot(&[full(&ds, "strata-20260101T000001Z-g2")], &[]).unwrap();

        let mut g3 = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom).ok().unwrap();
        assert_eq!(g3.generation, 2);
        assert_eq!(g3.store.read_block(1, &mut out).unwrap(), h1);
        let names: Vec<String> = z.snapshots(&ds, &[]).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["strata-20260101T000000Z-g1", "strata-20260101T000001Z-g2"]);
    }

    #[test]
    fn check_block_head_reports_head_rebase_and_in_progress_read_only() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/nas", &[]).unwrap();
        z.create("tank/strata/nas/blk", &[]).unwrap();
        z.create("tank/strata/nas/blk/vm1", &[]).unwrap();
        let s1 = "strata-20260101T000000Z-g1";
        let s2 = "strata-20260101T000001Z-g2";
        z.snapshot(&[full("tank/strata/nas/blk/vm1", s1)], &[]).unwrap();
        z.snapshot(&[full("tank/strata/nas/blk/vm1", s2)], &[]).unwrap();

        let set = SourceSet::load(&z, "tank/strata/nas/blk", "vm1").unwrap();
        let info = check_block_head_of(&z, "tank/strata/nas/blk", &set).unwrap();
        assert_eq!((info.server_gen, info.head.as_deref(), info.in_progress), (2, Some(s2), false));

        // Active pending rebase onto s1 reports s1 without mutating properties.
        let marker = format!("2 {}", full("tank/strata/nas/blk/vm1", s1));
        z.set_props("tank/strata/nas/blk", &[("strata:rebase:vm1", marker.as_str())]).unwrap();
        let info = check_block_head_of(&z, "tank/strata/nas/blk", &set).unwrap();
        assert_eq!((info.server_gen, info.head.as_deref(), info.in_progress), (2, Some(s1), false));
        assert_eq!(z.get_prop("tank/strata/nas/blk", "strata:rebase:vm1").unwrap().as_deref(), Some(marker.as_str()));

        // Pending rebase whose target snapshot vanished fails closed with head=None.
        let missing = "2 tank/strata/nas/blk/vm1@strata-20260101T000000Z-g99";
        z.set_props("tank/strata/nas/blk", &[("strata:rebase:vm1", missing)]).unwrap();
        let info = check_block_head_of(&z, "tank/strata/nas/blk", &set).unwrap();
        assert_eq!((info.server_gen, info.head, info.in_progress), (2, None, false));

        // Stale rebase marker (recorded_gen < current gen) reports active head and stays untouched.
        let stale = format!("1 {}", full("tank/strata/nas/blk/vm1", s1));
        z.set_props("tank/strata/nas/blk", &[("strata:rebase:vm1", stale.as_str())]).unwrap();
        let info = check_block_head_of(&z, "tank/strata/nas/blk", &set).unwrap();
        assert_eq!((info.server_gen, info.head.as_deref(), info.in_progress), (2, Some(s2), false));
        assert_eq!(z.get_prop("tank/strata/nas/blk", "strata:rebase:vm1").unwrap().as_deref(), Some(stale.as_str()));

        // strata:in_progress on any member sets in_progress=true.
        z.set_props("tank/strata/nas/blk/vm1", &[(IN_PROGRESS_PROP, "3")]).unwrap();
        let info = check_block_head_of(&z, "tank/strata/nas/blk", &set).unwrap();
        assert!(info.in_progress);
    }

    #[test]
    fn disk_commit_holds_prune_clone_protection_and_unmount_ebusy() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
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
        let mount = MountClient::Direct;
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
        let d1 = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        write_layout_atomic(d1.dir_fd.as_fd(), layout1).unwrap();
        assert!(matches!(
            locate_source(&z, "tank/strata/nas/ds", "tank/strata/nas/blk", "sysdisk").unwrap(),
            LocatedSource::Disk(_)
        ));
        let (p1_fd, mut p1, p1_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &d1.target_ds, "p1_esp", geom, false)
                .ok()
                .unwrap();
        assert!(!p1_ip);
        let b_p1 = vec![0x11u8; 4096];
        p1.write_extent(0, &b_p1, &[strata_blockio::hash::canonical_hash(&b_p1)]).unwrap();
        p1.checkpoint().unwrap();
        p1.set_writable(false).unwrap();
        drop((p1, p1_fd));

        let (p2_fd, mut p2, p2_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &d1.target_ds, "p2_os", geom, false).ok().unwrap();
        assert!(!p2_ip);
        let b_p2 = vec![0x22u8; 4096];
        p2.write_extent(0, &b_p2, &[strata_blockio::hash::canonical_hash(&b_p2)]).unwrap();
        p2.checkpoint().unwrap();
        p2.set_writable(false).unwrap();
        drop((p2, p2_fd));

        // Fake::unmount must return EBUSY while any descendant partition is still mounted.
        let p1_ds = format!("{}/p1_esp", d1.target_ds);
        let p2_ds = format!("{}/p2_os", d1.target_ds);
        assert!(matches!(z.unmount(&d1.target_ds), Err(ZfsError::Busy(_))));
        z.unmount(&p1_ds).unwrap();
        assert!(matches!(z.unmount(&d1.target_ds), Err(ZfsError::Busy(_))));
        z.unmount(&p2_ds).unwrap();
        z.unmount(&d1.target_ds).unwrap();

        set_layout_readonly(d1.dir_fd.as_fd()).unwrap();
        let parent_ds = d1.target_ds.clone();
        drop(d1);
        z.inherit(&parent_ds, IN_PROGRESS_PROP).unwrap();
        let s1 = "strata-20260101T000000Z-g1";
        z.snapshot(&[full(&parent_ds, s1), full(&p1_ds, s1), full(&p2_ds, s1)], &[]).unwrap();
        let set1 = SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&z, &set1).unwrap();
        assert_eq!(z.holds(&full(&parent_ds, s1)).unwrap(), vec![BASE_HOLD]);
        assert_eq!(z.holds(&full(&p1_ds, s1)).unwrap(), vec![BASE_HOLD]);
        assert_eq!(z.holds(&full(&p2_ds, s1)).unwrap(), vec![BASE_HOLD]);

        // Gen 2: remove p2_os from layout; only parent + p1_esp are snapshotted at g2.
        let layout2 = br#"{"partitions":[{"partName":"p1_esp"}]}"#;
        let d2 = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        write_layout_atomic(d2.dir_fd.as_fd(), layout2).unwrap();
        let (p1_fd, mut p1, _) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &d2.target_ds, "p1_esp", geom, false)
                .ok()
                .unwrap();
        let b_p1_v2 = vec![0x33u8; 4096];
        p1.write_extent(0, &b_p1_v2, &[strata_blockio::hash::canonical_hash(&b_p1_v2)]).unwrap();
        p1.checkpoint().unwrap();
        p1.set_writable(false).unwrap();
        drop((p1, p1_fd));
        set_layout_readonly(d2.dir_fd.as_fd()).unwrap();
        drop(d2);
        z.inherit(&parent_ds, IN_PROGRESS_PROP).unwrap();
        let s2 = "strata-20260101T000001Z-g2";
        z.snapshot(&[full(&parent_ds, s2), full(&p1_ds, s2)], &[]).unwrap();
        let set2 = SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&z, &set2).unwrap();

        // BASE_HOLD moved to g2 on parent + p1_esp and released on g1 across parent + p1_esp + removed p2_os.
        assert_eq!(z.holds(&full(&parent_ds, s2)).unwrap(), vec![BASE_HOLD]);
        assert_eq!(z.holds(&full(&p1_ds, s2)).unwrap(), vec![BASE_HOLD]);
        assert!(z.holds(&full(&parent_ds, s1)).unwrap().is_empty());
        assert!(z.holds(&full(&p1_ds, s1)).unwrap().is_empty());
        assert!(z.holds(&full(&p2_ds, s1)).unwrap().is_empty());

        // Active RO clone on p2_os@g1 blocks atomic destruction and pruning of ALL g1 snapshots.
        let ro = RoClone::create(&z, &mount, &cfg.clones_root(), &full(&p2_ds, s1)).unwrap();
        assert!(z.destroy_snapshots_atomic(&[full(&parent_ds, s1), full(&p1_ds, s1), full(&p2_ds, s1)]).is_err());
        assert!(z.snapshots(&parent_ds, &[]).unwrap().iter().any(|s| s.name == s1));
        assert!(z.snapshots(&p1_ds, &[]).unwrap().iter().any(|s| s.name == s1));
        assert!(z.snapshots(&p2_ds, &[]).unwrap().iter().any(|s| s.name == s1));
        let gone_blocked =
            prune(&z, Some(&mount), &set2, Retention { keep: 1, dailies: 0 }, strata_proto::names::unix_now()).unwrap();
        assert!(gone_blocked.is_empty(), "cloned child must keep entire g1 generation alive: {gone_blocked:?}");

        // Closing the clone lets prune destroy g1 atomically AND unmount + destroy removed 0-snap p2_os.
        ro.close(&z, &mount);
        let gone =
            prune(&z, Some(&mount), &set2, Retention { keep: 1, dailies: 0 }, strata_proto::names::unix_now()).unwrap();
        assert!(gone.contains(&full(&parent_ds, s1)));
        assert!(gone.contains(&full(&p1_ds, s1)));
        assert!(gone.contains(&full(&p2_ds, s1)));
        assert!(gone.contains(&p2_ds), "0-snapshot removed partition must be destroyed: {gone:?}");
        assert!(!z.exists(&p2_ds).unwrap());
        assert!(z.exists(&p1_ds).unwrap());
    }

    #[test]
    fn disk_crash_resume_rebase_sibling_and_admin_forget() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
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
        let mount = MountClient::Direct;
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
        let d1 = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        let ds1 = d1.target_ds.clone();
        write_layout_atomic(d1.dir_fd.as_fd(), layout).unwrap();
        for (part, data, h) in [("p1_esp", &b_g1_p1, h_g1_p1), ("p2_os", &b_g1_p2, h_g1_p2)] {
            let (fd, mut st, _) =
                open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds1, part, geom, false).ok().unwrap();
            st.write_extent(0, data, &[h]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop((st, fd));
        }
        set_layout_readonly(d1.dir_fd.as_fd()).unwrap();
        drop(d1);
        z.inherit(&ds1, IN_PROGRESS_PROP).unwrap();
        let s1 = "strata-20260101T000000Z-g1";
        z.snapshot(&[full(&ds1, s1), full(&format!("{ds1}/p1_esp"), s1), full(&format!("{ds1}/p2_os"), s1)], &[])
            .unwrap();
        finalize_head(&z, &SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap()).unwrap();

        // Simulate mid-gen-2 crash across 3 children:
        // - p1_esp: checkpointed @ckpt-1 with b_ckpt at block 0, then uncheckpointed b_dirty at block 1.
        // - p2_os: modified without checkpoint (must roll back to committed @g1).
        // - p3_tmp: newly created 0-snapshot child (must be destroyed on resume).
        let d2 = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        let (p1_fd, mut p1, _) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds1, "p1_esp", geom, false).ok().unwrap();
        p1.write_extent(0, &b_ckpt, &[h_ckpt]).unwrap();
        p1.checkpoint().unwrap();
        take_ckpt_snapshot(&z, &format!("{ds1}/p1_esp")).unwrap();
        p1.write_extent(4096, &b_dirty, &[h_dirty]).unwrap();
        drop((p1, p1_fd));

        let (p2_fd, mut p2, _) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds1, "p2_os", geom, false).ok().unwrap();
        p2.write_extent(0, &b_dirty, &[h_dirty]).unwrap();
        drop((p2, p2_fd));

        let (p3_fd, mut p3, _) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds1, "p3_tmp", geom, false).ok().unwrap();
        p3.write_extent(0, &b_dirty, &[h_dirty]).unwrap();
        drop((p3, p3_fd));
        drop(d2);

        // Resume recovers all 3 children cleanly without EBUSY.
        let resumed = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        assert!(resumed.in_progress);
        assert!(resumed.resumed_in_progress);
        assert!(!z.exists(&format!("{ds1}/p3_tmp")).unwrap(), "0-snap orphan child must be destroyed");
        let mut out = Vec::new();
        let (p1_fd, mut p1, p1_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds1, "p1_esp", geom, resumed.resumed_in_progress)
                .ok()
                .unwrap();
        assert!(p1_ip);
        assert_eq!(p1.read_block(0, &mut out).unwrap(), h_ckpt);
        assert_eq!(p1.read_block(1, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        drop((p1, p1_fd));

        let (p2_fd, mut p2, p2_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds1, "p2_os", geom, resumed.resumed_in_progress)
                .ok()
                .unwrap();
        assert!(!p2_ip);
        assert_eq!(p2.read_block(0, &mut out).unwrap(), h_g1_p2);
        drop((p2, p2_fd));
        drop(resumed);

        // Explicit discard/abort rolls back all children (destroying @ckpt-1) + parent cleanly.
        rollback_disk_member(&z, &mount, &ds1, true).unwrap();
        assert!(z.get_prop(&ds1, IN_PROGRESS_PROP).unwrap().is_none());
        assert_eq!(z.snapshots(&format!("{ds1}/p1_esp"), &[]).unwrap().len(), 1);

        // Commit gen 2 with mutated p1_esp so rebase onto @g1 creates independent sibling sysdisk.g3.
        let d2b = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        let (p1_fd, mut p1, _) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds1, "p1_esp", geom, false).ok().unwrap();
        p1.write_extent(0, &b_dirty, &[h_dirty]).unwrap();
        p1.checkpoint().unwrap();
        p1.set_writable(false).unwrap();
        drop((p1, p1_fd));
        drop(d2b);
        z.inherit(&ds1, IN_PROGRESS_PROP).unwrap();
        let s2 = "strata-20260101T000001Z-g2";
        z.snapshot(&[full(&ds1, s2), full(&format!("{ds1}/p1_esp"), s2), full(&format!("{ds1}/p2_os"), s2)], &[])
            .unwrap();
        let set2 = SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&z, &set2).unwrap();

        set_block_rebase(&z, &mount, &set2, s1).unwrap();
        let rb = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        assert!(rb.rebase_pending);
        assert!(!rb.in_progress);
        assert_eq!(rb.target_ds, "tank/strata/nas/blk/sysdisk.g3");
        assert_eq!(z.get_prop(&rb.target_ds, KIND_PROP).unwrap().as_deref(), Some(KIND_DISK));
        assert_eq!(read_layout_at(rb.dir_fd.as_fd()).unwrap(), layout);
        let (p1_fd, mut p1, p1_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &rb.target_ds, "p1_esp", geom, false)
                .ok()
                .unwrap();
        assert!(!p1_ip, "@ckpt-0 baseline must not report in_progress=true");
        assert_eq!(p1.read_block(0, &mut out).unwrap(), h_g1_p1, "rebased sibling must copy g1 bytes");
        p1.checkpoint().unwrap();
        p1.set_writable(false).unwrap();
        drop((p1, p1_fd));
        let (p2_fd, mut p2, p2_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &rb.target_ds, "p2_os", geom, false).ok().unwrap();
        assert!(!p2_ip);
        assert_eq!(p2.read_block(0, &mut out).unwrap(), h_g1_p2);
        p2.checkpoint().unwrap();
        p2.set_writable(false).unwrap();
        drop((p2, p2_fd));
        set_layout_readonly(rb.dir_fd.as_fd()).unwrap();
        let ds3 = rb.target_ds.clone();
        drop(rb);
        z.inherit(&ds3, IN_PROGRESS_PROP).unwrap();
        let s3 = "strata-20260101T000002Z-g3";
        z.snapshot(&[full(&ds3, s3), full(&format!("{ds3}/p1_esp"), s3), full(&format!("{ds3}/p2_os"), s3)], &[])
            .unwrap();
        destroy_ckpt_snapshots(&z, &ds3, false).unwrap();
        for c in z.children(&ds3).unwrap() {
            destroy_ckpt_snapshots(&z, &c, false).unwrap();
        }
        finalize_block_rebase(&z, "tank/strata/nas/blk", "sysdisk").unwrap();
        let set3 = SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&z, &set3).unwrap();
        let gone =
            prune(&z, Some(&mount), &set3, Retention { keep: 1, dailies: 0 }, strata_proto::names::unix_now()).unwrap();
        assert!(gone.contains(&ds1), "abandoned older disk sibling must be destroyed after children: {gone:?}");
        assert!(!z.exists(&ds1).unwrap());
        assert!(z.exists(&ds3).unwrap());

        // admin::forget must unmount children before parent, release BASE_HOLD everywhere, and destroy all.
        z.mount(&ds3).unwrap();
        z.mount(&format!("{ds3}/p1_esp")).unwrap();
        z.mount(&format!("{ds3}/p2_os")).unwrap();
        crate::admin::forget(&cfg, &z, "nas/sysdisk", true).unwrap();
        assert!(!z.exists(&ds3).unwrap());
    }

    #[test]
    fn disk_rebase_mid_session_crash_preserves_ckpt0_baseline_partition() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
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
        let mount = MountClient::Direct;
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b_g1_p1 = vec![0x11u8; 4096];
        let h_g1_p1 = strata_blockio::hash::canonical_hash(&b_g1_p1);
        let b_g1_p2 = vec![0x22u8; 4096];
        let h_g1_p2 = strata_blockio::hash::canonical_hash(&b_g1_p2);
        let b_g2 = vec![0x33u8; 4096];
        let h_g2 = strata_blockio::hash::canonical_hash(&b_g2);
        let b_ckpt = vec![0xAAu8; 4096];
        let h_ckpt = strata_blockio::hash::canonical_hash(&b_ckpt);
        let b_dirty = vec![0xBBu8; 4096];
        let h_dirty = strata_blockio::hash::canonical_hash(&b_dirty);
        let layout = br#"{"partitions":[{"partName":"p1_esp"},{"partName":"p2_os"}]}"#;

        // Commit gen 1 and gen 2 on sysdisk.
        let d1 = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        let ds1 = d1.target_ds.clone();
        write_layout_atomic(d1.dir_fd.as_fd(), layout).unwrap();
        for (part, data, h) in [("p1_esp", &b_g1_p1, h_g1_p1), ("p2_os", &b_g1_p2, h_g1_p2)] {
            let (fd, mut st, _) =
                open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds1, part, geom, false).ok().unwrap();
            st.write_extent(0, data, &[h]).unwrap();
            st.checkpoint().unwrap();
            st.set_writable(false).unwrap();
            drop((st, fd));
        }
        drop(d1);
        z.inherit(&ds1, IN_PROGRESS_PROP).unwrap();
        let s1 = "strata-20260101T000000Z-g1";
        z.snapshot(&[full(&ds1, s1), full(&format!("{ds1}/p1_esp"), s1), full(&format!("{ds1}/p2_os"), s1)], &[])
            .unwrap();
        finalize_head(&z, &SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap()).unwrap();

        let d2 = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        let (p1_fd, mut p1, _) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds1, "p1_esp", geom, false).ok().unwrap();
        p1.write_extent(0, &b_g2, &[h_g2]).unwrap();
        p1.checkpoint().unwrap();
        p1.set_writable(false).unwrap();
        drop((p1, p1_fd));
        drop(d2);
        z.inherit(&ds1, IN_PROGRESS_PROP).unwrap();
        let s2 = "strata-20260101T000001Z-g2";
        z.snapshot(&[full(&ds1, s2), full(&format!("{ds1}/p1_esp"), s2), full(&format!("{ds1}/p2_os"), s2)], &[])
            .unwrap();
        let set2 = SourceSet::load(&z, "tank/strata/nas/blk", "sysdisk").unwrap();
        finalize_head(&z, &set2).unwrap();

        // Rebase onto g1: creates sysdisk.g3 with @ckpt-0 on parent, p1_esp, and p2_os.
        set_block_rebase(&z, &mount, &set2, s1).unwrap();
        let rb = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        let ds3 = rb.target_ds.clone();
        assert_eq!(ds3, "tank/strata/nas/blk/sysdisk.g3");
        assert!(!rb.in_progress);
        assert_eq!(z.snapshots(&ds3, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec!["ckpt-0"]);

        // Partition 1 reaches @ckpt-1 (then uncheckpointed dirty block 1); partition 2 stays at @ckpt-0
        // (with an uncheckpointed write that must roll back to the copied g1 base bytes, not destroy p2_os).
        let (p1_fd, mut p1, p1_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds3, "p1_esp", geom, rb.resumed_in_progress)
                .ok()
                .unwrap();
        assert!(!p1_ip);
        p1.write_extent(0, &b_ckpt, &[h_ckpt]).unwrap();
        p1.checkpoint().unwrap();
        take_ckpt_snapshot(&z, &format!("{ds3}/p1_esp")).unwrap();
        p1.write_extent(4096, &b_dirty, &[h_dirty]).unwrap();
        drop((p1, p1_fd));

        let (p2_fd, mut p2, p2_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds3, "p2_os", geom, rb.resumed_in_progress)
                .ok()
                .unwrap();
        assert!(!p2_ip);
        p2.write_extent(0, &b_dirty, &[h_dirty]).unwrap();
        drop((p2, p2_fd));
        drop(rb);

        // Reconnect after mid-rebase crash: p1 resumes from @ckpt-1 (in_progress=true), while
        // p2 preserves its copied g1 base bytes from @ckpt-0 (in_progress=false).
        let resumed = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk").ok().unwrap();
        assert_eq!(resumed.target_ds, ds3);
        assert!(resumed.rebase_pending);
        assert!(resumed.in_progress);
        assert!(resumed.resumed_in_progress);

        let mut out = Vec::new();
        let (p1_fd, mut p1, p1_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds3, "p1_esp", geom, resumed.resumed_in_progress)
                .ok()
                .unwrap();
        assert!(p1_ip);
        assert_eq!(p1.read_block(0, &mut out).unwrap(), h_ckpt);
        assert_eq!(p1.read_block(1, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        drop((p1, p1_fd));

        let (p2_fd, mut p2, p2_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &ds3, "p2_os", geom, resumed.resumed_in_progress)
                .ok()
                .unwrap();
        assert!(!p2_ip, "partition with only @ckpt-0 must report in_progress=false");
        assert_eq!(p2.read_block(0, &mut out).unwrap(), h_g1_p2, "copied g1 base bytes must survive mid-rebase crash");
        assert_eq!(out, b_g1_p2);
        drop((p2, p2_fd));
        drop(resumed);

        // Explicit abort strips @ckpt-0 and @ckpt-1 and destroys the uncommitted rebase sibling.
        rollback_disk_member(&z, &mount, &ds3, true).unwrap();
        assert!(!z.exists(&ds3).unwrap());
    }

    #[test]
    fn crash_between_inherit_and_snapshot_rolls_back_1part_disk_and_ckptless_block() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/nas", &[]).unwrap();
        z.create("tank/strata/nas/blk", &[]).unwrap();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "clients": {"nas": {"publicKeys": [strata_proto::crypto::Ed25519Seed::generate().public_key().encode()]}}
        }))
        .unwrap();
        let mount = MountClient::Direct;
        let geom = BlockGeometry { size_bytes: 8192, block_size: 4096 };
        let b0 = vec![0x41u8; 4096];
        let h0 = strata_blockio::hash::canonical_hash(&b0);
        let b1 = vec![0x42u8; 4096];
        let h1 = strata_blockio::hash::canonical_hash(&b1);
        let mut out = Vec::new();

        // 1. Checkpoint-less Block source: commit g1, write g2 without mid-stream checkpoints,
        //    take pre-inherit tip @ckpt-*, clear IN_PROGRESS_PROP, then crash before snapshot.
        let mut b_g1 = open_block_write(&z, &mount, &cfg, "nas", "vol1", geom).ok().unwrap();
        let blk_ds = b_g1.target_ds.clone();
        b_g1.store.write_extent(0, &b0, &[h0]).unwrap();
        b_g1.store.checkpoint().unwrap();
        b_g1.store.set_writable(false).unwrap();
        drop(b_g1);
        take_ckpt_snapshot(&z, &blk_ds).unwrap();
        z.inherit(&blk_ds, IN_PROGRESS_PROP).unwrap();
        z.snapshot(&[full(&blk_ds, "strata-20260101T000000Z-g1")], &[]).unwrap();
        destroy_ckpt_snapshots(&z, &blk_ds, false).unwrap();

        let mut b_g2 = open_block_write(&z, &mount, &cfg, "nas", "vol1", geom).ok().unwrap();
        b_g2.store.write_extent(4096, &b1, &[h1]).unwrap();
        b_g2.store.checkpoint().unwrap();
        b_g2.store.set_writable(false).unwrap();
        drop(b_g2);
        take_ckpt_snapshot(&z, &blk_ds).unwrap();
        z.inherit(&blk_ds, IN_PROGRESS_PROP).unwrap();

        let mut b_reopen = open_block_write(&z, &mount, &cfg, "nas", "vol1", geom).ok().unwrap();
        assert!(!b_reopen.in_progress);
        assert_eq!(b_reopen.generation, 1);
        assert_eq!(b_reopen.store.read_block(0, &mut out).unwrap(), h0);
        assert_eq!(b_reopen.store.read_block(1, &mut out).unwrap(), strata_blockio::hash::HASH_ZERO);
        assert_eq!(
            z.snapshots(&blk_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            vec!["strata-20260101T000000Z-g1"]
        );
        drop(b_reopen);

        // 2. 1-partition Disk source: commit g1, mutate the lone partition in g2 without any
        //    mid-stream checkpoint, take pre-inherit @ckpt-* on partition + parent, clear
        //    IN_PROGRESS_PROP, then crash before atomic snapshot.
        let layout = br#"{"partitions":[{"partName":"p1_os"}]}"#;
        let d1 = open_disk_write(&z, &mount, &cfg, "nas", "disk1").ok().unwrap();
        let disk_ds = d1.target_ds.clone();
        let part_ds = format!("{disk_ds}/p1_os");
        write_layout_atomic(d1.dir_fd.as_fd(), layout).unwrap();
        let (pfd, mut pst, _) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "disk1", &disk_ds, "p1_os", geom, false).ok().unwrap();
        pst.write_extent(0, &b0, &[h0]).unwrap();
        pst.checkpoint().unwrap();
        pst.set_writable(false).unwrap();
        drop((pst, pfd));
        drop(d1);
        take_ckpt_snapshot(&z, &part_ds).unwrap();
        take_ckpt_snapshot(&z, &disk_ds).unwrap();
        z.inherit(&disk_ds, IN_PROGRESS_PROP).unwrap();
        let s1 = "strata-20260101T000000Z-g1";
        z.snapshot(&[full(&disk_ds, s1), full(&part_ds, s1)], &[]).unwrap();
        destroy_ckpt_snapshots(&z, &disk_ds, false).unwrap();
        destroy_ckpt_snapshots(&z, &part_ds, false).unwrap();

        let d2 = open_disk_write(&z, &mount, &cfg, "nas", "disk1").ok().unwrap();
        write_layout_atomic(d2.dir_fd.as_fd(), layout).unwrap();
        let (pfd, mut pst, _) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "disk1", &disk_ds, "p1_os", geom, false).ok().unwrap();
        pst.write_extent(0, &b1, &[h1]).unwrap();
        pst.checkpoint().unwrap();
        pst.set_writable(false).unwrap();
        drop((pst, pfd));
        drop(d2);
        take_ckpt_snapshot(&z, &part_ds).unwrap();
        take_ckpt_snapshot(&z, &disk_ds).unwrap();
        z.inherit(&disk_ds, IN_PROGRESS_PROP).unwrap();

        let d_reopen = open_disk_write(&z, &mount, &cfg, "nas", "disk1").ok().unwrap();
        assert!(!d_reopen.in_progress);
        assert_eq!(d_reopen.generation, 1);
        assert_eq!(z.snapshots(&disk_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec![s1]);
        assert_eq!(z.snapshots(&part_ds, &[]).unwrap().iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), vec![s1]);
        let (pfd, mut pst, p_ip) =
            open_disk_part_write(&z, &mount, &cfg, "nas", "disk1", &disk_ds, "p1_os", geom, false).ok().unwrap();
        assert!(!p_ip);
        assert_eq!(pst.read_block(0, &mut out).unwrap(), h0, "uncommitted g2 write must roll back to g1");
        assert_eq!(out, b0);
        drop((pst, pfd, d_reopen));
    }
}
