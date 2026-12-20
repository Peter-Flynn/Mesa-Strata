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
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{Mode, OFlags};
use strata_blockio::store::BlockStore;
use strata_proto::fault;
use strata_proto::msg::{BlockGeometry, ResumePoint, SnapshotInfo, SourceKind};
use strata_proto::names::{parse_server_snapshot_name, valid_name};
use strata_zfs::{DsType, Snap, Zfs, ZfsError};
use strata_zstream::token::ResumeToken;

use crate::config::{Retention, ServerConfig};
use crate::mountd::MountClient;
use crate::retention::{Candidate, plan};

pub const BASE_HOLD: &str = "strata-base";
pub const IN_PROGRESS_PROP: &str = "strata:in_progress";
pub const CKPT_SNAP_PREFIX: &str = "ckpt-";
pub const USER_PROPS: [&str; 4] = ["strata:gen", "strata:time", "strata:source", "strata:interval"];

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

pub enum LocatedSource {
    None,
    Dataset(SourceSet),
    Block(SourceSet),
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
        (false, true) => LocatedSource::Block(blk),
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

    for m in &set.members {
        if zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some() {
            rollback_block_member(zfs, mount, m, true)?;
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

pub enum BlockOpenError {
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
/// (an abandoned sibling whose snapshots were all pruned). For block sources (`mount.is_some()`),
/// unmounts empty siblings via `MountClient` before destroying. Returns what was destroyed.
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
            || zfs.get_prop(m, "receive_resume_token")?.is_some()
            || zfs.get_prop(m, IN_PROGRESS_PROP)?.is_some()
        {
            continue;
        }
        let snaps = zfs.snapshots(m, &[])?;
        if snaps.iter().any(|s| parse_ckpt_snapshot_name(&s.name).is_none()) {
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
}
