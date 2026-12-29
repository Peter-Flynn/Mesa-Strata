//! strata-server: the admin CLI (keygen, pubkey, restore-token, status, check-stale, scrub-report, forget).

use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::{Context, bail};
use serde::Serialize;
use strata_blockio::store::{BlockStore, BlockVerifyReport, MAX_VERIFY_MISMATCHES, VerifyMode};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken};
use strata_proto::fs::{atomic_write_file, read_bounded_secret_from};
use strata_proto::local::LocalSock;
use strata_proto::msg::SourceKind;
use strata_proto::names::{DurationError, parse_duration_secs, utc_readable, valid_name};
use strata_proto::zipc::{CloneOwner, ZReq, ZResp};
use strata_zfs::{PoolScrubStatus, ScanFunction, ScanState, Zfs, ZfsError};
use zeroize::Zeroizing;

use crate::auth::MAX_RESTORE_TOKEN_TTL_SECS;
use crate::config::ServerConfig;
use crate::mountd::MountClient;
use crate::ops::{
    BASE_HOLD, ClientSource, ListSourcesError, LocatedSource, PROP_INTERVAL, RoCloneGuard, SourceSet, SourceTree, full,
    has_base_hold_if_exists, list_client_sources, locate_source, parse_and_validate_layout, read_layout_at,
    rebase_prop, server_snap_time, sweep_clones,
};

pub struct SourceStatus {
    pub client: String,
    pub source: String,
    pub snapshots: usize,
    pub newest: Option<(String, i64)>,
    pub interval: Option<u64>,
    pub used: u64,
    pub configured: bool,
}

impl SourceStatus {
    pub fn stale(&self, now: i64) -> bool {
        if !self.configured && self.snapshots > 0 {
            return true;
        }
        match (&self.newest, self.interval) {
            (Some((_, t)), Some(i)) if i > 0 => i128::from(now) - i128::from(*t) > i128::from(i) * 2,
            _ => false,
        }
    }
}

pub fn collect(cfg: &ServerConfig, zfs: &dyn Zfs) -> anyhow::Result<Vec<SourceStatus>> {
    let root = cfg.root();
    let mut out = Vec::new();
    let client_datasets = match zfs.children(&root) {
        Ok(c) => c,
        Err(ZfsError::NotFound(_)) => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    for cds in client_datasets {
        let client = cds.rsplit('/').next().unwrap_or_default().to_string();
        if !valid_name(&client) {
            continue;
        }
        let ds_parent = cfg.client_ds(&client);
        let blk_parent = cfg.client_blk(&client);
        let sources = match list_client_sources(zfs, &ds_parent, &blk_parent) {
            Ok(s) => s,
            Err(ListSourcesError::Collision(dup)) => {
                bail!("client {client}: source {dup} exists under both ds/ and blk/");
            }
            Err(ListSourcesError::Zfs(e)) => return Err(e.into()),
        };

        for src in sources {
            let parent = match src.tree {
                SourceTree::Dataset => &ds_parent,
                SourceTree::Block => &blk_parent,
            };
            let set = SourceSet::load_from_members(zfs, parent, &src.name, src.members)?;
            if set.members.is_empty() {
                continue;
            }
            let newest = set.head().map(|(_, s)| s);
            out.push(SourceStatus {
                configured: cfg.clients.contains_key(&client),
                interval: newest.and_then(|s| s.props.get(PROP_INTERVAL)).and_then(|v| v.parse().ok()),
                newest: newest.map(|s| (s.name.clone(), server_snap_time(s))),
                snapshots: set.snaps.len(),
                used: src.used_bytes,
                client: client.clone(),
                source: src.name,
            });
        }
    }
    Ok(out)
}

pub fn status_table(st: &[SourceStatus], now: i64) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{:<16} {:<16} {:>5} {:<22} {:>12}  STATE", "CLIENT", "SOURCE", "SNAPS", "NEWEST", "USED");
    for x in st {
        let newest = x.newest.as_ref().map(|(_, t)| utc_readable(*t)).unwrap_or_else(|| "-".into());
        let state = match (x.configured, x.stale(now)) {
            (true, false) => "ok",
            (true, true) => "STALE",
            (false, false) => "unconfigured",
            (false, true) => "STALE (unconfigured)",
        };
        let _ =
            writeln!(s, "{:<16} {:<16} {:>5} {:<22} {:>12}  {state}", x.client, x.source, x.snapshots, newest, x.used);
    }
    s
}

fn prom_escape(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_journal_line(s: &str) -> String {
    s.chars().map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c }).collect()
}

pub fn textfile(st: &[SourceStatus], now: i64) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# TYPE strata_source_last_success_timestamp_seconds gauge");
    for x in st {
        if let Some((_, t)) = &x.newest {
            let _ = writeln!(
                s,
                "strata_source_last_success_timestamp_seconds{{client=\"{}\",source=\"{}\"}} {t}",
                prom_escape(&x.client),
                prom_escape(&x.source)
            );
        }
    }
    let _ = writeln!(s, "# TYPE strata_source_used_bytes gauge");
    for x in st {
        let _ = writeln!(
            s,
            "strata_source_used_bytes{{client=\"{}\",source=\"{}\"}} {}",
            prom_escape(&x.client),
            prom_escape(&x.source),
            x.used
        );
    }
    let _ = writeln!(s, "# TYPE strata_source_snapshots gauge");
    for x in st {
        let _ = writeln!(
            s,
            "strata_source_snapshots{{client=\"{}\",source=\"{}\"}} {}",
            prom_escape(&x.client),
            prom_escape(&x.source),
            x.snapshots
        );
    }
    let _ = writeln!(s, "# TYPE strata_source_stale gauge");
    for x in st {
        let _ = writeln!(
            s,
            "strata_source_stale{{client=\"{}\",source=\"{}\"}} {}",
            prom_escape(&x.client),
            prom_escape(&x.source),
            x.stale(now) as u8
        );
    }
    s
}

pub fn check_stale(cfg: &ServerConfig, zfs: &dyn Zfs, textfile_path: Option<&Path>) -> anyhow::Result<bool> {
    let st = collect(cfg, zfs)?;
    let t = strata_proto::names::unix_now();
    let mut any = false;
    for x in st.iter().filter(|x| x.stale(t)) {
        any = true;
        let newest = x.newest.as_ref().map(|(_, t)| utc_readable(*t)).unwrap_or_default();
        let note = if x.configured { "" } else { " (unconfigured)" };
        let line = sanitize_journal_line(&format!(
            "{}/{}{} is stale: newest snapshot from {newest}",
            x.client, x.source, note
        ));
        eprintln!("<4>{line}");
    }
    if let Some(p) = textfile_path {
        atomic_write_file(p, textfile(&st, t).as_bytes(), 0o644).with_context(|| format!("writing {}", p.display()))?;
    }
    Ok(any)
}

pub fn write_private_key(path: &Path, seed: &Ed25519Seed) -> anyhow::Result<()> {
    let encoded = seed.encode();
    let content = Zeroizing::new(format!("{}\n", *encoded));
    atomic_write_file(path, content.as_bytes(), 0o600).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

pub fn pubkey_from_path(path: Option<&Path>) -> anyhow::Result<Ed25519PublicKey> {
    let seed = match path {
        Some(p) if p != Path::new("-") => {
            Ed25519Seed::read_file(p).with_context(|| format!("reading {}", p.display()))?
        }
        _ => {
            const MAX_KEY_BYTES: usize = 4096;
            let raw = read_bounded_secret_from(std::io::stdin().lock(), MAX_KEY_BYTES, "private key on stdin")?;
            let text = std::str::from_utf8(&raw).context("private key on stdin is not valid UTF-8")?;
            Ed25519Seed::parse(text).map_err(anyhow::Error::msg)?
        }
    };
    Ok(seed.public_key())
}

pub fn parse_ttl(spec: &str) -> anyhow::Result<u64> {
    let secs = parse_duration_secs(spec).map_err(|e| match e {
        DurationError::Invalid => anyhow::anyhow!("invalid ttl {spec:?}"),
        DurationError::Overflow => anyhow::anyhow!("ttl {spec:?} overflows"),
    })?;
    if !(1..=MAX_RESTORE_TOKEN_TTL_SECS).contains(&secs) {
        bail!("ttl must be between 1s and {MAX_RESTORE_TOKEN_TTL_SECS}s");
    }
    Ok(secs)
}

fn admin_call(admin_socket: &Path, req: &ZReq) -> anyhow::Result<ZResp> {
    let sock = LocalSock::connect(admin_socket)
        .with_context(|| format!("connecting to zfsd admin socket {}", admin_socket.display()))?;
    let msg = req.encode()?;
    sock.send(&msg, &[])?;
    let r = sock.recv()?.context("zfsd closed the admin connection")?;
    Ok(ZResp::decode(&r.msg)?)
}

pub fn issue_restore_token(admin_socket: &Path, client: &str, ttl_secs: u64) -> anyhow::Result<Zeroizing<String>> {
    if !valid_name(client) {
        bail!("invalid client name {client:?}");
    }
    let token = RestoreToken::generate();
    let pubkey = token.derive_public_key();
    match admin_call(admin_socket, &ZReq::RegisterRestoreToken { client: client.into(), pubkey: pubkey.0, ttl_secs })? {
        ZResp::Ok => Ok(token.encode()),
        ZResp::Error { code, message } => bail!("server refused restore token ({code:?}): {message}"),
        other => bail!("unexpected reply from zfsd admin socket: {other:?}"),
    }
}

pub fn revoke_restore_tokens(admin_socket: &Path, client: &str) -> anyhow::Result<()> {
    if !valid_name(client) {
        bail!("invalid client name {client:?}");
    }
    match admin_call(admin_socket, &ZReq::RevokeRestoreTokens { client: client.into() })? {
        ZResp::Ok => Ok(()),
        ZResp::Error { code, message } => bail!("server refused revoke ({code:?}): {message}"),
        other => bail!("unexpected reply from zfsd admin socket: {other:?}"),
    }
}

pub fn forget(cfg: &ServerConfig, zfs: &dyn Zfs, target: &str, yes: bool) -> anyhow::Result<()> {
    let (client, source) = target.split_once('/').context("expected <client>/<source>")?;
    if !valid_name(client) || !valid_name(source) {
        bail!("invalid name {target:?}");
    }
    let client_ds = cfg.client_ds(client);
    let client_blk = cfg.client_blk(client);
    let (set, is_block, is_disk) = match locate_source(zfs, &client_ds, &client_blk, source)? {
        LocatedSource::Dataset(s, _) => (s, false, false),
        LocatedSource::Block(s) => (s, true, false),
        LocatedSource::Disk(s) => (s, true, true),
        LocatedSource::Collision { .. } => {
            bail!("{client}/{source} exists under both ds/ and blk/; resolve collision manually")
        }
        LocatedSource::None => bail!("{client}/{source} does not exist"),
    };
    if !yes {
        eprint!(
            "Destroy {} and all {} of its snapshots? Type the source name to confirm: ",
            set.members.join(", "),
            set.snaps.len()
        );
        std::io::stderr().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        if line.trim() != target && line.trim() != source {
            bail!("not confirmed");
        }
    }
    let mut to_release = Vec::new();
    for (ds, s) in &set.snaps {
        if s.userrefs > 0 {
            let snap = full(ds, &s.name);
            if has_base_hold_if_exists(zfs, &snap)? {
                to_release.push(snap);
            }
        }
    }
    let mut member_children = Vec::new();
    if is_disk {
        member_children.reserve(set.members.len());
        for m in &set.members {
            let children = zfs.children(m)?;
            for child in &children {
                for s in zfs.snapshots(child, &[])? {
                    if s.userrefs > 0 {
                        let snap = full(child, &s.name);
                        if has_base_hold_if_exists(zfs, &snap)? {
                            to_release.push(snap);
                        }
                    }
                }
            }
            member_children.push(children);
        }
    }
    if !to_release.is_empty() {
        zfs.release_many(&to_release, BASE_HOLD)?;
    }
    let _ = zfs.inherit(&set.client_ds, &rebase_prop(source));
    let mount = is_block.then(|| MountClient::for_config(cfg, zfs));
    let unmount_one = |mc: &MountClient, ds: &str| -> anyhow::Result<()> {
        if let Err(e) = mc.unmount(zfs, ds) {
            if rustix::process::geteuid().is_root() {
                // `zfs unmount` refuses `mountpoint=legacy` datasets; fall back to direct `umount2`.
                crate::mountd::unmount_direct(&cfg.pool, ds).map_err(|_| e)?;
            } else {
                return Err(e);
            }
        }
        Ok(())
    };
    for (i, m) in set.members.iter().enumerate() {
        if let Some(mc) = &mount {
            if is_disk {
                // Unmount all partition children strictly before the parent disk dataset.
                for child in &member_children[i] {
                    unmount_one(mc, child)?;
                }
            }
            unmount_one(mc, m)?;
        }
        zfs.destroy_recursive(m)?;
    }
    Ok(())
}

pub fn parse_max_scrub_age(spec: &str) -> anyhow::Result<u64> {
    let secs = parse_duration_secs(spec).map_err(|e| match e {
        DurationError::Invalid => anyhow::anyhow!("invalid max-scrub-age {spec:?}"),
        DurationError::Overflow => anyhow::anyhow!("max-scrub-age {spec:?} overflows"),
    })?;
    if secs == 0 {
        bail!("max-scrub-age must be at least 1s");
    }
    Ok(secs)
}

pub fn pool_status_line(pool: &PoolScrubStatus, now: i64) -> String {
    let scrub_desc = match (&pool.scan_function, &pool.scan_state) {
        (ScanFunction::Scrub, ScanState::Finished) => match pool.scan_end_unix {
            Some(ts) => {
                let age = (i128::from(now) - i128::from(ts)).max(0);
                format!(
                    "last scrub: {} ({age}s ago, {} errors, {}B repaired)",
                    utc_readable(ts),
                    pool.scan_errors,
                    pool.scan_repaired
                )
            }
            None => format!("last scrub: finished (no timestamp, {} errors)", pool.scan_errors),
        },
        (ScanFunction::Scrub, ScanState::Scanning) => {
            if let Some(pct) = pool.scan_examined.saturating_mul(100).checked_div(pool.scan_to_examine) {
                format!("last scrub: scanning ({pct}%)")
            } else {
                "last scrub: scanning".to_string()
            }
        }
        (ScanFunction::Scrub, ScanState::Canceled) => match pool.scan_end_unix {
            Some(ts) => format!("last scrub: canceled ({})", utc_readable(ts)),
            None => "last scrub: canceled".to_string(),
        },
        (ScanFunction::None, _) | (_, ScanState::None) => "last scrub: never".to_string(),
        (func, st) => format!("last scan: {func:?}/{st:?} ({} errors)", pool.scan_errors),
    };
    let unhealthy = if pool.vdev_errors.unhealthy_vdevs > 0 {
        format!(" unhealthy_vdevs={}", pool.vdev_errors.unhealthy_vdevs)
    } else {
        String::new()
    };
    format!(
        "pool {}: {} | errors={} vdev_errors={}/{}/{}{} | {}",
        pool.pool,
        pool.state,
        pool.error_count,
        pool.vdev_errors.read,
        pool.vdev_errors.write,
        pool.vdev_errors.checksum,
        unhealthy,
        scrub_desc
    )
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewestSnapshotJson {
    pub name: String,
    pub unix_time: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceStatusJson {
    pub client: String,
    pub source: String,
    pub snapshots: usize,
    pub newest: Option<NewestSnapshotJson>,
    pub interval_secs: Option<u64>,
    pub used_bytes: u64,
    pub configured: bool,
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusReportJson {
    pub pool: Option<PoolScrubStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_error: Option<String>,
    pub sources: Vec<SourceStatusJson>,
}

pub struct StatusReport {
    pub pool_name: String,
    pub pool: Option<PoolScrubStatus>,
    pub pool_error: Option<String>,
    pub sources: Vec<SourceStatus>,
}

impl StatusReport {
    pub fn render_text(&self, now: i64) -> String {
        let mut s = String::new();
        match (&self.pool, &self.pool_error) {
            (Some(p), _) => {
                let _ = writeln!(s, "{}", pool_status_line(p, now));
            }
            (None, Some(err)) => {
                let _ = writeln!(s, "pool {}: unavailable ({err})", self.pool_name);
            }
            (None, None) => {}
        }
        s.push_str(&status_table(&self.sources, now));
        s
    }

    pub fn to_json(&self, now: i64) -> StatusReportJson {
        let sources = self
            .sources
            .iter()
            .map(|x| SourceStatusJson {
                client: x.client.clone(),
                source: x.source.clone(),
                snapshots: x.snapshots,
                newest: x.newest.as_ref().map(|(n, t)| NewestSnapshotJson { name: n.clone(), unix_time: *t }),
                interval_secs: x.interval,
                used_bytes: x.used,
                configured: x.configured,
                stale: x.stale(now),
            })
            .collect();
        StatusReportJson { pool: self.pool.clone(), pool_error: self.pool_error.clone(), sources }
    }
}

pub fn status_report(cfg: &ServerConfig, zfs: &dyn Zfs) -> anyhow::Result<StatusReport> {
    let sources = collect(cfg, zfs)?;
    let (pool, pool_error) = match zfs.pool_scrub_status(&cfg.pool) {
        Ok(p) => (Some(p), None),
        Err(e) => (None, Some(e.to_string())),
    };
    Ok(StatusReport { pool_name: cfg.pool.clone(), pool, pool_error, sources })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScrubVerifyMode {
    None,
    Manifests,
    Data,
}

#[derive(Default, Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyCounters {
    pub blocks_checked: u64,
    pub groups_checked: u64,
    pub allocated_blocks: u64,
    pub zero_blocks: u64,
    pub l1_mismatch_count: u64,
    pub data_mismatch_count: u64,
    pub l1_mismatches: Vec<u64>,
    pub data_mismatches: Vec<u64>,
}

impl From<BlockVerifyReport> for VerifyCounters {
    fn from(r: BlockVerifyReport) -> Self {
        let BlockVerifyReport {
            blocks_checked,
            groups_checked,
            allocated_blocks,
            zero_blocks,
            l1_mismatch_count,
            data_mismatch_count,
            l1_mismatches,
            data_mismatches,
        } = r;
        Self {
            blocks_checked,
            groups_checked,
            allocated_blocks,
            zero_blocks,
            l1_mismatch_count,
            data_mismatch_count,
            l1_mismatches,
            data_mismatches,
        }
    }
}

impl VerifyCounters {
    fn accumulate(&mut self, r: &BlockVerifyReport) {
        let BlockVerifyReport {
            blocks_checked,
            groups_checked,
            allocated_blocks,
            zero_blocks,
            l1_mismatch_count,
            data_mismatch_count,
            l1_mismatches,
            data_mismatches,
        } = r;
        self.blocks_checked = self.blocks_checked.saturating_add(*blocks_checked);
        self.groups_checked = self.groups_checked.saturating_add(*groups_checked);
        self.allocated_blocks = self.allocated_blocks.saturating_add(*allocated_blocks);
        self.zero_blocks = self.zero_blocks.saturating_add(*zero_blocks);
        self.l1_mismatch_count = self.l1_mismatch_count.saturating_add(*l1_mismatch_count);
        self.data_mismatch_count = self.data_mismatch_count.saturating_add(*data_mismatch_count);
        let l1_rem = MAX_VERIFY_MISMATCHES.saturating_sub(self.l1_mismatches.len());
        self.l1_mismatches.extend(l1_mismatches.iter().copied().take(l1_rem));
        let data_rem = MAX_VERIFY_MISMATCHES.saturating_sub(self.data_mismatches.len());
        self.data_mismatches.extend(data_mismatches.iter().copied().take(data_rem));
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionVerifyStatus {
    pub partition: String,
    pub ok: bool,
    #[serde(flatten)]
    pub counters: VerifyCounters,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestVerifyStatus {
    pub client: String,
    pub source: String,
    pub kind: String,
    pub snapshot: String,
    pub ok: bool,
    #[serde(flatten)]
    pub counters: VerifyCounters,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub partitions: Vec<PartitionVerifyStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ManifestVerifyStatus {
    fn failed(
        client: impl Into<String>,
        source: impl Into<String>,
        kind: impl Into<String>,
        snapshot: impl Into<String>,
        error: impl Into<String>,
    ) -> Self {
        Self {
            client: client.into(),
            source: source.into(),
            kind: kind.into(),
            snapshot: snapshot.into(),
            ok: false,
            counters: VerifyCounters::default(),
            partitions: Vec::new(),
            error: Some(error.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScrubReport {
    pub ok: bool,
    pub pool: PoolScrubStatus,
    pub pool_online: bool,
    pub scrub_stale: bool,
    pub last_scrub_unix: Option<i64>,
    pub scrub_age_secs: Option<u64>,
    pub max_scrub_age_secs: u64,
    pub verify_mode: ScrubVerifyMode,
    pub manifests: Vec<ManifestVerifyStatus>,
    pub issues: Vec<String>,
}

fn verify_block_snapshot(
    zfs: &dyn Zfs,
    mount: &MountClient,
    clones_root: &str,
    origin_snap: &str,
    mode: VerifyMode,
) -> anyhow::Result<BlockVerifyReport> {
    let ro = RoCloneGuard::create(zfs, mount, clones_root, CloneOwner::Scrub, origin_snap)?;
    let mut store = BlockStore::open_at(ro.dir_fd(), true, None)?;
    Ok(store.verify(mode)?)
}

fn verify_blk_source(
    cfg: &ServerConfig,
    zfs: &dyn Zfs,
    mount: &MountClient,
    client: &str,
    src: ClientSource,
    mode: VerifyMode,
    issues: &mut Vec<String>,
) -> Option<ManifestVerifyStatus> {
    let source = src.name.as_str();
    let blk_parent = cfg.client_blk(client);
    let set = match SourceSet::load_from_members(zfs, &blk_parent, source, src.members) {
        Ok(s) => s,
        Err(e) => {
            issues.push(format!("{client}/{source}: loading source set: {e}"));
            return Some(ManifestVerifyStatus::failed(client, source, "block", "", e.to_string()));
        }
    };
    if set.members.is_empty() {
        return None;
    }
    let (head_ds, head_snap) = set.head()?;
    let snap_name = head_snap.name.clone();
    let clones_root = cfg.clones_root();

    let is_disk = src.kind == SourceKind::Disk;

    if !is_disk {
        let origin = full(head_ds, &snap_name);
        return Some(match verify_block_snapshot(zfs, mount, &clones_root, &origin, mode) {
            Ok(rep) => {
                let ok = rep.is_ok();
                if !ok {
                    issues.push(format!(
                        "{client}/{source}@{snap_name}: manifest verification failed (l1_mismatches={}, data_mismatches={})",
                        rep.l1_mismatch_count, rep.data_mismatch_count
                    ));
                }
                ManifestVerifyStatus {
                    client: client.into(),
                    source: source.into(),
                    kind: "block".into(),
                    snapshot: snap_name,
                    ok,
                    counters: VerifyCounters::from(rep),
                    partitions: Vec::new(),
                    error: None,
                }
            }
            Err(e) => {
                issues.push(format!("{client}/{source}@{snap_name}: verification error: {e}"));
                ManifestVerifyStatus::failed(client, source, "block", snap_name, e.to_string())
            }
        });
    }

    let layout_res = (|| -> anyhow::Result<std::collections::BTreeSet<String>> {
        let ro = RoCloneGuard::create(zfs, mount, &clones_root, CloneOwner::Scrub, &full(head_ds, &snap_name))?;
        let raw = read_layout_at(ro.dir_fd()).context("reading layout.json")?;
        drop(ro);
        parse_and_validate_layout(&raw).map_err(anyhow::Error::msg)
    })();
    let expected_parts = match layout_res {
        Ok(p) => p,
        Err(e) => {
            issues.push(format!("{client}/{source}@{snap_name}: invalid disk layout.json: {e}"));
            return Some(ManifestVerifyStatus::failed(client, source, "disk", snap_name, e.to_string()));
        }
    };

    let mut status = ManifestVerifyStatus {
        client: client.into(),
        source: source.into(),
        kind: "disk".into(),
        snapshot: snap_name.clone(),
        ok: true,
        counters: VerifyCounters::default(),
        partitions: Vec::with_capacity(expected_parts.len()),
        error: None,
    };

    for part in expected_parts {
        let part_origin = full(&format!("{head_ds}/{part}"), &snap_name);
        match verify_block_snapshot(zfs, mount, &clones_root, &part_origin, mode) {
            Ok(rep) => {
                let p_ok = rep.is_ok();
                if !p_ok {
                    status.ok = false;
                    issues.push(format!(
                        "{client}/{source}/{part}@{snap_name}: manifest verification failed (l1_mismatches={}, data_mismatches={})",
                        rep.l1_mismatch_count, rep.data_mismatch_count
                    ));
                }
                status.counters.accumulate(&rep);
                status.partitions.push(PartitionVerifyStatus {
                    partition: part,
                    ok: p_ok,
                    counters: VerifyCounters::from(rep),
                    error: None,
                });
            }
            Err(e) => {
                status.ok = false;
                issues.push(format!("{client}/{source}/{part}@{snap_name}: verification error: {e}"));
                status.partitions.push(PartitionVerifyStatus {
                    partition: part,
                    ok: false,
                    counters: VerifyCounters::default(),
                    error: Some(e.to_string()),
                });
            }
        }
    }

    Some(status)
}

pub fn run_scrub_report(
    cfg: &ServerConfig,
    zfs: &dyn Zfs,
    mount: &MountClient,
    max_scrub_age_secs: u64,
    verify_mode: ScrubVerifyMode,
    now: i64,
) -> anyhow::Result<ScrubReport> {
    let pool = zfs.pool_scrub_status(&cfg.pool)?;
    let mut issues = Vec::new();

    let pool_online = pool.state.eq_ignore_ascii_case("ONLINE");
    if !pool_online {
        issues.push(format!("pool {} state is {} (expected ONLINE)", pool.pool, pool.state));
    }
    if pool.error_count > 0 {
        issues.push(format!("pool {} has {} data error(s)", pool.pool, pool.error_count));
    }
    if pool.vdev_errors.read > 0 || pool.vdev_errors.write > 0 || pool.vdev_errors.checksum > 0 {
        issues.push(format!(
            "pool {} vdev errors: read={} write={} checksum={}",
            pool.pool, pool.vdev_errors.read, pool.vdev_errors.write, pool.vdev_errors.checksum
        ));
    }
    if pool.vdev_errors.unhealthy_vdevs > 0 {
        issues.push(format!("pool {} has {} unhealthy vdev(s)", pool.pool, pool.vdev_errors.unhealthy_vdevs));
    }
    if pool.scan_errors > 0 {
        issues.push(format!("pool {} last scan reported {} error(s)", pool.pool, pool.scan_errors));
    }
    if pool.scan_repaired > 0 {
        issues.push(format!("pool {} last scan repaired {} bytes", pool.pool, pool.scan_repaired));
    }

    let mut last_scrub_unix = None;
    let mut scrub_age_secs = None;
    let scrub_stale = match (&pool.scan_function, &pool.scan_state) {
        (ScanFunction::Scrub, ScanState::Finished) => match pool.scan_end_unix {
            Some(ts) => {
                let age = (i128::from(now) - i128::from(ts)).max(0) as u64;
                last_scrub_unix = Some(ts);
                scrub_age_secs = Some(age);
                if age > max_scrub_age_secs {
                    issues.push(format!(
                        "pool {} last scrub completed {}s ago ({}), exceeding max scrub age {}s",
                        pool.pool,
                        age,
                        utc_readable(ts),
                        max_scrub_age_secs
                    ));
                    true
                } else {
                    false
                }
            }
            None => {
                issues.push(format!("pool {} completed scrub has no end timestamp", pool.pool));
                true
            }
        },
        (ScanFunction::Scrub, ScanState::Canceled) => {
            issues.push(format!("pool {} last scrub was canceled", pool.pool));
            true
        }
        (ScanFunction::Scrub, ScanState::Scanning) => match pool.scan_start_unix {
            Some(start) => {
                let elapsed = (i128::from(now) - i128::from(start)).max(0) as u64;
                if elapsed > max_scrub_age_secs {
                    issues.push(format!(
                        "pool {} scrub has been running for {}s (since {}), exceeding max scrub age {}s",
                        pool.pool,
                        elapsed,
                        utc_readable(start),
                        max_scrub_age_secs
                    ));
                    true
                } else {
                    false
                }
            }
            None => {
                issues.push(format!("pool {} active scrub has no start timestamp", pool.pool));
                true
            }
        },
        (ScanFunction::None, _) | (_, ScanState::None) => {
            issues.push(format!("pool {} has never been scrubbed", pool.pool));
            true
        }
        (func, st) => {
            issues.push(format!("pool {} has no completed scrub (last scan: {func:?}/{st:?})", pool.pool));
            true
        }
    };

    let mut manifests = Vec::new();
    let block_mode = match verify_mode {
        ScrubVerifyMode::None => None,
        ScrubVerifyMode::Manifests => Some(VerifyMode::Metadata),
        ScrubVerifyMode::Data => Some(VerifyMode::FullData),
    };
    if let Some(mode) = block_mode {
        if let Err(e) = sweep_clones(zfs, mount, &cfg.clones_root(), CloneOwner::Scrub) {
            log::warn!("scrub-report clone sweep failed: {e}");
        }
        let root = cfg.root();
        let client_datasets = match zfs.children(&root) {
            Ok(c) => c,
            Err(ZfsError::NotFound(_)) => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        let mut clients: Vec<String> = client_datasets
            .into_iter()
            .filter_map(|cds| {
                let c = cds.rsplit('/').next().unwrap_or_default().to_string();
                valid_name(&c).then_some(c)
            })
            .collect();
        clients.sort();
        for client in clients {
            let ds_parent = cfg.client_ds(&client);
            let blk_parent = cfg.client_blk(&client);
            let sources = match list_client_sources(zfs, &ds_parent, &blk_parent) {
                Ok(s) => s,
                Err(ListSourcesError::Collision(dup)) => {
                    issues.push(format!("client {client}: source {dup} exists under both ds/ and blk/"));
                    manifests.push(ManifestVerifyStatus::failed(
                        client.clone(),
                        dup,
                        "block",
                        "",
                        "source exists under both ds/ and blk/",
                    ));
                    continue;
                }
                Err(ListSourcesError::Zfs(e)) => {
                    issues.push(format!("client {client}: listing sources failed: {e}"));
                    continue;
                }
            };
            for src in sources {
                if src.tree != SourceTree::Block {
                    continue;
                }
                if let Some(res) = verify_blk_source(cfg, zfs, mount, &client, src, mode, &mut issues) {
                    manifests.push(res);
                }
            }
        }
    }

    let ok = issues.is_empty() && manifests.iter().all(|m| m.ok);
    Ok(ScrubReport {
        ok,
        pool,
        pool_online,
        scrub_stale,
        last_scrub_unix,
        scrub_age_secs,
        max_scrub_age_secs,
        verify_mode,
        manifests,
        issues,
    })
}

pub fn scrub_textfile(report: &ScrubReport) -> String {
    let p = prom_escape(&report.pool.pool);
    let mut s = String::new();
    let _ = writeln!(s, "# TYPE strata_pool_online gauge");
    let _ = writeln!(s, "strata_pool_online{{pool=\"{p}\"}} {}", u8::from(report.pool_online));
    let _ = writeln!(s, "# TYPE strata_pool_error_count gauge");
    let _ = writeln!(s, "strata_pool_error_count{{pool=\"{p}\"}} {}", report.pool.error_count);
    let _ = writeln!(s, "# TYPE strata_pool_vdev_errors_total counter");
    let _ = writeln!(s, "strata_pool_vdev_errors_total{{pool=\"{p}\",kind=\"read\"}} {}", report.pool.vdev_errors.read);
    let _ =
        writeln!(s, "strata_pool_vdev_errors_total{{pool=\"{p}\",kind=\"write\"}} {}", report.pool.vdev_errors.write);
    let _ = writeln!(
        s,
        "strata_pool_vdev_errors_total{{pool=\"{p}\",kind=\"checksum\"}} {}",
        report.pool.vdev_errors.checksum
    );
    let _ = writeln!(s, "# TYPE strata_pool_unhealthy_vdevs gauge");
    let _ = writeln!(s, "strata_pool_unhealthy_vdevs{{pool=\"{p}\"}} {}", report.pool.vdev_errors.unhealthy_vdevs);
    let _ = writeln!(s, "# TYPE strata_pool_scrub_timestamp_seconds gauge");
    let _ = writeln!(s, "strata_pool_scrub_timestamp_seconds{{pool=\"{p}\"}} {}", report.last_scrub_unix.unwrap_or(0));
    if let Some(age) = report.scrub_age_secs {
        let _ = writeln!(s, "# TYPE strata_pool_scrub_age_seconds gauge");
        let _ = writeln!(s, "strata_pool_scrub_age_seconds{{pool=\"{p}\"}} {age}");
    }
    let _ = writeln!(s, "# TYPE strata_pool_scrub_errors gauge");
    let _ = writeln!(s, "strata_pool_scrub_errors{{pool=\"{p}\"}} {}", report.pool.scan_errors);
    let _ = writeln!(s, "# TYPE strata_pool_scrub_repaired_bytes gauge");
    let _ = writeln!(s, "strata_pool_scrub_repaired_bytes{{pool=\"{p}\"}} {}", report.pool.scan_repaired);
    let _ = writeln!(s, "# TYPE strata_pool_scrub_stale gauge");
    let _ = writeln!(s, "strata_pool_scrub_stale{{pool=\"{p}\"}} {}", u8::from(report.scrub_stale));
    if report.verify_mode != ScrubVerifyMode::None {
        let _ = writeln!(s, "# TYPE strata_manifest_verify_ok gauge");
        for m in &report.manifests {
            let _ = writeln!(
                s,
                "strata_manifest_verify_ok{{client=\"{}\",source=\"{}\"}} {}",
                prom_escape(&m.client),
                prom_escape(&m.source),
                u8::from(m.ok)
            );
        }
    }
    s
}

pub fn scrub_report_text(report: &ScrubReport, now: i64) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "{}", pool_status_line(&report.pool, now));
    let _ = writeln!(
        s,
        "status: {} (max_scrub_age={}s, verify={:?})",
        if report.ok { "ok" } else { "FAILED" },
        report.max_scrub_age_secs,
        report.verify_mode
    );
    if !report.manifests.is_empty() {
        let _ = writeln!(
            s,
            "{:<16} {:<16} {:<6} {:>8} {:>8} {:>8}  RESULT",
            "CLIENT", "SOURCE", "KIND", "GROUPS", "BLOCKS", "MISMATCH"
        );
        for m in &report.manifests {
            let mm = m.counters.l1_mismatch_count.saturating_add(m.counters.data_mismatch_count);
            let res = if m.ok { "ok" } else { "FAILED" };
            let _ = writeln!(
                s,
                "{:<16} {:<16} {:<6} {:>8} {:>8} {:>8}  {res}",
                m.client, m.source, m.kind, m.counters.groups_checked, m.counters.blocks_checked, mm
            );
        }
    }
    for issue in &report.issues {
        let _ = writeln!(s, "issue: {issue}");
    }
    s
}

pub fn execute_scrub_report(
    cfg: &ServerConfig,
    zfs: &dyn Zfs,
    mount: &MountClient,
    max_scrub_age_secs: u64,
    verify_mode: ScrubVerifyMode,
    textfile_path: Option<&Path>,
    now: i64,
) -> anyhow::Result<ScrubReport> {
    let report = run_scrub_report(cfg, zfs, mount, max_scrub_age_secs, verify_mode, now)?;
    for issue in &report.issues {
        eprintln!("<4>{}", sanitize_journal_line(issue));
    }
    if let Some(p) = textfile_path {
        atomic_write_file(p, scrub_textfile(&report).as_bytes(), 0o644)
            .with_context(|| format!("writing {}", p.display()))?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;
    use strata_blockio::hash::{HASH_LEN, HEADER_LEN, MIN_BLOCK_SIZE, canonical_hash};
    use strata_proto::msg::BlockGeometry;
    use strata_zfs::{Fake, VdevErrorSummary, unmount_idempotent};

    use crate::ops::{open_block_write, open_disk_part_write, open_disk_write, write_layout_atomic};

    #[test]
    fn unconfigured_client_staleness_is_consistent_and_textfile_is_0644() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path().join("zfs")).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/retired", &[]).unwrap();
        z.create("tank/strata/retired/ds", &[]).unwrap();
        z.create("tank/strata/retired/ds/home", &[("used", "4096")]).unwrap();
        z.snapshot(&["tank/strata/retired/ds/home@strata-20260101T000000Z-g1".into()], &[("strata:interval", "3600")])
            .unwrap();

        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": t.path().join("server"),
            "clients": {}
        }))
        .unwrap();

        let st = collect(&cfg, &z).unwrap();
        assert_eq!(st.len(), 1);
        assert!(!st[0].configured);
        assert_eq!(st[0].used, 4096);
        let now = strata_proto::names::unix_now();
        assert!(st[0].stale(now));
        let table = status_table(&st, now);
        assert!(table.contains("STALE (unconfigured)"), "{table}");
        let prom = textfile(&st, now);
        assert!(prom.contains("strata_source_stale{client=\"retired\",source=\"home\"} 1"), "{prom}");

        let prom_path = t.path().join("strata.prom");
        assert!(check_stale(&cfg, &z, Some(&prom_path)).unwrap());
        let mode = std::fs::metadata(&prom_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        assert!(
            std::fs::read_to_string(&prom_path)
                .unwrap()
                .contains("strata_source_stale{client=\"retired\",source=\"home\"} 1")
        );

        let mk = |t: i64, interval: Option<u64>| SourceStatus {
            client: "c".into(),
            source: "s".into(),
            snapshots: 1,
            newest: Some(("s1".into(), t)),
            interval,
            used: 0,
            configured: true,
        };
        assert!(!mk(100, Some(u64::MAX)).stale(1000));
        assert!(!mk(100, Some(0)).stale(1000));
        assert!(mk(i64::MIN, Some(60)).stale(i64::MAX));
        assert_eq!(parse_ttl("30m").unwrap(), 1800);
        assert!(parse_ttl("0s").is_err());
        assert!(parse_ttl("99999999999999999999w").is_err());
    }

    #[test]
    fn scrub_report_evaluates_pool_health_prometheus_0644_and_status_summary() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path().join("zfs")).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": t.path().join("server"),
            "clients": {}
        }))
        .unwrap();
        let mount = MountClient::Direct;
        let now = 1_800_000_000i64;
        let max_age = parse_max_scrub_age("35d").unwrap();
        assert_eq!(max_age, 35 * 86_400);
        assert!(parse_max_scrub_age("0s").is_err());

        let never = run_scrub_report(&cfg, &z, &mount, max_age, ScrubVerifyMode::None, now).unwrap();
        assert!(!never.ok);
        assert!(never.pool_online);
        assert!(never.scrub_stale);
        assert!(never.issues.iter().any(|i| i.contains("never been scrubbed")), "{:?}", never.issues);
        let never_prom = scrub_textfile(&never);
        assert!(never_prom.contains("strata_pool_unhealthy_vdevs{pool=\"tank\"} 0"), "{never_prom}");
        assert!(never_prom.contains("strata_pool_scrub_timestamp_seconds{pool=\"tank\"} 0"), "{never_prom}");
        assert!(!never_prom.contains("strata_pool_scrub_age_seconds"), "{never_prom}");
        assert!(never_prom.contains("strata_pool_scrub_stale{pool=\"tank\"} 1"), "{never_prom}");

        let healthy_status = PoolScrubStatus {
            pool: "tank".into(),
            state: "ONLINE".into(),
            error_count: 0,
            scan_function: ScanFunction::Scrub,
            scan_state: ScanState::Finished,
            scan_start_unix: Some(now - 7200),
            scan_end_unix: Some(now - 3600),
            scan_to_examine: 10_000,
            scan_examined: 10_000,
            scan_errors: 0,
            scan_repaired: 0,
            vdev_errors: VdevErrorSummary::default(),
        };
        z.set_pool_scrub_status(healthy_status.clone()).unwrap();
        let prom_path = t.path().join("strata-scrub.prom");
        let rep =
            execute_scrub_report(&cfg, &z, &mount, max_age, ScrubVerifyMode::None, Some(&prom_path), now).unwrap();
        assert!(rep.ok, "{:?}", rep.issues);
        assert!(!rep.scrub_stale);
        assert_eq!(rep.scrub_age_secs, Some(3600));
        let mode = std::fs::metadata(&prom_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let prom = std::fs::read_to_string(&prom_path).unwrap();
        assert!(prom.contains("strata_pool_online{pool=\"tank\"} 1"), "{prom}");
        assert!(prom.contains("strata_pool_unhealthy_vdevs{pool=\"tank\"} 0"), "{prom}");
        assert!(prom.contains("strata_pool_scrub_age_seconds{pool=\"tank\"} 3600"), "{prom}");
        assert!(prom.contains("strata_pool_scrub_stale{pool=\"tank\"} 0"), "{prom}");
        let st = status_report(&cfg, &z).unwrap();
        let txt = st.render_text(now);
        assert!(txt.contains("pool tank: ONLINE") && txt.contains("last scrub:"), "{txt}");
        let st_json = serde_json::to_value(st.to_json(now)).unwrap();
        assert_eq!(st_json["pool"]["state"], "ONLINE");
        assert_eq!(st_json["pool"]["scanState"], "Finished");
        assert_eq!(st_json["pool"]["errorCount"], 0);
        assert_eq!(st_json["pool"]["vdevErrors"]["unhealthyVdevs"], 0);

        let mut active_scan = healthy_status.clone();
        active_scan.scan_state = ScanState::Scanning;
        active_scan.scan_start_unix = Some(now - 3600);
        active_scan.scan_end_unix = None;
        active_scan.scan_examined = 5_000;
        z.set_pool_scrub_status(active_scan.clone()).unwrap();
        let rep = run_scrub_report(&cfg, &z, &mount, max_age, ScrubVerifyMode::None, now).unwrap();
        assert!(rep.ok, "{:?}", rep.issues);
        assert!(!rep.scrub_stale);
        assert_eq!(rep.last_scrub_unix, None);

        let mut active_with_errs = active_scan.clone();
        active_with_errs.scan_errors = 1;
        z.set_pool_scrub_status(active_with_errs).unwrap();
        let rep = run_scrub_report(&cfg, &z, &mount, max_age, ScrubVerifyMode::None, now).unwrap();
        assert!(!rep.ok && !rep.scrub_stale);

        let mut stuck_scan = active_scan.clone();
        stuck_scan.scan_start_unix = Some(now - (max_age as i64) - 10);
        z.set_pool_scrub_status(stuck_scan).unwrap();
        let rep = run_scrub_report(&cfg, &z, &mount, max_age, ScrubVerifyMode::None, now).unwrap();
        assert!(!rep.ok && rep.scrub_stale);

        let mut no_start_scan = active_scan;
        no_start_scan.scan_start_unix = None;
        z.set_pool_scrub_status(no_start_scan).unwrap();
        let rep = run_scrub_report(&cfg, &z, &mount, max_age, ScrubVerifyMode::None, now).unwrap();
        assert!(!rep.ok && rep.scrub_stale);

        let mut stale = healthy_status.clone();
        stale.scan_end_unix = Some(now - (max_age as i64) - 10);
        z.set_pool_scrub_status(stale).unwrap();
        let rep = run_scrub_report(&cfg, &z, &mount, max_age, ScrubVerifyMode::None, now).unwrap();
        assert!(!rep.ok && rep.scrub_stale);

        let mut bad = healthy_status;
        bad.state = "DEGRADED".into();
        bad.error_count = 1;
        bad.scan_errors = 2;
        bad.scan_repaired = 4096;
        bad.vdev_errors = VdevErrorSummary { read: 1, write: 2, checksum: 3, unhealthy_vdevs: 1 };
        z.set_pool_scrub_status(bad).unwrap();
        let rep = run_scrub_report(&cfg, &z, &mount, max_age, ScrubVerifyMode::None, now).unwrap();
        assert!(!rep.ok && !rep.pool_online);
        assert!(rep.issues.len() >= 5, "{:?}", rep.issues);
        let bad_prom = scrub_textfile(&rep);
        assert!(bad_prom.contains("strata_pool_unhealthy_vdevs{pool=\"tank\"} 1"), "{bad_prom}");
    }

    #[test]
    fn prometheus_escaping_and_journal_sanitization() {
        assert_eq!(prom_escape("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
        assert_eq!(sanitize_journal_line("line1\r\n<0>forged\nline3"), "line1  <0>forged line3");

        let st = vec![SourceStatus {
            client: "c\"\\\n1".into(),
            source: "s\"\\\n2".into(),
            snapshots: 1,
            newest: Some(("s1".into(), 1000)),
            interval: Some(3600),
            used: 42,
            configured: true,
        }];
        let stale_prom = textfile(&st, 1500);
        let expected_lbl = r#"client="c\"\\\n1",source="s\"\\\n2""#;
        assert!(stale_prom.contains(&format!("strata_source_last_success_timestamp_seconds{{{expected_lbl}}} 1000")));
        assert!(stale_prom.contains(&format!("strata_source_used_bytes{{{expected_lbl}}} 42")));
        assert!(stale_prom.contains(&format!("strata_source_snapshots{{{expected_lbl}}} 1")));
        assert!(stale_prom.contains(&format!("strata_source_stale{{{expected_lbl}}} 0")));

        let rep = ScrubReport {
            ok: false,
            pool: PoolScrubStatus::online_never_scrubbed("p\"\\\n0"),
            pool_online: true,
            scrub_stale: true,
            last_scrub_unix: None,
            scrub_age_secs: None,
            max_scrub_age_secs: 60,
            verify_mode: ScrubVerifyMode::Manifests,
            manifests: vec![ManifestVerifyStatus::failed("c\"\\\n1", "s\"\\\n2", "block", "g1", "err")],
            issues: vec!["line1\n<0>bad".into()],
        };
        let sp = scrub_textfile(&rep);
        assert!(sp.contains(r#"strata_pool_online{pool="p\"\\\n0"} 1"#), "{sp}");
        assert!(sp.contains(r#"strata_pool_unhealthy_vdevs{pool="p\"\\\n0"} 0"#), "{sp}");
        assert!(sp.contains(&format!("strata_manifest_verify_ok{{{expected_lbl}}} 0")), "{sp}");
    }

    #[test]
    fn scrub_report_verifies_ro_clones_for_block_and_disk_and_catches_corruption() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path().join("zfs")).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/_clones", &[("canmount", "off"), ("readonly", "on")]).unwrap();
        z.create("tank/strata/nas", &[]).unwrap();
        z.create("tank/strata/nas/ds", &[]).unwrap();
        z.create("tank/strata/nas/blk", &[]).unwrap();

        let now = 1_800_000_000i64;
        z.set_pool_scrub_status(PoolScrubStatus {
            pool: "tank".into(),
            state: "ONLINE".into(),
            error_count: 0,
            scan_function: ScanFunction::Scrub,
            scan_state: ScanState::Finished,
            scan_start_unix: Some(now - 600),
            scan_end_unix: Some(now - 60),
            scan_to_examine: 1024,
            scan_examined: 1024,
            scan_errors: 0,
            scan_repaired: 0,
            vdev_errors: VdevErrorSummary::default(),
        })
        .unwrap();

        let pk = Ed25519Seed::generate().public_key().encode();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": t.path().join("server"),
            "clients": {"nas": {"publicKeys": [pk]}}
        }))
        .unwrap();
        let mount = MountClient::Direct;
        let bs = MIN_BLOCK_SIZE;
        let geom = BlockGeometry { size_bytes: bs as u64 * 4, block_size: bs };
        let b0 = vec![0x33u8; bs as usize];
        let h0 = canonical_hash(&b0);

        let mut bw = open_block_write(&z, &mount, &cfg, "nas", "vm1", geom, None).ok().unwrap();
        bw.store.write_extent(0, &b0, &[h0]).unwrap();
        bw.store.checkpoint().unwrap();
        bw.store.set_writable(false).unwrap();
        drop(bw.store);
        drop(bw.dir_fd);
        z.inherit(&bw.target_ds, crate::ops::IN_PROGRESS_PROP).unwrap();
        let snap1 = "strata-20261225T000000Z-g1";
        z.snapshot(&[full(&bw.target_ds, snap1)], &[]).unwrap();

        // Include a Model 1B `strataCbtStore` entry with no ZFS child dataset to verify it is skipped.
        let layout =
            br#"{"partitions":[{"partName":"p1_esp"},{"partName":"p2_os"},{"partName":"p3_cbt","role":"strataCbtStore"}]}"#;
        let dw = open_disk_write(&z, &mount, &cfg, "nas", "sysdisk", None).ok().unwrap();
        write_layout_atomic(dw.dir_fd.as_fd(), layout).unwrap();
        for part in ["p1_esp", "p2_os"] {
            let (pfd, mut pstore, _) =
                open_disk_part_write(&z, &mount, &cfg, "nas", "sysdisk", &dw.target_ds, part, geom, false, false, None)
                    .ok()
                    .unwrap();
            pstore.write_extent(0, &b0, &[h0]).unwrap();
            pstore.checkpoint().unwrap();
            pstore.set_writable(false).unwrap();
            drop(pstore);
            drop(pfd);
        }
        drop(dw.dir_fd);
        z.inherit(&dw.target_ds, crate::ops::IN_PROGRESS_PROP).unwrap();
        z.snapshot(
            &[
                full(&dw.target_ds, snap1),
                full(&format!("{}/p1_esp", dw.target_ds), snap1),
                full(&format!("{}/p2_os", dw.target_ds), snap1),
            ],
            &[],
        )
        .unwrap();

        // Startup scrub-report sweeps stale s-* clones while leaving busy s-* and foreign z-* clones intact.
        let s_stale = "tank/strata/_clones/s-0000000000000001";
        let s_busy = "tank/strata/_clones/s-0000000000000002";
        let z_live = "tank/strata/_clones/z-0000000000000003";
        for ds in [s_stale, s_busy, z_live] {
            z.clone_snapshot(&full(&bw.target_ds, snap1), ds, &[]).unwrap();
            z.mount(ds).unwrap();
        }
        z.set_props(s_busy, &[("fake:busy", "on")]).unwrap();

        let rep = run_scrub_report(&cfg, &z, &mount, 35 * 86_400, ScrubVerifyMode::Manifests, now).unwrap();
        assert!(rep.ok, "{:?}", rep.issues);
        assert!(!z.exists(s_stale).unwrap(), "stale s-* clone should be swept");
        assert!(z.exists(s_busy).unwrap(), "busy s-* clone should survive non-fatal EBUSY");
        assert!(z.exists(z_live).unwrap(), "foreign z-* clone must not be touched by scrub-report");
        z.set_props(s_busy, &[("fake:busy", "off")]).unwrap();
        for ds in [s_busy, z_live] {
            unmount_idempotent(&z, ds).unwrap();
            z.destroy(ds).unwrap();
        }

        for mode in [ScrubVerifyMode::Manifests, ScrubVerifyMode::Data] {
            let rep = run_scrub_report(&cfg, &z, &mount, 35 * 86_400, mode, now).unwrap();
            assert!(rep.ok, "mode={mode:?}: {:?}", rep.issues);
            assert_eq!(rep.manifests.len(), 2);
            assert!(rep.manifests.iter().all(|m| m.ok));
            let sys = rep.manifests.iter().find(|m| m.source == "sysdisk").unwrap();
            assert_eq!(sys.partitions.len(), 2);
            assert!(sys.partitions.iter().all(|p| p.partition != "p3_cbt"));
            assert!(z.children("tank/strata/_clones").unwrap().is_empty());
            let prom = scrub_textfile(&rep);
            assert!(prom.contains("strata_manifest_verify_ok{client=\"nas\",source=\"vm1\"} 1"), "{prom}");
            assert!(prom.contains("strata_manifest_verify_ok{client=\"nas\",source=\"sysdisk\"} 1"), "{prom}");
        }

        let vm1_dir = z.dataset_dir(&bw.target_ds).unwrap();
        let l1_path = vm1_dir.join("hashes.l1");
        std::fs::set_permissions(&l1_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut l1 = std::fs::read(&l1_path).unwrap();
        l1[HEADER_LEN] ^= 0xFF;
        std::fs::write(&l1_path, &l1).unwrap();
        std::fs::set_permissions(&l1_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let snap2 = "strata-20261225T010000Z-g2";
        z.snapshot(&[full(&bw.target_ds, snap2)], &[]).unwrap();

        let rep = run_scrub_report(&cfg, &z, &mount, 35 * 86_400, ScrubVerifyMode::Manifests, now).unwrap();
        assert!(!rep.ok);
        let vm1_res = rep.manifests.iter().find(|m| m.source == "vm1").unwrap();
        let sys_res = rep.manifests.iter().find(|m| m.source == "sysdisk").unwrap();
        assert!(!vm1_res.ok && vm1_res.counters.l1_mismatch_count == 1);
        assert!(sys_res.ok);
        assert!(z.children("tank/strata/_clones").unwrap().is_empty());

        let p2_dir = z.dataset_dir(&format!("{}/p2_os", dw.target_ds)).unwrap();
        let p2_data = p2_dir.join("data");
        std::fs::set_permissions(&p2_data, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut raw = std::fs::read(&p2_data).unwrap();
        raw[HASH_LEN] ^= 0x01;
        std::fs::write(&p2_data, &raw).unwrap();
        std::fs::set_permissions(&p2_data, std::fs::Permissions::from_mode(0o400)).unwrap();
        z.snapshot(
            &[
                full(&dw.target_ds, snap2),
                full(&format!("{}/p1_esp", dw.target_ds), snap2),
                full(&format!("{}/p2_os", dw.target_ds), snap2),
            ],
            &[],
        )
        .unwrap();

        let rep = run_scrub_report(&cfg, &z, &mount, 35 * 86_400, ScrubVerifyMode::Data, now).unwrap();
        assert!(!rep.ok);
        let sys_res = rep.manifests.iter().find(|m| m.source == "sysdisk").unwrap();
        assert!(!sys_res.ok && sys_res.counters.data_mismatch_count == 1);
        assert!(sys_res.partitions.iter().find(|p| p.partition == "p1_esp").unwrap().ok);
        assert!(!sys_res.partitions.iter().find(|p| p.partition == "p2_os").unwrap().ok);
        assert!(z.children("tank/strata/_clones").unwrap().is_empty());
        assert_eq!(
            serde_json::to_value(sys_res).unwrap(),
            serde_json::json!({
                "client": "nas", "source": "sysdisk", "kind": "disk", "snapshot": snap2, "ok": false,
                "blocksChecked": 8, "groupsChecked": 2, "allocatedBlocks": 2, "zeroBlocks": 6,
                "l1MismatchCount": 0, "dataMismatchCount": 1, "l1Mismatches": [], "dataMismatches": [0],
                "partitions": [
                    {
                        "partition": "p1_esp", "ok": true,
                        "blocksChecked": 4, "groupsChecked": 1, "allocatedBlocks": 1, "zeroBlocks": 3,
                        "l1MismatchCount": 0, "dataMismatchCount": 0, "l1Mismatches": [], "dataMismatches": [],
                    },
                    {
                        "partition": "p2_os", "ok": false,
                        "blocksChecked": 4, "groupsChecked": 1, "allocatedBlocks": 1, "zeroBlocks": 3,
                        "l1MismatchCount": 0, "dataMismatchCount": 1, "l1Mismatches": [], "dataMismatches": [0],
                    },
                ],
            })
        );
    }
}
