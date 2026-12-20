//! `strata restore`, `strata sources`, `strata snapshots`: run as the invoking user
//! (normally root), with all network traffic in an unprivileged network-half child.

use std::io::BufRead;

use anyhow::{Context, bail};
use strata_proto::BusyBackoff;
use strata_proto::crypto::Role;
use strata_proto::msg::{ErrorCode, SnapshotInfo, SourceInfo, format_snapshots_table, format_sources_table};
use strata_proto::names::{unix_now, utc_compact};
use strata_zfs::{DsType, RecvOpts, Zfs};

use crate::config::SourceConfig;
use crate::ipc::{CReq, CResp};
use crate::net::NetClient;

pub fn list_snapshots(net: &NetClient, source: &str) -> anyhow::Result<Vec<SnapshotInfo>> {
    Ok(net
        .list(&CReq::ListSnapshots { source: source.into() })?
        .into_iter()
        .filter_map(|r| match r {
            CResp::Snapshot(s) => Some(s),
            _ => None,
        })
        .collect())
}

pub fn sources_table(net: &NetClient) -> anyhow::Result<String> {
    let rows: Vec<SourceInfo> = net
        .list(&CReq::ListSources)?
        .into_iter()
        .filter_map(|r| match r {
            CResp::Source { name, kind, snapshots, newest } => Some(SourceInfo { name, kind, snapshots, newest }),
            _ => None,
        })
        .collect();
    Ok(format_sources_table(&rows))
}

pub fn snapshots_table(snaps: &[SnapshotInfo]) -> String {
    format_snapshots_table(snaps)
}

pub struct RestoreOpts {
    pub source: String,
    pub snapshot: Option<String>,
    pub target: Option<String>,
    pub replace: bool,
    pub yes: bool,
    pub full: bool,
}

pub(crate) fn confirm(prompt: &str, expected: &str) -> anyhow::Result<()> {
    eprint!("{prompt} Type {expected:?} to confirm: ");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    if line.trim() != expected {
        bail!("not confirmed");
    }
    Ok(())
}

pub(crate) fn select_snapshot<'a>(
    snaps: &'a [SnapshotInfo],
    source: &str,
    want: Option<&str>,
) -> anyhow::Result<&'a SnapshotInfo> {
    let want = want.unwrap_or("latest");
    if want == "latest" {
        snaps.last().context("the server has no snapshots of this source")
    } else {
        snaps.iter().find(|s| s.name == want).with_context(|| format!("no snapshot {want} of {source}"))
    }
}

pub fn source_kind(net: &NetClient, source: &str) -> anyhow::Result<Option<strata_proto::msg::SourceKind>> {
    for r in net.list(&CReq::ListSources)? {
        if let CResp::Source { name, kind, .. } = r
            && name == source
        {
            return Ok(Some(kind));
        }
    }
    Ok(None)
}

pub fn restore(zfs: &dyn Zfs, net: &NetClient, src: &SourceConfig, o: &RestoreOpts) -> anyhow::Result<String> {
    if o.replace && net.role() == Some(Role::RestoreOnly) {
        bail!(
            "--replace requires a ReadWrite key to rebase server history; \
             restore to a new --target dataset instead or authenticate with a ReadWrite key"
        );
    }
    let ds = src.dataset.as_deref().with_context(|| format!("source {} is not a dataset source", o.source))?;
    if o.replace && o.target.as_deref() == Some(ds) {
        bail!("--target cannot equal {ds} with --replace; omit --target to stage into a temporary dataset");
    }
    let snaps = list_snapshots(net, &o.source)?;
    let s = select_snapshot(&snaps, &o.source, o.snapshot.as_deref())?;
    let target = o.target.clone().unwrap_or_else(|| format!("{ds}-restore-g{}", s.generation));
    if zfs.exists(&target)? {
        bail!("{target} already exists; pick another --target");
    }
    if o.replace && zfs.exists(ds)? {
        let kids = zfs.children(ds)?;
        if !kids.is_empty() {
            bail!(
                "{ds} has child datasets ({}); --replace would move them along with it. Restore into a separate --target instead",
                kids.join(", ")
            );
        }
    }
    let mut base = None;
    if !o.full && zfs.exists(ds)? {
        let local = zfs.snapshots(ds, &[])?;
        let older = snaps.iter().take_while(|x| x.name != s.name);
        base = older
            .filter_map(|x| local.iter().find(|l| l.guid == x.guid).map(|l| (x, format!("{ds}@{}", l.name))))
            .last();
    }
    // Keep target unmounted during --replace so it never mounts before local_props (canmount,
    // mountpoint) are re-applied onto `ds`; raw streams also arrive with keys unloaded.
    let no_mount = o.replace || src.raw;
    let mut backoff = BusyBackoff::restore(1.0);
    loop {
        let base_ref = base.as_ref().map(|(srv, loc)| (*srv, loc.as_str()));
        match receive(zfs, net, &o.source, src, &target, s, base_ref, no_mount)? {
            Ok(()) => break,
            Err(Refused::NotAncestor) if base.is_some() => {
                log::info!("the shared snapshot is not an ancestor of {}; restoring the full snapshot", s.name);
                base = None;
            }
            Err(Refused::NotAncestor) => bail!("restore failed: the server refused the incremental base"),
            Err(Refused::Busy(retry_after_ms)) => {
                let Some(wait) = backoff.next_delay(retry_after_ms) else {
                    bail!("server stayed busy during restore");
                };
                log::info!("server busy during restore; retrying in {:.0?} (attempt {})", wait, backoff.attempt());
                std::thread::sleep(wait);
            }
            Err(Refused::Other(e)) => bail!("restore failed: {e}"),
        }
    }
    eprintln!("restored {}@{} into {target}", o.source, s.name);
    if o.replace {
        let not_carried = replace(zfs, ds, &target, o.yes, src.raw)?;
        eprintln!("{ds} now holds {}@{}", o.source, s.name);
        if src.raw {
            eprintln!("{ds} is encrypted: run `zfs load-key {ds}` and `zfs mount {ds}`");
        }
        rebase(zfs, net, &o.source, src, s)?;
        if !not_carried.is_empty() {
            bail!("{ds} was replaced, but these properties could not be carried over: {}", not_carried.join(", "));
        }
        return Ok(ds.to_string());
    }
    if src.raw {
        eprintln!("{target} is encrypted: run `zfs load-key {target}` and `zfs mount {target}`");
    }
    Ok(target)
}

enum Refused {
    NotAncestor,
    Busy(u32),
    Other(String),
}

#[allow(clippy::too_many_arguments)]
fn receive(
    zfs: &dyn Zfs,
    net: &NetClient,
    source: &str,
    src: &SourceConfig,
    target: &str,
    s: &SnapshotInfo,
    base: Option<(&SnapshotInfo, &str)>,
    no_mount: bool,
) -> anyhow::Result<Result<(), Refused>> {
    if let Some((srv, loc)) = &base {
        log::info!("restoring incrementally from {loc} (= server {})", srv.name);
    }
    let opts = RecvOpts { resumable: false, no_mount, props: Vec::new(), origin: base.map(|b| b.1.to_string()) };
    let rx = zfs.receive(target, &opts)?;
    let (pipe1_r, pipe1_w) = strata_zfs::pipe()?;
    let zopts = strata_zfs::ZValidateOpts {
        fromguid: base.map_or(0, |b| b.0.guid),
        toguid: Some(s.guid),
        allow_raw: src.raw,
        drop_to_nobody: true,
    };
    let zval = strata_zfs::ZValidate::spawn(&zopts, pipe1_r, rx.stdin).context("spawning strata-zvalidate")?;
    let mut job = rx.job;
    net.send(
        &CReq::Restore { source: source.to_string(), snapshot: s.name.clone(), from: base.map(|b| b.0.name.clone()) },
        Some(&pipe1_w),
    )?;
    // Close our copy of pipe1.w so strata-zvalidate sees EOF once net-child closes its copy.
    drop(pipe1_w);
    let reply = net.recv()?;
    let zstatus = if matches!(reply, CResp::Restored) {
        zval.wait().context("waiting for strata-zvalidate")?
    } else {
        zval.wait_graceful(std::time::Duration::from_secs(5)).context("waiting for strata-zvalidate")?
    };
    if zstatus != strata_zfs::ZValidateStatus::Ok {
        job.kill();
    }
    let recv = job.wait();
    if let CResp::Busy { retry_after_ms } = reply {
        return Ok(Err(Refused::Busy(retry_after_ms)));
    }
    if matches!(reply, CResp::Error { code: ErrorCode::Conflict, .. }) && base.is_some() {
        return Ok(Err(Refused::NotAncestor));
    }
    match zstatus {
        strata_zfs::ZValidateStatus::Ok => {}
        strata_zfs::ZValidateStatus::Invalid(msg) => {
            return Ok(Err(Refused::Other(format!("Validation: restore stream refused: {msg}"))));
        }
        strata_zfs::ZValidateStatus::Truncated => {
            if let CResp::Error { code, message } = reply {
                return Ok(Err(Refused::Other(format!("{code:?}: {message}"))));
            }
            return Ok(Err(Refused::Other("Validation: restore stream ended before DRR_END".into())));
        }
    }
    match reply {
        CResp::Restored => {}
        CResp::Error { code, message } => return Ok(Err(Refused::Other(format!("{code:?}: {message}")))),
        other => bail!("unexpected reply {other:?}"),
    }
    recv.context("zfs receive")?;
    Ok(Ok(()))
}

/// After `--replace`, the source's data is snapshot `s`. The server records the rebase
/// first and the cursor bookmark comes second: if the client stops in between, `s` is
/// still a local snapshot with the GUID the server reports, and the next backup bookmarks
/// it itself. The local copy of `s` goes last, because the client keeps no snapshots.
fn rebase(zfs: &dyn Zfs, net: &NetClient, source: &str, src: &SourceConfig, s: &SnapshotInfo) -> anyhow::Result<()> {
    let ds = src.dataset.as_deref().with_context(|| format!("source {source} is not a dataset source"))?;
    match net.call(&CReq::Rebase { source: source.to_string(), snapshot: s.name.clone() })? {
        CResp::Ok => {}
        CResp::Error { code, message } => bail!(
            "{ds} was replaced, but the server didn't record the rebase ({code:?}: {message}); the next backup of {source} \
             fails until a restore with --replace succeeds",
        ),
        other => bail!("unexpected reply to Rebase: {other:?}"),
    }
    strata_proto::fault::point("client.rebase.recorded");
    let local = zfs.snapshots(ds, &[])?.into_iter().find(|l| l.guid == s.guid).context("restored snapshot vanished")?;
    let full = format!("{ds}@{}", local.name);
    zfs.bookmark(&full, &format!("{ds}#{}", crate::backup::cursor_name(source, s.guid)))?;
    strata_proto::fault::point("client.rebase.bookmarked");
    for (n, e) in zfs.destroy_snapshots(std::slice::from_ref(&full))? {
        log::warn!("could not destroy {n}: {e}");
    }
    Ok(())
}

/// Properties that cannot be set after creation, fail `zfs set` when an encryption key is
/// unloaded or the target is not an encryption root (`keylocation`), or are fixed by the
/// restored stream (`volsize`).
const NOT_CARRIED: &[&str] = &[
    "encryption",
    "keyformat",
    "keylocation",
    "pbkdf2iters",
    "pbkdf2salt",
    "casesensitivity",
    "normalization",
    "utf8only",
    "volblocksize",
    "volsize",
];

fn mount_if_mountable(zfs: &dyn Zfs, ds: &str) -> anyhow::Result<()> {
    if zfs.get_prop(ds, "mounted")?.as_deref() == Some("yes") {
        return Ok(());
    }
    if matches!(zfs.get_prop(ds, "mountpoint")?.as_deref(), Some("legacy" | "none")) {
        return Ok(());
    }
    if zfs.get_prop(ds, "canmount")?.as_deref() == Some("off") {
        return Ok(());
    }
    zfs.mount(ds).with_context(|| format!("mounting {ds} after replace"))
}

/// Swaps the restored `target` into `ds`'s place. Order: snapshot `ds`'s local properties and
/// `zfs allow` delegations, unmount `ds` only if currently mounted (a busy dataset aborts
/// here before any mutation), mark `ds` `canmount=noauto`, rename `ds` aside to `old`, rename
/// `target` into `ds`, promote `ds` if `target` was an incremental clone of `ds` (so `ds`
/// owns shared history and `zfs destroy -r <old>` succeeds), re-apply `zfs allow` delegations
/// onto `ds` (rolling back cleanly on failure), carry local properties over (applying
/// `canmount` before `mountpoint`), then mount `ds` only if it was previously mounted.
fn replace(zfs: &dyn Zfs, ds: &str, target: &str, yes: bool, raw: bool) -> anyhow::Result<Vec<String>> {
    if !zfs.exists(ds)? {
        zfs.rename(target, ds)?;
        if !raw && zfs.dataset_type(ds)? == DsType::Filesystem {
            mount_if_mountable(zfs, ds)?;
        }
        return Ok(Vec::new());
    }
    let stamp = utc_compact(unix_now());
    let mut old = format!("{ds}-strata-old-{stamp}");
    let mut n = 1;
    while zfs.exists(&old)? {
        n += 1;
        old = format!("{ds}-strata-old-{stamp}-{n}");
    }
    if !yes {
        confirm(&format!("Replace {ds} with the restored copy? {ds} itself is kept as {old}."), ds)?;
    }
    let props = zfs.local_props(ds)?;
    let delegations = zfs.local_allows(ds)?;
    let is_fs = zfs.dataset_type(ds)? == DsType::Filesystem;
    let was_mounted = is_fs && zfs.get_prop(ds, "mounted")?.as_deref() == Some("yes");
    let ds_snap_prefix = format!("{ds}@");
    let clone_of_ds = zfs.get_prop(target, "origin")?.is_some_and(|o| o.starts_with(&ds_snap_prefix));
    if was_mounted {
        zfs.unmount(ds).map_err(|e| {
            anyhow::anyhow!("{ds} can't be unmounted ({e}); nothing was changed. The restored copy is at {target}")
        })?;
    }
    let undo = |renamed_old: bool, renamed_target: bool, promoted: bool| {
        if promoted {
            let _ = zfs.promote(&old);
        }
        if renamed_target {
            let _ = zfs.rename(ds, target);
        }
        if renamed_old {
            let _ = zfs.rename(&old, ds);
        }
        if is_fs {
            if let Some((_, canmount)) = props.iter().find(|(k, _)| k == "canmount") {
                let _ = zfs.set_props(ds, &[("canmount", canmount)]);
            } else {
                let _ = zfs.inherit(ds, "canmount");
            }
            if was_mounted {
                let _ = zfs.mount(ds);
            }
        }
    };
    if is_fs && let Err(e) = zfs.set_props(ds, &[("canmount", "noauto")]) {
        undo(false, false, false);
        bail!("setting canmount=noauto on {ds}: {e}; nothing was changed");
    }
    if let Err(e) = zfs.rename(ds, &old) {
        undo(false, false, false);
        bail!("renaming {ds} to {old}: {e}; nothing was changed");
    }
    if let Err(e) = zfs.rename(target, ds) {
        undo(true, false, false);
        bail!("renaming {target} to {ds}: {e}; {ds} was put back");
    }
    if clone_of_ds && let Err(e) = zfs.promote(ds) {
        undo(true, true, false);
        bail!("promoting {ds} over {old}: {e}; {ds} was put back");
    }
    for d in &delegations {
        if let Err(e) = zfs.apply_delegation(ds, d) {
            undo(true, true, clone_of_ds);
            bail!("re-applying zfs allow delegations on {ds}: {e}; {ds} was put back");
        }
    }
    let mut failed = Vec::new();
    // Apply `canmount` before `mountpoint` so a `noauto`/`off` dataset is not mounted while
    // re-applying properties.
    for (k, v) in props.iter().filter(|(k, _)| k == "canmount") {
        if let Err(e) = zfs.set_props(ds, &[(k, v)]) {
            failed.push(format!("{k}={v} ({e})"));
        }
    }
    for (k, v) in props.iter().filter(|(k, _)| k != "canmount" && !NOT_CARRIED.contains(&k.as_str())) {
        if let Err(e) = zfs.set_props(ds, &[(k, v)]) {
            failed.push(format!("{k}={v} ({e})"));
        }
    }
    if was_mounted && !raw {
        mount_if_mountable(zfs, ds)?;
    }
    eprintln!(
        "the previous contents of {ds} are in {old} (canmount=noauto); delete it with `zfs destroy -r {old}` once you no longer need it"
    );
    Ok(failed)
}
