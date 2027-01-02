//! `strata restore`, `strata sources`, `strata snapshots`: run as the invoking user
//! (normally root), with all network traffic in an unprivileged network-half child.

use std::io::BufRead;
use std::time::Duration;

use anyhow::{Context, bail};
use strata_proto::BusyBackoff;
use strata_proto::crypto::Role;
use strata_proto::msg::{ErrorCode, SnapshotInfo, SourceInfo, format_sources_table};
use strata_proto::names::{unix_now, utc_compact};
use strata_zfs::{DsType, RecvOpts, Zfs};

use crate::config::{SourceConfig, valid_dataset_name};
use crate::ipc::{CReq, CResp};
use crate::net::{NetClient, retry_busy};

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
            CResp::Source(s) => Some(s),
            _ => None,
        })
        .collect();
    Ok(format_sources_table(&rows))
}

pub struct RestoreOpts {
    pub source: String,
    pub snapshot: Option<String>,
    pub target: Option<String>,
    pub replace: bool,
    pub yes: bool,
    pub full: bool,
}

pub(crate) fn confirm_from(mut r: impl BufRead, prompt: &str, expected: &str) -> anyhow::Result<()> {
    eprint!("{prompt} Type {expected:?} to confirm: ");
    let mut line = String::new();
    r.read_line(&mut line)?;
    if line.trim() != expected {
        bail!("not confirmed");
    }
    Ok(())
}

pub(crate) fn confirm(prompt: &str, expected: &str) -> anyhow::Result<()> {
    confirm_from(std::io::stdin().lock(), prompt, expected)
}

pub(crate) fn select_snapshot<'a>(
    snaps: &'a [SnapshotInfo],
    source: &str,
    want: Option<&str>,
) -> anyhow::Result<&'a SnapshotInfo> {
    strata_proto::msg::select_snapshot(snaps, source, want.unwrap_or("latest")).map_err(anyhow::Error::msg)
}

pub fn source_kind(net: &NetClient, source: &str) -> anyhow::Result<Option<strata_proto::msg::SourceKind>> {
    for r in net.list(&CReq::ListSources)? {
        if let CResp::Source(s) = r
            && s.name == source
        {
            return Ok(Some(s.kind));
        }
    }
    Ok(None)
}

pub fn restore(zfs: &dyn Zfs, net: &NetClient, src: Option<&SourceConfig>, o: &RestoreOpts) -> anyhow::Result<String> {
    if o.replace && net.role() == Some(Role::RestoreOnly) {
        bail!(
            "--replace requires a ReadWrite key to rebase server history; \
             restore to a new --target dataset instead or authenticate with a ReadWrite key"
        );
    }
    if let Some(t) = o.target.as_deref()
        && !valid_dataset_name(t)
    {
        bail!("invalid --target dataset {t:?}");
    }
    let ds = match src {
        Some(s) => Some(s.dataset.as_deref().with_context(|| format!("source {} is not a dataset source", o.source))?),
        None => None,
    };
    if o.replace && ds.is_none() {
        bail!("--replace requires source {:?} to be configured in client.json", o.source);
    }
    if o.replace && o.target.as_deref() == ds {
        let ds_name = ds.unwrap();
        bail!("--target cannot equal {ds_name} with --replace; omit --target to stage into a temporary dataset");
    }
    let allow_raw = src.is_some_and(|s| s.raw);
    let snaps = list_snapshots(net, &o.source)?;
    let s = select_snapshot(&snaps, &o.source, o.snapshot.as_deref())?;
    let target = match &o.target {
        Some(t) => t.clone(),
        None => {
            let ds =
                ds.with_context(|| format!("source {:?} is not in client.json; pass --target <dataset>", o.source))?;
            format!("{ds}-restore-g{}", s.generation)
        }
    };
    if zfs.exists(&target)? {
        bail!("{target} already exists; pick another --target");
    }
    let local_ds_type = match ds {
        Some(ds) if zfs.exists(ds)? => Some(zfs.dataset_type(ds)?),
        _ => None,
    };
    if o.replace
        && local_ds_type.is_some()
        && let Some(ds) = ds
    {
        let kids = zfs.children(ds)?;
        if !kids.is_empty() {
            bail!(
                "{ds} has child datasets ({}); --replace would move them along with it. Restore into a separate --target instead",
                kids.join(", ")
            );
        }
    }
    let mut base = None;
    // OpenZFS rejects `-o origin=<snap>` across pools, so cross-pool restores must be full.
    if !o.full
        && local_ds_type.is_some()
        && let Some(ds) = ds
        && ds.split('/').next() == target.split('/').next()
    {
        let local = zfs.snapshots(ds, &[])?;
        let older = snaps.iter().take_while(|x| x.name != s.name);
        base = older
            .filter_map(|x| local.iter().find(|l| l.guid == x.guid).map(|l| (x, format!("{ds}@{}", l.name))))
            .last();
    }
    // Always pass `-u` (`no_mount = true`) so an untrusted restore stream never auto-mounts before
    // `--replace` carries local properties or non-`--replace` hardens `setuid`/`devices`/`exec`
    // (raw streams also arrive with keys unloaded).
    let no_mount = true;
    retry_busy(BusyBackoff::restore(net.retry_scale()), "restore", || {
        loop {
            let base_ref = base.as_ref().map(|(srv, loc)| (*srv, loc.as_str()));
            match receive(zfs, net, &o.source, allow_raw, local_ds_type, &target, s, base_ref, no_mount)? {
                Ok(()) => return Ok(Ok(())),
                Err(Refused::NotAncestor) if base.is_some() => {
                    log::info!("the shared snapshot is not an ancestor of {}; restoring the full snapshot", s.name);
                    base = None;
                }
                Err(Refused::NotAncestor) => bail!("restore failed: the server refused the incremental base"),
                Err(Refused::Busy(retry_after_ms)) => return Ok(Err(retry_after_ms)),
                Err(Refused::Other(e)) => bail!("restore failed: {e}"),
            }
        }
    })?;
    eprintln!("restored {}@{} into {target}", o.source, s.name);
    if o.replace {
        let ds = ds.unwrap();
        let report = replace(zfs, ds, &target, o.yes, allow_raw)?;
        eprintln!("{ds} now holds {}@{}", o.source, s.name);
        if allow_raw {
            eprintln!("{ds} is encrypted: run `zfs load-key {ds}` and `zfs mount {ds}`");
        }
        rebase(zfs, net, &o.source, ds, s)?;
        if let Some(e) = report.mount_err {
            if !report.not_carried.is_empty() {
                bail!(
                    "{ds} was replaced and rebased, but mounting failed ({e:#}) and these properties could not be carried over: {}",
                    report.not_carried.join(", ")
                );
            }
            return Err(e.context(format!("{ds} was replaced and rebased, but mounting failed")));
        }
        if !report.not_carried.is_empty() {
            bail!(
                "{ds} was replaced, but these properties could not be carried over: {}",
                report.not_carried.join(", ")
            );
        }
        return Ok(ds.to_string());
    }
    if zfs.dataset_type(&target)? == DsType::Filesystem {
        // Apply before mounting (and before raw users run `zfs load-key` + `zfs mount`) so
        // untrusted staged restores never mount with setuid/devices/exec enabled; DSL properties
        // do not require a loaded encryption key, and failure leaves `target` unmounted.
        zfs.set_props(&target, &[("setuid", "off"), ("devices", "off"), ("exec", "off")])
            .with_context(|| format!("hardening mount properties on {target}"))?;
        if !allow_raw {
            mount_if_mountable(zfs, &target)?;
        }
    }
    if allow_raw {
        eprintln!("{target} is encrypted: run `zfs load-key {target}` and `zfs mount {target}`");
    }
    Ok(target)
}

#[derive(Debug, PartialEq, Eq)]
enum Refused {
    NotAncestor,
    Busy(u32),
    Other(String),
}

fn classify_receive(
    zstatus: strata_zfs::ZValidateStatus,
    reply: CResp,
    recv: strata_zfs::Result<()>,
    has_base: bool,
) -> anyhow::Result<Result<(), Refused>> {
    match zstatus {
        strata_zfs::ZValidateStatus::Ok => match reply {
            CResp::Restored => {
                recv.context("zfs receive")?;
                Ok(Ok(()))
            }
            CResp::Error { code, message } => Ok(Err(Refused::Other(format!("{code:?}: {message}")))),
            other => bail!("unexpected reply {other:?}"),
        },
        strata_zfs::ZValidateStatus::Invalid(msg) => {
            if msg.strip_prefix("strata-zvalidate: ").unwrap_or(&msg).starts_with("stdout:")
                && let Err(e) = recv
            {
                return Err(anyhow::Error::from(e).context("zfs receive"));
            }
            Ok(Err(Refused::Other(format!("Validation: restore stream refused: {msg}"))))
        }
        // A pre-stream refusal (Busy/Conflict) writes 0 bytes to `strata-zvalidate`, yielding
        // `Truncated`; never honor it on `Ok` (target already created) or `Invalid`.
        strata_zfs::ZValidateStatus::Truncated => match reply {
            CResp::Busy { retry_after_ms } => Ok(Err(Refused::Busy(retry_after_ms))),
            CResp::Error { code: ErrorCode::Conflict, .. } if has_base => Ok(Err(Refused::NotAncestor)),
            CResp::Error { code, message } => {
                if message.starts_with("validator pipe closed:")
                    && let Err(e) = recv
                {
                    return Err(anyhow::Error::from(e).context("zfs receive"));
                }
                Ok(Err(Refused::Other(format!("{code:?}: {message}"))))
            }
            CResp::Restored => Ok(Err(Refused::Other("Validation: restore stream ended before DRR_END".into()))),
            other => bail!("unexpected reply {other:?}"),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn receive(
    zfs: &dyn Zfs,
    net: &NetClient,
    source: &str,
    allow_raw: bool,
    expected_objset_type: Option<DsType>,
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
        allow_raw,
        require_raw: allow_raw,
        expected_objset_type,
        drop_to_nobody: true,
    };
    let zval = strata_zfs::ZValidate::spawn(&zopts, pipe1_r, rx.stdin).context("spawning strata-zvalidate")?;
    let job = rx.job;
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
        zval.wait_graceful(Duration::from_secs(5)).context("waiting for strata-zvalidate")?
    };
    // `zval` has closed pipe2.w; reap `zfs receive` gracefully so its stderr is preserved when it
    // exited mid-stream (e.g. ENOSPC) rather than masked as a `strata-zvalidate` broken-pipe error.
    let recv =
        if zstatus == strata_zfs::ZValidateStatus::Ok { job.wait() } else { job.wait_graceful(Duration::from_secs(5)) };
    classify_receive(zstatus, reply, recv, base.is_some())
}

/// After `--replace`, the source's data is snapshot `s`. The server records the rebase
/// first and the cursor bookmark comes second: if the client stops in between, `s` is
/// still a local snapshot with the GUID the server reports, and the next backup bookmarks
/// it itself. The local copy of `s` goes last, because the client keeps no snapshots.
fn rebase(zfs: &dyn Zfs, net: &NetClient, source: &str, ds: &str, s: &SnapshotInfo) -> anyhow::Result<()> {
    net.rebase(source, &s.name).map_err(|e| {
        anyhow::anyhow!(
            "{ds} was replaced, but the server didn't record the rebase ({e:#}); the next backup of {source} \
             fails until a restore with --replace succeeds",
        )
    })?;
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
    let props = zfs.get_props(ds, &["mounted", "mountpoint", "canmount"])?;
    let [mounted, mountpoint, canmount] = props.as_slice() else {
        bail!("zfs get_props returned {} values for {ds}, expected 3", props.len());
    };
    if mounted.as_deref() == Some("yes")
        || matches!(mountpoint.as_deref(), Some("legacy" | "none"))
        || canmount.as_deref() == Some("off")
    {
        return Ok(());
    }
    zfs.mount(ds).with_context(|| format!("mounting {ds}"))
}

struct ReplaceReport {
    not_carried: Vec<String>,
    mount_err: Option<anyhow::Error>,
}

/// Swaps the restored `target` into `ds`'s place. Order: verify `target` is encrypted when `raw`,
/// verify matching dataset types, snapshot `ds`'s local properties, effective `canmount`, and
/// `zfs allow` delegations, unmount `ds` only if currently mounted (a busy dataset aborts here
/// before any mutation), mark `ds` `canmount=noauto`, rename `ds` aside to `old`, rename `target`
/// into `ds`, promote `ds` if `target` was an incremental clone of `ds` (so `ds` owns shared
/// history and `zfs destroy -r <old>` succeeds), re-apply `zfs allow` delegations onto `ds`
/// (rolling back cleanly on failure), hold `canmount=noauto` on filesystems across the entire
/// property-carry loop so `zfs set mountpoint=...` never auto-mounts before
/// `exec=off`/`setuid=off`/etc. are applied, restore `canmount` via `zfs set`, then mount `ds`
/// once via `mount_if_mountable` when `was_mounted && !raw` (deferring any mount error so
/// `rebase()` always runs first).
fn replace(zfs: &dyn Zfs, ds: &str, target: &str, yes: bool, raw: bool) -> anyhow::Result<ReplaceReport> {
    if raw {
        let enc = zfs.get_prop(target, "encryption")?;
        if !enc.as_deref().is_some_and(|e| e != "off") {
            bail!(
                "refusing to replace {ds} with unencrypted {target} (encryption={}); nothing was changed",
                enc.as_deref().unwrap_or("none")
            );
        }
    }
    if !zfs.exists(ds)? {
        zfs.rename(target, ds)?;
        let mount_err =
            if !raw && zfs.dataset_type(ds)? == DsType::Filesystem { mount_if_mountable(zfs, ds).err() } else { None };
        return Ok(ReplaceReport { not_carried: Vec::new(), mount_err });
    }
    let ds_type = zfs.dataset_type(ds)?;
    let target_type = zfs.dataset_type(target)?;
    if target_type != ds_type {
        bail!("refusing to replace {ds} ({ds_type:?}) with {target} ({target_type:?}); nothing was changed");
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
    let is_fs = ds_type == DsType::Filesystem;
    let was_mounted = is_fs && zfs.get_prop(ds, "mounted")?.as_deref() == Some("yes");
    let orig_canmount =
        if is_fs { zfs.get_prop(ds, "canmount")?.unwrap_or_else(|| "on".into()) } else { String::new() };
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
            let _ = zfs.set_props(ds, &[("canmount", &orig_canmount)]);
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
    let temp_noauto = is_fs;
    if temp_noauto {
        // Hold `canmount=noauto` across the entire property-carry loop so `zfs set mountpoint=...`
        // cannot auto-mount before security properties (`exec=off`, `setuid=off`, etc.) are applied.
        if let Err(e) = zfs.set_props(ds, &[("canmount", "noauto")]) {
            failed.push(format!("canmount=noauto ({e})"));
        }
    }
    for (k, v) in props.iter().filter(|(k, _)| k != "canmount" && !NOT_CARRIED.contains(&k.as_str())) {
        if let Err(e) = zfs.set_props(ds, &[(k, v)]) {
            failed.push(format!("{k}={v} ({e})"));
        }
    }
    if temp_noauto && orig_canmount != "noauto" {
        // `canmount` is non-inheritable in OpenZFS (`zfs inherit canmount` exits 1), and setting
        // `canmount=on` on an unmounted dataset does not auto-mount it (OpenZFS `zfs_prop_set_list`).
        if let Err(e) = zfs.set_props(ds, &[("canmount", &orig_canmount)]) {
            failed.push(format!("canmount={orig_canmount} ({e})"));
        }
    }
    let mount_err = if was_mounted && !raw { mount_if_mountable(zfs, ds).err() } else { None };
    eprintln!(
        "the previous contents of {ds} are in {old} (canmount=noauto); delete it with `zfs destroy -r {old}` once you no longer need it"
    );
    Ok(ReplaceReport { not_carried: failed, mount_err })
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_proto::local::LocalSock;
    use strata_zfs::Fake;

    #[test]
    fn restore_validates_target_and_replace_restores_canmount_without_mounting() {
        use strata_zfs::{WrappedZfs, ZfsError, ZfsWrap};

        let dir = tempfile::tempdir().unwrap();
        let z = Fake::open(dir.path()).unwrap();
        z.create_pool("rpool").unwrap();
        z.create("rpool/home", &[("mountpoint", "/mnt/home")]).unwrap();
        z.unmount("rpool/home").unwrap();
        z.create("rpool/home-restore-g1", &[]).unwrap();
        z.unmount("rpool/home-restore-g1").unwrap();

        // Default `canmount` (unset locally) must be restored to `on` via `zfs set` (never `inherit`)
        // while keeping an unmounted dataset unmounted.
        let rep = replace(&z, "rpool/home", "rpool/home-restore-g1", true, false).unwrap();
        assert!(rep.not_carried.is_empty(), "{:?}", rep.not_carried);
        assert!(rep.mount_err.is_none());
        assert_eq!(z.get_prop("rpool/home", "mounted").unwrap().as_deref(), Some("no"));
        assert_eq!(z.get_prop("rpool/home", "canmount").unwrap().as_deref(), Some("on"));
        assert_eq!(z.get_prop("rpool/home", "mountpoint").unwrap().as_deref(), Some("/mnt/home"));

        // Mounted filesystem with explicit `canmount=on` and `exec=off` carries all props
        // and mounts once via `mount_if_mountable`.
        z.create("rpool/app", &[("canmount", "on"), ("mountpoint", "/mnt/app"), ("exec", "off")]).unwrap();
        z.mount("rpool/app").unwrap();
        z.create("rpool/app-restore-g1", &[]).unwrap();
        z.unmount("rpool/app-restore-g1").unwrap();
        let rep = replace(&z, "rpool/app", "rpool/app-restore-g1", true, false).unwrap();
        assert!(rep.not_carried.is_empty(), "{:?}", rep.not_carried);
        assert!(rep.mount_err.is_none());
        assert_eq!(z.get_prop("rpool/app", "mounted").unwrap().as_deref(), Some("yes"));
        assert_eq!(z.get_prop("rpool/app", "canmount").unwrap().as_deref(), Some("on"));
        assert_eq!(z.get_prop("rpool/app", "exec").unwrap().as_deref(), Some("off"));

        // Raw encrypted filesystem with default `canmount=on`: restores `canmount=on` without mounting,
        // and refuses an unencrypted target without mutating `ds`.
        z.create("rpool/enc", &[("encryption", "aes-256-gcm"), ("mountpoint", "/mnt/enc")]).unwrap();
        z.mount("rpool/enc").unwrap();
        z.create("rpool/enc-plain", &[]).unwrap();
        z.unmount("rpool/enc-plain").unwrap();
        let err = replace(&z, "rpool/enc", "rpool/enc-plain", true, true).err().unwrap();
        assert!(err.to_string().contains("unencrypted"), "{err}");
        assert_eq!(z.get_prop("rpool/enc", "mounted").unwrap().as_deref(), Some("yes"));

        z.create("rpool/enc-raw", &[("encryption", "aes-256-gcm")]).unwrap();
        z.unmount("rpool/enc-raw").unwrap();
        let rep = replace(&z, "rpool/enc", "rpool/enc-raw", true, true).unwrap();
        assert!(rep.not_carried.is_empty(), "{:?}", rep.not_carried);
        assert!(rep.mount_err.is_none());
        assert_eq!(z.get_prop("rpool/enc", "mounted").unwrap().as_deref(), Some("no"));
        assert_eq!(z.get_prop("rpool/enc", "canmount").unwrap().as_deref(), Some("on"));

        // `undo()` on rename failure restores `canmount=on` via `set_props` (never `inherit`)
        // and remounts `ds` iff it was previously mounted.
        struct FailRename<'a>(&'a Fake);
        impl ZfsWrap for FailRename<'_> {
            fn inner(&self) -> &dyn Zfs {
                self.0
            }
            fn rename(&self, _from: &str, _to: &str) -> strata_zfs::Result<()> {
                Err(ZfsError::Failed("injected rename failure".into()))
            }
        }
        z.create("rpool/undo-mounted", &[]).unwrap();
        z.mount("rpool/undo-mounted").unwrap();
        z.create("rpool/undo-mounted-new", &[]).unwrap();
        z.unmount("rpool/undo-mounted-new").unwrap();
        let fail_z = WrappedZfs(FailRename(&z));
        assert!(replace(&fail_z, "rpool/undo-mounted", "rpool/undo-mounted-new", true, false).is_err());
        assert_eq!(z.get_prop("rpool/undo-mounted", "canmount").unwrap().as_deref(), Some("on"));
        assert_eq!(z.get_prop("rpool/undo-mounted", "mounted").unwrap().as_deref(), Some("yes"));

        z.create("rpool/undo-unmounted", &[]).unwrap();
        z.unmount("rpool/undo-unmounted").unwrap();
        z.create("rpool/undo-unmounted-new", &[]).unwrap();
        z.unmount("rpool/undo-unmounted-new").unwrap();
        assert!(replace(&fail_z, "rpool/undo-unmounted", "rpool/undo-unmounted-new", true, false).is_err());
        assert_eq!(z.get_prop("rpool/undo-unmounted", "canmount").unwrap().as_deref(), Some("on"));
        assert_eq!(z.get_prop("rpool/undo-unmounted", "mounted").unwrap().as_deref(), Some("no"));

        let (a, _b) = LocalSock::pair().unwrap();
        let net = NetClient::new(a);
        for bad in ["-rpool/x", "rpool/x@s1", "rpool/x y"] {
            let opts = RestoreOpts {
                source: "home".into(),
                snapshot: None,
                target: Some(bad.into()),
                replace: false,
                yes: true,
                full: false,
            };
            assert!(restore(&z, &net, None, &opts).is_err(), "{bad:?} must be rejected");
        }
        let no_src_replace =
            RestoreOpts { source: "home".into(), snapshot: None, target: None, replace: true, yes: true, full: false };
        assert!(restore(&z, &net, None, &no_src_replace).is_err());
    }

    #[test]
    fn replace_rejects_dataset_type_mismatch_without_mutating() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use strata_zfs::{WrappedZfs, ZfsWrap};

        struct TypedZfs<'a> {
            inner: &'a Fake,
            volume_ds: &'a str,
            unmounted: AtomicBool,
            renamed: AtomicBool,
        }

        impl ZfsWrap for TypedZfs<'_> {
            fn inner(&self) -> &dyn Zfs {
                self.inner
            }

            fn dataset_type(&self, ds: &str) -> strata_zfs::Result<DsType> {
                if ds == self.volume_ds { Ok(DsType::Volume) } else { self.inner.dataset_type(ds) }
            }

            fn unmount(&self, ds: &str) -> strata_zfs::Result<()> {
                self.unmounted.store(true, Ordering::SeqCst);
                self.inner.unmount(ds)
            }

            fn rename(&self, from: &str, to: &str) -> strata_zfs::Result<()> {
                self.renamed.store(true, Ordering::SeqCst);
                self.inner.rename(from, to)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let z = Fake::open(dir.path()).unwrap();
        z.create_pool("rpool").unwrap();
        z.create("rpool/data", &[]).unwrap();
        z.mount("rpool/data").unwrap();
        z.create("rpool/data-restore-g1", &[]).unwrap();

        let fs_to_vol = WrappedZfs(TypedZfs {
            inner: &z,
            volume_ds: "rpool/data-restore-g1",
            unmounted: AtomicBool::new(false),
            renamed: AtomicBool::new(false),
        });
        let err = replace(&fs_to_vol, "rpool/data", "rpool/data-restore-g1", false, false).err().unwrap();
        assert_eq!(
            err.to_string(),
            "refusing to replace rpool/data (Filesystem) with rpool/data-restore-g1 (Volume); nothing was changed"
        );
        assert!(!fs_to_vol.unmounted.load(Ordering::SeqCst));
        assert!(!fs_to_vol.renamed.load(Ordering::SeqCst));
        assert_eq!(z.get_prop("rpool/data", "mounted").unwrap().as_deref(), Some("yes"));
        assert_eq!(z.children("rpool").unwrap(), vec!["rpool/data", "rpool/data-restore-g1"]);

        let vol_to_fs = WrappedZfs(TypedZfs {
            inner: &z,
            volume_ds: "rpool/data",
            unmounted: AtomicBool::new(false),
            renamed: AtomicBool::new(false),
        });
        let err = replace(&vol_to_fs, "rpool/data", "rpool/data-restore-g1", false, false).err().unwrap();
        assert_eq!(
            err.to_string(),
            "refusing to replace rpool/data (Volume) with rpool/data-restore-g1 (Filesystem); nothing was changed"
        );
        assert!(!vol_to_fs.unmounted.load(Ordering::SeqCst));
        assert!(!vol_to_fs.renamed.load(Ordering::SeqCst));
        assert_eq!(z.children("rpool").unwrap(), vec!["rpool/data", "rpool/data-restore-g1"]);
    }

    #[test]
    fn restore_target_uses_origin_only_within_same_pool() {
        use std::sync::Mutex;
        use strata_zfs::{Receiving, SendFlags, WrappedZfs, ZfsWrap};

        struct RecordRecv<'a> {
            inner: &'a Fake,
            origins: Mutex<Vec<(String, Option<String>)>>,
        }

        impl ZfsWrap for RecordRecv<'_> {
            fn inner(&self) -> &dyn Zfs {
                self.inner
            }

            fn receive(&self, target: &str, opts: &RecvOpts) -> strata_zfs::Result<Receiving> {
                self.origins.lock().unwrap().push((target.to_string(), opts.origin.clone()));
                self.inner.receive(target, opts)
            }
        }

        let cli_dir = tempfile::tempdir().unwrap();
        let srv_dir = tempfile::tempdir().unwrap();
        let z = Fake::open(cli_dir.path()).unwrap();
        let srv = Fake::open(srv_dir.path()).unwrap();
        z.create_pool("rpool").unwrap();
        z.create_pool("altpool").unwrap();
        z.create("rpool/home", &[]).unwrap();
        z.write_object("rpool/home", 1, b"v1").unwrap();
        z.snapshot(&["rpool/home@local-s1".into()], &[]).unwrap();

        srv.create_pool("tank").unwrap();
        let rx = srv.receive("tank/home@s1", &RecvOpts::default()).unwrap();
        let tx = z.send("rpool/home@local-s1", None, SendFlags::standard(false), None, rx.stdin).unwrap();
        tx.wait().unwrap();
        rx.job.wait().unwrap();
        srv.write_object("tank/home", 2, b"v2").unwrap();
        srv.snapshot(&["tank/home@s2".into()], &[]).unwrap();

        let srv_snaps = srv.snapshots("tank/home", &[]).unwrap();
        assert_eq!(srv_snaps.len(), 2);
        let infos = vec![
            SnapshotInfo { name: "s1".into(), guid: srv_snaps[0].guid, generation: 1, unix_time: 100, used_bytes: 0 },
            SnapshotInfo { name: "s2".into(), guid: srv_snaps[1].guid, generation: 2, unix_time: 200, used_bytes: 0 },
        ];

        let (a, b) = LocalSock::pair().unwrap();
        let srv_for_peer = srv.clone();
        let peer = std::thread::spawn(move || {
            let mut froms = Vec::new();
            while let Some(m) = b.recv().unwrap() {
                match CReq::decode(&m.msg).unwrap() {
                    CReq::ListSnapshots { .. } => {
                        for s in &infos {
                            b.send(&CResp::Snapshot(s.clone()).encode().unwrap(), &[]).unwrap();
                        }
                        b.send(&CResp::ListEnd.encode().unwrap(), &[]).unwrap();
                    }
                    CReq::Restore { snapshot, from, .. } => {
                        froms.push(from.clone());
                        let fd = m.fds.into_iter().next().unwrap();
                        let base = from.as_deref().map(|f| format!("tank/home@{f}"));
                        let job = srv_for_peer
                            .send(
                                &format!("tank/home@{snapshot}"),
                                base.as_deref(),
                                SendFlags::standard(false),
                                None,
                                fd,
                            )
                            .unwrap();
                        job.wait().unwrap();
                        b.send(&CResp::Restored.encode().unwrap(), &[]).unwrap();
                    }
                    other => panic!("unexpected request: {other:?}"),
                }
            }
            froms
        });

        let rec = WrappedZfs(RecordRecv { inner: &z, origins: Mutex::new(Vec::new()) });
        let net = NetClient::new(a);
        let src = SourceConfig {
            dataset: Some("rpool/home".into()),
            file: None,
            device: None,
            interval: None,
            randomized_delay_sec: None,
            stale_after: None,
            create_snapshots: true,
            snapshot_pattern: None,
            raw: false,
        };

        for target in ["altpool/restored", "rpool/restored"] {
            let opts = RestoreOpts {
                source: "home".into(),
                snapshot: Some("s2".into()),
                target: Some(target.into()),
                replace: false,
                yes: true,
                full: false,
            };
            assert_eq!(restore(&rec, &net, Some(&src), &opts).unwrap(), target);
            let got = z.content(target).unwrap();
            assert_eq!(got.get(&1).map(Vec::as_slice), Some(b"v1".as_slice()));
            assert_eq!(got.get(&2).map(Vec::as_slice), Some(b"v2".as_slice()));
        }

        drop(net);
        let froms = peer.join().unwrap();
        assert_eq!(froms, vec![None, Some("s1".into())]);
        assert_eq!(
            *rec.origins.lock().unwrap(),
            vec![("altpool/restored".into(), None), ("rpool/restored".into(), Some("rpool/home@local-s1".into()))]
        );
    }

    #[test]
    fn classify_receive_enforces_zstatus_precedence() {
        use strata_zfs::{ZValidateStatus, ZfsError};

        let conflict = || CResp::error(ErrorCode::Conflict, "not an ancestor");

        assert_eq!(classify_receive(ZValidateStatus::Ok, CResp::Restored, Ok(()), false).unwrap(), Ok(()));
        assert!(
            classify_receive(ZValidateStatus::Ok, CResp::Restored, Err(ZfsError::Failed("disk full".into())), false)
                .is_err()
        );
        assert!(classify_receive(ZValidateStatus::Ok, CResp::Busy { retry_after_ms: 100 }, Ok(()), true).is_err());
        assert_eq!(
            classify_receive(ZValidateStatus::Ok, conflict(), Ok(()), true).unwrap(),
            Err(Refused::Other("Conflict: not an ancestor".into()))
        );
        assert!(classify_receive(ZValidateStatus::Ok, CResp::Ok, Ok(()), false).is_err());

        assert_eq!(
            classify_receive(
                ZValidateStatus::Invalid("bad header".into()),
                CResp::Busy { retry_after_ms: 100 },
                Ok(()),
                true
            )
            .unwrap(),
            Err(Refused::Other("Validation: restore stream refused: bad header".into()))
        );
        assert_eq!(
            classify_receive(ZValidateStatus::Invalid("bad header".into()), conflict(), Ok(()), true).unwrap(),
            Err(Refused::Other("Validation: restore stream refused: bad header".into()))
        );
        let recv_err = classify_receive(
            ZValidateStatus::Invalid("strata-zvalidate: stdout: broken pipe".into()),
            CResp::error(ErrorCode::Internal, "validator pipe closed: broken pipe"),
            Err(ZfsError::Failed("out of space".into())),
            false,
        )
        .unwrap_err();
        assert!(format!("{recv_err:#}").contains("out of space"), "{recv_err:#}");

        assert_eq!(
            classify_receive(ZValidateStatus::Truncated, CResp::Busy { retry_after_ms: 250 }, Ok(()), true).unwrap(),
            Err(Refused::Busy(250))
        );
        assert_eq!(
            classify_receive(ZValidateStatus::Truncated, conflict(), Ok(()), true).unwrap(),
            Err(Refused::NotAncestor)
        );
        assert_eq!(
            classify_receive(ZValidateStatus::Truncated, conflict(), Ok(()), false).unwrap(),
            Err(Refused::Other("Conflict: not an ancestor".into()))
        );
        assert_eq!(
            classify_receive(
                ZValidateStatus::Truncated,
                CResp::error(ErrorCode::Validation, "unexpected Busy mid-restore"),
                Ok(()),
                true,
            )
            .unwrap(),
            Err(Refused::Other("Validation: unexpected Busy mid-restore".into()))
        );
        let pipe_err = classify_receive(
            ZValidateStatus::Truncated,
            CResp::error(ErrorCode::Internal, "validator pipe closed: broken pipe"),
            Err(ZfsError::Failed("no space left".into())),
            false,
        )
        .unwrap_err();
        assert!(format!("{pipe_err:#}").contains("no space left"), "{pipe_err:#}");
        assert_eq!(
            classify_receive(ZValidateStatus::Truncated, CResp::Restored, Ok(()), false).unwrap(),
            Err(Refused::Other("Validation: restore stream ended before DRR_END".into()))
        );
        assert!(classify_receive(ZValidateStatus::Truncated, CResp::Ok, Ok(()), false).is_err());
    }

    struct SpyZfs<'a> {
        inner: &'a Fake,
        volume_ds: Option<&'a str>,
        fail_set_props_ds: Option<&'a str>,
        events: std::sync::Mutex<Vec<String>>,
    }

    impl strata_zfs::ZfsWrap for SpyZfs<'_> {
        fn inner(&self) -> &dyn Zfs {
            self.inner
        }

        fn dataset_type(&self, ds: &str) -> strata_zfs::Result<DsType> {
            if self.volume_ds == Some(ds) { Ok(DsType::Volume) } else { self.inner.dataset_type(ds) }
        }

        fn receive(&self, target: &str, opts: &RecvOpts) -> strata_zfs::Result<strata_zfs::Receiving> {
            self.events.lock().unwrap().push(format!("receive:{target}:no_mount={}", opts.no_mount));
            self.inner.receive(target, opts)
        }

        fn set_props(&self, target: &str, props: &[(&str, &str)]) -> strata_zfs::Result<()> {
            let kv = props.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",");
            self.events.lock().unwrap().push(format!("set_props:{target}:{kv}"));
            if self.fail_set_props_ds == Some(target) {
                return Err(strata_zfs::ZfsError::Failed("injected set_props failure".into()));
            }
            self.inner.set_props(target, props)
        }

        fn mount(&self, ds: &str) -> strata_zfs::Result<()> {
            self.events.lock().unwrap().push(format!("mount:{ds}"));
            self.inner.mount(ds)
        }
    }

    #[test]
    fn restore_hardens_non_replace_filesystem_before_mount_and_skips_zvol() {
        use std::sync::Mutex;
        use strata_zfs::{SendFlags, WrappedZfs};

        let cli_dir = tempfile::tempdir().unwrap();
        let srv_dir = tempfile::tempdir().unwrap();
        let z = Fake::open(cli_dir.path()).unwrap();
        let srv = Fake::open(srv_dir.path()).unwrap();
        z.create_pool("rpool").unwrap();
        srv.create_pool("tank").unwrap();
        srv.create("tank/home", &[]).unwrap();
        srv.write_object("tank/home", 1, b"payload").unwrap();
        srv.snapshot(&["tank/home@s1".into()], &[]).unwrap();
        let snap = srv.snapshots("tank/home", &[]).unwrap().pop().unwrap();
        let info = SnapshotInfo { name: "s1".into(), guid: snap.guid, generation: 1, unix_time: 100, used_bytes: 0 };

        let (a, b) = LocalSock::pair().unwrap();
        let srv_for_peer = srv.clone();
        let peer = std::thread::spawn(move || {
            while let Some(m) = b.recv().unwrap() {
                match CReq::decode(&m.msg).unwrap() {
                    CReq::ListSnapshots { .. } => {
                        b.send(&CResp::Snapshot(info.clone()).encode().unwrap(), &[]).unwrap();
                        b.send(&CResp::ListEnd.encode().unwrap(), &[]).unwrap();
                    }
                    CReq::Restore { snapshot, .. } => {
                        let fd = m.fds.into_iter().next().unwrap();
                        let job = srv_for_peer
                            .send(&format!("tank/home@{snapshot}"), None, SendFlags::standard(false), None, fd)
                            .unwrap();
                        job.wait().unwrap();
                        b.send(&CResp::Restored.encode().unwrap(), &[]).unwrap();
                    }
                    other => panic!("unexpected request: {other:?}"),
                }
            }
        });

        let net = NetClient::new(a);
        let mk_opts = |target: &str| RestoreOpts {
            source: "home".into(),
            snapshot: Some("s1".into()),
            target: Some(target.into()),
            replace: false,
            yes: true,
            full: true,
        };

        // 1. Filesystem: receives with `-u`, hardens setuid/devices/exec strictly before mount.
        let fs_spy =
            WrappedZfs(SpyZfs { inner: &z, volume_ds: None, fail_set_props_ds: None, events: Mutex::new(Vec::new()) });
        assert_eq!(restore(&fs_spy, &net, None, &mk_opts("rpool/staged")).unwrap(), "rpool/staged");
        assert_eq!(
            *fs_spy.events.lock().unwrap(),
            vec![
                "receive:rpool/staged:no_mount=true",
                "set_props:rpool/staged:setuid=off,devices=off,exec=off",
                "mount:rpool/staged",
            ]
        );
        assert_eq!(
            z.get_props("rpool/staged", &["mounted", "setuid", "devices", "exec"]).unwrap(),
            vec![Some("yes".into()), Some("off".into()), Some("off".into()), Some("off".into())]
        );

        // 2. Hardening failure leaves target unmounted without calling `mount`.
        let fail_spy = WrappedZfs(SpyZfs {
            inner: &z,
            volume_ds: None,
            fail_set_props_ds: Some("rpool/fail-harden"),
            events: Mutex::new(Vec::new()),
        });
        assert!(restore(&fail_spy, &net, None, &mk_opts("rpool/fail-harden")).is_err());
        assert_eq!(
            *fail_spy.events.lock().unwrap(),
            vec![
                "receive:rpool/fail-harden:no_mount=true",
                "set_props:rpool/fail-harden:setuid=off,devices=off,exec=off",
            ]
        );
        assert_eq!(z.get_prop("rpool/fail-harden", "mounted").unwrap().as_deref(), Some("no"));

        // 3. Zvol: receives with `-u` and skips filesystem-only properties and mount cleanly.
        let vol_spy = WrappedZfs(SpyZfs {
            inner: &z,
            volume_ds: Some("rpool/zvol-staged"),
            fail_set_props_ds: None,
            events: Mutex::new(Vec::new()),
        });
        assert_eq!(restore(&vol_spy, &net, None, &mk_opts("rpool/zvol-staged")).unwrap(), "rpool/zvol-staged");
        assert_eq!(*vol_spy.events.lock().unwrap(), vec!["receive:rpool/zvol-staged:no_mount=true"]);

        drop(net);
        peer.join().unwrap();
    }

    #[test]
    fn restore_raw_requires_raw_stream_and_hardens_non_replace_fs() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};
        use strata_zfs::{SendFlags, WrappedZfs};

        let cli_dir = tempfile::tempdir().unwrap();
        let srv_dir = tempfile::tempdir().unwrap();
        let z = Fake::open(cli_dir.path()).unwrap();
        let srv = Fake::open(srv_dir.path()).unwrap();
        z.create_pool("rpool").unwrap();
        srv.create_pool("tank").unwrap();
        srv.create("tank/secret", &[("encryption", "aes-256-gcm")]).unwrap();
        srv.write_object("tank/secret", 1, b"classified").unwrap();
        srv.snapshot(&["tank/secret@s1".into()], &[]).unwrap();
        let snap = srv.snapshots("tank/secret", &[]).unwrap().pop().unwrap();
        let info = SnapshotInfo { name: "s1".into(), guid: snap.guid, generation: 1, unix_time: 100, used_bytes: 0 };

        let send_raw = std::sync::Arc::new(AtomicBool::new(false));
        let send_raw_peer = send_raw.clone();
        let (a, b) = LocalSock::pair().unwrap();
        let srv_for_peer = srv.clone();
        let peer = std::thread::spawn(move || {
            while let Some(m) = b.recv().unwrap() {
                match CReq::decode(&m.msg).unwrap() {
                    CReq::ListSnapshots { .. } => {
                        b.send(&CResp::Snapshot(info.clone()).encode().unwrap(), &[]).unwrap();
                        b.send(&CResp::ListEnd.encode().unwrap(), &[]).unwrap();
                    }
                    CReq::Restore { snapshot, .. } => {
                        let fd = m.fds.into_iter().next().unwrap();
                        let raw = send_raw_peer.load(Ordering::SeqCst);
                        let job = srv_for_peer
                            .send(&format!("tank/secret@{snapshot}"), None, SendFlags::standard(raw), None, fd)
                            .unwrap();
                        // Broken pipe is expected when strata-zvalidate rejects a downgraded plaintext stream.
                        let _ = job.wait();
                        b.send(&CResp::Restored.encode().unwrap(), &[]).unwrap();
                    }
                    other => panic!("unexpected request: {other:?}"),
                }
            }
        });

        let net = NetClient::new(a);
        let raw_src = SourceConfig {
            dataset: Some("rpool/secret".into()),
            file: None,
            device: None,
            interval: None,
            randomized_delay_sec: None,
            stale_after: None,
            create_snapshots: true,
            snapshot_pattern: None,
            raw: true,
        };
        let mk_opts = |target: &str| RestoreOpts {
            source: "secret".into(),
            snapshot: Some("s1".into()),
            target: Some(target.into()),
            replace: false,
            yes: true,
            full: true,
        };

        // 1. Compromised server sends a non-raw stream for a `raw = true` source: refused by `--require-raw`.
        send_raw.store(false, Ordering::SeqCst);
        let err = restore(&z, &net, Some(&raw_src), &mk_opts("rpool/downgraded")).unwrap_err();
        assert!(format!("{err:#}").contains("raw encrypted stream is required"), "{err:#}");
        assert!(!z.exists("rpool/downgraded").unwrap());

        // 2. Valid raw filesystem restore hardens setuid/devices/exec without mounting.
        send_raw.store(true, Ordering::SeqCst);
        let fs_spy =
            WrappedZfs(SpyZfs { inner: &z, volume_ds: None, fail_set_props_ds: None, events: Mutex::new(Vec::new()) });
        assert_eq!(
            restore(&fs_spy, &net, Some(&raw_src), &mk_opts("rpool/secret-staged")).unwrap(),
            "rpool/secret-staged"
        );
        assert_eq!(
            *fs_spy.events.lock().unwrap(),
            vec![
                "receive:rpool/secret-staged:no_mount=true",
                "set_props:rpool/secret-staged:setuid=off,devices=off,exec=off",
            ]
        );
        assert_eq!(
            z.get_props("rpool/secret-staged", &["mounted", "encryption", "setuid", "devices", "exec"]).unwrap(),
            vec![
                Some("no".into()),
                Some("aes-256-gcm".into()),
                Some("off".into()),
                Some("off".into()),
                Some("off".into()),
            ]
        );

        // 3. Valid raw zvol restore skips filesystem-only properties and mount cleanly.
        let vol_spy = WrappedZfs(SpyZfs {
            inner: &z,
            volume_ds: Some("rpool/secret-zvol"),
            fail_set_props_ds: None,
            events: Mutex::new(Vec::new()),
        });
        assert_eq!(
            restore(&vol_spy, &net, Some(&raw_src), &mk_opts("rpool/secret-zvol")).unwrap(),
            "rpool/secret-zvol"
        );
        assert_eq!(*vol_spy.events.lock().unwrap(), vec!["receive:rpool/secret-zvol:no_mount=true"]);

        drop(net);
        peer.join().unwrap();
    }

    #[test]
    fn restore_pins_objset_type_to_local_dataset_type() {
        use std::sync::Mutex;
        use strata_zfs::{SendFlags, WrappedZfs};

        let cli_dir = tempfile::tempdir().unwrap();
        let srv_dir = tempfile::tempdir().unwrap();
        let z = Fake::open(cli_dir.path()).unwrap();
        let srv = Fake::open(srv_dir.path()).unwrap();
        z.create_pool("rpool").unwrap();
        z.create("rpool/home", &[]).unwrap();
        srv.create_pool("tank").unwrap();
        srv.create("tank/home", &[]).unwrap();
        srv.write_object("tank/home", 1, b"payload").unwrap();
        srv.snapshot(&["tank/home@s1".into()], &[]).unwrap();
        let snap = srv.snapshots("tank/home", &[]).unwrap().pop().unwrap();
        let info = SnapshotInfo { name: "s1".into(), guid: snap.guid, generation: 1, unix_time: 100, used_bytes: 0 };

        let (a, b) = LocalSock::pair().unwrap();
        let srv_for_peer = srv.clone();
        let peer = std::thread::spawn(move || {
            while let Some(m) = b.recv().unwrap() {
                match CReq::decode(&m.msg).unwrap() {
                    CReq::ListSnapshots { .. } => {
                        b.send(&CResp::Snapshot(info.clone()).encode().unwrap(), &[]).unwrap();
                        b.send(&CResp::ListEnd.encode().unwrap(), &[]).unwrap();
                    }
                    CReq::Restore { snapshot, .. } => {
                        let fd = m.fds.into_iter().next().unwrap();
                        let job = srv_for_peer
                            .send(&format!("tank/home@{snapshot}"), None, SendFlags::standard(false), None, fd)
                            .unwrap();
                        // Broken pipe is expected when strata-zvalidate rejects a mismatched objset type.
                        let _ = job.wait();
                        b.send(&CResp::Restored.encode().unwrap(), &[]).unwrap();
                    }
                    other => panic!("unexpected request: {other:?}"),
                }
            }
        });

        let net = NetClient::new(a);
        let src = SourceConfig {
            dataset: Some("rpool/home".into()),
            file: None,
            device: None,
            interval: None,
            randomized_delay_sec: None,
            stale_after: None,
            create_snapshots: true,
            snapshot_pattern: None,
            raw: false,
        };
        let mk_opts = |target: &str| RestoreOpts {
            source: "home".into(),
            snapshot: Some("s1".into()),
            target: Some(target.into()),
            replace: false,
            yes: true,
            full: true,
        };

        // Local source is a Volume, server sends DMU_OST_ZFS: refused by `--objset-type zvol`.
        let vol_spy = WrappedZfs(SpyZfs {
            inner: &z,
            volume_ds: Some("rpool/home"),
            fail_set_props_ds: None,
            events: Mutex::new(Vec::new()),
        });
        let err = restore(&vol_spy, &net, Some(&src), &mk_opts("rpool/home-mismatch")).unwrap_err();
        assert!(format!("{err:#}").contains("objset type"), "{err:#}");
        assert!(!z.exists("rpool/home-mismatch").unwrap());

        // Local source is a Filesystem, server sends DMU_OST_ZFS: passes `--objset-type zfs`.
        assert_eq!(restore(&z, &net, Some(&src), &mk_opts("rpool/home-ok")).unwrap(), "rpool/home-ok");

        drop(net);
        peer.join().unwrap();
    }
}
