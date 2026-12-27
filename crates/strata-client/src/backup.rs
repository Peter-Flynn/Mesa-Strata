//! The ZFS half of a dataset or zvol backup.
//!
//! The incremental base is a cursor bookmark `<dataset>#strata_<source>_G_<guid hex>`;
//! the client keeps no snapshot between runs. A run:
//! 1. asks the server for its newest snapshot's GUID (`Ready`) and finds the local cursor
//!    with that GUID; if only a local snapshot has it (the previous run crashed after the
//!    server committed), it bookmarks that snapshot first;
//! 2. destroys other cursors of this source and its own leftover snapshots;
//! 3. resumes the server's partial receive when the snapshot it was receiving still exists
//!    here, or asks the server to discard it;
//! 4. takes `@strata_<source>_<UTC>` (or picks the newest `snapshotPattern` match, held
//!    while it is sent), sends it incrementally from the cursor, and once the server has
//!    committed it, creates the new cursor, then destroys the old one, then destroys (or
//!    releases) the snapshot.

use anyhow::{Context, bail};
use strata_proto::BusyBackoff;
use strata_proto::fault;
use strata_proto::msg::{ResumePoint, SourceKind};
use strata_proto::names::{parse_server_snapshot_name, utc_compact};
use strata_zfs::{Bookmark, DsType, SendFlags, Snap, Zfs, ZfsError};

use crate::config::{SourceConfig, glob};
use crate::ipc::{CReq, CResp};
use crate::net::{NetClient, retry_busy};

pub fn cursor_name(source: &str, guid: u64) -> String {
    format!("strata_{source}_G_{guid:016x}")
}

fn parse_cursor(source: &str, name: &str) -> Option<u64> {
    let (prefix, guid) = name.rsplit_once("_G_")?;
    if prefix.strip_prefix("strata_") != Some(source)
        || guid.len() != 16
        || !guid.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    u64::from_str_radix(guid, 16).ok()
}

pub fn own_snapshot_name(source: &str, unix: i64) -> String {
    format!("strata_{source}_{}", utc_compact(unix))
}

fn is_own_snapshot(source: &str, name: &str) -> bool {
    let Some((prefix, stamp)) = name.rsplit_once('_') else {
        return false;
    };
    let b = stamp.as_bytes();
    prefix.strip_prefix("strata_") == Some(source)
        && b.len() == 16
        && b[8] == b'T'
        && b[15] == b'Z'
        && b[..8].iter().all(u8::is_ascii_digit)
        && b[9..15].iter().all(u8::is_ascii_digit)
}

fn hold_tag(source: &str) -> String {
    format!("strata-send-{source}")
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub committed: Vec<String>,
}

struct Ready {
    head: Option<(String, u64)>,
    resume: Option<ResumePoint>,
}

fn expect_ready(r: CResp) -> anyhow::Result<Result<Ready, u32>> {
    match r {
        CResp::Ready { server_gen: u64::MAX, .. } => bail!("server generation overflow"),
        CResp::Ready { head, resume, .. } => Ok(Ok(Ready { head, resume })),
        CResp::Busy { retry_after_ms } => Ok(Err(retry_after_ms)),
        CResp::Error { code, message } => bail!("server: {code:?}: {message}"),
        other => bail!("unexpected reply {other:?}"),
    }
}

fn begin(net: &NetClient, source: &str, kind: SourceKind, raw: bool, retry_scale: f64) -> anyhow::Result<Ready> {
    retry_busy(BusyBackoff::backup(retry_scale), "backup", || {
        expect_ready(net.call(&CReq::Backup { source: source.into(), kind, raw })?)
    })
}

struct Ctx<'a> {
    zfs: &'a dyn Zfs,
    net: &'a NetClient,
    source: &'a str,
    src: &'a SourceConfig,
    ds: &'a str,
    flags: SendFlags,
    interval_secs: Option<u64>,
}

impl Ctx<'_> {
    fn cursors(&self) -> anyhow::Result<Vec<Bookmark>> {
        Ok(self.zfs.bookmarks(self.ds)?.into_iter().filter(|b| parse_cursor(self.source, &b.name).is_some()).collect())
    }

    fn snaps(&self) -> anyhow::Result<Vec<Snap>> {
        let mut v = self.zfs.snapshots(self.ds, &[])?;
        v.sort_by_key(|s| s.createtxg);
        Ok(v)
    }

    fn eligible(&self, s: &Snap) -> bool {
        if self.src.create_snapshots {
            is_own_snapshot(self.source, &s.name)
        } else {
            self.src.snapshot_pattern.as_deref().is_some_and(|p| glob(p, &s.name))
        }
    }

    fn base(&self, head: &Option<(String, u64)>) -> anyhow::Result<Option<Bookmark>> {
        let Some((hname, hguid)) = head else { return Ok(None) };
        if let Some(b) = self.cursors()?.into_iter().find(|b| b.guid == *hguid) {
            return Ok(Some(b));
        }
        if let Some(s) = self.snaps()?.into_iter().find(|s| s.guid == *hguid) {
            let bm = cursor_name(self.source, s.guid);
            log::info!("{}: the server already has {}@{}; recording it as the cursor", self.source, self.ds, s.name);
            self.zfs.bookmark(&format!("{}@{}", self.ds, s.name), &format!("{}#{bm}", self.ds))?;
            return self.cursors()?.into_iter().find(|b| b.guid == *hguid).context("new cursor vanished").map(Some);
        }
        bail!(
            "{}: the server's newest snapshot {hname} (guid {hguid:016x}) has no cursor bookmark or snapshot on {}; \
             the cursor was lost, so the next backup can't be incremental. Back up under a new source name, or \
             have the server forget this one (strata-server forget)",
            self.source,
            self.ds
        )
    }

    fn tidy(&self, base: Option<&Bookmark>, keep_guid: Option<u64>) -> anyhow::Result<()> {
        let stale: Vec<String> = self
            .cursors()?
            .into_iter()
            .filter(|b| Some(b.guid) != base.map(|x| x.guid))
            .map(|b| format!("{}#{}", self.ds, b.name))
            .collect();
        if !stale.is_empty() {
            self.zfs.destroy_bookmarks(&stale)?;
        }
        let tag = hold_tag(self.source);
        let mut doomed = Vec::new();
        for s in self.snaps()? {
            let full = format!("{}@{}", self.ds, s.name);
            if Some(s.guid) == keep_guid {
                continue;
            }
            // A server-named snapshot here is what a restore received; once its cursor exists
            // or the server requests a full rebase backup (`base.is_none()`), it is disposable.
            let restored = parse_server_snapshot_name(&s.name).is_some()
                && (base.is_none() || Some(s.guid) == base.map(|b| b.guid));
            if restored || (self.src.create_snapshots && is_own_snapshot(self.source, &s.name)) {
                doomed.push(full);
            } else if s.userrefs > 0 {
                let holds = match self.zfs.holds(&full) {
                    Ok(h) => h,
                    Err(ZfsError::NotFound(_)) => continue,
                    Err(e) => return Err(e.into()),
                };
                if holds.contains(&tag) {
                    match self.zfs.release(&full, &tag) {
                        Ok(()) | Err(ZfsError::NotFound(_)) => continue,
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
        for (n, e) in self.zfs.destroy_snapshots(&doomed)? {
            log::warn!("could not destroy {n}: {e}");
        }
        Ok(())
    }

    fn stream(&self, snap: &Snap, base: Option<&Bookmark>, resume: Option<(u64, u64)>) -> anyhow::Result<String> {
        let full = format!("{}@{}", self.ds, snap.name);
        let from = base.map(|b| format!("{}#{}", self.ds, b.name));
        let (r, w) = strata_zfs::pipe()?;
        self.net.send(&CReq::Stream, Some(&r))?;
        drop(r);
        let job = self.zfs.send(&full, from.as_deref(), self.flags, resume, w)?;
        let res = job.wait();
        if let Err(e) = &res {
            log::error!("zfs send {full}: {e}");
        }
        fault::point("client.stream.done");
        self.net.send(&CReq::StreamDone { ok: res.is_ok(), interval_secs: self.interval_secs }, None)?;
        match self.net.recv()? {
            CResp::Committed { snapshot } => Ok(snapshot),
            CResp::Error { code, message } => bail!("backup of {full} failed: {code:?}: {message}"),
            other => bail!("unexpected reply {other:?}"),
        }
    }

    /// After the server committed `snap`: new cursor first, then the old cursor goes,
    /// then the snapshot is destroyed (own) or released (pattern mode).
    fn advance(&self, snap: &Snap, old: Option<&Bookmark>) -> anyhow::Result<Bookmark> {
        let full = format!("{}@{}", self.ds, snap.name);
        let bm = cursor_name(self.source, snap.guid);
        self.zfs.bookmark(&full, &format!("{}#{bm}", self.ds))?;
        fault::point("client.cursor.created");
        if let Some(o) = old
            && o.guid != snap.guid
        {
            self.zfs.destroy_bookmarks(&[format!("{}#{}", self.ds, o.name)])?;
        }
        fault::point("client.cursor.advanced");
        if self.src.create_snapshots {
            for (n, e) in self.zfs.destroy_snapshots(std::slice::from_ref(&full))? {
                log::warn!("could not destroy {n}: {e}");
            }
        } else {
            let _ = self.zfs.release(&full, &hold_tag(self.source));
        }
        self.cursors()?.into_iter().find(|b| b.guid == snap.guid).context("new cursor vanished")
    }
}

pub fn backup(
    zfs: &dyn Zfs,
    net: &NetClient,
    source: &str,
    src: &SourceConfig,
    interval_secs: Option<u64>,
    busy_retry_scale: f64,
) -> anyhow::Result<Outcome> {
    let ds = src.dataset.as_deref().with_context(|| format!("source {source} is not a dataset source"))?;
    let kind = match zfs.dataset_type(ds).with_context(|| format!("source {source}: dataset {ds}"))? {
        DsType::Filesystem => SourceKind::Dataset,
        DsType::Volume => SourceKind::Zvol,
    };
    let cx = Ctx { zfs, net, source, src, ds, flags: SendFlags::standard(src.raw), interval_secs };
    let mut out = Outcome::default();
    let mut ready = begin(net, source, kind, src.raw, busy_retry_scale)?;
    for _round in 0..3 {
        let base = cx.base(&ready.head)?;
        let keep = ready.resume.map(|r| r.toguid);
        cx.tidy(base.as_ref(), keep)?;
        if let Some(r) = ready.resume {
            let snap = cx.snaps()?.into_iter().find(|s| s.guid == r.toguid && cx.eligible(s));
            let base_guid = base.as_ref().map_or(0, |b| b.guid);
            // The resume fields come from the server and are untrusted: only a snapshot
            // and base this client holds are resumed, always with the client's own flags;
            // anything else makes the server discard its partial receive.
            let resumable = match snap {
                Some(snap) if r.fromguid == base_guid && r.raw == src.raw => {
                    if !src.create_snapshots {
                        match zfs.hold(&format!("{ds}@{}", snap.name), &hold_tag(source)) {
                            Ok(()) | Err(ZfsError::Exists(_)) => Some(snap),
                            Err(ZfsError::NotFound(_)) => {
                                log::info!(
                                    "{source}: {}@{} vanished before resume hold; discarding resume",
                                    ds,
                                    snap.name
                                );
                                None
                            }
                            Err(e) => return Err(e.into()),
                        }
                    } else {
                        Some(snap)
                    }
                }
                _ => None,
            };
            if let Some(snap) = resumable {
                log::info!("{source}: resuming {}@{} at object {} offset {}", ds, snap.name, r.object, r.offset);
                let committed = cx.stream(&snap, base.as_ref(), Some((r.object, r.offset)))?;
                fault::point("client.committed");
                cx.advance(&snap, base.as_ref())?;
                out.committed.push(committed);
                ready = begin(net, source, kind, src.raw, busy_retry_scale)?;
            } else {
                log::info!("{source}: the server's partial receive can't be resumed from here; discarding it");
                ready = expect_ready(net.call(&CReq::DiscardResume)?)?
                    .map_err(|_| anyhow::anyhow!("server busy after DiscardResume"))?;
            }
            continue;
        }
        let target = if src.create_snapshots {
            let name = own_snapshot_name(source, strata_proto::names::unix_now());
            zfs.snapshot(&[format!("{ds}@{name}")], &[])?;
            fault::point("client.snapshot.taken");
            cx.snaps()?.into_iter().find(|s| s.name == name).context("new snapshot vanished")?
        } else {
            const MAX_HOLD_ATTEMPTS: usize = 5;
            let base_txg = base.as_ref().map_or(0, |b| b.createtxg);
            let head_guid = ready.head.as_ref().map(|h| h.1);
            let mut held = None;
            for attempt in 0..MAX_HOLD_ATTEMPTS {
                let Some(t) = cx
                    .snaps()?
                    .into_iter()
                    .rfind(|s| cx.eligible(s) && s.createtxg > base_txg && Some(s.guid) != head_guid)
                else {
                    log::info!("{source}: no new snapshot matches {:?}; nothing to do", src.snapshot_pattern);
                    net.call(&CReq::Abort)?;
                    return Ok(out);
                };
                match zfs.hold(&format!("{ds}@{}", t.name), &hold_tag(source)) {
                    Ok(()) | Err(ZfsError::Exists(_)) => {
                        held = Some(t);
                        break;
                    }
                    Err(ZfsError::NotFound(_)) if attempt + 1 < MAX_HOLD_ATTEMPTS => {
                        log::info!("{source}: {}@{} vanished before hold; re-listing snapshots", ds, t.name);
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            held.context("snapshot vanished before hold")?
        };
        let committed = cx.stream(&target, base.as_ref(), None)?;
        fault::point("client.committed");
        cx.advance(&target, base.as_ref())?;
        log::info!("{source}: committed {committed}");
        out.committed.push(committed);
        return Ok(out);
    }
    bail!("{source}: gave up after repeated resume rounds")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use strata_proto::local::LocalSock;
    use strata_zfs::Fake;

    fn fake_net(resume: ResumePoint) -> (NetClient, std::thread::JoinHandle<Vec<String>>) {
        let (a, b) = LocalSock::pair().unwrap();
        let t = std::thread::spawn(move || {
            let mut log = Vec::new();
            let reply = |r: CResp| b.send(&r.encode().unwrap(), &[]).unwrap();
            while let Some(m) = b.recv().unwrap() {
                let req = CReq::decode(&m.msg).unwrap();
                log.push(format!("{req:?}"));
                match req {
                    CReq::Backup { .. } => reply(CResp::Ready { server_gen: 0, head: None, resume: Some(resume) }),
                    CReq::DiscardResume => reply(CResp::Ready { server_gen: 0, head: None, resume: None }),
                    CReq::Stream => {
                        let mut f = std::fs::File::from(m.fds.into_iter().next().unwrap());
                        let mut v = Vec::new();
                        f.read_to_end(&mut v).unwrap();
                        log.push(format!("streamed {} bytes", v.len()));
                    }
                    CReq::StreamDone { .. } => {
                        reply(CResp::Committed { snapshot: "strata-20260101T000000Z-g1".into() })
                    }
                    _ => reply(CResp::Ok),
                }
            }
            log
        });
        (NetClient::new(a), t)
    }

    fn setup() -> (tempfile::TempDir, Fake, SourceConfig) {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path()).unwrap();
        z.create_pool("rpool").unwrap();
        z.create("rpool/home", &[]).unwrap();
        z.write_object("rpool/home", 1, b"data").unwrap();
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
        (t, z, src)
    }

    #[test]
    fn untrusted_resume_points_start_the_send_over() {
        // Each case names a leftover own snapshot by GUID but gets another field wrong:
        // an unknown snapshot, a base the client never had, or the other raw mode.
        let cases: [fn(u64) -> ResumePoint; 3] = [
            |_| ResumePoint { fromguid: 0, toguid: 0xbad, object: 1, offset: 0, raw: false },
            |mine| ResumePoint { fromguid: 0x1234, toguid: mine, object: 1, offset: 0, raw: false },
            |mine| ResumePoint { fromguid: 0, toguid: mine, object: 1, offset: 0, raw: true },
        ];
        for case in cases {
            let (_t, z, src) = setup();
            z.snapshot(&[format!("rpool/home@{}", own_snapshot_name("home", 1))], &[]).unwrap();
            let r = case(z.snapshots("rpool/home", &[]).unwrap()[0].guid);
            let (net, t) = fake_net(r);
            let out = backup(&z, &net, "home", &src, None, 0.0).unwrap();
            drop(net);
            let log = t.join().unwrap();
            assert_eq!(out.committed.len(), 1);
            assert!(log.iter().any(|l| l == "DiscardResume"), "{r:?} was not discarded: {log:?}");
        }
    }

    #[test]
    fn names_are_unambiguous() {
        assert_eq!(parse_cursor("home", &cursor_name("home", 0xabc)), Some(0xabc));
        assert_eq!(parse_cursor("home", &cursor_name("home_G_1", 5)), None);
        assert_eq!(parse_cursor("home_G_1", &cursor_name("home_G_1", 5)), Some(5));
        assert_eq!(parse_cursor("home", "strata_home_G_+000000000000001"), None);
        let n = own_snapshot_name("home", 0);
        assert!(is_own_snapshot("home", &n));
        assert!(!is_own_snapshot("hom", &n));
        assert!(!is_own_snapshot("home", &own_snapshot_name("home_x", 0)));
        assert!(is_own_snapshot("home_x", &own_snapshot_name("home_x", 0)));
        assert!(!is_own_snapshot("home", "strata_home_abcdefghT123456Z"));
        assert!(!is_own_snapshot("home", "strata_home_20260101TabcdefZ"));
    }

    #[test]
    fn tidy_ignores_not_found_holds_and_base_fails_when_new_cursor_vanishes() {
        use std::os::fd::OwnedFd;
        use std::sync::Mutex;
        use strata_zfs::{Delegation, Job, PoolScrubStatus, RecvOpts};

        enum ErrKind {
            None,
            NotFound,
            Failed,
        }

        struct RaceZfs<'a> {
            inner: &'a Fake,
            holds_err: Mutex<ErrKind>,
            release_err: Mutex<ErrKind>,
            hide_bookmarks: bool,
        }

        macro_rules! fwd_zfs {
            ($( fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty; )*) => {
                $( fn $name(&self $(, $arg: $ty)*) -> $ret { self.inner.$name($($arg),*) } )*
            };
        }

        impl Zfs for RaceZfs<'_> {
            fwd_zfs! {
                fn exists(&self, ds: &str) -> strata_zfs::Result<bool>;
                fn dataset_type(&self, ds: &str) -> strata_zfs::Result<DsType>;
                fn children(&self, ds: &str) -> strata_zfs::Result<Vec<String>>;
                fn snapshots(&self, ds: &str, user_props: &[&str]) -> strata_zfs::Result<Vec<Snap>>;
                fn get_prop(&self, ds: &str, prop: &str) -> strata_zfs::Result<Option<String>>;
                fn set_props(&self, target: &str, props: &[(&str, &str)]) -> strata_zfs::Result<()>;
                fn create(&self, ds: &str, props: &[(&str, &str)]) -> strata_zfs::Result<()>;
                fn snapshot(&self, snaps: &[String], props: &[(&str, &str)]) -> strata_zfs::Result<()>;
                fn hold(&self, snap: &str, tag: &str) -> strata_zfs::Result<()>;
                fn destroy_snapshots(&self, snaps: &[String]) -> strata_zfs::Result<Vec<(String, ZfsError)>>;
                fn destroy_snapshots_atomic(&self, snaps: &[String]) -> strata_zfs::Result<()>;
                fn bookmark(&self, snap: &str, bookmark: &str) -> strata_zfs::Result<()>;
                fn destroy_bookmarks(&self, bookmarks: &[String]) -> strata_zfs::Result<()>;
                fn send(&self, snap: &str, from: Option<&str>, flags: SendFlags, resume: Option<(u64, u64)>, out: OwnedFd) -> strata_zfs::Result<Job>;
                fn receive(&self, target: &str, opts: &RecvOpts) -> strata_zfs::Result<strata_zfs::Receiving>;
                fn receive_abort(&self, ds: &str) -> strata_zfs::Result<()>;
                fn rename(&self, from: &str, to: &str) -> strata_zfs::Result<()>;
                fn mount(&self, ds: &str) -> strata_zfs::Result<()>;
                fn promote(&self, ds: &str) -> strata_zfs::Result<()>;
                fn inherit(&self, ds: &str, prop: &str) -> strata_zfs::Result<()>;
                fn destroy(&self, ds: &str) -> strata_zfs::Result<()>;
                fn unmount(&self, ds: &str) -> strata_zfs::Result<()>;
                fn local_props(&self, ds: &str) -> strata_zfs::Result<Vec<(String, String)>>;
                fn destroy_recursive(&self, ds: &str) -> strata_zfs::Result<()>;
                fn allow(&self, user: &str, perms: &str, ds: &str) -> strata_zfs::Result<()>;
                fn local_allows(&self, ds: &str) -> strata_zfs::Result<Vec<Delegation>>;
                fn apply_delegation(&self, ds: &str, deleg: &Delegation) -> strata_zfs::Result<()>;
                fn clone_snapshot(&self, origin_snap: &str, target_ds: &str, props: &[(&str, &str)]) -> strata_zfs::Result<()>;
                fn rollback(&self, ds: &str) -> strata_zfs::Result<()>;
                fn pool_scrub_status(&self, pool: &str) -> strata_zfs::Result<PoolScrubStatus>;
            }

            fn bookmarks(&self, ds: &str) -> strata_zfs::Result<Vec<Bookmark>> {
                if self.hide_bookmarks { Ok(Vec::new()) } else { self.inner.bookmarks(ds) }
            }

            fn holds(&self, snap: &str) -> strata_zfs::Result<Vec<String>> {
                match *self.holds_err.lock().unwrap() {
                    ErrKind::None => self.inner.holds(snap),
                    ErrKind::NotFound => Err(ZfsError::NotFound(snap.into())),
                    ErrKind::Failed => Err(ZfsError::Failed("io error".into())),
                }
            }

            fn release(&self, snap: &str, tag: &str) -> strata_zfs::Result<()> {
                match *self.release_err.lock().unwrap() {
                    ErrKind::None => self.inner.release(snap, tag),
                    ErrKind::NotFound => Err(ZfsError::NotFound(snap.into())),
                    ErrKind::Failed => Err(ZfsError::Failed("permission denied".into())),
                }
            }
        }

        let (_t, z, mut src) = setup();
        src.create_snapshots = false;
        src.snapshot_pattern = Some("auto-*".into());
        z.snapshot(&["rpool/home@auto-1".into()], &[]).unwrap();
        z.hold("rpool/home@auto-1", &hold_tag("home")).unwrap();
        let snap_guid = z.snapshots("rpool/home", &[]).unwrap()[0].guid;

        let (a, _b) = LocalSock::pair().unwrap();
        let net = NetClient::new(a);
        let race = RaceZfs {
            inner: &z,
            holds_err: Mutex::new(ErrKind::NotFound),
            release_err: Mutex::new(ErrKind::None),
            hide_bookmarks: true,
        };
        let cx = Ctx {
            zfs: &race,
            net: &net,
            source: "home",
            src: &src,
            ds: "rpool/home",
            flags: SendFlags::standard(false),
            interval_secs: None,
        };

        // 1. Ctx::base must fail if the newly created cursor bookmark vanishes before re-list.
        let err = cx.base(&Some(("strata-20260101T000000Z-g1".into(), snap_guid))).unwrap_err();
        assert!(err.to_string().contains("new cursor vanished"), "{err}");

        // 2. Ctx::tidy ignores NotFound from holds() and release(), but propagates other errors.
        cx.tidy(None, None).unwrap();

        *race.holds_err.lock().unwrap() = ErrKind::Failed;
        assert!(cx.tidy(None, None).is_err());

        *race.holds_err.lock().unwrap() = ErrKind::None;
        *race.release_err.lock().unwrap() = ErrKind::NotFound;
        cx.tidy(None, None).unwrap();

        *race.release_err.lock().unwrap() = ErrKind::Failed;
        assert!(cx.tidy(None, None).is_err());
    }

    #[test]
    fn server_gen_overflow_fails_before_taking_snapshot() {
        let (_t, z, src) = setup();
        let (a, b) = LocalSock::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let m = b.recv().unwrap().unwrap();
            assert!(matches!(CReq::decode(&m.msg).unwrap(), CReq::Backup { .. }));
            b.send(&CResp::Ready { server_gen: u64::MAX, head: None, resume: None }.encode().unwrap(), &[]).unwrap();
        });
        let net = NetClient::new(a);
        let err = backup(&z, &net, "home", &src, None, 0.0).unwrap_err();
        assert!(err.to_string().contains("server generation overflow"), "{err:#}");
        assert!(z.snapshots("rpool/home", &[]).unwrap().is_empty(), "must not snapshot on server_gen overflow");
        drop(net);
        peer.join().unwrap();
    }
}
