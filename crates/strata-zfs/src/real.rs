//! Real pools: libzfs_core for snapshot, hold, release, holds, send, destroy and bookmark;
//! the `zfs` command (`-Hp` where it prints) for receive and everything else.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::{
    AllowScope, AllowTarget, Bookmark, Delegation, DsType, Job, Receiving, RecvOpts, Result, SendFlags, Snap, Zfs,
    ZfsError, lzc,
};

pub struct Real {
    zfs: PathBuf,
}

impl Default for Real {
    fn default() -> Self {
        Real::new("zfs")
    }
}

impl Real {
    pub fn new(zfs: impl Into<PathBuf>) -> Real {
        Real { zfs: zfs.into() }
    }

    /// `run` classifies failures by the English text of zfs's messages, which gettext
    /// translates under other locales.
    fn command(&self) -> Command {
        let mut c = Command::new(&self.zfs);
        c.env("LC_ALL", "C");
        c
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        let out = self.command().args(args).stdin(Stdio::null()).output()?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let what = format!("zfs {}: {err}", args.join(" "));
        if err.contains("does not exist") {
            Err(ZfsError::NotFound(what))
        } else if err.contains("already exists") {
            Err(ZfsError::Exists(what))
        } else if err.contains("busy") {
            Err(ZfsError::Busy(what))
        } else {
            Err(ZfsError::Failed(what))
        }
    }
}

fn opt(v: &str) -> Option<String> {
    if v == "-" || v.is_empty() { None } else { Some(v.to_string()) }
}

fn num(field: &str, v: &str) -> Result<u64> {
    v.parse().map_err(|_| ZfsError::Failed(format!("zfs printed a non-numeric {field}: {v:?}")))
}

impl Zfs for Real {
    fn exists(&self, ds: &str) -> Result<bool> {
        match self.run(&["list", "-H", "-o", "name", ds]) {
            Ok(_) => Ok(true),
            Err(ZfsError::NotFound(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn dataset_type(&self, ds: &str) -> Result<DsType> {
        match self.run(&["get", "-Hp", "-o", "value", "type", ds])?.trim() {
            "filesystem" => Ok(DsType::Filesystem),
            "volume" => Ok(DsType::Volume),
            t => Err(ZfsError::Failed(format!("{ds} is a {t}, not a filesystem or volume"))),
        }
    }

    fn children(&self, ds: &str) -> Result<Vec<String>> {
        let out = self.run(&["list", "-Hp", "-d", "1", "-t", "filesystem,volume", "-o", "name", ds])?;
        Ok(out.lines().filter(|l| *l != ds).map(str::to_string).collect())
    }

    fn snapshots(&self, ds: &str, user_props: &[&str]) -> Result<Vec<Snap>> {
        let mut cols = vec!["name", "guid", "createtxg", "creation", "used", "userrefs", "clones"];
        cols.extend_from_slice(user_props);
        let cols = cols.join(",");
        let out = self.run(&["list", "-Hp", "-t", "snapshot", "-d", "1", "-s", "createtxg", "-o", &cols, ds])?;
        let mut snaps = Vec::new();
        for line in out.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 7 + user_props.len() {
                return Err(ZfsError::Failed(format!("unexpected zfs list output: {line:?}")));
            }
            let Some((parent, name)) = f[0].split_once('@') else { continue };
            if parent != ds {
                continue;
            }
            let mut props = BTreeMap::new();
            for (i, p) in user_props.iter().enumerate() {
                if let Some(v) = opt(f[7 + i]) {
                    props.insert(p.to_string(), v);
                }
            }
            snaps.push(Snap {
                name: name.to_string(),
                guid: num("guid", f[1])?,
                createtxg: num("createtxg", f[2])?,
                creation: num("creation", f[3])? as i64,
                used: num("used", f[4])?,
                userrefs: num("userrefs", f[5])?,
                has_clones: opt(f[6]).is_some(),
                props,
            });
        }
        Ok(snaps)
    }

    fn bookmarks(&self, ds: &str) -> Result<Vec<Bookmark>> {
        let out = self.run(&[
            "list",
            "-Hp",
            "-t",
            "bookmark",
            "-d",
            "1",
            "-s",
            "createtxg",
            "-o",
            "name,guid,createtxg",
            ds,
        ])?;
        let mut v = Vec::new();
        for line in out.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 3 {
                return Err(ZfsError::Failed(format!("unexpected zfs list output: {line:?}")));
            }
            let Some((parent, name)) = f[0].split_once('#') else { continue };
            if parent == ds {
                v.push(Bookmark {
                    name: name.to_string(),
                    guid: num("guid", f[1])?,
                    createtxg: num("createtxg", f[2])?,
                });
            }
        }
        Ok(v)
    }

    fn get_prop(&self, ds: &str, prop: &str) -> Result<Option<String>> {
        Ok(opt(self.run(&["get", "-Hp", "-o", "value", prop, ds])?.trim_end_matches('\n')))
    }

    fn set_props(&self, target: &str, props: &[(&str, &str)]) -> Result<()> {
        let kv: Vec<String> = props.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let mut args = vec!["set"];
        args.extend(kv.iter().map(String::as_str));
        args.push(target);
        self.run(&args).map(drop)
    }

    fn create(&self, ds: &str, props: &[(&str, &str)]) -> Result<()> {
        let kv: Vec<String> = props.iter().map(|(k, v)| format!("{k}={v}")).collect();
        // Skip post-create auto-mount; strata-init mounts _server explicitly and strata-mountd mounts block datasets.
        let mut args = vec!["create", "-u"];
        for p in &kv {
            args.extend(["-o", p.as_str()]);
        }
        args.push(ds);
        self.run(&args).map(drop)
    }

    fn snapshot(&self, snaps: &[String], props: &[(&str, &str)]) -> Result<()> {
        lzc::snapshot(snaps, props)
    }

    fn hold(&self, snap: &str, tag: &str) -> Result<()> {
        lzc::hold(snap, tag)
    }

    fn release(&self, snap: &str, tag: &str) -> Result<()> {
        lzc::release(snap, tag)
    }

    fn holds(&self, snap: &str) -> Result<Vec<String>> {
        lzc::get_holds(snap)
    }

    fn destroy_snapshots(&self, snaps: &[String]) -> Result<Vec<(String, ZfsError)>> {
        // lzc_destroy_snaps destroys none of the list when any snapshot fails, and names every
        // failing one in its error list; calling again without those destroys the rest.
        let mut todo = snaps.to_vec();
        let mut failed = Vec::new();
        while !todo.is_empty() {
            let errs = lzc::destroy_snaps(&todo)?;
            let before = todo.len();
            todo.retain(|s| !errs.iter().any(|(f, _)| f == s));
            failed.extend(errs);
            if todo.len() == before {
                break;
            }
        }
        Ok(failed)
    }

    fn bookmark(&self, snap: &str, bookmark: &str) -> Result<()> {
        lzc::bookmark(snap, bookmark)
    }

    fn destroy_bookmarks(&self, bookmarks: &[String]) -> Result<()> {
        if bookmarks.is_empty() {
            return Ok(());
        }
        lzc::destroy_bookmarks(bookmarks)
    }

    fn send(
        &self,
        snap: &str,
        from: Option<&str>,
        flags: SendFlags,
        resume: Option<(u64, u64)>,
        out: OwnedFd,
    ) -> Result<Job> {
        if resume.is_some() {
            let snap = snap.to_string();
            let from = from.map(str::to_string);
            return Ok(Job::Thread(Some(std::thread::spawn(move || {
                let r = lzc::send(&snap, from.as_deref(), flags, resume, &out);
                drop(out);
                r
            }))));
        }
        // Spawn a killable child process rather than an in-process lzc_send_resume thread so
        // aborted or stalled server restores terminate immediately and release their session slot.
        let mut cmd = self.command();
        cmd.arg("send");
        if flags.large_block {
            cmd.arg("-L");
        }
        if flags.embed {
            cmd.arg("-e");
        }
        if flags.compress {
            cmd.arg("-c");
        }
        if flags.raw {
            cmd.arg("-w");
        }
        if let Some(base) = from {
            cmd.arg("-i").arg(base);
        }
        cmd.arg(snap).stdin(Stdio::null()).stdout(Stdio::from(out)).stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        let mut err = child.stderr.take().unwrap();
        let stderr = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
            s
        });
        Ok(Job::Child { child: Some(child), what: format!("zfs send {snap}"), stderr: Some(stderr) })
    }

    fn receive(&self, target: &str, opts: &RecvOpts) -> Result<Receiving> {
        let (r, w) = crate::pipe()?;
        let mut cmd = self.command();
        cmd.arg("receive");
        if opts.resumable {
            cmd.arg("-s");
        }
        if opts.no_mount {
            cmd.arg("-u");
        }
        for (k, v) in &opts.props {
            cmd.arg("-o").arg(format!("{k}={v}"));
        }
        if let Some(o) = &opts.origin {
            cmd.arg("-o").arg(format!("origin={o}"));
        }
        cmd.arg(target).stdin(Stdio::from(r)).stdout(Stdio::null()).stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        let mut err = child.stderr.take().unwrap();
        let stderr = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
            s
        });
        Ok(Receiving {
            stdin: w,
            job: Job::Child { child: Some(child), what: format!("zfs receive {target}"), stderr: Some(stderr) },
        })
    }

    fn receive_abort(&self, ds: &str) -> Result<()> {
        self.run(&["receive", "-A", ds]).map(drop)
    }

    fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.run(&["rename", from, to]).map(drop)
    }

    fn mount(&self, ds: &str) -> Result<()> {
        self.run(&["mount", ds]).map(drop)
    }

    fn promote(&self, ds: &str) -> Result<()> {
        self.run(&["promote", ds]).map(drop)
    }

    fn inherit(&self, ds: &str, prop: &str) -> Result<()> {
        self.run(&["inherit", prop, ds]).map(drop)
    }

    fn destroy(&self, ds: &str) -> Result<()> {
        match lzc::destroy(ds) {
            // lzc_destroy does not unmount mounted filesystems and returns EBUSY; fall back
            // to `zfs destroy` so mounted empty datasets unmount cleanly.
            Err(ZfsError::Busy(_)) => self.run(&["destroy", ds]).map(drop),
            other => other,
        }
    }

    fn unmount(&self, ds: &str) -> Result<()> {
        self.run(&["unmount", ds]).map(drop)
    }

    fn local_props(&self, ds: &str) -> Result<Vec<(String, String)>> {
        let out = self.run(&["get", "-Hp", "-s", "local", "-o", "property,value", "all", ds])?;
        Ok(out.lines().filter_map(|l| l.split_once('\t')).map(|(k, v)| (k.to_string(), v.to_string())).collect())
    }

    fn destroy_recursive(&self, ds: &str) -> Result<()> {
        self.run(&["destroy", "-r", ds]).map(drop)
    }

    fn allow(&self, user: &str, perms: &str, ds: &str) -> Result<()> {
        self.run(&["allow", "-u", user, perms, ds]).map(drop)
    }

    fn local_allows(&self, ds: &str) -> Result<Vec<Delegation>> {
        let out = self.run(&["allow", ds])?;
        Ok(parse_local_allows(ds, &out))
    }

    fn apply_delegation(&self, ds: &str, deleg: &Delegation) -> Result<()> {
        match deleg {
            Delegation::Set { name, perms } => self.run(&["allow", "-s", name, perms, ds]).map(drop),
            Delegation::CreateTime { perms } => self.run(&["allow", "-c", perms, ds]).map(drop),
            Delegation::Grant { scope, target, perms } => {
                let mut args = vec!["allow"];
                match scope {
                    AllowScope::Local => args.push("-l"),
                    AllowScope::Descendent => args.push("-d"),
                    AllowScope::LocalDescendent => {}
                }
                match target {
                    AllowTarget::User(u) => args.extend(["-u", u.as_str()]),
                    AllowTarget::Group(g) => args.extend(["-g", g.as_str()]),
                    AllowTarget::Everyone => args.push("-e"),
                }
                args.extend([perms.as_str(), ds]);
                self.run(&args).map(drop)
            }
        }
    }

    fn clone_snapshot(&self, origin_snap: &str, target_ds: &str, props: &[(&str, &str)]) -> Result<()> {
        match lzc::clone(target_ds, origin_snap) {
            Ok(()) => {
                if !props.is_empty()
                    && let Err(e) = self.set_props(target_ds, props)
                {
                    let _ = self.destroy(target_ds);
                    return Err(e);
                }
                Ok(())
            }
            Err(ZfsError::Unsupported) => {
                let kv: Vec<String> = props.iter().map(|(k, v)| format!("{k}={v}")).collect();
                let mut args = vec!["clone"];
                for p in &kv {
                    args.extend(["-o", p.as_str()]);
                }
                args.push(origin_snap);
                args.push(target_ds);
                self.run(&args).map(drop)
            }
            Err(e) => Err(e),
        }
    }

    fn rollback(&self, ds: &str) -> Result<()> {
        match lzc::rollback(ds) {
            Ok(()) => Ok(()),
            Err(ZfsError::Unsupported) => {
                let snaps = self.snapshots(ds, &[])?;
                let latest =
                    snaps.last().ok_or_else(|| ZfsError::NotFound(format!("{ds}: no snapshots to roll back to")))?;
                // Never pass `-r`: rollback must only discard uncommitted working-file writes.
                self.run(&["rollback", &format!("{ds}@{}", latest.name)]).map(drop)
            }
            Err(e) => Err(e),
        }
    }
}

/// Parses `zfs allow <ds>` output (under `LC_ALL=C`), extracting only delegations attached
/// directly to `ds` and ignoring inherited ancestor sections. Permission sets come first so
/// re-applying entries in order defines `@set` names before grants reference them.
pub fn parse_local_allows(ds: &str, out: &str) -> Vec<Delegation> {
    enum Section {
        Set,
        CreateTime,
        Grant(AllowScope),
    }
    let mut in_target = false;
    let mut section = None;
    let mut sets = Vec::new();
    let mut create_time = Vec::new();
    let mut grants = Vec::new();

    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("---- Permissions on ") {
            let target = rest.trim_end_matches('-').trim_end();
            in_target = target == ds;
            section = None;
            continue;
        }
        if !in_target {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.bytes().all(|b| b == b'-') {
            continue;
        }
        match trimmed {
            "Permission sets:" => {
                section = Some(Section::Set);
                continue;
            }
            "Create time permissions:" => {
                section = Some(Section::CreateTime);
                continue;
            }
            "Local permissions:" => {
                section = Some(Section::Grant(AllowScope::Local));
                continue;
            }
            "Descendent permissions:" => {
                section = Some(Section::Grant(AllowScope::Descendent));
                continue;
            }
            "Local+Descendent permissions:" => {
                section = Some(Section::Grant(AllowScope::LocalDescendent));
                continue;
            }
            _ => {}
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        match section {
            Some(Section::Set) => match parts.as_slice() {
                [name, perms] if name.starts_with('@') => {
                    sets.push(Delegation::Set { name: (*name).into(), perms: (*perms).into() });
                }
                [perms] => create_time.push(Delegation::CreateTime { perms: (*perms).into() }),
                _ => {}
            },
            Some(Section::CreateTime) => {
                if let [perms] = parts.as_slice() {
                    create_time.push(Delegation::CreateTime { perms: (*perms).into() });
                }
            }
            Some(Section::Grant(scope)) => match parts.as_slice() {
                ["user", who, perms] => grants.push(Delegation::Grant {
                    scope,
                    target: AllowTarget::User((*who).into()),
                    perms: (*perms).into(),
                }),
                ["group", who, perms] => grants.push(Delegation::Grant {
                    scope,
                    target: AllowTarget::Group((*who).into()),
                    perms: (*perms).into(),
                }),
                ["everyone", perms] => {
                    grants.push(Delegation::Grant { scope, target: AllowTarget::Everyone, perms: (*perms).into() })
                }
                _ => {}
            },
            None => {}
        }
    }
    sets.extend(create_time);
    sets.extend(grants);
    sets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_local_delegations_and_skips_inherited() {
        let sample = "\
---- Permissions on rpool/home ---------------------------------------
Permission sets:
\t@backup bookmark,hold,release,send
Create time permissions:
\tdestroy,mount
Local permissions:
\tuser alice snapshot
Descendent permissions:
\tgroup wheel receive
Local+Descendent permissions:
\tuser strata @backup,destroy,mount,snapshot
\teveryone hold
----------------------------------------------------------------------
---- Permissions on rpool --------------------------------------------
Local+Descendent permissions:
\tuser parentonly send
";
        assert_eq!(
            parse_local_allows("rpool/home", sample),
            vec![
                Delegation::Set { name: "@backup".into(), perms: "bookmark,hold,release,send".into() },
                Delegation::CreateTime { perms: "destroy,mount".into() },
                Delegation::Grant {
                    scope: AllowScope::Local,
                    target: AllowTarget::User("alice".into()),
                    perms: "snapshot".into(),
                },
                Delegation::Grant {
                    scope: AllowScope::Descendent,
                    target: AllowTarget::Group("wheel".into()),
                    perms: "receive".into(),
                },
                Delegation::Grant {
                    scope: AllowScope::LocalDescendent,
                    target: AllowTarget::User("strata".into()),
                    perms: "@backup,destroy,mount,snapshot".into(),
                },
                Delegation::Grant {
                    scope: AllowScope::LocalDescendent,
                    target: AllowTarget::Everyone,
                    perms: "hold".into(),
                },
            ]
        );

        let spaced = "\
---- Permissions on rpool/my home ------------------------------------
Local+Descendent permissions:
\tuser strata send
";
        assert_eq!(
            parse_local_allows("rpool/my home", spaced),
            vec![Delegation::Grant {
                scope: AllowScope::LocalDescendent,
                target: AllowTarget::User("strata".into()),
                perms: "send".into(),
            }]
        );
    }
}
