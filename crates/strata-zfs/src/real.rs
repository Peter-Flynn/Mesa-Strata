//! Real pools: `libzfs_core` for snapshot, hold, release, holds, destroy, clone, rollback,
//! bookmark, and resumed send; the `zfs` command (`-Hp` where it prints) for killable
//! non-resumed send, receive, and everything else.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{
    AllowScope, AllowTarget, Bookmark, Delegation, DsType, Job, PoolScrubStatus, Receiving, RecvOpts, Result,
    ScanFunction, ScanState, SendFlags, Snap, VdevErrorSummary, Zfs, ZfsError, lzc, valid_pool_name,
};

const MAX_CHILD_STDERR_BYTES: u64 = 64 * 1024;

// Sanitizes child environment (`LC_ALL=C` keeps error text parseable by `run`), working directory,
// and stdin without coupling `strata-zfs` to `strata-proto`.
fn clean_command(bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    let path = std::env::var_os("PATH")
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| OsString::from("/usr/sbin:/usr/bin:/sbin:/bin"));
    cmd.env_clear().env("PATH", path).env("LC_ALL", "C").env("TZ", "UTC").current_dir("/").stdin(Stdio::null());
    cmd
}

pub struct Real {
    zfs: PathBuf,
    zpool: PathBuf,
}

impl Default for Real {
    fn default() -> Self {
        Real::new("zfs")
    }
}

impl Real {
    pub fn new(zfs: impl Into<PathBuf>) -> Real {
        Real { zfs: zfs.into(), zpool: PathBuf::from("zpool") }
    }

    #[cfg(test)]
    fn with_zpool(mut self, zpool: impl Into<PathBuf>) -> Real {
        self.zpool = zpool.into();
        self
    }

    fn command(&self) -> Command {
        clean_command(&self.zfs)
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        let out = self.command().args(args).output()?;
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

fn spawn_child_job(mut cmd: Command, what: String) -> Result<Job> {
    let mut child = cmd.stderr(Stdio::piped()).spawn()?;
    let err = child.stderr.take().unwrap();
    let stderr = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = err.take(MAX_CHILD_STDERR_BYTES);
        let _ = limited.read_to_end(&mut buf);
        // Drain any excess stderr so a chatty child does not die from SIGPIPE.
        let _ = std::io::copy(&mut limited.into_inner(), &mut std::io::sink());
        String::from_utf8_lossy(&buf).into_owned()
    });
    Ok(Job::Child { child: Some(child), what, stderr: Some(stderr) })
}

fn opt(v: &str) -> Option<String> {
    if v == "-" || v.is_empty() { None } else { Some(v.to_string()) }
}

fn num(field: &str, v: &str) -> Result<u64> {
    v.parse().map_err(|_| ZfsError::Failed(format!("zfs printed a non-numeric {field}: {v:?}")))
}

fn parse_children_props(ds: &str, props_len: usize, out: &str) -> Result<Vec<(String, Vec<Option<String>>)>> {
    let mut children = Vec::new();
    for line in out.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 1 + props_len {
            return Err(ZfsError::Failed(format!("unexpected zfs list output: {line:?}")));
        }
        if f[0] == ds {
            continue;
        }
        children.push((f[0].to_string(), f[1..].iter().map(|v| opt(v)).collect()));
    }
    Ok(children)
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

    fn children_props(&self, ds: &str, props: &[&str]) -> Result<Vec<(String, Vec<Option<String>>)>> {
        let mut cols = Vec::with_capacity(1 + props.len());
        cols.push("name");
        cols.extend_from_slice(props);
        let cols = cols.join(",");
        let out = self.run(&["list", "-Hp", "-d", "1", "-t", "filesystem,volume", "-o", &cols, ds])?;
        parse_children_props(ds, props.len(), &out)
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

    fn get_props(&self, ds: &str, props: &[&str]) -> Result<Vec<Option<String>>> {
        if props.is_empty() {
            return Ok(Vec::new());
        }
        let list = props.join(",");
        let out = self.run(&["get", "-Hp", "-o", "value", &list, ds])?;
        let vals: Vec<Option<String>> = out.lines().map(opt).collect();
        if vals.len() != props.len() {
            return Err(ZfsError::Failed(format!(
                "zfs get {list} {ds}: expected {} values, got {}",
                props.len(),
                vals.len()
            )));
        }
        Ok(vals)
    }

    fn set_props(&self, target: &str, props: &[(&str, &str)]) -> Result<()> {
        if props.is_empty() {
            return Ok(());
        }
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
        if snaps.is_empty() {
            return Ok(());
        }
        lzc::snapshot(snaps, props)
    }

    fn hold(&self, snap: &str, tag: &str) -> Result<()> {
        lzc::hold(snap, tag)
    }

    fn hold_many(&self, snaps: &[String], tag: &str) -> Result<()> {
        if snaps.is_empty() {
            return Ok(());
        }
        lzc::hold_many(snaps, tag)
    }

    fn release(&self, snap: &str, tag: &str) -> Result<()> {
        lzc::release(snap, tag)
    }

    fn release_many(&self, snaps: &[String], tag: &str) -> Result<()> {
        if snaps.is_empty() {
            return Ok(());
        }
        lzc::release_many(snaps, tag)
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
            let err_names: HashSet<&str> = errs.iter().map(|(f, _)| f.as_str()).collect();
            todo.retain(|s| !err_names.contains(s.as_str()));
            failed.extend(errs);
            if todo.len() == before {
                break;
            }
        }
        Ok(failed)
    }

    fn try_destroy_snapshots_atomic(&self, snaps: &[String]) -> Result<Vec<(String, ZfsError)>> {
        if snaps.is_empty() {
            return Ok(Vec::new());
        }
        lzc::destroy_snaps(snaps)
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
        cmd.arg(snap).stdin(Stdio::null()).stdout(Stdio::from(out));
        spawn_child_job(cmd, format!("zfs send {snap}"))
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
        cmd.arg(target).stdin(Stdio::from(r)).stdout(Stdio::null());
        Ok(Receiving { stdin: w, job: spawn_child_job(cmd, format!("zfs receive {target}"))? })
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
        lzc::clone(target_ds, origin_snap)?;
        if !props.is_empty()
            && let Err(e) = self.set_props(target_ds, props)
        {
            let _ = self.destroy(target_ds);
            return Err(e);
        }
        Ok(())
    }

    fn rollback(&self, ds: &str) -> Result<()> {
        lzc::rollback(ds)
    }

    fn pool_scrub_status(&self, pool: &str) -> Result<PoolScrubStatus> {
        if !valid_pool_name(pool) {
            return Err(ZfsError::Failed(format!("invalid pool name {pool:?}")));
        }
        let mut cmd = clean_command(&self.zpool);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).args(["status", "-j", "--json-int", "--", pool]);
        let mut child = cmd.spawn()?;
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let stderr_thread = std::thread::spawn(move || {
            let mut err_bytes = Vec::new();
            let _ = stderr.take(MAX_CHILD_STDERR_BYTES).read_to_end(&mut err_bytes);
            String::from_utf8_lossy(&err_bytes).trim().to_string()
        });
        let mut out_bytes = Vec::new();
        let read_res = stdout.take((MAX_ZPOOL_JSON_BYTES + 1) as u64).read_to_end(&mut out_bytes);
        if out_bytes.len() > MAX_ZPOOL_JSON_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stderr_thread.join();
            return Err(ZfsError::Failed(format!("zpool status JSON exceeds {MAX_ZPOOL_JSON_BYTES} bytes")));
        }
        if let Err(e) = read_res {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stderr_thread.join();
            return Err(e.into());
        }
        let status = child.wait()?;
        let err = stderr_thread.join().unwrap_or_default();
        if !status.success() {
            let what = format!("zpool status -j --json-int -- {pool}: {err}");
            return if err.contains("no such pool") || err.contains("does not exist") {
                Err(ZfsError::NotFound(what))
            } else {
                Err(ZfsError::Failed(what))
            };
        }
        parse_zpool_status_json(pool, &out_bytes)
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

// Caps `zpool status -j` stdout/parser input so anomalous output cannot exhaust memory.
const MAX_ZPOOL_JSON_BYTES: usize = 16 * 1024 * 1024;

fn json_u64(field: &str, val: Option<&serde_json::Value>) -> Result<u64> {
    let Some(v) = val else { return Ok(0) };
    match v {
        serde_json::Value::Null => Ok(0),
        serde_json::Value::Number(n) => n.as_u64().ok_or_else(|| ZfsError::Failed(format!("non-u64 {field}: {n}"))),
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "-" {
                Ok(0)
            } else {
                trimmed.parse::<u64>().map_err(|_| ZfsError::Failed(format!("non-numeric {field}: {s:?}")))
            }
        }
        _ => Err(ZfsError::Failed(format!("unexpected JSON type for {field}"))),
    }
}

fn json_unix_ts(field: &str, val: Option<&serde_json::Value>) -> Result<Option<i64>> {
    let Some(v) = val else { return Ok(None) };
    let ts: u64 = match v {
        serde_json::Value::Null => return Ok(None),
        serde_json::Value::Number(n) => {
            n.as_u64().ok_or_else(|| ZfsError::Failed(format!("invalid Unix timestamp {field}: {n}")))?
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "-" {
                return Ok(None);
            }
            trimmed.parse::<u64>().map_err(|_| ZfsError::Failed(format!("invalid Unix timestamp {field}: {s:?}")))?
        }
        _ => return Err(ZfsError::Failed(format!("unexpected JSON type for {field}"))),
    };
    if ts == 0 {
        return Ok(None);
    }
    let ts = i64::try_from(ts).map_err(|_| ZfsError::Failed(format!("Unix timestamp overflow in {field}: {ts}")))?;
    Ok(Some(ts))
}

fn json_opt_str<'a>(field: &str, val: Option<&'a serde_json::Value>) -> Result<Option<&'a str>> {
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(ZfsError::Failed(format!("unexpected JSON type for {field}"))),
    }
}

fn json_opt_object<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<&'a serde_json::Map<String, serde_json::Value>>> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Object(m)) => Ok(Some(m)),
        Some(_) => Err(ZfsError::Failed(format!("zpool status JSON {key} is not an object"))),
    }
}

fn parse_scan_function(s: &str) -> ScanFunction {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "-" || trimmed.eq_ignore_ascii_case("NONE") {
        ScanFunction::None
    } else if trimmed.eq_ignore_ascii_case("SCRUB") {
        ScanFunction::Scrub
    } else if trimmed.eq_ignore_ascii_case("RESILVER") {
        ScanFunction::Resilver
    } else {
        ScanFunction::Other(trimmed.to_string())
    }
}

fn parse_scan_state(s: &str) -> ScanState {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed == "-" || trimmed.eq_ignore_ascii_case("NONE") {
        ScanState::None
    } else if trimmed.eq_ignore_ascii_case("SCANNING") {
        ScanState::Scanning
    } else if trimmed.eq_ignore_ascii_case("FINISHED") {
        ScanState::Finished
    } else if trimmed.eq_ignore_ascii_case("CANCELED") || trimmed.eq_ignore_ascii_case("CANCELLED") {
        ScanState::Canceled
    } else {
        ScanState::Other(trimmed.to_string())
    }
}

fn walk_vdev_map(
    map: &serde_json::Map<String, serde_json::Value>,
    is_spare: bool,
    out: &mut VdevErrorSummary,
) -> Result<()> {
    for (name, v) in map {
        let obj = v
            .as_object()
            .ok_or_else(|| ZfsError::Failed(format!("zpool status JSON vdev entry {name:?} is not an object")))?;
        let vtype = obj.get("vdev_type").and_then(serde_json::Value::as_str);
        let class = obj.get("class").and_then(serde_json::Value::as_str);
        if vtype.is_some_and(|t| t.eq_ignore_ascii_case("hole"))
            || class.is_some_and(|c| c.eq_ignore_ascii_case("hole"))
        {
            continue;
        }
        if let Some(children) = json_opt_object(obj, "vdevs")?
            && !children.is_empty()
        {
            // Only leaf vdevs contribute to error totals and unhealthy_vdevs so parent/root
            // vdevs never double-count their children's counters.
            walk_vdev_map(children, is_spare, out)?;
        } else {
            out.read = out.read.saturating_add(json_u64("read_errors", obj.get("read_errors"))?);
            out.write = out.write.saturating_add(json_u64("write_errors", obj.get("write_errors"))?);
            out.checksum = out.checksum.saturating_add(json_u64("checksum_errors", obj.get("checksum_errors"))?);
            let state = obj.get("state").and_then(serde_json::Value::as_str).ok_or_else(|| {
                ZfsError::Failed(format!("zpool status JSON leaf vdev {name:?} missing string state"))
            })?;
            let healthy = if is_spare {
                state.eq_ignore_ascii_case("AVAIL")
                    || state.eq_ignore_ascii_case("INUSE")
                    || state.eq_ignore_ascii_case("ONLINE")
            } else {
                state.eq_ignore_ascii_case("ONLINE")
            };
            if !healthy {
                out.unhealthy_vdevs = out.unhealthy_vdevs.saturating_add(1);
            }
        }
    }
    Ok(())
}

pub fn parse_zpool_status_json(pool: &str, input: &[u8]) -> Result<PoolScrubStatus> {
    if !valid_pool_name(pool) {
        return Err(ZfsError::Failed(format!("invalid pool name {pool:?}")));
    }
    if input.len() > MAX_ZPOOL_JSON_BYTES {
        return Err(ZfsError::Failed(format!("zpool status JSON exceeds {MAX_ZPOOL_JSON_BYTES} bytes")));
    }
    let root: serde_json::Value =
        serde_json::from_slice(input).map_err(|e| ZfsError::Failed(format!("parsing zpool status JSON: {e}")))?;
    let root_obj =
        root.as_object().ok_or_else(|| ZfsError::Failed("zpool status JSON root is not an object".into()))?;
    let pools = root_obj
        .get("pools")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| ZfsError::Failed("zpool status JSON missing pools object".into()))?;
    let pool_obj = match pools.get(pool) {
        None => return Err(ZfsError::NotFound(format!("pool {pool} missing from zpool status JSON"))),
        Some(serde_json::Value::Object(m)) => m,
        Some(_) => return Err(ZfsError::Failed(format!("pool {pool} entry is not an object in zpool status JSON"))),
    };

    let state = pool_obj
        .get("state")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ZfsError::Failed(format!("pool {pool} missing state in zpool status JSON")))?
        .to_string();
    let error_count = json_u64("error_count", pool_obj.get("error_count"))?;

    let (
        scan_function,
        scan_state,
        scan_start_unix,
        scan_end_unix,
        scan_to_examine,
        scan_examined,
        scan_errors,
        scan_repaired,
    ) = match json_opt_object(pool_obj, "scan_stats")? {
        Some(scan) => {
            let func = json_opt_str("scan_stats.function", scan.get("function"))?
                .map(parse_scan_function)
                .unwrap_or(ScanFunction::None);
            let st =
                json_opt_str("scan_stats.state", scan.get("state"))?.map(parse_scan_state).unwrap_or(ScanState::None);
            let start = json_unix_ts("scan_stats.start_time", scan.get("start_time"))?;
            let end = json_unix_ts("scan_stats.end_time", scan.get("end_time"))?;
            let to_examine = json_u64("scan_stats.to_examine", scan.get("to_examine"))?;
            let examined = json_u64("scan_stats.examined", scan.get("examined"))?;
            let errors = json_u64("scan_stats.errors", scan.get("errors"))?;
            // OpenZFS `zpool status -j --json-int` emits `pss_processed` under `"processed"`,
            // which counts repaired bytes for scrubs but total resilvered bytes for resilvers.
            let repaired =
                if func == ScanFunction::Scrub { json_u64("scan_stats.processed", scan.get("processed"))? } else { 0 };
            (func, st, start, end, to_examine, examined, errors, repaired)
        }
        None => (ScanFunction::None, ScanState::None, None, None, 0, 0, 0, 0),
    };

    let mut vdev_errors = VdevErrorSummary::default();
    for key in ["vdevs", "dedup", "special", "logs", "l2cache"] {
        if let Some(map) = json_opt_object(pool_obj, key)? {
            walk_vdev_map(map, false, &mut vdev_errors)?;
        }
    }
    if let Some(spares) = json_opt_object(pool_obj, "spares")? {
        walk_vdev_map(spares, true, &mut vdev_errors)?;
    }

    Ok(PoolScrubStatus {
        pool: pool.to_string(),
        state,
        error_count,
        scan_function,
        scan_state,
        scan_start_unix,
        scan_end_unix,
        scan_to_examine,
        scan_examined,
        scan_errors,
        scan_repaired,
        vdev_errors,
    })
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

    #[test]
    fn parses_zpool_status_json_online_degraded_scanning_canceled_never_and_invalid_pool() {
        // 1. ONLINE + SCRUB FINISHED (OpenZFS 2.4 --json-int integers + processed=0).
        let online_finished = r#"{
            "output_version": { "command": "zpool status", "vers_major": 0, "vers_minor": 1 },
            "pools": {
                "tank": {
                    "name": "tank",
                    "state": "ONLINE",
                    "pool_guid": 18032168308227124210,
                    "error_count": 0,
                    "scan_stats": {
                        "function": "SCRUB",
                        "state": "FINISHED",
                        "start_time": 1735000000,
                        "end_time": 1735000120,
                        "to_examine": 1073741824,
                        "examined": 1073741824,
                        "processed": 0,
                        "errors": 0,
                        "scrub_pause": 0
                    },
                    "vdevs": {
                        "tank": {
                            "name": "tank",
                            "vdev_type": "root",
                            "state": "ONLINE",
                            "read_errors": 0,
                            "write_errors": 0,
                            "checksum_errors": 0,
                            "vdevs": {
                                "/dev/vdb": {
                                    "name": "/dev/vdb",
                                    "vdev_type": "disk",
                                    "state": "ONLINE",
                                    "read_errors": 0,
                                    "write_errors": 0,
                                    "checksum_errors": 0
                                }
                            }
                        }
                    }
                }
            }
        }"#;
        let st = parse_zpool_status_json("tank", online_finished.as_bytes()).unwrap();
        assert_eq!(st.pool, "tank");
        assert_eq!(st.state, "ONLINE");
        assert_eq!(st.error_count, 0);
        assert_eq!(st.scan_function, ScanFunction::Scrub);
        assert_eq!(st.scan_state, ScanState::Finished);
        assert_eq!(st.scan_start_unix, Some(1735000000));
        assert_eq!(st.scan_end_unix, Some(1735000120));
        assert_eq!(st.scan_to_examine, 1073741824);
        assert_eq!(st.scan_examined, 1073741824);
        assert_eq!(st.scan_errors, 0);
        assert_eq!(st.scan_repaired, 0);
        assert_eq!(st.vdev_errors, VdevErrorSummary::default());

        let degraded = br#"{
            "pools": {
                "tank": {
                    "state": "DEGRADED",
                    "error_count": "2",
                    "scan_stats": {
                        "function": "SCRUB",
                        "state": "FINISHED",
                        "start_time": "1735001000",
                        "end_time": "1735002000",
                        "to_examine": "2048",
                        "examined": "2048",
                        "processed": "65536",
                        "errors": "3"
                    },
                    "vdevs": {
                        "tank": {
                            "vdev_type": "root",
                            "state": "DEGRADED",
                            "read_errors": 99,
                            "write_errors": 99,
                            "checksum_errors": 99,
                            "vdevs": {
                                "raidz1-0": {
                                    "vdev_type": "raidz",
                                    "state": "DEGRADED",
                                    "read_errors": 50,
                                    "write_errors": 50,
                                    "checksum_errors": 50,
                                    "vdevs": {
                                        "sda": { "vdev_type": "disk", "state": "ONLINE", "read_errors": 1, "write_errors": 0, "checksum_errors": 2 },
                                        "sdb": { "vdev_type": "disk", "state": "DEGRADED", "read_errors": 3, "write_errors": 4, "checksum_errors": 5 }
                                    }
                                },
                                "mirror-1": {
                                    "vdev_type": "mirror",
                                    "state": "DEGRADED",
                                    "read_errors": 20,
                                    "write_errors": 20,
                                    "checksum_errors": 20,
                                    "vdevs": {
                                        "sdc": { "vdev_type": "disk", "state": "ONLINE", "read_errors": 0, "write_errors": 0, "checksum_errors": 0 },
                                        "sdd": { "vdev_type": "disk", "state": "FAULTED", "read_errors": 6, "write_errors": 7, "checksum_errors": 8 }
                                    }
                                }
                            }
                        }
                    },
                    "spares": {
                        "sde": { "vdev_type": "disk", "state": "AVAIL", "read_errors": 0, "write_errors": 0, "checksum_errors": 0 }
                    }
                }
            }
        }"#;
        let deg = parse_zpool_status_json("tank", degraded).unwrap();
        assert_eq!(deg.state, "DEGRADED");
        assert_eq!(deg.error_count, 2);
        assert_eq!(deg.scan_errors, 3);
        assert_eq!(deg.scan_repaired, 65536);
        assert_eq!(deg.vdev_errors, VdevErrorSummary { read: 10, write: 11, checksum: 15, unhealthy_vdevs: 2 });

        let scanning = br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"scan_stats":{"function":"SCRUB","state":"SCANNING","start_time":1735005000,"end_time":0,"to_examine":1000,"examined":400,"errors":0,"processed":0},"vdevs":{}}}}"#;
        let sc = parse_zpool_status_json("tank", scanning).unwrap();
        assert_eq!(sc.scan_function, ScanFunction::Scrub);
        assert_eq!(sc.scan_state, ScanState::Scanning);
        assert_eq!(sc.scan_start_unix, Some(1735005000));
        assert_eq!(sc.scan_end_unix, None);

        let canceled = br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"scan_stats":{"function":"SCRUB","state":"CANCELED","start_time":1735005000,"end_time":1735005100,"to_examine":1000,"examined":500,"errors":0,"processed":0},"vdevs":{}}}}"#;
        let can = parse_zpool_status_json("tank", canceled).unwrap();
        assert_eq!(can.scan_state, ScanState::Canceled);
        assert_eq!(can.scan_end_unix, Some(1735005100));

        // RESILVER `processed` is total bytes resilvered, never scrub-repaired bytes.
        let resilver = br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"scan_stats":{"function":"RESILVER","state":"FINISHED","start_time":1735005000,"end_time":1735009000,"to_examine":4398046511104,"examined":4398046511104,"processed":4398046511104,"errors":0},"vdevs":{}}}}"#;
        let res = parse_zpool_status_json("tank", resilver).unwrap();
        assert_eq!(res.scan_function, ScanFunction::Resilver);
        assert_eq!(res.scan_state, ScanState::Finished);
        assert_eq!(res.scan_repaired, 0);

        // Non-OpenZFS fallback keys (`repaired`/`bytes_repaired`) are ignored.
        let legacy_key = br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"scan_stats":{"function":"SCRUB","state":"FINISHED","start_time":1735005000,"end_time":1735005100,"bytes_repaired":4096,"repaired":4096,"errors":0},"vdevs":{}}}}"#;
        assert_eq!(parse_zpool_status_json("tank", legacy_key).unwrap().scan_repaired, 0);

        let never = br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"vdevs":{}}}}"#;
        let nv = parse_zpool_status_json("tank", never).unwrap();
        assert_eq!(nv.scan_function, ScanFunction::None);
        assert_eq!(nv.scan_state, ScanState::None);
        assert_eq!(nv.scan_end_unix, None);

        let real = Real::default().with_zpool("/nonexistent/zpool");
        for bad in [
            "",
            "1",
            "-tank",
            "mirror",
            "raidz",
            "draid",
            "tank\"q",
            "tank\nnl",
            "tank pool",
            "tank/sub",
            "..",
            ".",
            "tank;id",
        ] {
            assert!(!valid_pool_name(bad), "should reject {bad:?}");
            assert!(parse_zpool_status_json(bad, never).is_err());
            assert!(matches!(real.pool_scrub_status(bad), Err(ZfsError::Failed(_))));
        }
    }

    #[test]
    fn zpool_status_json_fails_closed_on_bad_vdevs_timestamps_and_oversized_input() {
        let bad_cases: &[&[u8]] = &[
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"vdevs":[]}}}"#,
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"spares":"bad"}}}"#,
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"logs":42}}}"#,
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"vdevs":{"disk0":123}}}}"#,
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"vdevs":{"root":{"state":"ONLINE","vdevs":[]}}}}}"#,
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"vdevs":{"disk0":{"vdev_type":"disk","read_errors":0}}}}}"#,
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"vdevs":{"disk0":{"vdev_type":"disk","state":null}}}}}"#,
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"scan_stats":{"function":"SCRUB","state":"FINISHED","start_time":-1,"end_time":100},"vdevs":{}}}}"#,
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"scan_stats":{"function":"SCRUB","state":"FINISHED","start_time":100,"end_time":"-5"},"vdevs":{}}}}"#,
            br#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"scan_stats":{"function":"SCRUB","state":"FINISHED","start_time":9223372036854775808,"end_time":100},"vdevs":{}}}}"#,
        ];
        for raw in bad_cases {
            assert!(
                matches!(parse_zpool_status_json("tank", raw), Err(ZfsError::Failed(_))),
                "must fail closed on {}",
                String::from_utf8_lossy(raw)
            );
        }

        let oversized = vec![b' '; MAX_ZPOOL_JSON_BYTES + 1];
        assert!(matches!(parse_zpool_status_json("tank", &oversized), Err(ZfsError::Failed(_))));
    }

    #[test]
    fn parses_children_props_lines_and_rejects_short_rows() {
        let out = "tank/blk\t-\t1024\ntank/blk/vm1\t-\t4096\ntank/blk/sys\tdisk\t8192\n";
        let got = parse_children_props("tank/blk", 2, out).unwrap();
        assert_eq!(
            got,
            vec![
                ("tank/blk/vm1".into(), vec![None, Some("4096".into())]),
                ("tank/blk/sys".into(), vec![Some("disk".into()), Some("8192".into())]),
            ]
        );
        assert!(parse_children_props("tank/blk", 2, "tank/blk/vm1\t4096\n").is_err());
    }
}
