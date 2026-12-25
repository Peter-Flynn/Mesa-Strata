//! Real pools: `libzfs_core` for snapshot, hold, release, holds, destroy, clone, rollback,
//! bookmark, and resumed send; the `zfs` command (`-Hp` where it prints) for killable
//! non-resumed send, receive, and everything else.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::{
    AllowScope, AllowTarget, Bookmark, Delegation, DsType, Job, PoolScrubStatus, Receiving, RecvOpts, Result,
    ScanFunction, ScanState, SendFlags, Snap, VdevErrorSummary, Zfs, ZfsError, lzc, valid_pool_name,
};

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

    pub fn with_zpool(mut self, zpool: impl Into<PathBuf>) -> Real {
        self.zpool = zpool.into();
        self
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

fn spawn_child_job(mut cmd: Command, what: String) -> Result<Job> {
    let mut child = cmd.stderr(Stdio::piped()).spawn()?;
    let mut err = child.stderr.take().unwrap();
    let stderr = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    Ok(Job::Child { child: Some(child), what, stderr: Some(stderr) })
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

    fn destroy_snapshots_atomic(&self, snaps: &[String]) -> Result<()> {
        if snaps.is_empty() {
            return Ok(());
        }
        lzc::destroy_snaps_atomic(snaps)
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

    fn pool_scrub_status(&self, pool: &str) -> Result<PoolScrubStatus> {
        if !valid_pool_name(pool) {
            return Err(ZfsError::Failed(format!("invalid pool name {pool:?}")));
        }
        let mut cmd = Command::new(&self.zpool);
        cmd.env_clear().env("LC_ALL", "C").env("TZ", "UTC").current_dir("/").stdin(Stdio::null()).args([
            "status",
            "-j",
            "--json-int",
            "--",
            pool,
        ]);
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        let out = cmd.output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let what = format!("zpool status -j --json-int -- {pool}: {err}");
            return if err.contains("no such pool") || err.contains("does not exist") {
                Err(ZfsError::NotFound(what))
            } else {
                Err(ZfsError::Failed(what))
            };
        }
        let stdout = String::from_utf8(out.stdout)
            .map_err(|e| ZfsError::Failed(format!("zpool status JSON is not valid UTF-8: {e}")))?;
        parse_zpool_status_json(pool, &stdout)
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

// Bounds JSON nesting so malformed zpool output cannot exhaust the stack.
const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug)]
enum JsonVal {
    Null,
    Bool,
    Num(String),
    Str(String),
    Array,
    Object(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_object(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Object(m) => Some(m),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> Result<JsonVal> {
        let mut p = JsonParser { bytes: input.as_bytes(), pos: 0 };
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(ZfsError::Failed(format!("trailing bytes in zpool JSON at offset {}", p.pos)));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal> {
        if depth > MAX_JSON_DEPTH {
            return Err(ZfsError::Failed("zpool JSON exceeds maximum nesting depth".into()));
        }
        self.skip_ws();
        let b = self.peek().ok_or_else(|| ZfsError::Failed("unexpected end of zpool JSON".into()))?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.parse_literal(b"true", JsonVal::Bool),
            b'f' => self.parse_literal(b"false", JsonVal::Bool),
            b'n' => self.parse_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonVal::Num),
            _ => Err(ZfsError::Failed(format!("unexpected byte 0x{b:02x} in zpool JSON at offset {}", self.pos))),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(ZfsError::Failed(format!("invalid literal in zpool JSON at offset {}", self.pos)))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(ZfsError::Failed(format!("expected JSON object key at offset {}", self.pos)));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ZfsError::Failed(format!("expected ':' after key {key:?} at offset {}", self.pos)));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => {
                    return Err(ZfsError::Failed(format!("expected ',' or '}}' in zpool JSON at offset {}", self.pos)));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal> {
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array);
        }
        loop {
            let _ = self.parse_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array);
                }
                _ => return Err(ZfsError::Failed(format!("expected ',' or ']' in zpool JSON at offset {}", self.pos))),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| ZfsError::Failed("truncated \\u escape in zpool JSON".into()))?;
        let s = std::str::from_utf8(slice).map_err(|_| ZfsError::Failed("invalid \\u escape in zpool JSON".into()))?;
        let v = u16::from_str_radix(s, 16)
            .map_err(|_| ZfsError::Failed(format!("invalid hex escape \\u{s} in zpool JSON")))?;
        self.pos += 4;
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String> {
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| ZfsError::Failed("truncated string escape in zpool JSON".into()))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = self.parse_hex4()?;
                        let ch = if (0xD800..=0xDBFF).contains(&hi) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(ZfsError::Failed("unpaired UTF-16 high surrogate in zpool JSON".into()));
                            }
                            self.pos += 2;
                            let lo = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err(ZfsError::Failed("invalid UTF-16 low surrogate in zpool JSON".into()));
                            }
                            let cp = 0x1_0000 + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                            char::from_u32(cp)
                                .ok_or_else(|| ZfsError::Failed("invalid surrogate code point in zpool JSON".into()))?
                        } else {
                            char::from_u32(hi as u32)
                                .ok_or_else(|| ZfsError::Failed("unpaired UTF-16 surrogate in zpool JSON".into()))?
                        };
                        out.push(ch);
                    }
                    _ => return Err(ZfsError::Failed(format!("invalid escape \\x{esc:02x} in zpool JSON"))),
                }
            } else if b < 0x20 {
                return Err(ZfsError::Failed(format!("unescaped control byte 0x{b:02x} in zpool JSON string")));
            } else {
                let start = self.pos;
                while let Some(&c) = self.bytes.get(self.pos) {
                    if c == b'"' || c == b'\\' || c < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| ZfsError::Failed("invalid UTF-8 in zpool JSON string".into()))?;
                out.push_str(s);
            }
        }
        Err(ZfsError::Failed("unterminated string in zpool JSON".into()))
    }

    fn parse_number(&mut self) -> Result<String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(ZfsError::Failed(format!("invalid JSON number at offset {start}"))),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ZfsError::Failed(format!("invalid JSON fraction at offset {start}")));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ZfsError::Failed(format!("invalid JSON exponent at offset {start}")));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(std::str::from_utf8(&self.bytes[start..self.pos]).expect("ASCII JSON number").to_string())
    }
}

fn json_u64(field: &str, val: Option<&JsonVal>) -> Result<u64> {
    let Some(v) = val else { return Ok(0) };
    match v {
        JsonVal::Null => Ok(0),
        JsonVal::Num(s) => s.parse::<u64>().map_err(|_| ZfsError::Failed(format!("non-u64 {field}: {s:?}"))),
        JsonVal::Str(s) => {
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

fn json_unix_ts(field: &str, val: Option<&JsonVal>) -> Result<Option<i64>> {
    let Some(v) = val else { return Ok(None) };
    let ts = match v {
        JsonVal::Null => return Ok(None),
        JsonVal::Num(s) => s.parse::<i64>().map_err(|_| ZfsError::Failed(format!("non-i64 {field}: {s:?}")))?,
        JsonVal::Str(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "-" {
                return Ok(None);
            }
            trimmed.parse::<i64>().map_err(|_| ZfsError::Failed(format!("non-numeric {field}: {s:?}")))?
        }
        _ => return Err(ZfsError::Failed(format!("unexpected JSON type for {field}"))),
    };
    Ok((ts > 0).then_some(ts))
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

fn walk_vdev_map(map: &BTreeMap<String, JsonVal>, is_spare: bool, out: &mut VdevErrorSummary) -> Result<()> {
    for v in map.values() {
        let Some(obj) = v.as_object() else { continue };
        let vtype = obj.get("vdev_type").and_then(JsonVal::as_str);
        let class = obj.get("class").and_then(JsonVal::as_str);
        if vtype.is_some_and(|t| t.eq_ignore_ascii_case("hole"))
            || class.is_some_and(|c| c.eq_ignore_ascii_case("hole"))
        {
            continue;
        }
        if let Some(children) = obj.get("vdevs").and_then(JsonVal::as_object).filter(|c| !c.is_empty()) {
            // Only leaf vdevs contribute to error totals and unhealthy_vdevs so parent/root
            // vdevs never double-count their children's counters.
            walk_vdev_map(children, is_spare, out)?;
        } else {
            out.read = out.read.saturating_add(json_u64("read_errors", obj.get("read_errors"))?);
            out.write = out.write.saturating_add(json_u64("write_errors", obj.get("write_errors"))?);
            out.checksum = out.checksum.saturating_add(json_u64("checksum_errors", obj.get("checksum_errors"))?);
            if let Some(state) = obj.get("state").and_then(JsonVal::as_str) {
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
    }
    Ok(())
}

/// Parses OpenZFS `>= 2.4.4` `zpool status -j --json-int -- <pool>` output into `PoolScrubStatus`.
pub fn parse_zpool_status_json(pool: &str, input: &str) -> Result<PoolScrubStatus> {
    if !valid_pool_name(pool) {
        return Err(ZfsError::Failed(format!("invalid pool name {pool:?}")));
    }
    let root = JsonParser::parse(input)?;
    let root_obj =
        root.as_object().ok_or_else(|| ZfsError::Failed("zpool status JSON root is not an object".into()))?;
    let pools = root_obj
        .get("pools")
        .and_then(JsonVal::as_object)
        .ok_or_else(|| ZfsError::Failed("zpool status JSON missing pools object".into()))?;
    let pool_obj = pools
        .get(pool)
        .and_then(JsonVal::as_object)
        .ok_or_else(|| ZfsError::NotFound(format!("pool {pool} missing from zpool status JSON")))?;

    let state = pool_obj
        .get("state")
        .and_then(JsonVal::as_str)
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
    ) = match pool_obj.get("scan_stats") {
        Some(JsonVal::Object(scan)) => {
            let func =
                scan.get("function").and_then(JsonVal::as_str).map(parse_scan_function).unwrap_or(ScanFunction::None);
            let st = scan.get("state").and_then(JsonVal::as_str).map(parse_scan_state).unwrap_or(ScanState::None);
            let start = json_unix_ts("scan_stats.start_time", scan.get("start_time"))?;
            let end = json_unix_ts("scan_stats.end_time", scan.get("end_time"))?;
            let to_examine = json_u64("scan_stats.to_examine", scan.get("to_examine"))?;
            let examined = json_u64("scan_stats.examined", scan.get("examined"))?;
            let errors = json_u64("scan_stats.errors", scan.get("errors"))?;
            // OpenZFS 2.4 `zpool status -j --json-int` serializes `pss_processed` (repaired bytes
            // for scrubs) under `processed`; also accept `repaired` and `bytes_repaired`.
            let repaired_val =
                scan.get("repaired").or_else(|| scan.get("bytes_repaired")).or_else(|| scan.get("processed"));
            let repaired = json_u64("scan_stats.repaired", repaired_val)?;
            (func, st, start, end, to_examine, examined, errors, repaired)
        }
        Some(JsonVal::Null) | None => (ScanFunction::None, ScanState::None, None, None, 0, 0, 0, 0),
        Some(_) => return Err(ZfsError::Failed("zpool status JSON scan_stats is not an object".into())),
    };

    let mut vdev_errors = VdevErrorSummary::default();
    for key in ["vdevs", "dedup", "special", "logs", "l2cache"] {
        if let Some(map) = pool_obj.get(key).and_then(JsonVal::as_object) {
            walk_vdev_map(map, false, &mut vdev_errors)?;
        }
    }
    if let Some(spares) = pool_obj.get("spares").and_then(JsonVal::as_object) {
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
        let st = parse_zpool_status_json("tank", online_finished).unwrap();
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

        // 2. DEGRADED + nested raidz/mirror leaf vdev aggregation (no parent double-counting) + numeric strings.
        let degraded = r#"{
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
                        "bytes_repaired": "65536",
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

        // 3. SCANNING (end_time=0 -> None) and CANCELED and never-scrubbed.
        let scanning = r#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"scan_stats":{"function":"SCRUB","state":"SCANNING","start_time":1735005000,"end_time":0,"to_examine":1000,"examined":400,"errors":0,"repaired":0},"vdevs":{}}}}"#;
        let sc = parse_zpool_status_json("tank", scanning).unwrap();
        assert_eq!(sc.scan_function, ScanFunction::Scrub);
        assert_eq!(sc.scan_state, ScanState::Scanning);
        assert_eq!(sc.scan_start_unix, Some(1735005000));
        assert_eq!(sc.scan_end_unix, None);

        let canceled = r#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"scan_stats":{"function":"SCRUB","state":"CANCELED","start_time":1735005000,"end_time":1735005100,"to_examine":1000,"examined":500,"errors":0,"processed":0},"vdevs":{}}}}"#;
        let can = parse_zpool_status_json("tank", canceled).unwrap();
        assert_eq!(can.scan_state, ScanState::Canceled);
        assert_eq!(can.scan_end_unix, Some(1735005100));

        let never = r#"{"pools":{"tank":{"state":"ONLINE","error_count":0,"vdevs":{}}}}"#;
        let nv = parse_zpool_status_json("tank", never).unwrap();
        assert_eq!(nv.scan_function, ScanFunction::None);
        assert_eq!(nv.scan_state, ScanState::None);
        assert_eq!(nv.scan_end_unix, None);

        // 4. Invalid pool names rejected both in parser and before invoking zpool.
        let real = Real::default().with_zpool("/nonexistent/zpool");
        for bad in ["", "-tank", "tank pool", "tank/sub", "..", ".", "tank;id"] {
            assert!(!valid_pool_name(bad), "should reject {bad:?}");
            assert!(parse_zpool_status_json(bad, never).is_err());
            assert!(matches!(real.pool_scrub_status(bad), Err(ZfsError::Failed(_))));
        }
    }
}
