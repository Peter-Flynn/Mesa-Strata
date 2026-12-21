//! strata-server: the admin CLI (keygen, pubkey, restore-token, status, check-stale, forget).

use std::fmt::Write as _;
use std::io::{BufRead, Read, Write};
use std::path::Path;

use anyhow::{Context, bail};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken};
use strata_proto::fs::atomic_write_file;
use strata_proto::local::LocalSock;
use strata_proto::names::{DurationError, parse_duration_secs, utc_readable, valid_name};
use strata_proto::zipc::{ZReq, ZResp};
use strata_zfs::Zfs;
use zeroize::Zeroizing;

use crate::auth::MAX_RESTORE_TOKEN_TTL_SECS;
use crate::config::ServerConfig;
use crate::mountd::MountClient;
use crate::ops::{
    BASE_HOLD, ListSourcesError, LocatedSource, SourceSet, SourceTree, list_client_sources, locate_source,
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
    if !zfs.exists(&root)? {
        return Ok(out);
    }
    for cds in zfs.children(&root)? {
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

        for (source, tree) in sources {
            let parent = match tree {
                SourceTree::Dataset => &ds_parent,
                SourceTree::Block => &blk_parent,
            };
            let set = SourceSet::load(zfs, parent, &source)?;
            let newest = set.head().map(|(_, s)| s);
            let mut used = 0;
            for m in &set.members {
                used += zfs.get_prop(m, "used")?.and_then(|u| u.parse::<u64>().ok()).unwrap_or(0);
            }
            out.push(SourceStatus {
                configured: cfg.clients.contains_key(&client),
                interval: newest.and_then(|s| s.props.get("strata:interval")).and_then(|v| v.parse().ok()),
                newest: newest.map(|s| (s.name.clone(), s.creation)),
                snapshots: set.snaps.len(),
                used,
                client: client.clone(),
                source,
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

pub fn textfile(st: &[SourceStatus], now: i64) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# TYPE strata_source_last_success_timestamp_seconds gauge");
    for x in st {
        if let Some((_, t)) = &x.newest {
            let _ = writeln!(
                s,
                "strata_source_last_success_timestamp_seconds{{client=\"{}\",source=\"{}\"}} {t}",
                x.client, x.source
            );
        }
    }
    let _ = writeln!(s, "# TYPE strata_source_used_bytes gauge");
    for x in st {
        let _ = writeln!(s, "strata_source_used_bytes{{client=\"{}\",source=\"{}\"}} {}", x.client, x.source, x.used);
    }
    let _ = writeln!(s, "# TYPE strata_source_snapshots gauge");
    for x in st {
        let _ =
            writeln!(s, "strata_source_snapshots{{client=\"{}\",source=\"{}\"}} {}", x.client, x.source, x.snapshots);
    }
    let _ = writeln!(s, "# TYPE strata_source_stale gauge");
    for x in st {
        let _ = writeln!(
            s,
            "strata_source_stale{{client=\"{}\",source=\"{}\"}} {}",
            x.client,
            x.source,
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
        eprintln!("<4>{}/{}{} is stale: newest snapshot from {newest}", x.client, x.source, note);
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
    let text = match path {
        Some(p) if p != Path::new("-") => {
            Zeroizing::new(std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?)
        }
        _ => {
            let mut s = Zeroizing::new(String::new());
            std::io::stdin().read_to_string(&mut s)?;
            s
        }
    };
    let seed = Ed25519Seed::parse(&text).map_err(anyhow::Error::msg)?;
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
        LocatedSource::Dataset(s) => (s, false, false),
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
    for (ds, s) in &set.snaps {
        let full = format!("{ds}@{}", s.name);
        zfs.release(&full, BASE_HOLD)?;
    }
    if is_disk {
        for m in &set.members {
            for child in zfs.children(m)? {
                for s in zfs.snapshots(&child, &[])? {
                    if s.userrefs > 0 {
                        zfs.release(&format!("{child}@{}", s.name), BASE_HOLD)?;
                    }
                }
            }
        }
    }
    let _ = zfs.inherit(&set.client_ds, &format!("strata:rebase:{source}"));
    let mount = is_block.then(|| MountClient::for_config(cfg, zfs));
    let unmount_one = |mc: &MountClient, ds: &str| -> anyhow::Result<()> {
        if let Err(e) = mc.unmount(zfs, ds) {
            if rustix::process::geteuid().is_root() {
                match zfs.unmount(ds) {
                    Ok(()) | Err(strata_zfs::ZfsError::NotFound(_)) => {}
                    Err(strata_zfs::ZfsError::Failed(msg)) if msg.contains("not currently mounted") => {}
                    Err(_) => return Err(e),
                }
            } else {
                return Err(e);
            }
        }
        Ok(())
    };
    for m in &set.members {
        if let Some(mc) = &mount {
            if is_disk {
                // Unmount all partition children strictly before the parent disk dataset.
                for child in zfs.children(m)? {
                    unmount_one(mc, &child)?;
                }
            }
            unmount_one(mc, m)?;
        }
        zfs.destroy_recursive(m)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use strata_zfs::Fake;

    #[test]
    fn unconfigured_client_staleness_is_consistent_and_textfile_is_0644() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path().join("zfs")).unwrap();
        z.create_pool("tank").unwrap();
        z.create("tank/strata", &[]).unwrap();
        z.create("tank/strata/retired", &[]).unwrap();
        z.create("tank/strata/retired/ds", &[]).unwrap();
        z.create("tank/strata/retired/ds/home", &[]).unwrap();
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
}
