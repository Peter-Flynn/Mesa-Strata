//! strata-server: the admin CLI (keygen, pubkey, restore-token, status, check-stale, forget).

use std::fmt::Write as _;
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, bail};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken};
use strata_proto::local::LocalSock;
use strata_proto::names::{utc_readable, valid_name};
use strata_proto::zipc::{ZReq, ZResp};
use strata_zfs::Zfs;
use zeroize::Zeroizing;

use crate::auth::MAX_RESTORE_TOKEN_TTL_SECS;
use crate::config::ServerConfig;
use crate::ops::{BASE_HOLD, REBASE_HOLD, SourceSet, member_source};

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
        match (&self.newest, self.interval) {
            (Some((_, t)), Some(i)) => now - t > 2 * i as i64,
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
        let parent = cfg.client_ds(&client);
        if !zfs.exists(&parent)? {
            continue;
        }
        let names: std::collections::BTreeSet<String> = zfs
            .children(&parent)?
            .iter()
            .filter_map(|c| member_source(c.rsplit('/').next().unwrap_or_default()).map(str::to_string))
            .collect();
        for source in names {
            let set = SourceSet::load(zfs, &parent, &source)?;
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
        let state = if !x.configured {
            "unconfigured"
        } else if x.stale(now) {
            "STALE"
        } else {
            "ok"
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
    for x in st.iter().filter(|x| x.configured && x.stale(t)) {
        any = true;
        let newest = x.newest.as_ref().map(|(_, t)| utc_readable(*t)).unwrap_or_default();
        eprintln!("<4>{}/{} is stale: newest snapshot from {newest}", x.client, x.source);
    }
    if let Some(p) = textfile_path {
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, textfile(&st, t))?;
        std::fs::rename(&tmp, p)?;
    }
    Ok(any)
}

pub fn write_private_key(path: &Path, seed: &Ed25519Seed) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    let encoded = seed.encode();
    writeln!(f, "{}", *encoded)?;
    f.sync_all()?;
    drop(f);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&tmp, path)?;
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
    let spec = spec.trim();
    let (num, mult) = if let Some(n) = spec.strip_suffix('s') {
        (n, 1u64)
    } else if let Some(n) = spec.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = spec.strip_suffix('h') {
        (n, 3600u64)
    } else {
        (spec, 1u64)
    };
    let secs = num.parse::<u64>().with_context(|| format!("invalid ttl {spec:?}"))?.saturating_mul(mult);
    if secs == 0 || secs > MAX_RESTORE_TOKEN_TTL_SECS {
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
    let set = SourceSet::load(zfs, &client_ds, source)?;
    if set.members.is_empty() {
        bail!("{client_ds}/{source} does not exist");
    }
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
        for h in zfs.holds(&full)? {
            if h == BASE_HOLD || h == REBASE_HOLD {
                zfs.release(&full, &h)?;
            }
        }
    }
    let _ = zfs.inherit(&client_ds, &format!("strata:rebase:{source}"));
    // Clones go before their origins; a pass that destroys nothing ends the loop.
    let mut left = set.members.clone();
    while !left.is_empty() {
        let before = left.len();
        left.retain(|m| zfs.destroy_recursive(m).is_err());
        if left.len() == before {
            bail!("could not destroy {}", left.join(", "));
        }
    }
    Ok(())
}
