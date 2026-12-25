//! End-to-end tests: zfsd (data + admin sockets), isolated sandboxed netd workers over
//! pre-connected zfsd sockets, and client ZFS + unprivileged network halves over two fake pools.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_client::config::ClientConfig;
use strata_client::ipc::{CReq, CResp};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed};
use strata_proto::local::{LocalListener, LocalSock};
use strata_zfs::{Fake, Zfs};
use strata_zfsd::admin;
use strata_zfsd::config::ServerConfig;

const ROLE: &str = "STRATA_E2E_ROLE";

fn role_main(role: &str) -> anyhow::Result<()> {
    strata_client::init_logging();
    let env = |k: &str| std::env::var(k).with_context(|| format!("{k} not set"));
    match role {
        "zfsd" => {
            let cfg = ServerConfig::load(Path::new(&env("STRATA_E2E_CFG")?))?;
            let zfs = Arc::new(Fake::open(env("STRATA_E2E_ZFS")?)?);
            let server_seed = cfg.read_server_key()?;
            let client_keys = cfg.client_keys()?;
            let srv = strata_zfsd::server::Server::new(cfg, zfs, server_seed, client_keys);
            let listener = LocalListener::bind(srv.cfg.socket.as_ref().unwrap())?;
            let admin_listener = LocalListener::bind(&srv.cfg.resolved_admin_socket())?;
            strata_zfsd::server::serve_with_admin(srv, listener, Some(admin_listener))
        }
        "client" => client_role(),
        _ => bail!("unknown role {role}"),
    }
}

fn spawn_net(cfg: &ClientConfig, seed: &Ed25519Seed) -> anyhow::Result<(strata_client::net::NetClient, Child)> {
    let mut extra = Vec::new();
    for k in ["RUST_LOG", "STRATA_FAULT", "STRATA_FAULT_TRACE"] {
        if let Ok(v) = std::env::var(k) {
            extra.push((k.to_string(), v));
        }
    }
    strata_client::spawn::spawn_net_child_for_test(&std::env::current_exe()?, &["net-child"], cfg, seed, &extra)
}

fn client_role() -> anyhow::Result<()> {
    let cfg = ClientConfig::load(Path::new(&std::env::var("STRATA_E2E_CFG")?))?;
    let zfs = Fake::open(std::env::var("STRATA_E2E_ZFS")?)?;
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut key_override: Option<PathBuf> = None;
    let mut restore_token: Option<String> = None;
    let mut args = Vec::new();
    let mut it = raw_args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key-file" => key_override = Some(PathBuf::from(it.next().context("missing --key-file value")?)),
            "--restore-token" => restore_token = Some(it.next().context("missing --restore-token value")?),
            _ => args.push(a),
        }
    }
    let seed = cfg.read_seed(None, key_override.as_deref(), restore_token.as_deref())?;
    let (net, mut child) = spawn_net(&cfg, &seed)?;
    drop(seed);
    let r = match args[0].as_str() {
        "backup" => {
            let src = cfg.source(&args[1])?;
            if src.is_block() {
                let mut opts = strata_client::block_backup::BlockBackupOpts {
                    state_dir: cfg.resolved_state_dir(),
                    busy_retry_scale: 0.01,
                    ..Default::default()
                };
                if let Ok(bs) = std::env::var("STRATA_E2E_BLOCK_SIZE") {
                    opts.block_size = bs.parse()?;
                }
                if let Ok(cp) = std::env::var("STRATA_E2E_CHECKPOINT_BYTES") {
                    opts.checkpoint_bytes = cp.parse()?;
                }
                let open_client = cfg.open_client();
                let out =
                    strata_client::block_backup::backup_block(&open_client, &net, &args[1], src, Some(3600), &opts)?;
                eprintln!(
                    "BSTATS sent={} discarded={} unchanged={} matched={} checkpoints={} skipped={}",
                    out.stats.blocks_sent,
                    out.stats.blocks_discarded,
                    out.stats.blocks_unchanged,
                    out.stats.groups_matched,
                    out.stats.checkpoints,
                    out.skipped
                );
                if let Some(snap) = out.committed {
                    println!("{snap}");
                }
            } else {
                let out = strata_client::backup::backup(&zfs, &net, &args[1], src, Some(3600), 0.01)?;
                println!("{}", out.committed.join(" "));
            }
            Ok(())
        }
        "sources" => {
            print!("{}", strata_client::restore::sources_table(&net)?);
            Ok(())
        }
        "snapshots" => {
            print!(
                "{}",
                strata_client::restore::snapshots_table(&strata_client::restore::list_snapshots(&net, &args[1])?)
            );
            Ok(())
        }
        "restore" => {
            let target = args.iter().position(|a| a == "--target" || a == "--to").map(|i| args[i + 1].clone());
            let replace = args.iter().any(|a| a == "--replace");
            let full = args.iter().any(|a| a == "--full");
            let delta = args.iter().any(|a| a == "--delta");
            let kind = strata_client::restore::source_kind(&net, &args[1])?;
            let is_block = match kind {
                Some(strata_proto::msg::SourceKind::Block) => true,
                Some(strata_proto::msg::SourceKind::Dataset | strata_proto::msg::SourceKind::Zvol) => false,
                Some(strata_proto::msg::SourceKind::Disk) => {
                    anyhow::bail!("source {} is a multi-partition disk source", args[1]);
                }
                None => cfg.sources.get(&args[1]).is_some_and(|s| s.is_block()),
            };
            if is_block {
                let opts = strata_client::block_restore::BlockRestoreOpts {
                    source: args[1].clone(),
                    snapshot: Some(args[2].clone()),
                    target: target.map(PathBuf::from),
                    delta,
                    replace,
                    yes: true,
                    full,
                    state_dir: Some(cfg.resolved_state_dir()),
                };
                let (path, st) = strata_client::block_restore::restore_block(&net, cfg.sources.get(&args[1]), &opts)?;
                eprintln!(
                    "RSTATS written={} discarded={} unchanged={} extents={}",
                    st.blocks_written, st.blocks_discarded, st.blocks_unchanged, st.extents_received
                );
                println!("{}", path.display());
            } else {
                let src = cfg.source(&args[1])?;
                let opts = strata_client::restore::RestoreOpts {
                    source: args[1].clone(),
                    snapshot: Some(args[2].clone()),
                    target,
                    replace,
                    yes: true,
                    full,
                };
                println!("{}", strata_client::restore::restore(&zfs, &net, src, &opts)?);
            }
            Ok(())
        }
        other => Err(anyhow::anyhow!("unknown client command {other}")),
    };
    drop(net);
    if r.is_err() {
        let _ = child.kill();
    }
    let _ = child.wait();
    r
}

fn quiet() -> String {
    std::env::var("E2E_SERVER_LOG").unwrap_or_else(|_| "error".into())
}

struct World {
    dir: tempfile::TempDir,
    port: u16,
    server: Fake,
    client: Fake,
    server_pubkey: Ed25519PublicKey,
    zfsd: Option<Child>,
    netds: Arc<Mutex<Vec<Child>>>,
    stop: Arc<AtomicBool>,
    env: Vec<(String, String)>,
    server_cfg: serde_json::Value,
}

impl World {
    fn new() -> anyhow::Result<World> {
        Self::with(|_| {})
    }

    fn with(tweak: impl FnOnce(&mut serde_json::Value)) -> anyhow::Result<World> {
        let dir = tempfile::tempdir()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let server = Fake::open(dir.path().join("server-zfs"))?;
        server.create_pool("tank")?;
        let client = Fake::open(dir.path().join("client-zfs"))?;
        client.create_pool("rpool")?;
        client.create("rpool/home", &[])?;
        std::fs::create_dir(dir.path().join("server-dir"))?;

        let nas_seed1 = Ed25519Seed::generate();
        let nas_seed2 = Ed25519Seed::generate();
        let recovery_seed = Ed25519Seed::generate();
        admin::write_private_key(&dir.path().join("nas.key"), &nas_seed1)?;
        admin::write_private_key(&dir.path().join("nas2.key"), &nas_seed2)?;
        admin::write_private_key(&dir.path().join("nas-recovery.key"), &recovery_seed)?;

        let mut cfg = serde_json::json!({
            "pool": "tank",
            "maxSessions": 4,
            "defaults": {"keep": 30, "dailies": 14},
            "serverDir": dir.path().join("server-dir"),
            "socket": dir.path().join("zfsd.sock"),
            "adminSocket": dir.path().join("admin.sock"),
            "clients": {
                "nas": {
                    "publicKeys": [nas_seed1.public_key().encode(), nas_seed2.public_key().encode()],
                    "recoveryPublicKeys": [recovery_seed.public_key().encode()]
                }
            }
        });
        tweak(&mut cfg);
        let mut w = World {
            dir,
            port,
            server,
            client,
            server_pubkey: Ed25519PublicKey([0; 32]),
            zfsd: None,
            netds: Arc::new(Mutex::new(Vec::new())),
            stop: Arc::new(AtomicBool::new(false)),
            env: Vec::new(),
            server_cfg: cfg,
        };
        w.write_server_cfg()?;
        let scfg = ServerConfig::load(&w.path("server.json"))?;
        w.server_pubkey = strata_zfsd::init::init(&scfg, &w.server, "strata-zfs")?;
        w.write_client_cfg("nas.json", "nas", w.server_pubkey, Some(w.path("nas.key")), serde_json::json!({}))?;
        w.start_acceptor(listener);
        w.start_zfsd()?;
        Ok(w)
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    fn write_server_cfg(&self) -> anyhow::Result<()> {
        std::fs::write(self.path("server.json"), serde_json::to_vec_pretty(&self.server_cfg)?)?;
        Ok(())
    }

    fn write_client_cfg(
        &self,
        file: &str,
        name: &str,
        server_pk: Ed25519PublicKey,
        key_file: Option<PathBuf>,
        extra_sources: serde_json::Value,
    ) -> anyhow::Result<()> {
        let mut c = serde_json::json!({
            "server": format!("127.0.0.1:{}", self.port),
            "serverPublicKey": server_pk.encode(),
            "name": name,
            "sources": {"home": {"dataset": "rpool/home"}}
        });
        if let Some(kf) = key_file {
            c["keyFile"] = serde_json::json!(kf);
        }
        for (k, v) in extra_sources.as_object().unwrap() {
            c["sources"][k] = v.clone();
        }
        std::fs::write(self.path(file), serde_json::to_vec_pretty(&c)?)?;
        Ok(())
    }

    fn start_zfsd(&mut self) -> anyhow::Result<()> {
        let sock = self.path("zfsd.sock");
        let admin_sock = self.path("admin.sock");
        let _ = std::fs::remove_file(&sock);
        let _ = std::fs::remove_file(&admin_sock);
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.env(ROLE, "zfsd")
            .env("RUST_LOG", quiet())
            .env("STRATA_E2E_CFG", self.path("server.json"))
            .env("STRATA_E2E_ZFS", self.path("server-zfs"))
            .envs(self.env.iter().map(|(a, b)| (a, b)))
            .stdin(Stdio::null());
        self.zfsd = Some(cmd.spawn()?);
        let t = Instant::now();
        while !sock.exists() || !admin_sock.exists() {
            ensure!(t.elapsed() < Duration::from_secs(10), "zfsd did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn start_acceptor(&self, listener: TcpListener) {
        let netds = self.netds.clone();
        let stop = self.stop.clone();
        let sock = self.path("zfsd.sock");
        let env_file = self.path("netd.env");
        let exe = std::env::current_exe().unwrap();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(tcp) = conn else { continue };
                let Ok(zfsd_sock) = LocalSock::connect(&sock) else { continue };
                let mut env: Vec<(String, String)> = std::fs::read_to_string(&env_file)
                    .unwrap_or_default()
                    .lines()
                    .filter_map(|l| l.split_once('=').map(|(a, b)| (a.to_string(), b.to_string())))
                    .collect();
                env.push(("RUST_LOG".into(), quiet()));
                if let Ok(c) = strata_netd::spawn_worker(&exe, &["netd-worker"], &tcp, &zfsd_sock, &env) {
                    netds.lock().unwrap().push(c);
                }
            }
        });
    }

    fn set_env(&mut self, env: &[(&str, &str)]) -> anyhow::Result<()> {
        self.env = env.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let text: String = self.env.iter().map(|(a, b)| format!("{a}={b}\n")).collect();
        std::fs::write(self.path("netd.env"), text)?;
        Ok(())
    }

    fn client_cmd(&self, cfg: &str, args: &[&str]) -> anyhow::Result<(ExitStatus, String, String)> {
        let out = Command::new(std::env::current_exe()?)
            .env(ROLE, "client")
            .env("STRATA_E2E_CFG", self.path(cfg))
            .env("STRATA_E2E_ZFS", self.path("client-zfs"))
            .envs(self.env.iter().map(|(a, b)| (a, b)))
            .args(args)
            .stdin(Stdio::null())
            .output()?;
        Ok((
            out.status,
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }

    fn backup(&self) -> anyhow::Result<String> {
        self.backup_as("nas.json", "home")
    }

    fn backup_as(&self, cfg: &str, source: &str) -> anyhow::Result<String> {
        let (st, out, err) = self.client_cmd(cfg, &["backup", source])?;
        ensure!(st.success(), "backup failed ({st}):\n{err}");
        Ok(out.trim().to_string())
    }

    fn power_cut(&mut self) {
        if let Some(mut z) = self.zfsd.take() {
            let _ = z.kill();
            let _ = z.wait();
        }
        for mut c in self.netds.lock().unwrap().drain(..) {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn reap_netds(&self) {
        let t = Instant::now();
        loop {
            let mut v = self.netds.lock().unwrap();
            v.retain_mut(|c| c.try_wait().ok().flatten().is_none());
            if v.is_empty() || t.elapsed() > Duration::from_secs(5) {
                return;
            }
            drop(v);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn server_ds(&self) -> &'static str {
        "tank/strata/nas/ds/home"
    }

    fn server_snaps(&self) -> anyhow::Result<Vec<strata_zfs::Snap>> {
        Ok(self.server_set()?.snaps.into_iter().map(|(_, s)| s).collect())
    }

    fn server_set(&self) -> anyhow::Result<strata_zfsd::ops::SourceSet> {
        Ok(strata_zfsd::ops::SourceSet::load(&self.server, "tank/strata/nas/ds", "home")?)
    }

    fn check_converged(&self) -> anyhow::Result<()> {
        let set = self.server_set()?;
        let (head_ds, head) = set.head().context("server has no snapshot")?;
        let live = self.client.content("rpool/home")?;
        let backed = self.server.content(&format!("{head_ds}@{}", head.name))?;
        ensure!(live == backed, "server head {} differs from the client's data", head.name);
        let cursors = self.client.bookmarks("rpool/home")?;
        ensure!(cursors.len() == 1, "expected one cursor, found {:?}", cursors);
        ensure!(cursors[0].guid == head.guid, "cursor is not at the server head");
        let own = self.client.snapshots("rpool/home", &[])?;
        ensure!(own.is_empty(), "client kept snapshots: {:?}", own.iter().map(|s| &s.name).collect::<Vec<_>>());
        for (ds, s) in &set.snaps {
            let holds = self.server.holds(&format!("{ds}@{}", s.name))?;
            let want: Vec<String> = if s.name == head.name { vec!["strata-base".into()] } else { vec![] };
            ensure!(holds == want, "{ds}@{} holds {:?}", s.name, holds);
        }
        for m in &set.members {
            ensure!(!self.server.has_partial(m)?, "partial receive left on {m}");
        }
        ensure!(self.server.get_prop(head_ds, "origin")?.is_none(), "head dataset {head_ds} is still a clone");
        ensure!(
            self.server.get_prop("tank/strata/nas/ds", "strata:rebase:home")?.is_none(),
            "rebase marker left behind"
        );
        Ok(())
    }

    fn replace_with(&self, snapshot: &str, target: &str) -> anyhow::Result<()> {
        let (st, _, err) =
            self.client_cmd("nas.json", &["restore", "home", snapshot, "--target", target, "--replace"])?;
        ensure!(st.success(), "restore --replace {snapshot}: {err}");
        Ok(())
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        self.power_cut();
    }
}

fn fill(z: &Fake, ds: &str, seed: u8, objects: u64, size: usize) -> anyhow::Result<()> {
    for o in 0..objects {
        let data: Vec<u8> =
            (0..size).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed).wrapping_add(o as u8)).collect();
        z.write_object(ds, o + 1, &data)?;
    }
    Ok(())
}

fn t_full_then_incremental() -> anyhow::Result<()> {
    let w = World::new()?;
    fill(&w.client, "rpool/home", 1, 5, 50_000)?;
    let first = w.backup()?;
    ensure!(first.ends_with("-g1"), "first snapshot {first}");
    w.check_converged()?;
    w.client.write_object("rpool/home", 2, b"changed")?;
    w.client.delete_object("rpool/home", 3)?;
    let second = w.backup()?;
    ensure!(second.ends_with("-g2"), "second snapshot {second}");
    w.check_converged()?;
    let snaps = w.server_snaps()?;
    ensure!(snaps.len() == 2);
    ensure!(snaps[1].props.get("strata:gen").map(String::as_str) == Some("2"), "{:?}", snaps[1].props);
    ensure!(snaps[1].props.get("strata:interval").map(String::as_str) == Some("3600"));
    ensure!(w.server.get_prop(w.server_ds(), "readonly")?.as_deref() == Some("on"));
    let (st, out, err) = w.client_cmd("nas.json", &["sources"])?;
    ensure!(st.success() && out.contains("home") && out.contains("Dataset"), "sources: {out}{err}");
    Ok(())
}

fn t_auth_rotation_and_no_lockout() -> anyhow::Result<()> {
    let w = World::new()?;
    fill(&w.client, "rpool/home", 2, 2, 1000)?;

    // Wrong client key fails authentication without locking out the legitimate client.
    let bad_seed = Ed25519Seed::generate();
    admin::write_private_key(&w.path("bad.key"), &bad_seed)?;
    for _ in 0..3 {
        let (st, _, err) = w.client_cmd("nas.json", &["--key-file", w.path("bad.key").to_str().unwrap(), "sources"])?;
        ensure!(!st.success() && err.contains("AuthFailed"), "expected AuthFailed: {err}");
    }

    // Wrong pinned server public key fails TLS 1.3 RPK verification.
    let wrong_server_pk = Ed25519Seed::generate().public_key();
    w.write_client_cfg("wrong-srv.json", "nas", wrong_server_pk, Some(w.path("nas.key")), serde_json::json!({}))?;
    let (st, _, err) = w.client_cmd("wrong-srv.json", &["sources"])?;
    ensure!(
        !st.success() && (err.contains("UnknownIssuer") || err.contains("invalid peer certificate")),
        "expected TLS pin failure: {err}"
    );

    // Legitimate client succeeds immediately with key 1, then rotates seamlessly to key 2.
    let g1 = w.backup()?;
    ensure!(g1.ends_with("-g1"), "{g1}");
    w.client.write_object("rpool/home", 1, b"rotated")?;
    let (st, out, err) =
        w.client_cmd("nas.json", &["--key-file", w.path("nas2.key").to_str().unwrap(), "backup", "home"])?;
    ensure!(st.success() && out.trim().ends_with("-g2"), "rotated key failed: {out}{err}");
    w.check_converged()?;
    Ok(())
}

fn t_restore_only_offline_and_ephemeral_token() -> anyhow::Result<()> {
    let w = World::new()?;
    fill(&w.client, "rpool/home", 3, 2, 4096)?;
    let snap = w.backup()?;
    let expected = w.client.content("rpool/home")?;

    // Offline recoveryPublicKeys: read-only restore succeeds, backup is Forbidden.
    let rec_key = w.path("nas-recovery.key");
    let rec_str = rec_key.to_str().unwrap();
    let (st, out, err) = w.client_cmd("nas.json", &["--key-file", rec_str, "sources"])?;
    ensure!(st.success() && out.contains("home"), "recovery sources: {out}{err}");
    let (st, _, err) = w.client_cmd("nas.json", &["--key-file", rec_str, "backup", "home"])?;
    ensure!(!st.success() && err.contains("Forbidden"), "recovery backup must be Forbidden: {err}");
    let (st, _, err) =
        w.client_cmd("nas.json", &["--key-file", rec_str, "restore", "home", &snap, "--target", "rpool/rec-offline"])?;
    ensure!(st.success(), "recovery restore failed: {err}");
    ensure!(w.client.content("rpool/rec-offline")? == expected);
    let (st, _, err) = w.client_cmd(
        "nas.json",
        &["--key-file", rec_str, "restore", "home", &snap, "--target", "rpool/rec-rep", "--replace"],
    )?;
    ensure!(!st.success() && err.contains("ReadWrite"), "recovery --replace must be refused: {err}");
    ensure!(!w.client.exists("rpool/rec-rep")?, "recovery --replace must not create target");

    // Ephemeral restore-token issued over admin.sock: succeeds on restore, Forbidden on backup.
    let token = admin::issue_restore_token(&w.path("admin.sock"), "nas", 300)?;
    w.write_client_cfg("tok.json", "nas", w.server_pubkey, None, serde_json::json!({}))?;
    let (st, out, err) = w.client_cmd("tok.json", &["--restore-token", &token, "sources"])?;
    ensure!(st.success() && out.contains("home"), "token sources: {out}{err}");
    let (st, _, err) = w.client_cmd("tok.json", &["--restore-token", &token, "backup", "home"])?;
    ensure!(!st.success() && err.contains("Forbidden"), "token backup must be Forbidden: {err}");
    let (st, _, err) =
        w.client_cmd("tok.json", &["--restore-token", &token, "restore", "home", &snap, "--target", "rpool/rec-tok"])?;
    ensure!(st.success(), "token restore failed: {err}");
    ensure!(w.client.content("rpool/rec-tok")? == expected);
    let (st, _, err) = w.client_cmd(
        "tok.json",
        &["--restore-token", &token, "restore", "home", &snap, "--target", "rpool/tok-rep", "--replace"],
    )?;
    ensure!(!st.success() && err.contains("ReadWrite"), "token --replace must be refused: {err}");
    ensure!(!w.client.exists("rpool/tok-rep")?, "token --replace must not create target");

    // Revoking immediately invalidates the ephemeral token.
    admin::revoke_restore_tokens(&w.path("admin.sock"), "nas")?;
    let (st, _, err) = w.client_cmd("tok.json", &["--restore-token", &token, "sources"])?;
    ensure!(!st.success() && err.contains("AuthFailed"), "revoked token must fail: {err}");
    Ok(())
}

fn t_retention() -> anyhow::Result<()> {
    let w = World::with(|c| c["clients"]["nas"]["keep"] = serde_json::json!(3))?;
    for i in 0..5u8 {
        w.client.write_object("rpool/home", 1, &[i; 100])?;
        w.backup()?;
    }
    let snaps = w.server_snaps()?;
    let gens: Vec<u64> =
        snaps.iter().map(|s| strata_proto::names::parse_server_snapshot_name(&s.name).unwrap()).collect();
    ensure!(gens == vec![3, 4, 5], "kept generations {gens:?}");
    w.check_converged()?;
    Ok(())
}

fn t_snapshot_pattern() -> anyhow::Result<()> {
    let w = World::new()?;
    w.write_client_cfg(
        "pat.json",
        "nas",
        w.server_pubkey,
        Some(w.path("nas.key")),
        serde_json::json!({"home": {"dataset": "rpool/home", "createSnapshots": false, "snapshotPattern": "autosnap_*_hourly"}}),
    )?;
    fill(&w.client, "rpool/home", 4, 2, 1000)?;
    w.client.snapshot(&["rpool/home@autosnap_1_hourly".into()], &[])?;
    w.client.snapshot(&["rpool/home@autosnap_1_daily".into()], &[])?;
    let out = w.backup_as("pat.json", "home")?;
    ensure!(out.ends_with("-g1"));
    let out = w.backup_as("pat.json", "home")?;
    ensure!(out.is_empty(), "nothing new expected, got {out}");
    w.client.write_object("rpool/home", 9, b"later")?;
    w.client.snapshot(&["rpool/home@autosnap_2_hourly".into()], &[])?;
    let out = w.backup_as("pat.json", "home")?;
    ensure!(out.ends_with("-g2"));
    let snaps = w.client.snapshots("rpool/home", &[])?;
    ensure!(snaps.len() == 3, "the client's own snapshots stay");
    ensure!(snaps.iter().all(|s| s.userrefs == 0), "send holds released");
    let head = w.server_snaps()?.last().unwrap().clone();
    ensure!(head.guid == snaps[2].guid, "server head is autosnap_2");

    let (st, out, err) = w.client_cmd("pat.json", &["restore", "home", &head.name, "--target", "rpool/home-r"])?;
    ensure!(st.success(), "restore: {err}");
    ensure!(out.trim() == "rpool/home-r");
    let origin = w.client.get_prop("rpool/home-r", "origin")?;
    ensure!(
        origin.as_deref() == Some("rpool/home@autosnap_1_hourly"),
        "expected an incremental restore, origin {origin:?}: {err}"
    );
    ensure!(w.client.content("rpool/home-r")? == w.client.content("rpool/home@autosnap_2_hourly")?);
    Ok(())
}

fn t_restore_full_and_replace() -> anyhow::Result<()> {
    let w = World::new()?;
    fill(&w.client, "rpool/home", 5, 4, 20_000)?;
    let first = w.backup()?;
    let before = w.client.content("rpool/home")?;
    w.client.write_object("rpool/home", 1, b"oops")?;
    w.backup()?;
    let (st, _, err) = w.client_cmd("nas.json", &["restore", "home", "strata-20000101T000000Z-g9"])?;
    ensure!(!st.success() && err.contains("no snapshot"), "{err}");
    let (st, _, err) = w.client_cmd("nas.json", &["restore", "home", &first, "--target", "rpool/home", "--replace"])?;
    ensure!(!st.success() && err.contains("omit --target"), "{err}");
    let (st, out, err) = w.client_cmd("nas.json", &["restore", "home", &first])?;
    ensure!(st.success(), "restore: {err}");
    ensure!(out.trim() == "rpool/home-restore-g1", "{out}");
    ensure!(w.client.content("rpool/home-restore-g1")? == before);

    w.client.allow("strata", "snapshot,send,bookmark,hold,release,destroy,mount", "rpool/home")?;
    let expected_allows = w.client.local_allows("rpool/home")?;
    w.client.set_props(
        "rpool/home",
        &[("mountpoint", "/srv/home"), ("com.example:tag", "kept"), ("keylocation", "prompt")],
    )?;
    w.client.create("rpool/home/child", &[])?;
    let (st, _, err) =
        w.client_cmd("nas.json", &["restore", "home", &first, "--target", "rpool/home2", "--replace"])?;
    ensure!(!st.success() && err.contains("child datasets"), "children must refuse: {err}");
    ensure!(!w.client.exists("rpool/home2")?, "nothing restored when refused");
    w.client.destroy_recursive("rpool/home/child")?;

    w.client.set_props("rpool/home", &[("fake:busy", "on")])?;
    let (st, _, err) =
        w.client_cmd("nas.json", &["restore", "home", &first, "--target", "rpool/home3", "--replace"])?;
    ensure!(!st.success() && err.contains("nothing was changed"), "busy must refuse: {err}");
    ensure!(w.client.content("rpool/home")?[&1] == b"oops", "original untouched");
    ensure!(w.client.get_prop("rpool/home", "canmount")?.is_none(), "canmount untouched");
    ensure!(w.client.exists("rpool/home3")?, "restored copy left for the user");
    w.client.set_props("rpool/home", &[("fake:busy", "off")])?;

    let (st, _, err) =
        w.client_cmd("nas.json", &["restore", "home", &first, "--target", "rpool/home2", "--replace"])?;
    ensure!(st.success(), "replace: {err}");
    ensure!(w.client.content("rpool/home")? == before);
    ensure!(w.client.get_prop("rpool/home", "mounted")?.as_deref() == Some("yes"), "mounted dataset remounted");
    ensure!(w.client.get_prop("rpool/home", "mountpoint")?.as_deref() == Some("/srv/home"), "mountpoint carried over");
    ensure!(
        w.client.get_prop("rpool/home", "com.example:tag")?.as_deref() == Some("kept"),
        "user property carried over"
    );
    ensure!(w.client.get_prop("rpool/home", "keylocation")?.is_none(), "keylocation must not be carried over");
    ensure!(w.client.local_allows("rpool/home")? == expected_allows, "zfs allow delegations lost across --replace");
    let olds: Vec<String> = w.client.children("rpool")?.into_iter().filter(|c| c.contains("-strata-old-")).collect();
    ensure!(olds.len() == 1, "old copy kept: {olds:?}");
    ensure!(w.client.get_prop(&olds[0], "canmount")?.as_deref() == Some("noauto"), "old copy can't automount");
    ensure!(w.client.content(&olds[0])?[&1] == b"oops", "old copy holds the previous data");
    w.client.destroy_recursive(&olds[0])?;

    // Replacing an already-unmounted dataset must skip `zfs unmount`, stay unmounted, and preserve delegations.
    w.client.unmount("rpool/home")?;
    ensure!(w.client.get_prop("rpool/home", "mounted")?.as_deref() == Some("no"));
    let (st, _, err) =
        w.client_cmd("nas.json", &["restore", "home", &first, "--target", "rpool/home-unmounted", "--replace"])?;
    ensure!(st.success(), "replace on unmounted dataset failed: {err}");
    ensure!(w.client.get_prop("rpool/home", "mounted")?.as_deref() == Some("no"), "unmounted dataset stays unmounted");
    ensure!(w.client.local_allows("rpool/home")? == expected_allows, "delegations preserved on unmounted replace");
    Ok(())
}

fn t_replace_incremental_clone_promotes_and_preserves_allows() -> anyhow::Result<()> {
    let w = World::new()?;
    w.write_client_cfg(
        "pat.json",
        "nas",
        w.server_pubkey,
        Some(w.path("nas.key")),
        serde_json::json!({"home": {"dataset": "rpool/home", "createSnapshots": false, "snapshotPattern": "autosnap_*_hourly"}}),
    )?;
    w.client.allow("strata", "snapshot,send,bookmark,hold,release,destroy,mount", "rpool/home")?;
    let expected_allows = w.client.local_allows("rpool/home")?;

    fill(&w.client, "rpool/home", 4, 2, 1000)?;
    w.client.snapshot(&["rpool/home@autosnap_1_hourly".into()], &[])?;
    w.backup_as("pat.json", "home")?;
    w.client.write_object("rpool/home", 9, b"v2")?;
    w.client.snapshot(&["rpool/home@autosnap_2_hourly".into()], &[])?;
    let g2 = w.backup_as("pat.json", "home")?;
    let expected_data = w.client.content("rpool/home@autosnap_2_hourly")?;
    w.client.write_object("rpool/home", 9, b"corrupted")?;

    // Restoring g2 finds local @autosnap_1_hourly and receives incrementally as a clone.
    let (st, _, err) =
        w.client_cmd("pat.json", &["restore", "home", &g2, "--target", "rpool/home-inc", "--replace"])?;
    ensure!(st.success(), "incremental clone replace failed: {err}");
    ensure!(w.client.content("rpool/home")? == expected_data);
    ensure!(w.client.get_prop("rpool/home", "origin")?.is_none(), "replaced clone must be promoted");
    ensure!(w.client.local_allows("rpool/home")? == expected_allows, "delegations preserved across clone replace");

    let olds: Vec<String> = w.client.children("rpool")?.into_iter().filter(|c| c.contains("-strata-old-")).collect();
    ensure!(olds.len() == 1, "expected one old dataset: {olds:?}");
    // Succeeds only because `rpool/home` was promoted and `old` has no dependent clones.
    w.client.destroy_recursive(&olds[0])?;

    // Branch into independent sibling `home.g4` while local `rpool/home` retains @autosnap_1_hourly
    // (= server g1 in `home`): restoring g4 tries incremental from g1, gets Conflict (NotAncestor),
    // and falls back to full restore on the same net-child session.
    w.client.write_object("rpool/home", 10, b"v3")?;
    w.client.snapshot(&["rpool/home@autosnap_3_hourly".into()], &[])?;
    w.backup_as("pat.json", "home")?;
    let (st, _, err) =
        w.client_cmd("pat.json", &["restore", "home", &g2, "--target", "rpool/home-rb2", "--replace"])?;
    ensure!(st.success(), "rebase replace to g2 failed: {err}");
    w.client.write_object("rpool/home", 11, b"v4-branch")?;
    w.client.snapshot(&["rpool/home@autosnap_4_hourly".into()], &[])?;
    let g4 = w.backup_as("pat.json", "home")?;
    ensure!(g4.ends_with("-g4") && w.server.exists("tank/strata/nas/ds/home.g4")?, "expected sibling home.g4: {g4}");
    let (st, out, err) = w.client_cmd("pat.json", &["restore", "home", &g4, "--target", "rpool/home-not-ancestor"])?;
    ensure!(st.success(), "NotAncestor full-restore fallback failed: {err}");
    ensure!(out.trim() == "rpool/home-not-ancestor", "{out}");
    ensure!(err.contains("is not an ancestor of"), "expected NotAncestor fallback log: {err}");
    ensure!(w.client.get_prop("rpool/home-not-ancestor", "origin")?.is_none(), "fallback must be a full restore");
    ensure!(w.client.content("rpool/home-not-ancestor")? == w.client.content("rpool/home@autosnap_4_hourly")?);
    Ok(())
}

fn t_resume_after_interrupted_stream() -> anyhow::Result<()> {
    let mut w = World::new()?;
    fill(&w.client, "rpool/home", 7, 30, 200_000)?;
    w.set_env(&[("STRATA_FAULT", "netd.receive.midstream")])?;
    let (st, _, _) = w.client_cmd("nas.json", &["backup", "home"])?;
    ensure!(!st.success(), "backup should have been cut off");
    w.reap_netds();
    w.set_env(&[])?;
    let t = Instant::now();
    while !w.server.has_partial(w.server_ds())? {
        ensure!(t.elapsed() < Duration::from_secs(10), "no partial receive state on the server");
        std::thread::sleep(Duration::from_millis(50));
    }
    let tok = w.server.get_prop(w.server_ds(), "receive_resume_token")?.unwrap();
    let tok = strata_zstream::token::ResumeToken::decode(&tok)?;
    ensure!(tok.object > 0, "partial state has progress");
    w.client.write_object("rpool/home", 99, b"written after the cut")?;
    let out = w.backup()?;
    let parts: Vec<&str> = out.split_whitespace().collect();
    ensure!(parts.len() == 2, "resume plus a fresh incremental expected: {out}");
    w.check_converged()?;
    Ok(())
}

fn t_busy_and_one_session_per_source() -> anyhow::Result<()> {
    let w = World::with(|c| c["maxSessions"] = serde_json::json!(1))?;
    fill(&w.client, "rpool/home", 8, 2, 1000)?;
    let cfg = ClientConfig::load(&w.path("nas.json"))?;
    let seed = cfg.read_seed(None, None, None)?;
    let (net, mut child) = spawn_net(&cfg, &seed)?;
    let r =
        net.call(&CReq::Backup { source: "home".into(), kind: strata_proto::msg::SourceKind::Dataset, raw: false })?;
    ensure!(matches!(r, CResp::Ready { .. }), "{r:?}");
    let (net2, mut child2) = spawn_net(&cfg, &seed)?;
    let r =
        net2.call(&CReq::Backup { source: "other".into(), kind: strata_proto::msg::SourceKind::Dataset, raw: false })?;
    ensure!(matches!(r, CResp::Busy { .. }), "second session should be busy: {r:?}");
    drop(net);
    drop(net2);
    let _ = child.wait();
    let _ = child2.wait();
    w.reap_netds();
    w.backup()?;
    Ok(())
}

fn fault_points(w: &mut World, prepare: &dyn Fn(&World, usize) -> anyhow::Result<()>) -> anyhow::Result<Vec<String>> {
    let trace = std::env::temp_dir().join(format!("strata-e2e-trace-{}", std::process::id()));
    std::fs::write(&trace, "")?;
    std::fs::set_permissions(&trace, std::os::unix::fs::PermissionsExt::from_mode(0o666))?;
    prepare(w, 1000)?;
    w.power_cut();
    w.set_env(&[("STRATA_FAULT_TRACE", trace.to_str().unwrap())])?;
    w.start_zfsd()?;
    w.client.write_object("rpool/home", 50, b"trace run")?;
    w.backup()?;
    w.set_env(&[])?;
    let text = std::fs::read_to_string(&trace)?;
    let _ = std::fs::remove_file(&trace);
    let mut seen = BTreeSet::new();
    Ok(text.lines().filter(|l| seen.insert(l.to_string())).map(str::to_string).collect())
}

fn crash_loop(w: &mut World, prepare: &dyn Fn(&World, usize) -> anyhow::Result<()>) -> anyhow::Result<()> {
    let points = fault_points(w, prepare)?;
    ensure!(points.len() >= 8, "too few fault points traced: {points:?}");
    let mut results = BTreeMap::new();
    for (i, p) in points.iter().enumerate() {
        w.power_cut();
        w.set_env(&[])?;
        w.start_zfsd()?;
        prepare(w, i)?;
        w.power_cut();
        w.set_env(&[("STRATA_FAULT", p)])?;
        w.start_zfsd()?;
        w.client.write_object("rpool/home", 1, format!("change {i} before crash at {p}").as_bytes())?;
        let (st, _, _) = w.client_cmd("nas.json", &["backup", "home"])?;
        w.power_cut();
        w.set_env(&[])?;
        w.start_zfsd()?;
        w.client.write_object("rpool/home", 2, format!("change {i} after crash at {p}").as_bytes())?;
        let r = w.backup().and_then(|_| w.check_converged());
        results.insert(p.clone(), st.success());
        r.with_context(|| format!("did not converge after a crash at {p}"))?;
    }
    for (p, ok) in &results {
        eprintln!("    crash at {p:<28} first run {}", if *ok { "completed" } else { "died" });
    }
    Ok(())
}

fn t_crash_at_every_point() -> anyhow::Result<()> {
    let mut w = World::new()?;
    fill(&w.client, "rpool/home", 9, 6, 300_000)?;
    w.backup()?;
    crash_loop(&mut w, &|_, _| Ok(()))
}

fn t_crash_during_rebase() -> anyhow::Result<()> {
    let mut w = World::new()?;
    fill(&w.client, "rpool/home", 10, 4, 100_000)?;
    w.backup()?;
    w.client.write_object("rpool/home", 3, b"second")?;
    w.backup()?;
    crash_loop(&mut w, &|w, i| {
        let snaps = w.server_snaps()?;
        let older = &snaps[snaps.len() - 2];
        w.replace_with(&older.name, &format!("rpool/rb{i}"))?;
        ensure!(w.server.get_prop("tank/strata/nas/ds", "strata:rebase:home")?.is_some(), "no rebase recorded");
        Ok(())
    })
}

fn t_crash_inside_replace() -> anyhow::Result<()> {
    for (i, point) in ["client.rebase.recorded", "client.rebase.bookmarked"].iter().enumerate() {
        let mut w = World::new()?;
        fill(&w.client, "rpool/home", 11, 2, 1000)?;
        let first = w.backup()?;
        w.client.write_object("rpool/home", 1, b"newer")?;
        w.backup()?;
        w.set_env(&[("STRATA_FAULT", point)])?;
        let (st, _, _) =
            w.client_cmd("nas.json", &["restore", "home", &first, "--target", &format!("rpool/rb{i}"), "--replace"])?;
        ensure!(!st.success(), "restore should have died at {point}");
        w.power_cut();
        w.set_env(&[])?;
        w.start_zfsd()?;
        w.client.write_object("rpool/home", 2, b"after")?;
        w.backup().with_context(|| format!("backup after a crash at {point}"))?;
        w.check_converged().with_context(|| format!("after a crash at {point}"))?;
        ensure!(w.server.exists("tank/strata/nas/ds/home.g3")?, "rebased after a crash at {point}");
    }
    Ok(())
}

fn t_rebase_after_replace() -> anyhow::Result<()> {
    let mut w = World::with(|c| {
        c["defaults"]["keep"] = serde_json::json!(3);
        c["defaults"]["dailies"] = serde_json::json!(0);
    })?;
    let mut names = Vec::new();
    for i in 1..=4u8 {
        w.client.write_object("rpool/home", 1, &[i; 1000])?;
        names.push(w.backup()?);
    }

    // Leave a stale partial receive token on `home` before rebasing; `set_rebase` must clear it.
    fill(&w.client, "rpool/home", 9, 20, 150_000)?;
    w.set_env(&[("STRATA_FAULT", "netd.receive.midstream")])?;
    let (st, _, _) = w.client_cmd("nas.json", &["backup", "home"])?;
    ensure!(!st.success(), "pre-rebase backup should have been cut off");
    w.reap_netds();
    w.set_env(&[])?;
    let t = Instant::now();
    while !w.server.has_partial("tank/strata/nas/ds/home")? {
        ensure!(t.elapsed() < Duration::from_secs(10), "expected partial state on home");
        std::thread::sleep(Duration::from_millis(50));
    }

    w.replace_with(&names[1], "rpool/rb")?;
    ensure!(w.client.content("rpool/home")?[&1] == vec![2u8; 1000], "replaced with g2's data");
    ensure!(!w.server.has_partial("tank/strata/nas/ds/home")?, "set_rebase must clear stale receive_resume_token");
    ensure!(w.server.get_prop("tank/strata/nas/ds", "strata:rebase:home")?.is_some(), "rebase marker must be set");
    let s = w.server_set()?.find(&names[1]).context("S missing")?.clone();
    ensure!(w.server.holds(&format!("{}@{}", s.0, s.1.name))?.is_empty(), "no strata-rebase hold on S");

    // Interrupt the full rebase stream mid-way into `home.g5`: marker must remain set until commit.
    fill(&w.client, "rpool/home", 12, 20, 150_000)?;
    w.set_env(&[("STRATA_FAULT", "netd.receive.midstream")])?;
    let (st, _, _) = w.client_cmd("nas.json", &["backup", "home"])?;
    ensure!(!st.success(), "rebase full send should have been cut off");
    w.reap_netds();
    w.set_env(&[])?;
    let t = Instant::now();
    while !w.server.has_partial("tank/strata/nas/ds/home.g5")? {
        ensure!(t.elapsed() < Duration::from_secs(10), "expected partial state on home.g5");
        std::thread::sleep(Duration::from_millis(50));
    }
    ensure!(
        w.server.get_prop("tank/strata/nas/ds", "strata:rebase:home")?.is_some(),
        "rebase marker must stay set across interrupted full receive"
    );

    // Next backup resumes `home.g5` (committing g5 & clearing the marker) and sends incremental g6.
    w.client.write_object("rpool/home", 99, b"written during rebase outage")?;
    let out = w.backup()?;
    let parts: Vec<&str> = out.split_whitespace().collect();
    ensure!(parts.len() == 2 && parts[0].ends_with("-g5") && parts[1].ends_with("-g6"), "{out}");
    w.check_converged()?;
    ensure!(w.server.exists("tank/strata/nas/ds/home.g5")?, "rebased into independent sibling");
    ensure!(w.server.get_prop("tank/strata/nas/ds/home.g5", "origin")?.is_none(), "sibling must not be a clone");
    ensure!(w.server.get_prop("tank/strata/nas/ds/home", "origin")?.is_none(), "old member must not be a clone");
    ensure!(w.server.exists("tank/strata/nas/ds/home")?, "old member still holds g4");

    w.client.write_object("rpool/home", 3, b"g7")?;
    w.backup()?;
    w.check_converged()?;
    ensure!(!w.server.exists("tank/strata/nas/ds/home")?, "abandoned sibling destroyed once its snapshots were pruned");
    let (st, out, err) = w.client_cmd("nas.json", &["sources"])?;
    ensure!(st.success() && out.matches("home").count() == 1, "sources: {out}{err}");
    let latest = w.server_snaps()?.last().unwrap().name.clone();
    let (st, _, err) = w.client_cmd("nas.json", &["restore", "home", &latest, "--target", "rpool/check"])?;
    ensure!(st.success(), "{err}");
    ensure!(w.client.content("rpool/check")? == w.client.content("rpool/home")?);

    w.replace_with(&latest, "rpool/rb-head")?;
    ensure!(
        w.server.get_prop("tank/strata/nas/ds", "strata:rebase:home")?.is_none(),
        "rebase onto the head is a no-op"
    );
    w.client.write_object("rpool/home", 4, b"g8")?;
    w.backup()?;
    w.check_converged()?;
    let members = w.server_set()?.members;
    ensure!(members == vec!["tank/strata/nas/ds/home.g5".to_string()], "no new sibling: {members:?}");
    Ok(())
}

fn t_zvalidate_rejection_and_allow_raw() -> anyhow::Result<()> {
    use std::io::Write;
    use strata_proto::msg::{ErrorCode, SourceKind};
    use strata_zstream::record::{DRR_SPILL, HEADER, put_u32, put_u64};
    use strata_zstream::writer::{Begin, StreamWriter};

    let send_stream =
        |cfg: &ClientConfig, seed: &Ed25519Seed, source: &str, raw: bool, stream: Vec<u8>| -> anyhow::Result<CResp> {
            let (net, mut child) = spawn_net(cfg, seed)?;
            let r = net.call(&CReq::Backup { source: source.into(), kind: SourceKind::Dataset, raw })?;
            if !matches!(r, CResp::Ready { .. }) {
                drop(net);
                let _ = child.wait();
                return Ok(r);
            }
            let (r_fd, w_fd) = strata_zfs::pipe()?;
            net.send(&CReq::Stream, Some(&r_fd))?;
            drop(r_fd);
            let writer = std::thread::spawn(move || {
                let mut f = std::fs::File::from(w_fd);
                let _ = f.write_all(&stream);
            });
            let resp = net.call(&CReq::StreamDone { ok: true, interval_secs: None })?;
            let _ = writer.join();
            drop(net);
            let _ = child.wait();
            Ok(resp)
        };

    let bad_spill_stream = |toguid: u64| -> anyhow::Result<Vec<u8>> {
        let mut sw = StreamWriter::begin(Vec::new(), &Begin::new(toguid, 0, "rpool/home@s1"))?;
        for o in 1..=20u64 {
            sw.object(o, 512, &512u64.to_le_bytes())?;
            sw.write(o, 0, &[o as u8; 512])?;
        }
        let mut spill = [0u8; HEADER];
        put_u32(&mut spill, 0, DRR_SPILL);
        put_u64(&mut spill, 8, 1);
        put_u64(&mut spill, 16, 512);
        put_u64(&mut spill, 24, toguid);
        put_u64(&mut spill, 40, 512);
        sw.raw_record(spill, &[0u8; 512])?;
        Ok(sw.end()?)
    };

    let mut w = World::new()?;
    let cfg = ClientConfig::load(&w.path("nas.json"))?;
    let seed = cfg.read_seed(None, None, None)?;

    let r = send_stream(&cfg, &seed, "home", true, Vec::new())?;
    ensure!(matches!(r, CResp::Error { code: ErrorCode::BadRequest, .. }), "expected BadRequest for raw: {r:?}");

    let r = send_stream(&cfg, &seed, "home", false, bad_spill_stream(0x1111)?)?;
    ensure!(
        matches!(&r, CResp::Error { code: ErrorCode::Validation, message } if message.contains("compressed_size")),
        "expected non-raw compressed_size Validation error: {r:?}"
    );
    w.reap_netds();
    ensure!(!w.server.exists(w.server_ds())?, "fresh rejected receive left a dataset behind");

    fill(&w.client, "rpool/home", 12, 30, 200_000)?;
    w.set_env(&[("STRATA_FAULT", "netd.receive.midstream")])?;
    let (st, _, _) = w.client_cmd("nas.json", &["backup", "home"])?;
    ensure!(!st.success(), "backup should have been cut off");
    w.reap_netds();
    w.set_env(&[])?;
    let t = Instant::now();
    while !w.server.has_partial(w.server_ds())? {
        ensure!(t.elapsed() < Duration::from_secs(10), "no partial receive state on the server");
        std::thread::sleep(Duration::from_millis(50));
    }
    let tok_before = w.server.get_prop(w.server_ds(), "receive_resume_token")?.unwrap();
    let r = send_stream(&cfg, &seed, "home", false, bad_spill_stream(0x9999)?)?;
    ensure!(matches!(r, CResp::Error { code: ErrorCode::Validation, .. }), "expected Validation on bad resume: {r:?}");
    w.reap_netds();
    ensure!(
        w.server.get_prop(w.server_ds(), "receive_resume_token")?.as_deref() == Some(tok_before.as_str()),
        "validation error wiped a pre-existing valid resume token"
    );
    w.backup()?;
    w.check_converged()?;
    Ok(())
}

// --- Model B block pipeline end-to-end tests ---

struct MemImage(Vec<u8>);

impl strata_blockio::resync::ResyncSource for MemImage {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
        let start = offset as usize;
        let end = start + buf.len();
        if end > self.0.len() {
            return Err(strata_blockio::Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("read_at {offset}+{} > {}", buf.len(), self.0.len()),
            )));
        }
        buf.copy_from_slice(&self.0[start..end]);
        Ok(())
    }
}

struct WireSink<'a> {
    session: &'a mut strata_proto::session::Session,
}

impl strata_blockio::resync::BlockWriteSink for WireSink<'_> {
    fn write_extent(&mut self, offset: u64, data: &[u8], hashes: &[[u8; 16]]) -> strata_blockio::Result<()> {
        self.session
            .writer
            .send(&strata_proto::msg::Msg::Extent { offset, data: data.to_vec(), hashes: hashes.to_vec() })
            .map_err(|e| strata_blockio::Error::Io(std::io::Error::other(e.to_string())))
    }

    fn discard(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
        self.session
            .writer
            .send(&strata_proto::msg::Msg::Discard { offset, len })
            .map_err(|e| strata_blockio::Error::Io(std::io::Error::other(e.to_string())))
    }

    fn checkpoint(&mut self, seq: u64) -> strata_blockio::Result<()> {
        match self
            .session
            .call_raw(&strata_proto::msg::Msg::Checkpoint { seq })
            .map_err(|e| strata_blockio::Error::Io(std::io::Error::other(e.to_string())))?
        {
            strata_proto::msg::Msg::CheckpointAck { seq: got } if got == seq => Ok(()),
            other => Err(strata_blockio::Error::Io(std::io::Error::other(format!("Checkpoint failed: {other:?}")))),
        }
    }
}

impl strata_blockio::resync::ResyncSink for WireSink<'_> {
    fn hash_range(&mut self, level: u8, start_index: u64, count: u32) -> strata_blockio::Result<Vec<[u8; 16]>> {
        match self
            .session
            .call_raw(&strata_proto::msg::Msg::HashRange { source: None, snapshot: None, level, start_index, count })
            .map_err(|e| strata_blockio::Error::Io(std::io::Error::other(e.to_string())))?
        {
            strata_proto::msg::Msg::HashRangeReply { hashes } => Ok(hashes),
            other => Err(strata_blockio::Error::Io(std::io::Error::other(format!("HashRange failed: {other:?}")))),
        }
    }
}

fn connect_block_session(
    w: &World,
    client_name: &str,
    seed: &Ed25519Seed,
) -> anyhow::Result<(strata_proto::session::Session, strata_proto::crypto::Role)> {
    let tcp = TcpStream::connect(("127.0.0.1", w.port))?;
    let server_pk = w.server_pubkey;
    let (sess, role) = strata_proto::hs::client_handshake(
        tcp,
        server_pk,
        client_name,
        strata_proto::session::Compression::Fast,
        2,
        Some(Duration::from_secs(15)),
        |ekm, nonce| {
            let msg = strata_proto::crypto::client_auth_message(&server_pk, ekm, nonce);
            let sig = seed.sign(&*msg);
            Ok((seed.public_key().0, sig))
        },
    )?;
    Ok((sess, role))
}

fn load_seed(path: &Path) -> anyhow::Result<Ed25519Seed> {
    let text = std::fs::read_to_string(path)?;
    Ed25519Seed::parse(&text).map_err(anyhow::Error::msg)
}

fn make_block_image(size: usize, bs: usize, seed_byte: u8) -> Vec<u8> {
    let mut img = vec![0u8; size];
    let n_blocks = size.div_ceil(bs);
    for b in 0..n_blocks {
        // Leave every 5th block zero to exercise sparse holes alongside populated blocks.
        if b % 5 == 0 {
            continue;
        }
        let start = b * bs;
        let end = (start + bs).min(size);
        for (i, byte) in img[start..end].iter_mut().enumerate() {
            *byte = seed_byte.wrapping_add((b as u8).wrapping_mul(31)).wrapping_add((i % 251) as u8);
        }
    }
    img
}

fn begin_block_backup(
    sess: &mut strata_proto::session::Session,
    source: &str,
    size_bytes: u64,
    block_size: u32,
) -> anyhow::Result<strata_proto::msg::Msg> {
    use strata_proto::msg::{BlockGeometry, Msg, SourceKind};
    Ok(sess.call_raw(&Msg::BeginBackup {
        source: source.into(),
        kind: SourceKind::Block,
        base_gen: None,
        raw: false,
        geometry: Some(BlockGeometry { size_bytes, block_size }),
    })?)
}

fn block_backup_after_ready(
    sess: &mut strata_proto::session::Session,
    server_gen: u64,
    has_head: bool,
    in_progress: bool,
    image: &[u8],
    bs: u32,
    checkpoint_bytes: u64,
) -> anyhow::Result<(String, strata_blockio::resync::ResyncStats)> {
    use strata_proto::msg::{CommitMeta, Msg};
    let mut cfg = strata_blockio::resync::ResyncConfig::new(image.len() as u64);
    cfg.block_size = bs;
    cfg.window_bytes = (bs as usize) * 32;
    cfg.checkpoint_bytes = checkpoint_bytes;
    cfg.server_has_data = has_head || in_progress;
    let mut src = MemImage(image.to_vec());
    let mut sink = WireSink { session: sess };
    let stats = strata_blockio::resync::resync(&mut src, &mut sink, &cfg)?;
    let generation = server_gen + 1;
    let snap = match sess.call_raw(&Msg::Commit { generation, meta: CommitMeta { interval_secs: Some(3600) } })? {
        Msg::Committed { snapshot } => snapshot,
        other => bail!("expected Committed, got {other:?}"),
    };
    Ok((snap, stats))
}

fn block_backup_image(
    sess: &mut strata_proto::session::Session,
    source: &str,
    image: &[u8],
    bs: u32,
    checkpoint_bytes: u64,
) -> anyhow::Result<(String, bool, strata_blockio::resync::ResyncStats)> {
    use strata_proto::msg::Msg;
    let (server_gen, head, in_progress) = match begin_block_backup(sess, source, image.len() as u64, bs)? {
        Msg::Ready { server_gen, head, in_progress, .. } => (server_gen, head, in_progress),
        other => bail!("expected Ready for block backup, got {other:?}"),
    };
    let (snap, stats) =
        block_backup_after_ready(sess, server_gen, head.is_some(), in_progress, image, bs, checkpoint_bytes)?;
    Ok((snap, in_progress, stats))
}

fn block_restore_into(
    sess: &mut strata_proto::session::Session,
    source: &str,
    snapshot: &str,
    mode: strata_proto::msg::RestoreMode,
    mut buf: Vec<u8>,
) -> anyhow::Result<(Vec<u8>, u32, usize, usize)> {
    use strata_proto::msg::Msg;
    let (size_bytes, block_size) =
        match sess.call_raw(&Msg::BeginRestore { source: source.into(), snapshot: snapshot.into(), mode })? {
            Msg::BlockRestoreReady { size_bytes, block_size } => (size_bytes, block_size),
            other => bail!("expected BlockRestoreReady, got {other:?}"),
        };
    buf.resize(size_bytes as usize, 0);
    let mut extents = 0usize;
    let mut discards = 0usize;
    loop {
        match sess.reader.recv()? {
            Msg::Extent { offset, data, hashes } => {
                let off = offset as usize;
                let end = off + data.len();
                ensure!(end <= buf.len(), "restore Extent out of bounds: {end} > {}", buf.len());
                // Verify per-block XXH3-128 hashes just as a real restore client must.
                let bs = block_size as usize;
                let mut pos = 0usize;
                for &want in &hashes {
                    let take = (data.len() - pos).min(bs);
                    let got = strata_blockio::hash::canonical_hash(&data[pos..pos + take]);
                    ensure!(got == want, "restore Extent hash mismatch at offset {}", offset + pos as u64);
                    pos += take;
                }
                ensure!(pos == data.len(), "restore Extent hashes did not cover payload");
                buf[off..end].copy_from_slice(&data);
                extents += 1;
            }
            Msg::Discard { offset, len } => {
                let off = offset as usize;
                let end = off + len as usize;
                ensure!(end <= buf.len(), "restore Discard out of bounds: {end} > {}", buf.len());
                buf[off..end].fill(0);
                discards += 1;
            }
            Msg::RestoreDone => return Ok((buf, block_size, extents, discards)),
            other => bail!("unexpected message during block restore: {other:?}"),
        }
    }
}

fn check_block_files_mode(w: &World, ds: &str, want_mode: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = w.server.dataset_dir(ds).with_context(|| format!("missing dataset dir for {ds}"))?;
    for name in ["data", "hashes", "hashes.l1"] {
        let mode = std::fs::metadata(dir.join(name))?.permissions().mode() & 0o777;
        ensure!(mode == want_mode, "{ds}/{name}: expected mode {want_mode:04o}, got {mode:04o}");
    }
    Ok(())
}

fn t_block_backup_hashrange_incremental_resize_and_restore() -> anyhow::Result<()> {
    use strata_proto::msg::{ErrorCode, Msg, RestoreMode, SourceKind};
    let w = World::new()?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let bs = 4096u32;

    let img1 = make_block_image(200_000, bs as usize, 0x11);
    let (mut sess, _) = connect_block_session(&w, "nas", &rw_seed)?;
    let (s1, in_prog1, stats1) = block_backup_image(&mut sess, "disk0", &img1, bs, 64 * 1024)?;
    ensure!(!in_prog1, "initial backup should not report in_progress");
    ensure!(stats1.blocks_sent > 0 && stats1.checkpoints > 0, "expected blocks + checkpoints: {stats1:?}");
    check_block_files_mode(&w, "tank/strata/nas/blk/disk0", 0o400)?;
    ensure!(
        w.server.get_prop("tank/strata/nas/blk/disk0", "strata:in_progress")?.is_none(),
        "strata:in_progress left set after Commit"
    );
    ensure!(
        w.server.holds(&format!("tank/strata/nas/blk/disk0@{s1}"))? == vec!["strata-base".to_string()],
        "strata-base hold missing on {s1}"
    );

    match sess.call_raw(&Msg::BeginBackup {
        source: "disk0".into(),
        kind: SourceKind::Dataset,
        base_gen: None,
        raw: false,
        geometry: None,
    })? {
        Msg::Error { code: ErrorCode::Conflict, .. } => {}
        other => bail!("expected Conflict for Dataset on blk/ source, got {other:?}"),
    }

    fill(&w.client, "rpool/home", 1, 2, 1024)?;
    w.backup()?;
    match begin_block_backup(&mut sess, "home", 8192, bs)? {
        Msg::Error { code: ErrorCode::Conflict, .. } => {}
        other => bail!("expected Conflict for Block on ds/ source, got {other:?}"),
    }

    let Msg::Sources(sources) = sess.call_raw(&Msg::ListSources)? else { bail!("expected Sources") };
    ensure!(sources.iter().any(|s| s.name == "disk0" && s.kind == SourceKind::Block && s.snapshots == 1));
    ensure!(sources.iter().any(|s| s.name == "home" && s.kind == SourceKind::Dataset && s.snapshots == 1));

    let Msg::Snapshots(snaps) = sess.call_raw(&Msg::ListSnapshots { source: "disk0".into() })? else {
        bail!("expected Snapshots");
    };
    ensure!(snaps.len() == 1 && snaps[0].name == s1);

    let scfg = ServerConfig::load(&w.path("server.json"))?;
    let statuses = admin::collect(&scfg, &w.server)?;
    ensure!(statuses.iter().any(|s| s.client == "nas" && s.source == "disk0"));
    ensure!(statuses.iter().any(|s| s.client == "nas" && s.source == "home"));

    let mut img2 = img1.clone();
    img2.resize(260_000, 0);
    img2[2 * 4096..3 * 4096].fill(0xAA);
    img2[3 * 4096..4 * 4096].fill(0);
    img2[52 * 4096..53 * 4096].fill(0x55);
    img2[258_048..260_000].fill(0x77);
    let (s2, _, stats2) = block_backup_image(&mut sess, "disk0", &img2, bs, 256 * 1024)?;
    ensure!(stats2.groups_matched >= 2, "expected unchanged L1 groups skipped, got {stats2:?}");
    ensure!(stats2.blocks_discarded >= 1, "expected punched block discard, got {stats2:?}");
    check_block_files_mode(&w, "tank/strata/nas/blk/disk0", 0o400)?;

    let mut img3 = img2[..150_000].to_vec();
    img3[147_456..150_000].fill(0xCC);
    let (s3, _, _) = block_backup_image(&mut sess, "disk0", &img3, bs, 256 * 1024)?;
    check_block_files_mode(&w, "tank/strata/nas/blk/disk0", 0o400)?;

    let (r1, got_bs, _, _) = block_restore_into(&mut sess, "disk0", &s1, RestoreMode::Full, Vec::new())?;
    ensure!(got_bs == bs && r1 == img1, "Full restore of S1 mismatch");
    let (r2, _, _, _) = block_restore_into(&mut sess, "disk0", &s2, RestoreMode::Full, Vec::new())?;
    ensure!(r2 == img2, "Full restore of S2 mismatch");
    let (r3, _, _, _) = block_restore_into(&mut sess, "disk0", &s3, RestoreMode::Full, Vec::new())?;
    ensure!(r3 == img3, "Full restore of S3 mismatch");

    let (d2, _, d2_ext, d2_disc) =
        block_restore_into(&mut sess, "disk0", &s2, RestoreMode::Delta { from: s1.clone() }, img1.clone())?;
    ensure!(d2 == img2, "Delta S1->S2 mismatch");
    ensure!(d2_ext < 10 && d2_disc >= 1, "Delta S1->S2 should stream only diffs: ext={d2_ext}, disc={d2_disc}");
    let (d3, _, _, _) =
        block_restore_into(&mut sess, "disk0", &s3, RestoreMode::Delta { from: s2.clone() }, img2.clone())?;
    ensure!(d3 == img3, "Delta S2->S3 (shrink) mismatch");

    let mut local = img3.clone();
    local[4096..2 * 4096].fill(0xEE);
    local[5 * 4096..6 * 4096].fill(0xDD);
    let n_blocks = strata_blockio::hash::block_count(img3.len() as u64, bs);
    let Msg::HashRangeReply { hashes: remote_l0 } = sess.call_raw(&Msg::HashRange {
        source: Some("disk0".into()),
        snapshot: Some(s3.clone()),
        level: 0,
        start_index: 0,
        count: n_blocks as u32,
    })?
    else {
        bail!("expected HashRangeReply");
    };
    ensure!(remote_l0.len() == n_blocks as usize);
    let mut ranges = Vec::new();
    for (b, &rh) in remote_l0.iter().enumerate() {
        let off = b * bs as usize;
        let end = (off + bs as usize).min(local.len());
        if strata_blockio::hash::canonical_hash(&local[off..end]) != rh {
            ranges.push((b as u64, 1u32));
        }
    }
    ensure!(ranges == vec![(1, 1), (5, 1)], "expected exactly blocks 1 and 5 to differ, got {ranges:?}");
    let (repaired, _, r_ext, r_disc) =
        block_restore_into(&mut sess, "disk0", &s3, RestoreMode::Ranges { ranges }, local)?;
    ensure!(repaired == img3, "Ranges restore mismatch");
    ensure!(r_ext == 1 && r_disc == 1, "expected 1 extent and 1 discard for Ranges restore");
    drop(sess);
    w.reap_netds();

    admin::forget(&scfg, &w.server, "nas/disk0", true)?;
    ensure!(!w.server.exists("tank/strata/nas/blk/disk0")?, "admin::forget left blk/disk0 behind");
    admin::forget(&scfg, &w.server, "nas/home", true)?;
    ensure!(!w.server.exists("tank/strata/nas/ds/home")?, "admin::forget left ds/home behind");
    Ok(())
}

fn t_block_restore_only_enforcement() -> anyhow::Result<()> {
    use strata_proto::crypto::{RestoreToken, Role};
    use strata_proto::msg::{ErrorCode, Msg, RestoreMode};
    let w = World::new()?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let rec_seed = load_seed(&w.path("nas-recovery.key"))?;
    let bs = 4096u32;

    let img1 = make_block_image(64 * 1024, bs as usize, 0x21);
    let mut img2 = img1.clone();
    img2[4096..8192].fill(0x99);
    let (mut rw, _) = connect_block_session(&w, "nas", &rw_seed)?;
    let (s1, _, _) = block_backup_image(&mut rw, "disk0", &img1, bs, 256 * 1024)?;
    let (s2, _, _) = block_backup_image(&mut rw, "disk0", &img2, bs, 256 * 1024)?;
    drop(rw);

    let token = admin::issue_restore_token(&w.path("admin.sock"), "nas", 300)?;
    let tok_seed = RestoreToken::parse(&token).map_err(anyhow::Error::msg)?.derive_seed();

    for (label, seed) in [("offline recovery key", rec_seed), ("ephemeral restore token", tok_seed)] {
        let (mut s, role) = connect_block_session(&w, "nas", &seed)?;
        ensure!(role == Role::RestoreOnly, "{label}: expected RestoreOnly, got {role:?}");

        match s.call_raw(&Msg::HashRange {
            source: Some("disk0".into()),
            snapshot: Some(s2.clone()),
            level: 1,
            start_index: 0,
            count: 1,
        })? {
            Msg::HashRangeReply { hashes } if hashes.len() == 1 => {}
            other => bail!("{label}: snapshot HashRange failed: {other:?}"),
        }
        let (full, _, _, _) = block_restore_into(&mut s, "disk0", &s2, RestoreMode::Full, Vec::new())?;
        ensure!(full == img2, "{label}: Full restore mismatch");
        let (delta, _, _, _) =
            block_restore_into(&mut s, "disk0", &s2, RestoreMode::Delta { from: s1.clone() }, img1.clone())?;
        ensure!(delta == img2, "{label}: Delta restore mismatch");
        let mut drifted = img2.clone();
        drifted[4096..8192].fill(0x01);
        let (ranged, _, _, _) =
            block_restore_into(&mut s, "disk0", &s2, RestoreMode::Ranges { ranges: vec![(1, 1)] }, drifted)?;
        ensure!(ranged == img2, "{label}: Ranges restore mismatch");

        match begin_block_backup(&mut s, "disk0", img2.len() as u64, bs)? {
            Msg::Error { code: ErrorCode::Forbidden, .. } => {}
            other => bail!("{label}: expected Forbidden on BeginBackup, got {other:?}"),
        }
        match s.call_raw(&Msg::Rebase { source: "disk0".into(), snapshot: s1.clone() })? {
            Msg::Error { code: ErrorCode::Forbidden, .. } => {}
            other => bail!("{label}: expected Forbidden on Rebase, got {other:?}"),
        }
        match s.call_raw(&Msg::HashRange { source: None, snapshot: None, level: 0, start_index: 0, count: 1 })? {
            Msg::Error { code: ErrorCode::BadRequest, .. } => {}
            other => bail!("{label}: expected BadRequest on snapshot-less HashRange, got {other:?}"),
        }
    }
    Ok(())
}

fn t_block_hash_mismatch_aborts_without_commit() -> anyhow::Result<()> {
    use strata_proto::msg::{ErrorCode, Msg, RestoreMode};
    let w = World::new()?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let bs = 4096u32;

    {
        let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
        ensure!(matches!(
            begin_block_backup(&mut s, "badblk", 16 * 1024, bs)?,
            Msg::Ready { head: None, in_progress: false, .. }
        ));
        s.writer.send(&Msg::Extent { offset: 0, data: vec![0x42; bs as usize], hashes: vec![[0xFF; 16]] })?;
        match s.call_raw(&Msg::Checkpoint { seq: 1 })? {
            Msg::Error { code: ErrorCode::Validation, .. } => {}
            other => bail!("expected Validation for bad hash on fresh source, got {other:?}"),
        }
    }
    w.reap_netds();
    ensure!(!w.server.exists("tank/strata/nas/blk/badblk")?, "fresh failed block backup left dataset behind");

    let img1 = make_block_image(32 * 1024, bs as usize, 0x33);
    let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
    let (s1, _, _) = block_backup_image(&mut s, "disk0", &img1, bs, 256 * 1024)?;
    ensure!(matches!(
        begin_block_backup(&mut s, "disk0", img1.len() as u64, bs)?,
        Msg::Ready { in_progress: false, .. }
    ));
    let good = vec![0x77; bs as usize];
    let good_h = strata_blockio::hash::canonical_hash(&good);
    s.writer.send(&Msg::Extent { offset: 0, data: good, hashes: vec![good_h] })?;
    ensure!(matches!(s.call_raw(&Msg::Checkpoint { seq: 1 })?, Msg::CheckpointAck { seq: 1 }));
    s.writer.send(&Msg::Extent { offset: bs as u64, data: vec![0x88; bs as usize], hashes: vec![[0x01; 16]] })?;
    match s.call_raw(&Msg::Checkpoint { seq: 2 })? {
        Msg::Error { code: ErrorCode::Validation, .. } => {}
        other => bail!("expected Validation for bad hash on existing source, got {other:?}"),
    }
    drop(s);
    w.reap_netds();

    ensure!(
        w.server.get_prop("tank/strata/nas/blk/disk0", "strata:in_progress")?.is_none(),
        "strata:in_progress not cleared after Validation failure"
    );
    check_block_files_mode(&w, "tank/strata/nas/blk/disk0", 0o400)?;
    let (mut s2, _) = connect_block_session(&w, "nas", &rw_seed)?;
    let (restored, _, _, _) = block_restore_into(&mut s2, "disk0", &s1, RestoreMode::Full, Vec::new())?;
    ensure!(restored == img1, "S1 corrupted after failed second backup");
    Ok(())
}

fn t_block_crash_after_checkpoint_resumes_and_rebuilds_l1() -> anyhow::Result<()> {
    use strata_proto::msg::{Msg, RestoreMode};
    let mut w = World::new()?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let bs = 4096u32;

    let img1 = make_block_image(40 * 4096, bs as usize, 0x41);
    let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
    let (s1, _, _) = block_backup_image(&mut s, "disk0", &img1, bs, 256 * 1024)?;

    let ds_dir = w.server.dataset_dir("tank/strata/nas/blk/disk0").context("missing disk0 dir")?;
    let stale_l1 = std::fs::read(ds_dir.join("hashes.l1"))?;

    ensure!(matches!(
        begin_block_backup(&mut s, "disk0", img1.len() as u64, bs)?,
        Msg::Ready { in_progress: false, .. }
    ));
    let blk1_b = vec![0xBB; bs as usize];
    let blk1_b_h = strata_blockio::hash::canonical_hash(&blk1_b);
    s.writer.send(&Msg::Extent { offset: bs as u64, data: blk1_b, hashes: vec![blk1_b_h] })?;
    ensure!(matches!(s.call_raw(&Msg::Checkpoint { seq: 1 })?, Msg::CheckpointAck { seq: 1 }));

    w.power_cut();
    drop(s);
    ensure!(
        w.server.get_prop("tank/strata/nas/blk/disk0", "strata:in_progress")?.is_some(),
        "power cut should leave strata:in_progress set"
    );

    // 1) Overwrite working hashes.l1 with S1's stale L1 and snapshot @ckpt-2 so stale L1
    //    survives zfs.rollback (independently falsifying rebuild_l1_from_l0() and exercising
    //    destroy_ckpt_snapshots(..., keep_newest=true) pruning @ckpt-1).
    // 2) Corrupt untouched block 32 (group 2) in working data after @ckpt-2 so group 2 is
    //    skipped on resume and only zfs.rollback restores its checkpointed bytes.
    std::fs::write(ds_dir.join("hashes.l1"), &stale_l1)?;
    w.server.snapshot(&["tank/strata/nas/blk/disk0@ckpt-2".into()], &[])?;
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new().write(true).open(ds_dir.join("data"))?;
        f.seek(SeekFrom::Start(32 * bs as u64))?;
        f.write_all(&vec![0x5A; bs as usize])?;
    }
    w.server.clone_snapshot(&format!("tank/strata/nas/blk/disk0@{s1}"), "tank/strata/_clones/stray1", &[])?;
    ensure!(w.server.exists("tank/strata/_clones/stray1")?);

    w.start_zfsd()?;
    ensure!(!w.server.exists("tank/strata/_clones/stray1")?, "startup sweep_clones did not destroy stray clone");

    let mut img2 = img1.clone();
    img2[20 * 4096..21 * 4096].fill(0xDD);
    let (mut s2, _) = connect_block_session(&w, "nas", &rw_seed)?;
    let (server_gen, head, was_in_progress) = match begin_block_backup(&mut s2, "disk0", img2.len() as u64, bs)? {
        Msg::Ready { server_gen, head, in_progress, .. } => (server_gen, head, in_progress),
        other => bail!("expected Ready for resumed block backup, got {other:?}"),
    };
    ensure!(was_in_progress, "resumed backup should report in_progress=true");
    let resume_snaps: Vec<String> =
        w.server.snapshots("tank/strata/nas/blk/disk0", &[])?.into_iter().map(|s| s.name).collect();
    ensure!(
        resume_snaps == vec![s1.clone(), "ckpt-2".to_string()],
        "resume should prune @ckpt-1 while keeping @ckpt-2, got {resume_snaps:?}"
    );
    let (s2_snap, stats) =
        block_backup_after_ready(&mut s2, server_gen, head.is_some(), was_in_progress, &img2, bs, 256 * 1024)?;
    ensure!(stats.blocks_sent == 2, "expected block 1 (repaired via rebuilt L1) + block 20, got {stats:?}");
    let post_snaps: Vec<String> =
        w.server.snapshots("tank/strata/nas/blk/disk0", &[])?.into_iter().map(|s| s.name).collect();
    ensure!(post_snaps == vec![s1, s2_snap.clone()], "commit should remove @ckpt-2, got {post_snaps:?}");

    let (restored, _, _, _) = block_restore_into(&mut s2, "disk0", &s2_snap, RestoreMode::Full, Vec::new())?;
    ensure!(restored == img2, "resumed backup image corrupted (rollback or L1 rebuild failed)");
    drop(s2);

    let (mut s3, _) = connect_block_session(&w, "nas", &rw_seed)?;
    ensure!(matches!(
        begin_block_backup(&mut s3, "disk0", img2.len() as u64, bs)?,
        Msg::Ready { in_progress: false, .. }
    ));
    let dirty = vec![0x99; bs as usize];
    let dirty_h = strata_blockio::hash::canonical_hash(&dirty);
    s3.writer.send(&Msg::Extent { offset: 0, data: dirty, hashes: vec![dirty_h] })?;
    ensure!(matches!(s3.call_raw(&Msg::Checkpoint { seq: 1 })?, Msg::CheckpointAck { seq: 1 }));
    w.power_cut();
    drop(s3);
    w.start_zfsd()?;

    let (mut s4, _) = connect_block_session(&w, "nas", &rw_seed)?;
    ensure!(matches!(
        begin_block_backup(&mut s4, "disk0", img2.len() as u64, bs)?,
        Msg::Ready { in_progress: true, .. }
    ));
    ensure!(matches!(s4.call_raw(&Msg::DiscardResume)?, Msg::Ready { in_progress: false, .. }));
    s4.writer.send_now(&Msg::Abort)?;
    drop(s4);
    w.reap_netds();
    ensure!(w.server.get_prop("tank/strata/nas/blk/disk0", "strata:in_progress")?.is_none());
    check_block_files_mode(&w, "tank/strata/nas/blk/disk0", 0o400)?;
    Ok(())
}

fn t_block_independent_sibling_rebase() -> anyhow::Result<()> {
    use strata_proto::msg::{Msg, RestoreMode};
    let w = World::with(|cfg| {
        cfg["defaults"] = serde_json::json!({"keep": 3, "dailies": 0});
    })?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let bs = 4096u32;

    let img1 = make_block_image(48 * 4096, bs as usize, 0x51);
    let mut img2 = img1.clone();
    img2[2 * 4096..4 * 4096].fill(0x62);
    let mut img3 = img2.clone();
    img3[10 * 4096..12 * 4096].fill(0x73);

    let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
    let (s1, _, _) = block_backup_image(&mut s, "disk0", &img1, bs, 256 * 1024)?;
    let (_s2, _, _) = block_backup_image(&mut s, "disk0", &img2, bs, 256 * 1024)?;
    let (s3, _, _) = block_backup_image(&mut s, "disk0", &img3, bs, 256 * 1024)?;

    ensure!(matches!(s.call_raw(&Msg::Rebase { source: "disk0".into(), snapshot: s3 })?, Msg::Rebased));
    ensure!(w.server.get_prop("tank/strata/nas/blk", "strata:rebase:disk0")?.is_none());

    ensure!(matches!(s.call_raw(&Msg::Rebase { source: "disk0".into(), snapshot: s1.clone() })?, Msg::Rebased));
    let expected_marker = format!("3 tank/strata/nas/blk/disk0@{s1}");
    ensure!(
        w.server.get_prop("tank/strata/nas/blk", "strata:rebase:disk0")?.as_deref() == Some(expected_marker.as_str())
    );

    let mut img4 = img1.clone();
    img4[6 * 4096..8 * 4096].fill(0x84);
    let (s4, _, stats4) = block_backup_image(&mut s, "disk0", &img4, bs, 256 * 1024)?;
    ensure!(stats4.blocks_sent == 2, "rebased backup should send only 2 changed blocks, got {stats4:?}");
    ensure!(w.server.exists("tank/strata/nas/blk/disk0.g4")?, "expected sibling disk0.g4");
    ensure!(w.server.get_prop("tank/strata/nas/blk/disk0.g4", "origin")?.is_none(), "disk0.g4 must not be a clone");
    ensure!(w.server.children("tank/strata/_clones")?.is_empty(), "short-lived RO clone left behind");
    ensure!(
        w.server.get_prop("tank/strata/nas/blk", "strata:rebase:disk0")?.is_none(),
        "rebase marker not cleared on commit"
    );
    let (r4, _, _, _) = block_restore_into(&mut s, "disk0", &s4, RestoreMode::Full, Vec::new())?;
    ensure!(r4 == img4, "rebased S4 restore mismatch");

    // Simulate a crash between S4 snapshot creation and clearing strata:rebase:disk0; S5 must
    // auto-clear the stale gen-3 marker and stay on disk0.g4 rather than creating disk0.g5.
    w.server.set_props("tank/strata/nas/blk", &[("strata:rebase:disk0", &expected_marker)])?;
    let mut img5 = img4.clone();
    img5[4096..2 * 4096].fill(0x95);
    let (_s5, _, stats5) = block_backup_image(&mut s, "disk0", &img5, bs, 256 * 1024)?;
    ensure!(stats5.blocks_sent == 1, "expected 1 block sent on S5, got {stats5:?}");
    ensure!(
        !w.server.exists("tank/strata/nas/blk/disk0.g5")?,
        "stale rebase marker spawned duplicate sibling disk0.g5"
    );
    ensure!(w.server.get_prop("tank/strata/nas/blk", "strata:rebase:disk0")?.is_none());

    let mut img6 = img5.clone();
    img6[3 * 4096..4 * 4096].fill(0xA6);
    let (s6, _, _) = block_backup_image(&mut s, "disk0", &img6, bs, 256 * 1024)?;

    ensure!(!w.server.exists("tank/strata/nas/blk/disk0")?, "empty old sibling disk0 was not destroyed by retention");
    ensure!(w.server.exists("tank/strata/nas/blk/disk0.g4")?);
    let (r6, _, _, _) = block_restore_into(&mut s, "disk0", &s6, RestoreMode::Full, Vec::new())?;
    ensure!(r6 == img6, "post-prune S6 restore mismatch");
    Ok(())
}

fn backdate_mtime(path: &Path, secs_ago: i64) -> anyhow::Result<()> {
    let ts = rustix::fs::Timespec { tv_sec: strata_proto::names::unix_now() - secs_ago, tv_nsec: 123_456_789 };
    let times = rustix::fs::Timestamps { last_access: ts, last_modification: ts };
    rustix::fs::utimensat(rustix::fs::CWD, path, &times, rustix::fs::AtFlags::empty())?;
    Ok(())
}

fn parse_stat_field(stderr: &str, prefix: &str, key: &str) -> anyhow::Result<String> {
    let line = stderr
        .lines()
        .rev()
        .find(|l| l.starts_with(prefix))
        .with_context(|| format!("missing {prefix} line in stderr:\n{stderr}"))?;
    let needle = format!("{key}=");
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(&needle))
        .map(str::to_string)
        .with_context(|| format!("missing {key} in {line:?}"))
}

fn write_file_client_cfg(w: &World, cfg_name: &str, vm_path: &Path, open_sock: Option<&Path>) -> anyhow::Result<()> {
    let mut cfg = serde_json::json!({
        "server": format!("127.0.0.1:{}", w.port),
        "serverPublicKey": w.server_pubkey.encode(),
        "name": "nas",
        "keyFile": w.path("nas.key"),
        "stateDir": w.path("client-state"),
        "sources": {
            "vm1": { "file": vm_path }
        }
    });
    if let Some(s) = open_sock {
        cfg["openHelperSocket"] = serde_json::json!(s);
    }
    std::fs::write(w.path(cfg_name), serde_json::to_vec_pretty(&cfg)?)?;
    Ok(())
}

fn t_client_block_file_lifecycle_and_delta_restore() -> anyhow::Result<()> {
    let w = World::new()?;
    let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE as usize;
    let vm_path = w.path("vm1.img");
    write_file_client_cfg(&w, "blk.json", &vm_path, None)?;

    // 48 full 64 KiB blocks (3 groups) + 12,345 B partial tail block (~3.01 MiB).
    let img1 = make_block_image(48 * bs + 12_345, bs, 0x11);
    std::fs::write(&vm_path, &img1)?;
    backdate_mtime(&vm_path, 10)?;

    // 1. Initial full backup.
    let (st, out, err) = w.client_cmd("blk.json", &["backup", "vm1"])?;
    ensure!(st.success(), "initial file backup failed: {err}");
    let s1 = out.trim().to_string();
    ensure!(s1.ends_with("-g1"), "expected -g1 snapshot, got {s1:?}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "false");
    ensure!(parse_stat_field(&err, "BSTATS", "sent")?.parse::<u64>()? > 0);

    // 2. Unchanged file with mtime older than 1 tick skips cleanly (zero snapshot, zero blocks).
    let (st, out, err) = w.client_cmd("blk.json", &["backup", "vm1"])?;
    ensure!(st.success(), "stat-skip backup failed: {err}");
    ensure!(out.trim().is_empty(), "expected stat skip with no snapshot, got {out:?}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "true");
    ensure!(parse_stat_field(&err, "BSTATS", "sent")? == "0");
    let snaps = strata_zfsd::ops::SourceSet::load(&w.server, "tank/strata/nas/blk", "vm1")?.snaps;
    ensure!(snaps.len() == 1, "stat skip must not create a snapshot");

    // 3. Incremental: mutate 2 blocks in group 1, zero out 1 non-zero block (18 -> hole), grow with new tail.
    let mut img2 = img1.clone();
    img2.resize(49 * bs + 20_000, 0);
    img2[17 * bs..18 * bs].fill(0xAA);
    img2[18 * bs..19 * bs].fill(0);
    img2[19 * bs..20 * bs].fill(0xBB);
    img2[49 * bs..].fill(0x77);
    std::fs::write(&vm_path, &img2)?;
    let (st, out, err) = w.client_cmd("blk.json", &["backup", "vm1"])?;
    ensure!(st.success(), "incremental file backup failed: {err}");
    let s2 = out.trim().to_string();
    ensure!(s2.ends_with("-g2"), "expected -g2 snapshot, got {s2:?}");
    ensure!(
        parse_stat_field(&err, "BSTATS", "matched")?.parse::<u64>()? >= 2,
        "expected unchanged groups matched: {err}"
    );
    ensure!(parse_stat_field(&err, "BSTATS", "discarded")?.parse::<u64>()? >= 1, "expected discard: {err}");

    // 4. Shrink file with modified partial tail.
    let mut img3 = img2[..32 * bs + 5_000].to_vec();
    img3[32 * bs..].fill(0xCC);
    std::fs::write(&vm_path, &img3)?;
    let (st, out, err) = w.client_cmd("blk.json", &["backup", "vm1"])?;
    ensure!(st.success(), "shrink file backup failed: {err}");
    let s3 = out.trim().to_string();
    ensure!(s3.ends_with("-g3"), "expected -g3 snapshot, got {s3:?}");

    // 5. Full restores of s1, s2, s3 via --to match byte-for-byte.
    for (snap, expected) in [(&s1, &img1), (&s2, &img2), (&s3, &img3)] {
        let dst = w.path(&format!("full-{snap}.img"));
        let (st, _, err) = w.client_cmd("blk.json", &["restore", "vm1", snap, "--to", dst.to_str().unwrap()])?;
        ensure!(st.success(), "full restore {snap} failed: {err}");
        ensure!(std::fs::read(&dst)? == *expected, "full restore {snap} content mismatch");
    }

    // 6. --delta restore fetches only differing non-zero blocks and punches zero blocks locally.
    let delta_dst = w.path("delta.img");
    let mut drifted = img3.clone();
    drifted[bs..2 * bs].fill(0xE1); // 1 modified non-zero block (must be fetched)
    drifted[18 * bs..19 * bs].fill(0xE2); // non-zero locally, HASH_ZERO in s3 (punched locally, not fetched)
    drifted[26 * bs..27 * bs].fill(0xE3); // 1 modified non-zero block (must be fetched)
    std::fs::write(&delta_dst, &drifted)?;
    let (st, _, err) =
        w.client_cmd("blk.json", &["restore", "vm1", &s3, "--to", delta_dst.to_str().unwrap(), "--delta"])?;
    ensure!(st.success(), "delta restore failed: {err}");
    ensure!(std::fs::read(&delta_dst)? == img3, "delta restore content mismatch");
    ensure!(parse_stat_field(&err, "RSTATS", "written")? == "2", "delta should fetch exactly 2 changed blocks: {err}");
    ensure!(parse_stat_field(&err, "RSTATS", "discarded")? == "1", "delta should punch 1 zero block locally: {err}");
    ensure!(parse_stat_field(&err, "RSTATS", "unchanged")?.parse::<u64>()? == 30, "unexpected unchanged count: {err}");

    // 7. Role::RestoreOnly (offline recovery key & ephemeral restore token) delta restore works
    //    even without the source listed in client.json; backup is Forbidden.
    let rec_str = w.path("nas-recovery.key").to_string_lossy().into_owned();
    let (st, _, err) = w.client_cmd("blk.json", &["--key-file", &rec_str, "backup", "vm1"])?;
    ensure!(!st.success() && err.contains("Forbidden"), "RestoreOnly backup must fail: {err}");

    let token = admin::issue_restore_token(&w.path("admin.sock"), "nas", 300)?;
    w.write_client_cfg("tok-blk.json", "nas", w.server_pubkey, None, serde_json::json!({}))?;
    for (label, cfg_name, auth_args) in [
        ("offline recovery key", "blk.json", vec!["--key-file", rec_str.as_str()]),
        ("ephemeral token", "tok-blk.json", vec!["--restore-token", token.as_str()]),
    ] {
        let mut local = img3.clone();
        local[2 * bs..3 * bs].fill(0xF9);
        std::fs::write(&delta_dst, &local)?;
        let mut cmd_args = auth_args;
        cmd_args.extend(["restore", "vm1", &s3, "--to", delta_dst.to_str().unwrap(), "--delta"]);
        let (st, _, err) = w.client_cmd(cfg_name, &cmd_args)?;
        ensure!(st.success(), "{label} delta restore failed: {err}");
        ensure!(std::fs::read(&delta_dst)? == img3, "{label} delta restore mismatch");
        ensure!(parse_stat_field(&err, "RSTATS", "written")? == "1", "{label} fetched too many blocks: {err}");
    }
    Ok(())
}

fn t_client_block_replace_and_rebase() -> anyhow::Result<()> {
    let w = World::new()?;
    let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE as usize;
    let vm_path = w.path("vm-rep.img");
    let open_sock = w.path("open.sock");
    write_file_client_cfg(&w, "rep.json", &vm_path, Some(&open_sock))?;

    // Exercise real strata-open socket path alongside client+server --replace + rebase.
    let listener = LocalListener::bind(&open_sock)?;
    let open_srv =
        Arc::new(strata_client::open_helper::OpenServer::new(w.path("rep.json"), rustix::process::geteuid().as_raw()));
    std::thread::spawn(move || {
        let _ = open_srv.serve_listener(listener);
    });

    let img1 = make_block_image(20 * bs + 4_096, bs, 0x31);
    let mut img2 = img1.clone();
    img2[2 * bs..3 * bs].fill(0x42);
    let mut img3 = img2.clone();
    img3[5 * bs..6 * bs].fill(0x53);

    std::fs::write(&vm_path, &img1)?;
    let s1 = w.backup_as("rep.json", "vm1")?;
    std::fs::write(&vm_path, &img2)?;
    let _s2 = w.backup_as("rep.json", "vm1")?;
    std::fs::write(&vm_path, &img3)?;
    let _s3 = w.backup_as("rep.json", "vm1")?;

    // Role::RestoreOnly --replace must fail BEFORE mutating the local file.
    let rec_str = w.path("nas-recovery.key").to_string_lossy().into_owned();
    let (st, _, err) = w.client_cmd("rep.json", &["--key-file", &rec_str, "restore", "vm1", &s1, "--replace"])?;
    ensure!(!st.success() && err.contains("--replace requires a ReadWrite key"), "expected RestoreOnly refusal: {err}");
    ensure!(std::fs::read(&vm_path)? == img3, "RestoreOnly --replace mutated local file!");

    // ReadWrite --replace restores s1 into vm_path via delta and records server rebase.
    let (st, _, err) = w.client_cmd("rep.json", &["restore", "vm1", &s1, "--replace"])?;
    ensure!(st.success(), "ReadWrite --replace failed: {err}");
    ensure!(std::fs::read(&vm_path)? == img1, "--replace did not restore s1 content");
    ensure!(w.server.get_prop("tank/strata/nas/blk", "strata:rebase:vm1")?.is_some());
    ensure!(!w.path("client-state/vm1.stat.json").exists(), "--replace should invalidate stat cache");

    // Next backup branches independent sibling vm1.g4 with origin == None and sends only 1 block.
    let mut img4 = img1.clone();
    img4[8 * bs..9 * bs].fill(0x64);
    std::fs::write(&vm_path, &img4)?;
    let (st, out, err) = w.client_cmd("rep.json", &["backup", "vm1"])?;
    ensure!(st.success(), "post-rebase backup failed: {err}");
    let s4 = out.trim().to_string();
    ensure!(s4.ends_with("-g4"), "expected -g4 after rebase, got {s4:?}");
    ensure!(parse_stat_field(&err, "BSTATS", "sent")? == "1", "expected 1 changed block on rebase: {err}");
    ensure!(w.server.exists("tank/strata/nas/blk/vm1.g4")?, "missing independent sibling vm1.g4");
    ensure!(w.server.get_prop("tank/strata/nas/blk/vm1.g4", "origin")?.is_none(), "vm1.g4 must not be a clone");
    ensure!(w.server.children("tank/strata/_clones")?.is_empty(), "stray RO clone left behind");
    ensure!(w.server.get_prop("tank/strata/nas/blk", "strata:rebase:vm1")?.is_none(), "rebase marker left behind");

    // Removing the local file and running --replace restores via atomic sibling + rename cleanly.
    std::fs::remove_file(&vm_path)?;
    let (st, _, err) = w.client_cmd("rep.json", &["restore", "vm1", &s4, "--replace"])?;
    ensure!(st.success(), "missing-target --replace failed: {err}");
    ensure!(std::fs::read(&vm_path)? == img4, "missing-target --replace mismatch");
    Ok(())
}

fn t_client_block_file_does_not_skip_after_server_rebase() -> anyhow::Result<()> {
    use strata_proto::crypto::Role;
    use strata_proto::msg::Msg;

    let w = World::new()?;
    let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE as usize;
    let vm_path = w.path("vm-rebase-skip.img");
    write_file_client_cfg(&w, "rb-skip.json", &vm_path, None)?;

    let img1 = make_block_image(18 * bs + 4_096, bs, 0x21);
    let mut img2 = img1.clone();
    img2[2 * bs..3 * bs].fill(0x7E);

    std::fs::write(&vm_path, &img1)?;
    backdate_mtime(&vm_path, 20)?;
    let s1 = w.backup_as("rb-skip.json", "vm1")?;
    ensure!(s1.ends_with("-g1"), "expected -g1, got {s1:?}");

    std::fs::write(&vm_path, &img2)?;
    backdate_mtime(&vm_path, 10)?;
    let s2 = w.backup_as("rb-skip.json", "vm1")?;
    ensure!(s2.ends_with("-g2"), "expected -g2, got {s2:?}");

    let cache = strata_client::block_backup::load_stat_cache(&w.path("client-state"), "vm1")
        .context("missing vm1.stat.json after g2")?;
    ensure!(cache.server_gen == 2 && cache.head_snapshot.as_deref() == Some(s2.as_str()));

    // Before rebase, unchanged file + matching stat cache skips cleanly.
    let (st, out, err) = w.client_cmd("rb-skip.json", &["backup", "vm1"])?;
    ensure!(st.success() && out.trim().is_empty(), "expected clean skip before rebase: {out}{err}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "true");

    // Trigger server Rebase onto s1 out-of-band while s2 still exists and vm1.stat.json + vm_path
    // remain untouched.
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let (mut rw_s, rw_role) = connect_block_session(&w, "nas", &rw_seed)?;
    ensure!(rw_role == Role::ReadWrite);
    ensure!(matches!(rw_s.call_raw(&Msg::Rebase { source: "vm1".into(), snapshot: s1.clone() })?, Msg::Rebased));
    // Read-only CheckBlockHead reports the pending rebase target for both ReadWrite and RestoreOnly.
    ensure!(
        rw_s.call_raw(&Msg::CheckBlockHead { source: "vm1".into() })?
            == Msg::BlockHead { server_gen: 2, head: Some(s1.clone()), in_progress: false }
    );
    drop(rw_s);

    let ro_seed = load_seed(&w.path("nas-recovery.key"))?;
    let (mut ro_s, ro_role) = connect_block_session(&w, "nas", &ro_seed)?;
    ensure!(ro_role == Role::RestoreOnly);
    ensure!(
        ro_s.call_raw(&Msg::CheckBlockHead { source: "vm1".into() })?
            == Msg::BlockHead { server_gen: 2, head: Some(s1), in_progress: false }
    );
    drop(ro_s);
    w.reap_netds();

    // Next backup must NOT falsely skip: it executes the rebase into sibling vm1.g3 and commits g3.
    let (st, out, err) = w.client_cmd("rb-skip.json", &["backup", "vm1"])?;
    ensure!(st.success(), "post-rebase backup failed: {err}");
    let s3 = out.trim().to_string();
    ensure!(s3.ends_with("-g3"), "expected -g3 after rebase, got {s3:?} (err={err})");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "false");
    ensure!(parse_stat_field(&err, "BSTATS", "sent")? == "1", "expected 1 block differing from s1: {err}");
    ensure!(w.server.exists("tank/strata/nas/blk/vm1.g3")?, "missing rebased sibling vm1.g3");
    ensure!(w.server.get_prop("tank/strata/nas/blk/vm1.g3", "origin")?.is_none(), "vm1.g3 must not be a clone");
    ensure!(w.server.get_prop("tank/strata/nas/blk", "strata:rebase:vm1")?.is_none(), "rebase marker left behind");

    let restored = w.path("vm-rebase-skip-g3.img");
    let (st, _, err) = w.client_cmd("rb-skip.json", &["restore", "vm1", &s3, "--to", restored.to_str().unwrap()])?;
    ensure!(st.success(), "restore of rebased g3 failed: {err}");
    ensure!(std::fs::read(&restored)? == img2, "restored g3 content mismatch");

    // Once stat cache records g3 + s3, a subsequent run skips cleanly again.
    let (st, out, err) = w.client_cmd("rb-skip.json", &["backup", "vm1"])?;
    ensure!(st.success() && out.trim().is_empty(), "expected clean skip after g3: {out}{err}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "true");
    Ok(())
}

fn t_client_block_crash_after_checkpoint_resumes() -> anyhow::Result<()> {
    let mut w = World::new()?;
    let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE as usize;
    let vm_path = w.path("vm-crash.img");
    write_file_client_cfg(&w, "crash.json", &vm_path, None)?;

    // 24 non-zero 64 KiB blocks (1.5 MiB) with 256 KiB checkpoint interval -> crashes after checkpoint 1.
    let img: Vec<u8> = (0..24 * bs).map(|i| ((i / bs) as u8).wrapping_add((i % 251) as u8).wrapping_add(1)).collect();
    std::fs::write(&vm_path, &img)?;

    w.set_env(&[("STRATA_FAULT", "client.block.checkpoint"), ("STRATA_E2E_CHECKPOINT_BYTES", "262144")])?;
    let (st, _, _) = w.client_cmd("crash.json", &["backup", "vm1"])?;
    ensure!(!st.success(), "backup should have crashed at client.block.checkpoint");
    w.reap_netds();
    ensure!(
        w.server.get_prop("tank/strata/nas/blk/vm1", "strata:in_progress")?.is_some(),
        "mid-backup client crash should leave strata:in_progress set"
    );
    let mid_snaps: Vec<String> =
        w.server.snapshots("tank/strata/nas/blk/vm1", &[])?.into_iter().map(|s| s.name).collect();
    ensure!(mid_snaps == vec!["ckpt-1"], "expected only ephemeral @ckpt-1 after checkpoint crash, got {mid_snaps:?}");

    // Reconnect and resume cleanly: checkpointed blocks are skipped and final snapshot is byte-exact.
    w.set_env(&[("STRATA_E2E_CHECKPOINT_BYTES", "262144")])?;
    let (st, out, err) = w.client_cmd("crash.json", &["backup", "vm1"])?;
    ensure!(st.success(), "resumed block backup failed: {err}");
    let s1 = out.trim().to_string();
    ensure!(s1.ends_with("-g1"), "expected -g1 after resume, got {s1:?}");
    let unchanged = parse_stat_field(&err, "BSTATS", "unchanged")?.parse::<u64>()?;
    let sent = parse_stat_field(&err, "BSTATS", "sent")?.parse::<u64>()?;
    ensure!(
        unchanged >= 4 && sent < 24,
        "resume did not skip checkpointed blocks (unchanged={unchanged}, sent={sent}): {err}"
    );
    ensure!(
        w.server.get_prop("tank/strata/nas/blk/vm1", "strata:in_progress")?.is_none(),
        "strata:in_progress not cleared after resumed commit"
    );
    let final_snaps: Vec<String> =
        w.server.snapshots("tank/strata/nas/blk/vm1", &[])?.into_iter().map(|s| s.name).collect();
    ensure!(final_snaps == vec![s1.clone()], "expected @ckpt-* cleaned up on commit, got {final_snaps:?}");

    let restored = w.path("vm-crash-restored.img");
    let (st, _, err) = w.client_cmd("crash.json", &["restore", "vm1", &s1, "--to", restored.to_str().unwrap()])?;
    ensure!(st.success(), "restore after crash-resume failed: {err}");
    ensure!(std::fs::read(&restored)? == img, "restored image after crash-resume differs from original");
    Ok(())
}

fn t_svc_net_child_block_backup_and_restore() -> anyhow::Result<()> {
    use std::fs::File;
    use std::io::{Read, Write};
    use strata_blockio::resync::ResyncSource;
    use strata_proto::crypto::{RestoreToken, Role};
    use strata_proto::msg::{BlockGeometry, SourceKind};
    use strata_proto::session::Compression;
    use strata_svc::backup::{ClientAuth, NetSession, run_block_backup};
    use strata_svc::net_child::run_net_child;
    use strata_svc::restore::{FileRestoreTarget, run_block_restore};

    struct DuplexPipe {
        r: File,
        w: File,
    }

    impl DuplexPipe {
        fn pair() -> anyhow::Result<(Self, Self)> {
            let (a_r, b_w) = strata_zfs::pipe()?;
            let (b_r, a_w) = strata_zfs::pipe()?;
            Ok((Self { r: File::from(a_r), w: File::from(a_w) }, Self { r: File::from(b_r), w: File::from(b_w) }))
        }
    }

    impl Read for DuplexPipe {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }

    impl Write for DuplexPipe {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    struct SliceSrc<'a>(&'a [u8]);
    impl ResyncSource for SliceSrc<'_> {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            let off = offset as usize;
            buf.copy_from_slice(&self.0[off..off + buf.len()]);
            Ok(())
        }
    }

    // Flips one byte inside the payload of the first ReadOp::Extent frame on the data pipe
    // to prove client-side XXH3-128 verification catches server-side data corruption.
    struct CorruptFirstExtent<D> {
        inner: D,
        buf: Vec<u8>,
        pos: usize,
        corrupted: bool,
    }

    impl<D: Read + Write> Read for CorruptFirstExtent<D> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if !self.corrupted && self.pos == self.buf.len() {
                let mut hdr = [0u8; 4];
                self.inner.read_exact(&mut hdr)?;
                let len = u32::from_le_bytes(hdr) as usize;
                let mut body = vec![0u8; len];
                self.inner.read_exact(&mut body)?;
                // Tag 1 = ReadOp::Extent; flip the last byte (payload byte) so hash verification fails.
                if body.first() == Some(&1) && body.len() > 16 {
                    let last = body.len() - 1;
                    body[last] ^= 0xFF;
                    self.corrupted = true;
                }
                self.buf.clear();
                self.buf.extend_from_slice(&hdr);
                self.buf.extend_from_slice(&body);
                self.pos = 0;
            }
            if self.pos < self.buf.len() {
                let n = (self.buf.len() - self.pos).min(out.len());
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            self.inner.read(out)
        }
    }

    impl<D: Read + Write> Write for CorruptFirstExtent<D> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.inner.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    type SvcPipeSession = (NetSession<DuplexPipe, DuplexPipe>, std::thread::JoinHandle<anyhow::Result<()>>);

    fn spawn_svc_session(w: &World, auth: &ClientAuth) -> anyhow::Result<SvcPipeSession> {
        let (p_ctl, mut c_ctl) = DuplexPipe::pair()?;
        let (p_data, mut c_data) = DuplexPipe::pair()?;
        // Zero keys or restore tokens are moved into the sandboxed network worker thread.
        let child = std::thread::spawn(move || run_net_child(&mut c_ctl, &mut c_data));
        let mut sess = NetSession::connect(
            p_ctl,
            p_data,
            &format!("127.0.0.1:{}", w.port),
            w.server_pubkey,
            "nas",
            Compression::Fast,
            auth,
        )?;
        sess.set_busy_retry_scale(0.01);
        Ok((sess, child))
    }

    let w = World::new()?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let bs = 4096u32;

    // 1. ReadWrite session over OS pipes: full backup + checkpoint + incremental resync + discard.
    let img1 = make_block_image(48 * bs as usize + 1234, bs as usize, 0x31);
    let mut img2 = img1.clone();
    img2.resize(64 * bs as usize + 500, 0);
    img2[2 * bs as usize..3 * bs as usize].fill(0xAA);
    img2[3 * bs as usize..4 * bs as usize].fill(0);
    img2[52 * bs as usize..54 * bs as usize].fill(0x55);
    img2[64 * bs as usize..].fill(0x77);

    let (s1, s2) = {
        let (mut sess, child) = spawn_svc_session(&w, &ClientAuth::Seed(rw_seed.clone()))?;
        ensure!(sess.role() == Role::ReadWrite);

        let out1 = run_block_backup(
            &mut sess,
            "winvol",
            BlockGeometry { size_bytes: img1.len() as u64, block_size: bs },
            Some(900),
            &mut SliceSrc(&img1),
            64 * 1024,
        )?;
        ensure!(out1.stats.blocks_sent > 0 && out1.stats.checkpoints > 0, "expected blocks+checkpoints: {out1:?}");

        let out2 = run_block_backup(
            &mut sess,
            "winvol",
            BlockGeometry { size_bytes: img2.len() as u64, block_size: bs },
            Some(900),
            &mut SliceSrc(&img2),
            256 * 1024,
        )?;
        ensure!(out2.stats.groups_matched >= 1, "expected unchanged L1 groups skipped: {out2:?}");
        ensure!(out2.stats.blocks_discarded >= 1, "expected Discard on zeroed block: {out2:?}");

        let sources = sess.list_sources()?;
        ensure!(sources.iter().any(|s| s.name == "winvol" && s.kind == SourceKind::Block && s.snapshots == 2));
        let snaps = sess.list_snapshots("winvol")?;
        ensure!(snaps.len() == 2 && snaps[0].name == out1.snapshot && snaps[1].name == out2.snapshot);

        // Full restore via FileRestoreTarget must match img2 byte for byte (with --verify).
        let no_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let full_path = w.path("svc-full.img");
        let mut full_target = FileRestoreTarget::new(&full_path, Arc::clone(&no_cancel));
        let full_st =
            run_block_restore(&mut sess, "winvol", &out2.snapshot, &mut full_target, false, true, false, &no_cancel)?;
        ensure!(full_st.size_bytes == img2.len() as u64 && full_st.blocks_written > 0);
        ensure!(std::fs::read(&full_path)? == img2, "Full restore mismatch");

        drop(sess);
        child.join().expect("net_child thread panicked")?;
        (out1.snapshot, out2.snapshot)
    };

    let no_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));

    // 2. Role::RestoreOnly via ephemeral RestoreToken: reject --replace before mutating target,
    //    succeed on --delta restore, and verify corrupted-block XXH3-128 rejection.
    let tok_str = admin::issue_restore_token(&w.path("admin.sock"), "nas", 300)?;
    let token = RestoreToken::parse(&tok_str).map_err(anyhow::Error::msg)?;
    {
        let (mut ro_sess, ro_child) = spawn_svc_session(&w, &ClientAuth::RestoreToken(token.clone()))?;
        ensure!(ro_sess.role() == Role::RestoreOnly);

        let sentinel = b"untouched-target-sentinel";
        let replace_path = w.path("svc-ro-replace.img");
        std::fs::write(&replace_path, sentinel)?;
        let mut replace_target = FileRestoreTarget::new(&replace_path, Arc::clone(&no_cancel));
        let err = run_block_restore(&mut ro_sess, "winvol", &s1, &mut replace_target, false, false, true, &no_cancel)
            .expect_err("RestoreOnly --replace must be rejected");
        ensure!(err.to_string().contains("--replace requires a ReadWrite key"), "{err}");
        ensure!(std::fs::read(&replace_path)? == sentinel, "RestoreOnly --replace mutated target");

        // Delta restore starting from img1 with extra corruption must restore exact img2.
        let delta_path = w.path("svc-ro-delta.img");
        let mut local = img1.clone();
        local[16 * bs as usize..17 * bs as usize].fill(0xEE);
        std::fs::write(&delta_path, &local)?;
        let mut delta_target = FileRestoreTarget::new(&delta_path, Arc::clone(&no_cancel));
        let d_st = run_block_restore(&mut ro_sess, "winvol", &s2, &mut delta_target, true, true, false, &no_cancel)?;
        ensure!(d_st.blocks_unchanged > 0 && d_st.blocks_discarded >= 1, "expected delta savings: {d_st:?}");
        ensure!(std::fs::read(&delta_path)? == img2, "RestoreOnly --delta mismatch");

        drop(ro_sess);
        ro_child.join().expect("ro net_child thread panicked")?;
    }

    // 3. Corrupted block over data pipe rejected via XXH3-128 before mutating target.
    {
        let (p_ctl, mut c_ctl) = DuplexPipe::pair()?;
        let (p_data, mut c_data) = DuplexPipe::pair()?;
        let bad_child = std::thread::spawn(move || run_net_child(&mut c_ctl, &mut c_data));
        let corrupt_data = CorruptFirstExtent { inner: p_data, buf: Vec::new(), pos: 0, corrupted: false };
        let mut bad_sess = NetSession::connect(
            p_ctl,
            corrupt_data,
            &format!("127.0.0.1:{}", w.port),
            w.server_pubkey,
            "nas",
            Compression::Fast,
            &ClientAuth::RestoreToken(token.clone()),
        )?;
        let corrupt_path = w.path("svc-corrupt.img");
        let mut sentinel = img2.clone();
        // Block 2 is non-zero (0xAA) in img2; mutating it forces a Ranges Extent fetch for block 2.
        sentinel[2 * bs as usize..3 * bs as usize].fill(0x99);
        std::fs::write(&corrupt_path, &sentinel)?;
        let mut target = FileRestoreTarget::new(&corrupt_path, Arc::clone(&no_cancel));
        let err = run_block_restore(&mut bad_sess, "winvol", &s2, &mut target, true, false, false, &no_cancel)
            .expect_err("corrupted block must fail XXH3-128 verification");
        ensure!(err.to_string().contains("hash mismatch"), "{err}");
        ensure!(std::fs::read(&corrupt_path)? == sentinel, "target mutated despite corrupted block");
        drop(bad_sess);
        let _ = bad_child.join();
    }

    // 4. ReadWrite --delta --replace restores S1 and records server rebase marker.
    {
        let (mut rw_sess, rw_child) = spawn_svc_session(&w, &ClientAuth::Seed(rw_seed.clone()))?;
        let replace_path = w.path("svc-rw-replace.img");
        std::fs::write(&replace_path, &img2)?;
        let mut target = FileRestoreTarget::new(&replace_path, Arc::clone(&no_cancel));
        run_block_restore(&mut rw_sess, "winvol", &s1, &mut target, true, true, true, &no_cancel)?;
        ensure!(std::fs::read(&replace_path)? == img1, "ReadWrite --replace mismatch");
        ensure!(
            w.server.get_prop("tank/strata/nas/blk", "strata:rebase:winvol")?.is_some(),
            "ReadWrite --replace did not record server rebase"
        );
        drop(rw_sess);
        rw_child.join().expect("rw net_child thread panicked")?;
    }

    // 5. Real-server CBT incremental path via `run_planned_block_backup` / `upload_incremental_blocks`:
    //    (a) 0-dirty commit (`BlockWriteState::Idle`), (b) non-contiguous sparse Extent/Discard,
    //    (c) unaligned final tail Extent & Discard, and (d) grow + shrink resize with full restore.
    {
        use strata_blockio::hash::block_count;
        use strata_svc::backup::run_planned_block_backup;
        use strata_svc::bitmap::BlockMask;
        use strata_svc::exclusions::ExclusionSet;
        use strata_svc::tracker::{ChangeMap, PersistedCbtState};

        let cbt_bs = 65_536u32;
        let cbt_bs_u = cbt_bs as usize;
        let size1 = 16 * u64::from(cbt_bs) + 1_234;
        let n1 = block_count(size1, cbt_bs);
        let geom1 = BlockGeometry { size_bytes: size1, block_size: cbt_bs };

        let mut img = make_block_image(size1 as usize, cbt_bs_u, 0x41);
        let mut allocated = BlockMask::all_allocated(size1, cbt_bs);
        let make_cursor = |server_gen: u64, snap: &str| PersistedCbtState {
            boot_id: [0x22; 16],
            continuity_id: [0xA1; 16],
            server_gen,
            head_snapshot: Some(snap.to_string()),
            next_epoch_id: server_gen + 1,
        };
        let verify_restore = |sess: &mut NetSession<DuplexPipe, DuplexPipe>,
                              snap: &str,
                              expected: &[u8],
                              label: &str|
         -> anyhow::Result<()> {
            let p = w.path(&format!("svc-cbt-{label}.img"));
            let mut target = FileRestoreTarget::new(&p, Arc::clone(&no_cancel));
            run_block_restore(sess, "wincbt", snap, &mut target, false, false, false, &no_cancel)?;
            ensure!(std::fs::read(&p)? == expected, "CBT restore mismatch for {label}");
            Ok(())
        };

        let (mut sess, child) = spawn_svc_session(&w, &ClientAuth::Seed(rw_seed.clone()))?;

        // Baseline resync (gen 1).
        let out1 = run_planned_block_backup(
            &mut sess,
            "wincbt",
            geom1,
            Some(900),
            ChangeMap { dirty_blocks: allocated.clone(), allocated_blocks: None, full_resync: true },
            ExclusionSet::empty(),
            None,
            256 * 1024,
            None,
            |_mask, _excl| Ok(SliceSrc(&img)),
        )?;
        ensure!(!out1.used_cbt && out1.server_gen == 1);
        let mut cursor = make_cursor(out1.server_gen, &out1.snapshot);

        // (a) 0-dirty-blocks incremental CBT commit (commits on server from `BlockWriteState::Idle`).
        let out_idle = run_planned_block_backup(
            &mut sess,
            "wincbt",
            geom1,
            Some(900),
            ChangeMap {
                dirty_blocks: BlockMask::empty(n1),
                allocated_blocks: Some(allocated.clone()),
                full_resync: false,
            },
            ExclusionSet::empty(),
            Some(&cursor),
            256 * 1024,
            None,
            |mask, _excl| {
                ensure!(mask.count_set() == 0);
                Ok(SliceSrc(&img))
            },
        )?;
        ensure!(
            out_idle.used_cbt
                && out_idle.server_gen == 2
                && out_idle.stats.blocks_sent == 0
                && out_idle.stats.blocks_discarded == 0
                && out_idle.stats.blocks_unchanged == n1,
            "unexpected 0-dirty CBT outcome: {out_idle:?}"
        );
        verify_restore(&mut sess, &out_idle.snapshot, &img, "idle")?;
        cursor = make_cursor(out_idle.server_gen, &out_idle.snapshot);

        // (b) Non-contiguous sparse Extent/Discard offsets + (c) unaligned final tail Extent.
        img[cbt_bs_u..2 * cbt_bs_u].fill(0xA1);
        img[4 * cbt_bs_u..5 * cbt_bs_u].fill(0);
        allocated.clear(7);
        img[7 * cbt_bs_u..8 * cbt_bs_u].fill(0xFF);
        img[11 * cbt_bs_u..12 * cbt_bs_u].fill(0xB2);
        img[12 * cbt_bs_u..13 * cbt_bs_u].fill(0xB3);
        img[16 * cbt_bs_u..].fill(0xEE);
        let excl_sparse = ExclusionSet::from_ranges(
            [
                (14 * u64::from(cbt_bs))..(15 * u64::from(cbt_bs)),
                (11 * u64::from(cbt_bs) + 4_096)..(11 * u64::from(cbt_bs) + 8_192),
            ],
            size1,
        );
        let mut dirty_sparse = BlockMask::empty(n1);
        for b in [1, 4, 7, 11, 12, 14, 16] {
            dirty_sparse.set(b);
        }
        let out_sparse = run_planned_block_backup(
            &mut sess,
            "wincbt",
            geom1,
            Some(900),
            ChangeMap { dirty_blocks: dirty_sparse, allocated_blocks: Some(allocated.clone()), full_resync: false },
            excl_sparse,
            Some(&cursor),
            128 * 1024,
            None,
            |mask, excl| {
                ensure!(excl.is_empty());
                ensure!(mask.iter_set().collect::<Vec<_>>() == vec![1, 4, 11, 12, 16]);
                Ok(SliceSrc(&img))
            },
        )?;
        ensure!(
            out_sparse.used_cbt
                && out_sparse.server_gen == 3
                && out_sparse.stats.blocks_sent == 4
                && out_sparse.stats.blocks_discarded == 3,
            "unexpected sparse CBT outcome: {out_sparse:?}"
        );
        let mut expected_sparse = img.clone();
        expected_sparse[7 * cbt_bs_u..8 * cbt_bs_u].fill(0);
        expected_sparse[14 * cbt_bs_u..15 * cbt_bs_u].fill(0);
        expected_sparse[11 * cbt_bs_u + 4_096..11 * cbt_bs_u + 8_192].fill(0);
        verify_restore(&mut sess, &out_sparse.snapshot, &expected_sparse, "sparse-tail-extent")?;
        cursor = make_cursor(out_sparse.server_gen, &out_sparse.snapshot);

        // (c) Unaligned final tail Discard (block 16 zeroed).
        img = expected_sparse;
        img[16 * cbt_bs_u..].fill(0);
        let mut dirty_tail_discard = BlockMask::empty(n1);
        dirty_tail_discard.set(16);
        let out_tail_disc = run_planned_block_backup(
            &mut sess,
            "wincbt",
            geom1,
            Some(900),
            ChangeMap {
                dirty_blocks: dirty_tail_discard,
                allocated_blocks: Some(allocated.clone()),
                full_resync: false,
            },
            ExclusionSet::empty(),
            Some(&cursor),
            256 * 1024,
            None,
            |_mask, _excl| Ok(SliceSrc(&img)),
        )?;
        ensure!(
            out_tail_disc.used_cbt
                && out_tail_disc.server_gen == 4
                && out_tail_disc.stats.blocks_sent == 0
                && out_tail_disc.stats.blocks_discarded == 1,
            "unexpected tail-discard CBT outcome: {out_tail_disc:?}"
        );
        verify_restore(&mut sess, &out_tail_disc.snapshot, &img, "tail-discard")?;
        cursor = make_cursor(out_tail_disc.server_gen, &out_tail_disc.snapshot);

        // (d) Grow volume resize (16*64K+1234 -> 20*64K+777), post-grow CBT, then shrink (10*64K+333).
        let size_grow = 20 * u64::from(cbt_bs) + 777;
        img.resize(size_grow as usize, 0);
        img[16 * cbt_bs_u..17 * cbt_bs_u].fill(0xC1);
        img[18 * cbt_bs_u..19 * cbt_bs_u].fill(0xC2);
        img[20 * cbt_bs_u..].fill(0xC3);
        let alloc_grow = BlockMask::all_allocated(size_grow, cbt_bs);
        let out_grow = run_planned_block_backup(
            &mut sess,
            "wincbt",
            BlockGeometry { size_bytes: size_grow, block_size: cbt_bs },
            Some(900),
            ChangeMap { dirty_blocks: alloc_grow.clone(), allocated_blocks: None, full_resync: true },
            ExclusionSet::empty(),
            Some(&cursor),
            256 * 1024,
            None,
            |_mask, _excl| Ok(SliceSrc(&img)),
        )?;
        ensure!(!out_grow.used_cbt && out_grow.server_gen == 5);
        verify_restore(&mut sess, &out_grow.snapshot, &img, "grow")?;
        let grown_img = img.clone();
        cursor = make_cursor(out_grow.server_gen, &out_grow.snapshot);

        img[19 * cbt_bs_u..20 * cbt_bs_u].fill(0xD1);
        img[20 * cbt_bs_u..].fill(0xD2);
        let mut dirty_post_grow = BlockMask::empty(block_count(size_grow, cbt_bs));
        dirty_post_grow.set(19);
        dirty_post_grow.set(20);
        let out_post_grow = run_planned_block_backup(
            &mut sess,
            "wincbt",
            BlockGeometry { size_bytes: size_grow, block_size: cbt_bs },
            Some(900),
            ChangeMap { dirty_blocks: dirty_post_grow, allocated_blocks: Some(alloc_grow), full_resync: false },
            ExclusionSet::empty(),
            Some(&cursor),
            256 * 1024,
            None,
            |_mask, _excl| Ok(SliceSrc(&img)),
        )?;
        ensure!(out_post_grow.used_cbt && out_post_grow.server_gen == 6 && out_post_grow.stats.blocks_sent == 2);
        verify_restore(&mut sess, &out_post_grow.snapshot, &img, "post-grow-cbt")?;

        let size_shrink = 10 * u64::from(cbt_bs) + 333;
        img.truncate(size_shrink as usize);
        img[10 * cbt_bs_u..].fill(0xE4);
        let alloc_shrink = BlockMask::all_allocated(size_shrink, cbt_bs);
        let out_shrink = run_planned_block_backup(
            &mut sess,
            "wincbt",
            BlockGeometry { size_bytes: size_shrink, block_size: cbt_bs },
            Some(900),
            ChangeMap { dirty_blocks: alloc_shrink, allocated_blocks: None, full_resync: true },
            ExclusionSet::empty(),
            None,
            256 * 1024,
            None,
            |_mask, _excl| Ok(SliceSrc(&img)),
        )?;
        ensure!(!out_shrink.used_cbt && out_shrink.server_gen == 7);
        verify_restore(&mut sess, &out_shrink.snapshot, &img, "shrink")?;
        verify_restore(&mut sess, &out_grow.snapshot, &grown_img, "grow-after-shrink")?;

        drop(sess);
        child.join().expect("cbt net_child thread panicked")?;
    }

    // 6. Real-server Disk source through strata-svc `net_child`: multi-partition backup (gen 1
    //    resync + gen 2 CBT on p2_os), RestoreOnly full+delta+verify disk restore & single-partition
    //    extraction, and ReadWrite `--replace` rebase.
    {
        use std::fs::OpenOptions;
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        use strata_blockio::hash::block_count;
        use strata_disk::layout::{
            DISK_LAYOUT_VERSION, DiskLayout, GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, PartitionRecord, PartitionRole,
            PartitionStyle,
        };
        use strata_disk::plan::{DiskRestoreMode, DiskRestoreOptions, FileDiskBackend};
        use strata_svc::backup::{PlannedPartitionBackup, run_planned_disk_backup};
        use strata_svc::bitmap::BlockMask;
        use strata_svc::exclusions::ExclusionSet;
        use strata_svc::restore::{run_disk_restore, run_partition_restore};
        use strata_svc::tracker::{ChangeMap, PersistedCbtState};

        let dbs = 65_536u32;
        let dbs_u = dbs as usize;
        let esp_len = 2 * u64::from(dbs);
        let os_len = 4 * u64::from(dbs);
        let disk_size = 8 * 1024 * 1024u64;
        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: disk_size,
            logical_sector_size: 512,
            physical_sector_size: 4096,
            disk_guid: Some([0x31; 16]),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![
                PartitionRecord {
                    part_name: "p1_esp".into(),
                    partition_number: 1,
                    role: PartitionRole::Esp,
                    start_offset: 1024 * 1024,
                    length_bytes: esp_len,
                    filesystem: Some("FAT32".into()),
                    gpt_type_guid: Some(GPT_TYPE_ESP),
                    gpt_part_guid: Some([0x41; 16]),
                    gpt_attributes: 0,
                    gpt_name: "EFI".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
                PartitionRecord {
                    part_name: "p2_os".into(),
                    partition_number: 2,
                    role: PartitionRole::WindowsOs,
                    start_offset: 2 * 1024 * 1024,
                    length_bytes: os_len,
                    filesystem: Some("NTFS".into()),
                    gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                    gpt_part_guid: Some([0x42; 16]),
                    gpt_attributes: 0,
                    gpt_name: "Windows".into(),
                    mbr_type: None,
                    mbr_bootable: false,
                    backup_volume_guid: None,
                },
            ],
        };

        let mut esp_img = vec![0xE1u8; esp_len as usize];
        let mut os_img = make_block_image(os_len as usize, dbs_u, 0x51);
        let os_alloc = BlockMask::all_allocated(os_len, dbs);

        let (ds1, ds2) = {
            let (mut sess, child) = spawn_svc_session(&w, &ClientAuth::Seed(rw_seed.clone()))?;
            let out1 = run_planned_disk_backup(
                &mut sess,
                "windisk",
                &layout,
                Some(900),
                vec![
                    PlannedPartitionBackup {
                        part_name: "p1_esp".into(),
                        geometry: BlockGeometry { size_bytes: esp_len, block_size: dbs },
                        change_map: ChangeMap {
                            dirty_blocks: BlockMask::all_set(block_count(esp_len, dbs)),
                            allocated_blocks: None,
                            full_resync: true,
                        },
                        exclusions: ExclusionSet::empty(),
                        expected_cbt: None,
                    },
                    PlannedPartitionBackup {
                        part_name: "p2_os".into(),
                        geometry: BlockGeometry { size_bytes: os_len, block_size: dbs },
                        change_map: ChangeMap {
                            dirty_blocks: os_alloc.clone(),
                            allocated_blocks: None,
                            full_resync: true,
                        },
                        exclusions: ExclusionSet::empty(),
                        expected_cbt: None,
                    },
                ],
                128 * 1024,
                None,
                |part, _mask, _excl| match part {
                    "p1_esp" => Ok(SliceSrc(&esp_img)),
                    "p2_os" => Ok(SliceSrc(&os_img)),
                    _ => unreachable!(),
                },
            )?;
            ensure!(!out1.used_cbt && out1.server_gen == 1);

            esp_img[0..dbs_u].fill(0xE9);
            os_img[2 * dbs_u..3 * dbs_u].fill(0x99);
            let mut dirty_os = BlockMask::empty(block_count(os_len, dbs));
            dirty_os.set(2);
            let cursor1 = PersistedCbtState {
                boot_id: [0x33; 16],
                continuity_id: [0xA2; 16],
                server_gen: out1.server_gen,
                head_snapshot: Some(out1.snapshot.clone()),
                next_epoch_id: 2,
            };
            let out2 = run_planned_disk_backup(
                &mut sess,
                "windisk",
                &layout,
                Some(900),
                vec![
                    PlannedPartitionBackup {
                        part_name: "p1_esp".into(),
                        geometry: BlockGeometry { size_bytes: esp_len, block_size: dbs },
                        change_map: ChangeMap {
                            dirty_blocks: BlockMask::all_set(block_count(esp_len, dbs)),
                            allocated_blocks: None,
                            full_resync: true,
                        },
                        exclusions: ExclusionSet::empty(),
                        expected_cbt: None,
                    },
                    PlannedPartitionBackup {
                        part_name: "p2_os".into(),
                        geometry: BlockGeometry { size_bytes: os_len, block_size: dbs },
                        change_map: ChangeMap {
                            dirty_blocks: dirty_os,
                            allocated_blocks: Some(os_alloc),
                            full_resync: false,
                        },
                        exclusions: ExclusionSet::empty(),
                        expected_cbt: Some(cursor1),
                    },
                ],
                128 * 1024,
                None,
                |part, _mask, _excl| match part {
                    "p1_esp" => Ok(SliceSrc(&esp_img)),
                    "p2_os" => Ok(SliceSrc(&os_img)),
                    _ => unreachable!(),
                },
            )?;
            ensure!(out2.used_cbt && out2.server_gen == 2);
            let sources = sess.list_sources()?;
            ensure!(sources.iter().any(|s| s.name == "windisk" && s.kind == SourceKind::Disk && s.snapshots == 2));

            drop(sess);
            child.join().expect("disk net_child thread panicked")?;
            (out1.snapshot, out2.snapshot)
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let disk_img_path = w.path("svc-disk-restore.img");
        let disk_file = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&disk_img_path)?;
        let mut backend = FileDiskBackend::new(disk_file, disk_size, 512, Arc::clone(&cancel))?;

        // Role::RestoreOnly refuses --replace, succeeds on Full+verify, Delta+verify, and partition extract.
        {
            let (mut ro_sess, ro_child) = spawn_svc_session(&w, &ClientAuth::RestoreToken(token))?;
            let opts = DiskRestoreOptions {
                mode: DiskRestoreMode::Full,
                verify: true,
                keep_guids: false,
                run_post_restore: false,
            };
            let err = run_disk_restore(&mut ro_sess, "windisk", &ds2, &mut backend, &opts, true, &cancel)
                .expect_err("RestoreOnly disk --replace must fail");
            ensure!(err.to_string().contains("--replace requires a ReadWrite key"), "{err}");

            let full_st = run_disk_restore(&mut ro_sess, "windisk", &ds2, &mut backend, &opts, false, &cancel)?;
            ensure!(full_st.partitions_restored == 2 && full_st.total_verify.is_some());
            let disk_bytes = std::fs::read(&disk_img_path)?;
            ensure!(&disk_bytes[1024 * 1024..1024 * 1024 + esp_len as usize] == esp_img.as_slice());
            ensure!(&disk_bytes[2 * 1024 * 1024..2 * 1024 * 1024 + os_len as usize] == os_img.as_slice());

            let delta_opts = DiskRestoreOptions {
                mode: DiskRestoreMode::Delta,
                verify: true,
                keep_guids: true,
                run_post_restore: false,
            };
            let delta_st = run_disk_restore(&mut ro_sess, "windisk", &ds2, &mut backend, &delta_opts, false, &cancel)?;
            ensure!(delta_st.total_restore.blocks_written == 0 && delta_st.total_verify.is_some());

            let part_path = w.path("svc-disk-p2.img");
            let mut part_target = FileRestoreTarget::new(&part_path, Arc::clone(&cancel));
            run_partition_restore(&mut ro_sess, "windisk", &ds2, "p2_os", &mut part_target, false, true, &cancel)?;
            ensure!(std::fs::read(&part_path)? == os_img);

            drop(ro_sess);
            ro_child.join().expect("ro disk net_child thread panicked")?;
        }

        // ReadWrite delta --replace back to ds1 rebases server history.
        {
            let (mut rw_sess, rw_child) = spawn_svc_session(&w, &ClientAuth::Seed(rw_seed))?;
            let delta_opts = DiskRestoreOptions {
                mode: DiskRestoreMode::Delta,
                verify: true,
                keep_guids: true,
                run_post_restore: false,
            };
            let st = run_disk_restore(&mut rw_sess, "windisk", &ds1, &mut backend, &delta_opts, true, &cancel)?;
            ensure!(st.total_restore.blocks_written == 2 && st.total_verify.is_some());
            ensure!(
                w.server.get_prop("tank/strata/nas/blk", "strata:rebase:windisk")?.is_some(),
                "ReadWrite disk --replace did not record strata:rebase:windisk"
            );
            drop(rw_sess);
            rw_child.join().expect("rw disk net_child thread panicked")?;
        }
    }

    w.reap_netds();
    Ok(())
}

fn strata_restore_bin() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("current_exe")?;
    let name = format!("strata-restore{}", std::env::consts::EXE_SUFFIX);
    for anc in exe.ancestors().skip(1).take(6) {
        let cand = anc.join(&name);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    bail!(
        "compiled {name} binary not found near {} (run `cargo build --workspace` or `cargo test --workspace`)",
        exe.display()
    )
}

fn make_four_part_disk_fixture(bs: u32) -> (strata_disk::DiskLayout, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    use strata_disk::layout::{
        DISK_LAYOUT_VERSION, DiskLayout, GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_MSR, GPT_TYPE_WINRE, ONE_MIB,
        PartitionRecord, PartitionRole, PartitionStyle,
    };

    let bs_u = bs as usize;
    let mut p1_esp = make_block_image(ONE_MIB as usize, bs_u, 0x11);
    p1_esp[3 * bs_u..4 * bs_u].fill(0);

    // 2 MiB (2 L1 groups of 16 * 64 KiB blocks) so checkpoint/resume tests can span group 0 & group 1.
    let mut p2_msr = make_block_image((2 * ONE_MIB) as usize, bs_u, 0x22);
    p2_msr[5 * bs_u..6 * bs_u].fill(0);

    let mut p3_os = make_block_image((2 * ONE_MIB) as usize, bs_u, 0x33);
    p3_os[2 * bs_u..4 * bs_u].fill(0);

    let mut p4_winre = make_block_image(ONE_MIB as usize, bs_u, 0x44);
    p4_winre[bs_u..2 * bs_u].fill(0);

    let layout = DiskLayout {
        version: DISK_LAYOUT_VERSION,
        style: PartitionStyle::Gpt,
        disk_size_bytes: 16 * ONE_MIB,
        logical_sector_size: 512,
        physical_sector_size: 4096,
        disk_guid: Some([0x71; 16]),
        mbr_signature: None,
        mbr_boot_code_hex: None,
        was_dynamic_system_disk: false,
        partitions: vec![
            PartitionRecord {
                part_name: "p1_esp".into(),
                partition_number: 1,
                role: PartitionRole::Esp,
                start_offset: ONE_MIB,
                length_bytes: p1_esp.len() as u64,
                filesystem: Some("FAT32".into()),
                gpt_type_guid: Some(GPT_TYPE_ESP),
                gpt_part_guid: Some([0x81; 16]),
                gpt_attributes: 0,
                gpt_name: "EFI system partition".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            },
            PartitionRecord {
                part_name: "p2_msr".into(),
                partition_number: 2,
                role: PartitionRole::Msr,
                start_offset: 2 * ONE_MIB,
                length_bytes: p2_msr.len() as u64,
                filesystem: None,
                gpt_type_guid: Some(GPT_TYPE_MSR),
                gpt_part_guid: Some([0x82; 16]),
                gpt_attributes: 0x8000_0000_0000_0000,
                gpt_name: "Microsoft reserved partition".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            },
            PartitionRecord {
                part_name: "p3_os".into(),
                partition_number: 3,
                role: PartitionRole::WindowsOs,
                start_offset: 4 * ONE_MIB,
                length_bytes: p3_os.len() as u64,
                filesystem: Some("NTFS".into()),
                gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                gpt_part_guid: Some([0x83; 16]),
                gpt_attributes: 0,
                gpt_name: "Basic data partition".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            },
            PartitionRecord {
                part_name: "p4_winre".into(),
                partition_number: 4,
                role: PartitionRole::WinRe,
                start_offset: 6 * ONE_MIB,
                length_bytes: p4_winre.len() as u64,
                filesystem: Some("NTFS".into()),
                gpt_type_guid: Some(GPT_TYPE_WINRE),
                gpt_part_guid: Some([0x84; 16]),
                gpt_attributes: 0x8000_0000_0000_0001,
                gpt_name: "WinRE".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            },
        ],
    };
    (layout, p1_esp, p2_msr, p3_os, p4_winre)
}

fn push_partition_full(s: &mut strata_proto::Session, part_name: &str, data: &[u8], bs: u32) -> anyhow::Result<bool> {
    use strata_blockio::hash::{HASH_ZERO, block_count, canonical_hash};
    use strata_proto::msg::{BlockGeometry, Msg};

    let geom = BlockGeometry { size_bytes: data.len() as u64, block_size: bs };
    let in_progress = match s.call(&Msg::SelectPartition { part: part_name.into(), geometry: geom })? {
        Msg::PartitionReady { in_progress } => in_progress,
        other => bail!("expected PartitionReady for {part_name}, got {other:?}"),
    };
    let bs_u = bs as usize;
    let n = block_count(data.len() as u64, bs) as usize;
    for i in 0..n {
        let start = i * bs_u;
        let end = (start + bs_u).min(data.len());
        let slice = &data[start..end];
        let h = canonical_hash(slice);
        if h == HASH_ZERO {
            s.writer.send(&Msg::Discard { offset: start as u64, len: slice.len() as u64 })?;
        } else {
            s.writer.send(&Msg::Extent { offset: start as u64, data: slice.to_vec(), hashes: vec![h] })?;
        }
    }
    s.writer.flush()?;
    Ok(in_progress)
}

fn push_disk_generation(
    s: &mut strata_proto::Session,
    source: &str,
    layout: &strata_disk::DiskLayout,
    parts: &[(&str, &[u8])],
    bs: u32,
) -> anyhow::Result<String> {
    use strata_proto::msg::{CommitMeta, Msg, SourceKind};

    let server_gen = match s.call(&Msg::BeginBackup {
        source: source.into(),
        kind: SourceKind::Disk,
        raw: false,
        geometry: None,
        base_gen: None,
    })? {
        Msg::Ready { server_gen, .. } => server_gen,
        other => bail!("expected Ready for disk backup, got {other:?}"),
    };
    ensure!(matches!(s.call(&Msg::PutDiskLayout { layout: layout.to_json_bytes()? })?, Msg::DiskLayoutAck));
    for &(name, bytes) in parts {
        push_partition_full(s, name, bytes, bs)?;
    }
    match s.call(&Msg::Commit { generation: server_gen + 1, meta: CommitMeta { interval_secs: Some(900) } })? {
        Msg::Committed { snapshot } => Ok(snapshot),
        other => bail!("expected Committed for disk backup, got {other:?}"),
    }
}

fn t_strata_restore_binary_e2e() -> anyhow::Result<()> {
    use std::io::Write as _;

    use strata_disk::gpt::parse_gpt_from_sectors;
    use strata_disk::layout::{ONE_MIB, gpt_backup_reserved_sectors, gpt_first_usable_lba};

    let bin = strata_restore_bin()?;
    let w = World::new()?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let bs = 65_536u32;

    let (layout, p1_esp, p2_msr, p3_os, p4_winre) = make_four_part_disk_fixture(bs);
    let snap = {
        let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
        let snap = push_disk_generation(
            &mut s,
            "sysdisk",
            &layout,
            &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os), ("p4_winre", &p4_winre)],
            bs,
        )?;
        let _ = s.close();
        snap
    };

    let rec_cfg = w.path("recovery.json");
    std::fs::write(
        &rec_cfg,
        serde_json::to_vec_pretty(&serde_json::json!({
            "server": format!("127.0.0.1:{}", w.port),
            "serverPubkey": w.server_pubkey.encode(),
            "client": "nas"
        }))?,
    )?;
    let token = admin::issue_restore_token(&w.path("admin.sock"), "nas", 300)?;
    let rec_key = w.path("nas-recovery.key");

    // 1. Both auth modes work: ephemeral RestoreToken and offline recoveryPublicKeys.
    let out = Command::new(&bin)
        .args(["--config", rec_cfg.to_str().unwrap(), "--restore-token", &token, "sources"])
        .output()?;
    ensure!(out.status.success(), "strata-restore sources failed: {}", String::from_utf8_lossy(&out.stderr));
    let src_stdout = String::from_utf8_lossy(&out.stdout);
    ensure!(src_stdout.contains("sysdisk") && src_stdout.contains("Disk"), "sources: {src_stdout}");

    let out = Command::new(&bin)
        .args(["--config", rec_cfg.to_str().unwrap(), "--key-file", rec_key.to_str().unwrap(), "snapshots", "sysdisk"])
        .output()?;
    ensure!(out.status.success(), "strata-restore snapshots failed: {}", String::from_utf8_lossy(&out.stderr));
    ensure!(String::from_utf8_lossy(&out.stdout).contains(&snap), "missing snapshot {snap}");

    // Missing --yes must refuse destructive disk restore cleanly.
    let larger_img = w.path("larger-restored.img");
    let larger_size = 24 * ONE_MIB;
    {
        let f = std::fs::File::create(&larger_img)?;
        f.set_len(larger_size)?;
    }
    let no_yes = Command::new(&bin)
        .args([
            "--config",
            rec_cfg.to_str().unwrap(),
            "--restore-token",
            &token,
            "disk",
            "sysdisk",
            "latest",
            "--target",
            larger_img.to_str().unwrap(),
        ])
        .output()?;
    ensure!(!no_yes.status.success(), "disk restore without --yes must fail");

    // 2. Full restore onto larger 24 MiB image via `--restore-token -` (stdin) + `--verify --yes`.
    let mut child = Command::new(&bin)
        .args([
            "--config",
            rec_cfg.to_str().unwrap(),
            "disk",
            "sysdisk",
            "latest",
            "--target",
            larger_img.to_str().unwrap(),
            "--restore-token",
            "-",
            "--verify",
            "--yes",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(format!("{}\n", token.as_str()).as_bytes())?;
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success(),
        "strata-restore disk full failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    ensure!(String::from_utf8_lossy(&out.stdout).contains("Verified:"), "missing verify summary");

    // Validate primary + backup GPT CRC32s at the larger 24 MiB size, fresh GUIDs, and exact partition bytes.
    let disk_bytes = std::fs::read(&larger_img)?;
    ensure!(disk_bytes.len() as u64 == larger_size);
    let pri_len = (gpt_first_usable_lba(512) * 512) as usize;
    let bkp_len = (gpt_backup_reserved_sectors(512) * 512) as usize;
    let parsed =
        parse_gpt_from_sectors(512, larger_size, &disk_bytes[..pri_len], &disk_bytes[disk_bytes.len() - bkp_len..])?;
    ensure!(parsed.disk_size_bytes == larger_size);
    ensure!(parsed.disk_guid != layout.disk_guid, "Full restore must assign a fresh Disk GUID");
    ensure!(parsed.partitions.len() == 4);
    for (got, orig) in parsed.partitions.iter().zip(&layout.partitions) {
        ensure!(got.gpt_part_guid != orig.gpt_part_guid, "partition {} kept old GUID", orig.part_name);
        ensure!(got.start_offset == orig.start_offset && got.length_bytes == orig.length_bytes);
    }
    let check_part_bytes = |bytes: &[u8]| -> anyhow::Result<()> {
        ensure!(&bytes[ONE_MIB as usize..ONE_MIB as usize + p1_esp.len()] == p1_esp.as_slice(), "p1_esp mismatch");
        ensure!(
            &bytes[(2 * ONE_MIB) as usize..(2 * ONE_MIB) as usize + p2_msr.len()] == p2_msr.as_slice(),
            "p2_msr mismatch"
        );
        ensure!(
            &bytes[(4 * ONE_MIB) as usize..(4 * ONE_MIB) as usize + p3_os.len()] == p3_os.as_slice(),
            "p3_os mismatch"
        );
        ensure!(
            &bytes[(6 * ONE_MIB) as usize..(6 * ONE_MIB) as usize + p4_winre.len()] == p4_winre.as_slice(),
            "p4_winre mismatch"
        );
        Ok(())
    };
    check_part_bytes(&disk_bytes)?;

    // 3. Mutate both non-zero and hole blocks in restored image, then run Delta rollback with offline recovery key.
    {
        use std::io::{Seek, SeekFrom};
        let mut f = std::fs::OpenOptions::new().write(true).open(&larger_img)?;
        f.seek(SeekFrom::Start(4 * ONE_MIB))?;
        f.write_all(&vec![0xEE; bs as usize])?;
        f.seek(SeekFrom::Start(4 * ONE_MIB + 2 * u64::from(bs)))?;
        f.write_all(&vec![0xDD; bs as usize])?;
        f.seek(SeekFrom::Start(ONE_MIB + u64::from(bs)))?;
        f.write_all(&vec![0xCC; bs as usize])?;
    }
    let delta_out = Command::new(&bin)
        .args([
            "--config",
            rec_cfg.to_str().unwrap(),
            "--key-file",
            rec_key.to_str().unwrap(),
            "disk",
            "sysdisk",
            &snap,
            "--target",
            larger_img.to_str().unwrap(),
            "--delta",
            "--verify",
            "--yes",
        ])
        .output()?;
    let delta_stdout = String::from_utf8_lossy(&delta_out.stdout);
    ensure!(
        delta_out.status.success(),
        "strata-restore disk delta failed:\nstdout={delta_stdout}\nstderr={}",
        String::from_utf8_lossy(&delta_out.stderr)
    );
    ensure!(
        delta_stdout.contains("1 blocks written, 2 discarded, 93 unchanged"),
        "expected delta block-transfer savings in stdout:\n{delta_stdout}"
    );
    let after_delta = std::fs::read(&larger_img)?;
    check_part_bytes(&after_delta)?;
    let parsed_delta =
        parse_gpt_from_sectors(512, larger_size, &after_delta[..pri_len], &after_delta[after_delta.len() - bkp_len..])?;
    ensure!(parsed_delta.disk_guid == parsed.disk_guid, "Delta rollback must preserve existing Disk GUID");

    // 4. Single-partition extraction (`volume --partition p3_os`) and refusal without `--partition`.
    let part_out = w.path("extracted-p3-os.img");
    let no_part = Command::new(&bin)
        .args([
            "--config",
            rec_cfg.to_str().unwrap(),
            "--restore-token",
            &token,
            "volume",
            "sysdisk",
            "latest",
            "--to",
            part_out.to_str().unwrap(),
            "--yes",
        ])
        .output()?;
    ensure!(!no_part.status.success(), "volume restore of Disk source without --partition must fail");

    let vol_out = Command::new(&bin)
        .args([
            "--config",
            rec_cfg.to_str().unwrap(),
            "--restore-token",
            &token,
            "volume",
            "sysdisk",
            "latest",
            "--partition",
            "p3_os",
            "--to",
            part_out.to_str().unwrap(),
            "--verify",
            "--yes",
        ])
        .output()?;
    ensure!(
        vol_out.status.success(),
        "strata-restore volume --partition failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&vol_out.stdout),
        String::from_utf8_lossy(&vol_out.stderr)
    );
    ensure!(std::fs::read(&part_out)? == p3_os, "extracted p3_os bytes mismatch");

    w.reap_netds();
    Ok(())
}

fn t_disk_crash_resume_partition_removal_retention_and_forget() -> anyhow::Result<()> {
    use std::io::{Seek, SeekFrom, Write as _};

    use strata_blockio::hash::{GROUP_BLOCKS, HASH_ZERO, block_count, canonical_hash, group_hash};
    use strata_proto::msg::{BlockGeometry, CommitMeta, Msg, SourceKind};

    let bin = strata_restore_bin()?;
    let mut w = World::with(|c| {
        c["clients"]["nas"]["keep"] = serde_json::json!(2);
        c["clients"]["nas"]["dailies"] = serde_json::json!(0);
    })?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let bs = 65_536u32;
    let bs_u = bs as usize;

    let (layout_g1, mut p1_esp, mut p2_msr, mut p3_os, p4_winre) = make_four_part_disk_fixture(bs);

    // Gen 1: 4 partitions (p1..p4).
    let g1 = {
        let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
        let snap = push_disk_generation(
            &mut s,
            "sysdisk",
            &layout_g1,
            &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os), ("p4_winre", &p4_winre)],
            bs,
        )?;
        let _ = s.close();
        snap
    };
    ensure!(g1.ends_with("-g1"), "{g1}");

    // Gen 2: mutate p3_os and remove p4_winre from layout.
    let mut layout_g2 = layout_g1.clone();
    layout_g2.partitions.retain(|p| p.part_name != "p4_winre");
    p3_os[0..bs_u].fill(0xA5);
    let g2 = {
        let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
        let snap = push_disk_generation(
            &mut s,
            "sysdisk",
            &layout_g2,
            &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os)],
            bs,
        )?;
        let _ = s.close();
        snap
    };
    ensure!(g2.ends_with("-g2"), "{g2}");
    // With keep=2, g1 still exists so removed partition p4_winre must remain intact with only g1.
    ensure!(w.server.exists("tank/strata/nas/blk/sysdisk/p4_winre")?);
    let p4_snaps: Vec<String> =
        w.server.snapshots("tank/strata/nas/blk/sysdisk/p4_winre", &[])?.into_iter().map(|s| s.name).collect();
    ensure!(p4_snaps == vec![g1.clone()], "p4_winre should still hold g1: {p4_snaps:?}");

    // Gen 3 crash mid-upload: finish p1_esp, checkpoint group 0 of p2_msr, then hard-crash server.
    p1_esp[0..bs_u].fill(0xB1);
    p2_msr[0..bs_u].fill(0xC2);
    p2_msr[(GROUP_BLOCKS as usize) * bs_u..(GROUP_BLOCKS as usize + 1) * bs_u].fill(0xC9);
    p3_os[bs_u..2 * bs_u].fill(0xD3);

    {
        let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
        ensure!(matches!(
            s.call(&Msg::BeginBackup {
                source: "sysdisk".into(),
                kind: SourceKind::Disk,
                raw: false,
                geometry: None,
                base_gen: None,
            })?,
            Msg::Ready { server_gen: 2, in_progress: false, .. }
        ));
        ensure!(matches!(s.call(&Msg::PutDiskLayout { layout: layout_g2.to_json_bytes()? })?, Msg::DiskLayoutAck));

        // Finish p1_esp completely (Selecting p2_msr finalizes p1_esp and takes @ckpt-1 on p1_esp).
        ensure!(!push_partition_full(&mut s, "p1_esp", &p1_esp, bs)?);

        // Select p2_msr, upload group 0 only, and checkpoint.
        let p2_geom = BlockGeometry { size_bytes: p2_msr.len() as u64, block_size: bs };
        ensure!(matches!(
            s.call(&Msg::SelectPartition { part: "p2_msr".into(), geometry: p2_geom })?,
            Msg::PartitionReady { in_progress: false }
        ));
        for i in 0..(GROUP_BLOCKS as usize) {
            let start = i * bs_u;
            let slice = &p2_msr[start..start + bs_u];
            let h = canonical_hash(slice);
            if h == HASH_ZERO {
                s.writer.send(&Msg::Discard { offset: start as u64, len: bs as u64 })?;
            } else {
                s.writer.send(&Msg::Extent { offset: start as u64, data: slice.to_vec(), hashes: vec![h] })?;
            }
        }
        ensure!(matches!(s.call_raw(&Msg::Checkpoint { seq: 1 })?, Msg::CheckpointAck { seq: 1 }));

        w.power_cut();
        drop(s);
    }

    ensure!(
        w.server.get_prop("tank/strata/nas/blk/sysdisk", "strata:in_progress")?.is_some(),
        "crash mid-disk-backup must leave strata:in_progress set"
    );

    // Inject BOTH stale hashes.l1 (snapshotted as @ckpt-2 so it survives rollback and proves
    // rebuild_l1_from_l0() runs) AND uncheckpointed block-0 data corruption after @ckpt-2 (proving
    // rollback restores checkpointed data while group 0 is skipped on resume).
    let p2_dir = w.server.dataset_dir("tank/strata/nas/blk/sysdisk/p2_msr").context("missing p2_msr dir")?;
    {
        let mut l1 = std::fs::OpenOptions::new().write(true).open(p2_dir.join("hashes.l1"))?;
        l1.seek(SeekFrom::Start(64))?;
        l1.write_all(&[0u8; 16])?;
    }
    w.server.snapshot(&["tank/strata/nas/blk/sysdisk/p2_msr@ckpt-2".into()], &[])?;
    {
        let mut dat = std::fs::OpenOptions::new().write(true).open(p2_dir.join("data"))?;
        dat.seek(SeekFrom::Start(0))?;
        dat.write_all(&vec![0x5E; bs_u])?;
    }

    // Switch retention to keep=1, dailies=0 before restarting zfsd so Gen 3 commit prunes g1 + g2 + p4_winre.
    w.server_cfg["clients"]["nas"]["keep"] = serde_json::json!(1);
    w.server_cfg["clients"]["nas"]["dailies"] = serde_json::json!(0);
    w.write_server_cfg()?;
    w.start_zfsd()?;

    // Reconnect and resume Gen 3: verify rollback, L1 rebuild, checkpoint reuse, and atomic commit.
    let g3 = {
        let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
        let (server_gen, in_progress) = match s.call(&Msg::BeginBackup {
            source: "sysdisk".into(),
            kind: SourceKind::Disk,
            raw: false,
            geometry: None,
            base_gen: None,
        })? {
            Msg::Ready { server_gen, in_progress, .. } => (server_gen, in_progress),
            other => bail!("expected Ready on disk crash-resume, got {other:?}"),
        };
        ensure!(server_gen == 2 && in_progress, "expected server_gen=2, in_progress=true");
        ensure!(matches!(s.call(&Msg::PutDiskLayout { layout: layout_g2.to_json_bytes()? })?, Msg::DiskLayoutAck));

        // p1_esp was already finalized before crash: PartitionReady must report in_progress=true and L1 must match.
        let p1_geom = BlockGeometry { size_bytes: p1_esp.len() as u64, block_size: bs };
        ensure!(matches!(
            s.call(&Msg::SelectPartition { part: "p1_esp".into(), geometry: p1_geom })?,
            Msg::PartitionReady { in_progress: true }
        ));
        let p1_l0: Vec<[u8; 16]> = p1_esp.chunks(bs_u).map(canonical_hash).collect();
        let p1_want_l1 = group_hash(&p1_l0);
        match s.call(&Msg::HashRange { source: None, snapshot: None, level: 1, start_index: 0, count: 1 })? {
            Msg::HashRangeReply { hashes } => ensure!(hashes == vec![p1_want_l1], "p1_esp checkpointed L1 mismatch"),
            other => bail!("unexpected HashRange reply for p1_esp: {other:?}"),
        }

        // p2_msr: PartitionReady must report in_progress=true, rebuilt group-0 L1 must match (so we skip
        // group 0 — proving rollback repaired corrupted block 0!), and we upload only group 1.
        let p2_geom = BlockGeometry { size_bytes: p2_msr.len() as u64, block_size: bs };
        ensure!(matches!(
            s.call(&Msg::SelectPartition { part: "p2_msr".into(), geometry: p2_geom })?,
            Msg::PartitionReady { in_progress: true }
        ));
        let p2_g0_l0: Vec<[u8; 16]> = p2_msr[..GROUP_BLOCKS as usize * bs_u].chunks(bs_u).map(canonical_hash).collect();
        let p2_g0_l1 = group_hash(&p2_g0_l0);
        let p2_g1_l0: Vec<[u8; 16]> = p2_msr[GROUP_BLOCKS as usize * bs_u..].chunks(bs_u).map(canonical_hash).collect();
        let p2_g1_l1 = group_hash(&p2_g1_l0);
        match s.call(&Msg::HashRange { source: None, snapshot: None, level: 1, start_index: 0, count: 2 })? {
            Msg::HashRangeReply { hashes } => {
                ensure!(hashes.len() == 2, "expected 2 L1 hashes for p2_msr, got {}", hashes.len());
                ensure!(hashes[0] == p2_g0_l1, "p2_msr group 0 L1 was not rebuilt from L0 after crash");
                ensure!(hashes[1] != p2_g1_l1, "p2_msr group 1 should differ from pre-mutation baseline");
            }
            other => bail!("unexpected HashRange reply for p2_msr: {other:?}"),
        }
        let n_p2 = block_count(p2_msr.len() as u64, bs) as usize;
        for i in (GROUP_BLOCKS as usize)..n_p2 {
            let start = i * bs_u;
            let slice = &p2_msr[start..start + bs_u];
            let h = canonical_hash(slice);
            if h == HASH_ZERO {
                s.writer.send(&Msg::Discard { offset: start as u64, len: bs as u64 })?;
            } else {
                s.writer.send(&Msg::Extent { offset: start as u64, data: slice.to_vec(), hashes: vec![h] })?;
            }
        }
        s.writer.flush()?;

        // p3_os was untouched during crashed run: upload updated p3_os and commit Gen 3.
        ensure!(!push_partition_full(&mut s, "p3_os", &p3_os, bs)?);
        let snap = match s.call(&Msg::Commit { generation: 3, meta: CommitMeta { interval_secs: Some(900) } })? {
            Msg::Committed { snapshot } => snapshot,
            other => bail!("expected Committed for Gen 3, got {other:?}"),
        };
        let _ = s.close();
        snap
    };
    ensure!(g3.ends_with("-g3"), "{g3}");

    // Verify atomic multi-dataset retention prune (keep=1, dailies=0) and 0-snapshot removed-partition cleanup.
    ensure!(w.server.get_prop("tank/strata/nas/blk/sysdisk", "strata:in_progress")?.is_none());
    for ds in [
        "tank/strata/nas/blk/sysdisk",
        "tank/strata/nas/blk/sysdisk/p1_esp",
        "tank/strata/nas/blk/sysdisk/p2_msr",
        "tank/strata/nas/blk/sysdisk/p3_os",
    ] {
        let snaps: Vec<String> = w.server.snapshots(ds, &[])?.into_iter().map(|s| s.name).collect();
        ensure!(snaps == vec![g3.clone()], "{ds} expected only [{g3}], got {snaps:?}");
        ensure!(w.server.holds(&format!("{ds}@{g3}"))? == vec!["strata-base".to_string()], "missing base hold on {ds}");
    }
    ensure!(
        !w.server.exists("tank/strata/nas/blk/sysdisk/p4_winre")?,
        "0-snapshot removed partition p4_winre was not cleaned up during retention prune"
    );

    // Restore g3 via real strata-restore binary with --verify to confirm p2_msr rollback + rebuild integrity.
    let token = admin::issue_restore_token(&w.path("admin.sock"), "nas", 300)?;
    let restored_g3 = w.path("resumed-g3.img");
    let out = Command::new(&bin)
        .args([
            "--server",
            &format!("127.0.0.1:{}", w.port),
            "--server-pubkey",
            &w.server_pubkey.encode(),
            "--client",
            "nas",
            "--restore-token",
            &token,
            "disk",
            "sysdisk",
            "latest",
            "--target",
            restored_g3.to_str().unwrap(),
            "--verify",
            "--yes",
        ])
        .output()?;
    ensure!(
        out.status.success(),
        "strata-restore g3 failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let g3_bytes = std::fs::read(&restored_g3)?;
    let one_mib = strata_disk::layout::ONE_MIB as usize;
    ensure!(&g3_bytes[one_mib..one_mib + p1_esp.len()] == p1_esp.as_slice(), "g3 p1_esp mismatch");
    ensure!(&g3_bytes[2 * one_mib..2 * one_mib + p2_msr.len()] == p2_msr.as_slice(), "g3 p2_msr rollback mismatch");
    ensure!(&g3_bytes[4 * one_mib..4 * one_mib + p3_os.len()] == p3_os.as_slice(), "g3 p3_os mismatch");

    // `strata-server forget` cleanly destroys parent + all child partition datasets.
    let scfg = ServerConfig::load(&w.path("server.json"))?;
    admin::forget(&scfg, &w.server, "nas/sysdisk", true)?;
    for ds in [
        "tank/strata/nas/blk/sysdisk",
        "tank/strata/nas/blk/sysdisk/p1_esp",
        "tank/strata/nas/blk/sysdisk/p2_msr",
        "tank/strata/nas/blk/sysdisk/p3_os",
    ] {
        ensure!(!w.server.exists(ds)?, "forget left dataset {ds} behind");
    }

    w.reap_netds();
    Ok(())
}

fn strata_cli_bin() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let name = format!("strata-cli{}", std::env::consts::EXE_SUFFIX);
    exe.ancestors().skip(1).take(6).map(|a| a.join(&name)).find(|cand| cand.is_file())
}

fn t_vhdx_browse_block_and_disk_full_and_delta() -> anyhow::Result<()> {
    use strata_blockio::resync::ResyncSource;
    use strata_disk::layout::{ONE_MIB, PartitionStyle};
    use strata_disk::vhdx::VhdxFile;
    use strata_proto::crypto::{RestoreToken, Role};
    use strata_proto::msg::BlockGeometry;
    use strata_proto::session::Compression;
    use strata_svc::backup::{ClientAuth, NetSession, run_block_backup};
    use strata_svc::daemon::MemoryPipeEnd;
    use strata_svc::net_child::run_net_child;
    use strata_svc::restore::materialize_browse_vhdx;

    struct SliceSrc<'a>(&'a [u8]);
    impl ResyncSource for SliceSrc<'_> {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            let off = offset as usize;
            buf.copy_from_slice(&self.0[off..off + buf.len()]);
            Ok(())
        }
    }

    fn with_svc_session<T>(
        w: &World,
        auth: &ClientAuth,
        f: impl FnOnce(&mut NetSession<MemoryPipeEnd, MemoryPipeEnd>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
        let (p_data, mut c_data) = MemoryPipeEnd::pair(1024 * 1024);
        let worker = std::thread::spawn(move || run_net_child(&mut c_ctl, &mut c_data));
        let res = (|| {
            let mut sess = NetSession::connect(
                p_ctl,
                p_data,
                &format!("127.0.0.1:{}", w.port),
                w.server_pubkey,
                "nas",
                Compression::Fast,
                auth,
            )?;
            sess.set_busy_retry_scale(0.01);
            f(&mut sess)
        })();
        match worker.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => bail!("net_child exited with error: {e:#}"),
            Err(_) => bail!("net_child panicked"),
        }
        res
    }

    let w = World::new()?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let bs = 65_536u32;
    let bs_u = bs as usize;

    // 1. Seed a Block volume source with two generations (gen 1 + gen 2 with 1 write + 1 zeroed block).
    let vol_size = 3 * ONE_MIB as usize;
    let mut vol_g1 = vec![0u8; vol_size];
    vol_g1[0..bs_u].fill(0x11);
    vol_g1[ONE_MIB as usize..ONE_MIB as usize + bs_u].fill(0x22);
    vol_g1[ONE_MIB as usize + bs_u..ONE_MIB as usize + 2 * bs_u].fill(0x33);
    vol_g1[vol_size - 512..].fill(0x99);

    let mut vol_g2 = vol_g1.clone();
    vol_g2[ONE_MIB as usize..ONE_MIB as usize + bs_u].fill(0);
    vol_g2[2 * ONE_MIB as usize..2 * ONE_MIB as usize + bs_u].fill(0x55);

    let (vol_s1, vol_s2) = with_svc_session(&w, &ClientAuth::Seed(rw_seed.clone()), |sess| {
        let geom = BlockGeometry { size_bytes: vol_size as u64, block_size: bs };
        let o1 = run_block_backup(sess, "winvol", geom, Some(900), &mut SliceSrc(&vol_g1), 1024 * 1024)?;
        let o2 = run_block_backup(sess, "winvol", geom, Some(900), &mut SliceSrc(&vol_g2), 1024 * 1024)?;
        Ok((o1.snapshot, o2.snapshot))
    })?;

    // 2. Seed a whole-disk source with two generations (gen 2 mutates one block of p3_os).
    let (layout, p1_esp, p2_msr, mut p3_os, p4_winre) = make_four_part_disk_fixture(bs);
    let p3_os_g1 = p3_os.clone();
    let disk_s1 = {
        let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
        let snap = push_disk_generation(
            &mut s,
            "sysdisk",
            &layout,
            &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os_g1), ("p4_winre", &p4_winre)],
            bs,
        )?;
        let _ = s.close();
        snap
    };
    p3_os[bs_u..2 * bs_u].fill(0xC7);
    let disk_s2 = {
        let (mut s, _) = connect_block_session(&w, "nas", &rw_seed)?;
        let snap = push_disk_generation(
            &mut s,
            "sysdisk",
            &layout,
            &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os), ("p4_winre", &p4_winre)],
            bs,
        )?;
        let _ = s.close();
        snap
    };

    // Use a Role::RestoreOnly ephemeral token for all VHDX browse operations.
    let token_str = admin::issue_restore_token(&w.path("admin.sock"), "nas", 300)?;
    let ro_auth = ClientAuth::RestoreToken(RestoreToken::parse_cli_arg(&token_str).map_err(anyhow::Error::msg)?);
    let cancel = Arc::new(AtomicBool::new(false));

    // 3. Block source full (g1) -> --delta --verify with omitted snapshot (resolves g2), plus 4Kn override.
    let vol_vhdx = w.path("browse-vol.vhdx");
    let (g1_disk_guid, g1_seq, g1_data_guid) = with_svc_session(&w, &ro_auth, |sess| {
        ensure!(sess.role() == Role::RestoreOnly);
        let r1 = materialize_browse_vhdx(sess, "winvol", Some(&vol_s1), None, None, &vol_vhdx, false, true, &cancel)?;
        ensure!(r1.snapshot == vol_s1 && r1.verified);

        let mut vf = VhdxFile::open_existing(&vol_vhdx)?;
        let gpt = vf.read_partition_layout()?;
        ensure!(gpt.style == PartitionStyle::Gpt && gpt.partitions.len() == 1);
        ensure!(gpt.partitions[0].start_offset == ONE_MIB && gpt.partitions[0].length_bytes == vol_size as u64);
        let mut got = vec![0u8; vol_size];
        vf.read_at(ONE_MIB, &mut got)?;
        ensure!(got == vol_g1, "block VHDX g1 payload mismatch");
        Ok((gpt.disk_guid, vf.sequence_number(), vf.data_write_guid()))
    })?;

    with_svc_session(&w, &ro_auth, |sess| {
        let r2 = materialize_browse_vhdx(sess, "winvol", None, None, None, &vol_vhdx, true, true, &cancel)?;
        ensure!(r2.snapshot == vol_s2 && r2.verified);
        ensure!(r2.restore_stats.blocks_written == 1 && r2.restore_stats.blocks_discarded == 1);
        ensure!(r2.restore_stats.blocks_unchanged > 0);

        let mut vf = VhdxFile::open_existing(&vol_vhdx)?;
        ensure!(vf.sequence_number() > g1_seq && vf.data_write_guid() != g1_data_guid);
        let gpt = vf.read_partition_layout()?;
        ensure!(gpt.disk_guid != g1_disk_guid, "delta refresh must rotate synthetic Disk GUID");
        let mut got = vec![0u8; vol_size];
        vf.read_at(ONE_MIB, &mut got)?;
        ensure!(got == vol_g2, "block VHDX g2 delta payload mismatch");

        let vol_4k = w.path("browse-vol-4k.vhdx");
        materialize_browse_vhdx(sess, "winvol", Some(&vol_s2), None, Some(4096), &vol_4k, false, false, &cancel)?;
        let vf4 = VhdxFile::open_existing(&vol_4k)?;
        ensure!(vf4.logical_sector_size() == 4096);
        Ok(())
    })?;

    // 4. Whole-disk source full (g1) -> --delta --verify (latest = g2) + --partition extraction.
    let disk_vhdx = w.path("browse-disk.vhdx");
    with_svc_session(&w, &ro_auth, |sess| {
        ensure!(
            materialize_browse_vhdx(
                sess,
                "sysdisk",
                Some(&disk_s1),
                None,
                Some(4096),
                &disk_vhdx,
                false,
                false,
                &cancel
            )
            .is_err(),
            "mismatched --sector-size on Disk source must be rejected"
        );
        let r1 =
            materialize_browse_vhdx(sess, "sysdisk", Some(&disk_s1), None, None, &disk_vhdx, false, true, &cancel)?;
        ensure!(r1.snapshot == disk_s1 && r1.verified);

        let mut vf = VhdxFile::open_existing(&disk_vhdx)?;
        let gpt = vf.read_partition_layout()?;
        ensure!(gpt.disk_guid != layout.disk_guid, "whole-disk browse VHDX must use fresh Disk GUID");
        ensure!(gpt.partitions.len() == 4);
        let mut got_p3 = vec![0u8; p3_os_g1.len()];
        vf.read_at(4 * ONE_MIB, &mut got_p3)?;
        ensure!(got_p3 == p3_os_g1, "whole-disk VHDX g1 p3_os mismatch");
        Ok(())
    })?;

    with_svc_session(&w, &ro_auth, |sess| {
        let r2 = materialize_browse_vhdx(sess, "sysdisk", Some("latest"), None, None, &disk_vhdx, true, true, &cancel)?;
        ensure!(r2.snapshot == disk_s2 && r2.verified);
        ensure!(r2.restore_stats.blocks_written == 1 && r2.restore_stats.blocks_unchanged > 0);

        let mut vf = VhdxFile::open_existing(&disk_vhdx)?;
        let mut got_p1 = vec![0u8; p1_esp.len()];
        let mut got_p3 = vec![0u8; p3_os.len()];
        vf.read_at(ONE_MIB, &mut got_p1)?;
        vf.read_at(4 * ONE_MIB, &mut got_p3)?;
        ensure!(got_p1 == p1_esp, "whole-disk VHDX g2 p1_esp mismatch");
        ensure!(got_p3 == p3_os, "whole-disk VHDX g2 delta p3_os mismatch");

        let part_vhdx = w.path("browse-part.vhdx");
        let rp = materialize_browse_vhdx(
            sess,
            "sysdisk",
            Some("latest"),
            Some("p3_os"),
            None,
            &part_vhdx,
            false,
            true,
            &cancel,
        )?;
        ensure!(rp.snapshot == disk_s2 && rp.partition.as_deref() == Some("p3_os") && rp.verified);
        let mut pvf = VhdxFile::open_existing(&part_vhdx)?;
        let pgpt = pvf.read_partition_layout()?;
        ensure!(pgpt.partitions.len() == 1 && pgpt.partitions[0].start_offset == ONE_MIB);
        let mut got_part = vec![0u8; p3_os.len()];
        pvf.read_at(ONE_MIB, &mut got_part)?;
        ensure!(got_part == p3_os, "partition browse VHDX payload mismatch");
        Ok(())
    })?;

    // 5. Exercise the real `strata-cli browse --no-mount --out ...` binary when built in target dir.
    if let Some(cli_bin) = strata_cli_bin() {
        let cli_vhdx = w.path("cli-browse.vhdx");
        let out = Command::new(&cli_bin)
            .args([
                "browse",
                "winvol",
                "--out",
                cli_vhdx.to_str().unwrap(),
                "--no-mount",
                "--verify",
                "--server",
                &format!("127.0.0.1:{}", w.port),
                "--server-pubkey",
                &w.server_pubkey.encode(),
                "--client",
                "nas",
                "--restore-token",
                &token_str,
            ])
            .output()?;
        ensure!(
            out.status.success(),
            "strata-cli browse --no-mount failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let mut vf = VhdxFile::open_existing(&cli_vhdx)?;
        let mut got = vec![0u8; vol_size];
        vf.read_at(ONE_MIB, &mut got)?;
        ensure!(got == vol_g2, "strata-cli browse VHDX payload mismatch");
    }

    w.reap_netds();
    Ok(())
}

fn t_svc_file_source_cbt_delta_and_sparse_restore() -> anyhow::Result<()> {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    use strata_blockio::resync::ResyncSource;
    use strata_proto::msg::BlockGeometry;
    use strata_proto::session::Compression;
    use strata_svc::backup::{ClientAuth, NetSession, run_planned_file_backup};
    use strata_svc::bitmap::BlockMask;
    use strata_svc::daemon::MemoryPipeEnd;
    use strata_svc::file_cbt::{RetrievalExtent, intersect_extents_with_dirty_bitmap};
    use strata_svc::net_child::run_net_child;
    use strata_svc::restore::{FileRestoreTarget, run_block_restore};
    use strata_svc::tracker::PersistedCbtState;

    struct CountingFileSrc<'a> {
        image: &'a [u8],
        block_size: u32,
        reads: Arc<Mutex<Vec<u64>>>,
    }

    impl ResyncSource for CountingFileSrc<'_> {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            let bs = u64::from(self.block_size);
            let first = offset / bs;
            let last = (offset + buf.len() as u64 - 1) / bs;
            let mut log = self.reads.lock().unwrap();
            for b in first..=last {
                log.push(b);
            }
            drop(log);
            let off = offset as usize;
            buf.copy_from_slice(&self.image[off..off + buf.len()]);
            Ok(())
        }
    }

    let w = World::new()?;
    let rw_seed = load_seed(&w.path("nas.key"))?;
    let bs = 65_536u32;
    let bs_u = bs as usize;
    let clus = 4_096u64;
    let clus_per_blk = u64::from(bs) / clus; // 16

    let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(64 * 1024);
    let (p_data, mut c_data) = MemoryPipeEnd::pair(1024 * 1024);
    let worker = std::thread::spawn(move || run_net_child(&mut c_ctl, &mut c_data));

    let res = (|| -> anyhow::Result<()> {
        let mut sess = NetSession::connect(
            p_ctl,
            p_data,
            &format!("127.0.0.1:{}", w.port),
            w.server_pubkey,
            "nas",
            Compression::Fast,
            &ClientAuth::Seed(rw_seed),
        )?;
        sess.set_busy_retry_scale(0.01);

        let make_cursor = |server_gen: u64, snap: &str| PersistedCbtState {
            boot_id: [0x77; 16],
            continuity_id: [0xA3; 16],
            server_gen,
            head_snapshot: Some(snap.to_string()),
            next_epoch_id: server_gen + 1,
        };
        let no_cancel = Arc::new(AtomicBool::new(false));
        let verify_restore = |sess: &mut NetSession<MemoryPipeEnd, MemoryPipeEnd>,
                              snap: &str,
                              expected: &[u8],
                              label: &str|
         -> anyhow::Result<strata_svc::restore::BlockRestoreStats> {
            let dst = w.path(&format!("file-cbt-{label}.img"));
            let mut target = FileRestoreTarget::new(&dst, Arc::clone(&no_cancel));
            let st = run_block_restore(sess, "vmfile", snap, &mut target, false, true, false, &no_cancel)?;
            ensure!(std::fs::read(&dst)? == expected, "file restore mismatch for {label}");
            Ok(st)
        };

        // Gen 1 baseline resync: 36 * 64 KiB + 1234 B (37 blocks, 3 L1 groups).
        // Group 0 (blocks 0..16): blocks 0, 1, 2, 3, 4, 8 non-zero; rest sparse zero.
        // Group 1 (blocks 16..32): completely sparse zero (exercises L1 == HASH_ZERO fast skip).
        // Group 2 (blocks 32..37): block 33 + tail block 36 non-zero; rest sparse zero.
        let size1 = 36 * u64::from(bs) + 1_234;
        let mut img = vec![0u8; size1 as usize];
        for (b, fill) in [(0, 0x10), (1, 0x11), (2, 0x12), (3, 0x13), (4, 0x14), (8, 0x18), (33, 0x33)] {
            img[b * bs_u..(b + 1) * bs_u].fill(fill);
        }
        img[36 * bs_u..].fill(0x36);

        let reads1 = Arc::new(Mutex::new(Vec::new()));
        let out1 = run_planned_file_backup(
            &mut sess,
            "vmfile",
            BlockGeometry { size_bytes: size1, block_size: bs },
            Some(900),
            None,
            None,
            256 * 1024,
            None,
            || Ok(CountingFileSrc { image: &img, block_size: bs, reads: Arc::clone(&reads1) }),
        )?;
        ensure!(!out1.used_cbt && out1.server_gen == 1);
        let cursor1 = make_cursor(out1.server_gen, &out1.snapshot);

        // Gen 2 CBT fast path:
        //   - block 1: mutated non-zero (uploaded)
        //   - block 2: moved to new dirty LCN with identical content (deduped -> 0 uploaded)
        //   - block 8: moved to a CLEAN LCN (ReFS block-clone / moved-run diff -> deduped, 0 uploaded)
        //   - block 3: newly punched sparse hole (lcn: None, clean volume block -> Discard with 0 reads)
        //   - block 4: allocated, overwritten with zeros (Discard after read)
        //   - blocks 16..32: already-sparse group (L1 == HASH_ZERO -> 0 L0 queries, 0 reads, 0 discards)
        img[bs_u..2 * bs_u].fill(0xA1);
        img[3 * bs_u..4 * bs_u].fill(0x00);
        img[4 * bs_u..5 * bs_u].fill(0x00);

        let extents1 = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: clus_per_blk, lcn: Some(10 * clus_per_blk) },
            RetrievalExtent { vcn_start: clus_per_blk, cluster_count: clus_per_blk, lcn: Some(11 * clus_per_blk) },
            RetrievalExtent { vcn_start: 2 * clus_per_blk, cluster_count: clus_per_blk, lcn: Some(12 * clus_per_blk) },
            RetrievalExtent { vcn_start: 3 * clus_per_blk, cluster_count: clus_per_blk, lcn: Some(13 * clus_per_blk) },
            RetrievalExtent { vcn_start: 4 * clus_per_blk, cluster_count: clus_per_blk, lcn: Some(14 * clus_per_blk) },
            RetrievalExtent { vcn_start: 5 * clus_per_blk, cluster_count: 3 * clus_per_blk, lcn: None },
            RetrievalExtent { vcn_start: 8 * clus_per_blk, cluster_count: clus_per_blk, lcn: Some(18 * clus_per_blk) },
            RetrievalExtent { vcn_start: 9 * clus_per_blk, cluster_count: 24 * clus_per_blk, lcn: None },
            RetrievalExtent { vcn_start: 33 * clus_per_blk, cluster_count: clus_per_blk, lcn: Some(33 * clus_per_blk) },
            RetrievalExtent { vcn_start: 34 * clus_per_blk, cluster_count: 2 * clus_per_blk, lcn: None },
            RetrievalExtent { vcn_start: 36 * clus_per_blk, cluster_count: 1, lcn: Some(36 * clus_per_blk) },
        ];
        let extents2 = vec![
            RetrievalExtent { vcn_start: 0, cluster_count: clus_per_blk, lcn: Some(10 * clus_per_blk) },
            RetrievalExtent { vcn_start: clus_per_blk, cluster_count: clus_per_blk, lcn: Some(11 * clus_per_blk) },
            RetrievalExtent { vcn_start: 2 * clus_per_blk, cluster_count: clus_per_blk, lcn: Some(50 * clus_per_blk) },
            RetrievalExtent { vcn_start: 3 * clus_per_blk, cluster_count: clus_per_blk, lcn: None },
            RetrievalExtent { vcn_start: 4 * clus_per_blk, cluster_count: clus_per_blk, lcn: Some(14 * clus_per_blk) },
            RetrievalExtent { vcn_start: 5 * clus_per_blk, cluster_count: 3 * clus_per_blk, lcn: None },
            RetrievalExtent { vcn_start: 8 * clus_per_blk, cluster_count: clus_per_blk, lcn: Some(51 * clus_per_blk) },
            RetrievalExtent { vcn_start: 9 * clus_per_blk, cluster_count: 24 * clus_per_blk, lcn: None },
            RetrievalExtent { vcn_start: 33 * clus_per_blk, cluster_count: clus_per_blk, lcn: Some(33 * clus_per_blk) },
            RetrievalExtent { vcn_start: 34 * clus_per_blk, cluster_count: 2 * clus_per_blk, lcn: None },
            RetrievalExtent { vcn_start: 36 * clus_per_blk, cluster_count: 1, lcn: Some(36 * clus_per_blk) },
        ];
        let mut vol_dirty2 = BlockMask::empty(64);
        for vb in [11, 14, 50] {
            vol_dirty2.set(vb);
        }
        let plan2 =
            intersect_extents_with_dirty_bitmap(size1, size1, bs, clus, &extents2, &extents1, size1, &vol_dirty2);
        ensure!(plan2.candidate_dirty_blocks == vec![1, 2, 4, 8]);
        ensure!(plan2.sparse_blocks.contains(&3) && plan2.sparse_blocks.contains(&16));

        let reads2 = Arc::new(Mutex::new(Vec::new()));
        let out2 = run_planned_file_backup(
            &mut sess,
            "vmfile",
            BlockGeometry { size_bytes: size1, block_size: bs },
            Some(900),
            Some(plan2),
            Some(&cursor1),
            256 * 1024,
            None,
            || Ok(CountingFileSrc { image: &img, block_size: bs, reads: Arc::clone(&reads2) }),
        )?;
        ensure!(
            out2.used_cbt
                && out2.server_gen == 2
                && out2.stats.blocks_sent == 1
                && out2.stats.blocks_discarded == 2
                && out2.stats.groups_matched >= 1,
            "unexpected gen 2 file CBT stats: {out2:?}"
        );
        ensure!(
            *reads2.lock().unwrap() == vec![1, 2, 4, 8],
            "sparse holes must incur zero local disk reads; got {:?}",
            *reads2.lock().unwrap()
        );
        let img2 = img.clone();
        let r2 = verify_restore(&mut sess, &out2.snapshot, &img2, "g2")?;
        ensure!(r2.blocks_discarded >= 20, "expected sparse discards on restore: {r2:?}");
        let cursor2 = make_cursor(out2.server_gen, &out2.snapshot);

        // Gen 3 file growth across partial tail block 36 (36*64K+1234 -> 40*64K+500) on a clean
        // volume bitmap: old partial tail block 36 + newly grown allocated blocks 38 & 40 upload.
        let size3 = 40 * u64::from(bs) + 500;
        img.resize(size3 as usize, 0);
        img[36 * bs_u + 1_234..37 * bs_u].fill(0xB6);
        img[38 * bs_u..39 * bs_u].fill(0xB8);
        img[40 * bs_u..].fill(0xBA);
        let mut extents3 = extents2.clone();
        extents3.pop(); // replace old 1-cluster tail at VCN 36*16 with full block + grown extents
        extents3.push(RetrievalExtent {
            vcn_start: 36 * clus_per_blk,
            cluster_count: clus_per_blk,
            lcn: Some(36 * clus_per_blk),
        });
        extents3.push(RetrievalExtent { vcn_start: 37 * clus_per_blk, cluster_count: clus_per_blk, lcn: None });
        extents3.push(RetrievalExtent {
            vcn_start: 38 * clus_per_blk,
            cluster_count: clus_per_blk,
            lcn: Some(38 * clus_per_blk),
        });
        extents3.push(RetrievalExtent { vcn_start: 39 * clus_per_blk, cluster_count: clus_per_blk, lcn: None });
        extents3.push(RetrievalExtent { vcn_start: 40 * clus_per_blk, cluster_count: 1, lcn: Some(40 * clus_per_blk) });
        let clean_vol = BlockMask::empty(64);
        let plan3 =
            intersect_extents_with_dirty_bitmap(size3, size1, bs, clus, &extents3, &extents2, size3, &clean_vol);
        ensure!(plan3.candidate_dirty_blocks == vec![36, 38, 40]);

        let reads3 = Arc::new(Mutex::new(Vec::new()));
        let out3 = run_planned_file_backup(
            &mut sess,
            "vmfile",
            BlockGeometry { size_bytes: size3, block_size: bs },
            Some(900),
            Some(plan3),
            Some(&cursor2),
            256 * 1024,
            None,
            || Ok(CountingFileSrc { image: &img, block_size: bs, reads: Arc::clone(&reads3) }),
        )?;
        ensure!(
            out3.used_cbt && out3.server_gen == 3 && out3.stats.blocks_sent == 3 && out3.stats.blocks_discarded == 0,
            "unexpected gen 3 growth CBT stats: {out3:?}"
        );
        ensure!(*reads3.lock().unwrap() == vec![36, 38, 40]);
        let img3 = img.clone();
        verify_restore(&mut sess, &out3.snapshot, &img3, "g3-grow")?;
        let cursor3 = make_cursor(out3.server_gen, &out3.snapshot);

        // Gen 4 file shrink (40*64K+500 -> 12*64K+777) mutating only block 0 via CBT fast path.
        let size4 = 12 * u64::from(bs) + 777;
        img.truncate(size4 as usize);
        img[0..bs_u].fill(0xD0);
        let mut vol_dirty4 = BlockMask::empty(64);
        vol_dirty4.set(10); // block 0 lives at LCN 10 * 16
        let plan4 =
            intersect_extents_with_dirty_bitmap(size4, size3, bs, clus, &extents3, &extents3, size4, &vol_dirty4);
        ensure!(plan4.candidate_dirty_blocks == vec![0]);

        let reads4 = Arc::new(Mutex::new(Vec::new()));
        let out4 = run_planned_file_backup(
            &mut sess,
            "vmfile",
            BlockGeometry { size_bytes: size4, block_size: bs },
            Some(900),
            Some(plan4),
            Some(&cursor3),
            256 * 1024,
            None,
            || Ok(CountingFileSrc { image: &img, block_size: bs, reads: Arc::clone(&reads4) }),
        )?;
        ensure!(
            out4.used_cbt && out4.server_gen == 4 && out4.stats.blocks_sent == 1 && out4.stats.blocks_discarded == 0,
            "unexpected gen 4 shrink CBT stats: {out4:?}"
        );
        ensure!(*reads4.lock().unwrap() == vec![0]);
        verify_restore(&mut sess, &out4.snapshot, &img, "g4-shrink")?;
        // Older snapshots remain intact and restorable after subsequent grow + shrink.
        verify_restore(&mut sess, &out3.snapshot, &img3, "g3-after-shrink")?;
        Ok(())
    })();

    match worker.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => bail!("net_child exited with error: {e:#}"),
        Err(_) => bail!("net_child panicked"),
    }
    res?;
    w.reap_netds();
    Ok(())
}

fn parse_worker_fds() -> anyhow::Result<(std::os::fd::RawFd, std::os::fd::RawFd)> {
    let mut tcp = None;
    let mut zfsd = None;
    let mut it = std::env::args().skip(2);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--tcp-fd" => tcp = Some(it.next().context("missing --tcp-fd")?.parse()?),
            "--zfsd-fd" => zfsd = Some(it.next().context("missing --zfsd-fd")?.parse()?),
            other => bail!("unexpected netd-worker arg {other:?}"),
        }
    }
    Ok((tcp.context("missing --tcp-fd")?, zfsd.context("missing --zfsd-fd")?))
}

type TestFn = fn() -> anyhow::Result<()>;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("net-child") {
        strata_client::init_logging();
        let r = strata_client::spawn::net_child_socket().and_then(|s| strata_client::net::serve(s, None));
        std::process::exit(if r.is_ok() { 0 } else { 1 });
    }
    if std::env::args().nth(1).as_deref() == Some("netd-worker") {
        strata_netd::init_logging();
        let r = parse_worker_fds().and_then(|(tcp_fd, zfsd_fd)| strata_netd::run_worker(tcp_fd, zfsd_fd));
        std::process::exit(if r.is_ok() { 0 } else { 1 });
    }
    if let Ok(role) = std::env::var(ROLE) {
        if let Err(e) = role_main(&role) {
            eprintln!("{role}: {e:#}");
            std::process::exit(1);
        }
        return;
    }
    let tests: &[(&str, TestFn)] = &[
        ("full_then_incremental", t_full_then_incremental),
        ("auth_rotation_and_no_lockout", t_auth_rotation_and_no_lockout),
        ("restore_only_offline_and_ephemeral_token", t_restore_only_offline_and_ephemeral_token),
        ("retention", t_retention),
        ("snapshot_pattern", t_snapshot_pattern),
        ("restore_full_and_replace", t_restore_full_and_replace),
        (
            "replace_incremental_clone_promotes_and_preserves_allows",
            t_replace_incremental_clone_promotes_and_preserves_allows,
        ),
        ("resume_after_interrupted_stream", t_resume_after_interrupted_stream),
        ("zvalidate_rejection_and_allow_raw", t_zvalidate_rejection_and_allow_raw),
        ("busy_and_one_session_per_source", t_busy_and_one_session_per_source),
        ("rebase_after_replace", t_rebase_after_replace),
        ("crash_inside_replace", t_crash_inside_replace),
        ("crash_at_every_point", t_crash_at_every_point),
        ("crash_during_rebase", t_crash_during_rebase),
        (
            "block_backup_hashrange_incremental_resize_and_restore",
            t_block_backup_hashrange_incremental_resize_and_restore,
        ),
        ("block_restore_only_enforcement", t_block_restore_only_enforcement),
        ("block_hash_mismatch_aborts_without_commit", t_block_hash_mismatch_aborts_without_commit),
        (
            "block_crash_after_checkpoint_resumes_and_rebuilds_l1",
            t_block_crash_after_checkpoint_resumes_and_rebuilds_l1,
        ),
        ("block_independent_sibling_rebase", t_block_independent_sibling_rebase),
        ("client_block_file_lifecycle_and_delta_restore", t_client_block_file_lifecycle_and_delta_restore),
        ("client_block_replace_and_rebase", t_client_block_replace_and_rebase),
        ("client_block_file_does_not_skip_after_server_rebase", t_client_block_file_does_not_skip_after_server_rebase),
        ("client_block_crash_after_checkpoint_resumes", t_client_block_crash_after_checkpoint_resumes),
        ("svc_net_child_block_backup_and_restore", t_svc_net_child_block_backup_and_restore),
        ("strata_restore_binary_e2e", t_strata_restore_binary_e2e),
        (
            "disk_crash_resume_partition_removal_retention_and_forget",
            t_disk_crash_resume_partition_removal_retention_and_forget,
        ),
        ("vhdx_browse_block_and_disk_full_and_delta", t_vhdx_browse_block_and_disk_full_and_delta),
        ("svc_file_source_cbt_delta_and_sparse_restore", t_svc_file_source_cbt_delta_and_sparse_restore),
    ];
    let filter: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with('-')).collect();
    let mut failed = 0;
    for (name, f) in tests {
        if !filter.is_empty() && !filter.iter().any(|x| name.contains(x.as_str())) {
            continue;
        }
        let t = Instant::now();
        match f() {
            Ok(()) => eprintln!("test {name} ... ok ({:.1?})", t.elapsed()),
            Err(e) => {
                failed += 1;
                eprintln!("test {name} ... FAILED\n{e:#}");
            }
        }
    }
    if failed > 0 {
        eprintln!("{failed} e2e test(s) failed");
        std::process::exit(1);
    }
}
