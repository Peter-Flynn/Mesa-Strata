// SPDX-License-Identifier: CC0-1.0

//! End-to-end tests: zfsd (data + admin sockets), isolated sandboxed netd workers over
//! pre-connected zfsd sockets, and client ZFS + unprivileged network halves over two fake pools.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use strata_client::config::ClientConfig;
use strata_client::ipc::{CReq, CResp};
use strata_client::open_helper::OpenClient;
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
    let (net, child) =
        strata_client::spawn::spawn_net_child_for_test(&std::env::current_exe()?, &["net-child"], cfg, seed, &extra)?;
    Ok((net.with_retry_scale(0.01), child))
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
                    ..Default::default()
                };
                if let Ok(cp) = std::env::var("STRATA_E2E_CHECKPOINT_BYTES") {
                    opts.checkpoint_bytes = cp.parse()?;
                }
                // Avoid cfg.open_client()'s fallback to the host's live /run/strata/open.sock.
                let open_client = match &cfg.open_helper_socket {
                    Some(p) => OpenClient::Socket(p.clone()),
                    None => OpenClient::Direct,
                };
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
                let out = strata_client::backup::backup(&zfs, &net, &args[1], src, Some(3600))?;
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
                strata_proto::msg::format_snapshots_table(&strata_client::restore::list_snapshots(&net, &args[1])?)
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
                println!("{}", strata_client::restore::restore(&zfs, &net, Some(src), &opts)?);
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

thread_local! {
    static TEST_LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn log_test_line(line: String) {
    TEST_LOG.with(|buf| buf.borrow_mut().push(line));
}

fn take_test_log() -> Vec<String> {
    TEST_LOG.with(|buf| std::mem::take(&mut *buf.borrow_mut()))
}

struct World {
    dir: tempfile::TempDir,
    port: u16,
    server: Fake,
    client: Fake,
    server_pubkey: Ed25519PublicKey,
    zfsd: Option<Child>,
    acceptor: Option<std::thread::JoinHandle<()>>,
    netds: Arc<Mutex<Vec<Child>>>,
    stop: Arc<AtomicBool>,
    env: Arc<Mutex<Vec<(String, String)>>>,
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
            acceptor: None,
            netds: Arc::new(Mutex::new(Vec::new())),
            stop: Arc::new(AtomicBool::new(false)),
            env: Arc::new(Mutex::new(Vec::new())),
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
        let env = self.env.lock().unwrap().clone();
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.env(ROLE, "zfsd")
            .env("RUST_LOG", quiet())
            .env("STRATA_E2E_CFG", self.path("server.json"))
            .env("STRATA_E2E_ZFS", self.path("server-zfs"))
            .envs(env)
            .stdin(Stdio::null());
        self.zfsd = Some(cmd.spawn()?);
        let t = Instant::now();
        while !sock.exists() || !admin_sock.exists() {
            if let Some(status) = self.zfsd.as_mut().unwrap().try_wait()? {
                bail!("zfsd exited before creating sockets ({status})");
            }
            ensure!(t.elapsed() < Duration::from_secs(10), "zfsd did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn start_acceptor(&mut self, listener: TcpListener) {
        let netds = self.netds.clone();
        let stop = self.stop.clone();
        let sock = self.path("zfsd.sock");
        let env_shared = self.env.clone();
        let exe = std::env::current_exe().unwrap();
        self.acceptor = Some(std::thread::spawn(move || {
            for conn in listener.incoming() {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                let Ok(tcp) = conn else { continue };
                let Ok(zfsd_sock) = LocalSock::connect(&sock) else { continue };
                let mut env = env_shared.lock().unwrap().clone();
                env.push(("RUST_LOG".into(), quiet()));
                if let Ok(c) = strata_netd::spawn_worker_for_test(&exe, &["netd-worker"], &tcp, &zfsd_sock, &env) {
                    netds.lock().unwrap().push(c);
                }
            }
        }));
    }

    fn set_env(&self, env: &[(&str, &str)]) {
        *self.env.lock().unwrap() = env.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    }

    fn client_cmd(&self, cfg: &str, args: &[&str]) -> anyhow::Result<(ExitStatus, String, String)> {
        let env = self.env.lock().unwrap().clone();
        let out = Command::new(std::env::current_exe()?)
            .env(ROLE, "client")
            .env("STRATA_E2E_CFG", self.path(cfg))
            .env("STRATA_E2E_ZFS", self.path("client-zfs"))
            .envs(env)
            .args(args)
            .stdin(Stdio::null())
            .output()?;
        Ok((
            out.status,
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }

    fn client_ok(&self, cfg: &str, args: &[&str]) -> anyhow::Result<(String, String)> {
        let (st, out, err) = self.client_cmd(cfg, args)?;
        ensure!(st.success(), "client {args:?} failed ({st}):\nstdout={out}\nstderr={err}");
        Ok((out, err))
    }

    fn client_err(&self, cfg: &str, args: &[&str]) -> anyhow::Result<String> {
        let (st, out, err) = self.client_cmd(cfg, args)?;
        ensure!(!st.success(), "client {args:?} unexpectedly succeeded:\nstdout={out}\nstderr={err}");
        Ok(err)
    }

    fn seed(&self, key_file: &str) -> anyhow::Result<Ed25519Seed> {
        let text = std::fs::read_to_string(self.path(key_file))?;
        Ed25519Seed::parse(&text).map_err(anyhow::Error::msg)
    }

    fn issue_token(&self) -> anyhow::Result<String> {
        Ok(admin::issue_restore_token(&self.path("admin.sock"), "nas", 300)?.as_str().to_string())
    }

    fn connect(
        &self,
        seed: &Ed25519Seed,
    ) -> anyhow::Result<(strata_proto::session::Session, strata_proto::crypto::Role)> {
        let tcp = TcpStream::connect(("127.0.0.1", self.port))?;
        let server_pk = self.server_pubkey;
        let (sess, role) = strata_proto::hs::client_handshake(
            tcp,
            server_pk,
            "nas",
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

    fn backup(&self) -> anyhow::Result<String> {
        self.backup_as("nas.json", "home")
    }

    fn backup_as(&self, cfg: &str, source: &str) -> anyhow::Result<String> {
        let (out, _) = self.client_ok(cfg, &["backup", source])?;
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

    fn wait_for_partial(&self, ds: &str) -> anyhow::Result<()> {
        let t = Instant::now();
        while !self.server.has_partial(ds)? {
            ensure!(t.elapsed() < Duration::from_secs(10), "no partial receive state on {ds}");
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn server_ds(&self) -> &'static str {
        "tank/strata/nas/ds/home"
    }

    fn server_snaps(&self) -> anyhow::Result<Vec<strata_zfs::Snap>> {
        Ok(self.server_set()?.snaps.into_iter().map(|(_, s)| s).collect())
    }

    fn snap_names(&self, ds: &str) -> anyhow::Result<Vec<String>> {
        Ok(self.server.snapshots(ds, &[])?.into_iter().map(|s| s.name).collect())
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
        self.client_ok("nas.json", &["restore", "home", snapshot, "--target", target, "--replace"])?;
        Ok(())
    }
}

impl Drop for World {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.acceptor.take() {
            let _ = h.join();
        }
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
    let (out, err) = w.client_ok("nas.json", &["sources"])?;
    ensure!(out.contains("home") && out.contains("Dataset"), "sources: {out}{err}");
    Ok(())
}

fn t_auth_rotation_and_no_lockout() -> anyhow::Result<()> {
    let w = World::new()?;
    fill(&w.client, "rpool/home", 2, 2, 1000)?;

    // Wrong client key fails authentication without locking out the legitimate client.
    let bad_seed = Ed25519Seed::generate();
    admin::write_private_key(&w.path("bad.key"), &bad_seed)?;
    for _ in 0..3 {
        let err = w.client_err("nas.json", &["--key-file", w.path("bad.key").to_str().unwrap(), "sources"])?;
        ensure!(err.contains("AuthFailed"), "expected AuthFailed: {err}");
    }

    // Wrong pinned server public key fails TLS 1.3 RPK verification.
    let wrong_server_pk = Ed25519Seed::generate().public_key();
    w.write_client_cfg("wrong-srv.json", "nas", wrong_server_pk, Some(w.path("nas.key")), serde_json::json!({}))?;
    let err = w.client_err("wrong-srv.json", &["sources"])?;
    ensure!(
        err.contains("UnknownIssuer") || err.contains("invalid peer certificate"),
        "expected TLS pin failure: {err}"
    );

    // Legitimate client succeeds immediately with key 1, then rotates seamlessly to key 2.
    let g1 = w.backup()?;
    ensure!(g1.ends_with("-g1"), "{g1}");
    w.client.write_object("rpool/home", 1, b"rotated")?;
    let (out, err) =
        w.client_ok("nas.json", &["--key-file", w.path("nas2.key").to_str().unwrap(), "backup", "home"])?;
    ensure!(out.trim().ends_with("-g2"), "rotated key failed: {out}{err}");
    w.check_converged()?;
    Ok(())
}

fn t_restore_only_offline_and_ephemeral_token() -> anyhow::Result<()> {
    let w = World::new()?;
    fill(&w.client, "rpool/home", 3, 2, 4096)?;
    let snap = w.backup()?;
    let expected = w.client.content("rpool/home")?;

    let rec_str = w.path("nas-recovery.key").to_string_lossy().into_owned();
    let token = w.issue_token()?;
    w.write_client_cfg("tok.json", "nas", w.server_pubkey, None, serde_json::json!({}))?;

    for (label, cfg, flag, val, target, rep_target) in [
        ("recovery", "nas.json", "--key-file", rec_str.as_str(), "rpool/rec-offline", "rpool/rec-rep"),
        ("token", "tok.json", "--restore-token", token.as_str(), "rpool/rec-tok", "rpool/tok-rep"),
    ] {
        let (out, err) = w.client_ok(cfg, &[flag, val, "sources"])?;
        ensure!(out.contains("home"), "{label} sources: {out}{err}");
        let err = w.client_err(cfg, &[flag, val, "backup", "home"])?;
        ensure!(err.contains("Forbidden"), "{label} backup must be Forbidden: {err}");
        w.client_ok(cfg, &[flag, val, "restore", "home", &snap, "--target", target])?;
        ensure!(w.client.content(target)? == expected);
        let err = w.client_err(cfg, &[flag, val, "restore", "home", &snap, "--target", rep_target, "--replace"])?;
        ensure!(err.contains("ReadWrite"), "{label} --replace must be refused: {err}");
        ensure!(!w.client.exists(rep_target)?, "{label} --replace must not create target");
    }

    // Revoking immediately invalidates the ephemeral token.
    admin::revoke_restore_tokens(&w.path("admin.sock"), "nas")?;
    let err = w.client_err("tok.json", &["--restore-token", &token, "sources"])?;
    ensure!(err.contains("AuthFailed"), "revoked token must fail: {err}");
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

    let (out, err) = w.client_ok("pat.json", &["restore", "home", &head.name, "--target", "rpool/home-r"])?;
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
    let err = w.client_err("nas.json", &["restore", "home", "strata-20000101T000000Z-g9"])?;
    ensure!(err.contains("no snapshot"), "{err}");
    let err = w.client_err("nas.json", &["restore", "home", &first, "--target", "rpool/home", "--replace"])?;
    ensure!(err.contains("omit --target"), "{err}");
    let (out, _) = w.client_ok("nas.json", &["restore", "home", &first])?;
    ensure!(out.trim() == "rpool/home-restore-g1", "{out}");
    ensure!(w.client.content("rpool/home-restore-g1")? == before);

    w.client.allow("strata", "snapshot,send,bookmark,hold,release,destroy,mount", "rpool/home")?;
    let expected_allows = w.client.local_allows("rpool/home")?;
    w.client.set_props(
        "rpool/home",
        &[("mountpoint", "/srv/home"), ("com.example:tag", "kept"), ("keylocation", "prompt")],
    )?;
    w.client.create("rpool/home/child", &[])?;
    let err = w.client_err("nas.json", &["restore", "home", &first, "--target", "rpool/home2", "--replace"])?;
    ensure!(err.contains("child datasets"), "children must refuse: {err}");
    ensure!(!w.client.exists("rpool/home2")?, "nothing restored when refused");
    w.client.destroy_recursive("rpool/home/child")?;

    w.client.set_props("rpool/home", &[("fake:busy", "on")])?;
    let err = w.client_err("nas.json", &["restore", "home", &first, "--target", "rpool/home3", "--replace"])?;
    ensure!(err.contains("nothing was changed"), "busy must refuse: {err}");
    ensure!(w.client.content("rpool/home")?[&1] == b"oops", "original untouched");
    ensure!(w.client.get_prop("rpool/home", "canmount")?.as_deref() == Some("on"), "canmount untouched");
    ensure!(w.client.exists("rpool/home3")?, "restored copy left for the user");
    w.client.set_props("rpool/home", &[("fake:busy", "off")])?;

    w.replace_with(&first, "rpool/home2")?;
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
    w.replace_with(&first, "rpool/home-unmounted")?;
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
    w.client_ok("pat.json", &["restore", "home", &g2, "--target", "rpool/home-inc", "--replace"])?;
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
    w.client_ok("pat.json", &["restore", "home", &g2, "--target", "rpool/home-rb2", "--replace"])?;
    w.client.write_object("rpool/home", 11, b"v4-branch")?;
    w.client.snapshot(&["rpool/home@autosnap_4_hourly".into()], &[])?;
    let g4 = w.backup_as("pat.json", "home")?;
    ensure!(g4.ends_with("-g4") && w.server.exists("tank/strata/nas/ds/home.g4")?, "expected sibling home.g4: {g4}");
    let (out, err) = w.client_ok("pat.json", &["restore", "home", &g4, "--target", "rpool/home-not-ancestor"])?;
    ensure!(out.trim() == "rpool/home-not-ancestor", "{out}");
    ensure!(err.contains("is not an ancestor of"), "expected NotAncestor fallback log: {err}");
    ensure!(w.client.get_prop("rpool/home-not-ancestor", "origin")?.is_none(), "fallback must be a full restore");
    ensure!(w.client.content("rpool/home-not-ancestor")? == w.client.content("rpool/home@autosnap_4_hourly")?);
    Ok(())
}

fn t_resume_after_interrupted_stream() -> anyhow::Result<()> {
    let w = World::new()?;
    fill(&w.client, "rpool/home", 7, 30, 200_000)?;
    w.set_env(&[("STRATA_FAULT", "netd.receive.midstream")]);
    w.client_err("nas.json", &["backup", "home"])?;
    w.reap_netds();
    w.set_env(&[]);
    w.wait_for_partial(w.server_ds())?;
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
    let trace = w.path("fault.trace");
    let _ = std::fs::remove_file(&trace);
    prepare(w, 1000)?;
    w.power_cut();
    w.set_env(&[("STRATA_FAULT_TRACE", trace.to_str().unwrap())]);
    w.start_zfsd()?;
    w.client.write_object("rpool/home", 50, b"trace run")?;
    w.backup()?;
    w.set_env(&[]);
    let text = std::fs::read_to_string(&trace)?;
    let mut seen = BTreeSet::new();
    Ok(text.lines().filter(|l| seen.insert(l.to_string())).map(str::to_string).collect())
}

fn crash_loop(w: &mut World, prepare: &dyn Fn(&World, usize) -> anyhow::Result<()>) -> anyhow::Result<()> {
    let points = fault_points(w, prepare)?;
    ensure!(points.len() >= 8, "too few fault points traced: {points:?}");
    let mut results = BTreeMap::new();
    // Restart once to clear STRATA_FAULT_TRACE from zfsd; thereafter each iteration's post-crash
    // recovery leaves a clean env=[] zfsd running for the next iteration's prepare().
    w.power_cut();
    w.set_env(&[]);
    w.start_zfsd()?;
    for (i, p) in points.iter().enumerate() {
        prepare(w, i)?;
        w.power_cut();
        w.set_env(&[("STRATA_FAULT", p)]);
        w.start_zfsd()?;
        w.client.write_object("rpool/home", 1, format!("change {i} before crash at {p}").as_bytes())?;
        let (st, _, _) = w.client_cmd("nas.json", &["backup", "home"])?;
        w.power_cut();
        w.set_env(&[]);
        w.start_zfsd()?;
        w.client.write_object("rpool/home", 2, format!("change {i} after crash at {p}").as_bytes())?;
        let r = w.backup().and_then(|_| w.check_converged());
        results.insert(p.clone(), st.success());
        r.with_context(|| format!("did not converge after a crash at {p}"))?;
    }
    for (p, ok) in &results {
        log_test_line(format!("    crash at {p:<28} first run {}", if *ok { "completed" } else { "died" }));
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
        w.set_env(&[("STRATA_FAULT", point)]);
        w.client_err("nas.json", &["restore", "home", &first, "--target", &format!("rpool/rb{i}"), "--replace"])?;
        w.power_cut();
        w.set_env(&[]);
        w.start_zfsd()?;
        w.client.write_object("rpool/home", 2, b"after")?;
        w.backup().with_context(|| format!("backup after a crash at {point}"))?;
        w.check_converged().with_context(|| format!("after a crash at {point}"))?;
        ensure!(w.server.exists("tank/strata/nas/ds/home.g3")?, "rebased after a crash at {point}");
    }
    Ok(())
}

fn t_rebase_after_replace() -> anyhow::Result<()> {
    let w = World::with(|c| {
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
    w.set_env(&[("STRATA_FAULT", "netd.receive.midstream")]);
    w.client_err("nas.json", &["backup", "home"])?;
    w.reap_netds();
    w.set_env(&[]);
    w.wait_for_partial("tank/strata/nas/ds/home")?;

    w.replace_with(&names[1], "rpool/rb")?;
    ensure!(w.client.content("rpool/home")?[&1] == vec![2u8; 1000], "replaced with g2's data");
    ensure!(!w.server.has_partial("tank/strata/nas/ds/home")?, "set_rebase must clear stale receive_resume_token");
    ensure!(w.server.get_prop("tank/strata/nas/ds", "strata:rebase:home")?.is_some(), "rebase marker must be set");
    let s = w.server_set()?.find(&names[1]).context("S missing")?.clone();
    ensure!(w.server.holds(&format!("{}@{}", s.0, s.1.name))?.is_empty(), "no strata-rebase hold on S");

    // Interrupt the full rebase stream mid-way into `home.g5`: marker must remain set until commit.
    fill(&w.client, "rpool/home", 12, 20, 150_000)?;
    w.set_env(&[("STRATA_FAULT", "netd.receive.midstream")]);
    w.client_err("nas.json", &["backup", "home"])?;
    w.reap_netds();
    w.set_env(&[]);
    w.wait_for_partial("tank/strata/nas/ds/home.g5")?;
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
    let (out, err) = w.client_ok("nas.json", &["sources"])?;
    ensure!(out.matches("home").count() == 1, "sources: {out}{err}");
    let latest = w.server_snaps()?.last().unwrap().name.clone();
    w.client_ok("nas.json", &["restore", "home", &latest, "--target", "rpool/check"])?;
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

    let w = World::new()?;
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
    w.set_env(&[("STRATA_FAULT", "netd.receive.midstream")]);
    w.client_err("nas.json", &["backup", "home"])?;
    w.reap_netds();
    w.set_env(&[]);
    w.wait_for_partial(w.server_ds())?;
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

struct SliceSource<'a>(&'a [u8]);

impl strata_blockio::resync::ResyncSource for SliceSource<'_> {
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
    let mut src = SliceSource(image);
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
    let rw_seed = w.seed("nas.key")?;
    let bs = 4096u32;

    let img1 = make_block_image(200_000, bs as usize, 0x11);
    let (mut sess, _) = w.connect(&rw_seed)?;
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
    let rw_seed = w.seed("nas.key")?;
    let rec_seed = w.seed("nas-recovery.key")?;
    let bs = 4096u32;

    let img1 = make_block_image(64 * 1024, bs as usize, 0x21);
    let mut img2 = img1.clone();
    img2[4096..8192].fill(0x99);
    let (mut rw, _) = w.connect(&rw_seed)?;
    let (s1, _, _) = block_backup_image(&mut rw, "disk0", &img1, bs, 256 * 1024)?;
    let (s2, _, _) = block_backup_image(&mut rw, "disk0", &img2, bs, 256 * 1024)?;
    drop(rw);

    let token = w.issue_token()?;
    let tok_seed = RestoreToken::parse(&token).map_err(anyhow::Error::msg)?.derive_seed();

    for (label, seed) in [("offline recovery key", rec_seed), ("ephemeral restore token", tok_seed)] {
        let (mut s, role) = w.connect(&seed)?;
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
    let rw_seed = w.seed("nas.key")?;
    let bs = 4096u32;

    {
        let (mut s, _) = w.connect(&rw_seed)?;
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
    let (mut s, _) = w.connect(&rw_seed)?;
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
    let (mut s2, _) = w.connect(&rw_seed)?;
    let (restored, _, _, _) = block_restore_into(&mut s2, "disk0", &s1, RestoreMode::Full, Vec::new())?;
    ensure!(restored == img1, "S1 corrupted after failed second backup");
    Ok(())
}

fn t_block_crash_after_checkpoint_resumes_and_rebuilds_l1() -> anyhow::Result<()> {
    use strata_proto::msg::{Msg, RestoreMode};
    let mut w = World::new()?;
    let rw_seed = w.seed("nas.key")?;
    let bs = 4096u32;

    let img1 = make_block_image(40 * 4096, bs as usize, 0x41);
    let (mut s, _) = w.connect(&rw_seed)?;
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
    w.server.clone_snapshot(&format!("tank/strata/nas/blk/disk0@{s1}"), "tank/strata/_clones/z-stray1", &[])?;
    w.server.clone_snapshot(&format!("tank/strata/nas/blk/disk0@{s1}"), "tank/strata/_clones/s-stray1", &[])?;
    ensure!(w.server.exists("tank/strata/_clones/z-stray1")?);
    ensure!(w.server.exists("tank/strata/_clones/s-stray1")?);

    w.start_zfsd()?;
    ensure!(!w.server.exists("tank/strata/_clones/z-stray1")?, "startup sweep_clones did not destroy z-* stray clone");
    ensure!(w.server.exists("tank/strata/_clones/s-stray1")?, "startup sweep_clones destroyed foreign s-* clone");
    w.server.destroy("tank/strata/_clones/s-stray1")?;

    let mut img2 = img1.clone();
    img2[20 * 4096..21 * 4096].fill(0xDD);
    let (mut s2, _) = w.connect(&rw_seed)?;
    let (server_gen, head, was_in_progress) = match begin_block_backup(&mut s2, "disk0", img2.len() as u64, bs)? {
        Msg::Ready { server_gen, head, in_progress, .. } => (server_gen, head, in_progress),
        other => bail!("expected Ready for resumed block backup, got {other:?}"),
    };
    ensure!(was_in_progress, "resumed backup should report in_progress=true");
    let resume_snaps = w.snap_names("tank/strata/nas/blk/disk0")?;
    ensure!(
        resume_snaps == vec![s1.clone(), "ckpt-2".to_string()],
        "resume should prune @ckpt-1 while keeping @ckpt-2, got {resume_snaps:?}"
    );
    let (s2_snap, stats) =
        block_backup_after_ready(&mut s2, server_gen, head.is_some(), was_in_progress, &img2, bs, 256 * 1024)?;
    ensure!(stats.blocks_sent == 2, "expected block 1 (repaired via rebuilt L1) + block 20, got {stats:?}");
    let post_snaps = w.snap_names("tank/strata/nas/blk/disk0")?;
    ensure!(post_snaps == vec![s1, s2_snap.clone()], "commit should remove @ckpt-2, got {post_snaps:?}");

    let (restored, _, _, _) = block_restore_into(&mut s2, "disk0", &s2_snap, RestoreMode::Full, Vec::new())?;
    ensure!(restored == img2, "resumed backup image corrupted (rollback or L1 rebuild failed)");
    drop(s2);

    let (mut s3, _) = w.connect(&rw_seed)?;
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

    let (mut s4, _) = w.connect(&rw_seed)?;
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
    let rw_seed = w.seed("nas.key")?;
    let bs = 4096u32;

    let img1 = make_block_image(48 * 4096, bs as usize, 0x51);
    let mut img2 = img1.clone();
    img2[2 * 4096..4 * 4096].fill(0x62);
    let mut img3 = img2.clone();
    img3[10 * 4096..12 * 4096].fill(0x73);

    let (mut s, _) = w.connect(&rw_seed)?;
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

// `older_than_one_tick` requires both `mtime` and `ctime` to be > 1s behind wall-clock `now`;
// `utimensat` updates POSIX `ctime` to `now`, so wait until `max(mtime, ctime) + 1.05s`.
fn wait_past_stat_tick(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(path)?;
    let (sec, nsec) = (md.mtime(), md.mtime_nsec()).max((md.ctime(), md.ctime_nsec()));
    let target = std::time::UNIX_EPOCH
        + Duration::new(u64::try_from(sec).unwrap_or(0) + 1, u32::try_from(nsec).unwrap_or(0))
        + Duration::from_millis(50);
    if let Ok(rem) = target.duration_since(std::time::SystemTime::now()) {
        std::thread::sleep(rem);
    }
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

struct OpenServerGuard {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl OpenServerGuard {
    fn start(sock_path: PathBuf, cfg_path: PathBuf) -> anyhow::Result<Self> {
        let listener = LocalListener::bind(&sock_path)?;
        let srv = strata_client::open_helper::OpenServer::new(cfg_path, rustix::process::geteuid().as_raw());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handle = std::thread::spawn(move || {
            loop {
                match listener.accept() {
                    Ok(sock) => {
                        if stop_bg.load(Ordering::Acquire) {
                            return;
                        }
                        let _ = srv.serve_conn(&sock);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                        if stop_bg.load(Ordering::Acquire) {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        });
        Ok(Self { sock_path, stop, handle: Some(handle) })
    }
}

impl Drop for OpenServerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = LocalSock::connect(&self.sock_path);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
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
    wait_past_stat_tick(&vm_path)?;

    // 1. Initial full backup on a >1s-settled file persists stat.json.
    let (out, err) = w.client_ok("blk.json", &["backup", "vm1"])?;
    let s1 = out.trim().to_string();
    ensure!(s1.ends_with("-g1"), "expected -g1 snapshot, got {s1:?}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "false");
    ensure!(parse_stat_field(&err, "BSTATS", "sent")?.parse::<u64>()? > 0);

    // 2. Unchanged file older than 1 mtime+ctime tick skips cleanly (zero snapshot, zero blocks).
    let (out, err) = w.client_ok("blk.json", &["backup", "vm1"])?;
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
    let (out, err) = w.client_ok("blk.json", &["backup", "vm1"])?;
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
    let (out, _) = w.client_ok("blk.json", &["backup", "vm1"])?;
    let s3 = out.trim().to_string();
    ensure!(s3.ends_with("-g3"), "expected -g3 snapshot, got {s3:?}");

    // 5. Full restores of s1, s2, s3 via --to match byte-for-byte.
    for (snap, expected) in [(&s1, &img1), (&s2, &img2), (&s3, &img3)] {
        let dst = w.path(&format!("full-{snap}.img"));
        w.client_ok("blk.json", &["restore", "vm1", snap, "--to", dst.to_str().unwrap()])?;
        ensure!(std::fs::read(&dst)? == *expected, "full restore {snap} content mismatch");
    }

    // 6. --delta restore fetches only differing non-zero blocks and punches zero blocks locally.
    let delta_dst = w.path("delta.img");
    let mut drifted = img3.clone();
    drifted[bs..2 * bs].fill(0xE1); // 1 modified non-zero block (must be fetched)
    drifted[18 * bs..19 * bs].fill(0xE2); // non-zero locally, HASH_ZERO in s3 (punched locally, not fetched)
    drifted[26 * bs..27 * bs].fill(0xE3); // 1 modified non-zero block (must be fetched)
    std::fs::write(&delta_dst, &drifted)?;
    let (_, err) = w.client_ok("blk.json", &["restore", "vm1", &s3, "--to", delta_dst.to_str().unwrap(), "--delta"])?;
    ensure!(std::fs::read(&delta_dst)? == img3, "delta restore content mismatch");
    ensure!(parse_stat_field(&err, "RSTATS", "written")? == "2", "delta should fetch exactly 2 changed blocks: {err}");
    ensure!(parse_stat_field(&err, "RSTATS", "discarded")? == "1", "delta should punch 1 zero block locally: {err}");
    ensure!(parse_stat_field(&err, "RSTATS", "unchanged")?.parse::<u64>()? == 30, "unexpected unchanged count: {err}");

    // 7. Role::RestoreOnly (offline recovery key & ephemeral restore token) delta restore works
    //    even without the source listed in client.json; backup is Forbidden.
    let rec_str = w.path("nas-recovery.key").to_string_lossy().into_owned();
    let err = w.client_err("blk.json", &["--key-file", &rec_str, "backup", "vm1"])?;
    ensure!(err.contains("Forbidden"), "RestoreOnly backup must fail: {err}");

    let token = w.issue_token()?;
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
        let (_, err) = w.client_ok(cfg_name, &cmd_args)?;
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
    let _open_srv = OpenServerGuard::start(open_sock, w.path("rep.json"))?;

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
    let err = w.client_err("rep.json", &["--key-file", &rec_str, "restore", "vm1", &s1, "--replace"])?;
    ensure!(err.contains("--replace requires a ReadWrite key"), "expected RestoreOnly refusal: {err}");
    ensure!(std::fs::read(&vm_path)? == img3, "RestoreOnly --replace mutated local file!");

    // ReadWrite --replace restores s1 into vm_path via delta and records server rebase.
    w.client_ok("rep.json", &["restore", "vm1", &s1, "--replace"])?;
    ensure!(std::fs::read(&vm_path)? == img1, "--replace did not restore s1 content");
    ensure!(w.server.get_prop("tank/strata/nas/blk", "strata:rebase:vm1")?.is_some());
    ensure!(!w.path("client-state/vm1.stat.json").exists(), "--replace should invalidate stat cache");

    // Next backup branches independent sibling vm1.g4 with origin == None and sends only 1 block.
    let mut img4 = img1.clone();
    img4[8 * bs..9 * bs].fill(0x64);
    std::fs::write(&vm_path, &img4)?;
    let (out, err) = w.client_ok("rep.json", &["backup", "vm1"])?;
    let s4 = out.trim().to_string();
    ensure!(s4.ends_with("-g4"), "expected -g4 after rebase, got {s4:?}");
    ensure!(parse_stat_field(&err, "BSTATS", "sent")? == "1", "expected 1 changed block on rebase: {err}");
    ensure!(w.server.exists("tank/strata/nas/blk/vm1.g4")?, "missing independent sibling vm1.g4");
    ensure!(w.server.get_prop("tank/strata/nas/blk/vm1.g4", "origin")?.is_none(), "vm1.g4 must not be a clone");
    ensure!(w.server.children("tank/strata/_clones")?.is_empty(), "stray RO clone left behind");
    ensure!(w.server.get_prop("tank/strata/nas/blk", "strata:rebase:vm1")?.is_none(), "rebase marker left behind");

    // Removing the local file and running --replace restores via atomic sibling + rename cleanly.
    std::fs::remove_file(&vm_path)?;
    w.client_ok("rep.json", &["restore", "vm1", &s4, "--replace"])?;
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
    wait_past_stat_tick(&vm_path)?;
    let s2 = w.backup_as("rb-skip.json", "vm1")?;
    ensure!(s2.ends_with("-g2"), "expected -g2, got {s2:?}");

    let cache = strata_client::block_backup::load_stat_cache(&w.path("client-state"), "vm1")
        .context("missing vm1.stat.json after g2")?;
    ensure!(cache.server_gen == 2 && cache.head_snapshot == s2);

    // Before rebase, unchanged file older than 1 mtime+ctime tick skips cleanly.
    let (out, err) = w.client_ok("rb-skip.json", &["backup", "vm1"])?;
    ensure!(out.trim().is_empty(), "expected clean skip before rebase: {out}{err}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "true");

    // Trigger server Rebase onto s1 out-of-band while s2 still exists and vm1.stat.json + vm_path
    // remain untouched.
    let rw_seed = w.seed("nas.key")?;
    let (mut rw_s, rw_role) = w.connect(&rw_seed)?;
    ensure!(rw_role == Role::ReadWrite);
    ensure!(matches!(rw_s.call_raw(&Msg::Rebase { source: "vm1".into(), snapshot: s1.clone() })?, Msg::Rebased));
    // Read-only CheckBlockHead reports the pending rebase target for both ReadWrite and RestoreOnly.
    ensure!(
        rw_s.call_raw(&Msg::CheckBlockHead { source: "vm1".into() })?
            == Msg::BlockHead { server_gen: 2, head: Some(s1.clone()), in_progress: false }
    );
    drop(rw_s);

    let ro_seed = w.seed("nas-recovery.key")?;
    let (mut ro_s, ro_role) = w.connect(&ro_seed)?;
    ensure!(ro_role == Role::RestoreOnly);
    ensure!(
        ro_s.call_raw(&Msg::CheckBlockHead { source: "vm1".into() })?
            == Msg::BlockHead { server_gen: 2, head: Some(s1), in_progress: false }
    );
    drop(ro_s);
    w.reap_netds();

    // Next backup must NOT falsely skip: it executes the rebase into sibling vm1.g3 and commits g3.
    let (out, err) = w.client_ok("rb-skip.json", &["backup", "vm1"])?;
    let s3 = out.trim().to_string();
    ensure!(s3.ends_with("-g3"), "expected -g3 after rebase, got {s3:?} (err={err})");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "false");
    ensure!(parse_stat_field(&err, "BSTATS", "sent")? == "1", "expected 1 block differing from s1: {err}");
    ensure!(w.server.exists("tank/strata/nas/blk/vm1.g3")?, "missing rebased sibling vm1.g3");
    ensure!(w.server.get_prop("tank/strata/nas/blk/vm1.g3", "origin")?.is_none(), "vm1.g3 must not be a clone");
    ensure!(w.server.get_prop("tank/strata/nas/blk", "strata:rebase:vm1")?.is_none(), "rebase marker left behind");

    let restored = w.path("vm-rebase-skip-g3.img");
    w.client_ok("rb-skip.json", &["restore", "vm1", &s3, "--to", restored.to_str().unwrap()])?;
    ensure!(std::fs::read(&restored)? == img2, "restored g3 content mismatch");

    // Once stat cache records g3 + s3, a subsequent run skips cleanly again.
    let (out, err) = w.client_ok("rb-skip.json", &["backup", "vm1"])?;
    ensure!(out.trim().is_empty(), "expected clean skip after g3: {out}{err}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "true");
    Ok(())
}

fn t_client_block_file_fresh_tick_does_not_cache_stat() -> anyhow::Result<()> {
    let w = World::new()?;
    let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE as usize;
    let vm_path = w.path("vm-racy-clean.img");
    write_file_client_cfg(&w, "racy.json", &vm_path, None)?;

    let img1 = make_block_image(8 * bs, bs, 0x41);
    std::fs::write(&vm_path, &img1)?;
    // Set non-zero subsec mtime so unreliable-mtime detection does not mask the fresh-tick guard;
    // `utimensat` updates POSIX `ctime` to now, keeping the file within the current 1s tick.
    backdate_mtime(&vm_path, 10)?;

    // 1. Fresh-tick backup must commit but MUST NOT persist stat.json (otherwise a same-tick
    //    post-capture edit keeping identical (mtime, ctime) would be skipped forever once >1s passes).
    let (out, err) = w.client_ok("racy.json", &["backup", "vm1"])?;
    ensure!(out.trim().ends_with("-g1"), "expected -g1, got {out:?}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "false");
    ensure!(
        strata_client::block_backup::load_stat_cache(&w.path("client-state"), "vm1").is_none(),
        "fresh-tick backup must not persist vm1.stat.json"
    );

    // 2. Even after >1s elapses without any further timestamp change, backup #2 MUST re-check via
    //    resync (not skip), then persist stat.json now that capture_time is >1s past mtime/ctime.
    wait_past_stat_tick(&vm_path)?;
    let (out, err) = w.client_ok("racy.json", &["backup", "vm1"])?;
    let s2 = out.trim().to_string();
    ensure!(s2.ends_with("-g2"), "expected resync commit -g2, got {s2:?}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "false");
    let cache = strata_client::block_backup::load_stat_cache(&w.path("client-state"), "vm1")
        .context("expected vm1.stat.json after >1s-settled g2")?;
    ensure!(cache.server_gen == 2 && cache.head_snapshot == s2);

    // 3. Subsequent run skips cleanly now that stat.json came from a settled capture.
    let (out, err) = w.client_ok("racy.json", &["backup", "vm1"])?;
    ensure!(out.trim().is_empty(), "expected clean skip after settled g2: {out}{err}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "true");

    // 4. Fresh-tick modification clears any prior stat.json and forces a re-check on the next run.
    let mut img2 = img1.clone();
    img2[bs..2 * bs].fill(0x99);
    std::fs::write(&vm_path, &img2)?;
    backdate_mtime(&vm_path, 10)?;
    let (out, err) = w.client_ok("racy.json", &["backup", "vm1"])?;
    ensure!(out.trim().ends_with("-g3"), "expected -g3, got {out:?}");
    ensure!(parse_stat_field(&err, "BSTATS", "skipped")? == "false");
    ensure!(
        strata_client::block_backup::load_stat_cache(&w.path("client-state"), "vm1").is_none(),
        "fresh-tick backup after modification must remove stale vm1.stat.json"
    );
    Ok(())
}

fn t_client_block_crash_after_checkpoint_resumes() -> anyhow::Result<()> {
    let w = World::new()?;
    let bs = strata_blockio::hash::DEFAULT_BLOCK_SIZE as usize;
    let vm_path = w.path("vm-crash.img");
    write_file_client_cfg(&w, "crash.json", &vm_path, None)?;

    // 24 non-zero 64 KiB blocks (1.5 MiB) with 256 KiB checkpoint interval -> crashes after checkpoint 1.
    let img: Vec<u8> = (0..24 * bs).map(|i| ((i / bs) as u8).wrapping_add((i % 251) as u8).wrapping_add(1)).collect();
    std::fs::write(&vm_path, &img)?;

    w.set_env(&[("STRATA_FAULT", "client.block.checkpoint"), ("STRATA_E2E_CHECKPOINT_BYTES", "262144")]);
    w.client_err("crash.json", &["backup", "vm1"])?;
    w.reap_netds();
    ensure!(
        w.server.get_prop("tank/strata/nas/blk/vm1", "strata:in_progress")?.is_some(),
        "mid-backup client crash should leave strata:in_progress set"
    );
    let mid_snaps = w.snap_names("tank/strata/nas/blk/vm1")?;
    ensure!(mid_snaps == vec!["ckpt-1"], "expected only ephemeral @ckpt-1 after checkpoint crash, got {mid_snaps:?}");

    // Reconnect and resume cleanly: checkpointed blocks are skipped and final snapshot is byte-exact.
    w.set_env(&[("STRATA_E2E_CHECKPOINT_BYTES", "262144")]);
    let (out, err) = w.client_ok("crash.json", &["backup", "vm1"])?;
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
    let final_snaps = w.snap_names("tank/strata/nas/blk/vm1")?;
    ensure!(final_snaps == vec![s1.clone()], "expected @ckpt-* cleaned up on commit, got {final_snaps:?}");

    let restored = w.path("vm-crash-restored.img");
    w.client_ok("crash.json", &["restore", "vm1", &s1, "--to", restored.to_str().unwrap()])?;
    ensure!(std::fs::read(&restored)? == img, "restored image after crash-resume differs from original");
    Ok(())
}

struct DuplexPipe {
    r: std::fs::File,
    w: std::fs::File,
}

impl DuplexPipe {
    fn pair() -> anyhow::Result<(Self, Self)> {
        let (a_r, b_w) = strata_zfs::pipe()?;
        let (b_r, a_w) = strata_zfs::pipe()?;
        Ok((
            Self { r: std::fs::File::from(a_r), w: std::fs::File::from(a_w) },
            Self { r: std::fs::File::from(b_r), w: std::fs::File::from(b_w) },
        ))
    }
}

impl std::io::Read for DuplexPipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.r.read(buf)
    }
}

impl std::io::Write for DuplexPipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.w.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.w.flush()
    }
}

fn with_svc_session<T>(
    w: &World,
    auth: &strata_svc::backup::ClientAuth,
    f: impl FnOnce(&mut strata_svc::backup::NetSession<DuplexPipe, DuplexPipe>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let (p_ctl, c_ctl) = DuplexPipe::pair()?;
    let (p_data, c_data) = DuplexPipe::pair()?;
    // Zero keys or restore tokens cross into the sandboxed network worker thread.
    let worker = std::thread::spawn(move || strata_svc::net_child::run_net_child_owned(c_ctl, c_data, None));
    let res = (|| {
        let mut sess = strata_svc::backup::NetSession::connect(
            p_ctl,
            p_data,
            &format!("127.0.0.1:{}", w.port),
            w.server_pubkey,
            "nas",
            strata_proto::session::Compression::Fast,
            auth,
        )?;
        sess.set_busy_retry_scale(0.01);
        f(&mut sess)
    })();
    let join = worker.join();
    let val = res?;
    match join {
        Ok(Ok(())) => Ok(val),
        Ok(Err(e)) => bail!("net_child exited with error: {e:#}"),
        Err(_) => bail!("net_child panicked"),
    }
}

fn e2e_block_backup(
    session: &mut strata_svc::backup::NetSession<DuplexPipe, DuplexPipe>,
    source_name: &str,
    geometry: strata_proto::msg::BlockGeometry,
    interval_secs: Option<u64>,
    image: &[u8],
    checkpoint_bytes: u64,
) -> anyhow::Result<strata_svc::backup::BlockBackupOutcome> {
    strata_svc::backup::run_planned_block_backup(
        session,
        source_name,
        geometry,
        interval_secs,
        strata_svc::tracker::ChangeMap {
            dirty_blocks: strata_svc::bitmap::BlockMask::empty(0),
            allocated_blocks: None,
            full_resync: true,
        },
        strata_svc::exclusions::ExclusionSet::empty(),
        None,
        checkpoint_bytes,
        None,
        |_mask, _excl| Ok(SliceSource(image)),
    )
}

fn e2e_disk_restore<B: strata_disk::plan::RawDiskBackend>(
    session: &mut strata_svc::backup::NetSession<DuplexPipe, DuplexPipe>,
    source: &str,
    snapshot: &str,
    backend: &mut B,
    opts: &strata_disk::plan::DiskRestoreOptions,
    replace: bool,
    cancel: &AtomicBool,
) -> anyhow::Result<strata_disk::plan::DiskRestoreStats> {
    strata_svc::restore::ensure_replace_allowed(session.role(), replace)?;
    let layout = strata_disk::DiskLayout::from_json_bytes(&session.get_disk_layout(source, snapshot)?)?;
    let stats = {
        let mut transport = strata_svc::restore::SessionDiskRestoreTransport::new(session, source, snapshot);
        strata_disk::plan::DiskRestoreEngine::restore(backend, &mut transport, &layout, opts, cancel)?
    };
    if replace {
        session.rebase(source, snapshot)?;
    }
    Ok(stats)
}

fn make_cbt_cursor(cont_byte: u8, server_gen: u64, snap: &str) -> strata_svc::tracker::PersistedCbtState {
    strata_svc::tracker::PersistedCbtState {
        continuity_id: [cont_byte; 16],
        server_gen,
        head_snapshot: snap.to_string(),
        next_epoch_id: server_gen + 1,
        has_exclusions: false,
    }
}

fn verify_file_restore(
    w: &World,
    sess: &mut strata_svc::backup::NetSession<DuplexPipe, DuplexPipe>,
    source: &str,
    snap: &str,
    expected: &[u8],
    label: &str,
    verify: bool,
) -> anyhow::Result<strata_svc::restore::BlockRestoreStats> {
    let no_cancel = Arc::new(AtomicBool::new(false));
    let dst = w.path(&format!("restore-{source}-{label}.img"));
    let mut target = strata_svc::restore::FileRestoreTarget::new(&dst, Arc::clone(&no_cancel));
    let st = strata_svc::restore::run_block_restore(sess, source, snap, &mut target, false, verify, false, &no_cancel)?;
    ensure!(std::fs::read(&dst)? == expected, "restore mismatch for {source}/{label}");
    Ok(st)
}

fn planned_part(
    part_name: &str,
    size_bytes: u64,
    block_size: u32,
    change_map: strata_svc::tracker::ChangeMap,
    expected_cbt: Option<strata_svc::tracker::PersistedCbtState>,
) -> strata_svc::backup::PlannedPartitionBackup {
    strata_svc::backup::PlannedPartitionBackup {
        part_name: part_name.into(),
        geometry: strata_proto::msg::BlockGeometry { size_bytes, block_size },
        change_map,
        exclusions: strata_svc::exclusions::ExclusionSet::empty(),
        expected_cbt,
    }
}

fn ext(vcn_blk: u64, n_blks: u64, lcn_blk: Option<u64>, clus_per_blk: u64) -> strata_svc::file_cbt::RetrievalExtent {
    strata_svc::file_cbt::RetrievalExtent {
        vcn_start: vcn_blk * clus_per_blk,
        cluster_count: n_blks * clus_per_blk,
        lcn: lcn_blk.map(|l| l * clus_per_blk),
    }
}

fn t_svc_net_child_block_and_corrupt() -> anyhow::Result<()> {
    use std::io::{Read, Write};
    use strata_proto::crypto::{RestoreToken, Role};
    use strata_proto::msg::{BlockGeometry, SourceKind};
    use strata_proto::session::Compression;
    use strata_svc::backup::{ClientAuth, NetSession};
    use strata_svc::net_child::run_net_child_owned;
    use strata_svc::restore::{FileRestoreTarget, run_block_restore};

    // Flips one payload byte in the first ReadOp::Extent frame on the data pipe to prove
    // client-side XXH3-128 verification rejects server-side corruption before mutating targets.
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
                // Tag 1 = ReadOp::Extent; flip the final payload byte so hash verification fails.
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

    let w = World::new()?;
    let rw_seed = w.seed("nas.key")?;
    let bs = 4096u32;
    let bs_u = bs as usize;
    let no_cancel = Arc::new(AtomicBool::new(false));

    // 1. ReadWrite over OS pipes: full backup + checkpoint + incremental resync + discard + Full restore.
    let img1 = make_block_image(48 * bs_u + 1234, bs_u, 0x31);
    let mut img2 = img1.clone();
    img2.resize(64 * bs_u + 500, 0);
    img2[2 * bs_u..3 * bs_u].fill(0xAA);
    img2[3 * bs_u..4 * bs_u].fill(0);
    img2[52 * bs_u..54 * bs_u].fill(0x55);
    img2[64 * bs_u..].fill(0x77);

    let (s1, s2) = with_svc_session(&w, &ClientAuth::Seed(rw_seed.clone()), |sess| {
        ensure!(sess.role() == Role::ReadWrite);
        let out1 = e2e_block_backup(
            sess,
            "winvol",
            BlockGeometry { size_bytes: img1.len() as u64, block_size: bs },
            Some(900),
            &img1,
            64 * 1024,
        )?;
        ensure!(out1.stats.blocks_sent > 0 && out1.stats.checkpoints > 0, "expected blocks+checkpoints: {out1:?}");

        let out2 = e2e_block_backup(
            sess,
            "winvol",
            BlockGeometry { size_bytes: img2.len() as u64, block_size: bs },
            Some(900),
            &img2,
            256 * 1024,
        )?;
        ensure!(out2.stats.groups_matched >= 1 && out2.stats.blocks_discarded >= 1, "{out2:?}");

        let sources = sess.list_sources()?;
        ensure!(sources.iter().any(|s| s.name == "winvol" && s.kind == SourceKind::Block && s.snapshots == 2));
        let snaps = sess.list_snapshots("winvol")?;
        ensure!(snaps.len() == 2 && snaps[0].name == out1.snapshot && snaps[1].name == out2.snapshot);

        let full_st = verify_file_restore(&w, sess, "winvol", &out2.snapshot, &img2, "full", true)?;
        ensure!(full_st.size_bytes == img2.len() as u64 && full_st.blocks_written > 0);
        Ok((out1.snapshot, out2.snapshot))
    })?;

    // 2. Role::RestoreOnly via ephemeral RestoreToken: reject --replace, succeed on --delta restore.
    let tok_str = w.issue_token()?;
    let token = RestoreToken::parse(&tok_str).map_err(anyhow::Error::msg)?;
    with_svc_session(&w, &ClientAuth::RestoreToken(token.clone()), |ro_sess| {
        ensure!(ro_sess.role() == Role::RestoreOnly);

        let sentinel = b"untouched-target-sentinel";
        let replace_path = w.path("svc-ro-replace.img");
        std::fs::write(&replace_path, sentinel)?;
        let mut replace_target = FileRestoreTarget::new(&replace_path, Arc::clone(&no_cancel));
        let err = run_block_restore(ro_sess, "winvol", &s1, &mut replace_target, false, false, true, &no_cancel)
            .expect_err("RestoreOnly --replace must be rejected");
        ensure!(err.to_string().contains("--replace requires a ReadWrite key"), "{err}");
        ensure!(std::fs::read(&replace_path)? == sentinel, "RestoreOnly --replace mutated target");

        let delta_path = w.path("svc-ro-delta.img");
        let mut local = img1.clone();
        local[16 * bs_u..17 * bs_u].fill(0xEE);
        std::fs::write(&delta_path, &local)?;
        let mut delta_target = FileRestoreTarget::new(&delta_path, Arc::clone(&no_cancel));
        let d_st = run_block_restore(ro_sess, "winvol", &s2, &mut delta_target, true, true, false, &no_cancel)?;
        ensure!(d_st.blocks_unchanged > 0 && d_st.blocks_discarded >= 1, "expected delta savings: {d_st:?}");
        ensure!(std::fs::read(&delta_path)? == img2, "RestoreOnly --delta mismatch");
        Ok(())
    })?;

    // 3. Corrupted block over data pipe rejected via XXH3-128 before mutating target.
    {
        let (p_ctl, c_ctl) = DuplexPipe::pair()?;
        let (p_data, c_data) = DuplexPipe::pair()?;
        let bad_child = std::thread::spawn(move || run_net_child_owned(c_ctl, c_data, None));
        let corrupt_data = CorruptFirstExtent { inner: p_data, buf: Vec::new(), pos: 0, corrupted: false };
        let mut bad_sess = NetSession::connect(
            p_ctl,
            corrupt_data,
            &format!("127.0.0.1:{}", w.port),
            w.server_pubkey,
            "nas",
            Compression::Fast,
            &ClientAuth::RestoreToken(token),
        )?;
        let corrupt_path = w.path("svc-corrupt.img");
        let mut sentinel = img2.clone();
        sentinel[2 * bs_u..3 * bs_u].fill(0x99);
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
    with_svc_session(&w, &ClientAuth::Seed(rw_seed), |rw_sess| {
        let replace_path = w.path("svc-rw-replace.img");
        std::fs::write(&replace_path, &img2)?;
        let mut target = FileRestoreTarget::new(&replace_path, Arc::clone(&no_cancel));
        run_block_restore(rw_sess, "winvol", &s1, &mut target, true, true, true, &no_cancel)?;
        ensure!(std::fs::read(&replace_path)? == img1, "ReadWrite --replace mismatch");
        ensure!(
            w.server.get_prop("tank/strata/nas/blk", "strata:rebase:winvol")?.is_some(),
            "ReadWrite --replace did not record server rebase"
        );
        Ok(())
    })?;

    w.reap_netds();
    Ok(())
}

fn t_svc_net_child_cbt_and_resize() -> anyhow::Result<()> {
    use strata_blockio::hash::block_count;
    use strata_proto::msg::BlockGeometry;
    use strata_svc::backup::{ClientAuth, NetSession, run_planned_block_backup};
    use strata_svc::bitmap::BlockMask;
    use strata_svc::exclusions::ExclusionSet;
    use strata_svc::tracker::ChangeMap;

    let w = World::new()?;
    let rw_seed = w.seed("nas.key")?;

    // Real-server CBT incremental path: 0-dirty Idle commit, non-contiguous sparse/exclusions,
    // unaligned tail Extent & Discard, and grow/post-grow-CBT/shrink resize.
    with_svc_session(&w, &ClientAuth::Seed(rw_seed), |sess| {
        let (cbt_bs, cbt_bs_u) = (65_536u32, 65_536usize);
        let dirty_of = |total: u64, blocks: &[u64]| {
            let mut m = BlockMask::empty(total);
            for &b in blocks {
                m.set(b);
            }
            m
        };
        let cbt_step = |sess: &mut NetSession<DuplexPipe, DuplexPipe>,
                        img: &[u8],
                        change_map: ChangeMap,
                        exclusions: ExclusionSet,
                        cursor: Option<&strata_svc::tracker::PersistedCbtState>,
                        ckpt_bytes: u64,
                        expect_reads: Option<&[u64]>| {
            let geom = BlockGeometry { size_bytes: img.len() as u64, block_size: cbt_bs };
            let expected_excl = exclusions.clone();
            run_planned_block_backup(
                sess,
                "wincbt",
                geom,
                Some(900),
                change_map,
                exclusions,
                cursor,
                ckpt_bytes,
                None,
                |mask, excl| {
                    if let Some(want) = expect_reads {
                        ensure!(excl == expected_excl);
                        ensure!(mask.iter_set().collect::<Vec<_>>() == want);
                    }
                    Ok(SliceSource(img))
                },
            )
        };

        let size1 = 16 * u64::from(cbt_bs) + 1_234;
        let n1 = block_count(size1, cbt_bs);
        let mut img = make_block_image(size1 as usize, cbt_bs_u, 0x41);
        let mut allocated = BlockMask::all_allocated(size1, cbt_bs);

        let full_cm = |m: BlockMask| ChangeMap { dirty_blocks: m, allocated_blocks: None, full_resync: true };
        let cbt_cm =
            |d: BlockMask, a: BlockMask| ChangeMap { dirty_blocks: d, allocated_blocks: Some(a), full_resync: false };

        let out1 = cbt_step(sess, &img, full_cm(allocated.clone()), ExclusionSet::empty(), None, 256 * 1024, None)?;
        ensure!(!out1.used_cbt && out1.server_gen == 1);
        let mut cursor = make_cbt_cursor(0xA1, out1.server_gen, &out1.snapshot);

        // (a) 0-dirty CBT commit from BlockWriteState::Idle.
        let out_idle = cbt_step(
            sess,
            &img,
            cbt_cm(BlockMask::empty(n1), allocated.clone()),
            ExclusionSet::empty(),
            Some(&cursor),
            256 * 1024,
            Some(&[]),
        )?;
        ensure!(
            out_idle.used_cbt
                && out_idle.server_gen == 2
                && out_idle.stats.blocks_sent == 0
                && out_idle.stats.blocks_discarded == 0
                && out_idle.stats.blocks_unchanged == n1,
            "unexpected 0-dirty CBT outcome: {out_idle:?}"
        );
        verify_file_restore(&w, sess, "wincbt", &out_idle.snapshot, &img, "idle", false)?;
        cursor = make_cbt_cursor(0xA1, out_idle.server_gen, &out_idle.snapshot);

        // (b) Non-contiguous sparse Extent/Discard + full/sub-block exclusions + unaligned tail Extent.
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
        let out_sparse = cbt_step(
            sess,
            &img,
            cbt_cm(dirty_of(n1, &[1, 4, 7, 11, 12, 14, 16]), allocated.clone()),
            excl_sparse,
            Some(&cursor),
            128 * 1024,
            Some(&[1, 4, 11, 12, 16]),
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
        verify_file_restore(&w, sess, "wincbt", &out_sparse.snapshot, &expected_sparse, "sparse-tail", false)?;
        cursor = make_cbt_cursor(0xA1, out_sparse.server_gen, &out_sparse.snapshot);

        // (c) Unaligned final tail Discard (block 16 zeroed).
        img = expected_sparse;
        img[16 * cbt_bs_u..].fill(0);
        let out_tail = cbt_step(
            sess,
            &img,
            cbt_cm(dirty_of(n1, &[16]), allocated),
            ExclusionSet::empty(),
            Some(&cursor),
            256 * 1024,
            None,
        )?;
        ensure!(
            out_tail.used_cbt
                && out_tail.server_gen == 4
                && out_tail.stats.blocks_sent == 0
                && out_tail.stats.blocks_discarded == 1,
            "unexpected tail-discard CBT outcome: {out_tail:?}"
        );
        verify_file_restore(&w, sess, "wincbt", &out_tail.snapshot, &img, "tail-discard", false)?;
        cursor = make_cbt_cursor(0xA1, out_tail.server_gen, &out_tail.snapshot);

        // (d) Grow resync -> post-grow CBT -> shrink resync (older snapshot stays intact).
        let size_grow = 20 * u64::from(cbt_bs) + 777;
        img.resize(size_grow as usize, 0);
        img[16 * cbt_bs_u..17 * cbt_bs_u].fill(0xC1);
        img[18 * cbt_bs_u..19 * cbt_bs_u].fill(0xC2);
        img[20 * cbt_bs_u..].fill(0xC3);
        let alloc_grow = BlockMask::all_allocated(size_grow, cbt_bs);
        let out_grow =
            cbt_step(sess, &img, full_cm(alloc_grow.clone()), ExclusionSet::empty(), Some(&cursor), 256 * 1024, None)?;
        ensure!(!out_grow.used_cbt && out_grow.server_gen == 5);
        verify_file_restore(&w, sess, "wincbt", &out_grow.snapshot, &img, "grow", false)?;
        let grown_img = img.clone();
        cursor = make_cbt_cursor(0xA1, out_grow.server_gen, &out_grow.snapshot);

        img[19 * cbt_bs_u..20 * cbt_bs_u].fill(0xD1);
        img[20 * cbt_bs_u..].fill(0xD2);
        let out_post_grow = cbt_step(
            sess,
            &img,
            cbt_cm(dirty_of(block_count(size_grow, cbt_bs), &[19, 20]), alloc_grow),
            ExclusionSet::empty(),
            Some(&cursor),
            256 * 1024,
            None,
        )?;
        ensure!(out_post_grow.used_cbt && out_post_grow.server_gen == 6 && out_post_grow.stats.blocks_sent == 2);
        verify_file_restore(&w, sess, "wincbt", &out_post_grow.snapshot, &img, "post-grow-cbt", false)?;

        let size_shrink = 10 * u64::from(cbt_bs) + 333;
        img.truncate(size_shrink as usize);
        img[10 * cbt_bs_u..].fill(0xE4);
        let out_shrink = cbt_step(
            sess,
            &img,
            full_cm(BlockMask::all_allocated(size_shrink, cbt_bs)),
            ExclusionSet::empty(),
            None,
            256 * 1024,
            None,
        )?;
        ensure!(!out_shrink.used_cbt && out_shrink.server_gen == 7);
        verify_file_restore(&w, sess, "wincbt", &out_shrink.snapshot, &img, "shrink", false)?;
        verify_file_restore(&w, sess, "wincbt", &out_grow.snapshot, &grown_img, "grow-after-shrink", false)?;
        Ok(())
    })?;

    w.reap_netds();
    Ok(())
}

fn t_svc_net_child_disk_backup_and_restore() -> anyhow::Result<()> {
    use std::fs::OpenOptions;

    use strata_blockio::hash::block_count;
    use strata_disk::layout::{ONE_MIB, PartitionRole};
    use strata_disk::plan::{DiskRestoreMode, DiskRestoreOptions, FileDiskBackend};
    use strata_proto::crypto::RestoreToken;
    use strata_proto::msg::SourceKind;
    use strata_svc::backup::{ClientAuth, NetSession, PlannedPartitionBackup, run_planned_disk_backup};
    use strata_svc::bitmap::BlockMask;
    use strata_svc::restore::{FileRestoreTarget, run_partition_restore};
    use strata_svc::tracker::ChangeMap;

    let w = World::new()?;
    let rw_seed = w.seed("nas.key")?;
    let (dbs, dbs_u) = (65_536u32, 65_536usize);
    let (esp_len, os_len, disk_size) = (2 * u64::from(dbs), 4 * u64::from(dbs), 8 * ONE_MIB);
    let layout = gpt_layout(
        disk_size,
        0x31,
        vec![
            part_record("p1_esp", 1, PartitionRole::Esp, ONE_MIB, esp_len, 0x41, 0),
            part_record("p2_os", 2, PartitionRole::WindowsOs, 2 * ONE_MIB, os_len, 0x42, 0),
        ],
    );

    let mut esp_img = vec![0xE1u8; esp_len as usize];
    let mut os_img = make_block_image(os_len as usize, dbs_u, 0x51);
    let os_alloc = BlockMask::all_allocated(os_len, dbs);

    let (ds1, ds2) = with_svc_session(&w, &ClientAuth::Seed(rw_seed.clone()), |sess| {
        let full_map = |len| ChangeMap {
            dirty_blocks: BlockMask::all_set(block_count(len, dbs)),
            allocated_blocks: None,
            full_resync: true,
        };
        let push_disk = |sess: &mut NetSession<DuplexPipe, DuplexPipe>,
                         parts: Vec<PlannedPartitionBackup>,
                         esp: &[u8],
                         os: &[u8]| {
            run_planned_disk_backup(sess, "windisk", &layout, Some(900), parts, 128 * 1024, None, |part, _, _| {
                match part {
                    "p1_esp" => Ok(SliceSource(esp)),
                    "p2_os" => Ok(SliceSource(os)),
                    _ => unreachable!(),
                }
            })
        };

        let out1 = push_disk(
            sess,
            vec![
                planned_part("p1_esp", esp_len, dbs, full_map(esp_len), None),
                planned_part(
                    "p2_os",
                    os_len,
                    dbs,
                    ChangeMap { dirty_blocks: os_alloc.clone(), allocated_blocks: None, full_resync: true },
                    None,
                ),
            ],
            &esp_img,
            &os_img,
        )?;
        ensure!(!out1.used_cbt && out1.server_gen == 1);

        esp_img[0..dbs_u].fill(0xE9);
        os_img[2 * dbs_u..3 * dbs_u].fill(0x99);
        let mut dirty_os = BlockMask::empty(block_count(os_len, dbs));
        dirty_os.set(2);
        let cursor1 = make_cbt_cursor(0xA2, out1.server_gen, &out1.snapshot);
        let out2 = push_disk(
            sess,
            vec![
                planned_part("p1_esp", esp_len, dbs, full_map(esp_len), None),
                planned_part(
                    "p2_os",
                    os_len,
                    dbs,
                    ChangeMap { dirty_blocks: dirty_os, allocated_blocks: Some(os_alloc), full_resync: false },
                    Some(cursor1),
                ),
            ],
            &esp_img,
            &os_img,
        )?;
        ensure!(out2.used_cbt && out2.server_gen == 2);
        let sources = sess.list_sources()?;
        ensure!(sources.iter().any(|s| s.name == "windisk" && s.kind == SourceKind::Disk && s.snapshots == 2));
        Ok((out1.snapshot, out2.snapshot))
    })?;

    let cancel = Arc::new(AtomicBool::new(false));
    let disk_img_path = w.path("svc-disk-restore.img");
    let disk_file = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&disk_img_path)?;
    let mut backend = FileDiskBackend::new(disk_file, disk_size, 512, Arc::clone(&cancel))?;

    let tok_str = w.issue_token()?;
    let token = RestoreToken::parse(&tok_str).map_err(anyhow::Error::msg)?;
    let full_opts =
        DiskRestoreOptions { mode: DiskRestoreMode::Full, verify: true, keep_guids: false, run_post_restore: false };
    let delta_opts =
        DiskRestoreOptions { mode: DiskRestoreMode::Delta, verify: true, keep_guids: true, run_post_restore: false };

    with_svc_session(&w, &ClientAuth::RestoreToken(token), |ro_sess| {
        let err = e2e_disk_restore(ro_sess, "windisk", &ds2, &mut backend, &full_opts, true, &cancel)
            .expect_err("RestoreOnly disk --replace must fail");
        ensure!(err.to_string().contains("--replace requires a ReadWrite key"), "{err}");

        let full_st = e2e_disk_restore(ro_sess, "windisk", &ds2, &mut backend, &full_opts, false, &cancel)?;
        ensure!(full_st.partitions_restored == 2 && full_st.total_verify.is_some());
        let disk_bytes = std::fs::read(&disk_img_path)?;
        ensure!(&disk_bytes[ONE_MIB as usize..ONE_MIB as usize + esp_len as usize] == esp_img.as_slice());
        ensure!(&disk_bytes[2 * ONE_MIB as usize..2 * ONE_MIB as usize + os_len as usize] == os_img.as_slice());

        let delta_st = e2e_disk_restore(ro_sess, "windisk", &ds2, &mut backend, &delta_opts, false, &cancel)?;
        ensure!(delta_st.total_restore.blocks_written == 0 && delta_st.total_verify.is_some());

        let part_path = w.path("svc-disk-p2.img");
        let mut part_target = FileRestoreTarget::new(&part_path, Arc::clone(&cancel));
        run_partition_restore(ro_sess, "windisk", &ds2, "p2_os", &mut part_target, false, true, &cancel)?;
        ensure!(std::fs::read(&part_path)? == os_img);
        Ok(())
    })?;

    with_svc_session(&w, &ClientAuth::Seed(rw_seed), |rw_sess| {
        let st = e2e_disk_restore(rw_sess, "windisk", &ds1, &mut backend, &delta_opts, true, &cancel)?;
        ensure!(st.total_restore.blocks_written == 2 && st.total_verify.is_some());
        ensure!(
            w.server.get_prop("tank/strata/nas/blk", "strata:rebase:windisk")?.is_some(),
            "ReadWrite disk --replace did not record strata:rebase:windisk"
        );
        Ok(())
    })?;

    w.reap_netds();
    Ok(())
}

// Locate sibling binaries in `target/<profile>` across both legacy `.../deps/<exe>`
// and Cargo 1.98+ `.../build/<pkg>/<hash>/out/<exe>` layouts without walking above `<profile>`.
fn find_target_bin(stem: &str) -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("current_exe")?;
    let name = format!("{stem}{}", std::env::consts::EXE_SUFFIX);
    let profile_dir = exe.parent().and_then(|dir| {
        if dir.file_name().is_some_and(|f| f == "deps") {
            dir.parent()
        } else if dir.file_name().is_some_and(|f| f == "out") {
            let build = dir.parent()?.parent()?.parent()?;
            build.file_name().is_some_and(|f| f == "build").then(|| build.parent()).flatten()
        } else {
            None
        }
    });
    for dir in exe.parent().into_iter().chain(profile_dir) {
        let cand = dir.join(&name);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    bail!(
        "compiled {name} binary not found near {} (run `cargo build --workspace` or `cargo test --workspace`)",
        exe.display()
    )
}

fn run_bin(bin: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> anyhow::Result<(ExitStatus, String, String)> {
    use std::io::Write as _;
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = if let Some(input) = stdin_bytes {
        let mut child = cmd.stdin(Stdio::piped()).spawn()?;
        child.stdin.take().unwrap().write_all(input)?;
        child.wait_with_output()?
    } else {
        cmd.stdin(Stdio::null()).output()?
    };
    Ok((
        out.status,
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

fn run_bin_ok(bin: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> anyhow::Result<(String, String)> {
    let (st, stdout, stderr) = run_bin(bin, args, stdin_bytes)?;
    ensure!(st.success(), "{} {:?} failed ({st}):\nstdout={stdout}\nstderr={stderr}", bin.display(), args);
    Ok((stdout, stderr))
}

fn gpt_layout(
    disk_size_bytes: u64,
    disk_guid_byte: u8,
    partitions: Vec<strata_disk::layout::PartitionRecord>,
) -> strata_disk::DiskLayout {
    strata_disk::DiskLayout {
        version: strata_disk::layout::DISK_LAYOUT_VERSION,
        style: strata_disk::layout::PartitionStyle::Gpt,
        disk_size_bytes,
        logical_sector_size: 512,
        physical_sector_size: 4096,
        disk_guid: Some([disk_guid_byte; 16]),
        mbr_signature: None,
        mbr_boot_code_hex: None,
        was_dynamic_system_disk: false,
        partitions,
    }
}

fn part_record(
    part_name: &str,
    partition_number: u32,
    role: strata_disk::layout::PartitionRole,
    start_offset: u64,
    length_bytes: u64,
    guid_byte: u8,
    gpt_attributes: u64,
) -> strata_disk::layout::PartitionRecord {
    use strata_disk::layout::{GPT_TYPE_BASIC_DATA, GPT_TYPE_ESP, GPT_TYPE_MSR, GPT_TYPE_WINRE, PartitionRole};
    let (filesystem, gpt_type_guid, gpt_name) = match role {
        PartitionRole::Esp => (Some("FAT32"), GPT_TYPE_ESP, "EFI system partition"),
        PartitionRole::Msr => (None, GPT_TYPE_MSR, "Microsoft reserved partition"),
        PartitionRole::WinRe => (Some("NTFS"), GPT_TYPE_WINRE, "WinRE"),
        _ => (Some("NTFS"), GPT_TYPE_BASIC_DATA, "Basic data partition"),
    };
    strata_disk::layout::PartitionRecord {
        part_name: part_name.into(),
        partition_number,
        role,
        start_offset,
        length_bytes,
        filesystem: filesystem.map(str::to_string),
        gpt_type_guid: Some(gpt_type_guid),
        gpt_part_guid: Some([guid_byte; 16]),
        gpt_attributes,
        gpt_name: gpt_name.into(),
        mbr_type: None,
        mbr_bootable: false,
        backup_volume_guid: None,
    }
}

fn make_four_part_disk_fixture(bs: u32) -> (strata_disk::DiskLayout, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    use strata_disk::layout::{ONE_MIB, PartitionRole};

    let bs_u = bs as usize;
    let mut p1_esp = make_block_image(ONE_MIB as usize, bs_u, 0x11);
    p1_esp[3 * bs_u..4 * bs_u].fill(0);
    // 2 MiB (2 L1 groups of 16 * 64 KiB blocks) so checkpoint/resume tests span group 0 and group 1.
    let mut p2_msr = make_block_image((2 * ONE_MIB) as usize, bs_u, 0x22);
    p2_msr[5 * bs_u..6 * bs_u].fill(0);
    let mut p3_os = make_block_image((2 * ONE_MIB) as usize, bs_u, 0x33);
    p3_os[2 * bs_u..4 * bs_u].fill(0);
    let mut p4_winre = make_block_image(ONE_MIB as usize, bs_u, 0x44);
    p4_winre[bs_u..2 * bs_u].fill(0);

    let layout = gpt_layout(
        16 * ONE_MIB,
        0x71,
        vec![
            part_record("p1_esp", 1, PartitionRole::Esp, ONE_MIB, p1_esp.len() as u64, 0x81, 0),
            part_record("p2_msr", 2, PartitionRole::Msr, 2 * ONE_MIB, p2_msr.len() as u64, 0x82, 0x8000_0000_0000_0000),
            part_record("p3_os", 3, PartitionRole::WindowsOs, 4 * ONE_MIB, p3_os.len() as u64, 0x83, 0),
            part_record(
                "p4_winre",
                4,
                PartitionRole::WinRe,
                6 * ONE_MIB,
                p4_winre.len() as u64,
                0x84,
                0x8000_0000_0000_0001,
            ),
        ],
    );
    (layout, p1_esp, p2_msr, p3_os, p4_winre)
}

fn push_blocks(
    s: &mut strata_proto::Session,
    data: &[u8],
    bs: u32,
    range: std::ops::Range<usize>,
) -> anyhow::Result<()> {
    use strata_blockio::hash::{HASH_ZERO, canonical_hash};
    use strata_proto::msg::Msg;

    let bs_u = bs as usize;
    for i in range {
        let start = i * bs_u;
        let slice = &data[start..(start + bs_u).min(data.len())];
        let h = canonical_hash(slice);
        if h == HASH_ZERO {
            s.writer.send(&Msg::Discard { offset: start as u64, len: slice.len() as u64 })?;
        } else {
            s.writer.send(&Msg::Extent { offset: start as u64, data: slice.to_vec(), hashes: vec![h] })?;
        }
    }
    Ok(())
}

fn push_partition_full(s: &mut strata_proto::Session, part_name: &str, data: &[u8], bs: u32) -> anyhow::Result<bool> {
    use strata_blockio::hash::block_count;
    use strata_proto::msg::{BlockGeometry, Msg};

    let geom = BlockGeometry { size_bytes: data.len() as u64, block_size: bs };
    let in_progress = match s.call(&Msg::SelectPartition { part: part_name.into(), geometry: geom })? {
        Msg::PartitionReady { in_progress } => in_progress,
        other => bail!("expected PartitionReady for {part_name}, got {other:?}"),
    };
    let n = block_count(data.len() as u64, bs) as usize;
    push_blocks(s, data, bs, 0..n)?;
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

fn push_disk_gen(
    w: &World,
    seed: &Ed25519Seed,
    source: &str,
    layout: &strata_disk::DiskLayout,
    parts: &[(&str, &[u8])],
    bs: u32,
) -> anyhow::Result<String> {
    let (mut s, _) = w.connect(seed)?;
    let snap = push_disk_generation(&mut s, source, layout, parts, bs)?;
    let _ = s.close();
    Ok(snap)
}

fn t_strata_restore_binary_e2e() -> anyhow::Result<()> {
    use std::io::{Seek, SeekFrom, Write as _};

    use strata_disk::gpt::parse_gpt_from_sectors;
    use strata_disk::layout::{ONE_MIB, gpt_backup_reserved_sectors, gpt_first_usable_lba};

    let bin = find_target_bin("strata-restore")?;
    let w = World::new()?;
    let rw_seed = w.seed("nas.key")?;
    let bs = 65_536u32;

    let (layout, p1_esp, p2_msr, p3_os, p4_winre) = make_four_part_disk_fixture(bs);
    let snap = push_disk_gen(
        &w,
        &rw_seed,
        "sysdisk",
        &layout,
        &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os), ("p4_winre", &p4_winre)],
        bs,
    )?;

    let rec_cfg = w.path("recovery.json");
    std::fs::write(
        &rec_cfg,
        serde_json::to_vec_pretty(&serde_json::json!({
            "server": format!("127.0.0.1:{}", w.port),
            "serverPubkey": w.server_pubkey.encode(),
            "client": "nas"
        }))?,
    )?;
    let cfg_s = rec_cfg.to_str().unwrap();
    let token = w.issue_token()?;
    let rec_key = w.path("nas-recovery.key");
    let rec_s = rec_key.to_str().unwrap();

    let run_cfg = |extra: &[&str], stdin: Option<&[u8]>| {
        let mut args = vec!["--config", cfg_s];
        args.extend_from_slice(extra);
        run_bin(&bin, &args, stdin)
    };
    let run_cfg_ok = |extra: &[&str], stdin: Option<&[u8]>| {
        let mut args = vec!["--config", cfg_s];
        args.extend_from_slice(extra);
        run_bin_ok(&bin, &args, stdin)
    };

    let (src_stdout, _) = run_cfg_ok(&["--restore-token", &token, "sources"], None)?;
    ensure!(src_stdout.contains("sysdisk") && src_stdout.contains("Disk"), "sources: {src_stdout}");
    let (snap_stdout, _) = run_cfg_ok(&["--key-file", rec_s, "snapshots", "sysdisk"], None)?;
    ensure!(snap_stdout.contains(&snap), "missing snapshot {snap}");

    let larger_img = w.path("larger-restored.img");
    let larger_s = larger_img.to_str().unwrap();
    let larger_size = 24 * ONE_MIB;
    std::fs::File::create(&larger_img)?.set_len(larger_size)?;
    ensure!(
        !run_cfg(&["--restore-token", &token, "disk", "sysdisk", "latest", "--target", larger_s], None)?.0.success()
    );

    let (full_out, _) = run_cfg_ok(
        &["disk", "sysdisk", "latest", "--target", larger_s, "--restore-token", "-", "--verify", "--yes"],
        Some(format!("{}\n", token.as_str()).as_bytes()),
    )?;
    ensure!(full_out.contains("Verified:"), "missing verify summary");

    let disk_bytes = std::fs::read(&larger_img)?;
    ensure!(disk_bytes.len() as u64 == larger_size);
    let pri_len = (gpt_first_usable_lba(512) * 512) as usize;
    let bkp_len = (gpt_backup_reserved_sectors(512) * 512) as usize;
    let parsed =
        parse_gpt_from_sectors(512, larger_size, &disk_bytes[..pri_len], &disk_bytes[disk_bytes.len() - bkp_len..])?;
    ensure!(
        parsed.disk_size_bytes == larger_size && parsed.disk_guid != layout.disk_guid && parsed.partitions.len() == 4
    );
    for (got, orig) in parsed.partitions.iter().zip(&layout.partitions) {
        ensure!(got.gpt_part_guid != orig.gpt_part_guid, "partition {} kept old GUID", orig.part_name);
        ensure!(got.start_offset == orig.start_offset && got.length_bytes == orig.length_bytes);
    }
    let check_part_bytes = |bytes: &[u8]| -> anyhow::Result<()> {
        for (name, off, want) in [
            ("p1_esp", ONE_MIB, &p1_esp),
            ("p2_msr", 2 * ONE_MIB, &p2_msr),
            ("p3_os", 4 * ONE_MIB, &p3_os),
            ("p4_winre", 6 * ONE_MIB, &p4_winre),
        ] {
            ensure!(&bytes[off as usize..off as usize + want.len()] == want.as_slice(), "{name} mismatch");
        }
        Ok(())
    };
    check_part_bytes(&disk_bytes)?;

    {
        let mut f = std::fs::OpenOptions::new().write(true).open(&larger_img)?;
        for (off, byte) in
            [(4 * ONE_MIB, 0xEE), (4 * ONE_MIB + 2 * u64::from(bs), 0xDD), (ONE_MIB + u64::from(bs), 0xCC)]
        {
            f.seek(SeekFrom::Start(off))?;
            f.write_all(&vec![byte; bs as usize])?;
        }
    }
    let (delta_stdout, _) = run_cfg_ok(
        &["--key-file", rec_s, "disk", "sysdisk", &snap, "--target", larger_s, "--delta", "--verify", "--yes"],
        None,
    )?;
    ensure!(
        delta_stdout.contains("1 blocks written, 2 discarded, 93 unchanged"),
        "expected delta block-transfer savings in stdout:\n{delta_stdout}"
    );
    let after_delta = std::fs::read(&larger_img)?;
    check_part_bytes(&after_delta)?;
    let parsed_delta =
        parse_gpt_from_sectors(512, larger_size, &after_delta[..pri_len], &after_delta[after_delta.len() - bkp_len..])?;
    ensure!(parsed_delta.disk_guid == parsed.disk_guid, "Delta rollback must preserve existing Disk GUID");

    let part_out = w.path("extracted-p3-os.img");
    let part_s = part_out.to_str().unwrap();
    ensure!(
        !run_cfg(&["--restore-token", &token, "volume", "sysdisk", "latest", "--to", part_s, "--yes"], None)?
            .0
            .success()
    );
    run_cfg_ok(
        &[
            "--restore-token",
            &token,
            "volume",
            "sysdisk",
            "latest",
            "--partition",
            "p3_os",
            "--to",
            part_s,
            "--verify",
            "--yes",
        ],
        None,
    )?;
    ensure!(std::fs::read(&part_out)? == p3_os, "extracted p3_os bytes mismatch");

    w.reap_netds();
    Ok(())
}

fn t_disk_crash_resume_partition_removal_retention_and_forget() -> anyhow::Result<()> {
    use std::io::{Seek, SeekFrom, Write as _};

    use strata_blockio::hash::{GROUP_BLOCKS, block_count, canonical_hash, group_hash};
    use strata_proto::msg::{BlockGeometry, CommitMeta, Msg, SourceKind};

    let bin = find_target_bin("strata-restore")?;
    let mut w = World::with(|c| {
        c["clients"]["nas"]["keep"] = serde_json::json!(2);
        c["clients"]["nas"]["dailies"] = serde_json::json!(0);
    })?;
    let rw_seed = w.seed("nas.key")?;
    let bs = 65_536u32;
    let bs_u = bs as usize;

    let (layout_g1, mut p1_esp, mut p2_msr, mut p3_os, p4_winre) = make_four_part_disk_fixture(bs);

    let g1 = push_disk_gen(
        &w,
        &rw_seed,
        "sysdisk",
        &layout_g1,
        &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os), ("p4_winre", &p4_winre)],
        bs,
    )?;
    ensure!(g1.ends_with("-g1"), "{g1}");

    let mut layout_g2 = layout_g1.clone();
    layout_g2.partitions.retain(|p| p.part_name != "p4_winre");
    p3_os[0..bs_u].fill(0xA5);
    let g2 = push_disk_gen(
        &w,
        &rw_seed,
        "sysdisk",
        &layout_g2,
        &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os)],
        bs,
    )?;
    ensure!(g2.ends_with("-g2"), "{g2}");
    ensure!(w.server.exists("tank/strata/nas/blk/sysdisk/p4_winre")?);
    let p4_snaps = w.snap_names("tank/strata/nas/blk/sysdisk/p4_winre")?;
    ensure!(p4_snaps == vec![g1], "p4_winre should still hold g1: {p4_snaps:?}");

    let begin_disk = |s: &mut strata_proto::Session, expect_in_prog: bool| -> anyhow::Result<()> {
        let r = s.call(&Msg::BeginBackup {
            source: "sysdisk".into(),
            kind: SourceKind::Disk,
            raw: false,
            geometry: None,
            base_gen: None,
        })?;
        ensure!(matches!(r, Msg::Ready { server_gen: 2, in_progress, .. } if in_progress == expect_in_prog), "{r:?}");
        ensure!(matches!(s.call(&Msg::PutDiskLayout { layout: layout_g2.to_json_bytes()? })?, Msg::DiskLayoutAck));
        Ok(())
    };
    let select_part =
        |s: &mut strata_proto::Session, part: &str, len: usize, expect_in_prog: bool| -> anyhow::Result<()> {
            let geometry = BlockGeometry { size_bytes: len as u64, block_size: bs };
            let r = s.call(&Msg::SelectPartition { part: part.into(), geometry })?;
            ensure!(matches!(r, Msg::PartitionReady { in_progress } if in_progress == expect_in_prog), "{part}: {r:?}");
            Ok(())
        };
    let l1_of = |slice: &[u8]| group_hash(&slice.chunks(bs_u).map(canonical_hash).collect::<Vec<_>>());

    // Gen 3 crash mid-upload: finish p1_esp, checkpoint group 0 of p2_msr, then hard-crash server.
    p1_esp[0..bs_u].fill(0xB1);
    p2_msr[0..bs_u].fill(0xC2);
    p2_msr[(GROUP_BLOCKS as usize) * bs_u..(GROUP_BLOCKS as usize + 1) * bs_u].fill(0xC9);
    p3_os[bs_u..2 * bs_u].fill(0xD3);

    {
        let (mut s, _) = w.connect(&rw_seed)?;
        begin_disk(&mut s, false)?;
        ensure!(!push_partition_full(&mut s, "p1_esp", &p1_esp, bs)?);
        select_part(&mut s, "p2_msr", p2_msr.len(), false)?;
        push_blocks(&mut s, &p2_msr, bs, 0..(GROUP_BLOCKS as usize))?;
        ensure!(matches!(s.call_raw(&Msg::Checkpoint { seq: 1 })?, Msg::CheckpointAck { seq: 1 }));
        w.power_cut();
        drop(s);
    }
    ensure!(w.server.get_prop("tank/strata/nas/blk/sysdisk", "strata:in_progress")?.is_some());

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

    let g3 = {
        let (mut s, _) = w.connect(&rw_seed)?;
        begin_disk(&mut s, true)?;
        select_part(&mut s, "p1_esp", p1_esp.len(), true)?;
        match s.call(&Msg::HashRange { source: None, snapshot: None, level: 1, start_index: 0, count: 1 })? {
            Msg::HashRangeReply { hashes } => ensure!(hashes == vec![l1_of(&p1_esp)], "p1_esp L1 mismatch"),
            other => bail!("unexpected HashRange reply for p1_esp: {other:?}"),
        }

        select_part(&mut s, "p2_msr", p2_msr.len(), true)?;
        let split = GROUP_BLOCKS as usize * bs_u;
        match s.call(&Msg::HashRange { source: None, snapshot: None, level: 1, start_index: 0, count: 2 })? {
            Msg::HashRangeReply { hashes } => {
                ensure!(
                    hashes.len() == 2 && hashes[0] == l1_of(&p2_msr[..split]) && hashes[1] != l1_of(&p2_msr[split..])
                );
            }
            other => bail!("unexpected HashRange reply for p2_msr: {other:?}"),
        }
        let n_p2 = block_count(p2_msr.len() as u64, bs) as usize;
        push_blocks(&mut s, &p2_msr, bs, (GROUP_BLOCKS as usize)..n_p2)?;
        s.writer.flush()?;

        ensure!(!push_partition_full(&mut s, "p3_os", &p3_os, bs)?);
        let snap = match s.call(&Msg::Commit { generation: 3, meta: CommitMeta { interval_secs: Some(900) } })? {
            Msg::Committed { snapshot } => snapshot,
            other => bail!("expected Committed for Gen 3, got {other:?}"),
        };
        let _ = s.close();
        snap
    };
    ensure!(g3.ends_with("-g3"), "{g3}");

    ensure!(w.server.get_prop("tank/strata/nas/blk/sysdisk", "strata:in_progress")?.is_none());
    let disk_datasets = [
        "tank/strata/nas/blk/sysdisk",
        "tank/strata/nas/blk/sysdisk/p1_esp",
        "tank/strata/nas/blk/sysdisk/p2_msr",
        "tank/strata/nas/blk/sysdisk/p3_os",
    ];
    for ds in disk_datasets {
        let snaps = w.snap_names(ds)?;
        ensure!(snaps == vec![g3.clone()], "{ds} expected only [{g3}], got {snaps:?}");
        ensure!(w.server.holds(&format!("{ds}@{g3}"))? == vec!["strata-base".to_string()], "missing base hold on {ds}");
    }
    ensure!(!w.server.exists("tank/strata/nas/blk/sysdisk/p4_winre")?);

    let token = w.issue_token()?;
    let restored_g3 = w.path("resumed-g3.img");
    let (srv_addr, srv_pk) = (format!("127.0.0.1:{}", w.port), w.server_pubkey.encode());
    run_bin_ok(
        &bin,
        &[
            "--server",
            &srv_addr,
            "--server-pubkey",
            &srv_pk,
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
        ],
        None,
    )?;
    let g3_bytes = std::fs::read(&restored_g3)?;
    let one_mib = strata_disk::layout::ONE_MIB as usize;
    ensure!(&g3_bytes[one_mib..one_mib + p1_esp.len()] == p1_esp.as_slice(), "g3 p1_esp mismatch");
    ensure!(&g3_bytes[2 * one_mib..2 * one_mib + p2_msr.len()] == p2_msr.as_slice(), "g3 p2_msr rollback mismatch");
    ensure!(&g3_bytes[4 * one_mib..4 * one_mib + p3_os.len()] == p3_os.as_slice(), "g3 p3_os mismatch");

    let scfg = ServerConfig::load(&w.path("server.json"))?;
    admin::forget(&scfg, &w.server, "nas/sysdisk", true)?;
    for ds in disk_datasets {
        ensure!(!w.server.exists(ds)?, "forget left dataset {ds} behind");
    }

    w.reap_netds();
    Ok(())
}

fn t_vhdx_browse_block_and_disk_full_and_delta() -> anyhow::Result<()> {
    use strata_disk::layout::{ONE_MIB, PartitionStyle};
    use strata_disk::vhdx::VhdxFile;
    use strata_proto::crypto::{RestoreToken, Role};
    use strata_proto::msg::BlockGeometry;
    use strata_svc::backup::ClientAuth;
    use strata_svc::restore::materialize_browse_vhdx;

    let read_vhdx = |path: &Path, off: u64, len: usize| -> anyhow::Result<Vec<u8>> {
        let mut vf = VhdxFile::open_existing(path)?;
        let mut buf = vec![0u8; len];
        vf.read_at(off, &mut buf)?;
        Ok(buf)
    };

    let w = World::new()?;
    let rw_seed = w.seed("nas.key")?;
    let bs = 65_536u32;
    let bs_u = bs as usize;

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
        let o1 = e2e_block_backup(sess, "winvol", geom, Some(900), &vol_g1, 1024 * 1024)?;
        let o2 = e2e_block_backup(sess, "winvol", geom, Some(900), &vol_g2, 1024 * 1024)?;
        Ok((o1.snapshot, o2.snapshot))
    })?;

    let (layout, p1_esp, p2_msr, mut p3_os, p4_winre) = make_four_part_disk_fixture(bs);
    let p3_os_g1 = p3_os.clone();
    let disk_s1 = push_disk_gen(
        &w,
        &rw_seed,
        "sysdisk",
        &layout,
        &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os_g1), ("p4_winre", &p4_winre)],
        bs,
    )?;
    p3_os[bs_u..2 * bs_u].fill(0xC7);
    let disk_s2 = push_disk_gen(
        &w,
        &rw_seed,
        "sysdisk",
        &layout,
        &[("p1_esp", &p1_esp), ("p2_msr", &p2_msr), ("p3_os", &p3_os), ("p4_winre", &p4_winre)],
        bs,
    )?;

    let token_str = w.issue_token()?;
    let ro_auth = ClientAuth::RestoreToken(RestoreToken::parse_cli_arg(&token_str).map_err(anyhow::Error::msg)?);
    let cancel = Arc::new(AtomicBool::new(false));

    let vol_vhdx = w.path("browse-vol.vhdx");
    let (g1_disk_guid, g1_seq, g1_data_guid) = with_svc_session(&w, &ro_auth, |sess| {
        ensure!(sess.role() == Role::RestoreOnly);
        let r1 = materialize_browse_vhdx(sess, "winvol", Some(&vol_s1), None, None, &vol_vhdx, false, true, &cancel)?;
        ensure!(r1.snapshot == vol_s1 && r1.verified);
        let mut vf = VhdxFile::open_existing(&vol_vhdx)?;
        let gpt = vf.read_partition_layout()?;
        ensure!(gpt.style == PartitionStyle::Gpt && gpt.partitions.len() == 1);
        ensure!(gpt.partitions[0].start_offset == ONE_MIB && gpt.partitions[0].length_bytes == vol_size as u64);
        ensure!(read_vhdx(&vol_vhdx, ONE_MIB, vol_size)? == vol_g1, "block VHDX g1 payload mismatch");
        Ok((gpt.disk_guid, vf.sequence_number(), vf.data_write_guid()))
    })?;

    with_svc_session(&w, &ro_auth, |sess| {
        let r2 = materialize_browse_vhdx(sess, "winvol", None, None, None, &vol_vhdx, true, true, &cancel)?;
        ensure!(r2.snapshot == vol_s2 && r2.verified);
        ensure!(r2.restore_stats.blocks_written == 1 && r2.restore_stats.blocks_discarded == 1);
        ensure!(r2.restore_stats.blocks_unchanged > 0);
        let mut vf = VhdxFile::open_existing(&vol_vhdx)?;
        ensure!(vf.sequence_number() > g1_seq && vf.data_write_guid() != g1_data_guid);
        ensure!(vf.read_partition_layout()?.disk_guid != g1_disk_guid, "delta refresh must rotate synthetic Disk GUID");
        ensure!(read_vhdx(&vol_vhdx, ONE_MIB, vol_size)? == vol_g2, "block VHDX g2 delta payload mismatch");

        let vol_4k = w.path("browse-vol-4k.vhdx");
        materialize_browse_vhdx(sess, "winvol", Some(&vol_s2), None, Some(4096), &vol_4k, false, false, &cancel)?;
        ensure!(VhdxFile::open_existing(&vol_4k)?.logical_sector_size() == 4096);
        Ok(())
    })?;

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
        let gpt = VhdxFile::open_existing(&disk_vhdx)?.read_partition_layout()?;
        ensure!(gpt.disk_guid != layout.disk_guid && gpt.partitions.len() == 4);
        ensure!(read_vhdx(&disk_vhdx, 4 * ONE_MIB, p3_os_g1.len())? == p3_os_g1, "whole-disk VHDX g1 p3_os mismatch");
        Ok(())
    })?;

    with_svc_session(&w, &ro_auth, |sess| {
        let r2 = materialize_browse_vhdx(sess, "sysdisk", Some("latest"), None, None, &disk_vhdx, true, true, &cancel)?;
        ensure!(r2.snapshot == disk_s2 && r2.verified);
        ensure!(r2.restore_stats.blocks_written == 1 && r2.restore_stats.blocks_unchanged > 0);
        ensure!(read_vhdx(&disk_vhdx, ONE_MIB, p1_esp.len())? == p1_esp);
        ensure!(read_vhdx(&disk_vhdx, 4 * ONE_MIB, p3_os.len())? == p3_os);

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
        let pgpt = VhdxFile::open_existing(&part_vhdx)?.read_partition_layout()?;
        ensure!(pgpt.partitions.len() == 1 && pgpt.partitions[0].start_offset == ONE_MIB);
        ensure!(read_vhdx(&part_vhdx, ONE_MIB, p3_os.len())? == p3_os, "partition browse VHDX payload mismatch");
        Ok(())
    })?;

    let cli_bin = find_target_bin("strata-cli")?;
    let cli_vhdx = w.path("cli-browse.vhdx");
    let (srv_addr, srv_pk) = (format!("127.0.0.1:{}", w.port), w.server_pubkey.encode());
    run_bin_ok(
        &cli_bin,
        &[
            "browse",
            "winvol",
            "--out",
            cli_vhdx.to_str().unwrap(),
            "--no-mount",
            "--verify",
            "--server",
            &srv_addr,
            "--server-pubkey",
            &srv_pk,
            "--client",
            "nas",
            "--restore-token",
            &token_str,
        ],
        None,
    )?;
    ensure!(read_vhdx(&cli_vhdx, ONE_MIB, vol_size)? == vol_g2, "strata-cli browse VHDX payload mismatch");

    w.reap_netds();
    Ok(())
}

fn t_svc_file_source_cbt_delta_and_sparse_restore() -> anyhow::Result<()> {
    use strata_blockio::resync::ResyncSource;
    use strata_proto::msg::BlockGeometry;
    use strata_svc::backup::{BlockBackupOutcome, ClientAuth, NetSession, run_planned_file_backup};
    use strata_svc::bitmap::BlockMask;
    use strata_svc::file_cbt::{FileDirtyPlan, RetrievalExtent, intersect_extents_with_dirty_bitmap};
    use strata_svc::tracker::PersistedCbtState;

    struct CountingFileSrc<'a> {
        image: &'a [u8],
        block_size: u32,
        reads: Arc<Mutex<Vec<u64>>>,
    }

    impl ResyncSource for CountingFileSrc<'_> {
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            let bs = u64::from(self.block_size);
            let mut log = self.reads.lock().unwrap();
            log.extend((offset / bs)..=((offset + buf.len() as u64 - 1) / bs));
            drop(log);
            let off = offset as usize;
            buf.copy_from_slice(&self.image[off..off + buf.len()]);
            Ok(())
        }
    }

    let w = World::new()?;
    let rw_seed = w.seed("nas.key")?;
    let (bs, clus) = (65_536u32, 4_096u64);
    let (bs_u, cpb) = (bs as usize, u64::from(bs) / clus);

    let run_file_gen = |sess: &mut NetSession<DuplexPipe, DuplexPipe>,
                        img: &[u8],
                        plan: Option<FileDirtyPlan>,
                        cursor: Option<&PersistedCbtState>|
     -> anyhow::Result<(BlockBackupOutcome, Vec<u64>)> {
        let reads = Arc::new(Mutex::new(Vec::new()));
        let geom = BlockGeometry { size_bytes: img.len() as u64, block_size: bs };
        let out = run_planned_file_backup(sess, "vmfile", geom, Some(900), plan, cursor, 256 * 1024, None, || {
            Ok(CountingFileSrc { image: img, block_size: bs, reads: Arc::clone(&reads) })
        })?;
        let log = std::mem::take(&mut *reads.lock().unwrap());
        Ok((out, log))
    };

    with_svc_session(&w, &ClientAuth::Seed(rw_seed), |sess| {
        // 36 * 64 KiB + 1234 B (37 blocks, 3 L1 groups); group 1 (blocks 16..32) is all-sparse.
        let size1 = 36 * u64::from(bs) + 1_234;
        let mut img = vec![0u8; size1 as usize];
        for (b, fill) in [(0, 0x10), (1, 0x11), (2, 0x12), (3, 0x13), (4, 0x14), (8, 0x18), (33, 0x33)] {
            img[b * bs_u..(b + 1) * bs_u].fill(fill);
        }
        img[36 * bs_u..].fill(0x36);

        let (out1, _) = run_file_gen(sess, &img, None, None)?;
        ensure!(!out1.used_cbt && out1.server_gen == 1);
        let cursor1 = make_cbt_cursor(0xA3, out1.server_gen, &out1.snapshot);

        // Gen 2 CBT: block 1 mutated, block 2 moved dirty (dedup), block 8 moved clean (ReFS clone dedup),
        // block 3 newly punched sparse hole (0 reads), block 4 zeroed in place, blocks 16..32 L1-zero skip.
        img[bs_u..2 * bs_u].fill(0xA1);
        img[3 * bs_u..5 * bs_u].fill(0);

        let extents1 = vec![
            ext(0, 1, Some(10), cpb),
            ext(1, 1, Some(11), cpb),
            ext(2, 1, Some(12), cpb),
            ext(3, 1, Some(13), cpb),
            ext(4, 1, Some(14), cpb),
            ext(5, 3, None, cpb),
            ext(8, 1, Some(18), cpb),
            ext(9, 24, None, cpb),
            ext(33, 1, Some(33), cpb),
            ext(34, 2, None, cpb),
            RetrievalExtent { vcn_start: 36 * cpb, cluster_count: 1, lcn: Some(36 * cpb) },
        ];
        let mut extents2 = extents1.clone();
        extents2[2] = ext(2, 1, Some(50), cpb);
        extents2[3] = ext(3, 1, None, cpb);
        extents2[6] = ext(8, 1, Some(51), cpb);

        let mut vol_dirty2 = BlockMask::empty(64);
        for vb in [11, 14, 50] {
            vol_dirty2.set(vb);
        }
        let plan2 =
            intersect_extents_with_dirty_bitmap(size1, size1, bs, clus, &extents2, &extents1, size1, &vol_dirty2);
        ensure!(plan2.candidate_dirty.iter_set().collect::<Vec<_>>() == vec![1, 2, 4, 8]);
        ensure!(plan2.newly_sparse.iter_set().collect::<Vec<_>>() == vec![3]);

        let (out2, reads2) = run_file_gen(sess, &img, Some(plan2), Some(&cursor1))?;
        ensure!(
            out2.used_cbt
                && out2.server_gen == 2
                && out2.stats.blocks_sent == 1
                && out2.stats.blocks_discarded == 2
                && out2.stats.groups_compared == 1
                && out2.stats.groups_matched == 0,
            "unexpected gen 2 file CBT stats: {out2:?}"
        );
        ensure!(reads2 == vec![1, 2, 4, 8], "sparse holes must incur zero local disk reads; got {reads2:?}");
        let r2 = verify_file_restore(&w, sess, "vmfile", &out2.snapshot, &img, "g2", true)?;
        ensure!(r2.blocks_discarded >= 20, "expected sparse discards on restore: {r2:?}");
        let cursor2 = make_cbt_cursor(0xA3, out2.server_gen, &out2.snapshot);

        // Gen 3 growth across partial tail block 36 on a clean volume bitmap.
        let size3 = 40 * u64::from(bs) + 500;
        img.resize(size3 as usize, 0);
        img[36 * bs_u + 1_234..37 * bs_u].fill(0xB6);
        img[38 * bs_u..39 * bs_u].fill(0xB8);
        img[40 * bs_u..].fill(0xBA);
        let mut extents3 = extents2.clone();
        extents3.pop();
        extents3.extend([
            ext(36, 1, Some(36), cpb),
            ext(37, 1, None, cpb),
            ext(38, 1, Some(38), cpb),
            ext(39, 1, None, cpb),
            RetrievalExtent { vcn_start: 40 * cpb, cluster_count: 1, lcn: Some(40 * cpb) },
        ]);
        let plan3 = intersect_extents_with_dirty_bitmap(
            size3,
            size1,
            bs,
            clus,
            &extents3,
            &extents2,
            size3,
            &BlockMask::empty(64),
        );
        ensure!(plan3.candidate_dirty.iter_set().collect::<Vec<_>>() == vec![36, 38, 40]);
        ensure!(!plan3.newly_sparse.has_any_set());

        let (out3, reads3) = run_file_gen(sess, &img, Some(plan3), Some(&cursor2))?;
        ensure!(
            out3.used_cbt && out3.server_gen == 3 && out3.stats.blocks_sent == 3 && out3.stats.blocks_discarded == 0,
            "unexpected gen 3 growth CBT stats: {out3:?}"
        );
        ensure!(reads3 == vec![36, 38, 40]);
        let img3 = img.clone();
        verify_file_restore(&w, sess, "vmfile", &out3.snapshot, &img3, "g3-grow", true)?;
        let cursor3 = make_cbt_cursor(0xA3, out3.server_gen, &out3.snapshot);

        // Gen 4 shrink mutating only block 0 via CBT fast path; older snapshot stays intact.
        let size4 = 12 * u64::from(bs) + 777;
        img.truncate(size4 as usize);
        img[0..bs_u].fill(0xD0);
        let mut vol_dirty4 = BlockMask::empty(64);
        vol_dirty4.set(10);
        let plan4 =
            intersect_extents_with_dirty_bitmap(size4, size3, bs, clus, &extents3, &extents3, size4, &vol_dirty4);
        ensure!(plan4.candidate_dirty.iter_set().collect::<Vec<_>>() == vec![0]);
        ensure!(!plan4.newly_sparse.has_any_set());

        let (out4, reads4) = run_file_gen(sess, &img, Some(plan4), Some(&cursor3))?;
        ensure!(
            out4.used_cbt && out4.server_gen == 4 && out4.stats.blocks_sent == 1 && out4.stats.blocks_discarded == 0,
            "unexpected gen 4 shrink CBT stats: {out4:?}"
        );
        ensure!(reads4 == vec![0]);
        verify_file_restore(&w, sess, "vmfile", &out4.snapshot, &img, "g4-shrink", true)?;
        verify_file_restore(&w, sess, "vmfile", &out3.snapshot, &img3, "g3-after-shrink", true)?;
        Ok(())
    })?;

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

struct TestArgs {
    list: bool,
    exact: bool,
    ignored_only: bool,
    test_threads: Option<usize>,
    filters: Vec<String>,
    skips: Vec<String>,
}

fn parse_positive_threads(val: &str, label: &str) -> anyhow::Result<usize> {
    let n: usize = val.parse().with_context(|| format!("invalid {label} value {val:?}"))?;
    ensure!(n > 0, "{label} must be >= 1");
    Ok(n)
}

fn resolve_test_threads(flag: Option<usize>) -> anyhow::Result<usize> {
    if let Some(n) = flag {
        return Ok(n);
    }
    if let Ok(val) = std::env::var("RUST_TEST_THREADS") {
        return parse_positive_threads(&val, "RUST_TEST_THREADS");
    }
    Ok(std::thread::available_parallelism().map(usize::from).unwrap_or(1).min(4))
}

fn parse_test_args(args: impl IntoIterator<Item = String>) -> anyhow::Result<TestArgs> {
    let mut out = TestArgs {
        list: false,
        exact: false,
        ignored_only: false,
        test_threads: None,
        filters: Vec::new(),
        skips: Vec::new(),
    };
    let mut it = args.into_iter();
    let mut positional_only = false;
    while let Some(arg) = it.next() {
        if positional_only {
            out.filters.push(arg);
            continue;
        }
        if arg == "--" {
            positional_only = true;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--skip=") {
            out.skips.push(val.to_string());
            continue;
        }
        if let Some(val) = arg.strip_prefix("--test-threads=") {
            out.test_threads = Some(parse_positive_threads(val, "--test-threads")?);
            continue;
        }
        if let Some((flag, _)) = arg.split_once('=')
            && matches!(flag, "--format" | "--color" | "--logfile")
        {
            continue;
        }
        match arg.as_str() {
            "--list" => out.list = true,
            "--exact" => out.exact = true,
            "--ignored" => out.ignored_only = true,
            "--include-ignored" | "--nocapture" | "--no-capture" | "--quiet" | "-q" | "--show-output" => {}
            "--skip" => out.skips.push(it.next().context("missing value for --skip")?),
            "--test-threads" => {
                let val = it.next().context("missing value for --test-threads")?;
                out.test_threads = Some(parse_positive_threads(&val, "--test-threads")?);
            }
            "--format" | "--color" | "--logfile" => {
                it.next().with_context(|| format!("missing value for {arg}"))?;
            }
            s if s.starts_with('-') => bail!("unrecognized test option {s:?}"),
            _ => out.filters.push(arg),
        }
    }
    Ok(out)
}

fn name_matches(name: &str, pat: &str, exact: bool) -> bool {
    if exact { name == pat } else { name.contains(pat) }
}

type TestFn = fn() -> anyhow::Result<()>;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("net-child") {
        strata_client::init_logging();
        // SAFETY: Single-threaded startup in the `net-child` helper process before spawning any
        // threads or opening any fds >= 3.
        let r = unsafe { strata_client::spawn::net_child_socket() }.and_then(|s| strata_client::net::serve(s, None));
        std::process::exit(if r.is_ok() { 0 } else { 1 });
    }
    if std::env::args().nth(1).as_deref() == Some("netd-worker") {
        strata_netd::init_logging();
        // SAFETY: Called once during single-threaded startup in the `netd-worker` helper process
        // before spawning any threads or owning/borrowing any fds >= 3.
        let r = parse_worker_fds().and_then(|(tcp_fd, zfsd_fd)| unsafe { strata_netd::run_worker(tcp_fd, zfsd_fd) });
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
        ("client_block_file_fresh_tick_does_not_cache_stat", t_client_block_file_fresh_tick_does_not_cache_stat),
        ("client_block_crash_after_checkpoint_resumes", t_client_block_crash_after_checkpoint_resumes),
        ("svc_net_child_block_and_corrupt", t_svc_net_child_block_and_corrupt),
        ("svc_net_child_cbt_and_resize", t_svc_net_child_cbt_and_resize),
        ("svc_net_child_disk_backup_and_restore", t_svc_net_child_disk_backup_and_restore),
        ("strata_restore_binary_e2e", t_strata_restore_binary_e2e),
        (
            "disk_crash_resume_partition_removal_retention_and_forget",
            t_disk_crash_resume_partition_removal_retention_and_forget,
        ),
        ("vhdx_browse_block_and_disk_full_and_delta", t_vhdx_browse_block_and_disk_full_and_delta),
        ("svc_file_source_cbt_delta_and_sparse_restore", t_svc_file_source_cbt_delta_and_sparse_restore),
    ];
    let args = match parse_test_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let mut selected: Vec<(&str, TestFn)> = Vec::new();
    for &(name, f) in tests {
        if args.ignored_only {
            continue;
        }
        if !args.filters.is_empty() && !args.filters.iter().any(|x| name_matches(name, x, args.exact)) {
            continue;
        }
        if args.skips.iter().any(|x| name_matches(name, x, args.exact)) {
            continue;
        }
        selected.push((name, f));
    }
    if args.list {
        for (name, _) in selected {
            println!("{name}: test");
        }
        return;
    }
    let filtered_out = tests.len() - selected.len();
    if selected.is_empty() {
        eprintln!(
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; {filtered_out} filtered out; finished in 0.00s"
        );
        return;
    }
    let threads = match resolve_test_threads(args.test_threads) {
        Ok(n) => n.min(selected.len()),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let suite_start = Instant::now();
    let next_idx = AtomicUsize::new(0);
    let passed = AtomicUsize::new(0);
    let failures: Mutex<Vec<(usize, &str)>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                use std::fmt::Write as _;
                use std::io::Write as _;
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(&(name, f)) = selected.get(idx) else {
                        return;
                    };
                    let _ = take_test_log();
                    let t = Instant::now();
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
                    let elapsed = t.elapsed();
                    let mut buf = String::new();
                    for line in take_test_log() {
                        buf.push_str(&line);
                        buf.push('\n');
                    }
                    match outcome {
                        Ok(Ok(())) => {
                            passed.fetch_add(1, Ordering::Relaxed);
                            let _ = writeln!(buf, "test {name} ... ok ({elapsed:.1?})");
                        }
                        Ok(Err(e)) => {
                            failures.lock().unwrap().push((idx, name));
                            let _ = writeln!(buf, "test {name} ... FAILED ({elapsed:.1?})\n{e:#}");
                        }
                        Err(payload) => {
                            failures.lock().unwrap().push((idx, name));
                            let msg = payload
                                .downcast_ref::<&str>()
                                .copied()
                                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                                .unwrap_or("non-string panic");
                            let _ = writeln!(buf, "test {name} ... FAILED ({elapsed:.1?})\npanicked: {msg}");
                        }
                    }
                    let mut stderr = std::io::stderr().lock();
                    let _ = stderr.write_all(buf.as_bytes());
                }
            });
        }
    });
    let mut failed = failures.into_inner().unwrap();
    failed.sort_by_key(|&(idx, _)| idx);
    let passed = passed.load(Ordering::Relaxed);
    let failed_count = failed.len();
    if !failed.is_empty() {
        eprintln!("\nfailures:");
        for &(_, name) in &failed {
            eprintln!("    {name}");
        }
    }
    eprintln!(
        "test result: {}. {passed} passed; {failed_count} failed; 0 ignored; 0 measured; {filtered_out} filtered out; finished in {:.2}s",
        if failed_count == 0 { "ok" } else { "FAILED" },
        suite_start.elapsed().as_secs_f64()
    );
    if failed_count > 0 {
        std::process::exit(1);
    }
}
