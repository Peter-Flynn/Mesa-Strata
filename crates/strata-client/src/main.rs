use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::{Parser, Subcommand};
use strata_client::block_backup::{BlockBackupOpts, backup_block};
use strata_client::block_restore::{BlockRestoreOpts, restore_block};
use strata_client::config::ClientConfig;
use strata_client::net::{NetClient, Settings, serve};
use strata_client::{backup, interval, restore, spawn};
use strata_proto::local::LocalSock;
use strata_proto::msg::{SourceKind, format_snapshots_table};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "strata", about = "Strata backup client")]
struct Args {
    #[arg(long, default_value = "/etc/strata/client.json")]
    config: PathBuf,
    /// Override the client's Ed25519 private key file (e.g. an offline recovery key).
    #[arg(long, conflicts_with = "restore_token")]
    key_file: Option<PathBuf>,
    /// Authenticate with an ephemeral Crockford Base32 restore token ("-" reads from stdin).
    #[arg(long)]
    restore_token: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Backs up one source (dataset, file, or raw block device; the timer unit runs this).
    Backup {
        source: String,
        /// Start a network-half child instead of using the socket-activated one.
        #[arg(long)]
        spawn_net: bool,
    },
    /// The socket-activated network half (one connection per process, holds zero keys).
    Net,
    #[command(hide = true)]
    NetChild,
    /// Lists the sources the server holds for this client.
    Sources,
    /// Lists the server's snapshots of a source.
    Snapshots { source: String },
    /// Restores a snapshot into a new dataset/target (or over the original with --replace).
    Restore {
        source: String,
        /// Snapshot name, or "latest".
        snapshot: Option<String>,
        #[arg(long, alias = "to")]
        target: Option<String>,
        /// Fetch only blocks differing from an existing target file or device (block sources).
        #[arg(long)]
        delta: bool,
        #[arg(long)]
        replace: bool,
        #[arg(long)]
        yes: bool,
        /// Always send the full snapshot, even if a local snapshot or file could serve as a base.
        #[arg(long)]
        full: bool,
    },
}

fn reap_child(net: NetClient, mut child: std::process::Child) {
    drop(net);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn with_net_child<T>(
    cfg: &ClientConfig,
    seed: strata_proto::crypto::Ed25519Seed,
    f: impl FnOnce(&NetClient) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let (net, child) = spawn::spawn_net_child(&std::env::current_exe()?, &["net-child"], cfg, &seed)?;
    drop(seed);
    let res = f(&net);
    reap_child(net, child);
    res
}

fn read_seed(
    cfg: &ClientConfig,
    creds: Option<&Path>,
    key_file: Option<&Path>,
    restore_token: Option<Zeroizing<String>>,
) -> anyhow::Result<strata_proto::crypto::Ed25519Seed> {
    let res = cfg.read_seed(creds, key_file, restore_token.as_deref().map(String::as_str));
    drop(restore_token);
    res
}

fn run_backup(
    cfg: &ClientConfig,
    net: &NetClient,
    source: &str,
    src: &strata_client::config::SourceConfig,
    interval_secs: Option<u64>,
) -> anyhow::Result<bool> {
    if src.is_block() {
        let opts = BlockBackupOpts { state_dir: cfg.resolved_state_dir(), ..Default::default() };
        let open_client = cfg.open_client();
        let out = backup_block(&open_client, net, source, src, interval_secs, &opts)?;
        Ok(out.committed.is_some())
    } else {
        let zfs = strata_zfs::Real::default();
        let out = backup::backup(&zfs, net, source, src, interval_secs, 1.0)?;
        Ok(!out.committed.is_empty())
    }
}

fn main() -> anyhow::Result<()> {
    strata_proto::sandbox::disable_core_dumps().context("disabling core dumps")?;
    strata_client::init_logging();
    let Args { config, key_file, restore_token, cmd } = Args::parse();
    let restore_token = restore_token.map(Zeroizing::new);
    match cmd {
        Cmd::NetChild => {
            drop(restore_token);
            // SAFETY: Single-threaded startup inside `Cmd::NetChild` before spawning any threads
            // or opening any fds >= 3.
            let sock = unsafe { spawn::net_child_socket()? };
            serve(sock, None)
        }
        Cmd::Net => {
            drop(restore_token);
            // SAFETY: Single-threaded startup inside `Cmd::Net` before spawning any threads;
            // kept out of `Cmd::NetChild` so `listen_fds()` never wraps fd 3 before `dup2_cloexec`.
            let fds = unsafe { strata_proto::sd::listen_fds() };
            let cfg = ClientConfig::load(&config)?;
            let fd = fds.into_iter().next().context("no connection passed by systemd (Accept=yes)")?;
            let settings = Settings {
                server: cfg.server.clone(),
                server_pubkey: cfg.server_pubkey()?,
                client: cfg.name.clone(),
                compression: cfg.compression,
            };
            serve(LocalSock::from_fd(fd), Some(settings))
        }
        Cmd::Backup { source, spawn_net } => {
            let cfg = ClientConfig::load(&config)?;
            let src = cfg.source(&source)?.clone();
            let creds = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
            let seed = read_seed(&cfg, creds.as_deref(), key_file.as_deref(), restore_token)?;
            let interval = interval::effective_interval_secs(
                src.interval.as_deref(),
                src.randomized_delay_sec.as_ref().and_then(|d| d.secs()),
                src.stale_after.as_ref().and_then(|d| d.secs()),
            );
            let committed_any = if spawn_net {
                with_net_child(&cfg, seed, |net| run_backup(&cfg, net, &source, &src, interval))?
            } else {
                let sock = LocalSock::connect(&cfg.net_socket)
                    .with_context(|| format!("connecting to the network half at {}", cfg.net_socket.display()))?;
                let net = NetClient::new(sock);
                net.authenticate(cfg.server_pubkey()?, &seed)?;
                drop(seed);
                run_backup(&cfg, &net, &source, &src, interval)?
            };
            if !committed_any {
                eprintln!("{source}: nothing new to back up");
            }
            Ok(())
        }
        Cmd::Sources => {
            let cfg = ClientConfig::load(&config)?;
            let seed = read_seed(&cfg, None, key_file.as_deref(), restore_token)?;
            let table = with_net_child(&cfg, seed, restore::sources_table)?;
            print!("{table}");
            Ok(())
        }
        Cmd::Snapshots { source } => {
            let cfg = ClientConfig::load(&config)?;
            let seed = read_seed(&cfg, None, key_file.as_deref(), restore_token)?;
            let snaps = with_net_child(&cfg, seed, |net| restore::list_snapshots(net, &source))?;
            print!("{}", format_snapshots_table(&snaps));
            Ok(())
        }
        Cmd::Restore { source, snapshot, target, delta, replace, yes, full } => {
            let cfg = ClientConfig::load(&config)?;
            let seed = read_seed(&cfg, None, key_file.as_deref(), restore_token)?;
            let out = with_net_child(&cfg, seed, |net| {
                let kind = restore::source_kind(net, &source)?;
                let is_block = match kind {
                    Some(SourceKind::Block) => true,
                    Some(SourceKind::Dataset | SourceKind::Zvol) => false,
                    Some(SourceKind::Disk) => {
                        anyhow::bail!(
                            "source {source} is a multi-partition disk source; restore it with strata-restore"
                        );
                    }
                    None => cfg.sources.get(&source).is_some_and(|s| s.is_block()),
                };
                if is_block {
                    let bopts = BlockRestoreOpts {
                        source: source.clone(),
                        snapshot,
                        target: target.map(PathBuf::from),
                        delta,
                        replace,
                        yes,
                        full,
                        state_dir: Some(cfg.resolved_state_dir()),
                    };
                    let (path, _) = restore_block(net, cfg.sources.get(&source), &bopts)?;
                    Ok(path.display().to_string())
                } else {
                    let zfs = strata_zfs::Real::default();
                    let opts = restore::RestoreOpts { source: source.clone(), snapshot, target, replace, yes, full };
                    restore::restore(&zfs, net, cfg.sources.get(&source), &opts)
                }
            })?;
            println!("{out}");
            Ok(())
        }
    }
}
