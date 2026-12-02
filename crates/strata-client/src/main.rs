use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use strata_client::config::ClientConfig;
use strata_client::net::{NetClient, Settings, serve};
use strata_client::{backup, interval, restore, spawn};
use strata_proto::local::LocalSock;

#[derive(Parser)]
#[command(name = "strata", about = "Strata backup client")]
struct Args {
    #[arg(long, default_value = "/etc/strata/client.json")]
    config: PathBuf,
    /// Override the client's Ed25519 private key file (e.g. an offline recovery key).
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// Authenticate with an ephemeral Crockford Base32 restore token ("-" reads from stdin).
    #[arg(long)]
    restore_token: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Backs up one source (the ZFS half; the timer unit runs this).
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
    /// Restores a snapshot into a new dataset (or over the original with --replace).
    Restore {
        source: String,
        /// Snapshot name, or "latest".
        snapshot: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        replace: bool,
        #[arg(long)]
        yes: bool,
        /// Always send the full snapshot, even if a local snapshot could serve as a base.
        #[arg(long)]
        full: bool,
    },
}

fn spawn_child(
    cfg: &ClientConfig,
    config_path: &std::path::Path,
    seed: &strata_proto::crypto::Ed25519Seed,
) -> anyhow::Result<(NetClient, std::process::Child)> {
    let path = config_path.to_string_lossy().into_owned();
    spawn::spawn_net_child(&std::env::current_exe()?, &["--config", &path, "net-child"], cfg, seed)
}

fn main() -> anyhow::Result<()> {
    let fds = strata_proto::sd::listen_fds();
    strata_client::init_logging();
    let args = Args::parse();
    match args.cmd {
        Cmd::NetChild => serve(spawn::net_child_socket()?, None),
        Cmd::Net => {
            let cfg = ClientConfig::load(&args.config)?;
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
            let cfg = ClientConfig::load(&args.config)?;
            let src = cfg.source(&source)?.clone();
            let creds = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
            let seed = cfg.read_seed(creds.as_deref(), args.key_file.as_deref(), args.restore_token.as_deref())?;
            let zfs = strata_zfs::Real::default();
            let (net, child) = if spawn_net {
                let (n, c) = spawn_child(&cfg, &args.config, &seed)?;
                (n, Some(c))
            } else {
                let sock = LocalSock::connect(&cfg.net_socket)
                    .with_context(|| format!("connecting to the network half at {}", cfg.net_socket.display()))?;
                let net = NetClient::new(sock);
                net.authenticate(cfg.server_pubkey()?, &seed)?;
                (net, None)
            };
            drop(seed);
            let interval = src.interval.as_deref().and_then(interval::interval_secs);
            let out = backup::backup(&zfs, &net, &source, &src, interval, 1.0);
            drop(net);
            if let Some(mut c) = child {
                let _ = c.wait();
            }
            let out = out?;
            if out.committed.is_empty() {
                eprintln!("{source}: nothing new to back up");
            }
            Ok(())
        }
        Cmd::Sources => {
            let cfg = ClientConfig::load(&args.config)?;
            let seed = cfg.read_seed(None, args.key_file.as_deref(), args.restore_token.as_deref())?;
            let (net, mut child) = spawn_child(&cfg, &args.config, &seed)?;
            drop(seed);
            let res = restore::sources_table(&net);
            drop(net);
            let _ = child.wait();
            print!("{}", res?);
            Ok(())
        }
        Cmd::Snapshots { source } => {
            let cfg = ClientConfig::load(&args.config)?;
            let seed = cfg.read_seed(None, args.key_file.as_deref(), args.restore_token.as_deref())?;
            let (net, mut child) = spawn_child(&cfg, &args.config, &seed)?;
            drop(seed);
            let res = restore::list_snapshots(&net, &source);
            drop(net);
            let _ = child.wait();
            print!("{}", restore::snapshots_table(&res?));
            Ok(())
        }
        Cmd::Restore { source, snapshot, target, replace, yes, full } => {
            let cfg = ClientConfig::load(&args.config)?;
            let src = cfg.source(&source)?.clone();
            let seed = cfg.read_seed(None, args.key_file.as_deref(), args.restore_token.as_deref())?;
            let (net, mut child) = spawn_child(&cfg, &args.config, &seed)?;
            drop(seed);
            let zfs = strata_zfs::Real::default();
            let opts = restore::RestoreOpts { source, snapshot, target, replace, yes, full };
            let res = restore::restore(&zfs, &net, &src, &opts);
            drop(net);
            let _ = child.wait();
            println!("{}", res?);
            Ok(())
        }
    }
}
