use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use clap::Parser;

#[derive(Parser)]
#[command(about = "Strata network daemon: front-door rate-limiting acceptor and isolated per-connection worker")]
struct Args {
    #[arg(long, default_value = "/run/strata/zfsd.sock")]
    zfsd_socket: PathBuf,
    #[arg(long)]
    listen: Option<String>,
    #[arg(long, hide = true)]
    worker: bool,
}

fn main() -> anyhow::Result<()> {
    let fds = strata_proto::sd::listen_fds();
    strata_netd::init_logging();
    let args = Args::parse();
    if args.worker {
        return strata_netd::run_worker();
    }
    let listener = match (fds.into_iter().next(), args.listen) {
        (Some(fd), _) => TcpListener::from(fd),
        (None, Some(addr)) => TcpListener::bind(&addr).with_context(|| format!("binding {addr}"))?,
        (None, None) => anyhow::bail!("no listening socket passed by systemd and no --listen address given"),
    };
    let exe = std::env::current_exe().context("locating strata-netd binary")?;
    let limiter = Arc::new(Mutex::new(strata_netd::limit::RateLimiter::default()));
    strata_netd::accept_loop(listener, &args.zfsd_socket, &exe, &["--worker"], limiter, None)
}
