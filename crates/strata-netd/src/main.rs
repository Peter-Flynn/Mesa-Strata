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
    #[arg(long, hide = true)]
    tcp_fd: Option<i32>,
    #[arg(long, hide = true)]
    zfsd_fd: Option<i32>,
}

fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    strata_proto::sandbox::disable_core_dumps().context("setting PR_SET_DUMPABLE=0")?;
    let args = Args::parse();
    // SAFETY: Called in main() during single-threaded startup before spawning any threads.
    let fds = if args.worker { Vec::new() } else { unsafe { strata_proto::sd::listen_fds() } };
    strata_netd::init_logging();
    if args.worker {
        let tcp_fd = args.tcp_fd.context("--worker requires --tcp-fd")?;
        let zfsd_fd = args.zfsd_fd.context("--worker requires --zfsd-fd")?;
        // SAFETY: Called once in main() during single-threaded startup before spawning any
        // threads; `args.worker` skipped `listen_fds()`, so no live Rust owner holds any fd >= 3.
        return unsafe { strata_netd::run_worker(tcp_fd, zfsd_fd) };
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
