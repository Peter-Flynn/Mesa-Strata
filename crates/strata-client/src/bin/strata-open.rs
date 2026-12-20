use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use rustix::process::Gid;
use strata_client::open_helper::{OpenServer, is_connected_socket, lookup_user};
use strata_proto::local::{LocalListener, LocalSock};

#[derive(Parser)]
#[command(about = "Socket-activated root opener helper for Strata file and raw block-device sources")]
struct Args {
    #[arg(long)]
    socket: Option<PathBuf>,
    #[arg(long, default_value = "/etc/strata/client.json")]
    config: PathBuf,
    #[arg(long, default_value = "strata")]
    client_user: String,
}

fn main() -> anyhow::Result<()> {
    // SAFETY: First call in main() during single-threaded startup before spawning any threads.
    let fds = unsafe { strata_proto::sd::listen_fds() };
    strata_client::init_logging();
    let args = Args::parse();
    let (client_uid, client_gid) =
        lookup_user(&args.client_user).with_context(|| format!("unknown client user {:?}", args.client_user))?;
    let server = Arc::new(OpenServer::new(args.config, client_uid));

    if let Some(fd) = fds.into_iter().next() {
        if is_connected_socket(fd.as_fd()) {
            return server.serve_conn(&LocalSock::from_fd(fd));
        }
        return server.serve_listener(LocalListener::from_fd(fd));
    }

    let Some(path) = args.socket else {
        anyhow::bail!("no socket passed by systemd and no --socket given");
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = LocalListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
    if rustix::process::geteuid().is_root() {
        rustix::fs::chown(&path, None, Some(Gid::from_raw(client_gid)))
            .with_context(|| format!("chown {}", path.display()))?;
    }
    server.serve_listener(listener)
}
