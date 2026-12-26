use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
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
    strata_proto::sandbox::disable_core_dumps().context("disabling core dumps")?;
    // SAFETY: Single-threaded startup before spawning any threads or opening any fds >= 3.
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
    let listener = LocalListener::bind_group(&path, Some(client_gid), 0o660)
        .with_context(|| format!("binding {}", path.display()))?;
    server.serve_listener(listener)
}
