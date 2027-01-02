pub mod admin;
pub mod auth;
pub mod config;
pub mod init;
pub mod mountd;
pub mod ops;
pub mod retention;
pub mod server;

use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use strata_proto::local::{LocalListener, LocalSock};
use strata_zfs::Zfs;

pub fn init_logging() {
    let mut b = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    if matches!(std::env::var("RUST_LOG"), Ok(v) if v.trim().is_empty()) {
        b.parse_filters("info");
    }
    b.format_timestamp(None).init();
}

pub(crate) fn accept_resilient(listener: &LocalListener, label: &str) -> std::io::Result<LocalSock> {
    match strata_proto::local::accept_resilient(
        || listener.accept(),
        || false,
        |e| log::warn!("{label} accept failed: {e}"),
    )? {
        Some(sock) => Ok(sock),
        None => unreachable!("should_stop is always false"),
    }
}

pub fn run(cfg_path: &Path, zfs: Arc<dyn Zfs>, sd_fds: Vec<(Option<String>, OwnedFd)>) -> anyhow::Result<()> {
    let cfg = config::ServerConfig::load(cfg_path)?;
    let mut data_listener = None;
    let mut admin_listener = None;
    for (name, fd) in sd_fds {
        match name.as_deref() {
            Some("admin") => admin_listener = Some(LocalListener::from_fd(fd)),
            _ if data_listener.is_none() => data_listener = Some(LocalListener::from_fd(fd)),
            _ if admin_listener.is_none() => admin_listener = Some(LocalListener::from_fd(fd)),
            _ => {}
        }
    }
    if data_listener.is_none() && cfg.socket.is_none() {
        anyhow::bail!("no socket passed by systemd and no \"socket\" in the config");
    }
    let server_seed = cfg.read_server_key()?;
    let client_keys = cfg.client_keys()?;
    log::info!(
        "strata-zfsd serving {} client(s) on pool {} (pubkey {})",
        cfg.clients.len(),
        cfg.pool,
        server_seed.public_key()
    );
    // Construct Server (running startup sweep_clones) before binding listeners so callers
    // observing socket readiness never race against the clone sweep.
    let srv = server::Server::new(cfg, zfs, server_seed, client_keys);
    let listener = match data_listener {
        Some(l) => l,
        None => {
            let path =
                srv.cfg.socket.as_ref().context("no socket passed by systemd and no \"socket\" in the config")?;
            LocalListener::bind_group(path, None, 0o600)?
        }
    };
    if admin_listener.is_none() && (srv.cfg.admin_socket.is_some() || srv.cfg.socket.is_some()) {
        let admin_path = srv.cfg.resolved_admin_socket();
        admin_listener = Some(LocalListener::bind_group(&admin_path, None, 0o600)?);
    }
    server::serve_with_admin(srv, listener, admin_listener)
}
