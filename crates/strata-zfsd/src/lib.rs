pub mod admin;
pub mod auth;
pub mod config;
pub mod init;
pub mod mountd;
pub mod ops;
pub mod retention;
pub mod server;

use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use strata_proto::local::{LocalListener, LocalSock};
use strata_zfs::Zfs;

pub fn init_logging() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).format_timestamp(None).init();
}

pub(crate) fn accept_resilient(listener: &LocalListener, label: &str) -> std::io::Result<LocalSock> {
    loop {
        match listener.accept() {
            Ok(sock) => return Ok(sock),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                let errno = e.raw_os_error().map(rustix::io::Errno::from_raw_os_error);
                if matches!(
                    errno,
                    Some(
                        rustix::io::Errno::BADF
                            | rustix::io::Errno::INVAL
                            | rustix::io::Errno::NOTSOCK
                            | rustix::io::Errno::OPNOTSUPP
                    )
                ) {
                    return Err(e);
                }
                log::warn!("{label} accept failed: {e}");
                if matches!(errno, Some(rustix::io::Errno::MFILE | rustix::io::Errno::NFILE)) {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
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
            LocalListener::bind(path)?
        }
    };
    if admin_listener.is_none() && (srv.cfg.admin_socket.is_some() || srv.cfg.socket.is_some()) {
        let admin_path = srv.cfg.resolved_admin_socket();
        let l = LocalListener::bind(&admin_path)?;
        let _ = std::fs::set_permissions(&admin_path, std::fs::Permissions::from_mode(0o600));
        admin_listener = Some(l);
    }
    server::serve_with_admin(srv, listener, admin_listener)
}
