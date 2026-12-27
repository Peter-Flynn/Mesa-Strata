use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use strata_proto::local::LocalListener;
use strata_zfsd::init::lookup_user;
use strata_zfsd::mountd::Mountd;

#[derive(Parser)]
#[command(about = "Socket-activated root ZFS mount helper for Strata block datasets and RO snapshot clones")]
struct Args {
    #[arg(long)]
    socket: Option<PathBuf>,
    #[arg(long)]
    pool: String,
    #[arg(long, default_value = "strata-zfs")]
    zfs_user: String,
}

fn main() -> anyhow::Result<()> {
    // SAFETY: First call in main() during single-threaded startup before spawning any threads.
    let sd_fd = unsafe { strata_proto::sd::listen_fds() }.into_iter().next();
    #[cfg(target_os = "linux")]
    strata_proto::sandbox::disable_core_dumps().context("disabling core dumps")?;
    strata_zfsd::init_logging();
    let args = Args::parse();
    let (zfs_uid, zfs_gid) =
        lookup_user(&args.zfs_user).with_context(|| format!("unknown zfs user {:?}", args.zfs_user))?;
    let listener = match (sd_fd, args.socket) {
        (Some(fd), _) => LocalListener::from_fd(fd),
        (None, Some(path)) => LocalListener::bind_group(&path, Some(zfs_gid), 0o660)
            .with_context(|| format!("binding {}", path.display()))?,
        (None, None) => anyhow::bail!("no socket passed by systemd and no --socket given"),
    };
    let mountd = Mountd::new(args.pool, zfs_uid, zfs_gid, Arc::new(strata_zfs::Real::default()))?;
    mountd.serve(listener)
}
