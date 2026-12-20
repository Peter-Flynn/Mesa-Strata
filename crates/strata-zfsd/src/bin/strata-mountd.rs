use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use rustix::process::Gid;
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
    strata_zfsd::init_logging();
    let args = Args::parse();
    let (zfs_uid, zfs_gid) =
        lookup_user(&args.zfs_user).with_context(|| format!("unknown zfs user {:?}", args.zfs_user))?;
    let listener = match (sd_fd, args.socket) {
        (Some(fd), _) => LocalListener::from_fd(fd),
        (None, Some(path)) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let l = LocalListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
            if rustix::process::geteuid().is_root() {
                rustix::fs::chown(&path, None, Some(Gid::from_raw(zfs_gid)))
                    .with_context(|| format!("chown {}", path.display()))?;
            }
            l
        }
        (None, None) => anyhow::bail!("no socket passed by systemd and no --socket given"),
    };
    let mountd = Mountd::new(args.pool, zfs_uid, zfs_gid)?;
    mountd.serve(listener)
}
