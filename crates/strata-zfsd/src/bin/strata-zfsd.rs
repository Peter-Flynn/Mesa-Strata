use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;

#[derive(Parser)]
#[command(about = "Strata server ZFS helper: authenticates clients and runs validated ZFS operations")]
struct Args {
    #[arg(long, default_value = "/etc/strata/server.json")]
    config: PathBuf,
}

fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    // SAFETY: Single-threaded startup before spawning any threads.
    let sd_fds = unsafe { strata_proto::sd::listen_fds_named() };
    strata_zfsd::init_logging();
    let args = Args::parse();
    strata_zfsd::run(&args.config, Arc::new(strata_zfs::Real::default()), sd_fds)
}
