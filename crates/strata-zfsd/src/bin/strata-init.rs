use std::path::PathBuf;

use clap::Parser;

#[derive(Parser)]
#[command(about = "Creates the Strata dataset tree, server Ed25519 keypair, and zfsd delegations (run as root)")]
struct Args {
    #[arg(long, default_value = "/etc/strata/server.json")]
    config: PathBuf,
    #[arg(long, default_value = "strata-zfs")]
    zfsd_user: String,
}

fn main() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    strata_proto::sandbox::disable_core_dumps()?;
    strata_zfsd::init_logging();
    let args = Args::parse();
    let cfg = strata_zfsd::config::ServerConfig::load(&args.config)?;
    let _ = strata_zfsd::init::init(&cfg, &strata_zfs::Real::default(), &args.zfsd_user)?;
    Ok(())
}
