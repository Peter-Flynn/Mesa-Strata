use std::path::PathBuf;

use anyhow::bail;
use clap::Parser;
use strata_svc::config::DEFAULT_CONFIG_PATH;

#[derive(Parser)]
#[command(name = "strata-svc", about = "Strata Windows backup service")]
struct Args {
    #[arg(long, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
    #[arg(long)]
    console: bool,
    #[arg(long, hide = true)]
    net_child: bool,
    #[arg(long, hide = true)]
    ctl_handle: Option<usize>,
    #[arg(long, hide = true)]
    data_handle: Option<usize>,
}

fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args = Args::parse();
    log::debug!(
        "strata-svc invoked (config={}, console={}, net_child={})",
        args.config.display(),
        args.console,
        args.net_child
    );

    #[cfg(not(windows))]
    {
        let _ = (args.ctl_handle, args.data_handle);
        bail!("strata-svc is only supported on Windows");
    }

    #[cfg(windows)]
    {
        if args.net_child {
            let ctl = args.ctl_handle.ok_or_else(|| anyhow::anyhow!("--net-child requires --ctl-handle"))?;
            let data = args.data_handle.ok_or_else(|| anyhow::anyhow!("--net-child requires --data-handle"))?;
            return strata_svc::net_child::run_net_child_handles(ctl, data);
        }
        bail!("strata-svc Windows SCM runtime is not yet wired");
    }
}
