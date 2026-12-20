use anyhow::bail;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "strata", about = "Strata Windows client CLI")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Status,
    Sources,
    Snapshots { source: String },
    Backup { source: String },
    Reload,
}

fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let args = Args::parse();
    let _ = &args.cmd;

    #[cfg(not(windows))]
    {
        bail!("strata-cli is only supported on Windows");
    }

    #[cfg(windows)]
    {
        bail!("strata-cli Windows named-pipe client is not yet wired");
    }
}
