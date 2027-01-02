use std::path::PathBuf;

use clap::Parser;

#[derive(Parser)]
#[command(name = "strata-svc", about = "Strata Windows backup service")]
struct Args {
    #[arg(
        long,
        value_name = "PATH",
        help = r"Path to config.json [default: <SystemDrive>:\ProgramData\Strata\config.json]"
    )]
    config: Option<PathBuf>,
    #[arg(long)]
    foreground: bool,
    #[arg(long, hide = true)]
    net_child: bool,
    #[arg(long, hide = true)]
    ctl_handle: Option<usize>,
    #[arg(long, hide = true)]
    data_handle: Option<usize>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    #[cfg(not(windows))]
    {
        let mut b = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
        if matches!(std::env::var("RUST_LOG"), Ok(v) if v.trim().is_empty()) {
            b.parse_filters("info");
        }
        b.init();
        let _ = (args.config, args.foreground, args.net_child, args.ctl_handle, args.data_handle);
        anyhow::bail!("strata-svc is only supported on Windows");
    }

    #[cfg(windows)]
    {
        // AppContainer `--net-child` runs immediately with zero SCM, COM, DPAPI, or EventLog initialization.
        if args.net_child {
            let ctl = args.ctl_handle.ok_or_else(|| anyhow::anyhow!("--net-child requires --ctl-handle"))?;
            let data = args.data_handle.ok_or_else(|| anyhow::anyhow!("--net-child requires --data-handle"))?;
            // SAFETY: Called once in main() during single-threaded `--net-child` startup before
            // spawning any threads; parent `strata-svc` inherits strictly these two distinct
            // named-pipe handles via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, with no prior owner.
            return unsafe { strata_svc::net_child::run_net_child_handles(ctl, data) };
        }

        let mut b = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
        if matches!(std::env::var("RUST_LOG"), Ok(v) if v.trim().is_empty()) {
            b.parse_filters("info");
        }
        b.init();

        let config_path = args.config.unwrap_or_else(strata_svc::config::default_config_path);
        if args.foreground {
            let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let _ctrl = strata_svc::win::ConsoleCtrlGuard::install(std::sync::Arc::clone(&cancel));
            let logger = strata_svc::win::eventlog::EventLogger::open();
            return strata_svc::daemon::run_daemon(&config_path, cancel, &logger, || {});
        }

        strata_svc::win::scm::run_service(move |cancel, mark_running| {
            let logger = strata_svc::win::eventlog::EventLogger::open();
            let res = strata_svc::daemon::run_daemon(&config_path, cancel, &logger, mark_running);
            if let Err(ref e) = res {
                logger.error(&format!("MesaStrata service exited with error: {e:#}"));
            }
            res
        })
    }
}
