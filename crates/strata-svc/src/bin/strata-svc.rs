use std::path::PathBuf;

use clap::Parser;
use strata_svc::config::DEFAULT_CONFIG_PATH;

#[derive(Parser)]
#[command(name = "strata-svc", about = "Strata Windows backup service")]
struct Args {
    #[arg(long, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
    #[arg(long, alias = "console")]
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
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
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

        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

        if args.foreground {
            let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let _ctrl = strata_svc::win::ConsoleCtrlGuard::install(std::sync::Arc::clone(&cancel));
            let logger = strata_svc::win::eventlog::EventLogger::open();
            return strata_svc::daemon::run_daemon(&args.config, cancel, &logger, || {});
        }

        let config_path = args.config;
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
