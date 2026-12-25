// SPDX-License-Identifier: CC0-1.0

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "strata-ui", about = "MesaStrata Windows desktop tray icon and local web dashboard")]
struct Args {
    /// Start minimized in the system tray without opening the dashboard in a browser.
    #[arg(long, conflicts_with = "open")]
    tray: bool,
    /// Open the dashboard in the default browser on launch (default when --tray is omitted).
    #[arg(long, conflicts_with = "tray")]
    open: bool,
}

#[cfg(windows)]
fn run(args: Args) -> anyhow::Result<()> {
    use std::sync::Arc;

    use strata_ui::auth::AuthManager;
    use strata_ui::backend::{UiBackend, WindowsBackend};
    use strata_ui::http::LoopbackServer;
    use strata_ui::win::tray::{SingleInstance, run_tray};

    let open_on_launch = !args.tray;
    let backend = Arc::new(WindowsBackend::new());
    let Some(instance) = SingleInstance::acquire(backend.is_elevated(), open_on_launch)? else {
        return Ok(());
    };
    let auth = Arc::new(AuthManager::new()?);
    let server = Arc::new(LoopbackServer::start(backend.clone(), auth)?);
    run_tray(instance, backend, server, open_on_launch)
}

#[cfg(not(windows))]
fn run(_args: Args) -> anyhow::Result<()> {
    eprintln!("strata-ui is a Windows-only desktop tray and dashboard binary.");
    std::process::exit(1);
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let args = Args::parse();
    if let Err(e) = run(args) {
        log::error!("strata-ui failed: {e:#}");
        eprintln!("strata-ui failed: {e:#}");
        std::process::exit(1);
    }
}
