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
    use strata_ui::win::tray::{
        SingleInstance, run_tray, show_error_dialog, verify_same_user_desktop_shell_with_retry,
    };

    let open_on_launch = !args.tray;
    let backend = Arc::new(WindowsBackend::new());
    let elevated = backend.is_elevated();
    // Run before acquiring the single-instance mutex, starting `LoopbackServer`, or registering a
    // tray icon so cross-user Over-the-Shoulder UAC fails closed without leaving an interactive
    // High-IL tray menu on a standard user's desktop. Wait briefly only for transient logon
    // `NoShellWindow` under `--tray` autostart; reject mismatches immediately.
    if elevated && let Err(e) = verify_same_user_desktop_shell_with_retry(!open_on_launch) {
        if open_on_launch {
            log::error!("elevated startup refused: {e:#}");
            show_error_dialog("MesaStrata", &format!("{e:#}"));
        }
        return Err(e);
    }
    let Some(instance) = SingleInstance::acquire(elevated, open_on_launch)? else {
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
    let mut b = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"));
    if matches!(std::env::var("RUST_LOG"), Ok(v) if v.trim().is_empty()) {
        b.parse_filters("warn");
    }
    b.init();
    let args = Args::parse();
    if let Err(e) = run(args) {
        log::error!("strata-ui failed: {e:#}");
        eprintln!("strata-ui failed: {e:#}");
        std::process::exit(1);
    }
}
