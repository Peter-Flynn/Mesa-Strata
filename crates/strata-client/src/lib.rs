pub mod backup;
pub mod block_backup;
pub mod block_restore;
pub mod config;
pub mod interval;
pub mod ipc;
pub mod net;
pub mod open_helper;
pub mod restore;
pub mod spawn;
pub mod sysfs;

pub fn init_logging() {
    let mut b = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    // Nix buildRustPackage exports RUST_LOG="", which env_logger treats as disabling logs.
    if matches!(std::env::var("RUST_LOG"), Ok(v) if v.trim().is_empty()) {
        b.parse_filters("info");
    }
    b.format_timestamp(None).init();
}
