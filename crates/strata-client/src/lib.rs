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
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).format_timestamp(None).init();
}
