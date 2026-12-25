pub mod hash;
pub mod pipe;
pub mod restore;
pub mod resync;
pub mod store;

pub use restore::{BlockVerifyStats, verify_target};
pub use resync::{
    BlockWriteBatcher, BlockWriteSink, ResyncConfig, ResyncSink, ResyncSource, ResyncStats, WindowBatcher, resync,
};
pub use store::{BlockVerifyReport, VerifyMode};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("invalid manifest header: {0}")]
    InvalidHeader(&'static str),
    #[error("invalid block geometry or alignment: {0}")]
    InvalidGeometry(String),
    #[error("hash mismatch at block {block}")]
    HashMismatch { block: u64 },
    #[error("verification mismatch at block {block} (byte offset {offset})")]
    VerifyMismatch { block: u64, offset: u64 },
    #[error("operation cancelled")]
    Cancelled,
    #[error("manifest corruption: {0}")]
    Corrupt(String),
    #[error("pipe protocol error: {0}")]
    Pipe(String),
    #[error("{0}")]
    Transport(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn sleep_cancellable(dur: std::time::Duration, cancel: &std::sync::atomic::AtomicBool) -> Result<()> {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    const POLL_SLICE: Duration = Duration::from_millis(50);

    let deadline = Instant::now() + dur;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Ok(());
        }
        std::thread::sleep(rem.min(POLL_SLICE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    #[test]
    fn sleep_cancellable_honors_cancel_and_completes() {
        let cancel = AtomicBool::new(true);
        assert!(matches!(sleep_cancellable(Duration::from_secs(10), &cancel), Err(Error::Cancelled)));

        let active = AtomicBool::new(false);
        sleep_cancellable(Duration::from_millis(5), &active).unwrap();
    }
}
