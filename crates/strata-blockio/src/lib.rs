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
