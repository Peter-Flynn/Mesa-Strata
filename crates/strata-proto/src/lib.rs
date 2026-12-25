pub mod crypto;
pub mod fault;
pub mod fs;
pub mod hs;
pub mod local;
pub mod msg;
pub mod names;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(unix)]
pub mod sd;
pub mod session;
#[cfg(unix)]
pub mod zipc;

pub use crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken, Role};
pub use msg::Msg;
pub use session::{BusyBackoff, Compression, RestoreChunk, RestoreStreamOutcome, Session};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("authentication rejected: {0:?}")]
    Rejected(msg::RejectReason),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("remote error ({code:?}): {message}")]
    Remote { code: msg::ErrorCode, message: String },
}

impl Error {
    pub fn error_code(&self) -> msg::ErrorCode {
        match self {
            Error::Remote { code, .. } => *code,
            Error::Rejected(_) => msg::ErrorCode::Forbidden,
            Error::Io(_) | Error::Protocol(_) | Error::Tls(_) => msg::ErrorCode::Internal,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
