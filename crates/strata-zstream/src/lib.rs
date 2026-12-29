pub mod fletcher;
pub mod nvlist;
pub mod record;
pub mod token;
pub mod validate;
#[cfg(any(test, feature = "test-support"))]
pub mod writer;

#[cfg(any(test, feature = "test-support"))]
pub use validate::Summary;
pub use validate::{Expect, PushError, Validator};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StreamError {
    #[error("send stream rejected: {0}")]
    Invalid(String),
    #[error("send stream checksum mismatch at offset {0}")]
    Checksum(u64),
}

pub(crate) fn invalid<T>(msg: impl Into<String>) -> Result<T, StreamError> {
    Err(StreamError::Invalid(msg.into()))
}
