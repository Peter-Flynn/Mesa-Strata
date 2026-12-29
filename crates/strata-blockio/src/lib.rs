use std::fs::File;
use std::io;

pub mod hash;
pub mod pipe;
pub mod restore;
pub mod resync;
#[cfg(any(unix, test, feature = "test-support"))]
pub mod store;

pub use restore::{BlockVerifyStats, verify_target};
pub use resync::{
    BlockWriteBatcher, BlockWriteSink, ResyncConfig, ResyncSink, ResyncSource, ResyncStats, WindowBatcher, resync,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Io(#[from] io::Error),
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

#[cfg(unix)]
pub fn read_exact_at(f: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.read_exact_at(buf, offset)
}

#[cfg(windows)]
pub fn read_exact_at(f: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match f.seek_read(buf, offset) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF on seek_read")),
            Ok(n) => {
                offset = offset
                    .checked_add(n as u64)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file offset overflow"))?;
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn write_all_at(f: &File, offset: u64, buf: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.write_all_at(buf, offset)
}

#[cfg(windows)]
pub fn write_all_at(f: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match f.seek_write(buf, offset) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "zero-byte seek_write")),
            Ok(n) => {
                offset = offset
                    .checked_add(n as u64)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file offset overflow"))?;
                buf = &buf[n..];
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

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

    #[test]
    fn positioned_io_round_trip_eof_and_os_errno() {
        let f = tempfile::tempfile().unwrap();
        write_all_at(&f, 16, b"hello strata").unwrap();
        write_all_at(&f, 0, &[]).unwrap();

        let mut buf = [0u8; 12];
        read_exact_at(&f, 16, &mut buf).unwrap();
        assert_eq!(&buf, b"hello strata");

        let mut empty = [];
        read_exact_at(&f, 0, &mut empty).unwrap();

        let err = read_exact_at(&f, 24, &mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        #[cfg(unix)]
        {
            let einval = Some(rustix::io::Errno::INVAL.raw_os_error());
            assert_eq!(read_exact_at(&f, u64::MAX, &mut buf[..1]).unwrap_err().raw_os_error(), einval);
            assert_eq!(write_all_at(&f, u64::MAX, &buf[..1]).unwrap_err().raw_os_error(), einval);
        }
    }
}
