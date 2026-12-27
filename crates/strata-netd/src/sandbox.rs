//! Worker fd plumbing and kernel sandbox for isolated `strata-netd --worker` processes.
//!
//! In `pre_exec`, the parent acceptor ONLY clears `FD_CLOEXEC` on the accepted TCP fd and
//! the pre-connected `zfsd` IPC fd (never modifying other fds, leaving Rust's internal
//! exec-error pipe intact) and passes their numbers via `--tcp-fd` and `--zfsd-fd`.
//!
//! Post-`exec`, before reading any network bytes, `--worker` relocates those two descriptors
//! onto fds 3 and 4 (`FD_CLOEXEC`), closes every descriptor >= 5, warms up `aws-lc-rs` RNG
//! and hybrid PQ key exchange, sets `PR_SET_NO_NEW_PRIVS`, and installs a seccomp-BPF filter
//! denying socket/exec/io_uring/file-open syscalls with `EPERM`.

use std::io;
use std::net::TcpStream;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};

use strata_proto::local::LocalSock;
use strata_proto::sandbox::{close_fds_from, dup_raw_cloexec, dup2_cloexec, install_net_worker_seccomp};

const WORKER_TCP_FD: RawFd = 3;
const WORKER_ZFSD_FD: RawFd = 4;

/// Clears `FD_CLOEXEC` on each descriptor in `fds` without touching any other descriptor.
///
/// # Safety
/// Must be called only inside `CommandExt::pre_exec` with valid open descriptors owned by
/// the parent across `fork`.
pub unsafe fn clear_cloexec(fds: &[RawFd]) -> io::Result<()> {
    for &fd in fds {
        // SAFETY: caller guarantees `fd` is a valid open descriptor inherited across `fork`.
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        rustix::io::fcntl_setfd(borrowed, rustix::io::FdFlags::empty()).map_err(io::Error::from)?;
    }
    Ok(())
}

/// Relocates the inherited `tcp_raw` and `zfsd_raw` descriptors onto fds 3 and 4 (`FD_CLOEXEC`),
/// closes every descriptor `>= 5`, and installs the net-worker seccomp-BPF sandbox.
///
/// # Safety
///
/// Must be called at most once during single-threaded process startup before spawning any
/// threads, with no live `OwnedFd`, `File`, socket, or active descriptor borrow owning or
/// borrowing any fd `>= 3` other than the raw inherited descriptors being adopted.
pub unsafe fn take_worker_fds_and_sandbox(tcp_raw: RawFd, zfsd_raw: RawFd) -> io::Result<(TcpStream, LocalSock)> {
    if tcp_raw < 3 || zfsd_raw < 3 || tcp_raw == zfsd_raw {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid worker descriptors (tcp={tcp_raw}, zfsd={zfsd_raw})"),
        ));
    }
    // Dup both inherited fds to temporary slots >= 5 first so relocating onto 3 and 4 never
    // collides regardless of incoming numbering (e.g. tcp=4, zfsd=3).
    let tcp_tmp = dup_raw_cloexec(tcp_raw, 5)?;
    let zfsd_tmp = dup_raw_cloexec(zfsd_raw, 5)?;

    // SAFETY: `tcp_tmp` is a live `OwnedFd` >= 5 distinct from slot 3, and the caller upholds
    // single-threaded startup with no live Rust descriptor owned or borrowed at fd >= 3.
    let tcp_fd = unsafe { dup2_cloexec(&tcp_tmp, WORKER_TCP_FD)? };
    // SAFETY: `zfsd_tmp` is a live `OwnedFd` >= 5 distinct from slot 4, and the caller upholds
    // single-threaded startup with no live Rust descriptor owned or borrowed at fd >= 3.
    let zfsd_fd = unsafe { dup2_cloexec(&zfsd_tmp, WORKER_ZFSD_FD)? };
    drop(tcp_tmp);
    drop(zfsd_tmp);
    // SAFETY: Caller upholds single-threaded startup with no prior live Rust fd >= 3, and both
    // `tcp_tmp` and `zfsd_tmp` were dropped above; only `tcp_fd` (3) and `zfsd_fd` (4) are live.
    unsafe { close_fds_from(5)? };

    install_net_worker_seccomp(cfg!(feature = "fault-injection"))?;
    Ok((TcpStream::from(tcp_fd), LocalSock::from_fd(zfsd_fd)))
}

pub fn raw_fds(tcp: &TcpStream, zfsd: &LocalSock) -> (RawFd, RawFd) {
    use std::os::fd::AsFd;
    (tcp.as_raw_fd(), zfsd.as_fd().as_raw_fd())
}
