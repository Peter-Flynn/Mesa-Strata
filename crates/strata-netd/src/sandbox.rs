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

use std::ffi::c_int;
use std::io;
use std::net::TcpStream;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use strata_proto::local::LocalSock;
use strata_proto::sandbox::{close_fds_from, dup_raw_cloexec, install_net_worker_seccomp};

const WORKER_TCP_FD: RawFd = 3;
const WORKER_ZFSD_FD: RawFd = 4;

unsafe extern "C" {
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
}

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

fn relocate_to_slot(src: &OwnedFd, target: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `src` is an open OwnedFd >= 5 distinct from `target` (3 or 4), and this runs
    // single-threaded at worker startup before any other code accesses `target`.
    if unsafe { dup2(src.as_raw_fd(), target) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup2` just installed a fresh open descriptor at `target` owned solely here.
    let fd = unsafe { OwnedFd::from_raw_fd(target) };
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC).map_err(io::Error::from)?;
    Ok(fd)
}

pub fn take_worker_fds_and_sandbox(tcp_raw: RawFd, zfsd_raw: RawFd) -> io::Result<(TcpStream, LocalSock)> {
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

    let tcp_fd = relocate_to_slot(&tcp_tmp, WORKER_TCP_FD)?;
    let zfsd_fd = relocate_to_slot(&zfsd_tmp, WORKER_ZFSD_FD)?;
    drop(tcp_tmp);
    drop(zfsd_tmp);
    // SAFETY: Runs single-threaded at worker startup after `tcp_tmp` and `zfsd_tmp` were dropped;
    // no live `OwnedFd` holds a descriptor >= 5 (`tcp_fd` is 3, `zfsd_fd` is 4).
    unsafe { close_fds_from(5)? };

    // Exercise aws-lc-rs RNG and X25519MLKEM768 keygen before installing seccomp so lazy CPU
    // feature detection or /dev/urandom / /proc initialization never triggers post-sandbox.
    let provider = strata_proto::crypto::default_crypto_provider();
    provider
        .secure_random
        .fill(&mut [0u8; 32])
        .map_err(|e| io::Error::other(format!("crypto RNG warmup failed: {e:?}")))?;
    for g in &provider.kx_groups {
        let _ = g.start().map_err(|e| io::Error::other(format!("kx group warmup failed: {e}")))?;
    }

    install_net_worker_seccomp(cfg!(feature = "fault-injection"))?;
    Ok((TcpStream::from(tcp_fd), LocalSock::from_fd(zfsd_fd)))
}

pub fn raw_fds(tcp: &TcpStream, zfsd: &LocalSock) -> (RawFd, RawFd) {
    use std::os::fd::AsFd;
    (tcp.as_raw_fd(), zfsd.as_fd().as_raw_fd())
}
