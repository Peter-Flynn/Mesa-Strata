//! Worker fd plumbing and kernel sandbox for isolated `strata-netd --worker` processes.
//!
//! Each worker inherits ONLY:
//! - fd 0: `/dev/null`
//! - fd 1: 1-byte auth-done notification pipe to the parent acceptor
//! - fd 2: stderr (logging)
//! - fd 3 (`WORKER_TCP_FD`): accepted client TCP socket
//! - fd 4 (`WORKER_ZFSD_FD`): single pre-connected Unix socket to `strata-zfsd`
//!
//! Before reading a single byte from the network, the worker closes all fds >= 5, sets
//! `PR_SET_NO_NEW_PRIVS`, and installs a seccomp-BPF filter denying `socket`/`connect`/
//! `bind`/`listen`/`accept`/`accept4`/`execve`/`execveat` (and `open`/`openat`/`openat2`
//! outside `fault-injection` builds) with `EPERM`, so a compromised worker cannot open new
//! connections to `zfsd.sock` or open files on disk.

use std::io;
use std::net::TcpStream;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use strata_proto::local::LocalSock;

pub const WORKER_TCP_FD: RawFd = 3;
pub const WORKER_ZFSD_FD: RawFd = 4;

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{c_int, c_long, c_uint, c_ulong};
    use std::io;

    const PR_SET_SECCOMP: c_int = 22;
    const SECCOMP_MODE_FILTER: c_ulong = 2;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const EPERM: u32 = 1;

    const BPF_LD: u16 = 0x00;
    const BPF_JMP: u16 = 0x05;
    const BPF_RET: u16 = 0x06;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;

    const SECCOMP_DATA_NR_OFF: u32 = 0;
    const SECCOMP_DATA_ARCH_OFF: u32 = 4;

    const SYS_CLOSE_RANGE: c_long = 436;
    const ENOSYS: i32 = 38;
    const SC_OPEN_MAX: c_int = 4;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "x86_64")]
    const DENIED_SYSCALLS: &[u32] = &[
        41,  // socket
        42,  // connect
        43,  // accept
        49,  // bind
        50,  // listen
        53,  // socketpair
        59,  // execve
        288, // accept4
        322, // execveat
        #[cfg(not(feature = "fault-injection"))]
        2, // open
        #[cfg(not(feature = "fault-injection"))]
        257, // openat
        #[cfg(not(feature = "fault-injection"))]
        437, // openat2
    ];

    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xC000_00B7;
    #[cfg(target_arch = "aarch64")]
    const DENIED_SYSCALLS: &[u32] = &[
        198, // socket
        199, // socketpair
        200, // bind
        201, // listen
        202, // accept
        203, // connect
        221, // execve
        242, // accept4
        281, // execveat
        #[cfg(not(feature = "fault-injection"))]
        56, // openat
        #[cfg(not(feature = "fault-injection"))]
        437, // openat2
    ];

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    unsafe extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
        fn prctl(option: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
        fn sysconf(name: c_int) -> c_long;
        fn dup(oldfd: c_int) -> c_int;
        fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    }

    pub fn close_fds_from(first: u32) -> io::Result<()> {
        // SAFETY: close_range closes inherited descriptors >= `first` without touching
        // stdin/stdout/stderr or the worker's two passed descriptors.
        let rc = unsafe { syscall(SYS_CLOSE_RANGE, first as c_uint, u32::MAX as c_uint, 0 as c_uint) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ENOSYS) {
            return Err(err);
        }
        // SAFETY: sysconf(_SC_OPEN_MAX) has no preconditions.
        let limit = unsafe { sysconf(SC_OPEN_MAX) };
        let max_fd = if limit > first as c_long { (limit as i64).min(65536) as c_int } else { 1024 };
        for fd in (first as c_int)..max_fd {
            // SAFETY: closing unused descriptors >= `first`; EBADF is harmless.
            unsafe {
                close(fd);
            }
        }
        Ok(())
    }

    /// Moves `tcp_raw` to fd 3 and `zfsd_raw` to fd 4 (clearing `FD_CLOEXEC` via `dup2`) and
    /// closes every descriptor >= 5. Intended to run in `CommandExt::pre_exec` (async-signal-safe).
    ///
    /// # Safety
    /// Both `tcp_raw` and `zfsd_raw` must be valid, distinct open file descriptors owned by
    /// the parent process across `fork`, and this must be called in a single-threaded post-fork child.
    pub unsafe fn setup_worker_fds(mut tcp_raw: c_int, mut zfsd_raw: c_int) -> io::Result<()> {
        // Relocate any fd colliding with target slots 3 or 4 before installing into 3 and 4.
        if tcp_raw == super::WORKER_ZFSD_FD {
            // SAFETY: caller guarantees tcp_raw is a valid open fd.
            let moved = unsafe { dup(tcp_raw) };
            if moved < 0 {
                return Err(io::Error::last_os_error());
            }
            tcp_raw = moved;
        }
        if zfsd_raw == super::WORKER_TCP_FD {
            // SAFETY: caller guarantees zfsd_raw is a valid open fd.
            let moved = unsafe { dup(zfsd_raw) };
            if moved < 0 {
                return Err(io::Error::last_os_error());
            }
            zfsd_raw = moved;
        }
        if tcp_raw == super::WORKER_TCP_FD {
            // dup2(fd, fd) does not clear FD_CLOEXEC; dup to a temp slot first.
            // SAFETY: tcp_raw is a valid open fd.
            let tmp = unsafe { dup(tcp_raw) };
            if tmp < 0 {
                return Err(io::Error::last_os_error());
            }
            tcp_raw = tmp;
        }
        // SAFETY: tcp_raw is distinct from WORKER_TCP_FD, so dup2 installs it without FD_CLOEXEC.
        if unsafe { dup2(tcp_raw, super::WORKER_TCP_FD) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if zfsd_raw == super::WORKER_ZFSD_FD {
            // SAFETY: zfsd_raw is a valid open fd.
            let tmp = unsafe { dup(zfsd_raw) };
            if tmp < 0 {
                return Err(io::Error::last_os_error());
            }
            zfsd_raw = tmp;
        }
        // SAFETY: zfsd_raw is distinct from WORKER_ZFSD_FD, so dup2 installs it without FD_CLOEXEC.
        if unsafe { dup2(zfsd_raw, super::WORKER_ZFSD_FD) } < 0 {
            return Err(io::Error::last_os_error());
        }
        close_fds_from(5)
    }

    pub fn install_worker_seccomp() -> io::Result<()> {
        rustix::thread::set_no_new_privs(true).map_err(io::Error::from)?;
        let n = DENIED_SYSCALLS.len();
        let mut filter = Vec::with_capacity(n + 6);
        filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_ARCH_OFF });
        filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: AUDIT_ARCH });
        filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
        filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_NR_OFF });
        for (i, &nr) in DENIED_SYSCALLS.iter().enumerate() {
            // Jump past remaining JEQ checks and the ALLOW instruction onto ERRNO(EPERM).
            filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: (n - i) as u8, jf: 0, k: nr });
        }
        filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
        filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });

        let prog = SockFprog { len: filter.len() as u16, filter: filter.as_ptr() };
        // SAFETY: `prog` points to `filter` which stays live for the prctl call, and the kernel
        // copies the BPF instructions before prctl returns.
        if unsafe {
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (&raw const prog) as c_ulong, 0 as c_ulong, 0 as c_ulong)
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// # Safety
/// Must be called only inside `CommandExt::pre_exec` with valid distinct descriptors `tcp_raw`
/// and `zfsd_raw` owned by the parent.
#[cfg(target_os = "linux")]
pub unsafe fn setup_worker_fds(tcp_raw: RawFd, zfsd_raw: RawFd) -> io::Result<()> {
    // SAFETY: Caller upholds pre_exec and descriptor validity invariants.
    unsafe { linux::setup_worker_fds(tcp_raw, zfsd_raw) }
}

/// Takes fds 3 (TCP) and 4 (pre-connected zfsd IPC), closes all fds >= 5, warms up the TLS
/// crypto provider, sets `PR_SET_NO_NEW_PRIVS`, and installs the worker seccomp-BPF filter.
pub fn take_worker_fds_and_sandbox() -> io::Result<(TcpStream, LocalSock)> {
    // SAFETY: Parent acceptor installed the accepted TCP socket on fd 3 and the pre-connected
    // zfsd IPC socket on fd 4 exclusively for this worker process.
    let tcp_fd = unsafe { OwnedFd::from_raw_fd(WORKER_TCP_FD) };
    // SAFETY: See above.
    let zfsd_fd = unsafe { OwnedFd::from_raw_fd(WORKER_ZFSD_FD) };
    let _ = rustix::io::fcntl_setfd(&tcp_fd, rustix::io::FdFlags::CLOEXEC);
    let _ = rustix::io::fcntl_setfd(&zfsd_fd, rustix::io::FdFlags::CLOEXEC);
    #[cfg(target_os = "linux")]
    {
        linux::close_fds_from(5)?;
    }
    // Warm up aws-lc-rs provider initialization before blocking syscalls.
    let _ = strata_proto::crypto::default_crypto_provider();
    #[cfg(target_os = "linux")]
    {
        linux::install_worker_seccomp()?;
    }
    Ok((TcpStream::from(tcp_fd), LocalSock::from_fd(zfsd_fd)))
}

pub fn raw_fds(tcp: &TcpStream, zfsd: &LocalSock) -> (RawFd, RawFd) {
    use std::os::fd::AsFd;
    (tcp.as_raw_fd(), zfsd.as_fd().as_raw_fd())
}
