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

const WORKER_TCP_FD: RawFd = 3;
const WORKER_ZFSD_FD: RawFd = 4;

unsafe extern "C" {
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
}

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
    #[cfg(target_arch = "x86_64")]
    const BPF_JGE: u16 = 0x30;
    const BPF_K: u16 = 0x00;

    const SECCOMP_DATA_NR_OFF: u32 = 0;
    const SECCOMP_DATA_ARCH_OFF: u32 = 4;

    const SYS_CLOSE_RANGE: c_long = 436;
    const ENOSYS: i32 = 38;
    const SC_OPEN_MAX: c_int = 4;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "x86_64")]
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    #[cfg(target_arch = "x86_64")]
    const DENIED_SYSCALLS: &[u32] = &[
        17,  // pread64
        18,  // pwrite64
        41,  // socket
        42,  // connect
        43,  // accept
        49,  // bind
        50,  // listen
        53,  // socketpair
        59,  // execve
        76,  // truncate
        77,  // ftruncate
        85,  // creat
        91,  // fchmod
        93,  // fchown
        101, // ptrace
        260, // fchownat
        268, // fchmodat
        285, // fallocate
        288, // accept4
        295, // preadv
        296, // pwritev
        304, // open_by_handle_at
        310, // process_vm_readv
        311, // process_vm_writev
        322, // execveat
        327, // preadv2
        328, // pwritev2
        425, // io_uring_setup
        428, // open_tree
        434, // pidfd_open
        438, // pidfd_getfd
        452, // fchmodat2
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
        45,  // truncate
        46,  // ftruncate
        47,  // fallocate
        52,  // fchmod
        53,  // fchmodat
        54,  // fchownat
        55,  // fchown
        67,  // pread64
        68,  // pwrite64
        69,  // preadv
        70,  // pwritev
        117, // ptrace
        198, // socket
        199, // socketpair
        200, // bind
        201, // listen
        202, // accept
        203, // connect
        221, // execve
        242, // accept4
        265, // open_by_handle_at
        270, // process_vm_readv
        271, // process_vm_writev
        281, // execveat
        286, // preadv2
        287, // pwritev2
        425, // io_uring_setup
        428, // open_tree
        434, // pidfd_open
        438, // pidfd_getfd
        452, // fchmodat2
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

    pub fn install_worker_seccomp() -> io::Result<()> {
        rustix::thread::set_no_new_privs(true).map_err(io::Error::from)?;
        let n = DENIED_SYSCALLS.len();
        assert!(n <= u8::MAX as usize);
        let mut filter = Vec::with_capacity(n + 8);
        filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_ARCH_OFF });
        filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: AUDIT_ARCH });
        filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
        filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_NR_OFF });
        #[cfg(target_arch = "x86_64")]
        {
            // x32-ABI syscalls share AUDIT_ARCH_X86_64 with bit 30 set and would otherwise
            // bypass the native x86_64 denylist below.
            filter.push(SockFilter { code: BPF_JMP | BPF_JGE | BPF_K, jt: 0, jf: 1, k: X32_SYSCALL_BIT });
            filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
        }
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
    // SAFETY: `tcp_raw` and `zfsd_raw` are distinct fds >= 3 passed by the parent acceptor;
    // `fcntl(F_DUPFD_CLOEXEC)` returns EBADF cleanly if either is closed.
    let tcp_tmp =
        rustix::io::fcntl_dupfd_cloexec(unsafe { BorrowedFd::borrow_raw(tcp_raw) }, 5).map_err(io::Error::from)?;
    // SAFETY: See above.
    let zfsd_tmp =
        rustix::io::fcntl_dupfd_cloexec(unsafe { BorrowedFd::borrow_raw(zfsd_raw) }, 5).map_err(io::Error::from)?;

    let tcp_fd = relocate_to_slot(&tcp_tmp, WORKER_TCP_FD)?;
    let zfsd_fd = relocate_to_slot(&zfsd_tmp, WORKER_ZFSD_FD)?;
    drop(tcp_tmp);
    drop(zfsd_tmp);
    #[cfg(target_os = "linux")]
    {
        linux::close_fds_from(5)?;
    }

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
