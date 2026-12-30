// SPDX-License-Identifier: CC0-1.0
//! Linux fd-hygiene and seccomp-BPF primitives shared by isolated network worker processes.

use std::ffi::{c_int, c_long, c_ulong};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

// Linux ABI constants (<linux/fcntl.h>, <linux/seccomp.h>, <linux/bpf_common.h>,
// <linux/audit.h>, <asm/unistd.h>).
const F_DUPFD_CLOEXEC: c_int = 1030;
const SECCOMP_SET_MODE_FILTER: c_ulong = 1;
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
const SYS_SECCOMP: c_long = 317;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
#[cfg(target_arch = "x86_64")]
const BASE_DENIED_SYSCALLS: &[u32] = &[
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
    82,  // rename
    83,  // mkdir
    84,  // rmdir
    85,  // creat
    86,  // link
    87,  // unlink
    88,  // symlink
    90,  // chmod
    91,  // fchmod
    92,  // chown
    93,  // fchown
    94,  // lchown
    101, // ptrace
    133, // mknod
    240, // mq_open
    258, // mkdirat
    259, // mknodat
    260, // fchownat
    263, // unlinkat
    264, // renameat
    265, // linkat
    266, // symlinkat
    268, // fchmodat
    285, // fallocate
    288, // accept4
    295, // preadv
    296, // pwritev
    304, // open_by_handle_at
    310, // process_vm_readv
    311, // process_vm_writev
    316, // renameat2
    319, // memfd_create
    322, // execveat
    323, // userfaultfd
    327, // preadv2
    328, // pwritev2
    425, // io_uring_setup
    428, // open_tree
    434, // pidfd_open
    438, // pidfd_getfd
    452, // fchmodat2
];
#[cfg(target_arch = "x86_64")]
const OPEN_DENIED_SYSCALLS: &[u32] = &[
    2,   // open
    257, // openat
    437, // openat2
];

#[cfg(target_arch = "aarch64")]
const SYS_SECCOMP: c_long = 277;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(target_arch = "aarch64")]
const BASE_DENIED_SYSCALLS: &[u32] = &[
    33,  // mknodat
    34,  // mkdirat
    35,  // unlinkat
    36,  // symlinkat
    37,  // linkat
    38,  // renameat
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
    180, // mq_open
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
    276, // renameat2
    279, // memfd_create
    281, // execveat
    282, // userfaultfd
    286, // preadv2
    287, // pwritev2
    425, // io_uring_setup
    428, // open_tree
    434, // pidfd_open
    438, // pidfd_getfd
    452, // fchmodat2
];
#[cfg(target_arch = "aarch64")]
const OPEN_DENIED_SYSCALLS: &[u32] = &[
    56,  // openat
    437, // openat2
];

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("strata-proto sandbox supports x86_64 and aarch64 Linux");

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

// SAFETY: Standard Linux libc exports matching these exact C ABI signatures.
unsafe extern "C" {
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn dup3(oldfd: c_int, newfd: c_int, flags: c_int) -> c_int;
    fn syscall(num: c_long, ...) -> c_long;
    fn close(fd: c_int) -> c_int;
    fn sysconf(name: c_int) -> c_long;
}

pub fn disable_core_dumps() -> io::Result<()> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).map_err(io::Error::from)
}

/// Duplicates an arbitrary `RawFd` onto the lowest unused descriptor `>= min_fd` with
/// `FD_CLOEXEC` set. Invokes `fcntl(F_DUPFD_CLOEXEC)` directly so invalid/closed `raw`
/// descriptors fail cleanly with `EBADF` without triggering `BorrowedFd::borrow_raw` UB.
pub fn dup_raw_cloexec(raw: RawFd, min_fd: i32) -> io::Result<OwnedFd> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` validates `raw` and `min_fd` in the kernel without
    // Rust descriptor-validity preconditions, returning a fresh open fd >= `min_fd` or -1.
    let new_fd = unsafe { fcntl(raw as c_int, F_DUPFD_CLOEXEC, min_fd as c_int) };
    if new_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` just allocated a fresh open descriptor owned solely here.
    Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
}

/// Duplicates `src` onto exact descriptor `target` with `FD_CLOEXEC` set atomically via `dup3(2)`,
/// retrying `EINTR` and rejecting `target < 0` or `target == src`.
///
/// # Safety
///
/// `target` must not be owned by another live `OwnedFd` (or actively borrowed), and no other
/// thread may concurrently race on `target` (`dup3` atomically closes any existing fd at `target`).
pub unsafe fn dup2_cloexec(src: &OwnedFd, target: RawFd) -> io::Result<OwnedFd> {
    if target < 0 || src.as_raw_fd() == target {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dup2_cloexec target must be >= 0 and distinct from src",
        ));
    }
    let flags = rustix::fs::OFlags::CLOEXEC.bits() as c_int;
    loop {
        // SAFETY: `src` is a live `OwnedFd` distinct from `target`, and the caller guarantees
        // `target` is not owned or concurrently used by another live descriptor.
        if unsafe { dup3(src.as_raw_fd() as c_int, target as c_int, flags) } >= 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
    // SAFETY: `dup3` just installed a fresh open descriptor at `target` (distinct from `src`)
    // owned solely here.
    Ok(unsafe { OwnedFd::from_raw_fd(target) })
}

/// Closes every file descriptor `>= min_fd` using `close_range(2)`, falling back to a bounded
/// `close(2)` loop up to `_SC_OPEN_MAX` (capped at 65,536) if the kernel returns `ENOSYS`.
///
/// # Safety
///
/// No live `OwnedFd`, `File`, socket, or active borrow in the process may hold a descriptor
/// `>= min_fd`, and no other thread may concurrently allocate or use descriptors while this runs.
pub unsafe fn close_fds_from(min_fd: u32) -> io::Result<()> {
    // SAFETY: `close_range(min_fd, u32::MAX, 0)` passes three `c_ulong` arguments to variadic
    // `syscall(2)` and closes descriptors `>= min_fd`; caller guarantees none are live Rust fds.
    let rc = unsafe { syscall(SYS_CLOSE_RANGE, min_fd as c_ulong, u32::MAX as c_ulong, 0 as c_ulong) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ENOSYS) {
        return Err(err);
    }
    let Ok(start) = c_int::try_from(min_fd) else {
        return Ok(());
    };
    // SAFETY: `sysconf(_SC_OPEN_MAX)` has no preconditions.
    let limit = unsafe { sysconf(SC_OPEN_MAX) };
    let max_fd = if limit > 0 { limit.min(65_536) as c_int } else { 1024 };
    for fd in start..max_fd {
        // SAFETY: Caller guarantees no live descriptor `>= min_fd` exists; `EBADF` is harmless.
        unsafe {
            close(fd);
        }
    }
    Ok(())
}

fn build_net_worker_filter(#[cfg(any(test, feature = "fault-injection"))] allow_open: bool) -> Vec<SockFilter> {
    #[cfg(any(test, feature = "fault-injection"))]
    let open_slice: &[u32] = if allow_open { &[] } else { OPEN_DENIED_SYSCALLS };
    #[cfg(not(any(test, feature = "fault-injection")))]
    let open_slice: &[u32] = OPEN_DENIED_SYSCALLS;
    let total_denied = BASE_DENIED_SYSCALLS.len() + open_slice.len();
    assert!(total_denied <= u8::MAX as usize);

    let mut filter = Vec::with_capacity(total_denied + 8);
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
    for (i, &nr) in BASE_DENIED_SYSCALLS.iter().chain(open_slice.iter()).enumerate() {
        // Jump past remaining JEQ checks and the ALLOW instruction onto ERRNO(EPERM).
        filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: (total_denied - i) as u8, jf: 0, k: nr });
    }
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });
    filter
}

fn install_net_worker_seccomp_with(#[cfg(any(test, feature = "fault-injection"))] allow_open: bool) -> io::Result<()> {
    // Exercise aws-lc-rs RNG and X25519MLKEM768 keygen before installing seccomp so lazy CPU
    // feature detection or /dev/urandom / /proc initialization never triggers post-sandbox.
    let provider = crate::crypto::default_crypto_provider();
    provider
        .secure_random
        .fill(&mut [0u8; 32])
        .map_err(|e| io::Error::other(format!("crypto RNG warmup failed: {e:?}")))?;
    for g in &provider.kx_groups {
        let _ = g.start().map_err(|e| io::Error::other(format!("kx group warmup failed: {e}")))?;
    }

    rustix::thread::set_no_new_privs(true).map_err(io::Error::from)?;
    #[cfg(any(test, feature = "fault-injection"))]
    let filter = build_net_worker_filter(allow_open);
    #[cfg(not(any(test, feature = "fault-injection")))]
    let filter = build_net_worker_filter();
    let prog = SockFprog { len: filter.len() as u16, filter: filter.as_ptr() };
    // SAFETY: `prog` points to `filter` which remains live for the duration of the syscall, and
    // the kernel copies the BPF program before `seccomp(SECCOMP_SET_MODE_FILTER)` returns.
    if unsafe { syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0 as c_ulong, (&raw const prog) as c_ulong) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Warms up `aws-lc-rs` RNG and `X25519MLKEM768` key exchange, sets `PR_SET_NO_NEW_PRIVS`, and
/// installs the network-worker seccomp-BPF denylist via `seccomp(SECCOMP_SET_MODE_FILTER, 0, ...)`,
/// returning `EPERM` for denied syscalls and killing wrong-arch or x32-ABI syscalls.
pub fn install_net_worker_seccomp() -> io::Result<()> {
    #[cfg(feature = "fault-injection")]
    {
        // `fault::point` opens `STRATA_FAULT_TRACE` post-sandbox when fault-injection is enabled.
        install_net_worker_seccomp_with(true)
    }
    #[cfg(all(test, not(feature = "fault-injection")))]
    {
        install_net_worker_seccomp_with(false)
    }
    #[cfg(not(any(test, feature = "fault-injection")))]
    {
        install_net_worker_seccomp_with()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::IntoRawFd;

    #[test]
    fn dup_raw_and_dup2_cloexec_enforce_bounds() {
        let (r, _w) = rustix::pipe::pipe().unwrap();
        let dup = dup_raw_cloexec(r.as_raw_fd(), 16).unwrap();
        assert!(dup.as_raw_fd() >= 16);
        assert!(rustix::io::fcntl_getfd(&dup).unwrap().contains(rustix::io::FdFlags::CLOEXEC));

        let err = dup_raw_cloexec(-1, 5).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(rustix::io::Errno::BADF.raw_os_error()));

        // Reserve a high slot as an open raw fd so parallel test threads cannot claim it.
        let target = dup_raw_cloexec(r.as_raw_fd(), 128).unwrap().into_raw_fd();
        // SAFETY: `target` was just released from its `OwnedFd` while still open, so no live
        // `OwnedFd` owns it and no other thread can allocate that fd number before `dup3`.
        let relocated = unsafe { dup2_cloexec(&r, target) }.unwrap();
        assert_eq!(relocated.as_raw_fd(), target);
        assert!(rustix::io::fcntl_getfd(&relocated).unwrap().contains(rustix::io::FdFlags::CLOEXEC));

        // SAFETY: Both calls fail validation before touching any descriptor.
        assert_eq!(unsafe { dup2_cloexec(&r, r.as_raw_fd()) }.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        // SAFETY: Negative target fails validation before touching any descriptor.
        assert_eq!(unsafe { dup2_cloexec(&r, -1) }.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn filter_jumps_land_on_eperm_and_thread_seccomp_enforces_denylist() {
        let strict = build_net_worker_filter(false);
        let relaxed = build_net_worker_filter(true);
        assert_eq!(strict.len(), relaxed.len() + OPEN_DENIED_SYSCALLS.len());
        for f in [strict, relaxed] {
            let eperm_idx = f.len() - 1;
            assert_eq!(f[eperm_idx].k, SECCOMP_RET_ERRNO | EPERM);
            let check_start = if cfg!(target_arch = "x86_64") { 6 } else { 4 };
            let allow_idx = f.len() - 2;
            assert_eq!(f[allow_idx].k, SECCOMP_RET_ALLOW);
            for (idx, insn) in f[check_start..allow_idx].iter().enumerate() {
                assert_eq!(check_start + idx + 1 + insn.jt as usize, eperm_idx);
            }
        }

        // Install seccomp on a dedicated thread so the test process itself stays unrestricted.
        let res = std::thread::spawn(|| -> io::Result<()> {
            install_net_worker_seccomp_with(false)?;
            let open_err = std::fs::File::open("/dev/null").unwrap_err();
            assert_eq!(open_err.raw_os_error(), Some(EPERM as i32));
            let unlink_err = std::fs::remove_file("/nonexistent-strata-seccomp-probe").unwrap_err();
            assert_eq!(unlink_err.raw_os_error(), Some(EPERM as i32));
            let mkdir_err = std::fs::create_dir("/nonexistent-strata-seccomp-dir").unwrap_err();
            assert_eq!(mkdir_err.raw_os_error(), Some(EPERM as i32));
            let provider = crate::crypto::default_crypto_provider();
            provider.kx_groups[0].start().map_err(|e| io::Error::other(format!("post-seccomp kx failed: {e}")))?;
            Ok(())
        })
        .join()
        .unwrap();
        res.unwrap();

        let pub_res = std::thread::spawn(|| -> io::Result<()> {
            install_net_worker_seccomp()?;
            if cfg!(feature = "fault-injection") {
                std::fs::File::open("/dev/null")?;
            } else {
                assert_eq!(std::fs::File::open("/dev/null").unwrap_err().raw_os_error(), Some(EPERM as i32));
            }
            assert_eq!(
                std::fs::remove_file("/nonexistent-strata-seccomp-probe").unwrap_err().raw_os_error(),
                Some(EPERM as i32)
            );
            Ok(())
        })
        .join()
        .unwrap();
        pub_res.unwrap();
    }
}
