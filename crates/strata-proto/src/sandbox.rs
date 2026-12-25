// SPDX-License-Identifier: CC0-1.0
//! Linux fd-hygiene and seccomp-BPF primitives shared by isolated network worker processes.

use std::ffi::{c_int, c_long, c_ulong};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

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
    85,  // creat
    87,  // unlink
    90,  // chmod
    91,  // fchmod
    92,  // chown
    93,  // fchown
    94,  // lchown
    101, // ptrace
    260, // fchownat
    263, // unlinkat
    264, // renameat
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
    35,  // unlinkat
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

unsafe extern "C" {
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn syscall(num: c_long, ...) -> c_long;
    fn close(fd: c_int) -> c_int;
    fn sysconf(name: c_int) -> c_long;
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

/// Closes every file descriptor `>= min_fd` using `close_range(2)`, falling back to a bounded
/// `close(2)` loop up to `_SC_OPEN_MAX` (capped at 65,536) if the kernel returns `ENOSYS`.
pub fn close_fds_from(min_fd: u32) -> io::Result<()> {
    // SAFETY: `close_range(min_fd, u32::MAX, 0)` passes three `c_ulong` arguments to variadic
    // `syscall(2)` and closes descriptors `>= min_fd`.
    let rc = unsafe { syscall(SYS_CLOSE_RANGE, min_fd as c_ulong, u32::MAX as c_ulong, 0 as c_ulong) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ENOSYS) {
        return Err(err);
    }
    // SAFETY: `sysconf(_SC_OPEN_MAX)` has no preconditions.
    let limit = unsafe { sysconf(SC_OPEN_MAX) };
    let max_fd = if limit > min_fd as c_long { (limit as i64).min(65_536) as c_int } else { 1024 };
    for fd in (min_fd as c_int)..max_fd {
        // SAFETY: Closing unused descriptors `>= min_fd` during sandbox setup; `EBADF` is harmless.
        unsafe {
            close(fd);
        }
    }
    Ok(())
}

fn build_net_worker_filter(allow_open_for_fault_injection: bool) -> Vec<SockFilter> {
    let open_slice = if allow_open_for_fault_injection { &[][..] } else { OPEN_DENIED_SYSCALLS };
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

/// Sets `PR_SET_NO_NEW_PRIVS` and installs the network-worker seccomp-BPF denylist via
/// `seccomp(SECCOMP_SET_MODE_FILTER, 0, ...)`, returning `EPERM` for denied syscalls and killing
/// processes attempting wrong-arch or x32-ABI syscalls.
pub fn install_net_worker_seccomp(allow_open_for_fault_injection: bool) -> io::Result<()> {
    rustix::thread::set_no_new_privs(true).map_err(io::Error::from)?;
    let filter = build_net_worker_filter(allow_open_for_fault_injection);
    let prog = SockFprog { len: filter.len() as u16, filter: filter.as_ptr() };
    // SAFETY: `prog` points to `filter` which remains live for the duration of the syscall, and
    // the kernel copies the BPF program before `seccomp(SECCOMP_SET_MODE_FILTER)` returns.
    if unsafe { syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0 as c_ulong, (&raw const prog) as c_ulong) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn dup_raw_cloexec_valid_and_invalid_fd() {
        let (r, _w) = rustix::pipe::pipe().unwrap();
        let dup = dup_raw_cloexec(r.as_raw_fd(), 16).unwrap();
        assert!(dup.as_raw_fd() >= 16);
        assert!(rustix::io::fcntl_getfd(&dup).unwrap().contains(rustix::io::FdFlags::CLOEXEC));

        let err = dup_raw_cloexec(-1, 5).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(rustix::io::Errno::BADF.raw_os_error()));
    }

    #[test]
    fn filter_jumps_land_on_eperm_and_thread_seccomp_enforces_denylist() {
        for allow_open in [false, true] {
            let f = build_net_worker_filter(allow_open);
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
            install_net_worker_seccomp(false)?;
            let open_err = std::fs::File::open("/dev/null").unwrap_err();
            assert_eq!(open_err.raw_os_error(), Some(EPERM as i32));
            let unlink_err = std::fs::remove_file("/nonexistent-strata-seccomp-probe").unwrap_err();
            assert_eq!(unlink_err.raw_os_error(), Some(EPERM as i32));
            Ok(())
        })
        .join()
        .unwrap();
        res.unwrap();
    }
}
