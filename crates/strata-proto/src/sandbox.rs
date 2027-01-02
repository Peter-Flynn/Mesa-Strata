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
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_MAXINSNS: usize = 4096;

// seccomp_data.args[0] sits at byte offset 16 (u64); lo/hi 32-bit word layout requires little-endian.
const _: () = assert!(cfg!(target_endian = "little"));
const SECCOMP_DATA_NR_OFF: u32 = 0;
const SECCOMP_DATA_ARCH_OFF: u32 = 4;
const SECCOMP_DATA_ARG0_LO_OFF: u32 = 16;
const SECCOMP_DATA_ARG0_HI_OFF: u32 = 20;

// <linux/sched.h>: CLONE_THREAD and union of all CLONE_NEW* flags
// (NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET | NEWTIME).
const CLONE_THREAD: u32 = 0x0001_0000;
const CLONE_NEW_MASK: u32 = 0x7E02_0080;

const SYS_CLONE3: u32 = 435;
const SYS_CLOSE_RANGE: c_long = 436;
const ENOSYS: i32 = 38;
const SC_OPEN_MAX: c_int = 4;

#[cfg(target_arch = "x86_64")]
const SYS_SECCOMP: c_long = 317;
#[cfg(target_arch = "x86_64")]
const SYS_CLONE: u32 = 56;
#[cfg(target_arch = "x86_64")]
const SYS_KILL: u32 = 62;
#[cfg(target_arch = "x86_64")]
const SYS_TGKILL: u32 = 234;
#[cfg(target_arch = "x86_64")]
const SYS_PRLIMIT64: u32 = 302;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
#[cfg(target_arch = "x86_64")]
const BASE_DENIED_SYSCALLS: &[u32] = &[
    17,  // pread64
    18,  // pwrite64
    29,  // shmget
    30,  // shmat
    41,  // socket
    42,  // connect
    43,  // accept
    49,  // bind
    50,  // listen
    53,  // socketpair
    57,  // fork
    58,  // vfork
    59,  // execve
    64,  // semget
    68,  // msgget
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
    129, // rt_sigqueueinfo
    133, // mknod
    135, // personality
    141, // setpriority
    142, // sched_setparam
    144, // sched_setscheduler
    155, // pivot_root
    161, // chroot
    165, // mount
    166, // umount2
    200, // tkill
    203, // sched_setaffinity
    240, // mq_open
    248, // add_key
    249, // request_key
    250, // keyctl
    251, // ioprio_set
    258, // mkdirat
    259, // mknodat
    260, // fchownat
    263, // unlinkat
    264, // renameat
    265, // linkat
    266, // symlinkat
    268, // fchmodat
    272, // unshare
    285, // fallocate
    288, // accept4
    295, // preadv
    296, // pwritev
    297, // rt_tgsigqueueinfo
    298, // perf_event_open
    304, // open_by_handle_at
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    312, // kcmp
    314, // sched_setattr
    316, // renameat2
    319, // memfd_create
    321, // bpf
    322, // execveat
    323, // userfaultfd
    327, // preadv2
    328, // pwritev2
    424, // pidfd_send_signal
    425, // io_uring_setup
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    434, // pidfd_open
    438, // pidfd_getfd
    442, // mount_setattr
    447, // memfd_secret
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
const SYS_CLONE: u32 = 220;
#[cfg(target_arch = "aarch64")]
const SYS_KILL: u32 = 129;
#[cfg(target_arch = "aarch64")]
const SYS_TGKILL: u32 = 131;
#[cfg(target_arch = "aarch64")]
const SYS_PRLIMIT64: u32 = 261;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(target_arch = "aarch64")]
const BASE_DENIED_SYSCALLS: &[u32] = &[
    30,  // ioprio_set
    33,  // mknodat
    34,  // mkdirat
    35,  // unlinkat
    36,  // symlinkat
    37,  // linkat
    38,  // renameat
    39,  // umount2
    40,  // mount
    41,  // pivot_root
    45,  // truncate
    46,  // ftruncate
    47,  // fallocate
    51,  // chroot
    52,  // fchmod
    53,  // fchmodat
    54,  // fchownat
    55,  // fchown
    67,  // pread64
    68,  // pwrite64
    69,  // preadv
    70,  // pwritev
    92,  // personality
    97,  // unshare
    117, // ptrace
    118, // sched_setparam
    119, // sched_setscheduler
    122, // sched_setaffinity
    130, // tkill
    138, // rt_sigqueueinfo
    140, // setpriority
    180, // mq_open
    186, // msgget
    190, // semget
    194, // shmget
    196, // shmat
    198, // socket
    199, // socketpair
    200, // bind
    201, // listen
    202, // accept
    203, // connect
    217, // add_key
    218, // request_key
    219, // keyctl
    221, // execve
    240, // rt_tgsigqueueinfo
    241, // perf_event_open
    242, // accept4
    265, // open_by_handle_at
    268, // setns
    270, // process_vm_readv
    271, // process_vm_writev
    272, // kcmp
    274, // sched_setattr
    276, // renameat2
    279, // memfd_create
    280, // bpf
    281, // execveat
    282, // userfaultfd
    286, // preadv2
    287, // pwritev2
    424, // pidfd_send_signal
    425, // io_uring_setup
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    434, // pidfd_open
    438, // pidfd_getfd
    442, // mount_setattr
    447, // memfd_secret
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
    let self_pid = std::process::id();
    assert!(self_pid > 0);

    let mut filter = Vec::with_capacity(total_denied + 34);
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

    // Every conditional rule below terminates on match and skips past its body on mismatch
    // without touching accumulator A, so A still holds seccomp_data.nr for subsequent rules.

    // Return ENOSYS for clone3 so glibc/musl pthread_create falls back cleanly to clone(2).
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 1, k: SYS_CLONE3 });
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | (ENOSYS as u32) });

    // Allow clone(2) only for same-process threads with zero CLONE_NEW* bits and zero high word.
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 7, k: SYS_CLONE });
    filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_ARG0_HI_OFF });
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 4, k: 0 });
    filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_ARG0_LO_OFF });
    filter.push(SockFilter { code: BPF_JMP | BPF_JSET | BPF_K, jt: 0, jf: 2, k: CLONE_THREAD });
    filter.push(SockFilter { code: BPF_JMP | BPF_JSET | BPF_K, jt: 1, jf: 0, k: CLONE_NEW_MASK });
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });

    // Allow kill/tgkill only when targeting self_pid (preserves glibc raise/abort and fault::point).
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: SYS_KILL });
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 6, k: SYS_TGKILL });
    filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_ARG0_HI_OFF });
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 3, k: 0 });
    filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_ARG0_LO_OFF });
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 1, k: self_pid });
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });

    // Allow prlimit64 only on self (pid 0 or self_pid).
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 7, k: SYS_PRLIMIT64 });
    filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_ARG0_HI_OFF });
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 4, k: 0 });
    filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_ARG0_LO_OFF });
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: 0 });
    filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 1, k: self_pid });
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });

    for (i, &nr) in BASE_DENIED_SYSCALLS.iter().chain(open_slice.iter()).enumerate() {
        // Jump past remaining JEQ checks and the ALLOW instruction onto ERRNO(EPERM).
        let jt = u8::try_from(total_denied - i).expect("seccomp denylist jump fits in u8");
        filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt, jf: 0, k: nr });
    }
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });
    assert!(filter.len() <= BPF_MAXINSNS);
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
    let len = u16::try_from(filter.len()).expect("seccomp filter length fits in u16");
    let prog = SockFprog { len, filter: filter.as_ptr() };
    // SAFETY: `prog` points to `filter` which remains live for the duration of the syscall, and
    // the kernel copies the BPF program before `seccomp(SECCOMP_SET_MODE_FILTER)` returns.
    if unsafe { syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0 as c_ulong, (&raw const prog) as c_ulong) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Warms up `aws-lc-rs` RNG and `X25519MLKEM768` key exchange, sets `PR_SET_NO_NEW_PRIVS`, and
/// installs the network-worker seccomp-BPF filter via `seccomp(SECCOMP_SET_MODE_FILTER, 0, ...)`:
/// kills wrong-arch or x32-ABI syscalls, returns `ENOSYS` for `clone3` (forcing `clone(2)`
/// fallback), restricts `clone` to same-process threads without namespace flags, confines
/// `kill`/`tgkill`/`prlimit64` to self, and returns `EPERM` for all denied syscalls.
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

    const RLIMIT_NOFILE: c_ulong = 7;
    const SIGCHLD: c_ulong = 17;
    const CLONE_NEWUSER: u32 = 0x1000_0000;
    const CLONE_NEWTIME: u32 = 0x0000_0080;

    #[cfg(target_arch = "x86_64")]
    const SYS_FORK: c_long = 57;
    #[cfg(target_arch = "x86_64")]
    const SYS_GETTID: c_long = 186;
    #[cfg(target_arch = "x86_64")]
    const SYS_UNSHARE: c_long = 272;

    #[cfg(target_arch = "aarch64")]
    const SYS_GETTID: c_long = 178;
    #[cfg(target_arch = "aarch64")]
    const SYS_UNSHARE: c_long = 97;

    #[repr(C)]
    #[derive(Default)]
    struct Rlimit64 {
        cur: u64,
        max: u64,
    }

    // SAFETY: Standard POSIX libc export.
    unsafe extern "C" {
        fn fork() -> c_int;
    }

    fn eval_bpf(filter: &[SockFilter], arch: u32, nr: u32, arg0: u64) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < filter.len() {
            let insn = filter[pc];
            match insn.code {
                c if c == BPF_LD | BPF_W | BPF_ABS => {
                    acc = match insn.k {
                        SECCOMP_DATA_NR_OFF => nr,
                        SECCOMP_DATA_ARCH_OFF => arch,
                        SECCOMP_DATA_ARG0_LO_OFF => arg0 as u32,
                        SECCOMP_DATA_ARG0_HI_OFF => (arg0 >> 32) as u32,
                        other => panic!("unexpected BPF_ABS offset {other}"),
                    };
                    pc += 1;
                }
                c if c == BPF_JMP | BPF_JEQ | BPF_K => {
                    pc += 1 + if acc == insn.k { insn.jt } else { insn.jf } as usize;
                }
                #[cfg(target_arch = "x86_64")]
                c if c == BPF_JMP | BPF_JGE | BPF_K => {
                    pc += 1 + if acc >= insn.k { insn.jt } else { insn.jf } as usize;
                }
                c if c == BPF_JMP | BPF_JSET | BPF_K => {
                    pc += 1 + if (acc & insn.k) != 0 { insn.jt } else { insn.jf } as usize;
                }
                c if c == BPF_RET | BPF_K => return insn.k,
                other => panic!("unexpected BPF opcode {other:#x}"),
            }
        }
        panic!("BPF program fell off end without RET");
    }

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
    fn filter_rules_match_all_denylist_and_argument_invariants() {
        let conditional = [SYS_CLONE3, SYS_CLONE, SYS_KILL, SYS_TGKILL, SYS_PRLIMIT64];
        for w in BASE_DENIED_SYSCALLS.windows(2) {
            assert!(w[0] < w[1], "BASE_DENIED_SYSCALLS must be strictly sorted: {} >= {}", w[0], w[1]);
        }
        for &nr in OPEN_DENIED_SYSCALLS.iter().chain(conditional.iter()) {
            assert!(!BASE_DENIED_SYSCALLS.contains(&nr), "duplicate syscall {nr} in BASE_DENIED_SYSCALLS");
        }

        let strict = build_net_worker_filter(false);
        let relaxed = build_net_worker_filter(true);
        assert!(strict.len() <= BPF_MAXINSNS);
        assert_eq!(strict.len(), relaxed.len() + OPEN_DENIED_SYSCALLS.len());

        let self_pid = u64::from(std::process::id());
        let eperm = SECCOMP_RET_ERRNO | EPERM;
        let enosys = SECCOMP_RET_ERRNO | (ENOSYS as u32);

        for (is_strict, f) in [(true, &strict), (false, &relaxed)] {
            assert_eq!(eval_bpf(f, AUDIT_ARCH ^ 1, 0, 0), SECCOMP_RET_KILL_PROCESS);
            #[cfg(target_arch = "x86_64")]
            assert_eq!(eval_bpf(f, AUDIT_ARCH, X32_SYSCALL_BIT, 0), SECCOMP_RET_KILL_PROCESS);

            assert_eq!(eval_bpf(f, AUDIT_ARCH, SYS_CLONE3, 0), enosys);

            // clone: allow only arg0_hi == 0 && CLONE_THREAD && no CLONE_NEW* bits.
            assert_eq!(eval_bpf(f, AUDIT_ARCH, SYS_CLONE, u64::from(CLONE_THREAD)), SECCOMP_RET_ALLOW);
            assert_eq!(eval_bpf(f, AUDIT_ARCH, SYS_CLONE, 0), eperm);
            assert_eq!(eval_bpf(f, AUDIT_ARCH, SYS_CLONE, SIGCHLD), eperm);
            assert_eq!(eval_bpf(f, AUDIT_ARCH, SYS_CLONE, (1u64 << 32) | u64::from(CLONE_THREAD)), eperm);
            for ns_flag in [
                0x0002_0000u32, // CLONE_NEWNS
                0x0200_0000,    // CLONE_NEWCGROUP
                0x0400_0000,    // CLONE_NEWUTS
                0x0800_0000,    // CLONE_NEWIPC
                CLONE_NEWUSER,
                0x2000_0000, // CLONE_NEWPID
                0x4000_0000, // CLONE_NEWNET
                CLONE_NEWTIME,
            ] {
                assert_eq!(eval_bpf(f, AUDIT_ARCH, SYS_CLONE, u64::from(CLONE_THREAD | ns_flag)), eperm);
            }

            // kill / tgkill: allow only exact self_pid with arg0_hi == 0.
            for nr in [SYS_KILL, SYS_TGKILL] {
                assert_eq!(eval_bpf(f, AUDIT_ARCH, nr, self_pid), SECCOMP_RET_ALLOW);
                for bad in [0u64, 1, self_pid + 1, u64::MAX, (1u64 << 32) | self_pid] {
                    if bad != self_pid {
                        assert_eq!(eval_bpf(f, AUDIT_ARCH, nr, bad), eperm);
                    }
                }
            }

            // prlimit64: allow only pid 0 or self_pid with arg0_hi == 0.
            assert_eq!(eval_bpf(f, AUDIT_ARCH, SYS_PRLIMIT64, 0), SECCOMP_RET_ALLOW);
            assert_eq!(eval_bpf(f, AUDIT_ARCH, SYS_PRLIMIT64, self_pid), SECCOMP_RET_ALLOW);
            for bad in [1u64, self_pid + 1, u64::MAX, 1u64 << 32, (1u64 << 32) | self_pid] {
                if bad != self_pid {
                    assert_eq!(eval_bpf(f, AUDIT_ARCH, SYS_PRLIMIT64, bad), eperm);
                }
            }

            for &nr in BASE_DENIED_SYSCALLS {
                assert_eq!(eval_bpf(f, AUDIT_ARCH, nr, 0), eperm);
            }
            let open_expected = if is_strict { eperm } else { SECCOMP_RET_ALLOW };
            for &nr in OPEN_DENIED_SYSCALLS {
                assert_eq!(eval_bpf(f, AUDIT_ARCH, nr, 0), open_expected);
            }
            // Benign read/write-class syscall numbers stay allowed.
            assert_eq!(eval_bpf(f, AUDIT_ARCH, 0, 0), SECCOMP_RET_ALLOW);
        }
    }

    fn run_seccomp_child_assertions() {
        let self_pid = std::process::id() as c_ulong;
        let ppid = rustix::process::getppid().expect("child must have a parent pid").as_raw_nonzero().get() as c_ulong;
        assert_ne!(ppid, self_pid);
        // SAFETY: `gettid(2)` takes no arguments and always succeeds.
        let self_tid = unsafe { syscall(SYS_GETTID) } as c_ulong;

        // Prove parent is reachable before seccomp so subsequent EPERM results prove seccomp enforcement.
        let mut rlim = Rlimit64::default();
        // SAFETY: Signal 0 only checks target existence/permission without delivering a signal.
        assert_eq!(unsafe { syscall(SYS_KILL as c_long, ppid, 0 as c_ulong) }, 0);
        // SAFETY: Read-only prlimit64 query (new_limit = NULL) into a valid `Rlimit64` buffer.
        let rc = unsafe {
            syscall(SYS_PRLIMIT64 as c_long, ppid, RLIMIT_NOFILE, std::ptr::null::<Rlimit64>(), &raw mut rlim)
        };
        assert_eq!(rc, 0);

        install_net_worker_seccomp_with(false).unwrap();

        // 1. Thread spawning succeeds via clone3 -> ENOSYS fallback to clone(CLONE_THREAD).
        assert_eq!(std::thread::spawn(|| 42u32).join().unwrap(), 42);

        // 2. Filesystem open/mutate syscalls fail with EPERM; pre-warmed crypto still works.
        assert_eq!(std::fs::File::open("/dev/null").unwrap_err().raw_os_error(), Some(EPERM as i32));
        assert_eq!(
            std::fs::remove_file("/nonexistent-strata-seccomp-probe").unwrap_err().raw_os_error(),
            Some(EPERM as i32),
        );
        let provider = crate::crypto::default_crypto_provider();
        provider.kx_groups[0].start().expect("post-seccomp kx failed");

        // 3. Namespace creation fails with EPERM.
        // SAFETY: `unshare(CLONE_NEWUSER)` takes one bitmask argument and is blocked by seccomp.
        assert_eq!(unsafe { syscall(SYS_UNSHARE, CLONE_NEWUSER as c_ulong) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EPERM as i32));

        // 4. Cross-process kill/tgkill fail with EPERM while self-signaling succeeds.
        // SAFETY: Signal 0 performs no delivery; blocked by seccomp for `ppid`, allowed for `self_pid`.
        assert_eq!(unsafe { syscall(SYS_KILL as c_long, ppid, 0 as c_ulong) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EPERM as i32));
        // SAFETY: Signal 0 performs no delivery; blocked by seccomp for `ppid`.
        assert_eq!(unsafe { syscall(SYS_TGKILL as c_long, ppid, ppid, 0 as c_ulong) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EPERM as i32));
        // SAFETY: Signal 0 targeting self checks liveness without sending a signal.
        assert_eq!(unsafe { syscall(SYS_KILL as c_long, self_pid, 0 as c_ulong) }, 0);
        // SAFETY: Signal 0 targeting self thread group and thread checks liveness without sending a signal.
        assert_eq!(unsafe { syscall(SYS_TGKILL as c_long, self_pid, self_tid, 0 as c_ulong) }, 0);

        // 5. Cross-process prlimit64 fails with EPERM while self queries (0 and self_pid) succeed.
        for target in [1 as c_ulong, ppid] {
            // SAFETY: Read-only prlimit64 query into valid `Rlimit64` buffer; blocked by seccomp.
            let rc = unsafe {
                syscall(SYS_PRLIMIT64 as c_long, target, RLIMIT_NOFILE, std::ptr::null::<Rlimit64>(), &raw mut rlim)
            };
            assert_eq!(rc, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EPERM as i32));
        }
        for target in [0 as c_ulong, self_pid] {
            // SAFETY: Read-only prlimit64 query on self into valid `Rlimit64` buffer.
            let rc = unsafe {
                syscall(SYS_PRLIMIT64 as c_long, target, RLIMIT_NOFILE, std::ptr::null::<Rlimit64>(), &raw mut rlim)
            };
            assert_eq!(rc, 0);
        }

        // 6. Process creation (libc fork, non-thread clone, clone+CLONE_NEW*, raw fork) fails with EPERM.
        // SAFETY: `fork()` is invoked in a single-threaded child after joining the test thread and
        // is blocked by seccomp with EPERM; abort defensively if it ever unexpectedly spawned.
        let fork_rc = unsafe { fork() };
        if fork_rc == 0 {
            std::process::abort();
        }
        assert_eq!(fork_rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EPERM as i32));

        // SAFETY: Raw non-thread `clone(SIGCHLD, 0, ...)` is intercepted by seccomp before creating a task.
        let clone_rc =
            unsafe { syscall(SYS_CLONE as c_long, SIGCHLD, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) };
        if clone_rc == 0 {
            std::process::abort();
        }
        assert_eq!(clone_rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EPERM as i32));

        // SAFETY: `clone(CLONE_THREAD | CLONE_NEWUSER, ...)` is intercepted by seccomp before creating a task.
        let ns_clone_rc = unsafe {
            syscall(
                SYS_CLONE as c_long,
                (CLONE_THREAD | CLONE_NEWUSER) as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            )
        };
        assert_eq!(ns_clone_rc, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EPERM as i32));

        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: Raw `SYS_fork` is in `BASE_DENIED_SYSCALLS` and returns EPERM before forking.
            let raw_fork_rc = unsafe { syscall(SYS_FORK) };
            if raw_fork_rc == 0 {
                std::process::abort();
            }
            assert_eq!(raw_fork_rc, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(EPERM as i32));
        }
    }

    #[test]
    fn live_child_seccomp_enforces_hardened_policy() {
        const CHILD_ENV: &str = "STRATA_TEST_SECCOMP_CHILD";
        if std::env::var_os(CHILD_ENV).is_some_and(|v| v == "1") {
            run_seccomp_child_assertions();
            return;
        }

        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sandbox::tests::live_child_seccomp_enforces_hardened_policy",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "seccomp child failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );

        // Verify the public wrapper respects the `fault-injection` open-allowance toggle.
        let pub_res = std::thread::spawn(|| -> io::Result<()> {
            install_net_worker_seccomp()?;
            if cfg!(feature = "fault-injection") {
                std::fs::File::open("/dev/null")?;
            } else {
                assert_eq!(std::fs::File::open("/dev/null").unwrap_err().raw_os_error(), Some(EPERM as i32));
            }
            assert_eq!(
                std::fs::remove_file("/nonexistent-strata-seccomp-probe").unwrap_err().raw_os_error(),
                Some(EPERM as i32),
            );
            Ok(())
        })
        .join()
        .unwrap();
        pub_res.unwrap();
    }
}
