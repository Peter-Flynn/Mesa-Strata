//! Standalone seccomp-sandboxed ZFS send-stream validator (`stdin -> stdout`).
//!
//! Exit codes:
//! - `0`: valid stream reached `DRR_END` with verified Fletcher-4 checksum and EOF.
//! - `1`: validation, argument, sandbox, or I/O error (short diagnostic on stderr).
//! - `2`: truncated EOF before `DRR_END` (caller keeps `zfs receive -s` resume state).

use std::fs::File;
use std::io::{BufWriter, ErrorKind, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::process::exit;

use strata_zstream::record::{DMU_OST_ZFS, DMU_OST_ZVOL};
use strata_zstream::{Expect, PushError, Validator};

const EXIT_OK: i32 = 0;
const EXIT_INVALID: i32 = 1;
const EXIT_TRUNCATED: i32 = 2;
const IO_BUF_BYTES: usize = 256 * 1024;

// Prevents `File::drop` from invoking `close(1)` (absent from the seccomp allowlist) even when
// wrapped inside `BufWriter`.
struct NoCloseFile(ManuallyDrop<File>);

impl Write for NoCloseFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn parse_args() -> Result<Expect, String> {
    let mut args = std::env::args().skip(1);
    let mut fromguid: Option<u64> = None;
    let mut toguid: Option<u64> = None;
    let mut allow_raw = false;
    let mut require_raw = false;
    let mut expected_objset_type: Option<u32> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--fromguid" => {
                if fromguid.is_some() {
                    return Err("duplicate --fromguid".into());
                }
                let val = args.next().ok_or("missing value for --fromguid")?;
                fromguid = Some(val.parse::<u64>().map_err(|_| format!("invalid --fromguid {val:?}"))?);
            }
            "--toguid" => {
                if toguid.is_some() {
                    return Err("duplicate --toguid".into());
                }
                let val = args.next().ok_or("missing value for --toguid")?;
                toguid = Some(val.parse::<u64>().map_err(|_| format!("invalid --toguid {val:?}"))?);
            }
            "--allow-raw" => allow_raw = true,
            "--require-raw" => {
                allow_raw = true;
                require_raw = true;
            }
            "--objset-type" => {
                if expected_objset_type.is_some() {
                    return Err("duplicate --objset-type".into());
                }
                let val = args.next().ok_or("missing value for --objset-type")?;
                expected_objset_type = Some(match val.as_str() {
                    "zfs" => DMU_OST_ZFS,
                    "zvol" => DMU_OST_ZVOL,
                    _ => return Err(format!("invalid --objset-type {val:?} (expected zfs or zvol)")),
                });
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let fromguid = fromguid.ok_or("missing required --fromguid")?;
    Ok(Expect { fromguid, toguid, allow_raw, require_raw, expected_objset_type })
}

#[cfg(target_os = "linux")]
mod sandbox {
    use std::ffi::{c_int, c_long, c_ulong};
    use std::io;

    // Linux syscall and prctl/BPF/seccomp ABI constants (<linux/prctl.h>, <linux/seccomp.h>,
    // <linux/bpf_common.h>, <linux/audit.h>, <asm/unistd.h>).
    const PR_SET_SECCOMP: c_int = 22;
    const PR_SET_NO_NEW_PRIVS: c_int = 38;
    const SECCOMP_MODE_FILTER: c_ulong = 2;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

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
    const ALLOWED_SYSCALLS: &[u32] = &[
        0,   // read
        1,   // write
        9,   // mmap
        11,  // munmap
        12,  // brk
        15,  // rt_sigreturn
        25,  // mremap
        28,  // madvise
        60,  // exit
        202, // futex
        231, // exit_group
    ];

    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xC000_00B7;
    #[cfg(target_arch = "aarch64")]
    const ALLOWED_SYSCALLS: &[u32] = &[
        63,  // read
        64,  // write
        93,  // exit
        94,  // exit_group
        98,  // futex
        139, // rt_sigreturn
        214, // brk
        215, // munmap
        216, // mremap
        222, // mmap
        233, // madvise
    ];

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("strata-zvalidate seccomp filter supports x86_64 and aarch64 Linux");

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

    // SAFETY: Standard Linux libc exports matching these exact C ABI signatures.
    unsafe extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
        fn prctl(option: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
        fn sysconf(name: c_int) -> c_long;
    }

    fn close_extra_fds() -> io::Result<()> {
        // SAFETY: close_range(3, u32::MAX, 0) passes three `c_ulong` arguments to variadic
        // `syscall(2)` and closes inherited descriptors >= 3 without affecting stdin/stdout/stderr.
        let rc = unsafe { syscall(SYS_CLOSE_RANGE, 3 as c_ulong, u32::MAX as c_ulong, 0 as c_ulong) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ENOSYS) {
            return Err(err);
        }
        // SAFETY: sysconf(_SC_OPEN_MAX) has no preconditions.
        let limit = unsafe { sysconf(SC_OPEN_MAX) };
        let max_fd = if limit > 3 { (limit as i64).min(65536) as c_int } else { 1024 };
        for fd in 3..max_fd {
            // SAFETY: closing arbitrary descriptors >= 3 in a single-threaded process before
            // starting I/O; EBADF on unallocated fds is harmless.
            unsafe {
                close(fd);
            }
        }
        Ok(())
    }

    fn install_seccomp() -> io::Result<()> {
        // SAFETY: PR_SET_NO_NEW_PRIVS is a process-wide one-way flag required to install an
        // unprivileged seccomp filter.
        if unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1 as c_ulong, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let n = ALLOWED_SYSCALLS.len();
        let mut filter = Vec::with_capacity(n + 6);
        filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_ARCH_OFF });
        filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: AUDIT_ARCH });
        filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
        filter.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: SECCOMP_DATA_NR_OFF });
        for (i, &nr) in ALLOWED_SYSCALLS.iter().enumerate() {
            // Jump past remaining JEQ checks and the trailing KILL instruction onto ALLOW.
            filter.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: (n - i) as u8, jf: 0, k: nr });
        }
        filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
        filter.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });

        let prog = SockFprog { len: filter.len() as u16, filter: filter.as_ptr() };
        // SAFETY: `prog` points to `filter` which stays live for the duration of the prctl call,
        // and `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` copies the BPF program into
        // the kernel before returning.
        if unsafe {
            prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, (&raw const prog) as c_ulong, 0 as c_ulong, 0 as c_ulong)
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn enter() -> io::Result<()> {
        close_extra_fds()?;
        install_seccomp()
    }
}

#[cfg(not(target_os = "linux"))]
mod sandbox {
    pub fn enter() -> std::io::Result<()> {
        Ok(())
    }
}

fn write_err(stderr: &mut File, msg: &str) {
    let mut line = String::with_capacity(msg.len() + 19);
    line.push_str("strata-zvalidate: ");
    line.push_str(msg);
    line.push('\n');
    let _ = stderr.write_all(line.as_bytes());
}

fn main() {
    // ManuallyDrop / NoCloseFile prevent File::drop from issuing close(0/1/2), which is absent
    // from the seccomp allowlist, and bypass std::io::Stdout's LineWriter newline scan.
    // SAFETY: fds 0, 1, and 2 are the process's standard streams and are never closed here.
    let mut stdin = ManuallyDrop::new(unsafe { File::from_raw_fd(0) });
    // SAFETY: fd 1 is stdout and is never closed because NoCloseFile holds ManuallyDrop<File>.
    let mut stdout =
        BufWriter::with_capacity(IO_BUF_BYTES, NoCloseFile(ManuallyDrop::new(unsafe { File::from_raw_fd(1) })));
    // SAFETY: fd 2 is stderr and is never closed because of ManuallyDrop.
    let mut stderr = ManuallyDrop::new(unsafe { File::from_raw_fd(2) });

    let expect = match parse_args() {
        Ok(e) => e,
        Err(msg) => {
            write_err(&mut stderr, &msg);
            exit(EXIT_INVALID);
        }
    };

    let mut validator = Validator::new(expect);
    let mut buf = vec![0u8; IO_BUF_BYTES];

    if let Err(e) = sandbox::enter() {
        write_err(&mut stderr, &format!("sandbox setup failed: {e}"));
        exit(EXIT_INVALID);
    }

    loop {
        let n = match stdin.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                write_err(&mut stderr, &format!("stdin: {e}"));
                exit(EXIT_INVALID);
            }
        };
        if let Err(e) = validator.push_with(&buf[..n], |chunk| stdout.write_all(chunk)) {
            match e {
                PushError::Stream(se) => write_err(&mut stderr, &se.to_string()),
                PushError::Sink(ioe) => write_err(&mut stderr, &format!("stdout: {ioe}")),
            }
            exit(EXIT_INVALID);
        }
    }

    if validator.is_done() {
        if let Err(e) = stdout.flush() {
            write_err(&mut stderr, &format!("stdout: {e}"));
            exit(EXIT_INVALID);
        }
        exit(EXIT_OK);
    }
    // Flush validated prefix before truncated exit so `zfs receive -s` retains all valid records.
    let _ = stdout.flush();
    exit(EXIT_TRUNCATED);
}
