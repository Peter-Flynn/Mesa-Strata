use std::ffi::c_int;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

const SD_LISTEN_FDS_START: i32 = 3;
const MAX_LISTEN_FDS: i32 = 1024;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;
static TAKEN: AtomicBool = AtomicBool::new(false);

// SAFETY: `fcntl` is a standard POSIX libc export matching this exact C ABI signature.
unsafe extern "C" {
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
}

/// Takes systemd socket-activation descriptors (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`)
/// with `FD_CLOEXEC` set and clears the variables. Subsequent calls return an empty list.
///
/// # Safety
///
/// - Callers must invoke this during single-threaded process startup before spawning any
///   threads, because clearing `LISTEN_*` via `std::env::remove_var` is UB if another thread
///   concurrently reads or mutates the environment.
/// - No live Rust owner (`OwnedFd`, `File`, socket, etc.) or active borrow may already own or
///   reference any descriptor in `3..3 + LISTEN_FDS`, because each open descriptor in that
///   range is wrapped via `OwnedFd::from_raw_fd` and closed on drop.
pub unsafe fn listen_fds_named() -> Vec<(Option<String>, OwnedFd)> {
    if TAKEN.swap(true, Ordering::AcqRel) {
        return Vec::new();
    }
    let pid_var = std::env::var("LISTEN_PID").ok();
    let fds_var = std::env::var("LISTEN_FDS").ok();
    let names_var = std::env::var("LISTEN_FDNAMES").ok();
    if pid_var.is_none() && fds_var.is_none() && names_var.is_none() {
        return Vec::new();
    }
    let pid_ok = pid_var.and_then(|p| p.parse::<u32>().ok()).is_some_and(|p| p == std::process::id());
    let n = fds_var.and_then(|n| n.parse::<i32>().ok()).unwrap_or(0);
    let names: Vec<String> = names_var.map(|s| s.split(':').map(str::to_string).collect()).unwrap_or_default();
    // SAFETY: Caller guarantees no other threads exist yet, and `TAKEN` ensures this executes
    // at most once per process.
    unsafe {
        std::env::remove_var("LISTEN_PID");
        std::env::remove_var("LISTEN_FDS");
        std::env::remove_var("LISTEN_FDNAMES");
    }
    if !pid_ok || n <= 0 || n > MAX_LISTEN_FDS {
        return Vec::new();
    }
    (0..n)
        .filter_map(|i| {
            let raw = SD_LISTEN_FDS_START.checked_add(i)?;
            // SAFETY: `fcntl(F_SETFD, FD_CLOEXEC)` validates `raw` in the kernel without
            // Rust descriptor-validity preconditions, returning -1 if `raw` is not open.
            if unsafe { fcntl(raw as c_int, F_SETFD, FD_CLOEXEC) } < 0 {
                return None;
            }
            // SAFETY: `fcntl` just confirmed `raw` is an open descriptor, the caller guarantees
            // no live Rust owner or active borrow already holds descriptors in `3..3 + LISTEN_FDS`,
            // and `TAKEN` ensures this function wraps each descriptor at most once.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let name = names.get(i as usize).filter(|s| !s.is_empty()).cloned();
            Some((name, fd))
        })
        .collect()
}

/// # Safety
///
/// - Callers must invoke this during single-threaded process startup before spawning any
///   threads, because `listen_fds_named` clears `LISTEN_*` via `std::env::remove_var`.
/// - No live Rust owner (`OwnedFd`, `File`, socket, etc.) or active borrow may already own or
///   reference any descriptor in `3..3 + LISTEN_FDS`.
pub unsafe fn listen_fds() -> Vec<OwnedFd> {
    // SAFETY: Caller upholds both the single-threaded startup and descriptor-ownership
    // preconditions of `listen_fds_named`.
    unsafe { listen_fds_named() }.into_iter().map(|(_, fd)| fd).collect()
}
