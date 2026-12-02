use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

const SD_LISTEN_FDS_START: i32 = 3;
static TAKEN: AtomicBool = AtomicBool::new(false);

/// Takes systemd socket-activation descriptors (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`)
/// with `FD_CLOEXEC` set and clears the variables before threads or children are spawned.
/// Subsequent calls in the same process return an empty list.
pub fn listen_fds_named() -> Vec<(Option<String>, OwnedFd)> {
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
    // SAFETY: `TAKEN` ensures this executes at most once, and callers invoke `listen_fds*`
    // at process startup before any thread is spawned that could read the environment.
    unsafe {
        std::env::remove_var("LISTEN_PID");
        std::env::remove_var("LISTEN_FDS");
        std::env::remove_var("LISTEN_FDNAMES");
    }
    if !pid_ok {
        return Vec::new();
    }
    (0..n.max(0))
        .map(|i| {
            // SAFETY: under the socket-activation protocol systemd hands this process
            // ownership of descriptors 3..3+LISTEN_FDS, and `TAKEN` guarantees nothing else
            // wraps them a second time.
            let fd = unsafe { OwnedFd::from_raw_fd(SD_LISTEN_FDS_START + i) };
            let _ = rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC);
            let name = names.get(i as usize).filter(|s| !s.is_empty()).cloned();
            (name, fd)
        })
        .collect()
}

pub fn listen_fds() -> Vec<OwnedFd> {
    listen_fds_named().into_iter().map(|(_, fd)| fd).collect()
}
