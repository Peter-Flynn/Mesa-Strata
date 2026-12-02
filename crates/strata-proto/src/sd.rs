use std::os::fd::{FromRawFd, OwnedFd};

const SD_LISTEN_FDS_START: i32 = 3;

/// Takes systemd socket-activation descriptors (`LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`)
/// with `FD_CLOEXEC` set and clears the variables before threads or children are spawned.
pub fn listen_fds_named() -> Vec<(Option<String>, OwnedFd)> {
    let pid_ok =
        std::env::var("LISTEN_PID").ok().and_then(|p| p.parse::<u32>().ok()).is_some_and(|p| p == std::process::id());
    let n = std::env::var("LISTEN_FDS").ok().and_then(|n| n.parse::<i32>().ok()).unwrap_or(0);
    let names: Vec<String> =
        std::env::var("LISTEN_FDNAMES").ok().map(|s| s.split(':').map(str::to_string).collect()).unwrap_or_default();
    // SAFETY: remove_var is unsound only while another thread reads the environment; this
    // runs at the top of main, before any thread is spawned.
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
            // ownership of descriptors 3..3+LISTEN_FDS, and nothing else in the process
            // has wrapped them yet because this is the only place that reads LISTEN_FDS.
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
