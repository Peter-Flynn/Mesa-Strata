use std::ffi::c_int;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use strata_proto::crypto::Ed25519Seed;
use strata_proto::local::LocalSock;
use strata_proto::sandbox::{close_fds_from, dup_raw_cloexec};

use crate::config::ClientConfig;
use crate::ipc::{CReq, CResp};
use crate::net::NetClient;

const NET_CHILD_SOCK_FD: RawFd = 3;

unsafe extern "C" {
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
}

fn kill_and_wait(net: NetClient, mut child: Child) {
    drop(net);
    let _ = child.kill();
    let _ = child.wait();
}

fn spawn_net_child_inner(
    exe: &Path,
    args: &[&str],
    cfg: &ClientConfig,
    seed: &Ed25519Seed,
    require_priv_drop: bool,
    extra_env: &[(String, String)],
) -> anyhow::Result<(NetClient, Child)> {
    let server_pk = cfg.server_pubkey()?;
    let mut cmd = Command::new(exe);
    cmd.args(args).env_clear().current_dir("/").stdout(Stdio::null());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if rustix::process::geteuid().is_root() {
        strata_zfs::zvalidate::drop_to_nobody(&mut cmd);
    } else if require_priv_drop {
        anyhow::bail!(
            "cannot drop privileges to nobody for net-child when running as uid {} \
             (run as root or use the socket-activated strata-client-net service)",
            rustix::process::geteuid().as_raw()
        );
    }
    let (ours, theirs) = LocalSock::pair()?;
    cmd.stdin(Stdio::from(OwnedFd::from(theirs)));
    let child = cmd.spawn()?;
    let net = NetClient::new(ours);
    let init = CReq::Init {
        server: cfg.server.clone(),
        server_pubkey: server_pk.0,
        client: cfg.name.clone(),
        compression: cfg.compression,
    };
    match net.call(&init) {
        Ok(CResp::Ok) => {}
        Ok(other) => {
            kill_and_wait(net, child);
            anyhow::bail!("network half refused Init: {other:?}");
        }
        Err(e) => {
            kill_and_wait(net, child);
            return Err(e);
        }
    }
    if let Err(e) = net.authenticate(server_pk, seed) {
        kill_and_wait(net, child);
        return Err(e);
    }
    Ok((net, child))
}

/// Spawns the unprivileged network-half child talking over stdin, passes only public config
/// via `Init`, and authenticates by signing the server's challenge in the parent process.
/// Fails closed if privileges cannot be dropped to `nobody` (non-root callers).
pub fn spawn_net_child(
    exe: &Path,
    args: &[&str],
    cfg: &ClientConfig,
    seed: &Ed25519Seed,
) -> anyhow::Result<(NetClient, Child)> {
    spawn_net_child_inner(exe, args, cfg, seed, true, &[])
}

/// Test-only helper for unprivileged sandbox e2e runs where dropping to `nobody` requires
/// root and fault-injection environment variables must be forwarded explicitly.
pub fn spawn_net_child_for_test(
    exe: &Path,
    args: &[&str],
    cfg: &ClientConfig,
    seed: &Ed25519Seed,
    extra_env: &[(String, String)],
) -> anyhow::Result<(NetClient, Child)> {
    spawn_net_child_inner(exe, args, cfg, seed, false, extra_env)
}

pub fn net_child_socket() -> anyhow::Result<LocalSock> {
    rustix::thread::set_no_new_privs(true)?;
    // Park stdin on a temporary fd >= 4 first so relocating onto fd 3 succeeds even if fd 3
    // was inherited open, then close every fd >= 4 after redirecting fd 0 to /dev/null.
    let tmp = dup_raw_cloexec(0, 4)?;
    loop {
        // SAFETY: `tmp` is a live `OwnedFd` >= 4 distinct from `NET_CHILD_SOCK_FD` (3), and
        // `net_child_socket` runs single-threaded at child startup before other code uses fd 3.
        if unsafe { dup2(tmp.as_raw_fd(), NET_CHILD_SOCK_FD) } >= 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err.into());
        }
    }
    // SAFETY: `dup2` just installed a fresh open descriptor at fd 3 owned solely here.
    let fd = unsafe { OwnedFd::from_raw_fd(NET_CHILD_SOCK_FD) };
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC).map_err(io::Error::from)?;
    drop(tmp);

    let null = File::open("/dev/null")?;
    rustix::stdio::dup2_stdin(&null)?;
    drop(null);
    // SAFETY: Runs single-threaded at net-child startup after `tmp` and `null` were dropped;
    // no live `OwnedFd` holds a descriptor >= 4 (`fd` is 3).
    unsafe { close_fds_from(4)? };
    Ok(LocalSock::from_fd(fd))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_root_spawn_fails_closed() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let seed = Ed25519Seed::generate();
        let cfg: ClientConfig = serde_json::from_value(serde_json::json!({
            "server": "127.0.0.1:7420",
            "serverPublicKey": seed.public_key().encode(),
            "name": "nas",
            "sources": {}
        }))
        .unwrap();
        let err = spawn_net_child(Path::new("/bin/false"), &[], &cfg, &seed)
            .err()
            .expect("non-root spawn_net_child must fail closed");
        assert!(err.to_string().contains("cannot drop privileges"), "{err}");
    }
}
