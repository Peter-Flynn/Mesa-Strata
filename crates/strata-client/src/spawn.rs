use std::fs::File;
use std::os::fd::{OwnedFd, RawFd};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use strata_proto::crypto::Ed25519Seed;
use strata_proto::local::LocalSock;
use strata_proto::sandbox::{close_fds_from, dup_raw_cloexec, dup2_cloexec};

use crate::config::ClientConfig;
use crate::ipc::{CReq, CResp};
use crate::net::NetClient;

const NET_CHILD_SOCK_FD: RawFd = 3;

fn kill_and_wait(net: NetClient, mut child: Child) {
    drop(net);
    let _ = child.kill();
    let _ = child.wait();
}

fn build_net_child_cmd(exe: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(exe);
    cmd.args(args).env_clear().current_dir("/").stdout(Stdio::null());
    cmd
}

fn finish_spawn_net_child(
    mut cmd: Command,
    cfg: &ClientConfig,
    seed: &Ed25519Seed,
) -> anyhow::Result<(NetClient, Child)> {
    let server_pk = cfg.server_pubkey()?;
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
    let mut cmd = build_net_child_cmd(exe, args);
    if rustix::process::geteuid().is_root() {
        strata_zfs::zvalidate::drop_to_nobody(&mut cmd);
    } else {
        anyhow::bail!(
            "cannot drop privileges to nobody for net-child when running as uid {} \
             (run as root or use the socket-activated strata-client-net service)",
            rustix::process::geteuid().as_raw()
        );
    }
    finish_spawn_net_child(cmd, cfg, seed)
}

/// Test-only helper for unprivileged sandbox e2e runs where dropping to `nobody` requires
/// root and fault-injection environment variables must be forwarded explicitly.
#[cfg(feature = "test-support")]
pub fn spawn_net_child_for_test(
    exe: &Path,
    args: &[&str],
    cfg: &ClientConfig,
    seed: &Ed25519Seed,
    extra_env: &[(String, String)],
) -> anyhow::Result<(NetClient, Child)> {
    let mut cmd = build_net_child_cmd(exe, args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if rustix::process::geteuid().is_root() {
        strata_zfs::zvalidate::drop_to_nobody(&mut cmd);
    }
    finish_spawn_net_child(cmd, cfg, seed)
}

/// Relocates the inherited net-child IPC socket from stdin onto fd 3, redirects stdin to
/// `/dev/null`, enables `PR_SET_NO_NEW_PRIVS`, and closes every descriptor `>= 4`.
///
/// # Safety
///
/// Must be called during single-threaded process startup before spawning any threads, and no
/// live `OwnedFd`, `File`, socket, or active descriptor borrow may hold any fd `>= 3`.
pub unsafe fn net_child_socket() -> anyhow::Result<LocalSock> {
    rustix::thread::set_no_new_privs(true)?;
    // Park stdin on a temporary fd >= 4 first so relocating onto fd 3 succeeds even if fd 3
    // was inherited open, then close every fd >= 4 after redirecting fd 0 to /dev/null.
    let tmp = dup_raw_cloexec(0, 4)?;
    // SAFETY: `tmp` is a live `OwnedFd` >= 4 distinct from `NET_CHILD_SOCK_FD` (3), and the
    // caller upholds single-threaded startup with no live descriptor owned or borrowed at fd >= 3.
    let fd = unsafe { dup2_cloexec(&tmp, NET_CHILD_SOCK_FD)? };
    drop(tmp);

    let null = File::open("/dev/null")?;
    rustix::stdio::dup2_stdin(&null)?;
    drop(null);
    // SAFETY: Caller upholds single-threaded startup with no prior live fd >= 3, and both
    // `tmp` and `null` were dropped above; only `fd` (3) is live.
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
