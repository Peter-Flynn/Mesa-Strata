use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use strata_proto::crypto::Ed25519Seed;
use strata_proto::local::LocalSock;

use crate::config::ClientConfig;
use crate::ipc::{CReq, CResp};
use crate::net::NetClient;

/// UID/GID of `nobody`/`nogroup` (65534 on NixOS and most distributions).
const NOBODY: u32 = 65534;

fn nobody() -> (u32, u32) {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    passwd
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() > 3 && f[0] == "nobody").then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))?
        })
        .unwrap_or((NOBODY, NOBODY))
}

/// Spawns the unprivileged network-half child talking over stdin, passes only public config
/// via `Init`, and authenticates by signing the server's challenge in the parent process.
/// Run as root, the child drops to `nobody` with no supplementary groups before exec.
pub fn spawn_net_child(
    exe: &Path,
    args: &[&str],
    cfg: &ClientConfig,
    seed: &Ed25519Seed,
) -> anyhow::Result<(NetClient, Child)> {
    let server_pk = cfg.server_pubkey()?;
    let (ours, theirs) = LocalSock::pair()?;
    let mut cmd = Command::new(exe);
    cmd.args(args).stdin(Stdio::from(OwnedFd::from(theirs))).stdout(Stdio::null());
    if rustix::process::geteuid().is_root() {
        let (uid, gid) = nobody();
        cmd.uid(uid).gid(gid);
    }
    let mut child = cmd.spawn()?;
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
            drop(net);
            let _ = child.wait();
            anyhow::bail!("network half refused Init: {other:?}");
        }
        Err(e) => {
            drop(net);
            let _ = child.wait();
            return Err(e);
        }
    }
    if let Err(e) = net.authenticate(server_pk, seed) {
        drop(net);
        let _ = child.wait();
        return Err(e);
    }
    Ok((net, child))
}

pub fn net_child_socket() -> anyhow::Result<LocalSock> {
    rustix::thread::set_no_new_privs(true)?;
    let fd = rustix::io::fcntl_dupfd_cloexec(std::io::stdin(), 3)?;
    Ok(LocalSock::from_fd(fd))
}
