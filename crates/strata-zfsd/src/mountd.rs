//! Socket-activated root mount helper (`strata-mountd`) and client abstraction (`MountClient`).
//!
//! Linux cannot delegate `mount`, `unmount`, `mountpoint`, or `canmount` to non-root users.
//! `strata-mountd` authenticates callers via `SO_PEERCRED` (allowing only `zfs_uid` or root),
//! enforces a strict dataset allowlist (`<pool>/strata/<client>/blk/<source>[.g<N>][/<part>]` and
//! `<pool>/strata/_clones/{z,s}-<id>`), verifies `fstatfs(dir_fd).f_type == ZFS_SUPER_MAGIC`,
//! applies `fchown`/`fchmod(0700)` on `dir_fd` itself for writable mounts, and passes `dir_fd`
//! back over `SCM_RIGHTS`.

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::{Gid, Uid};
pub use strata_proto::fs::ZFS_SUPER_MAGIC;
use strata_proto::local::{LocalListener, LocalSock};
use strata_proto::names::valid_name;
use strata_proto::zipc::{CloneOwner, DS_MAX, MountReq, MountResp};
use strata_zfs::{Zfs, ZfsError, unmount_idempotent, valid_pool_name};

use crate::config::ServerConfig;

pub const CLONE_MOUNT_PREFIX: &str = "/run/strata-mountd";
pub const BLK_MOUNT_PREFIX: &str = "/var/lib/strata/blk";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountTarget {
    Block { client: String, member: String },
    BlockPart { client: String, member: String, part: String },
    Clone { owner: CloneOwner, clone_id: String },
}

pub fn validate_mount_dataset(pool: &str, dataset: &str) -> Result<MountTarget, String> {
    if !valid_pool_name(pool) {
        return Err(format!("invalid pool {pool:?}"));
    }
    if dataset.len() > DS_MAX || dataset.contains('\0') || dataset.contains('@') || dataset.contains('#') {
        return Err(format!("invalid dataset name {dataset:?}"));
    }
    let prefix = format!("{pool}/strata/");
    let Some(rest) = dataset.strip_prefix(&prefix) else {
        return Err(format!("dataset {dataset:?} is outside {pool}/strata"));
    };
    let parts: Vec<&str> = rest.split('/').collect();
    match parts.as_slice() {
        ["_clones", clone_id] => match CloneOwner::from_clone_id(clone_id) {
            Some(owner) => Ok(MountTarget::Clone { owner, clone_id: (*clone_id).to_string() }),
            None => Err(format!("clone dataset {dataset:?} must carry a valid owner prefix (z- or s-)")),
        },
        [client, "blk", member] if valid_name(client) && crate::ops::member_source(member).is_some() => {
            Ok(MountTarget::Block { client: (*client).to_string(), member: (*member).to_string() })
        }
        [client, "blk", member, part]
            if valid_name(client) && crate::ops::member_source(member).is_some() && valid_name(part) =>
        {
            Ok(MountTarget::BlockPart {
                client: (*client).to_string(),
                member: (*member).to_string(),
                part: (*part).to_string(),
            })
        }
        _ => Err(format!("dataset {dataset:?} is not an allowed block or clone dataset")),
    }
}

struct ParentOwnerGuard {
    fd: OwnedFd,
    dev: u64,
    restore_uid: Uid,
    restore_gid: Gid,
    restore_mode: Mode,
}

impl ParentOwnerGuard {
    fn lock(fd: OwnedFd, st: &rustix::fs::Stat, tmp_uid: Uid, tmp_gid: Gid) -> Result<Self, String> {
        rustix::fs::fchown(&fd, Some(tmp_uid), Some(tmp_gid)).map_err(|e| format!("fchown parent: {e}"))?;
        let guard = Self {
            fd,
            dev: st.st_dev,
            restore_uid: Uid::from_raw(st.st_uid),
            restore_gid: Gid::from_raw(st.st_gid),
            restore_mode: Mode::from_raw_mode(st.st_mode & 0o7777),
        };
        rustix::fs::fchmod(&guard.fd, Mode::from_raw_mode(0o700)).map_err(|e| format!("fchmod parent: {e}"))?;
        Ok(guard)
    }
}

impl Drop for ParentOwnerGuard {
    fn drop(&mut self) {
        // Restore ownership before mode so Linux fchown never strips restored special mode bits.
        if let Err(e) = rustix::fs::fchown(&self.fd, Some(self.restore_uid), Some(self.restore_gid)) {
            log::warn!("strata-mountd failed to restore parent directory ownership: {e}");
        }
        if let Err(e) = rustix::fs::fchmod(&self.fd, self.restore_mode) {
            log::warn!("strata-mountd failed to restore parent directory mode: {e}");
        }
    }
}

pub struct Mountd {
    pool: String,
    zfs_uid: u32,
    zfs_gid: u32,
    zfs: Arc<dyn Zfs>,
}

impl Mountd {
    pub fn new(pool: String, zfs_uid: u32, zfs_gid: u32, zfs: Arc<dyn Zfs>) -> anyhow::Result<Self> {
        if !valid_pool_name(&pool) {
            bail!("invalid pool {pool:?}");
        }
        Ok(Self { pool, zfs_uid, zfs_gid, zfs })
    }

    pub fn serve(&self, listener: LocalListener) -> anyhow::Result<()> {
        const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
        loop {
            let sock = crate::accept_resilient(&listener, "strata-mountd")?;
            if let Err(e) = sock.set_recv_timeout(Some(IO_TIMEOUT)) {
                log::warn!("strata-mountd setting recv timeout failed: {e}");
                continue;
            }
            if let Err(e) = sock.set_send_timeout(Some(IO_TIMEOUT)) {
                log::warn!("strata-mountd setting send timeout failed: {e}");
                continue;
            }
            let peer_uid = match sock.peer_uid() {
                Ok(uid) => uid,
                Err(e) => {
                    log::warn!("strata-mountd SO_PEERCRED failed: {e}");
                    continue;
                }
            };
            if peer_uid != self.zfs_uid && peer_uid != 0 {
                log::warn!("strata-mountd rejected unauthorized uid {peer_uid}");
                continue;
            }
            if let Err(e) = self.handle_conn(&sock) {
                log::warn!("strata-mountd connection error: {e}");
            }
        }
    }

    fn handle_conn(&self, sock: &LocalSock) -> anyhow::Result<()> {
        while let Some(rcv) = sock.recv()? {
            if !rcv.fds.is_empty() {
                let buf = MountResp::err("unexpected descriptor").encode()?;
                let _ = sock.send(&buf, &[]);
                return Ok(());
            }
            let req = match MountReq::decode(&rcv.msg) {
                Ok(r) => r,
                Err(e) => {
                    let buf = MountResp::err(e.to_string()).encode()?;
                    let _ = sock.send(&buf, &[]);
                    return Ok(());
                }
            };
            let (resp, fd) = match req {
                MountReq::MountOpen { dataset, readonly } => self.mount_open(&dataset, readonly),
                MountReq::Unmount { dataset } => (self.unmount(&dataset), None),
                MountReq::SweepClones { owner } => (self.sweep_clones(owner), None),
            };
            let buf = resp.encode()?;
            match &fd {
                Some(f) => sock.send(&buf, &[f.as_fd()])?,
                None => sock.send(&buf, &[])?,
            }
        }
        Ok(())
    }

    fn mount_open(&self, dataset: &str, readonly: bool) -> (MountResp, Option<OwnedFd>) {
        let target = match validate_mount_dataset(&self.pool, dataset) {
            Ok(t) => t,
            Err(e) => return (MountResp::err(e), None),
        };
        if !readonly && matches!(target, MountTarget::Clone { .. }) {
            return (MountResp::err("clones under _clones/ may only be mounted read-only"), None);
        }

        let mut parent_guard: Option<ParentOwnerGuard> = None;
        let expected_mp = match &target {
            MountTarget::Clone { clone_id, .. } => {
                let mp = format!("{CLONE_MOUNT_PREFIX}/{clone_id}");
                if let Err(e) = std::fs::create_dir_all(CLONE_MOUNT_PREFIX) {
                    return (MountResp::err(format!("creating {CLONE_MOUNT_PREFIX}: {e}")), None);
                }
                let _ = std::fs::set_permissions(CLONE_MOUNT_PREFIX, std::fs::Permissions::from_mode(0o700));
                // Non-root strata-zfs has no canmount/mountpoint delegation. Set canmount=noauto
                // before mountpoint so ZFS never auto-mounts while changing mountpoint.
                if let Err(e) = self.zfs.set_props(dataset, &[("canmount", "noauto"), ("readonly", "on")]) {
                    return (MountResp::err(e.to_string()), None);
                }
                if let Err(e) = self.zfs.set_props(dataset, &[("mountpoint", mp.as_str())]) {
                    return (MountResp::err(e.to_string()), None);
                }
                mp
            }
            MountTarget::Block { client, member } => format!("{BLK_MOUNT_PREFIX}/{client}/{member}"),
            MountTarget::BlockPart { client, member, part } => {
                // Verify parent `<client>/blk/<member>` is already mounted on ZFS before mounting
                // `<member>/<part>` so ZFS never creates a directory beneath an unmounted parent.
                let blk_parent = format!("{BLK_MOUNT_PREFIX}/{client}");
                let parent_mp = format!("{BLK_MOUNT_PREFIX}/{client}/{member}");
                let blk_parent_fd = match rustix::fs::open(
                    Path::new(&blk_parent),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(e) => return (MountResp::err(format!("opening blk parent {blk_parent}: {e}")), None),
                };
                let parent_fd = match rustix::fs::open(
                    Path::new(&parent_mp),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(e) => return (MountResp::err(format!("opening disk parent {parent_mp}: {e}")), None),
                };
                let parent_fs = match rustix::fs::fstatfs(&parent_fd) {
                    Ok(s) => s,
                    Err(e) => return (MountResp::err(format!("fstatfs {parent_mp}: {e}")), None),
                };
                if (parent_fs.f_type as u64) != ZFS_SUPER_MAGIC {
                    return (
                        MountResp::err(format!(
                            "refusing partition mount under non-ZFS parent {parent_mp} (f_type=0x{:x})",
                            parent_fs.f_type
                        )),
                        None,
                    );
                }
                let (parent_st, blk_parent_st) =
                    match (rustix::fs::fstat(&parent_fd), rustix::fs::fstat(&blk_parent_fd)) {
                        (Ok(p), Ok(b)) => (p, b),
                        (Err(e), _) | (_, Err(e)) => return (MountResp::err(format!("fstat {parent_mp}: {e}")), None),
                    };
                if parent_st.st_dev == blk_parent_st.st_dev {
                    return (
                        MountResp::err(format!(
                            "parent disk dataset {parent_mp} must be mounted before partition {dataset}"
                        )),
                        None,
                    );
                }
                // Temporarily take root:root 0700 ownership of the parent directory across the
                // symlink check and `zfs mount` so `strata-zfs` cannot swap `<part>` to a symlink.
                let guard = match ParentOwnerGuard::lock(parent_fd, &parent_st, Uid::ROOT, Gid::ROOT) {
                    Ok(g) => g,
                    Err(e) => return (MountResp::err(format!("{e} ({parent_mp})")), None),
                };
                match rustix::fs::statat(&guard.fd, part, AtFlags::SYMLINK_NOFOLLOW) {
                    Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => {}
                    Ok(st) => {
                        return (
                            MountResp::err(format!(
                                "refusing partition mount on non-directory {parent_mp}/{part} (mode=0o{:o})",
                                st.st_mode
                            )),
                            None,
                        );
                    }
                    Err(Errno::NOENT) => {}
                    Err(e) => return (MountResp::err(format!("fstatat {parent_mp}/{part}: {e}")), None),
                }
                parent_guard = Some(guard);
                format!("{BLK_MOUNT_PREFIX}/{client}/{member}/{part}")
            }
        };

        let props = match self.zfs.get_props(dataset, &["mounted", "mountpoint"]) {
            Ok(v) => v,
            Err(e) => return (MountResp::err(e.to_string()), None),
        };
        let Some(mounted) = props[0].as_deref() else {
            return (MountResp::err(format!("{dataset}: missing mounted property")), None);
        };
        let Some(mountpoint) = props[1].as_deref() else {
            return (MountResp::err(format!("{dataset}: missing mountpoint property")), None);
        };
        if mountpoint != expected_mp {
            return (MountResp::err(format!("{dataset}: mountpoint {mountpoint:?} != expected {expected_mp:?}")), None);
        }
        let did_mount = if mounted != "yes" {
            match self.zfs.mount(dataset) {
                Ok(()) => true,
                Err(ZfsError::Failed(e)) if e.contains("already mounted") => false,
                Err(e) => return (MountResp::err(e.to_string()), None),
            }
        } else {
            false
        };

        let open_res = (|| -> Result<OwnedFd, String> {
            let mp_path = Path::new(mountpoint);
            let dir_fd = rustix::fs::open(
                mp_path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|e| format!("opening {mountpoint}: {e}"))?;
            let fs = rustix::fs::fstatfs(&dir_fd).map_err(|e| format!("fstatfs {mountpoint}: {e}"))?;
            if (fs.f_type as u64) != ZFS_SUPER_MAGIC {
                return Err(format!("refusing non-ZFS mountpoint {mountpoint} (f_type=0x{:x})", fs.f_type));
            }
            // Verify dir_fd crosses a mount boundary so an unmounted directory on a ZFS root fs
            // cannot satisfy the ZFS_SUPER_MAGIC check above.
            let dir_st = rustix::fs::fstat(&dir_fd).map_err(|e| format!("fstat {mountpoint}: {e}"))?;
            let parent_dev = match &parent_guard {
                Some(g) => g.dev,
                None => {
                    let parent = mp_path.parent().ok_or_else(|| format!("{mountpoint}: missing parent directory"))?;
                    let parent_fd = rustix::fs::open(
                        parent,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                        Mode::empty(),
                    )
                    .map_err(|e| format!("opening parent {}: {e}", parent.display()))?;
                    rustix::fs::fstat(&parent_fd).map_err(|e| format!("fstat {}: {e}", parent.display()))?.st_dev
                }
            };
            if dir_st.st_dev == parent_dev {
                return Err(format!("refusing unmounted directory {mountpoint} (same st_dev as parent)"));
            }
            if !readonly {
                rustix::fs::fchown(&dir_fd, Some(Uid::from_raw(self.zfs_uid)), Some(Gid::from_raw(self.zfs_gid)))
                    .map_err(|e| format!("fchown {mountpoint}: {e}"))?;
                rustix::fs::fchmod(&dir_fd, Mode::from_raw_mode(0o700))
                    .map_err(|e| format!("fchmod {mountpoint}: {e}"))?;
            }
            Ok(dir_fd)
        })();
        match open_res {
            Ok(dir_fd) => (MountResp::Ok, Some(dir_fd)),
            Err(msg) => {
                if did_mount {
                    let _ = unmount_idempotent(&*self.zfs, dataset);
                    if let MountTarget::Clone { clone_id, .. } = &target {
                        let _ = std::fs::remove_dir(format!("{CLONE_MOUNT_PREFIX}/{clone_id}"));
                    }
                }
                (MountResp::err(msg), None)
            }
        }
    }

    fn unmount(&self, dataset: &str) -> MountResp {
        let target = match validate_mount_dataset(&self.pool, dataset) {
            Ok(t) => t,
            Err(e) => return MountResp::err(e),
        };
        if let Err(e) = unmount_idempotent(&*self.zfs, dataset) {
            return MountResp::err(e.to_string());
        }
        if let MountTarget::Clone { clone_id, .. } = target {
            let _ = std::fs::remove_dir(format!("{CLONE_MOUNT_PREFIX}/{clone_id}"));
        }
        MountResp::Ok
    }

    fn sweep_clones(&self, owner: CloneOwner) -> MountResp {
        let root = format!("{}/strata/_clones", self.pool);
        let children = match self.zfs.children(&root) {
            Ok(c) => c,
            Err(ZfsError::NotFound(_)) => return MountResp::Ok,
            Err(e) => return MountResp::err(e.to_string()),
        };
        let mut first_err: Option<String> = None;
        for name in children {
            let Ok(MountTarget::Clone { owner: child_owner, clone_id }) = validate_mount_dataset(&self.pool, &name)
            else {
                continue;
            };
            if child_owner != owner {
                continue;
            }
            if let Err(e) = unmount_idempotent(&*self.zfs, &name) {
                first_err.get_or_insert(e.to_string());
                continue;
            }
            let _ = std::fs::remove_dir(format!("{CLONE_MOUNT_PREFIX}/{clone_id}"));
        }
        match first_err {
            Some(e) => MountResp::err(e),
            None => MountResp::Ok,
        }
    }
}

#[derive(Clone, Debug)]
pub enum MountClient {
    Socket(PathBuf),
    Direct,
}

impl MountClient {
    pub fn for_config(cfg: &ServerConfig, zfs: &dyn Zfs) -> Self {
        if let Some(p) = &cfg.mountd_socket {
            return Self::Socket(p.clone());
        }
        if zfs.dataset_dir(&cfg.pool).is_some() || zfs.dataset_dir(&cfg.root()).is_some() {
            Self::Direct
        } else {
            Self::Socket(cfg.resolved_mountd_socket())
        }
    }

    fn call_socket(path: &Path, req: &MountReq) -> anyhow::Result<(MountResp, Option<OwnedFd>)> {
        let sock = LocalSock::connect(path)
            .with_context(|| format!("connecting to strata-mountd socket {}", path.display()))?;
        let msg = req.encode()?;
        sock.send(&msg, &[])?;
        let mut rcv = sock.recv()?.context("strata-mountd closed the connection")?;
        if rcv.fds.len() > 1 {
            bail!("strata-mountd sent more than one descriptor");
        }
        Ok((MountResp::decode(&rcv.msg)?, rcv.fds.pop()))
    }

    pub fn mount_open(&self, zfs: &dyn Zfs, dataset: &str, readonly: bool) -> anyhow::Result<OwnedFd> {
        match self {
            MountClient::Socket(path) => {
                let (resp, fd) =
                    Self::call_socket(path, &MountReq::MountOpen { dataset: dataset.to_string(), readonly })?;
                match (resp, fd) {
                    (MountResp::Ok, Some(fd)) => Ok(fd),
                    (MountResp::Ok, None) => bail!("strata-mountd returned Ok without dir_fd for {dataset}"),
                    (MountResp::Err(msg), _) => bail!("strata-mountd MountOpen {dataset}: {msg}"),
                }
            }
            MountClient::Direct => {
                if zfs.get_prop(dataset, "mounted")?.as_deref() == Some("no") {
                    zfs.mount(dataset).with_context(|| format!("mounting {dataset}"))?;
                }
                let dir = zfs.dataset_dir(dataset).with_context(|| format!("{dataset}: no backing directory"))?;
                let fd = rustix::fs::open(
                    &dir,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(std::io::Error::from)
                .with_context(|| format!("opening {}", dir.display()))?;
                Ok(fd)
            }
        }
    }

    pub fn unmount(&self, zfs: &dyn Zfs, dataset: &str) -> anyhow::Result<()> {
        match self {
            MountClient::Socket(path) => {
                let (resp, fd) = Self::call_socket(path, &MountReq::Unmount { dataset: dataset.to_string() })?;
                if fd.is_some() {
                    bail!("unexpected descriptor from strata-mountd Unmount");
                }
                match resp {
                    MountResp::Ok => Ok(()),
                    MountResp::Err(msg) => bail!("strata-mountd Unmount {dataset}: {msg}"),
                }
            }
            MountClient::Direct => Ok(unmount_idempotent(zfs, dataset)?),
        }
    }

    pub fn sweep_clones(&self, zfs: &dyn Zfs, clones_root: &str, owner: CloneOwner) -> anyhow::Result<()> {
        match self {
            MountClient::Socket(path) => {
                let (resp, fd) = Self::call_socket(path, &MountReq::SweepClones { owner })?;
                if fd.is_some() {
                    bail!("unexpected descriptor from strata-mountd SweepClones");
                }
                match resp {
                    MountResp::Ok => Ok(()),
                    MountResp::Err(msg) => bail!("strata-mountd SweepClones: {msg}"),
                }
            }
            MountClient::Direct => {
                let children = match zfs.children(clones_root) {
                    Ok(c) => c,
                    Err(ZfsError::NotFound(_)) => return Ok(()),
                    Err(e) => return Err(e.into()),
                };
                let mut first_err: Option<anyhow::Error> = None;
                for child in children {
                    let Some(leaf) = child.rsplit('/').next() else {
                        continue;
                    };
                    if !owner.matches_clone_id(leaf) {
                        continue;
                    }
                    if let Err(e) = unmount_idempotent(zfs, &child) {
                        first_err.get_or_insert(e.into());
                    }
                }
                match first_err {
                    Some(e) => Err(e),
                    None => Ok(()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_accepts_block_and_clone_and_rejects_everything_else() {
        assert_eq!(
            validate_mount_dataset("tank", "tank/strata/nas/blk/vm1").unwrap(),
            MountTarget::Block { client: "nas".into(), member: "vm1".into() }
        );
        assert_eq!(
            validate_mount_dataset("tank", "tank/strata/nas/blk/vm1.g42").unwrap(),
            MountTarget::Block { client: "nas".into(), member: "vm1.g42".into() }
        );
        assert_eq!(
            validate_mount_dataset("tank", "tank/strata/nas/blk/sysdisk/p1_esp").unwrap(),
            MountTarget::BlockPart { client: "nas".into(), member: "sysdisk".into(), part: "p1_esp".into() }
        );
        assert_eq!(
            validate_mount_dataset("tank", "tank/strata/nas/blk/sysdisk.g7/p3_os").unwrap(),
            MountTarget::BlockPart { client: "nas".into(), member: "sysdisk.g7".into(), part: "p3_os".into() }
        );
        assert_eq!(
            validate_mount_dataset("tank", "tank/strata/_clones/z-0123abcd").unwrap(),
            MountTarget::Clone { owner: CloneOwner::Zfsd, clone_id: "z-0123abcd".into() }
        );
        assert_eq!(
            validate_mount_dataset("tank", "tank/strata/_clones/s-0123abcd").unwrap(),
            MountTarget::Clone { owner: CloneOwner::Scrub, clone_id: "s-0123abcd".into() }
        );

        let rejected = [
            "tank/strata",
            "tank/strata/_server",
            "tank/strata/_clones",
            "tank/strata/_clones/c-0123abcd",
            "tank/strata/_clones/z-",
            "tank/strata/_clones/s-",
            "tank/strata/_clones/other",
            "tank/strata/_clones/_bad",
            "tank/strata/_clones/..",
            "tank/strata/_clones/z-a/b",
            "tank/strata/_clones/z-a.g1",
            "tank/strata/nas/ds/home",
            "tank/strata/nas/ds/home.g2",
            "tank/strata/nas/ds/home/child",
            "tank/strata/nas/blk",
            "tank/strata/nas/blk/_hidden",
            "tank/strata/nas/blk/_hidden/p1",
            "tank/strata/nas/blk/vm1/_bad",
            "tank/strata/nas/blk/vm1/..",
            "tank/strata/nas/blk/vm1/p1.g2",
            "tank/strata/nas/blk/vm1/p1/extra",
            "tank/strata/nas/blk/vm1.g0",
            "tank/strata/nas/blk/vm1.g01",
            "tank/strata/nas/blk/vm1.g",
            "tank/strata/nas/blk/vm1.g18446744073709551616",
            "tank/strata/nas/blk/vm1@snap",
            "tank/strata/nas/blk/vm1/p1@snap",
            "tank/strata/nas/blk/..",
            "tank/strata/_server/blk/vm1",
            "other/strata/nas/blk/vm1",
            "tank/notstrata/nas/blk/vm1",
            "",
        ];
        for ds in rejected {
            assert!(validate_mount_dataset("tank", ds).is_err(), "must reject {ds:?}");
        }
        for bad_pool in ["-tank", "tank pool", "1", "mirror", "raidz", "draid", "tank\"q", "tank\nnl"] {
            assert!(
                validate_mount_dataset(bad_pool, &format!("{bad_pool}/strata/nas/blk/vm1")).is_err(),
                "must reject pool {bad_pool:?}"
            );
        }
    }

    #[test]
    fn mountd_rejects_disallowed_dataset_and_rw_clone_over_socket() {
        let dir = tempfile::tempdir().unwrap();
        let fake = strata_zfs::Fake::open(dir.path().join("zfs")).unwrap();
        let zfs: Arc<dyn Zfs> = Arc::new(fake.clone());
        let sock_path = dir.path().join("mountd.sock");
        let listener = LocalListener::bind(&sock_path).unwrap();
        let my_uid = rustix::process::geteuid().as_raw();
        let my_gid = rustix::process::getegid().as_raw();
        let mountd = Mountd::new("tank".into(), my_uid, my_gid, zfs.clone()).unwrap();

        std::thread::spawn(move || {
            let _ = mountd.serve(listener);
        });

        let client = MountClient::Socket(sock_path.clone());
        assert!(client.mount_open(&fake, "tank/strata/nas/ds/home", true).is_err());
        assert!(client.mount_open(&fake, "tank/strata/_clones/c-0123abcd", true).is_err());
        let rw_err = client.mount_open(&fake, "tank/strata/_clones/z-0123abcd", false).unwrap_err().to_string();
        assert!(rw_err.contains("read-only"), "{rw_err}");
        assert!(client.unmount(&fake, "tank/strata/_server").is_err());

        // Different allowed UID (neither root nor caller) must be rejected by SO_PEERCRED.
        let sock_path2 = dir.path().join("mountd-other.sock");
        let listener2 = LocalListener::bind(&sock_path2).unwrap();
        let other_uid = if my_uid == u32::MAX - 1 { my_uid - 1 } else { my_uid + 1 };
        let mountd2 = Mountd::new("tank".into(), other_uid, my_gid, zfs).unwrap();
        if my_uid != 0 {
            std::thread::spawn(move || {
                let _ = mountd2.serve(listener2);
            });
            let c2 = MountClient::Socket(sock_path2);
            assert!(c2.unmount(&fake, "tank/strata/_clones/z-0123abcd").is_err());
        }
    }

    #[test]
    fn mountd_sweep_clones_scopes_to_owner_over_socket() {
        let dir = tempfile::tempdir().unwrap();
        let fake = strata_zfs::Fake::open(dir.path().join("zfs")).unwrap();
        fake.create_pool("tank").unwrap();
        fake.create("tank/strata", &[]).unwrap();
        fake.create("tank/strata/_clones", &[("canmount", "off"), ("readonly", "on")]).unwrap();
        fake.create("tank/strata/nas", &[]).unwrap();
        fake.create("tank/strata/nas/blk", &[]).unwrap();
        fake.create("tank/strata/nas/blk/vm1", &[]).unwrap();
        fake.snapshot(&["tank/strata/nas/blk/vm1@strata-20260101T000000Z-g1".into()], &[]).unwrap();
        let snap = "tank/strata/nas/blk/vm1@strata-20260101T000000Z-g1";

        let z_clone = "tank/strata/_clones/z-0123456789abcdef";
        let s_idle = "tank/strata/_clones/s-0123456789abcdef";
        let s_busy = "tank/strata/_clones/s-fedcba9876543210";
        for ds in [z_clone, s_idle, s_busy] {
            fake.clone_snapshot(snap, ds, &[]).unwrap();
            fake.mount(ds).unwrap();
        }
        fake.set_props(s_busy, &[("fake:busy", "on")]).unwrap();

        let zfs: Arc<dyn Zfs> = Arc::new(fake.clone());
        let sock_path = dir.path().join("mountd.sock");
        let listener = LocalListener::bind(&sock_path).unwrap();
        let mountd =
            Mountd::new("tank".into(), rustix::process::geteuid().as_raw(), rustix::process::getegid().as_raw(), zfs)
                .unwrap();
        std::thread::spawn(move || {
            let _ = mountd.serve(listener);
        });

        let client = MountClient::Socket(sock_path);
        client.sweep_clones(&fake, "tank/strata/_clones", CloneOwner::Zfsd).unwrap();
        assert_eq!(fake.get_prop(z_clone, "mounted").unwrap().as_deref(), Some("no"));
        assert_eq!(fake.get_prop(s_idle, "mounted").unwrap().as_deref(), Some("yes"));
        assert_eq!(fake.get_prop(s_busy, "mounted").unwrap().as_deref(), Some("yes"));

        fake.mount(z_clone).unwrap();
        assert!(client.sweep_clones(&fake, "tank/strata/_clones", CloneOwner::Scrub).is_err());
        assert_eq!(fake.get_prop(z_clone, "mounted").unwrap().as_deref(), Some("yes"));
        assert_eq!(fake.get_prop(s_idle, "mounted").unwrap().as_deref(), Some("no"));
        assert_eq!(fake.get_prop(s_busy, "mounted").unwrap().as_deref(), Some("yes"));
    }

    #[test]
    fn parent_owner_guard_restores_actual_uid_gid_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("disk");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o751)).unwrap();

        let fd = rustix::fs::open(
            &target,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .unwrap();
        let orig = rustix::fs::fstat(&fd).unwrap();
        assert_eq!(orig.st_mode & 0o7777, 0o751);

        {
            let guard =
                ParentOwnerGuard::lock(fd, &orig, Uid::from_raw(orig.st_uid), Gid::from_raw(orig.st_gid)).unwrap();
            assert_eq!(guard.dev, orig.st_dev);
            assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777, 0o700);
        }
        let after = rustix::fs::stat(&target).unwrap();
        assert_eq!(after.st_uid, orig.st_uid);
        assert_eq!(after.st_gid, orig.st_gid);
        assert_eq!(after.st_mode & 0o7777, 0o751);
    }
}
