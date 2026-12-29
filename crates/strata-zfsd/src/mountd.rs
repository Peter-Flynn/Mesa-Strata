//! Socket-activated root mount helper (`strata-mountd`) and client abstraction (`MountClient`).
//!
//! Linux cannot delegate `mount`, `unmount`, `mountpoint`, or `canmount` to non-root users.
//! `strata-mountd` authenticates callers via `SO_PEERCRED` (allowing only `zfs_uid` or root),
//! enforces a strict dataset allowlist (`<pool>/strata/<client>/blk/<source>[.g<N>][/<part>]` and
//! `<pool>/strata/_clones/{z,s}-<id>`), verifies `type=filesystem` and `mountpoint=legacy`
//! (never mutating `mountpoint` or `canmount`), prepares a plain host-rootfs `0700 root:root`
//! mountpoint completely outside any `strata-zfs`-delegated ZFS dataset (`/var/lib/strata/blk`,
//! `/var/lib/strata/blk-parts`, `/run/strata-mountd`), mounts strictly that single dataset via
//! Linux `mount(2)`, verifies `fstatfs(dir_fd).f_type == ZFS_SUPER_MAGIC`, cross-`st_dev` mount
//! boundary, and `/proc/self/mountinfo` source/dev/mode match, applies `fchown`/`fchmod(0700)` on
//! `dir_fd` itself for writable mounts, and passes `dir_fd` back over `SCM_RIGHTS`.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::mount::{MountFlags, UnmountFlags};
use rustix::process::{Gid, Uid};
use strata_disk::linux::MountEntry;
pub use strata_proto::fs::ZFS_SUPER_MAGIC;
use strata_proto::local::{LocalListener, LocalSock};
use strata_proto::names::valid_name;
use strata_proto::zipc::{CloneOwner, DS_MAX, MountReq, MountResp};
use strata_zfs::{Zfs, ZfsError, unmount_idempotent, valid_pool_name};

use crate::config::ServerConfig;

pub const CLONE_MOUNT_PREFIX: &str = "/run/strata-mountd";
pub const BLK_MOUNT_PREFIX: &str = "/var/lib/strata/blk";
pub const BLK_PARTS_MOUNT_PREFIX: &str = "/var/lib/strata/blk-parts";

trait OsMount: Send + Sync {
    fn mount_zfs(&self, dataset: &str, target: &Path, readonly: bool) -> Result<(), Errno>;
    fn unmount_path(&self, target: &Path) -> Result<(), Errno>;
    fn read_mountinfo(&self) -> io::Result<Vec<MountEntry>>;
}

struct RealOsMount;

impl OsMount for RealOsMount {
    fn mount_zfs(&self, dataset: &str, target: &Path, readonly: bool) -> Result<(), Errno> {
        let mut flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC | MountFlags::NOATIME;
        // Linux `fs_context_for_mount` initializes `fc->sb_flags_mask = 0`, and OpenZFS
        // `zpl_get_tree` only sets `vfs_do_readonly` (preventing `zfs_register_callbacks` from
        // clearing `SB_RDONLY` on a `readonly=off` dataset) when `sb_flags_mask & SB_RDONLY` is
        // set via `"ro"`. Pass `None` for writable mounts so `readonly=on` is never overridden.
        let data = if readonly {
            flags |= MountFlags::RDONLY;
            Some(c"ro")
        } else {
            None
        };
        rustix::mount::mount(dataset, target, "zfs", flags, data)
    }

    fn unmount_path(&self, target: &Path) -> Result<(), Errno> {
        rustix::mount::unmount(target, UnmountFlags::empty())
    }

    fn read_mountinfo(&self) -> io::Result<Vec<MountEntry>> {
        strata_disk::linux::read_mountinfo()
    }
}

fn has_mount_opt(opts: &str, key: &str) -> bool {
    opts.split(',').any(|o| o == key)
}

fn find_mount_at<'a>(entries: &'a [MountEntry], mount_point: &Path) -> Option<&'a MountEntry> {
    // `/proc/self/mountinfo` lists mounts in stack order; the last match is the topmost mount.
    entries.iter().rev().find(|e| e.mount_point == mount_point)
}

fn verify_mount_entry(
    entry: &MountEntry,
    expected_mp: &Path,
    dataset: &str,
    readonly: bool,
    expected_dev: Option<(u32, u32)>,
) -> Result<(), String> {
    if entry.fs_type != "zfs" {
        return Err(format!(
            "refusing mountpoint {}: mounted fs_type {:?} != \"zfs\"",
            expected_mp.display(),
            entry.fs_type
        ));
    }
    if entry.mount_source != dataset {
        return Err(format!(
            "refusing mountpoint {}: mounted source {:?} != expected {dataset:?}",
            expected_mp.display(),
            entry.mount_source
        ));
    }
    if entry.root != "/" {
        return Err(format!("refusing mountpoint {}: mounted root {:?} != \"/\"", expected_mp.display(), entry.root));
    }
    let mnt_ro = has_mount_opt(&entry.mount_options, "ro");
    let mnt_rw = has_mount_opt(&entry.mount_options, "rw");
    let sb_ro = has_mount_opt(&entry.super_options, "ro");
    let sb_rw = has_mount_opt(&entry.super_options, "rw");
    if readonly {
        if !mnt_ro || mnt_rw || !sb_ro || sb_rw {
            return Err(format!(
                "refusing mountpoint {}: expected read-only mount (mount_opts={:?}, super_opts={:?})",
                expected_mp.display(),
                entry.mount_options,
                entry.super_options
            ));
        }
    } else if !mnt_rw || mnt_ro || !sb_rw || sb_ro {
        return Err(format!(
            "refusing mountpoint {}: expected read-write mount (mount_opts={:?}, super_opts={:?})",
            expected_mp.display(),
            entry.mount_options,
            entry.super_options
        ));
    }
    if let Some((maj, min)) = expected_dev
        && (entry.major, entry.minor) != (maj, min)
    {
        return Err(format!(
            "refusing mountpoint {}: mountinfo dev {}:{} != opened fd dev {maj}:{min}",
            expected_mp.display(),
            entry.major,
            entry.minor
        ));
    }
    Ok(())
}

// Preserves OpenZFS `overlay=off` semantics on direct `mount(2)` by refusing to overmount a
// non-empty host-rootfs directory.
fn ensure_empty_unmounted_dir(parent_fd: &OwnedFd, leaf: &str, label: &Path) -> Result<(), String> {
    let fd = rustix::fs::openat(
        parent_fd,
        leaf,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| format!("opening {}: {e}", label.display()))?;
    let mut dir = Dir::new(fd).map_err(|e| format!("reading {}: {e}", label.display()))?;
    for entry in &mut dir {
        let entry = entry.map_err(|e| format!("reading {}: {e}", label.display()))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            return Err(format!("refusing mount on non-empty directory {}", label.display()));
        }
    }
    Ok(())
}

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

fn open_or_create_dir(parent_fd: &OwnedFd, name: &str, mode: u32, label: &Path) -> Result<OwnedFd, String> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    match rustix::fs::openat(parent_fd, name, flags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(Errno::NOENT) => {
            match rustix::fs::mkdirat(parent_fd, name, Mode::from_raw_mode(mode)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(format!("creating {}: {e}", label.display())),
            }
            rustix::fs::openat(parent_fd, name, flags, Mode::empty())
                .map_err(|e| format!("opening {}: {e}", label.display()))
        }
        Err(e) => Err(format!("opening {}: {e}", label.display())),
    }
}

fn ensure_locked_dir(parent_fd: &OwnedFd, name: &str, label: &Path, is_root: bool) -> Result<OwnedFd, String> {
    let fd = open_or_create_dir(parent_fd, name, 0o700, label)?;
    if is_root {
        rustix::fs::fchown(&fd, Some(Uid::ROOT), Some(Gid::ROOT))
            .map_err(|e| format!("fchown {}: {e}", label.display()))?;
    }
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|e| format!("fchmod {}: {e}", label.display()))?;
    Ok(fd)
}

pub fn unmount_direct(pool: &str, dataset: &str) -> Result<(), String> {
    let target = validate_mount_dataset(pool, dataset)?;
    let mp = match &target {
        MountTarget::Block { client, member } => PathBuf::from(BLK_MOUNT_PREFIX).join(client).join(member),
        MountTarget::BlockPart { client, member, part } => {
            PathBuf::from(BLK_PARTS_MOUNT_PREFIX).join(client).join(member).join(part)
        }
        MountTarget::Clone { clone_id, .. } => PathBuf::from(CLONE_MOUNT_PREFIX).join(clone_id),
    };
    let mounts = strata_disk::linux::read_mountinfo().map_err(|e| format!("reading /proc/self/mountinfo: {e}"))?;
    if let Some(entry) = find_mount_at(&mounts, &mp)
        && (entry.fs_type != "zfs" || entry.mount_source != dataset)
    {
        return Err(format!(
            "refusing to unmount {}: mounted as {:?} ({:?}), expected {dataset:?}",
            mp.display(),
            entry.mount_source,
            entry.fs_type
        ));
    }
    match rustix::mount::unmount(&mp, UnmountFlags::empty()) {
        Ok(()) | Err(Errno::INVAL) | Err(Errno::NOENT) => {}
        Err(e) => return Err(format!("unmounting {}: {e}", mp.display())),
    }
    let _ = std::fs::remove_dir(&mp);
    if let MountTarget::BlockPart { client, member, .. } = target {
        let _ = std::fs::remove_dir(PathBuf::from(BLK_PARTS_MOUNT_PREFIX).join(client).join(member));
    }
    Ok(())
}

pub struct Mountd {
    pool: String,
    zfs_uid: u32,
    zfs_gid: u32,
    zfs: Arc<dyn Zfs>,
    os: Arc<dyn OsMount>,
    blk_prefix: PathBuf,
    blk_parts_prefix: PathBuf,
    clone_prefix: PathBuf,
    check_prefix_ancestors: bool,
}

impl Mountd {
    pub fn new(pool: String, zfs_uid: u32, zfs_gid: u32, zfs: Arc<dyn Zfs>) -> anyhow::Result<Self> {
        if !valid_pool_name(&pool) {
            bail!("invalid pool {pool:?}");
        }
        Ok(Self {
            pool,
            zfs_uid,
            zfs_gid,
            zfs,
            os: Arc::new(RealOsMount),
            blk_prefix: PathBuf::from(BLK_MOUNT_PREFIX),
            blk_parts_prefix: PathBuf::from(BLK_PARTS_MOUNT_PREFIX),
            clone_prefix: PathBuf::from(CLONE_MOUNT_PREFIX),
            check_prefix_ancestors: true,
        })
    }

    #[cfg(test)]
    fn with_mount_roots(mut self, blk: PathBuf, blk_parts: PathBuf, clones: PathBuf) -> Self {
        self.blk_prefix = blk;
        self.blk_parts_prefix = blk_parts;
        self.clone_prefix = clones;
        self.check_prefix_ancestors = false;
        self
    }

    #[cfg(test)]
    fn with_os_mount(mut self, os: Arc<dyn OsMount>) -> Self {
        self.os = os;
        self
    }

    fn mount_path(&self, target: &MountTarget) -> PathBuf {
        match target {
            MountTarget::Block { client, member } => self.blk_prefix.join(client).join(member),
            MountTarget::BlockPart { client, member, part } => {
                self.blk_parts_prefix.join(client).join(member).join(part)
            }
            MountTarget::Clone { clone_id, .. } => self.clone_prefix.join(clone_id),
        }
    }

    fn unmount_path_idempotent(&self, mp: &Path) -> Result<(), String> {
        match self.os.unmount_path(mp) {
            Ok(()) | Err(Errno::INVAL) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(format!("unmounting {}: {e}", mp.display())),
        }
    }

    fn unmount_expected(&self, dataset: &str, mp: &Path) -> Result<(), String> {
        let mounts = self.os.read_mountinfo().map_err(|e| format!("reading /proc/self/mountinfo: {e}"))?;
        if let Some(entry) = find_mount_at(&mounts, mp)
            && (entry.fs_type != "zfs" || entry.mount_source != dataset)
        {
            return Err(format!(
                "refusing to unmount {}: mounted as {:?} ({:?}), expected {dataset:?}",
                mp.display(),
                entry.mount_source,
                entry.fs_type
            ));
        }
        self.unmount_path_idempotent(mp)
    }

    // Walks from `/` with `O_NOFOLLOW | O_DIRECTORY`, creating/verifying every directory under the
    // mount prefix as `0700 root:root` without tightening shared ancestor `/var/lib/strata` (which
    // `strata-zfs` traverses to reach `/var/lib/strata/server/server.key`).
    fn prepare_mount_parent(
        &self,
        target: &MountTarget,
    ) -> Result<(OwnedFd, rustix::fs::Stat, PathBuf, String, bool), String> {
        let (prefix, intermediates, leaf): (&Path, Vec<&str>, &str) = match target {
            MountTarget::Block { client, member } => (&self.blk_prefix, vec![client.as_str()], member.as_str()),
            MountTarget::BlockPart { client, member, part } => {
                (&self.blk_parts_prefix, vec![client.as_str(), member.as_str()], part.as_str())
            }
            MountTarget::Clone { clone_id, .. } => (&self.clone_prefix, Vec::new(), clone_id.as_str()),
        };

        let mut prefix_comps = Vec::new();
        let mut saw_root = false;
        for c in prefix.components() {
            match c {
                Component::RootDir => saw_root = true,
                Component::Normal(s) => {
                    let s = s.to_str().ok_or_else(|| format!("non-UTF-8 path {}", prefix.display()))?;
                    prefix_comps.push(s);
                }
                _ => return Err(format!("non-canonical mount prefix {}", prefix.display())),
            }
        }
        let Some((prefix_leaf, prefix_ancestors)) = prefix_comps.split_last() else {
            return Err(format!("invalid mount prefix {}", prefix.display()));
        };
        if !saw_root {
            return Err(format!("mount prefix {} must be absolute", prefix.display()));
        }

        let is_root = rustix::process::geteuid().is_root();
        let mut cur_fd =
            rustix::fs::open(Path::new("/"), OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())
                .map_err(|e| format!("opening /: {e}"))?;
        let mut cur_path = PathBuf::from("/");

        for &comp in prefix_ancestors {
            cur_path.push(comp);
            let next_fd = open_or_create_dir(&cur_fd, comp, 0o755, &cur_path)?;
            if is_root && self.check_prefix_ancestors {
                let st = rustix::fs::fstat(&next_fd).map_err(|e| format!("fstat {}: {e}", cur_path.display()))?;
                if st.st_uid != 0 || (st.st_mode & 0o022) != 0 {
                    return Err(format!(
                        "refusing unsafe ancestor {} (uid={}, mode=0o{:o})",
                        cur_path.display(),
                        st.st_uid,
                        st.st_mode & 0o7777
                    ));
                }
            }
            cur_fd = next_fd;
        }

        cur_path.push(prefix_leaf);
        cur_fd = ensure_locked_dir(&cur_fd, prefix_leaf, &cur_path, is_root)?;
        for comp in intermediates {
            cur_path.push(comp);
            cur_fd = ensure_locked_dir(&cur_fd, comp, &cur_path, is_root)?;
        }

        let parent_st = rustix::fs::fstat(&cur_fd).map_err(|e| format!("fstat {}: {e}", cur_path.display()))?;
        let full_path = cur_path.join(leaf);
        let mut created_leaf = false;
        match rustix::fs::statat(&cur_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => {
                // Only lock down the underlying host directory when unmounted; an already-mounted
                // ZFS dataset root carries `strata-zfs` ownership until post-mount verification.
                if st.st_dev == parent_st.st_dev {
                    let _ = ensure_locked_dir(&cur_fd, leaf, &full_path, is_root)?;
                }
            }
            Ok(st) => {
                return Err(format!(
                    "refusing mount on non-directory {} (mode=0o{:o})",
                    full_path.display(),
                    st.st_mode
                ));
            }
            Err(Errno::NOENT) => {
                let _ = ensure_locked_dir(&cur_fd, leaf, &full_path, is_root)?;
                created_leaf = true;
            }
            Err(e) => return Err(format!("statat {}: {e}", full_path.display())),
        }

        Ok((cur_fd, parent_st, full_path, leaf.to_string(), created_leaf))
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

        let (parent_fd, parent_st, full_mp, leaf, created_leaf) = match self.prepare_mount_parent(&target) {
            Ok(v) => v,
            Err(e) => return (MountResp::err(e), None),
        };
        let Some(expected_mp) = full_mp.to_str() else {
            if created_leaf {
                let _ = std::fs::remove_dir(&full_mp);
            }
            return (MountResp::err(format!("non-UTF-8 mountpoint {}", full_mp.display())), None);
        };

        let mut did_mount = false;
        let open_res = (|| -> Result<OwnedFd, String> {
            let props = self.zfs.get_props(dataset, &["type", "mountpoint", "readonly"]).map_err(|e| e.to_string())?;
            let ds_type = props[0].as_deref();
            if ds_type != Some("filesystem") {
                return Err(format!("{dataset}: expected type=filesystem, got {ds_type:?}"));
            }
            let cur_mp = props[1].as_deref();
            if cur_mp != Some("legacy") {
                return Err(format!("{dataset}: expected mountpoint=legacy, got {cur_mp:?}"));
            }
            let cur_ro = props[2].as_deref();
            if matches!(target, MountTarget::Clone { .. }) {
                if cur_ro != Some("on") {
                    self.zfs.set_props(dataset, &[("readonly", "on")]).map_err(|e| e.to_string())?;
                }
            } else if !readonly && cur_ro == Some("on") {
                return Err(format!("{dataset}: refusing writable mount of readonly=on dataset"));
            }

            let pre_mounts = self.os.read_mountinfo().map_err(|e| format!("reading /proc/self/mountinfo: {e}"))?;
            if let Some(existing) = find_mount_at(&pre_mounts, &full_mp) {
                verify_mount_entry(existing, &full_mp, dataset, readonly, None)?;
            } else {
                ensure_empty_unmounted_dir(&parent_fd, &leaf, &full_mp)?;
                match self.os.mount_zfs(dataset, &full_mp, readonly) {
                    Ok(()) => did_mount = true,
                    Err(Errno::BUSY) => {
                        let cur_mounts =
                            self.os.read_mountinfo().map_err(|e| format!("reading /proc/self/mountinfo: {e}"))?;
                        let existing = find_mount_at(&cur_mounts, &full_mp).ok_or_else(|| {
                            format!("mount({dataset} -> {expected_mp}): EBUSY (not mounted at {expected_mp})")
                        })?;
                        verify_mount_entry(existing, &full_mp, dataset, readonly, None)?;
                    }
                    Err(e) => return Err(format!("mount({dataset} -> {expected_mp}): {e}")),
                }
            }

            let dir_fd = rustix::fs::openat(
                &parent_fd,
                &leaf,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|e| format!("opening {expected_mp}: {e}"))?;
            let fs = rustix::fs::fstatfs(&dir_fd).map_err(|e| format!("fstatfs {expected_mp}: {e}"))?;
            if (fs.f_type as u64) != ZFS_SUPER_MAGIC {
                return Err(format!("refusing non-ZFS mountpoint {expected_mp} (f_type=0x{:x})", fs.f_type));
            }
            // Verify dir_fd crosses a mount boundary so an unmounted directory on a ZFS root fs
            // cannot satisfy the ZFS_SUPER_MAGIC check above.
            let dir_st = rustix::fs::fstat(&dir_fd).map_err(|e| format!("fstat {expected_mp}: {e}"))?;
            if dir_st.st_dev == parent_st.st_dev {
                return Err(format!("refusing unmounted directory {expected_mp} (same st_dev as parent)"));
            }
            let post_mounts = self.os.read_mountinfo().map_err(|e| format!("reading /proc/self/mountinfo: {e}"))?;
            let mounted_entry = find_mount_at(&post_mounts, &full_mp)
                .ok_or_else(|| format!("refusing unverified mountpoint {expected_mp}: absent from mountinfo"))?;
            let dir_dev = (rustix::fs::major(dir_st.st_dev), rustix::fs::minor(dir_st.st_dev));
            verify_mount_entry(mounted_entry, &full_mp, dataset, readonly, Some(dir_dev))?;

            if !readonly {
                rustix::fs::fchown(&dir_fd, Some(Uid::from_raw(self.zfs_uid)), Some(Gid::from_raw(self.zfs_gid)))
                    .map_err(|e| format!("fchown {expected_mp}: {e}"))?;
                rustix::fs::fchmod(&dir_fd, Mode::from_raw_mode(0o700))
                    .map_err(|e| format!("fchmod {expected_mp}: {e}"))?;
            }
            Ok(dir_fd)
        })();

        match open_res {
            Ok(dir_fd) => (MountResp::Ok, Some(dir_fd)),
            Err(msg) => {
                if did_mount {
                    let _ = self.unmount_path_idempotent(&full_mp);
                }
                if did_mount || created_leaf {
                    let _ = std::fs::remove_dir(&full_mp);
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
        let mp = self.mount_path(&target);
        if let Err(e) = self.unmount_expected(dataset, &mp) {
            return MountResp::err(e);
        }
        let _ = std::fs::remove_dir(&mp);
        if let MountTarget::BlockPart { client, member, .. } = target {
            let _ = std::fs::remove_dir(self.blk_parts_prefix.join(client).join(member));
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
            let mp = self.clone_prefix.join(&clone_id);
            if let Err(e) = self.unmount_expected(&name, &mp) {
                first_err.get_or_insert(e);
                continue;
            }
            let _ = std::fs::remove_dir(&mp);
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

    #[derive(Default)]
    struct MockOsState {
        log: Vec<String>,
        mounts: Vec<MountEntry>,
        busy_unmounts: std::collections::BTreeSet<PathBuf>,
        mount_errno: Option<Errno>,
    }

    #[derive(Clone, Default)]
    struct MockOsMount(Arc<std::sync::Mutex<MockOsState>>);

    impl MockOsMount {
        fn mk_entry(mp: &Path, ds: &str, ro: bool) -> MountEntry {
            let mode = if ro { "ro" } else { "rw" };
            MountEntry {
                major: 0,
                minor: 99,
                root: "/".into(),
                mount_point: mp.to_path_buf(),
                mount_options: format!("{mode},nosuid,nodev,noexec,noatime"),
                fs_type: "zfs".into(),
                mount_source: ds.into(),
                super_options: format!("{mode},xattr,noacl,casesensitive"),
            }
        }
    }

    impl OsMount for MockOsMount {
        fn mount_zfs(&self, dataset: &str, target: &Path, readonly: bool) -> Result<(), Errno> {
            let mut st = self.0.lock().unwrap();
            let mode = if readonly { "ro" } else { "rw" };
            st.log.push(format!("mount_zfs:{dataset}:{}:{mode}", target.display()));
            if let Some(err) = st.mount_errno {
                return Err(err);
            }
            st.mounts.push(Self::mk_entry(target, dataset, readonly));
            Ok(())
        }

        fn unmount_path(&self, target: &Path) -> Result<(), Errno> {
            let mut st = self.0.lock().unwrap();
            st.log.push(format!("unmount:{}", target.display()));
            if st.busy_unmounts.contains(target) {
                return Err(Errno::BUSY);
            }
            let before = st.mounts.len();
            st.mounts.retain(|e| e.mount_point != target);
            if st.mounts.len() == before { Err(Errno::INVAL) } else { Ok(()) }
        }

        fn read_mountinfo(&self) -> io::Result<Vec<MountEntry>> {
            Ok(self.0.lock().unwrap().mounts.clone())
        }
    }

    #[test]
    fn mountd_sweep_clones_scopes_to_owner_over_socket() {
        let dir = tempfile::tempdir().unwrap();
        let fake = strata_zfs::Fake::open(dir.path().join("zfs")).unwrap();
        fake.create_pool("tank").unwrap();
        fake.create("tank/strata", &[("canmount", "off"), ("mountpoint", "none")]).unwrap();
        fake.create("tank/strata/_clones", &[("canmount", "off"), ("mountpoint", "legacy"), ("readonly", "on")])
            .unwrap();
        fake.create("tank/strata/nas", &[("canmount", "off")]).unwrap();
        fake.create("tank/strata/nas/blk", &[("canmount", "off"), ("mountpoint", "legacy")]).unwrap();
        fake.create("tank/strata/nas/blk/vm1", &[]).unwrap();
        fake.snapshot(&["tank/strata/nas/blk/vm1@strata-20260101T000000Z-g1".into()], &[]).unwrap();
        let snap = "tank/strata/nas/blk/vm1@strata-20260101T000000Z-g1";

        let z_clone = "tank/strata/_clones/z-0123456789abcdef";
        let s_idle = "tank/strata/_clones/s-0123456789abcdef";
        let s_busy = "tank/strata/_clones/s-fedcba9876543210";
        let clones_root = dir.path().join("strata-mountd");
        std::fs::create_dir_all(&clones_root).unwrap();

        let os = MockOsMount::default();
        for (ds, id) in
            [(z_clone, "z-0123456789abcdef"), (s_idle, "s-0123456789abcdef"), (s_busy, "s-fedcba9876543210")]
        {
            fake.clone_snapshot(snap, ds, &[]).unwrap();
            let mp = clones_root.join(id);
            std::fs::create_dir_all(&mp).unwrap();
            os.0.lock().unwrap().mounts.push(MockOsMount::mk_entry(&mp, ds, true));
        }
        os.0.lock().unwrap().busy_unmounts.insert(clones_root.join("s-fedcba9876543210"));

        let zfs: Arc<dyn Zfs> = Arc::new(fake.clone());
        let sock_path = dir.path().join("mountd.sock");
        let listener = LocalListener::bind(&sock_path).unwrap();
        let mountd =
            Mountd::new("tank".into(), rustix::process::geteuid().as_raw(), rustix::process::getegid().as_raw(), zfs)
                .unwrap()
                .with_mount_roots(dir.path().join("blk"), dir.path().join("blk-parts"), clones_root.clone())
                .with_os_mount(Arc::new(os.clone()));
        std::thread::spawn(move || {
            let _ = mountd.serve(listener);
        });

        let client = MountClient::Socket(sock_path);
        client.sweep_clones(&fake, "tank/strata/_clones", CloneOwner::Zfsd).unwrap();
        {
            let st = os.0.lock().unwrap();
            assert!(!st.mounts.iter().any(|e| e.mount_source == z_clone));
            assert!(st.mounts.iter().any(|e| e.mount_source == s_idle));
            assert!(st.mounts.iter().any(|e| e.mount_source == s_busy));
        }
        assert!(!clones_root.join("z-0123456789abcdef").exists());

        let z_mp = clones_root.join("z-0123456789abcdef");
        std::fs::create_dir_all(&z_mp).unwrap();
        os.0.lock().unwrap().mounts.push(MockOsMount::mk_entry(&z_mp, z_clone, true));
        assert!(client.sweep_clones(&fake, "tank/strata/_clones", CloneOwner::Scrub).is_err());
        {
            let st = os.0.lock().unwrap();
            assert!(st.mounts.iter().any(|e| e.mount_source == z_clone));
            assert!(!st.mounts.iter().any(|e| e.mount_source == s_idle));
            assert!(st.mounts.iter().any(|e| e.mount_source == s_busy));
        }
        assert!(!clones_root.join("s-0123456789abcdef").exists());
        assert!(clones_root.join("s-fedcba9876543210").exists());
    }

    #[test]
    fn legacy_direct_mount_validation_and_rollback() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::sync::Mutex;
        use strata_zfs::{WrappedZfs, ZfsWrap};

        struct RecordingZfs {
            inner: strata_zfs::Fake,
            log: Arc<Mutex<Vec<String>>>,
        }

        impl ZfsWrap for RecordingZfs {
            fn inner(&self) -> &dyn Zfs {
                &self.inner
            }
            fn set_props(&self, target: &str, props: &[(&str, &str)]) -> strata_zfs::Result<()> {
                let pairs = props.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",");
                self.log.lock().unwrap().push(format!("set_props:{target}:{pairs}"));
                self.inner.set_props(target, props)
            }
            fn mount(&self, ds: &str) -> strata_zfs::Result<()> {
                self.log.lock().unwrap().push(format!("zfs_mount:{ds}"));
                self.inner.mount(ds)
            }
            fn unmount(&self, ds: &str) -> strata_zfs::Result<()> {
                self.log.lock().unwrap().push(format!("zfs_unmount:{ds}"));
                self.inner.unmount(ds)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let fake = strata_zfs::Fake::open(dir.path().join("zfs")).unwrap();
        fake.create_pool("tank").unwrap();
        fake.create("tank/strata", &[("canmount", "off"), ("mountpoint", "none")]).unwrap();
        fake.create("tank/strata/_clones", &[("canmount", "off"), ("mountpoint", "legacy")]).unwrap();
        fake.create("tank/strata/nas", &[("canmount", "off")]).unwrap();
        fake.create("tank/strata/nas/blk", &[("canmount", "off"), ("mountpoint", "legacy")]).unwrap();
        fake.create("tank/strata/nas/blk/sysdisk", &[]).unwrap();
        fake.create("tank/strata/nas/blk/sysdisk/p1_esp", &[]).unwrap();
        fake.create("tank/strata/nas/blk/sysdisk/p2_os", &[]).unwrap();
        fake.create("tank/strata/nas/blk/badmember", &[]).unwrap();
        fake.create("tank/strata/nas/blk/badmember/p1", &[]).unwrap();
        fake.create("tank/strata/nas/blk/nonlegacy", &[("mountpoint", "/tmp/evil")]).unwrap();
        fake.create("tank/strata/nas/blk/roblock", &[("readonly", "on")]).unwrap();
        fake.snapshot(&["tank/strata/nas/blk/sysdisk@strata-20260101T000000Z-g1".into()], &[]).unwrap();
        fake.clone_snapshot(
            "tank/strata/nas/blk/sysdisk@strata-20260101T000000Z-g1",
            "tank/strata/_clones/z-0123abcd",
            &[],
        )
        .unwrap();

        let my_uid = rustix::process::geteuid().as_raw();
        let my_gid = rustix::process::getegid().as_raw();

        // Default production mount paths separate Block and BlockPart onto independent host roots.
        let prod = Mountd::new("tank".into(), my_uid, my_gid, Arc::new(fake.clone())).unwrap();
        assert_eq!(
            prod.mount_path(&MountTarget::Block { client: "nas".into(), member: "sysdisk".into() }),
            PathBuf::from("/var/lib/strata/blk/nas/sysdisk")
        );
        assert_eq!(
            prod.mount_path(&MountTarget::BlockPart {
                client: "nas".into(),
                member: "sysdisk".into(),
                part: "p1_esp".into(),
            }),
            PathBuf::from("/var/lib/strata/blk-parts/nas/sysdisk/p1_esp")
        );
        assert_eq!(
            prod.mount_path(&MountTarget::Clone { owner: CloneOwner::Zfsd, clone_id: "z-0123abcd".into() }),
            PathBuf::from("/run/strata-mountd/z-0123abcd")
        );

        let zfs_log = Arc::new(Mutex::new(Vec::new()));
        let spy: Arc<dyn Zfs> = Arc::new(WrappedZfs(RecordingZfs { inner: fake.clone(), log: zfs_log.clone() }));
        let os = MockOsMount::default();
        let blk_root = dir.path().join("strata").join("blk");
        let parts_root = dir.path().join("strata").join("blk-parts");
        let clones_root = dir.path().join("strata-mountd");
        let mountd = Mountd::new("tank".into(), my_uid, my_gid, spy)
            .unwrap()
            .with_mount_roots(blk_root.clone(), parts_root.clone(), clones_root.clone())
            .with_os_mount(Arc::new(os.clone()));

        // BlockPart mounts directly via mount(2) without mutating ZFS canmount/mountpoint, locks
        // every directory to 0700, and rolls back mount + leaf dir when sandbox fstatfs rejects it.
        let part_ds = "tank/strata/nas/blk/sysdisk/p1_esp";
        let (resp, fd) = mountd.mount_open(part_ds, false);
        assert!(fd.is_none());
        let MountResp::Err(msg) = resp else { panic!("expected non-ZFS fstatfs rejection in sandbox") };
        assert!(msg.contains("non-ZFS") || msg.contains("same st_dev"), "{msg}");
        let exp_part_mp = parts_root.join("nas").join("sysdisk").join("p1_esp");
        assert!(zfs_log.lock().unwrap().is_empty(), "must never mutate ZFS props or call zfs mount");
        assert_eq!(
            os.0.lock().unwrap().log,
            vec![
                format!("mount_zfs:{part_ds}:{}:rw", exp_part_mp.display()),
                format!("unmount:{}", exp_part_mp.display()),
            ]
        );
        assert_eq!(fake.get_prop(part_ds, "mountpoint").unwrap().as_deref(), Some("legacy"));
        assert!(!exp_part_mp.exists(), "created leaf dir must be removed on failed mount");
        for d in [parts_root.clone(), parts_root.join("nas"), parts_root.join("nas").join("sysdisk")] {
            assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700, "{}", d.display());
        }

        // Clone missing readonly=on enforces only readonly=on (never canmount/mountpoint) and mounts ro.
        os.0.lock().unwrap().log.clear();
        let clone_ds = "tank/strata/_clones/z-0123abcd";
        let (resp, _) = mountd.mount_open(clone_ds, true);
        assert!(matches!(resp, MountResp::Err(_)));
        let exp_clone_mp = clones_root.join("z-0123abcd");
        assert_eq!(*zfs_log.lock().unwrap(), vec![format!("set_props:{clone_ds}:readonly=on")]);
        assert_eq!(
            os.0.lock().unwrap().log,
            vec![
                format!("mount_zfs:{clone_ds}:{}:ro", exp_clone_mp.display()),
                format!("unmount:{}", exp_clone_mp.display()),
            ]
        );

        // Non-legacy mountpoint and writable mount on readonly=on dataset fail before mount(2).
        zfs_log.lock().unwrap().clear();
        os.0.lock().unwrap().log.clear();
        let (resp, _) = mountd.mount_open("tank/strata/nas/blk/nonlegacy", false);
        assert!(matches!(resp, MountResp::Err(m) if m.contains("mountpoint=legacy")));
        let (resp, _) = mountd.mount_open("tank/strata/nas/blk/roblock", false);
        assert!(matches!(resp, MountResp::Err(m) if m.contains("readonly=on")));
        assert!(os.0.lock().unwrap().log.is_empty());

        // Non-empty unmounted host leaf directory must be refused before mount(2) (overlay=off).
        let exp_blk_mp = blk_root.join("nas").join("sysdisk");
        std::fs::create_dir_all(&exp_blk_mp).unwrap();
        std::fs::write(exp_blk_mp.join("stray"), b"x").unwrap();
        let (resp, _) = mountd.mount_open("tank/strata/nas/blk/sysdisk", false);
        assert!(matches!(resp, MountResp::Err(m) if m.contains("non-empty")));
        assert!(os.0.lock().unwrap().log.is_empty());
        std::fs::remove_file(exp_blk_mp.join("stray")).unwrap();

        // Already-mounted mismatch (dataset or ro/rw) is rejected without calling unmount(2).
        os.0.lock().unwrap().mounts.push(MockOsMount::mk_entry(&exp_blk_mp, "tank/strata/nas/blk/other", false));
        let (resp, _) = mountd.mount_open("tank/strata/nas/blk/sysdisk", false);
        assert!(matches!(resp, MountResp::Err(m) if m.contains("mounted source")));
        assert!(os.0.lock().unwrap().log.is_empty());

        os.0.lock().unwrap().mounts.clear();
        os.0.lock().unwrap().mounts.push(MockOsMount::mk_entry(&exp_blk_mp, "tank/strata/nas/blk/sysdisk", true));
        let (resp, _) = mountd.mount_open("tank/strata/nas/blk/sysdisk", false);
        assert!(matches!(resp, MountResp::Err(m) if m.contains("expected read-write")));
        assert!(os.0.lock().unwrap().log.is_empty());

        // EBUSY race with mismatched mountinfo rejects cleanly without unmounting.
        os.0.lock().unwrap().mounts.clear();
        os.0.lock().unwrap().mount_errno = Some(Errno::BUSY);
        let (resp, _) = mountd.mount_open("tank/strata/nas/blk/sysdisk", false);
        assert!(matches!(resp, MountResp::Err(m) if m.contains("EBUSY")));
        assert_eq!(
            os.0.lock().unwrap().log,
            vec![format!("mount_zfs:tank/strata/nas/blk/sysdisk:{}:rw", exp_blk_mp.display())]
        );
        os.0.lock().unwrap().mount_errno = None;

        // Unmount rejects mismatched mountinfo, is idempotent on EINVAL, and propagates EBUSY.
        os.0.lock().unwrap().log.clear();
        os.0.lock().unwrap().mounts.push(MockOsMount::mk_entry(&exp_blk_mp, "tank/strata/nas/blk/other", false));
        assert!(
            matches!(mountd.unmount("tank/strata/nas/blk/sysdisk"), MountResp::Err(m) if m.contains("refusing to unmount"))
        );
        os.0.lock().unwrap().mounts.clear();
        assert_eq!(mountd.unmount("tank/strata/nas/blk/sysdisk"), MountResp::Ok);
        assert!(!exp_blk_mp.exists());

        std::fs::create_dir_all(&exp_blk_mp).unwrap();
        os.0.lock().unwrap().mounts.push(MockOsMount::mk_entry(&exp_blk_mp, "tank/strata/nas/blk/sysdisk", false));
        os.0.lock().unwrap().busy_unmounts.insert(exp_blk_mp.clone());
        assert!(matches!(mountd.unmount("tank/strata/nas/blk/sysdisk"), MountResp::Err(_)));
        assert!(exp_blk_mp.exists());

        // Planted symlinks at leaf or intermediate path components must be rejected before any call.
        zfs_log.lock().unwrap().clear();
        os.0.lock().unwrap().log.clear();
        let decoy = dir.path().join("decoy");
        std::fs::create_dir(&decoy).unwrap();
        symlink(&decoy, parts_root.join("nas").join("sysdisk").join("p2_os")).unwrap();
        let (resp, _) = mountd.mount_open("tank/strata/nas/blk/sysdisk/p2_os", false);
        assert!(matches!(resp, MountResp::Err(m) if m.contains("non-directory")));
        assert!(zfs_log.lock().unwrap().is_empty() && os.0.lock().unwrap().log.is_empty());

        symlink(&decoy, parts_root.join("nas").join("badmember")).unwrap();
        let (resp, _) = mountd.mount_open("tank/strata/nas/blk/badmember/p1", false);
        assert!(matches!(resp, MountResp::Err(_)));
        assert!(zfs_log.lock().unwrap().is_empty() && os.0.lock().unwrap().log.is_empty());

        // Direct verify_mount_entry checks: fs_type, root, ro/rw super-options, and st_dev binding.
        let good = MockOsMount::mk_entry(&exp_blk_mp, "tank/strata/nas/blk/sysdisk", true);
        verify_mount_entry(&good, &exp_blk_mp, "tank/strata/nas/blk/sysdisk", true, Some((0, 99))).unwrap();
        assert!(verify_mount_entry(&good, &exp_blk_mp, "tank/strata/nas/blk/sysdisk", true, Some((0, 100))).is_err());
        let mut bad_root = good.clone();
        bad_root.root = "/sub".into();
        assert!(verify_mount_entry(&bad_root, &exp_blk_mp, "tank/strata/nas/blk/sysdisk", true, None).is_err());
        let mut mixed_sb = good;
        mixed_sb.super_options = "rw,xattr".into();
        assert!(verify_mount_entry(&mixed_sb, &exp_blk_mp, "tank/strata/nas/blk/sysdisk", true, None).is_err());
    }
}
