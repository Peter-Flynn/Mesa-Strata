//! strata-init: builds the dataset tree under `<pool>/strata`, creates the server Ed25519
//! keypair on first run, and delegates zfsd's permissions. Runs as root on activation;
//! every step is idempotent.

use std::fs::File;
use std::path::Path;

use anyhow::Context;
use rustix::fs::{FileType, Mode, OFlags};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed};
pub use strata_proto::fs::lookup_user;
use strata_proto::fs::{atomic_write_file, atomic_write_file_opts, read_bounded_secret_from};
use strata_zfs::Zfs;
use zeroize::Zeroizing;

use crate::config::ServerConfig;

pub const ZFSD_CLONES_PERMISSIONS: &str = "create,destroy,mount";
pub const ZFSD_DS_PERMISSIONS: &str =
    "create,destroy,mount,receive,send,snapshot,hold,release,userprop,readonly,compression,checksum";
pub const ZFSD_BLK_PERMISSIONS: &str = "create,destroy,mount,snapshot,rollback,clone,hold,release,userprop,readonly,recordsize,compression,checksum,dedup,direct";

// Matches `Ed25519Seed::read_file` in `strata-proto`.
const MAX_KEY_FILE_BYTES: usize = 4096;
// `ed25519:<64 hex>\n` is 73 bytes; cap `server.pub` reads against oversized files.
const MAX_PUB_FILE_BYTES: usize = 256;

fn ensure(zfs: &dyn Zfs, ds: &str, create_props: &[(&str, &str)]) -> anyhow::Result<()> {
    match zfs.create(ds, create_props) {
        Ok(()) => {
            log::info!("created {ds}");
            Ok(())
        }
        Err(strata_zfs::ZfsError::Exists(_)) => Ok(()),
        Err(e) => Err(e).with_context(|| format!("creating {ds}")),
    }
}

pub fn init(cfg: &ServerConfig, zfs: &dyn Zfs, zfsd_user: &str) -> anyhow::Result<Ed25519PublicKey> {
    if !zfs.exists(&cfg.pool)? {
        anyhow::bail!("pool {} is not imported", cfg.pool);
    }
    let root = cfg.root();
    let inherited = [
        ("canmount", "off"),
        ("mountpoint", "none"),
        ("exec", "off"),
        ("setuid", "off"),
        ("devices", "off"),
        ("atime", "off"),
        ("volmode", "none"),
        ("checksum", "blake3"),
        ("overlay", "off"),
    ];
    ensure(zfs, &root, &inherited)?;
    zfs.set_props(&root, &inherited).with_context(|| format!("setting properties on {root}"))?;
    zfs.set_props(&root, &[("quota", cfg.quota.as_deref().unwrap_or("none"))])?;

    let server_ds = format!("{root}/_server");
    let server_dir = cfg.server_dir.to_string_lossy().into_owned();
    ensure(zfs, &server_ds, &[("mountpoint", &server_dir), ("canmount", "on")])?;
    zfs.set_props(&server_ds, &[("mountpoint", &server_dir), ("canmount", "on")])?;
    if zfs.get_prop(&server_ds, "mounted")?.as_deref() == Some("no") {
        zfs.mount(&server_ds)?;
    }
    {
        let dir_fd = rustix::fs::open(
            &cfg.server_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)
        .with_context(|| format!("opening {}", cfg.server_dir.display()))?;
        if rustix::process::geteuid().is_root() {
            // Keep `/var/lib/strata/server` root-owned (`0755`) so `strata-zfs` can traverse to
            // `server.key` without being able to plant symlinks, FIFOs, or replacement files.
            rustix::fs::fchown(&dir_fd, Some(rustix::process::Uid::ROOT), Some(rustix::process::Gid::ROOT))
                .map_err(std::io::Error::from)
                .with_context(|| format!("fchown {}", cfg.server_dir.display()))?;
            rustix::fs::fchmod(&dir_fd, Mode::from_raw_mode(0o755))
                .map_err(std::io::Error::from)
                .with_context(|| format!("fchmod {}", cfg.server_dir.display()))?;
        }
    }
    let pubkey = ensure_server_key(&cfg.server_key_path(), &cfg.server_pub_path(), zfsd_user)?;

    let clones_ds = cfg.clones_root();
    let clones_props = [("canmount", "off"), ("mountpoint", "legacy"), ("readonly", "on")];
    ensure(zfs, &clones_ds, &clones_props)?;
    zfs.set_props(&clones_ds, &clones_props).with_context(|| format!("setting properties on {clones_ds}"))?;
    // Delegate strictly per subtree so `<pool>/strata`, `_server`, and `<client>` carry zero
    // `strata-zfs` delegations.
    zfs.allow(zfsd_user, ZFSD_CLONES_PERMISSIONS, &clones_ds)
        .with_context(|| format!("delegating clone permissions on {clones_ds}"))?;

    for (name, c) in &cfg.clients {
        let cds = format!("{root}/{name}");
        ensure(zfs, &cds, &[("canmount", "off")])?;
        zfs.set_props(&cds, &[("quota", c.quota.as_deref().unwrap_or("none"))])?;

        let ds_ds = cfg.client_ds(name);
        ensure(zfs, &ds_ds, &[("mountpoint", "none")])?;
        zfs.set_props(&ds_ds, &[("mountpoint", "none")]).with_context(|| format!("setting properties on {ds_ds}"))?;
        zfs.allow(zfsd_user, ZFSD_DS_PERMISSIONS, &ds_ds)
            .with_context(|| format!("delegating dataset permissions on {ds_ds}"))?;

        let blk_ds = cfg.client_blk(name);
        // Set sync/primarycache/logbias on <client>/blk so child block datasets inherit them
        // without delegating those properties to non-root strata-zfs. Inherit mountpoint=legacy so
        // neither OpenZFS changelist_postfix nor zfs-mount.service can auto-mount any descendant;
        // strata-mountd mounts strictly single datasets via mount(2) on demand.
        let blk_props = [
            ("canmount", "off"),
            ("mountpoint", "legacy"),
            ("logbias", "throughput"),
            ("sync", "standard"),
            ("primarycache", "all"),
        ];
        ensure(zfs, &blk_ds, &blk_props)?;
        zfs.set_props(&blk_ds, &blk_props).with_context(|| format!("setting properties on {blk_ds}"))?;
        zfs.allow(zfsd_user, ZFSD_BLK_PERMISSIONS, &blk_ds)
            .with_context(|| format!("delegating block permissions on {blk_ds}"))?;
    }

    Ok(pubkey)
}

fn open_regular_readonly(path: &Path) -> anyhow::Result<Option<File>> {
    // `O_NONBLOCK` prevents `open` from hanging on a planted FIFO or device node before `fstat` rejects it.
    match rustix::fs::open(path, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())
    {
        Ok(fd) => {
            let st = rustix::fs::fstat(&fd)
                .map_err(std::io::Error::from)
                .with_context(|| format!("fstat {}", path.display()))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                anyhow::bail!("{} is not a regular file", path.display());
            }
            Ok(Some(File::from(fd)))
        }
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(std::io::Error::from(e)).with_context(|| format!("opening {}", path.display())),
    }
}

fn read_seed_from_file(file: File, path: &Path) -> anyhow::Result<Ed25519Seed> {
    let label = path.display().to_string();
    let raw = read_bounded_secret_from(file, MAX_KEY_FILE_BYTES, &label)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{label}: {e}")))?;
    Ed25519Seed::parse(text).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e).into())
}

/// Generates the server's static Ed25519 keypair on first run (`0600` owned by `zfsd_user`)
/// and writes the matching public key to `pub_path`. Never overwrites an existing key.
pub fn ensure_server_key(key_path: &Path, pub_path: &Path, zfsd_user: &str) -> anyhow::Result<Ed25519PublicKey> {
    let seed = match open_regular_readonly(key_path)? {
        Some(file) => read_seed_from_file(file, key_path).with_context(|| format!("reading {}", key_path.display()))?,
        None => {
            let seed = Ed25519Seed::generate();
            let encoded = seed.encode();
            let content = Zeroizing::new(format!("{}\n", *encoded));
            let owner = if rustix::process::geteuid().is_root() { lookup_user(zfsd_user) } else { None };
            atomic_write_file_opts(key_path, content.as_bytes(), 0o600, owner)
                .with_context(|| format!("writing {}", key_path.display()))?;
            log::info!("created server keypair at {}; public key: {}", key_path.display(), seed.public_key());
            seed
        }
    };

    let pubkey = seed.public_key();
    let pub_text = format!("{pubkey}\n");
    let pub_matches = match open_regular_readonly(pub_path)? {
        Some(file) => {
            let label = pub_path.display().to_string();
            let raw = read_bounded_secret_from(file, MAX_PUB_FILE_BYTES, &label)
                .with_context(|| format!("reading {label}"))?;
            raw.as_slice() == pub_text.as_bytes()
        }
        None => false,
    };
    if !pub_matches {
        atomic_write_file(pub_path, pub_text.as_bytes(), 0o644)
            .with_context(|| format!("writing {}", pub_path.display()))?;
    }
    Ok(pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use strata_zfs::Fake;

    #[test]
    fn idempotent_tree_and_keypair() {
        let t = tempfile::tempdir().unwrap();
        let z = Fake::open(t.path().join("zfs")).unwrap();
        z.create_pool("tank").unwrap();
        let cli_pk = Ed25519Seed::generate().public_key().encode();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": t.path().join("server"),
            "clients": {"nas": {"publicKeys": [cli_pk], "quota": "1T"}}
        }))
        .unwrap();
        std::fs::create_dir(t.path().join("server")).unwrap();
        let pk1 = init(&cfg, &z, "strata-zfs").unwrap();
        let pk2 = init(&cfg, &z, "strata-zfs").unwrap();
        assert_eq!(pk1, pk2);
        let key_mode = std::fs::metadata(cfg.server_key_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(key_mode, 0o600);
        let pub_mode = std::fs::metadata(cfg.server_pub_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(pub_mode, 0o644);
        assert_eq!(std::fs::read_to_string(cfg.server_pub_path()).unwrap().trim(), pk1.encode());
        assert!(z.exists("tank/strata").unwrap());
        assert_eq!(z.get_prop("tank/strata", "mountpoint").unwrap().as_deref(), Some("none"));
        assert_eq!(
            z.get_prop("tank/strata/_server", "mountpoint").unwrap().as_deref(),
            Some(cfg.server_dir.to_str().unwrap())
        );
        assert!(z.exists("tank/strata/_clones").unwrap());
        assert_eq!(z.get_prop("tank/strata/_clones", "canmount").unwrap().as_deref(), Some("off"));
        assert_eq!(z.get_prop("tank/strata/_clones", "mountpoint").unwrap().as_deref(), Some("legacy"));
        assert_eq!(z.get_prop("tank/strata/_clones", "readonly").unwrap().as_deref(), Some("on"));
        assert!(z.exists("tank/strata/nas/ds").unwrap());
        assert_eq!(z.get_prop("tank/strata/nas/ds", "mountpoint").unwrap().as_deref(), Some("none"));
        assert_eq!(z.get_prop("tank/strata/nas/ds", "volmode").unwrap().as_deref(), Some("none"));
        assert_eq!(z.get_prop("tank/strata/nas/ds", "logbias").unwrap(), None);
        assert!(z.exists("tank/strata/nas/blk").unwrap());
        assert_eq!(z.get_prop("tank/strata/nas/blk", "canmount").unwrap().as_deref(), Some("off"));
        assert_eq!(z.get_prop("tank/strata/nas/blk", "mountpoint").unwrap().as_deref(), Some("legacy"));
        assert_eq!(z.get_prop("tank/strata/nas/blk", "logbias").unwrap().as_deref(), Some("throughput"));
        assert_eq!(z.get_prop("tank/strata/nas/blk", "overlay").unwrap().as_deref(), Some("off"));
        assert_eq!(z.get_prop("tank/strata/nas", "quota").unwrap().as_deref(), Some("1T"));

        z.create("tank/strata/nas/blk/child", &[]).unwrap();
        assert_eq!(z.get_prop("tank/strata/nas/blk/child", "mountpoint").unwrap().as_deref(), Some("legacy"));
        assert_eq!(z.get_prop("tank/strata/nas/blk/child", "mounted").unwrap().as_deref(), Some("no"));

        // Zero delegations on root, _server, and per-client parent.
        for zero_ds in ["tank/strata", "tank/strata/_server", "tank/strata/nas"] {
            assert!(
                z.local_allows(zero_ds).unwrap().is_empty(),
                "expected zero delegations on {zero_ds}, got {:?}",
                z.local_allows(zero_ds).unwrap()
            );
        }

        let sorted = |csv: &str| -> String {
            let mut v: Vec<&str> = csv.split(',').collect();
            v.sort_unstable();
            v.join(",")
        };
        let expected_grant = |csv: &str| {
            vec![strata_zfs::Delegation::Grant {
                scope: strata_zfs::AllowScope::LocalDescendent,
                target: strata_zfs::AllowTarget::User("strata-zfs".into()),
                perms: sorted(csv),
            }]
        };
        assert_eq!(z.local_allows("tank/strata/_clones").unwrap(), expected_grant(ZFSD_CLONES_PERMISSIONS));
        assert_eq!(z.local_allows("tank/strata/nas/ds").unwrap(), expected_grant(ZFSD_DS_PERMISSIONS));
        assert_eq!(z.local_allows("tank/strata/nas/blk").unwrap(), expected_grant(ZFSD_BLK_PERMISSIONS));
    }

    #[test]
    fn refuses_symlinks_fifos_and_oversized_files() {
        let t = tempfile::tempdir().unwrap();
        let valid_seed = Ed25519Seed::generate();
        let outside_key = t.path().join("outside.key");
        std::fs::write(&outside_key, format!("{}\n", *valid_seed.encode())).unwrap();

        let key_link = t.path().join("link.key");
        symlink(&outside_key, &key_link).unwrap();
        let pub_unused = t.path().join("unused.pub");
        assert!(ensure_server_key(&key_link, &pub_unused, "strata-zfs").is_err());

        let dangling_key = t.path().join("dangling.key");
        symlink(t.path().join("nonexistent"), &dangling_key).unwrap();
        assert!(ensure_server_key(&dangling_key, &pub_unused, "strata-zfs").is_err());
        assert!(std::fs::symlink_metadata(&dangling_key).unwrap().file_type().is_symlink());

        let fifo_key = t.path().join("fifo.key");
        rustix::fs::mknodat(rustix::fs::CWD, &fifo_key, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        let err = ensure_server_key(&fifo_key, &pub_unused, "strata-zfs").unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err:#}");

        let oversized_key = t.path().join("oversized.key");
        std::fs::write(&oversized_key, vec![b'a'; MAX_KEY_FILE_BYTES + 1]).unwrap();
        assert!(ensure_server_key(&oversized_key, &pub_unused, "strata-zfs").is_err());

        let key_path = t.path().join("server.key");
        std::fs::write(&key_path, format!("{}\n", *valid_seed.encode())).unwrap();

        let outside_pub = t.path().join("outside.pub");
        std::fs::write(&outside_pub, "untouched\n").unwrap();
        let pub_link = t.path().join("link.pub");
        symlink(&outside_pub, &pub_link).unwrap();
        assert!(ensure_server_key(&key_path, &pub_link, "strata-zfs").is_err());
        assert_eq!(std::fs::read_to_string(&outside_pub).unwrap(), "untouched\n");

        let dangling_pub = t.path().join("dangling.pub");
        symlink(t.path().join("nonexistent-pub"), &dangling_pub).unwrap();
        assert!(ensure_server_key(&key_path, &dangling_pub, "strata-zfs").is_err());
        assert!(std::fs::symlink_metadata(&dangling_pub).unwrap().file_type().is_symlink());

        let fifo_pub = t.path().join("fifo.pub");
        rustix::fs::mknodat(rustix::fs::CWD, &fifo_pub, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        let err = ensure_server_key(&key_path, &fifo_pub, "strata-zfs").unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err:#}");

        let oversized_pub = t.path().join("oversized.pub");
        std::fs::write(&oversized_pub, vec![b'x'; MAX_PUB_FILE_BYTES + 1]).unwrap();
        let err = ensure_server_key(&key_path, &oversized_pub, "strata-zfs").unwrap_err();
        assert!(format!("{err:#}").contains("exceeds maximum size"), "{err:#}");
        assert_eq!(std::fs::metadata(&oversized_pub).unwrap().len(), (MAX_PUB_FILE_BYTES + 1) as u64);

        let z = Fake::open(t.path().join("zfs")).unwrap();
        z.create_pool("tank").unwrap();
        let real_dir = t.path().join("real-server");
        std::fs::create_dir(&real_dir).unwrap();
        let link_dir = t.path().join("link-server");
        symlink(&real_dir, &link_dir).unwrap();
        let cfg: ServerConfig = serde_json::from_value(serde_json::json!({
            "pool": "tank",
            "serverDir": link_dir,
            "clients": {}
        }))
        .unwrap();
        assert!(init(&cfg, &z, "strata-zfs").is_err());
    }
}
