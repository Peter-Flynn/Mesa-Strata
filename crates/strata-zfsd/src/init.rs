//! strata-init: builds the dataset tree under `<pool>/strata`, creates the server Ed25519
//! keypair on first run, and delegates zfsd's permissions. Runs as root on activation;
//! every step is idempotent.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::Context;
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed};
use strata_zfs::Zfs;
use zeroize::Zeroizing;

use crate::config::ServerConfig;

pub const ZFSD_PERMISSIONS: &str = "create,destroy,mount,receive,send,snapshot,rollback,clone,hold,release,userprop,readonly,recordsize,compression,checksum,dedup,direct";

fn ensure(zfs: &dyn Zfs, ds: &str, create_props: &[(&str, &str)]) -> anyhow::Result<()> {
    if !zfs.exists(ds)? {
        zfs.create(ds, create_props).with_context(|| format!("creating {ds}"))?;
        log::info!("created {ds}");
    }
    Ok(())
}

pub fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() > 3 && f[0] == name).then(|| Some((f[2].parse().ok()?, f[3].parse().ok()?)))?
    })
}

pub fn init(cfg: &ServerConfig, zfs: &dyn Zfs, zfsd_user: &str) -> anyhow::Result<Ed25519PublicKey> {
    if !zfs.exists(&cfg.pool)? {
        anyhow::bail!("pool {} is not imported", cfg.pool);
    }
    let root = cfg.root();
    let inherited = [
        ("canmount", "off"),
        ("exec", "off"),
        ("setuid", "off"),
        ("devices", "off"),
        ("atime", "off"),
        ("volmode", "none"),
        ("checksum", "blake3"),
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
    if rustix::process::geteuid().is_root()
        && let Some((uid, gid)) = lookup_user(zfsd_user)
    {
        let u = Some(rustix::process::Uid::from_raw(uid));
        let g = Some(rustix::process::Gid::from_raw(gid));
        rustix::fs::chown(&cfg.server_dir, u, g).with_context(|| format!("chown {}", cfg.server_dir.display()))?;
    }
    let pubkey = ensure_server_key(&cfg.server_key_path(), &cfg.server_pub_path(), zfsd_user)?;

    let clones_ds = cfg.clones_root();
    let clones_props = [("canmount", "off"), ("mountpoint", "none"), ("readonly", "on")];
    ensure(zfs, &clones_ds, &clones_props)?;
    zfs.set_props(&clones_ds, &clones_props).with_context(|| format!("setting properties on {clones_ds}"))?;

    for (name, c) in &cfg.clients {
        let cds = format!("{root}/{name}");
        ensure(zfs, &cds, &[("canmount", "off")])?;
        zfs.set_props(&cds, &[("quota", c.quota.as_deref().unwrap_or("none"))])?;
        ensure(zfs, &cfg.client_ds(name), &[("mountpoint", "none")])?;

        let blk_ds = cfg.client_blk(name);
        let blk_mp = format!("{}/{name}", crate::mountd::BLK_MOUNT_PREFIX);
        // Set sync/primarycache/logbias on <client>/blk so child block datasets inherit them
        // without delegating those properties to non-root strata-zfs.
        let blk_props = [
            ("canmount", "off"),
            ("mountpoint", blk_mp.as_str()),
            ("logbias", "throughput"),
            ("sync", "standard"),
            ("primarycache", "all"),
        ];
        ensure(zfs, &blk_ds, &blk_props)?;
        zfs.set_props(&blk_ds, &blk_props).with_context(|| format!("setting properties on {blk_ds}"))?;
    }

    zfs.allow(zfsd_user, ZFSD_PERMISSIONS, &root).context("delegating to the zfsd user")?;
    Ok(pubkey)
}

/// Generates the server's static Ed25519 keypair on first run (`0600` owned by `zfsd_user`)
/// and writes the matching public key to `pub_path`. Never overwrites an existing key.
pub fn ensure_server_key(key_path: &Path, pub_path: &Path, zfsd_user: &str) -> anyhow::Result<Ed25519PublicKey> {
    let seed = if key_path.exists() {
        let text = Zeroizing::new(
            std::fs::read_to_string(key_path).with_context(|| format!("reading {}", key_path.display()))?,
        );
        Ed25519Seed::parse(&text).map_err(anyhow::Error::msg)?
    } else {
        let seed = Ed25519Seed::generate();
        let tmp = key_path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        let encoded = seed.encode();
        writeln!(f, "{}", *encoded)?;
        f.sync_all()?;
        drop(f);
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        if rustix::process::geteuid().is_root()
            && let Some((uid, gid)) = lookup_user(zfsd_user)
        {
            let u = Some(rustix::process::Uid::from_raw(uid));
            let g = Some(rustix::process::Gid::from_raw(gid));
            rustix::fs::chown(&tmp, u, g).with_context(|| format!("chown {}", tmp.display()))?;
        }
        std::fs::rename(&tmp, key_path)?;
        log::info!("created server keypair at {}; public key: {}", key_path.display(), seed.public_key());
        seed
    };

    let pubkey = seed.public_key();
    let pub_text = format!("{pubkey}\n");
    if std::fs::read_to_string(pub_path).ok().as_deref() != Some(pub_text.as_str()) {
        let tmp = pub_path.with_extension("tmp");
        std::fs::write(&tmp, &pub_text)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
        std::fs::rename(&tmp, pub_path)?;
    }
    Ok(pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let mode = std::fs::metadata(cfg.server_key_path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read_to_string(cfg.server_pub_path()).unwrap().trim(), pk1.encode());
        assert!(z.exists("tank/strata/_clones").unwrap());
        assert_eq!(z.get_prop("tank/strata/_clones", "canmount").unwrap().as_deref(), Some("off"));
        assert_eq!(z.get_prop("tank/strata/_clones", "mountpoint").unwrap().as_deref(), Some("none"));
        assert_eq!(z.get_prop("tank/strata/_clones", "readonly").unwrap().as_deref(), Some("on"));
        assert!(z.exists("tank/strata/nas/ds").unwrap());
        assert_eq!(z.get_prop("tank/strata/nas/ds", "volmode").unwrap().as_deref(), Some("none"));
        assert_eq!(z.get_prop("tank/strata/nas/ds", "logbias").unwrap(), None);
        assert!(z.exists("tank/strata/nas/blk").unwrap());
        assert_eq!(z.get_prop("tank/strata/nas/blk", "canmount").unwrap().as_deref(), Some("off"));
        assert_eq!(
            z.get_prop("tank/strata/nas/blk", "mountpoint").unwrap().as_deref(),
            Some("/var/lib/strata/blk/nas")
        );
        assert_eq!(z.get_prop("tank/strata/nas/blk", "logbias").unwrap().as_deref(), Some("throughput"));
        assert_eq!(z.get_prop("tank/strata/nas", "quota").unwrap().as_deref(), Some("1T"));
    }
}
