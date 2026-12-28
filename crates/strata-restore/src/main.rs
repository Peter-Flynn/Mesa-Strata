// SPDX-License-Identifier: CC0-1.0

//! Standalone WinRE and live-ISO bare-metal restore CLI and interactive wizard (`strata-restore`).

mod net;
mod wizard;

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, bail, ensure};
use clap::{Args, Parser, Subcommand};
use strata_blockio::restore::{RestoreTarget, restore_delta, restore_full, verify_target};
use strata_disk::plan::{DiskRestoreEngine, DiskRestoreMode, DiskRestoreOptions, FileDiskBackend, FileRestoreTarget};
#[cfg(any(windows, test))]
use strata_disk::plan::{WinRestoreTarget, classify_win_restore_target, win_volume_device_path};
use strata_disk::recovery::{RECOVERY_JSON_NAME, RecoveryConfig};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken};
use strata_proto::msg::{SourceKind, format_snapshots_table, format_sources_table, select_snapshot};
use strata_proto::names::check_name;
use strata_proto::session::Compression;
use zeroize::Zeroizing;

use crate::net::{CancelGuard, DirectClient};
use crate::wizard::{
    WizardDefaults, enumerate_local_disks, format_bytes, format_disk_restore_result, format_layout_summary,
    format_local_disks_table, run_wizard,
};

pub fn read_seed_from_key_file(path: &Path) -> anyhow::Result<Ed25519Seed> {
    Ed25519Seed::read_file(path).with_context(|| format!("reading Ed25519 private key {}", path.display()))
}

#[derive(Args, Clone, Debug, Default)]
struct GlobalConnArgs {
    /// Path to optional non-secret recovery.json (auto-loaded next to executable if present).
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Backup server host:port (overrides recovery.json).
    #[arg(long, global = true)]
    server: Option<String>,
    /// Pinned server Ed25519 public key `ed25519:...` (overrides recovery.json).
    #[arg(long, global = true)]
    server_pubkey: Option<String>,
    /// Client name on the server (overrides recovery.json).
    #[arg(long, global = true)]
    client: Option<String>,
    /// Ephemeral Crockford Base32 restore token (`-` reads token from stdin).
    #[arg(long, global = true, conflicts_with = "key_file")]
    restore_token: Option<String>,
    /// Path to offline Ed25519 private key file (`ed25519-priv:...`).
    #[arg(long, global = true, conflicts_with = "restore_token")]
    key_file: Option<PathBuf>,
    /// Wire compression profile (`off`, `fast`, or `wan`).
    #[arg(long, global = true, default_value_t = Compression::Fast)]
    compression: Compression,
}

#[derive(Parser, Debug)]
#[command(
    name = "strata-restore",
    about = "MesaStrata standalone bare-metal disk and volume restore tool (WinRE / live ISO)"
)]
struct Cli {
    #[command(flatten)]
    conn: GlobalConnArgs,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
enum Cmd {
    /// Launch interactive plain-text bare-metal restore wizard (default when no subcommand is given).
    Wizard,
    /// List local physical disks and boot-medium status.
    Disks,
    /// List backup sources held by the server for this client.
    Sources,
    /// List server snapshots for a backup source.
    Snapshots { source: String },
    /// Restore a multi-partition Disk source onto a physical disk or disk image file.
    Disk {
        source: String,
        /// Snapshot name or "latest".
        snapshot: String,
        /// Target raw physical disk (`\\.\PhysicalDriveN` / `/dev/<name>`) or raw image file path.
        #[arg(long, alias = "to")]
        target: String,
        /// Delta rollback mode: write only 64 KiB blocks differing from the snapshot on matching partitions.
        #[arg(long)]
        delta: bool,
        /// Read back and verify all restored partitions against server manifest hashes.
        #[arg(long)]
        verify: bool,
        /// Keep original GPT/MBR disk and partition GUIDs instead of generating fresh GUIDs.
        #[arg(long)]
        keep_guids: bool,
        /// Skip Windows post-restore MountedDevices clear and bcdboot execution.
        #[arg(long)]
        no_bcd: bool,
        /// Confirm destructive write to the target disk/image (required in non-interactive mode).
        #[arg(long)]
        yes: bool,
    },
    /// Restore a single Block source or one partition of a Disk source onto a file or raw volume/device.
    Volume {
        source: String,
        /// Snapshot name or "latest".
        snapshot: String,
        /// Target file path, Windows volume (`E:\`, `\\?\Volume{...}\`), or Linux block device (`/dev/...`).
        #[arg(long, alias = "to")]
        target: String,
        /// Partition name to extract from a Disk source (e.g. `p3_os`).
        #[arg(long)]
        partition: Option<String>,
        /// Delta rollback mode: transfer only differing 64 KiB blocks.
        #[arg(long)]
        delta: bool,
        /// Read back and verify all restored blocks against server manifest hashes.
        #[arg(long)]
        verify: bool,
        /// Confirm destructive write to the destination volume/file (required in non-interactive mode).
        #[arg(long)]
        yes: bool,
    },
}

struct ResolvedConn {
    server: String,
    server_pubkey: Ed25519PublicKey,
    client: String,
    seed: Ed25519Seed,
    compression: Compression,
}

fn load_optional_recovery_config(explicit: Option<&Path>) -> anyhow::Result<Option<RecoveryConfig>> {
    if let Some(p) = explicit {
        return Ok(Some(RecoveryConfig::load(p)?));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let beside = dir.join(RECOVERY_JSON_NAME);
        if beside.exists() {
            return Ok(Some(RecoveryConfig::load(&beside)?));
        }
    }
    Ok(None)
}

fn merge_connection_fields(
    cfg: Option<&RecoveryConfig>,
    args: &GlobalConnArgs,
) -> (Option<String>, Option<String>, Option<String>) {
    let server = args.server.clone().or_else(|| cfg.map(|c| c.server.clone()));
    let server_pubkey = args.server_pubkey.clone().or_else(|| cfg.map(|c| c.server_pubkey.clone()));
    let client = args.client.clone().or_else(|| cfg.map(|c| c.client.clone()));
    (server, server_pubkey, client)
}

fn resolve_cli_seed(args: &mut GlobalConnArgs) -> anyhow::Result<Option<Ed25519Seed>> {
    if let Some(tok_arg) = args.restore_token.take().map(Zeroizing::new) {
        let tok = RestoreToken::parse_cli_arg(&tok_arg).map_err(|e| anyhow::anyhow!("invalid --restore-token: {e}"))?;
        return Ok(Some(tok.derive_seed()));
    }
    if let Some(key_path) = &args.key_file {
        return Ok(Some(read_seed_from_key_file(key_path)?));
    }
    Ok(None)
}

fn resolve_non_interactive_conn(
    cfg: Option<&RecoveryConfig>,
    args: &mut GlobalConnArgs,
) -> anyhow::Result<ResolvedConn> {
    let (server, server_pubkey_s, client) = merge_connection_fields(cfg, args);
    let server = server
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("missing --server (or \"server\" in {RECOVERY_JSON_NAME})"))?;
    let server_pubkey_s = server_pubkey_s
        .ok_or_else(|| anyhow::anyhow!("missing --server-pubkey (or \"serverPubkey\" in {RECOVERY_JSON_NAME})"))?;
    let server_pubkey =
        Ed25519PublicKey::parse(&server_pubkey_s).map_err(|e| anyhow::anyhow!("invalid --server-pubkey: {e}"))?;
    let client = client.ok_or_else(|| anyhow::anyhow!("missing --client (or \"client\" in {RECOVERY_JSON_NAME})"))?;
    check_name("client", &client).map_err(|e| anyhow::anyhow!("invalid --client: {e}"))?;
    let seed = resolve_cli_seed(args)?.ok_or_else(|| {
        anyhow::anyhow!("missing credentials: specify --restore-token <token|-> or --key-file <path>")
    })?;
    Ok(ResolvedConn { server, server_pubkey, client, seed, compression: args.compression })
}

fn validate_cli_cmd(cmd: &Cmd, conn: &GlobalConnArgs) -> anyhow::Result<()> {
    match cmd {
        Cmd::Wizard => {
            ensure!(
                conn.restore_token.as_deref() != Some("-"),
                "`--restore-token -` cannot be used with the interactive wizard because both read stdin; \
                 omit `--restore-token` so the wizard prompts interactively for the token"
            );
            Ok(())
        }
        Cmd::Disks | Cmd::Sources => Ok(()),
        Cmd::Snapshots { source } => check_name("source", source).map_err(anyhow::Error::msg),
        Cmd::Disk { source, target, yes, .. } => {
            ensure!(
                *yes,
                "refusing destructive disk restore to {target:?} without --yes (or run `strata-restore wizard` interactively)"
            );
            check_name("source", source).map_err(anyhow::Error::msg)
        }
        Cmd::Volume { source, target, partition, yes, .. } => {
            ensure!(
                *yes,
                "refusing destructive volume restore to {target:?} without --yes (or run `strata-restore wizard` interactively)"
            );
            check_name("source", source).map_err(anyhow::Error::msg)?;
            if let Some(p) = partition {
                check_name("partition", p).map_err(anyhow::Error::msg)?;
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn is_linux_block_target(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    if let Ok(meta) = std::fs::metadata(path) {
        return meta.file_type().is_block_device();
    }
    path.starts_with("/dev")
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum WinVolumeTargetKind {
    RawVolume(String),
    File(PathBuf),
}

#[cfg(any(windows, test))]
fn classify_win_volume_target(spec: &str) -> anyhow::Result<WinVolumeTargetKind> {
    match classify_win_restore_target(spec)? {
        WinRestoreTarget::Disk(_) => {
            bail!("refusing {spec:?} for volume restore; use `strata-restore disk` for PhysicalDrive targets")
        }
        WinRestoreTarget::Volume(vol) => Ok(WinVolumeTargetKind::RawVolume(win_volume_device_path(&vol)?)),
        WinRestoreTarget::File(path) => Ok(WinVolumeTargetKind::File(path)),
    }
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum WinDiskTargetKind {
    PhysicalDrive(u32),
    File(PathBuf),
}

#[cfg(any(windows, test))]
fn classify_win_disk_target(spec: &str, allow_file: bool) -> anyhow::Result<WinDiskTargetKind> {
    match classify_win_restore_target(spec)? {
        WinRestoreTarget::Disk(disk_num) => Ok(WinDiskTargetKind::PhysicalDrive(disk_num)),
        WinRestoreTarget::Volume(_) => {
            bail!("unrecognized Windows disk target {spec:?} (expected \\\\.\\PhysicalDriveN or a file path)")
        }
        WinRestoreTarget::File(path) if allow_file => Ok(WinDiskTargetKind::File(path)),
        WinRestoreTarget::File(_) => bail!("invalid Windows physical disk target {spec:?}"),
    }
}

fn open_volume_target(spec: &str, cancel: Arc<AtomicBool>) -> anyhow::Result<Box<dyn RestoreTarget>> {
    #[cfg(windows)]
    {
        match classify_win_volume_target(spec)? {
            WinVolumeTargetKind::RawVolume(dev) => {
                let t = strata_disk::win::WinVolumeRestoreTarget::open_with_device(dev, cancel)?;
                Ok(Box::new(t))
            }
            WinVolumeTargetKind::File(path) => Ok(Box::new(FileRestoreTarget::new(path, cancel))),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let path = Path::new(spec);
        if is_linux_block_target(path) {
            let t = strata_disk::linux::LinuxRawVolumeTarget::open(path, cancel)?;
            return Ok(Box::new(t));
        }
        Ok(Box::new(FileRestoreTarget::new(path, cancel)))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok(Box::new(FileRestoreTarget::new(spec, cancel)))
    }
}

fn open_file_disk_backend(
    path: &Path,
    layout: &strata_disk::DiskLayout,
    mode: DiskRestoreMode,
    cancel: Arc<AtomicBool>,
) -> anyhow::Result<FileDiskBackend> {
    let min_bytes = layout.required_min_disk_bytes()?;
    let (file, target_size) = match mode {
        DiskRestoreMode::Full => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
            }
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let f = opts.open(path).with_context(|| format!("opening target image {}", path.display()))?;
            let existing_len = f.metadata().with_context(|| format!("stat {}", path.display()))?.len();
            let sector = u64::from(layout.logical_sector_size);
            let aligned_existing = existing_len.checked_next_multiple_of(sector).ok_or_else(|| {
                anyhow::anyhow!("aligning target image size {existing_len} to {sector} overflows u64")
            })?;
            let size = aligned_existing.max(layout.disk_size_bytes.max(min_bytes));
            (f, size)
        }
        DiskRestoreMode::Delta => {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .with_context(|| format!("opening existing disk image {} for delta restore", path.display()))?;
            let existing_len = f.metadata().with_context(|| format!("stat {}", path.display()))?.len();
            ensure!(
                existing_len >= min_bytes,
                "existing image {} ({existing_len} bytes) is smaller than required minimum {min_bytes} bytes",
                path.display()
            );
            (f, existing_len)
        }
    };
    FileDiskBackend::new(file, target_size, layout.logical_sector_size, cancel)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_raw_disk_restore(
    client: &mut DirectClient,
    source: &str,
    snapshot: &str,
    layout: &strata_disk::DiskLayout,
    target_spec: &str,
    mode: DiskRestoreMode,
    verify: bool,
    keep_guids: bool,
    no_bcd: bool,
    allow_file: bool,
    cancel: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let mut transport = client.disk_transport(source, snapshot);
    let opts = DiskRestoreOptions { mode, verify, keep_guids, run_post_restore: false };
    #[cfg(target_os = "linux")]
    let mut linux_raw_disk = false;

    let stats = {
        #[cfg(windows)]
        {
            match classify_win_disk_target(target_spec, allow_file)? {
                WinDiskTargetKind::PhysicalDrive(disk_num) => {
                    let win_opts = DiskRestoreOptions { mode, verify, keep_guids, run_post_restore: !no_bcd };
                    let mut backend = strata_disk::win::WinRawDiskBackend::open(disk_num, Arc::clone(&cancel))?;
                    DiskRestoreEngine::restore(&mut backend, &mut transport, layout, &win_opts, &cancel)?
                }
                WinDiskTargetKind::File(path) => {
                    let mut backend = open_file_disk_backend(&path, layout, mode, Arc::clone(&cancel))?;
                    DiskRestoreEngine::restore(&mut backend, &mut transport, layout, &opts, &cancel)?
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let _ = no_bcd;
            let path = Path::new(target_spec);
            if is_linux_block_target(path) {
                linux_raw_disk = true;
                let mut backend = strata_disk::linux::LinuxRawDiskBackend::open(path, Arc::clone(&cancel))?;
                DiskRestoreEngine::restore(&mut backend, &mut transport, layout, &opts, &cancel)?
            } else if allow_file {
                let mut backend = open_file_disk_backend(path, layout, mode, Arc::clone(&cancel))?;
                DiskRestoreEngine::restore(&mut backend, &mut transport, layout, &opts, &cancel)?
            } else {
                bail!("target {target_spec:?} is not a Linux block device");
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = no_bcd;
            if allow_file {
                let mut backend = open_file_disk_backend(Path::new(target_spec), layout, mode, Arc::clone(&cancel))?;
                DiskRestoreEngine::restore(&mut backend, &mut transport, layout, &opts, &cancel)?
            } else {
                let _ = (&mut transport, &opts);
                bail!("raw disk restore is only supported on Windows and Linux");
            }
        }
    };

    print!("{}", format_disk_restore_result(&stats));
    #[cfg(target_os = "linux")]
    if linux_raw_disk
        && (mode == DiskRestoreMode::Full
            || layout.was_dynamic_system_disk
            || stats.applied_layout.disk_guid != layout.disk_guid
            || stats.applied_layout.mbr_signature != layout.mbr_signature)
    {
        wizard::print_linux_post_restore_hint(layout, Path::new(target_spec));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_volume_restore(
    client: &mut DirectClient,
    source: &str,
    snapshot: &str,
    partition: Option<&str>,
    target_spec: &str,
    delta: bool,
    verify: bool,
    cancel: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let mut target = open_volume_target(target_spec, Arc::clone(&cancel))?;
    let mut transport = client.block_transport(source, snapshot, partition);
    let stats = if delta {
        restore_delta(&mut transport, target.as_mut(), Some(&cancel))?
    } else {
        restore_full(&mut transport, target.as_mut(), Some(&cancel))?
    };
    let vstats = if verify {
        Some(verify_target(&mut transport, target.as_mut(), stats.size_bytes, stats.block_size, &cancel)?)
    } else {
        None
    };
    drop(target);

    println!(
        "Restored {} ({} bytes) to {target_spec}: {} blocks written, {} discarded, {} unchanged",
        format_bytes(stats.size_bytes),
        stats.size_bytes,
        stats.blocks_written,
        stats.blocks_discarded,
        stats.blocks_unchanged,
    );
    if let Some(v) = vstats {
        println!(
            "Verified: {} ({} blocks across {} L1 groups) matched manifest hashes.",
            format_bytes(v.bytes_checked),
            v.blocks_checked,
            v.l1_groups_checked,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_disk_cmd(
    client: &mut DirectClient,
    source: &str,
    snapshot_spec: &str,
    target_spec: &str,
    delta: bool,
    verify: bool,
    keep_guids: bool,
    no_bcd: bool,
    cancel: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let sources = client.list_sources()?;
    let src_info = sources
        .iter()
        .find(|s| s.name == source)
        .ok_or_else(|| anyhow::anyhow!("source {source:?} not found on server"))?;
    ensure!(
        src_info.kind == SourceKind::Disk,
        "source {source:?} is a {} source, not a Disk source (use `strata-restore volume` for Block sources)",
        src_info.kind
    );

    let snaps = client.list_snapshots(source)?;
    let snap = select_snapshot(&snaps, source, snapshot_spec).map_err(anyhow::Error::msg)?;
    let mode = if delta { DiskRestoreMode::Delta } else { DiskRestoreMode::Full };

    let layout = client.get_disk_layout(source, &snap.name)?;
    print!("{}", format_layout_summary(&layout));

    execute_raw_disk_restore(
        client,
        source,
        &snap.name,
        &layout,
        target_spec,
        mode,
        verify,
        keep_guids,
        no_bcd,
        true,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_volume_cmd(
    client: &mut DirectClient,
    source: &str,
    snapshot_spec: &str,
    target_spec: &str,
    partition: Option<&str>,
    delta: bool,
    verify: bool,
    cancel: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let sources = client.list_sources()?;
    let src_info = sources
        .iter()
        .find(|s| s.name == source)
        .ok_or_else(|| anyhow::anyhow!("source {source:?} not found on server"))?;

    match (src_info.kind, partition) {
        (SourceKind::Disk, None) => {
            bail!("source {source:?} is a Disk source; pass --partition <partName> or use `strata-restore disk`");
        }
        (SourceKind::Block, Some(p)) => {
            bail!("source {source:?} is a single-volume Block source and does not accept --partition {p:?}");
        }
        (SourceKind::Dataset | SourceKind::Zvol, _) => {
            bail!("source {source:?} is a ZFS {} source; use the Linux `strata restore` CLI", src_info.kind);
        }
        (SourceKind::Disk, Some(_)) | (SourceKind::Block, None) => {}
    }

    let snaps = client.list_snapshots(source)?;
    let snap = select_snapshot(&snaps, source, snapshot_spec).map_err(anyhow::Error::msg)?;

    execute_volume_restore(client, source, &snap.name, partition, target_spec, delta, verify, cancel)
}

fn run() -> anyhow::Result<()> {
    let mut cli = Cli::parse();
    let (cancel, _guard) = CancelGuard::install();

    let cmd = cli.cmd.unwrap_or(Cmd::Wizard);
    if cmd == Cmd::Disks {
        let disks = enumerate_local_disks()?;
        if disks.is_empty() {
            println!("No physical disks found.");
        } else {
            print!("{}", format_local_disks_table(&disks, None, false));
        }
        return Ok(());
    }

    validate_cli_cmd(&cmd, &cli.conn)?;
    let recovery_cfg = load_optional_recovery_config(cli.conn.config.as_deref())?;

    if cmd == Cmd::Wizard {
        let (server, server_pubkey, client) = merge_connection_fields(recovery_cfg.as_ref(), &cli.conn);
        let seed = resolve_cli_seed(&mut cli.conn)?;
        return run_wizard(
            WizardDefaults { server, server_pubkey, client, seed, compression: cli.conn.compression },
            cancel,
        );
    }

    let conn = resolve_non_interactive_conn(recovery_cfg.as_ref(), &mut cli.conn)?;
    let mut client = DirectClient::connect(
        &conn.server,
        conn.server_pubkey,
        &conn.client,
        &conn.seed,
        conn.compression,
        Arc::clone(&cancel),
    )?;
    drop(conn.seed);

    let res = match cmd {
        Cmd::Wizard | Cmd::Disks => unreachable!(),
        Cmd::Sources => {
            let rows = client.list_sources()?;
            print!("{}", format_sources_table(&rows));
            Ok(())
        }
        Cmd::Snapshots { source } => {
            let rows = client.list_snapshots(&source)?;
            print!("{}", format_snapshots_table(&rows));
            Ok(())
        }
        Cmd::Disk { source, snapshot, target, delta, verify, keep_guids, no_bcd, yes: _ } => run_disk_cmd(
            &mut client,
            &source,
            &snapshot,
            &target,
            delta,
            verify,
            keep_guids,
            no_bcd,
            Arc::clone(&cancel),
        ),
        Cmd::Volume { source, snapshot, target, partition, delta, verify, yes: _ } => run_volume_cmd(
            &mut client,
            &source,
            &snapshot,
            &target,
            partition.as_deref(),
            delta,
            verify,
            Arc::clone(&cancel),
        ),
    };
    if res.is_ok() {
        client.close();
    }
    res
}

fn main() {
    #[cfg(target_os = "linux")]
    if let Err(e) = strata_proto::sandbox::disable_core_dumps() {
        eprintln!("strata-restore: disabling core dumps: {e}");
        std::process::exit(1);
    }
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    if let Err(e) = run() {
        eprintln!("strata-restore: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_disk::layout::{
        DISK_LAYOUT_VERSION, DiskLayout, GPT_TYPE_BASIC_DATA, ONE_MIB, PartitionRecord, PartitionRole, PartitionStyle,
        new_guid_v4,
    };
    use strata_disk::plan::RawDiskBackend;

    #[test]
    fn recovery_json_merges_with_cli_overrides() {
        let pk = Ed25519Seed::generate().public_key().encode();
        let json = format!(r#"{{"server":"backup.lan:7420","serverPubkey":"{pk}","client":"win11"}}"#);
        let cfg = RecoveryConfig::parse_json(&json).unwrap();
        let args = GlobalConnArgs {
            server: Some("10.0.0.1:7420".into()),
            client: Some("override".into()),
            ..Default::default()
        };
        let (srv, spk, cli_name) = merge_connection_fields(Some(&cfg), &args);
        assert_eq!(srv.as_deref(), Some("10.0.0.1:7420"));
        assert_eq!(spk.as_deref(), Some(pk.as_str()));
        assert_eq!(cli_name.as_deref(), Some("override"));
    }

    #[test]
    fn bounded_key_file_read_parses_valid_and_rejects_oversize() {
        let tmp = tempfile::tempdir().unwrap();
        let seed = Ed25519Seed::generate();
        let ok_path = tmp.path().join("recovery.key");
        std::fs::write(&ok_path, format!("{}\n", *seed.encode())).unwrap();
        let loaded = read_seed_from_key_file(&ok_path).unwrap();
        assert_eq!(loaded.public_key(), seed.public_key());

        let big_path = tmp.path().join("oversize.key");
        std::fs::write(&big_path, vec![b'a'; 4097]).unwrap();
        let err = read_seed_from_key_file(&big_path).unwrap_err();
        assert!(format!("{err:#}").contains("exceeds"), "{err:#}");
    }

    #[test]
    fn cli_parses_default_wizard_subcommands_and_global_flags() {
        let default_cli = Cli::try_parse_from(["strata-restore"]).unwrap();
        assert_eq!(default_cli.cmd, None);
        assert_eq!(default_cli.conn.compression, Compression::Fast);

        let wan_cli = Cli::try_parse_from(["strata-restore", "--compression", "wan", "sources"]).unwrap();
        assert_eq!(wan_cli.conn.compression, Compression::Wan);
        assert!(Cli::try_parse_from(["strata-restore", "--compression", "bogus", "sources"]).is_err());

        let disks = Cli::try_parse_from(["strata-restore", "disks"]).unwrap();
        assert_eq!(disks.cmd, Some(Cmd::Disks));

        // Global flags accepted after subcommand (matches WinRE runbook ergonomics).
        let disk = Cli::try_parse_from([
            "strata-restore",
            "disk",
            "sys",
            "latest",
            "--target",
            r"\\.\PhysicalDrive1",
            "--restore-token",
            "-",
            "--delta",
            "--verify",
            "--keep-guids",
            "--no-bcd",
            "--yes",
        ])
        .unwrap();
        assert_eq!(disk.conn.restore_token.as_deref(), Some("-"));
        assert_eq!(
            disk.cmd,
            Some(Cmd::Disk {
                source: "sys".into(),
                snapshot: "latest".into(),
                target: r"\\.\PhysicalDrive1".into(),
                delta: true,
                verify: true,
                keep_guids: true,
                no_bcd: true,
                yes: true,
            })
        );

        // Both `--to` (alias) and `--target` are accepted for `volume`.
        let vol = Cli::try_parse_from([
            "strata-restore",
            "--key-file",
            "/etc/rec.key",
            "volume",
            "sys",
            "latest",
            "--partition",
            "p3_os",
            "--to",
            "/tmp/os.img",
            "--verify",
            "--yes",
        ])
        .unwrap();
        assert_eq!(vol.conn.key_file.as_deref(), Some(Path::new("/etc/rec.key")));
        assert_eq!(
            vol.cmd,
            Some(Cmd::Volume {
                source: "sys".into(),
                snapshot: "latest".into(),
                target: "/tmp/os.img".into(),
                partition: Some("p3_os".into()),
                delta: false,
                verify: true,
                yes: true,
            })
        );

        let vol_target =
            Cli::try_parse_from(["strata-restore", "volume", "data", "latest", "--target", "/tmp/data.img", "--yes"])
                .unwrap();
        assert!(matches!(vol_target.cmd, Some(Cmd::Volume { ref target, .. }) if target == "/tmp/data.img"));

        // --restore-token and --key-file must be mutually exclusive.
        assert!(
            Cli::try_parse_from(["strata-restore", "--restore-token", "abc", "--key-file", "k", "sources"]).is_err()
        );
    }

    #[test]
    fn wizard_rejects_stdin_restore_token() {
        for argv in
            [vec!["strata-restore", "--restore-token", "-"], vec!["strata-restore", "wizard", "--restore-token", "-"]]
        {
            let cli = Cli::try_parse_from(argv).unwrap();
            let cmd = cli.cmd.unwrap_or(Cmd::Wizard);
            let err = validate_cli_cmd(&cmd, &cli.conn).unwrap_err();
            let msg = format!("{err:#}");
            assert!(msg.contains("omit `--restore-token`"), "{msg}");
        }

        // Non-interactive subcommands still allow `--restore-token -`.
        let src_cli = Cli::try_parse_from(["strata-restore", "sources", "--restore-token", "-"]).unwrap();
        validate_cli_cmd(src_cli.cmd.as_ref().unwrap(), &src_cli.conn).unwrap();
    }

    #[test]
    fn open_file_disk_backend_full_aligns_existing_and_preserves_layout_floor() {
        let layout = DiskLayout {
            version: DISK_LAYOUT_VERSION,
            style: PartitionStyle::Gpt,
            disk_size_bytes: 8 * ONE_MIB,
            logical_sector_size: 4096,
            physical_sector_size: 4096,
            disk_guid: Some(new_guid_v4().unwrap()),
            mbr_signature: None,
            mbr_boot_code_hex: None,
            was_dynamic_system_disk: false,
            partitions: vec![PartitionRecord {
                part_name: "p1_data".into(),
                partition_number: 1,
                role: PartitionRole::Data,
                start_offset: ONE_MIB,
                length_bytes: 2 * ONE_MIB,
                filesystem: Some("NTFS".into()),
                gpt_type_guid: Some(GPT_TYPE_BASIC_DATA),
                gpt_part_guid: Some(new_guid_v4().unwrap()),
                gpt_attributes: 0,
                gpt_name: "Data".into(),
                mbr_type: None,
                mbr_bootable: false,
                backup_volume_guid: None,
            }],
        };
        let tmp = tempfile::tempdir().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));

        // Newly created image receives mode 0o600 on Unix.
        let fresh = tmp.path().join("fresh.img");
        let b0 = open_file_disk_backend(&fresh, &layout, DiskRestoreMode::Full, Arc::clone(&cancel)).unwrap();
        assert_eq!(b0.disk_size_bytes(), 8 * ONE_MIB);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Small non-zero existing file must be grown to layout.disk_size_bytes (8 MiB), not min_bytes (~3 MiB),
        // while preserving its existing Unix permissions.
        let small = tmp.path().join("small.img");
        std::fs::write(&small, [0u8; 123]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&small, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        let b1 = open_file_disk_backend(&small, &layout, DiskRestoreMode::Full, Arc::clone(&cancel)).unwrap();
        assert_eq!(b1.disk_size_bytes(), 8 * ONE_MIB);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&small).unwrap().permissions().mode() & 0o777, 0o640);
        }

        // Larger unaligned existing file must be aligned up to logical_sector_size (4096).
        let unaligned = tmp.path().join("unaligned.img");
        std::fs::File::create(&unaligned).unwrap().set_len(10 * ONE_MIB + 13).unwrap();
        let b2 = open_file_disk_backend(&unaligned, &layout, DiskRestoreMode::Full, Arc::clone(&cancel)).unwrap();
        assert_eq!(b2.disk_size_bytes(), 10 * ONE_MIB + 4096);
    }

    #[test]
    fn windows_drive_and_volume_path_helpers() {
        let vol_guid = r"\\?\Volume{11111111-2222-3333-4444-555555555555}";
        let vol_guid_root = r"\\?\Volume{11111111-2222-3333-4444-555555555555}\";
        let verbatim_drive_file = r"\\?\d:\backups\disk.img";
        let verbatim_drive_norm = PathBuf::from(r"\\?\D:\backups\disk.img");
        let verbatim_vol_file = r"\\?\Volume{1234ABCD-5678-90AB-CDEF-1234567890AB}\backups\disk.img";
        let verbatim_vol_norm = PathBuf::from(r"\\?\Volume{1234abcd-5678-90ab-cdef-1234567890ab}\backups\disk.img");

        assert_eq!(classify_win_volume_target(r"E:\").unwrap(), WinVolumeTargetKind::RawVolume(r"\\.\E:".into()));
        assert_eq!(classify_win_volume_target(r"\\.\e:").unwrap(), WinVolumeTargetKind::RawVolume(r"\\.\E:".into()));
        assert_eq!(classify_win_volume_target(vol_guid_root).unwrap(), WinVolumeTargetKind::RawVolume(vol_guid.into()));
        assert_eq!(
            classify_win_volume_target(r"C:\backups\vol.img").unwrap(),
            WinVolumeTargetKind::File(PathBuf::from(r"C:\backups\vol.img"))
        );
        assert_eq!(
            classify_win_volume_target(verbatim_drive_file).unwrap(),
            WinVolumeTargetKind::File(verbatim_drive_norm.clone())
        );
        assert_eq!(
            classify_win_volume_target(verbatim_vol_file).unwrap(),
            WinVolumeTargetKind::File(verbatim_vol_norm.clone())
        );
        assert!(classify_win_volume_target(r"\\.\PhysicalDrive0").is_err());

        assert_eq!(classify_win_disk_target(r"\\.\PhysicalDrive0", true).unwrap(), WinDiskTargetKind::PhysicalDrive(0));
        assert_eq!(
            classify_win_disk_target(r"\\.\physicaldrive12", false).unwrap(),
            WinDiskTargetKind::PhysicalDrive(12)
        );
        assert_eq!(
            classify_win_disk_target(r"C:\backups\disk.img", true).unwrap(),
            WinDiskTargetKind::File(PathBuf::from(r"C:\backups\disk.img"))
        );
        assert_eq!(
            classify_win_disk_target(verbatim_drive_file, true).unwrap(),
            WinDiskTargetKind::File(verbatim_drive_norm)
        );
        assert_eq!(
            classify_win_disk_target(verbatim_vol_file, true).unwrap(),
            WinDiskTargetKind::File(verbatim_vol_norm)
        );
        assert!(classify_win_disk_target(r"C:\backups\disk.img", false).is_err());
        assert!(classify_win_disk_target(verbatim_drive_file, false).is_err());
        assert!(classify_win_disk_target(verbatim_vol_file, false).is_err());
        assert!(classify_win_disk_target(r"E:\", true).is_err());
        assert!(classify_win_disk_target(vol_guid_root, true).is_err());

        for bypass in [
            "",
            "   ",
            "C:\\bad\0.img",
            r"\\.\HarddiskVolume1",
            r"\\.\PhysicalDrive0\",
            r"\\.\PhysicalDrive00",
            "//./PhysicalDrive0",
            "//./C:",
            r"\??\PhysicalDrive0",
            "/??/PhysicalDrive0",
            r"\\?\UNC\server\share\disk.img",
            r"\\?\Pipe\strata-svc",
            r"\\?\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\Harddisk0\DR0",
            "//?/GLOBALROOT/Device/Harddisk0/DR0",
            "//?/Volume{11111111-2222-3333-4444-555555555555}",
            "//?/D:/backups/disk.img",
            r"\\?\D:\",
            r"\\?\D:\backups\disk.img:ads",
            r"\\?\Volume{11111111-2222-3333-4444-555555555555}\backups\disk.img:ads",
        ] {
            assert!(
                classify_win_volume_target(bypass).is_err(),
                "volume target must reject device-prefix path {bypass:?}"
            );
            assert!(
                classify_win_disk_target(bypass, true).is_err(),
                "disk target must reject device-prefix path {bypass:?}"
            );
        }
    }
}
