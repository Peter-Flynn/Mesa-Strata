// SPDX-License-Identifier: CC0-1.0

//! Standalone WinRE and live-ISO bare-metal restore CLI and interactive wizard (`strata-restore`).

mod net;
mod wizard;

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use strata_blockio::restore::{RestoreTarget, restore_delta, restore_full, verify_target};
#[cfg(any(windows, test))]
use strata_disk::plan::parse_physical_drive_number;
use strata_disk::plan::{DiskRestoreEngine, DiskRestoreMode, DiskRestoreOptions, FileDiskBackend, FileRestoreTarget};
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

const MAX_RECOVERY_CONFIG_BYTES: usize = 64 * 1024;
pub const MAX_KEY_FILE_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecoveryConfig {
    pub server: String,
    pub server_pubkey: String,
    pub client: String,
}

impl RecoveryConfig {
    pub fn parse_json(raw: &str) -> anyhow::Result<Self> {
        let cfg: Self = serde_json::from_str(raw).context("parsing recovery.json")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let file = File::open(path).with_context(|| format!("opening recovery config {}", path.display()))?;
        let mut text = String::new();
        file.take((MAX_RECOVERY_CONFIG_BYTES + 1) as u64)
            .read_to_string(&mut text)
            .with_context(|| format!("reading recovery config {}", path.display()))?;
        ensure!(
            text.len() <= MAX_RECOVERY_CONFIG_BYTES,
            "recovery config {} exceeds {MAX_RECOVERY_CONFIG_BYTES} bytes",
            path.display()
        );
        Self::parse_json(&text).with_context(|| format!("validating recovery config {}", path.display()))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(!self.server.trim().is_empty(), "recovery.json field \"server\" must not be empty");
        Ed25519PublicKey::parse(&self.server_pubkey)
            .map_err(|e| anyhow::anyhow!("invalid recovery.json \"serverPubkey\": {e}"))?;
        check_name("client", &self.client).map_err(|e| anyhow::anyhow!("invalid recovery.json \"client\": {e}"))?;
        Ok(())
    }
}

pub fn read_seed_from_key_file(path: &Path) -> anyhow::Result<Ed25519Seed> {
    let mut file = File::open(path).with_context(|| format!("opening key file {}", path.display()))?;
    // Fixed stack buffer avoids `read_to_end` heap reallocations leaving unzeroized copies.
    let mut buf = Zeroizing::new([0u8; MAX_KEY_FILE_BYTES + 1]);
    let mut len = 0usize;
    while len < buf.len() {
        match file.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).with_context(|| format!("reading key file {}", path.display())),
        }
    }
    ensure!(len <= MAX_KEY_FILE_BYTES, "key file {} exceeds {MAX_KEY_FILE_BYTES} bytes", path.display());
    let text =
        std::str::from_utf8(&buf[..len]).with_context(|| format!("key file {} is not valid UTF-8", path.display()))?;
    Ed25519Seed::parse(text).map_err(|e| anyhow::anyhow!("parsing Ed25519 private key {}: {e}", path.display()))
}

#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CompressionArg {
    Off,
    #[default]
    Fast,
    Wan,
}

impl From<CompressionArg> for Compression {
    fn from(c: CompressionArg) -> Self {
        match c {
            CompressionArg::Off => Compression::Off,
            CompressionArg::Fast => Compression::Fast,
            CompressionArg::Wan => Compression::Wan,
        }
    }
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
    /// Wire compression profile.
    #[arg(long, global = true, value_enum, default_value_t = CompressionArg::Fast)]
    compression: CompressionArg,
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
        /// Destination file path, Windows volume (`E:\`, `\\?\Volume{...}\`), or Linux block device (`/dev/...`).
        #[arg(long, alias = "target")]
        to: String,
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
        let beside = dir.join("recovery.json");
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
        .ok_or_else(|| anyhow::anyhow!("missing --server (or \"server\" in recovery.json)"))?;
    let server_pubkey_s = server_pubkey_s
        .ok_or_else(|| anyhow::anyhow!("missing --server-pubkey (or \"serverPubkey\" in recovery.json)"))?;
    let server_pubkey =
        Ed25519PublicKey::parse(&server_pubkey_s).map_err(|e| anyhow::anyhow!("invalid --server-pubkey: {e}"))?;
    let client = client.ok_or_else(|| anyhow::anyhow!("missing --client (or \"client\" in recovery.json)"))?;
    check_name("client", &client).map_err(|e| anyhow::anyhow!("invalid --client: {e}"))?;
    let seed = resolve_cli_seed(args)?.ok_or_else(|| {
        anyhow::anyhow!("missing credentials: specify --restore-token <token|-> or --key-file <path>")
    })?;
    Ok(ResolvedConn { server, server_pubkey, client, seed, compression: args.compression.into() })
}

fn validate_cli_cmd(cmd: &Cmd) -> anyhow::Result<()> {
    match cmd {
        Cmd::Wizard | Cmd::Disks | Cmd::Sources => Ok(()),
        Cmd::Snapshots { source } => check_name("source", source).map_err(anyhow::Error::msg),
        Cmd::Disk { source, target, yes, .. } => {
            ensure!(
                *yes,
                "refusing destructive disk restore to {target:?} without --yes (or run `strata-restore wizard` interactively)"
            );
            check_name("source", source).map_err(anyhow::Error::msg)
        }
        Cmd::Volume { source, to, partition, yes, .. } => {
            ensure!(
                *yes,
                "refusing destructive volume restore to {to:?} without --yes (or run `strata-restore wizard` interactively)"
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

pub(crate) fn open_volume_target(spec: &str, cancel: Arc<AtomicBool>) -> anyhow::Result<Box<dyn RestoreTarget>> {
    #[cfg(windows)]
    {
        if parse_physical_drive_number(spec).is_some() {
            bail!("refusing {spec:?} for volume restore; use `strata-restore disk` for PhysicalDrive targets");
        }
        if strata_disk::normalize_win_volume_device(spec).is_some() {
            let t = strata_disk::win::WinVolumeRestoreTarget::open(spec, cancel)?;
            return Ok(Box::new(t));
        }
        if spec.trim().starts_with(r"\\.\") || spec.trim().starts_with(r"\\?\") {
            bail!("unrecognized Windows device path {spec:?}");
        }
        Ok(Box::new(FileRestoreTarget::new(spec, cancel)))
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
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)
                .with_context(|| format!("opening target image {}", path.display()))?;
            let existing_len = f.metadata().with_context(|| format!("stat {}", path.display()))?.len();
            let size = if existing_len >= min_bytes {
                existing_len
            } else if existing_len == 0 {
                layout.disk_size_bytes.max(min_bytes)
            } else {
                min_bytes
            };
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

    let mut transport = client.disk_transport(source, &snap.name);
    let layout = transport.get_layout()?;
    print!("{}", format_layout_summary(&layout));

    let opts = DiskRestoreOptions { mode, verify, keep_guids, run_post_restore: false };
    #[cfg(target_os = "linux")]
    let mut linux_raw_disk = false;

    let stats = {
        #[cfg(windows)]
        {
            if let Some(disk_num) = parse_physical_drive_number(target_spec) {
                let win_opts = DiskRestoreOptions {
                    mode,
                    verify,
                    keep_guids,
                    run_post_restore: mode == DiskRestoreMode::Full && !no_bcd,
                };
                let mut backend = strata_disk::win::WinRawDiskBackend::open(disk_num, Arc::clone(&cancel))?;
                DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &win_opts, &cancel)?
            } else {
                let _ = no_bcd;
                if target_spec.trim().starts_with(r"\\.\") || target_spec.trim().starts_with(r"\\?\") {
                    bail!(
                        "unrecognized Windows disk target {target_spec:?} (expected \\\\.\\PhysicalDriveN or a file path)"
                    );
                }
                let mut backend = open_file_disk_backend(Path::new(target_spec), &layout, mode, Arc::clone(&cancel))?;
                DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel)?
            }
        }
        #[cfg(target_os = "linux")]
        {
            let _ = no_bcd;
            let path = Path::new(target_spec);
            if is_linux_block_target(path) {
                linux_raw_disk = true;
                let mut backend = strata_disk::linux::LinuxRawDiskBackend::open(path, Arc::clone(&cancel))?;
                DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel)?
            } else {
                let mut backend = open_file_disk_backend(path, &layout, mode, Arc::clone(&cancel))?;
                DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel)?
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = no_bcd;
            let mut backend = open_file_disk_backend(Path::new(target_spec), &layout, mode, Arc::clone(&cancel))?;
            DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel)?
        }
    };

    print!("{}", format_disk_restore_result(&stats));
    #[cfg(target_os = "linux")]
    if linux_raw_disk && mode == DiskRestoreMode::Full {
        wizard::print_linux_post_restore_hint(&layout, Path::new(target_spec));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_volume_cmd(
    client: &mut DirectClient,
    source: &str,
    snapshot_spec: &str,
    to: &str,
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

    let mut target = open_volume_target(to, Arc::clone(&cancel))?;
    let mut transport = client.block_transport(source, &snap.name, partition);
    let stats = if delta {
        restore_delta(&mut transport, target.as_mut())?
    } else {
        restore_full(&mut transport, target.as_mut())?
    };
    let vstats = if verify {
        Some(verify_target(&mut transport, target.as_mut(), stats.size_bytes, stats.block_size, &cancel)?)
    } else {
        None
    };
    drop(target);

    println!(
        "Restored {} ({} bytes) to {to}: {} blocks written, {} discarded, {} unchanged",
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

    validate_cli_cmd(&cmd)?;
    let recovery_cfg = load_optional_recovery_config(cli.conn.config.as_deref())?;

    if cmd == Cmd::Wizard {
        let (server, server_pubkey, client) = merge_connection_fields(recovery_cfg.as_ref(), &cli.conn);
        let seed = resolve_cli_seed(&mut cli.conn)?;
        return run_wizard(
            WizardDefaults { server, server_pubkey, client, seed, compression: cli.conn.compression.into() },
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
        Cmd::Volume { source, snapshot, to, partition, delta, verify, yes: _ } => run_volume_cmd(
            &mut client,
            &source,
            &snapshot,
            &to,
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
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    if let Err(e) = run() {
        eprintln!("strata-restore: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_json_validates_camel_case_and_rejects_secrets_or_unknown_fields() {
        let pk = Ed25519Seed::generate().public_key().encode();
        let json = format!(r#"{{"server":"backup.lan:7420","serverPubkey":"{pk}","client":"win11"}}"#);
        let cfg = RecoveryConfig::parse_json(&json).unwrap();
        assert_eq!(cfg.server, "backup.lan:7420");
        assert_eq!(cfg.server_pubkey, pk);
        assert_eq!(cfg.client, "win11");

        // Unknown / secret fields must be rejected by `deny_unknown_fields`.
        let with_secret =
            format!(r#"{{"server":"backup.lan:7420","serverPubkey":"{pk}","client":"win11","restoreToken":"abc"}}"#);
        assert!(RecoveryConfig::parse_json(&with_secret).is_err());

        // Bad pubkey and bad client name must fail validation.
        let bad_pk = r#"{"server":"backup.lan:7420","serverPubkey":"not-a-key","client":"win11"}"#;
        assert!(RecoveryConfig::parse_json(bad_pk).is_err());
        let bad_client = format!(r#"{{"server":"backup.lan:7420","serverPubkey":"{pk}","client":"_bad"}}"#);
        assert!(RecoveryConfig::parse_json(&bad_client).is_err());

        // CLI overrides win over recovery.json.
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
        std::fs::write(&big_path, vec![b'a'; MAX_KEY_FILE_BYTES + 1]).unwrap();
        let err = read_seed_from_key_file(&big_path).unwrap_err();
        assert!(format!("{err:#}").contains("exceeds"), "{err:#}");
    }

    #[test]
    fn cli_parses_default_wizard_subcommands_and_global_flags() {
        let default_cli = Cli::try_parse_from(["strata-restore"]).unwrap();
        assert_eq!(default_cli.cmd, None);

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
                to: "/tmp/os.img".into(),
                partition: Some("p3_os".into()),
                delta: false,
                verify: true,
                yes: true,
            })
        );

        // --restore-token and --key-file must be mutually exclusive.
        assert!(
            Cli::try_parse_from(["strata-restore", "--restore-token", "abc", "--key-file", "k", "sources"]).is_err()
        );
    }

    #[test]
    fn windows_drive_and_volume_path_helpers() {
        assert_eq!(parse_physical_drive_number(r"\\.\PhysicalDrive0"), Some(0));
        assert_eq!(parse_physical_drive_number("physicaldrive12"), Some(12));
        assert_eq!(parse_physical_drive_number(r"\\.\PhysicalDrive"), None);
        assert_eq!(parse_physical_drive_number("/tmp/disk.img"), None);

        assert_eq!(strata_disk::normalize_win_volume_device("e:\\"), Some(r"\\.\E:".into()));
        assert_eq!(strata_disk::normalize_win_volume_device(r"\\.\E:"), Some(r"\\.\E:".into()));
        assert_eq!(
            strata_disk::normalize_win_volume_device(r"\\?\Volume{11111111-2222-3333-4444-555555555555}\"),
            Some(r"\\?\Volume{11111111-2222-3333-4444-555555555555}".into())
        );
        assert_eq!(strata_disk::normalize_win_volume_device(r"\\.\PhysicalDrive1"), None);
        assert_eq!(strata_disk::normalize_win_volume_device("/tmp/vol.img"), None);
    }
}
