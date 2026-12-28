use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::bail;
use clap::{Args as ClapArgs, Parser, Subcommand};
use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken};
use strata_proto::names::{check_name, utc_readable};
use strata_proto::session::Compression;
use strata_svc::backup::{ClientAuth, DynPipe, NetSession};
use strata_svc::config::{
    DEFAULT_CONFIG_PATH, DEFAULT_KEY_FILE, MAX_KEY_FILE_BYTES, RestoreTargetSpec, SourceTarget, SvcConfig,
    read_bounded_key_file,
};
use strata_svc::daemon::MemoryPipeEnd;
use strata_svc::ipc::{BackupProgress, ServiceStatusSnapshot, SourceRunState, SourceStatus};
use strata_svc::net_child::run_net_child_owned;
use strata_svc::restore::materialize_browse_vhdx;

const CTL_MEM_CAP: usize = 64 * 1024;
const DATA_MEM_CAP: usize = 1024 * 1024;

#[derive(ClapArgs, Clone, Default)]
struct ConnectArgs {
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    server_pubkey: Option<String>,
    #[arg(long)]
    client: Option<String>,
    #[arg(long)]
    restore_token: Option<String>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    compression: Option<Compression>,
}

#[cfg(windows)]
impl ConnectArgs {
    fn has_direct_override(&self) -> bool {
        self.server.is_some()
            || self.server_pubkey.is_some()
            || self.client.is_some()
            || self.restore_token.is_some()
            || self.key_file.is_some()
    }
}

#[derive(Parser)]
#[command(name = "strata", about = "Strata Windows backup client CLI")]
struct Cli {
    #[arg(long, global = true, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Initializes protected config directory, DPAPI Ed25519 keypair, and config.json.
    Init {
        #[arg(long)]
        server: String,
        #[arg(long)]
        server_pubkey: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = Compression::Fast)]
        compression: Compression,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Generates and prints a fresh raw Ed25519 keypair.
    Keygen,
    /// Prints the Ed25519 public key for a DPAPI or raw private key file.
    Pubkey {
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Validates admission refusals, adds a volume, whole-disk, or file source, and reloads strata-svc.
    Add {
        source: String,
        #[arg(long, conflicts_with_all = ["disk", "file"], required_unless_present_any = ["disk", "file"])]
        volume: Option<String>,
        #[arg(long, conflicts_with_all = ["volume", "file"], required_unless_present_any = ["volume", "file"])]
        disk: Option<String>,
        #[arg(long, conflicts_with_all = ["volume", "disk"], required_unless_present_any = ["volume", "disk"])]
        file: Option<String>,
        #[arg(long)]
        interval: String,
        #[arg(long)]
        stale_after: Option<String>,
        #[arg(long)]
        block_size: Option<u32>,
        #[arg(long = "exclude")]
        exclude: Vec<String>,
    },
    /// Removes a source from config.json and reloads strata-svc.
    Remove { source: String },
    /// Shows service and per-source status reported by the running strata-svc service.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Triggers a backup via strata-svc (or in-process with --standalone).
    Backup {
        source: String,
        #[arg(long)]
        standalone: bool,
    },
    /// Lists backup sources held by the server for this client.
    Sources {
        #[command(flatten)]
        conn: ConnectArgs,
    },
    /// Lists server snapshots for a source.
    Snapshots {
        source: String,
        #[command(flatten)]
        conn: ConnectArgs,
    },
    /// Restores a volume, file, partition, or whole-disk snapshot.
    Restore {
        source: String,
        snapshot: String,
        #[arg(long, alias = "target")]
        to: Option<String>,
        #[arg(long)]
        partition: Option<String>,
        #[arg(long)]
        delta: bool,
        #[arg(long)]
        verify: bool,
        #[arg(long)]
        keep_guids: bool,
        #[arg(long)]
        no_bcd: bool,
        #[arg(long)]
        replace: bool,
        #[arg(long)]
        yes: bool,
        #[command(flatten)]
        conn: ConnectArgs,
    },
    /// Materializes a block or disk snapshot as a dynamic VHDX and mounts it read-only for file browsing.
    Browse {
        source: String,
        snapshot: Option<String>,
        #[arg(long)]
        partition: Option<String>,
        #[arg(long, value_parser = parse_sector_size)]
        sector_size: Option<u32>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        mount_dir: Option<PathBuf>,
        #[arg(long)]
        keep: bool,
        #[arg(long)]
        no_mount: bool,
        #[arg(long)]
        delta: bool,
        #[arg(long)]
        verify: bool,
        #[command(flatten)]
        conn: ConnectArgs,
    },
    /// Exports a WinRE recovery bundle (strata-restore.exe, non-secret recovery.json, and drivers).
    ExportRecovery {
        #[arg(long)]
        to: PathBuf,
        #[arg(long)]
        no_drivers: bool,
    },
    /// Reloads config.json in the running strata-svc service.
    Reload,
    /// Manages or runs the Windows MesaStrata service.
    Service {
        #[command(subcommand)]
        action: ServiceCmd,
    },
    /// Inspects the strata-drv kernel CBT driver and tracked volume states.
    Driver {
        #[command(subcommand)]
        action: DriverCmd,
    },
    /// Manages the optional Model 1B raw GPT partition for cross-reboot CBT persistence.
    CbtStore {
        #[command(subcommand)]
        action: CbtStoreCmd,
    },
}

#[derive(Subcommand)]
enum ServiceCmd {
    Install,
    Uninstall,
    Run,
}

#[derive(Subcommand)]
enum DriverCmd {
    /// Displays strata-drv driver status and per-volume CBT tracking state.
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CbtStoreCmd {
    /// Displays Model 1B CBT store configuration, binding, and boot-load status.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Verifies, initializes, and binds a raw 16-64 MiB Strata CBT Store GPT partition.
    Bind {
        #[arg(long)]
        partition_guid: String,
    },
    /// Invalidates slots, unbinds the CBT store, and reverts to Model 1A.
    Clear,
    /// Invalidates both A/B slots on disk (escape hatch after offline dual-boot or WinRE edits).
    Invalidate,
}

#[derive(Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct CbtStoreStatus {
    driver_available: bool,
    configured: bool,
    bound: bool,
    loaded_on_boot: bool,
    partition_guid: Option<String>,
    slot_seq: u64,
    persisted_volumes: u32,
    last_status_code: u32,
    last_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn load_seed_file(path: &Path) -> anyhow::Result<Ed25519Seed> {
    let raw = read_bounded_key_file(path, MAX_KEY_FILE_BYTES)?;
    if let Ok(text) = std::str::from_utf8(&raw)
        && text.trim_start().starts_with("ed25519-priv:")
    {
        return Ed25519Seed::parse(text).map_err(anyhow::Error::msg);
    }
    #[cfg(windows)]
    {
        use anyhow::Context as _;
        strata_svc::win::dpapi::unprotect_seed(&raw).with_context(|| format!("unprotecting {}", path.display()))
    }
    #[cfg(not(windows))]
    {
        bail!("{} is not a raw ed25519-priv key (DPAPI unprotect requires Windows)", path.display())
    }
}

fn load_config_key_file(path: &Path) -> anyhow::Result<Ed25519Seed> {
    #[cfg(windows)]
    {
        strata_svc::win::dpapi::load_key_file(path)
    }
    #[cfg(not(windows))]
    {
        load_seed_file(path)
    }
}

fn is_not_found_err(err: &anyhow::Error) -> bool {
    err.chain().find_map(|c| c.downcast_ref::<io::Error>()).is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn format_progress_detail(p: &BackupProgress) -> String {
    let phase = p.phase.as_str();
    let pct = if p.bytes_total > 0 {
        let clamped = p.bytes_done.min(p.bytes_total);
        Some(((u128::from(clamped) * 100) / u128::from(p.bytes_total)) as u64)
    } else {
        None
    };
    match (pct, p.active_partition.as_deref()) {
        (Some(pct), Some(part)) => format!("{phase} {pct}% ({part})"),
        (Some(pct), None) => format!("{phase} {pct}%"),
        (None, Some(part)) => format!("{phase} ({part})"),
        (None, None) => phase.to_string(),
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn format_status_table(rows: &[SourceStatus]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<16} {:<16} {:<8} {:<7} {:<20} {:<20} {:<30} DETAIL",
        "SOURCE", "TARGET", "STATE", "MODE", "LAST RUN", "NEXT RUN", "LAST SNAPSHOT"
    );
    for st in rows {
        let state = match st.state {
            SourceRunState::Idle => "idle",
            SourceRunState::Running => "running",
            SourceRunState::Error => "error",
        };
        let mode = st.mode.as_deref().unwrap_or("-");
        let last_run = st.last_run_unix.map(utc_readable).unwrap_or_else(|| "-".into());
        let next_run = st.next_run_unix.map(utc_readable).unwrap_or_else(|| "-".into());
        let snap = st.last_snapshot.as_deref().unwrap_or("-");
        let detail = if st.state == SourceRunState::Running
            && let Some(prog) = &st.progress
        {
            format_progress_detail(prog)
        } else {
            st.last_error.clone().unwrap_or_default()
        };
        let _ = writeln!(
            out,
            "{:<16} {:<16} {:<8} {:<7} {:<20} {:<20} {:<30} {detail}",
            st.name, st.volume, state, mode, last_run, next_run, snap
        );
    }
    out
}

#[cfg_attr(not(windows), allow(dead_code))]
fn format_service_status(snap: &ServiceStatusSnapshot) -> String {
    let mut out = String::new();
    let svc = &snap.service;
    if svc.configured {
        let _ = writeln!(
            out,
            "service: active (client={}, server={})",
            svc.client_name.as_deref().unwrap_or("-"),
            svc.server.as_deref().unwrap_or("-"),
        );
    } else {
        let _ = writeln!(out, "service: standby (awaiting {})", svc.config_path);
    }
    if svc.driver_available {
        let _ = writeln!(
            out,
            "driver:  available (tracking={}, degraded={})",
            svc.driver_tracking_volumes, svc.driver_degraded_volumes
        );
    } else {
        let _ = writeln!(out, "driver:  unavailable");
    }
    if svc.configured || !snap.sources.is_empty() {
        out.push('\n');
        out.push_str(&format_status_table(&snap.sources));
    }
    out
}

struct ResolvedConn {
    server: String,
    server_pubkey: Ed25519PublicKey,
    client: String,
    compression: Compression,
    auth: ClientAuth,
}

fn resolve_direct_conn(config_path: &Path, conn: &ConnectArgs) -> anyhow::Result<ResolvedConn> {
    if conn.restore_token.is_some() && conn.key_file.is_some() {
        bail!("specify either --restore-token or --key-file, not both");
    }
    let (cfg, cfg_err) = match SvcConfig::load_protected(config_path) {
        Ok(c) => (Some(c), None),
        Err(e) => (None, (!is_not_found_err(&e)).then_some(e)),
    };
    let missing = |flag: &str| -> anyhow::Error {
        match &cfg_err {
            Some(e) => anyhow::anyhow!("missing {flag} and failed to load {}: {e:#}", config_path.display()),
            None => anyhow::anyhow!("missing {flag} (and {} not found)", config_path.display()),
        }
    };

    let server =
        conn.server.clone().or_else(|| cfg.as_ref().map(|c| c.server.clone())).ok_or_else(|| missing("--server"))?;
    let spk_str = conn
        .server_pubkey
        .clone()
        .or_else(|| cfg.as_ref().map(|c| c.server_pubkey.clone()))
        .ok_or_else(|| missing("--server-pubkey"))?;
    let server_pubkey = Ed25519PublicKey::parse(&spk_str).map_err(|e| anyhow::anyhow!("bad --server-pubkey: {e}"))?;
    let client =
        conn.client.clone().or_else(|| cfg.as_ref().map(|c| c.name.clone())).ok_or_else(|| missing("--client"))?;
    check_name("client", &client).map_err(anyhow::Error::msg)?;
    let compression = conn.compression.or_else(|| cfg.as_ref().map(|c| c.compression)).unwrap_or_default();

    let auth = if let Some(tok) = &conn.restore_token {
        ClientAuth::RestoreToken(RestoreToken::parse_cli_arg(tok).map_err(anyhow::Error::msg)?)
    } else if let Some(key_path) = &conn.key_file {
        ClientAuth::Seed(load_seed_file(key_path)?)
    } else {
        let key_path =
            cfg.as_ref().map(|c| c.key_file.as_path()).ok_or_else(|| missing("--key-file / --restore-token"))?;
        ClientAuth::Seed(load_config_key_file(key_path)?)
    };

    Ok(ResolvedConn { server, server_pubkey, client, compression, auth })
}

fn with_direct_session<T>(
    conn: &ResolvedConn,
    cancel: Arc<AtomicBool>,
    f: impl FnOnce(&mut NetSession<DynPipe<'_>, DynPipe<'_>>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    #[cfg(windows)]
    if strata_svc::win::is_local_system() {
        return strata_svc::win::appcontainer::with_net_session(
            &conn.server,
            conn.server_pubkey,
            &conn.client,
            conn.compression,
            &conn.auth,
            cancel,
            f,
        );
    }

    // Interactive Administrator / standalone recovery does not hold `SE_ASSIGNPRIMARYTOKEN_NAME`
    // for `LocalService` AppContainer spawning; run the identical `net_child` loop over a bounded
    // in-process pipe pair so private keys/tokens still never enter `net_child`.
    let (p_ctl, c_ctl) = MemoryPipeEnd::pair(CTL_MEM_CAP);
    let (p_data, c_data) = MemoryPipeEnd::pair(DATA_MEM_CAP);
    let mut p_ctl = p_ctl.with_cancel(Arc::clone(&cancel));
    let mut p_data = p_data.with_cancel(Arc::clone(&cancel));
    let data_cancel = Arc::new(AtomicBool::new(false));
    let c_data = c_data.with_cancel(Arc::clone(&data_cancel));
    let worker = std::thread::spawn(move || run_net_child_owned(c_ctl, c_data, Some(data_cancel)));

    let res = (|| {
        let mut session = NetSession::connect(
            DynPipe(&mut p_ctl),
            DynPipe(&mut p_data),
            &conn.server,
            conn.server_pubkey,
            &conn.client,
            conn.compression,
            &conn.auth,
        )?;
        session.set_cancel(Arc::clone(&cancel));
        f(&mut session)
    })();
    drop(p_ctl);
    drop(p_data);
    // Do not block Ctrl-C teardown on a worker thread stuck in a synchronous TCP syscall.
    if !cancel.load(Ordering::Acquire) {
        match worker.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => log::warn!("in-process network worker exited with error: {e:#}"),
            Err(_) => log::warn!("in-process network worker panicked"),
        }
    }
    res
}

fn parse_sector_size(raw: &str) -> Result<u32, String> {
    match raw.trim().parse::<u32>() {
        Ok(512) => Ok(512),
        Ok(4096) => Ok(4096),
        _ => Err(format!("expected 512 or 4096 (got {raw:?})")),
    }
}

#[cfg(windows)]
enum TempFileTarget {
    Pinned(strata_svc::win::VerifiedDir, String),
    Path(PathBuf),
}

#[cfg(not(windows))]
type TempFileTarget = PathBuf;

struct TempFileGuard(Option<TempFileTarget>);

impl TempFileGuard {
    fn new(path: Option<PathBuf>) -> Self {
        let Some(path) = path else {
            return Self(None);
        };
        #[cfg(windows)]
        let target = match strata_svc::win::open_verified_parent_and_leaf(&path, false) {
            Ok((parent, leaf)) => TempFileTarget::Pinned(parent, leaf),
            Err(_) => TempFileTarget::Path(path),
        };
        #[cfg(not(windows))]
        let target = path;
        Self(Some(target))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(target) = self.0.take() {
            #[cfg(windows)]
            match target {
                TempFileTarget::Pinned(parent, leaf) => {
                    let _ = strata_svc::win::vhdx_mount::delete_file_in_dir_with_retry(&parent, &leaf);
                }
                TempFileTarget::Path(path) => {
                    let _ = strata_svc::win::vhdx_mount::remove_file_with_retry(&path);
                }
            }
            #[cfg(not(windows))]
            let _ = std::fs::remove_file(target);
        }
    }
}

#[cfg(windows)]
fn wait_for_enter_or_cancel(cancel: &AtomicBool) {
    let enter_pressed = Arc::new(AtomicBool::new(false));
    let enter_bg = Arc::clone(&enter_pressed);
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
        enter_bg.store(true, Ordering::Release);
    });
    while !cancel.load(Ordering::Acquire) && !enter_pressed.load(Ordering::Acquire) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_browse(
    config_path: &Path,
    source: String,
    snapshot: Option<String>,
    partition: Option<String>,
    sector_size: Option<u32>,
    out: Option<PathBuf>,
    mount_dir: Option<PathBuf>,
    keep: bool,
    no_mount: bool,
    delta: bool,
    verify: bool,
    conn: &ConnectArgs,
) -> anyhow::Result<()> {
    check_name("source", &source).map_err(anyhow::Error::msg)?;
    if let Some(part) = &partition {
        check_name("partition", part).map_err(anyhow::Error::msg)?;
    }
    if no_mount && out.is_none() {
        bail!("--no-mount requires --out <path.vhdx>");
    }
    if no_mount && mount_dir.is_some() {
        bail!("--mount-dir cannot be used with --no-mount");
    }
    if delta && out.is_none() {
        bail!("--delta requires --out <path.vhdx> specifying the VHDX path to refresh");
    }
    #[cfg(not(windows))]
    {
        let _ = (&mount_dir, keep);
        if !no_mount {
            bail!("mounting VHDX requires Windows (pass --no-mount --out <path.vhdx> on non-Windows platforms)");
        }
    }

    #[cfg(windows)]
    if !no_mount && let Some(p) = &out {
        if !p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("vhdx")) {
            bail!("--out path {} must end with .vhdx for Windows virtual disk attachment", p.display());
        }
        strata_svc::win::vhdx_mount::validate_vhdx_mount_target_parent(p)?;
    }

    #[cfg(windows)]
    let validated_mount_dir = mount_dir.as_deref().map(strata_svc::win::vhdx_mount::validate_mount_dir).transpose()?;

    let (vhdx_path, keep_file, is_temp) = match out {
        Some(p) => (p, true, false),
        None => {
            let mut rnd = [0u8; 8];
            getrandom::fill(&mut rnd).map_err(|e| anyhow::anyhow!("CSPRNG failure creating temp VHDX name: {e}"))?;
            let file_name = strata_svc::recovery::format_browse_auto_vhdx_name(
                keep,
                std::process::id(),
                &source,
                &hex::encode(rnd),
            );
            #[cfg(windows)]
            let temp_dir = {
                use anyhow::Context as _;
                let dir = strata_svc::config::default_data_dir().join("browse-tmp");
                strata_svc::win::dpapi::ensure_protected_dir(&dir)
                    .with_context(|| format!("preparing protected temporary VHDX directory {}", dir.display()))?;
                strata_svc::recovery::sweep_stale_browse_tmp(None);
                dir
            };
            #[cfg(not(windows))]
            let temp_dir = std::env::temp_dir();
            (temp_dir.join(file_name), keep, true)
        }
    };
    let existed_before = vhdx_path.exists();

    let resolved = resolve_direct_conn(config_path, conn)?;
    // Install `ConsoleCtrlGuard` BEFORE `temp_guard` and `AttachedVhdx` so it drops LAST; on
    // `CTRL_CLOSE_EVENT` Windows waits until `ConsoleCtrlGuard::drop` runs after unmount & delete.
    let cancel = Arc::new(AtomicBool::new(false));
    #[cfg(windows)]
    let _ctrl = strata_svc::win::ConsoleCtrlGuard::install(Arc::clone(&cancel));
    let mut temp_guard = TempFileGuard::new((is_temp || !existed_before).then(|| vhdx_path.clone()));

    let res = with_direct_session(&resolved, Arc::clone(&cancel), |session| {
        materialize_browse_vhdx(
            session,
            &source,
            snapshot.as_deref(),
            partition.as_deref(),
            sector_size,
            &vhdx_path,
            delta,
            verify,
            &cancel,
        )
    })?;

    let part_label = match &res.partition {
        Some(p) => format!("{source}/{p}"),
        None => source.clone(),
    };
    let verified = if res.verified { ", verified=ok" } else { "" };
    println!(
        "Materialized {part_label}@{} -> {} (virtual_size={} B, written={}, discarded={}, unchanged={}{verified})",
        res.snapshot,
        res.vhdx_path.display(),
        res.virtual_disk_size,
        res.restore_stats.blocks_written,
        res.restore_stats.blocks_discarded,
        res.restore_stats.blocks_unchanged,
    );

    if !is_temp {
        temp_guard.disarm();
    }

    if no_mount {
        temp_guard.disarm();
        return Ok(());
    }

    #[cfg(windows)]
    {
        let attached = strata_svc::win::vhdx_mount::AttachedVhdx::attach(
            res.vhdx_path.clone(),
            validated_mount_dir,
            keep_file,
            res.expected_volumes,
            &cancel,
        )?;
        // Ownership of temporary-file deletion transfers to `AttachedVhdx::drop` once attached.
        temp_guard.disarm();

        println!("Attached read-only VHDX: {}", attached.physical_path());
        if let Some(dir) = attached.mount_dir() {
            let mounted_guid = attached.mounted_volume_guid().unwrap_or("-");
            if let Some(sel) = attached.volumes().iter().find(|v| v.volume_guid == mounted_guid) {
                let fs = sel.filesystem.as_deref().unwrap_or("RAW");
                println!(
                    "Mounted volume {} (fs={fs}, size={} B) at {}",
                    sel.volume_guid,
                    sel.extent_length,
                    dir.display()
                );
            } else {
                println!("Mounted volume {mounted_guid} at {}", dir.display());
            }
            let others: Vec<_> = attached.volumes().iter().filter(|v| v.volume_guid != mounted_guid).collect();
            if !others.is_empty() {
                println!("Other volumes on this virtual disk (use --partition <name> to browse a specific partition):");
                for v in others {
                    let fs = v.filesystem.as_deref().unwrap_or("RAW");
                    println!("  volume: {} (fs={fs}, size={} B)", v.volume_guid, v.extent_length);
                }
            }
        } else if attached.volumes().is_empty() {
            println!("No mounted volumes detected yet on {} (check Disk Management).", attached.physical_path());
        } else {
            for v in attached.volumes() {
                let fs = v.filesystem.as_deref().unwrap_or("RAW");
                let mounts = if v.mount_points.is_empty() { v.volume_guid.clone() } else { v.mount_points.join(", ") };
                println!("  volume: {mounts} (fs={fs}, size={} B, guid={})", v.extent_length, v.volume_guid);
            }
        }
        println!("Press Enter or Ctrl+C to detach...");

        wait_for_enter_or_cancel(&cancel);
        let kept_path = if keep_file { Some(attached.vhdx_path().to_path_buf()) } else { None };
        attached.detach()?;
        if let Some(p) = kept_path {
            println!("Detached read-only VHDX (kept {}).", p.display());
        } else {
            println!("Detached read-only VHDX and removed temporary image.");
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = (keep_file, temp_guard);
        unreachable!("non-Windows --no-mount check rejected mount above")
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn resolve_restore_target_arg(
    config_path: &Path,
    source: &str,
    to: Option<String>,
    replace: bool,
) -> anyhow::Result<String> {
    if let Some(target) = to {
        return Ok(target);
    }
    if !replace {
        bail!("missing --to <target> (can only be omitted with --replace for a configured file source)");
    }
    let cfg = SvcConfig::load_protected(config_path)
        .map_err(|e| anyhow::anyhow!("--to omitted with --replace; failed to load {}: {e:#}", config_path.display()))?;
    let src = cfg.source(source)?;
    match src.target()? {
        SourceTarget::File(path) => Ok(path.to_string()),
        SourceTarget::Volume(_) | SourceTarget::Disk(_) => {
            bail!("--to <target> is required for non-file source {source:?} even with --replace")
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
fn validate_restore_guards(
    raw_to: &str,
    target_spec: &RestoreTargetSpec,
    partition: Option<&str>,
    keep_guids: bool,
    no_bcd: bool,
    replace: bool,
    yes: bool,
    has_restore_token: bool,
) -> anyhow::Result<()> {
    if matches!(target_spec, RestoreTargetSpec::Volume(_) | RestoreTargetSpec::Disk(_)) && !yes {
        bail!("restoring to raw device {raw_to:?} overwrites all data on the target; pass --yes to confirm");
    }
    if let RestoreTargetSpec::File(path) = target_spec
        && path.symlink_metadata().is_ok()
        && !yes
    {
        bail!("restoring to existing file {raw_to:?} overwrites it in place; pass --yes to confirm");
    }
    if replace && !yes {
        bail!("--replace rebases server backup history; pass --yes to confirm");
    }
    if replace && has_restore_token {
        bail!("--replace requires a ReadWrite key and cannot be used with --restore-token (Role::RestoreOnly)");
    }
    if replace && partition.is_some() {
        bail!("--replace cannot be used with --partition; restore the whole disk to rebase a Disk source");
    }
    if partition.is_some() && matches!(target_spec, RestoreTargetSpec::Disk(_)) {
        bail!("--partition extracts a single partition into a volume or file, not a raw physical disk");
    }
    if (keep_guids || no_bcd) && !matches!(target_spec, RestoreTargetSpec::Disk(_)) {
        bail!("--keep-guids and --no-bcd only apply to whole-disk restores to \\\\.\\PhysicalDrive<N>");
    }
    Ok(())
}

#[cfg(windows)]
mod win_cli {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use anyhow::{Context, bail};
    use strata_blockio::resync::DEFAULT_CHECKPOINT_BYTES;
    use strata_disk::DiskLayout;
    use strata_disk::layout::{format_guid, parse_guid};
    use strata_disk::plan::DiskRestoreEngine;
    use strata_disk::win::disk_target::WinRawDiskBackend;
    use strata_disk::win::probe::{enumerate_volumes_on_disk, probe_disk_layout};
    use strata_proto::crypto::Ed25519Seed;
    use strata_proto::msg::{SnapshotInfo, SourceKind, format_snapshots_table, format_sources_table, select_snapshot};
    use strata_proto::names::{check_name, unix_now};
    use strata_proto::session::Compression;
    use strata_svc::backup::{
        ClientAuth, DynPipe, NetSession, backup_disk_source_with, backup_file_source_with, backup_volume_source_with,
        resolve_disk_selector,
    };
    use strata_svc::cbt_hub::VolumeCbtHub;
    use strata_svc::cbt_ioctl::{
        STRATA_DRV_FLAG_STORE_BOUND, STRATA_DRV_FLAG_STORE_CONFIGURED, STRATA_DRV_FLAG_STORE_LOADED_BOOT,
        driver_state_str, format_boot_id, format_driver_flags,
    };
    use strata_svc::config::{
        RestoreTargetSpec, SourceConfig, SourceTarget, SvcConfig, canonical_file_key, normalize_disk_selector,
        normalize_volume, parse_restore_target,
    };
    use strata_svc::daemon::{PersistedScheduleState, ReconcileOutcome, SourceConfigStamp, SuccessRecord};
    use strata_svc::ipc::{ADMIN_PIPE_NAME, DriverStatusSnapshot};
    use strata_svc::recovery::export_recovery_bundle;
    use strata_svc::restore::{
        DiskRestoreMode, DiskRestoreOptions, FileRestoreTarget, RestoreTarget, SessionDiskRestoreTransport,
        VolumeRestoreTarget, ensure_replace_allowed, run_block_restore, run_partition_restore,
    };
    use strata_svc::win::cbt::{
        KernelCbtClient, bind_cbt_store, clear_cbt_store, invalidate_cbt_store, query_cbt_store_info,
        query_driver_status_report,
    };
    use strata_svc::win::{
        ComGuard, ConsoleCtrlGuard, dpapi, enable_privileges, eventlog, file as win_file, flatten_err, pipe, refusals,
        resolve_svc_exe_path, scm,
    };

    use super::{
        CbtStoreCmd, CbtStoreStatus, ConnectArgs, DriverCmd, ResolvedConn, ServiceCmd, format_service_status,
        resolve_direct_conn, resolve_restore_target_arg, validate_restore_guards, with_direct_session,
    };

    fn notify_service_reload() -> anyhow::Result<bool> {
        match pipe::request_reload() {
            Ok(()) => {
                eprintln!("Reloaded running strata-svc configuration.");
                Ok(true)
            }
            Err(e) if pipe::is_pipe_not_found(&e) => {
                eprintln!("strata-svc is not running; updated config will apply on next start.");
                Ok(false)
            }
            Err(e) => Err(e).context("notifying strata-svc to reload config"),
        }
    }

    fn print_backup_done(
        source: &str,
        snapshot: &str,
        mode: &str,
        blocks_sent: u64,
        blocks_discarded: u64,
        bytes_sent: u64,
    ) {
        println!(
            "{source}: committed {snapshot} (mode={mode}, blocks_sent={blocks_sent}, blocks_discarded={blocks_discarded}, bytes_sent={bytes_sent})"
        );
    }

    fn update_standalone_schedule_state(
        state_dir: &Path,
        what: &str,
        mutate: impl FnOnce(&mut PersistedScheduleState) -> bool,
    ) {
        // Never overwrite `schedule.json` with a default state when load fails so a transient
        // read/parse error cannot wipe other sources' persisted history or CBT cursors.
        let mut latest = match PersistedScheduleState::load_protected(state_dir) {
            Ok(st) => st,
            Err(e) => {
                log::warn!("skipping {what} persistence because {} could not be read: {e:#}", state_dir.display());
                return;
            }
        };
        if mutate(&mut latest)
            && let Err(e) = latest.save_atomic(state_dir)
        {
            log::warn!("failed to persist {what}: {e:#}");
        }
    }

    fn query_via_pipe_or_direct<T>(
        config_path: &Path,
        conn: &ConnectArgs,
        via_pipe: impl FnOnce() -> anyhow::Result<T>,
        via_direct: impl FnOnce(&mut NetSession<DynPipe<'_>, DynPipe<'_>>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        if conn.has_direct_override() {
            let resolved = resolve_direct_conn(config_path, conn)?;
            let cancel = Arc::new(AtomicBool::new(false));
            let _ctrl = ConsoleCtrlGuard::install(Arc::clone(&cancel));
            with_direct_session(&resolved, cancel, via_direct)
        } else {
            via_pipe()
        }
    }

    enum CliRestoreTarget {
        Volume(VolumeRestoreTarget),
        File(FileRestoreTarget),
    }

    impl CliRestoreTarget {
        fn open(target_spec: &RestoreTargetSpec, cancel: &Arc<AtomicBool>) -> anyhow::Result<Self> {
            match target_spec {
                RestoreTargetSpec::Volume(vol) => {
                    let _ = enable_privileges();
                    Ok(Self::Volume(VolumeRestoreTarget::open(vol)?.with_cancel(Arc::clone(cancel))))
                }
                RestoreTargetSpec::File(path) => {
                    Ok(Self::File(FileRestoreTarget::new(path.clone(), Arc::clone(cancel))))
                }
                RestoreTargetSpec::Disk(_) => unreachable!(),
            }
        }

        fn finish_cbt_baseline(&mut self) {
            if let Self::Volume(t) = self {
                t.finish_cbt_baseline();
            }
        }
    }

    impl RestoreTarget for CliRestoreTarget {
        fn prepare(&mut self, size_bytes: u64, delta: bool) -> strata_blockio::Result<()> {
            match self {
                Self::Volume(t) => t.prepare(size_bytes, delta),
                Self::File(t) => t.prepare(size_bytes, delta),
            }
        }

        fn read_padded(&mut self, offset: u64, buf: &mut [u8]) -> strata_blockio::Result<()> {
            match self {
                Self::Volume(t) => t.read_padded(offset, buf),
                Self::File(t) => t.read_padded(offset, buf),
            }
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> strata_blockio::Result<()> {
            match self {
                Self::Volume(t) => t.write_at(offset, data),
                Self::File(t) => t.write_at(offset, data),
            }
        }

        fn zero_range(&mut self, offset: u64, len: u64) -> strata_blockio::Result<()> {
            match self {
                Self::Volume(t) => t.zero_range(offset, len),
                Self::File(t) => t.zero_range(offset, len),
            }
        }

        fn finish(&mut self, size_bytes: u64) -> strata_blockio::Result<()> {
            match self {
                Self::Volume(t) => t.finish(size_bytes),
                Self::File(t) => t.finish(size_bytes),
            }
        }
    }

    pub fn cmd_init(
        config_path: &Path,
        server: String,
        server_pubkey: String,
        name: String,
        compression: Compression,
        key_file: Option<PathBuf>,
        state_dir: Option<PathBuf>,
    ) -> anyhow::Result<()> {
        let abs_config = std::path::absolute(config_path)
            .with_context(|| format!("resolving absolute path for {}", config_path.display()))?;
        let config_dir = abs_config
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("config path must include a parent directory")?;
        let key_file = match key_file {
            Some(p) => std::path::absolute(&p).with_context(|| format!("resolving {}", p.display()))?,
            None => config_dir.join("client.key.dpapi"),
        };
        let state_dir = match state_dir {
            Some(p) => std::path::absolute(&p).with_context(|| format!("resolving {}", p.display()))?,
            None => config_dir.join("state"),
        };

        let cfg = SvcConfig { server, server_pubkey, name, key_file, state_dir, compression, sources: BTreeMap::new() };
        cfg.validate()?;

        let key_parent = cfg
            .key_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("key file path must include a parent directory")?;
        dpapi::ensure_protected_dir(config_dir)?;
        dpapi::ensure_protected_dir(&cfg.state_dir)?;
        dpapi::ensure_protected_dir(key_parent)?;

        let seed = match dpapi::load_key_file_optional(&cfg.key_file).context(
            "loading existing DPAPI key file (strata-svc requires machine-DPAPI keys, not plaintext ed25519-priv files)",
        )? {
            Some(existing) => existing,
            None => {
                let fresh = Ed25519Seed::generate();
                dpapi::save_key_file(&cfg.key_file, &fresh)?;
                fresh
            }
        };
        cfg.save_atomic(&abs_config)?;

        eprintln!("Initialized {} (key: {})", abs_config.display(), cfg.key_file.display());
        notify_service_reload()?;
        println!("{}", seed.public_key().encode());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cmd_add(
        config_path: &Path,
        source: String,
        volume: Option<String>,
        disk: Option<String>,
        file: Option<String>,
        interval: String,
        stale_after: Option<String>,
        block_size: Option<u32>,
        exclude: Vec<String>,
    ) -> anyhow::Result<()> {
        let mut cfg = SvcConfig::load_protected(config_path)?;
        if cfg.sources.contains_key(&source) {
            bail!("source {source:?} already exists in {}", config_path.display());
        }

        let _ = enable_privileges();
        let _com = ComGuard::init()?;

        match (volume, disk, file) {
            (Some(vol), None, None) => {
                let norm_vol = normalize_volume(&vol)?;
                let existing_vols: Vec<(String, String)> = cfg
                    .sources
                    .iter()
                    .filter_map(|(k, v)| v.volume.as_ref().map(|vol| (k.clone(), vol.clone())))
                    .collect();
                cfg.sources.insert(
                    source.clone(),
                    SourceConfig {
                        volume: Some(norm_vol.clone()),
                        disk: None,
                        file: None,
                        interval,
                        stale_after,
                        exclude_globs: exclude,
                        block_size,
                    },
                );
                cfg.validate()?;

                let check = refusals::check_volume(&norm_vol)
                    .with_context(|| format!("volume {norm_vol:?} refused during setup for source {source:?}"))?;
                // Deduplicate by canonical volume GUID so `D:\` and `\\?\Volume{uuid}\` cannot configure
                // the same underlying volume twice.
                for (existing_name, existing_vol) in &existing_vols {
                    let existing_guid = refusals::resolve_volume_guid(existing_vol)
                        .ok()
                        .or_else(|| normalize_volume(existing_vol).ok());
                    if existing_guid.as_deref() == Some(check.volume_guid.as_str()) {
                        bail!(
                            "volume {norm_vol:?} ({}) is already configured under source {existing_name:?}",
                            check.volume_guid
                        );
                    }
                }
                if check.is_dynamic {
                    eprintln!("Note: {norm_vol} resides on a Windows Dynamic Disk (supported as a Volume source).");
                }
                cfg.save_atomic(config_path)?;
                eprintln!("Added volume source {source:?} ({norm_vol}).");
            }
            (None, Some(disk_sel), None) => {
                let norm_disk = normalize_disk_selector(&disk_sel)?;
                let existing_disks: Vec<(String, String)> =
                    cfg.sources.iter().filter_map(|(k, v)| v.disk.as_ref().map(|d| (k.clone(), d.clone()))).collect();
                cfg.sources.insert(
                    source.clone(),
                    SourceConfig {
                        volume: None,
                        disk: Some(norm_disk.clone()),
                        file: None,
                        interval,
                        stale_after,
                        exclude_globs: exclude,
                        block_size,
                    },
                );
                cfg.validate()?;

                let (disk_num, is_system_disk) = resolve_disk_selector(&norm_disk)
                    .with_context(|| format!("resolving disk selector {norm_disk:?} for source {source:?}"))?;
                let probed = probe_disk_layout(disk_num, is_system_disk)
                    .with_context(|| format!("probing PhysicalDrive{disk_num} for source {source:?}"))?;
                refusals::check_disk(disk_num, is_system_disk, &probed)
                    .with_context(|| format!("disk {norm_disk:?} refused during setup for source {source:?}"))?;
                if !probed.layout.partitions.iter().any(|p| p.role.has_backup_data()) {
                    bail!(
                        "PhysicalDrive{disk_num} ({norm_disk}) has no backupable data partitions (e.g., contains only a Strata CBT store partition)"
                    );
                }
                for (existing_name, existing_sel) in &existing_disks {
                    if resolve_disk_selector(existing_sel).ok().map(|(n, _)| n) == Some(disk_num) {
                        bail!(
                            "PhysicalDrive{disk_num} ({norm_disk}) is already configured under source {existing_name:?}"
                        );
                    }
                }
                if probed.info.is_dynamic {
                    eprintln!(
                        "Note: PhysicalDrive{disk_num} is a Dynamic System Disk; backups synthesize a clean GPT layout."
                    );
                }
                cfg.save_atomic(config_path)?;
                eprintln!(
                    "Added disk source {source:?} (disk:{norm_disk} -> PhysicalDrive{disk_num}, {} partitions).",
                    probed.layout.partitions.len()
                );
            }
            (None, None, Some(raw_file)) => {
                if !exclude.is_empty() {
                    bail!("--exclude is not supported for --file sources");
                }
                let existing_files: Vec<(String, String)> =
                    cfg.sources.iter().filter_map(|(k, v)| v.file.as_ref().map(|f| (k.clone(), f.clone()))).collect();
                let resolved = win_file::resolve_file_hosting_volume(Path::new(&raw_file))
                    .with_context(|| format!("file {raw_file:?} refused during setup for source {source:?}"))?;
                // Deduplicate against configured file sources by canonical `(volume_guid, rel_path)`
                // across drive letters, junctions, and NTFS directory mount points while allowing
                // co-location with Volume/Disk sources on the same hosting volume via `VolumeCbtHub`.
                for (existing_name, existing_file) in &existing_files {
                    let existing_key = win_file::resolve_file_location(Path::new(existing_file))
                        .ok()
                        .map(|r| r.canonical_dedup_key)
                        .or_else(|| canonical_file_key(existing_file).ok());
                    if existing_key.as_deref() == Some(resolved.canonical_dedup_key.as_str()) {
                        bail!(
                            "file {:?} ({}) is already configured under source {existing_name:?}",
                            resolved.stored_path,
                            resolved.canonical_dedup_key
                        );
                    }
                }
                cfg.sources.insert(
                    source.clone(),
                    SourceConfig {
                        volume: None,
                        disk: None,
                        file: Some(resolved.stored_path.clone()),
                        interval,
                        stale_after,
                        exclude_globs: exclude,
                        block_size,
                    },
                );
                cfg.validate()?;
                if resolved.is_dynamic {
                    eprintln!("Note: {} resides on a Windows Dynamic Disk volume (supported).", resolved.stored_path);
                }
                cfg.save_atomic(config_path)?;
                eprintln!("Added file source {source:?} ({} on {}).", resolved.stored_path, resolved.hosting_vol_guid);
            }
            _ => bail!("specify exactly one of --volume, --disk, or --file"),
        }

        notify_service_reload()?;
        Ok(())
    }

    pub fn cmd_remove(config_path: &Path, source: String) -> anyhow::Result<()> {
        let mut cfg = SvcConfig::load_protected(config_path)?;
        if cfg.sources.remove(&source).is_none() {
            bail!("no source {source:?} in {}", config_path.display());
        }
        cfg.save_atomic(config_path)?;
        strata_svc::file_cbt::delete_extent_map(&cfg.state_dir, &source);
        eprintln!("Removed source {source:?}.");
        if !notify_service_reload()? {
            update_standalone_schedule_state(&cfg.state_dir, "schedule state cleanup", |latest| {
                latest.sources.remove(&source).is_some()
            });
        }
        Ok(())
    }

    pub fn cmd_status(json: bool) -> anyhow::Result<()> {
        let snap = pipe::query_status_on(ADMIN_PIPE_NAME)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&snap).context("serializing status JSON")?);
        } else {
            print!("{}", format_service_status(&snap));
        }
        Ok(())
    }

    pub fn cmd_backup(config_path: &Path, source: String, standalone: bool) -> anyhow::Result<()> {
        check_name("source", &source).map_err(anyhow::Error::msg)?;
        if !standalone {
            let done = pipe::trigger_backup(&source)?;
            print_backup_done(
                &done.source,
                &done.snapshot,
                &done.mode,
                done.blocks_sent,
                done.blocks_discarded,
                done.bytes_sent,
            );
            return Ok(());
        }

        let cfg = SvcConfig::load_protected(config_path)?;
        let src_cfg = cfg.source(&source)?;
        let config_stamp = SourceConfigStamp::compute(&cfg, src_cfg)?;
        let seed = dpapi::load_key_file(&cfg.key_file)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let _ctrl = ConsoleCtrlGuard::install(Arc::clone(&cancel));
        let _com = ComGuard::init()?;

        let svc_stopped_before = !pipe::pipe_exists(ADMIN_PIPE_NAME);
        let (prev_cbt, prev_part_cbt, prev_file_identity) = match PersistedScheduleState::load_protected(&cfg.state_dir)
        {
            Ok(st) => match st.sources.get(&source) {
                Some(s) => {
                    let mut reconciled = s.clone();
                    let outcome = reconciled.reconcile_with_config(&cfg, src_cfg)?;
                    if outcome != ReconcileOutcome::Unchanged {
                        log::info!(
                            "standalone backup for {source}: persisted state invalidated ({outcome:?}); forcing full resync"
                        );
                        if svc_stopped_before {
                            strata_svc::file_cbt::delete_extent_map(&cfg.state_dir, &source);
                        }
                    }
                    (reconciled.cbt, reconciled.partition_cbt, reconciled.last_file_identity)
                }
                None => (None, BTreeMap::new(), None),
            },
            Err(e) => {
                log::warn!("ignoring unreadable schedule state in {}: {e:#}", cfg.state_dir.display());
                (None, BTreeMap::new(), None)
            }
        };

        if !strata_svc::win::is_local_system() {
            log::warn!(
                "--standalone invoked outside LocalSystem; using in-process network transport instead of AppContainer"
            );
        }
        let conn = ResolvedConn {
            server: cfg.server.clone(),
            server_pubkey: cfg.server_pubkey()?,
            client: cfg.name.clone(),
            compression: cfg.compression,
            auth: ClientAuth::Seed(seed),
        };
        let cbt_hub = VolumeCbtHub::new();

        let out = match src_cfg.target()? {
            SourceTarget::Volume(_) => {
                backup_volume_source_with(&cfg, &source, &cbt_hub, prev_cbt, &cancel, None, |prepared| {
                    with_direct_session(&conn, Arc::clone(&cancel), |session| {
                        prepared.execute(session, DEFAULT_CHECKPOINT_BYTES, None)
                    })
                })?
            }
            SourceTarget::Disk(_) => {
                backup_disk_source_with(&cfg, &source, &cbt_hub, prev_part_cbt, &cancel, None, |prepared| {
                    with_direct_session(&conn, Arc::clone(&cancel), |session| {
                        prepared.execute(session, DEFAULT_CHECKPOINT_BYTES, None)
                    })
                })?
            }
            SourceTarget::File(_) => backup_file_source_with(
                &cfg,
                &source,
                &cbt_hub,
                prev_cbt,
                prev_file_identity,
                &cancel,
                None,
                |prepared| {
                    with_direct_session(&conn, Arc::clone(&cancel), |session| {
                        prepared.execute(session, DEFAULT_CHECKPOINT_BYTES, None)
                    })
                },
            )?,
        };

        // Persist updated CBT state only when strata-svc is stopped so standalone runs do not
        // clobber live in-memory daemon state, reloading schedule.json right before writing to
        // preserve concurrent standalone runs for other sources.
        let svc_stopped = !pipe::pipe_exists(ADMIN_PIPE_NAME);
        let mode = out.mode_str();
        if svc_stopped {
            if let Some(ext_map) = &out.file_extents {
                if let Err(e) = ext_map.save_atomic(&cfg.state_dir, &source) {
                    log::warn!("failed to persist standalone extent map for {source}: {e:#}");
                    strata_svc::file_cbt::delete_extent_map(&cfg.state_dir, &source);
                }
            } else {
                strata_svc::file_cbt::delete_extent_map(&cfg.state_dir, &source);
            }
            update_standalone_schedule_state(&cfg.state_dir, "standalone schedule state", |latest| {
                latest.record_success(
                    &source,
                    SuccessRecord {
                        snapshot: out.snapshot.clone(),
                        mode: Some(mode.to_string()),
                        cbt: out.cbt_state.clone(),
                        partition_cbt: out.partition_cbt.clone(),
                        last_file_identity: out.file_identity,
                        config_stamp: Some(config_stamp),
                        now_unix: unix_now(),
                    },
                );
                true
            });
        }

        print_backup_done(
            &source,
            &out.snapshot,
            mode,
            out.stats.blocks_sent,
            out.stats.blocks_discarded,
            out.stats.bytes_sent,
        );
        Ok(())
    }

    pub fn cmd_sources(config_path: &Path, conn: &ConnectArgs) -> anyhow::Result<()> {
        let rows = query_via_pipe_or_direct(config_path, conn, pipe::query_sources, |s| s.list_sources())?;
        print!("{}", format_sources_table(&rows));
        Ok(())
    }

    pub fn cmd_snapshots(config_path: &Path, source: String, conn: &ConnectArgs) -> anyhow::Result<()> {
        check_name("source", &source).map_err(anyhow::Error::msg)?;
        let rows: Vec<SnapshotInfo> = query_via_pipe_or_direct(
            config_path,
            conn,
            || pipe::query_snapshots(&source),
            |s| s.list_snapshots(&source),
        )?;
        print!("{}", format_snapshots_table(&rows));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cmd_restore(
        config_path: &Path,
        source: String,
        snapshot: String,
        to: Option<String>,
        partition: Option<String>,
        delta: bool,
        verify: bool,
        keep_guids: bool,
        no_bcd: bool,
        replace: bool,
        yes: bool,
        conn: &ConnectArgs,
    ) -> anyhow::Result<()> {
        check_name("source", &source).map_err(anyhow::Error::msg)?;
        if let Some(part) = &partition {
            check_name("partition", part).map_err(anyhow::Error::msg)?;
        }
        let to = resolve_restore_target_arg(config_path, &source, to, replace)?;
        let target_spec = parse_restore_target(&to)?;
        validate_restore_guards(
            &to,
            &target_spec,
            partition.as_deref(),
            keep_guids,
            no_bcd,
            replace,
            yes,
            conn.restore_token.is_some(),
        )?;

        let resolved = resolve_direct_conn(config_path, conn)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let _ctrl = ConsoleCtrlGuard::install(Arc::clone(&cancel));

        with_direct_session(&resolved, Arc::clone(&cancel), |session| {
            ensure_replace_allowed(session.role(), replace)?;
            let sources = session.list_sources()?;
            let src_info = sources
                .iter()
                .find(|s| s.name == source)
                .ok_or_else(|| anyhow::anyhow!("source {source:?} not found on server"))?;
            let snaps = session.list_snapshots(&source)?;
            let snap_name = select_snapshot(&snaps, &source, &snapshot).map_err(anyhow::Error::msg)?.name.clone();

            match src_info.kind {
                SourceKind::Block => {
                    if matches!(target_spec, RestoreTargetSpec::Disk(_)) {
                        bail!(
                            "refusing to restore Block source {source:?} onto raw physical disk {to:?}; \
                             restore to a volume or file instead"
                        );
                    }
                    if partition.is_some() {
                        bail!("--partition only applies to Disk sources, not Block source {source:?}");
                    }
                    let mut target = CliRestoreTarget::open(&target_spec, &cancel)?;
                    let stats =
                        run_block_restore(session, &source, &snap_name, &mut target, delta, verify, replace, &cancel)?;
                    target.finish_cbt_baseline();
                    drop(target);
                    let verified = if verify { ", verified=ok" } else { "" };
                    println!(
                        "Restored {source}@{snap_name} -> {to} (size={} B, written={}, discarded={}, unchanged={}{verified})",
                        stats.size_bytes, stats.blocks_written, stats.blocks_discarded, stats.blocks_unchanged
                    );
                }
                SourceKind::Disk => {
                    match (&target_spec, partition.as_deref()) {
                        (RestoreTargetSpec::Disk(disk_num), None) => {
                            // Fetch and validate layout BEFORE locking or suppressing the target disk.
                            let layout_bytes = session.get_disk_layout(&source, &snap_name)?;
                            let layout = DiskLayout::from_json_bytes(&layout_bytes)?;

                            let _ = enable_privileges();
                            let mut vol_guids = BTreeSet::new();
                            for vol in enumerate_volumes_on_disk(*disk_num)
                                .with_context(|| format!("enumerating volumes on PhysicalDrive{disk_num}"))?
                            {
                                vol_guids.insert(normalize_volume(&vol.volume_guid)?);
                            }

                            // Declare `backend` BEFORE `suppression_guards` so error/panic unwinding
                            // drops the CBT suppression guards (`EvtFileCleanup` -> `RESYNC_REQUIRED`)
                            // strictly before `backend` unlocks/remounts volumes on the disk.
                            let mut backend = WinRawDiskBackend::open(*disk_num, Arc::clone(&cancel))?;
                            let mut suppression_guards = Vec::with_capacity(vol_guids.len());
                            for vol_guid in &vol_guids {
                                if let Some(guard) = KernelCbtClient::begin_restore_suppression(vol_guid).with_context(
                                    || format!("suppressing strata-drv CBT tracking for {vol_guid} on PhysicalDrive{disk_num}"),
                                )? {
                                    suppression_guards.push((vol_guid.clone(), guard));
                                }
                            }

                            let mode = if delta { DiskRestoreMode::Delta } else { DiskRestoreMode::Full };
                            let opts = DiskRestoreOptions {
                                mode,
                                verify,
                                keep_guids,
                                // Always defer post-restore BCD/registry repair until AFTER CBT
                                // suppression guards are finalized/released and `drop(backend)`
                                // unlocks/remounts volumes so post-restore writes are tracked by
                                // CBT instead of suppressed or blocked by held volume locks.
                                run_post_restore: false,
                            };
                            let st = {
                                let mut transport = SessionDiskRestoreTransport::new(session, &source, &snap_name);
                                DiskRestoreEngine::restore(&mut backend, &mut transport, &layout, &opts, &cancel)?
                            };

                            // Complete CBT baseline reset (Delta) or release guards (Full, failing closed
                            // to `RESYNC_REQUIRED` via `EvtFileCleanup`) strictly BEFORE `backend` unlocks.
                            if mode == DiskRestoreMode::Delta {
                                for (vol_guid, guard) in suppression_guards {
                                    guard.finish_reset_baseline().with_context(|| {
                                        format!(
                                            "resetting strata-drv CBT baseline for {vol_guid} on PhysicalDrive{disk_num}"
                                        )
                                    })?;
                                }
                            } else {
                                drop(suppression_guards);
                            }
                            drop(backend);

                            if !no_bcd {
                                let post_layout =
                                    if mode == DiskRestoreMode::Full { &st.applied_layout } else { &layout };
                                strata_disk::win::post_restore::run_post_restore(
                                    *disk_num,
                                    post_layout,
                                    &cancel,
                                    strata_disk::win::post_restore::PostRestoreMode::LiveSecondary,
                                )?;
                            }

                            if replace {
                                session.rebase(&source, &snap_name)?;
                            }

                            let verified = if st.total_verify.is_some() { ", verified=ok" } else { "" };
                            println!(
                                "Restored disk {source}@{snap_name} -> {to} (partitions={}, size={} B, written={}, discarded={}, unchanged={}{verified})",
                                st.partitions_restored,
                                st.total_restore.size_bytes,
                                st.total_restore.blocks_written,
                                st.total_restore.blocks_discarded,
                                st.total_restore.blocks_unchanged
                            );
                        }
                        (RestoreTargetSpec::Volume(_) | RestoreTargetSpec::File(_), Some(part_name)) => {
                            let mut target = CliRestoreTarget::open(&target_spec, &cancel)?;
                            let stats = run_partition_restore(
                                session,
                                &source,
                                &snap_name,
                                part_name,
                                &mut target,
                                delta,
                                verify,
                                &cancel,
                            )?;
                            target.finish_cbt_baseline();
                            drop(target);
                            let verified = if verify { ", verified=ok" } else { "" };
                            println!(
                                "Restored {source}/{part_name}@{snap_name} -> {to} (size={} B, written={}, discarded={}, unchanged={}{verified})",
                                stats.size_bytes, stats.blocks_written, stats.blocks_discarded, stats.blocks_unchanged
                            );
                        }
                        (RestoreTargetSpec::Volume(_) | RestoreTargetSpec::File(_), None) => {
                            bail!(
                                "source {source:?} is a whole-disk backup; restore to \\\\.\\PhysicalDrive<N> \
                             or pass --partition <part> to extract a single partition"
                            );
                        }
                        (RestoreTargetSpec::Disk(_), Some(_)) => unreachable!(),
                    }
                }
                other => {
                    bail!("source {source:?} has unsupported kind {other:?} for Windows block/disk restore");
                }
            }
            Ok(())
        })
    }

    pub fn cmd_export_recovery(config_path: &Path, to: &Path, no_drivers: bool) -> anyhow::Result<()> {
        let cancel = Arc::new(AtomicBool::new(false));
        let _ctrl = ConsoleCtrlGuard::install(Arc::clone(&cancel));
        let res = export_recovery_bundle(config_path, to, !no_drivers, Some(&cancel))?;
        println!("Exported recovery bundle to {}:", res.dest_dir.display());
        println!("  restore tool:  {}", res.restore_exe.display());
        println!("  recovery.json: {}", res.recovery_json.display());
        if let Some(dir) = &res.drivers_dir {
            match &res.drivers_note {
                Some(note) => println!("  drivers:       {} ({note})", dir.display()),
                None => println!("  drivers:       {}", dir.display()),
            }
        } else {
            println!("  drivers:       skipped (--no-drivers)");
        }
        Ok(())
    }

    pub fn cmd_reload() -> anyhow::Result<()> {
        pipe::request_reload()?;
        println!("Reloaded strata-svc configuration.");
        Ok(())
    }

    pub fn cmd_service(config_path: &Path, action: ServiceCmd) -> anyhow::Result<()> {
        match action {
            ServiceCmd::Install => {
                let svc_exe = resolve_svc_exe_path()?;
                let abs_cfg = std::path::absolute(config_path)
                    .with_context(|| format!("resolving absolute path for {}", config_path.display()))?;
                scm::install_service(&svc_exe, &abs_cfg)?;
                println!("Installed service {} ({}).", scm::SERVICE_NAME, svc_exe.display());
                Ok(())
            }
            ServiceCmd::Uninstall => {
                scm::uninstall_service()?;
                println!("Uninstalled service {}.", scm::SERVICE_NAME);
                Ok(())
            }
            ServiceCmd::Run => {
                let cancel = Arc::new(AtomicBool::new(false));
                let _ctrl = ConsoleCtrlGuard::install(Arc::clone(&cancel));
                let logger = eventlog::EventLogger::open();
                strata_svc::daemon::run_daemon(config_path, cancel, &logger, || {})
            }
        }
    }

    pub fn cmd_driver(config_path: &Path, action: DriverCmd) -> anyhow::Result<()> {
        match action {
            DriverCmd::Status { json } => cmd_driver_status(config_path, json),
        }
    }

    fn cmd_driver_status(config_path: &Path, json: bool) -> anyhow::Result<()> {
        let (cfg, cfg_err) = match SvcConfig::load_protected(config_path) {
            Ok(c) => (Some(c), None),
            Err(e) => (None, Some(e)),
        };

        let report = query_driver_status_report(cfg.as_ref());
        if !report.summary.available {
            if let Some(err) = &report.summary.error {
                if report.access_denied {
                    bail!("opening strata-drv control device (requires Administrator privileges): {err}");
                }
                bail!("querying strata-drv control device: {err}");
            }
            if json {
                let snap = DriverStatusSnapshot { driver: report.summary, volumes: Vec::new() };
                println!("{}", serde_json::to_string_pretty(&snap).context("serializing driver status JSON")?);
            } else {
                println!("driver:           not installed (\\\\.\\MesaStrataCbt unavailable)");
            }
            return Ok(());
        }

        if json {
            let snap = DriverStatusSnapshot {
                driver: report.summary,
                volumes: report.volumes.into_iter().map(|r| r.info).collect(),
            };
            println!("{}", serde_json::to_string_pretty(&snap).context("serializing driver status JSON")?);
            return Ok(());
        }

        let info = report.raw_info.expect("raw_info present when driver available");
        println!("driver:           strata_drv (ABI v{})", info.abi_version);
        println!("state:            {}", driver_state_str(info.driver_flags));
        println!("flags:            {}", format_driver_flags(info.driver_flags));
        println!("BootId:           {}", format_boot_id(&info.boot_id));
        println!("BootStrikeCount:  {}", info.boot_strike_count);
        println!("attached_volumes: {}", info.attached_volume_count);
        if report.summary.model1b_configured {
            let guid_str = if info.store_partition_guid == [0u8; 16] {
                "-".to_string()
            } else {
                format_guid(&info.store_partition_guid)
            };
            println!(
                "model1b_store:    configured=true, bound={}, loaded_on_boot={}, slot_seq={}, persisted_volumes={}, guid={}",
                report.summary.model1b_bound,
                report.summary.model1b_loaded_on_boot,
                report.summary.model1b_slot_seq,
                report.summary.model1b_persisted_volumes,
                guid_str
            );
            if info.store_last_status != 0 {
                println!("model1b_status:   0x{:08x}", info.store_last_status);
            }
        } else {
            println!("model1b_store:    disabled (Model 1A)");
        }
        if let Some(note) = &report.summary.error {
            println!("note:             {note}");
        }

        let Some(cfg) = cfg else {
            if let Some(e) = cfg_err {
                println!("sources:          unavailable ({})", flatten_err(&e));
            }
            return Ok(());
        };
        if cfg.sources.is_empty() {
            println!("sources:          none configured");
            return Ok(());
        }

        println!();
        println!(
            "{:<20} {:<16} {:<26} {:<12} {:<10} {:<8} {:<14} {:<8} FLAGS",
            "SOURCE", "TARGET", "NT DEVICE", "STATE", "INSTANCE", "EPOCH", "SIZE", "FLUSHES"
        );
        for row in &report.volumes {
            let label = match &row.info.partition {
                Some(part) => format!("{}/{part}", row.info.source),
                None => row.info.source.clone(),
            };
            let nt = row.nt_device.as_deref().unwrap_or("-");
            let (inst, epoch, size, flushes) = if row.queried {
                (
                    row.info.instance_id.to_string(),
                    row.info.epoch_id.to_string(),
                    row.info.size_bytes.to_string(),
                    row.info.flush_seq.to_string(),
                )
            } else {
                ("-".into(), "-".into(), "-".into(), "-".into())
            };
            println!(
                "{:<20} {:<16} {:<26} {:<12} {:<10} {:<8} {:<14} {:<8} {}",
                label, row.info.volume, nt, row.info.state, inst, epoch, size, flushes, row.flags_text
            );
        }
        Ok(())
    }

    fn format_ntstatus_label(status: u32) -> String {
        if status == 0 { "0x00000000 (STATUS_SUCCESS)".to_string() } else { format!("0x{status:08x}") }
    }

    fn build_cbt_store_status(info: &strata_svc::cbt_ioctl::StrataDriverInfoOut) -> CbtStoreStatus {
        let configured = (info.driver_flags & STRATA_DRV_FLAG_STORE_CONFIGURED) != 0;
        let bound = (info.driver_flags & STRATA_DRV_FLAG_STORE_BOUND) != 0;
        let loaded_on_boot = (info.driver_flags & STRATA_DRV_FLAG_STORE_LOADED_BOOT) != 0;
        let partition_guid =
            if info.store_partition_guid == [0u8; 16] { None } else { Some(format_guid(&info.store_partition_guid)) };
        CbtStoreStatus {
            driver_available: true,
            configured,
            bound,
            loaded_on_boot,
            partition_guid,
            slot_seq: info.store_slot_seq,
            persisted_volumes: info.store_persisted_volumes,
            last_status_code: info.store_last_status,
            last_status: format_ntstatus_label(info.store_last_status),
            error: None,
        }
    }

    pub fn cmd_cbt_store(action: CbtStoreCmd) -> anyhow::Result<()> {
        match action {
            CbtStoreCmd::Status { json } => {
                let Some(info) = query_cbt_store_info()? else {
                    let st = CbtStoreStatus {
                        last_status: format_ntstatus_label(0),
                        error: Some("strata-drv not installed".into()),
                        ..Default::default()
                    };
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st).context("serializing CBT store status JSON")?);
                    } else {
                        println!("driver:            not installed (\\\\.\\MesaStrataCbt unavailable)");
                    }
                    return Ok(());
                };
                let st = build_cbt_store_status(&info);
                if json {
                    println!("{}", serde_json::to_string_pretty(&st).context("serializing CBT store status JSON")?);
                } else {
                    println!("driver:            strata_drv (ABI v{})", info.abi_version);
                    println!("configured:        {}", st.configured);
                    println!("bound:             {}", st.bound);
                    println!("loaded_on_boot:    {}", st.loaded_on_boot);
                    println!("partition_guid:    {}", st.partition_guid.as_deref().unwrap_or("-"));
                    println!("slot_seq:          {}", st.slot_seq);
                    println!("persisted_volumes: {}", st.persisted_volumes);
                    println!("last_status:       {}", st.last_status);
                }
                Ok(())
            }
            CbtStoreCmd::Bind { partition_guid } => {
                let guid = parse_guid(&partition_guid)?;
                let res = bind_cbt_store(guid)?;
                let st = build_cbt_store_status(&res.info);
                println!(
                    "Bound Model 1B CBT store partition {} (PhysicalDrive{} partition {}, offset={} B, size={} B, slot={} B).",
                    format_guid(&guid),
                    res.disk_number,
                    res.partition_number,
                    res.start_offset,
                    res.length_bytes,
                    res.slot_bytes
                );
                println!(
                    "driver_store: configured={}, bound={}, slot_seq={}, last_status={}",
                    st.configured, st.bound, st.slot_seq, st.last_status
                );
                Ok(())
            }
            CbtStoreCmd::Clear => {
                let info = clear_cbt_store()?;
                let st = build_cbt_store_status(&info);
                println!(
                    "Cleared Model 1B CBT store configuration (reverted to Model 1A; configured={}, bound={}, last_status={}).",
                    st.configured, st.bound, st.last_status
                );
                Ok(())
            }
            CbtStoreCmd::Invalidate => {
                let info = invalidate_cbt_store()?;
                let st = build_cbt_store_status(&info);
                println!(
                    "Invalidated Model 1B CBT store A/B slots (bound={}, slot_seq={}, last_status={}).",
                    st.bound, st.slot_seq, st.last_status
                );
                Ok(())
            }
        }
    }
}

fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let cli = Cli::parse();

    match cli.cmd {
        Cmd::Keygen => {
            let seed = Ed25519Seed::generate();
            let priv_enc = seed.encode();
            println!("private: {}", *priv_enc);
            println!("public:  {}", seed.public_key().encode());
            Ok(())
        }
        Cmd::Pubkey { key_file } => {
            let seed = match key_file {
                Some(p) => load_seed_file(&p)?,
                None => {
                    let path = match SvcConfig::load_protected(&cli.config) {
                        Ok(c) => c.key_file,
                        Err(e) if is_not_found_err(&e) => PathBuf::from(DEFAULT_KEY_FILE),
                        Err(e) => return Err(e),
                    };
                    load_config_key_file(&path)?
                }
            };
            println!("{}", seed.public_key().encode());
            Ok(())
        }
        Cmd::Browse {
            source,
            snapshot,
            partition,
            sector_size,
            out,
            mount_dir,
            keep,
            no_mount,
            delta,
            verify,
            conn,
        } => cmd_browse(
            &cli.config,
            source,
            snapshot,
            partition,
            sector_size,
            out,
            mount_dir,
            keep,
            no_mount,
            delta,
            verify,
            &conn,
        ),
        #[cfg(windows)]
        Cmd::Init { server, server_pubkey, name, compression, key_file, state_dir } => {
            win_cli::cmd_init(&cli.config, server, server_pubkey, name, compression, key_file, state_dir)
        }
        #[cfg(windows)]
        Cmd::Add { source, volume, disk, file, interval, stale_after, block_size, exclude } => {
            win_cli::cmd_add(&cli.config, source, volume, disk, file, interval, stale_after, block_size, exclude)
        }
        #[cfg(windows)]
        Cmd::Remove { source } => win_cli::cmd_remove(&cli.config, source),
        #[cfg(windows)]
        Cmd::Status { json } => win_cli::cmd_status(json),
        #[cfg(windows)]
        Cmd::Backup { source, standalone } => win_cli::cmd_backup(&cli.config, source, standalone),
        #[cfg(windows)]
        Cmd::Sources { conn } => win_cli::cmd_sources(&cli.config, &conn),
        #[cfg(windows)]
        Cmd::Snapshots { source, conn } => win_cli::cmd_snapshots(&cli.config, source, &conn),
        #[cfg(windows)]
        Cmd::Restore { source, snapshot, to, partition, delta, verify, keep_guids, no_bcd, replace, yes, conn } => {
            win_cli::cmd_restore(
                &cli.config,
                source,
                snapshot,
                to,
                partition,
                delta,
                verify,
                keep_guids,
                no_bcd,
                replace,
                yes,
                &conn,
            )
        }
        #[cfg(windows)]
        Cmd::ExportRecovery { to, no_drivers } => win_cli::cmd_export_recovery(&cli.config, &to, no_drivers),
        #[cfg(windows)]
        Cmd::Reload => win_cli::cmd_reload(),
        #[cfg(windows)]
        Cmd::Service { action } => win_cli::cmd_service(&cli.config, action),
        #[cfg(windows)]
        Cmd::Driver { action } => win_cli::cmd_driver(&cli.config, action),
        #[cfg(windows)]
        Cmd::CbtStore { action } => win_cli::cmd_cbt_store(action),
        #[cfg(not(windows))]
        Cmd::Driver { action: DriverCmd::Status { json } } => {
            if json {
                let snap = strata_svc::ipc::DriverStatusSnapshot {
                    driver: strata_svc::ipc::DriverSummary {
                        error: Some("strata-drv is Windows-only".into()),
                        ..Default::default()
                    },
                    volumes: Vec::new(),
                };
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!("strata-drv is Windows-only (kernel CBT driver is not available on this platform).");
            }
            Ok(())
        }
        #[cfg(not(windows))]
        Cmd::CbtStore { action: CbtStoreCmd::Status { json } } => {
            if json {
                let st = CbtStoreStatus {
                    last_status: "0x00000000".into(),
                    error: Some("strata-drv is Windows-only".into()),
                    ..Default::default()
                };
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!("strata-drv Model 1B CBT store is Windows-only.");
            }
            Ok(())
        }
        #[cfg(not(windows))]
        other => {
            let _ = (&cli.config, other);
            bail!("this strata-cli subcommand is only supported on Windows")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browse_cli_parsing_and_guard_validation() {
        let parsed = Cli::try_parse_from([
            "strata",
            "browse",
            "winvol",
            "--sector-size",
            "4096",
            "--out",
            "out.vhdx",
            "--no-mount",
            "--delta",
            "--verify",
            "--restore-token",
            "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ",
            "--server",
            "127.0.0.1:7420",
            "--server-pubkey",
            "ed25519:deadbeef",
            "--client",
            "workstation",
        ])
        .unwrap();
        match parsed.cmd {
            Cmd::Browse { source, snapshot, partition, sector_size, out, no_mount, delta, verify, conn, .. } => {
                assert_eq!(source, "winvol");
                assert!(snapshot.is_none());
                assert!(partition.is_none());
                assert_eq!(sector_size, Some(4096));
                assert_eq!(out, Some(PathBuf::from("out.vhdx")));
                assert!(no_mount && delta && verify);
                assert!(conn.restore_token.is_some());
            }
            _ => panic!("expected Cmd::Browse"),
        }
        match Cli::try_parse_from(["strata", "browse", "winvol", "--sector-size", "512"]).unwrap().cmd {
            Cmd::Browse { sector_size, .. } => assert_eq!(sector_size, Some(512)),
            _ => panic!("expected Cmd::Browse"),
        }
        assert!(Cli::try_parse_from(["strata", "browse", "winvol", "--sector-size", "1024"]).is_err());

        // Guard checks: --no-mount without --out, --no-mount with --mount-dir, and --delta without --out must fail.
        let cfg = Path::new("/nonexistent/config.json");
        let conn = ConnectArgs::default();
        assert!(cmd_browse(cfg, "src".into(), None, None, None, None, None, false, true, false, false, &conn).is_err());
        assert!(
            cmd_browse(
                cfg,
                "src".into(),
                None,
                None,
                None,
                Some(PathBuf::from("a.vhdx")),
                Some(PathBuf::from("mnt")),
                false,
                true,
                false,
                false,
                &conn,
            )
            .is_err()
        );
        assert!(cmd_browse(cfg, "src".into(), None, None, None, None, None, false, false, true, false, &conn).is_err());
    }

    #[test]
    fn file_add_cli_parsing_and_restore_target_guards() {
        let add_ok =
            Cli::try_parse_from(["strata", "add", "vmimg", "--file", r"D:\VMs\dev.vhdx", "--interval", "1h"]).unwrap();
        match add_ok.cmd {
            Cmd::Add { source, volume, disk, file, interval, .. } => {
                assert_eq!(source, "vmimg");
                assert!(volume.is_none() && disk.is_none());
                assert_eq!(file.as_deref(), Some(r"D:\VMs\dev.vhdx"));
                assert_eq!(interval, "1h");
            }
            _ => panic!("expected Cmd::Add"),
        }
        // --file conflicts with --volume and --disk, and omitting all three is rejected.
        assert!(
            Cli::try_parse_from([
                "strata",
                "add",
                "bad",
                "--file",
                r"D:\a.vhdx",
                "--volume",
                r"D:\",
                "--interval",
                "1h"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "strata",
                "add",
                "bad",
                "--file",
                r"D:\a.vhdx",
                "--disk",
                "system",
                "--interval",
                "1h"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["strata", "add", "bad", "--interval", "1h"]).is_err());

        // Restore CLI accepts omitting --to so --replace can default to a configured file source.
        let restore_replace =
            Cli::try_parse_from(["strata", "restore", "vmimg", "latest", "--replace", "--yes"]).unwrap();
        match restore_replace.cmd {
            Cmd::Restore { source, snapshot, to, replace, yes, .. } => {
                assert_eq!(source, "vmimg");
                assert_eq!(snapshot, "latest");
                assert!(to.is_none());
                assert!(replace && yes);
            }
            _ => panic!("expected Cmd::Restore"),
        }

        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let tmp = std::env::temp_dir().join(format!("strata-cli-file-test-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg_path = tmp.join("config.json");
        let spk = Ed25519Seed::generate().public_key().encode();
        let cfg_json = serde_json::json!({
            "server": "backup.lan:7420",
            "serverPubkey": spk,
            "name": "win11",
            "sources": {
                "vol": { "volume": "D:\\", "interval": "1h" },
                "vmimg": { "file": "D:\\VMs\\dev.vhdx", "interval": "1h" }
            }
        });
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_json).unwrap()).unwrap();

        // Omitting --to without --replace fails; omitting --to with --replace resolves File source
        // and rejects Volume source.
        assert!(resolve_restore_target_arg(&cfg_path, "vmimg", None, false).is_err());
        assert_eq!(resolve_restore_target_arg(&cfg_path, "vmimg", None, true).unwrap(), r"D:\VMs\dev.vhdx");
        assert!(resolve_restore_target_arg(&cfg_path, "vol", None, true).is_err());

        // Existing file target requires --yes; non-existent file beside the original does not.
        let existing_file = tmp.join("existing.vhdx");
        std::fs::write(&existing_file, b"old").unwrap();
        let existing_str = existing_file.to_string_lossy().into_owned();
        let existing_spec = RestoreTargetSpec::File(existing_file.clone());
        assert!(
            validate_restore_guards(&existing_str, &existing_spec, None, false, false, false, false, false).is_err()
        );
        assert!(validate_restore_guards(&existing_str, &existing_spec, None, false, false, false, true, false).is_ok());

        let beside_file = tmp.join("restored-copy.vhdx");
        let beside_str = beside_file.to_string_lossy().into_owned();
        let beside_spec = RestoreTargetSpec::File(beside_file);
        assert!(validate_restore_guards(&beside_str, &beside_spec, None, false, false, false, false, false).is_ok());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cbt_store_cli_parsing() {
        match Cli::try_parse_from(["strata", "cbt-store", "status", "--json"]).unwrap().cmd {
            Cmd::CbtStore { action: CbtStoreCmd::Status { json: true } } => {}
            _ => panic!("expected cbt-store status --json"),
        }
        match Cli::try_parse_from([
            "strata",
            "cbt-store",
            "bind",
            "--partition-guid",
            "{11223344-5566-7788-99aa-bbccddeeff00}",
        ])
        .unwrap()
        .cmd
        {
            Cmd::CbtStore { action: CbtStoreCmd::Bind { partition_guid } } => {
                assert_eq!(partition_guid, "{11223344-5566-7788-99aa-bbccddeeff00}");
            }
            _ => panic!("expected cbt-store bind"),
        }
        match Cli::try_parse_from(["strata", "cbt-store", "clear"]).unwrap().cmd {
            Cmd::CbtStore { action: CbtStoreCmd::Clear } => {}
            _ => panic!("expected cbt-store clear"),
        }
        match Cli::try_parse_from(["strata", "cbt-store", "invalidate"]).unwrap().cmd {
            Cmd::CbtStore { action: CbtStoreCmd::Invalidate } => {}
            _ => panic!("expected cbt-store invalidate"),
        }
        assert!(Cli::try_parse_from(["strata", "cbt-store", "bind"]).is_err());
    }
}
