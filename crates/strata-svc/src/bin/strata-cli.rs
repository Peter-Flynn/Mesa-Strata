use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[cfg(not(windows))]
use anyhow::bail;
use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use strata_proto::crypto::Ed25519Seed;
use strata_proto::names::utc_readable;
use strata_proto::session::Compression;
use strata_svc::config::{DEFAULT_CONFIG_PATH, DEFAULT_KEY_FILE, MAX_KEY_FILE_BYTES, SvcConfig, read_bounded_key_file};
use strata_svc::ipc::{SourceRunState, SourceStatus};

#[derive(ValueEnum, Clone, Copy, Debug)]
enum CompressionArg {
    Off,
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
    #[arg(long, value_enum)]
    compression: Option<CompressionArg>,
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
        #[arg(long, value_enum, default_value_t = CompressionArg::Fast)]
        compression: CompressionArg,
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
    /// Validates admission refusals, adds a volume or whole-disk source, and reloads strata-svc.
    Add {
        source: String,
        #[arg(long, conflicts_with = "disk", required_unless_present = "disk")]
        volume: Option<String>,
        #[arg(long, conflicts_with = "volume", required_unless_present = "volume")]
        disk: Option<String>,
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
    /// Shows per-source status reported by the running strata-svc service.
    Status,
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
    /// Restores a volume, partition, or whole-disk snapshot.
    Restore {
        source: String,
        snapshot: String,
        #[arg(long, alias = "target")]
        to: String,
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
    Status,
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

#[cfg_attr(not(windows), allow(dead_code))]
fn format_status_table(rows: &[SourceStatus]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<16} {:<16} {:<8} {:<7} {:<20} {:<20} {:<30} ERROR",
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
        let err = st.last_error.as_deref().unwrap_or("");
        let _ = writeln!(
            out,
            "{:<16} {:<16} {:<8} {:<7} {:<20} {:<20} {:<30} {err}",
            st.name, st.volume, state, mode, last_run, next_run, snap
        );
    }
    out
}

#[cfg(windows)]
mod win_cli {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use anyhow::{Context, bail};
    use strata_blockio::resync::DEFAULT_CHECKPOINT_BYTES;
    use strata_disk::layout::PartitionRole;
    use strata_disk::win::disk_target::WinRawDiskBackend;
    use strata_disk::win::probe::{enumerate_volumes_on_disk, probe_disk_layout};
    use strata_proto::crypto::{Ed25519PublicKey, Ed25519Seed, RestoreToken, Role};
    use strata_proto::msg::{SnapshotInfo, SourceKind, format_snapshots_table, format_sources_table, select_snapshot};
    use strata_proto::names::{check_name, unix_now};
    use strata_proto::session::Compression;
    use strata_svc::backup::{
        ClientAuth, DynPipe, NetSession, backup_disk_source_with, backup_volume_source_with, resolve_disk_selector,
    };
    use strata_svc::cbt_ioctl::{
        STRATA_DRV_FLAG_DISABLED_REG, STRATA_DRV_FLAG_PASSTHROUGH, STRATA_DRV_FLAG_STRIKE_TRIPPED,
        STRATA_VOL_FLAG_TRACKING, driver_state_str, format_boot_id, format_driver_flags, format_volume_flags,
    };
    use strata_svc::config::{
        RestoreTargetSpec, SourceConfig, SourceTarget, SvcConfig, normalize_disk_selector, normalize_volume,
        parse_restore_target,
    };
    use strata_svc::daemon::{MemoryPipeEnd, PersistedScheduleState};
    use strata_svc::ipc::{ADMIN_PIPE_NAME, CliReq, CliResp, SourceStatus, recv_msg, send_msg};
    use strata_svc::net_child::run_net_child;
    use strata_svc::restore::{
        DiskRestoreMode, DiskRestoreOptions, FileRestoreTarget, VolumeRestoreTarget, run_block_restore,
        run_disk_restore, run_partition_restore,
    };
    use strata_svc::tracker::ChangeTracker;
    use strata_svc::win::cbt::{KernelCbtClient, KernelCbtTracker};
    use strata_svc::win::{
        ComGuard, ConsoleCtrlGuard, appcontainer, dpapi, enable_privileges, eventlog, pipe, refusals,
        resolve_svc_exe_path, scm,
    };
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;

    use super::{CompressionArg, ConnectArgs, DriverCmd, ServiceCmd, format_status_table, load_seed_file};

    const CTL_MEM_CAP: usize = 64 * 1024;
    const DATA_MEM_CAP: usize = 1024 * 1024;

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
        let (cfg, cfg_err) = match SvcConfig::load(config_path) {
            Ok(c) => (Some(c), None),
            Err(e) => {
                let not_found = e
                    .chain()
                    .find_map(|c| c.downcast_ref::<io::Error>())
                    .is_some_and(|ioe| ioe.kind() == io::ErrorKind::NotFound);
                (None, (!not_found).then_some(e))
            }
        };
        let missing = |flag: &str| -> anyhow::Error {
            match &cfg_err {
                Some(e) => anyhow::anyhow!("missing {flag} and failed to load {}: {e:#}", config_path.display()),
                None => anyhow::anyhow!("missing {flag} (and {} not found)", config_path.display()),
            }
        };

        let server = conn
            .server
            .clone()
            .or_else(|| cfg.as_ref().map(|c| c.server.clone()))
            .ok_or_else(|| missing("--server"))?;
        let spk_str = conn
            .server_pubkey
            .clone()
            .or_else(|| cfg.as_ref().map(|c| c.server_pubkey.clone()))
            .ok_or_else(|| missing("--server-pubkey"))?;
        let server_pubkey =
            Ed25519PublicKey::parse(&spk_str).map_err(|e| anyhow::anyhow!("bad --server-pubkey: {e}"))?;
        let client =
            conn.client.clone().or_else(|| cfg.as_ref().map(|c| c.name.clone())).ok_or_else(|| missing("--client"))?;
        check_name("client", &client).map_err(anyhow::Error::msg)?;
        let compression =
            conn.compression.map(Compression::from).or_else(|| cfg.as_ref().map(|c| c.compression)).unwrap_or_default();

        let auth = if let Some(tok) = &conn.restore_token {
            ClientAuth::RestoreToken(RestoreToken::parse_cli_arg(tok).map_err(anyhow::Error::msg)?)
        } else {
            let key_path = conn
                .key_file
                .clone()
                .or_else(|| cfg.as_ref().map(|c| c.key_file.clone()))
                .ok_or_else(|| missing("--key-file / --restore-token"))?;
            ClientAuth::Seed(load_seed_file(&key_path)?)
        };

        Ok(ResolvedConn { server, server_pubkey, client, compression, auth })
    }

    fn with_direct_session<T>(
        conn: &ResolvedConn,
        cancel: Arc<AtomicBool>,
        f: impl FnOnce(&mut NetSession<DynPipe<'_>, DynPipe<'_>>) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        if strata_svc::win::is_local_system() {
            return appcontainer::with_net_session(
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
        let (p_ctl, mut c_ctl) = MemoryPipeEnd::pair(CTL_MEM_CAP);
        let (p_data, mut c_data) = MemoryPipeEnd::pair(DATA_MEM_CAP);
        let mut p_ctl = p_ctl.with_cancel(Arc::clone(&cancel));
        let mut p_data = p_data.with_cancel(Arc::clone(&cancel));
        let worker = std::thread::spawn(move || run_net_child(&mut c_ctl, &mut c_data));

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

    fn admin_send_req(p: &mut pipe::PipeEnd, req: &CliReq) -> anyhow::Result<()> {
        match send_msg(p, req) {
            Ok(()) => Ok(()),
            Err(err) => {
                // On overload, the daemon writes a `CliResp::Err` and closes its pipe handle without
                // reading the request, so our write fails with `BrokenPipe` while the error remains buffered.
                let broken_pipe = err
                    .chain()
                    .find_map(|c| c.downcast_ref::<io::Error>())
                    .is_some_and(|ioe| ioe.kind() == io::ErrorKind::BrokenPipe);
                if broken_pipe && let Ok(Some(CliResp::Err { message })) = recv_msg::<_, CliResp>(p) {
                    bail!("strata-svc: {message}");
                }
                Err(err)
            }
        }
    }

    fn admin_call_list(req: &CliReq) -> anyhow::Result<Vec<CliResp>> {
        let mut p = pipe::connect_admin_pipe(ADMIN_PIPE_NAME)
            .context("connecting to strata-svc (is the MesaStrata service running?)")?;
        admin_send_req(&mut p, req)?;
        let mut out = Vec::new();
        loop {
            let Some(resp) = recv_msg::<_, CliResp>(&mut p)? else {
                bail!("strata-svc closed admin pipe unexpectedly");
            };
            match resp {
                CliResp::ListEnd => return Ok(out),
                CliResp::Err { message } => bail!("strata-svc: {message}"),
                other => out.push(other),
            }
        }
    }

    fn admin_call_one(req: &CliReq) -> anyhow::Result<CliResp> {
        let mut p = pipe::connect_admin_pipe(ADMIN_PIPE_NAME)
            .context("connecting to strata-svc (is the MesaStrata service running?)")?;
        admin_send_req(&mut p, req)?;
        let Some(resp) = recv_msg::<_, CliResp>(&mut p)? else {
            bail!("strata-svc closed admin pipe unexpectedly");
        };
        match resp {
            CliResp::Err { message } => bail!("strata-svc: {message}"),
            other => Ok(other),
        }
    }

    fn notify_service_reload() -> anyhow::Result<()> {
        match admin_call_one(&CliReq::ReloadConfig) {
            Ok(CliResp::Ok) => {
                eprintln!("Reloaded running strata-svc configuration.");
                Ok(())
            }
            Ok(other) => bail!("unexpected reload reply from strata-svc: {other:?}"),
            Err(e) => {
                let not_running = e
                    .chain()
                    .find_map(|c| c.downcast_ref::<io::Error>())
                    .is_some_and(|ioe| ioe.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32));
                if not_running {
                    eprintln!("strata-svc is not running; updated config will apply on next start.");
                    Ok(())
                } else {
                    Err(e).context("notifying strata-svc to reload config")
                }
            }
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
        let mut latest = match PersistedScheduleState::load(state_dir) {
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

    pub fn cmd_init(
        config_path: &Path,
        server: String,
        server_pubkey: String,
        name: String,
        compression: CompressionArg,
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

        let cfg = SvcConfig {
            server,
            server_pubkey,
            name,
            key_file,
            state_dir,
            compression: compression.into(),
            sources: BTreeMap::new(),
        };
        cfg.validate()?;

        dpapi::ensure_protected_dir(config_dir)?;
        dpapi::ensure_protected_dir(&cfg.state_dir)?;

        let seed = if cfg.key_file.exists() {
            load_seed_file(&cfg.key_file)?
        } else {
            let fresh = Ed25519Seed::generate();
            dpapi::save_key_file(&cfg.key_file, &fresh)?;
            fresh
        };
        cfg.save_atomic(&abs_config)?;

        eprintln!("Initialized {} (key: {})", abs_config.display(), cfg.key_file.display());
        println!("{}", seed.public_key().encode());
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cmd_add(
        config_path: &Path,
        source: String,
        volume: Option<String>,
        disk: Option<String>,
        interval: String,
        stale_after: Option<String>,
        block_size: Option<u32>,
        exclude: Vec<String>,
    ) -> anyhow::Result<()> {
        let mut cfg = SvcConfig::load(config_path)?;
        if cfg.sources.contains_key(&source) {
            bail!("source {source:?} already exists in {}", config_path.display());
        }

        let _ = enable_privileges();
        let _com = ComGuard::init()?;

        match (volume, disk) {
            (Some(vol), None) => {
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
            (None, Some(disk_sel)) => {
                let norm_disk = normalize_disk_selector(&disk_sel)?;
                let existing_disks: Vec<(String, String)> =
                    cfg.sources.iter().filter_map(|(k, v)| v.disk.as_ref().map(|d| (k.clone(), d.clone()))).collect();
                cfg.sources.insert(
                    source.clone(),
                    SourceConfig {
                        volume: None,
                        disk: Some(norm_disk.clone()),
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
            _ => bail!("specify either --volume or --disk"),
        }

        notify_service_reload()
    }

    pub fn cmd_remove(config_path: &Path, source: String) -> anyhow::Result<()> {
        let mut cfg = SvcConfig::load(config_path)?;
        if cfg.sources.remove(&source).is_none() {
            bail!("no source {source:?} in {}", config_path.display());
        }
        cfg.save_atomic(config_path)?;
        eprintln!("Removed source {source:?}.");
        notify_service_reload()
    }

    pub fn cmd_status() -> anyhow::Result<()> {
        let rows: Vec<SourceStatus> = admin_call_list(&CliReq::Status)?
            .into_iter()
            .filter_map(|r| match r {
                CliResp::SourceStatus(s) => Some(s),
                _ => None,
            })
            .collect();
        print!("{}", format_status_table(&rows));
        Ok(())
    }

    pub fn cmd_backup(config_path: &Path, source: String, standalone: bool) -> anyhow::Result<()> {
        check_name("source", &source).map_err(anyhow::Error::msg)?;
        if !standalone {
            match admin_call_one(&CliReq::RunBackup { source: source.clone() })? {
                CliResp::BackupDone { source, snapshot, mode, blocks_sent, blocks_discarded, bytes_sent } => {
                    print_backup_done(&source, &snapshot, &mode, blocks_sent, blocks_discarded, bytes_sent);
                    return Ok(());
                }
                other => bail!("unexpected backup reply from strata-svc: {other:?}"),
            }
        }

        let cfg = SvcConfig::load(config_path)?;
        let seed = load_seed_file(&cfg.key_file)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let _ctrl = ConsoleCtrlGuard::install(Arc::clone(&cancel));
        let _com = ComGuard::init()?;

        let (prev_cbt, prev_part_cbt) = match PersistedScheduleState::load(&cfg.state_dir) {
            Ok(st) => match st.sources.get(&source) {
                Some(s) => (s.cbt.clone(), s.partition_cbt.clone()),
                None => (None, BTreeMap::new()),
            },
            Err(e) => {
                log::warn!("ignoring unreadable schedule state in {}: {e:#}", cfg.state_dir.display());
                (None, BTreeMap::new())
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

        let (backup_res, aborted_next, aborted_part_epochs) = match cfg.source(&source)?.target()? {
            SourceTarget::Volume(_) => {
                let mut tracker = KernelCbtTracker::open(prev_cbt);
                let res = backup_volume_source_with(&cfg, &source, &mut tracker, &cancel, |prepared| {
                    with_direct_session(&conn, Arc::clone(&cancel), |session| {
                        prepared.execute(session, DEFAULT_CHECKPOINT_BYTES)
                    })
                });
                (res, tracker.aborted_next_epoch_id(), BTreeMap::new())
            }
            SourceTarget::Disk(_) => {
                let mut tracker = KernelCbtTracker::open_disk(prev_part_cbt);
                let res = backup_disk_source_with(&cfg, &source, &mut tracker, &cancel, |prepared| {
                    with_direct_session(&conn, Arc::clone(&cancel), |session| {
                        prepared.execute(session, DEFAULT_CHECKPOINT_BYTES)
                    })
                });
                (res, None, tracker.aborted_partition_epochs().clone())
            }
        };

        // Persist updated CBT state only when strata-svc is stopped so standalone runs do not
        // clobber live in-memory daemon state, reloading schedule.json right before writing to
        // preserve concurrent standalone runs for other sources.
        let svc_stopped = !pipe::admin_pipe_exists(ADMIN_PIPE_NAME);

        let out = match backup_res {
            Ok(out) => out,
            Err(e) => {
                if svc_stopped {
                    if let Some(next_epoch_id) = aborted_next {
                        update_standalone_schedule_state(
                            &cfg.state_dir,
                            "aborted standalone CBT epoch advance",
                            |latest| latest.advance_aborted_cbt_epoch(&source, next_epoch_id),
                        );
                    }
                    if !aborted_part_epochs.is_empty() {
                        update_standalone_schedule_state(
                            &cfg.state_dir,
                            "aborted standalone disk CBT epoch advance",
                            |latest| latest.advance_aborted_partition_cbt_epochs(&source, &aborted_part_epochs),
                        );
                    }
                }
                return Err(e);
            }
        };

        let mode = out.mode_str();
        if svc_stopped {
            update_standalone_schedule_state(&cfg.state_dir, "standalone schedule state", |latest| {
                latest.record_success(
                    &source,
                    out.snapshot.clone(),
                    Some(mode.to_string()),
                    out.cbt_state.clone(),
                    out.partition_cbt.clone(),
                    out.last_boot_id,
                    unix_now(),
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
        let rows = if conn.has_direct_override() {
            let resolved = resolve_direct_conn(config_path, conn)?;
            let cancel = Arc::new(AtomicBool::new(false));
            let _ctrl = ConsoleCtrlGuard::install(Arc::clone(&cancel));
            with_direct_session(&resolved, cancel, |s| s.list_sources())?
        } else {
            admin_call_list(&CliReq::ListSources)?
                .into_iter()
                .filter_map(|r| match r {
                    CliResp::Source(s) => Some(s),
                    _ => None,
                })
                .collect()
        };
        print!("{}", format_sources_table(&rows));
        Ok(())
    }

    pub fn cmd_snapshots(config_path: &Path, source: String, conn: &ConnectArgs) -> anyhow::Result<()> {
        check_name("source", &source).map_err(anyhow::Error::msg)?;
        let rows: Vec<SnapshotInfo> = if conn.has_direct_override() {
            let resolved = resolve_direct_conn(config_path, conn)?;
            let cancel = Arc::new(AtomicBool::new(false));
            let _ctrl = ConsoleCtrlGuard::install(Arc::clone(&cancel));
            with_direct_session(&resolved, cancel, |s| s.list_snapshots(&source))?
        } else {
            admin_call_list(&CliReq::ListSnapshots { source })?
                .into_iter()
                .filter_map(|r| match r {
                    CliResp::Snapshot(s) => Some(s),
                    _ => None,
                })
                .collect()
        };
        print!("{}", format_snapshots_table(&rows));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cmd_restore(
        config_path: &Path,
        source: String,
        snapshot: String,
        to: String,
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
        let target_spec = parse_restore_target(&to)?;
        if matches!(target_spec, RestoreTargetSpec::Volume(_) | RestoreTargetSpec::Disk(_)) && !yes {
            bail!("restoring to raw device {to:?} overwrites all data on the target; pass --yes to confirm");
        }
        if replace && !yes {
            bail!("--replace rebases server backup history; pass --yes to confirm");
        }
        if replace && conn.restore_token.is_some() {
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

        let resolved = resolve_direct_conn(config_path, conn)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let _ctrl = ConsoleCtrlGuard::install(Arc::clone(&cancel));

        with_direct_session(&resolved, Arc::clone(&cancel), |session| {
            if replace && session.role() == Role::RestoreOnly {
                bail!(
                    "--replace requires a ReadWrite key to rebase server history; \
                     restore without --replace or authenticate with a ReadWrite key"
                );
            }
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
                            "refusing to restore Block volume source {source:?} onto raw physical disk {to:?}; \
                             restore to a volume or image file instead"
                        );
                    }
                    if partition.is_some() {
                        bail!("--partition only applies to Disk sources, not Block volume source {source:?}");
                    }
                    let stats = match &target_spec {
                        RestoreTargetSpec::Volume(vol) => {
                            let _ = enable_privileges();
                            let mut target = VolumeRestoreTarget::open(vol)?.with_cancel(Arc::clone(&cancel));
                            run_block_restore(
                                session,
                                &source,
                                &snap_name,
                                &mut target,
                                delta,
                                verify,
                                replace,
                                &cancel,
                            )?
                        }
                        RestoreTargetSpec::File(path) => {
                            let mut target = FileRestoreTarget::new(path.clone(), Arc::clone(&cancel));
                            run_block_restore(
                                session,
                                &source,
                                &snap_name,
                                &mut target,
                                delta,
                                verify,
                                replace,
                                &cancel,
                            )?
                        }
                        RestoreTargetSpec::Disk(_) => unreachable!(),
                    };
                    let verified = if verify { ", verified=ok" } else { "" };
                    println!(
                        "Restored {source}@{snap_name} -> {to} (size={} B, written={}, discarded={}, unchanged={}{verified})",
                        stats.size_bytes, stats.blocks_written, stats.blocks_discarded, stats.blocks_unchanged
                    );
                }
                SourceKind::Disk => {
                    match (&target_spec, partition.as_deref()) {
                        (RestoreTargetSpec::Disk(disk_num), None) => {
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

                            let opts = DiskRestoreOptions {
                                mode: if delta { DiskRestoreMode::Delta } else { DiskRestoreMode::Full },
                                verify,
                                keep_guids,
                                run_post_restore: !no_bcd,
                            };
                            let st =
                                run_disk_restore(session, &source, &snap_name, &mut backend, &opts, replace, &cancel)?;

                            // Complete CBT baseline reset (Delta) or release guards (Full, failing closed
                            // to `RESYNC_REQUIRED` via `EvtFileCleanup`) strictly BEFORE `backend` unlocks.
                            if opts.mode == DiskRestoreMode::Delta {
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
                        (RestoreTargetSpec::Volume(vol), Some(part_name)) => {
                            let _ = enable_privileges();
                            let mut target = VolumeRestoreTarget::open(vol)?.with_cancel(Arc::clone(&cancel));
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
                            let verified = if verify { ", verified=ok" } else { "" };
                            println!(
                                "Restored {source}/{part_name}@{snap_name} -> {to} (size={} B, written={}, discarded={}, unchanged={}{verified})",
                                stats.size_bytes, stats.blocks_written, stats.blocks_discarded, stats.blocks_unchanged
                            );
                        }
                        (RestoreTargetSpec::File(path), Some(part_name)) => {
                            let mut target = FileRestoreTarget::new(path.clone(), Arc::clone(&cancel));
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

    pub fn cmd_reload() -> anyhow::Result<()> {
        match admin_call_one(&CliReq::ReloadConfig)? {
            CliResp::Ok => {
                println!("Reloaded strata-svc configuration.");
                Ok(())
            }
            other => bail!("unexpected reload reply from strata-svc: {other:?}"),
        }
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
            DriverCmd::Status => cmd_driver_status(config_path),
        }
    }

    fn flatten_err(e: &anyhow::Error) -> String {
        format!("{e:#}").replace(['\r', '\n'], " ")
    }

    fn print_driver_volume_row(client: &KernelCbtClient, label: &str, target_display: &str, vol_ref: &str) {
        let guid_res = refusals::resolve_volume_guid(vol_ref)
            .or_else(|e| normalize_volume(vol_ref).ok().filter(|v| v.starts_with(r"\\?\Volume{")).ok_or(e));
        let resolved = guid_res.and_then(|guid| KernelCbtClient::resolve_nt_device_name(&guid));
        let nt_name = match resolved {
            Ok(n) => n,
            Err(e) => {
                println!(
                    "{:<20} {:<16} {:<26} {:<12} {:<10} {:<8} {:<14} {:<8} resolve-error: {}",
                    label,
                    target_display,
                    "-",
                    "error",
                    "-",
                    "-",
                    "-",
                    "-",
                    flatten_err(&e),
                );
                return;
            }
        };
        match client.query_volume_optional(&nt_name) {
            Ok(Some(v)) => {
                let vstate = if (v.volume_flags & STRATA_VOL_FLAG_TRACKING) != 0 { "tracking" } else { "idle" };
                println!(
                    "{:<20} {:<16} {:<26} {:<12} {:<10} {:<8} {:<14} {:<8} {}",
                    label,
                    target_display,
                    nt_name,
                    vstate,
                    v.instance_id,
                    v.current_epoch_id,
                    v.volume_size_bytes,
                    v.volsnap_flush_seq,
                    format_volume_flags(v.volume_flags),
                );
            }
            Ok(None) => {
                println!(
                    "{:<20} {:<16} {:<26} {:<12} {:<10} {:<8} {:<14} {:<8} -",
                    label, target_display, nt_name, "not-tracked", "-", "-", "-", "-"
                );
            }
            Err(e) => {
                println!(
                    "{:<20} {:<16} {:<26} {:<12} {:<10} {:<8} {:<14} {:<8} query-error: {}",
                    label,
                    target_display,
                    nt_name,
                    "error",
                    "-",
                    "-",
                    "-",
                    "-",
                    flatten_err(&e),
                );
            }
        }
    }

    fn cmd_driver_status(config_path: &Path) -> anyhow::Result<()> {
        let Some(client) = KernelCbtClient::open_optional(true)
            .context("opening strata-drv control device (requires Administrator privileges)")?
        else {
            println!("driver:           not installed (\\\\.\\MesaStrataCbt unavailable)");
            return Ok(());
        };

        let info = client.driver_info()?;
        println!("driver:           strata_drv (ABI v{})", info.abi_version);
        println!("state:            {}", driver_state_str(info.driver_flags));
        println!("flags:            {}", format_driver_flags(info.driver_flags));
        println!("BootId:           {}", format_boot_id(&info.boot_id));
        println!("BootStrikeCount:  {}", info.boot_strike_count);
        println!("attached_volumes: {}", info.attached_volume_count);
        if (info.driver_flags & STRATA_DRV_FLAG_PASSTHROUGH) != 0 {
            let mut notes = Vec::new();
            if (info.driver_flags & STRATA_DRV_FLAG_DISABLED_REG) != 0 {
                notes.push("DisableTracking=1 in registry (clear to 0 and reboot to re-enable)");
            }
            if (info.driver_flags & STRATA_DRV_FLAG_STRIKE_TRIPPED) != 0 {
                notes.push("3-strike boot guard tripped (start MesaStrata to reset BootStrikeCount, then reboot)");
            }
            let note = if notes.is_empty() {
                "passthrough active; backups will use Model 1A full resync".to_string()
            } else {
                notes.join("; ")
            };
            println!("note:             {note}");
        }

        let cfg = match SvcConfig::load(config_path) {
            Ok(c) => c,
            Err(e) => {
                println!("sources:          unavailable ({})", flatten_err(&e));
                return Ok(());
            }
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
        for (name, src) in &cfg.sources {
            match src.target() {
                Ok(SourceTarget::Volume(vol)) => {
                    let target_display = normalize_volume(vol).unwrap_or_else(|_| vol.to_string());
                    print_driver_volume_row(&client, name, &target_display, vol);
                }
                Ok(SourceTarget::Disk(sel)) => {
                    let disk_display = src.status_target();
                    let probed =
                        resolve_disk_selector(sel).and_then(|(disk_num, is_sys)| probe_disk_layout(disk_num, is_sys));
                    let probed = match probed {
                        Ok(p) => p,
                        Err(e) => {
                            println!(
                                "{:<20} {:<16} {:<26} {:<12} {:<10} {:<8} {:<14} {:<8} probe-error: {}",
                                name,
                                disk_display,
                                "-",
                                "error",
                                "-",
                                "-",
                                "-",
                                "-",
                                flatten_err(&e),
                            );
                            continue;
                        }
                    };
                    let mut printed = false;
                    for part in &probed.layout.partitions {
                        let is_cbt_fs = part
                            .filesystem
                            .as_deref()
                            .is_some_and(|f| f.eq_ignore_ascii_case("NTFS") || f.eq_ignore_ascii_case("ReFS"))
                            || part.role == PartitionRole::WindowsOs;
                        let Some(vol_guid) = part.backup_volume_guid.as_deref().filter(|_| is_cbt_fs) else {
                            continue;
                        };
                        printed = true;
                        let mount_display = probed
                            .volumes
                            .iter()
                            .find(|v| v.volume_guid.eq_ignore_ascii_case(vol_guid))
                            .and_then(|v| v.mount_points.first())
                            .cloned()
                            .unwrap_or_else(|| part.part_name.clone());
                        let label = format!("{name}/{}", part.part_name);
                        print_driver_volume_row(&client, &label, &mount_display, vol_guid);
                    }
                    if !printed {
                        println!(
                            "{:<20} {:<16} {:<26} {:<12} {:<10} {:<8} {:<14} {:<8} no NTFS/ReFS partitions",
                            name, disk_display, "-", "resync-only", "-", "-", "-", "-"
                        );
                    }
                }
                Err(e) => {
                    println!(
                        "{:<20} {:<16} {:<26} {:<12} {:<10} {:<8} {:<14} {:<8} config-error: {}",
                        name,
                        "-",
                        "-",
                        "error",
                        "-",
                        "-",
                        "-",
                        "-",
                        flatten_err(&e),
                    );
                }
            }
        }
        Ok(())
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
            let path = match key_file {
                Some(p) => p,
                None => {
                    SvcConfig::load(&cli.config).map(|c| c.key_file).unwrap_or_else(|_| PathBuf::from(DEFAULT_KEY_FILE))
                }
            };
            let seed = load_seed_file(&path)?;
            println!("{}", seed.public_key().encode());
            Ok(())
        }
        #[cfg(windows)]
        Cmd::Init { server, server_pubkey, name, compression, key_file, state_dir } => {
            win_cli::cmd_init(&cli.config, server, server_pubkey, name, compression, key_file, state_dir)
        }
        #[cfg(windows)]
        Cmd::Add { source, volume, disk, interval, stale_after, block_size, exclude } => {
            win_cli::cmd_add(&cli.config, source, volume, disk, interval, stale_after, block_size, exclude)
        }
        #[cfg(windows)]
        Cmd::Remove { source } => win_cli::cmd_remove(&cli.config, source),
        #[cfg(windows)]
        Cmd::Status => win_cli::cmd_status(),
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
        Cmd::Reload => win_cli::cmd_reload(),
        #[cfg(windows)]
        Cmd::Service { action } => win_cli::cmd_service(&cli.config, action),
        #[cfg(windows)]
        Cmd::Driver { action } => win_cli::cmd_driver(&cli.config, action),
        #[cfg(not(windows))]
        Cmd::Driver { action: DriverCmd::Status } => {
            println!("strata-drv is Windows-only (kernel CBT driver is not available on this platform).");
            Ok(())
        }
        #[cfg(not(windows))]
        other => {
            let _ = (&cli.config, other);
            bail!("this strata-cli subcommand is only supported on Windows")
        }
    }
}
