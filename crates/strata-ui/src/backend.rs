// SPDX-License-Identifier: CC0-1.0

//! Portable UI backend abstraction (`UiBackend`) and Windows named-pipe / UAC elevation
//! implementation (`WindowsBackend`).

use serde::{Deserialize, Serialize};
use strata_proto::msg::SnapshotInfo;
use strata_svc::ipc::{ActivityEvent, DriverSummary, DriverVolumeInfo, ServiceSummary, SourceStatus};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum ExportJobState {
    #[default]
    Idle,
    Running {
        #[serde(rename = "targetDir")]
        target_dir: String,
    },
    Done {
        #[serde(rename = "targetDir")]
        target_dir: String,
        summary: String,
    },
    Failed {
        #[serde(rename = "targetDir")]
        target_dir: String,
        error: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    pub service_reachable: bool,
    pub service_error: Option<String>,
    pub service: Option<ServiceSummary>,
    pub sources: Vec<SourceStatus>,
    pub driver: Option<DriverSummary>,
    pub driver_volumes: Vec<DriverVolumeInfo>,
    pub events: Vec<ActivityEvent>,
    pub export_job: ExportJobState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionOutcome {
    Accepted(String),
    Completed(String),
    ElevationRequired,
    Cancelled,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotOutcome {
    Ok(Vec<SnapshotInfo>),
    ElevationRequired,
    Busy(String),
    Failed(String),
}

pub trait UiBackend: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn fetch_dashboard(&self) -> DashboardSnapshot;
    fn fetch_snapshots(&self, source: &str) -> SnapshotOutcome;
    fn trigger_backup(&self, source: &str) -> ActionOutcome;
    fn reload_config(&self) -> ActionOutcome;
    fn export_recovery(&self, target_dir: &str, include_drivers: bool) -> ActionOutcome;
    fn open_admin_dashboard(&self) -> ActionOutcome;
    fn begin_shutdown(&self) {}
}

#[cfg(any(windows, test))]
const MAX_CONCURRENT_BACKUP_TRIGGERS: usize = 4;

#[cfg(any(windows, test))]
#[derive(Default)]
struct BackupTriggerSlots {
    active: std::sync::Mutex<std::collections::HashSet<String>>,
}

#[cfg(any(windows, test))]
struct BackupTriggerGuard {
    slots: std::sync::Arc<BackupTriggerSlots>,
    source: String,
}

#[cfg(any(windows, test))]
impl BackupTriggerSlots {
    fn try_acquire(self: &std::sync::Arc<Self>, source: &str) -> Result<BackupTriggerGuard, String> {
        let mut active = self.active.lock().unwrap_or_else(|p| p.into_inner());
        if active.contains(source) {
            return Err(format!("backup trigger for '{source}' is already in progress"));
        }
        if active.len() >= MAX_CONCURRENT_BACKUP_TRIGGERS {
            return Err("too many backup triggers in progress; wait a moment and retry".to_string());
        }
        active.insert(source.to_string());
        Ok(BackupTriggerGuard { slots: std::sync::Arc::clone(self), source: source.to_string() })
    }
}

#[cfg(any(windows, test))]
impl Drop for BackupTriggerGuard {
    fn drop(&mut self) {
        let mut active = self.slots.active.lock().unwrap_or_else(|p| p.into_inner());
        active.remove(&self.source);
    }
}

#[cfg(windows)]
mod win_impl {
    use std::mem::size_of;
    use std::path::{Path, PathBuf};
    use std::ptr::null;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use anyhow::{Context, bail};
    use strata_proto::local::ConnSemaphore;
    use strata_svc::config::default_config_path;
    use strata_svc::ipc::ADMIN_PIPE_NAME;
    use strata_svc::recovery::{PNPUTIL_TIMEOUT, export_recovery_bundle};
    use strata_svc::win::pipe::{
        is_pipe_access_denied, pipe_exists, query_driver_status, query_recent_events, query_snapshots, query_status,
        request_reload, trigger_backup,
    };
    use strata_svc::win::{OwnedHandle, last_win32_error, open_process_token, to_wide, to_wide_os, win32_io_error};
    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    use super::{ActionOutcome, BackupTriggerSlots, DashboardSnapshot, ExportJobState, SnapshotOutcome, UiBackend};
    use crate::state::{quote_win32_arg, validate_source_name, validate_target_dir};
    use crate::win::ComStaGuard;

    // Bounded synchronous wait for fast `strata reload` after UAC approval so the UI gets an immediate outcome.
    const RELOAD_SYNC_WAIT: Duration = Duration::from_secs(4);
    // Cap concurrent snapshot queries well below `MAX_HTTP_CONNS = 8` so stalled server RPCs cannot starve `/api/state`.
    const MAX_CONCURRENT_SNAPSHOT_QUERIES: usize = 2;
    const WATCH_POLL_MS: u32 = 100;
    // Allow `pnputil`'s timeout plus driver-tree copy / startup headroom before detaching an elevated child watcher.
    const EXPORT_WATCH_TIMEOUT: Duration = Duration::from_secs(PNPUTIL_TIMEOUT.as_secs() + 120);
    // Upper bound for detached elevated `strata backup` watchers; shutdown still cancels within `WATCH_POLL_MS`.
    const BACKUP_WATCH_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
    // Keep tray exit well inside the WiX `util:CloseApplication` 5s `WM_CLOSE` budget.
    const EXPORT_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

    fn detect_process_elevation() -> bool {
        let Ok(token) = open_process_token(None, TOKEN_QUERY) else {
            return false;
        };
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        // SAFETY: `token` is valid with `TOKEN_QUERY`; `elevation` matches `TokenElevation` output size.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw(),
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        };
        ok != 0 && elevation.TokenIsElevated != 0
    }

    fn resolve_sibling_strata_cli() -> anyhow::Result<PathBuf> {
        let cur = std::env::current_exe().context("locating current strata-ui executable")?;
        let dir = cur.parent().context("strata-ui executable has no parent directory")?;
        for name in ["strata.exe", "strata-cli.exe"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        bail!("sibling strata.exe not found next to {}", cur.display())
    }

    enum ShellExecError {
        Cancelled,
        Failed(String),
    }

    fn shell_execute_elevated(exe: &Path, args: &[&str], show_cmd: i32) -> Result<Option<OwnedHandle>, ShellExecError> {
        if args.iter().any(|a| a.contains('\0')) {
            return Err(ShellExecError::Failed("elevated command argument contains NUL".to_string()));
        }
        let _com = ComStaGuard::enter();
        let verb_w = to_wide("runas");
        let file_w = to_wide_os(exe.as_os_str());
        let dir_w = exe.parent().filter(|p| !p.as_os_str().is_empty()).map(|p| to_wide_os(p.as_os_str()));
        let params = args.iter().map(|a| quote_win32_arg(a)).collect::<Vec<_>>().join(" ");
        let params_w = to_wide(&params);

        let mut sei = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC,
            lpVerb: verb_w.as_ptr(),
            lpFile: file_w.as_ptr(),
            lpParameters: if params.is_empty() { null() } else { params_w.as_ptr() },
            lpDirectory: dir_w.as_ref().map_or(null(), |d| d.as_ptr()),
            nShow: show_cmd,
            ..Default::default()
        };

        // SAFETY: `verb_w`, `file_w`, `params_w`, and `dir_w` remain live NUL-terminated UTF-16 buffers across the call.
        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err = last_win32_error();
            if err == ERROR_CANCELLED {
                return Err(ShellExecError::Cancelled);
            }
            return Err(ShellExecError::Failed(format!(
                "ShellExecuteExW({}) failed: {}",
                exe.display(),
                win32_io_error(err)
            )));
        }
        // SAFETY: `SEE_MASK_NOCLOSEPROCESS` transfers ownership of `sei.hProcess` (if non-null) to us.
        Ok(unsafe { OwnedHandle::from_raw(sei.hProcess) })
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ProcessWait {
        Exited(u32),
        TimedOut,
        Cancelled,
        Failed,
    }

    fn wait_process_exit_code(handle: &OwnedHandle, timeout_ms: u32) -> ProcessWait {
        // SAFETY: `handle` is an open process handle from `ShellExecuteExW`.
        let wait = unsafe { WaitForSingleObject(handle.as_raw(), timeout_ms) };
        if wait == WAIT_TIMEOUT {
            return ProcessWait::TimedOut;
        }
        if wait != WAIT_OBJECT_0 {
            return ProcessWait::Failed;
        }
        let mut code = 0u32;
        // SAFETY: `handle` is valid and signaled; `code` is a valid out-pointer.
        if unsafe { GetExitCodeProcess(handle.as_raw(), &mut code) } != 0 {
            ProcessWait::Exited(code)
        } else {
            ProcessWait::Failed
        }
    }

    fn wait_process_exit_code_bounded(handle: &OwnedHandle, timeout: Duration, cancel: &AtomicBool) -> ProcessWait {
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.load(Ordering::Acquire) {
                return ProcessWait::Cancelled;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return ProcessWait::TimedOut;
            }
            let slice_ms = rem.as_millis().min(u128::from(WATCH_POLL_MS)) as u32;
            match wait_process_exit_code(handle, slice_ms.max(1)) {
                ProcessWait::TimedOut => continue,
                other => return other,
            }
        }
    }

    fn offline_snapshot(err: anyhow::Error, export_job: ExportJobState) -> DashboardSnapshot {
        DashboardSnapshot {
            service_reachable: false,
            service_error: Some(format!("{err:#}")),
            service: None,
            sources: Vec::new(),
            driver: None,
            driver_volumes: Vec::new(),
            events: Vec::new(),
            export_job,
        }
    }

    #[derive(Default)]
    struct ExportJobSlot {
        busy: bool,
        shutting_down: bool,
        worker_active: bool,
        state: ExportJobState,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    struct ExportJobGuard {
        slot: Arc<(Mutex<ExportJobSlot>, Condvar)>,
        target_dir: String,
        running: bool,
        finished: bool,
    }

    impl ExportJobGuard {
        fn new(slot: Arc<(Mutex<ExportJobSlot>, Condvar)>, target_dir: String) -> Self {
            Self { slot, target_dir, running: false, finished: false }
        }

        fn try_mark_running(&mut self) -> bool {
            let (lock, cv) = &*self.slot;
            let mut slot = lock.lock().unwrap_or_else(|p| p.into_inner());
            if slot.shutting_down {
                slot.busy = false;
                self.finished = true;
                cv.notify_all();
                return false;
            }
            slot.state = ExportJobState::Running { target_dir: self.target_dir.clone() };
            slot.worker_active = true;
            self.running = true;
            true
        }

        fn cancel(mut self) {
            let (lock, cv) = &*self.slot;
            let mut slot = lock.lock().unwrap_or_else(|p| p.into_inner());
            slot.busy = false;
            slot.worker_active = false;
            cv.notify_all();
            self.finished = true;
        }

        fn complete(mut self, next: ExportJobState) {
            let (lock, cv) = &*self.slot;
            let mut slot = lock.lock().unwrap_or_else(|p| p.into_inner());
            slot.state = next;
            slot.busy = false;
            slot.worker_active = false;
            cv.notify_all();
            self.finished = true;
        }
    }

    impl Drop for ExportJobGuard {
        fn drop(&mut self) {
            if !self.finished {
                let (lock, cv) = &*self.slot;
                let mut slot = lock.lock().unwrap_or_else(|p| p.into_inner());
                slot.busy = false;
                slot.worker_active = false;
                if self.running {
                    slot.state = ExportJobState::Failed {
                        target_dir: self.target_dir.clone(),
                        error: "recovery export worker terminated unexpectedly".to_string(),
                    };
                }
                cv.notify_all();
            }
        }
    }

    pub struct WindowsBackend {
        elevated: bool,
        snapshot_sem: Arc<ConnSemaphore>,
        backup_slots: Arc<BackupTriggerSlots>,
        shutdown: Arc<AtomicBool>,
        export_job: Arc<(Mutex<ExportJobSlot>, Condvar)>,
    }

    impl WindowsBackend {
        pub fn new() -> Self {
            Self {
                elevated: detect_process_elevation(),
                snapshot_sem: ConnSemaphore::new(MAX_CONCURRENT_SNAPSHOT_QUERIES),
                backup_slots: Arc::new(BackupTriggerSlots::default()),
                shutdown: Arc::new(AtomicBool::new(false)),
                export_job: Arc::new((Mutex::new(ExportJobSlot::default()), Condvar::new())),
            }
        }

        fn current_export_job(&self) -> ExportJobState {
            self.export_job.0.lock().unwrap_or_else(|p| p.into_inner()).state.clone()
        }

        fn begin_export_job(&self, target_dir: &str) -> Result<ExportJobGuard, ActionOutcome> {
            let prev_worker = {
                let mut slot = self.export_job.0.lock().unwrap_or_else(|p| p.into_inner());
                if slot.shutting_down || self.shutdown.load(Ordering::Acquire) {
                    return Err(ActionOutcome::Failed("application is shutting down".to_string()));
                }
                if slot.busy || slot.worker_active {
                    return Err(ActionOutcome::Failed("a recovery media export is already in progress".to_string()));
                }
                slot.busy = true;
                slot.worker.take()
            };
            if let Some(handle) = prev_worker {
                let _ = handle.join();
            }
            Ok(ExportJobGuard::new(Arc::clone(&self.export_job), target_dir.to_string()))
        }

        fn attach_export_worker(&self, handle: std::thread::JoinHandle<()>) {
            let mut slot = self.export_job.0.lock().unwrap_or_else(|p| p.into_inner());
            if !slot.worker_active {
                drop(slot);
                let _ = handle.join();
            } else {
                slot.worker = Some(handle);
            }
        }
    }

    impl Default for WindowsBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl UiBackend for WindowsBackend {
        fn is_elevated(&self) -> bool {
            self.elevated
        }

        fn fetch_dashboard(&self) -> DashboardSnapshot {
            let export_job = self.current_export_job();
            let status = match query_status() {
                Ok(st) => st,
                Err(e) => return offline_snapshot(e, export_job),
            };

            let (driver, driver_volumes) = match query_driver_status() {
                Ok(drv) => (Some(drv.driver), drv.volumes),
                Err(e) => return offline_snapshot(e, export_job),
            };

            let events = match query_recent_events() {
                Ok(ev) => ev,
                Err(e) => return offline_snapshot(e, export_job),
            };

            DashboardSnapshot {
                service_reachable: true,
                service_error: None,
                service: Some(status.service),
                sources: status.sources,
                driver,
                driver_volumes,
                events,
                export_job,
            }
        }

        fn fetch_snapshots(&self, source: &str) -> SnapshotOutcome {
            if !validate_source_name(source) {
                return SnapshotOutcome::Failed("invalid source name".to_string());
            }
            if !self.elevated {
                return SnapshotOutcome::ElevationRequired;
            }
            let Some(_permit) = self.snapshot_sem.try_acquire() else {
                return SnapshotOutcome::Busy(
                    "too many concurrent snapshot queries; wait a moment and retry".to_string(),
                );
            };
            match query_snapshots(source) {
                Ok(snaps) => SnapshotOutcome::Ok(snaps),
                Err(e) if is_pipe_access_denied(&e) => SnapshotOutcome::ElevationRequired,
                Err(e) => SnapshotOutcome::Failed(format!("{e:#}")),
            }
        }

        fn trigger_backup(&self, source: &str) -> ActionOutcome {
            if !validate_source_name(source) {
                return ActionOutcome::Failed("invalid source name".to_string());
            }
            if self.shutdown.load(Ordering::Acquire) {
                return ActionOutcome::Failed("application is shutting down".to_string());
            }
            let guard = match self.backup_slots.try_acquire(source) {
                Ok(guard) => guard,
                Err(msg) => return ActionOutcome::Failed(msg),
            };
            let source_owned = source.to_string();
            if self.elevated {
                if !pipe_exists(ADMIN_PIPE_NAME) {
                    return ActionOutcome::Failed("MesaStrata service is not running".to_string());
                }
                match std::thread::Builder::new().name("strata-ui-backup".to_string()).spawn(move || {
                    let _guard = guard;
                    if let Err(e) = trigger_backup(&source_owned) {
                        log::warn!("backup trigger for '{source_owned}' failed: {e:#}");
                    }
                }) {
                    Ok(_) => return ActionOutcome::Accepted(format!("Backup started for '{source}'")),
                    Err(e) => return ActionOutcome::Failed(format!("failed to start backup worker: {e}")),
                }
            }

            let cli = match resolve_sibling_strata_cli() {
                Ok(p) => p,
                Err(e) => return ActionOutcome::Failed(format!("{e:#}")),
            };
            match shell_execute_elevated(&cli, &["backup", source], SW_HIDE) {
                Ok(Some(handle)) => {
                    let shutdown = Arc::clone(&self.shutdown);
                    match std::thread::Builder::new().name("strata-ui-backup".to_string()).spawn(move || {
                        let _guard = guard;
                        match wait_process_exit_code_bounded(&handle, BACKUP_WATCH_TIMEOUT, &shutdown) {
                            ProcessWait::Exited(0) | ProcessWait::Cancelled => {}
                            other => log::warn!("elevated strata backup '{source_owned}' ended with {other:?}"),
                        }
                    }) {
                        Ok(_) => ActionOutcome::Accepted(format!("Elevated backup started for '{source}'")),
                        Err(e) => ActionOutcome::Failed(format!("failed to watch backup worker: {e}")),
                    }
                }
                Ok(None) => ActionOutcome::Accepted(format!("Elevated backup started for '{source}'")),
                Err(ShellExecError::Cancelled) => ActionOutcome::Cancelled,
                Err(ShellExecError::Failed(msg)) => ActionOutcome::Failed(msg),
            }
        }

        fn reload_config(&self) -> ActionOutcome {
            if self.elevated {
                return match request_reload() {
                    Ok(()) => ActionOutcome::Completed("Configuration reloaded".to_string()),
                    Err(e) if is_pipe_access_denied(&e) => ActionOutcome::ElevationRequired,
                    Err(e) => ActionOutcome::Failed(format!("{e:#}")),
                };
            }

            let cli = match resolve_sibling_strata_cli() {
                Ok(p) => p,
                Err(e) => return ActionOutcome::Failed(format!("{e:#}")),
            };
            match shell_execute_elevated(&cli, &["reload"], SW_HIDE) {
                Ok(Some(handle)) => match wait_process_exit_code_bounded(&handle, RELOAD_SYNC_WAIT, &self.shutdown) {
                    ProcessWait::Exited(0) => ActionOutcome::Completed("Configuration reloaded".to_string()),
                    ProcessWait::Exited(code) => {
                        ActionOutcome::Failed(format!("strata reload exited with code {code}"))
                    }
                    ProcessWait::TimedOut => ActionOutcome::Accepted("Configuration reload in progress".to_string()),
                    ProcessWait::Cancelled | ProcessWait::Failed => {
                        ActionOutcome::Accepted("Configuration reload requested".to_string())
                    }
                },
                Ok(None) => ActionOutcome::Accepted("Configuration reload requested".to_string()),
                Err(ShellExecError::Cancelled) => ActionOutcome::Cancelled,
                Err(ShellExecError::Failed(msg)) => ActionOutcome::Failed(msg),
            }
        }

        fn export_recovery(&self, target_dir: &str, include_drivers: bool) -> ActionOutcome {
            let target_dir = target_dir.trim();
            if !validate_target_dir(target_dir) {
                return ActionOutcome::Failed("invalid target directory".to_string());
            }
            let mut guard = match self.begin_export_job(target_dir) {
                Ok(guard) => guard,
                Err(outcome) => return outcome,
            };

            let target_owned = target_dir.to_string();

            if self.elevated {
                let config_path = query_status()
                    .ok()
                    .map(|st| st.service.config_path)
                    .filter(|p| !p.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(default_config_path);
                if !guard.try_mark_running() {
                    return ActionOutcome::Cancelled;
                }
                let cancel = Arc::clone(&self.shutdown);
                match std::thread::Builder::new().name("strata-ui-export".to_string()).spawn(move || {
                    let result =
                        export_recovery_bundle(&config_path, Path::new(&target_owned), include_drivers, Some(&cancel));
                    let next = match result {
                        Ok(res) => {
                            let mut parts = vec!["strata-restore.exe".to_string(), "recovery.json".to_string()];
                            if let Some(note) = res.drivers_note {
                                parts.push(format!("drivers ({note})"));
                            } else if res.drivers_dir.is_some() {
                                parts.push("drivers/".to_string());
                            }
                            ExportJobState::Done {
                                target_dir: target_owned,
                                summary: format!("Exported {}", parts.join(", ")),
                            }
                        }
                        Err(e) => ExportJobState::Failed { target_dir: target_owned, error: format!("{e:#}") },
                    };
                    guard.complete(next);
                }) {
                    Ok(worker) => {
                        self.attach_export_worker(worker);
                        return ActionOutcome::Accepted(format!("Exporting recovery media to {target_dir}"));
                    }
                    Err(e) => return ActionOutcome::Failed(format!("failed to start export worker: {e}")),
                }
            }

            let cli = match resolve_sibling_strata_cli() {
                Ok(p) => p,
                Err(e) => {
                    let msg = format!("{e:#}");
                    guard.complete(ExportJobState::Failed { target_dir: target_owned, error: msg.clone() });
                    return ActionOutcome::Failed(msg);
                }
            };

            let default_cfg = default_config_path();
            let default_cfg_str = default_cfg.to_string_lossy();
            let non_default_cfg = query_status()
                .ok()
                .map(|st| st.service.config_path)
                .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case(&default_cfg_str));
            let config_arg = non_default_cfg.as_deref().map(|p| format!("--config={p}"));
            let to_arg = format!("--to={target_dir}");
            let mut args: Vec<&str> = Vec::with_capacity(4);
            if let Some(cfg_arg) = config_arg.as_deref() {
                args.push(cfg_arg);
            }
            args.push("export-recovery");
            args.push(&to_arg);
            if !include_drivers {
                args.push("--no-drivers");
            }

            match shell_execute_elevated(&cli, &args, SW_HIDE) {
                Ok(Some(handle)) => {
                    if !guard.try_mark_running() {
                        return ActionOutcome::Cancelled;
                    }
                    let cancel = Arc::clone(&self.shutdown);
                    match std::thread::Builder::new().name("strata-ui-export".to_string()).spawn(move || {
                        let next = match wait_process_exit_code_bounded(&handle, EXPORT_WATCH_TIMEOUT, &cancel) {
                            ProcessWait::Exited(0) => ExportJobState::Done {
                                target_dir: target_owned.clone(),
                                summary: format!("Exported recovery bundle to {target_owned}"),
                            },
                            ProcessWait::Exited(code) => ExportJobState::Failed {
                                target_dir: target_owned,
                                error: format!("strata export-recovery exited with code {code}"),
                            },
                            ProcessWait::TimedOut => ExportJobState::Failed {
                                target_dir: target_owned,
                                error: format!(
                                    "timed out waiting for strata export-recovery after {}s",
                                    EXPORT_WATCH_TIMEOUT.as_secs()
                                ),
                            },
                            ProcessWait::Cancelled => ExportJobState::Failed {
                                target_dir: target_owned,
                                error: "recovery export cancelled during shutdown".to_string(),
                            },
                            ProcessWait::Failed => ExportJobState::Failed {
                                target_dir: target_owned,
                                error: "unable to retrieve strata export-recovery exit status".to_string(),
                            },
                        };
                        guard.complete(next);
                    }) {
                        Ok(worker) => {
                            self.attach_export_worker(worker);
                            ActionOutcome::Accepted(format!("Elevated recovery export started for {target_dir}"))
                        }
                        Err(e) => ActionOutcome::Failed(format!("failed to watch export worker: {e}")),
                    }
                }
                Ok(None) => {
                    guard.complete(ExportJobState::Done {
                        target_dir: target_owned.clone(),
                        summary: format!("Launched recovery export for {target_owned}"),
                    });
                    ActionOutcome::Accepted(format!("Elevated recovery export started for {target_dir}"))
                }
                Err(ShellExecError::Cancelled) => {
                    guard.cancel();
                    ActionOutcome::Cancelled
                }
                Err(ShellExecError::Failed(msg)) => {
                    guard.complete(ExportJobState::Failed { target_dir: target_owned, error: msg.clone() });
                    ActionOutcome::Failed(msg)
                }
            }
        }

        fn open_admin_dashboard(&self) -> ActionOutcome {
            if self.elevated {
                return ActionOutcome::Completed("Already running in Admin Mode".to_string());
            }
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => return ActionOutcome::Failed(format!("locating strata-ui executable: {e}")),
            };
            match shell_execute_elevated(&exe, &["--open"], SW_SHOWNORMAL) {
                Ok(_proc_handle) => ActionOutcome::Accepted("Launching Admin Mode dashboard".to_string()),
                Err(ShellExecError::Cancelled) => ActionOutcome::Cancelled,
                Err(ShellExecError::Failed(msg)) => ActionOutcome::Failed(msg),
            }
        }

        fn begin_shutdown(&self) {
            self.shutdown.store(true, Ordering::Release);
            let (lock, cv) = &*self.export_job;
            let mut slot = lock.lock().unwrap_or_else(|p| p.into_inner());
            slot.shutting_down = true;
            let deadline = Instant::now() + EXPORT_SHUTDOWN_WAIT;
            while slot.worker_active {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (next, wait_res) = cv.wait_timeout(slot, rem).unwrap_or_else(|p| p.into_inner());
                slot = next;
                if wait_res.timed_out() {
                    break;
                }
            }
            let handle = (!slot.worker_active).then(|| slot.worker.take()).flatten();
            drop(slot);
            if let Some(handle) = handle {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(windows)]
pub use win_impl::WindowsBackend;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{BackupTriggerSlots, MAX_CONCURRENT_BACKUP_TRIGGERS};

    #[test]
    fn backup_trigger_slots_deduplicate_cap_and_release() {
        let slots = Arc::new(BackupTriggerSlots::default());
        let g0 = slots.try_acquire("src0").unwrap();
        assert!(slots.try_acquire("src0").is_err(), "duplicate in-flight source must be rejected");

        let mut guards = vec![g0];
        for i in 1..MAX_CONCURRENT_BACKUP_TRIGGERS {
            guards.push(slots.try_acquire(&format!("src{i}")).unwrap());
        }
        assert!(slots.try_acquire("overflow").is_err(), "global cap must reject concurrent trigger");

        guards.remove(0);
        assert!(slots.try_acquire("src0").is_ok(), "dropping guard must release slot for retry");
    }
}
