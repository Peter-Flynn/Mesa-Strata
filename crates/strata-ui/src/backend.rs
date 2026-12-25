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
}

#[cfg(windows)]
mod win_impl {
    use std::mem::size_of;
    use std::path::{Path, PathBuf};
    use std::ptr::null;
    use std::sync::{Arc, Mutex};

    use anyhow::{Context, bail};
    use strata_svc::config::DEFAULT_CONFIG_PATH;
    use strata_svc::ipc::{ADMIN_PIPE_NAME, DriverSummary};
    use strata_svc::recovery::export_recovery_bundle;
    use strata_svc::win::pipe::{
        is_pipe_access_denied, pipe_exists, query_driver_status, query_recent_events, query_snapshots, query_status,
        request_reload, trigger_backup,
    };
    use strata_svc::win::{OwnedHandle, last_win32_error, open_process_token, to_wide, to_wide_os, win32_io_error};
    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    use super::{ActionOutcome, DashboardSnapshot, ExportJobState, SnapshotOutcome, UiBackend};
    use crate::state::{quote_win32_arg, validate_source_name, validate_target_dir};
    use crate::win::ComStaGuard;

    // Bounded synchronous wait for fast `strata reload` after UAC approval so the UI gets an immediate outcome.
    const RELOAD_SYNC_WAIT_MS: u32 = 4_000;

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

    fn wait_process_exit_code(handle: &OwnedHandle, timeout_ms: u32) -> Option<u32> {
        // SAFETY: `handle` is an open process handle from `ShellExecuteExW`.
        let wait = unsafe { WaitForSingleObject(handle.as_raw(), timeout_ms) };
        if wait != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: `handle` is valid and signaled; `code` is a valid out-pointer.
        if unsafe { GetExitCodeProcess(handle.as_raw(), &mut code) } != 0 { Some(code) } else { None }
    }

    struct ExportJobGuard {
        job: Arc<Mutex<ExportJobState>>,
        target_dir: String,
        finished: bool,
    }

    impl ExportJobGuard {
        fn new(job: Arc<Mutex<ExportJobState>>, target_dir: String) -> Self {
            Self { job, target_dir, finished: false }
        }

        fn complete(mut self, next: ExportJobState) {
            *self.job.lock().unwrap_or_else(|p| p.into_inner()) = next;
            self.finished = true;
        }
    }

    impl Drop for ExportJobGuard {
        fn drop(&mut self) {
            if !self.finished {
                *self.job.lock().unwrap_or_else(|p| p.into_inner()) = ExportJobState::Failed {
                    target_dir: self.target_dir.clone(),
                    error: "recovery export worker terminated unexpectedly".to_string(),
                };
            }
        }
    }

    pub struct WindowsBackend {
        elevated: bool,
        export_job: Arc<Mutex<ExportJobState>>,
    }

    impl WindowsBackend {
        pub fn new() -> Self {
            Self { elevated: detect_process_elevation(), export_job: Arc::new(Mutex::new(ExportJobState::Idle)) }
        }

        fn current_export_job(&self) -> ExportJobState {
            self.export_job.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }

        fn begin_export_job(&self, target_dir: &str) -> Result<ExportJobState, ActionOutcome> {
            let mut guard = self.export_job.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(*guard, ExportJobState::Running { .. }) {
                return Err(ActionOutcome::Failed("a recovery media export is already in progress".to_string()));
            }
            let prev = guard.clone();
            *guard = ExportJobState::Running { target_dir: target_dir.to_string() };
            Ok(prev)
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
                Err(e) => {
                    return DashboardSnapshot {
                        service_reachable: false,
                        service_error: Some(format!("{e:#}")),
                        service: None,
                        sources: Vec::new(),
                        driver: None,
                        driver_volumes: Vec::new(),
                        events: Vec::new(),
                        export_job,
                    };
                }
            };

            let (driver, driver_volumes) = match query_driver_status() {
                Ok(drv) => (Some(drv.driver), drv.volumes),
                Err(e) => (
                    Some(DriverSummary {
                        available: false,
                        version: 0,
                        boot_id: None,
                        strike_count: 0,
                        disable_tracking: false,
                        model1b_configured: false,
                        model1b_bound: false,
                        model1b_loaded_on_boot: false,
                        model1b_slot_seq: 0,
                        model1b_persisted_volumes: 0,
                        error: Some(format!("{e:#}")),
                    }),
                    Vec::new(),
                ),
            };

            let events = query_recent_events().unwrap_or_default();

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
            let source_owned = source.to_string();
            if self.elevated {
                if !pipe_exists(ADMIN_PIPE_NAME) {
                    return ActionOutcome::Failed("MesaStrata service is not running".to_string());
                }
                std::thread::spawn(move || {
                    if let Err(e) = trigger_backup(&source_owned) {
                        log::warn!("backup trigger for '{source_owned}' failed: {e:#}");
                    }
                });
                return ActionOutcome::Accepted(format!("Backup started for '{source}'"));
            }

            let cli = match resolve_sibling_strata_cli() {
                Ok(p) => p,
                Err(e) => return ActionOutcome::Failed(format!("{e:#}")),
            };
            match shell_execute_elevated(&cli, &["backup", source], SW_HIDE) {
                Ok(Some(handle)) => {
                    std::thread::spawn(move || {
                        let code = wait_process_exit_code(&handle, INFINITE);
                        if code != Some(0) {
                            log::warn!("elevated strata backup '{source_owned}' exited with {code:?}");
                        }
                    });
                    ActionOutcome::Accepted(format!("Elevated backup started for '{source}'"))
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
                Ok(Some(handle)) => {
                    // SAFETY: `handle` is a valid process handle owned by us.
                    let wait = unsafe { WaitForSingleObject(handle.as_raw(), RELOAD_SYNC_WAIT_MS) };
                    if wait == WAIT_OBJECT_0 {
                        let mut code = 0u32;
                        // SAFETY: Process has exited; read exit code.
                        if unsafe { GetExitCodeProcess(handle.as_raw(), &mut code) } != 0 {
                            if code == 0 {
                                ActionOutcome::Completed("Configuration reloaded".to_string())
                            } else {
                                ActionOutcome::Failed(format!("strata reload exited with code {code}"))
                            }
                        } else {
                            ActionOutcome::Completed("Configuration reload finished".to_string())
                        }
                    } else if wait == WAIT_TIMEOUT {
                        ActionOutcome::Accepted("Configuration reload in progress".to_string())
                    } else {
                        ActionOutcome::Accepted("Configuration reload requested".to_string())
                    }
                }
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
            let prev_state = match self.begin_export_job(target_dir) {
                Ok(prev) => prev,
                Err(outcome) => return outcome,
            };

            let target_owned = target_dir.to_string();
            let job = Arc::clone(&self.export_job);

            if self.elevated {
                let config_path =
                    query_status().map(|st| st.service.config_path).unwrap_or_else(|_| DEFAULT_CONFIG_PATH.to_string());
                let guard = ExportJobGuard::new(Arc::clone(&job), target_owned.clone());
                if let Err(e) = std::thread::Builder::new().name("strata-ui-export".to_string()).spawn(move || {
                    let result =
                        export_recovery_bundle(Path::new(&config_path), Path::new(&target_owned), include_drivers);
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
                    return ActionOutcome::Failed(format!("failed to start export worker: {e}"));
                }
                return ActionOutcome::Accepted(format!("Exporting recovery media to {target_dir}"));
            }

            let cli = match resolve_sibling_strata_cli() {
                Ok(p) => p,
                Err(e) => {
                    let msg = format!("{e:#}");
                    *job.lock().unwrap_or_else(|p| p.into_inner()) =
                        ExportJobState::Failed { target_dir: target_owned, error: msg.clone() };
                    return ActionOutcome::Failed(msg);
                }
            };

            let non_default_cfg = query_status()
                .ok()
                .map(|st| st.service.config_path)
                .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case(DEFAULT_CONFIG_PATH));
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
                    let guard = ExportJobGuard::new(Arc::clone(&job), target_owned.clone());
                    if let Err(e) = std::thread::Builder::new().name("strata-ui-export".to_string()).spawn(move || {
                        let next = match wait_process_exit_code(&handle, INFINITE) {
                            Some(0) => ExportJobState::Done {
                                target_dir: target_owned.clone(),
                                summary: format!("Exported recovery bundle to {target_owned}"),
                            },
                            Some(code) => ExportJobState::Failed {
                                target_dir: target_owned,
                                error: format!("strata export-recovery exited with code {code}"),
                            },
                            None => ExportJobState::Failed {
                                target_dir: target_owned,
                                error: "unable to retrieve strata export-recovery exit status".to_string(),
                            },
                        };
                        guard.complete(next);
                    }) {
                        return ActionOutcome::Failed(format!("failed to watch export worker: {e}"));
                    }
                    ActionOutcome::Accepted(format!("Elevated recovery export started for {target_dir}"))
                }
                Ok(None) => {
                    *job.lock().unwrap_or_else(|p| p.into_inner()) = ExportJobState::Done {
                        target_dir: target_owned.clone(),
                        summary: format!("Launched recovery export for {target_owned}"),
                    };
                    ActionOutcome::Accepted(format!("Elevated recovery export started for {target_dir}"))
                }
                Err(ShellExecError::Cancelled) => {
                    *job.lock().unwrap_or_else(|p| p.into_inner()) = prev_state;
                    ActionOutcome::Cancelled
                }
                Err(ShellExecError::Failed(msg)) => {
                    *job.lock().unwrap_or_else(|p| p.into_inner()) =
                        ExportJobState::Failed { target_dir: target_owned, error: msg.clone() };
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
    }
}

#[cfg(windows)]
pub use win_impl::WindowsBackend;
