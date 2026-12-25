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
    use std::ptr::{null, null_mut};
    use std::sync::{Arc, Mutex};

    use anyhow::{Context, bail};
    use strata_svc::config::DEFAULT_CONFIG_PATH;
    use strata_svc::ipc::{ADMIN_PIPE_NAME, DriverSummary};
    use strata_svc::recovery::export_recovery_bundle;
    use strata_svc::win::pipe::{
        admin_pipe_exists, is_pipe_access_denied, query_driver_status, query_recent_events, query_snapshots,
        query_status, request_reload, trigger_backup,
    };
    use strata_svc::win::{OwnedHandle, last_os_error, last_win32_error, to_wide};
    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, HANDLE, S_FALSE, S_OK, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcessToken, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

    use super::{ActionOutcome, DashboardSnapshot, ExportJobState, SnapshotOutcome, UiBackend};
    use crate::state::{quote_win32_arg, validate_source_name, validate_target_dir};

    // Bounded synchronous wait for fast `strata reload` after UAC approval so the UI gets an immediate outcome.
    const RELOAD_SYNC_WAIT_MS: u32 = 4_000;

    struct ComStaGuard {
        should_uninit: bool,
    }

    impl ComStaGuard {
        fn enter() -> Self {
            // `ShellExecuteExW` delegates to Shell verbs that expect STA COM on the calling thread.
            let flags = (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32;
            // SAFETY: Standard per-thread COM STA initialization; paired with `CoUninitialize` only on `S_OK`/`S_FALSE`.
            let hr = unsafe { CoInitializeEx(null(), flags) };
            Self { should_uninit: hr == S_OK || hr == S_FALSE }
        }
    }

    impl Drop for ComStaGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Matches a successful `CoInitializeEx` on this thread.
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    fn detect_process_elevation() -> bool {
        let mut raw_token: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `raw_token` receives a newly opened token handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
            return false;
        }
        // SAFETY: `OpenProcessToken` succeeded and returned an owned kernel token handle.
        let Some(token) = (unsafe { OwnedHandle::from_raw(raw_token) }) else {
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
        let _com = ComStaGuard::enter();
        let verb_w = to_wide("runas");
        let file_w = to_wide(&exe.to_string_lossy());
        let params = args.iter().map(|a| quote_win32_arg(a)).collect::<Vec<_>>().join(" ");
        let params_w = to_wide(&params);

        let mut sei = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: verb_w.as_ptr(),
            lpFile: file_w.as_ptr(),
            lpParameters: if params.is_empty() { null() } else { params_w.as_ptr() },
            nShow: show_cmd,
            ..Default::default()
        };

        // SAFETY: `verb_w`, `file_w`, and `params_w` remain live NUL-terminated UTF-16 buffers across the call.
        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let err = last_win32_error();
            if err == ERROR_CANCELLED {
                return Err(ShellExecError::Cancelled);
            }
            return Err(ShellExecError::Failed(format!(
                "ShellExecuteExW({}) failed: {}",
                exe.display(),
                last_os_error()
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
                if !admin_pipe_exists(ADMIN_PIPE_NAME) {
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
                        std::thread::spawn(move || {
                            let _ = wait_process_exit_code(&handle, INFINITE);
                        });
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
                std::thread::spawn(move || {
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
                    *job.lock().unwrap_or_else(|p| p.into_inner()) = next;
                });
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

            let mut args = vec!["export-recovery", "--to", target_dir];
            if !include_drivers {
                args.push("--no-drivers");
            }
            match shell_execute_elevated(&cli, &args, SW_HIDE) {
                Ok(Some(handle)) => {
                    std::thread::spawn(move || {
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
                        *job.lock().unwrap_or_else(|p| p.into_inner()) = next;
                    });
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
