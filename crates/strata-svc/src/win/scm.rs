//! Direct `windows-sys` Service Control Manager lifecycle (`StartServiceCtrlDispatcherW`,
//! `RegisterServiceCtrlHandlerExW`, `install_service`, `uninstall_service`).
//!
//! Uses only `advapi32.dll` and `kernel32.dll` (zero `user32`/`gdi32`/`shell32` imports).

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW,
    SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::core::{PWSTR, w};

use crate::win::{eventlog, last_os_error, last_win32_error, to_wide};

pub const SERVICE_NAME: &str = "MesaStrata";
pub const DISPLAY_NAME: &str = "MesaStrata Backup Service";
pub const DESCRIPTION: &str = "Incremental block-level backup service for Windows 11";

const START_WAIT_HINT_MS: u32 = 15_000;
const STOP_WAIT_HINT_MS: u32 = 30_000;
const UNINSTALL_STOP_TIMEOUT: Duration = Duration::from_secs(15);
const UNINSTALL_POLL_INTERVAL: Duration = Duration::from_millis(250);
const FAILURE_RESET_PERIOD_SECS: u32 = 86_400;

type WorkerFn = Box<dyn FnOnce(Arc<AtomicBool>) -> anyhow::Result<()> + Send + 'static>;

struct ScHandle(SC_HANDLE);

impl ScHandle {
    fn from_raw(raw: SC_HANDLE) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    fn as_raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid non-null `SC_HANDLE` closed once.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

struct StatusState {
    handle: SERVICE_STATUS_HANDLE,
    status: SERVICE_STATUS,
}

// SAFETY: `SERVICE_STATUS_HANDLE` is a process-global SCM handle serialized behind `Mutex<StatusState>`.
unsafe impl Send for StatusState {}

struct CtrlContext {
    cancel: Arc<AtomicBool>,
    state: Mutex<StatusState>,
}

impl CtrlContext {
    fn new(cancel: Arc<AtomicBool>) -> Self {
        Self {
            cancel,
            state: Mutex::new(StatusState {
                handle: null_mut(),
                status: SERVICE_STATUS {
                    dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                    dwCurrentState: SERVICE_START_PENDING,
                    dwControlsAccepted: 0,
                    dwWin32ExitCode: NO_ERROR,
                    dwServiceSpecificExitCode: 0,
                    dwCheckPoint: 0,
                    dwWaitHint: START_WAIT_HINT_MS,
                },
            }),
        }
    }

    fn set_handle(&self, handle: SERVICE_STATUS_HANDLE) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.handle = handle;
    }

    fn set_state(
        &self,
        state: SERVICE_STATUS_CURRENT_STATE,
        controls: u32,
        wait_hint_ms: u32,
        win32_exit: u32,
        specific_exit: u32,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.handle.is_null() || st.status.dwCurrentState == SERVICE_STOPPED {
            return;
        }
        st.status.dwCurrentState = state;
        st.status.dwControlsAccepted = controls;
        st.status.dwWin32ExitCode = win32_exit;
        st.status.dwServiceSpecificExitCode = specific_exit;
        st.status.dwWaitHint = wait_hint_ms;
        st.status.dwCheckPoint = match state {
            SERVICE_RUNNING | SERVICE_STOPPED => 0,
            _ => st.status.dwCheckPoint.saturating_add(1),
        };
        // SAFETY: `st.handle` is a valid `SERVICE_STATUS_HANDLE` and all `SetServiceStatus` calls
        // are serialized by `self.state` so state transitions cannot race out of order.
        unsafe {
            SetServiceStatus(st.handle, &st.status);
        }
    }

    fn report_current(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.handle.is_null() {
            return;
        }
        // SAFETY: `st.handle` is valid and `st.status` reflects the latest state under lock.
        unsafe {
            SetServiceStatus(st.handle, &st.status);
        }
    }
}

struct ScmSlot {
    worker: Option<WorkerFn>,
    result: Option<anyhow::Result<()>>,
}

static SCM_SLOT: Mutex<Option<ScmSlot>> = Mutex::new(None);
static CTRL_CTX: Mutex<Option<Arc<CtrlContext>>> = Mutex::new(None);

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    let ctx = CTRL_CTX.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(ctx) = ctx else {
        return NO_ERROR;
    };

    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
            ctx.set_state(SERVICE_STOP_PENDING, 0, STOP_WAIT_HINT_MS, NO_ERROR, 0);
            ctx.cancel.store(true, Ordering::Release);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => {
            ctx.report_current();
            NO_ERROR
        }
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let worker = {
        let mut slot = SCM_SLOT.lock().unwrap_or_else(|e| e.into_inner());
        slot.as_mut().and_then(|s| s.worker.take())
    };
    let Some(worker) = worker else {
        return;
    };

    let cancel = Arc::new(AtomicBool::new(false));
    let ctx = Arc::new(CtrlContext::new(Arc::clone(&cancel)));
    *CTRL_CTX.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&ctx));

    // SAFETY: Static NUL-terminated service name and valid `LPHANDLER_FUNCTION_EX` callback;
    // `CTRL_CTX` holds `ctx` alive for the entire service lifetime.
    let status_handle = unsafe { RegisterServiceCtrlHandlerExW(w!("MesaStrata"), Some(service_ctrl_handler), null()) };
    if status_handle.is_null() {
        let err = Err(last_os_error()).context("RegisterServiceCtrlHandlerExW");
        *CTRL_CTX.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(slot) = SCM_SLOT.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            slot.result = Some(err);
        }
        return;
    }

    ctx.set_handle(status_handle);
    ctx.set_state(SERVICE_START_PENDING, 0, START_WAIT_HINT_MS, NO_ERROR, 0);
    ctx.set_state(
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN,
        0,
        NO_ERROR,
        0,
    );

    let outcome = match catch_unwind(AssertUnwindSafe(|| worker(cancel))) {
        Ok(res) => res,
        Err(_) => Err(anyhow::anyhow!("MesaStrata service worker panicked")),
    };

    let (win32_exit, specific_exit) = match &outcome {
        Ok(()) => (NO_ERROR, 0),
        Err(_) => (ERROR_SERVICE_SPECIFIC_ERROR, 1),
    };
    ctx.set_state(SERVICE_STOPPED, 0, 0, win32_exit, specific_exit);
    *CTRL_CTX.lock().unwrap_or_else(|e| e.into_inner()) = None;

    if let Some(slot) = SCM_SLOT.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        slot.result = Some(outcome);
    }
}

pub fn run_service(worker: impl FnOnce(Arc<AtomicBool>) -> anyhow::Result<()> + Send + 'static) -> anyhow::Result<()> {
    {
        let mut slot = SCM_SLOT.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            bail!("run_service is already active in this process");
        }
        *slot = Some(ScmSlot { worker: Some(Box::new(worker)), result: None });
    }

    let mut name_w = to_wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name_w.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW::default(),
    ];

    // SAFETY: `table` is null-terminated by the default sentinel entry and `name_w` outlives the call.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    let dispatch_err = if ok == 0 { Some((last_win32_error(), last_os_error())) } else { None };

    let worker_res = SCM_SLOT.lock().unwrap_or_else(|e| e.into_inner()).take().and_then(|s| s.result);

    if let Some((code, err)) = dispatch_err {
        if code == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            return Err(err).context(
                "StartServiceCtrlDispatcherW failed (not started by Windows SCM; use --foreground in a console)",
            );
        }
        return Err(err).context("StartServiceCtrlDispatcherW");
    }

    worker_res.unwrap_or(Ok(()))
}

fn validate_cmdline_path(label: &str, p: &Path) -> anyhow::Result<String> {
    let s = p.to_str().with_context(|| format!("{label} path is not valid UTF-8"))?;
    if s.is_empty() || s.contains('\0') || s.contains('"') {
        bail!("{label} path {s:?} must be non-empty and contain no quotes or NUL");
    }
    Ok(s.to_string())
}

pub fn install_service(svc_exe: &Path, config_path: &Path) -> anyhow::Result<()> {
    let exe_str = validate_cmdline_path("service executable", svc_exe)?;
    let cfg_str = validate_cmdline_path("config", config_path)?;
    let bin_path = format!("\"{exe_str}\" --config \"{cfg_str}\"");

    // SAFETY: Local machine active SCM database opened with `SC_MANAGER_CREATE_SERVICE`.
    let raw_scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT) };
    let scm = ScHandle::from_raw(raw_scm)
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context("OpenSCManagerW(SC_MANAGER_CREATE_SERVICE)"))?;

    let name_w = to_wide(SERVICE_NAME);
    let display_w = to_wide(DISPLAY_NAME);
    let bin_w = to_wide(&bin_path);

    // SAFETY: All strings are NUL-terminated UTF-16; `lpServiceStartName = null()` selects `LocalSystem`.
    let raw_svc = unsafe {
        CreateServiceW(
            scm.as_raw(),
            name_w.as_ptr(),
            display_w.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_w.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
        )
    };
    let Some(svc) = ScHandle::from_raw(raw_svc) else {
        let code = last_win32_error();
        let err = last_os_error();
        if code == ERROR_SERVICE_EXISTS {
            bail!("service {SERVICE_NAME:?} already exists (run `strata service uninstall` first)");
        }
        return Err(err).context("CreateServiceW(MesaStrata)");
    };

    let post_create = (|| -> anyhow::Result<()> {
        let mut desc_w = to_wide(DESCRIPTION);
        let desc = SERVICE_DESCRIPTIONW { lpDescription: desc_w.as_mut_ptr() };
        // SAFETY: `svc` is open with `SERVICE_ALL_ACCESS` and `desc` matches `SERVICE_CONFIG_DESCRIPTION`.
        if unsafe { ChangeServiceConfig2W(svc.as_raw(), SERVICE_CONFIG_DESCRIPTION, (&raw const desc).cast()) } == 0 {
            return Err(last_os_error()).context("ChangeServiceConfig2W(SERVICE_CONFIG_DESCRIPTION)");
        }

        let mut actions = [
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 10_000 },
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 30_000 },
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 60_000 },
        ];
        let failure_actions = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: FAILURE_RESET_PERIOD_SECS,
            lpRebootMsg: null_mut(),
            lpCommand: null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        // SAFETY: `actions` outlives `failure_actions` and `ChangeServiceConfig2W`.
        if unsafe {
            ChangeServiceConfig2W(svc.as_raw(), SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const failure_actions).cast())
        } == 0
        {
            return Err(last_os_error()).context("ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)");
        }

        let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
        // SAFETY: `flag` matches `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`.
        if unsafe { ChangeServiceConfig2W(svc.as_raw(), SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&raw const flag).cast()) }
            == 0
        {
            return Err(last_os_error()).context("ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS_FLAG)");
        }

        eventlog::register_event_source(svc_exe)?;
        Ok(())
    })();

    if let Err(e) = post_create {
        // SAFETY: Remove partially configured service handle owned by this failed install attempt.
        unsafe {
            DeleteService(svc.as_raw());
        }
        return Err(e);
    }
    Ok(())
}

pub fn uninstall_service() -> anyhow::Result<()> {
    // SAFETY: Local machine active SCM database opened with `SC_MANAGER_CONNECT`.
    let raw_scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    let scm = ScHandle::from_raw(raw_scm)
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context("OpenSCManagerW(SC_MANAGER_CONNECT)"))?;

    let name_w = to_wide(SERVICE_NAME);
    // SAFETY: `scm` is valid and `name_w` is NUL-terminated UTF-16.
    let raw_svc = unsafe { OpenServiceW(scm.as_raw(), name_w.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE) };
    let svc = ScHandle::from_raw(raw_svc)
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context("OpenServiceW(MesaStrata)"))?;

    let mut status = SERVICE_STATUS::default();
    // SAFETY: `svc` is open with `SERVICE_QUERY_STATUS` and `status` is writable.
    if unsafe { QueryServiceStatus(svc.as_raw(), &mut status) } == 0 {
        return Err(last_os_error()).context("QueryServiceStatus(MesaStrata)");
    }

    if status.dwCurrentState != SERVICE_STOPPED {
        if status.dwCurrentState != SERVICE_STOP_PENDING {
            // SAFETY: `svc` is open with `SERVICE_STOP` and `status` is writable.
            if unsafe { ControlService(svc.as_raw(), SERVICE_CONTROL_STOP, &mut status) } == 0 {
                let code = last_win32_error();
                if code != ERROR_SERVICE_NOT_ACTIVE {
                    return Err(last_os_error()).context("ControlService(SERVICE_CONTROL_STOP)");
                }
            }
        }

        let deadline = Instant::now() + UNINSTALL_STOP_TIMEOUT;
        while status.dwCurrentState != SERVICE_STOPPED {
            if Instant::now() >= deadline {
                bail!("timed out after 15s waiting for service {SERVICE_NAME:?} to stop");
            }
            std::thread::sleep(UNINSTALL_POLL_INTERVAL);
            // SAFETY: `svc` is open with `SERVICE_QUERY_STATUS` and `status` is writable.
            if unsafe { QueryServiceStatus(svc.as_raw(), &mut status) } == 0 {
                return Err(last_os_error()).context("QueryServiceStatus(MesaStrata)");
            }
        }
    }

    // SAFETY: `svc` is open with `DELETE`.
    if unsafe { DeleteService(svc.as_raw()) } == 0 {
        let code = last_win32_error();
        if code != ERROR_SERVICE_MARKED_FOR_DELETE {
            return Err(last_os_error()).context("DeleteService(MesaStrata)");
        }
    }
    Ok(())
}
