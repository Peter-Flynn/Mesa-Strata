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
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED,
    ERROR_SERVICE_CANNOT_ACCEPT_CTRL, ERROR_SERVICE_EXISTS, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SERVICE_SPECIFIC_ERROR, ERROR_SUCCESS, NO_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SetEntriesInAclW,
    SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, WinBuiltinAnyPackageSid,
};
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONFIG_PRESHUTDOWN_INFO, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW,
    SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW, SERVICE_PRESHUTDOWN_INFO,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_HANDLE, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::core::{PWSTR, w};

use crate::win::{
    LocalFreePtr, WellKnownSid, eventlog, last_os_error, last_win32_error, to_wide, to_wide_os, win32_io_error,
};

pub const SERVICE_NAME: &str = "MesaStrata";
const DISPLAY_NAME: &str = "MesaStrata Backup Service";
const DESCRIPTION: &str = "Incremental block-level backup service for Windows 11";

const START_WAIT_HINT_MS: u32 = 15_000;
const STOP_WAIT_HINT_MS: u32 = 30_000;
// Matches `MesaStrata.wxs` `SERVICE_CONFIG_PRESHUTDOWN_INFO` (30 s) so SCM gives the service a
// bounded window to abort backups and flush state during host reboot/shutdown.
const PRESHUTDOWN_TIMEOUT_MS: u32 = 30_000;
const UNINSTALL_STOP_TIMEOUT: Duration = Duration::from_secs(15);
const UNINSTALL_POLL_INTERVAL: Duration = Duration::from_millis(250);
const FAILURE_RESET_PERIOD_SECS: u32 = 86_400;

pub type MarkRunningFn = Box<dyn FnOnce() + Send>;
type WorkerFn = Box<dyn FnOnce(Arc<AtomicBool>, MarkRunningFn) -> anyhow::Result<()> + Send + 'static>;

struct ScHandle(SC_HANDLE);

impl ScHandle {
    /// # Safety
    ///
    /// `raw` must be null or a valid, uniquely owned `SC_HANDLE` that can be closed once via
    /// `CloseServiceHandle`.
    unsafe fn from_raw(raw: SC_HANDLE) -> Option<Self> {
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

/// # Safety
///
/// Must only be invoked by the Windows Service Control Manager dispatcher while registered via
/// `RegisterServiceCtrlHandlerExW`; `_event_data` and `_context` are not dereferenced.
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

/// # Safety
///
/// Must only be invoked by the Windows Service Control Manager via `StartServiceCtrlDispatcherW`;
/// `_argv` is not dereferenced.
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

    // Defer `SERVICE_RUNNING` until daemon initialization and admin-pipe creation succeed;
    // `SERVICE_ACCEPT_PRESHUTDOWN` replaces `SERVICE_ACCEPT_SHUTDOWN` per SCM contract.
    let running_ctx = Arc::clone(&ctx);
    let mark_running: MarkRunningFn = Box::new(move || {
        running_ctx.set_state(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN, 0, NO_ERROR, 0);
    });

    let outcome = match catch_unwind(AssertUnwindSafe(|| worker(cancel, mark_running))) {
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

pub fn run_service(
    worker: impl FnOnce(Arc<AtomicBool>, MarkRunningFn) -> anyhow::Result<()> + Send + 'static,
) -> anyhow::Result<()> {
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
    let dispatch_err = if ok == 0 { Some(last_win32_error()) } else { None };

    let worker_res = SCM_SLOT.lock().unwrap_or_else(|e| e.into_inner()).take().and_then(|s| s.result);

    if let Some(code) = dispatch_err {
        let err = win32_io_error(code);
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
    if s.is_empty() || s.contains('\0') || s.contains('"') || s.ends_with('\\') {
        bail!("{label} path {s:?} must be non-empty, contain no quotes or NUL, and not end with '\\'");
    }
    Ok(s.to_string())
}

/// Grants `ALL APPLICATION PACKAGES` (`S-1-15-2-1`) Read & Execute on `svc_exe` so spawning
/// `strata-svc.exe --net-child` inside the AppContainer succeeds even when installed outside
/// `C:\Program Files`.
fn ensure_appcontainer_exe_acl(svc_exe: &Path) -> anyhow::Result<()> {
    let wide = to_wide_os(svc_exe.as_os_str());
    let mut old_dacl: *mut ACL = null_mut();
    let mut raw_sd: PSECURITY_DESCRIPTOR = null_mut();

    // SAFETY: `wide` is NUL-terminated UTF-16; `raw_sd` is freed via `LocalFreePtr` below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut raw_sd,
        )
    };
    if matches!(status, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) {
        return Ok(());
    }
    if status != ERROR_SUCCESS {
        return Err(win32_io_error(status)).with_context(|| format!("GetNamedSecurityInfoW({})", svc_exe.display()));
    }
    // SAFETY: `GetNamedSecurityInfoW` succeeded and allocated `raw_sd` via `LocalAlloc`.
    let _sd_guard = unsafe { LocalFreePtr::from_raw(raw_sd) };
    // A null DACL already grants full access to every principal, including AppContainers;
    // replacing it with a single ACE would lock out SYSTEM and Administrators.
    if old_dacl.is_null() {
        return Ok(());
    }

    let mut sid_buf = WellKnownSid::new(WinBuiltinAnyPackageSid, "WinBuiltinAnyPackageSid")?;

    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: sid_buf.as_mut_psid().cast(),
        },
    };
    let mut new_dacl: *mut ACL = null_mut();
    // SAFETY: `ea` points to live `sid_buf`, `old_dacl` points inside live `raw_sd`, and `new_dacl`
    // is freed via `LocalFreePtr` below.
    let status = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    if status != ERROR_SUCCESS {
        return Err(win32_io_error(status)).context("SetEntriesInAclW(S-1-15-2-1 RX)");
    }
    if new_dacl.is_null() {
        bail!("SetEntriesInAclW(S-1-15-2-1 RX) returned null DACL");
    }
    // SAFETY: `SetEntriesInAclW` succeeded and allocated `new_dacl` via `LocalAlloc`.
    let _acl_guard = unsafe { LocalFreePtr::from_raw(new_dacl.cast()) };

    // SAFETY: `wide` is NUL-terminated UTF-16 and `new_dacl` stays live for the call.
    let status = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(win32_io_error(status)).with_context(|| format!("SetNamedSecurityInfoW({})", svc_exe.display()));
    }
    Ok(())
}

pub fn install_service(svc_exe: &Path, config_path: &Path) -> anyhow::Result<()> {
    let exe_str = validate_cmdline_path("service executable", svc_exe)?;
    let cfg_str = validate_cmdline_path("config", config_path)?;
    let bin_path = format!("\"{exe_str}\" --config \"{cfg_str}\"");

    // SAFETY: Local machine active SCM database opened with `SC_MANAGER_CREATE_SERVICE`.
    let raw_scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT) };
    // SAFETY: `OpenSCManagerW` returns null on failure or a newly owned `SC_HANDLE`.
    let scm = unsafe { ScHandle::from_raw(raw_scm) }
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
    // SAFETY: `CreateServiceW` returns null on failure or a newly owned `SC_HANDLE`.
    let Some(svc) = (unsafe { ScHandle::from_raw(raw_svc) }) else {
        let code = last_win32_error();
        if code == ERROR_SERVICE_EXISTS {
            bail!("service {SERVICE_NAME:?} already exists (run `strata service uninstall` first)");
        }
        return Err(win32_io_error(code)).context("CreateServiceW(MesaStrata)");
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

        let preshutdown = SERVICE_PRESHUTDOWN_INFO { dwPreshutdownTimeout: PRESHUTDOWN_TIMEOUT_MS };
        // SAFETY: `preshutdown` matches `SERVICE_CONFIG_PRESHUTDOWN_INFO`.
        if unsafe {
            ChangeServiceConfig2W(svc.as_raw(), SERVICE_CONFIG_PRESHUTDOWN_INFO, (&raw const preshutdown).cast())
        } == 0
        {
            return Err(last_os_error()).context("ChangeServiceConfig2W(SERVICE_CONFIG_PRESHUTDOWN_INFO)");
        }

        ensure_appcontainer_exe_acl(svc_exe)?;
        eventlog::register_event_source(svc_exe)?;
        Ok(())
    })();

    if let Err(e) = post_create {
        // SAFETY: Remove partially configured service handle owned by this failed install attempt.
        unsafe {
            DeleteService(svc.as_raw());
        }
        let _ = eventlog::unregister_event_source();
        return Err(e);
    }
    Ok(())
}

pub fn uninstall_service() -> anyhow::Result<()> {
    // SAFETY: Local machine active SCM database opened with `SC_MANAGER_CONNECT`.
    let raw_scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    // SAFETY: `OpenSCManagerW` returns null on failure or a newly owned `SC_HANDLE`.
    let scm = unsafe { ScHandle::from_raw(raw_scm) }
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context("OpenSCManagerW(SC_MANAGER_CONNECT)"))?;

    let name_w = to_wide(SERVICE_NAME);
    // SAFETY: `scm` is valid and `name_w` is NUL-terminated UTF-16.
    let raw_svc = unsafe { OpenServiceW(scm.as_raw(), name_w.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE) };
    // SAFETY: `OpenServiceW` returns null on failure or a newly owned `SC_HANDLE`.
    let svc = unsafe { ScHandle::from_raw(raw_svc) }
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context("OpenServiceW(MesaStrata)"))?;

    let mut status = SERVICE_STATUS::default();
    // SAFETY: `svc` is open with `SERVICE_QUERY_STATUS` and `status` is writable.
    if unsafe { QueryServiceStatus(svc.as_raw(), &mut status) } == 0 {
        return Err(last_os_error()).context("QueryServiceStatus(MesaStrata)");
    }

    let deadline = Instant::now() + UNINSTALL_STOP_TIMEOUT;
    let mut stop_sent = status.dwCurrentState == SERVICE_STOP_PENDING;
    while status.dwCurrentState != SERVICE_STOPPED {
        if !stop_sent {
            // SAFETY: `svc` is open with `SERVICE_STOP` and `status` is writable.
            if unsafe { ControlService(svc.as_raw(), SERVICE_CONTROL_STOP, &mut status) } != 0 {
                stop_sent = true;
                if status.dwCurrentState == SERVICE_STOPPED {
                    break;
                }
            } else {
                let code = last_win32_error();
                if code == ERROR_SERVICE_NOT_ACTIVE {
                    break;
                }
                if code != ERROR_SERVICE_CANNOT_ACCEPT_CTRL {
                    return Err(win32_io_error(code)).context("ControlService(SERVICE_CONTROL_STOP)");
                }
            }
        }

        if Instant::now() >= deadline {
            bail!("timed out after 15s waiting for service {SERVICE_NAME:?} to stop");
        }
        std::thread::sleep(UNINSTALL_POLL_INTERVAL);
        // SAFETY: `svc` is open with `SERVICE_QUERY_STATUS` and `status` is writable.
        if unsafe { QueryServiceStatus(svc.as_raw(), &mut status) } == 0 {
            return Err(last_os_error()).context("QueryServiceStatus(MesaStrata)");
        }
        if status.dwCurrentState == SERVICE_STOP_PENDING {
            stop_sent = true;
        }
    }

    // SAFETY: `svc` is open with `DELETE`.
    if unsafe { DeleteService(svc.as_raw()) } == 0 {
        let code = last_win32_error();
        if code != ERROR_SERVICE_MARKED_FOR_DELETE {
            return Err(win32_io_error(code)).context("DeleteService(MesaStrata)");
        }
    }
    eventlog::unregister_event_source()?;
    Ok(())
}
