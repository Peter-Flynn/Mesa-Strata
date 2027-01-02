//! Session-0 `LocalService` (`S-1-5-19`) AppContainer launcher for `strata-svc.exe --net-child`.
//!
//! Spawns `--net-child` suspended with:
//! - AppContainer profile `MesaStrata.NetChild` and ONLY `WinCapabilityInternetClientSid` +
//!   `WinCapabilityPrivateNetworkClientServerSid`.
//! - `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` inheriting strictly the 2 pre-opened overlapped byte
//!   pipes (`ctl` 64 KiB, `data` 1 MiB).
//! - `PROC_THREAD_ATTRIBUTE_JOB_LIST` enforcing `KILL_ON_JOB_CLOSE`, `ActiveProcessLimit = 1`,
//!   and `JOB_OBJECT_UILIMIT_ALL` atomically at creation.
//! - Pre-resume fail-closed verification of `TokenIsAppContainer != 0` and `IsProcessInJob != 0`.

use std::io::ErrorKind;
use std::marker::PhantomData;
use std::mem::{size_of, size_of_val};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use strata_proto::crypto::Ed25519PublicKey;
use strata_proto::session::Compression;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::Isolation::{CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName};
use windows_sys::Win32::Security::{
    FreeSid, ImpersonateLoggedOnUser, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, LogonUserW, PSID, RevertToSelf,
    SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY, WinCapabilityInternetClientSid,
    WinCapabilityPrivateNetworkClientServerSid,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::SystemServices::{JOB_OBJECT_UILIMIT_ALL, SE_GROUP_ENABLED};
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::core::{HRESULT, w};

use crate::backup::{ClientAuth, DynPipe, NetSession};
use crate::win::pipe::{PipeEnd, create_session_pipe_pair};
use crate::win::{
    OwnedHandle, TokenDwordClass, WellKnownSid, format_hresult, last_os_error, last_win32_error, open_process_token,
    query_token_dword, resolve_svc_exe_path, system_windows_directory, to_wide_os,
};

const CTL_PIPE_BUF_BYTES: u32 = 64 * 1024;
const DATA_PIPE_BUF_BYTES: u32 = 1024 * 1024;
// Brief pre-kill grace window lets `--net-child` flush TLS `close_notify` after pipe EOF.
const CHILD_GRACEFUL_EXIT_MS: u32 = 250;
const CHILD_DROP_WAIT_MS: u32 = 2_000;
const HRESULT_ALREADY_EXISTS: HRESULT = (0x8007_0000_u32 | ERROR_ALREADY_EXISTS) as HRESULT;

static PROFILE_LOCK: Mutex<()> = Mutex::new(());

// Thread impersonation is strictly thread-affine (`!Send`, `!Sync`).
struct ImpersonationGuard(PhantomData<*mut ()>);

impl ImpersonationGuard {
    fn enter(token: &OwnedHandle) -> anyhow::Result<Self> {
        // SAFETY: `token` is a valid primary logon token from `LogonUserW`.
        if unsafe { ImpersonateLoggedOnUser(token.as_raw()) } == 0 {
            return Err(last_os_error()).context("ImpersonateLoggedOnUser(LocalService)");
        }
        Ok(Self(PhantomData))
    }
}

impl Drop for ImpersonationGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the calling thread's original `LocalSystem` token after impersonation.
        if unsafe { RevertToSelf() } == 0 {
            // Continuing with a thread stuck on an impersonated token is a security boundary failure.
            log::error!("fatal: RevertToSelf failed after LocalService impersonation: {}; aborting", last_os_error());
            std::process::abort();
        }
    }
}

struct OwnedSid(PSID);

impl OwnedSid {
    fn as_raw(&self) -> PSID {
        self.0
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `CreateAppContainerProfile` or
            // `DeriveAppContainerSidFromAppContainerName` and is freed once via `FreeSid`.
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

struct EnvBlockGuard(*mut core::ffi::c_void);

impl EnvBlockGuard {
    fn create(token: &OwnedHandle) -> anyhow::Result<Self> {
        let mut raw: *mut core::ffi::c_void = null_mut();
        // SAFETY: `token` is a valid `LocalService` token; `bInherit = 0` builds a clean default environment.
        if unsafe { CreateEnvironmentBlock(&mut raw, token.as_raw(), 0) } == 0 || raw.is_null() {
            return Err(last_os_error()).context("CreateEnvironmentBlock(LocalService)");
        }
        Ok(Self(raw))
    }

    fn as_ptr(&self) -> *const core::ffi::c_void {
        self.0
    }
}

impl Drop for EnvBlockGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `CreateEnvironmentBlock` and is destroyed once.
            unsafe {
                DestroyEnvironmentBlock(self.0);
            }
        }
    }
}

pub struct ProcThreadAttrList {
    // Pointer-aligned backing buffer for `LPPROC_THREAD_ATTRIBUTE_LIST`.
    buf: Vec<usize>,
}

impl ProcThreadAttrList {
    pub fn new(count: u32) -> anyhow::Result<Self> {
        let mut size = 0usize;
        // SAFETY: Sizing query with null buffer returns `ERROR_INSUFFICIENT_BUFFER` and sets `size`.
        let ok = unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        if ok == 0 && last_win32_error() != ERROR_INSUFFICIENT_BUFFER {
            return Err(last_os_error()).context("InitializeProcThreadAttributeList(size)");
        }
        if size == 0 {
            bail!("InitializeProcThreadAttributeList returned size 0");
        }

        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: `buf` is pointer-aligned and holds at least `size` bytes.
        if unsafe { InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &mut size) } == 0 {
            return Err(last_os_error()).context("InitializeProcThreadAttributeList(init)");
        }
        Ok(Self { buf })
    }

    pub fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }

    /// Registers a process/thread creation attribute pointing to `value`.
    ///
    /// # Safety
    ///
    /// `value` must remain valid, unmoved, and readable for `size` bytes until after
    /// `CreateProcessW` / `CreateProcessAsUserW` returns and this `ProcThreadAttrList` is dropped.
    pub unsafe fn update(
        &mut self,
        attribute: u32,
        value: *const core::ffi::c_void,
        size: usize,
    ) -> anyhow::Result<()> {
        // SAFETY: Caller guarantees `value` outlives `self` and matches the ABI of `attribute`.
        let ok =
            unsafe { UpdateProcThreadAttribute(self.as_ptr(), 0, attribute as usize, value, size, null_mut(), null()) };
        if ok == 0 {
            return Err(last_os_error()).with_context(|| format!("UpdateProcThreadAttribute(0x{attribute:08X})"));
        }
        Ok(())
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        // SAFETY: `self.buf` was initialized by `InitializeProcThreadAttributeList` and has not been deleted.
        unsafe {
            DeleteProcThreadAttributeList(self.as_ptr());
        }
    }
}

fn ensure_appcontainer_sid(local_service_token: &OwnedHandle) -> anyhow::Result<OwnedSid> {
    let _profile_guard = PROFILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _impersonate = ImpersonationGuard::enter(local_service_token)?;
    let name = w!("MesaStrata.NetChild");
    let display = w!("MesaStrata Network Worker");
    let desc = w!("MesaStrata AppContainer Network Sandbox");

    let mut raw_sid: PSID = null_mut();
    // SAFETY: Impersonating `LocalService` creates/opens the AppContainer profile under `S-1-5-19`.
    let hr = unsafe { CreateAppContainerProfile(name, display, desc, null(), 0, &mut raw_sid) };
    if hr >= 0 && !raw_sid.is_null() {
        return Ok(OwnedSid(raw_sid));
    }
    if hr == HRESULT_ALREADY_EXISTS {
        raw_sid = null_mut();
        // SAFETY: Deriving the deterministic SID for the already-registered AppContainer profile.
        let derive_hr = unsafe { DeriveAppContainerSidFromAppContainerName(name, &mut raw_sid) };
        if derive_hr < 0 || raw_sid.is_null() {
            bail!("DeriveAppContainerSidFromAppContainerName failed with HRESULT {}", format_hresult(derive_hr));
        }
        return Ok(OwnedSid(raw_sid));
    }
    bail!("CreateAppContainerProfile failed with HRESULT {}", format_hresult(hr))
}

fn create_sandbox_job() -> anyhow::Result<OwnedHandle> {
    // SAFETY: Anonymous Job Object with default security attributes.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    // SAFETY: `CreateJobObjectW` returns null on failure or a newly owned job handle.
    let job = unsafe { OwnedHandle::from_raw(raw) }
        .ok_or_else(|| anyhow::Error::new(last_os_error()).context("CreateJobObjectW"))?;

    let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    ext.BasicLimitInformation.ActiveProcessLimit = 1;
    // SAFETY: `job` is valid and `ext` matches `JobObjectExtendedLimitInformation`.
    if unsafe {
        SetInformationJobObject(
            job.as_raw(),
            JobObjectExtendedLimitInformation,
            (&raw const ext).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(last_os_error()).context("SetInformationJobObject(ExtendedLimitInformation)");
    }

    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: JOB_OBJECT_UILIMIT_ALL };
    // SAFETY: `job` is valid and `ui` matches `JobObjectBasicUIRestrictions`.
    if unsafe {
        SetInformationJobObject(
            job.as_raw(),
            JobObjectBasicUIRestrictions,
            (&raw const ui).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    } == 0
    {
        return Err(last_os_error()).context("SetInformationJobObject(BasicUIRestrictions)");
    }

    Ok(job)
}

fn verify_suspended_child(process: &OwnedHandle, job: &OwnedHandle) -> anyhow::Result<()> {
    let token = open_process_token(Some(process), TOKEN_QUERY).context("OpenProcessToken(net-child)")?;

    let is_appcontainer = query_token_dword(&token, TokenDwordClass::IsAppContainer)
        .context("GetTokenInformation(TokenIsAppContainer)")?;
    if is_appcontainer == 0 {
        bail!("fail-closed sandbox check failed: net-child token has TokenIsAppContainer == 0");
    }

    let mut in_job = 0i32;
    // SAFETY: `process` and `job` are valid handles and `in_job` is a writable `BOOL`.
    if unsafe { IsProcessInJob(process.as_raw(), job.as_raw(), &mut in_job) } == 0 {
        return Err(last_os_error()).context("IsProcessInJob(net-child)");
    }
    if in_job == 0 {
        bail!("fail-closed sandbox check failed: net-child is not assigned to sandbox Job Object");
    }

    Ok(())
}

pub struct NetChildHandle {
    process: OwnedHandle,
    job: Option<OwnedHandle>,
    ctl: Option<PipeEnd>,
    data: Option<PipeEnd>,
    cancel: Option<Arc<AtomicBool>>,
    deadline: Option<Instant>,
}

impl NetChildHandle {
    pub fn pipes_mut(&mut self) -> (&mut PipeEnd, &mut PipeEnd) {
        (self.ctl.as_mut().expect("ctl pipe active"), self.data.as_mut().expect("data pipe active"))
    }

    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        if let Some(ctl) = self.ctl.take() {
            self.ctl = Some(ctl.with_cancel(Arc::clone(&cancel)));
        }
        if let Some(data) = self.data.take() {
            self.data = Some(data.with_cancel(Arc::clone(&cancel)));
        }
        self.cancel = Some(cancel);
        self
    }

    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        if let Some(ctl) = self.ctl.take() {
            self.ctl = Some(ctl.with_deadline(deadline));
        }
        if let Some(data) = self.data.take() {
            self.data = Some(data.with_deadline(deadline));
        }
        self.deadline = Some(deadline);
        self
    }
}

impl Drop for NetChildHandle {
    fn drop(&mut self) {
        // Close parent pipe ends first so `--net-child` sees EOF and flushes TLS `close_notify`.
        drop(self.ctl.take());
        drop(self.data.take());
        let cancelled = self.cancel.as_deref().is_some_and(|c| c.load(Ordering::Acquire));
        let timed_out = self.deadline.is_some_and(|dl| Instant::now() >= dl);
        let exited = if !cancelled && !timed_out {
            // SAFETY: `self.process` is a valid process handle; brief wait allows clean TLS shutdown.
            unsafe { WaitForSingleObject(self.process.as_raw(), CHILD_GRACEFUL_EXIT_MS) == WAIT_OBJECT_0 }
        } else {
            false
        };
        drop(self.job.take());
        if !exited {
            // SAFETY: `self.process` is a valid process handle; bounded wait reaps after Job kill.
            let wait = unsafe { WaitForSingleObject(self.process.as_raw(), CHILD_DROP_WAIT_MS) };
            if wait != WAIT_OBJECT_0 {
                log::debug!("net-child process wait on drop returned {wait}");
            }
        }
    }
}

pub fn spawn_net_child(low_priority: bool) -> anyhow::Result<NetChildHandle> {
    {
        let proc_token = strata_disk::win::raw_io::open_process_token(None, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)
            .context("OpenProcessToken(current) for AppContainer launch privileges")?;
        strata_disk::win::raw_io::enable_privilege(&proc_token, "SeAssignPrimaryTokenPrivilege")?;
        strata_disk::win::raw_io::enable_privilege(&proc_token, "SeIncreaseQuotaPrivilege")?;
    }

    let (ctl_server, ctl_client) = create_session_pipe_pair(CTL_PIPE_BUF_BYTES).context("creating ctl pipe pair")?;
    let (data_server, data_client) =
        create_session_pipe_pair(DATA_PIPE_BUF_BYTES).context("creating data pipe pair")?;

    let mut raw_ls: HANDLE = null_mut();
    // SAFETY: Standard Windows logon for built-in `NT AUTHORITY\LocalService` (`S-1-5-19`).
    if unsafe {
        LogonUserW(
            w!("LocalService"),
            w!("NT AUTHORITY"),
            null(),
            LOGON32_LOGON_SERVICE,
            LOGON32_PROVIDER_DEFAULT,
            &mut raw_ls,
        )
    } == 0
    {
        return Err(last_os_error()).context("LogonUserW(LocalService)");
    }
    // SAFETY: `LogonUserW` succeeded and returned a newly owned token handle.
    let h_ls = unsafe { OwnedHandle::from_raw(raw_ls) }.context("LogonUserW returned null handle")?;

    let app_sid = ensure_appcontainer_sid(&h_ls)?;

    let mut sid_inet = WellKnownSid::new(WinCapabilityInternetClientSid, "WinCapabilityInternetClientSid")?;
    let mut sid_priv =
        WellKnownSid::new(WinCapabilityPrivateNetworkClientServerSid, "WinCapabilityPrivateNetworkClientServerSid")?;

    let mut cap_attrs = [
        SID_AND_ATTRIBUTES { Sid: sid_inet.as_mut_psid(), Attributes: SE_GROUP_ENABLED as u32 },
        SID_AND_ATTRIBUTES { Sid: sid_priv.as_mut_psid(), Attributes: SE_GROUP_ENABLED as u32 },
    ];
    let sec_caps = SECURITY_CAPABILITIES {
        AppContainerSid: app_sid.as_raw(),
        Capabilities: cap_attrs.as_mut_ptr(),
        CapabilityCount: cap_attrs.len() as u32,
        Reserved: 0,
    };

    let job = create_sandbox_job()?;
    let env_block = EnvBlockGuard::create(&h_ls)?;
    // `%SystemRoot%\System32` grants `ALL APPLICATION PACKAGES` RX on all Windows installations,
    // unlike hardcoded `C:\`.
    let cwd_w = to_wide_os(std::path::PathBuf::from(system_windows_directory()?).join("System32").as_os_str());

    let handle_list = [ctl_client.as_raw(), data_client.as_raw()];
    let job_list = [job.as_raw()];

    let exe_path = resolve_svc_exe_path()?;
    let exe_w = to_wide_os(exe_path.as_os_str());
    let args_suffix = format!(
        "\" --net-child --ctl-handle {} --data-handle {}",
        ctl_client.as_raw() as usize,
        data_client.as_raw() as usize
    );
    let mut cmdline_w: Vec<u16> = Vec::with_capacity(exe_w.len() + args_suffix.len() + 2);
    cmdline_w.push(u16::from(b'"'));
    cmdline_w.extend_from_slice(&exe_w[..exe_w.len() - 1]);
    cmdline_w.extend(args_suffix.encode_utf16());
    cmdline_w.push(0);

    let (process, thread) = {
        let mut attr_list = ProcThreadAttrList::new(3)?;
        // SAFETY: `sec_caps`, `cap_attrs`, `sid_inet`, `sid_priv`, `app_sid`, `handle_list`, and
        // `job_list` all outlive `attr_list` and `CreateProcessAsUserW` in this block.
        unsafe {
            attr_list.update(
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (&raw const sec_caps).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
            )?;
            attr_list.update(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handle_list.as_ptr().cast(),
                size_of_val(&handle_list),
            )?;
            attr_list.update(PROC_THREAD_ATTRIBUTE_JOB_LIST, job_list.as_ptr().cast(), size_of_val(&job_list))?;
        }

        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = attr_list.as_ptr();
        let mut pi = PROCESS_INFORMATION::default();
        // CPU priority only (`BELOW_NORMAL_PRIORITY_CLASS`): avoids `PROCESS_MODE_BACKGROUND_BEGIN`
        // I/O starvation while keeping backup compression/TLS work below interactive foreground tasks.
        let mut creation_flags =
            CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
        if low_priority {
            creation_flags |= BELOW_NORMAL_PRIORITY_CLASS;
        }

        // `CreateProcessInternalW`/`BasepCreateLowBox` looks up the AppContainer profile mapping
        // under the calling thread's `HKEY_CURRENT_USER`, not `hToken`; impersonating
        // `LocalService` (`S-1-5-19`) across `CreateProcessAsUserW` resolves `HKU\S-1-5-19`'s
        // profile while `SeAssignPrimaryTokenPrivilege` is satisfied by the `LocalSystem` process.
        // Capture `last_os_error()` before `ImpersonationGuard::drop` calls `RevertToSelf`.
        let create_res = {
            let _impersonate = ImpersonationGuard::enter(&h_ls)?;
            // SAFETY: `h_ls` is a valid primary token, `exe_w`/`cmdline_w`/`cwd_w` are NUL-terminated UTF-16
            // (`cmdline_w` mutable as required by Win32), `env_block` is a valid Unicode environment,
            // and `si` carries a valid `STARTUPINFOEXW` header with `EXTENDED_STARTUPINFO_PRESENT`.
            let ok = unsafe {
                CreateProcessAsUserW(
                    h_ls.as_raw(),
                    exe_w.as_ptr(),
                    cmdline_w.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    creation_flags,
                    env_block.as_ptr(),
                    cwd_w.as_ptr(),
                    &si.StartupInfo,
                    &mut pi,
                )
            };
            if ok == 0 { Err(last_os_error()) } else { Ok(()) }
        };
        create_res.context("CreateProcessAsUserW(LocalService AppContainer)")?;
        // SAFETY: `CreateProcessAsUserW` succeeded and returned newly owned process and thread handles.
        let proc_h = unsafe { OwnedHandle::from_raw(pi.hProcess) }.context("CreateProcessAsUserW null hProcess")?;
        // SAFETY: Same as above for primary thread handle.
        let thread_h = unsafe { OwnedHandle::from_raw(pi.hThread) }.context("CreateProcessAsUserW null hThread")?;
        (proc_h, thread_h)
    };

    // Parent copies of the inherited client pipe ends must be closed immediately so EOF propagates
    // cleanly if `--net-child` exits or crashes.
    drop(ctl_client);
    drop(data_client);

    if let Err(e) = verify_suspended_child(&process, &job) {
        // SAFETY: Fail-closed termination of a suspended child that did not satisfy sandbox invariants.
        unsafe {
            TerminateProcess(process.as_raw(), 1);
        }
        return Err(e);
    }

    // SAFETY: `thread` is the suspended primary thread of the verified AppContainer child.
    if unsafe { ResumeThread(thread.as_raw()) } == u32::MAX {
        let err = last_os_error();
        // SAFETY: Child cannot run if `ResumeThread` failed; terminate immediately.
        unsafe {
            TerminateProcess(process.as_raw(), 1);
        }
        return Err(err).context("ResumeThread(net-child)");
    }
    drop(thread);

    Ok(NetChildHandle {
        process,
        job: Some(job),
        ctl: Some(ctl_server),
        data: Some(data_server),
        cancel: None,
        deadline: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn with_net_session_inner<T>(
    server: &str,
    server_pubkey: Ed25519PublicKey,
    client: &str,
    compression: Compression,
    auth: &ClientAuth,
    low_priority: bool,
    cancel: Arc<AtomicBool>,
    timeout: Option<Duration>,
    f: impl FnOnce(&mut NetSession<DynPipe<'_>, DynPipe<'_>>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let deadline = timeout.map(|t| Instant::now() + t);
    let mut child = spawn_net_child(low_priority)?.with_cancel(Arc::clone(&cancel));
    if let Some(dl) = deadline {
        child = child.with_deadline(dl);
    }
    let res = {
        let (ctl, data) = child.pipes_mut();
        NetSession::connect(DynPipe(ctl), DynPipe(data), server, server_pubkey, client, compression, auth).and_then(
            |mut session| {
                session.set_cancel(cancel);
                f(&mut session)
            },
        )
    };
    // Explicitly drop `child` before returning so a timed-out `--net-child` is terminated
    // via its `KILL_ON_JOB_CLOSE` Job Object and reaped before releasing the caller's slot.
    drop(child);
    match res {
        Ok(val) => Ok(val),
        Err(err) => {
            if let (Some(t), Some(dl)) = (timeout, deadline)
                && Instant::now() >= dl
                && err
                    .chain()
                    .any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == ErrorKind::TimedOut))
            {
                bail!("network session timed out after {}s", t.as_secs());
            }
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn with_net_session<T>(
    server: &str,
    server_pubkey: Ed25519PublicKey,
    client: &str,
    compression: Compression,
    auth: &ClientAuth,
    low_priority: bool,
    cancel: Arc<AtomicBool>,
    f: impl FnOnce(&mut NetSession<DynPipe<'_>, DynPipe<'_>>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    with_net_session_inner(server, server_pubkey, client, compression, auth, low_priority, cancel, None, f)
}

#[allow(clippy::too_many_arguments)]
pub fn with_net_session_timeout<T>(
    server: &str,
    server_pubkey: Ed25519PublicKey,
    client: &str,
    compression: Compression,
    auth: &ClientAuth,
    low_priority: bool,
    cancel: Arc<AtomicBool>,
    timeout: Duration,
    f: impl FnOnce(&mut NetSession<DynPipe<'_>, DynPipe<'_>>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    with_net_session_inner(server, server_pubkey, client, compression, auth, low_priority, cancel, Some(timeout), f)
}
