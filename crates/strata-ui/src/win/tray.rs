// SPDX-License-Identifier: CC0-1.0

//! Native Win32 system tray icon, single-instance activation mutex, hidden top-level
//! message window (for `TaskbarCreated`, `WM_SETTINGCHANGE`, `WM_QUERYENDSESSION`,
//! `WM_ENDSESSION`, and WiX `CloseApplication` `WM_CLOSE`), and non-blocking background
//! status poller.

use std::cell::RefCell;
use std::mem::size_of;
use std::ptr::{from_ref, null, null_mut};
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use strata_proto::local::ConnSemaphore;
use strata_svc::ipc::SourceRunState;
use strata_svc::win::{
    OwnedHandle, ProcThreadAttrList, SecurityDescriptor, TokenUserSid, is_win32_error, last_os_error, last_win32_error,
    open_process_token, system_windows_directory, to_wide, verify_handle_admin_owner, win32_io_error,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, HANDLE, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::Security::{
    GetSidIdentifierAuthority, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsValidSid,
    SECURITY_MANDATORY_LABEL_AUTHORITY, TOKEN_ELEVATION_TYPE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenElevationType,
    TokenElevationTypeDefault, TokenElevationTypeFull, TokenElevationTypeLimited, TokenIntegrityLevel, TokenSessionId,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::SystemServices::SECURITY_MANDATORY_HIGH_RID;
use windows_sys::Win32::System::Threading::{
    CreateMutexW, CreateProcessW, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcessId, OpenProcess,
    PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, PROCESS_CREATE_PROCESS, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, STARTUPINFOEXW, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_ERROR, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NIM_SETVERSION, NIN_BALLOONUSERCLICK, NIN_SELECT, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
    ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DestroyWindow, DispatchMessageW, FindWindowW, GWLP_USERDATA, GetCursorPos, GetMessageW, GetShellWindow,
    GetWindowLongPtrW, GetWindowThreadProcessId, HMENU, MB_ICONERROR, MB_OK, MF_SEPARATOR, MF_STRING, MSG,
    MSGFLT_ALLOW, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SW_SHOWNORMAL,
    SetForegroundWindow, SetWindowLongPtrW, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
    TranslateMessage, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONDBLCLK, WM_LBUTTONUP,
    WM_NULL, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETTINGCHANGE, WNDCLASSEXW, WS_OVERLAPPED,
};
use zeroize::Zeroizing;

use crate::backend::{ActionOutcome, DashboardSnapshot, ExportJobState, UiBackend};
use crate::http::LoopbackServer;
use crate::state::{
    MANDATORY_HIGH_RID, MAX_BALLOON_BODY_UTF16, MAX_BALLOON_TITLE_UTF16, NotificationTracker,
    TOKEN_ELEVATION_TYPE_DEFAULT, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_LIMITED, TrayHealth,
    TrayNotification, compute_health, format_admin_mutex_name, format_tooltip, shell_integrity_allowed, truncate_utf16,
    validate_loopback_launch_url,
};
use crate::win::ComStaGuard;
use crate::win::icon::{IconSet, system_uses_light_theme};

pub const STANDARD_MUTEX_NAME: &str = r"Local\MesaStrataUi";
pub const STANDARD_WINDOW_CLASS: &str = "MesaStrataUiWindow";
pub const ADMIN_WINDOW_CLASS: &str = "MesaStrataUiAdminWindow";
pub const ACTIVATE_MESSAGE_NAME: &str = "MesaStrataUiActivate";

const ADMIN_MUTEX_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const MAX_WIN32_PATH_UTF16: usize = 32_768;
const MAX_TOKEN_INFO_BYTES: usize = 4096;
const ADMIN_DASHBOARD_SAME_USER_ERR: &str = "Admin Mode dashboard requires a same-user Administrator desktop session (refusing to hand an Admin auth token across a user-SID boundary). Use the standard dashboard for read-only status and individual UAC actions, or sign in as an Administrator.";
const _: () =
    assert!(ADMIN_DASHBOARD_SAME_USER_ERR.is_ascii() && ADMIN_DASHBOARD_SAME_USER_ERR.len() <= MAX_BALLOON_BODY_UTF16);
const _: () = assert!(TOKEN_ELEVATION_TYPE_DEFAULT == TokenElevationTypeDefault);
const _: () = assert!(TOKEN_ELEVATION_TYPE_FULL == TokenElevationTypeFull);
const _: () = assert!(TOKEN_ELEVATION_TYPE_LIMITED == TokenElevationTypeLimited);
const _: () = assert!(MANDATORY_HIGH_RID == SECURITY_MANDATORY_HIGH_RID as u32);

const TRAY_ICON_ID: u32 = 1;
const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_STATE_UPDATE: u32 = WM_APP + 2;
const NIN_KEYSELECT: u32 = NIN_SELECT + 1;

const MAX_MENU_SOURCES: usize = 8;
const MAX_CONCURRENT_TRAY_ACTIONS: usize = 4;
const CMD_OPEN: u32 = 1001;
const CMD_RELOAD: u32 = 1002;
const CMD_EXIT: u32 = 1003;
const CMD_BACKUP_BASE: u32 = 2000;

const POLL_FAST: Duration = Duration::from_millis(1500);
const POLL_IDLE: Duration = Duration::from_secs(15);
const ACTIVATE_FIND_RETRIES: usize = 10;
const ACTIVATE_FIND_SLEEP: Duration = Duration::from_millis(50);
const SHELL_PREFLIGHT_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const SHELL_PREFLIGHT_POLL_INTERVAL: Duration = Duration::from_millis(250);

fn current_session_id() -> anyhow::Result<u32> {
    // SAFETY: `GetCurrentProcessId` takes no pointers and always succeeds.
    let pid = unsafe { GetCurrentProcessId() };
    let mut session_id = 0u32;
    // SAFETY: `&mut session_id` is a valid writable `u32` out-pointer.
    if unsafe { ProcessIdToSessionId(pid, &mut session_id) } == 0 {
        return Err(last_os_error()).context("ProcessIdToSessionId(current process)");
    }
    Ok(session_id)
}

pub struct SingleInstance {
    _mutex: OwnedHandle,
    class_name: &'static str,
    window_title: &'static str,
    activate_msg: u32,
}

impl SingleInstance {
    pub fn acquire(elevated: bool, activate_existing: bool) -> anyhow::Result<Option<Self>> {
        let (mutex_name, class_name, window_title, admin_sd) = if elevated {
            // Medium-integrity processes lack `SeCreateGlobalPrivilege` to squat `Global\`;
            // qualify by session ID and apply an admin-only DACL + owner check as defense-in-depth.
            let session_id = current_session_id()?;
            let sd = SecurityDescriptor::from_sddl(ADMIN_MUTEX_SDDL)
                .context("building admin single-instance mutex security descriptor")?;
            (format_admin_mutex_name(session_id), ADMIN_WINDOW_CLASS, "MesaStrata (Admin)", Some(sd))
        } else {
            (STANDARD_MUTEX_NAME.to_string(), STANDARD_WINDOW_CLASS, "MesaStrata", None)
        };

        let activate_msg_w = to_wide(ACTIVATE_MESSAGE_NAME);
        // SAFETY: `activate_msg_w` is NUL-terminated UTF-16.
        let activate_msg = unsafe { RegisterWindowMessageW(activate_msg_w.as_ptr()) };

        let sa = admin_sd.as_ref().map(|sd| sd.security_attributes(false));
        let sa_ptr = sa.as_ref().map_or(null(), from_ref);
        let mutex_w = to_wide(&mutex_name);
        // SAFETY: `mutex_w` is NUL-terminated UTF-16; when present, `sa_ptr` points to a valid
        // `SECURITY_ATTRIBUTES` whose descriptor stays live in `admin_sd` across the call; the
        // returned handle is adopted into `OwnedHandle`.
        let raw_mutex = unsafe { CreateMutexW(sa_ptr, 0, mutex_w.as_ptr()) };
        let mutex_err = last_win32_error();
        // SAFETY: `CreateMutexW` returns null on failure or an owned kernel mutex handle.
        let mutex = unsafe { OwnedHandle::from_raw(raw_mutex) }.ok_or_else(|| {
            anyhow::Error::new(win32_io_error(mutex_err)).context(format!("CreateMutexW({mutex_name})"))
        })?;

        if elevated {
            verify_handle_admin_owner(&mutex, false, &format!("admin single-instance mutex {mutex_name}"))
                .context("verifying admin single-instance mutex owner")?;
        }

        if mutex_err == ERROR_ALREADY_EXISTS {
            if activate_existing && activate_msg != 0 {
                let class_w = to_wide(class_name);
                for attempt in 0..ACTIVATE_FIND_RETRIES {
                    // SAFETY: `class_w` is NUL-terminated UTF-16.
                    let existing = unsafe { FindWindowW(class_w.as_ptr(), null()) };
                    if !existing.is_null() {
                        // SAFETY: `existing` is a non-null HWND and `activate_msg` carries no pointer payloads.
                        unsafe {
                            PostMessageW(existing, activate_msg, 0, 0);
                        }
                        break;
                    }
                    if attempt + 1 < ACTIVATE_FIND_RETRIES {
                        thread::sleep(ACTIVATE_FIND_SLEEP);
                    }
                }
            }
            return Ok(None);
        }

        Ok(Some(Self { _mutex: mutex, class_name, window_title, activate_msg }))
    }
}

#[derive(Clone, Copy)]
struct SendHwnd(isize);

impl SendHwnd {
    fn new(hwnd: HWND) -> Self {
        Self(hwnd as isize)
    }

    fn as_raw(self) -> HWND {
        self.0 as HWND
    }
}

#[derive(Default)]
struct PollerSignal {
    stop: bool,
    poll_now: bool,
}

fn nudge_poller(signal: &(Mutex<PollerSignal>, Condvar)) {
    let (lock, cv) = signal;
    let mut sig = lock.lock().unwrap_or_else(|p| p.into_inner());
    sig.poll_now = true;
    cv.notify_all();
}

fn stop_poller(signal: &(Mutex<PollerSignal>, Condvar)) {
    let (lock, cv) = signal;
    let mut sig = lock.lock().unwrap_or_else(|p| p.into_inner());
    sig.stop = true;
    cv.notify_all();
}

struct OwnedMenu(HMENU);

impl Drop for OwnedMenu {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a uniquely owned popup menu created by `CreatePopupMenu`.
            unsafe {
                DestroyMenu(self.0);
            }
        }
    }
}

struct OwnedWindow(HWND);

impl OwnedWindow {
    fn into_raw(self) -> HWND {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for OwnedWindow {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid HWND owned by this thread before `TrayWindowGuard` takes over.
            unsafe {
                DestroyWindow(self.0);
            }
        }
    }
}

fn copy_wide_trunc(dst: &mut [u16], text: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let limit = dst.len() - 1;
    let mut i = 0usize;
    let mut pair = [0u16; 2];
    for ch in text.chars() {
        let encoded = ch.encode_utf16(&mut pair);
        if i + encoded.len() > limit {
            break;
        }
        dst[i..i + encoded.len()].copy_from_slice(encoded);
        i += encoded.len();
    }
    dst[i] = 0;
}

fn query_process_image_path(proc_handle: &OwnedHandle) -> anyhow::Result<String> {
    let mut buf = vec![0u16; 260];
    loop {
        let mut len = buf.len() as u32;
        // SAFETY: `proc_handle` is open with `PROCESS_QUERY_LIMITED_INFORMATION` and `buf` is
        // writable for `len` UTF-16 code units.
        let ok = unsafe { QueryFullProcessImageNameW(proc_handle.as_raw(), 0, buf.as_mut_ptr(), &mut len) };
        if ok != 0 {
            let written = (len as usize).min(buf.len());
            return String::from_utf16(&buf[..written]).context("QueryFullProcessImageNameW returned invalid UTF-16");
        }
        let err = last_win32_error();
        if err == ERROR_INSUFFICIENT_BUFFER && buf.len() < MAX_WIN32_PATH_UTF16 {
            buf.resize((buf.len() * 2).min(MAX_WIN32_PATH_UTF16), 0);
            continue;
        }
        return Err(win32_io_error(err)).context("QueryFullProcessImageNameW");
    }
}

fn token_session_id(token: &OwnedHandle) -> anyhow::Result<u32> {
    let mut session_id = 0u32;
    let mut ret_len = 0u32;
    // SAFETY: `token` is open with `TOKEN_QUERY`; `TokenSessionId` writes a single `u32`.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenSessionId,
            (&raw mut session_id).cast(),
            size_of::<u32>() as u32,
            &mut ret_len,
        )
    };
    if ok == 0 {
        return Err(last_os_error()).context("GetTokenInformation(TokenSessionId)");
    }
    if ret_len != size_of::<u32>() as u32 {
        bail!("GetTokenInformation(TokenSessionId) returned unexpected size {ret_len}");
    }
    Ok(session_id)
}

fn token_elevation_type(token: &OwnedHandle) -> anyhow::Result<TOKEN_ELEVATION_TYPE> {
    let mut elevation_type: TOKEN_ELEVATION_TYPE = 0;
    let mut ret_len = 0u32;
    // SAFETY: `token` is open with `TOKEN_QUERY`; `TokenElevationType` writes a single `TOKEN_ELEVATION_TYPE`.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenElevationType,
            (&raw mut elevation_type).cast(),
            size_of::<TOKEN_ELEVATION_TYPE>() as u32,
            &mut ret_len,
        )
    };
    if ok == 0 {
        return Err(last_os_error()).context("GetTokenInformation(TokenElevationType)");
    }
    if ret_len != size_of::<TOKEN_ELEVATION_TYPE>() as u32 {
        bail!("GetTokenInformation(TokenElevationType) returned unexpected size {ret_len}");
    }
    Ok(elevation_type)
}

fn token_integrity_rid(token: &OwnedHandle) -> anyhow::Result<u32> {
    let mut needed = 0u32;
    // SAFETY: `token` is open with `TOKEN_QUERY`; sizing query passes null buffer with length 0.
    let ok = unsafe { GetTokenInformation(token.as_raw(), TokenIntegrityLevel, null_mut(), 0, &mut needed) };
    if ok != 0 {
        bail!("GetTokenInformation(TokenIntegrityLevel) unexpectedly succeeded with zero-length buffer");
    }
    let err = last_win32_error();
    if err != ERROR_INSUFFICIENT_BUFFER {
        return Err(win32_io_error(err)).context("GetTokenInformation(TokenIntegrityLevel, size)");
    }
    let needed_usize = needed as usize;
    if needed_usize < size_of::<TOKEN_MANDATORY_LABEL>() || needed_usize > MAX_TOKEN_INFO_BYTES {
        bail!("GetTokenInformation(TokenIntegrityLevel) size {needed} out of bounds");
    }

    let mut buf = vec![0u64; needed_usize.div_ceil(size_of::<u64>())];
    let buf_bytes = buf.len() * size_of::<u64>();
    let mut ret_len = 0u32;
    // SAFETY: `token` is open with `TOKEN_QUERY` and `buf` is 8-byte aligned and writable for `buf_bytes`.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenIntegrityLevel,
            buf.as_mut_ptr().cast(),
            buf_bytes as u32,
            &mut ret_len,
        )
    };
    if ok == 0 {
        return Err(last_os_error()).context("GetTokenInformation(TokenIntegrityLevel)");
    }
    if (ret_len as usize) < size_of::<TOKEN_MANDATORY_LABEL>() {
        bail!("GetTokenInformation(TokenIntegrityLevel) returned truncated payload ({ret_len} bytes)");
    }

    // SAFETY: `buf` is 8-byte aligned (satisfying `TOKEN_MANDATORY_LABEL` alignment) and holds at
    // least `size_of::<TOKEN_MANDATORY_LABEL>()` bytes populated by `GetTokenInformation`.
    let label = unsafe { &*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    let sid = label.Label.Sid;
    if sid.is_null() {
        bail!("TokenIntegrityLevel returned null integrity SID");
    }
    // SAFETY: `sid` points into `buf`, which stays live for the rest of this function.
    if unsafe { IsValidSid(sid) } == 0 {
        bail!("TokenIntegrityLevel returned invalid SID");
    }
    // SAFETY: `sid` was validated by `IsValidSid` and points into live `buf`.
    let auth_ptr = unsafe { GetSidIdentifierAuthority(sid) };
    if auth_ptr.is_null() {
        bail!("GetSidIdentifierAuthority returned null");
    }
    // SAFETY: `auth_ptr` is non-null and points into the validated SID inside `buf`.
    let auth = unsafe { (*auth_ptr).Value };
    if auth != SECURITY_MANDATORY_LABEL_AUTHORITY.Value {
        bail!("unexpected integrity SID authority {auth:?}");
    }
    // SAFETY: `sid` was validated by `IsValidSid` and points into live `buf`.
    let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    if count_ptr.is_null() {
        bail!("GetSidSubAuthorityCount returned null");
    }
    // SAFETY: `count_ptr` is non-null and points into the validated SID inside `buf`.
    let count = unsafe { *count_ptr };
    if count == 0 {
        bail!("TokenIntegrityLevel SID has zero sub-authorities");
    }
    // SAFETY: `sid` is valid and `count - 1` is strictly less than its sub-authority count.
    let rid_ptr = unsafe { GetSidSubAuthority(sid, u32::from(count - 1)) };
    if rid_ptr.is_null() {
        bail!("GetSidSubAuthority returned null");
    }
    // SAFETY: `rid_ptr` is non-null and points into the validated SID inside `buf`.
    Ok(unsafe { *rid_ptr })
}

pub fn show_error_dialog(title: &str, body: &str) {
    let title_w = to_wide(title);
    let body_w = to_wide(body);
    // SAFETY: `body_w` and `title_w` are NUL-terminated UTF-16 buffers live across `MessageBoxW`;
    // a null owner `HWND` displays an unowned modal error dialog.
    unsafe {
        MessageBoxW(null_mut(), body_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[derive(Debug)]
pub enum ShellPreflightError {
    NoShellWindow,
    Rejected(anyhow::Error),
}

impl ShellPreflightError {
    pub fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::NoShellWindow => anyhow!("cannot start Admin Mode: no interactive desktop shell window"),
            Self::Rejected(err) => err,
        }
    }
}

fn verify_desktop_shell_hwnd(shell_hwnd: HWND) -> anyhow::Result<(String, OwnedHandle)> {
    let win_dir = system_windows_directory()?;
    let explorer_exe = format!("{}\\explorer.exe", win_dir.trim_end_matches('\\'));

    let mut shell_pid = 0u32;
    // SAFETY: `shell_hwnd` is non-null and `&mut shell_pid` is a valid writable `u32` out-pointer.
    let shell_tid = unsafe { GetWindowThreadProcessId(shell_hwnd, &mut shell_pid) };
    if shell_tid == 0 || shell_pid == 0 {
        return Err(last_os_error()).context("GetWindowThreadProcessId(desktop shell)");
    }

    // SAFETY: Opening the shell process with query + parent-assignment rights; adopted into `OwnedHandle`.
    let raw_shell_proc =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_PROCESS, 0, shell_pid) };
    let open_err = last_win32_error();
    // SAFETY: `OpenProcess` returns null on failure or an owned process handle.
    let shell_proc = match unsafe { OwnedHandle::from_raw(raw_shell_proc) } {
        Some(h) => h,
        None if open_err == ERROR_ACCESS_DENIED => bail!("{ADMIN_DASHBOARD_SAME_USER_ERR}"),
        None => return Err(win32_io_error(open_err)).context(format!("OpenProcess(shell pid {shell_pid})")),
    };

    let shell_image = query_process_image_path(&shell_proc)?;
    if !shell_image.eq_ignore_ascii_case(&explorer_exe) {
        bail!("refusing Admin Mode: shell image {shell_image:?} does not match {explorer_exe:?}");
    }

    let shell_token = match open_process_token(Some(&shell_proc), TOKEN_QUERY) {
        Ok(token) => token,
        Err(err) if is_win32_error(&err, ERROR_ACCESS_DENIED) => bail!("{ADMIN_DASHBOARD_SAME_USER_ERR}"),
        Err(err) => return Err(err).context("OpenProcessToken(shell)"),
    };
    let our_session = current_session_id()?;
    let shell_session = token_session_id(&shell_token)?;
    if shell_session != our_session {
        bail!("refusing Admin Mode: shell session {shell_session} differs from current session {our_session}");
    }

    // Same-user sessions (split-token UAC, built-in Administrator, or `EnableLUA=0`) share an
    // identical `TokenUser` SID; cross-user Over-the-Shoulder UAC runs Explorer under a different
    // user and must fail closed instead of exposing an Admin tray or handing an Admin launch token
    // across a user-SID boundary.
    let our_token = open_process_token(None, TOKEN_QUERY).context("OpenProcessToken(current process)")?;
    let our_user = TokenUserSid::query(&our_token).context("querying current process TokenUser")?;
    let shell_user = TokenUserSid::query(&shell_token).context("querying shell process TokenUser")?;
    if !our_user.matches(&shell_user) {
        bail!("{ADMIN_DASHBOARD_SAME_USER_ERR}");
    }

    let our_elevation_type = token_elevation_type(&our_token)?;
    let shell_elevation_type = token_elevation_type(&shell_token)?;
    let shell_il = token_integrity_rid(&shell_token)?;
    if !shell_integrity_allowed(shell_il, our_elevation_type, shell_elevation_type) {
        bail!(
            "refusing Admin Mode: shell integrity RID 0x{shell_il:04X} not allowed for elevation types (ours={our_elevation_type}, shell={shell_elevation_type})"
        );
    }

    Ok((explorer_exe, shell_proc))
}

pub fn verify_same_user_desktop_shell() -> Result<(String, OwnedHandle), ShellPreflightError> {
    // SAFETY: `GetShellWindow` takes no arguments and returns null or the desktop shell's `HWND`.
    let shell_hwnd = unsafe { GetShellWindow() };
    if shell_hwnd.is_null() {
        return Err(ShellPreflightError::NoShellWindow);
    }
    verify_desktop_shell_hwnd(shell_hwnd).map_err(ShellPreflightError::Rejected)
}

pub fn verify_same_user_desktop_shell_with_retry(wait_for_shell: bool) -> anyhow::Result<(String, OwnedHandle)> {
    let deadline = wait_for_shell.then(|| Instant::now() + SHELL_PREFLIGHT_WAIT_TIMEOUT);
    loop {
        match verify_same_user_desktop_shell() {
            Ok(shell) => return Ok(shell),
            Err(ShellPreflightError::NoShellWindow) => {
                let Some(deadline) = deadline else {
                    return Err(ShellPreflightError::NoShellWindow.into_anyhow());
                };
                let now = Instant::now();
                if now >= deadline {
                    return Err(ShellPreflightError::NoShellWindow.into_anyhow());
                }
                thread::sleep(SHELL_PREFLIGHT_POLL_INTERVAL.min(deadline - now));
            }
            Err(ShellPreflightError::Rejected(err)) => return Err(err),
        }
    }
}

fn open_url_deelevated(url: &str) -> anyhow::Result<()> {
    let (explorer_exe, shell_proc) = verify_same_user_desktop_shell().map_err(ShellPreflightError::into_anyhow)?;
    let win_dir = explorer_exe
        .strip_suffix("\\explorer.exe")
        .filter(|d| !d.is_empty())
        .context("deriving Windows directory from verified explorer.exe path")?;

    let explorer_exe_w = to_wide(&explorer_exe);
    let win_dir_w = to_wide(win_dir);
    let cmd_line = Zeroizing::new(format!("\"{explorer_exe}\" \"{url}\""));
    let mut cmd_line_w = Zeroizing::new(to_wide(&cmd_line));

    let shell_handle: HANDLE = shell_proc.as_raw();
    {
        let mut attr_list = ProcThreadAttrList::new(1)?;
        // SAFETY: `shell_handle` outlives this block, staying live and unmoved across `CreateProcessW`
        // and `attr_list` drop.
        unsafe {
            attr_list.update(
                PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
                (&raw const shell_handle).cast(),
                size_of::<HANDLE>(),
            )?;
        }

        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.lpAttributeList = attr_list.as_ptr();
        let mut pi = PROCESS_INFORMATION::default();

        // Calling `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` and no explicit token
        // makes `PspAllocateProcess` inherit `shell_proc`'s primary token directly (Medium-IL under
        // split-token UAC, or the session's non-split token when `TokenElevationTypeDefault` applies)
        // without `seclogon` or `SeAssignPrimaryTokenPrivilege`.
        // SAFETY: `explorer_exe_w`, `cmd_line_w` (mutable per Win32 contract), and `win_dir_w` are
        // NUL-terminated UTF-16 buffers live across the call; `si` is a valid `STARTUPINFOEXW` paired
        // with `EXTENDED_STARTUPINFO_PRESENT`, and returned handles are adopted immediately below.
        let ok = unsafe {
            CreateProcessW(
                explorer_exe_w.as_ptr(),
                cmd_line_w.as_mut_ptr(),
                null(),
                null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT,
                null(),
                win_dir_w.as_ptr(),
                (&raw const si).cast::<STARTUPINFOW>(),
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(last_os_error()).context("CreateProcessW(de-elevated explorer.exe)");
        }
        // SAFETY: `CreateProcessW` succeeded and transferred ownership of `pi.hProcess`.
        let _child_proc = unsafe { OwnedHandle::from_raw(pi.hProcess) };
        // SAFETY: `CreateProcessW` succeeded and transferred ownership of `pi.hThread`.
        let _child_thread = unsafe { OwnedHandle::from_raw(pi.hThread) };
    }
    Ok(())
}

fn open_url_in_browser(url: &str, elevated: bool) -> anyhow::Result<()> {
    if !validate_loopback_launch_url(url) {
        bail!("refusing to open non-loopback or unsafe dashboard URL");
    }
    if elevated {
        return open_url_deelevated(url);
    }
    let verb_w = to_wide("open");
    let url_w = Zeroizing::new(to_wide(url));
    // SAFETY: `verb_w` and `url_w` are NUL-terminated UTF-16 buffers live across the call; null optional args are permitted.
    let rc =
        unsafe { ShellExecuteW(null_mut(), verb_w.as_ptr(), url_w.as_ptr(), null(), null(), SW_SHOWNORMAL) } as isize;
    if rc <= 32 {
        bail!("ShellExecuteW(open dashboard) failed with code {rc}");
    }
    Ok(())
}

struct MenuOpenGuard<'a>(&'a RefCell<TrayMutable>);

impl Drop for MenuOpenGuard<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().menu_open = false;
    }
}

struct TrayMutable {
    // `Rc<IconSet>` keeps an `HICON` alive across `Shell_NotifyIconW` even if a re-entrant
    // `WM_SETTINGCHANGE` rebuilds icons mid-call.
    icons: Rc<IconSet>,
    light_taskbar: bool,
    health: TrayHealth,
    tooltip: String,
    sources: Vec<String>,
    tracker: NotificationTracker,
    version4: bool,
    icon_added: bool,
    shutting_down: bool,
    menu_open: bool,
    window_destroyed: bool,
}

struct TrayAppState {
    hwnd: HWND,
    server: Arc<LoopbackServer>,
    backend: Arc<dyn UiBackend>,
    action_sem: Arc<ConnSemaphore>,
    latest_snapshot: Arc<Mutex<Option<DashboardSnapshot>>>,
    poller_signal: Arc<(Mutex<PollerSignal>, Condvar)>,
    taskbar_created_msg: u32,
    activate_msg: u32,
    elevated: bool,
    mutable: RefCell<TrayMutable>,
}

impl TrayAppState {
    fn base_nid(&self) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: TRAY_ICON_ID,
            ..Default::default()
        }
    }

    fn add_tray_icon(&self) -> anyhow::Result<()> {
        let (icons, health, tooltip) = {
            let m = self.mutable.borrow();
            if m.shutting_down {
                return Ok(());
            }
            (Rc::clone(&m.icons), m.health, m.tooltip.clone())
        };
        let mut nid = self.base_nid();
        // `NIF_SHOWTIP` is required under `NOTIFYICON_VERSION_4` so standard hover tooltips render.
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = icons.for_health(health);
        copy_wide_trunc(&mut nid.szTip, &tooltip);

        // SAFETY: `nid` has valid `cbSize`, live `hwnd`, live `hIcon` kept alive by `icons`,
        // and NUL-terminated `szTip`; no `RefCell` borrow is active across the Win32 call.
        if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) } == 0 {
            bail!("Shell_NotifyIconW(NIM_ADD) failed");
        }
        // `Shell_NotifyIconW` can pump re-entrant messages (for example, `WM_CLOSE`/`WM_ENDSESSION`);
        // if shutdown began mid-call, delete the icon immediately so no orphan remains in the shell.
        if self.mutable.borrow().shutting_down {
            let del = self.base_nid();
            // SAFETY: `del` is a valid `NOTIFYICONDATAW` naming the `(hWnd, uID)` pair just added
            // and no `RefCell` borrow is held; even if a re-entrant `WM_CLOSE` already destroyed
            // `self.hwnd`, `Shell_NotifyIconW(NIM_DELETE)` matches by `(hWnd, uID)` value and
            // fails harmlessly if already removed.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &del);
            }
            return Ok(());
        }
        self.mutable.borrow_mut().icon_added = true;

        let mut ver = self.base_nid();
        ver.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        // SAFETY: `ver` has valid `cbSize` and `hwnd` matching the added icon; no borrow held.
        let v4 = unsafe { Shell_NotifyIconW(NIM_SETVERSION, &ver) } != 0;
        self.mutable.borrow_mut().version4 = v4;
        Ok(())
    }

    fn update_tray_icon(&self, balloon: Option<&TrayNotification>) {
        let (icons, health, tooltip) = {
            let m = self.mutable.borrow();
            if !m.icon_added {
                return;
            }
            (Rc::clone(&m.icons), m.health, m.tooltip.clone())
        };
        let mut nid = self.base_nid();
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.hIcon = icons.for_health(health);
        copy_wide_trunc(&mut nid.szTip, &tooltip);

        if let Some(notif) = balloon {
            nid.uFlags |= NIF_INFO;
            copy_wide_trunc(&mut nid.szInfoTitle, &notif.title);
            copy_wide_trunc(&mut nid.szInfo, &notif.body);
            nid.dwInfoFlags = if notif.is_error { NIIF_ERROR } else { NIIF_WARNING };
        }

        // SAFETY: `nid` holds valid `cbSize`, live `hwnd`, live `hIcon` kept alive by `icons`,
        // and NUL-terminated UTF-16 buffers; no `RefCell` borrow is held.
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn remove_tray_icon(&self) {
        let should_delete = {
            let mut m = self.mutable.borrow_mut();
            if !m.icon_added {
                return;
            }
            m.icon_added = false;
            true
        };
        if should_delete {
            let nid = self.base_nid();
            // SAFETY: `nid` references the previously added tray icon for this live `hwnd`; no borrow held.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
        }
    }

    fn show_error_balloon(&self, title: &str, body: &str) {
        let notif = TrayNotification {
            title: truncate_utf16(title, MAX_BALLOON_TITLE_UTF16),
            body: truncate_utf16(body, MAX_BALLOON_BODY_UTF16),
            is_error: true,
        };
        self.update_tray_icon(Some(&notif));
    }

    fn open_dashboard(&self) -> anyhow::Result<()> {
        if self.mutable.borrow().shutting_down {
            return Ok(());
        }
        let url = self.server.launch_url().context("minting dashboard launch URL")?;
        open_url_in_browser(&url, self.elevated)
    }

    fn open_dashboard_or_notify(&self) {
        if let Err(e) = self.open_dashboard() {
            log::error!("failed to open dashboard: {e:#}");
            self.show_error_balloon("MesaStrata could not open dashboard", &format!("{e:#}"));
        }
    }

    fn apply_state_update(&self) {
        let snapshot = self.latest_snapshot.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let Some(snapshot) = snapshot else {
            return;
        };
        let next_health = compute_health(&snapshot);
        let next_tip = format_tooltip(&snapshot);
        let (need_add, changed) = {
            let mut m = self.mutable.borrow_mut();
            if m.shutting_down {
                return;
            }
            let changed = next_health != m.health || next_tip != m.tooltip;
            m.health = next_health;
            m.tooltip = next_tip;
            m.sources = snapshot.sources.iter().take(MAX_MENU_SOURCES).map(|s| s.name.clone()).collect();
            (!m.icon_added, changed)
        };
        if need_add && let Err(e) = self.add_tray_icon() {
            log::warn!("tray icon registration retry failed: {e:#}");
            return;
        }
        // Advance the edge-triggered tracker only after the tray icon exists so logon-time
        // registration failures retry and deliver notifications once Explorer is ready.
        let notif = {
            let mut m = self.mutable.borrow_mut();
            if m.shutting_down || !m.icon_added {
                return;
            }
            m.tracker.update(&snapshot)
        };
        if notif.is_some() || (!need_add && changed) {
            self.update_tray_icon(notif.as_ref());
        }
    }

    fn spawn_tray_action(&self, label: String, action: impl FnOnce(&dyn UiBackend) -> ActionOutcome + Send + 'static) {
        let Some(permit) = self.action_sem.try_acquire() else {
            log::warn!("tray {label} rejected: too many tray actions in progress");
            self.show_error_balloon(
                "MesaStrata busy",
                "Too many tray actions are already in progress; wait a moment and retry.",
            );
            return;
        };
        let backend = Arc::clone(&self.backend);
        let signal = Arc::clone(&self.poller_signal);
        if let Err(e) = thread::Builder::new().name("strata-ui-action".to_string()).spawn(move || {
            let _permit = permit;
            let outcome = action(backend.as_ref());
            match &outcome {
                ActionOutcome::Failed(err) => log::warn!("tray {label} failed: {err}"),
                ActionOutcome::ElevationRequired => log::warn!("tray {label} requires elevation"),
                ActionOutcome::Cancelled | ActionOutcome::Accepted(_) | ActionOutcome::Completed(_) => {}
            }
            if !matches!(outcome, ActionOutcome::Cancelled) {
                nudge_poller(&signal);
            }
        }) {
            log::warn!("failed to spawn tray action worker: {e}");
        }
    }

    fn refresh_theme(&self) {
        let light = system_uses_light_theme();
        if self.mutable.borrow().light_taskbar == light {
            return;
        }
        if let Ok(icons) = IconSet::build(light) {
            let should_update = {
                let mut m = self.mutable.borrow_mut();
                if m.shutting_down {
                    false
                } else {
                    m.light_taskbar = light;
                    m.icons = Rc::new(icons);
                    true
                }
            };
            if should_update {
                self.update_tray_icon(None);
            }
        }
    }

    fn show_context_menu(&self, anchor: Option<POINT>) {
        let menu_sources = {
            let mut m = self.mutable.borrow_mut();
            if m.shutting_down || m.menu_open {
                return;
            }
            m.menu_open = true;
            m.sources.clone()
        };
        let _menu_guard = MenuOpenGuard(&self.mutable);

        // SAFETY: `CreatePopupMenu` takes no pointers and returns null or a fresh `HMENU` adopted by `OwnedMenu`.
        let raw_menu = unsafe { CreatePopupMenu() };
        if raw_menu.is_null() {
            return;
        }
        let menu = OwnedMenu(raw_menu);

        let append_str = |id: u32, label: &str| {
            let wide = to_wide(label);
            // SAFETY: `menu.0` is a valid `HMENU` and `wide` is NUL-terminated UTF-16.
            unsafe {
                AppendMenuW(menu.0, MF_STRING, id as usize, wide.as_ptr());
            }
        };
        let append_sep = || {
            // SAFETY: `menu.0` is a valid `HMENU`; null `lpNewItem` is ignored for `MF_SEPARATOR`.
            unsafe {
                AppendMenuW(menu.0, MF_SEPARATOR, 0, null());
            }
        };

        let open_label = if self.elevated { "Open Dashboard (Admin)" } else { "Open Dashboard" };
        append_str(CMD_OPEN, open_label);
        if !menu_sources.is_empty() {
            append_sep();
            for (idx, name) in menu_sources.iter().enumerate() {
                append_str(CMD_BACKUP_BASE + idx as u32, &format!("Back Up {name}"));
            }
        }
        append_sep();
        append_str(CMD_RELOAD, "Reload Configuration");
        append_str(CMD_EXIT, "Exit");

        let pt = anchor.unwrap_or_else(|| {
            let mut p = POINT { x: 0, y: 0 };
            // SAFETY: `&mut p` is a valid writable `POINT` out-pointer.
            unsafe {
                GetCursorPos(&mut p);
            }
            p
        });

        // SAFETY: `self.hwnd` and `menu.0` are valid handles on this UI thread; all `RefCell`
        // borrows were dropped before entering `TrackPopupMenu`, which can re-enter `tray_wnd_proc`.
        let cmd = unsafe {
            SetForegroundWindow(self.hwnd);
            TrackPopupMenu(menu.0, TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD, pt.x, pt.y, 0, self.hwnd, null())
        } as u32;

        if self.mutable.borrow().shutting_down {
            return;
        }

        // Force a task switch after `TrackPopupMenu` per KB Q135788 so subsequent clicks re-open cleanly.
        // SAFETY: `self.hwnd` is still live (`!shutting_down`) and `WM_NULL` takes no pointer payloads.
        unsafe {
            PostMessageW(self.hwnd, WM_NULL, 0, 0);
        }

        match cmd {
            0 => {}
            CMD_OPEN => self.open_dashboard_or_notify(),
            CMD_RELOAD => self.spawn_tray_action("reload config".to_string(), |b| b.reload_config()),
            CMD_EXIT => {
                // SAFETY: `self.hwnd` is live on this UI thread and `WM_CLOSE` carries no pointer payloads.
                unsafe {
                    PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
                }
            }
            id if id >= CMD_BACKUP_BASE && ((id - CMD_BACKUP_BASE) as usize) < menu_sources.len() => {
                let source = menu_sources[(id - CMD_BACKUP_BASE) as usize].clone();
                let label = format!("backup '{source}'");
                self.spawn_tray_action(label, move |b| b.trigger_backup(&source));
            }
            _ => {}
        }
    }

    fn begin_shutdown(&self) {
        {
            let mut m = self.mutable.borrow_mut();
            if m.shutting_down {
                return;
            }
            m.shutting_down = true;
        }
        self.remove_tray_icon();
        stop_poller(&self.poller_signal);
        self.server.shutdown();
        self.backend.begin_shutdown();
    }
}

struct TrayWindowGuard {
    hwnd: HWND,
    state_ptr: *mut TrayAppState,
}

impl TrayWindowGuard {
    fn state(&self) -> &TrayAppState {
        // SAFETY: `self.state_ptr` was allocated via `Box::into_raw` and remains live until
        // `TrayWindowGuard::drop`; only shared `&TrayAppState` references are ever formed.
        unsafe { &*self.state_ptr }
    }
}

impl Drop for TrayWindowGuard {
    fn drop(&mut self) {
        let destroyed = {
            let state = self.state();
            state.begin_shutdown();
            state.mutable.borrow().window_destroyed
        };
        if !destroyed {
            // SAFETY: `self.hwnd` is a live window owned by this UI thread; zeroing `GWLP_USERDATA`
            // before `DestroyWindow` ensures `tray_wnd_proc` never dereferences `self.state_ptr` during teardown.
            unsafe {
                SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                DestroyWindow(self.hwnd);
            }
        }
        // SAFETY: `self.hwnd` is destroyed and `GWLP_USERDATA` is `0`, so no live references or
        // callbacks exist; reclaim the single `Box::into_raw` allocation once.
        let _ = unsafe { Box::from_raw(self.state_ptr) };
    }
}

/// # Safety
///
/// Invoked exclusively by Windows as the window procedure for windows registered with
/// `STANDARD_WINDOW_CLASS` or `ADMIN_WINDOW_CLASS`. `GWLP_USERDATA` on `hwnd` must be either `0`
/// or a valid `*mut TrayAppState` allocated via `Box::into_raw` that outlives `hwnd` and is only
/// ever accessed via shared `&TrayAppState` until `GWLP_USERDATA` is cleared and `hwnd` destroyed.
unsafe extern "system" fn tray_wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `GWLP_USERDATA` is either `0` or a live `*mut TrayAppState` owned by `TrayWindowGuard`.
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const TrayAppState;
        if ptr.is_null() {
            // SAFETY: `hwnd`, `msg`, `wparam`, and `lparam` are forwarded unchanged from the Win32 wndproc callback.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        // SAFETY: Shared `&TrayAppState` is aliasing-safe across re-entrant Win32 callbacks; interior
        // mutability uses `RefCell<TrayMutable>` with borrows dropped before every re-entrant call.
        let state = unsafe { &*ptr };

        if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg {
            state.mutable.borrow_mut().icon_added = false;
            if let Err(e) = state.add_tray_icon() {
                log::warn!("tray icon re-registration on TaskbarCreated failed (will retry): {e:#}");
            }
            return 0;
        }
        if state.activate_msg != 0 && msg == state.activate_msg {
            state.open_dashboard_or_notify();
            return 0;
        }

        match msg {
            WM_APP_TRAY => {
                let event = (lparam as usize & 0xFFFF) as u32;
                let version4 = state.mutable.borrow().version4;
                let open_trigger = if version4 {
                    matches!(event, NIN_SELECT | NIN_KEYSELECT | NIN_BALLOONUSERCLICK)
                } else {
                    matches!(event, WM_LBUTTONUP | WM_LBUTTONDBLCLK | NIN_BALLOONUSERCLICK)
                };
                let menu_trigger = if version4 { event == WM_CONTEXTMENU } else { event == WM_RBUTTONUP };

                if open_trigger {
                    state.open_dashboard_or_notify();
                } else if menu_trigger {
                    let anchor = if version4 && event == WM_CONTEXTMENU && wparam != 0 {
                        Some(POINT {
                            x: (wparam & 0xFFFF) as u16 as i16 as i32,
                            y: ((wparam >> 16) & 0xFFFF) as u16 as i16 as i32,
                        })
                    } else {
                        None
                    };
                    state.show_context_menu(anchor);
                }
                0
            }
            WM_APP_STATE_UPDATE => {
                state.apply_state_update();
                0
            }
            WM_SETTINGCHANGE => {
                state.refresh_theme();
                0
            }
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if wparam != 0 {
                    state.begin_shutdown();
                    // SAFETY: Called on the UI thread owning the message queue; `PostQuitMessage` takes no pointers.
                    unsafe {
                        PostQuitMessage(0);
                    }
                }
                0
            }
            WM_CLOSE => {
                state.begin_shutdown();
                // SAFETY: `hwnd` is our hidden top-level tray window; no `RefCell` borrow is held.
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                state.begin_shutdown();
                state.mutable.borrow_mut().window_destroyed = true;
                // SAFETY: `hwnd` is live inside its own `WM_DESTROY` on the UI thread; zeroing `GWLP_USERDATA`
                // detaches `TrayAppState` before teardown finishes and `PostQuitMessage` takes no pointers.
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    PostQuitMessage(0);
                }
                0
            }
            // SAFETY: `hwnd`, `msg`, `wparam`, and `lparam` are forwarded unchanged from the Win32 wndproc callback.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }));

    match handled {
        Ok(res) => res,
        Err(_) => {
            // SAFETY: `hwnd`, `msg`, `wparam`, and `lparam` are forwarded unchanged without unwinding across FFI.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn spawn_poller(
    hwnd: SendHwnd,
    backend: Arc<dyn UiBackend>,
    latest_snapshot: Arc<Mutex<Option<DashboardSnapshot>>>,
    signal: Arc<(Mutex<PollerSignal>, Condvar)>,
) {
    let _ = thread::Builder::new().name("strata-ui-poll".to_string()).spawn(move || {
        let (lock, cv) = &*signal;
        loop {
            if lock.lock().unwrap_or_else(|p| p.into_inner()).stop {
                break;
            }
            let snap = backend.fetch_dashboard();
            let fast = snap.sources.iter().any(|s| s.state == SourceRunState::Running)
                || matches!(snap.export_job, ExportJobState::Running { .. });
            *latest_snapshot.lock().unwrap_or_else(|p| p.into_inner()) = Some(snap);

            if !lock.lock().unwrap_or_else(|p| p.into_inner()).stop {
                // SAFETY: `PostMessageW` is thread-safe, carries no pointer payloads, and fails harmlessly if `hwnd` was destroyed.
                unsafe {
                    PostMessageW(hwnd.as_raw(), WM_APP_STATE_UPDATE, 0, 0);
                }
            }

            let delay = if fast { POLL_FAST } else { POLL_IDLE };
            let deadline = Instant::now() + delay;
            let mut sig = lock.lock().unwrap_or_else(|p| p.into_inner());
            while !sig.stop && !sig.poll_now {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (next, res) = cv.wait_timeout(sig, deadline - now).unwrap_or_else(|p| p.into_inner());
                sig = next;
                if res.timed_out() {
                    break;
                }
            }
            if sig.stop {
                break;
            }
            sig.poll_now = false;
        }
    });
}

pub fn run_tray(
    instance: SingleInstance,
    backend: Arc<dyn UiBackend>,
    server: Arc<LoopbackServer>,
    open_on_launch: bool,
) -> anyhow::Result<()> {
    let _com = ComStaGuard::enter();
    let _keep_mutex = instance._mutex;

    let taskbar_w = to_wide("TaskbarCreated");
    // SAFETY: `taskbar_w` is NUL-terminated UTF-16.
    let taskbar_created_msg = unsafe { RegisterWindowMessageW(taskbar_w.as_ptr()) };

    let class_w = to_wide(instance.class_name);
    // SAFETY: Passing null queries the current process image's `HINSTANCE` with no pointer dereference.
    let hinstance = unsafe { GetModuleHandleW(null()) };
    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(tray_wnd_proc),
        hInstance: hinstance,
        lpszClassName: class_w.as_ptr(),
        ..Default::default()
    };
    // SAFETY: `wc` is fully initialized and `class_w` stays live for registration.
    if unsafe { RegisterClassExW(&wc) } == 0 {
        return Err(last_os_error()).with_context(|| format!("RegisterClassExW({})", instance.class_name));
    }

    let title_w = to_wide(instance.window_title);
    // Hidden top-level `WS_OVERLAPPED` window (not `HWND_MESSAGE`) so Windows delivers
    // `TaskbarCreated`, `WM_SETTINGCHANGE`, `WM_QUERYENDSESSION`, `WM_ENDSESSION`, and WiX `WM_CLOSE`.
    // SAFETY: `class_w` is registered above and `title_w` is NUL-terminated UTF-16.
    let raw_hwnd = unsafe {
        CreateWindowExW(
            0,
            class_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        )
    };
    if raw_hwnd.is_null() {
        return Err(last_os_error()).with_context(|| format!("CreateWindowExW({})", instance.class_name));
    }
    let owned_hwnd = OwnedWindow(raw_hwnd);

    if taskbar_created_msg != 0 {
        // Allow Explorer's medium-integrity `TaskbarCreated` broadcast through UIPI when running
        // elevated (Admin Mode); `activate_msg` deliberately stays blocked across integrity levels.
        // SAFETY: `raw_hwnd` is a valid top-level window owned by this thread.
        unsafe {
            ChangeWindowMessageFilterEx(raw_hwnd, taskbar_created_msg, MSGFLT_ALLOW, null_mut());
        }
    }

    let light_taskbar = system_uses_light_theme();
    let icons = Rc::new(IconSet::build(light_taskbar)?);
    let latest_snapshot = Arc::new(Mutex::new(None));
    let poller_signal = Arc::new((Mutex::new(PollerSignal::default()), Condvar::new()));
    let elevated = backend.is_elevated();

    let state_ptr = Box::into_raw(Box::new(TrayAppState {
        hwnd: raw_hwnd,
        server: Arc::clone(&server),
        backend: Arc::clone(&backend),
        action_sem: ConnSemaphore::new(MAX_CONCURRENT_TRAY_ACTIONS),
        latest_snapshot: Arc::clone(&latest_snapshot),
        poller_signal: Arc::clone(&poller_signal),
        taskbar_created_msg,
        activate_msg: instance.activate_msg,
        elevated,
        mutable: RefCell::new(TrayMutable {
            icons,
            light_taskbar,
            health: TrayHealth::Standby,
            tooltip: "MesaStrata - Connecting...".to_string(),
            sources: Vec::new(),
            tracker: NotificationTracker::default(),
            version4: false,
            icon_added: false,
            shutting_down: false,
            menu_open: false,
            window_destroyed: false,
        }),
    }));

    // SAFETY: Ownership of `state_ptr` transfers to `TrayWindowGuard`, which clears
    // `GWLP_USERDATA` and destroys `raw_hwnd` before reclaiming `state_ptr` via `Box::from_raw`.
    unsafe {
        SetWindowLongPtrW(raw_hwnd, GWLP_USERDATA, state_ptr as isize);
    }
    let window_guard = TrayWindowGuard { hwnd: owned_hwnd.into_raw(), state_ptr };

    // Explorer's taskbar may still be initializing at Windows logon under `HKLM\...\Run`;
    // continue running so `TaskbarCreated` or the next poller update registers the icon.
    if let Err(e) = window_guard.state().add_tray_icon() {
        log::warn!("initial tray icon registration failed (will retry): {e:#}");
    }
    spawn_poller(SendHwnd::new(window_guard.hwnd), backend, latest_snapshot, poller_signal);

    if open_on_launch && let Err(e) = window_guard.state().open_dashboard() {
        log::error!("failed to open dashboard on launch: {e:#}");
        let icon_added = window_guard.state().mutable.borrow().icon_added;
        if icon_added {
            window_guard.state().show_error_balloon("MesaStrata could not open dashboard", &format!("{e:#}"));
        } else {
            return Err(e);
        }
    }

    let mut msg = MSG::default();
    loop {
        // SAFETY: `&mut msg` is a valid writable `MSG` buffer and null `HWND` polls this thread's message queue.
        let r = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
        if r == 0 {
            break;
        }
        if r == -1 {
            return Err(last_os_error()).context("GetMessageW");
        }
        // SAFETY: `msg` was populated by `GetMessageW` and no `RefCell` borrow is held across dispatch.
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    drop(window_guard);
    Ok(())
}
