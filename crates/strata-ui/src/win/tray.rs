// SPDX-License-Identifier: CC0-1.0

//! Native Win32 system tray icon, single-instance activation mutex, hidden top-level
//! message window (for `TaskbarCreated`, `WM_SETTINGCHANGE`, `WM_QUERYENDSESSION`,
//! `WM_ENDSESSION`, and WiX `CloseApplication` `WM_CLOSE`), and non-blocking background
//! status poller.

use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, bail};
use strata_svc::ipc::SourceRunState;
use strata_svc::win::{OwnedHandle, last_os_error, last_win32_error, to_wide};
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, S_FALSE, S_OK, WPARAM};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_ERROR, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NIM_SETVERSION, NIN_BALLOONUSERCLICK, NIN_SELECT, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
    ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW,
    FindWindowW, GWLP_USERDATA, GetCursorPos, GetMessageW, GetWindowLongPtrW, HMENU, MF_SEPARATOR, MF_STRING, MSG,
    PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SW_SHOWNORMAL, SetForegroundWindow,
    SetWindowLongPtrW, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP,
    WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_QUERYENDSESSION,
    WM_RBUTTONUP, WM_SETTINGCHANGE, WNDCLASSEXW, WS_OVERLAPPED,
};

use crate::backend::{DashboardSnapshot, ExportJobState, UiBackend};
use crate::http::LoopbackServer;
use crate::state::{NotificationTracker, TrayHealth, TrayNotification, compute_health, format_tooltip};
use crate::win::icon::{IconSet, system_uses_light_theme};

pub const STANDARD_MUTEX_NAME: &str = r"Local\MesaStrataUi";
pub const ADMIN_MUTEX_NAME: &str = r"Local\MesaStrataUiAdmin";
pub const STANDARD_WINDOW_CLASS: &str = "MesaStrataUiWindow";
pub const ADMIN_WINDOW_CLASS: &str = "MesaStrataUiAdminWindow";
pub const ACTIVATE_MESSAGE_NAME: &str = "MesaStrataUiActivate";

const TRAY_ICON_ID: u32 = 1;
const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_STATE_UPDATE: u32 = WM_APP + 2;
const NIN_KEYSELECT: u32 = NIN_SELECT + 1;

const MAX_MENU_SOURCES: usize = 8;
const CMD_OPEN: u32 = 1001;
const CMD_RELOAD: u32 = 1002;
const CMD_EXIT: u32 = 1003;
const CMD_BACKUP_BASE: u32 = 2000;

const POLL_FAST: Duration = Duration::from_millis(1500);
const POLL_IDLE: Duration = Duration::from_millis(4000);

pub struct SingleInstance {
    _mutex: OwnedHandle,
    class_name: &'static str,
    window_title: &'static str,
    activate_msg: u32,
}

impl SingleInstance {
    /// Acquires the per-privilege single-instance mutex before binding any loopback socket.
    /// Returns `Ok(None)` when an instance is already running (signaling it to open a fresh
    /// dashboard tab when `activate_existing` is true).
    pub fn acquire(elevated: bool, activate_existing: bool) -> anyhow::Result<Option<Self>> {
        let (mutex_name, class_name, window_title) = if elevated {
            (ADMIN_MUTEX_NAME, ADMIN_WINDOW_CLASS, "MesaStrata (Admin)")
        } else {
            (STANDARD_MUTEX_NAME, STANDARD_WINDOW_CLASS, "MesaStrata")
        };

        let activate_msg_w = to_wide(ACTIVATE_MESSAGE_NAME);
        // SAFETY: `activate_msg_w` is NUL-terminated UTF-16.
        let activate_msg = unsafe { RegisterWindowMessageW(activate_msg_w.as_ptr()) };

        let mutex_w = to_wide(mutex_name);
        // SAFETY: `mutex_w` is NUL-terminated UTF-16; returned handle is adopted into `OwnedHandle`.
        let raw_mutex = unsafe { CreateMutexW(null(), 0, mutex_w.as_ptr()) };
        let mutex_err = last_win32_error();
        // SAFETY: `CreateMutexW` returns null on failure or an owned kernel mutex handle.
        let mutex = unsafe { OwnedHandle::from_raw(raw_mutex) }
            .ok_or_else(|| anyhow::Error::new(last_os_error()).context(format!("CreateMutexW({mutex_name})")))?;

        if mutex_err == ERROR_ALREADY_EXISTS {
            if activate_existing && activate_msg != 0 {
                let class_w = to_wide(class_name);
                // SAFETY: `class_w` is NUL-terminated UTF-16.
                let existing = unsafe { FindWindowW(class_w.as_ptr(), null()) };
                if !existing.is_null() {
                    // SAFETY: `existing` is the running instance's hidden top-level tray window.
                    unsafe {
                        PostMessageW(existing, activate_msg, 0, 0);
                    }
                }
            }
            return Ok(None);
        }

        Ok(Some(Self { _mutex: mutex, class_name, window_title, activate_msg }))
    }
}

struct ComStaGuard {
    should_uninit: bool,
}

impl ComStaGuard {
    fn enter() -> Self {
        let flags = (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32;
        // SAFETY: Initializes STA COM for Win32 shell calls (`ShellExecuteW`, `Shell_NotifyIconW`) on the UI thread.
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

fn copy_wide_trunc(dst: &mut [u16], text: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let limit = dst.len() - 1;
    let mut i = 0usize;
    for unit in text.encode_utf16() {
        if i >= limit {
            break;
        }
        dst[i] = unit;
        i += 1;
    }
    dst[i] = 0;
}

fn open_url_in_browser(url: &str) {
    let verb_w = to_wide("open");
    let url_w = to_wide(url);
    // SAFETY: `verb_w` and `url_w` are NUL-terminated UTF-16 strings; `ShellExecuteW` launches the default browser.
    unsafe {
        ShellExecuteW(null_mut(), verb_w.as_ptr(), url_w.as_ptr(), null(), null(), SW_SHOWNORMAL);
    }
}

struct TrayAppState {
    hwnd: HWND,
    server: Arc<LoopbackServer>,
    backend: Arc<dyn UiBackend>,
    icons: IconSet,
    light_taskbar: bool,
    health: TrayHealth,
    tooltip: String,
    sources: Vec<String>,
    notifications: NotificationTracker,
    latest_snapshot: Arc<Mutex<Option<DashboardSnapshot>>>,
    poller_stop: Arc<AtomicBool>,
    poller_wake: Arc<(Mutex<bool>, Condvar)>,
    taskbar_created_msg: u32,
    activate_msg: u32,
    version4: bool,
    icon_added: bool,
    shutting_down: bool,
    window_destroyed: bool,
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

    fn add_tray_icon(&mut self) -> anyhow::Result<()> {
        let mut nid = self.base_nid();
        // `NIF_SHOWTIP` is required under `NOTIFYICON_VERSION_4` so standard hover tooltips render.
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = self.icons.for_health(self.health);
        copy_wide_trunc(&mut nid.szTip, &self.tooltip);

        // SAFETY: `nid` has valid `cbSize`, live `hwnd`, live `hIcon`, and NUL-terminated `szTip`.
        if unsafe { Shell_NotifyIconW(NIM_ADD, &nid) } == 0 {
            bail!("Shell_NotifyIconW(NIM_ADD) failed");
        }
        self.icon_added = true;

        let mut ver = self.base_nid();
        ver.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        // SAFETY: `ver` has valid `cbSize` and `hwnd` matching the added icon.
        self.version4 = unsafe { Shell_NotifyIconW(NIM_SETVERSION, &ver) } != 0;
        Ok(())
    }

    fn update_tray_icon(&self, balloon: Option<&TrayNotification>) {
        if !self.icon_added {
            return;
        }
        let mut nid = self.base_nid();
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.hIcon = self.icons.for_health(self.health);
        copy_wide_trunc(&mut nid.szTip, &self.tooltip);

        if let Some(notif) = balloon {
            nid.uFlags |= NIF_INFO;
            copy_wide_trunc(&mut nid.szInfoTitle, &notif.title);
            copy_wide_trunc(&mut nid.szInfo, &notif.body);
            nid.dwInfoFlags = if notif.is_error { NIIF_ERROR } else { NIIF_WARNING };
        }

        // SAFETY: `nid` holds valid `cbSize`, live `hwnd`, live `hIcon`, and NUL-terminated UTF-16 buffers.
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn remove_tray_icon(&mut self) {
        if !self.icon_added {
            return;
        }
        let nid = self.base_nid();
        // SAFETY: `nid` references the previously added tray icon for this live `hwnd`.
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        self.icon_added = false;
    }

    fn open_dashboard(&self) {
        let url = self.server.launch_url();
        open_url_in_browser(&url);
    }

    fn apply_state_update(&mut self) {
        let snapshot = self.latest_snapshot.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let Some(snapshot) = snapshot else {
            return;
        };
        let next_health = compute_health(&snapshot);
        let next_tip = format_tooltip(&snapshot);
        let notif = self.notifications.update(&snapshot);
        let changed = next_health != self.health || next_tip != self.tooltip;

        self.health = next_health;
        self.tooltip = next_tip;
        self.sources = snapshot.sources.iter().take(MAX_MENU_SOURCES).map(|s| s.name.clone()).collect();

        if changed || notif.is_some() {
            self.update_tray_icon(notif.as_ref());
        }
    }

    fn refresh_theme(&mut self) {
        let light = system_uses_light_theme();
        if light == self.light_taskbar {
            return;
        }
        if let Ok(icons) = IconSet::build(light) {
            self.light_taskbar = light;
            self.icons = icons;
            self.update_tray_icon(None);
        }
    }

    fn show_context_menu(&self) {
        // SAFETY: Creates a new popup menu owned by `OwnedMenu` below.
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
            // SAFETY: `menu.0` is a valid `HMENU`.
            unsafe {
                AppendMenuW(menu.0, MF_SEPARATOR, 0, null());
            }
        };

        append_str(CMD_OPEN, "Open Dashboard");
        let menu_sources = self.sources.clone();
        if !menu_sources.is_empty() {
            append_sep();
            for (idx, name) in menu_sources.iter().enumerate() {
                append_str(CMD_BACKUP_BASE + idx as u32, &format!("Back Up {name}"));
            }
        }
        append_sep();
        append_str(CMD_RELOAD, "Reload Configuration");
        append_str(CMD_EXIT, "Exit");

        let mut pt = POINT { x: 0, y: 0 };
        // SAFETY: `pt` is a valid out-pointer; `SetForegroundWindow` satisfies KB Q135788 dismissal rules.
        unsafe {
            GetCursorPos(&mut pt);
            SetForegroundWindow(self.hwnd);
        }

        // SAFETY: `menu.0` and `self.hwnd` are valid; `TPM_RETURNCMD` returns the chosen command ID synchronously.
        let cmd = unsafe {
            TrackPopupMenu(menu.0, TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD, pt.x, pt.y, 0, self.hwnd, null())
        } as u32;

        // SAFETY: Forces a task switch after `TrackPopupMenu` per KB Q135788.
        unsafe {
            PostMessageW(self.hwnd, WM_NULL, 0, 0);
        }

        match cmd {
            0 => {}
            CMD_OPEN => self.open_dashboard(),
            CMD_RELOAD => {
                // Run pipe/UAC work off the UI thread so the Win32 message loop never stalls.
                let backend = Arc::clone(&self.backend);
                thread::spawn(move || {
                    let _ = backend.reload_config();
                });
            }
            CMD_EXIT => {
                // SAFETY: `self.hwnd` is valid; routing through `WM_CLOSE` shares teardown with WiX upgrades.
                unsafe {
                    PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
                }
            }
            id if id >= CMD_BACKUP_BASE && ((id - CMD_BACKUP_BASE) as usize) < menu_sources.len() => {
                let source = menu_sources[(id - CMD_BACKUP_BASE) as usize].clone();
                let backend = Arc::clone(&self.backend);
                thread::spawn(move || {
                    let _ = backend.trigger_backup(&source);
                });
            }
            _ => {}
        }
    }

    fn begin_shutdown(&mut self) {
        if self.shutting_down {
            return;
        }
        self.shutting_down = true;
        self.remove_tray_icon();
        self.poller_stop.store(true, Ordering::Release);
        {
            let (lock, cv) = &*self.poller_wake;
            let mut flag = lock.lock().unwrap_or_else(|p| p.into_inner());
            *flag = true;
            cv.notify_all();
        }
        self.server.shutdown();
    }
}

unsafe extern "system" fn tray_wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `GWLP_USERDATA` is either `0` or a live `*mut TrayAppState` cleared before `Box` drops.
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut TrayAppState;
        if ptr.is_null() {
            // SAFETY: Default window processing before `GWLP_USERDATA` is installed or after teardown.
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        // SAFETY: `ptr` is valid on the UI thread for the full lifetime of the message loop.
        let state = unsafe { &mut *ptr };

        if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg {
            state.icon_added = false;
            let _ = state.add_tray_icon();
            return 0;
        }
        if state.activate_msg != 0 && msg == state.activate_msg {
            state.open_dashboard();
            return 0;
        }

        match msg {
            WM_APP_TRAY => {
                let event = (lparam as usize & 0xFFFF) as u32;
                let open_trigger = if state.version4 {
                    matches!(event, NIN_SELECT | NIN_KEYSELECT | NIN_BALLOONUSERCLICK)
                } else {
                    matches!(event, WM_LBUTTONUP | WM_LBUTTONDBLCLK | NIN_BALLOONUSERCLICK)
                };
                let menu_trigger = if state.version4 { event == WM_CONTEXTMENU } else { event == WM_RBUTTONUP };

                if open_trigger {
                    state.open_dashboard();
                } else if menu_trigger {
                    state.show_context_menu();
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
                    // SAFETY: Terminates the Win32 message loop promptly on Windows logoff/shutdown.
                    unsafe {
                        PostQuitMessage(0);
                    }
                }
                0
            }
            WM_CLOSE => {
                state.begin_shutdown();
                // SAFETY: `hwnd` is our hidden top-level tray window; triggers `WM_DESTROY`.
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                state.begin_shutdown();
                state.window_destroyed = true;
                // SAFETY: Clears state pointer before window destruction completes and posts quit.
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    PostQuitMessage(0);
                }
                0
            }
            // SAFETY: Forward unhandled messages to `DefWindowProcW`.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }));

    match handled {
        Ok(res) => res,
        Err(_) => {
            // SAFETY: Never unwind across the Win32 FFI boundary; forward to `DefWindowProcW` on panic.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn spawn_poller(
    hwnd: SendHwnd,
    backend: Arc<dyn UiBackend>,
    latest_snapshot: Arc<Mutex<Option<DashboardSnapshot>>>,
    stop: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
) {
    let _ = thread::Builder::new().name("strata-ui-poll".to_string()).spawn(move || {
        while !stop.load(Ordering::Acquire) {
            let snap = backend.fetch_dashboard();
            let fast = snap.sources.iter().any(|s| s.state == SourceRunState::Running)
                || matches!(snap.export_job, ExportJobState::Running { .. });
            *latest_snapshot.lock().unwrap_or_else(|p| p.into_inner()) = Some(snap);

            if !stop.load(Ordering::Acquire) {
                // SAFETY: `PostMessageW` is thread-safe and fails harmlessly if `hwnd` was just destroyed.
                unsafe {
                    PostMessageW(hwnd.as_raw(), WM_APP_STATE_UPDATE, 0, 0);
                }
            }

            let delay = if fast { POLL_FAST } else { POLL_IDLE };
            let (lock, cv) = &*wake;
            let guard = lock.lock().unwrap_or_else(|p| p.into_inner());
            if *guard || stop.load(Ordering::Acquire) {
                break;
            }
            let _ = cv.wait_timeout(guard, delay);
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
    // SAFETY: `GetModuleHandleW(null())` returns the current executable's `HINSTANCE`.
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
    let hwnd = unsafe {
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
    if hwnd.is_null() {
        return Err(last_os_error()).with_context(|| format!("CreateWindowExW({})", instance.class_name));
    }

    let light_taskbar = system_uses_light_theme();
    let icons = IconSet::build(light_taskbar)?;
    let latest_snapshot = Arc::new(Mutex::new(None));
    let poller_stop = Arc::new(AtomicBool::new(false));
    let poller_wake = Arc::new((Mutex::new(false), Condvar::new()));

    let mut state = Box::new(TrayAppState {
        hwnd,
        server: Arc::clone(&server),
        backend: Arc::clone(&backend),
        icons,
        light_taskbar,
        health: TrayHealth::Standby,
        tooltip: "MesaStrata - Connecting...".to_string(),
        sources: Vec::new(),
        notifications: NotificationTracker::default(),
        latest_snapshot: Arc::clone(&latest_snapshot),
        poller_stop: Arc::clone(&poller_stop),
        poller_wake: Arc::clone(&poller_wake),
        taskbar_created_msg,
        activate_msg: instance.activate_msg,
        version4: false,
        icon_added: false,
        shutting_down: false,
        window_destroyed: false,
    });

    if let Err(e) = state.add_tray_icon() {
        // SAFETY: `hwnd` has no `GWLP_USERDATA` installed yet; clean up window on icon add error.
        unsafe {
            DestroyWindow(hwnd);
        }
        server.shutdown();
        return Err(e);
    }

    let state_ptr: *mut TrayAppState = &mut *state;
    // SAFETY: `state` remains pinned on the heap and outlives the message loop below; `GWLP_USERDATA` is cleared
    // in `WM_DESTROY` and again right after the message loop before `state` drops.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
    }

    spawn_poller(SendHwnd::new(hwnd), backend, latest_snapshot, poller_stop, poller_wake);

    if open_on_launch {
        state.open_dashboard();
    }

    let mut msg = MSG::default();
    loop {
        // SAFETY: Standard Win32 message pump; returns `> 0` for normal messages, `0` on `WM_QUIT`, `-1` on error.
        let r = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
        if r <= 0 {
            break;
        }
        // SAFETY: `msg` was populated by `GetMessageW`.
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    state.begin_shutdown();
    if !state.window_destroyed {
        // SAFETY: `hwnd` is still live (e.g. `WM_ENDSESSION` path); clear userdata pointer before `state` drops.
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
        }
    }
    Ok(())
}
