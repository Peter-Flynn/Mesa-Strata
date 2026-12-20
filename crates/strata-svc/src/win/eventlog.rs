//! Windows Application Event Log integration (`MesaStrata`) via `advapi32.dll`.
//!
//! Forwards all entries to `log` and degrades to `log`-only when `RegisterEventSourceW`
//! returns null (for example, unprivileged foreground testing before `service install`).

use std::path::Path;
use std::ptr::{null, null_mut};

use anyhow::{Context, bail};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, RegisterEventSourceW,
    ReportEventW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, RegCloseKey,
    RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW,
};
use windows_sys::core::{PCWSTR, w};

use crate::win::{last_os_error, to_wide, to_wide_os};

pub const EVENT_SOURCE_NAME: &str = "MesaStrata";
const EVENT_LOG_SUBKEY: PCWSTR = w!(r"SYSTEM\CurrentControlSet\Services\EventLog\Application\MesaStrata");

// `EVENTLOG_ERROR_TYPE (1) | EVENTLOG_WARNING_TYPE (2) | EVENTLOG_INFORMATION_TYPE (4)`.
const TYPES_SUPPORTED: u32 = 7;
// Event Log single insertion string limit is 31,839 UTF-16 code units; keep messages well below it.
const MAX_EVENT_MSG_BYTES: usize = 16 * 1024;

const EVENT_ID_INFO: u32 = 1000;
const EVENT_ID_WARN: u32 = 2000;
const EVENT_ID_ERROR: u32 = 3000;

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened/created by `RegCreateKeyExW` and is closed once.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

pub struct EventLogger {
    handle: HANDLE,
}

// SAFETY: Handles returned by `RegisterEventSourceW` are safe for concurrent `ReportEventW` calls
// across service threads and are deregistered once in `Drop` when no references remain.
unsafe impl Send for EventLogger {}
// SAFETY: `ReportEventW` synchronizes internally inside the Windows Event Log RPC client.
unsafe impl Sync for EventLogger {}

impl EventLogger {
    pub fn open() -> Self {
        // SAFETY: Passing `null()` targets the local machine with static NUL-terminated source name.
        let handle = unsafe { RegisterEventSourceW(null(), w!("MesaStrata")) };
        if handle.is_null() {
            log::warn!("RegisterEventSourceW(MesaStrata) failed ({}); falling back to stderr log", last_os_error());
        }
        Self { handle }
    }

    pub fn info(&self, msg: &str) {
        log::info!("{msg}");
        self.report(EVENTLOG_INFORMATION_TYPE, EVENT_ID_INFO, msg);
    }

    pub fn warn(&self, msg: &str) {
        log::warn!("{msg}");
        self.report(EVENTLOG_WARNING_TYPE, EVENT_ID_WARN, msg);
    }

    pub fn error(&self, msg: &str) {
        log::error!("{msg}");
        self.report(EVENTLOG_ERROR_TYPE, EVENT_ID_ERROR, msg);
    }

    fn report(&self, event_type: u16, event_id: u32, msg: &str) {
        if self.handle.is_null() {
            return;
        }
        let mut clean = msg.replace('\0', " ");
        if clean.len() > MAX_EVENT_MSG_BYTES {
            let mut cut = MAX_EVENT_MSG_BYTES;
            while !clean.is_char_boundary(cut) {
                cut -= 1;
            }
            clean.truncate(cut);
        }
        let wide = to_wide(&clean);
        let strings: [PCWSTR; 1] = [wide.as_ptr()];
        // SAFETY: `self.handle` is a valid event source handle and `strings` holds one NUL-terminated UTF-16 string.
        let ok =
            unsafe { ReportEventW(self.handle, event_type, 0, event_id, null_mut(), 1, 0, strings.as_ptr(), null()) };
        if ok == 0 {
            log::debug!("ReportEventW failed: {}", last_os_error());
        }
    }
}

impl Drop for EventLogger {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was acquired from `RegisterEventSourceW` and is deregistered once.
            unsafe {
                DeregisterEventSource(self.handle);
            }
        }
    }
}

pub fn register_event_source(exe_path: &Path) -> anyhow::Result<()> {
    let raw_bytes = exe_path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() || raw_bytes.contains(&0) {
        bail!("invalid executable path for EventLog registration");
    }

    let mut hkey: HKEY = null_mut();
    // SAFETY: `HKEY_LOCAL_MACHINE` is a predefined root handle and `EVENT_LOG_SUBKEY` is NUL-terminated UTF-16.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            EVENT_LOG_SUBKEY,
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if status != ERROR_SUCCESS || hkey.is_null() {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .context("RegCreateKeyExW(EventLog\\Application\\MesaStrata)");
    }
    let key = OwnedRegKey(hkey);

    let types_bytes = TYPES_SUPPORTED.to_le_bytes();
    // SAFETY: `key.0` is an open registry key with `KEY_SET_VALUE` and `types_bytes` is a 4-byte `REG_DWORD`.
    let status = unsafe {
        RegSetValueExW(key.0, w!("TypesSupported"), 0, REG_DWORD, types_bytes.as_ptr(), types_bytes.len() as u32)
    };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32)).context("RegSetValueExW(TypesSupported)");
    }

    let exe_w = to_wide_os(exe_path.as_os_str());
    let byte_len =
        u32::try_from(exe_w.len().saturating_mul(2)).context("EventMessageFile path exceeds u32 byte length")?;
    // SAFETY: `exe_w` is NUL-terminated UTF-16 whose byte length (including terminating NUL) is `byte_len`.
    let status =
        unsafe { RegSetValueExW(key.0, w!("EventMessageFile"), 0, REG_EXPAND_SZ, exe_w.as_ptr().cast(), byte_len) };
    if status != ERROR_SUCCESS {
        return Err(std::io::Error::from_raw_os_error(status as i32)).context("RegSetValueExW(EventMessageFile)");
    }

    Ok(())
}

pub fn unregister_event_source() -> anyhow::Result<()> {
    // SAFETY: `HKEY_LOCAL_MACHINE` is a predefined root handle and `EVENT_LOG_SUBKEY` is NUL-terminated UTF-16.
    let status = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, EVENT_LOG_SUBKEY) };
    if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
        return Err(std::io::Error::from_raw_os_error(status as i32))
            .context("RegDeleteKeyW(EventLog\\Application\\MesaStrata)");
    }
    Ok(())
}
