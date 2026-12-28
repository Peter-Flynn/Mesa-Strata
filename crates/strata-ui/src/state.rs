// SPDX-License-Identifier: CC0-1.0

//! Portable tray health reducer, UTF-16 bounded tooltip formatter, edge-triggered
//! notification tracker, Win32 `CommandLineToArgvW` argument quoting, and input validation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use strata_proto::names::valid_name;
use strata_svc::ipc::SourceRunState;

use crate::backend::DashboardSnapshot;

// `NOTIFYICONDATAW.szTip` is `[u16; 128]`, reserving 1 code unit for the NUL terminator.
pub const MAX_TOOLTIP_UTF16: usize = 127;
// `NOTIFYICONDATAW.szInfoTitle` (`[u16; 64]`) and `szInfo` (`[u16; 256]`) minus NUL.
pub const MAX_BALLOON_TITLE_UTF16: usize = 63;
pub const MAX_BALLOON_BODY_UTF16: usize = 255;
pub const MAX_TARGET_DIR_LEN: usize = 260;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrayHealth {
    Healthy,
    Running,
    Standby,
    Warning,
    Error,
    Stopped,
}

impl TrayHealth {
    pub fn label(self) -> &'static str {
        match self {
            TrayHealth::Healthy => "Healthy",
            TrayHealth::Running => "Running",
            TrayHealth::Standby => "Standby",
            TrayHealth::Warning => "Warning",
            TrayHealth::Error => "Error",
            TrayHealth::Stopped => "Stopped",
        }
    }
}

fn driver_warning_reason(dashboard: &DashboardSnapshot) -> Option<String> {
    let service = dashboard.service.as_ref()?;
    if !service.configured {
        return None;
    }
    if let Some(driver) = &dashboard.driver {
        if driver.disable_tracking {
            return Some("CBT driver tracking is disabled (DisableTracking=1)".to_string());
        }
        if driver.strike_count > 0 {
            return Some(format!("CBT driver boot strike count is {}", driver.strike_count));
        }
        if let Some(err) = driver.error.as_deref().filter(|s| !s.trim().is_empty()) {
            return Some(err.to_string());
        }
        if !driver.available {
            return Some("CBT driver unavailable; backups use full resync".to_string());
        }
    }
    if service.driver_degraded_volumes > 0 {
        return Some(format!("{} volume(s) degraded; backups use full resync", service.driver_degraded_volumes));
    }
    if dashboard.driver_volumes.iter().any(|v| v.state != "tracking" && v.state != "resync-only") {
        return Some("one or more volumes are not actively tracked by CBT driver".to_string());
    }
    if !service.driver_available {
        return Some("CBT driver unavailable; backups use full resync".to_string());
    }
    None
}

pub fn compute_health(dashboard: &DashboardSnapshot) -> TrayHealth {
    if !dashboard.service_reachable {
        return TrayHealth::Stopped;
    }
    let Some(service) = &dashboard.service else {
        return TrayHealth::Stopped;
    };
    if dashboard.sources.iter().any(|s| s.state == SourceRunState::Error) {
        return TrayHealth::Error;
    }
    if dashboard.sources.iter().any(|s| s.state == SourceRunState::Running) {
        return TrayHealth::Running;
    }
    if !service.configured {
        return TrayHealth::Standby;
    }
    if driver_warning_reason(dashboard).is_some() {
        return TrayHealth::Warning;
    }
    TrayHealth::Healthy
}

pub fn truncate_utf16(s: &str, max_units: usize) -> String {
    if s.encode_utf16().count() <= max_units {
        return s.to_string();
    }
    let ellipsis = max_units > 3;
    let budget = if ellipsis { max_units - 3 } else { max_units };
    let mut out = String::new();
    let mut units = 0usize;
    for ch in s.chars() {
        let n = ch.len_utf16();
        if units + n > budget {
            break;
        }
        out.push(ch);
        units += n;
    }
    if ellipsis {
        out.push_str("...");
    }
    out
}

pub fn format_tooltip(dashboard: &DashboardSnapshot) -> String {
    let raw = match compute_health(dashboard) {
        TrayHealth::Stopped => "MesaStrata - Service offline".to_string(),
        TrayHealth::Standby => "MesaStrata - Standby (not configured)".to_string(),
        TrayHealth::Running => {
            let running: Vec<_> = dashboard.sources.iter().filter(|s| s.state == SourceRunState::Running).collect();
            if running.len() == 1 {
                let s = running[0];
                if let Some(p) = &s.progress {
                    if p.bytes_total > 0 {
                        let pct =
                            ((u128::from(p.bytes_done.min(p.bytes_total)) * 100) / u128::from(p.bytes_total)) as u64;
                        format!("MesaStrata - Backing up {} ({} {pct}%)", s.name, p.phase.as_str())
                    } else {
                        format!("MesaStrata - Backing up {} ({})", s.name, p.phase.as_str())
                    }
                } else {
                    format!("MesaStrata - Backing up {}", s.name)
                }
            } else {
                format!("MesaStrata - Backing up {} sources", running.len())
            }
        }
        TrayHealth::Error => {
            let errs: Vec<_> = dashboard.sources.iter().filter(|s| s.state == SourceRunState::Error).collect();
            if errs.len() == 1 {
                let s = errs[0];
                match s.last_error.as_deref().filter(|m| !m.trim().is_empty()) {
                    Some(msg) => format!("MesaStrata - Error on {}: {msg}", s.name),
                    None => format!("MesaStrata - Error on {}", s.name),
                }
            } else {
                format!("MesaStrata - {} sources in error", errs.len())
            }
        }
        TrayHealth::Warning => match driver_warning_reason(dashboard) {
            Some(reason) => format!("MesaStrata - Warning: {reason}"),
            None => "MesaStrata - Warning".to_string(),
        },
        TrayHealth::Healthy => {
            let count = dashboard.sources.len();
            if count == 1 {
                "MesaStrata - Healthy (1 source)".to_string()
            } else {
                format!("MesaStrata - Healthy ({count} sources)")
            }
        }
    };
    truncate_utf16(&raw, MAX_TOOLTIP_UTF16)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayNotification {
    pub title: String,
    pub body: String,
    pub is_error: bool,
}

#[derive(Debug, Default)]
pub struct NotificationTracker {
    failing_sources: BTreeMap<String, String>,
    driver_alert_active: bool,
}

impl NotificationTracker {
    pub fn update(&mut self, dashboard: &DashboardSnapshot) -> Option<TrayNotification> {
        if !dashboard.service_reachable {
            return None;
        }

        let mut current_failures = BTreeMap::new();
        for src in &dashboard.sources {
            if src.state == SourceRunState::Error {
                let err = src
                    .last_error
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("backup failed")
                    .to_string();
                current_failures.insert(src.name.clone(), err);
            }
        }

        // Drop recovered entries while deferring any additional simultaneous failures to later polls.
        self.failing_sources.retain(|name, _| current_failures.contains_key(name));

        let drv_reason = driver_warning_reason(dashboard);
        if drv_reason.is_none() {
            self.driver_alert_active = false;
        }

        if let Some((name, err)) =
            current_failures.iter().find(|(name, err)| self.failing_sources.get(*name) != Some(*err))
        {
            self.failing_sources.insert(name.clone(), err.clone());
            return Some(TrayNotification {
                title: truncate_utf16(&format!("MesaStrata backup failed: {name}"), MAX_BALLOON_TITLE_UTF16),
                body: truncate_utf16(err, MAX_BALLOON_BODY_UTF16),
                is_error: true,
            });
        }

        if let Some(reason) = drv_reason
            && !self.driver_alert_active
        {
            self.driver_alert_active = true;
            return Some(TrayNotification {
                title: truncate_utf16("MesaStrata CBT driver warning", MAX_BALLOON_TITLE_UTF16),
                body: truncate_utf16(&reason, MAX_BALLOON_BODY_UTF16),
                is_error: false,
            });
        }

        None
    }
}

/// Quotes one argument according to Win32 `CommandLineToArgvW` / MSVCRT parsing rules so
/// `ShellExecuteExW` passes arbitrary paths safely without ever invoking a shell.
pub fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            // Double preceding backslashes and escape the quote itself.
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    // Double trailing backslashes so they do not escape the closing quote.
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub const ADMIN_MUTEX_PREFIX: &str = r"Global\MesaStrataUiAdmin";
pub const MAX_LAUNCH_URL_LEN: usize = 2048;

// Win32 `TOKEN_ELEVATION_TYPE` (`TokenElevationType*`) and `SECURITY_MANDATORY_HIGH_RID`
// mirrored portably for Linux tests and verified at compile time against `windows-sys` in `win::tray`.
pub const TOKEN_ELEVATION_TYPE_DEFAULT: i32 = 1;
pub const TOKEN_ELEVATION_TYPE_FULL: i32 = 2;
pub const TOKEN_ELEVATION_TYPE_LIMITED: i32 = 3;
pub const MANDATORY_HIGH_RID: u32 = 0x3000;

pub fn shell_integrity_allowed(shell_rid: u32, our_elevation_type: i32, shell_elevation_type: i32) -> bool {
    if shell_rid > MANDATORY_HIGH_RID {
        return false;
    }
    match (our_elevation_type, shell_elevation_type) {
        (TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_LIMITED | TOKEN_ELEVATION_TYPE_DEFAULT) => {
            shell_rid < MANDATORY_HIGH_RID
        }
        (TOKEN_ELEVATION_TYPE_DEFAULT, TOKEN_ELEVATION_TYPE_DEFAULT) => true,
        _ => false,
    }
}

pub fn format_admin_mutex_name(session_id: u32) -> String {
    format!("{ADMIN_MUTEX_PREFIX}-{session_id}")
}

pub fn validate_loopback_launch_url(url: &str) -> bool {
    if url.len() > MAX_LAUNCH_URL_LEN {
        return false;
    }
    let Some(after_prefix) = url.strip_prefix("http://127.0.0.1:") else {
        return false;
    };
    let Some((port_str, path_and_query)) = after_prefix.split_once('/') else {
        return false;
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) || port_str.starts_with('0') {
        return false;
    }
    if port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none() {
        return false;
    }
    path_and_query
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'?' | b'=' | b'&' | b'-' | b'_' | b'.'))
}

pub fn validate_source_name(name: &str) -> bool {
    valid_name(name)
}

pub fn validate_target_dir(dir: &str) -> bool {
    if dir.is_empty() || dir.len() > MAX_TARGET_DIR_LEN || dir.trim() != dir {
        return false;
    }
    if dir.chars().any(|c| c == '\0' || c.is_control()) {
        return false;
    }
    let bytes = dir.as_bytes();
    // Require a rooted local Windows drive path (`X:\...` or `X:/...`), rejecting leading `-`,
    // relative paths, UNC `\\...`, and device/verbatim prefixes (`\\.\`, `\\?\`).
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || !matches!(bytes[2], b'\\' | b'/') {
        return false;
    }
    for seg in dir[3..].split(['\\', '/']) {
        if seg.trim_end_matches(' ') == ".." || seg.contains(':') {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use strata_svc::ipc::{BackupPhase, BackupProgress, DriverSummary, ServiceSummary, SourceStatus};

    fn base_dashboard() -> DashboardSnapshot {
        DashboardSnapshot {
            service_reachable: true,
            service_error: None,
            service: Some(ServiceSummary {
                configured: true,
                config_path: r"C:\ProgramData\Strata\config.json".into(),
                server: Some("backup.lan:7420".into()),
                client_name: Some("win11".into()),
                driver_available: true,
                driver_tracking_volumes: 1,
                driver_degraded_volumes: 0,
            }),
            sources: vec![SourceStatus {
                name: "sys".into(),
                volume: "disk:system".into(),
                state: SourceRunState::Idle,
                last_run_unix: Some(1_795_000_000),
                next_run_unix: Some(1_795_003_600),
                last_snapshot: Some("strata-20261225T000000Z-g5".into()),
                last_error: None,
                mode: Some("cbt".into()),
                progress: None,
            }],
            driver: Some(DriverSummary {
                available: true,
                version: 1,
                boot_id: Some("0102030405060708090a0b0c0d0e0f10".into()),
                strike_count: 0,
                disable_tracking: false,
                model1b_configured: true,
                model1b_bound: true,
                model1b_loaded_on_boot: true,
                model1b_slot_seq: 4,
                model1b_persisted_volumes: 2,
                error: None,
            }),
            driver_volumes: Vec::new(),
            events: Vec::new(),
            export_job: Default::default(),
        }
    }

    #[test]
    fn health_states_and_tooltip_utf16_bound() {
        let mut d = base_dashboard();
        assert_eq!(compute_health(&d), TrayHealth::Healthy);
        assert!(format_tooltip(&d).encode_utf16().count() <= MAX_TOOLTIP_UTF16);

        d.sources[0].state = SourceRunState::Running;
        d.sources[0].progress = Some(BackupProgress {
            phase: BackupPhase::Uploading,
            bytes_done: 50,
            bytes_total: 100,
            blocks_sent: 10,
            blocks_discarded: 2,
            active_partition: Some("p3".into()),
        });
        assert_eq!(compute_health(&d), TrayHealth::Running);
        assert!(format_tooltip(&d).contains("50%"));

        // Surrogate-pair emoji (2 UTF-16 units each) must never exceed 127 UTF-16 code units.
        d.sources[0].state = SourceRunState::Error;
        d.sources[0].last_error = Some("\u{1F525}".repeat(100));
        assert_eq!(compute_health(&d), TrayHealth::Error);
        let tip = format_tooltip(&d);
        assert!(tip.encode_utf16().count() <= MAX_TOOLTIP_UTF16);
        assert!(tip.ends_with("..."));

        let mut standby = base_dashboard();
        standby.service.as_mut().unwrap().configured = false;
        standby.sources.clear();
        assert_eq!(compute_health(&standby), TrayHealth::Standby);

        let mut warn = base_dashboard();
        warn.driver.as_mut().unwrap().disable_tracking = true;
        assert_eq!(compute_health(&warn), TrayHealth::Warning);

        let mut stopped = base_dashboard();
        stopped.service_reachable = false;
        assert_eq!(compute_health(&stopped), TrayHealth::Stopped);
    }

    #[test]
    fn notification_tracker_is_strictly_edge_triggered_and_resets_on_recovery() {
        let mut tracker = NotificationTracker::default();
        let mut standby = base_dashboard();
        standby.service.as_mut().unwrap().configured = false;
        standby.service.as_mut().unwrap().driver_available = false;
        standby.sources.clear();
        standby.driver.as_mut().unwrap().available = false;
        standby.driver.as_mut().unwrap().error = Some("CBT driver not installed".into());
        assert!(tracker.update(&standby).is_none());

        let healthy = base_dashboard();
        assert!(tracker.update(&healthy).is_none());

        let mut err = base_dashboard();
        err.sources[0].state = SourceRunState::Error;
        err.sources[0].last_error = Some("   ".into());
        let first = tracker.update(&err).expect("expected error notification");
        assert!(first.is_error);
        assert!(first.title.contains("sys"));
        assert_eq!(first.body, "backup failed");
        assert!(tracker.update(&err).is_none());

        // Service restart while the same failure persists must NOT emit a spurious generic balloon.
        let mut offline = err.clone();
        offline.service_reachable = false;
        assert!(tracker.update(&offline).is_none());
        assert!(tracker.update(&err).is_none());

        // Two brand-new simultaneous failures plus a driver warning must notify one per poll without drops.
        let mut multi = base_dashboard();
        multi.sources[0].state = SourceRunState::Error;
        multi.sources[0].last_error = Some("disk offline".into());
        multi.sources.push(SourceStatus {
            name: "data".into(),
            volume: "D:".into(),
            state: SourceRunState::Error,
            last_run_unix: None,
            next_run_unix: None,
            last_snapshot: None,
            last_error: Some("vss timeout".into()),
            mode: None,
            progress: None,
        });
        multi.driver.as_mut().unwrap().disable_tracking = true;

        let n1 = tracker.update(&multi).expect("first simultaneous failure");
        assert!(n1.is_error && n1.title.contains("data"));
        let n2 = tracker.update(&multi).expect("second simultaneous failure deferred to next poll");
        assert!(n2.is_error && n2.title.contains("sys") && n2.body == "disk offline");
        let deferred_warn = tracker.update(&multi).expect("driver warning must fire after source failures");
        assert!(!deferred_warn.is_error);
        assert!(tracker.update(&multi).is_none());

        assert!(tracker.update(&healthy).is_none());
        assert!(tracker.update(&err).is_some());

        assert!(tracker.update(&healthy).is_none());
        let mut drv = base_dashboard();
        drv.driver.as_mut().unwrap().disable_tracking = true;
        let warn = tracker.update(&drv).expect("expected driver warning");
        assert!(!warn.is_error);
        assert!(tracker.update(&drv).is_none());
        assert!(tracker.update(&healthy).is_none());
        assert!(tracker.update(&drv).is_some());
    }

    #[test]
    fn quote_win32_arg_handles_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_win32_arg("sys"), "sys");
        assert_eq!(quote_win32_arg(""), r#""""#);
        assert_eq!(quote_win32_arg(r"E:\Recovery"), r"E:\Recovery");
        assert_eq!(quote_win32_arg(r"E:\My Recovery\"), r#""E:\My Recovery\\""#);
        assert_eq!(quote_win32_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_win32_arg(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quote_win32_arg("tab\there"), "\"tab\there\"");
        assert_eq!(quote_win32_arg("a\u{00A0}b"), "\"a\u{00A0}b\"");

        assert!(validate_source_name("sys-1_a"));
        assert!(!validate_source_name("_bad"));
        assert!(!validate_source_name("Bad"));
        assert!(!validate_source_name(""));
        assert!(validate_target_dir(r"E:\Recovery"));
        assert!(validate_target_dir("e:/Recovery/sub"));
        assert!(!validate_target_dir("   "));
        assert!(!validate_target_dir(" E:\\Recovery"));
        assert!(!validate_target_dir("--no-drivers"));
        assert!(!validate_target_dir(r"\\server\share\out"));
        assert!(!validate_target_dir(r"\\.\E:\Recovery"));
        assert!(!validate_target_dir(r"\\?\E:\Recovery"));
        assert!(!validate_target_dir(r"relative\dir"));
        assert!(!validate_target_dir(r"E:relative"));
        assert!(!validate_target_dir(r"E:\Recovery\..\Windows"));
        assert!(!validate_target_dir("E:\\bad\0path"));
        assert!(!validate_target_dir("E:\\bad\npath"));
        assert!(!validate_target_dir(&format!("E:\\{}", "a".repeat(MAX_TARGET_DIR_LEN))));
    }

    #[test]
    fn admin_mutex_name_and_launch_url_validation() {
        assert_eq!(format_admin_mutex_name(0), r"Global\MesaStrataUiAdmin-0");
        assert_eq!(format_admin_mutex_name(1), r"Global\MesaStrataUiAdmin-1");
        assert_eq!(format_admin_mutex_name(42), r"Global\MesaStrataUiAdmin-42");

        let valid_token = "a".repeat(64);
        assert!(validate_loopback_launch_url(&format!("http://127.0.0.1:49152/auth?token={valid_token}")));
        assert!(validate_loopback_launch_url("http://127.0.0.1:80/"));
        assert!(validate_loopback_launch_url("http://127.0.0.1:65535/s/abcd/index.html?a=1&b=2_3-4"));

        assert!(!validate_loopback_launch_url(""));
        assert!(!validate_loopback_launch_url("https://127.0.0.1:49152/auth?token=abc"));
        assert!(!validate_loopback_launch_url("http://localhost:49152/auth?token=abc"));
        assert!(!validate_loopback_launch_url("http://127.0.0.2:49152/auth?token=abc"));
        assert!(!validate_loopback_launch_url("http://evil.example:49152/auth?token=abc"));
        assert!(!validate_loopback_launch_url("file:///C:/Windows/System32/calc.exe"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:49152"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:0/auth"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:080/auth"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:65536/auth"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:+80/auth"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:80@evil.example/auth"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?token=abc\" --evil"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?token=abc'def"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?token=abc def"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?token=abc\tdef"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?token=abc\r\ndef"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?token=abc\0def"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?token=%COMSPEC%"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?token=%22"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth\\..\\evil"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?a=1;calc"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?a=1|calc"));
        assert!(!validate_loopback_launch_url("http://127.0.0.1:8080/auth?a=\u{00A0}"));
        assert!(!validate_loopback_launch_url(&format!("http://127.0.0.1:8080/{}", "a".repeat(MAX_LAUNCH_URL_LEN))));
    }

    #[test]
    fn shell_integrity_policy_enforces_elevation_types_and_bounds() {
        const LOW_RID: u32 = 0x1000;
        const MEDIUM_RID: u32 = 0x2000;
        const SYSTEM_RID: u32 = 0x4000;

        // Split-token UAC: elevated `Full` process must strictly de-elevate below High IL.
        assert!(shell_integrity_allowed(MEDIUM_RID, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_LIMITED));
        assert!(shell_integrity_allowed(LOW_RID, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_LIMITED));
        assert!(shell_integrity_allowed(MEDIUM_RID, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_DEFAULT));
        assert!(!shell_integrity_allowed(MANDATORY_HIGH_RID, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_LIMITED));
        assert!(!shell_integrity_allowed(MANDATORY_HIGH_RID, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_FULL));
        assert!(!shell_integrity_allowed(MEDIUM_RID, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_FULL));
        assert!(!shell_integrity_allowed(SYSTEM_RID, TOKEN_ELEVATION_TYPE_FULL, TOKEN_ELEVATION_TYPE_LIMITED));

        // Non-split-token built-in Administrator (`FilterAdministratorToken=0`) or `EnableLUA=0`.
        assert!(shell_integrity_allowed(
            MANDATORY_HIGH_RID,
            TOKEN_ELEVATION_TYPE_DEFAULT,
            TOKEN_ELEVATION_TYPE_DEFAULT
        ));
        assert!(shell_integrity_allowed(MEDIUM_RID, TOKEN_ELEVATION_TYPE_DEFAULT, TOKEN_ELEVATION_TYPE_DEFAULT));
        assert!(!shell_integrity_allowed(SYSTEM_RID, TOKEN_ELEVATION_TYPE_DEFAULT, TOKEN_ELEVATION_TYPE_DEFAULT));
        assert!(!shell_integrity_allowed(MANDATORY_HIGH_RID, TOKEN_ELEVATION_TYPE_DEFAULT, TOKEN_ELEVATION_TYPE_FULL));
        assert!(!shell_integrity_allowed(MEDIUM_RID, TOKEN_ELEVATION_TYPE_DEFAULT, TOKEN_ELEVATION_TYPE_LIMITED));

        // Unexpected or invalid elevation types always fail closed.
        assert!(!shell_integrity_allowed(MEDIUM_RID, TOKEN_ELEVATION_TYPE_LIMITED, TOKEN_ELEVATION_TYPE_LIMITED));
        assert!(!shell_integrity_allowed(MEDIUM_RID, 0, TOKEN_ELEVATION_TYPE_LIMITED));
        assert!(!shell_integrity_allowed(MEDIUM_RID, TOKEN_ELEVATION_TYPE_FULL, 99));
        assert!(!shell_integrity_allowed(MANDATORY_HIGH_RID, 99, 99));
    }
}
