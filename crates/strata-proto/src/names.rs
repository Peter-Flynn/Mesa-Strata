//! Client and source names: `[a-z0-9][a-z0-9_-]*`. A name never starts with an underscore,
//! so no client can collide with the server's own `<pool>/strata/_server` dataset.

pub const MAX_NAME: usize = 64;

pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_NAME
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

pub fn check_name(what: &str, name: &str) -> Result<(), String> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(format!("invalid {what} name {name:?}: must match [a-z0-9][a-z0-9_-]* (max {MAX_NAME})"))
    }
}

/// Snapshot names the server creates: `strata-<UTC yyyymmddThhmmssZ>-g<gen>`.
pub fn server_snapshot_name(unix_secs: i64, generation: u64) -> String {
    format!("strata-{}-g{generation}", utc_compact(unix_secs))
}

pub fn parse_server_snapshot_name(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("strata-")?;
    let (stamp, generation) = rest.split_once("-g")?;
    if stamp.len() != 16 || !stamp.ends_with('Z') || stamp.as_bytes()[8] != b'T' {
        return None;
    }
    if !stamp.bytes().enumerate().all(|(i, c)| i == 8 || i == 15 || c.is_ascii_digit()) {
        return None;
    }
    if generation.is_empty()
        || (generation.len() > 1 && generation.starts_with('0'))
        || !generation.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    generation.parse().ok()
}

pub fn parse_server_snapshot_time(name: &str) -> Option<i64> {
    parse_server_snapshot_name(name)?;
    let stamp = &name["strata-".len().."strata-".len() + 16];
    let y: i64 = stamp[0..4].parse().ok()?;
    let mo: u32 = stamp[4..6].parse().ok()?;
    let d: u32 = stamp[6..8].parse().ok()?;
    let h: u32 = stamp[9..11].parse().ok()?;
    let mi: u32 = stamp[11..13].parse().ok()?;
    let s: u32 = stamp[13..15].parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h >= 24 || mi >= 60 || s >= 60 {
        return None;
    }
    let unix_secs = days_from_civil(y, mo, d)
        .checked_mul(86_400)?
        .checked_add(i64::from(h) * 3_600 + i64::from(mi) * 60 + i64::from(s))?;
    if civil(unix_secs) != (y, mo, d, h, mi, s) {
        return None;
    }
    Some(unix_secs)
}

pub fn valid_server_snapshot_name(name: &str) -> bool {
    parse_server_snapshot_name(name).is_some()
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

pub fn utc_compact(unix_secs: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(unix_secs);
    format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
}

pub fn utc_readable(unix_secs: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(unix_secs);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}Z")
}

// Howard Hinnant's days-to-civil algorithm (proleptic Gregorian, UTC).
fn civil(unix_secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix_secs.div_euclid(86_400);
    let sod = unix_secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, (sod / 3600) as u32, ((sod % 3600) / 60) as u32, (sod % 60) as u32)
}

// Howard Hinnant's civil-to-days algorithm (inverse of `civil`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurationError {
    Invalid,
    Overflow,
}

pub fn parse_duration_secs(spec: &str) -> Result<u64, DurationError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(DurationError::Invalid);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "hourly" => return Ok(3_600),
        "daily" => return Ok(86_400),
        "weekly" => return Ok(604_800),
        _ => {}
    }

    let mut total = 0u64;
    for tok in trimmed.split_whitespace() {
        let split = tok.find(|c: char| !c.is_ascii_digit()).unwrap_or(tok.len());
        if split == 0 {
            return Err(DurationError::Invalid);
        }
        let n: u64 = tok[..split].parse().map_err(|_| DurationError::Overflow)?;
        let mult: u64 = match tok[split..].to_ascii_lowercase().as_str() {
            "" | "s" | "sec" | "secs" | "second" | "seconds" => 1,
            "m" | "min" | "mins" | "minute" | "minutes" => 60,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
            "d" | "day" | "days" => 86_400,
            "w" | "week" | "weeks" => 604_800,
            _ => return Err(DurationError::Invalid),
        };
        let part = n.checked_mul(mult).ok_or(DurationError::Overflow)?;
        total = total.checked_add(part).ok_or(DurationError::Overflow)?;
    }
    Ok(total)
}

/// Server staleness triggers at `now - newest > 2 * interval`, so `stale_after` maps to
/// `ceil(stale_after / 2)` and regular schedules include `jitter`.
pub fn effective_interval_secs(interval: u64, jitter: u64, stale_after: Option<u64>) -> u64 {
    if let Some(sa) = stale_after {
        return sa.div_ceil(2).max(1);
    }
    interval.saturating_add(jitter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(valid_name("nas2"));
        assert!(valid_name("0vm_disk-1"));
        assert!(!valid_name("_server"));
        assert!(!valid_name("-x"));
        assert!(!valid_name("Home"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name(""));
        assert!(!valid_name(&"a".repeat(65)));
    }

    #[test]
    fn snapshot_names() {
        // 2026-11-17 12:34:56 UTC
        let t = 1_794_918_896;
        assert_eq!(utc_compact(t), "20261117T123456Z");
        let n = server_snapshot_name(t, 42);
        assert_eq!(n, "strata-20261117T123456Z-g42");
        assert_eq!(parse_server_snapshot_name(&n), Some(42));
        assert_eq!(parse_server_snapshot_time(&n), Some(t));
        assert!(valid_server_snapshot_name(&n));
        assert_eq!(parse_server_snapshot_name("strata-20261117T123456Z-g0"), Some(0));
        assert_eq!(parse_server_snapshot_name("strata-99991231T235959Z-g18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_server_snapshot_name("strata-20261117T123456Z-g"), None);
        assert_eq!(parse_server_snapshot_name("strata-20261117T123456Z-g01"), None);
        assert_eq!(parse_server_snapshot_name(&format!("strata-20261117T123456Z-g{}1", "0".repeat(300))), None);
        assert_eq!(parse_server_snapshot_name("autosnap_2026"), None);
        assert_eq!(parse_server_snapshot_name("@strata-20261117T123456Z-g1"), None);
        assert_eq!(parse_server_snapshot_name("ckpt-1"), None);
        assert_eq!(utc_compact(0), "19700101T000000Z");
        assert_eq!(utc_compact(951_782_400), "20000229T000000Z");

        // Epoch, pre-epoch, leap years (4/100/400 rules), and year bounds round-trip cleanly.
        assert_eq!(parse_server_snapshot_time("strata-19700101T000000Z-g1"), Some(0));
        assert_eq!(parse_server_snapshot_time("strata-19691231T235959Z-g1"), Some(-1));
        assert_eq!(parse_server_snapshot_time("strata-20000229T000000Z-g1"), Some(951_782_400));
        assert_eq!(parse_server_snapshot_time("strata-20240229T235959Z-g7"), Some(1_709_251_199));
        for ts in [0, -1, 951_782_400, 1_794_918_896, 13_574_630_400, -62_167_219_200, 253_402_300_799] {
            let name = server_snapshot_name(ts, 1);
            assert_eq!(parse_server_snapshot_time(&name), Some(ts), "round-trip failed for {name}");
        }
        // Invalid calendar dates, out-of-range times, and malformed names are rejected.
        for bad in [
            "strata-19000229T000000Z-g1",
            "strata-20260229T000000Z-g1",
            "strata-21000229T000000Z-g1",
            "strata-20260431T000000Z-g1",
            "strata-20260001T000000Z-g1",
            "strata-20261301T000000Z-g1",
            "strata-20260100T000000Z-g1",
            "strata-20260132T000000Z-g1",
            "strata-20260101T240000Z-g1",
            "strata-20260101T006000Z-g1",
            "strata-20260101T000060Z-g1",
            "strata-20260101T000000Z-g",
            "strata-20260101T000000Z-g01",
            "ckpt-1",
            "autosnap_2026",
        ] {
            assert_eq!(parse_server_snapshot_time(bad), None, "expected None for {bad}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration_secs("5min"), Ok(300));
        assert_eq!(parse_duration_secs("1h 30m"), Ok(5_400));
        assert_eq!(parse_duration_secs("3600"), Ok(3_600));
        assert_eq!(parse_duration_secs("daily"), Ok(86_400));
        assert_eq!(parse_duration_secs("WEEKLY"), Ok(604_800));
        assert_eq!(parse_duration_secs(""), Err(DurationError::Invalid));
        assert_eq!(parse_duration_secs("5bogus"), Err(DurationError::Invalid));
        assert_eq!(parse_duration_secs("99999999999999999999w"), Err(DurationError::Overflow));
        assert_eq!(effective_interval_secs(3_600, 300, None), 3_900);
        assert_eq!(effective_interval_secs(3_600, 300, Some(7_200)), 3_600);
        assert_eq!(effective_interval_secs(3_600, 300, Some(1)), 1);
    }
}
