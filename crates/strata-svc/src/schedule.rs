//! Interval parsing, deterministic per-source jitter, Sleep/Hibernate catch-up scheduling,
//! and server staleness interval calculation.

use thiserror::Error;

pub const MIN_INTERVAL_SECS: u64 = 60;
// Cap default jitter at 5 minutes so long schedules do not drift excessively while short
// schedules stay within 10% of their interval.
pub const MAX_DEFAULT_JITTER_SECS: u64 = 300;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ScheduleError {
    #[error("invalid duration {0:?}")]
    InvalidDuration(String),
    #[error("duration overflow in {0:?}")]
    Overflow(String),
    #[error("interval {secs}s is below minimum {MIN_INTERVAL_SECS}s")]
    TooShort { secs: u64 },
}

pub fn parse_duration_secs(spec: &str) -> Result<u64, ScheduleError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ScheduleError::InvalidDuration(spec.to_string()));
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "hourly" => return Ok(3_600),
        "daily" => return Ok(86_400),
        "weekly" => return Ok(604_800),
        _ => {}
    }

    let mut total = 0u64;
    let mut count = 0usize;
    for tok in trimmed.split_whitespace() {
        let split = tok.find(|c: char| !c.is_ascii_digit()).unwrap_or(tok.len());
        if split == 0 {
            return Err(ScheduleError::InvalidDuration(spec.to_string()));
        }
        let n: u64 = tok[..split].parse().map_err(|_| ScheduleError::Overflow(spec.to_string()))?;
        let unit = tok[split..].to_ascii_lowercase();
        let mult: u64 = match unit.as_str() {
            "" | "s" | "sec" | "secs" | "second" | "seconds" => 1,
            "m" | "min" | "mins" | "minute" | "minutes" => 60,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
            "d" | "day" | "days" => 86_400,
            "w" | "week" | "weeks" => 604_800,
            _ => return Err(ScheduleError::InvalidDuration(spec.to_string())),
        };
        let part = n.checked_mul(mult).ok_or_else(|| ScheduleError::Overflow(spec.to_string()))?;
        total = total.checked_add(part).ok_or_else(|| ScheduleError::Overflow(spec.to_string()))?;
        count += 1;
    }
    if count == 0 {
        return Err(ScheduleError::InvalidDuration(spec.to_string()));
    }
    Ok(total)
}

pub fn parse_interval_secs(spec: &str) -> Result<u64, ScheduleError> {
    let secs = parse_duration_secs(spec)?;
    if secs < MIN_INTERVAL_SECS {
        return Err(ScheduleError::TooShort { secs });
    }
    Ok(secs)
}

pub fn default_max_jitter_secs(interval_secs: u64) -> u64 {
    (interval_secs / 10).min(MAX_DEFAULT_JITTER_SECS)
}

/// Deterministic jitter in `[0, max_jitter_secs]` keyed by `(source, cycle)`.
pub fn deterministic_jitter_secs(source: &str, cycle: u64, max_jitter_secs: u64) -> u64 {
    if max_jitter_secs == 0 {
        return 0;
    }
    // FNV-1a 64-bit offset basis and prime, followed by SplitMix64 avalanche finalization.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in source.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= 0xff;
    h = h.wrapping_mul(0x0100_0000_01b3);
    for b in cycle.to_le_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;

    match max_jitter_secs.checked_add(1) {
        Some(span) => h % span,
        None => h,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextRun {
    pub run_at_unix: i64,
    pub missed_runs: u64,
    pub is_catchup: bool,
}

impl NextRun {
    pub fn delay_until_secs(&self, now_unix: i64) -> u64 {
        self.run_at_unix.saturating_sub(now_unix).max(0) as u64
    }
}

/// Computes the next scheduled run time, coalescing arbitrarily many missed intervals across
/// Sleep/Hibernate into a single immediate catch-up run and preventing backward clock jumps
/// from stalling future backups.
pub fn compute_next_run(
    source: &str,
    interval_secs: u64,
    max_jitter_secs: u64,
    last_run_unix: Option<i64>,
    now_unix: i64,
) -> NextRun {
    if interval_secs == 0 {
        return NextRun { run_at_unix: now_unix, missed_runs: 0, is_catchup: true };
    }
    let Some(last) = last_run_unix else {
        return NextRun { run_at_unix: now_unix, missed_runs: 0, is_catchup: true };
    };

    let cycle = (last.max(0) as u64 / interval_secs).saturating_add(1);
    let jitter = deterministic_jitter_secs(source, cycle, max_jitter_secs);
    let step = interval_secs.saturating_add(jitter).min(i64::MAX as u64) as i64;

    if now_unix < last {
        return NextRun { run_at_unix: now_unix.saturating_add(step), missed_runs: 0, is_catchup: false };
    }

    let scheduled = last.saturating_add(step);
    if now_unix >= scheduled {
        let elapsed = (now_unix - last) as u64;
        let missed_runs = (elapsed / interval_secs).max(1);
        NextRun { run_at_unix: now_unix, missed_runs, is_catchup: true }
    } else {
        NextRun { run_at_unix: scheduled, missed_runs: 0, is_catchup: false }
    }
}

/// Server staleness triggers at `now - newest > 2 * interval`, so `stale_after_secs` maps
/// to `ceil(stale_after_secs / 2)` and regular schedules include `max_jitter_secs`.
pub fn effective_interval_secs(interval_secs: u64, max_jitter_secs: u64, stale_after_secs: Option<u64>) -> u64 {
    if let Some(sa) = stale_after_secs {
        return sa.div_ceil(2).max(1);
    }
    interval_secs.saturating_add(max_jitter_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_intervals_and_rejects_short_or_invalid() {
        assert_eq!(parse_interval_secs("15m").unwrap(), 900);
        assert_eq!(parse_interval_secs("1h").unwrap(), 3_600);
        assert_eq!(parse_interval_secs("6h").unwrap(), 21_600);
        assert_eq!(parse_interval_secs("daily").unwrap(), 86_400);
        assert_eq!(parse_interval_secs("1d").unwrap(), 86_400);
        assert_eq!(parse_interval_secs("weekly").unwrap(), 604_800);
        assert_eq!(parse_interval_secs("7d").unwrap(), 604_800);
        assert_eq!(parse_interval_secs("1h 30m").unwrap(), 5_400);
        assert_eq!(parse_interval_secs("900").unwrap(), 900);
        assert_eq!(parse_interval_secs("60").unwrap(), 60);

        assert_eq!(parse_interval_secs("59"), Err(ScheduleError::TooShort { secs: 59 }));
        assert!(parse_interval_secs("").is_err());
        assert!(parse_interval_secs("5bogus").is_err());
        assert!(parse_interval_secs("99999999999999999999w").is_err());
    }

    #[test]
    fn jitter_catchup_and_staleness_math() {
        let j1 = deterministic_jitter_secs("sys", 1, 90);
        assert_eq!(j1, deterministic_jitter_secs("sys", 1, 90));
        assert!(j1 <= 90);
        assert_eq!(deterministic_jitter_secs("sys", 1, 0), 0);

        // First run is due immediately.
        let first = compute_next_run("sys", 900, 90, None, 10_000);
        assert_eq!(first, NextRun { run_at_unix: 10_000, missed_runs: 0, is_catchup: true });

        // Normal future schedule respects interval + deterministic jitter.
        let normal = compute_next_run("sys", 900, 90, Some(10_000), 10_100);
        assert!(!normal.is_catchup);
        assert_eq!(normal.missed_runs, 0);
        assert!((10_900..=10_990).contains(&normal.run_at_unix));
        assert_eq!(normal.delay_until_secs(10_100), (normal.run_at_unix - 10_100) as u64);

        // 10-hour hibernate jump coalesces 40 missed 15m runs into a single immediate catch-up.
        let wake = compute_next_run("sys", 900, 90, Some(10_000), 46_000);
        assert_eq!(wake, NextRun { run_at_unix: 46_000, missed_runs: 40, is_catchup: true });
        // Recording completion at 46_030 resumes normal cadence without storming.
        let after = compute_next_run("sys", 900, 90, Some(46_030), 46_030);
        assert!(!after.is_catchup);
        assert_eq!(after.missed_runs, 0);
        assert!((46_930..=47_020).contains(&after.run_at_unix));

        // Backward clock jump does not stall waiting for a stale future timestamp.
        let back = compute_next_run("sys", 900, 90, Some(1_000_000), 50_000);
        assert!(!back.is_catchup);
        assert!((50_900..=50_990).contains(&back.run_at_unix));

        assert_eq!(effective_interval_secs(3_600, 300, None), 3_900);
        assert_eq!(effective_interval_secs(3_600, 300, Some(7_200)), 3_600);
        assert_eq!(effective_interval_secs(3_600, 300, Some(1)), 1);
    }
}
