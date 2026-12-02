//! The backup interval a source reports to the server for staleness checks, worked out
//! from its systemd `OnCalendar` expression with `systemd-analyze calendar`.

use std::process::Command;

/// Seconds from a `Next elapse:` or `Iteration #N:` line printed under `TZ=UTC`, such as
/// `Next elapse: Tue 2026-11-17 14:15:00 UTC`. Other lines (`Normalized form:`, etc.) are ignored.
fn parse_utc_line(line: &str) -> Option<i64> {
    let (label, rest) = line.split_once(": ")?;
    let label = label.trim();
    if label != "Next elapse" && !label.starts_with("Iteration #") {
        return None;
    }
    let (date, time) = match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
        [_, d, t, "UTC"] => (*d, *t),
        _ => return None,
    };
    let d: Vec<i64> = date.split('-').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let t: Vec<i64> = time.split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    if d.len() != 3 || t.len() != 3 {
        return None;
    }
    let (y, m, day) = (d[0] - i64::from(d[1] <= 2), d[1], d[2]);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + t[0] * 3600 + t[1] * 60 + t[2])
}

pub fn parse_calendar_output(out: &str) -> Option<u64> {
    let times: Vec<i64> = out.lines().filter_map(parse_utc_line).collect();
    times.windows(2).filter_map(|w| (w[1] > w[0]).then_some((w[1] - w[0]) as u64)).max()
}

pub fn interval_secs(spec: &str) -> Option<u64> {
    // TZ=UTC avoids offset-0 zones like GMT omitting `(in UTC):` while printing non-"UTC" suffixes;
    // `--` stops specs beginning with `-` from being parsed as options.
    let out = Command::new("systemd-analyze")
        .env("TZ", "UTC")
        .args(["calendar", "--iterations=10", "--", spec])
        .output()
        .ok()?;
    out.status.success().then(|| parse_calendar_output(&String::from_utf8_lossy(&out.stdout)))?
}

pub fn parse_duration_secs(spec: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut count = 0usize;
    for tok in spec.split_whitespace() {
        let split = tok.find(|c: char| !c.is_ascii_digit()).unwrap_or(tok.len());
        if split == 0 {
            return None;
        }
        let n: u64 = tok[..split].parse().ok()?;
        let mult: u64 = match &tok[split..] {
            "" | "s" | "sec" | "second" | "seconds" => 1,
            "m" | "min" | "minute" | "minutes" => 60,
            "h" | "hr" | "hour" | "hours" => 3600,
            "d" | "day" | "days" => 86_400,
            "w" | "week" | "weeks" => 604_800,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(mult)?)?;
        count += 1;
    }
    (count > 0).then_some(total)
}

/// Server staleness triggers at `now - newest > 2 * interval`, so `stale_after_secs` maps
/// to `ceil(stale_after_secs / 2)`.
pub fn effective_interval_secs(
    interval: Option<&str>,
    randomized_delay_secs: Option<u64>,
    stale_after_secs: Option<u64>,
) -> Option<u64> {
    if let Some(sa) = stale_after_secs {
        return Some(sa.div_ceil(2).max(1));
    }
    let base = interval.and_then(interval_secs)?;
    Some(base.saturating_add(randomized_delay_secs.unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_max_gap_and_ignores_normalized_form() {
        let out = "\
  Original form: Mon..Fri 09:00 UTC
Normalized form: Mon 2026-12-01 09:00:00 UTC
    Next elapse: Thu 2026-12-03 09:00:00 UTC
       From now: 23h left
   Iteration #2: Fri 2026-12-04 09:00:00 UTC
       From now: 1 day 23h left
   Iteration #3: Mon 2026-12-07 09:00:00 UTC
       From now: 4 days left
   Iteration #4: Tue 2026-12-08 09:00:00 UTC
";
        assert_eq!(parse_calendar_output(out), Some(3 * 86_400));
        assert_eq!(parse_utc_line("Normalized form: Mon 2026-12-01 09:00:00 UTC"), None);
        assert_eq!(parse_utc_line("Next elapse: Tue 2026-11-17 12:34:56 UTC"), Some(1_794_918_896));
    }

    #[test]
    fn systemd_analyze_handles_non_uniform_and_leading_dash() {
        if Command::new("systemd-analyze").arg("--version").output().is_err() {
            return;
        }
        assert_eq!(interval_secs("--help"), None);
        assert_eq!(interval_secs("-h"), None);
        assert_eq!(interval_secs("hourly"), Some(3600));
        assert_eq!(interval_secs("Mon..Fri 09:00"), Some(3 * 86_400));
        assert_eq!(interval_secs("*-*-* 08,10:00"), Some(22 * 3600));
        // Under TZ=GMT systemd-analyze prints `GMT` without `(in UTC):`, proving `TZ=UTC` is required.
        let gmt = Command::new("systemd-analyze")
            .env("TZ", "GMT")
            .args(["calendar", "--iterations=2", "--", "hourly"])
            .output()
            .unwrap();
        assert!(gmt.status.success());
        assert_eq!(parse_calendar_output(&String::from_utf8_lossy(&gmt.stdout)), None);
        assert_eq!(effective_interval_secs(Some("hourly"), Some(300), None), Some(3900));
        assert_eq!(effective_interval_secs(Some("hourly"), Some(300), Some(7200)), Some(3600));
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration_secs("5min"), Some(300));
        assert_eq!(parse_duration_secs("1h 30m"), Some(5400));
        assert_eq!(parse_duration_secs("3600"), Some(3600));
        assert_eq!(parse_duration_secs(""), None);
        assert_eq!(parse_duration_secs("5bogus"), None);
    }
}
