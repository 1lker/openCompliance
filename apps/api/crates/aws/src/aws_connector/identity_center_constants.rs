//! Documented AWS IAM Identity Center constants and strict checked ISO-8601 duration parsing.
//!
//! Every numeric bound in this module cites the official AWS IAM Identity Center API Reference
//! that states it. Organisation-specific settings live in [`super::identity_center_settings`]
//! with `default: None` so unset settings evaluate as `insufficient_evidence` instead of
//! inventing numbers.

/// Minimum AWS IAM Identity Center permission set `SessionDuration` in whole hours (`PT1H`).
///
/// Sources:
/// - <https://docs.aws.amazon.com/singlesignon/latest/userguide/howtosessionduration.html>
/// - <https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PermissionSet.html>
pub(crate) const IDENTITY_CENTER_MIN_SESSION_HOURS: u32 = 1;

/// Maximum AWS IAM Identity Center permission set `SessionDuration` in whole hours (`PT12H`).
///
/// Sources:
/// - <https://docs.aws.amazon.com/singlesignon/latest/userguide/howtosessionduration.html>
/// - <https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_PermissionSet.html>
pub(crate) const IDENTITY_CENTER_MAX_SESSION_HOURS: u32 = 12;

/// Standard clock unit conversions used only with checked arithmetic.
pub(crate) const SECONDS_PER_MINUTE: u64 = 60;
pub(crate) const SECONDS_PER_HOUR: u64 = 3_600;

/// Strictly parses an ISO-8601 time-only duration in `PT[nH][nM][nS]` form into positive whole
/// seconds using checked `u64` arithmetic.
///
/// Rejects empty strings, missing `PT` prefix, date designators (`P1D`, `P1W`), signs,
/// fractional values (`PT1.5H`), duplicate or out-of-order units (`PT1M1H`, `PT1H1H`), zero
/// total duration (`PT0S`), whitespace, non-ASCII characters, or arithmetic overflow.
pub(crate) fn parse_iso8601_duration_secs(raw: &str) -> Option<u64> {
    if !raw.is_ascii() {
        return None;
    }
    let rest = raw.strip_prefix("PT")?;
    if rest.is_empty() {
        return None;
    }
    let bytes = rest.as_bytes();
    let mut index = 0usize;
    let mut last_rank = 0u8;
    let mut total = 0u64;

    while index < bytes.len() {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start || index >= bytes.len() {
            return None;
        }
        let value = rest[start..index].parse::<u64>().ok()?;
        let (rank, multiplier) = match bytes[index] {
            b'H' => (1u8, SECONDS_PER_HOUR),
            b'M' => (2u8, SECONDS_PER_MINUTE),
            b'S' => (3u8, 1u64),
            _ => return None,
        };
        if rank <= last_rank {
            return None;
        }
        last_rank = rank;
        index += 1;
        let component = value.checked_mul(multiplier)?;
        total = total.checked_add(component)?;
    }

    (total > 0).then_some(total)
}

/// Formats a positive duration in seconds in concise human-readable form for check observations.
pub(crate) fn format_duration_secs(secs: u64) -> String {
    let hours = secs / SECONDS_PER_HOUR;
    let rem_after_hours = secs % SECONDS_PER_HOUR;
    let minutes = rem_after_hours / SECONDS_PER_MINUTE;
    let seconds = rem_after_hours % SECONDS_PER_MINUTE;

    if hours > 0 && minutes == 0 && seconds == 0 {
        return format!("{hours} {}", if hours == 1 { "hour" } else { "hours" });
    }
    let mut parts = Vec::new();
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if minutes > 0 {
        parts.push(format!("{minutes}m"));
    }
    if seconds > 0 || parts.is_empty() {
        parts.push(format!("{seconds}s"));
    }
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::{
        IDENTITY_CENTER_MAX_SESSION_HOURS, IDENTITY_CENTER_MIN_SESSION_HOURS, format_duration_secs,
        parse_iso8601_duration_secs,
    };

    #[test]
    fn documented_aws_session_duration_bounds_match_api_reference() {
        assert_eq!(IDENTITY_CENTER_MIN_SESSION_HOURS, 1);
        assert_eq!(IDENTITY_CENTER_MAX_SESSION_HOURS, 12);
    }

    #[test]
    fn parse_iso8601_duration_secs_accepts_valid_time_durations() {
        assert_eq!(parse_iso8601_duration_secs("PT1H"), Some(3_600));
        assert_eq!(parse_iso8601_duration_secs("PT15M"), Some(900));
        assert_eq!(parse_iso8601_duration_secs("PT1H30M"), Some(5_400));
        assert_eq!(parse_iso8601_duration_secs("PT1H30M45S"), Some(5_445));
        assert_eq!(parse_iso8601_duration_secs("PT43200S"), Some(43_200));
        assert_eq!(parse_iso8601_duration_secs("PT12H"), Some(43_200));
        assert_eq!(parse_iso8601_duration_secs("PT1H0M"), Some(3_600));
        assert_eq!(parse_iso8601_duration_secs("PT1S"), Some(1));
    }

    #[test]
    fn parse_iso8601_duration_secs_rejects_malformed_zero_and_overflow_inputs() {
        for invalid in [
            "",
            "PT",
            "P1D",
            "P1W",
            "P0DT1H",
            "1H",
            "pt1h",
            " PT1H",
            "PT1H ",
            "PT1H\n",
            "-PT1H",
            "PT-1H",
            "PT+1H",
            "PT1.5H",
            "PT1,5H",
            "PT1M1H",
            "PT1S1M",
            "PT1H1H",
            "PT1M1M",
            "PT1S1S",
            "PT0S",
            "PT0H",
            "PT0H0M0S",
            "PT1",
            "PTH",
            "PT1H2",
            "PT18446744073709551615H",
            "PT999999999999999999999999S",
            "PT1H18446744073709551615S",
        ] {
            assert_eq!(parse_iso8601_duration_secs(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn format_duration_secs_produces_readable_labels() {
        assert_eq!(format_duration_secs(3_600), "1 hour");
        assert_eq!(format_duration_secs(43_200), "12 hours");
        assert_eq!(format_duration_secs(5_400), "1h 30m");
        assert_eq!(format_duration_secs(900), "15m");
        assert_eq!(format_duration_secs(5_445), "1h 30m 45s");
        assert_eq!(format_duration_secs(45), "45s");
    }
}
