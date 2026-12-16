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
mod tests {}
