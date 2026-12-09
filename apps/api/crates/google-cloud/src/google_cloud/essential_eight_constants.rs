//! Essential Eight ISM thresholds, cadence constants, and checked normalization helpers for
//! the Google Cloud connector.
//!
//! Every numeric constant below comes directly from the Australian Signals Directorate (ASD)
//! Information Security Manual (ISM) pack `au-essential-eight-2023-11-ism-2026.09.4` and the
//! IAN-387 research (`strategies.json`). Where the ISM specifies no fixed number (for example
//! backup retention days, restore-test intervals, log lookback windows, or workspace lifecycle
//! overrides), no constant or default is defined here: the corresponding per-workspace test
//! setting starts unset and the test returns `insufficient_evidence` (or reads the shipped
//! lifecycle catalog for OS and runtime EOL checks).

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;

use crate::test_settings;

pub(crate) const SECONDS_PER_HOUR: i64 = 3_600;
pub(crate) const SECONDS_PER_DAY: i64 = 86_400;

/// ISM-1876 (E8-PA, online services), ISM-1877 (E8-PO, internet-facing servers), and
/// ISM-1696 (E8-PO, workstations and internal systems): patch critical or exploited
/// vulnerabilities within 48 hours.
pub const CRITICAL_OR_EXPLOITED_REMEDIATION_HOURS: i64 = 48;

/// ISM-1690 (E8-PA, online services) and ISM-1694 (E8-PO, internet-facing servers): patch
/// non-critical vulnerabilities without working exploits within two weeks (14 days).
pub const TWO_WEEKS_REMEDIATION_DAYS: i64 = 14;

/// ISM-1693 (E8-PA, other applications), ISM-1695 (E8-PO, ML1/ML2 internal systems), and
/// ISM-1902 (E8-PO, ML3 non-critical internal systems): patch within one month (operationalized
/// as 30 days per `strategies.json` for cross-connector consistency).
pub const ONE_MONTH_REMEDIATION_DAYS: i64 = 30;

/// ISM-1698 (E8-PA, online services) and ISM-1701 (E8-PO, internet-facing server operating
/// systems): vulnerability scanning at least daily (24 hours).
pub const DAILY_SCAN_INTERVAL_HOURS: i64 = 24;

/// ISM-1698 (E8-PA): Web Security Scanner `schedule.intervalDurationDays` must be at most 1 day.
pub const DAILY_WEB_SCANNER_MAX_INTERVAL_DAYS: i64 = 1;

/// ISM-1700 (E8-PA, other applications) and ISM-1702 (E8-PO, internal server operating systems):
/// vulnerability scanning at least fortnightly (14 days).
pub const FORTNIGHTLY_SCAN_INTERVAL_DAYS: i64 = 14;

/// Google Cloud Logging v2 `entries.list` documented maximum page size (REST reference: default
/// 50, maximum 1000).
pub(crate) const LOGGING_ENTRIES_MAX_PAGE_SIZE: u32 = 1000;

/// Outcome of comparing an RFC 3339 timestamp against the run time `now` using checked arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimestampRelation {
    /// `timestamp <= now`, holding the non-negative elapsed seconds.
    ElapsedSeconds(i64),
    /// `timestamp > now`, holding the positive seconds in the future.
    FutureSeconds(i64),
}

/// Parses an RFC 3339 timestamp and computes its checked offset relative to `now`.
/// Returns `None` if the string is blank, unparseable, or overflows `i64` arithmetic.
pub(crate) fn timestamp_relation(raw: &str, now: DateTime<Utc>) -> Option<TimestampRelation> {
    let parsed = DateTime::parse_from_rfc3339(raw.trim())
        .ok()?
        .with_timezone(&Utc);
    let delta = now.timestamp().checked_sub(parsed.timestamp())?;
    if delta >= 0 {
        Some(TimestampRelation::ElapsedSeconds(delta))
    } else {
        delta.checked_neg().map(TimestampRelation::FutureSeconds)
    }
}

/// Checked conversion of whole days to seconds.
pub(crate) fn days_to_seconds(days: i64) -> Option<i64> {
    if days < 0 {
        return None;
    }
    days.checked_mul(SECONDS_PER_DAY)
}

/// Checked conversion of whole hours to seconds.
pub(crate) fn hours_to_seconds(hours: i64) -> Option<i64> {
    if hours < 0 {
        return None;
    }
    hours.checked_mul(SECONDS_PER_HOUR)
}

/// Computes whole-second `[cutoff, window_end]` UTC bounds for a Cloud Logging lookback window of
/// `window_hours` ending at `reference_time`, clamping `cutoff` to Unix epoch
/// (`1970-01-01T00:00:00Z`) so large valid `u32` hour values never emit negative-year RFC 3339
/// timestamps or fail due to `DateTime::MIN_UTC` underflow.
pub(crate) fn log_window_bounds(
    reference_time: DateTime<Utc>,
    window_hours: u32,
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let window_secs = hours_to_seconds(i64::from(window_hours))?;
    let window_end = DateTime::from_timestamp(reference_time.timestamp(), 0)?;
    let cutoff = TimeDelta::try_seconds(window_secs)
        .and_then(|delta| window_end.checked_sub_signed(delta))
        .filter(|&dt| dt >= DateTime::UNIX_EPOCH)
        .unwrap_or(DateTime::UNIX_EPOCH)
        .min(window_end);
    Some((cutoff, window_end))
}

/// Parses a Google API protobuf `Duration` string (e.g. `"2592000s"` or `"86400.5s"`) into
/// whole non-negative seconds using checked arithmetic.
///
/// Rejects negative values, missing `'s'` suffix, non-digit components, and integer overflow.
pub(crate) fn parse_protobuf_duration_seconds(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    let body = trimmed.strip_suffix('s')?;
    if body.is_empty() || body.starts_with('-') || body.starts_with('+') {
        return None;
    }
    let whole = match body.split_once('.') {
        Some((whole, frac)) => {
            if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            whole
        }
        None => body,
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    whole.parse::<i64>().ok()
}

/// Parses a Cloud Storage `retentionPolicy.retentionPeriod` JSON field, which the JSON API v1
/// encodes as a decimal string (`"2592000"`) and fixtures may also provide as a non-negative
/// integer. Returns `None` for negative, non-numeric, or overflowing values.
pub(crate) fn parse_retention_seconds(value: &Value) -> Option<i64> {
    match value {
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            trimmed.parse::<i64>().ok()
        }
        Value::Number(number) => number.as_i64().filter(|seconds| *seconds >= 0),
        _ => None,
    }
}

/// Normalizes a case-insensitive list of operator values: trims whitespace, drops blanks,
/// lowercases ASCII, deduplicates, and sorts canonically.
pub(crate) fn normalize_list_lower(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|item| item.trim().to_ascii_lowercase())
        .filter(|item| !item.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Normalizes a single case-insensitive token (trimmed, ASCII lowercase), returning `None` if blank.
pub(crate) fn normalize_token_lower(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

/// Normalizes a single uppercase enum string (trimmed, ASCII uppercase), returning `None` if blank.
pub(crate) fn normalize_enum_upper(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_ascii_uppercase();
    (!normalized.is_empty()).then_some(normalized)
}

/// Normalizes a GCP IAM principal string for case-insensitive comparison.
pub(crate) fn normalize_iam_principal(raw: &str) -> Option<String> {
    normalize_token_lower(raw)
}

/// Builds the canonical `<short_name>:<version>` OS release key from OS Config `osInfo`.
pub(crate) fn normalize_os_release(short_name: &str, version: &str) -> Option<String> {
    let short = normalize_token_lower(short_name)?;
    let ver = normalize_token_lower(version)?;
    Some(format!("{short}:{ver}"))
}

/// Extracts canonical GKE version lookup keys from a `currentMasterVersion` string such as
/// `"1.33.1-gke.1200"`, returning both `"gke:1.33.1-gke.1200"` and `"gke:1.33"` when a
/// `<major>.<minor>` prefix is present.
pub(crate) fn normalize_gke_version_keys(raw: &str) -> Vec<String> {
    let Some(full) = normalize_token_lower(raw) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    let base = full.split('-').next().unwrap_or(&full);
    let mut parts = base.split('.');
    if let (Some(major), Some(minor)) = (parts.next(), parts.next())
        && !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && !minor.is_empty()
        && minor.bytes().all(|b| b.is_ascii_digit())
    {
        keys.push(format!("gke:{major}.{minor}"));
    }
    let exact = format!("gke:{full}");
    if !keys.contains(&exact) {
        keys.push(exact);
    }
    keys
}

/// Extracts the GCP location segment from a resource name such as
/// `"projects/my-proj/locations/australia-southeast1/backupVaults/vault-1"`.
pub(crate) fn resource_location(name: &str) -> Option<String> {
    let mut segments = name.trim().split('/');
    while let Some(segment) = segments.next() {
        if segment == "locations" {
            return segments.next().and_then(normalize_token_lower);
        }
    }
    None
}

/// Extracts the Compute Engine zone name from a zone URL or resource path such as
/// `"https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a"` or
/// `"projects/p/locations/us-central1-a/..."`.
pub(crate) fn extract_zone(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after) = trimmed.rsplit("/zones/").next()
        && after != trimmed
    {
        return after.split('/').next().and_then(normalize_token_lower);
    }
    if let Some(loc) = resource_location(trimmed) {
        return Some(loc);
    }
    normalize_token_lower(trimmed.rsplit('/').next().unwrap_or(trimmed))
}

/// Extracts the OS Policy Assignment ID from a full resource name such as
/// `"projects/p/locations/us-central1-a/osPolicyAssignments/app-control@rev-1"`, matching
/// `/osPolicyAssignments/` ASCII case-insensitively so lowercased stored full paths match
/// observed assignments.
pub(crate) fn extract_os_policy_assignment_id(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let tail = if let Some((_, after)) = lower.rsplit_once("/ospolicyassignments/") {
        after.split('/').next().unwrap_or(after)
    } else {
        lower.as_str()
    };
    let without_revision = tail.split('@').next().unwrap_or(tail).trim();
    (!without_revision.is_empty()).then(|| without_revision.to_owned())
}

/// Validates a Google Cloud IAM principal identifier for `approved_backup_admin_principals`
/// (`user:...`, `group:...`, `serviceAccount:...`, `domain:...`, `principal://...`, or
/// `principalSet://...`), rejecting whitespace, control characters, and public principals:
/// https://cloud.google.com/iam/docs/principal-identifiers
pub(crate) fn valid_gcp_iam_principal(value: &str) -> bool {
    if value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    for prefix in [
        "user:",
        "group:",
        "serviceaccount:",
        "domain:",
        "principal://",
        "principalset://",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            return !rest.is_empty();
        }
    }
    false
}

/// Validates a Google Cloud location ID (1-63 ASCII letters, digits, or hyphens, starting and
/// ending alphanumeric; stored lowercased via `ignore_case: true`):
/// https://cloud.google.com/about/locations
pub(crate) fn valid_gcp_location_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn valid_rfc1035_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Validates a VM Manager OS Policy Assignment ID (RFC 1035: 1-63 `[a-z0-9-]`, starting with a
/// letter and not ending with `-`) or full
/// `projects/<project>/locations/<location>/osPolicyAssignments/<id>` resource name:
/// https://cloud.google.com/compute/docs/osconfig/rest/v1/projects.locations.osPolicyAssignments/create
pub(crate) fn valid_os_policy_assignment_id_or_path(value: &str) -> bool {
    if value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    if !value.contains('/') {
        return valid_rfc1035_id(value);
    }
    let parts: Vec<&str> = value.split('/').collect();
    if parts.len() != 6 {
        return false;
    }
    let project = parts[1];
    let project_ok = (1..=63).contains(&project.len())
        && project
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    parts[0].eq_ignore_ascii_case("projects")
        && project_ok
        && parts[2].eq_ignore_ascii_case("locations")
        && valid_gcp_location_id(parts[3])
        && parts[4].eq_ignore_ascii_case("ospolicyassignments")
        && valid_rfc1035_id(parts[5])
}

/// Validates a Cloud Storage bucket name against Google Cloud's documented bucket naming rules:
/// 3-63 chars (or up to 222 with dots where every dot-separated label is 1-63 chars),
/// `[a-z0-9._-]` (ASCII case-insensitive on input, stored lowercase), starting and ending with a
/// letter or digit, no `..`, not formatted as dotted-decimal IPv4, not starting with `goog`, and
/// not containing `google` or `g00gle`:
/// https://cloud.google.com/storage/docs/buckets#naming
pub(crate) fn valid_gcs_bucket_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    let has_dot = bytes.contains(&b'.');
    let max_len = if has_dot { 222 } else { 63 };
    if bytes.len() > max_len
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    if has_dot {
        let labels: Vec<&str> = value.split('.').collect();
        if labels
            .iter()
            .any(|label| label.is_empty() || label.len() > 63)
        {
            return false;
        }
        let is_ipv4 = labels.len() == 4
            && labels.iter().all(|label| {
                label.bytes().all(|b| b.is_ascii_digit()) && label.parse::<u8>().is_ok()
            });
        if is_ipv4 {
            return false;
        }
    }
    let lower = value.to_ascii_lowercase();
    !lower.starts_with("goog") && !lower.contains("google") && !lower.contains("g00gle")
}

/// Validates a Google Cloud VM OS `support_date_overrides` entry (`<shortName>:<version>=<YYYY-MM-DD>`
/// or `<licenseToken>=<YYYY-MM-DD>`): at most one `:`, no spaces in `<shortName>` or
/// `<licenseToken>`, and a strict 10-char ISO calendar date.
pub(crate) fn valid_gcp_vm_override_entry(value: &str) -> bool {
    let Some((key, _)) = test_settings::parse_override_entry(value) else {
        return false;
    };
    match key.split_once(':') {
        Some((short_name, version)) => {
            !short_name.is_empty()
                && !short_name.contains(' ')
                && !version.is_empty()
                && !version.contains(':')
        }
        None => !key.contains(' '),
    }
}

/// Validates a Google Cloud VM OS `release_currency_overrides` entry
/// (`<shortName>:<version>=<latest|previous|older>` or `<licenseToken>=<latest|previous|older>`).
pub(crate) fn valid_gcp_vm_currency_override_entry(value: &str) -> bool {
    let Some((key, _)) = test_settings::parse_currency_override_entry(value) else {
        return false;
    };
    match key.split_once(':') {
        Some((short_name, version)) => {
            !short_name.is_empty()
                && !short_name.contains(' ')
                && !version.is_empty()
                && !version.contains(':')
        }
        None => !key.contains(' '),
    }
}

/// Validates a Google Cloud online-service runtime `support_date_overrides` entry
/// (`<service>:<runtime>=<YYYY-MM-DD>` where `<service>` is `cloud-functions`, `app-engine`, or
/// `gke`, or unqualified `<runtime>=<YYYY-MM-DD>`): no spaces, at most one `:`, and a strict
/// 10-char ISO calendar date.
pub(crate) fn valid_gcp_runtime_override_entry(value: &str) -> bool {
    let Some((key, _)) = test_settings::parse_override_entry(value) else {
        return false;
    };
    if key.contains(' ') {
        return false;
    }
    match key.split_once(':') {
        Some((service, runtime)) => {
            matches!(service, "cloud-functions" | "app-engine" | "gke")
                && !runtime.is_empty()
                && !runtime.contains(':')
        }
        None => true,
    }
}
