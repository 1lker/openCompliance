//! Essential Eight ISM thresholds, cadence constants, and checked normalization helpers for
//! the Google Cloud connector.
//!
//! Every numeric constant below comes directly from the Australian Signals Directorate (ASD)
//! Information Security Manual (ISM) pack `au-essential-eight-2023-11-ism-2026.09.4` and the
//! IAN-387 research (`strategies.json`). Where the ISM specifies no fixed number (for example
//! backup retention days, restore-test intervals, log lookback windows, or OS/runtime lifecycle
//! catalogs), no constant or default is defined here: the corresponding parameter on
//! [`super::Parameters`] defaults to `None` and the test returns `insufficient_evidence`.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde_json::Value;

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
/// `"projects/p/locations/us-central1-a/osPolicyAssignments/app-control@rev-1"`.
pub(crate) fn extract_os_policy_assignment_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let tail = if let Some((_, after)) = trimmed.rsplit_once("/osPolicyAssignments/") {
        after.split('/').next().unwrap_or(after)
    } else {
        trimmed
    };
    let without_revision = tail.split('@').next().unwrap_or(tail);
    normalize_token_lower(without_revision)
}
