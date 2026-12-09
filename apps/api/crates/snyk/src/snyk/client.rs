//! Read-only Snyk REST API (`2024-10-15`) HTTP `GET` client.
//!
//! Calls only:
//! - `GET /orgs?version=2024-10-15&limit=100` (or `GET /orgs/{org_id}?version=2024-10-15`)
//! - `GET /orgs/{org_id}/targets?version=2024-10-15&limit=100&exclude_empty=false`
//! - `GET /orgs/{org_id}/projects?version=2024-10-15&limit=100&meta.latest_issue_counts=true&meta.latest_dependency_total=true`
//! - `GET /orgs/{org_id}/issues?version=2024-10-15&limit=100&status=open&scan_item.type=project`
//!
//! Strictly HTTP `GET` with redirects disabled (`Policy::none()`), `Accept: application/vnd.api+json`,
//! and `Authorization: token <API_TOKEN>` marked sensitive and wiped on drop. Cursor pagination
//! follows JSON:API `links.next` strictly within the configured origin and `/rest` base prefix,
//! preserves `version=2024-10-15`, rejects cursor cycles and empty next links, and caps every
//! response body to [`MAX_RESPONSE_BODY_BYTES`].

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, Response, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, de};
use tokio::time::Instant;
#[cfg(any(test, feature = "test-support"))]
use url::Host;
use url::Url;

use super::model::{
    SnykIssue, SnykOrg, SnykProblem, SnykProject, SnykSeverity, SnykTarget, SourceError,
    is_official_origin,
};
use crate::{evidence_store, secret_file};

/// Verified Snyk REST API version parameter required on every request.
/// Source: <https://docs.snyk.io/developer-tools/snyk-api/rest-api/about-the-rest-api.md>
pub const API_VERSION: &str = "2024-10-15";

/// Maximum documented page `limit` across `/orgs`, `/targets`, `/projects`, and `/issues`.
/// Source: <https://api.snyk.io/rest/openapi/2024-10-15>
pub const MAX_PAGE_LIMIT: usize = 100;

/// Maximum response body bytes buffered from one Snyk HTTP response, matching the repository's
/// shared object cap (`evidence_store::MAX_OBJECT_BYTES`, 8 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// JSON:API media type required by Snyk REST API endpoints.
pub const ACCEPT_JSON_API: &str = "application/vnd.api+json";

/// Minimum integer treated as a Unix epoch timestamp rather than relative delta seconds
/// (September 2001). Prevents past/current-second epoch timestamps under clock skew from being
/// misread as multi-decade delays.
const UNIX_EPOCH_THRESHOLD: u64 = 1_000_000_000;

/// Snyk Service Account API token held in memory only for one run; formatted as
/// `token <secret>`, redacted in `Debug`, marked sensitive on HTTP headers, and wiped on drop.
pub struct ApiToken(String);

impl fmt::Debug for ApiToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiToken(..)")
    }
}

impl Drop for ApiToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl ApiToken {
    /// Trims surrounding whitespace; returns `None` when empty or containing whitespace,
    /// control characters, or non-ASCII bytes.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut formatted = format!("token {trimmed}");
        if header::HeaderValue::from_str(&formatted).is_err() {
            secret_file::wipe_string(&mut formatted);
            return None;
        }
        Some(Self(formatted))
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let mut value =
            header::HeaderValue::from_str(&self.0).map_err(|_| SourceError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// One paginated Snyk REST API listing as far as it was read.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FetchError {
    Authentication,
    PermissionDenied,
    NotFound,
    RateLimited,
    Unavailable,
    InvalidResponse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NextLinkError {
    Empty,
    Invalid,
}

#[derive(Deserialize)]
struct JsonApiList<T> {
    data: Vec<T>,
    #[serde(default)]
    links: Option<JsonApiLinks>,
}

#[derive(Deserialize)]
struct JsonApiSingle<T> {
    data: T,
}

#[derive(Deserialize)]
struct JsonApiLinks {
    #[serde(default)]
    next: Option<serde_json::Value>,
}

/// Extracts `links.next` in either JSON:API string or `{ "href": "..." }` object form.
/// Absent or `null` returns `Ok(None)`; present empty strings return `Err(NextLinkError::Empty)`;
/// unexpected JSON types return `Err(NextLinkError::Invalid)`.
fn extract_next_link(links: Option<JsonApiLinks>) -> Result<Option<String>, NextLinkError> {
    let Some(next) = links.and_then(|entry| entry.next) else {
        return Ok(None);
    };
    match next {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Err(NextLinkError::Empty)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        serde_json::Value::Object(map) => match map.get("href") {
            Some(serde_json::Value::String(raw)) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    Err(NextLinkError::Empty)
                } else {
                    Ok(Some(trimmed.to_owned()))
                }
            }
            _ => Err(NextLinkError::Invalid),
        },
        _ => Err(NextLinkError::Invalid),
    }
}

/// Deserializes an optional RFC 3339 timestamp, treating absent, `null`, and blank strings as
/// `None` and rejecting invalid strings or unexpected JSON types cleanly.
fn deserialize_optional_timestamp<'de, D>(
    deserializer: D,
) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| Some(dt.with_timezone(&Utc)))
        .map_err(de::Error::custom)
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn is_safe_path_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value.bytes().all(|byte| {
            byte.is_ascii_graphic() && !matches!(byte, b'/' | b'\\' | b'?' | b'#' | b'%')
        })
}

fn score_to_tenths(score: Option<f64>) -> Option<i16> {
    let value = score?;
    if !value.is_finite() || !(0.0..=10.0).contains(&value) {
        return None;
    }
    let tenths = (value * 10.0).round() as i16;
    (0..=100).contains(&tenths).then_some(tenths)
}

#[derive(Deserialize)]
struct RawOrg {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    attributes: Option<RawOrgAttributes>,
}

#[derive(Deserialize)]
struct RawOrgAttributes {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    is_personal: Option<bool>,
}

impl RawOrg {
    fn into_org(self) -> Result<SnykOrg, SourceError> {
        let id = trimmed(self.id)
            .filter(|value| is_safe_path_segment(value))
            .ok_or(SourceError::InvalidResponse)?;
        let attributes = self.attributes.ok_or(SourceError::InvalidResponse)?;
        let name = trimmed(attributes.name).ok_or(SourceError::InvalidResponse)?;
        Ok(SnykOrg {
            id,
            name,
            slug: trimmed(attributes.slug),
            group_id: trimmed(attributes.group_id),
            is_personal: attributes.is_personal.unwrap_or(false),
        })
    }
}

#[derive(Deserialize)]
struct RawTarget {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    attributes: Option<RawTargetAttributes>,
    #[serde(default)]
    relationships: Option<RawTargetRelationships>,
}

#[derive(Deserialize)]
struct RawTargetAttributes {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    is_private: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    created_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawTargetRelationships {
    #[serde(default)]
    integration: Option<RawTargetIntegrationRel>,
}

#[derive(Deserialize)]
struct RawTargetIntegrationRel {
    #[serde(default)]
    data: Option<RawTargetIntegrationData>,
}

#[derive(Deserialize)]
struct RawTargetIntegrationData {
    #[serde(default)]
    attributes: Option<RawTargetIntegrationAttributes>,
}

#[derive(Deserialize)]
struct RawTargetIntegrationAttributes {
    #[serde(default)]
    integration_type: Option<String>,
}

impl RawTarget {
    fn into_target(self, org_id: &str) -> Result<SnykTarget, SourceError> {
        let id = trimmed(self.id).ok_or(SourceError::InvalidResponse)?;
        let attributes = self.attributes.ok_or(SourceError::InvalidResponse)?;
        let display_name = trimmed(attributes.display_name).ok_or(SourceError::InvalidResponse)?;
        let integration_type = self
            .relationships
            .and_then(|rel| rel.integration)
            .and_then(|integration| integration.data)
            .and_then(|data| data.attributes)
            .and_then(|attr| trimmed(attr.integration_type));
        Ok(SnykTarget {
            id,
            org_id: org_id.to_owned(),
            display_name,
            url: trimmed(attributes.url),
            is_private: attributes.is_private.unwrap_or(false),
            integration_type,
            created_at: attributes.created_at,
        })
    }
}

#[derive(Deserialize)]
struct RawProject {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    attributes: Option<RawProjectAttributes>,
    #[serde(default)]
    relationships: Option<RawProjectRelationships>,
    #[serde(default)]
    meta: Option<RawProjectMeta>,
}

#[derive(Deserialize)]
struct RawProjectAttributes {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, rename = "type")]
    project_type: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    target_file: Option<String>,
    #[serde(default)]
    target_reference: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    created: Option<DateTime<Utc>>,
    #[serde(default)]
    settings: Option<RawProjectSettings>,
}

#[derive(Deserialize)]
struct RawProjectSettings {
    #[serde(default)]
    recurring_tests: Option<RawRecurringTests>,
}

#[derive(Deserialize)]
struct RawRecurringTests {
    #[serde(default)]
    frequency: Option<String>,
}

#[derive(Deserialize)]
struct RawProjectRelationships {
    #[serde(default)]
    target: Option<RawRelObject>,
}

#[derive(Deserialize)]
struct RawRelObject {
    #[serde(default)]
    data: Option<RawRelData>,
}

#[derive(Deserialize)]
struct RawRelData {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "type")]
    item_type: Option<String>,
}

#[derive(Deserialize)]
struct RawProjectMeta {
    #[serde(default)]
    latest_issue_counts: Option<RawUpdatedAtMeta>,
    #[serde(default)]
    latest_dependency_total: Option<RawUpdatedAtMeta>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    cli_monitored_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawUpdatedAtMeta {
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    updated_at: Option<DateTime<Utc>>,
}

impl RawProject {
    fn into_project(self, org_id: &str) -> Result<SnykProject, SourceError> {
        let id = trimmed(self.id).ok_or(SourceError::InvalidResponse)?;
        let attributes = self.attributes.ok_or(SourceError::InvalidResponse)?;
        let name = trimmed(attributes.name).ok_or(SourceError::InvalidResponse)?;
        let status = trimmed(attributes.status)
            .map(|value| value.to_ascii_lowercase())
            .ok_or(SourceError::InvalidResponse)?;
        let target_id = self
            .relationships
            .and_then(|rel| rel.target)
            .and_then(|target| target.data)
            .and_then(|data| trimmed(data.id));
        let recurring_test_frequency = attributes
            .settings
            .and_then(|settings| settings.recurring_tests)
            .and_then(|tests| trimmed(tests.frequency))
            .map(|value| value.to_ascii_lowercase());
        let (issue_counts_updated_at, dependency_total_updated_at, cli_monitored_at) =
            match self.meta {
                Some(meta) => (
                    meta.latest_issue_counts.and_then(|entry| entry.updated_at),
                    meta.latest_dependency_total
                        .and_then(|entry| entry.updated_at),
                    meta.cli_monitored_at,
                ),
                None => (None, None, None),
            };
        let last_scanned_at = [
            issue_counts_updated_at,
            dependency_total_updated_at,
            cli_monitored_at,
        ]
        .into_iter()
        .flatten()
        .max();
        Ok(SnykProject {
            id,
            org_id: org_id.to_owned(),
            target_id,
            name,
            status,
            project_type: trimmed(attributes.project_type),
            origin: trimmed(attributes.origin),
            target_file: trimmed(attributes.target_file),
            target_reference: trimmed(attributes.target_reference),
            recurring_test_frequency,
            created_at: attributes.created,
            last_scanned_at,
            issue_counts_updated_at,
            dependency_total_updated_at,
            cli_monitored_at,
        })
    }
}

#[derive(Deserialize)]
struct RawIssue {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    attributes: Option<RawIssueAttributes>,
    #[serde(default)]
    relationships: Option<RawIssueRelationships>,
}

#[derive(Deserialize)]
struct RawIssueAttributes {
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, rename = "type")]
    issue_type: Option<String>,
    #[serde(default)]
    effective_severity_level: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    ignored: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    created_at: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    project_status: Option<String>,
    #[serde(default)]
    problems: Option<Vec<RawProblem>>,
    #[serde(default)]
    severities: Option<Vec<RawSeverity>>,
    #[serde(default)]
    coordinates: Option<Vec<RawCoordinate>>,
}

#[derive(Deserialize)]
struct RawProblem {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default, rename = "type")]
    problem_type: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
struct RawSeverity {
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    score: Option<f64>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    vector: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
struct RawCoordinate {
    #[serde(default)]
    is_fixable_snyk: Option<bool>,
    #[serde(default)]
    is_fixable_upstream: Option<bool>,
    #[serde(default)]
    is_upgradeable: Option<bool>,
    #[serde(default)]
    is_patchable: Option<bool>,
    #[serde(default)]
    is_pinnable: Option<bool>,
}

#[derive(Deserialize)]
struct RawIssueRelationships {
    #[serde(default)]
    scan_item: Option<RawRelObject>,
    #[serde(default)]
    ignore: Option<RawRelObject>,
}

impl RawIssue {
    /// Converts a raw JSON:API issue into a [`SnykIssue`]. Defensively drops non-open or
    /// non-project (`environment`) items (`Ok(None)`) while rejecting malformed required fields
    /// with `Err(SourceError::InvalidResponse)`.
    fn into_open_project_issue(self, org_id: &str) -> Result<Option<SnykIssue>, SourceError> {
        let id = trimmed(self.id).ok_or(SourceError::InvalidResponse)?;
        let attributes = self.attributes.ok_or(SourceError::InvalidResponse)?;
        let title = trimmed(attributes.title).ok_or(SourceError::InvalidResponse)?;
        let effective_severity_level = trimmed(attributes.effective_severity_level)
            .map(|value| value.to_ascii_lowercase())
            .ok_or(SourceError::InvalidResponse)?;
        let status = trimmed(attributes.status)
            .map(|value| value.to_ascii_lowercase())
            .ok_or(SourceError::InvalidResponse)?;
        let created_at = attributes.created_at.ok_or(SourceError::InvalidResponse)?;

        let relationships = self.relationships.ok_or(SourceError::InvalidResponse)?;
        let scan_item = relationships
            .scan_item
            .and_then(|rel| rel.data)
            .ok_or(SourceError::InvalidResponse)?;
        let scan_item_id = trimmed(scan_item.id).ok_or(SourceError::InvalidResponse)?;
        let scan_item_type = trimmed(scan_item.item_type)
            .map(|value| value.to_ascii_lowercase())
            .ok_or(SourceError::InvalidResponse)?;

        if status != "open" || scan_item_type != "project" {
            return Ok(None);
        }

        let ignore_id = relationships
            .ignore
            .and_then(|rel| rel.data)
            .and_then(|data| trimmed(data.id));
        let key = trimmed(attributes.key).unwrap_or_else(|| id.clone());
        let problems = attributes
            .problems
            .unwrap_or_default()
            .into_iter()
            .filter_map(|problem| {
                let problem_id = trimmed(problem.id)?;
                Some(SnykProblem {
                    id: problem_id,
                    source: trimmed(problem.source),
                    problem_type: trimmed(problem.problem_type),
                    url: trimmed(problem.url),
                })
            })
            .collect();
        let severities = attributes
            .severities
            .unwrap_or_default()
            .into_iter()
            .map(|severity| SnykSeverity {
                level: trimmed(severity.level).map(|value| value.to_ascii_lowercase()),
                score_tenths: score_to_tenths(severity.score),
                source: trimmed(severity.source),
                vector: trimmed(severity.vector),
                version: trimmed(severity.version),
            })
            .collect();
        let fix_available = attributes
            .coordinates
            .unwrap_or_default()
            .iter()
            .any(|coord| {
                coord.is_fixable_snyk == Some(true)
                    || coord.is_fixable_upstream == Some(true)
                    || coord.is_upgradeable == Some(true)
                    || coord.is_patchable == Some(true)
                    || coord.is_pinnable == Some(true)
            });
        Ok(Some(SnykIssue {
            id,
            org_id: org_id.to_owned(),
            key,
            title,
            description: trimmed(attributes.description),
            issue_type: trimmed(attributes.issue_type).map(|value| value.to_ascii_lowercase()),
            effective_severity_level,
            status,
            ignored: attributes.ignored.unwrap_or(false),
            ignore_id,
            created_at,
            updated_at: attributes.updated_at,
            project_status: trimmed(attributes.project_status)
                .map(|value| value.to_ascii_lowercase()),
            scan_item_id,
            scan_item_type,
            problems,
            severities,
            fix_available,
        }))
    }
}

/// Parses a `Retry-After` header: delay-seconds or an RFC 9110 HTTP-date.
pub(crate) fn retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = http_date(value, now)?;
    Some((at - now).to_std().unwrap_or(Duration::ZERO))
}

/// Parses a `Ratelimit-Reset` integer header, distinguishing Unix epoch seconds
/// (`value >= 1_000_000_000`) from relative delta seconds (`value < 1_000_000_000`).
pub(crate) fn ratelimit_reset(value: &str, now_unix: i64) -> Option<Duration> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let parsed = trimmed.parse::<u64>().ok()?;
    let now_unix_u64 = u64::try_from(now_unix).unwrap_or(0);
    let seconds = if parsed >= UNIX_EPOCH_THRESHOLD {
        parsed.saturating_sub(now_unix_u64)
    } else {
        parsed
    };
    Some(Duration::from_secs(seconds))
}

fn http_date(value: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if let Ok(at) = NaiveDateTime::parse_from_str(value, "%a, %d %b %Y %H:%M:%S GMT") {
        return Some(at.and_utc());
    }
    if let Ok(at) = NaiveDateTime::parse_from_str(value, "%a %b %e %H:%M:%S %Y") {
        return Some(at.and_utc());
    }
    let at = NaiveDateTime::parse_from_str(value, "%A, %d-%b-%y %H:%M:%S GMT").ok()?;
    let mut year = now.year() - now.year().rem_euclid(100) + at.year().rem_euclid(100);
    if year > now.year() + 50 {
        year -= 100;
    }
    at.with_year(year).map(|at| at.and_utc())
}

async fn read_bounded_body(
    mut response: Response,
    deadline: Instant,
    max_bytes: usize,
    rate_limited: bool,
) -> Result<Vec<u8>, FetchError> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(FetchError::InvalidResponse);
    }
    let mut bytes = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, response.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                if bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|total| total > max_bytes)
                {
                    return Err(FetchError::InvalidResponse);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(Ok(None)) => return Ok(bytes),
            Ok(Err(_)) => {
                return Err(if rate_limited {
                    FetchError::RateLimited
                } else {
                    FetchError::Unavailable
                });
            }
            Err(_) if rate_limited => return Err(FetchError::RateLimited),
            Err(_) => return Err(FetchError::Unavailable),
        }
    }
}

fn canonical_page_key(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    pairs.sort();
    let mut canonical = url.clone();
    canonical.set_fragment(None);
    {
        let mut query = canonical.query_pairs_mut();
        query.clear();
        for (key, value) in pairs {
            query.append_pair(&key, &value);
        }
    }
    canonical.into()
}

fn has_unsafe_path_component(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

#[cfg(any(test, feature = "test-support"))]
fn is_loopback_test_origin(url: &Url) -> bool {
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Read-only Snyk REST API (`2024-10-15`) client bound to a single validated origin.
pub struct SnykClient {
    client: Client,
    base_url: Url,
    page_limit: usize,
    backoff_unit: Duration,
    max_response_body_bytes: usize,
}

impl fmt::Debug for SnykClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SnykClient")
            .field("base_url", &self.base_url.as_str())
            .finish_non_exhaustive()
    }
}

impl SnykClient {
    /// Creates a production client strictly validated against the four official Snyk regional
    /// HTTPS `/rest` origins.
    pub fn new(base_url: Url) -> Result<Self, SourceError> {
        if !is_official_origin(&base_url) {
            return Err(SourceError::InvalidResponse);
        }
        Self::build(base_url, true)
    }

    /// Creates a client targeting a local loopback synthetic origin (`http://127.0.0.1:<port>/rest`)
    /// for unit and API tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test(base_url: Url) -> Result<Self, SourceError> {
        if !is_official_origin(&base_url) && !is_loopback_test_origin(&base_url) {
            return Err(SourceError::InvalidResponse);
        }
        let https_only = base_url.scheme() == "https";
        Self::build(base_url, https_only)
    }

    fn build(mut base_url: Url, https_only: bool) -> Result<Self, SourceError> {
        let normalized_path = base_url.path().trim_end_matches('/').to_owned();
        base_url.set_path(&normalized_path);
        base_url.set_query(None);
        base_url.set_fragment(None);
        let client = Client::builder()
            .https_only(https_only)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            base_url,
            page_limit: MAX_PAGE_LIMIT,
            backoff_unit: BACKOFF_UNIT,
            max_response_body_bytes: MAX_RESPONSE_BODY_BYTES,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_page_limit(mut self, page_limit: usize) -> Self {
        assert!(page_limit > 0 && page_limit <= MAX_PAGE_LIMIT);
        self.page_limit = page_limit;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_max_response_body_bytes(mut self, max_bytes: usize) -> Self {
        assert!(max_bytes > 0);
        self.max_response_body_bytes = max_bytes;
        self
    }

    fn base_prefix(&self) -> &str {
        self.base_url.path().trim_end_matches('/')
    }

    fn endpoint_url(
        &self,
        segments: &[&str],
        extra_query: &[(&str, &str)],
    ) -> Result<Url, SourceError> {
        let mut url = self.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::Unavailable)?;
            path.pop_if_empty();
            for segment in segments {
                if !is_safe_path_segment(segment) {
                    return Err(SourceError::InvalidResponse);
                }
                path.push(segment);
            }
        }
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("version", API_VERSION);
            for (key, value) in extra_query {
                query.append_pair(key, value);
            }
        }
        Ok(url)
    }

    /// Resolves a JSON:API `links.next` URL against the configured origin, enforcing strict
    /// same-origin, exact endpoint path identity (rejecting traversal and percent-encoded path
    /// separators), and `version=2024-10-15` integrity (rejecting downgraded, blank, or duplicated
    /// `version` parameters, and attaching `version=2024-10-15` once when omitted).
    pub(crate) fn resolve_next_link(
        &self,
        current_page_url: &Url,
        raw_next: &str,
    ) -> Result<Url, SourceError> {
        let raw = raw_next.trim();
        if raw.is_empty()
            || raw.starts_with("//")
            || raw
                .bytes()
                .any(|byte| byte < 0x20 || byte == 0x7f || byte == b'\\')
        {
            return Err(SourceError::InvalidResponse);
        }

        let raw_path_part = raw.split(['?', '#']).next().unwrap_or("");
        if has_unsafe_path_component(raw_path_part) {
            return Err(SourceError::InvalidResponse);
        }

        let base_prefix = self.base_prefix();
        let mut origin_root = self.base_url.clone();
        origin_root.set_path("/");
        origin_root.set_query(None);
        origin_root.set_fragment(None);

        let mut resolved = if let Ok(absolute) = Url::parse(raw) {
            absolute
        } else if raw.starts_with('/') {
            let prefix_with_slash = format!("{base_prefix}/");
            let prefix_with_query = format!("{base_prefix}?");
            let candidate = if base_prefix.is_empty()
                || raw == base_prefix
                || raw.starts_with(&prefix_with_slash)
                || raw.starts_with(&prefix_with_query)
            {
                raw.to_owned()
            } else {
                format!("{base_prefix}{raw}")
            };
            origin_root
                .join(&candidate)
                .map_err(|_| SourceError::InvalidResponse)?
        } else if raw.starts_with('?') {
            current_page_url
                .join(raw)
                .map_err(|_| SourceError::InvalidResponse)?
        } else {
            let mut base_dir = self.base_url.clone();
            let dir_path = if base_prefix.is_empty() {
                "/".to_owned()
            } else {
                format!("{base_prefix}/")
            };
            base_dir.set_path(&dir_path);
            base_dir.set_query(None);
            base_dir.set_fragment(None);
            base_dir
                .join(raw)
                .map_err(|_| SourceError::InvalidResponse)?
        };

        if resolved.scheme() != self.base_url.scheme()
            || resolved.host() != self.base_url.host()
            || resolved.port_or_known_default() != self.base_url.port_or_known_default()
            || !resolved.username().is_empty()
            || resolved.password().is_some()
        {
            return Err(SourceError::InvalidResponse);
        }

        if !base_prefix.is_empty() {
            let required_prefix = format!("{base_prefix}/");
            if !resolved.path().starts_with(&required_prefix) {
                return Err(SourceError::InvalidResponse);
            }
        }

        if has_unsafe_path_component(resolved.path())
            || resolved.path() != current_page_url.path()
        {
            return Err(SourceError::InvalidResponse);
        }

        resolved.set_fragment(None);
        let mut version_count = 0usize;
        for (key, value) in resolved.query_pairs() {
            if key.eq_ignore_ascii_case("version") {
                if key != "version" || value != API_VERSION {
                    return Err(SourceError::InvalidResponse);
                }
                version_count += 1;
                if version_count > 1 {
                    return Err(SourceError::InvalidResponse);
                }
            }
        }
        if version_count == 0 {
            let kept_pairs: Vec<(String, String)> = resolved
                .query_pairs()
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect();
            let mut query = resolved.query_pairs_mut();
            query.clear();
            query.append_pair("version", API_VERSION);
            for (key, value) in kept_pairs {
                query.append_pair(&key, &value);
            }
        }
        Ok(resolved)
    }

    fn wait_for_rate_limit(&self, headers: &header::HeaderMap, retries: u32) -> Duration {
        let now = Utc::now();
        headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| retry_after(value, now))
            .or_else(|| {
                headers
                    .get("ratelimit-reset")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| ratelimit_reset(value, now.timestamp()))
            })
            .filter(|wait| !wait.is_zero())
            .unwrap_or_else(|| self.backoff_unit.saturating_mul(2u32.pow(retries)))
    }

    async fn fetch_get(
        &self,
        url: Url,
        token: &ApiToken,
        deadline: Instant,
    ) -> Result<Vec<u8>, FetchError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            if Instant::now() >= deadline {
                return Err(if rate_limited {
                    FetchError::RateLimited
                } else {
                    FetchError::Unavailable
                });
            }
            let auth_header = token
                .header_value()
                .map_err(|_| FetchError::Authentication)?;
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, ACCEPT_JSON_API)
                .header(header::AUTHORIZATION, auth_header);
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(err)) => {
                    let transient = err.is_timeout() || err.is_connect();
                    if transient && retries <= BACKOFF_DOUBLINGS {
                        let wait = self.backoff_unit.saturating_mul(2u32.pow(retries));
                        if wait < deadline.saturating_duration_since(Instant::now()) {
                            tokio::time::sleep(wait).await;
                            retries += 1;
                            continue;
                        }
                    }
                    return Err(if rate_limited {
                        FetchError::RateLimited
                    } else {
                        FetchError::Unavailable
                    });
                }
                Err(_) if rate_limited => return Err(FetchError::RateLimited),
                Err(_) => return Err(FetchError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    return read_bounded_body(
                        response,
                        deadline,
                        self.max_response_body_bytes,
                        rate_limited,
                    )
                    .await;
                }
                StatusCode::UNAUTHORIZED => return Err(FetchError::Authentication),
                StatusCode::FORBIDDEN => return Err(FetchError::PermissionDenied),
                StatusCode::NOT_FOUND => return Err(FetchError::NotFound),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(FetchError::RateLimited);
                    }
                    let wait = self.wait_for_rate_limit(response.headers(), retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(FetchError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                status if status.is_server_error() => {
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(if rate_limited {
                            FetchError::RateLimited
                        } else {
                            FetchError::Unavailable
                        });
                    }
                    let wait = self.backoff_unit.saturating_mul(2u32.pow(retries));
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(if rate_limited {
                            FetchError::RateLimited
                        } else {
                            FetchError::Unavailable
                        });
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(FetchError::Unavailable),
            }
        }
    }

    async fn list_json_api<Raw, Item>(
        &self,
        first_url: Url,
        token: &ApiToken,
        deadline: Instant,
        convert: impl Fn(Raw) -> Result<Option<Item>, SourceError>,
        item_id: impl Fn(&Item) -> &str,
    ) -> Listing<Item>
    where
        Raw: for<'de> Deserialize<'de>,
    {
        let mut url = first_url;
        let mut items = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut visited_pages = BTreeSet::new();
        let mut pages_fetched = 0usize;

        loop {
            let page_key = canonical_page_key(&url);
            if !visited_pages.insert(page_key) {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }

            let bytes = match self.fetch_get(url.clone(), token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    let classified = match error {
                        FetchError::Authentication => SourceError::Authentication,
                        FetchError::PermissionDenied => SourceError::PermissionDenied,
                        FetchError::RateLimited => SourceError::RateLimited,
                        FetchError::InvalidResponse => SourceError::InvalidResponse,
                        FetchError::NotFound | FetchError::Unavailable => {
                            if pages_fetched == 0 {
                                SourceError::Unavailable
                            } else {
                                SourceError::PaginationGap
                            }
                        }
                    };
                    return Listing {
                        items,
                        error: Some(classified),
                    };
                }
            };

            let page: JsonApiList<Raw> = match serde_json::from_slice(&bytes) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(if pages_fetched == 0 {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };

            for raw in page.data {
                match convert(raw) {
                    Ok(Some(item)) => {
                        if seen_ids.insert(item_id(&item).to_owned()) {
                            items.push(item);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        return Listing {
                            items,
                            error: Some(if pages_fetched == 0 {
                                error
                            } else {
                                SourceError::PaginationGap
                            }),
                        };
                    }
                }
            }
            pages_fetched += 1;

            match extract_next_link(page.links) {
                Ok(None) => {
                    return Listing { items, error: None };
                }
                Err(NextLinkError::Empty) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                Err(NextLinkError::Invalid) => {
                    return Listing {
                        items,
                        error: Some(SourceError::InvalidResponse),
                    };
                }
                Ok(Some(raw_next)) => match self.resolve_next_link(&url, &raw_next) {
                    Ok(next_url) => {
                        url = next_url;
                    }
                    Err(error) => {
                        return Listing {
                            items,
                            error: Some(error),
                        };
                    }
                },
            }
        }
    }

    /// Reads one pinned organization via `GET /orgs/{org_id}?version=2024-10-15`.
    pub async fn get_org(
        &self,
        org_id: &str,
        token: &ApiToken,
        deadline: Instant,
    ) -> Result<SnykOrg, SourceError> {
        let url = self.endpoint_url(&["orgs", org_id], &[])?;
        let bytes = self
            .fetch_get(url, token, deadline)
            .await
            .map_err(|error| match error {
                FetchError::Authentication => SourceError::Authentication,
                FetchError::PermissionDenied => SourceError::PermissionDenied,
                FetchError::NotFound => SourceError::OrgNotFound,
                FetchError::RateLimited => SourceError::RateLimited,
                FetchError::Unavailable => SourceError::Unavailable,
                FetchError::InvalidResponse => SourceError::InvalidResponse,
            })?;
        let response: JsonApiSingle<RawOrg> =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        response.data.into_org()
    }

    /// Reads all accessible organizations via `GET /orgs?version=2024-10-15&limit=100`.
    pub async fn list_orgs(&self, token: &ApiToken, deadline: Instant) -> Listing<SnykOrg> {
        let limit_text = self.page_limit.to_string();
        let url = match self.endpoint_url(&["orgs"], &[("limit", &limit_text)]) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        self.list_json_api(
            url,
            token,
            deadline,
            |raw: RawOrg| raw.into_org().map(Some),
            |org| org.id.as_str(),
        )
        .await
    }

    /// Reads all targets (including empty targets with zero projects) for one organization via
    /// `GET /orgs/{org_id}/targets?version=2024-10-15&limit=100&exclude_empty=false`.
    pub async fn list_targets(
        &self,
        org_id: &str,
        token: &ApiToken,
        deadline: Instant,
    ) -> Listing<SnykTarget> {
        let limit_text = self.page_limit.to_string();
        let url = match self.endpoint_url(
            &["orgs", org_id, "targets"],
            &[("limit", &limit_text), ("exclude_empty", "false")],
        ) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        self.list_json_api(
            url,
            token,
            deadline,
            |raw: RawTarget| raw.into_target(org_id).map(Some),
            |target| target.id.as_str(),
        )
        .await
    }

    /// Reads all projects (with latest issue counts and dependency totals timestamps) for one
    /// organization via
    /// `GET /orgs/{org_id}/projects?version=2024-10-15&limit=100&meta.latest_issue_counts=true&meta.latest_dependency_total=true`.
    pub async fn list_projects(
        &self,
        org_id: &str,
        token: &ApiToken,
        deadline: Instant,
    ) -> Listing<SnykProject> {
        let limit_text = self.page_limit.to_string();
        let url = match self.endpoint_url(
            &["orgs", org_id, "projects"],
            &[
                ("limit", &limit_text),
                ("meta.latest_issue_counts", "true"),
                ("meta.latest_dependency_total", "true"),
            ],
        ) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        self.list_json_api(
            url,
            token,
            deadline,
            |raw: RawProject| raw.into_project(org_id).map(Some),
            |project| project.id.as_str(),
        )
        .await
    }

    /// Reads all open project issues (both unignored and ignored — omitting the `ignored` filter)
    /// for one organization via
    /// `GET /orgs/{org_id}/issues?version=2024-10-15&limit=100&status=open&scan_item.type=project`.
    pub async fn list_issues(
        &self,
        org_id: &str,
        token: &ApiToken,
        deadline: Instant,
    ) -> Listing<SnykIssue> {
        let limit_text = self.page_limit.to_string();
        let url = match self.endpoint_url(
            &["orgs", org_id, "issues"],
            &[
                ("limit", &limit_text),
                ("status", "open"),
                ("scan_item.type", "project"),
            ],
        ) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        self.list_json_api(
            url,
            token,
            deadline,
            |raw: RawIssue| raw.into_open_project_issue(org_id),
            |issue| issue.id.as_str(),
        )
        .await
    }
}
