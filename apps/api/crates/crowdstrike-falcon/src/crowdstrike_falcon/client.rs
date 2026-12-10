//! Read-only calls to the CrowdStrike Falcon API: OAuth2 client-credentials token issuance and
//! paginated reads across Hosts, Alerts v2, Discover, Network Scan, Sensor Update Policies, and
//! Spotlight Vulnerabilities. Client secrets and bearer access tokens stay in memory only: they
//! are never stored, returned or logged.

use std::{
    collections::{BTreeSet, HashSet},
    fmt,
    time::Duration,
};

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, Serialize, de};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    Alert, DiscoverHost, Host, HostSensorUpdatePolicy, NetworkScan, NetworkScanRun,
    SensorUpdatePolicy, SourceError, SpotlightAccumulator, SpotlightSummary,
};

/// Official CrowdStrike Falcon cloud API origins and their region labels.
pub const CLOUD_ORIGINS: [(&str, &str); 4] = [
    ("https://api.crowdstrike.com", "us-1"),
    ("https://api.us-2.crowdstrike.com", "us-2"),
    ("https://api.eu-1.crowdstrike.com", "eu-1"),
    ("https://api.laggar.gcw.crowdstrike.com", "us-gov-1"),
];

/// OAuth2 client-credentials token endpoint path.
const TOKEN_PATH: &str = "/oauth2/token";
/// Combined hosts endpoint path (`Hosts: READ`).
const HOSTS_PATH: &str = "/devices/combined/devices/v1";
/// Alerts v2 query endpoint path (`Alerts: READ`).
const ALERTS_QUERY_PATH: &str = "/alerts/queries/alerts/v2";
/// Alerts v2 entity hydration endpoint path (`Alerts: READ`).
const ALERTS_ENTITIES_PATH: &str = "/alerts/entities/alerts/v2";
/// FQL filter requesting non-closed Falcon alerts (`Alerts: READ`).
pub(crate) const ALERTS_QUERY_FILTER: &str = "status:!'closed'";
/// Falcon Discover combined hosts endpoint path (`Assets: READ`).
const DISCOVER_HOSTS_PATH: &str = "/discover/combined/hosts/v1";
/// Required FQL filter covering all documented Discover host entity types (`Assets: READ`).
pub(crate) const DISCOVER_HOSTS_FILTER: &str = "entity_type:['managed','unmanaged','unsupported']";
/// Falcon Network Scan scan-ID query endpoint path (`Network scanning: READ`).
const NETSCAN_SCANS_QUERY_PATH: &str = "/netscan/queries/scans/v1";
/// Falcon Network Scan scan-entity endpoint path (`Network scanning: READ`).
const NETSCAN_SCANS_ENTITIES_PATH: &str = "/netscan/entities/scans/v1";
/// Falcon Network Scan scan-run-ID query endpoint path (`Network scanning: READ`).
const NETSCAN_RUNS_QUERY_PATH: &str = "/netscan/queries/scan-runs/v1";
/// Falcon Network Scan scan-run-entity endpoint path (`Network scanning: READ`).
const NETSCAN_RUNS_ENTITIES_PATH: &str = "/netscan/entities/scan-runs/v1";
/// Sensor update policies combined v2 endpoint path (`Sensor update policies: READ`).
const SENSOR_UPDATE_POLICIES_PATH: &str = "/policy/combined/sensor-update/v2";
/// Falcon Spotlight combined vulnerabilities endpoint path (`Vulnerabilities: READ`).
const SPOTLIGHT_VULNS_PATH: &str = "/spotlight/combined/vulnerabilities/v1";
/// FQL filter covering active open and reopened Spotlight vulnerabilities
/// (`Vulnerabilities: READ`).
pub(crate) const SPOTLIGHT_OPEN_FILTER: &str = "status:['open','reopen']";
/// FQL filter for the single-page newest-first closed Spotlight evaluation probe.
pub(crate) const SPOTLIGHT_CLOSED_FILTER: &str = "status:'closed'";
/// Sort order for Spotlight combined vulnerability queries (dot notation per Falcon SDKs).
pub(crate) const SPOTLIGHT_SORT: &str = "updated_timestamp.desc";

/// Maximum page size documented by CrowdStrike's Hosts collection (`limit` 1..=10000).
pub(crate) const PAGE_LIMIT: usize = 10_000;
/// Maximum page size documented by CrowdStrike's Alerts v2 query collection (`limit` 1..=10000).
pub(crate) const ALERTS_QUERY_PAGE_LIMIT: usize = 10_000;
/// Maximum `offset + limit` window enforced by CrowdStrike's Alerts v2 query endpoint (`10,000`).
pub(crate) const ALERTS_QUERY_MAX_WINDOW: usize = 10_000;
/// Entity hydration batch size for `POST /alerts/entities/alerts/v2`, aligned to the documented
/// default query page size (`limit=100`) because CrowdStrike's public Alerts v2 reference does not
/// publish an explicit `maxItems` for `composite_ids`.
pub(crate) const ALERTS_ENTITY_BATCH_SIZE: usize = 100;
/// Maximum page size documented by CrowdStrike's Discover combined hosts collection (`1..=1000`).
pub(crate) const DISCOVER_PAGE_LIMIT: usize = 1_000;
/// Maximum page and entity batch size documented by CrowdStrike's Network Scan collection
/// (`1..=100`).
pub(crate) const NETSCAN_PAGE_LIMIT: usize = 100;
/// Maximum page size documented by CrowdStrike's Sensor Update Policy v2 collection (`1..=5000`).
pub(crate) const SENSOR_UPDATE_POLICIES_PAGE_LIMIT: usize = 5_000;
/// Maximum page size documented by CrowdStrike's Spotlight combined vulnerabilities collection
/// (`1..=5000`).
pub(crate) const SPOTLIGHT_PAGE_LIMIT: usize = 5_000;
/// Bounded single-page limit for the newest-first closed Spotlight probe (`100`).
pub(crate) const SPOTLIGHT_CLOSED_PROBE_LIMIT: usize = 100;

/// Documented lifetime of a Falcon OAuth2 bearer token, in minutes (CrowdStrike reference).
pub const TOKEN_LIFETIME_MINUTES: u32 = 30;

/// Returns the CrowdStrike cloud label if `origin` matches one of the four official cloud base
/// URLs.
pub fn cloud_label(origin: &Url) -> Option<&'static str> {
    let serialized = origin.origin().ascii_serialization();
    CLOUD_ORIGINS
        .iter()
        .find(|(allowed, _)| *allowed == serialized)
        .map(|(_, label)| *label)
}

/// Canonical base URL without trailing slash (for example `https://api.crowdstrike.com`).
pub fn canonical_base_url(origin: &Url) -> String {
    origin.origin().ascii_serialization()
}

/// Validates an operator-configured CrowdStrike Falcon cloud base URL: must be one of the four
/// official HTTPS origins with no path, query, fragment, userinfo or explicit port.
pub fn parse_cloud_origin(value: &str) -> Option<(Url, &'static str)> {
    let url = Url::parse(value.trim()).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let label = cloud_label(&url)?;
    Some((url, label))
}

/// The OAuth2 client secret held in memory only. Its value never prints.
pub struct ClientSecret(String);

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecret(..)")
    }
}

impl ClientSecret {
    /// Trims surrounding whitespace from the secret file contents; returns `None` if blank or
    /// containing control characters.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }
}

/// A short-lived OAuth2 bearer token (30-minute lifetime). Marked sensitive on the HTTP header and
/// redacted in `Debug`.
pub struct AccessToken(header::HeaderValue);

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl AccessToken {
    fn from_bearer(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut header = header::HeaderValue::from_str(&format!("Bearer {trimmed}")).ok()?;
        header.set_sensitive(true);
        Some(Self(header))
    }
}

/// Why obtaining an OAuth2 access token failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// CrowdStrike refused the client ID or secret (invalid, revoked or expired).
    Refused,
    /// CrowdStrike explicitly refused token issuance for a missing scope.
    ScopeDenied,
    /// The token endpoint throttled the request beyond the retry budget or run deadline.
    RateLimited,
    /// Transient OAuth error, 5xx, network failure, timeout or unreadable token response.
    Unavailable,
}

/// One resource listing as far as it was read: the collected items and any error that stopped it.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Collected Falcon Network Scan configurations and scan runs from one run.
#[derive(Debug)]
pub struct NetscanListing {
    pub scans: Vec<NetworkScan>,
    pub runs: Vec<NetworkScanRun>,
    pub error: Option<SourceError>,
}

/// Compact Spotlight summary listing returned by `Falcon::spotlight_vulnerabilities`.
#[derive(Debug)]
pub struct SpotlightListing {
    pub summary: Option<SpotlightSummary>,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct ApiErrorItem {
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct TokenErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
    #[serde(default)]
    errors: Option<Vec<ApiErrorItem>>,
}

#[derive(Deserialize)]
struct PageMeta {
    #[serde(default)]
    pagination: Option<Pagination>,
}

#[derive(Deserialize)]
struct Pagination {
    #[serde(default, deserialize_with = "deserialize_cursor")]
    next: Option<String>,
    #[serde(default, deserialize_with = "deserialize_cursor")]
    after: Option<String>,
    #[serde(default, deserialize_with = "deserialize_cursor")]
    offset: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    total: Option<usize>,
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct Envelope<T> {
    #[serde(default)]
    meta: Option<PageMeta>,
    #[serde(default)]
    resources: Option<Vec<T>>,
    #[serde(default)]
    errors: Option<Vec<ApiErrorItem>>,
}

#[derive(Deserialize)]
struct RawHostSensorUpdatePolicy {
    #[serde(default)]
    policy_id: Option<String>,
    #[serde(default)]
    applied: Option<bool>,
    #[serde(default)]
    exempt: Option<bool>,
    #[serde(default)]
    uninstall_protection: Option<String>,
}

#[derive(Deserialize)]
struct RawDevicePolicies {
    #[serde(default)]
    sensor_update: Option<RawHostSensorUpdatePolicy>,
}

#[derive(Deserialize)]
struct RawHost {
    device_id: String,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    platform_name: Option<String>,
    #[serde(default)]
    os_version: Option<String>,
    #[serde(default)]
    agent_version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    reduced_functionality_mode: Option<String>,
    #[serde(default)]
    product_type_desc: Option<String>,
    #[serde(default)]
    internet_exposure: Option<String>,
    #[serde(default, deserialize_with = "deserialize_string_vec")]
    groups: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_vec")]
    tags: Vec<String>,
    #[serde(default)]
    device_policies: Option<RawDevicePolicies>,
}

#[derive(Serialize)]
struct AlertsEntitiesRequest<'a> {
    composite_ids: &'a [String],
}

#[derive(Deserialize)]
struct RawAlertDevice {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
}

/// Strictly allowlisted alert entity wire struct. Raw process/command-line fields (`cmdline`,
/// `command_line`, etc.) are intentionally never deserialized.
#[derive(Deserialize)]
struct RawAlert {
    composite_id: String,
    #[serde(default)]
    severity: Option<u32>,
    #[serde(default)]
    severity_name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    product: Option<String>,
    #[serde(default)]
    tactic: Option<String>,
    #[serde(default)]
    technique: Option<String>,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    device: Option<RawAlertDevice>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    created_timestamp: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    updated_timestamp: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawDiscoverHost {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    entity_type: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    last_seen_timestamp: Option<DateTime<Utc>>,
    #[serde(default)]
    first_discoverer_aid: Option<String>,
    #[serde(default)]
    last_discoverer_aid: Option<String>,
}

#[derive(Deserialize)]
struct RawNetworkScanScheduling {
    #[serde(default)]
    frequency: Option<String>,
    #[serde(default)]
    end_date: Option<String>,
}

/// Strictly allowlisted Network Scan configuration wire struct (`nvaapi.Scan`, never deserializes
/// credentials).
#[derive(Deserialize)]
struct RawNetworkScan {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    frequency: Option<String>,
    #[serde(default, rename = "type")]
    scan_type: Option<String>,
    #[serde(default)]
    scheduling: Option<RawNetworkScanScheduling>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    next_run_timestamp: Option<DateTime<Utc>>,
}

/// Strictly allowlisted Network Scan run wire struct (`nvaapi.ScanRun`). Never substitutes
/// `updated_timestamp` or `created_timestamp` for `start_timestamp` or `end_timestamp`, and never
/// retains the raw `config` payload.
#[derive(Deserialize)]
struct RawNetworkScanRun {
    id: String,
    #[serde(default)]
    scan_id: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    trigger_type: Option<String>,
    #[serde(default)]
    config: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    start_timestamp: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    end_timestamp: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawSensorUpdateSettings {
    #[serde(default)]
    build: Option<String>,
    #[serde(default)]
    uninstall_protection: Option<String>,
}

/// Strictly allowlisted Sensor Update Policy wire struct (never deserializes maintenance tokens).
#[derive(Deserialize)]
struct RawSensorUpdatePolicy {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    platform_name: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    settings: Option<RawSensorUpdateSettings>,
}

#[derive(Deserialize)]
struct RawSpotlightHostInfo {
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default, alias = "platform_name")]
    platform: Option<String>,
    #[serde(default)]
    internet_exposure: Option<String>,
}

#[derive(Deserialize)]
struct RawSpotlightVulnerability {
    id: String,
    #[serde(default)]
    aid: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    created_timestamp: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_lossy_timestamp")]
    updated_timestamp: Option<DateTime<Utc>>,
    #[serde(default)]
    host_info: Option<RawSpotlightHostInfo>,
}

/// Accepts `null`, a JSON string (empty string -> `None`), or a non-negative JSON integer cursor.
fn deserialize_cursor<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct CursorVisitor;

    impl<'de> de::Visitor<'de> for CursorVisitor {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a pagination cursor string, non-negative integer, or null")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            let trimmed = value.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            self.visit_str(&value)
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
            Ok(Some(value.to_string()))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            if value < 0 {
                return Err(E::custom("pagination cursor must not be negative"));
            }
            Ok(Some(value.to_string()))
        }
    }

    deserializer.deserialize_option(CursorVisitor)
}

/// Accepts JSON `null` or an array of strings, returning an empty `Vec` on `null`.
fn deserialize_string_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Parses an optional RFC 3339 timestamp; null, empty, unparseable, or Go zero/sentinel timestamps
/// (`year <= 1`, such as `"0001-01-01T00:00:00Z"` on in-progress runs) yield `None` so one record
/// with an unset or malformed timestamp stays undecided rather than failing the whole page.
fn deserialize_lossy_timestamp<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return None;
        }
        DateTime::parse_from_rfc3339(trimmed)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
            .filter(|dt| dt.year() > 1)
    }))
}

/// Parses a `Retry-After` header value: delay-seconds or an RFC 9110 HTTP-date. A date already in
/// the past returns `Some(Duration::ZERO)`. Returns `None` if neither format matches.
pub(crate) fn retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = http_date(value, now)?;
    Some((at - now).to_std().unwrap_or(Duration::ZERO))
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

fn classify_api_errors(errors: &[ApiErrorItem]) -> SourceError {
    if errors.iter().any(|item| item.code == Some(401)) {
        SourceError::Authentication
    } else if errors.iter().any(|item| item.code == Some(403)) {
        SourceError::ScopeDenied
    } else if errors.iter().any(|item| item.code == Some(429)) {
        SourceError::RateLimited
    } else {
        SourceError::InvalidResponse
    }
}

/// Preserves `401 Authentication`, `403 ScopeDenied`, and `429 RateLimited` on subsequent pages
/// while turning transient or structural mid-pagination failures into `PaginationGap`.
fn page_error(error: SourceError, first: bool) -> SourceError {
    if first
        || matches!(
            error,
            SourceError::Authentication | SourceError::ScopeDenied | SourceError::RateLimited
        )
    {
        error
    } else {
        SourceError::PaginationGap
    }
}

fn body_mentions_scope(body: &TokenErrorBody) -> bool {
    let mentions = |text: &str| {
        let lower = text.to_ascii_lowercase();
        lower.contains("scope")
            || lower.contains("hosts: read")
            || lower.contains("alerts: read")
            || lower.contains("assets: read")
            || lower.contains("network scanning: read")
            || lower.contains("sensor update policies: read")
            || lower.contains("vulnerabilities: read")
    };
    body.error
        .as_deref()
        .is_some_and(|code| code.eq_ignore_ascii_case("invalid_scope") || mentions(code))
        || body.error_description.as_deref().is_some_and(mentions)
        || body.errors.as_ref().is_some_and(|errors| {
            errors
                .iter()
                .any(|item| item.message.as_deref().is_some_and(mentions))
        })
}

fn classify_token_bad_request(bytes: &[u8]) -> TokenFailure {
    let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes) else {
        return TokenFailure::Unavailable;
    };
    if let Some(error) = body.error.as_deref() {
        let lower = error.to_ascii_lowercase();
        if matches!(lower.as_str(), "temporarily_unavailable" | "server_error") {
            return TokenFailure::Unavailable;
        }
        if matches!(
            lower.as_str(),
            "invalid_client" | "unauthorized_client" | "access_denied"
        ) {
            return TokenFailure::Refused;
        }
        if lower == "invalid_scope" {
            return TokenFailure::ScopeDenied;
        }
    }
    if let Some(errors) = body.errors.as_ref() {
        if errors
            .iter()
            .any(|item| matches!(item.code, Some(401 | 403)))
        {
            return TokenFailure::Refused;
        }
        if errors.iter().any(|item| item.code == Some(429)) {
            return TokenFailure::RateLimited;
        }
    }
    TokenFailure::Unavailable
}

fn classify_token_forbidden(bytes: &[u8]) -> TokenFailure {
    if let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes)
        && body_mentions_scope(&body)
    {
        return TokenFailure::ScopeDenied;
    }
    TokenFailure::Refused
}

/// The CrowdStrike Falcon REST API at one cloud origin.
pub struct Falcon {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Falcon {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Falcon")
            .field("origin", &canonical_base_url(&self.origin))
            .finish_non_exhaustive()
    }
}

impl Falcon {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn wait_for_retry(&self, headers: &header::HeaderMap, retries: u32) -> Duration {
        headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| retry_after(value, Utc::now()))
            .filter(|wait| !wait.is_zero())
            .unwrap_or_else(|| self.backoff_unit * 2u32.pow(retries))
    }

    fn endpoint_url(&self, path: &str) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.set_query(None);
        url
    }

    fn hosts_url(&self, offset: Option<&str>) -> Url {
        let mut url = self.endpoint_url(HOSTS_PATH);
        {
            let mut pairs = url.query_pairs_mut();
            let limit = PAGE_LIMIT.to_string();
            pairs.append_pair("limit", &limit);
            if let Some(cursor) = offset {
                pairs.append_pair("offset", cursor);
            }
        }
        url
    }

    fn alerts_query_url(&self, offset: Option<usize>, limit: usize) -> Url {
        let mut url = self.endpoint_url(ALERTS_QUERY_PATH);
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("filter", ALERTS_QUERY_FILTER);
            let limit = limit.to_string();
            pairs.append_pair("limit", &limit);
            if let Some(offset) = offset {
                pairs.append_pair("offset", &offset.to_string());
            }
        }
        url
    }

    fn discover_hosts_url(&self, after: Option<&str>) -> Url {
        let mut url = self.endpoint_url(DISCOVER_HOSTS_PATH);
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("filter", DISCOVER_HOSTS_FILTER);
            let limit = DISCOVER_PAGE_LIMIT.to_string();
            pairs.append_pair("limit", &limit);
            if let Some(after) = after {
                pairs.append_pair("after", after);
            }
        }
        url
    }

    fn netscan_query_url(&self, path: &str, offset: Option<usize>, limit: usize) -> Url {
        let mut url = self.endpoint_url(path);
        {
            let mut pairs = url.query_pairs_mut();
            let limit = limit.to_string();
            pairs.append_pair("limit", &limit);
            if let Some(offset) = offset {
                pairs.append_pair("offset", &offset.to_string());
            }
        }
        url
    }

    fn netscan_entities_url(&self, path: &str, ids: &[String]) -> Url {
        let mut url = self.endpoint_url(path);
        {
            let mut pairs = url.query_pairs_mut();
            for id in ids {
                pairs.append_pair("ids", id);
            }
        }
        url
    }

    fn sensor_update_policies_url(&self, offset: Option<&str>) -> Url {
        let mut url = self.endpoint_url(SENSOR_UPDATE_POLICIES_PATH);
        {
            let mut pairs = url.query_pairs_mut();
            let limit = SENSOR_UPDATE_POLICIES_PAGE_LIMIT.to_string();
            pairs.append_pair("limit", &limit);
            if let Some(offset) = offset {
                pairs.append_pair("offset", offset);
            }
        }
        url
    }

    fn spotlight_url(&self, filter: &str, limit: usize, after: Option<&str>) -> Url {
        let mut url = self.endpoint_url(SPOTLIGHT_VULNS_PATH);
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("filter", filter);
            pairs.append_pair("facet", "host_info");
            pairs.append_pair("sort", SPOTLIGHT_SORT);
            let limit = limit.to_string();
            pairs.append_pair("limit", &limit);
            if let Some(after) = after {
                pairs.append_pair("after", after);
            }
        }
        url
    }

    /// Obtains a short-lived OAuth2 bearer token via `POST /oauth2/token`.
    pub async fn token(
        &self,
        client_id: &str,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<AccessToken, TokenFailure> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", client_id),
                ("client_secret", secret.0.as_str()),
            ])
            .finish();
        let url = self.endpoint_url(TOKEN_PATH);
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let request = self
                .client
                .post(url.clone())
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ACCEPT, "application/json")
                .body(body.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(TokenFailure::Unavailable),
                Err(_) if rate_limited => return Err(TokenFailure::RateLimited),
                Err(_) => return Err(TokenFailure::Unavailable),
            };
            let status = response.status();
            if status.is_success() {
                let bytes = match tokio::time::timeout_at(deadline, response.bytes()).await {
                    Ok(Ok(bytes)) => bytes,
                    _ => return Err(TokenFailure::Unavailable),
                };
                let parsed: TokenResponse =
                    serde_json::from_slice(&bytes).map_err(|_| TokenFailure::Unavailable)?;
                return AccessToken::from_bearer(&parsed.access_token)
                    .ok_or(TokenFailure::Unavailable);
            }
            match status {
                StatusCode::UNAUTHORIZED => return Err(TokenFailure::Refused),
                StatusCode::BAD_REQUEST => {
                    let bytes = tokio::time::timeout_at(deadline, response.bytes())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default();
                    return Err(classify_token_bad_request(&bytes));
                }
                StatusCode::FORBIDDEN => {
                    let bytes = tokio::time::timeout_at(deadline, response.bytes())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default();
                    return Err(classify_token_forbidden(&bytes));
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(TokenFailure::RateLimited);
                    }
                    let wait = self.wait_for_retry(response.headers(), retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(TokenFailure::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(TokenFailure::Unavailable),
            }
        }
    }

    async fn fetch_get(
        &self,
        url: Url,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.0.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    return match tokio::time::timeout_at(deadline, response.bytes()).await {
                        Ok(Ok(bytes)) => Ok(bytes.to_vec()),
                        Err(_) if rate_limited => Err(SourceError::RateLimited),
                        Ok(Err(_)) | Err(_) => Err(SourceError::Unavailable),
                    };
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::ScopeDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = self.wait_for_retry(response.headers(), retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    async fn fetch_post_json<B: Serialize>(
        &self,
        url: Url,
        body: &B,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        let payload = serde_json::to_vec(body).map_err(|_| SourceError::InvalidResponse)?;
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let request = self
                .client
                .post(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, token.0.clone())
                .body(payload.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    return match tokio::time::timeout_at(deadline, response.bytes()).await {
                        Ok(Ok(bytes)) => Ok(bytes.to_vec()),
                        Err(_) if rate_limited => Err(SourceError::RateLimited),
                        Ok(Err(_)) | Err(_) => Err(SourceError::Unavailable),
                    };
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::ScopeDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = self.wait_for_retry(response.headers(), retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    /// Lists every host in the tenant through `GET /devices/combined/devices/v1?limit=10000`,
    /// following `meta.pagination.next` (falling back to `meta.pagination.offset`) until absent.
    pub async fn hosts(&self, token: &AccessToken, deadline: Instant) -> Listing<Host> {
        let mut offset: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut seen_ids = HashSet::new();
        let mut items = Vec::new();
        let mut expected_total: Option<usize> = None;
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let url = self.hosts_url(offset.as_deref());
            let bytes = match self.fetch_get(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(page_error(error, first)),
                    };
                }
            };

            let page: Envelope<RawHost> = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
            };

            if let Some(errors) = page.errors.as_deref()
                && !errors.is_empty()
            {
                let classified = classify_api_errors(errors);
                return Listing {
                    items,
                    error: Some(page_error(classified, first)),
                };
            }

            let Some(resources) = page.resources else {
                return Listing {
                    items,
                    error: Some(page_error(SourceError::InvalidResponse, first)),
                };
            };

            let Some(pagination) = page.meta.as_ref().and_then(|meta| meta.pagination.as_ref())
            else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };

            let page_len = resources.len();
            let page_empty = resources.is_empty();
            for host in resources {
                if host.device_id.trim().is_empty() {
                    return Listing {
                        items,
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
                seen_ids.insert(host.device_id.clone());
                let sensor_update_policy = host
                    .device_policies
                    .and_then(|policies| policies.sensor_update)
                    .map(|policy| HostSensorUpdatePolicy {
                        policy_id: policy.policy_id,
                        applied: policy.applied,
                        exempt: policy.exempt,
                        uninstall_protection: policy.uninstall_protection,
                    });
                items.push(Host {
                    device_id: host.device_id,
                    serial_number: host.serial_number,
                    hostname: host.hostname,
                    platform_name: host.platform_name,
                    os_version: host.os_version,
                    agent_version: host.agent_version,
                    last_seen: host.last_seen,
                    status: host.status,
                    reduced_functionality_mode: host.reduced_functionality_mode,
                    product_type_desc: host.product_type_desc,
                    internet_exposure: host.internet_exposure,
                    groups: host.groups,
                    tags: host.tags,
                    sensor_update_policy,
                });
            }

            if let Some(total) = pagination.total {
                expected_total = Some(total);
            }
            let next_cursor = if let Some(next) = pagination.next.clone() {
                Some(next)
            } else if let Some(offset) = pagination.offset.as_deref() {
                let done = (page_empty
                    && offset == "0"
                    && expected_total.is_none_or(|total| total == 0))
                    || (page_empty && expected_total.is_some_and(|total| seen_ids.len() >= total))
                    || expected_total.is_some_and(|total| {
                        seen_ids.len() >= total
                            && ((first && offset == "0")
                                || offset.parse::<usize>().ok() == Some(total))
                    });
                (!done).then(|| offset.to_owned())
            } else {
                None
            };
            match next_cursor {
                Some(cursor) => {
                    if !seen_cursors.insert(cursor.clone()) {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    offset = Some(cursor);
                }
                None => {
                    let effective_limit = pagination
                        .limit
                        .filter(|&limit| limit > 0)
                        .map_or(PAGE_LIMIT, |limit| limit.min(PAGE_LIMIT));
                    if expected_total.is_some_and(|total| seen_ids.len() < total)
                        || (pagination.total.is_none() && page_len >= effective_limit)
                    {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    return Listing { items, error: None };
                }
            }
        }
    }

    /// Paginates an `after`-cursor combined endpoint (`Discover`, `Spotlight`) until all records
    /// have been read, invoking `on_page` on each validated page's `resources`. Terminates cleanly
    /// once `seen_ids.len() >= total` even if a trailing `after` token is present, and fails closed
    /// with `SourceError::PaginationGap` on missing pagination metadata, empty or zero-progress
    /// pages before completion, repeated cursors, or missing cursor before `total` / on a full page
    /// when `total` is omitted.
    async fn paginate_after<R>(
        &self,
        make_url: impl Fn(Option<&str>) -> Url,
        page_limit: usize,
        token: &AccessToken,
        deadline: Instant,
        mut on_page: impl FnMut(Vec<R>, bool, &mut HashSet<String>) -> Result<(), SourceError>,
    ) -> Result<(), SourceError>
    where
        R: de::DeserializeOwned,
    {
        let mut after: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut seen_ids = HashSet::new();
        let mut expected_total: Option<usize> = None;
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let url = make_url(after.as_deref());
            let bytes = self
                .fetch_get(url, token, deadline)
                .await
                .map_err(|error| page_error(error, first))?;
            let page: Envelope<R> = serde_json::from_slice(&bytes)
                .map_err(|_| page_error(SourceError::InvalidResponse, first))?;
            if let Some(errors) = page.errors.as_deref()
                && !errors.is_empty()
            {
                return Err(page_error(classify_api_errors(errors), first));
            }
            let resources = page
                .resources
                .ok_or_else(|| page_error(SourceError::InvalidResponse, first))?;
            let pagination = page
                .meta
                .as_ref()
                .and_then(|meta| meta.pagination.as_ref())
                .ok_or(SourceError::PaginationGap)?;

            let page_len = resources.len();
            let before_seen = seen_ids.len();
            on_page(resources, first, &mut seen_ids)?;

            if let Some(total) = pagination.total {
                expected_total = Some(total);
            }

            if let Some(total) = expected_total {
                if seen_ids.len() >= total {
                    return Ok(());
                }
                if page_len == 0 || seen_ids.len() == before_seen {
                    return Err(SourceError::PaginationGap);
                }
                let Some(cursor) = pagination.after.clone() else {
                    return Err(SourceError::PaginationGap);
                };
                if !seen_cursors.insert(cursor.clone()) {
                    return Err(SourceError::PaginationGap);
                }
                after = Some(cursor);
            } else {
                match pagination.after.clone() {
                    Some(cursor) => {
                        if page_len == 0
                            || seen_ids.len() == before_seen
                            || !seen_cursors.insert(cursor.clone())
                        {
                            return Err(SourceError::PaginationGap);
                        }
                        after = Some(cursor);
                    }
                    None => {
                        let effective_limit = pagination
                            .limit
                            .filter(|&limit| limit > 0)
                            .map_or(page_limit, |limit| limit.min(page_limit));
                        if page_len >= effective_limit {
                            return Err(SourceError::PaginationGap);
                        }
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Paginates an integer-`offset` ID query endpoint (`resources: Vec<String>`) until
    /// `meta.pagination.total` is reached, failing closed on missing pagination metadata,
    /// repeated/stalled offsets, empty pages before `total`, `seen < total`, or exceeding
    /// `max_window` (`offset + limit <= ceiling`) while records remain.
    async fn query_offset_ids(
        &self,
        make_url: impl Fn(Option<usize>, usize) -> Url,
        page_limit: usize,
        max_window: Option<usize>,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<String>, SourceError> {
        let mut current_offset: Option<usize> = None;
        let mut seen_offsets = BTreeSet::new();
        let mut seen_ids = HashSet::new();
        let mut ordered_ids = Vec::new();
        let mut expected_total: Option<usize> = None;
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let req_offset = current_offset.unwrap_or(0);
            let req_limit = match max_window {
                Some(ceiling) => {
                    if req_offset >= ceiling {
                        return Err(SourceError::PaginationGap);
                    }
                    page_limit.min(ceiling - req_offset)
                }
                None => page_limit,
            };
            let url = make_url(current_offset, req_limit);
            let bytes = self
                .fetch_get(url, token, deadline)
                .await
                .map_err(|error| page_error(error, first))?;
            let page: Envelope<String> = serde_json::from_slice(&bytes)
                .map_err(|_| page_error(SourceError::InvalidResponse, first))?;
            if let Some(errors) = page.errors.as_deref()
                && !errors.is_empty()
            {
                return Err(page_error(classify_api_errors(errors), first));
            }
            let resources = page
                .resources
                .ok_or_else(|| page_error(SourceError::InvalidResponse, first))?;
            let pagination = page
                .meta
                .as_ref()
                .and_then(|meta| meta.pagination.as_ref())
                .ok_or(SourceError::PaginationGap)?;

            let page_len = resources.len();
            let before_seen = seen_ids.len();
            for id in resources {
                let trimmed = id.trim();
                if trimmed.is_empty() {
                    return Err(page_error(SourceError::InvalidResponse, first));
                }
                if seen_ids.insert(trimmed.to_owned()) {
                    ordered_ids.push(trimmed.to_owned());
                }
            }
            if let Some(total) = pagination.total {
                expected_total = Some(total);
            }

            if let Some(total) = expected_total {
                if seen_ids.len() >= total {
                    return Ok(ordered_ids);
                }
                if page_len == 0 || seen_ids.len() == before_seen {
                    return Err(SourceError::PaginationGap);
                }
                let next_offset = pagination
                    .offset
                    .as_deref()
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|&next| next > req_offset)
                    .or_else(|| req_offset.checked_add(page_len))
                    .ok_or(SourceError::PaginationGap)?;
                if next_offset <= req_offset
                    || max_window.is_some_and(|ceiling| next_offset >= ceiling)
                    || !seen_offsets.insert(next_offset)
                {
                    return Err(SourceError::PaginationGap);
                }
                current_offset = Some(next_offset);
            } else {
                let effective_limit = pagination
                    .limit
                    .filter(|&limit| limit > 0)
                    .map_or(req_limit, |limit| limit.min(req_limit));
                if let Some(next_offset) = pagination
                    .offset
                    .as_deref()
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|&next| next > req_offset)
                {
                    if page_len == 0
                        || seen_ids.len() == before_seen
                        || max_window.is_some_and(|ceiling| next_offset >= ceiling)
                        || !seen_offsets.insert(next_offset)
                    {
                        return Err(SourceError::PaginationGap);
                    }
                    current_offset = Some(next_offset);
                } else if page_len >= effective_limit {
                    return Err(SourceError::PaginationGap);
                } else {
                    return Ok(ordered_ids);
                }
            }
        }
    }

    /// Queries open alerts (`GET /alerts/queries/alerts/v2?filter=status:!'closed'`) and hydrates
    /// every queried `composite_id` via `POST /alerts/entities/alerts/v2`.
    pub async fn alerts(&self, token: &AccessToken, deadline: Instant) -> Listing<Alert> {
        let ids = match self
            .query_offset_ids(
                |offset, limit| self.alerts_query_url(offset, limit),
                ALERTS_QUERY_PAGE_LIMIT,
                Some(ALERTS_QUERY_MAX_WINDOW),
                token,
                deadline,
            )
            .await
        {
            Ok(ids) => ids,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        if ids.is_empty() {
            return Listing {
                items: Vec::new(),
                error: None,
            };
        }

        let url = self.endpoint_url(ALERTS_ENTITIES_PATH);
        let mut items = Vec::with_capacity(ids.len());
        for (chunk_idx, chunk) in ids.chunks(ALERTS_ENTITY_BATCH_SIZE).enumerate() {
            let first_chunk = chunk_idx == 0;
            let body = AlertsEntitiesRequest {
                composite_ids: chunk,
            };
            let bytes = match self
                .fetch_post_json(url.clone(), &body, token, deadline)
                .await
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(page_error(error, first_chunk)),
                    };
                }
            };
            let page: Envelope<RawAlert> = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(page_error(SourceError::InvalidResponse, first_chunk)),
                    };
                }
            };
            if let Some(errors) = page.errors.as_deref()
                && !errors.is_empty()
            {
                return Listing {
                    items,
                    error: Some(page_error(classify_api_errors(errors), first_chunk)),
                };
            }
            let Some(resources) = page.resources else {
                return Listing {
                    items,
                    error: Some(page_error(SourceError::InvalidResponse, first_chunk)),
                };
            };
            let mut returned_ids = HashSet::with_capacity(resources.len());
            for alert in resources {
                let composite_id = alert.composite_id.trim().to_owned();
                if composite_id.is_empty() {
                    return Listing {
                        items,
                        error: Some(page_error(SourceError::InvalidResponse, first_chunk)),
                    };
                }
                returned_ids.insert(composite_id.clone());
                let (device_device_id, hostname) = match alert.device {
                    Some(device) => (device.device_id, device.hostname),
                    None => (None, None),
                };
                let device_id = device_device_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|id| !id.is_empty())
                    .or_else(|| {
                        alert
                            .agent_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|id| !id.is_empty())
                    })
                    .map(str::to_owned);
                items.push(Alert {
                    composite_id,
                    severity: alert.severity,
                    severity_name: alert.severity_name,
                    status: alert.status,
                    product: alert.product,
                    tactic: alert.tactic,
                    technique: alert.technique,
                    device_id,
                    hostname,
                    created_timestamp: alert.created_timestamp,
                    updated_timestamp: alert.updated_timestamp,
                });
            }
            if !chunk.iter().all(|id| returned_ids.contains(id)) {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
        }
        Listing { items, error: None }
    }

    /// Lists Falcon Discover host discovery entities via `GET /discover/combined/hosts/v1` using
    /// `after` cursor pagination (`limit=1000`) and the required `entity_type` FQL filter.
    pub async fn discover_hosts(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<DiscoverHost> {
        let mut items = Vec::new();
        let error = self
            .paginate_after::<RawDiscoverHost>(
                |after| self.discover_hosts_url(after),
                DISCOVER_PAGE_LIMIT,
                token,
                deadline,
                |resources, first, seen_ids| {
                    for host in resources {
                        let id = host
                            .id
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                host.device_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                            })
                            .map(str::to_owned);
                        let Some(id) = id else {
                            return Err(page_error(SourceError::InvalidResponse, first));
                        };
                        seen_ids.insert(id.clone());
                        items.push(DiscoverHost {
                            id,
                            entity_type: host.entity_type,
                            last_seen_timestamp: host.last_seen_timestamp,
                            first_discoverer_aid: host.first_discoverer_aid,
                            last_discoverer_aid: host.last_discoverer_aid,
                        });
                    }
                    Ok(())
                },
            )
            .await
            .err();
        Listing { items, error }
    }

    /// Reads Falcon Network Scan configurations and scan runs (`Network scanning: READ`), hydrating
    /// IDs in chunks of `NETSCAN_PAGE_LIMIT` (`100`). Never deserializes scan auth credentials.
    pub async fn netscan(&self, token: &AccessToken, deadline: Instant) -> NetscanListing {
        let scan_ids = match self
            .query_offset_ids(
                |offset, limit| self.netscan_query_url(NETSCAN_SCANS_QUERY_PATH, offset, limit),
                NETSCAN_PAGE_LIMIT,
                None,
                token,
                deadline,
            )
            .await
        {
            Ok(ids) => ids,
            Err(error) => {
                return NetscanListing {
                    scans: Vec::new(),
                    runs: Vec::new(),
                    error: Some(error),
                };
            }
        };

        let mut scans = Vec::with_capacity(scan_ids.len());
        for (chunk_idx, chunk) in scan_ids.chunks(NETSCAN_PAGE_LIMIT).enumerate() {
            let first = chunk_idx == 0;
            let url = self.netscan_entities_url(NETSCAN_SCANS_ENTITIES_PATH, chunk);
            let bytes = match self.fetch_get(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    return NetscanListing {
                        scans,
                        runs: Vec::new(),
                        error: Some(page_error(error, first)),
                    };
                }
            };
            let page: Envelope<RawNetworkScan> = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return NetscanListing {
                        scans,
                        runs: Vec::new(),
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
            };
            if let Some(errors) = page.errors.as_deref()
                && !errors.is_empty()
            {
                return NetscanListing {
                    scans,
                    runs: Vec::new(),
                    error: Some(page_error(classify_api_errors(errors), first)),
                };
            }
            let Some(resources) = page.resources else {
                return NetscanListing {
                    scans,
                    runs: Vec::new(),
                    error: Some(page_error(SourceError::InvalidResponse, first)),
                };
            };
            let mut returned_ids = HashSet::with_capacity(resources.len());
            for scan in resources {
                let id = scan.id.trim().to_owned();
                if id.is_empty() {
                    return NetscanListing {
                        scans,
                        runs: Vec::new(),
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
                returned_ids.insert(id.clone());
                let (scheduling_frequency, scheduling_end_date) = match scan.scheduling {
                    Some(scheduling) => (scheduling.frequency, scheduling.end_date),
                    None => (None, None),
                };
                scans.push(NetworkScan {
                    id,
                    name: scan.name,
                    frequency: scan.frequency,
                    scan_type: scan.scan_type,
                    scheduling_frequency,
                    scheduling_end_date,
                    next_run_timestamp: scan.next_run_timestamp,
                });
            }
            if !chunk.iter().all(|id| returned_ids.contains(id)) {
                return NetscanListing {
                    scans,
                    runs: Vec::new(),
                    error: Some(SourceError::PaginationGap),
                };
            }
        }

        let run_ids = match self
            .query_offset_ids(
                |offset, limit| self.netscan_query_url(NETSCAN_RUNS_QUERY_PATH, offset, limit),
                NETSCAN_PAGE_LIMIT,
                None,
                token,
                deadline,
            )
            .await
        {
            Ok(ids) => ids,
            Err(error) => {
                return NetscanListing {
                    scans,
                    runs: Vec::new(),
                    error: Some(error),
                };
            }
        };

        let mut runs = Vec::with_capacity(run_ids.len());
        for (chunk_idx, chunk) in run_ids.chunks(NETSCAN_PAGE_LIMIT).enumerate() {
            let first = chunk_idx == 0;
            let url = self.netscan_entities_url(NETSCAN_RUNS_ENTITIES_PATH, chunk);
            let bytes = match self.fetch_get(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    return NetscanListing {
                        scans,
                        runs,
                        error: Some(page_error(error, first)),
                    };
                }
            };
            let page: Envelope<RawNetworkScanRun> = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return NetscanListing {
                        scans,
                        runs,
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
            };
            if let Some(errors) = page.errors.as_deref()
                && !errors.is_empty()
            {
                return NetscanListing {
                    scans,
                    runs,
                    error: Some(page_error(classify_api_errors(errors), first)),
                };
            }
            let Some(resources) = page.resources else {
                return NetscanListing {
                    scans,
                    runs,
                    error: Some(page_error(SourceError::InvalidResponse, first)),
                };
            };
            let mut returned_ids = HashSet::with_capacity(resources.len());
            for run in resources {
                let id = run.id.trim().to_owned();
                if id.is_empty() {
                    return NetscanListing {
                        scans,
                        runs,
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
                returned_ids.insert(id.clone());
                runs.push(NetworkScanRun {
                    id,
                    scan_id: run.scan_id,
                    status: run.status,
                    trigger_type: run.trigger_type,
                    has_config: run.config.is_some(),
                    started_at: run.start_timestamp,
                    completed_at: run.end_timestamp,
                });
            }
            if !chunk.iter().all(|id| returned_ids.contains(id)) {
                return NetscanListing {
                    scans,
                    runs,
                    error: Some(SourceError::PaginationGap),
                };
            }
        }

        NetscanListing {
            scans,
            runs,
            error: None,
        }
    }

    /// Lists Falcon sensor update policies via `GET /policy/combined/sensor-update/v2?limit=5000`
    /// (`Sensor update policies: READ`), handling both next-offset and echoed-offset responses.
    pub async fn sensor_update_policies(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<SensorUpdatePolicy> {
        let mut offset: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut seen_ids = HashSet::new();
        let mut items = Vec::new();
        let mut expected_total: Option<usize> = None;
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let req_offset_num = offset
                .as_deref()
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            let url = self.sensor_update_policies_url(offset.as_deref());
            let bytes = match self.fetch_get(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(page_error(error, first)),
                    };
                }
            };
            let page: Envelope<RawSensorUpdatePolicy> = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
            };
            if let Some(errors) = page.errors.as_deref()
                && !errors.is_empty()
            {
                return Listing {
                    items,
                    error: Some(page_error(classify_api_errors(errors), first)),
                };
            }
            let Some(resources) = page.resources else {
                return Listing {
                    items,
                    error: Some(page_error(SourceError::InvalidResponse, first)),
                };
            };
            let Some(pagination) = page.meta.as_ref().and_then(|meta| meta.pagination.as_ref())
            else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };

            let page_len = resources.len();
            let page_empty = resources.is_empty();
            let before_seen = seen_ids.len();
            for policy in resources {
                let id = policy.id.trim().to_owned();
                if id.is_empty() {
                    return Listing {
                        items,
                        error: Some(page_error(SourceError::InvalidResponse, first)),
                    };
                }
                seen_ids.insert(id.clone());
                let (build, uninstall_protection) = match policy.settings {
                    Some(settings) => (settings.build, settings.uninstall_protection),
                    None => (None, None),
                };
                items.push(SensorUpdatePolicy {
                    id,
                    name: policy.name,
                    platform_name: policy.platform_name,
                    enabled: policy.enabled,
                    build,
                    uninstall_protection,
                });
            }

            if let Some(total) = pagination.total {
                expected_total = Some(total);
            }
            let next_cursor = if let Some(next) = pagination.next.clone() {
                if !page_empty && seen_ids.len() == before_seen {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                Some(next)
            } else if let Some(returned) = pagination.offset.as_deref() {
                if let Ok(returned_num) = returned.parse::<usize>() {
                    if let Some(total) = expected_total {
                        if seen_ids.len() >= total {
                            None
                        } else if page_empty || seen_ids.len() == before_seen {
                            return Listing {
                                items,
                                error: Some(SourceError::PaginationGap),
                            };
                        } else if returned_num > req_offset_num {
                            Some(returned_num.to_string())
                        } else if returned_num == req_offset_num {
                            match req_offset_num.checked_add(page_len) {
                                Some(advanced) if advanced > req_offset_num => {
                                    Some(advanced.to_string())
                                }
                                _ => {
                                    return Listing {
                                        items,
                                        error: Some(SourceError::PaginationGap),
                                    };
                                }
                            }
                        } else {
                            return Listing {
                                items,
                                error: Some(SourceError::PaginationGap),
                            };
                        }
                    } else if returned_num > req_offset_num && !page_empty {
                        if seen_ids.len() == before_seen {
                            return Listing {
                                items,
                                error: Some(SourceError::PaginationGap),
                            };
                        }
                        Some(returned_num.to_string())
                    } else {
                        None
                    }
                } else {
                    let done =
                        page_empty && expected_total.is_some_and(|total| seen_ids.len() >= total);
                    if !done && !page_empty && seen_ids.len() == before_seen {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    (!done).then(|| returned.to_owned())
                }
            } else if expected_total.is_some_and(|total| seen_ids.len() < total) {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            } else {
                None
            };

            match next_cursor {
                Some(cursor) => {
                    if !seen_cursors.insert(cursor.clone()) {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    offset = Some(cursor);
                }
                None => {
                    let effective_limit = pagination
                        .limit
                        .filter(|&limit| limit > 0)
                        .map_or(SENSOR_UPDATE_POLICIES_PAGE_LIMIT, |limit| {
                            limit.min(SENSOR_UPDATE_POLICIES_PAGE_LIMIT)
                        });
                    if expected_total.is_some_and(|total| seen_ids.len() < total)
                        || (pagination.total.is_none() && page_len >= effective_limit)
                    {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    return Listing { items, error: None };
                }
            }
        }
    }

    /// Reads Falcon Spotlight vulnerability evaluations via two bounded queries on
    /// `GET /spotlight/combined/vulnerabilities/v1` (`Vulnerabilities: READ`):
    ///
    /// 1. Full `after`-cursor pagination over active open/reopen records
    ///    (`filter=status:['open','reopen']`, `facet=host_info`, `sort=updated_timestamp.desc`,
    ///    `limit=5000`).
    /// 2. A single newest-first closed probe (`filter=status:'closed'`, `facet=host_info`,
    ///    `sort=updated_timestamp.desc`, `limit=100`) that never paginates historical closed rows.
    ///
    /// Streams both responses into a compact `O(hosts)` [`SpotlightSummary`] without requesting
    /// `facet=cve` or `status:'expired'`.
    pub async fn spotlight_vulnerabilities(
        &self,
        token: &AccessToken,
        started_at: DateTime<Utc>,
        deadline: Instant,
    ) -> SpotlightListing {
        let mut acc = SpotlightAccumulator::new(Utc::now().max(started_at));

        let open_result = self
            .paginate_after::<RawSpotlightVulnerability>(
                |after| self.spotlight_url(SPOTLIGHT_OPEN_FILTER, SPOTLIGHT_PAGE_LIMIT, after),
                SPOTLIGHT_PAGE_LIMIT,
                token,
                deadline,
                |resources, first, seen_ids| {
                    fold_spotlight_page(&mut acc, resources, started_at, first, Some(seen_ids))
                },
            )
            .await;
        if let Err(error) = open_result {
            return SpotlightListing {
                summary: acc.has_records().then(|| acc.finish()),
                error: Some(error),
            };
        }

        let closed_url =
            self.spotlight_url(SPOTLIGHT_CLOSED_FILTER, SPOTLIGHT_CLOSED_PROBE_LIMIT, None);
        let bytes = match self.fetch_get(closed_url, token, deadline).await {
            Ok(bytes) => bytes,
            Err(error) => {
                return SpotlightListing {
                    summary: acc.has_records().then(|| acc.finish()),
                    error: Some(page_error(error, false)),
                };
            }
        };
        let page: Envelope<RawSpotlightVulnerability> = match serde_json::from_slice(&bytes) {
            Ok(page) => page,
            Err(_) => {
                return SpotlightListing {
                    summary: acc.has_records().then(|| acc.finish()),
                    error: Some(page_error(SourceError::InvalidResponse, false)),
                };
            }
        };
        if let Some(errors) = page.errors.as_deref()
            && !errors.is_empty()
        {
            return SpotlightListing {
                summary: acc.has_records().then(|| acc.finish()),
                error: Some(page_error(classify_api_errors(errors), false)),
            };
        }
        let Some(resources) = page.resources else {
            return SpotlightListing {
                summary: acc.has_records().then(|| acc.finish()),
                error: Some(page_error(SourceError::InvalidResponse, false)),
            };
        };
        if page
            .meta
            .as_ref()
            .and_then(|meta| meta.pagination.as_ref())
            .is_none()
        {
            return SpotlightListing {
                summary: acc.has_records().then(|| acc.finish()),
                error: Some(SourceError::PaginationGap),
            };
        }

        if let Err(error) = fold_spotlight_page(&mut acc, resources, started_at, false, None) {
            return SpotlightListing {
                summary: acc.has_records().then(|| acc.finish()),
                error: Some(error),
            };
        }

        SpotlightListing {
            summary: Some(acc.finish()),
            error: None,
        }
    }
}

fn fold_spotlight_page(
    acc: &mut SpotlightAccumulator,
    resources: Vec<RawSpotlightVulnerability>,
    started_at: DateTime<Utc>,
    first: bool,
    mut seen_ids: Option<&mut HashSet<String>>,
) -> Result<(), SourceError> {
    acc.set_reference_time(Utc::now().max(started_at));
    for vuln in resources {
        let id = vuln.id.trim().to_owned();
        if id.is_empty() {
            return Err(page_error(SourceError::InvalidResponse, first));
        }
        if let Some(seen) = &mut seen_ids {
            seen.insert(id.clone());
        }
        let (hostname, platform, internet_exposure) = match vuln.host_info {
            Some(info) => (info.hostname, info.platform, info.internet_exposure),
            None => (None, None, None),
        };
        if !acc.push(
            &id,
            vuln.aid.as_deref(),
            vuln.status.as_deref(),
            vuln.created_timestamp,
            vuln.updated_timestamp,
            hostname.as_deref(),
            platform.as_deref(),
            internet_exposure.as_deref(),
        ) {
            return Err(SourceError::InvalidResponse);
        }
    }
    Ok(())
}
