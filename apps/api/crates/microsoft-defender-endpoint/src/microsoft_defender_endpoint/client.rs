//! Read-only Microsoft Defender for Endpoint REST API and Microsoft Graph Security API client.
//!
//! Supported endpoints (strictly read-only):
//! - `GET /api/machines` (`$top=10000`, `$skip`, same-origin `@odata.nextLink`)
//! - `GET /api/DeviceAuthenticatedScanDefinitions` (preview API, discards SNMP auth payloads at
//!   the wire boundary) and `POST /api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId`
//!   (`{"ScanDefinitionIds": [...]}`, `$top=10000`, `$skip`, same-origin `@odata.nextLink`)
//! - `GET /api/machines/SoftwareVulnerabilitiesByMachine` (`pageSize=50000`, no `$top`,
//!   same-origin `@odata.nextLink`, bounded per-page streaming and page count)
//! - `GET /api/vulnerabilities` (`$filter=updatedOn ge <cutoff>&$top=10`)
//! - `GET /v1.0/security/alerts_v2` (Graph, `Prefer: include-unknown-enum-members`, `@odata.nextLink`)
//! - `GET /v1.0/security/incidents` (Graph, `Prefer: include-unknown-enum-members`, optional
//!   `$expand=alerts`, omitted `$top`, `@odata.nextLink`)
//! - Optional `POST /v1.0/security/runHuntingQuery` (Graph, `ThreatHunting.Read.All`)
//!
//! Rejects cross-origin or repeated next links, honours `Retry-After` and bounded exponential
//! backoff on HTTP 429, and never stores, returns, or logs bearer tokens, client secrets, SNMP
//! credentials, or free-text alert payloads.

use std::{
    collections::{BTreeSet, HashSet},
    fmt,
    time::Duration,
};

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, Method, StatusCode, header, redirect::Policy};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::Instant;
use url::Url;

use super::{
    auth::{self, AccessToken, AuthError, Credentials, DEFENDER_SCOPE, GRAPH_SCOPE},
    rules::{
        AuthenticatedScanDefinition, AuthenticatedScanHistoryEntry, DeviceInfoHuntingSummary,
        Machine, SecurityAlert, SecurityIncident, SoftwareVulnerabilitiesSummary, SourceError,
        VulnerabilityEntry, sanitize_text,
    },
};

/// The production Microsoft Defender for Endpoint API origin.
pub const API_ORIGIN: &str = "https://api.security.microsoft.com";
/// The production Microsoft Graph API origin.
pub const GRAPH_ORIGIN: &str = "https://graph.microsoft.com";
/// Maximum `$top` page size documented by Microsoft's Defender "List machines" reference
/// (<https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines>;
/// rate limit: 100 calls/min and 1,500 calls/hr).
pub const PAGE_SIZE: usize = 10_000;
/// Maximum `$top` page size documented by Microsoft's Defender "Get scan history by definition"
/// reference (<https://learn.microsoft.com/en-us/defender-endpoint/api/get-scan-history-by-definition>;
/// rate limit: 100 calls/min and 1,500 calls/hr).
pub const SCAN_HISTORY_PAGE_SIZE: usize = 10_000;
/// Default `pageSize` documented by Microsoft's Defender "Export assessment of software
/// vulnerabilities per device" reference
/// (<https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-vulnerabilities>;
/// default 50,000, maximum 200,000; Microsoft notes each record is ~1 KB; rate limit: 30
/// calls/min and 1,000 calls/hr).
pub const VULNERABILITIES_EXPORT_PAGE_SIZE: usize = 50_000;
/// Per-request HTTP timeout for paginated `SoftwareVulnerabilitiesByMachine` exports, bounded by
/// the overall run deadline.
const VULNERABILITIES_EXPORT_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum response body size accepted for a single `SoftwareVulnerabilitiesByMachine` page
/// (128 MiB accommodates Microsoft's ~1 KB/record + extra columns on full 50,000-row pages).
const VULNERABILITIES_EXPORT_MAX_PAGE_BYTES: usize = 128 * 1024 * 1024;
/// Maximum number of `SoftwareVulnerabilitiesByMachine` export pages read in a single run.
const VULNERABILITIES_EXPORT_MAX_PAGES: u32 = 200;
/// Maximum response body size accepted for standard non-export JSON responses.
const DEFAULT_MAX_BODY_BYTES: usize = 128 * 1024 * 1024;
/// Maximum response body size read when classifying non-200 error responses.
const ERROR_MAX_BODY_BYTES: usize = 64 * 1024;
/// Page limit requested from `GET /api/vulnerabilities` (maximum documented `$top` is 8,000 at
/// <https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-vulnerabilities>; only 10
/// entries are needed for database-freshness evidence).
pub const VULNERABILITIES_TOP: usize = 10;

/// One listing as far as it was read: collected items plus any error that stopped it early.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Result of reading paginated `GET /api/machines/SoftwareVulnerabilitiesByMachine`.
#[derive(Debug)]
pub struct SoftwareVulnerabilitiesListing {
    pub summary: Option<SoftwareVulnerabilitiesSummary>,
    pub error: Option<SourceError>,
}

/// Result of an optional Microsoft Graph advanced hunting query (`ThreatHunting.Read.All`).
#[derive(Debug)]
pub struct HuntingResult<T> {
    pub value: Option<T>,
    /// `Some(true)` on HTTP 200, `Some(false)` on explicit 403/missing permission, `None` otherwise.
    pub permission_granted: Option<bool>,
    /// Set only on `Unauthorized` or `Authentication` so HTTP 401 surfaces as `Revoked`.
    pub auth_error: Option<SourceError>,
}

/// Parses an HTTP `Retry-After` header value: delay-seconds or an RFC 9110 HTTP-date
/// (IMF-fixdate, asctime, or obsolete RFC 850). A date already in the past returns zero.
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

#[derive(Deserialize)]
struct MachinesPage {
    value: Vec<RawMachine>,
    #[serde(default, rename = "@odata.nextLink")]
    next_link: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMachine {
    id: String,
    #[serde(default)]
    computer_dns_name: Option<String>,
    #[serde(default)]
    aad_device_id: Option<String>,
    #[serde(default)]
    os_platform: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    onboarding_status: Option<String>,
    #[serde(default)]
    health_status: Option<String>,
    #[serde(default)]
    last_seen: Option<String>,
    #[serde(default)]
    exposure_level: Option<String>,
    #[serde(default)]
    device_value: Option<String>,
    #[serde(default)]
    machine_tags: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct ValuePage {
    value: Vec<Value>,
    #[serde(default, rename = "@odata.nextLink")]
    next_link: Option<Value>,
}

#[derive(Deserialize)]
struct SoftwareVulnerabilitiesPage {
    value: Vec<RawSoftwareVulnerability>,
    #[serde(default, rename = "@odata.nextLink")]
    next_link: Option<Value>,
}

#[derive(Deserialize)]
struct RawSoftwareVulnerability {
    #[serde(default, rename = "deviceId", alias = "DeviceId")]
    device_id: Option<String>,
    #[serde(default, rename = "machineId", alias = "MachineId")]
    machine_id: Option<String>,
    #[serde(default, rename = "lastSeenTimestamp", alias = "LastSeenTimestamp")]
    last_seen_timestamp: Option<String>,
    #[serde(default, rename = "firstSeenTimestamp", alias = "FirstSeenTimestamp")]
    first_seen_timestamp: Option<String>,
    #[serde(default, rename = "lastSeen", alias = "LastSeen")]
    last_seen: Option<String>,
    #[serde(default, rename = "firstSeen", alias = "FirstSeen")]
    first_seen: Option<String>,
    #[serde(default, rename = "timestamp", alias = "Timestamp")]
    timestamp: Option<String>,
    #[serde(default, rename = "updatedOn", alias = "UpdatedOn")]
    updated_on: Option<String>,
}

fn parse_timestamp_str(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(parsed.with_timezone(&Utc));
    }
    NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f")
        .ok()
        .map(|naive| naive.and_utc())
}

fn parse_timestamp(value: Option<String>) -> Option<DateTime<Utc>> {
    let raw = value?;
    parse_timestamp_str(&raw)
}

/// Parses an optional JSON timestamp field, returning `(timestamp, unparseable)` where
/// `unparseable` is true whenever a non-null value is neither a valid RFC 3339 timestamp nor a
/// Microsoft space-separated UTC datetime (`%Y-%m-%d %H:%M:%S%.f`).
fn parse_optional_timestamp_field(value: Option<&Value>) -> (Option<DateTime<Utc>>, bool) {
    match value {
        None | Some(Value::Null) => (None, false),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                (None, true)
            } else if let Some(parsed) = parse_timestamp_str(trimmed) {
                (Some(parsed), false)
            } else {
                (None, true)
            }
        }
        Some(_) => (None, true),
    }
}

fn parse_optional_string(item: &Value, keys: &[&str]) -> Result<Option<String>, SourceError> {
    for key in keys {
        if let Some(value) = item.get(*key) {
            return match value {
                Value::Null => Ok(None),
                Value::String(raw) => {
                    let cleaned = sanitize_text(raw);
                    Ok((!cleaned.is_empty()).then_some(cleaned))
                }
                _ => Err(SourceError::InvalidResponse),
            };
        }
    }
    Ok(None)
}

fn parse_optional_id_string(item: &Value, keys: &[&str]) -> Result<Option<String>, SourceError> {
    for key in keys {
        if let Some(value) = item.get(*key) {
            return match value {
                Value::Null => Ok(None),
                Value::String(raw) => {
                    let cleaned = sanitize_text(raw);
                    Ok((!cleaned.is_empty()).then_some(cleaned))
                }
                Value::Number(num) => Ok(Some(num.to_string())),
                _ => Err(SourceError::InvalidResponse),
            };
        }
    }
    Ok(None)
}

fn parse_required_id(item: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = item.get(*key) {
            return match value {
                Value::String(raw) => {
                    let cleaned = sanitize_text(raw);
                    (!cleaned.is_empty()).then_some(cleaned)
                }
                Value::Number(num) => Some(num.to_string()),
                _ => None,
            };
        }
    }
    None
}

fn error_text(bytes: &[u8]) -> String {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return String::from_utf8_lossy(bytes).to_ascii_lowercase();
    };
    let mut parts = Vec::new();
    for path in [
        value.pointer("/error/code"),
        value.pointer("/error/message"),
        value.get("code"),
        value.get("message"),
        value.get("error"),
        value.get("error_description"),
    ] {
        if let Some(text) = path.and_then(Value::as_str) {
            parts.push(text.to_ascii_lowercase());
        }
    }
    parts.join(" ")
}

fn is_wrong_audience(text: &str) -> bool {
    text.contains("invalidaudience")
        || text.contains("wrong audience")
        || text.contains("invalid audience")
        || text.contains("token audience")
        || text.contains("audience")
        || text.contains("resource mismatch")
}

fn is_missing_role(text: &str) -> bool {
    text.contains("missingrole")
        || text.contains("missing role")
        || text.contains("machine.read.all")
        || text.contains("vulnerability.read.all")
        || text.contains("securityalert.read.all")
        || text.contains("securityincident.read.all")
        || text.contains("insufficient role")
        || text.contains("lacks role")
        || text.contains("missing application role")
}

fn is_out_of_licence(text: &str) -> bool {
    text.contains("no valid license")
        || text.contains("missing license")
        || text.contains("license required")
        || text.contains("not licensed")
        || text.contains("unlicensed")
        || text.contains("not onboarded")
        || text.contains("not provisioned")
        || text.contains("no active defender")
        || text.contains("subscription required")
        || text.contains("plan required")
        || text.contains("licence required")
        || text.contains("not licenced")
}

fn classify_unauthorized(bytes: &[u8]) -> SourceError {
    let text = error_text(bytes);
    if is_wrong_audience(&text) {
        SourceError::WrongAudience
    } else if is_missing_role(&text) {
        SourceError::PermissionDenied
    } else {
        SourceError::Unauthorized
    }
}

fn classify_forbidden(bytes: &[u8]) -> SourceError {
    let text = error_text(bytes);
    if is_wrong_audience(&text) {
        SourceError::WrongAudience
    } else if is_out_of_licence(&text) {
        SourceError::OutOfLicence
    } else {
        SourceError::PermissionDenied
    }
}

/// Preserves authentication, permission, audience, licensing, and rate-limit errors across later
/// pages instead of collapsing them into `PaginationGap`.
fn map_paginated_error(error: SourceError, first: bool) -> SourceError {
    if first {
        return error;
    }
    match error {
        SourceError::Unauthorized
        | SourceError::Authentication
        | SourceError::PermissionDenied
        | SourceError::ConsentMissing
        | SourceError::WrongAudience
        | SourceError::OutOfLicence
        | SourceError::RateLimited => error,
        SourceError::NoMachinesInRetention
        | SourceError::EndpointNotFound
        | SourceError::PaginationGap
        | SourceError::Unavailable
        | SourceError::InvalidResponse => SourceError::PaginationGap,
    }
}

/// Validates and normalizes an OData `@odata.nextLink` against `origin` and the set of
/// already-visited page URLs. Strips any `#fragment` before cycle detection so `#1`/`#2`
/// fragments cannot bypass loop rejection, and rejects cross-origin, different-port, HTTP
/// downgrade, relative, or userinfo-bearing URLs.
pub(crate) fn resolve_next_link(
    origin: &Url,
    seen: &mut BTreeSet<String>,
    raw: &str,
) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut next_url = Url::parse(trimmed).ok()?;
    if next_url.origin() != origin.origin()
        || !next_url.username().is_empty()
        || next_url.password().is_some()
    {
        return None;
    }
    next_url.set_fragment(None);
    seen.insert(next_url.to_string()).then_some(next_url)
}

/// Client for Microsoft Entra token acquisition, Microsoft Defender for Endpoint REST reads, and
/// Microsoft Graph Security API reads.
pub struct DefenderClient {
    client: Client,
    login_origin: Url,
    api_origin: Url,
    graph_origin: Url,
    backoff_unit: Duration,
    vulnerabilities_export_max_page_bytes: usize,
    vulnerabilities_export_max_pages: u32,
}

impl fmt::Debug for DefenderClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DefenderClient")
            .field("login_origin", &self.login_origin.as_str())
            .field("api_origin", &self.api_origin.as_str())
            .field("graph_origin", &self.graph_origin.as_str())
            .finish_non_exhaustive()
    }
}

impl DefenderClient {
    pub fn new(login_origin: Url, api_origin: Url) -> Result<Self, SourceError> {
        let graph_origin = if api_origin.scheme() == "https"
            && api_origin.as_str().trim_end_matches('/') == API_ORIGIN
        {
            Url::parse(GRAPH_ORIGIN).map_err(|_| SourceError::Unavailable)?
        } else {
            api_origin.clone()
        };
        Self::new_with_graph(login_origin, api_origin, graph_origin)
    }

    pub fn new_with_graph(
        login_origin: Url,
        api_origin: Url,
        graph_origin: Url,
    ) -> Result<Self, SourceError> {
        let https_only = login_origin.scheme() == "https"
            && api_origin.scheme() == "https"
            && graph_origin.scheme() == "https";
        let client = Client::builder()
            .https_only(https_only)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            login_origin,
            api_origin,
            graph_origin,
            backoff_unit: BACKOFF_UNIT,
            vulnerabilities_export_max_page_bytes: VULNERABILITIES_EXPORT_MAX_PAGE_BYTES,
            vulnerabilities_export_max_pages: VULNERABILITIES_EXPORT_MAX_PAGES,
        })
    }

    /// Overrides the exponential backoff base unit for synthetic HTTP tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    /// Overrides the Microsoft Graph origin for synthetic HTTP tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_graph_origin(mut self, graph_origin: Url) -> Self {
        self.graph_origin = graph_origin;
        self
    }

    /// Overrides per-page byte and page-count caps for `SoftwareVulnerabilitiesByMachine` exports
    /// in synthetic HTTP tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_vulnerabilities_export_limits(
        mut self,
        max_page_bytes: usize,
        max_pages: u32,
    ) -> Self {
        self.vulnerabilities_export_max_page_bytes = max_page_bytes;
        self.vulnerabilities_export_max_pages = max_pages;
        self
    }

    /// Acquires a fresh bearer token scoped to `https://api.securitycenter.microsoft.com/.default`.
    pub async fn token(
        &self,
        tenant_id: &str,
        credentials: &Credentials,
        deadline: Instant,
    ) -> Result<AccessToken, AuthError> {
        auth::acquire_token_for_scope(
            &self.client,
            &self.login_origin,
            tenant_id,
            credentials,
            DEFENDER_SCOPE,
            self.backoff_unit,
            deadline,
        )
        .await
    }

    /// Acquires a fresh bearer token scoped to `https://graph.microsoft.com/.default`.
    pub async fn graph_token(
        &self,
        tenant_id: &str,
        credentials: &Credentials,
        deadline: Instant,
    ) -> Result<AccessToken, AuthError> {
        auth::acquire_token_for_scope(
            &self.client,
            &self.login_origin,
            tenant_id,
            credentials,
            GRAPH_SCOPE,
            self.backoff_unit,
            deadline,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_request(
        &self,
        method: Method,
        url: &Url,
        token: &AccessToken,
        body: Option<&Value>,
        prefer_unknown_enum: bool,
        first: bool,
        first_not_found: SourceError,
        request_timeout: Duration,
        max_body_bytes: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let mut request = self
                .client
                .request(method.clone(), url.clone())
                .timeout(request_timeout)
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.header_value());
            if prefer_unknown_enum {
                request = request.header("Prefer", "include-unknown-enum-members");
            }
            if let Some(payload) = body {
                request = request.json(payload);
            }
            let mut response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                rate_limited = true;
                if retries > BACKOFF_DOUBLINGS {
                    return Err(SourceError::RateLimited);
                }
                let named = response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| retry_after(value, Utc::now()))
                    .filter(|wait| !wait.is_zero());
                let wait = named.unwrap_or_else(|| self.backoff_unit * 2u32.pow(retries));
                if wait >= deadline.saturating_duration_since(Instant::now()) {
                    return Err(SourceError::RateLimited);
                }
                tokio::time::sleep(wait).await;
                retries += 1;
                continue;
            }
            let truncate = status != StatusCode::OK;
            let body_cap = if truncate {
                ERROR_MAX_BODY_BYTES
            } else {
                max_body_bytes
            };
            if !truncate
                && response
                    .content_length()
                    .is_some_and(|len| u64::try_from(body_cap).is_ok_and(|cap| len > cap))
            {
                return Err(SourceError::Unavailable);
            }
            let mut bytes = Vec::new();
            loop {
                if deadline <= Instant::now() {
                    return Err(if rate_limited {
                        SourceError::RateLimited
                    } else {
                        SourceError::Unavailable
                    });
                }
                let chunk = match tokio::time::timeout_at(deadline, response.chunk()).await {
                    Ok(Ok(chunk)) => chunk,
                    Ok(Err(_)) => return Err(SourceError::Unavailable),
                    Err(_) if rate_limited => return Err(SourceError::RateLimited),
                    Err(_) => return Err(SourceError::Unavailable),
                };
                let Some(chunk) = chunk else {
                    break;
                };
                let remaining = body_cap.saturating_sub(bytes.len());
                if chunk.len() > remaining {
                    if truncate {
                        bytes.extend_from_slice(&chunk[..remaining]);
                        break;
                    }
                    return Err(SourceError::Unavailable);
                }
                bytes.extend_from_slice(&chunk);
                if truncate && bytes.len() >= body_cap {
                    break;
                }
            }
            match status {
                StatusCode::OK => return Ok(bytes),
                StatusCode::NOT_FOUND if first => return Err(first_not_found),
                StatusCode::NOT_FOUND => return Err(SourceError::PaginationGap),
                StatusCode::UNAUTHORIZED => return Err(classify_unauthorized(&bytes)),
                StatusCode::FORBIDDEN => return Err(classify_forbidden(&bytes)),
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    fn machines_page_url(&self, skip: usize) -> Url {
        let mut url = self.api_origin.clone();
        url.set_path("/api/machines");
        if skip == 0 {
            url.set_query(Some(&format!("$top={PAGE_SIZE}")));
        } else {
            url.set_query(Some(&format!("$top={PAGE_SIZE}&$skip={skip}")));
        }
        url.set_fragment(None);
        url
    }

    /// Lists every machine in the tenant from `GET /api/machines?$top=10000` using `$skip` in
    /// steps of [`PAGE_SIZE`] (and following same-origin `@odata.nextLink` if a response carries
    /// one).
    pub async fn machines(&self, token: &AccessToken, deadline: Instant) -> Listing<Machine> {
        let mut url = self.machines_page_url(0);
        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        let mut page_index = 0usize;
        let mut skip = 0usize;
        let mut followed_next_link = false;

        loop {
            let first = page_index == 0;
            let error = match self
                .send_request(
                    Method::GET,
                    &url,
                    token,
                    None,
                    false,
                    first,
                    SourceError::NoMachinesInRetention,
                    REQUEST_TIMEOUT,
                    DEFAULT_MAX_BODY_BYTES,
                    deadline,
                )
                .await
            {
                Ok(bytes) => match serde_json::from_slice::<MachinesPage>(&bytes) {
                    Ok(page) => {
                        let page_len = page.value.len();
                        let mut parsed = Vec::with_capacity(page_len);
                        for raw in page.value {
                            let id = sanitize_text(&raw.id);
                            if id.is_empty() {
                                return Listing {
                                    items,
                                    error: Some(if first {
                                        SourceError::InvalidResponse
                                    } else {
                                        SourceError::PaginationGap
                                    }),
                                };
                            }
                            parsed.push(Machine {
                                id,
                                computer_dns_name: raw.computer_dns_name,
                                aad_device_id: raw.aad_device_id,
                                os_platform: raw.os_platform,
                                version: raw.version,
                                onboarding_status: raw.onboarding_status,
                                health_status: raw.health_status,
                                last_seen: parse_timestamp(raw.last_seen),
                                exposure_level: raw.exposure_level,
                                device_value: raw.device_value,
                                machine_tags: raw
                                    .machine_tags
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|tag| sanitize_text(&tag))
                                    .filter(|tag| !tag.is_empty())
                                    .collect(),
                            });
                        }
                        items.extend(parsed);
                        match page.next_link {
                            Some(Value::String(next)) => {
                                if let Some(next_url) =
                                    resolve_next_link(&self.api_origin, &mut seen, &next)
                                {
                                    url = next_url;
                                    followed_next_link = true;
                                    page_index += 1;
                                    continue;
                                }
                                SourceError::PaginationGap
                            }
                            None | Some(Value::Null) => {
                                if page_len < PAGE_SIZE {
                                    return Listing { items, error: None };
                                }
                                if followed_next_link || page_len > PAGE_SIZE {
                                    SourceError::PaginationGap
                                } else if let Some(next_skip) = skip.checked_add(page_len) {
                                    let next_url = self.machines_page_url(next_skip);
                                    if seen.insert(next_url.to_string()) {
                                        skip = next_skip;
                                        url = next_url;
                                        page_index += 1;
                                        continue;
                                    }
                                    SourceError::PaginationGap
                                } else {
                                    SourceError::PaginationGap
                                }
                            }
                            Some(_) => SourceError::PaginationGap,
                        }
                    }
                    Err(_) if first => SourceError::InvalidResponse,
                    Err(_) => SourceError::PaginationGap,
                },
                Err(error) => map_paginated_error(error, first),
            };
            return Listing {
                items,
                error: Some(error),
            };
        }
    }

    /// Lists unresolved Microsoft Defender for Endpoint alerts from Microsoft Graph
    /// `GET /v1.0/security/alerts_v2?$filter=serviceSource eq 'microsoftDefenderForEndpoint' and status ne 'resolved'`,
    /// sending `Prefer: include-unknown-enum-members` on every page and following same-origin
    /// `@odata.nextLink` until absent.
    ///
    /// Extracts strictly structured alert metadata; free-text descriptions, comments, recommended
    /// actions, and evidence payloads are never read or stored.
    pub async fn alerts_v2(
        &self,
        graph_token: &AccessToken,
        deadline: Instant,
    ) -> Listing<SecurityAlert> {
        let mut url = self.graph_origin.clone();
        url.set_path("/v1.0/security/alerts_v2");
        url.set_query(Some(
            "$filter=serviceSource%20eq%20'microsoftDefenderForEndpoint'%20and%20status%20ne%20'resolved'",
        ));
        url.set_fragment(None);

        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        let mut page_index = 0usize;

        loop {
            let first = page_index == 0;
            let error = match self
                .send_request(
                    Method::GET,
                    &url,
                    graph_token,
                    None,
                    true,
                    first,
                    SourceError::OutOfLicence,
                    REQUEST_TIMEOUT,
                    DEFAULT_MAX_BODY_BYTES,
                    deadline,
                )
                .await
            {
                Ok(bytes) => match serde_json::from_slice::<ValuePage>(&bytes) {
                    Ok(page) => {
                        match parse_security_alerts(&page.value) {
                            Ok(parsed) => items.extend(parsed),
                            Err(_) => {
                                return Listing {
                                    items,
                                    error: Some(if first {
                                        SourceError::InvalidResponse
                                    } else {
                                        SourceError::PaginationGap
                                    }),
                                };
                            }
                        }
                        match page.next_link {
                            Some(Value::String(next)) => {
                                if let Some(next_url) =
                                    resolve_next_link(&self.graph_origin, &mut seen, &next)
                                {
                                    url = next_url;
                                    page_index += 1;
                                    continue;
                                }
                                SourceError::PaginationGap
                            }
                            None | Some(Value::Null) => return Listing { items, error: None },
                            Some(_) => SourceError::PaginationGap,
                        }
                    }
                    Err(_) if first => SourceError::InvalidResponse,
                    Err(_) => SourceError::PaginationGap,
                },
                Err(error) => map_paginated_error(error, first),
            };
            return Listing {
                items,
                error: Some(error),
            };
        }
    }

    /// Lists non-redirected Microsoft Defender XDR incidents from Microsoft Graph
    /// `GET /v1.0/security/incidents?$filter=status ne 'redirected'` (appending `&$expand=alerts`
    /// only when `expand_alerts` is true; omitting `$top` because Microsoft Graph publishes no max
    /// `$top` for this endpoint). Sends `Prefer: include-unknown-enum-members` on every page and
    /// follows same-origin `@odata.nextLink` until absent.
    pub async fn incidents(
        &self,
        graph_token: &AccessToken,
        expand_alerts: bool,
        deadline: Instant,
    ) -> Listing<SecurityIncident> {
        let mut url = self.graph_origin.clone();
        url.set_path("/v1.0/security/incidents");
        if expand_alerts {
            url.set_query(Some("$filter=status%20ne%20'redirected'&$expand=alerts"));
        } else {
            url.set_query(Some("$filter=status%20ne%20'redirected'"));
        }
        url.set_fragment(None);

        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        let mut page_index = 0usize;

        loop {
            let first = page_index == 0;
            let error = match self
                .send_request(
                    Method::GET,
                    &url,
                    graph_token,
                    None,
                    true,
                    first,
                    SourceError::OutOfLicence,
                    REQUEST_TIMEOUT,
                    DEFAULT_MAX_BODY_BYTES,
                    deadline,
                )
                .await
            {
                Ok(bytes) => match serde_json::from_slice::<ValuePage>(&bytes) {
                    Ok(page) => {
                        match parse_security_incidents(&page.value, expand_alerts) {
                            Ok(parsed) => items.extend(parsed),
                            Err(_) => {
                                return Listing {
                                    items,
                                    error: Some(if first {
                                        SourceError::InvalidResponse
                                    } else {
                                        SourceError::PaginationGap
                                    }),
                                };
                            }
                        }
                        match page.next_link {
                            Some(Value::String(next)) => {
                                if let Some(next_url) =
                                    resolve_next_link(&self.graph_origin, &mut seen, &next)
                                {
                                    url = next_url;
                                    page_index += 1;
                                    continue;
                                }
                                SourceError::PaginationGap
                            }
                            None | Some(Value::Null) => return Listing { items, error: None },
                            Some(_) => SourceError::PaginationGap,
                        }
                    }
                    Err(_) if first => SourceError::InvalidResponse,
                    Err(_) => SourceError::PaginationGap,
                },
                Err(error) => map_paginated_error(error, first),
            };
            return Listing {
                items,
                error: Some(error),
            };
        }
    }

    /// Lists Authenticated Network Device Scan definitions from
    /// `GET /api/DeviceAuthenticatedScanDefinitions` (preview API, discarding SNMP authentication
    /// payloads at the wire boundary) and reads each definition's scan history from
    /// `POST /api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId`.
    pub async fn authenticated_scan_definitions(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<AuthenticatedScanDefinition> {
        let mut url = self.api_origin.clone();
        url.set_path("/api/DeviceAuthenticatedScanDefinitions");
        url.set_query(None);
        url.set_fragment(None);

        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        let mut page_index = 0usize;

        loop {
            let first = page_index == 0;
            let error = match self
                .send_request(
                    Method::GET,
                    &url,
                    token,
                    None,
                    false,
                    first,
                    SourceError::EndpointNotFound,
                    REQUEST_TIMEOUT,
                    DEFAULT_MAX_BODY_BYTES,
                    deadline,
                )
                .await
            {
                Ok(bytes) => match serde_json::from_slice::<ValuePage>(&bytes) {
                    Ok(page) => {
                        match parse_scan_definitions(&page.value) {
                            Ok(parsed) => items.extend(parsed),
                            Err(_) => {
                                return Listing {
                                    items,
                                    error: Some(if first {
                                        SourceError::InvalidResponse
                                    } else {
                                        SourceError::PaginationGap
                                    }),
                                };
                            }
                        }
                        match page.next_link {
                            Some(Value::String(next)) => {
                                if let Some(next_url) =
                                    resolve_next_link(&self.api_origin, &mut seen, &next)
                                {
                                    url = next_url;
                                    page_index += 1;
                                    continue;
                                }
                                SourceError::PaginationGap
                            }
                            None | Some(Value::Null) => break,
                            Some(_) => SourceError::PaginationGap,
                        }
                    }
                    Err(_) if first => SourceError::InvalidResponse,
                    Err(_) => SourceError::PaginationGap,
                },
                Err(error) => map_paginated_error(error, first),
            };
            return Listing {
                items,
                error: Some(error),
            };
        }

        for definition in &mut items {
            let history = self
                .scan_history_by_definition(token, &definition.id, deadline)
                .await;
            definition.history = history.items;
            definition.history_error = history.error;
        }

        Listing { items, error: None }
    }

    fn scan_history_page_url(&self, skip: usize) -> Url {
        let mut url = self.api_origin.clone();
        url.set_path("/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId");
        if skip == 0 {
            url.set_query(Some(&format!("$top={SCAN_HISTORY_PAGE_SIZE}")));
        } else {
            url.set_query(Some(&format!("$top={SCAN_HISTORY_PAGE_SIZE}&$skip={skip}")));
        }
        url.set_fragment(None);
        url
    }

    async fn scan_history_by_definition(
        &self,
        token: &AccessToken,
        definition_id: &str,
        deadline: Instant,
    ) -> Listing<AuthenticatedScanHistoryEntry> {
        let mut url = self.scan_history_page_url(0);
        let body = json!({ "ScanDefinitionIds": [definition_id] });
        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        let mut page_index = 0usize;
        let mut skip = 0usize;
        let mut followed_next_link = false;

        loop {
            let first = page_index == 0;
            let error = match self
                .send_request(
                    Method::POST,
                    &url,
                    token,
                    Some(&body),
                    false,
                    first,
                    SourceError::EndpointNotFound,
                    REQUEST_TIMEOUT,
                    DEFAULT_MAX_BODY_BYTES,
                    deadline,
                )
                .await
            {
                Ok(bytes) => match serde_json::from_slice::<ValuePage>(&bytes) {
                    Ok(page) => {
                        let page_len = page.value.len();
                        match parse_scan_history(&page.value, definition_id) {
                            Ok(parsed) => items.extend(parsed),
                            Err(_) => {
                                return Listing {
                                    items,
                                    error: Some(if first {
                                        SourceError::InvalidResponse
                                    } else {
                                        SourceError::PaginationGap
                                    }),
                                };
                            }
                        }
                        match page.next_link {
                            Some(Value::String(next)) => {
                                if let Some(next_url) =
                                    resolve_next_link(&self.api_origin, &mut seen, &next)
                                {
                                    url = next_url;
                                    followed_next_link = true;
                                    page_index += 1;
                                    continue;
                                }
                                SourceError::PaginationGap
                            }
                            None | Some(Value::Null) => {
                                if page_len < SCAN_HISTORY_PAGE_SIZE {
                                    return Listing { items, error: None };
                                }
                                if followed_next_link || page_len > SCAN_HISTORY_PAGE_SIZE {
                                    SourceError::PaginationGap
                                } else if let Some(next_skip) = skip.checked_add(page_len) {
                                    let next_url = self.scan_history_page_url(next_skip);
                                    if seen.insert(next_url.to_string()) {
                                        skip = next_skip;
                                        url = next_url;
                                        page_index += 1;
                                        continue;
                                    }
                                    SourceError::PaginationGap
                                } else {
                                    SourceError::PaginationGap
                                }
                            }
                            Some(_) => SourceError::PaginationGap,
                        }
                    }
                    Err(_) if first => SourceError::InvalidResponse,
                    Err(_) => SourceError::PaginationGap,
                },
                Err(error) => map_paginated_error(error, first),
            };
            return Listing {
                items,
                error: Some(error),
            };
        }
    }

    /// Reads paginated per-device software vulnerability assessment exports from
    /// `GET /api/machines/SoftwareVulnerabilitiesByMachine?pageSize=50000` (never passing `$top`
    /// while paging) and follows same-origin `@odata.nextLink` until absent (bounded by per-page
    /// byte cap and max page count), aggregating into a compact summary so receipts stay bounded.
    pub async fn software_vulnerabilities_by_machine(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> SoftwareVulnerabilitiesListing {
        let mut url = self.api_origin.clone();
        url.set_path("/api/machines/SoftwareVulnerabilitiesByMachine");
        url.set_query(Some(&format!(
            "pageSize={VULNERABILITIES_EXPORT_PAGE_SIZE}"
        )));
        url.set_fragment(None);

        let mut seen = BTreeSet::from([url.to_string()]);
        let mut pages_read = 0u32;
        let mut record_count = 0u64;
        let mut devices = HashSet::<String>::new();
        let mut latest_seen_at: Option<DateTime<Utc>> = None;
        let mut page_index = 0usize;

        loop {
            let first = page_index == 0;
            let error = match self
                .send_request(
                    Method::GET,
                    &url,
                    token,
                    None,
                    false,
                    first,
                    SourceError::EndpointNotFound,
                    VULNERABILITIES_EXPORT_TIMEOUT,
                    self.vulnerabilities_export_max_page_bytes,
                    deadline,
                )
                .await
            {
                Ok(bytes) => match serde_json::from_slice::<SoftwareVulnerabilitiesPage>(&bytes) {
                    Ok(page) => {
                        pages_read = pages_read.saturating_add(1);
                        record_count = record_count
                            .saturating_add(u64::try_from(page.value.len()).unwrap_or(u64::MAX));
                        for item in &page.value {
                            if let Some(device_id) =
                                [item.device_id.as_deref(), item.machine_id.as_deref()]
                                    .into_iter()
                                    .flatten()
                                    .map(sanitize_text)
                                    .find(|id| !id.is_empty())
                            {
                                devices.insert(device_id);
                            }
                            for ts in [
                                item.last_seen_timestamp.as_deref(),
                                item.first_seen_timestamp.as_deref(),
                                item.last_seen.as_deref(),
                                item.first_seen.as_deref(),
                                item.timestamp.as_deref(),
                                item.updated_on.as_deref(),
                            ]
                            .into_iter()
                            .flatten()
                            .filter_map(parse_timestamp_str)
                            {
                                latest_seen_at =
                                    Some(latest_seen_at.map_or(ts, |current| current.max(ts)));
                            }
                        }
                        match page.next_link {
                            Some(Value::String(next)) => {
                                if pages_read >= self.vulnerabilities_export_max_pages {
                                    SourceError::PaginationGap
                                } else if let Some(next_url) =
                                    resolve_next_link(&self.api_origin, &mut seen, &next)
                                {
                                    url = next_url;
                                    page_index += 1;
                                    continue;
                                } else {
                                    SourceError::PaginationGap
                                }
                            }
                            None | Some(Value::Null) => {
                                return SoftwareVulnerabilitiesListing {
                                    summary: Some(SoftwareVulnerabilitiesSummary {
                                        pages_read,
                                        record_count,
                                        distinct_device_count: u32::try_from(devices.len())
                                            .unwrap_or(u32::MAX),
                                        latest_seen_at,
                                    }),
                                    error: None,
                                };
                            }
                            Some(_) => SourceError::PaginationGap,
                        }
                    }
                    Err(_) if first => SourceError::InvalidResponse,
                    Err(_) => SourceError::PaginationGap,
                },
                Err(error) => map_paginated_error(error, first),
            };
            return SoftwareVulnerabilitiesListing {
                summary: (pages_read > 0).then(|| SoftwareVulnerabilitiesSummary {
                    pages_read,
                    record_count,
                    distinct_device_count: u32::try_from(devices.len()).unwrap_or(u32::MAX),
                    latest_seen_at,
                }),
                error: Some(error),
            };
        }
    }

    /// Reads up to [`VULNERABILITIES_TOP`] recently updated CVE entries from
    /// `GET /api/vulnerabilities?$filter=updatedOn ge <cutoff>&$top=10`.
    pub async fn recent_vulnerabilities(
        &self,
        token: &AccessToken,
        cutoff: DateTime<Utc>,
        deadline: Instant,
    ) -> Listing<VulnerabilityEntry> {
        let mut url = self.api_origin.clone();
        url.set_path("/api/vulnerabilities");
        let cutoff_str = cutoff.format("%Y-%m-%dT%H:%M:%SZ");
        url.set_query(Some(&format!(
            "$filter=updatedOn%20ge%20{cutoff_str}&$top={VULNERABILITIES_TOP}"
        )));
        url.set_fragment(None);

        match self
            .send_request(
                Method::GET,
                &url,
                token,
                None,
                false,
                true,
                SourceError::EndpointNotFound,
                REQUEST_TIMEOUT,
                DEFAULT_MAX_BODY_BYTES,
                deadline,
            )
            .await
        {
            Ok(bytes) => match serde_json::from_slice::<ValuePage>(&bytes) {
                Ok(page) => match parse_vulnerability_entries(&page.value) {
                    Ok(items) => Listing { items, error: None },
                    Err(error) => Listing {
                        items: Vec::new(),
                        error: Some(error),
                    },
                },
                Err(_) => Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                },
            },
            Err(error) => Listing {
                items: Vec::new(),
                error: Some(error),
            },
        }
    }

    /// Optional best-effort Microsoft Graph hunting query (`ThreatHunting.Read.All`) summarizing
    /// `DeviceInfo` discovery telemetry. 403/404/429/5xx never degrade connector health, while
    /// HTTP 401 (`Unauthorized`/`Authentication`) is propagated via `auth_error`.
    pub async fn run_hunting_device_info(
        &self,
        graph_token: &AccessToken,
        max_age_days: u16,
        deadline: Instant,
    ) -> HuntingResult<DeviceInfoHuntingSummary> {
        let mut url = self.graph_origin.clone();
        url.set_path("/v1.0/security/runHuntingQuery");
        url.set_query(None);
        url.set_fragment(None);
        let body = json!({
            "Query": format!(
                "DeviceInfo | where Timestamp >= ago({max_age_days}d) | summarize totalDevices=dcount(DeviceId), unmanagedDevices=dcountif(DeviceId, OnboardingStatus in ('Can be onboarded', 'Unsupported', 'Insufficient info')), newestTimestamp=maxif(Timestamp, OnboardingStatus in ('Can be onboarded', 'Unsupported', 'Insufficient info'))"
            )
        });
        let bytes = match self
            .send_request(
                Method::POST,
                &url,
                graph_token,
                Some(&body),
                false,
                true,
                SourceError::EndpointNotFound,
                REQUEST_TIMEOUT,
                DEFAULT_MAX_BODY_BYTES,
                deadline,
            )
            .await
        {
            Ok(bytes) => bytes,
            Err(error @ (SourceError::Unauthorized | SourceError::Authentication)) => {
                return HuntingResult {
                    value: None,
                    permission_granted: None,
                    auth_error: Some(error),
                };
            }
            Err(
                SourceError::PermissionDenied
                | SourceError::ConsentMissing
                | SourceError::WrongAudience,
            ) => {
                return HuntingResult {
                    value: None,
                    permission_granted: Some(false),
                    auth_error: None,
                };
            }
            Err(_) => {
                return HuntingResult {
                    value: None,
                    permission_granted: None,
                    auth_error: None,
                };
            }
        };
        let value = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|parsed| {
                let row = parsed.get("results")?.as_array()?.first()?;
                let total_devices = row
                    .get("totalDevices")
                    .and_then(Value::as_u64)
                    .and_then(|value| u32::try_from(value).ok())?;
                let unmanaged_devices = row
                    .get("unmanagedDevices")
                    .and_then(Value::as_u64)
                    .and_then(|value| u32::try_from(value).ok())?;
                let newest_timestamp = row
                    .get("newestTimestamp")
                    .and_then(Value::as_str)
                    .and_then(parse_timestamp_str);
                Some(DeviceInfoHuntingSummary {
                    total_devices,
                    unmanaged_devices,
                    newest_timestamp,
                })
            });
        HuntingResult {
            value,
            permission_granted: Some(true),
            auth_error: None,
        }
    }

    /// Optional best-effort Microsoft Graph hunting query (`ThreatHunting.Read.All`) reading the
    /// newest `LastModifiedTime` from `DeviceTvmSoftwareVulnerabilitiesKB`. 403/404/429/5xx never
    /// degrade connector health, while HTTP 401 (`Unauthorized`/`Authentication`) is propagated via
    /// `auth_error`.
    pub async fn run_hunting_tvm_kb(
        &self,
        graph_token: &AccessToken,
        deadline: Instant,
    ) -> HuntingResult<DateTime<Utc>> {
        let mut url = self.graph_origin.clone();
        url.set_path("/v1.0/security/runHuntingQuery");
        url.set_query(None);
        url.set_fragment(None);
        let body = json!({
            "Query": "DeviceTvmSoftwareVulnerabilitiesKB | summarize LastModifiedTime=max(LastModifiedTime)"
        });
        let bytes = match self
            .send_request(
                Method::POST,
                &url,
                graph_token,
                Some(&body),
                false,
                true,
                SourceError::EndpointNotFound,
                REQUEST_TIMEOUT,
                DEFAULT_MAX_BODY_BYTES,
                deadline,
            )
            .await
        {
            Ok(bytes) => bytes,
            Err(error @ (SourceError::Unauthorized | SourceError::Authentication)) => {
                return HuntingResult {
                    value: None,
                    permission_granted: None,
                    auth_error: Some(error),
                };
            }
            Err(
                SourceError::PermissionDenied
                | SourceError::ConsentMissing
                | SourceError::WrongAudience,
            ) => {
                return HuntingResult {
                    value: None,
                    permission_granted: Some(false),
                    auth_error: None,
                };
            }
            Err(_) => {
                return HuntingResult {
                    value: None,
                    permission_granted: None,
                    auth_error: None,
                };
            }
        };
        let value = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|parsed| {
                let row = parsed.get("results")?.as_array()?.first()?;
                row.get("LastModifiedTime")
                    .or_else(|| row.get("lastModifiedTime"))
                    .and_then(Value::as_str)
                    .and_then(parse_timestamp_str)
            });
        HuntingResult {
            value,
            permission_granted: Some(true),
            auth_error: None,
        }
    }
}

fn parse_security_alerts(items: &[Value]) -> Result<Vec<SecurityAlert>, SourceError> {
    let mut alerts = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(SourceError::InvalidResponse);
        }
        let id = parse_required_id(item, &["id"]).ok_or(SourceError::InvalidResponse)?;
        let incident_id = parse_optional_id_string(item, &["incidentId"])?;
        let title = parse_optional_string(item, &["title"])?;
        let service_source = parse_optional_string(item, &["serviceSource"])?;
        let severity = parse_optional_string(item, &["severity"])?;
        let status = parse_optional_string(item, &["status"])?;
        let classification = parse_optional_string(item, &["classification"])?;
        let determination = parse_optional_string(item, &["determination"])?;
        let assigned_to = parse_optional_string(item, &["assignedTo"])?;
        let (created_date_time, created_date_time_unparseable) =
            parse_optional_timestamp_field(item.get("createdDateTime"));
        let (last_update_date_time, _) =
            parse_optional_timestamp_field(item.get("lastUpdateDateTime"));
        alerts.push(SecurityAlert {
            id,
            incident_id,
            title,
            service_source,
            severity,
            status,
            classification,
            determination,
            assigned_to,
            created_date_time,
            created_date_time_unparseable,
            last_update_date_time,
        });
    }
    Ok(alerts)
}

fn parse_security_incidents(
    items: &[Value],
    expand_alerts: bool,
) -> Result<Vec<SecurityIncident>, SourceError> {
    let mut incidents = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(SourceError::InvalidResponse);
        }
        let id = parse_required_id(item, &["id"]).ok_or(SourceError::InvalidResponse)?;
        let display_name = parse_optional_string(item, &["displayName"])?;
        let severity = parse_optional_string(item, &["severity"])?;
        let status = parse_optional_string(item, &["status"])?;
        let assigned_to = parse_optional_string(item, &["assignedTo"])?;
        let classification = parse_optional_string(item, &["classification"])?;
        let determination = parse_optional_string(item, &["determination"])?;
        let (created_date_time, created_date_time_unparseable) =
            parse_optional_timestamp_field(item.get("createdDateTime"));
        let (last_update_date_time, _) =
            parse_optional_timestamp_field(item.get("lastUpdateDateTime"));
        let incident_web_url = parse_optional_string(item, &["incidentWebUrl"])?;
        let alert_service_sources = if expand_alerts {
            match item.get("alerts") {
                Some(Value::Array(alerts)) => {
                    let mut sources = BTreeSet::new();
                    for alert in alerts {
                        if !alert.is_object() {
                            return Err(SourceError::InvalidResponse);
                        }
                        let source = parse_optional_string(alert, &["serviceSource"])?
                            .unwrap_or_else(|| "unknown".to_owned());
                        sources.insert(source);
                    }
                    Some(sources.into_iter().collect())
                }
                None | Some(Value::Null) => None,
                Some(_) => return Err(SourceError::InvalidResponse),
            }
        } else {
            None
        };
        let alerts_truncated = expand_alerts
            && item
                .get("alerts@odata.nextLink")
                .is_some_and(|value| !value.is_null());
        incidents.push(SecurityIncident {
            id,
            display_name,
            severity,
            status,
            assigned_to,
            classification,
            determination,
            created_date_time,
            created_date_time_unparseable,
            last_update_date_time,
            incident_web_url,
            alert_service_sources,
            alerts_truncated,
        });
    }
    Ok(incidents)
}

fn parse_scan_definitions(
    items: &[Value],
) -> Result<Vec<AuthenticatedScanDefinition>, SourceError> {
    let mut definitions = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(SourceError::InvalidResponse);
        }
        let id = parse_required_id(item, &["id", "Id"]).ok_or(SourceError::InvalidResponse)?;
        let scan_type = parse_optional_string(item, &["scanType", "ScanType"])?;
        let is_active = match item.get("isActive").or_else(|| item.get("IsActive")) {
            None | Some(Value::Null) => None,
            Some(Value::Bool(value)) => Some(*value),
            Some(_) => return Err(SourceError::InvalidResponse),
        };
        let (interval_in_hours, interval_in_hours_invalid) = match item
            .get("intervalInHours")
            .or_else(|| item.get("IntervalInHours"))
        {
            None | Some(Value::Null) => (None, false),
            Some(Value::Number(num)) => match num.as_u64().and_then(|v| u32::try_from(v).ok()) {
                Some(hours) => (Some(hours), false),
                None => (None, true),
            },
            Some(_) => (None, true),
        };
        let target_type = parse_optional_string(item, &["targetType", "TargetType"])?;
        // Deliberately ignore `scanAuthenticationParams`, SNMP community strings, SNMPv3 secrets,
        // `target`, and `scannerAgent` at the wire boundary.
        definitions.push(AuthenticatedScanDefinition {
            id,
            scan_type,
            is_active,
            interval_in_hours,
            interval_in_hours_invalid,
            target_type,
            history: Vec::new(),
            history_error: None,
        });
    }
    Ok(definitions)
}

fn parse_scan_history(
    items: &[Value],
    definition_id: &str,
) -> Result<Vec<AuthenticatedScanHistoryEntry>, SourceError> {
    let expected_id = definition_id.trim();
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(SourceError::InvalidResponse);
        }
        if let Some(row_id) = parse_optional_string(
            item,
            &[
                "ScanDefinitionIds",
                "scanDefinitionIds",
                "ScanDefinitionId",
                "scanDefinitionId",
            ],
        )? && !row_id.trim().eq_ignore_ascii_case(expected_id)
        {
            continue;
        }
        let (last_scanned, last_scanned_unparseable) = parse_optional_timestamp_field(
            item.get("LastScanned").or_else(|| item.get("lastScanned")),
        );
        let scan_status = parse_optional_string(item, &["ScanStatus", "scanStatus"])?;
        entries.push(AuthenticatedScanHistoryEntry {
            last_scanned,
            last_scanned_unparseable,
            scan_status,
        });
    }
    Ok(entries)
}

fn parse_vulnerability_entries(items: &[Value]) -> Result<Vec<VulnerabilityEntry>, SourceError> {
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_object() {
            return Err(SourceError::InvalidResponse);
        }
        let id = parse_required_id(item, &["id", "Id"]).ok_or(SourceError::InvalidResponse)?;
        let (published_on, _) = parse_optional_timestamp_field(
            item.get("publishedOn").or_else(|| item.get("PublishedOn")),
        );
        let updated_raw = item.get("updatedOn").or_else(|| item.get("UpdatedOn"));
        let (updated_on, updated_on_invalid) = match updated_raw {
            None | Some(Value::Null) => (None, true),
            Some(Value::String(raw)) => match parse_timestamp_str(raw) {
                Some(parsed) => (Some(parsed), false),
                None => (None, true),
            },
            Some(_) => (None, true),
        };
        entries.push(VulnerabilityEntry {
            id,
            published_on,
            updated_on,
            updated_on_invalid,
        });
    }
    Ok(entries)
}
