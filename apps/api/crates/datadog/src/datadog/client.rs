//! Read-only HTTP client for the Datadog API: API key validation (`GET /api/v1/validate`),
//! log index configuration (`GET /api/v1/logs/config/indexes`), log archives
//! (`GET /api/v2/logs/config/archives`), Cloud SIEM security monitoring rules
//! (`GET /api/v2/security_monitoring/rules`), and alerting monitors (`GET /api/v1/monitor`).
//!
//! API keys and Application keys stay in memory only: they are marked sensitive on HTTP headers,
//! redacted in `Debug`, and never persisted, returned, or logged.

use std::{
    collections::{HashMap, HashSet},
    fmt,
    time::Duration,
};

use chrono::Utc;
use open_compliance_connectors::http::retry_after_header;
use open_compliance_core::evidence_store::MAX_OBJECT_BYTES;
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{
    Client, Response, StatusCode,
    header::{self, HeaderMap, HeaderValue},
    redirect::Policy,
};
use serde::Deserialize;
use tokio::time::Instant;
use url::Url;

use super::rules::{ArchiveState, LogArchive, LogIndex, Monitor, SecurityRule, SourceError};

/// Official Datadog sites, site labels, and API origins verified from
/// `https://docs.datadoghq.com/getting_started/site.md` (read 2026-12-08).
pub(crate) const OFFICIAL_SITES: [(&str, &str, &str); 9] = [
    ("datadoghq.com", "US1", "https://api.datadoghq.com"),
    ("us3.datadoghq.com", "US3", "https://api.us3.datadoghq.com"),
    ("us5.datadoghq.com", "US5", "https://api.us5.datadoghq.com"),
    ("datadoghq.eu", "EU1", "https://api.datadoghq.eu"),
    ("ap1.datadoghq.com", "AP1", "https://api.ap1.datadoghq.com"),
    ("ap2.datadoghq.com", "AP2", "https://api.ap2.datadoghq.com"),
    ("uk1.datadoghq.com", "UK1", "https://api.uk1.datadoghq.com"),
    ("ddog-gov.com", "US1-FED", "https://api.ddog-gov.com"),
    (
        "us2.ddog-gov.com",
        "US2-FED",
        "https://api.us2.ddog-gov.com",
    ),
];

const HEADER_API_KEY: &str = "DD-API-KEY";
const HEADER_APP_KEY: &str = "DD-APPLICATION-KEY";
const HEADER_RATELIMIT_RESET: &str = "x-ratelimit-reset";

const VALIDATE_PATH: &str = "/api/v1/validate";
const INDEXES_PATH: &str = "/api/v1/logs/config/indexes";
const ARCHIVES_PATH: &str = "/api/v2/logs/config/archives";
const SECURITY_RULES_PATH: &str = "/api/v2/security_monitoring/rules";
const MONITORS_PATH: &str = "/api/v1/monitor";

/// Maximum response body size buffered from one Datadog HTTP call, matching the repository's
/// shared object/body cap (`evidence_store::MAX_OBJECT_BYTES`, 8 MiB).
pub(crate) const MAX_BODY_BYTES: usize = MAX_OBJECT_BYTES;

/// Maximum error response body bytes read for HTTP 403 classification, matching
/// `apps/api/crates/gitlab/src/gitlab/client.rs:50`.
const MAX_ERROR_BODY_BYTES: usize = 4_096;

pub(crate) use open_compliance_connectors::http_support::MAX_PAGES;

/// Maximum documented `page[size]` for `GET /api/v2/security_monitoring/rules`
/// (`https://docs.datadoghq.com/api/latest/security-monitoring/list-rules.md`, read 2026-12-08).
pub(crate) const SECURITY_RULES_PAGE_SIZE: usize = 100;

/// Documented default `page_size` when `page` is specified on `GET /api/v1/monitor`
/// (`https://docs.datadoghq.com/api/latest/monitors/get-all-monitors.md`, read 2026-12-08).
pub(crate) const MONITORS_PAGE_SIZE: usize = 100;

/// Largest integer representable exactly in IEEE 754 double precision (`Number.MAX_SAFE_INTEGER`,
/// `2^53 - 1`), matching the frontend's `isNonNegativeSafeInteger` decoder in
/// `apps/web/src/shared/decoders.ts`.
const MAX_SAFE_JSON_INTEGER: i64 = (1i64 << 53) - 1;

/// Validates an operator-configured `OPEN_COMPLIANCE_DATADOG_SITE` value against the nine official
/// Datadog site parameters and returns `(canonical_site, site_label, api_origin)`.
///
/// Rejects arbitrary hosts, schemes, paths, queries, fragments, ports, or userinfo so API keys
/// and Application keys can never be sent to an untrusted origin.
pub(crate) fn parse_site(value: &str) -> Option<(&'static str, &'static str, Url)> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (site, label, origin) = OFFICIAL_SITES
        .iter()
        .find(|(candidate, _, _)| candidate.eq_ignore_ascii_case(trimmed))?;
    let url = Url::parse(origin).ok()?;
    Some((*site, *label, url))
}

/// Returns the human-readable Datadog site label (such as `US1` or `EU1`) for an official site
/// parameter.
#[cfg(test)]
pub(crate) fn site_label(site: &str) -> Option<&'static str> {
    let trimmed = site.trim();
    OFFICIAL_SITES
        .iter()
        .find(|(candidate, _, _)| candidate.eq_ignore_ascii_case(trimmed))
        .map(|(_, label, _)| *label)
}

fn parse_sensitive_key(value: &str) -> Option<HeaderValue> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let mut header = HeaderValue::from_str(trimmed).ok()?;
    header.set_sensitive(true);
    Some(header)
}

/// Datadog Organization API key (`DD-API-KEY`) held in memory only; never prints or serializes.
pub struct ApiKey(HeaderValue);

impl fmt::Debug for ApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiKey(..)")
    }
}

impl ApiKey {
    /// Trims surrounding whitespace; rejects empty strings, control characters, or non-graphic
    /// bytes.
    pub fn new(value: &str) -> Option<Self> {
        parse_sensitive_key(value).map(Self)
    }
}

/// Datadog service-account Application key (`DD-APPLICATION-KEY`) held in memory only; never
/// prints or serializes.
pub struct AppKey(HeaderValue);

impl fmt::Debug for AppKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AppKey(..)")
    }
}

impl AppKey {
    /// Trims surrounding whitespace; rejects empty strings, control characters, or non-graphic
    /// bytes.
    pub fn new(value: &str) -> Option<Self> {
        parse_sensitive_key(value).map(Self)
    }
}

/// Why `GET /api/v1/validate` did not confirm the API key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidateError {
    /// Datadog refused the API key (`401`, `403`, or `{"valid": false}`).
    CredentialsRefused,
    /// HTTP 429 persisted beyond the retry budget or run deadline.
    RateLimited,
    /// Network failure, timeout, 5xx, redirect, or unreadable validate response.
    Unavailable,
}

/// One resource listing as far as it was read: the collected items and any error that stopped it.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endpoint {
    Identity,
    Indexes,
    Archives,
    SecurityRules,
    Monitors,
}

#[derive(Deserialize)]
struct ValidateResponse {
    valid: bool,
}

#[derive(Deserialize)]
struct DatadogErrorBody {
    #[serde(default)]
    errors: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct IndexesResponse {
    indexes: Option<Vec<RawIndex>>,
}

#[derive(Deserialize)]
struct RawIndex {
    name: String,
    #[serde(default)]
    filter: Option<RawIndexFilter>,
    #[serde(default)]
    num_retention_days: Option<i64>,
    #[serde(default)]
    num_flex_logs_retention_days: Option<i64>,
    #[serde(default)]
    is_rate_limited: Option<bool>,
}

#[derive(Deserialize)]
struct RawIndexFilter {
    #[serde(default)]
    query: Option<String>,
}

#[derive(Deserialize)]
struct ArchivesResponse {
    data: Option<Vec<RawArchive>>,
}

#[derive(Deserialize)]
struct RawArchive {
    id: String,
    #[serde(default)]
    attributes: Option<RawArchiveAttributes>,
}

#[derive(Deserialize)]
struct RawArchiveAttributes {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    destination: Option<RawArchiveDestination>,
    #[serde(default)]
    state: Option<String>,
}

/// Safe projection of Datadog log archive destinations. Intentionally omits `integration` so
/// cloud IAM identifiers or credentials are discarded during decoding and never stored.
#[derive(Deserialize)]
struct RawArchiveDestination {
    #[serde(rename = "type", default)]
    dest_type: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    storage_account: Option<String>,
    #[serde(default)]
    container: Option<String>,
    #[serde(default)]
    storage_class: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    encryption: Option<RawArchiveEncryption>,
}

#[derive(Deserialize)]
struct RawArchiveEncryption {
    #[serde(rename = "type", default)]
    enc_type: Option<String>,
}

#[derive(Deserialize)]
struct SecurityRulesPage {
    data: Option<Vec<RawSecurityRule>>,
    #[serde(default)]
    meta: Option<SecurityRulesMeta>,
}

#[derive(Deserialize)]
struct SecurityRulesMeta {
    #[serde(default)]
    page: Option<SecurityRulesPageMeta>,
}

#[derive(Deserialize)]
struct SecurityRulesPageMeta {
    #[serde(default)]
    total_count: Option<i64>,
    #[serde(default)]
    total_filtered_count: Option<i64>,
}

/// Flat object inside `GET /api/v2/security_monitoring/rules` `data[]`
/// (`https://docs.datadoghq.com/api/latest/security-monitoring/list-rules.md`, read 2026-12-08).
#[derive(Deserialize)]
struct RawSecurityRule {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "isEnabled", default)]
    is_enabled: Option<bool>,
    #[serde(rename = "isDeleted", default)]
    is_deleted: Option<bool>,
    #[serde(rename = "isDefault", default)]
    is_default: Option<bool>,
    #[serde(rename = "type", default)]
    rule_type: Option<String>,
    #[serde(default)]
    cases: Option<Vec<RawRuleCase>>,
    #[serde(rename = "thirdPartyCases", default)]
    third_party_cases: Option<Vec<RawRuleCase>>,
    #[serde(default)]
    options: Option<RawSecurityRuleOptions>,
}

#[derive(Deserialize)]
struct RawSecurityRuleOptions {
    #[serde(rename = "thirdPartyRuleOptions", default)]
    third_party_rule_options: Option<RawThirdPartyRuleOptions>,
}

#[derive(Deserialize)]
struct RawThirdPartyRuleOptions {
    #[serde(rename = "defaultStatus", default)]
    default_status: Option<String>,
}

#[derive(Deserialize)]
struct RawRuleCase {
    #[serde(default)]
    status: Option<String>,
    #[serde(rename = "customStatus", default)]
    custom_status: Option<String>,
}

#[derive(Deserialize)]
struct RawMonitor {
    id: i64,
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "type", default)]
    monitor_type: Option<String>,
    #[serde(default)]
    overall_state: Option<String>,
    #[serde(default)]
    priority: Option<i64>,
    #[serde(default)]
    deleted: Option<serde_json::Value>,
    #[serde(default)]
    draft_status: Option<String>,
    #[serde(default)]
    options: Option<RawMonitorOptions>,
}

#[derive(Deserialize)]
struct RawMonitorOptions {
    #[serde(default)]
    silenced: Option<HashMap<String, Option<i64>>>,
}

fn rate_limit_reset(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(HEADER_RATELIMIT_RESET)?.to_str().ok()?.trim();
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>()
        .ok()
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
}

/// Classifies an HTTP 403 Forbidden response body from a Datadog resource endpoint without ever
/// mistaking revoked credentials for missing RBAC permissions.
pub(crate) fn classify_forbidden(bytes: &[u8]) -> SourceError {
    let messages: Vec<String> = serde_json::from_slice::<DatadogErrorBody>(bytes)
        .ok()
        .and_then(|body| body.errors)
        .unwrap_or_default()
        .into_iter()
        .map(|message| message.to_ascii_lowercase())
        .collect();
    if messages.is_empty() {
        return SourceError::ForbiddenAmbiguous;
    }
    if messages.iter().any(|message| {
        message.contains("invalid api key")
            || message.contains("invalid application key")
            || message.contains("invalid app key")
            || message.contains("api key required")
            || message.contains("application key required")
            || message.contains("revoked")
            || message.contains("expired")
    }) {
        return SourceError::Authentication;
    }
    if messages.iter().any(|message| {
        message.contains("not enabled")
            || message.contains("not subscribed")
            || message.contains("entitlement")
            || message.contains("not included in your plan")
            || message.contains("upgrade")
            || message.contains("feature is not available")
    }) {
        return SourceError::PlanNotIncluded;
    }
    if messages.iter().any(|message| {
        message.contains("permission")
            || message.contains("scope")
            || message.contains("rbac")
            || message.contains("not authorized")
            || message.contains("missing_permission")
            || message.contains("logs_read_config")
            || message.contains("logs_read_archives")
            || message.contains("security_monitoring_rules_read")
            || message.contains("monitors_read")
    }) {
        return SourceError::PermissionDenied;
    }
    SourceError::ForbiddenAmbiguous
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        "info" => 4,
        _ => 5,
    }
}

fn extract_severities(
    cases: Option<&[RawRuleCase]>,
    third_party_cases: Option<&[RawRuleCase]>,
    default_status: Option<&str>,
) -> Vec<String> {
    let mut unique: Vec<String> = Vec::new();
    let iter = cases
        .into_iter()
        .flatten()
        .chain(third_party_cases.into_iter().flatten());
    for case in iter {
        let effective = case
            .custom_status
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                case.status
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
            });
        if let Some(status) = effective {
            let normalized = status.to_ascii_lowercase();
            if !unique.contains(&normalized) {
                unique.push(normalized);
            }
        }
    }
    if unique.is_empty()
        && let Some(status) = default_status
            .map(str::trim)
            .filter(|value| !value.is_empty())
    {
        unique.push(status.to_ascii_lowercase());
    }
    unique.sort_by(|a, b| {
        severity_rank(a)
            .cmp(&severity_rank(b))
            .then_with(|| a.cmp(b))
    });
    unique
}

fn parse_retention_days(raw: Option<i64>) -> Result<Option<u64>, SourceError> {
    match raw {
        None => Ok(None),
        Some(days) if !(0..=MAX_SAFE_JSON_INTEGER).contains(&days) => {
            Err(SourceError::InvalidResponse)
        }
        Some(days) => Ok(Some(days.unsigned_abs())),
    }
}

fn parse_archive_state(raw: Option<&str>) -> ArchiveState {
    match raw.map(str::trim) {
        Some(value) if value.eq_ignore_ascii_case("WORKING") => ArchiveState::Working,
        Some(value) if value.eq_ignore_ascii_case("WORKING_AUTH_LEGACY") => {
            ArchiveState::WorkingAuthLegacy
        }
        Some(value) if value.eq_ignore_ascii_case("FAILING") => ArchiveState::Failing,
        _ => ArchiveState::Unknown,
    }
}

fn format_archive_destination(dest: Option<&RawArchiveDestination>) -> (String, String) {
    let Some(dest) = dest else {
        return ("unknown".to_owned(), String::new());
    };
    let dest_type = dest
        .dest_type
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "unknown".to_owned());
    let path_suffix = dest
        .path
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|path| {
            if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/{path}")
            }
        })
        .unwrap_or_default();
    let base_target = match dest_type.as_str() {
        "s3" => dest
            .bucket
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|bucket| format!("s3://{bucket}{path_suffix}"))
            .unwrap_or_default(),
        "gcs" => dest
            .bucket
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|bucket| format!("gs://{bucket}{path_suffix}"))
            .unwrap_or_default(),
        "azure" => {
            let account = dest
                .storage_account
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let container = dest
                .container
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());
            match (account, container) {
                (Some(account), Some(container)) => format!("{account}/{container}{path_suffix}"),
                (Some(account), None) => format!("{account}{path_suffix}"),
                (None, Some(container)) => format!("{container}{path_suffix}"),
                (None, None) => String::new(),
            }
        }
        _ => dest
            .bucket
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|bucket| format!("{bucket}{path_suffix}"))
            .unwrap_or_default(),
    };
    let mut extras = Vec::new();
    if let Some(storage_class) = dest
        .storage_class
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        extras.push(storage_class.to_owned());
    }
    if let Some(region) = dest
        .region
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        extras.push(region.to_owned());
    }
    if let Some(encryption) = dest
        .encryption
        .as_ref()
        .and_then(|enc| enc.enc_type.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        extras.push(encryption.to_owned());
    }
    let target = if extras.is_empty() {
        base_target
    } else if base_target.is_empty() {
        extras.join(", ")
    } else {
        format!("{base_target} ({})", extras.join(", "))
    };
    (dest_type, target)
}

/// Streams a response body in chunks under `deadline` with a hard byte cap (`max_bytes`).
/// When `truncate` is `false`, exceeding the effective limit fails with
/// `SourceError::ResponseTooLarge`; when `truncate` is `true` (error body classification),
/// streaming stops once `min(deployment_limit, max_bytes)` arrive.
async fn read_capped_body(
    response: Response,
    max_bytes: usize,
    deadline: Instant,
    truncate: bool,
    rate_limited: bool,
) -> Result<Vec<u8>, SourceError> {
    let result = if truncate {
        open_compliance_core::connector_response_limit::read_response_prefix(
            response,
            Some(deadline),
            max_bytes,
        )
        .await
    } else {
        open_compliance_core::connector_response_limit::read_response_body(
            response,
            Some(deadline),
            Some(max_bytes),
        )
        .await
    };
    match result {
        Ok(bytes) => Ok(bytes),
        Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
            Err(SourceError::ResponseTooLarge)
        }
        Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut)
            if rate_limited =>
        {
            Err(SourceError::RateLimited)
        }
        Err(
            open_compliance_core::connector_response_limit::BodyReadError::TimedOut
            | open_compliance_core::connector_response_limit::BodyReadError::Transport,
        ) => Err(SourceError::Unavailable),
    }
}

fn subsequent_page_error(error: SourceError) -> SourceError {
    match error {
        SourceError::RateLimited
        | SourceError::Authentication
        | SourceError::PermissionDenied
        | SourceError::ForbiddenAmbiguous
        | SourceError::ResponseTooLarge => error,
        SourceError::PlanNotIncluded
        | SourceError::PaginationGap
        | SourceError::Unavailable
        | SourceError::InvalidResponse => SourceError::PaginationGap,
    }
}

/// The Datadog REST API at one verified site origin.
pub struct Datadog {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
    max_body_bytes: usize,
    max_pages: usize,
}

impl fmt::Debug for Datadog {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Datadog")
            .field("origin", &self.origin.origin().ascii_serialization())
            .finish_non_exhaustive()
    }
}

impl super::Config {
    /// Best-effort account metadata only. Provider responses and credentials stay local.
    pub async fn verified_account(&self) -> Option<String> {
        self.account_for(self.active_credential().await?).await
    }

    pub(super) async fn active_credential(&self) -> Option<(ApiKey, AppKey)> {
        open_compliance_connectors::saved_settings::secret_pair(
            open_compliance_connectors::connector_contract::Provider::Datadog,
            (super::API_KEY_FILE, &self.api_key_file),
            (super::APP_KEY_FILE, &self.app_key_file),
            |a, b| Some((ApiKey::new(a)?, AppKey::new(b)?)),
        )
        .await
    }

    pub async fn accepts_replacement(
        &self,
        candidate: &open_compliance_connectors::saved_settings::Candidate<'_>,
        expected: &str,
    ) -> bool {
        let Some(value) = candidate.pair(super::API_KEY_FILE, super::APP_KEY_FILE, |a, b| {
            Some((ApiKey::new(a)?, AppKey::new(b)?))
        }) else {
            return false;
        };
        self.account_for(value).await.as_deref() == Some(expected)
    }

    async fn account_for(&self, (api, app): (ApiKey, AppKey)) -> Option<String> {
        let until = super::deadline();
        let url = self.datadog.endpoint_url("/api/v2/current_user");
        let bytes = self
            .datadog
            .fetch_json(url, Endpoint::Identity, &api, &app, until)
            .await
            .ok()?;
        let reply: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let org = reply.pointer("/data/relationships/org/data")?;
        (org["type"] == "orgs").then_some(())?;
        Some(org["id"].as_str()?.to_owned())
    }
}

impl Datadog {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            backoff_unit: BACKOFF_UNIT,
            max_body_bytes: MAX_BODY_BYTES,
            max_pages: MAX_PAGES,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn wait_for_retry(&self, headers: &HeaderMap, retries: u32) -> Duration {
        rate_limit_reset(headers)
            .or_else(|| retry_after_header(headers, Utc::now()).filter(|wait| !wait.is_zero()))
            .unwrap_or_else(|| self.backoff_unit * 2u32.pow(retries))
    }

    fn endpoint_url(&self, path: &str) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.set_query(None);
        url
    }

    fn security_rules_url(&self, page_number: usize) -> Url {
        let mut url = self.endpoint_url(SECURITY_RULES_PATH);
        {
            let mut pairs = url.query_pairs_mut();
            let size = SECURITY_RULES_PAGE_SIZE.to_string();
            let page = page_number.to_string();
            pairs.append_pair("page[size]", &size);
            pairs.append_pair("page[number]", &page);
        }
        url
    }

    fn monitors_url(&self, page_number: usize) -> Url {
        let mut url = self.endpoint_url(MONITORS_PATH);
        {
            let mut pairs = url.query_pairs_mut();
            let page = page_number.to_string();
            let size = MONITORS_PAGE_SIZE.to_string();
            pairs.append_pair("page", &page);
            pairs.append_pair("page_size", &size);
        }
        url
    }

    /// Verifies the Datadog API key via `GET /api/v1/validate` (`DD-API-KEY` header only).
    pub async fn validate_api_key(
        &self,
        api_key: &ApiKey,
        deadline: Instant,
    ) -> Result<(), ValidateError> {
        let url = self.endpoint_url(VALIDATE_PATH);
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            if deadline <= Instant::now() {
                return Err(if rate_limited {
                    ValidateError::RateLimited
                } else {
                    ValidateError::Unavailable
                });
            }
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(HEADER_API_KEY, api_key.0.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(ValidateError::Unavailable),
                Err(_) if rate_limited => return Err(ValidateError::RateLimited),
                Err(_) => return Err(ValidateError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    let bytes = read_capped_body(
                        response,
                        self.max_body_bytes,
                        deadline,
                        false,
                        rate_limited,
                    )
                    .await
                    .map_err(|error| match error {
                        SourceError::RateLimited => ValidateError::RateLimited,
                        _ => ValidateError::Unavailable,
                    })?;
                    let parsed: ValidateResponse =
                        serde_json::from_slice(&bytes).map_err(|_| ValidateError::Unavailable)?;
                    return if parsed.valid {
                        Ok(())
                    } else {
                        Err(ValidateError::CredentialsRefused)
                    };
                }
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    return Err(ValidateError::CredentialsRefused);
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(ValidateError::RateLimited);
                    }
                    let wait = self.wait_for_retry(response.headers(), retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(ValidateError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(ValidateError::Unavailable),
            }
        }
    }

    async fn fetch_json(
        &self,
        url: Url,
        endpoint: Endpoint,
        api_key: &ApiKey,
        app_key: &AppKey,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            if deadline <= Instant::now() {
                return Err(if rate_limited {
                    SourceError::RateLimited
                } else {
                    SourceError::Unavailable
                });
            }
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(HEADER_API_KEY, api_key.0.clone())
                .header(HEADER_APP_KEY, app_key.0.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    return read_capped_body(
                        response,
                        self.max_body_bytes,
                        deadline,
                        false,
                        rate_limited,
                    )
                    .await;
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => {
                    let bytes = read_capped_body(
                        response,
                        MAX_ERROR_BODY_BYTES,
                        deadline,
                        true,
                        rate_limited,
                    )
                    .await
                    .unwrap_or_default();
                    return Err(classify_forbidden(&bytes));
                }
                StatusCode::NOT_FOUND => {
                    return Err(match endpoint {
                        Endpoint::Indexes | Endpoint::Archives | Endpoint::SecurityRules => {
                            SourceError::PlanNotIncluded
                        }
                        Endpoint::Monitors | Endpoint::Identity => SourceError::Unavailable,
                    });
                }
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

    /// Reads all log indexes via `GET /api/v1/logs/config/indexes` (`logs_read_config`).
    pub async fn list_indexes(
        &self,
        api_key: &ApiKey,
        app_key: &AppKey,
        deadline: Instant,
    ) -> Listing<LogIndex> {
        let url = self.endpoint_url(INDEXES_PATH);
        let bytes = match self
            .fetch_json(url, Endpoint::Indexes, api_key, app_key, deadline)
            .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        let parsed: IndexesResponse = match serde_json::from_slice(&bytes) {
            Ok(parsed) => parsed,
            Err(_) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                };
            }
        };
        let Some(raw_indexes) = parsed.indexes else {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::InvalidResponse),
            };
        };
        let mut items = Vec::with_capacity(raw_indexes.len());
        let mut seen_names = HashSet::with_capacity(raw_indexes.len());
        for raw in raw_indexes {
            let name = raw.name.trim();
            if name.is_empty() || !seen_names.insert(name.to_owned()) {
                return Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                };
            }
            let Ok(standard) = parse_retention_days(raw.num_retention_days) else {
                return Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                };
            };
            let Ok(flex) = parse_retention_days(raw.num_flex_logs_retention_days) else {
                return Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                };
            };
            let filter_query = raw
                .filter
                .and_then(|filter| filter.query)
                .map(|query| query.trim().to_owned())
                .filter(|query| !query.is_empty());
            items.push(LogIndex {
                name: name.to_owned(),
                filter_query,
                standard_retention_days: standard,
                flex_retention_days: flex,
                is_rate_limited: raw.is_rate_limited.unwrap_or(false),
            });
        }
        Listing { items, error: None }
    }

    /// Reads all log archives via `GET /api/v2/logs/config/archives` (`logs_read_archives`).
    pub async fn list_archives(
        &self,
        api_key: &ApiKey,
        app_key: &AppKey,
        deadline: Instant,
    ) -> Listing<LogArchive> {
        let url = self.endpoint_url(ARCHIVES_PATH);
        let bytes = match self
            .fetch_json(url, Endpoint::Archives, api_key, app_key, deadline)
            .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        let parsed: ArchivesResponse = match serde_json::from_slice(&bytes) {
            Ok(parsed) => parsed,
            Err(_) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                };
            }
        };
        let Some(raw_archives) = parsed.data else {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::InvalidResponse),
            };
        };
        let mut items = Vec::with_capacity(raw_archives.len());
        let mut seen_ids = HashSet::with_capacity(raw_archives.len());
        for raw in raw_archives {
            let id = raw.id.trim();
            if id.is_empty() || !seen_ids.insert(id.to_owned()) {
                return Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                };
            }
            let attributes = raw.attributes.unwrap_or(RawArchiveAttributes {
                name: None,
                query: None,
                destination: None,
                state: None,
            });
            let name = attributes
                .name
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(id)
                .to_owned();
            let query = attributes
                .query
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            let (destination_type, destination_target) =
                format_archive_destination(attributes.destination.as_ref());
            let state = parse_archive_state(attributes.state.as_deref());
            items.push(LogArchive {
                id: id.to_owned(),
                name,
                destination_type,
                destination_target,
                query,
                state,
            });
        }
        Listing { items, error: None }
    }

    /// Pages through `GET /api/v2/security_monitoring/rules` (`security_monitoring_rules_read`)
    /// with `page[size]=100&page[number]=0..`.
    pub async fn list_security_rules(
        &self,
        api_key: &ApiKey,
        app_key: &AppKey,
        deadline: Instant,
    ) -> Listing<SecurityRule> {
        let mut items = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut expected_total: Option<usize> = None;
        let mut page_number = 0usize;

        loop {
            let first = page_number == 0;
            let url = self.security_rules_url(page_number);
            let bytes = match self
                .fetch_json(url, Endpoint::SecurityRules, api_key, app_key, deadline)
                .await
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(if first {
                            error
                        } else {
                            subsequent_page_error(error)
                        }),
                    };
                }
            };
            let page: SecurityRulesPage = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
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
            };
            let Some(raw_rules) = page.data else {
                return Listing {
                    items,
                    error: Some(if first {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    }),
                };
            };
            if let Some(meta_page) = page.meta.as_ref().and_then(|meta| meta.page.as_ref()) {
                for count in [meta_page.total_count, meta_page.total_filtered_count]
                    .into_iter()
                    .flatten()
                {
                    if count < 0 {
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
                let raw_total = match (meta_page.total_filtered_count, meta_page.total_count) {
                    (Some(filtered), Some(total)) if filtered == 0 && total > 0 => Some(total),
                    (Some(filtered), _) => Some(filtered),
                    (None, Some(total)) => Some(total),
                    (None, None) => None,
                };
                if let Some(total) = raw_total {
                    let Ok(total) = usize::try_from(total) else {
                        return Listing {
                            items,
                            error: Some(if first {
                                SourceError::InvalidResponse
                            } else {
                                SourceError::PaginationGap
                            }),
                        };
                    };
                    // The largest total stands: a record deleted between pages lowers the next one and
                    // moves a record not read yet onto a page already read.
                    expected_total = expected_total.max(Some(total));
                }
            }

            let page_len = raw_rules.len();
            let seen_before = seen_ids.len();
            for raw in raw_rules {
                let id = raw.id.trim();
                if id.is_empty() {
                    return Listing {
                        items: if first { Vec::new() } else { items },
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
                // A rule added meanwhile moved this one onto the next page; it is read already.
                if !seen_ids.insert(id.to_owned()) {
                    continue;
                }
                let name = raw
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .unwrap_or(id)
                    .to_owned();
                let rule_type = raw
                    .rule_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .unwrap_or("unknown")
                    .to_owned();
                let default_status = raw
                    .options
                    .as_ref()
                    .and_then(|options| options.third_party_rule_options.as_ref())
                    .and_then(|third_party| third_party.default_status.as_deref());
                let severities = extract_severities(
                    raw.cases.as_deref(),
                    raw.third_party_cases.as_deref(),
                    default_status,
                );
                items.push(SecurityRule {
                    id: id.to_owned(),
                    name,
                    is_enabled: raw.is_enabled.unwrap_or(false),
                    is_deleted: raw.is_deleted.unwrap_or(false),
                    is_default: raw.is_default.unwrap_or(false),
                    rule_type,
                    severities,
                });
            }

            if let Some(total) = expected_total {
                if seen_ids.len() == total {
                    return Listing { items, error: None };
                }
                let nothing_new = seen_ids.len() == seen_before;
                if seen_ids.len() > total || nothing_new || page_len < SECURITY_RULES_PAGE_SIZE {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
            } else if page_len < SECURITY_RULES_PAGE_SIZE {
                return Listing { items, error: None };
            }

            if page_number + 1 >= self.max_pages {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            page_number += 1;
        }
    }

    /// Pages through `GET /api/v1/monitor` (`monitors_read`) with `page=0..&page_size=100`.
    pub async fn list_monitors(
        &self,
        api_key: &ApiKey,
        app_key: &AppKey,
        deadline: Instant,
    ) -> Listing<Monitor> {
        let mut items = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut page_number = 0usize;
        // The pages before the last are read once more. Datadog states no total, and a monitor
        // deleted while the pages were read moved one not read yet onto an earlier page: a
        // monitor that is new there was missed.
        let mut last_page: Option<usize> = None;
        let mut missed = false;

        loop {
            if last_page == Some(page_number) {
                return Listing {
                    items,
                    error: missed.then_some(SourceError::PaginationGap),
                };
            }
            let first = page_number == 0 && last_page.is_none();
            let url = self.monitors_url(page_number);
            let bytes = match self
                .fetch_json(url, Endpoint::Monitors, api_key, app_key, deadline)
                .await
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(if first {
                            error
                        } else {
                            subsequent_page_error(error)
                        }),
                    };
                }
            };
            let raw_monitors: Vec<RawMonitor> = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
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
            };
            let page_len = raw_monitors.len();
            let seen_before = seen_ids.len();
            for raw in raw_monitors {
                if !seen_ids.insert(raw.id) {
                    continue;
                }
                missed |= last_page.is_some();
                let name = raw
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("Monitor {}", raw.id));
                let monitor_type = raw
                    .monitor_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .unwrap_or("unknown")
                    .to_owned();
                let is_deleted = raw.deleted.as_ref().is_some_and(|value| !value.is_null());
                let is_draft = raw
                    .draft_status
                    .as_deref()
                    .is_some_and(|status| status.trim().eq_ignore_ascii_case("draft"));
                let (muted_all_indefinitely, muted_all_until) = match raw
                    .options
                    .and_then(|options| options.silenced)
                    .and_then(|mut silenced| silenced.remove("*"))
                {
                    Some(None) => (true, None),
                    Some(Some(timestamp)) => (false, Some(timestamp)),
                    None => (false, None),
                };
                items.push(Monitor {
                    id: raw.id,
                    name,
                    monitor_type,
                    overall_state: raw.overall_state,
                    priority: raw.priority,
                    is_deleted,
                    is_draft,
                    muted_all_indefinitely,
                    muted_all_until,
                });
            }

            if last_page.is_some() {
                page_number += 1;
                continue;
            }
            if page_len < MONITORS_PAGE_SIZE {
                last_page = Some(page_number);
                page_number = 0;
                continue;
            }
            if seen_ids.len() == seen_before || page_number + 1 >= self.max_pages {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            page_number += 1;
        }
    }
}
