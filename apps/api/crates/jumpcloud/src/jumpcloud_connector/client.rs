//! Read-only HTTP client for JumpCloud v1, v2 and Directory Insights APIs.
//!
//! Sources (read 2026-12-07):
//! - JumpCloud API v1 OpenAPI 3.1.0: `https://docs.jumpcloud.com/api/1.0/index.yaml`
//! - JumpCloud API v2 OpenAPI 3.1.0: `https://docs.jumpcloud.com/api/2.0/index.yaml`
//! - JumpCloud Directory Insights API 1.0: `https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml`
//!
//! Every request sends the administrator API key in the `x-api-key` header (marked sensitive so it
//! never logs). For multi-tenant MSP administrators, org-scoped endpoints also send the target
//! organisation ID in `x-org-id`; provider-scoped endpoints that do not support `x-org-id`
//! (`GET /api/v2/providers/{provider_id}/administrators`) omit it. No write endpoint is ever
//! called (`POST /insights/directory/v1/events/count` is a read-only count query).

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_connectors::http_support::deserialize_optional_timestamp;
use reqwest::{Client, Method, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroize;

use super::rules::{
    Administrator, BitlockerVolume, DirectoryInsightsPremium, DirectoryInsightsStatus,
    DiskEncryptionVolume, ManagedSystem, MfaEnrollment, Organization, SourceError, SystemFde,
    SystemProtection, SystemUser, UserMfa,
};
use open_compliance_core::http_defaults::REQUEST_TIMEOUT;

/// JumpCloud US Console API base (v1 `/api/...`, v2 `/api/v2/...`;
/// `https://docs.jumpcloud.com/api/1.0/index.yaml` `servers`, `x-jc-region: us`).
pub(crate) const API_ORIGIN_US: &str = "https://console.jumpcloud.com";
/// JumpCloud EU Console API base
/// (`https://docs.jumpcloud.com/api/1.0/index.yaml` `servers`, `x-jc-region: eu`).
pub(crate) const API_ORIGIN_EU: &str = "https://console.eu.jumpcloud.com";
/// JumpCloud IN Console API base
/// (`https://docs.jumpcloud.com/api/1.0/index.yaml` `servers`, `x-jc-region: in`).
pub(crate) const API_ORIGIN_IN: &str = "https://console.in.jumpcloud.com";

/// JumpCloud US Directory Insights API base
/// (`https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml` `servers`, `x-jc-region: us`:
/// `https://api.jumpcloud.com/insights/directory/v1`).
pub(crate) const INSIGHTS_ORIGIN_US: &str = "https://api.jumpcloud.com";
/// JumpCloud EU Directory Insights API base
/// (`https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml` `servers`, `x-jc-region: eu`:
/// `https://api.eu.jumpcloud.com/insights/directory/v1`).
pub(crate) const INSIGHTS_ORIGIN_EU: &str = "https://api.eu.jumpcloud.com";
/// JumpCloud IN Directory Insights API base
/// (`https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml` `servers`, `x-jc-region: in`:
/// `https://api.in.jumpcloud.com/insights/directory/v1`).
pub(crate) const INSIGHTS_ORIGIN_IN: &str = "https://api.in.jumpcloud.com";

/// Maximum page size documented by JumpCloud's v1 and v2 OpenAPI specifications (`trait_limit_limit`:
/// `"The number of records to return at once. Limited to 100."`, default `10`):
/// - `GET /api/organizations` (`https://docs.jumpcloud.com/api/1.0/index.yaml`,
///   `operationId: organization_list`, `#/components/parameters/trait_limit_limit`)
/// - `GET /api/v2/providers/{provider_id}/administrators`
///   (`https://docs.jumpcloud.com/api/2.0/index.yaml`, `operationId: providers_listAdministrators`,
///   `#/components/parameters/trait_limit_limit`)
/// - `GET /api/systemusers` (`https://docs.jumpcloud.com/api/1.0/index.yaml`,
///   `operationId: systemusers_list`; its inline `limit` parameter defaults to 10 without
///   specifying a different cap and shares the v1 spec's `#/components/parameters/trait_limit_limit`
///   maximum of 100 also referenced by `POST /api/search/systemusers`).
pub(crate) const MAX_PAGE_LIMIT: usize = 100;

/// Maximum page size documented by JumpCloud's v2 OpenAPI specification for System Insights
/// endpoints (`https://docs.jumpcloud.com/api/2.0/index.yaml`,
/// `#/components/parameters/trait_systemInsightsLimit_limit`: `minimum: 0`, `maximum: 10000`,
/// `default: 10`).
pub(crate) const SYSTEM_INSIGHTS_PAGE_LIMIT: usize = 10_000;

/// Deterministic multi-column sort for `GET /api/v2/systeminsights/disk_encryption`
/// (`https://docs.jumpcloud.com/api/2.0/index.yaml`, `trait_systemInsightsSort_sort`,
/// `style: form, explode: false`), matching the composite volume identity `(system_id, name, uuid)`.
pub(crate) const DISK_ENCRYPTION_SORT: &str = "system_id,name,uuid";

/// Deterministic multi-column sort for `GET /api/v2/systeminsights/bitlocker_info`
/// (`https://docs.jumpcloud.com/api/2.0/index.yaml`, `trait_systemInsightsSort_sort`,
/// `style: form, explode: false`), matching the composite volume identity
/// `(system_id, device_id, drive_letter, persistent_volume_id)`.
pub(crate) const BITLOCKER_SORT: &str = "system_id,device_id,drive_letter,persistent_volume_id";

/// System Insights table of the macOS application firewall, one row per Mac.
pub(crate) const ALF_PATH: &str = "api/v2/systeminsights/alf";

/// System Insights table of Windows Security Center, one row per Windows computer.
pub(crate) const SECURITY_CENTER_PATH: &str = "api/v2/systeminsights/windows_security_center";

/// Deterministic sort for the System Insights tables that hold one row per computer.
pub(crate) const SYSTEM_SORT: &str = "system_id";

/// Retention window documented by JumpCloud's Directory Insights 1.0 OpenAPI spec
/// (`https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml`, Data Retention:
/// `"JumpCloud stores event logs for 90 days and removes logs older than the retention period."`).
pub(crate) const DIRECTORY_INSIGHTS_RETENTION_DAYS: i64 = 90;

/// Exponential backoff schedule for HTTP 429 responses whose `Retry-After` is absent, unreadable,
/// or asks for no wait (`0` or a past HTTP-date): the shared connector schedule, first retry
/// waits 1 second, doubling up to 4 times (16 s) for at most `BACKOFF_DOUBLINGS + 1` retries
/// before stopping as [`SourceError::RateLimited`].
pub(crate) use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};

/// Maximum accepted API key length (defensive bound; JumpCloud keys are 40-char hex strings).
const MAX_API_KEY_LENGTH: usize = 4096;

/// Maximum accepted JumpCloud organisation / provider / user identifier length.
const MAX_ID_LENGTH: usize = 128;

/// Header carrying the JumpCloud administrator API key.
const API_KEY_HEADER: &str = "x-api-key";
/// Header carrying the organisation ID for multi-tenant (MSP) administrators.
const ORG_ID_HEADER: &str = "x-org-id";

/// A JumpCloud API key. Its value never prints and is zeroed on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl fmt::Debug for ApiKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ApiKey(..)")
    }
}

impl Drop for ApiKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ApiKey {
    /// Parses a JumpCloud API key: non-empty ASCII printable graphic characters, no whitespace or
    /// control characters.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        (!value.is_empty()
            && value.len() <= MAX_API_KEY_LENGTH
            && value.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(value.to_owned()))
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn from_opened(plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain).ok().and_then(Self::parse)
    }

    fn header_value(&self) -> Result<header::HeaderValue, SourceError> {
        let mut value =
            header::HeaderValue::from_str(&self.0).map_err(|_| SourceError::Authentication)?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// Validates a JumpCloud identifier (organisation `_id`, provider ID, or system user `_id`).
/// Rejects empty strings, leading or trailing whitespace, strings longer than [`MAX_ID_LENGTH`],
/// and any byte other than ASCII alphanumerics, `-`, or `_`.
pub(crate) fn valid_jumpcloud_id(value: &str) -> bool {
    (1..=MAX_ID_LENGTH).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Result of a paginated listing: items read before stopping, plus any error.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Listing<T> {
    pub(crate) items: Vec<T>,
    pub(crate) error: Option<SourceError>,
}

/// Summary record returned by `GET /api/organizations`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrgSummary {
    pub(crate) id: String,
    pub(crate) display_name: String,
}

/// Outcome of the Directory Insights count probe (`POST /insights/directory/v1/events/count`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InsightsProbe {
    pub(crate) event_count: Option<usize>,
    pub(crate) error: Option<SourceError>,
}

/// Why a single JumpCloud request failed, with an optional `Retry-After` duration on HTTP 429.
struct Refusal {
    error: SourceError,
    retry_after: Option<Duration>,
    timed_out: bool,
}

impl From<SourceError> for Refusal {
    fn from(error: SourceError) -> Self {
        Self {
            error,
            retry_after: None,
            timed_out: false,
        }
    }
}

/// Resolves a JumpCloud record's `_id` / `id` pair: accepts either field alone or both when
/// equal, and rejects missing, invalid, or conflicting values. JumpCloud v1/v2 payloads can carry
/// `_id`, `id`, or both (for example, `https://docs.jumpcloud.com/api/2.0/index.yaml` defines `id`
/// on `#/components/schemas/Administrator` while its `providers_listAdministrators` response
/// example returns `_id`).
fn resolve_record_id(
    underscore_id: Option<String>,
    id: Option<String>,
) -> Result<String, SourceError> {
    let resolved = match (underscore_id, id) {
        (Some(a), Some(b)) if a == b => a,
        (Some(_), Some(_)) => return Err(SourceError::InvalidResponse),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return Err(SourceError::InvalidResponse),
    };
    if !valid_jumpcloud_id(&resolved) {
        return Err(SourceError::InvalidResponse);
    }
    Ok(resolved)
}

/// Required `results` array on paginated responses (matching sibling `entra/source.rs` and
/// `hr/rippling/client.rs`): an HTTP 200 payload missing `results` fails closed as
/// [`SourceError::InvalidResponse`] (or [`SourceError::PaginationGap`] after page 1).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrganizationsPage {
    results: Vec<RawOrgSummary>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrgSummary {
    #[serde(default, rename = "_id")]
    underscore_id: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrganizationDetail {
    #[serde(default, rename = "_id")]
    underscore_id: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    settings: Option<RawOrganizationSettings>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrganizationSettings {
    #[serde(default, rename = "requireAdminMFA")]
    require_admin_mfa: Option<bool>,
    #[serde(default)]
    features: Option<RawOrganizationFeatures>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrganizationFeatures {
    #[serde(default)]
    directory_insights: Option<RawDirectoryInsightsFeature>,
    #[serde(default)]
    directory_insights_premium: Option<RawDirectoryInsightsPremium>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDirectoryInsightsFeature {
    #[serde(default)]
    enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDirectoryInsightsPremium {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    updated_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAdministratorsPage {
    #[serde(default)]
    total_count: Option<usize>,
    results: Vec<RawAdministrator>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAdministrator {
    #[serde(default, rename = "_id")]
    underscore_id: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    role_name: Option<String>,
    #[serde(default)]
    role_names: Option<Vec<String>>,
    #[serde(default)]
    suspended: bool,
    #[serde(default)]
    enable_multi_factor: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSystemUsersPage {
    #[serde(default)]
    total_count: Option<usize>,
    results: Vec<RawSystemUser>,
}

#[derive(Deserialize)]
struct RawSystemUser {
    #[serde(default, rename = "_id")]
    underscore_id: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    activated: Option<bool>,
    #[serde(default)]
    suspended: bool,
    #[serde(default)]
    mfa: Option<RawUserMfa>,
    #[serde(default)]
    totp_enabled: Option<bool>,
    #[serde(default)]
    enable_user_portal_multifactor: Option<bool>,
    #[serde(default, rename = "mfaEnrollment")]
    mfa_enrollment: Option<RawMfaEnrollment>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawUserMfa {
    #[serde(default)]
    configured: Option<bool>,
    #[serde(default)]
    exclusion: Option<bool>,
    #[serde(default)]
    exclusion_until: Option<String>,
    #[serde(default)]
    exclusion_days: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMfaEnrollment {
    #[serde(default)]
    totp_status: Option<String>,
    #[serde(default)]
    web_authn_status: Option<String>,
    #[serde(default)]
    push_status: Option<String>,
    #[serde(default)]
    sms_status: Option<String>,
    #[serde(default)]
    overall_status: Option<String>,
    #[serde(default)]
    jc_go_status: Option<String>,
}

fn trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSystemsPage {
    #[serde(default)]
    total_count: Option<usize>,
    results: Vec<RawSystem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSystem {
    #[serde(default, rename = "_id")]
    underscore_id: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    serial_number: Option<String>,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    os_version_detail: Option<RawOsVersionDetail>,
    #[serde(default)]
    active: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    last_contact: Option<DateTime<Utc>>,
    #[serde(default)]
    fde: Option<RawSystemFde>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOsVersionDetail {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    os_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSystemFde {
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    key_present: Option<bool>,
}

#[derive(Deserialize)]
struct RawDiskEncryptionRow {
    #[serde(default)]
    system_id: Option<String>,
    #[serde(default)]
    encrypted: Option<i64>,
    #[serde(default)]
    encryption_status: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "type")]
    volume_type: Option<String>,
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    collection_time: Option<String>,
}

#[derive(Deserialize)]
struct RawAlfRow {
    #[serde(default)]
    system_id: Option<String>,
    #[serde(default)]
    global_state: Option<i64>,
    #[serde(default)]
    collection_time: Option<String>,
}

#[derive(Deserialize)]
struct RawSecurityCenterRow {
    #[serde(default)]
    system_id: Option<String>,
    #[serde(default)]
    firewall: Option<String>,
    #[serde(default)]
    antivirus: Option<String>,
    #[serde(default)]
    collection_time: Option<String>,
}

/// Whether osquery's `alf.global_state` says the macOS application firewall is on: 0 is off, 1 on
/// with exceptions, 2 on for all incoming connections. Any other value says nothing.
/// Source: <https://osquery.io/schema/current/#alf>
fn alf_firewall_on(global_state: i64) -> Option<bool> {
    match global_state {
        0 => Some(false),
        1 | 2 => Some(true),
        _ => None,
    }
}

/// Whether osquery's `windows_security_center` says a kind of protection is healthy. `Good` is on;
/// `Poor` and `Snoozed` leave the computer unprotected; `Not Monitored` and `Error` say nothing.
/// Source: <https://osquery.io/schema/current/#windows_security_center>
fn security_center_on(health: &str) -> Option<bool> {
    match health.trim().to_ascii_lowercase().as_str() {
        "good" => Some(true),
        "poor" | "snoozed" => Some(false),
        _ => None,
    }
}

#[derive(Deserialize)]
struct RawBitlockerRow {
    #[serde(default)]
    system_id: Option<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    persistent_volume_id: Option<String>,
    #[serde(default)]
    drive_letter: Option<String>,
    #[serde(default)]
    protection_status: Option<i64>,
    #[serde(default)]
    conversion_status: Option<i64>,
    #[serde(default)]
    percentage_encrypted: Option<i64>,
    #[serde(default)]
    encryption_method: Option<String>,
    #[serde(default)]
    collection_time: Option<String>,
}

/// Minimal request body for `POST /insights/directory/v1/events/count`
/// (`https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml`,
/// `operationId: directoryInsights_eventsCountPost`, `#/components/schemas/EventServiceTimeQuery`:
/// required `service` and `start_time`, optional `end_time`).
#[derive(Serialize)]
struct InsightsCountRequest {
    service: [&'static str; 1],
    start_time: String,
    end_time: String,
}

/// Response body for `POST /insights/directory/v1/events/count`
/// (`https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml`,
/// `#/components/schemas/EventCount`: `{ "count": <int64> }`). `count` is required and non-negative
/// so malformed HTTP 200 responses fail closed as [`SourceError::InvalidResponse`].
#[derive(Deserialize)]
struct RawInsightsEventCount {
    count: u64,
}

/// HTTP client bound to one JumpCloud Console API origin and one Directory Insights origin.
#[derive(Clone)]
pub(crate) struct JumpCloud {
    http: Client,
    api_origin: Url,
    insights_origin: Url,
    /// Wait of the first retry for a rate-limited read whose `Retry-After` is absent, unreadable,
    /// or asks for no wait; doubles on each retry up to [`BACKOFF_DOUBLINGS`].
    backoff_unit: Duration,
    /// Page size requested on System Insights endpoints (defaults to
    /// [`SYSTEM_INSIGHTS_PAGE_LIMIT`]).
    system_insights_page_limit: usize,
}

impl fmt::Debug for JumpCloud {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JumpCloud")
            .field("api_origin", &self.api_origin.as_str())
            .field("insights_origin", &self.insights_origin.as_str())
            .finish()
    }
}

fn classify_status(status: StatusCode, headers: &header::HeaderMap) -> Refusal {
    match status {
        // 401 Unauthorized: invalid, revoked or reset API key — NEVER a missing permission.
        StatusCode::UNAUTHORIZED => Refusal::from(SourceError::Authentication),
        // 402 Payment Required: Directory Insights or System Insights is not enabled on the plan.
        StatusCode::PAYMENT_REQUIRED => Refusal::from(SourceError::PaymentRequired),
        // 403 Forbidden: missing read-only scope (or Command Runner role on Directory Insights).
        StatusCode::FORBIDDEN => Refusal::from(SourceError::ScopeDenied),
        StatusCode::NOT_FOUND => Refusal::from(SourceError::NotFound),
        StatusCode::TOO_MANY_REQUESTS => Refusal {
            error: SourceError::RateLimited,
            retry_after: retry_after_header(headers, Utc::now()),
            timed_out: false,
        },
        _ => Refusal::from(SourceError::Unavailable),
    }
}

impl JumpCloud {
    pub(crate) fn new(api_origin: Url, insights_origin: Url) -> Result<Self, SourceError> {
        let https_only = api_origin.scheme() == "https" && insights_origin.scheme() == "https";
        let http = Client::builder()
            .https_only(https_only)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            http,
            api_origin,
            insights_origin,
            backoff_unit: BACKOFF_UNIT,
            system_insights_page_limit: SYSTEM_INSIGHTS_PAGE_LIMIT,
        })
    }

    /// The same backoff schedule counted in `unit` instead of seconds, matching sibling
    /// `apps/api/crates/hr/src/rippling/client.rs::Rippling::with_backoff_unit`.
    #[cfg(test)]
    pub(crate) fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        api_key: &ApiKey,
        org_header: Option<&str>,
        body: Option<&impl Serialize>,
        deadline: Instant,
    ) -> Result<T, Refusal> {
        if Instant::now() >= deadline {
            return Err(Refusal {
                error: SourceError::Unavailable,
                retry_after: None,
                timed_out: true,
            });
        }
        let mut request = self
            .http
            .request(method, url)
            .header(header::ACCEPT, "application/json")
            .header(API_KEY_HEADER, api_key.header_value()?);
        if let Some(org_id) = org_header {
            let value =
                header::HeaderValue::from_str(org_id).map_err(|_| SourceError::InvalidResponse)?;
            request = request.header(ORG_ID_HEADER, value);
        }
        if let Some(payload) = body {
            request = request.json(payload);
        }
        let response = tokio::time::timeout_at(deadline, request.send())
            .await
            .map_err(|_| Refusal {
                error: SourceError::Unavailable,
                retry_after: None,
                timed_out: true,
            })?
            .map_err(|_| Refusal::from(SourceError::Unavailable))?;
        let status = response.status();
        if status != StatusCode::OK {
            return Err(classify_status(status, response.headers()));
        }
        let bytes = open_compliance_core::connector_response_limit::read_response_body(
            response,
            Some(deadline),
            None,
        )
        .await
        .map_err(|err| match err {
            open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                Refusal::from(SourceError::ResponseTooLarge)
            }
            open_compliance_core::connector_response_limit::BodyReadError::TimedOut => Refusal {
                error: SourceError::Unavailable,
                retry_after: None,
                timed_out: true,
            },
            open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                Refusal::from(SourceError::Unavailable)
            }
        })?;
        serde_json::from_slice::<T>(&bytes).map_err(|_| Refusal::from(SourceError::InvalidResponse))
    }

    /// Sends one request, retrying HTTP 429 responses within `deadline` without arithmetic
    /// overflow and bounding retry count and zero-wait storms identically to sibling
    /// `apps/api/crates/hr/src/rippling/client.rs::Rippling::fetch` and
    /// `apps/api/crates/okta/src/okta_connector/client.rs::Okta::fetch`.
    async fn request_with_retry<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        api_key: &ApiKey,
        org_header: Option<&str>,
        body: Option<&impl Serialize>,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        let mut rate_limited = false;
        let mut retries: u32 = 0;
        loop {
            if Instant::now() >= deadline {
                return Err(if rate_limited {
                    SourceError::RateLimited
                } else {
                    SourceError::Unavailable
                });
            }
            match self
                .send_json::<T>(
                    method.clone(),
                    url.clone(),
                    api_key,
                    org_header,
                    body,
                    deadline,
                )
                .await
            {
                Ok(parsed) => return Ok(parsed),
                Err(Refusal {
                    error: SourceError::RateLimited,
                    retry_after,
                    ..
                }) => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = match retry_after {
                        Some(named) if !named.is_zero() => named,
                        _ => self.backoff_unit.saturating_mul(2u32.pow(retries)),
                    };
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                Err(Refusal {
                    timed_out: true, ..
                }) if rate_limited => return Err(SourceError::RateLimited),
                Err(refusal) => return Err(refusal.error),
            }
        }
    }

    async fn get_with_retry<T: DeserializeOwned>(
        &self,
        url: Url,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        self.request_with_retry(Method::GET, url, api_key, org_header, None::<&()>, deadline)
            .await
    }

    /// Lists accessible organisations (`GET /api/organizations`, scope `organizations.readonly`),
    /// paging at [`MAX_PAGE_LIMIT`] (`100` per `trait_limit_limit` in
    /// `https://docs.jumpcloud.com/api/1.0/index.yaml`) with `sort=_id` for stable skip-based
    /// pagination. Single-organisation administrators see one record; multi-tenant administrators
    /// pass `org_header` (`x-org-id`) when targeting one org.
    pub(crate) async fn list_organizations(
        &self,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Result<Vec<OrgSummary>, SourceError> {
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        let mut skip: usize = 0;
        loop {
            if Instant::now() >= deadline {
                return Err(if skip > 0 {
                    SourceError::PaginationGap
                } else {
                    SourceError::Unavailable
                });
            }
            let mut url = self
                .api_origin
                .join("api/organizations")
                .map_err(|_| SourceError::Unavailable)?;
            url.query_pairs_mut()
                .append_pair("limit", &MAX_PAGE_LIMIT.to_string())
                .append_pair("skip", &skip.to_string())
                .append_pair("sort", "_id");
            let page: RawOrganizationsPage = self
                .get_with_retry(url, api_key, org_header, deadline)
                .await
                .map_err(|err| {
                    if skip > 0
                        && !matches!(
                            err,
                            SourceError::Authentication
                                | SourceError::ScopeDenied
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        )
                    {
                        SourceError::PaginationGap
                    } else {
                        err
                    }
                })?;
            let count = page.results.len();
            let mut added = 0_usize;
            for raw in page.results {
                let id = resolve_record_id(raw.underscore_id, raw.id)?;
                if seen.insert(id.clone()) {
                    let display_name = raw
                        .display_name
                        .map(|name| name.trim().to_owned())
                        .filter(|name| !name.is_empty())
                        .unwrap_or_else(|| id.clone());
                    items.push(OrgSummary { id, display_name });
                    added += 1;
                }
            }
            if count < MAX_PAGE_LIMIT {
                return Ok(items);
            }
            if added == 0 {
                return Err(SourceError::PaginationGap);
            }
            skip = skip.checked_add(count).ok_or(SourceError::PaginationGap)?;
        }
    }

    /// Reads one organisation's full settings (`GET /api/organizations/{id}`, scope
    /// `organizations.readonly`), including `settings.requireAdminMFA` and
    /// `settings.features.directoryInsights`.
    pub(crate) async fn get_organization(
        &self,
        api_key: &ApiKey,
        org_id: &str,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Result<Organization, SourceError> {
        if !valid_jumpcloud_id(org_id) {
            return Err(SourceError::InvalidResponse);
        }
        let url = self
            .api_origin
            .join(&format!("api/organizations/{org_id}"))
            .map_err(|_| SourceError::Unavailable)?;
        let raw: RawOrganizationDetail = self
            .get_with_retry(url, api_key, org_header, deadline)
            .await?;
        let id = resolve_record_id(raw.underscore_id, raw.id)?;
        let display_name = raw
            .display_name
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| id.clone());
        let require_admin_mfa = raw
            .settings
            .as_ref()
            .and_then(|settings| settings.require_admin_mfa);
        let directory_insights = raw
            .settings
            .as_ref()
            .and_then(|settings| settings.features.as_ref())
            .and_then(|features| features.directory_insights.as_ref())
            .map(|di| DirectoryInsightsStatus {
                enabled: di.enabled,
            });
        let directory_insights_premium = raw
            .settings
            .as_ref()
            .and_then(|settings| settings.features.as_ref())
            .and_then(|features| features.directory_insights_premium.as_ref())
            .map(|premium| DirectoryInsightsPremium {
                enabled: premium.enabled,
                created_at: premium.created_at.clone(),
                updated_at: premium.updated_at.clone(),
            });
        Ok(Organization {
            id,
            display_name,
            require_admin_mfa,
            directory_insights,
            directory_insights_premium,
        })
    }

    /// Lists administrators of a provider (MSP) tenant (`GET /api/v2/providers/{provider_id}/administrators`,
    /// scope `providers.readonly`), paging at [`MAX_PAGE_LIMIT`] (`100` per `trait_limit_limit` in
    /// `https://docs.jumpcloud.com/api/2.0/index.yaml`) with `sort=id` (`trait_sort_sort` on
    /// `#/components/schemas/Administrator.id`) for stable skip-based pagination.
    ///
    /// Never sends `x-org-id`: in JumpCloud's v2 OpenAPI spec
    /// (`https://docs.jumpcloud.com/api/2.0/index.yaml`, `operationId: providers_listAdministrators`),
    /// this route accepts only `x-api-key` and does not declare `x-org-id`, and the spec's
    /// Multi-Tenant Portal Headers section documents HTTP `403` for `"ID included on unsupported route"`.
    pub(crate) async fn list_provider_administrators(
        &self,
        api_key: &ApiKey,
        provider_id: &str,
        deadline: Instant,
    ) -> Listing<Administrator> {
        if !valid_jumpcloud_id(provider_id) {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::InvalidResponse),
            };
        }
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        let mut expected_total: Option<usize> = None;
        let mut skip: usize = 0;
        loop {
            if Instant::now() >= deadline {
                return Listing {
                    items,
                    error: Some(if skip > 0 {
                        SourceError::PaginationGap
                    } else {
                        SourceError::Unavailable
                    }),
                };
            }
            let Ok(mut url) = self
                .api_origin
                .join(&format!("api/v2/providers/{provider_id}/administrators"))
            else {
                return Listing {
                    items,
                    error: Some(SourceError::Unavailable),
                };
            };
            url.query_pairs_mut()
                .append_pair("limit", &MAX_PAGE_LIMIT.to_string())
                .append_pair("skip", &skip.to_string())
                .append_pair("sort", "id");
            let page: RawAdministratorsPage =
                match self.get_with_retry(url, api_key, None, deadline).await {
                    Ok(page) => page,
                    Err(error) => {
                        let error = if skip > 0
                            && !matches!(
                                error,
                                SourceError::Authentication
                                    | SourceError::ScopeDenied
                                    | SourceError::RateLimited
                                    | SourceError::ResponseTooLarge
                            ) {
                            SourceError::PaginationGap
                        } else {
                            error
                        };
                        return Listing {
                            items,
                            error: Some(error),
                        };
                    }
                };
            // The largest total stands: a record deleted between pages lowers the next one and
            // moves a record not read yet onto a page already read.
            expected_total = expected_total.max(page.total_count);
            let count = page.results.len();
            let mut added = 0_usize;
            for raw in page.results {
                let Ok(id) = resolve_record_id(raw.underscore_id, raw.id) else {
                    return Listing {
                        items,
                        error: Some(SourceError::InvalidResponse),
                    };
                };
                if seen.insert(id.clone()) {
                    let role = raw
                        .role_name
                        .map(|r| r.trim().to_owned())
                        .filter(|r| !r.is_empty())
                        .or_else(|| {
                            let names: Vec<String> = raw
                                .role_names
                                .unwrap_or_default()
                                .into_iter()
                                .map(|r| r.trim().to_owned())
                                .filter(|r| !r.is_empty())
                                .collect();
                            (!names.is_empty()).then(|| names.join(", "))
                        });
                    items.push(Administrator {
                        id,
                        email: raw
                            .email
                            .map(|e| e.trim().to_owned())
                            .filter(|e| !e.is_empty()),
                        role_name: role,
                        suspended: raw.suspended,
                        enable_multi_factor: raw.enable_multi_factor,
                    });
                    added += 1;
                }
            }
            if count < MAX_PAGE_LIMIT {
                if expected_total.is_some_and(|total| seen.len() < total) {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                return Listing { items, error: None };
            }
            if added == 0 {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            let Some(next_skip) = skip.checked_add(count) else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };
            skip = next_skip;
        }
    }

    /// Lists all JumpCloud system users (`GET /api/systemusers`, scope `users.readonly`), paging
    /// at [`MAX_PAGE_LIMIT`] (`100`) with `skip` and `sort=_id` for stable skip-based pagination,
    /// stopping when a page returns fewer records than `limit`.
    pub(crate) async fn list_system_users(
        &self,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Listing<SystemUser> {
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        let mut expected_total: Option<usize> = None;
        let mut skip: usize = 0;
        loop {
            if Instant::now() >= deadline {
                return Listing {
                    items,
                    error: Some(if skip > 0 {
                        SourceError::PaginationGap
                    } else {
                        SourceError::Unavailable
                    }),
                };
            }
            let Ok(mut url) = self.api_origin.join("api/systemusers") else {
                return Listing {
                    items,
                    error: Some(SourceError::Unavailable),
                };
            };
            url.query_pairs_mut()
                .append_pair("limit", &MAX_PAGE_LIMIT.to_string())
                .append_pair("skip", &skip.to_string())
                .append_pair("sort", "_id");
            let page: RawSystemUsersPage = match self
                .get_with_retry(url, api_key, org_header, deadline)
                .await
            {
                Ok(page) => page,
                Err(error) => {
                    let error = if skip > 0
                        && !matches!(
                            error,
                            SourceError::Authentication
                                | SourceError::ScopeDenied
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        ) {
                        SourceError::PaginationGap
                    } else {
                        error
                    };
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            // The largest total stands: a record deleted between pages lowers the next one and
            // moves a record not read yet onto a page already read.
            expected_total = expected_total.max(page.total_count);
            let count = page.results.len();
            let mut added = 0_usize;
            for raw in page.results {
                let Ok(id) = resolve_record_id(raw.underscore_id, raw.id) else {
                    return Listing {
                        items,
                        error: Some(SourceError::InvalidResponse),
                    };
                };
                if seen.insert(id.clone()) {
                    items.push(SystemUser {
                        id,
                        username: raw
                            .username
                            .map(|u| u.trim().to_owned())
                            .filter(|u| !u.is_empty()),
                        email: raw
                            .email
                            .map(|e| e.trim().to_owned())
                            .filter(|e| !e.is_empty()),
                        state: raw
                            .state
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty()),
                        activated: raw.activated,
                        suspended: raw.suspended,
                        mfa: raw.mfa.map(|mfa| UserMfa {
                            configured: mfa.configured,
                            exclusion: mfa.exclusion,
                            exclusion_until: mfa.exclusion_until,
                            exclusion_days: mfa.exclusion_days,
                        }),
                        totp_enabled: raw.totp_enabled,
                        enable_user_portal_multifactor: raw.enable_user_portal_multifactor,
                        mfa_enrollment: raw.mfa_enrollment.map(|enr| MfaEnrollment {
                            totp_status: enr.totp_status,
                            web_authn_status: enr.web_authn_status,
                            push_status: enr.push_status,
                            sms_status: enr.sms_status,
                            overall_status: enr.overall_status,
                            jc_go_status: enr.jc_go_status,
                        }),
                    });
                    added += 1;
                }
            }
            if count < MAX_PAGE_LIMIT {
                if expected_total.is_some_and(|total| seen.len() < total) {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                return Listing { items, error: None };
            }
            if added == 0 {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            let Some(next_skip) = skip.checked_add(count) else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };
            skip = next_skip;
        }
    }

    /// Probes Directory Insights using the count endpoint (`POST /insights/directory/v1/events/count`,
    /// scope `directoryinsights.readonly`; `https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml`,
    /// `operationId: directoryInsights_eventsCountPost`) over the documented 90-day retention
    /// window (`EventServiceTimeQuery` -> `EventCount { count }`). Never requests or buffers raw
    /// event payloads. Accurately distinguishes HTTP 402 (Directory Insights not enabled for the
    /// organisation) from HTTP 401 (key refused) and HTTP 403 (missing `directoryinsights.readonly`
    /// or Command Runner role).
    pub(crate) async fn probe_directory_insights(
        &self,
        api_key: &ApiKey,
        org_header: Option<&str>,
        as_of: DateTime<Utc>,
        deadline: Instant,
    ) -> InsightsProbe {
        let Ok(url) = self
            .insights_origin
            .join("insights/directory/v1/events/count")
        else {
            return InsightsProbe {
                event_count: None,
                error: Some(SourceError::Unavailable),
            };
        };
        let start_time = as_of - ChronoDuration::days(DIRECTORY_INSIGHTS_RETENTION_DAYS);
        let payload = InsightsCountRequest {
            service: ["all"],
            start_time: start_time.to_rfc3339(),
            end_time: as_of.to_rfc3339(),
        };
        match self
            .request_with_retry::<RawInsightsEventCount>(
                Method::POST,
                url,
                api_key,
                org_header,
                Some(&payload),
                deadline,
            )
            .await
        {
            Ok(response) => match usize::try_from(response.count) {
                Ok(count) => InsightsProbe {
                    event_count: Some(count),
                    error: None,
                },
                Err(_) => InsightsProbe {
                    event_count: None,
                    error: Some(SourceError::InvalidResponse),
                },
            },
            Err(error) => InsightsProbe {
                event_count: None,
                error: Some(error),
            },
        }
    }

    /// Lists all managed systems (`GET /api/systems`, scope `systems.readonly`; documented max
    /// `limit = 100` via `trait_limit_limit`), paging with `skip` and `sort=_id`. Sends `x-org-id`
    /// when configured for MSP tenants. Never requests recovery-key endpoints.
    pub(crate) async fn list_systems(
        &self,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Listing<ManagedSystem> {
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        let mut expected_total: Option<usize> = None;
        let mut skip: usize = 0;
        loop {
            if Instant::now() >= deadline {
                return Listing {
                    items,
                    error: Some(if skip > 0 {
                        SourceError::PaginationGap
                    } else {
                        SourceError::Unavailable
                    }),
                };
            }
            let Ok(mut url) = self.api_origin.join("api/systems") else {
                return Listing {
                    items,
                    error: Some(SourceError::Unavailable),
                };
            };
            url.query_pairs_mut()
                .append_pair("limit", &MAX_PAGE_LIMIT.to_string())
                .append_pair("skip", &skip.to_string())
                .append_pair("sort", "_id");
            let page: RawSystemsPage = match self
                .get_with_retry(url, api_key, org_header, deadline)
                .await
            {
                Ok(page) => page,
                Err(error) => {
                    let error = if skip > 0
                        && !matches!(
                            error,
                            SourceError::Authentication
                                | SourceError::ScopeDenied
                                | SourceError::PaymentRequired
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        ) {
                        SourceError::PaginationGap
                    } else {
                        error
                    };
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            if let Some(total) = page.total_count {
                expected_total = Some(expected_total.map_or(total, |prev| prev.max(total)));
            }
            let count = page.results.len();
            let mut added = 0_usize;
            for raw in page.results {
                let Ok(id) = resolve_record_id(raw.underscore_id, raw.id) else {
                    return Listing {
                        items,
                        error: Some(if skip > 0 {
                            SourceError::PaginationGap
                        } else {
                            SourceError::InvalidResponse
                        }),
                    };
                };
                if seen.insert(id.clone()) {
                    let os_detail_name = raw
                        .os_version_detail
                        .as_ref()
                        .and_then(|detail| trimmed(detail.os_name.clone()));
                    let os_detail_version = raw
                        .os_version_detail
                        .as_ref()
                        .and_then(|detail| trimmed(detail.version.clone()));
                    items.push(ManagedSystem {
                        id,
                        hostname: trimmed(raw.hostname),
                        display_name: trimmed(raw.display_name),
                        serial_number: trimmed(raw.serial_number),
                        os: trimmed(raw.os).or(os_detail_name),
                        os_version: os_detail_version.or_else(|| trimmed(raw.version)),
                        active: raw.active,
                        last_contact: raw.last_contact,
                        fde: raw.fde.map(|fde| SystemFde {
                            active: fde.active,
                            key_present: fde.key_present,
                        }),
                    });
                    added += 1;
                }
            }
            if count < MAX_PAGE_LIMIT {
                if expected_total.is_some_and(|total| seen.len() < total) {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                return Listing { items, error: None };
            }
            if added == 0 {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            let Some(next_skip) = skip.checked_add(count) else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };
            skip = next_skip;
        }
    }

    /// Lists System Insights disk encryption rows for macOS and Linux
    /// (`GET /api/v2/systeminsights/disk_encryption`, scope `systeminsights.readonly`; returns a
    /// raw JSON array, documented max `limit = 10000`). Sends `x-org-id` when configured for MSP
    /// tenants and deduplicates multi-volume systems by `(system_id, name, uuid)`.
    /// Classifies HTTP 402 as [`SourceError::PaymentRequired`] (never missing scope).
    pub(crate) async fn list_system_insights_disk_encryption(
        &self,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Listing<DiskEncryptionVolume> {
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        let mut skip: usize = 0;
        loop {
            if Instant::now() >= deadline {
                return Listing {
                    items,
                    error: Some(if skip > 0 {
                        SourceError::PaginationGap
                    } else {
                        SourceError::Unavailable
                    }),
                };
            }
            let Ok(mut url) = self
                .api_origin
                .join("api/v2/systeminsights/disk_encryption")
            else {
                return Listing {
                    items,
                    error: Some(SourceError::Unavailable),
                };
            };
            url.set_query(Some(&format!(
                "limit={}&skip={skip}&sort={DISK_ENCRYPTION_SORT}",
                self.system_insights_page_limit
            )));
            let page: Vec<RawDiskEncryptionRow> = match self
                .get_with_retry(url, api_key, org_header, deadline)
                .await
            {
                Ok(page) => page,
                Err(error) => {
                    let error = if skip > 0
                        && !matches!(
                            error,
                            SourceError::Authentication
                                | SourceError::ScopeDenied
                                | SourceError::PaymentRequired
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        ) {
                        SourceError::PaginationGap
                    } else {
                        error
                    };
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            let count = page.len();
            let mut added = 0_usize;
            for raw in page {
                let Some(system_id) = raw.system_id.filter(|id| valid_jumpcloud_id(id)) else {
                    return Listing {
                        items,
                        error: Some(if skip > 0 {
                            SourceError::PaginationGap
                        } else {
                            SourceError::InvalidResponse
                        }),
                    };
                };
                let name = trimmed(raw.name);
                let uuid = trimmed(raw.uuid);
                let key = (system_id.clone(), name.clone(), uuid.clone());
                if seen.insert(key) {
                    items.push(DiskEncryptionVolume {
                        system_id,
                        encrypted: raw.encrypted,
                        encryption_status: trimmed(raw.encryption_status),
                        name,
                        volume_type: trimmed(raw.volume_type),
                        uuid,
                        collection_time: trimmed(raw.collection_time),
                    });
                    added += 1;
                }
            }
            if count < self.system_insights_page_limit {
                return Listing { items, error: None };
            }
            if added == 0 {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            let Some(next_skip) = skip.checked_add(count) else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };
            skip = next_skip;
        }
    }

    /// Lists System Insights BitLocker rows for Windows
    /// (`GET /api/v2/systeminsights/bitlocker_info`, scope `systeminsights.readonly`; returns a
    /// raw JSON array, documented max `limit = 10000`). Sends `x-org-id` when configured for MSP
    /// tenants and deduplicates multi-volume systems by
    /// `(system_id, device_id, drive_letter, persistent_volume_id)`.
    /// Classifies HTTP 402 as [`SourceError::PaymentRequired`] (never missing scope).
    pub(crate) async fn list_system_insights_bitlocker(
        &self,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Listing<BitlockerVolume> {
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        let mut skip: usize = 0;
        loop {
            if Instant::now() >= deadline {
                return Listing {
                    items,
                    error: Some(if skip > 0 {
                        SourceError::PaginationGap
                    } else {
                        SourceError::Unavailable
                    }),
                };
            }
            let Ok(mut url) = self.api_origin.join("api/v2/systeminsights/bitlocker_info") else {
                return Listing {
                    items,
                    error: Some(SourceError::Unavailable),
                };
            };
            url.set_query(Some(&format!(
                "limit={}&skip={skip}&sort={BITLOCKER_SORT}",
                self.system_insights_page_limit
            )));
            let page: Vec<RawBitlockerRow> = match self
                .get_with_retry(url, api_key, org_header, deadline)
                .await
            {
                Ok(page) => page,
                Err(error) => {
                    let error = if skip > 0
                        && !matches!(
                            error,
                            SourceError::Authentication
                                | SourceError::ScopeDenied
                                | SourceError::PaymentRequired
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        ) {
                        SourceError::PaginationGap
                    } else {
                        error
                    };
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            let count = page.len();
            let mut added = 0_usize;
            for raw in page {
                let Some(system_id) = raw.system_id.filter(|id| valid_jumpcloud_id(id)) else {
                    return Listing {
                        items,
                        error: Some(if skip > 0 {
                            SourceError::PaginationGap
                        } else {
                            SourceError::InvalidResponse
                        }),
                    };
                };
                let device_id = trimmed(raw.device_id);
                let drive_letter = trimmed(raw.drive_letter);
                let persistent_volume_id = trimmed(raw.persistent_volume_id);
                let key = (
                    system_id.clone(),
                    device_id.clone(),
                    drive_letter.clone(),
                    persistent_volume_id.clone(),
                );
                if seen.insert(key) {
                    items.push(BitlockerVolume {
                        system_id,
                        device_id,
                        persistent_volume_id,
                        drive_letter,
                        protection_status: raw.protection_status,
                        conversion_status: raw.conversion_status,
                        percentage_encrypted: raw.percentage_encrypted,
                        encryption_method: trimmed(raw.encryption_method),
                        collection_time: trimmed(raw.collection_time),
                    });
                    added += 1;
                }
            }
            if count < self.system_insights_page_limit {
                return Listing { items, error: None };
            }
            if added == 0 {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            let Some(next_skip) = skip.checked_add(count) else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };
            skip = next_skip;
        }
    }

    /// Reads the firewall state of Macs (`GET /api/v2/systeminsights/alf`) and the firewall and
    /// antivirus health of Windows computers (`GET /api/v2/systeminsights/windows_security_center`,
    /// both scope `systeminsights.readonly`). What a read that stopped early did not return stays
    /// unstated.
    pub(crate) async fn list_system_protections(
        &self,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Vec<SystemProtection> {
        let firewalls: Vec<RawAlfRow> = self
            .list_system_insights(
                ALF_PATH,
                api_key,
                org_header,
                deadline,
                |row: &RawAlfRow| row.system_id.clone(),
            )
            .await;
        let security_centers: Vec<RawSecurityCenterRow> = self
            .list_system_insights(
                SECURITY_CENTER_PATH,
                api_key,
                org_header,
                deadline,
                |row: &RawSecurityCenterRow| row.system_id.clone(),
            )
            .await;
        firewalls
            .into_iter()
            .map(|row| {
                (
                    row.system_id,
                    row.global_state.and_then(alf_firewall_on),
                    None,
                    row.collection_time,
                )
            })
            .chain(security_centers.into_iter().map(|row| {
                (
                    row.system_id,
                    row.firewall.as_deref().and_then(security_center_on),
                    row.antivirus.as_deref().and_then(security_center_on),
                    row.collection_time,
                )
            }))
            .filter_map(|(system_id, firewall, antivirus, collection_time)| {
                Some(SystemProtection {
                    system_id: system_id.filter(|id| valid_jumpcloud_id(id))?,
                    firewall,
                    antivirus,
                    collection_time: trimmed(collection_time),
                })
            })
            .collect()
    }

    /// Every row of a System Insights table, until a page fails or brings no computer that an
    /// earlier one did not. A computer may have several rows: its strictest one decides.
    async fn list_system_insights<T: DeserializeOwned>(
        &self,
        path: &str,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
        system_id: impl Fn(&T) -> Option<String>,
    ) -> Vec<T> {
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        let mut skip = 0_usize;
        while Instant::now() < deadline {
            let Ok(mut url) = self.api_origin.join(path) else {
                break;
            };
            url.set_query(Some(&format!(
                "limit={}&skip={skip}&sort={SYSTEM_SORT}",
                self.system_insights_page_limit
            )));
            let Ok(page) = self
                .get_with_retry::<Vec<T>>(url, api_key, org_header, deadline)
                .await
            else {
                break;
            };
            let count = page.len();
            let known = seen.len();
            for row in page {
                if let Some(id) = system_id(&row) {
                    seen.insert(id);
                    rows.push(row);
                }
            }
            if count < self.system_insights_page_limit || seen.len() == known {
                break;
            }
            skip += count;
        }
        rows
    }
}
