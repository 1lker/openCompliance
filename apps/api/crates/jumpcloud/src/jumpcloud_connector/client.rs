//! Read-only HTTP client for JumpCloud v1, v2 and Directory Insights APIs.
//!
//! Sources (read 2026-12-04):
//! - JumpCloud API v1 OpenAPI 3.1.0: `https://docs.jumpcloud.com/api/1.0/index.yaml`
//! - JumpCloud API v2 OpenAPI 3.1.0: `https://docs.jumpcloud.com/api/2.0/index.yaml`
//! - JumpCloud Directory Insights API 1.0: `https://docs.jumpcloud.com/api/insights/directory/1.0/index.yaml`
//!
//! Every request sends the administrator API key in the `x-api-key` header (marked sensitive so it
//! never logs) and, for multi-tenant MSP administrators, the target organisation ID in `x-org-id`.
//! No write endpoint is ever called (`POST /insights/directory/v1/events` is a read-only query).

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use reqwest::{Client, Method, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    Administrator, DirectoryInsightsPremium, DirectoryInsightsStatus, MfaEnrollment, Organization,
    SourceError, SystemUser, UserMfa,
};
use crate::oidc_provider::REQUEST_TIMEOUT;

/// JumpCloud US Console API base (v1 `/api/...`, v2 `/api/v2/...`).
pub const API_ORIGIN_US: &str = "https://console.jumpcloud.com";
/// JumpCloud EU Console API base.
pub const API_ORIGIN_EU: &str = "https://console.eu.jumpcloud.com";
/// JumpCloud IN Console API base.
pub const API_ORIGIN_IN: &str = "https://console.in.jumpcloud.com";
/// JumpCloud Directory Insights API base (`/insights/directory/v1/events`).
pub const INSIGHTS_ORIGIN: &str = "https://api.jumpcloud.com";

/// Default page size from JumpCloud's v1 OpenAPI spec (`GET /api/systemusers` default `limit` is
/// 10, with no documented maximum). We never invent an undocumented page limit.
pub const DEFAULT_PAGE_LIMIT: usize = 10;

/// Default `limit` documented by JumpCloud's Directory Insights OpenAPI spec (`POST /events`,
/// default 1000, maximum 10,000).
pub const DIRECTORY_INSIGHTS_DEFAULT_LIMIT: u32 = 1000;

/// Retention window documented by JumpCloud's Directory Insights OpenAPI spec (90 days).
pub const DIRECTORY_INSIGHTS_RETENTION_DAYS: i64 = 90;

/// Maximum accepted API key length (defensive bound; JumpCloud keys are 40-char hex strings).
const MAX_API_KEY_LENGTH: usize = 4096;

/// Maximum accepted JumpCloud organisation / provider / user identifier length.
pub const MAX_ID_LENGTH: usize = 128;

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
        // SAFETY: overwriting UTF-8 string bytes with NUL bytes preserves valid UTF-8.
        unsafe {
            self.0.as_bytes_mut().fill(0);
        }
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
pub fn valid_jumpcloud_id(value: &str) -> bool {
    let value = value.trim();
    (1..=MAX_ID_LENGTH).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Result of a paginated listing: items read before stopping, plus any error.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Summary record returned by `GET /api/organizations`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgSummary {
    pub id: String,
    pub display_name: String,
}

/// Outcome of the optional Directory Insights events probe (`POST /insights/directory/v1/events`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InsightsProbe {
    pub event_count: Option<usize>,
    pub error: Option<SourceError>,
}

/// Why a single JumpCloud request failed, with an optional Retry-After duration on HTTP 429.
struct Refusal {
    error: SourceError,
    retry_after: Option<Duration>,
}

impl From<SourceError> for Refusal {
    fn from(error: SourceError) -> Self {
        Self {
            error,
            retry_after: None,
        }
    }
}

fn retry_after(headers: &header::HeaderMap) -> Option<Duration> {
    headers
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
        .map(Duration::from_secs)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrganizationsPage {
    #[serde(default)]
    results: Vec<RawOrgSummary>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrgSummary {
    #[serde(rename = "_id", alias = "id")]
    id: String,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrganizationDetail {
    #[serde(rename = "_id", alias = "id")]
    id: String,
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
    results: Vec<RawAdministrator>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAdministrator {
    #[serde(alias = "_id")]
    id: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    role_name: Option<String>,
    #[serde(default)]
    role_names: Vec<String>,
    #[serde(default)]
    suspended: bool,
    #[serde(default)]
    enable_multi_factor: Option<bool>,
}

#[derive(Deserialize)]
struct RawSystemUsersPage {
    #[serde(default)]
    results: Vec<RawSystemUser>,
}

#[derive(Deserialize)]
struct RawSystemUser {
    #[serde(rename = "_id", alias = "id")]
    id: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    activated: bool,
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

#[derive(Serialize)]
struct InsightsProbeRequest {
    service: [&'static str; 1],
    start_time: String,
    end_time: String,
    limit: u32,
}

/// HTTP client bound to one JumpCloud Console API origin and one Directory Insights origin.
#[derive(Clone)]
pub struct JumpCloud {
    http: Client,
    api_origin: Url,
    insights_origin: Url,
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
        // 402 Payment Required: Directory Insights is not enabled for the organisation.
        StatusCode::PAYMENT_REQUIRED => Refusal::from(SourceError::PaymentRequired),
        // 403 Forbidden: missing read-only scope (or Command Runner role on Directory Insights).
        StatusCode::FORBIDDEN => Refusal::from(SourceError::ScopeDenied),
        StatusCode::NOT_FOUND => Refusal::from(SourceError::NotFound),
        StatusCode::TOO_MANY_REQUESTS => Refusal {
            error: SourceError::RateLimited,
            retry_after: retry_after(headers),
        },
        _ => Refusal::from(SourceError::Unavailable),
    }
}

impl JumpCloud {
    pub fn new(api_origin: Url, insights_origin: Url) -> Result<Self, SourceError> {
        let https_only = api_origin.scheme() == "https" && insights_origin.scheme() == "https";
        let http = Client::builder()
            .https_only(https_only)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            http,
            api_origin,
            insights_origin,
        })
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        api_key: &ApiKey,
        org_header: Option<&str>,
        body: Option<&impl Serialize>,
    ) -> Result<(T, header::HeaderMap), Refusal> {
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
        let response = request
            .send()
            .await
            .map_err(|_| Refusal::from(SourceError::Unavailable))?;
        let status = response.status();
        let headers = response.headers().clone();
        if status != StatusCode::OK {
            return Err(classify_status(status, &headers));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|_| Refusal::from(SourceError::Unavailable))?;
        let parsed = serde_json::from_slice::<T>(&bytes)
            .map_err(|_| Refusal::from(SourceError::InvalidResponse))?;
        Ok((parsed, headers))
    }

    async fn get_with_retry<T: DeserializeOwned>(
        &self,
        url: Url,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        loop {
            match self
                .send_json::<T>(Method::GET, url.clone(), api_key, org_header, None::<&()>)
                .await
            {
                Ok((parsed, _)) => return Ok(parsed),
                Err(Refusal {
                    error: SourceError::RateLimited,
                    retry_after: Some(wait),
                }) if Instant::now() + wait <= deadline => {
                    tokio::time::sleep(wait).await;
                }
                Err(refusal) => return Err(refusal.error),
            }
        }
    }

    /// Lists accessible organisations (`GET /api/organizations`, scope `organizations.readonly`).
    /// Single-organisation administrators see one record; multi-tenant administrators pass
    /// `org_header` (`x-org-id`).
    pub async fn list_organizations(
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
                .append_pair("limit", &DEFAULT_PAGE_LIMIT.to_string())
                .append_pair("skip", &skip.to_string());
            let page: RawOrganizationsPage = self
                .get_with_retry(url, api_key, org_header, deadline)
                .await
                .map_err(|err| {
                    if skip > 0
                        && !matches!(err, SourceError::Authentication | SourceError::ScopeDenied)
                    {
                        SourceError::PaginationGap
                    } else {
                        err
                    }
                })?;
            let count = page.results.len();
            let mut added = 0_usize;
            for raw in page.results {
                let id = raw.id.trim().to_owned();
                if id.is_empty() || !valid_jumpcloud_id(&id) {
                    return Err(SourceError::InvalidResponse);
                }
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
            if count < DEFAULT_PAGE_LIMIT {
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
    pub async fn get_organization(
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
        let id = raw.id.trim().to_owned();
        if id.is_empty() || !valid_jumpcloud_id(&id) {
            return Err(SourceError::InvalidResponse);
        }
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
    /// scope `providers.readonly`). Stops when a page returns fewer records than
    /// [`DEFAULT_PAGE_LIMIT`].
    pub async fn list_provider_administrators(
        &self,
        api_key: &ApiKey,
        provider_id: &str,
        org_header: Option<&str>,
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
                .append_pair("limit", &DEFAULT_PAGE_LIMIT.to_string())
                .append_pair("skip", &skip.to_string());
            let page: RawAdministratorsPage = match self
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
            let count = page.results.len();
            let mut added = 0_usize;
            for raw in page.results {
                let id = raw.id.trim().to_owned();
                if id.is_empty() || !valid_jumpcloud_id(&id) {
                    return Listing {
                        items,
                        error: Some(SourceError::InvalidResponse),
                    };
                }
                if seen.insert(id.clone()) {
                    let role = raw
                        .role_name
                        .map(|r| r.trim().to_owned())
                        .filter(|r| !r.is_empty())
                        .or_else(|| {
                            let names: Vec<String> = raw
                                .role_names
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
            if count < DEFAULT_PAGE_LIMIT {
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
    /// with `limit=10` and `skip` and stopping when a page returns fewer records than `limit`.
    pub async fn list_system_users(
        &self,
        api_key: &ApiKey,
        org_header: Option<&str>,
        deadline: Instant,
    ) -> Listing<SystemUser> {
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
            let Ok(mut url) = self.api_origin.join("api/systemusers") else {
                return Listing {
                    items,
                    error: Some(SourceError::Unavailable),
                };
            };
            url.query_pairs_mut()
                .append_pair("limit", &DEFAULT_PAGE_LIMIT.to_string())
                .append_pair("skip", &skip.to_string());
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
            let count = page.results.len();
            let mut added = 0_usize;
            for raw in page.results {
                let id = raw.id.trim().to_owned();
                if id.is_empty() || !valid_jumpcloud_id(&id) {
                    return Listing {
                        items,
                        error: Some(SourceError::InvalidResponse),
                    };
                }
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
            if count < DEFAULT_PAGE_LIMIT {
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

    /// Probes Directory Insights (`POST /insights/directory/v1/events`, scope
    /// `directoryinsights.readonly`) over the documented 90-day retention window with the spec's
    /// default limit (1000). Keeps only the event count — never stores raw event bodies.
    /// Accurately distinguishes HTTP 402 (Directory Insights not enabled for the organisation)
    /// from HTTP 401 (key refused) and HTTP 403 (missing `directoryinsights.readonly` or Command
    /// Runner role).
    pub async fn probe_directory_insights(
        &self,
        api_key: &ApiKey,
        org_header: Option<&str>,
        as_of: DateTime<Utc>,
        deadline: Instant,
    ) -> InsightsProbe {
        let Ok(url) = self.insights_origin.join("insights/directory/v1/events") else {
            return InsightsProbe {
                event_count: None,
                error: Some(SourceError::Unavailable),
            };
        };
        let start_time = as_of - ChronoDuration::days(DIRECTORY_INSIGHTS_RETENTION_DAYS);
        let payload = InsightsProbeRequest {
            service: ["all"],
            start_time: start_time.to_rfc3339(),
            end_time: as_of.to_rfc3339(),
            limit: DIRECTORY_INSIGHTS_DEFAULT_LIMIT,
        };
        loop {
            if Instant::now() >= deadline {
                return InsightsProbe {
                    event_count: None,
                    error: Some(SourceError::Unavailable),
                };
            }
            match self
                .send_json::<Vec<serde_json::Value>>(
                    Method::POST,
                    url.clone(),
                    api_key,
                    org_header,
                    Some(&payload),
                )
                .await
            {
                Ok((events, headers)) => {
                    let count = headers
                        .get("x-result-count")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(events.len());
                    return InsightsProbe {
                        event_count: Some(count),
                        error: None,
                    };
                }
                Err(Refusal {
                    error: SourceError::RateLimited,
                    retry_after: Some(wait),
                }) if Instant::now() + wait <= deadline => {
                    tokio::time::sleep(wait).await;
                }
                Err(refusal) => {
                    return InsightsProbe {
                        event_count: None,
                        error: Some(refusal.error),
                    };
                }
            }
        }
    }
}
