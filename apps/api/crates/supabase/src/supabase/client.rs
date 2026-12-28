//! Read-only calls to the Supabase Management API (v1 and v2): GET requests only, with
//! `Policy::none()` redirects so `Authorization` never leaks. The Scoped PAT stays in memory and
//! is never stored, returned or logged.
//!
//! Explicitly never calls `/pgsodium`, `/database/jit/list`, `/database/query/read-only`, or any
//! API key secret endpoints.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    AdvisorLint, AuthConfig, BackupEntry, Backups, MemberRole, MemberRoleProject,
    NetworkRestrictions, OrgMember, Organization, PhysicalBackupData, Project,
    SecurityAdvisorReport, SourceError, SslEnforcement, StorageBucket,
};

pub(crate) use open_compliance_connectors::http::retry_after;

/// The production Supabase Management API origin.
pub const API_ORIGIN: &str = "https://api.supabase.com";
/// Maximum page size accepted by Supabase v1/v2 paginated endpoints.
const PAGE_SIZE: usize = 100;
/// Maximum number of pages fetched from one listing before guarding against runaway pagination.
const MAX_PAGES: usize = 1000;

/// The Supabase Bearer token (Scoped PAT `sbp_fc...`). Its value never prints.
pub struct Token(header::HeaderValue);

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(..)")
    }
}

impl Token {
    /// Parses a token read from a server-side file without surrounding whitespace. `None` when
    /// empty or unusable as an HTTP header value.
    pub fn new(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        let mut header = header::HeaderValue::from_str(&format!("Bearer {value}")).ok()?;
        header.set_sensitive(true);
        Some(Self(header))
    }
}

/// One paginated listing as far as it was read: items collected and any stopping error.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Validates a path identifier (organization slug or project ref) before URL interpolation.
pub(crate) fn valid_path_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Parses an `X-RateLimit-Reset` header value: seconds remaining until reset (per
/// https://supabase.com/docs/reference/api/introduction), Unix epoch seconds (when >= 1_000_000_000),
/// or HTTP-date via [`retry_after`].
pub(crate) fn rate_limit_reset(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        let number = value.parse::<u64>().ok()?;
        if number >= 1_000_000_000 {
            let epoch = i64::try_from(number).ok()?;
            let at = DateTime::from_timestamp(epoch, 0)?;
            return Some((at - now).to_std().unwrap_or(Duration::ZERO));
        }
        return Some(Duration::from_secs(number));
    }
    retry_after(value, now)
}

/// Decodes an optional JSON array where both omitted keys and explicit `null` map to an empty `Vec`.
fn null_as_empty_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<Vec<T>>::deserialize(deserializer).map(Option::unwrap_or_default)
}

/// Error body envelope returned by Supabase Management API 400 responses.
/// Inspected only in memory to classify documented plan/High Availability refusals; never logged
/// or persisted.
#[derive(Deserialize)]
struct RawErrorBody {
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

enum FetchError {
    Status(StatusCode, Vec<u8>),
    Source(SourceError),
}

impl FetchError {
    fn into_source(self) -> SourceError {
        match self {
            Self::Source(error) => error,
            Self::Status(_, _) => SourceError::Unavailable,
        }
    }

    /// Maps documented HTTP 400 plan/entitlement or High Availability refusals on
    /// `/network-restrictions` and `/ssl-enforcement` to [`SourceError::PlanGated`], while keeping
    /// HTTP 404 and arbitrary HTTP 400 responses as [`SourceError::Unavailable`].
    ///
    /// Verified against:
    /// - https://api.supabase.com/api/v1-json
    /// - https://raw.githubusercontent.com/supabase/supabase/master/apps/studio/data/network-restrictions/network-restrictions-query.ts
    /// - https://raw.githubusercontent.com/supabase/supabase/master/apps/studio/data/ssl-enforcement/ssl-enforcement-query.ts
    /// - https://raw.githubusercontent.com/supabase/supabase/master/apps/studio/components/interfaces/Settings/Database/SSLConfiguration.tsx
    fn into_source_with_bad_request_gate(self, expected_phrase: &str) -> SourceError {
        match self {
            Self::Source(error) => error,
            Self::Status(StatusCode::BAD_REQUEST, body)
                if is_documented_plan_or_ha_refusal(&body, expected_phrase) =>
            {
                SourceError::PlanGated
            }
            Self::Status(_, _) => SourceError::Unavailable,
        }
    }
}

fn is_documented_plan_or_ha_refusal(body: &[u8], expected_phrase: &str) -> bool {
    let Ok(raw) = serde_json::from_slice::<RawErrorBody>(body) else {
        return false;
    };
    let matches_text = |text: &str| {
        let lower = text.to_ascii_lowercase();
        lower.contains(expected_phrase) || lower.contains("high availability")
    };
    raw.message.as_deref().is_some_and(matches_text)
        || raw.error.as_deref().is_some_and(matches_text)
}

/// Organization metadata from `GET /v1/organizations/{slug}` (`v1-get-an-organization`).
/// Spec: https://api.supabase.com/api/v1-json (`x-fga-permissions: organization_admin_read`).
#[derive(Deserialize)]
struct RawOrganization {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    plan: Option<String>,
}

/// Paginated organization members page from `GET /v2/organizations/{slug}/members`
/// (`v2-list-organization-members`). Both `data` and `links` are required in
/// https://api.supabase.com/api/v2-json.
#[derive(Deserialize)]
struct RawV2MembersPage {
    data: Vec<RawV2Member>,
    links: RawLinks,
}

#[derive(Deserialize)]
struct RawLinks {
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize)]
struct RawV2Member {
    id: String,
    attributes: RawV2MemberAttributes,
}

#[derive(Deserialize)]
struct RawV2MemberAttributes {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    primary_email: Option<String>,
    #[serde(default)]
    mfa_enabled: Option<bool>,
    #[serde(default)]
    is_sso_user: Option<bool>,
    roles: Vec<RawV2MemberRole>,
}

/// Project scope object inside `attributes.roles[].projects[]` from
/// `GET /v2/organizations/{slug}/members`.
/// Spec: https://api.supabase.com/api/v2-json (`v2-list-organization-members`).
#[derive(Deserialize)]
struct RawV2MemberRoleProject {
    #[serde(rename = "ref")]
    ref_id: String,
    name: String,
}

#[derive(Deserialize)]
struct RawV2MemberRole {
    name: String,
    #[serde(default)]
    scope: Option<String>,
    projects: Vec<RawV2MemberRoleProject>,
}

#[derive(Deserialize)]
struct RawV1Member {
    user_id: String,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    role_name: Option<String>,
    #[serde(default)]
    mfa_enabled: Option<bool>,
}

#[derive(Deserialize)]
struct RawProjectsPagination {
    count: usize,
    #[serde(default)]
    offset: Option<usize>,
}

/// Paginated project listing from `GET /v1/organizations/{slug}/projects`
/// (`v1-get-all-projects-for-organization`). Both `projects` and `pagination` are required in
/// https://api.supabase.com/api/v1-json.
#[derive(Deserialize)]
struct RawProjectsEnvelope {
    projects: Vec<RawProject>,
    pagination: RawProjectsPagination,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawProjectsResponse {
    Paginated(RawProjectsEnvelope),
    List(Vec<RawProject>),
}

/// Project entry from `GET /v1/organizations/{slug}/projects` (`v1-get-all-projects-for-organization`).
/// Spec: https://api.supabase.com/api/v1-json (uses `ref` and `inserted_at`, not `id`/`created_at`).
#[derive(Deserialize)]
struct RawProject {
    #[serde(rename = "ref")]
    ref_field: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    is_branch: Option<bool>,
    #[serde(default)]
    inserted_at: Option<String>,
}

#[derive(Deserialize)]
struct RawNetworkRestrictionsConfig {
    #[serde(default, rename = "dbAllowedCidrs", alias = "db_allowed_cidrs")]
    db_allowed_cidrs: Option<Vec<String>>,
    #[serde(default, rename = "dbAllowedCidrsV6", alias = "db_allowed_cidrs_v6")]
    db_allowed_cidrs_v6: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawNetworkRestrictions {
    #[serde(default)]
    entitlement: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    config: Option<RawNetworkRestrictionsConfig>,
}

#[derive(Deserialize)]
struct RawSslCurrentConfig {
    #[serde(default)]
    database: Option<bool>,
}

#[derive(Deserialize)]
struct RawSslEnforcement {
    #[serde(default, rename = "currentConfig", alias = "current_config")]
    current_config: Option<RawSslCurrentConfig>,
    #[serde(
        default,
        rename = "appliedSuccessfully",
        alias = "applied_successfully"
    )]
    applied_successfully: Option<bool>,
}

#[derive(Deserialize)]
struct RawPhysicalBackupData {
    #[serde(default)]
    earliest_physical_backup_date_unix: Option<i64>,
    #[serde(default)]
    latest_physical_backup_date_unix: Option<i64>,
}

#[derive(Deserialize)]
struct RawBackupEntry {
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    is_physical_backup: Option<bool>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    inserted_at: Option<String>,
}

/// Response from `GET /v1/projects/{ref}/database/backups` (`v1-list-all-backups`).
/// Spec: https://api.supabase.com/api/v1-json — returns `region`, `walg_enabled`, `pitr_enabled`,
/// `backups` (required array), and `physical_backup_data`.
#[derive(Deserialize)]
struct RawBackups {
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    walg_enabled: Option<bool>,
    #[serde(default)]
    pitr_enabled: Option<bool>,
    #[serde(default)]
    physical_backup_data: Option<RawPhysicalBackupData>,
    backups: Vec<RawBackupEntry>,
}

#[derive(Deserialize)]
struct RawAdvisorMetadata {
    #[serde(default)]
    entity: Option<String>,
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct RawAdvisorLint {
    name: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    categories: Vec<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    metadata: Option<RawAdvisorMetadata>,
    #[serde(default)]
    cache_key: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
}

/// Response from `GET /v1/projects/{ref}/advisors/security` (`v1-get-security-advisors`).
/// `lints` is required in https://api.supabase.com/api/v1-json.
#[derive(Deserialize)]
struct RawSecurityAdvisorReport {
    lints: Vec<RawAdvisorLint>,
}

#[derive(Deserialize)]
struct RawStorageBucket {
    id: String,
    name: String,
    #[serde(default)]
    public: Option<bool>,
}

/// Non-secret Auth settings from `GET /v1/projects/{ref}/config/auth` (`v1-get-auth-service-config`).
/// All MFA fields are `nullable: true` in https://api.supabase.com/api/v1-json; secret fields
/// (`jwt_secret`, `smtp_pass`, OAuth client secrets) are intentionally never decoded.
#[derive(Deserialize)]
struct RawAuthConfig {
    password_hibp_enabled: Option<bool>,
    password_min_length: Option<i64>,
    mailer_autoconfirm: Option<bool>,
    refresh_token_rotation_enabled: Option<bool>,
    #[serde(default)]
    mfa_totp_enroll_enabled: Option<bool>,
    #[serde(default)]
    mfa_totp_verify_enabled: Option<bool>,
    #[serde(default)]
    mfa_phone_enroll_enabled: Option<bool>,
    #[serde(default)]
    mfa_phone_verify_enabled: Option<bool>,
    #[serde(default)]
    mfa_web_authn_enroll_enabled: Option<bool>,
    #[serde(default)]
    mfa_web_authn_verify_enabled: Option<bool>,
    #[serde(default)]
    mfa_max_enrolled_factors: Option<i64>,
}

/// Read-only HTTP client for the Supabase Management API at one origin.
#[derive(Clone)]
pub struct Supabase {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Supabase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Supabase")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Supabase {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(open_compliance_core::http_defaults::REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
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

    fn endpoint(&self, path: &str) -> Url {
        let mut url = self.origin.clone();
        url.set_path(path);
        url.set_query(None);
        url
    }

    /// Executes one strictly read-only GET request with bounded Retry-After / X-RateLimit-Reset
    /// rate-limit backoff.
    async fn fetch_raw(
        &self,
        url: Url,
        token: &Token,
        deadline: Instant,
    ) -> Result<Vec<u8>, FetchError> {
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
                Ok(Err(_)) => return Err(FetchError::Source(SourceError::Unavailable)),
                Err(_) if rate_limited => return Err(FetchError::Source(SourceError::RateLimited)),
                Err(_) => return Err(FetchError::Source(SourceError::Unavailable)),
            };
            match response.status() {
                StatusCode::OK => {
                    return open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .map_err(|err| match err {
                        open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                            FetchError::Source(SourceError::ResponseTooLarge)
                        }
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                            if rate_limited =>
                        {
                            FetchError::Source(SourceError::RateLimited)
                        }
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                        | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                            FetchError::Source(SourceError::Unavailable)
                        }
                    });
                }
                StatusCode::UNAUTHORIZED => {
                    return Err(FetchError::Source(SourceError::Authentication));
                }
                StatusCode::FORBIDDEN => {
                    return Err(FetchError::Source(SourceError::PermissionDenied));
                }
                StatusCode::PAYMENT_REQUIRED => {
                    return Err(FetchError::Source(SourceError::PlanGated));
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    let wait_header = retry_after_header(response.headers(), Utc::now())
                        .or_else(|| {
                            response
                                .headers()
                                .get("x-ratelimit-reset")
                                .and_then(|value| value.to_str().ok())
                                .and_then(|value| rate_limit_reset(value, Utc::now()))
                        })
                        .ok_or(FetchError::Source(SourceError::RateLimited))?;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(FetchError::Source(SourceError::RateLimited));
                    }
                    let wait = if wait_header.is_zero() {
                        self.backoff_unit * 2u32.pow(retries)
                    } else {
                        wait_header
                    };
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(FetchError::Source(SourceError::RateLimited));
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                status @ (StatusCode::BAD_REQUEST
                | StatusCode::NOT_FOUND
                | StatusCode::METHOD_NOT_ALLOWED
                | StatusCode::GONE
                | StatusCode::NOT_IMPLEMENTED) => {
                    let body = if status == StatusCode::BAD_REQUEST {
                        open_compliance_core::connector_response_limit::read_response_body(
                            response,
                            Some(deadline),
                            None,
                        )
                        .await
                        .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    return Err(FetchError::Status(status, body));
                }
                _ => return Err(FetchError::Source(SourceError::Unavailable)),
            }
        }
    }

    pub async fn organization(
        &self,
        slug: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Organization, SourceError> {
        if !valid_path_segment(slug) {
            return Err(SourceError::InvalidResponse);
        }
        let url = self.endpoint(&format!("/v1/organizations/{slug}"));
        let bytes = self
            .fetch_raw(url, token, deadline)
            .await
            .map_err(FetchError::into_source)?;
        let raw: RawOrganization =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(Organization {
            id: raw.id,
            slug: raw
                .slug
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| slug.to_owned()),
            name: raw.name,
            plan: raw.plan,
        })
    }

    /// Reads every member of the organization via Management API v2 cursor pagination, falling
    /// back to v1 if v2 is unavailable (404/405/410/501).
    pub async fn members(
        &self,
        slug: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<OrgMember> {
        if !valid_path_segment(slug) {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::InvalidResponse),
            };
        }
        let mut url = self.endpoint(&format!("/v2/organizations/{slug}/members"));
        url.query_pairs_mut()
            .append_pair("page[size]", &PAGE_SIZE.to_string());
        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        for _ in 0..MAX_PAGES {
            let first = seen.len() == 1 && items.is_empty();
            match self.fetch_raw(url.clone(), token, deadline).await {
                Ok(bytes) => {
                    let page: RawV2MembersPage = match serde_json::from_slice(&bytes) {
                        Ok(page) => page,
                        Err(_) => {
                            return Listing {
                                items,
                                error: Some(SourceError::InvalidResponse),
                            };
                        }
                    };
                    items.extend(page.data.into_iter().map(|raw| {
                        OrgMember {
                            id: raw.id,
                            username: raw.attributes.username,
                            primary_email: raw.attributes.primary_email,
                            mfa_enabled: raw.attributes.mfa_enabled,
                            is_sso_user: raw.attributes.is_sso_user,
                            roles: raw
                                .attributes
                                .roles
                                .into_iter()
                                .map(|role| MemberRole {
                                    name: role.name,
                                    scope: role.scope,
                                    projects: role
                                        .projects
                                        .into_iter()
                                        .map(|project| MemberRoleProject {
                                            ref_id: project.ref_id,
                                            name: project.name,
                                        })
                                        .collect(),
                                })
                                .collect(),
                        }
                    }));
                    let next = page
                        .links
                        .next
                        .map(|link| link.trim().to_owned())
                        .filter(|link| !link.is_empty());
                    let Some(next) = next else {
                        return Listing { items, error: None };
                    };
                    match url.join(&next) {
                        Ok(next_url)
                            if next_url.origin() == self.origin.origin()
                                && seen.insert(next_url.to_string()) =>
                        {
                            url = next_url;
                        }
                        _ => {
                            return Listing {
                                items,
                                error: Some(SourceError::InvalidResponse),
                            };
                        }
                    }
                }
                Err(FetchError::Status(
                    StatusCode::NOT_FOUND
                    | StatusCode::METHOD_NOT_ALLOWED
                    | StatusCode::GONE
                    | StatusCode::NOT_IMPLEMENTED,
                    _,
                )) if first => {
                    return self.members_v1(slug, token, deadline).await;
                }
                Err(error) if first => {
                    return Listing {
                        items,
                        error: Some(error.into_source()),
                    };
                }
                Err(FetchError::Source(SourceError::RateLimited)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::RateLimited),
                    };
                }
                Err(FetchError::Source(SourceError::ResponseTooLarge)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::ResponseTooLarge),
                    };
                }
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
            }
        }
        Listing {
            items,
            error: Some(SourceError::PaginationGap),
        }
    }

    async fn members_v1(&self, slug: &str, token: &Token, deadline: Instant) -> Listing<OrgMember> {
        let url = self.endpoint(&format!("/v1/organizations/{slug}/members"));
        let bytes = match self.fetch_raw(url, token, deadline).await {
            Ok(bytes) => bytes,
            Err(err) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(err.into_source()),
                };
            }
        };
        let raw: Vec<RawV1Member> = match serde_json::from_slice(&bytes) {
            Ok(raw) => raw,
            Err(_) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                };
            }
        };
        let items = raw
            .into_iter()
            .map(|member| {
                let roles = member
                    .role_name
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty())
                    .map(|name| {
                        vec![MemberRole {
                            name,
                            scope: Some("organization".to_owned()),
                            projects: Vec::new(),
                        }]
                    })
                    .unwrap_or_default();
                OrgMember {
                    id: member.user_id,
                    username: member.user_name,
                    primary_email: member.email,
                    mfa_enabled: member.mfa_enabled,
                    is_sso_user: None,
                    roles,
                }
            })
            .collect();
        Listing { items, error: None }
    }

    /// Reads every project of the organization via v1 offset/limit pagination (which preserves
    /// `is_branch` so preview branches can be skipped).
    pub async fn projects(&self, slug: &str, token: &Token, deadline: Instant) -> Listing<Project> {
        if !valid_path_segment(slug) {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::InvalidResponse),
            };
        }
        let mut offset = 0usize;
        let mut items = Vec::new();
        let mut expected_total = 0usize;
        for page_index in 0..MAX_PAGES {
            let mut url = self.endpoint(&format!("/v1/organizations/{slug}/projects"));
            url.query_pairs_mut()
                .append_pair("offset", &offset.to_string())
                .append_pair("limit", &PAGE_SIZE.to_string());
            let first = page_index == 0;
            let bytes = match self.fetch_raw(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) if first => {
                    return Listing {
                        items,
                        error: Some(error.into_source()),
                    };
                }
                Err(FetchError::Source(SourceError::RateLimited)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::RateLimited),
                    };
                }
                Err(FetchError::Source(SourceError::ResponseTooLarge)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::ResponseTooLarge),
                    };
                }
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
            };
            let decoded: RawProjectsResponse = match serde_json::from_slice(&bytes) {
                Ok(decoded) => decoded,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(SourceError::InvalidResponse),
                    };
                }
            };
            match decoded {
                RawProjectsResponse::List(raw_projects) => {
                    let converted = match convert_projects(raw_projects) {
                        Ok(converted) => converted,
                        Err(error) => {
                            return Listing {
                                items,
                                error: Some(error),
                            };
                        }
                    };
                    items.extend(converted);
                    return Listing { items, error: None };
                }
                RawProjectsResponse::Paginated(envelope) => {
                    let page_len = envelope.projects.len();
                    let converted = match convert_projects(envelope.projects) {
                        Ok(converted) => converted,
                        Err(error) => {
                            return Listing {
                                items,
                                error: Some(error),
                            };
                        }
                    };
                    items.extend(converted);
                    let current_offset = envelope.pagination.offset.unwrap_or(offset);
                    let Some(next_offset) = current_offset.checked_add(page_len) else {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    };
                    // The largest total stands: a record deleted between pages lowers the next one and
                    // moves a record not read yet onto a page already read.
                    expected_total = expected_total.max(envelope.pagination.count);
                    if next_offset >= expected_total {
                        return Listing { items, error: None };
                    }
                    if page_len == 0 {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    offset = next_offset;
                }
            }
        }
        Listing {
            items,
            error: Some(SourceError::PaginationGap),
        }
    }

    pub async fn network_restrictions(
        &self,
        project_ref: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<NetworkRestrictions, SourceError> {
        if !valid_path_segment(project_ref) {
            return Err(SourceError::InvalidResponse);
        }
        let url = self.endpoint(&format!("/v1/projects/{project_ref}/network-restrictions"));
        let bytes = self.fetch_raw(url, token, deadline).await.map_err(|err| {
            err.into_source_with_bad_request_gate("not allowed to set up network restrictions")
        })?;
        let raw: RawNetworkRestrictions =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        let (has_config, db_allowed_cidrs, db_allowed_cidrs_v6) = match raw.config {
            Some(cfg) if cfg.db_allowed_cidrs.is_some() || cfg.db_allowed_cidrs_v6.is_some() => (
                true,
                cfg.db_allowed_cidrs.unwrap_or_default(),
                cfg.db_allowed_cidrs_v6.unwrap_or_default(),
            ),
            _ => (false, Vec::new(), Vec::new()),
        };
        Ok(NetworkRestrictions {
            entitlement: raw.entitlement,
            status: raw.status,
            has_config,
            db_allowed_cidrs,
            db_allowed_cidrs_v6,
        })
    }

    pub async fn ssl_enforcement(
        &self,
        project_ref: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<SslEnforcement, SourceError> {
        if !valid_path_segment(project_ref) {
            return Err(SourceError::InvalidResponse);
        }
        let url = self.endpoint(&format!("/v1/projects/{project_ref}/ssl-enforcement"));
        let bytes = self.fetch_raw(url, token, deadline).await.map_err(|err| {
            err.into_source_with_bad_request_gate("not allowed to configure ssl enforcements")
        })?;
        let raw: RawSslEnforcement =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(SslEnforcement {
            database_enforced: raw.current_config.and_then(|cfg| cfg.database),
            applied_successfully: raw.applied_successfully,
        })
    }

    pub async fn backups(
        &self,
        project_ref: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Backups, SourceError> {
        if !valid_path_segment(project_ref) {
            return Err(SourceError::InvalidResponse);
        }
        // Spec: https://api.supabase.com/api/v1-json (`v1-list-all-backups`) — HTTP 400 is not a
        // documented plan gate (Free-plan gating is checked via `/v1/organizations/{slug}` and HTTP
        // 402 via `fetch_raw`).
        let url = self.endpoint(&format!("/v1/projects/{project_ref}/database/backups"));
        let bytes = self
            .fetch_raw(url, token, deadline)
            .await
            .map_err(FetchError::into_source)?;
        let raw: RawBackups =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(Backups {
            region: raw.region,
            walg_enabled: raw.walg_enabled,
            pitr_enabled: raw.pitr_enabled,
            physical_backup_data: raw.physical_backup_data.map(|data| PhysicalBackupData {
                earliest_physical_backup_date_unix: data.earliest_physical_backup_date_unix,
                latest_physical_backup_date_unix: data.latest_physical_backup_date_unix,
            }),
            backups: raw
                .backups
                .into_iter()
                .map(|entry| BackupEntry {
                    id: entry.id,
                    is_physical_backup: entry.is_physical_backup,
                    status: entry.status,
                    inserted_at: entry.inserted_at,
                })
                .collect(),
        })
    }

    pub async fn security_advisors(
        &self,
        project_ref: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<SecurityAdvisorReport, SourceError> {
        if !valid_path_segment(project_ref) {
            return Err(SourceError::InvalidResponse);
        }
        // Spec: https://api.supabase.com/api/v1-json (`v1-get-security-advisors`) — Security Advisor
        // is available on all plans (Free–Enterprise), so HTTP 400 is an operational error
        // (`SourceError::Unavailable`), never `PlanGated`.
        let url = self.endpoint(&format!("/v1/projects/{project_ref}/advisors/security"));
        let bytes = self
            .fetch_raw(url, token, deadline)
            .await
            .map_err(FetchError::into_source)?;
        let raw: RawSecurityAdvisorReport =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(SecurityAdvisorReport {
            lints: raw
                .lints
                .into_iter()
                .map(|lint| {
                    let entity = lint.metadata.and_then(|meta| {
                        meta.entity.or_else(|| match (meta.schema, meta.name) {
                            (Some(schema), Some(name)) => Some(format!("{schema}.{name}")),
                            (None, Some(name)) => Some(name),
                            _ => None,
                        })
                    });
                    AdvisorLint {
                        name: lint.name,
                        title: lint.title,
                        level: lint.level,
                        categories: lint.categories,
                        detail: lint.detail,
                        entity,
                        cache_key: lint.cache_key,
                        remediation: lint.remediation,
                    }
                })
                .collect(),
        })
    }

    pub async fn storage_buckets(
        &self,
        project_ref: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Vec<StorageBucket>, SourceError> {
        if !valid_path_segment(project_ref) {
            return Err(SourceError::InvalidResponse);
        }
        let url = self.endpoint(&format!("/v1/projects/{project_ref}/storage/buckets"));
        let bytes = self
            .fetch_raw(url, token, deadline)
            .await
            .map_err(FetchError::into_source)?;
        let raw: Vec<RawStorageBucket> =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(raw
            .into_iter()
            .map(|bucket| StorageBucket {
                id: bucket.id,
                name: bucket.name,
                public: bucket.public,
            })
            .collect())
    }

    pub async fn auth_config(
        &self,
        project_ref: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<AuthConfig, SourceError> {
        if !valid_path_segment(project_ref) {
            return Err(SourceError::InvalidResponse);
        }
        let url = self.endpoint(&format!("/v1/projects/{project_ref}/config/auth"));
        let bytes = self
            .fetch_raw(url, token, deadline)
            .await
            .map_err(FetchError::into_source)?;
        let raw: RawAuthConfig =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(AuthConfig {
            password_hibp_enabled: raw.password_hibp_enabled,
            password_min_length: raw.password_min_length,
            mailer_autoconfirm: raw.mailer_autoconfirm,
            refresh_token_rotation_enabled: raw.refresh_token_rotation_enabled,
            mfa_totp_enroll_enabled: raw.mfa_totp_enroll_enabled,
            mfa_totp_verify_enabled: raw.mfa_totp_verify_enabled,
            mfa_phone_enroll_enabled: raw.mfa_phone_enroll_enabled,
            mfa_phone_verify_enabled: raw.mfa_phone_verify_enabled,
            mfa_web_authn_enroll_enabled: raw.mfa_web_authn_enroll_enabled,
            mfa_web_authn_verify_enabled: raw.mfa_web_authn_verify_enabled,
            mfa_max_enrolled_factors: raw.mfa_max_enrolled_factors,
        })
    }
}

fn convert_projects(raw_projects: Vec<RawProject>) -> Result<Vec<Project>, SourceError> {
    let mut converted = Vec::with_capacity(raw_projects.len());
    for raw in raw_projects {
        let ref_id = raw.ref_field.trim().to_owned();
        if !valid_path_segment(&ref_id) {
            return Err(SourceError::InvalidResponse);
        }
        converted.push(Project {
            ref_id,
            name: raw.name,
            region: raw.region,
            status: raw.status,
            is_branch: raw.is_branch,
            inserted_at: raw.inserted_at,
        });
    }
    Ok(converted)
}
