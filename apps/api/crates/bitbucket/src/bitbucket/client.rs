//! Read-only Bitbucket Cloud REST 2.0 client.
//!
//! Every request is a `GET` authenticated with a scoped API token (Bearer token, or Basic auth
//! with the dedicated service account's email). App passwords are never supported, and no admin
//! scope or write endpoint is ever called. The API token never prints, serializes, or enters logs,
//! and its plaintext memory is wiped on drop.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, SecondsFormat, Utc};
use open_compliance_connectors::http::retry_after_header;
use reqwest::{Client, Response, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::{Host, Url};
use utoipa::ToSchema;

use super::constants::{
    API_ORIGIN, HEADER_ACCEPTED_OAUTH_SCOPES, HEADER_OAUTH_SCOPES, HEADER_RATELIMIT_LIMIT,
    HEADER_RATELIMIT_NEARLIMIT, HEADER_RATELIMIT_RESOURCE, MAX_RESPONSE_BODY_BYTES,
    MAX_TOKEN_LENGTH, PAGELEN_MAX, PAGELEN_PULLREQUEST_MAX, SCOPE_PULLREQUEST_READ,
    SCOPE_REPOSITORY_READ, SCOPE_WORKSPACE_READ, WORKSPACE_MEMBERS_EMAIL_BATCH_MAX, normalize_id,
    valid_branch_name, valid_email, valid_repo_slug, valid_workspace_slug,
};
use crate::{connector_contract::CoverageReason, secret_file};
use open_compliance_core::http_defaults::REQUEST_TIMEOUT;

/// A Bitbucket Cloud scoped API token. Its value never prints or serializes, and its bytes are
/// wiped with volatile zeroing on drop.
#[derive(Clone, PartialEq, Eq)]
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
    /// Parses a scoped API token, rejecting empty, oversized, or non-graphic values.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        (!value.is_empty()
            && value.len() <= MAX_TOKEN_LENGTH
            && value.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(value.to_owned()))
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn from_opened(plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain).ok().and_then(Self::parse)
    }

    /// Builds the `Authorization` header: Basic auth when an Atlassian account email is provided,
    /// otherwise Bearer auth. Marked sensitive so HTTP libraries never log it, and wipes temporary
    /// credential buffers immediately.
    fn authorization_header(
        &self,
        account_email: Option<&str>,
    ) -> Result<header::HeaderValue, SourceError> {
        let mut raw = match account_email
            .map(str::trim)
            .filter(|email| !email.is_empty())
        {
            Some(email) => {
                let mut pair = format!("{email}:{}", self.0);
                let mut encoded = STANDARD.encode(pair.as_bytes());
                secret_file::wipe_string(&mut pair);
                let header_raw = format!("Basic {encoded}");
                secret_file::wipe_string(&mut encoded);
                header_raw
            }
            None => format!("Bearer {}", self.0),
        };
        let result = header::HeaderValue::from_str(&raw).map_err(|_| SourceError::Authentication);
        secret_file::wipe_string(&mut raw);
        let mut value = result?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// Rate-limit metadata reported by Bitbucket Cloud's `X-RateLimit-*` and `Retry-After` headers.
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-request-limits/>.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketRateLimitInfo)]
pub struct RateLimitInfo {
    #[schema(required = true)]
    pub limit: Option<String>,
    #[schema(required = true)]
    pub resource: Option<String>,
    #[schema(required = true)]
    pub near_limit: Option<bool>,
    #[schema(required = true)]
    pub retry_after_seconds: Option<u64>,
}

/// Classification of Bitbucket Cloud provider failures.
///
/// Distinct from one another: 401 (`Authentication`, expired/revoked token) is never misclassified
/// as 403 (`ScopeDenied` or `WorkspaceAdminRequired`), and 429 (`RateLimited`) stays distinct from
/// 5xx/transport failures (`Unavailable`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BitbucketSourceError)]
pub enum SourceError {
    /// HTTP 401: expired, revoked, or invalid API token.
    Authentication,
    /// HTTP 403: token lacks the required read scope (the missing scope is recorded separately).
    ScopeDenied,
    /// HTTP 403 on workspace/repository permissions or member email filtering: caller is not a
    /// workspace administrator.
    WorkspaceAdminRequired,
    /// HTTP 404: workspace, repository, or pull request was not found.
    NotFound,
    /// The repository has no branch of the name set as its production branch.
    BranchNotFound,
    /// HTTP 429: Bitbucket Cloud one-hour rolling rate limit reached.
    RateLimited,
    /// A later page of a paginated listing failed after earlier pages were read.
    PaginationGap,
    /// Network, timeout, TLS, or 5xx error.
    Unavailable,
    /// Malformed response JSON, cross-origin `next` link, or pagination loop.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

impl SourceError {
    pub fn coverage_reason(self) -> CoverageReason {
        match self {
            Self::Authentication | Self::ScopeDenied | Self::WorkspaceAdminRequired => {
                CoverageReason::MissingPermission
            }
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::BranchNotFound => CoverageReason::NotStated,
            Self::NotFound | Self::Unavailable | Self::InvalidResponse | Self::ResponseTooLarge => {
                CoverageReason::SourceUnavailable
            }
        }
    }
}

/// Error details for one failed API operation, naming the missing scope or rate-limit headers
/// when applicable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = BitbucketCallFailure)]
pub struct CallFailure {
    pub error: SourceError,
    #[schema(required = true)]
    pub missing_scope: Option<String>,
    #[schema(required = true)]
    pub rate_limit: Option<RateLimitInfo>,
}

impl CallFailure {
    pub fn of(error: SourceError) -> Self {
        Self {
            error,
            missing_scope: None,
            rate_limit: None,
        }
    }

    pub fn missing_scope(scope: &str) -> Self {
        Self {
            error: SourceError::ScopeDenied,
            missing_scope: Some(scope.to_owned()),
            rate_limit: None,
        }
    }

    pub fn rate_limited(rate_limit: Option<RateLimitInfo>) -> Self {
        Self {
            error: SourceError::RateLimited,
            missing_scope: None,
            rate_limit,
        }
    }
}

/// Paginated listing result: items read so far plus any failure that stopped pagination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listing<T> {
    pub(crate) items: Vec<T>,
    pub(crate) failure: Option<CallFailure>,
}

/// Result of batched email lookup against `GET /2.0/workspaces/{workspace}/members?q=user.email IN (...)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EmailLookup {
    /// Verified `normalized_uuid -> email` correlations returned by Bitbucket Cloud.
    pub(crate) emails_by_uuid: BTreeMap<String, String>,
    pub(crate) failure: Option<CallFailure>,
}

/// Bitbucket workspace summary (`GET /2.0/workspaces/{workspace}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WorkspaceInfo {
    pub(crate) uuid: String,
    pub(crate) slug: String,
    pub(crate) name: String,
}

/// Bitbucket repository summary (`GET /2.0/repositories/{workspace}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketRepositorySummary)]
pub struct RepositoryInfo {
    pub uuid: String,
    pub slug: String,
    pub full_name: String,
    #[schema(required = true)]
    pub main_branch: Option<String>,
    #[schema(required = true)]
    pub is_private: Option<bool>,
    #[schema(required = true)]
    pub updated_on: Option<DateTime<Utc>>,
}

/// Bitbucket user/account reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketAccountRef)]
pub struct AccountRef {
    #[schema(required = true)]
    pub uuid: Option<String>,
    #[schema(required = true)]
    pub account_id: Option<String>,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
}

/// Pull request participant (`pullrequest.participants[*]`).
/// Note: field is named `participant_role` with `#[serde(rename = "role")]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketParticipant)]
pub struct ParticipantRecord {
    #[schema(required = true)]
    pub user_uuid: Option<String>,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[serde(rename = "role")]
    #[schema(required = true)]
    pub participant_role: Option<String>,
    pub approved: bool,
    #[schema(required = true)]
    pub state: Option<String>,
    #[schema(required = true)]
    pub participated_on: Option<DateTime<Utc>>,
}

/// Pull request approval event from `/activity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketApprovalEvent)]
pub struct ApprovalEvent {
    #[schema(required = true)]
    pub user_uuid: Option<String>,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub date: Option<DateTime<Utc>>,
}

/// Pull request update event from `/activity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketUpdateEvent)]
pub struct UpdateEvent {
    #[schema(required = true)]
    pub date: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub state: Option<String>,
    #[schema(required = true)]
    pub title: Option<String>,
    #[schema(required = true)]
    pub author_uuid: Option<String>,
    #[schema(required = true)]
    pub reason: Option<String>,
    #[schema(required = true)]
    pub source_commit: Option<String>,
    #[schema(required = true)]
    pub source_branch: Option<String>,
    #[schema(required = true)]
    pub destination_commit: Option<String>,
    #[schema(required = true)]
    pub destination_branch: Option<String>,
}

/// Pull request list summary (`GET /2.0/repositories/{workspace}/{repo_slug}/pullrequests?q=state="MERGED"...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PullRequestSummary {
    pub(crate) id: u64,
    pub(crate) title: String,
    pub(crate) state: Option<String>,
    pub(crate) destination_branch: Option<String>,
    pub(crate) updated_on: Option<DateTime<Utc>>,
}

/// Pull request detail (`GET /2.0/repositories/{workspace}/{repo_slug}/pullrequests/{id}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PullRequestDetail {
    pub(crate) title: String,
    pub(crate) author: Option<AccountRef>,
    pub(crate) destination_branch: Option<String>,
    pub(crate) destination_commit: Option<String>,
    pub(crate) merge_commit: Option<String>,
    pub(crate) closed_by: Option<AccountRef>,
    pub(crate) created_on: Option<DateTime<Utc>>,
    pub(crate) updated_on: Option<DateTime<Utc>>,
    pub(crate) participants: Option<Vec<ParticipantRecord>>,
}

/// Parsed pull request activity log (`GET .../pullrequests/{id}/activity`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PullRequestActivity {
    pub(crate) approvals: Vec<ApprovalEvent>,
    pub(crate) updates: Vec<UpdateEvent>,
    pub(crate) complete: bool,
    pub(crate) failure: Option<CallFailure>,
}

/// Workspace member (`GET /2.0/workspaces/{workspace}/members`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketWorkspaceMember)]
pub struct WorkspaceMember {
    pub uuid: String,
    #[schema(required = true)]
    pub account_id: Option<String>,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub email: Option<String>,
}

/// Workspace permission entry (`GET /2.0/workspaces/{workspace}/permissions`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketWorkspacePermission)]
pub struct WorkspacePermission {
    pub user_uuid: String,
    #[serde(default)]
    #[schema(required = true)]
    pub account_id: Option<String>,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[serde(default)]
    #[schema(required = true)]
    pub email: Option<String>,
    /// `owner`, `collaborator`, `member`, or `None` when omitted by Bitbucket.
    #[schema(required = true)]
    pub permission: Option<String>,
}

/// Repository permission entry (`GET /2.0/workspaces/{workspace}/permissions/repositories`),
/// carrying `user.has_2fa_enabled`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = BitbucketRepositoryPermission)]
pub struct RepositoryPermission {
    pub user_uuid: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub has_2fa_enabled: Option<bool>,
    #[schema(required = true)]
    pub repository_full_name: Option<String>,
    #[schema(required = true)]
    pub permission: Option<String>,
}

/// Validates and normalizes `api_base_url`.
///
/// In secure (production) deployments, only `https://api.bitbucket.org` is accepted.
/// In non-secure (local test / loopback) deployments, loopback `http://` or `https://`
/// origins are also permitted so synthetic Bitbucket fixtures can run without live calls.
pub(crate) fn validate_api_base_url(raw: Option<&str>, secure_deployment: bool) -> Option<Url> {
    let raw = raw.map(str::trim).filter(|value| !value.is_empty());
    let parsed = match raw {
        None => Url::parse(API_ORIGIN).ok()?,
        Some(value) => Url::parse(value).ok()?,
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let is_bitbucket_cloud = parsed.scheme() == "https"
        && parsed.host_str() == Some("api.bitbucket.org")
        && parsed.port().is_none();
    if is_bitbucket_cloud {
        return Some(parsed);
    }
    if secure_deployment {
        return None;
    }
    let loopback = match parsed.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    (loopback && matches!(parsed.scheme(), "http" | "https")).then_some(parsed)
}

/// Bitbucket Cloud REST 2.0 client bound to one origin.
#[derive(Clone)]
pub(crate) struct BitbucketClient {
    http: Client,
    origin: Url,
}

impl fmt::Debug for BitbucketClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BitbucketClient")
            .field("origin", &self.origin.as_str())
            .finish()
    }
}

#[derive(Deserialize)]
struct Paginated<T> {
    values: Vec<T>,
    #[serde(default)]
    next: Option<String>,
    /// How many records the whole listing has. Bitbucket leaves it out of some listings.
    #[serde(default)]
    size: Option<usize>,
}

#[derive(Deserialize)]
struct RawWorkspace {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct RawBranchRef {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct RawCommitRef {
    #[serde(default)]
    hash: Option<String>,
}

#[derive(Deserialize)]
struct RawEndpoint {
    #[serde(default)]
    branch: Option<RawBranchRef>,
    #[serde(default)]
    commit: Option<RawCommitRef>,
}

#[derive(Deserialize)]
struct RawRepository {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    full_name: Option<String>,
    #[serde(default)]
    mainbranch: Option<RawBranchRef>,
    #[serde(default)]
    is_private: Option<bool>,
    #[serde(default)]
    updated_on: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawAccount {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    has_2fa_enabled: Option<bool>,
}

impl From<RawAccount> for AccountRef {
    fn from(raw: RawAccount) -> Self {
        Self {
            uuid: raw.uuid.filter(|value| !value.trim().is_empty()),
            account_id: raw.account_id.filter(|value| !value.trim().is_empty()),
            display_name: raw.display_name.filter(|value| !value.trim().is_empty()),
            email: raw.email.filter(|value| !value.trim().is_empty()),
        }
    }
}

#[derive(Deserialize)]
struct RawParticipant {
    #[serde(default)]
    user: Option<RawAccount>,
    #[serde(default, rename = "role")]
    participant_role: Option<String>,
    #[serde(default)]
    approved: bool,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    participated_on: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawPullRequest {
    id: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    author: Option<RawAccount>,
    #[serde(default)]
    destination: Option<RawEndpoint>,
    #[serde(default)]
    merge_commit: Option<RawCommitRef>,
    #[serde(default)]
    closed_by: Option<RawAccount>,
    #[serde(default)]
    created_on: Option<DateTime<Utc>>,
    #[serde(default)]
    updated_on: Option<DateTime<Utc>>,
    #[serde(default)]
    participants: Option<Vec<RawParticipant>>,
}

#[derive(Deserialize)]
struct RawActivityEntry {
    #[serde(default)]
    approval: Option<RawApprovalEvent>,
    #[serde(default)]
    update: Option<RawUpdateEvent>,
}

#[derive(Deserialize)]
struct RawApprovalEvent {
    #[serde(default)]
    date: Option<DateTime<Utc>>,
    #[serde(default)]
    user: Option<RawAccount>,
}

#[derive(Deserialize)]
struct RawUpdateEvent {
    #[serde(default)]
    date: Option<DateTime<Utc>>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    author: Option<RawAccount>,
    #[serde(default)]
    source: Option<RawEndpoint>,
    #[serde(default)]
    destination: Option<RawEndpoint>,
}

#[derive(Deserialize)]
struct RawWorkspaceMembership {
    #[serde(default)]
    user: Option<RawAccount>,
    #[serde(default)]
    permission: Option<String>,
}

#[derive(Deserialize)]
struct RawRepositoryPermission {
    #[serde(default)]
    user: Option<RawAccount>,
    #[serde(default)]
    repository: Option<RawPermissionRepo>,
    #[serde(default)]
    permission: Option<String>,
}

#[derive(Deserialize)]
struct RawPermissionRepo {
    #[serde(default)]
    full_name: Option<String>,
}

/// Bitbucket Cloud error response envelope.
/// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (`#/components/schemas/error`
/// defines `error.detail` as `"type": "string"`, while scope-denial 403s may return a structured
/// `{required, granted}` object; accept both plus any arbitrary JSON value so `error.message` is
/// never discarded on decode).
#[derive(Deserialize)]
struct BitbucketErrorBody {
    #[serde(default)]
    error: Option<BitbucketErrorDetail>,
}

#[derive(Deserialize)]
struct BitbucketErrorDetail {
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    detail: Option<BitbucketErrorDetailValue>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BitbucketErrorDetailValue {
    Scope(BitbucketScopeDetail),
    Text(String),
    #[allow(dead_code)]
    Other(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
struct BitbucketScopeDetail {
    #[serde(default)]
    required: Option<Vec<String>>,
    #[serde(default)]
    granted: Option<Vec<String>>,
}

fn parse_rate_limit_headers(
    headers: &header::HeaderMap,
    now: DateTime<Utc>,
) -> Option<RateLimitInfo> {
    let limit = headers
        .get(HEADER_RATELIMIT_LIMIT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let resource = headers
        .get(HEADER_RATELIMIT_RESOURCE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let near_limit = headers
        .get(HEADER_RATELIMIT_NEARLIMIT)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| match value.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        });
    let retry_after_seconds = retry_after_header(headers, now).map(|duration| duration.as_secs());
    if limit.is_none()
        && resource.is_none()
        && near_limit.is_none()
        && retry_after_seconds.is_none()
    {
        None
    } else {
        Some(RateLimitInfo {
            limit,
            resource,
            near_limit,
            retry_after_seconds,
        })
    }
}

/// Maps legacy Bitbucket scope names (e.g. `pullrequest`, `repository`, `account`) to current
/// granular scoped API token names.
/// Source: <https://support.atlassian.com/bitbucket-cloud/docs/api-token-permissions/>.
fn canonical_scope_name(raw: &str, expected_scope: &'static str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pullrequest" | "read:pullrequest:bitbucket" => SCOPE_PULLREQUEST_READ.to_owned(),
        "repository" | "read:repository:bitbucket" => SCOPE_REPOSITORY_READ.to_owned(),
        "account" | "workspace" | "read:workspace:bitbucket" => SCOPE_WORKSPACE_READ.to_owned(),
        other if !other.is_empty() => other.to_owned(),
        _ => expected_scope.to_owned(),
    }
}

/// Classifies an HTTP 403 Forbidden response from Bitbucket Cloud.
///
/// Distinguishes:
/// - Missing scoped API token permission -> `ScopeDenied` naming the missing scope;
/// - Caller is not a workspace administrator on admin-gated read endpoints ->
///   `WorkspaceAdminRequired`.
pub(crate) fn classify_forbidden(
    headers: &header::HeaderMap,
    body: &[u8],
    expected_scope: &'static str,
    admin_gated: bool,
    scope_already_verified: bool,
) -> CallFailure {
    let parsed_body = serde_json::from_slice::<BitbucketErrorBody>(body).ok();
    let error_detail = parsed_body
        .as_ref()
        .and_then(|parsed| parsed.error.as_ref());
    let message_lower = error_detail
        .and_then(|detail| detail.message.as_deref())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let detail_text_lower = match error_detail.and_then(|error| error.detail.as_ref()) {
        Some(BitbucketErrorDetailValue::Text(text)) => text.to_ascii_lowercase(),
        _ => String::new(),
    };

    // Check explicit required/granted scope detail from Bitbucket 403 JSON payload.
    if let Some(BitbucketErrorDetailValue::Scope(detail)) =
        error_detail.and_then(|error| error.detail.as_ref())
        && let Some(required) = &detail.required
    {
        let granted: BTreeSet<String> = detail
            .granted
            .iter()
            .flatten()
            .map(|scope| canonical_scope_name(scope, expected_scope))
            .collect();
        if let Some(missing) = required
            .iter()
            .map(|scope| canonical_scope_name(scope, expected_scope))
            .find(|scope| !granted.contains(scope))
        {
            return CallFailure::missing_scope(&missing);
        }
    }

    // Check OAuth scope headers if provided by Bitbucket.
    if let Some(granted_header) = headers
        .get(HEADER_OAUTH_SCOPES)
        .and_then(|value| value.to_str().ok())
    {
        let granted: BTreeSet<String> = granted_header
            .split([',', ' '])
            .map(str::trim)
            .filter(|scope| !scope.is_empty())
            .map(|scope| canonical_scope_name(scope, expected_scope))
            .collect();
        let accepted: Vec<String> = headers
            .get(HEADER_ACCEPTED_OAUTH_SCOPES)
            .and_then(|value| value.to_str().ok())
            .map(|raw| {
                raw.split([',', ' '])
                    .map(str::trim)
                    .filter(|scope| !scope.is_empty())
                    .map(|scope| canonical_scope_name(scope, expected_scope))
                    .collect()
            })
            .unwrap_or_default();
        if !accepted.is_empty() {
            if let Some(missing) = accepted.iter().find(|scope| !granted.contains(*scope)) {
                return CallFailure::missing_scope(missing);
            }
        } else if !granted.contains(expected_scope) {
            return CallFailure::missing_scope(expected_scope);
        }
    }

    // Check if the error message or string detail explicitly names missing token scopes.
    if message_lower.contains("scope") || detail_text_lower.contains("scope") {
        return CallFailure::missing_scope(expected_scope);
    }

    // Admin-gated endpoints (e.g. GET /2.0/workspaces/{workspace}/permissions/repositories)
    // answer 403 when the service account is not a workspace administrator.
    if admin_gated
        && (message_lower.contains("admin")
            || message_lower.contains("owner")
            || detail_text_lower.contains("admin")
            || detail_text_lower.contains("owner"))
    {
        return CallFailure::of(SourceError::WorkspaceAdminRequired);
    }

    if message_lower.contains("privilege")
        || message_lower.contains("lacks")
        || detail_text_lower.contains("privilege")
        || detail_text_lower.contains("lacks")
    {
        return CallFailure::missing_scope(expected_scope);
    }

    if admin_gated && scope_already_verified {
        return CallFailure::of(SourceError::WorkspaceAdminRequired);
    }

    CallFailure::missing_scope(expected_scope)
}

/// Streams a response body under `deadline`, refusing payloads larger than the effective limit.
async fn read_bounded_body(
    response: Response,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, CallFailure> {
    match open_compliance_core::connector_response_limit::read_response_body(
        response,
        Some(deadline),
        Some(max_bytes),
    )
    .await
    {
        Ok(bytes) => Ok(bytes),
        Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
            Err(CallFailure::of(SourceError::ResponseTooLarge))
        }
        Err(
            open_compliance_core::connector_response_limit::BodyReadError::TimedOut
            | open_compliance_core::connector_response_limit::BodyReadError::Transport,
        ) => Err(CallFailure::of(SourceError::Unavailable)),
    }
}

impl BitbucketClient {
    pub(crate) fn new(origin: Url) -> Result<Self, SourceError> {
        let http = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self { http, origin })
    }

    #[allow(clippy::too_many_arguments)]
    async fn get_bytes(
        &self,
        url: Url,
        token: &ApiToken,
        account_email: Option<&str>,
        expected_scope: &'static str,
        admin_gated: bool,
        scope_already_verified: bool,
        deadline: Instant,
    ) -> Result<(Vec<u8>, Option<RateLimitInfo>), CallFailure> {
        let auth = token
            .authorization_header(account_email)
            .map_err(CallFailure::of)?;
        let request = self
            .http
            .get(url)
            .header(header::ACCEPT, "application/json")
            .header(header::AUTHORIZATION, auth);
        let response = match tokio::time::timeout_at(deadline, request.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) | Err(_) => return Err(CallFailure::of(SourceError::Unavailable)),
        };
        let status = response.status();
        let headers = response.headers().clone();
        let rate_limit = parse_rate_limit_headers(&headers, Utc::now());
        match status {
            StatusCode::OK => {
                let bytes = read_bounded_body(response, deadline, MAX_RESPONSE_BODY_BYTES).await?;
                Ok((bytes, rate_limit))
            }
            StatusCode::UNAUTHORIZED => Err(CallFailure::of(SourceError::Authentication)),
            StatusCode::FORBIDDEN => {
                // Bound and deadline-cap the 403 error body so a stalled or oversized response
                // falls back to status/header classification instead of ResponseTooLarge.
                let body = open_compliance_core::connector_response_limit::read_error_body(
                    response,
                    Some(deadline),
                    Some(MAX_RESPONSE_BODY_BYTES),
                )
                .await
                .ok()
                .flatten()
                .unwrap_or_default();
                Err(classify_forbidden(
                    &headers,
                    &body,
                    expected_scope,
                    admin_gated,
                    scope_already_verified,
                ))
            }
            StatusCode::NOT_FOUND => Err(CallFailure::of(SourceError::NotFound)),
            StatusCode::TOO_MANY_REQUESTS => Err(CallFailure::rate_limited(rate_limit)),
            _ => Err(CallFailure::of(SourceError::Unavailable)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn get_json<T: DeserializeOwned>(
        &self,
        url: Url,
        token: &ApiToken,
        account_email: Option<&str>,
        expected_scope: &'static str,
        admin_gated: bool,
        scope_already_verified: bool,
        deadline: Instant,
    ) -> Result<T, CallFailure> {
        let (bytes, _) = self
            .get_bytes(
                url,
                token,
                account_email,
                expected_scope,
                admin_gated,
                scope_already_verified,
                deadline,
            )
            .await?;
        serde_json::from_slice(&bytes).map_err(|_| CallFailure::of(SourceError::InvalidResponse))
    }

    /// Follows Bitbucket Cloud's paginated envelope (`values` + `next`) until `next` is absent.
    /// Any cross-origin `next` link, loop, or mid-pagination error stops the listing and marks it
    /// incomplete. A stated size that falls between two pages marks it too, once it is read to its
    /// end: a deleted record moved one not read yet onto a page already read.
    #[allow(clippy::too_many_arguments)]
    async fn list_paginated<T: DeserializeOwned>(
        &self,
        mut url: Url,
        token: &ApiToken,
        account_email: Option<&str>,
        expected_scope: &'static str,
        admin_gated: bool,
        scope_already_verified: bool,
        deadline: Instant,
    ) -> Listing<T> {
        let mut seen = BTreeSet::from([url.to_string()]);
        let mut items = Vec::new();
        let mut largest_size: Option<usize> = None;
        let mut shrank = false;
        loop {
            let first_page = seen.len() == 1;
            match self
                .get_json::<Paginated<T>>(
                    url.clone(),
                    token,
                    account_email,
                    expected_scope,
                    admin_gated,
                    scope_already_verified,
                    deadline,
                )
                .await
            {
                Ok(page) => {
                    items.extend(page.values);
                    shrank |= page.size.is_some() && page.size < largest_size;
                    largest_size = largest_size.max(page.size);
                    let Some(next_raw) = page
                        .next
                        .as_deref()
                        .map(str::trim)
                        .filter(|next| !next.is_empty())
                    else {
                        return Listing {
                            items,
                            failure: shrank.then(|| CallFailure::of(SourceError::PaginationGap)),
                        };
                    };
                    match url.join(next_raw) {
                        Ok(next_url)
                            if next_url.origin() == self.origin.origin()
                                && seen.insert(next_url.to_string()) =>
                        {
                            url = next_url;
                        }
                        _ => {
                            return Listing {
                                items,
                                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
                            };
                        }
                    }
                }
                Err(failure) => {
                    let failure = if first_page
                        || matches!(
                            failure.error,
                            SourceError::Authentication
                                | SourceError::ScopeDenied
                                | SourceError::WorkspaceAdminRequired
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        ) {
                        failure
                    } else {
                        CallFailure::of(SourceError::PaginationGap)
                    };
                    return Listing {
                        items,
                        failure: Some(failure),
                    };
                }
            }
        }
    }

    /// Builds a Bitbucket Cloud REST 2.0 URL, validating and percent-encoding every path segment
    /// through `url::PathSegmentsMut::push` so traversal segments and delimiter injection are
    /// impossible.
    pub(crate) fn endpoint(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Url, CallFailure> {
        for segment in segments {
            if segment.is_empty()
                || matches!(*segment, "." | "..")
                || segment
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '/' | '\\'))
            {
                return Err(CallFailure::of(SourceError::InvalidResponse));
            }
        }
        let mut url = self.origin.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| CallFailure::of(SourceError::InvalidResponse))?;
            path.clear();
            path.push("2.0");
            for segment in segments {
                path.push(segment);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    /// Reads workspace metadata (`GET /2.0/workspaces/{workspace}`).
    /// Scope: `read:workspace:bitbucket`.
    /// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (`/workspaces/{workspace}`).
    pub(crate) async fn workspace(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        deadline: Instant,
    ) -> Result<WorkspaceInfo, CallFailure> {
        if !valid_workspace_slug(bb_workspace) {
            return Err(CallFailure::of(SourceError::InvalidResponse));
        }
        let url = self.endpoint(&["workspaces", bb_workspace], &[])?;
        let raw: RawWorkspace = self
            .get_json(
                url,
                token,
                account_email,
                SCOPE_WORKSPACE_READ,
                false,
                false,
                deadline,
            )
            .await?;
        let slug = raw
            .slug
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| bb_workspace.to_owned());
        let uuid = raw
            .uuid
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| CallFailure::of(SourceError::InvalidResponse))?;
        let name = raw
            .name
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| slug.clone());
        Ok(WorkspaceInfo { uuid, slug, name })
    }

    /// Lists all repositories in the workspace (`GET /2.0/repositories/{workspace}`).
    /// Scope: `read:repository:bitbucket`.
    /// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (`/repositories/{workspace}`).
    pub(crate) async fn repositories(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        deadline: Instant,
    ) -> Listing<RepositoryInfo> {
        if !valid_workspace_slug(bb_workspace) {
            return Listing {
                items: Vec::new(),
                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
            };
        }
        let url = match self.endpoint(&["repositories", bb_workspace], &[("pagelen", PAGELEN_MAX)])
        {
            Ok(url) => url,
            Err(failure) => {
                return Listing {
                    items: Vec::new(),
                    failure: Some(failure),
                };
            }
        };
        let listing = self
            .list_paginated::<RawRepository>(
                url,
                token,
                account_email,
                SCOPE_REPOSITORY_READ,
                false,
                false,
                deadline,
            )
            .await;
        let mut items = Vec::with_capacity(listing.items.len());
        for raw in listing.items {
            let (Some(uuid), Some(slug), Some(full_name)) = (
                raw.uuid.filter(|value| !value.trim().is_empty()),
                raw.slug.filter(|value| !value.trim().is_empty()),
                raw.full_name.filter(|value| !value.trim().is_empty()),
            ) else {
                return Listing {
                    items,
                    failure: Some(CallFailure::of(SourceError::InvalidResponse)),
                };
            };
            items.push(RepositoryInfo {
                uuid,
                slug,
                full_name,
                main_branch: raw
                    .mainbranch
                    .and_then(|branch| branch.name)
                    .filter(|name| !name.trim().is_empty()),
                is_private: raw.is_private,
                updated_on: raw.updated_on,
            });
        }
        Listing {
            items,
            failure: listing.failure,
        }
    }

    /// Lists merged pull requests for a repository
    /// (`GET /2.0/repositories/{workspace}/{repo_slug}/pullrequests?pagelen=50&q=state="MERGED"...`).
    ///
    /// Uses `pagelen=50` (maximum accepted by Bitbucket Cloud pull request endpoints; `100` returns
    /// HTTP 400 `Invalid pagelen`). Always puts `state="MERGED"` inside BBQL `q` because Bitbucket
    /// Cloud ignores the separate `state=` query parameter whenever `q` is present, and adds
    /// `destination.branch.name="..."` plus an unquoted ISO 8601 lower `updated_on` bound per
    /// <https://developer.atlassian.com/cloud/bitbucket/rest/intro/#filtering> and
    /// <https://developer.atlassian.com/cloud/bitbucket/rest/api-group-pullrequests/#api-repositories-workspace-repo-slug-pullrequests-get>.
    /// Sorted by creation, and the upper bound is applied here, not in `q`: with it in `q`, a pull
    /// request updated while the pages are read leaves the listing and moves another one onto a
    /// page already read, so that one is never seen.
    /// Also decodes `state` into [`PullRequestSummary`] and defensively filters to `Some("MERGED")`.
    /// Scope: `read:pullrequest:bitbucket`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn merged_pull_requests(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        repo_slug: &str,
        destination_branch: Option<&str>,
        window_from: Option<DateTime<Utc>>,
        window_until: Option<DateTime<Utc>>,
        deadline: Instant,
    ) -> Listing<PullRequestSummary> {
        if !valid_workspace_slug(bb_workspace) || !valid_repo_slug(repo_slug) {
            return Listing {
                items: Vec::new(),
                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
            };
        }
        let mut clauses = vec!["state=\"MERGED\"".to_owned()];
        if let Some(branch) = destination_branch
            .map(str::trim)
            .filter(|b| !b.is_empty() && !b.contains(['"', '\\']) && valid_branch_name(b))
        {
            clauses.push(format!("destination.branch.name=\"{branch}\""));
        }
        if let Some(from) = window_from {
            clauses.push(format!(
                "updated_on >= {}",
                from.to_rfc3339_opts(SecondsFormat::AutoSi, true)
            ));
        }
        let q = clauses.join(" AND ");
        let query = [
            ("pagelen", PAGELEN_PULLREQUEST_MAX),
            ("q", q.as_str()),
            ("sort", "created_on"),
        ];
        let url = match self.endpoint(
            &["repositories", bb_workspace, repo_slug, "pullrequests"],
            &query,
        ) {
            Ok(url) => url,
            Err(failure) => {
                return Listing {
                    items: Vec::new(),
                    failure: Some(failure),
                };
            }
        };
        let listing = self
            .list_paginated::<RawPullRequest>(
                url,
                token,
                account_email,
                SCOPE_PULLREQUEST_READ,
                false,
                false,
                deadline,
            )
            .await;
        // Bitbucket answers a misspelled branch with an empty list too.
        let mut failure = listing.failure;
        if listing.items.is_empty()
            && failure.is_none()
            && let Some(branch) = destination_branch
        {
            failure = self
                .require_branch(
                    token,
                    account_email,
                    bb_workspace,
                    repo_slug,
                    branch.trim(),
                    deadline,
                )
                .await
                .err();
        }
        let items = listing
            .items
            .into_iter()
            .filter(|pr| {
                pr.state
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|state| state.eq_ignore_ascii_case("MERGED"))
            })
            .filter(|pr| {
                window_until
                    .is_none_or(|until| pr.updated_on.is_none_or(|updated| updated <= until))
            })
            .map(|pr| PullRequestSummary {
                id: pr.id,
                title: pr.title,
                state: pr.state,
                destination_branch: pr
                    .destination
                    .and_then(|dest| dest.branch)
                    .and_then(|branch| branch.name)
                    .filter(|name| !name.trim().is_empty()),
                updated_on: pr.updated_on,
            })
            .collect();
        Listing { items, failure }
    }

    /// Fails unless the repository has the branch
    /// (`GET /2.0/repositories/{workspace}/{repo_slug}/refs/branches`).
    /// Scope: `read:repository:bitbucket`.
    /// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json>
    async fn require_branch(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        repo_slug: &str,
        branch: &str,
        deadline: Instant,
    ) -> Result<(), CallFailure> {
        if branch.contains(['"', '\\']) || !valid_branch_name(branch) {
            return Err(CallFailure::of(SourceError::BranchNotFound));
        }
        let url = self.endpoint(
            &["repositories", bb_workspace, repo_slug, "refs", "branches"],
            &[
                ("pagelen", PAGELEN_MAX),
                ("q", &format!("name=\"{branch}\"")),
            ],
        )?;
        let listing = self
            .list_paginated::<RawBranchRef>(
                url,
                token,
                account_email,
                SCOPE_REPOSITORY_READ,
                false,
                false,
                deadline,
            )
            .await;
        if listing
            .items
            .iter()
            .any(|found| found.name.as_deref() == Some(branch))
        {
            return Ok(());
        }
        Err(listing
            .failure
            .unwrap_or_else(|| CallFailure::of(SourceError::BranchNotFound)))
    }

    /// Reads pull request detail including participants
    /// (`GET /2.0/repositories/{workspace}/{repo_slug}/pullrequests/{pull_request_id}`).
    /// Scope: `read:pullrequest:bitbucket`.
    /// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json>
    /// (`/repositories/{workspace}/{repo_slug}/pullrequests/{pull_request_id}`).
    pub(crate) async fn pull_request_detail(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        repo_slug: &str,
        pull_request_id: u64,
        deadline: Instant,
    ) -> Result<PullRequestDetail, CallFailure> {
        if !valid_workspace_slug(bb_workspace) || !valid_repo_slug(repo_slug) {
            return Err(CallFailure::of(SourceError::InvalidResponse));
        }
        let pr_id = pull_request_id.to_string();
        let url = self.endpoint(
            &[
                "repositories",
                bb_workspace,
                repo_slug,
                "pullrequests",
                &pr_id,
            ],
            &[],
        )?;
        let raw: RawPullRequest = self
            .get_json(
                url,
                token,
                account_email,
                SCOPE_PULLREQUEST_READ,
                false,
                false,
                deadline,
            )
            .await?;
        let participants = raw.participants.map(|list| {
            list.into_iter()
                .map(|participant| ParticipantRecord {
                    user_uuid: participant
                        .user
                        .as_ref()
                        .and_then(|user| user.uuid.clone())
                        .filter(|value| !value.trim().is_empty()),
                    display_name: participant
                        .user
                        .and_then(|user| user.display_name)
                        .filter(|value| !value.trim().is_empty()),
                    participant_role: participant.participant_role,
                    approved: participant.approved,
                    state: participant.state,
                    participated_on: participant.participated_on,
                })
                .collect()
        });
        let destination_branch = raw
            .destination
            .as_ref()
            .and_then(|dest| dest.branch.as_ref())
            .and_then(|branch| branch.name.clone())
            .filter(|name| !name.trim().is_empty());
        let destination_commit = raw
            .destination
            .and_then(|dest| dest.commit)
            .and_then(|commit| commit.hash)
            .filter(|hash| !hash.trim().is_empty());
        if raw.id != pull_request_id {
            return Err(CallFailure::of(SourceError::InvalidResponse));
        }
        Ok(PullRequestDetail {
            title: raw.title,
            author: raw.author.map(AccountRef::from),
            destination_branch,
            destination_commit,
            merge_commit: raw
                .merge_commit
                .and_then(|commit| commit.hash)
                .filter(|hash| !hash.trim().is_empty()),
            closed_by: raw.closed_by.map(AccountRef::from),
            created_on: raw.created_on,
            updated_on: raw.updated_on,
            participants,
        })
    }

    /// Reads the complete pull request activity log
    /// (`GET /2.0/repositories/{workspace}/{repo_slug}/pullrequests/{pull_request_id}/activity?pagelen=50`).
    ///
    /// Uses `pagelen=50` (maximum accepted by Bitbucket Cloud pull request activity endpoints).
    /// Scope: `read:pullrequest:bitbucket`.
    /// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json>
    /// (`/repositories/{workspace}/{repo_slug}/pullrequests/{pull_request_id}/activity`).
    pub(crate) async fn pull_request_activity(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        repo_slug: &str,
        pull_request_id: u64,
        deadline: Instant,
    ) -> PullRequestActivity {
        if !valid_workspace_slug(bb_workspace) || !valid_repo_slug(repo_slug) {
            return PullRequestActivity {
                approvals: Vec::new(),
                updates: Vec::new(),
                complete: false,
                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
            };
        }
        let pr_id = pull_request_id.to_string();
        let url = match self.endpoint(
            &[
                "repositories",
                bb_workspace,
                repo_slug,
                "pullrequests",
                &pr_id,
                "activity",
            ],
            &[("pagelen", PAGELEN_PULLREQUEST_MAX)],
        ) {
            Ok(url) => url,
            Err(failure) => {
                return PullRequestActivity {
                    approvals: Vec::new(),
                    updates: Vec::new(),
                    complete: false,
                    failure: Some(failure),
                };
            }
        };
        let listing = self
            .list_paginated::<RawActivityEntry>(
                url,
                token,
                account_email,
                SCOPE_PULLREQUEST_READ,
                false,
                false,
                deadline,
            )
            .await;
        let mut approvals = Vec::new();
        let mut updates = Vec::new();
        for entry in listing.items {
            if let Some(approval) = entry.approval {
                approvals.push(ApprovalEvent {
                    user_uuid: approval
                        .user
                        .as_ref()
                        .and_then(|user| user.uuid.clone())
                        .filter(|value| !value.trim().is_empty()),
                    display_name: approval
                        .user
                        .and_then(|user| user.display_name)
                        .filter(|value| !value.trim().is_empty()),
                    date: approval.date,
                });
            }
            if let Some(update) = entry.update {
                updates.push(UpdateEvent {
                    date: update.date,
                    state: update.state,
                    title: update.title,
                    author_uuid: update
                        .author
                        .and_then(|user| user.uuid)
                        .filter(|value| !value.trim().is_empty()),
                    reason: update.reason,
                    source_commit: update
                        .source
                        .as_ref()
                        .and_then(|source| source.commit.as_ref())
                        .and_then(|commit| commit.hash.clone())
                        .filter(|hash| !hash.trim().is_empty()),
                    source_branch: update
                        .source
                        .and_then(|source| source.branch)
                        .and_then(|branch| branch.name)
                        .filter(|name| !name.trim().is_empty()),
                    destination_commit: update
                        .destination
                        .as_ref()
                        .and_then(|dest| dest.commit.as_ref())
                        .and_then(|commit| commit.hash.clone())
                        .filter(|hash| !hash.trim().is_empty()),
                    destination_branch: update
                        .destination
                        .and_then(|dest| dest.branch)
                        .and_then(|branch| branch.name)
                        .filter(|name| !name.trim().is_empty()),
                });
            }
        }
        PullRequestActivity {
            approvals,
            updates,
            complete: listing.failure.is_none(),
            failure: listing.failure,
        }
    }

    /// Lists all workspace members (`GET /2.0/workspaces/{workspace}/members?pagelen=100`).
    ///
    /// Per Atlassian's specification, Bitbucket Cloud omits `user.email` on unfiltered listings;
    /// email correlation is performed separately via [`Self::workspace_members_by_emails`] using
    /// `q=user.email IN (...)` in batches of at most 90 HR roster addresses.
    /// Scope: `read:workspace:bitbucket`.
    /// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (`/workspaces/{workspace}/members`).
    pub(crate) async fn workspace_members(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        deadline: Instant,
    ) -> Listing<WorkspaceMember> {
        if !valid_workspace_slug(bb_workspace) {
            return Listing {
                items: Vec::new(),
                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
            };
        }
        let url = match self.endpoint(
            &["workspaces", bb_workspace, "members"],
            &[("pagelen", PAGELEN_MAX)],
        ) {
            Ok(url) => url,
            Err(failure) => {
                return Listing {
                    items: Vec::new(),
                    failure: Some(failure),
                };
            }
        };
        let listing = self
            .list_paginated::<RawWorkspaceMembership>(
                url,
                token,
                account_email,
                SCOPE_WORKSPACE_READ,
                false,
                false,
                deadline,
            )
            .await;
        require_people(decode_workspace_members(listing))
    }

    /// Correlates workspace member UUIDs with verified email addresses by querying
    /// `GET /2.0/workspaces/{workspace}/members` in batches of at most 90 addresses using
    /// `q=user.email IN ("a@org.com","b@org.com")&fields=+values.user.email`.
    ///
    /// Requires the caller to be a workspace administrator, integration, or workspace access
    /// token; a non-admin 403 stops lookup cleanly as `WorkspaceAdminRequired`.
    /// Scope: `read:workspace:bitbucket`.
    /// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (`/workspaces/{workspace}/members`).
    pub(crate) async fn workspace_members_by_emails(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        emails: &[String],
        workspace_scope_verified: bool,
        deadline: Instant,
    ) -> EmailLookup {
        if !valid_workspace_slug(bb_workspace) {
            return EmailLookup {
                emails_by_uuid: BTreeMap::new(),
                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
            };
        }
        let normalized_emails: Vec<String> = emails
            .iter()
            .map(|email| normalize_id(email))
            .filter(|email| valid_email(email))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut emails_by_uuid = BTreeMap::new();
        for chunk in normalized_emails.chunks(WORKSPACE_MEMBERS_EMAIL_BATCH_MAX) {
            let quoted: Vec<String> = chunk.iter().map(|email| format!("\"{email}\"")).collect();
            let q = format!("user.email IN ({})", quoted.join(","));
            let url = match self.endpoint(
                &["workspaces", bb_workspace, "members"],
                &[
                    ("pagelen", PAGELEN_MAX),
                    ("q", &q),
                    ("fields", "+values.user.email"),
                ],
            ) {
                Ok(url) => url,
                Err(failure) => {
                    return EmailLookup {
                        emails_by_uuid,
                        failure: Some(failure),
                    };
                }
            };
            let raw_listing = self
                .list_paginated::<RawWorkspaceMembership>(
                    url,
                    token,
                    account_email,
                    SCOPE_WORKSPACE_READ,
                    true,
                    workspace_scope_verified,
                    deadline,
                )
                .await;
            let listing = decode_workspace_members(raw_listing);
            for member in listing.items {
                if let Some(email) = member
                    .email
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                {
                    emails_by_uuid.insert(normalize_id(&member.uuid), email.to_owned());
                }
            }
            if let Some(failure) = listing.failure {
                return EmailLookup {
                    emails_by_uuid,
                    failure: Some(failure),
                };
            }
        }
        EmailLookup {
            emails_by_uuid,
            failure: None,
        }
    }

    /// Lists workspace permissions (`GET /2.0/workspaces/{workspace}/permissions`).
    /// Scope: `read:workspace:bitbucket`; workspace admin required when Bitbucket gates it.
    /// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json> (`/workspaces/{workspace}/permissions`).
    pub(crate) async fn workspace_permissions(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        workspace_scope_verified: bool,
        deadline: Instant,
    ) -> Listing<WorkspacePermission> {
        if !valid_workspace_slug(bb_workspace) {
            return Listing {
                items: Vec::new(),
                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
            };
        }
        let url = match self.endpoint(
            &["workspaces", bb_workspace, "permissions"],
            &[("pagelen", PAGELEN_MAX)],
        ) {
            Ok(url) => url,
            Err(failure) => {
                return Listing {
                    items: Vec::new(),
                    failure: Some(failure),
                };
            }
        };
        let listing = self
            .list_paginated::<RawWorkspaceMembership>(
                url,
                token,
                account_email,
                SCOPE_WORKSPACE_READ,
                true,
                workspace_scope_verified,
                deadline,
            )
            .await;
        let mut items = Vec::with_capacity(listing.items.len());
        for entry in listing.items {
            let Some(user) = entry.user else {
                return Listing {
                    items,
                    failure: Some(CallFailure::of(SourceError::InvalidResponse)),
                };
            };
            let Some(uuid) = user.uuid.filter(|value| !value.trim().is_empty()) else {
                return Listing {
                    items,
                    failure: Some(CallFailure::of(SourceError::InvalidResponse)),
                };
            };
            items.push(WorkspacePermission {
                user_uuid: uuid,
                account_id: user.account_id.filter(|value| !value.trim().is_empty()),
                display_name: user.display_name.filter(|value| !value.trim().is_empty()),
                email: user.email.filter(|value| !value.trim().is_empty()),
                permission: entry.permission.filter(|value| !value.trim().is_empty()),
            });
        }
        require_people(Listing {
            items,
            failure: listing.failure,
        })
    }

    /// Lists effective repository permissions across the workspace
    /// (`GET /2.0/workspaces/{workspace}/permissions/repositories`), which returns `user` objects
    /// carrying `has_2fa_enabled`.
    ///
    /// In Atlassian's `swagger.v3.json`, `security` lists legacy OAuth `account`
    /// (`read:workspace:bitbucket`) while `x-atlassian-oauth2-scopes` lists
    /// `read:repository:bitbucket` for scoped API tokens, and the caller must be a workspace
    /// administrator. A generic 403 therefore infers `WorkspaceAdminRequired` only when both
    /// workspace and repository read scopes have already been verified, defaulting the missing
    /// scope to `read:workspace:bitbucket` when workspace scope is unverified or
    /// `read:repository:bitbucket` when repository scope is unverified (while honoring explicit
    /// `detail.required` / OAuth scope headers first).
    /// Source: <https://dac-static.atlassian.com/cloud/bitbucket/swagger.v3.json>
    /// (`/workspaces/{workspace}/permissions/repositories`).
    pub(crate) async fn repository_permissions(
        &self,
        token: &ApiToken,
        account_email: Option<&str>,
        bb_workspace: &str,
        workspace_scope_verified: bool,
        repository_scope_verified: bool,
        deadline: Instant,
    ) -> Listing<RepositoryPermission> {
        if !valid_workspace_slug(bb_workspace) {
            return Listing {
                items: Vec::new(),
                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
            };
        }
        let url = match self.endpoint(
            &["workspaces", bb_workspace, "permissions", "repositories"],
            &[("pagelen", PAGELEN_MAX)],
        ) {
            Ok(url) => url,
            Err(failure) => {
                return Listing {
                    items: Vec::new(),
                    failure: Some(failure),
                };
            }
        };
        let expected_scope = if !workspace_scope_verified {
            SCOPE_WORKSPACE_READ
        } else if !repository_scope_verified {
            SCOPE_REPOSITORY_READ
        } else {
            SCOPE_WORKSPACE_READ
        };
        let scope_already_verified = workspace_scope_verified && repository_scope_verified;
        let listing = self
            .list_paginated::<RawRepositoryPermission>(
                url,
                token,
                account_email,
                expected_scope,
                true,
                scope_already_verified,
                deadline,
            )
            .await;
        let mut items = Vec::with_capacity(listing.items.len());
        for entry in listing.items {
            let Some(user) = entry.user else {
                return Listing {
                    items,
                    failure: Some(CallFailure::of(SourceError::InvalidResponse)),
                };
            };
            let Some(uuid) = user.uuid.filter(|value| !value.trim().is_empty()) else {
                return Listing {
                    items,
                    failure: Some(CallFailure::of(SourceError::InvalidResponse)),
                };
            };
            items.push(RepositoryPermission {
                user_uuid: uuid,
                display_name: user.display_name.filter(|value| !value.trim().is_empty()),
                has_2fa_enabled: user.has_2fa_enabled,
                repository_full_name: entry
                    .repository
                    .and_then(|repo| repo.full_name)
                    .filter(|name| !name.trim().is_empty()),
                permission: entry.permission.filter(|value| !value.trim().is_empty()),
            });
        }
        Listing {
            items,
            failure: listing.failure,
        }
    }
}

/// Refuses an empty listing of the workspace's people that was read to its end. A workspace always
/// has a member who administers it, so an empty answer left them out.
fn require_people<T>(mut listing: Listing<T>) -> Listing<T> {
    if listing.items.is_empty() && listing.failure.is_none() {
        listing.failure = Some(CallFailure::of(SourceError::InvalidResponse));
    }
    listing
}

fn decode_workspace_members(listing: Listing<RawWorkspaceMembership>) -> Listing<WorkspaceMember> {
    let mut items = Vec::with_capacity(listing.items.len());
    for entry in listing.items {
        let Some(user) = entry.user else {
            return Listing {
                items,
                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
            };
        };
        let Some(uuid) = user.uuid.filter(|value| !value.trim().is_empty()) else {
            return Listing {
                items,
                failure: Some(CallFailure::of(SourceError::InvalidResponse)),
            };
        };
        items.push(WorkspaceMember {
            uuid,
            account_id: user.account_id.filter(|value| !value.trim().is_empty()),
            display_name: user.display_name.filter(|value| !value.trim().is_empty()),
            email: user.email.filter(|value| !value.trim().is_empty()),
        });
    }
    Listing {
        items,
        failure: listing.failure,
    }
}
