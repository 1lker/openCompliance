//! GitLab REST API v4 read-only HTTP client with strict TLS verification, optional private CA
//! certificate trust for self-managed instances, token self-inspection, strict offset pagination,
//! and explicit error classification (401 vs 403/scope vs 403/404 project unreachable vs
//! Free-tier plan limit vs 429 rate limit).

use std::fmt;

use chrono::{DateTime, NaiveDate, Utc};
use reqwest::{
    Certificate, Client, StatusCode,
    header::{self, HeaderMap, HeaderValue},
    redirect::Policy,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::{Host, Url};
use utoipa::ToSchema;

use crate::oidc_provider::REQUEST_TIMEOUT;

/// Default SaaS GitLab base URL (`https://docs.gitlab.com/api/rest/`).
pub const DEFAULT_BASE_URL: &str = "https://gitlab.com";

/// Least-privilege read-only GitLab access token scope
/// (`https://docs.gitlab.com/security/tokens/access_token_scopes/`).
pub const REQUIRED_SCOPE: &str = "read_api";

/// Maximum items per REST offset-paginated page
/// (`https://docs.gitlab.com/api/rest/` — default 20, max 100).
pub const MAX_PER_PAGE: usize = 100;

/// Published GitLab.com Free authenticated user hourly rate limit
/// (`https://docs.gitlab.com/user/gitlab_com/rate_limits/`).
pub const GITLAB_COM_FREE_HOURLY_LIMIT: u32 = 5_000;

/// Published GitLab.com Free authenticated user per-minute rate limit
/// (`https://docs.gitlab.com/user/gitlab_com/rate_limits/`).
pub const GITLAB_COM_FREE_MINUTE_LIMIT: u32 = 100;

const API_V4_PREFIX: &str = "/api/v4";
const MAX_TOKEN_LENGTH: usize = 512;
const MAX_CA_PEM_BYTES: usize = 256 * 1024;
const MAX_PAGES: usize = 1_000;
const MAX_ERROR_BODY_BYTES: usize = 4_096;
const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// A GitLab project or group access token. Its value never prints or serializes.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken(String);

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl AccessToken {
    /// Parses a GitLab personal, project or group access token. Rejects blank, overly long, or
    /// non-ASCII-graphic tokens.
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        (!trimmed.is_empty()
            && trimmed.len() <= MAX_TOKEN_LENGTH
            && trimmed.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(trimmed.to_owned()))
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn from_opened(bytes: &[u8]) -> Option<Self> {
        std::str::from_utf8(bytes).ok().and_then(Self::parse)
    }

    fn header_value(&self) -> Option<HeaderValue> {
        let mut value = HeaderValue::from_str(&self.0).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

/// Why a GitLab client configuration was refused before any network request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    InvalidBaseUrl,
    InvalidCaCertificate,
    ClientBuild,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidBaseUrl => "GitLab base URL must be a valid HTTPS origin",
            Self::InvalidCaCertificate => "private CA certificate must be valid PEM X.509 data",
            Self::ClientBuild => "GitLab HTTP client could not be constructed",
        })
    }
}

impl std::error::Error for ConfigError {}

/// Why a GitLab REST API call did not return a complete, usable answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GitlabSourceError)]
pub enum SourceError {
    /// HTTP 401 or inactive/revoked token: token expired, revoked or refused.
    Authentication,
    /// HTTP 403 or token scope check failed: missing `read_api` or disallowed write scopes.
    ScopeDenied,
    /// HTTP 403/404 when reading a selected project: token cannot reach that project.
    ProjectUnreachable,
    /// Premium/Ultimate-only approval endpoint unavailable on GitLab Free or CE.
    PlanUnavailable,
    /// HTTP 429: GitLab rate limit reached.
    RateLimited,
    /// Offset pagination stopped early, repeated a page, or returned inconsistent headers.
    PaginationGap,
    /// Network, TLS certificate verification, timeout, or 5xx error.
    Unavailable,
    /// Malformed JSON or unexpected response shape.
    InvalidResponse,
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Authentication => "GitLab refused the connector token (expired or revoked)",
            Self::ScopeDenied => "the GitLab token lacks required read_api scope or permission",
            Self::ProjectUnreachable => {
                "the selected GitLab project is unreachable with this token"
            }
            Self::PlanUnavailable => "approval rules not available on this plan",
            Self::RateLimited => "GitLab rate limited requests",
            Self::PaginationGap => "GitLab paginated listing did not finish",
            Self::Unavailable => "GitLab was unavailable or failed TLS verification",
            Self::InvalidResponse => "GitLab returned an unreadable response",
        })
    }
}

impl std::error::Error for SourceError {}

/// Validates and normalizes a GitLab base URL (GitLab.com or self-managed).
/// Production builds strictly require `https://` with no embedded credentials, query or fragment.
pub fn normalize_base_url(raw: &str, allow_loopback_http: bool) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(ConfigError::InvalidBaseUrl);
    }
    let parsed = Url::parse(trimmed).map_err(|_| ConfigError::InvalidBaseUrl)?;
    let is_loopback = match parsed.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    let scheme_ok = parsed.scheme() == "https"
        || (allow_loopback_http && parsed.scheme() == "http" && is_loopback);
    if !scheme_ok
        || parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ConfigError::InvalidBaseUrl);
    }
    let normalized = parsed.as_str().trim_end_matches('/').to_owned();
    Ok(normalized)
}

/// Parses one or more X.509 certificates from a PEM bundle for private-CA trust on self-managed
/// GitLab instances. Rejects empty input, non-PEM garbage, or oversized bundles.
pub fn parse_ca_cert_pem(pem: &str) -> Result<Vec<Certificate>, ConfigError> {
    if pem.len() > MAX_CA_PEM_BYTES {
        return Err(ConfigError::InvalidCaCertificate);
    }
    let mut rest = pem.trim();
    if rest.is_empty() {
        return Err(ConfigError::InvalidCaCertificate);
    }
    let mut certificates = Vec::new();
    while !rest.is_empty() {
        if !rest.starts_with(PEM_BEGIN) {
            return Err(ConfigError::InvalidCaCertificate);
        }
        let Some(end_offset) = rest.find(PEM_END) else {
            return Err(ConfigError::InvalidCaCertificate);
        };
        let block_end = end_offset + PEM_END.len();
        let block = &rest[..block_end];
        let cert = Certificate::from_pem(block.as_bytes())
            .map_err(|_| ConfigError::InvalidCaCertificate)?;
        certificates.push(cert);
        rest = rest[block_end..].trim_start();
    }
    if certificates.is_empty() {
        return Err(ConfigError::InvalidCaCertificate);
    }
    Ok(certificates)
}

/// GitLab REST API v4 client. TLS certificate verification is always enabled.
#[derive(Clone)]
pub struct GitLabClient {
    base_url: String,
    origin: String,
    http: Client,
}

impl fmt::Debug for GitLabClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitLabClient")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl GitLabClient {
    /// Constructs a production GitLab client. Requires `https://`, keeps TLS verification always
    /// on, and optionally trusts additional private CA certificates from `ca_cert_pem`.
    pub fn production(base_url: &str, ca_cert_pem: Option<&str>) -> Result<Self, ConfigError> {
        Self::build(base_url, ca_cert_pem, false)
    }

    /// Constructs a client for a stored connection. In production builds this is identical to
    /// [`Self::production`]; in tests it also accepts loopback `http://` fixtures while keeping
    /// strict TLS verification on every `https://` URL.
    pub fn for_connection(base_url: &str, ca_cert_pem: Option<&str>) -> Result<Self, ConfigError> {
        #[cfg(any(test, feature = "test-support"))]
        let allow_loopback_http = true;
        #[cfg(not(any(test, feature = "test-support")))]
        let allow_loopback_http = false;
        Self::build(base_url, ca_cert_pem, allow_loopback_http)
    }

    fn build(
        base_url: &str,
        ca_cert_pem: Option<&str>,
        allow_loopback_http: bool,
    ) -> Result<Self, ConfigError> {
        let normalized = normalize_base_url(base_url, allow_loopback_http)?;
        let origin = Url::parse(&normalized)
            .map_err(|_| ConfigError::InvalidBaseUrl)?
            .origin()
            .ascii_serialization();
        let mut builder = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .user_agent("open-compliance-gitlab/1");
        if let Some(pem) = ca_cert_pem {
            for cert in parse_ca_cert_pem(pem)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let http = builder.build().map_err(|_| ConfigError::ClientBuild)?;
        Ok(Self {
            base_url: normalized,
            origin,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn api_url(&self, path: &str) -> Result<Url, SourceError> {
        let joined = format!("{}{API_V4_PREFIX}{path}", self.base_url);
        Url::parse(&joined).map_err(|_| SourceError::InvalidResponse)
    }

    /// Inspects the caller's own token metadata without admin privileges
    /// (`GET /api/v4/personal_access_tokens/self`,
    /// `https://docs.gitlab.com/api/personal_access_tokens/#get-details-on-a-personal-access-token`).
    pub async fn inspect_token(&self, token: &AccessToken) -> Result<TokenMetadata, SourceError> {
        let url = self.api_url("/personal_access_tokens/self")?;
        let raw: RawTokenSelf = self
            .get_json(token, url, EndpointKind::General, None)
            .await?;
        if raw.revoked || !raw.active {
            return Err(SourceError::Authentication);
        }
        let expires_at = match raw.expires_at.as_deref() {
            Some(value) if !value.trim().is_empty() => {
                Some(parse_gitlab_expiry(value).ok_or(SourceError::InvalidResponse)?)
            }
            _ => None,
        };
        let mut scopes: Vec<String> = raw
            .scopes
            .into_iter()
            .map(|scope| scope.trim().to_owned())
            .filter(|scope| !scope.is_empty())
            .collect();
        scopes.sort();
        scopes.dedup();
        Ok(TokenMetadata {
            id: raw.id,
            name: raw.name,
            scopes,
            active: raw.active,
            revoked: raw.revoked,
            expires_at,
        })
    }

    /// Lists projects accessible to the token (`GET /api/v4/projects?membership=true`).
    pub async fn list_projects(
        &self,
        token: &AccessToken,
        deadline: Option<Instant>,
    ) -> Listing<GitLabProject> {
        let query = vec![("membership", "true".to_owned())];
        self.get_paginated(token, "/projects", &query, EndpointKind::General, deadline)
            .await
    }

    /// Reads one project by immutable numeric ID (`GET /api/v4/projects/:id`).
    pub async fn get_project(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Result<GitLabProject, SourceError> {
        let url = self.api_url(&format!("/projects/{project_id}"))?;
        self.get_json(token, url, EndpointKind::Project, deadline)
            .await
    }

    /// Lists merge requests merged into `target_branch` updated at or after `window_from`
    /// (`GET /api/v4/projects/:id/merge_requests`). Callers filter `merged_at` to `[from, until)`.
    pub async fn list_merged_merge_requests(
        &self,
        token: &AccessToken,
        project_id: i64,
        target_branch: &str,
        window_from: DateTime<Utc>,
        deadline: Option<Instant>,
    ) -> Listing<GitLabMergeRequest> {
        let query = vec![
            ("state", "merged".to_owned()),
            ("target_branch", target_branch.to_owned()),
            ("updated_after", window_from.to_rfc3339()),
            ("order_by", "updated_at".to_owned()),
            ("sort", "asc".to_owned()),
        ];
        self.get_paginated(
            token,
            &format!("/projects/{project_id}/merge_requests"),
            &query,
            EndpointKind::Project,
            deadline,
        )
        .await
    }

    /// Reads merge request approvals (all tiers including Free:
    /// `GET /api/v4/projects/:id/merge_requests/:iid/approvals`).
    pub async fn merge_request_approvals(
        &self,
        token: &AccessToken,
        project_id: i64,
        mr_iid: i64,
        deadline: Option<Instant>,
    ) -> Result<GitLabMrApprovals, SourceError> {
        let url = self.api_url(&format!(
            "/projects/{project_id}/merge_requests/{mr_iid}/approvals"
        ))?;
        self.get_json(token, url, EndpointKind::Project, deadline)
            .await
    }

    /// Reads optional Premium/Ultimate MR approval state
    /// (`GET /api/v4/projects/:id/merge_requests/:iid/approval_state`).
    pub async fn merge_request_approval_state(
        &self,
        token: &AccessToken,
        project_id: i64,
        mr_iid: i64,
        deadline: Option<Instant>,
    ) -> Result<GitLabMrApprovalState, SourceError> {
        let url = self.api_url(&format!(
            "/projects/{project_id}/merge_requests/{mr_iid}/approval_state"
        ))?;
        self.get_json(token, url, EndpointKind::ApprovalFeature, deadline)
            .await
    }

    /// Lists all commits of a merge request (`GET /api/v4/projects/:id/merge_requests/:iid/commits`).
    pub async fn merge_request_commits(
        &self,
        token: &AccessToken,
        project_id: i64,
        mr_iid: i64,
        deadline: Option<Instant>,
    ) -> Listing<GitLabCommit> {
        self.get_paginated(
            token,
            &format!("/projects/{project_id}/merge_requests/{mr_iid}/commits"),
            &[],
            EndpointKind::Project,
            deadline,
        )
        .await
    }

    /// Reads project-level merge request approval configuration (Premium/Ultimate only:
    /// `GET /api/v4/projects/:id/approvals`).
    pub async fn project_approvals(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Result<GitLabProjectApprovals, SourceError> {
        let url = self.api_url(&format!("/projects/{project_id}/approvals"))?;
        self.get_json(token, url, EndpointKind::ApprovalFeature, deadline)
            .await
    }

    /// Lists project-level approval rules (Premium/Ultimate only:
    /// `GET /api/v4/projects/:id/approval_rules`).
    pub async fn project_approval_rules(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Listing<GitLabApprovalRule> {
        let raw: Listing<RawApprovalRule> = self
            .get_paginated(
                token,
                &format!("/projects/{project_id}/approval_rules"),
                &[],
                EndpointKind::ApprovalFeature,
                deadline,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(GitLabApprovalRule::from)
                .collect(),
            error: raw.error,
        }
    }

    /// Lists protected branches of a project (all tiers:
    /// `GET /api/v4/projects/:id/protected_branches`).
    pub async fn project_protected_branches(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Listing<GitLabProtectedBranch> {
        self.get_paginated(
            token,
            &format!("/projects/{project_id}/protected_branches"),
            &[],
            EndpointKind::Project,
            deadline,
        )
        .await
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        token: &AccessToken,
        url: Url,
        kind: EndpointKind,
        deadline: Option<Instant>,
    ) -> Result<T, SourceError> {
        let (body, _headers) = self.send_get(token, url, kind, deadline).await?;
        serde_json::from_slice(&body).map_err(|_| SourceError::InvalidResponse)
    }

    async fn get_paginated<T: DeserializeOwned>(
        &self,
        token: &AccessToken,
        path: &str,
        extra_query: &[(&str, String)],
        kind: EndpointKind,
        deadline: Option<Instant>,
    ) -> Listing<T> {
        let mut items = Vec::new();
        let mut page: usize = 1;
        loop {
            let mut url = match self.api_url(path) {
                Ok(url) => url,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            {
                let mut pairs = url.query_pairs_mut();
                for (key, value) in extra_query {
                    pairs.append_pair(key, value);
                }
                pairs.append_pair("per_page", &MAX_PER_PAGE.to_string());
                pairs.append_pair("page", &page.to_string());
            }
            let (body, headers) = match self.send_get(token, url, kind, deadline).await {
                Ok(response) => response,
                Err(error) => {
                    // A failure after at least one page was read is an unfinished listing unless
                    // it carries a more specific auth/rate/plan/scope classification.
                    let classified = if !items.is_empty()
                        && matches!(
                            error,
                            SourceError::Unavailable | SourceError::InvalidResponse
                        ) {
                        SourceError::PaginationGap
                    } else {
                        error
                    };
                    return Listing {
                        items,
                        error: Some(classified),
                    };
                }
            };
            let page_items: Vec<T> = match serde_json::from_slice(&body) {
                Ok(page_items) => page_items,
                Err(_) => {
                    let error = if items.is_empty() {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    };
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            items.extend(page_items);

            match next_page_number(&headers, &self.origin, page) {
                Ok(Some(next)) if next <= MAX_PAGES => page = next,
                Ok(Some(_)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                Ok(None) => return Listing { items, error: None },
                Err(()) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
            }
        }
    }

    async fn send_get(
        &self,
        token: &AccessToken,
        url: Url,
        kind: EndpointKind,
        deadline: Option<Instant>,
    ) -> Result<(Vec<u8>, HeaderMap), SourceError> {
        let token_header = token.header_value().ok_or(SourceError::Authentication)?;
        let request = self
            .http
            .get(url)
            .header("PRIVATE-TOKEN", token_header)
            .header(header::ACCEPT, "application/json");
        let send = request.send();
        let response = match deadline {
            Some(limit) => {
                let remaining = limit.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(SourceError::Unavailable);
                }
                tokio::time::timeout(remaining, send)
                    .await
                    .map_err(|_| SourceError::Unavailable)?
                    .map_err(|_| SourceError::Unavailable)?
            }
            None => send.await.map_err(|_| SourceError::Unavailable)?,
        };
        let status = response.status();
        let headers = response.headers().clone();
        if status.is_success() {
            let bytes = response
                .bytes()
                .await
                .map_err(|_| SourceError::Unavailable)?;
            return Ok((bytes.to_vec(), headers));
        }
        let body_text = response
            .bytes()
            .await
            .ok()
            .map(|bytes| {
                let slice = &bytes[..bytes.len().min(MAX_ERROR_BODY_BYTES)];
                String::from_utf8_lossy(slice).into_owned()
            })
            .unwrap_or_default();
        Err(classify_http_error(status, &body_text, kind))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndpointKind {
    General,
    Project,
    ApprovalFeature,
}

fn classify_http_error(status: StatusCode, body: &str, kind: EndpointKind) -> SourceError {
    let lower = body.to_ascii_lowercase();
    match status {
        StatusCode::UNAUTHORIZED => SourceError::Authentication,
        StatusCode::TOO_MANY_REQUESTS => SourceError::RateLimited,
        StatusCode::FORBIDDEN => {
            if lower.contains("insufficient_scope") {
                return SourceError::ScopeDenied;
            }
            match kind {
                EndpointKind::ApprovalFeature => {
                    if looks_like_plan_limit(&lower) {
                        SourceError::PlanUnavailable
                    } else {
                        SourceError::ScopeDenied
                    }
                }
                EndpointKind::Project => SourceError::ProjectUnreachable,
                EndpointKind::General => SourceError::ScopeDenied,
            }
        }
        StatusCode::NOT_FOUND => match kind {
            EndpointKind::ApprovalFeature => SourceError::PlanUnavailable,
            EndpointKind::Project => SourceError::ProjectUnreachable,
            EndpointKind::General => SourceError::Unavailable,
        },
        _ => SourceError::Unavailable,
    }
}

fn looks_like_plan_limit(lower_body: &str) -> bool {
    [
        "plan",
        "tier",
        "licens",
        "licenc",
        "premium",
        "ultimate",
        "subscription",
        "paid",
        "not available",
        "feature is not available",
        "upgrade",
    ]
    .iter()
    .any(|needle| lower_body.contains(needle))
}

/// Parses GitLab's `x-next-page`, `x-total-pages` and `Link` (`rel="next"`) headers.
/// Returns `Ok(None)` only when pagination genuinely reached the final page, and `Err(())` on
/// malformed, cyclic, cross-origin, or prematurely terminated pagination headers.
fn next_page_number(
    headers: &HeaderMap,
    expected_origin: &str,
    current_page: usize,
) -> Result<Option<usize>, ()> {
    let total_pages = match headers.get("x-total-pages") {
        Some(value) => {
            let text = value.to_str().map_err(|_| ())?.trim();
            if text.is_empty() {
                None
            } else {
                Some(text.parse::<usize>().map_err(|_| ())?)
            }
        }
        None => None,
    };

    if let Some(value) = headers.get("x-next-page") {
        let text = value.to_str().map_err(|_| ())?.trim();
        if !text.is_empty() {
            let next = text.parse::<usize>().map_err(|_| ())?;
            return if next > current_page {
                Ok(Some(next))
            } else {
                Err(())
            };
        }
    }

    if let Some(next_from_link) = link_next_page(headers, expected_origin)? {
        return if next_from_link > current_page {
            Ok(Some(next_from_link))
        } else {
            Err(())
        };
    }

    if let Some(total) = total_pages
        && current_page < total
    {
        return Err(());
    }

    Ok(None)
}

fn link_next_page(headers: &HeaderMap, expected_origin: &str) -> Result<Option<usize>, ()> {
    for header_value in headers.get_all(header::LINK) {
        let text = header_value.to_str().map_err(|_| ())?;
        for part in text.split(',') {
            let mut segments = part.trim().split(';');
            let Some(url_part) = segments.next().map(str::trim) else {
                continue;
            };
            let is_next = segments.any(|param| {
                let param = param.trim();
                param.eq_ignore_ascii_case("rel=\"next\"") || param.eq_ignore_ascii_case("rel=next")
            });
            if !is_next {
                continue;
            }
            let Some(raw_url) = url_part.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
                return Err(());
            };
            let parsed = Url::parse(raw_url).map_err(|_| ())?;
            if parsed.origin().ascii_serialization() != expected_origin {
                return Err(());
            }
            let page = parsed
                .query_pairs()
                .find_map(|(k, v)| (k == "page").then(|| v.parse::<usize>().ok())?)
                .ok_or(())?;
            return Ok(Some(page));
        }
    }
    Ok(None)
}

/// Parses GitLab's `expires_at` field (`YYYY-MM-DD` or RFC 3339 timestamp).
/// Date-only values map conservatively to `00:00:00Z` on that UTC date.
pub(crate) fn parse_gitlab_expiry(value: &str) -> Option<DateTime<Utc>> {
    let trimmed = value.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    let date = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").ok()?;
    let naive = date.and_hms_opt(0, 0, 0)?;
    Some(DateTime::from_naive_utc_and_offset(naive, Utc))
}

/// Result of a paginated listing: items collected so far plus any interruption error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Metadata returned by `GET /api/v4/personal_access_tokens/self`. Never holds token secret bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenMetadata {
    pub id: i64,
    pub name: String,
    pub scopes: Vec<String>,
    pub active: bool,
    pub revoked: bool,
    pub expires_at: Option<DateTime<Utc>>,
}

impl TokenMetadata {
    /// Whether the token holds exclusively the least-privilege `read_api` scope.
    pub fn has_only_read_api(&self) -> bool {
        self.scopes.len() == 1 && self.scopes[0] == REQUIRED_SCOPE
    }
}

#[derive(Deserialize)]
struct RawTokenSelf {
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default = "default_true")]
    active: bool,
    #[serde(default)]
    revoked: bool,
    expires_at: Option<String>,
}

fn default_true() -> bool {
    true
}

/// A GitLab user actor (author, approver, or merger).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = GitlabActor)]
pub struct GitLabActor {
    pub id: u64,
    pub username: String,
    #[serde(default)]
    pub name: String,
}

/// Project summary returned by GitLab REST v4.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabProject {
    pub id: i64,
    pub path_with_namespace: String,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub archived: bool,
}

/// Merge request summary returned by `GET /projects/:id/merge_requests`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabMergeRequest {
    pub iid: i64,
    pub target_branch: String,
    pub sha: String,
    #[serde(default)]
    pub merge_commit_sha: Option<String>,
    #[serde(default)]
    pub merged_at: Option<DateTime<Utc>>,
    pub author: GitLabActor,
    #[serde(default)]
    pub merge_user: Option<GitLabActor>,
    #[serde(default)]
    pub labels: Vec<String>,
}

/// One approval entry returned by `GET /projects/:id/merge_requests/:iid/approvals`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabMrApprovalEntry {
    pub user: GitLabActor,
    #[serde(default)]
    pub approved_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub approved_commit_sha: Option<String>,
    #[serde(default)]
    pub dismissed_or_reset: bool,
}

/// Response of `GET /projects/:id/merge_requests/:iid/approvals` (all tiers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabMrApprovals {
    #[serde(default)]
    pub approvals_required: Option<u32>,
    #[serde(default)]
    pub approvals_left: Option<u32>,
    #[serde(default)]
    pub approved_by: Vec<GitLabMrApprovalEntry>,
}

/// Response of `GET /projects/:id/merge_requests/:iid/approval_state` (Premium/Ultimate).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabMrApprovalState {
    #[serde(default)]
    pub approval_rules_overwritten: Option<bool>,
}

/// Commit entry returned by `GET /projects/:id/merge_requests/:iid/commits`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabCommit {
    pub id: String,
    pub committed_date: DateTime<Utc>,
}

/// Response of `GET /projects/:id/approvals` (Premium/Ultimate).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GitlabProjectApprovals)]
pub struct GitLabProjectApprovals {
    pub reset_approvals_on_push: bool,
    #[serde(default)]
    pub selective_code_owner_removals: bool,
    pub merge_requests_author_approval: bool,
    pub merge_requests_disable_committers_approval: bool,
    #[serde(default)]
    pub disable_overriding_approvers_per_merge_request: Option<bool>,
}

/// Protected branch reference inside an approval rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabProtectedBranchRef {
    #[serde(default)]
    pub id: Option<i64>,
    pub name: String,
}

/// Approval rule normalized for evidence (stores eligible approver IDs only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitLabApprovalRule {
    pub id: i64,
    pub name: String,
    pub rule_type: String,
    pub approvals_required: u32,
    pub applies_to_all_protected_branches: bool,
    pub protected_branches: Vec<GitLabProtectedBranchRef>,
    pub eligible_approver_ids: Vec<u64>,
}

#[derive(Deserialize)]
struct IdOnly {
    id: u64,
}

#[derive(Deserialize)]
struct RawApprovalRule {
    id: i64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    rule_type: String,
    #[serde(default)]
    approvals_required: u32,
    #[serde(default)]
    applies_to_all_protected_branches: bool,
    #[serde(default)]
    protected_branches: Vec<GitLabProtectedBranchRef>,
    #[serde(default)]
    eligible_approvers: Vec<IdOnly>,
}

impl From<RawApprovalRule> for GitLabApprovalRule {
    fn from(raw: RawApprovalRule) -> Self {
        let mut eligible_approver_ids: Vec<u64> =
            raw.eligible_approvers.into_iter().map(|u| u.id).collect();
        eligible_approver_ids.sort_unstable();
        eligible_approver_ids.dedup();
        Self {
            id: raw.id,
            name: raw.name,
            rule_type: raw.rule_type,
            approvals_required: raw.approvals_required,
            applies_to_all_protected_branches: raw.applies_to_all_protected_branches,
            protected_branches: raw.protected_branches,
            eligible_approver_ids,
        }
    }
}

/// Protected branch entry returned by `GET /projects/:id/protected_branches`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLabProtectedBranch {
    #[serde(default)]
    pub id: Option<i64>,
    pub name: String,
    #[serde(default)]
    pub allow_force_push: Option<bool>,
}
