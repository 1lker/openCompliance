//! Read-only Azure DevOps Services REST client covering all five service hosts (`dev.azure.com`,
//! `vssps.dev.azure.com`, `vsaex.dev.azure.com`, `auditservice.dev.azure.com`, and
//! `advsec.dev.azure.com`), with accurate 401/403/429 error classification, RFC 9110 `Retry-After`
//! handling under a bounded deadline and retry budget, stream-capped response reads,
//! continuation-token and `$top`/`$skip` pagination with truncation detection, and strict
//! avoidance of secret fields.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use chrono::{DateTime, TimeDelta, Utc};
use open_compliance_connectors::http::retry_after_header;
use reqwest::{Client, Response, StatusCode, header};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::time::Instant;
use url::Url;

use super::{
    auth::{AuthError, AuthHeader, Credentials, resolve_auth_header},
    constants::{
        ADVSEC_HOST, API_VERSION_7_1, API_VERSION_7_1_PREVIEW_1, API_VERSION_7_2_PREVIEW_1,
        API_VERSION_7_2_PREVIEW_3, AUDIT_ACTIVITY_DAYS, AUDIT_HOST, AUDIT_LOG_NAMESPACE_ID,
        AUDIT_LOG_PROBE_BATCH_SIZE, AUDIT_LOG_READ_ACTION, AUDIT_LOG_TOKEN,
        AUDIT_STREAM_STATUS_BACKFILLING, AUDIT_STREAM_STATUS_DELETED,
        AUDIT_STREAM_STATUS_DISABLED_BY_SYSTEM, AUDIT_STREAM_STATUS_DISABLED_BY_USER,
        AUDIT_STREAM_STATUS_ENABLED, AUDIT_STREAM_STATUS_UNKNOWN, CONTINUATION_TOKEN_HEADER,
        DEFAULT_TOP_PAGE_SIZE, DEV_AZURE_HOST, GRAPH_SERVICE_PRINCIPAL_PREFIX,
        MAX_ORGANIZATION_LEN, MAX_RATE_LIMIT_RETRIES, MAX_RETRY_AFTER_SECONDS,
        MIN_APPROVAL_COUNT_POLICY_TYPE_ID, MIN_RETRY_AFTER_SECONDS, PCA_PRINCIPAL_NAME_SUFFIX,
        SCOPE_ADVSEC, SCOPE_ADVSEC_ALERTS_READ, SCOPE_AUDIT_LOG_READ, SCOPE_CODE, SCOPE_GRAPH,
        SCOPE_MEMBER_ENTITLEMENT, SCOPE_PROJECTS_READ, VSAEX_HOST, VSSPS_HOST,
    },
};
use crate::{
    evidence_store::MAX_OBJECT_BYTES as MAX_RESPONSE_BYTES,
    http_defaults::{CONNECT_TIMEOUT, REQUEST_TIMEOUT},
    test_settings::BODY_LIMIT as MAX_ERROR_SNIFF_BYTES,
};

/// Upper bound on pages followed in one paginated listing so a broken server cannot loop forever.
const MAX_PAGES: usize = 200;
/// Upper bound on nested group expansion depth for Project Collection Administrators.
const MAX_GROUP_DEPTH: usize = 16;

/// Validates an Azure DevOps organisation name per Microsoft Learn (`VS850015`): under 50
/// characters (`1..=49`), ASCII letters, digits, and hyphens only, starting and ending with an
/// ASCII letter or digit.
/// https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/create-organization?view=azure-devops
pub(crate) fn valid_organization(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ORGANIZATION_LEN {
        return false;
    }
    let bytes = trimmed.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

/// Validates a custom base URL in test / `test-support` builds (`https://`, or loopback `http://`
/// when `allow_loopback_http` is set). Rejects userinfo, query strings, and fragments.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn parse_base_url(raw: &str, allow_loopback_http: bool) -> Option<Url> {
    let url = Url::parse(raw.trim()).ok()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    match url.scheme() {
        "https" => Some(url),
        "http" if allow_loopback_http => match url.host_str() {
            Some("127.0.0.1" | "localhost" | "::1" | "[::1]") => Some(url),
            _ => None,
        },
        _ => None,
    }
}

/// The five Azure DevOps Services REST hosts (or one shared mock base URL in tests).
#[derive(Clone, Debug)]
pub struct Hosts {
    pub dev: Url,
    pub vssps: Url,
    pub vsaex: Url,
    pub audit: Url,
    pub advsec: Url,
}

impl Hosts {
    pub fn production() -> Self {
        Self {
            dev: Url::parse(DEV_AZURE_HOST).expect("valid DEV_AZURE_HOST"),
            vssps: Url::parse(VSSPS_HOST).expect("valid VSSPS_HOST"),
            vsaex: Url::parse(VSAEX_HOST).expect("valid VSAEX_HOST"),
            audit: Url::parse(AUDIT_HOST).expect("valid AUDIT_HOST"),
            advsec: Url::parse(ADVSEC_HOST).expect("valid ADVSEC_HOST"),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_single_base(base: Url) -> Self {
        Self {
            dev: base.clone(),
            vssps: base.clone(),
            vsaex: base.clone(),
            audit: base.clone(),
            advsec: base,
        }
    }

    pub fn is_https(&self) -> bool {
        [
            &self.dev,
            &self.vssps,
            &self.vsaex,
            &self.audit,
            &self.advsec,
        ]
        .iter()
        .all(|url| url.scheme() == "https")
    }
}

/// Bound on HTTP 429 retries for a single Azure DevOps request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RetryBudget {
    pub(crate) max_retries: u8,
    pub(crate) max_retry_after: Duration,
    pub(crate) min_backoff: Duration,
}

impl RetryBudget {
    /// Collection-run retry budget: up to 3 retries respecting `Retry-After` up to Microsoft's
    /// documented 30-second rate-limit delay with a 1-second backoff floor.
    /// https://learn.microsoft.com/en-us/azure/devops/integrate/concepts/rate-limits?view=azure-devops
    pub(crate) const fn run() -> Self {
        Self {
            max_retries: MAX_RATE_LIMIT_RETRIES,
            max_retry_after: Duration::from_secs(MAX_RETRY_AFTER_SECONDS),
            min_backoff: Duration::from_secs(MIN_RETRY_AFTER_SECONDS),
        }
    }

    /// Synchronous `/connect` retry budget: at most 1 retry up to `CONNECT_TIMEOUT` so interactive
    /// connect requests cannot stall behind repeated rate-limit waits.
    pub(crate) const fn connect() -> Self {
        Self {
            max_retries: 1,
            max_retry_after: CONNECT_TIMEOUT,
            min_backoff: Duration::from_secs(MIN_RETRY_AFTER_SECONDS),
        }
    }
}

/// Why an Azure DevOps REST call failed. Keeps expired credentials (401/203), missing permissions
/// (403 naming the scope/permission), rate limits (429), and feature/licence gaps distinct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// Expired or rejected credential (HTTP 401, or Azure DevOps HTTP 203/302 sign-in redirect).
    Authentication,
    /// Authenticated, but lacking a required scope or fine-grained permission (HTTP 403).
    MissingPermission { scope: &'static str, detail: String },
    /// Rate limit (HTTP 429) remained after retry budget or `Retry-After` exceeded the limit.
    RateLimited { retry_after: Option<u64> },
    /// Advanced Security is not enabled or licensed for the repository/project.
    AdvSecNotEnabled,
    /// Auditing API returned 404 (e.g. organisation not backed by Microsoft Entra ID).
    AuditingUnavailable,
    /// Resource was not found (HTTP 404 on a standard endpoint).
    NotFound,
    /// The repository has no branch of the name set as its production branch.
    BranchNotFound,
    /// Listing stopped short of `totalCount`, repeated a continuation token, or hit page cap.
    PaginationGap { detail: String },
    /// Response could not be decoded as expected JSON.
    InvalidResponse { detail: String },
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
    /// Network, timeout, or upstream 5xx error.
    Unavailable { detail: String },
}

impl SourceError {
    pub(crate) fn missing_permission(scope: &'static str, detail: impl Into<String>) -> Self {
        Self::MissingPermission {
            scope,
            detail: detail.into(),
        }
    }
}

/// Builds a `reqwest::Client` that never follows redirects (so sign-in HTML redirects are caught).
pub(crate) fn build_http_client(https_only: bool) -> Result<Client, SourceError> {
    Client::builder()
        .https_only(https_only)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent("open-compliance-azure-devops/1")
        .build()
        .map_err(|_| SourceError::Unavailable {
            detail: "could not build HTTP client".to_owned(),
        })
}

/// Authenticated read-only client for one Azure DevOps Services organisation.
#[derive(Clone)]
pub struct AdoClient {
    http: Client,
    hosts: Hosts,
    organization: String,
    auth: AuthHeader,
    retry_budget: RetryBudget,
    max_response_bytes: usize,
}

impl std::fmt::Debug for AdoClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdoClient")
            .field("organization", &self.organization)
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

impl AdoClient {
    /// Resolves credentials into a bearer/PAT header and returns a ready client.
    pub async fn connect(
        hosts: Hosts,
        organization: String,
        credentials: &Credentials,
        deadline: Instant,
    ) -> Result<Self, AuthError> {
        if !valid_organization(&organization) {
            return Err(AuthError::InvalidConfig);
        }
        let organization = organization.trim().to_owned();
        let token_https_only = credentials.auth_kind != super::auth::AuthKind::EntraManagedIdentity
            && credentials
                .token_endpoint_url
                .as_ref()
                .is_none_or(|url| url.scheme() == "https");
        let token_http = build_http_client(token_https_only).map_err(|_| AuthError::Unavailable)?;
        let auth = resolve_auth_header(&token_http, credentials, deadline).await?;
        let http = build_http_client(hosts.is_https()).map_err(|_| AuthError::Unavailable)?;
        Ok(Self {
            http,
            hosts,
            organization,
            auth,
            retry_budget: RetryBudget::run(),
            max_response_bytes: MAX_RESPONSE_BYTES,
        })
    }

    /// Overrides the HTTP 429 retry budget (e.g. [`RetryBudget::connect()`] on interactive
    /// connect).
    pub(crate) fn with_retry_budget(mut self, retry_budget: RetryBudget) -> Self {
        self.retry_budget = retry_budget;
        self
    }

    /// Builds a URL under `host` with percent-encoded path segments and query pairs.
    fn build_url(&self, host: &Url, segments: &[&str], query: &[(&str, String)]) -> Url {
        let mut url = host.clone();
        {
            let mut path = url.path_segments_mut().expect("hierarchical base URL");
            path.pop_if_empty();
            path.push(&self.organization);
            for segment in segments {
                path.push(segment);
            }
        }
        {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        url
    }

    /// Sends one read-only GET request bounded by `deadline`, handling HTTP 429 `Retry-After`
    /// (delay-seconds or RFC 9110 HTTP-date) under `self.retry_budget` and classifying
    /// 401/203/redirect vs 403 (with missing scope name) vs 404 vs 5xx.
    /// https://learn.microsoft.com/en-us/azure/devops/integrate/concepts/rate-limits?view=azure-devops
    async fn get_raw(
        &self,
        url: Url,
        required_scope: &'static str,
        not_found_mode: NotFoundMode,
        deadline: Instant,
    ) -> Result<Response, SourceError> {
        let mut attempt: u8 = 0;
        let mut saw_rate_limit = false;
        let mut last_retry_after_secs: Option<u64> = None;
        loop {
            let request = self
                .http
                .get(url.clone())
                .header(header::AUTHORIZATION, self.auth.header_value())
                .header(header::ACCEPT, "application/json");
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(err)) => {
                    return Err(SourceError::Unavailable {
                        detail: format!("Azure DevOps request failed: {}", sanitize_error(&err)),
                    });
                }
                Err(_) if saw_rate_limit => {
                    return Err(SourceError::RateLimited {
                        retry_after: last_retry_after_secs,
                    });
                }
                Err(_) => {
                    return Err(SourceError::Unavailable {
                        detail: "Azure DevOps request timed out".to_owned(),
                    });
                }
            };

            let status = response.status();

            if status == StatusCode::TOO_MANY_REQUESTS {
                saw_rate_limit = true;
                let retry_after = retry_after_header(response.headers(), Utc::now());
                last_retry_after_secs = retry_after.map(|d| d.as_secs());
                if let Some(wait) = effective_retry_delay(retry_after, attempt, self.retry_budget)
                    && wait < deadline.saturating_duration_since(Instant::now())
                {
                    attempt = attempt.saturating_add(1);
                    tokio::time::sleep(wait).await;
                    continue;
                }
                return Err(SourceError::RateLimited {
                    retry_after: last_retry_after_secs,
                });
            }

            if status == StatusCode::UNAUTHORIZED
                || status == StatusCode::NON_AUTHORITATIVE_INFORMATION
                || status.is_redirection()
            {
                return Err(SourceError::Authentication);
            }

            if status == StatusCode::FORBIDDEN {
                return Err(SourceError::missing_permission(
                    required_scope,
                    format!("Azure DevOps returned 403 Forbidden; requires {required_scope}"),
                ));
            }

            if status == StatusCode::NOT_FOUND {
                return Err(match not_found_mode {
                    NotFoundMode::Standard => SourceError::NotFound,
                    NotFoundMode::AdvSec => SourceError::AdvSecNotEnabled,
                    NotFoundMode::Auditing => SourceError::AuditingUnavailable,
                });
            }

            if status == StatusCode::BAD_REQUEST && matches!(not_found_mode, NotFoundMode::AdvSec) {
                let bytes = read_body_prefix(response, MAX_ERROR_SNIFF_BYTES, deadline).await;
                let lower = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
                if lower.contains("advanced security")
                    || lower.contains("not enabled")
                    || lower.contains("license")
                    || lower.contains("licence")
                {
                    return Err(SourceError::AdvSecNotEnabled);
                }
                return Err(SourceError::InvalidResponse {
                    detail: "Azure DevOps Advanced Security returned HTTP 400".to_owned(),
                });
            }

            if !status.is_success() {
                return Err(SourceError::Unavailable {
                    detail: format!("Azure DevOps returned HTTP {}", status.as_u16()),
                });
            }

            // Guard against HTML sign-in pages returned with 200 OK.
            if let Some(content_type) = response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                && content_type.to_ascii_lowercase().contains("text/html")
            {
                return Err(SourceError::Authentication);
            }

            return Ok(response);
        }
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        url: Url,
        required_scope: &'static str,
        not_found_mode: NotFoundMode,
        deadline: Instant,
    ) -> Result<(T, Option<String>), SourceError> {
        let response = self
            .get_raw(url, required_scope, not_found_mode, deadline)
            .await?;
        let continuation = response
            .headers()
            .get(CONTINUATION_TOKEN_HEADER)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let bytes = read_body_capped(response, self.max_response_bytes, deadline).await?;
        let parsed =
            serde_json::from_slice::<T>(&bytes).map_err(|_| SourceError::InvalidResponse {
                detail: "Azure DevOps response body was not valid JSON".to_owned(),
            })?;
        Ok((parsed, continuation))
    }

    // -------------------------------------------------------------------------
    // Projects & Repositories (dev.azure.com)
    // -------------------------------------------------------------------------

    /// Lists all `wellFormed` projects in the organisation (`Projects - List`).
    /// Follows `x-ms-continuationtoken` when provided (terminating as soon as a continuation-token
    /// page returns no next token, even when it has exactly `$top` items) and falls back to
    /// `$skip` when no continuation token is used. That listing states no total: a project deleted
    /// while its pages were read moves one not read yet onto an earlier page, so the earlier pages
    /// are read once more, and a project that is new there makes the listing incomplete.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/core/projects/list?view=azure-devops-rest-7.1
    pub async fn projects(&self, deadline: Instant) -> Result<Vec<Project>, SourceError> {
        let mut projects = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut skip: usize = 0;
        let mut continuation: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();

        for page in 0..MAX_PAGES {
            let mut query = vec![
                ("stateFilter", "wellFormed".to_owned()),
                ("$top", DEFAULT_TOP_PAGE_SIZE.to_string()),
                ("api-version", API_VERSION_7_1.to_owned()),
            ];
            if let Some(ref token) = continuation {
                query.push(("continuationToken", token.clone()));
            } else if skip > 0 {
                query.push(("$skip", skip.to_string()));
            }
            let url = self.build_url(&self.hosts.dev, &["_apis", "projects"], &query);
            let (envelope, next_token): (ValueList<RawProject>, Option<String>) = self
                .get_json(url, SCOPE_PROJECTS_READ, NotFoundMode::Standard, deadline)
                .await?;

            let count = envelope.value.len();
            let mut new_in_page: usize = 0;
            for item in envelope.value {
                let id = item.id.trim();
                let name = item.name.trim();
                if id.is_empty() || name.is_empty() {
                    return Err(SourceError::InvalidResponse {
                        detail: "Azure DevOps project response contained a blank id or name"
                            .to_owned(),
                    });
                }
                if seen_ids.insert(id.to_owned()) {
                    new_in_page = new_in_page.saturating_add(1);
                    projects.push(Project {
                        id: id.to_owned(),
                        name: name.to_owned(),
                        visibility: item.visibility,
                        state: item.state,
                    });
                }
            }

            if let Some(token) = next_token {
                if !seen_tokens.insert(token.clone()) {
                    return Err(SourceError::PaginationGap {
                        detail: "projects listing repeated a continuation token".to_owned(),
                    });
                }
                continuation = Some(token);
                if page + 1 == MAX_PAGES {
                    return Err(SourceError::PaginationGap {
                        detail: "projects listing reached maximum page limit".to_owned(),
                    });
                }
            } else if continuation.is_some() || count < DEFAULT_TOP_PAGE_SIZE {
                if continuation.is_none() {
                    for earlier in (0..skip).step_by(DEFAULT_TOP_PAGE_SIZE) {
                        let query = [
                            ("stateFilter", "wellFormed".to_owned()),
                            ("$top", DEFAULT_TOP_PAGE_SIZE.to_string()),
                            ("$skip", earlier.to_string()),
                            ("api-version", API_VERSION_7_1.to_owned()),
                        ];
                        let url = self.build_url(&self.hosts.dev, &["_apis", "projects"], &query);
                        let (again, _): (ValueList<RawProject>, Option<String>) = self
                            .get_json(url, SCOPE_PROJECTS_READ, NotFoundMode::Standard, deadline)
                            .await?;
                        if again
                            .value
                            .iter()
                            .any(|item| !seen_ids.contains(item.id.trim()))
                        {
                            return Err(SourceError::PaginationGap {
                                detail: "projects listing changed while it was read".to_owned(),
                            });
                        }
                    }
                }
                // When paginating with continuation tokens, absence of `x-ms-continuationtoken`
                // ends the listing even if the final page contained exactly `$top` items.
                return Ok(projects);
            } else {
                if count > DEFAULT_TOP_PAGE_SIZE {
                    return Err(SourceError::PaginationGap {
                        detail: "projects page exceeded requested $top size".to_owned(),
                    });
                }
                if new_in_page == 0 {
                    return Err(SourceError::PaginationGap {
                        detail: "projects pagination stopped making progress".to_owned(),
                    });
                }
                skip = skip
                    .checked_add(count)
                    .ok_or_else(|| SourceError::PaginationGap {
                        detail: "projects pagination offset overflow".to_owned(),
                    })?;
                if page + 1 == MAX_PAGES {
                    return Err(SourceError::PaginationGap {
                        detail: "projects listing reached maximum page limit".to_owned(),
                    });
                }
            }
        }
        Err(SourceError::PaginationGap {
            detail: "projects listing reached maximum page limit".to_owned(),
        })
    }

    /// Lists all Git repositories in `project_name` including hidden repositories.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/repositories/list?view=azure-devops-rest-7.1
    pub async fn repositories(
        &self,
        project_id: &str,
        project_name: &str,
        deadline: Instant,
    ) -> Result<Vec<Repository>, SourceError> {
        let query = vec![
            ("includeHidden", "true".to_owned()),
            ("api-version", API_VERSION_7_1.to_owned()),
        ];
        let url = self.build_url(
            &self.hosts.dev,
            &[project_name, "_apis", "git", "repositories"],
            &query,
        );
        let (envelope, _): (ValueList<RawRepository>, Option<String>) = self
            .get_json(url, SCOPE_CODE, NotFoundMode::Standard, deadline)
            .await?;
        let mut repos = Vec::with_capacity(envelope.value.len());
        for repo in envelope.value {
            let id = repo.id.trim();
            let name = repo.name.trim();
            if id.is_empty() || name.is_empty() {
                return Err(SourceError::InvalidResponse {
                    detail: "Azure DevOps repository response contained a blank id or name"
                        .to_owned(),
                });
            }
            let resolved_project_id = match repo.project.as_ref().and_then(|p| p.id.as_deref()) {
                Some(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        return Err(SourceError::InvalidResponse {
                            detail: "Azure DevOps repository response contained a blank project id"
                                .to_owned(),
                        });
                    }
                    trimmed.to_owned()
                }
                None => {
                    let trimmed = project_id.trim();
                    if trimmed.is_empty() {
                        return Err(SourceError::InvalidResponse {
                            detail: "Azure DevOps repository response lacked a project id"
                                .to_owned(),
                        });
                    }
                    trimmed.to_owned()
                }
            };
            let resolved_project_name = match repo.project.as_ref().and_then(|p| p.name.as_deref())
            {
                Some(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        return Err(SourceError::InvalidResponse {
                            detail:
                                "Azure DevOps repository response contained a blank project name"
                                    .to_owned(),
                        });
                    }
                    trimmed.to_owned()
                }
                None => {
                    let trimmed = project_name.trim();
                    if trimmed.is_empty() {
                        return Err(SourceError::InvalidResponse {
                            detail: "Azure DevOps repository response lacked a project name"
                                .to_owned(),
                        });
                    }
                    trimmed.to_owned()
                }
            };
            repos.push(Repository {
                id: id.to_owned(),
                name: name.to_owned(),
                project_id: resolved_project_id,
                project_name: resolved_project_name,
                default_branch: repo.default_branch,
                is_disabled: repo.is_disabled,
                is_fork: repo.is_fork,
                is_in_maintenance: repo.is_in_maintenance,
                web_url: repo.web_url,
            });
        }
        Ok(repos)
    }

    // -------------------------------------------------------------------------
    // Pull Requests & Labels (dev.azure.com)
    // -------------------------------------------------------------------------

    /// Lists completed pull requests targeting `target_ref` whose `closedDate` falls in
    /// `[min_time, max_time]`. Uses `$top`/`$skip` and never stops early on a full page. A
    /// misspelled branch gives an empty list too: see [`Self::require_branch`].
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1
    pub async fn completed_pull_requests(
        &self,
        project: &str,
        repository_id: &str,
        target_ref: &str,
        min_time: DateTime<Utc>,
        max_time: DateTime<Utc>,
        deadline: Instant,
    ) -> Result<Vec<PullRequest>, SourceError> {
        let mut items = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut skip: usize = 0;

        for page in 0..MAX_PAGES {
            let query = vec![
                ("searchCriteria.status", "completed".to_owned()),
                ("searchCriteria.targetRefName", target_ref.to_owned()),
                ("searchCriteria.queryTimeRangeType", "closed".to_owned()),
                ("searchCriteria.minTime", min_time.to_rfc3339()),
                ("searchCriteria.maxTime", max_time.to_rfc3339()),
                ("$top", DEFAULT_TOP_PAGE_SIZE.to_string()),
                ("$skip", skip.to_string()),
                ("api-version", API_VERSION_7_1.to_owned()),
            ];
            let url = self.build_url(
                &self.hosts.dev,
                &[
                    project,
                    "_apis",
                    "git",
                    "repositories",
                    repository_id,
                    "pullrequests",
                ],
                &query,
            );
            let (envelope, _): (ValueList<RawPullRequest>, Option<String>) = self
                .get_json(url, SCOPE_CODE, NotFoundMode::Standard, deadline)
                .await?;
            let count = envelope.value.len();
            if count > DEFAULT_TOP_PAGE_SIZE {
                return Err(SourceError::PaginationGap {
                    detail: "pull request page exceeded requested $top size".to_owned(),
                });
            }
            let mut new_in_page: usize = 0;
            for raw in envelope.value {
                if raw.pull_request_id <= 0 {
                    return Err(SourceError::InvalidResponse {
                        detail:
                            "Azure DevOps pull request response contained a non-positive pullRequestId"
                                .to_owned(),
                    });
                }
                if seen_ids.insert(raw.pull_request_id) {
                    new_in_page = new_in_page.saturating_add(1);
                    items.push(raw.into_model());
                }
            }
            if count < DEFAULT_TOP_PAGE_SIZE {
                return Ok(items);
            }
            if new_in_page == 0 {
                return Err(SourceError::PaginationGap {
                    detail: "pull request pagination stopped making progress".to_owned(),
                });
            }
            skip = skip
                .checked_add(count)
                .ok_or_else(|| SourceError::PaginationGap {
                    detail: "pull request pagination offset overflow".to_owned(),
                })?;
            if page + 1 == MAX_PAGES {
                return Err(SourceError::PaginationGap {
                    detail: "pull request listing reached maximum page limit".to_owned(),
                });
            }
        }
        Err(SourceError::PaginationGap {
            detail: "pull request listing reached maximum page limit".to_owned(),
        })
    }

    /// Fails unless the repository has the ref. The filter is a prefix, so every ref that starts
    /// with the name is read until the exact one is found.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/refs/list?view=azure-devops-rest-7.1
    pub async fn require_branch(
        &self,
        project: &str,
        repository_id: &str,
        target_ref: &str,
        deadline: Instant,
    ) -> Result<(), SourceError> {
        let filter = target_ref.strip_prefix("refs/").unwrap_or(target_ref);
        let mut continuation: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut query = vec![
                ("filter", filter.to_owned()),
                ("$top", DEFAULT_TOP_PAGE_SIZE.to_string()),
                ("api-version", API_VERSION_7_1.to_owned()),
            ];
            if let Some(token) = continuation.take() {
                query.push(("continuationToken", token));
            }
            let url = self.build_url(
                &self.hosts.dev,
                &[
                    project,
                    "_apis",
                    "git",
                    "repositories",
                    repository_id,
                    "refs",
                ],
                &query,
            );
            let (envelope, next): (ValueList<RawRef>, Option<String>) = self
                .get_json(url, SCOPE_CODE, NotFoundMode::Standard, deadline)
                .await?;
            if envelope.value.iter().any(|found| found.name == target_ref) {
                return Ok(());
            }
            if next.is_none() {
                return Err(SourceError::BranchNotFound);
            }
            continuation = next;
        }
        Err(SourceError::PaginationGap {
            detail: "branch listing reached maximum page limit".to_owned(),
        })
    }

    /// Reads one pull request in full to capture `completionOptions.bypassPolicy` and
    /// `bypassReason` when the list endpoint omitted `completionOptions`.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-request?view=azure-devops-rest-7.1
    pub async fn pull_request_detail(
        &self,
        project: &str,
        repository_id: &str,
        pull_request_id: i64,
        deadline: Instant,
    ) -> Result<PullRequest, SourceError> {
        let pr_id = pull_request_id.to_string();
        let query = vec![("api-version", API_VERSION_7_1.to_owned())];
        let url = self.build_url(
            &self.hosts.dev,
            &[
                project,
                "_apis",
                "git",
                "repositories",
                repository_id,
                "pullrequests",
                &pr_id,
            ],
            &query,
        );
        let (raw, _): (RawPullRequest, Option<String>) = self
            .get_json(url, SCOPE_CODE, NotFoundMode::Standard, deadline)
            .await?;
        if raw.pull_request_id <= 0 {
            return Err(SourceError::InvalidResponse {
                detail: "Azure DevOps pull request detail contained a non-positive pullRequestId"
                    .to_owned(),
            });
        }
        Ok(raw.into_model())
    }

    /// Reads active labels on a single pull request (`Pull Request Labels - List`).
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-request-labels/list?view=azure-devops-rest-7.1
    pub async fn pull_request_labels(
        &self,
        project: &str,
        repository_id: &str,
        pull_request_id: i64,
        deadline: Instant,
    ) -> Result<Vec<String>, SourceError> {
        let pr_id = pull_request_id.to_string();
        let query = vec![("api-version", API_VERSION_7_1.to_owned())];
        let url = self.build_url(
            &self.hosts.dev,
            &[
                project,
                "_apis",
                "git",
                "repositories",
                repository_id,
                "pullrequests",
                &pr_id,
                "labels",
            ],
            &query,
        );
        let (envelope, _): (ValueList<RawLabel>, Option<String>) = self
            .get_json(url, SCOPE_CODE, NotFoundMode::Standard, deadline)
            .await?;
        Ok(envelope
            .value
            .into_iter()
            .filter(|label| label.active != Some(false))
            .filter_map(|label| label.name)
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
            .collect())
    }

    // -------------------------------------------------------------------------
    // Branch Policies (dev.azure.com)
    // -------------------------------------------------------------------------

    /// Lists "Minimum approval count" branch policy configurations applying to `(repository_id,
    /// ref_name)` via `x-ms-continuationtoken` pagination.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/policy-configurations/get?view=azure-devops-rest-7.1
    pub async fn min_reviewer_policies(
        &self,
        project: &str,
        repository_id: &str,
        ref_name: &str,
        deadline: Instant,
    ) -> Result<Vec<PolicyConfiguration>, SourceError> {
        let mut policies = Vec::new();
        let mut continuation: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();

        for page in 0..MAX_PAGES {
            let mut query = vec![
                ("repositoryId", repository_id.to_owned()),
                ("refName", ref_name.to_owned()),
                ("policyType", MIN_APPROVAL_COUNT_POLICY_TYPE_ID.to_owned()),
                ("api-version", API_VERSION_7_1.to_owned()),
            ];
            if let Some(ref token) = continuation {
                query.push(("continuationToken", token.clone()));
            }
            let url = self.build_url(
                &self.hosts.dev,
                &[project, "_apis", "git", "policy", "configurations"],
                &query,
            );
            let (envelope, next_token): (ValueList<RawPolicyConfiguration>, Option<String>) = self
                .get_json(url, SCOPE_CODE, NotFoundMode::Standard, deadline)
                .await?;
            for raw in envelope.value {
                policies.push(raw.into_model());
            }
            match next_token {
                Some(token) => {
                    if !seen_tokens.insert(token.clone()) {
                        return Err(SourceError::PaginationGap {
                            detail: "policy configurations repeated a continuation token"
                                .to_owned(),
                        });
                    }
                    continuation = Some(token);
                    if page + 1 == MAX_PAGES {
                        return Err(SourceError::PaginationGap {
                            detail: "policy configurations reached maximum page limit".to_owned(),
                        });
                    }
                }
                None => return Ok(policies),
            }
        }
        Err(SourceError::PaginationGap {
            detail: "policy configurations reached maximum page limit".to_owned(),
        })
    }

    // -------------------------------------------------------------------------
    // Auditing (auditservice.dev.azure.com + optional securitynamespaces)
    // -------------------------------------------------------------------------

    /// Minimal enablement probe of the organisation audit log over the [`AUDIT_ACTIVITY_DAYS`]
    /// before `as_of`, requesting `batchSize=1`. An entry from before that window is not counted,
    /// even when Azure DevOps returns one. Raw audit event bodies are never deserialized or stored.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/audit-log/query?view=azure-devops-rest-7.1
    pub async fn audit_log_sample(
        &self,
        as_of: DateTime<Utc>,
        deadline: Instant,
    ) -> Result<AuditLogSample, SourceError> {
        let start_time = as_of - TimeDelta::days(i64::from(AUDIT_ACTIVITY_DAYS));
        let query = vec![
            ("startTime", start_time.to_rfc3339()),
            ("endTime", as_of.to_rfc3339()),
            ("batchSize", AUDIT_LOG_PROBE_BATCH_SIZE.to_owned()),
            ("api-version", API_VERSION_7_1_PREVIEW_1.to_owned()),
        ];
        let url = self.build_url(&self.hosts.audit, &["_apis", "audit", "auditlog"], &query);
        let (envelope, _): (RawAuditLogEnvelope, Option<String>) = self
            .get_json(url, SCOPE_AUDIT_LOG_READ, NotFoundMode::Auditing, deadline)
            .await?;
        let raw = envelope.into_payload()?;
        let returned = raw.decorated_audit_log_entries.len();
        let entries: Vec<_> = raw
            .decorated_audit_log_entries
            .into_iter()
            .filter(|entry| entry.timestamp.is_none_or(|at| at >= start_time))
            .collect();
        let only_recent = entries.len() == returned;
        let timestamps: Vec<DateTime<Utc>> =
            entries.iter().filter_map(|entry| entry.timestamp).collect();
        let first_timestamp = timestamps.iter().min().copied();
        let latest_timestamp = timestamps.iter().max().copied();
        Ok(AuditLogSample {
            entry_count: entries.len(),
            has_more: only_recent && raw.has_more.unwrap_or(false),
            first_timestamp,
            latest_timestamp,
        })
    }

    /// Lists all configured organisation Audit Streams (`Streams - Query All Streams`).
    /// Never deserializes `consumerInputs` so Splunk HEC tokens, Event Grid access keys, and
    /// Azure Monitor shared keys are discarded at the wire boundary.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/streams/query-all-streams?view=azure-devops-rest-7.1
    pub async fn audit_streams(&self, deadline: Instant) -> Result<Vec<AuditStream>, SourceError> {
        let query = vec![("api-version", API_VERSION_7_1_PREVIEW_1.to_owned())];
        let url = self.build_url(&self.hosts.audit, &["_apis", "audit", "streams"], &query);
        let (envelope, _): (RawAuditStreamsResponse, Option<String>) = self
            .get_json(url, SCOPE_AUDIT_LOG_READ, NotFoundMode::Auditing, deadline)
            .await?;
        let raw_streams = envelope.into_vec();
        let mut seen_ids = BTreeSet::new();
        let mut streams = Vec::with_capacity(raw_streams.len());
        for raw in raw_streams {
            let stream = raw.into_model()?;
            if !seen_ids.insert(stream.id) {
                return Err(SourceError::InvalidResponse {
                    detail: "Azure DevOps audit streams response contained a duplicate stream id"
                        .to_owned(),
                });
            }
            streams.push(stream);
        }
        streams.sort_by_key(|stream| stream.id);
        Ok(streams)
    }

    /// Optional check: asks whether the caller holds `Read` in the `AuditLog` security namespace
    /// (`a6cc6381-a1ca-4b36-b3c1-4e65211e82b6` on `/AllPermissions`).
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/security/security-namespaces/query?view=azure-devops-rest-7.1
    pub async fn audit_log_read_permission(
        &self,
        deadline: Instant,
    ) -> Result<Option<bool>, SourceError> {
        let ns_url = self.build_url(
            &self.hosts.dev,
            &["_apis", "securitynamespaces", AUDIT_LOG_NAMESPACE_ID],
            &[("api-version", API_VERSION_7_1.to_owned())],
        );
        let (ns_list, _): (ValueList<RawSecurityNamespace>, Option<String>) = self
            .get_json(
                ns_url,
                SCOPE_AUDIT_LOG_READ,
                NotFoundMode::Standard,
                deadline,
            )
            .await?;
        let Some(bit) = ns_list
            .value
            .into_iter()
            .flat_map(|ns| ns.actions.into_iter())
            .find(|action| action.name.eq_ignore_ascii_case(AUDIT_LOG_READ_ACTION))
            .map(|action| action.bit)
        else {
            return Ok(None);
        };
        let bit_str = bit.to_string();
        let perm_url = self.build_url(
            &self.hosts.dev,
            &["_apis", "permissions", AUDIT_LOG_NAMESPACE_ID, &bit_str],
            &[
                ("tokens", AUDIT_LOG_TOKEN.to_owned()),
                ("api-version", API_VERSION_7_1.to_owned()),
            ],
        );
        let (perm_list, _): (ValueList<bool>, Option<String>) = self
            .get_json(
                perm_url,
                SCOPE_AUDIT_LOG_READ,
                NotFoundMode::Standard,
                deadline,
            )
            .await?;
        Ok(perm_list.value.into_iter().next())
    }

    // -------------------------------------------------------------------------
    // Graph: Project Collection Administrators (vssps.dev.azure.com)
    // -------------------------------------------------------------------------

    /// Lists all Graph groups in the organisation following `X-MS-ContinuationToken`.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/groups/list?view=azure-devops-rest-7.1
    pub async fn graph_groups(&self, deadline: Instant) -> Result<Vec<GraphGroup>, SourceError> {
        let mut groups = Vec::new();
        let mut continuation: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();

        for page in 0..MAX_PAGES {
            let mut query = vec![("api-version", API_VERSION_7_1_PREVIEW_1.to_owned())];
            if let Some(ref token) = continuation {
                query.push(("continuationToken", token.clone()));
            }
            let url = self.build_url(&self.hosts.vssps, &["_apis", "graph", "groups"], &query);
            let (envelope, next_token): (ValueList<RawGraphGroup>, Option<String>) = self
                .get_json(url, SCOPE_GRAPH, NotFoundMode::Standard, deadline)
                .await?;
            for raw in envelope.value {
                let descriptor = raw.descriptor.trim();
                if descriptor.is_empty() {
                    return Err(SourceError::InvalidResponse {
                        detail: "Azure DevOps Graph group response contained a blank descriptor"
                            .to_owned(),
                    });
                }
                groups.push(GraphGroup {
                    descriptor: descriptor.to_owned(),
                    display_name: raw.display_name,
                    principal_name: raw.principal_name,
                    origin: raw.origin,
                    domain: raw.domain,
                });
            }
            match next_token {
                Some(token) => {
                    if !seen_tokens.insert(token.clone()) {
                        return Err(SourceError::PaginationGap {
                            detail: "graph groups repeated a continuation token".to_owned(),
                        });
                    }
                    continuation = Some(token);
                    if page + 1 == MAX_PAGES {
                        return Err(SourceError::PaginationGap {
                            detail: "graph groups reached maximum page limit".to_owned(),
                        });
                    }
                }
                None => return Ok(groups),
            }
        }
        Err(SourceError::PaginationGap {
            detail: "graph groups reached maximum page limit".to_owned(),
        })
    }

    /// Lists direct (`direction=down`, `depth=1`) members of a Graph group descriptor.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/memberships/list?view=azure-devops-rest-7.1
    pub async fn graph_memberships(
        &self,
        descriptor: &str,
        deadline: Instant,
    ) -> Result<Vec<GraphMembership>, SourceError> {
        let query = vec![
            ("direction", "down".to_owned()),
            ("depth", "1".to_owned()),
            ("api-version", API_VERSION_7_1_PREVIEW_1.to_owned()),
        ];
        let url = self.build_url(
            &self.hosts.vssps,
            &["_apis", "graph", "memberships", descriptor],
            &query,
        );
        let (envelope, _): (ValueList<RawGraphMembership>, Option<String>) = self
            .get_json(url, SCOPE_GRAPH, NotFoundMode::Standard, deadline)
            .await?;
        Ok(envelope
            .value
            .into_iter()
            .map(|m| GraphMembership {
                member_descriptor: m.member_descriptor,
                container_descriptor: m.container_descriptor,
            })
            .collect())
    }

    /// Resolves one Graph user descriptor to its identity details.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/users/get?view=azure-devops-rest-7.1
    pub async fn graph_user(
        &self,
        descriptor: &str,
        deadline: Instant,
    ) -> Result<GraphUser, SourceError> {
        let query = vec![("api-version", API_VERSION_7_1_PREVIEW_1.to_owned())];
        let url = self.build_url(
            &self.hosts.vssps,
            &["_apis", "graph", "users", descriptor],
            &query,
        );
        let (raw, _): (RawGraphUser, Option<String>) = self
            .get_json(url, SCOPE_GRAPH, NotFoundMode::Standard, deadline)
            .await?;
        Ok(GraphUser {
            descriptor: raw.descriptor,
            principal_name: raw.principal_name,
            mail_address: raw.mail_address,
            display_name: raw.display_name,
            origin: raw.origin,
            origin_id: raw.origin_id,
            subject_kind: raw.subject_kind,
        })
    }

    /// Resolves one Graph service principal descriptor (`aadsp.`) to its identity details.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/service-principals/get?view=azure-devops-rest-7.1
    pub async fn graph_service_principal(
        &self,
        descriptor: &str,
        deadline: Instant,
    ) -> Result<GraphServicePrincipal, SourceError> {
        let query = vec![("api-version", API_VERSION_7_1_PREVIEW_1.to_owned())];
        let url = self.build_url(
            &self.hosts.vssps,
            &["_apis", "graph", "serviceprincipals", descriptor],
            &query,
        );
        let (raw, _): (RawGraphServicePrincipal, Option<String>) = self
            .get_json(url, SCOPE_GRAPH, NotFoundMode::Standard, deadline)
            .await?;
        Ok(GraphServicePrincipal {
            descriptor: raw.descriptor,
            application_id: raw.application_id,
            principal_name: raw.principal_name,
            mail_address: raw.mail_address,
            display_name: raw.display_name,
            origin: raw.origin,
            origin_id: raw.origin_id,
            subject_kind: raw.subject_kind,
        })
    }

    /// Locates the organisation-scoped `Project Collection Administrators` group
    /// (`origin == "vsts"` and `principalName == "[{organization}]\Project Collection Administrators"`)
    /// and recursively expands direct and nested Azure DevOps groups (cycle-safe).
    ///
    /// - If multiple groups match the PCA selector, returns `pca_ambiguous = true` so the rule
    ///   fails closed to `InsufficientEvidence`.
    /// - Resolves `aadsp.` descriptors via `graph_service_principal` and user descriptors via
    ///   `graph_user`.
    /// - Propagates HTTP/auth/permission/rate-limit/transport errors from `graph_memberships`,
    ///   `graph_user`, and `graph_service_principal` rather than swallowing them.
    ///
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/groups/list?view=azure-devops-rest-7.1
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/graph/service-principals/get?view=azure-devops-rest-7.1
    pub async fn expand_collection_admins(
        &self,
        deadline: Instant,
    ) -> Result<CollectionAdminExpansion, SourceError> {
        let groups = self.graph_groups(deadline).await?;
        let groups_by_desc: BTreeMap<String, GraphGroup> = groups
            .iter()
            .cloned()
            .map(|g| (g.descriptor.clone(), g))
            .collect();
        let expected_pca_principal = format!("[{}]{PCA_PRINCIPAL_NAME_SUFFIX}", self.organization);
        let pca_matches: Vec<&GraphGroup> = groups
            .iter()
            .filter(|group| {
                group
                    .origin
                    .as_deref()
                    .is_some_and(|origin| origin.eq_ignore_ascii_case("vsts"))
                    && group
                        .principal_name
                        .as_deref()
                        .is_some_and(|name| name.eq_ignore_ascii_case(&expected_pca_principal))
            })
            .collect();
        if pca_matches.is_empty() {
            return Ok(CollectionAdminExpansion {
                pca_group_descriptor: None,
                pca_group_name: None,
                pca_ambiguous: false,
                members: Vec::new(),
                unexpanded_groups: Vec::new(),
                unresolved_members: Vec::new(),
            });
        }
        if pca_matches.len() > 1 {
            return Ok(CollectionAdminExpansion {
                pca_group_descriptor: None,
                pca_group_name: None,
                pca_ambiguous: true,
                members: Vec::new(),
                unexpanded_groups: Vec::new(),
                unresolved_members: Vec::new(),
            });
        }
        let pca = pca_matches[0];

        let mut visited_groups = BTreeSet::new();
        let mut seen_subjects = BTreeSet::new();
        let mut members = Vec::new();
        let mut unexpanded_groups = Vec::new();
        let mut unresolved_members = Vec::new();
        let mut queue: Vec<(String, String, Option<String>, usize)> = vec![(
            pca.descriptor.clone(),
            pca.principal_name
                .clone()
                .or_else(|| pca.display_name.clone())
                .unwrap_or_else(|| pca.descriptor.clone()),
            None,
            0,
        )];

        while let Some((group_desc, group_name, via_group, depth)) = queue.pop() {
            if !visited_groups.insert(group_desc.clone()) {
                continue;
            }
            if depth > MAX_GROUP_DEPTH {
                unexpanded_groups.push(UnexpandedGroup {
                    descriptor: group_desc,
                    display_name: group_name,
                    origin: None,
                    reason: "nested group depth exceeded limit".to_owned(),
                });
                continue;
            }
            let memberships = match self.graph_memberships(&group_desc, deadline).await {
                Ok(list) => list,
                Err(SourceError::NotFound) if depth > 0 => {
                    let origin = groups_by_desc
                        .get(&group_desc)
                        .and_then(|g| g.origin.clone());
                    unexpanded_groups.push(UnexpandedGroup {
                        descriptor: group_desc,
                        display_name: group_name,
                        origin,
                        reason: "nested group descriptor was not found in Azure DevOps Graph"
                            .to_owned(),
                    });
                    continue;
                }
                Err(err) => return Err(err),
            };

            // If this is a nested external (Entra `aad`) group and Graph returned 0 members,
            // Azure DevOps Graph cannot expand Entra groups — record it as unexpanded.
            if depth > 0
                && memberships.is_empty()
                && let Some(nested) = groups_by_desc.get(&group_desc)
                && nested
                    .origin
                    .as_deref()
                    .is_some_and(|origin| origin.eq_ignore_ascii_case("aad"))
            {
                unexpanded_groups.push(UnexpandedGroup {
                    descriptor: group_desc,
                    display_name: group_name,
                    origin: nested.origin.clone(),
                    reason: "Microsoft Entra group cannot be expanded via Azure DevOps Graph"
                        .to_owned(),
                });
                continue;
            }

            for edge in memberships {
                let member_desc = edge.member_descriptor;
                if let Some(nested_group) = groups_by_desc.get(&member_desc) {
                    let nested_name = nested_group
                        .principal_name
                        .clone()
                        .or_else(|| nested_group.display_name.clone())
                        .unwrap_or_else(|| member_desc.clone());
                    // External Entra groups (`origin == "aad"`, descriptor prefix `aadgp.`)
                    // cannot be reliably expanded by Azure DevOps Graph alone.
                    if nested_group
                        .origin
                        .as_deref()
                        .is_some_and(|origin| origin.eq_ignore_ascii_case("aad"))
                        || member_desc.starts_with("aadgp.")
                    {
                        unexpanded_groups.push(UnexpandedGroup {
                            descriptor: member_desc,
                            display_name: nested_name,
                            origin: nested_group.origin.clone(),
                            reason:
                                "nested Microsoft Entra group is not expanded by Azure DevOps Graph"
                                    .to_owned(),
                        });
                        continue;
                    }
                    queue.push((
                        member_desc,
                        nested_name.clone(),
                        Some(nested_name),
                        depth.saturating_add(1),
                    ));
                    continue;
                }

                if member_desc.starts_with("aadgp.") || member_desc.starts_with("vssgp.") {
                    // Group descriptor not found in `groups` listing: cannot assume empty.
                    unexpanded_groups.push(UnexpandedGroup {
                        descriptor: member_desc.clone(),
                        display_name: member_desc,
                        origin: None,
                        reason: "nested group descriptor not present in Graph groups list"
                            .to_owned(),
                    });
                    continue;
                }

                if !seen_subjects.insert(member_desc.clone()) {
                    continue;
                }
                if member_desc.starts_with(GRAPH_SERVICE_PRINCIPAL_PREFIX) {
                    match self.graph_service_principal(&member_desc, deadline).await {
                        Ok(sp) => {
                            members.push(ExpandedAdminMember {
                                descriptor: sp.descriptor,
                                application_id: sp.application_id,
                                principal_name: sp.principal_name,
                                mail_address: sp.mail_address,
                                display_name: sp.display_name,
                                origin: sp.origin,
                                origin_id: sp.origin_id,
                                subject_kind: sp
                                    .subject_kind
                                    .or_else(|| Some("servicePrincipal".to_owned())),
                                via_group: via_group.clone(),
                            });
                        }
                        Err(SourceError::NotFound) => {
                            unresolved_members.push(member_desc);
                        }
                        Err(err) => return Err(err),
                    }
                } else {
                    match self.graph_user(&member_desc, deadline).await {
                        Ok(user) => {
                            members.push(ExpandedAdminMember {
                                descriptor: user.descriptor,
                                application_id: None,
                                principal_name: user.principal_name,
                                mail_address: user.mail_address,
                                display_name: user.display_name,
                                origin: user.origin,
                                origin_id: user.origin_id,
                                subject_kind: user.subject_kind,
                                via_group: via_group.clone(),
                            });
                        }
                        Err(SourceError::NotFound) => {
                            unresolved_members.push(member_desc);
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        }

        // The group always holds an administrator: an empty one was left out, not approved.
        if members.is_empty() && unexpanded_groups.is_empty() && unresolved_members.is_empty() {
            return Err(SourceError::InvalidResponse {
                detail: "Project Collection Administrators listed no member at all".to_owned(),
            });
        }

        members.sort_by(|a, b| a.descriptor.cmp(&b.descriptor));
        unexpanded_groups.sort_by(|a, b| a.descriptor.cmp(&b.descriptor));
        unresolved_members.sort();

        Ok(CollectionAdminExpansion {
            pca_group_descriptor: Some(pca.descriptor.clone()),
            pca_group_name: pca
                .principal_name
                .clone()
                .or_else(|| pca.display_name.clone()),
            pca_ambiguous: false,
            members,
            unexpanded_groups,
            unresolved_members,
        })
    }

    // -------------------------------------------------------------------------
    // User Entitlements (vsaex.dev.azure.com)
    // -------------------------------------------------------------------------

    /// Lists all user entitlements via `continuationToken`, verifying collected count against
    /// `totalCount` using checked arithmetic.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/memberentitlementmanagement/user-entitlements/search-user-entitlements?view=azure-devops-rest-7.1
    pub async fn user_entitlements(
        &self,
        deadline: Instant,
    ) -> Result<UserEntitlementsListing, SourceError> {
        let mut users = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut continuation: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();
        let mut reported_total: Option<usize> = None;

        for page in 0..MAX_PAGES {
            let mut query = vec![("api-version", API_VERSION_7_1.to_owned())];
            if let Some(ref token) = continuation {
                query.push(("continuationToken", token.clone()));
            }
            let url = self.build_url(&self.hosts.vsaex, &["_apis", "userentitlements"], &query);
            let (raw, header_token): (RawUserEntitlementsResponse, Option<String>) = self
                .get_json(
                    url,
                    SCOPE_MEMBER_ENTITLEMENT,
                    NotFoundMode::Standard,
                    deadline,
                )
                .await?;
            if let Some(total) = raw.total_count {
                let parsed_total =
                    usize::try_from(total).map_err(|_| SourceError::InvalidResponse {
                        detail: "negative or out-of-range totalCount in user entitlements"
                            .to_owned(),
                    })?;
                reported_total =
                    Some(reported_total.map_or(parsed_total, |prev| prev.max(parsed_total)));
            }
            for item in raw.items {
                let id = item.id.trim().to_owned();
                if id.is_empty() {
                    return Err(SourceError::InvalidResponse {
                        detail: "Azure DevOps user entitlement response contained a blank id"
                            .to_owned(),
                    });
                }
                if seen_ids.insert(id.clone()) {
                    let mut model = item.into_model();
                    model.id = id;
                    users.push(model);
                }
            }
            let next_token = raw
                .continuation_token
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .or(header_token);
            match next_token {
                Some(token) => {
                    if !seen_tokens.insert(token.clone()) {
                        return Err(SourceError::PaginationGap {
                            detail: "user entitlements repeated a continuation token".to_owned(),
                        });
                    }
                    continuation = Some(token);
                    if page + 1 == MAX_PAGES {
                        return Err(SourceError::PaginationGap {
                            detail: "user entitlements reached maximum page limit".to_owned(),
                        });
                    }
                }
                None => {
                    if let Some(total) = reported_total
                        && users.len() < total
                    {
                        return Err(SourceError::PaginationGap {
                            detail: format!(
                                "user entitlements returned {} of {} reported users",
                                users.len(),
                                total
                            ),
                        });
                    }
                    // An organization always has a user: an empty list means that Azure DevOps
                    // left them out, not that nobody has access.
                    if users.is_empty() {
                        return Err(SourceError::InvalidResponse {
                            detail: "user entitlements listed no user at all".to_owned(),
                        });
                    }
                    users.sort_by(|a, b| a.id.cmp(&b.id));
                    return Ok(UserEntitlementsListing {
                        total_count: reported_total,
                        users,
                    });
                }
            }
        }
        Err(SourceError::PaginationGap {
            detail: "user entitlements reached maximum page limit".to_owned(),
        })
    }

    // -------------------------------------------------------------------------
    // GitHub Advanced Security for Azure DevOps (advsec.dev.azure.com)
    // -------------------------------------------------------------------------

    /// Reads AdvSec enablement for all repositories in `project` (`Project Enablement - Get`).
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/advancedsecurity/project-enablement/get?view=azure-devops-rest-7.2
    pub async fn project_advsec_enablement(
        &self,
        project: &str,
        deadline: Instant,
    ) -> Result<Vec<AdvSecEnablement>, SourceError> {
        let query = vec![
            ("includeAllProperties", "true".to_owned()),
            ("api-version", API_VERSION_7_2_PREVIEW_3.to_owned()),
        ];
        let url = self.build_url(
            &self.hosts.advsec,
            &[project, "_apis", "management", "enablement"],
            &query,
        );
        let (raw, _): (RawProjectEnablement, Option<String>) = self
            .get_json(url, SCOPE_ADVSEC, NotFoundMode::AdvSec, deadline)
            .await?;
        Ok(raw
            .repos_enablement_status
            .into_iter()
            .map(RawRepoEnablement::into_model)
            .collect())
    }

    /// Fallback: reads AdvSec enablement for one repository (`Repo Enablement - Get`).
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/advancedsecurity/repo-enablement/get?view=azure-devops-rest-7.2
    pub async fn repo_advsec_enablement(
        &self,
        project: &str,
        repository_id: &str,
        deadline: Instant,
    ) -> Result<AdvSecEnablement, SourceError> {
        let query = vec![
            ("includeAllProperties", "true".to_owned()),
            ("api-version", API_VERSION_7_2_PREVIEW_3.to_owned()),
        ];
        let url = self.build_url(
            &self.hosts.advsec,
            &[
                project,
                "_apis",
                "management",
                "repositories",
                repository_id,
                "enablement",
            ],
            &query,
        );
        let (raw, _): (RawRepoEnablement, Option<String>) = self
            .get_json(url, SCOPE_ADVSEC, NotFoundMode::AdvSec, deadline)
            .await?;
        Ok(raw.into_model())
    }

    /// Lists active Advanced Security alerts for one repository and `alert_type`.
    /// - `dependency` and `code`: requests `criteria.onlyDefaultBranch=true`.
    /// - `secret`: requests `criteria.confidenceLevels=high` AND `criteria.confidenceLevels=other`
    ///   (NO `onlyDefaultBranch=true`), and NEVER deserializes or keeps secret content.
    ///
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/advancedsecurity/alerts/list?view=azure-devops-rest-7.2
    pub async fn advsec_alerts(
        &self,
        project: &str,
        repository_id: &str,
        alert_type: AdvSecAlertType,
        deadline: Instant,
    ) -> Result<Vec<AdvSecAlert>, SourceError> {
        let mut alerts = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut continuation: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();

        for page in 0..MAX_PAGES {
            let mut query = vec![
                ("criteria.alertType", alert_type.as_str().to_owned()),
                ("criteria.states", "active".to_owned()),
                ("top", DEFAULT_TOP_PAGE_SIZE.to_string()),
                ("api-version", API_VERSION_7_2_PREVIEW_1.to_owned()),
            ];
            match alert_type {
                AdvSecAlertType::Dependency | AdvSecAlertType::Code => {
                    query.push(("criteria.onlyDefaultBranch", "true".to_owned()));
                }
                AdvSecAlertType::Secret => {
                    query.push(("criteria.confidenceLevels", "high".to_owned()));
                    query.push(("criteria.confidenceLevels", "other".to_owned()));
                }
            }
            if let Some(ref token) = continuation {
                query.push(("continuationToken", token.clone()));
            }
            let url = self.build_url(
                &self.hosts.advsec,
                &[
                    project,
                    "_apis",
                    "alert",
                    "repositories",
                    repository_id,
                    "alerts",
                ],
                &query,
            );
            let (envelope, next_token): (ValueList<RawAdvSecAlert>, Option<String>) = self
                .get_json(
                    url,
                    SCOPE_ADVSEC_ALERTS_READ,
                    NotFoundMode::AdvSec,
                    deadline,
                )
                .await?;
            for raw in envelope.value {
                if seen_ids.insert(raw.alert_id) {
                    alerts.push(raw.into_model(alert_type));
                }
            }
            match next_token {
                Some(token) => {
                    if !seen_tokens.insert(token.clone()) {
                        return Err(SourceError::PaginationGap {
                            detail: "AdvSec alerts repeated a continuation token".to_owned(),
                        });
                    }
                    continuation = Some(token);
                    if page + 1 == MAX_PAGES {
                        return Err(SourceError::PaginationGap {
                            detail: "AdvSec alerts reached maximum page limit".to_owned(),
                        });
                    }
                }
                None => {
                    alerts.sort_by_key(|a| a.alert_id);
                    return Ok(alerts);
                }
            }
        }
        Err(SourceError::PaginationGap {
            detail: "AdvSec alerts reached maximum page limit".to_owned(),
        })
    }
}

#[derive(Clone, Copy)]
enum NotFoundMode {
    Standard,
    AdvSec,
    Auditing,
}

async fn read_body_capped(
    response: Response,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Vec<u8>, SourceError> {
    match open_compliance_core::connector_response_limit::read_response_body(
        response,
        Some(deadline),
        Some(max_bytes),
    )
    .await
    {
        Ok(body) => Ok(body),
        Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
            Err(SourceError::ResponseTooLarge)
        }
        Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut) => {
            Err(SourceError::Unavailable {
                detail: "Azure DevOps response timed out".to_owned(),
            })
        }
        Err(open_compliance_core::connector_response_limit::BodyReadError::Transport) => {
            Err(SourceError::Unavailable {
                detail: "Azure DevOps response read failed".to_owned(),
            })
        }
    }
}

async fn read_body_prefix(response: Response, max_bytes: usize, deadline: Instant) -> Vec<u8> {
    open_compliance_core::connector_response_limit::read_response_prefix(
        response,
        Some(deadline),
        max_bytes,
    )
    .await
    .unwrap_or_default()
}

/// Computes the backoff sleep duration for HTTP 429 retry `attempt`, enforcing both the
/// `budget.min_backoff` floor (so `Retry-After: 0` or a past date never tight-loops) and
/// `budget.max_retry_after` ceiling.
pub(crate) fn effective_retry_delay(
    parsed: Option<Duration>,
    attempt: u8,
    budget: RetryBudget,
) -> Option<Duration> {
    if attempt >= budget.max_retries {
        return None;
    }
    if let Some(named) = parsed {
        if named > budget.max_retry_after {
            return None;
        }
        return Some(named.max(budget.min_backoff));
    }
    let factor = 1u32.checked_shl(u32::from(attempt))?;
    let wait = budget.min_backoff.saturating_mul(factor);
    if wait > budget.max_retry_after {
        None
    } else {
        Some(wait)
    }
}

fn sanitize_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "request timed out"
    } else if err.is_connect() {
        "connection failed"
    } else if err.is_redirect() {
        "unexpected redirect"
    } else {
        "transport error"
    }
}

// =============================================================================
// Normalized domain models (no secret fields)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub id: String,
    pub name: String,
    pub visibility: Option<String>,
    pub state: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Repository {
    pub id: String,
    pub name: String,
    pub project_id: String,
    pub project_name: String,
    pub default_branch: Option<String>,
    pub is_disabled: Option<bool>,
    pub is_fork: Option<bool>,
    pub is_in_maintenance: Option<bool>,
    pub web_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityRef {
    pub id: String,
    pub unique_name: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewerVote {
    pub id: Option<String>,
    pub unique_name: Option<String>,
    pub display_name: Option<String>,
    pub vote: Option<i32>,
    pub is_required: Option<bool>,
    pub is_container: Option<bool>,
    pub has_declined: Option<bool>,
    pub voted_for: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompletionOptions {
    pub bypass_policy: Option<bool>,
    pub bypass_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullRequest {
    pub pull_request_id: i64,
    pub title: Option<String>,
    pub status: Option<String>,
    pub created_by: Option<IdentityRef>,
    pub closed_by: Option<IdentityRef>,
    pub closed_date: Option<DateTime<Utc>>,
    pub target_ref_name: Option<String>,
    pub last_merge_source_commit: Option<String>,
    pub last_merge_commit: Option<String>,
    pub reviewers: Option<Vec<ReviewerVote>>,
    pub completion_options: Option<CompletionOptions>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyConfiguration {
    pub id: i64,
    pub is_enabled: Option<bool>,
    pub is_blocking: Option<bool>,
    pub is_deleted: Option<bool>,
    pub policy_type_id: Option<String>,
    pub minimum_approver_count: Option<i64>,
    pub creator_vote_counts: Option<bool>,
    pub reset_on_source_push: Option<bool>,
    pub allow_downvotes: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogSample {
    pub entry_count: usize,
    pub has_more: bool,
    pub first_timestamp: Option<DateTime<Utc>>,
    pub latest_timestamp: Option<DateTime<Utc>>,
}

/// Safe metadata for one Azure DevOps Audit Stream from `GET /_apis/audit/streams`.
/// NEVER stores `consumerInputs` (Splunk HEC tokens, Event Grid access keys, Azure Monitor
/// shared keys, or connection strings) or `displayName` (Microsoft's samples show it holding the
/// destination URL).
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/streams/query-all-streams?view=azure-devops-rest-7.1
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditStream {
    pub id: i64,
    pub consumer_type: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_time: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphGroup {
    pub descriptor: String,
    pub display_name: Option<String>,
    pub principal_name: Option<String>,
    pub origin: Option<String>,
    pub domain: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphMembership {
    pub member_descriptor: String,
    pub container_descriptor: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphUser {
    pub descriptor: String,
    pub principal_name: Option<String>,
    pub mail_address: Option<String>,
    pub display_name: Option<String>,
    pub origin: Option<String>,
    pub origin_id: Option<String>,
    pub subject_kind: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphServicePrincipal {
    pub descriptor: String,
    pub application_id: Option<String>,
    pub principal_name: Option<String>,
    pub mail_address: Option<String>,
    pub display_name: Option<String>,
    pub origin: Option<String>,
    pub origin_id: Option<String>,
    pub subject_kind: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpandedAdminMember {
    pub descriptor: String,
    #[serde(default)]
    pub application_id: Option<String>,
    pub principal_name: Option<String>,
    pub mail_address: Option<String>,
    pub display_name: Option<String>,
    pub origin: Option<String>,
    pub origin_id: Option<String>,
    #[serde(default)]
    pub subject_kind: Option<String>,
    pub via_group: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnexpandedGroup {
    pub descriptor: String,
    pub display_name: String,
    pub origin: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionAdminExpansion {
    pub pca_group_descriptor: Option<String>,
    pub pca_group_name: Option<String>,
    #[serde(default)]
    pub pca_ambiguous: bool,
    pub members: Vec<ExpandedAdminMember>,
    pub unexpanded_groups: Vec<UnexpandedGroup>,
    pub unresolved_members: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntitlement {
    pub id: String,
    pub descriptor: Option<String>,
    pub principal_name: Option<String>,
    pub mail_address: Option<String>,
    pub display_name: Option<String>,
    pub origin: Option<String>,
    pub subject_kind: Option<String>,
    pub access_level_status: Option<String>,
    pub license_display_name: Option<String>,
    pub last_accessed_date: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserEntitlementsListing {
    pub total_count: Option<usize>,
    pub users: Vec<UserEntitlement>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvSecEnablement {
    pub repository_id: Option<String>,
    pub project_id: Option<String>,
    pub code_security_enabled: Option<bool>,
    pub code_ql_enabled: Option<bool>,
    pub dependency_scanning_injection_enabled: Option<bool>,
    pub secret_protection_enabled: Option<bool>,
    pub block_pushes: Option<bool>,
    pub code_security_last_changed: Option<DateTime<Utc>>,
    pub secret_protection_last_changed: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvSecAlertType {
    Dependency,
    Code,
    Secret,
}

impl AdvSecAlertType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dependency => "dependency",
            Self::Code => "code",
            Self::Secret => "secret",
        }
    }
}

/// Safe metadata for one Advanced Security alert. NEVER stores secret values, truncated secrets,
/// validation fingerprints, or code snippets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvSecAlert {
    pub alert_id: i64,
    pub alert_type: String,
    pub severity: String,
    pub state: String,
    pub first_seen_date: Option<DateTime<Utc>>,
    pub last_seen_date: Option<DateTime<Utc>>,
    pub title: Option<String>,
    pub validity_status: Option<String>,
}

// =============================================================================
// Private raw Azure DevOps JSON deserializers
// =============================================================================

/// Deserializes vendor-nullable JSON array fields (`null` or absent -> empty `Vec`).
/// Never used on required list envelopes (`ValueList<T>.value`), which stay required so malformed
/// or stripped responses fail closed with `SourceError::InvalidResponse`.
fn null_as_empty_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Required list envelope returned by Azure DevOps REST endpoints (`{ "count": ..., "value": [...] }`).
/// `value` is intentionally required so `{}` or `{"value": null}` is rejected as `InvalidResponse`.
#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct ValueList<T> {
    value: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProject {
    id: String,
    name: String,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRepositoryProject {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRepository {
    id: String,
    name: String,
    #[serde(default)]
    project: Option<RawRepositoryProject>,
    #[serde(default)]
    default_branch: Option<String>,
    #[serde(default)]
    is_disabled: Option<bool>,
    #[serde(default)]
    is_fork: Option<bool>,
    #[serde(default)]
    is_in_maintenance: Option<bool>,
    #[serde(default)]
    web_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIdentityRef {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    unique_name: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawVotedFor {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawReviewerVote {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    unique_name: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    vote: Option<i32>,
    #[serde(default)]
    is_required: Option<bool>,
    #[serde(default)]
    is_container: Option<bool>,
    #[serde(default)]
    has_declined: Option<bool>,
    /// `IdentityRefWithVote.votedFor` may be omitted or `null` when a reviewer did not vote for a
    /// group.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/git/pull-requests/get-pull-requests?view=azure-devops-rest-7.1
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    voted_for: Vec<RawVotedFor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCommitRef {
    #[serde(default)]
    commit_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCompletionOptions {
    #[serde(default)]
    bypass_policy: Option<bool>,
    #[serde(default)]
    bypass_reason: Option<String>,
}

/// One entry of `GET /_apis/git/repositories/{id}/refs`.
#[derive(Deserialize)]
struct RawRef {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPullRequest {
    pull_request_id: i64,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    created_by: Option<RawIdentityRef>,
    #[serde(default)]
    closed_by: Option<RawIdentityRef>,
    #[serde(default)]
    closed_date: Option<DateTime<Utc>>,
    #[serde(default)]
    target_ref_name: Option<String>,
    #[serde(default)]
    last_merge_source_commit: Option<RawCommitRef>,
    #[serde(default)]
    last_merge_commit: Option<RawCommitRef>,
    #[serde(default)]
    reviewers: Option<Vec<RawReviewerVote>>,
    #[serde(default)]
    completion_options: Option<RawCompletionOptions>,
}

impl RawPullRequest {
    fn into_model(self) -> PullRequest {
        let to_id_ref = |raw: RawIdentityRef| {
            raw.id
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .map(|id| IdentityRef {
                    id,
                    unique_name: raw.unique_name,
                    display_name: raw.display_name,
                })
        };
        PullRequest {
            pull_request_id: self.pull_request_id,
            title: self.title,
            status: self.status,
            created_by: self.created_by.and_then(to_id_ref),
            closed_by: self.closed_by.and_then(to_id_ref),
            closed_date: self.closed_date,
            target_ref_name: self.target_ref_name,
            last_merge_source_commit: self.last_merge_source_commit.and_then(|c| c.commit_id),
            last_merge_commit: self.last_merge_commit.and_then(|c| c.commit_id),
            reviewers: self.reviewers.map(|list| {
                list.into_iter()
                    .map(|rev| ReviewerVote {
                        id: rev
                            .id
                            .map(|id| id.trim().to_owned())
                            .filter(|id| !id.is_empty()),
                        unique_name: rev.unique_name,
                        display_name: rev.display_name,
                        vote: rev.vote,
                        is_required: rev.is_required,
                        is_container: rev.is_container,
                        has_declined: rev.has_declined,
                        voted_for: rev
                            .voted_for
                            .into_iter()
                            .filter_map(|vf| vf.id.or(vf.display_name))
                            .collect(),
                    })
                    .collect()
            }),
            completion_options: self.completion_options.map(|opts| CompletionOptions {
                bypass_policy: opts.bypass_policy,
                bypass_reason: opts.bypass_reason,
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLabel {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    active: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPolicyTypeRef {
    #[serde(default)]
    id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPolicySettings {
    #[serde(default)]
    minimum_approver_count: Option<i64>,
    #[serde(default)]
    creator_vote_counts: Option<bool>,
    #[serde(default)]
    reset_on_source_push: Option<bool>,
    #[serde(default)]
    allow_downvotes: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPolicyConfiguration {
    id: i64,
    #[serde(default)]
    is_enabled: Option<bool>,
    #[serde(default)]
    is_blocking: Option<bool>,
    #[serde(default)]
    is_deleted: Option<bool>,
    #[serde(default, rename = "type")]
    policy_type: Option<RawPolicyTypeRef>,
    #[serde(default)]
    settings: Option<RawPolicySettings>,
}

impl RawPolicyConfiguration {
    fn into_model(self) -> PolicyConfiguration {
        let settings = self.settings;
        PolicyConfiguration {
            id: self.id,
            is_enabled: self.is_enabled,
            is_blocking: self.is_blocking,
            is_deleted: self.is_deleted,
            policy_type_id: self.policy_type.and_then(|pt| pt.id),
            minimum_approver_count: settings.as_ref().and_then(|s| s.minimum_approver_count),
            creator_vote_counts: settings.as_ref().and_then(|s| s.creator_vote_counts),
            reset_on_source_push: settings.as_ref().and_then(|s| s.reset_on_source_push),
            allow_downvotes: settings.as_ref().and_then(|s| s.allow_downvotes),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAuditEntry {
    #[serde(default)]
    timestamp: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAuditLogResponse {
    /// `AuditLogQueryResult.decoratedAuditLogEntries` may be `null` when no entries match.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/audit-log/query?view=azure-devops-rest-7.1
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    decorated_audit_log_entries: Vec<RawAuditEntry>,
    #[serde(default)]
    has_more: Option<bool>,
}

/// Accepts both Azure DevOps's direct `AuditLogQueryResult` JSON object and the `"value"`-wrapped
/// shape documented on Microsoft Learn while rejecting empty/unrelated objects `{}`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAuditLogEnvelope {
    #[serde(default)]
    value: Option<RawAuditLogResponse>,
    #[serde(default)]
    decorated_audit_log_entries: Option<Option<Vec<RawAuditEntry>>>,
    #[serde(default)]
    has_more: Option<bool>,
}

impl RawAuditLogEnvelope {
    fn into_payload(self) -> Result<RawAuditLogResponse, SourceError> {
        if let Some(wrapped) = self.value {
            return Ok(wrapped);
        }
        if self.decorated_audit_log_entries.is_none() && self.has_more.is_none() {
            return Err(SourceError::InvalidResponse {
                detail: "Azure DevOps audit log response omitted decoratedAuditLogEntries"
                    .to_owned(),
            });
        }
        Ok(RawAuditLogResponse {
            decorated_audit_log_entries: self
                .decorated_audit_log_entries
                .flatten()
                .unwrap_or_default(),
            has_more: self.has_more,
        })
    }
}

/// Wire shape of `GET /_apis/audit/streams` accepting either `{ "count": ..., "value": [...] }`
/// (standard Azure DevOps collection wrapper) or a bare JSON array `[...]` while rejecting `{}`
/// and `{"value": null}`.
#[derive(Deserialize)]
#[serde(untagged)]
enum RawAuditStreamsResponse {
    Envelope(ValueList<RawAuditStream>),
    Array(Vec<RawAuditStream>),
}

impl RawAuditStreamsResponse {
    fn into_vec(self) -> Vec<RawAuditStream> {
        match self {
            Self::Envelope(list) => list.value,
            Self::Array(items) => items,
        }
    }
}

/// `AuditStreamStatus` arrives as a documented string name (`"enabled"`, `"disabledBySystem"`,
/// etc.) or as its .NET integer ordinal (`0..=5`, as shown in Microsoft Learn's sample response).
/// https://learn.microsoft.com/en-us/rest/api/azure/devops/audit/streams/query-all-streams?view=azure-devops-rest-7.1
#[derive(Deserialize)]
#[serde(untagged)]
enum RawAuditStreamStatus {
    String(String),
    Ordinal(i64),
}

impl RawAuditStreamStatus {
    fn into_canonical(self) -> Result<String, SourceError> {
        match self {
            Self::Ordinal(code) => match code {
                0 => Ok(AUDIT_STREAM_STATUS_UNKNOWN.to_owned()),
                1 => Ok(AUDIT_STREAM_STATUS_ENABLED.to_owned()),
                2 => Ok(AUDIT_STREAM_STATUS_DISABLED_BY_USER.to_owned()),
                3 => Ok(AUDIT_STREAM_STATUS_DISABLED_BY_SYSTEM.to_owned()),
                4 => Ok(AUDIT_STREAM_STATUS_DELETED.to_owned()),
                5 => Ok(AUDIT_STREAM_STATUS_BACKFILLING.to_owned()),
                _ => Err(SourceError::InvalidResponse {
                    detail: "Azure DevOps audit stream status ordinal out of range".to_owned(),
                }),
            },
            Self::String(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                    return Err(SourceError::InvalidResponse {
                        detail: "Azure DevOps audit stream status was blank or invalid".to_owned(),
                    });
                }
                let canonical = match trimmed.to_ascii_lowercase().as_str() {
                    "unknown" => AUDIT_STREAM_STATUS_UNKNOWN.to_owned(),
                    "enabled" => AUDIT_STREAM_STATUS_ENABLED.to_owned(),
                    "disabledbyuser" => AUDIT_STREAM_STATUS_DISABLED_BY_USER.to_owned(),
                    "disabledbysystem" => AUDIT_STREAM_STATUS_DISABLED_BY_SYSTEM.to_owned(),
                    "deleted" => AUDIT_STREAM_STATUS_DELETED.to_owned(),
                    "backfilling" => AUDIT_STREAM_STATUS_BACKFILLING.to_owned(),
                    _ => trimmed.to_owned(),
                };
                Ok(canonical)
            }
        }
    }
}

/// Parses an Azure DevOps timestamp in either ISO-8601 / RFC 3339 form or ASP.NET JSON
/// `/Date(<millis>[±HHMM])/` form (as shown in Microsoft Learn's `Query All Streams` sample).
fn parse_ado_timestamp(raw: &str) -> Result<DateTime<Utc>, SourceError> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Some(inner) = trimmed
        .strip_prefix("/Date(")
        .and_then(|s| s.strip_suffix(")/"))
    {
        let millis_str = match inner
            .char_indices()
            .skip(1)
            .find(|&(_, ch)| ch == '+' || ch == '-')
        {
            Some((idx, _)) => &inner[..idx],
            None => inner,
        };
        let millis: i64 = millis_str
            .parse()
            .map_err(|_| SourceError::InvalidResponse {
                detail: "Azure DevOps audit stream updatedTime was not a valid timestamp"
                    .to_owned(),
            })?;
        return DateTime::from_timestamp_millis(millis).ok_or_else(|| {
            SourceError::InvalidResponse {
                detail: "Azure DevOps audit stream updatedTime was out of range".to_owned(),
            }
        });
    }
    Err(SourceError::InvalidResponse {
        detail: "Azure DevOps audit stream updatedTime was not a valid timestamp".to_owned(),
    })
}

fn clean_optional_field(
    value: Option<String>,
    field_name: &str,
) -> Result<Option<String>, SourceError> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(SourceError::InvalidResponse {
            detail: format!(
                "Azure DevOps audit stream {field_name} contained invalid control characters"
            ),
        });
    }
    Ok(Some(trimmed.to_owned()))
}

/// Normalizes the descriptive free-text `statusReason` by collapsing line breaks/tabs into spaces
/// and stripping other control characters so multi-line Azure DevOps delivery failure reasons
/// never trigger a false `InvalidResponse`.
fn sanitize_optional_text(value: Option<String>) -> Option<String> {
    let raw = value?;
    let mut cleaned = String::with_capacity(raw.len());
    let mut last_was_space = false;
    for ch in raw.chars() {
        if matches!(ch, '\r' | '\n' | '\t') {
            if !last_was_space {
                cleaned.push(' ');
                last_was_space = true;
            }
        } else if !ch.is_control() {
            let is_space = ch == ' ';
            if !(is_space && last_was_space) {
                cleaned.push(ch);
            }
            last_was_space = is_space;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Wire shape of one `AuditStream` from `GET /_apis/audit/streams`.
/// `consumerInputs` (which carries Splunk HEC tokens, Event Grid access keys, and Azure Monitor
/// shared keys) and `displayName` (which can be the destination URL) are intentionally omitted so
/// serde drops them at the wire boundary.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAuditStream {
    id: i64,
    #[serde(default)]
    consumer_type: Option<String>,
    status: RawAuditStreamStatus,
    #[serde(default)]
    status_reason: Option<String>,
    #[serde(default)]
    updated_time: Option<String>,
}

impl RawAuditStream {
    fn into_model(self) -> Result<AuditStream, SourceError> {
        let Some(consumer_type) = clean_optional_field(self.consumer_type, "consumerType")? else {
            return Err(SourceError::InvalidResponse {
                detail: "Azure DevOps audit stream response omitted consumerType".to_owned(),
            });
        };
        let status = self.status.into_canonical()?;
        let status_reason = sanitize_optional_text(self.status_reason);
        let updated_time = match clean_optional_field(self.updated_time, "updatedTime")? {
            Some(raw) => Some(parse_ado_timestamp(&raw)?),
            None => None,
        };
        Ok(AuditStream {
            id: self.id,
            consumer_type,
            status,
            status_reason,
            updated_time,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSecurityAction {
    name: String,
    bit: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSecurityNamespace {
    /// `SecurityNamespaceDescription.actions` is nullable in the REST contract.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/security/security-namespaces/query?view=azure-devops-rest-7.1
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    actions: Vec<RawSecurityAction>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGraphGroup {
    descriptor: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    principal_name: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    domain: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGraphMembership {
    member_descriptor: String,
    container_descriptor: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGraphUser {
    descriptor: String,
    #[serde(default)]
    principal_name: Option<String>,
    #[serde(default)]
    mail_address: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    origin_id: Option<String>,
    #[serde(default)]
    subject_kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGraphServicePrincipal {
    descriptor: String,
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default)]
    principal_name: Option<String>,
    #[serde(default)]
    mail_address: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    origin_id: Option<String>,
    #[serde(default)]
    subject_kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAccessLevel {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    license_display_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEntitlementMember {
    #[serde(default)]
    descriptor: Option<String>,
    #[serde(default)]
    principal_name: Option<String>,
    #[serde(default)]
    mail_address: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    subject_kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawUserEntitlement {
    id: String,
    #[serde(default)]
    member: Option<RawEntitlementMember>,
    #[serde(default)]
    user: Option<RawEntitlementMember>,
    #[serde(default)]
    access_level: Option<RawAccessLevel>,
    #[serde(default)]
    last_accessed_date: Option<DateTime<Utc>>,
}

impl RawUserEntitlement {
    fn into_model(self) -> UserEntitlement {
        let subject = self.member.or(self.user);
        UserEntitlement {
            id: self.id,
            descriptor: subject.as_ref().and_then(|m| m.descriptor.clone()),
            principal_name: subject.as_ref().and_then(|m| m.principal_name.clone()),
            mail_address: subject.as_ref().and_then(|m| m.mail_address.clone()),
            display_name: subject.as_ref().and_then(|m| m.display_name.clone()),
            origin: subject.as_ref().and_then(|m| m.origin.clone()),
            subject_kind: subject.as_ref().and_then(|m| m.subject_kind.clone()),
            access_level_status: self.access_level.as_ref().and_then(|a| a.status.clone()),
            license_display_name: self.access_level.and_then(|a| a.license_display_name),
            last_accessed_date: self.last_accessed_date,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawUserEntitlementsResponse {
    /// `PagedGraphMemberList.items` may be `null` on empty pages (with `totalCount: 0`).
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/memberentitlementmanagement/user-entitlements/search-user-entitlements?view=azure-devops-rest-7.1
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    items: Vec<RawUserEntitlement>,
    #[serde(default)]
    continuation_token: Option<String>,
    #[serde(default)]
    total_count: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCodeSecurityFeatures {
    #[serde(default)]
    code_security_enabled: Option<bool>,
    #[serde(default, rename = "codeQLEnabled")]
    code_ql_enabled: Option<bool>,
    #[serde(default)]
    dependency_scanning_injection_enabled: Option<bool>,
    #[serde(default)]
    code_security_enablement_last_changed_date: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSecretProtectionFeatures {
    #[serde(default)]
    secret_protection_enabled: Option<bool>,
    #[serde(default)]
    block_pushes: Option<bool>,
    #[serde(default)]
    secret_protection_enablement_last_changed_date: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRepoEnablement {
    #[serde(default)]
    repository_id: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    code_security_features: Option<RawCodeSecurityFeatures>,
    #[serde(default)]
    secret_protection_features: Option<RawSecretProtectionFeatures>,
}

impl RawRepoEnablement {
    fn into_model(self) -> AdvSecEnablement {
        AdvSecEnablement {
            repository_id: self.repository_id,
            project_id: self.project_id,
            code_security_enabled: self
                .code_security_features
                .as_ref()
                .and_then(|f| f.code_security_enabled),
            code_ql_enabled: self
                .code_security_features
                .as_ref()
                .and_then(|f| f.code_ql_enabled),
            dependency_scanning_injection_enabled: self
                .code_security_features
                .as_ref()
                .and_then(|f| f.dependency_scanning_injection_enabled),
            secret_protection_enabled: self
                .secret_protection_features
                .as_ref()
                .and_then(|f| f.secret_protection_enabled),
            block_pushes: self
                .secret_protection_features
                .as_ref()
                .and_then(|f| f.block_pushes),
            code_security_last_changed: self
                .code_security_features
                .and_then(|f| f.code_security_enablement_last_changed_date),
            secret_protection_last_changed: self
                .secret_protection_features
                .and_then(|f| f.secret_protection_enablement_last_changed_date),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProjectEnablement {
    /// `ProjectEnablement.reposEnablementStatus` may be `null` when a project has no enabled repos.
    /// https://learn.microsoft.com/en-us/rest/api/azure/devops/advancedsecurity/project-enablement/get?view=azure-devops-rest-7.2
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    repos_enablement_status: Vec<RawRepoEnablement>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawValidityDetails {
    #[serde(default)]
    validity_status: Option<String>,
}

/// Intentionally omits `truncatedSecret`, `secret`, `validationFingerprint`, and `physicalLocations`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAdvSecAlert {
    alert_id: i64,
    #[serde(default)]
    alert_type: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    first_seen_date: Option<DateTime<Utc>>,
    #[serde(default)]
    last_seen_date: Option<DateTime<Utc>>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    validity_details: Option<RawValidityDetails>,
}

#[cfg(test)]
impl AdvSecAlert {
    /// Dependency alerts as the client reads them from a response's `value` list.
    pub(super) fn from_json(value: serde_json::Value) -> Vec<Self> {
        serde_json::from_value::<Vec<RawAdvSecAlert>>(value)
            .expect("alerts parse")
            .into_iter()
            .map(|raw| raw.into_model(AdvSecAlertType::Dependency))
            .collect()
    }
}

impl RawAdvSecAlert {
    fn into_model(self, requested: AdvSecAlertType) -> AdvSecAlert {
        AdvSecAlert {
            alert_id: self.alert_id,
            alert_type: self
                .alert_type
                .unwrap_or_else(|| requested.as_str().to_owned())
                .to_ascii_lowercase(),
            severity: self
                .severity
                .unwrap_or_else(|| "undefined".to_owned())
                .to_ascii_lowercase(),
            state: self
                .state
                .unwrap_or_else(|| "active".to_owned())
                .to_ascii_lowercase(),
            first_seen_date: self.first_seen_date,
            last_seen_date: self.last_seen_date,
            title: self.title,
            validity_status: self.validity_details.and_then(|v| v.validity_status),
        }
    }
}
