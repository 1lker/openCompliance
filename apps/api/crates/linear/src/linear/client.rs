//! Read-only Linear GraphQL API client.
//!
//! Every request is a read-only GraphQL query sent via `POST https://api.linear.app/graphql`
//! (or a local synthetic HTTP origin in tests) with `Authorization: Bearer <token>`. Only OAuth
//! 2.0 `read`-scope bearer access tokens are accepted; Personal API Keys (`lin_api_...`) are
//! rejected at validation time because they use a different authorization header format
//! (`Authorization: <key>`) and their scopes cannot be checked from the key string. Tokens never
//! print, serialize, or enter logs, and credential buffers are wiped with volatile writes on drop.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt,
    time::Duration,
};

use chrono::{DateTime, Datelike, NaiveDateTime, SecondsFormat, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, Response, StatusCode, header, redirect::Policy};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::time::Instant;
use url::Url;

use super::{
    auth::{AuthSession, ClientSecret, OauthAccessToken, TokenFailure, request_oauth_token},
    rules::{
        Actor, AttachmentsFetch, HistoryFetch, LinkedPullRequest, SourceError, StateTransition,
    },
};
use crate::{evidence_store, limits, secret_file};

/// Official Linear GraphQL API origin.
pub const API_ORIGIN: &str = "https://api.linear.app";

/// Maximum OAuth bearer token length accepted, matching Jira, Bitbucket, Slack, and Google
/// Workspace connectors.
pub const MAX_TOKEN_LENGTH: usize = 8192;

/// Maximum response body bytes read from Linear, matching `evidence_store::MAX_OBJECT_BYTES`
/// (8 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Documented default & recommended GraphQL batch size (`first: 50`) to stay well under Linear's
/// 10,000-point single-query complexity ceiling.
/// Source: <https://linear.app/developers/rate-limiting> and
/// <https://raw.githubusercontent.com/linear/linear/master/packages/sdk/src/schema.graphql>.
pub const PAGE_SIZE: usize = 50;

/// Linear `sourceType` values representing pull/merge request integrations.
const PR_SOURCE_TYPES: [&str; 4] = ["github", "gitlab", "bitbucket", "azure_devops"];

/// Linear rate-limit bucket pairs: `(remaining_header, reset_header)`.
const RATE_LIMIT_BUCKETS: [(&str, &str); 2] = [
    (
        "x-ratelimit-requests-remaining",
        "x-ratelimit-requests-reset",
    ),
    (
        "x-ratelimit-complexity-remaining",
        "x-ratelimit-complexity-reset",
    ),
];

const QUERY_TEAMS: &str = r#"query TicketingTeams($after: String) {
  organization { id urlKey name }
  teams(first: 50, after: $after) {
    nodes { id key name }
    pageInfo { hasNextPage endCursor }
  }
}"#;

pub(crate) const QUERY_ISSUES: &str = r#"query TicketingIssues($teamIds: [ID!], $updatedAfter: DateTimeOrDuration!, $after: String) {
  issues(
    first: 50
    after: $after
    includeArchived: true
    filter: {
      team: { id: { in: $teamIds } }
      updatedAt: { gte: $updatedAfter }
    }
  ) {
    nodes {
      id
      identifier
      title
      url
      createdAt
      completedAt
      team { id key name }
      state { id name type }
      creator { id name }
      labels(first: 50, includeArchived: true) {
        nodes { name }
        pageInfo { hasNextPage endCursor }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}"#;

pub(crate) const QUERY_ISSUE_LABELS: &str = r#"query TicketingIssueLabels($id: String!, $after: String) {
  issue(id: $id) {
    id
    labels(first: 50, after: $after, includeArchived: true) {
      nodes { name }
      pageInfo { hasNextPage endCursor }
    }
  }
}"#;

pub(crate) const QUERY_ISSUE_DETAILS: &str = r#"query TicketingIssueDetails($id: String!, $historyAfter: String, $attachmentsAfter: String) {
  issue(id: $id) {
    id
    history(first: 50, after: $historyAfter, includeArchived: true) {
      nodes {
        id
        createdAt
        fromState { id name type }
        toState { id name type }
        actor { id name }
      }
      pageInfo { hasNextPage endCursor }
    }
    attachments(first: 50, after: $attachmentsAfter, includeArchived: true) {
      nodes { id url title sourceType }
      pageInfo { hasNextPage endCursor }
    }
  }
}"#;

pub(crate) const QUERY_ISSUE_HISTORY: &str = r#"query TicketingIssueHistory($id: String!, $after: String) {
  issue(id: $id) {
    id
    history(first: 50, after: $after, includeArchived: true) {
      nodes {
        id
        createdAt
        fromState { id name type }
        toState { id name type }
        actor { id name }
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}"#;

pub(crate) const QUERY_ISSUE_ATTACHMENTS: &str = r#"query TicketingIssueAttachments($id: String!, $after: String) {
  issue(id: $id) {
    id
    attachments(first: 50, after: $after, includeArchived: true) {
      nodes { id url title sourceType }
      pageInfo { hasNextPage endCursor }
    }
  }
}"#;

/// Validates and canonicalizes a Linear organization `urlKey` slug: trimmed, lowercased ASCII
/// `[a-z0-9-]`, length `1..=limits::ID_MAX` (64), no leading or trailing hyphen.
pub fn parse_organization(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > limits::ID_MAX {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with('-') || lower.ends_with('-') {
        return None;
    }
    let valid = lower
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    valid.then_some(lower)
}

/// Sanitizes a Linear attachment pull/merge request URL: accepts `https` only, rejects any URL
/// containing `userinfo`, requires either a recognized PR `sourceType` (`github`, `gitlab`,
/// `bitbucket`, `azure_devops`, case-insensitive) OR a pull/merge request URL path (`/pull/`,
/// `/merge_requests/`, `/pull-requests/`, or `/pullrequest/`), and strips query strings and
/// fragments.
pub fn sanitize_attachment_pr_url(raw: &str, source_type: Option<&str>) -> Option<String> {
    let mut url = Url::parse(raw.trim()).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return None;
    }
    let matches_source = source_type
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .is_some_and(|value| {
            let lower = value.to_ascii_lowercase();
            PR_SOURCE_TYPES.contains(&lower.as_str())
        });
    let path_lower = url.path().to_ascii_lowercase();
    let matches_path = path_lower.contains("/pull/")
        || path_lower.contains("/merge_requests/")
        || path_lower.contains("/pull-requests/")
        || path_lower.contains("/pullrequest/");
    if !matches_source && !matches_path {
        return None;
    }
    url.set_query(None);
    url.set_fragment(None);
    Some(url.to_string())
}

/// Parses a Linear RFC 3339 timestamp string into UTC.
pub fn parse_linear_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(trimmed)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Why a Linear token file value was rejected before making any network call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenParseError {
    /// Blank, oversized, or containing control/non-ASCII-graphic characters.
    Invalid,
    /// Starts with `lin_api_` (Personal API Keys use a different authorization header format and
    /// their scopes cannot be checked from the key string, so only OAuth 2.0 bearer tokens are
    /// accepted).
    PersonalApiKey,
}

/// A Linear OAuth 2.0 (`read` scope) bearer access token. Rejects `lin_api_` Personal API Keys at
/// parse time, never prints or serializes, and wipes its memory with volatile zeroing on drop.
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
    /// Parses a token from the server credential file, rejecting blank, oversized,
    /// non-ASCII-graphic tokens, and Linear Personal API Keys (`lin_api_...`).
    pub fn parse_checked(value: &str) -> Result<Self, TokenParseError> {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_TOKEN_LENGTH
            || !trimmed.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(TokenParseError::Invalid);
        }
        if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("lin_api_") {
            return Err(TokenParseError::PersonalApiKey);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Parses a valid read-only Linear OAuth bearer token, returning `None` if invalid or a
    /// `lin_api_` Personal API Key.
    pub fn parse(value: &str) -> Option<Self> {
        Self::parse_checked(value).ok()
    }

    /// Builds a sensitive `Authorization: Bearer <token>` header, wiping temporary buffers.
    pub fn authorization_header(&self) -> Result<header::HeaderValue, SourceError> {
        let mut raw = format!("Bearer {}", self.0);
        let result = header::HeaderValue::from_str(&raw).map_err(|_| SourceError::Authentication);
        secret_file::wipe_string(&mut raw);
        let mut value = result?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// One issue returned by paginated `issues(first: 50)` (metadata + complete labels only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedIssue {
    pub issue_id: String,
    pub identifier: String,
    pub team_key: String,
    pub labels: Vec<String>,
    pub title: String,
    pub current_state: String,
    pub created_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub requester: Option<Actor>,
}

/// Paginated issue listing result.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// All accessible teams returned by paginating `teams(first: 50)` for one verified Linear
/// organization, allowing change and access-request rules to resolve their own `team_keys`
/// independently from a single teams listing.
#[derive(Debug)]
pub struct AccessibleTeams {
    pub organization_url_key: String,
    pub by_key: BTreeMap<String, BTreeSet<String>>,
}

impl AccessibleTeams {
    /// Resolves every configured `team_key` (case-insensitively) to canonical Linear team IDs,
    /// returning sorted missing keys if any configured team is absent or private without access.
    pub fn resolve_keys(
        &self,
        configured_team_keys: &[String],
    ) -> Result<Vec<String>, Vec<String>> {
        let mut missing_keys = Vec::new();
        let mut resolved_ids: BTreeSet<String> = BTreeSet::new();
        for key in configured_team_keys {
            let norm = key.trim().to_ascii_lowercase();
            match self.by_key.get(&norm) {
                Some(team_ids) => {
                    resolved_ids.extend(team_ids.iter().cloned());
                }
                None => missing_keys.push(norm),
            }
        }
        missing_keys.sort();
        missing_keys.dedup();
        if !missing_keys.is_empty() {
            return Err(missing_keys);
        }
        Ok(resolved_ids.into_iter().collect())
    }
}

/// Outcome of verifying the Linear organization slug and resolving configured team keys.
#[derive(Debug)]
pub struct ResolvedTeams {
    pub organization_url_key: String,
    pub team_ids: Vec<String>,
}

/// Why verifying the organization or resolving configured teams failed.
#[derive(Debug, PartialEq, Eq)]
pub enum TeamsError {
    /// `organization.urlKey` returned by Linear did not match `OPEN_COMPLIANCE_LINEAR_ORGANIZATION`.
    OrganizationMismatch,
    /// One or more configured `team_keys` were absent from accessible teams (typo or private team).
    MissingTeams(Vec<String>),
    /// Transport, auth, scope, rate-limit, pagination, or GraphQL error.
    Source(SourceError),
}

/// Per-issue history and pull request attachment reads.
#[derive(Debug)]
pub struct IssueDetails {
    pub history: HistoryFetch,
    pub attachments: AttachmentsFetch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FetchError {
    Authentication,
    ScopeDenied,
    RateLimited,
    Unavailable,
    InvalidResponse,
}

fn map_token_failure(error: TokenFailure) -> FetchError {
    match error {
        TokenFailure::Refused => FetchError::Authentication,
        TokenFailure::ScopeDenied => FetchError::ScopeDenied,
        TokenFailure::RateLimited => FetchError::RateLimited,
        TokenFailure::Unavailable => FetchError::Unavailable,
    }
}

#[derive(Deserialize)]
struct GraphQlEnvelope {
    data: Option<Value>,
    #[serde(default)]
    errors: Option<Vec<GraphQlError>>,
}

#[derive(Deserialize)]
struct GraphQlError {
    #[serde(default)]
    extensions: Option<GraphQlErrorExtensions>,
}

#[derive(Deserialize)]
struct GraphQlErrorExtensions {
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageInfo {
    #[serde(default)]
    has_next_page: Option<bool>,
    #[serde(default)]
    end_cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TeamsData {
    #[serde(default)]
    organization: Option<RawOrganization>,
    #[serde(default)]
    teams: Option<RawTeamConnection>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOrganization {
    #[serde(default)]
    url_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTeamConnection {
    #[serde(default)]
    nodes: Option<Vec<RawTeam>>,
    #[serde(default)]
    page_info: Option<PageInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTeam {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssuesData {
    #[serde(default)]
    issues: Option<RawIssueConnection>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIssueConnection {
    #[serde(default)]
    nodes: Option<Vec<RawIssue>>,
    #[serde(default)]
    page_info: Option<PageInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIssue {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    completed_at: Option<String>,
    #[serde(default)]
    team: Option<RawTeam>,
    #[serde(default)]
    state: Option<RawWorkflowState>,
    #[serde(default)]
    creator: Option<RawUser>,
    #[serde(default)]
    labels: Option<RawLabelConnection>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawWorkflowState {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawUser {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

impl RawUser {
    fn into_actor(self) -> Option<Actor> {
        let id = self.id?.trim().to_owned();
        if id.is_empty() {
            return None;
        }
        let name = self
            .name
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        Some(Actor { id, name })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLabelConnection {
    #[serde(default)]
    nodes: Option<Vec<RawLabel>>,
    #[serde(default)]
    page_info: Option<PageInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawLabel {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueLabelsData {
    #[serde(default)]
    issue: Option<RawIssueLabelsNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIssueLabelsNode {
    #[serde(default)]
    labels: Option<RawLabelConnection>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueDetailsData {
    #[serde(default)]
    issue: Option<RawIssueDetailsNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIssueDetailsNode {
    #[serde(default)]
    history: Option<RawHistoryConnection>,
    #[serde(default)]
    attachments: Option<RawAttachmentConnection>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueHistoryData {
    #[serde(default)]
    issue: Option<RawIssueHistoryNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIssueHistoryNode {
    #[serde(default)]
    history: Option<RawHistoryConnection>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssueAttachmentsData {
    #[serde(default)]
    issue: Option<RawIssueAttachmentsNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIssueAttachmentsNode {
    #[serde(default)]
    attachments: Option<RawAttachmentConnection>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawHistoryConnection {
    #[serde(default)]
    nodes: Option<Vec<RawHistoryEntry>>,
    #[serde(default)]
    page_info: Option<PageInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawHistoryEntry {
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    from_state: Option<RawWorkflowState>,
    #[serde(default)]
    to_state: Option<RawWorkflowState>,
    #[serde(default)]
    actor: Option<RawUser>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAttachmentConnection {
    #[serde(default)]
    nodes: Option<Vec<RawAttachment>>,
    #[serde(default)]
    page_info: Option<PageInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAttachment {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    source_type: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GraphQlErrorClass {
    Authentication,
    ScopeDenied,
    RateLimited,
    Other,
}

fn classify_graphql_errors(errors: &[GraphQlError]) -> GraphQlErrorClass {
    let mut saw_forbidden = false;
    let mut saw_rate_limited = false;
    for error in errors {
        let code = error
            .extensions
            .as_ref()
            .and_then(|ext| ext.code.as_deref())
            .map(str::trim);
        match code {
            Some("AUTHENTICATION_ERROR") => return GraphQlErrorClass::Authentication,
            Some("FORBIDDEN") => saw_forbidden = true,
            Some("RATELIMITED") => saw_rate_limited = true,
            _ => {}
        }
    }
    if saw_forbidden {
        GraphQlErrorClass::ScopeDenied
    } else if saw_rate_limited {
        GraphQlErrorClass::RateLimited
    } else {
        GraphQlErrorClass::Other
    }
}

/// Advances a Relay-style `pageInfo { hasNextPage endCursor }` cursor with cycle detection.
/// Returns `Ok(Some(next_cursor))` to continue, `Ok(None)` when finished, or
/// `Err(SourceError::PaginationGap)` on missing `hasNextPage`, missing/empty `endCursor`, or
/// repeated cursor cycles.
fn next_cursor(
    page_info: Option<&PageInfo>,
    seen: &mut HashSet<String>,
) -> Result<Option<String>, SourceError> {
    let Some(info) = page_info else {
        return Err(SourceError::PaginationGap);
    };
    let Some(has_next) = info.has_next_page else {
        return Err(SourceError::PaginationGap);
    };
    if !has_next {
        return Ok(None);
    }
    let cursor = info
        .end_cursor
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(SourceError::PaginationGap)?;
    if !seen.insert(cursor.clone()) {
        return Err(SourceError::PaginationGap);
    }
    Ok(Some(cursor))
}

fn map_fetch_error(error: FetchError, first_page: bool) -> SourceError {
    match error {
        FetchError::Authentication => SourceError::Authentication,
        FetchError::ScopeDenied => SourceError::ScopeDenied,
        FetchError::RateLimited => SourceError::RateLimited,
        FetchError::InvalidResponse => {
            if first_page {
                SourceError::InvalidResponse
            } else {
                SourceError::PaginationGap
            }
        }
        FetchError::Unavailable => {
            if first_page {
                SourceError::Unavailable
            } else {
                SourceError::PaginationGap
            }
        }
    }
}

fn append_transitions(
    entries: Vec<RawHistoryEntry>,
    out: &mut Vec<StateTransition>,
) -> Result<(), SourceError> {
    for entry in entries {
        let from_state = entry
            .from_state
            .and_then(|state| state.name)
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty());
        let to_state = entry
            .to_state
            .and_then(|state| state.name)
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty());
        if from_state.is_none() && to_state.is_none() {
            continue;
        }
        let created_at = entry
            .created_at
            .as_deref()
            .and_then(parse_linear_timestamp)
            .ok_or(SourceError::InvalidResponse)?;
        let actor = entry.actor.and_then(RawUser::into_actor);
        out.push(StateTransition {
            created_at,
            from_state,
            to_state,
            actor,
        });
    }
    Ok(())
}

fn append_attachments(entries: Vec<RawAttachment>, out: &mut BTreeMap<String, Option<String>>) {
    for entry in entries {
        let Some(raw_url) = entry.url.as_deref() else {
            continue;
        };
        if let Some(clean_url) = sanitize_attachment_pr_url(raw_url, entry.source_type.as_deref()) {
            let title = entry
                .title
                .map(|text| text.trim().to_owned())
                .filter(|text| !text.is_empty());
            out.entry(clean_url).or_insert(title);
        }
    }
}

/// Parses a `Retry-After` header value: delay-seconds or an RFC 9110 HTTP-date.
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

/// Whether a Linear rate-limit bucket header indicates exhaustion (`<= 0`) or is absent.
fn bucket_exhausted(headers: &header::HeaderMap, remaining_header: &str) -> bool {
    headers
        .get(remaining_header)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .is_none_or(|value| value.parse::<i64>().is_ok_and(|remaining| remaining <= 0))
}

/// Parses Linear's `X-RateLimit-Requests-Reset` or `X-RateLimit-Complexity-Reset` header (UTC
/// epoch milliseconds, or epoch seconds).
pub(crate) fn parse_reset_header(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let trimmed = value.trim();
    let raw = trimmed.parse::<i64>().ok()?;
    let at = if raw >= 1_000_000_000_000 {
        DateTime::from_timestamp_millis(raw)?
    } else if raw >= 1_000_000_000 {
        DateTime::from_timestamp(raw, 0)?
    } else {
        return None;
    };
    let wait = (at - now).to_std().ok()?;
    (!wait.is_zero()).then_some(wait)
}

pub(crate) fn wait_for_retry(
    headers: &header::HeaderMap,
    backoff_unit: Duration,
    retries: u32,
) -> Duration {
    let now = Utc::now();
    if let Some(wait) = headers
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| retry_after(value, now))
        .filter(|wait| !wait.is_zero())
    {
        return wait;
    }
    let reset_wait = RATE_LIMIT_BUCKETS
        .iter()
        .filter(|(remaining, _)| bucket_exhausted(headers, remaining))
        .filter_map(|(_, reset)| headers.get(*reset))
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| parse_reset_header(value, now))
        .max();
    reset_wait.unwrap_or_else(|| backoff_unit.saturating_mul(2u32.saturating_pow(retries)))
}

pub(crate) async fn read_bounded_body(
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
            Ok(Err(_)) => return Err(FetchError::Unavailable),
            Err(_) if rate_limited => return Err(FetchError::RateLimited),
            Err(_) => return Err(FetchError::Unavailable),
        }
    }
}

/// Read-only GraphQL client targeting `https://api.linear.app/graphql` (or a local synthetic HTTP
/// origin in tests).
pub struct LinearClient {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for LinearClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LinearClient")
            .field("origin", &self.origin.origin().ascii_serialization())
            .finish_non_exhaustive()
    }
}

impl LinearClient {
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

    fn graphql_url(&self) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        url.set_path("");
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::Unavailable)?;
            path.push("graphql");
        }
        Ok(url)
    }

    /// Exchanges OAuth 2.0 `client_credentials` at `POST {origin}/oauth/token` for a strictly
    /// read-only (`scope=read`) bearer access token.
    pub async fn request_oauth_token(
        &self,
        client_id: &str,
        secret: &ClientSecret,
        deadline: Instant,
    ) -> Result<OauthAccessToken, TokenFailure> {
        request_oauth_token(
            &self.client,
            &self.origin,
            client_id,
            secret,
            self.backoff_unit,
            deadline,
        )
        .await
    }

    fn wait_for_retry(&self, headers: &header::HeaderMap, retries: u32) -> Duration {
        wait_for_retry(headers, self.backoff_unit, retries)
    }

    async fn query<T: DeserializeOwned>(
        &self,
        auth: &mut AuthSession<'_>,
        query: &'static str,
        variables: Value,
        deadline: Instant,
    ) -> Result<T, FetchError> {
        let url = self.graphql_url().map_err(|_| FetchError::Unavailable)?;
        let body = json!({
            "query": query,
            "variables": variables,
        });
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
            if let AuthSession::Oauth {
                client_id,
                secret,
                token,
                ..
            } = auth
                && token.is_expired()
            {
                *token = self
                    .request_oauth_token(client_id, secret, deadline)
                    .await
                    .map_err(map_token_failure)?;
            }
            let request = self
                .client
                .post(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, auth.header().clone())
                .json(&body);
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(FetchError::Unavailable),
                Err(_) if rate_limited => return Err(FetchError::RateLimited),
                Err(_) => return Err(FetchError::Unavailable),
            };
            let status = response.status();
            let headers = response.headers().clone();

            match status {
                StatusCode::UNAUTHORIZED => {
                    if let AuthSession::Oauth {
                        client_id,
                        secret,
                        token,
                        refreshed_on_auth_error,
                    } = auth
                        && !*refreshed_on_auth_error
                    {
                        *refreshed_on_auth_error = true;
                        *token = self
                            .request_oauth_token(client_id, secret, deadline)
                            .await
                            .map_err(map_token_failure)?;
                        continue;
                    }
                    return Err(FetchError::Authentication);
                }
                StatusCode::FORBIDDEN => return Err(FetchError::ScopeDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(FetchError::RateLimited);
                    }
                    let wait = self.wait_for_retry(&headers, retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(FetchError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                StatusCode::OK | StatusCode::BAD_REQUEST => {
                    let bytes = read_bounded_body(
                        response,
                        deadline,
                        MAX_RESPONSE_BODY_BYTES,
                        rate_limited,
                    )
                    .await?;
                    let envelope: GraphQlEnvelope =
                        serde_json::from_slice(&bytes).map_err(|_| FetchError::InvalidResponse)?;
                    if let Some(errors) = envelope.errors
                        && !errors.is_empty()
                    {
                        match classify_graphql_errors(&errors) {
                            GraphQlErrorClass::Authentication => {
                                if let AuthSession::Oauth {
                                    client_id,
                                    secret,
                                    token,
                                    refreshed_on_auth_error,
                                } = auth
                                    && !*refreshed_on_auth_error
                                {
                                    *refreshed_on_auth_error = true;
                                    *token = self
                                        .request_oauth_token(client_id, secret, deadline)
                                        .await
                                        .map_err(map_token_failure)?;
                                    continue;
                                }
                                return Err(FetchError::Authentication);
                            }
                            GraphQlErrorClass::ScopeDenied => return Err(FetchError::ScopeDenied),
                            GraphQlErrorClass::RateLimited => {
                                rate_limited = true;
                                if retries > BACKOFF_DOUBLINGS {
                                    return Err(FetchError::RateLimited);
                                }
                                let wait = self.wait_for_retry(&headers, retries);
                                if wait >= deadline.saturating_duration_since(Instant::now()) {
                                    return Err(FetchError::RateLimited);
                                }
                                tokio::time::sleep(wait).await;
                                retries += 1;
                                continue;
                            }
                            GraphQlErrorClass::Other => return Err(FetchError::InvalidResponse),
                        }
                    }
                    if status == StatusCode::BAD_REQUEST {
                        return Err(FetchError::InvalidResponse);
                    }
                    let data = envelope.data.ok_or(FetchError::InvalidResponse)?;
                    return serde_json::from_value(data).map_err(|_| FetchError::InvalidResponse);
                }
                _ => return Err(FetchError::Unavailable),
            }
        }
    }

    /// Verifies `organization.urlKey` matches `expected_org` (case-insensitively) and paginates
    /// all accessible `teams(first: 50)` once per run.
    pub async fn list_accessible_teams(
        &self,
        auth: &mut AuthSession<'_>,
        expected_org: &str,
        deadline: Instant,
    ) -> Result<AccessibleTeams, TeamsError> {
        let mut after: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut org_url_key: Option<String> = None;
        let mut accessible: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            if Instant::now() >= deadline {
                return Err(TeamsError::Source(if first {
                    SourceError::Unavailable
                } else {
                    SourceError::PaginationGap
                }));
            }
            let data: TeamsData = self
                .query(auth, QUERY_TEAMS, json!({ "after": after }), deadline)
                .await
                .map_err(|error| TeamsError::Source(map_fetch_error(error, first)))?;

            if first {
                let raw_key = data
                    .organization
                    .and_then(|org| org.url_key)
                    .map(|key| key.trim().to_ascii_lowercase())
                    .filter(|key| !key.is_empty())
                    .ok_or(TeamsError::Source(SourceError::InvalidResponse))?;
                if raw_key != expected_org {
                    return Err(TeamsError::OrganizationMismatch);
                }
                org_url_key = Some(raw_key);
            }

            let teams = data.teams.ok_or(TeamsError::Source(if first {
                SourceError::InvalidResponse
            } else {
                SourceError::PaginationGap
            }))?;
            let nodes = teams.nodes.ok_or(TeamsError::Source(if first {
                SourceError::InvalidResponse
            } else {
                SourceError::PaginationGap
            }))?;

            for node in nodes {
                let id = node
                    .id
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty());
                let key = node
                    .key
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty());
                if let (Some(id), Some(key)) = (id, key) {
                    accessible
                        .entry(key.to_ascii_lowercase())
                        .or_default()
                        .insert(id.to_owned());
                }
            }

            match next_cursor(teams.page_info.as_ref(), &mut seen_cursors) {
                Ok(Some(cursor)) => after = Some(cursor),
                Ok(None) => break,
                Err(error) => return Err(TeamsError::Source(error)),
            }
        }

        Ok(AccessibleTeams {
            organization_url_key: org_url_key.unwrap_or_else(|| expected_org.to_owned()),
            by_key: accessible,
        })
    }

    /// Verifies `organization.urlKey` matches `expected_org` (case-insensitively), paginates all
    /// accessible `teams(first: 50)`, and resolves every configured `team_key` to its canonical
    /// Linear team ID. Fails closed if the organization mismatches or any configured team key is
    /// missing or hidden (private team without token user or app access).
    pub async fn resolve_teams(
        &self,
        auth: &mut AuthSession<'_>,
        expected_org: &str,
        configured_team_keys: &[String],
        deadline: Instant,
    ) -> Result<ResolvedTeams, TeamsError> {
        let accessible = self
            .list_accessible_teams(auth, expected_org, deadline)
            .await?;
        let team_ids = accessible
            .resolve_keys(configured_team_keys)
            .map_err(TeamsError::MissingTeams)?;
        Ok(ResolvedTeams {
            organization_url_key: accessible.organization_url_key,
            team_ids,
        })
    }

    async fn remaining_issue_labels(
        &self,
        auth: &mut AuthSession<'_>,
        issue_id: &str,
        first_cursor: String,
        deadline: Instant,
    ) -> Result<Vec<String>, SourceError> {
        let mut after = first_cursor;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        seen_cursors.insert(after.clone());
        let mut extra = Vec::new();

        loop {
            if Instant::now() >= deadline {
                return Err(SourceError::PaginationGap);
            }
            let data: IssueLabelsData = self
                .query(
                    auth,
                    QUERY_ISSUE_LABELS,
                    json!({ "id": issue_id, "after": after }),
                    deadline,
                )
                .await
                .map_err(|error| map_fetch_error(error, false))?;
            let labels = data
                .issue
                .and_then(|issue| issue.labels)
                .ok_or(SourceError::PaginationGap)?;
            let nodes = labels.nodes.ok_or(SourceError::PaginationGap)?;
            for node in nodes {
                if let Some(name) = node
                    .name
                    .map(|value| value.trim().to_owned())
                    .filter(|value| !value.is_empty())
                {
                    extra.push(name);
                }
            }
            match next_cursor(labels.page_info.as_ref(), &mut seen_cursors)? {
                Some(cursor) => after = cursor,
                None => return Ok(extra),
            }
        }
    }

    /// Paginates `issues(first: 50)` for `team_ids` updated since `updated_after`, requesting
    /// metadata fields and `labels(first: 50)` only (never `description`, `comments`, `history`,
    /// or `attachments`). Paginates any issue whose `labels.pageInfo.hasNextPage` is true before
    /// returning, and fails closed on cursor anomalies or deadline expiry.
    pub async fn list_issues(
        &self,
        auth: &mut AuthSession<'_>,
        team_ids: &[String],
        updated_after: DateTime<Utc>,
        deadline: Instant,
    ) -> Listing<ListedIssue> {
        let updated_after_str = updated_after.to_rfc3339_opts(SecondsFormat::Millis, true);
        let mut after: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut by_id: BTreeMap<String, ListedIssue> = BTreeMap::new();
        let mut page_number = 0usize;

        let finish_items = |map: BTreeMap<String, ListedIssue>| -> Vec<ListedIssue> {
            let mut items: Vec<ListedIssue> = map.into_values().collect();
            items.sort_by(|a, b| (&a.identifier, &a.issue_id).cmp(&(&b.identifier, &b.issue_id)));
            items
        };

        loop {
            page_number += 1;
            let first = page_number == 1;
            if Instant::now() >= deadline {
                return Listing {
                    items: finish_items(by_id),
                    error: Some(if first {
                        SourceError::Unavailable
                    } else {
                        SourceError::PaginationGap
                    }),
                };
            }
            let data: IssuesData = match self
                .query(
                    auth,
                    QUERY_ISSUES,
                    json!({
                        "teamIds": team_ids,
                        "updatedAfter": updated_after_str,
                        "after": after,
                    }),
                    deadline,
                )
                .await
            {
                Ok(data) => data,
                Err(error) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(map_fetch_error(error, first)),
                    };
                }
            };

            let Some(issues) = data.issues else {
                return Listing {
                    items: finish_items(by_id),
                    error: Some(if first {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    }),
                };
            };
            let Some(nodes) = issues.nodes else {
                return Listing {
                    items: finish_items(by_id),
                    error: Some(if first {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    }),
                };
            };

            for raw in nodes {
                let Some(issue_id) = raw
                    .id
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                else {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                let Some(identifier) = raw
                    .identifier
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                else {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                let team_key = raw
                    .team
                    .and_then(|team| team.key)
                    .map(|key| key.trim().to_owned())
                    .filter(|key| !key.is_empty())
                    .unwrap_or_else(|| {
                        identifier
                            .rsplit_once('-')
                            .map(|(prefix, _)| prefix)
                            .unwrap_or(identifier.as_str())
                            .to_owned()
                    });
                let title = raw
                    .title
                    .map(|value| value.trim().to_owned())
                    .unwrap_or_default();
                let current_state = raw
                    .state
                    .and_then(|state| state.name)
                    .map(|name| name.trim().to_owned())
                    .unwrap_or_default();
                let created_at = raw.created_at.as_deref().and_then(parse_linear_timestamp);
                let completed_at = raw.completed_at.as_deref().and_then(parse_linear_timestamp);
                let requester = raw.creator.and_then(RawUser::into_actor);

                let Some(labels) = raw.labels else {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                let Some(label_nodes) = labels.nodes else {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                let mut label_set: BTreeSet<String> = BTreeSet::new();
                for label in label_nodes {
                    if let Some(name) = label
                        .name
                        .map(|value| value.trim().to_owned())
                        .filter(|value| !value.is_empty())
                    {
                        label_set.insert(name);
                    }
                }
                let mut label_seen = HashSet::new();
                match next_cursor(labels.page_info.as_ref(), &mut label_seen) {
                    Ok(Some(cursor)) => {
                        match self
                            .remaining_issue_labels(auth, &issue_id, cursor, deadline)
                            .await
                        {
                            Ok(more) => {
                                for name in more {
                                    label_set.insert(name);
                                }
                            }
                            Err(error) => {
                                return Listing {
                                    items: finish_items(by_id),
                                    error: Some(error),
                                };
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        return Listing {
                            items: finish_items(by_id),
                            error: Some(error),
                        };
                    }
                }

                by_id.insert(
                    issue_id.clone(),
                    ListedIssue {
                        issue_id,
                        identifier,
                        team_key,
                        labels: label_set.into_iter().collect(),
                        title,
                        current_state,
                        created_at,
                        completed_at,
                        requester,
                    },
                );
            }

            match next_cursor(issues.page_info.as_ref(), &mut seen_cursors) {
                Ok(Some(cursor)) => after = Some(cursor),
                Ok(None) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: None,
                    };
                }
                Err(error) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(error),
                    };
                }
            }
        }
    }

    async fn continue_history(
        &self,
        auth: &mut AuthSession<'_>,
        issue_id: &str,
        first_cursor: String,
        transitions: &mut Vec<StateTransition>,
        deadline: Instant,
    ) -> Result<(), SourceError> {
        let mut after = first_cursor;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        seen_cursors.insert(after.clone());

        loop {
            if Instant::now() >= deadline {
                return Err(SourceError::PaginationGap);
            }
            let data: IssueHistoryData = self
                .query(
                    auth,
                    QUERY_ISSUE_HISTORY,
                    json!({ "id": issue_id, "after": after }),
                    deadline,
                )
                .await
                .map_err(|error| map_fetch_error(error, false))?;
            let history = data
                .issue
                .and_then(|issue| issue.history)
                .ok_or(SourceError::PaginationGap)?;
            let nodes = history.nodes.ok_or(SourceError::PaginationGap)?;
            append_transitions(nodes, transitions)?;
            match next_cursor(history.page_info.as_ref(), &mut seen_cursors)? {
                Some(cursor) => after = cursor,
                None => return Ok(()),
            }
        }
    }

    async fn continue_attachments(
        &self,
        auth: &mut AuthSession<'_>,
        issue_id: &str,
        first_cursor: String,
        links: &mut BTreeMap<String, Option<String>>,
        deadline: Instant,
    ) -> Result<(), SourceError> {
        let mut after = first_cursor;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        seen_cursors.insert(after.clone());

        loop {
            if Instant::now() >= deadline {
                return Err(SourceError::PaginationGap);
            }
            let data: IssueAttachmentsData = self
                .query(
                    auth,
                    QUERY_ISSUE_ATTACHMENTS,
                    json!({ "id": issue_id, "after": after }),
                    deadline,
                )
                .await
                .map_err(|error| map_fetch_error(error, false))?;
            let attachments = data
                .issue
                .and_then(|issue| issue.attachments)
                .ok_or(SourceError::PaginationGap)?;
            let nodes = attachments.nodes.ok_or(SourceError::PaginationGap)?;
            append_attachments(nodes, links);
            match next_cursor(attachments.page_info.as_ref(), &mut seen_cursors)? {
                Some(cursor) => after = cursor,
                None => return Ok(()),
            }
        }
    }

    /// Reads paginated workflow state transitions (`history`) and sanitized pull request
    /// attachments (`attachments`) for one Linear issue, keeping every query well below Linear's
    /// 10,000-point complexity cap and failing closed on cursor anomalies, GraphQL errors, or
    /// deadline expiry.
    pub async fn issue_details(
        &self,
        auth: &mut AuthSession<'_>,
        issue_id: &str,
        deadline: Instant,
    ) -> IssueDetails {
        if Instant::now() >= deadline {
            return IssueDetails {
                history: HistoryFetch::Error {
                    error: SourceError::Unavailable,
                },
                attachments: AttachmentsFetch::NotRequested,
            };
        }
        let data: IssueDetailsData = match self
            .query(
                auth,
                QUERY_ISSUE_DETAILS,
                json!({
                    "id": issue_id,
                    "historyAfter": Value::Null,
                    "attachmentsAfter": Value::Null,
                }),
                deadline,
            )
            .await
        {
            Ok(data) => data,
            Err(error) => {
                return IssueDetails {
                    history: HistoryFetch::Error {
                        error: map_fetch_error(error, true),
                    },
                    attachments: AttachmentsFetch::NotRequested,
                };
            }
        };

        let Some(issue) = data.issue else {
            return IssueDetails {
                history: HistoryFetch::Error {
                    error: SourceError::InvalidResponse,
                },
                attachments: AttachmentsFetch::NotRequested,
            };
        };

        let history = match issue.history {
            None => HistoryFetch::Error {
                error: SourceError::InvalidResponse,
            },
            Some(conn) => match conn.nodes {
                None => HistoryFetch::Error {
                    error: SourceError::InvalidResponse,
                },
                Some(nodes) => {
                    let mut transitions = Vec::new();
                    match append_transitions(nodes, &mut transitions) {
                        Err(error) => HistoryFetch::Error { error },
                        Ok(()) => {
                            let mut seen = HashSet::new();
                            match next_cursor(conn.page_info.as_ref(), &mut seen) {
                                Err(error) => HistoryFetch::Error { error },
                                Ok(None) => {
                                    transitions.sort_by(|a, b| {
                                        (a.created_at, &a.from_state, &a.to_state).cmp(&(
                                            b.created_at,
                                            &b.from_state,
                                            &b.to_state,
                                        ))
                                    });
                                    HistoryFetch::Ok { transitions }
                                }
                                Ok(Some(cursor)) => match self
                                    .continue_history(
                                        auth,
                                        issue_id,
                                        cursor,
                                        &mut transitions,
                                        deadline,
                                    )
                                    .await
                                {
                                    Ok(()) => {
                                        transitions.sort_by(|a, b| {
                                            (a.created_at, &a.from_state, &a.to_state).cmp(&(
                                                b.created_at,
                                                &b.from_state,
                                                &b.to_state,
                                            ))
                                        });
                                        HistoryFetch::Ok { transitions }
                                    }
                                    Err(error) => HistoryFetch::Error { error },
                                },
                            }
                        }
                    }
                }
            },
        };

        let attachments = match issue.attachments {
            None => AttachmentsFetch::Error {
                error: SourceError::InvalidResponse,
            },
            Some(conn) => match conn.nodes {
                None => AttachmentsFetch::Error {
                    error: SourceError::InvalidResponse,
                },
                Some(nodes) => {
                    let mut by_url: BTreeMap<String, Option<String>> = BTreeMap::new();
                    append_attachments(nodes, &mut by_url);
                    let mut seen = HashSet::new();
                    match next_cursor(conn.page_info.as_ref(), &mut seen) {
                        Err(error) => AttachmentsFetch::Error { error },
                        Ok(None) => AttachmentsFetch::Ok {
                            links: by_url
                                .into_iter()
                                .map(|(url, title)| LinkedPullRequest { url, title })
                                .collect(),
                        },
                        Ok(Some(cursor)) => match self
                            .continue_attachments(auth, issue_id, cursor, &mut by_url, deadline)
                            .await
                        {
                            Ok(()) => AttachmentsFetch::Ok {
                                links: by_url
                                    .into_iter()
                                    .map(|(url, title)| LinkedPullRequest { url, title })
                                    .collect(),
                            },
                            Err(error) => AttachmentsFetch::Error { error },
                        },
                    }
                }
            },
        };

        IssueDetails {
            history,
            attachments,
        }
    }

    /// Reads paginated workflow state transitions (`history` with `includeArchived: true`) for one
    /// Linear issue without requesting pull request attachments (used by access-request checks).
    pub async fn issue_history(
        &self,
        auth: &mut AuthSession<'_>,
        issue_id: &str,
        deadline: Instant,
    ) -> HistoryFetch {
        if Instant::now() >= deadline {
            return HistoryFetch::Error {
                error: SourceError::Unavailable,
            };
        }
        let data: IssueHistoryData = match self
            .query(
                auth,
                QUERY_ISSUE_HISTORY,
                json!({
                    "id": issue_id,
                    "after": Value::Null,
                }),
                deadline,
            )
            .await
        {
            Ok(data) => data,
            Err(error) => {
                return HistoryFetch::Error {
                    error: map_fetch_error(error, true),
                };
            }
        };

        let Some(conn) = data.issue.and_then(|issue| issue.history) else {
            return HistoryFetch::Error {
                error: SourceError::InvalidResponse,
            };
        };
        let Some(nodes) = conn.nodes else {
            return HistoryFetch::Error {
                error: SourceError::InvalidResponse,
            };
        };
        let mut transitions = Vec::new();
        if let Err(error) = append_transitions(nodes, &mut transitions) {
            return HistoryFetch::Error { error };
        }
        let mut seen = HashSet::new();
        match next_cursor(conn.page_info.as_ref(), &mut seen) {
            Err(error) => HistoryFetch::Error { error },
            Ok(None) => {
                transitions.sort_by(|a, b| {
                    (a.created_at, &a.from_state, &a.to_state).cmp(&(
                        b.created_at,
                        &b.from_state,
                        &b.to_state,
                    ))
                });
                HistoryFetch::Ok { transitions }
            }
            Ok(Some(cursor)) => match self
                .continue_history(auth, issue_id, cursor, &mut transitions, deadline)
                .await
            {
                Ok(()) => {
                    transitions.sort_by(|a, b| {
                        (a.created_at, &a.from_state, &a.to_state).cmp(&(
                            b.created_at,
                            &b.from_state,
                            &b.to_state,
                        ))
                    });
                    HistoryFetch::Ok { transitions }
                }
                Err(error) => HistoryFetch::Error { error },
            },
        }
    }
}
