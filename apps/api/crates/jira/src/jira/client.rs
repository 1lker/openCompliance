//! Read-only Jira Cloud and Jira Service Management REST API client.
//!
//! Every request is an HTTP `GET` routed through the official Atlassian Cloud API gateway
//! (`https://api.atlassian.com/ex/jira/{cloudId}`). Requests authenticate either with an
//! Atlassian Scoped API Token (`Authorization: Basic <base64(email:token)>`) when an account
//! email is configured, or with an Atlassian OAuth 2.0 (3LO) bearer token (`Authorization:
//! Bearer <token>`). Tokens never print, serialize, or enter logs, and temporary credential
//! buffers are wiped with volatile writes immediately after use.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt::{self, Write as _},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, Response, StatusCode, header, redirect::Policy};
use serde::Deserialize;
use tokio::time::Instant;
use url::{Host, Url};

use super::rules::{
    Actor, ApprovalDecision, ApprovalRecord, ApproverEntry, LinkedPullRequest, SourceError,
    StatusTransition,
};
use crate::{evidence_store, limits, secret_file};

/// Official Atlassian Cloud API gateway origin.
pub const API_ORIGIN: &str = "https://api.atlassian.com";

/// Maximum API token length accepted, matching Bitbucket, Slack, and Google Workspace connectors.
pub const MAX_TOKEN_LENGTH: usize = 8192;

/// Maximum response body bytes read from Atlassian, matching `evidence_store::MAX_OBJECT_BYTES`
/// (8 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = evidence_store::MAX_OBJECT_BYTES;

/// Documented default page size for `GET /rest/api/3/search/jql` (`maxResults=50`).
/// Source: <https://dac-static.atlassian.com/cloud/jira/platform/swagger-v3.v3.json>.
pub(crate) const SEARCH_PAGE_SIZE: usize = 50;

/// Documented standard page size for `GET /rest/api/3/issue/{issueIdOrKey}/changelog`
/// (`maxResults=100`).
/// Source: <https://dac-static.atlassian.com/cloud/jira/platform/swagger-v3.v3.json>.
pub(crate) const CHANGELOG_PAGE_SIZE: usize = 100;

/// Documented default page size for `GET /rest/servicedeskapi/request/{issueIdOrKey}/approval`
/// (`limit=50`).
/// Source: <https://dac-static.atlassian.com/cloud/jira/service-desk/swagger.v3.json>.
pub(crate) const APPROVAL_PAGE_SIZE: usize = 50;

/// Most project keys one `GET /rest/api/3/project/search` accepts in `keys`.
/// Source: <https://dac-static.atlassian.com/cloud/jira/platform/swagger-v3.v3.json>.
pub(crate) const PROJECT_KEYS_PER_READ: usize = 50;

/// Metadata-only fields requested on `/rest/api/3/search/jql` (never `description` or `comment`).
pub(crate) const SEARCH_FIELDS: &str =
    "summary,status,issuetype,reporter,creator,created,updated,project,labels";

/// Validates and canonicalizes an Atlassian Cloud ID UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`,
/// canonical lowercase hex with hyphens, 36 characters).
pub(crate) fn parse_cloud_id(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let valid = bytes.iter().enumerate().all(|(idx, byte)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            *byte == b'-'
        } else {
            byte.is_ascii_hexdigit()
        }
    });
    valid.then(|| trimmed.to_ascii_lowercase())
}

/// Validates an optional Atlassian account email for HTTP Basic Auth with a Scoped API Token.
/// Enforces RFC 5321 length (`<= limits::EMAIL_MAX`) and forbids colons, whitespace, quotes,
/// and backslashes.
pub fn valid_email(value: &str) -> bool {
    let value = value.trim();
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && value.len() <= limits::EMAIL_MAX
        && value.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && !matches!(byte, b':' | b' ' | b'"' | b'\\' | b',' | b'(' | b')')
        })
}

/// Validates an optional Jira Cloud site browsing URL (`https://<subdomain>.atlassian.net` with no
/// path, query, fragment, userinfo, or explicit port). Returns `(normalized_url, host)`.
pub(crate) fn parse_site_url(value: &str) -> Option<(String, String)> {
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
    let Host::Domain(domain) = url.host()? else {
        return None;
    };
    let lower = domain.to_ascii_lowercase();
    let subdomain = lower.strip_suffix(".atlassian.net")?;
    if subdomain.is_empty()
        || subdomain.contains('.')
        || subdomain.starts_with('-')
        || subdomain.ends_with('-')
        || !subdomain
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return None;
    }
    Some((format!("https://{lower}"), lower))
}

/// Sanitizes a remote pull/merge request URL: accepts `https` only, rejects any URL containing
/// `userinfo`, requires a pull/merge request URL path (`/pull/`, `/merge_requests/`,
/// `/pull-requests/`, or `/pullrequest/`), and strips query strings and fragments.
pub(crate) fn sanitize_pr_url(raw: &str) -> Option<String> {
    let mut url = Url::parse(raw.trim()).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none()
    {
        return None;
    }
    let path_lower = url.path().to_ascii_lowercase();
    let is_pr = path_lower.contains("/pull/")
        || path_lower.contains("/merge_requests/")
        || path_lower.contains("/pull-requests/")
        || path_lower.contains("/pullrequest/");
    if !is_pr {
        return None;
    }
    url.set_query(None);
    url.set_fragment(None);
    Some(url.to_string())
}

/// Parses an Atlassian timestamp string in RFC 3339 (`+00:00`/`Z`) or Atlassian offset format
/// (`+0000` without colon, with or without fractional seconds).
pub(crate) fn parse_atlassian_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f%z") {
        return Some(dt.with_timezone(&Utc));
    }
    DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%z")
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Escapes a value for inclusion inside a JQL double-quoted string literal, neutralizing
/// backslashes, double quotes, control characters, and Unicode line/paragraph separators.
fn escape_jql_string(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            other if other.is_control() || matches!(other, '\u{2028}' | '\u{2029}') => {
                let _ = write!(escaped, "\\u{:04x}", other as u32);
            }
            other => escaped.push(other),
        }
    }
    escaped
}

/// Builds the read-only JQL query from validated normalized parameters, padding `lookback_days`
/// by 1 day (`lookback_days.saturating_add(1)`) for upstream clock-skew safety.
pub(crate) fn build_jql(
    project_keys: &[String],
    issue_types: &[String],
    lookback_days: u32,
) -> String {
    let projects = project_keys
        .iter()
        .map(|key| format!("\"{}\"", escape_jql_string(&key.to_ascii_uppercase())))
        .collect::<Vec<_>>()
        .join(", ");
    let mut jql = format!("project IN ({projects})");
    if !issue_types.is_empty() {
        let types = issue_types
            .iter()
            .map(|item| format!("\"{}\"", escape_jql_string(item)))
            .collect::<Vec<_>>()
            .join(", ");
        jql.push_str(&format!(" AND issuetype IN ({types})"));
    }
    let padded_days = lookback_days.saturating_add(1);
    jql.push_str(&format!(" AND updated >= -{padded_days}d ORDER BY key ASC"));
    jql
}

fn valid_issue_key(key: &str) -> bool {
    let trimmed = key.trim();
    !trimmed.is_empty()
        && !matches!(trimmed, "." | "..")
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'/' | b'\\' | b'?' | b'#'))
}

/// A Jira Cloud API token (Scoped API Token or OAuth 2.0 3LO access token). Never prints or
/// serializes, and wipes its memory with volatile zeroing on drop.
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
    /// Parses a token from the server credential file, rejecting empty, oversized, or
    /// non-ASCII-graphic values.
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        (!trimmed.is_empty()
            && trimmed.len() <= MAX_TOKEN_LENGTH
            && trimmed.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(trimmed.to_owned()))
    }

    /// Builds a sensitive `Authorization` header: `Basic base64(email:token)` when an Atlassian
    /// account email is configured, otherwise `Bearer <token>`. Wipes all temporary buffers.
    pub fn authorization_header(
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

/// One issue summary returned by `GET /rest/api/3/search/jql` (metadata only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedIssue {
    pub issue_id: String,
    pub key: String,
    pub project_key: String,
    pub project_type_key: Option<String>,
    pub issue_type: String,
    pub labels: Vec<String>,
    pub title: String,
    pub current_status: String,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub requester: Option<Actor>,
}

/// Paginated issue listing result.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Error from `GET /rest/servicedeskapi/request/{key}/approval`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalFetchError {
    /// HTTP 404 on page 1: non-JSM issue or JSM plan without the `/approval` endpoint.
    NotServiceDeskRequest,
    /// Authentication, scope, rate-limit, pagination, or transport failure.
    Source(SourceError),
}

/// Error from `GET /rest/api/3/issue/{key}/remotelink`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteLinksFetchError {
    /// HTTP 403 returned because global Jira Issue Linking is disabled on the site.
    IssueLinkingDisabled,
    /// Authentication, scope, rate-limit, 404/unavailable, or invalid-response failure.
    Source(SourceError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FetchError {
    Authentication,
    ScopeDenied { body: Option<Vec<u8>> },
    NotFound,
    RateLimited,
    Unavailable,
    ResponseTooLarge,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchJqlPage {
    issues: Option<Vec<RawSearchIssue>>,
    #[serde(default)]
    is_last: Option<bool>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSearchIssue {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    fields: Option<RawIssueFields>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawIssueFields {
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    status: Option<RawNamed>,
    #[serde(default)]
    issuetype: Option<RawNamed>,
    #[serde(default)]
    project: Option<RawProject>,
    #[serde(default)]
    labels: Option<Vec<String>>,
    #[serde(default)]
    reporter: Option<RawUser>,
    #[serde(default)]
    creator: Option<RawUser>,
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    updated: Option<String>,
}

#[derive(Deserialize)]
struct RawNamed {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProject {
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    project_type_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawUser {
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

impl RawUser {
    fn into_actor(self) -> Option<Actor> {
        let account_id = self.account_id?.trim().to_owned();
        if account_id.is_empty() {
            return None;
        }
        let display_name = self
            .display_name
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty());
        Some(Actor {
            account_id,
            display_name,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangelogPage {
    #[serde(default)]
    start_at: Option<usize>,
    #[serde(default)]
    total: Option<usize>,
    #[serde(default)]
    is_last: Option<bool>,
    #[serde(default)]
    values: Option<Vec<RawChangelogEntry>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawChangelogEntry {
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    author: Option<RawUser>,
    #[serde(default)]
    items: Vec<RawChangelogItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawChangelogItem {
    #[serde(default)]
    field: Option<String>,
    #[serde(default)]
    field_id: Option<String>,
    #[serde(default, rename = "fieldtype")]
    fieldtype: Option<String>,
    #[serde(default)]
    from_string: Option<String>,
    #[serde(default)]
    to_string: Option<String>,
}

/// What a name in a test's settings stands for.
#[derive(Clone, Copy)]
pub enum NameKind {
    IssueType,
    Status,
}

/// One page of `GET /rest/api/3/project/search`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProjectPage {
    values: Vec<RawListedProject>,
    #[serde(default)]
    is_last: Option<bool>,
}

#[derive(Deserialize)]
struct RawListedProject {
    key: String,
}

fn is_native_status_item(item: &RawChangelogItem) -> bool {
    if let Some(ft) = item
        .fieldtype
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !ft.eq_ignore_ascii_case("jira")
    {
        return false;
    }
    match item
        .field_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => id.eq_ignore_ascii_case("status"),
        None => item
            .field
            .as_deref()
            .map(str::trim)
            .is_some_and(|field| field.eq_ignore_ascii_case("status")),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawJiraErrorBody {
    #[serde(default)]
    error_messages: Vec<String>,
    #[serde(default)]
    message: Option<String>,
}

fn contains_issue_linking_disabled(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("issue linking") && lower.contains("disabled")
}

fn is_issue_linking_disabled_403(bytes: &[u8]) -> bool {
    if let Ok(parsed) = serde_json::from_slice::<RawJiraErrorBody>(bytes)
        && (parsed
            .error_messages
            .iter()
            .any(|msg| contains_issue_linking_disabled(msg))
            || parsed
                .message
                .as_deref()
                .is_some_and(contains_issue_linking_disabled))
    {
        return true;
    }
    std::str::from_utf8(bytes).is_ok_and(contains_issue_linking_disabled)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApprovalPage {
    #[serde(default)]
    size: Option<usize>,
    #[serde(default)]
    start: Option<usize>,
    #[serde(default)]
    is_last_page: Option<bool>,
    #[serde(default)]
    values: Option<Vec<RawApproval>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawApproval {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    final_decision: Option<String>,
    #[serde(default)]
    created_date: Option<RawJsmDate>,
    #[serde(default)]
    completed_date: Option<RawJsmDate>,
    #[serde(default)]
    approvers: Option<Vec<RawApprover>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawJsmDate {
    #[serde(default)]
    iso8601: Option<String>,
    #[serde(default)]
    epoch_millis: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawApprover {
    #[serde(default)]
    approver: Option<RawUser>,
    #[serde(default)]
    approver_decision: Option<String>,
}

#[derive(Deserialize)]
struct RawRemoteLink {
    #[serde(default)]
    object: Option<RawRemoteLinkObject>,
}

#[derive(Deserialize)]
struct RawRemoteLinkObject {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    title: Option<String>,
}

fn parse_jsm_date(date: Option<&RawJsmDate>) -> Option<DateTime<Utc>> {
    let date = date?;
    date.iso8601
        .as_deref()
        .and_then(parse_atlassian_timestamp)
        .or_else(|| date.epoch_millis.and_then(DateTime::from_timestamp_millis))
}

fn parse_decision(raw: Option<&str>) -> Option<ApprovalDecision> {
    match raw?.trim().to_ascii_lowercase().as_str() {
        "approved" => Some(ApprovalDecision::Approved),
        "declined" => Some(ApprovalDecision::Declined),
        "pending" => Some(ApprovalDecision::Pending),
        _ => None,
    }
}

async fn read_bounded_body(
    response: Response,
    deadline: Instant,
    max_bytes: usize,
    rate_limited: bool,
) -> Result<Vec<u8>, FetchError> {
    match open_compliance_core::connector_response_limit::read_response_body(
        response,
        Some(deadline),
        Some(max_bytes),
    )
    .await
    {
        Ok(bytes) => Ok(bytes),
        Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
            Err(FetchError::ResponseTooLarge)
        }
        Err(open_compliance_core::connector_response_limit::BodyReadError::Transport) => {
            Err(FetchError::Unavailable)
        }
        Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut)
            if rate_limited =>
        {
            Err(FetchError::RateLimited)
        }
        Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut) => {
            Err(FetchError::Unavailable)
        }
    }
}

/// Read-only HTTP `GET` client targeting `https://api.atlassian.com/ex/jira/{cloudId}` (or a
/// local synthetic HTTP origin in tests).
pub struct JiraClient {
    client: Client,
    origin: Url,
    cloud_id: String,
    backoff_unit: Duration,
}

impl fmt::Debug for JiraClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JiraClient")
            .field("origin", &self.origin.origin().ascii_serialization())
            .field("cloud_id", &self.cloud_id)
            .finish_non_exhaustive()
    }
}

impl JiraClient {
    pub fn new(origin: Url, cloud_id: String) -> Result<Self, SourceError> {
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
            cloud_id,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn gateway_url(&self, segments: &[&str]) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        url.set_path("");
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::Unavailable)?;
            path.push("ex");
            path.push("jira");
            path.push(&self.cloud_id);
            for segment in segments {
                path.push(segment);
            }
        }
        Ok(url)
    }

    fn wait_for_retry(&self, headers: &header::HeaderMap, retries: u32) -> Duration {
        retry_after_header(headers, Utc::now())
            .filter(|wait| !wait.is_zero())
            .unwrap_or_else(|| self.backoff_unit * 2u32.pow(retries))
    }

    async fn fetch_get(
        &self,
        url: Url,
        auth: &header::HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<u8>, FetchError> {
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
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, auth.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(FetchError::Unavailable),
                Err(_) if rate_limited => return Err(FetchError::RateLimited),
                Err(_) => return Err(FetchError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    return read_bounded_body(
                        response,
                        deadline,
                        MAX_RESPONSE_BODY_BYTES,
                        rate_limited,
                    )
                    .await;
                }
                StatusCode::UNAUTHORIZED => return Err(FetchError::Authentication),
                StatusCode::FORBIDDEN => {
                    let body = open_compliance_core::connector_response_limit::read_error_body(
                        response,
                        Some(deadline),
                        Some(MAX_RESPONSE_BODY_BYTES),
                    )
                    .await
                    .ok()
                    .flatten();
                    return Err(FetchError::ScopeDenied { body });
                }
                StatusCode::NOT_FOUND => return Err(FetchError::NotFound),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(FetchError::RateLimited);
                    }
                    let wait = self.wait_for_retry(response.headers(), retries);
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(FetchError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(FetchError::Unavailable),
            }
        }
    }

    /// Proves the credential and the site with one small read, `GET /rest/api/3/project/search`
    /// (`maxResults=1`), which needs only the work scope the listing uses. Nothing from the answer is kept.
    pub async fn probe(
        &self,
        auth: &header::HeaderValue,
        deadline: Instant,
    ) -> Result<(), SourceError> {
        let Ok(mut url) = self.gateway_url(&["rest", "api", "3", "project", "search"]) else {
            return Err(SourceError::Unavailable);
        };
        url.query_pairs_mut().append_pair("maxResults", "1");
        match self.fetch_get(url, auth, deadline).await {
            Ok(_) => Ok(()),
            Err(FetchError::Authentication) => Err(SourceError::Authentication),
            Err(FetchError::ScopeDenied { .. }) => Err(SourceError::ScopeDenied),
            Err(FetchError::RateLimited) => Err(SourceError::RateLimited),
            Err(FetchError::ResponseTooLarge) => Err(SourceError::ResponseTooLarge),
            Err(FetchError::NotFound | FetchError::Unavailable) => Err(SourceError::Unavailable),
        }
    }

    /// The configured project keys this account cannot browse, or that do not exist, from
    /// `GET /rest/api/3/project/search`. A search leaves such a project's issues out without an
    /// error, and this read answers HTTP 404 when it lists none of the keys.
    pub async fn unseen_projects(
        &self,
        auth: &header::HeaderValue,
        project_keys: &[String],
        deadline: Instant,
    ) -> Result<Vec<String>, SourceError> {
        let mut unseen = Vec::new();
        for keys in project_keys.chunks(PROJECT_KEYS_PER_READ) {
            let mut url = self
                .gateway_url(&["rest", "api", "3", "project", "search"])
                .map_err(|_| SourceError::Unavailable)?;
            {
                let mut pairs = url.query_pairs_mut();
                pairs.append_pair("action", "browse");
                pairs.append_pair("maxResults", &PROJECT_KEYS_PER_READ.to_string());
                for key in keys {
                    pairs.append_pair("keys", &key.trim().to_ascii_uppercase());
                }
            }
            let listed = match self.fetch_get(url, auth, deadline).await {
                Ok(bytes) => {
                    let page = serde_json::from_slice::<RawProjectPage>(&bytes)
                        .map_err(|_| SourceError::InvalidResponse)?;
                    if page.is_last == Some(false) {
                        return Err(SourceError::PaginationGap);
                    }
                    page.values
                }
                Err(FetchError::NotFound) => Vec::new(),
                Err(FetchError::Authentication) => return Err(SourceError::Authentication),
                Err(FetchError::ScopeDenied { .. }) => return Err(SourceError::ScopeDenied),
                Err(FetchError::RateLimited) => return Err(SourceError::RateLimited),
                Err(FetchError::ResponseTooLarge) => return Err(SourceError::ResponseTooLarge),
                Err(FetchError::Unavailable) => return Err(SourceError::Unavailable),
            };
            unseen.extend(
                keys.iter()
                    .map(|key| key.trim())
                    .filter(|key| {
                        !listed
                            .iter()
                            .any(|project| project.key.trim().eq_ignore_ascii_case(key))
                    })
                    .map(str::to_ascii_uppercase),
            );
        }
        Ok(unseen)
    }

    /// The names of the issue types or statuses that Jira lists to this account, from
    /// `GET /rest/api/3/issuetype` or `GET /rest/api/3/status`. Both answer with one whole list:
    /// the types of the projects the account can browse, and the statuses of active workflows.
    pub async fn listed_names(
        &self,
        auth: &header::HeaderValue,
        kind: NameKind,
        deadline: Instant,
    ) -> Result<Vec<String>, SourceError> {
        let list = match kind {
            NameKind::IssueType => "issuetype",
            NameKind::Status => "status",
        };
        let url = self
            .gateway_url(&["rest", "api", "3", list])
            .map_err(|_| SourceError::Unavailable)?;
        let bytes = self
            .fetch_get(url, auth, deadline)
            .await
            .map_err(|error| match error {
                FetchError::Authentication => SourceError::Authentication,
                FetchError::ScopeDenied { .. } => SourceError::ScopeDenied,
                FetchError::RateLimited => SourceError::RateLimited,
                FetchError::ResponseTooLarge => SourceError::ResponseTooLarge,
                FetchError::NotFound | FetchError::Unavailable => SourceError::Unavailable,
            })?;
        let listed: Vec<RawNamed> =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        let names: Vec<String> = listed.into_iter().filter_map(|item| item.name).collect();
        // Every site has types and statuses, so an empty list says nothing about a name.
        if names.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        Ok(names)
    }

    /// Lists issues via `GET /rest/api/3/search/jql` (`maxResults=50`), requesting metadata fields
    /// only. Fails closed on pagination contradictions, repeated `nextPageToken` cycles, deadline
    /// expiry, or later-page errors, and deduplicates issues by immutable `issue.id`.
    pub async fn search_issues(
        &self,
        auth: &header::HeaderValue,
        jql: &str,
        deadline: Instant,
    ) -> Listing<ListedIssue> {
        let mut next_token: Option<String> = None;
        let mut seen_tokens: HashSet<String> = HashSet::new();
        let mut by_id: BTreeMap<String, ListedIssue> = BTreeMap::new();
        let mut page_number = 0usize;

        let finish_items = |map: BTreeMap<String, ListedIssue>| -> Vec<ListedIssue> {
            let mut items: Vec<ListedIssue> = map.into_values().collect();
            items.sort_by(|a, b| (&a.key, &a.issue_id).cmp(&(&b.key, &b.issue_id)));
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
            let Ok(mut url) = self.gateway_url(&["rest", "api", "3", "search", "jql"]) else {
                return Listing {
                    items: finish_items(by_id),
                    error: Some(SourceError::Unavailable),
                };
            };
            {
                let mut pairs = url.query_pairs_mut();
                let max_results = SEARCH_PAGE_SIZE.to_string();
                pairs.append_pair("jql", jql);
                pairs.append_pair("maxResults", &max_results);
                pairs.append_pair("fields", SEARCH_FIELDS);
                if let Some(token) = next_token.as_deref() {
                    pairs.append_pair("nextPageToken", token);
                }
            }

            let bytes = match self.fetch_get(url, auth, deadline).await {
                Ok(bytes) => bytes,
                Err(FetchError::Authentication) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(SourceError::Authentication),
                    };
                }
                Err(FetchError::ScopeDenied { .. }) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(SourceError::ScopeDenied),
                    };
                }
                Err(FetchError::RateLimited) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(SourceError::RateLimited),
                    };
                }
                Err(FetchError::ResponseTooLarge) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(SourceError::ResponseTooLarge),
                    };
                }
                Err(FetchError::NotFound | FetchError::Unavailable) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(if first {
                            SourceError::Unavailable
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };

            let page: SearchJqlPage = match serde_json::from_slice(&bytes) {
                Ok(page) => page,
                Err(_) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };

            let Some(raw_issues) = page.issues else {
                return Listing {
                    items: finish_items(by_id),
                    error: Some(if first {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    }),
                };
            };

            for raw in raw_issues {
                let key = raw
                    .key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| valid_issue_key(s));
                let Some(key) = key.map(str::to_owned) else {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                let issue_id = raw
                    .id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| key.clone());
                let Some(fields) = raw.fields else {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                let (project_key, project_type_key) = match fields.project {
                    Some(project) => {
                        let proj_key = project
                            .key
                            .map(|k| k.trim().to_owned())
                            .filter(|k| !k.is_empty())
                            .unwrap_or_else(|| {
                                key.split('-').next().unwrap_or_default().to_owned()
                            });
                        let proj_type = project
                            .project_type_key
                            .map(|k| k.trim().to_ascii_lowercase())
                            .filter(|k| !k.is_empty());
                        (proj_key, proj_type)
                    }
                    None => (key.split('-').next().unwrap_or_default().to_owned(), None),
                };
                let issue_type = fields
                    .issuetype
                    .and_then(|kind| kind.name)
                    .map(|name| name.trim().to_owned())
                    .unwrap_or_default();
                let current_status = fields
                    .status
                    .and_then(|status| status.name)
                    .map(|name| name.trim().to_owned())
                    .unwrap_or_default();
                let title = fields
                    .summary
                    .map(|summary| summary.trim().to_owned())
                    .unwrap_or_default();
                let created_at = fields
                    .created
                    .as_deref()
                    .and_then(parse_atlassian_timestamp);
                let updated_at = fields
                    .updated
                    .as_deref()
                    .and_then(parse_atlassian_timestamp);
                let requester = fields
                    .reporter
                    .and_then(RawUser::into_actor)
                    .or_else(|| fields.creator.and_then(RawUser::into_actor));
                let labels: Vec<String> = fields
                    .labels
                    .unwrap_or_default()
                    .into_iter()
                    .map(|value| value.trim().to_owned())
                    .filter(|value| !value.is_empty())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();

                by_id.insert(
                    issue_id.clone(),
                    ListedIssue {
                        issue_id,
                        key,
                        project_key,
                        project_type_key,
                        issue_type,
                        labels,
                        title,
                        current_status,
                        created_at,
                        updated_at,
                        requester,
                    },
                );
            }

            let token = page
                .next_page_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);

            match (page.is_last, token) {
                (Some(false), None) | (Some(true), Some(_)) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: Some(SourceError::PaginationGap),
                    };
                }
                (Some(true), None) | (None, None) => {
                    return Listing {
                        items: finish_items(by_id),
                        error: None,
                    };
                }
                (Some(false), Some(next)) | (None, Some(next)) => {
                    if !seen_tokens.insert(next.clone()) {
                        return Listing {
                            items: finish_items(by_id),
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    next_token = Some(next);
                }
            }
        }
    }

    /// Reads status transitions via `GET /rest/api/3/issue/{issue_key}/changelog`
    /// (`maxResults=100`). Keeps ONLY `status` field changes and fails closed on any pagination
    /// anomaly, missing `isLast`, shortfall vs `total`, deadline expiry, or unreadable timestamp.
    pub async fn issue_changelog(
        &self,
        auth: &header::HeaderValue,
        issue_key: &str,
        deadline: Instant,
    ) -> Result<Vec<StatusTransition>, SourceError> {
        if !valid_issue_key(issue_key) {
            return Err(SourceError::InvalidResponse);
        }
        let mut start_at = 0usize;
        let mut seen_entries = 0usize;
        let mut transitions = Vec::new();
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            if Instant::now() >= deadline {
                return Err(if first {
                    SourceError::Unavailable
                } else {
                    SourceError::PaginationGap
                });
            }
            let mut url =
                self.gateway_url(&["rest", "api", "3", "issue", issue_key, "changelog"])?;
            {
                let mut pairs = url.query_pairs_mut();
                let start = start_at.to_string();
                let max_results = CHANGELOG_PAGE_SIZE.to_string();
                pairs.append_pair("startAt", &start);
                pairs.append_pair("maxResults", &max_results);
            }

            let bytes = match self.fetch_get(url, auth, deadline).await {
                Ok(bytes) => bytes,
                Err(FetchError::Authentication) => return Err(SourceError::Authentication),
                Err(FetchError::ScopeDenied { .. }) => return Err(SourceError::ScopeDenied),
                Err(FetchError::RateLimited) => return Err(SourceError::RateLimited),
                Err(FetchError::ResponseTooLarge) => return Err(SourceError::ResponseTooLarge),
                Err(FetchError::NotFound | FetchError::Unavailable) => {
                    return Err(if first {
                        SourceError::Unavailable
                    } else {
                        SourceError::PaginationGap
                    });
                }
            };

            let page: ChangelogPage = serde_json::from_slice(&bytes).map_err(|_| {
                if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                }
            })?;

            let Some(is_last) = page.is_last else {
                return Err(SourceError::PaginationGap);
            };
            let Some(values) = page.values else {
                return Err(if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                });
            };
            if page.start_at.is_some_and(|reported| reported != start_at) {
                return Err(SourceError::PaginationGap);
            }
            if !is_last && values.is_empty() {
                return Err(SourceError::PaginationGap);
            }

            let page_len = values.len();
            seen_entries = seen_entries
                .checked_add(page_len)
                .ok_or(SourceError::PaginationGap)?;

            for entry in values {
                let status_items: Vec<RawChangelogItem> = entry
                    .items
                    .into_iter()
                    .filter(is_native_status_item)
                    .collect();
                if status_items.is_empty() {
                    continue;
                }
                let created_at = entry
                    .created
                    .as_deref()
                    .and_then(parse_atlassian_timestamp)
                    .ok_or(SourceError::InvalidResponse)?;
                let author = entry.author.and_then(RawUser::into_actor);
                for item in status_items {
                    transitions.push(StatusTransition {
                        created_at,
                        from_status: item
                            .from_string
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty()),
                        to_status: item
                            .to_string
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty()),
                        author: author.clone(),
                    });
                }
            }

            if is_last {
                if page.total.is_some_and(|total| seen_entries < total) {
                    return Err(SourceError::PaginationGap);
                }
                transitions.sort_by(|a, b| {
                    (a.created_at, &a.from_status, &a.to_status).cmp(&(
                        b.created_at,
                        &b.from_status,
                        &b.to_status,
                    ))
                });
                return Ok(transitions);
            }

            let next_start = start_at
                .checked_add(page_len)
                .ok_or(SourceError::PaginationGap)?;
            if next_start <= start_at {
                return Err(SourceError::PaginationGap);
            }
            start_at = next_start;
        }
    }

    /// Reads Jira Service Management approval records via
    /// `GET /rest/servicedeskapi/request/{issue_key}/approval` (`limit=50`).
    /// Fails closed on missing `isLastPage`, `size != values.len()`, non-advancing `start`,
    /// deadline expiry, or unknown `finalDecision`.
    pub async fn issue_approvals(
        &self,
        auth: &header::HeaderValue,
        issue_key: &str,
        deadline: Instant,
    ) -> Result<Vec<ApprovalRecord>, ApprovalFetchError> {
        if !valid_issue_key(issue_key) {
            return Err(ApprovalFetchError::Source(SourceError::InvalidResponse));
        }
        let mut start = 0usize;
        let mut approvals = Vec::new();
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            if Instant::now() >= deadline {
                return Err(ApprovalFetchError::Source(if first {
                    SourceError::Unavailable
                } else {
                    SourceError::PaginationGap
                }));
            }
            let mut url = self
                .gateway_url(&["rest", "servicedeskapi", "request", issue_key, "approval"])
                .map_err(ApprovalFetchError::Source)?;
            {
                let mut pairs = url.query_pairs_mut();
                let start_str = start.to_string();
                let limit_str = APPROVAL_PAGE_SIZE.to_string();
                pairs.append_pair("start", &start_str);
                pairs.append_pair("limit", &limit_str);
            }

            let bytes = match self.fetch_get(url, auth, deadline).await {
                Ok(bytes) => bytes,
                Err(FetchError::Authentication) => {
                    return Err(ApprovalFetchError::Source(SourceError::Authentication));
                }
                Err(FetchError::ScopeDenied { .. }) => {
                    return Err(ApprovalFetchError::Source(SourceError::ScopeDenied));
                }
                Err(FetchError::NotFound) if first => {
                    return Err(ApprovalFetchError::NotServiceDeskRequest);
                }
                Err(FetchError::NotFound) => {
                    return Err(ApprovalFetchError::Source(SourceError::PaginationGap));
                }
                Err(FetchError::RateLimited) => {
                    return Err(ApprovalFetchError::Source(SourceError::RateLimited));
                }
                Err(FetchError::ResponseTooLarge) => {
                    return Err(ApprovalFetchError::Source(SourceError::ResponseTooLarge));
                }
                Err(FetchError::Unavailable) => {
                    return Err(ApprovalFetchError::Source(if first {
                        SourceError::Unavailable
                    } else {
                        SourceError::PaginationGap
                    }));
                }
            };

            let page: ApprovalPage = serde_json::from_slice(&bytes).map_err(|_| {
                ApprovalFetchError::Source(if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                })
            })?;

            let Some(is_last_page) = page.is_last_page else {
                return Err(ApprovalFetchError::Source(SourceError::PaginationGap));
            };
            let Some(values) = page.values else {
                return Err(ApprovalFetchError::Source(if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                }));
            };
            if page.size != Some(values.len()) {
                return Err(ApprovalFetchError::Source(SourceError::PaginationGap));
            }
            if page.start.is_some_and(|reported| reported != start) {
                return Err(ApprovalFetchError::Source(SourceError::PaginationGap));
            }
            if !is_last_page && values.is_empty() {
                return Err(ApprovalFetchError::Source(SourceError::PaginationGap));
            }

            let page_len = values.len();
            for raw in values {
                let final_decision = parse_decision(raw.final_decision.as_deref())
                    .ok_or(ApprovalFetchError::Source(SourceError::InvalidResponse))?;
                let created_at = parse_jsm_date(raw.created_date.as_ref());
                let completed_at = parse_jsm_date(raw.completed_date.as_ref());
                let approvers = raw
                    .approvers
                    .unwrap_or_default()
                    .into_iter()
                    .map(|entry| ApproverEntry {
                        actor: entry.approver.and_then(RawUser::into_actor),
                        decision: parse_decision(entry.approver_decision.as_deref()),
                    })
                    .collect();
                approvals.push(ApprovalRecord {
                    id: raw
                        .id
                        .map(|id| id.trim().to_owned())
                        .filter(|id| !id.is_empty()),
                    name: raw
                        .name
                        .map(|name| name.trim().to_owned())
                        .filter(|name| !name.is_empty()),
                    final_decision,
                    created_at,
                    completed_at,
                    approvers,
                });
            }

            if is_last_page {
                return Ok(approvals);
            }

            let next_start = start
                .checked_add(page_len)
                .ok_or(ApprovalFetchError::Source(SourceError::PaginationGap))?;
            if next_start <= start {
                return Err(ApprovalFetchError::Source(SourceError::PaginationGap));
            }
            start = next_start;
        }
    }

    /// Reads remote pull/merge request links via `GET /rest/api/3/issue/{issue_key}/remotelink`.
    /// Fails closed on HTTP 404 (`SourceError::Unavailable`) and distinguishes Jira's HTTP 403
    /// "issue linking is disabled" response from scope denial; kept URLs are sanitized to `https`
    /// with no userinfo, query, or fragment.
    pub async fn issue_remote_links(
        &self,
        auth: &header::HeaderValue,
        issue_key: &str,
        deadline: Instant,
    ) -> Result<Vec<LinkedPullRequest>, RemoteLinksFetchError> {
        if !valid_issue_key(issue_key) {
            return Err(RemoteLinksFetchError::Source(SourceError::InvalidResponse));
        }
        let url = self
            .gateway_url(&["rest", "api", "3", "issue", issue_key, "remotelink"])
            .map_err(RemoteLinksFetchError::Source)?;
        let bytes = match self.fetch_get(url, auth, deadline).await {
            Ok(bytes) => bytes,
            Err(FetchError::NotFound) => {
                return Err(RemoteLinksFetchError::Source(SourceError::Unavailable));
            }
            Err(FetchError::Authentication) => {
                return Err(RemoteLinksFetchError::Source(SourceError::Authentication));
            }
            Err(FetchError::ScopeDenied { body }) => {
                if body.as_deref().is_some_and(is_issue_linking_disabled_403) {
                    return Err(RemoteLinksFetchError::IssueLinkingDisabled);
                }
                return Err(RemoteLinksFetchError::Source(SourceError::ScopeDenied));
            }
            Err(FetchError::RateLimited) => {
                return Err(RemoteLinksFetchError::Source(SourceError::RateLimited));
            }
            Err(FetchError::ResponseTooLarge) => {
                return Err(RemoteLinksFetchError::Source(SourceError::ResponseTooLarge));
            }
            Err(FetchError::Unavailable) => {
                return Err(RemoteLinksFetchError::Source(SourceError::Unavailable));
            }
        };
        let raw_links: Vec<RawRemoteLink> = serde_json::from_slice(&bytes)
            .map_err(|_| RemoteLinksFetchError::Source(SourceError::InvalidResponse))?;
        let mut by_url: BTreeMap<String, Option<String>> = BTreeMap::new();
        for link in raw_links {
            let Some(object) = link.object else {
                continue;
            };
            let Some(raw_url) = object.url.as_deref() else {
                continue;
            };
            if let Some(clean_url) = sanitize_pr_url(raw_url) {
                let title = object
                    .title
                    .map(|text| text.trim().to_owned())
                    .filter(|text| !text.is_empty());
                by_url.entry(clean_url).or_insert(title);
            }
        }
        Ok(by_url
            .into_iter()
            .map(|(url, title)| LinkedPullRequest { url, title })
            .collect())
    }
}
