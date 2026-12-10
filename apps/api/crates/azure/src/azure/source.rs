//! Reads Azure Resource Manager over REST JSON. Every request is a read: GET against Resource
//! Manager, or a read-only Azure Resource Graph query (`Microsoft.ResourceGraph/resources/read`)
//! scoped to one subscription.

use std::{
    collections::HashSet,
    future::Future,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use chrono::{
    DateTime, Datelike, NaiveDateTime, Utc,
    format::{Parsed, StrftimeItems},
};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::{StatusCode, header};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::connector_contract::{CoverageReason, schedule::LEASE_SECONDS};

pub const RESOURCE_MANAGER: &str = "https://management.azure.com";
/// Microsoft Graph v1.0 in the public cloud.
pub const GRAPH: &str = "https://graph.microsoft.com/v1.0";
/// Azure Resource Graph REST API version (audited IAN-387 research, 6 December 2026).
pub const RESOURCE_GRAPH_API: &str = "2024-04-01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// The identity lacks a role or permission at this scope (HTTP 403 with a documented Azure
    /// RBAC authorization code such as `AuthorizationFailed`).
    PermissionDenied,
    /// The bearer token expired, was invalid or was refused by Azure Resource Manager (HTTP 401
    /// or documented token error codes such as `ExpiredAuthenticationToken`). Not a missing
    /// permission.
    CredentialExpired,
    /// The Azure resource provider is not registered in the subscription.
    ProviderNotRegistered,
    /// The subscription or resource does not exist or is not visible to the identity.
    NotFound,
    RateLimited,
    /// A listing repeated a next link or skip token, so later pages could not be read.
    PaginationGap,
    Unavailable,
}

impl SourceError {
    pub(crate) fn reason(self) -> CoverageReason {
        match self {
            Self::PermissionDenied => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::CredentialExpired
            | Self::ProviderNotRegistered
            | Self::NotFound
            | Self::Unavailable => CoverageReason::SourceUnavailable,
        }
    }

    /// Plain words for the evidence record.
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::PermissionDenied => "the identity lacks a permission at this scope",
            Self::CredentialExpired => {
                "the Azure credential or bearer token expired or was invalid"
            }
            Self::ProviderNotRegistered => {
                "the Azure resource provider is not registered in the subscription"
            }
            Self::NotFound => "the subscription or resource was not found",
            Self::RateLimited => "Azure limited the requests",
            Self::PaginationGap => "a listing could not be read to its last page",
            Self::Unavailable => "Azure could not be reached",
        }
    }
}

/// One read against Azure Resource Manager. Tests replace it with recorded responses.
pub trait Fetch: Sync {
    fn get(&self, url: String) -> impl Future<Output = Result<Value, SourceError>> + Send;

    /// One read-only Azure Resource Graph query (`POST /providers/Microsoft.ResourceGraph/resources`).
    fn post_resource_graph(
        &self,
        body: Value,
    ) -> impl Future<Output = Result<Value, SourceError>> + Send {
        let _ = body;
        async { Err(SourceError::Unavailable) }
    }

    /// One read against Microsoft Graph v1.0 (`GET https://graph.microsoft.com/v1.0/...`).
    fn get_graph(&self, url: String) -> impl Future<Output = Result<Value, SourceError>> + Send {
        let _ = url;
        async { Err(SourceError::Unavailable) }
    }

    /// Extends the client's per-lease request deadline after a lease renewal. Recorded test
    /// fixtures have no wall-clock deadline and inherit this no-op default.
    fn renew_deadline(&self) {}
}

/// Documented Azure ARM / OAuth token error codes (credential problem, never missing permission).
const CREDENTIAL_ERROR_CODES: &[&str] = &[
    "ExpiredAuthenticationToken",
    "InvalidAuthenticationToken",
    "InvalidAuthenticationTokenTenant",
    "InvalidAuthenticationTokenAudience",
    "AuthenticationFailed",
    "InvalidToken",
    "invalid_grant",
    "invalid_token",
    "expired_token",
];

/// Documented Azure ARM RBAC authorization refusal codes.
const PERMISSION_DENIED_CODES: &[&str] = &[
    "AuthorizationFailed",
    "LinkedAuthorizationFailed",
    "AuthorizationPermissionDenied",
    "ForbiddenByRbac",
    "InsufficientPermissions",
];

/// Documented Azure ARM codes indicating a resource provider is not registered in the subscription.
const PROVIDER_NOT_REGISTERED_CODES: &[&str] = &[
    "MissingSubscriptionRegistration",
    "SubscriptionNotRegistered",
    "InvalidResourceNamespace",
];

/// Documented Azure ARM not-found codes.
const NOT_FOUND_CODES: &[&str] = &[
    "ResourceNotFound",
    "ResourceGroupNotFound",
    "SubscriptionNotFound",
    "ParentResourceNotFound",
    "VaultNotFound",
    "ImmutabilityPolicyNotFound",
    "ContainerNotFound",
    "NotFound",
];

/// Documented Azure ARM throttling codes.
const RATE_LIMIT_CODES: &[&str] = &["TooManyRequests", "Throttled", "RequestThrottled"];

fn matches_any(code: &str, known: &[&str]) -> bool {
    known
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(code))
}

fn error_code(body: &Value) -> Option<&str> {
    body["error"]["code"]
        .as_str()
        .or_else(|| body["error"].as_str())
        .map(str::trim)
        .filter(|code| !code.is_empty())
}

/// Classifies an Azure Resource Manager error response by HTTP status and documented ARM error
/// code. An expired or invalid credential is never classified as a missing permission, and an
/// unknown error code never grants permission or counts as a documented not-found.
pub(crate) fn classify(status: StatusCode, body: &Value) -> SourceError {
    if let Some(code) = error_code(body) {
        if matches_any(code, CREDENTIAL_ERROR_CODES) {
            return SourceError::CredentialExpired;
        }
        if matches_any(code, PROVIDER_NOT_REGISTERED_CODES) {
            return SourceError::ProviderNotRegistered;
        }
        if matches_any(code, RATE_LIMIT_CODES) {
            return SourceError::RateLimited;
        }
        if status == StatusCode::FORBIDDEN && matches_any(code, PERMISSION_DENIED_CODES) {
            return SourceError::PermissionDenied;
        }
        if status == StatusCode::NOT_FOUND && matches_any(code, NOT_FOUND_CODES) {
            return SourceError::NotFound;
        }
    }
    match status {
        StatusCode::UNAUTHORIZED => SourceError::CredentialExpired,
        StatusCode::TOO_MANY_REQUESTS => SourceError::RateLimited,
        _ => SourceError::Unavailable,
    }
}

/// Documented Microsoft Graph token error codes (credential problem, never missing permission).
const GRAPH_CREDENTIAL_ERROR_CODES: &[&str] = &[
    "InvalidAuthenticationToken",
    "ExpiredAuthenticationToken",
    "TokenExpired",
    "Authentication_ExpiredToken",
    "Unauthenticated",
    "InvalidToken",
    "LifetimeValidationFailed",
];

/// Documented Microsoft Graph throttling codes.
const GRAPH_RATE_LIMIT_CODES: &[&str] = &["TooManyRequests", "ActivityLimitReached"];

/// Documented Microsoft Graph not-found codes.
const GRAPH_NOT_FOUND_CODES: &[&str] = &[
    "Request_ResourceNotFound",
    "ResourceNotFound",
    "ItemNotFound",
    "NotFound",
];

/// Documented Microsoft Graph authorization refusal codes.
const GRAPH_PERMISSION_DENIED_CODES: &[&str] = &[
    "Authorization_RequestDenied",
    "AccessDenied",
    "ErrorAccessDenied",
    "Forbidden",
    "InsufficientPermissions",
    "AuthorizationFailed",
    "Request_ResourceAccessDenied",
];

/// Classifies a Microsoft Graph v1.0 error response by HTTP status and documented error code.
/// Expired or invalid tokens are never classified as missing permissions, and unknown 403 or 404
/// codes stay `Unavailable` rather than masquerading as `PermissionDenied` or `NotFound`.
pub(crate) fn classify_graph(status: StatusCode, body: &Value) -> SourceError {
    let code = error_code(body);
    if code.is_some_and(|code| matches_any(code, GRAPH_CREDENTIAL_ERROR_CODES)) {
        return SourceError::CredentialExpired;
    }
    if code.is_some_and(|code| matches_any(code, GRAPH_RATE_LIMIT_CODES)) {
        return SourceError::RateLimited;
    }
    match status {
        StatusCode::UNAUTHORIZED => SourceError::CredentialExpired,
        StatusCode::FORBIDDEN => match code {
            None => SourceError::PermissionDenied,
            Some(code) if matches_any(code, GRAPH_PERMISSION_DENIED_CODES) => {
                SourceError::PermissionDenied
            }
            Some(_) => SourceError::Unavailable,
        },
        StatusCode::TOO_MANY_REQUESTS => SourceError::RateLimited,
        StatusCode::NOT_FOUND => match code {
            None => SourceError::NotFound,
            Some(code) if matches_any(code, GRAPH_NOT_FOUND_CODES) => SourceError::NotFound,
            Some(code) if matches_any(code, GRAPH_PERMISSION_DENIED_CODES) => {
                SourceError::PermissionDenied
            }
            Some(_) => SourceError::Unavailable,
        },
        _ => SourceError::Unavailable,
    }
}

/// Parses an HTTP `Retry-After` header value: delay-seconds or an RFC 9110 HTTP-date
/// (IMF-fixdate, ANSI C `asctime()`, or obsolete RFC 850 with a 50-year sliding window).
/// Delay-seconds that overflow `u64` saturate to `Duration::MAX` so deadline checks refuse
/// them immediately rather than falling back to short backoff. A date at or before `now`
/// returns `Duration::ZERO`.
///
/// References:
/// - RFC 9110 §10.2.3: <https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3>
/// - Azure Resource Manager throttling: <https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/request-limits-and-throttling>
/// - Microsoft Graph throttling: <https://learn.microsoft.com/en-us/graph/throttling>
pub(crate) fn retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(
            value
                .parse::<u64>()
                .map_or(Duration::MAX, Duration::from_secs),
        );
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
    let items = StrftimeItems::new("%A, %d-%b-%y %H:%M:%S GMT");
    let mut parsed = Parsed::new();
    chrono::format::parse(&mut parsed, value, items).ok()?;
    let yy = parsed.year_mod_100?;
    let mut year = now
        .year()
        .checked_sub(now.year().rem_euclid(100))?
        .checked_add(yy)?;
    if year > now.year().saturating_add(50) {
        year = year.checked_sub(100)?;
    } else if year < now.year().saturating_sub(49) {
        year = year.checked_add(100)?;
    }
    parsed.year = Some(year);
    parsed.year_div_100 = None;
    parsed.year_mod_100 = None;
    let date = parsed.to_naive_date().ok()?;
    let time = parsed.to_naive_time().ok()?;
    Some(date.and_time(time).and_utc())
}

/// Validates that `url` targets `prod_origin` (enforcing exact host isolation in production),
/// or rewrites `{prod_origin}/` to `{override_origin}/` (and accepts loopback `{override_origin}/`
/// pagination links) when a test origin override is configured.
fn resolve_url(
    url: &str,
    prod_origin: &str,
    override_origin: Option<&str>,
) -> Result<String, SourceError> {
    let prod_prefix = format!("{prod_origin}/");
    match override_origin {
        None => url
            .starts_with(&prod_prefix)
            .then(|| url.to_owned())
            .ok_or(SourceError::Unavailable),
        Some("") => Err(SourceError::Unavailable),
        Some(origin) => {
            if let Some(rest) = url.strip_prefix(&prod_prefix) {
                Ok(format!("{origin}/{rest}"))
            } else if url.starts_with(&format!("{origin}/")) {
                Ok(url.to_owned())
            } else {
                Err(SourceError::Unavailable)
            }
        }
    }
}

/// Azure Resource Manager with a short-lived bearer token, plus an optional Microsoft Graph token.
pub struct Arm {
    client: reqwest::Client,
    token: String,
    graph_token: Result<String, super::auth::AuthError>,
    deadline: Mutex<Instant>,
    arm_origin: Option<String>,
    graph_origin: Option<String>,
    backoff_unit: Duration,
    fixed_now: Option<DateTime<Utc>>,
}

impl Arm {
    /// One lease's run deadline from now, matching the schedule's `LEASE_SECONDS` budget.
    fn run_deadline() -> Instant {
        Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
    }

    pub fn new(client: reqwest::Client, token: String) -> Self {
        Self::with_graph(client, token, Err(super::auth::AuthError::Refused))
    }

    pub fn with_graph(
        client: reqwest::Client,
        token: String,
        graph_token: Result<String, super::auth::AuthError>,
    ) -> Self {
        Self {
            client,
            token,
            graph_token,
            deadline: Mutex::new(Self::run_deadline()),
            arm_origin: None,
            graph_origin: None,
            backoff_unit: BACKOFF_UNIT,
            fixed_now: None,
        }
    }

    /// Sets the deadline that caps retries and HTTP waits on this client.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_deadline(self, deadline: Instant) -> Self {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner) = deadline;
        self
    }

    /// Rewrites `RESOURCE_MANAGER/` requests to a loopback origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_arm_origin(mut self, origin: &str) -> Self {
        self.arm_origin = Some(origin.trim_end_matches('/').to_owned());
        self
    }

    /// Rewrites `GRAPH/` requests to a loopback origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_graph_origin(mut self, origin: &str) -> Self {
        self.graph_origin = Some(origin.trim_end_matches('/').to_owned());
        self
    }

    /// Overrides the exponential backoff base unit for synthetic HTTP tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    /// Fixes the wall-clock timestamp used to evaluate HTTP-date `Retry-After` headers in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_now(mut self, now: DateTime<Utc>) -> Self {
        self.fixed_now = Some(now);
        self
    }

    fn now(&self) -> DateTime<Utc> {
        self.fixed_now.unwrap_or_else(Utc::now)
    }

    fn arm_base(&self) -> &str {
        self.arm_origin.as_deref().unwrap_or(RESOURCE_MANAGER)
    }

    fn deadline(&self) -> Instant {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Executes one read-only HTTP request, retrying HTTP `429 Too Many Requests` honouring
    /// `Retry-After` (or bounded exponential backoff when `Retry-After` is absent, invalid,
    /// zero, or in the past) within the client's run deadline and `BACKOFF_DOUBLINGS` retry
    /// bound.
    async fn send_with_retry(
        &self,
        mut build_request: impl FnMut() -> reqwest::RequestBuilder,
        classify_error: fn(StatusCode, &Value) -> SourceError,
    ) -> Result<Value, SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        let deadline = self.deadline();
        loop {
            if Instant::now() >= deadline {
                return Err(if rate_limited {
                    SourceError::RateLimited
                } else {
                    SourceError::Unavailable
                });
            }
            let response = match tokio::time::timeout_at(deadline, build_request().send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) => {
                    return Err(if rate_limited {
                        SourceError::RateLimited
                    } else {
                        SourceError::Unavailable
                    });
                }
            };
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                rate_limited = true;
                if retries > BACKOFF_DOUBLINGS {
                    return Err(SourceError::RateLimited);
                }
                let wait = response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| retry_after(value, self.now()))
                    .filter(|wait| !wait.is_zero())
                    .unwrap_or_else(|| self.backoff_unit.saturating_mul(2u32.pow(retries)));
                drop(response);
                match Instant::now().checked_add(wait) {
                    Some(resume) if resume < deadline => {}
                    _ => return Err(SourceError::RateLimited),
                }
                tokio::time::sleep(wait).await;
                retries += 1;
                continue;
            }
            let bytes = match tokio::time::timeout_at(deadline, response.bytes()).await {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) => {
                    return Err(if rate_limited {
                        SourceError::RateLimited
                    } else {
                        SourceError::Unavailable
                    });
                }
            };
            let body: Value = if bytes.iter().all(u8::is_ascii_whitespace) {
                Value::Null
            } else {
                match serde_json::from_slice(&bytes) {
                    Ok(body) => body,
                    Err(_) => return Err(SourceError::Unavailable),
                }
            };
            if !status.is_success() {
                return Err(classify_error(status, &body));
            }
            return if body.is_object() {
                Ok(body)
            } else {
                Err(SourceError::Unavailable)
            };
        }
    }
}

impl Fetch for Arm {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        // A next link names its own host; only Resource Manager receives the token.
        let resolved = resolve_url(&url, RESOURCE_MANAGER, self.arm_origin.as_deref())?;
        self.send_with_retry(
            || self.client.get(&resolved).bearer_auth(&self.token),
            classify,
        )
        .await
    }

    async fn post_resource_graph(&self, body: Value) -> Result<Value, SourceError> {
        let valid_subscriptions = body["subscriptions"]
            .as_array()
            .is_some_and(|subs| !subs.is_empty());
        let valid_query = body["query"]
            .as_str()
            .is_some_and(|query| !query.trim().is_empty());
        if !valid_subscriptions || !valid_query {
            return Err(SourceError::Unavailable);
        }
        let url = format!(
            "{}/providers/Microsoft.ResourceGraph/resources?api-version={RESOURCE_GRAPH_API}",
            self.arm_base()
        );
        self.send_with_retry(
            || self.client.post(&url).bearer_auth(&self.token).json(&body),
            classify,
        )
        .await
    }

    async fn get_graph(&self, url: String) -> Result<Value, SourceError> {
        // Only Microsoft Graph receives the Graph token; enforce host isolation strictly before
        // inspecting the token error or run deadline.
        let resolved = resolve_url(&url, GRAPH, self.graph_origin.as_deref())?;
        let token = match &self.graph_token {
            Ok(token) => token,
            Err(super::auth::AuthError::Unavailable) => return Err(SourceError::Unavailable),
            Err(super::auth::AuthError::Unreadable) => return Err(SourceError::CredentialExpired),
            Err(super::auth::AuthError::Refused) => return Err(SourceError::PermissionDenied),
        };
        self.send_with_retry(
            || self.client.get(&resolved).bearer_auth(token),
            classify_graph,
        )
        .await
    }

    fn renew_deadline(&self) {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner) = Self::run_deadline();
    }
}

/// What a listing returned and what it could not read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listing {
    pub items: Vec<Value>,
    pub gap: Option<SourceError>,
}

/// Reads a listing to its last page by following `nextLink`. A repeated link ends it with a
/// pagination gap, and a page without a `"value"` array ends it with `SourceError::Unavailable`.
pub async fn list_all(fetch: &impl Fetch, url: String) -> Listing {
    let mut listing = Listing::default();
    let mut seen = HashSet::new();
    let mut next = Some(url);
    while let Some(url) = next.take() {
        if !seen.insert(url.clone()) {
            listing.gap = Some(SourceError::PaginationGap);
            break;
        }
        match fetch.get(url).await {
            Ok(page) => {
                let Some(items) = page["value"].as_array() else {
                    listing.gap = Some(SourceError::Unavailable);
                    break;
                };
                listing.items.extend(items.iter().cloned());
                next = page["nextLink"]
                    .as_str()
                    .filter(|link| !link.is_empty())
                    .map(str::to_owned);
            }
            Err(error) => {
                listing.gap = Some(error);
                break;
            }
        }
    }
    listing
}

fn result_truncated(page: &Value) -> bool {
    page["resultTruncated"] == Value::Bool(true)
        || page["resultTruncated"]
            .as_str()
            .is_some_and(|raw| raw.trim().eq_ignore_ascii_case("true"))
}

/// Reads an Azure Resource Graph query for one subscription to its last page by following
/// `$skipToken`. A repeated token or a `resultTruncated` response without `$skipToken` ends it
/// with a pagination gap.
pub async fn query_resource_graph(
    fetch: &impl Fetch,
    subscription_id: &str,
    query: &str,
) -> Listing {
    let mut listing = Listing::default();
    let mut seen_tokens = HashSet::new();
    let mut skip_token: Option<String> = None;
    loop {
        let options = match &skip_token {
            Some(token) => json!({ "resultFormat": "objectArray", "$skipToken": token }),
            None => json!({ "resultFormat": "objectArray" }),
        };
        let body = json!({
            "subscriptions": [subscription_id],
            "query": query,
            "options": options
        });
        match fetch.post_resource_graph(body).await {
            Ok(page) => {
                let Some(items) = page["data"].as_array() else {
                    listing.gap = Some(SourceError::Unavailable);
                    break;
                };
                listing.items.extend(items.iter().cloned());
                match page["$skipToken"]
                    .as_str()
                    .filter(|token| !token.is_empty())
                {
                    None => {
                        if result_truncated(&page) {
                            listing.gap = Some(SourceError::PaginationGap);
                        }
                        break;
                    }
                    Some(token) if !seen_tokens.insert(token.to_owned()) => {
                        listing.gap = Some(SourceError::PaginationGap);
                        break;
                    }
                    Some(token) => skip_token = Some(token.to_owned()),
                }
            }
            Err(error) => {
                listing.gap = Some(error);
                break;
            }
        }
    }
    listing
}

#[cfg(test)]
mod rate_limit_tests;
