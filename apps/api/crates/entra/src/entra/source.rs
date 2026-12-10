//! Reads Microsoft Graph v1.0 over REST JSON. Every request is a GET: the connector has no way to
//! send anything else.

use std::{
    collections::HashSet,
    convert::Infallible,
    future::Future,
    sync::{Mutex, PoisonError},
    time::Duration,
};

use chrono::{
    DateTime, Datelike, NaiveDateTime, Utc,
    format::{Parsed, StrftimeItems},
};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::{StatusCode, Url, header};
use serde_json::Value;
use tokio::time::Instant;

use crate::connector_contract::{CoverageReason, schedule::LEASE_SECONDS};

/// Microsoft Graph v1.0 in the public cloud.
pub const GRAPH: &str = "https://graph.microsoft.com/v1.0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// Graph answered 403 for a missing permission or missing licence
    /// (<https://learn.microsoft.com/en-us/graph/errors>), so the two cannot be told apart from
    /// the answer alone.
    Refused,
    /// Graph answered 401 or a token-expiry/invalid-token error code: an authentication/credential
    /// problem, never a missing permission or missing licence.
    Unauthorized,
    /// The object does not exist or is not visible to the app.
    NotFound,
    RateLimited,
    /// A listing repeated a next link, or gave one that is not a Microsoft Graph address, so
    /// later pages could not be read.
    PaginationGap,
    Unavailable,
    /// Microsoft Entra ID gave the app registration no token, so nothing was asked.
    NoToken,
}

impl SourceError {
    pub(crate) fn reason(self) -> CoverageReason {
        match self {
            Self::Refused | Self::NoToken => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::Unauthorized | Self::NotFound | Self::Unavailable => {
                CoverageReason::SourceUnavailable
            }
        }
    }
}

/// One GET against Microsoft Graph. Tests replace it with recorded responses.
pub trait Fetch: Sync {
    fn get(&self, url: String) -> impl Future<Output = Result<Value, SourceError>> + Send;

    /// Extends the client's per-lease request deadline after a lease renewal. Recorded test
    /// fixtures have no wall-clock deadline and inherit this no-op default.
    fn renew_deadline(&self) {}
}

fn graph_error_codes(body: Option<&Value>) -> Vec<&str> {
    let mut codes = Vec::new();
    let mut current = body.and_then(|value| value.get("error"));
    while let Some(obj) = current.and_then(Value::as_object) {
        if let Some(code) = obj
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("code"))
            .and_then(|(_, value)| value.as_str())
            .map(str::trim)
            .filter(|code| !code.is_empty())
        {
            codes.push(code);
        }
        current = obj
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("innererror"))
            .map(|(_, value)| value);
    }
    codes
}

fn is_expired_or_invalid_token_code(code: &str) -> bool {
    [
        "InvalidAuthenticationToken",
        "ExpiredAuthenticationToken",
        "TokenExpired",
        "Authentication_ExpiredToken",
        "Unauthenticated",
        "InvalidToken",
        "LifetimeValidationFailed",
    ]
    .iter()
    .any(|candidate| candidate.eq_ignore_ascii_case(code))
}

fn is_permission_or_licence_refusal_code(code: &str) -> bool {
    [
        "Authorization_RequestDenied",
        "AccessDenied",
        "ErrorAccessDenied",
        "Forbidden",
        "InsufficientPermissions",
        "AuthorizationFailed",
        "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
        "Authentication_RequestFromUnsupportedUserRole",
        "AadPremiumLicenseRequired",
        "Request_ResourceAccessDenied",
        "BackupRestoreForbidden",
        "TenantNotEnabledForBackupRestore",
        "LicenseRequired",
        "TenantNotProvisioned",
        "NotAllowed",
    ]
    .iter()
    .any(|candidate| candidate.eq_ignore_ascii_case(code))
}

fn is_not_found_code(code: &str) -> bool {
    [
        "Request_ResourceNotFound",
        "ResourceNotFound",
        "ItemNotFound",
        "NotFound",
    ]
    .iter()
    .any(|candidate| candidate.eq_ignore_ascii_case(code))
}

fn is_rate_limit_code(code: &str) -> bool {
    ["TooManyRequests", "ActivityLimitReached"]
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(code))
}

/// Classifies a Microsoft Graph error response by HTTP status alone.
#[cfg(test)]
pub(crate) fn classify(status: StatusCode) -> SourceError {
    classify_response(status, None)
}

/// Classifies a Microsoft Graph error response using both HTTP status and `error.code` (including
/// nested `error.innerError` objects). Expired or invalid access tokens (`401` or token-expiry
/// error codes) and rate-limit codes stay distinct from permission/licence refusals; HTTP `402`
/// and `403`, as well as `400`/`404` carrying licence or permission refusal codes, classify as
/// `Refused` (failing closed as `MissingPermission`/`OutOfLicence`), while unknown `404` error
/// codes stay `Unavailable` so they never masquerade as `NotFound`.
pub(crate) fn classify_response(status: StatusCode, body: Option<&Value>) -> SourceError {
    let codes = graph_error_codes(body);
    if codes.iter().copied().any(is_expired_or_invalid_token_code) {
        return SourceError::Unauthorized;
    }
    if codes.iter().copied().any(is_rate_limit_code) {
        return SourceError::RateLimited;
    }
    match status {
        StatusCode::UNAUTHORIZED => SourceError::Unauthorized,
        StatusCode::PAYMENT_REQUIRED | StatusCode::FORBIDDEN => SourceError::Refused,
        StatusCode::BAD_REQUEST => {
            if codes
                .iter()
                .copied()
                .any(is_permission_or_licence_refusal_code)
            {
                SourceError::Refused
            } else {
                SourceError::Unavailable
            }
        }
        StatusCode::NOT_FOUND => {
            if codes
                .iter()
                .copied()
                .any(is_permission_or_licence_refusal_code)
            {
                SourceError::Refused
            } else if codes.is_empty() || codes.iter().copied().any(is_not_found_code) {
                SourceError::NotFound
            } else {
                SourceError::Unavailable
            }
        }
        StatusCode::TOO_MANY_REQUESTS => SourceError::RateLimited,
        _ => SourceError::Unavailable,
    }
}

/// Microsoft Graph `Prefer` header value opting into evolvable enum members (such as
/// `restoreSessionStatus::failed`, `protectionPolicyStatus::offboardRequested`/`offboarded`,
/// `alertSeverity`/`alertStatus`/`serviceSource`, and `auditLogQueryStatus`/`auditLogRecordType`)
/// instead of the `unknownFutureValue` sentinel.
/// Source: <https://learn.microsoft.com/en-us/graph/best-practices-concept#handling-future-members-in-evolvable-enumerations>
pub(crate) const PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS: &str = "include-unknown-enum-members";

/// Parses and normalizes a Microsoft Graph v1.0 URL, enforcing `https`, exact
/// `graph.microsoft.com` host on the default port, no userinfo, and a normalized path strictly
/// beneath `/v1.0/` (rejecting `..` path traversal out of `/v1.0/`).
pub(crate) fn parse_graph_v1_url(raw: &str) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some("graph.microsoft.com")
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let path = url.path();
    (path.starts_with("/v1.0/") && path.len() > "/v1.0/".len()).then_some(url)
}

/// Whether a Microsoft Graph v1.0 request targets a route that uses evolvable enumerations
/// (`/v1.0/solutions/backupRestore`, `/v1.0/security/alerts_v2`,
/// `/v1.0/security/auditLog/queries`, or `/v1.0/identityProtection/riskDetections`, including any
/// sub-resource or pagination link beneath them).
pub(crate) fn needs_unknown_enum_members_header(url: &str) -> bool {
    let Some(parsed) = parse_graph_v1_url(url) else {
        return false;
    };
    let Some(sub) = parsed.path().strip_prefix("/v1.0") else {
        return false;
    };
    let sub = sub.to_ascii_lowercase();
    [
        "/solutions/backuprestore",
        "/security/alerts_v2",
        "/security/auditlog/queries",
        "/identityprotection/riskdetections",
    ]
    .iter()
    .any(|prefix| {
        sub.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Parses an HTTP `Retry-After` header value: delay-seconds or an RFC 9110 HTTP-date
/// (IMF-fixdate, ANSI C `asctime()`, or obsolete RFC 850 with a 50-year sliding window).
/// Delay-seconds that overflow `u64` saturate to `Duration::MAX` so deadline checks refuse
/// them immediately rather than falling back to short backoff. A date at or before `now`
/// returns `Duration::ZERO`.
///
/// References:
/// - RFC 9110 §10.2.3: <https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3>
/// - Microsoft Graph throttling: <https://learn.microsoft.com/en-us/graph/throttling>
/// - Microsoft Graph throttling limits (global ceiling 130,000 req/10s):
///   <https://learn.microsoft.com/en-us/graph/throttling-limits>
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

/// Microsoft Graph with a short-lived bearer token, honoring HTTP 429 `Retry-After` within the
/// run's lease deadline and `BACKOFF_DOUBLINGS` retry bound (following Microsoft Graph throttling
/// guidance, global ceiling 130,000 req/10s: <https://learn.microsoft.com/en-us/graph/throttling-limits>).
pub struct Graph {
    client: reqwest::Client,
    token: String,
    deadline: Mutex<Instant>,
    graph_origin: Option<String>,
    backoff_unit: Duration,
}

impl Graph {
    /// One lease's run deadline from now, matching the schedule's `LEASE_SECONDS` budget.
    pub fn run_deadline() -> Instant {
        Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
    }

    pub fn new(client: reqwest::Client, token: String) -> Self {
        Self {
            client,
            token,
            deadline: Mutex::new(Self::run_deadline()),
            graph_origin: None,
            backoff_unit: BACKOFF_UNIT,
        }
    }

    /// Sets the deadline that caps retries and HTTP waits on this client.
    pub fn with_deadline(self, deadline: Instant) -> Self {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner) = deadline;
        self
    }

    /// Rewrites validated `https://graph.microsoft.com/v1.0/...` requests to a loopback origin in
    /// synthetic HTTP tests while keeping strict Graph v1.0 URL validation intact.
    #[cfg(test)]
    pub(crate) fn with_graph_origin(mut self, origin: &str) -> Self {
        self.graph_origin = Some(origin.trim_end_matches('/').to_owned());
        self
    }

    /// Overrides the exponential backoff base unit for synthetic HTTP tests.
    #[cfg(test)]
    pub(crate) fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn deadline(&self) -> Instant {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Builds one GET request against Microsoft Graph v1.0, rejecting non-Graph hosts and adding
    /// `Prefer: include-unknown-enum-members` on routes with evolvable enumerations.
    pub(crate) fn build_request(&self, url: &str) -> Result<reqwest::Request, SourceError> {
        // A next link names its own host; only Microsoft Graph receives the token.
        let parsed = parse_graph_v1_url(url).ok_or(SourceError::Unavailable)?;
        let add_prefer = needs_unknown_enum_members_header(parsed.as_str());
        let target = match self.graph_origin.as_deref() {
            None => parsed,
            Some("") => return Err(SourceError::Unavailable),
            Some(origin) => {
                let mut rewritten = format!("{origin}{}", parsed.path());
                if let Some(query) = parsed.query() {
                    rewritten.push('?');
                    rewritten.push_str(query);
                }
                Url::parse(&rewritten).map_err(|_| SourceError::Unavailable)?
            }
        };
        let mut request = self.client.get(target).bearer_auth(&self.token);
        if add_prefer {
            request = request.header("Prefer", PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS);
        }
        request.build().map_err(|_| SourceError::Unavailable)
    }
}

impl Fetch for Graph {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        // Enforce strict Graph v1.0 host isolation before checking deadline or sending anything.
        let _ = parse_graph_v1_url(&url).ok_or(SourceError::Unavailable)?;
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
            let request = self.build_request(&url)?;
            let response =
                match tokio::time::timeout_at(deadline, self.client.execute(request)).await {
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
                    .and_then(|value| retry_after(value, Utc::now()))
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
            let body: Option<Value> = serde_json::from_slice(&bytes).ok();
            if !status.is_success() {
                return Err(classify_response(status, body.as_ref()));
            }
            return match body {
                Some(body) if body.is_object() => Ok(body),
                _ => Err(SourceError::Unavailable),
            };
        }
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

/// Reads a listing to its last page by following `@odata.nextLink`, invoking `before_next_page`
/// before fetching each subsequent page so long-running listings can renew a run lease or stop
/// early when the run is closed or disconnected.
pub(crate) async fn list_all_with_lease<E, F, Fut>(
    fetch: &impl Fetch,
    url: String,
    mut before_next_page: F,
) -> Result<Listing, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), E>>,
{
    let Some(initial) = parse_graph_v1_url(&url) else {
        return Ok(Listing {
            items: Vec::new(),
            gap: Some(SourceError::Unavailable),
        });
    };
    let mut listing = Listing::default();
    let mut seen = HashSet::new();
    let mut next = Some(String::from(initial));
    let mut first_page = true;
    while let Some(url) = next.take() {
        if !seen.insert(url.clone()) {
            listing.gap = Some(SourceError::PaginationGap);
            break;
        }
        if !first_page {
            before_next_page().await?;
        }
        first_page = false;
        match fetch.get(url).await {
            Ok(page) => {
                let Some(items) = page["value"].as_array() else {
                    listing.gap = Some(SourceError::Unavailable);
                    break;
                };
                listing.items.extend(items.iter().cloned());
                match page.get("@odata.nextLink") {
                    None | Some(Value::Null) => {}
                    Some(Value::String(link)) => match parse_graph_v1_url(link) {
                        Some(parsed) => {
                            next = Some(String::from(parsed));
                        }
                        None => {
                            listing.gap = Some(SourceError::PaginationGap);
                            break;
                        }
                    },
                    Some(_) => {
                        listing.gap = Some(SourceError::PaginationGap);
                        break;
                    }
                }
            }
            Err(error) => {
                listing.gap = Some(error);
                break;
            }
        }
    }
    Ok(listing)
}

/// Reads a listing to its last page by following `@odata.nextLink`. A next link that repeats an
/// earlier page, is not text, or is not a Microsoft Graph address ends it with a pagination gap,
/// never as the last page. A page without a `value` array is an invalid answer, never an empty
/// page. The items of the pages read before a gap are kept.
pub async fn list_all(fetch: &impl Fetch, url: String) -> Listing {
    match list_all_with_lease(fetch, url, || async { Ok::<(), Infallible>(()) }).await {
        Ok(listing) => listing,
        Err(never) => match never {},
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use reqwest::StatusCode;
    use serde_json::{Value, json};

    use super::{
        Fetch, GRAPH, Graph, PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS, SourceError, classify,
        classify_response, list_all, needs_unknown_enum_members_header,
    };
    use crate::connector_contract::CoverageReason;

    struct StaticFetch(HashMap<String, Result<Value, SourceError>>);

    impl Fetch for StaticFetch {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            self.0
                .get(&url)
                .cloned()
                .unwrap_or(Err(SourceError::NotFound))
        }
    }

    #[test]
    fn forbidden_classifies_as_refused_unless_token_or_rate_limit_code() {
        assert_eq!(classify(StatusCode::FORBIDDEN), SourceError::Refused);
        for code in [
            "AccessDenied",
            "Authorization_RequestDenied",
            "ErrorAccessDenied",
            "LicenseRequired",
            "TenantNotProvisioned",
        ] {
            let body = json!({ "error": { "code": code } });
            assert_eq!(
                classify_response(StatusCode::FORBIDDEN, Some(&body)),
                SourceError::Refused,
                "403 {code}"
            );
        }
        let expired = json!({ "error": { "code": "InvalidAuthenticationToken" } });
        assert_eq!(
            classify_response(StatusCode::FORBIDDEN, Some(&expired)),
            SourceError::Unauthorized
        );
    }

    #[test]
    fn not_found_distinguishes_resource_not_found_licence_refusal_and_unknown_codes() {
        assert_eq!(classify(StatusCode::NOT_FOUND), SourceError::NotFound);
        for code in [
            "Request_ResourceNotFound",
            "ResourceNotFound",
            "ItemNotFound",
            "NotFound",
        ] {
            let body = json!({ "error": { "code": code } });
            assert_eq!(
                classify_response(StatusCode::NOT_FOUND, Some(&body)),
                SourceError::NotFound,
                "404 {code}"
            );
        }
        for code in [
            "LicenseRequired",
            "licenserequired",
            "TenantNotProvisioned",
            "tenantnotprovisioned",
            "AadPremiumLicenseRequired",
            "TenantNotEnabledForBackupRestore",
        ] {
            let body = json!({ "error": { "code": code } });
            assert_eq!(
                classify_response(StatusCode::NOT_FOUND, Some(&body)),
                SourceError::Refused,
                "404 {code}"
            );
        }
        let empty_code = json!({ "error": { "code": "   " } });
        assert_eq!(
            classify_response(StatusCode::NOT_FOUND, Some(&empty_code)),
            SourceError::NotFound
        );
        let unknown = json!({ "error": { "code": "UnexpectedServiceFailure" } });
        assert_eq!(
            classify_response(StatusCode::NOT_FOUND, Some(&unknown)),
            SourceError::Unavailable
        );
    }

    #[test]
    fn unauthorized_is_never_classified_as_missing_permission() {
        assert_eq!(
            classify(StatusCode::UNAUTHORIZED),
            SourceError::Unauthorized
        );
        for code in [
            "InvalidAuthenticationToken",
            "ExpiredAuthenticationToken",
            "TokenExpired",
            "LifetimeValidationFailed",
        ] {
            let body = json!({ "error": { "code": code } });
            assert_eq!(
                classify_response(StatusCode::UNAUTHORIZED, Some(&body)),
                SourceError::Unauthorized,
                "401 {code}"
            );
        }
        assert_eq!(
            SourceError::Unauthorized.reason(),
            CoverageReason::SourceUnavailable
        );
        assert_ne!(
            SourceError::Unauthorized.reason(),
            CoverageReason::MissingPermission
        );
    }

    #[test]
    fn rate_limited_and_server_errors_classify_deterministically() {
        assert_eq!(
            classify(StatusCode::TOO_MANY_REQUESTS),
            SourceError::RateLimited
        );
        assert_eq!(SourceError::RateLimited.reason(), CoverageReason::RateLimit);
        for code in ["TooManyRequests", "ActivityLimitReached"] {
            let body = json!({ "error": { "code": code } });
            assert_eq!(
                classify_response(StatusCode::SERVICE_UNAVAILABLE, Some(&body)),
                SourceError::RateLimited,
                "rate limit code {code}"
            );
        }
        assert_eq!(
            classify(StatusCode::INTERNAL_SERVER_ERROR),
            SourceError::Unavailable
        );
        assert_eq!(
            classify(StatusCode::SERVICE_UNAVAILABLE),
            SourceError::Unavailable
        );
    }

    #[test]
    fn evolvable_enum_header_applies_only_to_backup_alerts_v2_audit_log_queries_and_risk_detections()
     {
        for url in [
            format!("{GRAPH}/solutions/backupRestore"),
            format!("{GRAPH}/solutions/backupRestore/protectionPolicies?$skiptoken=next"),
            format!("{GRAPH}/security/alerts_v2"),
            format!("{GRAPH}/security/alerts_v2?$filter=status%20ne%20%27resolved%27"),
            format!("{GRAPH}/security/alerts_v2/alert-1"),
            format!("{GRAPH}/security/auditLog/queries"),
            format!("{GRAPH}/security/auditLog/queries?$skiptoken=next"),
            format!(
                "{GRAPH}/security/auditLog/queries/11111111-2222-4333-8444-555555555555/records"
            ),
            format!("{GRAPH}/security/alerts_V2?$skiptoken=page2"),
            format!("{GRAPH}/security/auditLog/QUERIES"),
            format!("{GRAPH}/identityProtection/riskDetections?$top=500"),
            format!("{GRAPH}/identityProtection/riskDetections?$top=1&$select=id"),
            format!("{GRAPH}/identityProtection/RISKDETECTIONS?$skiptoken=page2"),
        ] {
            assert!(
                needs_unknown_enum_members_header(&url),
                "expected Prefer header on {url}"
            );
            let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned());
            let request = graph.build_request(&url).unwrap();
            assert_eq!(
                request
                    .headers()
                    .get("Prefer")
                    .and_then(|value| value.to_str().ok()),
                Some(PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS),
                "missing Prefer header on built request for {url}"
            );
        }

        for url in [
            format!("{GRAPH}/admin/sharepoint/settings"),
            format!("{GRAPH}/security/secureScores?$top=1"),
            format!("{GRAPH}/security/secureScoreControlProfiles"),
            format!("{GRAPH}/security/alerts_v2_other"),
            format!("{GRAPH}/security/auditLog/queriesOther"),
            format!("{GRAPH}/identityProtection/riskDetectionsOther"),
            format!("{GRAPH}/identityProtection/riskyUsers"),
            format!("{GRAPH}/users"),
            "https://graph.example.com/v1.0/security/alerts_v2".to_owned(),
            "https://graph.example.com/v1.0/security/auditLog/queries".to_owned(),
            "https://graph.example.com/v1.0/identityProtection/riskDetections?$top=500".to_owned(),
        ] {
            assert!(
                !needs_unknown_enum_members_header(&url),
                "unexpected Prefer header on {url}"
            );
            if url.starts_with(&format!("{GRAPH}/")) {
                let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned());
                let request = graph.build_request(&url).unwrap();
                assert!(
                    request.headers().get("Prefer").is_none(),
                    "unexpected Prefer header on built request for {url}"
                );
            }
        }
    }

    #[tokio::test]
    async fn graph_v1_url_validation_rejects_traversal_non_default_ports_and_userinfo() {
        let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned());
        let bad_urls = [
            "https://graph.microsoft.com/v1.0/../beta/security/alerts_v2",
            "https://graph.microsoft.com/v1.0/security/../../beta/users",
            "https://graph.microsoft.com:8443/v1.0/security/alerts_v2",
            "https://user@graph.microsoft.com/v1.0/security/alerts_v2",
            "https://user:pass@graph.microsoft.com/v1.0/security/alerts_v2",
            "http://graph.microsoft.com/v1.0/security/alerts_v2",
            "https://graph.microsoft.com/v1.0/",
        ];
        for bad in bad_urls {
            assert!(
                !needs_unknown_enum_members_header(bad),
                "bad URL must not match Prefer: {bad}"
            );
            assert_eq!(
                graph.build_request(bad).unwrap_err(),
                SourceError::Unavailable,
                "build_request must reject {bad}"
            );

            // Rejected as page-1 URL.
            let empty_fetch = StaticFetch(HashMap::new());
            let initial = list_all(&empty_fetch, bad.to_owned()).await;
            assert_eq!(initial.gap, Some(SourceError::Unavailable), "page 1 {bad}");

            // Rejected as @odata.nextLink.
            let page1 = format!("{GRAPH}/security/alerts_v2");
            let fetch = StaticFetch(HashMap::from([(
                page1.clone(),
                Ok(json!({ "value": [{ "id": "a1" }], "@odata.nextLink": bad })),
            )]));
            let listing = list_all(&fetch, page1).await;
            assert_eq!(
                listing.gap,
                Some(SourceError::PaginationGap),
                "nextLink {bad}"
            );
            assert_eq!(listing.items.len(), 1);
        }

        // Normalized page-1 URL detects cycle against uppercase host / explicit default port :443.
        let page1 = format!("{GRAPH}/security/alerts_v2");
        let fetch = StaticFetch(HashMap::from([(
            page1.clone(),
            Ok(json!({
                "value": [{ "id": "a1" }],
                "@odata.nextLink": "https://GRAPH.MICROSOFT.COM:443/v1.0/security/alerts_v2"
            })),
        )]));
        let listing = list_all(&fetch, page1).await;
        assert_eq!(listing.gap, Some(SourceError::PaginationGap));
        assert_eq!(listing.items.len(), 1);
    }

    #[test]
    fn payment_required_bad_request_and_nested_inner_error_codes_classify_refusals() {
        assert_eq!(classify(StatusCode::PAYMENT_REQUIRED), SourceError::Refused);
        assert_eq!(
            classify_response(
                StatusCode::PAYMENT_REQUIRED,
                Some(&json!({ "error": { "code": "BillingRequired" } }))
            ),
            SourceError::Refused
        );
        assert_eq!(
            classify_response(
                StatusCode::PAYMENT_REQUIRED,
                Some(&json!({ "error": { "code": "InvalidAuthenticationToken" } }))
            ),
            SourceError::Unauthorized
        );

        for code in [
            "LicenseRequired",
            "TenantNotProvisioned",
            "AadPremiumLicenseRequired",
        ] {
            let top = json!({ "error": { "code": code } });
            let nested_camel = json!({
                "error": {
                    "code": "BadRequest",
                    "innerError": { "code": code }
                }
            });
            let nested_lower = json!({
                "error": {
                    "code": "ResourceNotFound",
                    "innerError": {
                        "code": "OuterWrapper",
                        "innererror": { "code": code }
                    }
                }
            });
            for status in [
                StatusCode::BAD_REQUEST,
                StatusCode::PAYMENT_REQUIRED,
                StatusCode::NOT_FOUND,
            ] {
                for body in [&top, &nested_camel, &nested_lower] {
                    assert_eq!(
                        classify_response(status, Some(body)),
                        SourceError::Refused,
                        "{status} {code} {body}"
                    );
                }
            }
        }

        // Plain 400 without a licence/permission code stays Unavailable.
        assert_eq!(
            classify_response(
                StatusCode::BAD_REQUEST,
                Some(&json!({ "error": { "code": "InvalidFilterClause" } }))
            ),
            SourceError::Unavailable
        );
        // Nested token expiry overrides HTTP 400/403/404.
        assert_eq!(
            classify_response(
                StatusCode::BAD_REQUEST,
                Some(&json!({
                    "error": {
                        "code": "BadRequest",
                        "innerError": { "code": "ExpiredAuthenticationToken" }
                    }
                }))
            ),
            SourceError::Unauthorized
        );
    }

    #[test]
    fn retry_after_parses_delay_seconds_http_dates_overflow_and_invalid() {
        use std::time::Duration;

        use chrono::{DateTime, Utc};

        use super::retry_after;

        let fixed_now = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        assert_eq!(retry_after("0", fixed_now), Some(Duration::ZERO));
        assert_eq!(retry_after("5", fixed_now), Some(Duration::from_secs(5)));
        assert_eq!(
            retry_after("  42 \t", fixed_now),
            Some(Duration::from_secs(42))
        );
        assert_eq!(
            retry_after("18446744073709551616", fixed_now),
            Some(Duration::MAX)
        );
        assert_eq!(
            retry_after("Tue, 08 Dec 2026 10:00:07 GMT", fixed_now),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            retry_after("Tue, 08 Dec 2026 09:59:00 GMT", fixed_now),
            Some(Duration::ZERO)
        );
        assert_eq!(
            retry_after("Tue Dec  8 10:00:12 2026", fixed_now),
            Some(Duration::from_secs(12))
        );
        assert_eq!(
            retry_after("Tuesday, 08-Dec-26 10:00:15 GMT", fixed_now),
            Some(Duration::from_secs(15))
        );
        for invalid in ["", "   ", "-1", "+5", "12.5", "abc"] {
            assert_eq!(retry_after(invalid, fixed_now), None, "{invalid:?}");
        }
    }

    #[tokio::test]
    async fn graph_get_honours_retry_after_and_stops_at_retry_budget_or_deadline() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
            time::Duration,
        };

        use axum::{
            extract::State,
            handler::Handler,
            http::{StatusCode as AxumStatusCode, header as axum_header},
            response::{IntoResponse, Response},
        };
        use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
        use tokio::{net::TcpListener, time::Instant};

        #[derive(Clone)]
        struct Scripted {
            status: AxumStatusCode,
            retry_after: Option<&'static str>,
            body: Value,
        }

        #[derive(Clone)]
        struct ServerState {
            responses: Arc<Vec<Scripted>>,
            hits: Arc<AtomicUsize>,
        }

        async fn serve_scripted(State(state): State<ServerState>) -> Response {
            let idx = state.hits.fetch_add(1, Ordering::SeqCst);
            let item = state
                .responses
                .get(idx)
                .or_else(|| state.responses.last())
                .cloned()
                .unwrap();
            let mut resp = (item.status, axum::Json(item.body)).into_response();
            if let Some(ra) = item.retry_after {
                resp.headers_mut()
                    .insert(axum_header::RETRY_AFTER, ra.parse().unwrap());
            }
            resp
        }

        async fn spawn(
            responses: Vec<Scripted>,
        ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let hits = Arc::new(AtomicUsize::new(0));
            let state = ServerState {
                responses: Arc::new(responses),
                hits: hits.clone(),
            };
            let app = serve_scripted.with_state(state);
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, app.into_make_service()).await;
            });
            (origin, hits, task)
        }

        let target_url = format!("{GRAPH}/identityProtection/riskDetections?$top=500");

        // 1. 429 with Retry-After: 1 within deadline sleeps >= ~800ms and succeeds on attempt 2.
        let (origin, hits, task) = spawn(vec![
            Scripted {
                status: AxumStatusCode::TOO_MANY_REQUESTS,
                retry_after: Some("1"),
                body: json!({ "error": { "code": "TooManyRequests" } }),
            },
            Scripted {
                status: AxumStatusCode::OK,
                retry_after: None,
                body: json!({ "value": [{ "id": "rd-1" }] }),
            },
        ])
        .await;
        let started = Instant::now();
        let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned())
            .with_graph_origin(&origin)
            .with_backoff_unit(Duration::from_millis(5))
            .with_deadline(Instant::now() + Duration::from_secs(5));
        let body = graph.get(target_url.clone()).await.unwrap();
        assert_eq!(body["value"][0]["id"], "rd-1");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(
            started.elapsed() >= Duration::from_millis(800),
            "expected Retry-After: 1 delay, elapsed {:?}",
            started.elapsed()
        );
        task.abort();

        // 2. Retry-After past deadline stops immediately after 1 attempt with RateLimited.
        let (origin, hits, task) = spawn(vec![
            Scripted {
                status: AxumStatusCode::TOO_MANY_REQUESTS,
                retry_after: Some("3600"),
                body: json!({ "error": { "code": "TooManyRequests" } }),
            },
            Scripted {
                status: AxumStatusCode::OK,
                retry_after: None,
                body: json!({ "value": [] }),
            },
        ])
        .await;
        let started = Instant::now();
        let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned())
            .with_graph_origin(&origin)
            .with_backoff_unit(Duration::from_millis(5))
            .with_deadline(Instant::now() + Duration::from_secs(5));
        assert_eq!(
            graph.get(target_url.clone()).await,
            Err(SourceError::RateLimited)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < Duration::from_secs(1));
        task.abort();

        // 3. Consecutive 429s without Retry-After stop at BACKOFF_DOUBLINGS + 2 attempts.
        let (origin, hits, task) = spawn(vec![Scripted {
            status: AxumStatusCode::TOO_MANY_REQUESTS,
            retry_after: None,
            body: json!({ "error": { "code": "TooManyRequests" } }),
        }])
        .await;
        let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned())
            .with_graph_origin(&origin)
            .with_backoff_unit(Duration::from_millis(5))
            .with_deadline(Instant::now() + Duration::from_secs(5));
        assert_eq!(
            graph.get(target_url.clone()).await,
            Err(SourceError::RateLimited)
        );
        assert_eq!(hits.load(Ordering::SeqCst), BACKOFF_DOUBLINGS as usize + 2);
        task.abort();

        // 4. renew_deadline extends an expired client deadline.
        let (origin, hits, task) = spawn(vec![Scripted {
            status: AxumStatusCode::OK,
            retry_after: None,
            body: json!({ "value": [] }),
        }])
        .await;
        let expired = Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now);
        let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned())
            .with_graph_origin(&origin)
            .with_deadline(expired);
        assert_eq!(
            graph.get(target_url.clone()).await,
            Err(SourceError::Unavailable)
        );
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        graph.renew_deadline();
        assert_eq!(graph.get(target_url).await.unwrap(), json!({ "value": [] }));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        task.abort();
    }
}
