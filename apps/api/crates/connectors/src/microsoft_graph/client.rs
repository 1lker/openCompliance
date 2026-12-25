//! Read-only Microsoft Graph v1.0 HTTP client, host isolation, response decoding, and error
//! classification. Every request is a GET: the client has no way to send anything else.

use std::{
    sync::{Mutex, PoisonError},
    time::Duration,
};

use chrono::Utc;
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::StatusCode;
use serde_json::Value;
use tokio::time::Instant;
use url::Url;

use super::{Fetch, retry_after_header_saturating};
use crate::connector_contract::{CoverageReason, schedule::LEASE_SECONDS};

/// Microsoft Graph v1.0 in the public cloud.
pub const GRAPH: &str = "https://graph.microsoft.com/v1.0";

/// Microsoft Graph `Prefer` header value opting into evolvable enum members (such as
/// `restoreSessionStatus::failed`, `protectionPolicyStatus::offboardRequested`/`offboarded`,
/// `alertSeverity`/`alertStatus`/`serviceSource`, and `auditLogQueryStatus`/`auditLogRecordType`)
/// instead of the `unknownFutureValue` sentinel.
/// Source: <https://learn.microsoft.com/en-us/graph/best-practices-concept#handling-future-members-in-evolvable-enumerations>
pub const PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS: &str = "include-unknown-enum-members";

/// Why a Microsoft Graph v1.0 read failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// Graph answered 403 for a missing permission or missing licence
    /// (<https://learn.microsoft.com/en-us/graph/errors>), so the two cannot be told apart from
    /// the answer alone.
    Refused,
    /// Microsoft Entra ID has no licence for Privileged Identity Management: Graph answered 400
    /// or 403 with `AadPremiumLicenseRequired` to one of its lists. Such a tenant has no eligible
    /// assignment (<https://learn.microsoft.com/en-us/entra/id-governance/licensing-fundamentals>).
    /// Every other list answers [`SourceError::Refused`] to that code.
    NoPrivilegedIdentityManagement,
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
    /// The response body exceeded the deployment's configured response size limit.
    ResponseTooLarge,
    /// Microsoft Entra ID gave the app registration no token, so nothing was asked.
    NoToken,
}

impl SourceError {
    pub fn reason(self) -> CoverageReason {
        match self {
            Self::Refused => CoverageReason::MissingPermission,
            Self::NoPrivilegedIdentityManagement => CoverageReason::OutOfLicence,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::Unauthorized | Self::NoToken => CoverageReason::CredentialRefused,
            Self::NotFound | Self::Unavailable | Self::ResponseTooLarge => {
                CoverageReason::SourceUnavailable
            }
        }
    }
}

/// How Microsoft Graph permission, licence, and unknown-`403` error responses are classified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalPolicy {
    /// Entra ID and Intune policy: HTTP `402` and `403` (including unrecognised `403` codes), plus
    /// `400`/`404` carrying any documented permission or licence refusal code, classify as
    /// [`SourceError::Refused`] (missing permission or licence).
    PermissionAndLicence,
    /// Azure strict permission-only policy: only bare `403` and `403`/`404` carrying one of the
    /// documented permission-denied error codes classify as [`SourceError::Refused`]. HTTP `402`,
    /// `400`, Entra/M365 licence codes, and unknown `403`/`404` codes stay
    /// [`SourceError::Unavailable`] so they never masquerade as missing `User.Read.All` consent.
    PermissionOnly,
}

fn graph_error_codes(body: Option<&Value>) -> Vec<&str> {
    let mut codes = Vec::new();
    let Some(error) = body.and_then(|value| value.get("error")) else {
        return codes;
    };
    if let Some(code) = error
        .as_str()
        .map(str::trim)
        .filter(|code| !code.is_empty())
    {
        codes.push(code);
        return codes;
    }
    let mut current = Some(error);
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

fn is_permission_denied_code(code: &str) -> bool {
    [
        "Authorization_RequestDenied",
        "AccessDenied",
        "ErrorAccessDenied",
        "Forbidden",
        "InsufficientPermissions",
        "AuthorizationFailed",
        "Request_ResourceAccessDenied",
    ]
    .iter()
    .any(|candidate| candidate.eq_ignore_ascii_case(code))
}

/// The code Graph answers when the tenant lacks the Microsoft Entra ID licence a list needs. No
/// Microsoft page names it.
const PREMIUM_LICENCE_REQUIRED: &str = "AadPremiumLicenseRequired";

fn is_licence_refusal_code(code: &str) -> bool {
    [
        "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
        "Authentication_RequestFromUnsupportedUserRole",
        PREMIUM_LICENCE_REQUIRED,
        "BackupRestoreForbidden",
        "TenantNotEnabledForBackupRestore",
        "LicenseRequired",
        "TenantNotProvisioned",
        "NotAllowed",
    ]
    .iter()
    .any(|candidate| candidate.eq_ignore_ascii_case(code))
}

fn is_permission_or_licence_refusal_code(code: &str) -> bool {
    is_permission_denied_code(code) || is_licence_refusal_code(code)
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

/// Classifies a Microsoft Graph error response using both HTTP status and `error.code` (including
/// nested `error.innerError` objects) under the connector's [`RefusalPolicy`].
pub fn classify_response_with(
    status: StatusCode,
    body: Option<&Value>,
    policy: RefusalPolicy,
) -> SourceError {
    let codes = graph_error_codes(body);
    if codes.iter().copied().any(is_expired_or_invalid_token_code) {
        return SourceError::Unauthorized;
    }
    if codes.iter().copied().any(is_rate_limit_code) {
        return SourceError::RateLimited;
    }
    match (status, policy) {
        (StatusCode::UNAUTHORIZED, _) => SourceError::Unauthorized,
        (StatusCode::PAYMENT_REQUIRED, RefusalPolicy::PermissionAndLicence) => SourceError::Refused,
        (StatusCode::PAYMENT_REQUIRED, RefusalPolicy::PermissionOnly) => SourceError::Unavailable,
        (StatusCode::FORBIDDEN, RefusalPolicy::PermissionAndLicence) => SourceError::Refused,
        (StatusCode::FORBIDDEN, RefusalPolicy::PermissionOnly) => {
            if codes.is_empty() || codes.iter().copied().any(is_permission_denied_code) {
                SourceError::Refused
            } else {
                SourceError::Unavailable
            }
        }
        (StatusCode::BAD_REQUEST, RefusalPolicy::PermissionAndLicence) => {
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
        (StatusCode::BAD_REQUEST, RefusalPolicy::PermissionOnly) => SourceError::Unavailable,
        (StatusCode::NOT_FOUND, RefusalPolicy::PermissionAndLicence) => {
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
        (StatusCode::NOT_FOUND, RefusalPolicy::PermissionOnly) => {
            if codes.iter().copied().any(is_permission_denied_code) {
                SourceError::Refused
            } else if codes.is_empty() || codes.iter().copied().any(is_not_found_code) {
                SourceError::NotFound
            } else {
                SourceError::Unavailable
            }
        }
        (StatusCode::TOO_MANY_REQUESTS, _) => SourceError::RateLimited,
        _ => SourceError::Unavailable,
    }
}

/// Classifies a Microsoft Graph error response with [`RefusalPolicy::PermissionAndLicence`].
pub fn classify_response(status: StatusCode, body: Option<&Value>) -> SourceError {
    classify_response_with(status, body, RefusalPolicy::PermissionAndLicence)
}

/// Decodes one Microsoft Graph v1.0 GET response.
///
/// When `allow_no_content` is true, HTTP `204 No Content` decodes to an empty JSON object (OData
/// v4.01 Part 1 §11.2.6 for null single-valued navigation properties such as Intune's
/// `windowsProtectionState`). Non-empty non-JSON bodies (such as proxy HTML pages or truncated
/// JSON) always return [`SourceError::Unavailable`], while empty or whitespace-only error bodies
/// classify by HTTP status alone.
pub fn decode_response(
    status: StatusCode,
    bytes: &[u8],
    allow_no_content: bool,
    policy: RefusalPolicy,
) -> Result<Value, SourceError> {
    if allow_no_content && status == StatusCode::NO_CONTENT {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    let body = if bytes.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        match serde_json::from_slice::<Value>(bytes) {
            Ok(body) => Some(body),
            Err(_) => return Err(SourceError::Unavailable),
        }
    };
    if !status.is_success() {
        return Err(classify_response_with(status, body.as_ref(), policy));
    }
    match body {
        Some(body) if body.is_object() => Ok(body),
        _ => Err(SourceError::Unavailable),
    }
}

/// Parses and normalizes a Microsoft Graph v1.0 URL, enforcing `https`, exact
/// `graph.microsoft.com` host on the default port, no userinfo, and a normalized path strictly
/// beneath `/v1.0/` (rejecting `..` path traversal out of `/v1.0/`).
pub fn parse_graph_v1_url(raw: &str) -> Option<Url> {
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

/// Whether an error answer to `url` says that the tenant has no Privileged Identity Management:
/// HTTP 400 or 403 (users report both) with the premium licence code, and no code for a missing
/// permission, on one of the lists of who can activate a role or a group membership.
pub(super) fn says_no_privileged_identity_management(
    url: &str,
    status: StatusCode,
    bytes: &[u8],
) -> bool {
    let eligibility_list = parse_graph_v1_url(url).is_some_and(|url| {
        [
            "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances",
            "/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances",
        ]
        .iter()
        .any(|path| url.path().eq_ignore_ascii_case(path))
    });
    if !eligibility_list || !matches!(status, StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN) {
        return false;
    }
    let body = serde_json::from_slice::<Value>(bytes).ok();
    let codes = graph_error_codes(body.as_ref());
    codes
        .iter()
        .any(|code| code.eq_ignore_ascii_case(PREMIUM_LICENCE_REQUIRED))
        && !codes.iter().copied().any(is_permission_denied_code)
}

/// Microsoft Graph v1.0 client with a short-lived bearer token, strict host isolation, and HTTP
/// 429 `Retry-After` / bounded exponential backoff within the run's lease deadline (following
/// Microsoft Graph throttling guidance, global ceiling 130,000 req/10s:
/// <https://learn.microsoft.com/en-us/graph/throttling-limits>).
pub struct Graph {
    client: reqwest::Client,
    token: String,
    deadline: Mutex<Instant>,
    v1_base_override: Option<String>,
    backoff_unit: Duration,
    allow_no_content: bool,
    refusal_policy: RefusalPolicy,
}

impl Graph {
    /// One lease's run deadline from now, matching the schedule's `LEASE_SECONDS` budget.
    fn run_deadline() -> Instant {
        Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
    }

    pub fn new(client: reqwest::Client, token: String) -> Self {
        Self {
            client,
            token,
            deadline: Mutex::new(Self::run_deadline()),
            v1_base_override: None,
            backoff_unit: BACKOFF_UNIT,
            allow_no_content: false,
            refusal_policy: RefusalPolicy::PermissionAndLicence,
        }
    }

    /// Sets the deadline that caps retries and HTTP waits on this client.
    pub fn with_deadline(self, deadline: Instant) -> Self {
        self.set_deadline(deadline);
        self
    }

    /// Updates the deadline that caps retries and HTTP waits on this client.
    pub fn set_deadline(&self, deadline: Instant) {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner) = deadline;
    }

    /// Treats HTTP `204 No Content` as an empty JSON object (used by Intune for single-valued
    /// OData navigation properties such as `windowsProtectionState`).
    pub fn allow_no_content(mut self) -> Self {
        self.allow_no_content = true;
        self
    }

    /// Sets how permission, licence, and unknown-`403` error responses are classified.
    pub fn with_refusal_policy(mut self, policy: RefusalPolicy) -> Self {
        self.refusal_policy = policy;
        self
    }

    /// Rewrites validated `https://graph.microsoft.com/v1.0/...` requests to `{base}/...`
    /// (replacing the `/v1.0` prefix) in synthetic HTTP tests while keeping strict Graph v1.0 URL
    /// validation intact.
    #[cfg(test)]
    pub(super) fn with_v1_base(mut self, base: &str) -> Self {
        self.set_v1_base(base);
        self
    }

    /// Rewrites validated `https://graph.microsoft.com/v1.0/...` requests to `{base}/...`
    /// (replacing the `/v1.0` prefix) for composite test wrappers while keeping strict Graph v1.0
    /// URL validation intact.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_v1_base(&mut self, base: &str) {
        self.v1_base_override = Some(base.trim_end_matches('/').to_owned());
    }

    /// Overrides the exponential backoff base unit for composite test wrappers.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_backoff_unit(&mut self, unit: Duration) {
        self.backoff_unit = unit;
    }

    fn deadline(&self) -> Instant {
        *self.deadline.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Builds one GET request against Microsoft Graph v1.0, rejecting non-Graph hosts and adding
    /// `Prefer: include-unknown-enum-members` on routes with evolvable enumerations.
    pub fn build_request(&self, url: &str) -> Result<reqwest::Request, SourceError> {
        // A next link names its own host; only Microsoft Graph receives the token.
        let parsed = parse_graph_v1_url(url).ok_or(SourceError::Unavailable)?;
        let add_prefer = needs_unknown_enum_members_header(parsed.as_str());
        let target = match self.v1_base_override.as_deref() {
            None => parsed,
            Some("") => return Err(SourceError::Unavailable),
            Some(base) => {
                let rest = parsed
                    .path()
                    .strip_prefix("/v1.0")
                    .ok_or(SourceError::Unavailable)?;
                let mut rewritten = format!("{base}{rest}");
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
                let wait = retry_after_header_saturating(response.headers(), Utc::now())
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
            if self.allow_no_content && status == StatusCode::NO_CONTENT {
                return Ok(Value::Object(serde_json::Map::new()));
            }
            match crate::http_support::read_response_status_first(
                response,
                Some(deadline),
                None,
                |_| true,
            )
            .await
            {
                Ok(crate::http_support::CheckedResponseBody::Success(bytes)) => {
                    return decode_response(
                        status,
                        &bytes,
                        self.allow_no_content,
                        self.refusal_policy,
                    );
                }
                Ok(crate::http_support::CheckedResponseBody::Error {
                    status,
                    body: Some(bytes),
                }) => {
                    let answer =
                        decode_response(status, &bytes, self.allow_no_content, self.refusal_policy);
                    return if answer == Err(SourceError::Refused)
                        && says_no_privileged_identity_management(&url, status, &bytes)
                    {
                        Err(SourceError::NoPrivilegedIdentityManagement)
                    } else {
                        answer
                    };
                }
                Ok(crate::http_support::CheckedResponseBody::Error { status, body: None }) => {
                    return Err(classify_response_with(status, None, self.refusal_policy));
                }
                Err(crate::http_support::BodyReadError::TooLarge) => {
                    return Err(SourceError::ResponseTooLarge);
                }
                Err(crate::http_support::BodyReadError::Transport) => {
                    return Err(SourceError::Unavailable);
                }
                Err(crate::http_support::BodyReadError::TimedOut) => {
                    return Err(if rate_limited {
                        SourceError::RateLimited
                    } else {
                        SourceError::Unavailable
                    });
                }
            }
        }
    }

    fn renew_deadline(&self) {
        self.set_deadline(Self::run_deadline());
    }
}
