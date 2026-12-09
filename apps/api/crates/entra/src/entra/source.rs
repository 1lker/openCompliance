//! Reads Microsoft Graph v1.0 over REST JSON. Every request is a GET: the connector has no way to
//! send anything else.

use std::{collections::HashSet, future::Future};

use reqwest::StatusCode;
use serde_json::Value;

use crate::connector_contract::CoverageReason;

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
}

fn graph_error_code(body: Option<&Value>) -> Option<&str> {
    body?
        .get("error")?
        .get("code")?
        .as_str()
        .map(str::trim)
        .filter(|code| !code.is_empty())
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

/// Classifies a Microsoft Graph error response using both HTTP status and `error.code`.
/// Expired or invalid access tokens (`401` or token-expiry error codes) and rate-limit codes stay
/// distinct from permission/licence refusals; any remaining HTTP `403` classifies as `Refused`
/// (failing closed as `MissingPermission`/`OutOfLicence`), while unknown `404` error codes stay
/// `Unavailable` so they never masquerade as `NotFound`.
pub(crate) fn classify_response(status: StatusCode, body: Option<&Value>) -> SourceError {
    let code = graph_error_code(body);
    if code.is_some_and(is_expired_or_invalid_token_code) {
        return SourceError::Unauthorized;
    }
    if code.is_some_and(is_rate_limit_code) {
        return SourceError::RateLimited;
    }
    match status {
        StatusCode::UNAUTHORIZED => SourceError::Unauthorized,
        StatusCode::FORBIDDEN => SourceError::Refused,
        StatusCode::NOT_FOUND => match code {
            None => SourceError::NotFound,
            Some(code) if is_not_found_code(code) => SourceError::NotFound,
            Some(code) if is_permission_or_licence_refusal_code(code) => SourceError::Refused,
            Some(_) => SourceError::Unavailable,
        },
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

/// Whether a Microsoft Graph v1.0 request targets a route that uses evolvable enumerations
/// (`/v1.0/solutions/backupRestore`, `/v1.0/security/alerts_v2`, or
/// `/v1.0/security/auditLog/queries`, including any sub-resource or pagination link beneath them).
pub(crate) fn needs_unknown_enum_members_header(url: &str) -> bool {
    let Some(path) = url.strip_prefix(GRAPH) else {
        return false;
    };
    [
        "/solutions/backupRestore",
        "/security/alerts_v2",
        "/security/auditLog/queries",
    ]
    .iter()
    .any(|prefix| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || rest.starts_with('?'))
    })
}

/// Microsoft Graph with a short-lived bearer token.
pub struct Graph {
    client: reqwest::Client,
    token: String,
}

impl Graph {
    pub fn new(client: reqwest::Client, token: String) -> Self {
        Self { client, token }
    }

    /// Builds one GET request against Microsoft Graph v1.0, rejecting non-Graph hosts and adding
    /// `Prefer: include-unknown-enum-members` on routes with evolvable enumerations.
    pub(crate) fn build_request(&self, url: &str) -> Result<reqwest::Request, SourceError> {
        // A next link names its own host; only Microsoft Graph receives the token.
        if !url.starts_with(&format!("{GRAPH}/")) {
            return Err(SourceError::Unavailable);
        }
        let mut request = self.client.get(url).bearer_auth(&self.token);
        if needs_unknown_enum_members_header(url) {
            request = request.header("Prefer", PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS);
        }
        request.build().map_err(|_| SourceError::Unavailable)
    }
}

impl Fetch for Graph {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        let request = self.build_request(&url)?;
        let response = self
            .client
            .execute(request)
            .await
            .map_err(|_| SourceError::Unavailable)?;
        let status = response.status();
        if !status.is_success() {
            let error_body = response.json::<Value>().await.ok();
            return Err(classify_response(status, error_body.as_ref()));
        }
        match response.json::<Value>().await {
            Ok(body) if body.is_object() => Ok(body),
            _ => Err(SourceError::Unavailable),
        }
    }
}

/// What a listing returned and what it could not read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listing {
    pub items: Vec<Value>,
    pub gap: Option<SourceError>,
}

/// Reads a listing to its last page by following `@odata.nextLink`. A next link that repeats an
/// earlier page, is not text, or is not a Microsoft Graph address ends it with a pagination gap,
/// never as the last page. A page without a `value` array is an invalid answer, never an empty
/// page. The items of the pages read before a gap are kept.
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
                match page.get("@odata.nextLink") {
                    None | Some(Value::Null) => {}
                    Some(Value::String(link)) if link.starts_with(&format!("{GRAPH}/")) => {
                        next = Some(link.clone());
                    }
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
    listing
}

#[cfg(test)]
mod tests {
    use reqwest::StatusCode;
    use serde_json::json;

    use super::{
        GRAPH, Graph, PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS, SourceError, classify,
        classify_response, needs_unknown_enum_members_header,
    };
    use crate::connector_contract::CoverageReason;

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
        assert_eq!(classify(StatusCode::UNAUTHORIZED), SourceError::Unauthorized);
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
        assert_eq!(
            SourceError::RateLimited.reason(),
            CoverageReason::RateLimit
        );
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
    fn evolvable_enum_header_applies_only_to_backup_alerts_v2_and_audit_log_queries() {
        for url in [
            format!("{GRAPH}/solutions/backupRestore"),
            format!("{GRAPH}/solutions/backupRestore/protectionPolicies?$skiptoken=next"),
            format!("{GRAPH}/security/alerts_v2"),
            format!("{GRAPH}/security/alerts_v2?$filter=status%20ne%20%27resolved%27"),
            format!("{GRAPH}/security/alerts_v2/alert-1"),
            format!("{GRAPH}/security/auditLog/queries"),
            format!("{GRAPH}/security/auditLog/queries?$filter=status%20eq%20%27succeeded%27"),
            format!(
                "{GRAPH}/security/auditLog/queries/11111111-2222-4333-8444-555555555555/records?$select=id,service,createdDateTime"
            ),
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
            format!("{GRAPH}/users"),
            "https://graph.example.com/v1.0/security/alerts_v2".to_owned(),
            "https://graph.example.com/v1.0/security/auditLog/queries".to_owned(),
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
}
