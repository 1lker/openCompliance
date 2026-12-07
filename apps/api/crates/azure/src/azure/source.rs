//! Reads Azure Resource Manager over REST JSON. Every request is a read: GET against Resource
//! Manager, or a read-only Azure Resource Graph query (`Microsoft.ResourceGraph/resources/read`)
//! scoped to one subscription.

use std::{collections::HashSet, future::Future};

use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::connector_contract::CoverageReason;

pub const RESOURCE_MANAGER: &str = "https://management.azure.com";
/// Microsoft Graph v1.0 in the public cloud.
pub const GRAPH: &str = "https://graph.microsoft.com/v1.0";
/// Azure Resource Graph REST API version (audited IAN-387 research, 6 December 2026).
pub const RESOURCE_GRAPH_API: &str = "2024-04-01";

pub fn resource_graph_url() -> String {
    format!(
        "{RESOURCE_MANAGER}/providers/Microsoft.ResourceGraph/resources?api-version={RESOURCE_GRAPH_API}"
    )
}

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
/// Expired or invalid tokens are never classified as missing permissions, and unknown 404 codes
/// stay `Unavailable` rather than masquerading as `NotFound`.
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
        StatusCode::FORBIDDEN => SourceError::PermissionDenied,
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

/// Azure Resource Manager with a short-lived bearer token, plus an optional Microsoft Graph token.
pub struct Arm {
    client: reqwest::Client,
    token: String,
    graph_token: Result<String, super::auth::AuthError>,
}

impl Arm {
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
        }
    }
}

impl Fetch for Arm {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        // A next link names its own host; only Resource Manager receives the token.
        if !url.starts_with(&format!("{RESOURCE_MANAGER}/")) {
            return Err(SourceError::Unavailable);
        }
        let response = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|_| SourceError::Unavailable)?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(classify(status, &body));
        }
        if body.is_object() {
            Ok(body)
        } else {
            Err(SourceError::Unavailable)
        }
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
        let response = self
            .client
            .post(resource_graph_url())
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .map_err(|_| SourceError::Unavailable)?;
        let status = response.status();
        let reply = response.json::<Value>().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(classify(status, &reply));
        }
        if reply.is_object() {
            Ok(reply)
        } else {
            Err(SourceError::Unavailable)
        }
    }

    async fn get_graph(&self, url: String) -> Result<Value, SourceError> {
        // Only Microsoft Graph receives the Graph token.
        if !url.starts_with(&format!("{GRAPH}/")) {
            return Err(SourceError::Unavailable);
        }
        let token = match &self.graph_token {
            Ok(token) => token,
            Err(super::auth::AuthError::Unavailable) => return Err(SourceError::Unavailable),
            Err(super::auth::AuthError::Unreadable) => return Err(SourceError::CredentialExpired),
            Err(super::auth::AuthError::Refused) => return Err(SourceError::PermissionDenied),
        };
        let response = self
            .client
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| SourceError::Unavailable)?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(classify_graph(status, &body));
        }
        if body.is_object() {
            Ok(body)
        } else {
            Err(SourceError::Unavailable)
        }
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
