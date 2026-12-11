//! PagerDuty authentication: mutually exclusive Read-only General Access REST API key files and
//! Scoped OAuth 2.0 Private App (`client_credentials`) authentication across US and EU service
//! regions.
//!
//! API keys, OAuth client secrets, and bearer access tokens stay in memory only: they are never
//! stored on disk or in PostgreSQL, returned in HTTP responses, or printed in logs or `Debug`.

use std::{
    collections::BTreeSet,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::Utc;
use open_compliance_connectors::http::retry_after_header;
use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use reqwest::{Client, StatusCode, header};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::Url;
use utoipa::ToSchema;

#[cfg(test)]
pub(crate) use open_compliance_connectors::http::retry_after;

/// Official PagerDuty REST API v2 US service region origin.
pub(crate) const US_API_ORIGIN: &str = "https://api.pagerduty.com";
/// Official PagerDuty REST API v2 EU service region origin.
pub(crate) const EU_API_ORIGIN: &str = "https://api.eu.pagerduty.com";
/// Official PagerDuty OAuth 2.0 token origin (shared by US and EU regions).
pub(crate) const OAUTH_TOKEN_ORIGIN: &str = "https://identity.pagerduty.com";
/// OAuth 2.0 token endpoint path.
pub(crate) const OAUTH_TOKEN_PATH: &str = "/oauth/token";

/// Environment variable naming the workspace that owns the PagerDuty connection.
pub const WORKSPACE: &str = "OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE";
/// Environment variable selecting the PagerDuty service region (`us` default or `eu`).
pub const REGION: &str = "OPEN_COMPLIANCE_PAGERDUTY_REGION";
/// Environment variable naming the PagerDuty account subdomain (required for Scoped OAuth).
pub const SUBDOMAIN: &str = "OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN";
/// Environment variable naming the Read-only General Access API key file on the server.
pub const API_KEY_FILE: &str = "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE";
/// Environment variable naming the Scoped OAuth 2.0 Private App client ID.
pub const CLIENT_ID: &str = "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID";
/// Environment variable naming the Scoped OAuth 2.0 Private App client secret file on the server.
pub const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE";

/// Every PagerDuty deployment setting; the connector is configured when any is set.
pub const SETTINGS: [&str; 6] = [
    WORKSPACE,
    REGION,
    SUBDOMAIN,
    API_KEY_FILE,
    CLIENT_ID,
    CLIENT_SECRET_FILE,
];

/// Read-only OAuth scopes defined by the PagerDuty REST API v2 contract.
pub(crate) const SCOPE_SERVICES: &str = "services.read";
pub(crate) const SCOPE_ESCALATION_POLICIES: &str = "escalation_policies.read";
pub(crate) const SCOPE_SCHEDULES: &str = "schedules.read";
pub(crate) const SCOPE_ONCALLS: &str = "oncalls.read";
pub(crate) const SCOPE_USERS: &str = "users.read";
pub(crate) const SCOPE_INCIDENTS: &str = "incidents.read";
pub(crate) const SCOPE_INCIDENT_REVIEWS: &str = "incident_reviews.read";
pub(crate) const SCOPE_AUDIT_RECORDS: &str = "audit_records.read";

/// The six core read-only OAuth scopes requested for service on-call coverage and incident
/// timings. Plan-gated `incident_reviews.read` and `audit_records.read` are requested in separate
/// isolated tokens so an account or app without either scope still completes core checks cleanly.
pub(crate) const CORE_OAUTH_SCOPES: [&str; 6] = [
    SCOPE_SERVICES,
    SCOPE_ESCALATION_POLICIES,
    SCOPE_SCHEDULES,
    SCOPE_ONCALLS,
    SCOPE_USERS,
    SCOPE_INCIDENTS,
];

/// PagerDuty service region (`us` or `eu`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutyRegion)]
pub enum Region {
    #[default]
    Us,
    Eu,
}

impl Region {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "us" => Some(Self::Us),
            "eu" => Some(Self::Eu),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Us => "us",
            Self::Eu => "eu",
        }
    }

    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Us => "US",
            Self::Eu => "EU",
        }
    }

    /// Official REST API v2 HTTPS origin for this service region.
    pub fn api_origin(self) -> Url {
        let raw = match self {
            Self::Us => US_API_ORIGIN,
            Self::Eu => EU_API_ORIGIN,
        };
        Url::parse(raw).expect("hardcoded PagerDuty API origin is a valid HTTPS URL")
    }

    /// Canonical account web origin for `subdomain` in this service region.
    pub fn web_origin(self, subdomain: &str) -> String {
        match self {
            Self::Us => format!("https://{subdomain}.pagerduty.com"),
            Self::Eu => format!("https://{subdomain}.eu.pagerduty.com"),
        }
    }

    /// PagerDuty `as_account-<region>.<subdomain>` scope prefix for Scoped OAuth apps.
    pub fn oauth_account_scope(self, subdomain: &str) -> String {
        format!("as_account-{}.{subdomain}", self.as_str())
    }
}

/// Which server-side credential mode authenticates PagerDuty API calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutyAuthMode)]
pub enum AuthMode {
    ApiKey,
    OauthApp,
}

impl AuthMode {
    /// Static human-readable display hint describing where the credential lives. Never contains a
    /// host filesystem path or secret material.
    pub const fn credential_source_hint(self) -> &'static str {
        match self {
            Self::ApiKey => "API key file on the server",
            Self::OauthApp => "OAuth client secret file on the server",
        }
    }
}

/// Server-side credentials for one PagerDuty account. Files are read fresh at run time so rotation
/// requires no restart; neither file paths nor secret contents ever print in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub enum Credentials {
    /// Mode A: Read-only General Access REST API key file (`Authorization: Token token=<key>`).
    ApiKey { file: PathBuf },
    /// Mode B: Scoped OAuth 2.0 Private App (`client_credentials`, `Authorization: Bearer <token>`).
    OauthApp {
        subdomain: String,
        client_id: String,
        client_secret_file: PathBuf,
    },
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiKey { .. } => formatter
                .debug_struct("Credentials::ApiKey")
                .finish_non_exhaustive(),
            Self::OauthApp {
                subdomain,
                client_id,
                ..
            } => formatter
                .debug_struct("Credentials::OauthApp")
                .field("subdomain", subdomain)
                .field("client_id", client_id)
                .finish_non_exhaustive(),
        }
    }
}

impl Credentials {
    pub const fn mode(&self) -> AuthMode {
        match self {
            Self::ApiKey { .. } => AuthMode::ApiKey,
            Self::OauthApp { .. } => AuthMode::OauthApp,
        }
    }

    pub fn file_path(&self) -> &Path {
        match self {
            Self::ApiKey { file } => file.as_path(),
            Self::OauthApp {
                client_secret_file, ..
            } => client_secret_file.as_path(),
        }
    }

    /// Internal server file path for inventory secret-reference tracking only; never emitted in
    /// HTTP connection responses or logs.
    pub fn file_path_string(&self) -> String {
        self.file_path().display().to_string()
    }

    pub fn client_id(&self) -> Option<&str> {
        match self {
            Self::ApiKey { .. } => None,
            Self::OauthApp { client_id, .. } => Some(client_id.as_str()),
        }
    }
}

/// Validates a normalized lowercase PagerDuty subdomain matching
/// `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`.
pub fn valid_subdomain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Validates a PagerDuty OAuth client ID (non-empty printable ASCII without whitespace).
pub fn valid_client_id(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Confirms `url` is an exact official HTTPS origin (no userinfo, port, path, query, or fragment)
/// matching one of `allowed`.
pub(crate) fn is_official_origin(url: &Url, allowed: &[&str]) -> bool {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    let serialized = url.origin().ascii_serialization();
    allowed.contains(&serialized.as_str())
}

/// Canonical origin without trailing slash (for example `https://api.pagerduty.com`).
pub(crate) fn canonical_origin(origin: &Url) -> String {
    origin.origin().ascii_serialization()
}

/// Official OAuth 2.0 token origin URL (`https://identity.pagerduty.com`).
pub(crate) fn oauth_token_origin() -> Url {
    Url::parse(OAUTH_TOKEN_ORIGIN).expect("hardcoded PagerDuty OAuth origin is a valid HTTPS URL")
}

/// A secret string (API key or OAuth client secret) held in memory only; never prints in `Debug`.
pub struct SecretValue(String);

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretValue(..)")
    }
}

impl SecretValue {
    /// Trims surrounding whitespace; returns `None` if empty or containing control characters.
    pub fn new(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A ready-to-send `Authorization` header (`Token token=<key>` or `Bearer <access_token>`),
/// marked sensitive for HTTP tracing and redacted in `Debug`.
#[derive(Clone)]
pub struct AuthHeader(header::HeaderValue);

impl fmt::Debug for AuthHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthHeader(..)")
    }
}

impl AuthHeader {
    pub fn from_api_key(key: &SecretValue) -> Option<Self> {
        let mut value = header::HeaderValue::from_str(&format!("Token token={}", key.0)).ok()?;
        value.set_sensitive(true);
        Some(Self(value))
    }

    pub fn from_bearer(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return None;
        }
        let mut value = header::HeaderValue::from_str(&format!("Bearer {trimmed}")).ok()?;
        value.set_sensitive(true);
        Some(Self(value))
    }

    pub(crate) fn header_value(&self) -> header::HeaderValue {
        self.0.clone()
    }
}

/// Reads and validates a server-side secret file without ever echoing its contents.
pub async fn read_secret_file(path: &Path) -> Option<SecretValue> {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .and_then(|value| SecretValue::new(&value))
}

/// Why obtaining an OAuth 2.0 access token from `POST /oauth/token` failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// PagerDuty refused the client ID or secret (`401`, `invalid_client`, `unauthorized_client`).
    Refused,
    /// PagerDuty refused the requested scope (`400` `invalid_scope`, or `403` scope error).
    ScopeDenied,
    /// The token endpoint throttled requests beyond the retry budget or run deadline.
    RateLimited,
    /// Transient OAuth error, 5xx, network failure, timeout, or malformed token response.
    Unavailable,
    /// Token response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// An issued OAuth 2.0 bearer token together with any requested scopes omitted from the server's
/// returned `scope` list.
#[derive(Clone, Debug)]
pub struct OauthToken {
    pub header: AuthHeader,
    pub missing_scopes: Vec<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct TokenErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// Builds the PagerDuty OAuth `scope` form parameter (`as_account-<region>.<subdomain> <scopes>`).
pub(crate) fn build_oauth_scope(region: Region, subdomain: &str, scopes: &[&str]) -> String {
    let mut parts = Vec::with_capacity(scopes.len() + 1);
    parts.push(region.oauth_account_scope(subdomain));
    for scope in scopes {
        parts.push((*scope).to_owned());
    }
    parts.join(" ")
}

/// Computes retry sleep duration for HTTP 429 from PagerDuty's `ratelimit-reset` header, standard
/// `retry-after` header, or exponential backoff (`backoff_unit * 2^retries`).
pub(crate) fn wait_for_retry(
    headers: &header::HeaderMap,
    backoff_unit: Duration,
    retries: u32,
) -> Duration {
    let ratelimit_reset = headers
        .get("ratelimit-reset")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .filter(|wait| !wait.is_zero());
    if let Some(wait) = ratelimit_reset {
        return wait;
    }
    let retry_after_wait = retry_after_header(headers, Utc::now()).filter(|wait| !wait.is_zero());
    retry_after_wait.unwrap_or_else(|| backoff_unit.saturating_mul(2u32.saturating_pow(retries)))
}

fn classify_token_bad_request(bytes: &[u8]) -> TokenFailure {
    let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes) else {
        return TokenFailure::Unavailable;
    };
    if let Some(error) = body.error.as_deref() {
        let lower = error.trim().to_ascii_lowercase();
        if lower == "invalid_scope" {
            return TokenFailure::ScopeDenied;
        }
        if matches!(
            lower.as_str(),
            "invalid_client" | "unauthorized_client" | "access_denied"
        ) {
            return TokenFailure::Refused;
        }
        if matches!(lower.as_str(), "temporarily_unavailable" | "server_error") {
            return TokenFailure::Unavailable;
        }
    }
    TokenFailure::Unavailable
}

fn classify_token_forbidden(bytes: &[u8]) -> TokenFailure {
    if let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes) {
        let mentions_scope = |text: &str| {
            let lower = text.to_ascii_lowercase();
            lower.contains("scope") || lower.contains("invalid_scope")
        };
        if body.error.as_deref().is_some_and(mentions_scope)
            || body
                .error_description
                .as_deref()
                .is_some_and(mentions_scope)
        {
            return TokenFailure::ScopeDenied;
        }
    }
    TokenFailure::Refused
}

/// Requests a short-lived Scoped OAuth 2.0 bearer token via `POST /oauth/token`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn request_oauth_token(
    client: &Client,
    token_origin: &Url,
    region: Region,
    subdomain: &str,
    client_id: &str,
    secret: &SecretValue,
    scopes: &[&str],
    backoff_unit: Duration,
    deadline: Instant,
) -> Result<OauthToken, TokenFailure> {
    let mut url = token_origin.clone();
    url.set_path(OAUTH_TOKEN_PATH);
    url.set_query(None);
    url.set_fragment(None);
    let scope = build_oauth_scope(region, subdomain, scopes);
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", secret.as_str()),
            ("scope", scope.as_str()),
        ])
        .finish();
    let mut rate_limited = false;
    let mut retries = 0u32;
    loop {
        let request = client
            .post(url.clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(body.clone());
        let response = match tokio::time::timeout_at(deadline, request.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => return Err(TokenFailure::Unavailable),
            Err(_) if rate_limited => return Err(TokenFailure::RateLimited),
            Err(_) => return Err(TokenFailure::Unavailable),
        };
        let status = response.status();
        if status.is_success() {
            let bytes = match open_compliance_core::connector_response_limit::read_response_body(
                response,
                Some(deadline),
                None,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                    return Err(TokenFailure::ResponseTooLarge);
                }
                Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut)
                    if rate_limited =>
                {
                    return Err(TokenFailure::RateLimited);
                }
                Err(
                    open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                    | open_compliance_core::connector_response_limit::BodyReadError::Transport,
                ) => return Err(TokenFailure::Unavailable),
            };
            let parsed: TokenResponse =
                serde_json::from_slice(&bytes).map_err(|_| TokenFailure::Unavailable)?;
            let header =
                AuthHeader::from_bearer(&parsed.access_token).ok_or(TokenFailure::Unavailable)?;
            let missing_scopes = match parsed.scope.as_deref() {
                Some(returned_scope) => {
                    let granted: BTreeSet<&str> = returned_scope.split_whitespace().collect();
                    let missing: Vec<String> = scopes
                        .iter()
                        .filter(|req| !granted.contains(**req))
                        .map(|req| (*req).to_owned())
                        .collect();
                    if !scopes.is_empty() && missing.len() == scopes.len() {
                        return Err(TokenFailure::ScopeDenied);
                    }
                    missing
                }
                None => Vec::new(),
            };
            return Ok(OauthToken {
                header,
                missing_scopes,
            });
        }
        match status {
            StatusCode::UNAUTHORIZED => return Err(TokenFailure::Refused),
            StatusCode::BAD_REQUEST => {
                let bytes = match open_compliance_core::connector_response_limit::read_response_body(
                    response,
                    Some(deadline),
                    None,
                )
                .await
                {
                    Ok(bytes) => bytes,
                    Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                        return Err(TokenFailure::ResponseTooLarge);
                    }
                    Err(
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                        | open_compliance_core::connector_response_limit::BodyReadError::Transport,
                    ) => Vec::new(),
                };
                return Err(classify_token_bad_request(&bytes));
            }
            StatusCode::FORBIDDEN => {
                let bytes = match open_compliance_core::connector_response_limit::read_response_body(
                    response,
                    Some(deadline),
                    None,
                )
                .await
                {
                    Ok(bytes) => bytes,
                    Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                        return Err(TokenFailure::ResponseTooLarge);
                    }
                    Err(
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                        | open_compliance_core::connector_response_limit::BodyReadError::Transport,
                    ) => Vec::new(),
                };
                return Err(classify_token_forbidden(&bytes));
            }
            StatusCode::TOO_MANY_REQUESTS => {
                rate_limited = true;
                if retries > BACKOFF_DOUBLINGS {
                    return Err(TokenFailure::RateLimited);
                }
                let wait = wait_for_retry(response.headers(), backoff_unit, retries);
                if wait >= deadline.saturating_duration_since(Instant::now()) {
                    return Err(TokenFailure::RateLimited);
                }
                tokio::time::sleep(wait).await;
                retries += 1;
            }
            _ => return Err(TokenFailure::Unavailable),
        }
    }
}
