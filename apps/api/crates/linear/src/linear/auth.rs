//! Linear authentication: mutually exclusive OAuth 2.0 bearer token files (`token_file`) and
//! OAuth 2.0 `client_credentials` apps (`oauth_app`, `POST https://api.linear.app/oauth/token`).
//!
//! Reference: <https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens>
//!
//! OAuth client secrets and bearer access tokens stay in memory for one run only: they are never
//! persisted to disk or PostgreSQL, returned in HTTP responses, or printed in logs or `Debug`,
//! and credential buffers are wiped with volatile writes on drop.

use std::{
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use reqwest::{Client, StatusCode, header};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::Url;
use utoipa::ToSchema;

use super::{
    client::{
        ApiToken, FetchError, MAX_RESPONSE_BODY_BYTES, MAX_TOKEN_LENGTH, read_bounded_body,
        wait_for_retry,
    },
    rules,
};
use crate::secret_file;

/// Environment variable naming the workspace that owns the Linear connector.
pub const WORKSPACE: &str = "OPEN_COMPLIANCE_LINEAR_WORKSPACE";
/// Environment variable naming the canonical Linear workspace `urlKey` slug.
pub const ORGANIZATION: &str = "OPEN_COMPLIANCE_LINEAR_ORGANIZATION";
/// Environment variable naming the legacy/backwards-compatible OAuth 2.0 bearer token file.
pub const TOKEN_FILE: &str = "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE";
/// Environment variable naming the Linear OAuth 2.0 `client_credentials` app client ID.
pub const CLIENT_ID: &str = "OPEN_COMPLIANCE_LINEAR_CLIENT_ID";
/// Environment variable naming the Linear OAuth 2.0 `client_credentials` app client secret file.
pub const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE";

/// Every Linear deployment setting; the connector is configured when any is set.
pub const SETTINGS: [&str; 5] = [
    WORKSPACE,
    ORGANIZATION,
    TOKEN_FILE,
    CLIENT_ID,
    CLIENT_SECRET_FILE,
];

/// Official Linear OAuth 2.0 token endpoint path (`POST https://api.linear.app/oauth/token`).
/// Reference: <https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens>
pub const OAUTH_TOKEN_PATH: &str = "/oauth/token";

/// Which server-side credential mode authenticates Linear GraphQL API calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = LinearAuthMode)]
pub enum AuthMode {
    /// Pre-minted OAuth 2.0 `read`-scope bearer token read from `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE`.
    TokenFile,
    /// OAuth 2.0 `client_credentials` app exchanging `OPEN_COMPLIANCE_LINEAR_CLIENT_ID` and
    /// `OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE` at `POST https://api.linear.app/oauth/token`.
    OauthApp,
}

impl AuthMode {
    /// Static human-readable display hint describing the authentication mode. Never contains a
    /// host filesystem path or secret material.
    pub const fn credential_source_hint(self) -> &'static str {
        match self {
            Self::TokenFile => "OAuth 2.0 bearer token",
            Self::OauthApp => "OAuth 2.0 client credentials app",
        }
    }
}

/// Server-side credentials for one Linear workspace. Files are read fresh at run time so rotation
/// requires no restart; neither file paths nor secret contents ever print in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub enum Credentials {
    /// Mode A (backwards-compatible): OAuth 2.0 bearer token file (`Authorization: Bearer <token>`).
    TokenFile { file: PathBuf },
    /// Mode B (recommended for scheduled runs): OAuth 2.0 `client_credentials` app.
    OauthApp {
        client_id: String,
        client_secret_file: PathBuf,
    },
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TokenFile { .. } => formatter
                .debug_struct("Credentials::TokenFile")
                .finish_non_exhaustive(),
            Self::OauthApp { client_id, .. } => formatter
                .debug_struct("Credentials::OauthApp")
                .field("client_id", client_id)
                .finish_non_exhaustive(),
        }
    }
}

impl Credentials {
    pub const fn mode(&self) -> AuthMode {
        match self {
            Self::TokenFile { .. } => AuthMode::TokenFile,
            Self::OauthApp { .. } => AuthMode::OauthApp,
        }
    }

    pub fn file_path(&self) -> &Path {
        match self {
            Self::TokenFile { file } => file.as_path(),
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
            Self::TokenFile { .. } => None,
            Self::OauthApp { client_id, .. } => Some(client_id.as_str()),
        }
    }
}

/// Validates a Linear OAuth 2.0 client ID: non-empty printable ASCII without whitespace, bounded
/// by [`MAX_TOKEN_LENGTH`].
pub fn valid_client_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TOKEN_LENGTH
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

/// A Linear OAuth 2.0 client secret held in memory only; never prints and wipes its bytes on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientSecret(String);

impl fmt::Debug for ClientSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecret(..)")
    }
}

impl Drop for ClientSecret {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl ClientSecret {
    /// Trims surrounding whitespace; returns `None` if empty, oversized, or containing control
    /// characters.
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_TOKEN_LENGTH
            || trimmed.chars().any(char::is_control)
        {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Reads and validates a Linear OAuth 2.0 client secret file via `secret_file::read` (non-blocking,
/// regular file only, no symlinks, bounded to 64 KiB) without leaking its contents.
pub async fn read_client_secret_file(path: &Path) -> Option<ClientSecret> {
    secret_file::read(path)
        .await
        .ok()
        .and_then(|buffer| ClientSecret::parse(buffer.as_str()))
}

/// Why obtaining a Linear OAuth 2.0 `client_credentials` token from `POST /oauth/token` failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFailure {
    /// Linear refused the client ID, client secret, or `client_credentials` grant (`401`,
    /// `invalid_client`, `unauthorized_client`, `unsupported_grant_type`, `access_denied`,
    /// Linear's `"Error"` grant-type refusal, or non-scope `403`).
    Refused,
    /// Linear refused the requested `read` scope (`400` `invalid_scope`, scope `403`, or returned
    /// `scope` omitting `read`).
    ScopeDenied,
    /// Linear rate-limited `POST /oauth/token` beyond the retry budget or run deadline.
    RateLimited,
    /// Transient OAuth error, 5xx, network failure, timeout, malformed response, or
    /// unusable `access_token`.
    Unavailable,
    /// Token response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

/// An in-memory Linear OAuth 2.0 `client_credentials` bearer token for one run, with optional
/// expiration tracked from `expires_in`.
#[derive(Clone)]
pub struct OauthAccessToken {
    header: header::HeaderValue,
    expires_at: Option<Instant>,
}

impl fmt::Debug for OauthAccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OauthAccessToken")
            .finish_non_exhaustive()
    }
}

impl OauthAccessToken {
    pub(crate) fn header(&self) -> &header::HeaderValue {
        &self.header
    }

    pub(crate) fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|exp| Instant::now() >= exp)
    }
}

/// Per-run authorization session passed through Linear GraphQL calls. Never persists across runs.
pub enum AuthSession<'a> {
    /// Mode A: static OAuth 2.0 bearer token read from `OPEN_COMPLIANCE_LINEAR_TOKEN_FILE`.
    Static { header: header::HeaderValue },
    /// Mode B: OAuth 2.0 `client_credentials` app token minted for this run, refreshed on
    /// `expires_in` expiry or at most once on a mid-run `401` / `AUTHENTICATION_ERROR`.
    Oauth {
        client_id: &'a str,
        secret: &'a ClientSecret,
        token: OauthAccessToken,
        refreshed_on_auth_error: bool,
    },
}

impl<'a> AuthSession<'a> {
    pub fn from_static(header: header::HeaderValue) -> Self {
        Self::Static { header }
    }

    pub fn from_oauth(
        client_id: &'a str,
        secret: &'a ClientSecret,
        token: OauthAccessToken,
    ) -> Self {
        Self::Oauth {
            client_id,
            secret,
            token,
            refreshed_on_auth_error: false,
        }
    }

    pub(crate) fn header(&self) -> &header::HeaderValue {
        match self {
            Self::Static { header } => header,
            Self::Oauth { token, .. } => token.header(),
        }
    }
}

struct WipedString(String);

impl Drop for WipedString {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

/// Linear OAuth 2.0 apps created after Dec 1, 2023 return `scope` as a string (for example `"read"`
/// or `"read write"`); apps created before Dec 1, 2023 return an array of strings (for example
/// `["read"]`).
/// Reference: <https://linear.app/developers/oauth-2-0-authentication>
#[derive(Deserialize)]
#[serde(untagged)]
enum ReturnedScope {
    Text(String),
    List(Vec<String>),
}

impl ReturnedScope {
    fn contains_scope(&self, required: &str) -> bool {
        match self {
            Self::Text(raw) => raw
                .split(|ch: char| ch.is_ascii_whitespace() || ch == ',')
                .filter(|item| !item.is_empty())
                .any(|item| item == required),
            Self::List(items) => items.iter().any(|item| item.trim() == required),
        }
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<ReturnedScope>,
}

#[derive(Deserialize)]
struct TokenErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn token_url(origin: &Url) -> Url {
    let mut url = origin.clone();
    url.set_path(OAUTH_TOKEN_PATH);
    url.set_query(None);
    url.set_fragment(None);
    url
}

fn classify_token_bad_request(bytes: &[u8]) -> TokenFailure {
    let Ok(body) = serde_json::from_slice::<TokenErrorBody>(bytes) else {
        return TokenFailure::Unavailable;
    };
    let error = body
        .error
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let description = body
        .error_description
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if error == "invalid_scope"
        || description.contains("invalid_scope")
        || description.contains("invalid scope")
        || (error == "error" && description.contains("scope"))
    {
        return TokenFailure::ScopeDenied;
    }
    if matches!(error.as_str(), "temporarily_unavailable" | "server_error") {
        return TokenFailure::Unavailable;
    }
    if matches!(
        error.as_str(),
        "invalid_client"
            | "unauthorized_client"
            | "unsupported_grant_type"
            | "access_denied"
            | "invalid_grant"
    ) {
        return TokenFailure::Refused;
    }
    // Linear's documented error when client credentials tokens are not enabled on the OAuth2 app:
    // `{"error":"Error","error_description":"Client does not support the client_credentials grant type"}`
    // Reference: <https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens>
    if error == "error"
        && [
            "client_credentials",
            "grant",
            "client",
            "secret",
            "credential",
            "unauthorized",
            "invalid",
            "revoked",
            "disabled",
        ]
        .iter()
        .any(|needle| description.contains(needle))
    {
        return TokenFailure::Refused;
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

/// Exchanges OAuth 2.0 `client_credentials` at `POST {origin}/oauth/token` for a strictly
/// read-only (`scope=read`) Linear `app` actor bearer token.
///
/// Reference: <https://linear.app/developers/oauth-2-0-authentication#client-credentials-tokens>
pub async fn request_oauth_token(
    client: &Client,
    origin: &Url,
    client_id: &str,
    secret: &ClientSecret,
    backoff_unit: Duration,
    deadline: Instant,
) -> Result<OauthAccessToken, TokenFailure> {
    let url = token_url(origin);
    let form_body = WipedString(
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "client_credentials"),
                ("scope", rules::READ_SCOPE),
                ("client_id", client_id),
                ("client_secret", secret.as_str()),
            ])
            .finish(),
    );

    let mut rate_limited = false;
    let mut retries = 0u32;

    loop {
        if Instant::now() >= deadline {
            return Err(if rate_limited {
                TokenFailure::RateLimited
            } else {
                TokenFailure::Unavailable
            });
        }
        let request = client
            .post(url.clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(form_body.0.as_bytes().to_vec());
        let response = match tokio::time::timeout_at(deadline, request.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => return Err(TokenFailure::Unavailable),
            Err(_) if rate_limited => return Err(TokenFailure::RateLimited),
            Err(_) => return Err(TokenFailure::Unavailable),
        };
        let status = response.status();
        let headers = response.headers().clone();

        if status.is_success() {
            let mut bytes =
                read_bounded_body(response, deadline, MAX_RESPONSE_BODY_BYTES, rate_limited)
                    .await
                    .map_err(|error| match error {
                        FetchError::RateLimited => TokenFailure::RateLimited,
                        FetchError::ResponseTooLarge => TokenFailure::ResponseTooLarge,
                        _ => TokenFailure::Unavailable,
                    })?;
            let parsed = serde_json::from_slice::<TokenResponse>(&bytes);
            secret_file::wipe_bytes(&mut bytes);
            let parsed = parsed.map_err(|_| TokenFailure::Unavailable)?;
            let raw_access_token = WipedString(parsed.access_token);

            if let Some(token_type) = parsed.token_type.as_deref()
                && !token_type.trim().eq_ignore_ascii_case("bearer")
            {
                return Err(TokenFailure::Unavailable);
            }
            if let Some(scope) = parsed.scope.as_ref()
                && !scope.contains_scope(rules::READ_SCOPE)
            {
                return Err(TokenFailure::ScopeDenied);
            }

            let api_token = ApiToken::parse_checked(&raw_access_token.0)
                .map_err(|_| TokenFailure::Unavailable)?;
            let header = api_token
                .authorization_header()
                .map_err(|_| TokenFailure::Unavailable)?;
            let expires_at = parsed
                .expires_in
                .filter(|seconds| *seconds > 0)
                .and_then(|seconds| Instant::now().checked_add(Duration::from_secs(seconds)));
            return Ok(OauthAccessToken { header, expires_at });
        }

        match status {
            StatusCode::UNAUTHORIZED => return Err(TokenFailure::Refused),
            StatusCode::BAD_REQUEST => {
                let bytes = match read_bounded_body(
                    response,
                    deadline,
                    MAX_RESPONSE_BODY_BYTES,
                    rate_limited,
                )
                .await
                {
                    Ok(bytes) => bytes,
                    Err(FetchError::ResponseTooLarge) => {
                        return Err(TokenFailure::ResponseTooLarge);
                    }
                    Err(_) => Vec::new(),
                };
                return Err(classify_token_bad_request(&bytes));
            }
            StatusCode::FORBIDDEN => {
                let bytes = match read_bounded_body(
                    response,
                    deadline,
                    MAX_RESPONSE_BODY_BYTES,
                    rate_limited,
                )
                .await
                {
                    Ok(bytes) => bytes,
                    Err(FetchError::ResponseTooLarge) => {
                        return Err(TokenFailure::ResponseTooLarge);
                    }
                    Err(_) => Vec::new(),
                };
                return Err(classify_token_forbidden(&bytes));
            }
            StatusCode::TOO_MANY_REQUESTS => {
                rate_limited = true;
                if retries > BACKOFF_DOUBLINGS {
                    return Err(TokenFailure::RateLimited);
                }
                let wait = wait_for_retry(&headers, backoff_unit, retries);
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
