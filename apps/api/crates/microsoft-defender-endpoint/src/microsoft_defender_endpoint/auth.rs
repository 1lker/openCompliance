//! Short-lived Microsoft Defender for Endpoint tokens obtained directly from Microsoft Entra ID
//! using this connector's own app registration. Authenticates via OAuth 2.0 client credentials
//! with either a server-side client secret file or a PEM X.509 certificate + RSA private key
//! signing a PS256 JWT client assertion (`x5t#S256`).
//!
//! Secrets, private keys, client assertions, and bearer access tokens stay in memory only and
//! are never stored, logged, or returned.

use std::{
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{Duration as ChronoDuration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use reqwest::{StatusCode, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use url::Url;
use utoipa::ToSchema;

/// The Microsoft Entra ID sign-in origin of the public cloud.
pub const LOGIN_ORIGIN: &str = "https://login.microsoftonline.com";
/// The OAuth 2.0 scope for WindowsDefenderATP application permissions
/// (`Machine.Read.All`, `Vulnerability.Read.All`).
pub(crate) const DEFENDER_SCOPE: &str = "https://api.securitycenter.microsoft.com/.default";
/// The OAuth 2.0 scope for Microsoft Graph Security application permissions
/// (`SecurityAlert.Read.All`, `SecurityIncident.Read.All`, optional `ThreatHunting.Read.All`).
pub(crate) const GRAPH_SCOPE: &str = "https://graph.microsoft.com/.default";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Lifetime of a signed client assertion: the ten minutes MSAL gives the assertions it signs.
const ASSERTION_LIFETIME_MINUTES: i64 = 10;

/// How this connector's Entra app registration authenticates to the token endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MicrosoftDefenderEndpointCredentialSource)]
pub enum CredentialSource {
    ClientSecret,
    ClientCertificate,
}

/// App registration credentials on the server. Files are read fresh on each run so credential
/// rotation requires no restart; secrets and keys never print.
#[derive(Clone, PartialEq, Eq)]
pub enum Credentials {
    /// A client secret read from a server-side file.
    ClientSecret { client_id: String, file: PathBuf },
    /// An X.509 certificate and its RSA private key in a PEM file on the server.
    ClientCertificate { client_id: String, file: PathBuf },
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientSecret { client_id, .. } => formatter
                .debug_struct("Credentials::ClientSecret")
                .field("client_id", client_id)
                .finish_non_exhaustive(),
            Self::ClientCertificate { client_id, .. } => formatter
                .debug_struct("Credentials::ClientCertificate")
                .field("client_id", client_id)
                .finish_non_exhaustive(),
        }
    }
}

impl Credentials {
    pub fn source(&self) -> CredentialSource {
        match self {
            Self::ClientSecret { .. } => CredentialSource::ClientSecret,
            Self::ClientCertificate { .. } => CredentialSource::ClientCertificate,
        }
    }

    pub fn client_id(&self) -> &str {
        match self {
            Self::ClientSecret { client_id, .. } | Self::ClientCertificate { client_id, .. } => {
                client_id
            }
        }
    }

    /// Server-side file path for connector inventory reference display; the file content stays in
    /// memory only.
    pub fn file_path(&self) -> String {
        match self {
            Self::ClientSecret { file, .. } | Self::ClientCertificate { file, .. } => {
                file.display().to_string()
            }
        }
    }
}

/// A short-lived bearer access token. Marked sensitive for HTTP tracing and redacted in `Debug`.
pub struct AccessToken(header::HeaderValue);

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl AccessToken {
    /// Wraps a raw OAuth bearer token as a sensitive `Authorization` header value.
    pub fn new(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        let mut header = header::HeaderValue::from_str(&format!("Bearer {value}")).ok()?;
        header.set_sensitive(true);
        Some(Self(header))
    }

    pub(crate) fn header_value(&self) -> header::HeaderValue {
        self.0.clone()
    }
}

/// Why token acquisition failed before the Defender API could be called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// The secret or certificate file could not be read, was empty, or held no valid certificate.
    Unreadable,
    /// The certificate file's private key is not an RSA key; Entra client assertions require PS256.
    NotRsaKey,
    /// Tenant admin consent for `Machine.Read.All` is missing (`AADSTS65001` / `consent_required`).
    ConsentMissing,
    /// Entra refused the app credentials (e.g., expired or invalid client secret or assertion).
    Refused,
    /// The token endpoint throttled requests beyond the retry budget or run deadline.
    RateLimited,
    /// The token endpoint was temporarily unavailable, returned 5xx, timed out, or answered oddly.
    Unavailable,
    /// The token response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Serialize)]
struct AssertionClaims<'a> {
    aud: &'a str,
    iss: &'a str,
    sub: &'a str,
    jti: String,
    nbf: i64,
    exp: i64,
}

/// Builds `{login_origin}/{tenant_id}/oauth2/v2.0/token`.
pub fn token_endpoint(login_origin: &Url, tenant_id: &str) -> Url {
    let mut url = login_origin.clone();
    url.set_path(&format!("/{tenant_id}/oauth2/v2.0/token"));
    url.set_query(None);
    url.set_fragment(None);
    url
}

/// The PEM block of the first item whose label ends with `suffix`, such as `PRIVATE KEY`.
fn pem_block<'a>(pem: &'a str, suffix: &str) -> Option<&'a str> {
    const BEGIN: &str = "-----BEGIN ";
    let mut search = 0;
    loop {
        let start = search + pem[search..].find(BEGIN)?;
        let label_start = start + BEGIN.len();
        let label_end = label_start + pem[label_start..].find("-----")?;
        let label = &pem[label_start..label_end];
        let end_marker = format!("-----END {label}-----");
        let end = label_end + pem[label_end..].find(&end_marker)? + end_marker.len();
        if label.ends_with(suffix) {
            return Some(&pem[start..end]);
        }
        search = end;
    }
}

/// The base64url SHA-256 thumbprint of the certificate's DER encoding (`x5t#S256`).
pub fn thumbprint(pem: &str) -> Option<String> {
    let block = pem_block(pem, "CERTIFICATE")?;
    let body: String = block
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .flat_map(|line| line.trim().chars())
        .collect();
    let der = STANDARD.decode(body).ok()?;
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(der)))
}

/// Extracts the RSA private key from a PEM file. An elliptic-curve or Edwards private key is
/// distinguished as [`AuthError::NotRsaKey`] rather than unreadable.
fn signing_key(pem: &str) -> Result<EncodingKey, AuthError> {
    let block = pem_block(pem, "PRIVATE KEY").ok_or(AuthError::Unreadable)?;
    EncodingKey::from_rsa_pem(block.as_bytes()).map_err(|_| {
        if block.starts_with("-----BEGIN EC PRIVATE KEY-----")
            || EncodingKey::from_ec_pem(block.as_bytes()).is_ok()
            || EncodingKey::from_ed_pem(block.as_bytes()).is_ok()
        {
            AuthError::NotRsaKey
        } else {
            AuthError::Unreadable
        }
    })
}

/// Signs a PS256 JWT client assertion for the Entra token endpoint with `x5t#S256`.
pub fn client_assertion(pem: &str, client_id: &str, audience: &str) -> Result<String, AuthError> {
    let key = signing_key(pem)?;
    let mut header = Header::new(Algorithm::PS256);
    header.x5t_s256 = Some(thumbprint(pem).ok_or(AuthError::Unreadable)?);
    let now = Utc::now();
    let claims = AssertionClaims {
        aud: audience,
        iss: client_id,
        sub: client_id,
        jti: crate::access::random_token().map_err(|_| AuthError::Unreadable)?,
        nbf: now.timestamp(),
        exp: (now + ChronoDuration::minutes(ASSERTION_LIFETIME_MINUTES)).timestamp(),
    };
    jsonwebtoken::encode(&header, &claims, &key).map_err(|_| AuthError::Unreadable)
}

async fn read_secret_file(path: &Path) -> Result<String, AuthError> {
    let value = tokio::fs::read_to_string(path)
        .await
        .map_err(|_| AuthError::Unreadable)?;
    let value = value.trim();
    if value.is_empty() {
        return Err(AuthError::Unreadable);
    }
    Ok(value.to_owned())
}

/// Classifies an Entra token endpoint error status and optional JSON body.
/// Transient errors (`temporarily_unavailable`, `server_error`, 408, 5xx) never classify as
/// `Refused`; `AADSTS65001` / `consent_required` / `interaction_required` classify as
/// `ConsentMissing`.
pub(crate) fn classify_token_error(
    status: StatusCode,
    body: Option<&serde_json::Value>,
) -> AuthError {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return AuthError::RateLimited;
    }
    let error_code = body
        .and_then(|value| value.get("error"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim);
    let description = body
        .and_then(|value| value.get("error_description"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let description_lower = description.to_ascii_lowercase();
    let numeric_codes: Vec<i64> = body
        .and_then(|value| value.get("error_codes"))
        .and_then(serde_json::Value::as_array)
        .map(|items| items.iter().filter_map(serde_json::Value::as_i64).collect())
        .unwrap_or_default();

    if error_code.is_some_and(|code| {
        code.eq_ignore_ascii_case("temporarily_unavailable")
            || code.eq_ignore_ascii_case("server_error")
    }) {
        return AuthError::Unavailable;
    }
    if status == StatusCode::REQUEST_TIMEOUT || status.is_server_error() {
        return AuthError::Unavailable;
    }

    let consent_missing = numeric_codes.contains(&65001)
        || description_lower.contains("aadsts65001")
        || description_lower.contains("admin consent")
        || description_lower.contains("has not consented")
        || error_code.is_some_and(|code| {
            code.eq_ignore_ascii_case("consent_required")
                || code.eq_ignore_ascii_case("interaction_required")
                || (code.eq_ignore_ascii_case("unauthorized_client")
                    && description_lower.contains("consent"))
        });
    if consent_missing {
        return AuthError::ConsentMissing;
    }

    let permanent_refusal = numeric_codes
        .iter()
        .any(|code| matches!(code, 7000215 | 7000222 | 700016 | 700027))
        || description_lower.contains("aadsts7000215")
        || description_lower.contains("aadsts7000222")
        || description_lower.contains("aadsts700016")
        || description_lower.contains("aadsts700027")
        || error_code.is_some_and(|code| {
            code.eq_ignore_ascii_case("invalid_client")
                || code.eq_ignore_ascii_case("invalid_grant")
                || code.eq_ignore_ascii_case("unauthorized_client")
                || code.eq_ignore_ascii_case("access_denied")
        });
    if permanent_refusal || status.is_client_error() {
        return AuthError::Refused;
    }

    AuthError::Unavailable
}

async fn post_client_credentials(
    client: &reqwest::Client,
    endpoint: &Url,
    form: &[(&str, &str)],
    backoff_unit: Duration,
    deadline: Instant,
) -> Result<AccessToken, AuthError> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let mut rate_limited = false;
    let mut retries = 0u32;
    loop {
        let request = client
            .post(endpoint.clone())
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body.clone());
        let response = match tokio::time::timeout_at(deadline, request.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => return Err(AuthError::Unavailable),
            Err(_) if rate_limited => return Err(AuthError::RateLimited),
            Err(_) => return Err(AuthError::Unavailable),
        };
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            rate_limited = true;
            if retries > BACKOFF_DOUBLINGS {
                return Err(AuthError::RateLimited);
            }
            let named =
                retry_after_header(response.headers(), Utc::now()).filter(|wait| !wait.is_zero());
            let wait = named.unwrap_or_else(|| backoff_unit * 2u32.pow(retries));
            if wait >= deadline.saturating_duration_since(Instant::now()) {
                return Err(AuthError::RateLimited);
            }
            tokio::time::sleep(wait).await;
            retries += 1;
            continue;
        }
        match open_compliance_core::connector_response_limit::read_response_status_first(
            response,
            Some(deadline),
            None,
            |_| true,
        )
        .await
        {
            Ok(
                open_compliance_core::connector_response_limit::CheckedResponseBody::Success(
                    payload,
                ),
            ) => {
                let parsed: TokenResponse =
                    serde_json::from_slice(&payload).map_err(|_| AuthError::Unavailable)?;
                return AccessToken::new(&parsed.access_token).ok_or(AuthError::Unavailable);
            }
            Ok(open_compliance_core::connector_response_limit::CheckedResponseBody::Error {
                status,
                body,
            }) => {
                let error_body = body
                    .as_deref()
                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok());
                return Err(classify_token_error(status, error_body.as_ref()));
            }
            Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                return Err(AuthError::ResponseTooLarge);
            }
            Err(open_compliance_core::connector_response_limit::BodyReadError::Transport) => {
                return Err(AuthError::Unavailable);
            }
            Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut)
                if rate_limited =>
            {
                return Err(AuthError::RateLimited);
            }
            Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut) => {
                return Err(AuthError::Unavailable);
            }
        }
    }
}

/// Acquires a fresh bearer token scoped to `scope` (for example [`DEFENDER_SCOPE`] or
/// [`GRAPH_SCOPE`]).
pub(crate) async fn acquire_token_for_scope(
    client: &reqwest::Client,
    login_origin: &Url,
    tenant_id: &str,
    credentials: &Credentials,
    scope: &str,
    backoff_unit: Duration,
    deadline: Instant,
) -> Result<AccessToken, AuthError> {
    let endpoint = token_endpoint(login_origin, tenant_id);
    match credentials {
        Credentials::ClientSecret { client_id, file } => {
            let secret = read_secret_file(file).await?;
            post_client_credentials(
                client,
                &endpoint,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_secret", &secret),
                    ("scope", scope),
                ],
                backoff_unit,
                deadline,
            )
            .await
        }
        Credentials::ClientCertificate { client_id, file } => {
            let pem = read_secret_file(file).await?;
            let assertion = client_assertion(&pem, client_id, endpoint.as_str())?;
            post_client_credentials(
                client,
                &endpoint,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", &assertion),
                    ("scope", scope),
                ],
                backoff_unit,
                deadline,
            )
            .await
        }
    }
}

/// Acquires a fresh bearer token scoped to Microsoft Defender for Endpoint
/// (`https://api.securitycenter.microsoft.com/.default`).
pub async fn acquire_token(
    client: &reqwest::Client,
    login_origin: &Url,
    tenant_id: &str,
    credentials: &Credentials,
    backoff_unit: Duration,
    deadline: Instant,
) -> Result<AccessToken, AuthError> {
    acquire_token_for_scope(
        client,
        login_origin,
        tenant_id,
        credentials,
        DEFENDER_SCOPE,
        backoff_unit,
        deadline,
    )
    .await
}
