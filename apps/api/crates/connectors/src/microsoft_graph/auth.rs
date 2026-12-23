//! Short-lived Microsoft Entra ID OAuth 2.0 client-credentials tokens. An app registration
//! authenticates at its tenant's token endpoint with a client secret or a PS256 JWT client
//! assertion signed by its RSA certificate (`x5t#S256`). Tokens, secrets, and private keys stay
//! in memory only and are never stored, logged, or returned.

use std::path::{Path, PathBuf};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The Microsoft Entra ID sign-in host of the public cloud.
const LOGIN_HOST: &str = "https://login.microsoftonline.com";
/// The Microsoft Graph application scope (`/.default`) granting the application permissions an
/// administrator consented to.
pub const GRAPH_SCOPE: &str = "https://graph.microsoft.com/.default";
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Lifetime of a signed client assertion: the ten minutes MSAL gives the assertions it signs.
const ASSERTION_LIFETIME_MINUTES: i64 = 10;

/// How an Entra app registration authenticates to the token endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialSource {
    ClientSecret,
    ClientCertificate,
}

/// Where the server gets a Microsoft Graph or Entra app-registration token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// A client secret read from a server-side file.
    ClientSecret { client_id: String, file: PathBuf },
    /// A certificate and its RSA private key in a PEM file on the server.
    ClientCertificate { client_id: String, file: PathBuf },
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
}

/// Why a run could not obtain an OAuth 2.0 bearer token from Microsoft Entra ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// The secret or certificate could not be read on the server.
    Unreadable,
    /// The certificate file's private key is not an RSA key. Microsoft's certificate sign-in
    /// takes an assertion signed with PS256, an RSA signature.
    NotRsaKey,
    /// Microsoft Entra ID refused the credential, for example an expired secret or certificate.
    Refused,
    /// The token endpoint could not be reached or answered unexpectedly.
    Unavailable,
    /// The token endpoint returned a `2xx` response larger than the deployment limit allows.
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

pub fn token_endpoint(tenant: &str) -> String {
    format!("{LOGIN_HOST}/{tenant}/oauth2/v2.0/token")
}

/// The PEM block of the first item whose label ends with `suffix`, such as `PRIVATE KEY`.
pub fn pem_block<'a>(pem: &'a str, suffix: &str) -> Option<&'a str> {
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

/// The certificate file's RSA private key. A key the file holds that is an elliptic curve or
/// Edwards key is named as not RSA, not as unreadable.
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

/// A client assertion for the token endpoint, signed with the certificate's RSA private key.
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
        exp: (now + Duration::minutes(ASSERTION_LIFETIME_MINUTES)).timestamp(),
    };
    jsonwebtoken::encode(&header, &claims, &key).map_err(|_| AuthError::Unreadable)
}

async fn read_file(path: &Path) -> Result<String, AuthError> {
    let value = crate::saved_settings::auth_file(path)
        .await
        .ok_or(AuthError::Unreadable)?;
    let value = value.trim();
    if value.is_empty() {
        return Err(AuthError::Unreadable);
    }
    Ok(value.to_owned())
}

/// What the token endpoint's HTTP status says about the credential. A rate limit (`429`) or a
/// timeout (`408`) says nothing about the credential and stays [`AuthError::Unavailable`].
pub fn token_status(status: StatusCode) -> Result<(), AuthError> {
    match status {
        status if status.is_success() => Ok(()),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT => Err(AuthError::Unavailable),
        status if status.is_client_error() => Err(AuthError::Refused),
        _ => Err(AuthError::Unavailable),
    }
}

/// What the token endpoint's status and OAuth 2.0 error body say about the credential. Throttling
/// (`429`), request timeouts (`408`), and transient server error codes (`temporarily_unavailable`,
/// `server_error`) stay [`AuthError::Unavailable`], never [`AuthError::Refused`].
pub fn token_error_status(status: StatusCode, body: Option<&Value>) -> Result<(), AuthError> {
    if status.is_success() {
        return Ok(());
    }
    if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::REQUEST_TIMEOUT {
        return Err(AuthError::Unavailable);
    }
    if let Some(code) = body
        .and_then(|value| value.get("error"))
        .and_then(Value::as_str)
        .map(str::trim)
    {
        if code.eq_ignore_ascii_case("temporarily_unavailable")
            || code.eq_ignore_ascii_case("server_error")
        {
            return Err(AuthError::Unavailable);
        }
        if code.eq_ignore_ascii_case("invalid_client")
            || code.eq_ignore_ascii_case("invalid_grant")
            || code.eq_ignore_ascii_case("unauthorized_client")
            || code.eq_ignore_ascii_case("access_denied")
            || code.eq_ignore_ascii_case("invalid_scope")
            || code.eq_ignore_ascii_case("expired_token")
        {
            return Err(AuthError::Refused);
        }
    }
    token_status(status)
}

async fn client_credentials(
    client: &reqwest::Client,
    endpoint: &str,
    form: &[(&str, &str)],
) -> Result<String, AuthError> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let response = client
        .post(endpoint)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body)
        .send()
        .await
        .map_err(|_| AuthError::Unavailable)?;
    let status = response.status();
    if !status.is_success() {
        let error_body = crate::http_support::read_error_body(response, None, None)
            .await
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        return Err(token_error_status(status, error_body.as_ref())
            .err()
            .unwrap_or(AuthError::Unavailable));
    }
    let bytes = crate::http_support::read_response_body(response, None, None)
        .await
        .map_err(|error| match error {
            crate::http_support::BodyReadError::TooLarge => AuthError::ResponseTooLarge,
            crate::http_support::BodyReadError::TimedOut
            | crate::http_support::BodyReadError::Transport => AuthError::Unavailable,
        })?;
    serde_json::from_slice::<TokenResponse>(&bytes)
        .map(|token| token.access_token)
        .map_err(|_| AuthError::Unavailable)
}

async fn token_for_scope_inner(
    client: &reqwest::Client,
    endpoint: &str,
    tenant: &str,
    credentials: &Credentials,
    scope: &str,
) -> Result<String, AuthError> {
    match credentials {
        Credentials::ClientSecret { client_id, file } => {
            let secret = read_file(file).await?;
            client_credentials(
                client,
                endpoint,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_secret", &secret),
                    ("scope", scope),
                ],
            )
            .await
        }
        Credentials::ClientCertificate { client_id, file } => {
            let pem = read_file(file).await?;
            let assertion = client_assertion(&pem, client_id, &token_endpoint(tenant))?;
            client_credentials(
                client,
                endpoint,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", &assertion),
                    ("scope", scope),
                ],
            )
            .await
        }
    }
}

/// Acquires a fresh OAuth 2.0 bearer token for the configured app registration and `scope`.
pub async fn token_for_scope(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
    scope: &str,
) -> Result<String, AuthError> {
    let endpoint = token_endpoint(tenant);
    token_for_scope_inner(client, &endpoint, tenant, credentials, scope).await
}

/// Acquires a fresh OAuth 2.0 bearer token against an overridden token endpoint in tests, keeping
/// the JWT assertion `aud` set to the tenant's real token endpoint.
#[cfg(any(test, feature = "test-support"))]
pub async fn token_for_scope_at(
    client: &reqwest::Client,
    endpoint: &str,
    tenant: &str,
    credentials: &Credentials,
    scope: &str,
) -> Result<String, AuthError> {
    token_for_scope_inner(client, endpoint, tenant, credentials, scope).await
}

/// Acquires a fresh Microsoft Graph token (`https://graph.microsoft.com/.default`) for the app
/// registration.
pub async fn graph_token(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
) -> Result<String, AuthError> {
    token_for_scope(client, tenant, credentials, GRAPH_SCOPE).await
}
