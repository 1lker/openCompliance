//! Azure DevOps Services authentication: Microsoft Entra service principal (client secret or
//! PS256 certificate assertion), Microsoft Entra managed identity, delegated bearer token, or
//! read-only Personal Access Token (PAT).
//!
//! Azure DevOps OAuth is deprecated (no new app registrations since April 2025; full deprecation
//! scheduled for 2026) and is NOT implemented here. Secrets, private keys, assertions, and tokens
//! never print via `Debug` or `Display`, and `Authorization` headers are marked sensitive.

use std::fmt;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::{Client, StatusCode, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use utoipa::ToSchema;

use super::constants::{
    ADO_ENTRA_RESOURCE_ID, ADO_ENTRA_SCOPE, ASSERTION_LIFETIME_MINUTES, ENTRA_LOGIN_HOST,
    IMDS_API_VERSION, IMDS_TOKEN_URL,
};

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const MAX_SECRET_BYTES: usize = 64 * 1024;

/// Supported non-OAuth authentication kinds for Azure DevOps Services.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureDevopsAuthKind)]
pub enum AuthKind {
    /// Microsoft Entra service principal with a client secret (`client_credentials` grant).
    EntraClientSecret,
    /// Microsoft Entra service principal with a certificate (`PS256` JWT client assertion).
    EntraClientCertificate,
    /// Microsoft Entra managed identity (IMDS or configured managed identity token endpoint).
    EntraManagedIdentity,
    /// Read-only Personal Access Token (HTTP Basic `:<pat>`).
    Pat,
    /// Microsoft Entra delegated bearer token with read-only Azure DevOps scopes.
    DelegatedToken,
}

impl AuthKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EntraClientSecret => "entra_client_secret",
            Self::EntraClientCertificate => "entra_client_certificate",
            Self::EntraManagedIdentity => "entra_managed_identity",
            Self::Pat => "pat",
            Self::DelegatedToken => "delegated_token",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "entra_client_secret" => Some(Self::EntraClientSecret),
            "entra_client_certificate" => Some(Self::EntraClientCertificate),
            "entra_managed_identity" => Some(Self::EntraManagedIdentity),
            "pat" => Some(Self::Pat),
            "delegated_token" => Some(Self::DelegatedToken),
            _ => None,
        }
    }

    pub const fn requires_secret(self) -> bool {
        !matches!(self, Self::EntraManagedIdentity)
    }

    pub const fn requires_tenant_and_client(self) -> bool {
        matches!(self, Self::EntraClientSecret | Self::EntraClientCertificate)
    }
}

/// Sealed-at-rest credential material kept only in memory while authenticating. Never prints.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretMaterial(String);

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretMaterial(..)")
    }
}

impl SecretMaterial {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_SECRET_BYTES || trimmed.contains('\0') {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn from_opened(plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain).ok().and_then(Self::parse)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

/// An HTTP `Authorization` header value ready for Azure DevOps REST calls. Never prints.
#[derive(Clone)]
pub struct AuthHeader(header::HeaderValue);

impl fmt::Debug for AuthHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthHeader(..)")
    }
}

impl AuthHeader {
    pub fn bearer(token: &str) -> Result<Self, AuthError> {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(AuthError::Unreadable);
        }
        let mut value = header::HeaderValue::from_str(&format!("Bearer {trimmed}"))
            .map_err(|_| AuthError::Unreadable)?;
        value.set_sensitive(true);
        Ok(Self(value))
    }

    /// HTTP Basic authorization for a Personal Access Token (`:<pat>`, base64-encoded).
    pub fn basic_pat(pat: &str) -> Result<Self, AuthError> {
        let trimmed = pat.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(AuthError::Unreadable);
        }
        let encoded = STANDARD.encode(format!(":{trimmed}"));
        let mut value = header::HeaderValue::from_str(&format!("Basic {encoded}"))
            .map_err(|_| AuthError::Unreadable)?;
        value.set_sensitive(true);
        Ok(Self(value))
    }

    pub(crate) fn header_value(&self) -> header::HeaderValue {
        self.0.clone()
    }
}

/// Why credential resolution or token exchange failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// Sealed credential could not be opened, was empty, or certificate PEM was invalid.
    Unreadable,
    /// Microsoft Entra ID refused the service principal secret/certificate or managed identity.
    Refused,
    /// Token endpoint could not be reached, timed out, or returned a transient error.
    Unavailable,
}

/// Runtime credential descriptor used to acquire an [`AuthHeader`] for one collection run.
#[derive(Clone)]
pub struct Credentials {
    pub auth_kind: AuthKind,
    pub tenant_id: Option<String>,
    pub client_id: Option<String>,
    pub secret: Option<SecretMaterial>,
    pub token_endpoint_url: Option<Url>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("auth_kind", &self.auth_kind)
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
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

/// Default Entra v2.0 token endpoint for a tenant.
pub fn entra_token_endpoint(tenant_id: &str) -> String {
    format!("{ENTRA_LOGIN_HOST}/{tenant_id}/oauth2/v2.0/token")
}

/// Extracts the first PEM block whose label ends with `suffix` (e.g. `CERTIFICATE`, `PRIVATE KEY`).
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

/// Base64url SHA-256 thumbprint (`x5t#S256`) of the certificate's DER encoding.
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

/// Builds a `PS256` Entra client assertion JWT signed with the certificate's RSA private key.
pub fn client_assertion(pem: &str, client_id: &str, audience: &str) -> Result<String, AuthError> {
    let key_block = pem_block(pem, "PRIVATE KEY").ok_or(AuthError::Unreadable)?;
    let key = EncodingKey::from_rsa_pem(key_block.as_bytes()).map_err(|_| AuthError::Unreadable)?;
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

/// Classifies an Entra OAuth 2.0 token endpoint failure: 429/408/5xx or transient OAuth errors
/// stay `Unavailable`; credential/grant errors are `Refused`.
pub(crate) fn classify_token_error(
    status: StatusCode,
    body: Option<&serde_json::Value>,
) -> AuthError {
    if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::REQUEST_TIMEOUT {
        return AuthError::Unavailable;
    }
    if let Some(code) = body
        .and_then(|value| value.get("error"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
    {
        if code.eq_ignore_ascii_case("temporarily_unavailable")
            || code.eq_ignore_ascii_case("server_error")
        {
            return AuthError::Unavailable;
        }
        if code.eq_ignore_ascii_case("invalid_client")
            || code.eq_ignore_ascii_case("invalid_grant")
            || code.eq_ignore_ascii_case("unauthorized_client")
            || code.eq_ignore_ascii_case("access_denied")
            || code.eq_ignore_ascii_case("invalid_scope")
        {
            return AuthError::Refused;
        }
    }
    if status.is_client_error() {
        AuthError::Refused
    } else {
        AuthError::Unavailable
    }
}

async fn exchange_client_credentials(
    client: &Client,
    endpoint: &str,
    form: &[(&str, &str)],
) -> Result<AuthHeader, AuthError> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let response = client
        .post(endpoint)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|_| AuthError::Unavailable)?;
    let status = response.status();
    if !status.is_success() {
        let error_body = response.json::<serde_json::Value>().await.ok();
        return Err(classify_token_error(status, error_body.as_ref()));
    }
    let token = response
        .json::<TokenResponse>()
        .await
        .map_err(|_| AuthError::Unavailable)?;
    AuthHeader::bearer(&token.access_token)
}

async fn acquire_managed_identity_token(
    client: &Client,
    endpoint: &Url,
    client_id: Option<&str>,
) -> Result<AuthHeader, AuthError> {
    let mut url = endpoint.clone();
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("api-version", IMDS_API_VERSION);
        pairs.append_pair("resource", ADO_ENTRA_RESOURCE_ID);
        if let Some(id) = client_id.filter(|id| !id.trim().is_empty()) {
            pairs.append_pair("client_id", id.trim());
        }
    }
    let response = client
        .get(url)
        .header("Metadata", "true")
        .header(header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| AuthError::Unavailable)?;
    let status = response.status();
    if !status.is_success() {
        let error_body = response.json::<serde_json::Value>().await.ok();
        return Err(classify_token_error(status, error_body.as_ref()));
    }
    let token = response
        .json::<TokenResponse>()
        .await
        .map_err(|_| AuthError::Unavailable)?;
    AuthHeader::bearer(&token.access_token)
}

/// Resolves an [`AuthHeader`] for one collection run from the configured credentials.
pub async fn resolve_auth_header(
    client: &Client,
    credentials: &Credentials,
) -> Result<AuthHeader, AuthError> {
    match credentials.auth_kind {
        AuthKind::Pat => {
            let secret = credentials.secret.as_ref().ok_or(AuthError::Unreadable)?;
            AuthHeader::basic_pat(secret.expose())
        }
        AuthKind::DelegatedToken => {
            let secret = credentials.secret.as_ref().ok_or(AuthError::Unreadable)?;
            AuthHeader::bearer(secret.expose())
        }
        AuthKind::EntraClientSecret => {
            let tenant = credentials
                .tenant_id
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .ok_or(AuthError::Unreadable)?;
            let client_id = credentials
                .client_id
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .ok_or(AuthError::Unreadable)?;
            let secret = credentials.secret.as_ref().ok_or(AuthError::Unreadable)?;
            let endpoint = credentials
                .token_endpoint_url
                .as_ref()
                .map(|url| url.as_str().to_owned())
                .unwrap_or_else(|| entra_token_endpoint(tenant));
            exchange_client_credentials(
                client,
                &endpoint,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_secret", secret.expose()),
                    ("scope", ADO_ENTRA_SCOPE),
                ],
            )
            .await
        }
        AuthKind::EntraClientCertificate => {
            let tenant = credentials
                .tenant_id
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .ok_or(AuthError::Unreadable)?;
            let client_id = credentials
                .client_id
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .ok_or(AuthError::Unreadable)?;
            let pem = credentials.secret.as_ref().ok_or(AuthError::Unreadable)?;
            let endpoint = credentials
                .token_endpoint_url
                .as_ref()
                .map(|url| url.as_str().to_owned())
                .unwrap_or_else(|| entra_token_endpoint(tenant));
            let assertion = client_assertion(pem.expose(), client_id, &endpoint)?;
            exchange_client_credentials(
                client,
                &endpoint,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", &assertion),
                    ("scope", ADO_ENTRA_SCOPE),
                ],
            )
            .await
        }
        AuthKind::EntraManagedIdentity => {
            let endpoint = match &credentials.token_endpoint_url {
                Some(url) => url.clone(),
                None => Url::parse(IMDS_TOKEN_URL).map_err(|_| AuthError::Unreadable)?,
            };
            acquire_managed_identity_token(client, &endpoint, credentials.client_id.as_deref())
                .await
        }
    }
}
