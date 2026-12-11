//! Azure DevOps Services authentication: Microsoft Entra service principal (client secret or
//! PS256 certificate assertion), Microsoft Entra managed identity, delegated bearer token, or
//! read-only Personal Access Token (PAT).
//!
//! Azure DevOps OAuth is deprecated (no new app registrations since April 2025; full deprecation
//! scheduled for 2026) and is NOT implemented here. Secrets, private keys, assertions, and tokens
//! never print via `Debug` or `Display`, secret buffers are wiped with volatile writes on `Drop`,
//! and `Authorization` headers are marked sensitive.

use std::fmt;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::{Client, Response, StatusCode, header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use url::Url;
use utoipa::ToSchema;

use super::constants::{
    ADO_ENTRA_RESOURCE_ID, ADO_ENTRA_SCOPE, ASSERTION_LIFETIME_MINUTES, ENTRA_LOGIN_HOST,
    IMDS_API_VERSION, IMDS_TOKEN_URL, MAX_ENTRA_DOMAIN_LABEL_LEN, MAX_ENTRA_DOMAIN_LEN,
};
use crate::{
    oidc_provider::MAX_RESPONSE_BYTES as MAX_TOKEN_RESPONSE_BYTES,
    secret_file::{MAX_CREDENTIAL_FILE_BYTES, wipe_bytes, wipe_string},
};

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const MAX_SECRET_BYTES: usize = MAX_CREDENTIAL_FILE_BYTES as usize;

/// Supported non-OAuth authentication kinds for Azure DevOps Services.
/// Chosen exclusively by the deployment administrator via server environment settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureDevopsAuthKind)]
pub enum AuthKind {
    /// Microsoft Entra service principal with a client secret (`client_credentials` grant).
    EntraClientSecret,
    /// Microsoft Entra service principal with a certificate (`PS256` JWT client assertion).
    EntraClientCertificate,
    /// Microsoft Entra managed identity (IMDS token endpoint; deployment-configured only).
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

/// Validates a GUID (`8-4-4-4-12` ASCII hex characters), as Microsoft Entra prints tenant,
/// application (client), and object IDs.
/// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
pub(crate) fn valid_guid(value: &str) -> bool {
    let trimmed = value.trim();
    let mut parts = trimmed.split('-');
    let expected = [8usize, 4, 4, 4, 12];
    for len in expected {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    parts.next().is_none()
}

fn valid_dns_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > MAX_ENTRA_DOMAIN_LEN || !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        (1..=MAX_ENTRA_DOMAIN_LABEL_LEN).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
    })
}

/// Maximum length in bytes of the local-part of an email/UPN per RFC 5321 section 4.5.3.1.1.
const MAX_EMAIL_LOCAL_PART_LEN: usize = 64;

/// Validates an email / Microsoft Entra UPN (e.g. `carol@northwind.example`) for retrospective
/// approver verification: non-empty ASCII local part (at most [`MAX_EMAIL_LOCAL_PART_LEN`] bytes
/// per RFC 5321 section 4.5.3.1.1, no control chars or header/quoting delimiters) and multi-label
/// DNS domain (overall length at most [`crate::limits::EMAIL_MAX`] bytes).
pub(crate) fn valid_email(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > crate::limits::EMAIL_MAX {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= MAX_EMAIL_LOCAL_PART_LEN
        && !domain.contains('@')
        && local.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b':' | b'"' | b'\\' | b',' | b'(' | b')' | b'<' | b'>' | b';'
                )
        })
        && valid_dns_domain(domain)
}

/// Validates an Azure DevOps provider approver identifier: either a Microsoft Entra / Azure DevOps
/// identity GUID or a well-formed email / UPN (`uniqueName` / `principalName`).
pub(crate) fn valid_ado_approver_id(value: &str) -> bool {
    valid_guid(value) || valid_email(value)
}

/// Validates a Microsoft Entra `{tenant}` path segment for
/// `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`: either a tenant GUID or a
/// verified Entra domain name (e.g. `contoso.onmicrosoft.com` or `contoso.com`), forbidding
/// path separators, query/fragment delimiters, traversal (`..`), and control characters.
/// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
pub(crate) fn valid_tenant_id(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ENTRA_DOMAIN_LEN {
        return false;
    }
    valid_guid(trimmed) || valid_dns_domain(trimmed)
}

/// Sealed-at-rest credential material kept only in memory while authenticating. Never prints
/// and wipes its bytes with volatile writes on `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretMaterial(String);

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretMaterial(..)")
    }
}

impl Drop for SecretMaterial {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
    }
}

impl SecretMaterial {
    /// Parses single-line credential material (PAT, delegated token, or Entra client secret).
    /// Trims surrounding whitespace and rejects empty values, oversized values, and any ASCII
    /// control characters (including `\n`, `\r`, `\t`, `\0`) so multi-line or header-breaking
    /// secret files fail at startup, `check-deployment`, and `/connect`.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_SECRET_BYTES
            || trimmed.bytes().any(|b| b.is_ascii_control())
        {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }

    /// Parses multi-line PEM credential material for `AuthKind::EntraClientCertificate`,
    /// permitting PEM line breaks (`\n`, `\r`) while rejecting non-newline control characters and
    /// verifying that both an RSA private key and an X.509 certificate block are present.
    pub fn parse_pem(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_SECRET_BYTES
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\r'))
        {
            return None;
        }
        validate_certificate_pem(trimmed).ok()?;
        Some(Self(trimmed.to_owned()))
    }

    /// Parses credential material using the rules for `auth_kind`.
    pub fn parse_for(auth_kind: AuthKind, raw: &str) -> Option<Self> {
        match auth_kind {
            AuthKind::EntraClientCertificate => Self::parse_pem(raw),
            AuthKind::EntraClientSecret | AuthKind::Pat | AuthKind::DelegatedToken => {
                Self::parse(raw)
            }
            AuthKind::EntraManagedIdentity => None,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn from_opened_for(auth_kind: AuthKind, plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain)
            .ok()
            .and_then(|text| Self::parse_for(auth_kind, text))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

/// An HTTP `Authorization` header value ready for Azure DevOps REST calls. Never prints.
#[derive(Clone)]
pub(crate) struct AuthHeader(header::HeaderValue);

impl fmt::Debug for AuthHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthHeader(..)")
    }
}

impl AuthHeader {
    pub(crate) fn bearer(token: &str) -> Result<Self, AuthError> {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(AuthError::Unreadable);
        }
        let mut formatted = format!("Bearer {trimmed}");
        let header_result = header::HeaderValue::from_str(&formatted);
        wipe_string(&mut formatted);
        let mut value = header_result.map_err(|_| AuthError::Unreadable)?;
        value.set_sensitive(true);
        Ok(Self(value))
    }

    /// HTTP Basic authorization for a Personal Access Token (`:<pat>`, base64-encoded).
    /// https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate?view=azure-devops
    pub(crate) fn basic_pat(pat: &str) -> Result<Self, AuthError> {
        let trimmed = pat.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(AuthError::Unreadable);
        }
        let mut pair = format!(":{trimmed}");
        let mut encoded = STANDARD.encode(&pair);
        wipe_string(&mut pair);
        let mut formatted = format!("Basic {encoded}");
        wipe_string(&mut encoded);
        let header_result = header::HeaderValue::from_str(&formatted);
        wipe_string(&mut formatted);
        let mut value = header_result.map_err(|_| AuthError::Unreadable)?;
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
    /// Organisation name, tenant ID, client ID, or endpoint configuration failed validation.
    InvalidConfig,
    /// Microsoft Entra ID refused the service principal secret/certificate or managed identity.
    Refused,
    /// Token endpoint could not be reached, timed out, or returned a transient error.
    Unavailable,
    /// Token endpoint returned a `2xx` response larger than the deployment limit allows.
    ResponseTooLarge,
}

/// Runtime credential descriptor used to acquire an [`AuthHeader`] for one collection run.
#[derive(Clone)]
pub(crate) struct Credentials {
    pub(crate) auth_kind: AuthKind,
    pub(crate) tenant_id: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) secret: Option<SecretMaterial>,
    pub(crate) token_endpoint_url: Option<Url>,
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

impl Drop for TokenResponse {
    fn drop(&mut self) {
        wipe_string(&mut self.access_token);
    }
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

/// Default Entra v2.0 token endpoint for a validated tenant GUID or verified domain name.
/// Builds the URL with percent-encoded path segments after rejecting invalid tenant identifiers.
/// https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
pub(crate) fn entra_token_endpoint(tenant_id: &str) -> Option<Url> {
    let trimmed = tenant_id.trim();
    if !valid_tenant_id(trimmed) {
        return None;
    }
    let mut url = Url::parse(ENTRA_LOGIN_HOST).ok()?;
    {
        let mut segments = url.path_segments_mut().ok()?;
        segments.pop_if_empty();
        segments.push(trimmed);
        segments.push("oauth2");
        segments.push("v2.0");
        segments.push("token");
    }
    Some(url)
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
/// https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
pub(crate) fn thumbprint(pem: &str) -> Option<String> {
    let block = pem_block(pem, "CERTIFICATE")?;
    let body: String = block
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .flat_map(|line| line.trim().chars())
        .collect();
    let der = STANDARD.decode(body).ok()?;
    if der.is_empty() {
        return None;
    }
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(der)))
}

/// Validates at startup or connect time that `pem` carries both a parseable RSA private key and
/// an X.509 certificate block for `PS256` client assertions.
pub(crate) fn validate_certificate_pem(pem: &str) -> Result<(), AuthError> {
    let key_block = pem_block(pem, "PRIVATE KEY").ok_or(AuthError::Unreadable)?;
    let _ = EncodingKey::from_rsa_pem(key_block.as_bytes()).map_err(|_| AuthError::Unreadable)?;
    let _ = thumbprint(pem).ok_or(AuthError::Unreadable)?;
    Ok(())
}

/// Builds a `PS256` Entra client assertion JWT signed with the certificate's RSA private key.
/// https://learn.microsoft.com/en-us/entra/identity-platform/certificate-credentials
pub(crate) fn client_assertion(
    pem: &str,
    client_id: &str,
    audience: &str,
) -> Result<String, AuthError> {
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

/// Reads an HTTP token response status-first under the effective connector response limit
/// (defaulting to [`MAX_TOKEN_RESPONSE_BYTES`] when unset) and `deadline`.
async fn read_token_response(
    response: Response,
    deadline: Instant,
) -> Result<open_compliance_core::connector_response_limit::CheckedResponseBody, AuthError> {
    open_compliance_core::connector_response_limit::read_response_status_first(
        response,
        Some(deadline),
        Some(MAX_TOKEN_RESPONSE_BYTES),
        |_| true,
    )
    .await
    .map_err(|error| match error {
        open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
            AuthError::ResponseTooLarge
        }
        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
        | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
            AuthError::Unavailable
        }
    })
}

async fn exchange_client_credentials(
    client: &Client,
    endpoint: &Url,
    form: &[(&str, &str)],
    deadline: Instant,
) -> Result<AuthHeader, AuthError> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let response = tokio::time::timeout_at(
        deadline,
        client
            .post(endpoint.clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(body)
            .send(),
    )
    .await
    .map_err(|_| AuthError::Unavailable)?
    .map_err(|_| AuthError::Unavailable)?;
    match read_token_response(response, deadline).await? {
        open_compliance_core::connector_response_limit::CheckedResponseBody::Success(mut bytes) => {
            let token = serde_json::from_slice::<TokenResponse>(&bytes);
            wipe_bytes(&mut bytes);
            let token = token.map_err(|_| AuthError::Unavailable)?;
            AuthHeader::bearer(&token.access_token)
        }
        open_compliance_core::connector_response_limit::CheckedResponseBody::Error {
            status,
            mut body,
        } => {
            let error_body = body
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok());
            if let Some(bytes) = body.as_mut() {
                wipe_bytes(bytes);
            }
            Err(classify_token_error(status, error_body.as_ref()))
        }
    }
}

async fn acquire_managed_identity_token(
    client: &Client,
    endpoint: &Url,
    client_id: Option<&str>,
    deadline: Instant,
) -> Result<AuthHeader, AuthError> {
    let mut url = endpoint.clone();
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("api-version", IMDS_API_VERSION);
        pairs.append_pair("resource", ADO_ENTRA_RESOURCE_ID);
        if let Some(id) = client_id.map(str::trim).filter(|id| !id.is_empty()) {
            if !valid_guid(id) {
                return Err(AuthError::Unreadable);
            }
            pairs.append_pair("client_id", id);
        }
    }
    let response = tokio::time::timeout_at(
        deadline,
        client
            .get(url)
            .header("Metadata", "true")
            .header(header::ACCEPT, "application/json")
            .send(),
    )
    .await
    .map_err(|_| AuthError::Unavailable)?
    .map_err(|_| AuthError::Unavailable)?;
    match read_token_response(response, deadline).await? {
        open_compliance_core::connector_response_limit::CheckedResponseBody::Success(mut bytes) => {
            let token = serde_json::from_slice::<TokenResponse>(&bytes);
            wipe_bytes(&mut bytes);
            let token = token.map_err(|_| AuthError::Unavailable)?;
            AuthHeader::bearer(&token.access_token)
        }
        open_compliance_core::connector_response_limit::CheckedResponseBody::Error {
            status,
            mut body,
        } => {
            let error_body = body
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok());
            if let Some(bytes) = body.as_mut() {
                wipe_bytes(bytes);
            }
            Err(classify_token_error(status, error_body.as_ref()))
        }
    }
}

/// Resolves an [`AuthHeader`] for one collection run from the configured credentials under
/// `deadline`.
pub(crate) async fn resolve_auth_header(
    client: &Client,
    credentials: &Credentials,
    deadline: Instant,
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
                .map(str::trim)
                .filter(|v| valid_tenant_id(v))
                .ok_or(AuthError::Unreadable)?;
            let client_id = credentials
                .client_id
                .as_deref()
                .map(str::trim)
                .filter(|v| valid_guid(v))
                .ok_or(AuthError::Unreadable)?;
            let secret = credentials.secret.as_ref().ok_or(AuthError::Unreadable)?;
            let endpoint = match &credentials.token_endpoint_url {
                Some(url) => url.clone(),
                None => entra_token_endpoint(tenant).ok_or(AuthError::Unreadable)?,
            };
            exchange_client_credentials(
                client,
                &endpoint,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_secret", secret.expose()),
                    ("scope", ADO_ENTRA_SCOPE),
                ],
                deadline,
            )
            .await
        }
        AuthKind::EntraClientCertificate => {
            let tenant = credentials
                .tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|v| valid_tenant_id(v))
                .ok_or(AuthError::Unreadable)?;
            let client_id = credentials
                .client_id
                .as_deref()
                .map(str::trim)
                .filter(|v| valid_guid(v))
                .ok_or(AuthError::Unreadable)?;
            let pem = credentials.secret.as_ref().ok_or(AuthError::Unreadable)?;
            let endpoint = match &credentials.token_endpoint_url {
                Some(url) => url.clone(),
                None => entra_token_endpoint(tenant).ok_or(AuthError::Unreadable)?,
            };
            let mut assertion = client_assertion(pem.expose(), client_id, endpoint.as_str())?;
            let result = exchange_client_credentials(
                client,
                &endpoint,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", &assertion),
                    ("scope", ADO_ENTRA_SCOPE),
                ],
                deadline,
            )
            .await;
            wipe_string(&mut assertion);
            result
        }
        AuthKind::EntraManagedIdentity => {
            let endpoint = match &credentials.token_endpoint_url {
                Some(url) => url.clone(),
                None => Url::parse(IMDS_TOKEN_URL).map_err(|_| AuthError::Unreadable)?,
            };
            acquire_managed_identity_token(
                client,
                &endpoint,
                credentials.client_id.as_deref(),
                deadline,
            )
            .await
        }
    }
}
