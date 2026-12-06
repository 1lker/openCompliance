//! Short-lived Microsoft Graph tokens. The app registration authenticates with the OAuth 2.0
//! client credentials grant at its tenant's token endpoint, with a client secret or a client
//! assertion signed by its certificate. Tokens, secrets and keys stay in memory and are never
//! stored, logged or returned.

use std::path::Path;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use super::Credentials;

/// The Microsoft Entra ID sign-in host of the public cloud.
pub(crate) const LOGIN_HOST: &str = "https://login.microsoftonline.com";
/// The one scope every token asks for: Microsoft Graph with the application permissions an
/// administrator consented to.
pub(crate) const GRAPH_SCOPE: &str = "https://graph.microsoft.com/.default";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Lifetime of a signed client assertion: the ten minutes MSAL gives the assertions it signs.
const ASSERTION_LIFETIME_MINUTES: i64 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraCredentialSource)]
pub enum CredentialSource {
    ClientSecret,
    ClientCertificate,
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

/// Why a run could not get a token. The run keeps it, so the connection says why it read
/// nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraSignInFailure)]
pub enum AuthError {
    /// The secret or certificate could not be read on the server.
    Unreadable,
    /// The certificate file's private key is not an RSA key. Microsoft's certificate sign-in
    /// takes an assertion signed with PS256, an RSA signature (certificate credentials page).
    NotRsaKey,
    /// Microsoft Entra ID refused the credential, for example an expired secret.
    Refused,
    /// The token endpoint could not be reached or answered unexpectedly.
    Unavailable,
}

impl AuthError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::NotRsaKey => "not_rsa_key",
            Self::Refused => "refused",
            Self::Unavailable => "unavailable",
        }
    }

    /// The inverse of [`Self::as_str`].
    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Unreadable,
            Self::NotRsaKey,
            Self::Refused,
            Self::Unavailable,
        ]
        .into_iter()
        .find(|error| error.as_str() == value)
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

pub fn token_endpoint(tenant: &str) -> String {
    format!("{LOGIN_HOST}/{tenant}/oauth2/v2.0/token")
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

/// A client assertion for the token endpoint, signed with the certificate's private key.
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
    let value = tokio::fs::read_to_string(path)
        .await
        .map_err(|_| AuthError::Unreadable)?;
    let value = value.trim();
    if value.is_empty() {
        return Err(AuthError::Unreadable);
    }
    Ok(value.to_owned())
}

/// What the token endpoint's answer says about the credential. A rate limit or a timeout says
/// nothing about it.
pub(crate) fn token_status(status: reqwest::StatusCode) -> Result<(), AuthError> {
    match status {
        status if status.is_success() => Ok(()),
        reqwest::StatusCode::TOO_MANY_REQUESTS | reqwest::StatusCode::REQUEST_TIMEOUT => {
            Err(AuthError::Unavailable)
        }
        status if status.is_client_error() => Err(AuthError::Refused),
        _ => Err(AuthError::Unavailable),
    }
}

/// What the token endpoint's status and OAuth error body say about the credential. Transient
/// server errors stay `Unavailable`, never `Refused`.
pub(crate) fn token_error_status(
    status: reqwest::StatusCode,
    body: Option<&serde_json::Value>,
) -> Result<(), AuthError> {
    if status.is_success() {
        return Ok(());
    }
    if let Some(code) = body
        .and_then(|value| value.get("error"))
        .and_then(serde_json::Value::as_str)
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
        {
            return Err(AuthError::Refused);
        }
    }
    token_status(status)
}

async fn client_credentials(
    client: &reqwest::Client,
    tenant: &str,
    form: &[(&str, &str)],
) -> Result<String, AuthError> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    let response = client
        .post(token_endpoint(tenant))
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
        let error_body = response.json::<serde_json::Value>().await.ok();
        return Err(token_error_status(status, error_body.as_ref())
            .err()
            .unwrap_or(AuthError::Unavailable));
    }
    response
        .json::<TokenResponse>()
        .await
        .map(|token| token.access_token)
        .map_err(|_| AuthError::Unavailable)
}

/// A fresh Microsoft Graph token for the app registration.
pub async fn token(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
) -> Result<String, AuthError> {
    match credentials {
        Credentials::ClientSecret { client_id, file } => {
            let secret = read_file(file).await?;
            client_credentials(
                client,
                tenant,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_secret", &secret),
                    ("scope", GRAPH_SCOPE),
                ],
            )
            .await
        }
        Credentials::ClientCertificate { client_id, file } => {
            let pem = read_file(file).await?;
            let assertion = client_assertion(&pem, client_id, &token_endpoint(tenant))?;
            client_credentials(
                client,
                tenant,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", &assertion),
                    ("scope", GRAPH_SCOPE),
                ],
            )
            .await
        }
    }
}
