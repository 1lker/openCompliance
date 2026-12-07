//! Short-lived Azure Resource Manager tokens. An app registration authenticates with the
//! OAuth 2.0 client credentials grant at its tenant's token endpoint, with a client secret
//! or a client assertion signed by its certificate; without an app registration the token
//! comes from the Azure CLI login on the server host. Tokens and secrets stay in memory and
//! are never stored or logged.

use std::{
    io::Read,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rustix::process::{Pid, Signal, kill_process_group};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use open_compliance_google_workspace::REQUEST_TIMEOUT;

use super::Credentials;

/// The Microsoft Entra ID sign-in host of the Azure public cloud.
pub(crate) const LOGIN_HOST: &str = "https://login.microsoftonline.com";
/// The one scope every token asks for: Azure Resource Manager with the roles granted to the
/// identity.
pub(crate) const ARM_SCOPE: &str = "https://management.azure.com/.default";
/// Microsoft Graph scope for user directory lookups when the identity holds `User.Read.All`.
pub(crate) const GRAPH_SCOPE: &str = "https://graph.microsoft.com/.default";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Lifetime of a signed client assertion: the ten minutes MSAL gives the assertions it signs.
const ASSERTION_LIFETIME_MINUTES: i64 = 10;
/// The Azure CLI executable on the server host.
const AZURE_CLI: &str = "az";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AzureCredentialSource)]
pub enum CredentialSource {
    ClientSecret,
    ClientCertificate,
    AzureCli,
}

impl Credentials {
    pub fn source(&self) -> CredentialSource {
        match self {
            Self::ClientSecret { .. } => CredentialSource::ClientSecret,
            Self::ClientCertificate { .. } => CredentialSource::ClientCertificate,
            Self::AzureCli => CredentialSource::AzureCli,
        }
    }

    pub(crate) fn client_id(&self) -> Option<&str> {
        match self {
            Self::ClientSecret { client_id, .. } | Self::ClientCertificate { client_id, .. } => {
                Some(client_id)
            }
            Self::AzureCli => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// The secret, certificate or Azure CLI could not be read on the server.
    Unreadable,
    /// Microsoft Entra ID or the Azure CLI refused the credential.
    Refused,
    /// The token endpoint could not be reached or answered unexpectedly.
    Unavailable,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliToken {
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

/// A client assertion for the token endpoint, signed with the certificate's private key.
pub fn client_assertion(pem: &str, client_id: &str, audience: &str) -> Option<String> {
    let key = EncodingKey::from_rsa_pem(pem_block(pem, "PRIVATE KEY")?.as_bytes()).ok()?;
    let mut header = Header::new(Algorithm::PS256);
    header.x5t_s256 = Some(thumbprint(pem)?);
    let now = Utc::now();
    let claims = AssertionClaims {
        aud: audience,
        iss: client_id,
        sub: client_id,
        jti: crate::access::random_token().ok()?,
        nbf: now.timestamp(),
        exp: (now + Duration::minutes(ASSERTION_LIFETIME_MINUTES)).timestamp(),
    };
    jsonwebtoken::encode(&header, &claims, &key).ok()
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

/// Classifies an Entra ID OAuth 2.0 token endpoint failure: throttling (`429`) and server errors
/// are transient unavailability, whereas client/credential refusals (`400`/`401`/`403` with OAuth
/// error codes) indicate a refused credential.
pub(crate) fn classify_token_error(
    status: reqwest::StatusCode,
    body: &serde_json::Value,
) -> AuthError {
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return AuthError::Unavailable;
    }
    if matches!(
        body["error"].as_str(),
        Some(
            "invalid_grant"
                | "invalid_client"
                | "unauthorized_client"
                | "access_denied"
                | "invalid_scope"
                | "expired_token"
        )
    ) {
        return AuthError::Refused;
    }
    if status.is_client_error() {
        AuthError::Refused
    } else {
        AuthError::Unavailable
    }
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
        let error_body = response
            .json::<serde_json::Value>()
            .await
            .unwrap_or(serde_json::Value::Null);
        return Err(classify_token_error(status, &error_body));
    }
    response
        .json::<TokenResponse>()
        .await
        .map(|token| token.access_token)
        .map_err(|_| AuthError::Unavailable)
}

/// The Azure CLI's token for the tenant and scope, from the signed-in CLI on this host. The CLI
/// gets no input and as long as one connector request to answer; one that hangs is stopped with
/// every process it started, since it runs in a process group of its own.
pub async fn cli_token_for_scope(
    program: &str,
    tenant: &str,
    scope: &str,
) -> Result<String, AuthError> {
    let mut child = Command::new(program)
        .args([
            "account",
            "get-access-token",
            "--scope",
            scope,
            "--tenant",
            tenant,
            "--output",
            "json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|_| AuthError::Unreadable)?;
    let group = Pid::from_child(&child);
    let stdout = child.stdout.take();
    let finished = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        stdout?.read_to_end(&mut bytes).ok()?;
        let status = child.wait().ok()?;
        Some((status, bytes))
    });
    let Ok(Ok(Some((status, bytes)))) = tokio::time::timeout(REQUEST_TIMEOUT, finished).await
    else {
        // The CLI and every process it started are stopped, which closes their output; the
        // reader then reaps the CLI.
        let _ = kill_process_group(group, Signal::KILL);
        return Err(AuthError::Unavailable);
    };
    if !status.success() {
        return Err(AuthError::Refused);
    }
    serde_json::from_slice::<CliToken>(&bytes)
        .map(|token| token.access_token)
        .map_err(|_| AuthError::Unavailable)
}

/// The Azure CLI's token for the tenant, from the signed-in CLI on this host.
pub async fn cli_token(program: &str, tenant: &str) -> Result<String, AuthError> {
    cli_token_for_scope(program, tenant, ARM_SCOPE).await
}

/// A fresh bearer token for the configured identity and OAuth 2.0 scope.
pub async fn token_for_scope(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
    scope: &str,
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
                    ("scope", scope),
                ],
            )
            .await
        }
        Credentials::ClientCertificate { client_id, file } => {
            let pem = read_file(file).await?;
            let assertion = client_assertion(&pem, client_id, &token_endpoint(tenant))
                .ok_or(AuthError::Unreadable)?;
            client_credentials(
                client,
                tenant,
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
        Credentials::AzureCli => cli_token_for_scope(AZURE_CLI, tenant, scope).await,
    }
}

/// A fresh Azure Resource Manager token for the configured identity.
pub async fn token(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
) -> Result<String, AuthError> {
    token_for_scope(client, tenant, credentials, ARM_SCOPE).await
}

/// A fresh Microsoft Graph token for the configured identity.
pub async fn graph_token(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
) -> Result<String, AuthError> {
    token_for_scope(client, tenant, credentials, GRAPH_SCOPE).await
}
