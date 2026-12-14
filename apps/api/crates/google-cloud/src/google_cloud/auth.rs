//! Short-lived access tokens for the connector's read-only service account.
//!
//! Preferred: Application Default Credentials impersonate the configured service account
//! through the IAM Credentials API, so the ADC identity needs only Token Creator on that
//! one account. Also supported: a service account key file. Tokens live in memory for one
//! run and are never stored.

use std::{env, path::PathBuf};

use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Scopes for APIs that accept a read-only scope: Resource Manager, Cloud Storage and
/// Compute Engine.
pub(crate) const READ_ONLY_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/cloud-platform.read-only",
    "https://www.googleapis.com/auth/compute.readonly",
];
/// IAM and the Cloud SQL Admin API accept no read-only scope. The service account's roles
/// keep these calls read-only.
pub(crate) const PLATFORM_SCOPES: &[&str] = &["https://www.googleapis.com/auth/cloud-platform"];

const TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const IAM_CREDENTIALS: &str = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts";
const METADATA_TOKEN: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
const METADATA_EMAIL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email";
const ADC_ENV: &str = "GOOGLE_APPLICATION_CREDENTIALS";
const ADC_WELL_KNOWN: &str = ".config/gcloud/application_default_credentials.json";
/// Google's longest lifetime of a self-signed service account assertion.
const ASSERTION_LIFETIME_SECONDS: i64 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// A service account key file on the server.
    KeyFile(PathBuf),
    /// Application Default Credentials file impersonating this service account.
    Impersonate { service_account: String },
    /// Host metadata server identity impersonating this service account
    /// (`OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true`).
    HostImpersonate { service_account: String },
    /// Host metadata server identity used directly (`OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY=true`).
    HostIdentity,
}

impl Credentials {
    pub(crate) fn source(&self) -> CredentialSource {
        match self {
            Self::KeyFile(_) => CredentialSource::KeyFile,
            Self::Impersonate { .. } => CredentialSource::ApplicationDefault,
            Self::HostImpersonate { .. } | Self::HostIdentity => CredentialSource::HostIdentity,
        }
    }

    pub(crate) fn service_account(&self) -> Option<&str> {
        match self {
            Self::Impersonate { service_account } | Self::HostImpersonate { service_account } => {
                Some(service_account)
            }
            Self::KeyFile(_) | Self::HostIdentity => None,
        }
    }

    pub fn uses_host_identity(&self) -> bool {
        matches!(self, Self::HostImpersonate { .. } | Self::HostIdentity)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleCloudCredentialSource)]
pub(crate) enum CredentialSource {
    ApplicationDefault,
    HostIdentity,
    KeyFile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// No usable credential could be read.
    Unreadable,
    /// Google refused the credential or the impersonation.
    Refused,
    /// Google could not be reached or answered unexpectedly.
    Unavailable,
    /// Google returned a `2xx` token response larger than the deployment limit allows.
    ResponseTooLarge,
}

/// The two tokens one run reads with.
pub struct Tokens {
    pub(crate) read_only: String,
    pub(crate) platform: String,
}

/// Tokens plus the resolved identity (and optional source impersonator identity) for Verify.
pub struct VerifiedTokens {
    pub tokens: Tokens,
    pub identity: Option<String>,
    pub source_identity: Option<String>,
}

#[derive(Deserialize)]
struct KeyFile {
    client_email: String,
    private_key: String,
    #[serde(default)]
    token_uri: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Adc {
    AuthorizedUser {
        client_id: String,
        client_secret: String,
        refresh_token: String,
        #[serde(default)]
        quota_project_id: Option<String>,
    },
    ServiceAccount {
        client_email: String,
        private_key: String,
        #[serde(default)]
        token_uri: Option<String>,
    },
    /// Written by `gcloud auth application-default login --impersonate-service-account`.
    /// The connector impersonates the configured account itself with the source
    /// credentials.
    ImpersonatedServiceAccount {
        source_credentials: Box<Adc>,
        #[serde(default)]
        quota_project_id: Option<String>,
    },
}

impl Adc {
    /// The project Google bills and checks quota against for user credentials, sent as
    /// `x-goog-user-project` when the ADC file names one.
    fn quota_project(&self) -> Option<&str> {
        match self {
            Self::AuthorizedUser {
                quota_project_id, ..
            }
            | Self::ImpersonatedServiceAccount {
                quota_project_id, ..
            } => quota_project_id.as_deref(),
            Self::ServiceAccount { .. } => None,
        }
    }
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    scope: String,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct OAuthToken {
    access_token: String,
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeneratedToken {
    access_token: String,
}

#[cfg(any(test, feature = "test-support"))]
tokio::task_local! {
    static TEST_ADC_PATH: Option<PathBuf>;
    static TEST_TOKEN_URI: String;
    static TEST_IAM_CREDENTIALS: String;
    static TEST_METADATA_TOKEN: String;
    static TEST_METADATA_EMAIL: String;
}

/// Runs `future` with an explicit ADC file path override (`None` simulates no ADC file).
#[cfg(any(test, feature = "test-support"))]
pub async fn scope_adc_path<F: std::future::Future>(path: Option<PathBuf>, future: F) -> F::Output {
    TEST_ADC_PATH.scope(path, future).await
}

/// Runs `future` with a local Google OAuth token endpoint override for tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn scope_token_uri<F: std::future::Future>(uri: String, future: F) -> F::Output {
    TEST_TOKEN_URI.scope(uri, future).await
}

/// Runs `future` with a local IAM Credentials base URL override for tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn scope_iam_credentials<F: std::future::Future>(uri: String, future: F) -> F::Output {
    TEST_IAM_CREDENTIALS.scope(uri, future).await
}

/// Runs `future` with local metadata server token and email URL overrides for tests.
#[cfg(any(test, feature = "test-support"))]
pub async fn scope_metadata_urls<F: std::future::Future>(
    token_url: String,
    email_url: String,
    future: F,
) -> F::Output {
    TEST_METADATA_TOKEN
        .scope(token_url, TEST_METADATA_EMAIL.scope(email_url, future))
        .await
}

fn effective_token_uri(explicit: Option<&str>) -> String {
    if let Some(uri) = explicit {
        return uri.to_owned();
    }
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(uri) = TEST_TOKEN_URI.try_with(Clone::clone) {
        return uri;
    }
    TOKEN_URI.to_owned()
}

fn effective_iam_credentials() -> String {
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(uri) = TEST_IAM_CREDENTIALS.try_with(Clone::clone) {
        return uri;
    }
    IAM_CREDENTIALS.to_owned()
}

fn effective_metadata_token_url() -> String {
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(uri) = TEST_METADATA_TOKEN.try_with(Clone::clone) {
        return uri;
    }
    METADATA_TOKEN.to_owned()
}

fn effective_metadata_email_url() -> String {
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(uri) = TEST_METADATA_EMAIL.try_with(Clone::clone) {
        return uri;
    }
    METADATA_EMAIL.to_owned()
}

fn jwt_email(id_token: &str) -> Option<String> {
    let mut parts = id_token.split('.');
    let (Some(_header), Some(payload), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| URL_SAFE.decode(payload))
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims
        .get("email")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(str::to_owned)
}

fn status_error(status: reqwest::StatusCode) -> AuthError {
    if status.is_client_error() && status != reqwest::StatusCode::TOO_MANY_REQUESTS {
        AuthError::Refused
    } else {
        AuthError::Unavailable
    }
}

async fn exchange(
    client: &reqwest::Client,
    uri: &str,
    form: &[(&str, &str)],
) -> Result<OAuthToken, AuthError> {
    let response = client
        .post(uri)
        .form(form)
        .send()
        .await
        .map_err(|_| AuthError::Unavailable)?;
    if !response.status().is_success() {
        return Err(status_error(response.status()));
    }
    let bytes =
        open_compliance_core::connector_response_limit::read_response_body(response, None, None)
            .await
            .map_err(|error| match error {
                open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                    AuthError::ResponseTooLarge
                }
                open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                    AuthError::Unavailable
                }
            })?;
    serde_json::from_slice::<OAuthToken>(&bytes).map_err(|_| AuthError::Unavailable)
}

async fn signed_assertion(
    client: &reqwest::Client,
    email: &str,
    private_key: &str,
    token_uri: Option<&str>,
    scopes: &[&str],
) -> Result<String, AuthError> {
    let uri = effective_token_uri(token_uri);
    let now = Utc::now().timestamp();
    let claims = Claims {
        iss: email,
        scope: scopes.join(" "),
        aud: &uri,
        iat: now,
        exp: now + ASSERTION_LIFETIME_SECONDS,
    };
    let key =
        EncodingKey::from_rsa_pem(private_key.as_bytes()).map_err(|_| AuthError::Unreadable)?;
    let assertion = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &key)
        .map_err(|_| AuthError::Unreadable)?;
    exchange(
        client,
        &uri,
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &assertion),
        ],
    )
    .await
    .map(|token| token.access_token)
}

fn adc_path() -> Option<PathBuf> {
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(path) = TEST_ADC_PATH.try_with(Clone::clone) {
        return path;
    }
    if let Some(path) = env::var_os(ADC_ENV).filter(|path| !path.is_empty()) {
        return Some(path.into());
    }
    env::var_os("HOME").map(|home| PathBuf::from(home).join(ADC_WELL_KNOWN))
}

async fn adc_token_with_identity(
    client: &reqwest::Client,
    adc: &Adc,
) -> Result<(String, Option<String>), AuthError> {
    match adc {
        Adc::AuthorizedUser {
            client_id,
            client_secret,
            refresh_token,
            ..
        } => {
            let uri = effective_token_uri(None);
            let token = exchange(
                client,
                &uri,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", client_id),
                    ("client_secret", client_secret),
                    ("refresh_token", refresh_token),
                ],
            )
            .await?;
            let identity = token.id_token.as_deref().and_then(jwt_email);
            Ok((token.access_token, identity))
        }
        Adc::ServiceAccount {
            client_email,
            private_key,
            token_uri,
        } => {
            let token = signed_assertion(
                client,
                client_email,
                private_key,
                token_uri.as_deref(),
                PLATFORM_SCOPES,
            )
            .await?;
            Ok((token, Some(client_email.clone())))
        }
        Adc::ImpersonatedServiceAccount {
            source_credentials, ..
        } => Box::pin(adc_token_with_identity(client, source_credentials)).await,
    }
}

/// Reads the Application Default Credentials file (`GOOGLE_APPLICATION_CREDENTIALS` or the
/// well-known gcloud ADC path). Never falls back to the host metadata server.
async fn adc_file_source(
    client: &reqwest::Client,
) -> Result<(String, Option<String>, Option<String>), AuthError> {
    let path = adc_path().ok_or(AuthError::Unreadable)?;
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|_| AuthError::Unreadable)?;
    let adc: Adc = serde_json::from_slice(&bytes).map_err(|_| AuthError::Unreadable)?;
    let quota = adc.quota_project().map(str::to_owned);
    let (token, source_identity) = adc_token_with_identity(client, &adc).await?;
    Ok((token, quota, source_identity))
}

/// Fetches an access token from the Google Cloud host metadata server when explicitly opted in.
async fn metadata_token(client: &reqwest::Client) -> Result<String, AuthError> {
    let response = client
        .get(effective_metadata_token_url())
        .header("Metadata-Flavor", "Google")
        .send()
        .await
        .map_err(|_| AuthError::Unreadable)?;
    if !response.status().is_success() {
        let status = response.status();
        return Err(
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                AuthError::Unavailable
            } else {
                AuthError::Unreadable
            },
        );
    }
    let bytes =
        open_compliance_core::connector_response_limit::read_response_body(response, None, None)
            .await
            .map_err(|error| match error {
                open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                    AuthError::ResponseTooLarge
                }
                open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                    AuthError::Unavailable
                }
            })?;
    serde_json::from_slice::<OAuthToken>(&bytes)
        .map(|token| token.access_token)
        .map_err(|_| AuthError::Unavailable)
}

fn valid_metadata_email(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        && value.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !domain.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        })
}

/// Best-effort read of the host metadata server's service account email for Verify connection.
async fn metadata_email(client: &reqwest::Client) -> Option<String> {
    let response = client
        .get(effective_metadata_email_url())
        .header("Metadata-Flavor", "Google")
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let bytes =
        open_compliance_core::connector_response_limit::read_response_body(response, None, None)
            .await
            .ok()?;
    let email = String::from_utf8(bytes).ok()?;
    let trimmed = email.trim();
    valid_metadata_email(trimmed).then(|| trimmed.to_owned())
}

async fn impersonate(
    client: &reqwest::Client,
    source: &str,
    quota: Option<&str>,
    service_account: &str,
    scopes: &[&str],
) -> Result<String, AuthError> {
    let iam_base = effective_iam_credentials();
    let mut request = client
        .post(format!("{iam_base}/{service_account}:generateAccessToken"))
        .bearer_auth(source)
        .json(&json!({ "scope": scopes }));
    if let Some(project) = quota {
        request = request.header("x-goog-user-project", project);
    }
    let response = request.send().await.map_err(|_| AuthError::Unavailable)?;
    if !response.status().is_success() {
        return Err(status_error(response.status()));
    }
    let bytes =
        open_compliance_core::connector_response_limit::read_response_body(response, None, None)
            .await
            .map_err(|error| match error {
                open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                    AuthError::ResponseTooLarge
                }
                open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                    AuthError::Unavailable
                }
            })?;
    serde_json::from_slice::<GeneratedToken>(&bytes)
        .map(|token| token.access_token)
        .map_err(|_| AuthError::Unavailable)
}

async fn mint_tokens(
    client: &reqwest::Client,
    credentials: &Credentials,
    resolve_metadata_identity: bool,
) -> Result<VerifiedTokens, AuthError> {
    match credentials {
        Credentials::KeyFile(path) => {
            let bytes = tokio::fs::read(path)
                .await
                .map_err(|_| AuthError::Unreadable)?;
            let key: KeyFile = serde_json::from_slice(&bytes).map_err(|_| AuthError::Unreadable)?;
            let uri = key.token_uri.as_deref();
            Ok(VerifiedTokens {
                tokens: Tokens {
                    read_only: signed_assertion(
                        client,
                        &key.client_email,
                        &key.private_key,
                        uri,
                        READ_ONLY_SCOPES,
                    )
                    .await?,
                    platform: signed_assertion(
                        client,
                        &key.client_email,
                        &key.private_key,
                        uri,
                        PLATFORM_SCOPES,
                    )
                    .await?,
                },
                identity: Some(key.client_email),
                source_identity: None,
            })
        }
        Credentials::Impersonate { service_account } => {
            let (source, quota, source_identity) = adc_file_source(client).await?;
            Ok(VerifiedTokens {
                tokens: Tokens {
                    read_only: impersonate(
                        client,
                        &source,
                        quota.as_deref(),
                        service_account,
                        READ_ONLY_SCOPES,
                    )
                    .await?,
                    platform: impersonate(
                        client,
                        &source,
                        quota.as_deref(),
                        service_account,
                        PLATFORM_SCOPES,
                    )
                    .await?,
                },
                identity: Some(service_account.clone()),
                source_identity,
            })
        }
        Credentials::HostImpersonate { service_account } => {
            let source = metadata_token(client).await?;
            let tokens = Tokens {
                read_only: impersonate(client, &source, None, service_account, READ_ONLY_SCOPES)
                    .await?,
                platform: impersonate(client, &source, None, service_account, PLATFORM_SCOPES)
                    .await?,
            };
            let source_identity = if resolve_metadata_identity {
                metadata_email(client).await
            } else {
                None
            };
            Ok(VerifiedTokens {
                tokens,
                identity: Some(service_account.clone()),
                source_identity,
            })
        }
        Credentials::HostIdentity => {
            let token = metadata_token(client).await?;
            let identity = if resolve_metadata_identity {
                metadata_email(client).await
            } else {
                None
            };
            Ok(VerifiedTokens {
                tokens: Tokens {
                    read_only: token.clone(),
                    platform: token,
                },
                identity,
                source_identity: None,
            })
        }
    }
}

/// Mints the read-only and the platform token for one run.
pub async fn tokens(
    client: &reqwest::Client,
    credentials: &Credentials,
) -> Result<Tokens, AuthError> {
    mint_tokens(client, credentials, false)
        .await
        .map(|verified| verified.tokens)
}

/// Mints tokens and resolves the Google Cloud identity (and impersonator identity, when
/// applicable) for Verify connection.
pub async fn tokens_with_identity(
    client: &reqwest::Client,
    credentials: &Credentials,
) -> Result<VerifiedTokens, AuthError> {
    mint_tokens(client, credentials, true).await
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn adc_impersonation_never_falls_back_to_metadata_when_adc_file_is_missing() {
        let metadata_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&metadata_hits);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"access_token":"metadata-should-never-be-called"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let missing_adc = std::env::temp_dir().join(format!(
            "open-compliance-gcp-missing-adc-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&missing_adc);
        let client = reqwest::Client::new();
        let creds = Credentials::Impersonate {
            service_account: "oc-reader@northwind-ops.iam.gserviceaccount.com".to_owned(),
        };

        let result = scope_adc_path(
            Some(missing_adc),
            scope_metadata_urls(
                format!("http://{addr}/token"),
                format!("http://{addr}/email"),
                tokens(&client, &creds),
            ),
        )
        .await;
        server.abort();
        assert!(matches!(result, Err(AuthError::Unreadable)));
        assert_eq!(metadata_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn explicit_host_identity_uses_metadata_and_reports_email() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (content_type, body) = if path == "/email" {
                        (
                            "text/plain",
                            "123456789-compute@developer.gserviceaccount.com".to_owned(),
                        )
                    } else if path == "/token" {
                        (
                            "application/json",
                            r#"{"access_token":"host-meta-tok"}"#.to_owned(),
                        )
                    } else {
                        (
                            "application/json",
                            r#"{"accessToken":"impersonated-tok"}"#.to_owned(),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = reqwest::Client::new();
        let direct = scope_metadata_urls(
            format!("http://{addr}/token"),
            format!("http://{addr}/email"),
            tokens_with_identity(&client, &Credentials::HostIdentity),
        )
        .await
        .unwrap();
        assert_eq!(direct.tokens.read_only, "host-meta-tok");
        assert_eq!(
            direct.identity.as_deref(),
            Some("123456789-compute@developer.gserviceaccount.com")
        );
        assert_eq!(direct.source_identity, None);

        let impersonated = scope_iam_credentials(
            format!("http://{addr}/v1/projects/-/serviceAccounts"),
            scope_metadata_urls(
                format!("http://{addr}/token"),
                format!("http://{addr}/email"),
                tokens_with_identity(
                    &client,
                    &Credentials::HostImpersonate {
                        service_account: "oc-reader@northwind-ops.iam.gserviceaccount.com"
                            .to_owned(),
                    },
                ),
            ),
        )
        .await
        .unwrap();
        server.abort();
        assert_eq!(impersonated.tokens.read_only, "impersonated-tok");
        assert_eq!(
            impersonated.identity.as_deref(),
            Some("oc-reader@northwind-ops.iam.gserviceaccount.com")
        );
        assert_eq!(
            impersonated.source_identity.as_deref(),
            Some("123456789-compute@developer.gserviceaccount.com")
        );
    }

    #[test]
    fn credentials_source_and_service_account_distinguish_host_identity_modes() {
        let sa = "oc-reader@northwind-ops.iam.gserviceaccount.com";

        let key = Credentials::KeyFile(PathBuf::from("/run/secrets/gcp.json"));
        assert_eq!(key.source(), CredentialSource::KeyFile);
        assert_eq!(serde_json::to_value(key.source()).unwrap(), "key_file");
        assert_eq!(key.service_account(), None);

        let adc = Credentials::Impersonate {
            service_account: sa.to_owned(),
        };
        assert_eq!(adc.source(), CredentialSource::ApplicationDefault);
        assert_eq!(
            serde_json::to_value(adc.source()).unwrap(),
            "application_default"
        );
        assert_eq!(adc.service_account(), Some(sa));

        let host_impersonate = Credentials::HostImpersonate {
            service_account: sa.to_owned(),
        };
        assert_eq!(host_impersonate.source(), CredentialSource::HostIdentity);
        assert_eq!(
            serde_json::to_value(host_impersonate.source()).unwrap(),
            "host_identity"
        );
        assert_eq!(host_impersonate.service_account(), Some(sa));

        let host_direct = Credentials::HostIdentity;
        assert_eq!(host_direct.source(), CredentialSource::HostIdentity);
        assert_eq!(
            serde_json::to_value(host_direct.source()).unwrap(),
            "host_identity"
        );
        assert_eq!(host_direct.service_account(), None);
    }

    #[tokio::test]
    async fn metadata_token_maps_429_and_5xx_to_unavailable_and_404_to_unreadable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let status = match path {
                        "/503" => "503 Service Unavailable",
                        "/429" => "429 Too Many Requests",
                        _ => "404 Not Found",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = reqwest::Client::new();
        for (path, expected) in [
            ("/503", AuthError::Unavailable),
            ("/429", AuthError::Unavailable),
            ("/404", AuthError::Unreadable),
        ] {
            let result = scope_metadata_urls(
                format!("http://{addr}{path}"),
                format!("http://{addr}/email"),
                tokens(&client, &Credentials::HostIdentity),
            )
            .await;
            assert_eq!(result.err(), Some(expected), "path {path}");
        }
        server.abort();
    }

    #[tokio::test]
    async fn metadata_email_rejects_control_characters_and_non_email_payloads() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let body: &[u8] = match path {
                        "/valid" => b"123456789-compute@developer.gserviceaccount.com\n",
                        "/ansi" => b"sa@proj.iam.gserviceaccount.com\x1b[31m",
                        "/nul" => b"sa\0@proj.iam.gserviceaccount.com",
                        "/plain" => b"not-an-email",
                        "/double-at" => b"a@b@example.com",
                        "/bad-domain" => b"sa@.example.com",
                        _ => b"",
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                });
            }
        });

        let client = reqwest::Client::new();
        let valid = scope_metadata_urls(
            format!("http://{addr}/token"),
            format!("http://{addr}/valid"),
            metadata_email(&client),
        )
        .await;
        assert_eq!(
            valid.as_deref(),
            Some("123456789-compute@developer.gserviceaccount.com")
        );

        for bad_path in [
            "/ansi",
            "/nul",
            "/plain",
            "/double-at",
            "/bad-domain",
            "/empty",
        ] {
            let rejected = scope_metadata_urls(
                format!("http://{addr}/token"),
                format!("http://{addr}{bad_path}"),
                metadata_email(&client),
            )
            .await;
            assert_eq!(rejected, None, "expected {bad_path} to be rejected");
        }
        server.abort();
    }
}
