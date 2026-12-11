//! Short-lived access tokens for the connector's read-only service account.
//!
//! Preferred: Application Default Credentials impersonate the configured service account
//! through the IAM Credentials API, so the ADC identity needs only Token Creator on that
//! one account. Also supported: a service account key file. Tokens live in memory for one
//! run and are never stored.

use std::{env, path::PathBuf};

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
const ADC_ENV: &str = "GOOGLE_APPLICATION_CREDENTIALS";
const ADC_WELL_KNOWN: &str = ".config/gcloud/application_default_credentials.json";
/// Google's longest lifetime of a self-signed service account assertion.
const ASSERTION_LIFETIME_SECONDS: i64 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// A service account key file on the server.
    KeyFile(PathBuf),
    /// Application Default Credentials impersonating this service account.
    Impersonate { service_account: String },
}

impl Credentials {
    pub(crate) fn source(&self) -> CredentialSource {
        match self {
            Self::KeyFile(_) => CredentialSource::KeyFile,
            Self::Impersonate { .. } => CredentialSource::ApplicationDefault,
        }
    }

    pub(crate) fn service_account(&self) -> Option<&str> {
        match self {
            Self::KeyFile(_) => None,
            Self::Impersonate { service_account } => Some(service_account),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleCloudCredentialSource)]
pub(crate) enum CredentialSource {
    ApplicationDefault,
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
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GeneratedToken {
    access_token: String,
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
) -> Result<String, AuthError> {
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
    serde_json::from_slice::<OAuthToken>(&bytes)
        .map(|token| token.access_token)
        .map_err(|_| AuthError::Unavailable)
}

async fn signed_assertion(
    client: &reqwest::Client,
    email: &str,
    private_key: &str,
    token_uri: Option<&str>,
    scopes: &[&str],
) -> Result<String, AuthError> {
    let uri = token_uri.unwrap_or(TOKEN_URI);
    let now = Utc::now().timestamp();
    let claims = Claims {
        iss: email,
        scope: scopes.join(" "),
        aud: uri,
        iat: now,
        exp: now + ASSERTION_LIFETIME_SECONDS,
    };
    let key =
        EncodingKey::from_rsa_pem(private_key.as_bytes()).map_err(|_| AuthError::Unreadable)?;
    let assertion = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &key)
        .map_err(|_| AuthError::Unreadable)?;
    exchange(
        client,
        uri,
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &assertion),
        ],
    )
    .await
}

fn adc_path() -> Option<PathBuf> {
    if let Some(path) = env::var_os(ADC_ENV).filter(|path| !path.is_empty()) {
        return Some(path.into());
    }
    env::var_os("HOME").map(|home| PathBuf::from(home).join(ADC_WELL_KNOWN))
}

async fn adc_token(client: &reqwest::Client, adc: &Adc) -> Result<String, AuthError> {
    match adc {
        Adc::AuthorizedUser {
            client_id,
            client_secret,
            refresh_token,
            ..
        } => {
            exchange(
                client,
                TOKEN_URI,
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", client_id),
                    ("client_secret", client_secret),
                    ("refresh_token", refresh_token),
                ],
            )
            .await
        }
        Adc::ServiceAccount {
            client_email,
            private_key,
            token_uri,
        } => {
            signed_assertion(
                client,
                client_email,
                private_key,
                token_uri.as_deref(),
                PLATFORM_SCOPES,
            )
            .await
        }
        Adc::ImpersonatedServiceAccount {
            source_credentials, ..
        } => Box::pin(adc_token(client, source_credentials)).await,
    }
}

/// The identity Application Default Credentials resolve to: the ADC file when there is
/// one, otherwise the metadata server of the Google Cloud runtime the server runs on.
async fn source_token(client: &reqwest::Client) -> Result<(String, Option<String>), AuthError> {
    if let Some(path) = adc_path() {
        match tokio::fs::read(&path).await {
            Ok(bytes) => {
                let adc: Adc = serde_json::from_slice(&bytes).map_err(|_| AuthError::Unreadable)?;
                let quota = adc.quota_project().map(str::to_owned);
                return Ok((adc_token(client, &adc).await?, quota));
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(AuthError::Unreadable);
            }
            Err(_) => {}
        }
    }
    let response = client
        .get(METADATA_TOKEN)
        .header("Metadata-Flavor", "Google")
        .send()
        .await
        .map_err(|_| AuthError::Unreadable)?;
    if !response.status().is_success() {
        return Err(AuthError::Unreadable);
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
        .map(|token| (token.access_token, None))
        .map_err(|_| AuthError::Unavailable)
}

async fn impersonate(
    client: &reqwest::Client,
    (source, quota): &(String, Option<String>),
    service_account: &str,
    scopes: &[&str],
) -> Result<String, AuthError> {
    let mut request = client
        .post(format!(
            "{IAM_CREDENTIALS}/{service_account}:generateAccessToken"
        ))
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

/// Mints the read-only and the platform token for one run.
pub async fn tokens(
    client: &reqwest::Client,
    credentials: &Credentials,
) -> Result<Tokens, AuthError> {
    match credentials {
        Credentials::KeyFile(path) => {
            let bytes = tokio::fs::read(path)
                .await
                .map_err(|_| AuthError::Unreadable)?;
            let key: KeyFile = serde_json::from_slice(&bytes).map_err(|_| AuthError::Unreadable)?;
            let uri = key.token_uri.as_deref();
            Ok(Tokens {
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
            })
        }
        Credentials::Impersonate { service_account } => {
            let source = source_token(client).await?;
            Ok(Tokens {
                read_only: impersonate(client, &source, service_account, READ_ONLY_SCOPES).await?,
                platform: impersonate(client, &source, service_account, PLATFORM_SCOPES).await?,
            })
        }
    }
}
