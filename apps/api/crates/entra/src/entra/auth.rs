//! Short-lived Microsoft Graph tokens for the Microsoft Entra ID connector, delegating OAuth 2.0
//! client-credentials token acquisition and PS256 client-assertion signing to the shared
//! [`open_compliance_connectors::microsoft_graph::auth`] module while preserving the Entra
//! OpenAPI schema types.

use open_compliance_connectors::microsoft_graph::auth as shared;
use serde::Serialize;
use utoipa::ToSchema;

use super::Credentials;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraCredentialSource)]
pub enum CredentialSource {
    ClientSecret,
    ClientCertificate,
}

impl From<shared::CredentialSource> for CredentialSource {
    fn from(source: shared::CredentialSource) -> Self {
        match source {
            shared::CredentialSource::ClientSecret => Self::ClientSecret,
            shared::CredentialSource::ClientCertificate => Self::ClientCertificate,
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

impl From<shared::AuthError> for AuthError {
    fn from(error: shared::AuthError) -> Self {
        match error {
            shared::AuthError::Unreadable => Self::Unreadable,
            shared::AuthError::NotRsaKey => Self::NotRsaKey,
            shared::AuthError::Refused => Self::Refused,
            shared::AuthError::Unavailable | shared::AuthError::ResponseTooLarge => {
                Self::Unavailable
            }
        }
    }
}

pub fn token_endpoint(tenant: &str) -> String {
    shared::token_endpoint(tenant)
}

/// The base64url SHA-256 thumbprint of the certificate's DER encoding (`x5t#S256`).
pub fn thumbprint(pem: &str) -> Option<String> {
    shared::thumbprint(pem)
}

/// A client assertion for the token endpoint, signed with the certificate's private key.
pub fn client_assertion(pem: &str, client_id: &str, audience: &str) -> Result<String, AuthError> {
    shared::client_assertion(pem, client_id, audience).map_err(AuthError::from)
}

/// What the token endpoint's answer says about the credential. A rate limit or a timeout says
/// nothing about it.
#[cfg(test)]
pub(crate) fn token_status(status: reqwest::StatusCode) -> Result<(), AuthError> {
    shared::token_status(status).map_err(AuthError::from)
}

/// What the token endpoint's status and OAuth error body say about the credential. Transient
/// server errors stay `Unavailable`, never `Refused`.
#[cfg(test)]
pub(crate) fn token_error_status(
    status: reqwest::StatusCode,
    body: Option<&serde_json::Value>,
) -> Result<(), AuthError> {
    shared::token_error_status(status, body).map_err(AuthError::from)
}

/// A fresh Microsoft Graph token for the app registration.
pub async fn token(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
) -> Result<String, AuthError> {
    token_raw(client, tenant, credentials)
        .await
        .map_err(AuthError::from)
}

/// Same as [`token`], preserving [`shared::AuthError::ResponseTooLarge`] for check evidence while
/// keeping the persisted `entra_runs.sign_in_failure` column within its DB `CHECK` constraint.
pub(crate) async fn token_raw(
    client: &reqwest::Client,
    tenant: &str,
    credentials: &Credentials,
) -> Result<String, shared::AuthError> {
    shared::graph_token(client, tenant, credentials).await
}
