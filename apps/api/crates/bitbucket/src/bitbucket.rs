//! Bitbucket Cloud connector: read-only scoped API token authentication, pull request
//! change-approval checks, workspace security/access/visibility/coverage checks, manual evidence
//! records for admin-only settings, and scheduled collection.

pub mod client;
pub mod constants;
pub mod routes;
pub mod rules;
pub mod schedule;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{fmt, io, sync::Arc};

use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use utoipa::ToSchema;

use self::client::ApiToken;
use crate::server_secret::{self, EncryptionSecret, Purpose};

/// Key that seals Bitbucket Cloud scoped API tokens at rest via HKDF-derived AES-256-GCM.
/// Its key material never prints or leaves this value.
pub struct TokenSeal(LessSafeKey);

impl fmt::Debug for TokenSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSeal(..)")
    }
}

fn aad(workspace: &str, bb_workspace: &str) -> Vec<u8> {
    let mut bytes = workspace.as_bytes().to_vec();
    bytes.push(0);
    bytes.extend_from_slice(bb_workspace.as_bytes());
    bytes
}

impl TokenSeal {
    pub fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::BitbucketToken))
    }

    /// Loads the server encryption secret at startup and derives the Bitbucket token seal.
    /// Returns `Ok(None)` when `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is unset.
    pub fn load() -> io::Result<Option<Arc<Self>>> {
        Ok(server_secret::configure()?.map(|secret| Arc::new(Self::new(&secret))))
    }

    pub fn seal(&self, workspace: &str, bb_workspace: &str, token: &ApiToken) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, bb_workspace), token.sealable()).ok()
    }

    pub fn open(&self, workspace: &str, bb_workspace: &str, sealed: &[u8]) -> Option<ApiToken> {
        server_secret::open(
            &self.0,
            &aad(workspace, bb_workspace),
            sealed,
            ApiToken::from_opened,
        )
    }
}

/// Deterministic fixture seal for integration and unit tests.
#[cfg(any(test, feature = "test-support"))]
pub fn fixture_seal() -> Arc<TokenSeal> {
    Arc::new(TokenSeal::new(&EncryptionSecret::from_bytes(&[17; 32])))
}

/// Who started a Bitbucket Cloud collection run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BitbucketRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
        }
    }
}

/// Top-level failure category recorded on `bitbucket_runs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BitbucketRunFailure)]
pub enum RunFailure {
    /// Sealed token could not be opened or is missing.
    TokenUnreadable,
    /// Bitbucket Cloud returned HTTP 401 for the API token.
    TokenRefused,
    /// Bitbucket Cloud returned HTTP 403 because a required read scope was missing.
    ScopeDenied,
    /// Bitbucket Cloud returned HTTP 429 (one-hour rolling rate limit).
    RateLimited,
    /// Bitbucket Cloud was unreachable, timed out, or returned 5xx/invalid responses.
    Unavailable,
}

impl RunFailure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TokenUnreadable => "token_unreadable",
            Self::TokenRefused => "token_refused",
            Self::ScopeDenied => "scope_denied",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "token_unreadable" => Some(Self::TokenUnreadable),
            "token_refused" => Some(Self::TokenRefused),
            "scope_denied" => Some(Self::ScopeDenied),
            "rate_limited" => Some(Self::RateLimited),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Scopes the Bitbucket Cloud connector is configured to read for a workspace.
/// Returned by [`configured_scopes`] for `connector_coverage` and `connector_inventory`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfiguredScopes {
    /// Bitbucket Cloud workspace slug (target ID for organisation-scoped rules).
    pub org_scope: String,
    /// Immutable Bitbucket repository UUIDs marked `selected` (target IDs for repo-scoped rules).
    pub repo_scopes: Vec<String>,
    /// Active schedule cadence in hours, or `None` when scheduled collection is disabled.
    pub interval_hours: Option<i32>,
}

/// Returns the active Bitbucket Cloud scopes for `workspace`, or `None` when no Bitbucket
/// connection exists or the connection is disconnected.
pub async fn configured_scopes(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<ConfiguredScopes>, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Option<i32>, bool)>(
        "SELECT bb_workspace, interval_hours, schedule_enabled
         FROM bitbucket_connections
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(workspace)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((org_scope, interval_hours, schedule_enabled)) = row else {
        return Ok(None);
    };
    let repo_scopes: Vec<String> = sqlx::query_scalar(
        "SELECT repository_uuid
         FROM bitbucket_repositories
         WHERE workspace_id = $1 AND decision = 'selected'
         ORDER BY full_name, repository_uuid",
    )
    .bind(workspace)
    .fetch_all(&mut *conn)
    .await?;
    Ok(Some(ConfiguredScopes {
        org_scope,
        repo_scopes,
        interval_hours: interval_hours.filter(|_| schedule_enabled),
    }))
}

/// Background polling task that runs due scheduled Bitbucket Cloud collections.
pub async fn schedule(pool: PgPool, seal: Arc<TokenSeal>) {
    schedule::run(pool, seal).await;
}
