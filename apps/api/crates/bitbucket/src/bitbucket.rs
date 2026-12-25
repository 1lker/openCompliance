//! Bitbucket Cloud connector: read-only scoped API token authentication, pull request
//! change-approval checks, workspace security/access/visibility/coverage checks, manual evidence
//! records for admin-only settings, and scheduled collection.

pub mod client;
pub(crate) mod constants;
pub mod routes;
pub mod rules;
pub(crate) mod schedule;
pub(crate) mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "test-support"))]
pub use schedule::RunError;

use std::{
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;

pub use self::constants::WORKSPACE_ENV;
use self::{
    client::ApiToken,
    constants::{SETTINGS, TOKEN_FILE_ENV},
};
use crate::{
    access::{self, AccessPolicy},
    config::{Lookup, invalid_setting, setting},
    connector_contract::Provider,
    saved_settings, secret_file,
    server_secret::{self, EncryptionSecret, Purpose},
    valid_id,
};

/// Key that seals Bitbucket Cloud scoped API tokens at rest via HKDF-derived AES-256-GCM.
/// Its key material never prints or leaves this value.
pub(crate) struct TokenSeal(LessSafeKey);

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
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::BitbucketToken))
    }

    pub(crate) fn seal(
        &self,
        workspace: &str,
        bb_workspace: &str,
        token: &ApiToken,
    ) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, bb_workspace), token.sealable()).ok()
    }

    pub(crate) fn open(
        &self,
        workspace: &str,
        bb_workspace: &str,
        sealed: &[u8],
    ) -> Option<ApiToken> {
        server_secret::open(
            &self.0,
            &aad(workspace, bb_workspace),
            sealed,
            ApiToken::from_opened,
        )
    }
}

/// Deterministic fixture seal for integration and unit tests.
#[cfg(test)]
pub(crate) fn fixture_seal() -> Arc<TokenSeal> {
    Arc::new(TokenSeal::new(&EncryptionSecret::from_bytes(&[17; 32])))
}

/// Deployment configuration for the Bitbucket Cloud connector.
///
/// The API token is never accepted in browser JSON request bodies; it is read from the
/// operator-managed regular file named by `OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE`, verified at
/// startup, and sealed at rest using `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`.
pub struct Config {
    workspace: String,
    token_file: PathBuf,
    seal: TokenSeal,
    secure: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("secure", &self.secure)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Environment settings that enable Bitbucket Cloud for a deployment.
    pub const SETTINGS: [&str; 2] = SETTINGS;

    /// Workspace ID that owns this deployment's Bitbucket Cloud connector.
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Path to the operator-managed regular file holding the scoped Bitbucket Cloud API token.
    pub fn token_file(&self) -> &Path {
        &self.token_file
    }

    /// Reads the API token as it is saved now: from the app's settings, or from the file the server's
    /// environment names.
    pub(crate) async fn read_token(&self) -> Option<ApiToken> {
        saved_settings::credential(
            Provider::Bitbucket,
            TOKEN_FILE_ENV,
            &self.token_file,
            ApiToken::parse,
        )
        .await
    }

    /// AES-256-GCM token seal derived from `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`.
    pub(crate) fn seal(&self) -> &TokenSeal {
        &self.seal
    }

    /// Whether the deployment requires HTTPS origins (propagated to scheduled runs).
    pub(crate) fn secure(&self) -> bool {
        self.secure
    }

    /// Loads and validates Bitbucket Cloud deployment settings at startup.
    ///
    /// Returns `Ok(None)` when neither Bitbucket setting is configured. Refuses to start in
    /// public demo mode, approval example mode, or without shared OIDC sign-in, or when the
    /// configured token file is missing, unreadable, non-regular, oversized, or not a valid
    /// scoped API token, or when `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE` is absent.
    pub fn load(policy: &AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::load_with(policy, shared_oidc, &setting, server_secret::configure)
    }

    /// Loads and validates Bitbucket Cloud settings from explicit `lookup` and `secret` sources.
    pub fn load_with(
        policy: &AccessPolicy,
        shared_oidc: bool,
        lookup: Lookup<'_>,
        secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| lookup(key).is_none()) {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(io::Error::other(
                "the Bitbucket Cloud connector is unavailable in public demo mode",
            ));
        }
        if policy.approval_example {
            return Err(io::Error::other(
                "the Bitbucket Cloud connector is unavailable in approval example mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Bitbucket Cloud connector",
            ));
        }
        let workspace = lookup(WORKSPACE_ENV)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(
                    WORKSPACE_ENV,
                    "must name the private workspace that owns the Bitbucket Cloud connector",
                )
            })?;
        let token_file = lookup(TOKEN_FILE_ENV)
            .map(|path| path.trim().to_owned())
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    TOKEN_FILE_ENV,
                    "must name the regular file holding the scoped Bitbucket Cloud API token",
                )
            })?;
        // Validate the operator-managed regular file at startup and immediately drop/zeroize it.
        let buffer = secret_file::read_blocking(&token_file).map_err(|error| {
            let reason = match error {
                secret_file::SecretFileError::NotRegularOrTooLarge => {
                    "must name a regular file within the credential size limit"
                }
                secret_file::SecretFileError::Unreadable => "could not be read or is empty",
            };
            invalid_setting(TOKEN_FILE_ENV, reason)
        })?;
        let parsed = ApiToken::parse(buffer.as_str()).ok_or_else(|| {
            invalid_setting(
                TOKEN_FILE_ENV,
                "does not hold a valid Bitbucket Cloud scoped API token",
            )
        })?;
        drop(parsed);
        drop(buffer);

        let Some(encryption) = secret()? else {
            return Err(io::Error::other(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is required to seal the Bitbucket Cloud API token",
            ));
        };
        Ok(Some(Arc::new(Self {
            workspace,
            token_file,
            seal: TokenSeal::new(&encryption),
            secure: policy.secure(),
        })))
    }

    /// Deterministic test configuration pointing at `token_file` (loopback HTTP allowed).
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, token_file: PathBuf) -> Arc<Self> {
        Self::fixture_with_secure(workspace, token_file, false)
    }

    /// Deterministic test configuration with explicit `secure` deployment flag.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_secure(workspace: &str, token_file: PathBuf, secure: bool) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            token_file,
            seal: TokenSeal::new(&EncryptionSecret::from_bytes(&[17; 32])),
            secure,
        })
    }
}

/// Who started a Bitbucket Cloud collection run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BitbucketRunTrigger)]
pub(crate) enum Trigger {
    Scheduled,
    Manual,
}

impl Trigger {
    pub(crate) fn as_str(self) -> &'static str {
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
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::TokenUnreadable => "token_unreadable",
            Self::TokenRefused => "token_refused",
            Self::ScopeDenied => "scope_denied",
            Self::RateLimited => "rate_limited",
            Self::Unavailable => "unavailable",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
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

/// Background polling task that runs due scheduled Bitbucket Cloud collections.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    schedule::run(pool, config).await;
}

/// Claims and executes at most one due scheduled Bitbucket Cloud run (for integration tests).
#[cfg(any(test, feature = "test-support"))]
pub async fn run_due_once(pool: &PgPool, config: &Config) -> Result<bool, RunError> {
    schedule::run_once(pool, config).await
}
