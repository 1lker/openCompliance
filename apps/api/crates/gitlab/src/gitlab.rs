//! GitLab connector: operator-managed `read_api` access token file connections, self-managed TLS
//! and private CA support, merge request approval evidence collection, project approval
//! configuration checks, and scheduled window collection.

pub mod client;
pub mod routes;
pub mod rules;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
};

use ring::aead::LessSafeKey;
use sqlx::PgPool;

use self::client::AccessToken;
use crate::{
    access,
    config::{Lookup, setting},
    connector_contract::schedule::POLL_INTERVAL,
    secret_file::{self, SecretFileError},
    server_secret::{self, EncryptionSecret, Purpose},
    valid_id,
};

/// Deployment environment setting naming the workspace allowed to connect GitLab.
pub(crate) const WORKSPACE_SETTING: &str = "OPEN_COMPLIANCE_GITLAB_WORKSPACE";
/// Deployment environment setting naming the server-side regular file holding the GitLab `read_api`
/// access token.
pub(crate) const TOKEN_FILE_SETTING: &str = "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE";
/// Every GitLab deployment setting, as Setup check and startup validation inspect them.
pub(crate) const SETTINGS: [&str; 2] = [WORKSPACE_SETTING, TOKEN_FILE_SETTING];

/// The key that seals GitLab access tokens at rest. Its bytes never leave this value.
pub(crate) struct TokenSeal(LessSafeKey);

impl fmt::Debug for TokenSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSeal(..)")
    }
}

fn aad(workspace: &str, base_url: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(workspace.len() + 1 + base_url.len());
    aad.extend_from_slice(workspace.as_bytes());
    aad.push(0);
    aad.extend_from_slice(base_url.as_bytes());
    aad
}

impl TokenSeal {
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::GitlabToken))
    }

    pub(crate) fn seal(
        &self,
        workspace: &str,
        base_url: &str,
        token: &AccessToken,
    ) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, base_url), token.sealable()).ok()
    }

    pub(crate) fn open(
        &self,
        workspace: &str,
        base_url: &str,
        sealed: &[u8],
    ) -> Option<AccessToken> {
        server_secret::open(
            &self.0,
            &aad(workspace, base_url),
            sealed,
            AccessToken::from_opened,
        )
    }
}

/// Deterministic test-only seal key.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn fixture_seal() -> Arc<TokenSeal> {
    let secret = EncryptionSecret::from_bytes(&[0x5a; 32]);
    Arc::new(TokenSeal::new(&secret))
}

/// Deployment configuration for the GitLab connector: which workspace owns it, where the
/// operator-managed access token file lives on disk, the server encryption seal, and whether the
/// deployment runs under production HTTPS (`secure`) endpoint rules.
pub struct Config {
    workspace: String,
    token_file: PathBuf,
    seal: Arc<TokenSeal>,
    secure: bool,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("token_file", &self.token_file)
            .field("secure", &self.secure)
            .finish_non_exhaustive()
    }
}

fn invalid_setting(key: &str, detail: &str) -> io::Error {
    io::Error::other(format!("{key} {detail}"))
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Server path of the operator-managed regular file holding the GitLab access token.
    pub fn token_file(&self) -> &Path {
        &self.token_file
    }

    /// Server key that seals the workspace's GitLab token at rest.
    pub(crate) fn seal(&self) -> &TokenSeal {
        &self.seal
    }

    /// Whether the deployment enforces production HTTPS and non-loopback/non-link-local targets.
    pub(crate) fn secure(&self) -> bool {
        self.secure
    }

    /// Reads and validates the GitLab connector settings at startup. Returns `Ok(None)` when no
    /// GitLab deployment setting is present; refuses public demo mode, approval example mode,
    /// deployments without shared OIDC sign-in, missing encryption secret, or an unreadable,
    /// non-regular, or malformed token file.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::load_with(policy, shared_oidc, &setting, server_secret::configure)
    }

    pub fn load_with(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        lookup: Lookup<'_>,
        secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| lookup(key).is_none()) {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(io::Error::other(
                "the GitLab connector is unavailable in public demo mode",
            ));
        }
        if policy.approval_example {
            return Err(io::Error::other(
                "the GitLab connector is unavailable in approval example mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the GitLab connector",
            ));
        }
        let workspace = lookup(WORKSPACE_SETTING)
            .map(|value| value.trim().to_owned())
            .filter(|id| valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(
                    WORKSPACE_SETTING,
                    "must name the non-demo workspace that owns the GitLab connector",
                )
            })?;
        let token_file = lookup(TOKEN_FILE_SETTING)
            .map(|value| value.trim().to_owned())
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    TOKEN_FILE_SETTING,
                    "must name the regular file holding the GitLab read_api access token",
                )
            })?;

        // Validate the token file synchronously at startup (regular file within byte cap and
        // valid token syntax), then drop and zeroize the secret buffer immediately.
        let buffer = secret_file::read_blocking(&token_file).map_err(|err| match err {
            SecretFileError::NotRegularOrTooLarge => invalid_setting(
                TOKEN_FILE_SETTING,
                "must name a regular file within the secret size limit",
            ),
            SecretFileError::Unreadable => {
                invalid_setting(TOKEN_FILE_SETTING, "must name a readable, non-empty file")
            }
        })?;
        let parsed = AccessToken::parse(buffer.as_str()).ok_or_else(|| {
            invalid_setting(
                TOKEN_FILE_SETTING,
                "does not contain a valid GitLab access token",
            )
        })?;
        drop(parsed);
        drop(buffer);

        let encryption_secret = secret()?.ok_or_else(|| {
            io::Error::other(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE must be configured when the GitLab connector is enabled",
            )
        })?;

        Ok(Some(Arc::new(Self {
            workspace,
            token_file,
            seal: Arc::new(TokenSeal::new(&encryption_secret)),
            secure: policy.secure(),
        })))
    }

    /// Reads the GitLab access token from the configured operator-managed secret file.
    pub(crate) async fn read_token_file(&self) -> Result<AccessToken, SecretFileError> {
        let buffer = secret_file::read(&self.token_file).await?;
        AccessToken::parse(buffer.as_str()).ok_or(SecretFileError::Unreadable)
    }

    /// Test fixture configuration (non-secure loopback allowed for local fake GitLab servers).
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: impl Into<String>, token_file: PathBuf) -> Arc<Self> {
        Self::fixture_with_options(workspace, token_file, fixture_seal(), false)
    }

    /// Test fixture configuration with production `secure = true` HTTPS/SSRF policy.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_secure(workspace: impl Into<String>, token_file: PathBuf) -> Arc<Self> {
        Self::fixture_with_options(workspace, token_file, fixture_seal(), true)
    }

    /// Test fixture configuration with explicit `seal` and `secure` deployment policy.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn fixture_with_options(
        workspace: impl Into<String>,
        token_file: PathBuf,
        seal: Arc<TokenSeal>,
        secure: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.into(),
            token_file,
            seal,
            secure,
        })
    }
}

/// Background scheduler polling due GitLab connections for `config.workspace()` and running their
/// bounded catch-up collection windows.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        ticker.tick().await;
        if let Err(error) = store::run_due_schedules(&pool, &config).await {
            tracing::warn!(error = %error, "GitLab scheduled collection pass failed");
        }
    }
}
