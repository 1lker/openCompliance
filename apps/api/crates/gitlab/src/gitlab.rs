//! GitLab connector: project or group access token connections with `read_api`, self-managed
//! TLS and private CA support, merge request approval evidence collection, project approval
//! configuration checks, and scheduled window collection.

pub mod client;
pub mod routes;
pub mod rules;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{fmt, io, sync::Arc};

use ring::aead::LessSafeKey;
use sqlx::{PgConnection, PgPool};

use self::client::AccessToken;
use crate::{
    connector_contract::schedule::POLL_INTERVAL,
    server_secret::{self, EncryptionSecret, Purpose},
};

/// The key that seals GitLab access tokens at rest. Its bytes never leave this value.
pub struct TokenSeal(LessSafeKey);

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
    pub fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::GitlabToken))
    }

    /// Loads the server encryption secret at startup. `None` when unset.
    pub fn load() -> io::Result<Option<Arc<Self>>> {
        Ok(server_secret::configure()?.map(|secret| Arc::new(Self::new(&secret))))
    }

    pub fn seal(&self, workspace: &str, base_url: &str, token: &AccessToken) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, base_url), token.sealable()).ok()
    }

    pub fn open(&self, workspace: &str, base_url: &str, sealed: &[u8]) -> Option<AccessToken> {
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
pub fn fixture_seal() -> Arc<TokenSeal> {
    let secret = EncryptionSecret::from_bytes(&[0x5a; 32]);
    Arc::new(TokenSeal::new(&secret))
}

/// Active GitLab scopes and schedule interval for connector coverage views.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfiguredScopes {
    pub org_scope: String,
    pub repo_scopes: Vec<String>,
    pub interval_hours: Option<i32>,
}

/// Returns active GitLab scopes for `workspace`, or `None` when not connected or disconnected.
pub async fn configured_scopes(
    conn: &mut PgConnection,
    workspace: &str,
) -> Result<Option<ConfiguredScopes>, sqlx::Error> {
    store::configured_scopes(conn, workspace).await
}

/// Background scheduler polling due GitLab connections and running their scheduled windows.
pub async fn schedule(pool: PgPool, seal: Arc<TokenSeal>) {
    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    loop {
        ticker.tick().await;
        if let Err(error) = store::run_due_schedules(&pool, &seal).await {
            tracing::warn!(error = %error, "GitLab scheduled collection pass failed");
        }
    }
}
