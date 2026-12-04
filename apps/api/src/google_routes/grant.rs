//! The refresh token an operator's consent stored for unattended collection. It is sealed with
//! AES-256-GCM under a key derived from the server encryption secret for this use alone, with a
//! fresh nonce per seal and the workspace and connection bound in as associated data. Its value
//! is never returned, logged or stored in clear.

use std::fmt;

use chrono::{DateTime, Utc};
use open_compliance_api::google_workspace::oauth::RefreshToken;
use ring::aead::LessSafeKey;
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    people::{PersonRef, person_sql},
    server_secret::{self, EncryptionSecret, Purpose},
};

/// The key that seals refresh tokens. Its bytes never leave this value.
pub(crate) struct TokenSeal(LessSafeKey);

impl fmt::Debug for TokenSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSeal(..)")
    }
}

fn aad(workspace: &str, connection: &str) -> Vec<u8> {
    let mut aad = workspace.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(connection.as_bytes());
    aad
}

impl TokenSeal {
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::GoogleRefreshToken))
    }

    fn seal(&self, workspace: &str, connection: &str, token: &RefreshToken) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, connection), token.sealable()).ok()
    }

    fn open(&self, workspace: &str, connection: &str, sealed: &[u8]) -> Option<RefreshToken> {
        server_secret::open(
            &self.0,
            &aad(workspace, connection),
            sealed,
            RefreshToken::from_opened,
        )
    }
}

/// A stored grant. The sealed token opens only with the same secret, workspace and connection.
#[derive(FromRow)]
pub(crate) struct StoredGrant {
    pub(crate) connection_id: String,
    sealed_refresh_token: Vec<u8>,
    pub(crate) granted_scopes: Vec<String>,
    pub(crate) consented_by_member_id: String,
}

impl fmt::Debug for StoredGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredGrant")
            .field("connection_id", &self.connection_id)
            .field("granted_scopes", &self.granted_scopes)
            .finish_non_exhaustive()
    }
}

impl StoredGrant {
    /// The refresh token; `None` when it does not open, for example after the secret changed.
    pub(crate) fn token(&self, seal: &TokenSeal, workspace: &str) -> Option<RefreshToken> {
        seal.open(workspace, &self.connection_id, &self.sealed_refresh_token)
    }
}

/// The stored grant as operators see it: never the token.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleWorkspaceGrant)]
pub(crate) struct GrantView {
    pub(crate) consented_at: DateTime<Utc>,
    /// The operator whose Google consent the stored token carries.
    #[sqlx(json)]
    pub(crate) consented_by: PersonRef,
    /// The read-only scopes Google granted.
    pub(crate) granted_scopes: Vec<String>,
}

pub(crate) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
    lock: bool,
) -> Result<Option<StoredGrant>, sqlx::Error> {
    sqlx::query_as(if lock {
        "SELECT connection_id, sealed_refresh_token, granted_scopes, consented_by_member_id
         FROM google_workspace_grants WHERE workspace_id = $1 FOR UPDATE"
    } else {
        "SELECT connection_id, sealed_refresh_token, granted_scopes, consented_by_member_id
         FROM google_workspace_grants WHERE workspace_id = $1"
    })
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

pub(crate) async fn view(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<GrantView>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT g.consented_at, ",
        person_sql!("g.workspace_id", "g.consented_by_member_id"),
        " AS consented_by, g.granted_scopes
         FROM google_workspace_grants g WHERE g.workspace_id = $1"
    ))
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Seals and stores `token` as the workspace's grant, replacing an earlier one. `None` when the
/// token could not be sealed.
pub(crate) async fn store(
    connection: &mut PgConnection,
    seal: &TokenSeal,
    workspace: &str,
    member: &str,
    token: &RefreshToken,
    scopes: &[String],
) -> Result<Option<()>, sqlx::Error> {
    let Ok(connection_id) = crate::access::random_token() else {
        return Ok(None);
    };
    let Some(sealed) = seal.seal(workspace, &connection_id, token) else {
        return Ok(None);
    };
    sqlx::query(
        "INSERT INTO google_workspace_grants
            (workspace_id, connection_id, granted_scopes, sealed_refresh_token, consented_by_member_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id) DO UPDATE SET
            connection_id = EXCLUDED.connection_id, granted_scopes = EXCLUDED.granted_scopes,
            sealed_refresh_token = EXCLUDED.sealed_refresh_token,
            consented_by_member_id = EXCLUDED.consented_by_member_id,
            consented_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(&connection_id)
    .bind(scopes)
    .bind(&sealed)
    .bind(member)
    .execute(connection)
    .await?;
    Ok(Some(()))
}

/// Deletes the grant stored under `connection_id`. Whether it was still stored.
pub(crate) async fn delete(
    connection: &mut PgConnection,
    workspace: &str,
    connection_id: &str,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM google_workspace_grants WHERE workspace_id = $1 AND connection_id = $2",
    )
    .bind(workspace)
    .bind(connection_id)
    .execute(connection)
    .await?
    .rows_affected()
        == 1)
}

#[cfg(test)]
mod tests {
    use ring::digest::SHA256_OUTPUT_LEN;

    use super::*;

    #[test]
    fn a_sealed_token_opens_only_for_its_workspace_connection_and_secret() {
        let seal = TokenSeal::new(&EncryptionSecret::from_bytes(&[5; SHA256_OUTPUT_LEN]));
        let token = RefreshToken::from_opened(b"1//fixture-refresh-token-value").unwrap();
        let sealed = seal.seal("northwind", "c1", &token).unwrap();
        let again = seal.seal("northwind", "c1", &token).unwrap();
        assert_ne!(sealed, again, "every seal draws a fresh nonce");
        assert!(
            !sealed
                .windows(8)
                .any(|window| token.sealable().windows(8).any(|part| part == window))
        );
        let opened = seal.open("northwind", "c1", &sealed).unwrap();
        assert_eq!(opened.sealable(), token.sealable());
        assert!(seal.open("contoso", "c1", &sealed).is_none());
        assert!(seal.open("northwind", "c2", &sealed).is_none());
        let other = TokenSeal::new(&EncryptionSecret::from_bytes(&[6; SHA256_OUTPUT_LEN]));
        assert!(other.open("northwind", "c1", &sealed).is_none());
        // A key derived for handoff signing never opens a sealed token.
        let signing =
            EncryptionSecret::from_bytes(&[5; SHA256_OUTPUT_LEN]).key(Purpose::HandoffSigningKey);
        assert!(
            server_secret::open(&signing, &aad("northwind", "c1"), &sealed, |_| Some(())).is_none()
        );
        let printed = format!("{seal:?} {token:?} {opened:?}");
        assert!(!printed.contains("fixture"));
    }
}
