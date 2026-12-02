use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, types::Json};

use crate::{access::Member, oidc_provider::PendingLogin};

#[derive(sqlx::FromRow)]
pub(crate) struct LoginAttempt {
    pub(crate) workspace_id: String,
    pub(crate) pending: Json<PendingLogin>,
}

fn state_digest(state: &str) -> [u8; 32] {
    Sha256::digest(state.as_bytes()).into()
}

pub(crate) async fn start(
    pool: &PgPool,
    state: &str,
    workspace: &str,
    pending: &PendingLogin,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM oidc_login_attempts WHERE expires_at <= statement_timestamp()")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO oidc_login_attempts (state_digest, workspace_id, pending)
         VALUES ($1, $2, $3)",
    )
    .bind(state_digest(state).as_slice())
    .bind(workspace)
    .bind(Json(pending))
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

pub(crate) async fn consume(
    pool: &PgPool,
    state: &str,
) -> Result<Option<LoginAttempt>, sqlx::Error> {
    sqlx::query_as(
        "DELETE FROM oidc_login_attempts
         WHERE state_digest = $1 AND expires_at > statement_timestamp()
         RETURNING workspace_id, pending",
    )
    .bind(state_digest(state).as_slice())
    .fetch_optional(pool)
    .await
}

pub(crate) async fn link(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    issuer: &str,
    subject: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO oidc_identities (workspace_id, member_id, issuer, subject) VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace)
    .bind(member)
    .bind(issuer)
    .bind(subject)
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn member(
    connection: &mut PgConnection,
    workspace: &str,
    issuer: &str,
    subject: &str,
) -> Result<Option<Member>, sqlx::Error> {
    sqlx::query_as(
        "SELECT m.workspace_id, m.member_id, m.role
         FROM oidc_identities identity
         JOIN workspace_members m USING (workspace_id, member_id)
         WHERE identity.workspace_id = $1 AND identity.issuer = $2 AND identity.subject = $3
         FOR SHARE OF m",
    )
    .bind(workspace)
    .bind(issuer)
    .bind(subject)
    .fetch_optional(connection)
    .await
}
