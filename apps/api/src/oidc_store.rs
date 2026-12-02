use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, types::Json};

use crate::{access::Member, oidc_provider::PendingLogin};

#[derive(sqlx::FromRow)]
pub(crate) struct LoginAttempt {
    pub(crate) workspace_id: String,
    pub(crate) pending: Json<PendingLogin>,
    pub(crate) previous_session_digest: Option<Vec<u8>>,
}

fn state_digest(state: &str) -> [u8; 32] {
    Sha256::digest(state.as_bytes()).into()
}

/// An implicit preview startup is allowed only before a deployment has
/// initialized an OIDC provider policy.
pub(crate) async fn activate_policy(
    pool: &PgPool,
    fingerprint: Option<&[u8]>,
    explicit_preview: bool,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO oidc_session_policy (id, fingerprint, generation)
         VALUES (true, $1, 1)
         ON CONFLICT (id) DO UPDATE SET
            fingerprint = EXCLUDED.fingerprint,
            generation = CASE
                WHEN oidc_session_policy.fingerprint IS DISTINCT FROM EXCLUDED.fingerprint
                THEN oidc_session_policy.generation + 1
                ELSE oidc_session_policy.generation
            END
         WHERE EXCLUDED.fingerprint IS NOT NULL OR $2
            OR (oidc_session_policy.fingerprint IS NULL AND oidc_session_policy.generation = 1)
         RETURNING generation",
    )
    .bind(fingerprint)
    .bind(explicit_preview)
    .fetch_optional(pool)
    .await
}

/// Call inside the session issuance transaction to exclude a concurrent policy change.
pub(crate) async fn require_current_policy(
    connection: &mut PgConnection,
    generation: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, i64>(
        "SELECT generation FROM oidc_session_policy
         WHERE id AND fingerprint IS NOT NULL AND generation = $1
         FOR SHARE",
    )
    .bind(generation)
    .fetch_optional(connection)
    .await
    .map(|current| current.is_some())
}

pub(crate) async fn start(
    pool: &PgPool,
    state: &str,
    browser_digest: &[u8],
    workspace: &str,
    pending: &PendingLogin,
    generation: i64,
    previous_session_digest: Option<&[u8]>,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM oidc_login_attempts WHERE expires_at <= statement_timestamp()")
        .execute(&mut *tx)
        .await?;
    let inserted = sqlx::query(
        "INSERT INTO oidc_login_attempts
            (state_digest, browser_digest, workspace_id, pending, oidc_generation, previous_session_digest)
         SELECT $1, $2, $3, $4, $5, $6
         FROM oidc_session_policy WHERE id AND fingerprint IS NOT NULL AND generation = $5",
    )
    .bind(state_digest(state).as_slice())
    .bind(browser_digest)
    .bind(workspace)
    .bind(Json(pending))
    .bind(generation)
    .bind(previous_session_digest)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(sqlx::Error::RowNotFound);
    }
    tx.commit().await
}

pub(crate) async fn consume(
    pool: &PgPool,
    state: &str,
    browser_digest: &[u8],
    generation: i64,
) -> Result<Option<LoginAttempt>, sqlx::Error> {
    sqlx::query_as(
        "DELETE FROM oidc_login_attempts
         WHERE state_digest = $1 AND browser_digest = $2 AND oidc_generation = $3
           AND expires_at > statement_timestamp()
           AND EXISTS (SELECT 1 FROM oidc_session_policy WHERE id AND fingerprint IS NOT NULL AND generation = $3)
         RETURNING workspace_id, pending, previous_session_digest",
    )
    .bind(state_digest(state).as_slice())
    .bind(browser_digest)
    .bind(generation)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn postgres_policy_generations_and_browser_binding() {
        let pool =
            PgPool::connect(&std::env::var("OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL").unwrap())
                .await
                .unwrap();
        sqlx::migrate!().run(&pool).await.unwrap();
        assert_eq!(activate_policy(&pool, None, false).await.unwrap(), Some(1));
        let fingerprint = [1; 32];
        let generation = activate_policy(&pool, Some(&fingerprint), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(generation, 2);
        assert_eq!(
            activate_policy(&pool, Some(&fingerprint), false)
                .await
                .unwrap(),
            Some(generation)
        );
        assert_eq!(activate_policy(&pool, None, false).await.unwrap(), None);

        let state = "synthetic-fixture-state";
        let browser = [3; 32];
        let previous = [4; 32];
        let Json(pending): Json<PendingLogin> = sqlx::query_scalar("SELECT $1::text::jsonb")
            .bind(r#"{"issuer":"https://issuer.example.invalid","state":"synthetic-fixture-state","nonce":"synthetic-fixture-nonce","pkce_verifier":"synthetic-fixture-verifier"}"#)
            .fetch_one(&pool)
            .await
            .unwrap();
        start(
            &pool,
            state,
            &browser,
            "default",
            &pending,
            generation,
            Some(&previous),
        )
        .await
        .unwrap();
        assert!(
            consume(&pool, state, &[5; 32], generation)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            consume(&pool, state, &browser, generation + 1)
                .await
                .unwrap()
                .is_none()
        );
        let attempt = consume(&pool, state, &browser, generation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(attempt.workspace_id, "default");
        assert_eq!(attempt.pending.0.state(), state);
        assert_eq!(
            attempt.previous_session_digest.as_deref(),
            Some(previous.as_slice())
        );
        assert!(
            consume(&pool, state, &browser, generation)
                .await
                .unwrap()
                .is_none()
        );

        start(
            &pool, state, &browser, "default", &pending, generation, None,
        )
        .await
        .unwrap();
        let preview = activate_policy(&pool, None, true).await.unwrap().unwrap();
        assert_eq!(preview, generation + 1);
        assert_eq!(activate_policy(&pool, None, false).await.unwrap(), None);
        assert_eq!(
            activate_policy(&pool, None, true).await.unwrap(),
            Some(preview)
        );
        assert!(
            consume(&pool, state, &browser, generation)
                .await
                .unwrap()
                .is_none()
        );
        let restored = activate_policy(&pool, Some(&fingerprint), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(restored, preview + 1);
        assert!(
            consume(&pool, state, &browser, restored)
                .await
                .unwrap()
                .is_none()
        );
        let mut tx = pool.begin().await.unwrap();
        assert!(!require_current_policy(&mut tx, generation).await.unwrap());
        assert!(require_current_policy(&mut tx, restored).await.unwrap());
        tx.rollback().await.unwrap();
    }
}
