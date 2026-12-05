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

async fn initialize_policy(
    connection: &mut PgConnection,
    fingerprint: Option<&[u8]>,
) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO oidc_session_policy (id, fingerprint, generation)
         VALUES (true, $1, 1) ON CONFLICT (id) DO NOTHING",
    )
    .bind(fingerprint)
    .execute(connection)
    .await?;
    Ok(inserted.rows_affected() == 1)
}

fn permits_implicit_preview(has_fingerprint: bool, generation: i64) -> bool {
    !has_fingerprint && generation == 1
}

pub(crate) async fn read_implicit_preview_allowed(
    connection: &mut PgConnection,
) -> Result<bool, sqlx::Error> {
    let previous: Option<(bool, i64)> = sqlx::query_as(
        "SELECT fingerprint IS NOT NULL, generation FROM oidc_session_policy WHERE id",
    )
    .fetch_optional(connection)
    .await?;
    Ok(previous.is_none_or(|(has_fingerprint, generation)| {
        permits_implicit_preview(has_fingerprint, generation)
    }))
}

/// An implicit preview startup is allowed only before a deployment has
/// initialized an OIDC provider policy.
pub(crate) async fn activate_policy(
    pool: &PgPool,
    fingerprint: Option<&[u8]>,
    explicit_preview: bool,
) -> Result<Option<i64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let inserted = initialize_policy(&mut tx, fingerprint).await?;
    let (previous, mut generation): (Option<Vec<u8>>, i64) = sqlx::query_as(
        "SELECT fingerprint, generation FROM oidc_session_policy WHERE id FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    if fingerprint.is_none()
        && !explicit_preview
        && !permits_implicit_preview(previous.is_some(), generation)
    {
        tx.rollback().await?;
        return Ok(None);
    }

    if previous.is_some() != fingerprint.is_some() || (inserted && fingerprint.is_some()) {
        sqlx::query("DELETE FROM sessions WHERE authentication_method = 'preview'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM access_codes")
            .execute(&mut *tx)
            .await?;
    }
    if previous.as_deref() != fingerprint {
        generation = sqlx::query_scalar(
            "UPDATE oidc_session_policy SET fingerprint = $1, generation = generation + 1
             WHERE id RETURNING generation",
        )
        .bind(fingerprint)
        .fetch_one(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Some(generation))
}

/// Call inside the preview credential transaction to exclude a concurrent policy change.
pub(crate) async fn require_preview_policy(
    connection: &mut PgConnection,
) -> Result<bool, sqlx::Error> {
    initialize_policy(connection, None).await?;
    sqlx::query_scalar("SELECT fingerprint IS NULL FROM oidc_session_policy WHERE id FOR SHARE")
        .fetch_one(connection)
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

/// Remove the sessions and access codes that have already expired, where a login begins.
/// Rows another writer holds are left for the next login, and a session that a pending
/// login is about to replace stays until that login ends it.
pub(crate) async fn purge_expired_credentials(
    connection: &mut PgConnection,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM sessions WHERE digest IN (
             SELECT digest FROM sessions
             WHERE expires_at <= statement_timestamp()
               AND NOT EXISTS (SELECT 1 FROM oidc_login_attempts attempt
                               WHERE attempt.previous_session_digest = sessions.digest)
             FOR UPDATE SKIP LOCKED)",
    )
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "DELETE FROM access_codes WHERE digest IN (
             SELECT digest FROM access_codes
             WHERE expires_at <= statement_timestamp() FOR UPDATE SKIP LOCKED)",
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// Remove one member's expired sessions and access codes when that member signs in with an
/// access code. Call it while holding the membership row, as last step before commit.
pub(crate) async fn purge_expired_member_credentials(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM sessions WHERE digest IN (
             SELECT digest FROM sessions
             WHERE workspace_id = $1 AND member_id = $2 AND expires_at <= statement_timestamp()
             FOR UPDATE SKIP LOCKED)",
    )
    .bind(workspace)
    .bind(member)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "DELETE FROM access_codes WHERE digest IN (
             SELECT digest FROM access_codes
             WHERE workspace_id = $1 AND member_id = $2 AND expires_at <= statement_timestamp()
             FOR UPDATE SKIP LOCKED)",
    )
    .bind(workspace)
    .bind(member)
    .execute(connection)
    .await?;
    Ok(())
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
    purge_expired_credentials(&mut tx).await?;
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

    async fn seed_preview_credentials(pool: &PgPool) -> ([u8; 32], [u8; 32]) {
        let session = crate::access::digest_token(&"ab".repeat(32)).unwrap();
        let code = crate::access::digest_token(&"cd".repeat(32)).unwrap();
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role)
             VALUES ('default', 'preview-fixture', 'operator') ON CONFLICT DO NOTHING",
        )
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sessions (digest, workspace_id, member_id)
             VALUES ($1, 'default', 'preview-fixture')",
        )
        .bind(session.as_slice())
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO access_codes (digest, workspace_id, member_id)
             VALUES ($1, 'default', 'preview-fixture')",
        )
        .bind(code.as_slice())
        .execute(pool)
        .await
        .unwrap();
        (session, code)
    }

    async fn preview_credentials_valid(pool: &PgPool, session: &[u8], code: &[u8]) -> (bool, bool) {
        sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM sessions WHERE digest = $1 AND authentication_method = 'preview'
                           AND expires_at > statement_timestamp()),
                    EXISTS(SELECT 1 FROM access_codes WHERE digest = $2 AND expires_at > statement_timestamp())",
        )
        .bind(session)
        .bind(code)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Insert a session and an access code for a member of a fixture workspace; each lives
    /// for `lifetime`, a Postgres interval that may be negative.
    async fn seed_credentials(
        pool: &PgPool,
        workspace: &str,
        member: &str,
        lifetime: &str,
    ) -> ([u8; 32], [u8; 32]) {
        let session = crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
        let code = crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(workspace)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role)
             VALUES ($1, $2, 'operator') ON CONFLICT DO NOTHING",
        )
        .bind(workspace)
        .bind(member)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sessions (digest, workspace_id, member_id, expires_at)
             VALUES ($1, $2, $3, statement_timestamp() + $4::text::interval)",
        )
        .bind(session.as_slice())
        .bind(workspace)
        .bind(member)
        .bind(lifetime)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO access_codes (digest, workspace_id, member_id, expires_at)
             VALUES ($1, $2, $3, statement_timestamp() + $4::text::interval)",
        )
        .bind(code.as_slice())
        .bind(workspace)
        .bind(member)
        .bind(lifetime)
        .execute(pool)
        .await
        .unwrap();
        (session, code)
    }

    async fn stored(pool: &PgPool, table: &str, digest: &[u8]) -> bool {
        sqlx::query_scalar(&format!(
            "SELECT EXISTS (SELECT 1 FROM {table} WHERE digest = $1)"
        ))
        .bind(digest)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB the test may switch to another sign-in mode"]
    async fn starting_a_login_purges_expired_credentials_that_nothing_refers_to() {
        let pool = PgPool::connect(
            &std::env::var("OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL").unwrap(),
        )
        .await
        .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let generation = activate_policy(&pool, Some(&[7; 32]), false)
            .await
            .unwrap()
            .unwrap();
        let workspace = format!("purge-{}", crate::access::random_token().unwrap());
        let state = format!("state-{workspace}");
        let (live_session, live_code) =
            seed_credentials(&pool, &workspace, "holder", "1 hour").await;
        let (expired_session, expired_code) =
            seed_credentials(&pool, &workspace, "holder", "-1 minute").await;
        // A login that is replacing an expired session still names it.
        let (replaced_session, _) =
            seed_credentials(&pool, &workspace, "holder", "-1 minute").await;
        let Json(pending): Json<PendingLogin> = sqlx::query_scalar("SELECT $1::text::jsonb")
            .bind(format!(
                r#"{{"issuer":"https://issuer.example.invalid","state":"{state}","nonce":"purge-nonce","pkce_verifier":"purge-verifier"}}"#
            ))
            .fetch_one(&pool)
            .await
            .unwrap();

        start(
            &pool,
            &state,
            &[3; 32],
            &workspace,
            &pending,
            generation,
            Some(&replaced_session),
        )
        .await
        .unwrap();

        assert!(stored(&pool, "sessions", &live_session).await);
        assert!(stored(&pool, "access_codes", &live_code).await);
        assert!(!stored(&pool, "sessions", &expired_session).await);
        assert!(!stored(&pool, "access_codes", &expired_code).await);
        assert!(stored(&pool, "sessions", &replaced_session).await);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn signing_in_with_an_access_code_purges_the_members_expired_credentials() {
        use axum::{
            body::Body,
            http::{Request, StatusCode, header},
        };
        use tower::ServiceExt;

        let pool = PgPool::connect(
            &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
        )
        .await
        .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = format!("purge-{}", crate::access::random_token().unwrap());
        // Issuing a code replaces the member's unused codes, so the fixtures come after it.
        let code = crate::members::codes::issue_code(
            &pool,
            &workspace,
            "holder",
            crate::access::Role::Operator,
            None,
        )
        .await
        .unwrap();
        let (live_session, live_code) =
            seed_credentials(&pool, &workspace, "holder", "1 hour").await;
        let (expired_session, expired_code) =
            seed_credentials(&pool, &workspace, "holder", "-1 minute").await;
        let (other_session, other_code) =
            seed_credentials(&pool, &workspace, "other", "-1 minute").await;
        let origin = "http://127.0.0.1:3000";
        let router = crate::app(
            crate::AppState {
                pool: pool.clone(),
                evidence_store: None,
                access: crate::access::AccessPolicy::new(origin, false, false).unwrap(),
                oidc: None,
                github: None,
            },
            std::path::Path::new("unused"),
        );

        let response = router
            .oneshot(
                Request::post("/api/session")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, origin)
                    .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        assert!(stored(&pool, "sessions", &live_session).await);
        assert!(stored(&pool, "access_codes", &live_code).await);
        assert!(!stored(&pool, "sessions", &expired_session).await);
        assert!(!stored(&pool, "access_codes", &expired_code).await);
        // Another member's expired credentials wait for that member's own sign-in.
        assert!(stored(&pool, "sessions", &other_session).await);
        assert!(stored(&pool, "access_codes", &other_code).await);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn postgres_policy_generations_and_browser_binding() {
        let pool =
            PgPool::connect(&std::env::var("OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL").unwrap())
                .await
                .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let mut preview = pool.begin().await.unwrap();
        assert!(require_preview_policy(&mut preview).await.unwrap());
        preview.commit().await.unwrap();
        let (session_digest, code_digest) = seed_preview_credentials(&pool).await;
        assert_eq!(activate_policy(&pool, None, false).await.unwrap(), Some(1));
        assert_eq!(
            preview_credentials_valid(&pool, &session_digest, &code_digest).await,
            (true, true)
        );
        let fingerprint = [1; 32];
        let generation = activate_policy(&pool, Some(&fingerprint), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(generation, 2);
        let mut denied = pool.begin().await.unwrap();
        assert!(!require_preview_policy(&mut denied).await.unwrap());
        denied.rollback().await.unwrap();
        assert_eq!(
            preview_credentials_valid(&pool, &session_digest, &code_digest).await,
            (false, false)
        );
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
        // Older installations could still have preview rows while using OIDC.
        seed_preview_credentials(&pool).await;
        let preview = activate_policy(&pool, None, true).await.unwrap().unwrap();
        assert_eq!(preview, generation + 1);
        assert_eq!(
            preview_credentials_valid(&pool, &session_digest, &code_digest).await,
            (false, false)
        );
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

        // Model a database with legacy preview credentials and no policy row.
        sqlx::query("DELETE FROM oidc_session_policy")
            .execute(&pool)
            .await
            .unwrap();
        let (session_digest, code_digest) = seed_preview_credentials(&pool).await;
        assert_eq!(
            preview_credentials_valid(&pool, &session_digest, &code_digest).await,
            (true, true)
        );
        assert_eq!(
            activate_policy(&pool, Some(&fingerprint), false)
                .await
                .unwrap(),
            Some(1)
        );
        assert_eq!(
            preview_credentials_valid(&pool, &session_digest, &code_digest).await,
            (false, false)
        );
    }
}
