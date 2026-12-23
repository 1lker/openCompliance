use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, types::Json};

use crate::{
    access::{DEMO_WORKSPACE, Member, WORKSPACE as EXAMPLE_WORKSPACE},
    oidc_provider::PendingLogin,
    signin_throttle::SYSTEM_MEMBER_ID,
};

/// `access_events.kind` recorded when an OIDC policy change invalidates existing credentials.
pub const OIDC_POLICY_INVALIDATED_EVENT_KIND: &str = "oidc_policy_invalidated";

#[derive(sqlx::FromRow)]
pub struct LoginAttempt {
    pub workspace_id: String,
    pub pending: Json<PendingLogin>,
    pub previous_session_digest: Option<Vec<u8>>,
    /// The digest of the invitation code the sign-in started from, when it started from one.
    pub invitation_digest: Option<Vec<u8>>,
}

/// What a sign-in starts with besides the provider's pending login.
pub struct StartContext<'a> {
    pub workspace: &'a str,
    pub generation: i64,
    pub previous_session_digest: Option<&'a [u8]>,
    pub invitation_digest: Option<&'a [u8]>,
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

pub async fn read_implicit_preview_allowed(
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
pub async fn activate_policy(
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

    let mut invalidated_workspaces = BTreeSet::new();
    if previous.is_some() != fingerprint.is_some() || (inserted && fingerprint.is_some()) {
        let deleted_sessions: Vec<String> = sqlx::query_scalar(
            "WITH deleted AS (
                 DELETE FROM sessions WHERE authentication_method = 'preview'
                 RETURNING workspace_id, expires_at
             )
             SELECT DISTINCT workspace_id FROM deleted
             WHERE expires_at > statement_timestamp()",
        )
        .fetch_all(&mut *tx)
        .await?;
        invalidated_workspaces.extend(deleted_sessions);

        let deleted_codes: Vec<String> = sqlx::query_scalar(
            "WITH deleted AS (
                 DELETE FROM access_codes
                 RETURNING workspace_id, expires_at
             )
             SELECT DISTINCT workspace_id FROM deleted
             WHERE expires_at > statement_timestamp()",
        )
        .fetch_all(&mut *tx)
        .await?;
        invalidated_workspaces.extend(deleted_codes);

        let deleted_invitations: Vec<String> = sqlx::query_scalar(
            "WITH deleted AS (
                 DELETE FROM identity_invitations
                 RETURNING workspace_id, expires_at
             )
             SELECT DISTINCT workspace_id FROM deleted
             WHERE expires_at > statement_timestamp()",
        )
        .fetch_all(&mut *tx)
        .await?;
        invalidated_workspaces.extend(deleted_invitations);
    }
    if previous.as_deref() != fingerprint {
        let previous_generation = generation;
        generation = sqlx::query_scalar(
            "UPDATE oidc_session_policy SET fingerprint = $1, generation = generation + 1
             WHERE id RETURNING generation",
        )
        .bind(fingerprint)
        .fetch_one(&mut *tx)
        .await?;

        if previous.is_some() {
            let stale_oidc: Vec<String> = sqlx::query_scalar(
                "SELECT workspace_id FROM sessions
                 WHERE authentication_method = 'oidc'
                   AND oidc_generation = $1
                   AND expires_at > statement_timestamp()
                 UNION
                 SELECT workspace_id FROM oidc_login_attempts
                 WHERE oidc_generation = $1
                   AND expires_at > statement_timestamp()",
            )
            .bind(previous_generation)
            .fetch_all(&mut *tx)
            .await?;
            invalidated_workspaces.extend(stale_oidc);
        }
    }
    for workspace_id in invalidated_workspaces
        .into_iter()
        .filter(|id| id != DEMO_WORKSPACE && id != EXAMPLE_WORKSPACE)
    {
        tracing::warn!(
            workspace = %workspace_id,
            generation,
            "OIDC authentication policy invalidated existing credentials"
        );
        crate::access::event(
            &mut tx,
            &workspace_id,
            SYSTEM_MEMBER_ID,
            OIDC_POLICY_INVALIDATED_EVENT_KIND,
            None,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Some(generation))
}

/// Call inside the preview credential transaction to exclude a concurrent policy change.
pub async fn require_preview_policy(connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
    initialize_policy(connection, None).await?;
    sqlx::query_scalar("SELECT fingerprint IS NULL FROM oidc_session_policy WHERE id FOR SHARE")
        .fetch_one(connection)
        .await
}

/// Call inside the session issuance transaction to exclude a concurrent policy change.
pub async fn require_current_policy(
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

/// Remove the sessions, access codes and invitations that have already expired, where a login
/// begins.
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
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "DELETE FROM identity_invitations WHERE digest IN (
             SELECT digest FROM identity_invitations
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

pub async fn start(
    pool: &PgPool,
    state: &str,
    browser_digest: &[u8],
    pending: &PendingLogin,
    context: StartContext<'_>,
) -> Result<(), sqlx::Error> {
    let StartContext {
        workspace,
        generation,
        previous_session_digest,
        invitation_digest,
    } = context;
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM oidc_login_attempts WHERE expires_at <= statement_timestamp()")
        .execute(&mut *tx)
        .await?;
    let inserted = sqlx::query(
        "INSERT INTO oidc_login_attempts
            (state_digest, browser_digest, workspace_id, pending, oidc_generation, previous_session_digest,
             invitation_digest)
         SELECT $1, $2, $3, $4, $5, $6, $7
         FROM oidc_session_policy WHERE id AND fingerprint IS NOT NULL AND generation = $5",
    )
    .bind(state_digest(state).as_slice())
    .bind(browser_digest)
    .bind(workspace)
    .bind(Json(pending))
    .bind(generation)
    .bind(previous_session_digest)
    .bind(invitation_digest)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(sqlx::Error::RowNotFound);
    }
    purge_expired_credentials(&mut tx).await?;
    tx.commit().await
}

pub async fn consume(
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
         RETURNING workspace_id, pending, previous_session_digest, invitation_digest",
    )
    .bind(state_digest(state).as_slice())
    .bind(browser_digest)
    .bind(generation)
    .fetch_optional(pool)
    .await
}

pub async fn link(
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

/// The member an identity signs in as, holding the membership row until the transaction ends.
/// The row is held for update: a member's first sign-in writes it (`first_signed_in_at`), and
/// two sign-ins that both held it shared and then both wrote it would deadlock. The identity is
/// read again once the row is held: a change of the member's email that held it before may have
/// unlinked it.
pub async fn member(
    connection: &mut PgConnection,
    workspace: &str,
    issuer: &str,
    subject: &str,
) -> Result<Option<Member>, sqlx::Error> {
    let member: Option<Member> = sqlx::query_as(
        "SELECT m.*
         FROM oidc_identities identity
         JOIN effective_workspace_members m USING (workspace_id, member_id)
         WHERE identity.workspace_id = $1 AND identity.issuer = $2 AND identity.subject = $3
         FOR NO KEY UPDATE OF m",
    )
    .bind(workspace)
    .bind(issuer)
    .bind(subject)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(member) = member else {
        return Ok(None);
    };
    let linked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oidc_identities
         WHERE workspace_id = $1 AND issuer = $2 AND subject = $3 AND member_id = $4)",
    )
    .bind(workspace)
    .bind(issuer)
    .bind(subject)
    .bind(&member.member_id)
    .fetch_one(connection)
    .await?;
    Ok(linked.then_some(member))
}

/// Records the display name (falling back to username or email) and contact email sent by the
/// sign-in provider when the member profile does not already have one, leaving any administrator-
/// or previously-recorded display name intact. An email another member has is not recorded.
pub async fn sync_sign_in_profile(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    display_name: Option<&str>,
    contact_email: Option<&str>,
) -> Result<(), sqlx::Error> {
    if display_name.is_none() && contact_email.is_none() {
        return Ok(());
    }
    let contact_email = match contact_email {
        Some(email) if free_for(connection, workspace, member, email).await? => Some(email),
        _ => None,
    };
    sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, display_name, contact_email, created_at)
         VALUES ($1, $2, $3, $4, statement_timestamp())
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET
             display_name = COALESCE(workspace_member_profiles.display_name, EXCLUDED.display_name),
             contact_email = COALESCE(workspace_member_profiles.contact_email, EXCLUDED.contact_email)
         WHERE (workspace_member_profiles.display_name IS NULL AND EXCLUDED.display_name IS NOT NULL)
            OR (workspace_member_profiles.contact_email IS NULL AND EXCLUDED.contact_email IS NOT NULL)",
    )
    .bind(workspace)
    .bind(member)
    .bind(display_name)
    .bind(contact_email)
    .execute(connection)
    .await?;
    Ok(())
}

/// Whether no other current member has the email, holding the workspace until the transaction ends
/// as every other change of an email does. The caller holds the member's row, which those take
/// after the workspace, so this never waits for it: while a change is under way the answer is no,
/// and the next sign-in asks again.
async fn free_for(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    email: &str,
) -> Result<bool, sqlx::Error> {
    let missing: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM workspace_member_profiles
         WHERE workspace_id = $1 AND member_id = $2 AND contact_email IS NOT NULL)",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(&mut *connection)
    .await?;
    if !missing {
        return Ok(false);
    }
    let held: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM workspaces WHERE id = $1 FOR NO KEY UPDATE SKIP LOCKED")
            .bind(workspace)
            .fetch_optional(&mut *connection)
            .await?;
    if held.is_none() {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM workspace_members m
         JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 AND m.member_id <> $2
           AND lower(btrim(p.contact_email)) = lower(btrim($3)))",
    )
    .bind(workspace)
    .bind(member)
    .bind(email)
    .fetch_one(connection)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes the tests that share the OIDC test database with a PostgreSQL advisory lock,
    /// which also holds when each test runs in its own process.
    async fn connect_oidc_test_db() -> (sqlx::PgConnection, PgPool) {
        let guard = crate::test_support::acquire_serialized_test_turn(
            &std::env::var("OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL").unwrap(),
            "oidc-policy-database",
        )
        .await;
        let pool = crate::test_support::connect_and_migrate_env(
            "OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL",
            &open_compliance_migrations::MIGRATOR,
        )
        .await;
        for statement in [
            "DELETE FROM oidc_login_attempts",
            "DELETE FROM sessions",
            "DELETE FROM access_codes",
            "DELETE FROM oidc_session_policy",
        ] {
            sqlx::query(statement).execute(&pool).await.unwrap();
        }
        (guard, pool)
    }

    async fn workspace_invalidation_events(pool: &PgPool, workspace: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND member_id = $2 AND kind = $3",
        )
        .bind(workspace)
        .bind(SYSTEM_MEMBER_ID)
        .bind(OIDC_POLICY_INVALIDATED_EVENT_KIND)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    async fn seed_workspace_member(pool: &PgPool, workspace: &str, member: &str) {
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
    }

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

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn postgres_policy_generations_and_browser_binding() {
        let (_guard, pool) = connect_oidc_test_db().await;
        let mut preview = pool.begin().await.unwrap();
        assert!(require_preview_policy(&mut preview).await.unwrap());
        preview.commit().await.unwrap();
        let (session_digest, code_digest) = seed_preview_credentials(&pool).await;
        async fn invalidation_events(pool: &PgPool) -> i64 {
            sqlx::query_scalar(
                "SELECT count(*) FROM access_events
                 WHERE workspace_id = 'default' AND member_id = $1 AND kind = $2",
            )
            .bind(SYSTEM_MEMBER_ID)
            .bind(OIDC_POLICY_INVALIDATED_EVENT_KIND)
            .fetch_one(pool)
            .await
            .unwrap()
        }
        assert_eq!(activate_policy(&pool, None, false).await.unwrap(), Some(1));
        assert_eq!(invalidation_events(&pool).await, 0);
        assert_eq!(
            preview_credentials_valid(&pool, &session_digest, &code_digest).await,
            (true, true)
        );
        // A stale preview process must honor the deployment policy in the database.
        let saml_workspace = crate::access::random_token().unwrap();
        seed_workspace_member(&pool, &saml_workspace, "saml-user").await;
        sqlx::query(
            "INSERT INTO workspace_saml
                (workspace_id,revision,metadata_xml,email_attribute,name_attribute,domains,enforced,tested_at,recovery_member)
             VALUES ($1,'rev','unused','email','name',ARRAY['example.org'],false,now(),'saml-user')",
        )
        .bind(&saml_workspace)
        .execute(&pool)
        .await
        .unwrap();
        let saml_state = crate::AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: crate::access::AccessPolicy::new("http://127.0.0.1:3000", false, false)
                .unwrap(),
            oidc: None,
            github: None,
        };
        let saml_token = crate::access::random_token().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("oc_loopback_session={saml_token}").parse().unwrap(),
        );
        sqlx::query(
            "INSERT INTO sessions (digest,workspace_id,member_id,authentication_method,saml_revision)
             VALUES ($1,$2,'saml-user','saml','rev:1')",
        )
        .bind(crate::access::digest_token(&saml_token).unwrap().as_slice())
        .bind(&saml_workspace)
        .execute(&pool)
        .await
        .unwrap();
        assert!(
            crate::access::session_owner(&saml_state, &headers)
                .await
                .is_some()
        );
        let fingerprint = [1; 32];
        let generation = activate_policy(&pool, Some(&fingerprint), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(generation, 2);
        assert!(
            crate::access::session_owner(&saml_state, &headers)
                .await
                .is_none()
        );
        // Even a matching generation cannot waive the required OIDC issuer and ACR.
        assert_eq!(
            sqlx::query("UPDATE sessions SET saml_revision='rev:2' WHERE workspace_id=$1")
                .bind(&saml_workspace)
                .execute(&pool)
                .await
                .unwrap()
                .rows_affected(),
            1
        );
        assert!(
            crate::access::session_owner(&saml_state, &headers)
                .await
                .is_none()
        );
        assert_eq!(invalidation_events(&pool).await, 1);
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
        // Re-activating the same fingerprint invalidates nothing and adds no event.
        assert_eq!(invalidation_events(&pool).await, 1);
        assert_eq!(activate_policy(&pool, None, false).await.unwrap(), None);

        let state = "synthetic-fixture-state";
        let browser = [3; 32];
        let previous = [4; 32];
        let Json(pending): Json<PendingLogin> = sqlx::query_scalar("SELECT $1::text::jsonb")
            .bind(r#"{"issuer":"https://issuer.example.invalid","state":"synthetic-fixture-state","nonce":"synthetic-fixture-nonce","pkce_verifier":"synthetic-fixture-verifier"}"#)
            .fetch_one(&pool)
            .await
            .unwrap();
        let invitation = [6; 32];
        start(
            &pool,
            state,
            &browser,
            &pending,
            StartContext {
                workspace: "default",
                generation,
                previous_session_digest: Some(&previous),
                invitation_digest: Some(&invitation),
            },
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
        assert_eq!(
            attempt.invitation_digest.as_deref(),
            Some(invitation.as_slice())
        );
        assert!(
            consume(&pool, state, &browser, generation)
                .await
                .unwrap()
                .is_none()
        );

        start(
            &pool,
            state,
            &browser,
            &pending,
            StartContext {
                workspace: "default",
                generation,
                previous_session_digest: None,
                invitation_digest: None,
            },
        )
        .await
        .unwrap();
        // Older installations could still have preview rows while using OIDC.
        seed_preview_credentials(&pool).await;
        let preview = activate_policy(&pool, None, true).await.unwrap().unwrap();
        assert_eq!(preview, generation + 1);
        // Removing OIDC does not revive a session from an earlier generation.
        assert!(
            crate::access::session_owner(&saml_state, &headers)
                .await
                .is_none()
        );
        assert_eq!(invalidation_events(&pool).await, 2);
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
        assert_eq!(invalidation_events(&pool).await, 2);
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
        assert_eq!(invalidation_events(&pool).await, 3);
        assert_eq!(
            preview_credentials_valid(&pool, &session_digest, &code_digest).await,
            (false, false)
        );

        crate::access::saml::tests::check_break_glass_enforcement(&pool).await;
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn oidc_policy_rotation_invalidates_only_live_previous_generation_credentials() {
        let (_guard, pool) = connect_oidc_test_db().await;
        let suffix = &crate::access::random_token().unwrap()[..16];
        let ws_session = format!("oidc-rot-sess-{suffix}");
        let ws_attempt = format!("oidc-rot-att-{suffix}");
        let ws_expired = format!("oidc-rot-exp-{suffix}");
        for workspace in [&ws_session, &ws_attempt, &ws_expired] {
            seed_workspace_member(&pool, workspace, "operator").await;
        }

        let issuer = "https://issuer.example.invalid";
        for workspace in [&ws_session, &ws_expired] {
            let mut tx = pool.begin().await.unwrap();
            link(&mut tx, workspace, "operator", issuer, "sub-operator")
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }

        let fp_a = [0x11; 32];
        let fp_b = [0x22; 32];
        let fp_c = [0x33; 32];
        let gen1 = activate_policy(&pool, Some(&fp_a), false)
            .await
            .unwrap()
            .unwrap();
        for workspace in [&ws_session, &ws_attempt, &ws_expired] {
            assert_eq!(workspace_invalidation_events(&pool, workspace).await, 0);
        }

        // Seed gen1 OIDC credentials only (zero preview sessions or access codes).
        let live_session_digest =
            crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
        sqlx::query(
            "INSERT INTO sessions (
                 digest, workspace_id, member_id, authentication_method,
                 identity_issuer, identity_subject, identity_acr, oidc_generation, expires_at
             )
             VALUES (
                 $1, $2, 'operator', 'oidc', $3, 'sub-operator', 'fixture', $4,
                 statement_timestamp() + interval '8 hours'
             )",
        )
        .bind(live_session_digest.as_slice())
        .bind(&ws_session)
        .bind(issuer)
        .bind(gen1)
        .execute(&pool)
        .await
        .unwrap();

        let live_state = format!("live-state-{suffix}");
        let Json(live_pending): Json<PendingLogin> = sqlx::query_scalar("SELECT $1::text::jsonb")
            .bind(format!(
                r#"{{"issuer":"{issuer}","state":"{live_state}","nonce":"rot-nonce","pkce_verifier":"rot-verifier"}}"#
            ))
            .fetch_one(&pool)
            .await
            .unwrap();
        let browser = [0x21; 32];
        start(
            &pool,
            &live_state,
            &browser,
            &live_pending,
            StartContext {
                workspace: &ws_attempt,
                generation: gen1,
                previous_session_digest: None,
                invitation_digest: None,
            },
        )
        .await
        .unwrap();

        // Seed only expired gen1 OIDC credentials in ws_expired.
        let expired_session_digest =
            crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
        sqlx::query(
            "INSERT INTO sessions (
                 digest, workspace_id, member_id, authentication_method,
                 identity_issuer, identity_subject, identity_acr, oidc_generation, expires_at
             )
             VALUES (
                 $1, $2, 'operator', 'oidc', $3, 'sub-operator', 'fixture', $4,
                 statement_timestamp() - interval '1 minute'
             )",
        )
        .bind(expired_session_digest.as_slice())
        .bind(&ws_expired)
        .bind(issuer)
        .bind(gen1)
        .execute(&pool)
        .await
        .unwrap();

        let expired_state = format!("expired-state-{suffix}");
        let Json(expired_login): Json<PendingLogin> = sqlx::query_scalar("SELECT $1::text::jsonb")
            .bind(format!(
                r#"{{"issuer":"{issuer}","state":"{expired_state}","nonce":"exp-nonce","pkce_verifier":"exp-verifier"}}"#
            ))
            .fetch_one(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO oidc_login_attempts (
                 state_digest, browser_digest, workspace_id, pending, oidc_generation, expires_at
             )
             VALUES ($1, $2, $3, $4, $5, statement_timestamp() - interval '1 minute')",
        )
        .bind(state_digest(&expired_state).as_slice())
        .bind([0x22_u8; 32].as_slice())
        .bind(&ws_expired)
        .bind(Json(&expired_login))
        .bind(gen1)
        .execute(&pool)
        .await
        .unwrap();

        // First rotation (gen1 -> gen2): live gen1 OIDC session and live gen1 login attempt each
        // record 1 invalidation event, with no preview credentials present; expired OIDC rows
        // record 0.
        let gen2 = activate_policy(&pool, Some(&fp_b), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(gen2, gen1 + 1);
        assert_eq!(workspace_invalidation_events(&pool, &ws_session).await, 1);
        assert_eq!(workspace_invalidation_events(&pool, &ws_attempt).await, 1);
        assert_eq!(workspace_invalidation_events(&pool, &ws_expired).await, 0);

        // Second rotation (gen2 -> gen3) with no live gen2 credentials: already-invalidated gen1
        // rows must not record additional invalidation events.
        let gen3 = activate_policy(&pool, Some(&fp_c), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(gen3, gen2 + 1);
        assert_eq!(workspace_invalidation_events(&pool, &ws_session).await, 1);
        assert_eq!(workspace_invalidation_events(&pool, &ws_attempt).await, 1);
        assert_eq!(workspace_invalidation_events(&pool, &ws_expired).await, 0);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_OIDC_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
    async fn enabling_oidc_does_not_record_invalidation_for_expired_preview_credentials() {
        let (_guard, pool) = connect_oidc_test_db().await;
        let suffix = &crate::access::random_token().unwrap()[..16];
        let ws_expired_session = format!("oidc-exp-sess-{suffix}");
        let ws_expired_code = format!("oidc-exp-code-{suffix}");
        let ws_live_preview = format!("oidc-live-prev-{suffix}");
        for workspace in [&ws_expired_session, &ws_expired_code, &ws_live_preview] {
            seed_workspace_member(&pool, workspace, "operator").await;
        }

        assert_eq!(activate_policy(&pool, None, false).await.unwrap(), Some(1));

        let expired_session =
            crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
        sqlx::query(
            "INSERT INTO sessions (digest, workspace_id, member_id, expires_at)
             VALUES ($1, $2, 'operator', statement_timestamp() - interval '1 minute')",
        )
        .bind(expired_session.as_slice())
        .bind(&ws_expired_session)
        .execute(&pool)
        .await
        .unwrap();

        let expired_code =
            crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
        sqlx::query(
            "INSERT INTO access_codes (digest, workspace_id, member_id, expires_at)
             VALUES ($1, $2, 'operator', statement_timestamp() - interval '1 minute')",
        )
        .bind(expired_code.as_slice())
        .bind(&ws_expired_code)
        .execute(&pool)
        .await
        .unwrap();

        let live_session =
            crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
        sqlx::query(
            "INSERT INTO sessions (digest, workspace_id, member_id, expires_at)
             VALUES ($1, $2, 'operator', statement_timestamp() + interval '1 hour')",
        )
        .bind(live_session.as_slice())
        .bind(&ws_live_preview)
        .execute(&pool)
        .await
        .unwrap();

        let live_code =
            crate::access::digest_token(&crate::access::random_token().unwrap()).unwrap();
        sqlx::query(
            "INSERT INTO access_codes (digest, workspace_id, member_id, expires_at)
             VALUES ($1, $2, 'operator', statement_timestamp() + interval '15 minutes')",
        )
        .bind(live_code.as_slice())
        .bind(&ws_live_preview)
        .execute(&pool)
        .await
        .unwrap();

        let fingerprint = [0x44; 32];
        let generation = activate_policy(&pool, Some(&fingerprint), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(generation, 2);

        // Workspaces holding only already-expired preview credentials emit no event, while a
        // workspace with live preview credentials emits one event; all preview rows are removed.
        assert_eq!(
            workspace_invalidation_events(&pool, &ws_expired_session).await,
            0
        );
        assert_eq!(
            workspace_invalidation_events(&pool, &ws_expired_code).await,
            0
        );
        assert_eq!(
            workspace_invalidation_events(&pool, &ws_live_preview).await,
            1
        );

        let remaining_preview: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM sessions WHERE digest IN ($1, $2))
                  + (SELECT count(*) FROM access_codes WHERE digest IN ($3, $4))",
        )
        .bind(expired_session.as_slice())
        .bind(live_session.as_slice())
        .bind(expired_code.as_slice())
        .bind(live_code.as_slice())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(remaining_preview, 0);
    }
}
