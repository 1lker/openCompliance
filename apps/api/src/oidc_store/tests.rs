use sqlx::{PgPool, types::Json};

use super::*;
use crate::oidc_provider::PendingLogin;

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
    let pool =
        PgPool::connect(&std::env::var("OPEN_COMPLIANCE_PURGE_POLICY_TEST_DATABASE_URL").unwrap())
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
    let (live_session, live_code) = seed_credentials(&pool, &workspace, "holder", "1 hour").await;
    let (expired_session, expired_code) =
        seed_credentials(&pool, &workspace, "holder", "-1 minute").await;
    // A login that is replacing an expired session still names it.
    let (replaced_session, _) = seed_credentials(&pool, &workspace, "holder", "-1 minute").await;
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
    let (live_session, live_code) = seed_credentials(&pool, &workspace, "holder", "1 hour").await;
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
