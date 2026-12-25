//! Fixtures shared by the route tests that run against a scratch database:
//! a signed-in operator, a bundled GitHub source, a pool with its own clock, and the backend
//! that waits for a lock another transaction holds.

use std::time::Duration;

use super::*;
use crate::github_transport::fake_listing;

pub(super) const MAIN_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
pub(super) const FIXTURE_REPOSITORY_ID: u64 = 987;
pub(super) const FIXTURE_PULL_REQUEST: u32 = 10;

pub(super) async fn scratch_pool(variable: &str) -> sqlx::PgPool {
    crate::test_support::connect_and_migrate_env(variable).await
}

pub(super) fn app_state(pool: &sqlx::PgPool, github: Option<Arc<Connection>>) -> AppState {
    AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: github.map(|connection| connection as Arc<dyn std::any::Any + Send + Sync>),
    }
}

pub(super) fn router(pool: &sqlx::PgPool, github: Option<Arc<Connection>>) -> Router {
    crate::app(app_state(pool, github), Path::new("unused"))
}

/// Issue an access code for a new operator of a new workspace and sign in with it.
pub(super) async fn signed_in_operator(
    pool: &sqlx::PgPool,
    router: &Router,
) -> (String, String, String) {
    let workspace = access::random_token().unwrap();
    let member = "operator".to_owned();
    let code = crate::members::codes::issue_code(pool, &workspace, &member, Role::Operator, None)
        .await
        .unwrap();
    let cookie = sign_in_fixture(router, &code).await;
    (workspace, member, cookie)
}

/// The GitHub App installation source used by the connection fixtures: one repository with
/// one merged pull request, approved before the merge.
pub(super) async fn github_source() -> (Url, tokio::task::JoinHandle<()>) {
    let server = Router::new()
        .route(
            "/app/installations/2/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({"token": "synthetic-installation-token"})),
                )
            }),
        )
        .route(
            "/installation/repositories",
            get(|| async {
                Json(json!({"total_count": 1, "repositories": [
                    {"id": FIXTURE_REPOSITORY_ID, "full_name": "example/app"}
                ]}))
            }),
        )
        .route(
            "/graphql",
            post(|| async {
                Json(fake_listing::page(
                    1,
                    vec![fake_listing::pull(
                        746,
                        FIXTURE_PULL_REQUEST.into(),
                        (FIXTURE_REPOSITORY_ID, "example/app"),
                        "2026-01-01T00:04:00Z",
                        Some("2026-01-01T00:03:00Z"),
                    )],
                    false,
                ))
            }),
        )
        .route(
            "/repos/example/app/pulls/10",
            get(|| async {
                Json(json!({
                    "id": 746,
                    "number": FIXTURE_PULL_REQUEST,
                    "base": {"repo": {"id": FIXTURE_REPOSITORY_ID, "full_name": "example/app"}},
                    "head": {"sha": "abcdef0123abcdef0123abcdef0123abcdef0123"},
                    "user": {"id": 1},
                    "merged": true,
                    "merged_at": "2026-01-01T00:03:00Z"
                }))
            }),
        )
        .route(
            "/repos/example/app/pulls/10/reviews",
            get(|| async {
                Json(json!([{
                    "id": 5,
                    "commit_id": "abcdef0123abcdef0123abcdef0123abcdef0123",
                    "user": {"id": 2},
                    "submitted_at": "2026-01-01T00:01:00Z",
                    "state": "APPROVED"
                }]))
            }),
        )
        .route(
            "/repos/example/app/issues/10/events",
            get(|| async { Json(json!([])) }),
        )
        // An emergency change nobody reviewed, and the account that approved it afterwards.
        .route(
            "/repos/example/app/pulls/11",
            get(|| async {
                Json(json!({
                    "id": 747,
                    "number": 11,
                    "base": {"repo": {"id": FIXTURE_REPOSITORY_ID, "full_name": "example/app"}},
                    "head": {"sha": "abcdef0123abcdef0123abcdef0123abcdef0123"},
                    "user": {"id": 1},
                    "labels": [{"name": "Emergency"}],
                    "merged": true,
                    "merged_at": Utc::now() - chrono::TimeDelta::hours(1)
                }))
            }),
        )
        .route(
            "/repos/example/app/pulls/11/reviews",
            get(|| async { Json(json!([])) }),
        )
        .route(
            "/repos/example/app/issues/11/events",
            get(|| async { Json(json!([])) }),
        )
        .route(
            "/repos/example/app/collaborators/{login}/permission",
            get(
                |axum::extract::Path(login): axum::extract::Path<String>| async move {
                    let id = if login == "author" { 1 } else { 2 };
                    Json(json!({"permission": "write", "user": {"id": id, "login": login}}))
                },
            ),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    (
        api,
        tokio::spawn(async move {
            axum::serve(listener, server).await.unwrap();
        }),
    )
}

pub(super) fn github_connection(workspace: &str, api: &Url) -> Arc<Connection> {
    Arc::new(Connection::fixture(
        workspace.to_owned(),
        AppCredentials::new(
            NonZeroU64::new(1).unwrap(),
            NonZeroU64::new(2).unwrap(),
            crate::test_support::rsa_private_key_pem(),
        )
        .unwrap(),
        GitHubTransport::with_api(api.clone()).unwrap(),
    ))
}

pub(crate) async fn backend(transaction: &mut sqlx::Transaction<'static, sqlx::Postgres>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **transaction)
        .await
        .unwrap()
}

/// The backend that waits for a lock `holder` holds, while `task` runs; `None` if `task` ends or
/// none waits within the test's patience.
pub(crate) async fn waiting_for<T>(
    pool: &sqlx::PgPool,
    holder: i32,
    task: &tokio::task::JoinHandle<T>,
) -> Option<i32> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if task.is_finished() {
                return None;
            }
            let waiting: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid)) LIMIT 1",
            )
            .bind(holder)
            .fetch_optional(pool)
            .await
            .unwrap();
            if waiting.is_some() {
                return waiting;
            }
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    })
    .await
    .ok()
    .flatten()
}
