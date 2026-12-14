use std::{
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    github_inventory as github,
    github_routes::{ActiveKey, Connection},
    github_transport::{AppCredentials, GitHubTransport},
    google_routes,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";
const BOOTSTRAP_KEY: &str = "/run/secrets/github_app_key";

async fn pool() -> sqlx::PgPool {
    crate::test_support::connect_and_migrate_env(DATABASE).await
}

fn private_key() -> Vec<u8> {
    crate::test_support::rsa_private_key_pem().to_vec()
}

/// A recognisable part of a key: its first base64 line, which no output may ever contain.
fn secret_marker(pem: &[u8]) -> String {
    String::from_utf8_lossy(pem)
        .lines()
        .nth(1)
        .unwrap()
        .to_owned()
}

/// A GitHub App installation that reaches `example/app` with read access and has lost
/// access to `example/docs`: GitHub refuses a token for it with 422.
async fn github_source() -> Url {
    async fn token(Json(request): Json<Value>) -> Response {
        if request["repositories"] == json!(["app"]) {
            (
                StatusCode::CREATED,
                Json(json!({
                    "token": "synthetic-installation-token",
                    "permissions": {"metadata": "read", "pull_requests": "read"}
                })),
            )
                .into_response()
        } else {
            StatusCode::UNPROCESSABLE_ENTITY.into_response()
        }
    }
    let server = Router::new()
        .route("/app/installations/2/access_tokens", post(token))
        .route(
            "/installation/repositories",
            get(|| async {
                Json(json!({"total_count": 1, "repositories": [
                    {"id": 987, "full_name": "example/app"}
                ]}))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    api
}

struct Fixture {
    pool: sqlx::PgPool,
    router: Router,
    connection: Arc<Connection>,
    workspace: String,
    operator: String,
    secrets: PathBuf,
    _directory: tempfile::TempDir,
}

async fn fixture() -> Fixture {
    fixture_on(github_source().await, Some(("example", "app"))).await
}

/// How the test GitHub of [`answering_source`] answers a token request: by the repository it
/// names, or with `listing` for the installation listing's, which names none.
#[derive(Default)]
struct Answers {
    listing: Option<StatusCode>,
    repositories: Vec<(&'static str, StatusCode)>,
    token_requests: usize,
}

/// A GitHub API that answers token requests as `answers` says and counts them. A repository
/// it does not name is outside the installation (422); `example/app` is the one it lists.
async fn answering_source(answers: Arc<Mutex<Answers>>) -> Url {
    let token = move |Json(request): Json<Value>| {
        let answers = Arc::clone(&answers);
        async move {
            let status = {
                let mut answers = answers.lock().unwrap();
                answers.token_requests += 1;
                match request["repositories"][0].as_str() {
                    Some(name) => answers
                        .repositories
                        .iter()
                        .find(|(known, _)| *known == name)
                        .map_or(StatusCode::UNPROCESSABLE_ENTITY, |(_, status)| *status),
                    None => answers.listing.unwrap_or(StatusCode::CREATED),
                }
            };
            if status != StatusCode::CREATED {
                return status.into_response();
            }
            (
                StatusCode::CREATED,
                Json(json!({
                    "token": "synthetic-installation-token",
                    "permissions": {"metadata": "read", "pull_requests": "read"}
                })),
            )
                .into_response()
        }
    };
    let server = Router::new()
        .route("/app/installations/2/access_tokens", post(token))
        .route(
            "/installation/repositories",
            get(|| async {
                Json(json!({"total_count": 1, "repositories": [
                    {"id": 987, "full_name": "example/app"}
                ]}))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    api
}

/// The fixture against the GitHub API at `api`; `repository` is the deployment's bootstrap
/// repository, and none leaves the selection empty until repositories are selected.
async fn fixture_on(api: Url, repository: Option<(&str, &str)>) -> Fixture {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secrets = std::fs::canonicalize(directory.path())
        .unwrap()
        .join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    let credentials = AppCredentials::new(
        std::num::NonZeroU64::new(1).unwrap(),
        std::num::NonZeroU64::new(2).unwrap(),
        &private_key(),
    )
    .unwrap();
    let transport = GitHubTransport::with_api(api).unwrap();
    let connection = Arc::new(match repository {
        Some(repository) => Connection::fixture_for(
            workspace.clone(),
            repository,
            credentials,
            transport,
            Some(secrets.clone()),
        ),
        None => Connection::fixture_without_repository(workspace.clone(), credentials, transport),
    });
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: Some(Arc::clone(&connection) as Arc<dyn std::any::Any + Send + Sync>),
    };
    let router = crate::app(state, Path::new("unused")).layer(Extension(
        google_routes::Config::fixture(workspace.clone(), "/run/secrets/google_client_secret"),
    ));
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;
    Fixture {
        pool,
        router,
        connection,
        workspace,
        operator,
        secrets,
        _directory: directory,
    }
}

async fn session(
    pool: &sqlx::PgPool,
    router: &Router,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = send(
        router,
        "",
        Method::POST,
        "/api/session",
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn send(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Response {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json");
    router
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn call(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, String) {
    let response = send(router, cookie, method, path, body).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn json_call(
    router: &Router,
    cookie: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, text) = call(router, cookie, method, path, body).await;
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

fn github(inventory: &Value) -> Value {
    inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "github")
        .cloned()
        .unwrap_or(Value::Null)
}

async fn seed_schedule(pool: &sqlx::PgPool, workspace: &str) {
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, 2, 987, '2026-11-01T00:00:00Z', 24, true, '2026-11-02T00:00:00Z')
         ON CONFLICT (workspace_id) DO NOTHING",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .unwrap();
}

/// What a scheduled run does before it collects: the gate under the claim transaction,
/// then the active key, whose reference the run records as the one it used.
async fn start_run(pool: &sqlx::PgPool, connection: &Connection) -> Option<Option<String>> {
    let mut tx = pool.begin().await.unwrap();
    if github::gate(&mut tx, connection).await.unwrap() != github::Gate::Collect {
        return None;
    }
    tx.commit().await.unwrap();
    let mut database = pool.acquire().await.unwrap();
    let key = github::active_key(&mut database, connection).await.unwrap();
    let used = key.reference.clone();
    connection.use_key(key);
    Some(used)
}

async fn finish(pool: &sqlx::PgPool, workspace: &str, complete: bool, used: Option<&str>) {
    let reason = if complete {
        "no_changes"
    } else {
        "source_authentication_failed"
    };
    let mut tx = pool.begin().await.unwrap();
    github::finish_job(&mut tx, workspace, &[(complete, Some(reason))], used)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn seed_run(pool: &sqlx::PgPool, workspace: &str, id: i64, due: &str, complete: bool) {
    seed_schedule(pool, workspace).await;
    sqlx::query(
        "INSERT INTO github_scheduled_check_runs
             (workspace_id, id, installation_id, repository_id, due_at, window_from,
              rule_version, outcome, complete, reason)
         VALUES ($1, $2, 2, 987, $3::text::timestamptz, $3::text::timestamptz - interval '1 hour',
                 $4, 'insufficient_evidence', $5, CASE WHEN $5 THEN 'no_changes' ELSE 'source_rate_limited' END)",
    )
    .bind(workspace)
    .bind(id)
    .bind(due)
    .bind(crate::github_approval::RULE_VERSION)
    .bind(complete)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn inventory_lists_every_enabled_provider_with_selection_and_last_complete_run() {
    let test = fixture().await;
    seed_run(&test.pool, &test.workspace, 1, "2026-11-01T00:00:00Z", true).await;
    let (status, inventory) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let connectors = inventory["connectors"].as_array().unwrap();
    assert_eq!(connectors.len(), 2);
    let github = github(&inventory);
    assert_eq!(github["resources"], json!(["example/app"]));
    assert_eq!(github["collection"], "connected");
    assert_eq!(github["secretReference"]["source"], "file");
    assert_eq!(github["secretReference"]["reference"], BOOTSTRAP_KEY);
    assert!(github["lastCompleteRunAt"].is_string());
    assert_eq!(github["lastRunCoverage"], "complete");
    let google = connectors
        .iter()
        .find(|item| item["provider"] == "google_workspace")
        .unwrap();
    assert_eq!(google["resources"], json!(["C01abc"]));
    assert_eq!(google["lastCompleteRunAt"], Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn validate_reports_the_repository_a_credential_lost_and_the_one_it_still_reaches() {
    let test = fixture().await;
    let (status, connector) = json_call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/connectors/inventory/github/scope",
        Some(json!({"resources": ["example/app", "example/docs"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        connector["connector"]["resources"],
        json!(["example/app", "example/docs"])
    );

    let (status, validation) = json_call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/inventory/github/validate",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let resources = validation["resources"].as_array().unwrap();
    assert_eq!(resources[0]["resource"], "example/app");
    assert_eq!(resources[0]["reachable"], true);
    assert_eq!(resources[1]["resource"], "example/docs");
    assert_eq!(resources[1]["reachable"], false);
    assert_eq!(resources[1]["problem"], "missing_permission");
    assert!(
        !resources[1]["missingPermissions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(validation["connector"]["health"], "degraded");
    assert_eq!(
        validation["connector"]["healthReason"],
        "missing_permission"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn validating_before_any_repository_is_selected_records_what_github_answered() {
    let answers = Arc::new(Mutex::new(Answers::default()));
    let test = fixture_on(answering_source(Arc::clone(&answers)).await, None).await;
    let validate = || async {
        let (status, validation) = json_call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/connectors/inventory/github/validate",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(validation["resources"], json!([]));
        validation["connector"].clone()
    };

    // The installation answers: verified, on GitHub's word.
    let connector = validate().await;
    assert_eq!(answers.lock().unwrap().token_requests, 1);
    assert_eq!(connector["health"], "healthy");
    assert_eq!(connector["healthReason"], Value::Null);

    // GitHub answers a token request for a removed installation with 404.
    answers.lock().unwrap().listing = Some(StatusCode::NOT_FOUND);
    let connector = validate().await;
    assert_eq!(connector["health"], "failing");
    assert_eq!(connector["healthReason"], "missing_permission");

    // A key that is not the App's: GitHub refuses the credential, which records no category.
    answers.lock().unwrap().listing = Some(StatusCode::UNAUTHORIZED);
    let connector = validate().await;
    assert_eq!(connector["health"], "failing");
    assert_eq!(connector["healthReason"], Value::Null);
    assert_eq!(answers.lock().unwrap().token_requests, 3);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn validation_records_the_category_of_what_github_refused() {
    let answers = Arc::new(Mutex::new(Answers {
        repositories: vec![
            ("app", StatusCode::CREATED),
            ("down", StatusCode::BAD_GATEWAY),
        ],
        ..Answers::default()
    }));
    let test = fixture_on(
        answering_source(Arc::clone(&answers)).await,
        Some(("example", "app")),
    )
    .await;
    let (status, _) = json_call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/connectors/inventory/github/scope",
        Some(json!({"resources": ["example/app", "example/down"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let validate = || async {
        let (status, validation) = json_call(
            &test.router,
            &test.operator,
            Method::POST,
            "/api/connectors/inventory/github/validate",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        validation
    };

    // One repository read, the other unreachable: the source was unreachable, not a permission.
    let validation = validate().await;
    assert_eq!(validation["resources"][1]["problem"], "unreachable");
    assert_eq!(validation["connector"]["health"], "degraded");
    assert_eq!(
        validation["connector"]["healthReason"],
        "source_unavailable"
    );

    // GitHub refuses the App's credential for every repository: no category, as a run records it.
    answers.lock().unwrap().repositories = vec![
        ("app", StatusCode::UNAUTHORIZED),
        ("down", StatusCode::UNAUTHORIZED),
    ];
    let validation = validate().await;
    assert_eq!(validation["resources"][0]["problem"], "credential_invalid");
    assert_eq!(validation["connector"]["health"], "failing");
    assert_eq!(validation["connector"]["healthReason"], Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_connection_that_recovers_drops_the_reason_of_its_earlier_failure() {
    let test = fixture().await;
    let inventory = || async {
        github(
            &json_call(
                &test.router,
                &test.operator,
                Method::GET,
                "/api/connectors/inventory",
                None,
            )
            .await
            .1,
        )
    };
    // Each run's reason, then what the inventory reads after it; a run with no reason completed.
    let runs = [
        (
            Some("source_scope_unavailable"),
            "failing",
            json!("missing_permission"),
        ),
        (Some("source_rate_limited"), "degraded", json!("rate_limit")),
        (None, "healthy", Value::Null),
    ];
    for (id, (reason, health, health_reason)) in (1..).zip(runs) {
        let complete = reason.is_none();
        seed_run(
            &test.pool,
            &test.workspace,
            id,
            &format!("2026-11-0{id}T00:00:00Z"),
            complete,
        )
        .await;
        let mut tx = test.pool.begin().await.unwrap();
        github::finish_job(
            &mut tx,
            &test.workspace,
            &[(complete, reason.or(Some("no_changes")))],
            None,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let connector = inventory().await;
        assert_eq!(connector["health"], health);
        assert_eq!(connector["healthReason"], health_reason);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn partial_collection_is_degraded_and_does_not_advance_the_last_complete_run() {
    let test = fixture().await;
    seed_run(&test.pool, &test.workspace, 1, "2026-11-01T00:00:00Z", true).await;
    let inventory = |test: &Fixture| {
        let router = test.router.clone();
        let cookie = test.operator.clone();
        async move {
            github(
                &json_call(
                    &router,
                    &cookie,
                    Method::GET,
                    "/api/connectors/inventory",
                    None,
                )
                .await
                .1,
            )
        }
    };
    let before = inventory(&test).await;

    seed_run(
        &test.pool,
        &test.workspace,
        2,
        "2026-11-02T00:00:00Z",
        false,
    )
    .await;
    let mut tx = test.pool.begin().await.unwrap();
    github::finish_job(
        &mut tx,
        &test.workspace,
        &[(false, Some("source_rate_limited"))],
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let after = inventory(&test).await;
    assert_eq!(after["health"], "degraded");
    assert_eq!(after["healthReason"], "rate_limit");
    assert_eq!(after["lastRunCoverage"], "incomplete");
    assert_eq!(after["lastCompleteRunAt"], before["lastCompleteRunAt"]);
    assert_ne!(after["lastAttemptAt"], before["lastAttemptAt"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_removed_installation_fails_the_next_run_with_its_reason_and_keeps_earlier_results() {
    let test = fixture().await;
    let inventory = || async {
        github(
            &json_call(
                &test.router,
                &test.operator,
                Method::GET,
                "/api/connectors/inventory",
                None,
            )
            .await
            .1,
        )
    };
    let configured = inventory().await;
    assert_eq!(configured["health"], "unchecked");
    assert_eq!(configured["healthReason"], Value::Null);

    seed_run(&test.pool, &test.workspace, 1, "2026-11-01T00:00:00Z", true).await;
    let mut tx = test.pool.begin().await.unwrap();
    github::finish_job(
        &mut tx,
        &test.workspace,
        &[(true, Some("no_changes"))],
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let verified = inventory().await;
    assert_eq!(verified["health"], "healthy");
    assert_eq!(verified["healthReason"], Value::Null);
    assert_ne!(verified["lastCompleteRunAt"], Value::Null);

    // GitHub answers a token request for an installation that was removed with 404, which a
    // run records as `source_scope_unavailable`.
    let check = format!("github-approval-{}", access::random_token().unwrap());
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Independent approval','Approved before merge','example/app',
                 '2026-11-01','passed','Independent approval')",
    )
    .bind(&test.workspace)
    .bind(&check)
    .execute(&test.pool)
    .await
    .unwrap();
    let mut tx = test.pool.begin().await.unwrap();
    github::finish_job(
        &mut tx,
        &test.workspace,
        &[(false, Some("source_scope_unavailable"))],
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let revoked = inventory().await;
    assert_eq!(revoked["health"], "failing");
    assert_eq!(revoked["healthReason"], "missing_permission");
    assert_eq!(revoked["lastCompleteRunAt"], verified["lastCompleteRunAt"]);
    let (status, _) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        &format!("/api/checks/{check}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // A disconnected connector shows no reason, whatever its last health was.
    let (status, change) = json_call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/inventory/github/disconnect",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(change["connector"]["health"], "disconnected");
    assert_eq!(change["connector"]["healthReason"], Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn disconnect_stops_new_runs_and_keeps_earlier_checks_visible_and_exportable() {
    let test = fixture().await;
    let check = format!("github-approval-{}", access::random_token().unwrap());
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Independent approval','Approved before merge','example/app',
                 '2026-11-01','passed','Independent approval')",
    )
    .bind(&test.workspace)
    .bind(&check)
    .execute(&test.pool)
    .await
    .unwrap();
    assert!(start_run(&test.pool, &test.connection).await.is_some());

    let (status, change) = json_call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/inventory/github/disconnect",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let connector = &change["connector"];
    assert_eq!(connector["collection"], "disconnected");
    assert_eq!(connector["health"], "disconnected");
    assert_eq!(connector["disconnected"]["by"]["id"], "priya");
    assert_eq!(connector["nextRunAt"], Value::Null);

    assert!(start_run(&test.pool, &test.connection).await.is_none());
    let (status, refused) = json_call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/github/capture",
        Some(json!({"workspaceId": test.workspace, "pullRequest": 10})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "connector_disconnected");

    let (status, _) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        &format!("/api/checks/{check}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &test.router,
        &test.operator,
        Method::POST,
        &format!("/api/checks/{check}/export"),
        Some(json!({"workspaceId": test.workspace})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, inventory) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    assert_eq!(github(&inventory)["collection"], "disconnected");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn rotated_reference_serves_the_next_run_and_the_old_one_is_retired_after_it_completes() {
    let test = fixture().await;
    seed_schedule(&test.pool, &test.workspace).await;
    std::fs::write(test.secrets.join("github_app_key_2026"), private_key()).unwrap();
    let before = test.connection.credentials().unwrap();

    let (status, refused) = json_call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/connectors/inventory/github/secret-reference",
        Some(json!({"reference": "../github_app_key_2026"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "secret_reference_refused");

    let (status, rotated) = json_call(
        &test.router,
        &test.operator,
        Method::PUT,
        "/api/connectors/inventory/github/secret-reference",
        Some(json!({"reference": "github_app_key_2026"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let connector = &rotated["connector"];
    assert_eq!(
        connector["secretReference"]["reference"],
        "github_app_key_2026"
    );
    assert_eq!(connector["previousSecretReference"], BOOTSTRAP_KEY);
    assert_eq!(connector["nextRunAt"], "2026-11-02T00:00:00Z");
    assert!(!Arc::ptr_eq(
        &before,
        &test.connection.credentials().unwrap()
    ));

    // The next run reads the new reference again; the schedule is untouched.
    let used = start_run(&test.pool, &test.connection).await.unwrap();
    assert_eq!(used.as_deref(), Some("github_app_key_2026"));
    finish(&test.pool, &test.workspace, true, used.as_deref()).await;

    let (_, inventory) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    let github = github(&inventory);
    assert_eq!(github["previousSecretReference"], Value::Null);
    assert_eq!(
        github["secretReference"]["reference"],
        "github_app_key_2026"
    );
    assert_eq!(github["nextRunAt"], "2026-11-02T00:00:00Z");
    let stored = sqlx::query_scalar::<_, Option<String>>(
        "SELECT previous_secret_reference FROM connector_inventory
         WHERE workspace_id = $1 AND provider = 'github'",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(stored, None);
}

/// The issue's success flow in one pass: two repositories, validate, rotate, a complete
/// run, then disconnect with the history still readable and exportable.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn validate_rotate_run_and_disconnect_keep_one_connector_history() {
    let test = fixture().await;
    seed_schedule(&test.pool, &test.workspace).await;
    std::fs::write(test.secrets.join("github_app_key_2026"), private_key()).unwrap();
    let check = format!("github-approval-{}", access::random_token().unwrap());
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Independent approval','Approved before merge','example/app',
                 '2026-11-01','passed','Independent approval')",
    )
    .bind(&test.workspace)
    .bind(&check)
    .execute(&test.pool)
    .await
    .unwrap();
    let request = |method: Method, path: &'static str, body: Option<Value>| {
        let router = test.router.clone();
        let cookie = test.operator.clone();
        async move { json_call(&router, &cookie, method, path, body).await }
    };

    let scope = "/api/connectors/inventory/github/scope";
    let validate = "/api/connectors/inventory/github/validate";
    let (status, _) = request(
        Method::PUT,
        scope,
        Some(json!({"resources": ["example/app", "example/docs"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, validation) = request(Method::POST, validate, None).await;
    let reachable: Vec<_> = validation["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| (item["resource"].clone(), item["reachable"].clone()))
        .collect();
    assert_eq!(
        reachable,
        [
            (json!("example/app"), json!(true)),
            (json!("example/docs"), json!(false))
        ]
    );

    let (status, _) = request(
        Method::PUT,
        scope,
        Some(json!({"resources": ["example/app"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, validation) = request(Method::POST, validate, None).await;
    assert_eq!(validation["connector"]["health"], "healthy");

    let (status, rotated) = request(
        Method::PUT,
        "/api/connectors/inventory/github/secret-reference",
        Some(json!({"reference": "github_app_key_2026"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let used = start_run(&test.pool, &test.connection).await.unwrap();
    seed_run(&test.pool, &test.workspace, 1, "2026-11-02T00:00:00Z", true).await;
    finish(&test.pool, &test.workspace, true, used.as_deref()).await;
    let (_, inventory) = request(Method::GET, "/api/connectors/inventory", None).await;
    let completed = github(&inventory);
    assert_eq!(completed["health"], "healthy");
    assert_eq!(completed["lastRunCoverage"], "complete");
    assert_eq!(completed["previousSecretReference"], Value::Null);

    let (status, _) = request(
        Method::POST,
        "/api/connectors/inventory/github/disconnect",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(start_run(&test.pool, &test.connection).await.is_none());
    let (_, inventory) = request(Method::GET, "/api/connectors/inventory", None).await;
    let disconnected = github(&inventory);
    assert_eq!(disconnected["collection"], "disconnected");
    assert_eq!(disconnected["resources"], json!(["example/app"]));
    assert_eq!(
        disconnected["lastCompleteRunAt"],
        completed["lastCompleteRunAt"]
    );
    let (status, _) = call(
        &test.router,
        &test.operator,
        Method::POST,
        &format!("/api/checks/{check}/export"),
        Some(json!({"workspaceId": test.workspace})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn only_operators_of_the_workspace_reach_inventory_routes() {
    let test = fixture().await;
    let routes = [
        (Method::GET, "/api/connectors/inventory", None),
        (
            Method::POST,
            "/api/connectors/inventory/github/validate",
            None,
        ),
        (
            Method::PUT,
            "/api/connectors/inventory/github/scope",
            Some(json!({"resources": ["example/app"]})),
        ),
        (
            Method::PUT,
            "/api/connectors/inventory/github/secret-reference",
            Some(json!({"reference": "github_app_key"})),
        ),
        (
            Method::POST,
            "/api/connectors/inventory/github/disconnect",
            None,
        ),
        (
            Method::POST,
            "/api/connectors/inventory/github/reconnect",
            None,
        ),
    ];
    for (member, role) in [
        ("reviewer", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = session(&test.pool, &test.router, &test.workspace, member, role).await;
        for (method, path, body) in routes.clone() {
            let (status, _) = call(&test.router, &cookie, method, path, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{member} {path}");
        }
    }

    let foreign_workspace = access::random_token().unwrap();
    let foreign = session(
        &test.pool,
        &test.router,
        &foreign_workspace,
        "operator",
        Role::Operator,
    )
    .await;
    let (status, inventory) = json_call(
        &test.router,
        &foreign,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(inventory["connectors"], json!([]));
    for (method, path, body) in routes.into_iter().skip(1) {
        let (status, _) = call(&test.router, &foreign, method, path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let state = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM connector_inventory WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(state, 0);
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn no_response_log_line_or_activity_event_contains_a_secret_value() {
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    // Global, so events from every runtime thread and every callsite reach the capture.
    tracing::subscriber::set_global_default(subscriber)
        .expect("only this test installs a log subscriber");

    let test = fixture().await;
    let key = private_key();
    let marker = secret_marker(&key);
    std::fs::write(test.secrets.join("github_app_key_2026"), &key).unwrap();

    let mut outputs = Vec::new();
    for (method, path, body) in [
        (Method::GET, "/api/connectors/inventory", None),
        (
            Method::PUT,
            "/api/connectors/inventory/github/scope",
            Some(json!({"resources": ["example/app", "example/docs"]})),
        ),
        (
            Method::PUT,
            "/api/connectors/inventory/github/scope",
            Some(json!({"resources": ["example/app"]})),
        ),
        (
            Method::PUT,
            "/api/connectors/inventory/github/secret-reference",
            Some(json!({"reference": "github_app_key_2026"})),
        ),
        (
            Method::POST,
            "/api/connectors/inventory/github/validate",
            None,
        ),
        (Method::GET, "/api/connectors/inventory", None),
        (
            Method::POST,
            "/api/connectors/inventory/github/disconnect",
            None,
        ),
        (
            Method::POST,
            "/api/connectors/inventory/github/reconnect",
            None,
        ),
        (Method::GET, "/api/workspace/activity", None),
    ] {
        let (status, text) = call(&test.router, &test.operator, method, path, body).await;
        assert!(status.is_success(), "{path}: {status} {text}");
        outputs.push(text);
    }
    assert!(outputs[3].contains("github_app_key_2026"));
    let events = sqlx::query_scalar::<_, String>(
        "SELECT row_to_json(event)::text FROM access_events event WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    let kinds = sqlx::query_scalar::<_, String>(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND kind LIKE 'connector_%'",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert_eq!(kinds.len(), 5);
    let stored = sqlx::query_scalar::<_, String>(
        "SELECT row_to_json(inventory)::text FROM connector_inventory inventory WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    for (source, text) in outputs
        .iter()
        .map(|text| ("response", text))
        .chain(events.iter().map(|text| ("activity", text)))
        .chain(stored.iter().map(|text| ("inventory row", text)))
        .chain(std::iter::once(("log", &logged)))
    {
        assert!(
            !text.contains(&marker),
            "{source} contains the secret value"
        );
        assert!(
            !text.contains("PRIVATE KEY"),
            "{source} contains key material"
        );
    }
}

fn public_key(private: &[u8]) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(["pkey", "-pubout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(private).unwrap();
    child.wait_with_output().unwrap().stdout
}

/// A GitHub App installation that accepts only tokens signed by `accepted` and records, per
/// token request, whether that key signed it.
async fn keyed_source(accepted: &[u8], signed: Arc<Mutex<Vec<bool>>>) -> Url {
    let public = public_key(accepted);
    let token = move |headers: axum::http::HeaderMap| {
        let public = public.clone();
        let signed = Arc::clone(&signed);
        async move {
            let jwt = headers[header::AUTHORIZATION]
                .to_str()
                .unwrap()
                .trim_start_matches("Bearer ")
                .to_owned();
            let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
            validation.validate_exp = false;
            validation.required_spec_claims.clear();
            let accepted = jsonwebtoken::decode::<Value>(
                &jwt,
                &jsonwebtoken::DecodingKey::from_rsa_pem(&public).unwrap(),
                &validation,
            )
            .is_ok();
            signed.lock().unwrap().push(accepted);
            if accepted {
                (
                    StatusCode::CREATED,
                    Json(json!({"token": "synthetic-installation-token",
                        "permissions": {"metadata": "read", "pull_requests": "read"}})),
                )
                    .into_response()
            } else {
                StatusCode::UNAUTHORIZED.into_response()
            }
        }
    };
    let server = Router::new()
        .route("/app/installations/2/access_tokens", post(token))
        .route(
            "/installation/repositories",
            get(|| async {
                Json(json!({"total_count": 1, "repositories": [
                    {"id": 987, "full_name": "example/app"}
                ]}))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    api
}

/// A process start: the connection built from the bootstrap (`None` when its key file is
/// gone), the active key loaded from the inventory, and a router over them.
async fn start(
    pool: &sqlx::PgPool,
    workspace: &str,
    api: &Url,
    bootstrap: Option<&[u8]>,
    secrets: Option<&Path>,
) -> (Arc<Connection>, Router) {
    let transport = GitHubTransport::with_api(api.clone()).unwrap();
    let directory = secrets.map(Path::to_path_buf);
    let connection = Arc::new(match bootstrap {
        Some(key) => Connection::fixture_for(
            workspace.to_owned(),
            ("example", "app"),
            AppCredentials::new(
                std::num::NonZeroU64::new(1).unwrap(),
                std::num::NonZeroU64::new(2).unwrap(),
                key,
            )
            .unwrap(),
            transport,
            directory,
        ),
        None => {
            Connection::fixture_without_bootstrap_key(workspace.to_owned(), transport, directory)
        }
    });
    github::load_at_startup(pool, &connection).await.unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: Some(Arc::clone(&connection) as Arc<dyn std::any::Any + Send + Sync>),
    };
    (connection, crate::app(state, Path::new("unused")))
}

async fn inventory(router: &Router, cookie: &str) -> Value {
    github(
        &json_call(
            router,
            cookie,
            Method::GET,
            "/api/connectors/inventory",
            None,
        )
        .await
        .1,
    )
}

async fn rotate(router: &Router, cookie: &str, reference: &str) -> (StatusCode, Value) {
    json_call(
        router,
        cookie,
        Method::PUT,
        "/api/connectors/inventory/github/secret-reference",
        Some(json!({ "reference": reference })),
    )
    .await
}

async fn capture(router: &Router, cookie: &str, workspace: &str) -> (StatusCode, Value) {
    json_call(
        router,
        cookie,
        Method::POST,
        "/api/connectors/github/capture",
        Some(json!({"workspaceId": workspace, "pullRequest": 10})),
    )
    .await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_rotated_key_survives_restarts_and_an_unreadable_one_never_stops_the_server() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secrets = std::fs::canonicalize(directory.path()).unwrap();
    let (old, new) = (
        private_key(),
        crate::test_support::secondary_rsa_private_key_pem().to_vec(),
    );
    let signed = Arc::new(Mutex::new(Vec::new()));
    let api = keyed_source(&new, Arc::clone(&signed)).await;

    // Rotate, then a complete run with the new key retires the bootstrap reference.
    let (connection, router) = start(&pool, &workspace, &api, Some(&old), Some(&secrets)).await;
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;
    seed_schedule(&pool, &workspace).await;
    std::fs::write(secrets.join("github_app_key_2026"), &new).unwrap();
    assert_eq!(
        rotate(&router, &operator, "github_app_key_2026").await.0,
        StatusCode::OK
    );
    let used = start_run(&pool, &connection).await.unwrap();
    finish(&pool, &workspace, true, used.as_deref()).await;
    assert_eq!(
        inventory(&router, &operator).await["previousSecretReference"],
        Value::Null
    );

    // Restart with the old bootstrap key still configured: manual capture signs with the
    // rotated key, so GitHub accepts the token request.
    let (_, router) = start(&pool, &workspace, &api, Some(&old), Some(&secrets)).await;
    signed.lock().unwrap().clear();
    capture(&router, &operator, &workspace).await;
    assert_eq!(*signed.lock().unwrap(), [true]);

    // Restart after the retired key file was deleted: the server starts and signs with the
    // rotated key.
    let (connection, router) = start(&pool, &workspace, &api, None, Some(&secrets)).await;
    signed.lock().unwrap().clear();
    capture(&router, &operator, &workspace).await;
    assert_eq!(*signed.lock().unwrap(), [true]);
    assert_eq!(
        start_run(&pool, &connection).await.unwrap().as_deref(),
        Some("github_app_key_2026")
    );
    let github = inventory(&router, &operator).await;
    assert_eq!(github["secretProblem"], Value::Null);

    // The active key file is gone too: the server still starts, GitHub is failing with the
    // reason, and no source call is signed.
    std::fs::remove_file(secrets.join("github_app_key_2026")).unwrap();
    let (_, router) = start(&pool, &workspace, &api, None, Some(&secrets)).await;
    let github = inventory(&router, &operator).await;
    assert_eq!(github["health"], "failing");
    assert_eq!(github["secretProblem"], "unreadable");
    signed.lock().unwrap().clear();
    let (status, refused) = capture(&router, &operator, &workspace).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(refused["error"], "source_authentication_failed");
    assert!(signed.lock().unwrap().is_empty());

    // Health is recorded once while the key stays unreadable, not on every start.
    let failing = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM connector_health_events
             WHERE workspace_id = $1 AND provider = 'github' AND state = 'revoked'",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let recorded = failing().await;
    let _restarted = start(&pool, &workspace, &api, None, Some(&secrets)).await;
    assert_eq!(failing().await, recorded);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn a_restored_key_file_reaches_validation_and_manual_collection_without_a_restart() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secrets = std::fs::canonicalize(directory.path()).unwrap();
    let (old, new) = (
        private_key(),
        crate::test_support::secondary_rsa_private_key_pem().to_vec(),
    );
    let signed = Arc::new(Mutex::new(Vec::new()));
    let api = keyed_source(&new, Arc::clone(&signed)).await;

    let (_, router) = start(&pool, &workspace, &api, Some(&old), Some(&secrets)).await;
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;
    std::fs::write(secrets.join("k2"), &new).unwrap();
    assert_eq!(rotate(&router, &operator, "k2").await.0, StatusCode::OK);

    // A restart that cannot read the rotated key, then the file comes back. The server is
    // not restarted again: the next use of the key has to find it.
    let restart_then_restore = || async {
        std::fs::rename(secrets.join("k2"), secrets.join("k2.away")).unwrap();
        let (_, router) = start(&pool, &workspace, &api, Some(&old), Some(&secrets)).await;
        let github = inventory(&router, &operator).await;
        assert_eq!(github["health"], "failing");
        assert_eq!(github["secretProblem"], "unreadable");
        std::fs::rename(secrets.join("k2.away"), secrets.join("k2")).unwrap();
        signed.lock().unwrap().clear();
        router
    };

    // Manual capture signs with the restored key.
    let router = restart_then_restore().await;
    let (_, body) = capture(&router, &operator, &workspace).await;
    assert_ne!(body["error"], "source_authentication_failed");
    assert_eq!(*signed.lock().unwrap(), [true]);
    assert_eq!(
        inventory(&router, &operator).await["secretProblem"],
        Value::Null
    );

    // So does the Verify button of the GitHub connection screen.
    let router = restart_then_restore().await;
    let (status, _) = json_call(
        &router,
        &operator,
        Method::POST,
        "/api/connectors/github/verify",
        Some(json!({"workspaceId": workspace, "memberId": "priya"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(*signed.lock().unwrap(), [true]);

    // Validate reaches the repository and the row, the recorded health and capture agree.
    let router = restart_then_restore().await;
    let (status, validation) = json_call(
        &router,
        &operator,
        Method::POST,
        "/api/connectors/inventory/github/validate",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(validation["connector"]["secretProblem"], Value::Null);
    let github = inventory(&router, &operator).await;
    assert_eq!(github["health"], "healthy");
    assert_eq!(github["secretProblem"], Value::Null);
    signed.lock().unwrap().clear();
    let (_, body) = capture(&router, &operator, &workspace).await;
    assert_ne!(body["error"], "source_authentication_failed");
    assert_eq!(*signed.lock().unwrap(), [true]);
}

#[test]
fn a_readable_key_is_never_replaced_by_a_reload() {
    let transport = GitHubTransport::with_api(Url::parse("http://127.0.0.1:9/").unwrap()).unwrap();
    let readable = AppCredentials::new(
        std::num::NonZeroU64::new(1).unwrap(),
        std::num::NonZeroU64::new(2).unwrap(),
        &private_key(),
    )
    .unwrap();
    let connection = Connection::fixture("northwind".to_owned(), readable, transport);
    connection.restore_key(ActiveKey {
        credentials: Err(SecretProblem::Unreadable),
        reference: Some("k2".to_owned()),
    });
    let kept = connection.active();
    assert!(kept.credentials.is_ok());
    assert_eq!(kept.reference, None);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_previous_reference_is_retired_only_by_a_complete_run_with_the_newest_one() {
    let test = fixture().await;
    seed_schedule(&test.pool, &test.workspace).await;
    for name in ["b", "c"] {
        std::fs::write(test.secrets.join(name), private_key()).unwrap();
    }
    let previous = |test: &Fixture| {
        let router = test.router.clone();
        let cookie = test.operator.clone();
        async move { inventory(&router, &cookie).await["previousSecretReference"].clone() }
    };

    // A run that started before the rotation used the bootstrap and retires nothing.
    let in_flight = start_run(&test.pool, &test.connection).await.unwrap();
    assert_eq!(in_flight, None);
    assert_eq!(
        rotate(&test.router, &test.operator, "b").await.0,
        StatusCode::OK
    );
    finish(&test.pool, &test.workspace, true, in_flight.as_deref()).await;
    assert_eq!(previous(&test).await, BOOTSTRAP_KEY);

    // A failed run with the new reference retires nothing either.
    let used = start_run(&test.pool, &test.connection).await.unwrap();
    assert_eq!(used.as_deref(), Some("b"));
    finish(&test.pool, &test.workspace, false, used.as_deref()).await;
    assert_eq!(previous(&test).await, BOOTSTRAP_KEY);

    // A second rotation before any complete run keeps the last proven reference.
    assert_eq!(
        rotate(&test.router, &test.operator, "c").await.0,
        StatusCode::OK
    );
    assert_eq!(previous(&test).await, BOOTSTRAP_KEY);
    finish(&test.pool, &test.workspace, true, Some("b")).await;
    assert_eq!(previous(&test).await, BOOTSTRAP_KEY);

    // The newest reference completes a run: only now is the previous one retired.
    let used = start_run(&test.pool, &test.connection).await.unwrap();
    assert_eq!(used.as_deref(), Some("c"));
    finish(&test.pool, &test.workspace, true, used.as_deref()).await;
    assert_eq!(previous(&test).await, Value::Null);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_selection_gates_scheduled_and_manual_collection_of_the_configured_repository() {
    let test = fixture().await;
    seed_schedule(&test.pool, &test.workspace).await;
    let scope = |resources: Value| {
        let router = test.router.clone();
        let cookie = test.operator.clone();
        async move {
            json_call(
                &router,
                &cookie,
                Method::PUT,
                "/api/connectors/inventory/github/scope",
                Some(json!({ "resources": resources })),
            )
            .await
            .0
        }
    };

    // GitHub names compare case-insensitively: the configured repository is still selected.
    assert_eq!(scope(json!(["Example/App"])).await, StatusCode::OK);
    assert!(start_run(&test.pool, &test.connection).await.is_some());
    let github = inventory(&test.router, &test.operator).await;
    assert_eq!(github["nextRunAt"], "2026-11-02T00:00:00Z");
    assert_eq!(
        github["collectedResource"],
        json!({"resource": "example/app", "selected": true})
    );

    // Deselected: no scheduled run, no next run, and manual collection is refused before
    // GitHub is asked.
    assert_eq!(scope(json!(["example/docs"])).await, StatusCode::OK);
    assert!(start_run(&test.pool, &test.connection).await.is_none());
    let github = inventory(&test.router, &test.operator).await;
    assert_eq!(github["nextRunAt"], Value::Null);
    assert_eq!(
        github["collectedResource"],
        json!({"resource": "example/app", "selected": false})
    );
    let (status, refused) = capture(&test.router, &test.operator, &test.workspace).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "connector_repository_not_selected");
    let (status, refused) = json_call(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/connectors/github/window",
        Some(json!({
            "workspaceId": test.workspace,
            "from": "2026-11-01T00:00:00Z",
            "until": "2026-11-02T00:00:00Z"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "connector_repository_not_selected");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn rotation_is_offered_only_with_a_secret_directory() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let api = github_source().await;
    let (_, router) = start(&pool, &workspace, &api, Some(&private_key()), None).await;
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;
    let github = inventory(&router, &operator).await;
    assert_eq!(github["actions"]["rotateSecret"], false);
    assert_eq!(github["actions"]["validate"], true);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn platform_connectors_report_file_secret_references_stored_targets_and_google_style_disconnect()
 {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let heroku_file = dir.path().join("heroku-token");
    let render_file = dir.path().join("render-token");
    let do_file = dir.path().join("do-token");
    let atlas_file = dir.path().join("atlas-secret");
    std::fs::write(&heroku_file, "heroku-inv-token\n").unwrap();
    std::fs::write(&render_file, "rnd_inv_token\n").unwrap();
    std::fs::write(&do_file, "dop_v1_inv_token\n").unwrap();
    std::fs::write(&atlas_file, "atlas-inv-secret\n").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let mock = Router::new().fallback(|req: axum::extract::Request| async move {
        match req.uri().path() {
            "/account" => Json(json!({
                "id": "acc-inv-heroku",
                "email": "ops@example.test",
                "name": "Inv Heroku"
            }))
            .into_response(),
            "/v1/owners" => Json(json!([{
                "cursor": "c1",
                "owner": { "id": "tea-inv-render", "name": "Inv Render", "type": "team" }
            }]))
            .into_response(),
            "/v2/account" => Json(json!({
                "account": {
                    "uuid": "acc-inv-do",
                    "email": "ops@example.test",
                    "status": "active",
                    "team": { "uuid": "team-inv-do", "name": "Inv DO" }
                }
            }))
            .into_response(),
            "/api/oauth/token" => Json(json!({
                "access_token": "bearer-inv-atlas",
                "token_type": "Bearer",
                "expires_in": 3600
            }))
            .into_response(),
            "/api/atlas/v2/orgs/507f1f77bcf86cd799439011" => Json(json!({
                "id": "507f1f77bcf86cd799439011",
                "name": "Inv Atlas"
            }))
            .into_response(),
            _ => Json(json!([])).into_response(),
        }
    });
    let server = tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let router = crate::app(state, Path::new("unused"))
        .layer(Extension(crate::heroku_connector::Config::fixture(
            &workspace,
            origin.clone(),
            heroku_file.clone(),
        )))
        .layer(Extension(crate::render_connector::Config::fixture(
            &workspace,
            origin.clone(),
            render_file.clone(),
            None,
            None,
        )))
        .layer(Extension(crate::digitalocean_connector::Config::fixture(
            &workspace,
            origin.clone(),
            do_file.clone(),
        )))
        .layer(Extension(crate::mongodb_atlas_connector::Config::fixture(
            &workspace,
            origin,
            Some("507f1f77bcf86cd799439011"),
            Some("sa-inv-client"),
            atlas_file.clone(),
        )));
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;

    let find_item = |body: &Value, provider: &str| {
        body["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["provider"] == provider)
            .cloned()
            .unwrap_or_else(|| panic!("missing {provider} in {body}"))
    };

    let cases = [
        (
            "heroku",
            "/api/connectors/heroku",
            "heroku_connections",
            "heroku_check_schedules",
            heroku_file.display().to_string(),
            "acc-inv-heroku",
            "heroku_disconnected",
        ),
        (
            "render",
            "/api/connectors/render",
            "render_connections",
            "render_check_schedules",
            render_file.display().to_string(),
            "tea-inv-render",
            "render_disconnected",
        ),
        (
            "digitalocean",
            "/api/connectors/digitalocean",
            "digitalocean_connections",
            "digitalocean_check_schedules",
            do_file.display().to_string(),
            "team-inv-do",
            "digitalocean_disconnected",
        ),
        (
            "mongodb_atlas",
            "/api/connectors/mongodb-atlas",
            "mongodb_atlas_connections",
            "mongodb_atlas_check_schedules",
            atlas_file.display().to_string(),
            "507f1f77bcf86cd799439011",
            "mongodb_atlas_disconnected",
        ),
    ];

    // Before /connect (319-19): collection must NOT be "connected", resources must be [],
    // and secretReference must report source = "file" with the configured path.
    let (status, before) = json_call(
        &router,
        &operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for (provider, _, _, _, path, _, _) in &cases {
        let item = find_item(&before, provider);
        assert_eq!(item["collection"], "not_configured", "{provider}: {item}");
        assert_eq!(item["resources"], json!([]), "{provider}: {item}");
        assert_eq!(
            item["secretReference"],
            json!({ "source": "file", "reference": path }),
            "{provider}: {item}"
        );
    }

    // Connect + schedule, verify inventory shows real stored target_id and connected state,
    // then test BOTH inventory disconnect and connector disconnect (319-18, 319-54).
    for (provider, base_path, conn_table, sched_table, path, expected_target, disconnect_event) in
        cases
    {
        let (status, _) = json_call(
            &router,
            &operator,
            Method::POST,
            &format!("{base_path}/connect"),
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "connect {provider}");

        let (status, _) = json_call(
            &router,
            &operator,
            Method::POST,
            &format!("{base_path}/schedule"),
            Some(json!({ "intervalHours": 24, "enabled": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "schedule {provider}");

        let (_, after_connect) = json_call(
            &router,
            &operator,
            Method::GET,
            "/api/connectors/inventory",
            None,
        )
        .await;
        let item = find_item(&after_connect, provider);
        assert_eq!(item["collection"], "connected", "{provider}: {item}");
        assert_eq!(
            item["resources"],
            json!([expected_target]),
            "{provider}: {item}"
        );
        assert_eq!(
            item["secretReference"],
            json!({ "source": "file", "reference": path }),
            "{provider}: {item}"
        );

        // 1) Inventory disconnect deletes sealed credential, disables schedule, records health.
        let (status, disc) = json_call(
            &router,
            &operator,
            Method::POST,
            &format!("/api/connectors/inventory/{provider}/disconnect"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "inventory disconnect {provider}");
        assert_eq!(disc["connector"]["collection"], "disconnected");
        assert_eq!(disc["connector"]["health"], "disconnected");
        assert_eq!(disc["connector"]["nextRunAt"], Value::Null);

        let conn_count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {conn_table} WHERE workspace_id = $1"
        )))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            conn_count, 0,
            "{provider}: inventory disconnect must delete sealed credential row"
        );
        let sched_enabled: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT enabled FROM {sched_table} WHERE workspace_id = $1"
        )))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            !sched_enabled,
            "{provider}: inventory disconnect must disable schedule"
        );
        let latest_health: String = sqlx::query_scalar(
            "SELECT state FROM connector_health_events
             WHERE workspace_id = $1 AND provider = $2
             ORDER BY id DESC LIMIT 1",
        )
        .bind(&workspace)
        .bind(provider)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            latest_health, "not_configured",
            "{provider}: inventory disconnect must record not_configured health"
        );
        let inv_disc_events: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2",
        )
        .bind(&workspace)
        .bind(disconnect_event)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            inv_disc_events, 1,
            "{provider}: inventory disconnect must record {disconnect_event} in access_events"
        );

        let (_, after_inv_disc) = json_call(
            &router,
            &operator,
            Method::GET,
            "/api/connectors/inventory",
            None,
        )
        .await;
        let item = find_item(&after_inv_disc, provider);
        assert_eq!(item["collection"], "disconnected", "{provider}: {item}");
        assert_eq!(item["health"], "disconnected", "{provider}: {item}");
        assert_eq!(
            item["resources"],
            json!([expected_target]),
            "{provider}: {item}"
        );

        // 2) Reconnect via /connect + /schedule, then disconnect via connector's own /disconnect.
        let (status, _) = json_call(
            &router,
            &operator,
            Method::POST,
            &format!("{base_path}/connect"),
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "reconnect {provider}");
        let (status, _) = json_call(
            &router,
            &operator,
            Method::POST,
            &format!("{base_path}/schedule"),
            Some(json!({ "intervalHours": 24, "enabled": true })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "reschedule {provider}");
        let (status, _) = json_call(
            &router,
            &operator,
            Method::POST,
            &format!("{base_path}/disconnect"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "own disconnect {provider}");

        let conn_count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {conn_table} WHERE workspace_id = $1"
        )))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(conn_count, 0);
        let sched_enabled: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT enabled FROM {sched_table} WHERE workspace_id = $1"
        )))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!sched_enabled);
        let (_, after_own_disc) = json_call(
            &router,
            &operator,
            Method::GET,
            "/api/connectors/inventory",
            None,
        )
        .await;
        assert_eq!(
            find_item(&after_own_disc, provider)["collection"],
            "disconnected"
        );
        let own_disc_events: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2",
        )
        .bind(&workspace)
        .bind(disconnect_event)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            own_disc_events, 2,
            "{provider}: own disconnect must record exactly one additional {disconnect_event} in access_events"
        );
    }

    server.abort();
}

struct CodeHostFixture {
    pool: sqlx::PgPool,
    router: Router,
    workspace: String,
    operator: String,
    _dir: tempfile::TempDir,
}

async fn code_host_fixture() -> CodeHostFixture {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let secret_path = dir.path().join("code-host-secret");
    std::fs::write(&secret_path, "synthetic-code-host-token\n").unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let router = crate::app(state, Path::new("unused"))
        .layer(Extension(crate::azure_devops::Config::fixture_file(
            workspace.clone(),
            crate::azure_devops::auth::AuthKind::Pat,
            secret_path.clone(),
        )))
        .layer(Extension(crate::bitbucket::Config::fixture(
            &workspace,
            secret_path.clone(),
        )))
        .layer(Extension(crate::gitlab::Config::fixture(
            workspace.clone(),
            secret_path,
        )));
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;
    CodeHostFixture {
        pool,
        router,
        workspace,
        operator,
        _dir: dir,
    }
}

fn provider_row(inventory: &Value, provider: &str) -> Option<Value> {
    inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == provider)
        .cloned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn code_host_connectors_appear_only_after_connect_and_refuse_inventory_reconnect() {
    let test = code_host_fixture().await;

    // 325-53 (pre-connect bootstrap): deployment config alone must NOT emit inventory entries
    // before any `*_connections` row exists.
    let (status, inv_before) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inv_before}");
    for provider in ["azure_devops", "bitbucket", "gitlab"] {
        assert!(
            provider_row(&inv_before, provider).is_none(),
            "{provider} must not appear in inventory before initial /connect"
        );
        let (reconnect_status, _) = json_call(
            &test.router,
            &test.operator,
            Method::POST,
            &format!("/api/connectors/inventory/{provider}/reconnect"),
            None,
        )
        .await;
        assert_eq!(
            reconnect_status,
            StatusCode::NOT_FOUND,
            "{provider} pre-connect inventory reconnect must return 404"
        );
    }

    // Seed active connections for all three code-host providers.
    let sealed_placeholder: &[u8] = &[1u8];
    sqlx::query(
        "INSERT INTO azure_devops_connections
             (workspace_id, organization, auth_kind, sealed_secret, connected_by_member_id)
         VALUES ($1, 'northwind', 'pat', $2, 'priya')",
    )
    .bind(&test.workspace)
    .bind(sealed_placeholder)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO bitbucket_connections
             (workspace_id, bb_workspace, sealed_token, connected_by_member_id)
         VALUES ($1, 'nw-bb', $2, 'priya')",
    )
    .bind(&test.workspace)
    .bind(sealed_placeholder)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_connections
             (workspace_id, base_url, sealed_token, connected_by_member_id)
         VALUES ($1, 'https://gitlab.northwind.example', $2, 'priya')",
    )
    .bind(&test.workspace)
    .bind(sealed_placeholder)
    .execute(&test.pool)
    .await
    .unwrap();

    let (status, inv_connected) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inv_connected}");
    for (provider, resource) in [
        ("azure_devops", "northwind"),
        ("bitbucket", "nw-bb"),
        ("gitlab", "https://gitlab.northwind.example"),
    ] {
        let row = provider_row(&inv_connected, provider)
            .unwrap_or_else(|| panic!("{provider} should appear after connect"));
        assert_eq!(row["collection"], "connected", "{provider}");
        assert_eq!(row["resources"], json!([resource]), "{provider}");
    }

    // Disconnect each via inventory, verify disconnected rows stay visible, and verify inventory
    // /reconnect is refused with 409 unsupported_for_provider without clearing disconnected_at.
    for provider in ["azure_devops", "bitbucket", "gitlab"] {
        let (disc_status, disc_body) = json_call(
            &test.router,
            &test.operator,
            Method::POST,
            &format!("/api/connectors/inventory/{provider}/disconnect"),
            None,
        )
        .await;
        assert_eq!(disc_status, StatusCode::OK, "{provider}: {disc_body}");
        assert_eq!(disc_body["connector"]["collection"], "disconnected");

        let (reconn_status, reconn_body) = json_call(
            &test.router,
            &test.operator,
            Method::POST,
            &format!("/api/connectors/inventory/{provider}/reconnect"),
            None,
        )
        .await;
        assert_eq!(
            reconn_status,
            StatusCode::CONFLICT,
            "{provider} inventory reconnect must return 409: {reconn_body}"
        );
        assert_eq!(
            reconn_body["error"], "unsupported_for_provider",
            "{provider}: {reconn_body}"
        );

        let db_disconnected_at: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT connector_disconnected_at($1, $2)")
                .bind(&test.workspace)
                .bind(provider)
                .fetch_one(&test.pool)
                .await
                .unwrap();
        assert!(
            db_disconnected_at.is_some(),
            "{provider} connector_disconnected_at must stay non-NULL after refused reconnect"
        );
    }

    let (status, inv_after) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for provider in ["azure_devops", "bitbucket", "gitlab"] {
        let row = provider_row(&inv_after, provider)
            .unwrap_or_else(|| panic!("{provider} disconnected row must stay visible"));
        assert_eq!(row["collection"], "disconnected", "{provider}");
        assert_eq!(row["health"], "disconnected", "{provider}");
    }

    let reconnected_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'connector_reconnected'",
    )
    .bind(&test.workspace)
    .fetch_one(&test.pool)
    .await
    .unwrap();
    assert_eq!(reconnected_events, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn code_host_inventory_run_times_scope_to_active_target_after_switch() {
    let test = code_host_fixture().await;

    let sealed_placeholder: &[u8] = &[1u8];
    sqlx::query(
        "INSERT INTO azure_devops_connections
             (workspace_id, organization, auth_kind, sealed_secret, connected_by_member_id)
         VALUES ($1, 'northwind', 'pat', $2, 'priya')",
    )
    .bind(&test.workspace)
    .bind(sealed_placeholder)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO bitbucket_connections
             (workspace_id, bb_workspace, sealed_token, connected_by_member_id)
         VALUES ($1, 'nw-old', $2, 'priya')",
    )
    .bind(&test.workspace)
    .bind(sealed_placeholder)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_connections
             (workspace_id, base_url, sealed_token, connected_by_member_id)
         VALUES ($1, 'https://gitlab-old.example', $2, 'priya')",
    )
    .bind(&test.workspace)
    .bind(sealed_placeholder)
    .execute(&test.pool)
    .await
    .unwrap();

    // Seed complete historical runs for the initial targets.
    sqlx::query(
        "INSERT INTO azure_devops_runs
             (workspace_id, organization, trigger, started_at, finished_at, complete, checks, receipt)
         VALUES ($1, 'northwind', 'scheduled', '2026-11-01T00:00:00Z', '2026-11-01T00:01:00Z', true, '[]'::jsonb, '{}'::jsonb)",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO bitbucket_runs
             (workspace_id, bb_workspace, trigger, started_at, finished_at, complete, checks, receipt)
         VALUES ($1, 'nw-old', 'scheduled', '2026-11-01T00:00:00Z', '2026-11-01T00:01:00Z', true, '[]'::jsonb, '{}'::jsonb)",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_runs
             (workspace_id, base_url, trigger, started_at, finished_at, complete, checks, receipt)
         VALUES ($1, 'https://gitlab-old.example', 'scheduled', '2026-11-01T00:00:00Z', '2026-11-01T00:01:00Z', true, '[]'::jsonb, '{}'::jsonb)",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();

    let (_, inv_old) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    for provider in ["azure_devops", "bitbucket", "gitlab"] {
        let row = provider_row(&inv_old, provider).unwrap();
        assert!(row["lastAttemptAt"].is_string(), "{provider}");
        assert!(row["lastCompleteRunAt"].is_string(), "{provider}");
        assert_eq!(row["lastRunCoverage"], "complete", "{provider}");
    }

    // Switch each connector to a new target while keeping the old target's runs in PostgreSQL.
    sqlx::query(
        "UPDATE azure_devops_connections SET organization = 'Fabrikam' WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE bitbucket_connections SET bb_workspace = 'nw-new' WHERE workspace_id = $1")
        .bind(&test.workspace)
        .execute(&test.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE gitlab_connections SET base_url = 'https://gitlab-new.example' WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();

    let (_, inv_switched) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    for provider in ["azure_devops", "bitbucket", "gitlab"] {
        let row = provider_row(&inv_switched, provider).unwrap();
        assert_eq!(
            row["lastAttemptAt"],
            Value::Null,
            "{provider} must not show prior target's lastAttemptAt after target switch"
        );
        assert_eq!(
            row["lastCompleteRunAt"],
            Value::Null,
            "{provider} must not show prior target's lastCompleteRunAt after target switch"
        );
        assert_eq!(
            row["lastRunCoverage"],
            Value::Null,
            "{provider} must not show prior target's lastRunCoverage after target switch"
        );
    }

    // Record an incomplete run for the new targets (verifying case-insensitive ADO match too).
    sqlx::query(
        "INSERT INTO azure_devops_runs
             (workspace_id, organization, trigger, started_at, finished_at, complete, checks, receipt)
         VALUES ($1, 'fabrikam', 'scheduled', '2026-11-02T00:00:00Z', '2026-11-02T00:01:00Z', false, '[]'::jsonb, '{}'::jsonb)",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO bitbucket_runs
             (workspace_id, bb_workspace, trigger, started_at, finished_at, complete, checks, receipt)
         VALUES ($1, 'nw-new', 'scheduled', '2026-11-02T00:00:00Z', '2026-11-02T00:01:00Z', false, '[]'::jsonb, '{}'::jsonb)",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_runs
             (workspace_id, base_url, trigger, started_at, finished_at, complete, checks, receipt)
         VALUES ($1, 'https://gitlab-new.example', 'scheduled', '2026-11-02T00:00:00Z', '2026-11-02T00:01:00Z', false, '[]'::jsonb, '{}'::jsonb)",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();

    let (_, inv_new_run) = json_call(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connectors/inventory",
        None,
    )
    .await;
    for provider in ["azure_devops", "bitbucket", "gitlab"] {
        let row = provider_row(&inv_new_run, provider).unwrap();
        assert!(row["lastAttemptAt"].is_string(), "{provider}");
        assert_eq!(row["lastCompleteRunAt"], Value::Null, "{provider}");
        assert_eq!(row["lastRunCoverage"], "incomplete", "{provider}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn lock_if_unchanged_detects_concurrent_inventory_mutation() {
    let test = code_host_fixture().await;
    let provider = crate::connector_contract::Provider::AzureDevops;
    let resources = vec!["northwind".to_owned()];

    // Initially absent -> lock_if_unchanged with None creates and locks the row.
    let mut tx = test.pool.begin().await.unwrap();
    let created = store::lock_if_unchanged(
        &mut tx,
        &test.workspace,
        provider,
        &resources,
        "priya",
        None,
    )
    .await
    .unwrap();
    assert!(created.is_some());
    tx.commit().await.unwrap();

    // Capture current updated_at, then verify matching lock succeeds.
    let mut conn = test.pool.acquire().await.unwrap();
    let before = changed_at(&mut conn, &test.workspace, provider)
        .await
        .unwrap();
    assert!(before.is_some());

    let mut tx = test.pool.begin().await.unwrap();
    let unchanged = store::lock_if_unchanged(
        &mut tx,
        &test.workspace,
        provider,
        &resources,
        "priya",
        before,
    )
    .await
    .unwrap();
    assert!(unchanged.is_some());
    tx.commit().await.unwrap();

    // Simulate a concurrent disconnect updating updated_at -> stale expected_updated_at returns None.
    let mut tx = test.pool.begin().await.unwrap();
    store::set_connected(&mut tx, &test.workspace, provider, false, "priya")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let mut tx = test.pool.begin().await.unwrap();
    let stale = store::lock_if_unchanged(
        &mut tx,
        &test.workspace,
        provider,
        &resources,
        "priya",
        before,
    )
    .await
    .unwrap();
    assert!(stale.is_none());
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn hr_disconnect_is_deadlock_free_under_concurrent_retention_updates_and_legal_holds() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let api_key_file = dir.path().join("bamboohr-api-key");
    std::fs::write(&api_key_file, "synthetic-bamboohr-key\n").unwrap();
    let bamboohr_cfg = crate::bamboohr::Config::fixture(
        &workspace,
        "northwind",
        Url::parse("http://127.0.0.1:9/").unwrap(),
        crate::bamboohr::FixtureCredentials::ApiKey(api_key_file),
    );
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let router = crate::app(state, Path::new("unused")).layer(Extension(bamboohr_cfg));
    let operator = session(&pool, &router, &workspace, "priya", Role::Operator).await;

    // Seed an active BambooHR roster row so retention rule updates lock `hr_rosters` (`L4(PR.3)`)
    // and legal holds target `people_records / hr_roster:bamboohr`.
    let roster = open_compliance_connectors::hr_roster::Roster {
        as_of: chrono::Utc::now(),
        complete: true,
        people: vec![open_compliance_connectors::hr_roster::Person {
            id: "bhr-1".to_owned(),
            status: open_compliance_connectors::hr_roster::Status::Active,
            source_status: "Active".to_owned(),
            start_date: Some(chrono::NaiveDate::from_ymd_opt(2025, 1, 10).unwrap()),
            end_date: None,
            work_email: Some("ana@northwind.example".to_owned()),
            manager_id: None,
            department: Some("Engineering".to_owned()),
            title: Some("Engineer".to_owned()),
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        }],
        sources: Vec::new(),
        conflicts: Vec::new(),
    };
    {
        let mut conn = pool.acquire().await.unwrap();
        open_compliance_connectors::hr_roster::record(
            &mut conn,
            &workspace,
            crate::connector_contract::Provider::Bamboohr,
            &roster,
        )
        .await
        .unwrap();
    }

    for round in 0..12_u32 {
        if round > 0 {
            let (reconn_status, reconn_body) = json_call(
                &router,
                &operator,
                Method::POST,
                "/api/connectors/inventory/bamboohr/reconnect",
                None,
            )
            .await;
            assert_eq!(
                reconn_status,
                StatusCode::OK,
                "round {round}: {reconn_body}"
            );
        }

        let barrier = Arc::new(tokio::sync::Barrier::new(4));

        let t_disconnect = {
            let router = router.clone();
            let cookie = operator.clone();
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                json_call(
                    &router,
                    &cookie,
                    Method::POST,
                    "/api/connectors/inventory/bamboohr/disconnect",
                    None,
                )
                .await
            })
        };

        let t_people_rule = {
            let router = router.clone();
            let cookie = operator.clone();
            let ws = workspace.clone();
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                json_call(
                    &router,
                    &cookie,
                    Method::PUT,
                    "/api/retention/rules/people_records",
                    Some(json!({
                        "workspaceId": ws,
                        "memberId": "priya",
                        "retentionDays": 30 + round,
                        "reason": "Concurrent people_records retention update"
                    })),
                )
                .await
            })
        };

        let t_activity_rule = {
            let router = router.clone();
            let cookie = operator.clone();
            let ws = workspace.clone();
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                json_call(
                    &router,
                    &cookie,
                    Method::PUT,
                    "/api/retention/rules/activity_log",
                    Some(json!({
                        "workspaceId": ws,
                        "memberId": "priya",
                        "retentionDays": 30 + round,
                        "reason": "Concurrent activity_log retention update"
                    })),
                )
                .await
            })
        };

        let t_legal_hold = {
            let router = router.clone();
            let cookie = operator.clone();
            let ws = workspace.clone();
            let barrier = Arc::clone(&barrier);
            tokio::spawn(async move {
                barrier.wait().await;
                json_call(
                    &router,
                    &cookie,
                    Method::POST,
                    "/api/retention/legal-holds",
                    Some(json!({
                        "workspaceId": ws,
                        "memberId": "priya",
                        "requestId": format!("concurrent-hold-bhr-{round}"),
                        "evidenceClass": "people_records",
                        "recordId": "hr_roster:bamboohr",
                        "title": format!("Concurrent Hold {round}"),
                        "reason": "Verify disconnect never deadlocks or deletes held hr_roster rows"
                    })),
                )
                .await
            })
        };

        let (disc, people_rule, activity_rule, hold) =
            tokio::join!(t_disconnect, t_people_rule, t_activity_rule, t_legal_hold);
        let (disc_status, disc_body) = disc.unwrap();
        let (people_status, people_body) = people_rule.unwrap();
        let (activity_status, activity_body) = activity_rule.unwrap();
        let (hold_status, hold_body) = hold.unwrap();

        assert_eq!(
            disc_status,
            StatusCode::OK,
            "round {round} disconnect failed: {disc_body}"
        );
        assert_eq!(
            people_status,
            StatusCode::OK,
            "round {round} people_records rule update failed: {people_body}"
        );
        assert_eq!(
            activity_status,
            StatusCode::OK,
            "round {round} activity_log rule update failed: {activity_body}"
        );
        assert_eq!(
            hold_status,
            StatusCode::CREATED,
            "round {round} legal hold placement failed: {hold_body}"
        );
    }

    // Confirm the held `hr_roster:bamboohr` row remained intact throughout all 12 disconnect rounds.
    let (status, record_status) = json_call(
        &router,
        &operator,
        Method::GET,
        "/api/retention/records/people_records/hr_roster:bamboohr/status",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{record_status}");
}
