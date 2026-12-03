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
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport},
    google_routes,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";
const BOOTSTRAP_KEY: &str = "/run/secrets/github_app_key";

async fn pool() -> sqlx::PgPool {
    let pool = sqlx::PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    pool
}

fn private_key() -> Vec<u8> {
    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    assert!(key.status.success());
    key.stdout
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
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let secrets = std::fs::canonicalize(directory.path())
        .unwrap()
        .join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    let api = github_source().await;
    let connection = Arc::new(Connection::fixture_for(
        workspace.clone(),
        ("example", "app"),
        AppCredentials::new(
            std::num::NonZeroU64::new(1).unwrap(),
            std::num::NonZeroU64::new(2).unwrap(),
            &private_key(),
        )
        .unwrap(),
        GitHubTransport::with_api(api).unwrap(),
        Some(secrets.clone()),
    ));
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: Some(Arc::clone(&connection)),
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
    let code = access::issue_code(pool, workspace, member, role, None)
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
    assert_eq!(google["resources"], json!(["C01abc", "112233"]));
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
    github::finish_run(&mut tx, &test.workspace, false, Some("source_rate_limited"))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let after = inventory(&test).await;
    assert_eq!(after["health"], "degraded");
    assert_eq!(after["lastRunCoverage"], "incomplete");
    assert_eq!(after["lastCompleteRunAt"], before["lastCompleteRunAt"]);
    assert_ne!(after["lastAttemptAt"], before["lastAttemptAt"]);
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
    assert!(
        github::prepare_run(&test.pool, &test.connection)
            .await
            .unwrap()
    );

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

    assert!(
        !github::prepare_run(&test.pool, &test.connection)
            .await
            .unwrap()
    );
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
    let before = test.connection.credentials();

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
    assert!(!Arc::ptr_eq(&before, &test.connection.credentials()));

    // The next run reads the new reference again; the schedule is untouched.
    assert!(
        github::prepare_run(&test.pool, &test.connection)
            .await
            .unwrap()
    );
    let mut tx = test.pool.begin().await.unwrap();
    github::finish_run(&mut tx, &test.workspace, true, Some("no_changes"))
        .await
        .unwrap();
    tx.commit().await.unwrap();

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
    assert!(
        github::prepare_run(&test.pool, &test.connection)
            .await
            .unwrap()
    );
    seed_run(&test.pool, &test.workspace, 1, "2026-11-02T00:00:00Z", true).await;
    let mut tx = test.pool.begin().await.unwrap();
    github::finish_run(&mut tx, &test.workspace, true, Some("no_changes"))
        .await
        .unwrap();
    tx.commit().await.unwrap();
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
    assert!(
        !github::prepare_run(&test.pool, &test.connection)
            .await
            .unwrap()
    );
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
