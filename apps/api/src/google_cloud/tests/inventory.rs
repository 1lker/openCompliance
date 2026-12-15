//! Google Cloud in the connector inventory: its row, and a disconnect that stops collection.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::{
    Extension, Router,
    body::{Body, Bytes, to_bytes},
    http::{Request as HttpRequest, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{PROJECT, Recorded, compliant_now};
use crate::{
    access::{self, Role},
    google_cloud::{
        Config, Parameters, Scope,
        auth::Credentials,
        run, schedule,
        source::{Fetch, Request, SourceError},
    },
    test_catalog::tests::{app, get, post, sign_in},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";
const STAGING: &str = "northwind-staging-422";
const KEY_FILE: &str = "/nonexistent/open-compliance-gcp.json";
const DISCONNECT: &str = "/api/connectors/inventory/google_cloud/disconnect";
const RECONNECT: &str = "/api/connectors/inventory/google_cloud/reconnect";

fn config(workspace: &str, scope: Scope, credentials: Credentials) -> Arc<Config> {
    Arc::new(Config {
        workspace: workspace.to_owned(),
        scope,
        credentials,
        parameters: Parameters::default(),
    })
}

fn projects(workspace: &str) -> Arc<Config> {
    config(
        workspace,
        Scope::Projects(vec![PROJECT.into(), STAGING.into()]),
        Credentials::KeyFile(KEY_FILE.into()),
    )
}

fn deployment(pool: &PgPool, config: &Arc<Config>) -> Router {
    app(pool, None).layer(Extension(config.clone()))
}

/// The Google Cloud row of the operator's inventory, if it lists one.
async fn listed(deployment: &Router, operator: &str) -> Option<Value> {
    let (status, inventory) = get(deployment, "/api/connectors/inventory", operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "google_cloud")
        .cloned()
}

async fn raw_post(deployment: &Router, path: &str, cookie: &str) -> (StatusCode, Bytes) {
    let response = deployment
        .clone()
        .oneshot(
            HttpRequest::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (
        status,
        to_bytes(response.into_body(), 1024 * 1024).await.unwrap(),
    )
}

async fn count(pool: &PgPool, table: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE workspace_id = $1"
    )))
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn check_records(pool: &PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records
         WHERE workspace_id = $1 AND provider = 'google_cloud'",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_inventory_lists_google_cloud_for_its_workspace_operator_only() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let config = projects(&workspace);
    let deployment = deployment(&pool, &config);
    let unconfigured = app(&pool, None);
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let reviewer = sign_in(&pool, &deployment, &workspace, "omar", Role::Reviewer).await;
    let tester = sign_in(&pool, &deployment, &workspace, "lena", Role::Tester).await;
    let foreign = sign_in(&pool, &deployment, &other, "sam", Role::Operator).await;

    // The configured projects are its resources, and the key file is its secret reference.
    let row = listed(&deployment, &operator).await.unwrap();
    assert_eq!(row["collection"], "connected");
    assert_eq!(row["resources"], json!([PROJECT, STAGING]));
    assert_eq!(
        row["secretReference"],
        json!({ "source": "file", "reference": KEY_FILE })
    );
    assert_eq!(row["lastCompleteRunAt"], Value::Null);

    // An organization scope lists the organization; a credential with no key file names the
    // setting that chooses it.
    let organization_workspace = access::random_token().unwrap();
    let organization = deployment_for_organization(&pool, &organization_workspace);
    let organization_operator = sign_in(
        &pool,
        &organization,
        &organization_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let row = listed(&organization, &organization_operator).await.unwrap();
    assert_eq!(row["resources"], json!(["123456789012"]));
    assert_eq!(
        row["secretReference"],
        json!({ "source": "setting", "reference": "OPEN_COMPLIANCE_GCP_USE_HOST_IDENTITY" })
    );

    // Another workspace reads it as not configured: not listed, and its disconnect answers
    // exactly as a deployment without Google Cloud.
    assert_eq!(listed(&deployment, &foreign).await, None);
    let (status, body) = raw_post(&deployment, DISCONNECT, &foreign).await;
    let (unconfigured_status, unconfigured_body) =
        raw_post(&unconfigured, DISCONNECT, &foreign).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(unconfigured_status, StatusCode::NOT_FOUND);
    assert_eq!(body, unconfigured_body);
    assert_eq!(
        listed(&deployment, &operator).await.unwrap()["collection"],
        "connected"
    );

    // A reviewer or a tester gets the guard's refusal, and nothing changes.
    for refused in [&reviewer, &tester] {
        for path in [DISCONNECT, RECONNECT] {
            let (status, body) = post(&deployment, path, refused, json!({})).await;
            assert_eq!(status, crate::route_guard::WRONG_ROLE, "{path}");
            assert_eq!(body["error"], "role_not_allowed", "{path}");
        }
        let (status, _) = get(&deployment, "/api/connectors/inventory", refused).await;
        assert_eq!(status, crate::route_guard::WRONG_ROLE);
    }
    assert_eq!(
        listed(&deployment, &operator).await.unwrap()["collection"],
        "connected"
    );
    assert_eq!(count(&pool, "connector_inventory", &workspace).await, 0);
}

fn deployment_for_organization(pool: &PgPool, workspace: &str) -> Router {
    deployment(
        pool,
        &config(
            workspace,
            Scope::Organization("123456789012".into()),
            Credentials::HostIdentity,
        ),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_disconnect_stops_scheduled_runs_and_run_now_and_a_reconnect_starts_one_run() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let config = projects(&workspace);
    let deployment = deployment(&pool, &config);
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let mut connection = pool.acquire().await.unwrap();
    schedule::save(&mut connection, &workspace, "priya", 24, true)
        .await
        .unwrap();
    drop(connection);
    let due_at = |pool: PgPool, workspace: String| async move {
        sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
            "SELECT next_due_at FROM google_cloud_schedules WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(
        listed(&deployment, &operator).await.unwrap()["nextRunAt"],
        json!(due_at(pool.clone(), workspace.clone()).await)
    );

    let (status, change) = post(&deployment, DISCONNECT, &operator, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{change}");
    assert_eq!(change["connector"]["collection"], "disconnected");
    assert_eq!(change["connector"]["nextRunAt"], Value::Null);

    // The schedule falls due while it is disconnected: no run starts, and the due time stays.
    sqlx::query(
        "UPDATE google_cloud_schedules SET next_due_at = statement_timestamp() - interval '1 hour'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let overdue = due_at(pool.clone(), workspace.clone()).await;
    assert_eq!(schedule::claim_due(&pool, &config).await.unwrap(), None);
    assert_eq!(due_at(pool.clone(), workspace.clone()).await, overdue);

    // Run now is refused as disconnected, not as a run in progress.
    let (status, body) = post(
        &deployment,
        "/api/connectors/google-cloud/runs",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "connector_disconnected");
    assert_eq!(count(&pool, "google_cloud_runs", &workspace).await, 0);

    // Reconnecting starts the overdue run once, and moves the due time one interval on.
    let (status, change) = post(&deployment, RECONNECT, &operator, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{change}");
    assert_eq!(change["connector"]["collection"], "connected");
    let id = schedule::claim_due(&pool, &config).await.unwrap().unwrap();
    assert_eq!(schedule::claim_due(&pool, &config).await.unwrap(), None);
    run::finish(&pool, &config, id, &run::Summary::default())
        .await
        .unwrap();
    assert_eq!(schedule::claim_due(&pool, &config).await.unwrap(), None);
    assert!(due_at(pool.clone(), workspace.clone()).await > chrono::Utc::now());
    assert_eq!(count(&pool, "google_cloud_runs", &workspace).await, 1);
}

/// Reads the recorded responses, after an operator disconnects Google Cloud on the first read,
/// and reconnects it straight away when `reconnect` is set.
struct DisconnectedWhileReading<'a> {
    responses: Recorded,
    deployment: &'a Router,
    operator: &'a str,
    disconnected: AtomicBool,
    reconnect: bool,
}

impl Fetch for DisconnectedWhileReading<'_> {
    async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
        if !self.disconnected.swap(true, Ordering::SeqCst) {
            let (status, change) =
                post(self.deployment, DISCONNECT, self.operator, json!({})).await;
            assert_eq!(status, StatusCode::OK, "{change}");
            if self.reconnect {
                let (status, change) =
                    post(self.deployment, RECONNECT, self.operator, json!({})).await;
                assert_eq!(status, StatusCode::OK, "{change}");
            }
        }
        self.responses.fetch(request).await
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_run_going_when_google_cloud_is_disconnected_stores_nothing_after_it() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let config = config(
        &workspace,
        Scope::Projects(vec![PROJECT.into()]),
        Credentials::KeyFile(KEY_FILE.into()),
    );
    let deployment = deployment(&pool, &config);
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let mut tx = pool.begin().await.unwrap();
    let id = schedule::claim_requested(&mut tx, &config, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();

    let source = DisconnectedWhileReading {
        responses: compliant_now(),
        deployment: &deployment,
        operator: &operator,
        disconnected: AtomicBool::new(false),
        reconnect: false,
    };
    assert!(matches!(
        run::collect_and_record(&pool, &config, &source, Some(id)).await,
        Err(run::RunError::Disconnected)
    ));
    assert!(source.disconnected.load(Ordering::SeqCst));
    assert_eq!(check_records(&pool, &workspace).await, 0);

    // It records neither how it ended nor the health it left.
    assert!(matches!(
        run::finish(&pool, &config, id, &run::Summary::default()).await,
        Err(run::RunError::Disconnected)
    ));
    assert_eq!(count(&pool, "connector_health_events", &workspace).await, 0);

    // The schedule's runner reads nothing for it and closes it as incomplete.
    schedule::execute_logged(&pool, &config, &schedule::client().unwrap(), id).await;
    let closed: bool = sqlx::query_scalar(
        "SELECT finished_at IS NOT NULL AND NOT complete FROM google_cloud_runs WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(closed);
    assert_eq!(check_records(&pool, &workspace).await, 0);
    assert_eq!(count(&pool, "connector_health_events", &workspace).await, 0);
    assert_eq!(
        listed(&deployment, &operator).await.unwrap()["collection"],
        "disconnected"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_run_that_outlives_a_disconnect_and_reconnect_stores_nothing() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let config = config(
        &workspace,
        Scope::Projects(vec![PROJECT.into()]),
        Credentials::KeyFile(KEY_FILE.into()),
    );
    let deployment = deployment(&pool, &config);
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    // Connected before the run starts, so the run has an inventory row to fence on.
    let (status, change) = post(&deployment, DISCONNECT, &operator, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{change}");
    let (status, change) = post(&deployment, RECONNECT, &operator, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{change}");
    let mut tx = pool.begin().await.unwrap();
    let id = schedule::claim_requested(&mut tx, &config, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();

    // The connector is connected again when the run writes, but not the connection it read with.
    let source = DisconnectedWhileReading {
        responses: compliant_now(),
        deployment: &deployment,
        operator: &operator,
        disconnected: AtomicBool::new(false),
        reconnect: true,
    };
    assert!(matches!(
        run::collect_and_record(&pool, &config, &source, Some(id)).await,
        Err(run::RunError::Disconnected)
    ));
    assert!(source.disconnected.load(Ordering::SeqCst));
    assert_eq!(check_records(&pool, &workspace).await, 0);
    assert_eq!(count(&pool, "connector_health_events", &workspace).await, 0);
    assert_eq!(
        listed(&deployment, &operator).await.unwrap()["collection"],
        "connected"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_disconnected_google_cloud_refuses_verify_and_shows_no_next_run() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let config = projects(&workspace);
    let deployment = deployment(&pool, &config);
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let mut connection = pool.acquire().await.unwrap();
    schedule::save(&mut connection, &workspace, "priya", 24, true)
        .await
        .unwrap();
    drop(connection);
    let (status, page) = get(&deployment, "/api/connectors/google-cloud", &operator).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["disconnected"], false);
    assert!(page["schedule"]["nextRunAt"].is_string(), "{page}");

    let (status, change) = post(&deployment, DISCONNECT, &operator, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{change}");
    let (status, page) = get(&deployment, "/api/connectors/google-cloud", &operator).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["disconnected"], true);
    assert_eq!(page["schedule"]["enabled"], true);
    assert_eq!(page["schedule"]["nextRunAt"], Value::Null);

    // Verify reads nothing and records no health while disconnected.
    let (status, body) = post(
        &deployment,
        "/api/connectors/google-cloud/verify",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "connector_disconnected");
    assert_eq!(count(&pool, "connector_health_events", &workspace).await, 0);

    let (status, change) = post(&deployment, RECONNECT, &operator, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{change}");
    let (status, page) = get(&deployment, "/api/connectors/google-cloud", &operator).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["disconnected"], false);
    assert!(page["schedule"]["nextRunAt"].is_string(), "{page}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_first_disconnect_waits_for_a_run_that_holds_the_provider_lock() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let config = projects(&workspace);
    let deployment = deployment(&pool, &config);
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // A run's write holds the provider lock; the first-ever disconnect waits for it to end.
    let mut lock_tx = pool.begin().await.unwrap();
    crate::connector_inventory::lock_provider(
        &mut lock_tx,
        &workspace,
        crate::connector_contract::Provider::GoogleCloud,
    )
    .await
    .unwrap();
    let disconnect = {
        let deployment = deployment.clone();
        let operator = operator.clone();
        tokio::spawn(async move { post(&deployment, DISCONNECT, &operator, json!({})).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !disconnect.is_finished(),
        "a first Google Cloud disconnect must wait on the provider lock"
    );
    lock_tx.commit().await.unwrap();
    let (status, change) = disconnect.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{change}");
    assert_eq!(change["connector"]["collection"], "disconnected");
}
