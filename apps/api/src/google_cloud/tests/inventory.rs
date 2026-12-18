//! Google Cloud in the connector inventory: its row, and a disconnect that stops collection.

use std::sync::Arc;

use axum::{
    Extension, Router,
    body::{Body, Bytes, to_bytes},
    http::{Request as HttpRequest, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::PROJECT;
use crate::{
    access::{self, Role},
    google_cloud::{Config, Parameters, Scope, auth::Credentials, schedule},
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
