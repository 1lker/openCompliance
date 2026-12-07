//! Router-level integration tests for the Bitbucket Cloud connector routes:
//! role 403 refusal matrix, unauthenticated 401, public-demo 404, cross-workspace 404
//! byte-identical isolation, token non-leakage, connector inventory visibility, and disconnect
//! behavior.

use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::test_support::{FakeBitbucket, REPO_CORE_UUID, TEST_BB_WORKSPACE, TEST_TOKEN};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    test_catalog::tests::{database, get, sign_in},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

fn router(pool: &PgPool, demo: bool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, demo).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("/nonexistent"),
    )
    .layer(Extension(super::fixture_seal()))
}

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (status, bytes.to_vec())
}

async fn post_json(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let (status, bytes) = send_raw(app, Method::POST, path, Some(cookie), Some(body)).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn encode_uuid(uuid: &str) -> String {
    uuid.replace('{', "%7B").replace('}', "%7D")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bitbucket_router_enforces_roles_demo_mode_and_auth() {
    let pool = database().await;
    let app = router(&pool, false);
    let demo_app = router(&pool, true);
    let workspace = access::random_token().unwrap();
    let repo_path = format!(
        "/api/connectors/bitbucket/repositories/{}",
        encode_uuid(REPO_CORE_UUID)
    );

    let routes: [(Method, String, Option<Value>); 8] = [
        (Method::GET, "/api/connectors/bitbucket".to_owned(), None),
        (
            Method::POST,
            "/api/connectors/bitbucket/connect".to_owned(),
            Some(json!({})),
        ),
        (
            Method::POST,
            "/api/connectors/bitbucket/disconnect".to_owned(),
            None,
        ),
        (Method::POST, "/api/connectors/bitbucket/runs".to_owned(), None),
        (
            Method::POST,
            "/api/connectors/bitbucket/schedule".to_owned(),
            Some(json!({"intervalHours": 24, "scheduleEnabled": true})),
        ),
        (
            Method::POST,
            repo_path,
            Some(json!({"decision": "selected"})),
        ),
        (
            Method::POST,
            "/api/connectors/bitbucket/retrospective-approvals".to_owned(),
            Some(json!({
                "repositoryUuid": REPO_CORE_UUID,
                "pullRequestId": 101,
                "reason": "Emergency fix"
            })),
        ),
        (
            Method::POST,
            "/api/connectors/bitbucket/manual-evidence".to_owned(),
            Some(json!({})),
        ),
    ];

    for (method, path, body) in &routes {
        let (status, _) = send_raw(&app, method.clone(), path, None, body.clone()).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "unauthenticated {method} {path}"
        );
    }

    for (member, role) in [
        ("rev-bb", Role::Reviewer),
        ("test-bb", Role::Tester),
        ("part-bb", Role::Participant),
    ] {
        let cookie = sign_in(&pool, &app, &workspace, member, role).await;
        for (method, path, body) in &routes {
            let (status, bytes) =
                send_raw(&app, method.clone(), path, Some(&cookie), body.clone()).await;
            let parsed: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            assert_eq!(status, StatusCode::FORBIDDEN, "{role:?} {method} {path}");
            assert_eq!(
                parsed["error"], "role_not_allowed",
                "{role:?} {method} {path}"
            );
        }
    }

    let operator = sign_in(&pool, &demo_app, &workspace, "op-bb-demo", Role::Operator).await;
    for (method, path, body) in &routes {
        let (status, _) =
            send_raw(&demo_app, method.clone(), path, Some(&operator), body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "demo {method} {path}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bitbucket_router_isolates_workspaces_hides_tokens_and_handles_disconnect() {
    let pool = database().await;
    let app = router(&pool, false);
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    let op_a = sign_in(&pool, &app, &ws_a, "op-a", Role::Operator).await;
    let op_b = sign_in(&pool, &app, &ws_b, "op-b", Role::Operator).await;

    let fake = FakeBitbucket::start().await;
    let (status, connected) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op_a,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiToken": TEST_TOKEN,
            "apiBaseUrl": fake.origin.as_str(),
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert!(!connected.to_string().contains(TEST_TOKEN));
    assert_eq!(connected["connection"]["bbWorkspace"], TEST_BB_WORKSPACE);
    assert!(!connected["repositories"].as_array().unwrap().is_empty());

    let sealed: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT sealed_token FROM bitbucket_connections WHERE workspace_id = $1",
    )
    .bind(&ws_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    let sealed = sealed.expect("sealed_token stored");
    assert!(
        !sealed
            .windows(TEST_TOKEN.len())
            .any(|w| w == TEST_TOKEN.as_bytes())
    );

    // Workspace B cannot view or mutate Workspace A's connection or repositories, and gets
    // byte-identical 404 responses for Workspace A's repo UUID vs a nonexistent UUID.
    let (status, view_b) = get(&app, "/api/connectors/bitbucket", &op_b).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view_b["connection"], Value::Null);
    assert!(view_b["repositories"].as_array().unwrap().is_empty());

    let decision_body = json!({"decision": "selected", "productionBranch": "main"});
    let (status_cross, bytes_cross) = send_raw(
        &app,
        Method::POST,
        &format!(
            "/api/connectors/bitbucket/repositories/{}",
            encode_uuid(REPO_CORE_UUID)
        ),
        Some(&op_b),
        Some(decision_body.clone()),
    )
    .await;
    let (status_missing, bytes_missing) = send_raw(
        &app,
        Method::POST,
        &format!(
            "/api/connectors/bitbucket/repositories/{}",
            encode_uuid("{88888888-8888-8888-8888-888888888888}")
        ),
        Some(&op_b),
        Some(decision_body.clone()),
    )
    .await;
    assert_eq!(status_cross, StatusCode::NOT_FOUND);
    assert_eq!(status_missing, StatusCode::NOT_FOUND);
    assert_eq!(bytes_cross, bytes_missing);

    let (status, _) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/bitbucket/disconnect",
        Some(&op_b),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Workspace A decides a repository, sees bitbucket on inventory, disconnects, and wipes token.
    let (status, decided) = post_json(
        &app,
        &format!(
            "/api/connectors/bitbucket/repositories/{}",
            encode_uuid(REPO_CORE_UUID)
        ),
        &op_a,
        decision_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");

    let (status, inventory) = get(&app, "/api/connectors/inventory", &op_a).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        inventory["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["provider"] == "bitbucket")
    );

    let (status, disconnected) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/bitbucket/disconnect",
        Some(&op_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let disconnected: Value = serde_json::from_slice(&disconnected).unwrap();
    assert_eq!(disconnected["connection"]["connected"], false);

    let wiped: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT sealed_token FROM bitbucket_connections WHERE workspace_id = $1",
    )
    .bind(&ws_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(wiped.is_none(), "disconnect must wipe sealed_token");

    let (status, _) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/bitbucket/runs",
        Some(&op_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
