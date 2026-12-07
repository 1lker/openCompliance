//! Router-level integration tests for the GitLab connector routes:
//! role 403 refusal matrix, unauthenticated 401, public-demo 404, cross-workspace 404
//! byte-identical isolation, private-CA HTTPS connect, token/PEM non-leakage, connector inventory
//! visibility, and disconnect behavior.

use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::test_support::FakeTlsGitLab;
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_router_enforces_roles_demo_mode_and_auth() {
    let pool = database().await;
    let app = router(&pool, false);
    let demo_app = router(&pool, true);
    let workspace = access::random_token().unwrap();

    let routes: [(Method, &str, Option<Value>); 7] = [
        (Method::GET, "/api/connectors/gitlab", None),
        (
            Method::POST,
            "/api/connectors/gitlab/connect",
            Some(json!({})),
        ),
        (Method::POST, "/api/connectors/gitlab/disconnect", None),
        (Method::POST, "/api/connectors/gitlab/runs", None),
        (
            Method::POST,
            "/api/connectors/gitlab/schedule",
            Some(json!({"intervalHours": 24, "enabled": true})),
        ),
        (
            Method::POST,
            "/api/connectors/gitlab/projects/101",
            Some(json!({"decision": "selected"})),
        ),
        (
            Method::POST,
            "/api/connectors/gitlab/retrospective-approvals",
            Some(json!({
                "projectId": 101,
                "mergeRequestIid": 7,
                "reason": "Incident hotfix"
            })),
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
        ("rev-gl", Role::Reviewer),
        ("test-gl", Role::Tester),
        ("part-gl", Role::Participant),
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

    let operator = sign_in(&pool, &demo_app, &workspace, "op-gl-demo", Role::Operator).await;
    for (method, path, body) in &routes {
        let (status, _) =
            send_raw(&demo_app, method.clone(), path, Some(&operator), body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "demo {method} {path}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_router_isolates_workspaces_trusts_private_ca_and_hides_tokens() {
    let pool = database().await;
    let app = router(&pool, false);
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    let op_a = sign_in(&pool, &app, &ws_a, "op-a", Role::Operator).await;
    let op_b = sign_in(&pool, &app, &ws_b, "op-b", Role::Operator).await;

    let token = "glpat-router-secret-never-leak-8842";
    let fake_tls = FakeTlsGitLab::start(token).await;

    let (status, connected) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op_a,
        json!({
            "baseUrl": fake_tls.origin,
            "token": token,
            "caCertPem": fake_tls.ca_cert_pem,
            "tokenExpiryWarningDays": 14,
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert_eq!(connected["connected"], true);
    assert_eq!(connected["connection"]["hasPrivateCa"], true);
    assert!(!connected.to_string().contains(token));
    assert!(!connected.to_string().contains("BEGIN CERTIFICATE"));

    let sealed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT sealed_token FROM gitlab_connections WHERE workspace_id = $1")
            .bind(&ws_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    let sealed = sealed.expect("sealed_token stored");
    assert!(!sealed.windows(token.len()).any(|w| w == token.as_bytes()));

    // Workspace B sees no connection and receives byte-identical 404s for Workspace A's project
    // and for an unrelated project ID.
    let (status, view_b) = get(&app, "/api/connectors/gitlab", &op_b).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view_b["connected"], false);
    assert_eq!(view_b["connection"], Value::Null);
    assert!(view_b["projects"].as_array().unwrap().is_empty());

    let decision_body = json!({"decision": "selected", "productionBranch": "main"});
    let (status_cross, bytes_cross) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/gitlab/projects/101",
        Some(&op_b),
        Some(decision_body.clone()),
    )
    .await;
    let (status_missing, bytes_missing) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/gitlab/projects/999999",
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
        "/api/connectors/gitlab/disconnect",
        Some(&op_b),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Workspace A selects project 101 over private-CA TLS, sees gitlab on inventory, disconnects,
    // wipes the sealed token, and refuses runs while disconnected.
    let (status, decided) = post_json(
        &app,
        "/api/connectors/gitlab/projects/101",
        &op_a,
        decision_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert_eq!(decided["reachable"], true);

    let (status, inventory) = get(&app, "/api/connectors/inventory", &op_a).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        inventory["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["provider"] == "gitlab")
    );

    let (status, disconnected) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/gitlab/disconnect",
        Some(&op_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let disconnected: Value = serde_json::from_slice(&disconnected).unwrap();
    assert_eq!(disconnected["connected"], false);

    let wiped: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT sealed_token FROM gitlab_connections WHERE workspace_id = $1")
            .bind(&ws_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(wiped.is_none(), "disconnect must wipe sealed_token");

    let (status, _) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/gitlab/runs",
        Some(&op_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
