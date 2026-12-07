//! Router-level integration tests for the Azure DevOps Services connector routes:
//! role 403 refusal matrix, unauthenticated 401, public-demo 404, cross-workspace 404
//! byte-identical isolation, credential non-leakage, connector inventory visibility, and
//! disconnect behavior.

use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    TokenSeal,
    test_support::{FakeAdo, ScriptedResponse},
};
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
            access: AccessPolicy::new(ORIGIN, demo, demo).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("/nonexistent"),
    )
    .layer(Extension(TokenSeal::fixture_seal()))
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
async fn azure_devops_router_enforces_roles_demo_mode_and_auth() {
    let pool = database().await;
    let app = router(&pool, false);
    let demo_app = router(&pool, true);
    let workspace = access::random_token().unwrap();

    let routes: [(Method, &str, Option<Value>); 7] = [
        (Method::GET, "/api/connectors/azure-devops", None),
        (
            Method::POST,
            "/api/connectors/azure-devops/connect",
            Some(json!({})),
        ),
        (
            Method::POST,
            "/api/connectors/azure-devops/disconnect",
            None,
        ),
        (Method::POST, "/api/connectors/azure-devops/runs", None),
        (
            Method::POST,
            "/api/connectors/azure-devops/schedule",
            Some(json!({"intervalHours": 24, "enabled": true})),
        ),
        (
            Method::POST,
            "/api/connectors/azure-devops/repositories/repo-1",
            Some(json!({"decision": "selected"})),
        ),
        (
            Method::POST,
            "/api/connectors/azure-devops/retrospective-approvals",
            Some(json!({
                "repositoryId": "repo-1",
                "pullRequestId": 1,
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
        ("rev-ado", Role::Reviewer),
        ("test-ado", Role::Tester),
        ("part-ado", Role::Participant),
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

    for (method, path, body) in &routes {
        let (status, _) = send_raw(&demo_app, method.clone(), path, None, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "demo {method} {path}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_router_isolates_workspaces_and_never_leaks_credentials() {
    let pool = database().await;
    let app = router(&pool, false);
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    let op_a = sign_in(&pool, &app, &ws_a, "op-a", Role::Operator).await;
    let op_b = sign_in(&pool, &app, &ws_b, "op-b", Role::Operator).await;

    let fake = FakeAdo::start().await;
    let secret = "ado-router-pat-secret-never-leak-7741";
    let repo_id = "11111111-2222-3333-4444-555555555555";
    // Upstream Azure DevOps 403 maps to 409 Conflict (never OC 403 Forbidden).
    fake.set_path(
        "/northwind/_apis/projects",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    let (status, forbidden_err) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op_a,
        json!({
            "organization": "northwind",
            "authKind": "pat",
            "secret": secret,
            "apiBaseUrl": fake.origin.as_str(),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{forbidden_err}");
    assert_eq!(forbidden_err["error"], "missing_permission");

    fake.set_path(
        "/northwind/_apis/projects",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "id": "proj-1",
                "name": "Core",
                "visibility": "private",
                "state": "wellFormed"
            }]
        })),
    );
    fake.set_path(
        "/northwind/Core/_apis/git/repositories",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "id": repo_id,
                "name": "payments-api",
                "project": {"id": "proj-1", "name": "Core"},
                "defaultBranch": "refs/heads/main",
                "isDisabled": false
            }]
        })),
    );

    let (status, connected) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op_a,
        json!({
            "organization": "northwind",
            "authKind": "pat",
            "secret": secret,
            "apiBaseUrl": fake.origin.as_str(),
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert!(!connected.to_string().contains(secret));
    assert_eq!(connected["connection"]["organization"], "northwind");
    assert_eq!(connected["repositories"].as_array().unwrap().len(), 1);

    let sealed: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT sealed_secret FROM azure_devops_connections WHERE workspace_id = $1",
    )
    .bind(&ws_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    let sealed = sealed.expect("sealed_secret stored");
    assert!(!sealed.windows(secret.len()).any(|w| w == secret.as_bytes()));

    // Workspace B sees no connection and gets byte-identical 404s for Workspace A's repository and
    // for a nonexistent repository.
    let (status, view_b) = get(&app, "/api/connectors/azure-devops", &op_b).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view_b["connection"], Value::Null);
    assert!(view_b["repositories"].as_array().unwrap().is_empty());

    let decision_body = json!({"decision": "selected", "productionBranch": "main"});
    let (status_cross, bytes_cross) = send_raw(
        &app,
        Method::POST,
        &format!("/api/connectors/azure-devops/repositories/{repo_id}"),
        Some(&op_b),
        Some(decision_body.clone()),
    )
    .await;
    let (status_missing, bytes_missing) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/azure-devops/repositories/99999999-9999-9999-9999-999999999999",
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
        "/api/connectors/azure-devops/disconnect",
        Some(&op_b),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Workspace A decides the repository, sees azure_devops on connector inventory, disconnects,
    // wipes the sealed credential, and refuses runs while disconnected.
    let (status, decided) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo_id}"),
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
            .any(|row| row["provider"] == "azure_devops")
    );

    let (status, disconnected) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/azure-devops/disconnect",
        Some(&op_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let disconnected: Value = serde_json::from_slice(&disconnected).unwrap();
    assert_eq!(disconnected["connection"]["disconnected"], true);

    let wiped: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT sealed_secret FROM azure_devops_connections WHERE workspace_id = $1",
    )
    .bind(&ws_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(wiped.is_none(), "disconnect must wipe sealed_secret");

    let (status, run_err) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/azure-devops/runs",
        Some(&op_a),
        None,
    )
    .await;
    let run_err: Value = serde_json::from_slice(&run_err).unwrap_or(Value::Null);
    assert_eq!(status, StatusCode::CONFLICT, "{run_err}");
    assert_eq!(run_err["error"], "connector_disconnected");
}
