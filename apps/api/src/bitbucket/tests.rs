//! Router-level DB-backed integration tests for the Bitbucket Cloud connector routes:
//! role 403 refusal matrix, unauthenticated 401, public-demo 404, operator `access` metadata,
//! secret-file credential loading (body credential refusal), initial repo discovery 502,
//! cross-workspace 404 byte-identical isolation, unified per-provider & inventory disconnect,
//! target workspace switch refusal and post-disconnect purge, manual/scheduled runs with PR
//! checkpointing & open emergency PR retention, manual run lease conflict, server-stamped
//! immutable retrospective approvals, and manual evidence digest & document version pinning.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{TimeDelta, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    rules::RunReceipt,
    test_support::{
        FakeBitbucket, Page, REPO_CORE_UUID, TEST_BB_WORKSPACE, TEST_TOKEN, USER_ANA_UUID,
        USER_BEN_UUID,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    test_catalog::tests::{database, get, sign_in},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const SECURE_ORIGIN: &str = "https://compliance.example";

fn router(pool: &PgPool, demo: bool, config: Option<Arc<Config>>) -> Router {
    let mut app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, demo, demo).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("/nonexistent"),
    );
    if let Some(config) = config {
        app = app.layer(Extension(config));
    }
    app
}

fn secure_router(pool: &PgPool, config: Arc<Config>) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(SECURE_ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("/nonexistent"),
    )
    .layer(Extension(config))
}

fn write_token_file(dir: &tempfile::TempDir, name: &str, contents: &str) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, contents).unwrap();
    path
}

async fn send_raw_origin(
    app: &Router,
    origin: &str,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, origin);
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

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    send_raw_origin(app, ORIGIN, method, path, cookie, body).await
}

async fn post_json(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let (status, bytes) = send_raw(app, Method::POST, path, Some(cookie), Some(body)).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn post_empty(app: &Router, path: &str, cookie: &str) -> (StatusCode, Value) {
    let (status, bytes) = send_raw(app, Method::POST, path, Some(cookie), None).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn encode_uuid(uuid: &str) -> String {
    uuid.replace('{', "%7B").replace('}', "%7D")
}

async fn configure_merged_pr_settings(pool: &PgPool, workspace: &str, member_id: &str) {
    for (rule_id, key, value) in [
        (
            super::rules::MERGED_PR_APPROVED.id,
            super::rules::EMERGENCY_TITLE_MARKER.key,
            json!({"kind": "label", "label": "[EMERGENCY]"}),
        ),
        (
            super::rules::MERGED_PR_APPROVED.id,
            super::rules::RETROSPECTIVE_WINDOW_DAYS.key,
            json!({"kind": "days", "days": 7}),
        ),
    ] {
        sqlx::query(
            "INSERT INTO test_settings (workspace_id, rule_id, parameter, value, set_by_member_id)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (workspace_id, rule_id, parameter) DO UPDATE SET value = EXCLUDED.value",
        )
        .bind(workspace)
        .bind(rule_id)
        .bind(key)
        .bind(value)
        .bind(member_id)
        .execute(pool)
        .await
        .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bitbucket_router_enforces_roles_demo_mode_auth_and_returns_access() {
    let pool = database().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(&dir, "token", TEST_TOKEN);
    let workspace = access::random_token().unwrap();
    let config = Config::fixture(&workspace, token_file);
    let app = router(&pool, false, Some(config.clone()));
    let demo_app = router(&pool, true, Some(config));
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
        (
            Method::POST,
            "/api/connectors/bitbucket/runs".to_owned(),
            None,
        ),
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

    for (method, path, body) in &routes {
        let (status, _) = send_raw(&demo_app, method.clone(), path, None, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "demo {method} {path}");
    }

    // Operator GET /api/connectors/bitbucket includes `access` (325-20).
    let op = sign_in(&pool, &app, &workspace, "op-access", Role::Operator).await;
    let (status, view) = get(&app, "/api/connectors/bitbucket", &op).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["access"]["workspaceId"], workspace);
    assert_eq!(view["access"]["memberId"], "op-access");
    assert_eq!(view["access"]["role"], "operator");
    assert_eq!(view["configured"], true);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bitbucket_connect_refuses_body_credentials_bad_slugs_discovery_failures_and_isolates() {
    let pool = database().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(&dir, "token", TEST_TOKEN);
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    let config_a = Config::fixture(&ws_a, token_file.clone());
    let app = router(&pool, false, Some(config_a));
    let op_a = sign_in(&pool, &app, &ws_a, "op-a", Role::Operator).await;
    let op_b = sign_in(&pool, &app, &ws_b, "op-b", Role::Operator).await;
    let fake = FakeBitbucket::start().await;

    // 1. Body carrying raw `apiToken` is refused (400) and never stored (325-1).
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op_a,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiToken": TEST_TOKEN,
            "apiBaseUrl": fake.origin.as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let stored_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bitbucket_connections WHERE workspace_id = $1")
            .bind(&ws_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_count, 0);

    // 2. Invalid Bitbucket workspace slugs are rejected with 400 (325-4).
    for bad_slug in ["../other", "North.Wind", "bad/slug", "has space"] {
        let (status, _) = post_json(
            &app,
            "/api/connectors/bitbucket/connect",
            &op_a,
            json!({
                "bbWorkspace": bad_slug,
                "apiBaseUrl": fake.origin.as_str()
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "slug {bad_slug}");
    }

    // 3. In secure HTTPS mode, loopback `apiBaseUrl` is rejected with 400 (325-4).
    let secure_cfg = Config::fixture_with_secure(&ws_a, token_file.clone(), true);
    let secure_app = secure_router(&pool, secure_cfg);
    let secure_cookie = op_a.replace("oc_loopback_session=", "__Host-oc_session=");
    let (status, _) = send_raw_origin(
        &secure_app,
        SECURE_ORIGIN,
        Method::POST,
        "/api/connectors/bitbucket/connect",
        Some(&secure_cookie),
        Some(json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake.origin.as_str()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 4. Initial repository discovery failure / truncation fails POST /connect with 502 (325-30).
    let fake_trunc = FakeBitbucket::start().await;
    fake_trunc.set(
        "/2.0/repositories/northwind?pagelen=100&page=2",
        Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": {"message": "upstream 500 on page 2"}}),
        ),
    );
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op_a,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake_trunc.origin.as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let stored_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bitbucket_connections WHERE workspace_id = $1")
            .bind(&ws_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_count, 0);

    // 5. Missing token file on disk at connect time returns 409 bitbucket_token_unreadable (325-1).
    let missing_cfg = Config::fixture(&ws_a, dir.path().join("missing-file"));
    let missing_app = router(&pool, false, Some(missing_cfg));
    let (status, body) = post_json(
        &missing_app,
        "/api/connectors/bitbucket/connect",
        &op_a,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake.origin.as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "bitbucket_token_unreadable");

    // 6. Valid connect reads token from file, never leaks it, and isolates Workspace B.
    let (status, connected) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op_a,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake.origin.as_str(),
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert!(!connected.to_string().contains(TEST_TOKEN));
    assert_eq!(connected["connection"]["bbWorkspace"], TEST_BB_WORKSPACE);
    assert_eq!(connected["access"]["memberId"], "op-a");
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

    // Workspace B sees unconfigured, cannot access Workspace A's connection or repos, and gets
    // byte-identical 404 responses for Workspace A's repo UUID vs a nonexistent UUID.
    let (status, view_b) = get(&app, "/api/connectors/bitbucket", &op_b).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view_b["configured"], false);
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
        Some(decision_body),
    )
    .await;
    assert_eq!(status_cross, StatusCode::NOT_FOUND);
    assert_eq!(status_missing, StatusCode::NOT_FOUND);
    assert_eq!(bytes_cross, bytes_missing);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bitbucket_unified_disconnect_inventory_and_due_schedule_gating() {
    let pool = database().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(&dir, "token", TEST_TOKEN);
    let workspace = access::random_token().unwrap();
    let config = Config::fixture(&workspace, token_file);
    let app = router(&pool, false, Some(config.clone()));
    let op = sign_in(&pool, &app, &workspace, "op-disc", Role::Operator).await;
    let fake = FakeBitbucket::start().await;

    // Connect with schedule enabled.
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake.origin.as_str(),
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Inventory lists Bitbucket as connected.
    let (status, inv) = get(&app, "/api/connectors/inventory", &op).await;
    assert_eq!(status, StatusCode::OK);
    let bb_inv = inv["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "bitbucket")
        .expect("bitbucket present in inventory");
    assert_eq!(bb_inv["collection"], "connected");
    assert_eq!(bb_inv["disconnected"], Value::Null);

    // Path A: Per-provider disconnect updates BOTH bitbucket_connections AND connector_inventory.
    let (status, disconnected) =
        post_empty(&app, "/api/connectors/bitbucket/disconnect", &op).await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["connection"]["connected"], false);

    let (status, inv_after_a) = get(&app, "/api/connectors/inventory", &op).await;
    assert_eq!(status, StatusCode::OK);
    let bb_inv = inv_after_a["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "bitbucket")
        .unwrap();
    assert_eq!(bb_inv["collection"], "disconnected");
    assert_eq!(bb_inv["health"], "disconnected");
    assert_ne!(bb_inv["disconnected"], Value::Null);

    // Manual runs, retrospective approvals (325-38), and due schedules are all blocked while disconnected.
    let (status, _) = post_empty(&app, "/api/connectors/bitbucket/runs", &op).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/retrospective-approvals",
        &op,
        json!({
            "repositoryUuid": REPO_CORE_UUID,
            "pullRequestId": 101,
            "approverBitbucketUuid": USER_BEN_UUID,
            "reason": "Blocked while disconnected"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!super::run_due_once(&pool, &config).await.unwrap());

    // Reconnecting via POST /connect clears connector_inventory.disconnected_at (325-2).
    let (status, reconnected) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake.origin.as_str(),
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(reconnected["connection"]["connected"], true);

    let (status, inv_reconnected) = get(&app, "/api/connectors/inventory", &op).await;
    assert_eq!(status, StatusCode::OK);
    let bb_inv = inv_reconnected["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "bitbucket")
        .unwrap();
    assert_eq!(bb_inv["collection"], "connected");
    assert_eq!(bb_inv["disconnected"], Value::Null);

    // Path B: Central inventory disconnect wipes sealed_token, stops schedule, and blocks runs.
    let (status, inv_disc) =
        post_empty(&app, "/api/connectors/inventory/bitbucket/disconnect", &op).await;
    assert_eq!(status, StatusCode::OK, "{inv_disc}");
    assert_eq!(inv_disc["connector"]["collection"], "disconnected");

    let (sealed, schedule_enabled): (Option<Vec<u8>>, bool) = sqlx::query_as(
        "SELECT sealed_token, schedule_enabled FROM bitbucket_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        sealed.is_none(),
        "inventory disconnect must wipe sealed_token"
    );
    assert!(!schedule_enabled, "inventory disconnect must stop schedule");

    let (status, view_after_inv) = get(&app, "/api/connectors/bitbucket", &op).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view_after_inv["connection"]["connected"], false);

    let (status, _) = post_empty(&app, "/api/connectors/bitbucket/runs", &op).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!super::run_due_once(&pool, &config).await.unwrap());

    // Even if bitbucket_connections looks active & due, an inventory disconnect blocks claim_due!
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake.origin.as_str(),
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "UPDATE bitbucket_connections SET next_due_at = statement_timestamp() - interval '1 hour'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE connector_inventory
         SET disconnected_at = statement_timestamp(), disconnected_by_member_id = 'op-disc'
         WHERE workspace_id = $1 AND provider = 'bitbucket'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        !super::run_due_once(&pool, &config).await.unwrap(),
        "claim_due must skip inventory-disconnected rows"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bitbucket_workspace_switch_refused_while_connected_and_purges_after_disconnect() {
    let pool = database().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(&dir, "token", TEST_TOKEN);
    let workspace = access::random_token().unwrap();
    let config = Config::fixture(&workspace, token_file);
    let app = router(&pool, false, Some(config));
    let op = sign_in(&pool, &app, &workspace, "op-switch", Role::Operator).await;

    let fake = FakeBitbucket::start().await;
    let contoso_repo = "{66666666-6666-6666-6666-666666666666}";
    fake.seed_workspace("contoso", "Contoso Corp", contoso_repo, "billing");

    // Connect northwind, select core-api, record manual evidence & retrospective approval, and run.
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake.origin.as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        &format!(
            "/api/connectors/bitbucket/repositories/{}",
            encode_uuid(REPO_CORE_UUID)
        ),
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/retrospective-approvals",
        &op,
        json!({
            "repositoryUuid": REPO_CORE_UUID,
            "pullRequestId": 101,
            "approverBitbucketUuid": USER_BEN_UUID,
            "reason": "Northwind emergency approval"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/manual-evidence",
        &op,
        json!({
            "ruleId": "bitbucket-workspace-2fa-required",
            "targetId": TEST_BB_WORKSPACE,
            "title": "Northwind 2SV screenshot",
            "evidenceDate": Utc::now().date_naive().to_string(),
            "custodianRef": "northwind-2sv",
            "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "outcome": "passed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_empty(&app, "/api/connectors/bitbucket/runs", &op).await;
    assert_eq!(status, StatusCode::OK);

    let historical_runs_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bitbucket_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let historical_checks_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM connector_check_records WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(historical_runs_before, 1);
    assert!(historical_checks_before > 0);

    // Attempting to connect to `contoso` while still connected to `northwind` returns 409 naming BOTH (325-5).
    let (status, conflict) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op,
        json!({
            "bbWorkspace": "contoso",
            "apiBaseUrl": fake.origin.as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["currentWorkspace"], "northwind");
    assert_eq!(conflict["requestedWorkspace"], "contoso");
    assert!(conflict.to_string().contains("northwind"));
    assert!(conflict.to_string().contains("contoso"));

    // Disconnect first, then connect to `contoso`: purges old workspace state, keeps historical runs/checks!
    let (status, _) = post_empty(&app, "/api/connectors/bitbucket/disconnect", &op).await;
    assert_eq!(status, StatusCode::OK);
    let (status, switched) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op,
        json!({
            "bbWorkspace": "contoso",
            "apiBaseUrl": fake.origin.as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{switched}");
    assert_eq!(switched["connection"]["bbWorkspace"], "contoso");
    assert_eq!(switched["repositories"].as_array().unwrap().len(), 1);
    assert_eq!(switched["repositories"][0]["repositoryUuid"], contoso_repo);

    for table in [
        "bitbucket_pr_checkpoints",
        "bitbucket_open_emergency_prs",
        "bitbucket_manual_evidence",
        "bitbucket_retrospective_approvals",
    ] {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {table} WHERE workspace_id = $1"
        ))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "{table} must be purged on workspace switch");
    }

    let historical_runs_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM bitbucket_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let historical_checks_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM connector_check_records WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(historical_runs_after, historical_runs_before);
    assert_eq!(historical_checks_after, historical_checks_before);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bitbucket_runs_schedule_checkpointing_retrospective_approvals_and_manual_lease() {
    let pool = database().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(&dir, "token", TEST_TOKEN);
    let workspace = access::random_token().unwrap();
    let config = Config::fixture(&workspace, token_file);
    let app = router(&pool, false, Some(config.clone()));
    let op = sign_in(&pool, &app, &workspace, "op-run", Role::Operator).await;
    configure_merged_pr_settings(&pool, &workspace, "op-run").await;

    let fake = FakeBitbucket::start().await;
    let now = Utc::now();
    let merged_at = (now - TimeDelta::hours(2)).to_rfc3339();
    let opened_at = (now - TimeDelta::hours(3)).to_rfc3339();
    fake.set(
        "/2.0/repositories/northwind/core-api/pullrequests?state=MERGED&pagelen=50",
        Page::ok(json!({
            "values": [
                {
                    "id": 301,
                    "title": "[EMERGENCY] Hotfix payment webhook",
                    "updated_on": merged_at,
                    "destination": {"branch": {"name": "main"}}
                }
            ]
        })),
    );
    fake.set(
        "/2.0/repositories/northwind/core-api/pullrequests/301",
        Page::ok(json!({
            "id": 301,
            "title": "[EMERGENCY] Hotfix payment webhook",
            "state": "MERGED",
            "author": {"uuid": USER_ANA_UUID, "display_name": "Ana Silva"},
            "destination": {"branch": {"name": "main"}, "commit": {"hash": "111111111111"}},
            "merge_commit": {"hash": "ffffffffffff"},
            "created_on": opened_at,
            "updated_on": merged_at,
            "participants": []
        })),
    );
    fake.set(
        "/2.0/repositories/northwind/core-api/pullrequests/301/activity?pagelen=50",
        Page::ok(json!({
            "values": [
                {
                    "update": {
                        "date": opened_at,
                        "state": "OPEN",
                        "title": "[EMERGENCY] Hotfix payment webhook",
                        "author": {"uuid": USER_ANA_UUID},
                        "source": {"commit": {"hash": "1111aaaa"}, "branch": {"name": "hotfix"}},
                        "destination": {"commit": {"hash": "111111111111"}, "branch": {"name": "main"}}
                    }
                },
                {
                    "update": {
                        "date": merged_at,
                        "state": "MERGED",
                        "title": "[EMERGENCY] Hotfix payment webhook",
                        "author": {"uuid": USER_ANA_UUID},
                        "source": {"commit": {"hash": "1111aaaa"}, "branch": {"name": "hotfix"}},
                        "destination": {"commit": {"hash": "111111111111"}, "branch": {"name": "main"}}
                    }
                }
            ]
        })),
    );

    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake.origin.as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        &format!(
            "/api/connectors/bitbucket/repositories/{}",
            encode_uuid(REPO_CORE_UUID)
        ),
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Configure schedule via POST /schedule.
    let (status, sched) = post_json(
        &app,
        "/api/connectors/bitbucket/schedule",
        &op,
        json!({"intervalHours": 12, "scheduleEnabled": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sched}");
    assert_eq!(sched["connection"]["intervalHours"], 12);
    assert_eq!(sched["connection"]["scheduleEnabled"], true);

    // Run 1: records checkpoint using started_at, retains open emergency PR #301, replays receipt.
    let (status, run1) = post_empty(&app, "/api/connectors/bitbucket/runs", &op).await;
    assert_eq!(status, StatusCode::OK, "{run1}");
    assert_eq!(run1["latestRun"]["complete"], true);
    assert!(!run1.to_string().contains(TEST_TOKEN));

    let checkpoint_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bitbucket_pr_checkpoints WHERE workspace_id = $1 AND repository_uuid = $2",
    )
    .bind(&workspace)
    .bind(REPO_CORE_UUID)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(checkpoint_count, 1);

    let open_em_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bitbucket_open_emergency_prs WHERE workspace_id = $1 AND pull_request_id = 301",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open_em_count, 1);

    let receipt_json: Value = sqlx::query_scalar(
        "SELECT receipt FROM bitbucket_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!receipt_json.to_string().contains(TEST_TOKEN));
    let receipt: RunReceipt = serde_json::from_value(receipt_json).unwrap();
    receipt.replay().unwrap();

    // Retrospective approval rejects client-supplied `approvedAt` (325-3).
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/retrospective-approvals",
        &op,
        json!({
            "repositoryUuid": REPO_CORE_UUID,
            "pullRequestId": 301,
            "approverBitbucketUuid": USER_BEN_UUID,
            "approvedAt": "2020-01-01T00:00:00Z",
            "reason": "Attempted backdate"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Record valid retrospective approval (stamped server-side) and refuse duplicate overwrite (409).
    let (status, retro) = post_json(
        &app,
        "/api/connectors/bitbucket/retrospective-approvals",
        &op,
        json!({
            "repositoryUuid": REPO_CORE_UUID,
            "pullRequestId": 301,
            "approverBitbucketUuid": USER_BEN_UUID,
            "reason": "Independent post-incident review complete"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retro}");
    assert_eq!(retro["approverBitbucketUuid"], USER_BEN_UUID);

    let (status, dup) = post_json(
        &app,
        "/api/connectors/bitbucket/retrospective-approvals",
        &op,
        json!({
            "repositoryUuid": REPO_CORE_UUID,
            "pullRequestId": 301,
            "approverBitbucketUuid": USER_ANA_UUID,
            "reason": "Attempted overwrite"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{dup}");
    assert_eq!(dup["error"], "retrospective_approval_already_recorded");

    // Run 2: windowed query uses checkpoint, retained emergency PR #301 passes and is cleared!
    fake.clear_requests();
    let (status, run2) = post_empty(&app, "/api/connectors/bitbucket/runs", &op).await;
    assert_eq!(status, StatusCode::OK, "{run2}");
    assert!(
        fake.requests()
            .iter()
            .any(|r| r.contains("/pullrequests?") && r.contains("updated_on+%3E%3D+")),
        "second run must pass checkpoint window_from in BBQL q: {:?}",
        fake.requests()
    );
    let pr_check = run2["latestRun"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["ruleId"] == "bitbucket-merged-pr-approved" && c["targetId"] == REPO_CORE_UUID)
        .unwrap();
    assert_eq!(pr_check["outcome"], "passed");

    let open_em_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bitbucket_open_emergency_prs WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open_em_after, 0);

    // Active run lease blocks overlapping manual POST /runs with 409 (325-32).
    sqlx::query(
        "UPDATE bitbucket_connections SET lease_until = statement_timestamp() + interval '5 minutes'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, busy) = post_empty(&app, "/api/connectors/bitbucket/runs", &op).await;
    assert_eq!(status, StatusCode::CONFLICT, "{busy}");
    assert_eq!(busy["error"], "bitbucket_run_in_progress");

    // Clear lease and make schedule due -> scheduled `run_due_once` executes cleanly.
    sqlx::query(
        "UPDATE bitbucket_connections
         SET lease_until = NULL, next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    assert!(super::run_due_once(&pool, &config).await.unwrap());
    let trigger: String = sqlx::query_scalar(
        "SELECT trigger FROM bitbucket_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(trigger, "scheduled");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bitbucket_manual_evidence_validates_digest_pins_version_and_isolates_documents() {
    let pool = database().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(&dir, "token", TEST_TOKEN);
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    let config_a = Config::fixture(&ws_a, token_file);
    let app = router(&pool, false, Some(config_a));
    let op_a = sign_in(&pool, &app, &ws_a, "op-ev-a", Role::Operator).await;
    let _op_b = sign_in(&pool, &app, &ws_b, "op-ev-b", Role::Operator).await;
    let fake = FakeBitbucket::start().await;

    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/connect",
        &op_a,
        json!({
            "bbWorkspace": TEST_BB_WORKSPACE,
            "apiBaseUrl": fake.origin.as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Seed an evidence document with 2 versions in Workspace A and 1 document in Workspace B.
    let digest_v1 = "1111111111111111111111111111111111111111111111111111111111111111";
    let digest_v2 = "2222222222222222222222222222222222222222222222222222222222222222";
    let digest_b = "3333333333333333333333333333333333333333333333333333333333333333";

    let doc_a: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
             (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Branch restriction screenshot', 'internal', 'op-ev-a', 'op-ev-a', 'req-a-1')
         RETURNING id",
    )
    .bind(&ws_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    for (ver, dig, req) in [(1i32, digest_v1, "req-v1"), (2i32, digest_v2, "req-v2")] {
        sqlx::query(
            "INSERT INTO evidence_document_versions
                 (workspace_id, document_id, version, content_digest, size_bytes, content_type,
                  file_name, uploaded_by_member_id, request_id)
             VALUES ($1, $2, $3, $4, 1024, 'image/png', 'shot.png', 'op-ev-a', $5)",
        )
        .bind(&ws_a)
        .bind(doc_a)
        .bind(ver)
        .bind(dig)
        .bind(req)
        .execute(&pool)
        .await
        .unwrap();
    }

    let doc_b: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
             (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Other workspace doc', 'internal', 'op-ev-b', 'op-ev-b', 'req-b-1')
         RETURNING id",
    )
    .bind(&ws_b)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
             (workspace_id, document_id, version, content_digest, size_bytes, content_type,
              file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 1024, 'image/png', 'other.png', 'op-ev-b', 'req-bv1')",
    )
    .bind(&ws_b)
    .bind(doc_b)
    .bind(digest_b)
    .execute(&pool)
    .await
    .unwrap();

    let today = Utc::now().date_naive().to_string();

    // 1. Malformed digest refused with 400 (325-33).
    for bad in [
        "not-a-digest",
        "sha256:1234",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        digest_v1,
    ] {
        let (status, _) = post_json(
            &app,
            "/api/connectors/bitbucket/manual-evidence",
            &op_a,
            json!({
                "ruleId": "bitbucket-production-branch-restricted",
                "targetId": REPO_CORE_UUID,
                "productionBranch": "main",
                "title": "Bad digest",
                "evidenceDate": today,
                "custodianRef": "ref",
                "digest": bad,
                "outcome": "passed"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "bad digest {bad}");
    }

    // 2. Linked evidenceDocumentId without digest pins latest version (v2) and derives digest!
    let (status, pinned) = post_json(
        &app,
        "/api/connectors/bitbucket/manual-evidence",
        &op_a,
        json!({
            "ruleId": "bitbucket-production-branch-restricted",
            "targetId": REPO_CORE_UUID,
            "productionBranch": "main",
            "evidenceDocumentId": doc_a,
            "title": "Pinned screenshot",
            "evidenceDate": today,
            "custodianRef": format!("doc:{doc_a}"),
            "outcome": "passed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pinned}");
    assert_eq!(pinned["evidenceDocumentId"], doc_a);
    assert_eq!(pinned["evidenceDocumentVersion"], 2);
    assert_eq!(pinned["digest"], format!("sha256:{digest_v2}"));

    // 3. Explicit version 1 with mismatched digest is refused with 400!
    let (status, _) = post_json(
        &app,
        "/api/connectors/bitbucket/manual-evidence",
        &op_a,
        json!({
            "ruleId": "bitbucket-production-branch-restricted",
            "targetId": REPO_CORE_UUID,
            "productionBranch": "main",
            "evidenceDocumentId": doc_a,
            "evidenceDocumentVersion": 1,
            "title": "Mismatched digest",
            "evidenceDate": today,
            "custodianRef": format!("doc:{doc_a}"),
            "digest": format!("sha256:{digest_v2}"),
            "outcome": "passed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 4. Cross-workspace evidenceDocumentId vs nonexistent document ID -> byte-identical 404 (325-40).
    let (status_cross, bytes_cross) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/bitbucket/manual-evidence",
        Some(&op_a),
        Some(json!({
            "ruleId": "bitbucket-production-branch-restricted",
            "targetId": REPO_CORE_UUID,
            "productionBranch": "main",
            "evidenceDocumentId": doc_b,
            "title": "Cross workspace doc",
            "evidenceDate": today,
            "custodianRef": "cross",
            "outcome": "passed"
        })),
    )
    .await;
    let (status_missing, bytes_missing) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/bitbucket/manual-evidence",
        Some(&op_a),
        Some(json!({
            "ruleId": "bitbucket-production-branch-restricted",
            "targetId": REPO_CORE_UUID,
            "productionBranch": "main",
            "evidenceDocumentId": 999_999_999i64,
            "title": "Missing doc",
            "evidenceDate": today,
            "custodianRef": "missing",
            "outcome": "passed"
        })),
    )
    .await;
    assert_eq!(status_cross, StatusCode::NOT_FOUND);
    assert_eq!(status_missing, StatusCode::NOT_FOUND);
    assert_eq!(bytes_cross, bytes_missing);
}
