//! DB-backed router and end-to-end collection tests for the Azure DevOps Services connector:
//! role 403 refusal matrix, unauthenticated 401, public-demo 404, cross-workspace 404
//! byte-identical isolation, operator-configured credential files & secretless managed identity,
//! unified inventory/provider disconnect & leases, different-org conflict & purge, per-repo PR
//! checkpointing & open emergency PR carry-forward, server-stamped immutable retrospective
//! approvals, AdvSec enablement fallback & GHAS/SP-auditing health semantics, mid-run 401
//! short-circuit, error propagation, secret non-leakage, and offline receipt replay.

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
use chrono::{DateTime, Duration, Utc};
use open_compliance_connectors::{
    connector_contract::Outcome,
    test_settings::{self, Change, Refusal, TestParameterValue},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, Failure, RunError, Trigger,
    auth::AuthKind,
    rules::{self, pr_approval},
    store,
    test_support::{FakeAdo, ScriptedResponse, TEST_CLIENT_ID, TEST_TENANT_ID},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    test_catalog::tests::{database, get, sign_in},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const ALICE_GUID: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_GUID: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const CAROL_GUID: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";
const MIN_APPROVAL_POLICY_GUID: &str = "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd";

struct TempSecretFile(PathBuf);

impl TempSecretFile {
    fn create(contents: &str) -> Self {
        let token = access::random_token().unwrap();
        let path = std::env::temp_dir().join(format!("open-compliance-ado-test-{token}.txt"));
        fs::write(&path, contents).unwrap();
        Self(path)
    }

    fn path(&self) -> PathBuf {
        self.0.clone()
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn router(pool: &PgPool, demo: bool, config: Option<Arc<Config>>) -> Router {
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, demo, demo).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("/nonexistent"),
    );
    match config {
        Some(cfg) => app.layer(Extension(cfg)),
        None => app,
    }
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

async fn post_empty(app: &Router, path: &str, cookie: &str) -> (StatusCode, Value) {
    let (status, bytes) = send_raw(app, Method::POST, path, Some(cookie), None).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_router_enforces_roles_demo_mode_and_auth() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let secret_file = TempSecretFile::create("pat-role-test-secret");
    let cfg = Config::fixture_file(&workspace, AuthKind::Pat, secret_file.path());
    let app = router(&pool, false, Some(cfg.clone()));
    let demo_app = router(&pool, true, Some(cfg));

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
async fn azure_devops_credentials_isolation_access_view_repoless_projects_and_secretless_mi() {
    let pool = database().await;
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    let secret = "ado-router-pat-secret-never-leak-7741";
    let pat_file = TempSecretFile::create(secret);
    let cfg_a = Config::fixture_file(&ws_a, AuthKind::Pat, pat_file.path());
    let app = router(&pool, false, Some(cfg_a));
    let op_a = sign_in(&pool, &app, &ws_a, "op-a", Role::Operator).await;
    let op_b = sign_in(&pool, &app, &ws_b, "op-b", Role::Operator).await;

    let fake = FakeAdo::start().await;
    let repo_id = "11111111-2222-3333-4444-555555555555";

    // Body carrying raw `secret` or `authKind` MUST be refused with 400 and never stored (325-1)!
    for bad_body in [
        json!({"organization": "northwind", "secret": "raw-body-secret", "apiBaseUrl": fake.origin.as_str()}),
        json!({"organization": "northwind", "authKind": "entra_managed_identity", "apiBaseUrl": fake.origin.as_str()}),
        json!({"organization": "northwind", "auditingPolicyConfirmed": "on", "apiBaseUrl": fake.origin.as_str()}),
    ] {
        let (status, err) = post_json(
            &app,
            "/api/connectors/azure-devops/connect",
            &op_a,
            bad_body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    }
    let stored_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM azure_devops_connections WHERE workspace_id = $1")
            .bind(&ws_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_rows, 0);

    // Upstream Azure DevOps 403 maps to 409 Conflict (never OC 403 Forbidden).
    fake.set_path(
        "/northwind/_apis/projects",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    let (status, forbidden_err) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op_a,
        json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{forbidden_err}");
    assert_eq!(forbidden_err["error"], "missing_permission");

    // Two projects: Core (has repo) and Docs (repo-less project -> persisted for 325-17!)
    fake.set_path(
        "/northwind/_apis/projects",
        ScriptedResponse::ok_json(json!({
            "value": [
                {"id": "proj-1", "name": "Core", "visibility": "private", "state": "wellFormed"},
                {"id": "proj-docs", "name": "Docs", "visibility": "private", "state": "wellFormed"}
            ]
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
    fake.set_path(
        "/northwind/Docs/_apis/git/repositories",
        ScriptedResponse::ok_json(json!({"value": []})),
    );

    let (status, connected) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op_a,
        json!({
            "organization": "northwind",
            "apiBaseUrl": fake.origin.as_str(),
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert!(!connected.to_string().contains(secret));
    assert_eq!(connected["access"]["workspaceId"], ws_a);
    assert_eq!(connected["configured"], true);
    assert_eq!(connected["configuredAuthKind"], "pat");
    assert_eq!(connected["connection"]["organization"], "northwind");
    assert_eq!(connected["repositories"].as_array().unwrap().len(), 1);

    // Repo-less project "Docs" is persisted in azure_devops_projects (325-17)!
    let persisted_projects: Vec<String> = sqlx::query_scalar(
        "SELECT project_id FROM azure_devops_projects WHERE workspace_id = $1 AND accessible ORDER BY project_id",
    )
    .bind(&ws_a)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(persisted_projects, vec!["proj-1", "proj-docs"]);

    let sealed: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT sealed_secret FROM azure_devops_connections WHERE workspace_id = $1",
    )
    .bind(&ws_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    let sealed = sealed.expect("sealed_secret stored");
    assert!(!sealed.windows(secret.len()).any(|w| w == secret.as_bytes()));

    // Workspace B sees access: Member, configured: false, connection: null, and byte-identical 404s.
    let (status, view_b) = get(&app, "/api/connectors/azure-devops", &op_b).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view_b["access"]["workspaceId"], ws_b);
    assert_eq!(view_b["configured"], false);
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
        Some(decision_body),
    )
    .await;
    assert_eq!(status_cross, StatusCode::NOT_FOUND);
    assert_eq!(status_missing, StatusCode::NOT_FOUND);
    assert_eq!(bytes_cross, bytes_missing);

    let (status, _) = post_empty(&app, "/api/connectors/azure-devops/disconnect", &op_b).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/schedule",
        &op_b,
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Secretless Managed Identity works with seal: None AND refuses request-supplied clientId (325-1)!
    let ws_mi = access::random_token().unwrap();
    let cfg_mi = Config::fixture_managed_identity(&ws_mi, Some(TEST_CLIENT_ID.to_owned()));
    assert!(cfg_mi.seal().is_none());
    let mi_app = router(&pool, false, Some(cfg_mi.clone()));
    let op_mi = sign_in(&pool, &mi_app, &ws_mi, "op-mi", Role::Operator).await;

    let (status, err) = post_json(
        &mi_app,
        "/api/connectors/azure-devops/connect",
        &op_mi,
        json!({
            "organization": "northwind",
            "clientId": TEST_CLIENT_ID,
            "apiBaseUrl": fake.origin.as_str(),
            "tokenEndpointUrl": fake.imds_token_url().as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "managed_identity_config_is_operator_only");

    let (status, mi_connected) = post_json(
        &mi_app,
        "/api/connectors/azure-devops/connect",
        &op_mi,
        json!({
            "organization": "northwind",
            "apiBaseUrl": fake.origin.as_str(),
            "tokenEndpointUrl": fake.imds_token_url().as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mi_connected}");
    assert_eq!(
        mi_connected["connection"]["authKind"],
        "entra_managed_identity"
    );
    assert_eq!(mi_connected["connection"]["clientId"], TEST_CLIENT_ID);

    // Run secretless MI collection directly (no TokenSeal required!).
    let claim = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws_mi).await.unwrap().unwrap()
    };
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    fake.set_path(
        "/northwind/_apis/graph/groups",
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    fake.set_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::ok_json(json!({"items": [], "totalCount": 0})),
    );
    super::run(&pool, &cfg_mi, &claim, Trigger::Manual, Some("op-mi"))
        .await
        .expect("secretless managed identity run succeeds without TokenSeal");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_unified_disconnect_inventory_leases_and_different_org_purge() {
    let pool = database().await;
    let ws = access::random_token().unwrap();
    let pat_file = TempSecretFile::create("pat-disconnect-and-switch-secret");
    let cfg = Config::fixture_file(&ws, AuthKind::Pat, pat_file.path());
    let app = router(&pool, false, Some(cfg.clone()));
    let op = sign_in(&pool, &app, &ws, "op-ado", Role::Operator).await;

    let fake = FakeAdo::start().await;
    let repo_id = "11111111-2222-3333-4444-555555555555";
    fake.set_path(
        "/northwind/_apis/projects",
        ScriptedResponse::ok_json(json!({
            "value": [{"id": "proj-1", "name": "Core", "visibility": "private", "state": "wellFormed"}]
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
    fake.set_path(
        "/fabrikam/_apis/projects",
        ScriptedResponse::ok_json(json!({
            "value": [{"id": "proj-fab", "name": "Platform", "visibility": "private", "state": "wellFormed"}]
        })),
    );
    fake.set_path(
        "/fabrikam/Platform/_apis/git/repositories",
        ScriptedResponse::ok_json(json!({"value": []})),
    );

    // Connect northwind with schedule enabled.
    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({
            "organization": "northwind",
            "apiBaseUrl": fake.origin.as_str(),
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 325-5: connecting a different org while connected returns 409 naming BOTH orgs!
    let (status, conflict) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({"organization": "fabrikam", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "different_organization_connected");
    assert_eq!(conflict["connectedOrganization"], "northwind");
    assert_eq!(conflict["requestedOrganization"], "fabrikam");
    assert!(conflict["message"].as_str().unwrap().contains("northwind"));
    assert!(conflict["message"].as_str().unwrap().contains("fabrikam"));

    // Seed repository decision, retrospective approval, checkpoint, and historical run for northwind.
    let (status, _) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo_id}"),
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/retrospective-approvals",
        &op,
        json!({
            "repositoryId": repo_id,
            "pullRequestId": 50,
            "approverAdoId": CAROL_GUID,
            "reason": "Emergency fix"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Verify claim_fence bumps on every claim (325-2).
    let (fence_1, fence_2) = {
        let mut conn = pool.acquire().await.unwrap();
        let c1 = store::claim_now(&mut conn, &ws).await.unwrap().unwrap();
        store::release_lease(&mut conn, &c1).await.unwrap();
        let c2 = store::claim_now(&mut conn, &ws).await.unwrap().unwrap();
        store::release_lease(&mut conn, &c2).await.unwrap();
        (c1.claim_fence, c2.claim_fence)
    };
    assert!(
        fence_2 > fence_1,
        "claim_fence must bump on every claim ({fence_1} -> {fence_2})"
    );

    // Record a run & checkpoint so we can verify historical runs survive org switch.
    fake.set_path(
        "/northwind/Core/_apis/git/repositories/11111111-2222-3333-4444-555555555555/pullrequests",
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    fake.set_path(
        "/northwind/Core/_apis/git/policy/configurations",
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({"decoratedAuditLogEntries": [], "hasMore": false})),
    );
    fake.set_path(
        "/northwind/_apis/graph/groups",
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    fake.set_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::ok_json(json!({"items": [], "totalCount": 0})),
    );
    let claim_before_disconnect = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    super::run(
        &pool,
        &cfg,
        &claim_before_disconnect,
        Trigger::Manual,
        Some("op-ado"),
    )
    .await
    .unwrap();

    // Disconnect via per-provider endpoint -> BOTH provider & inventory disconnected (325-2)!
    let (status, disc) = post_empty(&app, "/api/connectors/azure-devops/disconnect", &op).await;
    assert_eq!(status, StatusCode::OK, "{disc}");
    assert_eq!(disc["connection"]["disconnected"], true);

    let (status, inv) = get(&app, "/api/connectors/inventory", &op).await;
    assert_eq!(status, StatusCode::OK);
    let ado_inv = inv["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "azure_devops")
        .expect("azure_devops listed in inventory");
    assert_eq!(ado_inv["collection"], "disconnected");

    // Due schedule skips disconnected row, /schedule returns 409, /retrospective-approvals returns 409 (325-2, 325-38, 325-44).
    {
        let mut conn = pool.acquire().await.unwrap();
        assert!(store::claim_due(&mut conn, &ws).await.unwrap().is_none());
    }
    let (status, sched_err) = post_json(
        &app,
        "/api/connectors/azure-devops/schedule",
        &op,
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{sched_err}");
    assert_eq!(sched_err["error"], "connector_disconnected");

    let (status, retro_err) = post_json(
        &app,
        "/api/connectors/azure-devops/retrospective-approvals",
        &op,
        json!({
            "repositoryId": repo_id,
            "pullRequestId": 51,
            "approverAdoId": CAROL_GUID,
            "reason": "Blocked while disconnected"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{retro_err}");
    assert_eq!(retro_err["error"], "connector_disconnected");

    // Reconnect same org -> clears connector_inventory.disconnected_at (325-2)!
    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, inv_reconnected) = get(&app, "/api/connectors/inventory", &op).await;
    assert_eq!(status, StatusCode::OK);
    let ado_inv2 = inv_reconnected["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "azure_devops")
        .unwrap();
    assert_eq!(ado_inv2["collection"], "connected");

    // Disconnect via INVENTORY endpoint -> wipes sealed_secret & disconnects ADO row too (325-2)!
    let (status, inv_disc) = post_empty(
        &app,
        "/api/connectors/inventory/azure_devops/disconnect",
        &op,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inv_disc}");
    assert_eq!(inv_disc["connector"]["collection"], "disconnected");
    let (status, ado_view) = get(&app, "/api/connectors/azure-devops", &op).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ado_view["connection"]["disconnected"], true);
    let wiped: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT sealed_secret FROM azure_devops_connections WHERE workspace_id = $1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(wiped.is_none());

    // After disconnect, connecting DIFFERENT org (fabrikam) purges old org's tables while
    // preserving historical checks and runs (325-5)!
    let runs_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM azure_devops_runs WHERE workspace_id = $1")
            .bind(&ws)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_before, 1);

    let (status, switched) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({"organization": "fabrikam", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{switched}");
    assert_eq!(switched["connection"]["organization"], "fabrikam");
    assert!(switched["repositories"].as_array().unwrap().is_empty());

    let retro_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_retrospective_approvals WHERE workspace_id = $1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    let checkpoints_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_pr_checkpoints WHERE workspace_id = $1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    let projects_after: Vec<String> =
        sqlx::query_scalar("SELECT project_id FROM azure_devops_projects WHERE workspace_id = $1")
            .bind(&ws)
            .fetch_all(&pool)
            .await
            .unwrap();
    let runs_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM azure_devops_runs WHERE workspace_id = $1")
            .bind(&ws)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(retro_after, 0, "old org retrospective approvals purged");
    assert_eq!(checkpoints_after, 0, "old org PR checkpoints purged");
    assert_eq!(projects_after, vec!["proj-fab"]);
    assert_eq!(runs_after, runs_before, "historical runs preserved");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_end_to_end_run_checkpoints_emergency_carry_forward_health_and_errors() {
    let pool = database().await;
    let ws = access::random_token().unwrap();
    let sp_secret = "sp-client-secret-never-leak-5520";
    let secret_file = TempSecretFile::create(sp_secret);
    let cfg = Config::fixture_file(&ws, AuthKind::EntraClientSecret, secret_file.path());
    let app = router(&pool, false, Some(cfg.clone()));
    let op = sign_in(&pool, &app, &ws, "op-run", Role::Operator).await;

    // Verify 325-22 vendor range bounds on minimum_approver_count (0 rejected, >= 1 accepted)
    {
        let mut conn = pool.acquire().await.unwrap();
        let refusal = test_settings::change(
            &mut conn,
            &ws,
            rules::MIN_REVIEWERS_POLICY.id,
            &rules::PARAM_MIN_REVIEWERS_RANGE,
            Change::Operator {
                value: TestParameterValue::Range { min: 0, max: 2 },
            },
            "op-run",
        )
        .await
        .unwrap();
        assert_eq!(
            refusal,
            Err(Refusal::OutOfVendorRange("invalid_minimum_approver_count"))
        );

        // Configure operator settings needed for the run
        for (rule_id, param, value) in [
            (
                pr_approval::RULE.id,
                &pr_approval::PARAM_EMERGENCY_LABEL,
                TestParameterValue::Label {
                    label: "emergency".to_owned(),
                },
            ),
            (
                pr_approval::RULE.id,
                &pr_approval::PARAM_RETRO_DAYS,
                TestParameterValue::Days { days: 2 },
            ),
            (
                rules::MIN_REVIEWERS_POLICY.id,
                &rules::PARAM_MIN_REVIEWERS_RANGE,
                TestParameterValue::Range { min: 1, max: 3 },
            ),
            (
                rules::COLLECTION_ADMINS_APPROVED.id,
                &rules::PARAM_APPROVED_COLLECTION_ADMINS,
                TestParameterValue::Names {
                    names: vec!["alice@northwind.example".to_owned()],
                },
            ),
            (
                rules::ADVSEC_SCANNING_ENABLED.id,
                &rules::PARAM_ADVSEC_REQUIRED_PRODUCTS,
                TestParameterValue::Names {
                    names: vec!["code_security".to_owned(), "secret_protection".to_owned()],
                },
            ),
        ] {
            test_settings::change(
                &mut conn,
                &ws,
                rule_id,
                param,
                Change::Operator { value },
                "op-run",
            )
            .await
            .unwrap()
            .expect("valid test setting saved");
        }
    }

    let fake = FakeAdo::start().await;
    let repo1 = "11111111-1111-1111-1111-111111111111";
    let repo2 = "22222222-2222-2222-2222-222222222222";
    let now = Utc::now();

    fake.set_path(
        "/northwind/_apis/projects",
        ScriptedResponse::ok_json(json!({
            "value": [{"id": "proj-1", "name": "Core", "visibility": "private", "state": "wellFormed"}]
        })),
    );
    fake.set_path(
        "/northwind/Core/_apis/git/repositories",
        ScriptedResponse::ok_json(json!({
            "value": [
                {
                    "id": repo1,
                    "name": "payments-api",
                    "project": {"id": "proj-1", "name": "Core"},
                    "defaultBranch": "refs/heads/main",
                    "isDisabled": false
                },
                {
                    "id": repo2,
                    "name": "billing-worker",
                    "project": {"id": "proj-1", "name": "Core"},
                    "defaultBranch": "refs/heads/main",
                    "isDisabled": false
                }
            ]
        })),
    );

    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({
            "organization": "northwind",
            "tenantId": TEST_TENANT_ID,
            "clientId": TEST_CLIENT_ID,
            "apiBaseUrl": fake.origin.as_str(),
            "tokenEndpointUrl": fake.entra_token_url().as_str()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for repo in [repo1, repo2] {
        let (status, _) = post_json(
            &app,
            &format!("/api/connectors/azure-devops/repositories/{repo}"),
            &op,
            json!({"decision": "selected", "productionBranch": "main"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // Script Run 1:
    // - Repo 1 has approved PR #10 and open emergency PR #11 (closed 1h ago, inside 2-day window)
    // - Repo 2 has no PRs
    // - Auditing returns 403 under Entra SP -> check has coverage gap, runs.complete stays true (325-18)!
    // - Project AdvSec enablement returns 403, per-repo fallback returns 404 (OutOfLicence preserved &
    //   project enablement queried ONCE across both repos -> 325-27 & 325-18)!
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
        ScriptedResponse::ok_json(json!({
            "value": [
                {
                    "pullRequestId": 10,
                    "title": "Normal change",
                    "status": "completed",
                    "createdBy": {"id": ALICE_GUID, "uniqueName": "alice@northwind.example"},
                    "closedDate": (now - Duration::hours(2)).to_rfc3339(),
                    "targetRefName": "refs/heads/main",
                    "completionOptions": {"bypassPolicy": false},
                    "reviewers": [{"id": BOB_GUID, "vote": 10, "isContainer": false, "hasDeclined": false, "votedFor": null}]
                },
                {
                    "pullRequestId": 11,
                    "title": "Emergency hotfix",
                    "status": "completed",
                    "createdBy": {"id": ALICE_GUID, "uniqueName": "alice@northwind.example"},
                    "closedDate": (now - Duration::hours(1)).to_rfc3339(),
                    "targetRefName": "refs/heads/main",
                    "completionOptions": {"bypassPolicy": true, "bypassReason": "Incident"},
                    "reviewers": []
                }
            ]
        })),
    );
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests/11/labels"),
        ScriptedResponse::ok_json(json!({"value": [{"name": "emergency", "active": true}]})),
    );
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo2}/pullrequests"),
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    fake.set_path(
        "/northwind/Core/_apis/git/policy/configurations",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "id": 1,
                "isEnabled": true,
                "isBlocking": true,
                "isDeleted": false,
                "type": {"id": MIN_APPROVAL_POLICY_GUID},
                "settings": {"minimumApproverCount": 2, "creatorVoteCounts": false}
            }]
        })),
    );
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    fake.set_path(
        "/northwind/_apis/graph/groups",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "descriptor": "vssgp.pca",
                "principalName": "[northwind]\\Project Collection Administrators",
                "origin": "vsts"
            }]
        })),
    );
    fake.set_path(
        "/northwind/_apis/graph/memberships/vssgp.pca",
        ScriptedResponse::ok_json(json!({
            "value": [{"memberDescriptor": "aad.alice", "containerDescriptor": "vssgp.pca"}]
        })),
    );
    fake.set_path(
        "/northwind/_apis/graph/users/aad.alice",
        ScriptedResponse::ok_json(json!({
            "descriptor": "aad.alice",
            "principalName": "alice@northwind.example",
            "mailAddress": "alice@northwind.example"
        })),
    );
    fake.set_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::ok_json(json!({"items": [], "totalCount": 0})),
    );
    fake.set_path(
        "/northwind/Core/_apis/management/enablement",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );

    let claim1 = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    super::run(&pool, &cfg, &claim1, Trigger::Manual, Some("op-run"))
        .await
        .expect("Run 1 succeeds");

    // 325-27: project enablement queried ONCE across 2 repos in project Core!
    assert_eq!(fake.hits("/northwind/Core/_apis/management/enablement"), 1);

    let run1 = {
        let mut conn = pool.acquire().await.unwrap();
        store::latest_run(&mut conn, &ws).await.unwrap().unwrap()
    };
    // 325-18: OutOfLicence GHAS + Entra SP auditing 403 keep runs.complete == true & HealthState::Verified!
    assert!(
        run1.complete,
        "expected runs.complete = true on GHAS OutOfLicence + SP auditing 403"
    );
    let health1: String = sqlx::query_scalar(
        "SELECT state FROM connector_health_events WHERE workspace_id = $1 AND provider = 'azure_devops' ORDER BY id DESC LIMIT 1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(health1, "verified");

    // 325-27: AdvSec check preserved OutOfLicence (NOT MissingPermission) despite project 403!
    let advsec_entry = run1
        .receipt
        .0
        .entries
        .iter()
        .find(|e| e.rule_id == "ado-advsec-scanning-enabled" && e.target_id == repo1)
        .unwrap();
    assert_eq!(
        advsec_entry.coverage_reasons,
        vec![open_compliance_connectors::connector_contract::CoverageReason::OutOfLicence]
    );

    // Offline Receipt::replay() succeeds & secret never appears anywhere in receipt!
    run1.receipt
        .0
        .replay()
        .expect("Run 1 receipt replays offline");
    assert!(
        !serde_json::to_string(&run1.receipt.0)
            .unwrap()
            .contains(sp_secret)
    );

    // 325-6: PR checkpoint uses run1.started_at (never finished_at) and emergency PR #11 is retained!
    let cp1: DateTime<Utc> = sqlx::query_scalar(
        "SELECT checkpoint FROM azure_devops_pr_checkpoints WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cp1, run1.started_at);
    let open_count1: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_open_emergency_prs WHERE workspace_id = $1 AND repository_id = $2 AND pull_request_id = 11",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open_count1, 1);

    // 325-3: Client-supplied approvedAt rejected 400; server stamps approved_at; duplicate returns 409!
    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/retrospective-approvals",
        &op,
        json!({
            "repositoryId": repo1,
            "pullRequestId": 11,
            "approverAdoId": CAROL_GUID,
            "approvedAt": "2020-01-01T00:00:00Z",
            "reason": "Backdate attempt"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, retro_created) = post_json(
        &app,
        "/api/connectors/azure-devops/retrospective-approvals",
        &op,
        json!({
            "repositoryId": repo1,
            "pullRequestId": 11,
            "approverAdoId": CAROL_GUID,
            "reason": "Verified emergency hotfix"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retro_created}");
    assert!(retro_created["approvedAt"].as_str().is_some());

    let (status, dup_err) = post_json(
        &app,
        "/api/connectors/azure-devops/retrospective-approvals",
        &op,
        json!({
            "repositoryId": repo1,
            "pullRequestId": 11,
            "approverAdoId": BOB_GUID,
            "reason": "Overwrite attempt"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{dup_err}");
    assert_eq!(dup_err["error"], "retrospective_approval_already_recorded");

    // Run 2 (no new PRs in incremental window): carried-forward PR #11 is re-evaluated with the
    // server-stamped retrospective approval -> flips ado-merged-pr-approved to Passed & clears
    // azure_devops_open_emergency_prs (325-6)!
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    let claim2 = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    super::run(&pool, &cfg, &claim2, Trigger::Manual, Some("op-run"))
        .await
        .expect("Run 2 succeeds");
    let run2 = {
        let mut conn = pool.acquire().await.unwrap();
        store::latest_run(&mut conn, &ws).await.unwrap().unwrap()
    };
    run2.receipt
        .0
        .replay()
        .expect("Run 2 receipt replays offline");
    let pr_entry2 = run2
        .receipt
        .0
        .entries
        .iter()
        .find(|e| e.rule_id == "ado-merged-pr-approved" && e.target_id == repo1)
        .unwrap();
    assert_eq!(pr_entry2.outcome, Outcome::Passed);
    let open_count2: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_open_emergency_prs WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        open_count2, 0,
        "resolved emergency PR removed from carry-forward"
    );

    // Run 3 (325-24 & 325-6): pull_request_labels returns 403 -> propagated into Coverage,
    // all_complete = false, and repo1 PR checkpoint does NOT advance!
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
        ScriptedResponse::ok_json(json!({
            "value": [{
                "pullRequestId": 12,
                "status": "completed",
                "createdBy": {"id": ALICE_GUID, "uniqueName": "alice@northwind.example"},
                "closedDate": Utc::now().to_rfc3339(),
                "targetRefName": "refs/heads/main",
                "completionOptions": {"bypassPolicy": false},
                "reviewers": []
            }]
        })),
    );
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests/12/labels"),
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );
    let claim3 = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    super::run(&pool, &cfg, &claim3, Trigger::Manual, Some("op-run"))
        .await
        .expect("Run 3 completes with partial coverage");
    let run3 = {
        let mut conn = pool.acquire().await.unwrap();
        store::latest_run(&mut conn, &ws).await.unwrap().unwrap()
    };
    assert!(!run3.complete);
    let cp_after_failed_pr: DateTime<Utc> = sqlx::query_scalar(
        "SELECT checkpoint FROM azure_devops_pr_checkpoints WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cp_after_failed_pr, run2.started_at,
        "checkpoint must NOT advance on failed/incomplete PR listing"
    );

    // Run 4 (325-18 & 325-29): mid-run 401 short-circuits observe() -> CredentialRefused and
    // records HealthState::Revoked with reason: None!
    fake.set_path(
        "/northwind/_apis/graph/groups",
        ScriptedResponse::status_json(StatusCode::UNAUTHORIZED, json!({})),
    );
    let claim4 = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    let err = super::run(&pool, &cfg, &claim4, Trigger::Manual, Some("op-run"))
        .await
        .unwrap_err();
    assert!(matches!(err, RunError::Failure(Failure::CredentialRefused)));
    let (h_state, h_reason): (String, Option<String>) = sqlx::query_as(
        "SELECT state, reason FROM connector_health_events WHERE workspace_id = $1 AND provider = 'azure_devops' ORDER BY id DESC LIMIT 1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(h_state, "revoked");
    assert_eq!(
        h_reason, None,
        "refused credential must emit HealthState::Revoked with reason: None"
    );

    // Also exercise POST /schedule (200 OK) and POST /runs (202 Accepted) via router.
    let (status, sched_ok) = post_json(
        &app,
        "/api/connectors/azure-devops/schedule",
        &op,
        json!({"intervalHours": 24, "enabled": true, "auditingPolicyConfirmed": "off"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sched_ok}");
    assert_eq!(sched_ok["connection"]["auditingPolicyConfirmed"], "off");

    let (status, accepted) = post_empty(&app, "/api/connectors/azure-devops/runs", &op).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
}
