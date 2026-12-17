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
    assert!(!cfg_mi.has_seal());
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

    // Seed a run with user entitlements (Carol + Alice) and PR #50 by Alice so Carol is a known
    // org identity read by the connector, then record a retrospective approval for PR #50.
    fake.set_path(
        "/northwind/Core/_apis/git/repositories/11111111-2222-3333-4444-555555555555/pullrequests",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "pullRequestId": 50,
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
        "/northwind/Core/_apis/git/repositories/11111111-2222-3333-4444-555555555555/pullrequests/50/labels",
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
        ScriptedResponse::ok_json(json!({
            "items": [
                {"id": ALICE_GUID, "user": {"principalName": "alice@northwind.example", "mailAddress": "alice@northwind.example"}},
                {"id": CAROL_GUID, "user": {"principalName": "carol@northwind.example", "mailAddress": "carol@northwind.example"}}
            ],
            "totalCount": 2
        })),
    );

    // 325-63: Exercise claim_due inside a transaction on (a) a paused installation -> None,
    // and (b) a due connected row -> Some(claim) advancing next_due_at so a second claim is None!
    {
        let mut paused_tx = pool.begin().await.unwrap();
        crate::installation_identity::mark_restored(&mut paused_tx, Utc::now(), None)
            .await
            .unwrap();
        assert!(
            store::claim_due(&mut paused_tx, &ws)
                .await
                .unwrap()
                .is_none(),
            "claim_due must skip paused installation"
        );
        paused_tx.rollback().await.unwrap();

        let mut due_tx = pool.begin().await.unwrap();
        let due_claim = store::claim_due(&mut due_tx, &ws)
            .await
            .unwrap()
            .expect("due connected row must be claimed inside transaction");
        store::release_lease(&mut due_tx, &due_claim).await.unwrap();
        due_tx.commit().await.unwrap();

        let mut not_due_tx = pool.begin().await.unwrap();
        assert!(
            store::claim_due(&mut not_due_tx, &ws)
                .await
                .unwrap()
                .is_none(),
            "claim_due must not immediately re-claim after advancing next_due_at"
        );
        not_due_tx.rollback().await.unwrap();
    }

    // Seed repository decision, historical run (populating org identities & PR #50 author),
    // and retrospective approval for northwind.
    let (status, _) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo_id}"),
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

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

    // Due schedule skips disconnected row (inside transaction); /schedule, /repositories/{id},
    // and /retrospective-approvals all return 409 connector_disconnected (325-2, 325-38, 325-55)!
    {
        let mut tx = pool.begin().await.unwrap();
        assert!(store::claim_due(&mut tx, &ws).await.unwrap().is_none());
        tx.rollback().await.unwrap();
    }
    let (status, decide_err) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo_id}"),
        &op,
        json!({"decision": "out_of_scope", "reason": "Blocked while disconnected"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{decide_err}");
    assert_eq!(decide_err["error"], "connector_disconnected");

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
    let identities_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM azure_devops_identities WHERE workspace_id = $1")
            .bind(&ws)
            .fetch_one(&pool)
            .await
            .unwrap();
    let pr_authors_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM azure_devops_pr_authors WHERE workspace_id = $1")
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
    assert_eq!(identities_after, 0, "old org known identities purged");
    assert_eq!(pr_authors_after, 0, "old org PR authors purged");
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
        ScriptedResponse::ok_json(json!({
            "items": [
                {"id": ALICE_GUID, "user": {"principalName": "alice@northwind.example", "mailAddress": "alice@northwind.example"}},
                {"id": BOB_GUID, "user": {"principalName": "bob@northwind.example", "mailAddress": "bob@northwind.example"}},
                {"id": CAROL_GUID, "user": {"principalName": "carol@northwind.example", "mailAddress": "carol@northwind.example"}},
                {"id":"disabled-user","user":{"principalName":"disabled@northwind.example"},"accessLevel":{"status":"disabled"}}
            ],
            "totalCount": 4
        })),
    );
    fake.set_path(
        "/northwind/Core/_apis/management/enablement",
        ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
    );

    let accounts = super::review_accounts(&cfg, &pool).await.unwrap();
    assert_eq!(accounts.len(), 3);
    assert!(
        accounts
            .iter()
            .all(|user| user.account != "disabled@northwind.example")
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

    // 325-3 + 325-48: Client-supplied approvedAt rejected 400; omitted/null/malformed/unknown/author
    // provider approver IDs all refused with 400 (naming the rejected ID) and nothing stored;
    // valid org identity accepted and replaceable by a later valid one (never locks with 409)!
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

    // Omitted and null approverAdoId -> 400, nothing stored!
    for omitted_body in [
        json!({"repositoryId": repo1, "pullRequestId": 11, "reason": "Missing approver"}),
        json!({"repositoryId": repo1, "pullRequestId": 11, "approverAdoId": null, "reason": "Null approver"}),
    ] {
        let (status, err) = post_json(
            &app,
            "/api/connectors/azure-devops/retrospective-approvals",
            &op,
            omitted_body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    }

    // Malformed, unknown-org, and PR-author IDs -> 400 naming the rejected ID, nothing stored!
    for (bad_id, expected_code) in [
        ("a@b", "invalid_retrospective_approver"),
        ("not-a-guid", "invalid_retrospective_approver"),
        (
            "99999999-9999-9999-9999-999999999999",
            "invalid_retrospective_approver",
        ),
        (
            "stranger@northwind.example",
            "invalid_retrospective_approver",
        ),
        (ALICE_GUID, "self_approval_not_allowed"),
        ("alice@northwind.example", "self_approval_not_allowed"),
    ] {
        let (status, err) = post_json(
            &app,
            "/api/connectors/azure-devops/retrospective-approvals",
            &op,
            json!({
                "repositoryId": repo1,
                "pullRequestId": 11,
                "approverAdoId": bad_id,
                "reason": "Should be refused"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "for {bad_id}: {err}");
        assert_eq!(err["error"], expected_code, "for {bad_id}: {err}");
        assert_eq!(err["approverId"], bad_id, "for {bad_id}: {err}");
        assert!(
            err["message"].as_str().unwrap_or("").contains(bad_id),
            "400 message must name rejected ID {bad_id}: {err}"
        );
    }
    let stored_after_refusals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_retrospective_approvals WHERE workspace_id = $1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        stored_after_refusals, 0,
        "refused retrospective approvals must store nothing"
    );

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
    assert_eq!(retro_created["approverAdoId"], CAROL_GUID);

    // Replacing a recorded approval with a later valid org identity succeeds (never locks with 409!)
    let (status, retro_replaced) = post_json(
        &app,
        "/api/connectors/azure-devops/retrospective-approvals",
        &op,
        json!({
            "repositoryId": repo1,
            "pullRequestId": 11,
            "approverAdoId": "bob@northwind.example",
            "reason": "Confirmed by second reviewer Bob"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retro_replaced}");
    assert_eq!(retro_replaced["approverAdoId"], "bob@northwind.example");
    assert_eq!(retro_replaced["approverResolvedId"], BOB_GUID);
    assert_eq!(retro_replaced["reason"], "Confirmed by second reviewer Bob");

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_carried_forward_emergency_pr_expires_past_deadline_to_failed() {
    let pool = database().await;
    let ws = access::random_token().unwrap();
    let pat_file = TempSecretFile::create("pat-expiry-test-secret");
    let cfg = Config::fixture_file(&ws, AuthKind::Pat, pat_file.path());
    let app = router(&pool, false, Some(cfg.clone()));
    let op = sign_in(&pool, &app, &ws, "op-exp", Role::Operator).await;

    {
        let mut conn = pool.acquire().await.unwrap();
        for (param, value) in [
            (
                &pr_approval::PARAM_EMERGENCY_LABEL,
                TestParameterValue::Label {
                    label: "emergency".to_owned(),
                },
            ),
            (
                &pr_approval::PARAM_RETRO_DAYS,
                TestParameterValue::Days { days: 2 },
            ),
        ] {
            test_settings::change(
                &mut conn,
                &ws,
                pr_approval::RULE.id,
                param,
                Change::Operator { value },
                "op-exp",
            )
            .await
            .unwrap()
            .unwrap();
        }
    }

    let fake = FakeAdo::start().await;
    let repo1 = "11111111-aaaa-bbbb-cccc-111111111111";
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
            "value": [{
                "id": repo1,
                "name": "payments-api",
                "project": {"id": "proj-1", "name": "Core"},
                "defaultBranch": "refs/heads/main",
                "isDisabled": false
            }]
        })),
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

    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo1}"),
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Run 1: Emergency PR #21 merged 1 hour ago -> inside 2-day window -> InsufficientEvidence & retained.
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
        ScriptedResponse::ok_json(json!({
            "value": [{
                "pullRequestId": 21,
                "title": "Emergency hotfix",
                "status": "completed",
                "createdBy": {"id": ALICE_GUID, "uniqueName": "alice@northwind.example"},
                "closedDate": (now - Duration::hours(1)).to_rfc3339(),
                "targetRefName": "refs/heads/main",
                "completionOptions": {"bypassPolicy": true},
                "reviewers": []
            }]
        })),
    );
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests/21/labels"),
        ScriptedResponse::ok_json(json!({"value": [{"name": "emergency", "active": true}]})),
    );
    let claim1 = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    super::run(&pool, &cfg, &claim1, Trigger::Manual, Some("op-exp"))
        .await
        .unwrap();
    let run1 = {
        let mut conn = pool.acquire().await.unwrap();
        store::latest_run(&mut conn, &ws).await.unwrap().unwrap()
    };
    let pr1 = run1
        .receipt
        .0
        .entries
        .iter()
        .find(|e| e.rule_id == "ado-merged-pr-approved" && e.target_id == repo1)
        .unwrap();
    assert_eq!(pr1.outcome, Outcome::InsufficientEvidence);

    // Simulate 5 days elapsing (past the 2-day deadline) with an unverified retro approval row
    // in place (testing defense-in-depth for 325-48: unverified retro past deadline MUST fail!).
    let expired_closed = (now - Duration::days(5)).to_rfc3339();
    sqlx::query(
        "UPDATE azure_devops_open_emergency_prs
         SET observed_pr = jsonb_set(observed_pr, '{pullRequest,closedDate}', to_jsonb($3::text))
         WHERE workspace_id = $1 AND repository_id = $2 AND pull_request_id = 21",
    )
    .bind(&ws)
    .bind(repo1)
    .bind(&expired_closed)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO azure_devops_retrospective_approvals
             (workspace_id, repository_id, pull_request_id, approver_member_id,
              approver_ado_id, approved_at, reason)
         VALUES ($1, $2, 21, 'op-exp', 'unverifiable-nickname', $3, 'Legacy unverified row')",
    )
    .bind(&ws)
    .bind(repo1)
    .bind(now - Duration::days(4))
    .execute(&pool)
    .await
    .unwrap();

    // Run 2 (incremental window has 0 new PRs): carried-forward PR #21 expires -> Outcome::Failed
    // and is removed from azure_devops_open_emergency_prs!
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    let claim2 = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    super::run(&pool, &cfg, &claim2, Trigger::Manual, Some("op-exp"))
        .await
        .unwrap();
    let run2 = {
        let mut conn = pool.acquire().await.unwrap();
        store::latest_run(&mut conn, &ws).await.unwrap().unwrap()
    };
    run2.receipt
        .0
        .replay()
        .expect("expired emergency receipt replays offline");
    let pr2 = run2
        .receipt
        .0
        .entries
        .iter()
        .find(|e| e.rule_id == "ado-merged-pr-approved" && e.target_id == repo1)
        .unwrap();
    assert_eq!(
        pr2.outcome,
        Outcome::Failed,
        "expired carried-forward emergency PR with missing/unverified approval MUST fail"
    );
    let remaining_open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_open_emergency_prs WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_open, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_mid_run_branch_change_refuses_mismatched_checks_and_checkpoint() {
    let pool = database().await;
    let ws = access::random_token().unwrap();
    let pat_file = TempSecretFile::create("pat-branch-race-secret");
    let cfg = Config::fixture_file(&ws, AuthKind::Pat, pat_file.path());
    let app = router(&pool, false, Some(cfg.clone()));
    let op = sign_in(&pool, &app, &ws, "op-branch", Role::Operator).await;

    {
        let mut conn = pool.acquire().await.unwrap();
        for (param, value) in [
            (
                &pr_approval::PARAM_EMERGENCY_LABEL,
                TestParameterValue::Label {
                    label: "emergency".to_owned(),
                },
            ),
            (
                &pr_approval::PARAM_RETRO_DAYS,
                TestParameterValue::Days { days: 2 },
            ),
        ] {
            test_settings::change(
                &mut conn,
                &ws,
                pr_approval::RULE.id,
                param,
                Change::Operator { value },
                "op-branch",
            )
            .await
            .unwrap()
            .unwrap();
        }
    }

    let fake = FakeAdo::start().await;
    let repo1 = "11111111-bbbb-cccc-dddd-111111111111";
    let now = Utc::now();
    fake.set_path(
        "/northwind/_apis/projects",
        ScriptedResponse::ok_json(json!({
            "value": [{"id": "proj-1", "name": "Core", "visibility": "private", "state": "wellFormed"}]
        })),
    );
    // Repo starts with defaultBranch: null so production_branch is None at Step 1!
    fake.set_path(
        "/northwind/Core/_apis/git/repositories",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "id": repo1,
                "name": "payments-api",
                "project": {"id": "proj-1", "name": "Core"},
                "defaultBranch": null,
                "isDisabled": false
            }]
        })),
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

    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo1}"),
        &op,
        json!({"decision": "selected"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Phase 1 (None -> "main" mid-run): hold observe() on auditlog while operator sets productionBranch="main".
    let gate1 = fake.hold_path("/northwind/_apis/audit/auditlog");
    let claim1 = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    let run_task = tokio::spawn({
        let (pool, cfg) = (pool.clone(), cfg.clone());
        async move { super::run(&pool, &cfg, &claim1, Trigger::Manual, Some("op-branch")).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), gate1.reached.notified())
        .await
        .expect("Run 1 reached auditlog inside observe()");

    let (status, _) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo1}"),
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    gate1.release.notify_one();
    run_task.await.unwrap().expect("Run 1 finishes cleanly");

    // 325-49: Checkpoint MUST NOT advance for "main", and NO PR/policy checks may be committed!
    let cp_count_1: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_pr_checkpoints WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cp_count_1, 0,
        "mid-run None->main branch change must NOT advance checkpoint"
    );
    let run1 = {
        let mut conn = pool.acquire().await.unwrap();
        store::latest_run(&mut conn, &ws).await.unwrap().unwrap()
    };
    assert!(
        !run1.complete,
        "run with mid-run branch mismatch must not mark complete = true"
    );
    assert!(
        !run1.receipt.0.entries.iter().any(|e| {
            e.target_id == repo1
                && matches!(
                    e.rule_id.as_str(),
                    "ado-merged-pr-approved"
                        | "ado-min-reviewers-policy"
                        | "ado-creator-vote-not-counted"
                )
        }),
        "mismatched PR/policy checks must NOT be committed on mid-run branch change"
    );

    // Phase 2 ("main" -> "release" mid-run): observe() reads main (0 PRs), operator switches to
    // "release" mid-run -> checkpoint still MUST NOT advance for "release"!
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    let gate2 = fake.hold_path("/northwind/_apis/audit/auditlog");
    let claim2 = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    let run_task2 = tokio::spawn({
        let (pool, cfg) = (pool.clone(), cfg.clone());
        async move { super::run(&pool, &cfg, &claim2, Trigger::Manual, Some("op-branch")).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), gate2.reached.notified())
        .await
        .expect("Run 2 reached auditlog inside observe()");

    let (status, _) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo1}"),
        &op,
        json!({"decision": "selected", "productionBranch": "release"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    gate2.release.notify_one();
    run_task2.await.unwrap().expect("Run 2 finishes cleanly");

    let cp_count_2: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_pr_checkpoints WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cp_count_2, 0,
        "mid-run main->release branch change must NOT advance checkpoint for release"
    );

    // Run 3 (steady state on "release"): queries "release" from default 90-day lookback, catches
    // unapproved PR #77 on "release" -> Outcome::Failed and advances "release" checkpoint!
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
        ScriptedResponse::ok_json(json!({
            "value": [{
                "pullRequestId": 77,
                "status": "completed",
                "createdBy": {"id": ALICE_GUID, "uniqueName": "alice@northwind.example"},
                "closedDate": (now - Duration::days(10)).to_rfc3339(),
                "targetRefName": "refs/heads/release",
                "completionOptions": {"bypassPolicy": false},
                "reviewers": []
            }]
        })),
    );
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests/77/labels"),
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    let claim3 = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    super::run(&pool, &cfg, &claim3, Trigger::Manual, Some("op-branch"))
        .await
        .unwrap();
    let run3 = {
        let mut conn = pool.acquire().await.unwrap();
        store::latest_run(&mut conn, &ws).await.unwrap().unwrap()
    };
    let pr3 = run3
        .receipt
        .0
        .entries
        .iter()
        .find(|e| e.rule_id == "ado-merged-pr-approved" && e.target_id == repo1)
        .expect("steady-state run records PR check for release");
    assert_eq!(pr3.outcome, Outcome::Failed);
    let saved_branch: String = sqlx::query_scalar(
        "SELECT production_branch FROM azure_devops_pr_checkpoints WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(saved_branch, "refs/heads/release");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_auth_kind_mismatch_and_unset_emergency_label_checkpoint() {
    let pool = database().await;
    let ws = access::random_token().unwrap();
    let pat_file = TempSecretFile::create("pat-325-59-secret");
    let cert_file = TempSecretFile::create("cert-placeholder");
    let pat_cfg = Config::fixture_file(&ws, AuthKind::Pat, pat_file.path());
    let cert_cfg = Config::fixture_file(&ws, AuthKind::EntraClientCertificate, cert_file.path());
    let app = router(&pool, false, Some(pat_cfg.clone()));
    let op = sign_in(&pool, &app, &ws, "op-59", Role::Operator).await;

    let fake = FakeAdo::start().await;
    let repo1 = "11111111-cccc-dddd-eeee-111111111111";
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
            "value": [{
                "id": repo1,
                "name": "payments-api",
                "project": {"id": "proj-1", "name": "Core"},
                "defaultBranch": "refs/heads/main",
                "isDisabled": false
            }]
        })),
    );
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
        ScriptedResponse::ok_json(json!({
            "value": [{
                "pullRequestId": 31,
                "status": "completed",
                "createdBy": {"id": ALICE_GUID, "uniqueName": "alice@northwind.example"},
                "closedDate": (now - Duration::hours(3)).to_rfc3339(),
                "targetRefName": "refs/heads/main",
                "completionOptions": {"bypassPolicy": false},
                "reviewers": []
            }]
        })),
    );
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests/31/labels"),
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

    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo1}"),
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 325-59 Part 1: Switching deployment auth_kind from Pat -> EntraClientCertificate MUST fail
    // closed to Failure::CredentialUnreadable without authenticating with the old DB-sealed PAT!
    let hits_before = fake.hits("/northwind/_apis/projects");
    let claim_mismatch = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    let err = super::run(
        &pool,
        &cert_cfg,
        &claim_mismatch,
        Trigger::Manual,
        Some("op-59"),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        RunError::Failure(Failure::CredentialUnreadable)
    ));
    assert_eq!(
        fake.hits("/northwind/_apis/projects"),
        hits_before,
        "auth_kind mismatch must make zero upstream calls with the old PAT"
    );
    let (h_state, h_reason): (String, Option<String>) = sqlx::query_as(
        "SELECT state, reason FROM connector_health_events WHERE workspace_id = $1 AND provider = 'azure_devops' ORDER BY id DESC LIMIT 1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(h_state, "revoked");
    assert_eq!(h_reason, None);

    // 325-59 Part 2: With emergency_label unset, Run 1 reports InsufficientEvidence, does NOT
    // advance azure_devops_pr_checkpoints, and does NOT bloat azure_devops_open_emergency_prs!
    let claim_unset = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    super::run(
        &pool,
        &pat_cfg,
        &claim_unset,
        Trigger::Manual,
        Some("op-59"),
    )
    .await
    .unwrap();
    let run_unset = {
        let mut conn = pool.acquire().await.unwrap();
        store::latest_run(&mut conn, &ws).await.unwrap().unwrap()
    };
    let pr_unset = run_unset
        .receipt
        .0
        .entries
        .iter()
        .find(|e| e.rule_id == "ado-merged-pr-approved" && e.target_id == repo1)
        .unwrap();
    assert_eq!(pr_unset.outcome, Outcome::InsufficientEvidence);

    let cp_unset: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_pr_checkpoints WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cp_unset, 0,
        "checkpoint must NOT advance while emergency_label is unset"
    );
    let open_unset: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_open_emergency_prs WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        open_unset, 0,
        "unset emergency_label must NOT copy non-emergency PRs into azure_devops_open_emergency_prs"
    );

    // Once emergency_label & retrospective_approval_days are configured, Run 2 re-scans PR #31,
    // judges it Failed (Unapproved), and advances the checkpoint!
    {
        let mut conn = pool.acquire().await.unwrap();
        for (param, value) in [
            (
                &pr_approval::PARAM_EMERGENCY_LABEL,
                TestParameterValue::Label {
                    label: "emergency".to_owned(),
                },
            ),
            (
                &pr_approval::PARAM_RETRO_DAYS,
                TestParameterValue::Days { days: 2 },
            ),
        ] {
            test_settings::change(
                &mut conn,
                &ws,
                pr_approval::RULE.id,
                param,
                Change::Operator { value },
                "op-59",
            )
            .await
            .unwrap()
            .unwrap();
        }
    }
    let claim_set = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    super::run(&pool, &pat_cfg, &claim_set, Trigger::Manual, Some("op-59"))
        .await
        .unwrap();
    let run_set = {
        let mut conn = pool.acquire().await.unwrap();
        store::latest_run(&mut conn, &ws).await.unwrap().unwrap()
    };
    let pr_set = run_set
        .receipt
        .0
        .entries
        .iter()
        .find(|e| e.rule_id == "ado-merged-pr-approved" && e.target_id == repo1)
        .unwrap();
    assert_eq!(pr_set.outcome, Outcome::Failed);
    let cp_set: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM azure_devops_pr_checkpoints WHERE workspace_id = $1 AND repository_id = $2",
    )
    .bind(&ws)
    .bind(repo1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cp_set, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_concurrent_disconnect_and_lock_order_never_deadlocks() {
    let pool = database().await;
    let ws = access::random_token().unwrap();
    let pat_file = TempSecretFile::create("pat-lock-order-secret");
    let cfg = Config::fixture_file(&ws, AuthKind::Pat, pat_file.path());
    let app = router(&pool, false, Some(cfg.clone()));
    let op = sign_in(&pool, &app, &ws, "op-lock", Role::Operator).await;

    let fake = FakeAdo::start().await;
    let repo1 = "11111111-dddd-eeee-ffff-111111111111";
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
                "id": repo1,
                "name": "payments-api",
                "project": {"id": "proj-1", "name": "Core"},
                "defaultBranch": "refs/heads/main",
                "isDisabled": false
            }]
        })),
    );
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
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

    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        &format!("/api/connectors/azure-devops/repositories/{repo1}"),
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Part A (325-63): Concurrent disconnect during an in-flight run stops Step 3 from writing
    // runs/checks/health after disconnect and leaves lease_until NULL.
    let gate = fake.hold_path("/northwind/_apis/audit/auditlog");
    let claim = {
        let mut conn = pool.acquire().await.unwrap();
        store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
    };
    let in_flight = tokio::spawn({
        let (pool, cfg) = (pool.clone(), cfg.clone());
        async move { super::run(&pool, &cfg, &claim, Trigger::Manual, Some("op-lock")).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), gate.reached.notified())
        .await
        .expect("in-flight run paused at auditlog");

    let (status, _) = post_empty(
        &app,
        "/api/connectors/inventory/azure_devops/disconnect",
        &op,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    gate.release.notify_one();
    in_flight
        .await
        .unwrap()
        .expect("in-flight run exits cleanly on concurrent disconnect");

    let runs_written: i64 =
        sqlx::query_scalar("SELECT count(*) FROM azure_devops_runs WHERE workspace_id = $1")
            .bind(&ws)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        runs_written, 0,
        "in-flight run must NOT persist a run after concurrent disconnect"
    );
    let lease_left: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT lease_until FROM azure_devops_connections WHERE workspace_id = $1",
    )
    .bind(&ws)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(lease_left.is_none());

    // Part B (325-56): Deterministically verify canonical lock order (`connector_inventory` BEFORE
    // `azure_devops_connections`) across /disconnect, /schedule, /repositories/{id}, /connect's
    // write transaction, and run() Step 3. Holding `connector_inventory FOR UPDATE` MUST block
    // each operation BEFORE it acquires `azure_devops_connections`, so `FOR UPDATE NOWAIT` on
    // `azure_devops_connections` succeeds inside the holding transaction (inverting the order in
    // any handler fails NOWAIT with 55P03 immediately).
    async fn wait_until_blocked_by(pool: &PgPool, holder_pid: i32, label: &str) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                                WHERE wait_event_type = 'Lock'
                                  AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(holder_pid)
            .fetch_one(pool)
            .await
            .unwrap();
            if blocked {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{label} did not block on connector_inventory FOR UPDATE lock"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    // Reconnect northwind so both connector_inventory and azure_devops_connections rows are active.
    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Deterministic lock-order proof for /schedule, /repositories/{id}, and /disconnect.
    for (label, path, body) in [
        (
            "schedule",
            "/api/connectors/azure-devops/schedule".to_owned(),
            Some(json!({"intervalHours": 24, "enabled": true})),
        ),
        (
            "decide_repository",
            format!("/api/connectors/azure-devops/repositories/{repo1}"),
            Some(json!({"decision": "selected", "productionBranch": "main"})),
        ),
        (
            "disconnect",
            "/api/connectors/azure-devops/disconnect".to_owned(),
            None,
        ),
    ] {
        let mut hold_tx = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *hold_tx)
            .await
            .unwrap();
        let inv_locked: i32 = sqlx::query_scalar(
            "SELECT 1 FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'azure_devops'
             FOR UPDATE",
        )
        .bind(&ws)
        .fetch_one(&mut *hold_tx)
        .await
        .unwrap();
        assert_eq!(inv_locked, 1);

        let task = tokio::spawn({
            let (app, op, path, body) = (app.clone(), op.clone(), path.clone(), body.clone());
            async move {
                match body {
                    Some(payload) => post_json(&app, &path, &op, payload).await,
                    None => post_empty(&app, &path, &op).await,
                }
            }
        });
        wait_until_blocked_by(&pool, holder_pid, label).await;

        // If the handler locked azure_devops_connections first, this NOWAIT fails with 55P03!
        let ado_locked = sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM azure_devops_connections WHERE workspace_id = $1 FOR UPDATE NOWAIT",
        )
        .bind(&ws)
        .fetch_one(&mut *hold_tx)
        .await;
        assert!(
            ado_locked.is_ok(),
            "{label} locked azure_devops_connections before connector_inventory (lock inversion): {ado_locked:?}"
        );
        hold_tx.rollback().await.unwrap();
        let (st, resp) = task.await.unwrap();
        assert_eq!(st, StatusCode::OK, "{label} after unlock: {resp}");
    }

    // 2. Deterministic lock-order proof for /connect's write transaction (after upstream HTTP).
    {
        let connect_gate = fake.hold_path("/northwind/_apis/projects");
        let connect_task = tokio::spawn({
            let (app, op, origin) = (app.clone(), op.clone(), fake.origin.as_str().to_owned());
            async move {
                post_json(
                    &app,
                    "/api/connectors/azure-devops/connect",
                    &op,
                    json!({"organization": "northwind", "apiBaseUrl": origin}),
                )
                .await
            }
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connect_gate.reached.notified(),
        )
        .await
        .expect("connect reached upstream HTTP");

        let mut hold_tx = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *hold_tx)
            .await
            .unwrap();
        sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'azure_devops'
             FOR UPDATE",
        )
        .bind(&ws)
        .fetch_one(&mut *hold_tx)
        .await
        .unwrap();

        connect_gate.release.notify_one();
        wait_until_blocked_by(&pool, holder_pid, "connect write tx").await;

        let ado_locked = sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM azure_devops_connections WHERE workspace_id = $1 FOR UPDATE NOWAIT",
        )
        .bind(&ws)
        .fetch_one(&mut *hold_tx)
        .await;
        assert!(
            ado_locked.is_ok(),
            "connect write tx locked azure_devops_connections before connector_inventory: {ado_locked:?}"
        );
        hold_tx.rollback().await.unwrap();
        let (st, resp) = connect_task.await.unwrap();
        assert_eq!(st, StatusCode::OK, "connect after unlock: {resp}");
    }

    // 3. Deterministic lock-order proof for run() Step 3 commit transaction.
    {
        let run_gate = fake.hold_path("/northwind/_apis/audit/auditlog");
        let claim_order = {
            let mut conn = pool.acquire().await.unwrap();
            store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
        };
        let run_task = tokio::spawn({
            let (pool, cfg) = (pool.clone(), cfg.clone());
            async move { super::run(&pool, &cfg, &claim_order, Trigger::Manual, Some("op-lock")).await }
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_gate.reached.notified(),
        )
        .await
        .expect("run reached auditlog before Step 3");

        let mut hold_tx = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *hold_tx)
            .await
            .unwrap();
        sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'azure_devops'
             FOR UPDATE",
        )
        .bind(&ws)
        .fetch_one(&mut *hold_tx)
        .await
        .unwrap();

        run_gate.release.notify_one();
        wait_until_blocked_by(&pool, holder_pid, "run Step 3").await;

        let ado_locked = sqlx::query_scalar::<_, i32>(
            "SELECT 1 FROM azure_devops_connections WHERE workspace_id = $1 FOR UPDATE NOWAIT",
        )
        .bind(&ws)
        .fetch_one(&mut *hold_tx)
        .await;
        assert!(
            ado_locked.is_ok(),
            "run Step 3 locked azure_devops_connections before connector_inventory: {ado_locked:?}"
        );
        hold_tx.rollback().await.unwrap();
        run_task
            .await
            .unwrap()
            .expect("run finishes cleanly after unlock");
    }

    // Part C (325-56): Live concurrent races exercising connector_inventory vs
    // azure_devops_connections across inventory /disconnect, provider /disconnect, /connect,
    // /schedule, /repositories/{id}, and finishing run commits MUST NEVER deadlock (0 HTTP 500)!
    for round in 0..6 {
        let (status, _) = post_json(
            &app,
            "/api/connectors/azure-devops/connect",
            &op,
            json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "reconnect round {round}");

        let claim_round = {
            let mut conn = pool.acquire().await.unwrap();
            store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
        };

        let repo_path = format!("/api/connectors/azure-devops/repositories/{repo1}");
        let (inv_disc, ado_disc, sched, decide, run_res) = tokio::join!(
            post_empty(
                &app,
                "/api/connectors/inventory/azure_devops/disconnect",
                &op
            ),
            post_empty(&app, "/api/connectors/azure-devops/disconnect", &op),
            post_json(
                &app,
                "/api/connectors/azure-devops/schedule",
                &op,
                json!({"intervalHours": 24, "enabled": true})
            ),
            post_json(
                &app,
                &repo_path,
                &op,
                json!({"decision": "selected", "productionBranch": "main"})
            ),
            super::run(&pool, &cfg, &claim_round, Trigger::Manual, Some("op-lock")),
        );

        for (label, status, body) in [
            ("inventory disconnect", inv_disc.0, inv_disc.1),
            ("ado disconnect", ado_disc.0, ado_disc.1),
            ("schedule", sched.0, sched.1),
            ("decide repo", decide.0, decide.1),
        ] {
            assert_ne!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "round {round} {label} hit 500 (potential 40P01 deadlock): {body}"
            );
            assert!(
                matches!(
                    status,
                    StatusCode::OK | StatusCode::NOT_FOUND | StatusCode::CONFLICT
                ),
                "round {round} {label} unexpected status {status}: {body}"
            );
        }
        assert!(
            run_res.is_ok(),
            "round {round} concurrent run commit failed (potential deadlock): {run_res:?}"
        );

        // Also race /connect against inventory /disconnect on the disconnected row.
        let (reconn, inv_disc_2) = tokio::join!(
            post_json(
                &app,
                "/api/connectors/azure-devops/connect",
                &op,
                json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()})
            ),
            post_empty(
                &app,
                "/api/connectors/inventory/azure_devops/disconnect",
                &op
            ),
        );
        for (label, status, body) in [
            ("concurrent connect", reconn.0, reconn.1),
            (
                "concurrent inventory disconnect",
                inv_disc_2.0,
                inv_disc_2.1,
            ),
        ] {
            assert_ne!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "round {round} {label} hit 500 (potential 40P01 deadlock): {body}"
            );
            assert!(
                matches!(
                    status,
                    StatusCode::OK | StatusCode::NOT_FOUND | StatusCode::CONFLICT
                ),
                "round {round} {label} unexpected status {status}: {body}"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_auditing_and_stream_protection_end_to_end_and_settings() {
    let pool = database().await;
    let ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();
    let pat_secret = "pat-ian-503-auditing-streams-secret-do-not-leak";
    let pat_file = TempSecretFile::create(pat_secret);
    let cfg = Config::fixture_file(&ws, AuthKind::Pat, pat_file.path());
    let app = router(&pool, false, Some(cfg.clone()));
    let op = sign_in(&pool, &app, &ws, "op-503", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &ws, "rev-503", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &ws, "tst-503", Role::Tester).await;
    let participant = sign_in(&pool, &app, &ws, "prt-503", Role::Participant).await;
    let other_op = sign_in(&pool, &app, &other_ws, "other-503", Role::Operator).await;

    let fake = FakeAdo::start().await;
    fake.set_path(
        "/northwind/_apis/projects",
        ScriptedResponse::ok_json(json!({
            "value": [{"id": "proj-1", "name": "Core", "visibility": "private", "state": "wellFormed"}]
        })),
    );
    fake.set_path(
        "/northwind/Core/_apis/git/repositories",
        ScriptedResponse::ok_json(json!({"value": []})),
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
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    fake.set_path(
        "/northwind/_apis/userentitlements",
        ScriptedResponse::ok_json(json!({"items": [], "totalCount": 0})),
    );

    let (status, connected) = post_json(
        &app,
        "/api/connectors/azure-devops/connect",
        &op,
        json!({"organization": "northwind", "apiBaseUrl": fake.origin.as_str()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");

    // Helper: run one collection and return (run_row, check_entry_for_rule, latest_check_payload).
    async fn run_and_find(
        pool: &PgPool,
        cfg: &Arc<Config>,
        ws: &str,
    ) -> (store::StoredRun, rules::ReceiptCheckEntry, String) {
        let claim = {
            let mut conn = pool.acquire().await.unwrap();
            store::claim_now(&mut conn, ws).await.unwrap().unwrap()
        };
        super::run(pool, cfg, &claim, Trigger::Manual, Some("op-503"))
            .await
            .expect("collection run must finish without short-circuiting");
        let run = {
            let mut conn = pool.acquire().await.unwrap();
            store::latest_run(&mut conn, ws).await.unwrap().unwrap()
        };
        run.receipt
            .0
            .replay()
            .expect("Receipt::replay() must verify every entry offline");
        let entry = run
            .receipt
            .0
            .entries
            .iter()
            .find(|e| e.rule_id == rules::AUDITING_AND_STREAM_PROTECTION.id)
            .expect("azure-devops-auditing-and-stream-protection entry present")
            .clone();
        let check_id = run
            .checks
            .0
            .iter()
            .find(|c| c.rule_id == rules::AUDITING_AND_STREAM_PROTECTION.id)
            .expect("check summary present")
            .check_id
            .clone();
        let record_json: Value = sqlx::query_scalar(
            "SELECT to_jsonb(record) FROM connector_check_records record
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(ws)
        .bind(&check_id)
        .fetch_one(pool)
        .await
        .unwrap();
        (run, entry, record_json.to_string())
    }

    // 1. Pass: auditing enabled + active Splunk stream (with destination secrets & raw audit body
    //    that MUST never leak into DB checks, run receipts, or connector views).
    let splunk_hec_secret = "hec-secret-token-ian-503-never-leak";
    let monitor_shared_key = "monitor-shared-key-ian-503-never-leak";
    let raw_event_body = "RAW-AUDIT-EVENT-BODY-IAN-503-NEVER-LEAK";
    let splunk_destination_url = "https://siem.northwind.example/services/collector-ian-503";
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({
            "decoratedAuditLogEntries": [{
                "timestamp": "2026-12-07T11:50:00Z",
                "details": raw_event_body,
                "data": {"payload": raw_event_body}
            }],
            "hasMore": true
        })),
    );
    fake.set_path(
        "/northwind/_apis/audit/streams",
        ScriptedResponse::ok_json(json!({
            "count": 2,
            "value": [
                {
                    "id": 101,
                    "displayName": splunk_destination_url,
                    "consumerType": "Splunk",
                    "consumerInputs": {
                        "SplunkEventCollectorToken": splunk_hec_secret,
                        "Url": "https://siem.northwind.example"
                    },
                    "status": "enabled",
                    "updatedTime": "2026-12-07T11:00:00Z"
                },
                {
                    "id": 102,
                    "consumerType": "AzureMonitorLogs",
                    "consumerInputs": {"SharedKey": monitor_shared_key},
                    "status": 3,
                    "statusReason": "Delivery failed\nHTTP 503",
                    "updatedTime": "/Date(1765105200000+0000)/"
                }
            ]
        })),
    );

    let (run1, entry1, details1) = run_and_find(&pool, &cfg, &ws).await;
    assert!(run1.complete);
    assert_eq!(entry1.outcome, Outcome::Passed);
    assert_eq!(entry1.coverage_state, "complete");

    // Verify no secret or raw audit event body appears in checks, records, receipts, or view.
    let (status, conn_view) = get(&app, "/api/connectors/azure-devops", &op).await;
    assert_eq!(status, StatusCode::OK, "{conn_view}");
    let listed: Vec<&str> = conn_view["tests"]
        .as_array()
        .expect("connection view lists its tests")
        .iter()
        .map(|test| test["ruleId"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed,
        rules::RULES.iter().map(|rule| rule.id).collect::<Vec<_>>()
    );
    assert!(
        details1.contains("2026-12-07T11:50:00"),
        "the evidence must carry the newest audit entry's time: {details1}"
    );
    let stored_rows: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(record) FROM connector_check_records record WHERE workspace_id = $1
         UNION ALL SELECT to_jsonb(item) FROM checks item WHERE workspace_id = $1
         UNION ALL SELECT to_jsonb(run) FROM azure_devops_runs run WHERE workspace_id = $1",
    )
    .bind(&ws)
    .fetch_all(&pool)
    .await
    .unwrap();
    let combined = format!(
        "{details1} {} {conn_view}",
        serde_json::to_string(&stored_rows).unwrap()
    );
    for forbidden in [
        pat_secret,
        splunk_hec_secret,
        monitor_shared_key,
        raw_event_body,
        splunk_destination_url,
        "consumerInputs",
    ] {
        assert!(
            !combined.contains(forbidden),
            "forbidden secret/payload leaked into persisted state or API response: {forbidden}"
        );
    }

    // Verify catalog detail, direct mapping (ISM-1815 only), starter controls, and connector coverage.
    let (status, detail) = get(
        &app,
        "/api/test-catalog/azure-devops-auditing-and-stream-protection",
        &op,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let setting = detail["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == "required_consumer_types")
        .expect("required_consumer_types setting present");
    assert_eq!(setting["control"], "multi_choice");
    assert_eq!(
        setting["options"],
        json!(["AzureMonitorLogs", "Splunk", "EventGrid"])
    );
    let supported_codes: Vec<(&str, &str)> = detail["entry"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["framework"].as_str().unwrap(),
                r["identifier"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(supported_codes, vec![("au-essential-eight", "ISM-1815")]);
    let starter_ids: Vec<&str> = detail["starterControls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["entryId"].as_str().unwrap())
        .collect();
    assert!(
        starter_ids.contains(&"logging-and-monitoring"),
        "{starter_ids:?}"
    );
    assert!(
        starter_ids.contains(&"records-protection"),
        "{starter_ids:?}"
    );

    let (status, cov_view) = get(&app, "/api/connector-coverage", &op).await;
    assert_eq!(status, StatusCode::OK, "{cov_view}");
    let ado_cov = cov_view["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["provider"] == "azure_devops")
        .unwrap();
    let stream_test = ado_cov["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["ruleId"] == "azure-devops-auditing-and-stream-protection")
        .unwrap();
    assert_eq!(stream_test["covers"], true, "{stream_test}");

    // Role boundaries & validation on PUT required_consumer_types setting.
    let setting_path = "/api/test-catalog/azure-devops-auditing-and-stream-protection/settings/required_consumer_types";
    for cookie in [&reviewer, &tester, &participant] {
        let (st, _) = send_raw(
            &app,
            Method::PUT,
            setting_path,
            Some(cookie),
            Some(json!({"state": "operator", "value": {"kind": "names", "names": ["EventGrid"]}})),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let (st_bad, body_bad) = send_raw(
        &app,
        Method::PUT,
        setting_path,
        Some(&op),
        Some(json!({"state": "operator", "value": {"kind": "names", "names": ["Syslog"]}})),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);
    let bad_json: Value = serde_json::from_slice(&body_bad).unwrap();
    assert_eq!(bad_json["parameter"], "required_consumer_types");

    // Save EventGrid requirement -> Run 2 fails because only Splunk is enabled.
    let (st_ok, _) = send_raw(
        &app,
        Method::PUT,
        setting_path,
        Some(&op),
        Some(json!({"state": "operator", "value": {"kind": "names", "names": ["EventGrid"]}})),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    // Cross-workspace isolation: other workspace still sees required_consumer_types unset.
    let (st_other, other_detail) = get(
        &app,
        "/api/test-catalog/azure-devops-auditing-and-stream-protection",
        &other_op,
    )
    .await;
    assert_eq!(st_other, StatusCode::OK, "{other_detail}");
    let other_setting = other_detail["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == "required_consumer_types")
        .unwrap();
    assert_eq!(other_setting["current"], json!({"state": "unset"}));

    let (_, entry2, _) = run_and_find(&pool, &cfg, &ws).await;
    assert_eq!(entry2.outcome, Outcome::Failed);

    // Clear required_consumer_types for remaining scenarios.
    let (st_clear, _) = send_raw(
        &app,
        Method::PUT,
        setting_path,
        Some(&op),
        Some(json!({"state": "cleared"})),
    )
    .await;
    assert_eq!(st_clear, StatusCode::OK);

    // 2. Fail: auditing on + zero streams configured -> Failed (complete coverage, run.complete == true).
    fake.set_path(
        "/northwind/_apis/audit/streams",
        ScriptedResponse::ok_json(json!({"count": 0, "value": []})),
    );
    let (run_zero, entry_zero, _) = run_and_find(&pool, &cfg, &ws).await;
    assert!(run_zero.complete);
    assert_eq!(entry_zero.outcome, Outcome::Failed);
    assert_eq!(entry_zero.coverage_state, "complete");

    // 3. Fail: auditing on + only disabledBySystem stream -> Failed noting auto-disablement.
    fake.set_path(
        "/northwind/_apis/audit/streams",
        ScriptedResponse::ok_json(json!({
            "value": [{
                "id": 201,
                "consumerType": "Splunk",
                "status": 3,
                "statusReason": "Repeated delivery failure"
            }]
        })),
    );
    let (run_sys, entry_sys, _) = run_and_find(&pool, &cfg, &ws).await;
    assert!(run_sys.complete);
    assert_eq!(entry_sys.outcome, Outcome::Failed);
    assert_eq!(entry_sys.coverage_state, "complete");

    // 4. Fail: the operator confirms auditing is off -> Failed (complete) and the audit streams are
    //    not requested.
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({"decoratedAuditLogEntries": [], "hasMore": false})),
    );
    let stream_hits_before = fake.hits("/northwind/_apis/audit/streams");
    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/schedule",
        &op,
        json!({"intervalHours": 24, "enabled": true, "auditingPolicyConfirmed": "off"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (run_op_off, entry_op_off, _) = run_and_find(&pool, &cfg, &ws).await;
    assert!(run_op_off.complete);
    assert_eq!(entry_op_off.outcome, Outcome::Failed);
    assert_eq!(entry_op_off.coverage_state, "complete");
    assert_eq!(
        fake.hits("/northwind/_apis/audit/streams"),
        stream_hits_before,
        "audit streams must not be requested when the operator confirmed auditing is off"
    );

    // Clear auditingPolicyConfirmed back to null.
    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/schedule",
        &op,
        json!({"intervalHours": 24, "enabled": true, "auditingPolicyConfirmed": null}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 5. Insufficient evidence: HTTP 401 and HTTP 403 on Auditing endpoints (after projects 200 OK)
    //    do NOT abort the run to CredentialRefused, and name vso.auditlog + View audit log.
    for (status_code, label) in [
        (StatusCode::UNAUTHORIZED, "auditlog 401"),
        (StatusCode::FORBIDDEN, "auditlog 403"),
    ] {
        fake.set_path(
            "/northwind/_apis/audit/auditlog",
            ScriptedResponse::status_json(status_code, json!({"message": "Access denied"})),
        );
        let (_, entry, details) = run_and_find(&pool, &cfg, &ws).await;
        assert_eq!(entry.outcome, Outcome::InsufficientEvidence, "{label}");
        assert_eq!(
            entry.coverage_reasons,
            vec![open_compliance_connectors::connector_contract::CoverageReason::MissingPermission],
            "{label}"
        );
        assert!(details.contains("vso.auditlog"), "{label}: {details}");
        assert!(details.contains("View audit log"), "{label}: {details}");
    }

    // 401 on audit streams while auditlog succeeded -> InsufficientEvidence naming permission.
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({
            "decoratedAuditLogEntries": [{"timestamp": "2026-12-07T11:55:00Z"}],
            "hasMore": false
        })),
    );
    fake.set_path(
        "/northwind/_apis/audit/streams",
        ScriptedResponse::status_json(StatusCode::UNAUTHORIZED, json!({})),
    );
    let (_, entry_s401, details_s401) = run_and_find(&pool, &cfg, &ws).await;
    assert_eq!(entry_s401.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        entry_s401.coverage_reasons,
        vec![open_compliance_connectors::connector_contract::CoverageReason::MissingPermission]
    );
    assert!(details_s401.contains("vso.auditlog"), "{details_s401}");
    assert!(details_s401.contains("View audit log"), "{details_s401}");

    // 404 on audit streams (preview API unavailable) -> InsufficientEvidence, run.complete == true.
    fake.set_path(
        "/northwind/_apis/audit/streams",
        ScriptedResponse::status_json(StatusCode::NOT_FOUND, json!({"message": "Not found"})),
    );
    let (run_s404, entry_s404, _) = run_and_find(&pool, &cfg, &ws).await;
    assert!(run_s404.complete);
    assert_eq!(entry_s404.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        entry_s404.coverage_reasons,
        vec![open_compliance_connectors::connector_contract::CoverageReason::SourceUnavailable]
    );

    // 6. An empty audit log with an enabled stream, the operator not having confirmed auditing off:
    //    the API alone cannot tell auditing off from no recent entries, so the answer is neither
    //    Passed nor Failed.
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::ok_json(json!({"decoratedAuditLogEntries": [], "hasMore": false})),
    );
    fake.set_path(
        "/northwind/_apis/audit/streams",
        ScriptedResponse::ok_json(json!({
            "count": 1,
            "value": [{"id": 301, "consumerType": "Splunk", "status": "enabled"}]
        })),
    );
    let (run_empty, entry_empty, _) = run_and_find(&pool, &cfg, &ws).await;
    assert!(run_empty.complete);
    assert_eq!(entry_empty.outcome, Outcome::InsufficientEvidence);
    assert_eq!(entry_empty.coverage_state, "complete");

    // 7. A 400 from the audit log whose body says auditing is disabled is an unavailable answer,
    //    whatever it says: Insufficient evidence, until the operator confirms auditing is off.
    fake.set_path(
        "/northwind/_apis/audit/auditlog",
        ScriptedResponse::status_json(
            StatusCode::BAD_REQUEST,
            json!({"message": "Auditing is disabled for this organization."}),
        ),
    );
    let (_, entry_400, _) = run_and_find(&pool, &cfg, &ws).await;
    assert_eq!(entry_400.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        entry_400.coverage_reasons,
        vec![open_compliance_connectors::connector_contract::CoverageReason::SourceUnavailable]
    );
    let (status, _) = post_json(
        &app,
        "/api/connectors/azure-devops/schedule",
        &op,
        json!({"intervalHours": 24, "enabled": true, "auditingPolicyConfirmed": "off"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, entry_400_off, _) = run_and_find(&pool, &cfg, &ws).await;
    assert_eq!(entry_400_off.outcome, Outcome::Failed);
}
