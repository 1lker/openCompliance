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
    test_settings::{self, Change, TestParameterValue},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, Trigger,
    auth::AuthKind,
    rules::pr_approval,
    store,
    test_support::{FakeAdo, ScriptedResponse, TEST_CLIENT_ID},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    test_catalog::tests::{database, get, sign_in},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const ALICE_GUID: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const CAROL_GUID: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";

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
    // The optional permission lookup is refused: the run still reads everything else.
    fake.set_path(
        "/northwind/_apis/securitynamespaces/a6cc6381-a1ca-4b36-b3c1-4e65211e82b6",
        ScriptedResponse::status_json(StatusCode::UNAUTHORIZED, json!({})),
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

    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, contact_email)
         VALUES ($1, 'op-ado', 'op-ado@example.test')",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();
    let (status, recorded) = post_json(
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
    // The email address never stands in for a missing name.
    assert_eq!(recorded["approverMemberId"], "op-ado");
    assert_eq!(recorded.get("recordedByName"), None, "{recorded}");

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

    // Nothing reads the old organization again, so none of its results counts. A project list that
    // could not be read holds the new one back only until it is read.
    let list = "fabrikam/projects";
    let mut left = vec![repo_id, "northwind", "proj-1"];
    for (projects, gone) in [
        (
            ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
            false,
        ),
        (
            ScriptedResponse::ok_json(json!({
                "value": [{"id": "proj-fab", "name": "Platform", "visibility": "private", "state": "wellFormed"}]
            })),
            true,
        ),
        (
            ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
            false,
        ),
    ] {
        fake.set_path("/fabrikam/_apis/projects", projects);
        let claim = {
            let mut conn = pool.acquire().await.unwrap();
            store::claim_now(&mut conn, &ws).await.unwrap().unwrap()
        };
        super::run(&pool, &cfg, &claim, Trigger::Manual, Some("op-ado"))
            .await
            .unwrap();
        let recorded: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM live_connector_heads WHERE workspace_id = $1 AND target_id = $2",
        )
        .bind(&ws)
        .bind(list)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(recorded, 1);
        let now: Vec<String> = sqlx::query_scalar(
            "SELECT repository_id FROM connector_repositories_left
             WHERE workspace_id = $1 AND provider = 'azure_devops' AND returned_at IS NULL
             ORDER BY repository_id COLLATE \"C\"",
        )
        .bind(&ws)
        .fetch_all(&pool)
        .await
        .unwrap();
        left.retain(|target| *target != list);
        if gone {
            left.insert(1, list);
        }
        assert_eq!(now, left);
    }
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

    // The branch is renamed. Azure DevOps answers the old name with an empty list, and an
    // emergency change carried over from an earlier run must not make that a pass or move the
    // checkpoint. A carried change that fails still fails.
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/pullrequests"),
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    fake.set_path(
        &format!("/northwind/Core/_apis/git/repositories/{repo1}/refs"),
        ScriptedResponse::ok_json(json!({"value": []})),
    );
    let checkpoint = async || -> chrono::DateTime<Utc> {
        sqlx::query_scalar(
            "SELECT checkpoint FROM azure_devops_pr_checkpoints WHERE workspace_id = $1",
        )
        .bind(&ws)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = checkpoint().await;
    for (reviewers, expected) in [
        (
            json!([{"id": CAROL_GUID, "vote": 10, "isContainer": false, "votedFor": []}]),
            Outcome::InsufficientEvidence,
        ),
        (json!([]), Outcome::Failed),
    ] {
        sqlx::query(
            "INSERT INTO azure_devops_open_emergency_prs
                 (workspace_id, repository_id, pull_request_id, observed_pr, updated_at)
             VALUES ($1, $2, 88, $3, statement_timestamp())
             ON CONFLICT (workspace_id, repository_id, pull_request_id)
             DO UPDATE SET observed_pr = EXCLUDED.observed_pr",
        )
        .bind(&ws)
        .bind(repo1)
        .bind(json!({
            "pullRequest": {
                "pullRequestId": 88,
                "status": "completed",
                "createdBy": {"id": ALICE_GUID, "uniqueName": "alice@northwind.example"},
                "closedDate": (now - Duration::days(10)).to_rfc3339(),
                "targetRefName": "refs/heads/release",
                "completionOptions": {"bypassPolicy": false},
                "reviewers": reviewers
            },
            "labels": ["emergency"],
            "retrospectiveApproval": null
        }))
        .execute(&pool)
        .await
        .unwrap();
        let mut conn = pool.acquire().await.unwrap();
        let claim = store::claim_now(&mut conn, &ws).await.unwrap().unwrap();
        super::run(&pool, &cfg, &claim, Trigger::Manual, Some("op-branch"))
            .await
            .unwrap();
        let run = store::latest_run(&mut conn, &ws).await.unwrap().unwrap();
        let entry = run
            .receipt
            .0
            .entries
            .iter()
            .find(|e| e.rule_id == "ado-merged-pr-approved" && e.target_id == repo1)
            .unwrap();
        assert_eq!(entry.outcome, expected);
        assert_eq!(checkpoint().await, before);
    }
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
