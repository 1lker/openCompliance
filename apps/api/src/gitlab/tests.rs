//! Router-level integration tests for the GitLab connector routes:
//! role 403 refusal matrix, unauthenticated 401, public-demo 404, cross-workspace 404
//! byte-identical isolation, operator-managed token file & raw-token rejection, private-CA HTTPS
//! connect, `access: Member` + `connectedBy: PersonRef` status shape, `POST /runs` & future-window
//! refusal, `POST /schedule` threshold preservation, `POST /retrospective-approvals` server-stamped
//! time & no-overwrite, target-switch refusal & purge, central inventory disconnect + reconnect,
//! secret scrubbing, and `PUT /api/test-catalog/.../settings/required_approvals` vendor bounds.

use std::{io::Write as _, path::Path, sync::Arc, time::Duration as StdDuration};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use futures_util::FutureExt;
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tempfile::NamedTempFile;
use tower::ServiceExt;

use super::{
    Config,
    test_support::{FakeGitLab, FakePage, FakeTlsGitLab, user_basic},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    test_catalog::tests::{database, get, sign_in},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

fn write_token_file(contents: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file.flush().unwrap();
    file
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

async fn setup_full_fake_gitlab(token_str: &str) -> FakeGitLab {
    let fake = FakeGitLab::start(token_str).await;
    fake.set(
        "/api/v4/projects",
        FakePage::ok(json!([{
            "id": 101,
            "path_with_namespace": "northwind/platform-api",
            "default_branch": "main",
            "archived": false
        }])),
    );
    fake.set(
        "/api/v4/projects/101",
        FakePage::ok(json!({
            "id": 101,
            "path_with_namespace": "northwind/platform-api",
            "default_branch": "main",
            "archived": false
        })),
    );
    fake.set(
        "/api/v4/projects/101/members/all",
        FakePage::ok(json!([
            user_basic(10, "alice", "Alice Author"),
            user_basic(20, "bob", "Bob Reviewer"),
            user_basic(30, "carol", "Carol Reviewer"),
            user_basic(40, "dave", "Dave Reviewer"),
            user_basic(50, "elena", "Elena Operator"),
            {"id":60,"username":"former","name":"Former User","state":"blocked"}
        ])),
    );
    fake.set(
        "/api/v4/projects/101/protected_branches",
        FakePage::ok(json!([{"id": 1, "name": "main", "allow_force_push": false}])),
    );
    fake.set(
        "/api/v4/projects/101/approval_rules",
        FakePage::ok(json!([{
            "id": 9,
            "name": "Production",
            "rule_type": "regular",
            "approvals_required": 1,
            "applies_to_all_protected_branches": true,
            "protected_branches": [{"id": 1, "name": "main"}],
            "eligible_approvers": [user_basic(20, "bob", "Bob Reviewer")]
        }])),
    );
    fake.set(
        "/api/v4/projects/101/approvals",
        FakePage::ok(json!({
            "reset_approvals_on_push": true,
            "selective_code_owner_removals": false,
            "merge_requests_author_approval": false,
            "merge_requests_disable_committers_approval": true,
            "disable_overriding_approvers_per_merge_request": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests",
        FakePage::ok(json!([{
            "iid": 17,
            "target_branch": "main",
            "sha": "abc123head",
            "merge_commit_sha": "merge999sha",
            "merged_at": "2026-12-01T12:00:00Z",
            "author": user_basic(10, "alice", "Alice Author"),
            "merge_user": user_basic(20, "bob", "Bob Reviewer"),
            "labels": []
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approvals",
        FakePage::ok(json!({
            "approvals_required": 1,
            "approvals_left": 0,
            "approved_by": [{
                "user": user_basic(20, "bob", "Bob Reviewer"),
                "approved_at": "2026-12-01T11:00:00Z"
            }],
            "merge_request_approvers_available": true,
            "multiple_approval_rules_available": true
        })),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/versions",
        FakePage::ok(json!([{
            "id": 55,
            "head_commit_sha": "abc123head",
            "created_at": "2026-12-01T10:00:00Z"
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/notes",
        FakePage::ok(json!([{
            "id": 77,
            "body": "approved this merge request",
            "author": user_basic(20, "bob", "Bob Reviewer"),
            "created_at": "2026-12-01T11:00:00Z",
            "system": true
        }])),
    );
    fake.set(
        "/api/v4/projects/101/merge_requests/17/approval_state",
        FakePage::ok(json!({"approval_rules_overwritten": false})),
    );
    fake
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_router_enforces_roles_demo_mode_and_auth() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let token_file = write_token_file("glpat-role-matrix-token");
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let app = router(&pool, false, Some(config));
    let demo_app = router(&pool, true, None);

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

    for (method, path, body) in &routes {
        let (status, _) = send_raw(&demo_app, method.clone(), path, None, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "demo {method} {path}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_router_isolates_workspaces_trusts_private_ca_hides_tokens_and_checks_status_shape()
{
    let pool = database().await;
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();

    let token = "glpat-router-secret-never-leak-8842";
    let token_file = write_token_file(token);
    let config = Config::fixture(&ws_a, token_file.path().to_path_buf());
    let app = router(&pool, false, Some(config));
    let op_a = sign_in(&pool, &app, &ws_a, "op-a", Role::Operator).await;
    let op_b = sign_in(&pool, &app, &ws_b, "op-b", Role::Operator).await;

    let fake_tls = FakeTlsGitLab::start(token).await;

    // 325-1: JSON body carrying a raw `token` field MUST be refused with 400 and never stored.
    let (status, refused) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op_a,
        json!({
            "baseUrl": fake_tls.origin,
            "token": token,
            "caCertPem": fake_tls.ca_cert_pem,
            "scheduleEnabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    let row_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM gitlab_connections WHERE workspace_id = $1")
            .bind(&ws_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row_count, 0);

    // Connect using server-side OPEN_COMPLIANCE_GITLAB_TOKEN_FILE (no `token` in body).
    let (status, connected) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op_a,
        json!({
            "baseUrl": fake_tls.origin,
            "caCertPem": fake_tls.ca_cert_pem,
            "tokenExpiryWarningDays": 14,
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert_eq!(connected["configured"], true);
    assert_eq!(connected["connected"], true);
    // 325-20: Status carries `access: Member` and `connection.connectedBy: PersonRef` (no raw memberId field).
    assert_eq!(connected["access"]["workspaceId"], ws_a);
    assert_eq!(connected["access"]["memberId"], "op-a");
    assert!(connected["connection"]["connectedBy"].is_object());
    assert!(connected["connection"].get("connectedByMemberId").is_none());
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

    // Workspace B sees configured=false, connected=false, and byte-identical 404s for Workspace A's
    // project vs an unrelated project ID.
    let (status, view_b) = get(&app, "/api/connectors/gitlab", &op_b).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view_b["configured"], false);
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

    // Workspace A selects project 101 over private-CA TLS, sees gitlab on inventory, disconnects
    // via /gitlab/disconnect, wipes sealed_token, and sees disconnected state in inventory.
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
    let gl_row = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "gitlab")
        .expect("gitlab row in inventory");
    assert_eq!(gl_row["disconnected"], Value::Null);

    // A token changed while connected belongs to this address too.
    let changed = format!("glpat-{}", access::random_token().unwrap());
    std::fs::write(token_file.path(), &changed).unwrap();
    let (status, disconnected_bytes) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/gitlab/disconnect",
        Some(&op_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let disconnected: Value = serde_json::from_slice(&disconnected_bytes).unwrap();
    assert_eq!(disconnected["connected"], false);

    // Second disconnect returns 404 (325-38).
    let (status, _) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/gitlab/disconnect",
        Some(&op_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let wiped: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT sealed_token FROM gitlab_connections WHERE workspace_id = $1")
            .bind(&ws_a)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(wiped.is_none(), "disconnect must wipe sealed_token");

    // Central inventory now shows GitLab disconnected.
    let (status, inv_after) = get(&app, "/api/connectors/inventory", &op_a).await;
    assert_eq!(status, StatusCode::OK);
    let gl_after = inv_after["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "gitlab")
        .unwrap();
    assert_eq!(gl_after["health"], "disconnected");
    assert!(gl_after["disconnected"].is_object());

    // Runs are refused while disconnected (409 connector_disconnected).
    let (status, run_refused_bytes) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/gitlab/runs",
        Some(&op_a),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let run_refused: Value = serde_json::from_slice(&run_refused_bytes).unwrap();
    assert_eq!(run_refused["error"], "connector_disconnected");

    // The kept token goes to no other address, also when its file is written again.
    let new_token = format!("glpat-{}", access::random_token().unwrap());
    let other = setup_full_fake_gitlab(&new_token).await;
    let elsewhere = json!({"baseUrl": other.origin, "scheduleEnabled": false});
    let connect = "/api/connectors/gitlab/connect";
    for kept in [changed.as_str(), token, changed.as_str()] {
        let (status, refused) = post_json(&app, connect, &op_a, elsewhere.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "connector_secret_required");
        std::fs::write(token_file.path(), kept).unwrap();
    }
    assert!(other.seen_tokens().is_empty());
    // The same address written another way keeps its token.
    let respelled = format!("{}/", fake_tls.origin.replacen("https", "HTTPS", 1));
    std::fs::write(token_file.path(), token).unwrap();
    let same = json!({
        "baseUrl": respelled,
        "caCertPem": fake_tls.ca_cert_pem,
        "scheduleEnabled": false
    });
    let (status, back) = post_json(&app, connect, &op_a, same).await;
    assert_eq!(status, StatusCode::OK, "{back}");
    let leave = "/api/connectors/gitlab/disconnect";
    let (status, _) = send_raw(&app, Method::POST, leave, Some(&op_a), None).await;
    assert_eq!(status, StatusCode::OK);

    // Without recorded tokens, as after an update, the one in the file belongs to the old address.
    sqlx::query(
        "UPDATE gitlab_connections SET disconnected_token_digests = NULL WHERE workspace_id = $1",
    )
    .bind(&ws_a)
    .execute(&pool)
    .await
    .unwrap();
    for _ in 0..2 {
        std::fs::write(token_file.path(), token).unwrap();
        let (status, refused) = post_json(&app, connect, &op_a, elsewhere.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "connector_secret_required");
    }
    assert!(other.seen_tokens().is_empty());
    std::fs::write(token_file.path(), &new_token).unwrap();
    let (status, moved) = post_json(&app, connect, &op_a, elsewhere).await;
    assert_eq!(status, StatusCode::OK, "{moved}");
}

// ---- 325-48 (P1): Retrospective approval requires known non-author GitLab identity & replaces ----

// ---- 325-56 (P2): Concurrent canonical lock order (connector_inventory before gitlab_connections) ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_concurrent_inventory_and_provider_disconnect_and_connect_never_deadlock() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let token = "glpat-router-lock-56";
    let token_file = write_token_file(token);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let app = router(&pool, false, Some(config));
    let op = sign_in(&pool, &app, &workspace, "op-lock", Role::Operator).await;
    let fake = setup_full_fake_gitlab(token).await;

    for round in 0..8 {
        let (status, body) = post_json(
            &app,
            "/api/connectors/gitlab/connect",
            &op,
            json!({"baseUrl": fake.origin, "scheduleEnabled": false}),
        )
        .await;
        assert!(
            matches!(status, StatusCode::OK | StatusCode::CONFLICT),
            "round {round} setup connect: {status} {body}"
        );

        let (inv_disc, gl_disc, gl_conn, gl_proj) = tokio::join!(
            send_raw(
                &app,
                Method::POST,
                "/api/connectors/inventory/gitlab/disconnect",
                Some(&op),
                None,
            ),
            send_raw(
                &app,
                Method::POST,
                "/api/connectors/gitlab/disconnect",
                Some(&op),
                None,
            ),
            post_json(
                &app,
                "/api/connectors/gitlab/connect",
                &op,
                json!({"baseUrl": fake.origin, "scheduleEnabled": false}),
            ),
            post_json(
                &app,
                "/api/connectors/gitlab/projects/101",
                &op,
                json!({"decision": "selected", "productionBranch": "main"}),
            ),
        );

        for (label, status) in [
            ("inventory/disconnect", inv_disc.0),
            ("gitlab/disconnect", gl_disc.0),
            ("gitlab/connect", gl_conn.0),
            ("gitlab/projects/101", gl_proj.0),
        ] {
            assert!(
                !status.is_server_error(),
                "round {round} {label} returned server error {status} (possible PostgreSQL deadlock)"
            );
        }
    }

    // Deterministic canonical lock-order proof (325-56): hold `connector_inventory` `FOR UPDATE`
    // in `tx_hold`, start `POST /api/connectors/gitlab/disconnect`, wait until it blocks on
    // `tx_hold`, and prove `gitlab_connections` is STILL unlocked via `FOR UPDATE NOWAIT`.
    // Inverting lock order (`gitlab_connections` before `connector_inventory`) fails with 55P03.
    let (status, _) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op,
        json!({"baseUrl": fake.origin, "scheduleEnabled": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut tx_hold = pool.begin().await.unwrap();
    let hold_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_hold)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM connector_inventory
         WHERE workspace_id = $1 AND provider = 'gitlab'
         FOR UPDATE",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx_hold)
    .await
    .unwrap();

    let app_disc = app.clone();
    let op_disc = op.clone();
    let disc_task = tokio::spawn(async move {
        send_raw(
            &app_disc,
            Method::POST,
            "/api/connectors/gitlab/disconnect",
            Some(&op_disc),
            None,
        )
        .await
    });

    let mut saw_blocked = false;
    for _ in 0..80 {
        let blocked: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_stat_activity
             WHERE $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(hold_pid)
        .fetch_one(&pool)
        .await
        .unwrap();
        if blocked > 0 {
            saw_blocked = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        saw_blocked,
        "gitlab/disconnect must wait on connector_inventory lock"
    );

    let mut tx_probe = pool.begin().await.unwrap();
    let probe_res = sqlx::query(
        "SELECT 1 FROM gitlab_connections
         WHERE workspace_id = $1
         FOR UPDATE NOWAIT",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx_probe)
    .await;
    tx_probe.rollback().await.unwrap();
    tx_hold.rollback().await.unwrap();
    let (disc_status, _) = disc_task.await.unwrap();
    assert!(
        probe_res.is_ok(),
        "325-56: gitlab/disconnect MUST NOT lock gitlab_connections before connector_inventory: {probe_res:?}"
    );
    assert_eq!(disc_status, StatusCode::OK);
}

// ---- 325-61 (P2): DNS resolution failure -> 502 & non-secure IMDS blocked -> 400 ----

// ---- 325-60 (P2), 325-62 (P3), 325-63 (P3): Manual lease release, mid-probe fence bump, concurrent disconnect ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_manual_run_releases_lease_on_mid_flight_error_and_disconnect_and_decide_project_survives_fence_bump()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let token = "glpat-router-lease-60";
    let token_file = write_token_file(token);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let app = router(&pool, false, Some(config));
    let op = sign_in(&pool, &app, &workspace, "op-lease", Role::Operator).await;
    let fake = setup_full_fake_gitlab(token).await;

    let (status, _) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op,
        json!({"baseUrl": fake.origin, "scheduleEnabled": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. 325-62: `decide_project` MUST succeed even when a concurrent run bumps `claim_fence`
    //    while the live GitLab project probe is in flight.
    let (entered_probe, release_probe) = fake.pause_once_on("/api/v4/projects/101");
    let app_probe = app.clone();
    let op_probe = op.clone();
    let decide_task = tokio::spawn(async move {
        post_json(
            &app_probe,
            "/api/connectors/gitlab/projects/101",
            &op_probe,
            json!({"decision": "selected", "productionBranch": "main"}),
        )
        .await
    });
    entered_probe.await.unwrap();
    sqlx::query(
        "UPDATE gitlab_connections SET claim_fence = claim_fence + 1 WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let _ = release_probe.send(());
    let (decide_status, decide_body) = decide_task.await.unwrap();
    assert_eq!(
        decide_status,
        StatusCode::OK,
        "decide_project must survive mid-probe claim_fence bump: {decide_body}"
    );

    // 2. 325-60: Manual `POST /runs` MUST release its claimed `lease_until` on mid-flight error
    //    (here, member demotion during HTTP triggers `RunError::Refused` without touching
    //    `gitlab_connections`), so an immediate follow-up run succeeds instead of 409 for 180s.
    let (entered_run1, release_run1) = fake.pause_once_on("/api/v4/projects/101");
    let app_run1 = app.clone();
    let op_run1 = op.clone();
    let run1_task = tokio::spawn(async move {
        post_json(
            &app_run1,
            "/api/connectors/gitlab/runs",
            &op_run1,
            json!({
                "windowFrom": "2026-12-01T00:00:00Z",
                "windowUntil": "2026-12-02T00:00:00Z"
            }),
        )
        .await
    });
    entered_run1.await.unwrap();
    let held_during_run: bool = sqlx::query_scalar(
        "SELECT lease_until IS NOT NULL FROM gitlab_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        held_during_run,
        "manual run must hold lease while in-flight"
    );
    sqlx::query(
        "UPDATE workspace_members SET role = 'reviewer'
         WHERE workspace_id = $1 AND member_id = 'op-lease'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let _ = release_run1.send(());
    let (run1_status, run1_body) = run1_task.await.unwrap();
    assert_eq!(run1_status, StatusCode::FORBIDDEN, "{run1_body}");
    let lease_after_err: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT lease_until FROM gitlab_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        lease_after_err.is_none(),
        "325-60: manual lease MUST be released immediately on mid-flight error"
    );

    // Restore operator role and verify an immediate follow-up run succeeds (no 180s lock-out).
    sqlx::query(
        "UPDATE workspace_members SET role = 'operator'
         WHERE workspace_id = $1 AND member_id = 'op-lease'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, followup) = post_json(
        &app,
        "/api/connectors/gitlab/runs",
        &op,
        json!({
            "windowFrom": "2026-12-01T00:00:00Z",
            "windowUntil": "2026-12-02T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "follow-up manual run must not hit 409 gitlab_run_in_progress: {followup}"
    );
    let checks_before_disc: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM checks WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();

    // 3. 325-63: Concurrent central inventory disconnect during an in-flight manual run aborts
    //    the commit with 409 connector_disconnected, leaves lease_until NULL, and writes 0 checks.
    let (entered_run2, release_run2) = fake.pause_once_on("/api/v4/projects/101");
    let app_run2 = app.clone();
    let op_run2 = op.clone();
    let run2_task = tokio::spawn(async move {
        post_json(
            &app_run2,
            "/api/connectors/gitlab/runs",
            &op_run2,
            json!({
                "windowFrom": "2026-11-30T00:00:00Z",
                "windowUntil": "2026-12-01T00:00:00Z"
            }),
        )
        .await
    });
    entered_run2.await.unwrap();
    let (disc_status, _) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/inventory/gitlab/disconnect",
        Some(&op),
        None,
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK);
    let _ = release_run2.send(());
    let (run2_status, run2_body) = run2_task.await.unwrap();
    assert_eq!(run2_status, StatusCode::CONFLICT, "{run2_body}");
    assert_eq!(run2_body["error"], "connector_disconnected", "{run2_body}");

    let lease_after_disc: Option<chrono::DateTime<Utc>> =
        sqlx::query_scalar("SELECT lease_until FROM gitlab_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(lease_after_disc.is_none());
    let checks_after_disc: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM checks WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        checks_after_disc, checks_before_disc,
        "in-flight run aborted by concurrent disconnect must commit 0 post-disconnect checks"
    );
}

// ---- 325-65 (P2): Manual run verifies session before claiming lease or calling GitLab ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_manual_run_refused_session_does_not_bump_claim_fence() {
    let base_url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run_with_options(&base_url, "oc_gl_fence", 10, |pool, options| async move {
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        let app_tag = format!("gl-fence-{}", &workspace[..workspace.len().min(16)]);
        let app_pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options.application_name(&app_tag))
            .await
            .unwrap();
        let result = std::panic::AssertUnwindSafe(async {
            let token = "glpat-router-fence-65";
            let token_file = write_token_file(token);
            let config = Config::fixture(&workspace, token_file.path().to_path_buf());
            let app = router(&app_pool, false, Some(config));
            let op = sign_in(&pool, &app, &workspace, "op-fence", Role::Operator).await;
            let fake = setup_full_fake_gitlab(token).await;

            let (status, _) = post_json(
                &app,
                "/api/connectors/gitlab/connect",
                &op,
                json!({"baseUrl": fake.origin, "scheduleEnabled": false}),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let (decide_status, _) = post_json(
                &app,
                "/api/connectors/gitlab/projects/101",
                &op,
                json!({"decision": "selected", "productionBranch": "main"}),
            )
            .await;
            assert_eq!(decide_status, StatusCode::OK);
            fake.reset_hits();

            let fence_before: i64 = sqlx::query_scalar(
                "SELECT claim_fence FROM gitlab_connections WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();

            // Hold `oidc_session_policy FOR UPDATE`, spawn `POST /runs`, wait until OUR tagged
            // connection passes `session_member` in `access::current_member` and blocks on
            // `oidc_session_policy`, then delete our workspace's row from `sessions` and commit.
            // `current_member` succeeds, so `claim_manual_lease` MUST re-verify
            // `access::require_same_member` BEFORE bumping `claim_fence`, setting `lease_until`,
            // or calling GitLab (325-65).
            let mut policy_tx = pool.begin().await.unwrap();
            let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *policy_tx)
                .await
                .unwrap();
            sqlx::query("SELECT 1 FROM oidc_session_policy WHERE id FOR UPDATE")
                .fetch_one(&mut *policy_tx)
                .await
                .unwrap();

            let req = tokio::spawn({
                let (app, op) = (app.clone(), op.clone());
                async move { post_json(&app, "/api/connectors/gitlab/runs", &op, json!({})).await }
            });
            let deadline = tokio::time::Instant::now() + StdDuration::from_secs(15);
            loop {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                         SELECT 1
                         FROM pg_stat_activity
                         WHERE application_name = $2 AND $1 = ANY(pg_blocking_pids(pid))
                     )",
                )
                .bind(holder_pid)
                .bind(&app_tag)
                .fetch_one(&pool)
                .await
                .unwrap();
                if blocked {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for POST /runs ({app_tag}) to block on oidc_session_policy"
                );
                tokio::time::sleep(StdDuration::from_millis(5)).await;
            }
            sqlx::query("DELETE FROM sessions WHERE workspace_id = $1")
                .bind(&workspace)
                .execute(&mut *policy_tx)
                .await
                .unwrap();
            policy_tx.commit().await.unwrap();

            let (status, body) = req.await.unwrap();
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

            let (fence_after, lease_after): (i64, Option<DateTime<Utc>>) = sqlx::query_as(
                "SELECT claim_fence, lease_until FROM gitlab_connections WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(
                fence_after, fence_before,
                "325-65: refused manual run session must NOT bump claim_fence"
            );
            assert!(
                lease_after.is_none(),
                "325-65: refused manual run session must NOT claim lease_until"
            );
            assert!(
                fake.requests().is_empty(),
                "325-65: refused manual run session must NOT trigger upstream GitLab HTTP requests, got: {:?}",
                fake.requests()
            );
        })
        .catch_unwind()
        .await;
        app_pool.close().await;
        if let Err(payload) = result {
            std::panic::resume_unwind(payload);
        }
    })
    .await;
}
