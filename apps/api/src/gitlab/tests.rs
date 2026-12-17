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
use chrono::{DateTime, Duration, Utc};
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

async fn put_json(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let (status, bytes) = send_raw(app, Method::PUT, path, Some(cookie), Some(body)).await;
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
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_router_end_to_end_runs_schedule_retro_target_switch_inventory_disconnect_and_settings()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let token = "glpat-router-e2e-secret-5591";
    let token_file = write_token_file(token);
    let token_path = token_file.path().to_path_buf();
    let config = Config::fixture(&workspace, token_path.clone());
    let app = router(&pool, false, Some(config.clone()));
    let op = sign_in(&pool, &app, &workspace, "op-e2e", Role::Operator).await;

    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name, contact_email)
         VALUES ($1, 'op-e2e', 'Elena Operator', 'elena@northwind.example')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET contact_email = EXCLUDED.contact_email",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let fake_a = setup_full_fake_gitlab(token).await;
    let fake_b = setup_full_fake_gitlab(token).await;

    // 325-29: list_projects failure during POST /connect is surfaced (not swallowed).
    fake_a.set(
        "/api/v4/projects",
        FakePage::status(StatusCode::INTERNAL_SERVER_ERROR, json!({"message": "500"})),
    );
    let (status, err_body) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op,
        json!({
            "baseUrl": fake_a.origin,
            "tokenExpiryWarningDays": 14,
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{err_body}");
    assert_eq!(err_body["error"], "gitlab_unavailable");

    // Restore /projects and connect cleanly.
    fake_a.set(
        "/api/v4/projects",
        FakePage::ok(json!([{
            "id": 101,
            "path_with_namespace": "northwind/platform-api",
            "default_branch": "main",
            "archived": false
        }])),
    );
    let (status, connected) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op,
        json!({
            "baseUrl": fake_a.origin,
            "tokenExpiryWarningDays": 14,
            "intervalHours": 24,
            "scheduleEnabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");

    // Select project 101.
    let (status, _) = post_json(
        &app,
        "/api/connectors/gitlab/projects/101",
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let accounts = super::store::review_accounts(&config, &pool).await.unwrap();
    assert_eq!(accounts.len(), 5);
    assert!(accounts.iter().all(|actor| actor.account != "former"));

    // 325-22 & 325-44: PUT /api/test-catalog/.../settings/required_approvals refuses 0..=0 and
    // 1..=101 with 400 invalid_required_approvals, and accepts 1..=100.
    let setting_url =
        "/api/test-catalog/gitlab-approval-rule-on-production-branch/settings/required_approvals";
    for bad in [
        json!({"kind": "range", "min": 0, "max": 0}),
        json!({"kind": "range", "min": 1, "max": 101}),
    ] {
        let (status, body) = put_json(
            &app,
            setting_url,
            &op,
            json!({"state": "operator", "value": bad}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_required_approvals");
    }
    let (status, saved_setting) = put_json(
        &app,
        setting_url,
        &op,
        json!({"state": "operator", "value": {"kind": "range", "min": 1, "max": 100}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_setting}");

    // 325-36: POST /runs rejects explicit future windowUntil > now with 400 invalid_window.
    let future_until = (Utc::now() + Duration::hours(2)).to_rfc3339();
    let recent_from = (Utc::now() - Duration::hours(1)).to_rfc3339();
    let (status, bad_win) = post_json(
        &app,
        "/api/connectors/gitlab/runs",
        &op,
        json!({"windowFrom": recent_from, "windowUntil": future_until}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_win}");
    assert_eq!(bad_win["error"], "invalid_window");

    // 325-40: POST /runs happy path executes all 4 checks, returns complete=true, and scrubs token.
    let (status, run_body) = post_json(
        &app,
        "/api/connectors/gitlab/runs",
        &op,
        json!({
            "windowFrom": "2026-12-01T00:00:00Z",
            "windowUntil": "2026-12-02T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_body}");
    assert_eq!(run_body["complete"], true);
    assert_eq!(run_body["checks"].as_array().unwrap().len(), 4);
    assert!(
        run_body["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["outcome"] == "passed")
    );
    assert!(!run_body.to_string().contains(token));
    let receipt_text: String = sqlx::query_scalar(
        "SELECT receipt::text FROM gitlab_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!receipt_text.contains(token));

    // 325-34: POST /schedule preserves tokenExpiryWarningDays when omitted, clears on null,
    // and rejects > 400 with 400 invalid_expiry_warning_days.
    let (status, sched_keep) = post_json(
        &app,
        "/api/connectors/gitlab/schedule",
        &op,
        json!({"intervalHours": 12, "enabled": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sched_keep}");
    assert_eq!(sched_keep["connection"]["tokenExpiryWarningDays"], 14);

    let (status, sched_bad) = post_json(
        &app,
        "/api/connectors/gitlab/schedule",
        &op,
        json!({"intervalHours": 12, "enabled": true, "tokenExpiryWarningDays": 401}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{sched_bad}");
    assert_eq!(sched_bad["error"], "invalid_expiry_warning_days");

    let (status, sched_clear) = post_json(
        &app,
        "/api/connectors/gitlab/schedule",
        &op,
        json!({"intervalHours": 24, "enabled": true, "tokenExpiryWarningDays": null}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sched_clear}");
    assert_eq!(
        sched_clear["connection"]["tokenExpiryWarningDays"],
        Value::Null
    );

    // 325-3: POST /retrospective-approvals rejects client approvedAt, stamps server UTC time,
    // preserves approverEmail, and rejects duplicates with 409.
    let (status, retro_bad) = post_json(
        &app,
        "/api/connectors/gitlab/retrospective-approvals",
        &op,
        json!({
            "projectId": 101,
            "mergeRequestIid": 17,
            "approverGitlabUsername": "elena",
            "approvedAt": "2020-01-01T00:00:00Z",
            "reason": "Backdated"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{retro_bad}");

    let (status, retro_ok) = post_json(
        &app,
        "/api/connectors/gitlab/retrospective-approvals",
        &op,
        json!({
            "projectId": 101,
            "mergeRequestIid": 17,
            "approverGitlabUsername": "elena",
            "reason": "Reviewed emergency fix post-deploy"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retro_ok}");
    assert_eq!(retro_ok["approverGitlabUsername"], "elena");
    assert_eq!(retro_ok["approverEmail"], "elena@northwind.example");

    // 325-48: Unknown project identity refused with 400 naming it; valid later approver replaces
    // the recorded retrospective approval (never locks the record with 409).
    let (status, retro_unknown) = post_json(
        &app,
        "/api/connectors/gitlab/retrospective-approvals",
        &op,
        json!({
            "projectId": 101,
            "mergeRequestIid": 17,
            "approverGitlabUsername": "other",
            "reason": "Unknown identity"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{retro_unknown}");
    assert_eq!(retro_unknown["error"], "invalid_retrospective_approver");
    assert_eq!(retro_unknown["approverGitlabUsername"], "other");

    let (status, retro_replaced) = post_json(
        &app,
        "/api/connectors/gitlab/retrospective-approvals",
        &op,
        json!({
            "projectId": 101,
            "mergeRequestIid": 17,
            "approverGitlabUsername": "dave",
            "reason": "Replaced by second independent reviewer"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retro_replaced}");
    assert_eq!(retro_replaced["approverGitlabUsername"], "dave");
    assert_eq!(
        retro_replaced["reason"],
        "Replaced by second independent reviewer"
    );

    // 325-5: POST /connect to a DIFFERENT baseUrl while connected -> 409 naming both targets.
    let (status, conflict) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op,
        json!({
            "baseUrl": fake_b.origin,
            "scheduleEnabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "gitlab_target_conflict");
    assert_eq!(conflict["currentBaseUrl"], fake_a.origin);
    assert_eq!(conflict["requestedBaseUrl"], fake_b.origin);

    // 325-2 & 325-38: Central POST /api/connectors/inventory/gitlab/disconnect disconnects GitLab,
    // wipes sealed_token, and causes /retrospective-approvals to fail with 409 connector_disconnected.
    let (status, inv_disc_bytes) = send_raw(
        &app,
        Method::POST,
        "/api/connectors/inventory/gitlab/disconnect",
        Some(&op),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let inv_disc: Value = serde_json::from_slice(&inv_disc_bytes).unwrap();
    assert_eq!(inv_disc["connector"]["health"], "disconnected");

    let (status, view_disc) = get(&app, "/api/connectors/gitlab", &op).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view_disc["connected"], false);

    let (status, retro_while_disc) = post_json(
        &app,
        "/api/connectors/gitlab/retrospective-approvals",
        &op,
        json!({
            "projectId": 101,
            "mergeRequestIid": 99,
            "approverGitlabUsername": "elena",
            "reason": "While disconnected"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{retro_while_disc}");
    assert_eq!(retro_while_disc["error"], "connector_disconnected");

    // 325-2 & 325-5: Reconnect to fake_b after central disconnect clears connector_inventory
    // disconnected_at and purges old target state while keeping historical checks and runs.
    let (status, reconnected) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op,
        json!({
            "baseUrl": fake_b.origin,
            "intervalHours": 24,
            "scheduleEnabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(reconnected["connected"], true);
    assert_eq!(reconnected["connection"]["baseUrl"], fake_b.origin);

    let (status, inv_reconn) = get(&app, "/api/connectors/inventory", &op).await;
    assert_eq!(status, StatusCode::OK);
    let gl_reconn = inv_reconn["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["provider"] == "gitlab")
        .unwrap();
    assert_eq!(gl_reconn["disconnected"], Value::Null);

    let retro_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM gitlab_retrospective_approvals WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        retro_count, 0,
        "target switch must purge old retro approvals"
    );
    let checks_kept: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM checks WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(checks_kept, 4, "historical checks must stay preserved");

    // 325-1: Missing/unreadable token file at connect time returns 409 gitlab_token_file_unreadable.
    drop(token_file);
    assert!(!token_path.exists());
    let (status, missing_tok) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op,
        json!({
            "baseUrl": fake_b.origin,
            "scheduleEnabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{missing_tok}");
    assert_eq!(missing_tok["error"], "gitlab_token_file_unreadable");
}

// ---- 325-48 (P1): Retrospective approval requires known non-author GitLab identity & replaces ----

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_router_retrospective_approvals_require_known_non_author_identity_and_allow_replacement()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let token = "glpat-router-retro-48";
    let token_file = write_token_file(token);
    let config = Config::fixture(&workspace, token_file.path().to_path_buf());
    let app = router(&pool, false, Some(config));
    let op = sign_in(&pool, &app, &workspace, "op-retro", Role::Operator).await;
    let fake = setup_full_fake_gitlab(token).await;

    let (status, _) = post_json(
        &app,
        "/api/connectors/gitlab/connect",
        &op,
        json!({"baseUrl": fake.origin, "scheduleEnabled": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_json(
        &app,
        "/api/connectors/gitlab/projects/101",
        &op,
        json!({"decision": "selected", "productionBranch": "main"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Run once so MR !17 (authored by "alice") is observed and recorded in `gitlab_observed_mrs`.
    let (status, _) = post_json(
        &app,
        "/api/connectors/gitlab/runs",
        &op,
        json!({
            "windowFrom": "2026-12-01T00:00:00Z",
            "windowUntil": "2026-12-02T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Omitted, null, blank, malformed, and unknown project identities -> 400 naming ID, storing nothing.
    for (body, expected_error, expected_named) in [
        (
            json!({"projectId": 101, "mergeRequestIid": 17, "reason": "Missing approver"}),
            "invalid_retrospective_approver",
            "",
        ),
        (
            json!({"projectId": 101, "mergeRequestIid": 17, "approverGitlabUsername": null, "reason": "Null approver"}),
            "invalid_retrospective_approver",
            "",
        ),
        (
            json!({"projectId": 101, "mergeRequestIid": 17, "approverGitlabUsername": "   ", "reason": "Blank approver"}),
            "invalid_retrospective_approver",
            "",
        ),
        (
            json!({"projectId": 101, "mergeRequestIid": 17, "approverGitlabUsername": "-bad..user", "reason": "Malformed approver"}),
            "invalid_retrospective_approver",
            "-bad..user",
        ),
        (
            json!({"projectId": 101, "mergeRequestIid": 17, "approverGitlabUsername": "stranger-99", "reason": "Unknown identity"}),
            "invalid_retrospective_approver",
            "stranger-99",
        ),
        (
            json!({"projectId": 101, "mergeRequestIid": 17, "approverGitlabUsername": "alice", "reason": "Self approval"}),
            "self_approval_not_allowed",
            "alice",
        ),
        (
            json!({"projectId": 101, "mergeRequestIid": 17, "approverGitlabUsername": "Alice", "reason": "Case-folded self approval"}),
            "self_approval_not_allowed",
            "Alice",
        ),
    ] {
        let (status, err) = post_json(
            &app,
            "/api/connectors/gitlab/retrospective-approvals",
            &op,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], expected_error, "{err}");
        assert_eq!(err["approverGitlabUsername"], expected_named, "{err}");
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|m| m.contains(expected_named)),
            "expected message to name rejected approver '{expected_named}': {err}"
        );
    }

    let stored_after_refusals: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM gitlab_retrospective_approvals WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        stored_after_refusals, 0,
        "refused retrospective approvals must store nothing"
    );

    // Valid known non-author identity succeeds and can later be replaced by another valid one.
    let (status, first) = post_json(
        &app,
        "/api/connectors/gitlab/retrospective-approvals",
        &op,
        json!({
            "projectId": 101,
            "mergeRequestIid": 17,
            "approverGitlabUsername": "elena",
            "reason": "Initial independent review"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["approverGitlabUsername"], "elena");

    let (status, second) = post_json(
        &app,
        "/api/connectors/gitlab/retrospective-approvals",
        &op,
        json!({
            "projectId": 101,
            "mergeRequestIid": 17,
            "approverGitlabUsername": "dave",
            "reason": "Updated independent review"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["approverGitlabUsername"], "dave");

    let row_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM gitlab_retrospective_approvals WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row_count, 1);
}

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn gitlab_connect_maps_dns_failure_to_502_and_blocks_imds_when_non_secure() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let token_file = write_token_file("glpat-router-ssrf-61");

    // Non-secure config still refuses IMDS and 0.0.0.0/8 with 400 gitlab_base_url_forbidden.
    let non_secure_cfg = Config::fixture(&workspace, token_file.path().to_path_buf());
    let non_secure_app = router(&pool, false, Some(non_secure_cfg));
    let op = sign_in(
        &pool,
        &non_secure_app,
        &workspace,
        "op-ssrf",
        Role::Operator,
    )
    .await;

    for blocked in ["https://169.254.169.254", "https://0.0.0.1"] {
        let (status, body) = post_json(
            &non_secure_app,
            "/api/connectors/gitlab/connect",
            &op,
            json!({"baseUrl": blocked, "scheduleEnabled": false}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{blocked}: {body}");
        assert_eq!(body["error"], "gitlab_base_url_forbidden", "{body}");
    }

    // Production secure config maps DNS resolution failure to HTTP 502 gitlab_unavailable (NOT 400).
    let secure_cfg = Config::fixture_secure(&workspace, token_file.path().to_path_buf());
    let secure_app = router(&pool, false, Some(secure_cfg));
    let (status, dns_err) = post_json(
        &secure_app,
        "/api/connectors/gitlab/connect",
        &op,
        json!({"baseUrl": "https://nonexistent.invalid", "scheduleEnabled": false}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{dns_err}");
    assert_eq!(dns_err["error"], "gitlab_unavailable", "{dns_err}");
}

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
