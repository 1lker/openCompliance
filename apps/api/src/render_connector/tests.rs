//! End-to-end router tests for the Render connector through the real `crate::app` router,
//! PostgreSQL, and `FakeRender`. No test calls Render.

use std::{panic::AssertUnwindSafe, path::PathBuf, sync::Arc, time::Duration as StdDuration};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use futures_util::FutureExt;
use open_compliance_connectors::hr_roster::{self, Person, Roster, Status as HrStatus};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use url::Url;

use super::{
    Config,
    rules::{RULES, Receipt},
    run_due_once,
    test_support::{
        FakeRender, ORG_AUDIT_TOKEN, ORG_ID, OWNER_ID, Page, WORKSPACE_TOKEN, compliant_parameters,
        write_secret_file,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::{Provider, portable},
    installation_identity::{self, ConfirmableInstallationMode},
    test_catalog::tests::{app, database, get, sign_in},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn post(app: &Router, path: &str, cookie: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut builder = Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

async fn export_connector_record(
    app: &Router,
    check_id: &str,
    cookie: &str,
    workspace: &str,
) -> (StatusCode, String, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{check_id}/connector-record"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(json!({ "workspaceId": workspace }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let digest = response
        .headers()
        .get("x-content-sha256")
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (status, digest, bytes.to_vec())
}

fn router_with_render(
    pool: &PgPool,
    workspace: &str,
    fake: &FakeRender,
    token_file: PathBuf,
    org_id: Option<String>,
    org_audit_token_file: Option<PathBuf>,
) -> (Router, Arc<Config>) {
    let config = Config::fixture(
        workspace,
        fake.origin.clone(),
        token_file,
        org_id,
        org_audit_token_file,
    );
    let router = app(pool, None).layer(Extension(config.clone()));
    (router, config)
}

fn unique_workspace(prefix: &str) -> String {
    format!(
        "{prefix}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

fn seed_roster() -> Roster {
    let today = Utc::now().date_naive();
    Roster {
        as_of: Utc::now(),
        complete: true,
        people: vec![
            Person {
                id: "wkr-ana".to_owned(),
                status: HrStatus::Active,
                source_status: "ACTIVE".to_owned(),
                start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 10).unwrap()),
                end_date: None,
                work_email: Some("ana@northwind.example".to_owned()),
                manager_id: None,
                department: Some("Engineering".to_owned()),
                title: Some("CTO".to_owned()),
            },
            Person {
                id: "wkr-ben".to_owned(),
                status: HrStatus::Active,
                source_status: "ACTIVE".to_owned(),
                start_date: Some(NaiveDate::from_ymd_opt(2025, 3, 1).unwrap()),
                end_date: None,
                work_email: Some("ben@northwind.example".to_owned()),
                manager_id: Some("wkr-ana".to_owned()),
                department: Some("Engineering".to_owned()),
                title: Some("Engineer".to_owned()),
            },
            Person {
                id: "wkr-cleo".to_owned(),
                status: HrStatus::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: Some(NaiveDate::from_ymd_opt(2024, 6, 1).unwrap()),
                end_date: Some(today - Duration::days(10)),
                work_email: Some("cleo@northwind.example".to_owned()),
                manager_id: Some("wkr-ana".to_owned()),
                department: Some("Engineering".to_owned()),
                title: Some("Engineer".to_owned()),
            },
        ],
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn render_routes_refuse_unauthenticated_and_non_operator_roles() {
    let pool = database().await;
    let fake = FakeRender::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ws_file = write_secret_file(dir.path(), "render-ws", WORKSPACE_TOKEN);
    let workspace = unique_workspace("ws-render-auth");
    let (router, _) = router_with_render(&pool, &workspace, &fake, ws_file, None, None);

    let (status, _) = post(&router, "/api/connectors/render/connect", None, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    for role in [Role::Reviewer, Role::Tester, Role::Participant] {
        let cookie = sign_in(&pool, &router, &workspace, &format!("u-{role:?}"), role).await;
        let (get_status, get_body) = get(&router, "/api/connectors/render", &cookie).await;
        assert_eq!(get_status, StatusCode::FORBIDDEN, "{get_body}");
        assert_eq!(get_body["error"], "role_not_allowed");

        let (post_status, post_body) = post(
            &router,
            "/api/connectors/render/connect",
            Some(&cookie),
            json!({}),
        )
        .await;
        assert_eq!(post_status, StatusCode::FORBIDDEN, "{post_body}");
        assert_eq!(post_body["error"], "role_not_allowed");
    }

    let other_ws = unique_workspace("ws-render-other");
    let other_op = sign_in(&pool, &router, &other_ws, "other-op", Role::Operator).await;
    let (status, _) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&other_op),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn render_connect_refuses_raw_tokens_invalid_params_unpaired_org_and_org_probe_errors() {
    let pool = database().await;
    let fake = FakeRender::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ws_file = write_secret_file(dir.path(), "render-ws", WORKSPACE_TOKEN);
    let workspace = unique_workspace("ws-render-val");
    let (router, _) = router_with_render(&pool, &workspace, &fake, ws_file.clone(), None, None);
    let operator = sign_in(&pool, &router, &workspace, "op-val", Role::Operator).await;

    // Raw token, orgAuditToken, unknown fields, and dot-segment IDs are refused and never stored.
    for body in [
        json!({ "token": WORKSPACE_TOKEN }),
        json!({ "orgAuditToken": ORG_AUDIT_TOKEN }),
        json!({ "unknownField": true }),
        json!({ "ownerId": ".." }),
        json!({ "orgId": ".." }),
    ] {
        let (status, resp) = post(
            &router,
            "/api/connectors/render/connect",
            Some(&operator),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    }

    // orgId without server-configured org audit token file -> 400 render_org_audit_pair_required.
    let (status, resp) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "orgId": ORG_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"], "render_org_audit_pair_required");

    // Out-of-range numeric parameters return HTTP 400 naming the parameter.
    for (param_json_key, expected_fragment, value) in [
        ("leaverGraceDays", "leaver_grace_days", json!(u32::MAX)),
        (
            "auditLogLookbackDays",
            "audit_log_lookback_days",
            json!(u32::MAX),
        ),
        (
            "orgAuditLogLookbackDays",
            "org_audit_log_lookback_days",
            json!(u32::MAX),
        ),
        (
            "minAllowedPrefixLength",
            "min_allowed_prefix_length",
            json!(33),
        ),
        (
            "initialBackupGraceHours",
            "initial_backup_grace_hours",
            json!(u32::MAX),
        ),
        (
            "minRecoveryWindowDays",
            "min_recovery_window_days",
            json!(u32::MAX),
        ),
        (
            "verificationGraceHours",
            "verification_grace_hours",
            json!(u32::MAX),
        ),
        (
            "maxSnapshotAgeHours",
            "max_snapshot_age_hours",
            json!(u32::MAX),
        ),
        (
            "maxCredentialAgeDays",
            "max_credential_age_days",
            json!(u32::MAX),
        ),
        (
            "staleCredentialGraceDays",
            "stale_credential_grace_days",
            json!(u32::MAX),
        ),
    ] {
        let mut params = serde_json::Map::new();
        params.insert(param_json_key.to_owned(), value);
        let (status, resp) = post(
            &router,
            "/api/connectors/render/connect",
            Some(&operator),
            json!({ "parameters": Value::Object(params) }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{param_json_key}: {resp}");
        assert!(
            resp["error"]
                .as_str()
                .unwrap_or_default()
                .contains(expected_fragment),
            "expected `{expected_fragment}` in error for {param_json_key}: {resp}"
        );
    }

    // Non-401/non-PlanNotIncluded org audit probe errors must fail connect.
    let org_file = write_secret_file(dir.path(), "render-org", ORG_AUDIT_TOKEN);
    let workspace_org = unique_workspace("ws-render-org-probe");
    let (router_org, _) = router_with_render(
        &pool,
        &workspace_org,
        &fake,
        ws_file.clone(),
        Some(ORG_ID.to_owned()),
        Some(org_file),
    );
    let op_org = sign_in(&pool, &router_org, &workspace_org, "op-org", Role::Operator).await;

    fake.set(
        &format!("/v1/organizations/{ORG_ID}/audit-logs"),
        vec![Page::forbidden_scope("org_audit_logs:read")],
    );
    let (status, resp) = post(
        &router_org,
        "/api/connectors/render/connect",
        Some(&op_org),
        json!({ "ownerId": OWNER_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{resp}");
    assert_eq!(resp["error"], "render_scope_missing");

    fake.set(
        &format!("/v1/organizations/{ORG_ID}/audit-logs"),
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR, json!({}))],
    );
    let (status, resp) = post(
        &router_org,
        "/api/connectors/render/connect",
        Some(&op_org),
        json!({ "ownerId": OWNER_ID }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{resp}");
    assert_eq!(resp["error"], "render_unavailable");

    // Removed secret file fails connect with 400 and never stores a connection row.
    std::fs::remove_file(&ws_file).unwrap();
    let (status, resp) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{resp}");
    assert_eq!(resp["error"], "render_token_file_unreadable");

    let stored_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM render_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_rows, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn render_connect_verify_run_with_hr_roster_portable_export_and_health_exemptions() {
    let pool = database().await;
    let fake = FakeRender::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ws_file = write_secret_file(dir.path(), "render-ws", WORKSPACE_TOKEN);
    let org_file = write_secret_file(dir.path(), "render-org", ORG_AUDIT_TOKEN);
    let workspace = unique_workspace("ws-render-flow");
    let (router, _) = router_with_render(
        &pool,
        &workspace,
        &fake,
        ws_file.clone(),
        Some(ORG_ID.to_owned()),
        Some(org_file),
    );
    let operator = sign_in(&pool, &router, &workspace, "op-render", Role::Operator).await;

    // Seed complete HR roster so all 29 rules pass in full.
    let mut conn = pool.acquire().await.unwrap();
    hr_roster::record(&mut conn, &workspace, Provider::Rippling, &seed_roster())
        .await
        .unwrap();
    drop(conn);

    // 1. Connect via server secret files (no tokens in request body).
    let (status, connected) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({
            "ownerId": OWNER_ID,
            "plan": "enterprise",
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert_eq!(connected["secretReference"], ws_file.display().to_string());
    assert!(!connected.to_string().contains(WORKSPACE_TOKEN));
    assert!(!connected.to_string().contains(ORG_AUDIT_TOKEN));

    // Tokens sealed at rest.
    let (sealed_ws, sealed_org): (Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT sealed_token, sealed_org_audit_token FROM render_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !sealed_ws
            .windows(WORKSPACE_TOKEN.len())
            .any(|w| w == WORKSPACE_TOKEN.as_bytes())
    );
    let sealed_org = sealed_org.expect("org audit token should be sealed");
    assert!(
        !sealed_org
            .windows(ORG_AUDIT_TOKEN.len())
            .any(|w| w == ORG_AUDIT_TOKEN.as_bytes())
    );

    // 2. Verify & schedule.
    let (v_status, v_body) = post(
        &router,
        "/api/connectors/render/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_status, StatusCode::OK, "{v_body}");
    assert_eq!(v_body["health"], "verified");
    assert!(!v_body.to_string().contains(WORKSPACE_TOKEN));

    let (s_status, s_body) = post(
        &router,
        "/api/connectors/render/schedule",
        Some(&operator),
        json!({"intervalHours": 12, "enabled": true}),
    )
    .await;
    assert_eq!(s_status, StatusCode::OK, "{s_body}");

    // 3. Run now -> all 29 checks passed, complete == true, offline replay matches, no secret calls.
    let (run_status, run_body) = post(
        &router,
        "/api/connectors/render/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(run_status, StatusCode::OK, "{run_body}");
    assert_eq!(run_body["health"], "verified");
    assert_eq!(run_body["latestRun"]["complete"], true);

    for path in fake.called_paths() {
        for forbidden in [
            "/webhooks",
            "/connection-info",
            "/exports",
            "/env-vars",
            "/secret-files",
        ] {
            assert!(
                !path.contains(forbidden),
                "forbidden Render endpoint called: {path}"
            );
        }
    }

    let records: Vec<(String, String, String, Value)> = sqlx::query_as(
        "SELECT r.check_id, r.rule_id, c.status::text, r.record
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.provider = 'render'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        records.len(),
        RULES.len(),
        "expected all 29 Render rules recorded"
    );
    for (_, rule_id, status_str, _) in &records {
        assert_eq!(
            status_str, "passed",
            "expected {rule_id} to pass with seeded HR roster"
        );
    }

    // Export one check via POST /api/checks/{id}/connector-record & verify offline + tamper check.
    let first_check_id = &records[0].0;
    let (exp_status, digest, bytes) =
        export_connector_record(&router, first_check_id, &operator, &workspace).await;
    assert_eq!(exp_status, StatusCode::OK);
    let verified = portable::verify(&bytes[..], &digest, RULES.iter().copied()).unwrap();
    assert_eq!(verified.check_id, *first_check_id);
    let mut tampered = bytes.clone();
    tampered[0] ^= 0x01;
    assert!(portable::verify(&tampered[..], &digest, RULES.iter().copied()).is_err());

    let receipt_json: Value = sqlx::query_scalar(
        "SELECT receipt FROM render_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!receipt_json.to_string().contains(WORKSPACE_TOKEN));
    assert!(!receipt_json.to_string().contains(ORG_AUDIT_TOKEN));
    let receipt: Receipt = serde_json::from_value(receipt_json).expect("decode Render receipt");
    let replayed = receipt.replay();
    for (_, rule_id, status_str, record_json) in &records {
        let s = record_json.to_string();
        assert!(
            !s.contains(WORKSPACE_TOKEN),
            "workspace token leaked in {rule_id}"
        );
        assert!(
            !s.contains(ORG_AUDIT_TOKEN),
            "org audit token leaked in {rule_id}"
        );
        let assessment = replayed
            .assessments
            .iter()
            .find(|a| a.rule_id == *rule_id)
            .unwrap_or_else(|| panic!("missing replayed assessment for {rule_id}"));
        assert_eq!(
            serde_json::to_value(assessment.outcome).unwrap(),
            json!(status_str),
            "offline replay mismatch for {rule_id}"
        );
    }

    // 4. Plan-gated audit log endpoint -> InsufficientEvidence (OutOfLicence), but run stays
    //    complete == true and health == "verified".
    fake.set(
        &format!("/v1/owners/{OWNER_ID}/audit-logs"),
        vec![Page::plan_gated(
            "Audit logs require Organization or Enterprise plan",
        )],
    );
    let (run2_status, run2_body) = post(
        &router,
        "/api/connectors/render/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(run2_status, StatusCode::OK, "{run2_body}");
    assert_eq!(run2_body["health"], "verified");
    assert_eq!(run2_body["latestRun"]["complete"], true);
    let (ws_audit_status, ws_audit_reasons): (String, Vec<String>) = sqlx::query_as(
        "SELECT c.status::text, r.coverage_reasons
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.rule_id = 'render-workspace-audit-logs-active'
         ORDER BY c.checked_at DESC, r.check_id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ws_audit_status, "insufficient_evidence");
    assert!(
        ws_audit_reasons.iter().any(|r| r == "out_of_licence"),
        "{ws_audit_reasons:?}"
    );

    // 5. Workspace without HR roster and without org audit on Plan::Unknown stays complete & verified
    //    while preserving exact per-check coverage gaps.
    let ws_no_hr = unique_workspace("ws-render-no-hr");
    let fake_clean = FakeRender::start().await;
    let (router_no_hr, _) = router_with_render(&pool, &ws_no_hr, &fake_clean, ws_file, None, None);
    let op_no_hr = sign_in(&pool, &router_no_hr, &ws_no_hr, "op-no-hr", Role::Operator).await;
    let (c_status, _) = post(
        &router_no_hr,
        "/api/connectors/render/connect",
        Some(&op_no_hr),
        json!({ "ownerId": OWNER_ID, "parameters": compliant_parameters() }),
    )
    .await;
    assert_eq!(c_status, StatusCode::OK);
    let (r_status, r_body) = post(
        &router_no_hr,
        "/api/connectors/render/runs",
        Some(&op_no_hr),
        json!({}),
    )
    .await;
    assert_eq!(r_status, StatusCode::OK, "{r_body}");
    assert_eq!(r_body["health"], "verified");
    assert_eq!(r_body["latestRun"]["complete"], true);

    let (leaver_reasons,): (Vec<String>,) = sqlx::query_as(
        "SELECT r.coverage_reasons
         FROM connector_check_records r
         WHERE r.workspace_id = $1 AND r.rule_id = 'render-leavers-removed'
         LIMIT 1",
    )
    .bind(&ws_no_hr)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(leaver_reasons.iter().any(|r| r == "source_unavailable"));
    let (org_audit_reasons,): (Vec<String>,) = sqlx::query_as(
        "SELECT r.coverage_reasons
         FROM connector_check_records r
         WHERE r.workspace_id = $1 AND r.rule_id = 'render-org-audit-logs-active'
         LIMIT 1",
    )
    .bind(&ws_no_hr)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(org_audit_reasons.iter().any(|r| r == "out_of_licence"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn render_verify_health_disconnect_races_concurrency_and_claim_due_schedule() {
    let pool = database().await;
    let fake = FakeRender::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ws_file = write_secret_file(dir.path(), "render-ws", WORKSPACE_TOKEN);
    let org_file = write_secret_file(dir.path(), "render-org", ORG_AUDIT_TOKEN);
    let workspace = unique_workspace("ws-render-races");
    let (router, config) = router_with_render(
        &pool,
        &workspace,
        &fake,
        ws_file,
        Some(ORG_ID.to_owned()),
        Some(org_file),
    );
    let operator = sign_in(&pool, &router, &workspace, "op-races", Role::Operator).await;

    // Connect + schedule.
    let (status, _) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "ownerId": OWNER_ID, "plan": "enterprise", "parameters": compliant_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &router,
        "/api/connectors/render/schedule",
        Some(&operator),
        json!({ "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Verify records Degraded on 403 org audit error and Revoked on 401.
    fake.set(
        &format!("/v1/organizations/{ORG_ID}/audit-logs"),
        vec![Page::forbidden_scope("org_audit_logs:read")],
    );
    let (v_err, v_err_body) = post(
        &router,
        "/api/connectors/render/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_err, StatusCode::CONFLICT, "{v_err_body}");
    let (_, read_after_403) = get(&router, "/api/connectors/render", &operator).await;
    assert_eq!(read_after_403["health"], "degraded");

    fake.set(
        &format!("/v1/organizations/{ORG_ID}/audit-logs"),
        vec![Page::ok(json!([]))],
    );
    fake.set(
        "/v1/owners",
        vec![Page::status(StatusCode::UNAUTHORIZED, json!({}))],
    );
    let (v_401, _) = post(
        &router,
        "/api/connectors/render/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_401, StatusCode::CONFLICT);
    let (_, read_after_401) = get(&router, "/api/connectors/render", &operator).await;
    assert_eq!(read_after_401["health"], "revoked");

    // Restore /v1/owners for subsequent tests.
    fake.set(
        "/v1/owners",
        vec![Page::ok(json!([{
            "cursor": "cur-owner-1",
            "owner": { "id": OWNER_ID, "name": "Northwind Cloud", "type": "team" }
        }]))],
    );

    // 2. Scheduled run via store::claim_due + run_scheduled_claim.
    let past = Utc::now() - Duration::hours(2);
    sqlx::query("UPDATE render_check_schedules SET next_due_at = $2 WHERE workspace_id = $1")
        .bind(&workspace)
        .bind(past)
        .execute(&pool)
        .await
        .unwrap();
    let sched_run_id = run_due_once(&pool, &config)
        .await
        .expect("scheduled run succeeds")
        .expect("due schedule should be claimed");
    let (trigger,): (String,) = sqlx::query_as("SELECT trigger FROM render_runs WHERE id = $1")
        .bind(sched_run_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(trigger, "scheduled");
    let (next_due_after,): (DateTime<Utc>,) =
        sqlx::query_as("SELECT next_due_at FROM render_check_schedules WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(next_due_after > Utc::now());

    // 3. Concurrent manual run returns 409 render_run_in_progress.
    let (entered_run, release_run) = fake.pause_once_on("/v1/services");
    let router_bg = router.clone();
    let op_bg = operator.clone();
    let first_run = tokio::spawn(async move {
        post(
            &router_bg,
            "/api/connectors/render/runs",
            Some(&op_bg),
            json!({}),
        )
        .await
    });
    entered_run.notified().await;
    let (dup_status, dup_body) = post(
        &router,
        "/api/connectors/render/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(dup_status, StatusCode::CONFLICT, "{dup_body}");
    assert_eq!(dup_body["error"], "render_run_in_progress");
    release_run.notify_one();
    let (first_status, _) = first_run.await.unwrap();
    assert_eq!(first_status, StatusCode::OK);

    // 4. In-flight disconnect during verify returns 409 connector_disconnected without writing
    //    Verified health.
    let (entered_verify, release_verify) = fake.pause_once_on("/v1/owners");
    let router_v = router.clone();
    let op_v = operator.clone();
    let verify_task = tokio::spawn(async move {
        post(
            &router_v,
            "/api/connectors/render/verify",
            Some(&op_v),
            json!({}),
        )
        .await
    });
    entered_verify.notified().await;

    let (inv_disc, _) = post(
        &router,
        "/api/connectors/inventory/render/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(inv_disc, StatusCode::OK);

    release_verify.notify_one();
    let (v_race_status, v_race_body) = verify_task.await.unwrap();
    assert_eq!(v_race_status, StatusCode::CONFLICT, "{v_race_body}");
    assert_eq!(v_race_body["error"], "connector_disconnected");

    let (_, read_after_race) = get(&router, "/api/connectors/render", &operator).await;
    assert_eq!(read_after_race["health"], "not_configured");
    assert_eq!(read_after_race["disconnected"], true);

    // 5. claim_due never claims or advances next_due_at while disconnected.
    let frozen_due = Utc::now() - Duration::hours(3);
    sqlx::query(
        "UPDATE render_check_schedules SET enabled = true, next_due_at = $2 WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .bind(frozen_due)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(run_due_once(&pool, &config).await, Ok(None));
    let (due_still,): (DateTime<Utc>,) =
        sqlx::query_as("SELECT next_due_at FROM render_check_schedules WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(due_still.timestamp(), frozen_due.timestamp());

    // 6. Reconnect, pause run_now mid-flight, disconnect via /render/disconnect -> 409 without
    //    recording a new run, earlier checks preserved, inventory shows disconnected.
    let (reconn, _) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "ownerId": OWNER_ID, "plan": "enterprise", "parameters": compliant_parameters() }),
    )
    .await;
    assert_eq!(reconn, StatusCode::OK);
    let runs_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM render_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let (entered_run2, release_run2) = fake.pause_once_on("/v1/services");
    let router_r2 = router.clone();
    let op_r2 = operator.clone();
    let run_task = tokio::spawn(async move {
        post(
            &router_r2,
            "/api/connectors/render/runs",
            Some(&op_r2),
            json!({}),
        )
        .await
    });
    entered_run2.notified().await;
    let (own_disc, _) = post(
        &router,
        "/api/connectors/render/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(own_disc, StatusCode::OK);
    release_run2.notify_one();
    let (run_race_status, run_race_body) = run_task.await.unwrap();
    assert_eq!(run_race_status, StatusCode::CONFLICT, "{run_race_body}");
    assert_eq!(run_race_body["error"], "connector_disconnected");

    let runs_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM render_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_after, runs_before);

    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM render_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);

    let checks_kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND provider = 'render'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(checks_kept >= RULES.len() as i64);

    let (inv_status, inv_body) = get(&router, "/api/connectors/inventory", &operator).await;
    assert_eq!(inv_status, StatusCode::OK);
    let render_item = inv_body["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "render")
        .unwrap();
    assert_eq!(render_item["collection"], "disconnected");
}

async fn wait_until_blocked_on(pool: &PgPool, holder_pid: i32) -> bool {
    let deadline = tokio::time::Instant::now() + StdDuration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1
                 FROM pg_stat_activity
                 WHERE datname = current_database()
                   AND pid <> $1
                   AND $1 = ANY(pg_blocking_pids(pid))
             )",
        )
        .bind(holder_pid)
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked {
            return true;
        }
        tokio::time::sleep(StdDuration::from_millis(15)).await;
    }
    false
}

/// Disposable isolated database for tests mutating the singleton `installation_identity` row
/// so parallel DB tests on the shared `_main` database are never paused.
struct IsolatedDb {
    pool: PgPool,
    admin_url: String,
    db_name: String,
}

impl IsolatedDb {
    async fn create() -> Self {
        let base_url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
        let mut parsed = Url::parse(&base_url).unwrap();
        parsed.set_path("/postgres");
        let admin_url = parsed.to_string();

        let suffix = &access::random_token().unwrap()[..16];
        let db_name = format!("oc_render_pause_{suffix}");
        let admin_pool = PgPool::connect(&admin_url).await.unwrap();
        sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
            .execute(&admin_pool)
            .await
            .unwrap();
        admin_pool.close().await;

        let mut db_parsed = Url::parse(&base_url).unwrap();
        db_parsed.set_path(&format!("/{db_name}"));
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(db_parsed.as_str())
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();

        Self {
            pool,
            admin_url,
            db_name,
        }
    }

    async fn cleanup(self) {
        self.pool.close().await;
        if let Ok(admin_pool) = PgPool::connect(&self.admin_url).await {
            let _ = sqlx::query(
                "SELECT pg_terminate_backend(pid)
                 FROM pg_stat_activity
                 WHERE datname = $1 AND pid <> pg_backend_pid()",
            )
            .bind(&self.db_name)
            .execute(&admin_pool)
            .await;
            let _ = sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{}""#, self.db_name))
                .execute(&admin_pool)
                .await;
            admin_pool.close().await;
        }
    }
}

async fn with_isolated_db<F, Fut>(body: F)
where
    F: FnOnce(PgPool) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let db = IsolatedDb::create().await;
    let pool = db.pool.clone();
    let result = AssertUnwindSafe(body(pool)).catch_unwind().await;
    db.cleanup().await;
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn render_scale_and_enterprise_without_org_audit_complete_cleanly_while_preserving_check_gap()
{
    let pool = database().await;
    let fake = FakeRender::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ws_file = write_secret_file(dir.path(), "render-ws", WORKSPACE_TOKEN);

    for plan in ["scale", "enterprise"] {
        let workspace = unique_workspace(&format!("ws-render-{plan}-no-org"));
        let (router, _) = router_with_render(&pool, &workspace, &fake, ws_file.clone(), None, None);
        let operator = sign_in(&pool, &router, &workspace, "op-plan", Role::Operator).await;

        let mut conn = pool.acquire().await.unwrap();
        hr_roster::record(&mut conn, &workspace, Provider::Rippling, &seed_roster())
            .await
            .unwrap();
        drop(conn);

        let (c_status, c_body) = post(
            &router,
            "/api/connectors/render/connect",
            Some(&operator),
            json!({
                "ownerId": OWNER_ID,
                "plan": plan,
                "parameters": compliant_parameters()
            }),
        )
        .await;
        assert_eq!(c_status, StatusCode::OK, "{plan}: {c_body}");

        let (r_status, r_body) = post(
            &router,
            "/api/connectors/render/runs",
            Some(&operator),
            json!({}),
        )
        .await;
        assert_eq!(r_status, StatusCode::OK, "{plan}: {r_body}");
        assert_eq!(r_body["health"], "verified", "{plan}: {r_body}");
        assert_eq!(r_body["latestRun"]["complete"], true, "{plan}: {r_body}");

        let (check_status, reasons): (String, Vec<String>) = sqlx::query_as(
            "SELECT c.status::text, r.coverage_reasons
             FROM connector_check_records r
             JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
             WHERE r.workspace_id = $1 AND r.rule_id = 'render-org-audit-logs-active'
             ORDER BY c.checked_at DESC, r.check_id DESC LIMIT 1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(check_status, "insufficient_evidence", "{plan}");
        assert!(
            reasons.iter().any(|r| r == "missing_permission"),
            "{plan}: expected missing_permission on per-check record, got {reasons:?}"
        );

        let (inv_status, inv_body) = get(&router, "/api/connectors/inventory", &operator).await;
        assert_eq!(inv_status, StatusCode::OK, "{plan}: {inv_body}");
        let render_item = inv_body["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["provider"] == "render")
            .unwrap();
        assert!(
            !render_item["lastCompleteRunAt"].is_null(),
            "{plan}: lastCompleteRunAt should advance: {render_item}"
        );
        assert_eq!(render_item["lastRunCoverage"], "complete", "{plan}");
    }

    // Negative control: configured org audit key hitting 403 still marks the run incomplete.
    let org_file = write_secret_file(dir.path(), "render-org", ORG_AUDIT_TOKEN);
    let ws_denied = unique_workspace("ws-render-scale-org-403");
    let fake_denied = FakeRender::start().await;
    let (router_denied, _) = router_with_render(
        &pool,
        &ws_denied,
        &fake_denied,
        ws_file,
        Some(ORG_ID.to_owned()),
        Some(org_file),
    );
    let op_denied = sign_in(
        &pool,
        &router_denied,
        &ws_denied,
        "op-denied",
        Role::Operator,
    )
    .await;
    let (c_status, c_body) = post(
        &router_denied,
        "/api/connectors/render/connect",
        Some(&op_denied),
        json!({
            "ownerId": OWNER_ID,
            "plan": "scale",
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(c_status, StatusCode::OK, "{c_body}");
    fake_denied.set(
        &format!("/v1/organizations/{ORG_ID}/audit-logs"),
        vec![Page::forbidden_scope("org_audit_logs:read")],
    );
    let (r_status, r_body) = post(
        &router_denied,
        "/api/connectors/render/runs",
        Some(&op_denied),
        json!({}),
    )
    .await;
    assert_eq!(r_status, StatusCode::OK, "{r_body}");
    assert_eq!(r_body["health"], "degraded");
    assert_eq!(r_body["latestRun"]["complete"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn render_owner_lookup_503_403_and_404_classify_accurately_on_connect_verify_and_run() {
    let pool = database().await;
    let fake = FakeRender::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ws_file = write_secret_file(dir.path(), "render-ws", WORKSPACE_TOKEN);
    let workspace = unique_workspace("ws-render-owner-err");
    let (router, _) = router_with_render(&pool, &workspace, &fake, ws_file, None, None);
    let operator = sign_in(&pool, &router, &workspace, "op-owner-err", Role::Operator).await;

    // Listing omits OWNER_ID so connect & verify must use fallback GET /v1/owners/{OWNER_ID}.
    fake.set(
        "/v1/owners",
        vec![Page::ok(json!([{
            "cursor": "cur-other",
            "owner": { "id": "tea-other", "name": "Other Workspace", "type": "team" }
        }]))],
    );

    // 1) Connect: 503 -> 502 render_unavailable, 403 -> 409 render_scope_missing,
    //    404 -> 409 render_owner_not_found.
    fake.set(
        &format!("/v1/owners/{OWNER_ID}"),
        vec![Page::status(StatusCode::SERVICE_UNAVAILABLE, json!({}))],
    );
    let (st_503, body_503) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "ownerId": OWNER_ID }),
    )
    .await;
    assert_eq!(st_503, StatusCode::BAD_GATEWAY, "{body_503}");
    assert_eq!(body_503["error"], "render_unavailable");

    fake.set(
        &format!("/v1/owners/{OWNER_ID}"),
        vec![Page::forbidden_scope("workspaces:read")],
    );
    let (st_403, body_403) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "ownerId": OWNER_ID }),
    )
    .await;
    assert_eq!(st_403, StatusCode::CONFLICT, "{body_403}");
    assert_eq!(body_403["error"], "render_scope_missing");

    fake.set(
        &format!("/v1/owners/{OWNER_ID}"),
        vec![Page::status(StatusCode::NOT_FOUND, json!({}))],
    );
    let (st_404, body_404) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "ownerId": OWNER_ID }),
    )
    .await;
    assert_eq!(st_404, StatusCode::CONFLICT, "{body_404}");
    assert_eq!(body_404["error"], "render_owner_not_found");

    // 2) Connect cleanly via fallback GET /v1/owners/{OWNER_ID}, then test verify 503 vs 404.
    fake.set(
        &format!("/v1/owners/{OWNER_ID}"),
        vec![Page::ok(json!({
            "id": OWNER_ID,
            "name": "Northwind Cloud",
            "email": "ops@northwind.example",
            "type": "team"
        }))],
    );
    let (st_ok, body_ok) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "ownerId": OWNER_ID, "plan": "scale" }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");

    fake.set(
        &format!("/v1/owners/{OWNER_ID}"),
        vec![Page::status(StatusCode::SERVICE_UNAVAILABLE, json!({}))],
    );
    let (v_503, v_503_body) = post(
        &router,
        "/api/connectors/render/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_503, StatusCode::BAD_GATEWAY, "{v_503_body}");
    assert_eq!(v_503_body["error"], "render_unavailable");
    let (h_state, h_reason): (String, Option<String>) = sqlx::query_as(
        "SELECT state, reason FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'render'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(h_state, "degraded");
    assert_eq!(h_reason.as_deref(), Some("source_unavailable"));

    fake.set(
        &format!("/v1/owners/{OWNER_ID}"),
        vec![Page::status(StatusCode::NOT_FOUND, json!({}))],
    );
    let (v_404, v_404_body) = post(
        &router,
        "/api/connectors/render/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_404, StatusCode::CONFLICT, "{v_404_body}");
    assert_eq!(v_404_body["error"], "render_owner_not_found");
    let (h_state_404, h_reason_404): (String, Option<String>) = sqlx::query_as(
        "SELECT state, reason FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'render'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(h_state_404, "degraded");
    assert_eq!(h_reason_404.as_deref(), Some("missing_permission"));

    // 3) Run when /v1/owners returns 503: records Unavailable without owner_not_found and without
    //    calling fallback /v1/owners/{OWNER_ID}.
    fake.set(
        "/v1/owners",
        vec![Page::status(StatusCode::SERVICE_UNAVAILABLE, json!({}))],
    );
    fake.clear_called_paths();
    let (r_503, r_503_body) = post(
        &router,
        "/api/connectors/render/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(r_503, StatusCode::OK, "{r_503_body}");
    assert_eq!(r_503_body["health"], "degraded");
    assert_eq!(r_503_body["latestRun"]["complete"], false);
    assert_eq!(r_503_body["latestRun"]["failure"], "unavailable");
    assert_eq!(
        r_503_body["latestRun"]["receipt"]["inputs"]["ownerNotFound"],
        false
    );
    assert!(
        !fake
            .called_paths()
            .iter()
            .any(|p| p.starts_with(&format!("/v1/owners/{OWNER_ID}"))),
        "run must skip fallback owner lookup when /v1/owners already failed with 0 items"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn render_write_transactions_follow_canonical_lock_order_without_deadlock() {
    let pool = database().await;
    let fake = FakeRender::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ws_file = write_secret_file(dir.path(), "render-ws", WORKSPACE_TOKEN);
    let workspace = unique_workspace("ws-render-lock-order");
    let (router, _) = router_with_render(&pool, &workspace, &fake, ws_file, None, None);
    let operator = sign_in(&pool, &router, &workspace, "op-lock", Role::Operator).await;

    let (status, body) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "ownerId": OWNER_ID, "plan": "scale", "parameters": compliant_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = post(
        &router,
        "/api/connectors/render/schedule",
        Some(&operator),
        json!({ "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 1) Hold FOR SHARE on connector_inventory (verify/persist_run first lock) while /connect
    //    runs. Canonical lock order blocks /connect on connector_inventory BEFORE
    //    render_connections, so acquiring FOR UPDATE on render_connections here never deadlocks.
    {
        let mut tx_hold = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx_hold)
            .await
            .unwrap();
        let _: Option<bool> = sqlx::query_scalar(
            "SELECT disconnected_at IS NOT NULL FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'render' FOR SHARE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .unwrap();

        let router_c = router.clone();
        let op_c = operator.clone();
        let connect_task = tokio::spawn(async move {
            post(
                &router_c,
                "/api/connectors/render/connect",
                Some(&op_c),
                json!({
                    "ownerId": OWNER_ID,
                    "plan": "scale",
                    "parameters": compliant_parameters()
                }),
            )
            .await
        });
        assert!(
            wait_until_blocked_on(&pool, holder_pid).await,
            "/connect should block on connector_inventory lock"
        );
        let _: Option<i64> = sqlx::query_scalar(
            "SELECT claim_fence FROM render_connections WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .expect(
            "render_connections FOR UPDATE after connector_inventory FOR SHARE must not deadlock",
        );
        tx_hold.commit().await.unwrap();
        let (st, resp) = connect_task.await.unwrap();
        assert_eq!(st, StatusCode::OK, "{resp}");
    }

    // 2) Same lock-order check against POST /api/connectors/render/disconnect.
    {
        let mut tx_hold = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx_hold)
            .await
            .unwrap();
        let _: Option<bool> = sqlx::query_scalar(
            "SELECT disconnected_at IS NOT NULL FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'render' FOR SHARE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .unwrap();

        let router_d = router.clone();
        let op_d = operator.clone();
        let disc_task = tokio::spawn(async move {
            post(
                &router_d,
                "/api/connectors/render/disconnect",
                Some(&op_d),
                json!({}),
            )
            .await
        });
        assert!(
            wait_until_blocked_on(&pool, holder_pid).await,
            "/render/disconnect should block on connector_inventory lock"
        );
        let _: Option<i64> = sqlx::query_scalar(
            "SELECT claim_fence FROM render_connections WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .expect("render_connections FOR UPDATE must not deadlock with /render/disconnect");
        let _: Option<i64> = sqlx::query_scalar(
            "SELECT claim_fence FROM render_check_schedules WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .expect("render_check_schedules FOR UPDATE must not deadlock with /render/disconnect");
        tx_hold.commit().await.unwrap();
        let (st, resp) = disc_task.await.unwrap();
        assert_eq!(st, StatusCode::OK, "{resp}");
    }

    // 3) Reconnect + schedule, then run same check against
    //    POST /api/connectors/inventory/render/disconnect.
    let (status, _) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "ownerId": OWNER_ID, "plan": "scale", "parameters": compliant_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &router,
        "/api/connectors/render/schedule",
        Some(&operator),
        json!({ "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    {
        let mut tx_hold = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx_hold)
            .await
            .unwrap();
        let _: Option<bool> = sqlx::query_scalar(
            "SELECT disconnected_at IS NOT NULL FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'render' FOR SHARE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .unwrap();

        let router_d = router.clone();
        let op_d = operator.clone();
        let inv_disc_task = tokio::spawn(async move {
            post(
                &router_d,
                "/api/connectors/inventory/render/disconnect",
                Some(&op_d),
                json!({}),
            )
            .await
        });
        assert!(
            wait_until_blocked_on(&pool, holder_pid).await,
            "/inventory/render/disconnect should block on connector_inventory lock"
        );
        let _: Option<i64> = sqlx::query_scalar(
            "SELECT claim_fence FROM render_connections WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .expect("render_connections FOR UPDATE must not deadlock with inventory disconnect");
        let _: Option<i64> = sqlx::query_scalar(
            "SELECT claim_fence FROM render_check_schedules WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .expect("render_check_schedules FOR UPDATE must not deadlock with inventory disconnect");
        tx_hold.commit().await.unwrap();
        let (st, resp) = inv_disc_task.await.unwrap();
        assert_eq!(st, StatusCode::OK, "{resp}");
    }

    // 4) Reconnect + schedule, pause /runs mid-flight, hold connector_inventory FOR SHARE and
    //    render_connections FOR UPDATE, release /runs, then lock render_check_schedules FOR UPDATE:
    //    proves persist_run locks render_connections BEFORE render_check_schedules.
    let (status, _) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({ "ownerId": OWNER_ID, "plan": "scale", "parameters": compliant_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &router,
        "/api/connectors/render/schedule",
        Some(&operator),
        json!({ "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    {
        let (entered_run, release_run) = fake.pause_once_on("/v1/services");
        let router_r = router.clone();
        let op_r = operator.clone();
        let run_task = tokio::spawn(async move {
            post(
                &router_r,
                "/api/connectors/render/runs",
                Some(&op_r),
                json!({}),
            )
            .await
        });
        entered_run.notified().await;

        let mut tx_hold = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx_hold)
            .await
            .unwrap();
        let _: Option<bool> = sqlx::query_scalar(
            "SELECT disconnected_at IS NOT NULL FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'render' FOR SHARE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .unwrap();
        let _: Option<i64> = sqlx::query_scalar(
            "SELECT claim_fence FROM render_connections WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .unwrap();

        release_run.notify_one();
        assert!(
            wait_until_blocked_on(&pool, holder_pid).await,
            "/runs persist tx should block on render_connections lock"
        );
        let _: Option<i64> = sqlx::query_scalar(
            "SELECT claim_fence FROM render_check_schedules WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_hold)
        .await
        .expect("render_check_schedules FOR UPDATE must not deadlock with /runs persist tx");
        tx_hold.commit().await.unwrap();
        let (st, resp) = run_task.await.unwrap();
        assert_eq!(st, StatusCode::OK, "{resp}");
    }

    // 5) Real concurrent race between verify/run_now and disconnect completes cleanly with no 500.
    let (entered_v, release_v) = fake.pause_once_on("/v1/owners");
    let router_v = router.clone();
    let op_v = operator.clone();
    let verify_task = tokio::spawn(async move {
        post(
            &router_v,
            "/api/connectors/render/verify",
            Some(&op_v),
            json!({}),
        )
        .await
    });
    entered_v.notified().await;
    release_v.notify_one();
    let ((v_st, v_body), (d_st, d_body)) = tokio::join!(
        async { verify_task.await.unwrap() },
        post(
            &router,
            "/api/connectors/inventory/render/disconnect",
            Some(&operator),
            json!({}),
        )
    );
    assert_eq!(d_st, StatusCode::OK, "{d_body}");
    assert!(
        v_st == StatusCode::OK
            || (v_st == StatusCode::CONFLICT && v_body["error"] == "connector_disconnected"),
        "expected 200 or 409 connector_disconnected, got {v_st}: {v_body}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn render_mid_flight_connect_rejects_stale_verify_and_run_and_claim_due_honors_pause() {
    with_isolated_db(|pool| async move {
        let fake = FakeRender::start().await;
        let dir = tempfile::tempdir().unwrap();
        let ws_file = write_secret_file(dir.path(), "render-ws", WORKSPACE_TOKEN);
        let workspace = unique_workspace("ws-render-fence-pause");
        let (router, config) = router_with_render(&pool, &workspace, &fake, ws_file, None, None);
        let operator = sign_in(&pool, &router, &workspace, "op-fence", Role::Operator).await;

        let (status, body) = post(
            &router,
            "/api/connectors/render/connect",
            Some(&operator),
            json!({ "ownerId": OWNER_ID, "plan": "scale", "parameters": compliant_parameters() }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = post(
            &router,
            "/api/connectors/render/verify",
            Some(&operator),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["health"], "verified");

        // 1) Mid-flight /connect during /verify advances claim_fence -> stale verify gets 409
        //    render_connection_changed without overwriting the new connection's Configured health.
        let (entered_v, release_v) = fake.pause_once_on("/v1/owners");
        let router_v = router.clone();
        let op_v = operator.clone();
        let verify_task = tokio::spawn(async move {
            post(
                &router_v,
                "/api/connectors/render/verify",
                Some(&op_v),
                json!({}),
            )
            .await
        });
        entered_v.notified().await;

        let (reconn_st, reconn_body) = post(
            &router,
            "/api/connectors/render/connect",
            Some(&operator),
            json!({
                "ownerId": OWNER_ID,
                "plan": "enterprise",
                "parameters": compliant_parameters()
            }),
        )
        .await;
        assert_eq!(reconn_st, StatusCode::OK, "{reconn_body}");

        release_v.notify_one();
        let (v_st, v_body) = verify_task.await.unwrap();
        assert_eq!(v_st, StatusCode::CONFLICT, "{v_body}");
        assert_eq!(v_body["error"], "render_connection_changed");

        let (_, read_after_v) = get(&router, "/api/connectors/render", &operator).await;
        assert_eq!(read_after_v["health"], "configured");

        // 2) Mid-flight /connect during /runs advances claim_fence -> stale run gets 409
        //    render_connection_changed, persists no run row, and releases its schedule lease.
        let runs_before: i64 =
            sqlx::query_scalar("SELECT count(*) FROM render_runs WHERE workspace_id = $1")
                .bind(&workspace)
                .fetch_one(&pool)
                .await
                .unwrap();
        let (entered_r, release_r) = fake.pause_once_on("/v1/services");
        let router_r = router.clone();
        let op_r = operator.clone();
        let run_task = tokio::spawn(async move {
            post(
                &router_r,
                "/api/connectors/render/runs",
                Some(&op_r),
                json!({}),
            )
            .await
        });
        entered_r.notified().await;

        let (reconn2_st, reconn2_body) = post(
            &router,
            "/api/connectors/render/connect",
            Some(&operator),
            json!({ "ownerId": OWNER_ID, "plan": "scale", "parameters": compliant_parameters() }),
        )
        .await;
        assert_eq!(reconn2_st, StatusCode::OK, "{reconn2_body}");

        release_r.notify_one();
        let (r_st, r_body) = run_task.await.unwrap();
        assert_eq!(r_st, StatusCode::CONFLICT, "{r_body}");
        assert_eq!(r_body["error"], "render_connection_changed");

        let runs_after: i64 =
            sqlx::query_scalar("SELECT count(*) FROM render_runs WHERE workspace_id = $1")
                .bind(&workspace)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(runs_after, runs_before);

        // Lease was released cleanly so an immediate subsequent run succeeds.
        let (next_r_st, next_r_body) = post(
            &router,
            "/api/connectors/render/runs",
            Some(&operator),
            json!({}),
        )
        .await;
        assert_eq!(next_r_st, StatusCode::OK, "{next_r_body}");

        // 3) Restored-installation pause (is_paused_held) prevents store::claim_due from claiming
        //    or advancing next_due_at, and confirming production resumes scheduled collection.
        let (s_st, s_body) = post(
            &router,
            "/api/connectors/render/schedule",
            Some(&operator),
            json!({ "intervalHours": 12, "enabled": true }),
        )
        .await;
        assert_eq!(s_st, StatusCode::OK, "{s_body}");

        let frozen_due = Utc::now() - Duration::hours(2);
        sqlx::query("UPDATE render_check_schedules SET next_due_at = $2 WHERE workspace_id = $1")
            .bind(&workspace)
            .bind(frozen_due)
            .execute(&pool)
            .await
            .unwrap();

        let mut tx = pool.begin().await.unwrap();
        installation_identity::mark_restored(
            &mut tx,
            Utc::now() - Duration::hours(1),
            Some(&"a".repeat(64)),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        fake.clear_called_paths();
        assert_eq!(run_due_once(&pool, &config).await, Ok(None));
        assert!(
            fake.called_paths().is_empty(),
            "paused claim_due must make zero upstream Render calls"
        );
        let (due_while_paused, lease_while_paused): (DateTime<Utc>, Option<DateTime<Utc>>) =
            sqlx::query_as(
                "SELECT next_due_at, lease_until
                 FROM render_check_schedules
                 WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(due_while_paused.timestamp(), frozen_due.timestamp());
        assert!(lease_while_paused.is_none());

        let (paused_st, paused_body) = post(
            &router,
            "/api/connectors/render/runs",
            Some(&operator),
            json!({}),
        )
        .await;
        assert_eq!(paused_st, StatusCode::CONFLICT, "{paused_body}");
        assert_eq!(paused_body["error"], "collection_paused");
        assert!(fake.called_paths().is_empty());

        // Confirm installation as production -> claim_due claims and runs the due schedule.
        let mut tx = pool.begin().await.unwrap();
        installation_identity::confirm(
            &mut tx,
            ConfirmableInstallationMode::Production,
            "op-fence",
            Some(ORIGIN),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let resumed_run_id = run_due_once(&pool, &config)
            .await
            .expect("scheduled run succeeds after production confirmation")
            .expect("due schedule should be claimed once unpaused");
        let (trigger,): (String,) = sqlx::query_as("SELECT trigger FROM render_runs WHERE id = $1")
            .bind(resumed_run_id)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(trigger, "scheduled");
        let (due_after_resume,): (DateTime<Utc>,) = sqlx::query_as(
            "SELECT next_due_at
             FROM render_check_schedules
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(due_after_resume > Utc::now());
    })
    .await;
}
