//! End-to-end router tests for the DigitalOcean connector through the real `crate::app` router,
//! PostgreSQL, and `FakeDigitalocean`. No test calls DigitalOcean.

use std::{path::PathBuf, sync::Arc};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    rules::{RULES, Receipt},
    test_support::{
        CANARY_APP_ENV_VALUE, CANARY_DB_PASSWORD, CANARY_MONITORING_PASSWORD, FakeDigitalocean,
        Page, TOKEN, claim_due, full_parameters, run_scheduled_once, token_file,
    },
};
use crate::{
    access::Role,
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

fn router_with_digitalocean(
    pool: &PgPool,
    workspace: &str,
    fake: &FakeDigitalocean,
) -> (Router, Arc<Config>, tempfile::TempDir, PathBuf) {
    let (dir, pat_path) = token_file();
    let config = Config::fixture(workspace, fake.origin.clone(), pat_path.clone());
    let router = app(pool, None).layer(Extension(config.clone()));
    (router, config, dir, pat_path)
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_routes_refuse_unauthenticated_and_non_operator_roles() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-auth");
    let (router, _config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);

    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        None,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    for role in [Role::Reviewer, Role::Tester, Role::Participant] {
        let cookie = sign_in(&pool, &router, &workspace, &format!("u-{role:?}"), role).await;
        let (get_status, get_body) = get(&router, "/api/connectors/digitalocean", &cookie).await;
        assert_eq!(get_status, StatusCode::FORBIDDEN, "{get_body}");
        assert_eq!(get_body["error"], "role_not_allowed");

        let (post_status, post_body) = post(
            &router,
            "/api/connectors/digitalocean/connect",
            Some(&cookie),
            json!({}),
        )
        .await;
        assert_eq!(post_status, StatusCode::FORBIDDEN, "{post_body}");
        assert_eq!(post_body["error"], "role_not_allowed");
    }

    let other_ws = unique_workspace("ws-do-other");
    let other_op = sign_in(&pool, &router, &other_ws, "other-op", Role::Operator).await;
    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&other_op),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_connect_verify_run_replay_and_disconnect_stop_collection() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-flow");
    let (router, _config, _dir, pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-do", Role::Operator).await;

    // 319-1: Request body carrying raw `token` MUST be refused (400) and never stored
    let (raw_token_status, raw_token_body) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "token": TOKEN }),
    )
    .await;
    assert_eq!(
        raw_token_status,
        StatusCode::BAD_REQUEST,
        "{raw_token_body}"
    );
    let count_after_refusal: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count_after_refusal, 0);

    // 319-3: Out-of-range numeric parameter (`u32::MAX`) MUST be refused with HTTP 400 naming it
    let (bad_param_status, bad_param_body) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({
            "parameters": { "eolWarningDays": u32::MAX }
        }),
    )
    .await;
    assert_eq!(
        bad_param_status,
        StatusCode::BAD_REQUEST,
        "{bad_param_body}"
    );
    assert_eq!(bad_param_body["error"], "invalid_eolWarningDays");

    // 1. Connect using server-side secret file (no raw token in body)
    let (status, connected) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({
            "plan": "standard",
            "parameters": full_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert!(!connected.to_string().contains(TOKEN));
    assert_eq!(connected["access"]["workspaceId"], workspace);
    assert_eq!(connected["hasTokenFile"], true);
    assert_eq!(connected["secretReference"], pat_path.display().to_string());

    let sealed: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_token FROM digitalocean_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!sealed.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()));

    // 2. Verify twice (319-23 / 319-47: health::record_change must deduplicate unchanged state) & schedule
    let (v_status, v_body) = post(
        &router,
        "/api/connectors/digitalocean/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_status, StatusCode::OK, "{v_body}");
    assert_eq!(v_body["access"]["workspaceId"], workspace);
    assert!(!v_body.to_string().contains(TOKEN));

    let health_rows_after_first_verify: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'digitalocean'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (v2_status, _) = post(
        &router,
        "/api/connectors/digitalocean/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v2_status, StatusCode::OK);
    let health_rows_after_second_verify: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'digitalocean'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        health_rows_after_first_verify, health_rows_after_second_verify,
        "repeated verify with unchanged state must not duplicate health history rows"
    );

    let (s_status, s_body) = post(
        &router,
        "/api/connectors/digitalocean/schedule",
        Some(&operator),
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(s_status, StatusCode::OK, "{s_body}");
    assert_eq!(s_body["access"]["workspaceId"], workspace);

    // 3. Run now -> records all 32 checks, offline replay matches, no secret values persisted
    let (run_status, run_body) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run_status.is_success(), "{run_status}: {run_body}");
    assert_eq!(run_body["access"]["workspaceId"], workspace);

    let records: Vec<(String, String, Value)> = sqlx::query_as(
        "SELECT r.rule_id, c.status::text, r.record
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.provider = 'digitalocean'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        records.len(),
        RULES.len(),
        "expected all 32 DigitalOcean rules recorded"
    );
    let receipt_json: Value = sqlx::query_scalar(
        "SELECT receipt FROM digitalocean_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let rs = receipt_json.to_string();
    for needle in [
        TOKEN,
        CANARY_APP_ENV_VALUE,
        CANARY_DB_PASSWORD,
        CANARY_MONITORING_PASSWORD,
    ] {
        assert!(!rs.contains(needle), "secret leaked in receipt: {needle}");
    }
    let receipt: Receipt =
        serde_json::from_value(receipt_json).expect("decode DigitalOcean receipt");
    let replayed = receipt.replay();
    for (rule_id, status_str, record_json) in &records {
        let s = record_json.to_string();
        for needle in [
            TOKEN,
            CANARY_APP_ENV_VALUE,
            CANARY_DB_PASSWORD,
            CANARY_MONITORING_PASSWORD,
        ] {
            assert!(
                !s.contains(needle),
                "secret leaked in record for {rule_id}: {needle}"
            );
        }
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

    // 4. Missing scope (403 on firewalls) -> InsufficientEvidence with missing_permission
    fake.set(
        "/v2/firewalls?per_page=200&page=1",
        vec![Page::status(
            StatusCode::FORBIDDEN,
            json!({"id": "forbidden", "message": "missing firewall:read"}),
        )],
    );
    let (run2_status, _) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run2_status.is_success());
    let (fw_status, fw_reasons): (String, Vec<String>) = sqlx::query_as(
        "SELECT c.status::text, r.coverage_reasons
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.rule_id = 'digitalocean-firewall-no-open-admin-ports'
         ORDER BY c.checked_at DESC, r.check_id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(fw_status, "insufficient_evidence");
    assert!(
        fw_reasons.iter().any(|r| r == "missing_permission"),
        "{fw_reasons:?}"
    );

    // 5. Connector disconnect endpoint removes sealed token, disables schedule, and marks inventory disconnected (319-18)
    let (disc_status, disc_body) = post(
        &router,
        "/api/connectors/digitalocean/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK, "{disc_body}");
    assert_eq!(disc_body["access"]["workspaceId"], workspace);
    assert_eq!(disc_body["disconnected"], true);
    let remaining_after_connector_disc: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining_after_connector_disc, 0);

    // 6. Reconnect, then verify inventory disconnect endpoint ALSO deletes sealed token & stops collection (319-18)
    let (reconn_status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(reconn_status, StatusCode::OK);

    let hits_before = fake.hits("/v2/account");
    let (inv_disc, inv_disc_body) = post(
        &router,
        "/api/connectors/inventory/digitalocean/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(inv_disc, StatusCode::OK, "{inv_disc_body}");
    assert_eq!(inv_disc_body["connector"]["collection"], "disconnected");

    let (inv_get_status, inv_get_body) = get(&router, "/api/connectors/inventory", &operator).await;
    assert_eq!(inv_get_status, StatusCode::OK, "{inv_get_body}");
    let do_entry = inv_get_body["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["provider"] == "digitalocean")
        .expect("digitalocean entry in inventory");
    assert_eq!(do_entry["collection"], "disconnected");
    assert_eq!(do_entry["secretReference"]["source"], "file");

    let remaining_after_inv_disc: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining_after_inv_disc, 0);

    let (refused, _) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused, StatusCode::CONFLICT);
    let (refused_verify, _) = post(
        &router,
        "/api/connectors/digitalocean/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused_verify, StatusCode::CONFLICT);
    assert_eq!(fake.hits("/v2/account"), hits_before);

    // Earlier recorded checks remain readable and intact
    let checks_kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND provider = 'digitalocean'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(checks_kept >= RULES.len() as i64);

    // 319-1: Removing secret file causes connect to fail with 409 digitalocean_token_unreadable
    std::fs::remove_file(&pat_path).expect("remove token file");
    let (unreadable_status, unreadable_body) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(unreadable_status, StatusCode::CONFLICT, "{unreadable_body}");
    assert_eq!(unreadable_body["error"], "digitalocean_token_unreadable");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_target_change_refused_on_verify_and_run_without_rewriting_target() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-target");
    let (router, _config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-target", Role::Operator).await;

    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Upstream token now points at a different DigitalOcean team
    fake.set_target("team-foreign-2", "Foreign Org");

    // Verify MUST refuse (409), name both targets, preserve stored target_id, and record Revoked with reason = NULL
    let (v_status, v_body) = post(
        &router,
        "/api/connectors/digitalocean/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_status, StatusCode::CONFLICT, "{v_body}");
    assert_eq!(v_body["error"], "digitalocean_target_changed");
    assert_eq!(v_body["storedTargetId"], "team-northwind-1");
    assert_eq!(v_body["observedTargetId"], "team-foreign-2");

    let stored_target: String = sqlx::query_scalar(
        "SELECT target_id FROM digitalocean_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_target, "team-northwind-1");

    let (health_state, health_reason): (String, Option<String>) = sqlx::query_as(
        "SELECT state, reason FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'digitalocean'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(health_state, "revoked");
    assert_eq!(health_reason, None);

    // Run now MUST also refuse (409), name both targets, keep stored target_id, and record zero foreign checks
    let (r_status, r_body) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(r_status, StatusCode::CONFLICT, "{r_body}");
    assert_eq!(r_body["error"], "digitalocean_target_changed");
    assert_eq!(r_body["storedTargetId"], "team-northwind-1");
    assert_eq!(r_body["observedTargetId"], "team-foreign-2");

    let runs_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_count, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_verify_in_flight_disconnect_race_returns_409_without_writing() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-vdisc");
    let (router, _config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-vdisc", Role::Operator).await;

    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Pause /v2/account during verify, disconnect via inventory while verify is in flight, then release
    let (arrived, release) = fake.pause_on("/v2/account");
    let router_for_verify = router.clone();
    let op_for_verify = operator.clone();
    let verify_task = tokio::spawn(async move {
        post(
            &router_for_verify,
            "/api/connectors/digitalocean/verify",
            Some(&op_for_verify),
            json!({}),
        )
        .await
    });

    arrived.notified().await;

    let (disc_status, _) = post(
        &router,
        "/api/connectors/inventory/digitalocean/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK);

    release.notify_one();
    let (v_status, v_body) = verify_task.await.unwrap();
    assert_eq!(v_status, StatusCode::CONFLICT, "{v_body}");
    assert_eq!(v_body["error"], "connector_disconnected");

    // Health must remain not_configured (verify wrote nothing after disconnect)
    let latest_health: String = sqlx::query_scalar(
        "SELECT state FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'digitalocean'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(latest_health, "not_configured");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_minimal_starting_scope_zero_firewalls_completes_cleanly() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    fake.set_minimal_starting_scope(json!([]));
    let workspace = unique_workspace("ws-do-min");
    let (router, _config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-min", Role::Operator).await;

    let (conn_status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(conn_status, StatusCode::OK);

    let (run_status, run_body) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(run_status, StatusCode::OK, "{run_body}");
    assert_eq!(run_body["health"], "verified");
    assert_eq!(run_body["latestRun"]["complete"], true);

    let (fw_status, non_fw_reasons): (String, Vec<String>) = (
        sqlx::query_scalar(
            "SELECT c.status::text FROM connector_check_records r
             JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
             WHERE r.workspace_id = $1 AND r.rule_id = 'digitalocean-firewall-no-open-admin-ports'
             ORDER BY c.checked_at DESC LIMIT 1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap(),
        sqlx::query_scalar(
            "SELECT r.coverage_reasons FROM connector_check_records r
             WHERE r.workspace_id = $1 AND r.rule_id = 'digitalocean-spaces-keys-least-privilege'
             ORDER BY r.check_id DESC LIMIT 1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap(),
    );
    assert_eq!(fw_status, "passed");
    assert!(non_fw_reasons.iter().any(|r| r == "missing_permission"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_concurrent_run_409_disconnect_race_and_scheduled_claim_due() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-race");
    let (router, config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-race", Role::Operator).await;

    let (conn_status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(conn_status, StatusCode::OK);

    // 1. Concurrent run_now must return 409 digitalocean_run_in_progress
    let (arrived, release) = fake.pause_on("/v2/firewalls?per_page=200&page=1");
    let r1 = router.clone();
    let o1 = operator.clone();
    let run1 = tokio::spawn(async move {
        post(
            &r1,
            "/api/connectors/digitalocean/runs",
            Some(&o1),
            json!({}),
        )
        .await
    });
    arrived.notified().await;

    let (conflict_status, conflict_body) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(conflict_status, StatusCode::CONFLICT, "{conflict_body}");
    assert_eq!(conflict_body["error"], "digitalocean_run_in_progress");

    release.notify_one();
    let (run1_status, _) = run1.await.unwrap();
    assert_eq!(run1_status, StatusCode::OK);

    // 2. Disconnect during an in-flight run returns 409 and records no post-disconnect run
    let (arrived2, release2) = fake.pause_on("/v2/firewalls?per_page=200&page=1");
    let r2 = router.clone();
    let o2 = operator.clone();
    let run2 = tokio::spawn(async move {
        post(
            &r2,
            "/api/connectors/digitalocean/runs",
            Some(&o2),
            json!({}),
        )
        .await
    });
    arrived2.notified().await;

    let (disc_status, _) = post(
        &router,
        "/api/connectors/digitalocean/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK);

    release2.notify_one();
    let (run2_status, run2_body) = run2.await.unwrap();
    assert_eq!(run2_status, StatusCode::CONFLICT, "{run2_body}");
    assert_eq!(run2_body["error"], "connector_disconnected");

    let runs_after_race: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_after_race, 1);

    // 3. Reconnect, enable schedule, force due -> run_scheduled_once executes cleanly
    assert_eq!(
        post(
            &router,
            "/api/connectors/digitalocean/connect",
            Some(&operator),
            json!({ "parameters": full_parameters() }),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post(
            &router,
            "/api/connectors/digitalocean/schedule",
            Some(&operator),
            json!({ "intervalHours": 24, "enabled": true }),
        )
        .await
        .0,
        StatusCode::OK
    );
    sqlx::query(
        "UPDATE digitalocean_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let ran = run_scheduled_once(&pool, &config)
        .await
        .expect("scheduled run succeeds");
    assert!(ran);
    let runs_after_sched: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_after_sched, 2);

    // 4. 319-18: While disconnected in connector_inventory, claim_due MUST NOT claim or advance next_due_at
    sqlx::query(
        "UPDATE connector_inventory
         SET disconnected_at = statement_timestamp(),
             disconnected_by_member_id = updated_by_member_id
         WHERE workspace_id = $1 AND provider = 'digitalocean'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE digitalocean_check_schedules
         SET next_due_at = statement_timestamp() - interval '2 hours', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let due_before: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM digitalocean_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert!(!claim_due(&pool, &workspace).await.unwrap());

    let due_after: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM digitalocean_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        due_before, due_after,
        "claim_due must not advance next_due_at while disconnected"
    );
}
