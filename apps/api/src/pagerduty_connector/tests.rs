//! PagerDuty router and database integration tests against a disposable PostgreSQL database and
//! synthetic local PagerDuty REST API v2 / OAuth 2.0 server. No test calls a live PagerDuty API.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    AUDIT_TRAIL, Config, INCIDENT_TIMINGS, POST_INCIDENT_REVIEWS, SERVICE_ONCALL_COVERAGE,
    auth::Region,
    claim_due, deadline,
    rules::{INCIDENT_LOOKBACK_DAYS, MAJOR_INCIDENT_PRIORITIES, Outcome, Receipt, RuleSettings},
    run_scheduled,
    test_support::{
        ACCESS_TOKEN, ACTION_ITEMS_FIRST_PAGE, API_KEY, AUDIT_ACCESS_TOKEN,
        AUDIT_RECORDS_FIRST_PAGE, CLIENT_ID, CLIENT_SECRET, FakePagerduty, INCIDENTS_FIRST_PAGE,
        ONCALLS_FIRST_PAGE, Page, REVIEWS_ACCESS_TOKEN, REVIEWS_FIRST_PAGE, api_key_file,
        classic_page, client_secret_file, cursor_page, incident_json, log_entries_first_page,
        log_entry_json,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{Outcome as ContractOutcome, Provider, portable},
    test_catalog::{
        replay_judges, replayable_rules,
        tests::{app, get, post, sign_in},
    },
    workspace_activity,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ROUTER_ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env(DATABASE).await
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn export_check(
    deployment: &Router,
    cookie: &str,
    workspace: &str,
    check_id: &str,
) -> (Vec<u8>, String) {
    let response = deployment
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{check_id}/connector-record"))
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "workspaceId": workspace }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let digest = response.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (bytes, digest)
}

async fn raw_get(deployment: &Router, path: &str, cookie: &str) -> (StatusCode, Vec<u8>) {
    let response = deployment
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn raw_post(
    deployment: &Router,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Vec<u8>) {
    let response = deployment
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn put(deployment: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = deployment
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn recorded_pagerduty_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM pagerduty_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM pagerduty_check_schedules
                 WHERE workspace_id = $1 AND lease_until IS NOT NULL",
                workspace,
            )
            .await
                == 0
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the PagerDuty run did not record");
}

fn assert_no_secrets_leaked(haystacks: &[String], secrets: &[&str]) {
    for secret in secrets {
        for text in haystacks {
            assert!(
                !text.contains(secret),
                "unexpected secret or host path leaked in stored or returned output"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn configured_read_run_now_202_completion_and_portable_replay() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(Utc::now());
    let (_key_dir, key_path) = api_key_file();
    let key_path_str = key_path.to_str().unwrap().to_owned();

    let config = Config::fixture_api_key(
        &workspace,
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Initial read shows configured state, static credential hint (never raw host path), and all 8
    // documented scopes.
    let (status, initial) = get(&deployment, "/api/connectors/pagerduty", &operator).await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    assert_eq!(initial["configured"], true);
    assert_eq!(initial["region"], "us");
    assert_eq!(initial["subdomain"], "northwind");
    assert_eq!(initial["authMode"], "api_key");
    assert_eq!(initial["targetId"], "https://northwind.pagerduty.com");
    assert_eq!(initial["credentialSource"], "API key file on the server");
    assert_eq!(initial["health"], "configured");
    assert_eq!(initial["running"], false);
    assert_eq!(initial["scopes"].as_array().unwrap().len(), 8);
    assert_eq!(initial["parameters"]["incidentLookbackDays"], 30);
    assert_eq!(initial["parameters"]["reviewLookbackDays"], 30);
    assert_eq!(
        initial["parameters"]["majorIncidentPriorities"],
        Value::Null
    );
    assert_eq!(initial["latestRun"], Value::Null);

    // Trigger manual run -> 202 Accepted immediately with running == true.
    let (run_status, started) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(run_status, StatusCode::ACCEPTED, "{started}");
    assert_eq!(started["running"], true);

    recorded_pagerduty_runs(&pool, &workspace, 1).await;

    let (status, after) = get(&deployment, "/api/connectors/pagerduty", &operator).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(after["health"], "verified");
    assert_eq!(after["healthReason"], Value::Null);
    assert_eq!(after["running"], false);
    assert_eq!(after["latestRun"]["complete"], true);
    assert_eq!(after["latestRun"]["trigger"], "manual");
    assert_eq!(after["latestRun"]["serviceCoverage"]["outcome"], "passed");
    assert_eq!(after["latestRun"]["serviceCoverage"]["enabledServices"], 2);
    assert_eq!(after["latestRun"]["serviceCoverage"]["coveredServices"], 2);
    assert_eq!(after["latestRun"]["incidentTimings"]["outcome"], "passed");
    assert_eq!(after["latestRun"]["incidentTimings"]["totalIncidents"], 2);
    assert_eq!(after["latestRun"]["incidentTimings"]["recordedResolved"], 1);
    assert_eq!(
        after["latestRun"]["postIncidentReviews"]["outcome"],
        "passed"
    );
    assert_eq!(
        after["latestRun"]["postIncidentReviews"]["majorIncidents"],
        1
    );
    assert_eq!(
        after["latestRun"]["postIncidentReviews"]["completedReviews"],
        1
    );
    assert_eq!(after["latestRun"]["auditTrail"]["outcome"], "passed");
    assert_eq!(after["latestRun"]["auditTrail"]["recordCount"], 1);
    assert_eq!(after["latestRun"]["incidents"].as_array().unwrap().len(), 2);

    let tests = after["latestRun"]["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 4);
    assert_eq!(tests[0]["ruleId"], SERVICE_ONCALL_COVERAGE.id);
    assert_eq!(tests[1]["ruleId"], INCIDENT_TIMINGS.id);
    assert_eq!(tests[2]["ruleId"], POST_INCIDENT_REVIEWS.id);
    assert_eq!(tests[3]["ruleId"], AUDIT_TRAIL.id);
    for test in tests {
        assert_eq!(test["outcome"], "passed");
        assert_eq!(test["coverage"], "complete");
        assert!(test["checkId"].as_str().is_some());
    }
    for idx in 0..8 {
        assert_eq!(after["scopes"][idx]["granted"], true, "scope {idx}");
        assert_eq!(after["scopes"][idx]["state"], "granted", "scope {idx}");
    }

    // Export portable connector check records for ALL 4 checks and verify offline judged replay.
    let check_ids = [
        after["latestRun"]["serviceCoverageCheckId"]
            .as_str()
            .unwrap()
            .to_owned(),
        after["latestRun"]["incidentTimingsCheckId"]
            .as_str()
            .unwrap()
            .to_owned(),
        after["latestRun"]["postIncidentReviewsCheckId"]
            .as_str()
            .unwrap()
            .to_owned(),
        after["latestRun"]["auditTrailCheckId"]
            .as_str()
            .unwrap()
            .to_owned(),
    ];
    let mut exported_bundles = Vec::new();
    for check_id in &check_ids {
        let (bundle_bytes, digest) =
            export_check(&deployment, &operator, &workspace, check_id).await;
        let verified = portable::verify_judged(
            bundle_bytes.as_slice(),
            &digest,
            replayable_rules(),
            &replay_judges(),
        )
        .expect("exported PagerDuty check replays offline");
        assert_eq!(verified.outcome, ContractOutcome::Passed);
        exported_bundles.push(String::from_utf8_lossy(&bundle_bytes).into_owned());
    }

    // Stored receipt replays offline to bit-identical assessments across all 4 rules.
    let raw_receipt: sqlx::types::Json<Receipt> =
        sqlx::query_scalar("SELECT receipt FROM pagerduty_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let replayed = raw_receipt.0.replay(&RuleSettings::defaults());
    assert_eq!(replayed, raw_receipt.0.assessments);
    assert_eq!(replayed.service_coverage.outcome, Outcome::Passed);
    assert_eq!(replayed.incident_timings.outcome, Outcome::Passed);
    assert_eq!(replayed.post_incident_reviews.outcome, Outcome::Passed);
    assert_eq!(replayed.audit_trail.outcome, Outcome::Passed);

    // Activity event recorded.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'pagerduty_collected'",
            &workspace
        )
        .await,
        1
    );

    // Confirm no API key or host file path leaked anywhere.
    let mut haystacks = vec![
        initial.to_string(),
        after.to_string(),
        serde_json::to_string(&raw_receipt.0).unwrap(),
    ];
    haystacks.extend(exported_bundles);
    assert_no_secrets_leaked(&haystacks, &[API_KEY, &key_path_str]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn oauth_eu_run_and_scope_denial_record_degraded_incomplete_without_leaking_secrets() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(Utc::now());
    let (_sec_dir, sec_path) = client_secret_file();
    let sec_path_str = sec_path.to_str().unwrap().to_owned();

    let config = Config::fixture_oauth(
        &workspace,
        Region::Eu,
        "northwind-eu",
        fake.origin.clone(),
        fake.origin.clone(),
        CLIENT_ID,
        sec_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    let (run_status, _) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(run_status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &workspace, 1).await;

    let (_, ok_conn) = get(&deployment, "/api/connectors/pagerduty", &operator).await;
    assert_eq!(ok_conn["authMode"], "oauth_app");
    assert_eq!(ok_conn["region"], "eu");
    assert_eq!(ok_conn["targetId"], "https://northwind-eu.eu.pagerduty.com");
    assert_eq!(
        ok_conn["credentialSource"],
        "OAuth client secret file on the server"
    );
    assert_eq!(ok_conn["health"], "verified");
    assert_eq!(ok_conn["latestRun"]["complete"], true);

    // Deny oncalls.read on second run -> incomplete, degraded with missing_permission.
    fake.set(
        ONCALLS_FIRST_PAGE,
        vec![Page::pd_error(
            StatusCode::FORBIDDEN,
            2010,
            "Access denied: missing oncalls.read",
        )],
    );
    let (run_status, _) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(run_status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &workspace, 2).await;

    let (_, denied) = get(&deployment, "/api/connectors/pagerduty", &operator).await;
    assert_eq!(denied["health"], "degraded");
    assert_eq!(denied["healthReason"], "missing_permission");
    assert_eq!(denied["latestRun"]["complete"], false);
    assert_eq!(
        denied["latestRun"]["serviceCoverage"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(denied["scopes"][3]["scope"], "oncalls.read");
    assert_eq!(denied["scopes"][3]["granted"], false);
    assert_eq!(denied["scopes"][3]["state"], "missing");

    let haystacks = [ok_conn.to_string(), denied.to_string()];
    assert_no_secrets_leaked(
        &haystacks,
        &[
            CLIENT_SECRET,
            ACCESS_TOKEN,
            REVIEWS_ACCESS_TOKEN,
            AUDIT_ACCESS_TOKEN,
            &sec_path_str,
        ],
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspace_is_byte_identical_to_unconfigured_and_wrong_role_gets_403() {
    let pool = pool().await;
    let own_workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let fake = FakePagerduty::start().await;
    let (_key_dir, key_path) = api_key_file();

    let unconfigured = app(&pool, None);
    let config = Config::fixture_api_key(
        &own_workspace,
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));

    let reviewer = sign_in(
        &pool,
        &deployment,
        &own_workspace,
        "auditor",
        Role::Reviewer,
    )
    .await;
    let tester = sign_in(&pool, &deployment, &own_workspace, "tester", Role::Tester).await;
    let other_operator =
        sign_in(&pool, &deployment, &other_workspace, "omar", Role::Operator).await;

    // Non-operator roles receive 403 role_not_allowed on all 3 PagerDuty routes.
    for (cookie, member_id) in [(&reviewer, "auditor"), (&tester, "tester")] {
        let (status, body) = get(&deployment, "/api/connectors/pagerduty", cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");

        let (status, body) = post(
            &deployment,
            "/api/connectors/pagerduty/runs",
            cookie,
            json!({ "workspaceId": own_workspace, "memberId": member_id }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");

        let (status, body) = post(
            &deployment,
            "/api/connectors/pagerduty/schedule",
            cookie,
            json!({
                "workspaceId": own_workspace,
                "memberId": member_id,
                "intervalHours": 24,
                "enabled": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "role_not_allowed");
    }

    // Another workspace's GET and POST answers are byte-identical to an unconfigured deployment.
    let seen_get = raw_get(&deployment, "/api/connectors/pagerduty", &other_operator).await;
    let none_get = raw_get(&unconfigured, "/api/connectors/pagerduty", &other_operator).await;
    assert_eq!(seen_get.0, StatusCode::OK);
    assert_eq!(seen_get, none_get);
    let parsed_get: Value = serde_json::from_slice(&seen_get.1).unwrap();
    assert_eq!(parsed_get["configured"], false);
    assert_eq!(parsed_get["scopes"].as_array().unwrap().len(), 8);

    let run_body = json!({ "workspaceId": other_workspace, "memberId": "omar" });
    let seen_run = raw_post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &other_operator,
        run_body.clone(),
    )
    .await;
    let none_run = raw_post(
        &unconfigured,
        "/api/connectors/pagerduty/runs",
        &other_operator,
        run_body,
    )
    .await;
    assert_eq!(seen_run.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_run, none_run);

    let sched_body = json!({
        "workspaceId": other_workspace,
        "memberId": "omar",
        "intervalHours": 24,
        "enabled": true
    });
    let seen_sched = raw_post(
        &deployment,
        "/api/connectors/pagerduty/schedule",
        &other_operator,
        sched_body.clone(),
    )
    .await;
    let none_sched = raw_post(
        &unconfigured,
        "/api/connectors/pagerduty/schedule",
        &other_operator,
        sched_body,
    )
    .await;
    assert_eq!(seen_sched.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_sched, none_sched);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn in_progress_409_schedule_validation_and_disconnected_409() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(Utc::now());
    let (_key_dir, key_path) = api_key_file();

    let config = Config::fixture_api_key(
        &workspace,
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Out-of-range schedule intervals are refused with 400 invalid_schedule_interval.
    for bad_hours in [0, 169] {
        let (status, body) = post(
            &deployment,
            "/api/connectors/pagerduty/schedule",
            &operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": bad_hours,
                "enabled": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_schedule_interval");
    }

    // Valid schedule saves and records activity event.
    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/pagerduty/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 6,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scheduled}");
    assert_eq!(scheduled["schedule"]["enabled"], true);
    assert_eq!(scheduled["schedule"]["intervalHours"], 6);
    assert!(scheduled["nextRunAt"].is_string());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'pagerduty_schedule_configured'",
            &workspace
        )
        .await,
        1
    );

    // Active lease returns 409 pagerduty_run_in_progress on Run now.
    sqlx::query(
        "UPDATE pagerduty_check_schedules
         SET lease_until = statement_timestamp() + interval '5 minutes', claim_fence = claim_fence + 1
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, in_progress) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{in_progress}");
    assert_eq!(in_progress["error"], "pagerduty_run_in_progress");

    // Release lease and mark disconnected in connector_inventory -> 409 connector_disconnected.
    sqlx::query(
        "UPDATE pagerduty_check_schedules
         SET lease_until = NULL, next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at, updated_by_member_id)
         VALUES ($1, 'pagerduty', $2, 'priya', statement_timestamp(), 'priya')",
    )
    .bind(&workspace)
    .bind(vec![config.target_id()])
    .execute(&pool)
    .await
    .unwrap();

    let (status, conn) = get(&deployment, "/api/connectors/pagerduty", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conn["disconnected"], true);
    assert_eq!(conn["nextRunAt"], Value::Null);

    let (status, disconnected_run) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{disconnected_run}");
    assert_eq!(disconnected_run["error"], "connector_disconnected");

    let (status, disconnected_sched) = post(
        &deployment,
        "/api/connectors/pagerduty/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 12,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{disconnected_sched}");
    assert_eq!(disconnected_sched["error"], "connector_disconnected");

    // Turning schedule off while disconnected still succeeds.
    let (status, disabled_sched) = post(
        &deployment,
        "/api/connectors/pagerduty/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 12,
            "enabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled_sched}");
    assert_eq!(disabled_sched["schedule"]["enabled"], false);

    // Even if a scheduled claim existed while disconnected, run_scheduled refuses to record.
    sqlx::query(
        "UPDATE pagerduty_check_schedules
         SET enabled = true, next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let claim = claim_due(&pool, &workspace).await.unwrap().unwrap();
    let err = run_scheduled(&pool, &config, &claim, deadline()).await;
    assert!(err.is_err());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM pagerduty_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn plan_gated_free_tier_and_oauth_missing_audit_scope_via_http() {
    let pool = pool().await;

    // 1. Free-tier account where Post-Incident Reviews and Audit Trail return 402/2014:
    //    Checks 1-2 pass, Checks 3-4 record insufficient_evidence(out_of_licence) stating
    //    "not on this PagerDuty plan.", health stays verified (null reason), complete is true.
    let ws_free = access::random_token().unwrap();
    let fake_free = FakePagerduty::start().await;
    fake_free.serve_plan_gated_free_tier(Utc::now());
    let (_key_dir, key_path) = api_key_file();
    let free_config = Config::fixture_api_key(
        &ws_free,
        Region::Us,
        Some("northwind-free"),
        fake_free.origin.clone(),
        key_path,
    );
    let free_app = app(&pool, None).layer(Extension(free_config));
    let op_free = sign_in(&pool, &free_app, &ws_free, "priya", Role::Operator).await;

    let (status, _) = post(
        &free_app,
        "/api/connectors/pagerduty/runs",
        &op_free,
        json!({ "workspaceId": ws_free, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &ws_free, 1).await;

    let (status, free_conn) = get(&free_app, "/api/connectors/pagerduty", &op_free).await;
    assert_eq!(status, StatusCode::OK, "{free_conn}");
    assert_eq!(free_conn["health"], "verified");
    assert_eq!(free_conn["healthReason"], Value::Null);
    assert_eq!(free_conn["latestRun"]["complete"], true);
    assert_eq!(
        free_conn["latestRun"]["serviceCoverage"]["outcome"],
        "passed"
    );
    assert_eq!(
        free_conn["latestRun"]["incidentTimings"]["outcome"],
        "passed"
    );
    assert_eq!(
        free_conn["latestRun"]["postIncidentReviews"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        free_conn["latestRun"]["postIncidentReviews"]["planGated"],
        true
    );
    assert_eq!(
        free_conn["latestRun"]["auditTrail"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(free_conn["latestRun"]["auditTrail"]["planGated"], true);
    assert_eq!(free_conn["scopes"][6]["scope"], "incident_reviews.read");
    assert_eq!(free_conn["scopes"][6]["state"], "plan_gated");
    assert_eq!(free_conn["scopes"][6]["granted"], Value::Null);
    assert_eq!(free_conn["scopes"][7]["scope"], "audit_records.read");
    assert_eq!(free_conn["scopes"][7]["state"], "plan_gated");
    assert_eq!(free_conn["scopes"][7]["granted"], Value::Null);

    let pir_check_id = free_conn["latestRun"]["postIncidentReviewsCheckId"]
        .as_str()
        .unwrap();
    let (pir_bytes, pir_digest) = export_check(&free_app, &op_free, &ws_free, pir_check_id).await;
    let pir_verified = portable::verify_judged(
        pir_bytes.as_slice(),
        &pir_digest,
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(pir_verified.outcome, ContractOutcome::InsufficientEvidence);
    assert!(
        String::from_utf8_lossy(&pir_bytes)
            .contains("Post-incident reviews are not on this PagerDuty plan.")
    );

    let audit_check_id = free_conn["latestRun"]["auditTrailCheckId"]
        .as_str()
        .unwrap();
    let (audit_bytes, audit_digest) =
        export_check(&free_app, &op_free, &ws_free, audit_check_id).await;
    let audit_verified = portable::verify_judged(
        audit_bytes.as_slice(),
        &audit_digest,
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(
        audit_verified.outcome,
        ContractOutcome::InsufficientEvidence
    );
    assert!(
        String::from_utf8_lossy(&audit_bytes)
            .contains("Audit trail is not on this PagerDuty plan.")
    );

    // 2. Scoped OAuth app holding only the 7 core IAN-568 scopes (missing optional
    //    audit_records.read): Checks 1-3 complete & pass, Check 4 is insufficient_evidence
    //    (missing_permission), health is degraded(missing_permission), complete is false.
    let ws_oauth = access::random_token().unwrap();
    let fake_oauth = FakePagerduty::start().await;
    fake_oauth.serve_all_covered(Utc::now());
    fake_oauth.deny_audit_scope();
    let (_sec_dir, sec_path) = client_secret_file();
    let oauth_config = Config::fixture_oauth(
        &ws_oauth,
        Region::Us,
        "northwind-core7",
        fake_oauth.origin.clone(),
        fake_oauth.origin.clone(),
        CLIENT_ID,
        sec_path,
    );
    let oauth_app = app(&pool, None).layer(Extension(oauth_config));
    let op_oauth = sign_in(&pool, &oauth_app, &ws_oauth, "priya", Role::Operator).await;

    let (status, _) = post(
        &oauth_app,
        "/api/connectors/pagerduty/runs",
        &op_oauth,
        json!({ "workspaceId": ws_oauth, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &ws_oauth, 1).await;

    let (status, oauth_conn) = get(&oauth_app, "/api/connectors/pagerduty", &op_oauth).await;
    assert_eq!(status, StatusCode::OK, "{oauth_conn}");
    assert_eq!(oauth_conn["health"], "degraded");
    assert_eq!(oauth_conn["healthReason"], "missing_permission");
    assert_eq!(oauth_conn["latestRun"]["complete"], false);
    assert_eq!(
        oauth_conn["latestRun"]["serviceCoverage"]["outcome"],
        "passed"
    );
    assert_eq!(
        oauth_conn["latestRun"]["incidentTimings"]["outcome"],
        "passed"
    );
    assert_eq!(
        oauth_conn["latestRun"]["postIncidentReviews"]["outcome"],
        "passed"
    );
    assert_eq!(
        oauth_conn["latestRun"]["auditTrail"]["outcome"],
        "insufficient_evidence"
    );
    for idx in 0..7 {
        assert_eq!(oauth_conn["scopes"][idx]["state"], "granted", "scope {idx}");
    }
    assert_eq!(oauth_conn["scopes"][7]["scope"], "audit_records.read");
    assert_eq!(oauth_conn["scopes"][7]["state"], "missing");
    assert_eq!(oauth_conn["scopes"][7]["granted"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operator_test_settings_validate_bounds_and_drive_evaluation_and_replay() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let now = Utc::now();
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(now);

    // Serve two resolved incidents with NO reviews:
    // - PINC-SEV1: urgency=low, priority.name=null, priority.summary="SEV1" -> matches custom
    //   major_incident_priorities ["p1", "sev1"] via priority.summary fallback!
    // - PINC-P3: urgency=high, priority.name="P3" -> ignored when custom priorities are set!
    let t0 = now - Duration::hours(4);
    let t_ack = t0 + Duration::minutes(2);
    let t_res = t0 + Duration::minutes(20);
    fake.set(
        INCIDENTS_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "incidents",
            vec![
                incident_json(
                    "PINC-SEV1",
                    301,
                    "Payment webhook outage",
                    "resolved",
                    "low",
                    Some(("PRIO1", None, Some("SEV1"))),
                    Some(("PSVC1", "Checkout API")),
                    t0,
                    Some(t_res),
                    vec![],
                ),
                incident_json(
                    "PINC-P3",
                    302,
                    "High urgency low priority alert",
                    "resolved",
                    "high",
                    Some(("PRIO3", Some("P3"), Some("P3"))),
                    Some(("PSVC2", "Payments Worker")),
                    t0,
                    Some(t_res),
                    vec![],
                ),
            ],
            false,
            Some(2),
        ))],
    );
    for id in ["PINC-SEV1", "PINC-P3"] {
        fake.set(
            &log_entries_first_page(id),
            vec![Page::ok(classic_page(
                "log_entries",
                vec![
                    log_entry_json("L1", "acknowledge_log_entry", t_ack),
                    log_entry_json("L2", "resolve_log_entry", t_res),
                ],
                false,
                Some(2),
            ))],
        );
    }
    fake.set(
        REVIEWS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "incident_reviews",
            vec![],
            Some(false),
            None,
        ))],
    );
    fake.set(
        ACTION_ITEMS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "action_items",
            vec![],
            Some(false),
            None,
        ))],
    );

    let (_key_dir, key_path) = api_key_file();
    let config = Config::fixture_api_key(
        &workspace,
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Out-of-bounds incident_lookback_days (0 and 181) are refused with 400.
    for bad_days in [0, 181] {
        let (status, body) = put(
            &deployment,
            &format!(
                "/api/test-catalog/{}/settings/{}",
                INCIDENT_TIMINGS.id, INCIDENT_LOOKBACK_DAYS.key
            ),
            &operator,
            json!({ "state": "operator", "value": { "kind": "days", "days": bad_days } }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    // Save valid operator settings: 7d for Rule 2, 14d + [" P1 ", "sev1", "p1"] for Rule 3.
    let (status, saved_r2) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            INCIDENT_TIMINGS.id, INCIDENT_LOOKBACK_DAYS.key
        ),
        &operator,
        json!({ "state": "operator", "value": { "kind": "days", "days": 7 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_r2}");

    let (status, saved_r3_days) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            POST_INCIDENT_REVIEWS.id, INCIDENT_LOOKBACK_DAYS.key
        ),
        &operator,
        json!({ "state": "operator", "value": { "kind": "days", "days": 14 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_r3_days}");

    let (status, saved_r3_prios) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            POST_INCIDENT_REVIEWS.id, MAJOR_INCIDENT_PRIORITIES.key
        ),
        &operator,
        json!({
            "state": "operator",
            "value": { "kind": "names", "names": [" P1 ", "sev1", "p1"] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_r3_prios}");

    // Trigger manual run and verify settings take effect and normalize cleanly.
    let (status, _) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &workspace, 1).await;

    let (status, conn) = get(&deployment, "/api/connectors/pagerduty", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["parameters"]["incidentLookbackDays"], 7);
    assert_eq!(conn["parameters"]["reviewLookbackDays"], 14);
    assert_eq!(
        conn["parameters"]["majorIncidentPriorities"],
        json!(["p1", "sev1"])
    );
    assert_eq!(conn["latestRun"]["incidentTimings"]["outcome"], "passed");
    assert_eq!(
        conn["latestRun"]["postIncidentReviews"]["outcome"],
        "failed"
    );
    assert_eq!(
        conn["latestRun"]["postIncidentReviews"]["majorIncidents"],
        1
    );
    assert_eq!(
        conn["latestRun"]["postIncidentReviews"]["missingReviews"],
        1
    );
    assert_eq!(
        conn["latestRun"]["postIncidentReviews"]["incidents"][0]["incidentId"],
        "PINC-SEV1"
    );

    // Exported Check 3 carries normalized settings and replays offline to Failed.
    let pir_check_id = conn["latestRun"]["postIncidentReviewsCheckId"]
        .as_str()
        .unwrap();
    let (pir_bytes, pir_digest) =
        export_check(&deployment, &operator, &workspace, pir_check_id).await;
    let verified = portable::verify_judged(
        pir_bytes.as_slice(),
        &pir_digest,
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Failed);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn shared_views_inventory_coverage_activity_my_work_and_metrics_wire_pagerduty() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(Utc::now());
    let (_key_dir, key_path) = api_key_file();
    let config = Config::fixture_api_key(
        &workspace,
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let target_id = config.target_id();
    let target_name = config.target_name();
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // 1. Inventory lists PagerDuty with its account target; /validate returns 409 (not 404).
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "pagerduty")
        .expect("pagerduty missing from connector inventory");
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["resources"], json!([target_id]));
    assert_eq!(listed["secretReference"]["source"], "file");

    let (status, validate_err) = post(
        &deployment,
        "/api/connectors/inventory/pagerduty/validate",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{validate_err}");
    assert_eq!(validate_err["error"], "unsupported_for_provider");

    // 2. Test catalog shows configured health before runs and scheduled cadence after scheduling.
    let (status, catalog) = get(&deployment, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    for rule_id in [
        SERVICE_ONCALL_COVERAGE.id,
        INCIDENT_TIMINGS.id,
        POST_INCIDENT_REVIEWS.id,
        AUDIT_TRAIL.id,
    ] {
        let entry = catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["ruleId"] == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from test catalog"));
        assert_eq!(entry["connectorHealth"], "configured", "{rule_id}");
        assert_eq!(entry["state"], "never_run", "{rule_id}");
        assert_eq!(
            entry["cadence"],
            json!({ "kind": "on_request" }),
            "{rule_id}"
        );
    }

    let (status, sched) = post(
        &deployment,
        "/api/connectors/pagerduty/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sched}");

    let (status, rule_detail) = get(
        &deployment,
        &format!("/api/test-catalog/{}", SERVICE_ONCALL_COVERAGE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rule_detail}");
    assert_eq!(rule_detail["entry"]["connectorHealth"], "configured");
    assert_eq!(
        rule_detail["entry"]["cadence"],
        json!({ "kind": "scheduled", "intervalHours": 24 })
    );

    // 3. Complete run marks all 4 rules covered in connector coverage and records workspace
    //    activity filterable by kind and by recordType=connector.
    let run_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, _) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &workspace, 1).await;
    // Backdate Run 1's checks by 2 hours so Run 2 and Run 3 have strictly newer checked_at values
    // even when all runs finish within the same whole second.
    sqlx::query(
        "UPDATE checks SET checked_at = checked_at - interval '2 hours' WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, rule_after_run) = get(
        &deployment,
        &format!("/api/test-catalog/{}", SERVICE_ONCALL_COVERAGE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rule_after_run}");
    assert_eq!(rule_after_run["entry"]["connectorHealth"], "verified");
    assert_eq!(rule_after_run["entry"]["state"], "run");
    assert_eq!(
        rule_after_run["entry"]["cadence"],
        json!({ "kind": "scheduled", "intervalHours": 24 })
    );

    let (status, coverage) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let pd_cov = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "pagerduty")
        .expect("pagerduty missing from connector coverage");
    assert_eq!(pd_cov["state"], "healthy");
    let first_complete_at = pd_cov["lastCompleteRunAt"]
        .as_str()
        .expect("pagerduty lastCompleteRunAt missing")
        .to_owned();
    for rule_id in [
        SERVICE_ONCALL_COVERAGE.id,
        INCIDENT_TIMINGS.id,
        POST_INCIDENT_REVIEWS.id,
        AUDIT_TRAIL.id,
    ] {
        let test = pd_cov["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["ruleId"] == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from connector coverage"));
        assert_eq!(test["covers"], true, "{rule_id}");
        assert_eq!(test["partialReasons"], json!([]), "{rule_id}");
        assert_eq!(test["unreadScopes"], json!([]), "{rule_id}");
        assert!(test["lastCompleteRunAt"].is_string(), "{rule_id}");
    }

    let (status, by_kind) = get(
        &deployment,
        "/api/workspace/activity?kind=pagerduty_collected,pagerduty_schedule_configured",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_kind}");
    let kind_events: Vec<&str> = by_kind["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ev| ev["kind"].as_str().unwrap())
        .collect();
    assert!(kind_events.contains(&"pagerduty_collected"), "{by_kind}");
    assert!(
        kind_events.contains(&"pagerduty_schedule_configured"),
        "{by_kind}"
    );
    assert_eq!(
        workspace_activity::event_label("pagerduty_collected"),
        "PagerDuty check run"
    );
    assert_eq!(
        workspace_activity::event_label("pagerduty_schedule_configured"),
        "PagerDuty schedule updated"
    );

    let (status, by_type) = get(
        &deployment,
        "/api/workspace/activity?recordType=connector",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_type}");
    let connector_events: Vec<&str> = by_type["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ev| ev["kind"].as_str().unwrap())
        .collect();
    assert!(
        connector_events.contains(&"pagerduty_collected"),
        "{by_type}"
    );
    assert!(
        connector_events.contains(&"pagerduty_schedule_configured"),
        "{by_type}"
    );

    // 4. Plan-gated run keeps connection healthy while preserving unreadScopes, partialReasons,
    //    and the earlier lastCompleteRunAt on the plan-gated rules.
    fake.serve_plan_gated_free_tier(Utc::now());
    let (status, _) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &workspace, 2).await;

    let (status, plan_cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{plan_cov}");
    let pd_plan = plan_cov["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "pagerduty")
        .unwrap();
    assert_eq!(pd_plan["state"], "healthy");
    for rule_id in [SERVICE_ONCALL_COVERAGE.id, INCIDENT_TIMINGS.id] {
        let test = pd_plan["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["ruleId"] == rule_id)
            .unwrap();
        assert_eq!(test["covers"], true, "{rule_id}");
    }
    for rule_id in [POST_INCIDENT_REVIEWS.id, AUDIT_TRAIL.id] {
        let test = pd_plan["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["ruleId"] == rule_id)
            .unwrap();
        assert_eq!(test["covers"], false, "{rule_id}");
        assert_eq!(
            test["partialReasons"],
            json!(["out_of_licence"]),
            "{rule_id}"
        );
        assert_eq!(
            test["lastCompleteRunAt"].as_str(),
            Some(first_complete_at.as_str()),
            "{rule_id} must preserve earlier lastCompleteRunAt"
        );
        assert_eq!(
            test["unreadScopes"],
            json!([{
                "targetId": target_id,
                "targetName": target_name,
                "kind": "account",
                "hasRun": true,
                "reasons": ["out_of_licence"],
                "runReason": null,
            }]),
            "{rule_id}"
        );
    }

    // 5. Degraded run (missing_permission on /audit/records) surfaces "PagerDuty" in My work,
    //    preserves unreadScopes/lastCompleteRunAt, and reports failed/due/lag in ops_metrics.
    sqlx::query(
        "UPDATE checks
         SET checked_at = checked_at - interval '1 hour'
         WHERE workspace_id = $1 AND checked_at > statement_timestamp() - interval '30 minutes'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    fake.serve_all_covered(Utc::now());
    fake.set(
        AUDIT_RECORDS_FIRST_PAGE,
        vec![Page::pd_error(StatusCode::FORBIDDEN, 2010, "Access Denied")],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &workspace, 3).await;

    let (status, my_work) = get(&deployment, "/api/my-work", &operator).await;
    assert_eq!(status, StatusCode::OK, "{my_work}");
    let attention = my_work["groups"]["waiting"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "connector_attention" && item["id"] == "pagerduty")
        .expect("degraded pagerduty missing from my-work");
    assert_eq!(attention["title"], "PagerDuty");

    let (status, deg_cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{deg_cov}");
    let pd_deg = deg_cov["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "pagerduty")
        .unwrap();
    assert_eq!(pd_deg["state"], "degraded");
    let audit_deg = pd_deg["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == AUDIT_TRAIL.id)
        .unwrap();
    assert_eq!(audit_deg["covers"], false);
    assert_eq!(audit_deg["partialReasons"], json!(["missing_permission"]));
    assert_eq!(
        audit_deg["lastCompleteRunAt"].as_str(),
        Some(first_complete_at.as_str())
    );
    assert_eq!(audit_deg["unreadScopes"][0]["targetId"], target_id);
    assert_eq!(audit_deg["unreadScopes"][0]["targetName"], target_name);
    assert_eq!(audit_deg["unreadScopes"][0]["kind"], "account");
    assert_eq!(
        audit_deg["unreadScopes"][0]["reasons"],
        json!(["missing_permission"])
    );

    sqlx::query(
        "UPDATE pagerduty_check_schedules
         SET next_due_at = statement_timestamp() - interval '10 minutes', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let metrics_state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ROUTER_ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let snapshot = open_compliance_views::ops_metrics::collect(&metrics_state)
        .await
        .unwrap();
    let pd_metrics = snapshot
        .connectors
        .iter()
        .find(|item| item.provider == Provider::Pagerduty)
        .expect("Provider::Pagerduty missing from ops_metrics connector snapshots");
    assert!(pd_metrics.last_complete_collection_timestamp_seconds > 0.0);
    assert!(pd_metrics.failed_runs_total >= 1);
    assert!(pd_metrics.due_schedules >= 1);
    assert!(pd_metrics.scheduler_lag_seconds >= 300.0);
    let rendered = open_compliance_views::ops_metrics::render(&snapshot);
    assert!(rendered.contains("open_compliance_scheduler_lag_seconds{connector=\"pagerduty\"}"));
    assert!(
        rendered.contains("open_compliance_connector_failed_runs_total{connector=\"pagerduty\"}")
    );

    // 6. Disconnect via inventory disables catalog/coverage and refuses runs; reconnect restores.
    let (status, disconnected) = post(
        &deployment,
        "/api/connectors/inventory/pagerduty/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["connector"]["collection"], "disconnected");

    let (status, disabled_rule) = get(
        &deployment,
        &format!("/api/test-catalog/{}", SERVICE_ONCALL_COVERAGE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled_rule}");
    assert_eq!(disabled_rule["entry"]["connectorHealth"], "not_configured");
    assert_eq!(disabled_rule["entry"]["state"], "disabled");
    assert_eq!(
        disabled_rule["entry"]["cadence"],
        json!({ "kind": "on_request" })
    );

    let (status, disc_cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{disc_cov}");
    let pd_disc = disc_cov["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "pagerduty")
        .unwrap();
    assert_eq!(pd_disc["state"], "not_set_up");
    for test in pd_disc["tests"].as_array().unwrap() {
        assert_eq!(test["covers"], false);
    }

    let (status, refused) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "connector_disconnected");

    let (status, reconnected) = post(
        &deployment,
        "/api/connectors/inventory/pagerduty/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(reconnected["connector"]["collection"], "connected");

    sqlx::query(
        "UPDATE checks
         SET checked_at = checked_at - interval '10 minutes'
         WHERE workspace_id = $1 AND checked_at > statement_timestamp() - interval '5 minutes'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    fake.serve_all_covered(Utc::now());
    let (status, _) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        run_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &workspace, 4).await;

    let (status, restored_rule) = get(
        &deployment,
        &format!("/api/test-catalog/{}", SERVICE_ONCALL_COVERAGE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{restored_rule}");
    assert_eq!(restored_rule["entry"]["connectorHealth"], "verified");
    assert_eq!(restored_rule["entry"]["state"], "run");
    assert_eq!(
        restored_rule["entry"]["cadence"],
        json!({ "kind": "scheduled", "intervalHours": 24 })
    );

    // Disable the schedule before exit so shared steady-state test DB does not retain an overdue
    // schedule for this workspace.
    let (status, _) = post(
        &deployment,
        "/api/connectors/pagerduty/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": false,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[test]
fn setup_doc_documents_pagerduty_auth_modes_scopes_and_plan_gating() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&path).expect("docs/connector-setup.md readable");
    let start = doc
        .find("## PagerDuty setup")
        .expect("PagerDuty setup section missing");
    let section = &doc[start..];
    for required in [
        "OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE",
        "OPEN_COMPLIANCE_PAGERDUTY_REGION",
        "OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN",
        "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
        "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID",
        "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
        "services.read",
        "escalation_policies.read",
        "schedules.read",
        "oncalls.read",
        "users.read",
        "incidents.read",
        "incident_reviews.read",
        "audit_records.read",
        "incident_lookback_days",
        "major_incident_priorities",
        "Post-incident reviews are not on this PagerDuty plan.",
        "Audit trail is not on this PagerDuty plan.",
        "31 October 2026",
        "22 December 2026",
    ] {
        assert!(
            section.contains(required),
            "docs/connector-setup.md PagerDuty section missing {required:?}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn api_run_omits_unused_fields_reads_legacy_receipt_and_describes_users_names_only() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakePagerduty::start().await;
    let now = Utc::now();
    fake.serve_all_covered(now);

    let inc_created = now - Duration::hours(6);
    let inc_ack = inc_created + Duration::minutes(4);
    let inc_resolved = now - Duration::hours(5);

    fake.set(
        INCIDENTS_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "incidents",
            vec![json!({
                "id": "PINC1",
                "incident_number": 101,
                "title": "Checkout latency spike",
                "summary": "[#101] Checkout latency spike",
                "status": "resolved",
                "urgency": "high",
                "priority": { "name": "P1", "summary": "P1 - Critical" },
                "service": { "id": "PSVC1", "summary": "Checkout API" },
                "created_at": inc_created.to_rfc3339(),
                "resolved_at": inc_resolved.to_rfc3339(),
                "acknowledgements": []
            })],
            false,
            Some(1),
        ))],
    );
    fake.set(
        &log_entries_first_page("PINC1"),
        vec![Page::ok(classic_page(
            "log_entries",
            vec![
                log_entry_json("PLOG1", "trigger_log_entry", inc_created),
                log_entry_json("PLOG2", "acknowledge_log_entry", inc_ack),
                log_entry_json("PLOG3", "resolve_log_entry", inc_resolved),
            ],
            false,
            Some(3),
        ))],
    );
    fake.set(
        REVIEWS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "incident_reviews",
            vec![json!({
                "id": "PRVW1",
                "incident_id": "PINC1",
                "status": "completed",
                "completed_at": (inc_resolved + Duration::hours(2)).to_rfc3339(),
                "action_item_count": 1,
                "completed_action_item_count": 1
            })],
            Some(false),
            None,
        ))],
    );
    fake.set(
        ACTION_ITEMS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "action_items",
            vec![json!({
                "id": "PAI1",
                "incident_id": "PINC1",
                "status": "completed",
                "completed_at": (inc_resolved + Duration::hours(1)).to_rfc3339()
            })],
            Some(false),
            None,
        ))],
    );

    let (_key_dir, key_path) = api_key_file();
    let config = Config::fixture_api_key(
        &workspace,
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // 1. API users.read scope purpose describes responder names only (not "details").
    let (status, initial) = get(&deployment, "/api/connectors/pagerduty", &operator).await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    let users_scope = initial["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["scope"] == "users.read")
        .expect("users.read scope present");
    let purpose = users_scope["purpose"].as_str().unwrap();
    let purpose_lower = purpose.to_ascii_lowercase();
    assert!(purpose_lower.contains("responder") && purpose_lower.contains("name"));
    assert!(!purpose_lower.contains("details"));

    // 2. Run completes cleanly when PagerDuty omits the three unused fields, and stored JSONB keeps
    //    none of them.
    let (run_status, _) = post(
        &deployment,
        "/api/connectors/pagerduty/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(run_status, StatusCode::ACCEPTED);
    recorded_pagerduty_runs(&pool, &workspace, 1).await;

    let (status, after) = get(&deployment, "/api/connectors/pagerduty", &operator).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(after["health"], "verified");
    assert_eq!(after["latestRun"]["complete"], true);
    assert_eq!(
        after["latestRun"]["postIncidentReviews"]["outcome"],
        "passed"
    );

    let stored: sqlx::types::Json<Value> =
        sqlx::query_scalar("SELECT receipt FROM pagerduty_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        stored.0["inputs"]["incidents"][0]
            .get("priorityId")
            .is_none()
    );
    assert!(
        stored.0["inputs"]["incidentReviews"][0]
            .get("createdAt")
            .is_none()
    );
    assert!(
        stored.0["inputs"]["actionItems"][0]
            .get("createdAt")
            .is_none()
    );

    // 3. Existing stored receipts that still contain the three legacy fields remain readable via
    //    GET /api/connectors/pagerduty.
    let mut legacy = stored.0;
    legacy["inputs"]["incidents"][0]["priorityId"] = json!("PPRIO_LEGACY");
    legacy["inputs"]["incidentReviews"][0]["createdAt"] = json!("2026-11-11T01:02:03Z");
    legacy["inputs"]["actionItems"][0]["createdAt"] = json!("2026-11-12T04:05:06Z");
    sqlx::query("UPDATE pagerduty_runs SET receipt = $1 WHERE workspace_id = $2")
        .bind(sqlx::types::Json(legacy))
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    let (legacy_status, legacy_read) =
        get(&deployment, "/api/connectors/pagerduty", &operator).await;
    assert_eq!(legacy_status, StatusCode::OK, "{legacy_read}");
    assert_eq!(legacy_read["latestRun"]["complete"], true);
    assert_eq!(
        legacy_read["latestRun"]["postIncidentReviews"]["outcome"],
        "passed"
    );
}
