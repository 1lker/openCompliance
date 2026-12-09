//! PagerDuty router and database integration tests against a disposable PostgreSQL database and
//! synthetic local PagerDuty REST API v2 / OAuth 2.0 server. No test calls a live PagerDuty API.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::Utc;
use open_compliance_connectors::test_settings::Settings;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    auth::Region,
    claim_due, deadline,
    rules::{Outcome, Receipt},
    run_scheduled,
    test_support::{
        ACCESS_TOKEN, API_KEY, CLIENT_ID, CLIENT_SECRET, FakePagerduty, ONCALLS_FIRST_PAGE, Page,
        api_key_file, client_secret_file,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::{Outcome as ContractOutcome, portable},
    test_catalog::{
        replay_judges, replayable_rules,
        tests::{app, get, post, sign_in},
    },
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ROUTER_ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env(DATABASE).await
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sql)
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

    let (_dist, base) = app(pool.clone()).await;
    let operator = sign_in(&pool, &base, &workspace, "priya", Role::Operator).await;
    let config = Config::fixture_api_key(
        &workspace,
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let deployment = base.layer(Extension(config));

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
    assert_eq!(
        after["latestRun"]["tests"][0]["ruleId"],
        "pagerduty-service-oncall-coverage"
    );
    for idx in 0..5 {
        assert_eq!(after["scopes"][idx]["granted"], true);
        assert_eq!(after["scopes"][idx]["state"], "granted");
    }

    // Export portable connector check record and verify offline judged replay.
    let check_id = after["latestRun"]["serviceCoverageCheckId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (bundle_bytes, digest) = export_check(&deployment, &operator, &workspace, &check_id).await;
    let verified = portable::verify_judged(
        bundle_bytes.as_slice(),
        &digest,
        replayable_rules(),
        &replay_judges(),
    )
    .expect("exported PagerDuty check replays offline");
    assert_eq!(verified.outcome, ContractOutcome::Passed);

    // Stored receipt replays offline to bit-identical assessments.
    let raw_receipt: sqlx::types::Json<Receipt> =
        sqlx::query_scalar("SELECT receipt FROM pagerduty_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let replayed = raw_receipt.0.replay(&Settings::defaults(&[]));
    assert_eq!(replayed, raw_receipt.0.assessments);
    assert_eq!(replayed.service_coverage.outcome, Outcome::Passed);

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
    let haystacks = [
        initial.to_string(),
        after.to_string(),
        String::from_utf8_lossy(&bundle_bytes).into_owned(),
        serde_json::to_string(&raw_receipt.0).unwrap(),
    ];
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

    let (_dist, base) = app(pool.clone()).await;
    let operator = sign_in(&pool, &base, &workspace, "priya", Role::Operator).await;
    let config = Config::fixture_oauth(
        &workspace,
        Region::Eu,
        "northwind-eu",
        fake.origin.clone(),
        fake.origin.clone(),
        CLIENT_ID,
        sec_path,
    );
    let deployment = base.layer(Extension(config));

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
            2007,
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
    assert_no_secrets_leaked(&haystacks, &[CLIENT_SECRET, ACCESS_TOKEN, &sec_path_str]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspace_is_byte_identical_to_unconfigured_and_wrong_role_gets_403() {
    let pool = pool().await;
    let own_workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let fake = FakePagerduty::start().await;
    let (_key_dir, key_path) = api_key_file();

    let (_dist_a, unconfigured) = app(pool.clone()).await;
    let (_dist_b, configured_base) = app(pool.clone()).await;
    let config = Config::fixture_api_key(
        &own_workspace,
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let deployment = configured_base.layer(Extension(config));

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

    let (_dist, base) = app(pool.clone()).await;
    let operator = sign_in(&pool, &base, &workspace, "priya", Role::Operator).await;
    let config = Config::fixture_api_key(
        &workspace,
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let deployment = base.layer(Extension(config.clone()));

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
