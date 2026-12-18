//! PagerDuty router and database integration tests against a disposable PostgreSQL database and
//! synthetic local PagerDuty REST API v2 / OAuth 2.0 server. No test calls a live PagerDuty API.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    auth::Region,
    test_support::{
        ACCESS_TOKEN, AUDIT_ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakePagerduty,
        ONCALLS_FIRST_PAGE, Page, REVIEWS_ACCESS_TOKEN, api_key_file, client_secret_file,
    },
};
use crate::{
    access::{self, Role},
    test_catalog::tests::{app, get, post, sign_in},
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
