//! Linear router and database integration tests against a disposable PostgreSQL database and
//! synthetic local Linear GraphQL server. No test calls a live Linear API.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{Duration as ChronoDuration, Utc};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, claim_due, deadline,
    rules::{
        ACCESS_APPROVED_STATES, ACCESS_LOOKBACK_DAYS, ACCESS_RULE, ACCESS_TEAM_KEYS,
        ACCESS_TICKET_LABELS, APPROVED_STATES, GRANTED_STATES, IMPLEMENTED_STATES, LOOKBACK_DAYS,
        Outcome, RULE, Receipt, TEAM_KEYS, TICKET_LABELS,
    },
    run_scheduled,
    test_support::{
        APPROVER_ID, CLIENT_ID, CLIENT_SECRET, CREATOR_ID, FakeLinear, OAUTH_TOKEN, ORGANIZATION,
        Page, attachment_json, client_secret_file, issue_details_data, issue_history_data,
        issue_json, issues_data, state_transition_json, team_json, teams_data, token_file,
        user_json,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::portable,
    control_register::starter_controls::library,
    installation_identity,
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
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn post_raw(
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

async fn recorded_linear_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM linear_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM linear_check_schedules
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
    panic!("the Linear run did not record");
}

async fn configure_linear_settings(deployment: &Router, cookie: &str) {
    for (key, value) in [
        (
            TEAM_KEYS.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["ENG"] } }),
        ),
        (
            TICKET_LABELS.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["change", "access-request"] } }),
        ),
        (
            APPROVED_STATES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Approved"] } }),
        ),
        (
            IMPLEMENTED_STATES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Done", "Deployed"] } }),
        ),
        (
            LOOKBACK_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 30 } }),
        ),
    ] {
        let (status, saved) = put(
            deployment,
            &format!("/api/test-catalog/{}/settings/{key}", RULE.id),
            cookie,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{key}: {saved}");
    }
}

async fn linear_coverage_for_rule(deployment: &Router, cookie: &str, rule_id: &str) -> Value {
    let (status, coverage) = get(deployment, "/api/connector-coverage", cookie).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let connector = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "linear")
        .expect("linear missing from connector coverage");
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == rule_id)
        .unwrap_or_else(|| panic!("{rule_id} missing from connector coverage"))
        .clone()
}

async fn linear_coverage_test(deployment: &Router, cookie: &str) -> Value {
    linear_coverage_for_rule(deployment, cookie, RULE.id).await
}

fn assert_no_secrets_leaked(haystacks: &[String], secrets: &[&str]) {
    for secret in secrets {
        for text in haystacks {
            assert!(
                !text.contains(secret),
                "unexpected secret leaked in stored or returned output"
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_linear_fixtures_pass_fail_insufficient_replay_and_cover() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeLinear::start().await;
    fake.serve_approved(Utc::now());

    let (_dir, token_path) = token_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), ORGANIZATION, token_path);
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Activate ISO 27001 and verify starter control mappings include Linear.
    let (status, _) = post(
        &deployment,
        "/api/framework-packs/shipped/iso-iec-27001/2022/activation",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "activate-iso-linear",
            "active": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, catalog_detail) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog_detail}");
    let starter_ids: Vec<&str> = catalog_detail["starterControls"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["entryId"].as_str())
        .collect();
    assert!(starter_ids.contains(&"change-approval"), "{starter_ids:?}");
    assert!(
        starter_ids.contains(&"separation-of-duties"),
        "{starter_ids:?}"
    );
    assert!(
        starter_ids.contains(&"non-code-change-management"),
        "{starter_ids:?}"
    );
    assert!(!starter_ids.contains(&"access-requests"), "{starter_ids:?}");
    let iso_requirements: Vec<&str> = catalog_detail["entry"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["identifier"].as_str())
        .collect();
    assert!(
        iso_requirements.contains(&"A.5.3") && iso_requirements.contains(&"A.8.32"),
        "{iso_requirements:?}"
    );
    assert!(
        !iso_requirements.contains(&"A.5.18"),
        "{iso_requirements:?}"
    );

    let shipped = library::shipped().expect("shipped starter library");
    assert!(shipped.version >= 57);

    // Reject invalid settings (lookback_days = 0, invalid team key).
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, LOOKBACK_DAYS.key
        ),
        &operator,
        json!({ "state": "operator", "value": { "kind": "days", "days": 0 } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = put(
        &deployment,
        &format!("/api/test-catalog/{}/settings/{}", RULE.id, TEAM_KEYS.key),
        &operator,
        json!({ "state": "operator", "value": { "kind": "names", "names": ["bad/key"] } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    configure_linear_settings(&deployment, &operator).await;

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Approved fixture -> Pass + offline replay + coverage + zero leaked secrets.
    let (status, accepted) = post(
        &deployment,
        "/api/connectors/linear/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    assert_eq!(accepted["running"], true);
    recorded_linear_runs(&pool, &workspace, 1).await;

    let (status, connection) = get(&deployment, "/api/connectors/linear", &operator).await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["configured"], true);
    assert_eq!(connection["organization"], ORGANIZATION);
    assert_eq!(connection["authMode"], "token_file");
    assert_eq!(
        connection["credentialSource"],
        "API key or OAuth 2.0 access token"
    );
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["scopes"][0]["scope"], "read");
    assert_eq!(connection["scopes"][0]["granted"], true);
    assert_eq!(connection["latestRun"]["outcome"], "passed");
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(connection["latestRun"]["assessment"]["sampledTickets"], 1);
    assert_eq!(connection["latestRun"]["assessment"]["approved"], 1);
    assert_eq!(
        connection["latestRun"]["assessment"]["tickets"][0]["identifier"],
        "ENG-101"
    );
    assert_eq!(
        connection["latestRun"]["assessment"]["tickets"][0]["standing"],
        "approved"
    );
    assert_eq!(
        connection["latestRun"]["assessment"]["tickets"][0]["linkedPullRequests"][0]["url"],
        "https://github.com/northwind/platform/pull/88"
    );
    let check_id = connection["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    let stored_receipt: Value = sqlx::query_scalar(
        "SELECT receipt FROM linear_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt.clone()).unwrap();
    assert_eq!(receipt.replay().unwrap().outcome, Outcome::Passed);

    let stored_record: Value = sqlx::query_scalar(
        "SELECT record FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&check_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_no_secrets_leaked(
        &[
            connection.to_string(),
            stored_receipt.to_string(),
            stored_record.to_string(),
            String::from_utf8_lossy(&bytes).into_owned(),
        ],
        &[OAUTH_TOKEN, "Bearer ", "Authorization", "secret-query"],
    );

    let covered = linear_coverage_test(&deployment, &operator).await;
    assert_eq!(covered["covers"], true, "{covered}");

    // 2. Self-approved fixture -> Fail + offline replay.
    fake.serve_self_approved(Utc::now());
    let (status, _) = post(
        &deployment,
        "/api/connectors/linear/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_linear_runs(&pool, &workspace, 2).await;

    let (status, conn_self) = get(&deployment, "/api/connectors/linear", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conn_self["latestRun"]["outcome"], "failed");
    assert_eq!(
        conn_self["latestRun"]["assessment"]["tickets"][0]["standing"],
        "self_approved"
    );
    let self_check_id = conn_self["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, self_check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");

    // 3. Unapproved fixture -> Fail + offline replay.
    fake.serve_unapproved(Utc::now());
    let (status, _) = post(
        &deployment,
        "/api/connectors/linear/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_linear_runs(&pool, &workspace, 3).await;

    let (status, conn_unapproved) = get(&deployment, "/api/connectors/linear", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conn_unapproved["latestRun"]["outcome"], "failed");
    assert_eq!(
        conn_unapproved["latestRun"]["assessment"]["tickets"][0]["standing"],
        "unapproved"
    );

    // 4. Unreadable listing -> InsufficientEvidence + degraded health.
    fake.serve_unreadable_listing();
    let (status, _) = post(
        &deployment,
        "/api/connectors/linear/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_linear_runs(&pool, &workspace, 4).await;

    let (status, conn_unreadable) = get(&deployment, "/api/connectors/linear", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        conn_unreadable["latestRun"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(conn_unreadable["health"], "degraded");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn wrong_role_refused_403_and_other_workspace_isolated_404() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let fake = FakeLinear::start().await;
    let (_dir, token_path) = token_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), ORGANIZATION, token_path);
    let deployment = app(&pool, None).layer(Extension(config));
    let unconfigured = app(&pool, None);

    let reviewer = sign_in(&pool, &deployment, &workspace, "auditor", Role::Reviewer).await;
    let other_operator = sign_in(&pool, &deployment, &other_workspace, "sam", Role::Operator).await;

    // Reviewer refused with 403 role_not_allowed on every Linear route.
    let (status, body) = get(&deployment, "/api/connectors/linear", &reviewer).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    let (status, body) = post(
        &deployment,
        "/api/connectors/linear/runs",
        &reviewer,
        json!({ "workspaceId": workspace, "memberId": "auditor" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    let (status, body) = post(
        &deployment,
        "/api/connectors/linear/schedule",
        &reviewer,
        json!({ "workspaceId": workspace, "memberId": "auditor", "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    // Cross-workspace isolation: other workspace reads configured=false and gets byte-identical
    // 404 on runs and schedule as an unconfigured deployment.
    let (status, other_read) = get(&deployment, "/api/connectors/linear", &other_operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other_read["configured"], false);
    assert_eq!(other_read["organization"], Value::Null);
    assert_eq!(other_read["authMode"], Value::Null);
    assert_eq!(other_read["credentialSource"], Value::Null);

    let run_payload = json!({ "workspaceId": other_workspace, "memberId": "sam" });
    let (status_a, bytes_a) = post_raw(
        &deployment,
        "/api/connectors/linear/runs",
        &other_operator,
        run_payload.clone(),
    )
    .await;
    let (status_b, bytes_b) = post_raw(
        &unconfigured,
        "/api/connectors/linear/runs",
        &other_operator,
        run_payload,
    )
    .await;
    assert_eq!(status_a, StatusCode::NOT_FOUND);
    assert_eq!(status_b, StatusCode::NOT_FOUND);
    assert_eq!(bytes_a, bytes_b);

    let sched_payload = json!({
        "workspaceId": other_workspace,
        "memberId": "sam",
        "intervalHours": 24,
        "enabled": true,
    });
    let (status_a, bytes_a) = post_raw(
        &deployment,
        "/api/connectors/linear/schedule",
        &other_operator,
        sched_payload.clone(),
    )
    .await;
    let (status_b, bytes_b) = post_raw(
        &unconfigured,
        "/api/connectors/linear/schedule",
        &other_operator,
        sched_payload,
    )
    .await;
    assert_eq!(status_a, StatusCode::NOT_FOUND);
    assert_eq!(status_b, StatusCode::NOT_FOUND);
    assert_eq!(bytes_a, bytes_b);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn restored_installation_pause_blocks_manual_and_scheduled_linear_runs() {
    let base_url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&base_url, &open_compliance_migrations::MIGRATOR),
        "oc_linear_pause",
        |pool| async move {
            let workspace = access::random_token().unwrap();
            let fake = FakeLinear::start().await;
            fake.serve_approved(Utc::now());
            let (_dir, token_path) = token_file();
            let config = Config::fixture(&workspace, fake.origin.clone(), ORGANIZATION, token_path);
            let deployment = app(&pool, None).layer(Extension(config));
            let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

            sqlx::query(
                "INSERT INTO linear_check_schedules
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 6, true, '2026-01-01T00:00:00Z', 'priya')",
            )
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();

            {
                let mut tx = pool.begin().await.unwrap();
                installation_identity::mark_restored(&mut tx, Utc::now(), None)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }
            installation_identity::reconcile_on_startup(&pool, ROUTER_ORIGIN)
                .await
                .unwrap();

            // Scheduled claim returns None while paused.
            assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

            // Manual run refused by post_collecting guard with 409 collection_paused.
            let (status, paused) = post(
                &deployment,
                "/api/connectors/linear/runs",
                &operator,
                json!({ "workspaceId": workspace, "memberId": "priya" }),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{paused}");
            assert_eq!(paused["error"], "collection_paused");
            assert_eq!(fake.queries().len(), 0);
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scheduled_linear_oauth_app_runs_past_token_expiry_without_manual_rotation() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeLinear::start().await;
    fake.enable_oauth_client(CLIENT_ID, CLIENT_SECRET);
    fake.set_oauth_issued_tokens(vec!["lin-sched-tok-day1", "lin-sched-tok-day31"]);
    fake.serve_approved(Utc::now());

    let (_dir, secret_path) = client_secret_file();
    let secret_path_str = secret_path.to_str().unwrap().to_owned();
    let config = Config::fixture_oauth(
        &workspace,
        fake.origin.clone(),
        ORGANIZATION,
        CLIENT_ID,
        secret_path,
    );
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    configure_linear_settings(&deployment, &operator).await;

    // Enable daily (24h) Linear schedule.
    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/linear/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scheduled}");
    assert_eq!(scheduled["authMode"], "oauth_app");
    assert_eq!(
        scheduled["credentialSource"],
        "OAuth 2.0 client credentials app"
    );

    // Day 1 scheduled run obtains `lin-sched-tok-day1` automatically and passes.
    sqlx::query(
        "UPDATE linear_check_schedules
         SET next_due_at = '2026-01-01T00:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let claim1 = claim_due(&pool, &workspace)
        .await
        .unwrap()
        .expect("day 1 scheduled claim");
    let run1 = run_scheduled(&pool, &config, &claim1, deadline())
        .await
        .unwrap();
    assert_eq!(run1.outcome, Outcome::Passed);
    assert!(run1.complete);

    // Simulate Day 1 token expiring after 30 days without touching any file on disk.
    fake.expire_current_token();

    // Day 31 scheduled run obtains `lin-sched-tok-day31` automatically and passes.
    sqlx::query(
        "UPDATE linear_check_schedules
         SET next_due_at = '2026-01-01T00:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let claim2 = claim_due(&pool, &workspace)
        .await
        .unwrap()
        .expect("day 31 scheduled claim");
    let run2 = run_scheduled(&pool, &config, &claim2, deadline())
        .await
        .unwrap();
    assert_eq!(run2.outcome, Outcome::Passed);
    assert!(run2.complete);
    assert_eq!(fake.oauth_token_requests().len(), 2);

    let (status, connection) = get(&deployment, "/api/connectors/linear", &operator).await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["authMode"], "oauth_app");
    assert_eq!(
        connection["credentialSource"],
        "OAuth 2.0 client credentials app"
    );
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["scopes"][0]["granted"], true);
    assert_eq!(connection["latestRun"]["trigger"], "scheduled");
    assert_eq!(connection["latestRun"]["outcome"], "passed");

    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &run2.check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    let stored_receipt: Value = sqlx::query_scalar(
        "SELECT receipt FROM linear_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt.clone()).unwrap();
    assert_eq!(receipt.replay().unwrap().outcome, Outcome::Passed);

    let stored_record: Value = sqlx::query_scalar(
        "SELECT record FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&run2.check_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_no_secrets_leaked(
        &[
            connection.to_string(),
            stored_receipt.to_string(),
            stored_record.to_string(),
            String::from_utf8_lossy(&bytes).into_owned(),
        ],
        &[
            CLIENT_SECRET,
            &secret_path_str,
            "lin-sched-tok-day1",
            "lin-sched-tok-day31",
            "Bearer ",
            "Authorization",
        ],
    );

    let covered = linear_coverage_test(&deployment, &operator).await;
    assert_eq!(covered["covers"], true, "{covered}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_linear_access_request_check_isolated_from_change_check_and_mappings() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let now = Utc::now();
    let created = now - ChronoDuration::hours(6);
    let approved_at = now - ChronoDuration::hours(4);
    let done_at = now - ChronoDuration::hours(2);

    let fake = FakeLinear::start().await;
    fake.set_teams(
        "",
        vec![Page::data(teams_data(
            ORGANIZATION,
            vec![
                team_json("team-eng-1", "ENG", "Engineering"),
                team_json("team-it-1", "IT", "IT Operations"),
            ],
            false,
            None,
        ))],
    );
    fake.set_issues(
        "",
        vec![Page::data(issues_data(
            vec![
                issue_json(
                    "iss-501",
                    "ENG-501",
                    "team-eng-1",
                    "ENG",
                    "Deploy gateway config",
                    "Deployed",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    created,
                    Some(done_at),
                    vec!["change"],
                ),
                issue_json(
                    "iss-502",
                    "IT-502",
                    "team-it-1",
                    "IT",
                    "Grant prod analytics role",
                    "Access Granted",
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                    created,
                    Some(done_at),
                    vec!["access-request"],
                ),
            ],
            false,
            None,
        ))],
    );
    fake.set_issue_details(
        "iss-501",
        vec![Page::data(issue_details_data(
            "iss-501",
            vec![
                state_transition_json(
                    "h-501-1",
                    approved_at,
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h-501-2",
                    done_at,
                    Some("Approved"),
                    Some("Deployed"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
            vec![attachment_json(
                "att-501",
                "https://github.com/northwind/platform/pull/501",
                Some("PR #501"),
                Some("github"),
            )],
            false,
            None,
        ))],
    );
    fake.set_issue_history(
        "iss-502",
        "",
        vec![Page::data(issue_history_data(
            "iss-502",
            vec![
                state_transition_json(
                    "h-502-1",
                    approved_at,
                    Some("In Review"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
                state_transition_json(
                    "h-502-2",
                    done_at,
                    Some("Approved"),
                    Some("Access Granted"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
            ],
            false,
            None,
        ))],
    );

    let (_dir, token_path) = token_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), ORGANIZATION, token_path);
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    for (framework, edition, req_id) in [
        ("aicpa-soc2-security", "2017", "act-soc2-lin-access"),
        ("iso-iec-27001", "2022", "act-iso-lin-access"),
        ("eu-nis2", "2022-2555-2024-2690", "act-nis2-lin-access"),
        ("eu-dora", "2022-2554-l2-2024-2025", "act-dora-lin-access"),
    ] {
        let (status, _) = post(
            &deployment,
            &format!("/api/framework-packs/shipped/{framework}/{edition}/activation"),
            &operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": req_id,
                "active": true,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{framework}");
    }

    // Verify catalog detail for linear.access-request-approvals links ONLY access-requests and
    // maps ONLY the 5 access requirements.
    let (status, access_detail) = get(
        &deployment,
        &format!("/api/test-catalog/{}", ACCESS_RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{access_detail}");
    let access_starters: Vec<&str> = access_detail["starterControls"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["entryId"].as_str())
        .collect();
    assert_eq!(access_starters, vec!["access-requests"]);
    let access_reqs: Vec<&str> = access_detail["entry"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["identifier"].as_str())
        .collect();
    for code in [
        "CC6.2",
        "A.5.18",
        "CIR-11.2.2",
        "RTS-1774-ART-21",
        "RTS-1774-ART-33",
    ] {
        assert!(access_reqs.contains(&code), "{access_reqs:?}");
    }
    for change_code in ["CC8.1", "A.5.3", "A.8.32", "CIR-1.2.5", "RTS-1774-ART-17"] {
        assert!(!access_reqs.contains(&change_code), "{access_reqs:?}");
    }

    // 1. Configure ONLY change settings -> covers ONLY change check, NOT access check!
    configure_linear_settings(&deployment, &operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, _) = post(
        &deployment,
        "/api/connectors/linear/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_linear_runs(&pool, &workspace, 1).await;

    assert_eq!(
        linear_coverage_for_rule(&deployment, &operator, RULE.id).await["covers"],
        true
    );
    let access_unset_cov = linear_coverage_for_rule(&deployment, &operator, ACCESS_RULE.id).await;
    assert_eq!(access_unset_cov["covers"], false, "{access_unset_cov}");
    assert_eq!(
        access_unset_cov["partialReasons"],
        json!(["setting_not_set"])
    );

    // 2. Configure linear.access-request-approvals -> both checks pass & replay independently!
    for (key, value) in [
        (
            ACCESS_TEAM_KEYS.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["IT"] } }),
        ),
        (
            ACCESS_TICKET_LABELS.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["access-request"] } }),
        ),
        (
            ACCESS_APPROVED_STATES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Approved"] } }),
        ),
        (
            GRANTED_STATES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Access Granted"] } }),
        ),
        (
            ACCESS_LOOKBACK_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 30 } }),
        ),
    ] {
        let (status, saved) = put(
            &deployment,
            &format!("/api/test-catalog/{}/settings/{key}", ACCESS_RULE.id),
            &operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{key}: {saved}");
    }

    let (status, _) = post(
        &deployment,
        "/api/connectors/linear/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_linear_runs(&pool, &workspace, 2).await;

    let (status, conn) = get(&deployment, "/api/connectors/linear", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "verified");
    assert_eq!(conn["accessRequestParameters"]["teamKeys"], json!(["it"]));
    assert_eq!(
        conn["accessRequestParameters"]["grantedStates"],
        json!(["access granted"])
    );
    assert_eq!(conn["latestRun"]["outcome"], "passed");
    assert_eq!(conn["latestRun"]["accessRequests"]["outcome"], "passed");
    assert_eq!(
        conn["latestRun"]["accessRequests"]["assessment"]["sampledTickets"],
        1
    );
    assert_eq!(
        conn["latestRun"]["accessRequests"]["assessment"]["tickets"][0]["identifier"],
        "IT-502"
    );
    assert_eq!(fake.hits("details:iss-502"), 0);

    let access_check_id = conn["latestRun"]["accessRequests"]["checkId"]
        .as_str()
        .expect("access check id present")
        .to_owned();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &access_check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    assert_eq!(
        linear_coverage_for_rule(&deployment, &operator, RULE.id).await["covers"],
        true
    );
    assert_eq!(
        linear_coverage_for_rule(&deployment, &operator, ACCESS_RULE.id).await["covers"],
        true
    );

    // 3. Access issue approved AFTER grant fails access check while change check stays Passed.
    fake.set_issue_history(
        "iss-502",
        "",
        vec![Page::data(issue_history_data(
            "iss-502",
            vec![
                state_transition_json(
                    "h-502-late-1",
                    done_at,
                    Some("In Progress"),
                    Some("Access Granted"),
                    Some(user_json(CREATOR_ID, "Alice Chen")),
                ),
                state_transition_json(
                    "h-502-late-2",
                    done_at + ChronoDuration::hours(1),
                    Some("Access Granted"),
                    Some("Approved"),
                    Some(user_json(APPROVER_ID, "Priya Shah")),
                ),
            ],
            false,
            None,
        ))],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/linear/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_linear_runs(&pool, &workspace, 3).await;

    let (status, conn_fail) = get(&deployment, "/api/connectors/linear", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn_fail}");
    assert_eq!(conn_fail["latestRun"]["outcome"], "passed");
    assert_eq!(
        conn_fail["latestRun"]["accessRequests"]["outcome"],
        "failed"
    );
    assert_eq!(
        conn_fail["latestRun"]["accessRequests"]["assessment"]["approvedAfterGrant"],
        1
    );
    assert_eq!(
        conn_fail["latestRun"]["accessRequests"]["assessment"]["tickets"][0]["standing"],
        "approved_after_grant"
    );

    // 4. Overlapping approved_states / granted_states on access check surfaces
    //    `overlapping_settings` ONLY on access check while change check stays covered.
    let (status, saved_overlap) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            ACCESS_RULE.id, ACCESS_APPROVED_STATES.key
        ),
        &operator,
        json!({ "state": "operator", "value": { "kind": "names", "names": ["Approved", "Access Granted"] } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_overlap}");
    let (status, _) = post(
        &deployment,
        "/api/connectors/linear/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_linear_runs(&pool, &workspace, 4).await;

    assert_eq!(
        linear_coverage_for_rule(&deployment, &operator, RULE.id).await["covers"],
        true
    );
    let access_overlap_cov = linear_coverage_for_rule(&deployment, &operator, ACCESS_RULE.id).await;
    assert_eq!(access_overlap_cov["covers"], false, "{access_overlap_cov}");
    assert_eq!(
        access_overlap_cov["partialReasons"],
        json!(["overlapping_settings"])
    );
    assert_eq!(
        access_overlap_cov["unreadScopes"][0]["overlappingSettings"],
        json!(["Approved workflow states", "Access granted workflow states"])
    );
}
