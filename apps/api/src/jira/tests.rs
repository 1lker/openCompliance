//! Jira Cloud + Jira Service Management router and database integration tests against a
//! disposable PostgreSQL database and synthetic local Jira server. No test calls a live
//! Atlassian API.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{Duration as ChronoDuration, Utc};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, claim_due,
    rules::{
        ACCESS_APPROVED_STATUSES, ACCESS_ISSUE_TYPES, ACCESS_LOOKBACK_DAYS, ACCESS_PROJECT_KEYS,
        ACCESS_RULE, GRANTED_STATUSES, IMPLEMENTED_STATUSES, ISSUE_TYPES, LOOKBACK_DAYS, Outcome,
        PROJECT_KEYS, RULE, Receipt,
    },
    test_support::{
        ACCOUNT_EMAIL, API_TOKEN, APPROVER_ID, CLOUD_ID, FakeJira, Page, REQUESTER_ID, SITE_URL,
        approval_entry, approval_page, approver_entry, changelog_page, issue_json,
        remotelink_entry, search_page, status_change_entry, token_file, user_json,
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

async fn recorded_jira_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM jira_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM jira_check_schedules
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
    panic!("the Jira Cloud run did not record");
}

async fn configure_jira_settings(deployment: &Router, cookie: &str) {
    for (key, value) in [
        (
            PROJECT_KEYS.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["CHG"] } }),
        ),
        (
            ISSUE_TYPES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Change", "Access Request"] } }),
        ),
        (
            IMPLEMENTED_STATUSES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Done", "Implemented"] } }),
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
    // Neither another list nor "none" replaces names that were set after the list was read.
    for change in [
        json!({ "state": "operator", "value": { "kind": "names", "names": ["OPS"] }, "expectedNames": [] }),
        json!({ "state": "none", "expectedNames": [] }),
    ] {
        let (status, refused) = put(
            deployment,
            &format!(
                "/api/test-catalog/{}/settings/{}",
                RULE.id, PROJECT_KEYS.key
            ),
            cookie,
            change,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(refused["error"], "revision_changed");
    }
}

async fn jira_coverage_for_rule(deployment: &Router, cookie: &str, rule_id: &str) -> Value {
    let (status, coverage) = get(deployment, "/api/connector-coverage", cookie).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let connector = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "jira")
        .expect("jira missing from connector coverage");
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == rule_id)
        .unwrap_or_else(|| panic!("{rule_id} missing from connector coverage"))
        .clone()
}

async fn jira_coverage_test(deployment: &Router, cookie: &str) -> Value {
    jira_coverage_for_rule(deployment, cookie, RULE.id).await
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
async fn end_to_end_jira_fixtures_pass_fail_insufficient_replay_and_cover() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeJira::start().await;
    fake.expect_basic_auth(ACCOUNT_EMAIL, API_TOKEN);
    fake.serve_approved(Utc::now());

    let (_dir, token_path) = token_file();
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        CLOUD_ID,
        token_path,
        Some(ACCOUNT_EMAIL),
        Some(SITE_URL),
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Activate ISO 27001 and verify starter control mappings include Jira.
    let (status, _) = post(
        &deployment,
        "/api/framework-packs/shipped/iso-iec-27001/2022/activation",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "activate-iso-jira",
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

    // Reject invalid settings (lookback_days = 0, invalid project key).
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
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, PROJECT_KEYS.key
        ),
        &operator,
        json!({ "state": "operator", "value": { "kind": "names", "names": ["123-bad"] } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    configure_jira_settings(&deployment, &operator).await;

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Approved fixture -> Pass + offline replay + coverage + zero leaked secrets.
    let (status, accepted) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    assert_eq!(accepted["running"], true);
    recorded_jira_runs(&pool, &workspace, 1).await;

    let (status, connection) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["configured"], true);
    assert_eq!(connection["cloudId"], CLOUD_ID);
    assert_eq!(connection["siteUrl"], SITE_URL);
    assert_eq!(connection["authMode"], "scoped_api_token");
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["scopes"][0]["scope"], "read:jira-work");
    assert_eq!(connection["scopes"][0]["granted"], true);
    assert_eq!(connection["scopes"][1]["scope"], "read:servicedesk-request");
    assert_eq!(connection["scopes"][1]["granted"], true);
    assert_eq!(connection["scopes"].as_array().unwrap().len(), 2);
    assert_eq!(connection["latestRun"]["outcome"], "passed");
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(connection["latestRun"]["assessment"]["sampledTickets"], 1);
    assert_eq!(connection["latestRun"]["assessment"]["approved"], 1);
    assert_eq!(
        connection["latestRun"]["assessment"]["tickets"][0]["standing"],
        "approved"
    );
    assert_eq!(
        connection["latestRun"]["assessment"]["tickets"][0]["linkedPullRequests"][0]["url"],
        "https://github.com/northwind/infra/pull/412"
    );
    let check_id = connection["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");
    // A check recorded while the rule still asked for `read:jira-user` verifies as before.
    let bundle: portable::Bundle = serde_json::from_slice(&bytes).unwrap();
    let earlier = bundle.recorded_with_permissions(&[
        "read:jira-work",
        "read:servicedesk-request",
        "read:jira-user",
    ]);
    assert!(
        earlier
            .replay_judged(replayable_rules(), &replay_judges())
            .is_ok()
    );

    let stored_receipt: Value = sqlx::query_scalar(
        "SELECT receipt FROM jira_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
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

    let basic_encoded = STANDARD.encode(format!("{ACCOUNT_EMAIL}:{API_TOKEN}").as_bytes());
    assert_no_secrets_leaked(
        &[
            connection.to_string(),
            stored_receipt.to_string(),
            stored_record.to_string(),
            String::from_utf8_lossy(&bytes).into_owned(),
        ],
        &[API_TOKEN, &basic_encoded, "Authorization"],
    );

    let covered = jira_coverage_test(&deployment, &operator).await;
    assert_eq!(covered["covers"], true, "{covered}");

    // 2. Self-approved fixture -> Fail + offline replay.
    fake.serve_self_approved(Utc::now());
    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 2).await;

    let (status, conn_self) = get(&deployment, "/api/connectors/jira", &operator).await;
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
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 3).await;

    let (status, conn_unapproved) = get(&deployment, "/api/connectors/jira", &operator).await;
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
        "/api/connectors/jira/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 4).await;

    let (status, conn_unreadable) = get(&deployment, "/api/connectors/jira", &operator).await;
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

    let fake = FakeJira::start().await;
    let (_dir, token_path) = token_file();
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        CLOUD_ID,
        token_path,
        None,
        None,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let unconfigured = app(&pool, None);

    let reviewer = sign_in(&pool, &deployment, &workspace, "auditor", Role::Reviewer).await;
    let other_operator = sign_in(&pool, &deployment, &other_workspace, "sam", Role::Operator).await;

    // Reviewer refused with 403 role_not_allowed on every Jira route.
    let (status, body) = get(&deployment, "/api/connectors/jira", &reviewer).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    let (status, body) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &reviewer,
        json!({ "workspaceId": workspace, "memberId": "auditor" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    let (status, body) = post(
        &deployment,
        "/api/connectors/jira/schedule",
        &reviewer,
        json!({ "workspaceId": workspace, "memberId": "auditor", "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "role_not_allowed");

    // Cross-workspace isolation: other workspace reads configured=false and gets byte-identical
    // 404 on runs and schedule as an unconfigured deployment.
    let (status, other_read) = get(&deployment, "/api/connectors/jira", &other_operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other_read["configured"], false);
    assert_eq!(other_read["cloudId"], Value::Null);

    let run_payload = json!({ "workspaceId": other_workspace, "memberId": "sam" });
    let (status_a, bytes_a) = post_raw(
        &deployment,
        "/api/connectors/jira/runs",
        &other_operator,
        run_payload.clone(),
    )
    .await;
    let (status_b, bytes_b) = post_raw(
        &unconfigured,
        "/api/connectors/jira/runs",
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
        "/api/connectors/jira/schedule",
        &other_operator,
        sched_payload.clone(),
    )
    .await;
    let (status_b, bytes_b) = post_raw(
        &unconfigured,
        "/api/connectors/jira/schedule",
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
async fn restored_installation_pause_blocks_manual_and_scheduled_jira_runs() {
    let base_url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&base_url, &open_compliance_migrations::MIGRATOR),
        "oc_jira_pause",
        |pool| async move {
            let workspace = access::random_token().unwrap();
            let fake = FakeJira::start().await;
            fake.serve_approved(Utc::now());
            let (_dir, token_path) = token_file();
            let config = Config::fixture(
                &workspace,
                fake.origin.clone(),
                CLOUD_ID,
                token_path,
                None,
                None,
            );
            let deployment = app(&pool, None).layer(Extension(config));
            let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

            sqlx::query(
                "INSERT INTO jira_check_schedules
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
                "/api/connectors/jira/runs",
                &operator,
                json!({ "workspaceId": workspace, "memberId": "priya" }),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{paused}");
            assert_eq!(paused["error"], "collection_paused");
            assert_eq!(fake.search_queries().len(), 0);
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_jira_access_request_check_isolated_from_change_check_and_mappings() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let now = Utc::now();
    let created = now - ChronoDuration::hours(6);
    let approved_at = now - ChronoDuration::hours(4);
    let done_at = now - ChronoDuration::hours(2);

    let fake = FakeJira::start().await;
    fake.expect_basic_auth(ACCOUNT_EMAIL, API_TOKEN);
    fake.set_search(
        "",
        vec![Page::ok(search_page(
            vec![
                issue_json(
                    "40001",
                    "CHG-101",
                    "CHG",
                    "Change",
                    "Deploy gateway config",
                    "Implemented",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    created,
                    done_at,
                ),
                issue_json(
                    "40002",
                    "IT-201",
                    "IT",
                    "Access Request",
                    "Grant prod analytics role",
                    "Access Granted",
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    Some(user_json(REQUESTER_ID, "Alice Chen")),
                    created,
                    done_at,
                ),
            ],
            Some(true),
            None,
        ))],
    );
    fake.set_changelog(
        "CHG-101",
        0,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(
                done_at,
                "Approved",
                "Implemented",
                Some(user_json(REQUESTER_ID, "Alice Chen")),
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "CHG-101",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-chg-401",
                "CAB",
                "approved",
                Some(created),
                Some(approved_at),
                vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_remote_links(
        "CHG-101",
        vec![Page::ok(json!([remotelink_entry(
            "https://github.com/northwind/infra/pull/901",
            "PR #901"
        )]))],
    );
    fake.set_changelog(
        "IT-201",
        0,
        vec![Page::ok(changelog_page(
            vec![status_change_entry(
                done_at,
                "Approved",
                "Access Granted",
                Some(user_json(REQUESTER_ID, "Alice Chen")),
            )],
            0,
            1,
            Some(true),
        ))],
    );
    fake.set_approvals(
        "IT-201",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-it-402",
                "Access Manager",
                "approved",
                Some(created),
                Some(approved_at),
                vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );

    let (_dir, token_path) = token_file();
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        CLOUD_ID,
        token_path,
        Some(ACCOUNT_EMAIL),
        Some(SITE_URL),
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    for (framework, edition, req_id) in [
        ("aicpa-soc2-security", "2017", "act-soc2-jira-access"),
        ("iso-iec-27001", "2022", "act-iso-jira-access"),
        ("eu-nis2", "2022-2555-2024-2690", "act-nis2-jira-access"),
        ("eu-dora", "2022-2554-l2-2024-2025", "act-dora-jira-access"),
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

    // Verify catalog detail for jira.access-request-approvals links ONLY access-requests and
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

    // 1. Configure ONLY change settings -> running covers ONLY change check, NOT access check!
    configure_jira_settings(&deployment, &operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 1).await;

    assert_eq!(
        jira_coverage_for_rule(&deployment, &operator, RULE.id).await["covers"],
        true
    );
    let access_unset_cov = jira_coverage_for_rule(&deployment, &operator, ACCESS_RULE.id).await;
    assert_eq!(access_unset_cov["covers"], false, "{access_unset_cov}");
    assert_eq!(
        access_unset_cov["partialReasons"],
        json!(["setting_not_set"])
    );

    // 2. Configure jira.access-request-approvals -> both checks pass & replay independently!
    for (key, value) in [
        (
            ACCESS_PROJECT_KEYS.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["IT"] } }),
        ),
        (
            ACCESS_ISSUE_TYPES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Access Request"] } }),
        ),
        (
            GRANTED_STATUSES.key,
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
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 2).await;

    let (status, conn) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "verified");
    assert_eq!(
        conn["accessRequestParameters"]["projectKeys"],
        json!(["it"])
    );
    assert_eq!(
        conn["accessRequestParameters"]["grantedStatuses"],
        json!(["access granted"])
    );
    assert_eq!(conn["latestRun"]["outcome"], "passed");
    assert_eq!(conn["latestRun"]["accessRequests"]["outcome"], "passed");
    assert_eq!(
        conn["latestRun"]["accessRequests"]["assessment"]["sampledTickets"],
        1
    );
    assert_eq!(
        conn["latestRun"]["accessRequests"]["assessment"]["tickets"][0]["key"],
        "IT-201"
    );
    assert_eq!(fake.hits("remotelink:IT-201"), 0);

    let access_check_id = conn["latestRun"]["accessRequests"]["checkId"]
        .as_str()
        .expect("access check id present")
        .to_owned();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &access_check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    assert_eq!(
        jira_coverage_for_rule(&deployment, &operator, RULE.id).await["covers"],
        true
    );
    assert_eq!(
        jira_coverage_for_rule(&deployment, &operator, ACCESS_RULE.id).await["covers"],
        true
    );

    // 3. Access ticket approved AFTER grant fails access check while change check stays Passed.
    fake.set_approvals(
        "IT-201",
        0,
        vec![Page::ok(approval_page(
            vec![approval_entry(
                "apr-it-late",
                "Access Manager",
                "approved",
                Some(done_at),
                Some(done_at + ChronoDuration::hours(1)),
                vec![approver_entry(APPROVER_ID, "Priya Shah", "approved")],
            )],
            0,
            1,
            Some(true),
        ))],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 3).await;

    let (status, conn_fail) = get(&deployment, "/api/connectors/jira", &operator).await;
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

    // 4. Overlapping approved_statuses / granted_statuses on access check surfaces
    //    `overlapping_settings` ONLY on access check while change check stays covered.
    let (status, saved_overlap) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            ACCESS_RULE.id, ACCESS_APPROVED_STATUSES.key
        ),
        &operator,
        json!({ "state": "operator", "value": { "kind": "names", "names": ["Approved", "Access Granted"] } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_overlap}");
    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 4).await;

    assert_eq!(
        jira_coverage_for_rule(&deployment, &operator, RULE.id).await["covers"],
        true
    );
    let access_overlap_cov = jira_coverage_for_rule(&deployment, &operator, ACCESS_RULE.id).await;
    assert_eq!(access_overlap_cov["covers"], false, "{access_overlap_cov}");
    assert_eq!(
        access_overlap_cov["partialReasons"],
        json!(["overlapping_settings"])
    );
    assert_eq!(
        access_overlap_cov["unreadScopes"][0]["overlappingSettings"],
        json!(["Approved statuses", "Access granted statuses"])
    );
}
