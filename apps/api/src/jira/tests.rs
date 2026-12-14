//! Jira Cloud + Jira Service Management router and database integration tests against a
//! disposable PostgreSQL database and synthetic local Jira server. No test calls a live
//! Atlassian API.

use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{Duration as ChronoDuration, Utc};
use open_compliance_connectors::test_settings::{Settings, Value as SettingValue};
use open_compliance_core::scratch_database::ScratchDatabase;
use open_compliance_google_workspace::portable::digest as portable_digest;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, claim_due, rule_scope_decided,
    rules::{
        ACCESS_APPROVED_STATUSES, ACCESS_ISSUE_TYPES, ACCESS_LOOKBACK_DAYS, ACCESS_PROJECT_KEYS,
        ACCESS_RULE, APPROVED_STATUSES, COLLECTOR_VERSION, EMERGENCY_LABEL, GRANTED_STATUSES,
        IMPLEMENTED_STATUSES, ISSUE_TYPES, LOOKBACK_DAYS, Outcome, PARAMETERS_V1, PROJECT_KEYS,
        RETROSPECTIVE_APPROVAL_DAYS, RULE, RULE_V1, RULE_VERSION_V1, Receipt, SOURCE,
    },
    test_support::{
        ACCOUNT_EMAIL, API_TOKEN, APPROVER_ID, CLOUD_ID, FakeJira, Page, REQUESTER_ID, SITE_URL,
        approval_entry, approval_page, approver_entry, changelog_page, issue_json,
        remotelink_entry, search_page, status_change_entry, token_file, user_json,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome as ContractOutcome,
        Target, portable,
    },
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

#[test]
fn setup_doc_documents_jira_scopes_permissions_plan_and_settings() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&path).expect("docs/connector-setup.md readable");
    let start = doc
        .find("## Jira Cloud setup")
        .expect("Jira Cloud setup section missing");
    let section = doc[start..]
        .split("## Linear setup")
        .next()
        .unwrap_or(&doc[start..]);

    for expected in [
        "read:jira-work",
        "read:servicedesk-request",
        "read:jira-user",
        "Browse projects",
        "Issue security level",
        "OPEN_COMPLIANCE_JIRA_WORKSPACE",
        "OPEN_COMPLIANCE_JIRA_CLOUD_ID",
        "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
        "OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL",
        "OPEN_COMPLIANCE_JIRA_SITE_URL",
        "jira.change-and-access-approvals@2",
        "jira.access-request-approvals@1",
        "project_keys",
        "issue_types",
        "approved_statuses",
        "implemented_statuses",
        "lookback_days",
        "emergency_label",
        "retrospective_approval_days",
        "granted_statuses",
        "overlapping_settings",
        "Approved access requests",
        "projectTypeKey",
        "service_desk",
        "Issue Linking",
        "change-approval",
        "separation-of-duties",
        "non-code-change-management",
        "GET /rest/api/3/search/jql",
        "GET /rest/servicedeskapi/request/{key}/approval",
    ] {
        assert!(
            section.contains(expected),
            "docs/connector-setup.md Jira Cloud section missing {expected:?}"
        );
    }

    let direct = crate::test_catalog::direct::shipped().expect("shipped direct mappings");
    let codes: Vec<&str> = direct
        .of(RULE.id)
        .iter()
        .map(|supported| supported.identifier)
        .collect();
    for kept in [
        "CC8.1",
        "A.5.3",
        "A.8.32",
        "CIR-1.2.5",
        "CIR-6.4.1",
        "RTS-1774-ART-17",
        "RTS-1774-ART-38",
    ] {
        assert!(codes.contains(&kept), "Jira missing {kept}: {codes:?}");
    }
    for removed in [
        "CC6.2",
        "A.5.18",
        "CIR-11.2.2",
        "RTS-1774-ART-21",
        "RTS-1774-ART-33",
    ] {
        assert!(
            !codes.contains(&removed),
            "Jira must exclude {removed}: {codes:?}"
        );
    }

    let shipped = library::shipped().expect("shipped starter library");
    let access_controls: Vec<&str> = shipped
        .entries
        .iter()
        .filter(|control| {
            control
                .connector_tests
                .iter()
                .any(|version| version == ACCESS_RULE.version)
        })
        .map(|control| control.id.as_str())
        .collect();
    assert_eq!(access_controls, vec!["access-requests"]);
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
    assert_eq!(connection["scopes"][2]["scope"], "read:jira-user");
    assert_eq!(connection["scopes"][2]["granted"], true);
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
async fn conflict_409_schedule_disconnect_and_reconnect_preserve_history() {
    let pool = pool().await;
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
        Some(SITE_URL),
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Schedule validation & save.
    let (status, bad) = post(
        &deployment,
        "/api/connectors/jira/schedule",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya", "intervalHours": 0, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(bad["error"], "invalid_schedule_interval");

    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/jira/schedule",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya", "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scheduled}");
    assert_eq!(scheduled["schedule"]["enabled"], true);
    assert_eq!(scheduled["schedule"]["intervalHours"], 24);
    assert!(scheduled["nextRunAt"].is_string());

    // Active lease causes 409 jira_run_in_progress.
    sqlx::query(
        "UPDATE jira_check_schedules
         SET lease_until = statement_timestamp() + interval '5 minutes'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, conflict) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "jira_run_in_progress");

    // Release lease, disconnect in inventory -> blocks Run now with 409 connector_disconnected.
    sqlx::query("UPDATE jira_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/jira/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, disconnected) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(disconnected["disconnected"], true);
    assert_eq!(disconnected["nextRunAt"], Value::Null);

    let (status, blocked) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(blocked["error"], "connector_disconnected");

    // Reconnect restores collection.
    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/jira/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, reconnected) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reconnected["disconnected"], false);
    assert!(reconnected["nextRunAt"].is_string());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn restored_installation_pause_blocks_manual_and_scheduled_jira_runs() {
    let base_url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(&base_url, "oc_jira_pause", |pool| async move {
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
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
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn software_project_workflow_and_remotelink_modes_work_end_to_end() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeJira::start().await;
    fake.serve_software_approved(Utc::now());

    let (_dir, token_path) = token_file();
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        CLOUD_ID,
        token_path,
        None,
        Some(SITE_URL),
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    for (key, value) in [
        (
            PROJECT_KEYS.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["ENG"] } }),
        ),
        (
            ISSUE_TYPES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Change"] } }),
        ),
        (
            APPROVED_STATUSES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Approved"] } }),
        ),
        (
            IMPLEMENTED_STATUSES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["Done"] } }),
        ),
        (
            LOOKBACK_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 30 } }),
        ),
    ] {
        let (status, saved) = put(
            &deployment,
            &format!("/api/test-catalog/{}/settings/{key}", RULE.id),
            &operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{key}: {saved}");
    }

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Pure Jira Software passes without calling /approval, with read:servicedesk-request null.
    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 1).await;
    assert_eq!(fake.hits("approval:ENG-101:0"), 0);

    let (status, conn) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "verified");
    assert_eq!(conn["scopes"][0]["granted"], true);
    assert_eq!(conn["scopes"][1]["granted"], Value::Null);
    assert_eq!(conn["scopes"][2]["granted"], true);
    assert_eq!(conn["latestRun"]["outcome"], "passed");
    assert_eq!(
        conn["latestRun"]["assessment"]["issueLinkingDisabled"],
        false
    );
    assert_eq!(
        conn["latestRun"]["assessment"]["tickets"][0]["approvalRule"],
        "workflow_status_transition"
    );
    let check_id = conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    // 2. Disabled Issue Linking 403 on /remotelink -> Passed, Verified, issueLinkingDisabled=true.
    fake.set_remote_links(
        "ENG-101",
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({
                "errorMessages": ["Issue linking is currently disabled."],
                "errors": {}
            }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 2).await;

    let (status, conn_dis) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conn_dis["health"], "verified");
    assert_eq!(conn_dis["scopes"][0]["granted"], true);
    assert_eq!(conn_dis["latestRun"]["outcome"], "passed");
    assert_eq!(
        conn_dis["latestRun"]["assessment"]["issueLinkingDisabled"],
        true
    );

    // 3. Generic 403 on /remotelink after proven read:jira-work -> InsufficientEvidence, scope true.
    fake.set_remote_links("ENG-101", vec![Page::status(StatusCode::FORBIDDEN)]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 3).await;

    let (status, conn_403) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conn_403["scopes"][0]["granted"], true);
    assert_eq!(conn_403["latestRun"]["outcome"], "insufficient_evidence");

    // 4. HTTP 404 on /remotelink -> InsufficientEvidence, Degraded.
    fake.set_remote_links("ENG-101", vec![Page::status(StatusCode::NOT_FOUND)]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 4).await;

    let (status, conn_404) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conn_404["health"], "degraded");
    assert_eq!(conn_404["latestRun"]["outcome"], "insufficient_evidence");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn overlapping_statuses_surface_across_connection_catalog_coverage_and_check() {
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
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Truly unset settings still record `setting_not_set` + `unsetSettings` (and no overlap).
    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 1).await;

    let (status, unset_conn) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{unset_conn}");
    assert_eq!(
        unset_conn["latestRun"]["assessment"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    let unset_check_id = unset_conn["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, unset_detail) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unset_detail}");
    assert_eq!(
        unset_detail["entry"]["scopes"][0]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert!(
        unset_detail["entry"]["scopes"][0]["unsetSettings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|label| label == "Jira project keys")
    );
    assert!(
        unset_detail["entry"]["scopes"][0]
            .get("overlappingSettings")
            .is_none()
    );
    let unset_cov = jira_coverage_test(&deployment, &operator).await;
    assert_eq!(unset_cov["covers"], false);
    assert_eq!(unset_cov["partialReasons"], json!(["setting_not_set"]));
    assert_eq!(
        unset_cov["unreadScopes"][0]["reasons"],
        json!(["setting_not_set"])
    );
    assert!(
        unset_cov["unreadScopes"][0]["unsetSettings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|label| label == "Jira project keys")
    );
    assert!(
        unset_cov["unreadScopes"][0]
            .get("overlappingSettings")
            .is_none()
    );
    let (status, unset_check) = get(
        &deployment,
        &format!("/api/checks/{unset_check_id}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unset_check}");
    assert_eq!(
        unset_check["check"]["source"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert!(
        unset_check["check"]["source"]
            .get("overlappingSettings")
            .is_none()
    );

    // 2. Overlapping approved and implemented statuses record `overlapping_settings` +
    //    `overlappingSettings` (never `setting_not_set` / `unsetSettings`) across every view.
    configure_jira_settings(&deployment, &operator).await;
    for (key, names) in [
        (APPROVED_STATUSES.key, vec!["Approved", "Done"]),
        (IMPLEMENTED_STATUSES.key, vec!["Done"]),
    ] {
        let (status, saved) = put(
            &deployment,
            &format!("/api/test-catalog/{}/settings/{key}", RULE.id),
            &operator,
            json!({ "state": "operator", "value": { "kind": "names", "names": names } }),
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
    assert!(fake.search_queries().is_empty());

    let (status, overlap_conn) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{overlap_conn}");
    assert_eq!(overlap_conn["health"], "configured");
    assert_eq!(
        overlap_conn["latestRun"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        overlap_conn["latestRun"]["assessment"]["coverageReasons"],
        json!(["overlapping_settings"])
    );
    assert_eq!(
        overlap_conn["latestRun"]["assessment"]["missingParameters"],
        json!([])
    );
    let overlap_check_id = overlap_conn["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    let expected_overlap_labels = json!(["Approved statuses", "Implemented statuses"]);

    let (status, catalog) = get(&deployment, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let jira_entry = catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == RULE.id)
        .expect("jira entry in test catalog");
    assert_eq!(
        jira_entry["scopes"][0]["coverageReasons"],
        json!(["overlapping_settings"])
    );
    assert!(jira_entry["scopes"][0].get("unsetSettings").is_none());
    assert_eq!(
        jira_entry["scopes"][0]["overlappingSettings"],
        expected_overlap_labels
    );

    let (status, detail) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["entry"]["scopes"][0]["coverageReasons"],
        json!(["overlapping_settings"])
    );
    assert!(detail["entry"]["scopes"][0].get("unsetSettings").is_none());
    assert_eq!(
        detail["entry"]["scopes"][0]["overlappingSettings"],
        expected_overlap_labels
    );
    assert_eq!(detail["runs"][0]["checkId"], overlap_check_id);
    assert_eq!(
        detail["runs"][0]["coverageReasons"],
        json!(["overlapping_settings"])
    );
    assert!(detail["runs"][0].get("unsetSettings").is_none());
    assert_eq!(
        detail["runs"][0]["overlappingSettings"],
        expected_overlap_labels
    );

    let overlap_cov = jira_coverage_test(&deployment, &operator).await;
    assert_eq!(overlap_cov["covers"], false);
    assert_eq!(
        overlap_cov["partialReasons"],
        json!(["overlapping_settings"])
    );
    assert_eq!(
        overlap_cov["unreadScopes"][0]["reasons"],
        json!(["overlapping_settings"])
    );
    assert!(
        overlap_cov["unreadScopes"][0]
            .get("unsetSettings")
            .is_none()
    );
    assert_eq!(
        overlap_cov["unreadScopes"][0]["overlappingSettings"],
        expected_overlap_labels
    );

    let (status, overlap_check) = get(
        &deployment,
        &format!("/api/checks/{overlap_check_id}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overlap_check}");
    assert_eq!(overlap_check["check"]["source"]["ruleId"], RULE.id);
    assert_eq!(
        overlap_check["check"]["source"]["coverageReasons"],
        json!(["overlapping_settings"])
    );
    assert!(
        overlap_check["check"]["source"]
            .get("unsetSettings")
            .is_none()
    );
    assert_eq!(
        overlap_check["check"]["source"]["overlappingSettings"],
        expected_overlap_labels
    );

    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &overlap_check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
    let stored_receipt: Value = sqlx::query_scalar(
        "SELECT receipt FROM jira_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt).unwrap();
    assert_eq!(
        receipt.replay().unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 3. Simultaneous unset `project_keys` + overlapping statuses keeps `unsetSettings` and
    //    `overlappingSettings` strictly separated across catalog, coverage, and check endpoints.
    let (status, cleared) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, PROJECT_KEYS.key
        ),
        &operator,
        json!({ "state": "cleared" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");

    let (status, _) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_jira_runs(&pool, &workspace, 3).await;

    let (status, both_conn) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{both_conn}");
    let both_check_id = both_conn["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let expected_both_reasons = json!(["setting_not_set", "overlapping_settings"]);

    let (status, both_detail) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{both_detail}");
    assert_eq!(
        both_detail["entry"]["scopes"][0]["coverageReasons"],
        expected_both_reasons
    );
    assert_eq!(
        both_detail["entry"]["scopes"][0]["unsetSettings"],
        json!(["Jira project keys"])
    );
    assert_eq!(
        both_detail["entry"]["scopes"][0]["overlappingSettings"],
        expected_overlap_labels
    );

    let both_cov = jira_coverage_test(&deployment, &operator).await;
    assert_eq!(both_cov["partialReasons"], expected_both_reasons);
    assert_eq!(
        both_cov["unreadScopes"][0]["reasons"],
        expected_both_reasons
    );
    assert_eq!(
        both_cov["unreadScopes"][0]["unsetSettings"],
        json!(["Jira project keys"])
    );
    assert_eq!(
        both_cov["unreadScopes"][0]["overlappingSettings"],
        expected_overlap_labels
    );

    let (status, both_check) = get(
        &deployment,
        &format!("/api/checks/{both_check_id}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{both_check}");
    assert_eq!(
        both_check["check"]["source"]["coverageReasons"],
        expected_both_reasons
    );
    assert_eq!(
        both_check["check"]["source"]["unsetSettings"],
        json!(["Jira project keys"])
    );
    assert_eq!(
        both_check["check"]["source"]["overlappingSettings"],
        expected_overlap_labels
    );
    let (both_bytes, both_digest) =
        export_check(&deployment, &operator, &workspace, &both_check_id).await;
    let both_verified = portable::verify_judged(
        &both_bytes[..],
        &both_digest,
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(both_verified.outcome.as_str(), "insufficient_evidence");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_jira_emergency_retrospective_approvals_pending_and_half_settings() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeJira::start().await;
    fake.expect_basic_auth(ACCOUNT_EMAIL, API_TOKEN);
    fake.serve_emergency_retrospective_approved(Utc::now());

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

    configure_jira_settings(&deployment, &operator).await;

    // Verify catalog exposes @2 first, @1 second, and both emergency parameters.
    let (status, catalog_detail) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog_detail}");
    let versions: Vec<&str> = catalog_detail["entry"]["versions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["version"].as_str())
        .collect();
    assert_eq!(versions, vec![RULE.version, RULE_VERSION_V1]);

    // Configure emergency_label + retrospective_approval_days via test settings API.
    let (status, saved_label) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, EMERGENCY_LABEL.key
        ),
        &operator,
        json!({ "state": "operator", "value": { "kind": "label", "label": "Emergency" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_label}");
    let (status, saved_days) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, RETROSPECTIVE_APPROVAL_DAYS.key
        ),
        &operator,
        json!({ "state": "operator", "value": { "kind": "days", "days": 3 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_days}");

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Run with pre-impl approved CHG-101 + retrospective emergency CHG-104 -> Passed.
    let (status, accepted) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    recorded_jira_runs(&pool, &workspace, 1).await;

    let (status, conn) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["parameters"]["emergencyLabel"], "emergency");
    assert_eq!(conn["parameters"]["retrospectiveApprovalDays"], 3);
    assert_eq!(conn["latestRun"]["outcome"], "passed");
    assert_eq!(conn["latestRun"]["assessment"]["sampledTickets"], 2);
    assert_eq!(conn["latestRun"]["assessment"]["approved"], 1);
    assert_eq!(
        conn["latestRun"]["assessment"]["retrospectivelyApproved"],
        1
    );
    assert_eq!(conn["latestRun"]["assessment"]["emergencyPending"], 0);
    assert_eq!(
        conn["latestRun"]["assessment"]["ticketsRetrospectivelyApproved"],
        json!(["CHG-104"])
    );
    let emg_ticket = conn["latestRun"]["assessment"]["tickets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["key"] == "CHG-104")
        .expect("CHG-104 ticket present");
    assert_eq!(emg_ticket["standing"], "retrospectively_approved");
    assert_eq!(emg_ticket["emergencyLabelMatched"], "emergency");
    assert!(emg_ticket["retrospectiveDeadline"].is_string());

    let check_id = conn["latestRun"]["checkId"].as_str().unwrap().to_owned();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    let stored_receipt: Value = sqlx::query_scalar(
        "SELECT receipt FROM jira_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt).unwrap();
    assert_eq!(receipt.replay().unwrap().outcome, Outcome::Passed);
    assert_eq!(
        jira_coverage_test(&deployment, &operator).await["covers"],
        true
    );

    // 2. Run with pending emergency ticket inside window -> InsufficientEvidence + uncovered.
    fake.serve_emergency_pending(Utc::now());
    let (status, accepted) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    recorded_jira_runs(&pool, &workspace, 2).await;

    let (status, pending_conn) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{pending_conn}");
    assert_eq!(
        pending_conn["latestRun"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        pending_conn["latestRun"]["assessment"]["emergencyPending"],
        1
    );
    assert_eq!(
        pending_conn["latestRun"]["assessment"]["tickets"][0]["standing"],
        "emergency_approval_pending"
    );
    let pending_check_id = pending_conn["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (p_bytes, p_digest) =
        export_check(&deployment, &operator, &workspace, &pending_check_id).await;
    let p_verified = portable::verify_judged(
        &p_bytes[..],
        &p_digest,
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(p_verified.outcome.as_str(), "insufficient_evidence");
    assert_eq!(
        jira_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // 3. Unset retrospective_approval_days while keeping emergency_label -> SettingNotSet only.
    let (status, cleared) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, RETROSPECTIVE_APPROVAL_DAYS.key
        ),
        &operator,
        json!({ "state": "cleared" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");

    fake.serve_emergency_retrospective_approved(Utc::now());
    let (status, accepted) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    recorded_jira_runs(&pool, &workspace, 3).await;

    let (status, half_conn) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{half_conn}");
    assert_eq!(half_conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        half_conn["latestRun"]["assessment"]["missingParameters"],
        json!([RETROSPECTIVE_APPROVAL_DAYS.key])
    );
    assert_eq!(
        half_conn["latestRun"]["assessment"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    let half_check_id = half_conn["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, half_check) = get(
        &deployment,
        &format!("/api/checks/{half_check_id}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{half_check}");
    assert_eq!(
        half_check["check"]["source"]["unsetSettings"],
        json!(["Retrospective approval window"])
    );
    assert!(
        half_check["check"]["source"]
            .get("overlappingSettings")
            .is_none(),
        "{half_check}"
    );
}

#[test]
fn v1_portable_verify_judged_jira() {
    let now = Utc::now();
    let v1_settings = Settings::defaults(PARAMETERS_V1.parameters)
        .with_for(
            PARAMETERS_V1.parameters,
            PROJECT_KEYS.key,
            SettingValue::Names {
                names: vec!["CHG".to_owned()],
            },
        )
        .with_for(
            PARAMETERS_V1.parameters,
            ISSUE_TYPES.key,
            SettingValue::Names {
                names: vec!["Change".to_owned()],
            },
        )
        .with_for(
            PARAMETERS_V1.parameters,
            APPROVED_STATUSES.key,
            SettingValue::Names {
                names: vec!["Approved".to_owned()],
            },
        )
        .with_for(
            PARAMETERS_V1.parameters,
            IMPLEMENTED_STATUSES.key,
            SettingValue::Names {
                names: vec!["Done".to_owned()],
            },
        )
        .with_for(
            PARAMETERS_V1.parameters,
            LOOKBACK_DAYS.key,
            SettingValue::Days { days: 30 },
        );

    let export_v1 = |outcome: ContractOutcome, judged: Value| -> (Vec<u8>, String) {
        let result = CheckResult::new(
            Collection {
                rule: RULE_V1,
                target: Target {
                    id: CLOUD_ID.to_owned(),
                    name: format!("Jira Cloud ({SITE_URL})"),
                },
                run: CollectionRun {
                    requested_scope: vec![
                        "issues".to_owned(),
                        "changelog".to_owned(),
                        "jsm_approvals".to_owned(),
                        "remotelink".to_owned(),
                    ],
                    window_from: Some(now - ChronoDuration::days(30)),
                    as_of: now,
                    collector_version: COLLECTOR_VERSION,
                    started_at: now - ChronoDuration::seconds(5),
                    finished_at: now,
                },
                coverage: Coverage::complete(),
            },
            outcome,
            vec![Observation {
                key: "tickets".to_owned(),
                label: "Sampled tickets".to_owned(),
                detail: "1 sampled Jira ticket evaluated under @1.".to_owned(),
                source: SOURCE.to_owned(),
                observed_at: now,
            }],
            "Historical @1 Jira Cloud check.".to_owned(),
        )
        .with_settings(v1_settings.clone())
        .with_judged(judged);
        let bundle = portable::export("northwind", &result).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let digest = portable_digest(&bytes);
        (bytes, digest)
    };

    // Valid @1 Passed bundle (omitting @2 emergency fields) replays end-to-end.
    let (passed_bytes, passed_digest) = export_v1(
        ContractOutcome::Passed,
        json!({
            "judged": true,
            "sampledTickets": 1,
            "approved": 1,
            "selfApproved": 0,
            "unapproved": 0,
            "approvedAfterImplementation": 0,
            "undecided": 0,
            "jsmApprovalTickets": 1,
            "workflowTransitionTickets": 0,
        }),
    );
    let verified_pass = portable::verify_judged(
        &passed_bytes[..],
        &passed_digest,
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(verified_pass.outcome, ContractOutcome::Passed);
    assert_eq!(verified_pass.settings.len(), 5);

    // Valid @1 Failed bundle replays end-to-end.
    let (failed_bytes, failed_digest) = export_v1(
        ContractOutcome::Failed,
        json!({
            "judged": true,
            "sampledTickets": 1,
            "approved": 0,
            "selfApproved": 1,
            "unapproved": 0,
            "approvedAfterImplementation": 0,
            "undecided": 0,
            "jsmApprovalTickets": 1,
            "workflowTransitionTickets": 0,
        }),
    );
    let verified_fail = portable::verify_judged(
        &failed_bytes[..],
        &failed_digest,
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(verified_fail.outcome, ContractOutcome::Failed);

    // Forged @1 bundle carrying @2 retrospective/pending counts or mismatched outcome is rejected.
    for (outcome, forged) in [
        (
            ContractOutcome::Passed,
            json!({
                "judged": true,
                "sampledTickets": 1,
                "approved": 0,
                "retrospectivelyApproved": 1,
                "selfApproved": 0,
                "unapproved": 0,
                "approvedAfterImplementation": 0,
                "undecided": 0,
                "jsmApprovalTickets": 1,
                "workflowTransitionTickets": 0,
            }),
        ),
        (
            ContractOutcome::InsufficientEvidence,
            json!({
                "judged": true,
                "sampledTickets": 1,
                "approved": 0,
                "selfApproved": 0,
                "unapproved": 0,
                "approvedAfterImplementation": 0,
                "emergencyPending": 1,
                "undecided": 0,
                "jsmApprovalTickets": 1,
                "workflowTransitionTickets": 0,
            }),
        ),
        (
            ContractOutcome::Passed,
            json!({
                "judged": true,
                "sampledTickets": 1,
                "approved": 0,
                "selfApproved": 0,
                "unapproved": 1,
                "approvedAfterImplementation": 0,
                "undecided": 0,
                "jsmApprovalTickets": 1,
                "workflowTransitionTickets": 0,
            }),
        ),
    ] {
        let (bytes, digest) = export_v1(outcome, forged);
        assert!(
            portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
                .is_err()
        );
    }

    // Removing @1 rule or @1 judge from the catalog registries rejects the valid @1 bundle.
    let rules_without_v1: Vec<_> = replayable_rules()
        .filter(|rule| rule.version != RULE_V1.version)
        .collect();
    assert!(
        portable::verify_judged(
            &passed_bytes[..],
            &passed_digest,
            rules_without_v1,
            &replay_judges(),
        )
        .is_err()
    );
    let judges_without_v1: Vec<_> = replay_judges()
        .into_iter()
        .filter(|judge| judge.rule_version != RULE_V1.version)
        .collect();
    assert!(
        portable::verify_judged(
            &passed_bytes[..],
            &passed_digest,
            replayable_rules(),
            &judges_without_v1,
        )
        .is_err()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn legacy_null_access_request_check_id_jira_run_reads_cleanly() {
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

    configure_jira_settings(&deployment, &operator).await;

    let (status, accepted) = post(
        &deployment,
        "/api/connectors/jira/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    recorded_jira_runs(&pool, &workspace, 1).await;

    // Simulate a pre-0186 historical @1 row: NULL access_request_check_id and receipt without
    // `accessRequests`.
    sqlx::query(
        "UPDATE jira_runs
         SET access_request_check_id = NULL,
             receipt = jsonb_set(
                 receipt - 'accessRequests',
                 '{ruleVersion}',
                 to_jsonb($2::text)
             )
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .bind(RULE_VERSION_V1)
    .execute(&pool)
    .await
    .unwrap();

    let (status, conn) = get(&deployment, "/api/connectors/jira", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["latestRun"]["outcome"], "passed");
    assert!(
        conn["latestRun"]["checkId"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "{conn}"
    );
    assert_eq!(conn["latestRun"]["accessRequests"], Value::Null);

    let mut db_conn = pool.acquire().await.unwrap();
    assert!(
        rule_scope_decided(&mut db_conn, &workspace, CLOUD_ID, RULE.id)
            .await
            .unwrap()
    );
    assert!(
        !rule_scope_decided(&mut db_conn, &workspace, CLOUD_ID, ACCESS_RULE.id)
            .await
            .unwrap()
    );
    drop(db_conn);

    assert_eq!(
        jira_coverage_for_rule(&deployment, &operator, RULE.id).await["covers"],
        true
    );
    assert_eq!(
        jira_coverage_for_rule(&deployment, &operator, ACCESS_RULE.id).await["covers"],
        false
    );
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
