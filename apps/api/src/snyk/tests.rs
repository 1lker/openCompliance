//! Snyk router and database integration tests against a disposable PostgreSQL database and
//! synthetic local Snyk REST API (`2024-10-15`) server. No test calls a live Snyk API.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, Region, RunError, Trigger, claim_due, claim_now, deadline,
    rules::{
        CRITICAL_DAYS, HIGH_DAYS, IN_SCOPE_REPOSITORIES, MONITORED_RULE, Outcome, Receipt,
        SCAN_WINDOW_DAYS, SLA_RULE,
    },
    run,
    test_support::{
        API_TOKEN, FakeSnyk, IGNORE_TRAIL_ID, ISSUE_CRIT_IGNORED_ID, ISSUE_CRIT_OVERDUE_ID,
        ISSUE_CRIT_RECENT_ID, ISSUE_HIGH_OVERDUE_ID, ISSUE_INFO_ID, IssueSpec, ORG_NORTHWIND_ID,
        PROJECT_PAYMENTS_NPM_ID, Page, UNKNOWN_SECRET_SENTINEL, issue_json, json_api_list,
        token_file,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{Provider, portable},
    control_register::starter_controls::library,
    installation_identity,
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
    sqlx::query_scalar(sql)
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

async fn request_raw(
    deployment: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = match body {
        Some(value) => {
            builder = builder
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = deployment
        .clone()
        .oneshot(builder.body(body).unwrap())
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

async fn recorded_snyk_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM snyk_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM snyk_check_schedules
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
    panic!("the Snyk run did not record");
}

async fn configure_snyk_settings(deployment: &Router, cookie: &str) {
    for (rule_id, key, value) in [
        (
            MONITORED_RULE.id,
            SCAN_WINDOW_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 7 } }),
        ),
        (
            SLA_RULE.id,
            SCAN_WINDOW_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 7 } }),
        ),
        (
            SLA_RULE.id,
            CRITICAL_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 14 } }),
        ),
        (
            SLA_RULE.id,
            HIGH_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 30 } }),
        ),
    ] {
        let (status, body) = put(
            deployment,
            &format!("/api/test-catalog/{rule_id}/settings/{key}"),
            cookie,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}/{key}: {body}");
    }
}

fn assert_no_secret_leak(label: &str, text: &str, token_path: &str) {
    assert!(
        !text.contains(API_TOKEN),
        "{label} leaked Snyk API token: {text}"
    );
    assert!(
        !text.contains(UNKNOWN_SECRET_SENTINEL),
        "{label} leaked unknown JSON sentinel: {text}"
    );
    assert!(
        !text.contains(token_path),
        "{label} leaked host secret file path: {text}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snyk_role_boundaries_and_cross_workspace_isolation() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let fake = FakeSnyk::start().await;
    let (_dir, token_path) = token_file();
    let token_path_str = token_path.to_str().unwrap().to_owned();
    let config = Config::with_origin_for_test(
        &workspace,
        Region::Us01,
        Some(ORG_NORTHWIND_ID),
        fake.origin.clone(),
        token_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let unconfigured = app(&pool, None);

    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let reviewer = sign_in(&pool, &deployment, &workspace, "auditor", Role::Reviewer).await;
    let tester = sign_in(&pool, &deployment, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(
        &pool,
        &deployment,
        &workspace,
        "participant",
        Role::Participant,
    )
    .await;
    let other_operator = sign_in(&pool, &deployment, &other_workspace, "sam", Role::Operator).await;

    // 1. Unauthenticated requests get 401 on all three Snyk routes.
    for (method, path, body) in [
        (Method::GET, "/api/connectors/snyk", None),
        (
            Method::POST,
            "/api/connectors/snyk/runs",
            Some(json!({ "workspaceId": workspace, "memberId": "priya" })),
        ),
        (
            Method::POST,
            "/api/connectors/snyk/schedule",
            Some(json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": true,
            })),
        ),
    ] {
        let (status, _) = request_raw(&deployment, method.clone(), path, None, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }

    // 2. Non-operator roles get 403 role_not_allowed on all three Snyk routes.
    for (role_name, cookie) in [
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        let (status, read_body) = get(&deployment, "/api/connectors/snyk", cookie).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{role_name} GET: {read_body}"
        );
        assert_eq!(read_body["error"], "role_not_allowed");

        let (status, run_body) = post(
            &deployment,
            "/api/connectors/snyk/runs",
            cookie,
            json!({ "workspaceId": workspace, "memberId": role_name }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{role_name} POST /runs: {run_body}"
        );
        assert_eq!(run_body["error"], "role_not_allowed");

        let (status, sched_body) = post(
            &deployment,
            "/api/connectors/snyk/schedule",
            cookie,
            json!({
                "workspaceId": workspace,
                "memberId": role_name,
                "intervalHours": 24,
                "enabled": false,
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{role_name} POST /schedule: {sched_body}"
        );
        assert_eq!(sched_body["error"], "role_not_allowed");
    }

    // 3. Wrong member ID in operator payload gets 403 permission_denied.
    let (status, wrong_member) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "someone-else" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{wrong_member}");
    assert_eq!(wrong_member["error"], "permission_denied");

    // 4. Cross-workspace GET reads byte-identically to an unconfigured deployment and leaks
    //    nothing from the configured workspace.
    let (status_a, read_bytes_a) = request_raw(
        &deployment,
        Method::GET,
        "/api/connectors/snyk",
        Some(&other_operator),
        None,
    )
    .await;
    let (status_b, read_bytes_b) = request_raw(
        &unconfigured,
        Method::GET,
        "/api/connectors/snyk",
        Some(&other_operator),
        None,
    )
    .await;
    assert_eq!(status_a, StatusCode::OK);
    assert_eq!(status_b, StatusCode::OK);
    assert_eq!(read_bytes_a, read_bytes_b);
    let other_read: Value = serde_json::from_slice(&read_bytes_a).unwrap();
    assert_eq!(other_read["configured"], false);
    assert_eq!(other_read["region"], Value::Null);
    assert_eq!(other_read["orgId"], Value::Null);
    assert_eq!(other_read["scopeId"], Value::Null);
    assert_eq!(other_read["credentialSource"], Value::Null);
    assert_eq!(other_read["latestRun"], Value::Null);
    let other_text = String::from_utf8_lossy(&read_bytes_a);
    assert!(!other_text.contains(&workspace));
    assert!(!other_text.contains(ORG_NORTHWIND_ID));
    assert_no_secret_leak("cross-workspace GET", &other_text, &token_path_str);

    // 5. Cross-workspace POST /runs and POST /schedule answer 404 byte-identically to unconfigured.
    let run_payload = json!({ "workspaceId": other_workspace, "memberId": "sam" });
    let (status_a, bytes_a) = request_raw(
        &deployment,
        Method::POST,
        "/api/connectors/snyk/runs",
        Some(&other_operator),
        Some(run_payload.clone()),
    )
    .await;
    let (status_b, bytes_b) = request_raw(
        &unconfigured,
        Method::POST,
        "/api/connectors/snyk/runs",
        Some(&other_operator),
        Some(run_payload),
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
    let (status_a, bytes_a) = request_raw(
        &deployment,
        Method::POST,
        "/api/connectors/snyk/schedule",
        Some(&other_operator),
        Some(sched_payload.clone()),
    )
    .await;
    let (status_b, bytes_b) = request_raw(
        &unconfigured,
        Method::POST,
        "/api/connectors/snyk/schedule",
        Some(&other_operator),
        Some(sched_payload),
    )
    .await;
    assert_eq!(status_a, StatusCode::NOT_FOUND);
    assert_eq!(status_b, StatusCode::NOT_FOUND);
    assert_eq!(bytes_a, bytes_b);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snyk_end_to_end_fixtures_offline_replay_tamper_and_zero_secret_leakage() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeSnyk::start().await;
    fake.scanned_and_clean();

    let (_dir, token_path) = token_file();
    let token_path_str = token_path.to_str().unwrap().to_owned();
    let config = Config::with_origin_for_test(
        &workspace,
        Region::Us01,
        Some(ORG_NORTHWIND_ID),
        fake.origin.clone(),
        token_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Verify shipped starter library version and direct requirements on both Snyk rules.
    let shipped = library::shipped().expect("shipped starter library");
    assert!(shipped.version >= 58, "got version {}", shipped.version);

    for rule_id in [MONITORED_RULE.id, SLA_RULE.id] {
        let (status, detail) = get(
            &deployment,
            &format!("/api/test-catalog/{rule_id}"),
            &operator,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}: {detail}");
        let starter_ids: Vec<&str> = detail["starterControls"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["entryId"].as_str())
            .collect();
        assert!(
            starter_ids.contains(&"vulnerability-management"),
            "{rule_id}: {starter_ids:?}"
        );
        let reqs: Vec<&str> = detail["entry"]["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["identifier"].as_str())
            .collect();
        for expected in [
            "CC7.1",
            "A.8.8",
            "CIR-6.10.1",
            "RTS-1774-ART-10",
            "RTS-1774-ART-34",
        ] {
            assert!(
                reqs.contains(&expected),
                "{rule_id} missing {expected}: {reqs:?}"
            );
        }
    }

    // Invalid operator settings rejected with 400.
    for (rule_id, key, bad) in [
        (
            MONITORED_RULE.id,
            SCAN_WINDOW_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 0 } }),
        ),
        (
            SLA_RULE.id,
            CRITICAL_DAYS.key,
            json!({ "state": "operator", "value": { "kind": "days", "days": 0 } }),
        ),
        (
            MONITORED_RULE.id,
            IN_SCOPE_REPOSITORIES.key,
            json!({ "state": "operator", "value": { "kind": "names", "names": ["single-segment"] } }),
        ),
    ] {
        let (status, _) = put(
            &deployment,
            &format!("/api/test-catalog/{rule_id}/settings/{key}"),
            &operator,
            bad,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rule_id}/{key}");
    }

    configure_snyk_settings(&deployment, &operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Scanned and clean -> both pass, offline replay succeeds, tamper fails, zero secret leak.
    let (status, accepted) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{accepted}");
    assert_eq!(accepted["running"], true);
    recorded_snyk_runs(&pool, &workspace, 1).await;

    let (status, clean) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{clean}");
    assert_eq!(clean["configured"], true);
    assert_eq!(clean["region"], "SNYK-US-01");
    assert_eq!(clean["health"], "verified");
    assert_eq!(clean["latestRun"]["outcome"], "passed");
    assert_eq!(clean["latestRun"]["complete"], true);
    assert_eq!(clean["latestRun"]["monitored"]["outcome"], "passed");
    assert_eq!(clean["latestRun"]["sla"]["outcome"], "passed");
    assert_eq!(clean["permissions"][0]["granted"], true);
    assert_eq!(clean["permissions"][1]["granted"], true);
    assert_eq!(clean["permissions"][2]["granted"], true);
    assert_no_secret_leak("clean GET response", &clean.to_string(), &token_path_str);

    let monitored_check_id = clean["latestRun"]["monitoredCheckId"]
        .as_str()
        .unwrap()
        .to_owned();
    let sla_check_id = clean["latestRun"]["slaCheckId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Replay both exported portable bundles and prove tampering fails.
    for check_id in [&monitored_check_id, &sla_check_id] {
        let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
        assert!(bytes.len() <= portable::MAX_BYTES);
        let bundle_text = String::from_utf8_lossy(&bytes);
        assert_no_secret_leak("portable bundle", &bundle_text, &token_path_str);

        let verified =
            portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
                .unwrap();
        assert_eq!(verified.outcome.as_str(), "passed");

        let bundle: portable::Bundle = serde_json::from_slice(&bytes).unwrap();
        let replayed = bundle
            .replay_judged(replayable_rules(), &replay_judges())
            .unwrap();
        assert_eq!(replayed.outcome.as_str(), "passed");

        // Tamper with outcome -> replay must fail.
        let mut tampered_outcome: portable::Bundle = serde_json::from_slice(&bytes).unwrap();
        tampered_outcome.record["outcome"] = json!("failed");
        assert!(
            tampered_outcome
                .replay_judged(replayable_rules(), &replay_judges())
                .is_err(),
            "tampered outcome must fail offline replay"
        );

        // Tamper with judged inputs -> replay must fail.
        let mut tampered_judged: portable::Bundle = serde_json::from_slice(&bytes).unwrap();
        if let Some(obj) = tampered_judged.record["judged"].as_object_mut() {
            obj.insert("inScope".to_owned(), json!(999));
        }
        assert!(
            tampered_judged
                .replay_judged(replayable_rules(), &replay_judges())
                .is_err(),
            "tampered judged inputs must fail offline replay"
        );

        let stored_record: Value = sqlx::query_scalar(
            "SELECT record FROM connector_check_records
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&workspace)
        .bind(check_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_no_secret_leak(
            "connector_check_records.record",
            &stored_record.to_string(),
            &token_path_str,
        );
    }

    let stored_receipt: Value = sqlx::query_scalar(
        "SELECT receipt FROM snyk_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_no_secret_leak(
        "snyk_runs.receipt",
        &stored_receipt.to_string(),
        &token_path_str,
    );
    let receipt: Receipt = serde_json::from_value(stored_receipt).unwrap();
    assert_eq!(receipt.replay(), Some((Outcome::Passed, Outcome::Passed)));

    // 2. Scanned with ignored critical issue -> passes SLA with ignored triage trail preserved.
    fake.scanned_with_ignored_critical();
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 2).await;

    let (status, ignored_view) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{ignored_view}");
    assert_eq!(ignored_view["latestRun"]["monitored"]["outcome"], "passed");
    assert_eq!(ignored_view["latestRun"]["sla"]["outcome"], "passed");
    assert_eq!(ignored_view["latestRun"]["sla"]["ignoredCount"], 1);
    assert_eq!(ignored_view["latestRun"]["sla"]["ignoredCritical"], 1);
    assert_eq!(
        ignored_view["latestRun"]["sla"]["ignoredIssues"][0]["ignoreId"],
        IGNORE_TRAIL_ID
    );

    // 3. Never scanned -> monitored fails, SLA is insufficient_evidence.
    fake.never_scanned();
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 3).await;

    let (status, never_view) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{never_view}");
    assert_eq!(never_view["health"], "verified");
    assert_eq!(never_view["latestRun"]["monitored"]["outcome"], "failed");
    assert_eq!(never_view["latestRun"]["monitored"]["neverScanned"], 2);
    assert_eq!(
        never_view["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );

    // 4. Critical & high past deadline -> SLA fails while filtering out inactive/cloud/resolved.
    fake.critical_and_high_past_deadline();
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 4).await;

    let (status, overdue_view) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{overdue_view}");
    assert_eq!(overdue_view["latestRun"]["sla"]["outcome"], "failed");
    assert_eq!(overdue_view["latestRun"]["sla"]["openCritical"], 2);
    assert_eq!(overdue_view["latestRun"]["sla"]["overdueCritical"], 1);
    assert_eq!(overdue_view["latestRun"]["sla"]["overdueHigh"], 1);
    assert_eq!(overdue_view["latestRun"]["sla"]["ignoredCritical"], 1);
    assert_no_secret_leak("overdue GET", &overdue_view.to_string(), &token_path_str);

    // 5. Unreadable 403 on /issues -> monitored passes, SLA insufficient_evidence (missing_permission),
    //    health degraded, org/projects granted=true and issues granted=false.
    fake.unreadable_missing_permission_403_issues();
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 5).await;

    let (status, forbidden_view) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{forbidden_view}");
    assert_eq!(forbidden_view["health"], "degraded");
    assert_eq!(
        forbidden_view["latestRun"]["monitored"]["outcome"],
        "passed"
    );
    assert_eq!(
        forbidden_view["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(forbidden_view["permissions"][0]["granted"], true);
    assert_eq!(forbidden_view["permissions"][1]["granted"], true);
    assert_eq!(forbidden_view["permissions"][2]["granted"], false);

    // 6. Unreadable 429 rate-limited -> both insufficient_evidence, health degraded.
    fake.unreadable_rate_limited_429();
    fake.set_org(
        ORG_NORTHWIND_ID,
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "6000")],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 6).await;

    let (status, rate_view) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{rate_view}");
    assert_eq!(rate_view["health"], "degraded");
    assert_eq!(
        rate_view["latestRun"]["monitored"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        rate_view["latestRun"]["monitored"]["coverageReasons"],
        json!(["rate_limit"])
    );
    assert_eq!(
        rate_view["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );

    // 7. Unreadable 401 refused token / wrong region -> health revoked, failure = token_refused.
    fake.unreadable_revoked_401();
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 7).await;

    let (status, revoked_view) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{revoked_view}");
    assert_eq!(revoked_view["health"], "revoked");
    assert_eq!(revoked_view["latestRun"]["failure"], "token_refused");
    assert_eq!(revoked_view["latestRun"]["complete"], false);
    assert_eq!(
        revoked_view["latestRun"]["monitored"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        revoked_view["latestRun"]["sla"]["outcome"],
        "insufficient_evidence"
    );
    assert_no_secret_leak("revoked GET", &revoked_view.to_string(), &token_path_str);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snyk_feeds_ian121_vulnerabilities_register_preserving_invariants() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeSnyk::start().await;
    fake.critical_and_high_past_deadline();

    let (_dir, token_path) = token_file();
    let config = Config::with_origin_for_test(
        &workspace,
        Region::Us01,
        Some(ORG_NORTHWIND_ID),
        fake.origin.clone(),
        token_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    configure_snyk_settings(&deployment, &operator).await;

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let key_for = |issue_id: &str| format!("snyk:{ORG_NORTHWIND_ID}:{issue_id}");

    // 1. Complete run seeds active-project open non-ignored non-info findings into IAN-121 register.
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 1).await;

    let (status, page1) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    let items1 = page1["vulnerabilities"].as_array().unwrap();
    assert_eq!(
        items1.len(),
        3,
        "only 3 active open unignored non-info issues should land: {page1}"
    );

    let find_by_key = |items: &[Value], issue_id: &str| -> Value {
        let key = key_for(issue_id);
        items
            .iter()
            .find(|item| item["externalKey"].as_str() == Some(key.as_str()))
            .cloned()
            .unwrap_or_else(|| panic!("missing vulnerability {key} in {items:?}"))
    };
    let crit_overdue_1 = find_by_key(items1, ISSUE_CRIT_OVERDUE_ID);
    let high_overdue_1 = find_by_key(items1, ISSUE_HIGH_OVERDUE_ID);
    let crit_recent_1 = find_by_key(items1, ISSUE_CRIT_RECENT_ID);
    assert_eq!(crit_overdue_1["scannerName"], "Snyk");
    assert_eq!(crit_overdue_1["status"], "open");
    assert_eq!(crit_overdue_1["policyDaysAtRecording"], 30);
    assert!(
        !items1.iter().any(|item| {
            let key = item["externalKey"].as_str().unwrap_or_default();
            key.contains(ISSUE_CRIT_IGNORED_ID) || key.contains(ISSUE_INFO_ID)
        }),
        "brand-new ignored and info findings must not create open register rows"
    );

    let orig_crit_overdue_due = crit_overdue_1["dueDate"].as_str().unwrap().to_owned();
    let orig_high_overdue_due = high_overdue_1["dueDate"].as_str().unwrap().to_owned();
    let orig_crit_recent_due = crit_recent_1["dueDate"].as_str().unwrap().to_owned();

    // 2. Shorten policy criticalDays 30 -> 7 and enable closeMissingOnCompleteScan.
    let (status, policy_resp) = post(
        &deployment,
        "/api/vulnerabilities/policy",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "snyk-policy-1",
            "criticalDays": 7,
            "highDays": 14,
            "mediumDays": 60,
            "lowDays": 120,
            "defaultSeverityScale": "cvss_v3",
            "closeMissingOnCompleteScan": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{policy_resp}");

    // 3. Incomplete scan (HTTP 403 on /issues) MUST close nothing despite closeMissingOnCompleteScan.
    fake.unreadable_missing_permission_403_issues();
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 2).await;

    let (status, page2) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    let items2 = page2["vulnerabilities"].as_array().unwrap();
    for issue_id in [
        ISSUE_CRIT_OVERDUE_ID,
        ISSUE_HIGH_OVERDUE_ID,
        ISSUE_CRIT_RECENT_ID,
    ] {
        assert_eq!(
            find_by_key(items2, issue_id)["status"],
            "open",
            "incomplete scan must never close {issue_id}"
        );
    }

    // 4. Complete scan:
    //    - ISSUE_CRIT_OVERDUE_ID is gone (remediated late -> closed as fixed, late, everClosedLate=true).
    //    - ISSUE_HIGH_OVERDUE_ID is now ignored in Snyk -> stays open (never auto-closed as fixed!).
    //    - ISSUE_CRIT_RECENT_ID remains open with updated title -> updates metadata, keeps immutable dueDate!
    fake.scanned_and_clean();
    let now = Utc::now();
    fake.set_issues(
        ORG_NORTHWIND_ID,
        vec![Page::ok(json_api_list(
            vec![
                issue_json(&IssueSpec {
                    id: ISSUE_HIGH_OVERDUE_ID,
                    key: "SNYK-JS-EXPRESS-999002",
                    title: "High open redirect past remediation deadline",
                    severity: "high",
                    status: "open",
                    ignored: true,
                    ignore_id: Some(IGNORE_TRAIL_ID),
                    created_at: now - ChronoDuration::days(40),
                    scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                    scan_item_type: "project",
                    project_status: Some("active"),
                    cvss_score: Some(7.5),
                }),
                issue_json(&IssueSpec {
                    id: ISSUE_CRIT_RECENT_ID,
                    key: "SNYK-JS-CRYPTO-999003",
                    title: "Updated recent critical issue title",
                    severity: "critical",
                    status: "open",
                    ignored: false,
                    ignore_id: None,
                    created_at: now - ChronoDuration::days(2),
                    scan_item_id: PROJECT_PAYMENTS_NPM_ID,
                    scan_item_type: "project",
                    project_status: Some("active"),
                    cvss_score: Some(9.1),
                }),
            ],
            None,
        ))],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 3).await;

    let (status, conn3) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn3}");
    assert_eq!(
        conn3["latestRun"]["vulnerabilitySync"]["closedAsFixedCount"],
        1
    );
    assert_eq!(
        conn3["latestRun"]["vulnerabilitySync"]["closeMissingApplied"],
        true
    );

    let (status, page3) = get(
        &deployment,
        "/api/vulnerabilities?source=scanner_import",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page3}");
    let items3 = page3["vulnerabilities"].as_array().unwrap();

    let closed_late = find_by_key(items3, ISSUE_CRIT_OVERDUE_ID);
    assert_eq!(closed_late["status"], "fixed");
    assert_eq!(closed_late["closedTimeliness"], "late");
    assert_eq!(closed_late["everClosedLate"], true);
    assert!(closed_late["closureScanBatchId"].is_string());
    assert_eq!(closed_late["dueDate"], orig_crit_overdue_due);

    let ignored_open = find_by_key(items3, ISSUE_HIGH_OVERDUE_ID);
    assert_eq!(
        ignored_open["status"], "open",
        "ignored Snyk finding must never auto-close as fixed"
    );
    assert!(
        ignored_open["description"]
            .as_str()
            .unwrap()
            .contains("Ignored in Snyk."),
        "ignored description: {ignored_open}"
    );
    assert_eq!(ignored_open["dueDate"], orig_high_overdue_due);

    let updated_open = find_by_key(items3, ISSUE_CRIT_RECENT_ID);
    assert_eq!(updated_open["status"], "open");
    assert_eq!(updated_open["title"], "Updated recent critical issue title");
    assert_eq!(
        updated_open["dueDate"], orig_crit_recent_due,
        "due_date must remain immutable across policy changes"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snyk_schedule_conflict_inventory_disconnect_reconnect_and_shared_views() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeSnyk::start().await;
    fake.scanned_and_clean();
    let (_dir, token_path) = token_file();
    let token_path_str = token_path.to_str().unwrap().to_owned();
    let config = Config::with_origin_for_test(
        &workspace,
        Region::Eu01,
        Some(ORG_NORTHWIND_ID),
        fake.origin.clone(),
        token_path,
    );
    let scope_id = config.scope_id();
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    configure_snyk_settings(&deployment, &operator).await;

    // 1. Schedule validation: 0 and 169 rejected with 400; 24 saved with 200.
    for bad_hours in [0, 169] {
        let (status, bad) = post(
            &deployment,
            "/api/connectors/snyk/schedule",
            &operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": bad_hours,
                "enabled": true,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_hours}: {bad}");
        assert_eq!(bad["error"], "invalid_schedule_interval");
    }

    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/snyk/schedule",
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
    assert_eq!(scheduled["schedule"]["enabled"], true);
    assert_eq!(scheduled["schedule"]["intervalHours"], 24);
    assert!(scheduled["nextRunAt"].is_string());

    // 2. Active lease returns 409 snyk_run_in_progress.
    sqlx::query(
        "UPDATE snyk_check_schedules
         SET lease_until = statement_timestamp() + interval '5 minutes'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, conflict) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "snyk_run_in_progress");

    // Release lease and run cleanly.
    sqlx::query("UPDATE snyk_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 1).await;

    // 3. Shared views: connector_inventory, test_catalog, connector_coverage, workspace_activity.
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    assert_no_secret_leak("inventory", &inventory.to_string(), &token_path_str);
    let snyk_inv = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "snyk")
        .expect("snyk missing from connector inventory");
    assert_eq!(snyk_inv["collection"], "connected");
    assert_eq!(snyk_inv["health"], "healthy");
    assert_eq!(snyk_inv["resources"], json!([scope_id]));
    assert_eq!(snyk_inv["secretReference"]["source"], "setting");
    assert_eq!(
        snyk_inv["secretReference"]["reference"],
        "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE"
    );
    assert_eq!(snyk_inv["actions"]["validate"], false);
    assert_eq!(snyk_inv["actions"]["changeScope"], false);
    assert_eq!(snyk_inv["actions"]["rotateSecret"], false);

    // /validate returns 409 unsupported_for_provider for Snyk.
    let (status, validate_err) = post(
        &deployment,
        "/api/connectors/inventory/snyk/validate",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{validate_err}");
    assert_eq!(validate_err["error"], "unsupported_for_provider");

    let (status, catalog) = get(&deployment, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    for rule_id in [MONITORED_RULE.id, SLA_RULE.id] {
        let entry = catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["ruleId"] == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from /api/test-catalog"));
        assert_eq!(entry["provider"], "snyk");
        assert_eq!(entry["connectorHealth"], "verified");
        assert_eq!(entry["state"], "run");
        assert_eq!(
            entry["cadence"],
            json!({ "kind": "scheduled", "intervalHours": 24 })
        );
    }

    let (status, coverage) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let snyk_cov = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "snyk")
        .expect("snyk missing from /api/connector-coverage");
    assert_eq!(snyk_cov["state"], "healthy");
    for rule_id in [MONITORED_RULE.id, SLA_RULE.id] {
        let test = snyk_cov["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["ruleId"] == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from snyk coverage"));
        assert_eq!(test["covers"], true, "{rule_id}: {test}");
        assert_eq!(test["partialReasons"], json!([]), "{rule_id}");
        assert_eq!(test["unreadScopes"], json!([]), "{rule_id}");
    }

    let (status, by_kind) = get(
        &deployment,
        "/api/workspace/activity?kind=snyk_collected,snyk_schedule_configured",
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
    assert!(kind_events.contains(&"snyk_collected"), "{by_kind}");
    assert!(
        kind_events.contains(&"snyk_schedule_configured"),
        "{by_kind}"
    );
    assert_eq!(
        workspace_activity::event_label("snyk_collected"),
        "Snyk check run"
    );
    assert_eq!(
        workspace_activity::event_label("snyk_schedule_configured"),
        "Snyk schedule updated"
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
    assert!(connector_events.contains(&"snyk_collected"), "{by_type}");
    assert!(
        connector_events.contains(&"snyk_schedule_configured"),
        "{by_type}"
    );

    // 4. Record an incomplete run (403), make schedule overdue, and verify ops_metrics + my_work.
    fake.unreadable_missing_permission_403_issues();
    let (status, _) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_snyk_runs(&pool, &workspace, 2).await;

    let (status, my_work) = get(&deployment, "/api/my-work", &operator).await;
    assert_eq!(status, StatusCode::OK, "{my_work}");
    let snyk_attention = my_work["groups"]["waiting"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "connector_attention" && item["id"] == "snyk");
    assert!(
        snyk_attention.is_some_and(|item| item["title"] == "Snyk"),
        "degraded Snyk connection must appear in My Work: {my_work}"
    );

    sqlx::query(
        "UPDATE snyk_check_schedules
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
    let snyk_metrics = snapshot
        .connectors
        .iter()
        .find(|item| item.provider == Provider::Snyk)
        .expect("Provider::Snyk missing from ops_metrics snapshots");
    assert!(snyk_metrics.last_complete_collection_timestamp_seconds > 0.0);
    assert!(snyk_metrics.failed_runs_total >= 1);
    assert!(snyk_metrics.due_schedules >= 1);
    assert!(snyk_metrics.scheduler_lag_seconds >= 300.0);
    let rendered = open_compliance_views::ops_metrics::render(&snapshot);
    assert!(rendered.contains("open_compliance_scheduler_lag_seconds{connector=\"snyk\"}"));
    assert!(rendered.contains("open_compliance_connector_failed_runs_total{connector=\"snyk\"}"));

    // 5. Disconnect in inventory blocks runs & enabling schedule with 409; reconnect restores.
    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/snyk/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, disconnected) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["disconnected"], true);
    assert_eq!(disconnected["nextRunAt"], Value::Null);

    let (status, blocked_run) = post(
        &deployment,
        "/api/connectors/snyk/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked_run}");
    assert_eq!(blocked_run["error"], "connector_disconnected");

    let (status, blocked_sched) = post(
        &deployment,
        "/api/connectors/snyk/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked_sched}");
    assert_eq!(blocked_sched["error"], "connector_disconnected");

    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/snyk/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, reconnected) = get(&deployment, "/api/connectors/snyk", &operator).await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(reconnected["disconnected"], false);
    assert!(reconnected["nextRunAt"].is_string());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn restored_installation_pause_blocks_manual_and_scheduled_snyk_runs() {
    let base_url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(&base_url, "oc_snyk_pause", |pool| async move {
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        let fake = FakeSnyk::start().await;
        fake.scanned_and_clean();
        let (_dir, token_path) = token_file();
        let config = Config::with_origin_for_test(
            &workspace,
            Region::Us01,
            Some(ORG_NORTHWIND_ID),
            fake.origin.clone(),
            token_path,
        );
        let deployment = app(&pool, None).layer(Extension(config));
        let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

        sqlx::query(
            "INSERT INTO snyk_check_schedules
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
            "/api/connectors/snyk/runs",
            &operator,
            json!({ "workspaceId": workspace, "memberId": "priya" }),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{paused}");
        assert_eq!(paused["error"], "collection_paused");
        assert_eq!(fake.requests().len(), 0);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snyk_first_ever_disconnect_reconnect_supersession_and_request_id_namespace() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeSnyk::start().await;
    fake.critical_and_high_past_deadline();
    let (_dir, token_path) = token_file();
    let config = Config::with_origin_for_test(
        &workspace,
        Region::Us01,
        Some(ORG_NORTHWIND_ID),
        fake.origin.clone(),
        token_path,
    );
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    configure_snyk_settings(&deployment, &operator).await;

    // 1. Confirm zero `connector_inventory` rows exist yet (first-ever disconnect scenario) and
    //    take a pre-disconnect claim (`inventory_fence == None`).
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_inventory WHERE workspace_id = $1 AND provider = 'snyk'",
            &workspace
        )
        .await,
        0
    );
    let pre_disconnect_claim = {
        let mut conn = pool.acquire().await.unwrap();
        claim_now(&mut conn, &workspace)
            .await
            .unwrap()
            .expect("initial claim before first disconnect")
    };

    // Hold the transaction-scoped Snyk provider lock in an open transaction, proving a concurrent
    // first-ever HTTP disconnect blocks until the in-flight commit transaction finishes.
    let mut lock_tx = pool.begin().await.unwrap();
    crate::connector_inventory::lock_provider(&mut lock_tx, &workspace, Provider::Snyk)
        .await
        .unwrap();
    let disconnect_dep = deployment.clone();
    let disconnect_op = operator.clone();
    let disconnect_handle = tokio::spawn(async move {
        post(
            &disconnect_dep,
            "/api/connectors/inventory/snyk/disconnect",
            &disconnect_op,
            json!({}),
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        !disconnect_handle.is_finished(),
        "first-ever Snyk disconnect must serialize on the provider advisory lock"
    );
    lock_tx.rollback().await.unwrap();
    let (status, disconnect_body) = disconnect_handle.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{disconnect_body}");

    // Reconnect immediately so the connector is connected again with a new inventory fence.
    let (status, reconnect_body) = post(
        &deployment,
        "/api/connectors/inventory/snyk/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnect_body}");

    // Executing the pre-disconnect claim MUST fail with RunError::Disconnected and write zero rows!
    let fenced_result = run(
        &pool,
        &config,
        &pre_disconnect_claim,
        deadline(),
        Trigger::Manual,
        Some("priya"),
    )
    .await;
    assert!(
        matches!(fenced_result, Err(RunError::Disconnected)),
        "pre-disconnect claim must be fenced out after disconnect+reconnect, got {fenced_result:?}"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM snyk_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND provider = 'snyk'",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM vulnerabilities WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM vulnerability_import_batches WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );

    // 2. Expired lease supersession: Claim 1 expires, Claim 2 takes over, Claim 1 is refused with
    //    RunError::Superseded and must NOT clear Claim 2's active lease.
    let claim_1 = {
        let mut conn = pool.acquire().await.unwrap();
        claim_now(&mut conn, &workspace)
            .await
            .unwrap()
            .expect("claim 1")
    };
    sqlx::query(
        "UPDATE snyk_check_schedules
         SET lease_until = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let claim_2 = {
        let mut conn = pool.acquire().await.unwrap();
        claim_now(&mut conn, &workspace)
            .await
            .unwrap()
            .expect("claim 2 supersedes expired claim 1")
    };
    let claim_2_lease: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT lease_until FROM snyk_check_schedules WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(claim_2_lease.is_some());

    let superseded = run(
        &pool,
        &config,
        &claim_1,
        deadline(),
        Trigger::Manual,
        Some("priya"),
    )
    .await;
    assert!(
        matches!(superseded, Err(RunError::Superseded)),
        "superseded claim must return RunError::Superseded, got {superseded:?}"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM snyk_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    let lease_after_superseded: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT lease_until FROM snyk_check_schedules WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        lease_after_superseded, claim_2_lease,
        "superseded claim cleanup must not release the newer claim's lease"
    );

    // 3. Valid Claim 2 commits cleanly and uses the `snyk:run:` request_id namespace outside
    //    manual CSV import valid_id space (`[a-z0-9_-]`).
    let summary = run(
        &pool,
        &config,
        &claim_2,
        deadline(),
        Trigger::Manual,
        Some("priya"),
    )
    .await
    .expect("active claim 2 must commit cleanly");
    let batch_id: i64 = summary
        .vulnerability_sync
        .batch_id
        .as_deref()
        .expect("vulnerability batch created")
        .parse()
        .unwrap();
    let request_id: String = sqlx::query_scalar(
        "SELECT request_id FROM vulnerability_import_batches
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(batch_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(request_id, format!("snyk:run:{}", summary.id));
    assert!(request_id.contains(':'));
}
