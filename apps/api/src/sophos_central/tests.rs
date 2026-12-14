//! Sophos Central router and database integration tests against a disposable PostgreSQL
//! database and synthetic local Sophos Central and Rippling servers. No test calls live
//! Sophos or Rippling APIs.

use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, PROVIDER, RunError, claim_due, claim_now, deadline,
    rules::{
        EXCLUDED_SERIAL_NUMBERS, MAX_COMPUTERS_WITHOUT_SERIAL, MAX_DAYS_SINCE_LAST_SEEN, Outcome,
        RULE, Receipt, SERVICE_PRINCIPAL_READ_ONLY_ROLE,
    },
    run_now, run_scheduled,
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, ENDPOINTS_FIRST_PAGE, FakeSophos, Page, TENANT_ID,
        configured_settings, endpoint, endpoints_page, secret_file, whoami_body,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::portable,
    control_register::starter_controls::library,
    rippling::{
        self,
        test_support::{ANA, FakeRippling, Page as RipplingPage, device, listing},
    },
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

async fn recorded_sophos_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM sophos_central_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM sophos_central_check_schedules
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
    panic!("the Sophos Central run did not record");
}

async fn recorded_rippling_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM rippling_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM rippling_check_schedules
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
    panic!("the Rippling run did not record");
}

async fn activate_iso_27001(deployment: &Router, cookie: &str, workspace: &str, member: &str) {
    let (status, body) = post(
        deployment,
        "/api/framework-packs/shipped/iso-iec-27001/2022/activation",
        cookie,
        json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": "activate-iso-27001",
            "active": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn sophos_coverage_test(deployment: &Router, cookie: &str) -> Value {
    let (status, coverage) = get(deployment, "/api/connector-coverage", cookie).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let connector = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "sophos_central")
        .expect("sophos_central missing from connector coverage");
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == RULE.id)
        .expect("sophos-central-sensor-coverage missing from connector coverage")
        .clone()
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
fn setup_doc_documents_read_only_role_and_sophos_settings() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&path).expect("docs/connector-setup.md readable");
    let start = doc
        .find("## Sophos Central setup")
        .expect("Sophos Central setup section missing");
    let end = doc[start..]
        .find("## People joins setup")
        .map(|offset| start + offset)
        .unwrap_or(doc.len());
    let section = &doc[start..end];

    for expected in [
        SERVICE_PRINCIPAL_READ_ONLY_ROLE,
        "Service Principal Audit Log",
        "Global Settings",
        "Access Control",
        "POST https://id.sophos.com/api/v2/oauth2/token",
        "GET https://api.central.sophos.com/whoami/v1",
        "GET <dataRegion>/endpoint/v1/endpoints",
        "lastSeenAt",
        "OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE",
        "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID",
        "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
        "maxDaysSinceLastSeen",
        "maxComputersWithoutSerial",
        "excludedSerialNumbers",
        "sophos-central-sensor-coverage@1",
        "malware-protection",
    ] {
        assert!(
            section.contains(expected),
            "Sophos Central setup docs missing `{expected}`"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sophos_central_role_boundaries_and_cross_workspace_isolation() {
    let pool = pool().await;
    let fake_sophos = FakeSophos::spawn().await;
    let (_dir, secret_path) = secret_file();

    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let deployment = app(&pool, None).layer(Extension(Config::fixture(
        &workspace,
        fake_sophos.origin(),
        CLIENT_ID,
        secret_path,
    )));

    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let other_operator = sign_in(&pool, &deployment, &other_workspace, "sam", Role::Operator).await;
    let reviewer = sign_in(&pool, &deployment, &workspace, "auditor", Role::Reviewer).await;
    let tester = sign_in(&pool, &deployment, &workspace, "tester", Role::Tester).await;

    // 1. Unauthenticated requests get 401 on all three Sophos Central routes.
    for (method, path, body) in [
        (Method::GET, "/api/connectors/sophos-central", None),
        (
            Method::POST,
            "/api/connectors/sophos-central/runs",
            Some(json!({"workspaceId": workspace, "memberId": "priya"})),
        ),
        (
            Method::POST,
            "/api/connectors/sophos-central/schedule",
            Some(json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            })),
        ),
    ] {
        let mut req = Request::builder().method(method).uri(path);
        let body = match body {
            Some(v) => {
                req = req
                    .header(header::ORIGIN, ROUTER_ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let res = deployment
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    // 2. Non-operator roles get 403 on all three routes.
    for (member_id, cookie) in [("auditor", &reviewer), ("tester", &tester)] {
        let (status, body) = get(&deployment, "/api/connectors/sophos-central", cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        let (status, body) = post(
            &deployment,
            "/api/connectors/sophos-central/runs",
            cookie,
            json!({"workspaceId": workspace, "memberId": member_id}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        let (status, body) = post(
            &deployment,
            "/api/connectors/sophos-central/schedule",
            cookie,
            json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "intervalHours": 24,
                "enabled": false
            }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    // 3. Another workspace's operator sees unconfigured on GET and 404 on POSTs.
    let (status, other_read) = get(
        &deployment,
        "/api/connectors/sophos-central",
        &other_operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other_read}");
    assert_eq!(other_read["configured"], false);

    let (status, other_run) = post(
        &deployment,
        "/api/connectors/sophos-central/runs",
        &other_operator,
        json!({"workspaceId": other_workspace, "memberId": "sam"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{other_run}");

    let (status, other_sched) = post(
        &deployment,
        "/api/connectors/sophos-central/schedule",
        &other_operator,
        json!({
            "workspaceId": other_workspace,
            "memberId": "sam",
            "intervalHours": 24,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{other_sched}");

    // 4. Own operator reading returns configured=true with Service Principal Read-Only role.
    let (status, own_read) = get(&deployment, "/api/connectors/sophos-central", &operator).await;
    assert_eq!(status, StatusCode::OK, "{own_read}");
    assert_eq!(own_read["configured"], true);
    assert_eq!(own_read["clientId"], CLIENT_ID);
    assert_eq!(
        own_read["roles"][0]["role"],
        SERVICE_PRINCIPAL_READ_ONLY_ROLE
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sophos_central_end_to_end_fixtures_offline_replay_and_disconnect() {
    let pool = pool().await;
    let fake_rippling = FakeRippling::start().await;
    let fake_sophos = FakeSophos::spawn().await;
    let (_rippling_dir, rippling_token) = rippling::test_support::token_file();
    let (_sophos_dir, sophos_secret) = secret_file();

    let workspace = access::random_token().unwrap();

    let shipped = library::shipped().unwrap_or_else(|_| panic!("shipped starter library"));
    assert!(
        shipped
            .entry("malware-protection")
            .unwrap()
            .connector_tests
            .iter()
            .any(|id| id == RULE.version)
    );
    assert!(replayable_rules().any(|rule| rule.id == RULE.id));

    fake_rippling.set(
        "/devices/?limit=100",
        vec![RipplingPage::ok(listing(
            vec![
                device("dev-mac", "MACOS", Some(true), Some(1), ANA),
                device("dev-win", "WINDOWS", Some(true), Some(1), ANA),
                device("dev-ios", "IOS", Some(true), Some(1), ANA),
            ],
            None,
        ))],
    );

    let deployment = app(&pool, None)
        .layer(Extension(rippling::Config::fixture(
            &workspace,
            fake_rippling.origin.clone(),
            rippling_token,
        )))
        .layer(Extension(Config::fixture(
            &workspace,
            fake_sophos.origin(),
            CLIENT_ID,
            sophos_secret,
        )));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;

    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_rippling_runs(&pool, &workspace, 1).await;

    // Configure operator parameters for sophos-central-sensor-coverage.
    for (key, value) in [
        (
            MAX_DAYS_SINCE_LAST_SEEN.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
        ),
        (
            MAX_COMPUTERS_WITHOUT_SERIAL.key,
            json!({"state": "operator", "value": {"kind": "count", "count": 0}}),
        ),
        (EXCLUDED_SERIAL_NUMBERS.key, json!({"state": "none"})),
    ] {
        let (status, body) = put(
            &deployment,
            &format!("/api/test-catalog/{}/settings/{key}", RULE.id),
            &operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    let now = Utc::now();
    let seed_endpoints = |eps: Vec<Value>| {
        fake_sophos.set_whoami_responses(vec![Page::ok(whoami_body(
            TENANT_ID,
            fake_sophos.origin().as_ref(),
        ))]);
        fake_sophos.set_pages(
            ENDPOINTS_FIRST_PAGE,
            vec![Page::ok(endpoints_page(eps.clone(), 1, 1, eps.len(), None))],
        );
    };

    // 1. Fixture: All computers matched, healthy, within window -> Passed + portable replay + coverage.
    seed_endpoints(vec![
        endpoint(
            "ep-1",
            Some("mac-01.corp.example"),
            Some("SN-dev-mac"),
            Some("good"),
            Some(now - Duration::hours(3)),
        ),
        endpoint(
            "ep-2",
            Some("win-02.corp.example"),
            Some("SN-dev-win"),
            Some("good"),
            Some(now - Duration::days(2)),
        ),
    ]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/sophos-central/runs",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_sophos_runs(&pool, &workspace, 1).await;

    let (status, pass_conn) = get(&deployment, "/api/connectors/sophos-central", &operator).await;
    assert_eq!(status, StatusCode::OK, "{pass_conn}");
    assert_eq!(pass_conn["health"], "verified");
    assert_eq!(pass_conn["latestRun"]["outcome"], "passed");
    assert_eq!(pass_conn["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(pass_conn["latestRun"]["assessment"]["covered"], 2);
    assert_eq!(pass_conn["roles"][0]["granted"], true);
    assert_eq!(
        sophos_coverage_test(&deployment, &operator).await["covers"],
        true
    );

    let pass_check_id = pass_conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, pass_check_id).await;
    let judges = replay_judges();
    let verified =
        portable::verify_judged(bytes.as_slice(), &digest, replayable_rules(), &judges).unwrap();
    assert_eq!(verified.outcome, crate::connector_contract::Outcome::Passed);

    // Tamper fails signature/digest verification.
    let mut tampered = bytes.clone();
    if let Some(pos) = tampered.windows(6).position(|w| w == b"passed") {
        tampered[pos..pos + 6].copy_from_slice(b"failed");
    }
    assert!(
        portable::verify_judged(tampered.as_slice(), &digest, replayable_rules(), &judges).is_err()
    );

    // Offline DB receipt replay matches Passed.
    let stored_receipt: sqlx::types::Json<Receipt> = sqlx::query_scalar(
        "SELECT receipt FROM sophos_central_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        stored_receipt
            .replay(&configured_settings(7, 0, vec![]))
            .outcome,
        Outcome::Passed
    );

    // Secret must never appear in API payload or receipt.
    let haystacks = vec![
        pass_conn.to_string(),
        serde_json::to_string(&stored_receipt.0).unwrap(),
    ];
    assert_no_secrets_leaked(&haystacks, &[CLIENT_SECRET, ACCESS_TOKEN]);

    // 2. Fixture: One computer without a sensor -> Failed.
    seed_endpoints(vec![endpoint(
        "ep-1",
        Some("mac-01.corp.example"),
        Some("SN-dev-mac"),
        Some("good"),
        Some(now - Duration::hours(1)),
    )]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/sophos-central/runs",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_sophos_runs(&pool, &workspace, 2).await;

    let (_, missing_conn) = get(&deployment, "/api/connectors/sophos-central", &operator).await;
    assert_eq!(missing_conn["latestRun"]["outcome"], "failed");
    assert_eq!(
        missing_conn["latestRun"]["assessment"]["unmatchedComputers"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let missing_id = missing_conn["latestRun"]["checkId"].as_str().unwrap();
    let (missing_bytes, missing_digest) =
        export_check(&deployment, &operator, &workspace, missing_id).await;
    assert_eq!(
        portable::verify_judged(
            missing_bytes.as_slice(),
            &missing_digest,
            replayable_rules(),
            &judges,
        )
        .unwrap()
        .outcome,
        crate::connector_contract::Outcome::Failed
    );

    // 3. Fixture: One stale sensor -> Failed.
    seed_endpoints(vec![
        endpoint(
            "ep-1",
            Some("mac-01.corp.example"),
            Some("SN-dev-mac"),
            Some("good"),
            Some(now - Duration::hours(1)),
        ),
        endpoint(
            "ep-2",
            Some("win-02.corp.example"),
            Some("SN-dev-win"),
            Some("good"),
            Some(now - Duration::days(10)),
        ),
    ]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/sophos-central/runs",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_sophos_runs(&pool, &workspace, 3).await;

    let (_, stale_conn) = get(&deployment, "/api/connectors/sophos-central", &operator).await;
    assert_eq!(stale_conn["latestRun"]["outcome"], "failed");

    // 4. Fixture: Unreadable listing (403 -> missing permission / insufficient_evidence, never a pass).
    fake_sophos.set_whoami_responses(vec![Page::ok(whoami_body(
        TENANT_ID,
        fake_sophos.origin().as_ref(),
    ))]);
    fake_sophos.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/sophos-central/runs",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_sophos_runs(&pool, &workspace, 4).await;

    let (_, denied_conn) = get(&deployment, "/api/connectors/sophos-central", &operator).await;
    assert_eq!(denied_conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(denied_conn["roles"][0]["granted"], false);
    assert_eq!(denied_conn["health"], "degraded");
    assert_eq!(
        sophos_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // 5. Disconnecting blocks new runs while preserving earlier runs and schedule check.
    let (status, _) = post(
        &deployment,
        "/api/connectors/sophos-central/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, disc) = post(
        &deployment,
        "/api/connectors/inventory/sophos_central/disconnect",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disc}");

    let (status, blocked_run) = post(
        &deployment,
        "/api/connectors/sophos-central/runs",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{blocked_run}");

    let (_, after_disc) = get(&deployment, "/api/connectors/sophos-central", &operator).await;
    assert_eq!(after_disc["disconnected"], true);
    assert_eq!(after_disc["latestRun"]["outcome"], "insufficient_evidence");

    // While disconnected, claim_due returns None without taking a lease or shifting next_due_at.
    sqlx::query(
        "UPDATE sophos_central_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let due_before: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM sophos_central_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        claim_due(&pool, &workspace).await.unwrap().is_none(),
        "claim_due must return None while disconnected"
    );
    let due_after: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM sophos_central_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        due_after, due_before,
        "claim_due must not shift next_due_at while disconnected"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sophos_central_first_disconnect_and_reconnect_fence_block_stale_claims() {
    let pool = pool().await;
    let fake_sophos = FakeSophos::spawn().await;
    let (_sophos_dir, sophos_secret) = secret_file();
    let workspace = access::random_token().unwrap();
    let now = Utc::now();

    fake_sophos.set_whoami_responses(vec![Page::ok(whoami_body(
        TENANT_ID,
        fake_sophos.origin().as_ref(),
    ))]);
    fake_sophos.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![Page::ok(endpoints_page(
            vec![endpoint(
                "ep-1",
                Some("mac-01.corp.example"),
                Some("SN-1"),
                Some("good"),
                Some(now - Duration::hours(1)),
            )],
            1,
            1,
            1,
            None,
        ))],
    );

    let config = Config::fixture(&workspace, fake_sophos.origin(), CLIENT_ID, sophos_secret);
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // 1. Confirm zero connector_inventory rows exist yet (first-ever disconnect scenario) and
    //    take a pre-disconnect claim (inventory_fence == None).
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'sophos_central'",
            &workspace,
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

    // Hold the transaction-scoped provider advisory lock so a concurrent first-ever disconnect
    // blocks until the in-flight commit transaction ends.
    let mut lock_tx = pool.begin().await.unwrap();
    crate::connector_inventory::lock_provider(&mut lock_tx, &workspace, PROVIDER)
        .await
        .unwrap();
    let disconnect_dep = deployment.clone();
    let disconnect_op = operator.clone();
    let disconnect_ws = workspace.clone();
    let disconnect_handle = tokio::spawn(async move {
        post(
            &disconnect_dep,
            "/api/connectors/inventory/sophos_central/disconnect",
            &disconnect_op,
            json!({"workspaceId": disconnect_ws, "memberId": "priya"}),
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        !disconnect_handle.is_finished(),
        "first-ever Sophos Central disconnect must serialize on the provider advisory lock"
    );
    lock_tx.rollback().await.unwrap();
    let (status, disconnect_body) = disconnect_handle.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{disconnect_body}");

    // 2. Reconnect immediately so the connector is connected again with a new inventory fence.
    let (status, reconnect_body) = post(
        &deployment,
        "/api/connectors/inventory/sophos_central/reconnect",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnect_body}");

    // The pre-disconnect claim MUST fail with RunError::Disconnected and commit zero rows,
    // even though the connector is connected again.
    let fenced = run_now(&pool, &config, &pre_disconnect_claim, deadline(), "priya").await;
    assert!(
        matches!(fenced, Err(RunError::Disconnected)),
        "pre-disconnect claim must be fenced out after disconnect+reconnect, got {fenced:?}"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM sophos_central_runs WHERE workspace_id = $1",
            &workspace,
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_check_records
             WHERE workspace_id = $1 AND provider = 'sophos_central'",
            &workspace,
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM sophos_central_check_schedules
             WHERE workspace_id = $1 AND lease_until IS NOT NULL",
            &workspace,
        )
        .await,
        0
    );

    // 3. A scheduled claim taken after reconnect, then invalidated by a second disconnect+reconnect,
    //    is also fenced out; a fresh claim after the second reconnect succeeds.
    let (status, sched_body) = post(
        &deployment,
        "/api/connectors/sophos-central/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sched_body}");
    sqlx::query(
        "UPDATE sophos_central_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let stale_scheduled = claim_due(&pool, &workspace)
        .await
        .unwrap()
        .expect("scheduled claim while connected");

    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let (status, body) = post(
        &deployment,
        "/api/connectors/inventory/sophos_central/disconnect",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let (status, body) = post(
        &deployment,
        "/api/connectors/inventory/sophos_central/reconnect",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let stale_res = run_scheduled(&pool, &config, &stale_scheduled, deadline()).await;
    assert!(
        matches!(stale_res, Err(RunError::Disconnected)),
        "stale scheduled claim must be fenced out after disconnect+reconnect, got {stale_res:?}"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM sophos_central_runs WHERE workspace_id = $1",
            &workspace,
        )
        .await,
        0
    );

    sqlx::query(
        "UPDATE sophos_central_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let fresh_claim = claim_due(&pool, &workspace)
        .await
        .unwrap()
        .expect("fresh scheduled claim after reconnect");
    run_scheduled(&pool, &config, &fresh_claim, deadline())
        .await
        .expect("fresh claim after reconnect should record");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM sophos_central_runs WHERE workspace_id = $1",
            &workspace,
        )
        .await,
        1
    );
}
