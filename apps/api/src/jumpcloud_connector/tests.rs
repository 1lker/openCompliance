//! Router-driving integration tests for the JumpCloud connector against a disposable PostgreSQL
//! database and a synthetic JumpCloud HTTP server. No test calls a live JumpCloud tenant.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    rules::{
        ADMIN_MFA, DIRECTORY_INSIGHTS_ENABLED, LEAVERS_SUSPENDED, Receipt, USERS_MFA_CONFIGURED,
    },
    schedule,
    test_support::{
        FakeJumpCloud, ORG_ID, ORG_NAME, PROVIDER_ID, Reply, SYNTHETIC_API_KEY, write_key_file,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::{Provider, portable},
    hr_roster::{self, Person, Roster, Status},
    test_catalog::{
        self,
        tests::{app, database, get, sign_in},
    },
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn send_raw(
    router: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = match body {
        Some(value) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn post(
    router: &Router,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = send_raw(router, Method::POST, path, Some(cookie), body).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn put(router: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let (status, bytes) = send_raw(router, Method::PUT, path, Some(cookie), Some(body)).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn export_check(
    router: &Router,
    cookie: &str,
    workspace: &str,
    check_id: &str,
) -> (Vec<u8>, String) {
    let response = router
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{check_id}/connector-record"))
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ORIGIN)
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

async fn seed_hr_roster(pool: &PgPool, workspace: &str, people: Vec<Person>) {
    let mut tx = pool.begin().await.unwrap();
    let roster = Roster {
        as_of: Utc::now(),
        complete: true,
        people,
    };
    hr_roster::record(&mut tx, workspace, Provider::Rippling, &roster)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn leaver(id: &str, email: &str, end_date: NaiveDate) -> Person {
    Person {
        id: id.to_owned(),
        status: Status::Leaver,
        source_status: "TERMINATED".to_owned(),
        start_date: NaiveDate::from_ymd_opt(2024, 1, 15),
        end_date: Some(end_date),
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
    }
}

/// Full provider (MSP) tenant flow: connect with `x-org-id` + `providerId`, verify, configure
/// `leaver_grace_days` via test settings, seed HR people roster, run all four checks, export and
/// replay every check offline, pin `jumpcloud.admin-mfa` to an access control, confirm Activity
/// events, and verify the API key never appears in responses, exports, receipts, or DB plaintext.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operator_connects_runs_exports_replays_pins_to_access_control_and_never_exposes_api_key() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJumpCloud::start().await;
    fake.require_org_header(ORG_ID);
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        fake.origin.clone(),
        key_file,
    );
    let router = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

    // Seed HR roster with a leaver who has no JumpCloud account and set Leaver grace days = 1.
    seed_hr_roster(
        &pool,
        &workspace,
        vec![leaver(
            "hr-gone",
            "gone@northwind.example",
            NaiveDate::from_ymd_opt(2026, 1, 10).unwrap(),
        )],
    )
    .await;
    let (status, _) = put(
        &router,
        "/api/test-catalog/jumpcloud.leavers-suspended/settings/leaver_grace_days",
        &operator,
        json!({ "state": "operator", "value": { "kind": "days", "days": 1 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Connect as MSP provider tenant.
    let (status, connected) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({ "orgId": ORG_ID, "providerId": PROVIDER_ID })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert_eq!(connected["configured"], true);
    assert_eq!(connected["health"], "verified");
    assert_eq!(connected["connection"]["orgId"], ORG_ID);
    assert_eq!(connected["connection"]["orgName"], ORG_NAME);
    assert_eq!(connected["connection"]["sendOrgHeader"], true);
    assert_eq!(connected["connection"]["providerId"], PROVIDER_ID);

    // Sealed key in PostgreSQL must NEVER hold the plaintext API key.
    let sealed: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_api_key FROM jumpcloud_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains(SYNTHETIC_API_KEY));

    // Verify endpoint returns 200 Verified.
    let (status, verified) =
        post(&router, "/api/connectors/jumpcloud/verify", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["health"], "verified");

    // Run all four critical tests.
    let (status, ran) = post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{ran}");
    assert_eq!(ran["latestRun"]["trigger"], "manual");
    assert_eq!(ran["latestRun"]["complete"], true);
    assert_eq!(ran["latestRun"]["failure"], Value::Null);
    for scope in ran["scopes"].as_array().unwrap() {
        assert_eq!(
            scope["granted"], true,
            "all four scopes should be granted: {scope}"
        );
    }
    assert!(
        fake.seen_org_headers()
            .iter()
            .all(|header| header.as_deref() == Some(ORG_ID)),
        "MSP x-org-id header must accompany every JumpCloud request"
    );

    let checks = ran["latestRun"]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 4);
    for (idx, rule_id) in [
        ADMIN_MFA.id,
        USERS_MFA_CONFIGURED.id,
        LEAVERS_SUSPENDED.id,
        DIRECTORY_INSIGHTS_ENABLED.id,
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(checks[idx]["ruleId"], *rule_id);
        assert_eq!(checks[idx]["outcome"], "passed", "{checks:?}");
    }

    // Offline replay of the run receipt.
    let receipt: Receipt = serde_json::from_value(ran["latestRun"]["receipt"].clone()).unwrap();
    assert_eq!(receipt.replay(&workspace), Some(receipt.assessment.clone()));

    // Export and offline-replay every recorded check through the portable verifier.
    let rules: Vec<_> = test_catalog::replayable_rules().collect();
    let judges = test_catalog::replay_judges();
    for check in checks {
        let check_id = check["checkId"].as_str().unwrap();
        let (bytes, digest) = export_check(&router, &operator, &workspace, check_id).await;
        assert!(
            !String::from_utf8_lossy(&bytes).contains(SYNTHETIC_API_KEY),
            "API key leaked into portable export"
        );
        let verification =
            portable::verify_judged(bytes.as_slice(), &digest, rules.iter().copied(), &judges)
                .unwrap();
        assert_eq!(verification.check_id, check_id);
        assert_eq!(verification.outcome.as_str(), "passed");
    }

    // Pin the jumpcloud.admin-mfa check to an access control.
    let admin_check_id = checks[0]["checkId"].as_str().unwrap();
    let (status, review) = get(
        &router,
        &format!("/api/checks/{admin_check_id}/review"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let evidence_digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, control) = post(
        &router,
        "/api/controls",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "jumpcloud-access-control",
            "title": "JumpCloud administrator MFA",
            "objective": "Require MFA for every JumpCloud administrator.",
            "scope": "JumpCloud",
            "ownerMemberId": "priya",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap();
    let links_path = format!("/api/controls/{control_id}/evidence-links");
    let (status, link) = post(
        &router,
        &links_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "expectedRevision": 1,
            "checkId": admin_check_id,
            "evidenceRevisionDigest": evidence_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link}");
    assert_eq!(link["link"]["result"], "passed");

    // Activity events recorded for connect and collect, and zero API key in responses or receipt.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'jumpcloud_connected'",
            &workspace
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'jumpcloud_collected'",
            &workspace
        )
        .await,
        1
    );
    assert!(!connected.to_string().contains(SYNTHETIC_API_KEY));
    assert!(!ran.to_string().contains(SYNTHETIC_API_KEY));
}

/// Single-organisation tenant connects without `orgId`/`providerId`, resolves the single org,
/// never passes `jumpcloud.admin-mfa` on `requireAdminMFA` alone (asks for an Administrators
/// screenshot), and refuses to connect without `orgId` when multiple orgs exist.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn single_org_connect_and_run_never_passes_admin_mfa_on_flag_alone() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJumpCloud::start().await;
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        fake.origin.clone(),
        key_file,
    );
    let router = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

    // Multi-org administrator omitting orgId is told x-org-id is required.
    fake.set(
        "/api/organizations?limit=10&skip=0",
        Reply::ok(json!({
            "results": [
                { "_id": ORG_ID, "displayName": ORG_NAME },
                { "_id": "5f1a2b3c4d5e6f7a8b9c0d2f", "displayName": "Northwind EU" }
            ]
        })),
    );
    let (status, multi_err) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{multi_err}");
    assert_eq!(multi_err["error"], "jumpcloud_org_id_required");

    // Restore single-org fixture and connect without orgId/providerId.
    fake.install_passing_fixture();
    let (status, connected) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert_eq!(connected["connection"]["sendOrgHeader"], false);
    assert_eq!(connected["connection"]["providerId"], Value::Null);

    let (status, ran) = post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{ran}");
    let checks = ran["latestRun"]["checks"].as_array().unwrap();
    assert_eq!(checks[0]["ruleId"], ADMIN_MFA.id);
    assert_eq!(
        checks[0]["outcome"], "insufficient_evidence",
        "single-org tenant must NEVER pass admin-mfa on requireAdminMFA alone"
    );
    assert_eq!(checks[1]["outcome"], "passed");
    assert_eq!(
        checks[2]["outcome"], "insufficient_evidence",
        "no HR roster seeded yet -> leavers-suspended must be insufficient_evidence"
    );
    assert_eq!(checks[3]["outcome"], "passed");

    // providers.readonly is null (not applicable) on a single-org tenant.
    let providers_scope = ran["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|scope| scope["scope"] == "providers.readonly")
        .unwrap();
    assert_eq!(providers_scope["granted"], Value::Null);

    // Exported admin-mfa check replays offline and mentions the Administrators list screenshot.
    let admin_check_id = checks[0]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&router, &operator, &workspace, admin_check_id).await;
    let body_text = String::from_utf8_lossy(&bytes);
    assert!(body_text.contains("Administrators") && body_text.contains("screenshot"));
    let verification = portable::verify_judged(
        bytes.as_slice(),
        &digest,
        test_catalog::replayable_rules(),
        &test_catalog::replay_judges(),
    )
    .unwrap();
    assert_eq!(verification.outcome.as_str(), "insufficient_evidence");
}

/// Missing scope (403) names the scope, Directory Insights HTTP 402 is classified as out-of-licence
/// (not missing scope), and resetting the API key (HTTP 401) breaks the connection cleanly with
/// `Revoked` health and every scope unknown.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn missing_scope_402_and_reset_key_401_are_classified_distinctly() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJumpCloud::start().await;
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        fake.origin.clone(),
        key_file,
    );
    let router = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

    let (status, _) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({ "orgId": ORG_ID, "providerId": PROVIDER_ID })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Missing users.readonly (403) + Directory Insights off with HTTP 402.
    fake.set(
        &format!("/api/organizations/{ORG_ID}"),
        Reply::ok(json!({
            "_id": ORG_ID,
            "displayName": ORG_NAME,
            "settings": {
                "requireAdminMFA": true,
                "features": { "directoryInsights": { "enabled": false } }
            }
        })),
    );
    fake.set(
        "/api/systemusers?limit=10&skip=0",
        Reply::status(StatusCode::FORBIDDEN),
    );
    fake.set(
        "/insights/directory/v1/events",
        Reply::status(StatusCode::PAYMENT_REQUIRED),
    );

    let (status, ran) = post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{ran}");
    let scopes = ran["scopes"].as_array().unwrap();
    let users_scope = scopes
        .iter()
        .find(|s| s["scope"] == "users.readonly")
        .unwrap();
    let di_scope = scopes
        .iter()
        .find(|s| s["scope"] == "directoryinsights.readonly")
        .unwrap();
    assert_eq!(users_scope["granted"], false);
    assert_eq!(
        di_scope["granted"],
        Value::Null,
        "HTTP 402 must not mark directoryinsights.readonly as missing"
    );
    assert_eq!(
        ran["latestRun"]["receipt"]["inputs"]["missingScopes"],
        json!(["users.readonly"])
    );
    let checks = ran["latestRun"]["checks"].as_array().unwrap();
    assert_eq!(checks[1]["outcome"], "insufficient_evidence");
    assert_eq!(checks[3]["outcome"], "failed");
    assert_eq!(
        ran["latestRun"]["receipt"]["assessment"]["directoryInsights"]["coverageReasons"],
        json!(["out_of_licence"])
    );

    // 2. Reset API key (HTTP 401): verify returns 409 jumpcloud_api_key_refused + Revoked health,
    //    and a run records key_refused with every scope null (NOT missing permission).
    fake.reset_key();
    let (status, verify_err) =
        post(&router, "/api/connectors/jumpcloud/verify", &operator, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{verify_err}");
    assert_eq!(verify_err["error"], "jumpcloud_api_key_refused");

    let (status, after_verify) = get(&router, "/api/connectors/jumpcloud", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after_verify["health"], "revoked");

    let (status, refused_run) =
        post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{refused_run}");
    assert_eq!(refused_run["health"], "revoked");
    assert_eq!(refused_run["latestRun"]["failure"], "key_refused");
    for scope in refused_run["scopes"].as_array().unwrap() {
        assert_eq!(scope["granted"], Value::Null, "{scope}");
    }
}

/// Schedule starts off until enabled, rejects invalid intervals, runs once when due, respects
/// inventory disconnect, and JumpCloud disconnect deletes the sealed key and stops collection while
/// keeping earlier runs readable.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn schedule_is_off_until_enabled_runs_once_and_disconnect_stops_collection() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJumpCloud::start().await;
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        fake.origin.clone(),
        key_file,
    );
    let router = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

    let (status, connected) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({ "orgId": ORG_ID, "providerId": PROVIDER_ID })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert_eq!(connected["connection"]["schedule"], Value::Null);
    assert_eq!(connected["connection"]["nextRunAt"], Value::Null);
    assert!(!schedule::run_once(&pool, &config).await.unwrap());

    // Invalid schedule intervals refused.
    for hours in [0, 169] {
        let (status, err) = post(
            &router,
            "/api/connectors/jumpcloud/schedule",
            &operator,
            Some(json!({ "intervalHours": hours, "enabled": true })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], "invalid_schedule_interval");
    }

    // Enable schedule -> catalog cadence updates and schedule::run_once executes one scheduled run.
    let (status, enabled) = post(
        &router,
        "/api/connectors/jumpcloud/schedule",
        &operator,
        Some(json!({ "intervalHours": 6, "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enabled}");
    assert_eq!(
        enabled["connection"]["schedule"],
        json!({ "enabled": true, "intervalHours": 6 })
    );
    assert!(enabled["connection"]["nextRunAt"].is_string());

    let (status, catalog) = get(&router, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK);
    let jc_entry = catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == ADMIN_MFA.id)
        .unwrap();
    assert_eq!(
        jc_entry["cadence"],
        json!({ "kind": "scheduled", "intervalHours": 6 })
    );

    assert!(schedule::run_once(&pool, &config).await.unwrap());
    let (_, after_sched) = get(&router, "/api/connectors/jumpcloud", &operator).await;
    assert_eq!(after_sched["latestRun"]["trigger"], "scheduled");

    // Disable schedule -> nextRunAt null and run_once does nothing.
    let (status, disabled) = post(
        &router,
        "/api/connectors/jumpcloud/schedule",
        &operator,
        Some(json!({ "intervalHours": 6, "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled}");
    assert_eq!(disabled["connection"]["nextRunAt"], Value::Null);
    assert!(!schedule::run_once(&pool, &config).await.unwrap());

    // Inventory disconnect blocks verify, runs, and re-enabling the schedule.
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at,
              updated_by_member_id)
         VALUES ($1, 'jumpcloud', ARRAY[$2], 'priya', statement_timestamp(), 'priya')",
    )
    .bind(&workspace)
    .bind(ORG_ID)
    .execute(&pool)
    .await
    .unwrap();
    for (path, body) in [
        ("/api/connectors/jumpcloud/verify", None),
        ("/api/connectors/jumpcloud/runs", None),
        (
            "/api/connectors/jumpcloud/schedule",
            Some(json!({ "intervalHours": 6, "enabled": true })),
        ),
    ] {
        let (status, err) = post(&router, path, &operator, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{path}: {err}");
        assert_eq!(err["error"], "connector_disconnected");
    }

    // Disconnect JumpCloud -> removes sealed key & stops future runs while keeping earlier runs.
    let (status, disconnected) = post(
        &router,
        "/api/connectors/jumpcloud/disconnect",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["connection"], Value::Null);
    assert_eq!(disconnected["health"], "not_configured");
    assert!(
        disconnected["latestRun"].is_object(),
        "earlier runs and receipts must remain readable after disconnect"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jumpcloud_connections WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'jumpcloud_disconnected'",
            &workspace
        )
        .await,
        1
    );
    let (status, _) = post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!schedule::run_once(&pool, &config).await.unwrap());
}

/// Every JumpCloud route requires an operator of the configured workspace: unauthenticated gets
/// 401, Reviewer/Tester/Participant get 403 `role_not_allowed`, and another workspace's operator
/// sees `configured: false` on GET and byte-identical 404 responses on every write route.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn permission_boundaries_and_cross_workspace_isolation() {
    let pool = database().await;
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let fake = FakeJumpCloud::start().await;
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(&owner, fake.origin.clone(), fake.origin.clone(), key_file);
    let with_jc = app(&pool, None).layer(Extension(config));
    let without_jc = app(&pool, None);

    let owner_op = sign_in(&pool, &with_jc, &owner, "priya", Role::Operator).await;
    let (status, _) = post(
        &with_jc,
        "/api/connectors/jumpcloud/connect",
        &owner_op,
        Some(json!({ "orgId": ORG_ID })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let routes: [(Method, &str, Option<Value>); 6] = [
        (Method::GET, "/api/connectors/jumpcloud", None),
        (
            Method::POST,
            "/api/connectors/jumpcloud/connect",
            Some(json!({})),
        ),
        (Method::POST, "/api/connectors/jumpcloud/verify", None),
        (Method::POST, "/api/connectors/jumpcloud/runs", None),
        (
            Method::POST,
            "/api/connectors/jumpcloud/schedule",
            Some(json!({ "intervalHours": 6, "enabled": true })),
        ),
        (Method::POST, "/api/connectors/jumpcloud/disconnect", None),
    ];

    // 1. Unauthenticated -> 401 on every route.
    for (method, path, body) in &routes {
        let (status, _) = send_raw(&with_jc, method.clone(), path, None, body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }

    // 2. Reviewer, Tester and Participant -> 403 role_not_allowed on every route.
    for (member_id, role) in [
        ("rev", Role::Reviewer),
        ("tst", Role::Tester),
        ("par", Role::Participant),
    ] {
        let cookie = sign_in(&pool, &with_jc, &owner, member_id, role).await;
        for (method, path, body) in &routes {
            let (status, bytes) =
                send_raw(&with_jc, method.clone(), path, Some(&cookie), body.clone()).await;
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{role:?} {method} {path}: {body}"
            );
            assert_eq!(
                body["error"], "role_not_allowed",
                "{role:?} {method} {path}"
            );
        }
    }

    // 3. Another workspace's operator sees configured: false on GET and byte-identical 404s on
    //    every write route compared to a deployment with no JumpCloud config at all.
    let other_op = sign_in(&pool, &with_jc, &other, "omar", Role::Operator).await;
    let (status, seen) = get(&with_jc, "/api/connectors/jumpcloud", &other_op).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(seen["configured"], false);
    assert_eq!(seen["connection"], Value::Null);
    assert_eq!(seen["latestRun"], Value::Null);

    for (method, path, body) in &routes[1..] {
        let resp_configured = send_raw(
            &with_jc,
            method.clone(),
            path,
            Some(&other_op),
            body.clone(),
        )
        .await;
        let resp_unconfigured = send_raw(
            &without_jc,
            method.clone(),
            path,
            Some(&other_op),
            body.clone(),
        )
        .await;
        assert_eq!(
            resp_configured.0,
            StatusCode::NOT_FOUND,
            "cross-workspace {method} {path}"
        );
        assert_eq!(
            resp_configured, resp_unconfigured,
            "cross-workspace {method} {path} must be byte-identical to unconfigured 404"
        );
    }

    // Owner workspace's connection is untouched.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jumpcloud_connections WHERE workspace_id = $1",
            &owner
        )
        .await,
        1
    );
}
