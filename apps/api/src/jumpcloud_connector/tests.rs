//! Router-driving integration tests for the JumpCloud connector against a disposable PostgreSQL
//! database and a synthetic JumpCloud HTTP server. No test calls a live JumpCloud tenant.

use std::time::Duration;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    rules::{
        ADMIN_MFA, DIRECTORY_INSIGHTS_ENABLED, DISK_ENCRYPTION, LEAVERS_SUSPENDED, Receipt,
        USERS_MFA_CONFIGURED,
    },
    schedule::{self, RunError},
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
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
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
        sources: Vec::new(),
        conflicts: Vec::new(),
    };
    hr_roster::record(&mut tx, workspace, Provider::Rippling, &roster)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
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
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

/// Full provider (MSP) tenant flow: connect with `x-org-id` + `providerId`, verify, configure
/// `leaver_grace_days` via test settings, seed HR people roster, run all five checks, export and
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
        fake.insights_origin.clone(),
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
    let (status, _) = put(
        &router,
        "/api/test-catalog/jumpcloud.disk-encryption/settings/max_days_since_last_checkin",
        &operator,
        json!({ "state": "operator", "value": { "kind": "days", "days": 7 } }),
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

    // Run all five critical tests.
    let (status, ran) = post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{ran}");
    assert_eq!(ran["latestRun"]["trigger"], "manual");
    assert_eq!(ran["latestRun"]["complete"], true);
    assert_eq!(ran["latestRun"]["failure"], Value::Null);
    let scopes = ran["scopes"].as_array().unwrap();
    assert_eq!(scopes.len(), 6, "expected 6 JumpCloud scopes: {scopes:?}");
    for scope in scopes {
        assert_eq!(
            scope["granted"], true,
            "all six scopes should be granted: {scope}"
        );
    }
    let seen_by_path = fake.seen_org_headers_by_path();
    let provider_admin_path = format!("/api/v2/providers/{PROVIDER_ID}/administrators");
    let mut saw_provider_admins = false;
    for (path, header) in &seen_by_path {
        if path == &provider_admin_path {
            saw_provider_admins = true;
            assert_eq!(
                *header, None,
                "provider administrators route must NOT carry x-org-id"
            );
        } else {
            assert_eq!(
                header.as_deref(),
                Some(ORG_ID),
                "MSP x-org-id header must accompany org-scoped request {path}"
            );
        }
    }
    assert!(
        saw_provider_admins,
        "provider administrators endpoint should have been called"
    );
    assert!(
        fake.hits().iter().all(|hit| !hit.contains("fdekey")),
        "JumpCloud must NEVER request /fdekey recovery keys"
    );
    assert!(
        fake.insights_hits()
            .iter()
            .any(|hit| hit == "/insights/directory/v1/events/count"),
        "Directory Insights probe must target insights_origin"
    );
    assert!(
        fake.api_hits()
            .iter()
            .all(|hit| !hit.starts_with("/insights/")),
        "Directory Insights requests must never hit api_origin"
    );

    let checks = ran["latestRun"]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 5);
    for (idx, rule_id) in [
        ADMIN_MFA.id,
        USERS_MFA_CONFIGURED.id,
        LEAVERS_SUSPENDED.id,
        DIRECTORY_INSIGHTS_ENABLED.id,
        DISK_ENCRYPTION.id,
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
        fake.insights_origin.clone(),
        key_file,
    );
    let router = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

    // Multi-org administrator omitting orgId is told x-org-id is required.
    fake.set(
        "/api/organizations?limit=100&skip=0&sort=_id",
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
    assert_eq!(
        ran["latestRun"]["complete"], true,
        "healthy single-org run without HR roster must mark jumpcloud_runs.complete = true"
    );
    let checks = ran["latestRun"]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 5);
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
    assert_eq!(checks[4]["ruleId"], DISK_ENCRYPTION.id);
    assert_eq!(
        checks[4]["outcome"], "insufficient_evidence",
        "unset max_days_since_last_checkin -> disk-encryption must be insufficient_evidence"
    );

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
/// `Revoked` health and every scope unknown. A refused computer list keeps the last whole one.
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
        fake.insights_origin.clone(),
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

    let (status, _) = put(
        &router,
        "/api/test-catalog/jumpcloud.disk-encryption/settings/max_days_since_last_checkin",
        &operator,
        json!({ "state": "operator", "value": { "kind": "days", "days": 7 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Missing users.readonly (403) + Directory Insights off with HTTP 402 + System Insights HTTP 402.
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
        "/api/systemusers?limit=100&skip=0&sort=_id",
        Reply::status(StatusCode::FORBIDDEN),
    );
    fake.set(
        "/insights/directory/v1/events/count",
        Reply::status(StatusCode::PAYMENT_REQUIRED),
    );
    fake.set(
        "/api/v2/systeminsights/disk_encryption?limit=10000&skip=0&sort=system_id,name,uuid",
        Reply::status(StatusCode::PAYMENT_REQUIRED),
    );
    fake.set(
        "/api/v2/systeminsights/bitlocker_info?limit=10000&skip=0&sort=system_id,device_id,drive_letter,persistent_volume_id",
        Reply::status(StatusCode::PAYMENT_REQUIRED),
    );

    let (status, ran) = post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{ran}");
    assert_eq!(ran["latestRun"]["complete"], false);
    let scopes = ran["scopes"].as_array().unwrap();
    let users_scope = scopes
        .iter()
        .find(|s| s["scope"] == "users.readonly")
        .unwrap();
    let di_scope = scopes
        .iter()
        .find(|s| s["scope"] == "directoryinsights.readonly")
        .unwrap();
    let si_scope = scopes
        .iter()
        .find(|s| s["scope"] == "systeminsights.readonly")
        .unwrap();
    assert_eq!(users_scope["granted"], false);
    assert_eq!(
        di_scope["granted"],
        Value::Null,
        "HTTP 402 must not mark directoryinsights.readonly as missing"
    );
    assert_eq!(
        si_scope["granted"],
        Value::Null,
        "HTTP 402 must not mark systeminsights.readonly as missing"
    );
    assert_eq!(
        ran["latestRun"]["receipt"]["inputs"]["missingScopes"],
        json!(["users.readonly"])
    );
    let checks = ran["latestRun"]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 5);
    assert_eq!(checks[1]["outcome"], "insufficient_evidence");
    assert_eq!(checks[3]["outcome"], "failed");
    assert_eq!(checks[4]["outcome"], "insufficient_evidence");
    assert_eq!(
        ran["latestRun"]["receipt"]["assessment"]["directoryInsights"]["coverageReasons"],
        json!(["out_of_licence"])
    );
    assert_eq!(
        ran["latestRun"]["receipt"]["assessment"]["diskEncryption"]["coverageReasons"],
        json!(["out_of_licence"])
    );

    // 2. A refused computer list (HTTP 403) keeps the last whole one, marked incomplete. Only a whole
    //    read without computers removes it, and a refusal after that adds none.
    let refused = || Reply::status(StatusCode::FORBIDDEN);
    let none = Reply::ok(json!({ "totalCount": 0, "results": [] }));
    //    Among the assets, the devices then stop being active, and their listing counts only while
    //    the latest read was whole.
    for (reply, stored, active, whole) in [
        (refused(), Some((false, 3)), 3, false),
        (none, None, 0, true),
        (refused(), None, 0, false),
    ] {
        fake.set("/api/systems?limit=100&skip=0&sort=_id", reply);
        let (status, ran) = post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
        assert_eq!(status, StatusCode::OK, "{ran}");
        let roster: Option<(bool, i32)> = sqlx::query_as(
            "SELECT complete, jsonb_array_length(roster->'devices') FROM device_rosters
             WHERE workspace_id = $1 AND provider = 'jumpcloud'",
        )
        .bind(&workspace)
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert_eq!(roster, stored, "{ran}");
        assert_eq!(ran["listsComputers"], stored.is_some(), "{ran}");
        let assets: (i64, bool) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM assets WHERE workspace_id = $1 AND kind = 'device'
                       AND provider = 'jumpcloud' AND state = 'active'), complete
             FROM asset_syncs
             WHERE workspace_id = $1 AND kind = 'device' AND provider = 'jumpcloud'",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(assets, (active, whole), "{ran}");
    }

    // 3. Reset API key (HTTP 401): verify returns 409 jumpcloud_api_key_refused + Revoked health,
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
    let config = Config::fixture(
        &owner,
        fake.origin.clone(),
        fake.insights_origin.clone(),
        key_file,
    );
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

/// Disconnecting or reconnecting while `POST /api/connectors/jumpcloud/runs`, `verify`, or
/// `schedule::run_once` is paused at JumpCloud prevents the stale in-flight call from writing
/// checks, `jumpcloud_runs`, org names, health events, or `access_events`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn connection_fence_blocks_stale_in_flight_run_verify_and_schedule_on_disconnect_and_reconnect()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJumpCloud::start().await;
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        fake.insights_origin.clone(),
        key_file,
    );
    let router = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

    // 1. Disconnect while POST /api/connectors/jumpcloud/runs is paused at JumpCloud -> 404, no writes.
    let (status, _) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({ "orgId": ORG_ID })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let hold = fake.arm_hold("/api/organizations/");
    let run_task = tokio::spawn({
        let (router, operator) = (router.clone(), operator.clone());
        async move { post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await }
    });
    tokio::time::timeout(Duration::from_secs(5), hold.reached.notified())
        .await
        .expect("run_now reached JumpCloud");
    let (status, _) = post(
        &router,
        "/api/connectors/jumpcloud/disconnect",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let health_after_disc = count(
        &pool,
        "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'jumpcloud'",
        &workspace,
    )
    .await;
    hold.release.notify_one();
    let (status, _) = run_task.await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM checks WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jumpcloud_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'jumpcloud_collected'",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'jumpcloud'",
            &workspace
        )
        .await,
        health_after_disc
    );

    // 2. Reconnect (replacing the connection and advancing claim_fence) while run_now is held -> 404, no writes.
    let (status, _) = post(
        &router,
        "/api/connectors/inventory/jumpcloud/reconnect",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({ "orgId": ORG_ID })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let hold_reconnect = fake.arm_hold("/api/systemusers");
    let run_task = tokio::spawn({
        let (router, operator) = (router.clone(), operator.clone());
        async move { post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await }
    });
    tokio::time::timeout(Duration::from_secs(5), hold_reconnect.reached.notified())
        .await
        .expect("run_now reached systemusers");
    let (status, _) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({ "orgId": ORG_ID })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let health_after_reconn = count(
        &pool,
        "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'jumpcloud'",
        &workspace,
    )
    .await;
    hold_reconnect.release.notify_one();
    let (status, _) = run_task.await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM checks WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jumpcloud_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'jumpcloud_collected'",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'jumpcloud'",
            &workspace
        )
        .await,
        health_after_reconn
    );

    // 3. Reconnect while `verify` is held prevents stale org_name or stale 401 Revoked from landing.
    fake.set_sequence(
        &format!("/api/organizations/{ORG_ID}"),
        vec![
            Reply::ok(json!({
                "_id": ORG_ID,
                "displayName": "Fresh Reconnected Org",
                "settings": { "requireAdminMFA": true }
            })),
            Reply::ok(json!({
                "_id": ORG_ID,
                "displayName": "Stale Verify Org",
                "settings": { "requireAdminMFA": true }
            })),
        ],
    );
    let hold_verify = fake.arm_hold("/api/organizations/");
    let verify_task = tokio::spawn({
        let (router, operator) = (router.clone(), operator.clone());
        async move { post(&router, "/api/connectors/jumpcloud/verify", &operator, None).await }
    });
    tokio::time::timeout(Duration::from_secs(5), hold_verify.reached.notified())
        .await
        .expect("verify reached JumpCloud");
    let (status, reconnected) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({ "orgId": ORG_ID })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(
        reconnected["connection"]["orgName"],
        "Fresh Reconnected Org"
    );
    hold_verify.release.notify_one();
    let (status, _) = verify_task.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let org_name: String =
        sqlx::query_scalar("SELECT org_name FROM jumpcloud_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(org_name, "Fresh Reconnected Org");

    // 3b. Stale 401 from an in-flight verify must not mark a freshly reconnected connection Revoked.
    fake.set_sequence(
        &format!("/api/organizations/{ORG_ID}"),
        vec![
            Reply::ok(json!({
                "_id": ORG_ID,
                "displayName": "Fresh Rotated Org",
                "settings": { "requireAdminMFA": true }
            })),
            Reply::status(StatusCode::UNAUTHORIZED),
        ],
    );
    let hold_verify_401 = fake.arm_hold("/api/organizations/");
    let verify_401_task = tokio::spawn({
        let (router, operator) = (router.clone(), operator.clone());
        async move { post(&router, "/api/connectors/jumpcloud/verify", &operator, None).await }
    });
    tokio::time::timeout(Duration::from_secs(5), hold_verify_401.reached.notified())
        .await
        .expect("verify 401 reached JumpCloud");
    let (status, _) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({ "orgId": ORG_ID })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let health_before_stale_401 = count(
        &pool,
        "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'jumpcloud'",
        &workspace,
    )
    .await;
    hold_verify_401.release.notify_one();
    let (status, err) = verify_401_task.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "jumpcloud_api_key_refused");
    let (_, after_stale_401) = get(&router, "/api/connectors/jumpcloud", &operator).await;
    assert_eq!(
        after_stale_401["health"], "verified",
        "stale 401 verify must not flip fresh connection health to revoked"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'jumpcloud'",
            &workspace,
        )
        .await,
        health_before_stale_401
    );

    // 4. Disconnect while `schedule::run_once` is held returns NotConnected and writes nothing.
    fake.install_passing_fixture();
    let (status, _) = post(
        &router,
        "/api/connectors/jumpcloud/schedule",
        &operator,
        Some(json!({ "intervalHours": 6, "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let hold_sched = fake.arm_hold("/api/organizations/");
    let sched_task = tokio::spawn({
        let (pool, config, workspace) = (pool.clone(), config.clone(), workspace.clone());
        async move { schedule::run_once(&pool, &config, &workspace).await }
    });
    tokio::time::timeout(Duration::from_secs(5), hold_sched.reached.notified())
        .await
        .expect("schedule::run_once reached JumpCloud");
    let (status, _) = post(
        &router,
        "/api/connectors/jumpcloud/disconnect",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let health_before = count(
        &pool,
        "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'jumpcloud'",
        &workspace,
    )
    .await;
    hold_sched.release.notify_one();
    assert_eq!(sched_task.await.unwrap(), Err(RunError::NotConnected));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM checks WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jumpcloud_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1 AND provider = 'jumpcloud'",
            &workspace
        )
        .await,
        health_before
    );
}

/// Manual `run_now` and scheduled `schedule::run_once` share the same `lease_until` and advancing
/// `claim_fence`: overlapping runs are refused while `running: true` is visible, and an outlived
/// run cannot record or release a newer claim's lease after `claim_fence` advances.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn manual_and_scheduled_runs_coordinate_lease_and_claim_fence() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJumpCloud::start().await;
    let (_dir, key_file) = write_key_file(SYNTHETIC_API_KEY);
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        fake.insights_origin.clone(),
        key_file,
    );
    let router = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

    let (status, _) = post(
        &router,
        "/api/connectors/jumpcloud/connect",
        &operator,
        Some(json!({ "orgId": ORG_ID, "intervalHours": 6, "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Manual run holds lease, exposes `running: true`, blocks concurrent manual AND scheduled runs.
    let hold_manual = fake.arm_hold("/api/organizations/");
    let manual_task = tokio::spawn({
        let (router, operator) = (router.clone(), operator.clone());
        async move { post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await }
    });
    tokio::time::timeout(Duration::from_secs(5), hold_manual.reached.notified())
        .await
        .expect("manual run reached JumpCloud");

    let (status, mid_view) = get(&router, "/api/connectors/jumpcloud", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        mid_view["connection"]["running"], true,
        "manual run must surface running: true while holding lease"
    );

    let (status, conflict) = post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "jumpcloud_run_in_progress");

    let due_before: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT next_due_at FROM jumpcloud_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        !schedule::run_once(&pool, &config, &workspace)
            .await
            .unwrap(),
        "scheduled run must not claim while manual run holds lease"
    );
    let due_after: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT next_due_at FROM jumpcloud_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(due_after, due_before);

    hold_manual.release.notify_one();
    let (status, finished) = manual_task.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{finished}");
    assert_eq!(finished["connection"]["running"], false);

    // 2. Scheduled run holds lease and blocks concurrent manual run with 409 jumpcloud_run_in_progress.
    sqlx::query(
        "UPDATE jumpcloud_connections
         SET next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let hold_sched = fake.arm_hold("/api/organizations/");
    let sched_task = tokio::spawn({
        let (pool, config, workspace) = (pool.clone(), config.clone(), workspace.clone());
        async move { schedule::run_once(&pool, &config, &workspace).await }
    });
    tokio::time::timeout(Duration::from_secs(5), hold_sched.reached.notified())
        .await
        .expect("scheduled run reached JumpCloud");

    let (status, mid_sched) = get(&router, "/api/connectors/jumpcloud", &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mid_sched["connection"]["running"], true);
    let (status, conflict) = post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "jumpcloud_run_in_progress");

    hold_sched.release.notify_one();
    assert!(sched_task.await.unwrap().unwrap());

    // 3. Stale run whose lease expires before a newer claim cannot record or clear the newer lease.
    let hold_stale = fake.arm_hold("/api/systemusers");
    let stale_task = tokio::spawn({
        let (router, operator) = (router.clone(), operator.clone());
        async move { post(&router, "/api/connectors/jumpcloud/runs", &operator, None).await }
    });
    tokio::time::timeout(Duration::from_secs(5), hold_stale.reached.notified())
        .await
        .expect("stale run reached systemusers");
    let fence_before: i64 =
        sqlx::query_scalar("SELECT claim_fence FROM jumpcloud_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();

    // Expire the stale run's lease and start a newer scheduled run that pauses at systemusers too.
    sqlx::query(
        "UPDATE jumpcloud_connections
         SET lease_until = statement_timestamp() - interval '1 second',
             next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    fake.set(
        &format!("/api/organizations/{ORG_ID}"),
        Reply::ok(json!({
            "_id": ORG_ID,
            "displayName": "Newer Claim Org",
            "settings": {
                "requireAdminMFA": true,
                "features": { "directoryInsights": { "enabled": true } }
            }
        })),
    );
    let hold_newer = fake.arm_hold("/api/systemusers");
    let newer_task = tokio::spawn({
        let (pool, config, workspace) = (pool.clone(), config.clone(), workspace.clone());
        async move { schedule::run_once(&pool, &config, &workspace).await }
    });
    tokio::time::timeout(Duration::from_secs(5), hold_newer.reached.notified())
        .await
        .expect("newer scheduled run reached systemusers");
    let fence_after: i64 =
        sqlx::query_scalar("SELECT claim_fence FROM jumpcloud_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        fence_after > fence_before,
        "claim_due must advance claim_fence ({fence_before} -> {fence_after})"
    );

    let runs_before = count(
        &pool,
        "SELECT count(*) FROM jumpcloud_runs WHERE workspace_id = $1",
        &workspace,
    )
    .await;
    let checks_before = count(
        &pool,
        "SELECT count(*) FROM checks WHERE workspace_id = $1",
        &workspace,
    )
    .await;
    let collected_before = count(
        &pool,
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'jumpcloud_collected'",
        &workspace,
    )
    .await;

    // Release the stale run FIRST: it must return 404, write nothing, and leave the newer lease held.
    hold_stale.release.notify_one();
    let (status, _) = stale_task.await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jumpcloud_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        runs_before
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM checks WHERE workspace_id = $1",
            &workspace
        )
        .await,
        checks_before
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'jumpcloud_collected'",
            &workspace
        )
        .await,
        collected_before
    );
    let (_, still_running) = get(&router, "/api/connectors/jumpcloud", &operator).await;
    assert_eq!(
        still_running["connection"]["running"], true,
        "stale run must not clear the newer claim's lease"
    );

    // Release the newer scheduled run: it records cleanly and releases its own lease.
    hold_newer.release.notify_one();
    assert!(newer_task.await.unwrap().unwrap());
    let (_, after_newer) = get(&router, "/api/connectors/jumpcloud", &operator).await;
    assert_eq!(after_newer["connection"]["orgName"], "Newer Claim Org");
    assert_eq!(after_newer["connection"]["running"], false);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jumpcloud_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        runs_before + 1
    );
}
