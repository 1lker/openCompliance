//! KnowBe4 router and database integration tests against a disposable PostgreSQL database and a
//! synthetic local KnowBe4 Reporting API server. No test calls a live KnowBe4 server.

use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::Utc;
use open_compliance_connectors::hr_roster;
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, claim_due, deadline,
    rules::{EXCLUDED_EMAILS, ONBOARDING_GRACE_DAYS, Outcome, RULE, Receipt, TRAINING_WINDOW_DAYS},
    run_scheduled,
    test_support::{
        ACCOUNT_PATH, API_KEY, ENROLLMENTS_FIRST_PAGE, FakeKnowBe4, Page, complete_roster,
        incomplete_roster, northwind_roster, secret_file,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::{Provider, portable},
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

async fn recorded_knowbe4_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM knowbe4_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM knowbe4_check_schedules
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
    panic!("the KnowBe4 run did not record");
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

async fn knowbe4_coverage_test(deployment: &Router, cookie: &str) -> Value {
    let (status, coverage) = get(deployment, "/api/connector-coverage", cookie).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let connector = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "knowbe4")
        .expect("knowbe4 missing from connector coverage");
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == RULE.id)
        .expect("knowbe4-training-completion missing from connector coverage")
        .clone()
}

async fn seed_hr_roster(pool: &PgPool, workspace: &str, recorded: &hr_roster::Recorded) {
    let mut tx = pool.begin().await.unwrap();
    hr_roster::record(&mut tx, workspace, recorded.provider, &recorded.roster)
        .await
        .unwrap();
    tx.commit().await.unwrap();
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
fn setup_doc_documents_reporting_api_endpoints_regions_and_settings() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&path).expect("docs/connector-setup.md readable");
    let start = doc
        .find("## KnowBe4 setup")
        .expect("KnowBe4 setup section missing");
    let end = doc[start + 1..]
        .find("\n## ")
        .map(|offset| start + 1 + offset)
        .unwrap_or(doc.len());
    let section = &doc[start..end];

    for expected in [
        "Reporting API",
        "User Event API",
        "GET /v1/account",
        "GET /v1/users",
        "GET /v1/training/campaigns",
        "GET /v1/training/enrollments",
        "Platinum",
        "Diamond",
        "SAT Foundation",
        "SAT Advanced",
        "OPEN_COMPLIANCE_KNOWBE4_WORKSPACE",
        "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
        "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
        "https://us.api.knowbe4.com",
        "https://eu.api.knowbe4.com",
        "https://ca.api.knowbe4.com",
        "https://uk.api.knowbe4.com",
        "https://de.api.knowbe4.com",
        "trainingWindowDays",
        "onboardingGraceDays",
        "excludedEmails",
        "awareness-training",
    ] {
        assert!(
            section.contains(expected),
            "docs/connector-setup.md KnowBe4 section missing {expected:?}"
        );
    }
}

/// An HR roster feeds `hr_rosters`, KnowBe4 evaluates training completion against it using
/// operator test settings, the exported check replays offline to the same outcome, Connector
/// coverage marks it covered, and the check pins to the `awareness-training` starter control.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_hr_roster_to_knowbe4_passes_replays_covers_and_pins_to_awareness_training() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let now = Utc::now();

    let fake = FakeKnowBe4::start().await;
    fake.serve_all_completed(now);
    let (_dir, key_file) = secret_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), key_file);

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let (status, before_adopt) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before_adopt}");
    assert_eq!(
        before_adopt["starterControls"][0]["entryId"],
        "awareness-training"
    );

    let shipped = library::shipped().unwrap_or_else(|_| panic!("shipped starter library"));
    assert!(shipped.version >= 44);
    let (status, adopted) = post(
        &deployment,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "adopt-awareness-training",
            "libraryVersion": shipped.version,
            "packs": [{"framework": "iso-iec-27001", "edition": "2022"}],
            "entryIds": ["awareness-training"],
            "ownerMemberId": "priya",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let control_id = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .expect("awareness-training adoption should create a control")
        .to_owned();

    seed_hr_roster(&pool, &workspace, &northwind_roster(now)).await;

    for (key, value) in [
        (
            TRAINING_WINDOW_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 365}}),
        ),
        (
            ONBOARDING_GRACE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
        ),
        (
            EXCLUDED_EMAILS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["elena@northwind.example"]}}),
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
    let (status, running) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{running}");
    assert_eq!(running["running"], true);
    recorded_knowbe4_runs(&pool, &workspace, 1).await;

    // Strictly read-only GET requests were issued to KnowBe4.
    let methods = fake.methods();
    assert!(!methods.is_empty());
    assert!(
        methods.iter().all(|method| method == "GET"),
        "expected strictly GET requests, got {methods:?}"
    );

    let (status, connection) = get(&deployment, "/api/connectors/knowbe4", &operator).await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["configured"], true);
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["regionLabel"], "us");
    let scopes = connection["scopes"].as_array().unwrap();
    assert_eq!(scopes.len(), 4);
    assert!(scopes.iter().all(|scope| scope["granted"] == true));
    assert_eq!(connection["latestRun"]["outcome"], "passed");
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(connection["latestRun"]["assessment"]["inScope"], 4);
    assert_eq!(connection["latestRun"]["assessment"]["completed"], 3);
    assert_eq!(
        connection["latestRun"]["assessment"]["withinOnboardingGrace"],
        1
    );
    assert_eq!(connection["latestRun"]["assessment"]["excluded"], 1);
    assert_eq!(
        connection["latestRun"]["assessment"]["rosterSource"],
        "Rippling"
    );
    assert_eq!(
        connection["latestRun"]["assessment"]["rosterComplete"],
        true
    );
    let check_id = connection["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Offline replay via portable::verify_judged and stored DB receipt.
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    let stored_receipt: Value =
        sqlx::query_scalar("SELECT receipt FROM knowbe4_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt.clone()).unwrap();
    assert_eq!(receipt.replay_recorded(), Some(Outcome::Passed));

    let stored_record: Value = sqlx::query_scalar(
        "SELECT record FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&check_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Connector coverage counts this decided run as covered.
    let covered = knowbe4_coverage_test(&deployment, &operator).await;
    assert_eq!(covered["covers"], true, "{covered}");

    // Pin the check to the adopted awareness-training control.
    let (status, review) = get(
        &deployment,
        &format!("/api/checks/{check_id}/review"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let evidence_digest = review["evidenceRevisionDigest"].as_str().unwrap();
    let (status, link) = post(
        &deployment,
        &format!("/api/controls/{control_id}/evidence-links"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "expectedRevision": 1,
            "checkId": check_id,
            "evidenceRevisionDigest": evidence_digest,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link}");
    assert_eq!(link["link"]["result"], "passed");

    let (_, after_pin) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(after_pin["controls"][0]["controlId"], control_id.as_str());
    assert_eq!(after_pin["controls"][0]["checkId"], check_id.as_str());

    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'knowbe4_collected'",
            &workspace,
        )
        .await,
        1
    );

    let exported_text = String::from_utf8(bytes).unwrap();
    assert_no_secrets_leaked(
        &[
            connection.to_string(),
            exported_text,
            stored_receipt.to_string(),
            stored_record.to_string(),
        ],
        &[API_KEY],
    );
}

/// Overdue and not-enrolled active people fail the check, cancelled campaigns are ignored,
/// unmatched people on both sides are listed, and both portable export and DB receipt replay to
/// `failed`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mixed_standings_fail_list_unmatched_both_sides_replay_and_cover() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let now = Utc::now();

    let fake = FakeKnowBe4::start().await;
    fake.serve_northwind(now);
    let (_dir, key_file) = secret_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), key_file);

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    seed_hr_roster(&pool, &workspace, &northwind_roster(now)).await;

    for (key, value) in [
        (
            TRAINING_WINDOW_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 365}}),
        ),
        (
            ONBOARDING_GRACE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
        ),
        (
            EXCLUDED_EMAILS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["elena@northwind.example"]}}),
        ),
    ] {
        let (status, _) = put(
            &deployment,
            &format!("/api/test-catalog/{}/settings/{key}", RULE.id),
            &operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_knowbe4_runs(&pool, &workspace, 1).await;

    let (_, connection) = get(&deployment, "/api/connectors/knowbe4", &operator).await;
    let assessment = &connection["latestRun"]["assessment"];
    assert_eq!(connection["latestRun"]["outcome"], "failed");
    assert_eq!(assessment["completed"], 1);
    assert_eq!(assessment["withinOnboardingGrace"], 1);
    assert_eq!(assessment["overdue"], 1);
    assert_eq!(assessment["notEnrolled"], 1);
    assert_eq!(assessment["excluded"], 1);
    assert_eq!(assessment["cancelledCampaignsIgnored"], 1);

    let unmatched_hr = assessment["unmatchedRosterPeople"].as_array().unwrap();
    assert_eq!(unmatched_hr.len(), 1);
    assert_eq!(unmatched_hr[0]["workEmail"], "dev@northwind.example");

    let unmatched_kb4 = assessment["unmatchedKnowbe4Users"].as_array().unwrap();
    assert_eq!(unmatched_kb4.len(), 1);
    assert_eq!(unmatched_kb4[0]["email"], "frank@northwind.example");
    assert_eq!(unmatched_kb4[0]["hrRosterStatus"], "leaver");

    let check_id = connection["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");

    let stored_receipt: Value =
        sqlx::query_scalar("SELECT receipt FROM knowbe4_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt).unwrap();
    assert_eq!(receipt.replay_recorded(), Some(Outcome::Failed));

    assert_eq!(
        knowbe4_coverage_test(&deployment, &operator).await["covers"],
        true
    );
}

/// Missing or incomplete HR rosters, unset settings, invalid setting values, plan-excluded 403,
/// and 401 auth errors record insufficient evidence (never a pass), replay offline, and do not
/// count as covered.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn missing_roster_unset_settings_validation_and_provider_errors_are_insufficient_evidence() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let now = Utc::now();

    let fake = FakeKnowBe4::start().await;
    fake.serve_all_completed(now);
    let (_dir, key_file) = secret_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), key_file);

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // Setting validation: training_window_days rejects 0; onboarding_grace_days accepts 0;
    // excluded_emails rejects invalid email and accepts state "none".
    let window_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, TRAINING_WINDOW_DAYS.key
    );
    let grace_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, ONBOARDING_GRACE_DAYS.key
    );
    let excluded_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, EXCLUDED_EMAILS.key
    );

    let (status, _) = put(
        &deployment,
        &window_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = put(
        &deployment,
        &excluded_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "names", "names": ["not-an-email"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    for (path, body) in [
        (
            window_path.as_str(),
            json!({"state": "operator", "value": {"kind": "days", "days": 365}}),
        ),
        (
            grace_path.as_str(),
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (excluded_path.as_str(), json!({"state": "none"})),
    ] {
        let (status, saved) = put(&deployment, path, &operator, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {saved}");
    }

    // Run 1: no HR roster -> insufficient_evidence, KnowBe4 health still verified, not covered.
    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_knowbe4_runs(&pool, &workspace, 1).await;

    let (_, no_roster) = get(&deployment, "/api/connectors/knowbe4", &operator).await;
    assert_eq!(no_roster["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        no_roster["latestRun"]["assessment"]["rosterSource"],
        Value::Null
    );
    assert_eq!(
        no_roster["latestRun"]["assessment"]["rosterComplete"],
        false
    );
    assert_eq!(no_roster["health"], "verified");
    let no_roster_check = no_roster["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, no_roster_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
    assert_eq!(
        knowbe4_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // Seed complete HR roster, then clear training_window_days -> SettingNotSet.
    seed_hr_roster(&pool, &workspace, &northwind_roster(now)).await;
    let (status, _) = put(
        &deployment,
        &window_path,
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = put(
        &deployment,
        &grace_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = put(
        &deployment,
        &excluded_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "names", "names": ["elena@northwind.example"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Run 2: unset training_window_days -> insufficient_evidence naming trainingWindowDays.
    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_knowbe4_runs(&pool, &workspace, 2).await;

    let (_, unset) = get(&deployment, "/api/connectors/knowbe4", &operator).await;
    assert_eq!(unset["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        unset["latestRun"]["assessment"]["missingParameters"],
        json!(["trainingWindowDays"])
    );
    assert_eq!(
        unset["latestRun"]["assessment"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(unset["health"], "verified");
    let run2_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM knowbe4_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(run2_complete);
    let unset_check = unset["latestRun"]["checkId"].as_str().unwrap();
    let (status, check_detail) = get(
        &deployment,
        &format!("/api/checks/{unset_check}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check_detail}");
    assert_eq!(
        check_detail["check"]["source"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        check_detail["check"]["source"]["unsetSettings"],
        json!([TRAINING_WINDOW_DAYS.label])
    );
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, unset_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
    assert_eq!(
        knowbe4_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // Run 3: incomplete HR roster -> insufficient_evidence, health remains verified.
    let (status, _) = put(
        &deployment,
        &window_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 365}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    seed_hr_roster(
        &pool,
        &workspace,
        &incomplete_roster(Provider::Rippling, now),
    )
    .await;
    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_knowbe4_runs(&pool, &workspace, 3).await;

    let (_, incomplete) = get(&deployment, "/api/connectors/knowbe4", &operator).await;
    assert_eq!(incomplete["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        incomplete["latestRun"]["assessment"]["rosterSource"],
        "Rippling"
    );
    assert_eq!(
        incomplete["latestRun"]["assessment"]["rosterComplete"],
        false
    );
    assert_eq!(incomplete["health"], "verified");

    // Run 4: 403 out-of-licence -> degraded health, out_of_licence coverage reason.
    seed_hr_roster(&pool, &workspace, &northwind_roster(now)).await;
    fake.set(
        ACCOUNT_PATH,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "message": "Reporting API requires Platinum or Diamond subscription plan" }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_knowbe4_runs(&pool, &workspace, 4).await;

    let (_, licence) = get(&deployment, "/api/connectors/knowbe4", &operator).await;
    assert_eq!(licence["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(licence["health"], "degraded");
    assert_eq!(
        licence["latestRun"]["assessment"]["sourceError"],
        "out_of_licence"
    );
    assert_eq!(
        licence["latestRun"]["assessment"]["coverageReasons"],
        json!(["out_of_licence"])
    );

    // Run 5: 401 unauthorized -> revoked health, source_unavailable (never missing_permission).
    fake.set(ACCOUNT_PATH, vec![Page::status(StatusCode::UNAUTHORIZED)]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_knowbe4_runs(&pool, &workspace, 5).await;

    let (_, revoked) = get(&deployment, "/api/connectors/knowbe4", &operator).await;
    assert_eq!(revoked["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(revoked["health"], "revoked");
    assert_eq!(
        revoked["latestRun"]["assessment"]["coverageReasons"],
        json!(["source_unavailable"])
    );
    let revoked_check = revoked["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, revoked_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");

    // Run 6: 403 access denied on /v1/account -> only /v1/account refused; uncalled scopes null.
    fake.set(
        ACCOUNT_PATH,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "message": "Access denied" }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_knowbe4_runs(&pool, &workspace, 6).await;

    let (_, account_denied) = get(&deployment, "/api/connectors/knowbe4", &operator).await;
    assert_eq!(account_denied["health"], "degraded");
    assert_eq!(
        account_denied["latestRun"]["assessment"]["sourceError"],
        "access_denied"
    );
    assert_eq!(
        account_denied["latestRun"]["assessment"]["coverageReasons"],
        json!(["missing_permission"])
    );
    let account_scopes: Vec<Option<bool>> = account_denied["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|scope| scope["granted"].as_bool())
        .collect();
    assert_eq!(account_scopes, vec![Some(false), None, None, None]);

    // Run 7: 403 access denied on /v1/training/enrollments -> earlier three endpoints granted,
    // only /v1/training/enrollments marked refused.
    fake.serve_all_completed(now);
    fake.set(
        ENROLLMENTS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "message": "Access denied" }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_knowbe4_runs(&pool, &workspace, 7).await;

    let (_, enrollments_denied) = get(&deployment, "/api/connectors/knowbe4", &operator).await;
    assert_eq!(enrollments_denied["health"], "degraded");
    assert_eq!(
        enrollments_denied["latestRun"]["assessment"]["sourceError"],
        "access_denied"
    );
    assert_eq!(
        enrollments_denied["latestRun"]["assessment"]["coverageReasons"],
        json!(["missing_permission"])
    );
    let enrollment_scopes: Vec<Option<bool>> = enrollments_denied["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|scope| scope["granted"].as_bool())
        .collect();
    assert_eq!(
        enrollment_scopes,
        vec![Some(true), Some(true), Some(true), Some(false)]
    );
}

/// Non-operators get 403, mismatched members get 403, another workspace sees an unconfigured
/// connection and byte-identical 404 responses, lease conflicts return 409, disconnecting stops
/// runs while preserving history, and an unreadable API key file marks health revoked with zero
/// secret leakage.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn permissions_cross_workspace_schedule_disconnect_lease_conflict_and_secret_redaction() {
    let pool = pool().await;
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let now = Utc::now();

    let fake = FakeKnowBe4::start().await;
    fake.serve_all_completed(now);
    let (_dir, key_path) = secret_file();
    let config = Config::fixture(&owner, fake.origin.clone(), key_path.clone());

    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let unconfigured = app(&pool, None);

    let priya = sign_in(&pool, &deployment, &owner, "priya", Role::Operator).await;
    let rahul = sign_in(&pool, &deployment, &owner, "rahul", Role::Reviewer).await;
    let tomas = sign_in(&pool, &deployment, &owner, "tomas", Role::Tester).await;
    let ines = sign_in(&pool, &deployment, &owner, "ines", Role::Participant).await;
    let omar = sign_in(&pool, &deployment, &other, "omar", Role::Operator).await;

    // Non-operator roles receive 403 on all three KnowBe4 routes before hitting KnowBe4.
    for (member, cookie) in [("rahul", &rahul), ("tomas", &tomas), ("ines", &ines)] {
        let (status, _) = get(&deployment, "/api/connectors/knowbe4", cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} GET");
        let (status, _) = post(
            &deployment,
            "/api/connectors/knowbe4/runs",
            cookie,
            json!({"workspaceId": owner, "memberId": member}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} POST /runs");
        let (status, _) = post(
            &deployment,
            "/api/connectors/knowbe4/schedule",
            cookie,
            json!({"workspaceId": owner, "memberId": member, "intervalHours": 24, "enabled": true}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} POST /schedule");
    }
    assert!(fake.uris().is_empty());

    // Mismatched memberId is refused with 403.
    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &priya,
        json!({"workspaceId": owner, "memberId": "someone-else"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another workspace reads identically to unconfigured and receives byte-identical 404 on writes.
    let (status, other_read) = get(&deployment, "/api/connectors/knowbe4", &omar).await;
    let (u_status, unconf_read) = get(&unconfigured, "/api/connectors/knowbe4", &omar).await;
    assert_eq!((status, u_status), (StatusCode::OK, StatusCode::OK));
    assert_eq!(other_read, unconf_read);
    assert_eq!(other_read["configured"], false);

    let omar_run = json!({"workspaceId": other, "memberId": "omar"});
    let other_run_resp = post_raw(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &omar,
        omar_run.clone(),
    )
    .await;
    let unconf_run_resp = post_raw(
        &unconfigured,
        "/api/connectors/knowbe4/runs",
        &omar,
        omar_run,
    )
    .await;
    assert_eq!(other_run_resp.0, StatusCode::NOT_FOUND);
    assert_eq!(other_run_resp, unconf_run_resp);

    let omar_sched = json!({
        "workspaceId": other,
        "memberId": "omar",
        "intervalHours": 24,
        "enabled": true
    });
    let other_sched_resp = post_raw(
        &deployment,
        "/api/connectors/knowbe4/schedule",
        &omar,
        omar_sched.clone(),
    )
    .await;
    let unconf_sched_resp = post_raw(
        &unconfigured,
        "/api/connectors/knowbe4/schedule",
        &omar,
        omar_sched,
    )
    .await;
    assert_eq!(other_sched_resp.0, StatusCode::NOT_FOUND);
    assert_eq!(other_sched_resp, unconf_sched_resp);

    // Schedule validation: 0 and 169 rejected with 400; 24 enabled succeeds and logs Activity event.
    for bad_hours in [0, 169] {
        let (status, body) = post(
            &deployment,
            "/api/connectors/knowbe4/schedule",
            &priya,
            json!({
                "workspaceId": owner,
                "memberId": "priya",
                "intervalHours": bad_hours,
                "enabled": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_schedule_interval");
    }

    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/knowbe4/schedule",
        &priya,
        json!({
            "workspaceId": owner,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scheduled}");
    assert_eq!(scheduled["schedule"]["enabled"], true);
    assert_eq!(scheduled["schedule"]["intervalHours"], 24);
    assert!(!scheduled["nextRunAt"].is_null());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'knowbe4_schedule_configured'",
            &owner,
        )
        .await,
        1
    );

    // Active lease conflict returns 409 knowbe4_run_in_progress.
    sqlx::query(
        "UPDATE knowbe4_check_schedules
         SET lease_until = statement_timestamp() + interval '5 minutes'
         WHERE workspace_id = $1",
    )
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();
    let (status, conflict) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &priya,
        json!({"workspaceId": owner, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "knowbe4_run_in_progress");

    // Clear lease and run a scheduled check directly via claim_due + run_scheduled.
    sqlx::query(
        "UPDATE knowbe4_check_schedules
         SET lease_until = NULL, next_due_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();
    seed_hr_roster(
        &pool,
        &owner,
        &complete_roster(Provider::Rippling, now, Vec::new()),
    )
    .await;
    let claim = claim_due(&pool, &owner)
        .await
        .unwrap()
        .expect("overdue schedule should claim");
    run_scheduled(&pool, &config, &claim, deadline())
        .await
        .unwrap();
    let (_, after_sched) = get(&deployment, "/api/connectors/knowbe4", &priya).await;
    assert_eq!(after_sched["latestRun"]["trigger"], "scheduled");

    // Disconnecting stops runs and enabling the schedule while preserving history.
    let (status, disconnected) = post(
        &deployment,
        "/api/connectors/inventory/knowbe4/disconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");

    let (status, refused_run) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &priya,
        json!({"workspaceId": owner, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused_run}");
    assert_eq!(refused_run["error"], "connector_disconnected");

    let (status, refused_sched) = post(
        &deployment,
        "/api/connectors/knowbe4/schedule",
        &priya,
        json!({
            "workspaceId": owner,
            "memberId": "priya",
            "intervalHours": 12,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused_sched}");
    assert_eq!(refused_sched["error"], "connector_disconnected");

    // Disabling schedule while disconnected is allowed and history stays visible.
    let (status, disabled_sched) = post(
        &deployment,
        "/api/connectors/knowbe4/schedule",
        &priya,
        json!({
            "workspaceId": owner,
            "memberId": "priya",
            "intervalHours": 12,
            "enabled": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disabled_sched}");
    assert_eq!(disabled_sched["disconnected"], true);
    assert!(!disabled_sched["latestRun"].is_null());

    // Reconnect and remove API key file -> SecretUnreadable marks health revoked with zero leak.
    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/knowbe4/reconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    std::fs::remove_file(&key_path).unwrap();

    let (status, _) = post(
        &deployment,
        "/api/connectors/knowbe4/runs",
        &priya,
        json!({"workspaceId": owner, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_knowbe4_runs(&pool, &owner, 2).await;

    let (_, unreadable) = get(&deployment, "/api/connectors/knowbe4", &priya).await;
    assert_eq!(unreadable["health"], "revoked");
    assert_eq!(unreadable["latestRun"]["failure"], "secret_unreadable");
    assert_eq!(unreadable["latestRun"]["outcome"], "insufficient_evidence");
    assert_no_secrets_leaked(&[unreadable.to_string()], &[API_KEY]);
}

/// While a restored installation is paused (`collection_paused`), `POST /api/connectors/knowbe4/runs`
/// returns `409 collection_paused` without contacting KnowBe4.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn paused_installation_refuses_manual_knowbe4_run_with_409_collection_paused() {
    let base_url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(&base_url, "oc_kb4_paused", |pool| async move {
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        let workspace = access::random_token().unwrap();
        let fake = FakeKnowBe4::start().await;
        fake.serve_all_completed(Utc::now());
        let (_dir, key_path) = secret_file();
        let config = Config::fixture(&workspace, fake.origin.clone(), key_path);

        let deployment = app(&pool, None).layer(Extension(config));
        let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, Utc::now(), Some(&"a".repeat(64)))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }

        let (status, body) = post(
            &deployment,
            "/api/connectors/knowbe4/runs",
            &operator,
            json!({ "workspaceId": workspace, "memberId": "priya" }),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], "collection_paused");
        assert!(fake.uris().is_empty());
    })
    .await;
}
