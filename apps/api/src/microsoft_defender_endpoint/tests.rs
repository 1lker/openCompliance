//! Microsoft Defender for Endpoint router and database integration tests against a disposable
//! PostgreSQL database and synthetic local Entra, Defender, and Rippling servers. No test calls
//! live Microsoft or Rippling APIs.

use std::{path::Path, time::Duration};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use open_compliance_connectors::device_roster;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, FixtureCredentials, RunError, claim_due, deadline,
    rules::{
        DEFAULT_MAX_DAYS_SINCE_LAST_SEEN, DEFAULT_MAX_DAYS_URL, EXCLUDED_DEVICE_NAMES,
        MACHINE_READ_ALL_PERMISSION, MAX_DAYS_SINCE_LAST_SEEN, Outcome, RULE, Receipt,
    },
    run_scheduled,
    test_support::{
        AAD_ONBOARDED, ACCESS_TOKEN_PREFIX, CLIENT_ID, CLIENT_SECRET, FakeDefender,
        MDE_ONBOARDED_AAD, MDE_ONBOARDED_HOST, Page, TENANT_ID, TokenBehavior, healthy_roster,
        machine, machines_page, rsa_certificate_file, secret_file,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::{Provider, portable},
    control_register::starter_controls::library,
    rippling::{
        self,
        test_support::{FakeRippling, Page as RipplingPage},
    },
    test_catalog::{
        replay_judges, replayable_rules,
        tests::{app, get, post, sign_in},
    },
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ROUTER_ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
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

async fn recorded_defender_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..200 {
        if count(
            pool,
            "SELECT count(*) FROM microsoft_defender_endpoint_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM microsoft_defender_endpoint_check_schedules
                 WHERE workspace_id = $1 AND lease_until IS NOT NULL",
                workspace,
            )
            .await
                == 0
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the Microsoft Defender for Endpoint run did not record");
}

async fn recorded_rippling_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..200 {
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
        tokio::time::sleep(Duration::from_millis(50)).await;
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

async fn defender_coverage_test(deployment: &Router, cookie: &str) -> Value {
    let (status, coverage) = get(deployment, "/api/connector-coverage", cookie).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let connector = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "microsoft_defender_endpoint")
        .expect("microsoft_defender_endpoint missing from connector coverage");
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == RULE.id)
        .expect("microsoft-defender-endpoint-sensor-coverage missing from connector coverage")
        .clone()
}

fn assert_no_secrets_leaked(haystacks: &[String], secrets: &[String]) {
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        for text in haystacks {
            assert!(
                !text.contains(secret.as_str()),
                "unexpected secret leaked in stored or returned output"
            );
        }
    }
}

#[test]
fn setup_doc_documents_machine_read_all_scope_seven_day_default_and_defender_settings() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&path).expect("docs/connector-setup.md readable");
    let start = doc
        .find("## Microsoft Defender for Endpoint setup")
        .expect("Microsoft Defender for Endpoint setup section missing");
    let section = &doc[start..];

    for expected in [
        MACHINE_READ_ALL_PERMISSION,
        "https://api.securitycenter.microsoft.com/.default",
        "https://api.security.microsoft.com/api/machines",
        "7 days",
        DEFAULT_MAX_DAYS_URL,
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
        "malware-protection",
    ] {
        assert!(
            section.contains(expected),
            "docs/connector-setup.md Defender section missing {expected:?}"
        );
    }
}

/// A workspace with a recorded device roster carrying Entra device IDs and hostnames runs
/// Microsoft Defender for Endpoint with the 7-day default window, passes, replays offline,
/// counts toward Connector coverage, and pins cleanly to the Malware protection starter control.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_device_roster_to_defender_passes_replays_covers_and_pins_to_malware_protection()
{
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &workspace,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientSecret(secret_path),
    );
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
        "malware-protection"
    );
    assert_eq!(
        before_adopt["settings"][0]["default"]["value"]["days"],
        DEFAULT_MAX_DAYS_SINCE_LAST_SEEN
    );

    let shipped = library::shipped().unwrap_or_else(|_| panic!("shipped starter library"));
    let (status, adopted) = post(
        &deployment,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "adopt-malware-protection",
            "libraryVersion": shipped.version,
            "packs": [{"framework": "iso-iec-27001", "edition": "2022"}],
            "entryIds": ["malware-protection"],
            "ownerMemberId": "priya",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let control_id = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .expect("malware-protection adoption should create a control")
        .to_owned();

    // Seed an Intune/Jamf-shaped device roster (stored via Provider::Rippling in Round 1).
    let mut conn = pool.acquire().await.unwrap();
    device_roster::record(
        &mut conn,
        &workspace,
        Provider::Rippling,
        &healthy_roster().roster,
    )
    .await
    .unwrap();

    let (status, running) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{running}");
    assert_eq!(running["running"], true);
    recorded_defender_runs(&pool, &workspace, 1).await;

    let (status, connection) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["configured"], true);
    assert_eq!(connection["tenantId"], TENANT_ID);
    assert_eq!(connection["credentialSource"], "client_secret");
    assert_eq!(connection["health"], "verified");
    assert_eq!(
        connection["permissions"][0]["permission"],
        MACHINE_READ_ALL_PERMISSION
    );
    assert_eq!(connection["permissions"][0]["granted"], true);
    assert_eq!(connection["latestRun"]["outcome"], "passed");
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(connection["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(connection["latestRun"]["assessment"]["onboarded"], 2);
    assert_eq!(
        connection["latestRun"]["assessment"]["rosterSource"],
        "Rippling"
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

    let stored_receipt: Value = sqlx::query_scalar(
        "SELECT receipt FROM microsoft_defender_endpoint_runs WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt.clone()).unwrap();
    assert_eq!(receipt.replay(&receipt.settings).outcome, Outcome::Passed);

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
    let covered = defender_coverage_test(&deployment, &operator).await;
    assert_eq!(covered["covers"], true, "{covered}");

    // Pin the check to the adopted malware-protection control.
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
             WHERE workspace_id = $1 AND kind = 'microsoft_defender_endpoint_collected'",
            &workspace,
        )
        .await,
        1
    );

    let mut secrets = fake.observed_secrets();
    secrets.push(CLIENT_SECRET.to_owned());
    secrets.push(ACCESS_TOKEN_PREFIX.to_owned());
    assert_no_secrets_leaked(
        &[
            connection.to_string(),
            String::from_utf8(bytes).unwrap(),
            stored_receipt.to_string(),
            stored_record.to_string(),
        ],
        &secrets,
    );
}

/// Missing rosters, serial-only Rippling rosters, incomplete rosters, HTTP 404, missing admin
/// consent, HTTP 403 missing Machine.Read.All, wrong token audience, and HTTP 429 beyond budget
/// all record insufficient evidence (never pass or fail) and replay offline cleanly.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rippling_serial_only_roster_missing_incomplete_404_permission_and_429_are_insufficient() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake_rippling = FakeRippling::start().await;
    fake_rippling.only_encrypted();
    let (_rippling_dir, rippling_token) = rippling::test_support::token_file();
    let rippling_config =
        rippling::Config::fixture(&workspace, fake_rippling.origin.clone(), rippling_token);

    let fake_defender = FakeDefender::start().await;
    fake_defender.all_onboarded();
    let (_defender_dir, secret_path) = secret_file();
    let defender_config = Config::fixture_with_backoff(
        &workspace,
        TENANT_ID,
        CLIENT_ID,
        fake_defender.origin.clone(),
        fake_defender.origin.clone(),
        FixtureCredentials::ClientSecret(secret_path),
        Duration::from_millis(1),
    );

    let deployment = app(&pool, None)
        .layer(Extension(rippling_config))
        .layer(Extension(defender_config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // Run 1: no device roster -> insufficient_evidence, verified health, not covered.
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 1).await;
    let (_, run1) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(run1["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(run1["health"], "verified");
    assert_eq!(
        defender_coverage_test(&deployment, &operator).await["covers"],
        false
    );
    let (bytes, digest) = export_check(
        &deployment,
        &operator,
        &workspace,
        run1["latestRun"]["checkId"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "insufficient_evidence"
    );
    let run1_text = String::from_utf8(bytes).unwrap();
    assert!(
        run1_text.to_ascii_lowercase().contains("device roster"),
        "{run1_text}"
    );

    // Run 2: real Rippling run (serial-only device) -> NoMatchKey -> insufficient_evidence.
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_rippling_runs(&pool, &workspace, 1).await;

    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 2).await;
    let (_, run2) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(run2["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(run2["latestRun"]["assessment"]["undecided"], 1);
    assert_eq!(
        run2["latestRun"]["assessment"]["computers"][0]["standing"],
        "no_match_key"
    );
    assert_eq!(run2["health"], "verified");
    assert_eq!(
        defender_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // Run 3: failed Rippling /devices/ -> incomplete roster -> insufficient_evidence.
    fake_rippling.set(
        "/devices/?limit=100",
        vec![RipplingPage::status(StatusCode::BAD_GATEWAY)],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_rippling_runs(&pool, &workspace, 2).await;

    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 3).await;
    let (_, run3) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(run3["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(run3["health"], "verified");
    let (bytes, digest) = export_check(
        &deployment,
        &operator,
        &workspace,
        run3["latestRun"]["checkId"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "insufficient_evidence"
    );
    let run3_text = String::from_utf8(bytes).unwrap();
    assert!(run3_text.contains("Rippling"), "{run3_text}");
    assert!(
        run3_text.to_ascii_lowercase().contains("incomplete"),
        "{run3_text}"
    );

    // Seed complete healthy roster, then exercise every Defender API/auth failure mode.
    let mut conn = pool.acquire().await.unwrap();
    device_roster::record(
        &mut conn,
        &workspace,
        Provider::Rippling,
        &healthy_roster().roster,
    )
    .await
    .unwrap();

    // Run 4: page-1 HTTP 404 (no machines in retention) -> insufficient_evidence, degraded.
    fake_defender.no_machines_404();
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 4).await;
    let (_, run4) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(run4["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(run4["health"], "degraded");
    assert_eq!(
        defender_coverage_test(&deployment, &operator).await["covers"],
        false
    );
    let (bytes, digest) = export_check(
        &deployment,
        &operator,
        &workspace,
        run4["latestRun"]["checkId"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "insufficient_evidence"
    );

    // Run 5: missing admin consent (AADSTS65001) -> consent_missing, degraded, names permission.
    fake_defender.all_onboarded();
    fake_defender.set_token_behavior(TokenBehavior::ConsentMissing);
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 5).await;
    let (_, run5) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(run5["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(run5["latestRun"]["failure"], "consent_missing");
    assert_eq!(run5["health"], "degraded");
    assert_eq!(run5["permissions"][0]["granted"], false);
    let (bytes, digest) = export_check(
        &deployment,
        &operator,
        &workspace,
        run5["latestRun"]["checkId"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "insufficient_evidence"
    );
    assert!(
        String::from_utf8(bytes)
            .unwrap()
            .contains(MACHINE_READ_ALL_PERMISSION)
    );

    // Run 6: HTTP 403 missing Machine.Read.All (empty roles token).
    fake_defender.set_token_behavior(TokenBehavior::Accept);
    fake_defender.set_api_override(Some(Page::json(
        StatusCode::FORBIDDEN,
        json!({
            "error": {
                "code": "Forbidden",
                "message": "Application is missing role Machine.Read.All."
            }
        }),
    )));
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 6).await;
    let (_, run6) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(run6["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(run6["latestRun"]["failure"], Value::Null);
    assert_eq!(run6["health"], "degraded");
    assert_eq!(run6["permissions"][0]["granted"], false);
    let (bytes, digest) = export_check(
        &deployment,
        &operator,
        &workspace,
        run6["latestRun"]["checkId"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "insufficient_evidence"
    );
    assert!(
        String::from_utf8(bytes)
            .unwrap()
            .contains(MACHINE_READ_ALL_PERMISSION)
    );

    // Run 7: wrong token audience.
    fake_defender.set_api_override(Some(Page::json(
        StatusCode::UNAUTHORIZED,
        json!({
            "error": {
                "code": "InvalidAudience",
                "message": "Token audience aud does not match WindowsDefenderATP."
            }
        }),
    )));
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 7).await;
    let (_, run7) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(run7["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(run7["health"], "degraded");
    assert_eq!(run7["permissions"][0]["granted"], false);
    let (bytes, digest) = export_check(
        &deployment,
        &operator,
        &workspace,
        run7["latestRun"]["checkId"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "insufficient_evidence"
    );
    let run7_text = String::from_utf8(bytes).unwrap();
    assert!(run7_text.contains(MACHINE_READ_ALL_PERMISSION));
    assert!(run7_text.contains("https://api.securitycenter.microsoft.com/.default"));

    // Run 8: HTTP 429 beyond retry budget.
    fake_defender.set_api_override(Some(
        Page::status(StatusCode::TOO_MANY_REQUESTS).header("Retry-After", "0"),
    ));
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 8).await;
    let (_, run8) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(run8["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(run8["health"], "degraded");
    let (bytes, digest) = export_check(
        &deployment,
        &operator,
        &workspace,
        run8["latestRun"]["checkId"].as_str().unwrap(),
    )
    .await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "insufficient_evidence"
    );
}

/// Non-operators get 403, mismatched members get 403, cross-workspace operators see an unconfigured
/// connection identically to none, disconnecting stops manual and scheduled runs while retaining
/// history, both RSA PS256 certificate and client-secret flows pass without leaking credentials,
/// and expired credentials mark health revoked.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn permissions_cross_workspace_disconnect_cert_and_secret_auth_and_redaction_boundaries() {
    let pool = pool().await;
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();

    // Part A: RSA PS256 certificate authentication + RBAC + cross-workspace + disconnect.
    let fake_cert = FakeDefender::start().await;
    fake_cert.all_onboarded();
    let (_cert_dir, cert_path, cert_pem) = rsa_certificate_file();
    let private_key_sentinel = cert_pem
        .lines()
        .find(|line| !line.starts_with("-----") && line.len() > 20)
        .unwrap()
        .to_owned();
    let cert_config = Config::fixture(
        &owner,
        TENANT_ID,
        CLIENT_ID,
        fake_cert.origin.clone(),
        fake_cert.origin.clone(),
        FixtureCredentials::ClientCertificate(cert_path.clone()),
    );

    let deployment = app(&pool, None).layer(Extension(cert_config.clone()));
    let unconfigured = app(&pool, None);

    let priya = sign_in(&pool, &deployment, &owner, "priya", Role::Operator).await;
    let rahul = sign_in(&pool, &deployment, &owner, "rahul", Role::Reviewer).await;
    let tomas = sign_in(&pool, &deployment, &owner, "tomas", Role::Tester).await;
    let ines = sign_in(&pool, &deployment, &owner, "ines", Role::Participant).await;
    let omar = sign_in(&pool, &deployment, &other, "omar", Role::Operator).await;

    let mut conn = pool.acquire().await.unwrap();
    device_roster::record(
        &mut conn,
        &owner,
        Provider::Rippling,
        &healthy_roster().roster,
    )
    .await
    .unwrap();

    // Non-operator roles receive 403 on all three Defender routes.
    for (member, cookie) in [("rahul", &rahul), ("tomas", &tomas), ("ines", &ines)] {
        let (status, _) = get(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint",
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} GET");
        let (status, _) = post(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint/runs",
            cookie,
            json!({ "workspaceId": owner, "memberId": member }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} POST runs");
        let (status, _) = post(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint/schedule",
            cookie,
            json!({
                "workspaceId": owner,
                "memberId": member,
                "intervalHours": 24,
                "enabled": true,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} POST schedule");
    }
    assert_eq!(fake_cert.token_hits(), 0);

    // Mismatched member/workspace in body -> 403 permission_denied.
    let (status, err) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &priya,
        json!({ "workspaceId": owner, "memberId": "wrong-member" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "permission_denied");
    let (status, err) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/schedule",
        &priya,
        json!({
            "workspaceId": other,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "permission_denied");

    // Cross-workspace operator receives responses byte-identical to an unconfigured deployment.
    let seen_get = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &omar,
    )
    .await;
    let none_get = get(
        &unconfigured,
        "/api/connectors/microsoft-defender-endpoint",
        &omar,
    )
    .await;
    assert_eq!(seen_get.0, StatusCode::OK);
    assert_eq!(seen_get, none_get);
    assert_eq!(seen_get.1["configured"], false);

    let omar_run = json!({ "workspaceId": other, "memberId": "omar" });
    let seen_run = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &omar,
        omar_run.clone(),
    )
    .await;
    let none_run = post(
        &unconfigured,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &omar,
        omar_run,
    )
    .await;
    assert_eq!(seen_run.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_run.1["error"], "not_found");
    assert_eq!(seen_run, none_run);

    let omar_sched = json!({
        "workspaceId": other,
        "memberId": "omar",
        "intervalHours": 24,
        "enabled": true,
    });
    let seen_sched = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/schedule",
        &omar,
        omar_sched.clone(),
    )
    .await;
    let none_sched = post(
        &unconfigured,
        "/api/connectors/microsoft-defender-endpoint/schedule",
        &omar,
        omar_sched,
    )
    .await;
    assert_eq!(seen_sched.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_sched.1["error"], "not_found");
    assert_eq!(seen_sched, none_sched);

    // Inventory lists Defender with file secret reference; schedule and run with RSA PS256 cert.
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &priya).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "microsoft_defender_endpoint")
        .expect("microsoft_defender_endpoint missing from inventory");
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["secretReference"]["source"], "file");
    assert_eq!(
        listed["secretReference"]["reference"],
        cert_path.display().to_string()
    );

    // Invalid schedule intervals outside 1..=168 are refused with 400.
    for hours in [0, 169] {
        let (status, err) = post(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint/schedule",
            &priya,
            json!({
                "workspaceId": owner,
                "memberId": "priya",
                "intervalHours": hours,
                "enabled": true,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{hours}");
        assert_eq!(err["error"], "invalid_schedule_interval", "{hours}");
    }

    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/schedule",
        &priya,
        json!({
            "workspaceId": owner,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scheduled}");
    assert_eq!(
        scheduled["schedule"],
        json!({ "enabled": true, "intervalHours": 24 })
    );
    assert!(scheduled["nextRunAt"].is_string());

    let priya_body = json!({ "workspaceId": owner, "memberId": "priya" });
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &owner, 1).await;

    let (_, after_cert_run) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &priya,
    )
    .await;
    assert_eq!(after_cert_run["credentialSource"], "client_certificate");
    assert_eq!(after_cert_run["latestRun"]["outcome"], "passed");
    let first_check_id = after_cert_run["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let hits_before_disconnect = fake_cert.token_hits();

    // Disconnect stops manual runs, enabling the schedule, and scheduled execution while retaining
    // past runs and checks.
    let (status, disconnected) = post(
        &deployment,
        "/api/connectors/inventory/microsoft_defender_endpoint/disconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["connector"]["collection"], "disconnected");

    let (_, while_disconnected) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &priya,
    )
    .await;
    assert_eq!(while_disconnected["disconnected"], true);
    assert_eq!(while_disconnected["nextRunAt"], Value::Null);
    assert_eq!(
        while_disconnected["latestRun"]["checkId"],
        first_check_id.as_str()
    );

    let (status, err) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    let (status, err) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/schedule",
        &priya,
        json!({
            "workspaceId": owner,
            "memberId": "priya",
            "intervalHours": 12,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    sqlx::query(
        "UPDATE microsoft_defender_endpoint_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();
    let claim = claim_due(&pool, &owner).await.unwrap().unwrap();
    let scheduled_outcome = run_scheduled(&pool, &cert_config, &claim, deadline()).await;
    assert!(matches!(scheduled_outcome, Err(RunError::Disconnected)));
    assert_eq!(fake_cert.token_hits(), hits_before_disconnect);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM microsoft_defender_endpoint_runs WHERE workspace_id = $1",
            &owner,
        )
        .await,
        1
    );

    // Reconnect restores manual runs.
    let (status, reconnected) = post(
        &deployment,
        "/api/connectors/inventory/microsoft_defender_endpoint/reconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(reconnected["connector"]["collection"], "connected");

    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &priya,
        priya_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &owner, 2).await;

    let cert_receipts: Vec<Value> = sqlx::query_scalar(
        "SELECT receipt FROM microsoft_defender_endpoint_runs WHERE workspace_id = $1",
    )
    .bind(&owner)
    .fetch_all(&pool)
    .await
    .unwrap();
    let cert_records: Vec<Value> =
        sqlx::query_scalar("SELECT record FROM connector_check_records WHERE workspace_id = $1")
            .bind(&owner)
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut cert_secrets = fake_cert.observed_secrets();
    cert_secrets.push(private_key_sentinel);
    cert_secrets.push(ACCESS_TOKEN_PREFIX.to_owned());
    let mut cert_haystacks = vec![
        inventory.to_string(),
        after_cert_run.to_string(),
        while_disconnected.to_string(),
    ];
    cert_haystacks.extend(cert_receipts.into_iter().map(|value| value.to_string()));
    cert_haystacks.extend(cert_records.into_iter().map(|value| value.to_string()));
    assert_no_secrets_leaked(&cert_haystacks, &cert_secrets);

    // Part B: Client-secret authentication passes, then expired credential marks health revoked.
    let secret_ws = access::random_token().unwrap();
    let fake_secret = FakeDefender::start().await;
    fake_secret.all_onboarded();
    let (_secret_dir, secret_path) = secret_file();
    let secret_config = Config::fixture(
        &secret_ws,
        TENANT_ID,
        CLIENT_ID,
        fake_secret.origin.clone(),
        fake_secret.origin.clone(),
        FixtureCredentials::ClientSecret(secret_path),
    );
    let secret_app = app(&pool, None).layer(Extension(secret_config));
    let secret_op = sign_in(&pool, &secret_app, &secret_ws, "priya", Role::Operator).await;
    device_roster::record(
        &mut conn,
        &secret_ws,
        Provider::Rippling,
        &healthy_roster().roster,
    )
    .await
    .unwrap();

    let secret_body = json!({ "workspaceId": secret_ws, "memberId": "priya" });
    let (status, _) = post(
        &secret_app,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &secret_op,
        secret_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &secret_ws, 1).await;
    let (_, after_secret_pass) = get(
        &secret_app,
        "/api/connectors/microsoft-defender-endpoint",
        &secret_op,
    )
    .await;
    assert_eq!(after_secret_pass["credentialSource"], "client_secret");
    assert_eq!(after_secret_pass["latestRun"]["outcome"], "passed");

    fake_secret.set_token_behavior(TokenBehavior::InvalidClient);
    let (status, _) = post(
        &secret_app,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &secret_op,
        secret_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &secret_ws, 2).await;
    let (_, after_expired) = get(
        &secret_app,
        "/api/connectors/microsoft-defender-endpoint",
        &secret_op,
    )
    .await;
    assert_eq!(after_expired["latestRun"]["failure"], "token_refused");
    assert_eq!(after_expired["health"], "revoked");
    assert_eq!(after_expired["permissions"][0]["granted"], Value::Null);

    let secret_receipts: Vec<Value> = sqlx::query_scalar(
        "SELECT receipt FROM microsoft_defender_endpoint_runs WHERE workspace_id = $1",
    )
    .bind(&secret_ws)
    .fetch_all(&pool)
    .await
    .unwrap();
    let secret_records: Vec<Value> =
        sqlx::query_scalar("SELECT record FROM connector_check_records WHERE workspace_id = $1")
            .bind(&secret_ws)
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut secret_sentinels = fake_secret.observed_secrets();
    secret_sentinels.push(CLIENT_SECRET.to_owned());
    secret_sentinels.push(ACCESS_TOKEN_PREFIX.to_owned());
    let mut secret_haystacks = vec![after_secret_pass.to_string(), after_expired.to_string()];
    secret_haystacks.extend(secret_receipts.into_iter().map(|value| value.to_string()));
    secret_haystacks.extend(secret_records.into_iter().map(|value| value.to_string()));
    assert_no_secrets_leaked(&secret_haystacks, &secret_sentinels);
}

/// Connector coverage re-evaluates the latest Defender run under current settings: tightening
/// `max_days_since_last_seen` so a covered computer becomes stale while `excluded_device_names`
/// is unset flips coverage to false; confirming no exclusions decides the run (covers true), and
/// clearing exclusions back to unset flips coverage to false again.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn connector_coverage_re_evaluates_latest_defender_run_under_current_settings() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeDefender::start().await;
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![
                machine(
                    MDE_ONBOARDED_AAD,
                    Some("win-aad-01.corp.example"),
                    Some(AAD_ONBOARDED),
                    "Windows11",
                    "Onboarded",
                    "Active",
                    Some(1),
                ),
                machine(
                    MDE_ONBOARDED_HOST,
                    Some("mac-host-02.corp.example"),
                    None,
                    "macOS",
                    "Onboarded",
                    "Active",
                    Some(4),
                ),
            ],
            None,
        ))],
    );
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &workspace,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientSecret(secret_path),
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;

    let mut conn = pool.acquire().await.unwrap();
    device_roster::record(
        &mut conn,
        &workspace,
        Provider::Rippling,
        &healthy_roster().roster,
    )
    .await
    .unwrap();

    // Run 1: both computers onboarded within the 7-day default window -> Passed -> covers true.
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 1).await;
    let (_, run1) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(run1["latestRun"]["outcome"], "passed");
    assert_eq!(
        defender_coverage_test(&deployment, &operator).await["covers"],
        true
    );

    let days_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, MAX_DAYS_SINCE_LAST_SEEN.key
    );
    let excluded_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, EXCLUDED_DEVICE_NAMES.key
    );

    // Tightening max_days_since_last_seen to 2 days makes 4-day-old mac-host-02 stale while
    // excluded_device_names is unset -> replayed outcome is InsufficientEvidence -> covers false.
    let (status, _) = put(
        &deployment,
        &days_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 2}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        defender_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // Confirming excluded_device_names as none decides the run as Failed -> covers true.
    let (status, _) = put(
        &deployment,
        &excluded_path,
        &operator,
        json!({"state": "none"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        defender_coverage_test(&deployment, &operator).await["covers"],
        true
    );

    // Clearing excluded_device_names back to unset flips coverage to false again.
    let (status, _) = put(
        &deployment,
        &excluded_path,
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        defender_coverage_test(&deployment, &operator).await["covers"],
        false
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn defender_evaluates_managed_computers_recorded_by_intune_and_jamf_pro() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeDefender::start().await;
    let recent = chrono::Utc::now() - chrono::Duration::hours(1);
    let aad_id = "11223344-5566-4777-8888-999900001111";

    // Run 1 matches Intune's computer strictly by Entra device ID (`aadDeviceId` == Intune
    // `azureADDeviceId`, even with a different DNS suffix on `computerDnsName`).
    // Run 2 matches Jamf Pro's Mac by exact hostname (`computerDnsName` == Jamf Pro `GENERAL.name`).
    fake.set(
        "/api/machines?$top=10000",
        vec![
            Page::ok(machines_page(
                vec![machine(
                    "mde-intune-1",
                    Some("win-other-dns.corp.example"),
                    Some(aad_id),
                    "Windows11",
                    "Onboarded",
                    "Active",
                    Some(1),
                )],
                None,
            )),
            Page::ok(machines_page(
                vec![machine(
                    "mde-jamf-1",
                    Some("mac-jamf-501.corp.example"),
                    None,
                    "macOS",
                    "Onboarded",
                    "Active",
                    Some(1),
                )],
                None,
            )),
        ],
    );

    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &workspace,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientSecret(secret_path),
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // 1) Intune run places a Windows computer with azureADDeviceId on device_rosters ->
    //    Defender matches by entra_device_id (aadDeviceId) and passes + replays offline.
    let intune_dir = tempfile::tempdir().unwrap();
    let intune_secret = intune_dir.path().join("intune-secret");
    std::fs::write(&intune_secret, "intune-to-defender-secret\n").unwrap();
    let intune_config = crate::intune::Config::fixture(
        &workspace,
        crate::intune::test_support::TENANT_ID,
        open_compliance_entra::entra::Credentials::ClientSecret {
            client_id: crate::intune::test_support::CLIENT_ID.to_owned(),
            file: intune_secret,
        },
    );
    let mut win_dev = crate::intune::test_support::managed_device_json(
        "intune-win-mde-1",
        "WIN-LOCAL-NAME",
        "SN-INTUNE-MDE-1",
        "Windows",
        "10.0.22631",
        Some(true),
        "priya@northwind.example",
        Some(recent),
        "company",
    );
    win_dev["azureADDeviceId"] = json!(aad_id);
    let intune_graph = crate::intune::test_support::FakeGraph::new()
        .with_managed_devices(vec![win_dev])
        .with_compliance_policies(vec![]);
    let intune_collected = crate::intune::observe_with_fetch(
        &intune_graph,
        crate::intune::test_support::TENANT_ID,
        &crate::intune::test_support::configured_settings(),
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    crate::intune::store_run(
        &mut tx,
        &intune_config,
        crate::intune::Trigger::Manual,
        Some("priya"),
        intune_collected,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let member_body = json!({"workspaceId": workspace, "memberId": "priya"});
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 1).await;
    let (_, conn_intune) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(conn_intune["latestRun"]["outcome"], "passed");
    assert_eq!(
        conn_intune["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune"
    );
    assert_eq!(conn_intune["latestRun"]["assessment"]["inScope"], 1);
    assert_eq!(conn_intune["latestRun"]["assessment"]["onboarded"], 1);
    assert_eq!(
        conn_intune["latestRun"]["assessment"]["computers"][0]["matchedBy"],
        "entra_device_id"
    );
    let check_id = conn_intune["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    // 2) Jamf Pro run places a managed Mac on device_rosters -> Defender matches it by hostname.
    let fake_jamf = crate::jamf_pro::test_support::FakeJamfPro::start().await;
    fake_jamf.set_page(
        0,
        vec![crate::jamf_pro::test_support::Page::ok(
            crate::jamf_pro::test_support::inventory_page(
                1,
                vec![crate::jamf_pro::test_support::computer_json(
                    "501",
                    "mac-jamf-501.corp.example",
                    "omar@northwind.example",
                    true,
                    Some(1),
                    Some("ENCRYPTED"),
                    Some(100),
                    &[],
                    vec![crate::jamf_pro::test_support::falcon_app()],
                )],
            ),
        )],
    );
    let (_jamf_dir, jamf_secret) = crate::jamf_pro::test_support::secret_file();
    let jamf_config =
        crate::jamf_pro::Config::fixture(&workspace, fake_jamf.origin.clone(), jamf_secret);
    let jamf_collected = crate::jamf_pro::observe(
        &jamf_config,
        &crate::jamf_pro::test_support::filevault_settings_from(
            &crate::jamf_pro::test_support::filevault_parameters(),
        ),
        &crate::jamf_pro::test_support::antimalware_settings_from(
            &crate::jamf_pro::test_support::antimalware_parameters(),
        ),
        crate::jamf_pro::deadline(),
    )
    .await;
    let mut tx = pool.begin().await.unwrap();
    crate::jamf_pro::store_run(
        &mut tx,
        &jamf_config,
        crate::jamf_pro::Trigger::Manual,
        Some("priya"),
        jamf_collected,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 2).await;
    let (_, conn_jamf) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(conn_jamf["latestRun"]["outcome"], "passed");
    assert_eq!(
        conn_jamf["latestRun"]["assessment"]["rosterSource"],
        "Jamf Pro"
    );
    assert_eq!(conn_jamf["latestRun"]["assessment"]["inScope"], 1);
    assert_eq!(conn_jamf["latestRun"]["assessment"]["onboarded"], 1);
    assert_eq!(
        conn_jamf["latestRun"]["assessment"]["computers"][0]["matchedBy"],
        "hostname"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unset_exclusions_record_setting_not_set_keep_run_complete_and_expose_unset_settings() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeDefender::start().await;
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![
                machine(
                    MDE_ONBOARDED_AAD,
                    Some("win-aad-01.corp.example"),
                    Some(AAD_ONBOARDED),
                    "Windows11",
                    "Onboarded",
                    "Active",
                    Some(1),
                ),
                machine(
                    MDE_ONBOARDED_HOST,
                    Some("mac-host-02.corp.example"),
                    None,
                    "macOS",
                    "Onboarded",
                    "Active",
                    Some(10),
                ),
            ],
            None,
        ))],
    );
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &workspace,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientSecret(secret_path),
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    let mut conn = pool.acquire().await.unwrap();
    device_roster::record(
        &mut conn,
        &workspace,
        Provider::Rippling,
        &healthy_roster().roster,
    )
    .await
    .unwrap();

    let body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // Run 1: stale excludable computer while excluded_device_names is unset ->
    // InsufficientEvidence with SettingNotSet, run stays complete, and API exposes unsetSettings.
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 1).await;

    let (status, run1) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run1}");
    assert_eq!(run1["health"], "verified");
    assert_eq!(run1["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(run1["latestRun"]["assessment"]["coverage"], "partial");
    assert_eq!(
        run1["latestRun"]["assessment"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        run1["latestRun"]["assessment"]["missingParameters"],
        json!(["excludedDeviceNames"])
    );

    let run1_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM microsoft_defender_endpoint_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(run1_complete);

    let check1_id = run1["latestRun"]["checkId"].as_str().unwrap().to_owned();
    let (status, check1) = get(&deployment, &format!("/api/checks/{check1_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{check1}");
    assert_eq!(check1["check"]["source"]["coverage"], "partial");
    assert_eq!(
        check1["check"]["source"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        check1["check"]["source"]["unsetSettings"],
        json!([EXCLUDED_DEVICE_NAMES.label])
    );
    assert_eq!(check1["check"]["source"]["ruleId"], RULE.id);
    assert_eq!(check1["check"]["source"]["health"], "verified");

    let (status, catalog1) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog1}");
    assert_eq!(
        catalog1["entry"]["scopes"][0]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        catalog1["entry"]["scopes"][0]["unsetSettings"],
        json!([EXCLUDED_DEVICE_NAMES.label])
    );
    assert_eq!(
        catalog1["runs"][0]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        catalog1["runs"][0]["unsetSettings"],
        json!([EXCLUDED_DEVICE_NAMES.label])
    );

    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &check1_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");

    // Run 2: confirm no exclusions -> decided Failed with empty coverageReasons & no unsetSettings.
    let excluded_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, EXCLUDED_DEVICE_NAMES.key
    );
    let (status, _) = put(
        &deployment,
        &excluded_path,
        &operator,
        json!({ "state": "none" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 2).await;

    let (status, run2) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run2}");
    assert_eq!(run2["health"], "verified");
    assert_eq!(run2["latestRun"]["outcome"], "failed");
    assert_eq!(run2["latestRun"]["assessment"]["coverage"], "complete");
    assert_eq!(
        run2["latestRun"]["assessment"]["coverageReasons"],
        json!([])
    );
    assert_eq!(
        run2["latestRun"]["assessment"]["missingParameters"],
        json!([])
    );

    let run2_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM microsoft_defender_endpoint_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(run2_complete);

    let check2_id = run2["latestRun"]["checkId"].as_str().unwrap().to_owned();
    let (status, check2) = get(&deployment, &format!("/api/checks/{check2_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{check2}");
    assert_eq!(check2["check"]["source"]["coverage"], "complete");
    assert_eq!(check2["check"]["source"]["coverageReasons"], json!([]));
    assert!(check2["check"]["source"].get("unsetSettings").is_none());
    assert!(check2["check"]["source"].get("ruleId").is_none());

    let (bytes2, digest2) = export_check(&deployment, &operator, &workspace, &check2_id).await;
    let verified2 =
        portable::verify_judged(&bytes2[..], &digest2, replayable_rules(), &replay_judges())
            .unwrap();
    assert_eq!(verified2.outcome.as_str(), "failed");
}
