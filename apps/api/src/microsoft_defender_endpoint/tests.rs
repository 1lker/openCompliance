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
    ALL_RULES, Config, FixtureCredentials, RunError, alerts_triaged, asset_discovery, claim_due,
    deadline, edr_telemetry, incidents_handled,
    rules::{
        DEFAULT_MAX_DAYS_SINCE_LAST_SEEN, DEFAULT_MAX_DAYS_URL, EXCLUDED_DEVICE_NAMES,
        MACHINE_READ_ALL_PERMISSION, MAX_DAYS_SINCE_LAST_SEEN, Outcome, RULE, Receipt,
        SECURITY_ALERT_READ_ALL_PERMISSION, SECURITY_INCIDENT_READ_ALL_PERMISSION,
        THREAT_HUNTING_READ_ALL_PERMISSION, VULNERABILITY_READ_ALL_PERMISSION,
    },
    run_scheduled,
    test_support::{
        AAD_ONBOARDED, ACCESS_TOKEN_PREFIX, CLIENT_ID, CLIENT_SECRET, FakeDefender,
        MDE_ONBOARDED_AAD, MDE_ONBOARDED_HOST, Page, TENANT_ID, TokenBehavior, healthy_roster,
        machine, machines_page, rsa_certificate_file, secret_file,
    },
    vuln_freshness,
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

async fn recorded_defender_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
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
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the Microsoft Defender for Endpoint run did not record");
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
        tokio::time::sleep(Duration::from_millis(10)).await;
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

fn defender_setup_doc_section() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&path).expect("docs/connector-setup.md readable");
    let start = doc
        .find("## Microsoft Defender for Endpoint setup")
        .expect("Microsoft Defender for Endpoint setup section missing");
    let rest = &doc[start..];
    let end = rest[1..]
        .find("\n## ")
        .map(|offset| offset + 1)
        .unwrap_or(rest.len());
    rest[..end].to_owned()
}

#[test]
fn setup_doc_documents_machine_read_all_scope_seven_day_default_and_defender_settings() {
    let section = defender_setup_doc_section();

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
    assert_eq!(run1["latestRun"]["machinesError"], Value::Null);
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
    assert_eq!(
        run4["latestRun"]["machinesError"],
        "no_machines_in_retention"
    );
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
    // Run 2 evaluates the composed Intune + Jamf Pro fleet, matching Intune's computer by Entra
    // device ID and Jamf Pro's Mac by exact hostname.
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
                vec![
                    machine(
                        "mde-intune-1",
                        Some("win-other-dns.corp.example"),
                        Some(aad_id),
                        "Windows11",
                        "Onboarded",
                        "Active",
                        Some(1),
                    ),
                    machine(
                        "mde-jamf-1",
                        Some("mac-jamf-501.corp.example"),
                        None,
                        "macOS",
                        "Onboarded",
                        "Active",
                        Some(1),
                    ),
                ],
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
    let (_, conn_combined) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(conn_combined["latestRun"]["outcome"], "passed");
    assert_eq!(
        conn_combined["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune, Jamf Pro"
    );
    assert_eq!(conn_combined["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(conn_combined["latestRun"]["assessment"]["onboarded"], 2);
    let matched_by: Vec<&str> = conn_combined["latestRun"]["assessment"]["computers"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|computer| computer["matchedBy"].as_str())
        .collect();
    assert_eq!(matched_by, vec!["entra_device_id", "hostname"]);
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

async fn confirm_defender_no_exclusions(deployment: &Router, operator: &str) {
    let (status, _) = put(
        deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, EXCLUDED_DEVICE_NAMES.key
        ),
        operator,
        json!({"state": "none"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

async fn disconnect_mdm(pool: &PgPool, workspace: &str, provider: Provider) {
    let mut tx = pool.begin().await.unwrap();
    let resources = [provider.as_str().to_owned()];
    open_compliance_connectors::connector_inventory::store::lock(
        &mut tx, workspace, provider, &resources, "priya",
    )
    .await
    .unwrap();
    open_compliance_connectors::connector_inventory::store::set_connected(
        &mut tx, workspace, provider, false, "priya",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn check_observation_details(pool: &PgPool, workspace: &str, check_id: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT detail FROM observations WHERE workspace_id = $1 AND check_id = $2 ORDER BY id",
    )
    .bind(workspace)
    .bind(check_id)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn defender_multi_mdm_disjoint_fleets_and_disconnect_exclusion() {
    use chrono::{DateTime, Utc};
    use device_roster::{Device, Platform, Roster};

    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeDefender::start().await;
    let older_as_of = DateTime::parse_from_rfc3339("2026-12-08T09:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let newer_as_of = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let aad_id = "11111111-2222-4333-8444-555555555551";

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
    confirm_defender_no_exclusions(&deployment, &operator).await;

    // Seed two active MDMs with disjoint fleets: older Intune Windows + newer Kandji Mac.
    {
        let mut tx = pool.begin().await.unwrap();
        device_roster::record(
            &mut tx,
            &workspace,
            Provider::Intune,
            &Roster {
                as_of: older_as_of,
                complete: true,
                devices: vec![Device {
                    id: "intune-win-mde-1".to_owned(),
                    serial_number: Some("SN-INTUNE-MDE-DISJ-1".to_owned()),
                    hostname: Some("win-mde-disj-1.corp.example".to_owned()),
                    entra_device_id: Some(aad_id.to_owned()),
                    platform: Platform::Windows,
                    source_platform: Some("Windows".to_owned()),
                }],
            },
        )
        .await
        .unwrap();
        device_roster::record(
            &mut tx,
            &workspace,
            Provider::Kandji,
            &Roster {
                as_of: newer_as_of,
                complete: true,
                devices: vec![Device {
                    id: "kandji-mac-mde-1".to_owned(),
                    serial_number: Some("C02KANDJI-MDE-1".to_owned()),
                    hostname: Some("mac-mde-disj-1.corp.example".to_owned()),
                    entra_device_id: None,
                    platform: Platform::Macos,
                    source_platform: Some("Mac".to_owned()),
                }],
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let member_body = json!({"workspaceId": workspace, "memberId": "priya"});

    // 1) Defender reports ONLY Kandji's Mac -> MUST fail because Intune's Windows host is missing.
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                "mde-kandji-1",
                Some("mac-mde-disj-1.corp.example"),
                None,
                "macOS",
                "Onboarded",
                "Active",
                Some(1),
            )],
            None,
        ))],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 1).await;
    let (_, failed_conn) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(failed_conn["latestRun"]["outcome"], "failed");
    assert_eq!(
        failed_conn["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune, Kandji (Iru)"
    );
    assert_eq!(failed_conn["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(failed_conn["latestRun"]["assessment"]["onboarded"], 1);
    assert_eq!(failed_conn["latestRun"]["assessment"]["unmatched"], 1);

    // 2) Defender reports BOTH machines -> passes with both MDMs named and `rosterAsOf` == oldest.
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![
                machine(
                    "mde-kandji-1",
                    Some("mac-mde-disj-1.corp.example"),
                    None,
                    "macOS",
                    "Onboarded",
                    "Active",
                    Some(1),
                ),
                machine(
                    "mde-intune-1",
                    Some("win-other.corp.example"),
                    Some(aad_id),
                    "Windows11",
                    "Onboarded",
                    "Active",
                    Some(1),
                ),
            ],
            None,
        ))],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 2).await;
    let (_, passed_conn) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(passed_conn["latestRun"]["outcome"], "passed");
    assert_eq!(
        passed_conn["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune, Kandji (Iru)"
    );
    assert_eq!(passed_conn["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(passed_conn["latestRun"]["assessment"]["onboarded"], 2);
    let observed_as_of = DateTime::parse_from_rfc3339(
        passed_conn["latestRun"]["assessment"]["rosterAsOf"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .with_timezone(&Utc);
    assert_eq!(observed_as_of, older_as_of);

    // 3) Disconnecting Intune excludes its machine immediately so Kandji alone passes.
    disconnect_mdm(&pool, &workspace, Provider::Intune).await;
    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                "mde-kandji-1",
                Some("mac-mde-disj-1.corp.example"),
                None,
                "macOS",
                "Onboarded",
                "Active",
                Some(1),
            )],
            None,
        ))],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 3).await;
    let (_, after_disconnect) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(after_disconnect["latestRun"]["outcome"], "passed");
    assert_eq!(
        after_disconnect["latestRun"]["assessment"]["rosterSource"],
        "Kandji (Iru)"
    );
    assert_eq!(after_disconnect["latestRun"]["assessment"]["inScope"], 1);
    assert_eq!(after_disconnect["latestRun"]["assessment"]["onboarded"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn defender_multi_mdm_incomplete_kandji_preserves_devices_and_fails_closed() {
    use chrono::{Duration as ChronoDuration, Utc};
    use device_roster::{Device, Platform, Roster};

    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeDefender::start().await;
    let fake_kandji = crate::kandji::test_support::FakeKandji::start().await;
    let aad_id = "22222222-3333-4444-8555-666666666662";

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
    confirm_defender_no_exclusions(&deployment, &operator).await;

    // Seed healthy Intune Windows device.
    {
        let mut tx = pool.begin().await.unwrap();
        device_roster::record(
            &mut tx,
            &workspace,
            Provider::Intune,
            &Roster {
                as_of: Utc::now() - ChronoDuration::minutes(10),
                complete: true,
                devices: vec![Device {
                    id: "intune-win-mde-healthy".to_owned(),
                    serial_number: Some("SN-INTUNE-MDE-H1".to_owned()),
                    hostname: Some("win-mde-healthy.corp.example".to_owned()),
                    entra_device_id: Some(aad_id.to_owned()),
                    platform: Platform::Windows,
                    source_platform: Some("Windows".to_owned()),
                }],
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Run real Kandji healthy collection -> then HTTP 403 failed run (`record_incomplete`).
    let kandji_devices = vec![crate::kandji::test_support::device_json(
        crate::kandji::test_support::MAC_ENCRYPTED,
        "mac-kandji-mde.corp.example",
        Some("Mac"),
        Some("C02KANDJI-MDE-INC"),
        "priya@northwind.example",
        crate::kandji::test_support::STANDARD_BLUEPRINT_ID,
        Some(true),
        Some(1),
    )];
    let kandji_fv = vec![crate::kandji::test_support::filevault_json(
        crate::kandji::test_support::MAC_ENCRYPTED,
        "mac-kandji-mde.corp.example",
        Some("C02KANDJI-MDE-INC"),
        crate::kandji::test_support::STANDARD_BLUEPRINT_ID,
        Some(true),
        Some(true),
    )];
    fake_kandji.set_device_page(
        0,
        vec![crate::kandji::test_support::Page::ok(
            crate::kandji::test_support::prism_page(0, 300, Some(1), kandji_devices),
        )],
    );
    fake_kandji.set_filevault_page(
        0,
        vec![crate::kandji::test_support::Page::ok(
            crate::kandji::test_support::prism_page(0, 300, Some(1), kandji_fv),
        )],
    );
    let (_kandji_dir, kandji_token) = crate::kandji::test_support::token_file();
    let kandji_config = crate::kandji::Config::with_origin_for_test(
        &workspace,
        fake_kandji.origin.clone(),
        kandji_token,
    );
    let healthy_kandji = crate::kandji::observe(
        &kandji_config,
        &crate::kandji::test_support::filevault_settings_from(
            &crate::kandji::test_support::filevault_parameters(),
        ),
        crate::kandji::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        crate::kandji::store_run(
            &mut tx,
            &kandji_config,
            crate::kandji::Trigger::Manual,
            Some("priya"),
            healthy_kandji,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    fake_kandji.set_device_page(
        0,
        vec![crate::kandji::test_support::Page::status(
            StatusCode::FORBIDDEN,
        )],
    );
    let failed_kandji = crate::kandji::observe(
        &kandji_config,
        &crate::kandji::test_support::filevault_settings_from(
            &crate::kandji::test_support::filevault_parameters(),
        ),
        crate::kandji::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        crate::kandji::store_run(
            &mut tx,
            &kandji_config,
            crate::kandji::Trigger::Manual,
            Some("priya"),
            failed_kandji,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let (row_complete, preserved_devices): (bool, i32) = sqlx::query_as(
        "SELECT complete, jsonb_array_length(roster->'devices')
         FROM device_rosters
         WHERE workspace_id = $1 AND provider = 'kandji'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!row_complete);
    assert_eq!(preserved_devices, 1);

    fake.set(
        "/api/machines?$top=10000",
        vec![Page::ok(machines_page(
            vec![machine(
                "mde-intune-healthy",
                Some("win-mde-healthy.corp.example"),
                Some(aad_id),
                "Windows11",
                "Onboarded",
                "Active",
                Some(1),
            )],
            None,
        ))],
    );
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
    let (_, inc_conn) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(inc_conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        inc_conn["latestRun"]["assessment"]["rosterSource"],
        "Kandji (Iru)"
    );
    let check_id = inc_conn["latestRun"]["checkId"].as_str().unwrap();
    let details = check_observation_details(&pool, &workspace, check_id).await;
    assert!(
        details.iter().any(|detail| {
            detail.contains("Kandji (Iru) is incomplete")
                && detail.contains("active device connectors: Microsoft Intune, Kandji (Iru)")
        }),
        "expected incomplete observation naming Kandji and active MDMs, got {details:?}"
    );

    // Disconnecting incomplete Kandji restores passing coverage for Intune.
    disconnect_mdm(&pool, &workspace, Provider::Kandji).await;
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 2).await;
    let (_, recovered) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(recovered["latestRun"]["outcome"], "passed");
    assert_eq!(
        recovered["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune"
    );
    assert_eq!(recovered["latestRun"]["assessment"]["inScope"], 1);
    assert_eq!(recovered["latestRun"]["assessment"]["onboarded"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn defender_multi_mdm_dual_enrolled_colliding_ids_jumpcloud_drop_and_legacy_replay() {
    use chrono::{Duration as ChronoDuration, Utc};
    use device_roster::{Device, Platform, Roster};

    let pool = pool().await;
    let recent = Utc::now() - ChronoDuration::hours(1);

    // Part 1: Dual-enrolled migrating computer (matched in Defender by Intune's backfilled
    // `entra_device_id`, never flagged `Ambiguous`) + colliding provider-local IDs ("101" in Jamf
    // Pro and "101" in Kandji).
    {
        let workspace = access::random_token().unwrap();
        let fake = FakeDefender::start().await;
        let aad_migrate = "33333333-4444-4555-8666-777777777773";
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
        confirm_defender_no_exclusions(&deployment, &operator).await;

        let t_older = Utc::now() - ChronoDuration::minutes(10);
        let t_newer = Utc::now() - ChronoDuration::minutes(5);
        {
            let mut tx = pool.begin().await.unwrap();
            device_roster::record(
                &mut tx,
                &workspace,
                Provider::Intune,
                &Roster {
                    as_of: t_older,
                    complete: true,
                    devices: vec![Device {
                        id: "intune-mig-mde".to_owned(),
                        serial_number: Some("C02MIGMDE01".to_owned()),
                        hostname: Some("old-name.corp.example".to_owned()),
                        entra_device_id: Some(aad_migrate.to_owned()),
                        platform: Platform::Macos,
                        source_platform: Some("macOS".to_owned()),
                    }],
                },
            )
            .await
            .unwrap();
            device_roster::record(
                &mut tx,
                &workspace,
                Provider::Kandji,
                &Roster {
                    as_of: t_newer,
                    complete: true,
                    devices: vec![
                        Device {
                            id: "kandji-mig-mde".to_owned(),
                            serial_number: Some("  c02migmde01  ".to_owned()),
                            hostname: Some("new-name.corp.example".to_owned()),
                            entra_device_id: None,
                            platform: Platform::Macos,
                            source_platform: Some("Mac".to_owned()),
                        },
                        Device {
                            id: "101".to_owned(),
                            serial_number: Some("C02KANDJIMDE101".to_owned()),
                            hostname: Some("kandji-101.corp.example".to_owned()),
                            entra_device_id: None,
                            platform: Platform::Macos,
                            source_platform: Some("Mac".to_owned()),
                        },
                    ],
                },
            )
            .await
            .unwrap();
            device_roster::record(
                &mut tx,
                &workspace,
                Provider::JamfPro,
                &Roster {
                    as_of: t_newer,
                    complete: true,
                    devices: vec![Device {
                        id: "101".to_owned(),
                        serial_number: Some("C02JAMFMDE101".to_owned()),
                        hostname: Some("jamf-101.corp.example".to_owned()),
                        entra_device_id: None,
                        platform: Platform::Macos,
                        source_platform: Some("macOS".to_owned()),
                    }],
                },
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        // The migrating machine has a different DNS name in Defender so it MUST match via the
        // backfilled `aadDeviceId` from Intune!
        fake.set(
            "/api/machines?$top=10000",
            vec![Page::ok(machines_page(
                vec![
                    machine(
                        "mde-mig-1",
                        Some("unrelated-dns.corp.example"),
                        Some(aad_migrate),
                        "macOS",
                        "Onboarded",
                        "Active",
                        Some(1),
                    ),
                    machine(
                        "mde-kandji-101",
                        Some("kandji-101.corp.example"),
                        None,
                        "macOS",
                        "Onboarded",
                        "Active",
                        Some(1),
                    ),
                    machine(
                        "mde-jamf-101",
                        Some("jamf-101.corp.example"),
                        None,
                        "macOS",
                        "Onboarded",
                        "Active",
                        Some(1),
                    ),
                ],
                None,
            ))],
        );
        let (status, _) = post(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint/runs",
            &operator,
            json!({"workspaceId": workspace, "memberId": "priya"}),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        recorded_defender_runs(&pool, &workspace, 1).await;
        let (_, conn) = get(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint",
            &operator,
        )
        .await;
        assert_eq!(conn["latestRun"]["outcome"], "passed");
        assert_eq!(
            conn["latestRun"]["assessment"]["rosterSource"],
            "Microsoft Intune, Jamf Pro, Kandji (Iru)"
        );
        assert_eq!(conn["latestRun"]["assessment"]["inScope"], 3);
        assert_eq!(conn["latestRun"]["assessment"]["onboarded"], 3);
        assert_eq!(conn["latestRun"]["assessment"]["undecided"], 0);
        let computers = conn["latestRun"]["assessment"]["computers"]
            .as_array()
            .unwrap();
        let migrated = computers
            .iter()
            .find(|c| c["deviceId"] == "kandji:kandji-mig-mde")
            .expect("merged migrating computer should keep fresher Kandji ID");
        assert_eq!(migrated["matchedBy"], "entra_device_id");
        assert_eq!(migrated["standing"], "onboarded");
    }

    // Part 2: JumpCloud dropping back to identity-only (200 OK empty and HTTP 403 ScopeDenied)
    // deletes JumpCloud's row, leaving Kandji intact and passing in Defender.
    {
        let workspace = access::random_token().unwrap();
        let fake_jc = crate::jumpcloud_connector::test_support::FakeJumpCloud::start().await;
        let fake = FakeDefender::start().await;
        let jc_dir = tempfile::tempdir().unwrap();
        let jc_key = jc_dir.path().join("jc-api-key");
        std::fs::write(
            &jc_key,
            crate::jumpcloud_connector::test_support::SYNTHETIC_API_KEY,
        )
        .unwrap();
        let jc_config = crate::jumpcloud_connector::Config::fixture(
            &workspace,
            fake_jc.origin.clone(),
            fake_jc.insights_origin.clone(),
            jc_key,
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
        let deployment = app(&pool, None)
            .layer(Extension(jc_config))
            .layer(Extension(config));
        let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
        confirm_defender_no_exclusions(&deployment, &operator).await;

        {
            let mut tx = pool.begin().await.unwrap();
            device_roster::record(
                &mut tx,
                &workspace,
                Provider::Kandji,
                &Roster {
                    as_of: Utc::now() - ChronoDuration::minutes(5),
                    complete: true,
                    devices: vec![Device {
                        id: "kandji-mde-only".to_owned(),
                        serial_number: Some("C02KANDJI-MDE-ONLY".to_owned()),
                        hostname: Some("kandji-mde-only.corp.example".to_owned()),
                        entra_device_id: None,
                        platform: Platform::Macos,
                        source_platform: Some("Mac".to_owned()),
                    }],
                },
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let (status, _) = post(
            &deployment,
            "/api/connectors/jumpcloud/connect",
            &operator,
            json!({ "orgId": crate::jumpcloud_connector::test_support::ORG_ID }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let managed_systems = json!({
            "totalCount": 1,
            "results": [{
                "_id": "jc-sys-mde-1",
                "hostname": "jc-mde-win.corp.example",
                "displayName": "JC MDE Win",
                "serialNumber": "SN-JC-MDE-1",
                "os": "Windows",
                "version": "11 Pro",
                "active": true,
                "lastContact": recent.to_rfc3339(),
                "fde": { "active": true, "keyPresent": true }
            }]
        });
        let member_body = json!({"workspaceId": workspace, "memberId": "priya"});
        fake.set(
            "/api/machines?$top=10000",
            vec![Page::ok(machines_page(
                vec![machine(
                    "mde-kandji-only",
                    Some("kandji-mde-only.corp.example"),
                    None,
                    "macOS",
                    "Onboarded",
                    "Active",
                    Some(1),
                )],
                None,
            ))],
        );

        // (a) Managed -> 200 OK empty removes JumpCloud row.
        fake_jc.set(
            "/api/systems?limit=100&skip=0&sort=_id",
            crate::jumpcloud_connector::test_support::Reply::ok(managed_systems.clone()),
        );
        let (status, _) = post(
            &deployment,
            "/api/connectors/jumpcloud/runs",
            &operator,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM device_rosters WHERE workspace_id = $1 AND provider = 'jumpcloud'",
                &workspace
            )
            .await,
            1
        );

        fake_jc.set(
            "/api/systems?limit=100&skip=0&sort=_id",
            crate::jumpcloud_connector::test_support::Reply::ok(
                json!({ "totalCount": 0, "results": [] }),
            ),
        );
        let (status, _) = post(
            &deployment,
            "/api/connectors/jumpcloud/runs",
            &operator,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM device_rosters WHERE workspace_id = $1 AND provider = 'jumpcloud'",
                &workspace
            )
            .await,
            0
        );
        let (status, _) = post(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint/runs",
            &operator,
            member_body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        recorded_defender_runs(&pool, &workspace, 1).await;
        let (_, conn_after_empty) = get(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint",
            &operator,
        )
        .await;
        assert_eq!(conn_after_empty["latestRun"]["outcome"], "passed");
        assert_eq!(
            conn_after_empty["latestRun"]["assessment"]["rosterSource"],
            "Kandji (Iru)"
        );

        // (b) Managed -> HTTP 403 ScopeDenied removes JumpCloud row.
        fake_jc.set(
            "/api/systems?limit=100&skip=0&sort=_id",
            crate::jumpcloud_connector::test_support::Reply::ok(managed_systems),
        );
        let (status, _) = post(
            &deployment,
            "/api/connectors/jumpcloud/runs",
            &operator,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM device_rosters WHERE workspace_id = $1 AND provider = 'jumpcloud'",
                &workspace
            )
            .await,
            1
        );

        fake_jc.set(
            "/api/systems?limit=100&skip=0&sort=_id",
            crate::jumpcloud_connector::test_support::Reply::status(StatusCode::FORBIDDEN),
        );
        let (status, _) = post(
            &deployment,
            "/api/connectors/jumpcloud/runs",
            &operator,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM device_rosters WHERE workspace_id = $1 AND provider = 'jumpcloud'",
                &workspace
            )
            .await,
            0
        );
        let (status, _) = post(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint/runs",
            &operator,
            member_body,
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        recorded_defender_runs(&pool, &workspace, 2).await;
        let (_, conn_after_403) = get(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint",
            &operator,
        )
        .await;
        assert_eq!(conn_after_403["latestRun"]["outcome"], "passed");
        assert_eq!(
            conn_after_403["latestRun"]["assessment"]["rosterSource"],
            "Kandji (Iru)"
        );

        // Part 3: Legacy single-MDM receipt JSON (without `providers`/`incompleteProviders`)
        // stored in PostgreSQL deserializes and replays identically.
        let stored: sqlx::types::Json<Value> = sqlx::query_scalar(
            "SELECT receipt FROM microsoft_defender_endpoint_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        let mut legacy = stored.0;
        let roster_obj = legacy["inputs"]["roster"].as_object_mut().unwrap();
        roster_obj.remove("providers");
        roster_obj.remove("incompleteProviders");
        let replayed: Receipt = serde_json::from_value(legacy).unwrap();
        let replayed_assessment = replayed.replay(&replayed.settings);
        assert_eq!(replayed_assessment.outcome, Outcome::Passed);
        assert_eq!(
            replayed_assessment.roster_source.as_deref(),
            Some("Kandji (Iru)")
        );
    }
}

#[test]
fn setup_doc_documents_all_six_rules_and_strictly_read_only_permissions() {
    let section = defender_setup_doc_section();

    for expected in [
        MACHINE_READ_ALL_PERMISSION,
        VULNERABILITY_READ_ALL_PERMISSION,
        SECURITY_ALERT_READ_ALL_PERMISSION,
        SECURITY_INCIDENT_READ_ALL_PERMISSION,
        THREAT_HUNTING_READ_ALL_PERMISSION,
        "https://api.securitycenter.microsoft.com/.default",
        "https://graph.microsoft.com/.default",
        "/v1.0/security/alerts_v2",
        "/v1.0/security/incidents",
        "/api/DeviceAuthenticatedScanDefinitions",
        "ScanDefinitionIds",
        "$top=10000",
        "/api/machines/SoftwareVulnerabilitiesByMachine",
        "pageSize=50000",
        "/api/vulnerabilities",
        "Alert.ReadWrite.All",
        "Machine.ReadWrite.All",
        "SecurityIncident.ReadWrite.All",
        "never requested",
        RULE.id,
        alerts_triaged::RULE.id,
        asset_discovery::RULE.id,
        incidents_handled::RULE.id,
        edr_telemetry::RULE.id,
        vuln_freshness::RULE.id,
    ] {
        assert!(
            section.contains(expected),
            "docs/connector-setup.md Defender section missing {expected:?}"
        );
    }
    assert!(
        !section.contains("endpoint-management"),
        "docs/connector-setup.md Defender section must not list unmapped endpoint-management control"
    );
}

/// Full six-rule router & database integration test covering:
/// - catalog visibility for all 6 Defender rules,
/// - HTTP 403 for non-operator roles on run trigger and rule-settings mutations,
/// - HTTP 404 / non-disclosure across workspace boundaries,
/// - recording, exporting, and `portable::verify_judged` verification of all 6 checks,
/// - all 5 read-only permissions (including optional `ThreatHunting.Read.All` 403 leaving health Verified),
/// - per-rule Connector coverage re-evaluation under settings changes,
/// - zero secret / SNMP / free-text leaks in stored receipts, check records, or HTTP responses.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn all_six_defender_rules_record_export_verify_cover_and_enforce_permissions_and_isolation() {
    use chrono::{Duration as ChronoDuration, Utc};

    let pool = pool().await;
    let owner_ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();

    let now = Utc::now();
    let recent = (now - ChronoDuration::hours(1)).to_rfc3339();
    let overdue = (now - ChronoDuration::hours(48)).to_rfc3339();

    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set_alerts(vec![json!({
        "id": "alert-db-001",
        "incidentId": "inc-db-001",
        "title": "High severity endpoint alert",
        "serviceSource": "microsoftDefenderForEndpoint",
        "severity": "high",
        "status": "new",
        "createdDateTime": overdue,
        "lastUpdateDateTime": recent,
        "description": "DB-FREE-TEXT-ALERT-SECRET",
        "comments": [{"comment": "DB-ALERT-COMMENT-SECRET"}]
    })]);
    fake.set_incidents(vec![json!({
        "id": "inc-db-001",
        "displayName": "Active high incident",
        "severity": "high",
        "status": "active",
        "assignedTo": "analyst@northwind.example",
        "createdDateTime": recent,
        "lastUpdateDateTime": recent,
        "comments": [{"comment": "DB-INCIDENT-COMMENT-SECRET"}]
    })]);

    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &owner_ws,
        TENANT_ID,
        CLIENT_ID,
        fake.origin.clone(),
        fake.origin.clone(),
        FixtureCredentials::ClientSecret(secret_path),
    );
    let deployment = app(&pool, None).layer(Extension(config));

    let operator = sign_in(&pool, &deployment, &owner_ws, "priya", Role::Operator).await;
    let reviewer = sign_in(&pool, &deployment, &owner_ws, "ravi", Role::Reviewer).await;
    let tester = sign_in(&pool, &deployment, &owner_ws, "tomas", Role::Tester).await;
    let participant = sign_in(&pool, &deployment, &owner_ws, "ines", Role::Participant).await;
    let other_operator = sign_in(&pool, &deployment, &other_ws, "omar", Role::Operator).await;

    // 1. All 6 rules are served by the test catalog.
    for rule in ALL_RULES {
        let (status, body) = get(
            &deployment,
            &format!("/api/test-catalog/{}", rule.id),
            &operator,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "rule {}: {body}", rule.id);
    }

    // 2. Non-operator roles receive 403 on run trigger and settings mutations.
    for (role_name, cookie, member_id) in [
        ("reviewer", &reviewer, "ravi"),
        ("tester", &tester, "tomas"),
        ("participant", &participant, "ines"),
    ] {
        let (status, body) = post(
            &deployment,
            "/api/connectors/microsoft-defender-endpoint/runs",
            cookie,
            json!({ "workspaceId": owner_ws, "memberId": member_id }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role_name} run: {body}");

        let (status, body) = put(
            &deployment,
            &format!(
                "/api/test-catalog/{}/settings/{}",
                alerts_triaged::RULE.id,
                alerts_triaged::MIN_SEVERITY.key
            ),
            cookie,
            json!({"state": "operator", "value": {"kind": "label", "label": "high"}}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role_name} setting: {body}");
    }

    // 3. Configure required settings for all 5 new rules plus a complete device roster.
    let mut conn = pool.acquire().await.unwrap();
    device_roster::record(
        &mut conn,
        &owner_ws,
        Provider::Rippling,
        &healthy_roster().roster,
    )
    .await
    .unwrap();
    drop(conn);

    for (rule_id, key, payload) in [
        (
            alerts_triaged::RULE.id,
            alerts_triaged::MIN_SEVERITY.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "high"}}),
        ),
        (
            alerts_triaged::RULE.id,
            alerts_triaged::HIGH_TRIAGE_SLA_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "4"}}),
        ),
        (
            alerts_triaged::RULE.id,
            alerts_triaged::MAX_IN_PROGRESS_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "72"}}),
        ),
        (
            asset_discovery::RULE.id,
            asset_discovery::REQUIRE_AUTHENTICATED_NETWORK_SCANS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            incidents_handled::RULE.id,
            incidents_handled::MIN_INCIDENT_SEVERITY.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "high"}}),
        ),
        (
            incidents_handled::RULE.id,
            incidents_handled::MAX_INITIAL_RESPONSE_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "4"}}),
        ),
        (
            incidents_handled::RULE.id,
            incidents_handled::MAX_RESOLUTION_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "72"}}),
        ),
        (
            edr_telemetry::RULE.id,
            edr_telemetry::MAX_LAST_SEEN_STALENESS_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "168"}}),
        ),
        (
            edr_telemetry::RULE.id,
            edr_telemetry::CONFIRM_EDR_LICENSING.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            vuln_freshness::RULE.id,
            vuln_freshness::MAX_DB_AGE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
        ),
    ] {
        let (status, body) = put(
            &deployment,
            &format!("/api/test-catalog/{rule_id}/settings/{key}"),
            &operator,
            payload,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}/{key}: {body}");
    }

    // 4. Trigger one manual collection run and wait for persistence.
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        json!({ "workspaceId": owner_ws, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &owner_ws, 1).await;

    // 5. Connection response reports health verified and all 5 read-only permissions accurately.
    let (status, connection) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["health"], "verified");
    let perms = connection["permissions"].as_array().unwrap();
    assert_eq!(perms.len(), 5);
    let perm_map: std::collections::BTreeMap<&str, Value> = perms
        .iter()
        .map(|entry| {
            (
                entry["permission"].as_str().unwrap(),
                entry["granted"].clone(),
            )
        })
        .collect();
    assert_eq!(perm_map[MACHINE_READ_ALL_PERMISSION], json!(true));
    assert_eq!(perm_map[VULNERABILITY_READ_ALL_PERMISSION], json!(true));
    assert_eq!(perm_map[SECURITY_ALERT_READ_ALL_PERMISSION], json!(true));
    assert_eq!(perm_map[SECURITY_INCIDENT_READ_ALL_PERMISSION], json!(true));
    assert_eq!(perm_map[THREAT_HUNTING_READ_ALL_PERMISSION], json!(false));
    let optional_map: std::collections::BTreeMap<&str, Value> = perms
        .iter()
        .map(|entry| {
            (
                entry["permission"].as_str().unwrap(),
                entry["optional"].clone(),
            )
        })
        .collect();
    assert_eq!(optional_map[MACHINE_READ_ALL_PERMISSION], json!(false));
    assert_eq!(
        optional_map[VULNERABILITY_READ_ALL_PERMISSION],
        json!(false)
    );
    assert_eq!(
        optional_map[SECURITY_ALERT_READ_ALL_PERMISSION],
        json!(false)
    );
    assert_eq!(
        optional_map[SECURITY_INCIDENT_READ_ALL_PERMISSION],
        json!(false)
    );
    assert_eq!(
        optional_map[THREAT_HUNTING_READ_ALL_PERMISSION],
        json!(true)
    );
    assert_eq!(connection["latestRun"]["failure"], Value::Null);
    assert_eq!(connection["latestRun"]["graphFailure"], Value::Null);
    assert_eq!(connection["latestRun"]["machinesError"], Value::Null);

    // 6. All 6 check records exist in PostgreSQL, export portably, and verify under replay_judges.
    let check_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT rule_id, check_id FROM connector_check_records
         WHERE workspace_id = $1 AND provider = 'microsoft_defender_endpoint'
         ORDER BY rule_id",
    )
    .bind(&owner_ws)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        check_rows.len(),
        6,
        "expected 6 Defender check records: {check_rows:?}"
    );

    let mut verified_outcomes = std::collections::BTreeMap::new();
    for (rule_id, check_id) in &check_rows {
        let (bytes, digest) = export_check(&deployment, &operator, &owner_ws, check_id).await;
        let verified =
            portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
                .unwrap();
        verified_outcomes.insert(rule_id.as_str(), verified.outcome.as_str().to_owned());

        // Cross-workspace isolation: other_ws receives 404 when attempting to export owner_ws checks.
        let response = deployment
            .clone()
            .oneshot(
                Request::post(format!("/api/checks/{check_id}/connector-record"))
                    .header(header::COOKIE, &other_operator)
                    .header(header::ORIGIN, ROUTER_ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "workspaceId": other_ws }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "cross-workspace export must return 404 for {check_id}"
        );
    }
    assert_eq!(verified_outcomes[RULE.id], "passed");
    assert_eq!(verified_outcomes[alerts_triaged::RULE.id], "failed");
    assert_eq!(verified_outcomes[asset_discovery::RULE.id], "passed");
    assert_eq!(verified_outcomes[incidents_handled::RULE.id], "passed");
    assert_eq!(verified_outcomes[edr_telemetry::RULE.id], "passed");
    assert_eq!(verified_outcomes[vuln_freshness::RULE.id], "passed");

    // Cross-workspace connection view discloses nothing.
    let (status, other_conn) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &other_operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other_conn}");
    assert_eq!(other_conn["configured"], false);
    assert_eq!(other_conn["latestRun"], Value::Null);

    // 7. Connector coverage reports covers: true for all 6 Defender rules, and clearing
    //    max_db_age_days flips ONLY vuln_freshness to covers: false.
    let (status, coverage) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let defender_cov = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "microsoft_defender_endpoint")
        .unwrap();
    let cov_tests = defender_cov["tests"].as_array().unwrap();
    assert_eq!(cov_tests.len(), 6);
    for rule in ALL_RULES {
        let entry = cov_tests
            .iter()
            .find(|item| item["ruleId"] == rule.id)
            .unwrap_or_else(|| panic!("missing coverage entry for {}", rule.id));
        assert_eq!(
            entry["covers"], true,
            "expected covers=true for {}",
            rule.id
        );
    }

    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            vuln_freshness::RULE.id,
            vuln_freshness::MAX_DB_AGE_DAYS.key
        ),
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, coverage_after) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{coverage_after}");
    let cov_tests_after = coverage_after["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "microsoft_defender_endpoint")
        .unwrap()["tests"]
        .as_array()
        .unwrap();
    for rule in ALL_RULES {
        let entry = cov_tests_after
            .iter()
            .find(|item| item["ruleId"] == rule.id)
            .unwrap();
        let expected = rule.id != vuln_freshness::RULE.id;
        assert_eq!(
            entry["covers"], expected,
            "unexpected covers after clearing max_db_age_days for {}",
            rule.id
        );
    }

    // 8. Secret / SNMP / free-text scrubbing across stored receipts, check records, and HTTP views.
    let receipts: Vec<Value> = sqlx::query_scalar(
        "SELECT receipt FROM microsoft_defender_endpoint_runs WHERE workspace_id = $1",
    )
    .bind(&owner_ws)
    .fetch_all(&pool)
    .await
    .unwrap();
    let records: Vec<Value> =
        sqlx::query_scalar("SELECT record FROM connector_check_records WHERE workspace_id = $1")
            .bind(&owner_ws)
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut forbidden = fake.observed_secrets();
    forbidden.extend([
        CLIENT_SECRET.to_owned(),
        ACCESS_TOKEN_PREFIX.to_owned(),
        "synthetic-snmp-secret-never-stored".to_owned(),
        "DB-FREE-TEXT-ALERT-SECRET".to_owned(),
        "DB-ALERT-COMMENT-SECRET".to_owned(),
        "DB-INCIDENT-COMMENT-SECRET".to_owned(),
    ]);
    let mut haystacks = vec![connection.to_string(), coverage.to_string()];
    haystacks.extend(receipts.into_iter().map(|v| v.to_string()));
    haystacks.extend(records.into_iter().map(|v| v.to_string()));
    assert_no_secrets_leaked(&haystacks, &forbidden);
}

/// A true legacy `main`-format single-rule `Receipt` JSON (omitting all 7 new top-level `Receipt`
/// fields and all 3 new `Machine` fields) deserializes cleanly, replays offline, serves cleanly
/// from `routes::read`, and reports `rule_scope_decided` true only for `sensor-coverage`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn legacy_single_rule_receipt_replays_reads_and_reports_scope_decided() {
    use chrono::{Duration as ChronoDuration, Utc};

    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeDefender::start().await;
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
    confirm_defender_no_exclusions(&deployment, &operator).await;

    let observed_at = Utc::now();
    let started_at = observed_at - ChronoDuration::seconds(5);
    let roster_as_of = observed_at - ChronoDuration::minutes(10);
    let last_seen = observed_at - ChronoDuration::hours(2);

    // Explicitly omit all 7 new Receipt fields (`alertsTriaged`, `assetDiscovery`,
    // `incidentsHandled`, `edrTelemetry`, `vulnFreshness`, `huntingPermissionGranted`,
    // `graphFailure`) and all 3 new Machine fields (`exposureLevel`, `deviceValue`, `machineTags`).
    let legacy_json = json!({
        "ruleVersion": RULE.version,
        "settings": {
            "maxDaysSinceLastSeen": DEFAULT_MAX_DAYS_SINCE_LAST_SEEN,
            "excludedDeviceNames": []
        },
        "inputs": {
            "observedAt": observed_at.to_rfc3339(),
            "roster": {
                "provider": "rippling",
                "roster": {
                    "asOf": roster_as_of.to_rfc3339(),
                    "complete": true,
                    "devices": [{
                        "id": "dev-legacy-1",
                        "serialNumber": "SN-LEGACY-001",
                        "hostname": "legacy-win-01.corp.example",
                        "entraDeviceId": AAD_ONBOARDED,
                        "platform": "windows",
                        "sourcePlatform": "Windows"
                    }]
                }
            },
            "machines": [{
                "id": MDE_ONBOARDED_AAD,
                "computerDnsName": "legacy-win-01.corp.example",
                "aadDeviceId": AAD_ONBOARDED,
                "osPlatform": "Windows11",
                "version": "23H2",
                "onboardingStatus": "Onboarded",
                "healthStatus": "Active",
                "lastSeen": last_seen.to_rfc3339()
            }],
            "machinesError": null,
            "missingPermissions": []
        },
        "assessment": {
            "outcome": "passed",
            "coverage": "complete",
            "coverageReasons": [],
            "missingParameters": [],
            "rosterSource": "Rippling",
            "rosterAsOf": roster_as_of.to_rfc3339(),
            "inScope": 1,
            "onboarded": 1,
            "notOnboarded": 0,
            "stale": 0,
            "unmatched": 0,
            "undecided": 0,
            "excluded": 0,
            "computers": [{
                "deviceId": "dev-legacy-1",
                "name": "legacy-win-01.corp.example",
                "serialNumber": "SN-LEGACY-001",
                "entraDeviceId": AAD_ONBOARDED,
                "platform": "windows",
                "matchedMachineId": MDE_ONBOARDED_AAD,
                "matchedBy": "entra_device_id",
                "onboardingStatus": "Onboarded",
                "healthStatus": "Active",
                "lastSeen": last_seen.to_rfc3339(),
                "standing": "onboarded",
                "reason": "Onboarded to Defender for Endpoint and reported within 7 days."
            }],
            "unmatchedComputers": [],
            "unmatchedMachines": []
        }
    });

    for omitted in [
        "alertsTriaged",
        "assetDiscovery",
        "incidentsHandled",
        "edrTelemetry",
        "vulnFreshness",
        "huntingPermissionGranted",
        "graphFailure",
    ] {
        assert!(legacy_json.get(omitted).is_none(), "must omit {omitted}");
    }
    let machine_obj = legacy_json["inputs"]["machines"][0].as_object().unwrap();
    for omitted in ["exposureLevel", "deviceValue", "machineTags"] {
        assert!(!machine_obj.contains_key(omitted), "must omit {omitted}");
    }

    let decoded: Receipt = serde_json::from_value(legacy_json.clone()).unwrap();
    assert_eq!(decoded.replay(&decoded.settings).outcome, Outcome::Passed);
    assert!(decoded.graph_failure.is_none());
    assert!(decoded.alerts_triaged.is_none());
    assert!(decoded.asset_discovery.is_none());
    assert!(decoded.incidents_handled.is_none());
    assert!(decoded.edr_telemetry.is_none());
    assert!(decoded.vuln_freshness.is_none());
    assert!(decoded.hunting_permission_granted.is_none());

    sqlx::query(
        "INSERT INTO microsoft_defender_endpoint_runs (
             workspace_id, tenant_id, trigger, requested_by_member_id, started_at,
             finished_at, outcome, complete, failure, check_id, receipt
         )
         VALUES (
             $1, $2, 'manual', 'priya', $3, $4, 'passed', true, NULL, 'check-legacy-mde-1', $5
         )",
    )
    .bind(&workspace)
    .bind(TENANT_ID)
    .bind(started_at)
    .bind(observed_at)
    .bind(sqlx::types::Json(&legacy_json))
    .execute(&pool)
    .await
    .unwrap();

    let (status, connection) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["latestRun"]["outcome"], "passed");
    assert_eq!(connection["latestRun"]["checkId"], "check-legacy-mde-1");
    assert_eq!(connection["latestRun"]["failure"], Value::Null);
    assert_eq!(connection["latestRun"]["graphFailure"], Value::Null);
    assert_eq!(connection["latestRun"]["machinesError"], Value::Null);

    let perms: std::collections::BTreeMap<&str, (&Value, &Value)> = connection["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["permission"].as_str().unwrap(),
                (&entry["granted"], &entry["optional"]),
            )
        })
        .collect();
    assert_eq!(
        perms[MACHINE_READ_ALL_PERMISSION],
        (&json!(true), &json!(false))
    );
    assert_eq!(
        perms[VULNERABILITY_READ_ALL_PERMISSION],
        (&Value::Null, &json!(false))
    );
    assert_eq!(
        perms[SECURITY_ALERT_READ_ALL_PERMISSION],
        (&Value::Null, &json!(false))
    );
    assert_eq!(
        perms[SECURITY_INCIDENT_READ_ALL_PERMISSION],
        (&Value::Null, &json!(false))
    );
    assert_eq!(
        perms[THREAT_HUNTING_READ_ALL_PERMISSION],
        (&Value::Null, &json!(true))
    );

    let mut conn = pool.acquire().await.unwrap();
    assert!(
        super::rule_scope_decided(&mut conn, &workspace, TENANT_ID, RULE.id)
            .await
            .unwrap()
    );
    for extended in [
        alerts_triaged::RULE.id,
        asset_discovery::RULE.id,
        incidents_handled::RULE.id,
        edr_telemetry::RULE.id,
        vuln_freshness::RULE.id,
    ] {
        assert!(
            !super::rule_scope_decided(&mut conn, &workspace, TENANT_ID, extended)
                .await
                .unwrap(),
            "legacy single-rule receipt must not report decided for {extended}"
        );
    }
}

/// Graph-only token failures populate `latestRun.graphFailure` while keeping `latestRun.failure`
/// and `latestRun.machinesError` null, preserving passing Defender sensor coverage and accurate
/// per-scope permission status.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn graph_only_token_failure_preserves_defender_run_and_reports_graph_failure() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set_graph_token_behavior(Some(TokenBehavior::ConsentMissing));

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
    drop(conn);

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // Run 1: Graph token returns consent_missing while WindowsDefenderATP succeeds.
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 1).await;

    let (status, conn1) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{conn1}");
    assert_eq!(conn1["health"], "degraded");
    assert_eq!(conn1["latestRun"]["outcome"], "passed");
    assert_eq!(conn1["latestRun"]["failure"], Value::Null);
    assert_eq!(conn1["latestRun"]["graphFailure"], "consent_missing");
    assert_eq!(conn1["latestRun"]["machinesError"], Value::Null);
    assert_eq!(conn1["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(conn1["latestRun"]["assessment"]["onboarded"], 2);

    let perms1: std::collections::BTreeMap<&str, Value> = conn1["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["permission"].as_str().unwrap(),
                entry["granted"].clone(),
            )
        })
        .collect();
    assert_eq!(perms1[MACHINE_READ_ALL_PERMISSION], json!(true));
    assert_eq!(perms1[VULNERABILITY_READ_ALL_PERMISSION], json!(true));
    assert_eq!(perms1[SECURITY_ALERT_READ_ALL_PERMISSION], json!(false));
    assert_eq!(perms1[SECURITY_INCIDENT_READ_ALL_PERMISSION], json!(false));
    assert_eq!(perms1[THREAT_HUNTING_READ_ALL_PERMISSION], json!(false));

    // Run 2: Graph token returns invalid_client (token_refused) while WindowsDefenderATP succeeds.
    fake.set_graph_token_behavior(Some(TokenBehavior::InvalidClient));
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 2).await;

    let (status, conn2) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{conn2}");
    assert_eq!(conn2["health"], "revoked");
    assert_eq!(conn2["latestRun"]["outcome"], "passed");
    assert_eq!(conn2["latestRun"]["failure"], Value::Null);
    assert_eq!(conn2["latestRun"]["graphFailure"], "token_refused");
    assert_eq!(conn2["latestRun"]["machinesError"], Value::Null);

    let perms2: std::collections::BTreeMap<&str, Value> = conn2["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["permission"].as_str().unwrap(),
                entry["granted"].clone(),
            )
        })
        .collect();
    assert_eq!(perms2[MACHINE_READ_ALL_PERMISSION], json!(true));
    assert_eq!(perms2[VULNERABILITY_READ_ALL_PERMISSION], json!(true));
    assert_eq!(perms2[SECURITY_ALERT_READ_ALL_PERMISSION], Value::Null);
    assert_eq!(perms2[SECURITY_INCIDENT_READ_ALL_PERMISSION], Value::Null);
    assert_eq!(perms2[THREAT_HUNTING_READ_ALL_PERMISSION], Value::Null);
}

/// Split 200/403 on `GetScanHistoryByScanDefinitionId` reports `Machine.Read.All: granted = false`
/// when `require_authenticated_network_scans != Some(false)` and stays `granted = true` when the
/// workspace explicitly opts out (`Some(false)`).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scan_history_403_reports_machine_read_all_not_granted() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeDefender::start().await;
    fake.all_onboarded();
    fake.set(
        "/api/DeviceAuthenticatedScanDefinitions/GetScanHistoryByScanDefinitionId?$top=10000",
        vec![Page::json(
            StatusCode::FORBIDDEN,
            json!({
                "error": {
                    "code": "Forbidden",
                    "message": "Missing Machine.Read.All permission for scan history"
                }
            }),
        )],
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
    drop(conn);

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Default unset (`None`, != Some(false)) -> Machine.Read.All reported as not granted.
    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 1).await;

    let (_, conn_unset) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(conn_unset["health"], "degraded");
    assert_eq!(conn_unset["latestRun"]["machinesError"], Value::Null);
    assert_eq!(
        conn_unset["permissions"][0]["permission"],
        MACHINE_READ_ALL_PERMISSION
    );
    assert_eq!(conn_unset["permissions"][0]["granted"], json!(false));

    // 2. Explicitly required (`Some(true)`) -> Machine.Read.All reported as not granted.
    let setting_path = format!(
        "/api/test-catalog/{}/settings/{}",
        asset_discovery::RULE.id,
        asset_discovery::REQUIRE_AUTHENTICATED_NETWORK_SCANS.key
    );
    let (status, body) = put(
        &deployment,
        &setting_path,
        &operator,
        json!({ "state": "operator", "value": { "kind": "label", "label": "true" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 2).await;

    let (_, conn_true) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(conn_true["health"], "degraded");
    assert_eq!(
        conn_true["permissions"][0]["permission"],
        MACHINE_READ_ALL_PERMISSION
    );
    assert_eq!(conn_true["permissions"][0]["granted"], json!(false));

    // 3. Opted out (`Some(false)`) -> preview scan-history 403 does NOT mark Machine.Read.All false.
    let (status, body) = put(
        &deployment,
        &setting_path,
        &operator,
        json!({ "state": "operator", "value": { "kind": "label", "label": "false" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, _) = post(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_defender_runs(&pool, &workspace, 3).await;

    let (_, conn_false) = get(
        &deployment,
        "/api/connectors/microsoft-defender-endpoint",
        &operator,
    )
    .await;
    assert_eq!(conn_false["health"], "verified");
    assert_eq!(
        conn_false["permissions"][0]["permission"],
        MACHINE_READ_ALL_PERMISSION
    );
    assert_eq!(conn_false["permissions"][0]["granted"], json!(true));
}
