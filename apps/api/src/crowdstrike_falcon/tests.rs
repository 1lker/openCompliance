//! CrowdStrike Falcon router and database integration tests against a disposable PostgreSQL
//! database and synthetic local CrowdStrike Falcon and Rippling servers. No test calls live
//! CrowdStrike or Rippling APIs.

use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, RunError, claim_due, deadline,
    rules::{
        EXCLUDED_SERIAL_NUMBERS, MAX_COMPUTERS_WITHOUT_SERIAL, MAX_DAYS_SINCE_LAST_SEEN, Outcome,
        RULE, Receipt,
    },
    run_scheduled, schedule,
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeFalcon, HOSTS_FIRST_PAGE, Page, host,
        hosts_page, secret_file,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::portable,
    control_register::starter_controls::library,
    rippling::{
        self,
        test_support::{ANA, ENCRYPTED, FakeRippling, Page as RipplingPage, device, listing},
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

async fn recorded_falcon_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM crowdstrike_falcon_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM crowdstrike_falcon_check_schedules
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
    panic!("the CrowdStrike Falcon run did not record");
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

async fn falcon_coverage_test(deployment: &Router, cookie: &str) -> Value {
    let (status, coverage) = get(deployment, "/api/connector-coverage", cookie).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let connector = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "crowdstrike_falcon")
        .expect("crowdstrike_falcon missing from connector coverage");
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == RULE.id)
        .expect("crowdstrike-falcon-sensor-coverage missing from connector coverage")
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
fn setup_doc_documents_hosts_read_scope_and_falcon_settings() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&path).expect("docs/connector-setup.md readable");
    let start = doc
        .find("## CrowdStrike Falcon setup")
        .expect("CrowdStrike Falcon setup section missing");
    let end = doc[start..]
        .find("## Microsoft Defender for Endpoint setup")
        .map(|offset| start + offset)
        .unwrap_or(doc.len());
    let section = &doc[start..end];

    for expected in [
        "Hosts: READ",
        "Alerts: READ",
        "Assets: READ",
        "Network scanning: READ",
        "Sensor update policies: READ",
        "Vulnerabilities: READ",
        "POST /oauth2/token",
        "GET /devices/combined/devices/v1",
        "GET /alerts/queries/alerts/v2",
        "POST /alerts/entities/alerts/v2",
        "GET /discover/combined/hosts/v1",
        "GET /netscan/queries/scans/v1",
        "GET /policy/combined/sensor-update/v2",
        "GET /spotlight/combined/vulnerabilities/v1",
        "last_seen",
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE",
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID",
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
        "https://api.crowdstrike.com",
        "https://api.us-2.crowdstrike.com",
        "https://api.eu-1.crowdstrike.com",
        "https://api.laggar.gcw.crowdstrike.com",
        "maxDaysSinceLastSeen",
        "maxComputersWithoutSerial",
        "excludedSerialNumbers",
        "crowdstrike-falcon-alerts-triaged@1",
        "crowdstrike-falcon-discover-asset-discovery@1",
        "crowdstrike-falcon-edr-telemetry-coverage@1",
        "crowdstrike-falcon-sensor-uninstall-protection@1",
        "crowdstrike-falcon-spotlight-scanner-active@1",
        "malware-protection",
    ] {
        assert!(
            section.contains(expected),
            "docs/connector-setup.md CrowdStrike Falcon section missing {expected:?}"
        );
    }
}

/// Rippling feeds the shared device roster, CrowdStrike Falcon evaluates sensor coverage against
/// it using operator test settings, the exported check replays offline to the same outcome,
/// Connector coverage marks it covered, and the check pins to the Malware protection control.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_rippling_to_falcon_passes_replays_covers_and_pins_to_malware_protection() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake_rippling = FakeRippling::start().await;
    let mut unmanaged = device("dev-unmanaged", "MACOS", Some(true), Some(1), ANA);
    unmanaged["is_managed"] = json!(false);
    fake_rippling.set(
        "/devices/?limit=100",
        vec![RipplingPage::ok(listing(
            vec![
                device("dev-mac", "MACOS", Some(true), Some(1), ANA),
                device("dev-win", "WINDOWS", Some(true), Some(1), ANA),
                unmanaged,
                device("dev-phone", "IOS", Some(true), Some(1), ANA),
            ],
            None,
        ))],
    );
    let (_rippling_dir, rippling_token) = rippling::test_support::token_file();
    let rippling_config =
        rippling::Config::fixture(&workspace, fake_rippling.origin.clone(), rippling_token);

    let fake_falcon = FakeFalcon::start().await;
    fake_falcon.serve_extra_endpoints_empty();
    let recent = Utc::now() - Duration::hours(1);
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![
                host(
                    "aid-mac-1",
                    Some("sn-dev-mac"),
                    Some("mac.corp"),
                    Some(recent),
                ),
                host(
                    "aid-win-2",
                    Some("SN-DEV-WIN"),
                    Some("win.corp"),
                    Some(recent),
                ),
            ],
            None,
            None,
            Some(2),
            Vec::new(),
        ))],
    );
    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );

    let deployment = app(&pool, None)
        .layer(Extension(rippling_config))
        .layer(Extension(falcon_config));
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

    // Run Rippling first so the workspace's shared device_rosters row is populated.
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_rippling_runs(&pool, &workspace, 1).await;

    // Set max_days_since_last_seen to 7; leave max_computers_without_serial and
    // excluded_serial_numbers unset (0 computers without serial, all covered -> passes).
    let (status, saved) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, MAX_DAYS_SINCE_LAST_SEEN.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    let (status, running) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{running}");
    assert_eq!(running["running"], true);
    recorded_falcon_runs(&pool, &workspace, 1).await;

    let (status, connection) =
        get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["configured"], true);
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["scopes"][0]["scope"], "Hosts: READ");
    assert_eq!(connection["scopes"][0]["granted"], true);
    assert_eq!(connection["latestRun"]["outcome"], "passed");
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(connection["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(connection["latestRun"]["assessment"]["covered"], 2);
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
        sqlx::query_scalar("SELECT receipt FROM crowdstrike_falcon_runs WHERE workspace_id = $1")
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
    let covered = falcon_coverage_test(&deployment, &operator).await;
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
             WHERE workspace_id = $1 AND kind = 'crowdstrike_falcon_collected'",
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
        &[CLIENT_SECRET, ACCESS_TOKEN],
    );
}

/// Missing or incomplete device rosters, unset Falcon settings, and missing `Hosts: READ` all
/// record insufficient evidence (never a pass), replay offline, and do not count as covered.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn missing_or_incomplete_roster_and_unset_settings_are_insufficient_evidence_and_not_covered()
{
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake_rippling = FakeRippling::start().await;
    fake_rippling.only_encrypted();
    let (_rippling_dir, rippling_token) = rippling::test_support::token_file();
    let rippling_config =
        rippling::Config::fixture(&workspace, fake_rippling.origin.clone(), rippling_token);

    let fake_falcon = FakeFalcon::start().await;
    fake_falcon.serve_extra_endpoints_empty();
    let recent = Utc::now() - Duration::hours(1);
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-enc-1",
                Some(&format!("SN-{ENCRYPTED}")),
                Some("enc.corp"),
                Some(recent),
            )],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );

    let deployment = app(&pool, None)
        .layer(Extension(rippling_config))
        .layer(Extension(falcon_config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // Set max_days_since_last_seen = 7, with no device roster recorded yet.
    let settings_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, MAX_DAYS_SINCE_LAST_SEEN.key
    );
    let (status, _) = put(
        &deployment,
        &settings_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Run 1: no device roster -> insufficient_evidence, Falcon health still verified, not covered.
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 1).await;

    let (_, no_roster) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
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
    assert!(
        String::from_utf8(bytes)
            .unwrap()
            .to_ascii_lowercase()
            .contains("device roster")
    );
    assert_eq!(
        falcon_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // Populate a complete Rippling device roster, then clear max_days_since_last_seen.
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_rippling_runs(&pool, &workspace, 1).await;

    let (status, _) = put(
        &deployment,
        &settings_path,
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Run 2: unset max_days_since_last_seen -> insufficient_evidence naming maxDaysSinceLastSeen.
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 2).await;

    let (_, unset) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(unset["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        unset["latestRun"]["assessment"]["missingParameters"],
        json!(["maxDaysSinceLastSeen"])
    );
    assert_eq!(
        unset["latestRun"]["assessment"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(unset["health"], "verified");
    let run2_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM crowdstrike_falcon_runs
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
        json!([MAX_DAYS_SINCE_LAST_SEEN.label])
    );
    assert_eq!(check_detail["check"]["source"]["ruleId"], RULE.id);
    let (status, catalog_detail) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog_detail}");
    assert_eq!(
        catalog_detail["entry"]["scopes"][0]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        catalog_detail["entry"]["scopes"][0]["unsetSettings"],
        json!([MAX_DAYS_SINCE_LAST_SEEN.label])
    );
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, unset_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
    assert_eq!(
        falcon_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // Restore max_days_since_last_seen = 7, then break Rippling /devices/ -> incomplete roster.
    let (status, _) = put(
        &deployment,
        &settings_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    fake_rippling.set(
        "/devices/?limit=100",
        vec![RipplingPage::status(StatusCode::BAD_GATEWAY)],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_rippling_runs(&pool, &workspace, 2).await;

    // Run 3: incomplete Rippling device roster -> insufficient_evidence naming Rippling.
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 3).await;

    let (_, incomplete) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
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
    let incomplete_check = incomplete["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, incomplete_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("Rippling"), "{text}");
    assert_eq!(
        falcon_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // Run 4: missing Hosts: READ (HTTP 403) -> degraded health, names Hosts: READ, replays offline.
    fake_falcon.deny_hosts_scope();
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 4).await;

    let (_, denied) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(denied["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(denied["health"], "degraded");
    assert_eq!(denied["scopes"][0]["granted"], false);
    let denied_check = denied["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, denied_check).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
    assert!(String::from_utf8(bytes).unwrap().contains("Hosts: READ"));
}

/// Non-operators get 403, mismatched members get 403, another workspace sees an unconfigured
/// connection identically to none, disconnecting stops manual and scheduled runs while retaining
/// history, and expired credentials mark health revoked without leaking any secret or token.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn permissions_cross_workspace_disconnect_schedule_and_secret_redaction_boundaries() {
    let pool = pool().await;
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();

    let fake = FakeFalcon::start().await;
    fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            Vec::new(),
            None,
            None,
            Some(0),
            Vec::new(),
        ))],
    );
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(&owner, fake.origin.clone(), CLIENT_ID, secret_path.clone());

    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let unconfigured = app(&pool, None);

    let priya = sign_in(&pool, &deployment, &owner, "priya", Role::Operator).await;
    let rahul = sign_in(&pool, &deployment, &owner, "rahul", Role::Reviewer).await;
    let tomas = sign_in(&pool, &deployment, &owner, "tomas", Role::Tester).await;
    let ines = sign_in(&pool, &deployment, &owner, "ines", Role::Participant).await;
    let omar = sign_in(&pool, &deployment, &other, "omar", Role::Operator).await;

    // Non-operator roles receive 403 on all three Falcon routes before hitting Falcon.
    for (member, cookie) in [("rahul", &rahul), ("tomas", &tomas), ("ines", &ines)] {
        let (status, _) = get(&deployment, "/api/connectors/crowdstrike-falcon", cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} GET");
        let (status, _) = post(
            &deployment,
            "/api/connectors/crowdstrike-falcon/runs",
            cookie,
            json!({ "workspaceId": owner, "memberId": member }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} POST runs");
        let (status, _) = post(
            &deployment,
            "/api/connectors/crowdstrike-falcon/schedule",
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
    assert_eq!(fake.token_hits(), 0);

    // Mismatched member/workspace in body -> 403 permission_denied.
    let (status, err) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &priya,
        json!({ "workspaceId": owner, "memberId": "someone-else" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "permission_denied");
    let (status, err) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/schedule",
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

    // Cross-workspace operator sees byte-identical responses to an unconfigured deployment.
    let seen_get = get(&deployment, "/api/connectors/crowdstrike-falcon", &omar).await;
    let none_get = get(&unconfigured, "/api/connectors/crowdstrike-falcon", &omar).await;
    assert_eq!(seen_get.0, StatusCode::OK);
    assert_eq!(seen_get, none_get);
    assert_eq!(seen_get.1["configured"], false);

    let omar_run = json!({ "workspaceId": other, "memberId": "omar" });
    let seen_run = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &omar,
        omar_run.clone(),
    )
    .await;
    let none_run = post(
        &unconfigured,
        "/api/connectors/crowdstrike-falcon/runs",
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
        "/api/connectors/crowdstrike-falcon/schedule",
        &omar,
        omar_sched.clone(),
    )
    .await;
    let none_sched = post(
        &unconfigured,
        "/api/connectors/crowdstrike-falcon/schedule",
        &omar,
        omar_sched,
    )
    .await;
    assert_eq!(seen_sched.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_sched.1["error"], "not_found");
    assert_eq!(seen_sched, none_sched);

    // Connector inventory lists CrowdStrike Falcon without exposing the secret.
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &priya).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "crowdstrike_falcon")
        .expect("crowdstrike_falcon missing from inventory");
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["secretReference"]["source"], "file");
    assert_eq!(
        listed["secretReference"]["reference"],
        secret_path.display().to_string()
    );
    assert!(!inventory.to_string().contains(CLIENT_SECRET));

    // Invalid schedule intervals outside 1..=168 are refused with 400.
    for hours in [0, 169] {
        let (status, err) = post(
            &deployment,
            "/api/connectors/crowdstrike-falcon/schedule",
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

    // Save schedule and record one manual run before disconnecting.
    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/schedule",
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
        "/api/connectors/crowdstrike-falcon/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &owner, 1).await;
    let (_, before_disconnect) =
        get(&deployment, "/api/connectors/crowdstrike-falcon", &priya).await;
    let first_check_id = before_disconnect["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let hits_before_disconnect = fake.token_hits();

    // Disconnect stops manual runs, enabling the schedule, and scheduled execution while preserving
    // historical runs and checks.
    let (status, disconnected) = post(
        &deployment,
        "/api/connectors/inventory/crowdstrike_falcon/disconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["connector"]["collection"], "disconnected");

    let (_, while_disconnected) =
        get(&deployment, "/api/connectors/crowdstrike-falcon", &priya).await;
    assert_eq!(while_disconnected["disconnected"], true);
    assert_eq!(while_disconnected["nextRunAt"], Value::Null);
    assert_eq!(
        while_disconnected["latestRun"]["checkId"],
        first_check_id.as_str()
    );

    let (status, err) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    let (status, err) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/schedule",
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
        "UPDATE crowdstrike_falcon_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();
    let claim = claim_due(&pool, &owner).await.unwrap().unwrap();
    let scheduled_outcome = run_scheduled(&pool, &config, &claim, deadline()).await;
    assert!(matches!(scheduled_outcome, Err(RunError::Disconnected)));
    assert_eq!(fake.token_hits(), hits_before_disconnect);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM crowdstrike_falcon_runs WHERE workspace_id = $1",
            &owner,
        )
        .await,
        1
    );

    // Reconnecting restores manual runs, and refused credentials mark health revoked.
    let (status, reconnected) = post(
        &deployment,
        "/api/connectors/inventory/crowdstrike_falcon/reconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(reconnected["connector"]["collection"], "connected");

    fake.refuse_client();
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &priya,
        priya_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &owner, 2).await;

    let (_, after_revoked) = get(&deployment, "/api/connectors/crowdstrike-falcon", &priya).await;
    assert_eq!(after_revoked["latestRun"]["failure"], "token_refused");
    assert_eq!(after_revoked["health"], "revoked");
    assert_eq!(after_revoked["scopes"][0]["granted"], Value::Null);

    let receipts: Vec<Value> =
        sqlx::query_scalar("SELECT receipt FROM crowdstrike_falcon_runs WHERE workspace_id = $1")
            .bind(&owner)
            .fetch_all(&pool)
            .await
            .unwrap();
    let records: Vec<Value> =
        sqlx::query_scalar("SELECT record FROM connector_check_records WHERE workspace_id = $1")
            .bind(&owner)
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut haystacks = vec![
        inventory.to_string(),
        after_revoked.to_string(),
        while_disconnected.to_string(),
    ];
    haystacks.extend(receipts.into_iter().map(|value| value.to_string()));
    haystacks.extend(records.into_iter().map(|value| value.to_string()));
    assert_no_secrets_leaked(&haystacks, &[CLIENT_SECRET, ACCESS_TOKEN]);
}

/// Connector coverage re-evaluates the latest CrowdStrike Falcon run under current settings:
/// clearing excluded serial numbers back to unset on a failing run, or tightening the last-seen
/// window so a covered computer becomes stale while exclusions are unset, flips coverage to false.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn connector_coverage_re_evaluates_latest_falcon_run_under_current_settings() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake_rippling = FakeRippling::start().await;
    fake_rippling.set(
        "/devices/?limit=100",
        vec![RipplingPage::ok(listing(
            vec![
                device("dev-mac", "MACOS", Some(true), Some(1), ANA),
                device("dev-win", "WINDOWS", Some(true), Some(1), ANA),
            ],
            None,
        ))],
    );
    let (_rippling_dir, rippling_token) = rippling::test_support::token_file();
    let rippling_config =
        rippling::Config::fixture(&workspace, fake_rippling.origin.clone(), rippling_token);

    let fake_falcon = FakeFalcon::start().await;
    let three_days_ago = Utc::now() - Duration::days(3);
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-mac-1",
                Some("SN-dev-mac"),
                Some("mac.corp"),
                Some(three_days_ago),
            )],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );

    let deployment = app(&pool, None)
        .layer(Extension(rippling_config))
        .layer(Extension(falcon_config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_rippling_runs(&pool, &workspace, 1).await;

    let days_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, MAX_DAYS_SINCE_LAST_SEEN.key
    );
    let excluded_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, EXCLUDED_SERIAL_NUMBERS.key
    );
    let (status, _) = put(
        &deployment,
        &days_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = put(
        &deployment,
        &excluded_path,
        &operator,
        json!({"state": "none"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Run 1: dev-win is unmatched with exclusions confirmed empty -> decided Failed -> covers true.
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 1).await;
    let (_, run1) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(run1["latestRun"]["outcome"], "failed");
    assert_eq!(
        falcon_coverage_test(&deployment, &operator).await["covers"],
        true
    );

    // Clearing excluded_serial_numbers back to unset makes the failing computer await exclusions.
    let (status, _) = put(
        &deployment,
        &excluded_path,
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        falcon_coverage_test(&deployment, &operator).await["covers"],
        false
    );

    // Excluding dev-win decides the latest run as Passed again under current settings.
    let (status, _) = put(
        &deployment,
        &excluded_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "names", "names": ["SN-dev-win"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        falcon_coverage_test(&deployment, &operator).await["covers"],
        true
    );

    // Run 2: both computers covered within 7 days with exclusions unset -> Passed -> covers true.
    let one_hour_ago = Utc::now() - Duration::hours(1);
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![
                host(
                    "aid-mac-1",
                    Some("SN-dev-mac"),
                    Some("mac.corp"),
                    Some(three_days_ago),
                ),
                host(
                    "aid-win-2",
                    Some("SN-dev-win"),
                    Some("win.corp"),
                    Some(one_hour_ago),
                ),
            ],
            None,
            None,
            Some(2),
            Vec::new(),
        ))],
    );
    let (status, _) = put(
        &deployment,
        &excluded_path,
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 2).await;
    let (_, run2) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(run2["latestRun"]["outcome"], "passed");
    assert_eq!(
        falcon_coverage_test(&deployment, &operator).await["covers"],
        true
    );

    // Tightening max_days_since_last_seen to 1 day makes 3-day-old dev-mac stale while exclusions
    // are unset, flipping coverage to false.
    let (status, _) = put(
        &deployment,
        &days_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 1}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        falcon_coverage_test(&deployment, &operator).await["covers"],
        false
    );
}

/// Disconnecting CrowdStrike Falcon via the connector inventory prevents the background schedule
/// loop from claiming or advancing `next_due_at`, and reconnecting allows the due run to fire.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnected_falcon_schedule_leaves_next_due_at_unchanged_until_reconnected() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeFalcon::start().await;
    fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            Vec::new(),
            None,
            None,
            Some(0),
            Vec::new(),
        ))],
    );
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), CLIENT_ID, secret_path);
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/crowdstrike_falcon/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    sqlx::query(
        "UPDATE crowdstrike_falcon_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let before_due: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM crowdstrike_falcon_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();

    let worker = tokio::spawn(schedule(pool.clone(), config.clone()));
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    worker.abort();

    let (after_due, lease_until): (DateTime<Utc>, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT next_due_at, lease_until
         FROM crowdstrike_falcon_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_due, before_due);
    assert_eq!(lease_until, None);
    assert_eq!(fake.token_hits(), 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM crowdstrike_falcon_runs WHERE workspace_id = $1",
            &workspace,
        )
        .await,
        0
    );

    let (status, _) = post(
        &deployment,
        "/api/connectors/inventory/crowdstrike_falcon/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let worker = tokio::spawn(schedule(pool.clone(), config));
    recorded_falcon_runs(&pool, &workspace, 1).await;
    worker.abort();

    let after_reconnect_due: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM crowdstrike_falcon_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(after_reconnect_due > before_due);
    let (_, after_run) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(after_run["latestRun"]["trigger"], "scheduled");
}

/// `max_computers_without_serial` uses `Kind::Count`: starts unset, rejects negative values,
/// range values and `none` with 400, accepts `0` and positive integers, evaluates serial-less
/// computers accordingly, clears back to unset, and replays offline to the same outcome.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn max_computers_without_serial_count_setting_validates_evaluates_and_replays() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake_falcon = FakeFalcon::start().await;
    fake_falcon.serve_extra_endpoints_empty();
    let recent = Utc::now() - Duration::hours(1);
    let page_body = hosts_page(
        vec![
            host(
                "aid-serial",
                Some("SN-COUNT-1"),
                Some("mac-1.corp"),
                Some(recent),
            ),
            host(
                "aid-noserial",
                None,
                Some("linux-noserial.corp"),
                Some(recent),
            ),
        ],
        None,
        None,
        Some(2),
        Vec::new(),
    );
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![
            Page::ok(page_body.clone()),
            Page::ok(page_body.clone()),
            Page::ok(page_body),
        ],
    );
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        secret_path,
    );
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Seed a complete device roster containing one managed computer lacking a serial number.
    let mut tx = pool.begin().await.unwrap();
    open_compliance_connectors::device_roster::record(
        &mut tx,
        &workspace,
        open_compliance_connectors::connector_contract::Provider::Rippling,
        &open_compliance_connectors::device_roster::Roster {
            as_of: Utc::now(),
            complete: true,
            devices: vec![
                open_compliance_connectors::device_roster::Device {
                    id: "dev-serial".to_owned(),
                    serial_number: Some("SN-COUNT-1".to_owned()),
                    hostname: Some("mac-1.corp".to_owned()),
                    entra_device_id: None,
                    platform: open_compliance_connectors::device_roster::Platform::Macos,
                    source_platform: Some("MACOS".to_owned()),
                },
                open_compliance_connectors::device_roster::Device {
                    id: "dev-noserial".to_owned(),
                    serial_number: None,
                    hostname: Some("linux-noserial.corp".to_owned()),
                    entra_device_id: None,
                    platform: open_compliance_connectors::device_roster::Platform::Linux,
                    source_platform: Some("LINUX".to_owned()),
                },
            ],
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let setting_path = format!(
        "/api/test-catalog/{}/settings/{}",
        RULE.id, MAX_COMPUTERS_WITHOUT_SERIAL.key
    );

    // Inspect rule detail: kind is "count" and starts unset.
    let (status, detail) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let count_setting = detail["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == MAX_COMPUTERS_WITHOUT_SERIAL.key)
        .expect("max_computers_without_serial setting present");
    assert_eq!(count_setting["kind"], "count");
    assert_eq!(count_setting["current"]["state"], "unset");

    // Negative integers, fractional numbers, wrong kinds, and state "none" are rejected with 400.
    for invalid_body in [
        json!({"state": "operator", "value": {"kind": "count", "count": -1}}),
        json!({"state": "operator", "value": {"kind": "count", "count": 1.5}}),
        json!({"state": "operator", "value": {"kind": "range", "min": 0, "max": 1}}),
        json!({"state": "none"}),
    ] {
        let (status, body) = put(&deployment, &setting_path, &operator, invalid_body.clone()).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for {invalid_body}, got {body}"
        );
    }

    // Configure last-seen window and confirm empty exclusions so only maxComputersWithoutSerial varies.
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, MAX_DAYS_SINCE_LAST_SEEN.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, EXCLUDED_SERIAL_NUMBERS.key
        ),
        &operator,
        json!({"state": "none"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1) Set count = 0 -> 1 serial-less computer exceeds limit -> insufficient_evidence + replay.
    let (status, saved_zero) = put(
        &deployment,
        &setting_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "count", "count": 0}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_zero}");
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 1).await;
    let (_, conn_zero) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(conn_zero["parameters"]["maxComputersWithoutSerial"], 0);
    assert_eq!(conn_zero["latestRun"]["outcome"], "insufficient_evidence");
    let check_zero_id = conn_zero["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_zero_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");

    // 2) Set count = 1 -> 1 serial-less computer allowed -> passed + offline replay.
    let (status, saved_one) = put(
        &deployment,
        &setting_path,
        &operator,
        json!({"state": "operator", "value": {"kind": "count", "count": 1}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_one}");
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 2).await;
    let (_, conn_one) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(conn_one["parameters"]["maxComputersWithoutSerial"], 1);
    assert_eq!(conn_one["latestRun"]["outcome"], "passed");
    let check_one_id = conn_one["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_one_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    // 3) Clear back to unset -> missing parameter maxComputersWithoutSerial -> insufficient_evidence.
    let (status, cleared) = put(
        &deployment,
        &setting_path,
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 3).await;
    let (_, conn_unset) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(
        conn_unset["parameters"]["maxComputersWithoutSerial"],
        Value::Null
    );
    assert_eq!(conn_unset["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        conn_unset["latestRun"]["assessment"]["missingParameters"],
        json!(["maxComputersWithoutSerial"])
    );
    assert_eq!(
        conn_unset["latestRun"]["assessment"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(conn_unset["health"], "verified");
    let unset_limit_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM crowdstrike_falcon_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(unset_limit_complete);
    let unset_limit_check = conn_unset["latestRun"]["checkId"].as_str().unwrap();
    let (status, check_detail) = get(
        &deployment,
        &format!("/api/checks/{unset_limit_check}"),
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
        json!([MAX_COMPUTERS_WITHOUT_SERIAL.label])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn falcon_evaluates_managed_computers_recorded_by_intune_and_jamf_pro() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake_falcon = FakeFalcon::start().await;
    let recent = Utc::now() - Duration::hours(1);

    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );
    let deployment = app(&pool, None).layer(Extension(falcon_config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Configure Falcon settings (7 days, 0 computers without serial).
    for (key, value) in [
        (
            MAX_DAYS_SINCE_LAST_SEEN.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
        ),
        (
            MAX_COMPUTERS_WITHOUT_SERIAL.key,
            json!({"state": "operator", "value": {"kind": "count", "count": 0}}),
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

    // 1) Intune run places a Windows computer on device_rosters -> Falcon reads it and passes.
    let intune_dir = tempfile::tempdir().unwrap();
    let intune_secret = intune_dir.path().join("intune-secret");
    std::fs::write(&intune_secret, "intune-to-falcon-secret\n").unwrap();
    let intune_config = crate::intune::Config::fixture(
        &workspace,
        crate::intune::test_support::TENANT_ID,
        open_compliance_entra::entra::Credentials::ClientSecret {
            client_id: crate::intune::test_support::CLIENT_ID.to_owned(),
            file: intune_secret,
        },
    );
    let mut win_dev = crate::intune::test_support::managed_device_json(
        "intune-win-1",
        "win-intune-01.corp.example",
        "SN-INTUNE-FALCON-1",
        "Windows",
        "10.0.22631",
        Some(true),
        "priya@northwind.example",
        Some(recent),
        "company",
    );
    win_dev["azureADDeviceId"] = json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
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

    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![
            Page::ok(hosts_page(
                vec![host(
                    "aid-intune-1",
                    Some("SN-INTUNE-FALCON-1"),
                    Some("win-intune-01.corp.example"),
                    Some(recent),
                )],
                None,
                None,
                Some(1),
                Vec::new(),
            )),
            Page::ok(hosts_page(
                vec![
                    host(
                        "aid-intune-1",
                        Some("SN-INTUNE-FALCON-1"),
                        Some("win-intune-01.corp.example"),
                        Some(recent),
                    ),
                    host(
                        "aid-jamf-1",
                        Some("C02SN401"),
                        Some("mac-jamf-401.corp.example"),
                        Some(recent),
                    ),
                ],
                None,
                None,
                Some(2),
                Vec::new(),
            )),
        ],
    );

    let member_body = json!({"workspaceId": workspace, "memberId": "priya"});
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 1).await;
    let (_, conn_intune) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(conn_intune["latestRun"]["outcome"], "passed");
    assert_eq!(
        conn_intune["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune"
    );
    assert_eq!(conn_intune["latestRun"]["assessment"]["inScope"], 1);
    assert_eq!(conn_intune["latestRun"]["assessment"]["covered"], 1);
    let check_id = conn_intune["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "passed");

    // 2) Jamf Pro run records a newer managed Mac roster -> Falcon reads Jamf Pro's roster
    //    and matches the Mac by serial number.
    let fake_jamf = crate::jamf_pro::test_support::FakeJamfPro::start().await;
    fake_jamf.set_page(
        0,
        vec![crate::jamf_pro::test_support::Page::ok(
            crate::jamf_pro::test_support::inventory_page(
                1,
                vec![crate::jamf_pro::test_support::computer_json(
                    "401",
                    "mac-jamf-401.corp.example",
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
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 2).await;
    let (_, conn_combined) =
        get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(conn_combined["latestRun"]["outcome"], "passed");
    assert_eq!(
        conn_combined["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune, Jamf Pro"
    );
    assert_eq!(conn_combined["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(conn_combined["latestRun"]["assessment"]["covered"], 2);
}

async fn configure_falcon_settings(deployment: &Router, operator: &str) {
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
        let (status, _) = put(
            deployment,
            &format!("/api/test-catalog/{}/settings/{key}", RULE.id),
            operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
}

async fn disconnect_mdm(
    pool: &PgPool,
    workspace: &str,
    provider: open_compliance_connectors::connector_contract::Provider,
) {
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
async fn falcon_multi_mdm_disjoint_fleets_and_disconnect_exclusion() {
    use open_compliance_connectors::{
        connector_contract::Provider,
        device_roster::{self, Device, Platform, Roster},
    };

    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake_falcon = FakeFalcon::start().await;
    let recent = Utc::now() - Duration::hours(1);
    let older_as_of = DateTime::parse_from_rfc3339("2026-12-08T09:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let newer_as_of = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );
    let deployment = app(&pool, None).layer(Extension(falcon_config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    configure_falcon_settings(&deployment, &operator).await;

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
                    id: "intune-win-1".to_owned(),
                    serial_number: Some("SN-INTUNE-DISJ-1".to_owned()),
                    hostname: Some("win-disj-1.corp.example".to_owned()),
                    entra_device_id: Some("11111111-1111-4111-8111-111111111111".to_owned()),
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
                    id: "kandji-mac-1".to_owned(),
                    serial_number: Some("C02KANDJI-DISJ-1".to_owned()),
                    hostname: Some("mac-disj-1.corp.example".to_owned()),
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

    // 1) Falcon reports ONLY Kandji's Mac -> MUST fail because Intune's Windows computer lacks a sensor.
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-kandji-1",
                Some("C02KANDJI-DISJ-1"),
                Some("mac-disj-1.corp.example"),
                Some(recent),
            )],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 1).await;
    let (_, failed_conn) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(failed_conn["latestRun"]["outcome"], "failed");
    assert_eq!(
        failed_conn["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune, Kandji (Iru)"
    );
    assert_eq!(failed_conn["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(failed_conn["latestRun"]["assessment"]["covered"], 1);
    assert_eq!(failed_conn["latestRun"]["assessment"]["unmatched"], 1);

    // 2) Falcon reports BOTH sensors -> passes, naming both MDMs and preserving oldest `asOf`.
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![
                host(
                    "aid-kandji-1",
                    Some("C02KANDJI-DISJ-1"),
                    Some("mac-disj-1.corp.example"),
                    Some(recent),
                ),
                host(
                    "aid-intune-1",
                    Some("SN-INTUNE-DISJ-1"),
                    Some("win-disj-1.corp.example"),
                    Some(recent),
                ),
            ],
            None,
            None,
            Some(2),
            Vec::new(),
        ))],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 2).await;
    let (_, passed_conn) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(passed_conn["latestRun"]["outcome"], "passed");
    assert_eq!(
        passed_conn["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune, Kandji (Iru)"
    );
    assert_eq!(passed_conn["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(passed_conn["latestRun"]["assessment"]["covered"], 2);
    let stored_receipt: sqlx::types::Json<Receipt> = sqlx::query_scalar(
        "SELECT receipt FROM crowdstrike_falcon_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        stored_receipt
            .0
            .inputs
            .roster
            .as_ref()
            .unwrap()
            .roster
            .as_of,
        older_as_of
    );

    // 3) Disconnecting Intune excludes its devices immediately so Kandji alone passes.
    disconnect_mdm(&pool, &workspace, Provider::Intune).await;
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-kandji-1",
                Some("C02KANDJI-DISJ-1"),
                Some("mac-disj-1.corp.example"),
                Some(recent),
            )],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 3).await;
    let (_, after_disconnect) =
        get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(after_disconnect["latestRun"]["outcome"], "passed");
    assert_eq!(
        after_disconnect["latestRun"]["assessment"]["rosterSource"],
        "Kandji (Iru)"
    );
    assert_eq!(after_disconnect["latestRun"]["assessment"]["inScope"], 1);
    assert_eq!(after_disconnect["latestRun"]["assessment"]["covered"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn falcon_multi_mdm_incomplete_kandji_preserves_devices_and_fails_closed() {
    use open_compliance_connectors::{
        connector_contract::Provider,
        device_roster::{self, Device, Platform, Roster},
    };

    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake_falcon = FakeFalcon::start().await;
    let fake_kandji = crate::kandji::test_support::FakeKandji::start().await;
    let recent = Utc::now() - Duration::hours(1);

    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );
    let deployment = app(&pool, None).layer(Extension(falcon_config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    configure_falcon_settings(&deployment, &operator).await;

    // Seed healthy Intune Windows device.
    {
        let mut tx = pool.begin().await.unwrap();
        device_roster::record(
            &mut tx,
            &workspace,
            Provider::Intune,
            &Roster {
                as_of: Utc::now() - Duration::minutes(10),
                complete: true,
                devices: vec![Device {
                    id: "intune-win-1".to_owned(),
                    serial_number: Some("SN-INTUNE-HEALTHY-1".to_owned()),
                    hostname: Some("win-healthy-1.corp.example".to_owned()),
                    entra_device_id: Some("22222222-2222-4222-8222-222222222222".to_owned()),
                    platform: Platform::Windows,
                    source_platform: Some("Windows".to_owned()),
                }],
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Run real Kandji healthy collection -> stores healthy devices on device_rosters.
    let (_kandji_dir, kandji_token) = crate::kandji::test_support::token_file();
    let kandji_config = crate::kandji::Config::with_origin_for_test(
        &workspace,
        fake_kandji.origin.clone(),
        kandji_token,
    );
    run_kandji_single_mac(
        &pool,
        &fake_kandji,
        &kandji_config,
        crate::kandji::test_support::MAC_ENCRYPTED,
        "mac-kandji-1.corp.example",
        "C02KANDJI-INC-1",
    )
    .await;

    // Subsequent failed Kandji run (HTTP 403) must mark Kandji incomplete WITHOUT overwriting
    // its stored healthy `devices` array in `device_rosters.roster` JSONB.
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

    let (row_complete, preserved_device_count): (bool, i32) = sqlx::query_as(
        "SELECT complete, jsonb_array_length(roster->'devices')
         FROM device_rosters
         WHERE workspace_id = $1 AND provider = 'kandji'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!row_complete);
    assert_eq!(
        preserved_device_count, 1,
        "failed Kandji run must preserve previously stored healthy devices in JSONB"
    );

    let mut conn = pool.acquire().await.unwrap();
    let latest = device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .unwrap();
    assert!(!latest.roster.complete);
    assert!(latest.roster.devices.is_empty());
    assert_eq!(latest.source_label(), "Microsoft Intune, Kandji (Iru)");
    assert_eq!(
        latest.incomplete_source_label().as_deref(),
        Some("Kandji (Iru)")
    );
    drop(conn);

    // Falcon must fail closed with insufficient_evidence, naming ONLY Kandji (Iru) in
    // `rosterSource` and naming both Kandji (Iru) and all active MDMs in the check observation.
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-intune-1",
                Some("SN-INTUNE-HEALTHY-1"),
                Some("win-healthy-1.corp.example"),
                Some(recent),
            )],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    let member_body = json!({"workspaceId": workspace, "memberId": "priya"});
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 1).await;
    let (_, inc_conn) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(inc_conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        inc_conn["latestRun"]["assessment"]["rosterSource"],
        "Kandji (Iru)"
    );
    assert_eq!(inc_conn["latestRun"]["assessment"]["rosterComplete"], false);
    let check_id = inc_conn["latestRun"]["checkId"].as_str().unwrap();
    let details = check_observation_details(&pool, &workspace, check_id).await;
    assert!(
        details.iter().any(|detail| {
            detail.contains("Kandji (Iru) is incomplete")
                && detail.contains("active device connectors: Microsoft Intune, Kandji (Iru)")
        }),
        "expected incomplete observation naming Kandji and active MDMs, got {details:?}"
    );

    // Disconnecting incomplete Kandji restores passing coverage for healthy Intune.
    disconnect_mdm(&pool, &workspace, Provider::Kandji).await;
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 2).await;
    let (_, recovered) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(recovered["latestRun"]["outcome"], "passed");
    assert_eq!(
        recovered["latestRun"]["assessment"]["rosterSource"],
        "Microsoft Intune"
    );
    assert_eq!(recovered["latestRun"]["assessment"]["inScope"], 1);
    assert_eq!(recovered["latestRun"]["assessment"]["covered"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn falcon_multi_mdm_dual_enrolled_colliding_ids_jumpcloud_drop_and_legacy_replay() {
    use open_compliance_connectors::{
        connector_contract::Provider,
        device_roster::{self, Device, Platform, Roster},
    };

    let pool = pool().await;
    let recent = Utc::now() - Duration::hours(1);

    // Part 1: Dual-enrolled migrating computer + colliding provider-local IDs ("101" in Jamf Pro
    // and "101" in Kandji).
    {
        let workspace = access::random_token().unwrap();
        let fake_falcon = FakeFalcon::start().await;
        let (_falcon_dir, falcon_secret) = secret_file();
        let falcon_config = Config::fixture(
            &workspace,
            fake_falcon.origin.clone(),
            CLIENT_ID,
            falcon_secret,
        );
        let deployment = app(&pool, None).layer(Extension(falcon_config));
        let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
        configure_falcon_settings(&deployment, &operator).await;

        let t_older = Utc::now() - Duration::minutes(10);
        let t_newer = Utc::now() - Duration::minutes(5);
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
                        id: "intune-mig-1".to_owned(),
                        serial_number: Some("C02MIGRATE01".to_owned()),
                        hostname: Some("mig-old.corp.example".to_owned()),
                        entra_device_id: Some("33333333-3333-4333-8333-333333333333".to_owned()),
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
                            id: "kandji-mig-1".to_owned(),
                            serial_number: Some("  c02migrate01  ".to_owned()),
                            hostname: Some("mig-new.corp.example".to_owned()),
                            entra_device_id: None,
                            platform: Platform::Macos,
                            source_platform: Some("Mac".to_owned()),
                        },
                        Device {
                            id: "101".to_owned(),
                            serial_number: Some("C02KANDJI101".to_owned()),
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
                        serial_number: Some("C02JAMF101".to_owned()),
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

        fake_falcon.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![
                    host(
                        "aid-mig-1",
                        Some("C02MIGRATE01"),
                        Some("mig-new.corp.example"),
                        Some(recent),
                    ),
                    host(
                        "aid-kandji-101",
                        Some("C02KANDJI101"),
                        Some("kandji-101.corp.example"),
                        Some(recent),
                    ),
                    host(
                        "aid-jamf-101",
                        Some("C02JAMF101"),
                        Some("jamf-101.corp.example"),
                        Some(recent),
                    ),
                ],
                None,
                None,
                Some(3),
                Vec::new(),
            ))],
        );
        let (status, _) = post(
            &deployment,
            "/api/connectors/crowdstrike-falcon/runs",
            &operator,
            json!({"workspaceId": workspace, "memberId": "priya"}),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        recorded_falcon_runs(&pool, &workspace, 1).await;
        let (_, conn) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
        assert_eq!(conn["latestRun"]["outcome"], "passed");
        assert_eq!(
            conn["latestRun"]["assessment"]["rosterSource"],
            "Microsoft Intune, Jamf Pro, Kandji (Iru)"
        );
        assert_eq!(conn["latestRun"]["assessment"]["inScope"], 3);
        assert_eq!(conn["latestRun"]["assessment"]["covered"], 3);
        assert_eq!(conn["latestRun"]["assessment"]["undecided"], 0);
        let computers = conn["latestRun"]["assessment"]["computers"]
            .as_array()
            .unwrap();
        assert!(computers.iter().all(|c| c["standing"] == "covered"));
    }

    // Part 2: JumpCloud dropping back to identity-only (both 200 OK empty and HTTP 403
    // ScopeDenied) deletes JumpCloud's device_rosters row, leaving Kandji intact and passing.
    {
        let workspace = access::random_token().unwrap();
        let fake_jc = crate::jumpcloud_connector::test_support::FakeJumpCloud::start().await;
        let fake_falcon = FakeFalcon::start().await;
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
        let (_falcon_dir, falcon_secret) = secret_file();
        let falcon_config = Config::fixture(
            &workspace,
            fake_falcon.origin.clone(),
            CLIENT_ID,
            falcon_secret,
        );
        let deployment = app(&pool, None)
            .layer(Extension(jc_config))
            .layer(Extension(falcon_config));
        let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
        configure_falcon_settings(&deployment, &operator).await;

        // Seed healthy Kandji Mac.
        {
            let mut tx = pool.begin().await.unwrap();
            device_roster::record(
                &mut tx,
                &workspace,
                Provider::Kandji,
                &Roster {
                    as_of: Utc::now() - Duration::minutes(5),
                    complete: true,
                    devices: vec![Device {
                        id: "kandji-only-1".to_owned(),
                        serial_number: Some("C02KANDJI-ONLY-1".to_owned()),
                        hostname: Some("kandji-only.corp.example".to_owned()),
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
                "_id": "jc-sys-1",
                "hostname": "jc-win-1.corp.example",
                "displayName": "JC Win 1",
                "serialNumber": "SN-JC-DROP-1",
                "os": "Windows",
                "version": "11 Pro",
                "active": true,
                "lastContact": recent.to_rfc3339(),
                "fde": { "active": true, "keyPresent": true }
            }]
        });
        let member_body = json!({"workspaceId": workspace, "memberId": "priya"});
        fake_falcon.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![host(
                    "aid-kandji-only",
                    Some("C02KANDJI-ONLY-1"),
                    Some("kandji-only.corp.example"),
                    Some(recent),
                )],
                None,
                None,
                Some(1),
                Vec::new(),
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
            "/api/connectors/crowdstrike-falcon/runs",
            &operator,
            member_body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        recorded_falcon_runs(&pool, &workspace, 1).await;
        let (_, conn_after_empty) =
            get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
        assert_eq!(conn_after_empty["latestRun"]["outcome"], "passed");
        assert_eq!(
            conn_after_empty["latestRun"]["assessment"]["rosterSource"],
            "Kandji (Iru)"
        );

        // (b) Managed -> HTTP 403 ScopeDenied removes JumpCloud row.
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

        // (c) Managed -> Disconnect removes JumpCloud's device_rosters row directly.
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
        let (status, _) = post(
            &deployment,
            "/api/connectors/jumpcloud/disconnect",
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
            "/api/connectors/crowdstrike-falcon/runs",
            &operator,
            member_body,
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        recorded_falcon_runs(&pool, &workspace, 2).await;
        let (_, conn_after_403) =
            get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
        assert_eq!(conn_after_403["latestRun"]["outcome"], "passed");
        assert_eq!(
            conn_after_403["latestRun"]["assessment"]["rosterSource"],
            "Kandji (Iru)"
        );

        // Part 3: Legacy single-MDM receipt JSON (without `providers`/`incompleteProviders`)
        // stored in PostgreSQL deserializes and replays identically.
        let stored: sqlx::types::Json<Value> = sqlx::query_scalar(
            "SELECT receipt FROM crowdstrike_falcon_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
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
        assert_eq!(replayed.replay_recorded(), Some(Outcome::Passed));
    }
}

async fn roster_count(pool: &PgPool, workspace: &str, provider: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM device_rosters WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(workspace)
    .bind(provider)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn run_kandji_single_mac(
    pool: &PgPool,
    fake_kandji: &crate::kandji::test_support::FakeKandji,
    kandji_config: &crate::kandji::Config,
    device_id: &str,
    name: &str,
    serial: &str,
) {
    use crate::kandji::{Trigger, deadline, observe, store_run, test_support as k};

    fake_kandji.clear_pages();
    let devices = vec![k::device_json(
        device_id,
        name,
        Some("Mac"),
        Some(serial),
        "priya@northwind.example",
        k::STANDARD_BLUEPRINT_ID,
        Some(true),
        Some(1),
    )];
    let fv = vec![k::filevault_json(
        device_id,
        name,
        Some(serial),
        k::STANDARD_BLUEPRINT_ID,
        Some(true),
        Some(true),
    )];
    fake_kandji.set_device_page(
        0,
        vec![k::Page::ok(k::prism_page(0, 300, Some(1), devices))],
    );
    fake_kandji.set_filevault_page(0, vec![k::Page::ok(k::prism_page(0, 300, Some(1), fv))]);
    let settings = k::filevault_settings_from(&k::filevault_parameters());
    let collected = observe(kandji_config, &settings, deadline()).await;
    let mut tx = pool.begin().await.unwrap();
    store_run(
        &mut tx,
        kandji_config,
        Trigger::Manual,
        Some("priya"),
        collected,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

fn jumpcloud_windows_system(
    id: &str,
    hostname: &str,
    display_name: &str,
    serial: &str,
    recent: DateTime<Utc>,
) -> Value {
    json!({
        "totalCount": 1,
        "results": [{
            "_id": id,
            "hostname": hostname,
            "displayName": display_name,
            "serialNumber": serial,
            "os": "Windows",
            "version": "11 Pro",
            "active": true,
            "lastContact": recent.to_rfc3339(),
            "fde": { "active": true, "keyPresent": true }
        }]
    })
}

struct DisconnectHarness {
    pool: PgPool,
    workspace: String,
    deployment: Router,
    operator: String,
    fake_falcon: FakeFalcon,
    fake_kandji: crate::kandji::test_support::FakeKandji,
    kandji_config: std::sync::Arc<crate::kandji::Config>,
    fake_jc: crate::jumpcloud_connector::test_support::FakeJumpCloud,
    _guards: (tempfile::TempDir, tempfile::TempDir, tempfile::TempDir),
}

impl DisconnectHarness {
    async fn start(pool: &PgPool) -> Self {
        let workspace = access::random_token().unwrap();
        let fake_falcon = FakeFalcon::start().await;
        let fake_kandji = crate::kandji::test_support::FakeKandji::start().await;
        let fake_jc = crate::jumpcloud_connector::test_support::FakeJumpCloud::start().await;
        let (kandji_dir, kandji_token) = crate::kandji::test_support::token_file();
        let kandji_config = crate::kandji::Config::with_origin_for_test(
            &workspace,
            fake_kandji.origin.clone(),
            kandji_token,
        );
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
        let (falcon_dir, falcon_secret) = secret_file();
        let falcon_config = Config::fixture(
            &workspace,
            fake_falcon.origin.clone(),
            CLIENT_ID,
            falcon_secret,
        );
        let deployment = app(pool, None)
            .layer(Extension(kandji_config.clone()))
            .layer(Extension(jc_config))
            .layer(Extension(falcon_config));
        let operator = sign_in(pool, &deployment, &workspace, "priya", Role::Operator).await;
        configure_falcon_settings(&deployment, &operator).await;
        Self {
            pool: pool.clone(),
            workspace,
            deployment,
            operator,
            fake_falcon,
            fake_kandji,
            kandji_config,
            fake_jc,
            _guards: (falcon_dir, kandji_dir, jc_dir),
        }
    }

    async fn post_ok(&self, path: &str, body: Value) {
        let (status, reply) = post(&self.deployment, path, &self.operator, body).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
    }

    async fn roster_count(&self, provider: &str) -> i64 {
        roster_count(&self.pool, &self.workspace, provider).await
    }

    async fn run_kandji(&self, name: &str, serial: &str) {
        run_kandji_single_mac(
            &self.pool,
            &self.fake_kandji,
            &self.kandji_config,
            crate::kandji::test_support::MAC_ENCRYPTED,
            name,
            serial,
        )
        .await;
    }

    async fn run_falcon(&self, expected_runs: i64, hosts: Vec<Value>) -> Value {
        let total = hosts.len();
        self.fake_falcon.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                hosts,
                None,
                None,
                Some(total),
                Vec::new(),
            ))],
        );
        let (status, _) = post(
            &self.deployment,
            "/api/connectors/crowdstrike-falcon/runs",
            &self.operator,
            json!({ "workspaceId": self.workspace, "memberId": "priya" }),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        recorded_falcon_runs(&self.pool, &self.workspace, expected_runs).await;
        let (_, conn) = get(
            &self.deployment,
            "/api/connectors/crowdstrike-falcon",
            &self.operator,
        )
        .await;
        conn["latestRun"].clone()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn falcon_disconnect_reconnect_and_jumpcloud_org_swap_clear_stale_rosters() {
    use open_compliance_connectors::{
        connector_contract::Provider,
        device_roster::{self, Device, Platform, Roster},
    };

    let pool = pool().await;
    let recent = Utc::now() - Duration::hours(1);

    // Case 1: Single MDM (Kandji) disconnect removes its device_rosters row so reconnecting
    // before the next Kandji run never resurrects the stale pre-disconnect Mac.
    {
        let h = DisconnectHarness::start(&pool).await;
        h.run_kandji("mac-stale-1.corp.example", "C02-STALE-1")
            .await;
        assert_eq!(h.roster_count("kandji").await, 1);

        h.post_ok("/api/connectors/inventory/kandji/disconnect", json!({}))
            .await;
        assert_eq!(h.roster_count("kandji").await, 0);

        h.post_ok("/api/connectors/inventory/kandji/reconnect", json!({}))
            .await;
        assert_eq!(h.roster_count("kandji").await, 0);

        let stale = host(
            "aid-stale-1",
            Some("C02-STALE-1"),
            Some("mac-stale-1.corp.example"),
            Some(recent),
        );
        let run1 = h.run_falcon(1, vec![stale]).await;
        assert_eq!(run1["outcome"], "insufficient_evidence");
        assert_eq!(run1["assessment"]["rosterSource"], Value::Null);

        h.run_kandji("mac-fresh-1.corp.example", "C02-FRESH-1")
            .await;
        assert_eq!(h.roster_count("kandji").await, 1);

        let fresh = host(
            "aid-fresh-1",
            Some("C02-FRESH-1"),
            Some("mac-fresh-1.corp.example"),
            Some(recent),
        );
        let run2 = h.run_falcon(2, vec![fresh]).await;
        assert_eq!(run2["outcome"], "passed");
        assert_eq!(run2["assessment"]["rosterSource"], "Kandji (Iru)");
        assert_eq!(run2["assessment"]["inScope"], 1);
        assert_eq!(run2["assessment"]["covered"], 1);
    }

    // Case 2: Disconnecting and reconnecting Kandji alongside a healthy Intune MDM keeps Intune
    // passing before Kandji runs again, and evaluates both once Kandji completes a new run.
    {
        let h = DisconnectHarness::start(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        device_roster::record(
            &mut tx,
            &h.workspace,
            Provider::Intune,
            &Roster {
                as_of: Utc::now() - Duration::minutes(5),
                complete: true,
                devices: vec![Device {
                    id: "intune-healthy-1".to_owned(),
                    serial_number: Some("SN-INTUNE-HEALTHY".to_owned()),
                    hostname: Some("win-healthy.corp.example".to_owned()),
                    entra_device_id: Some("44444444-4444-4444-8444-444444444444".to_owned()),
                    platform: Platform::Windows,
                    source_platform: Some("Windows".to_owned()),
                }],
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        h.run_kandji("mac-retired.corp.example", "C02-RETIRED-MAC")
            .await;

        h.post_ok("/api/connectors/inventory/kandji/disconnect", json!({}))
            .await;
        assert_eq!(h.roster_count("kandji").await, 0);
        assert_eq!(h.roster_count("intune").await, 1);

        h.post_ok("/api/connectors/inventory/kandji/reconnect", json!({}))
            .await;

        let intune_host = host(
            "aid-intune-healthy",
            Some("SN-INTUNE-HEALTHY"),
            Some("win-healthy.corp.example"),
            Some(recent),
        );
        let run1 = h.run_falcon(1, vec![intune_host.clone()]).await;
        assert_eq!(run1["outcome"], "passed");
        assert_eq!(run1["assessment"]["rosterSource"], "Microsoft Intune");
        assert_eq!(run1["assessment"]["inScope"], 1);
        assert_eq!(run1["assessment"]["covered"], 1);
        assert_eq!(run1["assessment"]["unmatched"], 0);

        h.run_kandji("mac-new.corp.example", "C02-NEW-MAC").await;
        let run2 = h.run_falcon(2, vec![intune_host]).await;
        assert_eq!(run2["outcome"], "failed");
        assert_eq!(
            run2["assessment"]["rosterSource"],
            "Microsoft Intune, Kandji (Iru)"
        );
        assert_eq!(run2["assessment"]["inScope"], 2);
        assert_eq!(run2["assessment"]["covered"], 1);
        assert_eq!(run2["assessment"]["unmatched"], 1);
    }

    // Case 3: JumpCloud same-org reconnect preserves its roster, while swapping to a different
    // org immediately clears the previous org's device_rosters row until the new org runs.
    {
        const ORG_B: &str = "6f2b3c4d5e6f7a8b9c0d1e2f";
        const SYSTEMS: &str = "/api/systems?limit=100&skip=0&sort=_id";

        let h = DisconnectHarness::start(&pool).await;
        let org_a = crate::jumpcloud_connector::test_support::ORG_ID;
        h.post_ok(
            "/api/connectors/jumpcloud/connect",
            json!({ "orgId": org_a }),
        )
        .await;

        h.fake_jc.set(
            SYSTEMS,
            crate::jumpcloud_connector::test_support::Reply::ok(jumpcloud_windows_system(
                "jc-orga-sys-1",
                "jc-orga-1.corp.example",
                "JC Org A 1",
                "SN-JC-ORGA",
                recent,
            )),
        );
        h.post_ok("/api/connectors/jumpcloud/runs", json!({})).await;
        assert_eq!(h.roster_count("jumpcloud").await, 1);

        // Same-org connect (e.g., key rotation) preserves the valid org A roster.
        h.post_ok(
            "/api/connectors/jumpcloud/connect",
            json!({ "orgId": org_a }),
        )
        .await;
        assert_eq!(h.roster_count("jumpcloud").await, 1);

        // Swapping to ORG_B clears org A's device_rosters row immediately.
        h.fake_jc.set(
            &format!("/api/organizations/{ORG_B}"),
            crate::jumpcloud_connector::test_support::Reply::ok(json!({
                "_id": ORG_B,
                "displayName": "Northwind Subsidiary",
                "settings": {
                    "requireAdminMFA": true,
                    "features": { "directoryInsights": { "enabled": true } }
                }
            })),
        );
        h.post_ok(
            "/api/connectors/jumpcloud/connect",
            json!({ "orgId": ORG_B }),
        )
        .await;
        assert_eq!(h.roster_count("jumpcloud").await, 0);

        let org_a_host = host(
            "aid-jc-orga",
            Some("SN-JC-ORGA"),
            Some("jc-orga-1.corp.example"),
            Some(recent),
        );
        let before_org_b = h.run_falcon(1, vec![org_a_host]).await;
        assert_eq!(before_org_b["outcome"], "insufficient_evidence");
        assert_eq!(before_org_b["assessment"]["rosterSource"], Value::Null);

        h.fake_jc.set(
            SYSTEMS,
            crate::jumpcloud_connector::test_support::Reply::ok(jumpcloud_windows_system(
                "jc-orgb-sys-1",
                "jc-orgb-1.corp.example",
                "JC Org B 1",
                "SN-JC-ORGB",
                recent,
            )),
        );
        h.post_ok("/api/connectors/jumpcloud/runs", json!({})).await;
        assert_eq!(h.roster_count("jumpcloud").await, 1);

        let org_b_host = host(
            "aid-jc-orgb",
            Some("SN-JC-ORGB"),
            Some("jc-orgb-1.corp.example"),
            Some(recent),
        );
        let after_org_b = h.run_falcon(2, vec![org_b_host]).await;
        assert_eq!(after_org_b["outcome"], "passed");
        assert_eq!(after_org_b["assessment"]["rosterSource"], "JumpCloud");
        assert_eq!(after_org_b["assessment"]["inScope"], 1);
        assert_eq!(after_org_b["assessment"]["covered"], 1);
    }
}

async fn falcon_coverage_rule(deployment: &Router, cookie: &str, rule_id: &str) -> Value {
    let (status, coverage) = get(deployment, "/api/connector-coverage", cookie).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    let connector = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "crowdstrike_falcon")
        .expect("crowdstrike_falcon missing from connector coverage");
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == rule_id)
        .unwrap_or_else(|| panic!("{rule_id} missing from connector coverage"))
        .clone()
}

/// End-to-end API and PostgreSQL integration test across all five new CrowdStrike Falcon rules
/// (IAN-506..IAN-510): operator settings validation & persistence, full multi-endpoint collection,
/// all six check records passing, offline `portable::verify_judged` replay, per-rule connector
/// coverage, starter control adoption & pinning, and zero leakage of credentials, raw alert
/// command lines, scan credentials, or maintenance tokens.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn all_five_new_crowdstrike_checks_pass_replay_cover_and_pin_end_to_end() {
    use super::{
        alerts_triaged, discover_asset_discovery, edr_telemetry_coverage,
        sensor_uninstall_protection, spotlight_scanner_active,
        test_support::{
            ALERTS_ENTITIES_PATH, after_page, alerts_query_path, discover_hosts_path,
            netscan_runs_entities_path, netscan_runs_query_path, netscan_scans_entities_path,
            netscan_scans_query_path, offset_page, sensor_update_policies_path,
            spotlight_closed_probe_path, spotlight_vulnerabilities_path,
        },
    };

    const SECRET_CMDLINE: &str = "powershell.exe -enc SECRET_CMDLINE_TOKEN_9941";
    const SECRET_SCAN_PASSWORD: &str = "netscan-secret-pass-7731";
    const SECRET_MAINT_TOKEN: &str = "falcon-maint-token-5528";

    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake_rippling = FakeRippling::start().await;
    fake_rippling.set(
        "/devices/?limit=100",
        vec![RipplingPage::ok(listing(
            vec![device("dev-mac", "MACOS", Some(true), Some(1), ANA)],
            None,
        ))],
    );
    let (_rippling_dir, rippling_token) = rippling::test_support::token_file();
    let rippling_config =
        rippling::Config::fixture(&workspace, fake_rippling.origin.clone(), rippling_token);

    let fake_falcon = FakeFalcon::start().await;
    let now = Utc::now();
    let recent = now - Duration::hours(1);

    let mut workstation = host(
        "aid-mac-1",
        Some("SN-DEV-MAC"),
        Some("mac.corp"),
        Some(recent),
    );
    workstation["product_type_desc"] = json!("Workstation");
    workstation["groups"] = json!([]);
    workstation["tags"] = json!([]);
    workstation["device_policies"] = json!({
        "sensor_update": {
            "policy_id": "pol-corp-1",
            "applied": true,
            "uninstall_protection": "ENABLED"
        }
    });

    let mut edge_server = host(
        "aid-srv-edge",
        Some("SN-SRV-EDGE"),
        Some("edge.corp"),
        Some(recent),
    );
    edge_server["platform_name"] = json!("Linux");
    edge_server["product_type_desc"] = json!("Server");
    edge_server["groups"] = json!(["grp-edge"]);
    edge_server["tags"] = json!(["FalconGroupingTags/edge"]);
    edge_server["device_policies"] = json!({
        "sensor_update": {
            "policy_id": "pol-corp-1",
            "applied": true,
            "uninstall_protection": "ENABLED"
        }
    });

    let mut internal_server = host(
        "aid-srv-int",
        Some("SN-SRV-INT"),
        Some("app.corp"),
        Some(recent),
    );
    internal_server["platform_name"] = json!("Linux");
    internal_server["product_type_desc"] = json!("Server");
    internal_server["groups"] = json!([]);
    internal_server["tags"] = json!([]);
    internal_server["device_policies"] = json!({
        "sensor_update": {
            "policy_id": "pol-corp-1",
            "applied": true,
            "uninstall_protection": "ENABLED"
        }
    });

    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![workstation, edge_server, internal_server],
            None,
            None,
            Some(3),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &alerts_query_path(None),
        vec![Page::ok(offset_page(
            vec![json!("alert-1")],
            Some(0),
            Some(10_000),
            Some(1),
            Vec::new(),
        ))],
    );
    fake_falcon.set_post(
        ALERTS_ENTITIES_PATH,
        vec![Page::ok(json!({
            "resources": [{
                "composite_id": "alert-1",
                "severity": 70,
                "severity_name": "High",
                "status": "in_progress",
                "product": "epp",
                "tactic": "Execution",
                "technique": "Command and Scripting Interpreter",
                "device": { "device_id": "aid-mac-1", "hostname": "mac.corp" },
                "created_timestamp": (now - Duration::hours(1)).to_rfc3339(),
                "updated_timestamp": (now - Duration::minutes(30)).to_rfc3339(),
                "cmdline": SECRET_CMDLINE
            }],
            "errors": []
        }))],
    );
    fake_falcon.set(
        &discover_hosts_path(None),
        vec![Page::ok(after_page(
            vec![json!({
                "id": "disc-1",
                "entity_type": "managed",
                "last_seen_timestamp": recent.to_rfc3339(),
                "first_discoverer_aid": "aid-mac-1",
                "last_discoverer_aid": "aid-mac-1"
            })],
            None,
            Some(1_000),
            Some(1),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &netscan_scans_query_path(None),
        vec![Page::ok(offset_page(
            vec![json!("scan-1")],
            Some(0),
            Some(100),
            Some(1),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &netscan_scans_entities_path(&["scan-1"]),
        vec![Page::ok(json!({
            "resources": [{
                "id": "scan-1",
                "name": "Corp LAN Discovery",
                "frequency": "weekly",
                "type": "discovery",
                "scheduling": {
                    "frequency": "weekly",
                    "start_date": (now - Duration::days(30)).to_rfc3339()
                },
                "next_run_timestamp": (now + Duration::days(7)).to_rfc3339(),
                "credentials": { "password": SECRET_SCAN_PASSWORD }
            }],
            "errors": []
        }))],
    );
    fake_falcon.set(
        &netscan_runs_query_path(None),
        vec![Page::ok(offset_page(
            vec![json!("run-1")],
            Some(0),
            Some(100),
            Some(1),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &netscan_runs_entities_path(&["run-1"]),
        vec![Page::ok(json!({
            "resources": [{
                "id": "run-1",
                "scan_id": "scan-1",
                "status": "done",
                "trigger_type": "scheduled",
                "start_timestamp": (now - Duration::hours(3)).to_rfc3339(),
                "end_timestamp": (now - Duration::hours(2)).to_rfc3339()
            }],
            "errors": []
        }))],
    );
    fake_falcon.set(
        &sensor_update_policies_path(None),
        vec![Page::ok(offset_page(
            vec![json!({
                "id": "pol-corp-1",
                "name": "Corp Standard",
                "platform_name": "Mac",
                "enabled": true,
                "settings": {
                    "build": "7.18.18804.0",
                    "uninstall_protection": "ENABLED",
                    "maintenance_token": SECRET_MAINT_TOKEN
                }
            })],
            Some(0),
            Some(5_000),
            Some(1),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &spotlight_vulnerabilities_path(None),
        vec![Page::ok(after_page(
            vec![json!({
                "id": "vuln-1",
                "aid": "aid-srv-edge",
                "status": "open",
                "created_timestamp": (now - Duration::hours(6)).to_rfc3339(),
                "updated_timestamp": recent.to_rfc3339(),
                "cve": { "id": "CVE-2026-0001", "severity": "HIGH" },
                "host_info": {
                    "hostname": "edge.corp",
                    "platform": "Linux",
                    "internet_exposure": "Yes"
                }
            })],
            None,
            Some(5_000),
            Some(1),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &spotlight_closed_probe_path(),
        vec![Page::ok(after_page(
            Vec::new(),
            None,
            Some(100),
            Some(0),
            Vec::new(),
        ))],
    );

    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );
    let deployment = app(&pool, None)
        .layer(Extension(rippling_config))
        .layer(Extension(falcon_config));
    let other_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let reviewer = sign_in(&pool, &deployment, &workspace, "rahul", Role::Reviewer).await;
    let tester = sign_in(&pool, &deployment, &workspace, "tomas", Role::Tester).await;
    let participant = sign_in(&pool, &deployment, &workspace, "ines", Role::Participant).await;
    let other_operator =
        sign_in(&pool, &deployment, &other_workspace, "omar", Role::Operator).await;

    // Activate Essential Eight and ISO 27001, then adopt starter controls for pinning.
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let (status, e8_act) = post(
        &deployment,
        "/api/framework-packs/shipped/au-essential-eight/2023-11-ism-2026.09.4/activation",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "activate-e8",
            "active": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{e8_act}");

    let shipped = library::shipped().unwrap_or_else(|_| panic!("shipped starter library"));
    assert!(shipped.version >= 59, "got version {}", shipped.version);
    let (status, adopted) = post(
        &deployment,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "adopt-falcon-e8-controls",
            "libraryVersion": shipped.version,
            "packs": [
                {"framework": "iso-iec-27001", "edition": "2022"},
                {"framework": "au-essential-eight", "edition": "2023-11-ism-2026.09.4"}
            ],
            "entryIds": [
                "asset-inventory",
                "vulnerability-management",
                "logging-and-monitoring",
                "incident-response",
                "malware-protection"
            ],
            "ownerMemberId": "priya",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let control_for = |entry_id: &str| -> String {
        adopted["adoption"]["created"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["entryId"] == entry_id)
            .unwrap_or_else(|| panic!("missing created control for {entry_id}"))["controlId"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    // Non-operator roles (Reviewer, Tester, Participant) cannot modify settings (403).
    for (role_name, cookie) in [
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        let (status, _) = put(
            &deployment,
            &format!(
                "/api/test-catalog/{}/settings/{}",
                alerts_triaged::RULE_ID,
                alerts_triaged::MINIMUM_SEVERITY.key
            ),
            cookie,
            json!({"state": "operator", "value": {"kind": "label", "label": "high"}}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role_name}");
    }

    // Invalid hours (0) and invalid severity are rejected with 400.
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            alerts_triaged::RULE_ID,
            alerts_triaged::HIGH_TRIAGE_SLA_HOURS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "label", "label": "0"}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            alerts_triaged::RULE_ID,
            alerts_triaged::MINIMUM_SEVERITY.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "label", "label": "extreme"}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Configure operator settings for all parameter-bearing CrowdStrike rules.
    configure_falcon_settings(&deployment, &operator).await;
    for (rule_id, key, value) in [
        (
            alerts_triaged::RULE_ID,
            alerts_triaged::MINIMUM_SEVERITY.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "high"}}),
        ),
        (
            alerts_triaged::RULE_ID,
            alerts_triaged::CRITICAL_TRIAGE_SLA_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "4"}}),
        ),
        (
            alerts_triaged::RULE_ID,
            alerts_triaged::HIGH_TRIAGE_SLA_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "24"}}),
        ),
        (
            discover_asset_discovery::RULE_ID,
            discover_asset_discovery::REQUIRE_NETWORK_SCANS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            edr_telemetry_coverage::RULE_ID,
            edr_telemetry_coverage::MAX_LAST_SEEN_STALENESS_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "24"}}),
        ),
        (
            edr_telemetry_coverage::RULE_ID,
            edr_telemetry_coverage::FALCON_INSIGHT_XDR_CONFIRMED.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            edr_telemetry_coverage::RULE_ID,
            edr_telemetry_coverage::INTERNET_FACING_HOST_GROUPS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["grp-edge"]}}),
        ),
        (
            edr_telemetry_coverage::RULE_ID,
            edr_telemetry_coverage::INTERNET_FACING_HOST_TAGS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["FalconGroupingTags/edge"]}}),
        ),
        (
            spotlight_scanner_active::RULE_ID,
            spotlight_scanner_active::MAX_EVALUATION_AGE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
        ),
        (
            spotlight_scanner_active::RULE_ID,
            spotlight_scanner_active::INTERNET_FACING_HOST_GROUPS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["grp-edge"]}}),
        ),
        (
            spotlight_scanner_active::RULE_ID,
            spotlight_scanner_active::INTERNET_FACING_HOST_TAGS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["FalconGroupingTags/edge"]}}),
        ),
    ] {
        let (status, body) = put(
            &deployment,
            &format!("/api/test-catalog/{rule_id}/settings/{key}"),
            &operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}/{key}: {body}");
    }

    // Populate Rippling device roster, then run CrowdStrike Falcon.
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_rippling_runs(&pool, &workspace, 1).await;

    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 1).await;

    let (status, connection) =
        get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["scopes"].as_array().unwrap().len(), 6);
    for idx in 0..6 {
        assert_eq!(connection["scopes"][idx]["granted"], true, "scope {idx}");
    }

    // Verify all six checks recorded as Passed, replay offline, count as covered, and pin cleanly.
    let rule_to_control: [(&str, Option<&str>); 6] = [
        (RULE.id, None),
        (alerts_triaged::RULE_ID, Some("incident-response")),
        (discover_asset_discovery::RULE_ID, Some("asset-inventory")),
        (
            edr_telemetry_coverage::RULE_ID,
            Some("logging-and-monitoring"),
        ),
        (
            sensor_uninstall_protection::RULE_ID,
            Some("malware-protection"),
        ),
        (
            spotlight_scanner_active::RULE_ID,
            Some("vulnerability-management"),
        ),
    ];

    let mut exported_texts = Vec::new();
    for (rule_id, pin_entry) in rule_to_control {
        let (check_id, outcome): (String, String) = sqlx::query_as(
            "SELECT r.check_id, c.status::text
             FROM connector_check_records r
             JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
             WHERE r.workspace_id = $1 AND r.provider = 'crowdstrike_falcon' AND r.rule_id = $2
             ORDER BY c.checked_at DESC, r.check_id DESC
             LIMIT 1",
        )
        .bind(&workspace)
        .bind(rule_id)
        .fetch_one(&pool)
        .await
        .unwrap_or_else(|e| panic!("missing check record for {rule_id}: {e}"));
        assert_eq!(outcome, "passed", "{rule_id}");

        let (bytes, digest) = export_check(&deployment, &operator, &workspace, &check_id).await;
        let verified =
            portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
                .unwrap_or_else(|e| panic!("portable replay failed for {rule_id}: {e:?}"));
        assert_eq!(verified.outcome.as_str(), "passed", "{rule_id}");
        exported_texts.push(String::from_utf8(bytes).unwrap());

        let cov = falcon_coverage_rule(&deployment, &operator, rule_id).await;
        assert_eq!(cov["covers"], true, "{rule_id}: {cov}");

        // Cross-workspace operator gets 404 on every newly recorded CrowdStrike check ID.
        let (other_status, _) = get(
            &deployment,
            &format!("/api/checks/{check_id}"),
            &other_operator,
        )
        .await;
        assert_eq!(
            other_status,
            StatusCode::NOT_FOUND,
            "cross-workspace operator must get 404 on {rule_id} check {check_id}"
        );

        if let Some(entry_id) = pin_entry {
            let control_id = control_for(entry_id);
            let (status, review) = get(
                &deployment,
                &format!("/api/checks/{check_id}/review"),
                &operator,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{rule_id}: {review}");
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
            assert_eq!(
                status,
                StatusCode::CREATED,
                "{rule_id} -> {entry_id}: {link}"
            );
            assert_eq!(link["link"]["result"], "passed", "{rule_id}");
        }
    }

    // Verify no OAuth secrets, bearer tokens, raw alert command lines, scan credentials, or
    // maintenance tokens appear in any response, DB row, or exported portable record.
    let receipts: Vec<Value> =
        sqlx::query_scalar("SELECT receipt FROM crowdstrike_falcon_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap();
    let records: Vec<Value> =
        sqlx::query_scalar("SELECT record FROM connector_check_records WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut haystacks = vec![connection.to_string()];
    haystacks.extend(exported_texts);
    haystacks.extend(receipts.into_iter().map(|v| v.to_string()));
    haystacks.extend(records.into_iter().map(|v| v.to_string()));
    assert_no_secrets_leaked(
        &haystacks,
        &[
            CLIENT_SECRET,
            ACCESS_TOKEN,
            SECRET_CMDLINE,
            SECRET_SCAN_PASSWORD,
            SECRET_MAINT_TOKEN,
        ],
    );
}

/// Per-rule scope isolation (`Alerts: READ` 403 and optional `Network scanning: READ` 403 leave
/// unaffected rules passing & covered), live per-rule connector-coverage re-evaluation when one
/// rule's settings change, and direct Essential Eight requirements on `/api/test-catalog/{rule}`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn per_rule_scope_isolation_and_live_coverage_re_evaluation_across_falcon_rules() {
    use super::{
        alerts_triaged, discover_asset_discovery, edr_telemetry_coverage,
        sensor_uninstall_protection, spotlight_scanner_active,
        test_support::{
            after_page, alerts_query_path, discover_hosts_path, netscan_scans_query_path,
            offset_page, sensor_update_policies_path, spotlight_closed_probe_path,
            spotlight_vulnerabilities_path,
        },
    };

    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake_falcon = FakeFalcon::start().await;
    let now = Utc::now();
    let recent = now - Duration::hours(1);

    let mut workstation = host("aid-ws-1", Some("SN-WS-1"), Some("ws.corp"), Some(recent));
    workstation["product_type_desc"] = json!("Workstation");
    workstation["device_policies"] = json!({
        "sensor_update": {
            "policy_id": "pol-1",
            "applied": true,
            "uninstall_protection": "ENABLED"
        }
    });

    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![workstation],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    // Alerts: READ -> 403 Forbidden.
    fake_falcon.set(
        &alerts_query_path(None),
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({"errors": [{"code": 403, "message": "missing Alerts: READ"}]}),
        )],
    );
    // Discover: Assets: READ -> 200 OK.
    fake_falcon.set(
        &discover_hosts_path(None),
        vec![Page::ok(after_page(
            vec![json!({
                "id": "disc-1",
                "entity_type": "managed",
                "last_seen_timestamp": recent.to_rfc3339(),
                "first_discoverer_aid": "aid-ws-1",
                "last_discoverer_aid": "aid-ws-1"
            })],
            None,
            Some(1_000),
            Some(1),
            Vec::new(),
        ))],
    );
    // Optional Network scanning: READ -> 403 Forbidden (must not block Discover when false).
    fake_falcon.set(
        &netscan_scans_query_path(None),
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({"errors": [{"code": 403, "message": "missing Network scanning: READ"}]}),
        )],
    );
    // Sensor update policies: READ -> 200 OK.
    fake_falcon.set(
        &sensor_update_policies_path(None),
        vec![Page::ok(offset_page(
            vec![json!({
                "id": "pol-1",
                "name": "Standard",
                "platform_name": "Mac",
                "enabled": true,
                "settings": { "build": "7.18", "uninstall_protection": "ENABLED" }
            })],
            Some(0),
            Some(5_000),
            Some(1),
            Vec::new(),
        ))],
    );
    // Spotlight: Vulnerabilities: READ -> 200 OK (empty open/reopen query + recent closed probe).
    fake_falcon.set(
        &spotlight_vulnerabilities_path(None),
        vec![Page::ok(after_page(
            Vec::new(),
            None,
            Some(5_000),
            Some(0),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &spotlight_closed_probe_path(),
        vec![Page::ok(after_page(
            vec![json!({
                "id": "vuln-1",
                "aid": "aid-ws-1",
                "status": "closed",
                "created_timestamp": (now - Duration::hours(5)).to_rfc3339(),
                "updated_timestamp": recent.to_rfc3339(),
                "host_info": { "hostname": "ws.corp", "platform": "Mac", "internet_exposure": "No" }
            })],
            None,
            Some(100),
            Some(1),
            Vec::new(),
        ))],
    );

    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );
    let deployment = app(&pool, None).layer(Extension(falcon_config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    let (status, _) = post(
        &deployment,
        "/api/framework-packs/shipped/au-essential-eight/2023-11-ism-2026.09.4/activation",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "activate-e8-iso",
            "active": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Verify catalog detail surfaces only the strict direct Essential Eight requirement codes.
    for (rule_id, expected_ism) in [
        (alerts_triaged::RULE_ID, "ISM-1228"),
        (discover_asset_discovery::RULE_ID, "ISM-1807"),
        (spotlight_scanner_active::RULE_ID, "ISM-1808"),
    ] {
        let (status, detail) = get(
            &deployment,
            &format!("/api/test-catalog/{rule_id}"),
            &operator,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}: {detail}");
        let reqs = detail["entry"]["requirements"].as_array().unwrap();
        assert!(
            reqs.iter().any(|req| req["identifier"] == expected_ism),
            "{rule_id} missing direct mapping {expected_ism}: {reqs:?}"
        );
    }
    for rule_id in [
        edr_telemetry_coverage::RULE_ID,
        sensor_uninstall_protection::RULE_ID,
    ] {
        let (status, detail) = get(
            &deployment,
            &format!("/api/test-catalog/{rule_id}"),
            &operator,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}: {detail}");
        let reqs = detail["entry"]["requirements"].as_array().unwrap();
        assert!(
            reqs.is_empty(),
            "{rule_id} must return empty direct requirements: {reqs:?}"
        );
    }

    for (rule_id, key, value) in [
        (
            alerts_triaged::RULE_ID,
            alerts_triaged::MINIMUM_SEVERITY.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "high"}}),
        ),
        (
            alerts_triaged::RULE_ID,
            alerts_triaged::CRITICAL_TRIAGE_SLA_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "4"}}),
        ),
        (
            alerts_triaged::RULE_ID,
            alerts_triaged::HIGH_TRIAGE_SLA_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "24"}}),
        ),
        (
            discover_asset_discovery::RULE_ID,
            discover_asset_discovery::REQUIRE_NETWORK_SCANS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "false"}}),
        ),
        (
            edr_telemetry_coverage::RULE_ID,
            edr_telemetry_coverage::MAX_LAST_SEEN_STALENESS_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "24"}}),
        ),
        (
            edr_telemetry_coverage::RULE_ID,
            edr_telemetry_coverage::FALCON_INSIGHT_XDR_CONFIRMED.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            spotlight_scanner_active::RULE_ID,
            spotlight_scanner_active::MAX_EVALUATION_AGE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
        ),
    ] {
        let (status, body) = put(
            &deployment,
            &format!("/api/test-catalog/{rule_id}/settings/{key}"),
            &operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}/{key}: {body}");
    }

    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 1).await;

    let (_, conn) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["scopes"][0]["granted"], true); // Hosts: READ
    assert_eq!(conn["scopes"][1]["granted"], false); // Alerts: READ
    assert_eq!(conn["scopes"][2]["granted"], true); // Assets: READ
    assert_eq!(conn["scopes"][3]["granted"], Value::Null); // Optional Network scanning: READ
    assert_eq!(conn["scopes"][4]["granted"], true); // Sensor update policies: READ
    assert_eq!(conn["scopes"][5]["granted"], true); // Vulnerabilities: READ

    // Alerts rule is uncovered; Discover, EDR, Uninstall Protection, and Spotlight are all covered.
    assert_eq!(
        falcon_coverage_rule(&deployment, &operator, alerts_triaged::RULE_ID).await["covers"],
        false
    );
    for covered_rule in [
        discover_asset_discovery::RULE_ID,
        edr_telemetry_coverage::RULE_ID,
        sensor_uninstall_protection::RULE_ID,
        spotlight_scanner_active::RULE_ID,
    ] {
        assert_eq!(
            falcon_coverage_rule(&deployment, &operator, covered_rule).await["covers"],
            true,
            "{covered_rule} must stay covered independently of Alerts: READ 403"
        );
    }

    // Clearing Spotlight's max_evaluation_age_days flips ONLY Spotlight's coverage to false.
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            spotlight_scanner_active::RULE_ID,
            spotlight_scanner_active::MAX_EVALUATION_AGE_DAYS.key
        ),
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        falcon_coverage_rule(&deployment, &operator, spotlight_scanner_active::RULE_ID).await["covers"],
        false
    );
    assert_eq!(
        falcon_coverage_rule(&deployment, &operator, sensor_uninstall_protection::RULE_ID).await["covers"],
        true
    );
    assert_eq!(
        falcon_coverage_rule(&deployment, &operator, discover_asset_discovery::RULE_ID).await["covers"],
        true
    );

    // Switching require_network_scans from false to true makes Discover replay to insufficient
    // (because Network scanning: READ was 403), flipping Discover's coverage to false.
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            discover_asset_discovery::RULE_ID,
            discover_asset_discovery::REQUIRE_NETWORK_SCANS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        falcon_coverage_rule(&deployment, &operator, discover_asset_discovery::RULE_ID).await["covers"],
        false
    );
}

fn frozen_pre_pr_receipt_json() -> Value {
    json!({
        "ruleVersion": "crowdstrike-falcon-sensor-coverage@1",
        "inputs": {
            "observedAt": "2026-12-01T12:00:00Z",
            "roster": {
                "provider": "rippling",
                "roster": {
                    "asOf": "2026-12-01T11:55:00Z",
                    "complete": true,
                    "devices": [{
                        "id": "dev-legacy-1",
                        "serialNumber": "SN-LEGACY-01",
                        "hostname": "legacy-mac.corp.example",
                        "entraDeviceId": null,
                        "platform": "macos",
                        "sourcePlatform": "macOS"
                    }]
                }
            },
            "hosts": [{
                "deviceId": "aid-legacy-1",
                "serialNumber": "SN-LEGACY-01",
                "hostname": "legacy-mac.corp.example",
                "platformName": "Mac",
                "osVersion": "macOS 15.1",
                "agentVersion": "7.18.18804.0",
                "lastSeen": "2026-12-01T11:00:00Z",
                "status": "normal",
                "reducedFunctionalityMode": "no"
            }],
            "hostsError": null,
            "missingScopes": []
        },
        "parameters": {
            "maxDaysSinceLastSeen": 7,
            "maxComputersWithoutSerial": 0,
            "excludedSerialNumbers": []
        },
        "assessment": {
            "outcome": "passed",
            "coverage": "complete",
            "coverageReasons": [],
            "missingParameters": [],
            "rosterSource": "Rippling",
            "rosterComplete": true,
            "inScope": 1,
            "covered": 1,
            "stale": 0,
            "unmatched": 0,
            "undecided": 0,
            "excluded": 0,
            "withoutSerial": 0,
            "computers": [{
                "deviceId": "dev-legacy-1",
                "serialNumber": "SN-LEGACY-01",
                "hostname": "legacy-mac.corp.example",
                "platform": "macos",
                "matchedFalconDeviceId": "aid-legacy-1",
                "matchedBy": "serial",
                "agentVersion": "7.18.18804.0",
                "lastSeen": "2026-12-01T11:00:00Z",
                "standing": "covered",
                "reason": "Matched a Falcon host reporting within the last-seen window."
            }],
            "unmatchedComputers": [],
            "unmatchedHosts": []
        }
    })
}

async fn insert_frozen_pre_pr_run(pool: &PgPool, workspace: &str, config: &Config) {
    use super::test_support::settings_with;
    use crate::connector_contract::health::{self, HealthChange, HealthState};

    let frozen_json = frozen_pre_pr_receipt_json();
    let receipt: Receipt = serde_json::from_value(frozen_json.clone()).unwrap();
    assert!(!receipt.inputs.multi_rule_collected);
    assert_eq!(receipt.replay_recorded(), Some(Outcome::Passed));

    let settings = settings_with(Some(7), Some(0), Some(vec![]));
    let started_at = receipt.inputs.observed_at - Duration::seconds(1);
    let sensor_check = super::rules::result(
        workspace,
        config.base_url(),
        &config.target_name(),
        &receipt.inputs,
        &receipt.assessment,
        &settings,
        started_at,
    );

    let mut tx = pool.begin().await.unwrap();
    let check_id = crate::connector_contract::store::record(&mut tx, workspace, &sensor_check)
        .await
        .unwrap();
    health::record_change(
        &mut tx,
        workspace,
        super::PROVIDER,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO crowdstrike_falcon_runs (workspace_id, base_url, trigger,
             requested_by_member_id, started_at, finished_at, outcome, complete, failure,
             check_id, receipt)
         VALUES ($1, $2, 'manual', 'priya', $3, $4, 'passed', true, NULL, $5, $6)",
    )
    .bind(workspace)
    .bind(config.base_url())
    .bind(started_at)
    .bind(receipt.inputs.observed_at)
    .bind(&check_id)
    .bind(sqlx::types::Json(&frozen_json))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// Inserts a literal frozen pre-PR `Receipt` JSON (matching `origin/main`) directly into
/// `crowdstrike_falcon_runs` and verifies `GET /api/connectors/crowdstrike-falcon` isolates
/// secondary scopes to `null` while `GET /api/connector-coverage` marks only `sensor-coverage`
/// covered and leaves all five new rules uncovered (`384-9`).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn frozen_pre_pr_receipt_replays_scopes_and_coverage_over_http() {
    use super::{
        alerts_triaged, discover_asset_discovery, edr_telemetry_coverage,
        sensor_uninstall_protection, spotlight_scanner_active,
    };

    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake_falcon = FakeFalcon::start().await;
    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );
    let deployment = app(&pool, None).layer(Extension(falcon_config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    configure_falcon_settings(&deployment, &operator).await;
    insert_frozen_pre_pr_run(&pool, &workspace, &falcon_config).await;

    let (status, conn) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "verified");
    assert_eq!(conn["latestRun"]["outcome"], "passed");
    assert_eq!(conn["latestRun"]["assessment"]["rosterSource"], "Rippling");
    assert_eq!(conn["scopes"].as_array().unwrap().len(), 6);
    assert_eq!(conn["scopes"][0]["granted"], true);
    for idx in 1..6 {
        assert_eq!(
            conn["scopes"][idx]["granted"],
            Value::Null,
            "pre-PR receipt must keep scope {idx} granted == null"
        );
    }

    assert_eq!(
        falcon_coverage_rule(&deployment, &operator, RULE.id).await["covers"],
        true
    );
    for new_rule in [
        alerts_triaged::RULE_ID,
        discover_asset_discovery::RULE_ID,
        edr_telemetry_coverage::RULE_ID,
        sensor_uninstall_protection::RULE_ID,
        spotlight_scanner_active::RULE_ID,
    ] {
        assert_eq!(
            falcon_coverage_rule(&deployment, &operator, new_rule).await["covers"],
            false,
            "pre-PR receipt must keep {new_rule} uncovered"
        );
    }

    // Clearing sensor-coverage's window flips its coverage to false via offline replay.
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, MAX_DAYS_SINCE_LAST_SEEN.key
        ),
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        falcon_coverage_rule(&deployment, &operator, RULE.id).await["covers"],
        false
    );
}

/// Verifies `crowdstrike_falcon::decided_rules` returns the exact decided rule set across empty
/// history, frozen pre-PR receipts, multi-rule runs, live setting updates, and corrupt receipts,
/// matching per-rule `rule_scope_decided` and `GET /api/connector-coverage` (`384-24`).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn decided_rules_batch_matches_per_rule_scope_decided_and_handles_legacy_receipts() {
    use std::collections::BTreeSet;

    use super::{
        RULES, alerts_triaged, discover_asset_discovery, edr_telemetry_coverage,
        sensor_uninstall_protection, spotlight_scanner_active,
        test_support::{
            after_page, alerts_query_path, discover_hosts_path, netscan_scans_query_path,
            offset_page, sensor_update_policies_path, spotlight_closed_probe_path,
            spotlight_vulnerabilities_path,
        },
    };

    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let now = Utc::now();
    let recent = now - Duration::hours(1);

    let fake_rippling = FakeRippling::start().await;
    fake_rippling.set(
        "/devices/?limit=100",
        vec![RipplingPage::ok(listing(
            vec![device("dev-mac", "MACOS", Some(true), Some(1), ANA)],
            None,
        ))],
    );
    let (_rippling_dir, rippling_token) = rippling::test_support::token_file();
    let rippling_config =
        rippling::Config::fixture(&workspace, fake_rippling.origin.clone(), rippling_token);

    let fake_falcon = FakeFalcon::start().await;
    let mut workstation = host(
        "aid-mac-1",
        Some("SN-DEV-MAC"),
        Some("mac.corp"),
        Some(recent),
    );
    workstation["product_type_desc"] = json!("Workstation");
    workstation["device_policies"] = json!({
        "sensor_update": {
            "policy_id": "pol-1",
            "applied": true,
            "uninstall_protection": "ENABLED"
        }
    });
    fake_falcon.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![workstation],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &alerts_query_path(None),
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({"errors": [{"code": 403, "message": "missing Alerts: READ"}]}),
        )],
    );
    fake_falcon.set(
        &discover_hosts_path(None),
        vec![Page::ok(after_page(
            vec![json!({
                "id": "disc-1",
                "entity_type": "managed",
                "last_seen_timestamp": recent.to_rfc3339(),
                "first_discoverer_aid": "aid-mac-1",
                "last_discoverer_aid": "aid-mac-1"
            })],
            None,
            Some(1_000),
            Some(1),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &netscan_scans_query_path(None),
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({"errors": [{"code": 403, "message": "missing Network scanning: READ"}]}),
        )],
    );
    fake_falcon.set(
        &sensor_update_policies_path(None),
        vec![Page::ok(offset_page(
            vec![json!({
                "id": "pol-1",
                "name": "Standard",
                "platform_name": "Mac",
                "enabled": true,
                "settings": { "build": "7.18", "uninstall_protection": "ENABLED" }
            })],
            Some(0),
            Some(5_000),
            Some(1),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &spotlight_vulnerabilities_path(None),
        vec![Page::ok(after_page(
            Vec::new(),
            None,
            Some(5_000),
            Some(0),
            Vec::new(),
        ))],
    );
    fake_falcon.set(
        &spotlight_closed_probe_path(),
        vec![Page::ok(after_page(
            vec![json!({
                "id": "vuln-1",
                "aid": "aid-mac-1",
                "status": "closed",
                "created_timestamp": (now - Duration::hours(5)).to_rfc3339(),
                "updated_timestamp": recent.to_rfc3339(),
                "host_info": { "hostname": "mac.corp", "platform": "Mac", "internet_exposure": "No" }
            })],
            None,
            Some(100),
            Some(1),
            Vec::new(),
        ))],
    );

    let (_falcon_dir, falcon_secret) = secret_file();
    let falcon_config = Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        CLIENT_ID,
        falcon_secret,
    );
    let deployment = app(&pool, None)
        .layer(Extension(rippling_config))
        .layer(Extension(falcon_config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    async fn assert_matches(
        expected: std::collections::BTreeSet<&'static str>,
        pool: &PgPool,
        workspace: &str,
        base_url: &str,
    ) {
        let mut conn = pool.acquire().await.unwrap();
        let batch = super::decided_rules(&mut conn, workspace, base_url)
            .await
            .unwrap();
        assert_eq!(batch, expected);
        for rule in super::RULES {
            let per_rule = super::rule_scope_decided(&mut conn, workspace, base_url, rule.id)
                .await
                .unwrap();
            assert_eq!(per_rule, batch.contains(rule.id), "rule {}", rule.id);
        }
    }

    // 1. No runs yet -> empty set.
    assert_matches(BTreeSet::new(), &pool, &workspace, falcon_config.base_url()).await;

    // 2. Frozen pre-PR receipt -> only sensor-coverage decided.
    configure_falcon_settings(&deployment, &operator).await;
    insert_frozen_pre_pr_run(&pool, &workspace, &falcon_config).await;
    assert_matches(
        BTreeSet::from([RULE.id]),
        &pool,
        &workspace,
        falcon_config.base_url(),
    )
    .await;

    // 3. Multi-rule run with Alerts 403 and optional NetScan 403 -> 5 decided rules.
    for (rule_id, key, value) in [
        (
            alerts_triaged::RULE_ID,
            alerts_triaged::MINIMUM_SEVERITY.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "high"}}),
        ),
        (
            alerts_triaged::RULE_ID,
            alerts_triaged::CRITICAL_TRIAGE_SLA_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "4"}}),
        ),
        (
            alerts_triaged::RULE_ID,
            alerts_triaged::HIGH_TRIAGE_SLA_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "24"}}),
        ),
        (
            discover_asset_discovery::RULE_ID,
            discover_asset_discovery::REQUIRE_NETWORK_SCANS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "false"}}),
        ),
        (
            edr_telemetry_coverage::RULE_ID,
            edr_telemetry_coverage::MAX_LAST_SEEN_STALENESS_HOURS.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "24"}}),
        ),
        (
            edr_telemetry_coverage::RULE_ID,
            edr_telemetry_coverage::FALCON_INSIGHT_XDR_CONFIRMED.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            spotlight_scanner_active::RULE_ID,
            spotlight_scanner_active::MAX_EVALUATION_AGE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
        ),
    ] {
        let (status, body) = put(
            &deployment,
            &format!("/api/test-catalog/{rule_id}/settings/{key}"),
            &operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}/{key}: {body}");
    }

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_rippling_runs(&pool, &workspace, 1).await;

    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 2).await;

    let expected_five = BTreeSet::from([
        RULE.id,
        discover_asset_discovery::RULE_ID,
        edr_telemetry_coverage::RULE_ID,
        sensor_uninstall_protection::RULE_ID,
        spotlight_scanner_active::RULE_ID,
    ]);
    assert_matches(
        expected_five.clone(),
        &pool,
        &workspace,
        falcon_config.base_url(),
    )
    .await;
    for rule in RULES {
        assert_eq!(
            falcon_coverage_rule(&deployment, &operator, rule.id).await["covers"],
            expected_five.contains(rule.id),
            "coverage mismatch for {}",
            rule.id
        );
    }

    // 4. Setting changes drop Spotlight and Discover without affecting the other decided rules.
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            spotlight_scanner_active::RULE_ID,
            spotlight_scanner_active::MAX_EVALUATION_AGE_DAYS.key
        ),
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            discover_asset_discovery::RULE_ID,
            discover_asset_discovery::REQUIRE_NETWORK_SCANS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let expected_three = BTreeSet::from([
        RULE.id,
        edr_telemetry_coverage::RULE_ID,
        sensor_uninstall_protection::RULE_ID,
    ]);
    assert_matches(
        expected_three.clone(),
        &pool,
        &workspace,
        falcon_config.base_url(),
    )
    .await;
    for rule in RULES {
        assert_eq!(
            falcon_coverage_rule(&deployment, &operator, rule.id).await["covers"],
            expected_three.contains(rule.id),
            "post-update coverage mismatch for {}",
            rule.id
        );
    }

    // 5. Corrupt newest receipt row fails closed to empty set without error.
    sqlx::query(
        "INSERT INTO crowdstrike_falcon_runs (workspace_id, base_url, trigger,
             requested_by_member_id, started_at, finished_at, outcome, complete, failure,
             check_id, receipt)
         VALUES ($1, $2, 'manual', 'priya', $3, $4, 'passed', true, NULL, 'corrupt-check', $5)",
    )
    .bind(&workspace)
    .bind(falcon_config.base_url())
    .bind(now - Duration::seconds(1))
    .bind(now)
    .bind(sqlx::types::Json(json!({"corrupt": true})))
    .execute(&pool)
    .await
    .unwrap();
    assert_matches(BTreeSet::new(), &pool, &workspace, falcon_config.base_url()).await;
}
