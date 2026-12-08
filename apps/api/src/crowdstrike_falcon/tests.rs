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

async fn recorded_falcon_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..200 {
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
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the CrowdStrike Falcon run did not record");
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
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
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
        "POST /oauth2/token",
        "GET /devices/combined/devices/v1",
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
                vec![host(
                    "aid-jamf-1",
                    Some("C02SN401"),
                    Some("mac-jamf-401.corp.example"),
                    Some(recent),
                )],
                None,
                None,
                Some(1),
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
    let (_, conn_jamf) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(conn_jamf["latestRun"]["outcome"], "passed");
    assert_eq!(
        conn_jamf["latestRun"]["assessment"]["rosterSource"],
        "Jamf Pro"
    );
    assert_eq!(conn_jamf["latestRun"]["assessment"]["inScope"], 1);
    assert_eq!(conn_jamf["latestRun"]["assessment"]["covered"], 1);
}
