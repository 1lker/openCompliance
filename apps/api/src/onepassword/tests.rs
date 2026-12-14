//! 1Password router and database integration tests against a disposable PostgreSQL database and
//! synthetic local 1Password server. No test calls live 1Password APIs.

use std::{path::Path, time::Duration};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{NaiveDate, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, RunError, claim_due, deadline,
    rules::{
        APPROVED_UNMATCHED_ACCOUNTS, LEAVER_GRACE_DAYS, MFA_RULE, Outcome, RULE, Receipt,
        SSO_ENFORCED,
    },
    run_scheduled,
    test_support::{
        ACCESS_TOKEN, ACCOUNT_ID, AUDIT_EVENTS_PATH, CLIENT_ID, CLIENT_SECRET, FakeOnePassword,
        Page, USERS_FIRST_PAGE, complete_roster, events_page, hr_person, incomplete_roster,
        mfa_event, op_user, secret_file, sign_in_event, users_page,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::{Provider, portable},
    control_register::starter_controls::library,
    hr_roster::{self, Status as HrStatus},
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

async fn get_raw(deployment: &Router, path: &str, cookie: &str) -> (StatusCode, Vec<u8>) {
    let response = deployment
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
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

async fn recorded_onepassword_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM onepassword_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM onepassword_check_schedules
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
    panic!("the 1Password run did not record");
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

async fn onepassword_coverage_connector(deployment: &Router, cookie: &str) -> Value {
    let (status, coverage) = get(deployment, "/api/connector-coverage", cookie).await;
    assert_eq!(status, StatusCode::OK, "{coverage}");
    coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "onepassword")
        .expect("onepassword missing from connector coverage")
        .clone()
}

fn coverage_rule_by_id<'a>(connector: &'a Value, rule_id: &str) -> &'a Value {
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["ruleId"] == rule_id)
        .unwrap_or_else(|| panic!("{rule_id} missing from connector coverage"))
}

fn coverage_rule(connector: &Value) -> &Value {
    coverage_rule_by_id(connector, RULE.id)
}

async fn onepassword_coverage_test(deployment: &Router, cookie: &str) -> Value {
    coverage_rule(&onepassword_coverage_connector(deployment, cookie).await).clone()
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
fn setup_doc_documents_onepassword_scopes_regions_settings_and_scim_caveat() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&path).expect("docs/connector-setup.md readable");
    let start = doc
        .find("## 1Password setup")
        .expect("1Password setup section missing");
    let section = &doc[start..];

    for expected in [
        "users.view",
        "audit-events.view",
        "POST /v1/oauth/token",
        "GET /v1/accounts/{account}/users",
        "GET /v3/accounts/{account}/audit-events",
        "120-day",
        "Business",
        "Enterprise",
        "SCIM",
        "OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE",
        "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
        "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
        "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID",
        "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
        "https://api.1password.com",
        "https://api.1password.ca",
        "https://api.1password.eu",
        "https://api.ent.1password.com",
        "leaverGraceDays",
        "approvedUnmatchedAccounts",
        "approved_unmatched_accounts",
        "ssoEnforced",
        "sso_enforced",
        "onepassword-enrolment-and-leavers@2",
        "onepassword-mfa-not-disabled@1",
        "leavers-and-movers",
        "authentication-standard",
        "vault item",
    ] {
        assert!(
            section.contains(expected),
            "docs/connector-setup.md 1Password section missing {expected:?}"
        );
    }
    assert!(
        !section.contains("access-requests"),
        "docs/connector-setup.md 1Password section must not claim access-requests in @1"
    );
}

/// HR people roster + 1Password users + 120-day MFA/sign-in audit events pass, replay offline
/// through both Receipt and portable Bundle::replay_judged, mark Connector Coverage covered, and
/// pin to the adopted leavers-and-movers starter control with zero secrets leaked.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_hr_roster_to_onepassword_passes_replays_covers_and_pins() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeOnePassword::start().await;
    let now = Utc::now();
    fake.serve_enrolled_and_suspended(now);
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
    );

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Seed a complete HR people roster directly into hr_rosters (same table HR connectors write).
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person(
                "p-ana",
                HrStatus::Active,
                Some("ana@northwind.example"),
                None,
            ),
            hr_person(
                "p-ben",
                HrStatus::Active,
                Some("ben@northwind.example"),
                None,
            ),
            hr_person(
                "p-cleo",
                HrStatus::Leaver,
                Some("cleo@northwind.example"),
                NaiveDate::from_ymd_opt(2026, 11, 1),
            ),
        ],
    );
    let mut conn = pool.acquire().await.unwrap();
    hr_roster::record(&mut conn, &workspace, roster.provider, &roster.roster)
        .await
        .unwrap();
    drop(conn);

    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let (status, before_adopt) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before_adopt}");
    let starter_ids: Vec<&str> = before_adopt["starterControls"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["entryId"].as_str())
        .collect();
    assert!(
        starter_ids.contains(&"leavers-and-movers"),
        "{starter_ids:?}"
    );
    assert!(!starter_ids.contains(&"access-requests"), "{starter_ids:?}");

    let shipped = library::shipped().unwrap_or_else(|_| panic!("shipped starter library"));
    let (status, adopted) = post(
        &deployment,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "adopt-leavers-and-movers",
            "libraryVersion": shipped.version,
            "packs": [{"framework": "iso-iec-27001", "edition": "2022"}],
            "entryIds": ["leavers-and-movers"],
            "ownerMemberId": "priya",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let control_id = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Set leaver_grace_days = 7.
    let (status, saved) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, LEAVER_GRACE_DAYS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, running) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{running}");
    assert_eq!(running["running"], true);
    recorded_onepassword_runs(&pool, &workspace, 1).await;

    let (status, connection) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["configured"], true);
    assert_eq!(connection["accountId"], ACCOUNT_ID);
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["scopes"][0]["scope"], "users.view");
    assert_eq!(connection["scopes"][0]["granted"], true);
    assert_eq!(connection["scopes"][1]["scope"], "audit-events.view");
    assert_eq!(connection["scopes"][1]["granted"], true);
    assert_eq!(connection["latestRun"]["outcome"], "passed");
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(connection["latestRun"]["assessment"]["activePeople"], 2);
    assert_eq!(connection["latestRun"]["assessment"]["activeEnrolled"], 2);
    assert_eq!(connection["latestRun"]["assessment"]["leaversTotal"], 1);
    assert_eq!(connection["latestRun"]["assessment"]["leaversSatisfied"], 1);
    assert_eq!(
        connection["latestRun"]["assessment"]["rosterSource"],
        "Rippling"
    );
    assert_eq!(
        connection["latestRun"]["assessment"]["rosterComplete"],
        true
    );
    assert_eq!(
        connection["latestRun"]["assessment"]["scimUnsupported"],
        false
    );
    assert_eq!(connection["latestRun"]["assessment"]["lookbackDays"], 120);
    assert_eq!(
        connection["latestRun"]["assessment"]["signInEventsTotal"],
        2
    );
    assert_eq!(connection["latestRun"]["assessment"]["mfaEventsTotal"], 1);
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
        sqlx::query_scalar("SELECT receipt FROM onepassword_runs WHERE workspace_id = $1")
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
    let covered = onepassword_coverage_test(&deployment, &operator).await;
    assert_eq!(covered["covers"], true, "{covered}");

    // Pin the check to the adopted leavers-and-movers control.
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

    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'onepassword_collected'",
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

/// Verifies fail cases (no vault account, active leaver past grace) and insufficient evidence
/// cases (missing/incomplete HR roster, unset leaverGraceDays, SCIM unsupported, missing
/// users.view, missing audit-events.view, empty-body 403 expired token) end to end through the
/// router, with portable offline replay and accurate scope/health derivation.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn fail_and_insufficient_evidence_cases_replay_and_report_scopes_accurately() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeOnePassword::start().await;
    let now = Utc::now();
    fake.serve_enrolled_and_suspended(now);
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
    );

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // Run 1: No HR roster -> insufficient_evidence, 1Password health stays verified, not covered.
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 1).await;
    let (_, r1) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r1["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(r1["health"], "verified");
    assert_eq!(r1["latestRun"]["assessment"]["rosterSource"], Value::Null);
    let cov1 = onepassword_coverage_connector(&deployment, &operator).await;
    let test1 = coverage_rule(&cov1);
    assert_eq!(test1["covers"], false, "{test1}");
    assert_eq!(
        test1["partialReasons"],
        json!(["source_unavailable"]),
        "{test1}"
    );
    assert_eq!(test1["lastCompleteRunAt"], Value::Null, "{test1}");
    assert_eq!(test1["unreadScopes"][0]["targetId"], ACCOUNT_ID, "{test1}");
    assert_eq!(
        test1["unreadScopes"][0]["targetName"], "1Password (1Password.com (US))",
        "{test1}"
    );
    assert_eq!(test1["unreadScopes"][0]["kind"], "account", "{test1}");
    assert_eq!(test1["unreadScopes"][0]["hasRun"], true, "{test1}");
    assert_eq!(
        test1["unreadScopes"][0]["reasons"],
        json!(["source_unavailable"]),
        "{test1}"
    );

    // Run 2: Incomplete HR roster -> insufficient_evidence, health still verified.
    let inc = incomplete_roster(Provider::Rippling, now);
    let mut conn = pool.acquire().await.unwrap();
    hr_roster::record(&mut conn, &workspace, inc.provider, &inc.roster)
        .await
        .unwrap();
    drop(conn);
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 2).await;
    let (_, r2) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r2["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(r2["latestRun"]["assessment"]["rosterComplete"], false);
    assert_eq!(r2["health"], "verified");

    // Run 3: Complete roster with an overdue active leaver and unset leaver_grace_days ->
    // insufficient_evidence with setting_not_set & unsetSettings.
    let past_date = (now - chrono::Duration::days(15)).date_naive();
    let roster_overdue = complete_roster(
        Provider::Rippling,
        now + chrono::Duration::seconds(1),
        vec![
            hr_person(
                "p-ana",
                HrStatus::Active,
                Some("ana@northwind.example"),
                None,
            ),
            hr_person(
                "p-ben",
                HrStatus::Leaver,
                Some("ben@northwind.example"),
                Some(past_date),
            ),
        ],
    );
    let mut conn = pool.acquire().await.unwrap();
    hr_roster::record(
        &mut conn,
        &workspace,
        roster_overdue.provider,
        &roster_overdue.roster,
    )
    .await
    .unwrap();
    drop(conn);
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 3).await;
    let (_, r3) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r3["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        r3["latestRun"]["assessment"]["missingParameters"],
        json!(["leaverGraceDays"])
    );
    assert_eq!(
        r3["latestRun"]["assessment"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    let r3_check = r3["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, r3_check).await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "insufficient_evidence"
    );
    let cov3 = onepassword_coverage_connector(&deployment, &operator).await;
    let test3 = coverage_rule(&cov3);
    assert_eq!(test3["covers"], false, "{test3}");
    assert_eq!(
        test3["partialReasons"],
        json!(["setting_not_set"]),
        "{test3}"
    );
    assert_eq!(test3["lastCompleteRunAt"], Value::Null, "{test3}");
    assert_eq!(
        test3["unreadScopes"][0]["unsetSettings"],
        json!(["Leaver grace days"]),
        "{test3}"
    );

    // Run 4: Set leaver_grace_days = 7 -> same active leaver now FAILS and replays to failed!
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, LEAVER_GRACE_DAYS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 4).await;
    let (_, r4) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r4["latestRun"]["outcome"], "failed");
    assert_eq!(r4["latestRun"]["assessment"]["leaversActivePastGrace"], 1);
    let r4_check = r4["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, r4_check).await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "failed"
    );
    let cov4 = onepassword_coverage_connector(&deployment, &operator).await;
    let test4 = coverage_rule(&cov4);
    assert_eq!(cov4["state"], "healthy", "{cov4}");
    assert_eq!(test4["covers"], true, "{test4}");
    let t4 = test4["lastCompleteRunAt"].clone();
    assert!(t4.is_string(), "{test4}");

    // Clearing leaver_grace_days without a new run makes Run 4 replay undecided: covers must drop
    // to false while lastCompleteRunAt and connector state ("healthy", never "never_run") stay
    // preserved.
    let (status, cleared) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, LEAVER_GRACE_DAYS.key
        ),
        &operator,
        json!({ "state": "cleared" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    let cov4_cleared = onepassword_coverage_connector(&deployment, &operator).await;
    let test4_cleared = coverage_rule(&cov4_cleared);
    assert_eq!(cov4_cleared["state"], "healthy", "{cov4_cleared}");
    assert_eq!(test4_cleared["covers"], false, "{test4_cleared}");
    assert_eq!(test4_cleared["lastCompleteRunAt"], t4, "{test4_cleared}");
    assert_eq!(
        test4_cleared["partialReasons"],
        json!([]),
        "{test4_cleared}"
    );
    assert_eq!(test4_cleared["unreadScopes"], json!([]), "{test4_cleared}");

    // Restore leaver_grace_days = 7 before Run 5.
    let (status, restored) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, LEAVER_GRACE_DAYS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{restored}");

    // Run 5: Active HR person with NO vault account -> failed!
    let roster_no_vault = complete_roster(
        Provider::Rippling,
        now + chrono::Duration::seconds(2),
        vec![
            hr_person(
                "p-ana",
                HrStatus::Active,
                Some("ana@northwind.example"),
                None,
            ),
            hr_person(
                "p-dan",
                HrStatus::Active,
                Some("dan@northwind.example"),
                None,
            ),
        ],
    );
    let mut conn = pool.acquire().await.unwrap();
    hr_roster::record(
        &mut conn,
        &workspace,
        roster_no_vault.provider,
        &roster_no_vault.roster,
    )
    .await
    .unwrap();
    drop(conn);
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 5).await;
    let (_, r5) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r5["latestRun"]["outcome"], "failed");
    assert_eq!(r5["latestRun"]["assessment"]["activeMissingOrSuspended"], 1);
    let cov5 = onepassword_coverage_connector(&deployment, &operator).await;
    let test5 = coverage_rule(&cov5);
    assert_eq!(cov5["state"], "healthy", "{cov5}");
    assert_eq!(test5["covers"], true, "{test5}");
    let t5 = test5["lastCompleteRunAt"].clone();
    assert!(t5.is_string(), "{test5}");

    // Run 6: SCIM automated provisioning unsupported -> insufficient_evidence, scimUnsupported=true,
    // users.view stays granted=true (not falsely false!), audit-events.view granted=true!
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::BAD_REQUEST,
            json!({
                "code": "failed_precondition",
                "message": "SCIM automated provisioning is active on this account"
            }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 6).await;
    let (_, r6) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r6["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(r6["latestRun"]["assessment"]["scimUnsupported"], true);
    assert_eq!(r6["health"], "degraded");
    assert_eq!(r6["scopes"][0]["granted"], true);
    assert_eq!(r6["scopes"][1]["granted"], true);
    let cov6 = onepassword_coverage_connector(&deployment, &operator).await;
    let test6 = coverage_rule(&cov6);
    assert_eq!(cov6["state"], "degraded", "{cov6}");
    assert_eq!(test6["covers"], false, "{test6}");
    assert_eq!(
        test6["partialReasons"],
        json!(["source_unavailable"]),
        "{test6}"
    );
    assert_eq!(test6["lastCompleteRunAt"], t5, "{test6}");
    assert_eq!(
        test6["unreadScopes"][0]["reasons"],
        json!(["source_unavailable"]),
        "{test6}"
    );
    assert_eq!(test6["unreadScopes"][0]["kind"], "account", "{test6}");

    // Run 7: Missing audit-events.view -> scopes[0].granted=true, scopes[1].granted=false, degraded.
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![op_user("U1", "ana@northwind.example", None, Some("ACTIVE"))],
            None,
        ))],
    );
    fake.set_first_events_pages(vec![Page::json_status(
        StatusCode::FORBIDDEN,
        json!({ "code": "permission_denied", "message": "missing audit-events.view" }),
    )]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 7).await;
    let (_, r7) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r7["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(r7["health"], "degraded");
    assert_eq!(r7["scopes"][0]["granted"], true);
    assert_eq!(r7["scopes"][1]["granted"], false);
    let cov7 = onepassword_coverage_connector(&deployment, &operator).await;
    let test7 = coverage_rule(&cov7);
    assert_eq!(cov7["state"], "degraded", "{cov7}");
    assert_eq!(test7["covers"], false, "{test7}");
    assert_eq!(
        test7["partialReasons"],
        json!(["missing_permission"]),
        "{test7}"
    );
    assert_eq!(test7["lastCompleteRunAt"], t5, "{test7}");
    assert_eq!(
        test7["unreadScopes"][0]["reasons"],
        json!(["missing_permission"]),
        "{test7}"
    );
    assert_eq!(test7["unreadScopes"][0]["kind"], "account", "{test7}");

    // Run 8: Empty-body 403 on Events API v3 -> revoked, users.view stays granted=true while
    // audit-events.view becomes granted=null (NOT true or false).
    fake.set_first_events_pages(vec![Page::empty(StatusCode::FORBIDDEN)]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 8).await;
    let (_, r8) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r8["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(r8["health"], "revoked");
    assert_eq!(r8["scopes"][0]["granted"], true);
    assert_eq!(r8["scopes"][1]["granted"], Value::Null);

    // Run 9: 401 on Users API v1 (short-circuiting audit-events to Authentication) -> revoked and
    // both scopes granted=null even when the token listed both scopes.
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::UNAUTHORIZED,
            json!({ "code": "unauthenticated", "message": "token revoked" }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 9).await;
    let (_, r9) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r9["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(r9["health"], "revoked");
    assert_eq!(r9["scopes"][0]["granted"], Value::Null);
    assert_eq!(r9["scopes"][1]["granted"], Value::Null);

    // Run 10: 403 account_uuid_mismatch on both endpoints -> degraded and both scopes granted=null.
    let mismatch = json!({
        "code": "permission_denied",
        "message": "account_uuid_mismatch: configured account does not match OAuth app",
    });
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::json_status(StatusCode::FORBIDDEN, mismatch.clone())],
    );
    fake.set_first_events_pages(vec![Page::json_status(StatusCode::FORBIDDEN, mismatch)]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 10).await;
    let (_, r10) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r10["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(r10["health"], "degraded");
    assert_eq!(r10["scopes"][0]["granted"], Value::Null);
    assert_eq!(r10["scopes"][1]["granted"], Value::Null);
}

/// Verifies role boundaries, byte-identical cross-workspace 404/unconfigured responses, inventory
/// registration, schedule validation, run-in-progress 409, disconnect/reconnect, and credential
/// revocation with zero secret leakage.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn permissions_cross_workspace_404_disconnect_schedule_and_secret_redaction() {
    let pool = pool().await;
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();

    let fake = FakeOnePassword::start().await;
    fake.set(USERS_FIRST_PAGE, vec![Page::ok(users_page(vec![], None))]);
    fake.set_first_events_pages(vec![Page::ok(events_page(vec![], None))]);
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &owner,
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path.clone(),
    );

    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let unconfigured = app(&pool, None);

    let priya = sign_in(&pool, &deployment, &owner, "priya", Role::Operator).await;
    let rahul = sign_in(&pool, &deployment, &owner, "rahul", Role::Reviewer).await;
    let tomas = sign_in(&pool, &deployment, &owner, "tomas", Role::Tester).await;
    let ines = sign_in(&pool, &deployment, &owner, "ines", Role::Participant).await;
    let omar = sign_in(&pool, &deployment, &other, "omar", Role::Operator).await;

    // Non-operator roles receive 403 on all three routes before hitting 1Password.
    for (member, cookie) in [("rahul", &rahul), ("tomas", &tomas), ("ines", &ines)] {
        let (status, _) = get(&deployment, "/api/connectors/onepassword", cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} GET");
        let (status, _) = post(
            &deployment,
            "/api/connectors/onepassword/runs",
            cookie,
            json!({ "workspaceId": owner, "memberId": member }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} POST runs");
        let (status, _) = post(
            &deployment,
            "/api/connectors/onepassword/schedule",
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

    // Mismatched member/workspace -> 403 permission_denied.
    let (status, err) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &priya,
        json!({ "workspaceId": owner, "memberId": "someone-else" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "permission_denied");

    // Cross-workspace operator sees byte-identical responses to an unconfigured deployment.
    let seen_get = get_raw(&deployment, "/api/connectors/onepassword", &omar).await;
    let none_get = get_raw(&unconfigured, "/api/connectors/onepassword", &omar).await;
    assert_eq!(seen_get.0, StatusCode::OK);
    assert_eq!(seen_get, none_get);
    let parsed_get: Value = serde_json::from_slice(&seen_get.1).unwrap();
    assert_eq!(parsed_get["configured"], false);
    assert_eq!(parsed_get["scopes"].as_array().unwrap().len(), 2);
    assert_eq!(parsed_get["scopes"][0]["granted"], Value::Null);
    assert_eq!(parsed_get["scopes"][1]["granted"], Value::Null);

    let omar_run = json!({ "workspaceId": other, "memberId": "omar" });
    let seen_run = post_raw(
        &deployment,
        "/api/connectors/onepassword/runs",
        &omar,
        omar_run.clone(),
    )
    .await;
    let none_run = post_raw(
        &unconfigured,
        "/api/connectors/onepassword/runs",
        &omar,
        omar_run,
    )
    .await;
    assert_eq!(seen_run.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_run, none_run);

    let omar_sched = json!({
        "workspaceId": other,
        "memberId": "omar",
        "intervalHours": 24,
        "enabled": true,
    });
    let seen_sched = post_raw(
        &deployment,
        "/api/connectors/onepassword/schedule",
        &omar,
        omar_sched.clone(),
    )
    .await;
    let none_sched = post_raw(
        &unconfigured,
        "/api/connectors/onepassword/schedule",
        &omar,
        omar_sched,
    )
    .await;
    assert_eq!(seen_sched.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_sched, none_sched);

    // Connector inventory lists 1Password with Account ID and file reference without exposing secret.
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &priya).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "onepassword")
        .expect("onepassword missing from inventory");
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["resources"], json!([ACCOUNT_ID]));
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
            "/api/connectors/onepassword/schedule",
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

    // Save schedule and verify 409 onepassword_run_in_progress when lease is active.
    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/onepassword/schedule",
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

    sqlx::query(
        "UPDATE onepassword_check_schedules
         SET lease_until = statement_timestamp() + interval '5 minutes'
         WHERE workspace_id = $1",
    )
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();
    let priya_body = json!({ "workspaceId": owner, "memberId": "priya" });
    let (status, err) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "onepassword_run_in_progress");

    sqlx::query(
        "UPDATE onepassword_check_schedules SET lease_until = NULL WHERE workspace_id = $1",
    )
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();

    // Run once, then disconnect.
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &owner, 1).await;
    let hits_before_disconnect = fake.token_hits();

    let (status, disconnected) = post(
        &deployment,
        "/api/connectors/inventory/onepassword/disconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["connector"]["collection"], "disconnected");

    let (status, err) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    let (status, err) = post(
        &deployment,
        "/api/connectors/onepassword/schedule",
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
        "UPDATE onepassword_check_schedules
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

    // Reconnect and verify refused credentials mark health revoked without leaking secrets.
    let (status, reconnected) = post(
        &deployment,
        "/api/connectors/inventory/onepassword/reconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");

    fake.refuse_client();
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &priya,
        priya_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &owner, 2).await;

    let (_, revoked) = get(&deployment, "/api/connectors/onepassword", &priya).await;
    assert_eq!(revoked["health"], "revoked");
    assert_eq!(revoked["latestRun"]["failure"], "token_refused");
    assert_eq!(revoked["scopes"][0]["granted"], Value::Null);
    assert_eq!(revoked["scopes"][1]["granted"], Value::Null);
    assert_no_secrets_leaked(&[revoked.to_string()], &[CLIENT_SECRET, ACCESS_TOKEN]);
}

/// Verifies unmatched 1Password account approval (`onepassword-enrolment-and-leavers@2`) and
/// active-account MFA-disable judgement (`onepassword-mfa-not-disabled@1`) end to end through the
/// HTTP router, test catalog settings validation/normalization, per-rule connector coverage,
/// SSO-enforced NotApplicable handling, and offline portable verification.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unmatched_accounts_and_mfa_disable_end_to_end_settings_coverage_and_replay() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeOnePassword::start().await;
    let now = Utc::now();
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture(
        &workspace,
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
    );

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // 1. Catalog metadata: both rules ship, start with all settings unset, expose Control::Boolean
    //    on sso_enforced, map to starter library v55+, and carry direct requirements only.
    let shipped = library::shipped().expect("shipped starter library");
    assert!(shipped.version >= 55, "got version {}", shipped.version);

    let (status, enrolment_cat) = get(
        &deployment,
        &format!("/api/test-catalog/{}", RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enrolment_cat}");
    assert_eq!(
        enrolment_cat["entry"]["versions"][0]["version"],
        "onepassword-enrolment-and-leavers@2"
    );
    assert_eq!(
        enrolment_cat["entry"]["versions"][1]["version"],
        "onepassword-enrolment-and-leavers@1"
    );
    for setting in enrolment_cat["settings"].as_array().unwrap() {
        assert_eq!(setting["current"]["state"], "unset", "{setting}");
    }

    let (status, mfa_cat) = get(
        &deployment,
        &format!("/api/test-catalog/{}", MFA_RULE.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mfa_cat}");
    assert_eq!(
        mfa_cat["entry"]["versions"][0]["version"],
        "onepassword-mfa-not-disabled@1"
    );
    assert_eq!(mfa_cat["settings"][0]["key"], SSO_ENFORCED.key);
    assert_eq!(mfa_cat["settings"][0]["current"]["state"], "unset");
    assert_eq!(mfa_cat["settings"][0]["control"], "boolean");
    let mfa_starters: Vec<&str> = mfa_cat["starterControls"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["entryId"].as_str())
        .collect();
    assert!(
        mfa_starters.contains(&"authentication-standard"),
        "{mfa_starters:?}"
    );
    let mfa_reqs: Vec<(&str, &str)> = mfa_cat["entry"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| Some((item["framework"].as_str()?, item["identifier"].as_str()?)))
        .collect();
    assert!(
        mfa_reqs.contains(&("iso-iec-27001", "A.8.5")),
        "{mfa_reqs:?}"
    );
    assert!(!mfa_reqs.iter().any(|(fw, _)| *fw == "uk-cyber-essentials"));
    assert!(!mfa_reqs.iter().any(|(fw, _)| *fw == "eu-gdpr"));

    // Reject invalid settings on both rules with 400 BAD_REQUEST.
    for bad in [
        json!({"state": "operator", "value": {"kind": "names", "names": ["Service Bot"]}}),
        json!({"state": "operator", "value": {"kind": "names", "names": ["bad@"]}}),
    ] {
        let (status, err) = put(
            &deployment,
            &format!(
                "/api/test-catalog/{}/settings/{}",
                RULE.id, APPROVED_UNMATCHED_ACCOUNTS.key
            ),
            &operator,
            bad,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    }
    let (status, err) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            MFA_RULE.id, SSO_ENFORCED.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "label", "label": "maybe"}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");

    // 2. Run 1: NO HR roster yet + sso_enforced = false + clean MFA -> enrolment is undecided
    //    (covers: false) while onepassword-mfa-not-disabled independently passes (covers: true)!
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![
                op_user("U1", "ana@northwind.example", Some("Ana"), Some("ACTIVE")),
                op_user(
                    "U2",
                    "cleo@northwind.example",
                    Some("Cleo"),
                    Some("SUSPENDED"),
                ),
                op_user(
                    "UBOT",
                    "bot@northwind.example",
                    Some("Service Bot"),
                    Some("ACTIVE"),
                ),
            ],
            None,
        ))],
    );
    fake.set_first_events_pages(vec![Page::ok(events_page(Vec::new(), None))]);

    let (status, saved) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            MFA_RULE.id, SSO_ENFORCED.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "label", "label": "FALSE"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 1).await;

    let (_, r1) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r1["mfaParameters"]["ssoEnforced"], false);
    assert_eq!(r1["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(r1["latestRun"]["mfaAssessment"]["outcome"], "passed");
    assert_eq!(r1["latestRun"]["mfaAssessment"]["activeAccounts"], 2);
    assert_eq!(r1["latestRun"]["mfaAssessment"]["suspendedAccounts"], 1);
    let mfa_check_1 = r1["latestRun"]["mfaCheckId"].as_str().unwrap().to_owned();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &mfa_check_1).await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "passed"
    );

    let cov1 = onepassword_coverage_connector(&deployment, &operator).await;
    assert_eq!(
        coverage_rule_by_id(&cov1, RULE.id)["covers"],
        false,
        "{cov1}"
    );
    assert_eq!(
        coverage_rule_by_id(&cov1, MFA_RULE.id)["covers"],
        true,
        "{cov1}"
    );

    // 3. Run 2: Seed complete HR roster (ana Active, cleo Leaver) and set leaver_grace_days = 7,
    //    leaving approved_unmatched_accounts UNSET -> UBOT blocks enrolment with SettingNotSet
    //    while MFA rule remains covered!
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person(
                "p-ana",
                HrStatus::Active,
                Some("ana@northwind.example"),
                None,
            ),
            hr_person(
                "p-cleo",
                HrStatus::Leaver,
                Some("cleo@northwind.example"),
                NaiveDate::from_ymd_opt(2026, 11, 1),
            ),
        ],
    );
    let mut conn = pool.acquire().await.unwrap();
    hr_roster::record(&mut conn, &workspace, roster.provider, &roster.roster)
        .await
        .unwrap();
    drop(conn);
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, LEAVER_GRACE_DAYS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 2).await;

    let (_, r2) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r2["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        r2["latestRun"]["assessment"]["missingParameters"],
        json!(["approvedUnmatchedAccounts"])
    );
    assert_eq!(r2["latestRun"]["assessment"]["unmatchedWaitingApproval"], 1);
    assert_eq!(
        r2["latestRun"]["assessment"]["unmatchedAccounts"][0]["standing"],
        "approval_not_set"
    );
    let cov2 = onepassword_coverage_connector(&deployment, &operator).await;
    let enr2 = coverage_rule_by_id(&cov2, RULE.id);
    assert_eq!(enr2["covers"], false, "{enr2}");
    assert_eq!(
        enr2["unreadScopes"][0]["unsetSettings"],
        json!(["Approved unmatched accounts"]),
        "{enr2}"
    );
    assert_eq!(
        coverage_rule_by_id(&cov2, MFA_RULE.id)["covers"],
        true,
        "{cov2}"
    );

    // 4. Run 3: Confirm none (`State::None`) for approved_unmatched_accounts -> UBOT FAILS!
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, APPROVED_UNMATCHED_ACCOUNTS.key
        ),
        &operator,
        json!({"state": "none"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 3).await;

    let (_, r3) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r3["parameters"]["approvedUnmatchedAccounts"], json!([]));
    assert_eq!(r3["latestRun"]["outcome"], "failed");
    assert_eq!(
        r3["latestRun"]["assessment"]["unmatchedActiveUnapproved"],
        1
    );
    assert_eq!(
        r3["latestRun"]["assessment"]["unmatchedAccounts"][0]["standing"],
        "unapproved_active"
    );
    let r3_check = r3["latestRun"]["checkId"].as_str().unwrap().to_owned();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &r3_check).await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "failed"
    );

    // 5. Run 4: Approve bot@northwind.example (mixed case + spaces -> normalized) -> PASSES!
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, APPROVED_UNMATCHED_ACCOUNTS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "names", "names": ["  BOT@NORTHWIND.EXAMPLE  "]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 4).await;

    let (_, r4) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(
        r4["parameters"]["approvedUnmatchedAccounts"],
        json!(["bot@northwind.example"])
    );
    assert_eq!(r4["latestRun"]["outcome"], "passed");
    assert_eq!(r4["latestRun"]["assessment"]["unmatchedActiveApproved"], 1);
    assert_eq!(
        r4["latestRun"]["assessment"]["unmatchedAccounts"][0]["standing"],
        "approved"
    );
    let r4_check = r4["latestRun"]["checkId"].as_str().unwrap().to_owned();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &r4_check).await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "passed"
    );
    let cov4 = onepassword_coverage_connector(&deployment, &operator).await;
    assert_eq!(
        coverage_rule_by_id(&cov4, RULE.id)["covers"],
        true,
        "{cov4}"
    );
    assert_eq!(
        coverage_rule_by_id(&cov4, MFA_RULE.id)["covers"],
        true,
        "{cov4}"
    );

    // Clearing approved_unmatched_accounts drops enrolment covers to false without touching MFA!
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, APPROVED_UNMATCHED_ACCOUNTS.key
        ),
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cov4_cleared = onepassword_coverage_connector(&deployment, &operator).await;
    assert_eq!(
        coverage_rule_by_id(&cov4_cleared, RULE.id)["covers"],
        false,
        "{cov4_cleared}"
    );
    assert_eq!(
        coverage_rule_by_id(&cov4_cleared, MFA_RULE.id)["covers"],
        true,
        "{cov4_cleared}"
    );

    // Restore approved_unmatched_accounts before Run 5.
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, APPROVED_UNMATCHED_ACCOUNTS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "names", "names": ["bot@northwind.example"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 6. Run 5: Active account user.mfa.disable without later user.mfa.create (only user.mfa.update
    //    follows) -> MFA rule FAILS while enrolment passes!
    let t_dis = now - chrono::Duration::hours(3);
    let t_upd = now - chrono::Duration::hours(2);
    let t_re = now - chrono::Duration::hours(1);
    fake.set_first_events_pages(vec![Page::ok(events_page(
        vec![
            mfa_event(
                "evt-dis-u1",
                t_dis,
                "user.mfa.disable",
                Some("ADMIN"),
                Some("U1"),
                Some("ana@northwind.example"),
            ),
            mfa_event(
                "evt-upd-u1",
                t_upd,
                "user.mfa.update",
                Some("U1"),
                Some("U1"),
                Some("ana@northwind.example"),
            ),
        ],
        None,
    ))]);

    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 5).await;

    let (_, r5) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r5["latestRun"]["outcome"], "passed");
    assert_eq!(r5["latestRun"]["mfaAssessment"]["outcome"], "failed");
    assert_eq!(r5["latestRun"]["mfaAssessment"]["activeMfaDisabled"], 1);
    let mfa_check_5 = r5["latestRun"]["mfaCheckId"].as_str().unwrap().to_owned();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &mfa_check_5).await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "failed"
    );

    // 7. Run 6: Strictly later user.mfa.create remediates U1 -> MFA rule PASSES!
    fake.set_first_events_pages(vec![Page::ok(events_page(
        vec![
            mfa_event(
                "evt-dis-u1",
                t_dis,
                "user.mfa.disable",
                Some("ADMIN"),
                Some("U1"),
                Some("ana@northwind.example"),
            ),
            mfa_event(
                "evt-create-u1",
                t_re,
                "user.mfa.create",
                Some("U1"),
                Some("U1"),
                Some("ana@northwind.example"),
            ),
        ],
        None,
    ))]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 6).await;

    let (_, r6) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r6["latestRun"]["mfaAssessment"]["outcome"], "passed");
    assert_eq!(r6["latestRun"]["mfaAssessment"]["activeReenrolled"], 1);
    assert_eq!(r6["latestRun"]["mfaAssessment"]["activeMfaDisabled"], 0);
    let mfa_check_6 = r6["latestRun"]["mfaCheckId"].as_str().unwrap().to_owned();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &mfa_check_6).await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "passed"
    );

    // 8. Run 7: Account-wide account.mfa.disable with sso_enforced = true (SSO-enforced tenant) ->
    //    not_applicable with complete coverage; connector coverage does NOT falsely mark MFA covered.
    fake.set_first_events_pages(vec![Page::ok(events_page(
        vec![json!({
            "id": "evt-acct-disable",
            "create_time": t_dis.to_rfc3339(),
            "category": "mfa",
            "action": "account.mfa.disable",
            "actor": { "type": "user", "id": "U1", "email": "ana@northwind.example" },
            "targets": [],
            "outcome": { "result": "success" }
        })],
        None,
    ))]);
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            MFA_RULE.id, SSO_ENFORCED.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 7).await;

    let (_, r7) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r7["mfaParameters"]["ssoEnforced"], true);
    assert_eq!(
        r7["latestRun"]["mfaAssessment"]["outcome"],
        "not_applicable"
    );
    assert_eq!(r7["latestRun"]["mfaAssessment"]["coverage"], "complete");
    let mfa_check_7 = r7["latestRun"]["mfaCheckId"].as_str().unwrap().to_owned();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &mfa_check_7).await;
    assert_eq!(
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
            .unwrap()
            .outcome
            .as_str(),
        "not_applicable"
    );
    let cov7 = onepassword_coverage_connector(&deployment, &operator).await;
    let mfa_cov7 = coverage_rule_by_id(&cov7, MFA_RULE.id);
    assert_eq!(mfa_cov7["covers"], false, "{mfa_cov7}");
    assert_eq!(mfa_cov7["partialReasons"], json!([]), "{mfa_cov7}");
    assert_eq!(mfa_cov7["unreadScopes"], json!([]), "{mfa_cov7}");

    // 9. Run 8: Clearing sso_enforced -> insufficient_evidence + SettingNotSet naming
    //    "Unlock with SSO enforced".
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            MFA_RULE.id, SSO_ENFORCED.key
        ),
        &operator,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &deployment,
        "/api/connectors/onepassword/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_onepassword_runs(&pool, &workspace, 8).await;

    let (_, r8) = get(&deployment, "/api/connectors/onepassword", &operator).await;
    assert_eq!(r8["mfaParameters"]["ssoEnforced"], Value::Null);
    assert_eq!(
        r8["latestRun"]["mfaAssessment"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        r8["latestRun"]["mfaAssessment"]["missingParameters"],
        json!(["ssoEnforced"])
    );
    let cov8 = onepassword_coverage_connector(&deployment, &operator).await;
    let mfa_cov8 = coverage_rule_by_id(&cov8, MFA_RULE.id);
    assert_eq!(mfa_cov8["covers"], false, "{mfa_cov8}");
    assert_eq!(
        mfa_cov8["partialReasons"],
        json!(["setting_not_set"]),
        "{mfa_cov8}"
    );
    assert_eq!(
        mfa_cov8["unreadScopes"][0]["unsetSettings"],
        json!(["Unlock with SSO enforced"]),
        "{mfa_cov8}"
    );

    assert_no_secrets_leaked(
        &[
            r1.to_string(),
            r4.to_string(),
            r7.to_string(),
            r8.to_string(),
        ],
        &[CLIENT_SECRET, ACCESS_TOKEN],
    );
}

/// Verifies missing (`ScopeDenied`), unauthorized (`Authentication`), rate-limited
/// (`RateLimited`), and truncated (`PaginationGap`) Events API v3 reads yield
/// `insufficient_evidence`, `covers: false`, and expected coverage reasons on
/// `onepassword-mfa-not-disabled@1` under both `sso_enforced = false` and `sso_enforced = true`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mfa_audit_events_gaps_yield_insufficient_evidence_and_no_coverage() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeOnePassword::start().await;
    let now = Utc::now();
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture_with_backoff(
        &workspace,
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
        Duration::from_millis(5),
    );

    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![op_user(
                "U1",
                "ana@northwind.example",
                Some("Ana Silva"),
                Some("ACTIVE"),
            )],
            None,
        ))],
    );

    struct RouterGapCase {
        label: &'static str,
        expected_reason: &'static str,
        first_pages: Vec<Page>,
        page2: Option<Page>,
    }

    let cases = [
        RouterGapCase {
            label: "permission_denied",
            expected_reason: "missing_permission",
            first_pages: vec![Page::json_status(
                StatusCode::FORBIDDEN,
                json!({ "code": "permission_denied", "message": "missing audit-events.view" }),
            )],
            page2: None,
        },
        RouterGapCase {
            label: "authentication_empty_403",
            expected_reason: "source_unavailable",
            first_pages: vec![Page::empty(StatusCode::FORBIDDEN)],
            page2: None,
        },
        RouterGapCase {
            label: "rate_limited_429",
            expected_reason: "rate_limit",
            first_pages: vec![Page::json_status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "code": "slow_down" }),
            )],
            page2: None,
        },
        RouterGapCase {
            label: "pagination_gap_page2",
            expected_reason: "pagination_gap",
            first_pages: vec![Page::ok(events_page(
                vec![sign_in_event(
                    "evt-router-p1",
                    now - chrono::Duration::hours(1),
                    Some("U1"),
                    Some("ana@northwind.example"),
                    true,
                    "success",
                )],
                Some("cursor-router-gap"),
            ))],
            page2: Some(Page::json_status(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "code": "internal", "message": "page 2 failed" }),
            )),
        },
    ];

    let mut run_number = 0i64;
    for sso_label in ["false", "true"] {
        let (status, _) = put(
            &deployment,
            &format!(
                "/api/test-catalog/{}/settings/{}",
                MFA_RULE.id, SSO_ENFORCED.key
            ),
            &operator,
            json!({"state": "operator", "value": {"kind": "label", "label": sso_label}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        for RouterGapCase {
            label,
            expected_reason,
            first_pages,
            page2,
        } in &cases
        {
            fake.set_first_events_pages(first_pages.clone());
            if let Some(p2) = page2 {
                fake.set(
                    &format!("{AUDIT_EVENTS_PATH}?page_token=cursor-router-gap"),
                    vec![p2.clone()],
                );
            }

            let (status, _) = post(
                &deployment,
                "/api/connectors/onepassword/runs",
                &operator,
                member_body.clone(),
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "case {label} sso={sso_label}");
            run_number += 1;
            recorded_onepassword_runs(&pool, &workspace, run_number).await;

            let (_, conn) = get(&deployment, "/api/connectors/onepassword", &operator).await;
            assert_eq!(
                conn["latestRun"]["mfaAssessment"]["outcome"], "insufficient_evidence",
                "case {label} sso={sso_label}: {conn}"
            );
            assert_eq!(
                conn["latestRun"]["mfaAssessment"]["coverageReasons"],
                json!([expected_reason]),
                "case {label} sso={sso_label}: {conn}"
            );
            let mfa_check_id = conn["latestRun"]["mfaCheckId"]
                .as_str()
                .expect("mfaCheckId present")
                .to_owned();
            let (bytes, digest) =
                export_check(&deployment, &operator, &workspace, &mfa_check_id).await;
            assert_eq!(
                portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges())
                    .unwrap()
                    .outcome
                    .as_str(),
                "insufficient_evidence",
                "offline replay case {label} sso={sso_label}"
            );

            let cov = onepassword_coverage_connector(&deployment, &operator).await;
            let mfa_cov = coverage_rule_by_id(&cov, MFA_RULE.id);
            assert_eq!(
                mfa_cov["covers"], false,
                "case {label} sso={sso_label}: {mfa_cov}"
            );
            assert_eq!(
                mfa_cov["partialReasons"],
                json!([expected_reason]),
                "case {label} sso={sso_label}: {mfa_cov}"
            );
        }
    }
}
