//! Snowflake router and database integration tests against a disposable PostgreSQL database
//! and local synthetic Snowflake SQL API v2 server.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, Connector,
    rules::{LEAVER_GRACE_DAYS, LEAVERS_RULE, MAX_ROSTER_AGE_DAYS},
    test_support::{
        ACCOUNT, FakeSnowflake, ROLE, ScriptedResult, USER, WAREHOUSE, test_rsa_keypair, user_row,
        write_test_key_file,
    },
};
use crate::{
    access::{self, AccessPolicy, Role},
    connector_contract::{Provider, portable},
    deployment_check::live::{self, Scope},
    hr_roster::{self, Person, Roster, Status},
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

async fn export_check(
    deployment: &Router,
    cookie: &str,
    workspace: &str,
    check_id: &str,
) -> Vec<u8> {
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
    to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec()
}

async fn wait_for_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM snowflake_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM snowflake_check_schedules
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
    panic!("Snowflake run did not complete in time");
}

fn assert_no_key_leak(label: &str, text: &str, key_path: &str) {
    assert!(
        !text.contains("BEGIN PRIVATE KEY"),
        "{label} leaked private key PEM: {text}"
    );
    assert!(
        !text.contains(key_path),
        "{label} leaked host private key path: {text}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snowflake_role_boundaries_fixtures_coverage_and_offline_replay() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let key_path = write_test_key_file(&dir);
    let key_path_str = key_path.to_str().unwrap().to_owned();
    let fake = FakeSnowflake::start().await;
    let config = Config::with_origin_for_test(
        &workspace,
        ACCOUNT,
        USER,
        ROLE,
        WAREHOUSE,
        fake.origin(),
        key_path,
    );
    let deployment = app(&pool, None).layer(Extension(Connector::of(config)));

    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let reviewer = sign_in(&pool, &deployment, &workspace, "auditor", Role::Reviewer).await;
    let tester = sign_in(&pool, &deployment, &workspace, "tester", Role::Tester).await;
    let other_operator = sign_in(&pool, &deployment, &other_workspace, "sam", Role::Operator).await;

    // 1. Role & cross-workspace enforcement.
    for (cookie, expected) in [
        (reviewer.as_str(), StatusCode::FORBIDDEN),
        (tester.as_str(), StatusCode::FORBIDDEN),
    ] {
        let (st, _) = get(&deployment, "/api/connectors/snowflake", cookie).await;
        assert_eq!(st, expected);
    }
    let (other_status, other_body) =
        get(&deployment, "/api/connectors/snowflake", &other_operator).await;
    assert_eq!(other_status, StatusCode::OK);
    assert_eq!(other_body["configured"], false);

    // Cross-workspace POST /runs and POST /schedule must return 404 byte-identical to unconfigured.
    let unconfigured = app(&pool, None);
    let runs_body = json!({ "workspaceId": other_workspace, "memberId": "sam" });
    let (cross_runs_status, cross_runs_bytes) = post_raw(
        &deployment,
        "/api/connectors/snowflake/runs",
        &other_operator,
        runs_body.clone(),
    )
    .await;
    let (unconf_runs_status, unconf_runs_bytes) = post_raw(
        &unconfigured,
        "/api/connectors/snowflake/runs",
        &other_operator,
        runs_body,
    )
    .await;
    assert_eq!(cross_runs_status, StatusCode::NOT_FOUND);
    assert_eq!(unconf_runs_status, StatusCode::NOT_FOUND);
    assert_eq!(cross_runs_bytes, unconf_runs_bytes);

    let sched_body = json!({
        "workspaceId": other_workspace,
        "memberId": "sam",
        "intervalHours": 6,
        "enabled": true,
    });
    let (cross_sched_status, cross_sched_bytes) = post_raw(
        &deployment,
        "/api/connectors/snowflake/schedule",
        &other_operator,
        sched_body.clone(),
    )
    .await;
    let (unconf_sched_status, unconf_sched_bytes) = post_raw(
        &unconfigured,
        "/api/connectors/snowflake/schedule",
        &other_operator,
        sched_body,
    )
    .await;
    assert_eq!(cross_sched_status, StatusCode::NOT_FOUND);
    assert_eq!(unconf_sched_status, StatusCode::NOT_FOUND);
    assert_eq!(cross_sched_bytes, unconf_sched_bytes);

    // 2. Setup text and role purposes listed without exposing private key.
    let (st, conn) = get(&deployment, "/api/connectors/snowflake", &operator).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(conn["configured"], true);
    let perms = conn["permissions"].as_array().unwrap();
    assert_eq!(perms.len(), 2);
    assert!(
        conn["setupGuide"]
            .as_str()
            .unwrap()
            .contains("SNOWFLAKE.SECURITY_VIEWER")
    );
    assert_no_key_leak("GET connection", &conn.to_string(), &key_path_str);

    // Configure leaver parameters + seed complete HR roster with one active user and one leaver.
    for (key, days) in [(LEAVER_GRACE_DAYS.key, 0), (MAX_ROSTER_AGE_DAYS.key, 7)] {
        let (st, _) = put(
            &deployment,
            &format!("/api/test-catalog/{}/settings/{key}", LEAVERS_RULE.id),
            &operator,
            json!({ "state": "operator", "value": { "kind": "days", "days": days } }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let left_on = (Utc::now() - ChronoDuration::days(5)).date_naive();
    let roster = Roster {
        sources: vec![],
        as_of: Utc::now() - ChronoDuration::hours(1),
        complete: true,
        conflicts: vec![],
        people: vec![
            Person {
                id: "p-alice".to_owned(),
                status: Status::Active,
                source_status: "active".to_owned(),
                start_date: None,
                end_date: None,
                work_email: Some("alice@example.com".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: vec![],
                country: None,
                candidate_id: None,
                screening: None,
            },
            Person {
                id: "p-leaver".to_owned(),
                status: Status::Leaver,
                source_status: "terminated".to_owned(),
                start_date: None,
                end_date: Some(left_on),
                work_email: Some("leaver@example.com".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: vec![],
                country: None,
                candidate_id: None,
                screening: None,
            },
        ],
    };
    {
        let mut conn_db = pool.acquire().await.unwrap();
        hr_roster::record(&mut conn_db, &workspace, Provider::Rippling, &roster)
            .await
            .unwrap();
    }

    // 3. Fixture A: MFA on + leaver disabled -> both Passed, offline replay Passed.
    let cols = [
        "USER_ID",
        "NAME",
        "LOGIN_NAME",
        "DISPLAY_NAME",
        "EMAIL",
        "TYPE",
        "DISABLED",
        "DELETED_ON",
        "HAS_MFA",
        "EXT_AUTHN_DUO",
        "BYPASS_MFA_UNTIL",
        "HAS_PASSWORD",
        "LAST_SUCCESS_LOGIN",
    ];
    fake.set_users(ScriptedResult::ok_table(
        &cols,
        vec![
            user_row(
                "ALICE",
                Some("alice@example.com"),
                "PERSON",
                false,
                true,
                true,
                Some(Utc::now() - ChronoDuration::hours(2)),
            ),
            user_row(
                "LEAVER",
                Some("leaver@example.com"),
                "PERSON",
                true,
                true,
                true,
                Some(Utc::now() - ChronoDuration::days(6)),
            ),
        ],
    ));
    let (st, _) = post(
        &deployment,
        "/api/connectors/snowflake/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    wait_for_runs(&pool, &workspace, 1).await;

    let (_, after_pass) = get(&deployment, "/api/connectors/snowflake", &operator).await;
    assert_no_key_leak("after_pass", &after_pass.to_string(), &key_path_str);
    assert_eq!(after_pass["health"], "verified");
    assert_eq!(after_pass["latestRun"]["outcome"], "passed");
    assert_eq!(
        after_pass["latestRun"]["adminHolders"][0]["userName"],
        "ALICE"
    );
    let mfa_check_id = after_pass["latestRun"]["mfaCheckId"].as_str().unwrap();
    let leavers_check_id = after_pass["latestRun"]["leaversCheckId"].as_str().unwrap();

    for cid in [mfa_check_id, leavers_check_id] {
        let raw = export_check(&deployment, &operator, &workspace, cid).await;
        let text = String::from_utf8(raw.clone()).unwrap();
        assert_no_key_leak("export", &text, &key_path_str);
        let bundle: portable::Bundle = serde_json::from_slice(&raw).unwrap();
        let verified = bundle
            .replay_judged(replayable_rules(), &replay_judges())
            .unwrap();
        assert_eq!(verified.check_id, cid);
        assert_eq!(verified.outcome, crate::connector_contract::Outcome::Passed);

        // A check recorded while the rule still asked for two more roles verifies as before.
        let earlier = bundle.recorded_with_permissions(&[
            "SNOWFLAKE.SECURITY_VIEWER",
            "SNOWFLAKE.GOVERNANCE_VIEWER",
            "SNOWFLAKE.OBJECT_VIEWER",
            "USAGE on warehouse",
        ]);
        assert_ne!(earlier.check_id, cid);
        assert!(
            earlier
                .replay_judged(replayable_rules(), &replay_judges())
                .is_ok()
        );
    }

    // An earlier run that held the two dropped roles still replays as passed, and one that missed
    // a role it asked for then keeps its insufficient evidence.
    let stored: Value = sqlx::query_scalar(
        "SELECT receipt FROM snowflake_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    for (held, outcome) in [
        (true, super::rules::Outcome::Passed),
        (false, super::rules::Outcome::InsufficientEvidence),
    ] {
        let mut earlier = stored.clone();
        earlier["inputs"]["collection"]["roleCheck"]["governanceViewer"] = json!(held);
        earlier["inputs"]["collection"]["roleCheck"]["objectViewer"] = json!(true);
        let earlier: super::Receipt = serde_json::from_value(earlier).unwrap();
        assert_eq!(earlier.replay_mfa().outcome, outcome);
    }

    // 4. Fixture B: MFA off + enabled leaver -> both Failed, offline replay Failed.
    fake.set_users(ScriptedResult::ok_table(
        &cols,
        vec![user_row(
            "LEAVER",
            Some("leaver@example.com"),
            "PERSON",
            false,
            false,
            true,
            Some(Utc::now() - ChronoDuration::hours(1)),
        )],
    ));
    let (st, _) = post(
        &deployment,
        "/api/connectors/snowflake/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    wait_for_runs(&pool, &workspace, 2).await;

    let (_, after_fail) = get(&deployment, "/api/connectors/snowflake", &operator).await;
    assert_eq!(after_fail["latestRun"]["outcome"], "failed");
    for cid in [
        after_fail["latestRun"]["mfaCheckId"].as_str().unwrap(),
        after_fail["latestRun"]["leaversCheckId"].as_str().unwrap(),
    ] {
        let raw = export_check(&deployment, &operator, &workspace, cid).await;
        let bundle: portable::Bundle = serde_json::from_slice(&raw).unwrap();
        let verified = bundle
            .replay_judged(replayable_rules(), &replay_judges())
            .unwrap();
        assert_eq!(verified.outcome, crate::connector_contract::Outcome::Failed);
    }

    // A person's account without an email address could be the leaver's: nothing is proven.
    fake.set_users(ScriptedResult::ok_table(
        &cols,
        vec![user_row(
            "SOMEBODY",
            None,
            "PERSON",
            false,
            true,
            true,
            Some(Utc::now() - ChronoDuration::hours(1)),
        )],
    ));
    let (st, _) = post(
        &deployment,
        "/api/connectors/snowflake/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    wait_for_runs(&pool, &workspace, 3).await;
    let (_, unproven) = get(&deployment, "/api/connectors/snowflake", &operator).await;
    let cid = unproven["latestRun"]["leaversCheckId"].as_str().unwrap();
    let raw = export_check(&deployment, &operator, &workspace, cid).await;
    assert!(
        String::from_utf8_lossy(&raw).contains("who-left-1-"),
        "an offboarding reads the key of a closed account as proof"
    );
    let bundle: portable::Bundle = serde_json::from_slice(&raw).unwrap();
    let verified = bundle
        .replay_judged(replayable_rules(), &replay_judges())
        .unwrap();
    assert_eq!(
        verified.outcome,
        crate::connector_contract::Outcome::InsufficientEvidence
    );

    // 5. Fixture C: Unreadable view -> insufficient_evidence, health degraded.
    fake.set_users(ScriptedResult::sql_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "090001",
        "42501",
        "Object 'SNOWFLAKE.ACCOUNT_USAGE.USERS' does not exist or not authorized",
    ));
    let (st, _) = post(
        &deployment,
        "/api/connectors/snowflake/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    wait_for_runs(&pool, &workspace, 4).await;
    let (_, after_unreadable) = get(&deployment, "/api/connectors/snowflake", &operator).await;
    assert_eq!(after_unreadable["health"], "degraded");
    assert_eq!(
        after_unreadable["latestRun"]["outcome"],
        "insufficient_evidence"
    );

    // 6. Schedule & inventory disconnect fencing.
    let (st, sched) = post(
        &deployment,
        "/api/connectors/snowflake/schedule",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya", "intervalHours": 6, "enabled": true }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sched["schedule"]["enabled"], true);

    let (st, _) = post(
        &deployment,
        "/api/connectors/inventory/snowflake/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, err) = post(
        &deployment,
        "/api/connectors/snowflake/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");
}

#[tokio::test]
async fn snowflake_live_setup_probe_validates_key_file_without_secret_leak() {
    let policy = AccessPolicy::new("https://compliance.example.com", false, false).unwrap();
    let disabled = live::snowflake::load_with(&policy, |_| None);
    let probes_disabled = live::snowflake::probes(&disabled, Scope::Installation).await;
    assert_eq!(probes_disabled[0].code, "not_enabled");

    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("sf_key.p8");
    let key_path_str = key_path.to_str().unwrap().to_owned();
    let settings = [
        ("OPEN_COMPLIANCE_SNOWFLAKE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT", ACCOUNT),
        ("OPEN_COMPLIANCE_SNOWFLAKE_USER", USER),
        ("OPEN_COMPLIANCE_SNOWFLAKE_WAREHOUSE", WAREHOUSE),
        (
            "OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE",
            key_path_str.as_str(),
        ),
    ];
    let lookup = |k: &str| {
        settings
            .iter()
            .find(|(name, _)| *name == k)
            .map(|(_, v)| (*v).to_owned())
    };
    let ready = live::snowflake::load_with(&policy, lookup);

    // Unreadable before file exists.
    let p_missing = live::snowflake::probes(&ready, Scope::Workspace("northwind")).await;
    assert_eq!(p_missing[0].code, "private_key_unreadable");

    // Valid RSA key file -> configured without leaking key.
    std::fs::write(&key_path, &test_rsa_keypair().pkcs8_pem).unwrap();
    let p_ok = live::snowflake::probes(&ready, Scope::Workspace("northwind")).await;
    assert_eq!(p_ok[0].code, "configured");
    assert!(
        !serde_json::to_string(&p_ok)
            .unwrap()
            .contains("BEGIN PRIVATE KEY")
    );

    // Isolated from other workspaces.
    let p_other = live::snowflake::probes(&ready, Scope::Workspace("other")).await;
    assert_eq!(p_other[0].code, "not_enabled");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn snowflake_unavailable_role_check_reports_null_for_every_permission() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key_path = write_test_key_file(&dir);
    let fake = FakeSnowflake::start().await;
    let server_err = ScriptedResult {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        body: json!({ "message": "upstream failure" }),
    };
    fake.set_roles(server_err.clone());
    fake.set_users(server_err.clone());
    fake.set_grants(server_err.clone());
    fake.set_login_history(server_err);

    let config = Config::with_origin_for_test(
        &workspace,
        ACCOUNT,
        USER,
        ROLE,
        WAREHOUSE,
        fake.origin(),
        key_path,
    );
    let deployment = app(&pool, None).layer(Extension(Connector::of(config)));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    let (st, _) = post(
        &deployment,
        "/api/connectors/snowflake/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    wait_for_runs(&pool, &workspace, 1).await;

    let (st, conn) = get(&deployment, "/api/connectors/snowflake", &operator).await;
    assert_eq!(st, StatusCode::OK);
    let perms = conn["permissions"].as_array().unwrap();
    assert_eq!(perms.len(), 2);
    for perm in perms {
        assert_eq!(
            perm["granted"],
            Value::Null,
            "permission {} should be null when QUERY_ROLE_CHECK failed with HTTP 500",
            perm["permission"]
        );
    }
}
