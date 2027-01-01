//! CrowdStrike Falcon router and database integration tests against a disposable PostgreSQL
//! database and synthetic local CrowdStrike Falcon and Rippling servers. No test calls live
//! CrowdStrike or Rippling APIs.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, RunError, claim_due, deadline,
    rules::{
        EXCLUDED_SERIAL_NUMBERS, MAX_COMPUTERS_WITHOUT_SERIAL, MAX_DAYS_SINCE_LAST_SEEN, RULE,
    },
    run_scheduled,
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeFalcon, HOSTS_FIRST_PAGE, Page, host,
        hosts_page, secret_file,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::portable,
    rippling::{
        self,
        test_support::{ENCRYPTED, FakeRippling, Page as RipplingPage},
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
        .layer(Extension(rippling::Connector::of(rippling_config)))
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
