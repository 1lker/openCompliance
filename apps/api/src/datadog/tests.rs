//! Datadog router and database integration tests against a disposable PostgreSQL database and
//! synthetic local Datadog API server. No test calls live Datadog APIs.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use open_compliance_connectors::token_account::{claim_due, claim_now};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, Connector, RunError, deadline,
    rules::{MIN_LOG_RETENTION_DAYS, RULE},
    run_scheduled,
    test_support::{
        API_KEY, APP_KEY, FakeDatadog, MONITORS_FIRST_PAGE, Page, SECURITY_RULES_FIRST_PAGE,
        key_files, monitor, security_rule, security_rules_page,
    },
};
use crate::{
    access::{self, Role},
    connector_contract::portable,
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

async fn recorded_datadog_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM datadog_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM datadog_check_schedules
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
    panic!("the Datadog run did not record");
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

/// Non-operators get 403, mismatched members get 403, another workspace sees an unconfigured
/// connection byte-identically to none, concurrent leases return 409 datadog_run_in_progress,
/// disconnecting stops manual and scheduled runs while retaining history, and revoked keys mark
/// health revoked without leaking any secret.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn permissions_cross_workspace_concurrency_disconnect_schedule_and_secret_redaction() {
    let pool = pool().await;
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();

    let fake = FakeDatadog::start().await;
    fake.serve_passing();
    let (_dir, api_key_file, app_key_file) = key_files();
    let config = Config::fixture(
        &owner,
        fake.origin.clone(),
        api_key_file,
        app_key_file.clone(),
    );

    let deployment = app(&pool, None).layer(Extension(Connector::of(config.clone())));
    let unconfigured = app(&pool, None);

    let priya = sign_in(&pool, &deployment, &owner, "priya", Role::Operator).await;
    let rahul = sign_in(&pool, &deployment, &owner, "rahul", Role::Reviewer).await;
    let tomas = sign_in(&pool, &deployment, &owner, "tomas", Role::Tester).await;
    let ines = sign_in(&pool, &deployment, &owner, "ines", Role::Participant).await;
    let omar = sign_in(&pool, &deployment, &other, "omar", Role::Operator).await;

    // Non-operator roles receive 403 on all three Datadog routes without contacting Datadog.
    for (member, cookie) in [("rahul", &rahul), ("tomas", &tomas), ("ines", &ines)] {
        let (status, _) = get(&deployment, "/api/connectors/datadog", cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} GET");
        let (status, _) = post(
            &deployment,
            "/api/connectors/datadog/runs",
            cookie,
            json!({ "workspaceId": owner, "memberId": member }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member} POST runs");
        let (status, _) = post(
            &deployment,
            "/api/connectors/datadog/schedule",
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
    assert_eq!(fake.validate_hits(), 0);

    // Mismatched member/workspace in body -> 403 permission_denied.
    let (status, err) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &priya,
        json!({ "workspaceId": owner, "memberId": "someone-else" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "permission_denied");
    let (status, err) = post(
        &deployment,
        "/api/connectors/datadog/schedule",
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

    // Cross-workspace isolation: workspace B sees byte-identical responses to an unconfigured app.
    let seen_get = get(&deployment, "/api/connectors/datadog", &omar).await;
    let none_get = get(&unconfigured, "/api/connectors/datadog", &omar).await;
    assert_eq!(seen_get.0, StatusCode::OK);
    assert_eq!(seen_get, none_get);
    assert_eq!(seen_get.1["configured"], false);

    let omar_run = json!({ "workspaceId": other, "memberId": "omar" });
    let seen_run = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &omar,
        omar_run.clone(),
    )
    .await;
    let none_run = post(
        &unconfigured,
        "/api/connectors/datadog/runs",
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
        "/api/connectors/datadog/schedule",
        &omar,
        omar_sched.clone(),
    )
    .await;
    let none_sched = post(
        &unconfigured,
        "/api/connectors/datadog/schedule",
        &omar,
        omar_sched,
    )
    .await;
    assert_eq!(seen_sched.0, StatusCode::NOT_FOUND);
    assert_eq!(seen_sched.1["error"], "not_found");
    assert_eq!(seen_sched, none_sched);

    // Connector inventory lists Datadog with app key file reference and never leaks keys.
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &priya).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "datadog")
        .expect("datadog missing from inventory");
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["secretReference"]["source"], "file");
    assert_eq!(
        listed["secretReference"]["reference"],
        app_key_file.display().to_string()
    );
    assert_no_secrets_leaked(&[inventory.to_string()], &[API_KEY, APP_KEY]);

    // Invalid schedule intervals outside 1..=168 are refused with 400.
    for hours in [0, 169] {
        let (status, err) = post(
            &deployment,
            "/api/connectors/datadog/schedule",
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

    // Save schedule and verify datadog_schedule_configured event.
    let (status, scheduled) = post(
        &deployment,
        "/api/connectors/datadog/schedule",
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

    // Concurrent run refusal: active lease returns 409 datadog_run_in_progress.
    sqlx::query(
        "UPDATE datadog_check_schedules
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
        "/api/connectors/datadog/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "datadog_run_in_progress");

    sqlx::query("UPDATE datadog_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&owner)
        .execute(&pool)
        .await
        .unwrap();

    // Record one manual run before disconnecting.
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &owner, 1).await;
    let (_, before_disconnect) = get(&deployment, "/api/connectors/datadog", &priya).await;
    let first_check_id = before_disconnect["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let hits_before_disconnect = fake.validate_hits();

    // Disconnect stops manual runs, enabling schedule, and scheduled runs while retaining history.
    let (status, disconnected) = post(
        &deployment,
        "/api/connectors/inventory/datadog/disconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");
    assert_eq!(disconnected["connector"]["collection"], "disconnected");

    let (_, while_disconnected) = get(&deployment, "/api/connectors/datadog", &priya).await;
    assert_eq!(while_disconnected["disconnected"], true);
    assert_eq!(while_disconnected["nextRunAt"], Value::Null);
    assert_eq!(
        while_disconnected["latestRun"]["checkId"],
        first_check_id.as_str()
    );

    let (status, err) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &priya,
        priya_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    let (status, err) = post(
        &deployment,
        "/api/connectors/datadog/schedule",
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
        "UPDATE datadog_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&owner)
    .execute(&pool)
    .await
    .unwrap();
    // The schedule waits, and a run that was claimed anyway reads nothing.
    let waiting = claim_due::<Config>(&pool, Some(&owner)).await.unwrap();
    assert!(waiting.is_none());
    let mut connection = pool.acquire().await.unwrap();
    let claim = claim_now::<Config>(&mut connection, &owner).await;
    drop(connection);
    let claim = claim.unwrap().unwrap();
    let scheduled_outcome = run_scheduled(&pool, &config, &claim, deadline()).await;
    assert!(matches!(scheduled_outcome, Err(RunError::Disconnected)));
    assert_eq!(fake.validate_hits(), hits_before_disconnect);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM datadog_runs WHERE workspace_id = $1",
            &owner,
        )
        .await,
        1
    );

    // Reconnecting restores manual runs, and refused API key marks health revoked without leaking keys.
    let (status, reconnected) = post(
        &deployment,
        "/api/connectors/inventory/datadog/reconnect",
        &priya,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconnected}");
    assert_eq!(reconnected["connector"]["collection"], "connected");

    fake.refuse_api_key();
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &priya,
        priya_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &owner, 2).await;

    let (_, after_revoked) = get(&deployment, "/api/connectors/datadog", &priya).await;
    assert_eq!(after_revoked["latestRun"]["failure"], "credentials_refused");
    assert_eq!(
        after_revoked["latestRun"]["endpointStatus"],
        json!({
            "indexes": "unreadable",
            "archives": "unreadable",
            "securityRules": "unreadable",
            "monitors": "unreadable",
        })
    );
    assert_eq!(after_revoked["health"], "revoked");
    for idx in 0..4 {
        assert_eq!(after_revoked["permissions"][idx]["granted"], Value::Null);
    }

    let receipts: Vec<Value> =
        sqlx::query_scalar("SELECT receipt FROM datadog_runs WHERE workspace_id = $1")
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
    assert_no_secrets_leaked(&haystacks, &[API_KEY, APP_KEY]);
}

/// On a restored installation whose collection is paused, POST /api/connectors/datadog/runs
/// refuses with 409 collection_paused and the background scheduler claims nothing.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn restored_install_pauses_datadog_runs_and_schedule_claims() {
    let base_url = std::env::var(DATABASE).unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&base_url, &open_compliance_migrations::MIGRATOR),
        "oc_dd_pause",
        |pool| async move {
            let workspace = access::random_token().unwrap();
            let fake = FakeDatadog::start().await;
            fake.serve_passing();
            let (_dir, api_key_file, app_key_file) = key_files();
            let config =
                Config::fixture(&workspace, fake.origin.clone(), api_key_file, app_key_file);
            let deployment = app(&pool, None).layer(Extension(Connector::of(config)));
            let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

            sqlx::query(
                "INSERT INTO datadog_check_schedules
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 6, true, '2026-01-01T00:00:00Z', 'priya')",
            )
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();

            let backup_taken_at: DateTime<Utc> = "2026-12-06T18:30:00Z".parse().unwrap();
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_taken_at, None)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            let reconciled = installation_identity::reconcile_on_startup(&pool, ROUTER_ORIGIN)
                .await
                .unwrap();
            assert!(reconciled.collection_paused);

            let (status, err) = post(
                &deployment,
                "/api/connectors/datadog/runs",
                &operator,
                json!({ "workspaceId": workspace, "memberId": "priya" }),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{err}");
            assert_eq!(err["error"], "collection_paused");
            assert!(
                claim_due::<Config>(&pool, Some(&workspace))
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(fake.validate_hits(), 0);
        },
    )
    .await;
}

/// Pagination gaps report `truncated`, and single-endpoint failures on monitors or Cloud SIEM
/// detection rules leave the sibling endpoint `readable` with zero observed items on
/// `GET /api/connectors/datadog`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn datadog_endpoint_status_truncated_and_single_detection_endpoint_failures() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();

    let fake = FakeDatadog::start().await;
    fake.serve_passing();
    let (_dir, api_key_file, app_key_file) = key_files();
    let config = Config::fixture(&workspace, fake.origin.clone(), api_key_file, app_key_file);

    let deployment = app(&pool, None).layer(Extension(Connector::of(config)));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    let (status, saved) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            RULE.id, MIN_LOG_RETENTION_DAYS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 90}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    let sec_page_1 = "/api/v2/security_monitoring/rules?page%5Bsize%5D=100&page%5Bnumber%5D=1";
    let mon_page_1 = "/api/v1/monitor?page=1&page_size=100";

    // Run 1: monitors pagination gap (`truncated`) while Cloud SIEM rules stay `readable` with 0 rules.
    let page0_monitors: Vec<Value> = (1..=100)
        .map(|id| {
            let monitor_type = if id == 1 { "log alert" } else { "metric alert" };
            monitor(
                id,
                &format!("Monitor {id}"),
                monitor_type,
                Some(2),
                json!({}),
            )
        })
        .collect();
    fake.serve_passing();
    fake.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::ok(security_rules_page(vec![], Some(0), Some(0)))],
    );
    fake.set(MONITORS_FIRST_PAGE, vec![Page::ok(json!(page0_monitors))]);
    fake.set(
        mon_page_1,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["monitors page 1 unavailable"] }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 1).await;

    let (status, conn) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["failure"], Value::Null);
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        conn["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "readable",
            "monitors": "truncated",
        })
    );
    let assessment = &conn["latestRun"]["assessment"];
    assert_eq!(assessment["coverage"], "partial");
    assert_eq!(assessment["coverageReasons"], json!(["pagination_gap"]));
    assert_eq!(assessment["enabledSecurityRules"], 0);
    assert_eq!(assessment["activeLogMonitors"], 0);
    assert_eq!(assessment["activeMonitorsTotal"], 0);
    assert_eq!(assessment["enabledDetectionRulesTotal"], 0);
    assert_eq!(assessment["detectionRules"], json!([]));
    assert_eq!(
        conn["permissions"][2]["permission"],
        "security_monitoring_rules_read"
    );
    assert_eq!(conn["permissions"][2]["granted"], true);
    assert_eq!(conn["permissions"][3]["permission"], "monitors_read");
    assert_eq!(conn["permissions"][3]["granted"], true);
    let check_id = conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");

    // Run 2: monitors-only page-0 failure (`unreadable`) while Cloud SIEM rules stay `readable`
    // with 0 rules and the run itself does not fail.
    fake.serve_passing();
    fake.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::ok(security_rules_page(vec![], Some(0), Some(0)))],
    );
    fake.set(
        MONITORS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["monitors unavailable"] }),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 2).await;

    let (status, conn) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["failure"], Value::Null);
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        conn["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "readable",
            "monitors": "unreadable",
        })
    );
    let assessment = &conn["latestRun"]["assessment"];
    assert_eq!(assessment["coverage"], "partial");
    assert_eq!(assessment["coverageReasons"], json!(["source_unavailable"]));
    assert_eq!(assessment["enabledSecurityRules"], 0);
    assert_eq!(assessment["activeLogMonitors"], 0);
    assert_eq!(assessment["activeMonitorsTotal"], 0);
    assert_eq!(assessment["enabledDetectionRulesTotal"], 0);
    assert_eq!(assessment["detectionRules"], json!([]));
    assert_eq!(conn["permissions"][2]["granted"], true);
    assert_eq!(conn["permissions"][3]["granted"], Value::Null);
    let check_id = conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");

    // Run 3: Cloud SIEM detection rules pagination gap (`truncated`) while monitors stay
    // `readable` with 0 monitors.
    let page0_rules: Vec<Value> = (0..100)
        .map(|idx| {
            security_rule(
                &format!("rule-{idx:03}"),
                &format!("Rule {idx:03}"),
                true,
                false,
                "log_detection",
                "high",
            )
        })
        .collect();
    let page0_rules_body = security_rules_page(page0_rules, Some(150), Some(150));
    fake.serve_passing();
    fake.set(SECURITY_RULES_FIRST_PAGE, vec![Page::ok(page0_rules_body)]);
    fake.set(
        sec_page_1,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["security rules page 1 unavailable"] }),
        )],
    );
    fake.set(MONITORS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 3).await;

    let (status, conn) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["failure"], Value::Null);
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        conn["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "truncated",
            "monitors": "readable",
        })
    );
    let assessment = &conn["latestRun"]["assessment"];
    assert_eq!(assessment["coverage"], "partial");
    assert_eq!(assessment["coverageReasons"], json!(["pagination_gap"]));
    assert_eq!(assessment["enabledSecurityRules"], 0);
    assert_eq!(assessment["activeLogMonitors"], 0);
    assert_eq!(assessment["activeMonitorsTotal"], 0);
    assert_eq!(assessment["enabledDetectionRulesTotal"], 0);
    assert_eq!(assessment["detectionRules"], json!([]));
    assert_eq!(conn["permissions"][2]["granted"], true);
    assert_eq!(conn["permissions"][3]["granted"], true);
    let check_id = conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");

    // Run 4: Cloud SIEM detection-rules-only page-0 failure (`unreadable`) while monitors stay
    // `readable` with 0 monitors and the run itself does not fail.
    fake.serve_passing();
    fake.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["security rules unavailable"] }),
        )],
    );
    fake.set(MONITORS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    let (status, _) = post(
        &deployment,
        "/api/connectors/datadog/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_datadog_runs(&pool, &workspace, 4).await;

    let (status, conn) = get(&deployment, "/api/connectors/datadog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{conn}");
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["failure"], Value::Null);
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        conn["latestRun"]["endpointStatus"],
        json!({
            "indexes": "readable",
            "archives": "readable",
            "securityRules": "unreadable",
            "monitors": "readable",
        })
    );
    let assessment = &conn["latestRun"]["assessment"];
    assert_eq!(assessment["coverage"], "partial");
    assert_eq!(assessment["coverageReasons"], json!(["source_unavailable"]));
    assert_eq!(assessment["enabledSecurityRules"], 0);
    assert_eq!(assessment["activeLogMonitors"], 0);
    assert_eq!(assessment["activeMonitorsTotal"], 0);
    assert_eq!(assessment["enabledDetectionRulesTotal"], 0);
    assert_eq!(assessment["detectionRules"], json!([]));
    assert_eq!(conn["permissions"][2]["granted"], Value::Null);
    assert_eq!(conn["permissions"][3]["granted"], true);
    let check_id = conn["latestRun"]["checkId"].as_str().unwrap();
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
    let verified =
        portable::verify_judged(&bytes[..], &digest, replayable_rules(), &replay_judges()).unwrap();
    assert_eq!(verified.outcome.as_str(), "insufficient_evidence");
}
