//! Jamf Pro API routes against a scratch PostgreSQL database and a synthetic Jamf Pro server.
//! Covers full flow (collect, pin to an encryption control, offline replay), permission and
//! workspace boundaries (403 for reviewer/tester/participant, byte-identical 404 cross-workspace),
//! disconnect stopping collection, test settings replay independence, and secret redaction.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, claim_due, claim_now,
    client::MIN_JAMF_PRO_VERSION,
    routes::{configure_schedule, read, run_now},
    rule_scope_decided,
    rules::{
        ANTIMALWARE_RULE, APPROVED_ANTIMALWARE_APPLICATIONS, AntimalwareParameters,
        EXCLUDED_COMPUTER_GROUP_IDS, FILEVAULT_RULE, FileVaultParameters,
        MAX_DAYS_SINCE_INVENTORY_REPORT, READ_COMPUTERS_PRIVILEGE, Receipt,
    },
    test_support::{
        APPROVED_APP_NAME, CLIENT_SECRET, EXCLUDED_GROUP_ID, FakeJamfPro,
        MANAGEMENT_PASSWORD_SENTINEL, Page, RECOVERY_KEY_SENTINEL, antimalware_parameters,
        filevault_parameters, secret_file,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    route_guard_app::serving,
    test_catalog::tests::{app, get, post, sign_in},
};
use open_compliance_connectors::test_settings::{
    self, Change as SettingChange, Value as SettingValue,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://localhost:3000";
const ROUTER_ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env(DATABASE).await
}

fn app_state(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    }
}

async fn session(pool: &PgPool, workspace: &str, member: &str, role: Role) -> HeaderMap {
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, role, None)
        .await
        .unwrap();
    let token = access::random_token().unwrap();
    let digest = access::digest_token(&token).unwrap();
    sqlx::query("INSERT INTO sessions(digest, workspace_id, member_id) VALUES ($1, $2, $3)")
        .bind(digest.as_slice())
        .bind(workspace)
        .bind(member)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("oc_loopback_session={token}").parse().unwrap(),
    );
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers
}

type Answer = Result<(StatusCode, Value), (StatusCode, Value)>;
type JamfProConfig = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, jamf: &JamfProConfig, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/jamf-pro",
        read(
            State(state.clone()),
            jamf.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn started(
    state: &AppState,
    jamf: &JamfProConfig,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/jamf-pro/runs",
        run_now(
            State(state.clone()),
            jamf.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|(status, Json(connection))| (status, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn scheduled(
    state: &AppState,
    jamf: &JamfProConfig,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
    enabled: bool,
) -> Answer {
    scheduled_every(state, jamf, headers, workspace, member, 24, enabled).await
}

async fn scheduled_every(
    state: &AppState,
    jamf: &JamfProConfig,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
    hours: i32,
    enabled: bool,
) -> Answer {
    let request = serde_json::from_value(json!({
        "workspaceId": workspace,
        "memberId": member,
        "intervalHours": hours,
        "enabled": enabled,
    }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/jamf-pro/schedule",
        configure_schedule(
            State(state.clone()),
            jamf.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn recorded_run(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM jamf_pro_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM jamf_pro_check_schedules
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
    panic!("the Jamf Pro run did not record");
}

async fn seed_settings(
    pool: &PgPool,
    workspace: &str,
    member: &str,
    fv: &FileVaultParameters,
    am: &AntimalwareParameters,
) {
    let mut tx = pool.begin().await.unwrap();
    for (rule_id, groups, days) in [
        (
            FILEVAULT_RULE.id,
            &fv.excluded_computer_group_ids,
            fv.max_days_since_inventory_report,
        ),
        (
            ANTIMALWARE_RULE.id,
            &am.excluded_computer_group_ids,
            am.max_days_since_inventory_report,
        ),
    ] {
        let group_change = if groups.is_empty() {
            SettingChange::None
        } else {
            SettingChange::Operator {
                value: SettingValue::Names {
                    names: groups.clone(),
                },
            }
        };
        test_settings::change(
            &mut tx,
            workspace,
            rule_id,
            &EXCLUDED_COMPUTER_GROUP_IDS,
            group_change,
            member,
        )
        .await
        .unwrap()
        .unwrap();
        let days_change = match days {
            Some(days) => SettingChange::Operator {
                value: SettingValue::Days {
                    days: u16::try_from(days).unwrap(),
                },
            },
            None => SettingChange::Cleared,
        };
        test_settings::change(
            &mut tx,
            workspace,
            rule_id,
            &MAX_DAYS_SINCE_INVENTORY_REPORT,
            days_change,
            member,
        )
        .await
        .unwrap()
        .unwrap();
    }
    let apps_change = match &am.approved_applications {
        Some(apps) if apps.is_empty() => SettingChange::None,
        Some(apps) => SettingChange::Operator {
            value: SettingValue::Names {
                names: apps.clone(),
            },
        },
        None => SettingChange::Cleared,
    };
    test_settings::change(
        &mut tx,
        workspace,
        ANTIMALWARE_RULE.id,
        &APPROVED_ANTIMALWARE_APPLICATIONS,
        apps_change,
        member,
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();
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

/// Full success & failure flow: operator runs Jamf Pro checks against the Northwind fleet, both
/// checks record and replay offline, the FileVault check pins to an encryption control, schedule
/// events record, and no client secret, token, recovery key, or password appears in responses or
/// stored receipts.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operator_runs_jamf_pro_checks_pins_to_control_and_replays_offline_without_secrets() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJamfPro::start().await;
    let (_dir, file) = secret_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), file);
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;

    let (status, before) = get(&deployment, "/api/connectors/jamf-pro", &operator).await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(before["configured"], true);
    assert_eq!(before["latestRun"], Value::Null);
    assert_eq!(
        before["privileges"][0]["privilege"],
        READ_COMPUTERS_PRIVILEGE
    );
    assert!(before["privileges"][0]["granted"].is_null());

    let (status, running) = post(
        &deployment,
        "/api/connectors/jamf-pro/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{running}");
    assert_eq!(running["running"], true);
    recorded_run(&pool, &workspace, 1).await;

    let (status, connection) = get(&deployment, "/api/connectors/jamf-pro", &operator).await;
    assert_eq!(status, StatusCode::OK, "{connection}");
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["privileges"][0]["granted"], true);
    let run = &connection["latestRun"];
    assert_eq!(run["trigger"], "manual");
    assert_eq!(run["outcome"], "failed");
    assert_eq!(run["filevault"]["outcome"], "failed");
    assert_eq!(run["filevault"]["notEncrypted"], 1);
    assert_eq!(run["filevault"]["undecided"], 2);
    assert_eq!(run["antimalware"]["outcome"], "failed");
    assert_eq!(run["antimalware"]["missing"], 1);

    // Both checks are recorded and replay offline through portable::verify_judged.
    let checks: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT record.rule_id, record.check_id, checks.status::text
         FROM connector_check_records record
         JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
         WHERE record.workspace_id = $1 AND record.provider = 'jamf_pro'
         ORDER BY record.rule_id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(checks.len(), 2);
    for (_, check_id, outcome) in &checks {
        let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
        let verified = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(verified.outcome.as_str(), outcome.as_str());
    }

    // Stored receipt replays offline.
    let stored: Value =
        sqlx::query_scalar("SELECT receipt FROM jamf_pro_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(
        receipt.replay(),
        Some((receipt.filevault.outcome, receipt.antimalware.outcome))
    );

    // Pin the FileVault check to an encryption control.
    let fv_check_id = checks
        .iter()
        .find(|(rule, _, _)| rule == FILEVAULT_RULE.id)
        .unwrap()
        .1
        .clone();
    let (status, control) = post(
        &deployment,
        "/api/controls",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "enc-ctrl-1",
            "title": "Fleet disk encryption",
            "objective": "Every managed Mac has FileVault turned on.",
            "scope": "Managed Macs",
            "ownerMemberId": "priya",
            "applicability": "applicable",
            "nextReviewOn": "2027-03-01",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap();
    let (status, review) = get(
        &deployment,
        &format!("/api/checks/{fv_check_id}/review"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"].as_str().unwrap();
    let (status, linked) = post(
        &deployment,
        &format!("/api/controls/{control_id}/evidence-links"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "expectedRevision": 1,
            "checkId": fv_check_id,
            "evidenceRevisionDigest": digest,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");

    // Schedule configuration and audit events.
    let (status, saved) = post(
        &deployment,
        "/api/connectors/jamf-pro/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1
               AND kind IN ('jamf_pro_collected', 'jamf_pro_schedule_configured')",
            &workspace,
        )
        .await,
        2
    );

    // No secret, token, recovery key, or password appears in responses or stored receipts.
    let mut forbidden = vec![
        CLIENT_SECRET.to_owned(),
        RECOVERY_KEY_SENTINEL.to_owned(),
        MANAGEMENT_PASSWORD_SENTINEL.to_owned(),
    ];
    forbidden.extend(fake.issued_tokens());
    for text in [
        connection.to_string(),
        stored.to_string(),
        saved.to_string(),
    ] {
        for sentinel in &forbidden {
            assert!(!text.contains(sentinel), "leaked {sentinel}");
        }
    }
}

/// Denied privilege (403) marks `Read Computers` as not granted with degraded health, while
/// refused credentials (401) marks credentials_refused with revoked health and unknown privilege.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn denied_privilege_and_refused_credentials_report_distinctly() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeJamfPro::start().await;
    fake.set_page(0, vec![Page::status(StatusCode::FORBIDDEN)]);
    let (_dir, file) = secret_file();
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    let jamf = Some(Config::fixture(&workspace, fake.origin.clone(), file));

    started(&state, &jamf, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let (_, denied) = shown(&state, &jamf, &operator).await.unwrap();
    assert_eq!(denied["health"], "degraded");
    assert_eq!(denied["latestRun"]["failure"], Value::Null);
    assert_eq!(denied["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(denied["privileges"][0]["granted"], false);
    assert_eq!(
        denied["latestRun"]["filevault"]["coverageReasons"],
        json!(["missing_permission"])
    );
    assert_eq!(
        denied["latestRun"]["antimalware"]["coverageReasons"],
        json!(["missing_permission"])
    );
    let denied_reason: Option<String> = sqlx::query_scalar(
        "SELECT reason FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'jamf_pro'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(denied_reason.as_deref(), Some("missing_permission"));

    fake.set_token_status(StatusCode::UNAUTHORIZED);
    started(&state, &jamf, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;
    let (_, refused) = shown(&state, &jamf, &operator).await.unwrap();
    assert_eq!(refused["health"], "revoked");
    assert_eq!(refused["latestRun"]["failure"], "credentials_refused");
    assert!(refused["privileges"][0]["granted"].is_null());
    assert_eq!(
        refused["latestRun"]["filevault"]["coverageReasons"],
        json!(["source_unavailable"])
    );
    assert_eq!(
        refused["latestRun"]["antimalware"]["coverageReasons"],
        json!(["source_unavailable"])
    );
    let refused_reason: Option<String> = sqlx::query_scalar(
        "SELECT reason FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'jamf_pro'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(refused_reason, None);
}

/// Reviewers, testers, and participants receive 403 `role_not_allowed` on every Jamf Pro route.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewers_testers_and_participants_are_refused_every_jamf_pro_route() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let fake = FakeJamfPro::start().await;
    let (_dir, file) = secret_file();
    let jamf = Some(Config::fixture(&workspace, fake.origin.clone(), file));
    for (member, role) in [
        ("rahul", Role::Reviewer),
        ("tomas", Role::Tester),
        ("ines", Role::Participant),
    ] {
        let headers = session(&pool, &workspace, member, role).await;
        let refused = |answer: Answer| {
            let (status, error) = answer.unwrap_err();
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(error["error"], "role_not_allowed");
        };
        refused(shown(&state, &jamf, &headers).await);
        refused(started(&state, &jamf, &headers, &workspace, member).await);
        refused(scheduled(&state, &jamf, &headers, &workspace, member, true).await);
    }
    assert_eq!(fake.token_hits(), 0);
    assert_eq!(fake.inventory_hits(), 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jamf_pro_check_schedules WHERE workspace_id = $1",
            &workspace,
        )
        .await,
        0
    );
}

/// Another workspace's operator sees the exact same responses as a workspace with no Jamf Pro
/// connector (including byte-identical 404 on writes).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_jamf_pro_connection_reads_exactly_like_none() {
    let pool = pool().await;
    let state = app_state(&pool);
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let fake = FakeJamfPro::start().await;
    let (_dir, file) = secret_file();
    let jamf = Some(Config::fixture(&owner, fake.origin.clone(), file));
    let operator = session(&pool, &other, "omar", Role::Operator).await;

    let (_, seen) = shown(&state, &jamf, &operator).await.unwrap();
    let (_, none) = shown(&state, &None, &operator).await.unwrap();
    assert_eq!(seen, none);
    assert_eq!(seen["configured"], false);
    assert_eq!(seen["serverHost"], Value::Null);

    let run = started(&state, &jamf, &operator, &other, "omar")
        .await
        .unwrap_err();
    let run_none = started(&state, &None, &operator, &other, "omar")
        .await
        .unwrap_err();
    assert_eq!(run, run_none);
    assert_eq!(run.0, StatusCode::NOT_FOUND);

    for enabled in [true, false] {
        let schedule = scheduled(&state, &jamf, &operator, &other, "omar", enabled)
            .await
            .unwrap_err();
        let schedule_none = scheduled(&state, &None, &operator, &other, "omar", enabled)
            .await
            .unwrap_err();
        assert_eq!(schedule, schedule_none);
        assert_eq!(schedule.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(fake.token_hits(), 0);
}

/// Disconnecting Jamf Pro in the connector inventory stops runs and schedule activation until it
/// is reconnected.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn jamf_pro_disconnects_and_reconnects_through_connector_inventory() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJamfPro::start().await;
    fake.all_passing();
    let (_dir, file) = secret_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), file.clone());
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let member = json!({ "workspaceId": workspace, "memberId": "priya" });

    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "jamf_pro")
        .cloned()
        .unwrap();
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["secretReference"]["source"], "file");
    assert_eq!(
        listed["secretReference"]["reference"],
        file.display().to_string()
    );
    assert!(!inventory.to_string().contains(CLIENT_SECRET));

    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/jamf_pro/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "disconnected");

    let (_, connection) = get(&deployment, "/api/connectors/jamf-pro", &operator).await;
    assert_eq!(connection["disconnected"], true);

    let (status, error) = post(
        &deployment,
        "/api/connectors/jamf-pro/runs",
        &operator,
        member.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");

    let (status, error) = post(
        &deployment,
        "/api/connectors/jamf-pro/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");
    assert_eq!(fake.token_hits(), 0);

    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/jamf_pro/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "connected");

    let (status, _) = post(
        &deployment,
        "/api/connectors/jamf-pro/runs",
        &operator,
        member,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;
}

/// Test settings control evaluation for both Jamf Pro rules with no defaults, and every recorded
/// check replays offline from its own recorded settings even after live settings change.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn test_settings_control_jamf_pro_evaluation_and_replay_independently() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJamfPro::start().await;
    fake.all_passing();
    let (_dir, file) = secret_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), file);
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let run_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // All settings start unset with no defaults.
    for (rule, expected_count) in [(FILEVAULT_RULE.id, 2), (ANTIMALWARE_RULE.id, 3)] {
        let (status, detail) =
            get(&deployment, &format!("/api/test-catalog/{rule}"), &operator).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        let settings = detail["settings"].as_array().unwrap();
        assert_eq!(settings.len(), expected_count);
        for setting in settings {
            assert_eq!(setting["current"]["state"], "unset");
            assert_eq!(setting["default"], Value::Null);
        }
    }

    // Run 1: unset -> insufficient_evidence.
    let (status, _) = post(
        &deployment,
        "/api/connectors/jamf-pro/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;
    let (_, after_unset) = get(&deployment, "/api/connectors/jamf-pro", &operator).await;
    let unset_check = after_unset["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        after_unset["latestRun"]["filevault"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        after_unset["latestRun"]["antimalware"]["outcome"],
        "insufficient_evidence"
    );

    // Set inventory window and approved apps, leave excluded groups unset -> fails on Lab Mac 1 (group 99).
    for rule in [FILEVAULT_RULE.id, ANTIMALWARE_RULE.id] {
        let (status, _) = put(
            &deployment,
            &format!(
                "/api/test-catalog/{rule}/settings/{}",
                MAX_DAYS_SINCE_INVENTORY_REPORT.key
            ),
            &operator,
            json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, saved) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            ANTIMALWARE_RULE.id, APPROVED_ANTIMALWARE_APPLICATIONS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "names", "names": [APPROVED_APP_NAME, "  crowdstrike falcon.app "]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(
        saved["settings"][2]["current"]["value"]["names"],
        json!([APPROVED_APP_NAME.to_ascii_lowercase()])
    );

    let (status, _) = post(
        &deployment,
        "/api/connectors/jamf-pro/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 2).await;
    let (_, after_fail) = get(&deployment, "/api/connectors/jamf-pro", &operator).await;
    let failed_check = after_fail["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(after_fail["latestRun"]["filevault"]["outcome"], "failed");
    assert_eq!(after_fail["latestRun"]["antimalware"]["outcome"], "failed");

    // Exclude group 99 -> Run 3 passes both checks.
    for rule in [FILEVAULT_RULE.id, ANTIMALWARE_RULE.id] {
        let (status, _) = put(
            &deployment,
            &format!(
                "/api/test-catalog/{rule}/settings/{}",
                EXCLUDED_COMPUTER_GROUP_IDS.key
            ),
            &operator,
            json!({"state": "operator", "value": {"kind": "names", "names": [EXCLUDED_GROUP_ID]}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _) = post(
        &deployment,
        "/api/connectors/jamf-pro/runs",
        &operator,
        run_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 3).await;
    let (_, after_pass) = get(&deployment, "/api/connectors/jamf-pro", &operator).await;
    let passed_check = after_pass["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(after_pass["latestRun"]["filevault"]["outcome"], "passed");
    assert_eq!(after_pass["latestRun"]["antimalware"]["outcome"], "passed");

    // Each recorded FileVault check replays offline against its own recorded settings.
    for (check_id, expected_outcome) in [
        (&unset_check, "insufficient_evidence"),
        (&failed_check, "failed"),
        (&passed_check, "passed"),
    ] {
        let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
        let verified = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(verified.outcome.as_str(), expected_outcome);
    }
}

/// Schedule guards refuse bad intervals, wrong origins, wrong member IDs, and concurrent runs.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn schedule_and_run_guards_enforce_origin_member_interval_and_lease() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "omar", Role::Operator).await;
    let fake = FakeJamfPro::start().await;
    let (_dir, file) = secret_file();
    let jamf = Some(Config::fixture(&workspace, fake.origin.clone(), file));

    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

    let (status, error) = started(&state, &jamf, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error["error"], "permission_denied");

    let mut bad_origin = operator.clone();
    bad_origin.insert(header::ORIGIN, "https://elsewhere.example".parse().unwrap());
    assert_eq!(
        started(&state, &jamf, &bad_origin, &workspace, "omar")
            .await
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        scheduled(&state, &jamf, &bad_origin, &workspace, "omar", true)
            .await
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );

    for hours in [0, 169] {
        let (status, error) =
            scheduled_every(&state, &jamf, &operator, &workspace, "omar", hours, true)
                .await
                .unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{hours}");
        assert_eq!(error["error"], "invalid_schedule_interval");
    }

    let (_, on) = scheduled_every(&state, &jamf, &operator, &workspace, "omar", 6, true)
        .await
        .unwrap();
    assert_eq!(on["schedule"], json!({"enabled": true, "intervalHours": 6}));
    assert!(claim_due(&pool, &workspace).await.unwrap().is_some());
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE jamf_pro_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(claim_now(&mut tx, &workspace).await.unwrap().is_some());
    tx.commit().await.unwrap();
    let (status, error) = started(&state, &jamf, &operator, &workspace, "omar")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "jamf_pro_run_in_progress");
}

fn jamf_coverage_entry(coverage: &Value) -> &Value {
    coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "jamf_pro")
        .expect("jamf_pro entry in /api/connector-coverage")
}

fn rule_covers(connector: &Value, rule_id: &str) -> bool {
    connector["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|test| test["ruleId"] == rule_id)
        .and_then(|test| test["covers"].as_bool())
        .expect("rule entry in jamf_pro connector coverage")
}

/// `rule_scope_decided` and `GET /api/connector-coverage` gate both Jamf Pro rules across no
/// receipt, missing parameters, live settings updated without a rerun, per-rule decided runs,
/// and cleared live settings.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rule_scope_decided_and_connector_coverage_gate_both_jamf_pro_rules() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeJamfPro::start().await;
    fake.all_passing();
    let (_dir, file) = secret_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), file);
    let server_host = config.server_host().to_owned();
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let run_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    let check_decided = |host: String, rule_id: &'static str| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            let mut conn = pool.acquire().await.unwrap();
            rule_scope_decided(&mut conn, &workspace, &host, rule_id)
                .await
                .unwrap()
        }
    };

    // 1. No receipt yet and settings unset -> neither rule is decided or covered.
    assert!(!check_decided(server_host.clone(), FILEVAULT_RULE.id).await);
    assert!(!check_decided(server_host.clone(), ANTIMALWARE_RULE.id).await);
    assert!(!check_decided(server_host.clone(), "jamf-pro.unknown").await);
    let (status, cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    assert_eq!(status, StatusCode::OK, "{cov}");
    let jamf_cov = jamf_coverage_entry(&cov);
    assert_eq!(jamf_cov["state"], "never_run");
    assert!(!rule_covers(jamf_cov, FILEVAULT_RULE.id));
    assert!(!rule_covers(jamf_cov, ANTIMALWARE_RULE.id));

    // 2. Settings configured for both rules, still no receipt -> still false.
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert!(!check_decided(server_host.clone(), FILEVAULT_RULE.id).await);
    assert!(!check_decided(server_host.clone(), ANTIMALWARE_RULE.id).await);
    let (_, cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    let jamf_cov = jamf_coverage_entry(&cov);
    assert!(!rule_covers(jamf_cov, FILEVAULT_RULE.id));
    assert!(!rule_covers(jamf_cov, ANTIMALWARE_RULE.id));

    // 3. Clear settings and run -> receipt has unset parameters -> both stay false.
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &FileVaultParameters::default(),
        &AntimalwareParameters::default(),
    )
    .await;
    let (status, _) = post(
        &deployment,
        "/api/connectors/jamf-pro/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;
    assert!(!check_decided(server_host.clone(), FILEVAULT_RULE.id).await);
    assert!(!check_decided(server_host.clone(), ANTIMALWARE_RULE.id).await);
    let (_, cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    let jamf_cov = jamf_coverage_entry(&cov);
    assert!(!rule_covers(jamf_cov, FILEVAULT_RULE.id));
    assert!(!rule_covers(jamf_cov, ANTIMALWARE_RULE.id));

    // 4. Update live settings for both rules WITHOUT a rerun -> latest receipt was still unset, so
    // both rules MUST remain undecided and uncovered.
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert!(!check_decided(server_host.clone(), FILEVAULT_RULE.id).await);
    assert!(!check_decided(server_host.clone(), ANTIMALWARE_RULE.id).await);
    let (_, cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    let jamf_cov = jamf_coverage_entry(&cov);
    assert!(!rule_covers(jamf_cov, FILEVAULT_RULE.id));
    assert!(!rule_covers(jamf_cov, ANTIMALWARE_RULE.id));

    // 5. FileVault decided, anti-malware missing approved_antimalware_applications -> Run 2 gates
    // each rule independently.
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &filevault_parameters(),
        &AntimalwareParameters {
            approved_applications: None,
            ..antimalware_parameters()
        },
    )
    .await;
    let (status, _) = post(
        &deployment,
        "/api/connectors/jamf-pro/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 2).await;
    assert!(check_decided(server_host.clone(), FILEVAULT_RULE.id).await);
    assert!(!check_decided(server_host.clone(), ANTIMALWARE_RULE.id).await);
    let (_, cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    let jamf_cov = jamf_coverage_entry(&cov);
    assert_eq!(jamf_cov["state"], "healthy");
    assert!(rule_covers(jamf_cov, FILEVAULT_RULE.id));
    assert!(!rule_covers(jamf_cov, ANTIMALWARE_RULE.id));

    // 6. Both rules decided -> Run 3 decides and covers both rules.
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    let (status, _) = post(
        &deployment,
        "/api/connectors/jamf-pro/runs",
        &operator,
        run_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 3).await;
    assert!(check_decided(server_host.clone(), FILEVAULT_RULE.id).await);
    assert!(check_decided(server_host.clone(), ANTIMALWARE_RULE.id).await);
    let (_, cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    let jamf_cov = jamf_coverage_entry(&cov);
    assert_eq!(jamf_cov["state"], "healthy");
    assert!(rule_covers(jamf_cov, FILEVAULT_RULE.id));
    assert!(rule_covers(jamf_cov, ANTIMALWARE_RULE.id));

    // 7. Clearing live FileVault parameter without a rerun immediately drops FileVault coverage
    // while anti-malware stays decided and covered.
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &FileVaultParameters::default(),
        &antimalware_parameters(),
    )
    .await;
    assert!(!check_decided(server_host.clone(), FILEVAULT_RULE.id).await);
    assert!(check_decided(server_host.clone(), ANTIMALWARE_RULE.id).await);
    let (_, cov) = get(&deployment, "/api/connector-coverage", &operator).await;
    let jamf_cov = jamf_coverage_entry(&cov);
    assert!(!rule_covers(jamf_cov, FILEVAULT_RULE.id));
    assert!(rule_covers(jamf_cov, ANTIMALWARE_RULE.id));

    // 8. A different server_host never inherits receipts from another Jamf Pro server.
    assert!(!check_decided("other.jamfcloud.com".to_owned(), ANTIMALWARE_RULE.id).await);
}

/// A Jamf Pro server below 11.30.0 (HTTP 404 on inventory or token endpoint) reports degraded
/// health with a clear healthReason and check reason naming the minimum version, never revoked.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unsupported_jamf_pro_version_reports_degraded_health_reason_over_api() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;

    // Case 1: Jamf Pro 11.12.0..11.29.x (token succeeds, /api/v4/computers-inventory returns 404).
    let fake = FakeJamfPro::start().await;
    fake.set_page(0, vec![Page::status(StatusCode::NOT_FOUND)]);
    let (_dir, file) = secret_file();
    let jamf = Some(Config::fixture(&workspace, fake.origin.clone(), file));

    started(&state, &jamf, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let (_, conn) = shown(&state, &jamf, &operator).await.unwrap();
    assert_eq!(conn["health"], "degraded");
    assert!(
        conn["healthReason"]
            .as_str()
            .unwrap_or_default()
            .contains(MIN_JAMF_PRO_VERSION),
        "expected version requirement in healthReason: {conn}"
    );
    assert!(
        conn["latestRun"]["filevault"]["reason"]
            .as_str()
            .unwrap_or_default()
            .contains(MIN_JAMF_PRO_VERSION)
    );
    assert!(
        conn["latestRun"]["antimalware"]["reason"]
            .as_str()
            .unwrap_or_default()
            .contains(MIN_JAMF_PRO_VERSION)
    );
    assert!(conn["privileges"][0]["granted"].is_null());

    // Case 2: Jamf Pro < 11.12.0 (/api/v1/oauth/token returns 404) -> still degraded, never revoked.
    fake.set_token_status(StatusCode::NOT_FOUND);
    started(&state, &jamf, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;
    let (_, conn_old) = shown(&state, &jamf, &operator).await.unwrap();
    assert_eq!(conn_old["health"], "degraded");
    assert_eq!(conn_old["latestRun"]["failure"], "unavailable");
    assert!(
        conn_old["healthReason"]
            .as_str()
            .unwrap_or_default()
            .contains(MIN_JAMF_PRO_VERSION),
        "expected version requirement in healthReason: {conn_old}"
    );
    assert!(
        conn_old["latestRun"]["filevault"]["reason"]
            .as_str()
            .unwrap_or_default()
            .contains(MIN_JAMF_PRO_VERSION)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn jamf_pro_run_records_complete_and_incomplete_device_rosters() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    seed_settings(
        &pool,
        &workspace,
        "priya",
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;

    let fake = FakeJamfPro::start().await;
    fake.set_page(
        0,
        vec![Page::ok(super::test_support::inventory_page(
            2,
            vec![
                super::test_support::computer_json(
                    "301",
                    "mac-301.corp.example",
                    "priya@northwind.example",
                    true,
                    Some(1),
                    Some("ENCRYPTED"),
                    Some(100),
                    &[],
                    vec![super::test_support::falcon_app()],
                ),
                super::test_support::computer_json(
                    "302",
                    "unmanaged-302.corp.example",
                    "guest@northwind.example",
                    false,
                    Some(1),
                    Some("UNENCRYPTED"),
                    Some(0),
                    &[],
                    vec![],
                ),
            ],
        ))],
    );
    let (_dir, file) = secret_file();
    let jamf = Some(Config::fixture(&workspace, fake.origin.clone(), file));

    // 1. Complete Jamf Pro run records only managed Macs under Provider::JamfPro.
    started(&state, &jamf, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;

    let mut conn = pool.acquire().await.unwrap();
    let recorded = open_compliance_connectors::device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .expect("Jamf Pro run must record a device roster");
    assert_eq!(
        recorded.provider,
        open_compliance_connectors::connector_contract::Provider::JamfPro
    );
    assert!(recorded.roster.complete);
    assert_eq!(recorded.roster.devices.len(), 1);
    let mac = &recorded.roster.devices[0];
    assert_eq!(mac.id, "301");
    assert_eq!(mac.serial_number.as_deref(), Some("C02SN301"));
    assert_eq!(mac.hostname.as_deref(), Some("mac-301.corp.example"));
    assert_eq!(mac.entra_device_id, None);
    assert_eq!(
        mac.platform,
        open_compliance_connectors::device_roster::Platform::Macos
    );

    // 2. Subsequent failed Jamf Pro run replaces the roster with an incomplete one.
    fake.set_page(0, vec![Page::status(StatusCode::FORBIDDEN)]);
    started(&state, &jamf, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;

    let replaced = open_compliance_connectors::device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .expect("incomplete Jamf Pro run must still record a device roster");
    assert_eq!(
        replaced.provider,
        open_compliance_connectors::connector_contract::Provider::JamfPro
    );
    assert!(!replaced.roster.complete);
    assert!(replaced.roster.devices.is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn jamf_pro_disconnect_serializes_and_fences_in_flight_runs() {
    let pool = pool().await;
    let fake = FakeJamfPro::start().await;
    fake.all_passing();
    let (_dir, secret_path) = secret_file();
    crate::test_support::assert_mdm_disconnect_serializes_and_fences_runs(
        pool,
        crate::test_support::MdmRaceTarget::JamfPro(fake.origin.clone(), secret_path),
        |pool, workspace| async move {
            seed_settings(
                &pool,
                &workspace,
                "priya",
                &filevault_parameters(),
                &antimalware_parameters(),
            )
            .await;
        },
    )
    .await;
}
