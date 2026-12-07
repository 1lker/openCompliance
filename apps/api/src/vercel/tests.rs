//! The Vercel routes against a scratch PostgreSQL database and a synthetic Vercel API, called as
//! the route guard admits each role. No test calls Vercel.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    Config, RunError, Trigger, claim_due, claim_now, deadline,
    routes::{configure_schedule, read, run_now},
    rules::{
        AUDIT_LOG_DRAIN, ENV_NO_READABLE_SECRETS, GIT_FORK_PROTECTION, IP_BLOCKING_READ,
        LEAVER_GRACE_DAYS, LEAVERS_REMOVED, MIN_CERT_DAYS_REMAINING, OWNER_COUNT_RANGE,
        PREVIEW_DEPLOYMENT_PROTECTION, PROJECT_ENV_READ, PUBLIC_PREVIEW_PROJECTS, Receipt,
        SAML_SSO_ENFORCED, SHARED_ENV_READ, TEAM_OWNER_COUNT, TLS_CERTIFICATES_VALID, WAF_ENABLED,
    },
    run,
    test_support::{
        FakeVercel, PROJECT_API, PROJECT_WEB, Page, TEAM_ID, TOKEN, TRAP_SECRET,
        hr_roster_removed_leaver, member_json, project_json, token_file,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::Provider,
    route_guard_app::serving,
    test_catalog::tests::{app, get, post, sign_in},
};
use open_compliance_connectors::{
    hr_roster,
    test_settings::{self, Change as SettingChange, Value as SettingValue},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://localhost:3000";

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
type Vercel = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, vercel: &Vercel, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/vercel",
        read(
            State(state.clone()),
            vercel.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn started(
    state: &AppState,
    vercel: &Vercel,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/vercel/runs",
        run_now(
            State(state.clone()),
            vercel.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|(status, Json(connection))| (status, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn scheduled_every(
    state: &AppState,
    vercel: &Vercel,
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
        "/connectors/vercel/schedule",
        configure_schedule(
            State(state.clone()),
            vercel.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn wait_for_run(pool: &PgPool, workspace: &str, expected_runs: i64) {
    for _ in 0..200 {
        if count(
            pool,
            "SELECT count(*) FROM vercel_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= expected_runs
            && count(
                pool,
                "SELECT count(*) FROM vercel_check_schedules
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
    panic!("the Vercel run did not record");
}

async fn seed_vercel_settings(pool: &PgPool, workspace: &str, member: &str) {
    let mut tx = pool.begin().await.unwrap();
    test_settings::change(
        &mut tx,
        workspace,
        TEAM_OWNER_COUNT.id,
        &OWNER_COUNT_RANGE,
        SettingChange::Operator {
            value: SettingValue::Range { min: 2, max: 3 },
        },
        member,
    )
    .await
    .unwrap()
    .unwrap();
    test_settings::change(
        &mut tx,
        workspace,
        LEAVERS_REMOVED.id,
        &LEAVER_GRACE_DAYS,
        SettingChange::Operator {
            value: SettingValue::Days { days: 1 },
        },
        member,
    )
    .await
    .unwrap()
    .unwrap();
    test_settings::change(
        &mut tx,
        workspace,
        PREVIEW_DEPLOYMENT_PROTECTION.id,
        &PUBLIC_PREVIEW_PROJECTS,
        SettingChange::None,
        member,
    )
    .await
    .unwrap()
    .unwrap();
    test_settings::change(
        &mut tx,
        workspace,
        TLS_CERTIFICATES_VALID.id,
        &MIN_CERT_DAYS_REMAINING,
        SettingChange::Operator {
            value: SettingValue::Days { days: 14 },
        },
        member,
    )
    .await
    .unwrap()
    .unwrap();
    let roster = hr_roster_removed_leaver();
    hr_roster::record(&mut tx, workspace, roster.provider, &roster.roster)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// An operator runs all ten Vercel checks: every check passes, every recorded check exports and
/// replays offline through `portable::verify_judged`, the stored receipt replays offline, and
/// neither the token nor any env/drain secret value appears in responses, DB rows or Debug output.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_operator_runs_vercel_checks_replays_offline_and_leaks_no_secrets() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    seed_vercel_settings(&pool, &workspace, "priya").await;
    let config = Config::fixture(&workspace, TEAM_ID, fake.origin.clone(), file);
    let vercel = Some(config.clone());

    let (_, before) = shown(&state, &vercel, &operator).await.unwrap();
    assert_eq!(before["configured"], true);
    assert_eq!(before["target"], TEAM_ID);
    assert_eq!(before["latestRun"], Value::Null);
    assert!(
        before["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["granted"].is_null())
    );

    let (status, running) = started(&state, &vercel, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(running["running"], true);
    wait_for_run(&pool, &workspace, 1).await;

    let (_, connection) = shown(&state, &vercel, &operator).await.unwrap();
    let latest = &connection["latestRun"];
    assert_eq!(latest["trigger"], "manual");
    assert_eq!(latest["complete"], true);
    assert_eq!(latest["failure"], Value::Null);
    assert_eq!(connection["health"], "verified");
    let checks = latest["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 10);
    for check in checks {
        assert_eq!(check["outcome"], "passed", "{check}");
    }
    assert!(
        connection["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["granted"] == true)
    );

    // Offline Receipt::replay reproduces all ten outcomes from the stored JSONB receipt.
    let (stored_checks, stored_receipt): (Value, Value) =
        sqlx::query_as("SELECT checks, receipt FROM vercel_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt.clone()).unwrap();
    assert_eq!(receipt.replay(), Some(receipt.outcomes.clone()));

    // Every recorded check exports and replays offline via portable::verify_judged.
    for check in checks {
        let check_id = check["checkId"].as_str().unwrap().to_owned();
        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(json!({ "workspaceId": workspace })).unwrap();
        let exported = serving(
            &state.access,
            Method::POST,
            "/checks/{id}/connector-record",
            crate::connector_record::export(
                State(state.clone()),
                axum::extract::Path(check_id.clone()),
                operator.clone(),
                Ok(Json(payload)),
            ),
        )
        .await
        .map_err(|err| err.status())
        .unwrap();
        assert_eq!(exported.status(), StatusCode::OK, "{check_id}");
        let digest = exported.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
            .await
            .unwrap();
        let verified = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(verified.outcome.as_str(), "passed", "{check_id}");
        let exported_text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!exported_text.contains(TOKEN));
        assert!(!exported_text.contains(TRAP_SECRET));
    }

    let (_, saved) = scheduled_every(&state, &vercel, &operator, &workspace, "priya", 24, true)
        .await
        .unwrap();
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1
               AND kind IN ('vercel_collected', 'vercel_schedule_configured')",
            &workspace
        )
        .await,
        2
    );

    let obs_details: Vec<String> =
        sqlx::query_scalar("SELECT detail FROM observations WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap();
    for text in [
        connection.to_string(),
        stored_checks.to_string(),
        stored_receipt.to_string(),
        saved.to_string(),
        format!("{config:?}"),
        obs_details.join("\n"),
    ] {
        assert!(!text.contains(TOKEN), "token leaked");
        assert!(!text.contains(TRAP_SECRET), "secret env/drain value leaked");
    }
}

/// Plan-gated Enterprise features on Pro record `out_of_licence`, 403 responses record
/// `missing_permission` naming the exact Vercel permission, genuine failures record `failed`,
/// and a revoked token (401) records `token_refused` and revokes health.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn plan_gating_missing_permissions_failures_and_token_refused_record_truthfully() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    seed_vercel_settings(&pool, &workspace, "priya").await;
    let vercel = Some(Config::fixture(
        &workspace,
        TEAM_ID,
        fake.origin.clone(),
        file,
    ));

    // Run 1: Pro without SAML -> Enterprise Audit Log Drain and SAML are out_of_licence.
    fake.pro_without_saml();
    started(&state, &vercel, &operator, &workspace, "priya")
        .await
        .unwrap();
    wait_for_run(&pool, &workspace, 1).await;
    let (_, conn) = shown(&state, &vercel, &operator).await.unwrap();
    assert_eq!(conn["health"], "verified");
    let checks = conn["latestRun"]["checks"].as_array().unwrap();
    for rule_id in [AUDIT_LOG_DRAIN.id, SAML_SSO_ENFORCED.id] {
        let entry = checks
            .iter()
            .find(|check| check["ruleId"] == rule_id)
            .unwrap();
        assert_eq!(entry["outcome"], "insufficient_evidence", "{rule_id}");
        assert_eq!(
            entry["coverageReasons"],
            json!(["out_of_licence"]),
            "{rule_id}"
        );
    }

    // Run 2: HTTP 403 on firewall & env vars (Viewer RBAC) plus gitForkProtection=false.
    fake.enterprise_healthy();
    fake.set(
        &format!("/v1/security/firewall/config/active?projectId={PROJECT_WEB}&teamId={TEAM_ID}"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        &format!("/v1/env?teamId={TEAM_ID}"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        &format!("/v10/projects?teamId={TEAM_ID}&limit=100"),
        vec![Page::ok(json!({
            "projects": [
                project_json(PROJECT_WEB, "web-app", Some(false), Some("all")),
                project_json(PROJECT_API, "api-service", Some(true), Some("all")),
            ],
            "pagination": { "count": 2, "next": null, "prev": null }
        }))],
    );
    started(&state, &vercel, &operator, &workspace, "priya")
        .await
        .unwrap();
    wait_for_run(&pool, &workspace, 2).await;
    let (_, conn) = shown(&state, &vercel, &operator).await.unwrap();
    assert_eq!(conn["health"], "degraded");
    let checks = conn["latestRun"]["checks"].as_array().unwrap();
    let find_check = |rule_id: &str| {
        checks
            .iter()
            .find(|check| check["ruleId"] == rule_id)
            .unwrap()
            .clone()
    };
    assert_eq!(find_check(GIT_FORK_PROTECTION.id)["outcome"], "failed");
    assert_eq!(
        find_check(WAF_ENABLED.id)["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        find_check(WAF_ENABLED.id)["coverageReasons"],
        json!(["missing_permission"])
    );
    assert_eq!(
        find_check(ENV_NO_READABLE_SECRETS.id)["outcome"],
        "insufficient_evidence"
    );
    let perms = conn["permissions"].as_array().unwrap();
    for missing in [IP_BLOCKING_READ, PROJECT_ENV_READ, SHARED_ENV_READ] {
        let entry = perms
            .iter()
            .find(|perm| perm["permission"] == missing)
            .unwrap();
        assert_eq!(entry["granted"], false, "{missing}");
    }
    let obs_text: String = sqlx::query_scalar(
        "SELECT string_agg(detail, ' ') FROM observations WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(obs_text.contains(IP_BLOCKING_READ));
    assert!(obs_text.contains(PROJECT_ENV_READ));
    assert!(obs_text.contains(SHARED_ENV_READ));

    // Run 3: Revoked token (HTTP 401) -> TokenRefused, health revoked, no permission granted.
    fake.revoke();
    started(&state, &vercel, &operator, &workspace, "priya")
        .await
        .unwrap();
    wait_for_run(&pool, &workspace, 3).await;
    let (_, conn) = shown(&state, &vercel, &operator).await.unwrap();
    assert_eq!(conn["latestRun"]["failure"], "token_refused");
    assert_eq!(conn["latestRun"]["complete"], false);
    assert_eq!(conn["health"], "revoked");
    assert!(
        conn["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["granted"].is_null())
    );
}

/// Unauthenticated callers get 401, non-operator roles get 403, and another workspace's operator
/// receives byte-identical 404 responses to an unconfigured deployment.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn auth_refuses_unauthenticated_non_operators_and_cross_workspace_byte_identically() {
    let pool = pool().await;
    let state = app_state(&pool);
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let vercel = Some(Config::fixture(&owner, TEAM_ID, fake.origin.clone(), file));

    // Unauthenticated (no session cookie) -> 401 on all routes.
    let mut no_session = HeaderMap::new();
    no_session.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    assert_eq!(
        shown(&state, &vercel, &no_session).await.unwrap_err().0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        started(&state, &vercel, &no_session, &owner, "priya")
            .await
            .unwrap_err()
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        scheduled_every(&state, &vercel, &no_session, &owner, "priya", 24, true)
            .await
            .unwrap_err()
            .0,
        StatusCode::UNAUTHORIZED
    );

    // Reviewers, testers and participants -> 403 role_not_allowed on all routes.
    for (member, role) in [
        ("rahul", Role::Reviewer),
        ("tomas", Role::Tester),
        ("ines", Role::Participant),
    ] {
        let headers = session(&pool, &owner, member, role).await;
        for answer in [
            shown(&state, &vercel, &headers).await,
            started(&state, &vercel, &headers, &owner, member).await,
            scheduled_every(&state, &vercel, &headers, &owner, member, 24, true).await,
        ] {
            let (status, error) = answer.unwrap_err();
            assert_eq!(status, StatusCode::FORBIDDEN, "{member}");
            assert_eq!(error["error"], "role_not_allowed", "{member}");
        }
    }

    // Wrong member ID and wrong Origin -> 403.
    let owner_op = session(&pool, &owner, "priya", Role::Operator).await;
    let (status, error) = started(&state, &vercel, &owner_op, &owner, "someone-else")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error["error"], "permission_denied");
    let mut wrong_origin = owner_op.clone();
    wrong_origin.insert(header::ORIGIN, "https://elsewhere.example".parse().unwrap());
    assert_eq!(
        started(&state, &vercel, &wrong_origin, &owner, "priya")
            .await
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );

    // Cross-workspace isolation: byte-identical responses to an unconfigured deployment.
    let other_op = session(&pool, &other, "omar", Role::Operator).await;
    let (_, seen) = shown(&state, &vercel, &other_op).await.unwrap();
    let (_, none) = shown(&state, &None, &other_op).await.unwrap();
    assert_eq!(seen.to_string(), none.to_string());
    assert_eq!(seen["configured"], false);
    assert_eq!(seen["target"], Value::Null);

    let run_other = started(&state, &vercel, &other_op, &other, "omar")
        .await
        .unwrap_err();
    let run_none = started(&state, &None, &other_op, &other, "omar")
        .await
        .unwrap_err();
    assert_eq!(run_other.0, StatusCode::NOT_FOUND);
    assert_eq!(run_other.0, run_none.0);
    assert_eq!(run_other.1.to_string(), run_none.1.to_string());

    for enabled in [true, false] {
        let sched_other = scheduled_every(&state, &vercel, &other_op, &other, "omar", 24, enabled)
            .await
            .unwrap_err();
        let sched_none = scheduled_every(&state, &None, &other_op, &other, "omar", 24, enabled)
            .await
            .unwrap_err();
        assert_eq!(sched_other.0, StatusCode::NOT_FOUND);
        assert_eq!(sched_other.0, sched_none.0);
        assert_eq!(sched_other.1.to_string(), sched_none.1.to_string());
    }
    assert_eq!(fake.hits(&format!("/v2/teams/{TEAM_ID}")), 0);
}

/// Disconnecting Vercel on the Connectors screen stops manual runs, schedule enablement and
/// scheduled runs without touching Vercel; reconnecting resumes collection cleanly.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnect_stops_manual_and_scheduled_runs_and_reconnect_resumes() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(&workspace, TEAM_ID, fake.origin.clone(), file.clone());
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // Inventory lists Vercel with its file reference and leaks no token.
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "vercel")
        .cloned()
        .unwrap();
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["secretReference"]["source"], "file");
    assert_eq!(
        listed["secretReference"]["reference"],
        file.display().to_string()
    );
    assert!(!inventory.to_string().contains(TOKEN));

    // Invalid schedule intervals are refused.
    for hours in [0, 169] {
        let (status, error) = post(
            &deployment,
            "/api/connectors/vercel/schedule",
            &operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": hours,
                "enabled": true
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{hours}");
        assert_eq!(error["error"], "invalid_schedule_interval");
    }

    // Enable schedule, then disconnect.
    let (status, on) = post(
        &deployment,
        "/api/connectors/vercel/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 6,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{on}");
    assert!(on["nextRunAt"].is_string());

    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/vercel/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "disconnected");

    let (_, conn) = get(&deployment, "/api/connectors/vercel", &operator).await;
    assert_eq!(conn["disconnected"], true);
    assert_eq!(conn["nextRunAt"], Value::Null);

    // Manual run refused while disconnected.
    let (status, error) = post(
        &deployment,
        "/api/connectors/vercel/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");

    // Enabling schedule refused while disconnected.
    let (status, error) = post(
        &deployment,
        "/api/connectors/vercel/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 6,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");

    // Scheduled run aborts with Disconnected and calls nothing on Vercel.
    let claim = claim_due(&pool, &workspace).await.unwrap().unwrap();
    let result = run(&pool, &config, &claim, deadline(), Trigger::Scheduled, None).await;
    assert!(matches!(result, Err(RunError::Disconnected)));
    assert_eq!(fake.hits(&format!("/v2/teams/{TEAM_ID}")), 0);

    // Reconnect and verify manual run succeeds and concurrent run returns vercel_run_in_progress.
    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/vercel/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "connected");

    let mut tx = pool.begin().await.unwrap();
    let held = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
    tx.commit().await.unwrap();
    let (status, error) = post(
        &deployment,
        "/api/connectors/vercel/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "vercel_run_in_progress");
    drop(held);
    sqlx::query("UPDATE vercel_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    let (status, _) = post(
        &deployment,
        "/api/connectors/vercel/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    wait_for_run(&pool, &workspace, 1).await;
    assert!(fake.hits(&format!("/v2/teams/{TEAM_ID}")) >= 1);
    assert_eq!(Provider::Vercel.as_str(), "vercel");
}

/// 316-40: A healthy run with zero HR leavers stays `complete = true` even when a Vercel team
/// member and an unexpired invite omit `email`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn zero_leaver_run_with_email_less_member_stays_complete() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeVercel::start().await;
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                member_json("usr_ana", "ana@northwind.example", "OWNER", true),
                member_json("usr_ben", "ben@northwind.example", "OWNER", true),
                {
                    "uid": "usr_no_email",
                    "email": null,
                    "username": "ghost",
                    "role": "DEVELOPER",
                    "confirmed": true
                }
            ],
            "emailInviteCodes": [
                {
                    "id": "inv_no_email",
                    "role": "VIEWER",
                    "expired": false
                }
            ],
            "pagination": { "hasNext": false, "next": null }
        }))],
    );
    let (_dir, file) = token_file();
    seed_vercel_settings(&pool, &workspace, "priya").await;
    let mut zero_leavers = hr_roster_removed_leaver();
    zero_leavers
        .roster
        .people
        .retain(|person| person.status != hr_roster::Status::Leaver);
    let mut tx = pool.begin().await.unwrap();
    hr_roster::record(
        &mut tx,
        &workspace,
        zero_leavers.provider,
        &zero_leavers.roster,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let vercel = Some(Config::fixture(
        &workspace,
        TEAM_ID,
        fake.origin.clone(),
        file,
    ));

    let (status, _) = started(&state, &vercel, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    wait_for_run(&pool, &workspace, 1).await;

    let (_, connection) = shown(&state, &vercel, &operator).await.unwrap();
    let latest = &connection["latestRun"];
    assert_eq!(latest["complete"], true);
    let leavers = latest["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["ruleId"] == LEAVERS_REMOVED.id)
        .expect("vercel-leavers-removed summary missing");
    assert_eq!(leavers["outcome"], "not_applicable");
    assert_eq!(leavers["coverage"], "complete");
    assert_eq!(leavers["coverageReasons"], json!([]));
}
