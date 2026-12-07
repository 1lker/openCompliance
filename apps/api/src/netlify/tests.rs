//! The Netlify connector routes against a disposable PostgreSQL database and a synthetic Netlify
//! API server, called through the route guard as each role. No test calls Netlify.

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
    Config, RunError, Trigger, claim_due, claim_now,
    routes::{READ_ONLY_WARNING, configure_schedule, read, run_now},
    rules::{
        ACCOUNT_AUDIT_LOG_ACTIVE, ALL, APPROVED_OWNER_EMAILS, DATABASE_BACKUPS_CURRENT,
        ENV_PRODUCTION_SECRETS_ISOLATED, ENV_SENSITIVE_VARS_MARKED_SECRET, LEAVER_GRACE_DAYS,
        LEAVERS_REMOVED, MAX_SILENT_DAYS, MIN_CERT_DAYS_REMAINING, OWNER_COUNT, OWNER_COUNT_RANGE,
        OWNER_ROSTER_APPROVED, PERM_AUDIT_READ, PERM_ENV_READ, PERM_MEMBERS_READ, Receipt,
        SECRETS_SCANNING_NOT_DISABLED, SITE_HTTPS_ENFORCED, SITE_TLS_CERTIFICATE_VALID,
    },
    test_support::{
        ACCOUNT_ID, ACCOUNT_SLUG, FakeNetlify, LEGACY_SECRET_CANARY, Page, SECRET_CANARY,
        SITE_APP_ID, TOKEN, env_var_json, member_json, sample_hr_roster, site_json, token_file,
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
type NetlifyConfig = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, netlify: &NetlifyConfig, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/netlify",
        read(
            State(state.clone()),
            netlify.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn started(
    state: &AppState,
    netlify: &NetlifyConfig,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/netlify/runs",
        run_now(
            State(state.clone()),
            netlify.clone().map(Extension),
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
    netlify: &NetlifyConfig,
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
        "/connectors/netlify/schedule",
        configure_schedule(
            State(state.clone()),
            netlify.clone().map(Extension),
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

async fn recorded_run(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..200 {
        if count(
            pool,
            "SELECT count(*) FROM netlify_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM netlify_check_schedules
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
    panic!("the Netlify run did not record");
}

async fn seed_settings_and_roster(pool: &PgPool, workspace: &str, member: &str) {
    let mut tx = pool.begin().await.unwrap();
    let recorded = sample_hr_roster();
    hr_roster::record(&mut tx, workspace, recorded.provider, &recorded.roster)
        .await
        .unwrap();
    let changes = [
        (
            OWNER_COUNT.id,
            &OWNER_COUNT_RANGE,
            SettingChange::Operator {
                value: SettingValue::Range { min: 1, max: 5 },
            },
        ),
        (
            OWNER_ROSTER_APPROVED.id,
            &APPROVED_OWNER_EMAILS,
            SettingChange::Operator {
                value: SettingValue::Names {
                    names: vec![
                        "ana@northwind.example".to_owned(),
                        "ben@northwind.example".to_owned(),
                    ],
                },
            },
        ),
        (
            LEAVERS_REMOVED.id,
            &LEAVER_GRACE_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 1 },
            },
        ),
        (
            ACCOUNT_AUDIT_LOG_ACTIVE.id,
            &MAX_SILENT_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 7 },
            },
        ),
        (
            SITE_TLS_CERTIFICATE_VALID.id,
            &MIN_CERT_DAYS_REMAINING,
            SettingChange::Operator {
                value: SettingValue::Days { days: 14 },
            },
        ),
    ];
    for (rule_id, param, change) in changes {
        test_settings::change(&mut tx, workspace, rule_id, param, change, member)
            .await
            .unwrap()
            .unwrap();
    }
    tx.commit().await.unwrap();
}

async fn raw_request(
    deployment: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ROUTER_ORIGIN);
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    let body = match body {
        Some(value) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = deployment
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn export_and_verify(
    state: &AppState,
    operator: &HeaderMap,
    workspace: &str,
    check_id: &str,
    expected_outcome: &str,
) -> String {
    let payload: crate::checks::export::ExportRequest =
        serde_json::from_value(json!({ "workspaceId": workspace })).unwrap();
    let exported = serving(
        &state.access,
        Method::POST,
        "/checks/{id}/connector-record",
        crate::connector_record::export(
            State(state.clone()),
            axum::extract::Path(check_id.to_owned()),
            operator.clone(),
            Ok(Json(payload)),
        ),
    )
    .await
    .map_err(|err| err.status())
    .unwrap();
    assert_eq!(exported.status(), StatusCode::OK);
    let digest = exported.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(exported.into_body(), usize::MAX).await.unwrap();
    let verified = crate::connector_contract::portable::verify_judged(
        &bytes[..],
        &digest,
        crate::test_catalog::replayable_rules(),
        &crate::test_catalog::replay_judges(),
    )
    .unwrap();
    assert_eq!(verified.outcome.as_str(), expected_outcome, "{check_id}");
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// An operator runs the ten Netlify checks on a passing Pro workspace: `readOnlyWarning` is shown,
/// all ten checks pass and replay offline via both `Receipt::replay` and portable export, Activity
/// events are logged, and neither the token nor secret env var values appear anywhere in responses,
/// database rows, receipts, or `Debug` output.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operator_runs_netlify_checks_replays_offline_and_leaks_no_token_or_env_secrets() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeNetlify::start().await;
    let (_dir, file) = token_file();
    seed_settings_and_roster(&pool, &workspace, "priya").await;
    let config = Config::fixture(&workspace, ACCOUNT_SLUG, fake.origin.clone(), file);
    let debug_config = format!("{config:?}");
    assert!(!debug_config.contains(TOKEN));
    let netlify = Some(config);

    let (_, before) = shown(&state, &netlify, &operator).await.unwrap();
    assert_eq!(before["configured"], true);
    assert_eq!(before["target"], ACCOUNT_SLUG);
    assert_eq!(before["readOnlyWarning"], READ_ONLY_WARNING);
    assert_eq!(before["latestRun"], Value::Null);
    assert!(
        before["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["granted"].is_null())
    );

    let (status, accepted) = started(&state, &netlify, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(accepted["running"], true);
    recorded_run(&pool, &workspace, 1).await;
    assert_eq!(fake.non_get_hits(), 0);

    let (_, after) = shown(&state, &netlify, &operator).await.unwrap();
    assert_eq!(after["health"], "verified");
    assert_eq!(after["readOnlyWarning"], READ_ONLY_WARNING);
    let run = &after["latestRun"];
    assert_eq!(run["trigger"], "manual");
    assert_eq!(run["complete"], true);
    assert_eq!(run["failure"], Value::Null);
    let checks = run["checks"].as_array().unwrap();
    assert_eq!(checks.len(), ALL.len());

    let mut exported_texts = Vec::new();
    for check in checks {
        assert_eq!(check["outcome"], "passed", "{check}");
        assert_eq!(check["coverage"], "complete", "{check}");
        // 316-38: NetlifyCheckSummary matches the 6-field sibling contract (no `ruleVersion`).
        assert!(check.get("ruleVersion").is_none(), "{check}");
        let check_id = check["checkId"].as_str().unwrap();
        let text = export_and_verify(&state, &operator, &workspace, check_id, "passed").await;
        exported_texts.push(text);
    }

    let stored_receipt: Value =
        sqlx::query_scalar("SELECT receipt FROM netlify_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt.clone()).unwrap();
    assert_eq!(receipt.replay(), Some(receipt.outcomes.clone()));

    let (_, saved) = scheduled_every(&state, &netlify, &operator, &workspace, "priya", 24, true)
        .await
        .unwrap();
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1
               AND kind IN ('netlify_collected', 'netlify_schedule_configured')",
            &workspace
        )
        .await,
        2
    );

    // Verify zero token or secret env value leakage across responses, DB, exports, and debug.
    let db_observations: Vec<String> =
        sqlx::query_scalar("SELECT detail FROM observations WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap();
    let db_records: Vec<Value> =
        sqlx::query_scalar("SELECT record FROM connector_check_records WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap();
    let target_ids: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT target_id FROM connector_check_records
          WHERE workspace_id = $1 AND provider = 'netlify'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(target_ids, vec![ACCOUNT_SLUG.to_owned()]);

    let mut audit_surfaces = vec![
        before.to_string(),
        after.to_string(),
        saved.to_string(),
        stored_receipt.to_string(),
        format!("{receipt:?}"),
        debug_config,
    ];
    audit_surfaces.extend(exported_texts);
    audit_surfaces.extend(db_observations);
    audit_surfaces.extend(db_records.into_iter().map(|v| v.to_string()));
    for text in &audit_surfaces {
        assert!(!text.contains(TOKEN), "API token leaked");
        assert!(!text.contains(SECRET_CANARY), "env secret canary leaked");
        assert!(
            !text.contains(LEGACY_SECRET_CANARY),
            "legacy env secret canary leaked"
        );
    }
}

/// Covers failing checks (HTTPS disabled, unmasked secret, legacy env), plan gating (Free audit
/// log and Legacy DB both evaluate to `insufficient_evidence` with `out_of_licence`), Developer
/// 403 missing permissions naming exact required roles, and HTTP 401 `token_refused`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn fail_plan_gated_missing_permission_and_token_refused_are_classified_accurately() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    seed_settings_and_roster(&pool, &workspace, "priya").await;
    let (_dir, file) = token_file();

    // Run 1: Failing HTTPS + unmasked secret + legacy env (still leaking zero secret values).
    let failing = FakeNetlify::start().await;
    failing.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/sites?page=1&per_page=100"),
        vec![Page::ok(json!([site_json(
            SITE_APP_ID,
            "northwind-app",
            Some("app.northwind.example"),
            true,
            false,
            Some(json!({ "LEGACY_TOKEN": LEGACY_SECRET_CANARY }))
        )]))],
    );
    failing.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "API_SECRET_KEY",
            false,
            &[("all", SECRET_CANARY)]
        )]))],
    );
    let cfg = Some(Config::fixture(
        &workspace,
        ACCOUNT_SLUG,
        failing.origin.clone(),
        file.clone(),
    ));
    started(&state, &cfg, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let (_, conn) = shown(&state, &cfg, &operator).await.unwrap();
    let checks = conn["latestRun"]["checks"].as_array().unwrap();
    let outcome_of = |rule_id: &str| {
        checks.iter().find(|c| c["ruleId"] == rule_id).unwrap()["outcome"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(outcome_of(SITE_HTTPS_ENFORCED.id), "failed");
    assert_eq!(outcome_of(ENV_SENSITIVE_VARS_MARKED_SECRET.id), "failed");
    assert!(!conn.to_string().contains(SECRET_CANARY));
    assert!(!conn.to_string().contains(LEGACY_SECRET_CANARY));

    // Run 2: Free plan -> audit log is insufficient_evidence + out_of_licence (never failed).
    let free = FakeNetlify::start().await;
    free.set_plan("Free", "free", &["mem-ana"]);
    let free_cfg = Some(Config::fixture(
        &workspace,
        ACCOUNT_SLUG,
        free.origin.clone(),
        file.clone(),
    ));
    started(&state, &free_cfg, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;
    let (_, conn) = shown(&state, &free_cfg, &operator).await.unwrap();
    let audit = conn["latestRun"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["ruleId"] == ACCOUNT_AUDIT_LOG_ACTIVE.id)
        .unwrap();
    assert_eq!(audit["outcome"], "insufficient_evidence");
    assert_eq!(audit["coverageReasons"], json!(["out_of_licence"]));

    // Run 3: Legacy Pro -> database backups is insufficient_evidence + out_of_licence.
    let legacy = FakeNetlify::start().await;
    legacy.set_plan("Legacy Pro", "legacy-pro", &["mem-ana", "mem-ben"]);
    let legacy_cfg = Some(Config::fixture(
        &workspace,
        ACCOUNT_SLUG,
        legacy.origin.clone(),
        file.clone(),
    ));
    started(&state, &legacy_cfg, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 3).await;
    let (_, conn) = shown(&state, &legacy_cfg, &operator).await.unwrap();
    let db = conn["latestRun"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["ruleId"] == DATABASE_BACKUPS_CURRENT.id)
        .unwrap();
    assert_eq!(db["outcome"], "insufficient_evidence");
    assert_eq!(db["coverageReasons"], json!(["out_of_licence"]));

    // Run 4: Developer token 403 -> names required Team Owner permissions, site checks still pass.
    let dev = FakeNetlify::start().await;
    dev.set_developer_403();
    let dev_cfg = Some(Config::fixture(
        &workspace,
        ACCOUNT_SLUG,
        dev.origin.clone(),
        file.clone(),
    ));
    started(&state, &dev_cfg, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 4).await;
    let (_, conn) = shown(&state, &dev_cfg, &operator).await.unwrap();
    assert_eq!(conn["health"], "degraded");
    let perms = conn["permissions"].as_array().unwrap();
    for expected_denied in [PERM_MEMBERS_READ, PERM_AUDIT_READ, PERM_ENV_READ] {
        let entry = perms
            .iter()
            .find(|p| p["permission"] == expected_denied)
            .unwrap();
        assert_eq!(entry["granted"], false, "{expected_denied}");
    }
    let checks = conn["latestRun"]["checks"].as_array().unwrap();
    assert_eq!(
        checks
            .iter()
            .find(|c| c["ruleId"] == SITE_HTTPS_ENFORCED.id)
            .unwrap()["outcome"],
        "passed"
    );
    assert_eq!(
        checks
            .iter()
            .find(|c| c["ruleId"] == SITE_TLS_CERTIFICATE_VALID.id)
            .unwrap()["outcome"],
        "passed"
    );

    // Run 5: Non-Owner HTTP 200 silent omission of shared env vars -> degraded health,
    // PERM_ENV_READ granted=false, and all three env rules insufficient_evidence (missing_permission).
    let dev_200 = FakeNetlify::start().await;
    dev_200.set_developer_200_omitted_shared_env();
    let dev_200_cfg = Some(Config::fixture(
        &workspace,
        ACCOUNT_SLUG,
        dev_200.origin.clone(),
        file.clone(),
    ));
    started(&state, &dev_200_cfg, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 5).await;
    let (_, conn) = shown(&state, &dev_200_cfg, &operator).await.unwrap();
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["complete"], false);
    let env_perm = conn["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["permission"] == PERM_ENV_READ)
        .unwrap();
    assert_eq!(env_perm["granted"], false);
    let checks = conn["latestRun"]["checks"].as_array().unwrap();
    for rule_id in [
        ENV_SENSITIVE_VARS_MARKED_SECRET.id,
        ENV_PRODUCTION_SECRETS_ISOLATED.id,
        SECRETS_SCANNING_NOT_DISABLED.id,
    ] {
        let check = checks.iter().find(|c| c["ruleId"] == rule_id).unwrap();
        assert_eq!(check["outcome"], "insufficient_evidence", "{rule_id}");
        assert_eq!(
            check["coverageReasons"],
            json!(["missing_permission"]),
            "{rule_id}"
        );
    }

    // Run 6: Revoked token -> HTTP 401 -> failure = token_refused, health = revoked.
    dev.revoke();
    started(&state, &dev_cfg, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 6).await;
    let (_, conn) = shown(&state, &dev_cfg, &operator).await.unwrap();
    assert_eq!(conn["latestRun"]["failure"], "token_refused");
    assert_eq!(conn["latestRun"]["complete"], false);
    assert_eq!(conn["health"], "revoked");
    assert!(
        conn["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["granted"].is_null())
    );
}

/// Auth checks: 401 without session, 403 for Reviewer/Tester/Participant and wrong member/origin,
/// and 404 byte-identical responses across workspaces vs unconfigured deployments.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn auth_401_403_and_cross_workspace_404_byte_identical_body() {
    let pool = pool().await;
    let state = app_state(&pool);
    let owner_ws = access::random_token().unwrap();
    let other_ws = access::random_token().unwrap();
    let fake = FakeNetlify::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(&owner_ws, ACCOUNT_SLUG, fake.origin.clone(), file);

    let configured_app = app(&pool, None).layer(Extension(config.clone()));
    let unconfigured_app = app(&pool, None);

    // 401 without a session on all three routes.
    for (method, path, payload) in [
        (Method::GET, "/api/connectors/netlify", None),
        (
            Method::POST,
            "/api/connectors/netlify/runs",
            Some(json!({ "workspaceId": owner_ws, "memberId": "priya" })),
        ),
        (
            Method::POST,
            "/api/connectors/netlify/schedule",
            Some(json!({
                "workspaceId": owner_ws,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": true,
            })),
        ),
    ] {
        let (status, _) = raw_request(&configured_app, method, path, None, payload).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }

    // 403 for Reviewer, Tester, and Participant on all three routes.
    let netlify = Some(config.clone());
    for (member, role) in [
        ("rahul", Role::Reviewer),
        ("tomas", Role::Tester),
        ("ines", Role::Participant),
    ] {
        let headers = session(&pool, &owner_ws, member, role).await;
        for answer in [
            shown(&state, &netlify, &headers).await,
            started(&state, &netlify, &headers, &owner_ws, member).await,
            scheduled_every(&state, &netlify, &headers, &owner_ws, member, 24, true).await,
        ] {
            let (status, err) = answer.unwrap_err();
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(err["error"], "role_not_allowed");
        }
    }

    // Wrong member and wrong origin refused with 403.
    let operator = session(&pool, &owner_ws, "priya", Role::Operator).await;
    let (status, err) = started(&state, &netlify, &operator, &owner_ws, "someone-else")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "permission_denied");
    let mut bad_origin = operator.clone();
    bad_origin.insert(header::ORIGIN, "https://elsewhere.example".parse().unwrap());
    assert_eq!(
        started(&state, &netlify, &bad_origin, &owner_ws, "priya")
            .await
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );

    // Cross-workspace isolation: another workspace gets byte-identical 404 bodies vs unconfigured.
    let other_cookie = sign_in(&pool, &configured_app, &other_ws, "omar", Role::Operator).await;
    let (st_a, get_a) = raw_request(
        &configured_app,
        Method::GET,
        "/api/connectors/netlify",
        Some(&other_cookie),
        None,
    )
    .await;
    let (st_b, get_b) = raw_request(
        &unconfigured_app,
        Method::GET,
        "/api/connectors/netlify",
        Some(&other_cookie),
        None,
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);
    assert_eq!(st_b, StatusCode::OK);
    assert_eq!(get_a, get_b);

    let run_body = json!({ "workspaceId": other_ws, "memberId": "omar" });
    let (st_a, body_a) = raw_request(
        &configured_app,
        Method::POST,
        "/api/connectors/netlify/runs",
        Some(&other_cookie),
        Some(run_body.clone()),
    )
    .await;
    let (st_b, body_b) = raw_request(
        &unconfigured_app,
        Method::POST,
        "/api/connectors/netlify/runs",
        Some(&other_cookie),
        Some(run_body),
    )
    .await;
    assert_eq!(st_a, StatusCode::NOT_FOUND);
    assert_eq!(st_b, StatusCode::NOT_FOUND);
    assert_eq!(body_a, body_b);

    let sched_body = json!({
        "workspaceId": other_ws,
        "memberId": "omar",
        "intervalHours": 24,
        "enabled": true
    });
    let (st_a, body_a) = raw_request(
        &configured_app,
        Method::POST,
        "/api/connectors/netlify/schedule",
        Some(&other_cookie),
        Some(sched_body.clone()),
    )
    .await;
    let (st_b, body_b) = raw_request(
        &unconfigured_app,
        Method::POST,
        "/api/connectors/netlify/schedule",
        Some(&other_cookie),
        Some(sched_body),
    )
    .await;
    assert_eq!(st_a, StatusCode::NOT_FOUND);
    assert_eq!(st_b, StatusCode::NOT_FOUND);
    assert_eq!(body_a, body_b);
    assert_eq!(fake.hits("/api/v1/accounts?page=1&per_page=100"), 0);
}

/// Disconnect stops manual runs, schedule enable, and scheduled runs; reconnect resumes collection.
/// Also verifies schedule interval bounds (1..=168) and concurrent run refusal (`netlify_run_in_progress`).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnect_stops_manual_and_scheduled_runs_and_reconnect_resumes() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let fake = FakeNetlify::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(&workspace, ACCOUNT_SLUG, fake.origin.clone(), file.clone());
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let cookie = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    // Inventory lists Netlify with its token file reference and never leaks the token.
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &cookie).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["provider"] == "netlify")
        .cloned()
        .unwrap();
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["secretReference"]["source"], "file");
    assert_eq!(
        listed["secretReference"]["reference"],
        file.display().to_string()
    );
    assert!(!inventory.to_string().contains(TOKEN));

    // Schedule starts disabled; intervals outside 1..=168 are refused.
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let netlify = Some(config.clone());
    for bad_hours in [0, 169] {
        let (status, err) = scheduled_every(
            &state, &netlify, &operator, &workspace, "priya", bad_hours, true,
        )
        .await
        .unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_hours}");
        assert_eq!(err["error"], "invalid_schedule_interval");
    }

    // Enable schedule, then disconnect via Connectors inventory.
    let (_, enabled) = scheduled_every(&state, &netlify, &operator, &workspace, "priya", 6, true)
        .await
        .unwrap();
    assert_eq!(
        enabled["schedule"],
        json!({ "enabled": true, "intervalHours": 6 })
    );
    assert!(enabled["nextRunAt"].is_string());

    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/netlify/disconnect",
        &cookie,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "disconnected");

    // Manual run and schedule enable are refused while disconnected.
    let (_, conn) = get(&deployment, "/api/connectors/netlify", &cookie).await;
    assert_eq!(conn["disconnected"], true);
    assert_eq!(conn["nextRunAt"], Value::Null);
    let (status, err) = post(
        &deployment,
        "/api/connectors/netlify/runs",
        &cookie,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");
    let (status, err) = post(
        &deployment,
        "/api/connectors/netlify/schedule",
        &cookie,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 6,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    // Even a claimed scheduled run stops immediately with RunError::Disconnected and 0 API calls.
    let claim = claim_due(&pool, &workspace).await.unwrap().unwrap();
    let scheduled_err = super::run(
        &pool,
        &config,
        &claim,
        super::deadline(),
        Trigger::Scheduled,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(scheduled_err, RunError::Disconnected));
    assert_eq!(fake.hits("/api/v1/accounts?page=1&per_page=100"), 0);

    // Reconnect resumes manual runs.
    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/netlify/reconnect",
        &cookie,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "connected");

    // Holding a lease refuses a concurrent manual run with 409 netlify_run_in_progress.
    let mut tx = pool.begin().await.unwrap();
    assert!(claim_now(&mut tx, &workspace).await.unwrap().is_some());
    tx.commit().await.unwrap();
    let (status, err) = post(
        &deployment,
        "/api/connectors/netlify/runs",
        &cookie,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "netlify_run_in_progress");

    // Release lease, then Run now succeeds and records all checks.
    sqlx::query("UPDATE netlify_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = post(
        &deployment,
        "/api/connectors/netlify/runs",
        &cookie,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;
    let recorded_checks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records
         WHERE workspace_id = $1 AND provider = $2",
    )
    .bind(&workspace)
    .bind(Provider::Netlify.as_str())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded_checks, i64::try_from(ALL.len()).unwrap());
}

/// 316-40: A healthy Netlify run with zero HR leavers stays `complete = true` even when a team
/// member omits `email`.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn zero_leaver_run_with_email_less_member_stays_complete() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeNetlify::start().await;
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([
            member_json("mem-ana", "Ana Lin", "ana@northwind.example", "Owner"),
            member_json("mem-ben", "Ben Park", "ben@northwind.example", "Owner"),
            { "id": "mem-noemail", "full_name": "Ghost User", "email": null, "role": "Developer" }
        ]))],
    );
    let (_dir, file) = token_file();
    seed_settings_and_roster(&pool, &workspace, "priya").await;
    let mut zero_leavers = sample_hr_roster();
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
    let netlify = Some(Config::fixture(
        &workspace,
        ACCOUNT_SLUG,
        fake.origin.clone(),
        file,
    ));

    let (status, _) = started(&state, &netlify, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;

    let (_, after) = shown(&state, &netlify, &operator).await.unwrap();
    let run = &after["latestRun"];
    assert_eq!(run["complete"], true);
    let leavers = run["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["ruleId"] == LEAVERS_REMOVED.id)
        .expect("netlify-leavers-removed summary missing");
    assert_eq!(leavers["outcome"], "not_applicable");
    assert_eq!(leavers["coverage"], "complete");
    assert_eq!(leavers["coverageReasons"], json!([]));
}
