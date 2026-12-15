//! The Cloudflare routes and runs against a disposable PostgreSQL database and a synthetic
//! Cloudflare Client API v4. No test calls Cloudflare.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use chrono::{Duration, NaiveDate, Utc};
use open_compliance_connectors::{
    hr_roster::{self, Person, Roster, Status},
    test_settings::{self, Change as SettingChange, Value as SettingValue},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, RunError, Trigger, claim_due, claim_now,
    routes::{configure_schedule, read, run_now},
    rules::{
        ACCOUNT_2FA_ENFORCED, ACCOUNT_SETTINGS_READ, ALL_MEMBERS_2FA, ALWAYS_USE_HTTPS,
        AUDIT_LOGS_ACTIVE, EXCLUDED_MEMBER_EMAILS, EXEMPT_ZONES, LEAVER_GRACE_DAYS,
        LEAVERS_REMOVED, MIN_TLS_VERSION, REQUIRE_EVENTS_IN_DAYS, RULES, Receipt,
        SSL_MODE_FULL_STRICT, SUPER_ADMIN_COUNT, SUPER_ADMIN_COUNT_RANGE,
        WAF_MANAGED_RULES_ENABLED, ZONE_WAF_READ,
    },
    test_support::{
        ACCOUNT_ID, FakeCloudflare, Page, TOKEN, ZONE_PROD_ID, setting_json, token_file,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::Provider,
    route_guard_app::serving,
    test_catalog::tests::{app, get, post, sign_in},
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
type CloudflareExt = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, cloudflare: &CloudflareExt, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/cloudflare",
        read(
            State(state.clone()),
            cloudflare.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn started(
    state: &AppState,
    cloudflare: &CloudflareExt,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/cloudflare/runs",
        run_now(
            State(state.clone()),
            cloudflare.clone().map(Extension),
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
    cloudflare: &CloudflareExt,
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
        "/connectors/cloudflare/schedule",
        configure_schedule(
            State(state.clone()),
            cloudflare.clone().map(Extension),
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

async fn wait_for_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM cloudflare_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM cloudflare_check_schedules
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
    panic!("Cloudflare run did not finish recording");
}

async fn seed_settings(pool: &PgPool, workspace: &str, member: &str) {
    let mut tx = pool.begin().await.unwrap();
    for (rule_id, parameter, change) in [
        (
            ALL_MEMBERS_2FA.id,
            &EXCLUDED_MEMBER_EMAILS,
            SettingChange::None,
        ),
        (
            SUPER_ADMIN_COUNT.id,
            &SUPER_ADMIN_COUNT_RANGE,
            SettingChange::Operator {
                value: SettingValue::Range { min: 2, max: 4 },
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
            AUDIT_LOGS_ACTIVE.id,
            &REQUIRE_EVENTS_IN_DAYS,
            SettingChange::Operator {
                value: SettingValue::Days { days: 7 },
            },
        ),
        (SSL_MODE_FULL_STRICT.id, &EXEMPT_ZONES, SettingChange::None),
        (ALWAYS_USE_HTTPS.id, &EXEMPT_ZONES, SettingChange::None),
        (MIN_TLS_VERSION.id, &EXEMPT_ZONES, SettingChange::None),
    ] {
        test_settings::change(&mut tx, workspace, rule_id, parameter, change, member)
            .await
            .unwrap()
            .unwrap();
    }
    tx.commit().await.unwrap();
}

async fn seed_hr_roster(pool: &PgPool, workspace: &str) {
    let past = Utc::now().date_naive() - Duration::days(10);
    let roster = Roster {
        as_of: Utc::now() - Duration::hours(1),
        complete: true,
        people: vec![
            Person {
                id: "p-ana".to_owned(),
                status: Status::Active,
                source_status: "ACTIVE".to_owned(),
                start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 10).unwrap()),
                end_date: None,
                work_email: Some("ana@northwind.example".to_owned()),
                manager_id: None,
                department: Some("Engineering".to_owned()),
                title: Some("Lead".to_owned()),
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            },
            Person {
                id: "p-cleo".to_owned(),
                status: Status::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 10).unwrap()),
                end_date: Some(past),
                work_email: Some("cleo@northwind.example".to_owned()),
                manager_id: None,
                department: Some("Engineering".to_owned()),
                title: Some("Engineer".to_owned()),
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            },
        ],
        sources: Vec::new(),
        conflicts: Vec::new(),
    };
    let mut connection = pool.acquire().await.unwrap();
    hr_roster::record(&mut connection, workspace, Provider::Rippling, &roster)
        .await
        .unwrap();
}

async fn raw_request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ROUTER_ORIGIN);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let payload = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(payload).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn export_and_verify_check(
    state: &AppState,
    operator: &HeaderMap,
    workspace: &str,
    check_id: &str,
) -> (String, Vec<u8>) {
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
    let bytes = to_bytes(exported.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    let verified = crate::connector_contract::portable::verify_judged(
        &bytes[..],
        &digest,
        crate::test_catalog::replayable_rules(),
        &crate::test_catalog::replay_judges(),
    )
    .unwrap();
    (verified.outcome.as_str().to_owned(), bytes)
}

/// Full passing run, offline replay of receipt and all 10 portable check exports, Activity events,
/// and zero token leakage across responses, DB rows, observations, receipts, and Debug output.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operator_runs_cloudflare_checks_replays_offline_and_never_leaks_token() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeCloudflare::start().await;
    let (_directory, file) = token_file();
    seed_settings(&pool, &workspace, "priya").await;
    seed_hr_roster(&pool, &workspace).await;
    let config = Config::fixture(&workspace, ACCOUNT_ID, fake.origin.clone(), file);
    assert!(!format!("{config:?}").contains(TOKEN));
    let cloudflare = Some(config);

    let (_, before) = shown(&state, &cloudflare, &operator).await.unwrap();
    assert_eq!(before["configured"], true);
    assert_eq!(before["target"], ACCOUNT_ID);
    assert_eq!(before["latestRun"], Value::Null);
    assert!(
        before["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["granted"].is_null())
    );

    let (status, running) = started(&state, &cloudflare, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(running["running"], true);
    wait_for_runs(&pool, &workspace, 1).await;

    let (_, connection) = shown(&state, &cloudflare, &operator).await.unwrap();
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["latestRun"]["complete"], true);
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(connection["latestRun"]["failure"], Value::Null);
    assert!(
        connection["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["granted"] == true)
    );

    let checks = connection["latestRun"]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), RULES.len());
    for check in checks {
        assert_eq!(check["outcome"], "passed", "{check}");
        let check_id = check["checkId"].as_str().unwrap();
        let (replayed_outcome, exported_bytes) =
            export_and_verify_check(&state, &operator, &workspace, check_id).await;
        assert_eq!(replayed_outcome, "passed", "{check_id}");
        assert!(!String::from_utf8_lossy(&exported_bytes).contains(TOKEN));
    }

    // Stored receipt replays offline.
    let (stored_checks, stored_receipt): (Value, Value) = sqlx::query_as(
        "SELECT checks, receipt FROM cloudflare_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt.clone()).unwrap();
    assert_eq!(receipt.replay(), Some(receipt.outcomes.clone()));

    let (_, saved) = scheduled_every(
        &state,
        &cloudflare,
        &operator,
        &workspace,
        "priya",
        24,
        true,
    )
    .await
    .unwrap();
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1
               AND kind IN ('cloudflare_collected', 'cloudflare_schedule_configured')",
            &workspace
        )
        .await,
        2
    );

    // Zero token leakage anywhere in HTTP responses or PostgreSQL tables.
    let obs_text: Vec<String> =
        sqlx::query_scalar("SELECT detail FROM observations WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_all(&pool)
            .await
            .unwrap();
    let record_text: Vec<String> = sqlx::query_scalar(
        "SELECT record::text FROM connector_check_records WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    for text in [
        connection.to_string(),
        saved.to_string(),
        stored_checks.to_string(),
        stored_receipt.to_string(),
    ]
    .into_iter()
    .chain(obs_text)
    .chain(record_text)
    {
        assert!(
            !text.contains(TOKEN),
            "token leaked into stored/returned text"
        );
    }
}

/// Plan gating (Free-tier WAF -> insufficient_evidence + out_of_licence, never fail), failing
/// TLS/2FA checks, missing permission (HTTP 403 naming Zone WAF Read and Account Settings Read),
/// and revoked token (HTTP 401 -> token_refused, health revoked).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn plan_gating_failures_missing_permissions_and_revoked_token_classify_cleanly() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let (_directory, file) = token_file();
    seed_settings(&pool, &workspace, "priya").await;
    seed_hr_roster(&pool, &workspace).await;

    // 1. Free-plan zone: WAF is insufficient_evidence with out_of_licence, never failed; health verified.
    let fake = FakeCloudflare::start().await;
    fake.seed_free_zone();
    let cloudflare = Some(Config::fixture(
        &workspace,
        ACCOUNT_ID,
        fake.origin.clone(),
        file.clone(),
    ));
    started(&state, &cloudflare, &operator, &workspace, "priya")
        .await
        .unwrap();
    wait_for_runs(&pool, &workspace, 1).await;
    let (_, conn) = shown(&state, &cloudflare, &operator).await.unwrap();
    assert_eq!(conn["health"], "verified");
    assert_eq!(conn["latestRun"]["complete"], true);
    let waf = conn["latestRun"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["ruleId"] == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert_eq!(waf["outcome"], "insufficient_evidence");
    assert_eq!(waf["coverageReasons"], json!(["out_of_licence"]));

    // 2. Pro zone failing SSL mode + HTTP 403 on Zone WAF Read + HTTP 403 on Audit Logs v2.
    let fake_perm = FakeCloudflare::start().await;
    fake_perm.set(
        &format!("/client/v4/zones/{ZONE_PROD_ID}/settings/ssl"),
        vec![Page::ok(setting_json("ssl", "flexible"))],
    );
    fake_perm.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            9109,
            "Unauthorized to access requested resource",
        )],
    );
    fake_perm.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/logs/audit"),
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            10000,
            "Authentication error",
        )],
    );
    let cf_perm = Some(Config::fixture(
        &workspace,
        ACCOUNT_ID,
        fake_perm.origin.clone(),
        file.clone(),
    ));
    started(&state, &cf_perm, &operator, &workspace, "priya")
        .await
        .unwrap();
    wait_for_runs(&pool, &workspace, 2).await;
    let (_, conn) = shown(&state, &cf_perm, &operator).await.unwrap();
    assert_eq!(conn["health"], "degraded");
    assert_eq!(conn["latestRun"]["complete"], false);
    assert_eq!(conn["latestRun"]["failure"], Value::Null);
    let checks = conn["latestRun"]["checks"].as_array().unwrap();
    let ssl = checks
        .iter()
        .find(|c| c["ruleId"] == SSL_MODE_FULL_STRICT.id)
        .unwrap();
    assert_eq!(ssl["outcome"], "failed");
    let waf = checks
        .iter()
        .find(|c| c["ruleId"] == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert_eq!(waf["outcome"], "insufficient_evidence");
    assert_eq!(waf["coverageReasons"], json!(["missing_permission"]));
    let waf_obs: Vec<String> = sqlx::query_scalar(
        "SELECT detail FROM observations WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(waf["checkId"].as_str().unwrap())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(waf_obs.iter().any(|detail| detail.contains(ZONE_WAF_READ)));
    let audit = checks
        .iter()
        .find(|c| c["ruleId"] == AUDIT_LOGS_ACTIVE.id)
        .unwrap();
    let audit_obs: Vec<String> = sqlx::query_scalar(
        "SELECT detail FROM observations WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(audit["checkId"].as_str().unwrap())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        audit_obs
            .iter()
            .any(|detail| detail.contains(ACCOUNT_SETTINGS_READ))
    );
    let perms = conn["permissions"].as_array().unwrap();
    assert_eq!(
        perms
            .iter()
            .find(|p| p["permission"] == ZONE_WAF_READ)
            .unwrap()["granted"],
        false
    );

    // 3. Revoked token (HTTP 401) -> failure = token_refused, health = revoked, permissions null.
    fake.revoke();
    started(&state, &cloudflare, &operator, &workspace, "priya")
        .await
        .unwrap();
    wait_for_runs(&pool, &workspace, 3).await;
    let (_, conn) = shown(&state, &cloudflare, &operator).await.unwrap();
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
    let acc_check = conn["latestRun"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["ruleId"] == ACCOUNT_2FA_ENFORCED.id)
        .unwrap();
    assert_eq!(acc_check["outcome"], "insufficient_evidence");
}

/// Auth (401 unauthenticated, 403 non-operator/wrong member/wrong origin, 404 unconfigured) and
/// byte-identical cross-workspace 404 response bodies.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn auth_and_cross_workspace_isolation_return_byte_identical_404_bodies() {
    let pool = pool().await;
    let state = app_state(&pool);
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let fake = FakeCloudflare::start().await;
    let (_directory, file) = token_file();
    let config = Config::fixture(&owner, ACCOUNT_ID, fake.origin.clone(), file);

    // Unauthenticated requests through the full router return 401.
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let (status, _) = raw_request(
        &deployment,
        Method::GET,
        "/api/connectors/cloudflare",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = raw_request(
        &deployment,
        Method::POST,
        "/api/connectors/cloudflare/runs",
        None,
        Some(json!({"workspaceId": owner, "memberId": "priya"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Non-operator roles get 403 before handler work.
    let cf = Some(config);
    for (member, role) in [
        ("rahul", Role::Reviewer),
        ("tomas", Role::Tester),
        ("ines", Role::Participant),
    ] {
        let headers = session(&pool, &owner, member, role).await;
        for answer in [
            shown(&state, &cf, &headers).await,
            started(&state, &cf, &headers, &owner, member).await,
            scheduled_every(&state, &cf, &headers, &owner, member, 24, true).await,
        ] {
            let (status, error) = answer.unwrap_err();
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(error["error"], "role_not_allowed");
        }
    }

    // Wrong member and wrong origin get 403.
    let operator = session(&pool, &owner, "priya", Role::Operator).await;
    let (status, error) = started(&state, &cf, &operator, &owner, "someone-else")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error["error"], "permission_denied");
    let mut bad_origin = operator.clone();
    bad_origin.insert(header::ORIGIN, "https://elsewhere.example".parse().unwrap());
    let (status, _) = started(&state, &cf, &bad_origin, &owner, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another workspace sees byte-identical 404 bodies compared to an unconfigured deployment.
    let unconfigured = app(&pool, None);
    let other_cookie = sign_in(&pool, &deployment, &other, "omar", Role::Operator).await;
    let run_payload = json!({ "workspaceId": other, "memberId": "omar" });
    let (s1, b1) = raw_request(
        &deployment,
        Method::POST,
        "/api/connectors/cloudflare/runs",
        Some(&other_cookie),
        Some(run_payload.clone()),
    )
    .await;
    let (s2, b2) = raw_request(
        &unconfigured,
        Method::POST,
        "/api/connectors/cloudflare/runs",
        Some(&other_cookie),
        Some(run_payload),
    )
    .await;
    assert_eq!(s1, StatusCode::NOT_FOUND);
    assert_eq!(s1, s2);
    assert_eq!(b1, b2);

    let sched_payload = json!({
        "workspaceId": other,
        "memberId": "omar",
        "intervalHours": 24,
        "enabled": true,
    });
    let (s1, b1) = raw_request(
        &deployment,
        Method::POST,
        "/api/connectors/cloudflare/schedule",
        Some(&other_cookie),
        Some(sched_payload.clone()),
    )
    .await;
    let (s2, b2) = raw_request(
        &unconfigured,
        Method::POST,
        "/api/connectors/cloudflare/schedule",
        Some(&other_cookie),
        Some(sched_payload),
    )
    .await;
    assert_eq!(s1, StatusCode::NOT_FOUND);
    assert_eq!(s1, s2);
    assert_eq!(b1, b2);

    let (s1, b1) = raw_request(
        &deployment,
        Method::GET,
        "/api/connectors/cloudflare",
        Some(&other_cookie),
        None,
    )
    .await;
    let (s2, b2) = raw_request(
        &unconfigured,
        Method::GET,
        "/api/connectors/cloudflare",
        Some(&other_cookie),
        None,
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s1, s2);
    assert_eq!(b1, b2);
    assert!(fake.requests().is_empty());
}

/// Disconnect stops manual runs, schedule enable, and scheduled runs; reconnect resumes;
/// concurrent run conflict returns 409 cloudflare_run_in_progress.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnect_stops_manual_and_scheduled_runs_and_reconnect_resumes() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let fake = FakeCloudflare::start().await;
    let (_directory, file) = token_file();
    let config = Config::fixture(&workspace, ACCOUNT_ID, fake.origin.clone(), file);
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let cookie = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Enable schedule first so a scheduled run would otherwise be due.
    let (status, saved) = post(
        &deployment,
        "/api/connectors/cloudflare/schedule",
        &cookie,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    // Disconnect via connector inventory.
    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/cloudflare/disconnect",
        &cookie,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "disconnected");

    // Manual run refused with 409 connector_disconnected.
    let (status, error) = post(
        &deployment,
        "/api/connectors/cloudflare/runs",
        &cookie,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");

    // Enabling schedule while disconnected refused with 409 connector_disconnected.
    let (status, error) = post(
        &deployment,
        "/api/connectors/cloudflare/schedule",
        &cookie,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 12,
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");

    // Scheduled run skips while disconnected and releases lease.
    let claim = claim_due(&pool, &workspace).await.unwrap().unwrap();
    let scheduled_result = super::run(
        &pool,
        &config,
        &claim,
        super::deadline(),
        Trigger::Scheduled,
        None,
    )
    .await;
    assert!(matches!(scheduled_result, Err(RunError::Disconnected)));
    assert!(fake.requests().is_empty());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM cloudflare_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );

    // Reconnect resumes manual runs.
    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/cloudflare/reconnect",
        &cookie,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let (_, conn) = get(&deployment, "/api/connectors/cloudflare", &cookie).await;
    assert_eq!(conn["disconnected"], false);

    // Holding a lease refuses a concurrent manual run with 409 cloudflare_run_in_progress.
    let operator = session(&pool, &workspace, "omar", Role::Operator).await;
    let cf = Some(config);
    let mut tx = pool.begin().await.unwrap();
    assert!(claim_now(&mut tx, &workspace).await.unwrap().is_some());
    tx.commit().await.unwrap();
    let (status, error) = started(&state, &cf, &operator, &workspace, "omar")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "cloudflare_run_in_progress");

    // Clear synthetic lease, then trigger a real run via router.
    sqlx::query("UPDATE cloudflare_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = post(
        &deployment,
        "/api/connectors/cloudflare/runs",
        &cookie,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    wait_for_runs(&pool, &workspace, 1).await;
}
