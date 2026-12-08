//! The Supabase connector routes against a scratch PostgreSQL database and a synthetic Supabase
//! Management API, called through the route guard and full router. No test calls live Supabase.

use std::sync::Arc;

use axum::{
    Extension, Json,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, RunError, Trigger, claim_due, claim_now, deadline,
    routes::{configure_schedule, read, run_now},
    rules::{
        ADVISORS_READ, AUTH_MFA_ENABLED, DATABASE_BACKUPS_ENABLED, DATABASE_PITR_ENABLED,
        INTENTIONALLY_PUBLIC_BUCKETS, LEAVER_GRACE_DAYS, NETWORK_RESTRICTIONS_APPLIED,
        ORG_LEAVERS_REMOVED, ORGANIZATION_ADMIN_READ, Receipt,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS, SECURITY_ADVISOR_RLS_PROTECTED,
        SSL_ENFORCEMENT_ENABLED, STORAGE_BUCKETS_NOT_PUBLIC, STORAGE_READ,
    },
    test_support::{
        FakeSupabase, ORG_SLUG, PROD_PROJECT, Page, TOKEN, auth_config_payload, hr_person,
        hr_roster_recorded, token_file,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    route_guard_app::serving,
    test_catalog::tests::{app, get, post, sign_in},
};
use open_compliance_connectors::{
    hr_roster::{self, Status as HrStatus},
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
type SupabaseCfg = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, supabase: &SupabaseCfg, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/supabase",
        read(
            State(state.clone()),
            supabase.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn started(
    state: &AppState,
    supabase: &SupabaseCfg,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/supabase/runs",
        run_now(
            State(state.clone()),
            supabase.clone().map(Extension),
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
    supabase: &SupabaseCfg,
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
        "/connectors/supabase/schedule",
        configure_schedule(
            State(state.clone()),
            supabase.clone().map(Extension),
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
            "SELECT count(*) FROM supabase_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM supabase_check_schedules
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
    panic!("the Supabase run did not record");
}

async fn seed_hr_and_settings(pool: &PgPool, workspace: &str, member: &str) {
    let mut tx = pool.begin().await.unwrap();
    let recorded = hr_roster_recorded(
        vec![
            hr_person("w1", HrStatus::Active, None, Some("ana@northwind.example")),
            hr_person(
                "w3",
                HrStatus::Leaver,
                Some("2025-06-01"),
                Some("cleo@northwind.example"),
            ),
        ],
        true,
    );
    hr_roster::record(&mut tx, workspace, recorded.provider, &recorded.roster)
        .await
        .unwrap();
    test_settings::change(
        &mut tx,
        workspace,
        ORG_LEAVERS_REMOVED.id,
        &LEAVER_GRACE_DAYS,
        SettingChange::Operator {
            value: SettingValue::Days { days: 7 },
        },
        member,
    )
    .await
    .unwrap()
    .unwrap();
    test_settings::change(
        &mut tx,
        workspace,
        STORAGE_BUCKETS_NOT_PUBLIC.id,
        &INTENTIONALLY_PUBLIC_BUCKETS,
        SettingChange::None,
        member,
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();
}

async fn verify_all_recorded_checks_offline(
    state: &AppState,
    operator: &HeaderMap,
    workspace: &str,
) {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT record.check_id, checks.status::text
         FROM connector_check_records record
         JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
         WHERE record.workspace_id = $1 AND record.provider = 'supabase'
         ORDER BY record.rule_id, record.check_id",
    )
    .bind(workspace)
    .fetch_all(&state.pool)
    .await
    .unwrap();
    assert!(!rows.is_empty());
    for (check_id, outcome) in rows {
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
        assert_eq!(exported.status(), StatusCode::OK);
        let digest = exported.headers()["x-content-sha256"]
            .to_str()
            .unwrap()
            .to_owned();
        let bytes = to_bytes(exported.into_body(), usize::MAX).await.unwrap();
        let raw_text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!raw_text.contains(TOKEN), "export {check_id} leaked token");
        assert!(!raw_text.contains("must-never-be-read-jwt-secret"));
        let verified = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap_or_else(|err| panic!("{check_id} failed verify_judged: {err}"));
        assert_eq!(verified.outcome.as_str(), outcome, "{check_id}");
    }
}

/// An operator reads, runs and schedules Supabase checks: all 11 checks pass, both Receipt::replay
/// and portable::verify_judged reproduce every outcome offline, Activity events are recorded, and
/// no secret ever appears in HTTP responses, DB rows, check records or debug output.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_operator_runs_supabase_checks_and_every_check_replays_offline_without_exposing_token() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    seed_hr_and_settings(&pool, &workspace, "priya").await;
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(&workspace, ORG_SLUG, fake.origin.clone(), file);
    let debug_output = format!("{config:?}");
    assert!(!debug_output.contains(TOKEN));
    let supabase = Some(config);

    let (_, before) = shown(&state, &supabase, &operator).await.unwrap();
    assert_eq!(before["configured"], true);
    assert_eq!(before["target"], ORG_SLUG);
    assert_eq!(before["latestRun"], Value::Null);
    assert_eq!(before["permissions"].as_array().unwrap().len(), 9);
    assert!(
        before["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|perm| perm["permission"] == ORGANIZATION_ADMIN_READ)
    );
    assert!(
        before["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["permission"] != "organizations_read")
    );
    assert!(
        before["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["granted"].is_null())
    );

    let (status, running) = started(&state, &supabase, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(running["running"], true);
    recorded_run(&pool, &workspace, 1).await;

    let (_, connection) = shown(&state, &supabase, &operator).await.unwrap();
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["latestRun"]["trigger"], "manual");
    assert_eq!(connection["latestRun"]["complete"], true);
    assert_eq!(connection["latestRun"]["failure"], Value::Null);
    let checks = connection["latestRun"]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 11);
    assert!(checks.iter().all(|check| check["outcome"] == "passed"));
    assert!(
        connection["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["granted"] == true)
    );

    // Offline replay of stored receipt and every exported check record.
    let stored_receipt: Value =
        sqlx::query_scalar("SELECT receipt FROM supabase_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored_receipt.clone()).unwrap();
    let replayed = receipt.replay(&workspace).unwrap();
    assert_eq!(replayed.len(), 11);
    for (orig, rep) in receipt.checks.iter().zip(&replayed) {
        assert_eq!(orig.outcome.as_str(), rep.outcome().as_str());
    }
    verify_all_recorded_checks_offline(&state, &operator, &workspace).await;

    let (_, saved) = scheduled_every(&state, &supabase, &operator, &workspace, "priya", 24, true)
        .await
        .unwrap();
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert_eq!(saved["schedule"]["enabled"], true);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1
               AND kind IN ('supabase_collected', 'supabase_schedule_configured')",
            &workspace
        )
        .await,
        2
    );

    // Token and auth secrets must never appear anywhere in DB or responses.
    let db_records: Vec<String> = sqlx::query_scalar(
        "SELECT record::text FROM connector_check_records
         WHERE workspace_id = $1 AND provider = 'supabase'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(db_records.len(), 11);
    for text in [
        connection.to_string(),
        stored_receipt.to_string(),
        saved.to_string(),
        debug_output,
    ]
    .into_iter()
    .chain(db_records)
    {
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("must-never-be-read-jwt-secret"));
        assert!(!text.contains("must-never-be-read-smtp-pass"));
    }
}

/// Covers failures, Free-plan OutOfLicence gating, missing FGA permissions (403) and revoked
/// token (401 -> TokenRefused, health revoked).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn fail_plan_gated_missing_permission_and_token_refused_record_accurately() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    seed_hr_and_settings(&pool, &workspace, "priya").await;
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let supabase = Some(Config::fixture(
        &workspace,
        ORG_SLUG,
        fake.origin.clone(),
        file,
    ));

    // Run 1: Failing configuration.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::ok(json!({
            "entitlement": "allowed",
            "status": "applied",
            "config": { "dbAllowedCidrs": ["0.0.0.0/0"], "dbAllowedCidrsV6": [] }
        }))],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/ssl-enforcement"),
        vec![Page::ok(json!({
            "currentConfig": { "database": false },
            "appliedSuccessfully": true
        }))],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/storage/buckets"),
        vec![Page::ok(json!([
            { "id": "leaked", "name": "leaked", "public": true }
        ]))],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![Page::ok(auth_config_payload(false, false, 10))],
    );
    started(&state, &supabase, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let (_, failed_conn) = shown(&state, &supabase, &operator).await.unwrap();
    let find_check = |conn: &Value, id: &str| {
        conn["latestRun"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["ruleId"] == id)
            .cloned()
            .unwrap()
    };
    assert_eq!(
        find_check(&failed_conn, NETWORK_RESTRICTIONS_APPLIED.id)["outcome"],
        "failed"
    );
    assert_eq!(
        find_check(&failed_conn, SSL_ENFORCEMENT_ENABLED.id)["outcome"],
        "failed"
    );
    assert_eq!(
        find_check(&failed_conn, STORAGE_BUCKETS_NOT_PUBLIC.id)["outcome"],
        "failed"
    );
    assert_eq!(
        find_check(&failed_conn, AUTH_MFA_ENABLED.id)["outcome"],
        "failed"
    );

    // Run 2: Free plan -> OutOfLicence, never failed.
    fake.seed_healthy_pro();
    fake.seed_free_plan();
    started(&state, &supabase, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;
    let (_, free_conn) = shown(&state, &supabase, &operator).await.unwrap();
    assert_eq!(free_conn["health"], "verified");
    for rule_id in [
        NETWORK_RESTRICTIONS_APPLIED.id,
        SSL_ENFORCEMENT_ENABLED.id,
        DATABASE_BACKUPS_ENABLED.id,
        DATABASE_PITR_ENABLED.id,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id,
    ] {
        let check = find_check(&free_conn, rule_id);
        assert_eq!(check["outcome"], "insufficient_evidence", "{rule_id}");
        assert!(
            check["coverageReasons"]
                .as_array()
                .unwrap()
                .contains(&json!("out_of_licence")),
            "{rule_id}: {check}"
        );
    }

    // Run 3: Missing permissions (403) -> names exact FGA permissions, health degraded.
    fake.seed_healthy_pro();
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/storage/buckets"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    started(&state, &supabase, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 3).await;
    let (_, denied_conn) = shown(&state, &supabase, &operator).await.unwrap();
    assert_eq!(denied_conn["health"], "degraded");
    let perm_granted = |name: &str| {
        denied_conn["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["permission"] == name)
            .unwrap()["granted"]
            .clone()
    };
    assert_eq!(perm_granted(ADVISORS_READ), json!(false));
    assert_eq!(perm_granted(STORAGE_READ), json!(false));
    assert_eq!(
        find_check(&denied_conn, SECURITY_ADVISOR_RLS_PROTECTED.id)["outcome"],
        "insufficient_evidence"
    );
    let rls_check_id = find_check(&denied_conn, SECURITY_ADVISOR_RLS_PROTECTED.id)["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let rls_obs: Vec<String> = sqlx::query_scalar(
        "SELECT detail FROM observations WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&rls_check_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(rls_obs.iter().any(|detail| detail.contains(ADVISORS_READ)));

    // Run 4: Token revoked (401) -> TokenRefused, health revoked, permissions null.
    fake.revoke();
    started(&state, &supabase, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 4).await;
    let (_, revoked_conn) = shown(&state, &supabase, &operator).await.unwrap();
    assert_eq!(revoked_conn["latestRun"]["failure"], "token_refused");
    assert_eq!(revoked_conn["latestRun"]["complete"], false);
    assert_eq!(revoked_conn["health"], "revoked");
    assert!(
        revoked_conn["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|perm| perm["granted"].is_null())
    );

    verify_all_recorded_checks_offline(&state, &operator, &workspace).await;
}

/// Unauthenticated callers receive 401 and non-operator roles receive 403 on every route.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewers_testers_participants_and_unauthenticated_are_refused_every_supabase_route() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(&workspace, ORG_SLUG, fake.origin.clone(), file);
    let deployment = app(&pool, None).layer(Extension(config.clone()));

    // Unauthenticated requests via router -> 401.
    for (method, path) in [
        (Method::GET, "/api/connectors/supabase"),
        (Method::POST, "/api/connectors/supabase/runs"),
        (Method::POST, "/api/connectors/supabase/schedule"),
    ] {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::ORIGIN, "http://127.0.0.1:3000");
        let body = if method == Method::GET {
            Body::empty()
        } else {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from("{}")
        };
        let response = deployment
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
    }

    let supabase = Some(config);
    for (member, role) in [
        ("rahul", Role::Reviewer),
        ("tomas", Role::Tester),
        ("ines", Role::Participant),
    ] {
        let headers = session(&pool, &workspace, member, role).await;
        let assert_forbidden = |answer: Answer| {
            let (status, error) = answer.unwrap_err();
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(error["error"], "role_not_allowed");
        };
        assert_forbidden(shown(&state, &supabase, &headers).await);
        assert_forbidden(started(&state, &supabase, &headers, &workspace, member).await);
        assert_forbidden(
            scheduled_every(&state, &supabase, &headers, &workspace, member, 24, true).await,
        );
    }
    assert_eq!(fake.hits(&format!("/v1/organizations/{ORG_SLUG}")), 0);
}

/// Another workspace's operator gets byte-identical responses to an unconfigured deployment.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_supabase_connection_reads_exactly_like_none() {
    let pool = pool().await;
    let state = app_state(&pool);
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let supabase = Some(Config::fixture(&owner, ORG_SLUG, fake.origin.clone(), file));
    let operator = session(&pool, &other, "omar", Role::Operator).await;

    let (_, seen) = shown(&state, &supabase, &operator).await.unwrap();
    let (_, none) = shown(&state, &None, &operator).await.unwrap();
    assert_eq!(seen.to_string(), none.to_string());
    assert_eq!(seen["configured"], false);
    assert_eq!(seen["target"], Value::Null);

    let (status_a, err_a) = started(&state, &supabase, &operator, &other, "omar")
        .await
        .unwrap_err();
    let (status_b, err_b) = started(&state, &None, &operator, &other, "omar")
        .await
        .unwrap_err();
    assert_eq!(status_a, StatusCode::NOT_FOUND);
    assert_eq!(status_a, status_b);
    assert_eq!(err_a.to_string(), err_b.to_string());

    for enabled in [true, false] {
        let (sa, ea) = scheduled_every(&state, &supabase, &operator, &other, "omar", 24, enabled)
            .await
            .unwrap_err();
        let (sb, eb) = scheduled_every(&state, &None, &operator, &other, "omar", 24, enabled)
            .await
            .unwrap_err();
        assert_eq!(sa, StatusCode::NOT_FOUND);
        assert_eq!(sa, sb);
        assert_eq!(ea.to_string(), eb.to_string());
    }
    assert_eq!(fake.hits(&format!("/v1/organizations/{ORG_SLUG}")), 0);
}

/// Disconnecting via the connector inventory stops manual runs (409), schedule enable (409), and
/// scheduled claim_due / run; reconnecting resumes collection cleanly.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn supabase_disconnect_stops_manual_schedule_and_claim_due_and_reconnect_resumes() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(&workspace, ORG_SLUG, fake.origin.clone(), file.clone());
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let member_body = json!({ "workspaceId": workspace, "memberId": "priya" });

    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "supabase")
        .cloned()
        .unwrap();
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["secretReference"]["source"], "file");
    assert_eq!(
        listed["secretReference"]["reference"],
        file.display().to_string()
    );
    assert!(!inventory.to_string().contains(TOKEN));

    // Enable schedule before disconnecting.
    let (status, _) = post(
        &deployment,
        "/api/connectors/supabase/schedule",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "intervalHours": 6,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Disconnect via inventory.
    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/supabase/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "disconnected");

    // Manual run refused (409 connector_disconnected).
    let (status, err) = post(
        &deployment,
        "/api/connectors/supabase/runs",
        &operator,
        member_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    // Re-enabling schedule refused (409 connector_disconnected).
    let (status, err) = post(
        &deployment,
        "/api/connectors/supabase/schedule",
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
    assert_eq!(err["error"], "connector_disconnected");

    // Scheduled claim_due returns None while disconnected, and run refuses an existing claim.
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
    let mut tx = pool.begin().await.unwrap();
    let held = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        super::run(&pool, &config, &held, deadline(), Trigger::Scheduled, None).await,
        Err(RunError::Disconnected)
    ));
    assert_eq!(fake.hits(&format!("/v1/organizations/{ORG_SLUG}")), 0);

    // Reconnect resumes both scheduled claim_due/run and manual runs.
    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/supabase/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "connected");

    let due = claim_due(&pool, &workspace)
        .await
        .unwrap()
        .expect("schedule must become due again after reconnect");
    super::run(&pool, &config, &due, deadline(), Trigger::Scheduled, None)
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;

    let (status, _) = post(
        &deployment,
        "/api/connectors/supabase/runs",
        &operator,
        member_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 2).await;
}

/// Refuses concurrent runs (409 supabase_run_in_progress), invalid intervals, wrong memberId and
/// cross-origin writes.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn supabase_routes_refuse_in_progress_run_bad_interval_other_member_and_other_origin() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "omar", Role::Operator).await;
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let supabase = Some(Config::fixture(
        &workspace,
        ORG_SLUG,
        fake.origin.clone(),
        file,
    ));

    for hours in [0, 169] {
        let (status, err) = scheduled_every(
            &state, &supabase, &operator, &workspace, "omar", hours, true,
        )
        .await
        .unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{hours}");
        assert_eq!(err["error"], "invalid_schedule_interval");
    }

    let (status, err) = started(&state, &supabase, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "permission_denied");

    let mut elsewhere = operator.clone();
    elsewhere.insert(header::ORIGIN, "https://elsewhere.example".parse().unwrap());
    let (status, _) = started(&state, &supabase, &elsewhere, &workspace, "omar")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut tx = pool.begin().await.unwrap();
    assert!(claim_now(&mut tx, &workspace).await.unwrap().is_some());
    tx.commit().await.unwrap();
    let (status, err) = started(&state, &supabase, &operator, &workspace, "omar")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "supabase_run_in_progress");
}
