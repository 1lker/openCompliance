//! The Okta routes against a scratch database and a synthetic Okta org, called as the route guard
//! admits each role. No test calls Okta.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, claim_due, log_streams,
    routes::{configure_schedule, decide, read, run_now},
    rules::Receipt,
    test_support::{AIKO, FakeOkta, LENA, MARCUS, PRIYA, Page, SAM, private_key},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{Outcome as ContractOutcome, Provider, portable},
    connector_inventory::{self, Bootstrap, SecretReference},
    route_guard_app::serving,
    test_catalog::{
        replay_judges, replayable_rules,
        tests::{app, get, post, sign_in},
    },
    test_catalog_routes,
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

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, okta: &Option<Arc<Config>>, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/okta",
        read(
            State(state.clone()),
            okta.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn started(
    state: &AppState,
    okta: &Option<Arc<Config>>,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/okta/runs",
        run_now(
            State(state.clone()),
            okta.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|(status, Json(connection))| (status, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn decided(
    state: &AppState,
    okta: &Option<Arc<Config>>,
    headers: &HeaderMap,
    user: &str,
    request: Value,
) -> Answer {
    let request = serde_json::from_value(request).unwrap();
    serving(
        &state.access,
        Method::POST,
        "/connectors/okta/roster/{userId}",
        decide(
            State(state.clone()),
            okta.clone().map(Extension),
            Path(user.to_owned()),
            headers.clone(),
            Ok(Json(request)),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn scheduled(
    state: &AppState,
    okta: &Option<Arc<Config>>,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
    interval_hours: i32,
    enabled: bool,
) -> Answer {
    let request = serde_json::from_value(json!({
        "workspaceId": workspace, "memberId": member, "intervalHours": interval_hours,
        "enabled": enabled,
    }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/okta/schedule",
        configure_schedule(
            State(state.clone()),
            okta.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

/// The Okta entry of the test catalog: its cadence follows the operator's schedule.
async fn catalog_cadence(
    state: &AppState,
    okta: &Option<Arc<Config>>,
    headers: &HeaderMap,
) -> Value {
    let Json(catalog) = serving(
        &state.access,
        Method::GET,
        "/test-catalog",
        test_catalog_routes::list(
            State(state.clone()),
            None,
            None,
            None,
            None,
            okta.clone().map(Extension),
            None,
            None,
            crate::test_catalog_routes::PlatformConfigs::default(),
            headers.clone(),
        ),
    )
    .await
    .map_err(|err| err.status())
    .unwrap();
    body(catalog)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == "okta.admin-mfa")
        .map(|entry| entry["cadence"].clone())
        .unwrap()
}

/// The next run the Connectors screen shows for the Okta org.
async fn inventory_next_run(pool: &PgPool, config: &Config, workspace: &str) -> bool {
    let mut connection = pool.acquire().await.unwrap();
    let bootstrap = Bootstrap {
        provider: Provider::Okta,
        resources: vec![config.org().to_owned()],
        selected_by_id: false,
        secret: SecretReference::file(config.key_file()),
        runtime_changes: false,
        collected: None,
        rotatable: false,
        secret_problem: None,
        has_connection: true,
    };
    connector_inventory::describe(&mut connection, workspace, &bootstrap)
        .await
        .unwrap()
        .next_run_at
        .is_some()
}

fn roster_change(workspace: &str, member: &str, change: &str) -> Value {
    json!({ "workspaceId": workspace, "memberId": member, "change": change })
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Waits, a bounded number of times, for the run Run now started to record.
async fn recorded_run(pool: &PgPool, workspace: &str) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM okta_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            > 0
            && count(
                pool,
                "SELECT count(*) FROM okta_check_schedules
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
    panic!("the run did not record");
}

/// An operator confirms the roster, excludes Lena with a reason and an expiry, and runs the
/// check: the run records one check, its receipt replays to the same outcome, the decisions and
/// the run are Activity events, and nothing the connection shows holds the key, the signed
/// assertion or the token.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_operator_confirms_the_roster_and_runs_the_check_without_exposing_a_secret() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeOkta::start().await;
    let (_dir, key, pem) = private_key();
    let okta = Some(Config::fixture(&workspace, fake.origin.clone(), key));
    let (_, before) = shown(&state, &okta, &operator).await.unwrap();
    assert_eq!(before["configured"], true);
    assert_eq!(before["latestRun"], Value::Null);
    assert_eq!(before["scopes"].as_array().unwrap().len(), 4);

    for user in [PRIYA, MARCUS, AIKO, SAM] {
        decided(
            &state,
            &okta,
            &operator,
            user,
            roster_change(&workspace, "priya", "expected"),
        )
        .await
        .unwrap();
    }
    let mut exclusion = roster_change(&workspace, "priya", "excluded");
    exclusion["reason"] = json!("Covers support until the new hire starts");
    exclusion["expiresOn"] = json!("2999-01-31");
    let (_, after) = decided(&state, &okta, &operator, LENA, exclusion)
        .await
        .unwrap();
    assert_eq!(after["roster"].as_array().unwrap().len(), 5);

    let (status, running) = started(&state, &okta, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(running["running"], true);
    recorded_run(&pool, &workspace).await;

    let (_, connection) = shown(&state, &okta, &operator).await.unwrap();
    let run = &connection["latestRun"];
    assert_eq!(run["outcome"], "failed");
    assert_eq!(run["trigger"], "manual");
    assert_eq!(connection["health"], "verified");
    let receipt: Receipt = serde_json::from_value(run["receipt"].clone()).unwrap();
    assert_eq!(receipt.replay(), Some(receipt.assessment.outcome));
    let stored: Value = sqlx::query_scalar("SELECT receipt FROM okta_runs WHERE workspace_id = $1")
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, run["receipt"]);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND rule_id = 'okta.admin-mfa'",
            &workspace
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'okta_roster_changed'",
            &workspace
        )
        .await,
        5
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'okta_collected'",
            &workspace
        )
        .await,
        1
    );
    let shown_text = connection.to_string();
    let stored_text = stored.to_string();
    let key_lines: Vec<&str> = pem
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    assert!(!key_lines.is_empty());
    let secrets = fake.secrets();
    assert!(secrets.len() >= 2);
    for text in [&shown_text, &stored_text] {
        assert!(!text.contains("PRIVATE KEY"));
        for line in &key_lines {
            assert!(
                !text.contains(line),
                "a line of the private key was written out"
            );
        }
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()));
        }
    }
}

/// Reviewers, testers and participants get 403 on every Okta route, before any handler work.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewers_testers_and_participants_are_refused_every_okta_route() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let okta = Some(Config::fixture(&workspace, fake.origin.clone(), key));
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
        refused(shown(&state, &okta, &headers).await);
        refused(started(&state, &okta, &headers, &workspace, member).await);
        refused(scheduled(&state, &okta, &headers, &workspace, member, 6, false).await);
        refused(
            decided(
                &state,
                &okta,
                &headers,
                PRIYA,
                roster_change(&workspace, member, "expected"),
            )
            .await,
        );
    }
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM okta_admin_roster WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM okta_check_schedules WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
}

/// Another workspace's operator reads no Okta connection, and its writes answer exactly like a
/// workspace with no Okta org at all.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_okta_connection_reads_exactly_like_none() {
    let pool = pool().await;
    let state = app_state(&pool);
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let okta = Some(Config::fixture(&owner, fake.origin.clone(), key));
    let operator = session(&pool, &other, "omar", Role::Operator).await;

    let (_, seen) = shown(&state, &okta, &operator).await.unwrap();
    let (_, none) = shown(&state, &None, &operator).await.unwrap();
    assert_eq!(seen, none);
    assert_eq!(seen["configured"], false);
    assert_eq!(seen["org"], Value::Null);

    let run = started(&state, &okta, &operator, &other, "omar")
        .await
        .unwrap_err();
    let run_none = started(&state, &None, &operator, &other, "omar")
        .await
        .unwrap_err();
    assert_eq!(run, run_none);
    assert_eq!(run.0, StatusCode::NOT_FOUND);

    let change = roster_change(&other, "omar", "expected");
    let decision = decided(&state, &okta, &operator, PRIYA, change.clone())
        .await
        .unwrap_err();
    let decision_none = decided(&state, &None, &operator, PRIYA, change)
        .await
        .unwrap_err();
    assert_eq!(decision, decision_none);
    assert_eq!(decision.0, StatusCode::NOT_FOUND);

    // Turning the schedule on or off answers the same 404 either way, before the inventory is
    // asked about the connection.
    for enabled in [true, false] {
        let schedule = scheduled(&state, &okta, &operator, &other, "omar", 6, enabled)
            .await
            .unwrap_err();
        let schedule_none = scheduled(&state, &None, &operator, &other, "omar", 6, enabled)
            .await
            .unwrap_err();
        assert_eq!(schedule, schedule_none);
        assert_eq!(schedule.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM okta_runs WHERE workspace_id = $1",
            &other
        )
        .await
            + count(
                &pool,
                "SELECT count(*) FROM okta_runs WHERE workspace_id = $1",
                &owner
            )
            .await
            + count(
                &pool,
                "SELECT count(*) FROM okta_check_schedules WHERE workspace_id = $1",
                &other
            )
            .await
            + count(
                &pool,
                "SELECT count(*) FROM okta_check_schedules WHERE workspace_id = $1",
                &owner
            )
            .await,
        0
    );
}

/// An exclusion without a reason or an expiry, or one that expired, is refused; removing an
/// account with no entry is a conflict.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_exclusion_needs_a_reason_and_an_expiry_that_has_not_passed() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let okta = Some(Config::fixture(&workspace, fake.origin.clone(), key));
    let mut no_reason = roster_change(&workspace, "priya", "excluded");
    no_reason["expiresOn"] = json!("2999-01-31");
    let mut no_expiry = roster_change(&workspace, "priya", "excluded");
    no_expiry["reason"] = json!("Break-glass account");
    let mut expired = no_expiry.clone();
    expired["expiresOn"] = json!("2001-01-31");
    for request in [no_reason, no_expiry, expired] {
        let (status, _) = decided(&state, &okta, &operator, LENA, request)
            .await
            .unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, error) = decided(
        &state,
        &okta,
        &operator,
        LENA,
        roster_change(&workspace, "priya", "removed"),
    )
    .await
    .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "roster_entry_not_found");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM okta_admin_roster WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
}

/// A run whose key Okta refused got no answer on its scopes: the connection shows every scope as
/// not checked, never as granted.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_run_whose_key_was_refused_shows_no_scope_as_granted() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeOkta::start().await;
    fake.refuse_client();
    let (_dir, key, _) = private_key();
    let okta = Some(Config::fixture(&workspace, fake.origin.clone(), key));
    decided(
        &state,
        &okta,
        &operator,
        PRIYA,
        roster_change(&workspace, "priya", "expected"),
    )
    .await
    .unwrap();
    started(&state, &okta, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace).await;

    let (_, connection) = shown(&state, &okta, &operator).await.unwrap();
    assert_eq!(connection["latestRun"]["failure"], "key_refused");
    let scopes = connection["scopes"].as_array().unwrap();
    assert_eq!(scopes.len(), 4);
    for scope in scopes {
        assert_eq!(scope["granted"], Value::Null, "{scope}");
    }
}

/// An Okta connection disconnected on the Connectors screen says so: no next run, and Run now is
/// refused while the connection is read as disconnected.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_disconnected_okta_connection_says_so() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let okta = Some(Config::fixture(&workspace, fake.origin.clone(), key));
    let (_, connected) = shown(&state, &okta, &operator).await.unwrap();
    assert_eq!(connected["disconnected"], false);

    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at,
              updated_by_member_id)
         VALUES ($1, 'okta', ARRAY[$2], 'priya', statement_timestamp(), 'priya')",
    )
    .bind(&workspace)
    .bind(fake.origin.host_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (_, connection) = shown(&state, &okta, &operator).await.unwrap();
    assert_eq!(connection["disconnected"], true);
    assert_eq!(connection["nextRunAt"], Value::Null);
    let (status, error) = started(&state, &okta, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");
}

/// No schedule runs until an operator enables it, Run now included: the connection, the
/// Connectors screen and the test catalog show no scheduled run, and the scheduler claims
/// nothing. Enabled, it is due at once with the operator's interval; disabled, it stops again.
/// An interval outside 1 to 168 hours is refused, a disconnected connector cannot be turned on,
/// and every save is an Activity event.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_schedule_is_off_until_an_operator_enables_it() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let config = Config::fixture(&workspace, fake.origin.clone(), key);
    let okta = Some(config.clone());

    let (_, connection) = shown(&state, &okta, &operator).await.unwrap();
    assert_eq!(connection["schedule"], Value::Null);
    assert_eq!(connection["nextRunAt"], Value::Null);
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

    // Run now keeps the schedule off.
    started(&state, &okta, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace).await;
    let (_, connection) = shown(&state, &okta, &operator).await.unwrap();
    assert_eq!(connection["schedule"], Value::Null);
    assert_eq!(connection["nextRunAt"], Value::Null);
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
    assert!(!inventory_next_run(&pool, &config, &workspace).await);
    assert_eq!(
        catalog_cadence(&state, &okta, &operator).await,
        json!({"kind": "on_request"})
    );

    for hours in [0, 169] {
        let (status, error) = scheduled(&state, &okta, &operator, &workspace, "priya", hours, true)
            .await
            .unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error["error"], "invalid_schedule_interval");
    }

    let (_, on) = scheduled(&state, &okta, &operator, &workspace, "priya", 6, true)
        .await
        .unwrap();
    assert_eq!(on["schedule"], json!({"enabled": true, "intervalHours": 6}));
    assert!(on["nextRunAt"].is_string());
    assert!(inventory_next_run(&pool, &config, &workspace).await);
    assert_eq!(
        catalog_cadence(&state, &okta, &operator).await,
        json!({"kind": "scheduled", "intervalHours": 6})
    );
    let claim = claim_due(&pool, &workspace).await.unwrap();
    assert!(claim.is_some(), "an enabled schedule is due at once");

    let (_, off) = scheduled(&state, &okta, &operator, &workspace, "priya", 6, false)
        .await
        .unwrap();
    assert_eq!(
        off["schedule"],
        json!({"enabled": false, "intervalHours": 6})
    );
    assert_eq!(off["nextRunAt"], Value::Null);
    assert!(!inventory_next_run(&pool, &config, &workspace).await);
    assert_eq!(
        catalog_cadence(&state, &okta, &operator).await,
        json!({"kind": "on_request"})
    );
    sqlx::query("UPDATE okta_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at,
              updated_by_member_id)
         VALUES ($1, 'okta', ARRAY[$2], 'priya', statement_timestamp(), 'priya')",
    )
    .bind(&workspace)
    .bind(fake.origin.host_str().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, error) = scheduled(&state, &okta, &operator, &workspace, "priya", 6, true)
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");

    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'okta_schedule_configured'",
            &workspace
        )
        .await,
        2
    );
}

/// A run of the Okta check against `org` that finished at `finished`, as a run records it.
async fn okta_run(pool: &PgPool, workspace: &str, org: &str, finished: &str, complete: bool) {
    sqlx::query(
        "INSERT INTO okta_runs
             (workspace_id, org, trigger, started_at, finished_at, outcome, complete, check_id, receipt)
         VALUES ($1, $2, 'scheduled', $3::text::timestamptz - interval '1 minute',
                 $3::text::timestamptz, CASE WHEN $4 THEN 'passed' ELSE 'insufficient_evidence' END,
                 $4, 'okta-check', '{}'::jsonb)",
    )
    .bind(workspace)
    .bind(org)
    .bind(finished)
    .bind(complete)
    .execute(pool)
    .await
    .unwrap();
}

/// The Okta row the Connectors screen shows an operator of `workspace` when the deployment reads
/// `org`.
async fn inventory_okta(pool: &PgPool, workspace: &str, operator: &str, org: &str) -> Value {
    let config = Config::fixture(
        workspace,
        url::Url::parse(&format!("https://{org}")).unwrap(),
        std::path::PathBuf::from("/run/secrets/okta_service_app_key"),
    );
    let deployment = app(pool, None).layer(Extension(config));
    let (status, inventory) = get(&deployment, "/api/connectors/inventory", operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "okta")
        .cloned()
        .unwrap()
}

/// The Connectors screen shows the run times of the org the deployment reads now. When the
/// deployment moves to another org, a run against the earlier org is not the new org's run, and
/// the new org's runs are not the earlier org's.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_connectors_screen_shows_only_the_runs_of_the_org_the_deployment_reads() {
    const OLD_ORG: &str = "northwind-old.okta.example";
    const NEW_ORG: &str = "northwind.okta.example";
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(
        &pool,
        &app(&pool, None),
        &workspace,
        "priya",
        Role::Operator,
    )
    .await;
    okta_run(&pool, &workspace, OLD_ORG, "2026-12-01T09:00:00Z", true).await;

    let old = inventory_okta(&pool, &workspace, &operator, OLD_ORG).await;
    assert_eq!(old["lastAttemptAt"], "2026-12-01T09:00:00Z");
    assert_eq!(old["lastCompleteRunAt"], "2026-12-01T09:00:00Z");
    assert_eq!(old["lastRunCoverage"], "complete");

    // The deployment now reads another org that has not run.
    let new = inventory_okta(&pool, &workspace, &operator, NEW_ORG).await;
    assert_eq!(new["lastAttemptAt"], Value::Null);
    assert_eq!(new["lastCompleteRunAt"], Value::Null);
    assert_eq!(new["lastRunCoverage"], Value::Null);

    // Its first run read only part of the scope: the earlier org's complete run does not stand
    // in as its last complete run.
    okta_run(&pool, &workspace, NEW_ORG, "2026-12-02T09:00:00Z", false).await;
    let new = inventory_okta(&pool, &workspace, &operator, NEW_ORG).await;
    assert_eq!(new["lastAttemptAt"], "2026-12-02T09:00:00Z");
    assert_eq!(new["lastCompleteRunAt"], Value::Null);
    assert_eq!(new["lastRunCoverage"], "incomplete");
    let old = inventory_okta(&pool, &workspace, &operator, OLD_ORG).await;
    assert_eq!(old["lastAttemptAt"], "2026-12-01T09:00:00Z");
    assert_eq!(old["lastRunCoverage"], "complete");
}

async fn put_router(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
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

async fn export_connector_record(
    deployment: &Router,
    cookie: &str,
    workspace: &str,
    check_id: &str,
) -> (StatusCode, Vec<u8>, Option<String>) {
    let response = deployment
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{check_id}/connector-record"))
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(json!({ "workspaceId": workspace }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let digest = response
        .headers()
        .get("x-content-sha256")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes, digest)
}

async fn wait_for_runs(pool: &PgPool, workspace: &str, expected: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM okta_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= expected
            && count(
                pool,
                "SELECT count(*) FROM okta_check_schedules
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
    panic!("expected {expected} recorded Okta run(s)");
}

/// End-to-end Okta Log Streaming check: runs alongside `okta.admin-mfa`, persists normalized
/// operator settings through `/api/test-catalog/okta.log-streaming-enabled/settings/...`, replays
/// exported receipts offline to the exact recorded outcome, redacts Splunk HEC tokens, denies
/// non-operator roles (403), and denies cross-workspace reads (404).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn log_streaming_check_settings_replay_rbac_and_workspace_isolation() {
    const SPLUNK_HEC_TOKEN: &str = "splunk-hec-db-secret-00112233";
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let fake = FakeOkta::start().await;
    fake.grant_scope(log_streams::SCOPE);
    fake.set(
        "/api/v1/logStreams?limit=200",
        Page::ok(json!([
            {
                "id": "lstsplunk1",
                "name": "Splunk Cloud Prod",
                "type": "splunk_cloud_logstreaming",
                "status": "ACTIVE",
                "created": "2026-01-10T09:00:00.000Z",
                "lastUpdated": "2026-06-15T14:30:00.000Z",
                "settings": {
                    "host": "northwind.splunkcloud.com",
                    "edition": "aws",
                    "token": SPLUNK_HEC_TOKEN
                }
            },
            {
                "id": "lstaws1",
                "name": "AWS Backup Stream",
                "type": "aws_eventbridge",
                "status": "INACTIVE",
                "created": "2026-01-12T09:00:00.000Z",
                "lastUpdated": "2026-03-01T10:00:00.000Z",
                "settings": {
                    "accountId": "123456789012",
                    "region": "us-east-1",
                    "eventSourceName": "aws.partner/okta.com/northwind"
                }
            }
        ])),
    );
    let (_dir, key, pem) = private_key();
    let config = Config::fixture(&workspace, fake.origin.clone(), key);
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let other_operator = sign_in(
        &pool,
        &deployment,
        &other_workspace,
        "omar",
        Role::Operator,
    )
    .await;

    // Run 1: default unset filters -> active Splunk stream passes.
    let (status, _) = post(
        &deployment,
        "/api/connectors/okta/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    wait_for_runs(&pool, &workspace, 1).await;

    let (check_id_1, status_1, coverage_1): (String, String, String) = sqlx::query_as(
        "SELECT r.check_id, c.status::text, r.coverage
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.rule_id = 'okta.log-streaming-enabled'
         ORDER BY c.checked_at DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status_1, "passed");
    assert_eq!(coverage_1, "complete");

    // Export Run 1 and verify offline replay + secret redaction.
    let (exp_status, exp_bytes_1, exp_digest_1) =
        export_connector_record(&deployment, &operator, &workspace, &check_id_1).await;
    assert_eq!(exp_status, StatusCode::OK);
    let exp_digest_1 = exp_digest_1.expect("missing x-content-sha256");
    let verified_1 = portable::verify_judged(
        exp_bytes_1.as_slice(),
        &exp_digest_1,
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(verified_1.outcome, ContractOutcome::Passed);
    let exp_text_1 = String::from_utf8(exp_bytes_1.clone()).unwrap();
    assert!(!exp_text_1.contains(SPLUNK_HEC_TOKEN));
    for secret in fake.secrets() {
        assert!(!exp_text_1.contains(&secret));
    }
    for line in pem
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
    {
        assert!(!exp_text_1.contains(line));
    }

    // Verify DB observations never store Splunk HEC token.
    let leaked_obs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM observations WHERE workspace_id = $1 AND detail LIKE $2",
    )
    .bind(&workspace)
    .bind(format!("%{SPLUNK_HEC_TOKEN}%"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(leaked_obs, 0);

    // Non-operator roles get 403 role_not_allowed on test settings mutation.
    for (member, role) in [
        ("rahul", Role::Reviewer),
        ("tomas", Role::Tester),
        ("ines", Role::Participant),
    ] {
        let cookie = sign_in(&pool, &deployment, &workspace, member, role).await;
        let (status, error) = put_router(
            &deployment,
            &format!(
                "/api/test-catalog/{}/settings/{}",
                log_streams::RULE.id,
                log_streams::REQUIRED_STREAM_TYPE.key
            ),
            &cookie,
            json!({
                "state": "operator",
                "value": { "kind": "label", "label": "aws_eventbridge" }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role:?}");
        assert_eq!(error["error"], "role_not_allowed", "{role:?}");
    }

    // Cross-workspace connector-record export returns 404 with a byte-identical body to missing ID.
    let (other_status, other_body, _) =
        export_connector_record(&deployment, &other_operator, &other_workspace, &check_id_1).await;
    let (missing_status, missing_body, _) = export_connector_record(
        &deployment,
        &other_operator,
        &other_workspace,
        "okta-log-streaming-enabled-nonexistent",
    )
    .await;
    assert_eq!(other_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(other_body, missing_body);

    // Configure normalized operator settings requiring aws_eventbridge + stream name allowlist.
    let (status, saved) = put_router(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            log_streams::RULE.id,
            log_streams::REQUIRED_STREAM_TYPE.key
        ),
        &operator,
        json!({
            "state": "operator",
            "value": { "kind": "label", "label": "  AWS_EventBridge " }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let type_setting = saved["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == log_streams::REQUIRED_STREAM_TYPE.key)
        .unwrap();
    assert_eq!(type_setting["control"], "choice");
    assert_eq!(type_setting["current"]["value"]["label"], "aws_eventbridge");

    let (status, saved_names) = put_router(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            log_streams::RULE.id,
            log_streams::ALLOWED_STREAM_NAMES.key
        ),
        &operator,
        json!({
            "state": "operator",
            "value": { "kind": "names", "names": ["  AWS Backup Stream ", "aws backup stream"] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_names}");
    let names_setting = saved_names["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == log_streams::ALLOWED_STREAM_NAMES.key)
        .unwrap();
    assert_eq!(
        names_setting["current"]["value"]["names"],
        json!(["aws backup stream"])
    );

    // Run 2: now requires active aws_eventbridge named "aws backup stream" -> fails.
    let (status, _) = post(
        &deployment,
        "/api/connectors/okta/runs",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    wait_for_runs(&pool, &workspace, 2).await;

    let (check_id_2, status_2): (String, String) = sqlx::query_as(
        "SELECT r.check_id, c.status::text
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.rule_id = 'okta.log-streaming-enabled'
         ORDER BY c.checked_at DESC, r.check_id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(check_id_2, check_id_1);
    assert_eq!(status_2, "failed");

    let (exp_status_2, exp_bytes_2, exp_digest_2) =
        export_connector_record(&deployment, &operator, &workspace, &check_id_2).await;
    assert_eq!(exp_status_2, StatusCode::OK);
    let verified_2 = portable::verify_judged(
        exp_bytes_2.as_slice(),
        exp_digest_2.as_deref().unwrap(),
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(verified_2.outcome, ContractOutcome::Failed);

    // Earlier Run 1 receipt still replays to Passed using its recorded settings, not live ones.
    let replayed_1_again = portable::verify_judged(
        exp_bytes_1.as_slice(),
        &exp_digest_1,
        replayable_rules(),
        &replay_judges(),
    )
    .unwrap();
    assert_eq!(replayed_1_again.outcome, ContractOutcome::Passed);
}

/// Without the optional `okta.logStreams.read` scope, `okta.admin-mfa` still passes with complete
/// coverage and verified health while ONLY `okta.log-streaming-enabled` records
/// `insufficient_evidence` (`missing_permission`).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn missing_log_streams_scope_keeps_admin_mfa_passing_in_database() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeOkta::start().await; // Default 4 core scopes only, no okta.logStreams.read.
    fake.set(
        &format!("/api/v1/users/{MARCUS}"),
        Page::ok(json!({"id": MARCUS, "status": "SUSPENDED", "profile": {"login": "marcus.lee@northwind.example"}})),
    );
    fake.set(
        &format!("/api/v1/users/{AIKO}/factors"),
        Page::ok(json!([{"factorType": "webauthn", "status": "ACTIVE"}])),
    );
    let (_dir, key, _) = private_key();
    let okta = Some(Config::fixture(&workspace, fake.origin.clone(), key));

    for user in [PRIYA, MARCUS, AIKO, SAM] {
        decided(
            &state,
            &okta,
            &operator,
            user,
            roster_change(&workspace, "priya", "expected"),
        )
        .await
        .unwrap();
    }
    let mut exclusion = roster_change(&workspace, "priya", "excluded");
    exclusion["reason"] = json!("Covers support until the new hire starts");
    exclusion["expiresOn"] = json!("2999-01-31");
    decided(&state, &okta, &operator, LENA, exclusion)
        .await
        .unwrap();

    started(&state, &okta, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace).await;

    let (_, connection) = shown(&state, &okta, &operator).await.unwrap();
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["latestRun"]["outcome"], "passed");
    assert_eq!(
        connection["latestRun"]["receipt"]["inputs"]["missingScopes"],
        json!([])
    );

    let (ls_status, ls_coverage, ls_reasons): (String, String, Vec<String>) = sqlx::query_as(
        "SELECT c.status::text, r.coverage, r.coverage_reasons
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.rule_id = 'okta.log-streaming-enabled'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ls_status, "insufficient_evidence");
    assert_eq!(ls_coverage, "unknown");
    assert_eq!(ls_reasons, vec!["missing_permission".to_owned()]);
}

/// Every Okta roster decision (expected, excluded, changed exclusion, removed) is kept in
/// `okta_roster_decisions` with its account, reason, expiry, actor and timestamp, linked by ID
/// from `access_events`, even after later decisions replace or remove the live roster row.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_okta_roster_decision_is_kept_with_details_and_linked_to_activity_events() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let omar = session(&pool, &workspace, "omar", Role::Operator).await;
    let outsider = session(&pool, &other_workspace, "outsider", Role::Operator).await;
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let okta = Some(Config::fixture(&workspace, fake.origin.clone(), key));

    // A run records the discovered accounts' logins so Activity can name accounts by login.
    started(&state, &okta, &priya, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace).await;

    let mut expect_priya = roster_change(&workspace, "priya", "expected");
    expect_priya["reason"] = json!("Platform super admin");
    decided(&state, &okta, &priya, PRIYA, expect_priya)
        .await
        .unwrap();

    let mut first_exclusion = roster_change(&workspace, "priya", "excluded");
    first_exclusion["reason"] = json!("Covers support until the new hire starts");
    first_exclusion["expiresOn"] = json!("2999-01-31");
    decided(&state, &okta, &priya, LENA, first_exclusion)
        .await
        .unwrap();

    let mut changed_exclusion = roster_change(&workspace, "omar", "excluded");
    changed_exclusion["reason"] = json!("Extended while onboarding finishes");
    changed_exclusion["expiresOn"] = json!("2999-03-15");
    decided(&state, &okta, &omar, LENA, changed_exclusion)
        .await
        .unwrap();

    let mut remove_lena = roster_change(&workspace, "omar", "removed");
    remove_lena["reason"] = json!("Support handover finished");
    decided(&state, &okta, &omar, LENA, remove_lena)
        .await
        .unwrap();

    decided(
        &state,
        &okta,
        &priya,
        PRIYA,
        roster_change(&workspace, "priya", "removed"),
    )
    .await
    .unwrap();

    // Removing an already-removed entry or sending an invalid exclusion writes no decision row.
    let (status, error) = decided(
        &state,
        &okta,
        &priya,
        LENA,
        roster_change(&workspace, "priya", "removed"),
    )
    .await
    .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "roster_entry_not_found");

    let mut bad_exclusion = roster_change(&workspace, "priya", "excluded");
    bad_exclusion["reason"] = json!("   ");
    bad_exclusion["expiresOn"] = json!("2999-01-31");
    let (status, _) = decided(&state, &okta, &priya, LENA, bad_exclusion)
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Another workspace's operator cannot write decisions against this Okta connection.
    let (status, _) = decided(
        &state,
        &okta,
        &outsider,
        LENA,
        roster_change(&other_workspace, "outsider", "expected"),
    )
    .await
    .unwrap_err();
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Both live roster rows were deleted, while every historical decision stays intact.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM okta_admin_roster WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM okta_roster_decisions WHERE workspace_id = $1",
            &other_workspace
        )
        .await,
        0
    );

    #[derive(sqlx::FromRow)]
    struct KeptDecision {
        id: i64,
        user_id: String,
        decision: String,
        reason: Option<String>,
        expires_on: Option<chrono::NaiveDate>,
        decided_by_member_id: String,
        decided_at: chrono::DateTime<chrono::Utc>,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct DecisionSummary<'a> {
        user_id: &'a str,
        decision: &'a str,
        reason: Option<&'a str>,
        expires_on: Option<chrono::NaiveDate>,
        actor: &'a str,
    }

    let kept: Vec<KeptDecision> = sqlx::query_as(
        "SELECT id, user_id, decision, reason, expires_on, decided_by_member_id, decided_at
         FROM okta_roster_decisions
         WHERE workspace_id = $1
         ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();

    let expected_first_expiry = chrono::NaiveDate::from_ymd_opt(2999, 1, 31);
    let expected_second_expiry = chrono::NaiveDate::from_ymd_opt(2999, 3, 15);
    let summary: Vec<DecisionSummary<'_>> = kept
        .iter()
        .map(|row| DecisionSummary {
            user_id: row.user_id.as_str(),
            decision: row.decision.as_str(),
            reason: row.reason.as_deref(),
            expires_on: row.expires_on,
            actor: row.decided_by_member_id.as_str(),
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            DecisionSummary {
                user_id: PRIYA,
                decision: "expected",
                reason: Some("Platform super admin"),
                expires_on: None,
                actor: "priya",
            },
            DecisionSummary {
                user_id: LENA,
                decision: "excluded",
                reason: Some("Covers support until the new hire starts"),
                expires_on: expected_first_expiry,
                actor: "priya",
            },
            DecisionSummary {
                user_id: LENA,
                decision: "excluded",
                reason: Some("Extended while onboarding finishes"),
                expires_on: expected_second_expiry,
                actor: "omar",
            },
            DecisionSummary {
                user_id: LENA,
                decision: "removed",
                reason: Some("Support handover finished"),
                expires_on: None,
                actor: "omar",
            },
            DecisionSummary {
                user_id: PRIYA,
                decision: "removed",
                reason: None,
                expires_on: None,
                actor: "priya",
            },
        ]
    );
    assert!(
        kept.windows(2)
            .all(|pair| pair[0].decided_at <= pair[1].decided_at)
    );

    // Each Activity event points at its immutable okta_roster_decisions row ID.
    let events: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT member_id, audit_item_id
         FROM access_events
         WHERE workspace_id = $1 AND kind = 'okta_roster_changed'
         ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    let expected_events: Vec<(String, Option<String>)> = kept
        .iter()
        .map(|row| (row.decided_by_member_id.clone(), Some(row.id.to_string())))
        .collect();
    assert_eq!(events, expected_events);

    // Account logins observed during the run stay cached after roster removal.
    let lena_login: Option<String> = sqlx::query_scalar(
        "SELECT login FROM okta_admin_accounts WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(&workspace)
    .bind(LENA)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lena_login.as_deref(), Some("lena.novak@northwind.example"));
}

/// Excluding an Okta administrator, changing the exclusion, and then removing it produces three
/// Activity events that each preserve their own account, decision, reason, expiry, and actor.
/// Also checks fallback to Okta user ID when no login was observed, Activity search and CSV
/// export, legacy events without an item ID, and workspace isolation.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_shows_every_okta_roster_decision_after_change_and_removal() {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;

    const UNOBSERVED_USER: &str = "00unora0kim000000008";

    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let omar = session(&pool, &workspace, "omar", Role::Operator).await;
    let outsider = session(&pool, &other_workspace, "outsider", Role::Operator).await;
    let fake = FakeOkta::start().await;
    let (_dir, key, _) = private_key();
    let okta = Some(Config::fixture(&workspace, fake.origin.clone(), key));

    // Record a run first so Lena's login is known to Activity.
    started(&state, &okta, &priya, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace).await;

    // 1. Exclude Lena, 2. change the exclusion as Omar, 3. remove Lena as Omar.
    let mut first_exclusion = roster_change(&workspace, "priya", "excluded");
    first_exclusion["reason"] = json!("Covers support until the new hire starts");
    first_exclusion["expiresOn"] = json!("2999-01-31");
    decided(&state, &okta, &priya, LENA, first_exclusion)
        .await
        .unwrap();

    let mut second_exclusion = roster_change(&workspace, "omar", "excluded");
    second_exclusion["reason"] = json!("Extended while onboarding finishes");
    second_exclusion["expiresOn"] = json!("2999-03-15");
    decided(&state, &okta, &omar, LENA, second_exclusion)
        .await
        .unwrap();

    let mut removal = roster_change(&workspace, "omar", "removed");
    removal["reason"] = json!("Support handover finished");
    decided(&state, &okta, &omar, LENA, removal).await.unwrap();

    // Also record an expected decision for an account with no observed login (falls back to ID).
    let mut expect_nora = roster_change(&workspace, "priya", "expected");
    expect_nora["reason"] = json!("Primary backup administrator");
    decided(&state, &okta, &priya, UNOBSERVED_USER, expect_nora)
        .await
        .unwrap();

    // Insert a legacy okta_roster_changed row with no audit_item_id.
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind)
         VALUES ($1, 'priya', 'okta_roster_changed')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Cross-workspace check: point another workspace's event at one of workspace's decision IDs.
    let leaked_decision_id: i64 = sqlx::query_scalar(
        "SELECT id FROM okta_roster_decisions WHERE workspace_id = $1 ORDER BY id LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, 'outsider', 'okta_roster_changed', $2)",
    )
    .bind(&other_workspace)
    .bind(leaked_decision_id.to_string())
    .execute(&pool)
    .await
    .unwrap();

    let router = crate::app(state, std::path::Path::new("/nonexistent"));
    let fetch_json = |path: &str, headers: &HeaderMap| {
        let router = router.clone();
        let path = path.to_owned();
        let cookie = headers[header::COOKIE].clone();
        async move {
            let response = router
                .oneshot(
                    Request::get(path)
                        .header(header::COOKIE, cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };

    let (status, activity) =
        fetch_json("/api/workspace/activity?kind=okta_roster_changed", &priya).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let events = activity["events"].as_array().unwrap();
    assert_eq!(events.len(), 5, "{activity}");

    // Newest first: [0] legacy, [1] expected (Nora), [2] removed (Lena),
    // [3] changed exclusion (Lena), [4] initial exclusion (Lena).
    assert!(events[0].get("oktaAdministrator").is_none());
    assert!(events[0].get("oktaRosterDecision").is_none());
    assert!(events[0].get("oktaRosterReason").is_none());
    assert!(events[0].get("oktaRosterExpiresOn").is_none());

    assert_eq!(events[1]["oktaAdministrator"], UNOBSERVED_USER);
    assert_eq!(events[1]["oktaRosterDecision"], "expected");
    assert_eq!(
        events[1]["oktaRosterReason"],
        "Primary backup administrator"
    );
    assert!(events[1].get("oktaRosterExpiresOn").is_none());

    let lena_events = &events[2..5];
    assert_eq!(lena_events[0]["memberId"], "omar");
    assert_eq!(
        lena_events[0]["oktaAdministrator"],
        "lena.novak@northwind.example"
    );
    assert_eq!(lena_events[0]["oktaRosterDecision"], "removed");
    assert_eq!(
        lena_events[0]["oktaRosterReason"],
        "Support handover finished"
    );
    assert!(lena_events[0].get("oktaRosterExpiresOn").is_none());

    assert_eq!(lena_events[1]["memberId"], "omar");
    assert_eq!(
        lena_events[1]["oktaAdministrator"],
        "lena.novak@northwind.example"
    );
    assert_eq!(lena_events[1]["oktaRosterDecision"], "excluded");
    assert_eq!(
        lena_events[1]["oktaRosterReason"],
        "Extended while onboarding finishes"
    );
    assert_eq!(lena_events[1]["oktaRosterExpiresOn"], "2999-03-15");

    assert_eq!(lena_events[2]["memberId"], "priya");
    assert_eq!(
        lena_events[2]["oktaAdministrator"],
        "lena.novak@northwind.example"
    );
    assert_eq!(lena_events[2]["oktaRosterDecision"], "excluded");
    assert_eq!(
        lena_events[2]["oktaRosterReason"],
        "Covers support until the new hire starts"
    );
    assert_eq!(lena_events[2]["oktaRosterExpiresOn"], "2999-01-31");

    // Activity search finds Okta roster decisions by reason and administrator login.
    let (status, searched) = fetch_json(
        "/api/workspace/activity?kind=okta_roster_changed&q=onboarding",
        &priya,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{searched}");
    let matched = searched["events"].as_array().unwrap();
    assert_eq!(matched.len(), 1, "{searched}");
    assert_eq!(matched[0]["oktaRosterExpiresOn"], "2999-03-15");

    // Activity CSV export includes the account, decision, expiry, and reasons.
    let csv_response = router
        .clone()
        .oneshot(
            Request::get("/api/workspace/activity/export?format=csv&kind=okta_roster_changed")
                .header(header::COOKIE, priya[header::COOKIE].clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csv_response.status(), StatusCode::OK);
    let csv = String::from_utf8(
        to_bytes(csv_response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(csv.contains("lena.novak@northwind.example"), "{csv}");
    assert!(
        csv.contains("Covers support until the new hire starts"),
        "{csv}"
    );
    assert!(csv.contains("Extended while onboarding finishes"), "{csv}");
    assert!(csv.contains("Support handover finished"), "{csv}");
    assert!(csv.contains("2999-01-31"), "{csv}");
    assert!(csv.contains("2999-03-15"), "{csv}");

    // Another workspace never reads this workspace's Okta roster decision details.
    let (status, foreign) = fetch_json(
        "/api/workspace/activity?kind=okta_roster_changed",
        &outsider,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{foreign}");
    let foreign_events = foreign["events"].as_array().unwrap();
    assert_eq!(foreign_events.len(), 1, "{foreign}");
    assert!(foreign_events[0].get("oktaAdministrator").is_none());
    assert!(foreign_events[0].get("oktaRosterDecision").is_none());
    assert!(foreign_events[0].get("oktaRosterReason").is_none());
    assert!(foreign_events[0].get("oktaRosterExpiresOn").is_none());
}
