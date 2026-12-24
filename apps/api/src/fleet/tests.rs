//! Fleet API routes against a scratch PostgreSQL database and a synthetic Fleet server: the full
//! flow (collect, schedule, offline replay), permission and workspace boundaries (403 for a
//! reviewer, byte-identical 404 across workspaces), the shared device roster, disconnect stopping
//! collection, unset-setting completeness and `rule_scope_decided`, and zero secret leakage.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode, header},
};
use chrono::{TimeDelta, Utc};
use open_compliance_connectors::{
    connector_contract::{Provider, schedule::resume_interrupted},
    device_roster,
    test_settings::{self, Change as SettingChange, Value as SettingValue},
};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    Config, Trigger, claim_due, claim_now,
    client::Fleet,
    deadline,
    routes::{configure_schedule, read, run_now},
    rule_scope_decided,
    rules::{ENCRYPTION_RULE, MAX_DAYS_SINCE_LAST_SEEN, Outcome, Receipt},
    run,
    test_support::{API_TOKEN, FakeFleet, SECRET_SENTINEL, TEAM, token_file},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    route_guard_app::serving,
    test_catalog::tests::{app, post, sign_in},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://localhost:3000";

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
type FleetConfig = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, fleet: &FleetConfig, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/fleet",
        read(
            State(state.clone()),
            fleet.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn started(
    state: &AppState,
    fleet: &FleetConfig,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/fleet/runs",
        run_now(
            State(state.clone()),
            fleet.clone().map(Extension),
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
    fleet: &FleetConfig,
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
        "/connectors/fleet/schedule",
        configure_schedule(
            State(state.clone()),
            fleet.clone().map(Extension),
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

/// Whether a run's lease is still stored, and in how many minutes the next run is due.
async fn lease_and_wait(pool: &PgPool, workspace: &str) -> (bool, i32) {
    sqlx::query_as(
        "SELECT lease_until IS NOT NULL,
                round(extract(epoch FROM next_due_at - statement_timestamp()) / 60)::integer
         FROM fleet_check_schedules WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn recorded_run(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM fleet_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM fleet_check_schedules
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
    panic!("the Fleet run did not record");
}

async fn seed_settings(pool: &PgPool, workspace: &str, member: &str, days: u16) {
    let mut tx = pool.begin().await.unwrap();
    test_settings::change(
        &mut tx,
        workspace,
        ENCRYPTION_RULE.id,
        &MAX_DAYS_SINCE_LAST_SEEN,
        SettingChange::Operator {
            value: SettingValue::Days { days },
        },
        member,
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn fleet_routes_enforce_boundaries_schedule_run_roster_and_zero_secret_leaks() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let reviewer = session(&pool, &workspace, "alex", Role::Reviewer).await;
    let other_operator = session(&pool, &other_workspace, "sam", Role::Operator).await;

    let fake = FakeFleet::start().await;
    fake.all_passing();
    let (_dir, path) = token_file();
    let client = Fleet::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(std::time::Duration::from_millis(1));
    let fleet = Some(Config::with_client_for_test(
        &workspace,
        "fleet.northwind.example",
        Some(TEAM),
        path,
        client,
    ));

    // Unconfigured workspace and another workspace's connector answer byte-identical 404.
    let unconfigured_run = started(&state, &None, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    let other_run = started(&state, &fleet, &other_operator, &other_workspace, "sam")
        .await
        .unwrap_err();
    assert_eq!(unconfigured_run.0, StatusCode::NOT_FOUND);
    assert_eq!(unconfigured_run, other_run);
    let (_, other_read) = shown(&state, &fleet, &other_operator).await.unwrap();
    assert_eq!(other_read["configured"], false);

    let (reviewer_status, _) = shown(&state, &fleet, &reviewer).await.unwrap_err();
    assert_eq!(reviewer_status, StatusCode::FORBIDDEN);

    // With the window unset the run completes as insufficient evidence and the rule's scope is
    // not decided.
    let (status, _) = started(&state, &fleet, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;
    let (complete, outcome): (bool, String) = sqlx::query_as(
        "SELECT complete, outcome FROM fleet_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(complete);
    assert_eq!(outcome, "insufficient_evidence");
    {
        let mut conn = pool.acquire().await.unwrap();
        assert!(
            !rule_scope_decided(
                &mut conn,
                &workspace,
                "fleet.northwind.example",
                ENCRYPTION_RULE.id
            )
            .await
            .unwrap()
        );
    }

    // Set the window and a schedule, run again: passed, decided, roster recorded.
    seed_settings(&pool, &workspace, "priya", 7).await;
    let (bad_interval, bad_body) =
        scheduled_every(&state, &fleet, &operator, &workspace, "priya", 0, true)
            .await
            .unwrap_err();
    assert_eq!(bad_interval, StatusCode::BAD_REQUEST);
    assert_eq!(bad_body["error"], "invalid_schedule_interval");
    let (_, scheduled) = scheduled_every(&state, &fleet, &operator, &workspace, "priya", 24, true)
        .await
        .unwrap();
    assert_eq!(scheduled["schedule"]["enabled"], true);
    assert_eq!(scheduled["teamId"], TEAM);

    started(&state, &fleet, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;
    let (_, conn) = shown(&state, &fleet, &operator).await.unwrap();
    assert_eq!(conn["health"], "verified");
    assert_eq!(conn["latestRun"]["outcome"], "passed");
    assert_eq!(conn["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(conn["permissions"][0]["granted"], true);
    {
        let mut db = pool.acquire().await.unwrap();
        assert!(
            rule_scope_decided(
                &mut db,
                &workspace,
                "fleet.northwind.example",
                ENCRYPTION_RULE.id
            )
            .await
            .unwrap()
        );
        let roster = device_roster::latest(&mut db, &workspace)
            .await
            .unwrap()
            .expect("the Fleet run records the device roster");
        assert_eq!(roster.provider, Provider::Fleet);
        assert!(roster.roster.complete);
        assert_eq!(roster.roster.devices.len(), 3);
    }

    let stored: sqlx::types::Json<Receipt> = sqlx::query_scalar(
        "SELECT receipt FROM fleet_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored.0.replay(), Some(Outcome::Passed));
    let conn_json = serde_json::to_string(&conn).unwrap();
    let receipt_json = serde_json::to_string(&stored.0).unwrap();
    for text in [&conn_json, &receipt_json] {
        assert!(!text.contains(API_TOKEN));
        assert!(!text.contains(SECRET_SENTINEL));
    }

    // A scheduled run the database refuses keeps nothing, and the next one is due within the hour
    // instead of the whole interval later. Refusing the run changes the schema, so it has its own
    // database.
    let config = fleet.as_ref().unwrap();
    let refusing = workspace.as_str();
    ScratchDatabase::run(
        ScratchDatabase::migrated(
            &std::env::var(DATABASE).unwrap(),
            &open_compliance_migrations::MIGRATOR,
        ),
        "oc_fleet_refused",
        |pool| async move {
            session(&pool, refusing, "priya", Role::Operator).await;
            sqlx::query(
                "INSERT INTO fleet_check_schedules
                     (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
                 VALUES ($1, 24, true, statement_timestamp(), 'priya')",
            )
            .bind(refusing)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query("ALTER TABLE fleet_runs ADD CONSTRAINT refused CHECK (false)")
                .execute(&pool)
                .await
                .unwrap();
            let claim = claim_due(&pool, refusing).await.unwrap().unwrap();
            let refused = run(&pool, config, &claim, deadline(), Trigger::Scheduled, None).await;
            assert!(refused.is_err());
            assert_eq!(lease_and_wait(&pool, refusing).await, (false, 60));

            // A run that could not even release its lease waits as long from the end of that lease,
            // and one the last stop of the server cut off is due at once.
            sqlx::query(
                "UPDATE fleet_check_schedules
                 SET lease_until = statement_timestamp(),
                     next_due_at = statement_timestamp() + interval '1 day'",
            )
            .execute(&pool)
            .await
            .unwrap();
            let long_running = Utc::now() - TimeDelta::days(1);
            resume_interrupted(&pool, long_running).await.unwrap();
            assert_eq!(lease_and_wait(&pool, refusing).await, (true, 60));
            resume_interrupted(&pool, Utc::now()).await.unwrap();
            assert_eq!(lease_and_wait(&pool, refusing).await, (true, 0));
        },
    )
    .await;

    // A held claim refuses a concurrent run.
    let mut tx = pool.begin().await.unwrap();
    assert!(claim_now(&mut tx, &workspace).await.unwrap().is_some());
    tx.commit().await.unwrap();
    let (conflict_status, conflict_body) = started(&state, &fleet, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(conflict_status, StatusCode::CONFLICT);
    assert_eq!(conflict_body["error"], "fleet_run_in_progress");
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

    // Disconnecting through the inventory refuses Run now.
    let deployment = app(&pool, None).layer(Extension(fleet.clone().unwrap()));
    let cookie = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let (disconnected, _) = post(
        &deployment,
        "/api/connectors/inventory/fleet/disconnect",
        &cookie,
        json!({}),
    )
    .await;
    assert_eq!(disconnected, StatusCode::OK);
    let (refused, refused_body) = post(
        &deployment,
        "/api/connectors/fleet/runs",
        &cookie,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(refused, StatusCode::CONFLICT);
    assert_eq!(refused_body["error"], "connector_disconnected");
}
