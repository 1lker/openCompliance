//! The Rippling routes against a scratch database and a synthetic Rippling company, called as the
//! route guard admits each role. No test calls Rippling.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Query, State},
    http::{HeaderMap, Method, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    Config,
    routes::{configure_schedule, joiners_and_leavers, read, run_now},
    rules::Receipt,
    test_support::{CLEO, FakeRippling, Page, TOKEN, parameters, token_file},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    route_guard_app::serving,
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
type Rippling = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, rippling: &Rippling, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/rippling",
        read(
            State(state.clone()),
            rippling.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|(status, Json(error))| (status, body(error)))
}

async fn listed(
    state: &AppState,
    rippling: &Rippling,
    headers: &HeaderMap,
    from: &str,
    to: &str,
) -> Answer {
    let period = serde_json::from_value(json!({ "from": from, "to": to })).unwrap();
    serving(
        &state.access,
        Method::GET,
        "/connectors/rippling/joiners-and-leavers",
        joiners_and_leavers(
            State(state.clone()),
            rippling.clone().map(Extension),
            headers.clone(),
            Ok(Query(period)),
        ),
    )
    .await
    .map(|Json(listed)| (StatusCode::OK, body(listed)))
    .map_err(|(status, Json(error))| (status, body(error)))
}

async fn started(
    state: &AppState,
    rippling: &Rippling,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/rippling/runs",
        run_now(
            State(state.clone()),
            rippling.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|(status, Json(connection))| (status, body(connection)))
    .map_err(|(status, Json(error))| (status, body(error)))
}

async fn scheduled(
    state: &AppState,
    rippling: &Rippling,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
    enabled: bool,
) -> Answer {
    let request = serde_json::from_value(json!({
        "workspaceId": workspace,
        "memberId": member,
        "intervalHours": 24,
        "enabled": enabled,
    }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/rippling/schedule",
        configure_schedule(
            State(state.clone()),
            rippling.clone().map(Extension),
            headers.clone(),
            Ok(Json(request.unwrap())),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|(status, Json(error))| (status, body(error)))
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Waits, a bounded number of times, for the run Run now started to record.
async fn recorded_run(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..200 {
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
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the run did not record");
}

/// An operator runs the check: it records one check that fails on the unencrypted computer, the
/// stored receipt replays offline to the same outcome, the roster lists the period's joiners and
/// leavers, the run and the schedule are Activity events, and nothing shown or stored holds the
/// token.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_operator_runs_the_check_and_its_receipt_replays_without_exposing_the_token() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeRippling::start().await;
    let (_directory, file) = token_file();
    let rippling = Some(Config::fixture(
        &workspace,
        fake.origin.clone(),
        file,
        parameters(),
    ));
    let (_, before) = shown(&state, &rippling, &operator).await.unwrap();
    assert_eq!(before["configured"], true);
    assert_eq!(before["latestRun"], Value::Null);
    assert_eq!(before["roster"], Value::Null);
    assert_eq!(before["parameters"]["maxDaysSinceMdmSync"], 7);
    assert!(
        before["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|scope| scope["granted"].is_null())
    );
    assert_eq!(
        listed(&state, &rippling, &operator, "2026-01-01", "2026-03-31")
            .await
            .unwrap_err()
            .0,
        StatusCode::NOT_FOUND
    );

    let (status, running) = started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(running["running"], true);
    recorded_run(&pool, &workspace, 1).await;

    let (_, connection) = shown(&state, &rippling, &operator).await.unwrap();
    let run = &connection["latestRun"];
    assert_eq!(run["outcome"], "failed");
    assert_eq!(run["trigger"], "manual");
    assert_eq!(run["assessment"]["notEncrypted"], 1);
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["roster"]["complete"], true);
    assert_eq!(connection["roster"]["people"].as_array().unwrap().len(), 4);
    assert!(
        connection["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|scope| scope["granted"] == true)
    );
    let stored: Value =
        sqlx::query_scalar("SELECT receipt FROM rippling_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(receipt.replay(), Some(receipt.assessment.outcome));
    assert_eq!(body(receipt.assessment.outcome), run["outcome"]);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_check_records record
             JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
             WHERE record.workspace_id = $1 AND record.rule_id = 'rippling.device-disk-encryption'
               AND checks.status = 'failed'",
            &workspace
        )
        .await,
        1
    );

    let (_, period) = listed(&state, &rippling, &operator, "2026-01-01", "2026-03-31")
        .await
        .unwrap();
    assert_eq!(period["joiners"].as_array().unwrap().len(), 1);
    assert_eq!(period["leavers"][0]["id"], CLEO);
    assert_eq!(
        listed(&state, &rippling, &operator, "2026-03-31", "2026-01-01")
            .await
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );

    let (_, saved) = scheduled(&state, &rippling, &operator, &workspace, "priya", true)
        .await
        .unwrap();
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1
               AND kind IN ('rippling_collected', 'rippling_schedule_configured')",
            &workspace
        )
        .await,
        2
    );
    for text in [
        connection.to_string(),
        stored.to_string(),
        saved.to_string(),
    ] {
        assert!(!text.contains(TOKEN));
        assert!(!text.contains("never-read@example.com"));
        assert!(!text.contains("must-never-be-read"));
    }
}

/// A run whose roster listing stopped part-way records insufficient evidence, lists no joiners
/// or leavers, and a revoked token shows no scope as granted.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_roster_not_read_in_full_lists_nobody_and_a_revoked_token_grants_no_scope() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    fake.set(
        "/workers/?limit=100&cursor=page-2",
        vec![Page::status(StatusCode::BAD_GATEWAY)],
    );
    let (_directory, file) = token_file();
    let rippling = Some(Config::fixture(
        &workspace,
        fake.origin.clone(),
        file,
        parameters(),
    ));
    started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let (_, connection) = shown(&state, &rippling, &operator).await.unwrap();
    assert_eq!(connection["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(connection["roster"]["complete"], false);
    assert_eq!(connection["health"], "degraded");
    let (status, error) = listed(&state, &rippling, &operator, "2026-01-01", "2026-12-31")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "roster_incomplete");

    fake.revoke();
    started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;
    let (_, connection) = shown(&state, &rippling, &operator).await.unwrap();
    assert_eq!(connection["latestRun"]["failure"], "token_refused");
    assert_eq!(connection["health"], "revoked");
    assert_eq!(connection["roster"], Value::Null);
    assert!(
        connection["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|scope| scope["granted"].is_null())
    );
}

/// Reviewers, testers and participants get 403 on every Rippling route, before any handler work.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewers_testers_and_participants_are_refused_every_rippling_route() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let fake = FakeRippling::start().await;
    let (_directory, file) = token_file();
    let rippling = Some(Config::fixture(
        &workspace,
        fake.origin.clone(),
        file,
        parameters(),
    ));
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
        refused(shown(&state, &rippling, &headers).await);
        refused(listed(&state, &rippling, &headers, "2026-01-01", "2026-03-31").await);
        refused(started(&state, &rippling, &headers, &workspace, member).await);
        refused(scheduled(&state, &rippling, &headers, &workspace, member, true).await);
    }
    assert_eq!(fake.hits("/workers/?limit=100"), 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM rippling_check_schedules WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
}

/// Another workspace's operator reads no Rippling connection, and its calls answer exactly like
/// a workspace with no Rippling company at all.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_rippling_connection_reads_exactly_like_none() {
    let pool = pool().await;
    let state = app_state(&pool);
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let fake = FakeRippling::start().await;
    let (_directory, file) = token_file();
    let rippling = Some(Config::fixture(
        &owner,
        fake.origin.clone(),
        file,
        parameters(),
    ));
    let operator = session(&pool, &other, "omar", Role::Operator).await;

    let (_, seen) = shown(&state, &rippling, &operator).await.unwrap();
    let (_, none) = shown(&state, &None, &operator).await.unwrap();
    assert_eq!(seen, none);
    assert_eq!(seen["configured"], false);
    assert_eq!(seen["parameters"]["platforms"], Value::Null);

    let run = started(&state, &rippling, &operator, &other, "omar")
        .await
        .unwrap_err();
    let run_none = started(&state, &None, &operator, &other, "omar")
        .await
        .unwrap_err();
    assert_eq!(run, run_none);
    assert_eq!(run.0, StatusCode::NOT_FOUND);
    let period = listed(&state, &rippling, &operator, "2026-01-01", "2026-03-31")
        .await
        .unwrap_err();
    let period_none = listed(&state, &None, &operator, "2026-01-01", "2026-03-31")
        .await
        .unwrap_err();
    assert_eq!(period, period_none);
    assert_eq!(period.0, StatusCode::NOT_FOUND);
    for enabled in [true, false] {
        let schedule = scheduled(&state, &rippling, &operator, &other, "omar", enabled)
            .await
            .unwrap_err();
        let schedule_none = scheduled(&state, &None, &operator, &other, "omar", enabled)
            .await
            .unwrap_err();
        assert_eq!(schedule, schedule_none);
        assert_eq!(schedule.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(fake.hits("/workers/?limit=100"), 0);
}
